# Distributed under the MIT software license, see COPYING.
"""Loopback committee with an RPC relay to a regtest parent."""

from feature_pos_round_cert_forms import make_staker
from feature_pos_signing_record_anchor import ParentGate
from test_framework.authproxy import JSONRPCException
from test_framework.util import assert_equal, get_auth_cookie, get_datadir_path, p2p_port, rpc_port


class FinalityNetwork:
    cold = False

    def configure(self, count=5):
        self.setup_clean_chain = True
        self.num_nodes = count + 1
        self.bind_to_localhost_only = False
        self.stakers = [make_staker() for _ in range(5)]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.add_nodes(self.num_nodes)
        self.start_node(0, extra_args=[
            "-bind=127.0.0.1", "-validatepegin=0", "-initialfreecoins=0",
            "-con_blocksubsidy=5000000000", "-anyonecanspendaremine=1", "-signblockscript=51", "-par=1"])
        self.parent = self.nodes[0]
        self.parent.createwallet(wallet_name="w", descriptors=True)
        self.address = self.parent.getnewaddress()
        self.advance(12)
        user, password = get_auth_cookie(get_datadir_path(self.options.tmpdir, 0), self.chain)
        self.common = [
            "-validatepegin=0", "-anyonecanspendaremine=1", "-signblockscript=51",
            "-con_pos=1", "-posvrf=1", "-posbls=1", "-pospubliccommittee=1",
            "-poscommitteesize=9", "-posslotinterval=1", "-posblockspacing=4", "-posblockspacingheight=1",
            "-con_max_block_sig_size=8000", "-con_blocksubsidy=0", "-initialfreecoins=1000000000000",
            "-con_connect_genesis_outputs=1", "-acceptnonstdtxn=1", "-par=1", "-debug=net",
            "-con_bitcoin_anchor=1", "-validateanchor=1", "-anchorpollinterval=1", "-anchorminconf=1",
            "-mainchainrpchost=127.0.0.1", f"-mainchainrpcport={rpc_port(9)}",
            f"-mainchainrpcuser={user}", f"-mainchainrpcpassword={password}",
            "-parentgenesisblockhash=" + self.parent.getblockhash(0),
            "-con_pos_finality_height=2", "-posfinalitywait=2", "-posrevotewait=2",
            "-posescapestallmtpgap=0", "-poswindowms=1300"]
        self.gate = ParentGate(rpc_port(9), rpc_port(0))
        self.start_node(1, extra_args=self.common + ["-bind=127.0.0.1"] +
                        [f"-staker={pub}:1" for _, pub in self.stakers])
        self.common += [f"-staker={pub}:1" + self.nodes[1].getblsregistration(key)["spec"]
                        for key, pub in self.stakers]
        self.stop_node(1)
        self.members = self.nodes[1:self.num_nodes-int(self.cold)]
        for i in range(1, len(self.members)+1):
            self.start_node(i, extra_args=self.args(i))
        self.mesh()

    def args(self, i):
        return self.common + [f"-bind=127.0.0.1:{p2p_port(i)}", "-listen=1"]

    def mesh(self):
        for i, node in enumerate(self.members, 1):
            for j in range(1, len(self.members)+1):
                if j != i:
                    node.addnode(f"127.0.0.1:{p2p_port(j)}", "onetry")
        self.wait_until(lambda: all(sum(not p["inbound"] for p in n.getpeerinfo()) >= len(self.members)-1
                                    for n in self.members), timeout=15)

    def advance(self, blocks):
        self.generatetoaddress(self.parent, blocks, self.address, sync_fun=self.no_op)

    def wait_walks(self):
        def finished(peer):
            sent, received = peer["bytessent_per_msg"], peer["bytesrecv_per_msg"]
            return not peer["inbound"] and all(sent.get(cmd) for cmd in ("getposev", "getposconf", "getposfsigs")) and all(
                received.get(cmd) for cmd in ("posevsync", "posconfsync", "posfsigsync"))

        def synced(node):
            configured = {a.split("=", 1)[1] for a in self.args(node.index)
                          if a.startswith(("-connect=", "-addnode=")) and a.split("=", 1)[1] not in ("0", "")}
            required = max(1, min(2, len(configured)))
            addresses = {p["addr"].rsplit(":", 1)[0] for p in node.getpeerinfo() if finished(p)}
            # The status field is present only once the first activated block connects.
            return len(addresses) >= required and node.getposfinality().get("peers_synced", node.getblockcount() < 2)
        self.wait_until(lambda: all(synced(n) for n in self.members), timeout=15)

    def produce(self):
        for i, node in enumerate(self.members):
            owned = [key for j, (key, _) in enumerate(self.stakers) if j % len(self.members) == i]
            if owned:
                assert node.startposproducer(owned)["producing"]
        self.wait_until(lambda: all(n.getblockcount() >= 1 for n in self.members), timeout=30)
        self.wait_walks()
        for n in self.members:
            h = n.getblockheader(n.getblockhash(1))
            assert_equal(h["poscertified"], True)
            assert "posfinal" not in h

    def wait_final(self, height, timeout=60):
        def final(node):
            try:
                return node.getblockheader(node.getblockhash(height))["posfinal"]
            except JSONRPCException as e:
                # Not reached yet, or dropped between two calls.
                if e.error["code"] != -8:
                    raise
                return False

        self.wait_until(lambda: all(final(n) for n in self.members), timeout=timeout)
        assert_equal(len({n.getblockhash(height) for n in self.members}), 1)

    @staticmethod
    def archived(node, height, tag):
        coinbase = node.getblock(node.getblockhash(height), 2)["tx"][0]
        return any(tag in bytes.fromhex(o["scriptPubKey"]["hex"]) for o in coinbase["vout"])

    def shutdown(self):
        try:
            return super().shutdown()
        finally:
            if hasattr(self, "gate"):
                self.gate.close()
