#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Safe staggered reset without equivocation conviction when an anchor is replaced.

Reproduces the staggered below-quorum lost-anchor reset (both -posdebugroundskewms
and -posdebugsigndelayms): Member 1 finishes its below-quorum wait first, finds
its assembled block refused (`anchor-stale`), resets the height, and proposes on
Bitcoin's new branch while Member 2 is still behind in the old collection.

Member 2 must recognize that the existing candidate's anchor is stale rather than
convicting Member 1 of equivocation, reset into the new collection, and sign the
new branch's block — with 0 exclusions, 0 double-signatures on one Bitcoin
history, both online signatures on the rebuilt block, and fast convergence.
"""

import http.client
import http.server
import itertools
import json
import os
import re
import shutil
import threading
import time

from test_framework.address import byte_to_base58
from test_framework.key import ECKey
from test_framework.p2p import MESSAGEMAP, P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, get_auth_cookie, get_datadir_path, p2p_port, rpc_port


def _raw_pos_msg(name):
    class Raw:
        msgtype = name.encode()

        def __init__(self, payload=b""):
            self.payload = payload

        def deserialize(self, f):
            self.payload = f.read()

        def serialize(self):
            return self.payload

    return Raw


_RAW_POS = {m: _raw_pos_msg(m) for m in ("posproposal", "poscmpctprop", "getposprop", "posshare", "poscert", "getposcert")}
for _m, _cls in _RAW_POS.items():
    MESSAGEMAP[_m.encode()] = _cls


class ProposalTap(P2PInterface):
    def __init__(self, forward_to=None):
        super().__init__()
        self.forward_to = forward_to

    def on_posproposal(self, message):
        if self.forward_to is not None:
            self.forward_to.send_message(_RAW_POS["posproposal"](message.payload))


for _m in ("poscmpctprop", "getposprop", "posshare", "poscert", "getposcert"):
    setattr(ProposalTap, "on_" + _m, lambda self, message: None)


class ParentGate:
    def __init__(self, port, upstream_port):
        gate = self
        self.shut = False

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                try:
                    req = json.loads(body)
                except ValueError:
                    req = None
                calls = req if isinstance(req, list) else [req]
                methods = {c.get("method", "") for c in calls if isinstance(c, dict)}
                if gate.shut and methods & {"getblockheader", "getblock"}:
                    self.close_connection = True
                    return
                c = http.client.HTTPConnection("127.0.0.1", upstream_port, timeout=30)
                c.request(
                    "POST",
                    self.path,
                    body,
                    {k: v for k, v in self.headers.items() if k.lower() in ("authorization", "content-type")},
                )
                r = c.getresponse()
                data = r.read()
                self.send_response(r.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
                c.close()

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

PARENT_BLOCK_SECONDS = 600
CAP = 6
ROUND_MS = 2600
WINDOW_MS = 650
SPACING_S = 10


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    return byte_to_base58(k.get_bytes() + b"\x01", 239), k.get_pubkey().get_bytes().hex()


class PosStaggeredResetTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 7
        self.stakers = [make_staker() for _ in range(6)]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def base(self, i):
        return [
            f"-port={p2p_port(i)}",
            f"-rpcport={rpc_port(i)}",
            "-validatepegin=0",
            "-anyonecanspendaremine=1",
            "-signblockscript=51",
            "-con_pos=1",
            "-posvrf=1",
            "-posbls=1",
            "-pospubliccommittee=1",
            f"-poscommitteesize={CAP}",
            "-posslotinterval=1",
            f"-posblockspacing={SPACING_S}",
            "-posblockspacingheight=1",
            f"-poswindowms={WINDOW_MS}",
            f"-posroundms={ROUND_MS}",
            "-posexpraceheight=1",
            "-con_max_block_sig_size=8000",
            "-con_blocksubsidy=0",
            "-initialfreecoins=1000000000000",
            "-con_connect_genesis_outputs=1",
            "-par=1",
            "-con_bitcoin_anchor=1",
            "-validateanchor=1",
            "-anchorpollinterval=1",
            "-anchorminconf=1",
            "-mainchainrpchost=127.0.0.1",
            f"-mainchainrpcport={rpc_port(0)}",
            f"-mainchainrpcuser={self.rpc_u}",
            f"-mainchainrpcpassword={self.rpc_p}",
            f"-parentgenesisblockhash={self.parentgenesis}",
            "-debug=validation",
        ]

    def member_args(self, i, extra=()):
        return self.base(i) + self.specs + [
            "-posproducer=1",
            f"-posproducerkey={self.stakers[i - 1][0]}",
        ] + list(extra)

    def setup_network(self, split=False):
        self.nodes = []
        chain = "elementsregtest"
        self.add_nodes(
            1,
            [[
                f"-port={p2p_port(0)}",
                f"-rpcport={rpc_port(0)}",
                "-validatepegin=0",
                "-initialfreecoins=0",
                "-con_blocksubsidy=5000000000",
                "-anyonecanspendaremine=1",
                "-signblockscript=51",
            ]],
            chain=[chain],
        )
        self.start_node(0)
        self.parentgenesis = self.nodes[0].getblockhash(0)
        self.parent_time = self.nodes[0].getblockheader(self.parentgenesis)["time"]
        self.rpc_u, self.rpc_p = get_auth_cookie(get_datadir_path(self.options.tmpdir, 0), chain)
        self.nodes[0].createwallet(wallet_name="w", descriptors=True)
        self.parent_addr = self.nodes[0].getnewaddress()
        self.mine_parent(12)

        members = range(1, 7)
        self.add_nodes(6, [self.base(i) for i in members], chain=[chain] * 6)
        self.start_node(1, extra_args=self.base(1) + [f"-staker={pub}:1" for _, pub in self.stakers])
        self.specs = [
            f"-staker={pub}:1{self.nodes[1].getblsregistration(wif)['spec']}"
            for wif, pub in self.stakers
        ]
        self.stop_node(1)
        shutil.rmtree(os.path.join(self.nodes[1].datadir, chain))
        for i in members:
            self.start_node(i, extra_args=self.member_args(i))
        for a, b in itertools.combinations(members, 2):
            self.connect_nodes(a, b)

    def mine_parent(self, n):
        for _ in range(n):
            self.parent_time += PARENT_BLOCK_SECONDS
            self.nodes[0].setmocktime(self.parent_time)
            self.generatetoaddress(self.nodes[0], 1, self.parent_addr, sync_fun=self.no_op)

    def log_since(self, i, offset):
        with open(self.nodes[i].debug_log_path, encoding="utf-8", errors="replace") as fh:
            fh.seek(offset)
            return fh.read()

    def on_one_history(self, a, b):
        parent = self.nodes[0]
        (lo_h, lo), (hi_h, hi) = sorted((a, b))
        while hi_h > lo_h:
            hi = parent.getblockheader(hi)["previousblockhash"]
            hi_h -= 1
        return hi == lo

    def run_stagger_case(self, label, extra_arg_2, stagger_ms):
        parent = self.nodes[0]
        m1, m2 = self.nodes[1], self.nodes[2]
        self.log.info("Case %s: restarting member 2 with %s", label, extra_arg_2)
        self.restart_node(2, extra_args=self.member_args(2, [extra_arg_2]))
        self.connect_nodes(1, 2)
        self.sync_blocks([m1, m2], timeout=60)

        h0 = m1.getblockcount()
        H = h0 + 1
        self.mine_parent(3)
        a_hash = parent.getbestblockhash()
        a_height = parent.getblockcount()
        time.sleep(1.5)  # past anchor poll so proposals at H anchor on A

        marks = {1: os.path.getsize(m1.debug_log_path), 2: os.path.getsize(m2.debug_log_path)}
        proposed_re = re.compile(r"PoS gossip: proposing block ([0-9a-f]{64}) at height %d " % H)
        signed_re = re.compile(r"PoS gossip: signed ([0-9a-f]{64}) at height %d \(round" % H)

        def m1_signed_fresh():
            fresh = set(proposed_re.findall(self.log_since(1, marks[1]))) | set(
                proposed_re.findall(self.log_since(2, marks[2]))
            )
            return [b for b in signed_re.findall(self.log_since(1, marks[1])) if b in fresh]

        collection_s = (WINDOW_MS + CAP * ROUND_MS) / 1000.0
        self.wait_until(lambda: len(m1_signed_fresh()) > 0, timeout=SPACING_S + collection_s + 30)
        # Wait past Member 2's stagger so both members have signed on A, while Member 1's round is still open.
        time.sleep(stagger_ms / 1000.0 + 0.08)

        parent.invalidateblock(a_hash)
        self.mine_parent(2)
        parent.reconsiderblock(a_hash)
        t_rep = time.monotonic()

        self.wait_until(
            lambda: m1.getblockcount() >= H
            and m2.getblockcount() >= H
            and m1.getblockhash(H) == m2.getblockhash(H)
            and m1.getblock(m1.getblockhash(H))["anchorhash"] != a_hash,
            timeout=collection_s + 30,
        )
        took = time.monotonic() - t_rep
        y = m1.getblockhash(H)
        hdr = m1.getblockheader(y)
        self.log.info(
            "Case %s converged at height %d on %s in %.2f s (%d sigs)",
            label,
            H,
            y[:12],
            took,
            hdr["poscountersigs"],
        )

        for i in (1, 2):
            txt = self.log_since(i, marks[i])
            exclusions = [
                ln for ln in txt.splitlines() if "equivocated at height" in ln or "excluding its leader" in ln
            ]
            assert not exclusions, f"Case {label}: member {i} excluded an honest resetting leader: {exclusions}"

        assert_equal(hdr["poscountersigs"], 2)
        assert took < collection_s * 0.75, f"Case {label}: took {took:.1f}s (collection {collection_s:.1f}s)"

        # Verify R1 in both members' signing records: no two signatures at H on one Bitcoin history.
        for i in (1, 2):
            entries = [
                e
                for e in self.nodes[i].getsigningrecord()["entries"]
                if e["height"] == H and e["kind"] in ("share", "leader", "recertify", "partial")
            ]
            by_hash = {e["hash"]: (e["anchorheight"], e["anchorhash"]) for e in entries}
            for (_, a1), (_, a2) in itertools.combinations(by_hash.items(), 2):
                assert not self.on_one_history(a1, a2), (
                    f"R1 VIOLATED on member {i} at height {H}: signed two blocks on one history ({a1}, {a2})"
                )

    def run_empty_after_exclusion_case(self):
        """When a member's own proposal fails transiently (`anchor-unverifiable`) and it then
        drops/excludes the sole candidate in m_candidates, the empty collection must still run out
        and call RestartCollection rather than leaving the height deadlocked."""
        m1, m2 = self.nodes[1], self.nodes[2]
        self.sync_blocks([m1, m2], timeout=60)
        h = m1.getblockcount() + 1
        self.stop_node(1)
        self.stop_node(2)
        self.mine_parent(2)

        gate = ParentGate(rpc_port(9), rpc_port(0))
        gate.shut = True
        try:
            m1_args = [a for a in self.member_args(1) if not a.startswith("-mainchainrpcport=")] + [
                f"-mainchainrpcport={rpc_port(9)}"
            ]
            self.start_node(1, extra_args=m1_args)
            pos1 = os.path.getsize(m1.debug_log_path)
            to_m1 = m1.add_p2p_connection(ProposalTap())
            self.wait_until(
                lambda: "failed to build a proposal" in self.log_since(1, pos1),
                timeout=SPACING_S + 20,
            )

            self.start_node(2, extra_args=self.member_args(2, ["-posbyzantineequivocate=1"]))
            from_m2 = m2.add_p2p_connection(ProposalTap(forward_to=to_m1))
            self.connect_nodes(1, 2)
            self.wait_until(
                lambda: f"equivocated at height {h} — excluding it" in self.log_since(1, pos1),
                timeout=SPACING_S + 20,
            )
            from_m2.peer_disconnect()
            to_m1.peer_disconnect()

            self.restart_node(2, extra_args=self.member_args(2))
            pos1_after = os.path.getsize(m1.debug_log_path)
            gate.shut = False
            self.connect_nodes(1, 2)

            collection_s = (WINDOW_MS + CAP * ROUND_MS) / 1000.0
            signed_re = re.compile(rf"PoS gossip: signed ([0-9a-f]{{64}}) at height {h}\b")
            self.wait_until(
                lambda: signed_re.search(self.log_since(1, pos1_after)) is not None,
                timeout=collection_s + SPACING_S + 10,
            )
            self.log.info("Case empty_after_exclusion recovered and signed at height %d", h)
        finally:
            gate.close()

    def run_test(self):
        m1 = self.nodes[1]
        self.wait_until(
            lambda: m1.getblockcount() >= 2 and m1.getblockheader(m1.getbestblockhash())["poscertified"],
            timeout=120,
        )
        for i in (3, 4, 5, 6):
            self.nodes[i].stop_node(wait_until_stopped=False)
        for i in (3, 4, 5, 6):
            self.nodes[i].wait_until_stopped()

        # 50% round-clock skew
        self.run_stagger_case("skew_50pct", f"-posdebugroundskewms={-(ROUND_MS // 2)}", ROUND_MS // 2)
        # 50% sign delay
        self.run_stagger_case("sign_50pct", f"-posdebugsigndelayms={ROUND_MS // 2}", ROUND_MS // 2)
        # Empty-candidate collection exhaustion after excluding sole candidate
        self.run_empty_after_exclusion_case()


if __name__ == "__main__":
    PosStaggeredResetTest().main()
