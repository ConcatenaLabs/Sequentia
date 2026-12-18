#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A connection with no address earns standing on itself (G7, RV130 q5b).

Every inbound onion peer arrives from 127.0.0.1, which carries no address key,
and so do these test peers. Four producers, one committee key each, on an
anchored chain with the round-certificate height N; node 4 is cut off from the
committee just after a block, and three members' prevotes for the next height
are recorded on node 1. On node 4: a hundred local strangers connect, then L,
then M. L sends one valid prevote, which earns its connection standing. Each
stranger then sends one forged vote, spending the strangers' half of the
verification budget. L's next valid vote is still verified and filed, and L
stays; M, a local peer with no standing, sending another valid vote, is cut.

Then (KR188 H8) a second local peer L2 earns standing with a valid precommit,
is demoted by a forged vote, and files another valid precommit: a demoted
connection earns nothing again until it disconnects, so when strangers spend
their half once more, L2's next valid vote is cut like any stranger's.
"""

import hashlib
import os
import shutil
import time

from test_framework.address import byte_to_base58
from test_framework.key import ECKey
from test_framework.p2p import MESSAGEMAP, P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import get_auth_cookie, get_datadir_path, p2p_port, rpc_port

N = 3
COMMITTEE = 4
PARENT_BLOCK_SECONDS = 600
PARENT_WARMUP_BLOCKS = 12
POS_MESSAGES = ["posproposal", "poscmpctprop", "getposprop", "posshare", "poscert", "getposcert", "posprevote",
                "posprecommit", "posnominate", "posvalvesig", "getposround", "posround", "getposmsgs"]


def raw_message(name):
    """A PoS message carried as its raw payload."""
    class Raw:
        msgtype = name.encode()

        def __init__(self, payload=b""):
            self.payload = payload

        def deserialize(self, f):
            self.payload = f.read()

        def serialize(self):
            return self.payload

        def __repr__(self):
            return "msg_%s(%d bytes)" % (name, len(self.payload))
    return Raw


RAW = {name: raw_message(name) for name in POS_MESSAGES}
for _name, _cls in RAW.items():
    MESSAGEMAP[_name.encode()] = _cls
# Blocks reach these peers too, in a form the test framework does not parse;
# the test needs none of them, so they are carried unread.
for _name in ("block", "cmpctblock", "headers", "blocktxn"):
    MESSAGEMAP[_name.encode()] = raw_message(_name)


class PosRelay(P2PInterface):
    """Keeps every PoS payload of each kind; asked for a body (getposprop), answers with `answer` if set;
    asked for a round's messages (getposround), answers that it holds none."""
    def __init__(self):
        super().__init__()
        self.got = {}
        self.answer = None


def _keep(name):
    def on(self, message):
        self.got.setdefault(name, []).append(message.payload)
        if name == "getposprop" and self.answer is not None:
            self.send_message(RAW["posproposal"](self.answer))
        if name == "getposround":
            # An empty inventory: a peer that never answers a query is dropped
            # when the query times out.
            self.send_message(RAW["posround"](message.payload + b"\x00"))
    return on


for _name in POS_MESSAGES:
    setattr(PosRelay, "on_" + _name, _keep(_name))


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    return byte_to_base58(k.get_bytes() + b'\x01', 239), k.get_pubkey().get_bytes().hex()


class PosRoundLocalStandingTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1 + COMMITTEE
        self.stakers = [make_staker() for _ in range(COMMITTEE)]

    def producer_args(self, i, extra=()):
        return [
            "-port=%d" % p2p_port(i), "-rpcport=%d" % rpc_port(i),
            "-validatepegin=0", "-anyonecanspendaremine=1", "-signblockscript=51",
            "-con_pos=1", "-posvrf=1", "-posbls=1", "-pospubliccommittee=1", "-poscommitteesize=%d" % COMMITTEE,
            "-posslotinterval=1", "-posblockspacing=5", "-posblockspacingheight=1", "-con_max_block_sig_size=8000",
            "-con_blocksubsidy=0", "-initialfreecoins=1000000000000", "-con_connect_genesis_outputs=1",
            "-acceptnonstdtxn=1", "-par=1",
            "-con_bitcoin_anchor=1", "-validateanchor=1", "-anchorpollinterval=1", "-anchorminconf=1",
            "-mainchainrpchost=127.0.0.1", "-mainchainrpcport=%d" % rpc_port(0),
            "-mainchainrpcuser=%s" % self.rpc_u, "-mainchainrpcpassword=%s" % self.rpc_p,
            "-parentgenesisblockhash=%s" % self.parentgenesis, "-debug=validation",
            "-con_pos_round_certs_height=%d" % N, "-debug=net",
        ] + list(extra) + getattr(self, "specs", [])

    def setup_network(self, split=False):
        self.nodes = []
        chain = "elementsregtest"
        parent_args = ["-port=%d" % p2p_port(0), "-rpcport=%d" % rpc_port(0), "-validatepegin=0", "-initialfreecoins=0",
                       "-con_blocksubsidy=5000000000", "-anyonecanspendaremine=1", "-signblockscript=51"]
        self.add_nodes(1, [parent_args], chain=[chain])
        self.start_node(0)
        self.parentgenesis = self.nodes[0].getblockhash(0)
        self.parent_time = self.nodes[0].getblockheader(self.parentgenesis)['time']
        self.rpc_u, self.rpc_p = get_auth_cookie(get_datadir_path(self.options.tmpdir, 0), chain)
        self.nodes[0].createwallet(wallet_name="w", descriptors=True)
        self.advance_parent(PARENT_WARMUP_BLOCKS)
        self.add_nodes(COMMITTEE, [self.producer_args(i) for i in range(1, 1 + COMMITTEE)], chain=[chain] * COMMITTEE)
        self.start_node(1, extra_args=self.producer_args(1, ["-staker=%s:1" % pub for _, pub in self.stakers]))
        self.specs = ["-staker=%s:1%s" % (pub, self.nodes[1].getblsregistration(wif)["spec"]) for wif, pub in self.stakers]
        self.stop_node(1)
        shutil.rmtree(os.path.join(self.nodes[1].datadir, chain))
        for i in range(1, 1 + COMMITTEE):
            self.start_node(i, extra_args=self.producer_args(i, ["-posproducer", "-posproducerkey=%s" % self.stakers[i - 1][0]]))
        for a in range(1, 1 + COMMITTEE):
            for b in range(a + 1, 1 + COMMITTEE):
                self.connect_nodes(a, b)

    def advance_parent(self, blocks):
        parent = self.nodes[0]
        addr = parent.getnewaddress()
        for _ in range(blocks):
            self.parent_time += PARENT_BLOCK_SECONDS
            parent.setmocktime(self.parent_time)
            self.generatetoaddress(parent, 1, addr, sync_fun=self.no_op)

    def log_lines(self, i):
        with open(self.nodes[i].debug_log_path, encoding="utf-8") as f:
            return f.read().splitlines()

    def log_lines(self, i):
        with open(self.nodes[i].debug_log_path, encoding="utf-8") as f:
            return f.read().splitlines()

    def run_test(self):
        self.log.info("All four up: rounds certify past N")
        self.wait_until(lambda: all(n.getblockcount() >= N + 2 for n in self.nodes[1:]), timeout=300)
        relay_in = self.nodes[1].add_p2p_connection(PosRelay())
        h0 = self.nodes[4].getblockcount()
        self.wait_until(lambda: self.nodes[4].getblockcount() > h0, timeout=120)
        for j in (1, 2, 3):
            self.disconnect_nodes(j, 4)
        h = self.nodes[4].getblockcount()
        parent = bytes.fromhex(self.nodes[4].getbestblockhash())[::-1]

        def votes(kind):
            out = {}
            for p in relay_in.got.get(kind, []):
                if int.from_bytes(p[0:4], "little") == h + 1 and p[4:36] == parent:
                    out.setdefault(p[72:74], p)  # one per member
            return list(out.values())
        self.wait_until(lambda: len(votes("posprevote")) >= 3 and len(votes("posprecommit")) >= 3, timeout=120)
        v1, v2, v3 = votes("posprevote")[:3]
        c1, c2, c3 = votes("posprecommit")[:3]
        self.log.info("Node 4 cut off at height %d; three members' prevotes and precommits for height %d recorded" % (h, h + 1))
        # Votes more than a round behind node 4's clock are dropped unread, so
        # everything below happens within its first rounds at h + 1.
        strangers = [self.nodes[4].add_p2p_connection(PosRelay()) for _ in range(100)]
        L = self.nodes[4].add_p2p_connection(PosRelay())
        M = self.nodes[4].add_p2p_connection(PosRelay())
        L2 = self.nodes[4].add_p2p_connection(PosRelay())
        l_id, m_id, l2_id = sorted(p["id"] for p in self.nodes[4].getpeerinfo())[-3:]
        L.send_message(RAW["posprevote"](v1))
        L.sync_with_ping()
        # KR188 H8: L2 earns standing, is demoted by a bad signature, then files a valid vote again.
        L2.send_message(RAW["posprevote"](v2))
        L2.sync_with_ping()
        L2.send_message(RAW["posprecommit"](c1[:40] + hashlib.sha256(b"bad L2").digest() + c1[72:74] + c2[74:]))
        L2.sync_with_ping()
        L2.send_message(RAW["posprecommit"](c2))
        L2.sync_with_ping()
        logs = len(self.log_lines(4))
        self.log.info("L filed a valid prevote; L2 earned standing, was demoted and filed again; a hundred local strangers each send a forged vote")
        for k, st in enumerate(strangers):
            forged = v1[:40] + hashlib.sha256(b"forged %d" % k).digest() + v1[72:74] + v2[74:]
            st.send_message(RAW["posprevote"](forged))

        def failures():
            return [line for line in self.log_lines(4)[logs:] if "round vote with a bad signature from peer=" in line]
        # Once node 4 has verified and refused all hundred, inside one second,
        # the valid votes follow at once.
        deadline = time.time() + 30
        while len(failures()) < 100:
            assert time.time() < deadline, "the strangers' forged votes were not all refused"
            time.sleep(0.02)
        L.send_message(RAW["posprecommit"](c1))
        M.send_message(RAW["posprevote"](v3))
        L2.send_message(RAW["posprecommit"](c3))
        stamps = [line.split()[0] for line in failures()[:100]]
        self.log.info("The hundred failures were logged from %s to %s" % (stamps[0], stamps[-1]))
        M.wait_for_disconnect(timeout=30)
        L2.wait_for_disconnect(timeout=30)
        L.sync_with_ping()
        assert L.is_connected, "L was cut"
        new = self.log_lines(4)[logs:]
        cut = sum(1 for line in new if "round vote with a bad signature from peer=" in line)
        disconnecting = [line for line in new if "disconnecting" in line]
        assert not any("from peer=%d," % l_id in line for line in disconnecting), "L was disconnected"
        assert any("from peer=%d," % m_id in line for line in disconnecting), "M was not cut"
        assert any("from peer=%d," % l2_id in line for line in disconnecting), "L2 was not cut"
        self.log.info("Strangers cut or refused: %d; M (no standing) cut; L (standing on its connection) kept, its vote verified; "
                      "L2 (demoted, then valid again) cut with the strangers" % cut)

if __name__ == '__main__':
    PosRoundLocalStandingTest().main()
