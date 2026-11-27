#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A flood of forged votes from fresh connections stays bounded (§13; §18's owed run).

Four producers, one committee key each, on an anchored chain with the
round-certificate height N; node 4 is cut off from the committee just after a
block, and members' prevotes for the next height are recorded on node 1. A
peer L on node 4 files one of them, which earns its connection standing. Then,
for ten seconds, waves of 120 fresh connections each send a forged vote in one
burst, and each wave is opened again as it is cut. Pass: node 4's failed
verifications in the last second reach the strangers' share of the budget,
100, and never exceed it (the whole budget is 200); L's next valid vote, sent
in the middle of the flood, is verified and filed, and L stays; node 4 answers
its RPC throughout.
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


class PosRoundDosTest(BitcoinTestFramework):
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

        def prevotes():
            out = {}
            for p in relay_in.got.get("posprevote", []):
                if int.from_bytes(p[0:4], "little") == h + 1 and p[4:36] == parent:
                    out.setdefault(p[72:74], p)  # one per member
            return list(out.values())
        self.wait_until(lambda: len(prevotes()) >= 3, timeout=120)
        v1, v2, v3 = prevotes()[:3]
        self.log.info("Node 4 cut off at height %d; three members' prevotes for height %d recorded" % (h, h + 1))
        L = self.nodes[4].add_p2p_connection(PosRelay())
        L.send_message(RAW["posprevote"](v1))
        L.sync_with_ping()
        logs = len(self.log_lines(4))
        self.log.info("L filed a valid prevote; waves of forged votes from fresh connections for ten seconds")
        peak = 0
        sent = 0
        k = 0
        sent_v2 = False
        start = time.time()
        while time.time() - start < 10:
            # A wave: 120 fresh connections, every handshake done first, then
            # one forged vote from each in a single burst.
            wave = [self.nodes[4].add_p2p_connection(PosRelay(), wait_for_verack=False) for _ in range(120)]
            ready = []
            for peer in wave:
                try:
                    peer.wait_for_verack(timeout=10)
                    ready.append(peer)
                except AssertionError:
                    pass
            for peer in ready:
                forged = v1[:40] + hashlib.sha256(b"forged %d" % k).digest() + v1[72:74] + v2[74:]
                k += 1
                if peer.is_connected:
                    peer.send_message(RAW["posprevote"](forged))
                    sent += 1
            if not sent_v2 and time.time() - start > 5:
                L.send_message(RAW["posprevote"](v2))
                sent_v2 = True
            for _ in range(10):
                peak = max(peak, self.nodes[4].getposround()["held"]["failed_last_second"])
                time.sleep(0.03)
            for peer in wave:
                if peer.is_connected:
                    peer.peer_disconnect()
            for peer in wave:
                peer.wait_for_disconnect(timeout=10)
            self.nodes[4].p2ps = [q for q in self.nodes[4].p2ps if q is L or q is relay_in]
        L.sync_with_ping()
        assert L.is_connected, "L was cut"
        # Every flooding connection is a stranger: their share of the budget is 100 a second.
        assert peak <= 100, peak
        assert peak >= 90, "the flood never reached the strangers' share: %d" % peak
        filed = self.nodes[4].getposround()["rounds"]
        self.log.info("Forged votes sent: %d; the most failed verifications in any last second: %d; L kept" % (sent, peak))
        new_lines = self.log_lines(4)[logs:]
        cut = sum(1 for line in new_lines if "round vote with a bad signature from peer=" in line)
        self.log.info("Connections cut or refused: %d" % cut)
        # L's vote was verified: its block's prevote seats on node 4 include v2's member.
        blk = v2[40:72][::-1].hex()
        seats = [r["prevotes"].get(blk, 0) for r in filed if r["round"] == int.from_bytes(v2[36:40], "little")]
        # v1 (filed before the flood) counts too when it is for the same block.
        want = 1 + (v1[40:72] == v2[40:72] and v1[36:40] == v2[36:40])
        assert seats and seats[0] >= want, (blk, want, filed)
        self.log.info("L's vote, sent mid-flood, filed: %d seat(s) for %s" % (seats[0], blk[:16]))

if __name__ == '__main__':
    PosRoundDosTest().main()
