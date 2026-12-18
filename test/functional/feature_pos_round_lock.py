#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The lock across rounds on real nodes (§7): a polka without a certificate.

node0 is the parent ("Bitcoin") chain; four producers, one committee key each
(quorum three), with the round-certificate height N. Member 4 is down. At the
next height members 1, 2 and 3 prevote one block X; member 3 is killed the
moment its prevote is recorded, before its precommit. Members 1 and 2 hold Q
prevotes for X, precommit it, and are locked on it: two precommits, no
certificate, and the height stalls. Member 4 comes back, fresh. Pass: the
height is quorum-certified with X, the block the two locked members
precommitted; neither of them prevoted or precommitted another block there.
A run in which member 3's precommit got out (X certified at once) or its
prevote did not (no polka) is tried again at the next height.
"""

import os
import shutil
import time

from test_framework.address import byte_to_base58
from test_framework.key import ECKey
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, get_auth_cookie, get_datadir_path, p2p_port, rpc_port

N = 3
COMMITTEE = 4
PARENT_BLOCK_SECONDS = 600
PARENT_WARMUP_BLOCKS = 12


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    return byte_to_base58(k.get_bytes() + b'\x01', 239), k.get_pubkey().get_bytes().hex()


class PosRoundLockTest(BitcoinTestFramework):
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
            "-con_pos_round_certs_height=%d" % N,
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

    def witness(self, node, height):
        return node.getblock(node.getblockhash(height))["signblock_witness_asm"].split()

    def sigkill(self, i):
        n = self.nodes[i]
        n.process.kill()
        n.process.wait()
        n.running = False
        n.process = None
        n.rpc_connected = False
        n.rpc = None

    def start_member(self, i, peers):
        self.start_node(i, extra_args=self.producer_args(i, ["-posproducer", "-posproducerkey=%s" % self.stakers[i - 1][0]]))
        for j in peers:
            self.connect_nodes(i, j)

    def votes(self, i, kind, height, parent):
        return [e for e in self.nodes[i].getsigningrecord()["entries"]
                if e["kind"] == kind and e["height"] == height and e["parent"] == parent]

    def run_test(self):
        self.log.info("All four up: rounds certify past N")
        self.wait_until(lambda: all(n.getblockcount() >= N + 2 for n in self.nodes[1:]), timeout=300)
        self.stop_node(4)
        for attempt in range(8):
            tip = self.nodes[1].getblockcount()
            self.wait_until(lambda: all(self.nodes[i].getblockcount() == tip for i in (1, 2, 3)), timeout=120)
            h = tip + 1
            p = self.nodes[1].getbestblockhash()
            deadline = time.time() + 120
            while not self.votes(3, "prevote", h, p):
                assert time.time() < deadline, "member 3 never prevoted at %d" % h
                time.sleep(0.02)
            self.sigkill(3)
            time.sleep(8)
            locked = [self.votes(i, "precommit", h, p) for i in (1, 2)]
            certified = self.nodes[1].getblockcount() >= h
            if certified or not all(locked):
                self.log.info("  attempt %d at height %d: %s; again" % (attempt, h, "certified at once" if certified else "no polka"))
                self.start_member(3, (1, 2))
                self.wait_until(lambda: all(self.nodes[i].getblockcount() > tip for i in (1, 2, 3)), timeout=300)
                continue
            xs = {e["hash"] for v in locked for e in v}
            assert len(xs) == 1, xs
            x = xs.pop()
            self.log.info("Height %d: members 1 and 2 precommitted %s in round %s with no certificate; member 4 comes back"
                          % (h, x[:16], sorted({e["round"] for v in locked for e in v})))
            self.start_member(4, (1, 2))
            self.wait_until(lambda: all(self.nodes[i].getblockcount() >= h for i in (1, 2, 4)), timeout=600)
            got = self.nodes[1].getblockhash(h)
            assert_equal(got, x)
            header = self.nodes[1].getblockheader(got)
            assert header["poscertified"], header
            assert self.witness(self.nodes[1], h)[1] != "86"
            for i in (1, 2):
                other = {e["hash"] for kind in ("prevote", "precommit") for e in self.votes(i, kind, h, p)} - {x}
                assert_equal(other, set())
            for i in (2, 4):
                assert_equal(self.nodes[i].getblockhash(h), x)
            self.log.info("Height %d quorum-certified with %s, the locked block; members 1 and 2 voted for nothing else there" % (h, x[:16]))
            return
        raise AssertionError("the case was not reached")


if __name__ == '__main__':
    PosRoundLockTest().main()
