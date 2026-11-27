#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The round engine certifies a chain across separate hosts.

Four nodes each hold one committee key of a public BLS committee of four
(quorum 3), with the round-certificate height N scheduled. Below N they
certify as today (collections and shares); from N only the rounds can certify:
leaders propose at round 0, members prevote, precommit on a polka, and any node
holding Q seats' precommits of one round assembles the quorum form. The chain
must advance past N on every host, every block from N must be certified by
its quorum form (round, aggregate, bitfield, seats), and the hosts must agree.
"""

import os
import re
import shutil

from test_framework.address import byte_to_base58
from test_framework.key import ECKey
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

N = 3


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    return byte_to_base58(k.get_bytes() + b'\x01', 239), k.get_pubkey().get_bytes().hex()


class PosRoundEngineTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 4
        self.setup_clean_chain = True
        self.stakers = [make_staker() for _ in range(4)]
        self.common = [
            "-con_pos=1", "-posvrf=1", "-posbls=1", "-pospubliccommittee=1", "-poscommitteesize=4",
            "-posslotinterval=1", "-con_max_block_sig_size=8000",
            "-signblockscript=51", "-con_blocksubsidy=0", "-initialfreecoins=1000000000000",
            "-con_connect_genesis_outputs=1", "-anyonecanspendaremine=1", "-validatepegin=0",
            "-acceptnonstdtxn=1", "-par=1", "-debug=validation", "-posblockspacing=15", "-posblockspacingheight=1",
        ]

    def setup_network(self):
        self.add_nodes(self.num_nodes, [list(self.common) for _ in range(self.num_nodes)])
        # The stakers' BLS registrations, read from a node, then a fresh chain.
        self.start_node(0, extra_args=self.common + ["-staker=%s:1" % pub for _, pub in self.stakers])
        specs = ["-staker=%s:1%s" % (pub, self.nodes[0].getblsregistration(wif)["spec"]) for wif, pub in self.stakers]
        self.stop_node(0)
        shutil.rmtree(os.path.join(self.nodes[0].datadir, self.chain))
        for i in range(self.num_nodes):
            self.start_node(i, extra_args=self.common + specs + [
                "-con_pos_round_certs_height=%d" % N, "-posproducer", "-posproducerkey=%s" % self.stakers[i][0]])
        for a in range(self.num_nodes):
            for b in range(a + 1, self.num_nodes):
                self.connect_nodes(a, b)

    def run_test(self):
        self.log.info("Below N today's collections certify; from N the rounds do")
        target = N + 4
        self.wait_until(lambda: all(n.getblockcount() >= target for n in self.nodes), timeout=300)
        h = min(n.getblockcount() for n in self.nodes) - 1
        tip_hash = self.nodes[0].getblockhash(h)
        for n in self.nodes[1:]:
            assert_equal(n.getblockhash(h), tip_hash)
        for height in range(N, h + 1):
            block_hash = self.nodes[0].getblockhash(height)
            header = self.nodes[0].getblockheader(block_hash)
            assert header["poscertified"], (height, header)
            # The quorum form: five pushes, the second the round (never the escape marker 0x56).
            witness = self.nodes[0].getblock(block_hash)["signblock_witness_asm"].split()
            assert_equal(len(witness), 5)
            assert witness[1] != "86", witness
        self.log.info("Every block from N carries the quorum form; %d heights past N" % (h - N + 1))
        # With a spacing, every height certifies in round 0.
        rounds = {}
        for n in self.nodes:
            with open(os.path.join(n.datadir, self.chain, "debug.log"), encoding="utf-8") as f:
                for line in f:
                    m = re.search(r"certified block [0-9a-f]{64} at height (\d+) \(round (\d+),", line)
                    if m:
                        rounds.setdefault(int(m.group(1)), set()).add(int(m.group(2)))
        for height in range(N, h + 1):
            assert_equal(rounds.get(height), {0})

        self.log.info("getposround shows the engine at the next height")
        r = self.nodes[0].getposround()
        assert r["active"], r
        assert_equal(r["height"], self.nodes[0].getblockheader(r["parent"])["height"] + 1)
        assert r["step"] in ("before", "propose", "prevote", "precommit"), r
        assert_equal(len(r["rounds"]), r["round"] + 1)


if __name__ == '__main__':
    PosRoundEngineTest().main()
