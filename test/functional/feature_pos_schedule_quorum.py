#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""getposschedule reports the quorum block validation requires.

Seven stakers of weight 1 under the public committee: a block needs five
countersignatures (PosPublicQuorum adds one at an odd size), not the plain
majority of four. The RPC must say five, on the node that counts members
(hardening height far away) and on the node that counts seats (from block 1),
and a certificate of four must be refused where one of five is accepted.
"""

import os
import shutil
import time

from test_framework.address import byte_to_base58
from test_framework.authproxy import JSONRPCException
from test_framework.key import ECKey
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

COUNT = 7
QUORUM = 5


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    return byte_to_base58(k.get_bytes() + b'\x01', 239), k.get_pubkey().get_bytes().hex()


class PosScheduleQuorumTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2  # 0: seats from block 1; 1: members throughout
        self.setup_clean_chain = True
        self.stakers = [make_staker() for _ in range(COUNT)]
        self.common = [
            "-con_pos=1", "-posvrf=1", "-posbls=1", "-pospubliccommittee=1", "-poscommitteesize=%d" % COUNT,
            "-posslotinterval=1", "-con_max_block_sig_size=8000", "-posminstake=0",
            "-signblockscript=51", "-con_blocksubsidy=0", "-initialfreecoins=1000000000000",
            "-con_connect_genesis_outputs=1", "-anyonecanspendaremine=1", "-validatepegin=0",
            "-acceptnonstdtxn=1", "-par=1",
        ]

    def setup_network(self):
        self.add_nodes(self.num_nodes, [list(self.common) for _ in range(self.num_nodes)])
        self.start_node(0, extra_args=self.common + ["-staker=%s:1" % pub for _, pub in self.stakers])
        specs = ["-staker=%s:1%s" % (pub, self.nodes[0].getblsregistration(wif)["spec"])
                 for wif, pub in self.stakers]
        self.stop_node(0)
        shutil.rmtree(os.path.join(self.nodes[0].datadir, self.chain))
        self.start_node(0, extra_args=self.common + specs + ["-poshardeningheight=1"])
        self.start_node(1, extra_args=self.common + specs + ["-poshardeningheight=1000000"])

    def produce(self, node, group):
        last = None
        for _ in range(20):
            for leader in group:
                try:
                    return node.generateposblock(leader, [w for w in group if w != leader])
                except JSONRPCException as e:
                    last = e.error["message"]
            time.sleep(0.5)
        return last

    def run_test(self):
        wifs = [w for w, _ in self.stakers]
        for node in self.nodes:
            sched = node.getposschedule()
            assert_equal(len(sched["committee"]), COUNT)
            assert_equal(sched["quorum"], QUORUM)

        self.log.info("Four signers are refused, as the RPC's quorum says")
        res = self.produce(self.nodes[0], wifs[:QUORUM - 1])
        assert not isinstance(res, dict), res
        assert_equal(self.nodes[0].getblockcount(), 0)

        self.log.info("Five signers certify")
        res = self.produce(self.nodes[0], wifs[:QUORUM])
        assert isinstance(res, dict), res
        assert_equal(res["countersignatures"], QUORUM)


if __name__ == '__main__':
    PosScheduleQuorumTest().main()
