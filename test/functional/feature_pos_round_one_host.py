#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""One host, one key, with no peer: rounds from the first block.

A fresh chain starts on one node. One staker under a public BLS committee
capped at four seats holds the committee's only seat, and so the quorum, by
itself: from the round-certificate height
(2: height 1's parent is the genesis, whose stamp puts its clock in a capped
round) it proposes with no peer, prevotes, precommits and assembles its own
quorum form, as it certified alone below the height before.
"""

import os
import shutil

from test_framework.address import byte_to_base58
from test_framework.key import ECKey
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    return byte_to_base58(k.get_bytes() + b'\x01', 239), k.get_pubkey().get_bytes().hex()


class PosRoundOneHostTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.staker = make_staker()
        self.common = [
            "-con_pos=1", "-posvrf=1", "-posbls=1", "-pospubliccommittee=1", "-poscommitteesize=4",
            "-posslotinterval=1", "-posblockspacing=2", "-posblockspacingheight=1", "-con_max_block_sig_size=8000",
            "-signblockscript=51", "-con_blocksubsidy=0", "-initialfreecoins=1000000000000",
            "-con_connect_genesis_outputs=1", "-anyonecanspendaremine=1", "-validatepegin=0",
            "-acceptnonstdtxn=1", "-par=1",
        ]

    def setup_network(self):
        self.add_nodes(1, [list(self.common)])
        wif, pub = self.staker
        self.start_node(0, extra_args=self.common + ["-staker=%s:1" % pub])
        spec = "-staker=%s:1%s" % (pub, self.nodes[0].getblsregistration(wif)["spec"])
        self.stop_node(0)
        shutil.rmtree(os.path.join(self.nodes[0].datadir, self.chain))
        self.start_node(0, extra_args=self.common + [spec, "-con_pos_round_certs_height=2", "-posproducer", "-posproducerkey=%s" % wif])

    def run_test(self):
        node = self.nodes[0]
        self.wait_until(lambda: node.getblockcount() >= 11, timeout=300)
        for height in range(2, 12):
            h = node.getblockheader(node.getblockhash(height))
            assert h["poscertified"], (height, h)
            witness = node.getblock(h["hash"])["signblock_witness_asm"].split()
            assert_equal(len(witness), 5)
        self.log.info("Ten heights certified in rounds by one host alone")


if __name__ == '__main__':
    PosRoundOneHostTest().main()
