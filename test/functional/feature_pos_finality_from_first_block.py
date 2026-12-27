#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""Explicit finality in force from block 1, as on the Sequentia mainnet.

The genesis block carries no certificate, so nothing before the first block can
prove it. With one member the committee is the founder alone, which is how
mainnet starts. Every block from 1 on must become final, and a restart, a
reindex and a fresh node must reach the same final chain.
"""

from test_framework.pos_finality import FinalityNetwork
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class FromFirstBlock(FinalityNetwork, BitcoinTestFramework):
    cold = True

    def add_options(self, parser):
        parser.add_argument("--members", type=int, default=1, help="stakers in the committee")

    def set_test_params(self):
        # The last node starts later, on a chain that is already final.
        self.configure(3)

    def setup_network(self):
        self.stakers = self.stakers[:self.options.members]
        super().setup_network()

    def args(self, i):
        return super().args(i) + ["-con_pos_finality_height=1"]

    def run_test(self):
        a, b = self.members
        assert_equal(a.getblockcount(), 0)
        self.wait_walks()
        for i, node in enumerate(self.members):
            keys = [key for j, (key, _) in enumerate(self.stakers) if j % 2 == i]
            if keys:
                assert node.startposproducer(keys)["producing"]
        self.log.info("Every block from the first becomes final")
        # The rounds of the first block count from the time of the genesis block,
        # years ago here, so they already have their greatest length.
        self.wait_final(1, timeout=300)
        self.wait_final(4)
        for h in range(1, 5):
            header = a.getblockheader(a.getblockhash(h))
            # The legacy certificate flag has no part in it.
            assert_equal(header["poscertified"], False)
            assert_equal(header["finalityepoch"], 0)
            assert_equal(header["posfinal"], True)
        assert "posfinal" not in a.getblockheader(a.getblockhash(0))
        assert_equal(a.getposfinality()["finalityconflict"], False)

        self.log.info("A fresh node syncs the final chain")
        self.members = self.nodes[1:4]
        self.start_node(3, extra_args=self.args(3))
        self.mesh()
        self.wait_final(4)

        self.log.info("A restart and a reindex keep it")
        held = [b.getblockhash(h) for h in range(0, 5)]
        for extra in ([], ["-reindex"]):
            self.restart_node(2, extra_args=self.args(2) + extra)
            self.wait_until(lambda: b.getblockcount() >= 4)
            self.mesh()
            self.wait_final(4)
            assert_equal([b.getblockhash(h) for h in range(0, 5)], held)
        self.wait_final(a.getblockcount() + 1)


if __name__ == "__main__":
    FromFirstBlock().main()
