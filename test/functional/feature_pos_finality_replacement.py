#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""An activated committee replaces a finalized two-block suffix after a Bitcoin reorg."""

from test_framework.pos_finality import FinalityNetwork
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class Replacement(FinalityNetwork, BitcoinTestFramework):
    def set_test_params(self):
        self.configure(4)
        self.stakers = self.stakers[:4]

    def args(self, i):
        return super().args(i) + ["-posblockspacing=6", "-checkblockindex=1", "-debug=validation"]

    def run_test(self):
        self.produce()
        self.wait_until(lambda: all(n.getblockcount() >= 4 for n in self.members))
        self.advance(1)
        orphan = self.parent.getbestblockhash()
        for h in range(2, 7):
            self.wait_final(h)
        first = self.members[0]
        base = first.getblockhash(4)
        old = {h: first.getblockhash(h) for h in (5, 6)}
        for block in old.values():
            assert_equal(first.getblockheader(block)["anchorhash"], orphan)
        self.log.info("Replacing the Bitcoin anchor of finalized heights 5 and 6")
        self.parent.invalidateblock(orphan)
        self.advance(4)
        self.wait_until(lambda: all(n.getbestblockhash() == base for n in self.members), timeout=20)
        for node in self.members:
            for block in old.values():
                status = node.getblockheader(block)
                assert_equal(status["anchorstatus"], "replaced")
                assert not status["posfinal"]
        self.log.info("All members rolled back to height 4")
        for height in old:
            # Allow for later ordinary rounds and the conflict revote,
            # while keeping the deadline below the escape threshold.
            self.wait_final(height, timeout=180)
            for node in self.members:
                block = node.getblockhash(height)
                assert block != old[height]
                status = node.getblockheader(block)
                assert_equal(status["finalityepoch"], 0)
                assert_equal(status["anchorstatus"], "standing")
                assert status["posfinal"]
                assert not status["finalityconflict"]
            self.log.info("Finalized replacement at height %d without an escape", height)


if __name__ == "__main__":
    Replacement().main()
