#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""A Bitcoin reorganization undoes more final heights than the signing journal
keeps bodies for.

A stored proposal loses its transactions once it is more than 16 heights below
the final one. The committee must still
1. return to the original blocks, transactions included, when Bitcoin returns to
   the branch they are anchored to: they come from the block files;
2. finalize new blocks at the same heights when Bitcoin does not return.
"""

import os
import re

from test_framework.pos_finality import FinalityNetwork
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

BASE = 4      # the last height below the reorganization
BODY_DEPTH = 16


class DeepReorg(FinalityNetwork, BitcoinTestFramework):
    def set_test_params(self):
        self.configure(4)
        self.stakers = self.stakers[:4]

    def args(self, i):
        return super().args(i) + ["-posblockspacing=2", "-posrevotewait=15", "-debug=validation"]

    def dropped(self, node):
        """The highest height whose stored block this node has reduced."""
        with open(node.debug_log_path, encoding="utf-8") as log:
            return max((int(h) for h in re.findall(r"PoS: dropped the transactions of \d+ stored blocks, up to height (\d+)", log.read())),
                       default=0)

    def undone(self, base, old):
        self.wait_until(lambda: all(n.getbestblockhash() == base for n in self.members), timeout=60)
        for node in self.members:
            for block in old.values():
                assert not node.getblockheader(block)["posfinal"]

    def run_test(self):
        self.produce()
        self.wait_until(lambda: all(n.getblockcount() >= BASE for n in self.members))
        self.advance(1)
        orphan = self.parent.getbestblockhash()
        first = self.members[0]

        # The first height anchored to the block Bitcoin is about to replace.
        def lowest():
            return next((h for h in range(1, first.getblockcount() + 1)
                         if first.getblockheader(first.getblockhash(h))["anchorhash"] == orphan), None)

        self.wait_until(lambda: lowest() is not None, timeout=60)
        low = lowest()
        # Its stored block is reduced once this height is final.
        top = low + BODY_DEPTH + 1
        self.wait_final(top, timeout=300)
        assert_equal(lowest(), low)
        base = first.getblockhash(low - 1)
        self.wait_until(lambda: any(self.dropped(n) >= low for n in self.members), timeout=30)
        self.log.info("Restarting the committee without producers")
        for i in range(1, len(self.members) + 1):
            self.stop_node(i)
            # A producer started by RPC would come back at the next start.
            os.remove(os.path.join(self.nodes[i].datadir, self.chain, "settings.json"))
        for i in range(1, len(self.members) + 1):
            self.start_node(i, extra_args=self.args(i))
        self.mesh()
        self.wait_walks()
        self.wait_final(top)
        old = {h: first.getblockhash(h) for h in range(low, top + 1)}
        # Per node: members may hold different certificates of the same block.
        bodies = [{h: n.getblock(b, 0) for h, b in old.items()} for n in self.members]

        self.log.info("Bitcoin replaces the anchor of %d final heights", len(old))
        self.parent.invalidateblock(orphan)
        self.advance(2)
        fork = self.parent.getblockhash(self.parent.getblockcount() - 1)
        self.undone(base, old)

        self.log.info("Bitcoin returns: the original blocks come back whole")
        self.parent.invalidateblock(fork)
        self.parent.reconsiderblock(orphan)
        self.advance(3)
        self.wait_until(lambda: all(n.getblockcount() >= top and n.getblockhash(top) == old[top] for n in self.members), timeout=120)
        self.wait_final(top)
        for node, saved in zip(self.members, bodies):
            for h, block in old.items():
                assert_equal(node.getblockhash(h), block)
                assert node.getblock(block, 0) == saved[h], f"block {h} changed"

        self.log.info("Bitcoin replaces the anchor for good: new blocks become final")
        self.parent.invalidateblock(orphan)
        self.advance(6)
        self.undone(base, old)
        self.produce()
        self.wait_final(low, timeout=200)
        for node in self.members:
            block = node.getblockhash(low)
            assert block != old[low]
            status = node.getblockheader(block)
            assert_equal(status["anchorstatus"], "standing")
            assert_equal(status["finalityepoch"], 0)
            assert not status["finalityconflict"]


if __name__ == "__main__":
    DeepReorg().main()
