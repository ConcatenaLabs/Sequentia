#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""A Bitcoin reorganization reopens the very slot of a reduced proposal.

One member proposes alone, so its block is never certified. Bitcoin then
replaces the block that proposal is anchored to, and the committee finalizes a
rival at that height, on the replacement, and more than 16 heights above it:
the lone proposal loses its transactions. Bitcoin then returns to its first
block: same parent and same anchor as the lone proposal. The two Bitcoin blocks
are siblings, so the final votes given on one do not forbid a signature on the
other: only the reduced row does.
1. After a restart too, the member must not sign another block there. It finds
   out once and does not go on building blocks that would be refused.
2. It holds a second key: that one proposes there instead, although the member
   had already proposed at this height, on another anchor.
3. The other members finalize the height on that same anchor.
"""

import os
import re
import time

from test_framework.pos_finality import FinalityNetwork
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

BASE = 3
DEPTH = 16


class ReopenedSlot(FinalityNetwork, BitcoinTestFramework):
    def set_test_params(self):
        self.configure(4) # the first member holds two of the five keys

    def args(self, i):
        return super().args(i) + ["-posblockspacing=2", "-posrevotewait=15", "-debug=validation"]

    def logged(self, node, pattern):
        with open(node.debug_log_path, encoding="utf-8") as log:
            return re.findall(pattern, log.read())

    def restart(self):
        for i in range(1, len(self.members) + 1):
            self.stop_node(i)
            # A producer started by RPC would come back at the next start.
            os.remove(os.path.join(self.nodes[i].datadir, self.chain, "settings.json"))
        for i in range(1, len(self.members) + 1):
            self.start_node(i, extra_args=self.args(i))
        self.mesh()
        self.wait_walks()

    def run_test(self):
        self.produce()
        self.wait_final(BASE)
        self.restart()
        self.wait_until(lambda: len({n.getbestblockhash() for n in self.members}) == 1)
        lone = self.members[0]
        parent = lone.getbestblockhash()
        height = lone.getblockcount() + 1
        # A Bitcoin block of its own for the proposal of the lone member.
        self.advance(1)
        anchor = self.parent.getbestblockhash()

        self.log.info("One member proposes at height %d without a quorum", height)
        proposed = rf"PoS gossip: proposing block ([0-9a-f]{{64}}) at height {height} "
        # On an older anchor the member may have proposed before the restart.
        older = set(self.logged(lone, proposed))
        both = [self.stakers[0][0], self.stakers[4][0]]
        assert lone.startposproducer(both)["producing"]
        self.wait_until(lambda: set(self.logged(lone, proposed)) - older, timeout=60)
        first = set(self.logged(lone, proposed)) - older
        assert_equal(len(first), 1)
        assert_equal(lone.getbestblockhash(), parent)

        self.log.info("Bitcoin replaces that block and the committee finalizes %d heights", DEPTH + 3)
        self.parent.invalidateblock(anchor)
        self.advance(1)
        sibling = self.parent.getbestblockhash()
        assert sibling != anchor
        # Restarted, no member still holds the lone proposal as a candidate.
        self.restart()
        for i, node in enumerate(self.members):
            assert node.startposproducer(both if node == lone else [self.stakers[i][0]])["producing"]
        self.wait_final(height + DEPTH + 2, timeout=300)
        rival = lone.getblockheader(lone.getblockhash(height))
        assert_equal(rival["anchorhash"], sibling)
        dropped = r"PoS: dropped the transactions of \d+ stored blocks, up to height (\d+)"
        self.wait_until(lambda: any(int(h) >= height for h in self.logged(lone, dropped)), timeout=30)
        self.restart()
        before = self.logged(lone, proposed)

        self.log.info("Bitcoin returns: same parent and same anchor as at the first signature")
        self.parent.invalidateblock(sibling)
        self.advance(1)
        third = self.parent.getbestblockhash()
        assert third not in (anchor, sibling)
        self.wait_until(lambda: all(n.getbestblockhash() == parent for n in self.members), timeout=60)
        # Alone, the member proposes on a third block, and the tip moves under it.
        assert lone.startposproducer(both)["producing"]
        self.wait_until(lambda: len(self.logged(lone, proposed)) == len(before) + 1, timeout=60)
        self.parent.invalidateblock(third)
        self.parent.reconsiderblock(anchor)
        assert_equal(self.parent.getbestblockhash(), anchor)
        refused = rf"PoS: not proposing at height {height}: block ([0-9a-f]{{64}}), signed on this parent and anchor"
        self.wait_until(lambda: self.logged(lone, refused), timeout=60)
        # The other key of the member leads instead, on the same anchor.
        self.wait_until(lambda: len(self.logged(lone, proposed)) == len(before) + 2, timeout=60)
        time.sleep(5)  # many polls of the producer
        assert_equal(self.logged(lone, refused), list(first))
        after = self.logged(lone, proposed)
        assert_equal(len(after), len(before) + 2)
        assert_equal(len(set(after[-2:]) - first - set(before)), 2)

        self.log.info("The other members finalize the height on the same anchor")
        for i, node in enumerate(self.members[1:], 1):
            assert node.startposproducer([self.stakers[i][0]])["producing"]
        self.wait_final(height, timeout=200)
        assert_equal(self.parent.getbestblockhash(), anchor)
        final = lone.getblockhash(height)
        assert final not in first
        assert_equal(lone.getblockheader(final)["anchorhash"], anchor)
        assert_equal(self.logged(lone, proposed), after)

if __name__ == "__main__":
    ReopenedSlot().main()
