#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""A Bitcoin reorganization reopens the very slot of a reduced proposal.

One member proposes alone, so its block is never certified. Bitcoin then adds a
block and the whole committee finalizes a rival at that height, on the new
anchor, and more than 16 heights above it: the lone proposal loses its
transactions. Bitcoin then replaces the block it had added. The members anchor
one block below the Bitcoin tip from here on (-anchorminconf=2), so the block
they build has the same parent and the same anchor as the lone proposal.
1. After a restart too, the member must not sign another block there.
2. The committee must go on as soon as Bitcoin has a new block.
"""

import re

from test_framework.pos_finality import FinalityNetwork
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

BASE = 3
DEPTH = 16


class ReopenedSlot(FinalityNetwork, BitcoinTestFramework):
    def set_test_params(self):
        self.configure(4)
        self.stakers = self.stakers[:4]

    def args(self, i):
        return super().args(i) + ["-posblockspacing=2", "-posrevotewait=15", "-debug=validation",
                                 f"-anchorminconf={getattr(self, 'minconf', 1)}"]

    def logged(self, node, pattern):
        with open(node.debug_log_path, encoding="utf-8") as log:
            return re.findall(pattern, log.read())

    def restart(self, minconf=1):
        self.minconf = minconf
        for i in range(1, len(self.members) + 1):
            self.stop_node(i)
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
        assert lone.startposproducer([self.stakers[0][0]])["producing"]
        self.wait_until(lambda: set(self.logged(lone, proposed)) - older, timeout=60)
        first = set(self.logged(lone, proposed)) - older
        assert_equal(len(first), 1)
        assert_equal(lone.getbestblockhash(), parent)

        self.log.info("Bitcoin advances and the committee finalizes %d heights", DEPTH + 3)
        self.advance(1)
        orphan = self.parent.getbestblockhash()
        # Restarted, no member still holds the lone proposal as a candidate.
        self.restart()
        for i, node in enumerate(self.members):
            assert node.startposproducer([self.stakers[i][0]])["producing"]
        self.wait_final(height + DEPTH + 2, timeout=300)
        rival = lone.getblockheader(lone.getblockhash(height))
        assert_equal(rival["anchorhash"], orphan)
        dropped = r"PoS: dropped the transactions of \d+ stored blocks, up to height (\d+)"
        self.wait_until(lambda: any(int(h) >= height for h in self.logged(lone, dropped)), timeout=30)
        self.restart(minconf=2)
        before = set(self.logged(lone, proposed))

        self.log.info("Bitcoin replaces the block: same parent and same anchor as at the first signature")
        self.parent.invalidateblock(orphan)
        assert_equal(self.parent.getbestblockhash(), anchor)
        self.advance(1)
        self.wait_until(lambda: all(n.getbestblockhash() == parent for n in self.members), timeout=60)
        for i, node in enumerate(self.members):
            assert node.startposproducer([self.stakers[i][0]])["producing"]
        refused = rf"PoS: not proposing at height {height}: block ([0-9a-f]{{64}}), signed on this parent and anchor"
        self.wait_until(lambda: self.logged(lone, refused), timeout=60)
        assert_equal(set(self.logged(lone, refused)), first)
        assert_equal(set(self.logged(lone, proposed)), before)

        self.log.info("A new Bitcoin block opens a new slot, and the height becomes final")
        self.advance(1)
        self.wait_final(height, timeout=200)
        assert lone.getblockhash(height) not in first


if __name__ == "__main__":
    ReopenedSlot().main()
