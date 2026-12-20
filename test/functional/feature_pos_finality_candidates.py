#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""A competing certificate rolls back a multi-block unfinalized suffix."""

from feature_pos_finality_conflict_revote import ConflictRevote
from test_framework.util import assert_equal


class Candidates(ConflictRevote):
    def set_test_params(self):
        self.configure(4)

    def args(self, i):
        return super().args(i) + ["-checkblockindex=1", "-posfinalitywait=45"]

    def run_test(self):
        left, right = self.competing_blocks()
        self.wait_until(lambda: all(n.getblockcount() >= 3 for n in left), timeout=30)
        parent = left[0].getblockhash(1)
        original = left[0].getblockhash(2)
        rival = right[0].getblockhash(2)
        self.log.info("Submitting a competing activated block below the active tip")
        for node in left:
            node.submitblock(right[0].getblock(rival, 0))
        self.wait_until(lambda: all(n.getbestblockhash() == parent for n in left), timeout=12)
        for node in left:
            for block in (original, rival):
                assert_equal(node.getblockheader(block)["confirmations"], -1)
                assert not node.getblockheader(block)["posfinal"]


if __name__ == "__main__":
    Candidates().main()
