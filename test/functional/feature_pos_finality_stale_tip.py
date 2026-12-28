#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""Nodes left on a stale tip follow the longer branch when they connect again.

While apart, two nodes extend the common block with certified blocks that are not
final. The first block of the other branch then has less work than their tip, and
the header of the second one cannot be judged before the first has been
downloaded.
"""

from feature_pos_finality_conflict_revote import ConflictRevote
from test_framework.util import assert_equal, p2p_port


class StaleTip(ConflictRevote):
    def set_test_params(self):
        super().set_test_params()

    def args(self, i):
        # The first two nodes certify blocks but never vote to make them final.
        return super().args(i) + (["-posfinalitywait=100000"] if i <= 2 else [])

    def run_test(self):
        stale, live = self.competing_blocks()
        self.wait_until(lambda: all(n.getblockcount() >= 4 for n in stale), timeout=120)
        # A restart ends the production.
        for i in (1, 2):
            self.stop_node(i)
            self.start_node(i, extra_args=self.args(i))
        height = max(n.getblockcount() for n in stale)
        for node in stale:
            assert_equal(node.getposfinality()["finalized_height"], -1)
        self.members = live
        self.wait_final(height+2, timeout=180)
        branch = live[0].getblockhash(2)
        assert all(n.getblockhash(2) != branch for n in stale)

        self.log.info("The other branch is final through height %d. The groups connect", height+2)
        for i in (1, 2):
            self.nodes[i].addnode(f"127.0.0.1:{p2p_port(3)}", "onetry")
        self.members = stale+live
        self.wait_final(height+2, timeout=60)
        assert_equal({n.getblockhash(2) for n in self.members}, {branch})


if __name__ == "__main__":
    StaleTip().main()
