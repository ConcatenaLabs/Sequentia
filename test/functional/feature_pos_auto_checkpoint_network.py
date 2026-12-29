#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""The automatic checkpoint against a rival branch offered by peers.

Two groups with the same staking keys make final blocks apart. The second one
goes on for longer, so the conflict rule prefers its branch. Nodes 1 (with an
automatic checkpoint) and 2 (without) then connect to it and get nothing by hand.

Default: node 2 follows the branch and node 1 neither stores nor follows it. Once
its operator invalidates its own branch, node 1 stores the other one.
--above: the branches part above the checkpoint, so both nodes follow.
--indexed: node 1 stored the first blocks of the branch before its checkpoint
passed the split. It stays, and stores the rest once its limit falls.
"""

import time

from feature_pos_auto_checkpoint import AutoCheckpoint, DEPTH
from test_framework.util import assert_equal


class AutoCheckpointNetwork(AutoCheckpoint):
    def set_test_params(self):
        super().set_test_params()

    def add_options(self, parser):
        super().add_options(parser)
        parser.add_argument("--indexed", action="store_true")

    def split_height(self, a, b):
        return max(h for h in range(min(a.getblockcount(), b.getblockcount()) + 1) if a.getblockhash(h) == b.getblockhash(h))

    def follows(self, node, rival, split):
        return node.getblockcount() > split and node.getblockhash(split + 1) == rival.getblockhash(split + 1)

    def run_test(self):
        keeper, mover, rival = self.nodes[1], self.nodes[2], self.nodes[3]
        above, indexed = self.options.above, self.options.indexed
        self.group(1)
        self.produce()
        self.wait_until(lambda: all(n.getblockcount() >= 3 for n in self.nodes[1:5]), timeout=60)
        self.wait_final(3)
        if above:
            self.grow(DEPTH + 2)
            self.wait_until(lambda: self.info()["height"] > 3)
        self.halt(3, 4)
        parted = keeper.getblockcount()
        self.wait_final(parted + 2, timeout=300)
        self.second_group()
        self.group(1)
        self.grow(1 if above else 3 if indexed else DEPTH + 2)
        self.restart(1, 2)
        split = self.split_height(keeper, rival)
        own, tip = keeper.getblockcount(), keeper.getbestblockhash()
        if indexed:
            assert self.info()["height"] <= split
            self.log.info("Node 1 stores the first blocks of the other branch")
            for h in range(split + 1, split + 3):
                keeper.submitblock(rival.getblock(rival.getblockhash(h), 0))
            assert rival.getblockhash(split + 2) in [t["hash"] for t in keeper.getchaintips()]
            time.sleep(5)
            assert_equal(keeper.getbestblockhash(), tip)
        self.group(3)
        self.grow(DEPTH if indexed else 3)
        if above:
            assert 3 < self.info()["height"] <= split
        else:
            self.wait_until(lambda: self.info()["height"] > split)
        self.log.info("Parted after height %d, checkpoint at %d, own tip %d, rival %d",
                      split, self.info()["height"], own, rival.getblockcount())
        known = len(keeper.getchaintips())
        assert_equal(known, 2 if indexed else 1)
        # Not to each other, so that each gets the branch from its source only.
        self.join(1, 3)
        self.join(2, 3)
        self.wait_until(lambda: self.follows(mover, rival, split), timeout=180)
        self.log.info("The node without a checkpoint follows the other branch")
        if not above:
            for _ in range(3):
                self.advance(1)
                time.sleep(5)
                assert_equal(keeper.getbestblockhash(), tip)
                assert_equal(keeper.getposfinality()["finalityconflict"], False)
                tips = keeper.getchaintips()
                assert_equal(len(tips), known)
                assert all(t["height"] <= max(own, split + 2) for t in tips)
            assert self.info()["height"] > split
            self.log.info("The checkpoint holds. The operator lowers it")
            keeper.invalidateblock(keeper.getblockhash(split + 1))
            self.wait_until(lambda: self.info()["height"] == split)
            # It holds two certificates for one height, so it does not follow yet.
            # But it takes in what it refused before.
            self.wait_until(lambda: max(t["height"] for t in keeper.getchaintips()
                                        if t["status"] != "invalid") > split + 2, timeout=120)
            return
        self.wait_until(lambda: self.follows(keeper, rival, split), timeout=180)
        self.wait_until(lambda: keeper.getblockcount() >= own, timeout=60)
        self.log.info("Node 1 follows it too")
        assert self.info()["height"] <= split


if __name__ == "__main__":
    AutoCheckpointNetwork().main()
