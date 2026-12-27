#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""A node takes no branch that leaves out a block final for it long enough.

Two groups that hold the same staking keys extend one final chain apart and both
branches become final. Nodes 1 and 2 follow the first group; node 1 applies the
automatic checkpoint with a short period, node 2 has it off. Both are then given
every block of the longer second branch.

Default: node 2 stores the branch and node 1 refuses it, also after a restart and
a reindex. Its operator can then move it by hand.
--above: the branches part above the checkpoint, so node 1 stores it too.
--bitcoin: Bitcoin first replaces the anchor of the checkpoint block. The limit
falls and node 1 follows the blocks that replace the lost ones.
"""

import os
import shutil
import time

from test_framework.pos_finality import FinalityNetwork
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port

DEPTH = 5
REFUSED = "bad-fork-prior-to-auto-checkpoint"


class AutoCheckpoint(FinalityNetwork, BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--above", action="store_true")
        parser.add_argument("--bitcoin", action="store_true")

    def set_test_params(self):
        self.configure(4)

    def args(self, i):
        depth = DEPTH if i == 1 else 0
        return super().args(i) + ["-posblockspacing=2", f"-posautocheckpointdepth={depth}"]

    def info(self):
        return self.nodes[1].getcheckpointinfo()["auto_checkpoint"]

    def group(self, first):
        self.members = self.nodes[first:first + 2]

    def join(self, *indexes):
        for i in indexes:
            for j in indexes:
                if i != j:
                    self.nodes[i].addnode(f"127.0.0.1:{p2p_port(j)}", "onetry")

    def halt(self, *indexes):
        for i in indexes:
            self.stop_node(i)
            # A producer started by RPC would come back at the next start.
            settings = os.path.join(self.nodes[i].datadir, self.chain, "settings.json")
            if os.path.exists(settings):
                os.remove(settings)

    def restart(self, *indexes, extra=()):
        self.halt(*indexes)
        for i in indexes:
            self.start_node(i, extra_args=self.args(i) + list(extra))

    def grow(self, bitcoin):
        """Final blocks on every new Bitcoin block."""
        for _ in range(bitcoin):
            self.advance(1)
            node = self.members[0]
            height = self.parent.getblockcount()
            self.wait_until(lambda: node.getblockheader(node.getbestblockhash())["anchorheight"] >= height, timeout=60)
            self.wait_final(node.getblockcount(), timeout=60)

    def produce(self):
        for i, node in enumerate(self.members):
            assert node.startposproducer([key for j, (key, _) in enumerate(self.stakers) if j % 2 == i])["producing"]

    def second_group(self):
        for i in (3, 4):
            self.start_node(i, extra_args=self.args(i))
        self.join(3, 4)
        self.group(3)
        self.wait_walks()
        self.produce()

    def show(self, node, rival, split, top):
        """Give the node every block of the other branch, as a peer would."""
        answers = [node.submitblock(rival.getblock(rival.getblockhash(h), 0)) for h in range(split + 1, top + 1)]
        # The scheduler and the anchor watcher both get a turn.
        self.advance(1)
        node.syncwithvalidationinterfacequeue()
        return answers

    def stays(self, node, rival, split, top, tip):
        answers = self.show(node, rival, split, top)
        assert_equal(answers[0], REFUSED)
        time.sleep(3)
        assert_equal(node.getbestblockhash(), tip)
        # Nothing of the branch enters the block index.
        assert_equal([t["height"] for t in node.getchaintips()], [node.getblockcount()])
        assert_equal(node.getposfinality()["finalityconflict"], False)

    def run_test(self):
        keeper, mover, rival = self.nodes[1], self.nodes[2], self.nodes[3]
        above, bitcoin = self.options.above, self.options.bitcoin
        self.group(1)
        self.produce()
        self.wait_until(lambda: all(n.getblockcount() >= 3 for n in self.nodes[1:5]), timeout=60)
        self.wait_final(3)
        assert_equal(self.info()["depth"], DEPTH)
        assert_equal(self.info()["height"], -1)
        self.wait_until(lambda: self.info()["pending"] >= 1)
        assert_equal(self.info()["next_btc_height"], self.parent.getblockcount() + DEPTH)

        parted = 3
        if not above:
            self.log.info("The two groups part and both go on")
            self.halt(3, 4)
            # The second group may have taken one block more by then.
            parted = keeper.getblockcount() + 1
            if bitcoin:
                self.advance(1)
                orphan = self.parent.getbestblockhash()
            else:
                self.second_group()
                self.group(1)
        self.grow(DEPTH + 2)
        while self.info()["height"] <= parted:
            self.grow(1)
        if above:
            self.log.info("The two groups part only now")
            self.halt(3, 4)
            parted = keeper.getblockcount()
            self.wait_final(parted + 2, timeout=60)
        # Leave the first branch alone from here on.
        self.restart(1, 2)
        self.join(1, 2)
        height = self.info()["height"]
        checkpoint = keeper.getblockhash(height)
        assert_equal(self.info()["blockhash"], checkpoint)
        own, tip = keeper.getblockcount(), keeper.getbestblockhash()

        if bitcoin:
            self.log.info("Bitcoin replaces the anchors of the first branch, checkpoint included")
            assert keeper.getblockheader(checkpoint)["anchorheight"] >= self.parent.getblockheader(orphan)["height"]
            self.parent.invalidateblock(orphan)
            self.advance(DEPTH + 4)
            self.wait_until(lambda: keeper.getblockcount() < height, timeout=60)
            self.wait_until(lambda: self.info()["height"] < height)
            assert self.info()["height"] <= keeper.getblockcount()
            self.log.info("The committee goes on from there, and the node with it")
            base = keeper.getblockcount()
            self.start_node(3, extra_args=self.args(3))
            self.start_node(4, extra_args=self.args(4))
            self.join(1, 3, 4)
            self.group(3)
            self.wait_until(lambda: all(n.getblockcount() == base for n in self.members), timeout=60)
            self.wait_walks()
            self.produce()
            self.members = [keeper, rival]
            self.wait_final(base + 2, timeout=300)
            assert self.info()["height"] <= base
            return
        if above:
            self.second_group()

        self.group(3)
        self.wait_until(lambda: rival.getblockcount() >= own + 3, timeout=300)
        top = own + 3
        self.wait_final(top, timeout=60)
        target = rival.getblockhash(top)
        branch = [h for h in range(1, min(own, top) + 1) if h <= mover.getblockcount() and
                  rival.getblockhash(h) == mover.getblockhash(h)]
        split = max(branch)
        self.log.info("Parted after height %d, checkpoint at %d, own tip %d, rival %d", split, height, own, top)
        assert split < own
        assert_equal(split >= height, above)

        def tips(node):
            return [t["hash"] for t in node.getchaintips()]

        def moved(node):
            return node.getblockcount() >= top and node.getblockhash(top) == target

        self.log.info("Without a checkpoint a node takes the branch in")
        assert REFUSED not in self.show(mover, rival, split, top)
        assert target in tips(mover)
        if above:
            self.log.info("So does the other: the branch does not leave its checkpoint out")
            assert REFUSED not in self.show(keeper, rival, split, top)
            assert target in tips(keeper)
            return
        self.log.info("The checkpoint holds, also after a restart and a reindex")
        self.stays(keeper, rival, split, top, tip)
        for extra in ([], ["-reindex"]):
            before = self.info()["height"]
            self.restart(1, extra=extra)
            self.wait_until(lambda: keeper.getblockcount() == own, timeout=60)
            # Each new Bitcoin block can move it up, nothing moves it back.
            assert self.info()["height"] >= before
            self.stays(keeper, rival, split, top, tip)

        self.log.info("invalidateblock lowers the limit to the last common block")
        keeper.invalidateblock(keeper.getblockhash(split + 1))
        self.wait_until(lambda: self.info()["height"] == split)
        assert REFUSED not in self.show(keeper, rival, split, top)
        assert target in tips(keeper)

        self.log.info("The operator joins the other branch with a new data directory and a pin")
        self.halt(1)
        shutil.rmtree(os.path.join(keeper.datadir, self.chain))
        self.start_node(1, extra_args=self.args(1) + [f"-poscheckpoint={split + 1}:{rival.getblockhash(split + 1)}"])
        # Node 2 still offers the branch to leave.
        self.join(1, 2)
        self.join(1, 3)
        self.wait_until(lambda: moved(keeper), timeout=60)
        self.members = [keeper, rival]
        self.wait_final(top)


if __name__ == "__main__":
    AutoCheckpoint().main()
