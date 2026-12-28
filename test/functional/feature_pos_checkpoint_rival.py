#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""A checkpoint in Bitcoin that names a certified branch with less work.

The commitment is unverified, without an alarm, while the node does not know the
branch, and raises the alarm once a peer offers it."""

import os

from feature_pos_finality_conflict_revote import ConflictRevote
from test_framework.util import assert_equal, p2p_port


class CheckpointRival(ConflictRevote):
    def set_test_params(self):
        super().set_test_params()

    def args(self, i):
        return super().args(i) + ["-posblockspacing=4", "-poscheckpointdepth=2"]

    def commitments(self, node):
        info = node.getcheckpointinfo()
        return [[c["blockhash"] for c in info[k]] for k in ("conflicts", "unverified")]

    def run_test(self):
        self.advance(101)  # coins to pay for the commitment
        keys = [k for k, _ in self.stakers]
        left, right = self.competing_blocks(keys[:4], keys[1:])
        # The right branch stops early, so it stays the one with less work.
        self.members = right
        self.wait_final(5, timeout=180)
        for i in (3, 4):
            self.stop_node(i)
            # A producer started by RPC would come back at the next start.
            settings = os.path.join(self.nodes[i].datadir, self.chain, "settings.json")
            if os.path.exists(settings):
                os.remove(settings)
        for i in (3, 4):
            self.start_node(i, extra_args=self.args(i))
        self.members = left
        self.wait_final(right[0].getblockcount() + 4, timeout=180)

        named = right[0].getblockhash(5)
        payload = right[0].getcheckpointpayload(named)["payload"]
        raw = self.parent.createrawtransaction([], [{"data": payload}])
        funded = self.parent.fundrawtransaction(raw, {"fee_asset": "bitcoin", "change_type": "bech32"})["hex"]
        self.parent.sendrawtransaction(self.parent.signrawtransactionwithwallet(funded)["hex"])
        self.advance(2)
        for node in left:
            self.wait_until(lambda: node.getcheckpointinfo()["unverified"], timeout=60)
            assert_equal(self.commitments(node), [[], [named]])

        self.log.info("The peers of that branch connect: the alarm follows")
        for i in (1, 2):
            for j in (3, 4):
                self.nodes[i].addnode(f"127.0.0.1:{p2p_port(j)}", "onetry")
        for node in left:
            self.wait_until(lambda: self.commitments(node) == [[named], []], timeout=60)


if __name__ == "__main__":
    CheckpointRival().main()
