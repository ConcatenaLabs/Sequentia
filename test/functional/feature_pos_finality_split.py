#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""A network that split and made final blocks on both sides joins again.

Two groups of nodes part after block 1 and both branches get several final
blocks. One group halts and the groups then connect. No proof or block is handed over by the test:
each node downloads the other branch, replays it to verify its final proofs,
reports the conflict and follows the preferred branch. Three of the five members
signed on both sides and are excluded, so escape blocks carry the chain until
the exclusion ends. Final blocks then settle the conflict on every node.
"""

import time

from feature_pos_finality_conflict_revote import ConflictRevote
from test_framework.authproxy import JSONRPCException
from test_framework.util import assert_equal, p2p_port

DEPTH = 5


class Split(ConflictRevote):
    def set_test_params(self):
        super().set_test_params()

    def args(self, i):
        return super().args(i) + ["-posblockspacing=4", "-posexclusionheights=2"]

    def join_halves(self):
        for i, j in ((3, 4), (4, 3)):
            self.nodes[i].setnetworkactive(True)
            self.nodes[i].addnode(f"127.0.0.1:{p2p_port(j)}", "onetry")

    def run_test(self):
        keys = [k for k, _ in self.stakers]
        groups = self.competing_blocks(keys[:4], keys[1:])
        nodes = [n for group in groups for n in group]
        for self.members in groups:
            self.wait_final(1+DEPTH, timeout=180)
        self.members = nodes
        assert not any(n.getblockheader(n.getblockhash(2))["finalityconflict"] for n in nodes)
        sides = [group[0].getblockhash(2) for group in groups]
        assert sides[0] != sides[1]
        # The second group stops at a final block without a child, so no block
        # carries the proof of that one.
        halted = groups[1]

        def halt():
            # Apart, neither node has the keys of a quorum.
            if any(n.getposfinality()["finalized_height"] != n.getblockcount() for n in halted):
                return False
            for n in halted:
                n.setnetworkactive(False)
            time.sleep(1)
            if all(n.getposfinality()["finalized_height"] == n.getblockcount() for n in halted) and \
                    halted[0].getbestblockhash() == halted[1].getbestblockhash():
                return True
            self.join_halves()
            return False

        self.wait_until(halt, timeout=180)
        last = halted[0].getbestblockhash()
        self.log.info("Both branches are final through height %d. The groups connect", 1+DEPTH)
        started = time.monotonic()
        self.nodes[3].setnetworkactive(True)
        for i in (1, 2):
            self.nodes[i].addnode(f"127.0.0.1:{p2p_port(3)}", "onetry")
            self.nodes[3].addnode(f"127.0.0.1:{p2p_port(i)}", "onetry")

        def header(node):
            return node.getblockheader(node.getblockhash(2))

        def rivals(node):
            return [p for p in header(node)["conflictproofs"] if node.getblockheader(p["hash"])["confirmations"] < 0]

        def knows_last(node):
            try:
                if node.getblockheader(last).get("posfinal"):
                    return True
            except JSONRPCException:
                return False
            return any(p["hash"] == last for p in header(node)["conflictproofs"])

        self.wait_until(lambda: all(knows_last(n) for n in groups[0]), timeout=180)
        self.log.info("The other group knows the last final block, which has no child")
        self.join_halves()
        self.wait_until(lambda: len({n.getblockhash(2) for n in nodes}) == 1, timeout=180)
        winner = nodes[0].getblockhash(2)
        rival = sides[winner == sides[0]]
        movers = groups[winner == sides[0]]
        self.log.info("Every node follows one branch after %d s", time.monotonic()-started)
        for n in movers:
            state = header(n)
            assert state["finalityconflict"] and state["unresolvedconflict"]
            # Every final block of the branch it left, not only the first one.
            assert len(rivals(n)) >= DEPTH-1
            assert_equal(n.getblockheader(rival)["confirmations"], -1)

        self.log.info("Final blocks return and settle the conflict")
        final = max(n.getposfinality()["finalized_height"] for n in nodes)
        deadline = time.monotonic()+1200
        while any(header(n)["unresolvedconflict"] for n in nodes):
            assert time.monotonic() < deadline
            self.advance(1)
            time.sleep(15)
        assert_equal({n.getblockhash(2) for n in nodes}, {winner})
        assert min(n.getposfinality()["finalized_height"] for n in nodes) > final
        for n in movers:
            state = header(n)
            assert state["finalityconflict"] and not state["finalityconflict_acked"]
            assert rivals(n) and all(p["settled"] for p in rivals(n))
        # Three keys run on two nodes each and go on signing twice. Bitcoin has to
        # advance for an escape block while they are excluded.
        target = max(n.getblockcount() for n in nodes)+1
        while any(n.getposfinality()["finalized_height"] < target for n in nodes):
            assert time.monotonic() < deadline
            self.advance(1)
            time.sleep(15)


if __name__ == "__main__":
    Split().main()
