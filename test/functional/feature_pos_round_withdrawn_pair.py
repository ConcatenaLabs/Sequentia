#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The Bitcoin condition withdrawn after the stop, on both engines (§8 [FZ7]; §18's owed run).

Six producers at the testnet's block settings (60 s spacing,
-poswindowms=6750), meshed through FS2's tap, which here only forwards;
quorum four. Members 4, 5 and 6 stop and the height stalls. Bitcoin then meets
the condition (three blocks, 1,800 s of median time) and the escape block
connects: an escape-form block on the rounds, today's sub-quorum valve block
on the legacy engine, signed by members 1 to 3. Bitcoin then withdraws the
condition (a longer branch, on which it is not met, replaces the three blocks):
the escape block's anchor is gone and it drops. Member 4 comes back: a quorum
is online.

  * Rounds (the default): the escape signatures release after their query and
    one silent round (§8, as ruled), the rounds run, and the height is
    quorum-certified within ten minutes.
  * Legacy (--engine=legacy): the shares on the dropped block hold members 1
    to 3 from any block on its Bitcoin history, with no timer, until Bitcoin
    regrows past its anchor; the height is not certified. The test fails.
"""
import time

import feature_pos_round_second_certificate as sc

PARENT_BLOCK_SECONDS = 600


class PosRoundWithdrawnPairTest(sc.PosRoundSecondCertificateTest):
    def set_test_params(self):
        super().set_test_params()

    def mine_parent(self, blocks, step):
        parent = self.nodes[0]
        addr = parent.getnewaddress()
        out = []
        for _ in range(blocks):
            self.parent_time += step
            parent.setmocktime(self.parent_time)
            out += self.generatetoaddress(parent, 1, addr, sync_fun=self.no_op)
        return out

    def replace_condition(self, condition):
        """The three blocks give way to a branch of four, as Bitcoin drops a block only
        for a branch with more work. Its blocks carry the earliest time the parent
        chain accepts (one second past the median), so its median time barely moves
        and the condition is not met on it either."""
        parent = self.nodes[0]
        parent.invalidateblock(condition[0])
        addr = parent.getnewaddress()
        for _ in range(len(condition) + 1):
            parent.setmocktime(parent.getblockheader(parent.getbestblockhash())["mediantime"] + 1)
            self.generatetoaddress(parent, 1, addr, sync_fun=self.no_op)
        parent.reconsiderblock(condition[0])
        assert parent.getblockheader(condition[-1])["confirmations"] == -1
        parent.setmocktime(self.parent_time)

    def run_test(self):
        m1 = self.nodes[1]
        online = [1, 2, 3]
        self.log.info("Engine: %s; 60 s spacing, window 6,750 ms, six seats, quorum four" % self.options.engine)
        self.wait_until(lambda: m1.getblockcount() >= sc.N + 1, timeout=900)
        for i in (4, 5, 6):
            self.stop_node(i)
        time.sleep(70)
        stalled = m1.getblockcount()
        time.sleep(70)
        assert m1.getblockcount() == stalled, "the height did not stall"
        p = m1.getblockhash(stalled)
        h = stalled + 1
        self.log.info("Members 4-6 down: height %d stalls; Bitcoin meets the condition" % h)
        condition = self.mine_parent(3, PARENT_BLOCK_SECONDS)
        self.wait_until(lambda: all(self.nodes[i].getblockcount() >= h for i in online), timeout=900)
        esc = m1.getblockhash(h)
        self.log.info("  the escape block %s connected at %d (certified %s)" % (esc[:16], h, m1.getblockheader(esc)["poscertified"]))
        self.log.info("Bitcoin withdraws the condition: the escape block drops")
        self.replace_condition(condition)
        self.wait_until(lambda: all(self.nodes[i].getbestblockhash() == p for i in online), timeout=180)
        self.log.info("Member 4 comes back: a quorum is online")
        t0 = time.time()
        self.restart_member(4)
        try:
            self.wait_until(lambda: all(self.nodes[i].getblockcount() >= h for i in online + [4]), timeout=600)
        except AssertionError:
            raise AssertionError("height %d not certified in ten minutes with a quorum online after the withdrawn condition" % h)
        x = m1.getblockhash(h)
        hdr = m1.getblockheader(x)
        self.log.info("  height %d: %s, certified %s, %.0f s after the quorum was back" % (h, x[:16], hdr["poscertified"], time.time() - t0))
        assert x != esc
        assert hdr["poscertified"], hdr
        for link in self.links:
            link.close()


if __name__ == '__main__':
    PosRoundWithdrawnPairTest().main()
