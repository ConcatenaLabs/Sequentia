#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""An escape block stamped two hours ahead, on both engines (§5, A.38; §18's owed run).

Six producers at the testnet's block settings (60 s spacing,
-poswindowms=6750), meshed through FS2's tap, which here only forwards;
quorum four. Members 4, 5 and 6 stop and the height stalls. Members 2 and 3
restart stamping every proposal they lead 7,100 s past consensus's floor
(-posbyzantinestampfloor=7100: about two hours ahead, inside the two-hour
limit); member 1 stays honest. Bitcoin then meets the condition (three blocks,
1,800 s of median time), and the height ends as an escape block.

  * Legacy (--engine=legacy): the valve assembles today's sub-quorum block on
    the proposal the members backed, an adversary's when it ranks first, and
    every node accepts it: the chain's clock moves two hours ahead. The test
    fails when that happens.
  * Rounds (the default): a member escape-signs only a proposal stamped at
    most 5 s ahead of its clock, so the escape block is member 1's, stamped
    on time.
"""
import time

import feature_pos_round_second_certificate as sc

PARENT_BLOCK_SECONDS = 600
AHEAD = 7100


class PosRoundEscapeFarPairTest(sc.PosRoundSecondCertificateTest):
    def set_test_params(self):
        super().set_test_params()

    def mine_parent(self, blocks, step):
        parent = self.nodes[0]
        addr = parent.getnewaddress()
        for _ in range(blocks):
            self.parent_time += step
            parent.setmocktime(self.parent_time)
            self.generatetoaddress(parent, 1, addr, sync_fun=self.no_op)

    def run_test(self):
        m1 = self.nodes[1]
        online = [1, 2, 3]
        self.log.info("Engine: %s; 60 s spacing, window 6,750 ms, six seats, quorum four" % self.options.engine)
        self.wait_until(lambda: m1.getblockcount() >= sc.N + 1, timeout=900)
        for i in (4, 5, 6):
            self.stop_node(i)
        self.log.info("Members 4-6 down; members 2 and 3 restart stamping %d s ahead" % AHEAD)
        for i in (2, 3):
            self.stop_node(i)
            self.restart_member(i, ["-posbyzantinestampfloor=%d" % AHEAD])
        self.wait_until(lambda: all(len(self.nodes[i].getpeerinfo()) >= 2 for i in online), timeout=60)
        time.sleep(70)
        stalled = m1.getblockcount()
        time.sleep(70)
        assert m1.getblockcount() == stalled, "the height did not stall"
        h = stalled + 1
        self.log.info("Height %d stalls; Bitcoin meets the condition" % h)
        self.mine_parent(3, PARENT_BLOCK_SECONDS)
        self.wait_until(lambda: all(self.nodes[i].getblockcount() >= h for i in online), timeout=900)
        now = time.time()
        esc = m1.getblockhash(h)
        hdr = m1.getblockheader(esc)
        ahead = hdr["time"] - now
        self.log.info("  the escape block %s at %d: stamped %+.0f s from the clock when it connected (certified %s)"
                      % (esc[:16], h, ahead, hdr["poscertified"]))
        assert ahead <= 5, "an escape block stamped %.0f s ahead connected at height %d" % (ahead, h)
        if self.options.engine == "rounds":  # today's engine has no escape form of its own
            assert sc.certificate_round(m1.getblockheader(esc, False)) == "escape", "height %d did not escape" % h
        self.log.info("The escape block at %d is stamped on time" % h)
        for link in self.links:
            link.close()


if __name__ == '__main__':
    PosRoundEscapeFarPairTest().main()
