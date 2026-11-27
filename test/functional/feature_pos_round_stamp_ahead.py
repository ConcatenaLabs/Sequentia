#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A proposal stamped 150 s ahead does not set the chain's clock (§5's stamp bound; §18's owed run).

Six producers at the testnet's block settings (60 s spacing,
-poswindowms=6750), meshed through FS2's tap, which here only forwards.
Members 5 and 6 stamp every proposal they lead 150 s past the earliest stamp
consensus allows (-posbyzantinestampfloor=150, about 150 s ahead of the clock
when they propose), within consensus's two-hour limit. Eight heights.

  * Legacy engine (--engine=legacy): members sign a ranked-first block whatever
    its stamp, so at a height one of the two leads first the chain certifies a
    block stamped about 150 s ahead, and the next height cannot be stamped
    below it. The test fails.
  * Rounds (the default): a member prevotes no proposal stamped more than 5 s
    ahead of its clock, so such a block is never certified, and each height
    starts on time.
"""
import time

import feature_pos_round_second_certificate as sc
from feature_pos_round_second_certificate import MEMBERS

AHEAD = 150
HEIGHTS = 8


class PosRoundStampAheadTest(sc.PosRoundSecondCertificateTest):
    def set_test_params(self):
        super().set_test_params()

    def base_args(self, i):
        args = super().base_args(i)
        return args + (["-posbyzantinestampfloor=%d" % AHEAD] if i in (5, 6) else [])

    def run_test(self):
        m1 = self.nodes[1]
        self.log.info("Engine: %s; 60 s spacing, window 6,750 ms, six seats; members 5 and 6 stamp %d s ahead" % (self.options.engine, AHEAD))
        self.wait_until(lambda: m1.getblockcount() >= sc.N + 1, timeout=900)
        start = m1.getblockcount()
        seen = {}
        worst = (0, None)
        deadline = time.time() + HEIGHTS * 60 * 4
        while m1.getblockcount() < start + HEIGHTS and time.time() < deadline:
            now = time.time()
            for h in range(start + 1, m1.getblockcount() + 1):
                if h in seen:
                    continue
                hdr = m1.getblockheader(m1.getblockhash(h))
                seen[h] = (hdr["time"], now, hdr.get("poscertified"))
                ahead = hdr["time"] - now
                if ahead > worst[0]:
                    worst = (ahead, h)
                self.log.info("  height %d: stamped %+.0f s from when first seen; certified %s" % (h, ahead, hdr.get("poscertified")))
            time.sleep(1)
        assert m1.getblockcount() >= start + HEIGHTS, "the chain did not advance %d heights" % HEIGHTS
        self.log.info("Largest stamp ahead of the clock at first sight: %.0f s (height %s)" % worst)
        assert worst[0] <= 30, "a block stamped %.0f s ahead was certified at height %s" % worst
        self.log.info("No block stamped more than 30 s ahead in %d heights" % HEIGHTS)
        for link in self.links:
            link.close()


if __name__ == '__main__':
    PosRoundStampAheadTest().main()
