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
import re
import time

import feature_pos_round_second_certificate as sc
from feature_pos_round_second_certificate import MEMBERS

AHEAD = 150
HEIGHTS = 8
MAX_HEIGHTS = 16


class PosRoundStampAheadTest(sc.PosRoundSecondCertificateTest):
    def set_test_params(self):
        super().set_test_params()

    def base_args(self, i):
        args = super().base_args(i)
        return args + (["-posbyzantinestampfloor=%d" % AHEAD] if i in (5, 6) else [])

    def proposed_ahead(self, heights):
        """The heights at which member 5 or 6 gossiped a proposal stamped AHEAD s past the floor."""
        out = set()
        for i in (5, 6):
            with open(self.nodes[i].debug_log_path, encoding="utf-8") as f:
                for m in re.finditer(r"BYZANTINE stamping proposal at height (\d+)", f.read()):
                    if int(m.group(1)) in heights:
                        out.add(int(m.group(1)))
        return out

    def run_test(self):
        m1 = self.nodes[1]
        self.log.info("Engine: %s; 60 s spacing, window 6,750 ms, six seats; members 5 and 6 stamp %d s ahead" % (self.options.engine, AHEAD))
        self.wait_until(lambda: m1.getblockcount() >= sc.N + 1, timeout=900)
        start = m1.getblockcount()
        seen = {}
        worst = (0, None)
        # At least HEIGHTS heights, and on until one of them had a proposal
        # stamped ahead (two of six leaders miss eight heights about 4 % of the
        # time), up to MAX_HEIGHTS.
        deadline = time.time() + MAX_HEIGHTS * 60 * 4
        while time.time() < deadline:
            tip = m1.getblockcount()
            now = time.time()
            for h in range(start + 1, tip + 1):
                if h in seen:
                    continue
                hdr = m1.getblockheader(m1.getblockhash(h))
                seen[h] = (hdr["time"], now, hdr.get("poscertified"))
                ahead = hdr["time"] - now
                if ahead > worst[0]:
                    worst = (ahead, h)
                self.log.info("  height %d: stamped %+.0f s from when first seen; certified %s" % (h, ahead, hdr.get("poscertified")))
            if tip >= start + MAX_HEIGHTS or (tip >= start + HEIGHTS and self.proposed_ahead(range(start + 1, tip + 1))):
                break
            time.sleep(1)
        tip = m1.getblockcount()
        assert tip >= start + HEIGHTS, "the chain did not advance %d heights" % HEIGHTS
        ahead_at = sorted(self.proposed_ahead(range(start + 1, tip + 1)))
        self.log.info("Heights %d-%d; proposals stamped %d s ahead gossiped at %s; largest stamp ahead of the clock at first sight: %.0f s (height %s)"
                      % (start + 1, tip, AHEAD, ahead_at, worst[0], worst[1]))
        assert ahead_at, "no proposal stamped ahead was made in %d heights: the case was not reached" % (tip - start)
        assert worst[0] <= 5, "a block stamped %.0f s ahead was certified at height %s" % worst
        self.log.info("No block stamped more than 5 s ahead in %d heights" % (tip - start))
        for link in self.links:
            link.close()

if __name__ == '__main__':
    PosRoundStampAheadTest().main()
