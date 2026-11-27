#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A flood of later rounds' prevotes moves no member (§5: no skip; RV111's skip flood, §18's owed run).

Six producers at the testnet's block settings (60 s spacing,
-poswindowms=6750), meshed through FS2's tap, which here only forwards.
Member 6 stakes twice the others and runs -posroundtestfutureflood=20: every
round it signs and sends, unrecorded, prevotes for the next twenty rounds.
Under a design that let D seats' messages move a member to a later round (the
skip FZ2 had), that flood kept heights from certifying. Pass: each of six
heights is certified in round 0 or 1, on time. Today's engine has no rounds to
skip, so this run has no legacy side.
"""
import re
import time

import feature_pos_round_second_certificate as sc

HEIGHTS = 6


class PosRoundFutureFloodTest(sc.PosRoundSecondCertificateTest):
    def set_test_params(self):
        super().set_test_params()

    def weight_of(self, i):
        return 2 if i == 6 else 1

    def base_args(self, i):
        return super().base_args(i) + (["-posroundtestfutureflood=20"] if i == 6 else [])

    def run_test(self):
        assert self.options.engine == "rounds", "a rounds-only run"
        m1 = self.nodes[1]
        self.wait_until(lambda: m1.getblockcount() >= sc.N + 1, timeout=900)
        start = m1.getblockcount()
        t0 = time.time()
        self.wait_until(lambda: m1.getblockcount() >= start + HEIGHTS, timeout=HEIGHTS * 300)
        took = time.time() - t0
        rounds = {}
        for i in sc.MEMBERS:
            with open(self.nodes[i].debug_log_path, encoding="utf-8") as f:
                for m in re.finditer(r"certified block ([0-9a-f]{64}) at height (\d+) \(round (-?\d+)", f.read()):
                    rounds.setdefault(int(m.group(2)), int(m.group(3)))
        self.log.info("Heights %d-%d certified in %.0f s; certificate rounds: %s"
                      % (start + 1, start + HEIGHTS, took, {h: rounds.get(h) for h in range(start + 1, start + HEIGHTS + 1)}))
        for h in range(start + 1, start + HEIGHTS + 1):
            assert m1.getblockheader(m1.getblockhash(h))["poscertified"], h
            assert rounds.get(h) is not None and rounds[h] <= 1, (h, rounds.get(h))
        self.log.info("Every height certified in round 0 or 1 under the flood")
        for link in self.links:
            link.close()


if __name__ == '__main__':
    PosRoundFutureFloodTest().main()
