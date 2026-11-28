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
import struct
import time

import feature_pos_round_second_certificate as sc

HEIGHTS = 6
FLOOD = 20


class FloodCountingTap(sc.Tap):
    """Counts, per height, the rounds of the prevotes that crossed it."""

    def __init__(self, rounds):
        super().__init__(rounds)
        self.prevote_rounds = {}  # height -> {round}

    def frame(self, cmd, payload):
        if cmd == b"posprevote" and len(payload) >= 40:
            height, = struct.unpack_from("<I", payload, 0)
            rnd, = struct.unpack_from("<I", payload, 36)
            with self.lock:
                self.prevote_rounds.setdefault(height, set()).add(rnd)


class PosRoundFutureFloodTest(sc.PosRoundSecondCertificateTest):
    def set_test_params(self):
        super().set_test_params()

    def make_tap(self, rounds):
        return FloodCountingTap(rounds)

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
        with self.tap.lock:
            crossed = {h: sorted(r for r in self.tap.prevote_rounds.get(h, set()) if r >= 2) for h in range(start + 1, start + HEIGHTS + 1)}
        self.log.info("Prevotes for rounds 2 and later that crossed the tap, per height: %s" % {h: len(r) for h, r in crossed.items()})
        for h in range(start + 1, start + HEIGHTS + 1):
            assert m1.getblockheader(m1.getblockhash(h))["poscertified"], h
            assert rounds.get(h) is not None and rounds[h] <= 1, (h, rounds.get(h))
            # Every height certified in round 0 or 1, so a prevote of round 2
            # or later is the flood's: at least FLOOD rounds of it went out.
            assert len(crossed[h]) >= FLOOD, "the flood did not cross at height %d: rounds %s" % (h, crossed[h])
        self.log.info("Every height certified in round 0 or 1 under the flood")
        for link in self.links:
            link.close()


if __name__ == '__main__':
    PosRoundFutureFloodTest().main()
