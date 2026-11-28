#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A key showing its prevotes late at the Bitcoin condition (§8; §18's owed run).

Six producers at the testnet's block settings (60 s spacing,
-poswindowms=6750), meshed through FS2's tap, which here only forwards;
quorum four. Members 4 and 5 stop, so the quorum online needs member 6, which
runs -posroundtestlateprevotems=30000: its prevotes leave 30 s after it
records them, too late each round for a polka, so the height stalls. Bitcoin
then meets the condition. Pass: the escape block within the rest of the round
and one round more (bounded here by 220 s). Today's engine has no prevotes, so
this run has no legacy side.
"""
import time

import feature_pos_round_second_certificate as sc

PARENT_BLOCK_SECONDS = 600


class PosRoundLatePrevotesTest(sc.PosRoundSecondCertificateTest):
    def set_test_params(self):
        super().set_test_params()

    def base_args(self, i):
        return super().base_args(i) + (["-posroundtestlateprevotems=30000"] if i == 6 else [])

    def run_test(self):
        assert self.options.engine == "rounds", "a rounds-only run"
        m1, parent = self.nodes[1], self.nodes[0]
        self.wait_until(lambda: m1.getblockcount() >= sc.N + 1, timeout=1800)
        for i in (4, 5):
            self.stop_node(i)
        time.sleep(70)
        stalled = m1.getblockcount()
        time.sleep(90)
        assert m1.getblockcount() == stalled, "the height did not stall with member 6's prevotes late"
        h = stalled + 1
        addr = parent.getnewaddress()
        for _ in range(3):
            self.parent_time += PARENT_BLOCK_SECONDS
            parent.setmocktime(self.parent_time)
            self.generatetoaddress(parent, 1, addr, sync_fun=self.no_op)
        t0 = time.time()
        self.log.info("Height %d stalled (member 6 shows its prevotes 30 s late); Bitcoin meets the condition" % h)
        self.wait_until(lambda: m1.getblockcount() >= h, timeout=600)
        took = time.time() - t0
        b = m1.getblockhash(h)
        w = m1.getblock(b)["signblock_witness_asm"].split()
        self.log.info("  height %d: %s %.0f s after the condition (escape form: %s)" % (h, b[:16], took, w[1] == "86"))
        assert sc.certificate_round(m1.getblockheader(b, False)) == "escape", "height %d was not an escape block" % h
        assert took <= 220, "the escape took %.0f s" % took
        for link in self.links:
            link.close()


if __name__ == '__main__':
    PosRoundLatePrevotesTest().main()
