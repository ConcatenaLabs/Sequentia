#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A round proposer splitting the committee with two nominations (KR157; §18's owed run).

Six producers at the testnet's block settings (60 s spacing,
-poswindowms=6750), meshed through FS2's tap, which here only forwards.
Member 6 stakes twice the others and runs -posroundtestsplitnomination: as a
round proposer it sends one nomination to half its peers and another, on
another block, to the rest. Members 2 to 5 stop, so that members 1 and 6 hold at
most three of the six seats whatever the draw and the height runs into the
nominated rounds; once member 6 has split a nomination there, they come back.
Pass: the height is certified within three rounds of the quorum's return (a
split costs at most its own round). Today's engine has no nominations, so this
run has no legacy side.
"""
import re
import time

import feature_pos_round_second_certificate as sc


class PosRoundSplitNominationTest(sc.PosRoundSecondCertificateTest):
    def set_test_params(self):
        super().set_test_params()

    def weight_of(self, i):
        return 2 if i == 6 else 1

    def base_args(self, i):
        return super().base_args(i) + (["-posroundtestsplitnomination"] if i == 6 else [])

    def split_rounds(self, height):
        """The rounds of `height` in which member 6 split its nomination, from its log."""
        with open(self.nodes[6].debug_log_path, encoding="utf-8") as f:
            return re.findall(r"test split nomination at height %d round (\d+)" % height, f.read())

    def run_test(self):
        assert self.options.engine == "rounds", "a rounds-only run"
        m1 = self.nodes[1]
        self.wait_until(lambda: m1.getblockcount() >= sc.N + 1, timeout=900)
        for i in (2, 3, 4, 5):
            self.stop_node(i)
        time.sleep(70)
        stalled = m1.getblockcount()
        h = stalled + 1
        time.sleep(60)
        assert m1.getblockcount() == stalled, "the height did not stall"
        self.wait_until(lambda: self.split_rounds(h), timeout=600)
        back_round = m1.getposround()["round"]
        self.log.info("Height %d stalled into round %d; members 2-5 come back" % (h, back_round))
        for i in (2, 3, 4, 5):
            self.restart_member(i)
        self.wait_until(lambda: all(self.nodes[i].getblockcount() >= h for i in sc.MEMBERS), timeout=900)
        # From the certificate itself: only the member that assembled it logs its round.
        cert_round = sc.certificate_round(m1.getblockheader(m1.getblockhash(h), False))
        self.log.info("  certified in round %s; member 6 split its nominations in rounds %s" % (cert_round, self.split_rounds(h)))
        assert isinstance(cert_round, int) and cert_round <= back_round + 3, (back_round, cert_round)
        self.log.info("Certified within three rounds of the quorum's return despite the split")
        for link in self.links:
            link.close()


if __name__ == '__main__':
    PosRoundSplitNominationTest().main()
