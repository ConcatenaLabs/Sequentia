#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A competing certificate for a sibling of the tip holds finality at a round height.

Two quorum-certified siblings B and B2 at the round-certificate height N, on one
parent P (signed with signposroundcert, which keeps no lock: a stand-in for
lying seats). B2's certificate is sent to a node whose tip is P, and to a node
whose tip is B, B2's sibling. Both must judge it by the committee P's state
leaves (the registry for the first; for the second, the record of P written
when it connected B), ask for B2's body, and hold B's finality as for any
competing certificate (§12): judged by its parent's state, never by the
observing node's tip.
"""

import time

import feature_pos_round_cert_forms as forms
from feature_pos_round_cert_forms import N, CertPeer, msg_poscert
from test_framework.p2p import MESSAGEMAP
from test_framework.util import assert_equal


class Recorder(CertPeer):
    def __init__(self):
        super().__init__()
        self.asked = []

    def on_getdata(self, message):
        self.asked.append("getdata")

    def on_getposprop(self, message):
        self.asked.append("getposprop")


class PosRoundCompetingHoldTest(forms.PosRoundCertFormsTest):
    def set_test_params(self):
        super().set_test_params()

    def run_test(self):
        MESSAGEMAP[b"poscert"] = msg_poscert
        _, producer, held, strict = self.nodes
        keys = [w for w, _ in self.stakers]
        self.advance_parent(forms.PARENT_WARMUP_BLOCKS)
        for _ in range(N - 1):
            h, raw = self.produce()
            producer.reconsiderblock(h)
            for node in (held, strict):
                assert_equal(node.submitblock(raw), None)
        b, b_raw = self.produce()
        time.sleep(1.5)
        b2, b2_raw = self.produce()
        assert b != b2
        q_b = self.sign(b_raw, "quorum", 0, keys[:8])
        q_b2 = self.sign(b2_raw, "quorum", 0, keys[:8])

        self.log.info("A node whose tip is P asks for the competing block")
        pc = held.add_p2p_connection(Recorder())
        pc.send_message(msg_poscert(bytes.fromhex(q_b2["header"])))
        pc.sync_with_ping()
        self.wait_until(lambda: len(pc.asked) > 0, timeout=10)
        for node in (held, strict):
            assert_equal(node.submitblock(q_b["hex"]), None)
            assert_equal(node.getbestblockhash(), b)

        self.log.info("A node whose tip is B, B2's sibling, asks for it too, and holds B's finality")
        ps = strict.add_p2p_connection(Recorder())
        ps.send_message(msg_poscert(bytes.fromhex(q_b2["header"])))
        ps.sync_with_ping()
        self.wait_until(lambda: len(ps.asked) > 0, timeout=10)
        time.sleep(5)
        assert strict.getposfinality()["finalized_height"] < N, "B final while a competing certificate is held"


if __name__ == '__main__':
    PosRoundCompetingHoldTest().main()
