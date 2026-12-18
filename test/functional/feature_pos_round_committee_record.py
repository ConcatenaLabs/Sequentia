#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The round committee record (posroundcommittees.dat) across a crash and a reindex.

A certificate for a child of a parent that is not the tip is judged by that
parent's committee record, written when a child of it was checked. Here B and B2
are quorum-certified siblings on P at the round-certificate height N, and the
strict node's tip is B, so B2's certificate is judged by P's record: when it is
there the node asks for B2's body (feature_pos_round_competing_hold). The record
must be there after:

  * a crash right after B connects (SIGKILL, no flush): the node starts on
    whatever its last flush kept, B connects again if it was lost, and P's
    record is written again by that connect;
  * a reindex with the record file deleted: rebuilding the chain from the
    stored blocks checks B against P's state again and writes the record;
  * a flush whose record save fails (KR188 H7): the node stops before its
    coins are written, so the restart connects again, from its last coins
    flush, every block since, and C's connect writes B's record again.
"""

import os
import time

import feature_pos_round_competing_hold as hold
import feature_pos_round_cert_forms as forms
from feature_pos_round_cert_forms import N, msg_poscert
from test_framework.p2p import MESSAGEMAP
from test_framework.util import assert_equal

STRICT = 3


class PosRoundCommitteeRecordTest(hold.PosRoundCompetingHoldTest):
    def set_test_params(self):
        super().set_test_params()

    def strict_args(self, extra=()):
        return self.anchored_args(STRICT, True, ["-posescapestallmtpgap=100000000"] + list(extra))

    def sigkill(self, i):
        n = self.nodes[i]
        n.process.kill()
        n.process.wait()
        n.running = False
        n.process = None
        n.rpc_connected = False
        n.rpc = None

    def asks_for_b2(self, cert_header):
        peer = self.nodes[STRICT].add_p2p_connection(hold.Recorder())
        peer.send_message(msg_poscert(bytes.fromhex(cert_header)))
        peer.sync_with_ping()
        self.wait_until(lambda: len(peer.asked) > 0, timeout=20)
        asked = list(peer.asked)
        self.nodes[STRICT].disconnect_p2ps()
        return asked

    def run_test(self):
        MESSAGEMAP[b"poscert"] = msg_poscert
        _, producer, held, strict = self.nodes
        keys = [w for w, _ in self.stakers]
        self.advance_parent(forms.PARENT_WARMUP_BLOCKS)
        raws = []
        for _ in range(N - 1):
            h, raw = self.produce()
            producer.reconsiderblock(h)
            raws.append(raw)
            for node in (held, strict):
                assert_equal(node.submitblock(raw), None)
        p = strict.getbestblockhash()
        b, b_raw = self.produce()
        time.sleep(1.5)
        b2, b2_raw = self.produce()
        assert b != b2
        q_b = self.sign(b_raw, "quorum", 0, keys[:8])
        q_b2 = self.sign(b2_raw, "quorum", 0, keys[:8])

        self.log.info("A crash right after B connects, before any flush")
        assert_equal(strict.submitblock(q_b["hex"]), None)
        assert_equal(strict.getbestblockhash(), b)
        self.sigkill(STRICT)
        self.start_node(STRICT, extra_args=self.strict_args())
        strict = self.nodes[STRICT]
        restarted_at = strict.getblockcount()
        kept = strict.getbestblockhash() == b
        if not kept:
            # The node has no peers: it is given again what its last flush lost.
            for raw in raws:
                strict.submitblock(raw)
            assert_equal(strict.getbestblockhash(), p)
            assert_equal(strict.submitblock(q_b["hex"]), None)
            assert_equal(strict.getbestblockhash(), b)
        self.log.info("  restarted at height %d (B %s); B2's certificate is judged by P's record: asked %s"
                      % (restarted_at, "kept" if kept else "connected again", self.asks_for_b2(q_b2["header"])))

        self.log.info("A reindex with posroundcommittees.dat deleted")
        self.stop_node(STRICT)
        record = os.path.join(strict.datadir, strict.chain, "posroundcommittees.dat")
        assert os.path.exists(record), "the clean shutdown's flush wrote no record"
        os.remove(record)
        self.start_node(STRICT, extra_args=self.strict_args(["-reindex"]))
        strict = self.nodes[STRICT]
        self.wait_until(lambda: strict.getbestblockhash() == b, timeout=120)
        self.log.info("  rebuilt to B; B2's certificate is judged by P's record again: asked %s" % self.asks_for_b2(q_b2["header"]))

        self.log.info("A flush whose record save fails, with C (a child of B) connected since the last flush")
        # C and C2: quorum-certified siblings on B at N + 1, signed on a node whose tip is B.
        producer.reconsiderblock(b)  # produce() left it invalidated on the unscheduled producer
        self.nodes[2].submitblock(q_b["hex"])
        assert_equal(producer.getbestblockhash(), b)
        assert_equal(self.nodes[2].getbestblockhash(), b)
        c, c_raw = self.produce()
        time.sleep(1.5)
        c2, c2_raw = self.produce()
        q_c = self.sign(c_raw, "quorum", 0, keys[:8])
        q_c2 = self.sign(c2_raw, "quorum", 0, keys[:8])
        assert_equal(strict.submitblock(q_c["hex"]), None)
        assert_equal(strict.getbestblockhash(), c)
        record = os.path.join(strict.datadir, strict.chain, "posroundcommittees.dat")
        blocker = record + ".new"
        os.makedirs(blocker)
        try:
            strict.gettxoutsetinfo()
        except Exception:
            pass
        strict.process.wait(timeout=60)
        strict.running = False
        strict.process = None
        strict.rpc_connected = False
        strict.rpc = None
        os.rmdir(blocker)
        with open(strict.debug_log_path, encoding="utf-8") as fh:
            log_before = len(fh.read().splitlines())
        self.start_node(STRICT, extra_args=self.strict_args())
        strict = self.nodes[STRICT]
        restarted_at = strict.getblockcount()
        with open(strict.debug_log_path, encoding="utf-8") as fh:
            reconnected = any("UpdateTip: new best=%s" % c in line for line in fh.read().splitlines()[log_before:])
        if strict.getbestblockhash() != c:
            for raw in raws:
                strict.submitblock(raw)
            strict.submitblock(q_b["hex"])
            assert_equal(strict.submitblock(q_c["hex"]), None)
        assert_equal(strict.getbestblockhash(), c)
        self.log.info("  the node stopped and restarted (tip at height %d; C %s after the restart); C2's certificate is judged by B's record: asked %s"
                      % (restarted_at, "connected again" if reconnected else "not connected again", self.asks_for_b2(q_c2["header"])))

if __name__ == '__main__':
    PosRoundCommitteeRecordTest().main()
