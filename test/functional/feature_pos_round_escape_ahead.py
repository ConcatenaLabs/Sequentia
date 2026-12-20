#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""An escape block stamped two hours ahead is deferred (§5, A.38; §18's owed run).

At an escape height a key with one seat signs the escape form on its own
proposal, stamped just under consensus's two-hour limit: one seat suffices for
the escape form, so without the rule its stamp would set the chain's clock two
hours ahead. Pass: the honest node defers it (time-too-new, soft), connects the
honest escape block at its own stamp, then the next height at once; it asks its peers
for headers again only once its clock comes within 5 s of the deferred stamp.
"""

import struct
import time

import feature_pos_round_cert_forms as forms
from feature_pos_round_cert_forms import N
from test_framework.p2p import MESSAGEMAP, P2PInterface
from test_framework.util import assert_equal

AHEAD = 2 * 60 * 60 - 120  # under MAX_FUTURE_BLOCK_TIME, so it reaches the escape rule


def raw_message(name):
    """A message carried unread: blocks reach the peer in a form the framework does not parse."""
    class Raw:
        msgtype = name.encode()

        def __init__(self, payload=b""):
            self.payload = payload

        def deserialize(self, f):
            self.payload = f.read()

        def serialize(self):
            return self.payload
    return Raw


for _name in ("block", "cmpctblock", "headers", "blocktxn"):
    MESSAGEMAP[_name.encode()] = raw_message(_name)


class PosRoundEscapeAheadTest(forms.PosRoundCertFormsTest):
    def set_test_params(self):
        super().set_test_params()

    def log_lines(self, node):
        with open(node.debug_log_path, encoding="utf-8") as f:
            return f.read().splitlines()

    def run_test(self):
        _, producer, held, _ = self.nodes
        keys = [w for w, _ in self.stakers]
        self.advance_parent(forms.PARENT_WARMUP_BLOCKS)
        for _ in range(N - 1):
            h, raw = self.produce()
            producer.reconsiderblock(h)
            assert_equal(held.submitblock(raw), None)
        b, b_raw = self.produce()
        producer.reconsiderblock(b)
        assert_equal(held.submitblock(self.sign(b_raw, "quorum", 0, keys[:8])["hex"]), None)
        assert_equal(held.getbestblockhash(), b)
        self.log.info("At N + 1, three parent blocks on: an escape height")
        self.advance_parent(3)
        now = int(time.time())
        producer.setmocktime(now + AHEAD)
        e_ahead, e_ahead_raw = self.produce()
        producer.setmocktime(0)
        e, e_raw = self.produce()
        esc_ahead = self.sign(e_ahead_raw, "escape", 0, keys[:1])
        esc = self.sign(e_raw, "escape", 0, keys[1:])
        stamp = struct.unpack("<I", bytes.fromhex(esc_ahead["header"])[68:72])[0]
        assert stamp > now + AHEAD - 60, stamp - now
        peer = held.add_p2p_connection(P2PInterface())
        logs = len(self.log_lines(held))
        self.log.info("One seat's escape block stamped %d s ahead: deferred" % (stamp - now))
        assert_equal(held.submitblock(esc_ahead["hex"]), "time-too-new")
        assert_equal(held.getbestblockhash(), b)
        # The honest block is stamped at its slot, up to a block spacing ahead:
        # it is taken once within 5 s of the clock, as every escape block is.
        honest_stamp = struct.unpack("<I", bytes.fromhex(esc["header"])[68:72])[0]
        if honest_stamp > time.time() + 5:
            time.sleep(honest_stamp - time.time() - 4)
        self.log.info("The honest escape block, stamped %d s past the clock when it was made: connected" % (honest_stamp - now))
        assert_equal(held.submitblock(esc["hex"]), None)
        assert_equal(held.getbestblockhash(), e)
        assert not held.getblockheader(e)["poscertified"]
        self.log.info("The next height at once")
        producer.reconsiderblock(e)
        c, c_raw = self.produce()
        assert_equal(held.submitblock(self.sign(c_raw, "quorum", 0, keys[:8])["hex"]), None)
        assert_equal(held.getbestblockhash(), c)
        time.sleep(5)
        reasked = [line for line in self.log_lines(held)[logs:] if "for blocks left aside on their anchor" in line]
        assert_equal(reasked, [])
        self.log.info("No header re-ask while the stamp is far; with the clock 4 s short of it, one")
        held.setmocktime(stamp - 4)
        peer.sync_with_ping()
        self.wait_until(lambda: any("for blocks left aside on their anchor" in line for line in self.log_lines(held)[logs:]), timeout=30)
        held.setmocktime(0)


if __name__ == '__main__':
    PosRoundEscapeAheadTest().main()
