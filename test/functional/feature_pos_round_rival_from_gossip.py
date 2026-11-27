#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""No rival certificate from gossip when one proposal is withheld from half the committee (FS3 run 6).

Six unmodified producers at the testnet's block settings (60 s spacing,
-poswindowms=6750), joined in a full mesh through a frame-level tap. At one
target height, for 30 seconds, members 4, 5 and 6 receive no proposal that
members 1, 2 and 3 led (a proposal's leader is the member its first frame
came from), while 1, 2 and 3 receive every proposal; the tap records every
signature on the wire. Up to five heights are tried in turn. No node misbehaves. Once the members have
certified the height, every block signed there whose recorded signatures could
make a certificate goes to an observer O, with them.

  * Legacy engine (--engine=legacy): the two groups sign different blocks round
    by round, and the shares of one block from both groups are on the wire; an
    aggregate of them is a second certificate at that height. The test fails
    when it forms.
  * Rounds (the default): a certificate needs Q seats' precommits of one round,
    so the gossiped precommits make no certificate other than the members'; and
    the members certify within two rounds of the withholding ending.
"""
import itertools
import time

import feature_pos_round_second_certificate as sc
from feature_pos_round_second_certificate import MEMBERS, O, RAW, PosPeer
from test_framework.util import assert_equal

GROUP_TWO = {4, 5, 6}


def group(node):
    return 2 if node in GROUP_TWO else 1
HOLD_SECONDS = 30
SPACING = 60  # -posblockspacing in the FS2 base


class WithholdingTap(sc.Tap):
    def __init__(self, rounds):
        super().__init__(rounds)
        self.withheld_proposal = None   # set once the split begins (the first proposal at the height)
        self.hold_until = None
        self.origin = {}                # block hash -> the member its first proposal frame came from
        self.withheld = 0
        self.target = "never"           # no signature is withheld here

    def proposal(self, payload, is_compact):
        super().proposal(payload, is_compact)

    def withhold(self, block_hash, src, dst):
        with self.lock:
            self.origin.setdefault(block_hash, src)
            if self.height is None:
                return False
            known = self.proposals.get(block_hash)
            if not known or known[0] != self.height:
                return False
            if self.withheld_proposal is None:
                self.withheld_proposal = block_hash  # the hold begins; the test sets its end
            held = (self.hold_until is None or time.time() < self.hold_until) and group(self.origin[block_hash]) == 1 and group(dst) == 2
            self.withheld += held
            return held


class Link(sc.Link):
    def __init__(self, tap, listen_port, target_port, x, y):
        self.x, self.y = x, y
        super().__init__(tap, listen_port, target_port)

    def accept(self):
        import socket
        import threading
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            t = socket.create_connection(("127.0.0.1", self.target))
            for s in (c, t):
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.socks += [c, t]
            threading.Thread(target=self.pump2, args=(c, t, self.x, self.y), daemon=True).start()
            threading.Thread(target=self.pump2, args=(t, c, self.y, self.x), daemon=True).start()

    def pump2(self, src, dst, src_node, dst_node):
        import socket
        import struct
        buf = b""
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                buf += data
                while len(buf) >= 24:
                    n = struct.unpack_from("<I", buf, 16)[0]
                    if len(buf) < 24 + n:
                        break
                    frame, buf = buf[:24 + n], buf[24 + n:]
                    cmd = frame[4:16].rstrip(b"\0")
                    payload = frame[24:]
                    go = True
                    if cmd in (b"posproposal", b"poscmpctprop"):
                        self.tap.proposal(payload, cmd == b"poscmpctprop")
                        h = sc.parse_header(payload)
                        k = len(h["challenge"])
                        block_hash = sc.dsha(payload[:112 + len(sc.compact(k)) + k])[::-1].hex()
                        go = not self.tap.withhold(block_hash, src_node, dst_node)
                    elif cmd == (b"posprecommit" if self.tap.rounds else b"posshare"):
                        self.tap.signature(payload)
                    if go:
                        dst.sendall(frame)
        except OSError:
            pass
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class PosRoundRivalFromGossipTest(sc.PosRoundSecondCertificateTest):
    def set_test_params(self):
        super().set_test_params()

    def make_tap(self, rounds):
        return WithholdingTap(rounds)

    def make_link(self, port, x, y):
        return Link(self.tap, port, sc.p2p_port(y), x, y)

    def run_test(self):
        self.log.info("Engine: %s; 60 s spacing, window 6,750 ms, six seats" % self.options.engine)
        m1 = self.nodes[1]
        self.wait_until(lambda: m1.getblockcount() >= sc.N + 1, timeout=900)
        for attempt in range(1, 6):
            self.attempt(attempt)
        self.log.info("No rival certificate at any of the five heights")
        for link in self.links:
            link.close()

    def attempt(self, attempt):
        rounds = self.options.engine == "rounds"
        m1, o = self.nodes[1], self.nodes[O]
        self.wait_until(lambda: len({self.nodes[i].getbestblockhash() for i in MEMBERS}) == 1, timeout=300)
        # The height after the next: no proposal for it can have been sent yet
        # (one for the next may already be out by the time the tap is armed).
        H = m1.getblockcount() + 2
        base = H - 1
        with self.tap.lock:
            self.tap.withheld_proposal, self.tap.hold_until, self.tap.withheld = None, None, 0
            self.tap.height = H
        self.wait_until(lambda: self.tap.withheld_proposal is not None, timeout=600)
        self.wait_until(lambda: m1.getblockcount() >= base, timeout=120)
        # A height's first proposals leave when its parent connects, a spacing
        # before its slot: the hold runs from the first of them to HOLD_SECONDS
        # past the slot, the same on both engines (the rounds start there).
        slot = m1.getblockheader(m1.getblockhash(base))["time"] + SPACING
        with self.tap.lock:
            self.tap.hold_until = slot + HOLD_SECONDS
        for h in range(o.getblockcount() + 1, base + 1):
            o.submitblock(m1.getblock(m1.getblockhash(h), 0))
        self.wait_until(lambda: time.time() >= self.tap.hold_until, timeout=SPACING + HOLD_SECONDS + 60)
        released = time.time()
        released_round = m1.getposround().get("round") if rounds else None
        self.wait_until(lambda: all(self.nodes[i].getblockcount() >= H for i in MEMBERS), timeout=900)
        with self.tap.lock:
            self.tap.height = None
        took = time.time() - released
        y = m1.getblockhash(H)
        with self.tap.lock:
            sigs = {b: dict(s) for b, s in self.tap.sigs.items()}
            proposals = dict(self.tap.proposals)
        tried = []
        if rounds:
            relay = m1.add_p2p_connection(PosPeer())
            feeder = o.add_p2p_connection(PosPeer())
            for b, s in sigs.items():
                if b not in proposals or proposals[b][0] != H:
                    continue
                had = len(relay.got.get("posproposal", []))
                relay.send_message(RAW["getposprop"](bytes.fromhex(b)[::-1]))
                try:
                    self.wait_until(lambda: len(relay.got.get("posproposal", [])) > had, timeout=20)
                except AssertionError:
                    continue  # member 1 holds no body for it
                feeder.answer = relay.got["posproposal"][-1]
                for payload in s.values():
                    feeder.send_message(RAW["posprecommit"](payload))
                feeder.sync_with_ping()
                tried.append(b)
            time.sleep(10)
            m1.disconnect_p2ps()
            o.disconnect_p2ps()
        else:
            seats_form = sc.solution_has_seats(sc.parse_header(bytes.fromhex(m1.getblockheader(y, False)))["solution"])
            for b, s in sigs.items():
                if b == y or b not in proposals or proposals[b][0] != H or len(s) < 4:
                    continue
                self.tap.sigs[b] = s
                tried.append(b)
                self.legacy_assemble(b, seats_form)
        certified = set()
        for i in list(MEMBERS) + [O]:
            certified |= self.certified_at(self.nodes[i], H)
        self.log.info("Attempt %d, height %d: %d proposal frame(s) withheld; members certified %s, %.1f s after the hold ended; "
                      "blocks tried on the observer %s; certified at %d anywhere: %s"
                      % (attempt, H, self.tap.withheld, y[:16], took, sorted(b[:16] for b in tried), H, sorted(b[:16] for b in certified)))
        assert certified == {y}, "a rival certificate at height %d from gossip: %s" % (H, sorted(certified - {y}))
        if rounds:
            # The round from the certificate itself, as any node holds it (member
            # 1 may have adopted a relayed certificate rather than assembled one).
            certified_round = sc.certificate_round(m1.getblockheader(y, False))
            self.log.info("  the hold ended in round %s; the certificate is of round %s" % (released_round, certified_round))
            assert isinstance(certified_round, int), "the certificate of %s is not a quorum certificate: %s" % (y[:16], certified_round)
            assert certified_round <= released_round + 2, (released_round, certified_round)

if __name__ == '__main__':
    PosRoundRivalFromGossipTest().main()
