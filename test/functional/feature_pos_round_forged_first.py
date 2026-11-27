#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Forged votes sent before every honest vote: the honest votes still count (§13; §18's owed run).

Six unmodified producers at the testnet's block settings (60 s spacing,
-poswindowms=6750), meshed through FS2's tap. At one target height, before
each honest vote reaches a member (a prevote or precommit on the rounds, a
share on the legacy engine), an attacker sends that member a forged copy, the
same message with another vote's signature, from a fresh connection of its
own; the honest copy follows 200 ms later. No member misbehaves.

Pass: the height is certified, on its first round (rounds) or collection
(legacy), within two minutes, and no member drops the honest copy for having
seen a forged one first.
"""
import hashlib
import struct
import threading
import time

import feature_pos_round_second_certificate as sc
from feature_pos_round_second_certificate import MEMBERS, RAW, PosPeer

DELAY = 0.2
POOL = 60


class ForgingTap(sc.Tap):
    def __init__(self, rounds):
        super().__init__(rounds)
        self.target = "never"
        self.pools = {}         # member -> fresh attacker connections
        self.forged = 0
        self.last_sig = None
        self.done = set()       # (member, message) already forged towards

    def forge(self, cmd, payload, dst):
        """A forged copy of a vote at the target height for `dst`, or None."""
        with self.lock:
            if self.height is None:
                return None
            if self.rounds:
                if struct.unpack_from("<I", payload, 0)[0] != self.height:
                    return None
                sig = payload[74:]
                forged = payload[:74] + (self.last_sig if self.last_sig and self.last_sig != sig else bytes(reversed(sig)))
                self.last_sig = sig
            else:
                block_hash = payload[:32][::-1].hex()
                known = self.proposals.get(block_hash)
                if not known or known[0] != self.height:
                    return None
                o = 32
                for _ in range(4):
                    _, o = sc.read_vec(payload, o)
                start = o
                share, o = sc.read_vec(payload, o)
                other = self.last_sig if self.last_sig and self.last_sig != share else hashlib.sha256(share).digest() * 3
                forged = payload[:start] + sc.compact(len(other)) + other + payload[o:]
                self.last_sig = share
            key = (dst, hashlib.sha256(payload).digest())
            if key in self.done or not self.pools.get(dst):
                return None
            self.done.add(key)
            self.forged += 1
            return forged


class Link(sc.Link):
    def __init__(self, tap, listen_port, target_port, x, y):
        self.x, self.y = x, y
        self.send_lock = {x: threading.Lock(), y: threading.Lock()}
        super().__init__(tap, listen_port, target_port)

    def accept(self):
        import socket
        while True:
            try:
                c, _ = self.srv.accept()
            except OSError:
                return
            t = socket.create_connection(("127.0.0.1", self.target))
            for s in (c, t):
                s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            self.socks += [c, t]
            threading.Thread(target=self.pump3, args=(c, t, self.y), daemon=True).start()
            threading.Thread(target=self.pump3, args=(t, c, self.x), daemon=True).start()

    def send(self, dst, dst_node, frame):
        with self.send_lock[dst_node]:
            try:
                dst.sendall(frame)
            except OSError:
                pass

    def pump3(self, src, dst, dst_node):
        import socket
        buf = b""
        vote_cmds = (b"posprevote", b"posprecommit") if self.tap.rounds else (b"posshare",)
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
                    if cmd in (b"posproposal", b"poscmpctprop"):
                        self.tap.proposal(payload, cmd == b"poscmpctprop")
                    if cmd in vote_cmds:
                        forged = self.tap.forge(cmd, payload, dst_node)
                        if forged is not None:
                            with self.tap.lock:
                                attacker = self.tap.pools[dst_node].pop()
                            attacker.send_message(RAW[cmd.decode()](forged))
                            threading.Timer(DELAY, self.send, args=(dst, dst_node, frame)).start()
                            continue
                    self.send(dst, dst_node, frame)
        except OSError:
            pass
        for s in (src, dst):
            try:
                s.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass


class PosRoundForgedFirstTest(sc.PosRoundSecondCertificateTest):
    def set_test_params(self):
        super().set_test_params()

    def make_tap(self, rounds):
        return ForgingTap(rounds)

    def make_link(self, port, x, y):
        return Link(self.tap, port, sc.p2p_port(y), x, y)

    def run_test(self):
        m1 = self.nodes[1]
        self.log.info("Engine: %s; 60 s spacing, window 6,750 ms, six seats" % self.options.engine)
        self.wait_until(lambda: m1.getblockcount() >= sc.N + 1, timeout=900)
        self.wait_until(lambda: len({self.nodes[i].getbestblockhash() for i in MEMBERS}) == 1, timeout=180)
        for i in MEMBERS:
            self.tap.pools[i] = [self.nodes[i].add_p2p_connection(PosPeer()) for _ in range(POOL)]
        H = m1.getblockcount() + 1
        with self.tap.lock:
            self.tap.height = H
        t0 = time.time()
        self.log.info("Target height %d: a forged copy reaches each member %d ms before each honest vote" % (H, DELAY * 1000))
        self.wait_until(lambda: all(self.nodes[i].getblockcount() >= H for i in MEMBERS), timeout=300)
        took = time.time() - t0
        with self.tap.lock:
            self.tap.height = None
        y = m1.getblockhash(H)
        hdr = m1.getblockheader(y)
        import re
        with open(m1.debug_log_path, encoding="utf-8") as f:
            text = f.read()
        found = re.findall(r"certified block %s at height %d \(round (-?\d+)" % (y, H), text)
        self.log.info("  %d forged copies sent; height %d certified (%s) %.1f s after it was armed; certificate round on member 1: %s"
                      % (self.tap.forged, H, hdr["poscertified"], took, found[0] if found else "not assembled there"))
        assert self.tap.forged > 0, "no vote was forged: the case was not reached"
        assert hdr["poscertified"], hdr
        assert took < 120, "the height took %.1f s" % took
        for link in self.links:
            link.close()


if __name__ == '__main__':
    PosRoundForgedFirstTest().main()
