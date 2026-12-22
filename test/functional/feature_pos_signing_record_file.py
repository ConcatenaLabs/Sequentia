#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""What the signing record does with a damaged or foreign file at the start
(doc/sequentia/04-proof-of-stake.md, "The signing record").

The MuSig2 committee chain of feature_pos_signing_record_rpc.py; node1 (M)
makes blocks by RPC. Each case edits M's possigned.dat while M is stopped:

unreadable: M signs a block above its tip (a partial signature, the block never
  submitted), which writes the record's height mark (possigned.mark) to cover
  that height before the entry is written, and is killed. The entry, the
  record's last, is then damaged, in two ways:
  - checksum: whole in length but failing its checksum (a synced entry that
    rotted, or an append whose size reached the disk before its contents);
  - length: its length field, which no checksum covers in a legacy frame, made
    to run past the end of the file (a synced entry whose length a torn sector
    damaged looks just like a write that never completed; it is held, never
    dropped).
  M starts, says so, keeps a copy of the file beside the record, and signs
  nothing at any height the mark says the lost entry may be at. Each of those
  heights is decided on its own: the heights its peer certified leave the hold
  as their certificates reach M, and the height above its tip, which no peer
  can certify, is held until one window and two rounds have passed there with
  a peer and no certificate; then M signs there, the hold ends, and a later
  start holds nothing.
newer: the last entry carries a later format's mark: the start is refused and
  says what to do.
chain: the record names another chain's genesis: the start is refused and says
  what to do.
"""

import glob
import hashlib
import os
import shutil
import struct
import time

from feature_pos_signing_record_rpc import PosSigningRecordRpcTest
from test_framework.authproxy import JSONRPCException
from test_framework.test_node import ErrorMatch
from test_framework.util import assert_equal, pos_sign_after_share_lock

BOUND_S = (500 + 25 * 3 + 2 * (700 + 35 * 3)) / 1000.0


def frames(data):
    out, pos = [], 0
    while pos + 8 <= len(data):
        _, n = struct.unpack_from("<II", data, pos)
        out.append((pos, n))
        pos += 12 + n
    return out


class PosSigningRecordFileTest(PosSigningRecordRpcTest):
    def set_test_params(self):
        super().set_test_params()

    def path(self):
        return os.path.join(self.nodes[1].datadir, "elementsregtest", "possigned.dat")

    def generate(self):
        m = self.nodes[1]
        return m.generateposblock(self.stakers[0][0], [w for w, _ in self.stakers[1:]])

    def run_test(self):
        self.generate()
        self.generate()
        self.case_unreadable("checksum", self.flip_last_byte, "is whole but unreadable")
        self.case_unreadable("length", self.length_past_end, "runs past the end of the file")
        self.case_refused("newer", self.mark_newer, "written by a newer version of this software")
        self.case_refused("chain", self.other_chain, "belongs to another chain")

    def flip_last_byte(self, data):
        data[-1] ^= 1  # the last entry's checksum

    def length_past_end(self, data):
        pos, n = frames(data)[-1]
        struct.pack_into("<I", data, pos + 4, n + 4096)

    def case_unreadable(self, name, damage, reported):
        m = self.nodes[1]
        self.generate()
        self.sync_blocks(self.nodes[1:])
        tip = m.getblockcount()
        # M signs at the height above its tip: one partial signature on a block
        # it knows, never submitted, so no peer can certify that height.
        tmpl = self.template(m)
        h = tmpl["height"]
        assert_equal(h, tip + 1)
        msg = tmpl["signhash"]
        wif_for = {pub: wif for wif, pub in self.stakers}
        nonces = [m.musignonce("unreadable%d" % k, wif_for[pk], tmpl["members"], msg)["pubnonce"]
                  for k, pk in enumerate(tmpl["members"])]
        pos_sign_after_share_lock(m.musigpartialsign, "unreadable0", wif_for[tmpl["members"][0]], tmpl["members"],
                                  nonces, msg, tmpl["block"])
        assert_equal(m.getsigningrecord()["height_mark"], h)
        self.sigkill(1)
        with open(self.path(), "rb") as f:
            data = bytearray(f.read())
        damage(data)
        with open(self.path(), "wb") as f:
            f.write(data)
        log_from = os.path.getsize(m.debug_log_path)
        self.start_node(1, extra_args=self.args(1))
        with open(m.debug_log_path, encoding="utf-8", errors="replace") as f:
            f.seek(log_from)
            text = f.read()
        assert reported in text, "%s: the start did not say what it found" % name
        u = m.getsigningrecord()["unreadable"]
        assert os.path.exists(u["copy"]), u
        self.log.info("%s: started; holds heights %d to %d, each for at most %d ms with a peer; copy kept as %s" %
                      (name, u["floor"], u["top"], u["bound_ms"], os.path.basename(u["copy"])))
        assert u["floor"] <= tip, u
        assert_equal(u["top"], h)
        # Catch up with the peer (the block index may have lost blocks to the
        # kill): every height the peer certified leaves the hold as its
        # certificate reaches M, and the next block M is asked for is at the
        # mark, the one height left.
        self.connect_nodes(1, 2)
        self.sync_blocks(self.nodes[1:])
        assert_equal(m.getblockcount(), tip)
        t0 = time.time()
        try:
            r = self.generate()
            raise AssertionError("%s: signed %s at once" % (name, r["hash"]))
        except JSONRPCException as e:
            assert "unreadable entry" in e.error["message"], e.error["message"]
            self.log.info("%s: refused: %s" % (name, e.error["message"]))
        u = m.getsigningrecord()["unreadable"]
        held = u["height"]
        assert_equal(held, h)
        assert_equal(u["released"], h - u["floor"])
        r = None
        while r is None and time.time() < t0 + 30:
            try:
                r = self.generate()
            except JSONRPCException as e:
                assert "unreadable entry" in e.error["message"], e.error["message"]
                time.sleep(0.2)
        assert r, "%s: the hold did not end" % name
        waited = time.time() - t0
        assert waited >= BOUND_S - 0.3, "%s: held only %.2f s" % (name, waited)
        assert_equal(m.getblockheader(r["hash"])["height"], held)
        assert "unreadable" not in m.getsigningrecord()
        self.log.info("%s: held height %d for %.1f s (bound %.2f s), then made %s there" %
                      (name, held, waited, BOUND_S, r["hash"][:16]))
        self.restart_node(1, extra_args=self.args(1))
        assert "unreadable" not in m.getsigningrecord(), "%s: the hold came back at a later start" % name
        os.remove(u["copy"])
        # The restart left M with no peer: connect it again, so that the next
        # case starts, as this one did, with M and its peer in sync.
        self.connect_nodes(1, 2)
        self.sync_blocks(self.nodes[1:])

    def mark_newer(self, data):
        pos, _ = frames(data)[-1]
        data[pos + 3] = ord("3")  # "SGR2" is the round-bound entries' frame, which this version reads

    def other_chain(self, data):
        pos, n = frames(data)[0]
        data[pos + 9] ^= 0xff  # the first byte of the genesis hash the chain entry names
        payload = bytes(data[pos + 8:pos + 8 + n])
        data[pos + 8 + n:pos + 12 + n] = hashlib.sha256(hashlib.sha256(payload).digest()).digest()[:4]

    def case_refused(self, name, edit, expected):
        m = self.nodes[1]
        self.generate()
        self.stop_node(1)
        keep = self.path() + ".keep"
        shutil.copyfile(self.path(), keep)
        with open(self.path(), "rb") as f:
            data = bytearray(f.read())
        edit(data)
        with open(self.path(), "wb") as f:
            f.write(data)
        m.assert_start_raises_init_error(self.args(1), expected, match=ErrorMatch.PARTIAL_REGEX)
        with open(m.debug_log_path, encoding="utf-8", errors="replace") as f:
            line = [ln for ln in f.read().splitlines() if expected in ln][-1]
        self.log.info("%s: start refused: %s" % (name, line.split("Error: ", 1)[-1]))
        shutil.move(keep, self.path())
        self.start_node(1, extra_args=self.args(1))
        assert not glob.glob(self.path() + ".unreadable-*")


if __name__ == "__main__":
    PosSigningRecordFileTest().main()
