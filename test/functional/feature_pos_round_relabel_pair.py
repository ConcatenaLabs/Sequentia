#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A one-seat key re-labelling a five-seat member's votes (A.42; §18's owed run).

Six producers at the testnet's block settings (60 s spacing,
-poswindowms=6750), meshed through FS2's tap, which here only forwards.
Member 1 stakes five times the others. Member 6 registers member 1's BLS key
(its public key and proof of possession) for its own staking key, and runs
-posroundtestrelabel: it sends no vote or share of its own (it lacks member 1's
secret key), and re-sends member 1's under its own member.

Pass: at every height where member 6 holds a seat (getposcommittee gives the
committee's order, the order of a certificate's bitfield), no certificate
names it; member 6's own signature can never be valid, so a bit for it can
only come from the copies. Twelve heights.

  * Rounds (the default): a vote is attributed to its BLS key and filed once
    per key (A.42), so the copy counts member 1's seats once and no
    certificate names member 6.
  * Legacy (--engine=legacy): a share names its staking key and is checked
    against the BLS key that key registered, so the copy is member 6's share,
    and certificates name member 6 too. The test fails.
"""
import time

import feature_pos_round_second_certificate as sc

COPIER = 6
VICTIM = 1
HEIGHTS = 12


def pushes(sol):
    """The data pushes of a certificate solution."""
    out, o = [], 0
    while o < len(sol):
        c = sol[o]
        if 1 <= c <= 75:
            out.append(sol[o + 1:o + 1 + c])
            o += 1 + c
        elif c == 0x4c:
            out.append(sol[o + 2:o + 2 + sol[o + 1]])
            o += 2 + sol[o + 1]
        else:
            out.append(bytes([c]))  # an opcode, e.g. a small number
            o += 1
    return out


def bitfield_of(header_hex):
    """The certificate's bitfield: the push after its 96-byte aggregate."""
    items = pushes(sc.parse_header(bytes.fromhex(header_hex))["solution"])
    for k, item in enumerate(items):
        if len(item) == 96 and k + 1 < len(items):
            return items[k + 1]
    return None


def bit(field, i):
    return bool(field[i // 8] >> (i % 8) & 1) if i // 8 < len(field) else False


class PosRoundRelabelPairTest(sc.PosRoundSecondCertificateTest):
    def set_test_params(self):
        super().set_test_params()

    def weight_of(self, i):
        return 5 if i == VICTIM else 1

    def bls_of(self, i):
        return VICTIM if i == COPIER else i

    def base_args(self, i):
        return super().base_args(i) + (["-posroundtestrelabel"] if i == COPIER else [])

    def run_test(self):
        m2 = self.nodes[2]
        copier = self.stakers[COPIER - 1][1]
        victim = self.stakers[VICTIM - 1][1]
        self.log.info("Engine: %s; member %d registered member %d's BLS key and re-labels" % (self.options.engine, COPIER, VICTIM))
        self.wait_until(lambda: m2.getblockcount() >= sc.N + 1, timeout=900)
        committees = {}
        start = m2.getblockcount()
        deadline = time.time() + HEIGHTS * 300
        while m2.getblockcount() < start + HEIGHTS and time.time() < deadline:
            c = m2.getposcommittee()
            committees.setdefault(c["height"], [x["pubkey"] for x in c["members"]])
            time.sleep(0.5)
        checked, named = 0, []
        for h in range(start + 1, start + HEIGHTS + 1):
            order = committees.get(h)
            if order is None:
                continue
            field = bitfield_of(m2.getblockheader(m2.getblockhash(h), False))
            assert field is not None, h
            assert victim in order and bit(field, order.index(victim)), "the victim's bit is not set at %d: bit order?" % h
            if copier not in order:
                self.log.info("  height %d: member %d holds no seat" % (h, COPIER))
                continue
            checked += 1
            hit = bit(field, order.index(copier))
            self.log.info("  height %d: member %d holds a seat; named in the certificate: %s" % (h, COPIER, hit))
            if hit:
                named.append(h)
        assert checked > 0, "member %d held no seat at any height seen" % COPIER
        assert not named, "certificates name member %d, which signs nothing, at heights %s" % (COPIER, named)
        self.log.info("Member %d held a seat at %d heights and no certificate names it" % (COPIER, checked))
        for link in self.links:
            link.close()

if __name__ == '__main__':
    PosRoundRelabelPairTest().main()
