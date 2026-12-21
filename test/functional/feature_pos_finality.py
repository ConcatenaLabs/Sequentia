#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Tests immediate finality (whitepaper §3.8, doc 10 §7).

A quorum-certified block is FINAL: once a block at a height carries a committee
quorum, no SEQ-internal competitor may reorg it — not even one whose certificate
names MORE members (committee equivocation). This is the property the conceptual
creator insisted on ("no reorg even if the same committee later signs another
block at the same height with 70/100"), and it is what makes the immediate-
finality model safe without a longest-chain fallback.

Contrast with feature_pos_fork_choice: there NEITHER sibling is final, so
nothing is being protected and the comparator has the last word (certified
first, then leader VRF score, then block hash). Here the rival, whose
certificate names more members, is a competitor to an already-FINALIZED block,
so the comparator never gets to speak: the finality gate refuses it, logging
bad-fork-prior-to-pos-final, and the finalized tip stands. Those are the only
two regimes; which one applies is decided by whether the incumbent is final,
never by how the rival arrived.
"""

import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, pos_sign_after_share_lock
from test_framework.key import ECKey
from test_framework.address import byte_to_base58


def hash_order(h):
    """The order of uint256::operator<, which the comparator's hash key uses:
    the stored bytes, least significant first, i.e. the displayed hex reversed."""
    return bytes.fromhex(h)[::-1]


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    wif = byte_to_base58(k.get_bytes() + b'\x01', 239)
    pub = k.get_pubkey().get_bytes().hex()
    return wif, pub


class PosFinalityTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        # 3 unit-weight stakers, committee size 3 ⇒ quorum 2. A block certified
        # by 2 members is final; one certified by 3 names more members (which
        # the comparator does not weigh: both are certified). Both nodes hold
        # all staker keys so each can independently certify a competing block.
        self.stakers = [make_staker() for _ in range(3)]
        common = [
            "-con_pos=1", "-posvrf=1", "-posaggcommittee=1",
            "-poscommitteesize=3", "-posslotinterval=1",
            "-signblockscript=51", "-con_blocksubsidy=5000000000",
            "-anyonecanspendaremine=1", "-validatepegin=0",
        ] + ["-staker=%s:1" % pub for _, pub in self.stakers]
        self.extra_args = [common, common]

    def run_test(self):
        n0, n1 = self.nodes
        leader = self.stakers[0][0]
        m1 = self.stakers[1][0]
        m2 = self.stakers[2][0]

        # Shared parent at height 1, synced to both nodes.
        n0.generateposblock(leader, [m1, m2])
        self.sync_blocks()
        parent = n0.getbestblockhash()
        assert_equal(n1.getbestblockhash(), parent)

        # Split the network so each node builds its own height-2 block on the
        # shared parent (simulating the committee equivocating across a partition).
        self.disconnect_nodes(0, 1)

        # n0 finalizes A with a 2-member quorum (>= quorum 2 ⇒ final on n0).
        # A is rebuilt until its hash lies in the upper half of the order, so
        # that each B below has an even chance of ranking first: with A's hash
        # left to chance, 30 tries of B failed about one run in thirty. A
        # rejected A is invalidated about a second after it connected, well
        # inside the three-second window before it could become final.
        for _ in range(30):
            res_a = n0.generateposblock(leader, [m1])
            a = res_a['hash']
            if hash_order(a)[0] >= 0x80:
                break
            stamp = n0.getblockheader(a)['time']
            n0.invalidateblock(a)
            while int(time.time()) <= stamp:
                time.sleep(0.2)
        else:
            raise AssertionError("A never had a hash in the upper half")
        assert_equal(res_a['countersignatures'], 2)
        assert_equal(n0.getbestblockhash(), a)

        # n1 finalizes B with the FULL 3-member committee, a certificate naming
        # more members than A's. Built on the same parent (a competing sibling).
        # Both are certified and share the leader, hence the VRF score, so the
        # comparator ranks the lower hash first: B is rebuilt until it is the
        # lower, so that only the finality gate can keep A.
        for _ in range(30):
            res_b = pos_sign_after_share_lock(n1.generateposblock, leader, [m1, m2])
            b = res_b['hash']
            if hash_order(b) < hash_order(a):
                break
            # The rebuilt block must carry a new time, or it is the same block,
            # now invalid. B may be stamped at the earliest time consensus
            # allows, ahead of the clock, so wait until the clock passes it.
            stamp = n1.getblockheader(b)['time']
            n1.invalidateblock(b)
            while int(time.time()) <= stamp:
                time.sleep(0.2)
        else:
            raise AssertionError("B never had the lower hash")
        assert_equal(res_b['countersignatures'], 3)
        assert_equal(n1.getbestblockhash(), b)
        assert_equal(n1.getblockheader(b)['previousblockhash'], parent)

        # Hand B to n0 directly (as the network would). However many members B's
        # certificate names, the immediate-finality gate must reject it (logging
        # bad-fork-prior-to-pos-final): A is final and cannot be overwritten. The log assertion proves the gate (not mere first-seen)
        # protected A.
        # A becomes final once its observation window (-posfinalitydelayms,
        # default 3 s) has elapsed with no competing quorum certificate in
        # sight; only then does the gate refuse competitors. (Inside the window
        # a competing quorum certificate is proof of equivocation and the
        # deterministic comparator decides: see feature_pos_split_equivocation.)
        self.wait_until(lambda: n0.getposfinality()["finalized_height"] == 2)
        self.wait_until(lambda: n1.getposfinality()["finalized_height"] == 2)
        b_hex = n1.getblock(b, 0)
        with n0.assert_debug_log(["bad-fork-prior-to-pos-final"]):
            n0.submitblock(b_hex)
        assert_equal(n0.getbestblockhash(), a)        # A still final; NO reorg to the 3-member B
        assert_equal(n0.getblockcount(), 2)

        # Symmetrically, n0's A must not reorg n1's finalized B.
        a_hex = n0.getblock(a, 0)
        n1.submitblock(a_hex)
        assert_equal(n1.getbestblockhash(), b)


if __name__ == '__main__':
    PosFinalityTest().main()
