#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A committee proposal that carries an early claim (doc/sequentia/bitcoin-payment-proof.md 6.4).

Three nodes each hold one of the three committee keys (quorum two) and gossip proposals; a bitcoind is the
parent chain. Between two blocks a Bitcoin block with a payment is mined, and the claim of that payment, with a
proof ending at that block, reaches the next leader (the lowest VRF draw). The block at that height is the
first to record the Bitcoin block, and the leader takes the claim from its early set. Both other members hold,
before the claim reaches them:

  (a) the same claim;
  (b) a made-up unchecked variant: the same txid, with a proof of a header nobody mined, one past Bitcoin's tip;
  (c) another checked variant: the same txid, signed again.

In each the block at that height must be the leader's, holding the leader's claim, and no node may log that it
excluded a leader. Before the fix, in (b) both members refused the honest claim while holding the made-up one,
rebuilt the proposal with it, judged the leader's block invalid and excluded the leader; in (c) they rebuilt it
with their own variant.

Requires Bitcoin Core, named by PARENT_BITCOIND (default /usr/local/bin/bitcoind).
"""

import hashlib
import os
import struct
import time

from feature_btc_payment_proof import (SIGHASH_DEFAULT, TaprootSignatureHash, merkle_branch, payment_record,
                                       sign_schnorr, strip_btc_tx)
from feature_btc_payment_proof_pos import BtcPaymentProofPosTest
from test_framework.authproxy import JSONRPCException
from test_framework.util import assert_equal

OP_TRUE_WSH = b"\x00\x20" + hashlib.sha256(b"\x51").digest()
HELD_EARLY = -37
# -posblockspacing once the committee runs: the quiet seconds in which a case is set up. BTCPAY_POS_SPACING and
# BTCPAY_POS_ARGS run it at other settings (the testnet's: 60, "-poswindowms=6750").
SPACING = int(os.environ.get("BTCPAY_POS_SPACING", "12"))


class BtcPaymentProposalTest(BtcPaymentProofPosTest):
    def set_test_params(self):
        super().set_test_params()
        self.num_nodes = 3

    def seq_args(self, extra=None):
        args = [a for a in super().seq_args() if not a.startswith("-posaggcommittee")]
        return args + ["-posbls=1", "-con_max_block_sig_size=4000"] + (extra or [])

    def setup_network(self, split=False):
        super().setup_network(split)
        self.add_nodes(2, [self.seq_args()] * 2, chain=["elementsregtest"] * 2)
        for i in (1, 2):
            self.start_node(i)
        self.connect_nodes(0, 1)
        self.connect_nodes(0, 2)
        self.connect_nodes(1, 2)

    def committee_args(self, i, spacing_from):
        return self.seq_args(["-posproducer", "-posproducerkey=%s" % self.stakers[i][0],
                              "-posblockspacing=%d" % SPACING, "-posblockspacingheight=%d" % spacing_from] +
                             os.environ.get("BTCPAY_POS_ARGS", "").split())

    def start_committee(self):
        """From blocks made by RPC on node 0 to the gossip committee: each node produces with its own key."""
        self.sync_blocks()
        spacing_from = self.nodes[0].getblockcount() + 2
        rates = self.nodes[0].getfeeexchangerates()
        for i in range(3):
            self.restart_node(i, self.committee_args(i, spacing_from))
        self.nodes[0].loadwallet("w")
        for n in self.nodes:
            n.setfeeexchangerates(rates)
        self.connect_nodes(0, 1)
        self.connect_nodes(0, 2)
        self.connect_nodes(1, 2)
        self.committee = True
        self.wait_height(spacing_from + 1)

    def wait_height(self, h, timeout=None):
        timeout = timeout or max(180, 5 * SPACING)   # a few block spacings
        self.wait_until(lambda: all(n.getblockcount() >= h for n in self.nodes), timeout=timeout)

    def mine(self, n=1, node=None):
        if not getattr(self, "committee", False):
            return super().mine(n, node)
        h = self.nodes[0].getblockcount()
        self.wait_height(h + n)
        return [self.nodes[0].getblockhash(x) for x in range(h + 1, h + n + 1)]

    def leader_of_next(self):
        draws = []
        for i, n in enumerate(self.nodes):
            s = n.getposslot()
            draws.append((bytes.fromhex(s["keys"][0]["vrf"])[::-1], i, s["height"]))
        assert_equal(len({d[2] for d in draws}), 1)
        return min(draws)[1], draws[0][2]

    def send_held(self, node, tx):
        try:
            node.sendrawtransaction(tx.serialize().hex())
        except JSONRPCException as e:
            assert_equal(e.error["code"], HELD_EARLY)
            return
        raise AssertionError("expected the held-early answer for %s" % tx.hash)

    def held_wtxid(self, node, txid):
        for c in node.getbtcpaymentearly()["claims"]:
            if c["txid"] == txid:
                return c["wtxid"]
        return None

    def fake_claim(self, lock, prev_hash, height, fee):
        """A claim of `lock` whose proof is of a payment in a header nobody mined, at `height`."""
        b = self.btc_rpc()
        pay_txid = self.pay(lock["addr"], lock["amount"])
        pay = strip_btc_tx(bytes.fromhex(b.getrawtransaction(pay_txid, False)))
        vout = [o["n"] for o in b.getrawtransaction(pay_txid, True)["vout"]
                if o["scriptPubKey"].get("address") == lock["addr"]][0]
        cb = b"made-up coinbase bytes, never parsed"
        d = lambda x: hashlib.sha256(hashlib.sha256(x).digest()).digest()
        leaves = [d(cb), d(pay)]
        header = (struct.pack("<i", 0x20000000) + bytes.fromhex(prev_hash)[::-1] + d(leaves[0] + leaves[1]) +
                  struct.pack("<I", int(time.time())) + struct.pack("<I", 0x207fffff) + struct.pack("<I", 0))
        rec = payment_record(height, lock["C"], header, hashlib.sha256(cb).digest(), 1, merkle_branch(leaves, 1),
                             merkle_branch(leaves, 0), pay)
        return self.claim(lock, rec, vout, fee=fee, out_spk=OP_TRUE_WSH)

    def resigned(self, tx, lock):
        """The same claim, signed again: one txid, another witness."""
        from test_framework.messages import CTransaction
        out = CTransaction(tx)
        sighash = TaprootSignatureHash(out, [lock["txout"]], SIGHASH_DEFAULT, self.genesis, 0, scriptpath=True,
                                       script=lock["claim"])
        out.wit.vtxinwit[0].scriptWitness.stack[-3] = sign_schnorr(lock["sk_b"], sighash, aux=os.urandom(32))
        out.rehash()
        assert_equal(out.hash, tx.hash)
        assert out.getwtxid() != tx.getwtxid()
        return out

    def debug_log(self, i):
        return os.path.join(self.nodes[i].datadir, "elementsregtest", "debug.log")

    def proposal_case(self, kind):
        """kind: "same", "unchecked" or "checked": what both members hold before the claim reaches them."""
        attempts = []
        for attempt in range(3):
            lock = self.fresh_lock()
            self.sync_blocks()
            pay_txid = self.pay(lock["addr"], lock["amount"])
            h0 = self.nodes[0].getblockcount()
            self.wait_height(h0 + 1)          # just after a block: SPACING seconds before the next
            leader, height = self.leader_of_next()
            members = [i for i in range(3) if i != leader]
            bh = self.btc_mine(1)[0]
            bth = self.btc_rpc().getblockheader(bh)["height"]
            pr = self.proof_for(pay_txid, lock["C"], bh, link=False)
            claim = self.claim(lock, pr["record"], self.vout_paying(pay_txid, lock["addr"], bh), fee=20000,
                               out_spk=OP_TRUE_WSH)
            variant = {"same": claim, "unchecked": self.fake_claim(lock, bh, bth + 1, 20000),
                       "checked": self.resigned(claim, lock)}[kind]
            assert_equal(variant.hash, claim.hash)
            for i in members:
                self.send_held(self.nodes[i], variant)
            self.send_held(self.nodes[leader], claim)
            logs = [len(open(self.debug_log(i), encoding="utf8").read().splitlines()) for i in range(3)]
            placed = (all(n.getblockcount() == height - 1 for n in self.nodes) and
                      self.held_wtxid(self.nodes[leader], claim.hash) == claim.getwtxid() and
                      all(self.held_wtxid(self.nodes[i], claim.hash) == variant.getwtxid() for i in members))
            self.wait_height(height)
            blk = self.nodes[0].getblock(self.nodes[0].getblockhash(height), 2)
            anchored = self.nodes[0].getblockheader(blk["hash"])["anchorhash"] == bh
            held = [t["hash"] for t in blk["tx"] if t["txid"] == claim.hash]
            excluded = [line for i in range(3) for line in open(self.debug_log(i), encoding="utf8").read().splitlines()[logs[i]:]
                        if "excluding its leader" in line]
            row = (attempt, leader, height, placed, anchored, held[0] if held else None, len(excluded))
            attempts.append(row)
            self.log.info("    %s: attempt %d, leader node %d at height %d, placed %s, anchored at the payment %s; "
                          "block holds %s; %d exclusion(s)", kind, *row)
            if not placed or not anchored:
                self.mine(2)
                continue
            assert held, "the block at %d holds no claim (attempts: %s)" % (height, attempts)
            assert_equal(held[0], claim.getwtxid())
            assert_equal(excluded, [])
            self.results.append((self.current, "%s: leader node %d's block at %d holds its claim; no exclusion" %
                                 (kind, leader, height)))
            self.mine(2)
            return
        raise AssertionError("the case was not reached: %s" % attempts)

    def run_test(self):
        try:
            self.results = []
            self.setup_chain_state()
            for n in self.nodes[1:]:
                n.setfeeexchangerates(self.nodes[0].getfeeexchangerates())
            self.step("committee")
            self.start_committee()
            only = os.environ.get("BTCPAY_CASES")
            for kind in only.split(",") if only else ["same", "unchecked", "checked"]:
                self.step("proposal_" + kind)
                self.proposal_case(kind)
        finally:
            self.write_results()
            self.stop_bitcoind()


if __name__ == '__main__':
    BtcPaymentProposalTest().main()
