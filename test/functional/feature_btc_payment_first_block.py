#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A claim mined in the first block that records its payment's Bitcoin block.

doc/sequentia/bitcoin-payment-proof.md 6.4. A claim whose proof ends at a Bitcoin
block above the tip's anchor is held beside the mempool (the early set), relayed,
and offered to block assembly when the block's own anchor is that Bitcoin block.

A real bitcoind is the parent chain. Node 0 produces; node 1 has the rule never
active; node 2 is the buyer's node, connected to node 0 only, and is restarted
with the settings a case needs. Requires Bitcoin Core (PARENT_BITCOIND).
"""

import hashlib
import os
import time

import struct
from decimal import Decimal

from feature_btc_payment_proof import (BtcPaymentProofTest, SIGHASH_DEFAULT, TaprootSignatureHash, merkle_branch,
                                       payment_record, sign_schnorr, strip_btc_tx)
from test_framework.messages import (COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, CTxOutAsset, CTxOutValue,
                                     CTxOutWitness)
from test_framework.address import program_to_witness
from test_framework.authproxy import JSONRPCException
from test_framework.messages import msg_tx
from test_framework.p2p import P2PInterface
from test_framework.util import assert_equal, assert_raises_rpc_error

# A P2WSH output anyone can spend with the witness script OP_TRUE: the buyer's
# destination, so that its onward spend needs no key.
OP_TRUE_WSH = b"\x00\x20" + hashlib.sha256(b"\x51").digest()
# sendrawtransaction's answer for a transaction held in the early set: relayed, not in the mempool.
HELD_EARLY = -37


class BtcPaymentFirstBlockTest(BtcPaymentProofTest):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3

    def setup_network(self, split=False):
        super().setup_network(split)
        self.add_nodes(1, [self.seq_args()], chain=["elementsregtest"])
        self.start_node(2)
        self.connect_nodes(2, 0)
        self.nodes[2].createwallet(wallet_name="w", descriptors=True)

    def setup_chain_state(self):
        super().setup_chain_state()
        self.nodes[2].setfeeexchangerates(self.nodes[0].getfeeexchangerates())
        self.sync_blocks()

    def run_test(self):
        try:
            self.results = []
            self.setup_chain_state()
            only = os.environ.get("BTCPAY_CASES")
            cases = only.split(",") if only else [
                "first_block_by_relay", "anchor_reaches_it", "payment_leaves_bitcoin", "bound_and_expiry",
                "failing_candidate", "revenue_decides", "inactive_holds_nothing",
                "held_answer_sets_no_wallet_state", "follower_fee_ceiling", "replacement_pays_for_what_it_removes",
                "lighter_proof_replaces", "follower_cannot_cost_its_claim", "claim_alone_when_its_package_fails",
                "skipped_target_goes_to_the_reattacher", "unchecked_never_displaces_checked",
                "sequentia_reorg_while_held", "orphan_follower_by_p2p", "subsidy_in_the_fee_range"]
            for name in cases:
                self.step(name)
                getattr(self, name)()
        finally:
            self.write_results()
            self.stop_bitcoind()

    # ------------------------------------------------------------ helpers
    def send_held(self, node, tx, **kw):
        """sendrawtransaction for a claim or follower the early set holds: the call fails with its own code."""
        n = self.nodes[node] if isinstance(node, int) else node
        try:
            n.sendrawtransaction(hexstring=tx.serialize().hex(), **kw)
        except JSONRPCException as e:
            assert_equal(e.error["code"], HELD_EARLY)
            assert "held early" in e.error["message"], e.error["message"]
            return
        raise AssertionError("expected the held-early answer for %s" % tx.hash)

    def early(self, node):
        return self.nodes[node].getbtcpaymentearly()

    def early_txids(self, node):
        return {c["txid"] for c in self.early(node)["claims"]}

    def restart_buyer(self, extra=None):
        self.restart_node(2, self.seq_args(extra))
        self.nodes[2].loadwallet("w")
        self.nodes[2].setfeeexchangerates(self.nodes[0].getfeeexchangerates())
        self.connect_nodes(2, 0)
        self.sync_blocks()
        # The re-attach thread's first tick reads the Bitcoin snapshot.
        time.sleep(2)

    def clear(self):
        """Mine on node 0 until no early claim or mempool transaction is left anywhere."""
        for _ in range(10):
            self.mine(1)
            self.sync_blocks()
            if all(self.early(i)["count"] == 0 for i in (0, 2)) and \
                    all(self.nodes[i].getmempoolinfo()["size"] == 0 for i in (0, 2)):
                return
            time.sleep(1.5)
        raise AssertionError("early sets or mempools not empty: %s %s" % (self.early(0), self.early(2)))

    def child_of(self, parent, vout, fee):
        """A spend of parent's output vout (an OP_TRUE_WSH output) to another one."""
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin.append(CTxIn(COutPoint(int(parent.hash, 16), vout), nSequence=0xfffffffd))
        asset = CTxOutAsset(b"\x01" + bytes.fromhex(self.asset)[::-1])
        amount = parent.vout[vout].nValue.getAmount()
        tx.vout.append(CTxOut(CTxOutValue(amount - fee), OP_TRUE_WSH, asset))
        tx.vout.append(CTxOut(CTxOutValue(fee), b"", asset))
        tx.wit.vtxinwit.append(CTxInWitness())
        tx.wit.vtxinwit[0].scriptWitness.stack = [b"\x51"]
        tx.wit.vtxoutwit = [CTxOutWitness() for _ in tx.vout]
        tx.rehash()
        return tx

    def locks(self, n):
        out = [self.fresh_lock() for _ in range(n)]
        self.sync_blocks()
        return out

    def early_claims(self, locks, fees, out_spk=OP_TRUE_WSH):
        """Pay each lock, mine the payments in ONE Bitcoin block (no Sequentia block after it), and
        build each claim with a proof ending at that block itself (no link)."""
        pays = [self.pay(lk["addr"], lk["amount"]) for lk in locks]
        bh = self.btc_mine(1)[0]
        h = self.btc_rpc().getblockheader(bh)["height"]
        claims = []
        self.proofs = []
        for lk, txid, fee in zip(locks, pays, fees):
            pr = self.proof_for(txid, lk["C"], bh, link=False)
            assert_equal(pr["links"], [])
            vout = self.vout_paying(txid, lk["addr"], bh)
            self.proofs.append((pr["record"], vout))
            claims.append(self.claim(lk, pr["record"], vout, fee=fee, out_spk=out_spk))
        return claims, bh, h

    def wait_held(self, node, txid, verified=True, deps=None, timeout=60):
        def held():
            for c in self.early(node)["claims"]:
                if c["txid"] == txid and (not verified or c["verified"]) and \
                        (deps is None or len(c["dependents"]) == deps):
                    return c
            return None
        return self.wait_for(held, "node %d holds %s early" % (node, txid), timeout)

    def coinbase_fee(self, blockhash, node=0):
        blk = self.nodes[node].getblock(blockhash, 2)
        return sum(Decimal_to_atoms(o["value"]) for o in blk["tx"][0]["vout"]
                   if o.get("asset") == self.asset)

    # -------------------------------------------------------------- cases
    def first_block_by_relay(self):
        """The fill and its child reach the producer by relay, from the buyer's node, before any
        block records P's Bitcoin block, and are mined in the first block that does."""
        lk, = self.locks(1)
        (claim,), bh, h = self.early_claims([lk], [5000])
        kid = self.child_of(claim, 0, 3000)
        b2 = self.nodes[2]
        tip_anchor = self.anchor_of(b2.getbestblockhash(), b2)
        assert tip_anchor < h, (tip_anchor, h)
        # Before: the mempool refuses it (the tip's anchor is below P's block).
        res = b2.testmempoolaccept([claim.serialize().hex()])[0]
        assert_equal(res["reject-reason"], "btcpay-not-in-anchor-chain")
        # The buyer's node takes it, and its child, beside the mempool.
        self.send_held(b2, claim)
        self.send_held(b2, kid)
        assert claim.hash not in b2.getrawmempool() and kid.hash not in b2.getrawmempool()
        c2 = self.wait_held(2, claim.hash, deps=1)
        assert_equal((c2["target_height"], c2["target_hash"]), (h, bh))
        # By relay, the producer holds both (it is connected to node 2 only through P2P).
        c0 = self.wait_held(0, claim.hash, deps=1)
        assert_equal(c0["dependents"], [kid.hash])
        assert claim.hash not in self.nodes[0].getrawmempool()
        # The producer's next block records P's block, and carries the fill and its child.
        def counters():
            peers = self.nodes[2].getpeerinfo()
            return (sum(p["bytesrecv_per_msg"].get("cmpctblock", 0) for p in peers),
                    sum(p["bytessent_per_msg"].get("getblocktxn", 0) for p in peers))
        cmpct0, asked0 = counters()
        blk = self.mine(1)[0]
        hdr = self.nodes[0].getblockheader(blk)
        prev = self.nodes[0].getblockheader(hdr["previousblockhash"])
        assert_equal(hdr["anchorheight"], h)
        assert prev["anchorheight"] < h
        txs = self.nodes[0].getblock(blk)["tx"]
        assert claim.hash in txs and kid.hash in txs, txs
        assert txs.index(claim.hash) < txs.index(kid.hash)
        self.sync_blocks()
        assert_equal(self.nodes[2].getbestblockhash(), blk)
        # The buyer's node rebuilt the compact block from its early set: it asked for no transaction (RV108 F3).
        cmpct1, asked1 = counters()
        assert cmpct1 > cmpct0, "no compact block received"
        assert_equal(asked1, asked0)
        # The producer collected both fees in the asset.
        fees = self.coinbase_fee(blk)
        assert fees >= 8000, fees
        self.wait_for(lambda: self.early(0)["count"] == 0 and self.early(2)["count"] == 0, "early sets emptied")
        self.results.append((self.current, "fill and child in block %d, the first anchored at %d; %d in fees" %
                             (hdr["height"], h, fees)))

    def anchor_reaches_it(self):
        """A block that records P's Bitcoin block without the claim (its producer never saw it):
        the claim enters the mempool in the ordinary way, with its child, and is mined next."""
        lk, = self.locks(1)
        (claim,), bh, h = self.early_claims([lk], [5000])
        kid = self.child_of(claim, 0, 3000)
        self.send_held(2, claim)
        self.send_held(2, kid)
        self.wait_held(0, claim.hash, deps=1)
        # Node 1 (rule never active, never holding claims) produces the block recording P's block.
        n1 = self.nodes[1]
        b = self.generatetoaddress(n1, 1, n1.getnewaddress(), sync_fun=self.no_op)[0]
        assert_equal(n1.getblockheader(b)["anchorheight"], h)
        self.sync_blocks()
        assert claim.hash not in self.nodes[0].getblock(b)["tx"]
        self.wait_for(lambda: {claim.hash, kid.hash} <= set(self.nodes[0].getrawmempool()), "claim and child in the mempool")
        self.wait_for(lambda: claim.hash not in self.early_txids(0), "left the early set")
        nb = self.mine(1)[0]
        txs = self.nodes[0].getblock(nb)["tx"]
        assert claim.hash in txs and kid.hash in txs
        self.sync_blocks()
        self.clear()

    def payment_leaves_bitcoin(self):
        """A held claim whose Bitcoin block leaves Bitcoin's best chain is dropped."""
        lk, = self.locks(1)
        (claim,), bh, h = self.early_claims([lk], [5000])
        self.send_held(2, claim)
        self.wait_held(0, claim.hash)
        b = self.btc_rpc()
        b.invalidateblock(bh)
        # A rival block at the same height without the payment, and one more on top.
        b.generateblock(self.bminer.getnewaddress(), [])
        b.generateblock(self.bminer.getnewaddress(), [])
        self.wait_for(lambda: claim.hash not in self.early_txids(0) and claim.hash not in self.early_txids(2),
                      "dropped on both nodes")
        assert self.debug_lines(self.nodes[0], "its Bitcoin block left this node's Bitcoin best chain"), "no log line"
        blk = self.mine(1)[0]
        assert claim.hash not in self.nodes[0].getblock(blk)["tx"]
        assert claim.hash not in self.nodes[0].getrawmempool()
        b.reconsiderblock(bh)  # the shorter branch stays behind
        self.sync_blocks()
        self.clear()

    def bound_and_expiry(self):
        """At most -btcpayearlymaxcount held, the lowest fee rate dropped; a claim below every held
        one not held; every entry gone once it has waited -btcpayearlyexpiry seconds."""
        self.restart_buyer(["-btcpayearlymaxcount=2", "-btcpayearlyexpiry=20"])
        lks = self.locks(4)
        claims, bh, h = self.early_claims(lks, [4000, 6000, 8000, 2000])
        b2 = self.nodes[2]
        for c in claims[:3]:
            self.send_held(b2, c)
        self.wait_for(lambda: self.early_txids(2) == {claims[1].hash, claims[2].hash}, "the two best held")
        assert_equal(self.early(2)["count"], 2)
        assert self.debug_lines(b2, "dropped for a claim ranking higher"), "no drop line"
        # Below every held entry: refused, with the reason the mempool gave.
        assert_raises_rpc_error(-26, "btcpay-not-in-anchor-chain", b2.sendrawtransaction, claims[3].serialize().hex())
        assert claims[3].hash not in self.early_txids(2)
        t0 = time.time()
        self.wait_for(lambda: self.early(2)["count"] == 0, "expired", timeout=60)
        waited = time.time() - t0
        assert self.debug_lines(b2, "leaves the early set: expired"), "no expiry line"
        self.results.append((self.current, "cap 2 held the two best of three; expiry after %.1f s more" % waited))
        self.restart_buyer()
        self.clear()

    def failing_candidate(self):
        """A candidate that fails at assembly is dropped and the rest of the template stays: by the
        producer's own check, and (with the check off) by building the template again without it."""
        for nocheck in (False, True):
            self.restart_buyer(["-btcpayearlynocheck=1"] if nocheck else None)
            b2 = self.nodes[2]
            # A lock whose refund is valid now: its floor is already reached.
            node = self.nodes[0]
            btc_tip = self.btc_rpc().getblockcount()
            lk = self.new_lock(50_000_000, self.anchor_of(node.getbestblockhash()), btc_tip + 20, self.reached_floor())
            self.mine(1)
            lk["C"] = self.lock_coin_anchor(lk)
            self.sync_blocks()
            (claim,), bh, h = self.early_claims([lk], [3000])
            self.send_held(b2, claim)
            self.wait_held(2, claim.hash)
            # A refund of the same coin, paying more per vB, and a plain transaction.
            refund = self.refund(lk, fee=20000)
            b2.sendrawtransaction(refund.serialize().hex())
            plain = self.nodes[0].sendtoaddress(address=self.nodes[2].getnewaddress(), amount=1, assetlabel=self.asset,
                                                fee_asset_label=self.asset)
            self.wait_for(lambda: {refund.hash, plain} <= set(b2.getrawmempool()), "mempool filled")
            blk = self.generatetoaddress(b2, 1, b2.getnewaddress(), sync_fun=self.no_op)[0]
            txs = b2.getblock(blk)["tx"]
            assert_equal(b2.getblockheader(blk)["anchorheight"], h)
            assert refund.hash in txs and plain in txs, txs
            assert claim.hash not in txs
            if nocheck:
                assert self.debug_lines(b2, "early claim package(s) failed validation"), "no rebuild line"
            else:
                assert self.debug_lines(b2, "not taken: the block already spends"), "no skip line"
            self.results.append((self.current, "nocheck=%s: block %s has the refund and the plain spend" % (nocheck, blk[:16])))
            self.sync_blocks()
            self.restart_buyer()
            self.clear()

    def plain_txs(self, n, fee_rate):
        out = []
        for _ in range(n):
            out.append(self.nodes[0].sendtoaddress(address=self.nodes[2].getnewaddress(), amount=1,
                                                   assetlabel=self.asset, fee_asset_label=self.asset, fee_rate=fee_rate))
        self.wait_for(lambda: set(out) <= set(self.nodes[2].getrawmempool()), "plain spends relayed")
        return out

    def revenue_decides(self):
        """In a full block, a claim paying less per vB than the mempool's packages is left out, and one
        paying more goes in ahead of them."""
        b2 = self.nodes[2]
        self.clear()
        self.generatetoaddress(b2, 1, b2.getnewaddress(), sync_fun=self.no_op)
        reserved = b2.getmininginfo()["currentblockweight"]
        self.sync_blocks()
        for rate_claim, rate_plain, expect_in in ((2, 40, False), (60, 4, True)):
            lk, = self.locks(1)
            plain = self.plain_txs(2, rate_plain)
            vplain = sum(b2.getmempoolentry(t)["vsize"] for t in plain)
            (probe,), _, _ = self.early_claims([lk], [1000])
            vclaim = probe.get_vsize()
            claim = self.reclaim(lk, probe, rate_claim * vclaim)
            if expect_in:
                # Room for the claim and one plain spend, not both plain spends.
                room = 4 * (vclaim + max(b2.getmempoolentry(t)["vsize"] for t in plain)) + 8
            else:
                # Room for both plain spends, not the claim.
                room = 4 * vplain + 2 * vclaim
            self.restart_buyer(["-blockmaxweight=%d" % (reserved + room)])
            self.wait_for(lambda: set(plain) <= set(b2.getrawmempool()), "plain spends kept across the restart")
            for _ in range(10):
                try:
                    self.send_held(b2, claim)
                except Exception:
                    pass
                if claim.hash in self.early_txids(2):
                    break
                time.sleep(1)
            self.wait_held(2, claim.hash)
            blk = self.generatetoaddress(b2, 1, b2.getnewaddress(), sync_fun=self.no_op)[0]
            txs = b2.getblock(blk)["tx"]
            got = [t for t in plain if t in txs]
            if expect_in:
                assert claim.hash in txs, txs
                assert_equal(len(got), 1)
                assert txs.index(claim.hash) < txs.index(got[0])
            else:
                assert claim.hash not in txs, txs
                assert_equal(len(got), 2)
                assert self.debug_lines(b2, "not taken: no room left in the block"), "no room line"
            self.results.append((self.current, "claim %d/vB vs plain %d/vB: claim %s, %d plain" %
                                 (rate_claim, rate_plain, "in" if claim.hash in txs else "out", len(got))))
            self.sync_blocks()
            self.restart_buyer()
            self.clear()

    def reclaim(self, lk, probe, fee):
        record = probe.wit.vtxinwit[0].peginWitness.stack[0]
        vout = probe.wit.vtxinwit[0].scriptWitness.stack[0]
        vout = int.from_bytes(vout, "little") if vout else 0
        return self.claim(lk, record, vout, fee=fee, out_spk=OP_TRUE_WSH)

    def inactive_holds_nothing(self):
        """Node 1 (the rule never active) holds nothing, though it was offered every claim above."""
        assert_equal(self.early(1)["count"], 0)
        assert not self.debug_lines(self.nodes[1], "held early"), "node 1 held a claim"
        lk, = self.locks(1)
        (claim,), bh, h = self.early_claims([lk], [5000])
        assert_raises_rpc_error(-26, None, self.nodes[1].sendrawtransaction, claim.serialize().hex())
        assert_equal(self.early(1)["count"], 0)
        self.clear()

    # ------------------------------------------------------- round 2 cases
    def wide_claim(self, lock, record, vout, fee, extra):
        """A claim of the lock with `extra` more outputs (a heavier transaction), signed by the buyer."""
        tx = self.claim(lock, record, vout, fee=fee, out_spk=OP_TRUE_WSH)
        asset = CTxOutAsset(b"\x01" + bytes.fromhex(self.asset)[::-1])
        each = 1000
        tx.vout[0].nValue = CTxOutValue(tx.vout[0].nValue.getAmount() - each * extra)
        for _ in range(extra):
            tx.vout.insert(1, CTxOut(CTxOutValue(each), OP_TRUE_WSH, asset))
        tx.wit.vtxoutwit = [CTxOutWitness() for _ in tx.vout]
        tap, script = lock["tap"], lock["claim"]
        sighash = TaprootSignatureHash(tx, [lock["txout"]], SIGHASH_DEFAULT, self.genesis, 0, scriptpath=True, script=script)
        stack = tx.wit.vtxinwit[0].scriptWitness.stack
        stack[-3] = sign_schnorr(lock["sk_b"], sighash)
        tx.rehash()
        return tx

    def held_answer_sets_no_wallet_state(self):
        """RV108 F6, KR153 3: a held claim gets its own answer, and the receiving wallet records nothing."""
        b2 = self.nodes[2]
        lk, = self.locks(1)
        addr = b2.getnewaddress()
        spk = bytes.fromhex(b2.getaddressinfo(addr)["scriptPubKey"])
        before = b2.getbalances()["mine"]["untrusted_pending"].get(self.asset, 0)
        (claim,), bh, h = self.early_claims([lk], [5000], out_spk=spk)
        self.send_held(b2, claim)
        self.wait_held(2, claim.hash)
        assert claim.hash not in b2.getrawmempool()
        assert_raises_rpc_error(-5, None, b2.gettransaction, claim.hash)
        assert_equal(b2.getbalances()["mine"]["untrusted_pending"].get(self.asset, 0), before)
        self.wait_held(0, claim.hash)  # relayed to the producer before its block
        blk = self.mine(1)[0]
        self.sync_blocks()
        assert claim.hash in self.nodes[0].getblock(blk)["tx"]
        self.wait_for(lambda: b2.gettransaction(claim.hash)["confirmations"] == 1, "the wallet sees it once mined")
        self.results.append((self.current, "held: code -37, wallet records nothing; mined: wallet sees it"))
        self.clear()

    def follower_fee_ceiling(self):
        """RV108 F4, KR153 4: the caller's fee ceiling applies to a follower."""
        b2 = self.nodes[2]
        lk, = self.locks(1)
        (claim,), bh, h = self.early_claims([lk], [5000])
        self.send_held(b2, claim)
        self.wait_held(2, claim.hash)
        dear = self.child_of(claim, 0, 2_000_000)
        assert_raises_rpc_error(-25, "Fee exceeds maximum", b2.sendrawtransaction, dear.serialize().hex())
        self.wait_held(2, claim.hash, deps=0)
        self.send_held(b2, dear, maxfeerate=0)
        self.wait_held(2, claim.hash, deps=1)
        self.results.append((self.current, "follower over the ceiling refused; with maxfeerate=0 held"))
        self.clear()

    def replacement_pays_for_what_it_removes(self):
        """KR153 1: a claim on a held claim's coin replaces it only by paying more in all, not only per vB."""
        b2 = self.nodes[2]
        lk, = self.locks(1)
        (base,), bh, h = self.early_claims([lk], [5000])
        record, vout = self.proofs[0]
        wide = self.wide_claim(lk, record, vout, 20000, 40)
        self.send_held(b2, wide)
        held = self.wait_held(2, wide.hash)
        small = self.claim(lk, record, vout, fee=8000, out_spk=bytes.fromhex(b2.getaddressinfo(b2.getnewaddress())["scriptPubKey"]))
        assert 8000 / small.get_vsize() > held["rank"] + 1, (small.get_vsize(), held)
        assert_raises_rpc_error(-26, "btcpay-not-in-anchor-chain", b2.sendrawtransaction, small.serialize().hex())
        assert self.debug_lines(b2, "does not cover the 20000"), "no total-fee line"
        assert_equal(self.early_txids(2), {wide.hash})
        dear = self.claim(lk, record, vout, fee=21000, out_spk=bytes.fromhex(b2.getaddressinfo(b2.getnewaddress())["scriptPubKey"]))
        self.send_held(b2, dear)
        self.wait_for(lambda: self.early_txids(2) == {dear.hash}, "replaced by the claim paying more in all")
        self.results.append((self.current, "wide 20000 (%d vB) kept against 8000 (%d vB); replaced by 21000" %
                             (wide.get_vsize(), small.get_vsize())))
        self.clear()

    def lighter_proof_replaces(self):
        """6.2's rule in the early set: a lighter proof of the same claim replaces a heavier one, not the reverse."""
        b2 = self.nodes[2]
        lk, = self.locks(1)
        amount = Decimal(lk["amount"]) / Decimal(100000000)
        outs = {lk["addr"]: amount}
        for _ in range(40):
            outs[self.bminer.getnewaddress()] = Decimal("0.0001")
        heavy_txid = self.bbuyer.sendmany("", outs)
        light_txid = self.pay(lk["addr"], lk["amount"])
        bh = self.btc_mine(1)[0]
        heavy, light = [self.proof_for(t, lk["C"], bh, link=False) for t in (heavy_txid, light_txid)]
        ch = self.claim(lk, heavy["record"], self.vout_paying(heavy_txid, lk["addr"], bh), out_spk=OP_TRUE_WSH)
        cl = self.claim(lk, light["record"], self.vout_paying(light_txid, lk["addr"], bh), out_spk=OP_TRUE_WSH)
        assert_equal(ch.hash, cl.hash)
        self.send_held(b2, ch)
        assert_equal(self.wait_held(2, ch.hash)["wtxid"], ch.getwtxid())
        self.send_held(b2, cl)
        self.wait_for(lambda: [c["wtxid"] for c in self.early(2)["claims"]] == [cl.getwtxid()], "the lighter proof held")
        assert_raises_rpc_error(-26, None, b2.sendrawtransaction, ch.serialize().hex())
        assert_equal([c["wtxid"] for c in self.early(2)["claims"]], [cl.getwtxid()])
        self.results.append((self.current, "weight %d replaced by %d; the heavier refused after" % (ch.get_weight(), cl.get_weight())))
        self.clear()

    def follower_cannot_cost_its_claim(self):
        """RV108 F5, KR153 2: a follower never lowers its claim's rank, and the bound drops the follower, not the claim."""
        self.restart_buyer(["-btcpayearlymaxcount=2"])
        b2 = self.nodes[2]
        la, lb = self.locks(2)
        (a, b), bh, h = self.early_claims([la, lb], [4000, 6000])
        self.send_held(b2, a)
        self.send_held(b2, b)
        ra = self.wait_held(2, a.hash)["rank"]
        self.wait_held(2, b.hash)
        cheap = self.child_of(a, 0, 200)  # above the relay minimum, far below the claim per vB
        try:
            self.send_held(b2, cheap)
        except AssertionError:
            pass
        assert self.debug_lines(b2, "dependent(s) of early claim %s dropped: the set is full" % a.hash), "no follower drop line"
        held = {c["txid"]: c for c in self.early(2)["claims"]}
        assert set(held) == {a.hash, b.hash}, held
        assert_equal(held[a.hash]["dependents"], [])
        assert_equal(held[a.hash]["rank"], ra)
        self.results.append((self.current, "cap 2: the follower dropped, the claim kept at rank %.3f" % ra))
        self.restart_buyer()
        self.clear()

    def claim_alone_when_its_package_fails(self):
        """RV108 F5, KR153 2: when the claim with its follower cannot go in, the claim goes in alone."""
        n0 = self.nodes[0]
        x_txid = n0.sendtoaddress(address=program_to_witness(0, hashlib.sha256(b"\x51").digest()), amount=1,
                                  assetlabel=self.asset, fee_asset_label=self.asset)
        lk, = self.locks(1)
        xt = n0.getrawtransaction(x_txid, True)
        xv = [o["n"] for o in xt["vout"] if o["scriptPubKey"]["hex"] == OP_TRUE_WSH.hex()][0]
        x_amount = int(Decimal(str(xt["vout"][xv]["value"])) * 100000000)
        (claim,), bh, h = self.early_claims([lk], [5000])
        asset = CTxOutAsset(b"\x01" + bytes.fromhex(self.asset)[::-1])
        follower = CTransaction()
        follower.nVersion = 2
        follower.vin = [CTxIn(COutPoint(int(claim.hash, 16), 0), nSequence=0xfffffffd),
                        CTxIn(COutPoint(int(x_txid, 16), xv), nSequence=0xfffffffd)]
        fee = 60000
        follower.vout = [CTxOut(CTxOutValue(claim.vout[0].nValue.getAmount() + x_amount - fee), OP_TRUE_WSH, asset),
                         CTxOut(CTxOutValue(fee), b"", asset)]
        follower.wit.vtxinwit = [CTxInWitness(), CTxInWitness()]
        for w in follower.wit.vtxinwit:
            w.scriptWitness.stack = [b"\x51"]
        follower.wit.vtxoutwit = [CTxOutWitness() for _ in follower.vout]
        follower.rehash()
        self.send_held(0, claim)
        self.send_held(0, follower)
        held = self.wait_held(0, claim.hash, deps=1)
        assert held["rank"] > 5000 / claim.get_vsize(), held  # with the follower it pays more
        rival = self.child_of(self.tx_of(x_txid), xv, 300000)
        n0.sendrawtransaction(rival.serialize().hex())
        blk = self.mine(1)[0]
        txs = n0.getblock(blk)["tx"]
        assert rival.hash in txs and claim.hash in txs and follower.hash not in txs, txs
        assert self.debug_lines(n0, "early claim with dependents %s not taken: the block already spends" % claim.hash)
        self.results.append((self.current, "package refused for its follower's spent coin; the claim went in alone"))
        self.sync_blocks()
        self.clear()

    def tx_of(self, txid):
        from test_framework.messages import tx_from_hex
        t = tx_from_hex(self.nodes[0].getrawtransaction(txid))
        t.rehash()
        return t

    def skipped_target_goes_to_the_reattacher(self):
        """RV108 F2: the chain anchors past the claim's target without recording it; the re-attacher relinks it."""
        lk, = self.locks(1)
        (claim,), bh, h = self.early_claims([lk], [5000])
        self.send_held(2, claim)
        self.wait_held(0, claim.hash)
        self.btc_mine(1)  # a second Bitcoin block before any Sequentia block
        blk = self.mine(1)[0]
        assert_equal(self.anchor_of(blk), h + 1)
        assert claim.hash not in self.nodes[0].getblock(blk)["tx"]
        self.wait_for(lambda: claim.hash in self.nodes[0].getrawmempool(), "relinked by the re-attacher", timeout=60)
        assert self.debug_lines(self.nodes[0], "handed to the re-attacher"), "no hand-off line"
        nb = self.mine(1)[0]
        assert claim.hash in self.nodes[0].getblock(nb)["tx"]
        self.results.append((self.current, "target %d skipped by anchor %d; relinked and mined in the next block" % (h, h + 1)))
        self.sync_blocks()
        self.clear()

    def fake_claim(self, lock, prev_hash, height):
        """A claim on `lock` whose proof is of a Bitcoin payment never mined, in a header nobody mined, at `height`."""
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
        return self.claim(lock, rec, vout, fee=20000, out_spk=OP_TRUE_WSH)

    def unchecked_never_displaces_checked(self):
        """RV108 F1: a made-up target one past the daemon's tip is held unchecked in its own bound, never relayed,
        never displaces a checked claim, and is dropped after 30 s."""
        self.restart_buyer(["-btcpayearlymaxcount=1"])
        b2 = self.nodes[2]
        honest_lock, attacker_lock = self.locks(2)
        self.disconnect_nodes(2, 0)
        (honest,), bh, h = self.early_claims([honest_lock], [5000])
        self.send_held(b2, honest)
        self.wait_held(2, honest.hash)
        fake = self.fake_claim(attacker_lock, bh, h + 1)
        peer = b2.add_p2p_connection(P2PInterface())
        t0 = time.time()
        peer.send_message(msg_tx(fake))
        peer.sync_with_ping()
        e = self.early(2)
        held = {c["txid"]: c for c in e["claims"]}
        assert fake.hash in held and not held[fake.hash]["verified"], e
        assert honest.hash in held and held[honest.hash]["verified"], e
        assert_equal((e["count"], e["unchecked_count"]), (1, 1))
        self.connect_nodes(2, 0)
        time.sleep(6)
        assert fake.hash not in self.early_txids(0), "an unchecked entry was relayed"
        self.wait_for(lambda: fake.hash not in self.early_txids(2), "the made-up entry dropped", 60)
        assert self.debug_lines(b2, "was not found on this node's Bitcoin best chain in time"), "no timeout line"
        assert honest.hash in self.early_txids(2)
        self.results.append((self.current, "unchecked held apart, never relayed, dropped after %.1f s; checked kept" %
                             (time.time() - t0)))
        peer.peer_disconnect()
        self.restart_buyer()
        self.clear()

    def sequentia_reorg_while_held(self):
        """RV108 item 11: a Sequentia reorganization while a claim waits: kept while its coin stands, dropped when
        the block making its lock coin is disconnected."""
        n0 = self.nodes[0]
        lk, = self.locks(1)
        lock_block = n0.getrawtransaction(lk["txid"], True)["blockhash"]
        self.mine(1)  # a block above the lock's, to disconnect alone
        self.sync_blocks()
        (claim,), bh, h = self.early_claims([lk], [5000])
        self.send_held(0, claim)
        self.wait_held(0, claim.hash)
        tip = n0.getbestblockhash()
        assert tip != lock_block
        n0.invalidateblock(tip)
        time.sleep(3)
        assert claim.hash in self.early_txids(0), "dropped while its coin stood"
        n0.reconsiderblock(tip)
        n0.invalidateblock(lock_block)
        self.wait_for(lambda: claim.hash not in self.early_txids(0), "dropped with its lock coin's block")
        assert self.debug_lines(n0, "a coin it spends is spent or missing on the active chain")
        n0.reconsiderblock(lock_block)
        self.results.append((self.current, "kept across a reorganization above its coin; dropped when its coin's block left"))
        self.sync_blocks()
        self.clear()

    def orphan_follower_by_p2p(self):
        """RV108 item 11: the follower arrives by P2P before its claim; it waits as an orphan and is held with it."""
        n0 = self.nodes[0]
        lk, = self.locks(1)
        (claim,), bh, h = self.early_claims([lk], [5000])
        kid = self.child_of(claim, 0, 3000)
        time.sleep(2)
        peer = n0.add_p2p_connection(P2PInterface())
        peer.send_message(msg_tx(kid))
        peer.sync_with_ping()
        assert kid.hash not in self.early_txids(0)
        peer.send_message(msg_tx(claim))
        peer.sync_with_ping()
        self.wait_held(0, claim.hash, deps=1)
        assert self.debug_lines(n0, "held to follow an early claim"), "no orphan line"
        peer.peer_disconnect()
        blk = self.mine(1)[0]
        txs = n0.getblock(blk)["tx"]
        assert claim.hash in txs and kid.hash in txs
        self.results.append((self.current, "orphan follower held with its claim and mined with it"))
        self.sync_blocks()
        self.clear()

    def subsidy_in_the_fee_range(self):
        """KR153 5: the early package's money-range check counts the block subsidy, as ConnectBlock does."""
        b2 = self.nodes[2]
        policy = b2.dumpassetlabels()["bitcoin"]
        traded = self.asset
        self.asset = policy  # a lock, and a claim fee, in the subsidy's asset
        try:
            lk, = self.locks(1)
            (claim,), bh, h = self.early_claims([lk], [5000])
        finally:
            self.asset = traded
        # Node 2's subsidy 1,000 atoms below the money limit (a custom chain's is 400,000,000 coins), unhalved at
        # this height (it halves every 150 blocks by default): with the claim's 5,000 the coinbase would exceed it.
        self.restart_buyer(["-con_blocksubsidy=39999999999999000", "-con_nsubsidyhalvinginterval=1000000"])
        self.send_held(b2, claim)
        self.wait_held(2, claim.hash)
        rng0 = len(self.debug_lines(b2, "not taken: the block's fees would leave the valid range"))
        rebuilt0 = len(self.debug_lines(b2, "early claim package(s) failed validation"))  # earlier cases' lines
        b2.getblocktemplate({"rules": ["segwit"]})
        assert len(self.debug_lines(b2, "not taken: the block's fees would leave the valid range")) > rng0, "no range line"
        assert_equal(len(self.debug_lines(b2, "early claim package(s) failed validation")), rebuilt0)
        self.results.append((self.current, "skipped by the range check with the subsidy; no rebuild"))
        self.restart_buyer()
        self.clear()


def Decimal_to_atoms(v):
    from decimal import Decimal
    return int(Decimal(str(v)) * 100000000)


if __name__ == '__main__':
    BtcPaymentFirstBlockTest().main()
