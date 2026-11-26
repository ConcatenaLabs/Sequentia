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

from feature_btc_payment_proof import BtcPaymentProofTest
from test_framework.messages import (COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, CTxOutAsset, CTxOutValue,
                                     CTxOutWitness)
from test_framework.util import assert_equal, assert_raises_rpc_error

# A P2WSH output anyone can spend with the witness script OP_TRUE: the buyer's
# destination, so that its onward spend needs no key.
OP_TRUE_WSH = b"\x00\x20" + hashlib.sha256(b"\x51").digest()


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
                "failing_candidate", "revenue_decides", "inactive_holds_nothing"]
            for name in cases:
                self.step(name)
                getattr(self, name)()
        finally:
            self.write_results()
            self.stop_bitcoind()

    # ------------------------------------------------------------ helpers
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

    def early_claims(self, locks, fees, mine_btc=True):
        """Pay each lock, mine the payments in ONE Bitcoin block (no Sequentia block after it), and
        build each claim with a proof ending at that block itself (no link)."""
        pays = [self.pay(lk["addr"], lk["amount"]) for lk in locks]
        bh = self.btc_mine(1)[0]
        h = self.btc_rpc().getblockheader(bh)["height"]
        claims = []
        for lk, txid, fee in zip(locks, pays, fees):
            pr = self.proof_for(txid, lk["C"], bh, link=False)
            assert_equal(pr["links"], [])
            claims.append(self.claim(lk, pr["record"], self.vout_paying(txid, lk["addr"], bh), fee=fee,
                                     out_spk=OP_TRUE_WSH))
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
        assert_equal(b2.sendrawtransaction(claim.serialize().hex()), claim.hash)
        assert_equal(b2.sendrawtransaction(kid.serialize().hex()), kid.hash)
        assert claim.hash not in b2.getrawmempool() and kid.hash not in b2.getrawmempool()
        c2 = self.wait_held(2, claim.hash, deps=1)
        assert_equal((c2["target_height"], c2["target_hash"]), (h, bh))
        # By relay, the producer holds both (it is connected to node 2 only through P2P).
        c0 = self.wait_held(0, claim.hash, deps=1)
        assert_equal(c0["dependents"], [kid.hash])
        assert claim.hash not in self.nodes[0].getrawmempool()
        # The producer's next block records P's block, and carries the fill and its child.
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
        self.nodes[2].sendrawtransaction(claim.serialize().hex())
        self.nodes[2].sendrawtransaction(kid.serialize().hex())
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
        self.nodes[2].sendrawtransaction(claim.serialize().hex())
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
            b2.sendrawtransaction(c.serialize().hex())
        self.wait_for(lambda: self.early_txids(2) == {claims[1].hash, claims[2].hash}, "the two best held")
        assert_equal(self.early(2)["count"], 2)
        assert self.debug_lines(b2, "dropped for a claim paying more per vB"), "no drop line"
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
            b2.sendrawtransaction(claim.serialize().hex())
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
                b2.sendrawtransaction(claim.serialize().hex())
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


def Decimal_to_atoms(v):
    from decimal import Decimal
    return int(Decimal(str(v)) * 100000000)


if __name__ == '__main__':
    BtcPaymentFirstBlockTest().main()
