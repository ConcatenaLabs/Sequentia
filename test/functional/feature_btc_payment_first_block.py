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
import re
import time

import struct
from decimal import Decimal
from io import BytesIO

from feature_btc_payment_proof import (BtcPaymentProofTest, SIGHASH_DEFAULT, TaprootSignatureHash, merkle_branch,
                                       payment_record, sign_schnorr, strip_btc_tx)
from test_framework.messages import (COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, CTxOutAsset, CTxOutValue,
                                     CTxOutWitness)
from test_framework.address import program_to_witness
from test_framework.authproxy import JSONRPCException
from test_framework.messages import CInv, MSG_WTX, deser_compact_size, msg_inv, msg_tx
from test_framework.p2p import P2PInterface
from test_framework.util import assert_equal, assert_raises_rpc_error

# A P2WSH output anyone can spend with the witness script OP_TRUE: the buyer's
# destination, so that its onward spend needs no key.
OP_TRUE_WSH = b"\x00\x20" + hashlib.sha256(b"\x51").digest()
# sendrawtransaction's answer for a transaction held in the early set: relayed, not in the mempool.
HELD_EARLY = -37


class QuietPeer(P2PInterface):
    """A P2P peer that sends transactions without requesting announced blocks."""
    def on_inv(self, message):
        pass


class TxServer(QuietPeer):
    """A peer that announces transactions by wtxid and serves them when asked, and keeps what it was asked for."""
    def __init__(self):
        super().__init__()
        self.store = {}
        self.asked = []

    def offer(self, tx):
        self.store[int(tx.getwtxid(), 16)] = tx
        self.store[tx.sha256] = tx
        self.send_message(msg_inv([CInv(MSG_WTX, int(tx.getwtxid(), 16))]))

    def on_getdata(self, message):
        for inv in message.inv:
            self.asked.append(inv.hash)
            if inv.hash in self.store:
                self.send_message(msg_tx(self.store[inv.hash]))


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
                "follower_fee_ceiling", "replacement_pays_for_what_it_removes",
                "lighter_proof_replaces", "follower_cannot_cost_its_claim", "claim_alone_when_its_package_fails",
                "skipped_target_goes_to_the_reattacher", "unchecked_never_displaces_checked",
                "sequentia_reorg_while_held", "orphan_follower_by_p2p", "subsidy_in_the_fee_range",
                "checked_variant_replaces_unchecked", "tick_checks_after_a_follower_coin_left",
                "replacement_kept_whole_at_the_count_cap", "replacement_kept_whole_at_the_byte_cap",
                "replacing_several_kept_whole_at_the_byte_cap", "dependent_replacement_kept_whole_at_the_byte_cap",
                "follower_replacement_keeps_the_rank", "follower_bump_raises_the_fee", "room_refusal_costs_no_test",
                "sybil_sources_leave_room", "sybil_sources_leave_room_for_an_outbound_peer",
                "disconnected_sources_yield", "next_announcer_after_a_full_share", "reoffer_after_the_share_shrinks",
                "follower_reoffered_by_another_peer",
                "cached_scripts_decide_nothing", "template_right_without_the_script_cache",
                "bad_amounts_refused_at_the_hold", "template_stands_behind_bad_amounts",
                "post_activation_stationary_bitcoin_tip_peer_relay"]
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

    def post_activation_stationary_bitcoin_tip_peer_relay(self):
        """Right after Sequentia crosses btc_payment_height while Bitcoin's tip remains stationary, a peer-offered
        early claim is verified at zero extra RPC cost from the anchor watcher's validated tip and relayed."""
        b2 = self.nodes[2]
        lk, = self.locks(1)
        act_height = b2.getblockcount() + 2
        self.restart_buyer(["-con_btc_payment_height=%d" % act_height])
        self.disconnect_nodes(2, 0)
        # Mine one Sequentia block on node 0 anchored BEFORE the new Bitcoin payment block.
        pre_blk = self.mine(1)[0]
        pre_blk_hex = self.nodes[0].getblock(pre_blk, 0)
        # Now mine the Bitcoin payment block while node 2 is still below activation (tip + 1 < act_height),
        # and let node 2's anchor watcher observe that stationary Bitcoin tip prior to activation.
        (claim,), bh, h = self.early_claims([lk], [5000])
        assert self.anchor_of(pre_blk) < h
        time.sleep(2.5)
        assert_equal(self.early(2)["bitcoin_view"], -1)
        # Connect pre_blk on node 2 so tip + 1 == act_height (rule activates!) with NO new Bitcoin blocks mined.
        assert_equal(b2.submitblock(pre_blk_hex), None)
        assert_equal(b2.getblockcount() + 1, act_height)
        self.connect_nodes(2, 0)
        peer = b2.add_p2p_connection(QuietPeer())
        peer.send_message(msg_tx(claim))
        peer.sync_with_ping()
        c2 = self.wait_held(2, claim.hash, verified=True)
        assert_equal((c2["target_height"], c2["target_hash"]), (h, bh))
        self.wait_held(0, claim.hash, verified=True)
        blk = self.mine(1)[0]
        assert claim.hash in self.nodes[0].getblock(blk)["tx"]
        peer.peer_disconnect()
        self.restart_buyer()
        self.clear()
        self.results.append((self.current, "peer early claim verified and relayed across activation at stationary Bitcoin height %d" % h))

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
        script = lock["claim"]
        sighash = TaprootSignatureHash(tx, [lock["txout"]], SIGHASH_DEFAULT, self.genesis, 0, scriptpath=True, script=script)
        stack = tx.wit.vtxinwit[0].scriptWitness.stack
        stack[-3] = sign_schnorr(lock["sk_b"], sighash)
        tx.rehash()
        return tx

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
        assert self.debug_lines(b2, "not held to follow early claim %s: the set is full" % a.hash), "no follower refusal line"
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

    def wait_view(self, node, height):
        """Until the node has read its Bitcoin daemon to `height` (a transaction from a peer is judged against the
        last read; a local submission reads first). Without the field, as on an older node, wait out a tick."""
        if "bitcoin_view" not in self.early(node):
            time.sleep(3)
            return
        self.wait_for(lambda: self.early(node)["bitcoin_view"] >= height, "node %d's Bitcoin view at %d" % (node, height))

    def prepay(self, locks):
        """The Bitcoin payments fake_claim proves for `locks`, made ahead, with a Bitcoin block after every 20 (the
        wallet's change chain stays under the mempool's limit)."""
        b = self.btc_rpc()
        paid = getattr(self, "_fake_paid", {})
        self._fake_paid = paid
        for i, lock in enumerate(locks):
            pay_txid = self.pay(lock["addr"], lock["amount"])
            paid[lock["txid"]] = (strip_btc_tx(bytes.fromhex(b.getrawtransaction(pay_txid, False))),
                                  [o["n"] for o in b.getrawtransaction(pay_txid, True)["vout"]
                                   if o["scriptPubKey"].get("address") == lock["addr"]][0])
            if i % 20 == 19:
                self.btc_mine(1)
        self.btc_mine(1)

    def fake_claim(self, lock, prev_hash, height, nonce=0):
        """A claim on `lock` whose proof is of a Bitcoin payment never mined, in a header nobody mined, at `height`.
        Claims of one lock differ in their witness only (`nonce` is the made-up header's nonce)."""
        self.wait_view(2, height - 1)
        b = self.btc_rpc()
        paid = getattr(self, "_fake_paid", {})
        self._fake_paid = paid
        if lock["txid"] not in paid:
            pay_txid = self.pay(lock["addr"], lock["amount"])
            paid[lock["txid"]] = (strip_btc_tx(bytes.fromhex(b.getrawtransaction(pay_txid, False))),
                                  [o["n"] for o in b.getrawtransaction(pay_txid, True)["vout"]
                                   if o["scriptPubKey"].get("address") == lock["addr"]][0])
        pay, vout = paid[lock["txid"]]
        cb = b"made-up coinbase bytes, never parsed"
        d = lambda x: hashlib.sha256(hashlib.sha256(x).digest()).digest()
        leaves = [d(cb), d(pay)]
        header = (struct.pack("<i", 0x20000000) + bytes.fromhex(prev_hash)[::-1] + d(leaves[0] + leaves[1]) +
                  struct.pack("<I", 1700000000) + struct.pack("<I", 0x207fffff) + struct.pack("<I", nonce))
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
        peer = b2.add_p2p_connection(QuietPeer())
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
        peer = n0.add_p2p_connection(QuietPeer())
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

    # ------------------------------------------------------ round 3 helpers
    def accounted(self, tx):
        """The bytes the early set counts for a transaction: serialized, plus the entry's own cost."""
        return len(tx.serialize()) + 256

    def op_true_coin(self, amount=1):
        """A confirmed OP_TRUE_WSH coin of the traded asset, in a block of its own: (tx, n, blockhash)."""
        n0 = self.nodes[0]
        addr = program_to_witness(0, hashlib.sha256(b"\x51").digest())
        txid = n0.sendtoaddress(address=addr, amount=amount, assetlabel=self.asset, fee_asset_label=self.asset)
        blk = self.mine(1)[0]
        self.sync_blocks()
        from test_framework.messages import tx_from_hex
        tx = tx_from_hex(n0.getrawtransaction(txid))
        tx.rehash()
        return tx, [i for i, o in enumerate(tx.vout) if o.scriptPubKey == OP_TRUE_WSH][0], blk

    def spend_op_true(self, coins, fee, outputs=1):
        """A spend of OP_TRUE_WSH coins [(tx, n)] to `outputs` OP_TRUE_WSH outputs."""
        tx = CTransaction()
        tx.nVersion = 2
        asset = CTxOutAsset(b"\x01" + bytes.fromhex(self.asset)[::-1])
        total = 0
        for c, n in coins:
            c.rehash()
            tx.vin.append(CTxIn(COutPoint(int(c.hash, 16), n), nSequence=0xfffffffd))
            total += c.vout[n].nValue.getAmount()
        each = 1000
        for _ in range(outputs - 1):
            tx.vout.append(CTxOut(CTxOutValue(each), OP_TRUE_WSH, asset))
        tx.vout.insert(0, CTxOut(CTxOutValue(total - fee - each * (outputs - 1)), OP_TRUE_WSH, asset))
        tx.vout.append(CTxOut(CTxOutValue(fee), b"", asset))
        tx.wit.vtxinwit = [CTxInWitness() for _ in tx.vin]
        for w in tx.wit.vtxinwit:
            w.scriptWitness.stack = [b"\x51"]
        tx.wit.vtxoutwit = [CTxOutWitness() for _ in tx.vout]
        tx.rehash()
        return tx

    def claim_plus(self, lock, record, vout, fee, extras=(), extra_outputs=0):
        """A claim of `lock` that also spends the OP_TRUE_WSH coins `extras` [(tx, n)], with `extra_outputs` more
        outputs; signed by the buyer over every input."""
        tx = self.claim(lock, record, vout, fee=fee, out_spk=OP_TRUE_WSH)
        asset = CTxOutAsset(b"\x01" + bytes.fromhex(self.asset)[::-1])
        spent = [lock["txout"]]
        for c, n in extras:
            c.rehash()
            tx.vin.append(CTxIn(COutPoint(int(c.hash, 16), n), nSequence=0xfffffffd))
            tx.vout.insert(1, CTxOut(CTxOutValue(c.vout[n].nValue.getAmount()), OP_TRUE_WSH, c.vout[n].nAsset))
            w = CTxInWitness()
            w.scriptWitness.stack = [b"\x51"]
            tx.wit.vtxinwit.append(w)
            spent.append(c.vout[n])
        each = 1000
        tx.vout[0].nValue = CTxOutValue(tx.vout[0].nValue.getAmount() - each * extra_outputs)
        for _ in range(extra_outputs):
            tx.vout.insert(1, CTxOut(CTxOutValue(each), OP_TRUE_WSH, asset))
        tx.wit.vtxoutwit = [CTxOutWitness() for _ in tx.vout]
        sighash = TaprootSignatureHash(tx, spent, SIGHASH_DEFAULT, self.genesis, 0, scriptpath=True, script=lock["claim"])
        tx.wit.vtxinwit[0].scriptWitness.stack[-3] = sign_schnorr(lock["sk_b"], sighash)
        tx.rehash()
        return tx

    def btc_block_parts(self, hexblk):
        """A Bitcoin block's header and its transactions' raw bytes."""
        raw = bytes.fromhex(hexblk)
        f = BytesIO(raw[80:])
        txs = []
        for _ in range(deser_compact_size(f)):
            start = f.tell()
            f.read(4)
            segwit = f.read(1) == b"\x00"
            if segwit:
                f.read(1)
            else:
                f.seek(f.tell() - 1)
            nin = deser_compact_size(f)
            for _ in range(nin):
                f.read(36)
                f.read(deser_compact_size(f))
                f.read(4)
            for _ in range(deser_compact_size(f)):
                f.read(8)
                f.read(deser_compact_size(f))
            if segwit:
                for _ in range(nin):
                    for _ in range(deser_compact_size(f)):
                        f.read(deser_compact_size(f))
            f.read(4)
            txs.append(raw[80 + start:80 + f.tell()])
        return raw[:80], txs

    def prebuilt_claim(self, lock, fee):
        """Pay the lock in a Bitcoin block built and not yet submitted, one past Bitcoin's tip, and claim it with a
        proof ending at that block: a real claim the node can check only once the block is submitted.
        Returns (claim, block hex)."""
        b = self.btc_rpc()
        pay_txid = self.pay(lock["addr"], lock["amount"])
        height = b.getblockcount() + 1
        self.wait_view(2, height - 1)
        # The payment with its unconfirmed ancestors (the buyer's wallet may spend unconfirmed change), parents first.
        order = []

        def visit(t):
            if t in order:
                return
            for parent in b.getmempoolentry(t)["depends"]:
                visit(parent)
            order.append(t)
        visit(pay_txid)
        blk = b.generateblock(self.bminer.getnewaddress(), order, False)
        header, txs = self.btc_block_parts(blk["hex"])
        stripped = [strip_btc_tx(t) for t in txs]
        d = lambda x: hashlib.sha256(hashlib.sha256(x).digest()).digest()
        leaves = [d(t) for t in stripped]
        index = [i for i, t in enumerate(leaves) if t[::-1].hex() == pay_txid][0]
        pay = stripped[index]
        vout = [o["n"] for o in b.decoderawtransaction(txs[index].hex())["vout"]
                if o["scriptPubKey"].get("address") == lock["addr"]][0]
        rec = payment_record(height, lock["C"], header, hashlib.sha256(stripped[0]).digest(), index,
                             merkle_branch(leaves, index), merkle_branch(leaves, 0), pay)
        return self.claim(lock, rec, vout, fee=fee, out_spk=OP_TRUE_WSH), blk["hex"]

    def send_p2p(self, peer, *txs):
        for tx in txs:
            peer.send_message(msg_tx(tx))
        peer.sync_with_ping()

    def held_map(self, node=2):
        return {c["txid"]: c for c in self.early(node)["claims"]}

    # ----------------------------------------------------- round 3 cases
    def checked_variant_replaces_unchecked(self):
        """A made-up unchecked variant of a claim (the same txid, a proof of a header nobody mined, one past
        Bitcoin's tip) is replaced by the checked claim at once, whatever their weights."""
        b2 = self.nodes[2]
        lk, = self.locks(1)
        (real,), bh, h = self.early_claims([lk], [20000])
        fake = self.fake_claim(lk, bh, h + 1)
        assert_equal(fake.hash, real.hash)
        peer = b2.add_p2p_connection(QuietPeer())
        self.send_p2p(peer, fake)
        assert_equal(self.wait_held(2, fake.hash, verified=False)["wtxid"], fake.getwtxid())
        self.send_held(b2, real)
        got = self.wait_held(2, real.hash)
        assert_equal(got["wtxid"], real.getwtxid())
        assert self.debug_lines(b2, "replaced by a checked proof of the same transaction"), "no replacement line"
        self.results.append((self.current, "made-up variant (weight %d) replaced by the checked claim (weight %d)" %
                             (fake.get_weight(), real.get_weight())))
        peer.peer_disconnect()
        self.clear()

    def tick_checks_after_a_follower_coin_left(self):
        """The schedule of a tick that reads a freed entry: cap one; a higher-ranked checked claim held; an
        unchecked claim with a follower whose second coin a Sequentia reorganization removes; in the same tick its
        Bitcoin block appears and it is checked as the lowest-ranked. It is dropped, and the node runs on."""
        self.restart_buyer(["-btcpayearlymaxcount=1"])
        b2 = self.nodes[2]
        lk_high, lk_u = self.locks(2)
        x, xn, x_block = self.op_true_coin()
        (high,), bh, h = self.early_claims([lk_high], [100000])
        self.send_held(b2, high)
        self.wait_held(2, high.hash)
        u, blkhex = self.prebuilt_claim(lk_u, 5000)
        self.send_held(b2, u)
        self.wait_held(2, u.hash, verified=False)
        follower = self.spend_op_true([(u, 0), (x, xn)], 2000)
        self.send_held(b2, follower)
        self.wait_held(2, u.hash, verified=False, deps=1)
        assert_equal(self.early(2)["unchecked_count"], 2)
        self.btc_rpc().submitblock(blkhex)
        b2.invalidateblock(x_block)
        self.wait_for(lambda: u.hash not in self.early_txids(2), "the checked claim dropped")
        assert b2.getblockcount() > 0   # the node runs on
        assert high.hash in self.early_txids(2)
        both = bool(self.debug_lines(b2, "checked, and the set is full of claims ranking higher"))
        self.log.info("    dropped as checked and lowest (the same tick as its follower's coin left): %s", both)
        b2.reconsiderblock(x_block)
        self.results.append((self.current, "dropped, node alive; checked in the same tick: %s" % both))
        self.restart_buyer()
        self.clear()

    def replacement_kept_whole_at_the_count_cap(self):
        """Cap one, a checked claim held: a checked claim replacing an unchecked one on the same coin would rank
        lowest in the full checked bound, so it is refused and the unchecked one stays."""
        self.restart_buyer(["-btcpayearlymaxcount=1"])
        b2 = self.nodes[2]
        la, lb = self.locks(2)
        (high, r), bh, h = self.early_claims([lb, la], [100000, 40000])
        u = self.fake_claim(la, bh, h + 1)
        assert u.hash != r.hash
        peer = b2.add_p2p_connection(QuietPeer())
        self.send_p2p(peer, u)
        self.wait_held(2, u.hash, verified=False)
        self.send_held(b2, high)
        self.wait_held(2, high.hash)
        assert_raises_rpc_error(-26, "btcpay-not-in-anchor-chain", b2.sendrawtransaction, r.serialize().hex())
        held = self.held_map()
        assert u.hash in held and high.hash in held and r.hash not in held, held
        self.results.append((self.current, "refused whole; the unchecked claim it would replace stays"))
        peer.peer_disconnect()
        self.restart_buyer()
        self.clear()

    def replacement_kept_whole_at_the_byte_cap(self):
        """The byte cap full: a larger claim replacing a held one on the same coin, paying more per vB and in all
        but ranking lowest, is refused and the held one stays."""
        la, lb = self.locks(2)
        (high, low), bh, h = self.early_claims([lb, la], [100000, 5000])
        record, vout = self.proofs[1]
        vw = self.claim_plus(la, record, vout, 1000, extra_outputs=60).get_vsize()
        fee_w = int((5000 / low.get_vsize() + 3) * vw)     # above the held claim's rank by more than the increment
        wide = self.claim_plus(la, record, vout, fee_w, extra_outputs=60)
        assert fee_w / wide.get_vsize() < 100000 / high.get_vsize(), "the newcomer must rank below the high claim"
        cap = self.accounted(high) + self.accounted(low) + (self.accounted(wide) - self.accounted(low)) // 2
        self.restart_buyer(["-btcpayearlymaxbytes=%d" % cap])
        b2 = self.nodes[2]
        self.send_held(b2, high)
        self.send_held(b2, low)
        self.wait_held(2, low.hash)
        assert_raises_rpc_error(-26, None, b2.sendrawtransaction, wide.serialize().hex())
        assert_equal(self.early_txids(2), {high.hash, low.hash})
        self.results.append((self.current, "cap %d B: %d B claim refused, the %d B one it would replace kept" %
                             (cap, self.accounted(wide), self.accounted(low))))
        self.restart_buyer()
        self.clear()

    def replacing_several_kept_whole_at_the_byte_cap(self):
        """A claim conflicting with two held claims (one lock coin each, and a second coin of the other's) is refused
        whole at a full byte cap, and both stay; with room it replaces both."""
        la, lb, lc = self.locks(3)
        x, xn, _ = self.op_true_coin()
        y, yn, _ = self.op_true_coin()
        (high, pa, pb), bh, h = self.early_claims([lc, la, lb], [100000, 1000, 1000])
        (ra, va), (rb, vb) = self.proofs[1], self.proofs[2]
        r1 = self.claim_plus(la, ra, va, 5000, extras=[(x, xn)])
        r2 = self.claim_plus(lb, rb, vb, 5000, extras=[(y, yn)])
        vn = self.claim_plus(la, ra, va, 1000, extras=[(y, yn)], extra_outputs=60).get_vsize()
        fee_n = max(int((5000 / min(r1.get_vsize(), r2.get_vsize()) + 3) * vn), 10000 + 2 * vn)
        n = self.claim_plus(la, ra, va, fee_n, extras=[(y, yn)], extra_outputs=60)
        assert fee_n / n.get_vsize() < 100000 / high.get_vsize(), "the newcomer must rank below the high claim"
        cap = self.accounted(high) + self.accounted(r1) + self.accounted(r2) + 64
        assert self.accounted(high) + self.accounted(n) > cap
        for room, kept in ((cap, {high.hash, r1.hash, r2.hash}), (10 * cap, {high.hash, n.hash})):
            self.restart_buyer(["-btcpayearlymaxbytes=%d" % room])
            b2 = self.nodes[2]
            for t in (high, r1, r2):
                self.send_held(b2, t)
            self.wait_held(2, r2.hash)
            try:
                self.send_held(b2, n)
            except Exception:
                pass
            self.wait_for(lambda: self.early_txids(2) == kept, "held %s" % kept)
        self.results.append((self.current, "two conflicts kept whole at the cap; replaced with room"))
        self.restart_buyer()
        self.clear()

    def dependent_replacement_kept_whole_at_the_byte_cap(self):
        """At a full byte cap, a larger follower replacing a held one (paying more in all, raising the rank) would
        leave its claim the lowest-ranked over the cap: it is refused and the held follower stays."""
        la, lb = self.locks(2)
        (high, c), bh, h = self.early_claims([lb, la], [100000, 5000])
        d1 = self.child_of(c, 0, 300)
        v2 = self.spend_op_true([(c, 0)], 1000, outputs=60).get_vsize()
        fee_2 = int((5000 / c.get_vsize() + 3) * (c.get_vsize() + v2)) - 5000   # the package's rank rises past the increment
        d2 = self.spend_op_true([(c, 0)], fee_2, outputs=60)
        assert (5000 + fee_2) / (c.get_vsize() + v2) < 100000 / high.get_vsize()
        cap = self.accounted(high) + self.accounted(c) + self.accounted(d1) + 64
        assert self.accounted(high) + self.accounted(c) + self.accounted(d2) > cap
        self.restart_buyer(["-btcpayearlymaxbytes=%d" % cap])
        b2 = self.nodes[2]
        self.send_held(b2, high)
        self.send_held(b2, c)
        self.send_held(b2, d1)
        self.wait_held(2, c.hash, deps=1)
        try:
            self.send_held(b2, d2)
        except Exception:
            pass
        held = self.held_map()
        assert_equal(held[c.hash]["dependents"], [d1.hash])
        assert high.hash in held
        self.results.append((self.current, "follower of %d B refused at the cap; the held one kept" % self.accounted(d2)))
        self.restart_buyer()
        self.clear()

    def follower_replacement_keeps_the_rank(self):
        """A follower replacing another must not lower its package's rank, and must beat the replaced one's fee rate,
        not only pay more in all: a large low-rate follower may not displace a small high-rate one, or the package
        would lose its place in a congested block. In the other order the small one cannot come back, since it pays
        less in all."""
        b2 = self.nodes[2]
        self.clear()
        self.generatetoaddress(b2, 1, b2.getnewaddress(), sync_fun=self.no_op)
        reserved = b2.getmininginfo()["currentblockweight"]
        self.sync_blocks()
        rows = []
        for order in ("small first", "large first"):
            lk, = self.locks(1)
            plain = self.plain_txs(2, 30)
            vplain = max(b2.getmempoolentry(t)["vsize"] for t in plain)
            (probe,), _, _ = self.early_claims([lk], [1000])
            claim = self.reclaim(lk, probe, 10 * probe.get_vsize())
            vc, fc = claim.get_vsize(), 10 * probe.get_vsize()
            small0 = self.child_of(claim, 0, 1000)
            v1 = small0.get_vsize()
            small = self.child_of(claim, 0, 44 * (vc + v1) - fc)
            large0 = self.spend_op_true([(claim, 0)], 1000, outputs=60)
            v2 = large0.get_vsize()
            f1 = 44 * (vc + v1) - fc
            large = self.spend_op_true([(claim, 0)], f1 + 2 * v2, outputs=60)
            assert (fc + f1 + 2 * v2) / (vc + v2) < 30, "the large package must rank below the plain spends"
            room = 4 * (vc + v1 + vplain) + 8
            self.restart_buyer(["-blockmaxweight=%d" % (reserved + room)])
            self.wait_for(lambda: set(plain) <= set(b2.getrawmempool()), "plain spends kept across the restart")
            self.send_held(b2, claim)
            first, second = (small, large) if order == "small first" else (large, small)
            self.send_held(b2, first)
            self.wait_held(2, claim.hash, deps=1)
            rank0 = self.held_map()[claim.hash]["rank"]
            try:
                self.send_held(b2, second)
                taken = True
            except Exception:
                taken = False
            held = self.held_map()[claim.hash]
            tmpl = [t["txid"] for t in b2.getblocktemplate({"rules": ["segwit"]})["transactions"]]
            rows.append((order, taken, held["dependents"] == [first.hash], round(rank0, 1), round(held["rank"], 1),
                         claim.hash in tmpl))
            self.log.info("    %s: second taken %s, first kept %s, rank %.1f -> %.1f, claim in the template %s", *rows[-1])
            assert not taken and held["dependents"] == [first.hash], rows
            if order == "small first":
                assert claim.hash in tmpl and small.hash in tmpl, tmpl
            self.sync_blocks()
            self.restart_buyer()
            self.clear()
        self.results.append((self.current, rows))

    def follower_bump_raises_the_fee(self):
        """A follower replaced by the same spend paying more (400 to 2,000 atoms, one size) is held: its claim alone
        is the package's best prefix, so the rank does not fall, and the fee and fee rate rise (BIP125 rules 3, 4
        and 6)."""
        b2 = self.nodes[2]
        lk, = self.locks(1)
        (claim,), bh, h = self.early_claims([lk], [30000])
        self.send_held(b2, claim)
        f1 = self.child_of(claim, 0, 400)
        self.send_held(b2, f1)
        r0 = self.wait_held(2, claim.hash, deps=1)["rank"]
        f2 = self.child_of(claim, 0, 2000)
        assert f2.hash != f1.hash and f2.get_vsize() == f1.get_vsize()
        self.send_held(b2, f2)
        held = self.held_map()[claim.hash]
        assert_equal(held["dependents"], [f2.hash])
        assert held["rank"] >= r0, (held["rank"], r0)
        self.results.append((self.current, "follower 400 -> 2,000 atoms (%d vB) held; rank %.2f -> %.2f" %
                             (f2.get_vsize(), r0, held["rank"])))
        self.clear()

    def room_refusal_costs_no_test(self):
        """One connection holds its share (4 made-up claims), then offers 300 witness variants of a fifth claim and
        the last of them 300 times more. Each variant is refused for room before any check, and the repeats are
        dropped unchecked, from the memory of what that connection was refused for room."""
        b2 = self.nodes[2]
        locks = self.locks(5)
        bh = self.btc_rpc().getbestblockhash()
        h = self.btc_rpc().getblockcount()
        peer = b2.add_p2p_connection(QuietPeer())
        self.send_p2p(peer, *[self.fake_claim(lk, bh, h + 1) for lk in locks[:4]])
        self.wait_for(lambda: self.early(2)["unchecked_count"] == 4, "the connection holds its share")
        variants = [self.fake_claim(locks[4], bh, h + 1, nonce=1000 + k) for k in range(300)]
        assert len({v.getwtxid() for v in variants}) == 300 and len({v.hash for v in variants}) == 1
        room0 = len(self.debug_lines(b2, "no room for it in the unchecked share of its source"))
        t0 = time.time()
        for v in variants:
            peer.send_message(msg_tx(v))
        peer.sync_with_ping(timeout=600)
        t_fresh = time.time() - t0
        room = len(self.debug_lines(b2, "no room for it in the unchecked share of its source")) - room0
        dropped0 = len(self.debug_lines(b2, "dropped: refused for room in its share before"))
        t0 = time.time()
        for _ in range(300):   # the latest: the memory keeps at most 64 a connection
            peer.send_message(msg_tx(variants[-1]))
        peer.sync_with_ping(timeout=600)
        t_same = time.time() - t0
        dropped = len(self.debug_lines(b2, "dropped: refused for room in its share before")) - dropped0
        self.log.info("    300 variants beyond the share: %d refused for room, %.2f ms each; the same one 300 times: %d "
                      "dropped unchecked, %.2f ms each", room, 1000 * t_fresh / 300, dropped, 1000 * t_same / 300)
        assert_equal(room, 300)
        assert_equal(dropped, 300)
        # The memory keeps the last 64 a connection, oldest out first: the 64th from the end is still remembered.
        dropped0 = len(self.debug_lines(b2, "dropped: refused for room in its share before"))
        self.send_p2p(peer, variants[-64])
        assert_equal(len(self.debug_lines(b2, "dropped: refused for room in its share before")) - dropped0, 1)
        lines = self.debug_lines(b2, "%s not held early: " % variants[-1].hash)
        assert all("no room for it in the unchecked share of its source" in line for line in lines), "a test ran"
        self.results.append((self.current, "300 variants refused for room at %.2f ms each; 300 repeats dropped at %.2f ms" %
                             (1000 * t_fresh / 300, 1000 * t_same / 300)))
        peer.peer_disconnect()
        self.clear()

    def sybil_sources(self, n, honest_outbound):
        """n connections each hold one made-up unchecked claim (a target one past this node's Bitcoin view); an honest
        claim of a payment in a Bitcoin block not yet submitted then arrives from one more connection (inbound, or one
        this node opened). It is held at once, and the first block anchored at its Bitcoin block carries it."""
        b2 = self.nodes[2]
        locks = self.many_locks(n + 1)
        self.prepay(locks[:n])
        bh = self.btc_rpc().getbestblockhash()
        h = self.btc_rpc().getblockcount()
        fakes = [self.fake_claim(lk, bh, h + 1) for lk in locks[:n]]
        honest, blkhex = self.prebuilt_claim(locks[n], 5000)
        peers = [b2.add_p2p_connection(QuietPeer()) for _ in range(n)]
        for peer, f in zip(peers, fakes):
            peer.send_message(msg_tx(f))
        for peer in peers:
            peer.sync_with_ping()
        self.wait_for(lambda: self.early(2)["unchecked_count"] == n, "%d sources hold one made-up claim each" % n)
        if honest_outbound:
            hp = b2.add_outbound_p2p_connection(QuietPeer(), p2p_idx=1, connection_type="outbound-full-relay")
        else:
            hp = b2.add_p2p_connection(QuietPeer())
        self.send_p2p(hp, honest)
        self.wait_held(2, honest.hash, verified=False)
        new_bh = self.btc_rpc().submitblock(blkhex) or self.btc_rpc().getbestblockhash()
        self.wait_held(2, honest.hash, verified=True)
        self.wait_view(2, h + 1)
        blk = self.generatetoaddress(b2, 1, b2.getnewaddress(), sync_fun=self.no_op)[0]
        assert_equal(b2.getblockheader(blk)["anchorhash"], new_bh)
        assert honest.hash in b2.getblock(blk)["tx"], "the honest claim is not in the first block anchored at its payment"
        e = self.early(2)
        self.sync_blocks()
        self.results.append((self.current, "%d made-up sources; honest claim from an %s peer held and in the first block "
                             "(unchecked bound %d)" % (n, "outbound" if honest_outbound else "inbound",
                                                       e["maxunchecked_count"])))
        for peer in peers + [hp]:
            peer.peer_disconnect()
        self.clear()

    def sybil_sources_leave_room(self):
        self.sybil_sources(16, honest_outbound=False)

    def sybil_sources_leave_room_for_an_outbound_peer(self):
        self.sybil_sources(100, honest_outbound=True)

    def disconnected_sources_yield(self):
        """With -maxconnections=20 the unchecked bound is 4 x 30 transactions. Six rounds of five connections each
        hold a made-up claim with three followers and then disconnect, filling the bound with entries of sources no
        longer connected; a claim from a new connection is held, and the oldest of those entries goes."""
        self.restart_buyer(["-maxconnections=20"])
        b2 = self.nodes[2]
        cap = self.early(2)["maxunchecked_count"]
        assert_equal(cap, 4 * (20 + 8 + 1 + 1))
        rounds = cap // 4
        locks = self.many_locks(rounds + 1)
        self.prepay(locks)
        bh = self.btc_rpc().getbestblockhash()
        h = self.btc_rpc().getblockcount()
        sets = []
        for lk in locks[:rounds]:
            f = self.fake_claim(lk, bh, h + 1)
            c1 = self.child_of(f, 0, 300)
            c2 = self.child_of(c1, 0, 300)
            c3 = self.child_of(c2, 0, 300)
            sets.append([f, c1, c2, c3])
        last = self.fake_claim(locks[rounds], bh, h + 1)
        for r in range(0, rounds, 5):
            peers = [b2.add_p2p_connection(QuietPeer()) for _ in range(5)]
            for peer, txs in zip(peers, sets[r:r + 5]):
                self.send_p2p(peer, *txs)
            for peer in peers:
                peer.peer_disconnect()
            for peer in peers:
                peer.wait_for_disconnect()
        self.wait_for(lambda: self.early(2)["unchecked_count"] == cap, "the bound full of disconnected sources' entries")
        oldest = sets[0][0].hash
        newcomer = b2.add_p2p_connection(QuietPeer())
        self.send_p2p(newcomer, last)
        self.wait_held(2, last.hash, verified=False)
        assert oldest not in self.early_txids(2)
        assert self.debug_lines(b2, "%s (3 dependent(s)) leaves the early set: dropped for an unchecked claim: its source "
                                    "has disconnected" % oldest), "the oldest entry did not yield"
        self.results.append((self.current, "bound %d full of disconnected sources: the newcomer held, the oldest yielded" % cap))
        newcomer.peer_disconnect()
        self.restart_buyer()
        self.clear()

    def next_announcer_after_a_full_share(self):
        """A connection whose share is full announces an honest unchecked claim first, and another 0.5 s later. The
        node asks the first, refuses it for room in that connection's share, then asks the second, which only
        answers the request, and holds the claim from it."""
        b2 = self.nodes[2]
        self.wait_for(lambda: self.early(2)["unchecked_count"] == 0, "no unchecked entry left from before", 60)
        locks = self.locks(5)
        bh = self.btc_rpc().getbestblockhash()
        h = self.btc_rpc().getblockcount()
        # Everything built first: an unchecked entry leaves after 30 s.
        honest, blkhex = self.prebuilt_claim(locks[4], 5000)
        fakes = [self.fake_claim(lk, bh, h + 1) for lk in locks[:4]]
        full = b2.add_p2p_connection(TxServer())
        honest_peer = b2.add_p2p_connection(TxServer())
        self.send_p2p(full, *fakes)
        self.wait_for(lambda: self.early(2)["unchecked_count"] == 4, "the first connection holds its share")
        w = int(honest.getwtxid(), 16)
        full.offer(honest)
        time.sleep(0.5)
        honest_peer.offer(honest)
        self.wait_for(lambda: w in full.asked, "the node asks the first announcer", 30)
        self.wait_for(lambda: w in honest_peer.asked, "the node asks the second announcer", 20)
        self.wait_held(2, honest.hash, verified=False, timeout=20)
        room = self.debug_lines(b2, "%s not held early: no room for it in the unchecked share of its source" % honest.hash)
        assert_equal(len(room), 1)
        self.results.append((self.current, "refused for the first announcer's share; asked of the second and held"))
        for peer in (full, honest_peer):
            peer.peer_disconnect()
        self.clear()

    def reoffer_after_the_share_shrinks(self):
        """A connection holds a made-up claim with three followers (its share); a fifth transaction from it, another
        made-up claim, is refused for room and remembered. One follower replacing the three frees two of the four
        places, and the fifth offered again is held: the memory goes when the share shrinks."""
        b2 = self.nodes[2]
        self.wait_for(lambda: self.early(2)["unchecked_count"] == 0, "no unchecked entry left from before", 60)
        locks = self.locks(2)
        bh = self.btc_rpc().getbestblockhash()
        h = self.btc_rpc().getblockcount()
        f = self.fake_claim(locks[0], bh, h + 1)
        c1 = self.child_of(f, 0, 300)
        c2 = self.child_of(c1, 0, 300)
        c3 = self.child_of(c2, 0, 300)
        fifth = self.fake_claim(locks[1], bh, h + 1)
        peer = b2.add_p2p_connection(QuietPeer())
        self.send_p2p(peer, f, c1, c2, c3)
        self.wait_for(lambda: self.early(2)["unchecked_count"] == 4, "the connection holds its share")
        self.send_p2p(peer, fifth)
        assert fifth.hash not in self.early_txids(2)
        assert self.debug_lines(b2, "%s not held early: no room for it in the unchecked share of its source" % fifth.hash)
        bump = self.child_of(f, 0, 5000)
        self.send_p2p(peer, bump)
        self.wait_for(lambda: self.held_map()[f.hash]["dependents"] == [bump.hash], "one follower in place of three")
        self.send_p2p(peer, fifth)
        self.wait_held(2, fifth.hash, verified=False, timeout=20)
        self.results.append((self.current, "fifth refused for room, then held once the share shrank to two"))
        peer.peer_disconnect()
        self.clear()

    def follower_reoffered_by_another_peer(self):
        """A follower from one peer is refused for room in another source's share (its claim's); that source then
        replaces two of its followers with one, which shrinks the share, and the follower offered again by the first
        peer is held: a shrink forgets every source's refusals, not only the shrinking source's."""
        b2 = self.nodes[2]
        self.wait_for(lambda: self.early(2)["unchecked_count"] == 0, "no unchecked entry left from before", 60)
        lk, = self.locks(1)
        bh = self.btc_rpc().getbestblockhash()
        h = self.btc_rpc().getblockcount()
        f = self.fake_claim(lk, bh, h + 1)
        c1 = self.spend_op_true([(f, 0)], 600, outputs=3)
        c2 = self.child_of(c1, 0, 300)
        c3 = self.child_of(c2, 0, 300)
        f5 = self.child_of(c1, 1, 200)
        c2b = self.child_of(c1, 0, 3000)
        source = b2.add_p2p_connection(QuietPeer())
        other = b2.add_p2p_connection(QuietPeer())
        self.send_p2p(source, f, c1, c2, c3)
        self.wait_for(lambda: self.early(2)["unchecked_count"] == 4, "the claim's source holds its share")
        self.send_p2p(other, f5)
        assert self.debug_lines(b2, "%s not held to follow early claim %s: no room for it in the unchecked share of its "
                                    "claim's source" % (f5.hash, f.hash)), "the follower was not refused for room"
        self.send_p2p(source, c2b)
        self.wait_for(lambda: self.held_map()[f.hash]["dependents"] == [c1.hash, c2b.hash], "c2 and c3 replaced by c2b")
        self.send_p2p(other, f5)
        self.wait_for(lambda: f5.hash in self.held_map().get(f.hash, {}).get("dependents", []),
                      "the follower held from the other peer")
        self.results.append((self.current, "refused for the claim's source's share; held from the same peer once it shrank"))
        for peer in (source, other):
            peer.peer_disconnect()
        self.clear()

    def cached_scripts_decide_nothing(self):
        """A held claim's scripts are in the script cache from its hold. Bitcoin then replaces the claim's block: the
        claim leaves the early set, the template leaves it out, and offered again it is refused by the anchor's
        verdict, its cached script result notwithstanding."""
        b2 = self.nodes[2]
        lk, = self.locks(1)
        (claim,), bh, h = self.early_claims([lk], [20000])
        self.send_held(b2, claim)
        self.wait_held(2, claim.hash)
        b = self.btc_rpc()
        b.invalidateblock(bh)
        self.btc_mine(2)
        self.wait_for(lambda: claim.hash not in self.early_txids(2), "the claim dropped with its Bitcoin block")
        assert self.debug_lines(b2, "its Bitcoin block left this node's Bitcoin best chain"), "no drop line"
        tmpl = [t["txid"] for t in b2.getblocktemplate({"rules": ["segwit"]})["transactions"]]
        assert claim.hash not in tmpl, tmpl
        assert_raises_rpc_error(-26, "btcpay-not-in-anchor-chain", b2.sendrawtransaction, claim.serialize().hex())
        assert self.debug_lines(b2, "%s not held early: its proof ends at %s, not this node's Bitcoin block" %
                                (claim.hash, bh)), "no anchor verdict line"
        # bh stays invalidated: reconsidered, it would leave a competing Bitcoin branch, and producers back their
        # anchor down below a contested height, which would hold the next case's claim out of its block.
        self.results.append((self.current, "Bitcoin block replaced: dropped, left out of the template, refused again"))
        self.clear()

    def template_right_without_the_script_cache(self):
        """With no room for script results in the cache (-maxsigcachesize=0), so that nothing stored at hold time is
        found at build time, the first block recording the claim's Bitcoin block still carries it and its follower."""
        self.restart_buyer(["-maxsigcachesize=0"])
        b2 = self.nodes[2]
        lk, = self.locks(1)
        (claim,), bh, h = self.early_claims([lk], [20000])
        self.send_held(b2, claim)
        kid = self.child_of(claim, 0, 3000)
        self.send_held(b2, kid)
        self.wait_held(2, claim.hash, deps=1)
        blk = self.generatetoaddress(b2, 1, b2.getnewaddress(), sync_fun=self.no_op)[0]
        txs = b2.getblock(blk)["tx"]
        assert claim.hash in txs and kid.hash in txs, txs
        assert_equal(b2.getblockheader(blk)["anchorhash"], bh)
        self.sync_blocks()
        self.results.append((self.current, "no script cache: the claim and its follower in the first block anchored at it"))
        self.restart_buyer()
        self.clear()

    def template_time_with_a_pooled_set(self):
        """The baseline for the measurement: the same 1,250 transactions' worth of a template from the mempool alone
        (spends of OP_TRUE_WSH coins, 25 to a chain), the early set empty."""
        b2 = self.nodes[2]
        self.restart_buyer(["-con_maxblockweight=400000", "-checkmempool=0"])   # regtest checks the whole pool at every call
        empty = self.template_ms(b2)
        coins = []
        for _ in range(50):
            tx, n, _ = self.op_true_coin(amount=1)
            coins.append((tx, n))
        sent, spent_s = 0, 0.0
        for c, i in coins:
            prev = (c, i)
            for _ in range(25):
                t = self.spend_op_true([prev], 300)
                hexed = t.serialize().hex()
                t0 = time.time()   # the mempool's own test, which a hold runs too (sendrawtransaction also waits
                assert b2.testmempoolaccept([hexed])[0]["allowed"]   # for the validation queue, a hold does not)
                spent_s += time.time() - t0
                b2.sendrawtransaction(hexed)
                prev = (t, 0)
                sent += 1
        full = self.template_ms(b2)
        info = b2.getmempoolinfo()
        self.log.info("    mempool: %d transactions, %d bytes pooled, early set empty; tested at %.2f ms a transaction "
                      "(testmempoolaccept, RPC included); template package ms, validity ms: empty %s, full %s", info["size"], info["bytes"],
                      1000 * spent_s / max(1, sent), empty, full)
        self.results.append((self.current, "mempool %d tx: empty %s ms, full %s ms" % (info["size"], empty, full)))
        self.restart_buyer()
        while b2.getmempoolinfo()["size"]:   # the measured spends are mined, on every node
            self.generatetoaddress(b2, 1, b2.getnewaddress(), sync_fun=self.no_op)
        self.sync_blocks()
        self.wait_for(lambda: all(not n.getrawmempool() for n in self.nodes), "the mempools empty")
        self.clear()

    def unbalanced_claim(self, lock, record, vout, fee):
        """A claim whose first output pays one atom more than its inputs allow, signed by the buyer."""
        tx = self.claim(lock, record, vout, fee=fee, out_spk=OP_TRUE_WSH)
        tx.vout[0].nValue = CTxOutValue(tx.vout[0].nValue.getAmount() + 1)
        sighash = TaprootSignatureHash(tx, [lock["txout"]], SIGHASH_DEFAULT, self.genesis, 0, scriptpath=True,
                                       script=lock["claim"])
        tx.wit.vtxinwit[0].scriptWitness.stack[-3] = sign_schnorr(lock["sk_b"], sighash)
        tx.rehash()
        return tx

    def bad_amounts_refused_at_the_hold(self):
        """The early set is checked like the mempool, once on entry: a claim whose amounts do not balance is refused
        and never held."""
        b2 = self.nodes[2]
        lk, = self.locks(1)
        (claim,), bh, h = self.early_claims([lk], [20000])
        record, vout = self.proofs[0]
        bad = self.unbalanced_claim(lk, record, vout, 20000)
        assert_raises_rpc_error(-26, "bad-txns-in-ne-out", b2.sendrawtransaction, bad.serialize().hex())
        assert bad.hash not in self.early_txids(2)
        self.send_held(b2, claim)
        self.wait_held(2, claim.hash)
        self.results.append((self.current, "unbalanced claim refused (bad-txns-in-ne-out), never held"))
        self.clear()

    def template_stands_behind_bad_amounts(self):
        """Assembly re-checks only what can change, so an entry with unbalanced amounts, forced into the set
        (-btcpayearlynoholdcheck, tests only), is taken into the template; the template's validity test refuses it,
        and the block is built again without early claims and is valid."""
        self.restart_buyer(["-btcpayearlynoholdcheck"])
        b2 = self.nodes[2]
        lk, = self.locks(1)
        (claim,), bh, h = self.early_claims([lk], [20000])
        record, vout = self.proofs[0]
        bad = self.unbalanced_claim(lk, record, vout, 20000)
        self.send_held(b2, bad)
        self.wait_held(2, bad.hash)
        since = len(self.debug_lines(b2, "early claim package(s) failed validation"))
        blk = self.generatetoaddress(b2, 1, b2.getnewaddress(), sync_fun=self.no_op)[0]
        txs = b2.getblock(blk)["tx"]
        assert bad.hash not in txs, txs
        assert_equal(b2.getblockheader(blk)["anchorhash"], bh)
        assert len(self.debug_lines(b2, "early claim package(s) failed validation")) > since, "no rebuild line"
        assert self.debug_lines(b2, "bad-txns-in-ne-out"), "the validity test's reason not logged"
        self.sync_blocks()
        self.results.append((self.current, "unbalanced entry taken, template refused (bad-txns-in-ne-out), rebuilt without it"))
        self.restart_buyer()
        self.clear()

    def many_locks(self, n, sat=100_000):
        """n locks made at once, confirmed in as few blocks as hold them."""
        node = self.nodes[0]
        btc_tip = self.btc_rpc().getblockcount()
        F = self.anchor_of(node.getbestblockhash())
        locks = []
        for i in range(n):
            locks.append(self.new_lock(sat, F, btc_tip + 40, btc_tip + 46))
            if i % 20 == 19:
                self.mine(1)   # the wallet's change chain stays under the ancestor limit
        for _ in range(20):
            if not node.getrawmempool():
                break
            self.mine(1)
        self.sync_blocks()
        for lk in locks:
            lk["C"] = self.lock_coin_anchor(lk)
        return locks

    def many_payments(self, locks):
        """One Bitcoin block paying every lock, each payment its own small transaction from a confirmed coin."""
        each = Decimal(locks[0]["amount"]) / Decimal(100000000)
        addrs = [self.bbuyer.getnewaddress() for _ in locks]
        self.bminer.sendmany("", {a: each + Decimal("0.0001") for a in addrs})
        self.btc_mine(1)
        coins = {u["address"]: u for u in self.bbuyer.listunspent(1) if u["address"] in set(addrs)}
        pays = []
        for lk, a in zip(locks, addrs):
            u = coins[a]
            r = self.bbuyer.send(outputs=[{lk["addr"]: each}], options={
                "inputs": [{"txid": u["txid"], "vout": u["vout"]}], "add_inputs": False, "fee_rate": 2,
                "change_address": self.bbuyer.getnewaddress()})
            pays.append(r["txid"])
        bh = self.btc_mine(1)[0]
        assert set(pays) <= set(self.btc_rpc().getblock(bh)["tx"])
        return pays, bh

    def template_ms(self, node, calls=5):
        """Median package time and validity time of `calls` templates (CreateNewBlock's bench line)."""
        out = []
        for _ in range(calls):
            since = len(self.debug_lines(node, "CreateNewBlock() packages:"))
            node.getnewblockhex()
            line = self.debug_lines(node, "CreateNewBlock() packages:")[since]
            m = re.search(r"packages: ([0-9.]+)ms .* validity: ([0-9.]+)ms", line)
            out.append((float(m.group(1)), float(m.group(2))))
        out.sort()
        return out[len(out) // 2]

    def template_time_with_the_set_full(self):
        """Measurement, run only when named: one template with the early set empty, beside one with it full in
        two shapes, at the testnet's block weight (bound 1,250 transactions): 50 claims with 24 followers each,
        and as many single claims as the byte bound takes."""
        b2 = self.nodes[2]
        shape = os.environ.get("BTCPAY_SHAPE", "followers")
        if shape == "mempool":
            return self.template_time_with_a_pooled_set()
        n = 50 if shape == "followers" else int(os.environ.get("BTCPAY_SINGLES", "800"))
        locks = self.many_locks(n)
        pays, bh = self.many_payments(locks)
        claims = []
        for lk, txid in zip(locks, pays):
            pr = self.proof_for(txid, lk["C"], bh, link=False)
            claims.append(self.claim(lk, pr["record"], self.vout_paying(txid, lk["addr"], bh), fee=20000,
                                     out_spk=OP_TRUE_WSH))
        self.restart_buyer(["-con_maxblockweight=400000", "-checkmempool=0"])
        empty = self.template_ms(b2)
        hold_s = 0.0

        def timed_hold(tx):
            nonlocal hold_s
            t0 = time.time()
            try:
                self.send_held(b2, tx)
            finally:
                hold_s += time.time() - t0
        for c in claims:
            try:
                timed_hold(c)
            except Exception:
                break
            if shape == "followers":
                prev = c
                for _ in range(24):
                    f = self.child_of(prev, 0, 300)
                    timed_hold(f)
                    prev = f
        e = self.early(2)
        full = self.template_ms(b2)
        self.log.info("    %s: early set %d transactions, %d bytes (bound %d, %d); held in %.1f s (%.2f ms a transaction, "
                      "RPC included); template package ms, validity ms: empty %s, full %s", shape, e["count"], e["bytes"],
                      e["maxcount"], e["maxbytes"], hold_s, 1000 * hold_s / max(1, e["count"]), empty, full)
        self.results.append((self.current, "%s: %d tx / %d B held; empty %s ms, full %s ms" %
                             (shape, e["count"], e["bytes"], empty, full)))
        self.restart_buyer()
        self.clear()


def Decimal_to_atoms(v):
    from decimal import Decimal
    return int(Decimal(str(v)) * 100000000)


if __name__ == '__main__':
    BtcPaymentFirstBlockTest().main()
