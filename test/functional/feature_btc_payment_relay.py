#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A claim the node holds is announced to its peers (doc/sequentia/bitcoin-payment-proof.md 6.3).

1. After Bitcoin replaces the block a pooled claim's proof links to, the claimant's node re-attaches a
   fresh proof. A producer that never pooled the claim, and refused its stale version, is offered the
   re-attached claim and its dependent, and mines them, with no further block in between.
2. A producer that missed a pooled claim (it was not connected when the claim was relayed) is
   offered it again once a block is connected without it, with its dependent, and mines it.

A real bitcoind is the parent chain. Node 0 is the claimant's node; node 1 has the rule never active
(as in feature_btc_payment_proof.py); node 2 produces. Requires Bitcoin Core (PARENT_BITCOIND).
"""

import hashlib
import os
import time
from decimal import Decimal

import re

from feature_btc_payment_proof import BtcPaymentProofTest, SIGHASH_DEFAULT, TaprootSignatureHash, sign_schnorr
from test_framework.script import CScript, OP_CHECKMULTISIG
from test_framework.address import program_to_witness
from test_framework.messages import tx_from_hex
from test_framework.authproxy import JSONRPCException
from test_framework.messages import (COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, CTxOutAsset, CTxOutValue,
                                     CTxOutWitness, MSG_WTX)
from test_framework.p2p import P2PInterface
from test_framework.util import assert_equal, initialize_datadir


class InvWatcher(P2PInterface):
    """Records every transaction a node announces to it, by wtxid, in order."""
    def __init__(self):
        super().__init__()
        self.announced = []

    def on_inv(self, message):
        for i in message.inv:
            if i.type & MSG_WTX == MSG_WTX or i.type == 1:
                self.announced.append("%064x" % i.hash)

OP_TRUE_WSH = b"\x00\x20" + hashlib.sha256(b"\x51").digest()


class BtcPaymentRelayTest(BtcPaymentProofTest):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3

    def seq_args(self, extra=None):
        # The testnet's block weight: the per-tip offer's byte budget is one such block (100,000 vB).
        return super().seq_args(["-con_maxblockweight=400000"] + (extra or []))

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
            for name in only.split(",") if only else [
                    "reattached_claim_is_announced", "missed_claim_is_offered_again", "offered_after_a_lowered_tip",
                    "variants_follow_the_schedule",
                    "offered_after_a_restart", "lagging_producer_offered_after_it_catches_up", "lagging_producer_holds_it_early",
                    "bitcoin_returns_to_the_first_branch", "unmineable_package_never_offered",
                    "repooled_claims_do_not_jump_the_queue", "holders_offer_on_the_same_tips",
                    "map_follows_the_mempool", "unmineable_claims_displace_nothing", "sigops_package_not_offered",
                    "offered_once_the_template_holds_it"]:
                self.step(name)
                getattr(self, name)()
        finally:
            self.write_results()
            self.stop_bitcoind()

    def child_of(self, parent, vout, fee):
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin.append(CTxIn(COutPoint(int(parent.hash, 16), vout), nSequence=0xfffffffd))
        asset = CTxOutAsset(b"\x01" + bytes.fromhex(self.asset)[::-1])
        tx.vout.append(CTxOut(CTxOutValue(parent.vout[vout].nValue.getAmount() - fee), OP_TRUE_WSH, asset))
        tx.vout.append(CTxOut(CTxOutValue(fee), b"", asset))
        tx.wit.vtxinwit.append(CTxInWitness())
        tx.wit.vtxinwit[0].scriptWitness.stack = [b"\x51"]
        tx.wit.vtxoutwit = [CTxOutWitness() for _ in tx.vout]
        tx.rehash()
        return tx

    def mine_on(self, i, n=1):
        node = self.nodes[i]
        for _ in range(30):
            try:
                return self.generatetoaddress(node, n, node.getnewaddress(), sync_fun=self.no_op)
            except JSONRPCException as e:
                # The producer will not build on a parent whose anchor Bitcoin just replaced; its watcher is
                # disconnecting it.
                if "no longer on the parent chain" not in e.error["message"]:
                    raise
                time.sleep(1)
        raise AssertionError("the producer never got past a replaced anchor")

    def pooled_on_claimant_only(self):
        """A paid lock, its claim and the claim's child pooled on node 0 while node 2 is away."""
        lock = self.fresh_lock()
        self.sync_blocks()
        self.disconnect_nodes(0, 2)
        ptx, pr, vout = self.paid(lock)
        claim = self.claim(lock, pr["record"], vout, out_spk=OP_TRUE_WSH)
        kid = self.child_of(claim, 0, 3000)
        self.nodes[0].sendrawtransaction(claim.serialize().hex())
        self.nodes[0].sendrawtransaction(kid.serialize().hex())
        self.connect_nodes(2, 0)
        self.sync_blocks()
        time.sleep(3)
        assert claim.hash not in self.nodes[2].getrawmempool()
        return lock, ptx, pr, claim, kid

    def reattached_claim_is_announced(self):
        lock, ptx, pr, claim, kid = self.pooled_on_claimant_only()
        b = self.btc_rpc()
        b.invalidateblock(pr["blockhash"])
        self.btc_mine(2)  # the payment is mined again, in the first new block
        self.wait_for(lambda: claim.hash not in self.nodes[0].getrawmempool(), "the stale claim leaves node 0's mempool")
        self.watcher_left(pr["blockhash"])
        # The producer refuses the stale version.
        try:
            self.nodes[2].sendrawtransaction(claim.serialize().hex())
            raise AssertionError("the producer took the stale claim")
        except JSONRPCException as e:
            why = e.error["message"]
        assert "btcpay" in why, why
        # The producer records the new Bitcoin block, one block at a time, without the claim.
        top = b.getblockcount()
        for _ in range(30):
            blk = self.mine_on(2)[0]
            if self.anchor_of(blk, self.nodes[2]) >= top:
                break
            time.sleep(0.3)
        self.sync_blocks()
        tip = self.nodes[2].getbestblockhash()
        self.wait_for(lambda: claim.hash in self.nodes[0].getrawmempool(), "node 0 re-attaches a fresh proof", timeout=60)
        assert self.debug_lines(self.nodes[0], "BtcPayment: re-attached"), "no re-attach line"
        # Offered to the producer with no block in between: the re-attach thread announced it.
        self.wait_for(lambda: {claim.hash, kid.hash} <= set(self.nodes[2].getrawmempool()),
                      "the producer pools the re-attached claim and its dependent", timeout=30)
        assert_equal(self.nodes[2].getbestblockhash(), tip)
        blk = self.mine_on(2)[0]
        txs = self.nodes[2].getblock(blk)["tx"]
        assert claim.hash in txs and kid.hash in txs, txs
        self.sync_blocks()
        self.results.append((self.current, "re-attached claim and dependent mined by the producer in %s" % blk[:16]))

    def missed_claim_is_offered_again(self):
        lock, ptx, pr, claim, kid = self.pooled_on_claimant_only()
        # A block connected without it: node 0 offers it, with its dependent, to every peer.
        self.mine_on(2)
        self.sync_blocks()
        self.wait_for(lambda: {claim.hash, kid.hash} <= set(self.nodes[2].getrawmempool()),
                      "the producer is offered the claim it missed", timeout=30)
        blk = self.mine_on(2)[0]
        txs = self.nodes[2].getblock(blk)["tx"]
        assert claim.hash in txs and kid.hash in txs, txs
        self.sync_blocks()
        self.results.append((self.current, "missed claim and dependent offered again and mined in %s" % blk[:16]))

    # ------------------------------------------------- the per-tip offer (A2)
    def phase(self, txid):
        """The claim's phase in the shared schedule: its uint256's first byte (the last of the hex) modulo 8."""
        return int(txid[-2:], 16) % 8

    def offer_lines(self, node, since=0):
        """Node's per-tip offer lines after `since` of them: (tip, offered, transactions, due, tracked, selected)."""
        out = []
        for line in self.debug_lines(node, "offered again to peers")[since:]:
            m = re.search(r"tip (\d+): (\d+) claim\(s\) offered again to peers \((\d+) transaction\(s\)\); (\d+) due, "
                          r"(\d+) tracked; the selection holds (\d+)", line)
            if m:
                out.append(tuple(int(x) for x in m.groups()))
        return out

    def offered_at(self, node, height, txid):
        return bool(self.debug_lines(node, "tip %d: claim %s offered again" % (height, txid)))

    def announced_at(self, node, height, txid):
        return bool(self.debug_lines(node, "tip %d: %s announced" % (height, txid)))

    def empty_block_on(self, i):
        node = self.nodes[i]
        return node.generateblock(node.getnewaddress(), [], invalid_call=False)["hash"]

    def wait_pooled(self, node, txids, timeout=15):
        end = time.time() + timeout
        while time.time() < end:
            if set(txids) <= set(node.getrawmempool()):
                return True
            time.sleep(0.25)
        return False

    def offered_after_a_lowered_tip(self):
        """RV110 1, KR155 1: after a reorganization lowers the tip, the first new tip leaving the claim out offers it."""
        n0, n2 = self.nodes[0], self.nodes[2]
        self.disconnect_nodes(0, 1)
        lock = self.fresh_lock()
        self.sync_blocks([n0, n2])
        self.disconnect_nodes(0, 2)
        ptx, pr, vout = self.paid(lock)
        self.mine(3)
        claim = self.claim(lock, pr["record"], vout, out_spk=OP_TRUE_WSH)
        n0.sendrawtransaction(claim.serialize().hex())
        H = n0.getblockcount()
        self.connect_nodes(2, 0)
        self.sync_blocks([n0, n2])
        time.sleep(3)
        assert claim.hash not in n2.getrawmempool()
        drop = n0.getblockhash(H - 2)
        n0.invalidateblock(drop)
        n2.invalidateblock(drop)
        assert claim.hash in n0.getrawmempool()
        self.mine_on(2)
        self.sync_blocks([n0, n2])
        # The offer reaches node 2 after its relay delay (several seconds to an inbound peer).
        assert self.wait_pooled(n2, [claim.hash], timeout=60), "not offered at the first tip after the lowered one"
        n0.reconsiderblock(drop)
        n2.reconsiderblock(drop)
        self.connect_nodes(0, 1)
        self.mine_on(2)
        self.sync_blocks()
        self.results.append((self.current, "tip lowered from %d to %d; offered at the first new tip" % (H, H - 3)))

    def tx_bytes_in(self, node):
        return sum(p["bytesrecv_per_msg"].get("tx", 0) for p in node.getpeerinfo())

    def variants_follow_the_schedule(self):
        """RV110 2, KR155 3: two nodes holding different variants of one claim download each other's only at the
        left-out tips the schedule offers it (1, 2, 4, 8), not at every tip."""
        n0, n2 = self.nodes[0], self.nodes[2]
        self.disconnect_nodes(0, 1)
        lock = self.fresh_lock()
        t1 = self.pay(lock["addr"], lock["amount"])
        t2 = self.pay(lock["addr"], lock["amount"])
        bh = self.btc_mine(1)[0]
        self.mine_anchored(self.btc_rpc().getblockheader(bh)["height"])
        self.mine(1)
        self.sync_blocks([n0, n2])
        a = self.claim(lock, self.proof_for(t1, lock["C"], bh)["record"], self.vout_paying(t1, lock["addr"], bh), out_spk=OP_TRUE_WSH)
        b = self.claim(lock, self.proof_for(t2, lock["C"], bh)["record"], self.vout_paying(t2, lock["addr"], bh), out_spk=OP_TRUE_WSH)
        assert a.hash == b.hash and a.getwtxid() != b.getwtxid()
        self.disconnect_nodes(0, 2)
        n0.sendrawtransaction(a.serialize().hex())
        n2.sendrawtransaction(b.serialize().hex())
        self.connect_nodes(2, 0)
        time.sleep(12)
        expected, heights = [], {}
        phase = self.phase(a.hash)
        r0, r2 = self.tx_bytes_in(n0), self.tx_bytes_in(n2)
        for k in range(1, 21):
            self.empty_block_on(2)
            self.sync_blocks([n0, n2])
            h = n2.getblockcount()
            heights[h] = k
            if k <= 2 or (h + phase) % 8 == 0:
                expected.append(k)
            time.sleep(3)
        time.sleep(15)
        # Each node's offers, from its own log: exactly the schedule.
        for node in (n0, n2):
            tips = sorted(heights[int(m)] for line in self.debug_lines(node, "claim %s offered again" % a.hash)
                          for m in re.findall(r"tip (\d+): claim", line) if int(m) in heights)
            assert_equal(tips, expected)
        # And each fetched the other's variant once per offer: the bytes it received over the variant's size.
        got0 = round((self.tx_bytes_in(n0) - r0) / len(b.serialize()))
        got2 = round((self.tx_bytes_in(n2) - r2) / len(a.serialize()))
        self.log.info("    offered at left-out tips %s; downloads: node 0 %d, node 2 %d", expected, got0, got2)
        # Never more than one per offer: two offers a tip apart can arrive as one (the peer's refusal of the first
        # is still in its filter when the second comes).
        assert 1 <= got0 <= len(expected) and 1 <= got2 <= len(expected), (got0, got2, expected)
        self.connect_nodes(0, 1)
        self.mine_on(2)
        self.sync_blocks()
        self.results.append((self.current, "cross-variant downloads at left-out tips %s of 20, both ways" % expected))

    def many_claims(self, n):
        """n locks paid in a few Bitcoin transactions, each claim proving its own lock's payment, all anchored."""
        node = self.nodes[0]
        btc_tip = self.btc_rpc().getblockcount()
        F = self.anchor_of(node.getbestblockhash())
        locks = []
        for k in range(n):
            locks.append(self.new_lock(10_000, F, btc_tip + 40, btc_tip + 46))
            if k % 20 == 19:
                self.mine(1)
        self.mine(1)
        for lk in locks:
            lk["C"] = self.lock_coin_anchor(lk)
        pays = []
        for k in range(0, n, 10):
            group = locks[k:k + 10]
            txid = self.bbuyer.sendmany("", {lk["addr"]: Decimal("0.0001") for lk in group})
            pays += [txid] * len(group)
            if k % 120 == 110:
                self.btc_mine(1)
        self.btc_mine(1)
        self.mine_anchored(self.btc_rpc().getblockcount())
        claims = []
        proofs = {}
        for lk, txid in zip(locks, pays):
            blockhash = self.bbuyer.gettransaction(txid)["blockhash"]
            if txid not in proofs:
                proofs[txid] = self.proof_for(txid, lk["C"], blockhash)["record"]
                rec = proofs[txid]
            else:
                rec = self.proof_for(txid, lk["C"], blockhash)["record"]
            claims.append(self.claim(lk, rec, self.vout_paying(txid, lk["addr"], blockhash), out_spk=OP_TRUE_WSH))
        return claims

    def watch_tip(self, watcher, wanted, quiet=12, timeout=120):
        """The wanted wtxids announced to `watcher` until no announcement has come for `quiet` seconds."""
        end, last, n = time.time() + timeout, time.time(), len(watcher.announced)
        while time.time() < end and time.time() - last < quiet:
            time.sleep(1)
            if len(watcher.announced) != n:
                n, last = len(watcher.announced), time.time()
        got = set(watcher.announced) & wanted
        watcher.announced.clear()
        return got

    def big_child(self, parent, vout, outputs, fee, extras):
        """A child of `parent` with `outputs` further outputs, which also spends each (tx, n) in `extras`, all
        OP_TRUE_WSH outputs of the same asset."""
        tx = self.child_of(parent, vout, fee)
        asset = tx.vout[0].nAsset
        each = 1000
        value = tx.vout[0].nValue.getAmount() - each * outputs
        for extra_tx, extra_n in extras:
            tx.vin.append(CTxIn(COutPoint(int(extra_tx.hash, 16), extra_n), nSequence=0xfffffffd))
            tx.wit.vtxinwit.append(CTxInWitness())
            tx.wit.vtxinwit[-1].scriptWitness.stack = [b"\x51"]
            value += extra_tx.vout[extra_n].nValue.getAmount()
        tx.vout[0].nValue = CTxOutValue(value)
        for _ in range(outputs):
            tx.vout.insert(1, CTxOut(CTxOutValue(each), OP_TRUE_WSH, asset))
        tx.wit.vtxoutwit = [CTxOutWitness() for _ in tx.vout]
        tx.rehash()
        return tx

    def offered_after_a_restart(self):
        """A claim loaded from mempool.dat at a restart is offered at the first tip that leaves it out."""
        n0, n2 = self.nodes[0], self.nodes[2]
        lock, ptx, pr, claim, kid = self.pooled_on_claimant_only()
        self.restart_node(0, self.seq_args())
        n0.loadwallet("w")
        n0.setfeeexchangerates(n2.getfeeexchangerates())
        assert claim.hash in n0.getrawmempool()
        self.connect_nodes(0, 1)
        self.connect_nodes(2, 0)
        self.mine_on(2)
        self.sync_blocks()
        assert self.wait_pooled(n2, [claim.hash, kid.hash]), "not offered after the restart"
        self.mine_on(2)
        self.sync_blocks()
        self.results.append((self.current, "claim and dependent from mempool.dat offered at the first tip"))

    def lagging_producer_offered_after_it_catches_up(self):
        """A producer that refused the claim while its tip lagged the anchor is offered it at the first tip after
        it caught up. The proof ends at an anchor Bitcoin has since buried six blocks deep, below what the lagging
        node can check against its Bitcoin daemon, so it refuses the claim rather than holding it early."""
        n0, n2 = self.nodes[0], self.nodes[2]
        lock = self.fresh_lock()
        self.sync_blocks()
        self.disconnect_nodes(0, 2)
        ptx, pr, vout = self.paid(lock)  # node 0 records the payment's block; node 2 does not
        self.btc_mine(6)                  # the payment's block falls below the top six Bitcoin heights
        claim = self.claim(lock, pr["record"], vout, out_spk=OP_TRUE_WSH)
        n0.sendrawtransaction(claim.serialize().hex())
        try:
            n2.sendrawtransaction(claim.serialize().hex())
            raise AssertionError("the lagging producer took the claim")
        except JSONRPCException as e:
            assert "btcpay-not-in-anchor-chain" in e.error["message"], e.error
        assert_equal(n2.getbtcpaymentearly()["count"], 0)
        self.connect_nodes(2, 0)
        self.sync_blocks()
        time.sleep(3)
        assert claim.hash not in n2.getrawmempool()
        self.mine_on(2)
        self.sync_blocks()
        # The offer reaches node 2 after its relay delay (several seconds to an inbound peer).
        assert self.wait_pooled(n2, [claim.hash], timeout=60), "not offered after the producer caught up"
        self.mine_on(2)
        self.sync_blocks()
        self.results.append((self.current, "refused while lagging; offered at the first tip after"))

    def lagging_producer_holds_it_early(self):
        """The same producer, with the proof's anchor still among the top Bitcoin heights it can check: it holds the
        claim beside its mempool (6.4) and pools it itself once it catches up, without the offer."""
        n0, n2 = self.nodes[0], self.nodes[2]
        lock = self.fresh_lock()
        self.sync_blocks()
        self.disconnect_nodes(0, 2)
        ptx, pr, vout = self.paid(lock)
        claim = self.claim(lock, pr["record"], vout, out_spk=OP_TRUE_WSH)
        n0.sendrawtransaction(claim.serialize().hex())
        try:
            n2.sendrawtransaction(claim.serialize().hex())
            raise AssertionError("the lagging producer pooled the claim")
        except JSONRPCException as e:
            assert_equal(e.error["code"], -37)
        assert claim.hash in [c["txid"] for c in n2.getbtcpaymentearly()["claims"]]
        self.connect_nodes(2, 0)
        self.sync_blocks()
        assert self.wait_pooled(n2, [claim.hash], timeout=60), "held early, not pooled once the producer caught up"
        self.mine_on(2)
        self.sync_blocks()
        self.results.append((self.current, "held early while lagging (-37); pooled by itself once caught up"))

    def bitcoin_returns_to_the_first_branch(self):
        """Bitcoin replaces the claim's payment block, then returns to it: the claim comes back each time with the
        proof of the branch Bitcoin is on, and is mined."""
        n2 = self.nodes[2]
        lock, ptx, pr, claim, kid = self.pooled_on_claimant_only()
        b = self.btc_rpc()
        first = pr["blockhash"]
        b.invalidateblock(first)
        self.btc_mine(2)
        self.watcher_left(first)
        self.mine_on(2)
        self.sync_blocks()
        top = b.getblockcount()
        for _ in range(30):
            if self.anchor_of(self.mine_on(2)[0], n2) >= top:
                break
            time.sleep(0.3)
        self.sync_blocks()

        def pooled_or_mined():
            if claim.hash in n2.getrawmempool():
                return True
            info = n2.getrawtransaction(claim.hash, True) if claim.hash in self.mined_txids(n2) else None
            return info is not None
        self.wait_for(pooled_or_mined, "back after the first reorganization (pooled or mined)", 60)
        wtxid_b = n2.getmempoolentry(claim.hash)["wtxid"] if claim.hash in n2.getrawmempool() else None
        # Bitcoin goes back to the first branch, which grows longer.
        rival = b.getblockhash(b.getblockheader(first)["height"])  # the second branch's block at that height
        b.reconsiderblock(first)
        b.invalidateblock(rival)
        self.btc_mine(4)
        assert b.getblockheader(first)["confirmations"] > 0, "Bitcoin is not back on the first branch"
        top = b.getblockcount()
        if wtxid_b is not None:
            self.wait_for(lambda: claim.hash not in n2.getrawmempool() or
                          n2.getmempoolentry(claim.hash)["wtxid"] != wtxid_b, "the claim of the second branch leaves", 60)
        for _ in range(30):
            if self.anchor_of(self.mine_on(2)[0], n2) >= top:
                break
            time.sleep(0.3)
        self.sync_blocks()
        for _ in range(6):
            if claim.hash in self.mined_txids(n2):
                break
            self.mine_on(2)
            time.sleep(3)
        else:
            raise AssertionError("not mined after Bitcoin returned to the first branch")
        self.sync_blocks()
        self.results.append((self.current, "back on the first branch with its proof there; mined"))

    def txid_of(self, node, wtxid):
        for t, e in node.getrawmempool(True).items():
            if e["wtxid"] == wtxid:
                return t
        raise AssertionError("no pooled transaction with wtxid " + wtxid)

    def mined_txids(self, node, depth=6):
        """Transactions in the node's last `depth` blocks."""
        out, h = set(), node.getblockcount()
        for x in range(max(0, h - depth + 1), h + 1):
            out |= set(node.getblock(node.getblockhash(x))["tx"])
        return out

    def big_parents(self, target_weight=(196_000, 199_000), fee=400_000):
        """Two unconfirmed transactions of many OP_TRUE_WSH outputs, sharing `fee`, each of a weight in
        `target_weight`: each standard (at most 200,000) and small enough for a block template, but the two together
        are more than it holds, so a transaction spending from both never fits one. They spend OP_TRUE_WSH coins, not
        a wallet's, so a restart without the mempool forgets them. Mines a block, for those coins."""
        n0 = self.nodes[0]
        parents, total = [], 0
        for coin_tx, cn in self.op_true_coins(2):
            value, asset = coin_tx.vout[cn].nValue.getAmount(), coin_tx.vout[cn].nAsset
            n, each, share = 620, 1000, fee // 2
            for _ in range(20):
                tx = CTransaction()
                tx.nVersion = 2
                tx.vin = [CTxIn(COutPoint(int(coin_tx.hash, 16), cn), nSequence=0xfffffffd)]
                tx.vout = [CTxOut(CTxOutValue(each), OP_TRUE_WSH, asset) for _ in range(n)]
                tx.vout.append(CTxOut(CTxOutValue(value - each * n - share), OP_TRUE_WSH, asset))
                tx.vout.append(CTxOut(CTxOutValue(share), b"", asset))
                tx.wit.vtxinwit = [CTxInWitness()]
                tx.wit.vtxinwit[0].scriptWitness.stack = [b"\x51"]
                tx.wit.vtxoutwit = [CTxOutWitness() for _ in tx.vout]
                tx.rehash()
                w = tx.get_weight()
                if target_weight[0] < w < target_weight[1]:
                    break
                mid = sum(target_weight) // 2
                n += max(1, (mid - w) // 312) if w < target_weight[0] else -max(1, (w - mid) // 312)
            else:
                raise AssertionError("could not size a parent")
            n0.sendrawtransaction(tx.serialize().hex())
            parents.append(tx)
            total += w
        return parents, total

    def claim_with_extra_inputs(self, lock, record, vout, extras, fee):
        """A claim of `lock` that also spends each (tx, n) in `extras`, all OP_TRUE_WSH outputs; their value goes to
        outputs of their own asset."""
        tx = self.claim(lock, record, vout, fee=fee, out_spk=OP_TRUE_WSH)
        spent = [lock["txout"]]
        for extra_tx, extra_n in extras:
            extra_tx.rehash()
            tx.vin.append(CTxIn(COutPoint(int(extra_tx.hash, 16), extra_n), nSequence=0xfffffffd))
            tx.vout.insert(1, CTxOut(CTxOutValue(extra_tx.vout[extra_n].nValue.getAmount()), OP_TRUE_WSH,
                                     extra_tx.vout[extra_n].nAsset))
            w = CTxInWitness()
            w.scriptWitness.stack = [b"\x51"]
            tx.wit.vtxinwit.append(w)
            spent.append(extra_tx.vout[extra_n])
        tx.wit.vtxoutwit = [CTxOutWitness() for _ in tx.vout]
        sighash = TaprootSignatureHash(tx, spent, SIGHASH_DEFAULT, self.genesis, 0, scriptpath=True, script=lock["claim"])
        tx.wit.vtxinwit[0].scriptWitness.stack[-3] = sign_schnorr(lock["sk_b"], sighash)
        tx.rehash()
        return tx

    def paid_claims(self, locks, fees):
        pays = [self.pay(lk["addr"], lk["amount"]) for lk in locks]
        bh = self.btc_mine(1)[0]
        self.mine_anchored(self.btc_rpc().getblockheader(bh)["height"])
        out = []
        for lk, txid, fee in zip(locks, pays, fees):
            rec = self.proof_for(txid, lk["C"], bh)["record"]
            out.append((self.claim(lk, rec, self.vout_paying(txid, lk["addr"], bh), fee=fee, out_spk=OP_TRUE_WSH),
                        rec, self.vout_paying(txid, lk["addr"], bh)))
        return out

    def unmineable_package_never_offered(self):
        """A3 ruling 2: a claim on outputs of standard transactions that together are too heavy for any block this
        node builds is never offered and keeps no other claim waiting."""
        n0 = self.nodes[0]
        self.disconnect_nodes(0, 2)
        la, lb = [self.fresh_lock() for _ in range(2)]
        (ca, reca, va), (cb, recb, vb) = self.paid_claims([la, lb], [5000, 5000])
        parents, w = self.big_parents()
        self.log.info("    parents of %d weight in all", w)
        heavy = self.claim_with_extra_inputs(la, reca, va, [(p, 0) for p in parents], 9000)
        n0.sendrawtransaction(heavy.serialize().hex())
        n0.sendrawtransaction(cb.serialize().hex())
        watcher = n0.add_p2p_connection(InvWatcher())
        wanted = {heavy.getwtxid(), cb.getwtxid()} | {p.getwtxid() for p in parents}
        seen = set()
        for _ in range(3):
            self.empty_block_on(0)
            seen |= self.watch_tip(watcher, wanted, quiet=8)
        assert not seen & (wanted - {cb.getwtxid()}), seen
        assert cb.getwtxid() in seen
        watcher.peer_disconnect()
        self.connect_nodes(0, 2)
        self.results.append((self.current, "parents of %d weight: their claim never offered; the other claim offered" % w))
        self.clear_unmineable()

    def clear_unmineable(self):
        """Mine what can be mined; whatever stays pooled on node 0 is removed by a restart without its mempool."""
        for _ in range(2):
            self.mine(1)
            self.sync_blocks()
        self.restart_node(0, self.seq_args(["-persistmempool=0"]))
        self.nodes[0].loadwallet("w")
        self.nodes[0].setfeeexchangerates(self.nodes[2].getfeeexchangerates())
        self.connect_nodes(0, 1)
        self.connect_nodes(2, 0)
        self.sync_blocks()

    def repooled_claims_do_not_jump_the_queue(self):
        """A3 ruling 1: a claim pooled afresh before every tip does not delay an older due claim that ranks above
        it: here each newcomer's package is heavier than a block, and the honest claim is offered at every tip it
        is due."""
        n0 = self.nodes[0]
        self.disconnect_nodes(0, 2)
        locks = [self.fresh_lock() for _ in range(4)]
        paid = self.paid_claims(locks, [20000, 400, 400, 400])
        honest = paid[0][0]
        parents, _ = self.big_parents()  # mines a block: made before any claim is pooled
        n0.sendrawtransaction(honest.serialize().hex())
        attackers = []
        for i, (claim, rec, v) in enumerate(paid[1:]):
            # A child also spending from both parents, taking its package just over 100,000 vB: every transaction
            # standard, but the package heavier than any block.
            n = 0
            while True:
                child = self.big_child(claim, 0, n, 4_000_000, [(p, i) for p in parents])
                package = child.get_vsize() + claim.get_vsize() + sum(p.get_vsize() for p in parents)
                if package > 100_050:
                    break
                n += 1
            assert child.get_weight() <= 200_000, child.get_weight()
            attackers.append((claim, child))
        phase = self.phase(honest.hash)
        got = []
        for k in range(1, 4):
            claim, child = attackers[k - 1]
            n0.sendrawtransaction(claim.serialize().hex())
            n0.sendrawtransaction(child.serialize().hex())
            since = len(self.offer_lines(n0))
            self.empty_block_on(0)
            h = n0.getblockcount()
            self.wait_for(lambda: len(self.offer_lines(n0, since)) >= 1, "the tip's offer line")
            due = k <= 2 or (h + phase) % 8 == 0
            children = any(self.announced_at(n0, h, ch.hash) for c, ch in attackers)
            got.append((k, due, self.offered_at(n0, h, honest.hash), children))
        self.log.info("    tip, honest due, honest offered, a heavy child announced: %s", got)
        assert all(offered == due for k, due, offered, children in got), got
        assert not any(children for k, due, offered, children in got), got
        self.connect_nodes(0, 2)
        self.results.append((self.current, "honest claim offered at every tip it was due: %s" % got))
        self.clear_unmineable()

    def holders_offer_on_the_same_tips(self):
        """A3 ruling 3, RV110's stagger: node 0 holds variant a; node 2 holds b; node 3 takes b from node 2's first
        offer. After each holder's first two left-out tips, both offer on the shared tips, so node 0 downloads b at
        tips 1, 2 and 3 and then only at the shared ones."""
        n0, n2 = self.nodes[0], self.nodes[2]
        if len(self.nodes) < 4:
            initialize_datadir(self.options.tmpdir, 3, "elementsregtest")
            self.add_nodes(1, [self.seq_args()], chain=["elementsregtest"])
            self.start_node(3)
            self.nodes[3].setfeeexchangerates(n0.getfeeexchangerates())
        n3 = self.nodes[3]
        self.connect_nodes(3, 2)
        self.sync_blocks()
        self.disconnect_nodes(0, 1)
        lock = self.fresh_lock()
        t1 = self.pay(lock["addr"], lock["amount"])
        t2 = self.pay(lock["addr"], lock["amount"])
        bh = self.btc_mine(1)[0]
        self.mine_anchored(self.btc_rpc().getblockheader(bh)["height"])
        self.mine(1)
        self.sync_blocks([n0, n2, n3])
        a = self.claim(lock, self.proof_for(t1, lock["C"], bh)["record"], self.vout_paying(t1, lock["addr"], bh), out_spk=OP_TRUE_WSH)
        b = self.claim(lock, self.proof_for(t2, lock["C"], bh)["record"], self.vout_paying(t2, lock["addr"], bh), out_spk=OP_TRUE_WSH)
        self.disconnect_nodes(0, 2)
        self.disconnect_nodes(3, 2)
        n0.sendrawtransaction(a.serialize().hex())
        n2.sendrawtransaction(b.serialize().hex())
        self.connect_nodes(2, 0)
        self.connect_nodes(3, 2)
        time.sleep(8)
        phase = self.phase(a.hash)
        expected, heights = [], {}
        r0 = self.tx_bytes_in(n0)
        for k in range(1, 21):
            self.empty_block_on(2)
            self.sync_blocks([n0, n2, n3])
            if k == 1:
                assert self.wait_pooled(n3, [b.hash]), "node 3 did not take b from node 2's first offer"
                self.connect_nodes(3, 0)
            h = n2.getblockcount()
            heights[h] = k
            if k <= 3 or (h + phase) % 8 == 0:
                expected.append(k)
            time.sleep(4)
        time.sleep(15)
        offers = {}
        for name, node in (("node 2", n2), ("node 3", n3)):
            offers[name] = sorted(heights[int(m)] for line in self.debug_lines(node, "claim %s offered again" % b.hash)
                                  for m in re.findall(r"tip (\d+): claim", line) if int(m) in heights)
        union = sorted(set(offers["node 2"]) | set(offers["node 3"]))
        got = round((self.tx_bytes_in(n0) - r0) / len(b.serialize()))
        self.log.info("    offers of b: %s; their tips together %s (expected %s); node 0 downloaded b %d times",
                      offers, union, expected, got)
        assert_equal(union, expected)
        # Each offer costs node 0 at most one download. An offer that reaches node 0 only after its next tip (relay
        # delays run to seconds, and tips come every few here) is fetched again there, since the filter of recent
        # refusals is cleared at every tip, so the count is bounded by the offers, not by the tips they share.
        assert 1 <= got <= len(offers["node 2"]) + len(offers["node 3"]), (got, offers)
        self.disconnect_nodes(3, 0)  # node 3 stays connected to node 2, and syncs through it
        self.connect_nodes(0, 1)
        self.mine_on(2)
        self.sync_blocks()
        self.results.append((self.current, "two holders a tip apart: offered together at %s; %d downloads in 20 tips" %
                             (union, got)))

    def map_follows_the_mempool(self):
        """A2 ruling 5: a claim leaves the per-tip record when it is mined, and a same-txid replacement takes the old
        variant's place (one entry), as the node's own count of pooled claims shows at the next tip."""
        n0 = self.nodes[0]
        self.disconnect_nodes(0, 2)
        lock = self.fresh_lock()
        heavy_pay = self.bbuyer.sendmany("", dict([(lock["addr"], Decimal(lock["amount"]) / Decimal(100000000))] +
                                                   [(self.bminer.getnewaddress(), Decimal("0.0001")) for _ in range(40)]))
        light_pay = self.pay(lock["addr"], lock["amount"])
        bh = self.btc_mine(1)[0]
        self.mine_anchored(self.btc_rpc().getblockheader(bh)["height"])
        heavy = self.claim(lock, self.proof_for(heavy_pay, lock["C"], bh)["record"],
                           self.vout_paying(heavy_pay, lock["addr"], bh), out_spk=OP_TRUE_WSH)
        light = self.claim(lock, self.proof_for(light_pay, lock["C"], bh)["record"],
                           self.vout_paying(light_pay, lock["addr"], bh), out_spk=OP_TRUE_WSH)
        n0.sendrawtransaction(heavy.serialize().hex())
        since = len(self.offer_lines(n0))
        self.empty_block_on(0)
        self.wait_for(lambda: len(self.offer_lines(n0, since)) >= 1, "offer line")
        assert_equal(self.offer_lines(n0, since)[0][4], 1)
        n0.sendrawtransaction(light.serialize().hex())  # a lighter proof of the same txid replaces it
        assert_equal(n0.getmempoolentry(light.hash)["wtxid"], light.getwtxid())
        since = len(self.offer_lines(n0))
        self.empty_block_on(0)
        self.wait_for(lambda: len(self.offer_lines(n0, since)) >= 1, "offer line")
        assert_equal(self.offer_lines(n0, since)[0][4], 1)
        blk = self.mine(1)[0]
        assert light.hash in n0.getblock(blk)["tx"]
        since = len(self.offer_lines(n0))
        self.empty_block_on(0)
        time.sleep(2)
        assert all(x[4] == 0 for x in self.offer_lines(n0, since)), self.offer_lines(n0, since)
        self.connect_nodes(0, 2)
        self.sync_blocks()
        self.results.append((self.current, "one entry through a replacement; none once mined"))


    def op_true_coins(self, n, amount=1):
        """n confirmed OP_TRUE_WSH coins of the traded asset: (tx, output index) each."""
        n0 = self.nodes[0]
        addr = program_to_witness(0, hashlib.sha256(b"\x51").digest())
        txids = [n0.sendtoaddress(address=addr, amount=amount, assetlabel=self.asset, fee_asset_label=self.asset)
                 for _ in range(n)]
        self.mine(1)
        out = []
        for t in txids:
            tx = tx_from_hex(n0.getrawtransaction(t))
            tx.rehash()
            out.append((tx, [i for i, o in enumerate(tx.vout) if o.scriptPubKey == OP_TRUE_WSH][0]))
        return out

    def unmineable_claims_displace_nothing(self):
        """A4, RV110's probe "tracked": two parents too heavy together for any template with three claims on both,
        naming fees no template can collect in full, displace nothing: the honest claim is offered at every tip it is due. (On 0b1e6023ef's
        binary, run with BTCPAY_EXTRA_ARGS=-btcpayreoffertracked=3, the honest claim was pushed out of the tracked set.)"""
        n0 = self.nodes[0]
        extra = [a for a in os.environ.get("BTCPAY_EXTRA_ARGS", "").split(",") if a]
        self.restart_node(0, self.seq_args(extra))
        n0.loadwallet("w")
        n0.setfeeexchangerates(self.nodes[2].getfeeexchangerates())
        self.connect_nodes(0, 1)
        self.connect_nodes(2, 0)
        locks = [self.fresh_lock() for _ in range(4)]
        paid = self.paid_claims(locks, [6000, 9000, 9000, 9000])
        honest = paid[0][0]
        parents, w = self.big_parents(fee=5_000_000)  # mines a block for their funding coins
        n0.sendrawtransaction(honest.serialize().hex())
        heavy = [self.claim_with_extra_inputs(locks[i], paid[i][1], paid[i][2], [(p, i - 1) for p in parents], 9000)
                 for i in (1, 2, 3)]
        for c in heavy:
            n0.sendrawtransaction(c.serialize().hex())
        phase = self.phase(honest.hash)
        got = []
        for k in range(1, 5):
            self.empty_block_on(0)
            h = n0.getblockcount()
            self.wait_for(lambda: self.debug_lines(n0, "BtcPayment: tip %d: " % h), "the tip's offer")
            due = k <= 2 or (h + phase) % 8 == 0
            got.append((k, due, self.offered_at(n0, h, honest.hash),
                        any(self.offered_at(n0, h, c.hash) for c in heavy)))
        self.log.info("    tip, honest due, honest offered, a heavy claim offered: %s", got)
        assert all(offered == due for k, due, offered, x in got), got
        assert not any(x for k, due, offered, x in got), got
        self.results.append((self.current, "parents of %d weight and 3 claims on them: honest offered at %s" %
                             (w, [k for k, d, o, x in got if o])))
        self.clear_unmineable()

    def bare_multisig_parent(self, coin, outputs):
        """A transaction spending an OP_TRUE_WSH coin into `outputs` 1-of-1 bare multisig outputs (80 signature-
        operation cost each, counted from the output script) and one OP_TRUE_WSH output."""
        tx_in, n = coin
        value, asset = tx_in.vout[n].nValue.getAmount(), tx_in.vout[n].nAsset
        key = bytes.fromhex("02" + "11" * 32)
        msig = CScript([1, key, 1, OP_CHECKMULTISIG])
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(COutPoint(int(tx_in.hash, 16), n), nSequence=0xfffffffd)]
        fee, each = 100_000, 1000
        tx.vout = [CTxOut(CTxOutValue(each), msig, asset) for _ in range(outputs)]
        tx.vout.append(CTxOut(CTxOutValue(value - each * outputs - fee), OP_TRUE_WSH, asset))
        tx.vout.append(CTxOut(CTxOutValue(fee), b"", asset))
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [b"\x51"]
        tx.wit.vtxoutwit = [CTxOutWitness() for _ in tx.vout]
        tx.rehash()
        return tx

    def sigops_package_not_offered(self):
        """A4: a claim whose ancestor package fits a template by weight but needs more signature operations than
        a block allows is not offered (the template cannot hold it); a claim beside it is."""
        n0 = self.nodes[0]
        # At the default -bytespersigop=20 every unit of signature-operation cost counts as 5 vB, so such a
        # package is too large by size before it is by signature operations. Without that sizing it fits by
        # weight and only the template's own signature-operation limit keeps it out.
        self.restart_node(0, self.seq_args(["-bytespersigop=0"]))
        n0.loadwallet("w")
        n0.setfeeexchangerates(self.nodes[2].getfeeexchangerates())
        self.connect_nodes(0, 1)
        self.connect_nodes(2, 0)
        coins = self.op_true_coins(5)
        locks = [self.fresh_lock() for _ in range(2)]
        paid = self.paid_claims(locks, [9000, 5000])
        parents = [self.bare_multisig_parent(c, 199) for c in coins]
        for p in parents:
            n0.sendrawtransaction(p.serialize().hex())
        heavy = self.claim_with_extra_inputs(locks[0], paid[0][1], paid[0][2],
                                             [(p, len(p.vout) - 2) for p in parents], 9000)
        n0.sendrawtransaction(heavy.serialize().hex())
        plain = paid[1][0]
        n0.sendrawtransaction(plain.serialize().hex())
        self.log.info("    package weight %d", sum(p.get_weight() for p in parents) + heavy.get_weight())
        got = []
        for k in range(1, 3):
            self.empty_block_on(0)
            h = n0.getblockcount()
            self.wait_for(lambda: self.debug_lines(n0, "BtcPayment: tip %d: " % h), "the tip's offer")
            got.append((k, self.offered_at(n0, h, heavy.hash), self.offered_at(n0, h, plain.hash)))
        self.log.info("    tip, heavy-sigops claim offered, the other claim offered: %s", got)
        assert all(not x and y for k, x, y in got), got
        self.results.append((self.current, "5 parents of 15,920 signature-operation cost: claim never offered"))
        self.clear_unmineable()

    def offered_once_the_template_holds_it(self):
        """A4: a due claim the template leaves out (its fee lowered on this node) is not offered, and is offered at
        the first tip after the template holds it again, without waiting for the shared tips."""
        n0 = self.nodes[0]
        self.disconnect_nodes(0, 2)
        lock = self.fresh_lock()
        (claim, rec, v), = self.paid_claims([lock], [5000])
        n0.sendrawtransaction(claim.serialize().hex())
        n0.prioritisetransaction(txid=claim.hash, fee_delta=-10_000_000)
        rows = []
        for k in range(1, 4):
            if k == 3:
                n0.prioritisetransaction(txid=claim.hash, fee_delta=10_000_000)
            self.empty_block_on(0)
            h = n0.getblockcount()
            self.wait_for(lambda: self.debug_lines(n0, "BtcPayment: tip %d: " % h), "the tip's offer")
            rows.append((k, self.offered_at(n0, h, claim.hash)))
        self.log.info("    tip, offered: %s (left out of the template at tips 1 and 2)", rows)
        assert_equal(rows, [(1, False), (2, False), (3, True)])
        self.connect_nodes(0, 2)
        for _ in range(2):
            self.mine(1)
            self.sync_blocks()
        self.results.append((self.current, "absent from the template at tips 1-2, offered at tip 3"))

    def selection_time_with_a_deep_mempool(self):
        """A4 measurement, run only when BTCPAY_CASES names it (filling the pool takes about half an hour): the
        selection a due claim triggers with the mempool several blocks deep, at the two tips where the claim is
        always due. Reads the node's own timing; asserts that the claim is offered at both."""
        n0 = self.nodes[0]
        self.disconnect_nodes(0, 2)
        lock = self.fresh_lock()
        (claim, rec, v), = self.paid_claims([lock], [5000])  # mines blocks: made before the pool is filled
        fans = []
        for _ in range(2 * int(os.environ.get("BTCPAY_FANS", "3"))):  # BTCPAY_FANS counts 1,100 spends
            (coin_tx, cn), = self.op_true_coins(1, amount=20)
            value, asset = coin_tx.vout[cn].nValue.getAmount(), coin_tx.vout[cn].nAsset
            outs, each, fee = 550, 1_000_000, 200_000
            fan = CTransaction()
            fan.nVersion = 2
            fan.vin = [CTxIn(COutPoint(int(coin_tx.hash, 16), cn), nSequence=0xfffffffd)]
            fan.vout = [CTxOut(CTxOutValue(each), OP_TRUE_WSH, asset) for _ in range(outs)]
            fan.vout.append(CTxOut(CTxOutValue(value - each * outs - fee), OP_TRUE_WSH, asset))
            fan.vout.append(CTxOut(CTxOutValue(fee), b"", asset))
            fan.wit.vtxinwit = [CTxInWitness()]
            fan.wit.vtxinwit[0].scriptWitness.stack = [b"\x51"]
            fan.wit.vtxoutwit = [CTxOutWitness() for _ in fan.vout]
            fan.rehash()
            n0.sendrawtransaction(fan.serialize().hex())
            fans.append(fan)
        while n0.getmempoolinfo()["size"]:  # one or two fans per block
            self.mine(1)
        rng_fee = [300, 500, 800, 1300, 2100, 3400]
        k = 0
        for fan in fans:
            for i in range(550):
                fee = rng_fee[k % len(rng_fee)]
                k += 1
                sp = CTransaction()
                sp.nVersion = 2
                sp.vin = [CTxIn(COutPoint(int(fan.hash, 16), i), nSequence=0xfffffffd)]
                sp.vout = [CTxOut(CTxOutValue(1_000_000 - fee), OP_TRUE_WSH, fan.vout[i].nAsset),
                           CTxOut(CTxOutValue(fee), b"", fan.vout[i].nAsset)]
                sp.wit.vtxinwit = [CTxInWitness()]
                sp.wit.vtxinwit[0].scriptWitness.stack = [b"\x51"]
                sp.wit.vtxoutwit = [CTxOutWitness() for _ in sp.vout]
                n0.sendrawtransaction(sp.serialize().hex())
                if k % 200 == 0:
                    self.log.info("    %d spends pooled", k)
        n0.sendrawtransaction(claim.serialize().hex())
        info = n0.getmempoolinfo()
        rows = []
        for _ in range(2):
            self.empty_block_on(0)
            h = n0.getblockcount()
            self.wait_for(lambda: self.debug_lines(n0, "BtcPayment: tip %d: " % h), "the tip's offer")
            line = [l for l in self.debug_lines(n0, "BtcPayment: tip %d: " % h) if "made in" in l]
            if line:
                m = re.search(r"holds (\d+) transaction\(s\), made in (\d+) us; (\d+) us in all", line[-1])
                rows.append(tuple(int(x) for x in m.groups()))
        self.log.info("    mempool %d transactions, %d bytes, %d in memory; per tip (selected, selection us, all us): %s",
                      info["size"], info["bytes"], info["usage"], rows)
        assert_equal(len(rows), 2)
        assert all(self.offered_at(n0, h, claim.hash) for h in (n0.getblockcount() - 1, n0.getblockcount()))
        self.results.append((self.current, "mempool %d tx / %d bytes: %s" % (info["size"], info["bytes"], rows)))
        self.connect_nodes(0, 2)
        self.clear_unmineable()


if __name__ == '__main__':
    BtcPaymentRelayTest().main()
