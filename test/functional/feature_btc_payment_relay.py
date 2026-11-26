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

from feature_btc_payment_proof import BtcPaymentProofTest, SIGHASH_DEFAULT, TaprootSignatureHash, sign_schnorr, scriptnum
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
                    "variants_follow_the_schedule", "more_claims_than_one_tip_offers", "byte_bound_per_tip",
                    "offered_after_a_restart", "lagging_producer_offered_after_it_catches_up",
                    "bitcoin_returns_to_the_first_branch", "unmineable_package_never_offered",
                    "repooled_claims_do_not_jump_the_queue", "holders_offer_on_the_same_tips",
                    "map_follows_the_mempool", "tracked_set_keeps_the_best"]:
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
        """Node's per-tip offer log lines after `since` of them: (tip, offered, pooled, waiting, never)."""
        out = []
        for line in self.debug_lines(node, "offered again to peers")[since:]:
            m = re.search(r"tip (\d+): (\d+) claim\(s\) offered.*?; \d+ due, (\d+) pooled; (\d+) waiting for room, "
                          r"(\d+) larger than a block", line)
            if m:
                out.append(tuple(int(x) for x in m.groups()))
        return out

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
        assert self.wait_pooled(n2, [claim.hash]), "not offered at the first tip after the lowered one"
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
        bh = self.btc_mine(1)[0]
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

    def more_claims_than_one_tip_offers(self):
        """250 claims left out, more than one template holds: at the first tip the best-ranked that fit are offered
        and the rest wait, still due; every claim is offered within the first three tips. Counted from the node's
        own log and from what a peer is sent."""
        n0 = self.nodes[0]
        self.disconnect_nodes(0, 2)
        claims = self.many_claims(250)
        for c in claims:
            n0.sendrawtransaction(c.serialize().hex())
        wanted = {c.getwtxid() for c in claims}
        watcher = n0.add_p2p_connection(InvWatcher())
        since = len(self.offer_lines(n0))
        self.empty_block_on(0)
        self.wait_for(lambda: len(self.offer_lines(n0, since)) >= 1, "the tip's offer line")
        tip, offered, pooled, waiting, never = self.offer_lines(n0, since)[0]
        self.log.info("    tip %d: %d offered, %d waiting for room, of %d pooled", tip, offered, waiting, pooled)
        assert_equal((pooled, offered + waiting, never), (250, 250, 0))
        for _ in range(2):
            self.empty_block_on(0)
        self.wait_for(lambda: wanted <= set(watcher.announced), "every claim announced to the peer within 3 tips",
                      timeout=240)
        self.log.info("    per tip: %s", self.offer_lines(n0, since))
        watcher.peer_disconnect()
        self.connect_nodes(0, 2)
        for _ in range(4):
            self.mine(1)
            self.sync_blocks()
        self.results.append((self.current, "250 claims over one template: every one offered within 3 tips"))

    def big_child(self, parent, vout, outputs, fee):
        tx = self.child_of(parent, vout, fee)
        asset = tx.vout[0].nAsset
        each = 1000
        tx.vout[0].nValue = CTxOutValue(tx.vout[0].nValue.getAmount() - each * outputs)
        for _ in range(outputs):
            tx.vout.insert(1, CTxOut(CTxOutValue(each), OP_TRUE_WSH, asset))
        tx.wit.vtxoutwit = [CTxOutWitness() for _ in tx.vout]
        tx.rehash()
        return tx

    def byte_bound_per_tip(self):
        """KR155 4, RV110 6: two claims whose packages each take most of a block: the first goes, the second does not
        fit in what is left and waits for the next tip."""
        n0 = self.nodes[0]
        self.disconnect_nodes(0, 2)
        locks = [self.fresh_lock() for _ in range(2)]
        pays = [self.pay(lk["addr"], lk["amount"]) for lk in locks]
        bh = self.btc_mine(1)[0]
        self.mine_anchored(self.btc_rpc().getblockheader(bh)["height"])
        packages = []
        for lk, txid, fee, child_fee in zip(locks, pays, (9000, 5000), (300000, 200000)):
            claim = self.claim(lk, self.proof_for(txid, lk["C"], bh)["record"], self.vout_paying(txid, lk["addr"], bh),
                               fee=fee, out_spk=OP_TRUE_WSH)
            child = self.big_child(claim, 0, 1050, child_fee)
            n0.sendrawtransaction(claim.serialize().hex())
            n0.sendrawtransaction(child.serialize().hex())
            packages.append((claim.getwtxid(), child.getwtxid()))
            self.log.info("    package of %d vB", claim.get_vsize() + child.get_vsize())
        txids = [[self.txid_of(n0, w) for w in pkg] for pkg in packages]
        phases = [self.phase(txids[i][0]) for i in (0, 1)]
        rows = []
        for k in range(1, 11):
            self.empty_block_on(0)
            h = n0.getblockcount()
            due = [k <= 2 or (h + p) % 8 == 0 for p in phases]
            self.wait_for(lambda: self.debug_lines(n0, "BtcPayment: tip %d: " % h), "the tip's offer")
            time.sleep(0.5)
            said = lambda t: bool(self.debug_lines(n0, "tip %d: %s announced" % (h, t)))
            rows.append((k, due, said(txids[0][1]), said(txids[1][1])))
            if rows[-1][3]:
                break
        self.log.info("    tip, (claim 1 due, claim 2 due), child 1 offered, child 2 offered: %s", rows)
        # Each child goes only with its claim due. Where both are due, the better child takes the room and the other
        # waits; the other goes at the first tip its claim is due without the better one.
        for k, due, c1, c2 in rows:
            assert c1 == due[0], rows
            if due[0] and due[1]:
                assert not c2, rows
            elif due[1]:
                assert c2, rows
        assert rows[-1][3] or phases[0] == phases[1], rows
        self.connect_nodes(0, 2)
        for _ in range(3):
            self.mine(1)
            self.sync_blocks()
        self.results.append((self.current, "one template per tip: %s" % rows))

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
        it caught up."""
        n0, n2 = self.nodes[0], self.nodes[2]
        lock = self.fresh_lock()
        self.sync_blocks()
        self.disconnect_nodes(0, 2)
        ptx, pr, vout = self.paid(lock)  # node 0 records the payment's block; node 2 does not
        claim = self.claim(lock, pr["record"], vout, out_spk=OP_TRUE_WSH)
        n0.sendrawtransaction(claim.serialize().hex())
        try:
            n2.sendrawtransaction(claim.serialize().hex())
            raise AssertionError("the lagging producer took the claim")
        except JSONRPCException as e:
            assert "btcpay-not-in-anchor-chain" in e.error["message"], e.error["message"]
        self.connect_nodes(2, 0)
        self.sync_blocks()
        time.sleep(3)
        assert claim.hash not in n2.getrawmempool()
        self.mine_on(2)
        self.sync_blocks()
        assert self.wait_pooled(n2, [claim.hash]), "not offered after the producer caught up"
        self.mine_on(2)
        self.sync_blocks()
        self.results.append((self.current, "refused while lagging; offered at the first tip after"))

    def bitcoin_returns_to_the_first_branch(self):
        """Bitcoin replaces the claim's payment block, then returns to it: the claim comes back each time with the
        proof of the branch Bitcoin is on, and is mined."""
        n0, n2 = self.nodes[0], self.nodes[2]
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

    def big_parent(self, target_weight=(392_500, 399_000)):
        """An unconfirmed transaction of many OP_TRUE_WSH outputs whose weight lies in `target_weight`: standard
        (under 400,000) yet above what the block template holds. It spends an OP_TRUE_WSH coin, not a wallet's, so
        a restart without the mempool forgets it."""
        n0 = self.nodes[0]
        addr = program_to_witness(0, hashlib.sha256(b"\x51").digest())
        x_txid = n0.sendtoaddress(address=addr, amount=1, assetlabel=self.asset, fee_asset_label=self.asset)
        self.mine(1)
        xt = tx_from_hex(n0.getrawtransaction(x_txid))
        xn = [i for i, o in enumerate(xt.vout) if o.scriptPubKey == OP_TRUE_WSH][0]
        value, asset = xt.vout[xn].nValue.getAmount(), xt.vout[xn].nAsset
        n, fee, each = 1240, 400_000, 1000
        for _ in range(20):
            tx = CTransaction()
            tx.nVersion = 2
            tx.vin = [CTxIn(COutPoint(int(x_txid, 16), xn), nSequence=0xfffffffd)]
            tx.vout = [CTxOut(CTxOutValue(each), OP_TRUE_WSH, asset) for _ in range(n)]
            tx.vout.append(CTxOut(CTxOutValue(value - each * n - fee), OP_TRUE_WSH, asset))
            tx.vout.append(CTxOut(CTxOutValue(fee), b"", asset))
            tx.wit.vtxinwit = [CTxInWitness()]
            tx.wit.vtxinwit[0].scriptWitness.stack = [b"\x51"]
            tx.wit.vtxoutwit = [CTxOutWitness() for _ in tx.vout]
            tx.rehash()
            w = tx.get_weight()
            if target_weight[0] < w < target_weight[1]:
                return tx, n0.sendrawtransaction(tx.serialize().hex()), w
            n += max(1, (sum(target_weight) // 2 - w) // 312) if w < target_weight[0] else -max(1, (w - sum(target_weight) // 2) // 312)
        raise AssertionError("could not size the parent")

    def claim_with_extra_input(self, lock, record, vout, extra_tx, extra_n, fee):
        """A claim of `lock` that also spends output `extra_n` (an OP_TRUE_WSH) of `extra_tx`."""
        tx = self.claim(lock, record, vout, fee=fee, out_spk=OP_TRUE_WSH)
        extra_tx.rehash()
        tx.vin.append(CTxIn(COutPoint(int(extra_tx.hash, 16), extra_n), nSequence=0xfffffffd))
        # The extra coin's value goes to an output of its own asset.
        extra_value = extra_tx.vout[extra_n].nValue.getAmount()
        tx.vout.insert(1, CTxOut(CTxOutValue(extra_value), OP_TRUE_WSH, extra_tx.vout[extra_n].nAsset))
        tx.wit.vtxoutwit = [CTxOutWitness() for _ in tx.vout]
        w = CTxInWitness()
        w.scriptWitness.stack = [b"\x51"]
        tx.wit.vtxinwit.append(w)
        tap, script = lock["tap"], lock["claim"]
        sighash = TaprootSignatureHash(tx, [lock["txout"], extra_tx.vout[extra_n]], SIGHASH_DEFAULT, self.genesis, 0,
                                       scriptpath=True, script=script)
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
        """A3 ruling 2: a claim on an output of a standard transaction too heavy for any block this node builds is
        never offered and keeps no other claim waiting."""
        n0 = self.nodes[0]
        self.disconnect_nodes(0, 2)
        la, lb = [self.fresh_lock() for _ in range(2)]
        (ca, reca, va), (cb, recb, vb) = self.paid_claims([la, lb], [5000, 5000])
        parent, parent_txid, w = self.big_parent()
        self.log.info("    parent of %d weight", w)
        heavy = self.claim_with_extra_input(la, reca, va, parent, 0, 9000)
        n0.sendrawtransaction(heavy.serialize().hex())
        n0.sendrawtransaction(cb.serialize().hex())
        watcher = n0.add_p2p_connection(InvWatcher())
        since = len(self.offer_lines(n0))
        wanted = {heavy.getwtxid(), cb.getwtxid(), parent.getwtxid()}
        seen = set()
        for _ in range(3):
            self.empty_block_on(0)
            seen |= self.watch_tip(watcher, wanted, quiet=8)
        assert heavy.getwtxid() not in seen and parent.getwtxid() not in seen, seen
        assert cb.getwtxid() in seen
        lines = self.offer_lines(n0, since)
        assert all(x[4] >= 1 for x in lines), lines
        watcher.peer_disconnect()
        self.connect_nodes(0, 2)
        self.results.append((self.current, "parent of %d weight: its claim never offered; the other claim offered" % w))
        self.clear_unmineable(parent_txid)

    def clear_unmineable(self, parent_txid):
        """Mine what can be mined; the heavy parent and its claim stay pooled on node 0 until removed by a restart
        without its mempool."""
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
        n0.sendrawtransaction(honest.serialize().hex())
        attackers = []
        for claim, rec, v in paid[1:]:
            # A child taking the claim's package just over 100,000 vB: standard, but heavier than any block.
            n = 1270
            while True:
                child = self.big_child(claim, 0, n, 4_000_000)
                if child.get_vsize() + claim.get_vsize() > 100_050 or child.get_weight() > 399_600:
                    break
                n += 1
            assert child.get_weight() < 400_000, child.get_weight()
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
            tip, offered, pooled, waiting, never = self.offer_lines(n0, since)[0]
            due = k <= 2 or (h + phase) % 8 == 0
            said = "tip %d: claim %s offered again" % (h, honest.hash)
            got.append((k, due, bool(self.debug_lines(n0, said)), never))
        self.log.info("    tip, honest due, honest offered, packages larger than a block: %s", got)
        assert all(offered == due for k, due, offered, never in got), got
        assert all(never >= 1 for k, due, offered, never in got), got
        self.connect_nodes(0, 2)
        self.results.append((self.current, "honest claim offered at every tip it was due: %s" % got))
        self.clear_unmineable(None)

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
        assert 1 <= got <= len(expected), (got, expected)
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
        assert_equal(self.offer_lines(n0, since)[0][2], 1)
        n0.sendrawtransaction(light.serialize().hex())  # a lighter proof of the same txid replaces it
        assert_equal(n0.getmempoolentry(light.hash)["wtxid"], light.getwtxid())
        since = len(self.offer_lines(n0))
        self.empty_block_on(0)
        self.wait_for(lambda: len(self.offer_lines(n0, since)) >= 1, "offer line")
        assert_equal(self.offer_lines(n0, since)[0][2], 1)
        blk = self.mine(1)[0]
        assert light.hash in n0.getblock(blk)["tx"]
        since = len(self.offer_lines(n0))
        self.empty_block_on(0)
        time.sleep(2)
        assert all(x[2] == 0 for x in self.offer_lines(n0, since)), self.offer_lines(n0, since)
        self.connect_nodes(0, 2)
        self.sync_blocks()
        self.results.append((self.current, "one entry through a replacement; none once mined"))

    def tracked_set_keeps_the_best(self):
        """A3b: at most -btcpayreoffertracked claims are tracked for the offer; a newcomer ranking above the lowest
        takes its place, one ranking below every tracked claim is not tracked."""
        n0 = self.nodes[0]
        self.restart_node(0, self.seq_args(["-btcpayreoffertracked=3"]))
        n0.loadwallet("w")
        n0.setfeeexchangerates(self.nodes[2].getfeeexchangerates())
        self.connect_nodes(0, 1)
        locks = [self.fresh_lock() for _ in range(5)]
        paid = self.paid_claims(locks, [6000, 9000, 12000, 3000, 15000])
        claims = [c for c, rec, v in paid]
        for c in claims:
            n0.sendrawtransaction(c.serialize().hex())
        assert self.debug_lines(n0, "claim %s not tracked for the per-tip offer" % claims[3].hash), "3000 was tracked"
        assert self.debug_lines(n0, "claim %s (" % claims[0].hash), "6000 was not dropped"
        since = len(self.offer_lines(n0))
        self.empty_block_on(0)
        h = n0.getblockcount()
        self.wait_for(lambda: len(self.offer_lines(n0, since)) >= 1, "the tip's offer line")
        time.sleep(0.5)
        offered = [i for i, c in enumerate(claims) if self.debug_lines(n0, "tip %d: claim %s offered again" % (h, c.hash))]
        self.log.info("    tracked and offered: fees %s", [[6000, 9000, 12000, 3000, 15000][i] for i in offered])
        assert_equal(offered, [1, 2, 4])
        self.restart_node(0, self.seq_args())
        n0.loadwallet("w")
        n0.setfeeexchangerates(self.nodes[2].getfeeexchangerates())
        self.connect_nodes(0, 1)
        self.connect_nodes(2, 0)
        self.connect_nodes(3, 2) if len(self.nodes) > 3 else None
        for _ in range(2):
            self.mine(1)
            self.sync_blocks()
        self.results.append((self.current, "max 3: kept the claims paying 9000, 12000, 15000"))


if __name__ == '__main__':
    BtcPaymentRelayTest().main()
