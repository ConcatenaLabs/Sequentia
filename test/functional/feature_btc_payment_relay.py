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

from feature_btc_payment_proof import BtcPaymentProofTest
from test_framework.authproxy import JSONRPCException
from test_framework.messages import (COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, CTxOutAsset, CTxOutValue,
                                     CTxOutWitness, MSG_WTX)
from test_framework.p2p import P2PInterface
from test_framework.util import assert_equal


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
                    "bitcoin_returns_to_the_first_branch"]:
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
        return self.generatetoaddress(node, n, node.getnewaddress(), sync_fun=self.no_op)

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
        fetched = []
        for k in range(1, 11):
            r0, r2 = self.tx_bytes_in(n0), self.tx_bytes_in(n2)
            self.empty_block_on(2)
            self.sync_blocks([n0, n2])
            time.sleep(14)
            d0, d2 = self.tx_bytes_in(n0) - r0, self.tx_bytes_in(n2) - r2
            fetched.append((k, d0 > 0, d2 > 0))
        self.log.info("    left-out tip, node 0 fetched node 2's variant, node 2 node 0's: %s", fetched)
        assert_equal([k for k, x, y in fetched if x], [1, 2, 4, 8])
        assert_equal([k for k, x, y in fetched if y], [1, 2, 4, 8])
        self.connect_nodes(0, 1)
        self.mine_on(2)
        self.sync_blocks()
        self.results.append((self.current, "cross-variant downloads at left-out tips 1, 2, 4, 8 of 10, both ways"))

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
        """KR155 2, RV110 4: with 250 claims left out, 200 are offered at the first tip and the other 50 at the
        second, whatever their fee rates: fewest offers first."""
        n0 = self.nodes[0]
        self.disconnect_nodes(0, 2)
        claims = self.many_claims(250)
        for c in claims:
            n0.sendrawtransaction(c.serialize().hex())
        wanted = {c.getwtxid() for c in claims}
        watcher = n0.add_p2p_connection(InvWatcher())
        self.empty_block_on(0)
        first = self.watch_tip(watcher, wanted)
        self.empty_block_on(0)
        second = self.watch_tip(watcher, wanted)
        self.log.info("    offered at the first tip %d, at the second %d new, %d in all", len(first), len(second - first),
                      len(first | second))
        assert_equal(len(first), 200)
        assert_equal(first | second, wanted)
        watcher.peer_disconnect()
        self.connect_nodes(0, 2)
        for _ in range(4):
            self.mine(1)
            self.sync_blocks()
        self.results.append((self.current, "250 claims: 200 offered at tip 1, the other 50 at tip 2"))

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
        for lk, txid, fee in zip(locks, pays, (9000, 5000)):
            claim = self.claim(lk, self.proof_for(txid, lk["C"], bh)["record"], self.vout_paying(txid, lk["addr"], bh),
                               fee=fee, out_spk=OP_TRUE_WSH)
            child = self.big_child(claim, 0, 1050, 200000)
            n0.sendrawtransaction(claim.serialize().hex())
            n0.sendrawtransaction(child.serialize().hex())
            packages.append({claim.getwtxid(), child.getwtxid()})
            self.log.info("    package of %d vB", claim.get_vsize() + child.get_vsize())
        wanted = packages[0] | packages[1]
        watcher = n0.add_p2p_connection(InvWatcher())
        self.empty_block_on(0)
        first = self.watch_tip(watcher, wanted)
        self.empty_block_on(0)
        second = self.watch_tip(watcher, wanted)
        assert_equal(first, packages[0])
        assert_equal(second, packages[1])
        watcher.peer_disconnect()
        self.connect_nodes(0, 2)
        for _ in range(3):
            self.mine(1)
            self.sync_blocks()
        self.results.append((self.current, "budget 100,000 vB: package 1 at tip 1, package 2 at tip 2"))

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
        assert self.wait_pooled(n2, [claim.hash], timeout=60), "not back after the first reorganization"
        wtxid_b = n2.getmempoolentry(claim.hash)["wtxid"]
        # Bitcoin goes back to the first branch, which grows longer.
        rival = b.getblockhash(b.getblockheader(first)["height"])  # the second branch's block at that height
        b.reconsiderblock(first)
        b.invalidateblock(rival)
        self.btc_mine(4)
        assert b.getblockheader(first)["confirmations"] > 0, "Bitcoin is not back on the first branch"
        top = b.getblockcount()
        self.wait_for(lambda: claim.hash not in n2.getrawmempool() or n2.getmempoolentry(claim.hash)["wtxid"] != wtxid_b,
                      "the claim of the second branch leaves", 60)
        for _ in range(30):
            if self.anchor_of(self.mine_on(2)[0], n2) >= top:
                break
            time.sleep(0.3)
        self.sync_blocks()
        for _ in range(4):
            if claim.hash in self.nodes[2].getblock(self.mine_on(2)[0])["tx"]:
                break
            time.sleep(3)
        else:
            raise AssertionError("not mined after Bitcoin returned to the first branch")
        self.sync_blocks()
        self.results.append((self.current, "back on the first branch with its proof there; mined"))


if __name__ == '__main__':
    BtcPaymentRelayTest().main()
