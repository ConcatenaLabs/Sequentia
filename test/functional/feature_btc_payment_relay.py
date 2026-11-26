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

from feature_btc_payment_proof import BtcPaymentProofTest
from test_framework.authproxy import JSONRPCException
from test_framework.messages import (COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, CTxOutAsset, CTxOutValue,
                                     CTxOutWitness)
from test_framework.util import assert_equal

OP_TRUE_WSH = b"\x00\x20" + hashlib.sha256(b"\x51").digest()


class BtcPaymentRelayTest(BtcPaymentProofTest):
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
            for name in only.split(",") if only else ["reattached_claim_is_announced", "missed_claim_is_offered_again"]:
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


if __name__ == '__main__':
    BtcPaymentRelayTest().main()
