#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The node submits again what a reorganization took out of its mempool for the
ancestor or descendant limits (#464).

A reorganization puts the disconnected blocks' transactions back in the
mempool. Pooled transactions that spend them can then have more unconfirmed
ancestors than the mempool allows (-limitancestorcount, 25), and are removed;
a block that mines the parents makes them valid again. The node keeps them,
within -maxreorgretrytx and a memory bound, and submits them again through the
mempool's ordinary checks whenever a block connects, parents first. What comes
back is announced to every peer, including those that had it before.

Every transaction here is a raw transaction sent with sendrawtransaction and
signed by a wallet that is unloaded before the reorganization, so that no
wallet can hand anything back. Node 0 is the node under test; node 1 runs with
-maxreorgretrytx=0, keeps nothing, and follows every reorganization node 0
follows.

Rounds:
  - 25 parents mined on two competing branches, five children pooled on top,
    invalidateblock on the tip branch: the children are back on node 0 as the
    call returns, and node 1, which lost them too, gets them from node 0;
  - the parents mined in one block that is invalidated with no replacement:
    the children wait, and come back with the next block that mines the
    parents;
  - the same, with the first child, kept with the others, mined in that block
    too: the four children that spend it come back;
  - the coin the first child spends is spent in the block that mines the
    parents: the children are dropped, the first for its spent coin and the
    others for their missing inputs;
  - a transaction spending a coin of the first child enters the mempool while
    the children wait: it is never replaced, and the children are dropped;
  - a reorganization to a longer branch that holds none of a chain of 30
    payments: the five the limits refuse wait, and come back with the next
    block (the reorganization path that connects the new branch at once);
  - the parents left unmined: the children are dropped once 60 blocks have
    connected since they were kept, each block counted, 30 of them connected
    at once by a reorganization, and do not come back once the parents are
    mined.
"""
from decimal import Decimal

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

FEE = Decimal("0.0001")
# REORG_RETRY_BLOCKS in src/validation.cpp.
RETRY_BLOCKS = 60
# What node 0 logs (-debug=mempool) when it keeps five transactions, and after
# a retry.
KEPT_FIVE = "Reorg retry: 5 transaction(s) the ancestor or descendant limits keep out of the mempool"
FIVE_BACK = "5 of 5 kept transaction(s) back in the mempool"
NONE_BACK_FIVE_WAIT = "0 of 5 kept transaction(s) back in the mempool, 0 there already, 5 wait, 0 dropped"
NONE_BACK_FIVE_DROPPED = "0 of 5 kept transaction(s) back in the mempool, 0 there already, 0 wait, 5 dropped"
FOUR_BACK_ONE_DROPPED = "4 of 5 kept transaction(s) back in the mempool, 0 there already, 0 wait, 1 dropped"
MISSING_INPUTS = "bad-txns-inputs-missingorspent"


class MempoolReorgTrimmedTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        args = ["-con_default_blinded_addresses=0", "-ratelimitlogging=0"]
        self.extra_args = [args, args + ["-maxreorgretrytx=0"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    # -- helpers -------------------------------------------------------------

    def fresh_wallet(self, name, amounts):
        """A new wallet on node 0 holding one confirmed coin of each amount."""
        n0 = self.nodes[0]
        n0.createwallet(name)
        w = n0.get_wallet_rpc(name)
        for amount in amounts:
            self.funder.sendtoaddress(address=w.getnewaddress(), amount=amount, fee_asset_label="bitcoin")
        self.generatetoaddress(n0, 1, self.out)
        coins = w.listunspent()
        return w, [next(c for c in coins if Decimal(c["amount"]) == Decimal(a)) for a in amounts]

    def sign(self, w, coins, fee, sequence=None):
        """A transaction spending `coins` to a new address of `w`, all but `fee`."""
        inputs = [{"txid": c["txid"], "vout": c["vout"]} for c in coins]
        if sequence is not None:
            for i in inputs:
                i["sequence"] = sequence
        amount = sum(Decimal(c["amount"]) for c in coins) - fee
        raw = w.createrawtransaction(inputs, [{w.getnewaddress(): amount}, {"fee": fee}])
        signed = w.signrawtransactionwithwallet(raw)
        assert signed["complete"]
        return signed["hex"], amount

    def build_chain(self, w, coin, k, fee=FEE):
        """k transactions, each spending the one before (the first `coin`),
        sent to node 0. Returns their hexes, their ids and the last one's coin."""
        hexes, txids = [], []
        for _ in range(k):
            tx, amount = self.sign(w, [coin], fee)
            txid = self.nodes[0].sendrawtransaction(tx)
            hexes.append(tx)
            txids.append(txid)
            coin = {"txid": txid, "vout": 0, "amount": amount}
        return hexes, txids, coin

    def block(self, txs, sync=True):
        """A block on node 0 holding exactly `txs`. Its coinbase pays a script
        of its own (<n> OP_DROP OP_TRUE): the same transactions mined again on
        the same parent, at what can be the same time, make a new block, not
        the one just invalidated."""
        self.blocks_made += 1
        script = "04" + self.blocks_made.to_bytes(4, "little").hex() + "7551"
        block_hash = self.generateblock(self.nodes[0], "raw({})".format(script), txs, sync_fun=self.no_op)["hash"]
        if sync:
            self.sync_blocks()
        return block_hash

    def pooled(self, node, txids):
        pool = set(node.getrawmempool())
        return [t in pool for t in txids]

    def invalidate_everywhere(self, block_hash):
        """Node 1 first: it loses what it keeps no record of."""
        for n in reversed(self.nodes):
            n.invalidateblock(block_hash)

    def trim_on_one_block(self, name, children=5):
        """25 parents mined in one block and `children` pooled on top. Returns
        the wallet, which the caller unloads, the parents' hexes, the block,
        the children's ids and the coin the first child spends."""
        w, (coin,) = self.fresh_wallet(name, [1])
        parent_hexes, _, last = self.build_chain(w, coin, 25)
        self.sync_mempools()
        z = self.block(parent_hexes)
        _, children_ids, _ = self.build_chain(w, last, children)
        self.sync_mempools()
        return w, parent_hexes, z, children_ids, last

    def close_round(self):
        """Mine what is pooled, so that the next round starts from an empty mempool."""
        self.generatetoaddress(self.nodes[0], 1, self.out, sync_fun=self.no_op)
        self.sync_blocks()
        self.sync_mempools()
        for n in self.nodes:
            assert_equal(n.getrawmempool(), [])

    # -- the rounds ----------------------------------------------------------

    def run_test(self):
        n0 = self.nodes[0]
        self.blocks_made = 0
        self.funder = n0.get_wallet_rpc(self.default_wallet_name)
        self.out = self.funder.getnewaddress()
        self.generatetoaddress(n0, 110, self.out)

        self.test_replacement_in_the_same_call()
        self.test_no_replacement_yet()
        self.test_block_mines_a_kept_parent()
        self.test_coin_spent_by_a_block()
        self.test_pooled_conflict_is_never_replaced()
        self.test_longer_branch_without_the_chain()
        self.test_expiry()

    def test_replacement_in_the_same_call(self):
        self.log.info("A replacement that confirms the parents in the same call: "
                      "the children are back at once, and offered to peers")
        n0, n1 = self.nodes
        w, (coin,) = self.fresh_wallet("w1", [1])
        parent_hexes, parents, last = self.build_chain(w, coin, 25)
        self.sync_mempools()
        x1 = self.block(parent_hexes[:13])
        x2 = self.block(parent_hexes[13:])
        self.invalidate_everywhere(x1)
        y1 = self.block(parent_hexes[:13])
        y2 = self.block(parent_hexes[13:])
        # X valid again but not the tip; both moves happen before the children
        # exist, so neither removes anything.
        for n in self.nodes:
            n.reconsiderblock(x1)
            n.preciousblock(y2)
            assert_equal(n.getbestblockhash(), y2)

        _, children, _ = self.build_chain(w, last, 5)
        self.sync_mempools()
        n0.unloadwallet("w1")

        # Node 1 keeps nothing: the children are gone from it.
        n1.invalidateblock(y1)
        assert_equal(n1.getbestblockhash(), x2)
        assert_equal(self.pooled(n1, children), [False] * 5)

        with n0.assert_debug_log(expected_msgs=[KEPT_FIVE, FIVE_BACK]):
            n0.invalidateblock(y1)  # the one call: Y2, Y1 out, then X1, X2 in
        assert_equal(n0.getbestblockhash(), x2)
        assert_equal(self.pooled(n0, parents), [False] * 25)
        assert_equal(self.pooled(n0, children), [True] * 5)

        self.log.info("  node 1, which had them before, gets them again from node 0")
        self.wait_until(lambda: self.pooled(n1, children) == [True] * 5)
        self.close_round()

    def test_no_replacement_yet(self):
        self.log.info("No replacement yet: the children wait, and come back with the block that mines "
                      "the parents")
        n0, n1 = self.nodes
        _, parent_hexes, z, children, _ = self.trim_on_one_block("w2")
        n0.unloadwallet("w2")
        with n0.assert_debug_log(expected_msgs=[KEPT_FIVE]):
            self.invalidate_everywhere(z)
        for n in self.nodes:
            assert_equal(len(n.getrawmempool()), 25)
            assert_equal(self.pooled(n, children), [False] * 5)

        with n0.assert_debug_log(expected_msgs=[FIVE_BACK]):
            self.block(parent_hexes, sync=False)
        assert_equal(self.pooled(n0, children), [True] * 5)
        self.sync_blocks()
        self.wait_until(lambda: self.pooled(n1, children) == [True] * 5)
        self.close_round()

    def test_block_mines_a_kept_parent(self):
        self.log.info("A block mines the parents and the first child, kept with the others: the four "
                      "children that spend it come back")
        n0, n1 = self.nodes
        _, parent_hexes, z, children, _ = self.trim_on_one_block("w3")
        first = n0.getrawtransaction(children[0])
        n0.unloadwallet("w3")
        with n0.assert_debug_log(expected_msgs=[KEPT_FIVE]):
            self.invalidate_everywhere(z)
        # The first child is not let back (a block holds it); what spends it
        # is tried all the same, and is valid.
        with n0.assert_debug_log(expected_msgs=[FOUR_BACK_ONE_DROPPED]):
            self.block(parent_hexes + [first], sync=False)
        assert_equal(self.pooled(n0, children), [False] + [True] * 4)
        self.sync_blocks()
        self.wait_until(lambda: self.pooled(n1, children[1:]) == [True] * 4)
        self.close_round()

    def test_coin_spent_by_a_block(self):
        self.log.info("The coin the first child spends is spent by the block that mines the parents: "
                      "the children are dropped")
        n0 = self.nodes[0]
        w, parent_hexes, z, children, last = self.trim_on_one_block("w4")
        rival, _ = self.sign(w, [last], FEE)
        n0.unloadwallet("w4")
        self.invalidate_everywhere(z)
        with n0.assert_debug_log(expected_msgs=[
            "Reorg retry: {} dropped: {}".format(children[0], MISSING_INPUTS),
            "Reorg retry: {} dropped: {}".format(children[1], MISSING_INPUTS),
            NONE_BACK_FIVE_DROPPED,
        ]):
            self.block(parent_hexes + [rival])
        self.generatetoaddress(n0, 1, self.out, sync_fun=self.no_op)
        self.sync_blocks()
        for n in self.nodes:
            assert_equal(self.pooled(n, children), [False] * 5)
        self.close_round()

    def test_pooled_conflict_is_never_replaced(self):
        self.log.info("What enters the mempool while the children wait is never replaced by them")
        n0 = self.nodes[0]
        w, (coin, other) = self.fresh_wallet("w5", [1, 2])
        parent_hexes, _, last = self.build_chain(w, coin, 25)
        self.sync_mempools()
        z = self.block(parent_hexes)
        # The first child spends the chain's last coin and `other`, at a high
        # fee; the rest chain on it.
        first, amount = self.sign(w, [last, other], Decimal("0.001"))
        first_id = n0.sendrawtransaction(first)
        _, rest, _ = self.build_chain(w, {"txid": first_id, "vout": 0, "amount": amount}, 4)
        children = [first_id] + rest
        self.sync_mempools()
        # A payment of `other` alone, at a lower fee, that signals replacement.
        rival, _ = self.sign(w, [other], FEE, sequence=0xfffffffd)
        n0.unloadwallet("w5")

        self.invalidate_everywhere(z)
        assert_equal(self.pooled(n0, children), [False] * 5)
        rival_id = n0.sendrawtransaction(rival)
        # Once the parents are mined, the first child could replace the rival
        # (it pays more, and spends nothing unconfirmed); it is dropped instead.
        with n0.assert_debug_log(expected_msgs=[
            "Reorg retry: {} dropped: a pooled transaction spends a coin it spends".format(children[0]),
            "Reorg retry: {} dropped: {}".format(children[1], MISSING_INPUTS),
        ]):
            self.block(parent_hexes)
        assert_equal(self.pooled(n0, [rival_id] + children), [True] + [False] * 5)
        self.close_round()

    def test_longer_branch_without_the_chain(self):
        self.log.info("A reorganization to a longer branch without a chain of 30: the five over the "
                      "limits wait for the next block")
        n0, n1 = self.nodes
        w, (coin,) = self.fresh_wallet("w6", [1])
        self.disconnect_nodes(0, 1)
        self.generatetoaddress(n1, 3, self.out, sync_fun=self.no_op)
        first_hexes, first, last = self.build_chain(w, coin, 15)
        self.block(first_hexes, sync=False)
        second_hexes, second, _ = self.build_chain(w, last, 15)
        self.block(second_hexes, sync=False)
        n0.unloadwallet("w6")

        with n0.assert_debug_log(expected_msgs=[
            KEPT_FIVE,
            NONE_BACK_FIVE_WAIT,
        ]):
            self.connect_nodes(0, 1)
            self.sync_blocks()
        assert_equal(self.pooled(n0, first + second), [True] * 25 + [False] * 5)

        with n0.assert_debug_log(expected_msgs=[FIVE_BACK]):
            self.generatetoaddress(n0, 1, self.out, sync_fun=self.no_op)
        assert_equal(self.pooled(n0, first + second), [False] * 25 + [True] * 5)
        self.close_round()

    def test_expiry(self):
        self.log.info("Left waiting, the children are dropped once %d blocks have connected since they were "
                      "kept, each block counted, and do not come back", RETRY_BLOCKS)
        n0, n1 = self.nodes
        _, parent_hexes, z, children, _ = self.trim_on_one_block("w7")
        n0.unloadwallet("w7")
        self.invalidate_everywhere(z)
        # Empty blocks: the parents stay pooled, so the children never fit.
        # Node 0 connects its own one at a time. Node 1 builds a branch one
        # longer, which node 0 takes in one reorganization: it disconnects its
        # own and connects all 30 before the retry runs. 29 blocks and then
        # 30: the children were kept 59 blocks ago.
        own = (RETRY_BLOCKS - 2) // 2
        branch = RETRY_BLOCKS - 1 - own
        assert_equal(branch, own + 1)
        self.disconnect_nodes(0, 1)
        for _ in range(own):
            self.block([], sync=False)
        for _ in range(branch):
            self.generateblock(n1, "raw(51)", [], sync_fun=self.no_op)
        with n0.assert_debug_log(expected_msgs=[NONE_BACK_FIVE_WAIT], unexpected_msgs=[NONE_BACK_FIVE_DROPPED]):
            self.connect_nodes(0, 1)
            self.sync_blocks()
        # The 60th.
        with n0.assert_debug_log(expected_msgs=[
            "Reorg retry: {} dropped: still over the limits {} blocks after it was kept".format(children[0], RETRY_BLOCKS),
            NONE_BACK_FIVE_DROPPED,
        ]):
            self.block([], sync=False)
        self.sync_blocks()
        with n0.assert_debug_log(expected_msgs=[], unexpected_msgs=["kept transaction(s) back in the mempool"]):
            self.block(parent_hexes)
        assert_equal(self.pooled(n0, children), [False] * 5)
        self.close_round()


if __name__ == '__main__':
    MempoolReorgTrimmedTest().main()
