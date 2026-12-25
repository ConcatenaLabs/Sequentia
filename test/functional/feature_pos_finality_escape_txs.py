#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Escape blocks confirm stake-neutral transactions on both final and certified tips.

Reproduces issue #554 across two concurrent partitions sharing one 240-second
stall window:

1. Case 1 (active tip is final): two online committee members (below quorum)
   converge on one escape block that confirms an ordinary payment, pays the
   collected fee to the producer's required coinbase script, and excludes a
   stake-creating transaction and its ordinary descendant.
2. Case 2 (active tip is a certified-but-unfinalized suffix): two online
   committee members (below quorum) converge on one escape block on the final
   parent that replays an ordinary transaction from the dropped certified block,
   confirms a mempool transaction depending on it plus an independent mempool
   payment, excludes the dropped block's stake transaction and its mempool
   descendant, and becomes final once quorum returns.
"""

from test_framework.authproxy import JSONRPCException
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut, CTxOutAsset
from test_framework.pos_finality import FinalityNetwork
from test_framework.script import CScript, OP_0, OP_TRUE, hash160
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port

COIN = 100_000_000
FEE = 100_000


def p2wpkh_hex(pub_hex):
    return CScript([OP_0, hash160(bytes.fromhex(pub_hex))]).hex()


class EscapeFillTransactions(FinalityNetwork, BitcoinTestFramework):
    def set_test_params(self):
        # nodes[0] = Bitcoin parent
        # Partition 1 (Case 2): nodes[1]=producer_a, nodes[2]=producer_b,
        #                       nodes[3]=quorum_node, nodes[4]=observer
        # Partition 2 (Case 1): nodes[5]=stalled_a, nodes[6]=stalled_b
        self.configure(6)

    def args(self, i):
        return super().args(i) + ["-posfinalitywait=12"]

    def mesh(self):
        self.stalled = self.members[4:]
        self.members = self.members[:4]
        super().mesh()
        for i, j in ((5, 6), (6, 5)):
            self.nodes[i].addnode(f"127.0.0.1:{p2p_port(j)}", "onetry")
        self.wait_until(
            lambda: all(sum(not p["inbound"] for p in n.getpeerinfo()) >= 1 for n in self.stalled),
            timeout=15,
        )

    @staticmethod
    def find_free_coin(node):
        genesis = node.getblock(node.getblockhash(0), 2)
        for tx in genesis["tx"]:
            for vout in tx["vout"]:
                if vout["scriptPubKey"]["hex"] == "51" and vout.get("value", 0) > 0:
                    if node.gettxout(tx["txid"], vout["n"]):
                        asset = CTxOutAsset(bytes([1]) + bytes.fromhex(vout["asset"])[::-1])
                        return tx["txid"], vout["n"], int(round(vout["value"] * COIN)), asset
        raise AssertionError("no unspent OP_TRUE genesis output found")

    @staticmethod
    def build_tx(inputs, outputs, asset, fee=FEE):
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(COutPoint(int(txid, 16), vout), nSequence=0xFFFFFFFE) for txid, vout in inputs]
        tx.vout = [CTxOut(val, spk, nAsset=asset) for val, spk in outputs]
        tx.vout.append(CTxOut(fee, nAsset=asset))
        return tx.serialize().hex()

    def wait_mempool_txs(self, nodes, txids, timeout=20):
        expected = set(txids)
        for node in nodes:
            self.wait_until(
                lambda n=node: expected.issubset(set(n.getrawmempool())),
                timeout=timeout,
            )

    def verify_escape_coinbase_fee(self, node, block, expected_fee_atoms):
        coinbase = block["tx"][0]
        header = node.getblockheader(block["hash"])
        # Match the block's leader key from the PoS challenge script.
        leader_pub = None
        for _, pub in self.stakers:
            if pub in header["signblock_challenge"]:
                leader_pub = pub
                break
        assert leader_pub is not None, f"leader pubkey not found in challenge {header['signblock_challenge']}"
        expected_spk = p2wpkh_hex(leader_pub)
        paid = 0
        for out in coinbase["vout"]:
            val = int(round(out.get("value", 0) * COIN))
            if val > 0:
                assert_equal(out["scriptPubKey"]["hex"], expected_spk)
                paid += val
        assert_equal(paid, expected_fee_atoms)

    def run_test(self):
        producer_a, producer_b, quorum_node, observer = self.members
        stalled_a, stalled_b = self.stalled
        keys = [k for k, _ in self.stakers]
        pubs = [p for _, p in self.stakers]
        op_true = CScript([OP_TRUE])

        # Split the genesis OP_TRUE coin into 6 independent outputs in block 1
        # (height 1 is pre-finality and therefore unconditionally final).
        gen_txid, gen_vout, gen_amt, policy_asset = self.find_free_coin(producer_a)
        split_amt = 10 * COIN
        split_outs = [(split_amt, op_true) for _ in range(6)]
        split_outs.append((gen_amt - 6 * split_amt - FEE, op_true))
        fund_hex = self.build_tx([(gen_txid, gen_vout)], split_outs, policy_asset)
        # Nodes at genesis are still in IBD and do not relay mempool transactions yet.
        fund_txid = producer_a.sendrawtransaction(fund_hex)
        for node in self.members[1:]:
            node.sendrawtransaction(fund_hex)
        self.wait_mempool_txs(self.members, [fund_txid])

        # Start all 5 stakers on Partition 1 to mine block 1 (confirming fund_txid).
        assert producer_a.startposproducer(keys[:1])["producing"]
        assert producer_b.startposproducer(keys[1:2])["producing"]
        assert quorum_node.startposproducer(keys[2:])["producing"]
        self.wait_until(lambda: all(n.getblockcount() >= 1 for n in self.members), timeout=60)
        b1_hash = producer_a.getblockhash(1)
        assert fund_txid in producer_a.getblock(b1_hash)["tx"]

        # Submit one ordinary tx and one stake-creating tx (for offline staker pubs[2]
        # so neither online producer gains quorum) so they confirm in block 2
        # (certified, not yet final because -posfinalitywait=12).
        stake_script = bytes.fromhex(producer_a.getstakescript(pubs[2], 10)["script"])
        suffix_ord_hex = self.build_tx([(fund_txid, 0)], [(split_amt - FEE, op_true)], policy_asset)
        suffix_stake_hex = self.build_tx(
            [(fund_txid, 1)],
            [(5 * COIN, stake_script), (split_amt - 5 * COIN - FEE, op_true)],
            policy_asset,
        )
        suffix_ord_txid = producer_a.sendrawtransaction(suffix_ord_hex)
        suffix_stake_txid = producer_a.sendrawtransaction(suffix_stake_hex)
        for node in self.members[1:]:
            for raw in (suffix_ord_hex, suffix_stake_hex):
                try:
                    node.sendrawtransaction(raw)
                except JSONRPCException as e:
                    if "already" not in str(e).lower():
                        raise
        self.wait_until(
            lambda: all(
                n.getblockcount() >= 2 or {suffix_ord_txid, suffix_stake_txid}.issubset(set(n.getrawmempool()))
                for n in self.members
            ),
            timeout=20,
        )

        # Wait for height 2 to connect on Partition 1, then immediately take quorum offline
        # before the 12-second finality wait elapses.
        self.wait_until(lambda: all(n.getblockcount() >= 2 for n in self.members), timeout=60)
        self.stop_node(3)
        self.members = [producer_a, producer_b, observer]
        original_h2 = producer_a.getblockhash(2)
        h2_blk = producer_a.getblock(original_h2)
        assert_equal(producer_a.getblockheader(original_h2)["posstatus"], "certified")
        assert_equal(producer_a.getblockheader(original_h2)["finalityepoch"], 0)
        assert suffix_ord_txid in h2_blk["tx"], "suffix_ord_tx must confirm in certified block 2"
        assert suffix_stake_txid in h2_blk["tx"], "suffix_stake_tx must confirm in certified block 2"
        self.wait_walks()

        # Partition 1 mempool (Case 2, on top of certified-but-unfinalized block 2):
        # - suffix_dep_ord_txid spends suffix_ord_txid (must confirm with suffix_ord_txid!)
        # - suffix_dep_stake_txid spends suffix_stake_txid's change (must be excluded!)
        # - suffix_indep_txid spends fund_txid:2 from final block 1 (must confirm!)
        suffix_dep_ord_txid = producer_a.sendrawtransaction(
            self.build_tx([(suffix_ord_txid, 0)], [(split_amt - 2 * FEE, op_true)], policy_asset)
        )
        suffix_dep_stake_txid = producer_a.sendrawtransaction(
            self.build_tx([(suffix_stake_txid, 1)], [(split_amt - 5 * COIN - 2 * FEE, op_true)], policy_asset)
        )
        suffix_indep_txid = producer_a.sendrawtransaction(
            self.build_tx([(fund_txid, 2)], [(split_amt - FEE, op_true)], policy_asset)
        )
        self.wait_mempool_txs(self.members, [suffix_dep_ord_txid, suffix_dep_stake_txid, suffix_indep_txid])

        # Partition 2 (Case 1, active tip is final block 1) with two online stakers.
        parent_hex = producer_a.getblock(b1_hash, 0)
        for node in self.stalled:
            node.submitblock(parent_hex)
        self.wait_until(lambda: all(n.getblockcount() == 1 for n in self.stalled))
        tip_ord_txid = stalled_a.sendrawtransaction(
            self.build_tx([(fund_txid, 3)], [(split_amt - FEE, op_true)], policy_asset)
        )
        tip_stake_txid = stalled_a.sendrawtransaction(
            self.build_tx(
                [(fund_txid, 4)],
                [(5 * COIN, stake_script), (split_amt - 5 * COIN - FEE, op_true)],
                policy_asset,
            )
        )
        tip_stake_desc_txid = stalled_a.sendrawtransaction(
            self.build_tx([(tip_stake_txid, 1)], [(split_amt - 5 * COIN - 2 * FEE, op_true)], policy_asset)
        )
        self.wait_mempool_txs(self.stalled, [tip_ord_txid, tip_stake_txid, tip_stake_desc_txid])
        assert stalled_a.startposproducer(keys[:1])["producing"]
        assert stalled_b.startposproducer(keys[1:2])["producing"]

        # Verify Partition 1 is stalled at certified height 2 and Partition 2 at final height 1.
        assert_equal(producer_a.getblockcount(), 2)
        assert_equal(producer_a.getblockhash(2), original_h2)
        assert_equal(stalled_a.getblockcount(), 1)

        # Advance Bitcoin by 4 blocks to arm the escape valve on both partitions.
        self.advance(4)
        self.log.info("Waiting for the 240-second stall window on both Case 1 and Case 2 partitions")
        self.wait_until(lambda: all(n.getblockcount() >= 2 for n in self.stalled), timeout=300)
        self.wait_until(lambda: all(n.getblockhash(2) != original_h2 for n in self.members), timeout=300)

        # --- Verify Case 1 (final active tip, two online stakers) ---
        c1_hashes = {n.getblockhash(2) for n in self.stalled}
        assert_equal(len(c1_hashes), 1)
        c1_hash = c1_hashes.pop()
        for node in self.stalled:
            assert self.archived(node, 2, b"SEQESC")
            assert_equal(node.getblockheader(c1_hash)["finalityepoch"], 1)
            tips_h2 = [t["hash"] for t in node.getchaintips() if t["height"] == 2]
            assert_equal(tips_h2, [c1_hash])
        c1_blk = stalled_a.getblock(c1_hash, 2)
        c1_txids = [tx["txid"] for tx in c1_blk["tx"]]
        assert tip_ord_txid in c1_txids, "Case 1 escape must confirm ordinary payment"
        assert tip_stake_txid not in c1_txids, "Case 1 escape must exclude stake tx"
        assert tip_stake_desc_txid not in c1_txids, "Case 1 escape must exclude descendant of stake tx"
        assert_equal(len(c1_txids), 2)
        self.verify_escape_coinbase_fee(stalled_a, c1_blk, FEE)
        self.log.info("Case 1 verified: escape confirmed ordinary payment, excluded stake tx & descendant, converged across 2 stakers")
        self.stop_node(5)
        self.stop_node(6)

        # --- Verify Case 2 (dropped certified suffix, two online stakers) ---
        c2_hashes = {n.getblockhash(2) for n in self.members}
        assert_equal(len(c2_hashes), 1)
        c2_hash = c2_hashes.pop()
        assert c2_hash != original_h2
        for node in self.members:
            assert_equal(node.getblockcount(), 2)
            assert self.archived(node, 2, b"SEQESC")
            assert_equal(node.getblockheader(c2_hash)["finalityepoch"], 1)
            assert not node.getblockheader(original_h2)["posfinal"]
            tips_h2 = {t["hash"] for t in node.getchaintips() if t["height"] == 2}
            assert_equal(tips_h2, {original_h2, c2_hash})
        c2_blk = producer_a.getblock(c2_hash, 2)
        c2_txids = [tx["txid"] for tx in c2_blk["tx"]]
        assert suffix_ord_txid in c2_txids, "Case 2 escape must replay ordinary tx from dropped suffix"
        assert suffix_dep_ord_txid in c2_txids, "Case 2 escape must confirm mempool tx spending replayed suffix tx"
        assert suffix_indep_txid in c2_txids, "Case 2 escape must confirm independent mempool tx"
        assert suffix_stake_txid not in c2_txids, "Case 2 escape must exclude stake tx from dropped suffix"
        assert suffix_dep_stake_txid not in c2_txids, "Case 2 escape must exclude mempool descendant of dropped stake tx"
        assert_equal(len(c2_txids), 4)
        self.verify_escape_coinbase_fee(producer_a, c2_blk, 3 * FEE)
        self.log.info("Case 2 verified: escape replayed dropped ordinary tx + dependent & independent mempool txs, excluded stake tx & descendant")

        # Restore quorum on Partition 1 and verify the escape block finalizes once a
        # certified block builds on top of it, and excluded stake txs subsequently confirm.
        self.start_node(3, extra_args=self.args(3))
        for i in (1, 2, 4):
            self.connect_nodes(3, i)
        self.members.append(self.nodes[3])
        self.wait_until(
            lambda: all(
                n.getblockcount() >= 2
                and n.getblockhash(2) == c2_hash
                and n.getposfinality()["peers_synced"]
                for n in self.members
            ),
            timeout=60,
        )
        self.wait_walks()
        assert self.nodes[3].startposproducer(keys[2:])["producing"]
        self.wait_final(3, timeout=120)
        for node in self.members:
            assert node.getblockheader(c2_hash)["posfinal"], "escape block must become final after certified child"
        # Verify the excluded stake tx returned to the mempool and confirms in
        # a subsequent ordinary block now that quorum is restored.

        def stake_confirmed():
            h = producer_a.getblockcount()
            for height in range(3, h + 1):
                if suffix_stake_txid in producer_a.getblock(producer_a.getblockhash(height))["tx"]:
                    return True
            return False
        self.wait_until(stake_confirmed, timeout=60)
        self.log.info("Quorum returned: escape block finalized and excluded stake tx subsequently confirmed")


if __name__ == "__main__":
    EscapeFillTransactions().main()
