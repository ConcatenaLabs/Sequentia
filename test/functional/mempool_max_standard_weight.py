#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Every standard transaction fits in a block the node builds.

The Sequentia chains cap a block at 400,000 weight. The block builder fills up
to 396,000 and starts from 4,000 kept for the coinbase plus 32,004 for the block
proof (the BLS committee certificate, 300 x 100 + 2,000, and the one-byte
signblockscript), and it refuses a package that reaches the limit, counting
4 x vsize. The largest transaction a default block can include therefore weighs
359,992. The relay limit, MAX_STANDARD_TX_WEIGHT, is half the block: 200,000.

This test builds that block on regtest: -con_maxblockweight=400000, and, with no
proof of stake, -con_max_block_sig_size=8000, which the builder reserves at
x4: 8,000 x 4 + 4 = 32,004, the same as the committee certificate on the real
chains. Each transaction spends an anyone-can-spend tapscript leaf padded with
<push> OP_DROP, so its weight is chosen to the unit.

  - 200,000 weight: accepted, and included in the very next block
  - 200,001 weight, and 397,924 (inside the band no block can hold): refused
    as tx-size
  - with the relay limit lifted (-acceptnonstdtxn=1), the room the limit is set
    against: 397,924 is pooled and left out of the next block; 359,992 is
    included; 359,993 is left out
"""

from decimal import Decimal

from test_framework.address import program_to_witness
from test_framework.blocktools import COINBASE_MATURITY
from test_framework.messages import (
    COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, CTxOutAsset,
    CTxOutValue, CTxOutWitness, tx_from_hex,
)
from test_framework.script import (
    CScript, LEAF_VERSION_TAPSCRIPT, OP_0, OP_DROP, OP_TRUE, taproot_construct,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import BITCOIN_ASSET, assert_equal, assert_raises_rpc_error

NUMS = bytes.fromhex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")

CHAIN_MAX_BLOCK_WEIGHT = 400_000
# Reserved by the builder at x4 without proof of stake; the real chains reserve
# 300 * MAX_POS_AGG_COMMITTEE_SIZE + 2,000 = 32,000 at x1 for the certificate.
BLOCK_SIG_SIZE = 8_000
MAX_STANDARD_TX_WEIGHT = 200_000
# The largest transaction a default block of the real chains can include:
# 396,000 - (4,000 + 32,004), less the vsize rounding the builder applies.
TEMPLATE_ROOM = 359_992
# A transaction of this weight was seen pooled and never mined in #454.
UNMINEABLE = 397_924

FEE_PER_VB = 10
COIN_AMOUNT = COIN


def padded_script(length):
    """A tapscript of exactly `length` bytes that leaves one true element:
    <push> OP_DROP chunks of at most 77 bytes, then OP_TRUE. Each push is minimal
    (a direct push of 0xaa bytes, or OP_0), as tapscript requires."""
    body = length - 1
    full, rest = divmod(body, 77)
    if rest == 1:
        full -= 1
        sizes = [77] * full + [39, 39]
    else:
        sizes = [77] * full + ([rest] if rest else [])
    out = b""
    for size in sizes:
        if size == 2:
            out += bytes([OP_0, OP_DROP])
        else:
            out += bytes([size - 2]) + b"\xaa" * (size - 2) + bytes([OP_DROP])
    out += bytes([OP_TRUE])
    assert_equal(len(out), length)
    return CScript(out)


class MaxStandardWeightTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.base_args = [
            "-con_maxblockweight=%d" % CHAIN_MAX_BLOCK_WEIGHT,
            "-con_max_block_sig_size=%d" % BLOCK_SIG_SIZE,
            "-blindedaddresses=0",
            "-con_default_blinded_addresses=0",
        ]
        self.extra_args = [self.base_args]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    # --- helpers -----------------------------------------------------------

    @staticmethod
    def txout(amount, spk):
        return CTxOut(nValue=CTxOutValue(amount), scriptPubKey=spk,
                      nAsset=CTxOutAsset(b"\x01" + bytes.fromhex(BITCOIN_ASSET)[::-1]))

    def wallet_spk(self):
        node = self.nodes[0]
        addr = node.getaddressinfo(node.getnewaddress("", "bech32"))["unconfidential"]
        return bytes.fromhex(node.getaddressinfo(addr)["scriptPubKey"])

    @staticmethod
    def leaf(script):
        tap = taproot_construct(NUMS, [("pad", script, LEAF_VERSION_TAPSCRIPT)])
        leaf = tap.leaves["pad"]
        control = bytes([leaf.version + tap.negflag]) + tap.internal_pubkey + leaf.merklebranch
        return tap.scriptPubKey, control

    def spend(self, outpoint, script, change_spk, weight):
        """The coin's spend: its leaf revealed, change to the wallet, and a fee of
        FEE_PER_VB. Output values are explicit, so the weight does not depend on
        them or on the outpoint."""
        _, control = self.leaf(script)
        fee = FEE_PER_VB * ((weight + 3) // 4)
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(outpoint)]
        tx.vout = [self.txout(COIN_AMOUNT - fee, change_spk), self.txout(fee, b"")]
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [bytes(script), control]
        tx.wit.vtxoutwit = [CTxOutWitness() for _ in tx.vout]
        tx.rehash()
        return tx

    def script_for(self, weight, change_spk):
        """The padded leaf whose spend weighs exactly `weight`: every witness byte
        of the script is one weight unit."""
        length = weight
        for _ in range(4):
            tx = self.spend(COutPoint(0, 0), padded_script(length), change_spk, weight)
            if tx.get_weight() == weight:
                return padded_script(length)
            length += weight - tx.get_weight()
        raise AssertionError("no script length gives weight %d" % weight)

    def fund(self, scripts):
        """One coin of COIN_AMOUNT per leaf, all confirmed in one block."""
        node = self.nodes[0]
        sent = []
        for script in scripts:
            spk, _ = self.leaf(script)
            txid = node.sendtoaddress(address=program_to_witness(1, bytes(spk)[2:]),
                                      amount=Decimal(COIN_AMOUNT) / COIN,
                                      assetlabel=BITCOIN_ASSET, fee_asset_label=BITCOIN_ASSET)
            sent.append((txid, bytes(spk)))
        block = self.generatetoaddress(node, 1, node.getnewaddress())[0]
        outpoints = []
        for txid, spk in sent:
            tx = tx_from_hex(node.getrawtransaction(txid, False, block))
            n = next(i for i, out in enumerate(tx.vout) if bytes(out.scriptPubKey) == spk)
            outpoints.append(COutPoint(int(txid, 16), n))
        return outpoints

    def weight_of(self, tx):
        weight = self.nodes[0].decoderawtransaction(tx.serialize().hex())["weight"]
        assert_equal(weight, tx.get_weight())
        return weight

    def mine_one(self):
        node = self.nodes[0]
        block = node.getblock(self.generatetoaddress(node, 1, node.getnewaddress())[0])
        assert block["weight"] <= CHAIN_MAX_BLOCK_WEIGHT, block["weight"]
        return block

    def refused(self, label, tx):
        node = self.nodes[0]
        res = node.testmempoolaccept([tx.serialize().hex()])[0]
        self.log.info("  %s (%d WU): %s", label, self.weight_of(tx), res.get("reject-reason", "accepted"))
        assert_equal(res["allowed"], False)
        assert_equal(res["reject-reason"], "tx-size")
        assert_raises_rpc_error(-26, "tx-size", node.sendrawtransaction, tx.serialize().hex())

    def pooled(self, label, tx):
        node = self.nodes[0]
        txid = node.sendrawtransaction(tx.serialize().hex())
        assert txid in node.getrawmempool()
        self.log.info("  %s (%d WU): pooled", label, self.weight_of(tx))
        return txid

    # --- the test ----------------------------------------------------------

    def run_test(self):
        node = self.nodes[0]
        self.generatetoaddress(node, COINBASE_MATURITY + 20, node.getnewaddress())
        unusable = [{"txid": u["txid"], "vout": u["vout"]} for u in node.listunspent()
                    if node.gettxout(u["txid"], u["vout"]) is None]
        if unusable:
            node.lockunspent(False, unusable)

        change_spk = self.wallet_spk()
        weights = [MAX_STANDARD_TX_WEIGHT, MAX_STANDARD_TX_WEIGHT + 1, UNMINEABLE, TEMPLATE_ROOM, TEMPLATE_ROOM + 1]
        scripts = [self.script_for(w, change_spk) for w in weights]
        outpoints = self.fund(scripts)
        txs = {w: self.spend(o, s, change_spk, w) for w, o, s in zip(weights, outpoints, scripts)}
        for w, tx in txs.items():
            assert_equal(self.weight_of(tx), w)

        self.log.info("At the relay limit: accepted, and in the next block")
        at_limit = txs[MAX_STANDARD_TX_WEIGHT]
        res = node.testmempoolaccept([at_limit.serialize().hex()])[0]
        assert_equal(res["allowed"], True)
        txid = self.pooled("MAX_STANDARD_TX_WEIGHT", at_limit)
        block = self.mine_one()
        assert txid in block["tx"]
        assert_equal(node.getrawmempool(), [])
        self.log.info("  mined in a block of %d WU", block["weight"])

        self.log.info("Above the relay limit: refused, including the band no block can hold")
        self.refused("MAX_STANDARD_TX_WEIGHT + 1", txs[MAX_STANDARD_TX_WEIGHT + 1])
        self.refused("the band above the template", txs[UNMINEABLE])
        assert_equal(node.getrawmempool(), [])

        self.log.info("With the relay limit lifted: the room the limit is set against")
        self.restart_node(0, extra_args=self.base_args + ["-acceptnonstdtxn=1"])
        stuck = self.pooled("inside the band above the template", txs[UNMINEABLE])
        block = self.mine_one()
        assert stuck not in block["tx"]
        assert stuck in node.getrawmempool()
        self.log.info("  left out of a block of %d WU", block["weight"])

        fits = self.pooled("the template's room", txs[TEMPLATE_ROOM])
        block = self.mine_one()
        assert fits in block["tx"]
        assert stuck not in block["tx"]
        self.log.info("  included in a block of %d WU", block["weight"])

        over = self.pooled("one unit past the template's room", txs[TEMPLATE_ROOM + 1])
        block = self.mine_one()
        assert over not in block["tx"]
        assert_equal(sorted(node.getrawmempool()), sorted([stuck, over]))
        self.log.info("  left out of a block of %d WU", block["weight"])

        assert MAX_STANDARD_TX_WEIGHT < TEMPLATE_ROOM


if __name__ == '__main__':
    MaxStandardWeightTest().main()
