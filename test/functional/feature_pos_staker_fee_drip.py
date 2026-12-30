#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A Proof-of-Stake leader collects the staker fee drip where its fees must go.

feature_staker_fee_drip covers the drips themselves. Here the block is made by
an elected leader whose payout policy is "split", so consensus requires every
value-carrying coinbase output to pay the pool's pot (bad-coinbase-not-leader).
What a drip releases, in the policy asset and in an issued one that nobody
prices, lands there too, and a node that produces nothing accepts the block. The
asset nobody prices is collected with -dripunpricedstakerfees only.
"""

from decimal import Decimal

from test_framework.address import byte_to_base58, program_to_witness
from test_framework.key import ECKey
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut
from test_framework.script import CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import BITCOIN_ASSET, assert_equal

DRIP_SPK = "51209d2823db10dc3773a010bcde61857bfd10c657714d6614c4070aafd9759f4659"
NOTICE = 10


class PosStakerFeeDripTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        key = ECKey()
        key.generate(compressed=True)
        self.wif = byte_to_base58(key.get_bytes() + b'\x01', 239)
        self.pub = key.get_pubkey().get_bytes().hex()
        self.common = [
            "-con_pos=1",
            "-posvrf=1",
            "-posslotinterval=1",
            "-pospayoutnotice=%d" % NOTICE,
            # The policy record is funded from an OP_TRUE coin, which the audit
            # hardening rejects (feature_pos_hardening covers it).
            "-poshardeningheight=0",
            "-posrecordsv2height=0",
            "-signblockscript=51",
            "-initialfreecoins=1000000000000",
            "-anyonecanspendaremine=1",
            "-con_blocksubsidy=0",
            "-con_connect_genesis_outputs=1",
            "-staker=%s:%d" % (self.pub, 100 * COIN),
            "-validatepegin=0",
            "-acceptnonstdtxn=1",
            "-evbparams=simplicity:-1:::",
            "-txindex=1",
        ]
        self.extra_args = [self.common + ["-dripunpricedstakerfees=1"], self.common]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self):
        node = self.nodes[0]
        node.generateposblock(self.wif)
        node.syncwithvalidationinterfacequeue()
        self.sync_blocks()
        return node.getblock(node.getbestblockhash(), 2)

    def run_test(self):
        node = self.nodes[0]
        self.mine()

        self.log.info("The leader is a pool that splits its rewards")
        activation = node.getblockcount() + NOTICE + 5
        record = node.getpayoutscript(self.pub, activation, "split", None, 0)
        [(txid, n, amount)] = [(tx["txid"], out["n"], int(out["value"] * COIN))
                               for tx in node.getblock(node.getblockhash(0), 2)["tx"] for out in tx["vout"]
                               if out["scriptPubKey"]["hex"] == "51" and node.gettxout(tx["txid"], out["n"])]
        wallet_spk = bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"])
        fund = CTransaction()
        fund.nVersion = 2
        fund.vin = [CTxIn(COutPoint(int(txid, 16), n))]
        fund.vout = [
            CTxOut(1_000_000, bytes.fromhex(record["script"])),
            CTxOut(5000 * COIN, wallet_spk),
            CTxOut(amount - 1_000_000 - 5000 * COIN - 100_000, CScript([0x51])),
            CTxOut(0, bytes.fromhex(node.getrecordauthorization(self.wif, record["script"], txid, n, 0)["script"])),
            CTxOut(100_000),
        ]
        node.sendrawtransaction(fund.serialize().hex())
        while node.getblockcount() < activation:
            self.mine()
        pot_spk = "06" + b"SEQPOT".hex() + "75" + "21" + self.pub + "75" + "51"

        self.log.info("Fund a pot in the policy asset and one in an asset without a price")
        asset = node.issueasset(assetamount=1000, tokenamount=0, blind=False, fee_asset="bitcoin")["asset"]
        self.mine()
        totals = {BITCOIN_ASSET: 1_000_000_000, asset: 3_000_000}
        address = program_to_witness(1, bytes.fromhex(DRIP_SPK)[2:])
        for label, total in totals.items():
            node.sendtoaddress(address=address, amount=Decimal(total) / COIN, assetlabel=label, fee_asset_label="bitcoin")
        block = self.mine()
        assert_equal(len(block["tx"]), 3)

        for _ in range(3):
            block = self.mine()
            fees = {a: (t + 1439) // 1440 for a, t in totals.items()}
            assert_equal(len(block["tx"]), 3)
            for tx in block["tx"][1:]:
                back, fee = tx["vout"]
                assert_equal(back["scriptPubKey"]["hex"], DRIP_SPK)
                assert_equal(int(fee["value"] * COIN), fees[fee["asset"]])
                totals[fee["asset"]] -= fees[fee["asset"]]
                assert_equal(int(back["value"] * COIN), totals[back["asset"]])
            paid = {out["asset"]: (int(out["value"] * COIN), out["scriptPubKey"]["hex"])
                    for out in block["tx"][0]["vout"] if out["value"] > 0}
            assert_equal(paid, {a: (f, pot_spk) for a, f in fees.items()})
        assert_equal(self.nodes[1].getbestblockhash(), block["hash"])

        self.log.info("By default the leader leaves the asset without a price alone")
        self.restart_node(0, self.common)
        self.connect_nodes(0, 1)
        block = self.mine()
        [tx] = block["tx"][1:]
        assert_equal({out["asset"] for out in tx["vout"]}, {BITCOIN_ASSET})
        assert_equal({out["asset"] for out in block["tx"][0]["vout"] if out["value"] > 0}, {BITCOIN_ASSET})
        assert_equal(self.nodes[1].getbestblockhash(), block["hash"])


if __name__ == '__main__':
    PosStakerFeeDripTest().main()
