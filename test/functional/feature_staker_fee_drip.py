#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A block producer releases what the staker fee-drip script allows, by itself.

The script (seqdex/fee-drip version 1) holds fees in any explicit asset and lets
anyone release at most ceil(S / 1440) of a balance S per block, as a fee. The
block assembler adds the release to every template (-dripstakerfees), so no
wallet, key or mempool transaction is involved:

  - a coin is not dripped in the block that creates it, and is in the next one:
    the coinbase collects ceil(S / 1440) and the rest returns to the script
  - what a drip returns cannot be spent again in the same block
  - a drip someone else relayed is mined once, not doubled
  - a relayed drip that releases less than it could gives way to the node's own
  - one is mined as it is where the node's own drip of the pot has no room
  - a coin it spends that the node's own leaves out is dripped in the same block
  - 10 atoms are swept when they are 10 blocks old, not before
  - the policy asset and an issued one drip in the same block, one transaction
    each however many coins they hold
  - the coins are found again after a reorganization and after a restart
  - an asset without an exchange rate is dripped with -dripunpricedstakerfees
    only, and a priced one when the release is worth -blockmintxfee
  - -dripstakerfees=0 adds nothing, and generateblock only what it is given
"""

from decimal import Decimal

from test_framework.address import program_to_witness
from test_framework.messages import (
    COIN, COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, CTxOutAsset,
    CTxOutValue, CTxOutWitness,
)
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import BITCOIN_ASSET, assert_equal, assert_raises_rpc_error

DRIP_SPK = "51209d2823db10dc3773a010bcde61857bfd10c657714d6614c4070aafd9759f4659"
DRIP_CMR = bytes.fromhex("2bf03ecf941c34189d816e8f1b3869834e7b0b8bd2bfc401854809efb7c49c45")
DRIP_CONTROL = bytes.fromhex("be50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")
DRIP_PROGRAM = bytes.fromhex(
    "e9a726c00011f0e2f0421228494d11035fea2c198193f1d9d5b16803f52fddebf8c0ea5d31a48eac349b4d9d2cbc1806"
    "20696011f080e02b4a8494dba60d024aa5bc5a5b01af4bd2f03c52d0794764b6aa3dff74d67401d6003818559b740200"
    "d3f0e0c0e1203701b7e141c35e810848a19d10ce721679ffdbe34cfe6be9cdcd3872421a13fbb72313429844b4efcd84"
    "c5d060681881a491640f117108201880e20b10001071813640000000408f87180300ab4e0188200e2bf870506a6ce021"
    "091420c0f1001801a08141a373837d4117120671d935311563277b133e5c2a486b72ed4ccb3ccde95b1c35bf8601804c"
    "8f989969c0300401c8348a1070281ac2e1e03007153e1803938134a6c8000000041083054071681c97b2000000100690"
    "b201c64072701b791e26ad380e20803943f0e060e5884e1c830c40a106078c40c0264838c390284181e3c0300991f789"
    "88281bc0e14071790284fc3820210284d98000000000000000022c7fffc180546e2337121871f8f4e150b30b490620e4"
    "902a16436841c920542c86de6dc61c838c38f81c2a1680b60dc3107248150b21b88d07248150b21b8a8db8c38fc2cc38"
    "fc38e150b30b58dc6c6e3530e41c61c7c0e150b405b09a8021071c2c081420c11a5a0840a0f999a634108141b93271c7"
    "1b93671c71c7dc281681b94a8141b94c71c81426c40000100bd0267e2538e38588599028373787e6f4e30e162039b640"
    "a0dcd19871c71f9e530e38e1643f04f8711820dcde07a0480e82f0301b9c030e385880e82803a0c3e1c4a0de424506e8"
    "3f0f4110140cc0741e01d077f0e1e0e1403203a1040e840070ee83103a0a40e82503a113e1c480e23212280f41af3ec0"
    "8064073f5d03e0740c09cfe1ba0602e8160509d000903a0d04c80e81603a1604d27e8220403481c048141f8f7e1c4408"
    "424508303d0a606006820506e80740a0dd00c1e8360284c4dd008720506e8030f41f0142627d86e81338c38e38e38e16"
    "a01d100074441f95a71c709c14dd0327e81a1469720420506e7b0c4c020583368100744e9fa0a4c151fa0b0100de0707"
    "1f98438e38dd0e271c70b169c0b0040b605c523f40e0201c72072080e4501c980b968033172e8069173020358b98e01b"
    "43ccf01cd501cda01ce081ce381ce59028374191f9d2373c270a85880d48141f9ee38e393601008160cdb4108141ba11"
    "ce2890300c80e06070d039f7039fe03a0180e81003a0780e82b09d0604e8332f4188ba0cc2e83601987103303a0ec274"
    "2013a10cbd0822e8430ba1180661c40cc0e84b03a1642742f13a184bd0be2e8610ba1900661c40cc0e86909d0dcc5f8b"
    "dd59a0d0ed8d3bb22cb0ef50f71e3a577040de5bfe99608095e7d53356765e86f1743885d0e80330e20660743d102837"
    "43e05d1b00a131481d1ec6e7ec500746c81d21b3f4539871c6e8081469c0320401d22406fe89d132d380e40803a453f0"
    "c41c148141ba36d2074830559b71042050d6fbde88156de9b1e0dfb29877294add09a3d482a1afbd0f72b003f16b5e70"
    "b3a7e8a738e3f0a38fd15e71c2c02cc6e8cc393660000000000000b400817468b4e0d90204e8d4373779af2041b9bf14"
    "698640840a0dcdf240e6f45407378074960dcdd8a00e6e81a80e08070c2050903a4226e8f938546e909fc36020dd1801"
    "e92a81d24f03001d26df86806901d00e8141ba41a8141ba4181e91e0142626e9051c8141ba4121e9220142627d87e90c"
    "9c71c2c4074a040e9449f890e3be1a41d23b212284181e93f81801a091640f4a7ba53a0806203a5382749640e92b8381"
    "920748644e2403978074a904e2703a0145a0074038b88007404838a80e33038ec2e4080e80e0722c8141ba47c6e91f9c"
    "2a0399503a5707e5b9c268d34640e82d09d0560740e8312050903a4786e9280a00e6800e96459000000000331f94e70a"
    "8fd26438e38e16e0b31b95e0e941f2a00e86e13a50a6e939a0506e93907a544050989ba4e0720506e93787a554050989"
    "f61fa52c71df0d40803a3185ac2d006a038181c2c0e1e40a0dcca1b96a70a80e97a01d2fc373767e6f4e1566dc810074"
    "c0cdc6a7e373854074c040e9849f8d40e56a450074b1c5900e9648b700e9658b8380e966838781c8209c9403a5a22e48"
    "80e9698393217290074b581cac039bf039e0079eb039ed09cfa01d2dd073f0173fa03a5c02e80401d2e21740780e9720"
    "3a05c0e95381d2ad0ba59c03a5d22e96a80e9758ba5b803a5da0e97305d2ea01d2f0174c60074bc85d32d01d2f4174cc"
    "c074bd85d33d01d2f8"
)


def ceil_1440(total):
    return (total + 1439) // 1440


def atoms(amount):
    return int(Decimal(amount) * COIN)


class StakerFeeDripTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2
        common = [
            "-initialfreecoins=2100000000000000",
            "-anyonecanspendaremine=1",
            "-blindedaddresses=0",
            "-con_default_blinded_addresses=0",
            "-validatepegin=0",
            "-con_parent_chain_signblockscript=51",
            "-con_any_asset_fees=1",
            "-evbparams=simplicity:-1:::",
            "-dustrelayfee=0",
            "-txindex=1",
        ]
        self.common = common
        # Node 0 drips by default, here also what has no price; node 1 is told
        # not to drip at all.
        self.extra_args = [common + ["-dripunpricedstakerfees=1"], common + ["-dripstakerfees=0"]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    # --- helpers -----------------------------------------------------------

    def mine(self, node=None):
        """One block, decoded, through the RPC a producer without a mempool uses."""
        node = node or self.nodes[0]
        block = self.generatetoaddress(node, 1, self.address)[0]
        for n in self.nodes:
            n.syncwithvalidationinterfacequeue()
        return self.nodes[0].getblock(block, 2)

    def fund(self, amounts, asset=BITCOIN_ASSET):
        """Mine coins of these amounts at the script; the block they are in."""
        node = self.nodes[0]
        self.created = [node.sendtoaddress(address=self.drip_address, amount=Decimal(a) / COIN, assetlabel=asset,
                                           fee_asset_label=BITCOIN_ASSET) for a in amounts]
        block = self.mine()
        assert set(self.created) <= {tx["txid"] for tx in block["tx"]}
        return block

    @staticmethod
    def drips(block, asset=None):
        """The block's transactions every input of which spends the script."""
        found = [tx for tx in block["tx"][1:]
                 if all(vin.get("txinwitness", [None])[-1] == DRIP_CONTROL.hex() for vin in tx["vin"])]
        return [tx for tx in found if asset in (None, tx["vout"][-1]["asset"])]

    @staticmethod
    def collected(block, asset):
        """The fees the coinbase claims in `asset`, without regtest's subsidy."""
        subsidy = 50 * COIN >> block["height"] // 150 if asset == BITCOIN_ASSET else 0
        return sum(atoms(out["value"]) for out in block["tx"][0]["vout"] if out.get("asset") == asset) - subsidy

    def check_drip(self, block, asset, total, inputs=1):
        """The one drip of `asset`: 2 outputs, the rest of `total` back at the
        script and ceil(total / 1440) as fee, which the coinbase collects."""
        [tx] = self.drips(block, asset)
        assert_equal(tx["version"], 2)
        assert_equal(tx["locktime"], 0)
        assert_equal(len(tx["vin"]), inputs)
        assert_equal({vin["sequence"] for vin in tx["vin"]}, {1})
        fee = ceil_1440(total)
        back, out = tx["vout"]
        assert_equal((back["asset"], atoms(back["value"]), back["scriptPubKey"]["hex"]), (asset, total - fee, DRIP_SPK))
        assert_equal((out["asset"], atoms(out["value"]), out["scriptPubKey"]["type"]), (asset, fee, "fee"))
        others = sum(atoms(o["value"]) for t in block["tx"][1:] if t["txid"] != tx["txid"]
                     for o in t["vout"] if o["scriptPubKey"]["type"] == "fee" and o["asset"] == asset)
        assert_equal(self.collected(block, asset), fee + others)
        return tx["txid"], total - fee

    @staticmethod
    def drip_tx(txid, vout, total, asset=BITCOIN_ASSET, fee=None):
        """A drip of one coin, built by hand: the largest, unless told."""
        asset_out = CTxOutAsset(b"\x01" + bytes.fromhex(asset)[::-1])
        fee = fee or ceil_1440(total)
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(COutPoint(int(txid, 16), vout), nSequence=1)]
        tx.vout = [
            CTxOut(nValue=CTxOutValue(total - fee), scriptPubKey=bytes.fromhex(DRIP_SPK), nAsset=asset_out),
            CTxOut(nValue=CTxOutValue(fee), scriptPubKey=b"", nAsset=asset_out),
        ]
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [b"", DRIP_PROGRAM, DRIP_CMR, DRIP_CONTROL]
        tx.wit.vtxoutwit = [CTxOutWitness() for _ in tx.vout]
        tx.rehash()
        return tx

    # --- the test ----------------------------------------------------------

    def run_test(self):
        node = self.nodes[0]
        self.drip_address = program_to_witness(1, bytes.fromhex(DRIP_SPK)[2:])
        assert_equal(node.validateaddress(self.drip_address)["scriptPubKey"], DRIP_SPK)
        self.address = node.getnewaddress()
        self.generatetoaddress(node, 101, self.address)
        # The wallet lists the genesis free coin as spendable, but it is not in
        # the UTXO set (gettxout finds nothing), and a send that picks it fails.
        node.lockunspent(False, [{"txid": u["txid"], "vout": u["vout"]} for u in node.listunspent()
                                 if node.gettxout(u["txid"], u["vout"]) is None])
        self.asset = node.issueasset(assetamount=1000, tokenamount=0, blind=False, fee_asset="bitcoin")["asset"]
        self.dust = node.issueasset(assetamount=1000, tokenamount=0, blind=False, fee_asset="bitcoin")["asset"]
        self.mine()

        self.drips_from_the_next_block()
        self.no_second_spend_in_one_block()
        self.a_smaller_drip_gives_way()
        self.a_relayed_drip_is_not_lost_for_want_of_room()
        self.sweeps_dust_when_it_is_old_enough()
        self.drips_every_asset_in_one_block()
        self.follows_a_reorganization_and_a_restart()
        self.only_what_is_worth_it()
        self.off_when_told()
        self.a_coin_left_out_of_a_replacement_still_drips()

    def drips_from_the_next_block(self):
        self.log.info("A coin drips from the block after its own")
        total = 1_000_000_000
        block = self.fund([total])
        assert_equal(self.drips(block), [])

        template = self.nodes[0].getblocktemplate({"rules": ["segwit"]})
        assert_equal(len(template["transactions"]), 1)
        assert_equal(self.nodes[0].getrawmempool(), [])

        block = self.mine()
        assert_equal(template["transactions"][0]["txid"], self.drips(block)[0]["txid"])
        self.last = self.check_drip(block, BITCOIN_ASSET, total)
        assert_equal(self.collected(block, BITCOIN_ASSET), 694_445)
        # And again from what it returned.
        block = self.mine()
        assert_equal(self.drips(block)[0]["vin"][0]["txid"], self.last[0])
        self.last = self.check_drip(block, BITCOIN_ASSET, self.last[1])

    def no_second_spend_in_one_block(self):
        self.log.info("What a drip returns cannot be spent in the same block")
        node = self.nodes[0]
        first = self.drip_tx(self.last[0], 0, self.last[1])
        second = self.drip_tx(first.hash, 0, first.vout[0].nValue.getAmount())
        assert_equal(node.sendrawtransaction(first.serialize().hex()), first.hash)
        [res] = node.testmempoolaccept([second.serialize().hex()])
        assert_equal((res["allowed"], res["reject-reason"]), (False, "non-BIP68-final"))
        assert_raises_rpc_error(-25, "bad-txns-nonfinal", node.generateblock, self.address,
                                [first.serialize().hex(), second.serialize().hex()], invalid_call=False)
        self.log.info("A drip someone relayed is mined once")
        block = self.mine()
        assert_equal(self.drips(block)[0]["txid"], first.hash)
        self.last = self.check_drip(block, BITCOIN_ASSET, self.last[1])

    def a_smaller_drip_gives_way(self):
        self.log.info("A relayed drip that releases too little gives way to the node's own")
        node = self.nodes[0]
        for least in (True, False):
            under = self.drip_tx(self.last[0], 0, self.last[1], fee=1_000 if least else ceil_1440(self.last[1]) - 1)
            assert_equal(node.sendrawtransaction(under.serialize().hex()), under.hash)
            block = self.mine()
            [tx] = self.drips(block)
            assert tx["txid"] != under.hash
            assert_equal(tx["vin"][0]["txid"], self.last[0])
            self.last = self.check_drip(block, BITCOIN_ASSET, self.last[1])
            assert_equal(node.getrawmempool(), [])

        self.log.info("A node that adds none of its own still takes it")
        under = self.drip_tx(self.last[0], 0, self.last[1], fee=1_000)
        node.sendrawtransaction(under.serialize().hex())
        self.sync_mempools()
        block = self.mine(self.nodes[1])
        assert_equal([tx["txid"] for tx in self.drips(block)], [under.hash])
        self.last = under.hash, self.last[1] - 1_000

    def a_relayed_drip_is_not_lost_for_want_of_room(self):
        self.log.info("A relayed drip of one coin is mined where the node's own of sixteen does not fit")
        amount = 1_000_000_000
        self.fund([amount] * 16)
        coins = [(txid, next(out["n"] for out in self.nodes[0].getrawtransaction(txid, True)["vout"]
                             if out["scriptPubKey"]["hex"] == DRIP_SPK)) for txid in self.created]
        self.restart_node(0, self.extra_args[0] + ["-blockmaxweight=12000"])
        self.connect_nodes(0, 1)
        node = self.nodes[0]
        assert_equal(len(self.mine()["tx"]), 1)  # no room for sixteen
        for txid, n in coins[:3]:
            relayed = self.drip_tx(txid, n, amount)
            assert_equal(node.sendrawtransaction(relayed.serialize().hex()), relayed.hash)
            assert_equal(node.decoderawtransaction(relayed.serialize().hex())["weight"], 2416)
            assert_equal([tx["txid"] for tx in self.drips(self.mine())], [relayed.hash])
            assert_equal(node.getrawmempool(), [])
        self.log.info("If it releases too little, the node's own drip of that coin takes its place")
        txid, n = coins[3]
        node.sendrawtransaction(self.drip_tx(txid, n, amount, fee=1_000).serialize().hex())
        [tx] = self.drips(self.mine())
        assert_equal([(vin["txid"], vin["vout"]) for vin in tx["vin"]], [(txid, n)])
        assert_equal(atoms(tx["vout"][1]["value"]), ceil_1440(amount))
        assert_equal(node.getrawmempool(), [])

        self.log.info("With room, both it and the node's own of the other coins are mined")
        self.restart_node(0, self.extra_args[0])
        self.connect_nodes(0, 1)
        node = self.nodes[0]
        txid, n = coins[4]
        relayed = self.drip_tx(txid, n, amount)
        node.sendrawtransaction(relayed.serialize().hex())
        first, second = self.drips(self.mine())
        assert_equal((first["txid"], len(second["vin"])), (relayed.hash, 16))
        self.mine()
        self.last = self.pot(BITCOIN_ASSET)

    def sweeps_dust_when_it_is_old_enough(self):
        self.log.info("10 atoms are swept at 10 blocks of age, and not before")
        height = self.fund([10], self.dust)["height"]
        while True:
            block = self.mine()
            age = block["height"] - height
            if age == 10:
                break
            assert_equal(self.drips(block, self.dust), [])
        [tx] = self.drips(block, self.dust)
        assert_equal((tx["vin"][0]["txid"], tx["vin"][0]["sequence"]), (self.created[0], 10))
        [out] = tx["vout"]
        assert_equal((atoms(out["value"]), out["scriptPubKey"]["type"]), (10, "fee"))
        assert_equal(self.collected(block, self.dust), 10)
        assert_equal(self.drips(self.mine(), self.dust), [])
        self.last = self.pot(BITCOIN_ASSET)

    def pot(self, asset):
        """The one coin the script holds in `asset`, from the UTXO set."""
        [coin] = [u for u in self.nodes[0].scantxoutset("start", ["raw(%s)" % DRIP_SPK])["unspents"] if u["asset"] == asset]
        return coin["txid"], atoms(coin["amount"])

    def drips_every_asset_in_one_block(self):
        self.log.info("The policy asset and an issued one drip in the same block, one transaction each")
        assert_equal(self.nodes[0].getfeeexchangerates().get(self.asset), None)
        # The block that creates the new coins drips the old policy coin.
        block = self.fund([3_000_000, 2_000_000, 1_000], self.asset)
        self.last = self.check_drip(block, BITCOIN_ASSET, self.last[1])
        assert_equal(self.drips(block, self.asset), [])
        block = self.mine()
        assert_equal(len(self.drips(block)), 2)
        self.last = self.check_drip(block, BITCOIN_ASSET, self.last[1])
        self.asset_last = self.check_drip(block, self.asset, 5_001_000, inputs=3)

    def follows_a_reorganization_and_a_restart(self):
        self.log.info("The coins are found again after a reorganization")
        node = self.nodes[0]
        self.disconnect_nodes(0, 1)
        before = self.last, self.asset_last
        old = [node.getbestblockhash()]
        for _ in range(3):
            old.append(self.generatetoaddress(node, 1, self.address, sync_fun=self.no_op)[0])
        node.invalidateblock(old[1])
        assert_equal((self.pot(BITCOIN_ASSET), self.pot(self.asset)), before)
        block = node.getblock(self.generatetoaddress(node, 1, node.getnewaddress(), sync_fun=self.no_op)[0], 2)
        assert_equal(block["previousblockhash"], old[0])
        self.last = self.check_drip(block, BITCOIN_ASSET, self.last[1])
        self.asset_last = self.check_drip(block, self.asset, self.asset_last[1])

        self.log.info("And after a restart")
        self.restart_node(0)
        self.nodes[0].reconsiderblock(old[1])
        self.connect_nodes(0, 1)
        self.sync_blocks()
        assert_equal(self.nodes[0].getbestblockhash(), old[3])
        self.last, self.asset_last = self.pot(BITCOIN_ASSET), self.pot(self.asset)
        block = self.mine()
        self.last = self.check_drip(block, BITCOIN_ASSET, self.last[1])
        self.asset_last = self.check_drip(block, self.asset, self.asset_last[1])

    def only_what_is_worth_it(self):
        self.log.info("By default an asset without an exchange rate is left alone")
        self.restart_node(0, self.common)
        self.connect_nodes(0, 1)
        node = self.nodes[0]
        rates = node.getfeeexchangerates()
        assert self.asset not in rates
        for _ in range(2):
            block = self.mine()
            assert_equal(len(self.drips(block)), 1)
            self.last = self.check_drip(block, BITCOIN_ASSET, self.last[1])
        assert_equal(self.pot(self.asset), self.asset_last)

        self.log.info("With one it is dripped, if the release is worth the block space")
        for rate, drips in ((COIN // 1_000, 1), (COIN, 2)):
            node.setfeeexchangerates({**rates, self.asset: rate})
            block = self.mine()
            assert_equal(len(self.drips(block)), drips)
            self.last = self.check_drip(block, BITCOIN_ASSET, self.last[1])
        self.asset_last = self.check_drip(block, self.asset, self.asset_last[1])
        node.setfeeexchangerates(rates)
        self.restart_node(0, self.extra_args[0])
        self.connect_nodes(0, 1)

    def off_when_told(self):
        self.log.info("-dripstakerfees=0 adds nothing; its node takes the drips of others")
        assert_equal(self.nodes[1].getbestblockhash(), self.nodes[0].getbestblockhash())
        block = self.mine(self.nodes[1])
        assert_equal(len(block["tx"]), 1)
        assert_equal(self.pot(BITCOIN_ASSET), self.last)
        self.log.info("generateblock adds only what it is given")
        block = self.nodes[0].generateblock(self.address, [], invalid_call=False)["hash"]
        assert_equal(len(self.nodes[0].getblock(block)["tx"]), 1)
        self.sync_blocks()
        assert_equal(len(self.drips(self.mine())), 2)

        self.restart_node(0, self.extra_args[0] + ["-dripstakerfees=0"])
        self.connect_nodes(0, 1)
        self.address = self.nodes[0].getnewaddress()
        assert_equal(len(self.mine()["tx"]), 1)
        assert_equal(self.nodes[0].getblocktemplate({"rules": ["segwit"]})["transactions"], [])

    def a_coin_left_out_of_a_replacement_still_drips(self):
        self.log.info("A relayed drip of ripe dust and a larger coin gives way to a sweep of one and a drip of the other")
        dust, larger = 1_440, 1_440_000
        self.restart_node(0, self.extra_args[0])
        self.connect_nodes(0, 1)
        node = self.nodes[0]
        node.setfeeexchangerates({**node.getfeeexchangerates(), self.dust: 1_000 * COIN})
        height = self.fund([dust, larger], self.dust)["height"]
        coins = [(txid, next(out["n"] for out in node.getrawtransaction(txid, True)["vout"]
                             if out["scriptPubKey"]["hex"] == DRIP_SPK)) for txid in self.created]
        # Node 1 adds no drips, so both coins stay as they are while they age.
        while (blocks := height + dust - 1 - node.getblockcount()) > 0:
            self.generatetoaddress(self.nodes[1], min(blocks, 250), self.address)

        relayed = self.drip_tx(*coins[0], dust + larger, self.dust, fee=1_000)
        relayed.vin.append(CTxIn(COutPoint(int(coins[1][0], 16), coins[1][1]), nSequence=1))
        relayed.wit.vtxinwit *= 2
        relayed.rehash()
        assert_equal(node.sendrawtransaction(relayed.serialize().hex()), relayed.hash)
        block = self.mine()
        sweep, drip = self.drips(block, self.dust)
        assert_equal([(vin["txid"], vin["vout"], vin["sequence"]) for vin in sweep["vin"]], [(*coins[0], dust)])
        assert_equal([atoms(out["value"]) for out in sweep["vout"]], [dust])
        assert_equal([(vin["txid"], vin["vout"], vin["sequence"]) for vin in drip["vin"]], [(*coins[1], 1)])
        assert_equal([atoms(out["value"]) for out in drip["vout"]], [larger - 1_000, 1_000])
        assert_equal(self.collected(block, self.dust), dust + 1_000)
        assert_equal(node.getrawmempool(), [])


if __name__ == '__main__':
    StakerFeeDripTest().main()
