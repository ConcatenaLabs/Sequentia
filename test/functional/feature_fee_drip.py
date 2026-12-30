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

DRIP_SPK = "5120583c3a46f329e53f91c25e80802b3c5a6a6754599c24e52ba1c989039c9c8c4c"
DRIP_CMR = bytes.fromhex("1a176032f6cc58f8f1f99e6ff39f817d5b02599588c02fd9fb9520d2c20f5010")
DRIP_CONTROL = bytes.fromhex("bf50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0ecfec3a4024910953b0874c99dad2061a30b1dd1cf5393ad92815dd4ec989668")
DRIP_PROGRAM = bytes.fromhex(
    "e9c0ba0509b300000000000000010420c1569c03204601166000000000001fffe0d61680198196ce838004dbaae00840"
    "a1066ac4109b000047c38bc10848a19d10ce721679ffdbe34cfe6be9cdcd3872421a13fbb72313429844b4efcd84c5d0"
    "60681881a42decdba0100711d800838180e02929a2206bfd458330327e3b3ab62d007ea5fbbd7f181d4ba63491d58693"
    "69b3a5978300e04064038b7e101c356950929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
    "070f0a80e04071a7c3830389006c038e3e141c50f408424508303c50060068245903c3f870201880e45588000838e89b"
    "200000002047c38c018055a700c41007257e1c141a9b3808424508303c850300341028346e706fa822e240ce3b26a622"
    "ac64ef6267cb85490d6e5da9996799bd2b6386b7f0c0300991f3132d38060080395a9141f9740806a0b8700c01c52f86"
    "00e5290284d900000000821060a80e2d03981b2000000100690b201c640730c0dbc8e13569c0710401cc5a7e1c0c1027"
    "332830c40a0dcba0f18814262838c39028373481e3b0284c4fb84c4140dc0708038b881427e1c101081426cc00000000"
    "000000001163fffe0c02a373366e670c38fc7870a85985a483107248150b21b420e4902a16436f36e30e41c61c7c0e15"
    "0b405b06e18839240a8590dc46839240a8590dc546dc61c7e1661c7e1c70a85985ac6e36371a98720e30e3e070a85a02"
    "d84d4010838e16040a10608d2d0420507cccd31a0840a0dc9938e38dc9b38e38e3ee140b40dca540a0dca638e40a1362"
    "00000805e81c3f129c71c2c42cc8141b9bb3f37871870b101cdaa0506e84630e38e3f3c861c71c2c87e09f0e230401d0"
    "626e83530e385880e83403a15be1c4a0d8424506e8450f4218140cc0741a81d0c3f0e1e0e0e03203a0e80e866070be82"
    "c03a0940e82103a1abe1c480e2021228373e61e8570281981cfbf40e01d02a273f26e8150ba04c14273fa903a0c44c80"
    "e81303a1fc4d27e81f0403481c048141f8efe1c4408424508303d0ea06006820506e80340a0dd0f81e8330284c4dd002"
    "720506e8a40f41d8142627d86e88938c38e38e38e16a01d11a074579f95671c709c14dd1747e8bb1469720420506e7a8"
    "c4c02058336810074621fa328c151fa334100de07071f98238e38dd0dc71c70b169c0b0040b605c523f40d0201c72072"
    "080e4501c980b96a033172ec069173040358b98f01b43cce01cd401cd901cdf81ce281ce49028374181f9d0373be70a8"
    "5880d48141f9ec38e393601008160cdb4108141ba114e2890300c80e06070d039f5039fc03a0100e80e03a0700e82909"
    "d05c4e8312f4178ba0c42e83401987103303a0e42741f13a104bd07e2e8410ba1100661c40cc0e84903a15c2742e13a1"
    "7cbd0ba2e85f0ba1880661c40cc0e86709d0d8c5f8bdd59a0d0ed8d3bb22cb0ef50f71e3a577040de5bfe99608095e7d"
    "53356765e86d1743785d0e40330e20660743c10283743d05d1aa0a131481d1e66e7e4500746b01d2423f4920c38e3740"
    "30a00e92581d24a06ee89a131d380e40803a49ff0c41c108141ba35d2074820559b71042050c4d9036007ef6efd012f8"
    "f5096994bf0c8e8b5574a1fe670198fb13dda573ba5e7e8a438e3f0938547e8ad38e3f49a8e38e38e385a02d837161f8"
    "b451a706c81cde04e6e8dcdfe6bc8106e70c51a6190204e9309b9c1481ce00a80e6fc0e9411b9be1401cde83501c0c0e"
    "0e40a12074844dd1ac70a8dd213f86c041ba3043d27a03a49e06003a52ff0d00d203a029028374831028374a143d23c0"
    "284c4dd20a39028374ab43d2440284c4fb0fd29238e385880e94881d2b33f121c77c3483a476424508303d2a40300341"
    "22c81e94df4a68100c4074b184e92c81d2580703240e90d09c4807300074b384e2703a0205a0074050b88007406038a8"
    "0e33038ec2e4080e8110722c8141ba5c46e9719c2a03a5c6074b88fcb4384d1a68c81d06013a0b80e82006240a120748"
    "f4dd2f41401cd201d2f2b2000000000663f29ce151fa48271c70b68590dcae074a0b94e0743809d2843749c5028374ba"
    "83d2a10284c4dd26f39028374c483d2a90284c4fb0fd29538ef86a0401d2f916b0b401a80e06070b03879028374c14c3"
    "72d4e1501d30403a64c6e9961c61e9c2acdb90200e9979fa62a7187a70a80e98a81d3373f1d01cb148a00e9660b201d2"
    "ce170001d2d0170b01d2d2071201c8709c9803a5ac2e4a80e96c0393a172a0074b6c1cb0039c3039e0079f3039f509cf"
    "e01d2e20740005d00a03a5ca2e80c01d2e71740b00e97483a0780e95601d2b20ba5a403a5dc2e96c80e9780ba5c003a5"
    "e40e97505d2ef01d2f5174c70074bdc5d33001d2f9174cd8074bec5d33f01d2fd174d2c074bfc1d3630ba6d603a6042e"
    "9b900e98203a6fc0"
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
        tx.wit.vtxinwit[0].scriptWitness.stack = [(1440).to_bytes(8, "big"), DRIP_PROGRAM, DRIP_CMR, DRIP_CONTROL]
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
        self.configured_denominator()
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
            assert_equal(node.decoderawtransaction(relayed.serialize().hex())["weight"], 2551)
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

    def configured_denominator(self):
        self.log.info("Reject invalid fee drip denominators at startup")
        self.stop_node(0)
        node = self.nodes[0]
        for invalid in ("0", "65536", "-1", "720.5", "720x"):
            node.assert_start_raises_init_error(
                self.common + [f"-feedripdenom={invalid}"],
                "Error: -feedripdenom must be an integer between 1 and 65535",
            )

        self.log.info("At denominator 720, drip 721 atoms, sweep aged dust and ignore the default pot")
        self.start_node(0, self.extra_args[0] + ["-feedripdenom=720", "-blockmintxfee=0"])
        self.connect_nodes(0, 1)
        default_pot = self.pot(BITCOIN_ASSET)
        script = "51206c766bd76595ca443495fce9c9a8105e82a2cf84fc314784b1b3c0bd2d170dd8"
        control = "bf50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac095d680eb9564dbabaa4f01685661a2f01eeb321ab5fb7606f8c62c958f97f322"
        address = program_to_witness(1, bytes.fromhex(script)[2:])
        for asset, amount in ((BITCOIN_ASSET, 721), (self.dust, 2)):
            node.sendtoaddress(address=address, amount=Decimal(amount) / COIN, assetlabel=asset,
                               fee_asset_label=BITCOIN_ASSET)
        self.mine()
        block = self.mine()
        [_, drip] = block["tx"]
        [back, fee] = drip["vout"]
        assert_equal((atoms(back["value"]), back["scriptPubKey"]["hex"]), (719, script))
        assert_equal((atoms(fee["value"]), fee["scriptPubKey"]["type"]), (2, "fee"))
        assert_equal(self.collected(block, BITCOIN_ASSET), 2)
        block = self.mine()
        [_, sweep] = block["tx"]
        [fee] = sweep["vout"]
        assert_equal((fee["asset"], atoms(fee["value"]), sweep["vin"][0]["sequence"]), (self.dust, 2, 2))
        assert_equal(self.collected(block, self.dust), 2)
        for tx in (drip, sweep):
            [vin] = tx["vin"]
            witness, _, cmr, proof = vin["txinwitness"]
            assert_equal((witness, cmr, proof), ("00000000000002d0", DRIP_CMR.hex(), control))
        assert_equal(self.pot(BITCOIN_ASSET), default_pot)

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
