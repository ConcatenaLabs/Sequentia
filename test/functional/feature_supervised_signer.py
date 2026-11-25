#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""signsupervisionhash signs a supervision operation, never bytes it is handed.

A wallet key can also be a staking key, and a BIP340 signature over a digest the caller
chose can be a stake or record statement. So the RPC takes the operation's fields,
computes the tagged hash itself, and signs only with the key the chain names for that
asset and role.

  * freeze, unfreeze and rotation work through it, and produce what the node asked for;
  * it refuses an unknown asset, a key that is not the asset's current one, a rotation
    of a key that is not in force, and an unfreeze of something that is not a freeze;
  * a stake or record statement's hash, offered to every RPC that signs with BIP340 or
    takes a caller's message, is refused or yields nothing that verifies as a statement.
"""

import base64
from decimal import Decimal
import hashlib
import struct

from test_framework.address import byte_to_base58
from test_framework.authproxy import JSONRPCException
from test_framework.blocktools import COINBASE_MATURITY
from test_framework.key import ECKey, compute_xonly_pubkey, verify_schnorr
from test_framework.script import CScript, OP_CHECKSEQUENCEVERIFY, OP_CHECKSIG, OP_DROP
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


def tagged(tag, msg):
    t = hashlib.sha256(tag).digest()
    return hashlib.sha256(t + t + msg).digest()


class SupervisedSignerTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1
        self.extra_args = [[
            "-con_default_blinded_addresses=0", "-blindedaddresses=0", "-initialfreecoins=10000000000",
            "-con_blocksubsidy=0", "-con_connect_genesis_outputs=1", "-anyonecanspendaremine=1", "-txindex=1",
            "-supervisedassetsheight=1",
        ]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def xonly_of_new_key(self):
        node = self.nodes[0]
        return node.getaddressinfo(node.getnewaddress())["pubkey"][2:]

    def utxo(self):
        node = self.nodes[0]
        return next(u for u in node.listunspent() if u["asset"] == self.policy and u["amount"] > 1)

    def record(self, kind, asset, target, oldkey=None):
        """A record signed by the wallet through the operation's fields."""
        node = self.nodes[0]
        u = self.utxo()
        expected = node.getsupervisionrecordhash(kind, asset, target, oldkey, u["txid"], u["vout"])
        signed = node.signsupervisionhash(kind, asset, target, oldkey, u["txid"], u["vout"])
        assert_equal(signed["sighash"], expected["sighash"])
        assert verify_schnorr(bytes.fromhex(signed["key"]), bytes.fromhex(signed["signature"]), bytes.fromhex(signed["sighash"]))
        built = node.buildsupervisionrecord(kind, asset, target, oldkey, signed["signature"])
        raw = node.createrawtransaction([{"txid": u["txid"], "vout": u["vout"]}],
                                        [{node.getnewaddress(): u["amount"] - Decimal("0.001")}, {"fee": Decimal("0.001")}])
        raw = node.addsupervisionrecordoutput(raw, built["script"], asset)
        txid = node.sendrawtransaction(node.signrawtransactionwithwallet(raw)["hex"])
        self.generate(node, 1)
        return txid, built["targethash"]

    def record_vout(self, txid):
        node = self.nodes[0]
        for out in node.getrawtransaction(txid, True)["vout"]:
            if node.decodesupervisionscript(out["scriptPubKey"]["hex"])["type"] == "record":
                return out["n"]
        raise AssertionError("no record output")

    def run_test(self):
        node = self.nodes[0]
        self.generate(node, COINBASE_MATURITY + 1)
        self.policy = node.dumpassetlabels()["bitcoin"]

        operational, recovery = self.xonly_of_new_key(), self.xonly_of_new_key()
        issued = node.issueasset(100, 1, False, None, self.policy, 8, None,
                                 {"operationalkey": operational, "recoverykey": recovery})
        self.generate(node, 1)
        asset = issued["asset"]
        holder = node.getnewaddress()

        self.log.info("A freeze, signed from the operation's fields")
        freeze_txid, target = self.record("freeze", asset, holder)
        assert_equal(node.isassetfrozen(asset, holder)["frozen"], True)
        vout = self.record_vout(freeze_txid)

        self.log.info("An unfreeze: only a real freeze record of this asset and target")
        u = self.utxo()
        assert_raises_rpc_error(-8, "not an unspent freeze record", node.signsupervisionhash, "unfreeze", asset, target, None, u["txid"], u["vout"])
        assert_raises_rpc_error(-8, "not an unspent freeze record", node.signsupervisionhash, "unfreeze", asset, "11" * 32, None, freeze_txid, vout)
        signed = node.signsupervisionhash("unfreeze", asset, target, None, freeze_txid, vout)
        assert_equal(signed["sighash"], node.getsupervisionunfreezehash(freeze_txid, vout, asset, target))
        assert_equal(signed["key"], operational)
        funding = self.utxo()
        raw = node.createrawtransaction([{"txid": freeze_txid, "vout": vout}, {"txid": funding["txid"], "vout": funding["vout"]}],
                                        [{node.getnewaddress(): funding["amount"] - Decimal("0.001")}, {"fee": Decimal("0.001")}])
        partial = node.signrawtransactionwithwallet(raw)["hex"]
        index = [i for i, v in enumerate(node.decoderawtransaction(partial)["vin"]) if v["txid"] == freeze_txid][0]
        node.sendrawtransaction(node.setsupervisionunfreezesig(partial, index, signed["signature"]))
        self.generate(node, 1)
        assert_equal(node.isassetfrozen(asset, holder)["frozen"], False)

        self.log.info("A rotation is signed by the recovery key, and only of the key in force")
        new_operational = self.xonly_of_new_key()
        u = self.utxo()
        assert_raises_rpc_error(-8, "not the key this rotation replaces", node.signsupervisionhash,
                                "rotateoperational", asset, new_operational, recovery, u["txid"], u["vout"])
        assert_equal(node.signsupervisionhash("rotateoperational", asset, new_operational, operational, u["txid"], u["vout"])["key"], recovery)
        self.record("rotateoperational", asset, new_operational, operational)
        entry = [a for a in node.getsupervisedassets() if a["asset"] == asset][0]
        assert_equal(entry["operationalkey"], new_operational)

        self.log.info("After the rotation it signs with the new key, never the old one")
        u = self.utxo()
        assert_equal(node.signsupervisionhash("freeze", asset, holder, None, u["txid"], u["vout"])["key"], new_operational)

        self.log.info("It refuses an asset the chain does not know, and a key the wallet does not hold")
        assert_raises_rpc_error(-8, "knows no supervised asset", node.signsupervisionhash, "freeze", "22" * 32, holder, None, u["txid"], u["vout"])
        foreign = ECKey()
        foreign.generate(compressed=True)
        foreign2 = ECKey()
        foreign2.generate(compressed=True)
        foreign_op, foreign_rec = compute_xonly_pubkey(foreign.get_bytes())[0].hex(), compute_xonly_pubkey(foreign2.get_bytes())[0].hex()
        other = node.issueasset(100, 1, False, None, self.policy, 8, None, {"operationalkey": foreign_op, "recoverykey": foreign_rec})
        self.generate(node, 1)
        u = self.utxo()
        assert_raises_rpc_error(-4, "does not hold the asset's current operational key", node.signsupervisionhash,
                                "freeze", other["asset"], holder, None, u["txid"], u["vout"])

        self.statement_hash_is_refused_everywhere()

    def statement_hash_is_refused_everywhere(self):
        node = self.nodes[0]
        key = ECKey()
        key.generate(compressed=True)
        wif = byte_to_base58(key.get_bytes() + b'\x01', 239)
        pub = key.get_pubkey().get_bytes().hex()
        xonly = bytes.fromhex(pub)[1:]
        node.importprivkey(wif, "", False)
        address = node.deriveaddresses("pkh(%s)#%s" % (pub, node.getdescriptorinfo("pkh(%s)" % pub)["checksum"]))[0]

        genesis = bytes.fromhex(node.getblockhash(0))[::-1]
        u = self.utxo()
        binding = bytes.fromhex(u["txid"])[::-1] + struct.pack("<I", u["vout"]) + struct.pack("<I", node.getblockcount() + 50)
        # The current statements of both kinds: each signs the SHA256 of the whole
        # output script it authorizes, a staking script naming this key with a BLS
        # key and proof, and a delegation record naming it as controller.
        stake_script = CScript([10, OP_CHECKSEQUENCEVERIFY, OP_DROP, bytes(range(48)), OP_DROP, bytes(96), OP_DROP,
                                bytes.fromhex(pub), OP_CHECKSIG])
        record_script = CScript([b"SEQDEL", OP_DROP, bytes.fromhex(pub), OP_DROP, bytes.fromhex(pub), OP_CHECKSIG])
        digests = {
            "stake": tagged(b"Sequentia/stake-bls-auth/v1", genesis + hashlib.sha256(bytes(stake_script)).digest() + binding),
            "record": tagged(b"Sequentia/stake-record-auth/v1", genesis + hashlib.sha256(bytes(record_script)).digest() + binding),
        }

        def not_a_statement(sig, digest):
            return len(sig) != 64 or not verify_schnorr(xonly, sig, digest)

        for name, digest in digests.items():
            d = digest.hex()
            self.log.info("The %s statement's hash, offered to every signer" % name)
            # The old shape of the call, and the digest in each field that takes hex.
            assert_raises_rpc_error(-1, None, node.signsupervisionhash, d, xonly.hex())
            assert_raises_rpc_error(-8, "kind must be one of", node.signsupervisionhash, d, d, d, xonly.hex(), u["txid"], u["vout"])
            assert_raises_rpc_error(-8, "knows no supervised asset", node.signsupervisionhash, "freeze", d, xonly.hex(), None, u["txid"], u["vout"])
            assert_raises_rpc_error(-8, "not an unspent freeze record", node.signsupervisionhash, "unfreeze", d, d, None, u["txid"], u["vout"])

            # ECDSA over a prefixed hash of the text.
            for sig_b64 in (node.signmessage(address, d), node.signmessagewithprivkey(wif, d)):
                raw = base64.b64decode(sig_b64)
                assert_equal(len(raw), 65)
                assert not_a_statement(raw[1:], digest)

            # A taproot signer that recomputes its sighash from a transaction.
            funded = node.createrawtransaction([{"txid": u["txid"], "vout": u["vout"]}], [{"fee": u["amount"]}])
            assert_raises_rpc_error(-8, "does not spend a taproot output", node.signopenamptransfer, funded, [{
                "vin": 0, "sighash": d, "xonlykey": xonly.hex(), "leaf": "51", "control": "c4" + "00" * 32}])

            # MuSig2 signs under the aggregate key, which is not the key.
            try:
                nonce = node.musignonce("statement-" + name, wif, [pub], d)["pubnonce"]
                partial = node.musigpartialsign("statement-" + name, wif, [pub], [nonce], d)["partialsig"]
                aggregate = node.musigaggregate([pub], [nonce], [partial], d)
                sig = bytes.fromhex(aggregate["signature"] if isinstance(aggregate, dict) else aggregate)
                assert not_a_statement(sig, digest)
                self.log.info("  musig: signed under the aggregate key, and it does not verify under the key")
            except JSONRPCException as e:
                self.log.info("  musig: refused (%s)" % e.error["message"][:60])


if __name__ == '__main__':
    SupervisedSignerTest().main()
