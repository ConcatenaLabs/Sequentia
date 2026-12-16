#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A delegation or payout record needs its key's own statement.

From -posstakeauthheight a record needs, in the same transaction,
    OP_RETURN <"SEQREC"> <record_vout> <expiry_height> <BIP340 signature>
by the record's controller (delegation) or signer (payout), over a tagged hash of the
genesis hash, the SHA256 of the record's script, the transaction's first input and the
expiry height, and it must be an explicit output.

Node 0 enforces the rule. Node 1 does not: it plays a producer on the old rules and
builds the blocks that force a refused record past every mempool, so what is asserted
is the block's refusal.

  * below the height a record needs no statement, and one made then stays in force;
  * from the height a record is refused, in the mempool and in a block, with no
    statement, one by the wrong key, for another chain, another first input, another
    record or another output, with two for one output, past its expiry or with its
    expiry moved, and in a blinded output;
  * a record with its key's statement is accepted;
  * the wallet authorizes what it creates, on a first delegation, a re-point and a
    payout announcement, and reports a refusal;
  * a key spends a record it did not create, and a wallet without the key cannot;
  * a statement first mined after its key has left is accepted inside its window, and
    refused after it;
  * a payout record in force cannot be spent without notice;
  * restart and reindex rebuild the same registry.
"""

from decimal import Decimal
import hashlib
from io import BytesIO
import os
import shutil
import struct
import time

from test_framework.address import byte_to_base58
from test_framework.authproxy import JSONRPCException
from test_framework.key import ECKey, sign_schnorr
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut, CTxOutNonce
from test_framework.script import CScript, OP_RETURN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, pos_sign_after_share_lock

AUTH_HEIGHT = 30
UNBONDING = 5
NOTICE = 4
FEE = 100_000
RECORD_VALUE = 100_000
OP_TRUE = CScript([0x51])
AUTH_ERROR = "bad-record-auth"
EXPIRED_ERROR = "bad-record-auth-expired"
BLINDED_ERROR = "bad-record-blinded"
# The committee's own stake, large beside the stakes under test, so that the keys
# this test holds keep the seats and every block can be certified.
COMMITTEE_STAKE = 1000 * COIN


class Key:
    def __init__(self):
        self.k = ECKey()
        self.k.generate(compressed=True)
        self.wif = byte_to_base58(self.k.get_bytes() + b'\x01', 239)
        self.pub = self.k.get_pubkey().get_bytes().hex()


def record_hash(genesis_hex, record, txid_hex, n, expiry):
    """The specification, written independently of the node."""
    tag = hashlib.sha256(b"Sequentia/stake-record-auth/v1").digest()
    msg = (bytes.fromhex(genesis_hex)[::-1] + hashlib.sha256(bytes(record)).digest() +
           bytes.fromhex(txid_hex)[::-1] + struct.pack("<I", n) + struct.pack("<I", expiry))
    return hashlib.sha256(tag + tag + msg).digest()


class PosRecordAuthTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.stakers = [Key() for _ in range(4)]
        self.common = [
            "-con_pos=1",
            # Coins here are OP_TRUE outputs, which the audit hardening refuses
            # as authorization for records; this test is about another rule.
            "-poshardeningheight=0", "-posvrf=1", "-posbls=1", "-pospubliccommittee=1",
            "-poscommitteesize=4", "-posslotinterval=1", "-con_max_block_sig_size=8000",
            "-posunbonding=%d" % UNBONDING, "-pospayoutnotice=%d" % NOTICE, "-signblockscript=51",
            "-con_blocksubsidy=0", "-initialfreecoins=1000000000000", "-con_connect_genesis_outputs=1",
            "-anyonecanspendaremine=1", "-validatepegin=0", "-acceptnonstdtxn=1", "-persistmempool=0",
            "-par=1", "-blindedaddresses=0", "-addresstype=bech32", "-changetype=bech32", "-walletrbf=1",
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def node_args(self, i):
        return self.common + ["-posstakeauthheight=%d" % (AUTH_HEIGHT if i == 0 else 0)] + self.specs

    def setup_network(self):
        self.specs = []
        self.add_nodes(2, [list(self.common), list(self.common)])
        self.start_node(0, extra_args=self.common + ["-staker=%s:%d" % (s.pub, COMMITTEE_STAKE) for s in self.stakers])
        self.specs = ["-staker=%s:%d%s" % (s.pub, COMMITTEE_STAKE, self.nodes[0].getblsregistration(s.wif)["spec"])
                      for s in self.stakers]
        self.stop_node(0)
        shutil.rmtree(os.path.join(self.nodes[0].datadir, self.chain))
        for i in (0, 1):
            self.start_node(i, extra_args=self.node_args(i))

    # ---- blocks ----
    def produce_on(self, node):
        wifs = [s.wif for s in self.stakers]
        last = None
        for _ in range(90):
            for leader in wifs:
                try:
                    return pos_sign_after_share_lock(node.generateposblock, leader, [w for w in wifs if w != leader])["hash"]
                except JSONRPCException as e:
                    last = e.error
            time.sleep(0.5)
        raise AssertionError("could not produce: %s" % last)

    def produce(self):
        """A block on the rule-enforcing node, handed to the other."""
        h = self.produce_on(self.nodes[0])
        self.nodes[1].submitblock(self.nodes[0].getblock(h, 0))
        assert_equal(self.nodes[1].getbestblockhash(), h)
        return h

    def force(self, tx, reason):
        """The old-rules node mines `tx`; the enforcing node must refuse that block for `reason`."""
        n0, n1 = self.nodes
        txid = n1.sendrawtransaction(tx.serialize().hex())
        h = self.produce_on(n1)
        assert txid in n1.getblock(h)["tx"]
        tip = n0.getbestblockhash()
        assert_equal(n0.submitblock(n1.getblock(h, 0)), reason)
        assert_equal(n0.getbestblockhash(), tip)
        n1.invalidateblock(h)
        n1.prioritisetransaction(txid=txid, fee_delta=-10 * COIN)

    def refused(self, tx, reason=AUTH_ERROR):
        assert_raises_rpc_error(-26, reason, self.nodes[0].sendrawtransaction, tx.serialize().hex())
        self.force(tx, reason)

    # ---- transactions ----
    def build(self, outputs, coin=None):
        txid, n, value = coin or self.coins.pop()
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(COutPoint(int(txid, 16), n))]
        rest = value - sum(v for v, _ in outputs) - FEE
        tx.vout = [CTxOut(v, s) for v, s in outputs] + [CTxOut(rest, OP_TRUE), CTxOut(FEE)]
        return tx

    def send(self, tx):
        txid = self.nodes[0].sendrawtransaction(tx.serialize().hex())
        self.produce()
        return txid

    def deleg(self, controller, signer):
        return bytes.fromhex(self.nodes[0].getdelegationscript(controller.pub, signer.pub)["script"])

    def payout(self, signer, activation):
        return bytes.fromhex(self.nodes[0].getpayoutscript(signer.pub, activation, "direct", OP_TRUE.hex())["script"])

    def statement(self, key, record, coin, record_vout=0, genesis=None, expiry=None, written_expiry=None):
        expiry = expiry if expiry is not None else self.nodes[0].getblockcount() + 20
        h = record_hash(genesis or self.genesis, record, coin[0], coin[1], expiry)
        return CScript([OP_RETURN, b"SEQREC", record_vout, written_expiry or expiry, sign_schnorr(key.k.get_bytes(), h)])

    def authorized(self, key, record, coin=None):
        coin = coin or self.coins.pop()
        return self.build([(RECORD_VALUE, record), (0, self.statement(key, record, coin))], coin)

    def signer_of(self, key, node=0):
        return self.nodes[node].getdelegationinfo().get(key.pub)

    def outpoint(self, record):
        found = self.nodes[0].scantxoutset("start", ["raw(%s)" % bytes(record).hex()])["unspents"]
        assert_equal(len(found), 1)
        return found[0]["txid"], found[0]["vout"]

    def registry(self, node=0):
        n = self.nodes[node]
        return n.getbestblockhash(), n.getstakerinfo(True), n.getdelegationinfo(), n.getpayoutinfo()

    def run_test(self):
        n0 = self.nodes[0]
        self.produce()
        genesis = n0.getblock(n0.getblockhash(0), 2)
        self.genesis = n0.getblockhash(0)
        first = next((tx["txid"], o["n"], int(o["value"] * COIN)) for tx in genesis["tx"] for o in tx["vout"]
                     if o["scriptPubKey"]["hex"] == "51" and o.get("value", 0) > 0)
        fan = self.build([(200 * COIN, OP_TRUE)] * 40, first)
        fan_id = n0.sendrawtransaction(fan.serialize().hex())
        self.produce()
        self.coins = [(fan_id, i, 200 * COIN) for i in range(40)]

        old_c, earlier, owner, signer, alt_key, pay_key = (Key() for _ in range(6))

        self.log.info("Below the height a record needs no statement")
        self.send(self.build([(RECORD_VALUE, self.deleg(old_c, signer))]))
        assert_equal(self.signer_of(old_c), signer.pub)
        earlier_rec = self.deleg(earlier, alt_key)
        self.send(self.build([(RECORD_VALUE, earlier_rec)]))
        assert_equal(self.signer_of(earlier), alt_key.pub)

        dust_c = Key()
        dust_rec = self.deleg(dust_c, alt_key)
        self.send(self.build([(1, dust_rec)]))  # the least a record can hold; its key must still get it back
        assert_equal(self.signer_of(dust_c), alt_key.pub)

        self.log.info("Wallet: a record below the height carries the statement already")
        w = self.wallet_setup()
        own = w.getaddressinfo(w.getnewaddress())["pubkey"]
        r = w.delegatestake(signer.pub, Decimal(1), own)
        tx = n0.decoderawtransaction(w.gettransaction(r["txid"])["hex"])
        assert any(o["scriptPubKey"]["hex"].startswith("6a06" + b"SEQREC".hex()) for o in tx["vout"])
        self.produce()
        assert_equal(n0.getdelegationinfo()[own], signer.pub)

        while n0.getblockcount() < AUTH_HEIGHT - 2:
            self.produce()
        waiting_c = Key()
        waiting = n0.sendrawtransaction(self.build([(RECORD_VALUE, self.deleg(waiting_c, alt_key))]).serialize().hex())
        n0.prioritisetransaction(txid=waiting, fee_delta=-10**9)
        h = self.produce()
        assert waiting not in n0.getblock(h)["tx"] and waiting in n0.getrawmempool()
        assert_equal(n0.getblockcount(), AUTH_HEIGHT - 1)

        self.log.info("getdeploymentinfo names the height, and whether the next block is bound by it")
        rule = lambda node, *block: node.getdeploymentinfo(*block)["deployments"]["stakeauth"]
        assert_equal(rule(n0), {"type": "buried", "active": True, "height": AUTH_HEIGHT})
        assert_equal(rule(n0, n0.getblockhash(AUTH_HEIGHT - 2)), {"type": "buried", "active": False, "height": AUTH_HEIGHT})
        assert_equal(rule(self.nodes[1]), {"type": "buried", "active": False})

        self.log.info("A record without a statement waiting in the mempool is left out of the block at the height")
        n0.prioritisetransaction(txid=waiting, fee_delta=2 * 10**9)
        h = self.produce()
        assert_equal(n0.getblockcount(), AUTH_HEIGHT)
        assert waiting not in n0.getblock(h)["tx"]
        assert_equal(self.signer_of(waiting_c), None)

        self.log.info("From the height: no statement")
        record = self.deleg(owner, alt_key)
        self.refused(self.build([(RECORD_VALUE, record)]))
        pay = self.payout(pay_key, AUTH_HEIGHT + NOTICE + 5)
        self.refused(self.build([(RECORD_VALUE, pay)]))

        self.log.info("A statement by the wrong key")
        self.refused(self.authorized(alt_key, record))
        self.refused(self.authorized(alt_key, pay))

        self.log.info("A statement for another chain, first input, record or output")
        coin = self.coins.pop()
        self.refused(self.build([(RECORD_VALUE, record), (0, self.statement(owner, record, coin, genesis="11" * 32))], coin))
        coin, other = self.coins.pop(), self.coins.pop()
        self.refused(self.build([(RECORD_VALUE, record), (0, self.statement(owner, record, other))], coin))
        coin = self.coins.pop()
        self.refused(self.build([(RECORD_VALUE, record), (0, self.statement(owner, self.deleg(owner, signer), coin))], coin))
        coin = self.coins.pop()
        self.refused(self.build([(RECORD_VALUE, record), (0, self.statement(owner, record, coin, record_vout=1))], coin))

        self.log.info("Two statements for one output")
        coin = self.coins.pop()
        st = self.statement(owner, record, coin)
        self.refused(self.build([(RECORD_VALUE, record), (0, st), (0, st)], coin))

        self.log.info("Encoding: the index and expiry must be written as CScript writes numbers")
        enc = Key()
        enc_rec = self.deleg(enc, signer)
        expiry = n0.getblockcount() + 20

        def at_one(coin):
            """A statement for enc_rec as output 1, and its signature."""
            st = self.statement(enc, enc_rec, coin, record_vout=1, expiry=expiry)
            return list(st)[4]
        coin = self.coins.pop()
        index_pushed = CScript([OP_RETURN, b"SEQREC", bytes([1]), expiry, at_one(coin)])
        self.refused(self.build([(0, index_pushed), (RECORD_VALUE, enc_rec)], coin))
        coin = self.coins.pop()
        expiry_padded = CScript([OP_RETURN, b"SEQREC", 1, struct.pack("<I", expiry), at_one(coin)])
        self.refused(self.build([(0, expiry_padded), (RECORD_VALUE, enc_rec)], coin))

        self.log.info("Encoding: two statements naming one output, even one that needs none, void every statement")
        coin = self.coins.pop()
        junk = CScript([OP_RETURN, b"SEQREC", 4, expiry, bytes(64)])
        self.refused(self.build([(RECORD_VALUE, enc_rec), (0, self.statement(enc, enc_rec, coin, expiry=expiry)), (0, junk), (0, junk)], coin))
        assert_equal(self.signer_of(enc), None)

        self.log.info("Encoding: a statement may sit before its record and hold a value; only its script is read")
        coin = self.coins.pop()
        self.send(self.build([(5000, self.statement(enc, enc_rec, coin, record_vout=1, expiry=expiry)), (RECORD_VALUE, enc_rec)], coin))
        assert_equal(self.signer_of(enc), signer.pub)

        self.log.info("A statement past its expiry, and one whose expiry was moved")
        coin = self.coins.pop()
        tip = n0.getblockcount()
        self.refused(self.build([(RECORD_VALUE, record), (0, self.statement(owner, record, coin, expiry=tip))], coin), EXPIRED_ERROR)
        coin = self.coins.pop()
        self.refused(self.build([(RECORD_VALUE, record), (0, self.statement(owner, record, coin, expiry=tip, written_expiry=tip + 9))], coin))

        self.log.info("A true statement cannot make a blinded record")
        self.refused(self.blinded(owner, record), BLINDED_ERROR)

        self.log.info("With its key's statement a record is accepted")
        ok = self.deleg(owner, signer)
        self.send(self.authorized(owner, ok))
        assert_equal(self.signer_of(owner), signer.pub)
        activation = n0.getblockcount() + 1 + NOTICE + 3
        ok_pay = self.payout(pay_key, activation)
        self.send(self.authorized(pay_key, ok_pay))
        assert_equal(len(n0.getpayoutinfo(pay_key.pub)[pay_key.pub]), 1)
        self.log.info("A record made before the height is still in force")
        assert_equal(self.signer_of(old_c), signer.pub)

        self.log.info("Wallet: first delegation, re-point, leaving, payout")
        key2 = w.getaddressinfo(w.getnewaddress())["pubkey"]
        r = w.delegatestake(signer.pub, Decimal(1), key2)
        self.produce()
        assert_equal(n0.getdelegationinfo()[key2], signer.pub)
        r = w.delegatestake(alt_key.pub, None, key2)
        assert_equal(r["previous_signer"], signer.pub)
        self.produce()
        assert_equal(n0.getdelegationinfo()[key2], alt_key.pub)
        w.undelegatestake(key2)
        self.produce()
        assert key2 not in n0.getdelegationinfo()
        ann = w.announcepayout("direct", own)
        self.produce()
        policies = n0.getpayoutinfo(own)[own]
        assert_equal(len(policies), 1)

        self.log.info("Wallet: a payout record not in force yet can be withdrawn")
        txid, vout = self.outpoint(bytes.fromhex(ann["script"]))
        assert_raises_rpc_error(-8, "pass fee_asset", w.reclaimstakerecord, txid, vout)
        w.reclaimstakerecord(txid, vout, None, self.policy_asset())
        self.produce()
        assert own not in n0.getpayoutinfo()

        self.log.info("Wallet: spending a record it did not create")
        self.hold(w, earlier)
        n0.createwallet(wallet_name="other", descriptors=True)
        other_wallet = n0.get_wallet_rpc("other")
        txid, vout = self.outpoint(earlier_rec)
        assert_raises_rpc_error(-4, "does not hold the key", other_wallet.reclaimstakerecord, txid, vout)
        assert_equal(self.signer_of(earlier), alt_key.pub)
        w.reclaimstakerecord(txid, vout, None, self.policy_asset())
        self.produce()
        assert_equal(self.signer_of(earlier), None)
        self.refused(self.build([(RECORD_VALUE, earlier_rec)]))

        self.log.info("Wallet: a one-atom record is spent with a fee from the wallet")
        self.hold(w, dust_c)
        txid, vout = self.outpoint(dust_rec)
        w.reclaimstakerecord(txid, vout, None, self.policy_asset())
        self.produce()
        assert_equal(self.signer_of(dust_c), None)

        self.log.info("Wallet: a fee bump carries a record's statement, byte for byte")
        for _ in range(6):
            bumped = w.getaddressinfo(w.getnewaddress())["pubkey"]
            first = w.delegatestake(signer.pub, Decimal("0.1"), bumped)
            before = self.carried_bytes(first["txid"], b"SEQREC")
            replaced = w.bumpfee(first["txid"])["txid"]
            assert replaced in n0.getrawmempool()
            assert_equal(self.carried_bytes(replaced, b"SEQREC"), before)
            self.produce()
            assert_equal(n0.getdelegationinfo()[bumped], signer.pub)

        self.log.info("Wallet: a fee bump carries a BLS registration's statement, byte for byte")
        for _ in range(4):
            staker = w.getaddressinfo(w.getnewaddress())["pubkey"]
            first = w.registerstake(staker, Decimal("0.1"))
            before = self.carried_bytes(first["txid"], b"SEQBLS")
            replaced = w.bumpfee(first["txid"])["txid"]
            assert replaced in n0.getrawmempool()
            assert_equal(self.carried_bytes(replaced, b"SEQBLS"), before)
            self.produce()
            assert_equal(n0.getstakerinfo(True)[staker]["blspubkey"], first["blspubkey"])

        self.log.info("A delegation first mined after its controller left, inside its window: accepted")
        self.log.info("  and the same past its expiry: refused. The expiry bounds when a statement can first be mined")
        for window, wait, expected in ((8, 0, "accepted"), (3, 4, EXPIRED_ERROR)):
            k, s1, s2 = Key(), Key(), Key()
            self.hold(w, k)
            r1 = self.deleg(k, s1)
            c1 = self.coins.pop()
            held_back = self.build([(RECORD_VALUE, r1), (0, self.statement(k, r1, c1, expiry=n0.getblockcount() + window))], c1)
            r2 = self.deleg(k, s2)
            self.send(self.authorized(k, r2))
            txid, vout = self.outpoint(r2)
            w.reclaimstakerecord(txid, vout, None, self.policy_asset())
            self.produce()
            assert_equal(self.signer_of(k), None)
            for _ in range(wait):
                self.produce()
            if expected == "accepted":
                self.send(held_back)
                assert_equal(self.signer_of(k), s1.pub)
            else:
                self.refused(held_back, expected)
                assert_equal(self.signer_of(k), None)

        self.log.info("Wallet: a payout record in force needs notice")
        while n0.getblockcount() < activation:
            self.produce()
        self.hold(w, pay_key)
        txid, vout = self.outpoint(ok_pay)
        assert_raises_rpc_error(-4, "in force", w.reclaimstakerecord, txid, vout, None, self.policy_asset())

        self.log.info("Restart and reindex rebuild the same registry")
        for extra in ([], ["-reindex"]):
            before = self.registry()
            self.restart_node(0, extra_args=self.node_args(0) + extra)
            self.wait_until(lambda: self.nodes[0].getbestblockhash() == before[0], timeout=60)
            assert_equal(self.registry(), before)

    def carried_bytes(self, txid, marker):
        """What a statement signed: its expiry and signature, without the output index."""
        scripts = [o["scriptPubKey"]["hex"] for o in self.nodes[0].getrawtransaction(txid, True)["vout"]]
        return sorted(repr(list(CScript(bytes.fromhex(h)))[3:]) for h in scripts if h.startswith("6a06" + marker.hex()))

    def hold(self, wallet, key):
        checksum = self.nodes[0].getdescriptorinfo("wpkh(%s)" % key.wif)["checksum"]
        result = wallet.importdescriptors([{"desc": "wpkh(%s)#%s" % (key.wif, checksum), "timestamp": "now"}])
        assert result[0]["success"], result

    def policy_asset(self):
        return self.nodes[0].getsidechaininfo()["pegged_asset"]

    def blinded(self, key, record):
        """A real statement by the key, on a record its assembler has blinded."""
        n0 = self.nodes[0]
        coin = self.coins.pop()
        tx = self.build([(RECORD_VALUE, record), (0, self.statement(key, record, coin))], coin)
        blinding = bytes.fromhex(Key().pub)
        for i in (0, 2):
            tx.vout[i].nNonce = CTxOutNonce()  # the constructor's default is one shared object
            tx.vout[i].nNonce.vchCommitment = blinding
        asset = self.policy_asset()
        raw = n0.rawblindrawtransaction(tx.serialize().hex(), ["00" * 32], [Decimal(coin[2]) / COIN], [asset], ["00" * 32])
        out = CTransaction()
        out.deserialize(BytesIO(bytes.fromhex(raw)))
        return out

    def wallet_setup(self):
        n0 = self.nodes[0]
        n0.createwallet(wallet_name="w", descriptors=True)
        w = n0.get_wallet_rpc("w")
        addr = w.getnewaddress()
        spk = bytes.fromhex(w.getaddressinfo(addr)["scriptPubKey"])
        txid = n0.sendrawtransaction(self.build([(100 * COIN, spk)]).serialize().hex())
        self.produce()
        self.wait_until(lambda: any(u["txid"] == txid for u in w.listunspent()), timeout=15)
        return w


if __name__ == '__main__':
    PosRecordAuthTest().main()
