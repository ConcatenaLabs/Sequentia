#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A staking output's BLS registration needs its staking key's authorization.

From -posstakeauthheight a registering output needs, in the same transaction,
    OP_RETURN <"SEQBLS"> <stake_vout> <BIP340 signature by the staking key>
over a tagged hash of the genesis hash, the staking key, the BLS key and the
transaction's first input, and a staker's newest registering output decides its key.

Node 0 enforces the rule. Node 1 does not: it plays a producer on the old rules and
builds the blocks that force a refused registration past every mempool, so what is
asserted is the block's refusal.

  * below the height a stranger can register for a staker, and a rightful one too;
  * from the height the capture is refused in the mempool and in a block, for a
    wrong key, a copied authorization, another chain, and a misplaced or doubled
    authorization;
  * a rightful registration made before the height stays in force;
  * a staker takes its seat back from a stranger's output, even one locked for
    good, and rotates its key in one transaction;
  * restart and reindex rebuild the same registry;
  * the wallet authorizes what it registers, reports a refusal, and will not
    bring an older key back when it withdraws.
"""

from decimal import Decimal
import hashlib
import os
import shutil
import struct
import time

from test_framework.address import byte_to_base58
from test_framework.authproxy import JSONRPCException
from test_framework.key import ECKey, sign_schnorr
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut
from test_framework.script import CScript, OP_CHECKSIG, OP_DROP, OP_RETURN, PosRecordSignatureHash, SIGHASH_ALL
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, pos_sign_after_share_lock

AUTH_HEIGHT = 30
UNBONDING = 5
FEE = 100_000
OP_TRUE = CScript([0x51])
FAR_LOCK = 4294967295
AUTH_ERROR = "bad-stake-bls-auth"
# The committee's own stake, large beside the stakes under test, so that the keys
# this test holds keep the seats and every block can be certified.
COMMITTEE_STAKE = 1000 * COIN


class Key:
    def __init__(self):
        self.k = ECKey()
        self.k.generate(compressed=True)
        self.wif = byte_to_base58(self.k.get_bytes() + b'\x01', 239)
        self.pub = self.k.get_pubkey().get_bytes().hex()


def auth_hash(genesis_hex, pub_hex, bls_hex, txid_hex, n):
    """The specification, written independently of the node."""
    tag = hashlib.sha256(b"Sequentia/stake-bls-auth/v1").digest()
    msg = (bytes.fromhex(genesis_hex)[::-1] + bytes.fromhex(pub_hex) + bytes.fromhex(bls_hex) +
           bytes.fromhex(txid_hex)[::-1] + struct.pack("<I", n))
    return hashlib.sha256(tag + tag + msg).digest()


def auth_script(stake_vout, sig):
    return CScript([OP_RETURN, b"SEQBLS", stake_vout, sig])


class PosStakeBlsAuthTest(BitcoinTestFramework):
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
            "-posunbonding=%d" % UNBONDING, "-signblockscript=51", "-con_blocksubsidy=0",
            "-initialfreecoins=1000000000000", "-con_connect_genesis_outputs=1", "-anyonecanspendaremine=1",
            "-validatepegin=0", "-acceptnonstdtxn=1", "-persistmempool=0", "-par=1", "-blindedaddresses=0",
            "-addresstype=bech32", "-changetype=bech32",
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
        """A block on the rule-enforcing node, handed to the other while it follows."""
        h = self.produce_on(self.nodes[0])
        if self.follows:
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

    # ---- transactions ----
    def next_coin(self):
        return self.coins.pop()

    def build(self, outputs, coin=None):
        txid, n, value = coin or self.next_coin()
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(COutPoint(int(txid, 16), n))]
        rest = value - sum(v for v, _ in outputs) - FEE
        tx.vout = [CTxOut(v, s) for v, s in outputs] + [CTxOut(rest, OP_TRUE), CTxOut(FEE)]
        return tx, (txid, n)

    def reg(self, key):
        r = self.nodes[0].getblsregistration(key.wif)
        return r["blspubkey"], r["pop"]

    def script(self, staker_pub, bls=None, lock=None):
        n0 = self.nodes[0]
        if bls is None:
            return bytes.fromhex(n0.getstakescript(staker_pub, UNBONDING)["script"])
        return bytes.fromhex(n0.getstakescript(staker_pub, UNBONDING, None, bls[0], bls[1], lock)["script"])

    def authorized(self, staker, bls, value=COIN, lock=None, signer=None):
        """A registering transaction: stake output 0, its authorization output 1."""
        coin = self.next_coin()
        auth = self.nodes[0].getblsauthorization((signer or staker).wif, bls[0], coin[0], coin[1], 0)
        tx, _ = self.build([(value, self.script(staker.pub, bls, lock)), (0, bytes.fromhex(auth["script"]))], coin)
        return tx

    def send(self, tx):
        txid = self.nodes[0].sendrawtransaction(tx.serialize().hex())
        self.produce()
        return txid

    def bls_of(self, pub, node=0):
        return self.nodes[node].getstakerinfo(True).get(pub, {}).get("blspubkey", "")

    def refused(self, tx, reason=AUTH_ERROR):
        assert_raises_rpc_error(-26, reason, self.nodes[0].sendrawtransaction, tx.serialize().hex())

    def run_test(self):
        n0 = self.nodes[0]
        self.follows = True
        self.produce()
        genesis = n0.getblock(n0.getblockhash(0), 2)
        self.genesis = n0.getblockhash(0)
        first = next((tx["txid"], o["n"], int(o["value"] * COIN)) for tx in genesis["tx"] for o in tx["vout"]
                     if o["scriptPubKey"]["hex"] == "51" and o.get("value", 0) > 0)
        fan, _ = self.build([(200 * COIN, OP_TRUE)] * 40, first)
        fan_id = n0.sendrawtransaction(fan.serialize().hex())
        self.produce()
        self.coins = [(fan_id, i, 200 * COIN) for i in range(40)]

        stranger = Key()
        s_bls = self.reg(stranger)
        victim, locked_victim, rightful, late, pool, controller = (Key() for _ in range(6))

        self.log.info("Below the height: a stranger's registration is accepted, and so is a rightful one")
        for v, lock in ((victim, None), (locked_victim, FAR_LOCK)):
            self.send(self.build([(COIN, self.script(v.pub))])[0])
            self.send(self.build([(1000, self.script(v.pub, s_bls, lock))])[0])
            assert_equal(self.bls_of(v.pub), s_bls[0])
        r_bls = self.reg(rightful)
        self.send(self.build([(COIN, self.script(rightful.pub, r_bls))])[0])
        assert_equal(self.bls_of(rightful.pub), r_bls[0])
        self.send(self.build([(COIN, self.script(late.pub))])[0])

        self.log.info("Wallet: a stake below the height carries an authorization already")
        w = self.wallet_setup()
        w_key = w.getaddressinfo(w.getnewaddress())["pubkey"]
        self.send(self.build([(1000, self.script(w_key, s_bls, FAR_LOCK))])[0])
        assert_equal(self.bls_of(w_key), s_bls[0])

        # A rightful registration in the last block below the height, for the reorg at the end.
        while n0.getblockcount() < AUTH_HEIGHT - 2:
            self.produce()
        self.edge = Key()
        self.edge_tx = self.build([(COIN, self.script(self.edge.pub, self.reg(self.edge)))])[0]
        self.edge_txid = self.send(self.edge_tx)
        assert_equal(n0.getblockcount(), AUTH_HEIGHT - 1)
        assert_equal(self.bls_of(self.edge.pub), self.reg(self.edge)[0])

        self.log.info("From the height: the capture is refused by the mempool and in a block")
        capture = self.build([(1000, self.script(late.pub, s_bls))])[0]
        self.refused(capture)
        self.force(capture, AUTH_ERROR)
        assert_equal(self.bls_of(late.pub), "")

        self.log.info("A signature by the wrong key is refused, in a block too")
        wrong = self.authorized(late, s_bls, value=1000, signer=stranger)
        self.refused(wrong)
        self.force(wrong, AUTH_ERROR)

        self.log.info("A stranger cannot replace a rightful key made before the height")
        self.refused(self.build([(1000, self.script(rightful.pub, s_bls))])[0])
        assert_equal(self.bls_of(rightful.pub), r_bls[0])
        self.produce()

        self.log.info("The hash is the one specified: a signature made outside the node is accepted")
        l_bls = self.reg(late)
        coin = self.next_coin()
        sig = sign_schnorr(late.k.get_bytes(), auth_hash(self.genesis, late.pub, l_bls[0], coin[0], coin[1]))
        self.send(self.build([(COIN, self.script(late.pub, l_bls)), (0, bytes(auth_script(0, sig)))], coin)[0])
        assert_equal(self.bls_of(late.pub), l_bls[0])

        self.log.info("Copies: another outpoint, another chain, a misplaced or doubled authorization")
        coin = self.next_coin()
        good = n0.getblsauthorization(controller.wif, self.reg(controller)[0], coin[0], coin[1], 0)
        c_bls = self.reg(controller)
        c_script = self.script(controller.pub, c_bls)
        self.refused(self.build([(COIN, c_script), (0, bytes.fromhex(good["script"]))])[0])  # another first input
        other_chain = sign_schnorr(controller.k.get_bytes(), auth_hash("11" * 32, controller.pub, c_bls[0], coin[0], coin[1]))
        self.refused(self.build([(COIN, c_script), (0, bytes(auth_script(0, other_chain)))], coin)[0])
        sig = bytes.fromhex(good["signature"])
        self.refused(self.build([(COIN, c_script), (0, bytes(auth_script(1, sig)))], coin)[0])
        self.refused(self.build([(COIN, c_script), (0, bytes(auth_script(0, sig))), (0, bytes(auth_script(0, sig)))], coin)[0])
        self.force(self.build([(COIN, c_script), (0, bytes.fromhex(good["script"]))])[0], AUTH_ERROR)
        self.coins.append(coin)

        # Replacing a key is what the old rules refuse: the other node stops following here.
        self.follows = False

        self.log.info("Recovery: the staker's own registration replaces the stranger's, locked or not")
        v_bls = self.reg(victim)
        first = self.authorized(victim, v_bls, value=1000)
        self.victim_first = (self.send(first), 1000, self.script(victim.pub, v_bls))
        assert_equal(self.bls_of(victim.pub), v_bls[0])
        lv_bls = self.reg(locked_victim)
        self.send(self.authorized(locked_victim, lv_bls, value=1000))
        assert_equal(self.bls_of(locked_victim.pub), lv_bls[0])
        assert_raises_rpc_error(-26, "bad-stake-bls-conflict", n0.sendrawtransaction,
                                self.two_keys_in_one(rightful, r_bls).serialize().hex())

        self.log.info("Rotation in one transaction; the old authorization cannot be copied back")
        old_coin = self.next_coin()
        old_auth = n0.getblsauthorization(pool.wif, self.reg(pool)[0], old_coin[0], old_coin[1], 0)
        p_old = self.reg(pool)
        old_tx = self.build([(COIN, self.script(pool.pub, p_old)), (0, bytes.fromhex(old_auth["script"]))], old_coin)[0]
        self.send(old_tx)
        p_new = self.reg(Key())
        self.send(self.authorized(pool, p_new))
        assert_equal(self.bls_of(pool.pub), p_new[0])
        self.refused(self.build([(1000, self.script(pool.pub, p_old)), (0, bytes.fromhex(old_auth["script"]))])[0])
        assert_equal(self.bls_of(pool.pub), p_new[0])

        self.log.info("A signed registration never mined stays valid until its first input is spent")
        late_bls = self.reg(Key())
        withheld = self.authorized(pool, late_bls, value=1000)
        current = self.reg(Key())
        self.send(self.authorized(pool, current))
        assert_equal(self.bls_of(pool.pub), current[0])
        self.send(withheld)
        assert_equal(self.bls_of(pool.pub), late_bls[0])
        self.send(self.authorized(pool, current))
        assert_equal(self.bls_of(pool.pub), current[0])
        p_new = current

        self.log.info("Spending the newest registering output by hand brings the older key back; only its staker can")
        v_own_script = self.script(victim.pub, v_bls)
        v_coin = self.next_coin()
        v_auth = n0.getblsauthorization(victim.wif, v_bls[0], v_coin[0], v_coin[1], 0)
        v_tx = self.build([(COIN, v_own_script), (0, bytes.fromhex(v_auth["script"]))], v_coin)[0]
        v_txid = self.send(v_tx)
        for _ in range(UNBONDING):
            self.produce()
        self.spend_stake(victim, v_txid, COIN, v_own_script)
        self.spend_stake(victim, self.victim_first[0], self.victim_first[1], self.victim_first[2])
        assert_equal(self.bls_of(victim.pub), s_bls[0])
        self.send(self.authorized(victim, v_bls, value=1000))
        assert_equal(self.bls_of(victim.pub), v_bls[0])

        self.log.info("Delegation: the controller cannot set the signer's key, nor the signer the controller's")
        self.refused(self.authorized(pool, c_bls, value=1000, signer=controller))
        self.refused(self.authorized(controller, p_new, value=1000, signer=pool))

        self.log.info("Reorg, restart and reindex keep the same registry")
        view = n0.getstakerinfo(True)
        tip = n0.getbestblockhash()
        n0.invalidateblock(n0.getblockhash(AUTH_HEIGHT + 2))
        n0.reconsiderblock(n0.getblockhash(AUTH_HEIGHT + 1))
        n0.reconsiderblock(tip)
        assert_equal(n0.getbestblockhash(), tip)
        assert_equal(n0.getstakerinfo(True), view)
        self.restart_node(0, extra_args=self.node_args(0))
        n0 = self.nodes[0]
        assert_equal(n0.getstakerinfo(True), view)
        self.restart_node(0, extra_args=self.node_args(0) + ["-reindex"])
        n0 = self.nodes[0]
        self.wait_until(lambda: n0.getblockcount() == self.nodes[0].getblockheader(tip)["height"] and n0.getbestblockhash() == tip, timeout=60)
        assert_equal(n0.getstakerinfo(True), view)

        self.wallet_checks(w_key, s_bls)
        self.reorg_across_the_height()

    def reorg_across_the_height(self):
        """A registration without an authorization, reorganized from below the height to above it."""
        n0 = self.nodes[0]
        self.log.info("Reorg: a registration from below the height cannot be mined again above it")
        n0.invalidateblock(n0.getblockhash(AUTH_HEIGHT - 1))
        assert_equal(self.bls_of(self.edge.pub), "")
        if self.edge_txid not in n0.getrawmempool():
            n0.sendrawtransaction(self.edge_tx.serialize().hex())
        n0.prioritisetransaction(txid=self.edge_txid, fee_delta=-10 * COIN)
        self.produce()
        assert_equal(n0.getblockcount(), AUTH_HEIGHT - 1)
        assert self.edge_txid not in n0.getblock(n0.getbestblockhash())["tx"]
        n0.prioritisetransaction(txid=self.edge_txid, fee_delta=20 * COIN)
        h = self.produce()
        assert_equal(n0.getblockcount(), AUTH_HEIGHT)
        assert self.edge_txid not in n0.getblock(h)["tx"]
        assert_equal(self.bls_of(self.edge.pub), "")
        self.log.info("Its staker registers again, with an authorization")
        edge_bls = self.reg(self.edge)
        self.send(self.authorized(self.edge, edge_bls))
        assert_equal(self.bls_of(self.edge.pub), edge_bls[0])

    def spend_stake(self, staker, txid, value, script):
        """The staker moves its stake output 0 to its unbonding output, by hand."""
        unbond = CScript([b"SEQUNBOND", OP_DROP, bytes.fromhex(staker.pub), OP_CHECKSIG])
        fee_coin = self.next_coin()
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(COutPoint(int(txid, 16), 0), nSequence=UNBONDING), CTxIn(COutPoint(int(fee_coin[0], 16), fee_coin[1]))]
        tx.vout = [CTxOut(value, unbond), CTxOut(fee_coin[2] - FEE, OP_TRUE), CTxOut(FEE)]
        sighash, err = PosRecordSignatureHash(CScript(script), tx, 0, SIGHASH_ALL, value)
        assert err is None
        tx.vin[0].scriptSig = CScript([staker.k.sign_ecdsa(sighash) + bytes([SIGHASH_ALL])])
        self.send(tx)

    def two_keys_in_one(self, staker, bls):
        """One block's worth of two different keys for one staker, in one transaction."""
        other = self.reg(Key())
        coin = self.next_coin()
        a = self.nodes[0].getblsauthorization(staker.wif, bls[0], coin[0], coin[1], 0)
        b = self.nodes[0].getblsauthorization(staker.wif, other[0], coin[0], coin[1], 1)
        return self.build([(COIN, self.script(staker.pub, bls)), (COIN, self.script(staker.pub, other)),
                           (0, bytes.fromhex(a["script"])), (0, bytes.fromhex(b["script"]))], coin)[0]

    def wallet_setup(self):
        n0 = self.nodes[0]
        n0.createwallet(wallet_name="w", descriptors=True)
        w = n0.get_wallet_rpc("w")
        addr = w.getnewaddress()
        spk = bytes.fromhex(w.getaddressinfo(addr)["scriptPubKey"])
        txid = n0.sendrawtransaction(self.build([(100 * COIN, spk)])[0].serialize().hex())
        self.produce()
        self.wait_until(lambda: any(u["txid"] == txid for u in w.listunspent()), timeout=15)
        return w

    def wallet_checks(self, w_key, s_bls):
        n0 = self.nodes[0]
        n0.loadwallet("w")
        w = n0.get_wallet_rpc("w")

        self.log.info("Wallet: a key it does not hold cannot be registered, and it says so")
        assert_raises_rpc_error(-4, "must be authorized by that key", w.registerstake, Key().pub, Decimal(1), None, None, s_bls[0], s_bls[1])

        self.log.info("Wallet: a refused stake is an error, and nothing is sent")
        bad_pop = self.reg(Key())[1]
        before = n0.getrawmempool()
        own = w.getaddressinfo(w.getnewaddress())["pubkey"]
        assert_raises_rpc_error(-4, "bad-stake-bls-pop", w.registerstake, own, Decimal(1), None, None, s_bls[0], bad_pop)
        assert_equal(n0.getrawmempool(), before)

        self.log.info("Wallet: registerstake takes back a seat a stranger holds")
        assert_equal(self.bls_of(w_key), s_bls[0])
        r = w.registerstake(w_key, Decimal(10))
        assert r["committee_ready"]
        assert r["txid"] in n0.getrawmempool()
        self.produce()
        assert_equal(self.bls_of(w_key), r["blspubkey"])

        self.log.info("Wallet: a withdrawal keeps the current key on its remainder")
        for _ in range(UNBONDING + 1):
            self.produce()
        d = w.withdrawstake(w_key, Decimal(4))
        assert_equal(Decimal(str(d["restaked"])), Decimal(6))
        self.log.info("Wallet: a fee bump of that withdrawal carries the authorization along")
        bumped = w.bumpwithdrawstakefee()
        assert bumped["txid"] != d["txid"]
        scripts = [o["scriptPubKey"]["hex"] for o in n0.getrawtransaction(bumped["txid"], True)["vout"]]
        assert any(x.startswith("6a0653455142" + "4c53") for x in scripts)
        self.produce()
        assert bumped["txid"] in n0.getblock(n0.getbestblockhash())["tx"]
        assert_equal(self.bls_of(w_key), r["blspubkey"])

        self.log.info("Wallet: withdrawing the last output with the current key would bring the stranger's back: refused")
        for _ in range(UNBONDING + 1):
            self.produce()
        assert_raises_rpc_error(-4, "older key would be in force again", w.withdrawstake, w_key)
        assert_equal(self.bls_of(w_key), r["blspubkey"])


if __name__ == '__main__':
    PosStakeBlsAuthTest().main()
