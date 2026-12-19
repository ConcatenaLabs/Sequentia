#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A staking output's BLS registration needs its staking key's authorization.

From -posstakeauthheight a registering output needs, in the same transaction,
    OP_RETURN <"SEQBLS"> <stake_vout> <expiry_height> <BIP340 signature by the staking key>
over a tagged hash of the genesis hash, the SHA256 of the registering output's whole
script, the transaction's first input and the expiry height, and a staker's newest
registering output decides its key.

Node 0 enforces the rule. Every refusal is asserted twice: by its mempool, and on a
certified block that carries the transaction anyway (test_framework.pos_forge). Node 1
stays on the old rules and shows that it follows until the first key replacement.

  * below the height a registration needs no statement;
  * from the height a registration without the staking key's statement is refused in
    the mempool and in a block, and so is one with a wrong key, a copied authorization,
    another chain, a misplaced or doubled authorization, or an output whose unbonding
    delay or lock differs from the one signed;
  * two keys for one staker in one block are refused, from one transaction or two;
  * a registration made before the height stays in force until its staker registers
    again;
  * a staker's registration with its statement replaces its earlier key, on a
    vesting-locked output too, and rotates its key in one transaction;
  * a statement is valid up to its expiry height and not past it, in the mempool and
    in a block; its expiry cannot be moved; one left waiting is evicted; one first
    broadcast past its expiry is refused after a later rotation;
  * two registrations by the staker, both inside their windows, can be mined in the
    other order after a reorganization, and the older key then returns: the one return
    the expiry does not close;
  * restart and reindex rebuild the same registry;
  * the wallet authorizes what it registers, reports a refusal, will not bring an older
    key back when it withdraws, and keeps each statement through a fee bump when two
    outputs share one script.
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
from test_framework.pos_forge import forged_block, restore
from test_framework.script import CScript, OP_CHECKSIG, OP_DROP, OP_RETURN, PosRecordSignatureHash, SIGHASH_ALL
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, pos_sign_after_share_lock

AUTH_HEIGHT = 30
UNBONDING = 5
FEE = 100_000
OP_TRUE = CScript([0x51])
VESTING_LOCK = 1_000_000  # a block height far above this test's chain
AUTH_ERROR = "bad-stake-bls-auth"
EXPIRED_ERROR = "bad-stake-bls-auth-expired"
# The committee's own stake, large beside the stakes under test, so that the keys
# this test holds keep the seats and every block can be certified.
COMMITTEE_STAKE = 1000 * COIN


class Key:
    def __init__(self):
        self.k = ECKey()
        self.k.generate(compressed=True)
        self.wif = byte_to_base58(self.k.get_bytes() + b'\x01', 239)
        self.pub = self.k.get_pubkey().get_bytes().hex()


def auth_hash(genesis_hex, stake_script, txid_hex, n, expiry):
    """The specification, written independently of the node: the registering
    output's whole script is what the staking key signs."""
    tag = hashlib.sha256(b"Sequentia/stake-bls-auth/v1").digest()
    msg = (bytes.fromhex(genesis_hex)[::-1] + hashlib.sha256(bytes(stake_script)).digest() +
           bytes.fromhex(txid_hex)[::-1] + struct.pack("<I", n) + struct.pack("<I", expiry))
    return hashlib.sha256(tag + tag + msg).digest()


def auth_script(stake_vout, expiry, sig):
    return CScript([OP_RETURN, b"SEQBLS", stake_vout, expiry, sig])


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
                    h = pos_sign_after_share_lock(node.generateposblock, leader, [w for w in wifs if w != leader])["hash"]
                    self.last_leader = leader
                    return h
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
        """A certified block carrying `tx`: the enforcing node must refuse it for `reason`."""
        self.force_all([tx], reason)

    def force_all(self, txs, reason):
        """A certified block carrying every one of `txs`, refused for `reason`."""
        n0 = self.nodes[0]
        base = self.produce()
        wifs = [s.wif for s in self.stakers]
        forged = forged_block(n0, base, [tx.serialize().hex() for tx in txs], self.last_leader, wifs)
        assert_equal(n0.submitblock(forged["hex"]), reason)
        assert n0.getbestblockhash() != forged["hash"]
        restore(n0, base, self.wait_until)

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

    def reg(self, key, staker=None):
        r = self.nodes[0].getblsregistration(key.wif, staker.pub if staker else key.pub)
        return r["blspubkey"], r["pop"]

    def script(self, staker_pub, bls=None, lock=None):
        n0 = self.nodes[0]
        if bls is None:
            return bytes.fromhex(n0.getstakescript(staker_pub, UNBONDING)["script"])
        return bytes.fromhex(n0.getstakescript(staker_pub, UNBONDING, None, bls[0], bls[1], lock)["script"])

    def statement(self, key, script, coin, stake_vout=0, expiry=None, genesis=None):
        """An authorization output for `script`, signed by `key` outside the node."""
        expiry = expiry if expiry is not None else self.nodes[0].getblockcount() + 20
        sig = sign_schnorr(key.k.get_bytes(), auth_hash(genesis or self.genesis, script, coin[0], coin[1], expiry))
        return bytes(auth_script(stake_vout, expiry, sig))

    def authorized(self, staker, bls, value=COIN, lock=None, signer=None, expiry=None):
        """A registering transaction: stake output 0, its authorization output 1."""
        coin = self.next_coin()
        script = self.script(staker.pub, bls, lock)
        tx, _ = self.build([(value, script), (0, self.statement(signer or staker, script, coin, expiry=expiry))], coin)
        return tx

    def send(self, tx):
        txid = self.nodes[0].sendrawtransaction(tx.serialize().hex())
        self.produce()
        return txid

    def bls_of(self, pub, node=0):
        return self.nodes[node].getstakerinfo(True).get(pub, {}).get("blspubkey", "")

    def refused(self, tx, reason=AUTH_ERROR):
        assert_raises_rpc_error(-26, reason, self.nodes[0].sendrawtransaction, tx.serialize().hex())
        self.force(tx, reason)

    def run_test(self):
        n0 = self.nodes[0]
        self.follows = True
        self.produce()
        genesis = n0.getblock(n0.getblockhash(0), 2)
        self.genesis = n0.getblockhash(0)
        first = next((tx["txid"], o["n"], int(o["value"] * COIN)) for tx in genesis["tx"] for o in tx["vout"]
                     if o["scriptPubKey"]["hex"] == "51" and o.get("value", 0) > 0)
        fan, _ = self.build([(150 * COIN, OP_TRUE)] * 60, first)
        fan_id = n0.sendrawtransaction(fan.serialize().hex())
        self.produce()
        self.coins = [(fan_id, i, 150 * COIN) for i in range(60)]

        alt_key = Key()
        s_bls = self.reg(alt_key)
        owner, locked_owner, own_key, late, pool, controller = (Key() for _ in range(6))
        owner_old, locked_old, w_old = self.reg(Key()), self.reg(Key()), self.reg(Key())

        self.log.info("Below the height a registration needs no statement: two stakers register an earlier key, one under a vesting lock")
        for v, old, lock in ((owner, owner_old, None), (locked_owner, locked_old, VESTING_LOCK)):
            self.send(self.build([(COIN, self.script(v.pub, old, lock))])[0])
            assert_equal(self.bls_of(v.pub), old[0])
        r_bls = self.reg(own_key)
        self.send(self.build([(COIN, self.script(own_key.pub, r_bls))])[0])
        assert_equal(self.bls_of(own_key.pub), r_bls[0])
        self.send(self.build([(COIN, self.script(late.pub))])[0])

        self.log.info("Wallet: it registers one of its keys below the height with an earlier key, under a vesting lock")
        w = self.wallet_setup()
        w_key = w.getaddressinfo(w.getnewaddress())["pubkey"]
        r = w.registerstake(w_key, Decimal(1), UNBONDING, None, w_old[0], w_old[1], VESTING_LOCK)
        assert_equal(r["script"], self.script(w_key, w_old, VESTING_LOCK).hex())
        self.produce()
        assert_equal(self.bls_of(w_key), w_old[0])

        # A registration by its staker in the last block below the height, for the reorg at the end.
        while n0.getblockcount() < AUTH_HEIGHT - 2:
            self.produce()
        self.edge = Key()
        self.edge_tx = self.build([(COIN, self.script(self.edge.pub, self.reg(self.edge)))])[0]
        self.edge_txid = self.send(self.edge_tx)
        assert_equal(n0.getblockcount(), AUTH_HEIGHT - 1)
        assert_equal(self.bls_of(self.edge.pub), self.reg(self.edge)[0])

        self.log.info("From the height: a registration without a statement is refused by the mempool and in a block")
        unsigned_reg = self.build([(1000, self.script(late.pub, s_bls))])[0]
        self.refused(unsigned_reg)
        assert_equal(self.bls_of(late.pub), "")

        self.log.info("An output that does not count as stake needs no statement, and registers nothing")
        short = Key()
        short_bls = self.reg(short)
        ops = list(CScript(self.script(short.pub, short_bls)))
        assert_equal(ops[0], UNBONDING)
        below = CScript([1] + ops[1:])
        self.send(self.build([(1000, bytes(below))])[0])
        assert_equal(self.bls_of(short.pub), "")

        self.log.info("A signature by the wrong key is refused, in a block too")
        wrong = self.authorized(late, s_bls, value=1000, signer=alt_key)
        self.refused(wrong)

        self.log.info("A statement by a key other than the staking key cannot replace a key made before the height")
        self.refused(self.build([(1000, self.script(own_key.pub, s_bls))])[0])
        assert_equal(self.bls_of(own_key.pub), r_bls[0])
        self.produce()

        self.log.info("The hash is the one specified: a signature made outside the node is accepted (and a node without the rule rejects the staker-bound PoP)")
        self.follows = False
        l_bls = self.reg(late)
        coin = self.next_coin()
        expiry = n0.getblockcount() + 10
        self.send(self.build([(COIN, self.script(late.pub, l_bls)), (0, self.statement(late, self.script(late.pub, l_bls), coin, expiry=expiry))], coin)[0])
        assert_equal(self.bls_of(late.pub), l_bls[0])
        assert_equal(self.nodes[1].submitblock(n0.getblock(n0.getbestblockhash(), 0)), "bad-stake-bls-pop")

        self.log.info("Copies: another outpoint, another chain, a misplaced or doubled authorization")
        coin = self.next_coin()
        c_bls = self.reg(controller)
        c_script = self.script(controller.pub, c_bls)
        good = n0.getblsauthorization(controller.wif, c_script.hex(), coin[0], coin[1], 0)
        self.refused(self.build([(COIN, c_script), (0, bytes.fromhex(good["script"]))])[0])  # another first input
        good_expiry = good["expiry_height"]
        other_chain = sign_schnorr(controller.k.get_bytes(), auth_hash("11" * 32, c_script, coin[0], coin[1], good_expiry))
        self.refused(self.build([(COIN, c_script), (0, bytes(auth_script(0, good_expiry, other_chain)))], coin)[0])
        sig = bytes.fromhex(good["signature"])
        self.refused(self.build([(COIN, c_script), (0, bytes(auth_script(1, good_expiry, sig)))], coin)[0])
        self.refused(self.build([(COIN, c_script), (0, bytes(auth_script(0, good_expiry, sig))),
                                 (0, bytes(auth_script(0, good_expiry, sig)))], coin)[0])
        self.log.info("The expiry is signed: a statement with a later one written in does not verify")
        self.refused(self.build([(COIN, c_script), (0, bytes(auth_script(0, good_expiry + 1, sig)))], coin)[0])
        self.log.info("The output script is signed: another unbonding delay or an added lock is refused")
        longer = self.script_with(controller.pub, c_bls, UNBONDING + 1)
        self.refused(self.build([(COIN, longer), (0, bytes.fromhex(good["script"]))], coin)[0])
        self.refused(self.build([(COIN, self.script(controller.pub, c_bls, VESTING_LOCK)), (0, bytes.fromhex(good["script"]))], coin)[0])
        self.log.info("The amount is the funder's to choose: the same statement on another amount is accepted by the mempool")
        assert_equal(n0.testmempoolaccept([self.build([(7 * COIN, c_script), (0, bytes.fromhex(good["script"]))], coin)[0].serialize().hex()])[0]["allowed"], True)
        self.coins.append(coin)

        self.expiry_checks(controller, c_bls, c_script)

        self.log.info("A staker's registration with its statement replaces its earlier key, on a vesting-locked output too")
        v_bls = self.reg(owner)
        first = self.authorized(owner, v_bls, value=1000)
        self.owner_first = (self.send(first), 1000, self.script(owner.pub, v_bls))
        assert_equal(self.bls_of(owner.pub), v_bls[0])
        lv_bls = self.reg(locked_owner)
        self.send(self.authorized(locked_owner, lv_bls, value=1000))
        assert_equal(self.bls_of(locked_owner.pub), lv_bls[0])
        self.log.info("Two keys for one staker in one transaction: refused in the mempool and in a block")
        own_bound_bls = self.reg(own_key)
        self.refused(self.two_keys_in_one(own_key, own_bound_bls), "bad-stake-bls-conflict")
        self.log.info("Two keys for one staker in one block, from two transactions each with its statement: refused in the block")
        self.force_all(self.two_keys_in_two(own_key, own_bound_bls), "bad-stake-bls-conflict")
        assert_equal(self.bls_of(own_key.pub), r_bls[0])

        self.log.info("Rotation in one transaction; the old authorization cannot be copied back")
        old_coin = self.next_coin()
        p_old = self.reg(pool)
        old_auth = n0.getblsauthorization(pool.wif, self.script(pool.pub, p_old).hex(), old_coin[0], old_coin[1], 0)
        old_tx = self.build([(COIN, self.script(pool.pub, p_old)), (0, bytes.fromhex(old_auth["script"]))], old_coin)[0]
        self.send(old_tx)
        p_new = self.reg(Key(), pool)
        self.send(self.authorized(pool, p_new))
        assert_equal(self.bls_of(pool.pub), p_new[0])
        self.refused(self.build([(1000, self.script(pool.pub, p_old)), (0, bytes.fromhex(old_auth["script"]))])[0])
        assert_equal(self.bls_of(pool.pub), p_new[0])

        self.log.info("A statement mined after a rotation decides inside its window, and is refused after it")
        late_bls = self.reg(Key(), pool)
        held_back = self.authorized(pool, late_bls, value=1000, expiry=n0.getblockcount() + 4)
        expired_too = self.authorized(pool, late_bls, value=1000, expiry=n0.getblockcount() + 2)
        current = self.reg(Key(), pool)
        self.send(self.authorized(pool, current))
        assert_equal(self.bls_of(pool.pub), current[0])
        self.send(held_back)
        assert_equal(self.bls_of(pool.pub), late_bls[0])
        self.send(self.authorized(pool, current))
        assert_equal(self.bls_of(pool.pub), current[0])
        self.refused(expired_too, EXPIRED_ERROR)
        assert_equal(self.bls_of(pool.pub), current[0])
        p_new = current

        self.log.info("Spending the newest registering output by hand puts the older key back in force; only its staker can spend it")
        v_own_script = self.script(owner.pub, v_bls)
        v_coin = self.next_coin()
        v_auth = n0.getblsauthorization(owner.wif, v_own_script.hex(), v_coin[0], v_coin[1], 0)
        v_tx = self.build([(COIN, v_own_script), (0, bytes.fromhex(v_auth["script"]))], v_coin)[0]
        v_txid = self.send(v_tx)
        for _ in range(UNBONDING):
            self.produce()
        self.spend_stake(owner, v_txid, COIN, v_own_script)
        self.spend_stake(owner, self.owner_first[0], self.owner_first[1], self.owner_first[2])
        assert_equal(self.bls_of(owner.pub), owner_old[0])
        self.send(self.authorized(owner, v_bls, value=1000))
        assert_equal(self.bls_of(owner.pub), v_bls[0])

        self.log.info("Delegation: the controller cannot set the signer's key, nor the signer the controller's")
        self.refused(self.authorized(pool, c_bls, value=1000, signer=controller))
        self.refused(self.authorized(controller, p_new, value=1000, signer=pool))

        self.uniqueness_and_frontrun_checks(s_bls)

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

        self.wallet_checks(w_key, w_old)
        self.earlier_keys = {owner.pub: owner_old[0], locked_owner.pub: locked_old[0], w_key: w_old[0]}
        self.older_mined_after_newer()
        self.reorg_across_the_height()

    def expiry_checks(self, staker, bls, script):
        n0 = self.nodes[0]
        self.log.info("Expiry: a statement is valid in the block at its height and refused one past it")
        coin = self.next_coin()
        tip = n0.getblockcount()
        self.refused(self.build([(COIN, script), (0, self.statement(staker, script, coin, expiry=tip))], coin)[0], EXPIRED_ERROR)
        assert_raises_rpc_error(-8, "not above the current height", n0.getblsauthorization, staker.wif, script.hex(), coin[0], coin[1], 0, n0.getblockcount())
        assert_raises_rpc_error(-8, "at most 10080", n0.getblsauthorization, staker.wif, script.hex(), coin[0], coin[1], 0, n0.getblockcount() + 10081)
        assert_raises_rpc_error(-8, "not the one the staking script names", n0.getblsauthorization, Key().wif, script.hex(), coin[0], coin[1], 0)
        assert_raises_rpc_error(-8, "registers a BLS key", n0.getblsauthorization, staker.wif, self.script(staker.pub).hex(), coin[0], coin[1], 0)

        self.log.info("Expiry: consensus sets no ceiling; a statement signed by hand for the furthest height is mined")
        coin = self.next_coin()
        far = self.build([(1000, script), (0, self.statement(staker, script, coin, expiry=0x7fffffff))], coin)[0]
        far_id = self.send(far)
        assert far_id in n0.getblock(n0.getbestblockhash())["tx"]

        coin = self.next_coin()
        edge = n0.getblockcount() + 1
        self.send(self.build([(1000, script), (0, self.statement(staker, script, coin, expiry=edge))], coin)[0])
        assert_equal(n0.getblockcount(), edge)
        assert_equal(self.bls_of(staker.pub), bls[0])

        self.log.info("Expiry: a registration left waiting past it leaves the mempool, and the next block is built")
        waiting = self.authorized(staker, bls, value=1000, expiry=n0.getblockcount() + 2)
        txid = n0.sendrawtransaction(waiting.serialize().hex())
        n0.prioritisetransaction(txid=txid, fee_delta=-10**9)
        self.produce()
        assert txid in n0.getrawmempool()
        self.produce()
        assert txid not in n0.getrawmempool()
        h = self.produce()
        assert txid not in n0.getblock(h)["tx"]

        self.log.info("Expiry: a reorganization that moves a registration past it loses that registration")
        moved = self.authorized(staker, bls, value=1000, expiry=n0.getblockcount() + 1)
        moved_id = self.send(moved)
        reorged = n0.getbestblockhash()
        n0.invalidateblock(reorged)
        assert moved_id in n0.getrawmempool()
        n0.prioritisetransaction(txid=moved_id, fee_delta=-10**9)
        self.produce_on(n0)      # the same height, without it
        assert moved_id not in n0.getrawmempool()
        assert_raises_rpc_error(-26, EXPIRED_ERROR, n0.sendrawtransaction, moved.serialize().hex())
        n0.prioritisetransaction(txid=moved_id, fee_delta=10**9)
        if self.follows:
            n1 = self.nodes[1]
            n1.invalidateblock(reorged)
            n1.submitblock(n0.getblock(n0.getbestblockhash(), 0))
            assert_equal(n1.getbestblockhash(), n0.getbestblockhash())

    def older_mined_after_newer(self):
        """The one return the expiry leaves open, shown rather than asserted away."""
        n0 = self.nodes[0]
        self.log.info("Two of the staker's own registrations, in their windows, mined in the other order")
        staker = Key()
        old_key, new_key = self.reg(Key(), staker), self.reg(Key(), staker)
        expiry = n0.getblockcount() + 20
        first = self.authorized(staker, old_key, expiry=expiry)
        second = self.authorized(staker, new_key, expiry=expiry)
        fork = n0.getblockcount() + 1
        first_id = self.send(first)
        second_id = self.send(second)
        assert_equal(self.bls_of(staker.pub), new_key[0])
        n0.invalidateblock(n0.getblockhash(fork))
        assert first_id in n0.getrawmempool() and second_id in n0.getrawmempool()
        n0.prioritisetransaction(txid=first_id, fee_delta=-10**9)
        h = self.produce_on(n0)
        assert second_id in n0.getblock(h)["tx"] and first_id not in n0.getblock(h)["tx"]
        n0.prioritisetransaction(txid=first_id, fee_delta=2 * 10**9)
        h = self.produce_on(n0)
        assert first_id in n0.getblock(h)["tx"]
        assert_equal(self.bls_of(staker.pub), old_key[0])

    def reorg_across_the_height(self):
        """A registration without an authorization, reorganized from below the height to above it."""
        n0 = self.nodes[0]
        self.log.info("Reorg: a registration from below the height cannot be mined again above it")
        n0.invalidateblock(n0.getblockhash(AUTH_HEIGHT - 1))
        assert_equal(self.bls_of(self.edge.pub), "")
        self.log.info("Back below the height, a staker whose newer registration was disconnected has its remaining key, running or restarted")
        assert_equal({p: self.bls_of(p) for p in self.earlier_keys}, self.earlier_keys)
        self.restart_node(0, extra_args=self.node_args(0))
        n0 = self.nodes[0]
        assert_equal({p: self.bls_of(p) for p in self.earlier_keys}, self.earlier_keys)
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
        tx = self.build_spend_stake(staker, txid, value, script)
        self.send(tx)

    def build_spend_stake(self, staker, txid, value, script):
        unbond = CScript([b"SEQUNBOND", OP_DROP, bytes.fromhex(staker.pub), OP_CHECKSIG])
        fee_coin = self.next_coin()
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(COutPoint(int(txid, 16), 0), nSequence=UNBONDING), CTxIn(COutPoint(int(fee_coin[0], 16), fee_coin[1]))]
        tx.vout = [CTxOut(value, unbond), CTxOut(fee_coin[2] - FEE, OP_TRUE), CTxOut(FEE)]
        sighash, err = PosRecordSignatureHash(CScript(script), tx, 0, SIGHASH_ALL, value)
        assert err is None
        tx.vin[0].scriptSig = CScript([staker.k.sign_ecdsa(sighash) + bytes([SIGHASH_ALL])])
        return tx

    def uniqueness_and_frontrun_checks(self, pre_activation_unbound_bls):
        """Anti-squatting staker-bound PoP and complete-UTXO-lifecycle BLS key uniqueness."""
        self.log.info("Front-running: copying another staker's (blspubkey, pop) or an unbound PoP is refused with bad-stake-bls-pop")
        victim, squatter = Key(), Key()
        hot_bls_key = Key()
        victim_bls = self.reg(hot_bls_key, victim)
        # Squatter signs a valid SEQBLS statement with squatter's own ECDSA key over victim's (blspubkey, pop).
        self.refused(self.authorized(squatter, victim_bls, value=1000), "bad-stake-bls-pop")
        # Replaying an unbound pre-activation PoP under a valid SEQBLS statement is also refused.
        self.refused(self.authorized(squatter, pre_activation_unbound_bls, value=1000), "bad-stake-bls-pop")

        self.log.info("Lifecycle uniqueness: rotated key stays reserved until its older registering UTXO is spent")
        k1_script = self.script(victim.pub, victim_bls)
        k1_tx = self.authorized(victim, victim_bls, value=COIN)
        k1_txid = self.send(k1_tx)
        assert_equal(self.bls_of(victim.pub), victim_bls[0])

        # Another staker holding hot_bls_key (able to produce a valid PoP bound to itself) cannot register K1 while victim holds it.
        adopter = Key()
        adopter_k1 = self.reg(hot_bls_key, adopter)
        assert_equal(adopter_k1[0], victim_bls[0])
        self.refused(self.authorized(adopter, adopter_k1, value=COIN), "bad-stake-bls-duplicate")

        # Victim rotates to K2 while keeping the K1 output unspent: K1 MUST remain reserved to victim!
        victim_k2 = self.reg(Key(), victim)
        self.send(self.authorized(victim, victim_k2, value=COIN))
        assert_equal(self.bls_of(victim.pub), victim_k2[0])
        self.refused(self.authorized(adopter, adopter_k1, value=COIN), "bad-stake-bls-duplicate")

        # Mature victim's older K1 output; spending K1 and registering K1 for adopter in the SAME block is still refused
        # against the block's parent registry state, then once K1's spend confirms, adopter can register K1 cleanly.
        for _ in range(UNBONDING):
            self.produce()
        spend_k1_tx = self.build_spend_stake(victim, k1_txid, COIN, k1_script)
        adopter_reg_tx = self.authorized(adopter, adopter_k1, value=COIN)
        self.force_all([spend_k1_tx, adopter_reg_tx], "bad-stake-bls-duplicate")

        self.send(spend_k1_tx)
        assert_equal(self.bls_of(victim.pub), victim_k2[0])
        self.send(adopter_reg_tx)
        assert_equal(self.bls_of(adopter.pub), victim_bls[0])
        assert_equal(self.bls_of(victim.pub), victim_k2[0])

    def two_keys_in_one(self, staker, bls):
        """One block's worth of two different keys for one staker, in one transaction."""
        other = self.reg(Key(), staker)
        coin = self.next_coin()
        first, second = self.script(staker.pub, bls), self.script(staker.pub, other)
        return self.build([(COIN, first), (COIN, second), (0, self.statement(staker, first, coin, 0)),
                           (0, self.statement(staker, second, coin, 1))], coin)[0]

    def two_keys_in_two(self, staker, bls):
        """Two different keys for one staker, each in a transaction of its own and with its own statement."""
        other = self.reg(Key(), staker)
        return self.authorized(staker, bls), self.authorized(staker, other)

    def script_with(self, staker_pub, bls, csv):
        return bytes.fromhex(self.nodes[0].getstakescript(staker_pub, csv, None, bls[0], bls[1])["script"])

    def carried_bytes(self, txid):
        """What each statement signed: its expiry and signature, without the output index."""
        scripts = [o["scriptPubKey"]["hex"] for o in self.nodes[0].getrawtransaction(txid, True)["vout"]]
        return sorted(repr(list(CScript(bytes.fromhex(h)))[3:]) for h in scripts if h.startswith("6a06" + b"SEQBLS".hex()))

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

    def wallet_checks(self, w_key, w_old):
        n0 = self.nodes[0]
        n0.loadwallet("w")
        w = n0.get_wallet_rpc("w")

        self.log.info("Wallet: a key it does not hold cannot be registered, and it says so")
        assert_raises_rpc_error(-4, "must be authorized by that key", w.registerstake, Key().pub, Decimal(1), None, None, w_old[0], w_old[1])

        self.log.info("Wallet: a refused stake is an error, and nothing is sent")
        bad_pop = self.reg(Key())[1]
        before = n0.getrawmempool()
        own = w.getaddressinfo(w.getnewaddress())["pubkey"]
        assert_raises_rpc_error(-4, "bad-stake-bls-pop", w.registerstake, own, Decimal(1), None, None, w_old[0], bad_pop)
        assert_equal(n0.getrawmempool(), before)

        self.log.info("Wallet: registerstake replaces the earlier key with the one the wallet derives")
        assert_equal(self.bls_of(w_key), w_old[0])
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
        signed_before = self.carried_bytes(d["txid"])
        assert_equal(len(signed_before), 1)
        bumped = w.bumpwithdrawstakefee()
        assert bumped["txid"] != d["txid"]
        assert_equal(self.carried_bytes(bumped["txid"]), signed_before)
        self.produce()
        assert bumped["txid"] in n0.getblock(n0.getbestblockhash())["tx"]
        assert_equal(self.bls_of(w_key), r["blspubkey"])

        self.log.info("Wallet: withdrawing the last output with the current key would put the older key back in force: refused")
        for _ in range(UNBONDING + 1):
            self.produce()
        assert_raises_rpc_error(-4, "older key would be in force again", w.withdrawstake, w_key)
        assert_equal(self.bls_of(w_key), r["blspubkey"])

        self.log.info("Wallet: a fee bump carries each statement when two outputs share one script")
        twin = Key()
        twin_bls = self.reg(twin)
        coin = max(w.listunspent(), key=lambda u: u["amount"])
        script = self.script(twin.pub, twin_bls)
        statements = [n0.getblsauthorization(twin.wif, script.hex(), coin["txid"], coin["vout"], i)["script"] for i in (0, 1)]
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(COutPoint(int(coin["txid"], 16), coin["vout"]), nSequence=0xfffffffd)]
        tx.vout = [CTxOut(COIN, script), CTxOut(COIN, script),
                   CTxOut(0, bytes.fromhex(statements[0])), CTxOut(0, bytes.fromhex(statements[1]))]
        funded = w.fundrawtransaction(tx.serialize().hex(), {
            "replaceable": True, "changePosition": 4, "fee_asset": n0.getsidechaininfo()["pegged_asset"]})
        first = n0.sendrawtransaction(w.signrawtransactionwithwallet(funded["hex"])["hex"])
        signed_before = self.carried_bytes(first)
        assert_equal(len(signed_before), 2)
        for _ in range(3):
            first = w.bumpfee(first)["txid"]
            assert first in n0.getrawmempool()
            assert_equal(self.carried_bytes(first), signed_before)
        self.produce()
        assert first in n0.getblock(n0.getbestblockhash())["tx"]
        assert_equal(self.bls_of(twin.pub), twin_bls[0])
        assert_equal(n0.getstakerinfo(True)[twin.pub]["weight"], 2 * COIN)

        self.log.info("Wallet: a fee bump is one transaction, so it is sent even in its statement's last blocks")
        d = w.withdrawstake(w_key, Decimal(2))
        auth = [o["scriptPubKey"]["asm"].split() for o in n0.decoderawtransaction(n0.getrawtransaction(d["txid"]))["vout"]
                if o["scriptPubKey"]["asm"].startswith("OP_RETURN")]
        assert_equal(len(auth), 1)
        expiry = int(auth[0][3])                     # OP_RETURN SEQBLS <stake output> <expiry> <signature>
        # The withdrawal waits in the mempool, kept out of blocks, until two blocks
        # are left of the statement it carries, and the bump with it.
        n0.prioritisetransaction(d["txid"], 0, -COIN)
        while n0.getblockcount() < expiry - 2:
            self.produce()
        assert d["txid"] in n0.getrawmempool()
        built = w.buildonly("bumpwithdrawstakefee", [])
        assert_equal(len(built["transactions"]), 1)
        carried = [o["scriptPubKey"]["asm"].split() for o in n0.decoderawtransaction(built["transactions"][0]["hex"])["vout"]
                   if o["scriptPubKey"]["asm"].startswith("OP_RETURN")]
        assert_equal([int(a[3]) for a in carried], [expiry])      # the same statement, two blocks from its end
        sent = w.sendbuilt([t["hex"] for t in built["transactions"]])["sent"]
        assert_equal(sent, [built["transactions"][0]["txid"]])
        assert d["txid"] not in n0.getrawmempool()
        self.produce()
        assert sent[0] in n0.getblock(n0.getbestblockhash())["tx"]


if __name__ == '__main__':
    PosStakeBlsAuthTest().main()
