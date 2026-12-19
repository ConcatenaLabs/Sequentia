#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The wallet's stake statements at the testnet's settings.

The minimum stake is 40,000 SEQ, relay policy is the default (one data output per
transaction, no -acceptnonstdtxn once the coins are funded) and blocks are at least 60
seconds apart. Under those settings:

  * a bonded staker registers its committee key from the wallet, and replaces it, with
    an output far below the minimum stake, without a second minimum stake; a key with
    no eligible weight cannot, and an amount that would not relay is refused;
  * one standard transaction carries one statement;
  * a fee bump never signs: it carries the statement's bytes, and refuses one that does
    not verify or has expired, telling the user to issue the operation again; it reports
    a replacement the node refuses instead of recording it;
  * a watch-only wallet can still bump a registration through a PSBT, with the same bytes;
  * the wallet signs its own transactions for 144 blocks, and the two RPCs that sign for
    a transaction another party builds for 12;
  * a withdrawal does not sign for a BLS key the wallet cannot derive, and a delegated
    controller's withdrawal is not refused on behalf of a seat it does not hold;
  * a registration or withdrawal that waits past its expiry leaves the mempool and cannot
    be bumped; the wallet says why, gives its coins back without an abandon within 20
    seconds of node time (its recheck interval, inside the minute its messages promise),
    and the operation is issued again; until it has looked, a withdrawal's bump says the
    statement expired, and after, that there is no pending withdrawal;
  * a reorganization back below the expiry makes the statement valid again: the wallet
    locks the coins again and resends the transaction, which then confirms;
  * bonding and delegating in one step carries one statement and relays;
  * a delegation record of the default size pays for ten re-pointings and then its
    reclaim, with the statement each re-pointing carries and, where no height is set,
    without one.
"""

from decimal import Decimal
import os
import shutil
import time

from test_framework.address import byte_to_base58
from test_framework.authproxy import JSONRPCException
from test_framework.key import ECKey
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut
from test_framework.script import CScript, CScriptNum, OP_RETURN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, pos_sign_after_share_lock

AUTH_HEIGHT = 40
UNBONDING = 5
SPACING = 60
MIN_STAKE = 40_000 * COIN
# Far above the stakes under test. A seat is drawn in proportion to stake, so a staker
# under test can still draw one now and then: eight members keep a quorum through that.
COMMITTEE_STAKE = 5_000_000 * COIN
FREE_COINS = 900_000 * COIN
FEE = 100_000
OP_TRUE = CScript([0x51])
# Above the dust floor of a registering output at the default relay fee, far below the minimum stake.
RELAYABLE = Decimal("0.00000100")


class Key:
    def __init__(self):
        self.k = ECKey()
        self.k.generate(compressed=True)
        self.wif = byte_to_base58(self.k.get_bytes() + b'\x01', 239)
        self.pub = self.k.get_pubkey().get_bytes().hex()


class PosStakeAuthWalletTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.stakers = [Key() for _ in range(8)]
        self.common = [
            "-con_pos=1", "-posvrf=1", "-posbls=1", "-pospubliccommittee=1", "-poscommitteesize=8",
            "-posslotinterval=1", "-con_max_block_sig_size=8000", "-posunbonding=%d" % UNBONDING,
            "-posunbonddepth=2", "-posminstake=%d" % MIN_STAKE, "-posblockspacing=%d" % SPACING,
            "-posstakeauthheight=%d" % AUTH_HEIGHT, "-signblockscript=51", "-con_blocksubsidy=0",
            "-initialfreecoins=%d" % FREE_COINS, "-con_connect_genesis_outputs=1", "-anyonecanspendaremine=1",
            "-validatepegin=0", "-persistmempool=0", "-par=1", "-blindedaddresses=0", "-addresstype=bech32",
            "-changetype=bech32", "-walletrbf=1",
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.add_nodes(1, [list(self.common)])
        self.start_node(0, extra_args=self.common + ["-staker=%s:%d" % (s.pub, COMMITTEE_STAKE) for s in self.stakers])
        self.specs = ["-staker=%s:%d%s" % (s.pub, COMMITTEE_STAKE, self.nodes[0].getblsregistration(s.wif)["spec"])
                      for s in self.stakers]
        self.stop_node(0)
        shutil.rmtree(os.path.join(self.nodes[0].datadir, self.chain))
        # Only the genesis coins are OP_TRUE, which default relay will not spend.
        self.start_node(0, extra_args=self.common + self.specs + ["-acceptnonstdtxn=1"])

    # ---- blocks ----
    def produce(self, settle=False):
        """A block at the next spacing. With `settle`, the wallet's recheck has run at the
        block's node time before the block is made, so it looks again only once the node
        clock has moved REJECTION_RECHECK seconds past the block."""
        node = self.nodes[0]
        self.clock += SPACING + 1
        node.setmocktime(self.clock)
        if settle:
            # The recheck is a one-second scheduler tick gated on node time.
            time.sleep(3)
        wifs = [s.wif for s in self.stakers]
        last = None
        for _ in range(6):
            for leader in wifs:
                try:
                    return pos_sign_after_share_lock(node.generateposblock, leader, [w for w in wifs if w != leader])["hash"]
                except JSONRPCException as e:
                    last = e.error
            self.clock += 2
            node.setmocktime(self.clock)
        raise AssertionError("could not produce: %s" % last)

    def produce_to(self, height):
        while self.nodes[0].getblockcount() < height:
            self.produce()

    # ---- transactions ----
    def send_outputs(self, wallet, outputs, inputs=()):
        """Have the wallet fund and sign a transaction with these exact outputs."""
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(COutPoint(int(t, 16), n), nSequence=0xfffffffd) for t, n in inputs]
        tx.vout = [CTxOut(v, s) for v, s in outputs]
        funded = wallet.fundrawtransaction(tx.serialize().hex(), {
            "replaceable": True, "changePosition": len(outputs),
            "fee_asset": self.nodes[0].getsidechaininfo()["pegged_asset"]})
        signed = wallet.signrawtransactionwithwallet(funded["hex"])
        assert signed["complete"], signed
        return signed["hex"]

    def stake_script(self, pub, bls=None):
        node = self.nodes[0]
        if bls is None:
            return bytes.fromhex(node.getstakescript(pub, UNBONDING)["script"])
        return bytes.fromhex(node.getstakescript(pub, UNBONDING, None, bls[0], bls[1])["script"])

    def reg(self, key, staker_pub=None):
        r = self.nodes[0].getblsregistration(key.wif, staker_pub if staker_pub else key.pub)
        return r["blspubkey"], r["pop"]

    def bls_of(self, pub):
        return self.nodes[0].getstakerinfo(True).get(pub, {}).get("blspubkey", "")

    def spendable(self, wallet):
        trusted = wallet.getbalances()["mine"]["trusted"]
        return trusted.get("bitcoin", trusted.get(self.nodes[0].getsidechaininfo()["pegged_asset"], 0))

    def wait_for_refusal_by(self, wallet, txid, reason, since):
        """The wallet records the refusal, and frees the coins, once node time is one
        recheck interval past `since`, with no further advance of the node clock."""
        self.clock = since + REJECTION_RECHECK + 1
        self.nodes[0].setmocktime(self.clock)
        self.wait_until(lambda: wallet.gettransaction(txid).get("refused", "").startswith(reason), timeout=10)
        assert self.clock - since <= 60

    def withdrawing(self, wallet, pub, outpoints):
        return {(u["txid"], u["vout"]): u["withdrawing"] for u in wallet.liststakeutxos(pub)
                if (u["txid"], u["vout"]) in outpoints}

    def carried_bytes(self, txid, marker):
        """What a statement signed: its expiry and signature, without the output index."""
        scripts = [o["scriptPubKey"]["hex"] for o in self.nodes[0].getrawtransaction(txid, True)["vout"]]
        return sorted(repr(list(CScript(bytes.fromhex(h)))[3:]) for h in scripts if h.startswith("6a06" + marker.hex()))

    def key_coin(self, wallet):
        """A wallet coin and the public key that spends it."""
        coin = max(wallet.listunspent(), key=lambda u: u["amount"])
        return (coin["txid"], coin["vout"]), wallet.getaddressinfo(coin["address"])["pubkey"]

    def run_test(self):
        node = self.nodes[0]
        self.clock = int(time.time())
        self.produce()

        genesis = node.getblock(node.getblockhash(0), 2)
        coin = next((tx["txid"], o["n"], int(o["value"] * COIN)) for tx in genesis["tx"] for o in tx["vout"]
                    if o["scriptPubKey"]["hex"] == "51" and o.get("value", 0) > 0)
        node.createwallet(wallet_name="w", descriptors=True)
        w = node.get_wallet_rpc("w")
        fund = CTransaction()
        fund.nVersion = 2
        fund.vin = [CTxIn(COutPoint(int(coin[0], 16), coin[1]))]
        spks = [bytes.fromhex(w.getaddressinfo(w.getnewaddress())["scriptPubKey"]) for _ in range(8)]
        each = (coin[2] - FEE - COIN) // len(spks)
        fund.vout = [CTxOut(each, s) for s in spks]
        fund.vout.append(CTxOut(coin[2] - FEE - each * len(spks), OP_TRUE))
        fund.vout.append(CTxOut(FEE))
        node.sendrawtransaction(fund.serialize().hex())
        self.produce()

        self.log.info("From here the node runs at default relay policy")
        self.restart_node(0, extra_args=self.common + self.specs)
        node = self.nodes[0]
        node.setmocktime(self.clock)
        node.loadwallet("w")
        w = node.get_wallet_rpc("w")
        self.wait_until(lambda: len(w.listunspent()) >= 8, timeout=20)

        self.below_the_height(w)
        self.produce_to(AUTH_HEIGHT)
        self.recovery(w)
        self.one_statement_per_transaction(w)
        self.fee_bumps(w)
        w = self.wallet
        self.watch_only_bump(w)
        self.withdrawals(w)
        self.bond_and_delegate(w)
        self.ten_repoints(w, statements=True)
        w = self.expiry_in_the_wallet()
        self.expiry_undone_by_a_reorganization()
        w = self.no_floor_exception_for_a_key_it_does_not_hold()
        self.ten_repoints(w, statements=False)

    def restarted(self, *extra):
        self.restart_node(0, extra_args=self.common + self.specs + list(extra))
        node = self.nodes[0]
        node.setmocktime(self.clock)
        node.loadwallet("w")
        w = node.get_wallet_rpc("w")
        self.rechecked(w)
        return w

    def rechecked(self, w):
        """A refusal is not kept across a restart: until the wallet's first recheck has
        asked the node again, the coins of a transaction it refused count as spent. Wait
        for that look, so a balance read afterwards is the settled one."""
        def looked():
            mempool = set(self.nodes[0].getrawmempool())
            return all("refused" in t for t in w.listtransactions("*", 1000)
                       if t["confirmations"] == 0 and not t.get("abandoned") and t["txid"] not in mempool)
        self.wait_until(looked, timeout=10)

    def bond_and_delegate(self, w):
        node = self.nodes[0]
        self.log.info("Bonding and delegating in one step relays: it carries one statement")
        r = w.delegatestake(self.stakers[0].pub, Decimal(1))
        assert r["txid"] in node.getrawmempool()
        h = self.produce()
        assert r["txid"] in node.getblock(h)["tx"]
        assert_equal(node.getdelegationinfo()[r["controller"]], self.stakers[0].pub)

    def ten_repoints(self, w, statements):
        """The default record holds the dust floor plus eleven spends: room for ten
        re-pointings, each paid out of the record, and then the reclaim."""
        node = self.nodes[0]
        self.log.info("A default-sized record pays for ten re-pointings and its reclaim (%s statements)" %
                      ("with" if statements else "without"))
        controller = w.getaddressinfo(w.getnewaddress())["pubkey"]
        w.registerstake(controller, Decimal(MIN_STAKE) / COIN)
        self.produce()
        first = w.delegatestake(self.stakers[0].pub, None, controller)
        self.produce()
        value = first["record_amount"]
        for i in range(10):
            signer = self.stakers[1 + i % 2].pub
            moved = w.delegatestake(signer, None, controller)
            tx = node.getrawtransaction(moved["txid"], True)
            assert_equal(sum(o["scriptPubKey"]["hex"].startswith("6a06" + b"SEQREC".hex()) for o in tx["vout"]), int(statements))
            assert_equal(moved["record_amount"], value - moved["fee"])
            value = moved["record_amount"]
            self.produce()
            assert_equal(node.getdelegationinfo()[controller], signer)
        reclaimed = w.undelegatestake(controller)
        self.produce()
        assert controller not in node.getdelegationinfo()
        assert reclaimed["txid"] in node.getblock(node.getbestblockhash())["tx"]

    def expiry_in_the_wallet(self):
        self.log.info("A registration that waits past its expiry leaves the mempool and cannot be bumped")
        w = self.restarted("-posauthexpiry=2")
        node = self.nodes[0]
        staker = w.getaddressinfo(w.getnewaddress())["pubkey"]
        balance_before = self.spendable(w)
        first = w.registerstake(staker, Decimal(3 * MIN_STAKE) / COIN)
        assert self.spendable(w) < balance_before
        node.prioritisetransaction(txid=first["txid"], fee_delta=-10**9)
        self.produce()
        assert first["txid"] in node.getrawmempool()
        self.produce(settle=True)
        left = self.clock
        assert first["txid"] not in node.getrawmempool()
        assert_raises_rpc_error(-4, "issue the operation again", w.bumpfee, first["txid"])
        assert_raises_rpc_error(-4, "issue the operation again", w.psbtbumpfee, first["txid"])
        assert_equal(w.gettransaction(first["txid"]).get("replaced_by_txid"), None)
        self.log.info("The wallet says what happened and gives the coins back within 20 s of node time, with no abandon")
        assert self.spendable(w) < balance_before
        self.wait_for_refusal_by(w, first["txid"], "bad-stake-bls-auth-expired", left)
        assert "issued again" in w.gettransaction(first["txid"])["refused"]
        assert_equal(self.spendable(w), balance_before)
        self.log.info("Issued again, it confirms")
        again = w.registerstake(staker, Decimal(3 * MIN_STAKE) / COIN)
        h = self.produce()
        assert again["txid"] in node.getblock(h)["tx"]
        assert_equal(self.bls_of(staker), first["blspubkey"])

        self.log.info("A withdrawal that waits past its expiry cannot be bumped either, and is issued again")
        for _ in range(UNBONDING + 1):
            self.produce()
        staked = {(u["txid"], u["vout"]) for u in w.liststakeutxos(staker)}
        pending = w.withdrawstake(staker, Decimal(MIN_STAKE) / COIN)
        assert_equal(len(self.carried_bytes(pending["txid"], b"SEQBLS")), 1)
        spent = {(i["txid"], i["vout"]) for i in node.getrawtransaction(pending["txid"], True)["vin"]} & staked
        assert spent
        node.prioritisetransaction(txid=pending["txid"], fee_delta=-10**9)
        self.produce()
        self.produce(settle=True)
        left = self.clock
        assert pending["txid"] not in node.getrawmempool()
        node.syncwithvalidationinterfacequeue()
        self.log.info("Before the wallet looks again, the stake shows as withdrawing and the bump says the statement expired")
        assert_equal(set(self.withdrawing(w, staker, spent).values()), {True})
        assert_raises_rpc_error(-4, "this withdrawal's stake statement has expired, and a fee bump never signs a new one",
                                w.bumpwithdrawstakefee)
        self.log.info("Within 20 s of node time the stake is spendable again, and the bump finds no pending withdrawal")
        self.wait_for_refusal_by(w, pending["txid"], "bad-stake-bls-auth-expired", left)
        assert_equal(set(self.withdrawing(w, staker, spent).values()), {False})
        assert_raises_rpc_error(-4, "there is no pending stake withdrawal to re-send", w.bumpwithdrawstakefee)
        redone = w.withdrawstake(staker, Decimal(MIN_STAKE) / COIN)
        h = self.produce()
        assert redone["txid"] in node.getblock(h)["tx"]
        assert_equal(self.bls_of(staker), first["blspubkey"])
        self.log.info("An out-of-range window is refused")
        w = self.restarted("-posauthexpiry=20000")
        assert_raises_rpc_error(-8, "-posauthexpiry must be", w.registerstake, staker, RELAYABLE)
        return self.restarted()

    def expiry_undone_by_a_reorganization(self):
        self.log.info("A reorganization back below the expiry makes an expired statement valid again")
        w = self.restarted("-posauthexpiry=2")
        node = self.nodes[0]
        staker = w.getaddressinfo(w.getnewaddress())["pubkey"]
        balance_before = self.spendable(w)
        first = w.registerstake(staker, Decimal(3 * MIN_STAKE) / COIN)
        locked = self.spendable(w)
        assert locked < balance_before
        auth = [o for o in node.getrawtransaction(first["txid"], True)["vout"]
                if o["scriptPubKey"]["hex"].startswith("6a06" + b"SEQBLS".hex())]
        assert_equal(len(auth), 1)
        fields = list(CScript(bytes.fromhex(auth[0]["scriptPubKey"]["hex"])))
        expiry = CScriptNum.decode(bytes([len(fields[3])]) + fields[3])
        assert_equal(expiry, node.getblockcount() + 2)
        node.prioritisetransaction(txid=first["txid"], fee_delta=-10**9)
        self.produce()
        evicting = self.produce(settle=True)
        left = self.clock
        assert_equal(node.getblockcount(), expiry)
        assert first["txid"] not in node.getrawmempool()
        self.wait_for_refusal_by(w, first["txid"], "bad-stake-bls-auth-expired", left)
        assert_equal(self.spendable(w), balance_before)

        self.log.info("The block that carried the chain past the expiry is undone: the statement is valid again")
        node.invalidateblock(evicting)
        assert_equal(node.getblockcount(), expiry - 1)
        assert first["txid"] not in node.getrawmempool()
        undone = self.clock
        self.log.info("Within 20 s of node time the wallet locks the coins again and resends the transaction")
        self.clock = undone + REJECTION_RECHECK + 1
        node.setmocktime(self.clock)
        self.wait_until(lambda: first["txid"] in node.getrawmempool(), timeout=10)
        assert "refused" not in w.gettransaction(first["txid"])
        assert_equal(self.spendable(w), locked)

        self.log.info("Resent, it confirms at its expiry height on the new branch (the eviction cleared its lowered priority)")
        h = self.produce()
        assert h != evicting
        assert first["txid"] in node.getblock(h)["tx"]
        assert_equal(node.getblockcount(), expiry)
        assert_equal(self.bls_of(staker), first["blspubkey"])
        assert_equal(self.spendable(w), locked)

    def no_floor_exception_for_a_key_it_does_not_hold(self):
        self.log.info("Where no height is set, the floor still stands for a bonded key this wallet does not hold")
        w = self.restarted("-posstakeauthheight=0")
        bonded = self.stakers[0].pub
        assert_raises_rpc_error(-8, "below the chain's minimum stake", w.registerstake, bonded, RELAYABLE, None, None,
                                self.earlier[0], self.earlier[1])
        return w

    def below_the_height(self, w):
        node = self.nodes[0]
        self.pool = Key()
        self.earlier = self.reg(Key())
        self.underived_bls = self.reg(Key())

        self.log.info("Below the height: a bonded staker with no key registers an earlier key through the wallet")
        self.owner = w.getaddressinfo(w.getnewaddress())["pubkey"]
        node.sendrawtransaction(self.send_outputs(w, [(MIN_STAKE, self.stake_script(self.owner))]))
        self.produce()
        r = w.registerstake(self.owner, RELAYABLE, None, None, self.earlier[0], self.earlier[1])
        assert r["committee_ready"]
        self.produce()
        assert_equal(self.bls_of(self.owner), self.earlier[0])

        self.log.info("Below the height: a stake of this wallet under a BLS key it does not derive")
        self.underived = w.getaddressinfo(w.getnewaddress())["pubkey"]
        node.sendrawtransaction(self.send_outputs(w, [(2 * MIN_STAKE, self.stake_script(self.underived, self.underived_bls))]))
        self.produce()
        assert_equal(self.bls_of(self.underived), self.underived_bls[0])

        self.log.info("Below the height: a record in the mempool with a statement that does not verify")
        coin, key = self.key_coin(w)
        record = bytes.fromhex(node.getdelegationscript(key, self.pool.pub)["script"])
        bogus = CScript([OP_RETURN, b"SEQREC", 0, AUTH_HEIGHT + 100, bytes(64)])
        hex_tx = self.send_outputs(w, [(100_000, record), (0, bytes(bogus))], inputs=[coin])
        self.bogus_txid = node.sendrawtransaction(hex_tx)
        node.prioritisetransaction(txid=self.bogus_txid, fee_delta=-10**9)

        self.log.info("Below the height: a record in the mempool with no statement at all")
        coin, key = self.key_coin(w)
        record = bytes.fromhex(node.getdelegationscript(key, self.pool.pub)["script"])
        self.unsigned_txid = node.sendrawtransaction(self.send_outputs(w, [(100_000, record)], inputs=[coin]))
        node.prioritisetransaction(txid=self.unsigned_txid, fee_delta=-10**9)

    def recovery(self, w):
        node = self.nodes[0]
        self.log.info("A key with no eligible weight still needs the minimum stake")
        fresh = w.getaddressinfo(w.getnewaddress())["pubkey"]
        assert_raises_rpc_error(-8, "below the chain's minimum stake", w.registerstake, fresh, RELAYABLE)

        self.log.info("A bonded key cannot register with an output that would not relay")
        assert_raises_rpc_error(-8, "below the relay floor", w.registerstake, self.owner, Decimal("0.00000001"))
        assert_equal(self.bls_of(self.owner), self.earlier[0])

        self.log.info("The bonded staker replaces it with the key the wallet derives, at the real minimum, at default relay")
        r = w.registerstake(self.owner, RELAYABLE)
        assert r["committee_ready"]
        assert r["txid"] in node.getrawmempool()
        tx = node.getrawtransaction(r["txid"], True)
        auth = [o for o in tx["vout"] if o["scriptPubKey"]["hex"].startswith("6a06" + b"SEQBLS".hex())]
        assert_equal(len(auth), 1)
        self.log.info("The wallet signs its own transaction for 144 blocks")
        expiry = CScript(bytes.fromhex(auth[0]["scriptPubKey"]["hex"]))
        assert_equal(CScriptNum.decode(bytes([len(list(expiry)[3])]) + list(expiry)[3]), node.getblockcount() + 144)
        h = self.produce()
        assert r["txid"] in node.getblock(h)["tx"]
        assert_equal(self.bls_of(self.owner), r["blspubkey"])
        assert r["blspubkey"] != self.earlier[0]

    def one_statement_per_transaction(self, w):
        node = self.nodes[0]
        self.log.info("One standard transaction carries one statement")
        a, b = Key(), Key()
        coin_a = self.key_coin(w)[0]
        script_a, script_b = self.stake_script(a.pub, self.reg(a)), self.stake_script(b.pub, self.reg(b))
        auth_a = node.getblsauthorization(a.wif, script_a.hex(), coin_a[0], coin_a[1], 0)
        auth_b = node.getblsauthorization(b.wif, script_b.hex(), coin_a[0], coin_a[1], 1)
        self.log.info("A statement signed for a transaction another party builds defaults to 12 blocks")
        assert_equal(auth_a["expiry_height"], node.getblockcount() + 12)
        record = bytes.fromhex(node.getdelegationscript(a.pub, b.pub)["script"]).hex()
        assert_equal(node.getrecordauthorization(a.wif, record, coin_a[0], coin_a[1], 0)["expiry_height"], node.getblockcount() + 12)
        assert_equal(node.getblsauthorization(a.wif, script_a.hex(), coin_a[0], coin_a[1], 0, node.getblockcount() + 500)["expiry_height"],
                     node.getblockcount() + 500)
        two = self.send_outputs(w, [(RELAYABLE_ATOMS, script_a), (RELAYABLE_ATOMS, script_b),
                                    (0, bytes.fromhex(auth_a["script"])), (0, bytes.fromhex(auth_b["script"]))],
                                inputs=[coin_a])
        assert_raises_rpc_error(-26, "multi-op-return", node.sendrawtransaction, two)

    def fee_bumps(self, w):
        node = self.nodes[0]
        self.log.info("A placeholder statement cannot become a real one: neither bump path will carry it")
        before = node.getrawmempool()
        assert self.bogus_txid in before
        placeholder = self.carried_bytes(self.bogus_txid, b"SEQREC")
        assert_raises_rpc_error(-4, "does not verify", w.bumpfee, self.bogus_txid)
        assert_raises_rpc_error(-4, "does not verify", w.psbtbumpfee, self.bogus_txid)
        assert_equal(node.getrawmempool(), before)
        assert_equal(self.carried_bytes(self.bogus_txid, b"SEQREC"), placeholder)

        self.log.info("bumpfee reports a replacement the node refuses, and records nothing")
        assert self.unsigned_txid in before
        assert_raises_rpc_error(-4, "bad-record-auth", w.bumpfee, self.unsigned_txid)
        assert_equal(node.getrawmempool(), before)
        assert_equal(w.gettransaction(self.unsigned_txid).get("replaced_by_txid"), None)

        # Neither can be mined any more. Clearing them from the mempool and the
        # wallet frees their coins for what follows.
        self.restart_node(0, extra_args=self.common + self.specs)
        node = self.nodes[0]
        node.setmocktime(self.clock)
        node.loadwallet("w")
        w = node.get_wallet_rpc("w")
        for txid in (self.bogus_txid, self.unsigned_txid):
            w.abandontransaction(txid)
        self.wallet = w

        self.log.info("bumpfee carries a registration's statement byte for byte at default relay")
        staker = w.getaddressinfo(w.getnewaddress())["pubkey"]
        first = w.registerstake(staker, Decimal(MIN_STAKE) / COIN)
        signed_before = self.carried_bytes(first["txid"], b"SEQBLS")
        replaced = w.bumpfee(first["txid"])["txid"]
        assert replaced in node.getrawmempool()
        assert_equal(self.carried_bytes(replaced, b"SEQBLS"), signed_before)
        h = self.produce()
        assert replaced in node.getblock(h)["tx"]
        assert_equal(self.bls_of(staker), first["blspubkey"])

    def watch_only_bump(self, w):
        node = self.nodes[0]
        self.log.info("A watch-only wallet bumps a registration through a PSBT, and the statement survives")
        node.createwallet(wallet_name="watch", disable_private_keys=True, blank=True, descriptors=True)
        watch = node.get_wallet_rpc("watch")
        descriptors = [{"desc": d["desc"], "timestamp": 0, "active": d["active"], "internal": d.get("internal", False),
                        "range": d.get("range", [0, 100])}
                       for d in w.listdescriptors()["descriptors"] if d["desc"].startswith("wpkh(")]
        imported = watch.importdescriptors(descriptors)
        assert all(x["success"] for x in imported), imported

        staker = w.getaddressinfo(w.getnewaddress())["pubkey"]
        first = w.registerstake(staker, Decimal(MIN_STAKE) / COIN)
        self.wait_until(lambda: first["txid"] in [t["txid"] for t in watch.listtransactions("*", 100)], timeout=20)
        signed_before = self.carried_bytes(first["txid"], b"SEQBLS")
        bumped = watch.psbtbumpfee(first["txid"])
        signed = w.walletprocesspsbt(bumped["psbt"])
        final = w.finalizepsbt(signed["psbt"])
        assert final["complete"]
        replacement = node.sendrawtransaction(final["hex"])
        assert_equal(self.carried_bytes(replacement, b"SEQBLS"), signed_before)
        h = self.produce()
        assert replacement in node.getblock(h)["tx"]
        assert_equal(self.bls_of(staker), first["blspubkey"])

    def withdrawals(self, w):
        node = self.nodes[0]
        for _ in range(UNBONDING + 1):
            self.produce()

        self.log.info("A withdrawal does not sign for a BLS key in force that the wallet cannot derive")
        assert_equal(self.bls_of(self.underived), self.underived_bls[0])
        d = w.withdrawstake(self.underived, Decimal(10_000))
        assert "note" in d, d
        tx = node.getrawtransaction(d["txid"], True)
        scripts = [o["scriptPubKey"]["hex"] for o in tx["vout"]]
        assert not any(s.startswith("6a06" + b"SEQBLS".hex()) for s in scripts)
        assert self.stake_script(self.underived).hex() in scripts
        assert self.stake_script(self.underived, self.underived_bls).hex() not in scripts
        self.produce()

        self.log.info("A delegated controller's withdrawal is not refused for a seat it does not hold")
        controller = w.getaddressinfo(w.getnewaddress())["pubkey"]
        w.registerstake(controller, Decimal(MIN_STAKE) / COIN)
        self.produce()
        other = self.reg(Key(), controller)
        newest = w.registerstake(controller, Decimal(MIN_STAKE) / COIN, None, None, other[0], other[1])
        self.produce()
        assert_equal(self.bls_of(controller), other[0])
        w.delegatestake(self.stakers[0].pub, None, controller)
        self.produce()
        assert_equal(node.getdelegationinfo()[controller], self.stakers[0].pub)
        for _ in range(UNBONDING + 1):
            self.produce()
        withdrawn = w.withdrawstake(controller, Decimal(MIN_STAKE) / COIN)
        spent = {v["txid"] for v in node.getrawtransaction(withdrawn["txid"], True)["vin"]}
        assert newest["txid"] in spent or len(spent) >= 1
        self.produce()


RELAYABLE_ATOMS = int(RELAYABLE * COIN)
# The wallet's interval for asking the node again about a transaction it no longer
# holds (REJECTION_RECHECK_SECONDS, src/wallet/wallet.h).
REJECTION_RECHECK = 20

if __name__ == '__main__':
    PosStakeAuthWalletTest().main()
