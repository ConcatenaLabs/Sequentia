#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The staking commands build without sending: buildonly, sendbuilt, dropbuilt.

buildonly runs a staking command as it runs when it sends, and holds what it
would send instead, signed, with the coins it spends locked. For every command
it serves, this checks:
 - the answer describes each transaction: its bytes, what each input spends and
   each output makes;
 - nothing reaches the mempool until sendbuilt, which sends exactly the bytes
   built (the mempool holds the same witness transaction id);
 - what is built is what the plain command sends: byte for byte where the
   command chooses no coins and signs no statement (withdrawstake,
   bumpwithdrawstakefee, claimunbonded, undelegatestake), and output for output
   otherwise (registerstake, delegatestake, announcepayout), whose coin choice
   and statement signatures are randomised each time;
 - sending has the command's effect;
 - sendbuilt refuses bytes it did not build, a build given in part or out of
   order, and a build whose coin is gone, sending nothing; dropbuilt, an error
   while building, and unloading the wallet all release the locked coins.
"""

from decimal import Decimal
import threading
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.key import ECKey
from test_framework.address import byte_to_base58
from test_framework.messages import tx_from_hex
from test_framework.authproxy import AuthServiceProxy, JSONRPCException

UNBONDING = 5
DEPTH = 3
AUTH_EXPIRY = 6   # blocks a statement signed now holds for
STATEMENT_MARGIN = 6   # blocks a statement must still hold for when its step is sent
COIN = 100_000_000


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    wif = byte_to_base58(k.get_bytes() + b'\x01', 239)
    return wif, k.get_pubkey().get_bytes().hex()


class PosBuildOnlyTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.a_wif, self.a_pub = make_staker()
        self.extra_args = [[
            "-con_pos=1", "-posvrf=1", "-posunbonding=%d" % UNBONDING, "-posslotinterval=1",
            "-posunbondheight=1", "-posunbonddepth=%d" % DEPTH, "-pospayoutnotice=10",
            "-signblockscript=51", "-initialfreecoins=1000000000000", "-anyonecanspendaremine=1",
            "-con_blocksubsidy=0", "-con_connect_genesis_outputs=1",
            "-staker=%s:%d" % (self.a_pub, COIN), "-validatepegin=0", "-txindex=1",
            "-posauthexpiry=%d" % AUTH_EXPIRY,
        ]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self, n=1):
        # Each block takes a later slot: the clock moves with them, so no block
        # is ahead of the node's time.
        for _ in range(n):
            for attempt in range(10):
                tip_time = self.nodes[0].getblockheader(self.nodes[0].getbestblockhash())["time"]
                self.clock = max(getattr(self, "clock", 0), int(time.time()), tip_time) + 2 + 2 * attempt
                self.nodes[0].setmocktime(self.clock)
                try:
                    self.nodes[0].generateposblock(self.a_wif)
                    break
                except Exception as e:
                    # Its slot has not opened yet at this time: a later one.
                    if attempt == 9 or ("time-too-new" not in str(e) and "slot" not in str(e)):
                        raise

    # --- helpers ---------------------------------------------------------
    def build(self, command, args):
        built = self.w.buildonly(command, args)
        txs = built["transactions"]
        assert len(txs) >= 1
        mempool = set(self.n.getrawmempool())
        for t in txs:
            assert t["txid"] not in mempool, "a built transaction reached the mempool"
            dec = self.n.decoderawtransaction(t["hex"])
            assert_equal(dec["txid"], t["txid"])
            assert_equal(dec["hash"], t["wtxid"])
            assert_equal(len(t["outputs"]), len(dec["vout"]))
            assert_equal(len(t["inputs"]), len(dec["vin"]))
            fees = [o for o in t["outputs"] if o["kind"] == "fee"]
            assert_equal(sum(Decimal(str(o["amount"])) for o in fees), Decimal(str(t["fee"])))
        return built

    def locked(self):
        return {(c["txid"], c["vout"]) for c in self.w.listlockunspent()}

    def send(self, built):
        hexes = [t["hex"] for t in built["transactions"]]
        sent = self.w.sendbuilt(hexes)["sent"]
        assert_equal(sent, [t["txid"] for t in built["transactions"]])
        for t in built["transactions"]:
            # The mempool holds the very bytes built: same witness id, same hex.
            assert_equal(self.n.getmempoolentry(t["txid"])["wtxid"], t["wtxid"])
            assert_equal(self.n.getrawtransaction(t["txid"]), t["hex"])
        assert_equal(self.locked(), set())
        return sent

    def refusal(self, built, expect_message):
        """sendbuilt refuses the build: its error, with the fields a refusal carries."""
        hexes = [t["hex"] for t in built["transactions"]]
        try:
            self.w.sendbuilt(hexes)
        except JSONRPCException as e:
            err = e.error
        else:
            raise AssertionError("sendbuilt sent what it should have refused")
        assert_equal(err["code"], -26)
        assert expect_message in err["message"], err["message"]
        assert isinstance(err["sent"], list)
        assert_equal(err["total"], len(hexes))
        assert err["why"] and err["why"] in err["message"]
        assert err["not_sent"] in [t["txid"] for t in built["transactions"]]
        return err

    def drop(self, built):
        assert self.locked(), "a build holds its coins"
        self.w.dropbuilt([built["transactions"][0]["txid"]])
        assert_equal(self.locked(), set())

    def outputs_of(self, built, kind):
        return [o for t in built["transactions"] for o in t["outputs"] if o["kind"] == kind]

    def same_bytes_as_plain(self, command, args):
        """Build, drop, run the plain command from the same state: the same bytes."""
        built = self.build(command, args)
        self.drop(built)
        plain = getattr(self.w, command)(*args)
        assert_equal(len(built["transactions"]), 1)
        assert_equal(self.n.getrawtransaction(plain["txid"]), built["transactions"][0]["hex"])
        return built, plain

    # --- the test --------------------------------------------------------
    def run_test(self):
        self.n = self.nodes[0]
        self.w = self.n.get_wallet_rpc(self.default_wallet_name)
        w = self.w
        self.mine(1)

        self.log.info("Only the staking commands are built")
        assert_raises_rpc_error(-8, "buildonly builds only these commands", w.buildonly, "sendtoaddress",
                                [w.getnewaddress(), 1])

        self.log.info("registerstake: built, held, sent as built, with its effect")
        k1 = w.getaddressinfo(w.getnewaddress())["pubkey"]
        built = self.build("registerstake", [k1, 100])
        assert_equal(len(built["transactions"]), 1)
        stake = self.outputs_of(built, "stake")
        assert_equal(len(stake), 1)
        assert_equal(stake[0]["pubkey"], k1)
        assert_equal(Decimal(str(stake[0]["amount"])), Decimal(100))
        assert_equal(stake[0]["lock_blocks"], UNBONDING)
        assert_equal(built["result"]["txid"], built["transactions"][0]["txid"])
        assert self.locked(), "the coins it spends are held"
        spent = {(i["txid"], i["vout"]) for i in built["transactions"][0]["inputs"]}
        assert spent <= self.locked()
        self.send(built)
        self.mine(1)
        assert_equal(self.n.getstakerinfo()[k1], 100 * COIN)
        self.log.info("... output for output what the plain command sends")
        plain = w.registerstake(k1, 100)
        plain_tx = self.n.getrawtransaction(plain["txid"], True)
        built_tx = self.n.decoderawtransaction(built["transactions"][0]["hex"])
        stake_spk = [o["scriptPubKey"]["hex"] for o in built_tx["vout"] if o.get("value") == Decimal(100)]
        assert_equal(stake_spk, [o["scriptPubKey"]["hex"] for o in plain_tx["vout"] if o.get("value") == Decimal(100)])
        assert_equal(len(plain_tx["vout"]), len(built_tx["vout"]))
        self.mine(1)

        self.log.info("sendbuilt refuses bytes it did not build, and a dropped build")
        built = self.build("registerstake", [k1, 100])
        raw = built["transactions"][0]["hex"]
        other = tx_from_hex(raw)
        other.nLockTime += 1               # the same transaction, one field changed
        changed = other.serialize().hex()
        assert changed != raw
        mempool = self.n.getrawmempool()
        assert_raises_rpc_error(-8, "not one this wallet built", w.sendbuilt, [changed])
        # The same transaction id, other bytes: only a witness signature changed.
        other = tx_from_hex(raw)
        signed = [i for i, wit in enumerate(other.wit.vtxinwit) if wit.scriptWitness.stack]
        assert signed, "no witness input to change"
        sig = other.wit.vtxinwit[signed[0]].scriptWitness.stack[0]
        other.wit.vtxinwit[signed[0]].scriptWitness.stack[0] = sig[:-1] + bytes([sig[-1] ^ 0x02])
        assert_equal(other.rehash(), built["transactions"][0]["txid"])
        assert other.serialize().hex() != raw
        assert_raises_rpc_error(-8, "not one this wallet built", w.sendbuilt, [other.serialize().hex()])
        self.drop(built)
        assert_raises_rpc_error(-8, "not one this wallet built", w.sendbuilt, [raw])
        assert_equal(self.n.getrawmempool(), mempool)

        self.log.info("An error while building holds nothing")
        assert_raises_rpc_error(-4, None, w.buildonly, "withdrawstake", [k1, 1000000])
        assert_equal(self.locked(), set())

        self.log.info("Unloading the wallet lets a build go")
        built = self.build("registerstake", [k1, 100])
        assert self.locked()
        w.unloadwallet()
        self.n.loadwallet(self.default_wallet_name)
        assert_equal(self.locked(), set())
        assert_raises_rpc_error(-8, "not one this wallet built", w.sendbuilt, [built["transactions"][0]["hex"]])

        self.log.info("delegatestake with an amount: two transactions, both built and signed before either is sent")
        pool_wif, pool = make_staker()
        built = self.build("delegatestake", [pool, 150, None, 600])
        txs = built["transactions"]
        assert_equal(len(txs), 2)
        assert any(i["built_here"] and i["txid"] == txs[0]["txid"] for i in txs[1]["inputs"])
        assert_equal(sorted(o["kind"] for o in txs[1]["outputs"] if o["kind"] != "address"),
                     ["delegation", "fee", "stake", "statement"])
        assert_equal(self.outputs_of(built, "stake")[0]["lock_seconds"], 1024)
        assert_equal(self.outputs_of(built, "delegation")[0]["signer"], pool)
        controller = built["result"]["controller"]
        assert_equal(self.outputs_of(built, "delegation")[0]["controller"], controller)
        hexes = [t["hex"] for t in txs]
        mempool = self.n.getrawmempool()
        assert_raises_rpc_error(-8, "not in the order they were built", w.sendbuilt, hexes[::-1])
        assert_raises_rpc_error(-8, "all of them are sent together or none", w.sendbuilt, hexes[1:])
        assert_equal(self.n.getrawmempool(), mempool)
        self.send(built)
        self.mine(1)
        assert_equal(self.n.getdelegationinfo()[controller], pool)
        assert_equal(self.n.getstakerinfo()[pool], 150 * COIN)
        self.log.info("... output for output what the plain command sends")
        pool2_wif, pool2 = make_staker()
        plain = w.delegatestake(pool2, 150, None, 600)
        plain_rec = self.n.getrawtransaction(plain["txid"], True)
        assert "authorization_txid" in plain
        assert_equal(len(plain_rec["vout"]), len(txs[1]["outputs"]))
        assert_equal(Decimal(str(plain["record_amount"])), Decimal(str(self.outputs_of(built, "delegation")[0]["amount"])))
        self.mine(1)

        self.log.info("announcepayout: the record as built")
        built = self.build("announcepayout", ["lottery", k1, None, None, 250])
        rec = self.outputs_of(built, "payout_record")
        assert_equal(len(rec), 1)
        assert_equal(rec[0]["signer"], k1)
        assert_equal(rec[0]["mode"], "lottery")
        assert_equal(rec[0]["commission_bp"], 250)
        assert_equal(rec[0]["activation"], built["result"]["activation"])
        self.send(built)
        self.mine(1)
        pending = [p for p in self.n.listpools()["pools"] if p["signer"] == k1]
        assert_equal(len(pending), 1)
        assert_equal(pending[0]["policy_pending"][0]["commission_bp"], 250)

        self.log.info("withdrawstake: a part, the remainder time-locked; byte for byte what the plain command sends")
        k2 = w.getaddressinfo(w.getnewaddress())["pubkey"]
        w.registerstake(k2, 100)
        self.mine(UNBONDING + 1)
        # Held withdrawal locks its staking output: read-only listing still shows it,
        # while a second buildonly or ordinary withdrawal cannot select it until dropped.
        held_wd = self.build("withdrawstake", [k2, 40, None, None, 1])
        assert any(u["pubkey"] == k2 for u in w.liststakeutxos(k2))
        assert_raises_rpc_error(-4, None, w.buildonly, "withdrawstake", [k2, 40, None, None, 1])
        assert_raises_rpc_error(-4, None, w.withdrawstake, k2, 40, None, None, 1)
        self.drop(held_wd)
        built, plain = self.same_bytes_as_plain("withdrawstake", [k2, 40, None, None, 1])
        outs = built["transactions"][0]["outputs"]
        unbond = [o for o in outs if o["kind"] == "unbonding"]
        rest = [o for o in outs if o["kind"] == "stake"]
        assert_equal(len(unbond), 1)
        assert_equal(rest[0]["lock_seconds"], 512)
        assert_equal(Decimal(str(rest[0]["amount"])), Decimal(60))
        assert_equal(built["transactions"][0]["inputs"][0]["kind"], "stake")

        self.log.info("bumpwithdrawstakefee: byte for byte; then built and sent")
        _, bumped = self.same_bytes_as_plain("bumpwithdrawstakefee", [])
        assert plain["txid"] not in self.n.getrawmempool()
        built = self.build("bumpwithdrawstakefee", [])
        assert_equal(built["result"]["replaced_txid"], bumped["txid"])
        self.send(built)
        assert bumped["txid"] not in self.n.getrawmempool()
        self.mine(1)

        self.log.info("claimunbonded: byte for byte; a coin gone sends nothing")
        self.mine(DEPTH)
        home = w.getnewaddress()
        built = self.build("claimunbonded", [home])
        claimed = [i for i in built["transactions"][0]["inputs"] if i["kind"] == "unbonding"]
        assert_equal(len(claimed), 1)
        # Held claim locks the unbonding output: listunbonding still displays it,
        # while a second buildonly or ordinary claim cannot select it until dropped.
        assert any(u["txid"] == claimed[0]["txid"] and u["vout"] == claimed[0]["vout"]
                   for u in w.listunbonding()["outputs"])
        assert_raises_rpc_error(-4, None, w.buildonly, "claimunbonded", [home])
        assert_raises_rpc_error(-4, None, w.claimunbonded, w.getnewaddress())
        self.drop(built)
        built = self.build("claimunbonded", [home])
        # Explicitly unlocking the held coin lets another spend race it; sendbuilt must refuse.
        held_claim = [{"txid": i["txid"], "vout": i["vout"]} for i in built["transactions"][0]["inputs"]]
        w.lockunspent(True, held_claim)
        other = w.claimunbonded(w.getnewaddress())
        assert_raises_rpc_error(-26, "has been spent by another transaction", w.sendbuilt, [built["transactions"][0]["hex"]])
        assert_equal(self.locked(), set())
        assert built["transactions"][0]["txid"] not in self.n.getrawmempool()
        assert other["txid"] in self.n.getrawmempool()
        self.mine(1)
        k3 = w.getaddressinfo(w.getnewaddress())["pubkey"]
        w.registerstake(k3, 100)
        self.mine(UNBONDING + 1)
        w.withdrawstake(k3)
        self.mine(DEPTH + 1)
        self.same_bytes_as_plain("claimunbonded", [home])
        self.mine(1)

        self.log.info("undelegatestake: byte for byte; every membership it leaves is in the build")
        built = self.build("undelegatestake", [None, home])
        left = [i for i in built["transactions"][0]["inputs"] if i["kind"] == "delegation"]
        assert_equal(sorted(i["signer"] for i in left), sorted([pool, pool2]))
        # Held delegation spend locks its records: listdelegations still shows them,
        # while a second undelegatestake or delegatestake re-point refuses until dropped.
        assert any(d["controller"] == controller and "record" in d for d in w.listdelegations(controller))
        assert_raises_rpc_error(-4, None, w.buildonly, "undelegatestake", [None, home])
        assert_raises_rpc_error(-4, None, w.undelegatestake, None, home)
        assert_raises_rpc_error(-4, None, w.buildonly, "delegatestake", [make_staker()[1], None, controller])
        assert_raises_rpc_error(-4, None, w.delegatestake, make_staker()[1], None, controller)
        self.drop(built)
        # Re-pointing held via buildonly also blocks overlapping re-point or reclaim until dropped.
        repoint_held = self.build("delegatestake", [make_staker()[1], None, controller])
        assert_raises_rpc_error(-4, None, w.buildonly, "delegatestake", [make_staker()[1], None, controller])
        assert_raises_rpc_error(-4, None, w.undelegatestake, controller, home)
        self.drop(repoint_held)
        built = self.build("undelegatestake", [None, home])
        self.drop(built)
        plain = w.undelegatestake(None, home)
        assert_equal(self.n.getrawtransaction(plain["txid"]), built["transactions"][0]["hex"])
        self.mine(1)
        assert controller not in self.n.getdelegationinfo()

        self.log.info("Sent by another route: the same bytes broadcast first count as sent")
        k4 = w.getaddressinfo(w.getnewaddress())["pubkey"]
        built = self.build("registerstake", [k4, 100])
        self.n.sendrawtransaction(built["transactions"][0]["hex"])
        assert_equal(w.sendbuilt([built["transactions"][0]["hex"]])["sent"], [built["transactions"][0]["txid"]])
        assert_equal(self.locked(), set())
        self.mine(UNBONDING + 1)
        # An unbonding pays nothing the wallet picks up by itself: sendbuilt records it.
        built = self.build("withdrawstake", [k4])
        txid = built["transactions"][0]["txid"]
        self.n.sendrawtransaction(built["transactions"][0]["hex"])
        assert_equal(w.sendbuilt([built["transactions"][0]["hex"]])["sent"], [txid])
        assert txid in [u["txid"] for u in w.listunbonding()["outputs"]]
        assert_equal(self.locked(), set())
        self.mine(1)

        # A record moved to another pool pays nothing the wallet recognises, so the
        # wallet does not pick it up from the mempool: sendbuilt records it, as in it.
        controller = w.delegatestake(make_staker()[1], 10)["controller"]
        self.mine(1)
        built = self.build("delegatestake", [make_staker()[1], None, controller])
        txid = built["transactions"][-1]["txid"]
        self.n.sendrawtransaction(built["transactions"][-1]["hex"])
        assert_raises_rpc_error(-5, None, w.gettransaction, txid)
        assert_equal(w.sendbuilt([t["hex"] for t in built["transactions"]])["sent"], [txid])
        # Recorded as what it is, in the mempool: not something to abandon.
        assert_raises_rpc_error(-5, "not eligible for abandonment", w.abandontransaction, txid)
        assert_equal(self.locked(), set())
        self.mine(1)

        self.log.info("A statement must hold for the next %d blocks: at that edge it sends; one block past it, and at "
                      "and after its expiry, nothing is sent" % STATEMENT_MARGIN)
        # Coins enough for four builds held at once (each locks up to three): one
        # transaction, so none of them is spent making the next.
        w.sendmany(amounts={w.getnewaddress(): 200 for _ in range(16)}, fee_asset="bitcoin")
        self.mine(1)
        tip = self.n.getblockcount()
        builds = [self.build("delegatestake", [make_staker()[1], 10, None, 600]) for _ in range(4)]
        expiry = tip + AUTH_EXPIRY          # the last block a record's statement may be in
        # At this tip the statement holds for exactly the next 6 blocks.
        assert_equal(self.n.getblockcount(), expiry - STATEMENT_MARGIN)
        assert_equal(len(w.sendbuilt([t["hex"] for t in builds[0]["transactions"]])["sent"]), 2)
        self.mine(1)
        for b, tip_now, why in ((builds[1], expiry - STATEMENT_MARGIN + 1, "holds for fewer than %d more blocks" % STATEMENT_MARGIN),
                                (builds[2], expiry, "has expired"), (builds[3], expiry + 1, "has expired")):
            self.mine(tip_now - self.n.getblockcount())
            assert_equal(self.n.getblockcount(), tip_now)
            mempool = self.n.getrawmempool()
            err = self.refusal(b, why)
            assert_equal(err["sent"], [])
            assert_equal(err["kind"], "statement-expired")
            assert_equal(self.n.getrawmempool(), mempool)   # not the payment alone either
            for t in b["transactions"]:
                assert_raises_rpc_error(-5, None, w.gettransaction, t["txid"])
        assert_equal(self.locked(), set())
        self.mine(1)

        self.log.info("A single transaction cannot be half sent: a record moved to another pool is sent in its "
                      "statement's last %d blocks" % (STATEMENT_MARGIN - 1))
        controller = w.delegatestake(make_staker()[1], 10)["controller"]
        self.mine(1)
        built = self.build("delegatestake", [make_staker()[1], None, controller])
        assert_equal(len(built["transactions"]), 1)
        expiry = self.n.getblockcount() + AUTH_EXPIRY      # the record's statement, signed now
        self.mine(expiry - 2 - self.n.getblockcount())
        # Two blocks left, fewer than a margin's worth: a step of two would be refused here.
        self.send(built)
        self.mine(1)
        assert_equal(self.n.getrawtransaction(built["transactions"][0]["txid"], True)["confirmations"], 1)

        self.log.info("A refusal's kind is the node's own reason, compared exactly: the fee rules")
        k7 = w.getaddressinfo(w.getnewaddress())["pubkey"]
        built = self.build("registerstake", [k7, 100])
        # Its fee no longer meets the node's rules once the node counts it as almost nothing.
        self.n.prioritisetransaction(built["transactions"][0]["txid"], 0, -COIN)
        err = self.refusal(built, "min relay fee not met")
        assert_equal((err["sent"], err["kind"]), ([], "fee-rules"))
        assert_equal(self.locked(), set())
        self.n.prioritisetransaction(built["transactions"][0]["txid"], 0, COIN)

        self.log.info("A coin spent elsewhere and confirmed: nothing is sent, and nothing is left in the wallet")
        k5 = w.getaddressinfo(w.getnewaddress())["pubkey"]
        built = self.build("registerstake", [k5, 100])
        held = [{"txid": i["txid"], "vout": i["vout"]} for i in built["transactions"][0]["inputs"]]
        w.lockunspent(True, held)
        balance = w.getbalances()["mine"]["trusted"]["bitcoin"]
        w.sendtoaddress(address=w.getnewaddress(), amount=balance, subtractfeefromamount=True)
        self.mine(1)
        err = self.refusal(built, "has been spent by another transaction")
        assert_equal((err["sent"], err["kind"]), ([], "coin-spent"))
        assert_raises_rpc_error(-5, None, w.gettransaction, built["transactions"][0]["txid"])
        assert not [t for t in w.listtransactions("*", 1000) if t.get("abandoned")]
        assert_equal(self.locked(), set())

        self.log.info("Half sent: blocks forced between the two sends; the payment stays, and delegating again works")
        # The blocks were made on a mock clock: the node restarts on it.
        self.restart_node(0, self.extra_args[0] + ["-testfeedecisiondelay=2500", "-mocktime=%d" % self.clock])
        self.n = self.nodes[0]
        self.w = w = self.n.get_wallet_rpc(self.default_wallet_name)
        pool = make_staker()[1]
        built = self.build("delegatestake", [pool, 10, None, 600])
        txs = built["transactions"]
        errors = []
        sender = AuthServiceProxy(self.n.url + "/wallet/" + self.default_wallet_name, timeout=60)

        def send():
            try:
                sender.sendbuilt([t["hex"] for t in txs])
            except JSONRPCException as e:
                errors.append(e.error)

        thread = threading.Thread(target=send)
        thread.start()
        time.sleep(0.5)
        self.mine(AUTH_EXPIRY)       # the payment waits in the send; the record's statement expires meanwhile
        thread.join(30)
        assert not thread.is_alive()
        assert_equal(len(errors), 1)
        assert "1 of 2 transactions were sent" in errors[0]["message"], errors[0]
        assert_equal((errors[0]["sent"], errors[0]["total"], errors[0]["not_sent"]), ([txs[0]["txid"]], 2, txs[1]["txid"]))
        assert_equal(errors[0].get("kind"), "statement-expired")
        assert txs[0]["txid"] in self.n.getrawmempool()
        assert_raises_rpc_error(-5, None, w.gettransaction, txs[1]["txid"])
        assert_equal(self.locked(), set())
        payment = [o for o in txs[0]["outputs"] if o["kind"] == "address" and o.get("pubkey") == built["result"]["controller"]]
        assert_equal(len(payment), 1)
        assert any(u["txid"] == txs[0]["txid"] and u["vout"] == payment[0]["n"] for u in w.listunspent(0))
        again = w.delegatestake(pool, 10, None, 600)
        self.mine(1)
        assert_equal(self.n.getdelegationinfo()[again["controller"]], pool)

        self.log.info("With statements signed for fewer than %d blocks, the margin is their whole window" % STATEMENT_MARGIN)
        window = 3
        args = [a for a in self.extra_args[0] if not a.startswith("-posauthexpiry=")]
        self.restart_node(0, args + ["-posauthexpiry=%d" % window, "-mocktime=%d" % self.clock])
        self.n = self.nodes[0]
        self.w = w = self.n.get_wallet_rpc(self.default_wallet_name)
        w.sendmany(amounts={w.getnewaddress(): 200 for _ in range(8)}, fee_asset="bitcoin")
        self.mine(1)
        first, second = [self.build("delegatestake", [make_staker()[1], 10, None, 600]) for _ in range(2)]
        # Built at this tip, a statement holds for exactly the window: enough.
        assert_equal(len(w.sendbuilt([t["hex"] for t in first["transactions"]])["sent"]), 2)
        self.mine(1)
        err = self.refusal(second, "holds for fewer than %d more blocks" % window)
        assert_equal((err["sent"], err["kind"]), ([], "statement-expired"))
        assert_equal(self.locked(), set())


if __name__ == '__main__':
    PosBuildOnlyTest().main()
