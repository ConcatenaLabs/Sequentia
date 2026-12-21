#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Unstake: withdrawstake returns matured staking outputs to the wallet.

registerstake locks SEQ into the canonical staking output; the unbonding lock
(BIP68 CSV) counts from the block that FUNDS the stake. withdrawstake is the
inverse: it finds the wallet's own staking UTXOs, refuses with a dated message
while they are still unbonding, and once mature spends them back to a fresh
wallet address with the staker key. The GUI Staking page drives exactly these
two RPCs (plus liststakeutxos for the "withdrawable now / still unbonding"
card), so this test is the contract the page relies on.

Covered:
 - liststakeutxos: the funded stake appears, immature, with the exact height it
   becomes withdrawable at
 - withdrawstake before maturity: a clear error naming that height
 - withdrawstake at maturity: the whole stake returns to the wallet, minus the
   fee it names; the registry forgets the key when the withdrawal confirms; the
   returned coins are immediately spendable (a normal receive)
 - partial withdrawal: exactly the requested amount leaves the stake, the
   remainder is re-staked to the same key, and the remainder's unbonding clock
   restarts (a fresh withdrawstake is refused again with the new date)
"""

from decimal import Decimal
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.key import ECKey
from test_framework.address import byte_to_base58

UNBONDING = 5
COIN = 100_000_000


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    wif = byte_to_base58(k.get_bytes() + b'\x01', 239)
    pub = k.get_pubkey().get_bytes().hex()
    return wif, pub


class PosWithdrawStakeTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.a_wif, self.a_pub = make_staker()  # block producer (config-layer stake)
        self.extra_args = [[
            "-con_pos=1",
            "-posvrf=1",
            "-posunbonding=%d" % UNBONDING,
            # The one-step withdrawal (a staking output spent straight to an address),
            # which this test exercises: custom chains enforce two-step unbonding from
            # genesis unless told otherwise, as the testnet does below its activation height.
            "-posunbondheight=0",
            "-posslotinterval=1",
            "-signblockscript=51",
            "-initialfreecoins=1000000000000",
            "-anyonecanspendaremine=1",
            "-con_blocksubsidy=0",
            "-con_connect_genesis_outputs=1",
            "-staker=%s:%d" % (self.a_pub, COIN),
            "-validatepegin=0",
            "-txindex=1",
        ]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self, n=1):
        n0 = self.nodes[0]
        if not hasattr(self, "mocktime"):
            self.mocktime = int(time.time())
        for _ in range(n):
            tip_time = n0.getblockheader(n0.getbestblockhash())["time"]
            if tip_time + 60 > self.mocktime:
                self.mocktime = tip_time + 60
                n0.setmocktime(self.mocktime)
            n0.generateposblock(self.a_wif)

    def run_test(self):
        n0 = self.nodes[0]
        self.mine(1)

        self.log.info("Register a 100 SEQ stake from the wallet, exactly as the GUI does")
        addr = n0.getnewaddress()
        pub = n0.getaddressinfo(addr)["pubkey"]
        reg = n0.registerstake(pub, 100)

        # Still in the mempool: the unbonding clock starts at the CONFIRMING
        # block, so an unconfirmed stake is never withdrawable. Regression test —
        # the mempool coin carries the MEMPOOL_HEIGHT sentinel as its height, and
        # adding the CSV delay to it overflowed and reported "withdrawable now"
        # for a stake registered seconds earlier.
        pending = n0.liststakeutxos()
        assert_equal(len(pending), 1)
        assert_equal(pending[0]["confirmed"], False)
        assert_equal(pending[0]["withdrawable"], False)
        assert "funded_height" not in pending[0]
        assert "waiting for the stake registration to confirm" in pending[0]["status"]
        assert_raises_rpc_error(-4, "waiting for the stake registration to confirm", n0.withdrawstake)

        self.mine(1)
        fund_height = n0.getblockcount()
        assert_equal(n0.getstakerinfo()[pub], 100 * COIN)

        utxos = n0.liststakeutxos()
        assert_equal(len(utxos), 1)
        assert_equal(utxos[0]["pubkey"], pub)
        assert_equal(utxos[0]["amount"], Decimal(100))
        assert_equal(utxos[0]["confirmed"], True)
        assert_equal(utxos[0]["withdrawable"], False)
        assert_equal(utxos[0]["funded_height"], fund_height)
        assert_equal(utxos[0]["spendable_height"], fund_height + UNBONDING)
        assert "locked until block %d" % (fund_height + UNBONDING) in utxos[0]["status"]

        self.log.info("Too early: withdrawstake refuses, naming the unlock height")
        assert_raises_rpc_error(-4, "locked until block %d" % (fund_height + UNBONDING),
                                n0.withdrawstake)

        self.log.info("Mature the unbonding lock and withdraw everything")
        while n0.getblockcount() + 1 < fund_height + UNBONDING:
            self.mine(1)
        assert_equal(n0.liststakeutxos()[0]["withdrawable"], True)

        balance_before = n0.getbalance()["bitcoin"]
        res = n0.withdrawstake()
        assert_equal(res["unstaked"], Decimal(100))
        assert_equal(res["amount"] + res["fee"], Decimal(100))
        assert "restaked" not in res
        assert_equal(len(res["withdrawn_outputs"]), 1)
        assert_equal(res["withdrawn_outputs"][0]["txid"], reg["txid"])
        assert_equal(res["stake_before"] - res["stake_after"], 100 * COIN)

        # Before the withdrawal confirms it is a state of its own: the coins are
        # spent, so nothing is withdrawable, yet the stake registry still credits
        # their weight. Reporting it as "no staking output this wallet can spend"
        # told the user their stake was unreachable right after a successful
        # withdrawal, so the state is now named.
        pending = n0.liststakeutxos()
        assert_equal(len(pending), 1)
        assert_equal(pending[0]["withdrawing"], True)
        assert_equal(pending[0]["withdrawable"], False)
        assert "waiting to confirm" in pending[0]["status"]
        assert_equal(n0.getstakerinfo()[pub], 100 * COIN)  # still counts until it confirms
        assert_raises_rpc_error(-4, "already been sent and is waiting to confirm", n0.withdrawstake)

        self.mine(1)
        assert pub not in n0.getstakerinfo()
        assert_equal(n0.liststakeutxos(), [])
        # The coins came back as a normal receive: balance up by 100 minus the
        # fee the result named (the registration's own fee already hit the
        # balance earlier), and immediately spendable.
        assert_equal(n0.getbalance()["bitcoin"], balance_before + Decimal(100) - res["fee"])
        # This chain has an open fee market and no default fee asset, so a
        # send has to name one (see CONTRIBUTING.md: no privileged asset
        # outside staking). Spending the returned stake is the point here.
        n0.sendtoaddress(address=n0.getnewaddress(), amount=50, fee_asset_label='bitcoin')
        self.mine(1)

        self.log.info("A stuck withdrawal can be replaced by fee (the wallet's own bumpfee cannot)")
        addr_b = n0.getnewaddress()
        pub_b = n0.getaddressinfo(addr_b)["pubkey"]
        n0.registerstake(pub_b, 50)
        self.mine(1)
        fund_b = n0.getblockcount()
        while n0.getblockcount() + 1 < fund_b + UNBONDING:
            self.mine(1)
        first = n0.withdrawstake(pub_b)
        assert first["txid"] in n0.getrawmempool()
        bumped = n0.bumpwithdrawstakefee()
        assert_equal(bumped["replaced_txid"], first["txid"])
        assert bumped["fee"] > first["fee"]
        # The extra fee comes out of the withdrawn amount, and the destination is
        # deliberately unchanged: this is the same withdrawal paying more.
        assert_equal(bumped["destination"], first["destination"])
        assert_equal(bumped["amount"], first["amount"] - (bumped["fee"] - first["fee"]))
        # A real BIP125 replacement: the original leaves the mempool, and it is
        # the replacement that confirms.
        mempool = n0.getrawmempool()
        assert first["txid"] not in mempool
        assert bumped["txid"] in mempool
        self.mine(1)
        assert_equal(n0.gettransaction(bumped["txid"])["confirmations"], 1)
        assert n0.gettransaction(first["txid"])["confirmations"] < 0
        assert_raises_rpc_error(-4, "no pending stake withdrawal", n0.bumpwithdrawstakefee)

        self.log.info("Partial withdrawal: 60 of 200 leaves, 140 is re-staked with a fresh clock")
        addr2 = n0.getnewaddress()
        pub2 = n0.getaddressinfo(addr2)["pubkey"]
        n0.registerstake(pub2, 200)
        self.mine(1)
        fund2 = n0.getblockcount()
        while n0.getblockcount() + 1 < fund2 + UNBONDING:
            self.mine(1)

        res = n0.withdrawstake(pub2, 60)
        assert_equal(res["unstaked"], Decimal(60))
        assert_equal(res["amount"] + res["fee"], Decimal(60))
        assert_equal(res["restaked"], Decimal(140))
        self.mine(1)
        restake_height = n0.getblockcount()
        assert_equal(n0.getstakerinfo()[pub2], 140 * COIN)

        utxos = n0.liststakeutxos()
        assert_equal(len(utxos), 1)
        assert_equal(utxos[0]["amount"], Decimal(140))
        assert_equal(utxos[0]["withdrawable"], False)  # the clock restarted
        assert_equal(utxos[0]["spendable_height"], restake_height + UNBONDING)
        assert_raises_rpc_error(-4, "locked until block %d" % (restake_height + UNBONDING),
                                n0.withdrawstake)

        self.log.info("A withdrawal above the mature total is refused")
        while n0.getblockcount() + 1 < restake_height + UNBONDING:
            self.mine(1)
        assert_raises_rpc_error(-4, "only 140.00", n0.withdrawstake, pub2, 150)

        self.log.info("...and the re-staked remainder withdraws normally once mature")
        res = n0.withdrawstake(pub2, 140)
        assert_equal(res["unstaked"], Decimal(140))
        self.mine(1)
        assert pub2 not in n0.getstakerinfo()
        assert_equal(n0.liststakeutxos(), [])

        self.test_named_outputs(pub, pub2)

    def test_named_outputs(self, pub, other):
        n = self.nodes[0]

        def op(u):
            return {k: u[k] for k in ("txid", "vout")}

        def fails(outputs, code=-8, message="not a withdrawable", **kwargs):
            before = n.liststakeutxos()
            pool = n.getrawmempool()
            assert_raises_rpc_error(code, message, n.withdrawstake, outputs=outputs, **kwargs)
            assert_equal(n.liststakeutxos(), before)
            assert_equal(n.getrawmempool(), pool)

        def register(key, amount):
            r = n.registerstake(key, amount)
            return op(next(u for u in n.liststakeutxos() if u["txid"] == r["txid"]))

        def check_inputs(result, outputs):
            tx = n.getrawtransaction(result["txid"], True)
            assert_equal([op(v) for v in tx["vin"]], outputs)
            assert_equal([op(v) for v in result["withdrawn_outputs"]], outputs)

        large = register(pub, 200)
        self.mine(UNBONDING)
        small = register(pub, 50)
        fails([small])  # unconfirmed
        self.mine(1)
        fails([small])  # confirmed but CSV locked
        self.mine(UNBONDING)
        fails([], message="outputs must not be empty")
        fails([small, small], message="duplicate output")
        fails([small, {"txid": "00" * 32, "vout": 0}])
        fails([small], pubkey=other)
        fails([small], code=-6, message="only", amount=51)
        fails([dict(small, txid="ab")], message="must be of length")
        fails([dict(small, txid="zz" * 32)], message="must be hexadecimal")
        for index in (-1, 2**32, 0.5, "0", None):
            fails([dict(small, vout=index)], message="vout must be")
        n.lockunspent(False, [small])
        fails([small])
        n.lockunspent(True, [small])
        ordinary = n.listunspent()[0]
        fails([op(ordinary)])
        result = n.withdrawstake(None, None, None, None, None, [small])
        check_inputs(result, [small])
        assert "restaked" not in result
        assert n.gettxout(large["txid"], large["vout"]) is not None
        fails([small])  # withdrawing
        self.mine(1)
        fails([small])  # confirmed spent

        # All selected inputs must be consumed even when the first alone covers
        # the amount. Compare complete scripts, including any committee key.
        for amount in (50, 150, 200):
            a = register(pub, 100)
            self.mine(1)
            b = register(pub, 100)
            self.mine(UNBONDING)
            original = n.getrawtransaction(b["txid"], True)["vout"][b["vout"]]["scriptPubKey"]["hex"]
            result = n.withdrawstake(pubkey="", amount=amount, outputs=[a, b])
            check_inputs(result, [a, b])
            if amount < 200:
                assert_equal(result["restaked"], 200 - amount)
                assert_equal(result["split_output"], b)
                tx = n.getrawtransaction(result["txid"], True)
                assert any(v.get("value") == 200 - amount and
                           v["scriptPubKey"]["hex"] == original for v in tx["vout"])
            else:
                assert "restaked" not in result
                assert "split_output" not in result
            self.mine(UNBONDING)

        a = register(pub, 100)
        self.mine(1)
        b = register(other, 100)
        self.mine(UNBONDING)
        fails([a, b], amount=50, message="partial remainder spans")
        result = n.withdrawstake(amount=150, outputs=[a, b])
        check_inputs(result, [a, b])
        assert_equal(result["split_output"], b)
        assert_equal(result["restaked"], 50)
        self.mine(UNBONDING)
        # Explicit null keeps automatic selection available.
        n.withdrawstake(outputs=None)



if __name__ == '__main__':
    PosWithdrawStakeTest().main()
