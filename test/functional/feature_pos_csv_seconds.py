#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A stake can be bonded with a time lock: csv_seconds.

delegatestake takes csv_seconds with `amount`, and withdrawstake takes it for
the remainder of a split coin. The value:
 - applies only to a stake the call bonds (delegatestake without `amount` is refused);
 - is a whole number of seconds from 1 to 65,535 x 512, refused outside that
   before it is rounded, so no value can overflow;
 - is rounded up to the lock's 512-second units, and must meet the chain's minimum;
 - without it, a stake keeps the height lock (delegatestake) or the lock of the
   coin it came from (withdrawstake).
A stake bonded so is time-locked and counts: the signer it is lent to, holding
no stake of its own, produces a block with it.
"""

import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error
from test_framework.key import ECKey
from test_framework.address import byte_to_base58

UNBONDING = 5          # slots, one second each: a 5-second minimum
COIN = 100_000_000
MAX_SECONDS = 65535 * 512


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    wif = byte_to_base58(k.get_bytes() + b'\x01', 239)
    return wif, k.get_pubkey().get_bytes().hex()


class PosCsvSecondsTest(BitcoinTestFramework):
    def set_test_params(self):
        # Node 1 is a chain of its own with a 600-second minimum (the unbonding
        # period is part of the chain's genesis), never connected to node 0.
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.a_wif, self.a_pub = make_staker()
        self.p_wif, self.p_pub = make_staker()

    def args(self, unbonding):
        return [
            "-con_pos=1", "-posvrf=1", "-posunbonding=%d" % unbonding, "-posslotinterval=1",
            "-posunbondheight=0", "-signblockscript=51", "-initialfreecoins=1000000000000",
            "-anyonecanspendaremine=1", "-con_blocksubsidy=0", "-con_connect_genesis_outputs=1",
            "-staker=%s:%d" % (self.a_pub, COIN), "-validatepegin=0", "-txindex=1",
        ]

    def setup_network(self):
        self.extra_args = [self.args(UNBONDING), self.args(600)]
        self.setup_nodes()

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

    def can_produce(self, wif):
        """Whether this key produces a block, given a few slots for its rank to come up."""
        for _ in range(6):
            tip_time = self.nodes[0].getblockheader(self.nodes[0].getbestblockhash())["time"]
            self.clock = max(getattr(self, "clock", 0), int(time.time()), tip_time) + 2
            self.nodes[0].setmocktime(self.clock)
            try:
                self.nodes[0].generateposblock(wif)
                return True
            except Exception as e:
                self.last_refusal = str(e)
        return False

    def stake_row(self, w, txid):
        rows = [r for r in w.liststakeutxos() if r["txid"] == txid]
        assert_equal(len(rows), 1)
        return rows[0]

    def run_test(self):
        n0 = self.nodes[0]
        w = n0.get_wallet_rpc(self.default_wallet_name)
        self.mine(1)

        self.log.info("csv_seconds applies only to a stake the call bonds")
        assert_raises_rpc_error(-8, "csv_seconds applies only", w.delegatestake, self.p_pub, None, None, 600)

        self.log.info("Out of range, refused before rounding: 0, -5, 2^25, the largest 64-bit number")
        mempool = n0.getrawmempool()
        for bad in (0, -5, 2**25, MAX_SECONDS + 1, 2**63 - 1):
            assert_raises_rpc_error(-8, "csv_seconds out of range", w.delegatestake, self.p_pub, 150, None, bad)
            assert_raises_rpc_error(-8, "csv_seconds out of range", w.registerstake, self.p_pub, 150, None, bad)
        self.log.info("Not a whole number of seconds: refused")
        for bad in (1.5, "600"):
            assert_raises_rpc_error(-1, None, w.delegatestake, self.p_pub, 150, None, bad)
        assert_equal(n0.getrawmempool(), mempool)

        self.log.info("The largest value is accepted: 65,535 units")
        built = w.buildonly("delegatestake", [self.p_pub, 150, None, MAX_SECONDS])
        stake_out = [o for t in built["transactions"] for o in t["outputs"] if o["kind"] == "stake"][0]
        assert_equal(stake_out["lock_seconds"], MAX_SECONDS)
        w.dropbuilt([built["transactions"][0]["txid"]])

        self.log.info("One second against a five-second minimum: one 512-second unit")
        built = w.buildonly("delegatestake", [self.p_pub, 150, None, 1])
        stake_out = [o for t in built["transactions"] for o in t["outputs"] if o["kind"] == "stake"][0]
        assert_equal(stake_out["lock_seconds"], 512)
        w.dropbuilt([built["transactions"][0]["txid"]])

        self.log.info("The signer holds no stake: it cannot produce")
        assert not self.can_produce(self.p_wif)
        self.log.info("refused: %s", self.last_refusal)

        res = w.delegatestake(self.p_pub, 150, None, 1)
        self.mine(1)
        row = self.stake_row(w, [t for t in [res["txid"]]][0])
        assert "spendable_time" in row and "spendable_height" not in row
        assert_equal(n0.getdelegationinfo()[res["controller"]], self.p_pub)
        assert_equal(n0.getstakerinfo()[self.p_pub], 150 * COIN)

        self.log.info("The time-locked stake counts: its signer produces a block with it")
        assert self.can_produce(self.p_wif)

        self.log.info("Without csv_seconds: the height lock")
        q_wif, q_pub = make_staker()
        res2 = w.delegatestake(q_pub, 150)
        self.mine(1)
        row2 = self.stake_row(w, res2["txid"])
        assert "spendable_height" in row2 and "spendable_time" not in row2

        self.log.info("withdrawstake: the remainder of a split coin takes csv_seconds")
        key = w.getaddressinfo(w.getnewaddress())["pubkey"]
        w.registerstake(key, 1000)
        self.mine(UNBONDING + 1)
        assert_raises_rpc_error(-8, "csv_seconds out of range", w.withdrawstake, key, 300, None, None, 2**63 - 1)
        out = w.withdrawstake(key, 300, None, None, 1)
        assert_equal(out["restaked"], 700)
        self.mine(1)
        rest = self.stake_row(w, out["txid"])
        assert "spendable_time" in rest and "spendable_height" not in rest

        self.log.info("Without it, the remainder keeps the lock of the coin it came from")
        key2 = w.getaddressinfo(w.getnewaddress())["pubkey"]
        w.registerstake(key2, 1000)
        self.mine(UNBONDING + 1)
        out2 = w.withdrawstake(key2, 300)
        self.mine(1)
        rest2 = self.stake_row(w, out2["txid"])
        assert "spendable_height" in rest2 and "spendable_time" not in rest2

        self.log.info("Below the chain's minimum: refused, nothing sent")
        n1 = self.nodes[1]
        w = n1.get_wallet_rpc(self.default_wallet_name)
        k1 = w.getaddressinfo(w.getnewaddress())["pubkey"]
        mempool = n1.getrawmempool()
        assert_raises_rpc_error(-8, "below the chain's minimum", w.delegatestake, self.p_pub, 150, None, 1)
        assert_raises_rpc_error(-8, "below the chain's minimum", w.registerstake, k1, 150, None, 1)
        assert_raises_rpc_error(-8, "below the chain's minimum", w.withdrawstake, k1, 100, None, None, 1)
        assert_equal(n1.getrawmempool(), mempool)
        # 601 seconds rounds to 1,024: enough.
        built = w.buildonly("delegatestake", [self.p_pub, 150, None, 601])
        stake_out = [o for t in built["transactions"] for o in t["outputs"] if o["kind"] == "stake"][0]
        assert_equal(stake_out["lock_seconds"], 1024)
        w.dropbuilt([built["transactions"][0]["txid"]])


if __name__ == '__main__':
    PosCsvSecondsTest().main()
