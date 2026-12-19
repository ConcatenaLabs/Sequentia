#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Nodes with and without the stake statement rule, on one network.

Run with --oldbin=<a sequentiad built without the rule>; without it the test is
skipped. Node 0 carries the rule, with -posstakeauthheight set ahead of the tip.
Nodes 1 and 2 run the binary without it. Relay policy is the default one.

  * below the height, registrations and delegation records with statements and
    without them are accepted, relayed and mined by both kinds of node, and every
    node stays on one chain;
  * from the height, a node without the rule keeps following blocks that register
    a first key for a staker, register a new key for a staker whose older
    registering output was spent in an earlier block, and create records with
    their statements;
  * it stops at the first block that registers, for a staker, a BLS key other than
    the one on an older registering output still unspent at the block's parent:
    a key replaced in place, a staker registering its own key over an output that
    carries another one, or the older output spent in the same block;
  * the node with the rule goes on producing past that block.
"""

import os
import shutil
import time

from test_framework.address import byte_to_base58
from test_framework.authproxy import JSONRPCException
from test_framework.key import ECKey
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut
from test_framework.script import CScript
from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal, pos_sign_after_share_lock

AUTH_HEIGHT = 45
UNBONDING = 5
FEE = 100_000
OP_TRUE = CScript([0x51])
COMMITTEE_STAKE = 1000 * COIN
STAKE = 1


class Key:
    def __init__(self):
        self.k = ECKey()
        self.k.generate(compressed=True)
        self.wif = byte_to_base58(self.k.get_bytes() + b'\x01', 239)
        self.pub = self.k.get_pubkey().get_bytes().hex()


class PosStakeAuthMixedTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--oldbin", default=None, help="a sequentiad built without the stake statement rule")

    def set_test_params(self):
        self.num_nodes = 3
        self.setup_clean_chain = True
        self.stakers = [Key() for _ in range(4)]
        self.common = [
            "-con_pos=1", "-posvrf=1", "-posbls=1", "-pospubliccommittee=1",
            "-poscommitteesize=4", "-posslotinterval=1", "-con_max_block_sig_size=8000",
            "-posunbonding=%d" % UNBONDING, "-signblockscript=51", "-con_blocksubsidy=0",
            "-initialfreecoins=1000000000000", "-con_connect_genesis_outputs=1", "-anyonecanspendaremine=1",
            "-validatepegin=0", "-persistmempool=0", "-par=1", "-blindedaddresses=0",
            "-addresstype=bech32", "-changetype=bech32",
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
        if not self.options.oldbin:
            raise SkipTest("needs --oldbin, a sequentiad built without the stake statement rule")

    def args(self, i, standard=True):
        policy = ["-acceptnonstdtxn=%d" % (0 if standard else 1)]
        rule = ["-posstakeauthheight=%d" % AUTH_HEIGHT] if i == 0 else []
        return self.common + policy + self.specs + rule

    def setup_network(self):
        self.specs = []
        self.add_nodes(3, [list(self.common)] * 3, binary=[self.options.bitcoind, self.options.oldbin, self.options.oldbin])
        self.start_node(0, extra_args=self.common + ["-staker=%s:%d" % (s.pub, COMMITTEE_STAKE) for s in self.stakers])
        self.specs = ["-staker=%s:%d%s" % (s.pub, COMMITTEE_STAKE, self.nodes[0].getblsregistration(s.wif)["spec"])
                      for s in self.stakers]
        self.stop_node(0)
        shutil.rmtree(os.path.join(self.nodes[0].datadir, self.chain))
        for i in range(3):
            self.start_node(i, extra_args=self.args(i, standard=False))
        self.connect_all()

    def connect_all(self):
        self.connect_nodes(0, 1)
        self.connect_nodes(0, 2)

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

    def produce_synced(self, node):
        h = self.produce_on(node)
        self.wait_until(lambda: all(n.getbestblockhash() == h for n in self.nodes), timeout=30)
        return h

    # ---- coins ----
    def fund(self, wallets):
        """Pay every wallet from the genesis coin, in a block, before relay turns standard."""
        n0 = self.nodes[0]
        genesis = n0.getblock(n0.getblockhash(0), 2)
        txid, n, value = next((tx["txid"], o["n"], int(o["value"] * COIN)) for tx in genesis["tx"] for o in tx["vout"]
                              if o["scriptPubKey"]["hex"] == "51" and o.get("value", 0) > 0)
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(COutPoint(int(txid, 16), n))]
        outs = []
        for w in wallets:
            for _ in range(8):
                outs.append(CTxOut(100 * COIN, bytes.fromhex(w.getaddressinfo(w.getnewaddress())["scriptPubKey"])))
        tx.vout = outs + [CTxOut(value - 100 * COIN * len(outs) - FEE, OP_TRUE), CTxOut(FEE)]
        n0.sendrawtransaction(tx.serialize().hex())
        self.produce_synced(n0)

    def staker_key(self, w):
        return w.getaddressinfo(w.getnewaddress())["pubkey"]

    # ---- relay and mining across the two kinds of node ----
    def carried(self, node, txid, marker):
        tx = node.getrawtransaction(txid, True)
        return any(o["scriptPubKey"]["hex"].startswith("6a06" + marker.encode().hex()) for o in tx["vout"])

    def relay_and_mine(self, txid, sender, miner):
        """`txid`, sent to `sender`, reaches every mempool and is mined by `miner`."""
        self.wait_until(lambda: all(txid in n.getrawmempool() for n in self.nodes), timeout=30)
        h = self.produce_synced(self.nodes[miner])
        assert txid in self.nodes[miner].getblock(h)["tx"], "%s not mined by node %d" % (txid, miner)
        return h

    def keys(self, node):
        return {k: v.get("blspubkey", "") for k, v in node.getstakerinfo(True, True).items()}

    def run_test(self):
        n0, n1, n2 = self.nodes
        self.produce_synced(n0)
        for node in (n0, n1):
            node.createwallet(wallet_name="w", descriptors=True)
        new, old = n0.get_wallet_rpc("w"), n1.get_wallet_rpc("w")
        self.fund([new, old])
        self.wait_until(lambda: len(new.listunspent()) >= 8 and len(old.listunspent()) >= 8, timeout=30)

        self.log.info("Relay turns standard on every node")
        for i in range(3):
            self.restart_node(i, extra_args=self.args(i))
        self.connect_all()
        for node in (n0, n1):
            node.loadwallet("w")
        new, old = n0.get_wallet_rpc("w"), n1.get_wallet_rpc("w")
        info = n0.getdeploymentinfo()["deployments"]["stakeauth"]
        assert_equal(info, {"type": "buried", "active": False, "height": AUTH_HEIGHT})
        assert "stakeauth" not in n1.getdeploymentinfo()["deployments"]

        self.log.info("Below the height: a registration with its statement, from the node with the rule, mined by a node without it")
        rotate = self.staker_key(new)
        r = new.registerstake(rotate, STAKE, UNBONDING)
        assert self.carried(n0, r["txid"], "SEQBLS")
        self.relay_and_mine(r["txid"], 0, 1)

        self.log.info("Below the height: a registration without a statement, from a node without the rule, mined by the node with it")
        plain = self.staker_key(old)
        r = old.registerstake(plain, STAKE, UNBONDING)
        assert not self.carried(n1, r["txid"], "SEQBLS")
        self.relay_and_mine(r["txid"], 1, 0)

        self.log.info("Below the height: an output carrying another key for a staker, funded by a wallet without the rule")
        other_owner = self.staker_key(new)
        other = n0.getblsregistration(Key().wif)
        r = old.registerstake(other_owner, STAKE, UNBONDING, None, other["blspubkey"], other["pop"])
        self.relay_and_mine(r["txid"], 1, 0)

        self.log.info("Below the height: a delegation record with its statement, mined by a node without the rule")
        pool = self.stakers[0].pub
        d = new.delegatestake(pool, STAKE)
        assert self.carried(n0, d["txid"], "SEQREC")
        self.relay_and_mine(d["txid"], 0, 1)

        self.log.info("Below the height: a delegation record without a statement, mined by the node with the rule")
        d = old.delegatestake(pool, STAKE)
        assert not self.carried(n1, d["txid"], "SEQREC")
        self.relay_and_mine(d["txid"], 1, 0)

        self.log.info("Stakes to spend later, registered with their wallet-derived keys")
        spent_before = self.staker_key(new)
        spent_with = self.staker_key(new)
        for k in (spent_before, spent_with):
            self.relay_and_mine(new.registerstake(k, STAKE, UNBONDING)["txid"], 0, 1)
        assert_equal(len({n.getbestblockhash() for n in self.nodes}), 1)
        assert self.keys(n0) == self.keys(n1) == self.keys(n2)

        while n0.getblockcount() < AUTH_HEIGHT - 1:
            self.produce_synced(n0 if n0.getblockcount() % 2 else n1)
        info = n0.getdeploymentinfo()["deployments"]["stakeauth"]
        assert_equal(info, {"type": "buried", "active": True, "height": AUTH_HEIGHT})

        self.log.info("From the height: a record with its statement; every node follows")
        deleg = new.delegatestake(pool, STAKE)["txid"]
        self.wait_until(lambda: all(deleg in n.getrawmempool() for n in self.nodes), timeout=30)
        h = self.produce_synced(n0)
        assert n0.getblockheader(h)["height"] >= AUTH_HEIGHT
        assert deleg in n0.getblock(h)["tx"]

        self.log.info("From the height: a staker's older output spent; every node follows")
        w = new.withdrawstake(spent_before)
        self.relay_and_mine(w["txid"], 0, 0)
        fork = n0.getbestblockhash()
        assert self.keys(n0) == self.keys(n1) == self.keys(n2)

        self.log.info("Nodes without the rule leave the network's mempool view from here on")
        self.disconnect_nodes(0, 1)
        self.disconnect_nodes(0, 2)

        self.log.info("From the height: a staker-bound BLS registration stops nodes without the rule at bad-stake-bls-pop")
        first = self.staker_key(new)
        first_tx = new.registerstake(first, STAKE, UNBONDING)["txid"]
        h_first = self.produce_on(n0)
        assert first_tx in n0.getblock(h_first)["tx"]
        assert_equal(n1.submitblock(n0.getblock(h_first, 0)), "bad-stake-bls-pop")
        assert_equal(n1.getbestblockhash(), fork)
        n0.invalidateblock(h_first)
        n0.prioritisetransaction(txid=first_tx, fee_delta=-10 * COIN)

        third = n0.getblsregistration(Key().wif, spent_before)
        r = new.registerstake(spent_before, STAKE, UNBONDING, None, third["blspubkey"], third["pop"])
        h_third = self.produce_on(n0)
        assert r["txid"] in n0.getblock(h_third)["tx"]
        assert_equal(self.keys(n0)[spent_before], third["blspubkey"])
        assert_equal(n1.submitblock(n0.getblock(h_third, 0)), "bad-stake-bls-pop")
        assert_equal(n1.getbestblockhash(), fork)
        n0.invalidateblock(h_third)
        n0.prioritisetransaction(txid=r["txid"], fee_delta=-10 * COIN)

        self.log.info("A key replaced in place: a node without the rule stops at that block")
        fresh = n0.getblsregistration(Key().wif, rotate)
        replace = new.registerstake(rotate, STAKE, UNBONDING, None, fresh["blspubkey"], fresh["pop"])["txid"]
        h_replace = self.produce_on(n0)
        assert replace in n0.getblock(h_replace)["tx"]
        assert_equal(self.keys(n0)[rotate], fresh["blspubkey"])
        assert_equal(n1.submitblock(n0.getblock(h_replace, 0)), "bad-stake-bls-pop")
        assert_equal(n1.getbestblockhash(), fork)

        self.log.info("A staker's own key over an output carrying another key: the same stop")
        n0.invalidateblock(h_replace)
        n0.prioritisetransaction(txid=replace, fee_delta=-10 * COIN)
        own = new.registerstake(other_owner, STAKE, UNBONDING)["txid"]
        h_own = self.produce_on(n0)
        assert own in n0.getblock(h_own)["tx"] and replace not in n0.getblock(h_own)["tx"]
        assert_equal(n2.submitblock(n0.getblock(h_own, 0)), "bad-stake-bls-pop")
        assert_equal(n2.getbestblockhash(), fork)

        self.log.info("The older output spent in the same block as the new key: the same stop")
        n0.invalidateblock(h_own)
        n0.prioritisetransaction(txid=own, fee_delta=-10 * COIN)
        spend = new.withdrawstake(spent_with)["txid"]
        fourth = n0.getblsregistration(Key().wif, spent_with)
        again = new.registerstake(spent_with, STAKE, UNBONDING, None, fourth["blspubkey"], fourth["pop"])["txid"]
        h_same = self.produce_on(n0)
        block = n0.getblock(h_same)["tx"]
        assert spend in block and again in block
        assert_equal(n0.getbestblockhash(), h_same)
        for node in (n1, n2):
            assert_equal(node.submitblock(n0.getblock(h_same, 0)), "bad-stake-bls-pop")
            assert_equal(node.getbestblockhash(), fork)

        self.log.info("The node with the rule goes on; the nodes without it stay where they stopped")
        for _ in range(3):
            self.produce_on(n0)
        for node in (n1, n2):
            node.submitblock(n0.getblock(n0.getbestblockhash(), 0))
            assert_equal(node.getbestblockhash(), fork)
        self.log.info("  stopped at height %d, one below the block that replaced a key; the rule's node is at %d"
                      % (n1.getblockcount(), n0.getblockcount()))


if __name__ == '__main__':
    PosStakeAuthMixedTest().main()
