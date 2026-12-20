#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Below -posstakeauthheight every node names the same BLS key for a staker.

A staker's key is the one on its newest registering output, at every height. That is
safe below the height only because a block there may not give a staker a second key
(bad-stake-bls-conflict), so the newest key is the only one, which is what a node
without the rule names. This test holds the rule to that across the case that matters,
a reorganization back across the height after stakers registered again:

  * below the height a second key for a staker is refused, in the mempool and in a
    certified block, so each staker has one key there;
  * above it, stakers whose key was registered by another wallet register their own;
  * reorganized back below the height, the running node names each staker's remaining
    key, a restarted node names the same, and with --masterbin so does a binary built
    without the rule, on a copy of the same data;
  * reconsidered, the newest keys are in force again.
"""

import os
import shutil
import time

from test_framework.address import byte_to_base58
from test_framework.authproxy import JSONRPCException
from test_framework.key import ECKey
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut
from test_framework.pos_forge import forged_block, restore
from test_framework.script import CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import TestNode
from test_framework.util import assert_equal, assert_raises_rpc_error, pos_sign_after_share_lock

AUTH_HEIGHT = 25
UNBONDING = 5
FEE = 100_000
OP_TRUE = CScript([0x51])
COMMITTEE_STAKE = 1000 * COIN
STAKERS = 6


class Key:
    def __init__(self):
        self.k = ECKey()
        self.k.generate(compressed=True)
        self.wif = byte_to_base58(self.k.get_bytes() + b'\x01', 239)
        self.pub = self.k.get_pubkey().get_bytes().hex()


class PosStakeAuthLegacyTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--masterbin", default=None, help="a sequentiad built without the rule, to compare with")

    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.stakers = [Key() for _ in range(4)]
        self.common = [
            "-con_pos=1", "-poshardeningheight=0", "-posvrf=1", "-posbls=1", "-pospubliccommittee=1",
            "-poscommitteesize=4", "-posslotinterval=1", "-con_max_block_sig_size=8000",
            "-posunbonding=%d" % UNBONDING, "-signblockscript=51", "-con_blocksubsidy=0",
            "-initialfreecoins=1000000000000", "-con_connect_genesis_outputs=1", "-anyonecanspendaremine=1",
            "-validatepegin=0", "-acceptnonstdtxn=1", "-persistmempool=0", "-par=1", "-blindedaddresses=0",
            "-addresstype=bech32", "-changetype=bech32", "-checkblocks=0",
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
        self.start_node(0, extra_args=self.args())

    def args(self):
        return self.common + self.specs + ["-posstakeauthheight=%d" % AUTH_HEIGHT]

    def produce(self):
        node = self.nodes[0]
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

    def tx(self, outputs):
        txid, n, value = self.coins.pop()
        t = CTransaction()
        t.nVersion = 2
        t.vin = [CTxIn(COutPoint(int(txid, 16), n))]
        t.vout = [CTxOut(v, s) for v, s in outputs] + [CTxOut(value - sum(v for v, _ in outputs) - FEE, OP_TRUE), CTxOut(FEE)]
        return t, (txid, n)

    def stake_script(self, pub, reg):
        return bytes.fromhex(self.nodes[0].getstakescript(pub, UNBONDING, None, reg["blspubkey"], reg["pop"])["script"])

    def register(self, staker, reg, signed_by=None):
        """A registering output; with a statement when `signed_by` is the staker."""
        script = self.stake_script(staker.pub, reg)
        txid, n, _ = self.coins[-1]
        outputs = [(COIN, script)]
        if signed_by:
            outputs.append((0, bytes.fromhex(self.nodes[0].getblsauthorization(signed_by.wif, script.hex(), txid, n, 0)["script"])))
        return self.tx(outputs)[0]

    def send(self, t):
        txid = self.nodes[0].sendrawtransaction(t.serialize().hex())
        self.produce()
        return txid

    def keys(self, node=None):
        info = (node or self.nodes[0]).getstakerinfo(True, True)
        return {s.pub: info.get(s.pub, {}).get("blspubkey", "") for s in self.registered}

    def run_test(self):
        node = self.nodes[0]
        self.produce()
        genesis = node.getblock(node.getblockhash(0), 2)
        first = next((tx["txid"], o["n"], int(o["value"] * COIN)) for tx in genesis["tx"] for o in tx["vout"]
                     if o["scriptPubKey"]["hex"] == "51" and o.get("value", 0) > 0)
        self.coins = [first]
        fan, _ = self.tx([(100 * COIN, OP_TRUE)] * 30)
        fan_id = self.send(fan)
        self.coins = [(fan_id, i, 100 * COIN) for i in range(30)]

        self.log.info("Below the height: each staker has one key; half of them registered from another key")
        alt_key = Key()
        self.registered = [Key() for _ in range(STAKERS)]
        below = {}
        for i, s in enumerate(self.registered):
            earlier = i % 2 == 0
            reg = node.getblsregistration((alt_key if earlier else s).wif)
            self.send(self.register(s, reg))
            below[s.pub] = reg["blspubkey"]
        assert_equal(self.keys(), below)

        self.log.info("Below the height a second key for a staker is refused, in the mempool and in a block")
        second = self.register(self.registered[1], node.getblsregistration(Key().wif))
        assert_raises_rpc_error(-26, "bad-stake-bls-conflict", node.sendrawtransaction, second.serialize().hex())
        base = self.produce()
        forged = forged_block(node, base, [second.serialize().hex()], self.last_leader, [s.wif for s in self.stakers])
        assert_equal(node.submitblock(forged["hex"]), "bad-stake-bls-conflict")
        restore(node, base, self.wait_until)

        while node.getblockcount() < AUTH_HEIGHT - 1:
            self.produce()
        self.log.info("From the height those stakers register their own key")
        newest = dict(below)
        for i, s in enumerate(self.registered):
            if i % 2 == 0:
                reg = node.getblsregistration(s.wif)
                self.send(self.register(s, reg, signed_by=s))
                newest[s.pub] = reg["blspubkey"]
        assert node.getblockcount() >= AUTH_HEIGHT
        assert_equal(self.keys(), newest)
        tip = node.getbestblockhash()

        self.log.info("Reorganized back below the height, the running node names each staker's remaining key")
        node.invalidateblock(node.getblockhash(AUTH_HEIGHT - 1))
        assert_equal(node.getblockcount(), AUTH_HEIGHT - 2)
        assert_equal(self.keys(), below)
        self.log.info("A restarted node names the same")
        self.stop_node(0)
        if self.options.masterbin:
            # On a copy, and while this node is down: the copy keeps its ports.
            copy = os.path.join(self.options.tmpdir, "master_copy")
            shutil.copytree(node.datadir, copy)
            self.compare_with_master(copy, below)
        self.start_node(0, extra_args=self.args())
        node = self.nodes[0]
        assert_equal(node.getblockcount(), AUTH_HEIGHT - 2)
        assert_equal(self.keys(), below)

        self.log.info("Reconsidered, the newest keys are in force again, before and after a restart")
        node.reconsiderblock(tip)
        self.wait_until(lambda: node.getbestblockhash() == tip, timeout=30)
        assert_equal(self.keys(), newest)
        self.restart_node(0, extra_args=self.args())
        assert_equal(self.keys(), newest)

    def compare_with_master(self, copy, expected):
        self.log.info("A binary without the rule names the same keys on the same data")
        master = TestNode(0, copy, chain=self.chain, rpchost=None, timewait=self.rpc_timeout,
                          timeout_factor=self.options.timeout_factor, bitcoind=self.options.masterbin,
                          bitcoin_cli=self.options.bitcoincli, coverage_dir=None, cwd=self.options.tmpdir,
                          extra_args=self.common + self.specs, use_valgrind=False, descriptors=self.options.descriptors)
        master.start()
        try:
            master.wait_for_rpc_connection()
            assert_equal(master.getblockcount(), AUTH_HEIGHT - 2)
            assert_equal(self.keys(master), expected)
            self.log.info("  identical for all %d stakers" % len(expected))
        finally:
            if master.rpc_connected:
                master.stop_node(wait=0)
            else:
                master.process.terminate()
            master.wait_until_stopped()


if __name__ == '__main__':
    PosStakeAuthLegacyTest().main()
