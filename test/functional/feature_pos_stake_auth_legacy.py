#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Below -posstakeauthheight a staker's BLS key resolves as it does without the rule.

"The newest registering output decides" is part of the rule, so it must do nothing
before the height, whatever the UTXO set holds: otherwise an upgraded node and one
without the rule could name different keys for a committee member before activation.

A UTXO set with two BLS keys for one staker cannot be made under the old rules, so it is
made here on a chain where the rule is on from the first block, and the node is then
restarted with the activation height moved above the tip. That is a chain whose history
is below the height and whose UTXO set holds the conflict.

  * below the height the key is the one a rebuild without the rule finds, the last
    registering output in coin-database order, for every staker;
  * with --masterbin, a binary built without the rule reports identical keys;
  * from the height the newest registering output decides;
  * a reorganization back below the height, and a restart, restore the old resolution.
"""

import os
import shutil
import time

from test_framework.address import byte_to_base58
from test_framework.authproxy import JSONRPCException
from test_framework.key import ECKey
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut
from test_framework.script import CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import TestNode
from test_framework.util import assert_equal, pos_sign_after_share_lock

UNBONDING = 5
FEE = 100_000
OP_TRUE = CScript([0x51])
COMMITTEE_STAKE = 1000 * COIN
TWO_KEY_STAKERS = 8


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
        self.start_node(0, extra_args=self.args_with(1))

    def args_with(self, height):
        return self.common + self.specs + ["-posstakeauthheight=%d" % height]

    def produce(self):
        node = self.nodes[0]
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

    def register(self, staker, bls, n=0):
        node = self.nodes[0]
        txid, vout, value = self.coins.pop()
        auth = node.getblsauthorization(staker.wif, bls[0], txid, vout, 0)
        script = bytes.fromhex(node.getstakescript(staker.pub, UNBONDING, None, bls[0], bls[1])["script"])
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(COutPoint(int(txid, 16), vout))]
        tx.vout = [CTxOut(COIN, script), CTxOut(0, bytes.fromhex(auth["script"])),
                   CTxOut(value - COIN - FEE, OP_TRUE), CTxOut(FEE)]
        out = node.sendrawtransaction(tx.serialize().hex())
        self.produce()
        return out

    def keys(self, node=None):
        info = (node or self.nodes[0]).getstakerinfo(True)
        return {s.pub: info[s.pub]["blspubkey"] for s in self.two_key}

    def expected_below(self):
        """The key of each staker's last registering output in coin-database order."""
        return {s.pub: max(self.regs[s.pub], key=lambda r: bytes.fromhex(r[0])[::-1])[1] for s in self.two_key}

    def run_test(self):
        node = self.nodes[0]
        self.produce()
        genesis = node.getblock(node.getblockhash(0), 2)
        first = next((tx["txid"], o["n"], int(o["value"] * COIN)) for tx in genesis["tx"] for o in tx["vout"]
                     if o["scriptPubKey"]["hex"] == "51" and o.get("value", 0) > 0)
        fan = CTransaction()
        fan.nVersion = 2
        fan.vin = [CTxIn(COutPoint(int(first[0], 16), first[1]))]
        each = 100 * COIN
        n_coins = TWO_KEY_STAKERS * 2
        fan.vout = [CTxOut(each, OP_TRUE) for _ in range(n_coins)]
        fan.vout += [CTxOut(first[2] - each * n_coins - FEE, OP_TRUE), CTxOut(FEE)]
        fan_id = node.sendrawtransaction(fan.serialize().hex())
        self.produce()
        self.coins = [(fan_id, i, each) for i in range(n_coins)]

        self.log.info("A UTXO set with two BLS keys for each of %d stakers" % TWO_KEY_STAKERS)
        self.two_key = [Key() for _ in range(TWO_KEY_STAKERS)]
        self.regs = {}
        newest = {}
        for s in self.two_key:
            a, b = node.getblsregistration(Key().wif), node.getblsregistration(Key().wif)
            ta = self.register(s, (a["blspubkey"], a["pop"]))
            tb = self.register(s, (b["blspubkey"], b["pop"]))
            self.regs[s.pub] = [(ta, a["blspubkey"]), (tb, b["blspubkey"])]
            newest[s.pub] = b["blspubkey"]
        assert_equal(self.keys(), newest)

        expected = self.expected_below()
        differ = sum(1 for p in newest if newest[p] != expected[p])
        self.log.info("Rebuild order and height order disagree for %d of %d stakers" % (differ, TWO_KEY_STAKERS))
        assert differ > 0, "every staker resolved the same both ways: this run shows nothing"

        tip = node.getblockcount()
        activation = tip + 4
        self.log.info("Restarted with the activation height above the tip (%d, tip %d)" % (activation, tip))
        self.stop_node(0)
        if self.options.masterbin:
            # On a copy, and while this node is down: the copy keeps its ports.
            copy = os.path.join(self.options.tmpdir, "master_copy")
            shutil.copytree(node.datadir, copy)
            self.compare_with_master(copy, expected)
        self.start_node(0, extra_args=self.args_with(activation))
        node = self.nodes[0]
        assert_equal(node.getblockcount(), tip)
        assert_equal(self.keys(), expected)

        self.log.info("Blocks below the height keep the old resolution")
        while node.getblockcount() < activation - 2:
            self.produce()
            assert_equal(self.keys(), expected)

        self.log.info("From the height the newest registering output decides")
        before_height = node.getbestblockhash()
        self.produce()
        assert_equal(node.getblockcount(), activation - 1)
        assert_equal(self.keys(), newest)
        h = self.produce()
        assert_equal(node.getblockcount(), activation)
        assert_equal(self.keys(), newest)

        self.log.info("A reorganization back below the height restores the old resolution")
        node.invalidateblock(node.getblockhash(activation - 1))
        assert_equal(node.getbestblockhash(), before_height)
        assert_equal(self.keys(), expected)
        node.reconsiderblock(h)
        self.wait_until(lambda: node.getbestblockhash() == h, timeout=20)
        assert_equal(self.keys(), newest)

        self.log.info("A restart above the height keeps the newest")
        self.restart_node(0, extra_args=self.args_with(activation))
        assert_equal(self.keys(), newest)

    def compare_with_master(self, copy, below):
        self.log.info("A binary without the rule reports the same keys on the same UTXO set")
        extra = [a for a in self.common + self.specs]
        master = TestNode(0, copy, chain=self.chain, rpchost=None, timewait=self.rpc_timeout,
                          timeout_factor=self.options.timeout_factor, bitcoind=self.options.masterbin,
                          bitcoin_cli=self.options.bitcoincli, coverage_dir=None, cwd=self.options.tmpdir,
                          extra_args=extra, use_valgrind=False, descriptors=self.options.descriptors)
        master.start()
        try:
            master.wait_for_rpc_connection()
            info = master.getstakerinfo(True)
            theirs = {s.pub: info[s.pub]["blspubkey"] for s in self.two_key}
            assert_equal(theirs, below)
            self.log.info("  identical for all %d stakers" % len(theirs))
        finally:
            if master.rpc_connected:
                master.stop_node(wait=0)
            else:
                master.process.terminate()
            master.wait_until_stopped()


if __name__ == '__main__':
    PosStakeAuthLegacyTest().main()
