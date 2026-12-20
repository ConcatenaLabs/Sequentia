#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Finality reconciliation verifies a rival whose certificates need a key the rival itself registered.

A staker S holds a committee seat through an on-chain registration whose BLS key
it cannot sign with. On a rival branch S replaces that key with its own, by a
registration that carries its signed statement, and then signs the rival's next
blocks. A node whose finality has stalled on another branch can verify those
certificates only if its walk applies the replacement, statement and all, on
its scratch copy of the stake registry: the key in force for S changes inside
the walk, from the old key in the node's own registry to the new one.

Topology: node0 = parent ("Bitcoin"); node1 = the stalled node; node2 builds the
rival branch and is never connected to node1 after the common prefix.
"""
import os
import shutil
import time

from test_framework.address import byte_to_base58
from test_framework.authproxy import JSONRPCException
from test_framework.key import ECKey
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut, CTxOutAsset
from test_framework.script import CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, get_auth_cookie, get_datadir_path, p2p_port, pos_sign_after_share_lock, rpc_port

PARENT_BLOCK_SECONDS = 600
PATIENCE = 60
RIVAL_BLOCKS = 4
UNBONDING = 5
WEIGHT = 1000
FEE = 100_000
OP_TRUE = CScript([0x51])


class Key:
    def __init__(self):
        self.k = ECKey()
        self.k.generate(compressed=True)
        self.wif = byte_to_base58(self.k.get_bytes() + b'\x01', 239)
        self.pub = self.k.get_pubkey().get_bytes().hex()


class PosReconcileKeyRotationTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.committee = [Key() for _ in range(3)]   # configured stakers
        self.s = Key()                               # the staker registered on chain

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self, split=False):
        self.nodes = []
        chain = "elementsregtest"
        self.add_nodes(1, [["-port=%d" % p2p_port(0), "-rpcport=%d" % rpc_port(0), "-validatepegin=0", "-initialfreecoins=0",
                            "-con_blocksubsidy=5000000000", "-anyonecanspendaremine=1", "-signblockscript=51"]], chain=[chain])
        self.start_node(0)
        parentgenesis = self.nodes[0].getblockhash(0)
        self.parent_time = self.nodes[0].getblockheader(parentgenesis)["time"]
        rpc_u, rpc_p = get_auth_cookie(get_datadir_path(self.options.tmpdir, 0), chain)

        def validator(i, stakers):
            return ["-validatepegin=0", "-anyonecanspendaremine=1", "-signblockscript=51",
                    "-con_pos=1", "-posvrf=1", "-posbls=1", "-pospubliccommittee=1", "-poscommitteesize=4", "-posslotinterval=1",
                    "-posunbonding=%d" % UNBONDING, "-con_max_block_sig_size=8000", "-con_blocksubsidy=0",
                    "-initialfreecoins=1000000000000", "-con_connect_genesis_outputs=1", "-acceptnonstdtxn=1",
                    "-blindedaddresses=0", "-par=1", "-posfinalitydelayms=200",
                    "-posreconcilepatience=%d" % PATIENCE,
                    "-con_bitcoin_anchor=1", "-validateanchor=1", "-anchorpollinterval=1", "-anchorminconf=1",
                    "-mainchainrpchost=127.0.0.1", "-mainchainrpcport=%d" % rpc_port(0),
                    "-mainchainrpcuser=%s" % rpc_u, "-mainchainrpcpassword=%s" % rpc_p,
                    "-parentgenesisblockhash=%s" % parentgenesis, "-port=%d" % p2p_port(i), "-rpcport=%d" % rpc_port(i),
                    ] + stakers
        plain = ["-staker=%s:%d" % (c.pub, WEIGHT) for c in self.committee]
        self.add_nodes(2, [validator(1, plain), validator(2, plain)], chain=[chain, chain])
        self.start_node(1)
        specs = ["-staker=%s:%d%s" % (c.pub, WEIGHT, self.nodes[1].getblsregistration(c.wif)["spec"]) for c in self.committee]
        self.stop_node(1)
        shutil.rmtree(os.path.join(self.nodes[1].datadir, chain))
        self.start_node(1, extra_args=validator(1, specs))
        self.start_node(2, extra_args=validator(2, specs))
        self.nodes[0].createwallet(wallet_name="w", descriptors=True)
        self.parent_addr = self.nodes[0].getnewaddress()

    def mine_parent(self, n):
        for _ in range(n):
            self.parent_time += PARENT_BLOCK_SECONDS
            self.nodes[0].setmocktime(self.parent_time)
            self.generatetoaddress(self.nodes[0], 1, self.parent_addr, sync_fun=self.no_op)

    def mint(self, node, signers):
        wifs = [k.wif for k in signers]
        last = None
        for _ in range(60):
            for leader in wifs:
                try:
                    return pos_sign_after_share_lock(node.generateposblock, leader, [w for w in wifs if w != leader])["hash"]
                except JSONRPCException as e:
                    last = e
            time.sleep(0.5)
        raise AssertionError("no block: %s" % last)

    def build(self, outputs, coin):
        txid, n, value = coin
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(COutPoint(int(txid, 16), n))]
        rest = value - sum(v for v, _ in outputs) - FEE
        # The chain's own asset: a parent-chain genesis names another one than the framework's default.
        asset = CTxOutAsset(b"\x01" + bytes.fromhex(self.asset)[::-1])
        tx.vout = [CTxOut(v, s, asset) for v, s in outputs] + [CTxOut(rest, OP_TRUE, asset), CTxOut(FEE, b"", asset)]
        return tx

    def registration(self, node, bls_wif, coin):
        """S's staking output carrying the BLS key derived from `bls_wif`, with S's own statement."""
        r = node.getblsregistration(bls_wif, self.s.pub)
        script = bytes.fromhex(node.getstakescript(self.s.pub, UNBONDING, None, r["blspubkey"], r["pop"])["script"])
        auth = node.getblsauthorization(self.s.wif, script.hex(), coin[0], coin[1], 0)
        return self.build([(WEIGHT, script), (0, bytes.fromhex(auth["script"]))], coin), r["blspubkey"]

    def key_of_s(self, node):
        return node.getstakerinfo(True).get(self.s.pub, {}).get("blspubkey", "")

    def run_test(self):
        _, stalled, builder = self.nodes
        self.mine_parent(6)
        self.mint(stalled, self.committee)
        genesis = stalled.getblock(stalled.getblockhash(0), 2)
        first, self.asset = next(((tx["txid"], o["n"], int(o["value"] * COIN)), o["asset"]) for tx in genesis["tx"] for o in tx["vout"]
                                 if o["scriptPubKey"]["hex"] == "51" and o.get("value", 0) > 0)
        fan = self.build([(100 * COIN, OP_TRUE)] * 4, first)
        fan_id = stalled.sendrawtransaction(fan.serialize().hex())
        self.mint(stalled, self.committee)
        coins = [(fan_id, i, 100 * COIN) for i in range(4)]

        self.log.info("S holds a seat under a key it cannot sign with")
        old_tx, old_key = self.registration(stalled, Key().wif, coins[0])
        stalled.sendrawtransaction(old_tx.serialize().hex())
        self.mint(stalled, self.committee)
        assert_equal(self.key_of_s(stalled), old_key)
        self.connect_nodes(1, 2)
        self.sync_blocks([stalled, builder])
        self.disconnect_nodes(1, 2)
        assert_equal(self.key_of_s(builder), old_key)
        fork_tip = builder.getbestblockhash()

        self.log.info("The stalled node finalizes its own block")
        own = self.mint(stalled, self.committee)
        self.wait_until(lambda: stalled.getposfinality().get("finalized_hash") == own, timeout=30)
        final_h = stalled.getposfinality()["finalized_height"]
        own_time = stalled.getblockheader(own)["time"]
        self.wait_until(lambda: time.time() > own_time + 1.5, timeout=60)

        self.log.info("The rival: S replaces its key with its own, then signs every block above")
        new_tx, new_key = self.registration(builder, self.s.wif, coins[1])
        assert new_key != old_key
        new_txid = builder.sendrawtransaction(new_tx.serialize().hex())
        rival = [self.mint(builder, self.committee)]
        assert new_txid in builder.getblock(rival[0])["tx"]
        assert_equal(self.key_of_s(builder), new_key)
        for _ in range(RIVAL_BLOCKS - 1):
            time.sleep(1.1)
            rival.append(self.mint(builder, self.committee + [self.s]))
        sigs = [builder.getblockheader(h)["poscountersigs"] for h in rival]
        self.log.info("rival countersignatures: %s", sigs)
        assert_equal(sigs[1:], [4] * (RIVAL_BLOCKS - 1))
        assert own not in rival and builder.getblockheader(rival[0])["previousblockhash"] == fork_tip

        self.log.info("The stalled node walks the rival, applies the replacement on scratch, and releases")
        assert_equal(self.key_of_s(stalled), old_key)
        with stalled.assert_debug_log(["validated from the fork", "releasing local finality"],
                                      unexpected_msgs=["bad-posbls-agg-invalid"], timeout=PATIENCE + 60):
            for h in rival:
                stalled.submitblock(builder.getblock(h, 0))
            self.wait_until(lambda: stalled.getbestblockhash() == rival[-1], timeout=PATIENCE + 60)
        assert_equal(self.key_of_s(stalled), new_key)
        self.wait_until(lambda: stalled.getposfinality()["finalized_height"] > final_h, timeout=30)


if __name__ == '__main__':
    PosReconcileKeyRotationTest().main()
