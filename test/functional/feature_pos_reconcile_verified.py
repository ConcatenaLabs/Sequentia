#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Finality reconciliation releases only on a rival branch validated here.

A node whose finality has stalled past the patience is given a rival branch
whose headers claim a full quorum but whose aggregate signatures are wrong: it
keeps its finalized block, and drops the bad bodies so the real ones can still
arrive. It is then given a real certified rival branch, which passes the ordinary
block validation on scratch state from the fork up: it releases and adopts it.

Topology: node0 = parent ("Bitcoin"); node1 = the stalled node; node2 builds the
rival branches with the three staker keys and is never connected to node1
after the common prefix.
"""
import os
import shutil
import time

from test_framework.address import byte_to_base58
from test_framework.authproxy import JSONRPCException
from test_framework.key import ECKey
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, get_auth_cookie, get_datadir_path, p2p_port, pos_sign_after_share_lock, rpc_port

PARENT_BLOCK_SECONDS = 600
PATIENCE = 60
RIVAL_BLOCKS = 4


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    return byte_to_base58(k.get_bytes() + b'\x01', 239), k.get_pubkey().get_bytes().hex()


def compact_at(raw, o):
    n = raw[o]
    if n < 253:
        return n, o + 1
    if n == 253:
        return int.from_bytes(raw[o + 1:o + 3], "little"), o + 3
    return int.from_bytes(raw[o + 1:o + 5], "little"), o + 5


def with_corrupt_aggregate(block_hex):
    """The block with one bit of its BLS aggregate flipped. The block hash leaves the certificate out."""
    raw = bytearray.fromhex(block_hex)
    n, o = compact_at(raw, 112)         # the challenge
    o += n
    _, o = compact_at(raw, o)           # the solution: <leader sig> <aggregate> ...
    o += 1 + raw[o]
    if raw[o] == 0x4c:                  # OP_PUSHDATA1
        o += 1
    assert_equal(raw[o], 96)
    raw[o + 1 + 40] ^= 0x01
    return raw.hex()


class PosReconcileVerifiedTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.stakers = [make_staker() for _ in range(3)]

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
                    "-con_pos=1", "-posvrf=1", "-posbls=1", "-pospubliccommittee=1", "-poscommitteesize=3", "-posslotinterval=1",
                    "-con_max_block_sig_size=4000", "-con_blocksubsidy=5000000000", "-posfinalitydelayms=200",
                    "-posreconcilepatience=%d" % PATIENCE,
                    "-con_bitcoin_anchor=1", "-validateanchor=1", "-anchorpollinterval=1", "-anchorminconf=1",
                    "-mainchainrpchost=127.0.0.1", "-mainchainrpcport=%d" % rpc_port(0),
                    "-mainchainrpcuser=%s" % rpc_u, "-mainchainrpcpassword=%s" % rpc_p,
                    "-parentgenesisblockhash=%s" % parentgenesis, "-port=%d" % p2p_port(i), "-rpcport=%d" % rpc_port(i),
                    ] + stakers
        plain = ["-staker=%s:1" % pub for _, pub in self.stakers]
        self.add_nodes(2, [validator(1, plain), validator(2, plain)], chain=[chain, chain])
        self.start_node(1)
        specs = ["-staker=%s:1%s" % (pub, self.nodes[1].getblsregistration(wif)["spec"]) for wif, pub in self.stakers]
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

    def mint(self, node):
        last = None
        for wif, _ in self.stakers:
            try:
                return pos_sign_after_share_lock(node.generateposblock, wif, [w for w, _ in self.stakers if w != wif])["hash"]
            except JSONRPCException as e:
                last = e
        raise AssertionError("no staker could mint a block: %s" % last)

    def branch(self, node, n):
        out = []
        for _ in range(n):
            out.append(self.mint(node))
            time.sleep(1.1)      # a new stamp, so a second branch has other hashes
        return out

    def run_test(self):
        _, stalled, builder = self.nodes
        self.mine_parent(6)
        self.mint(stalled)
        self.connect_nodes(1, 2)
        self.sync_blocks([stalled, builder])
        self.disconnect_nodes(1, 2)
        fork_tip = builder.getbestblockhash()

        self.log.info("The stalled node finalizes its own block")
        own = self.mint(stalled)
        self.wait_until(lambda: stalled.getposfinality().get("finalized_hash") == own, timeout=30)
        final_h = stalled.getposfinality()["finalized_height"]

        self.log.info("A rival branch whose certificates are forged")
        # A block is stamped at its slot's opening or now, whichever is later:
        # let the clock pass the stalled node's own stamp, or the builder makes
        # the very same block.
        own_time = stalled.getblockheader(own)["time"]
        self.wait_until(lambda: time.time() > own_time + 1.5, timeout=60)
        forged = self.branch(builder, RIVAL_BLOCKS)
        assert own not in forged
        forged_raw = [with_corrupt_aggregate(builder.getblock(h, 0)) for h in forged]
        builder.invalidateblock(forged[0])
        assert_equal(builder.getbestblockhash(), fork_tip)
        for raw in forged_raw:
            stalled.submitblock(raw)
        assert any(t["hash"] == forged[-1] for t in stalled.getchaintips())

        self.log.info("Negative: past the patience the forged branch releases nothing")
        with stalled.assert_debug_log(["no verified rival certificate yet", "bad-posbls-agg-invalid"],
                                      unexpected_msgs=["releasing local finality"], timeout=PATIENCE + 30):
            time.sleep(PATIENCE + 8)
        assert_equal(stalled.getposfinality()["finalized_hash"], own)
        assert_equal(stalled.getbestblockhash(), own)

        self.log.info("Positive: a real certified rival branch is verified and adopted")
        real = self.branch(builder, RIVAL_BLOCKS)
        assert not set(real) & set(forged)
        with stalled.assert_debug_log(["releasing local finality"], timeout=60):
            for h in real:
                stalled.submitblock(builder.getblock(h, 0))
            self.wait_until(lambda: stalled.getbestblockhash() == real[-1], timeout=60)
        self.wait_until(lambda: stalled.getposfinality()["finalized_height"] > final_h, timeout=30)


if __name__ == '__main__':
    PosReconcileVerifiedTest().main()
