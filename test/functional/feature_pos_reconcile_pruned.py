#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A stalled node pruned below the fork of a genuine rival keeps its finalized block.

Finality reconciliation validates a rival branch by undoing this node's own
blocks down to the fork on scratch state. A node that has pruned those blocks'
undo data cannot do that, so it releases nothing and stays where it is, up and
answering; it must not try the reorganization and fail on a block it no longer
has.

-checkblockindex is off for the pruned node: with it, the block-index check
asserts when a pruned node holds a rival branch (a separate, known issue).

Topology: node0 = parent ("Bitcoin"); node1 = the pruned stalled node; node2
builds the rival branch.
"""
import os
import shutil
import time

from test_framework.address import byte_to_base58
from test_framework.key import ECKey
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, get_auth_cookie, get_datadir_path, p2p_port, rpc_port

PARENT_BLOCK_SECONDS = 600
PATIENCE = 60
OWN_BLOCKS = 900


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    return byte_to_base58(k.get_bytes() + b'\x01', 239), k.get_pubkey().get_bytes().hex()


class PosReconcilePrunedTest(BitcoinTestFramework):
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
            pruned = ["-prune=1", "-fastprune=1", "-checkblockindex=0"] if i == 1 else []
            return ["-validatepegin=0", "-anyonecanspendaremine=1", "-signblockscript=51",
                    "-con_pos=1", "-posvrf=1", "-posbls=1", "-pospubliccommittee=1", "-poscommitteesize=3", "-posslotinterval=1",
                    "-con_max_block_sig_size=4000", "-con_blocksubsidy=5000000000", "-posfinalitydelayms=200",
                    "-posreconcilepatience=%d" % PATIENCE, "-maxtipage=100000000",
                    "-con_bitcoin_anchor=1", "-validateanchor=1", "-anchorpollinterval=1", "-anchorminconf=1",
                    "-mainchainrpchost=127.0.0.1", "-mainchainrpcport=%d" % rpc_port(0),
                    "-mainchainrpcuser=%s" % rpc_u, "-mainchainrpcpassword=%s" % rpc_p,
                    "-parentgenesisblockhash=%s" % parentgenesis, "-port=%d" % p2p_port(i), "-rpcport=%d" % rpc_port(i),
                    ] + pruned + stakers
        plain = ["-staker=%s:1" % pub for _, pub in self.stakers]
        self.add_nodes(2, [validator(1, plain), validator(2, plain)], chain=[chain, chain])
        self.start_node(2)
        specs = ["-staker=%s:1%s" % (pub, self.nodes[2].getblsregistration(wif)["spec"]) for wif, pub in self.stakers]
        self.stop_node(2)
        shutil.rmtree(os.path.join(self.nodes[2].datadir, chain))
        self.start_node(1, extra_args=validator(1, specs))
        self.start_node(2, extra_args=validator(2, specs))
        self.nodes[0].createwallet(wallet_name="w", descriptors=True)
        self.parent_addr = self.nodes[0].getnewaddress()

    def mine_parent(self, n):
        for _ in range(n):
            self.parent_time += PARENT_BLOCK_SECONDS
            self.nodes[0].setmocktime(self.parent_time)
            self.generatetoaddress(self.nodes[0], 1, self.parent_addr, sync_fun=self.no_op)

    def build_chain(self, node, count, skew=0):
        """`count` certified blocks, the node's clock moved only as far as each slot needs."""
        wifs = [w for w, _ in self.stakers]
        out = []
        t = max(int(time.time()), node.getblockheader(node.getbestblockhash())["time"]) + 1 + skew
        for _ in range(count):
            built = None
            while built is None:
                node.setmocktime(t)
                for wif in wifs:
                    try:
                        built = node.generateposblock(wif, [w for w in wifs if w != wif])
                        break
                    except Exception:
                        continue
                if built is None:
                    t += 1
            out.append(built["hash"])
            t = max(t, node.getblockheader(built["hash"])["time"]) + 1
        return out, t

    def run_test(self):
        stalled, builder = self.nodes[1], self.nodes[2]
        self.mine_parent(12)
        common, t = self.build_chain(builder, 20)
        stalled.setmocktime(t)
        self.connect_nodes(1, 2)
        self.sync_blocks([stalled, builder])
        self.disconnect_nodes(1, 2)
        fork_h = builder.getblockcount()

        self.log.info("The stalled node finalizes %d blocks of its own", OWN_BLOCKS)
        own, t = self.build_chain(stalled, OWN_BLOCKS)
        self.wait_until(lambda: stalled.getposfinality()["finalized_hash"] == own[-1], timeout=60)
        final = stalled.getposfinality()["finalized_hash"]

        self.log.info("A genuine rival branch from below what it will prune")
        rival, t_r = self.build_chain(builder, OWN_BLOCKS + 10, skew=5)
        stalled.setmocktime(max(t, t_r))
        for h in rival:
            res = stalled.submitblock(builder.getblock(h, 0))
            assert res in (None, "inconclusive", "duplicate"), res

        stalled.pruneblockchain(stalled.getblockcount() - 289)
        prune_h = stalled.getblockchaininfo()["pruneheight"]
        assert prune_h > fork_h + 1, prune_h

        self.log.info("Past the patience: it cannot undo its own blocks, so it stays, and stays up")
        with stalled.assert_debug_log(["cannot be read back"], unexpected_msgs=["releasing local finality", "Failed to disconnect block"],
                                      timeout=PATIENCE + 40):
            time.sleep(PATIENCE + 10)
        assert_equal(stalled.getbestblockhash(), own[-1])
        assert_equal(stalled.getposfinality()["finalized_hash"], final)


if __name__ == '__main__':
    PosReconcilePrunedTest().main()
