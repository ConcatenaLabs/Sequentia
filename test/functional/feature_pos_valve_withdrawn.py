#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The Bitcoin condition withdrawn after the stop (§8, §18).

node0 is the parent ("Bitcoin") chain; four producers, one committee key each
(quorum three), on an anchored chain with the round-certificate height N. Two
are stopped and the height stalls; Bitcoin then meets the condition, the two
members stop, give their escape signatures, and the escape block connects. The
condition is then withdrawn: a longer branch, on which the condition is not met,
replaces the three parent blocks. The escape block's anchor is gone, so it
drops, and the height is open again at its parent. A third member comes back.
Pass: the rounds run again and the height is quorum-certified, not escaped a
second time.
"""

import os
import shutil
import time

from test_framework.address import byte_to_base58
from test_framework.key import ECKey
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, get_auth_cookie, get_datadir_path, p2p_port, rpc_port

N = 3
COMMITTEE = 4
PARENT_BLOCK_SECONDS = 600
PARENT_WARMUP_BLOCKS = 12


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    return byte_to_base58(k.get_bytes() + b'\x01', 239), k.get_pubkey().get_bytes().hex()


class PosValveWithdrawnTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1 + COMMITTEE
        self.stakers = [make_staker() for _ in range(COMMITTEE)]

    def producer_args(self, i, extra=()):
        return [
            "-port=%d" % p2p_port(i), "-rpcport=%d" % rpc_port(i),
            "-validatepegin=0", "-anyonecanspendaremine=1", "-signblockscript=51",
            "-con_pos=1", "-posvrf=1", "-posbls=1", "-pospubliccommittee=1", "-poscommitteesize=%d" % COMMITTEE,
            "-posslotinterval=1", "-posblockspacing=5", "-posblockspacingheight=1", "-con_max_block_sig_size=8000",
            "-con_blocksubsidy=0", "-initialfreecoins=1000000000000", "-con_connect_genesis_outputs=1",
            "-acceptnonstdtxn=1", "-par=1",
            "-con_bitcoin_anchor=1", "-validateanchor=1", "-anchorpollinterval=1", "-anchorminconf=1",
            "-mainchainrpchost=127.0.0.1", "-mainchainrpcport=%d" % rpc_port(0),
            "-mainchainrpcuser=%s" % self.rpc_u, "-mainchainrpcpassword=%s" % self.rpc_p,
            "-parentgenesisblockhash=%s" % self.parentgenesis, "-debug=validation",
            "-con_pos_round_certs_height=%d" % N,
        ] + list(extra) + getattr(self, "specs", [])

    def setup_network(self, split=False):
        self.nodes = []
        chain = "elementsregtest"
        parent_args = ["-port=%d" % p2p_port(0), "-rpcport=%d" % rpc_port(0), "-validatepegin=0", "-initialfreecoins=0",
                       "-con_blocksubsidy=5000000000", "-anyonecanspendaremine=1", "-signblockscript=51"]
        self.add_nodes(1, [parent_args], chain=[chain])
        self.start_node(0)
        self.parentgenesis = self.nodes[0].getblockhash(0)
        self.parent_time = self.nodes[0].getblockheader(self.parentgenesis)['time']
        self.rpc_u, self.rpc_p = get_auth_cookie(get_datadir_path(self.options.tmpdir, 0), chain)
        self.nodes[0].createwallet(wallet_name="w", descriptors=True)
        self.advance_parent(PARENT_WARMUP_BLOCKS)
        self.add_nodes(COMMITTEE, [self.producer_args(i) for i in range(1, 1 + COMMITTEE)], chain=[chain] * COMMITTEE)
        self.start_node(1, extra_args=self.producer_args(1, ["-staker=%s:1" % pub for _, pub in self.stakers]))
        self.specs = ["-staker=%s:1%s" % (pub, self.nodes[1].getblsregistration(wif)["spec"]) for wif, pub in self.stakers]
        self.stop_node(1)
        shutil.rmtree(os.path.join(self.nodes[1].datadir, chain))
        for i in range(1, 1 + COMMITTEE):
            self.start_node(i, extra_args=self.producer_args(i, ["-posproducer", "-posproducerkey=%s" % self.stakers[i - 1][0]]))
        for a in range(1, 1 + COMMITTEE):
            for b in range(a + 1, 1 + COMMITTEE):
                self.connect_nodes(a, b)

    def advance_parent(self, blocks):
        parent = self.nodes[0]
        addr = parent.getnewaddress()
        for _ in range(blocks):
            self.parent_time += PARENT_BLOCK_SECONDS
            parent.setmocktime(self.parent_time)
            self.generatetoaddress(parent, 1, addr, sync_fun=self.no_op)

    def replace_condition(self, condition):
        """The three blocks give way to a branch of four, as Bitcoin drops a block only
        for a branch with more work. Its blocks carry the earliest time the parent
        chain accepts (one second past the median), so its median time barely moves
        and the condition is not met on it either."""
        parent = self.nodes[0]
        parent.invalidateblock(condition[0])
        addr = parent.getnewaddress()
        for _ in range(len(condition) + 1):
            parent.setmocktime(parent.getblockheader(parent.getbestblockhash())["mediantime"] + 1)
            self.generatetoaddress(parent, 1, addr, sync_fun=self.no_op)
        parent.reconsiderblock(condition[0])
        assert parent.getblockheader(condition[-1])["confirmations"] == -1
        parent.setmocktime(self.parent_time)

    def witness(self, node, height):
        return node.getblock(node.getblockhash(height))["signblock_witness_asm"].split()

    def run_test(self):
        online = self.nodes[1:3]
        parent = self.nodes[0]
        self.log.info("All four up: rounds certify past N")
        self.wait_until(lambda: all(n.getblockcount() >= N + 2 for n in self.nodes[1:]), timeout=300)
        self.log.info("Two members stop: the height stalls")
        self.stop_node(3)
        self.stop_node(4)
        time.sleep(5)
        stalled = max(n.getblockcount() for n in online)
        p = online[0].getblockhash(stalled)
        time.sleep(20)
        assert_equal(max(n.getblockcount() for n in online), stalled)
        self.log.info("Bitcoin meets the condition: the escape block")
        before = parent.getblockcount()
        self.advance_parent(3)
        condition_blocks = [parent.getblockhash(h) for h in range(before + 1, before + 4)]
        self.wait_until(lambda: all(n.getblockcount() > stalled for n in online), timeout=240)
        h = stalled + 1
        esc = online[0].getblockhash(h)
        assert_equal(self.witness(online[0], h)[1], "86")
        self.log.info("The condition withdrawn: a longer branch replaces the three parent blocks")
        self.replace_condition(condition_blocks)
        self.wait_until(lambda: all(n.getbestblockhash() == p for n in online), timeout=120)
        self.log.info("The escape block %s dropped on both; a third member comes back" % esc[:16])
        self.start_node(3, extra_args=self.producer_args(3, ["-posproducer", "-posproducerkey=%s" % self.stakers[2][0]]))
        for j in (1, 2):
            self.connect_nodes(3, j)
        self.wait_until(lambda: all(self.nodes[i].getblockcount() >= h for i in (1, 2, 3)), timeout=600)
        x = online[0].getblockhash(h)
        assert x != esc
        w = self.witness(online[0], h)
        assert w[1] != "86", w
        assert online[0].getblockheader(x)["poscertified"]
        for i in (2, 3):
            assert_equal(self.nodes[i].getblockhash(h), x)
        self.log.info("Height %d quorum-certified in rounds (%s) after the withdrawn condition" % (h, x[:16]))


if __name__ == '__main__':
    PosValveWithdrawnTest().main()
