#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A quorum back after a long outage certifies the height in rounds (§8).

node0 is the parent ("Bitcoin") chain. Four producers hold one committee key
each (four seats, quorum three) on an anchored chain with the round-certificate
height N. With all four up the chain certifies past N. Then all four stop, the
parent chain moves three blocks and 1,800 s of median time (the Bitcoin
condition), and the outage lasts long enough for the next height's rounds to
reach the cap (120 s rounds). The members come back one by one, 20 s apart, over
60 s. Each enters the height with the condition already holding, so it votes in
the first two rounds it joins before it would escape-sign. A quorum is back
inside that span, and the height certifies in rounds rather than as an escape
block.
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
OUTAGE_SECONDS = 530
RETURN_GAP_SECONDS = 20


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    return byte_to_base58(k.get_bytes() + b'\x01', 239), k.get_pubkey().get_bytes().hex()


class PosRoundQuorumReturnTest(BitcoinTestFramework):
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

    def witness(self, node, height):
        return node.getblock(node.getblockhash(height))["signblock_witness_asm"].split()

    def run_test(self):
        members = list(range(1, 1 + COMMITTEE))
        self.log.info("All four up: rounds certify past N")
        self.wait_until(lambda: all(n.getblockcount() >= N + 2 for n in self.nodes[1:]), timeout=300)
        self.log.info("All four stop; Bitcoin moves three blocks and 1,800 s of median time")
        for i in members:
            self.stop_node(i)
        tip = self.nodes[1]
        self.advance_parent(3)
        # The next height's origin is the tip's stamp; past 514 s its rounds run
        # at the cap, 120 s each, the setting of a long halt.
        time.sleep(OUTAGE_SECONDS)
        self.log.info("The members return 20 s apart, over 60 s")
        back = []
        for k, i in enumerate(members):
            if k:
                time.sleep(RETURN_GAP_SECONDS)
            self.start_node(i, extra_args=self.producer_args(i, ["-posproducer", "-posproducerkey=%s" % self.stakers[i - 1][0]]))
            for j in back:
                self.connect_nodes(i, j)
            back.append(i)
        stalled = self.nodes[1].getblockcount()
        h = stalled + 1
        self.wait_until(lambda: all(self.nodes[i].getblockcount() >= h for i in members), timeout=900)
        w = self.witness(self.nodes[1], h)
        assert w[1] != "86", w  # not the escape form
        header = self.nodes[1].getblockheader(self.nodes[1].getblockhash(h))
        assert header["poscertified"], header
        for i in members:
            assert_equal(self.nodes[i].getblockhash(h), self.nodes[1].getblockhash(h))
        escaped = []
        for i in members:
            with open(self.nodes[i].debug_log_path, encoding="utf-8") as f:
                log = f.read()
            # Joining counted from its daemon's first answer since it came back.
            assert "the Bitcoin daemon's first answer since entry" in log and "no vote from round" in log, i
            if "escape signature on" in log:
                escaped.append(i)
        self.log.info("Height %d certified in rounds on all four (members that escape-signed first: %s)" % (h, escaped or "none"))


if __name__ == '__main__':
    PosRoundQuorumReturnTest().main()
