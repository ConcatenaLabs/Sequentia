#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A block below quorum whose anchor Bitcoin replaces inside its round.

Two of six members are online (quorum 4) and Bitcoin has opened the escaping-
stall gap, so at the end of the round in which they signed a block, the block
goes out below quorum. Bitcoin replaces that block's anchor inside the round:
the assembled block is refused (anchor-stale). The members then start the
height again, propose on Bitcoin's new branch and assemble that block once its
own round has ended, instead of waiting for the whole collection to run out.

The block at the height is anchored on Bitcoin's best chain, every member
signed at most the lost block and its replacement there, and no member that
signed the lost block signed another block that could stand on a Bitcoin
history with it.

--testnet-round-length runs the committee at the testnet's round length and
window (-posroundms=9450 -poswindowms=6750). The collection is CAP rounds long
either way; --no-bound only reports the time, for a build without the restart.

Topology: node0 = parent ("Bitcoin"); nodes 1-6 = members, one key each.
"""
import itertools
import os
import re
import shutil
import time

from test_framework.address import byte_to_base58
from test_framework.key import ECKey
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import get_auth_cookie, get_datadir_path, p2p_port, rpc_port

PARENT_BLOCK_SECONDS = 600
CAP = 10
SPACING_S = 20


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    return byte_to_base58(k.get_bytes() + b'\x01', 239), k.get_pubkey().get_bytes().hex()


class PosBelowQuorumLostAnchorTest(BitcoinTestFramework):
    def add_options(self, parser):
        parser.add_argument("--testnet-round-length", dest="testnet_round_length", default=False, action="store_true",
                            help="the testnet's round length and window (9450 and 6750 ms)")
        parser.add_argument("--no-bound", dest="no_bound", default=False, action="store_true",
                            help="report how long the height took instead of asserting the bound")

    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 7
        self.stakers = [make_staker() for _ in range(6)]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def base(self, i):
        return ["-port=%d" % p2p_port(i), "-rpcport=%d" % rpc_port(i), "-validatepegin=0", "-anyonecanspendaremine=1",
                "-signblockscript=51", "-con_pos=1", "-posvrf=1", "-posbls=1", "-pospubliccommittee=1",
                "-poscommitteesize=%d" % CAP, "-posslotinterval=1", "-posblockspacing=%d" % self.spacing_s,
                "-posblockspacingheight=1", "-poswindowms=%d" % self.window_ms, "-posroundms=%d" % self.round_ms,
                "-posexpraceheight=1", "-con_max_block_sig_size=8000", "-con_blocksubsidy=0",
                "-initialfreecoins=1000000000000", "-con_connect_genesis_outputs=1", "-par=1",
                "-con_bitcoin_anchor=1", "-validateanchor=1", "-anchorpollinterval=1", "-anchorminconf=1",
                "-mainchainrpchost=127.0.0.1", "-mainchainrpcport=%d" % rpc_port(0),
                "-mainchainrpcuser=%s" % self.rpc_u, "-mainchainrpcpassword=%s" % self.rpc_p,
                "-parentgenesisblockhash=%s" % self.parentgenesis, "-debug=validation"]

    def setup_network(self, split=False):
        if self.options.testnet_round_length:
            self.round_ms, self.window_ms = 9450, 6750
        else:
            self.round_ms, self.window_ms = 6000, 650
        self.spacing_s = SPACING_S
        self.nodes = []
        chain = "elementsregtest"
        self.add_nodes(1, [["-port=%d" % p2p_port(0), "-rpcport=%d" % rpc_port(0), "-validatepegin=0", "-initialfreecoins=0",
                            "-con_blocksubsidy=5000000000", "-anyonecanspendaremine=1", "-signblockscript=51"]], chain=[chain])
        self.start_node(0)
        self.parentgenesis = self.nodes[0].getblockhash(0)
        self.parent_time = self.nodes[0].getblockheader(self.parentgenesis)["time"]
        self.rpc_u, self.rpc_p = get_auth_cookie(get_datadir_path(self.options.tmpdir, 0), chain)
        self.nodes[0].createwallet(wallet_name="w", descriptors=True)
        self.parent_addr = self.nodes[0].getnewaddress()
        self.mine_parent(12)
        members = range(1, 7)
        self.add_nodes(6, [self.base(i) for i in members], chain=[chain] * 6)
        self.start_node(1, extra_args=self.base(1) + ["-staker=%s:1" % pub for _, pub in self.stakers])
        self.specs = ["-staker=%s:1%s" % (pub, self.nodes[1].getblsregistration(wif)["spec"]) for wif, pub in self.stakers]
        self.stop_node(1)
        shutil.rmtree(os.path.join(self.nodes[1].datadir, chain))
        for i in members:
            self.start_node(i, extra_args=self.member_args(i))
        for a, b in itertools.combinations(members, 2):
            self.connect_nodes(a, b)

    def member_args(self, i):
        return self.base(i) + self.specs + ["-posproducer=1", "-posproducerkey=%s" % self.stakers[i - 1][0]]

    def mine_parent(self, n):
        for _ in range(n):
            self.parent_time += PARENT_BLOCK_SECONDS
            self.nodes[0].setmocktime(self.parent_time)
            self.generatetoaddress(self.nodes[0], 1, self.parent_addr, sync_fun=self.no_op)

    def log_text(self, node):
        with open(node.debug_log_path, encoding="utf-8", errors="replace") as fh:
            return fh.read()

    def signed_at(self, node, height):
        pat = re.compile(r"PoS gossip: signed ([0-9a-f]{64}) at height %d \(round" % height)
        return pat.findall(self.log_text(node))

    def run_test(self):
        parent = self.nodes[0]
        m = self.nodes[1]
        self.wait_until(lambda: m.getblockcount() >= 2 and m.getblockheader(m.getbestblockhash())["poscertified"], timeout=180)
        h = m.getblockcount()
        H = h + 1

        self.log.info("Four of six members stop and Bitcoin opens the escaping-stall gap")
        for i in (3, 4, 5, 6):
            self.nodes[i].stop_node(wait_until_stopped=False)
        for i in (3, 4, 5, 6):
            self.nodes[i].wait_until_stopped()
        assert m.getblockcount() == h
        self.mine_parent(3)
        a_hash = parent.getbestblockhash()
        a_height = parent.getblockcount()
        time.sleep(2)       # past the members' anchor polls: what they propose from here is anchored on A
        marks = {i: os.path.getsize(self.nodes[i].debug_log_path) for i in (1, 2)}

        self.log.info("The two online members sign a block at %d anchored on Bitcoin's tip A", H)
        # A collection begun before A arrived carries an older anchor and cannot
        # go out below quorum; it runs out and restarts, and its re-proposals are
        # anchored on A.
        proposed = re.compile(r"PoS gossip: proposing block ([0-9a-f]{64}) at height %d " % H)

        def fresh_signed():
            fresh = set()
            for i in (1, 2):
                fresh |= set(proposed.findall(self.log_text(self.nodes[i])[marks[i]:]))
            return [b for b in self.signed_at(self.nodes[1], H) + self.signed_at(self.nodes[2], H) if b in fresh]
        collection_s = (self.window_ms + CAP * self.round_ms) / 1000
        self.wait_until(lambda: fresh_signed(), timeout=self.spacing_s + collection_s + 60)
        lost = set(self.signed_at(self.nodes[1], H) + self.signed_at(self.nodes[2], H))
        assert m.getblockcount() == h, "the height went out before its round ended"

        self.log.info("Bitcoin replaces that anchor inside the round")
        parent.invalidateblock(a_hash)
        self.mine_parent(2)
        t_rep = time.monotonic()
        self.wait_until(lambda: m.getblockcount() >= H, timeout=collection_s + 120)
        took = time.monotonic() - t_rep
        rounds = took * 1000 / self.round_ms
        y = m.getblockhash(H)
        hdr = m.getblockheader(y)
        y_anchor = m.getblock(y)["anchorheight"]
        self.log.info("block %s at %d, %.1f s (%.1f rounds of %d ms) after the replacement; anchored at %d; %d signature(s); collection %.1f s",
                      y[:16], H, took, rounds, self.round_ms, y_anchor, hdr["poscountersigs"], collection_s)

        assert y not in lost, "the block whose anchor Bitcoin replaced went out"
        assert parent.getblockhash(y_anchor) == m.getblock(y)["anchorhash"], "the block is not anchored on Bitcoin's best chain"
        assert y_anchor >= a_height, "the block could share a Bitcoin history with the lost one"
        assert 1 <= hdr["poscountersigs"] < 4
        restarted = [i for i in (1, 2) if "starting the height again" in self.log_text(self.nodes[i])]
        self.log.info("members that started the height again: %s", restarted)
        for i in (1, 2):
            signed = set(self.signed_at(self.nodes[i], H))
            self.log.info("member %d signed at %d: %s", i, H, sorted(s[:12] for s in signed))
            assert signed <= lost | {y}, "member %d signed a third block at the height" % i
        if not self.options.no_bound:
            assert restarted, "no member started the height again"
            assert took < collection_s / 2, "the height waited for the collection to run out (%.1f s of %.1f s)" % (took, collection_s)


if __name__ == '__main__':
    PosBelowQuorumLostAnchorTest().main()
