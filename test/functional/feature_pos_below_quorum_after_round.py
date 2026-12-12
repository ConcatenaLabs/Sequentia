#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Below quorum only after a round.

With every member online, three Bitcoin blocks between two Sequentia blocks do
not send a block out on its first signature: it certifies at quorum.

With the quorum gone and the escaping-stall gap open, a block goes out below
quorum, but never in the round in which its signers signed it: only once that
round has ended without a quorum.

A member that signs late in its round (here forced with -posdebugsigndelayms)
assembles below quorum only a full round after its own signature, not at the
round's end: the shares of the other members get a whole round to arrive.

Topology: node0 = parent ("Bitcoin"); nodes 1-4 = members, one key each. The
committee cap of 10 makes a collection 10 rounds long.
"""
from datetime import datetime
import itertools
import re
import shutil
import os
import time

from test_framework.address import byte_to_base58
from test_framework.key import ECKey
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, get_auth_cookie, get_datadir_path, p2p_port, rpc_port

PARENT_BLOCK_SECONDS = 600
ROUND_MS = 1500
WINDOW_MS = 500
CAP = 10
SIGN_DELAY_MS = 1000     # a signature this late in a 1,500 ms round


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    return byte_to_base58(k.get_bytes() + b'\x01', 239), k.get_pubkey().get_bytes().hex()


class PosBelowQuorumAfterRoundTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 5
        self.stakers = [make_staker() for _ in range(4)]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def base(self, i):
        return ["-port=%d" % p2p_port(i), "-rpcport=%d" % rpc_port(i), "-validatepegin=0", "-anyonecanspendaremine=1",
                "-signblockscript=51", "-con_pos=1", "-posvrf=1", "-posbls=1", "-pospubliccommittee=1",
                "-poscommitteesize=%d" % CAP, "-posslotinterval=1", "-posblockspacing=2", "-posblockspacingheight=1",
                "-poswindowms=%d" % WINDOW_MS, "-posroundms=%d" % ROUND_MS, "-posexpraceheight=1",
                "-con_max_block_sig_size=8000", "-con_blocksubsidy=0", "-initialfreecoins=1000000000000",
                "-con_connect_genesis_outputs=1", "-par=1", "-con_bitcoin_anchor=1", "-validateanchor=1",
                "-anchorpollinterval=1", "-anchorminconf=1", "-mainchainrpchost=127.0.0.1",
                "-mainchainrpcport=%d" % rpc_port(0), "-mainchainrpcuser=%s" % self.rpc_u,
                "-mainchainrpcpassword=%s" % self.rpc_p, "-parentgenesisblockhash=%s" % self.parentgenesis, "-debug=validation"]

    def setup_network(self, split=False):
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
        self.add_nodes(4, [self.base(i) for i in (1, 2, 3, 4)], chain=[chain] * 4)
        self.start_node(1, extra_args=self.base(1) + ["-staker=%s:1" % pub for _, pub in self.stakers])
        self.specs = ["-staker=%s:1%s" % (pub, self.nodes[1].getblsregistration(wif)["spec"]) for wif, pub in self.stakers]
        self.stop_node(1)
        shutil.rmtree(os.path.join(self.nodes[1].datadir, chain))
        for i in (1, 2, 3, 4):
            self.start_node(i, extra_args=self.member_args(i))
        for a, b in itertools.combinations((1, 2, 3, 4), 2):
            self.connect_nodes(a, b)

    def member_args(self, i, extra=()):
        return self.base(i) + self.specs + ["-posproducer=1", "-posproducerkey=%s" % self.stakers[i - 1][0]] + list(extra)

    def stamped(self, node, verb, height, block):
        """Times (seconds) of the node's `verb` lines for `block` at `height`."""
        pat = re.compile(r"^(\S+)Z .*PoS gossip: %s (?:block )?%s at height %d \(round" % (verb, block, height), re.M)
        with open(node.debug_log_path, encoding="utf-8", errors="replace") as fh:
            return [datetime.strptime(t, "%Y-%m-%dT%H:%M:%S.%f").timestamp() for t in pat.findall(fh.read())]

    def mine_parent(self, n):
        for _ in range(n):
            self.parent_time += PARENT_BLOCK_SECONDS
            self.nodes[0].setmocktime(self.parent_time)
            self.generatetoaddress(self.nodes[0], 1, self.parent_addr, sync_fun=self.no_op)

    def rounds(self, node, verb, height):
        """(block, round) for each line of `verb` at `height` in the node's log."""
        pat = re.compile(r"PoS gossip: %s (?:block )?([0-9a-f]{64}) at height %d \(round (\d+)" % (verb, height))
        with open(node.debug_log_path, encoding="utf-8", errors="replace") as fh:
            return [(m.group(1), int(m.group(2))) for m in pat.finditer(fh.read())]

    def run_test(self):
        m = self.nodes[1]
        self.wait_until(lambda: m.getblockcount() >= 2, timeout=120)

        self.log.info("Every member online: a three-block Bitcoin gap still certifies at quorum")
        for _ in range(3):
            self.sync_blocks(self.nodes[1:], timeout=60)
            h = m.getblockcount()
            before = m.getblock(m.getblockhash(h))["anchorheight"]
            self.mine_parent(3)
            self.wait_until(lambda: m.getblockcount() > h, timeout=60)
            block = m.getblockhash(h + 1)
            if m.getblock(block)["anchorheight"] - before < 3:
                continue    # proposed before this node's watcher saw the new tip
            hdr = m.getblockheader(block)
            assert hdr["poscertified"], "a block with a quorum online went out below it"

        self.log.info("Two of four members stop (quorum 3), and Bitcoin opens the gap")
        self.sync_blocks(self.nodes[1:], timeout=60)
        self.stop_node(3)
        self.stop_node(4)
        h = m.getblockcount()
        self.mine_parent(3)
        collection_s = (WINDOW_MS + CAP * ROUND_MS) / 1000
        self.wait_until(lambda: m.getblockcount() > h, timeout=4 * collection_s)
        block = m.getblockhash(h + 1)
        hdr = m.getblockheader(block)
        assert not hdr["poscertified"]
        assert 1 <= hdr["poscountersigs"] < 3

        self.log.info("Boundary: it was assembled only in a round after the one its signers signed it in")
        assembled = [r for node in self.nodes[1:3] for b, r in self.rounds(node, "certified", h + 1) if b == block]
        signed = [r for node in self.nodes[1:3] for b, r in self.rounds(node, "signed", h + 1) if b == block]
        self.log.info("signed in rounds %s, assembled in rounds %s", signed, assembled)
        assert assembled and signed
        assert min(assembled) > max(signed), "assembled below quorum in the round it was signed"

        self.log.info("Members that sign late in their round wait a full round from their own signature")
        for i in (1, 2):
            self.restart_node(i, extra_args=self.member_args(i, ["-posdebugsigndelayms=%d" % SIGN_DELAY_MS]))
        self.connect_nodes(1, 2)
        self.sync_blocks(self.nodes[1:3], timeout=60)
        h = m.getblockcount()
        self.mine_parent(3)
        self.wait_until(lambda: m.getblockcount() > h, timeout=4 * collection_s)
        block = m.getblockhash(h + 1)
        hdr = m.getblockheader(block)
        assert not hdr["poscertified"]
        waits = []
        for node in self.nodes[1:3]:
            signed = self.stamped(node, "signed", h + 1, block)
            for t in self.stamped(node, "certified", h + 1, block):
                own = [s for s in signed if s <= t]
                assert own, "assembled a block it had not signed"
                waits.append(t - max(own))
        self.log.info("below quorum %.0f ms or more after the assembler's own signature (round %d ms, signing %d ms late)",
                      1000 * min(waits), ROUND_MS, SIGN_DELAY_MS)
        assert waits, "no member logged the assembly"
        assert min(waits) * 1000 >= ROUND_MS - 50, "assembled below quorum less than a round after its own signature"


if __name__ == '__main__':
    PosBelowQuorumAfterRoundTest().main()
