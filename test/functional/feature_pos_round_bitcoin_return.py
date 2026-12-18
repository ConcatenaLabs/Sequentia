#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Bitcoin A -> B -> A under rounds: a precommit on the other branch does not bind (§7 (i)).

node0 is the parent ("Bitcoin") chain; four producers, one committee key each, on
an anchored chain with the round-certificate height N. Bitcoin is on branch A.
Its tip is then invalidated and two blocks are mined on branch B (60 s apart, so
the escape condition never holds): blocks anchored on A's lost tip drop, and the
chain certifies past the fork on B's anchors, every member recording its
precommits at (h, p). A is then reconsidered and extended past B: the blocks on
B's anchors drop in turn, and height h is quorum-certified again, on an anchor of
A, by the same members, whose recorded precommits at (h, p) are for a block
anchored on the branch Bitcoin left.
"""

import os
import shutil
import time

from test_framework.address import byte_to_base58
from test_framework.key import ECKey
from test_framework.test_framework import BitcoinTestFramework
from test_framework.authproxy import JSONRPCException
from test_framework.util import assert_equal, get_auth_cookie, get_datadir_path, p2p_port, rpc_port

N = 3
COMMITTEE = 4
PARENT_BLOCK_SECONDS = 600
PARENT_WARMUP_BLOCKS = 12


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    return byte_to_base58(k.get_bytes() + b'\x01', 239), k.get_pubkey().get_bytes().hex()


class PosRoundBitcoinReturnTest(BitcoinTestFramework):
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

    def mine_parent(self, blocks, step=60):
        parent = self.nodes[0]
        addr = parent.getnewaddress()
        hashes = []
        for _ in range(blocks):
            self.parent_time += step
            parent.setmocktime(self.parent_time)
            hashes += self.generatetoaddress(parent, 1, addr, sync_fun=self.no_op)
        return hashes

    def on_branch(self, node, height, branch):
        """Whether the block at `height` on `node` is anchored on one of `branch`'s blocks."""
        return node.getblockheader(node.getblockhash(height))["anchorhash"] in branch

    def run_test(self):
        members = self.nodes[1:]
        parent = self.nodes[0]
        self.log.info("All four up: rounds certify past N")
        self.wait_until(lambda: all(n.getblockcount() >= N + 2 for n in members), timeout=300)
        self.sync_blocks(members)
        # One more block on A, and blocks above N anchored on it: Bitcoin's
        # fork below it leaves the chain below them in place.
        a_tip = self.mine_parent(1)[0]
        self.wait_until(lambda: all(n.getblockheader(n.getbestblockhash())["anchorhash"] == a_tip for n in members), timeout=300)
        fork_height = parent.getblockcount() - 1
        a_branch = {parent.getblockhash(h) for h in range(fork_height + 1)}
        self.log.info("Bitcoin A -> B: its tip %s invalidated, two blocks on B" % a_tip[:16])
        parent.invalidateblock(a_tip)
        b_blocks = self.mine_parent(2)
        b_branch = set(b_blocks)
        start = members[0].getblockcount()
        self.wait_until(lambda: all(n.getblockcount() >= start + 2 and self.on_branch(n, n.getblockcount(), b_branch) for n in members),
                        timeout=300)
        self.sync_blocks(members)
        # The first height on B's anchors, h, and its parent p, anchored at or below the fork.
        top = members[0].getblockcount()
        h = top
        while h > 1 and self.on_branch(members[0], h - 1, b_branch):
            h -= 1
        y = members[0].getblockhash(h)
        p = members[0].getblockhash(h - 1)
        assert members[0].getblockheader(y)["poscertified"]
        precommitted = [n for n in members if any(e["kind"] == "precommit" and e["hash"] == y for e in n.getsigningrecord()["entries"])]
        self.log.info("On B: height %d is %s, certified; %d members recorded a precommit for it" % (h, y[:16], len(precommitted)))
        assert len(precommitted) >= 3, len(precommitted)
        self.log.info("Bitcoin B -> A: A reconsidered and extended past B")
        # A is mined on while B is set aside, then B is let back as the shorter branch.
        parent.invalidateblock(b_blocks[0])
        parent.reconsiderblock(a_tip)
        assert_equal(parent.getbestblockhash(), a_tip)
        a_branch |= {a_tip} | set(self.mine_parent(2))
        parent.reconsiderblock(b_blocks[0])
        assert parent.getbestblockhash() in a_branch and parent.getbestblockhash() != a_tip

        def back_on_a():
            try:
                for n in members:
                    if n.getblockcount() < h or n.getblockhash(h - 1) != p:
                        return False
                    if not self.on_branch(n, h, a_branch):
                        return False
            except JSONRPCException:
                return False  # the tip moved between two calls: the reorganization is under way
            return True
        self.wait_until(back_on_a, timeout=600)
        x = members[0].getblockhash(h)
        assert x != y
        header = members[0].getblockheader(x)
        assert header["poscertified"], header
        w = members[0].getblock(x)["signblock_witness_asm"].split()
        assert w[1] != "86", w  # a quorum certificate, not the escape form
        for n in members:
            assert_equal(n.getblockhash(h), x)
        # X's certificate holds a quorum of the four seats, and every member that
        # precommitted it was among those that precommitted Y: the record may
        # have dropped X's entries by now (it keeps none for a block the index
        # holds certified), so the certificate, not the record, shows it.
        self.log.info("Back on A: height %d is %s, quorum-certified on an anchor of A, by a quorum of the members, all %d of which precommitted %s at (h, p)"
                      % (h, x[:16], len(precommitted), y[:16]))
        assert len(precommitted) == len(members), (len(precommitted), len(members))


if __name__ == '__main__':
    PosRoundBitcoinReturnTest().main()
