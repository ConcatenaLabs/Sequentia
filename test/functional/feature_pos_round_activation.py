#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Both engines in one binary, across the round-certificate height (§14).

node0 is the parent ("Bitcoin") chain; four producers, one committee key each, on
an anchored chain with the round-certificate height N. Below N blocks carry
today's bitfield certificates, made with shares; from N the rounds certify, with
prevotes and precommits. Bitcoin's tip moves a few heights before N, so the
blocks from below N to above it are anchored on it. It is then replaced: those
blocks drop, from below N, and the chain is produced again on the new branch,
below N with shares and from N with rounds. Pass: each member's signing record
holds shares only below N and round votes only from N, for the blocks before the
reorganization and for those after it; the chain carries on past N.
"""

import os
import shutil

from test_framework.address import byte_to_base58
from test_framework.key import ECKey
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, get_auth_cookie, get_datadir_path, p2p_port, rpc_port

N = 8
COMMITTEE = 4
PARENT_BLOCK_SECONDS = 600
PARENT_WARMUP_BLOCKS = 12


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    return byte_to_base58(k.get_bytes() + b'\x01', 239), k.get_pubkey().get_bytes().hex()


class PosRoundActivationTest(BitcoinTestFramework):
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
        self.log.info("Below N with shares: the chain reaches N - 3")
        self.wait_until(lambda: all(n.getblockcount() >= N - 3 for n in members), timeout=300)
        a_tip = self.mine_parent(1)[0]
        self.log.info("Bitcoin moves; the chain crosses N on blocks anchored on %s" % a_tip[:16])
        self.wait_until(lambda: all(n.getblockcount() >= N + 2 for n in members), timeout=300)
        self.sync_blocks(members)
        first = min(h for h in range(1, members[0].getblockcount() + 1) if self.on_branch(members[0], h, {a_tip}))
        assert first < N, (first, N)
        before = {h: members[0].getblockhash(h) for h in range(first, N + 3)}
        self.check_records(before)
        self.log.info("Bitcoin replaces %s: the blocks from height %d drop" % (a_tip[:16], first))
        parent.invalidateblock(a_tip)
        b_branch = set(self.mine_parent(2))

        def produced_again():
            for n in members:
                if n.getblockcount() < N + 2:
                    return False
                if any(n.getblockhash(h) == before[h] for h in range(first, N + 2)):
                    return False
            return True
        self.wait_until(produced_again, timeout=600)
        self.sync_blocks(members)
        after = {h: members[0].getblockhash(h) for h in range(first, N + 2)}
        assert all(self.on_branch(members[0], h, b_branch) for h in after)
        self.check_records(after)
        for h in range(N, N + 2):
            assert members[0].getblockheader(after[h])["poscertified"]
        self.log.info("Produced again from height %d on the new branch: shares below N, round votes from N; certified past N" % first)

    def form_of(self, block_hash):
        """A certificate's form from its solution: the 96-byte aggregate is its second push in today's
        bitfield form, its third in the round forms (after the round, or the escape marker)."""
        import feature_pos_round_second_certificate as sc
        sol = sc.parse_header(bytes.fromhex(self.nodes[1].getblockheader(block_hash, False)))["solution"]
        items, o = [], 0
        while o < len(sol):
            c = sol[o]
            if 1 <= c <= 75:
                items.append(sol[o + 1:o + 1 + c])
                o += 1 + c
            elif c == 0x4c:
                items.append(sol[o + 2:o + 2 + sol[o + 1]])
                o += 2 + sol[o + 1]
            else:
                items.append(bytes([c]))
                o += 1
        agg = [k for k, it in enumerate(items) if len(it) == 96]
        return "legacy" if agg and agg[0] == 1 else "round" if agg and agg[0] == 2 else "?"

    def check_records(self, blocks):
        """Each block below N carries today's certificate and was signed with shares only; each from N
        carries a round form and was signed with round votes only. (The record drops a block's entries
        once the index holds it certified, so the forms, not the entries, show that each was signed.)"""
        round_kinds = {"prevote", "precommit", "escape", "storedproposal"}
        for h, b in blocks.items():
            assert_equal(self.form_of(b), "legacy" if h < N else "round")
        for n in self.nodes[1:]:
            kinds = {}
            for e in n.getsigningrecord()["entries"]:
                kinds.setdefault(e["hash"], set()).add(e["kind"])
            for h, b in blocks.items():
                k = kinds.get(b, set())
                if h < N:
                    assert not (k & round_kinds), (h, k)
                else:
                    assert not (k & {"share"}), (h, k)

if __name__ == '__main__':
    PosRoundActivationTest().main()
