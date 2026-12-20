#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A member whose signed block lost its Bitcoin anchor signs only on another branch.

X is certified on Bitcoin block A. Bitcoin replaces A and keeps it as a valid
fork. A block anchored on the fork block could stand on one history with X if
Bitcoin returned to A, so the member refuses it, however long it waits. Its own
rebuild skips the contest back-off and anchors at the best tip, on a chain that
holds another block at A's height, and Bitcoin returning leaves no two
certificates on one history.

Then Bitcoin moves to a shorter branch. A block anchored below the replaced
anchor's height is refused while it is that anchor's ancestor, and signed at
once when the replaced anchor's own chain holds another block there.

Last, Bitcoin replaces an anchor with a branch hundreds of blocks long. The
member's rebuild at the best tip must tell that its anchor's chain holds another
block at the replaced anchor's height: the intermediate headers are fetched in
chunked batched round trips and every previousblockhash link is verified down to
the replaced anchor's height.

Topology: node0 = parent ("Bitcoin"); node1 = the member, holding the three
stakers; node2 = a builder that never saw X and anchors one block behind the tip.
"""

import os
import shutil
import time

from test_framework.address import byte_to_base58
from test_framework.authproxy import JSONRPCException
from test_framework.key import ECKey
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, get_auth_cookie, get_datadir_path, p2p_port, rpc_port

PARENT_BLOCK_SECONDS = 600
DEEP = 300           # blocks in the branch that replaces A3


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    return byte_to_base58(k.get_bytes() + b'\x01', 239), k.get_pubkey().get_bytes().hex()


class PosReplacedAnchorSigningTest(BitcoinTestFramework):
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

        def validator(i, minconf, stakers):
            return ["-validatepegin=0", "-anyonecanspendaremine=1", "-signblockscript=51",
                    "-con_pos=1", "-posvrf=1", "-posbls=1", "-pospubliccommittee=1", "-poscommitteesize=3", "-posslotinterval=1",
                    "-con_max_block_sig_size=4000", "-con_blocksubsidy=5000000000",
                    "-con_bitcoin_anchor=1", "-validateanchor=1", "-anchorpollinterval=1", "-anchorminconf=%d" % minconf,
                    "-mainchainrpchost=127.0.0.1", "-mainchainrpcport=%d" % rpc_port(0),
                    "-mainchainrpcuser=%s" % rpc_u, "-mainchainrpcpassword=%s" % rpc_p,
                    "-parentgenesisblockhash=%s" % parentgenesis, "-port=%d" % p2p_port(i), "-rpcport=%d" % rpc_port(i),
                    ] + stakers
        plain = ["-staker=%s:1" % pub for _, pub in self.stakers]
        self.add_nodes(2, [validator(1, 1, plain), validator(2, 2, plain)], chain=[chain, chain])
        self.start_node(1)
        specs = ["-staker=%s:1%s" % (pub, self.nodes[1].getblsregistration(wif)["spec"]) for wif, pub in self.stakers]
        self.stop_node(1)
        shutil.rmtree(os.path.join(self.nodes[1].datadir, chain))
        self.start_node(1, extra_args=validator(1, 1, specs))
        self.start_node(2, extra_args=validator(2, 2, specs))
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
                return node.generateposblock(wif, [w for w, _ in self.stakers if w != wif])["hash"]
            except JSONRPCException as e:
                last = e
        raise AssertionError("no staker could mint a block: %s" % last)

    def anchor(self, node, block):
        b = node.getblock(block)
        return b["anchorheight"], b["anchorhash"]

    def on_one_history(self, a, b):
        parent = self.nodes[0]
        (lo_h, lo), (hi_h, hi) = sorted((a, b))
        while hi_h > lo_h:
            hi = parent.getblockheader(hi)["previousblockhash"]
            hi_h -= 1
        return hi == lo

    def run_test(self):
        parent, member, builder = self.nodes
        wif = self.stakers[0][0]
        self.mine_parent(6)
        self.mint(member)
        self.connect_nodes(1, 2)
        self.sync_blocks([member, builder])
        self.disconnect_nodes(1, 2)

        self.log.info("X is certified on Bitcoin block A")
        self.mine_parent(1)
        a_height = parent.getblockcount()
        a_hash = parent.getbestblockhash()
        fork = parent.getblockhash(a_height - 1)
        x = self.mint(member)
        h = member.getblockcount()
        assert_equal(self.anchor(member, x), (a_height, a_hash))
        assert member.getblockheader(x)["poscertified"]

        self.log.info("A block at X's height anchored on the fork block A's parent")
        on_fork = self.mint(builder)
        assert_equal(self.anchor(builder, on_fork), (a_height - 1, fork))
        raw_on_fork = builder.getblock(on_fork, 0)

        self.log.info("Bitcoin replaces A and keeps it as a valid fork")
        parent.invalidateblock(a_hash)
        self.mine_parent(2)
        parent.reconsiderblock(a_hash)
        assert {"active", "valid-fork"} <= {t["status"] for t in parent.getchaintips()}
        self.wait_until(lambda: member.getblockcount() == h - 1, timeout=60)

        self.log.info("Negative: the member refuses the block on the fork block, however long it waits")
        for _ in range(3):
            try:
                member.recertifyposblock(raw_on_fork, wif, [wif])
                raise AssertionError("signed a block that can share a Bitcoin history with X")
            except JSONRPCException as e:
                assert "can share a Bitcoin history" in e.error["message"], e.error["message"]
            time.sleep(1)       # past the 805 ms round: no timer frees it

        self.log.info("Positive: its rebuild anchors at the best tip, past the contest back-off")
        y = self.mint(member)
        assert_equal(self.anchor(member, y), (parent.getblockcount(), parent.getbestblockhash()))
        assert member.getblockheader(y)["poscertified"]
        assert not self.on_one_history(self.anchor(member, x), self.anchor(member, y))

        self.log.info("Bitcoin returns to A: the two certificates are on two histories")
        b_first = parent.getblockhash(a_height)
        parent.invalidateblock(b_first)
        parent.reconsiderblock(a_hash)
        self.mine_parent(2)
        parent.reconsiderblock(b_first)
        self.wait_until(lambda: member.getblockcount() >= h and member.getblockhash(h) == x, timeout=60)
        assert not self.on_one_history(self.anchor(member, x), self.anchor(member, y))

        self.log.info("X2 is certified on A2, the second of two new Bitcoin blocks A1, A2")
        self.mine_parent(2)
        a2_height = parent.getblockcount()
        a2 = parent.getbestblockhash()
        a1 = parent.getblockhash(a2_height - 1)
        # The builder takes the member's chain, leaving its own block on the fork block.
        builder.invalidateblock(on_fork)
        for height in range(1, member.getblockcount() + 1):
            builder.submitblock(member.getblock(member.getblockhash(height), 0))
        self.wait_until(lambda: builder.getbestblockhash() == member.getbestblockhash(), timeout=60)
        x2 = self.mint(member)
        h2 = member.getblockcount()
        assert_equal(self.anchor(member, x2), (a2_height, a2))
        on_a1 = self.mint(builder)
        assert_equal(builder.getblockcount(), h2)
        assert_equal(self.anchor(builder, on_a1), (a2_height - 1, a1))
        raw_on_a1 = builder.getblock(on_a1, 0)

        self.log.info("Negative: A2 removed, nothing replaces it; a block on A1, an ancestor of A2, is refused")
        parent.invalidateblock(a2)
        self.wait_until(lambda: member.getblockcount() == h2 - 1, timeout=60)
        for _ in range(2):
            try:
                member.recertifyposblock(raw_on_a1, wif, [wif])
                raise AssertionError("signed a block anchored on an ancestor of the replaced anchor")
            except JSONRPCException as e:
                assert "can share a Bitcoin history" in e.error["message"], e.error["message"]
            time.sleep(1)

        self.log.info("Positive: A1 and A2 replaced by one block B1, so Bitcoin is shorter; B1 is not on A2's chain")
        parent.invalidateblock(a1)
        self.mine_parent(1)
        assert_equal(parent.getblockcount(), a2_height - 1)
        b1 = parent.getbestblockhash()
        y2 = self.mint(member)
        assert_equal(self.anchor(member, y2), (a2_height - 1, b1))
        assert member.getblockheader(y2)["poscertified"]
        assert not self.on_one_history(self.anchor(member, x2), self.anchor(member, y2))

        self.log.info("X3 is certified on A3; Bitcoin replaces A3 with a branch %d blocks long" % DEEP)
        self.mine_parent(1)
        a3_height = parent.getblockcount()
        a3 = parent.getbestblockhash()
        x3 = self.mint(member)
        h3 = member.getblockcount()
        assert_equal(self.anchor(member, x3), (a3_height, a3))
        parent.invalidateblock(a3)
        self.mine_parent(DEEP)
        self.wait_until(lambda: member.getblockcount() == h3 - 1, timeout=60)

        self.log.info("Positive: the rebuild at the best tip verifies every header link down to A3's height in batched requests")
        headers_before = member.getmainchainrpcstats()["bymethod"].get("getblockheader", 0)
        t0 = time.monotonic()
        y3 = self.mint(member)
        took = time.monotonic() - t0
        headers = member.getmainchainrpcstats()["bymethod"].get("getblockheader", 0) - headers_before
        self.log.info("rebuild signed in %.2f s with %d getblockheader call(s) to the Bitcoin daemon" % (took, headers))
        assert_equal(self.anchor(member, y3), (parent.getblockcount(), parent.getbestblockhash()))
        assert member.getblockheader(y3)["poscertified"]
        assert not self.on_one_history(self.anchor(member, x3), self.anchor(member, y3))
        assert headers >= DEEP, "the member did not verify every header link along the new branch (%d < %d)" % (headers, DEEP)


if __name__ == '__main__':
    PosReplacedAnchorSigningTest().main()
