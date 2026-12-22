#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""A block body from a peer is held to what a header announcement is held to.

From the finality height, a header is admitted only once its certificate has
verified against the committee of its parent. A `block` message carries the
same header, so it meets the same check before the block gains a block-index
entry, a place in the block files or any validation work, and a certificate
that fails costs the sender its connection.

The forged block here is a real one with its time moved by a second: a new
hash under a certificate that parses and was signed for another block.

  1. On a committee member, as a sibling of a block deep in the active chain,
     whose parent's committee the member has on record.
  2. On a node that has no peers, as a child of its tip, whose committee
     nothing has recorded and the node reads from its own stake state.

Both nodes refuse it, keep no trace of it and drop the sender. Around that,
the same node takes certified blocks from the same kind of unrequested `block`
message and over submitblock, and the committee goes on finalizing.
"""

import glob
import os
import struct
import time

from feature_pos_round_messages import raw_message
from test_framework import p2p
from test_framework.p2p import P2PInterface
from test_framework.pos_finality import FinalityNetwork
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

# The header opens with version, parent hash, merkle root and time: 72 bytes
# that name a block in a block file as well as on the wire.
TIME_OFFSET = 68
HEADER_PREFIX = 72
REFUSED = "AcceptBlock FAILED (bad-pos-finality-cert)"

msg_block = raw_message(b"block")


class RawMessages(dict):
    """Every message the test does not itself read is kept as bytes: this
    chain's headers, blocks and committee messages do not parse with the
    framework's classes."""
    READ = (b"version", b"verack", b"ping", b"pong")

    def __contains__(self, name):
        return True

    def __getitem__(self, name):
        if name in self.READ:
            return super().__getitem__(name)
        return raw_message(name)


class Sender(P2PInterface):
    def on_message(self, message):
        if not hasattr(message, "payload"):
            super().on_message(message)


class BlockAdmission(FinalityNetwork, BitcoinTestFramework):
    cold = True

    def set_test_params(self):
        self.configure(4)

    def raw_block(self, node, height):
        return bytes.fromhex(node.getblock(node.getblockhash(height), 0))

    def forge(self, node, height):
        """The block at `height` with its time one second later."""
        assert not self.archived(node, height, b"SEQESC")
        real = self.raw_block(node, height)
        forged = bytearray(real)
        struct.pack_into("<I", forged, TIME_OFFSET, struct.unpack_from("<I", real, TIME_OFFSET)[0] + 1)
        return real, bytes(forged)

    @staticmethod
    def on_disk(node, block):
        files = glob.glob(os.path.join(node.datadir, "**", "blk*.dat"), recursive=True)
        assert files
        for path in files:
            with open(path, "rb") as f:
                if block[:HEADER_PREFIX] in f.read():
                    return True
        return False

    @staticmethod
    def forks(node, height):
        return sorted(t["hash"] for t in node.getchaintips() if t["status"] != "active" and t["height"] <= height)

    def refused(self, node, sender, forged):
        with node.assert_debug_log([REFUSED], timeout=30):
            sender.send_message(msg_block(forged))
            sender.wait_for_disconnect(timeout=30)

    def reaches(self, node, height, seconds=3):
        deadline = time.time() + seconds * self.options.timeout_factor
        while time.time() < deadline:
            if node.getblockcount() >= height:
                return True
            time.sleep(0.1)
        return False

    def deliver(self, node, sender, block, height):
        """An unrequested `block` message. Sent again while the height has not
        been reached: a body already held only makes the node look once more
        for a block to connect."""
        for _ in range(20):
            sender.send_message(msg_block(block))
            if self.reaches(node, height):
                return
        raise AssertionError("block at height %d not connected" % height)

    def submit(self, node, block, height):
        """The block over RPC, offered again until it has connected: a node just
        started may not have heard from the parent chain yet."""
        for _ in range(20):
            node.submitblock(block.hex())
            if self.reaches(node, height):
                return
        raise AssertionError("block at height %d not connected" % height)

    def run_test(self):
        p2p.MESSAGEMAP = RawMessages(p2p.MESSAGEMAP)
        self.produce()
        self.wait_final(6, timeout=180)
        member = self.members[0]

        self.log.info("A forged sibling of an active block, on a member that holds its parent's committee")
        height = member.getblockcount() - 1
        assert height >= 5
        real, forged = self.forge(member, height)
        active = member.getblockhash(height)
        forks = self.forks(member, height)
        assert self.on_disk(member, real)
        self.refused(member, member.add_p2p_connection(Sender(), dstaddr="127.0.0.1"), forged)
        assert_equal(self.forks(member, height), forks)
        assert_equal(member.getblockhash(height), active)
        assert not self.on_disk(member, forged)

        self.log.info("Certified blocks keep arriving from peers and keep becoming final")
        self.wait_final(member.getblockcount() + 2, timeout=120)
        assert_equal(self.forks(member, height), forks)

        self.log.info("A node with no peers takes certified blocks from unrequested block messages")
        cold = self.nodes[self.num_nodes - 1]
        self.start_node(cold.index, extra_args=self.args(cold.index))
        self.submit(cold, self.raw_block(member, 1), 1)
        sender = cold.add_p2p_connection(Sender(), dstaddr="127.0.0.1")
        for h in range(2, 5):
            self.deliver(cold, sender, self.raw_block(member, h), h)
            assert_equal(cold.getblockhash(h), member.getblockhash(h))
        assert_equal(len(cold.getchaintips()), 1)

        self.log.info("A forged child of its tip, whose committee the node reads from its own stake state")
        real, forged = self.forge(member, 5)
        self.refused(cold, sender, forged)
        assert_equal(cold.getblockcount(), 4)
        assert_equal(len(cold.getchaintips()), 1)
        assert not self.on_disk(cold, forged)
        assert self.on_disk(cold, self.raw_block(member, 4))

        self.log.info("The refusal left nothing behind: the real block at that height is taken over submitblock")
        self.submit(cold, real, 5)
        assert_equal(cold.getblockhash(5), member.getblockhash(5))
        assert_equal(len(cold.getchaintips()), 1)

        self.log.info("And the next one from a new connection's unrequested block message")
        self.deliver(cold, cold.add_p2p_connection(Sender(), dstaddr="127.0.0.1"), self.raw_block(member, 6), 6)
        assert_equal(cold.getblockhash(6), member.getblockhash(6))


if __name__ == "__main__":
    BlockAdmission().main()
