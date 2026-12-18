#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The round-certificate height chooses the certificate rule, block by block.

A node started with -con_pos_round_certs_height=N judges a block below N by
the bitfield certificate and a block from N by the round-bound forms. Blocks
are forced onto it over P2P, and each refusal is read from its log:

  * below N, the bitfield certificate is accepted, and a round-bound copy of
    the same block is refused by the header check (block-proof-invalid);
  * at N, the bitfield certificate is refused by the header check, and a
    round-bound copy whose leader signature is valid passes it and reaches the
    round-bound validator, which refuses its aggregate (it was not made over
    the precommit digest);
  * restarted with nothing scheduled, the same node refuses the round-bound
    copy and accepts the bitfield block at N, as it does today.

The round-bound forms have one encoding each: at N a copy whose leader
signature has a high S, or whose bitfield carries a trailing zero byte, is
refused for that, before its aggregate is looked at. Below N the bitfield
certificate keeps today's looseness: the same two variants are accepted.

No engine produces the round-bound forms yet, so the aggregate here is the
bitfield certificate's own: the point is which validator runs, and why each
copy is refused.
"""

import os
import shutil
import struct
import time
from io import BytesIO

from test_framework.address import byte_to_base58
from test_framework.authproxy import JSONRPCException
from test_framework.key import ECKey
from test_framework.messages import CBlock, msg_block, msg_headers
from test_framework.p2p import P2PDataStore, P2PInterface
from test_framework.script import CScript
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

N = 5
SECP256K1_ORDER = 0xfffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    return byte_to_base58(k.get_bytes() + b'\x01', 239), k.get_pubkey().get_bytes().hex()


def script_pushes(script):
    """The pushed data items of a push-only script (OP_1..OP_16 as their byte)."""
    pushes, i = [], 0
    while i < len(script):
        opcode = script[i]
        i += 1
        if 0x51 <= opcode <= 0x60:
            pushes.append(bytes([opcode - 0x50]))
            continue
        if opcode < 0x4c:
            size = opcode
        elif opcode == 0x4c:
            size = script[i]
            i += 1
        elif opcode == 0x4d:
            size = struct.unpack("<H", script[i:i + 2])[0]
            i += 2
        else:
            raise ValueError("unexpected opcode %#x" % opcode)
        pushes.append(script[i:i + size])
        i += size
    return pushes


def push_minimal(data):
    """One push, the shortest way: a single byte from 1 to 16 as OP_1..OP_16."""
    if len(data) == 1 and 1 <= data[0] <= 16:
        return bytes([0x50 + data[0]])
    return bytes(CScript([data]))


def block_from_hex(raw):
    block = CBlock()
    block.deserialize(BytesIO(bytes.fromhex(raw)))
    block.rehash()
    return block


def high_s(der):
    """The same ECDSA signature with S replaced by n - S (valid, not low-S)."""
    assert der[0] == 0x30
    rlen = der[3]
    r = der[4:4 + rlen]
    slen = der[5 + rlen]
    s = int.from_bytes(der[6 + rlen:6 + rlen + slen], "big")
    hi = (SECP256K1_ORDER - s).to_bytes(32, "big").lstrip(b"\x00")
    if hi[0] & 0x80:
        hi = b"\x00" + hi
    return bytes([0x30, 4 + len(r) + len(hi), 0x02, len(r)]) + r + bytes([0x02, len(hi)]) + hi


def legacy_variant(block, highs=False, pad=False):
    """The bitfield certificate with a high-S leader signature and/or a trailing
    zero byte in its bitfield: the block hash is unchanged."""
    leader_sig, agg, bitfield, seats = script_pushes(block.proof.solution)
    if highs:
        leader_sig = high_s(leader_sig)
    if pad:
        bitfield = bitfield + b"\x00"
    hash_before = block.hash
    # The legacy encoding: the bitfield is always a data push (never OP_1..OP_16).
    block.proof.solution = bytes(CScript([leader_sig, agg, bitfield])) + push_minimal(seats)
    block.rehash()
    assert_equal(block.hash, hash_before)
    return block


def round_form_copy(block, round_number=0, highs=False, pad=False):
    """The block with its bitfield certificate <leader_sig> <agg> <bitfield> <seats>
    rewritten as the quorum form <leader_sig> <round> <agg> <bitfield> <seats>.
    The block hash does not commit to the solution, so the leader signature
    stays valid; the aggregate was made over the bare block hash, not over the
    precommit digest."""
    leader_sig, agg, bitfield, seats = script_pushes(block.proof.solution)
    assert_equal(len(agg), 96)
    if highs:
        leader_sig = high_s(leader_sig)
    if pad:
        bitfield = bitfield + b"\x00"
    hash_before = block.hash
    block.proof.solution = (push_minimal(leader_sig) + push_minimal(struct.pack("<I", round_number)) +
                            push_minimal(agg) + push_minimal(bitfield) + push_minimal(seats))
    block.rehash()
    assert_equal(block.hash, hash_before)
    return block


class PosRoundCertBoundaryTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2  # 0: producer, nothing scheduled; 1: scheduled at N
        self.setup_clean_chain = True
        self.stakers = [make_staker() for _ in range(4)]
        self.common = [
            "-con_pos=1", "-posvrf=1", "-posbls=1", "-pospubliccommittee=1", "-poscommitteesize=4",
            "-posslotinterval=1", "-con_max_block_sig_size=8000",
            "-signblockscript=51", "-con_blocksubsidy=0", "-initialfreecoins=1000000000000",
            "-con_connect_genesis_outputs=1", "-anyonecanspendaremine=1", "-validatepegin=0",
            "-acceptnonstdtxn=1", "-par=1",
        ]

    def setup_network(self):
        self.add_nodes(self.num_nodes, [list(self.common) for _ in range(self.num_nodes)])
        self.start_node(0, extra_args=self.common + ["-staker=%s:1" % pub for _, pub in self.stakers])
        specs = ["-staker=%s:1%s" % (pub, self.nodes[0].getblsregistration(wif)["spec"])
                 for wif, pub in self.stakers]
        self.stop_node(0)
        shutil.rmtree(os.path.join(self.nodes[0].datadir, self.chain))
        self.legacy_args = self.common + specs
        self.scheduled_args = self.legacy_args + ["-con_pos_round_certs_height=%d" % N]
        self.start_node(0, extra_args=self.legacy_args)
        self.start_node(1, extra_args=self.scheduled_args)

    def produce(self, node):
        wifs = [w for w, _ in self.stakers]
        last = None
        for _ in range(90):
            for leader in wifs:
                others = [w for w in wifs if w != leader][:3]
                try:
                    return node.generateposblock(leader, others)["hash"]
                except JSONRPCException as e:
                    last = e.error
            time.sleep(0.5)
        raise AssertionError("could not produce: %s" % last)

    def block(self, node, block_hash):
        return block_from_hex(node.getblock(block_hash, 0))

    def refuse(self, node, block, why):
        """Force `block` onto `node` from a fresh peer and see it refused for `why`."""
        peer = node.add_p2p_connection(P2PDataStore())
        peer.block_store[block.sha256] = block
        peer.last_block_hash = block.sha256
        tip = node.getbestblockhash()
        with node.assert_debug_log(expected_msgs=[why]):
            peer.send_message(msg_block(block))
            peer.wait_for_disconnect()
        assert_equal(node.getbestblockhash(), tip)
        node.disconnect_p2ps()

    def accept(self, node, block):
        peer = node.add_p2p_connection(P2PInterface())
        peer.send_message(msg_block(block))
        self.wait_until(lambda: node.getbestblockhash() == block.hash)
        # The copy sent is the copy held, certificate and all.
        assert_equal(node.getblock(block.hash, 0), block.serialize().hex())
        node.disconnect_p2ps()

    def run_test(self):
        producer, scheduled = self.nodes
        hashes = [self.produce(producer) for _ in range(N)]
        assert_equal(producer.getblockcount(), N)
        blocks = [self.block(producer, h) for h in hashes]

        self.log.info("Below N: the bitfield certificate is the rule, with today's looseness")
        for b in blocks[:N - 3]:
            self.accept(scheduled, b)
        # Height N - 2 with a padded bitfield, height N - 1 with a high-S leader
        # signature: both accepted, as today.
        self.accept(scheduled, legacy_variant(self.block(producer, blocks[N - 3].hash), pad=True))
        below = blocks[N - 2]  # height N - 1
        self.refuse(scheduled, round_form_copy(self.block(producer, below.hash)), "block-proof-invalid")
        self.accept(scheduled, legacy_variant(self.block(producer, below.hash), highs=True))
        assert_equal(scheduled.getblockcount(), N - 1)

        self.log.info("At N: only a round-bound form, judged by the round-bound validator")
        at = blocks[N - 1]
        self.refuse(scheduled, at, "block-proof-invalid")
        # One encoding: each variant is refused for itself, before the aggregate.
        self.refuse(scheduled, round_form_copy(self.block(producer, at.hash), round_number=7, highs=True),
                    "bad-posround-leader-sig-noncanonical")
        self.refuse(scheduled, round_form_copy(self.block(producer, at.hash), round_number=7, pad=True),
                    "bad-posround-bitfield-length")
        copy = round_form_copy(self.block(producer, at.hash), round_number=7)
        self.refuse(scheduled, copy, "bad-posround-agg-invalid")
        assert_equal(scheduled.getblockcount(), N - 1)
        # The refused certificate fails no hash: the block is not marked invalid.
        for tip in scheduled.getchaintips():
            if tip["hash"] == at.hash:
                assert tip["status"] != "invalid", tip

        self.log.info("Nothing scheduled: the same node judges every height as today")
        self.restart_node(1, extra_args=self.legacy_args)
        self.refuse(scheduled, round_form_copy(self.block(producer, at.hash)), "block-proof-invalid")
        self.accept(scheduled, at)
        assert_equal(scheduled.getbestblockhash(), producer.getbestblockhash())


if __name__ == '__main__':
    PosRoundCertBoundaryTest().main()
