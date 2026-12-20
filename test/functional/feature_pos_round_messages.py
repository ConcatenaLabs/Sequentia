#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The round messages at a node: their shapes, their gates, their catch-up.

node0 builds every block with nothing scheduled. node1 has the round-
certificate height N scheduled and runs a producer whose key holds no stake,
so its round engine runs and it never proposes. A mock peer speaks the round
messages to node1:

  * while node1's next height is below N a round message is not even read:
    nothing is answered, fetched or asked, and nothing scores, malformed or not;
  * at N a round message is consumed whole: a short one, or one with a byte
    left over, costs 10 points; an inventory or fetch of more than 512 hashes
    20, refused from its count before anything is allocated;
  * once its next height is N, node1 asks its peers what they hold for it,
    one query each; it answers a query for its working parent once per
    10 seconds and no other; it fetches from a posround only when it is the
    answer to its own query to that peer, never from an unasked one;
  * after a reorganization below N it is inert again.
"""

import os
import shutil
import struct
import time

from test_framework.address import byte_to_base58
from test_framework.authproxy import JSONRPCException
from test_framework.key import ECKey
from test_framework.messages import ser_compact_size
from test_framework.p2p import MESSAGEMAP, P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal

N = 4


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    return byte_to_base58(k.get_bytes() + b'\x01', 239), k.get_pubkey().get_bytes().hex()


def raw_message(name):
    class Raw:
        msgtype = name

        def __init__(self, payload=b""):
            self.payload = payload

        def serialize(self):
            return self.payload

        def deserialize(self, f):
            self.payload = f.read()

        def __repr__(self):
            return "%s(%d bytes)" % (name.decode(), len(self.payload))
    return Raw


msg_posprevote = raw_message(b"posprevote")
msg_getposround = raw_message(b"getposround")
msg_posround = raw_message(b"posround")
msg_getposmsgs = raw_message(b"getposmsgs")


def ser_query(height, parent_hex, round_number, kind):
    return struct.pack("<I", height) + bytes.fromhex(parent_hex)[::-1] + struct.pack("<IB", round_number, kind)


def ser_hashes(hashes):
    return ser_compact_size(len(hashes)) + b"".join(hashes)


def ser_prevote(height, parent_hex, round_number, block, member):
    return (struct.pack("<I", height) + bytes.fromhex(parent_hex)[::-1] + struct.pack("<I", round_number) + block +
            struct.pack("<H", member) + bytes(96))


class RoundPeer(P2PInterface):
    """Keeps every round message node1 sends it."""

    def __init__(self):
        super().__init__()
        self.got = {b"getposround": [], b"posround": [], b"getposmsgs": []}

    def on_getposround(self, m):
        self.got[b"getposround"].append(m.payload)

    def on_posround(self, m):
        self.got[b"posround"].append(m.payload)

    def on_getposmsgs(self, m):
        self.got[b"getposmsgs"].append(m.payload)

    def on_inv(self, m):
        pass


class PosRoundMessagesTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.stakers = [make_staker() for _ in range(4)]
        self.outsider = make_staker()
        self.common = [
            "-con_pos=1", "-posvrf=1", "-posbls=1", "-pospubliccommittee=1", "-poscommitteesize=4",
            "-posslotinterval=1", "-con_max_block_sig_size=8000",
            "-signblockscript=51", "-con_blocksubsidy=0", "-initialfreecoins=1000000000000",
            "-con_connect_genesis_outputs=1", "-anyonecanspendaremine=1", "-validatepegin=0",
            "-acceptnonstdtxn=1", "-par=1", "-debug=net",
        ]

    def setup_network(self):
        MESSAGEMAP[b"posprevote"] = msg_posprevote
        MESSAGEMAP[b"getposround"] = msg_getposround
        MESSAGEMAP[b"posround"] = msg_posround
        MESSAGEMAP[b"getposmsgs"] = msg_getposmsgs
        self.add_nodes(self.num_nodes, [list(self.common) for _ in range(self.num_nodes)])
        self.start_node(0, extra_args=self.common + ["-staker=%s:1" % pub for _, pub in self.stakers])
        specs = ["-staker=%s:1%s" % (pub, self.nodes[0].getblsregistration(wif)["spec"])
                 for wif, pub in self.stakers]
        self.stop_node(0)
        shutil.rmtree(os.path.join(self.nodes[0].datadir, self.chain))
        self.legacy_args = self.common + specs
        self.scheduled_args = self.legacy_args + ["-con_pos_round_certs_height=%d" % N,
                                                  "-posproducer=1", "-posproducerkey=%s" % self.outsider[0]]
        self.start_node(0, extra_args=self.legacy_args)
        self.start_node(1, extra_args=self.scheduled_args)
        self.connect_nodes(0, 1)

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

    def penalised(self, node, payload_type, payload, why):
        peer = node.add_p2p_connection(RoundPeer())
        with node.assert_debug_log(expected_msgs=[why]):
            peer.send_message(raw_message(payload_type)(payload))
            peer.sync_with_ping()
        node.disconnect_p2ps()

    def quiet(self, peer, seconds=2):
        """Nothing comes back from node1 to `peer` for a while."""
        time.sleep(seconds)
        peer.sync_with_ping()
        return all(len(v) == 0 for v in peer.got.values())

    def run_test(self):
        node = self.nodes[1]
        tip = node.getbestblockhash()
        h = node.getblockcount()

        query = ser_query(h + 1, tip, 0, 1)
        self.log.info("Below N: malformed and oversized round messages are not even read")
        many = [struct.pack("<I", i) + bytes(28) for i in range(513)]
        unread = [(b"posprevote", ser_prevote(h + 1, tip, 0, bytes(32), 0) + b"\x00"), (b"getposround", query + b"\x00"),
                  (b"posround", query + ser_hashes(many)), (b"getposmsgs", ser_hashes(many)),
                  (b"posnominate", b"\x01\x02")]
        peer = node.add_p2p_connection(RoundPeer())
        with node.assert_debug_log(expected_msgs=[], unexpected_msgs=["Misbehaving"]):
            for t, payload in unread:
                peer.send_message(raw_message(t)(payload))
            peer.sync_with_ping()
        node.disconnect_p2ps()

        self.log.info("Below N: nothing answered, fetched or asked")
        peer = node.add_p2p_connection(RoundPeer())
        peer.send_message(msg_getposround(query))
        peer.send_message(msg_posround(query + ser_hashes([bytes(32)])))
        peer.send_message(msg_getposmsgs(ser_hashes([bytes(32)])))
        assert self.quiet(peer), peer.got
        node.disconnect_p2ps()

        self.log.info("At N: node1 asks, answers its working parent once per 10 s, fetches only what it asked for")
        while node.getblockcount() < N - 1:
            self.produce(self.nodes[0])
            self.sync_blocks()
        tip = node.getbestblockhash()
        assert_equal(node.getblockcount(), N - 1)
        self.log.info("At N: shapes consumed whole, oversized lists refused")
        vote = ser_prevote(N, tip, 0, bytes(32), 0)
        self.penalised(node, b"posprevote", vote + b"\x00", "malformed round vote")
        self.penalised(node, b"posprevote", vote[:-1], "malformed round vote")
        query = ser_query(N, tip, 0, 1)
        self.penalised(node, b"getposround", query + b"\x00", "malformed getposround")
        self.penalised(node, b"posround", query + ser_hashes([bytes(32)]) + b"\x00", "malformed posround")
        self.penalised(node, b"getposmsgs", ser_hashes([bytes(32)]) + b"\x00", "malformed getposmsgs")
        many = [struct.pack("<I", i) + bytes(28) for i in range(513)]
        self.penalised(node, b"posround", query + ser_hashes(many), "oversized posround")
        self.penalised(node, b"getposmsgs", ser_hashes(many), "oversized getposmsgs")
        # A count past 512 is refused as it is read, before anything is allocated.
        huge = b"\xfe" + struct.pack("<I", 1000000)
        self.penalised(node, b"posround", query + huge, "oversized posround")
        self.penalised(node, b"getposmsgs", huge, "oversized getposmsgs")

        peer = node.add_p2p_connection(RoundPeer())
        # Its catch-up for the working parent: the first query, to this peer.
        self.wait_until(lambda: len(peer.got[b"getposround"]) > 0, timeout=30)
        asked = peer.got[b"getposround"][0]
        assert_equal(asked[:4], struct.pack("<I", N))
        assert_equal(asked[4:36], bytes.fromhex(tip)[::-1])
        # A query for its working parent is answered (nothing held), once.
        working = ser_query(N, tip, 0, 1)
        peer.send_message(msg_getposround(working))
        self.wait_until(lambda: len(peer.got[b"posround"]) == 1, timeout=30)
        assert_equal(peer.got[b"posround"][0], working + ser_hashes([]))
        peer.send_message(msg_getposround(working))
        peer.send_message(msg_getposround(ser_query(N, "11" * 32, 0, 1)))
        peer.sync_with_ping()
        time.sleep(1)
        peer.sync_with_ping()
        assert_equal(len(peer.got[b"posround"]), 1)
        # An inventory it did not ask for: nothing fetched.
        stranger = [bytes([7]) * 32]
        peer.send_message(msg_posround(ser_query(N, tip, 7, 1) + ser_hashes(stranger)))
        peer.sync_with_ping()
        time.sleep(1)
        peer.sync_with_ping()
        assert_equal(peer.got[b"getposmsgs"], [])
        # The answer to its own query: what it lacks is fetched, from this peer.
        held = [bytes([9]) * 32, bytes([10]) * 32]
        peer.send_message(msg_posround(asked + ser_hashes(held)))
        self.wait_until(lambda: len(peer.got[b"getposmsgs"]) == 1, timeout=30)
        assert_equal(peer.got[b"getposmsgs"][0], ser_hashes(held))
        node.disconnect_p2ps()

        self.log.info("Below N again after a reorganization: inert")
        node.invalidateblock(tip)
        assert_equal(node.getblockcount(), N - 2)
        node.syncwithvalidationinterfacequeue()
        peer = node.add_p2p_connection(RoundPeer())
        peer.send_message(msg_getposround(ser_query(N, tip, 0, 1)))
        peer.send_message(msg_getposround(ser_query(N - 1, node.getbestblockhash(), 0, 1)))
        assert self.quiet(peer, 3), peer.got
        node.disconnect_p2ps()


if __name__ == '__main__':
    PosRoundMessagesTest().main()
