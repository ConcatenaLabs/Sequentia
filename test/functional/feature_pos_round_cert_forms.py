#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Valid round-bound certificates, connected and judged on anchored nodes.

From the round-certificate height N a block is certified by Q seats'
precommits of one round (the quorum form) or carries escape signatures on a
valve-eligible block (the escape form, uncertified). Here both are signed for
real (the test-only signposroundcert) and connected:

  * at N, a quorum form connects and is certified: in the header, as the
    active tip, and final after the window. An escape form on the same block is
    refused: its anchor is not three Bitcoin blocks past its parent's.
  * at N + 1, after the parent chain moves three blocks, an escape form signed
    by every seat connects and stays uncertified (it never certifies, whatever
    its seats) and not final. A node that asks a longer median-time gap refuses
    it (bad-pos-escape-stall-too-soon).
  * a quorum form for that block arrives as a certificate message: it replaces
    the escape form (even with fewer seats) and the block is certified and
    final. An escape form arriving for a block held with the quorum form
    changes nothing.
  * the node serves the block with the quorum form although its stored body,
    connected first, holds the escape form: a fresh node that syncs only from
    it holds the quorum form. Both keep their answers across a restart.
  * the chain reorganizes below N and back: every answer is the same again.

Topology: node0 = the parent ("Bitcoin") chain; node1 builds every block with
nothing scheduled, so its blocks carry the bitfield certificate, and signs the
round-bound forms for them (its registry is the parent's state when its tip is
the parent); node2 and node3 have N scheduled.
"""
import os
import shutil
import time

from test_framework.authproxy import JSONRPCException
from test_framework.address import byte_to_base58
from test_framework.key import ECKey
from test_framework.p2p import MESSAGEMAP, P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, get_auth_cookie, get_datadir_path, p2p_port, rpc_port

N = 3
PARENT_BLOCK_SECONDS = 600
PARENT_WARMUP_BLOCKS = 12
WINDOW_MS = 3000


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    return byte_to_base58(k.get_bytes() + b'\x01', 239), k.get_pubkey().get_bytes().hex()


class msg_poscert:
    """A raw `poscert` carrying an already-serialized block header."""
    msgtype = b"poscert"

    def __init__(self, payload=b""):
        self.payload = payload

    def serialize(self):
        return self.payload

    def deserialize(self, f):
        self.payload = f.read()

    def __repr__(self):
        return "msg_poscert(%d bytes)" % len(self.payload)


class CertPeer(P2PInterface):
    """A mock peer that sends certificates and fetches nothing."""

    def on_poscert(self, message):
        pass

    def on_getposprop(self, message):
        pass

    def on_inv(self, message):
        pass


class PosRoundCertFormsTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 4
        self.stakers = [make_staker() for _ in range(4)]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def anchored_args(self, i, scheduled, extra=()):
        args = [
            "-port=%d" % p2p_port(i), "-rpcport=%d" % rpc_port(i),
            "-validatepegin=0", "-anyonecanspendaremine=1", "-signblockscript=51",
            "-con_pos=1", "-posvrf=1", "-posbls=1", "-pospubliccommittee=1", "-poscommitteesize=5",
            "-posslotinterval=1", "-con_max_block_sig_size=8000",
            "-con_blocksubsidy=0", "-initialfreecoins=1000000000000", "-con_connect_genesis_outputs=1",
            "-acceptnonstdtxn=1", "-par=1", "-posfinalitydelayms=%d" % WINDOW_MS,
            "-con_bitcoin_anchor=1", "-validateanchor=1", "-anchorpollinterval=1", "-anchorminconf=1",
            "-mainchainrpchost=127.0.0.1", "-mainchainrpcport=%d" % rpc_port(0),
            "-mainchainrpcuser=%s" % self.rpc_u, "-mainchainrpcpassword=%s" % self.rpc_p,
            "-parentgenesisblockhash=%s" % self.parentgenesis,
        ]
        if scheduled:
            args.append("-con_pos_round_certs_height=%d" % N)
        return args + list(extra) + getattr(self, "specs", [])

    def setup_network(self, split=False):
        self.nodes = []
        chain = "elementsregtest"
        parent_args = [
            "-port=%d" % p2p_port(0), "-rpcport=%d" % rpc_port(0),
            "-validatepegin=0", "-initialfreecoins=0",
            "-con_blocksubsidy=5000000000", "-anyonecanspendaremine=1", "-signblockscript=51",
        ]
        self.add_nodes(1, [parent_args], chain=[chain])
        self.start_node(0)
        self.parentgenesis = self.nodes[0].getblockhash(0)
        self.parent_time = self.nodes[0].getblockheader(self.parentgenesis)['time']
        self.rpc_u, self.rpc_p = get_auth_cookie(get_datadir_path(self.options.tmpdir, 0), chain)
        self.nodes[0].createwallet(wallet_name="w", descriptors=True)

        self.add_nodes(3, [self.anchored_args(i, i >= 2) for i in range(1, 4)], chain=[chain] * 3)
        # The stakers' BLS registrations are derived by a running node.
        self.start_node(1, extra_args=self.anchored_args(1, False) + ["-staker=%s:1" % pub for _, pub in self.stakers])
        self.specs = ["-staker=%s:1%s" % (pub, self.nodes[1].getblsregistration(wif)["spec"])
                      for wif, pub in self.stakers]
        self.stop_node(1)
        shutil.rmtree(os.path.join(self.nodes[1].datadir, chain))
        self.start_node(1, extra_args=self.anchored_args(1, False))
        self.start_node(2, extra_args=self.anchored_args(2, True))
        # node3 asks for a median-time gap no parent chain here reaches.
        self.start_node(3, extra_args=self.anchored_args(3, True, ["-posescapestallmtpgap=100000000"]))

    def advance_parent(self, blocks):
        """Parent blocks one Bitcoin interval apart, so median-time-past moves."""
        parent = self.nodes[0]
        addr = parent.getnewaddress()
        for _ in range(blocks):
            self.parent_time += PARENT_BLOCK_SECONDS
            parent.setmocktime(self.parent_time)
            self.generatetoaddress(parent, 1, addr, sync_fun=self.no_op)

    def produce(self, signers=3):
        """A block on node1's tip with a bitfield certificate; node1 then steps back to its parent,
        so that its registry is the parent's state for signing the round-bound forms."""
        node = self.nodes[1]
        wifs = [w for w, _ in self.stakers]
        leader = wifs[0]
        last = None
        for _ in range(60):
            try:
                res = node.generateposblock(leader, [w for w in wifs if w != leader][:signers])
                break
            except JSONRPCException as e:
                last = e.error
            time.sleep(0.5)
        else:
            raise AssertionError("could not produce: %s" % last)
        raw = node.getblock(res["hash"], 0)
        node.invalidateblock(res["hash"])
        return res["hash"], raw

    def sign(self, raw, form, round_number, keys):
        return self.nodes[1].signposroundcert(raw, form, round_number, keys)

    def header(self, node, block_hash):
        h = node.getblockheader(block_hash)
        return h["poscertified"], h["poscertifiedknown"], h["poscountersigs"]

    def tip_status(self, node, block_hash):
        for tip in node.getchaintips():
            if tip["hash"] == block_hash:
                return tip["status"]
        return None

    def run_test(self):
        MESSAGEMAP[b"poscert"] = msg_poscert
        _, producer, held, strict = self.nodes
        keys = [w for w, _ in self.stakers]
        three = keys[:3]

        self.log.info("Below N: bitfield certificates, on every node")
        self.advance_parent(PARENT_WARMUP_BLOCKS)
        for _ in range(N - 1):
            h, raw = self.produce()
            producer.reconsiderblock(h)
            for node in (held, strict):
                assert_equal(node.submitblock(raw), None)
        assert_equal(held.getblockcount(), N - 1)

        self.log.info("At N: a quorum form connects and is certified; an escape form is refused")
        b, b_raw = self.produce()
        # The legacy certificate is refused at N.
        assert_equal(held.submitblock(b_raw), "block-proof-invalid")
        # Not valve-eligible: the parent chain has not moved since the parent.
        esc_b = self.sign(b_raw, "escape", 0, keys)
        assert_equal(held.submitblock(esc_b["hex"]), "bad-posround-escape-not-eligible")
        q_b = self.sign(b_raw, "quorum", 0, three)
        assert_equal((q_b["hash"], q_b["seats"], q_b["signers"]), (b, 3, 3))
        producer.reconsiderblock(b)
        # The signatures were recorded before the RPC answered.
        recorded = [e for e in producer.getsigningrecord()["entries"] if e["kind"] == "precommit" and e["hash"] == b]
        assert_equal(sorted(e["round"] for e in recorded), [0, 0, 0])
        for node in (held, strict):
            assert_equal(node.submitblock(q_b["hex"]), None)
            assert_equal(node.getbestblockhash(), b)
            assert_equal(self.header(node, b), (True, True, 3))
            assert_equal(self.tip_status(node, b), "active")
            assert_equal(node.getblock(b, 0), q_b["hex"])
        self.wait_until(lambda: held.getposfinality()["finalized_height"] == N, timeout=60)
        assert_equal(held.getposfinality()["finalized_hash"], b)

        self.log.info("At N + 1, three parent blocks on: an escape form signed by every seat")
        b_anchor = held.getblockheader(b)["anchorheight"]
        self.advance_parent(3)
        e, e_raw = self.produce()
        esc_e = self.sign(e_raw, "escape", 0, keys)
        q_e = self.sign(e_raw, "quorum", 1, three)
        producer.reconsiderblock(e)
        assert held.getblockheader(b)["anchorheight"] == b_anchor
        assert_equal(esc_e["seats"], 4)
        # node3 asks for a median-time gap the parent chain has not reached.
        assert_equal(strict.submitblock(esc_e["hex"]), "bad-pos-escape-stall-too-soon")
        assert_equal(strict.getbestblockhash(), b)
        assert_equal(held.submitblock(esc_e["hex"]), None)
        assert_equal(held.getbestblockhash(), e)
        assert held.getblockheader(e)["anchorheight"] >= b_anchor + 3, "not valve-eligible"
        # Four seats of four, and still uncertified: the form decides, not the count.
        assert_equal(self.header(held, e), (False, True, 4))
        assert_equal(self.tip_status(held, e), "active")
        time.sleep(WINDOW_MS / 1000 + 2)
        assert_equal(held.getposfinality()["finalized_height"], N)

        self.log.info("A quorum form for the escape block arrives as a certificate: it replaces it")
        peer = held.add_p2p_connection(CertPeer())
        with held.assert_debug_log(["certificate of %s (height %d) upgraded from 4 to 3 member(s), now certified" % (e, N + 1)]):
            peer.send_message(msg_poscert(bytes.fromhex(q_e["header"])))
            self.wait_until(lambda: self.header(held, e) == (True, True, 3), timeout=30)
        self.wait_until(lambda: held.getposfinality()["finalized_height"] == N + 1, timeout=60)
        assert_equal(held.getposfinality()["finalized_hash"], e)
        assert_equal(held.getblockheader(e, False), q_e["header"])
        # Never the reverse: an escape form for a block held with the quorum form.
        peer.send_message(msg_poscert(bytes.fromhex(esc_e["header"])))
        peer.sync_with_ping()
        assert_equal(self.header(held, e), (True, True, 3))
        assert_equal(held.getblockheader(e, False), q_e["header"])
        held.disconnect_p2ps()

        self.log.info("The block is served with the quorum form, though its stored body holds the escape form")
        assert_equal(held.getblock(e, 0), q_e["hex"])
        self.restart_node(2, extra_args=self.anchored_args(2, True))
        assert_equal(held.getbestblockhash(), e)
        assert_equal(self.header(held, e), (True, True, 3))
        assert_equal(self.header(held, b), (True, True, 3))
        assert_equal(held.getblock(e, 0), q_e["hex"])
        # A fresh node that syncs only from it.
        self.stop_node(3)
        shutil.rmtree(os.path.join(self.nodes[3].datadir, "elementsregtest"))
        self.start_node(3, extra_args=self.anchored_args(3, True))
        self.connect_nodes(3, 2)
        self.sync_blocks([held, strict])
        assert_equal(strict.getbestblockhash(), e)
        assert_equal(self.header(strict, e), (True, True, 3))
        assert_equal(strict.getblock(e, 0), q_e["hex"])
        self.restart_node(3, extra_args=self.anchored_args(3, True))
        assert_equal(self.header(strict, e), (True, True, 3))
        self.disconnect_nodes(3, 2) if strict.getpeerinfo() else None

        self.log.info("A reorganization below N and back")
        below = held.getblockhash(N - 1)
        held.invalidateblock(below)
        assert_equal(held.getblockcount(), N - 2)
        held.reconsiderblock(below)
        self.wait_until(lambda: held.getbestblockhash() == e, timeout=30)
        assert_equal(self.header(held, b), (True, True, 3))
        assert_equal(self.header(held, e), (True, True, 3))
        assert_equal(held.getblock(e, 0), q_e["hex"])
        assert_equal(self.tip_status(held, e), "active")


if __name__ == '__main__':
    PosRoundCertFormsTest().main()
