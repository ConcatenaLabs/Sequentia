#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Per-peer rival branch verification during finality reconciliation.

An honest node relays only branches whose certificates it has verified, so a
forged branch comes from the peer that forged it. Each reconciliation walk pass
therefore walks at most one branch per connected peer (the branch of the tip
that peer currently announces as its own):

  1. A malicious peer flooding many distinct forged rival branches gets only its
     current announced tip walked once in the pass; on failure every branch
     stored exclusively from that peer is dropped, the peer is punished and
     skipped for the rest of the pass, and the walk moves immediately to the
     honest peer's certified branch and reconciles in the same pass.
  2. When a malicious peer and an honest peer share a valid rival prefix
     B1 -> B2 and the malicious peer extends it with a forged block F3 while
     the honest peer announces B1 -> B2 -> H3 -> H4 -> H5, failing F3 drops F3
     and the malicious peer's other branches without dropping B1 -> B2, so the
     honest peer's branch validates and reconciles in the same pass.
  3. Disconnected peers have their rival-block tracking cleaned up (never
     leaking into the local submitblock slot), and subsequent passes start
     fresh from connected peers' current announced tips.
  4. Reconciliation test-only hooks (-posreconcilestepsperpoll and
     -posreconcilereleasedelayms) are refused on test and sequentia via CLI,
     elements.conf, and settings.json.
  5. When an honest peer supplies a rival block and an attacker later sends a
     mutated full BLOCK with the same hash, immediate CheckBlock failure
     punishes only the attacker while leaving the honest peer unpunished and
     connected so its rival reconciles.
  6. When an attacker sends a forged rival block followed by repeated duplicate
     BLOCK messages of the same hash, its stored block source stays intact so
     PosRivalVerifier still punishes the attacker when it walks the branch.
"""

import json
import os
import shutil
import signal
import struct
import subprocess
import time
from io import BytesIO

from test_framework.address import byte_to_base58
from test_framework.authproxy import JSONRPCException
from test_framework.key import ECKey
from test_framework.messages import (
    MSG_BLOCK,
    MSG_TYPE_MASK,
    hash256,
    ser_compact_size,
    ser_string,
    uint256_from_str,
)
from test_framework.p2p import MESSAGEMAP, P2PInterface
from test_framework.script import CScript, OP_2
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    get_auth_cookie,
    get_datadir_path,
    p2p_port,
    pos_sign_after_share_lock,
    rpc_port,
)

PARENT_BLOCK_SECONDS = 600
PATIENCE = 60
STEPS_PER_POLL = 16
BLS_SIG_SIZE = 96
ANCHORED_FIXED_HEADER_LEN = 112


class RawMsg:
    """Pre-serialized P2P message for anchored headers and blocks."""

    def __init__(self, msgtype, payload):
        self.msgtype = msgtype
        self._payload = payload

    def serialize(self):
        return self._payload

    def __repr__(self):
        return f"RawMsg({self.msgtype!r}, len={len(self._payload)})"


class AnchoredPeer(P2PInterface):
    """P2P peer for con_bitcoin_anchor=1 chains that serves stored raw blocks on getdata."""

    KEEP = {
        b"version",
        b"verack",
        b"ping",
        b"pong",
        b"sendheaders",
        b"wtxidrelay",
        b"sendaddrv2",
        b"feefilter",
        b"sendcmpct",
        b"getdata",
    }

    def __init__(self):
        super().__init__()
        self.raw_blocks = {}
        self.getdata_requests = []

    def _on_data(self):
        while len(self.recvbuf) >= 24:
            if self.recvbuf[:4] != self.magic_bytes:
                raise ValueError("magic bytes mismatch")
            msgtype = self.recvbuf[4:16].split(b"\x00", 1)[0]
            msglen = struct.unpack("<i", self.recvbuf[16:20])[0]
            if len(self.recvbuf) < 24 + msglen:
                return
            checksum = self.recvbuf[20:24]
            msg = self.recvbuf[24:24 + msglen]
            if checksum != hash256(msg)[:4]:
                raise ValueError("bad P2P checksum")
            self.recvbuf = self.recvbuf[24 + msglen:]
            if msgtype in self.KEEP and msgtype in MESSAGEMAP:
                t = MESSAGEMAP[msgtype]()
                t.deserialize(BytesIO(msg))
                self._log_message("receive", t)
                self.on_message(t)

    def on_getdata(self, message):
        for inv in message.inv:
            self.getdata_requests.append(inv.hash)
            if (inv.type & MSG_TYPE_MASK) == MSG_BLOCK and inv.hash in self.raw_blocks:
                self.send_message(RawMsg(b"block", self.raw_blocks[inv.hash]))


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    return byte_to_base58(k.get_bytes() + b"\x01", 239), k.get_pubkey().get_bytes().hex()


def compact_at(raw, offset):
    n = raw[offset]
    if n < 253:
        return n, offset + 1
    if n == 253:
        return int.from_bytes(raw[offset + 1:offset + 3], "little"), offset + 3
    if n == 254:
        return int.from_bytes(raw[offset + 1:offset + 5], "little"), offset + 5
    return int.from_bytes(raw[offset + 1:offset + 9], "little"), offset + 9


def split_anchored_block(raw):
    """Return (fixed_112, challenge, solution, tx_body) from serialized anchored block bytes."""
    fixed = raw[:ANCHORED_FIXED_HEADER_LEN]
    c_len, c_off = compact_at(raw, ANCHORED_FIXED_HEADER_LEN)
    challenge = raw[c_off:c_off + c_len]
    s_len, s_off = compact_at(raw, c_off + c_len)
    solution = raw[s_off:s_off + s_len]
    tx_body = raw[s_off + s_len:]
    return fixed, challenge, solution, tx_body


class RawAnchoredBlock:
    def __init__(self, raw_bytes):
        self.raw = bytes(raw_bytes)
        fixed, challenge, solution, _ = split_anchored_block(self.raw)
        h_bytes = hash256(fixed + ser_string(challenge))
        self.sha256 = uint256_from_str(h_bytes)
        self.hash = h_bytes[::-1].hex()
        self.header = fixed + ser_string(challenge) + ser_string(solution)
        self.nTime = struct.unpack("<I", fixed[68:72])[0]
        self.block_height = struct.unpack("<I", fixed[72:76])[0]


def make_headers_msg(blocks):
    payload = ser_compact_size(len(blocks)) + b"".join(b.header + b"\x00" for b in blocks)
    return RawMsg(b"headers", payload)


def script_pushes(script, limit=None):
    pushes, i = [], 0
    while i < len(script):
        if limit is not None and len(pushes) == limit:
            return pushes, script[i:]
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
        elif opcode == 0x4e:
            size = struct.unpack("<I", script[i:i + 4])[0]
            i += 4
        else:
            raise ValueError("not a push-only script: opcode %#x" % opcode)
        pushes.append(script[i:i + size])
        i += size
    return (pushes, b"") if limit is not None else pushes


def corrupt_aggregate(blk):
    """Flip bytes in the 96-byte BLS aggregate signature while preserving the block hash."""
    fixed, challenge, solution, tx_body = split_anchored_block(blk.raw)
    (leader_sig, agg, bitfield), tail = script_pushes(solution, limit=3)
    assert_equal(len(agg), BLS_SIG_SIZE)
    bad = bytearray(agg)
    bad[0] ^= 0xff
    bad[-1] ^= 0xff
    bad_sol = bytes(CScript([leader_sig, bytes(bad), bitfield])) + tail
    out = RawAnchoredBlock(fixed + ser_string(challenge) + ser_string(bad_sol) + tx_body)
    assert_equal(out.hash, blk.hash)
    return out


def mutate_block_body(blk):
    """Flip a non-witness coinbase header byte so CheckBlock fails bad-txnmrklroot with identical hash."""
    fixed, challenge, solution, tx_body = split_anchored_block(blk.raw)
    assert len(tx_body) > 5
    mutated = bytearray(tx_body)
    mutated[1] ^= 0x01
    out = RawAnchoredBlock(fixed + ser_string(challenge) + ser_string(solution) + bytes(mutated))
    assert_equal(out.hash, blk.hash)
    return out


def forge_unstaked_branch(templates, prev_hash_hex, base_time, height_override_start=None):
    """Build a syntactically header-valid anchored rival branch signed by a fresh unstaked key.

    Each block passes AcceptBlockHeader / CheckChallenge / CheckProof / ContextualCheckBlock
    so it is stored to disk as a rival fork, and fails ConnectBlock in PosRivalVerifier
    with bad-pos-leader-not-staker.
    """
    attacker = ECKey()
    attacker.generate(compressed=True)
    pub = attacker.get_pubkey().get_bytes()
    challenge = bytes(CScript([OP_2, pub]))
    prev_bytes = bytes.fromhex(prev_hash_hex)[::-1]
    branch = []
    for idx, tmpl in enumerate(templates):
        fixed, _, _, tx_body = split_anchored_block(tmpl.raw)
        height = (height_override_start + idx) if height_override_start is not None else tmpl.block_height
        new_fixed = (
            fixed[:4]
            + prev_bytes
            + fixed[36:68]
            + struct.pack("<I", base_time + idx)
            + struct.pack("<I", height)
            + fixed[76:112]
        )
        h_bytes = hash256(new_fixed + ser_string(challenge))
        leader_sig = attacker.sign_ecdsa(h_bytes)
        fake_agg = bytes([(idx + 1) & 0xff]) * BLS_SIG_SIZE
        solution = bytes(CScript([leader_sig, fake_agg, b"\x07", 3]))
        forged = RawAnchoredBlock(new_fixed + ser_string(challenge) + ser_string(solution) + tx_body)
        prev_bytes = h_bytes
        branch.append(forged)
    return branch


class PosReconcilePerPeerTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.stakers = [make_staker() for _ in range(3)]

    def add_options(self, parser):
        parser.add_argument(
            "--case",
            default="all",
            choices=("all", "1", "2", "3", "4", "5", "6"),
            help="Run a single sub-case (1..6) or all cases (default: all)",
        )

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self, split=False):
        self.nodes = []
        chain = "elementsregtest"
        self.add_nodes(
            1,
            [[
                "-port=%d" % p2p_port(0),
                "-rpcport=%d" % rpc_port(0),
                "-validatepegin=0",
                "-initialfreecoins=0",
                "-con_blocksubsidy=5000000000",
                "-anyonecanspendaremine=1",
                "-signblockscript=51",
            ]],
            chain=[chain],
        )
        self.start_node(0)
        parentgenesis = self.nodes[0].getblockhash(0)
        self.parent_time = self.nodes[0].getblockheader(parentgenesis)["time"]
        rpc_u, rpc_p = get_auth_cookie(get_datadir_path(self.options.tmpdir, 0), chain)

        def validator(i, stakers):
            extra = ["-posreconcilestepsperpoll=%d" % STEPS_PER_POLL, "-debug=validation", "-debug=net"] if i == 1 else []
            return [
                "-validatepegin=0",
                "-anyonecanspendaremine=1",
                "-signblockscript=51",
                "-par=1",
                "-con_pos=1",
                "-posvrf=1",
                "-posbls=1",
                "-pospubliccommittee=1",
                "-poscommitteesize=3",
                "-posslotinterval=1",
                "-con_max_block_sig_size=4000",
                "-con_blocksubsidy=5000000000",
                "-posfinalitydelayms=200",
                "-posreconcilepatience=%d" % PATIENCE,
                "-con_bitcoin_anchor=1",
                "-validateanchor=1",
                "-anchorpollinterval=1",
                "-anchorminconf=1",
                "-mainchainrpchost=127.0.0.1",
                "-mainchainrpcport=%d" % rpc_port(0),
                "-mainchainrpcuser=%s" % rpc_u,
                "-mainchainrpcpassword=%s" % rpc_p,
                "-parentgenesisblockhash=%s" % parentgenesis,
                "-port=%d" % p2p_port(i),
                "-rpcport=%d" % rpc_port(i),
            ] + extra + stakers

        plain = ["-staker=%s:1" % pub for _, pub in self.stakers]
        self.add_nodes(2, [validator(1, plain), validator(2, plain)], chain=[chain, chain])
        self.start_node(1)
        self.specs = ["-staker=%s:1%s" % (pub, self.nodes[1].getblsregistration(wif)["spec"]) for wif, pub in self.stakers]
        self.stop_node(1)
        shutil.rmtree(os.path.join(self.nodes[1].datadir, chain))
        self.start_node(1, extra_args=validator(1, self.specs))
        self.start_node(2, extra_args=validator(2, self.specs))
        self.nodes[0].createwallet(wallet_name="w", descriptors=True)
        self.parent_addr = self.nodes[0].getnewaddress()

    def mine_parent(self, n):
        for _ in range(n):
            self.parent_time += PARENT_BLOCK_SECONDS
            self.nodes[0].setmocktime(self.parent_time)
            self.generatetoaddress(self.nodes[0], 1, self.parent_addr, sync_fun=self.no_op)

    def mint(self, node):
        wifs = [w for w, _ in self.stakers]
        last = None
        for _ in range(30):
            for wif in wifs:
                try:
                    return pos_sign_after_share_lock(node.generateposblock, wif, [w for w in wifs if w != wif])["hash"]
                except JSONRPCException as e:
                    last = e
            time.sleep(0.4)
        raise AssertionError("no staker could mint a block: %s" % last)

    def branch(self, node, n):
        out = []
        for _ in range(n):
            out.append(self.mint(node))
            time.sleep(1.1)
        return out

    def load_block(self, node, block_hash):
        return RawAnchoredBlock(bytes.fromhex(node.getblock(block_hash, 0)))

    def split_two_own(self):
        """Sync stalled and builder, disconnect, then mint and finalize two local blocks on stalled."""
        stalled, builder = self.nodes[1], self.nodes[2]
        stalled.disconnect_p2ps()
        self.connect_nodes(1, 2)
        self.sync_blocks([stalled, builder])
        self.disconnect_nodes(1, 2)
        fork_hash = builder.getbestblockhash()
        own1 = self.mint(stalled)
        time.sleep(1.1)
        own2 = self.mint(stalled)
        self.wait_until(lambda: stalled.getposfinality().get("finalized_hash") == own2, timeout=30)
        own2_time = stalled.getblockheader(own2)["time"]
        self.wait_until(lambda: time.time() > own2_time + 1.5, timeout=60)
        return fork_hash, own1, own2, stalled.getposfinality()["finalized_height"]

    def mark(self, node):
        with open(node.debug_log_path, "rb") as fh:
            fh.seek(0, 2)
            return fh.tell()

    def log_since(self, node, pos):
        with open(node.debug_log_path, encoding="utf-8", errors="replace") as fh:
            fh.seek(pos)
            return fh.read()

    def tip_status(self, node, block_hash):
        for tip in node.getchaintips():
            if tip["hash"] == block_hash:
                return tip["status"]
        return None

    def stored(self, node, block_hash):
        try:
            return node.getblock(block_hash, 0)
        except JSONRPCException:
            return None

    def send_branch_p2p(self, peer, blocks):
        peer.send_message(make_headers_msg(blocks))
        for blk in blocks:
            peer.send_message(RawMsg(b"block", blk.raw))
        peer.sync_with_ping()

    def run_test(self):
        case = self.options.case
        if case in ("all", "4"):
            self.case_reconcile_test_hooks_refused_on_named_chains()
            if case == "4":
                return
        self.mine_parent(20)
        self.mint(self.nodes[1])
        if case in ("all", "1"):
            self.case_forged_flood_single_pass()
        if case in ("all", "2"):
            self.case_shared_honest_prefix()
        if case in ("all", "3"):
            self.case_disconnect_cleanup_and_next_pass_resumes()
        if case in ("all", "5"):
            self.case_duplicate_mutated_block_punishes_attacker_not_honest()
        if case in ("all", "6"):
            self.case_duplicate_forged_blocks_still_punish_attacker()

    def case_forged_flood_single_pass(self):
        stalled, builder = self.nodes[1], self.nodes[2]
        self.log.info("Test 1: 12 forged branches from one peer cost at most 1 walk in the pass and all 12 are dropped")
        fork_hash, own1, own2, final_h = self.split_two_own()

        # Real certified rival branch of 5 blocks (fork_h + 1 .. fork_h + 5 == final_h + 3).
        real_hashes = self.branch(builder, 5)
        real_blocks = [self.load_block(builder, h) for h in real_hashes]
        assert own1 not in real_hashes and own2 not in real_hashes

        # 12 distinct forged branches forking off own1 (fork height = fork_h + 1, strictly higher than
        # real_blocks' fork height = fork_h, so fork-height ordering always places forged branches first).
        base_t = max(int(time.time()), real_blocks[-1].nTime) + 5
        forged_branches = [
            forge_unstaked_branch(real_blocks[1:], own1, base_t + i * 10)
            for i in range(12)
        ]

        m = self.mark(stalled)
        peer_p = stalled.add_p2p_connection(AnchoredPeer())
        for fb in forged_branches:
            self.send_branch_p2p(peer_p, fb)
        for fb in forged_branches:
            assert_equal(self.tip_status(stalled, fb[-1].hash), "valid-headers")
            assert self.stored(stalled, fb[-1].hash) is not None

        peer_h = stalled.add_p2p_connection(AnchoredPeer())
        for blk in real_blocks:
            peer_h.raw_blocks[blk.sha256] = blk.raw
        peer_h.send_message(make_headers_msg(real_blocks))
        self.wait_until(lambda: self.tip_status(stalled, real_hashes[-1]) == "valid-headers", timeout=30)

        # Wait for the very first reconciliation walk poll to run and verify single-pass healing.
        self.wait_until(lambda: "PoS reconciliation walk:" in self.log_since(stalled, m), timeout=PATIENCE + 30)
        self.wait_until(lambda: stalled.getbestblockhash() == real_hashes[-1], timeout=15)
        self.wait_until(lambda: stalled.getposfinality()["finalized_height"] > final_h, timeout=30)

        log = self.log_since(stalled, m)
        before_validated = log.split("validated from the fork")[0]
        assert_equal(before_validated.count("PoS reconciliation walk:"), 0)
        assert_equal(log.count("bad-pos-leader-not-staker"), 1)
        assert "Misbehaving:" in log

        # Every branch stored exclusively from peer_p (including the 11 unwalked branches) was dropped.
        for fb in forged_branches:
            assert_equal(self.tip_status(stalled, fb[-1].hash), "headers-only")
            for blk in fb:
                assert_equal(self.stored(stalled, blk.hash), None)

        stalled.disconnect_p2ps()

    def case_shared_honest_prefix(self):
        stalled, builder = self.nodes[1], self.nodes[2]
        self.log.info("Test 2: Failing a peer's forged extension drops its branches without dropping a shared honest prefix")
        fork_hash, own1, own2, final_h = self.split_two_own()

        # Shared valid certified prefix B1 -> B2.
        prefix_hashes = self.branch(builder, 2)
        b1, b2 = [self.load_block(builder, h) for h in prefix_hashes]

        # Build a distinct sibling F3 on top of B2 with a corrupted BLS aggregate, then roll builder back to B2.
        sib3_hash = self.mint(builder)
        f3 = corrupt_aggregate(self.load_block(builder, sib3_hash))
        sib3_time = builder.getblockheader(sib3_hash)["time"]
        builder.invalidateblock(sib3_hash)
        assert_equal(builder.getbestblockhash(), prefix_hashes[-1])
        self.wait_until(lambda: time.time() > sib3_time + 1.5, timeout=30)

        # Honest certified continuation H3 -> H4 -> H5 on top of B2.
        honest_tail_hashes = self.branch(builder, 3)
        assert sib3_hash not in honest_tail_hashes
        h3, h4, h5 = [self.load_block(builder, h) for h in honest_tail_hashes]

        # Extend F3 to required_height (F4 -> F5) and also prepare 6 extra forged branches off own1.
        base_t = max(int(time.time()), h5.nTime) + 5
        f4, f5 = forge_unstaked_branch([h4, h5], f3.hash, base_t)
        extra_forged = [
            forge_unstaked_branch([b2, h3, h4, h5], own1, base_t + 20 + i * 10)
            for i in range(6)
        ]

        m = self.mark(stalled)
        # Connect attacker peer_p FIRST (lower NodeId -> walked before peer_h at equal fork height).
        peer_p = stalled.add_p2p_connection(AnchoredPeer())
        for ef in extra_forged:
            self.send_branch_p2p(peer_p, ef)
        # peer_p delivers shared prefix B1 -> B2 and its current forged extension F3 -> F4 -> F5.
        self.send_branch_p2p(peer_p, [b1, b2, f3, f4, f5])
        assert_equal(self.tip_status(stalled, f5.hash), "valid-headers")
        for ef in extra_forged:
            assert_equal(self.tip_status(stalled, ef[-1].hash), "valid-headers")

        # Connect honest peer_h SECOND; stalled already holds B1 -> B2 on disk so headers-first sync
        # only downloads H3 -> H4 -> H5 from peer_h while peer_h's announced tip covers B1..H5.
        peer_h = stalled.add_p2p_connection(AnchoredPeer())
        for blk in (b1, b2, h3, h4, h5):
            peer_h.raw_blocks[blk.sha256] = blk.raw
        peer_h.send_message(make_headers_msg([b1, b2, h3, h4, h5]))
        self.wait_until(lambda: self.tip_status(stalled, h5.hash) == "valid-headers", timeout=30)

        # Wait for the single reconciliation pass: peer_p fails on F3, F3..F5 + extra_forged drop,
        # B1 -> B2 stays intact, and peer_h's B1 -> B2 -> H3 -> H4 -> H5 validates in the SAME pass.
        self.wait_until(lambda: "PoS reconciliation walk:" in self.log_since(stalled, m), timeout=PATIENCE + 30)
        self.wait_until(lambda: stalled.getbestblockhash() == h5.hash, timeout=15)
        self.wait_until(lambda: stalled.getposfinality()["finalized_height"] > final_h, timeout=30)

        log = self.log_since(stalled, m)
        pos_fail = log.find("bad-posbls-agg-invalid")
        pos_valid = log.find("validated from the fork")
        assert pos_fail >= 0 and pos_valid > pos_fail, log
        assert_equal(log[:pos_valid].count("PoS reconciliation walk:"), 0)
        assert_equal(log.count("bad-pos-leader-not-staker"), 0)
        assert "Misbehaving:" in log

        # Shared prefix B1 -> B2 remained stored and is now active; F3..F5 and extra_forged were dropped.
        assert self.stored(stalled, b1.hash) is not None
        assert self.stored(stalled, b2.hash) is not None
        for dropped in [f3, f4, f5] + [blk for ef in extra_forged for blk in ef]:
            assert_equal(self.stored(stalled, dropped.hash), None)

        stalled.disconnect_p2ps()

    def case_disconnect_cleanup_and_next_pass_resumes(self):
        stalled, builder = self.nodes[1], self.nodes[2]
        self.log.info("Test 3: Disconnected peer state is cleaned up and subsequent pass resumes from current tips")
        fork_hash, own1, own2, final_h = self.split_two_own()

        real_hashes = self.branch(builder, 5)
        real_blocks = [self.load_block(builder, h) for h in real_hashes]
        base_t = max(int(time.time()), real_blocks[-1].nTime) + 5

        # Peer disconnects after storing 5 forged branches: must be cleaned up and never leak to local slot.
        disc_branches = [
            forge_unstaked_branch(real_blocks[1:], own1, base_t + i * 10)
            for i in range(5)
        ]
        peer_disc = stalled.add_p2p_connection(AnchoredPeer())
        for db in disc_branches:
            self.send_branch_p2p(peer_disc, db)
        for db in disc_branches:
            assert_equal(self.tip_status(stalled, db[-1].hash), "valid-headers")
        stalled.disconnect_p2ps()
        self.wait_until(lambda: len(stalled.getpeerinfo()) == 0, timeout=15)

        # Connect an honest peer that initially announces a higher headers-only branch (missing bodies)
        # before switching its announced tip to the lower-height, fully-downloaded certified branch.
        unfetched_headers = forge_unstaked_branch(
            real_blocks + [real_blocks[-1]],
            fork_hash,
            base_t + 100,
            height_override_start=real_blocks[0].block_height,
        )

        m = self.mark(stalled)
        peer_h = stalled.add_p2p_connection(AnchoredPeer())
        peer_h.send_message(make_headers_msg(unfetched_headers))
        peer_h.sync_with_ping()

        # Pass 1 runs past patience: disconnected peer's 5 stored forged branches are NOT walked.
        self.wait_until(lambda: "PoS reconciliation walk:" in self.log_since(stalled, m), timeout=PATIENCE + 30)
        assert_equal(self.log_since(stalled, m).count("bad-pos-leader-not-staker"), 0)
        assert_equal(stalled.getbestblockhash(), own2)

        # Peer H now announces and serves the real certified branch (5 blocks, lower than the 6 headers above).
        for blk in real_blocks:
            peer_h.raw_blocks[blk.sha256] = blk.raw
        peer_h.send_message(make_headers_msg(real_blocks))
        self.wait_until(lambda: self.tip_status(stalled, real_hashes[-1]) == "valid-headers", timeout=30)

        # Next pass starts fresh from peer_h's current announced tip and reconciles.
        self.wait_until(lambda: stalled.getbestblockhash() == real_hashes[-1], timeout=30)
        self.wait_until(lambda: stalled.getposfinality()["finalized_height"] > final_h, timeout=30)
        assert_equal(self.log_since(stalled, m).count("bad-pos-leader-not-staker"), 0)
        stalled.disconnect_p2ps()

    def case_duplicate_mutated_block_punishes_attacker_not_honest(self):
        stalled, builder = self.nodes[1], self.nodes[2]
        self.log.info("Test 5: Duplicate mutated BLOCK punishes only the attacker, leaving honest supplier connected to reconcile")
        fork_hash, own1, own2, final_h = self.split_two_own()

        real_hashes = self.branch(builder, 5)
        real_blocks = [self.load_block(builder, h) for h in real_hashes]
        assert own1 not in real_hashes and own2 not in real_hashes

        m = self.mark(stalled)
        peer_h = stalled.add_p2p_connection(AnchoredPeer())
        self.wait_until(lambda: len(stalled.getpeerinfo()) == 1, timeout=15)
        peer_h_id = stalled.getpeerinfo()[0]["id"]
        self.send_branch_p2p(peer_h, real_blocks)
        assert_equal(self.tip_status(stalled, real_hashes[-1]), "valid-headers")
        assert self.stored(stalled, real_hashes[0]) is not None

        peer_p = stalled.add_p2p_connection(AnchoredPeer())
        self.wait_until(lambda: len(stalled.getpeerinfo()) == 2, timeout=15)
        peer_p_ids = [p["id"] for p in stalled.getpeerinfo() if p["id"] != peer_h_id]
        assert_equal(len(peer_p_ids), 1)
        peer_p_id = peer_p_ids[0]

        mutated = mutate_block_body(real_blocks[0])
        peer_p.send_message(RawMsg(b"block", mutated.raw))

        # Only attacker peer_p is punished (100 misbehavior) and disconnected;
        # honest peer_h stays connected with 0 misbehavior.
        self.wait_until(lambda: "Misbehaving:" in self.log_since(stalled, m), timeout=15)
        self.wait_until(lambda: len(stalled.getpeerinfo()) == 1, timeout=15)
        log = self.log_since(stalled, m)
        assert f"Misbehaving: peer={peer_p_id} (0 -> 100)" in log, f"Expected attacker peer {peer_p_id} punished:\n{log}"
        assert f"Misbehaving: peer={peer_h_id}" not in log, f"Honest peer {peer_h_id} was wrongly punished:\n{log}"
        remaining_ids = [p["id"] for p in stalled.getpeerinfo()]
        assert_equal(remaining_ids, [peer_h_id])

        # Honest peer_h's stored rival branch reconciles normally.
        self.wait_until(lambda: stalled.getbestblockhash() == real_hashes[-1], timeout=PATIENCE + 30)
        self.wait_until(lambda: stalled.getposfinality()["finalized_height"] > final_h, timeout=30)
        stalled.disconnect_p2ps()

    def case_duplicate_forged_blocks_still_punish_attacker(self):
        stalled, builder = self.nodes[1], self.nodes[2]
        self.log.info("Test 6: Repeated duplicate BLOCK messages from attacker preserve source and still punish on walk")
        fork_hash, own1, own2, final_h = self.split_two_own()

        real_hashes = self.branch(builder, 5)
        real_blocks = [self.load_block(builder, h) for h in real_hashes]
        base_t = max(int(time.time()), real_blocks[-1].nTime) + 5
        forged = forge_unstaked_branch(real_blocks[1:], own1, base_t)

        m = self.mark(stalled)
        peer_p = stalled.add_p2p_connection(AnchoredPeer())
        self.wait_until(lambda: len(stalled.getpeerinfo()) == 1, timeout=15)
        peer_p_id = stalled.getpeerinfo()[0]["id"]
        self.send_branch_p2p(peer_p, forged)
        assert_equal(self.tip_status(stalled, forged[-1].hash), "valid-headers")
        assert self.stored(stalled, forged[0].hash) is not None

        # Send 6 duplicate copies of the forged rival block; mapBlockSource must stay intact.
        for _ in range(6):
            peer_p.send_message(RawMsg(b"block", forged[0].raw))
        peer_p.sync_with_ping()

        peer_h = stalled.add_p2p_connection(AnchoredPeer())
        self.wait_until(lambda: len(stalled.getpeerinfo()) == 2, timeout=15)
        peer_h_ids = [p["id"] for p in stalled.getpeerinfo() if p["id"] != peer_p_id]
        assert_equal(len(peer_h_ids), 1)
        peer_h_id = peer_h_ids[0]
        for blk in real_blocks:
            peer_h.raw_blocks[blk.sha256] = blk.raw
        peer_h.send_message(make_headers_msg(real_blocks))
        self.wait_until(lambda: self.tip_status(stalled, real_hashes[-1]) == "valid-headers", timeout=30)

        self.wait_until(lambda: stalled.getbestblockhash() == real_hashes[-1], timeout=PATIENCE + 30)
        self.wait_until(lambda: stalled.getposfinality()["finalized_height"] > final_h, timeout=30)
        self.wait_until(lambda: peer_p_id not in [p["id"] for p in stalled.getpeerinfo()], timeout=15)

        log = self.log_since(stalled, m)
        assert_equal(log.count("bad-pos-leader-not-staker"), 1)
        assert f"Misbehaving: peer={peer_p_id} (0 -> 100)" in log, f"Expected attacker peer {peer_p_id} punished:\n{log}"
        assert f"Misbehaving: peer={peer_h_id}" not in log, f"Honest peer {peer_h_id} was wrongly punished:\n{log}"
        stalled.disconnect_p2ps()

    def check_hook_refused(self, label, chain, net_subdir, mode, key, val, extra_cli=()):
        dd = os.path.join(self.options.tmpdir, label)
        net_dir = os.path.join(dd, net_subdir)
        os.makedirs(net_dir, exist_ok=True)

        cli_hook = []
        if mode == "cli":
            cli_hook = [f"-{key}={val}"]
        elif mode == "conf":
            with open(os.path.join(dd, "elements.conf"), "w", encoding="utf-8") as fh:
                fh.write(f"{key}={val}\n")
        elif mode == "settings":
            with open(os.path.join(net_dir, "settings.json"), "w", encoding="utf-8") as fh:
                json.dump({key: val}, fh)
        else:
            raise AssertionError(f"unknown mode {mode}")

        cmd = [
            self.options.bitcoind,
            f"-chain={chain}",
            f"-datadir={dd}",
            "-connect=0",
            "-listen=0",
            "-server=0",
            "-validateanchor=0",
            f"-port={p2p_port(4)}",
            f"-rpcport={rpc_port(4)}",
            "-printtoconsole",
        ] + list(extra_cli) + cli_hook

        proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        timed_out = False
        try:
            out, _ = proc.communicate(timeout=8)
        except subprocess.TimeoutExpired:
            timed_out = True
            os.kill(proc.pid, signal.SIGTERM)
            try:
                out, _ = proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                os.kill(proc.pid, signal.SIGKILL)
                out, _ = proc.communicate(timeout=5)

        assert not timed_out, f"sequentiad -chain={chain} ({mode}) started instead of refusing {key}:\n{out[-800:]}"
        assert proc.returncode != 0, f"sequentiad -chain={chain} ({mode}) exited 0 for {key}:\n{out[-800:]}"
        assert (
            "is a test-only fault injection and is refused" in out
            or "is for tests on regtest and custom chains; it is not allowed" in out
        ), f"unexpected refusal message for {key} on {chain} ({mode}):\n{out[-800:]}"

    def case_reconcile_test_hooks_refused_on_named_chains(self):
        self.log.info("Test 4: Reconciliation test hooks are refused on test and sequentia via CLI, conf, and settings.json")
        chains = [
            ("test", "testnet3", []),
            ("sequentia", "sequentia", ["-allowplaceholdergenesis=1"]),
        ]
        hooks = [
            ("posreconcilestepsperpoll", 1),
            ("posreconcilereleasedelayms", 100),
        ]
        for chain, subdir, extra in chains:
            for mode in ("cli", "conf", "settings"):
                for key, val in hooks:
                    self.check_hook_refused(f"guard_{chain}_{mode}_{key}", chain, subdir, mode, key, val, extra)


if __name__ == "__main__":
    PosReconcilePerPeerTest().main()
