#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Safe staggered reset, 3-state anchor standing, race safety, and mid-collection restart.

Covers:
1. Staggered below-quorum lost-anchor reset (-posdebugroundskewms and
   -posdebugsigndelayms): Member 1 resets on `anchor-stale` and proposes on
   Bitcoin's new branch while Member 2 is still in the old collection; Member 2
   confirms the old anchor is stale and resets without equivocation conviction.
2. Empty collection exhaustion after excluding the sole candidate for
   equivocation while local proposal build failed.
3. Deferred sole candidate (`anchor-unverifiable`) still runs out the collection
   schedule and calls RestartCollection.
4. Unreachable/timed-out parent RPC during conflicting proposals (`Unknown`
   anchor standing) neither falsely excludes an honest leader nor marks the
   unjudged proposal seen.
5. Fresh proposal recorded concurrently while a stale-anchor RPC is in flight
   is never wiped when the stale candidate is dropped.
6. Repeated distinct stale-anchor proposals from one leader at one height are
   capped after 1 parent RPC check so `msghand` cannot hammer parent RPC.
7. A member restarted mid-collection after flooding a proposal keeps its prior
   proposal record for the active collection rather than flooding a conflicting
   proposal on the same standing Bitcoin history, while still re-proposing
   legitimately once `RestartCollection` runs.
"""

import hashlib
import http.client
import http.server
import itertools
import json
import os
import re
import shutil
import struct
import threading
import time

from test_framework.address import byte_to_base58
from test_framework.key import ECKey
from test_framework.p2p import MESSAGEMAP, P2PInterface
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, get_auth_cookie, get_datadir_path, p2p_port, rpc_port


def sha256d(data):
    return hashlib.sha256(hashlib.sha256(data).digest()).digest()


def parse_pos_proposal_offsets(payload):
    assert len(payload) > 114
    chal_len = payload[112]
    assert chal_len < 253
    chal_end = 113 + chal_len
    sol_len = payload[chal_end]
    assert sol_len < 253
    sol_end = chal_end + 1 + sol_len
    blk_hash_le = sha256d(payload[:chal_end])
    return chal_end, sol_end, blk_hash_le[::-1].hex()


def resign_proposal_with_time_delta(payload, eckey, time_delta):
    chal_end, sol_end, _ = parse_pos_proposal_offsets(payload)
    hdr_preimage = bytearray(payload[:chal_end])
    (old_ntime,) = struct.unpack_from("<I", hdr_preimage, 68)
    struct.pack_into("<I", hdr_preimage, 68, old_ntime + time_delta)
    new_hash_le = sha256d(bytes(hdr_preimage))
    der_sig = eckey.sign_ecdsa(new_hash_le, low_s=True)
    assert len(der_sig) < 76
    sol_script = bytes([len(der_sig)]) + der_sig
    sol_ser = bytes([len(sol_script)]) + sol_script
    new_payload = bytes(hdr_preimage) + sol_ser + payload[sol_end:]
    _, _, new_hash_hex = parse_pos_proposal_offsets(new_payload)
    return new_hash_hex, new_payload


def _raw_pos_msg(name):
    class Raw:
        msgtype = name.encode()

        def __init__(self, payload=b""):
            self.payload = payload

        def deserialize(self, f):
            self.payload = f.read()

        def serialize(self):
            return self.payload

    return Raw


_RAW_POS = {
    m: _raw_pos_msg(m)
    for m in ("posproposal", "poscmpctprop", "getposprop", "posshare", "poscert", "getposcert")
}
for _m, _cls in _RAW_POS.items():
    MESSAGEMAP[_m.encode()] = _cls


class ProposalTap(P2PInterface):
    def __init__(self, forward_to=None, fetch_compact=False):
        super().__init__()
        self.forward_to = forward_to
        self.fetch_compact = fetch_compact
        self.lock = threading.Lock()
        self.full_by_hash = {}

    def on_poscmpctprop(self, message):
        if self.fetch_compact and len(message.payload) > 114:
            chal_len = message.payload[112]
            if chal_len < 253 and len(message.payload) >= 113 + chal_len:
                blk_hash_le = sha256d(message.payload[: 113 + chal_len])
                self.send_message(_RAW_POS["getposprop"](blk_hash_le))

    def on_posproposal(self, message):
        if len(message.payload) > 114:
            _, _, h_hex = parse_pos_proposal_offsets(message.payload)
            with self.lock:
                self.full_by_hash[h_hex] = message.payload
        if self.forward_to is not None:
            self.forward_to.send_message(_RAW_POS["posproposal"](message.payload))


for _m in ("getposprop", "posshare", "poscert", "getposcert"):
    setattr(ProposalTap, "on_" + _m, lambda self, message: None)


class ParentGate:
    def __init__(self, port, upstream_port):
        gate = self
        self.lock = threading.Lock()
        self.shut = False
        self.header_batches = 0
        self.header_batches_by_hash = {}
        self.header_calls_by_hash = {}
        self.rpc_calls_by_method = {}
        self.total_calls = 0
        self.pause_on_hash = None
        self.paused_event = threading.Event()
        self.release_event = threading.Event()

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                try:
                    body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                except (BrokenPipeError, ConnectionResetError):
                    self.close_connection = True
                    return
                body_text = body.decode("utf-8", errors="replace")
                try:
                    req = json.loads(body_text)
                except ValueError:
                    req = None
                calls = req if isinstance(req, list) else [req]
                method_list = [
                    c.get("method", "")
                    for c in calls
                    if isinstance(c, dict) and isinstance(c.get("method"), str)
                ]
                methods = set(method_list)
                header_hash_calls = [
                    c["params"][0]
                    for c in calls
                    if isinstance(c, dict)
                    and c.get("method") == "getblockheader"
                    and isinstance(c.get("params"), list)
                    and c["params"]
                    and isinstance(c["params"][0], str)
                ]
                with gate.lock:
                    shut = gate.shut
                    pause_hash = gate.pause_on_hash
                    gate.total_calls += len(method_list)
                    for method_name in method_list:
                        gate.rpc_calls_by_method[method_name] = gate.rpc_calls_by_method.get(method_name, 0) + 1
                    if "getblockheader" in methods:
                        gate.header_batches += 1
                        for h_param in set(header_hash_calls):
                            gate.header_batches_by_hash[h_param] = gate.header_batches_by_hash.get(h_param, 0) + 1
                        for h_param in header_hash_calls:
                            gate.header_calls_by_hash[h_param] = gate.header_calls_by_hash.get(h_param, 0) + 1
                if shut and methods & {"getblockheader", "getblock"}:
                    self.close_connection = True
                    return
                if pause_hash and "getblockheader" in methods and pause_hash in body_text:
                    with gate.lock:
                        gate.pause_on_hash = None
                    gate.paused_event.set()
                    gate.release_event.wait(timeout=20)
                c = http.client.HTTPConnection("127.0.0.1", upstream_port, timeout=30)
                try:
                    c.request(
                        "POST",
                        self.path,
                        body,
                        {k: v for k, v in self.headers.items() if k.lower() in ("authorization", "content-type")},
                    )
                    r = c.getresponse()
                    data = r.read()
                finally:
                    c.close()
                try:
                    self.send_response(r.status)
                    self.send_header("Content-Type", "application/json")
                    self.send_header("Content-Length", str(len(data)))
                    self.end_headers()
                    self.wfile.write(data)
                except (BrokenPipeError, ConnectionResetError):
                    self.close_connection = True

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.release_event.set()
        self.server.shutdown()
        self.server.server_close()


PARENT_BLOCK_SECONDS = 600
CAP = 6
ROUND_MS = 2600
WINDOW_MS = 650
SPACING_S = 10


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    return byte_to_base58(k.get_bytes() + b"\x01", 239), k.get_pubkey().get_bytes().hex(), k


class PosStaggeredResetTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 7
        self.staker_keys = []
        self.stakers = []
        for _ in range(6):
            wif, pub, k = make_staker()
            self.stakers.append((wif, pub))
            self.staker_keys.append(k)

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def base(self, i):
        return [
            f"-port={p2p_port(i)}",
            f"-rpcport={rpc_port(i)}",
            "-validatepegin=0",
            "-anyonecanspendaremine=1",
            "-signblockscript=51",
            "-con_pos=1",
            "-posvrf=1",
            "-posbls=1",
            "-pospubliccommittee=1",
            f"-poscommitteesize={CAP}",
            "-posslotinterval=1",
            f"-posblockspacing={SPACING_S}",
            "-posblockspacingheight=1",
            f"-poswindowms={WINDOW_MS}",
            f"-posroundms={ROUND_MS}",
            "-posexpraceheight=1",
            "-con_max_block_sig_size=8000",
            "-con_blocksubsidy=0",
            "-initialfreecoins=1000000000000",
            "-con_connect_genesis_outputs=1",
            "-par=1",
            "-con_bitcoin_anchor=1",
            "-validateanchor=1",
            "-anchorpollinterval=1",
            "-anchorminconf=1",
            "-mainchainrpchost=127.0.0.1",
            f"-mainchainrpcport={rpc_port(0)}",
            f"-mainchainrpcuser={self.rpc_u}",
            f"-mainchainrpcpassword={self.rpc_p}",
            f"-parentgenesisblockhash={self.parentgenesis}",
            "-debug=validation",
        ]

    def member_args(self, i, extra=()):
        return self.base(i) + self.specs + [
            "-posproducer=1",
            f"-posproducerkey={self.stakers[i - 1][0]}",
        ] + list(extra)

    def member_args_via_gate(self, i, gate_port, extra=()):
        extra_list = list(extra) + [f"-mainchainrpcport={gate_port}"]
        override_keys = {a.split("=", 1)[0] for a in extra_list}
        return [a for a in self.member_args(i) if a.split("=", 1)[0] not in override_keys] + extra_list

    def setup_network(self, split=False):
        self.nodes = []
        chain = "elementsregtest"
        self.add_nodes(
            1,
            [[
                f"-port={p2p_port(0)}",
                f"-rpcport={rpc_port(0)}",
                "-validatepegin=0",
                "-initialfreecoins=0",
                "-con_blocksubsidy=5000000000",
                "-anyonecanspendaremine=1",
                "-signblockscript=51",
            ]],
            chain=[chain],
        )
        self.start_node(0)
        self.parentgenesis = self.nodes[0].getblockhash(0)
        self.parent_time = self.nodes[0].getblockheader(self.parentgenesis)["time"]
        self.rpc_u, self.rpc_p = get_auth_cookie(get_datadir_path(self.options.tmpdir, 0), chain)
        self.nodes[0].createwallet(wallet_name="w", descriptors=True)
        self.parent_addr = self.nodes[0].getnewaddress()
        self.mine_parent(12)

        members = range(1, 7)
        self.add_nodes(6, [self.base(i) for i in members], chain=[chain] * 6)
        self.start_node(1, extra_args=self.base(1) + [f"-staker={pub}:1" for _, pub in self.stakers])
        self.specs = [
            f"-staker={pub}:1{self.nodes[1].getblsregistration(wif)['spec']}"
            for wif, pub in self.stakers
        ]
        self.stop_node(1)
        shutil.rmtree(os.path.join(self.nodes[1].datadir, chain))
        for i in members:
            self.start_node(i, extra_args=self.member_args(i))
        for a, b in itertools.combinations(members, 2):
            self.connect_nodes(a, b)

    def mine_parent(self, n):
        for _ in range(n):
            self.parent_time += PARENT_BLOCK_SECONDS
            self.nodes[0].setmocktime(self.parent_time)
            self.generatetoaddress(self.nodes[0], 1, self.parent_addr, sync_fun=self.no_op)

    def log_since(self, i, offset):
        with open(self.nodes[i].debug_log_path, encoding="utf-8", errors="replace") as fh:
            fh.seek(offset)
            return fh.read()

    def on_one_history(self, a, b):
        parent = self.nodes[0]
        (lo_h, lo), (hi_h, hi) = sorted((a, b))
        while hi_h > lo_h:
            hi = parent.getblockheader(hi)["previousblockhash"]
            hi_h -= 1
        return hi == lo

    def advance_height_with_two_members(self):
        """Ensure m1 and m2 are synced on a clean certified tip with fresh parent progress."""
        m1, m2 = self.nodes[1], self.nodes[2]
        self.restart_node(1, extra_args=self.member_args(1))
        self.restart_node(2, extra_args=self.member_args(2))
        self.connect_nodes(1, 2)
        self.sync_blocks([m1, m2], timeout=60)
        h_target = m1.getblockcount() + 1
        self.mine_parent(3)
        self.wait_until(
            lambda: m1.getblockcount() >= h_target
            and m2.getblockcount() >= h_target
            and m1.getblockhash(h_target) == m2.getblockhash(h_target),
            timeout=60,
        )

    def capture_m2_proposal(self, height):
        """Start node 2 alone, capture one full serialized posproposal at `height`, and return (hash_hex, raw_bytes)."""
        m2 = self.nodes[2]
        pos2 = os.path.getsize(m2.debug_log_path)
        tap = m2.add_p2p_connection(ProposalTap(fetch_compact=True))
        prop_re = re.compile(rf"PoS gossip: proposing block ([0-9a-f]{{64}}) at height {height}\b")

        def got_full():
            mm = prop_re.search(self.log_since(2, pos2))
            if not mm:
                return False
            h_hex = mm.group(1)
            with tap.lock:
                if h_hex in tap.full_by_hash:
                    return True
            tap.send_message(_RAW_POS["getposprop"](bytes.fromhex(h_hex)[::-1]))
            return False

        self.wait_until(got_full, timeout=SPACING_S + 30)
        h_hex = prop_re.search(self.log_since(2, pos2)).group(1)
        with tap.lock:
            raw = tap.full_by_hash[h_hex]
        tap.peer_disconnect()
        return h_hex, raw

    def run_stagger_case(self, label, extra_arg_2, stagger_ms):
        parent = self.nodes[0]
        m1, m2 = self.nodes[1], self.nodes[2]
        self.log.info("Case %s: restarting member 2 with %s", label, extra_arg_2)
        self.restart_node(2, extra_args=self.member_args(2, [extra_arg_2]))
        self.connect_nodes(1, 2)
        self.sync_blocks([m1, m2], timeout=60)

        h0 = m1.getblockcount()
        H = h0 + 1
        self.mine_parent(3)
        a_hash = parent.getbestblockhash()
        time.sleep(1.5)  # past anchor poll so proposals at H anchor on A

        marks = {1: os.path.getsize(m1.debug_log_path), 2: os.path.getsize(m2.debug_log_path)}
        proposed_re = re.compile(r"PoS gossip: proposing block ([0-9a-f]{64}) at height %d " % H)
        signed_re = re.compile(r"PoS gossip: signed ([0-9a-f]{64}) at height %d \(round" % H)

        def m1_signed_fresh():
            fresh = set(proposed_re.findall(self.log_since(1, marks[1]))) | set(
                proposed_re.findall(self.log_since(2, marks[2]))
            )
            return [b for b in signed_re.findall(self.log_since(1, marks[1])) if b in fresh]

        collection_s = (WINDOW_MS + CAP * ROUND_MS) / 1000.0
        self.wait_until(lambda: len(m1_signed_fresh()) > 0, timeout=SPACING_S + collection_s + 30)
        # Wait past Member 2's stagger so both members have signed on A, while Member 1's round is still open.
        time.sleep(stagger_ms / 1000.0 + 0.08)

        parent.invalidateblock(a_hash)
        self.mine_parent(2)
        parent.reconsiderblock(a_hash)
        t_rep = time.monotonic()

        self.wait_until(
            lambda: m1.getblockcount() >= H
            and m2.getblockcount() >= H
            and m1.getblockhash(H) == m2.getblockhash(H)
            and m1.getblock(m1.getblockhash(H))["anchorhash"] != a_hash,
            timeout=collection_s + 30,
        )
        took = time.monotonic() - t_rep
        y = m1.getblockhash(H)
        hdr = m1.getblockheader(y)
        self.log.info(
            "Case %s converged at height %d on %s in %.2f s (%d sigs)",
            label,
            H,
            y[:12],
            took,
            hdr["poscountersigs"],
        )

        for i in (1, 2):
            txt = self.log_since(i, marks[i])
            exclusions = [
                ln for ln in txt.splitlines() if "equivocated at height" in ln or "excluding its leader" in ln
            ]
            assert not exclusions, f"Case {label}: member {i} excluded an honest resetting leader: {exclusions}"

        assert_equal(hdr["poscountersigs"], 2)
        assert took < collection_s * 0.75, f"Case {label}: took {took:.1f}s (collection {collection_s:.1f}s)"

        # Verify R1 in both members' signing records: no two signatures at H on one Bitcoin history.
        for i in (1, 2):
            entries = [
                e
                for e in self.nodes[i].getsigningrecord()["entries"]
                if e["height"] == H and e["kind"] in ("share", "leader", "recertify", "partial")
            ]
            by_hash = {e["hash"]: (e["anchorheight"], e["anchorhash"]) for e in entries}
            for (_, a1), (_, a2) in itertools.combinations(by_hash.items(), 2):
                assert not self.on_one_history(a1, a2), (
                    f"R1 VIOLATED on member {i} at height {H}: signed two blocks on one history ({a1}, {a2})"
                )

    def run_empty_after_exclusion_case(self):
        """When a member fails to build its own proposal while its parent daemon is unreachable
        and then excludes the sole candidate in m_candidates for equivocation (-posbyzantineequivocate=1),
        the empty collection must still run out via m_empty_origin_ms and call RestartCollection."""
        m1, m2 = self.nodes[1], self.nodes[2]
        self.sync_blocks([m1, m2], timeout=60)
        h = m1.getblockcount() + 1
        self.stop_node(1)
        self.stop_node(2)
        self.mine_parent(2)

        gate = ParentGate(rpc_port(9), rpc_port(0))
        gate.shut = True
        try:
            self.start_node(1, extra_args=self.member_args_via_gate(1, rpc_port(9)))
            pos1 = os.path.getsize(m1.debug_log_path)
            to_m1 = m1.add_p2p_connection(ProposalTap())

            self.wait_until(
                lambda: "failed to build a proposal" in self.log_since(1, pos1),
                timeout=SPACING_S + 20,
            )
            gate.shut = False

            self.start_node(2, extra_args=self.member_args(2, ["-posbyzantineequivocate=1"]))
            from_m2 = m2.add_p2p_connection(ProposalTap(forward_to=to_m1))
            self.connect_nodes(1, 2)
            self.wait_until(
                lambda: f"equivocated at height {h} — excluding it" in self.log_since(1, pos1),
                timeout=SPACING_S + 20,
            )
            from_m2.peer_disconnect()
            to_m1.peer_disconnect()

            self.restart_node(2, extra_args=self.member_args(2))
            pos1_after = os.path.getsize(m1.debug_log_path)
            self.connect_nodes(1, 2)

            collection_s = (WINDOW_MS + CAP * ROUND_MS) / 1000.0
            signed_re = re.compile(rf"PoS gossip: signed ([0-9a-f]{{64}}) at height {h}\b")
            self.wait_until(
                lambda: signed_re.search(self.log_since(1, pos1_after)) is not None,
                timeout=collection_s + SPACING_S + 10,
            )
            self.log.info("Case empty_after_exclusion recovered and signed at height %d", h)
        finally:
            gate.close()

    def run_deferred_sole_candidate_case(self):
        """When `anchor-unverifiable` defers the sole candidate in m_candidates, ScheduleOriginMs()
        still times the collection from that deferred candidate and reaches RestartCollection."""
        m1, m2 = self.nodes[1], self.nodes[2]
        self.sync_blocks([m1, m2], timeout=60)
        h = m1.getblockcount() + 1
        self.stop_node(1)
        self.stop_node(2)
        self.mine_parent(2)

        self.start_node(2, extra_args=self.member_args(2))
        _, raw_p2 = self.capture_m2_proposal(h)
        self.stop_node(2)

        gate = ParentGate(rpc_port(9), rpc_port(0))
        gate.shut = True
        try:
            self.start_node(1, extra_args=self.member_args_via_gate(1, rpc_port(9)))
            pos1 = os.path.getsize(m1.debug_log_path)
            to_m1 = m1.add_p2p_connection(ProposalTap())

            self.wait_until(
                lambda: "failed to build a proposal" in self.log_since(1, pos1),
                timeout=SPACING_S + 20,
            )
            to_m1.send_message(_RAW_POS["posproposal"](raw_p2))
            self.wait_until(
                lambda: f"leaving aside proposal" in self.log_since(1, pos1)
                and "anchor-unverifiable" in self.log_since(1, pos1),
                timeout=15,
            )
            collection_s = (WINDOW_MS + CAP * ROUND_MS) / 1000.0
            self.wait_until(
                lambda: f"no certificate at height {h} after" in self.log_since(1, pos1)
                and "restarting collection" in self.log_since(1, pos1),
                timeout=collection_s + 10,
            )
            to_m1.peer_disconnect()
            pos1_after = os.path.getsize(m1.debug_log_path)
            gate.shut = False
            self.start_node(2, extra_args=self.member_args(2))
            self.connect_nodes(1, 2)
            signed_re = re.compile(rf"PoS gossip: signed ([0-9a-f]{{64}}) at height {h}\b")
            self.wait_until(
                lambda: signed_re.search(self.log_since(1, pos1_after)) is not None,
                timeout=collection_s + SPACING_S + 15,
            )
            self.log.info("Case deferred_sole_candidate reached RestartCollection and signed at height %d", h)
        finally:
            gate.close()
        self.advance_height_with_two_members()

    def run_unreachable_parent_no_exclusion_case(self):
        """An unreachable/failing parent RPC (`Unknown` standing) when a conflicting
        re-proposal arrives must neither exclude the honest leader nor mark the proposal seen."""
        self.advance_height_with_two_members()
        parent = self.nodes[0]
        m1, m2 = self.nodes[1], self.nodes[2]
        h = m1.getblockcount() + 1
        self.stop_node(1)
        self.stop_node(2)

        self.mine_parent(1)
        a_hash = parent.getbestblockhash()
        self.start_node(2, extra_args=self.member_args(2))
        p_old_hash, raw_p_old = self.capture_m2_proposal(h)
        self.stop_node(2)

        parent.invalidateblock(a_hash)
        self.mine_parent(2)
        parent.reconsiderblock(a_hash)
        self.start_node(2, extra_args=self.member_args(2))
        p_new_hash, raw_p_new = self.capture_m2_proposal(h)
        self.stop_node(2)
        assert p_new_hash != p_old_hash

        gate = ParentGate(rpc_port(9), rpc_port(0))
        try:
            self.start_node(1, extra_args=self.member_args_via_gate(1, rpc_port(9), ["-mainchainrpctimeout=1"]))
            pos1 = os.path.getsize(m1.debug_log_path)
            to_m1 = m1.add_p2p_connection(ProposalTap())

            # Record M2's pre-reorg candidate P_old on M1 first, then shut M1's parent RPC
            # and deliver M2's legitimate post-reorg re-proposal P_new.
            to_m1.send_message(_RAW_POS["posproposal"](raw_p_old))
            to_m1.sync_with_ping()
            with gate.lock:
                gate.shut = True
                before_batches = gate.header_batches
            to_m1.send_message(_RAW_POS["posproposal"](raw_p_new))
            self.wait_until(
                lambda: gate.header_batches > before_batches,
                timeout=10,
            )
            to_m1.sync_with_ping()

            txt_during_outage = self.log_since(1, pos1)
            exclusions = [
                ln for ln in txt_during_outage.splitlines() if "equivocated at height" in ln or "excluding its leader" in ln
            ]
            assert not exclusions, (
                f"Unreachable parent RPC falsely excluded honest leader at height {h}: {exclusions}"
            )

            # Once parent RPC answers again, re-delivering P_new (which must NOT have been
            # marked seen while Unknown!) resets the stale candidate and records P_new.
            with gate.lock:
                gate.shut = False
            to_m1.send_message(_RAW_POS["posproposal"](raw_p_new))
            to_m1.sync_with_ping()
            to_m1.send_message(_RAW_POS["getposprop"](bytes.fromhex(p_new_hash)[::-1]))
            self.wait_until(
                lambda: p_new_hash in to_m1.full_by_hash,
                timeout=10,
            )
            assert "equivocated at height" not in self.log_since(1, pos1)
            to_m1.peer_disconnect()
            self.log.info("Case unreachable_parent_no_exclusion kept leader unexcluded and accepted %s", p_new_hash[:12])
        finally:
            gate.close()

    def run_fresh_proposal_not_wiped_during_stale_rpc_case(self):
        """A fresh same-height proposal recorded while `OnProposal`'s stale-anchor
        RPC is unlocked in flight must NOT be wiped by ResetRound() when the RPC finishes."""
        self.advance_height_with_two_members()
        parent = self.nodes[0]
        m1, m2 = self.nodes[1], self.nodes[2]
        h = m1.getblockcount() + 1
        self.stop_node(1)
        self.stop_node(2)

        self.mine_parent(1)
        a_hash = parent.getbestblockhash()
        self.start_node(2, extra_args=self.member_args(2))
        p2_old_hash, raw_p2_old = self.capture_m2_proposal(h)
        self.stop_node(2)

        parent.invalidateblock(a_hash)
        self.mine_parent(2)
        parent.reconsiderblock(a_hash)
        self.start_node(2, extra_args=self.member_args(2))
        p2_new_hash, raw_p2_new = self.capture_m2_proposal(h)
        self.stop_node(2)
        assert p2_new_hash != p2_old_hash

        gate = ParentGate(rpc_port(9), rpc_port(0))
        try:
            self.start_node(
                1,
                extra_args=self.member_args_via_gate(1, rpc_port(9), ["-posroundms=20000"]),
            )
            pos1 = os.path.getsize(m1.debug_log_path)
            to_m1 = m1.add_p2p_connection(ProposalTap())

            # Wait until ~0.4s before M1's block-spacing floor opens so M1's posproducer
            # proposes P1_own well within PosSigningDaemonBudgetMs() (1300 ms).
            tip_time = m1.getblockheader(m1.getbestblockhash())["time"]
            delay_until = tip_time + SPACING_S - 0.4
            now_wall = time.time()
            if delay_until > now_wall:
                time.sleep(delay_until - now_wall)

            # Seed M1's round at height `h` with M2's stale P2_old before M1 proposes its own block.
            to_m1.send_message(_RAW_POS["posproposal"](raw_p2_old))
            to_m1.sync_with_ping()

            # Pause M1's msghand inside the unlocked stale-anchor RPC for P2_old vs P2_new
            # until M1's posproducer thread builds and records M1's own fresh proposal P1_own at `h`.
            with gate.lock:
                gate.pause_on_hash = a_hash
                gate.paused_event.clear()
                gate.release_event.clear()
            to_m1.send_message(_RAW_POS["posproposal"](raw_p2_new))
            assert gate.paused_event.wait(timeout=10), "ParentGate did not intercept stale-anchor getblockheader RPC"

            own_prop_re = re.compile(rf"PoS gossip: proposing block ([0-9a-f]{{64}}) at height {h}\b")
            self.wait_until(
                lambda: own_prop_re.search(self.log_since(1, pos1)) is not None,
                timeout=SPACING_S + 20,
            )
            p1_own_hash = own_prop_re.search(self.log_since(1, pos1)).group(1)

            # Now release the stale-anchor RPC on msghand and verify neither P1_own nor P2_new was wiped!
            gate.release_event.set()
            to_m1.sync_with_ping()

            to_m1.send_message(_RAW_POS["getposprop"](bytes.fromhex(p1_own_hash)[::-1]))
            to_m1.send_message(_RAW_POS["getposprop"](bytes.fromhex(p2_new_hash)[::-1]))
            time.sleep(0.4)
            to_m1.sync_with_ping()
            with to_m1.lock:
                have_p1_own = p1_own_hash in to_m1.full_by_hash
                have_p2_new = p2_new_hash in to_m1.full_by_hash
            assert have_p1_own, (
                f"Fresh proposal {p1_own_hash[:12]} recorded during stale-anchor RPC was wiped by ResetRound()!"
            )
            assert have_p2_new, (
                f"Resetting leader's fresh proposal {p2_new_hash[:12]} was not recorded after dropping stale candidate!"
            )
            to_m1.peer_disconnect()
            self.log.info(
                "Case fresh_proposal_not_wiped kept concurrent %s and incoming %s",
                p1_own_hash[:12],
                p2_new_hash[:12],
            )
        finally:
            gate.close()

    def run_stale_proposal_rpc_cap_case(self):
        """Repeated distinct stale-anchor proposals from one leader at one height
        are ignored immediately after 1 stale RPC check without hammering parent RPC."""
        self.advance_height_with_two_members()
        parent = self.nodes[0]
        m1, m2 = self.nodes[1], self.nodes[2]
        h = m1.getblockcount() + 1
        self.stop_node(1)
        self.stop_node(2)

        self.mine_parent(1)
        a_hash = parent.getbestblockhash()
        self.start_node(2, extra_args=self.member_args(2))
        _, raw_stale_base = self.capture_m2_proposal(h)
        self.stop_node(2)

        # Build 5 distinct valid leader-signed proposals on stale anchor A (+0..+4s nTime).
        stale_variants = [raw_stale_base]
        for delta in (1, 2, 3, 4):
            _, variant_raw = resign_proposal_with_time_delta(raw_stale_base, self.staker_keys[1], delta)
            stale_variants.append(variant_raw)

        parent.invalidateblock(a_hash)
        self.mine_parent(2)
        parent.reconsiderblock(a_hash)
        self.start_node(2, extra_args=self.member_args(2))
        _, raw_standing = self.capture_m2_proposal(h)
        self.stop_node(2)

        gate = ParentGate(rpc_port(9), rpc_port(0))
        try:
            self.start_node(1, extra_args=self.member_args_via_gate(1, rpc_port(9), ["-anchorpollinterval=600"]))
            pos1 = os.path.getsize(m1.debug_log_path)
            to_m1 = m1.add_p2p_connection(ProposalTap())

            # Admit M2's standing proposal first, then send 5 distinct stale proposals from M2.
            to_m1.send_message(_RAW_POS["posproposal"](raw_standing))
            to_m1.sync_with_ping()
            with gate.lock:
                before_batches = gate.header_batches_by_hash.get(a_hash, 0)
                before_a_hash_calls = gate.header_calls_by_hash.get(a_hash, 0)
                before_total_calls = gate.total_calls
                before_method_calls = dict(gate.rpc_calls_by_method)

            for raw_s in stale_variants:
                to_m1.send_message(_RAW_POS["posproposal"](raw_s))
                to_m1.sync_with_ping()

            with gate.lock:
                rpc_batches_used = gate.header_batches_by_hash.get(a_hash, 0) - before_batches
                a_hash_calls = gate.header_calls_by_hash.get(a_hash, 0) - before_a_hash_calls
                window_total_calls = gate.total_calls - before_total_calls
                window_method_calls = {
                    m: cnt - before_method_calls.get(m, 0)
                    for m, cnt in gate.rpc_calls_by_method.items()
                    if cnt > before_method_calls.get(m, 0)
                }

            assert "equivocated at height" not in self.log_since(1, pos1)
            assert a_hash_calls <= 1, (
                f"5 distinct stale proposals from one leader triggered {a_hash_calls} parent getblockheader({a_hash[:12]}) calls (expected <= 1; window RPCs: {window_method_calls})"
            )
            assert rpc_batches_used <= 1, (
                f"5 distinct stale proposals from one leader triggered {rpc_batches_used} parent getblockheader RPC batches for {a_hash[:12]} (expected <= 1; window RPCs: {window_method_calls})"
            )
            to_m1.peer_disconnect()
            self.log.info(
                "Case stale_proposal_rpc_cap used %d getblockheader(%s) call in %d batch for 5 stale proposals (window total calls: %d, by method: %s)",
                a_hash_calls,
                a_hash[:12],
                rpc_batches_used,
                window_total_calls,
                window_method_calls,
            )
        finally:
            gate.close()

    def run_restarted_member_mid_collection_case(self):
        """A member restarted mid-collection after flooding a proposal must NOT flood
        a conflicting proposal on the same standing Bitcoin history (0 equivocation exclusions),
        and must still legitimately re-propose once RestartCollection runs."""
        self.advance_height_with_two_members()
        m1, m2 = self.nodes[1], self.nodes[2]
        h = m1.getblockcount() + 1

        pos1 = os.path.getsize(m1.debug_log_path)
        pos2 = os.path.getsize(m2.debug_log_path)
        prop_re = re.compile(rf"PoS gossip: proposing block ([0-9a-f]{{64}}) at height {h}\b")
        signed_re = re.compile(rf"PoS gossip: signed ([0-9a-f]{{64}}) at height {h}\b")

        # Wait until M2 floods its proposal at `h` and M1 signs round 0 (inside the 16.25s collection).
        self.wait_until(
            lambda: prop_re.search(self.log_since(2, pos2)) is not None
            and signed_re.search(self.log_since(1, pos1)) is not None,
            timeout=SPACING_S + 20,
        )
        p_first = prop_re.search(self.log_since(2, pos2)).group(1)

        # Restart M2 immediately mid-collection and reconnect to M1.
        self.restart_node(2, extra_args=self.member_args(2))
        pos2_restarted = os.path.getsize(m2.debug_log_path)
        self.connect_nodes(1, 2)

        # Hold for 3.5s (still well inside the 16.25s collection): M2 must not flood a conflicting
        # proposal and M1 must NEVER exclude M2 for equivocation.
        time.sleep(3.5)
        txt1_mid = self.log_since(1, pos1)
        exclusions_mid = [
            ln for ln in txt1_mid.splitlines() if "equivocated at height" in ln or "excluding its leader" in ln
        ]
        assert not exclusions_mid, (
            f"Restarted member 2 flooded a conflicting proposal mid-collection and was excluded: {exclusions_mid}"
        )

        # Once the collection runs out (RestartCollection), M2 legitimately re-proposes a fresh
        # block at `h` in the next collection without any equivocation conviction on M1.
        collection_s = (WINDOW_MS + CAP * ROUND_MS) / 1000.0
        self.wait_until(
            lambda: prop_re.search(self.log_since(2, pos2_restarted)) is not None,
            timeout=collection_s + 15,
        )
        p_after_restart_collection = prop_re.search(self.log_since(2, pos2_restarted)).group(1)
        assert p_after_restart_collection != p_first
        time.sleep(1.0)
        txt1_end = self.log_since(1, pos1)
        exclusions_end = [
            ln for ln in txt1_end.splitlines() if "equivocated at height" in ln or "excluding its leader" in ln
        ]
        assert not exclusions_end, (
            f"Post-RestartCollection re-proposal from restarted member 2 was excluded: {exclusions_end}"
        )
        self.log.info(
            "Case restarted_member_mid_collection held %s mid-collection and re-proposed %s after RestartCollection with 0 exclusions",
            p_first[:12],
            p_after_restart_collection[:12],
        )

    def run_test(self):
        m1 = self.nodes[1]
        self.wait_until(
            lambda: m1.getblockcount() >= 2 and m1.getblockheader(m1.getbestblockhash())["poscertified"],
            timeout=120,
        )
        for i in (3, 4, 5, 6):
            self.nodes[i].stop_node(wait_until_stopped=False)
        for i in (3, 4, 5, 6):
            self.nodes[i].wait_until_stopped()

        self.run_deferred_sole_candidate_case()
        self.run_stagger_case("skew_50pct", f"-posdebugroundskewms={-(ROUND_MS // 2)}", ROUND_MS // 2)
        self.run_stagger_case("sign_50pct", f"-posdebugsigndelayms={ROUND_MS // 2}", ROUND_MS // 2)
        self.run_empty_after_exclusion_case()
        self.run_unreachable_parent_no_exclusion_case()
        self.run_fresh_proposal_not_wiped_during_stale_rpc_case()
        self.run_stale_proposal_rpc_cap_case()
        self.run_restarted_member_mid_collection_case()


if __name__ == "__main__":
    PosStaggeredResetTest().main()
