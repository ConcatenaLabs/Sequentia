#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Cryptographically verified 80-byte parent-chain header ancestry under RPC tampering.

Tests GetMainchainAncestorHash through a stand-in HTTP JSON-RPC proxy against a
Bitcoin-mode regtest parent daemon:
1. A T0 -> T_other -> T0 flip returning a non-ancestor at `ancestor_height` in a
   batched `getblockhash` range must never let CannotShareHistory permit a second
   signature on the replaced anchor's own Bitcoin history, and must never cache
   the wrong hash.
2. Forged `getblockheader` replies with tampered `previousblockhash` bytes [4..36]
   (or forged JSON fields) on both the batched walk and the 1-step single-header
   walk must fail double-SHA256 verification and never release the signing lock.
3. Forged `getblockheader` replies with tampered 80-byte header bytes whose
   double-SHA256 mismatches the requested hash — including tampering only the
   final header at `ancestor_height` on the single-header fallback — must be
   rejected and refuse to release the signing lock without poisoning `s_walks`.
4. The symmetric `getblockhash` flip on a genuinely disjoint branch falls back to
   verified single-header links without poisoning `s_walks` and permits signing.
5. A 300-block reorganization verifies every intermediate 80-byte header link in
   chunked batched HTTP round trips rather than one connection per block.
"""

import base64
import http.server
import json
import os
import shutil
import threading
import urllib.error
import urllib.request

from test_framework.address import byte_to_base58
from test_framework.authproxy import JSONRPCException
from test_framework.key import ECKey
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    get_auth_cookie,
    get_datadir_path,
    initialize_datadir,
    p2p_port,
    rpc_port,
)

PARENT_BLOCK_SECONDS = 600
DEEP = 300


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    return byte_to_base58(k.get_bytes() + b"\x01", 239), k.get_pubkey().get_bytes().hex()


def forge_raw_prev_hash(raw_hex, new_prev_hash_hex):
    raw = bytearray.fromhex(raw_hex)
    assert_equal(len(raw), 80)
    prev_le = bytes.fromhex(new_prev_hash_hex)[::-1]
    assert_equal(len(prev_le), 32)
    raw[4:36] = prev_le
    return raw.hex()


def flip_raw_header_byte(raw_hex, byte_index=79):
    raw = bytearray.fromhex(raw_hex)
    assert_equal(len(raw), 80)
    raw[byte_index] ^= 0x01
    return raw.hex()


class FlipProxy:
    """HTTP JSON-RPC proxy between the member and its Bitcoin daemon."""

    def __init__(self, listen_port, target_port, auth):
        self.target_port = target_port
        self.auth_hdr = "Basic " + base64.b64encode(("%s:%s" % auth).encode()).decode()
        self.lock = threading.Lock()
        self.mode = None
        self.forged_raw_header_by_hash = {}
        self.forged_json_header_by_hash = {}
        self.forged_hash_by_height = {}
        self.http_requests = 0
        self.intercepted = 0
        proxy = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                length = int(self.headers.get("Content-Length", 0))
                body = self.rfile.read(length)
                data = proxy.handle(body)
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.send_header("Connection", "close")
                self.end_headers()
                self.wfile.write(data)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", listen_port), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def forward_raw(self, raw_bytes):
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.target_port}/",
            data=raw_bytes,
            method="POST",
            headers={"Authorization": self.auth_hdr, "Content-Type": "application/json"},
        )
        try:
            with urllib.request.urlopen(req, timeout=30) as resp:
                return resp.read()
        except urllib.error.HTTPError as e:
            return e.read()

    def call_one(self, call_obj):
        raw = self.forward_raw(json.dumps(call_obj).encode())
        return json.loads(raw)

    def reset_forgeries(self):
        with self.lock:
            self.mode = None
            self.intercepted = 0
            self.forged_raw_header_by_hash = {}
            self.forged_json_header_by_hash = {}
            self.forged_hash_by_height = {}

    def handle(self, body):
        with self.lock:
            self.http_requests += 1
            mode = self.mode
            raw_hdr_map = dict(self.forged_raw_header_by_hash)
            json_hdr_map = dict(self.forged_json_header_by_hash)
            hash_map = dict(self.forged_hash_by_height)

        if not mode:
            return self.forward_raw(body)

        req = json.loads(body)
        is_batch = isinstance(req, list)
        calls = req if is_batch else [req]

        # Only tamper with ancestry reads (getblockhash / getblockheader calls),
        # leaving anchor standing checks ([getblockchaininfo, getblockheader...]) honest.
        methods = [c.get("method") for c in calls if isinstance(c, dict)]
        if "getblockchaininfo" in methods:
            return self.forward_raw(body)

        out = []
        touched = False
        for c in calls:
            method = c.get("method")
            params = c.get("params") or []
            if method == "getblockhash" and params and params[0] in hash_map:
                out.append({"result": hash_map[params[0]], "error": None, "id": c.get("id")})
                touched = True
            elif method == "getblockheader" and params:
                blk_hash = params[0]
                verbose = True if len(params) < 2 else bool(params[1])
                if not verbose and blk_hash in raw_hdr_map:
                    out.append({"result": raw_hdr_map[blk_hash], "error": None, "id": c.get("id")})
                    touched = True
                elif verbose and blk_hash in json_hdr_map:
                    out.append({"result": json_hdr_map[blk_hash], "error": None, "id": c.get("id")})
                    touched = True
                else:
                    out.append(self.call_one(c))
            else:
                out.append(self.call_one(c))

        if touched:
            with self.lock:
                self.intercepted += 1
        return json.dumps(out if is_batch else out[0], default=float).encode()


class PosAncestryVerifiedLinksTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.stakers = [make_staker() for _ in range(3)]
        self.proxy = None

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_chain(self):
        self.log.info("Initializing test directory " + self.options.tmpdir)
        initialize_datadir(self.options.tmpdir, 0, "regtest")
        initialize_datadir(self.options.tmpdir, 1, "elementsregtest")
        initialize_datadir(self.options.tmpdir, 2, "elementsregtest")

    def setup_network(self, split=False):
        self.nodes = []
        parent_chain = "regtest"
        seq_chain = "elementsregtest"
        self.add_nodes(
            1,
            [[
                f"-port={p2p_port(0)}",
                f"-rpcport={rpc_port(0)}",
            ]],
            chain=[parent_chain],
        )
        self.start_node(0)
        parentgenesis = self.nodes[0].getblockhash(0)
        self.parent_time = self.nodes[0].getblockheader(parentgenesis)["time"]
        assert_equal(len(self.nodes[0].getblockheader(parentgenesis, False)), 160)
        rpc_u, rpc_p = get_auth_cookie(get_datadir_path(self.options.tmpdir, 0), parent_chain)
        self.proxy_port = rpc_port(9)
        self.proxy = FlipProxy(self.proxy_port, rpc_port(0), (rpc_u, rpc_p))

        def validator(i, parent_rpc_port, stakers):
            return [
                "-validatepegin=0",
                "-anyonecanspendaremine=1",
                "-signblockscript=51",
                "-con_pos=1",
                "-posvrf=1",
                "-posbls=1",
                "-pospubliccommittee=1",
                "-poscommitteesize=3",
                "-posslotinterval=1",
                "-con_max_block_sig_size=4000",
                "-con_blocksubsidy=5000000000",
                "-con_bitcoin_anchor=1",
                "-validateanchor=1",
                "-anchorpollinterval=1",
                "-anchorminconf=1",
                "-mainchainrpchost=127.0.0.1",
                f"-mainchainrpcport={parent_rpc_port}",
                f"-mainchainrpcuser={rpc_u}",
                f"-mainchainrpcpassword={rpc_p}",
                f"-parentgenesisblockhash={parentgenesis}",
                f"-port={p2p_port(i)}",
                f"-rpcport={rpc_port(i)}",
            ] + stakers

        plain = [f"-staker={pub}:1" for _, pub in self.stakers]
        self.add_nodes(
            2,
            [validator(1, self.proxy_port, plain), validator(2, rpc_port(0), plain)],
            chain=[seq_chain, seq_chain],
        )
        self.start_node(1)
        specs = [
            f"-staker={pub}:1{self.nodes[1].getblsregistration(wif)['spec']}"
            for wif, pub in self.stakers
        ]
        self.stop_node(1)
        shutil.rmtree(os.path.join(self.nodes[1].datadir, seq_chain))
        self.start_node(1, extra_args=validator(1, self.proxy_port, specs))
        self.start_node(2, extra_args=validator(2, rpc_port(0), specs))
        self.nodes[0].createwallet(wallet_name="w", descriptors=True)
        self.parent_addr = self.nodes[0].getnewaddress()

    def cleanup_proxy(self):
        if self.proxy is not None:
            self.proxy.close()
            self.proxy = None

    def mine_parent(self, n, addr=None):
        target = addr or self.parent_addr
        for _ in range(n):
            self.parent_time += PARENT_BLOCK_SECONDS
            self.nodes[0].setmocktime(self.parent_time)
            self.generatetoaddress(self.nodes[0], 1, target, sync_fun=self.no_op)

    def mint(self, node):
        for attempt in range(2):
            last = None
            for wif, _ in self.stakers:
                try:
                    return node.generateposblock(wif, [w for w, _ in self.stakers if w != wif])["hash"]
                except JSONRPCException as e:
                    last = e
            if attempt == 0 and last is not None and "signs no other block there for" in last.error.get("message", ""):
                import time
                time.sleep(0.9)
                continue
            raise AssertionError(f"no staker could mint a block: {last}")

    def anchor(self, node, block):
        b = node.getblock(block)
        return b["anchorheight"], b["anchorhash"]

    def assert_refused_same_history(self, member, raw_block, wif, context):
        try:
            member.recertifyposblock(raw_block, wif, [wif])
            raise AssertionError(f"Signing lock unexpectedly released ({context})")
        except JSONRPCException as e:
            assert "can share a Bitcoin history" in e.error["message"], (
                f"{context}: unexpected RPC error: {e.error['message']}"
            )

    def run_test(self):
        try:
            self._run_cases()
        finally:
            self.cleanup_proxy()

    def _run_cases(self):
        parent, member, builder = self.nodes
        wif = self.stakers[0][0]

        self.mine_parent(6)
        self.mint(member)
        self.connect_nodes(1, 2)
        self.sync_blocks([member, builder])
        self.disconnect_nodes(1, 2)

        self.log.info("Certify X at height H on Bitcoin block A, and build W (A1), Z (A2), and Z3 (A3)")
        self.mine_parent(1)
        a_height = parent.getblockcount()
        a_hash = parent.getbestblockhash()
        x = self.mint(member)
        h = member.getblockcount()
        assert_equal(self.anchor(member, x), (a_height, a_hash))
        assert member.getblockheader(x)["poscertified"]

        self.mine_parent(1)
        a1_hash = parent.getbestblockhash()
        assert_equal(parent.getblockcount(), a_height + 1)
        w_on_a1 = self.mint(builder)
        assert_equal(builder.getblockcount(), h)
        assert_equal(self.anchor(builder, w_on_a1), (a_height + 1, a1_hash))
        raw_w_on_a1 = builder.getblock(w_on_a1, 0)
        builder.invalidateblock(w_on_a1)
        assert_equal(builder.getblockcount(), h - 1)

        self.mine_parent(1)
        a2_hash = parent.getbestblockhash()
        assert_equal(parent.getblockcount(), a_height + 2)
        z_on_a2 = self.mint(builder)
        assert_equal(builder.getblockcount(), h)
        assert_equal(self.anchor(builder, z_on_a2), (a_height + 2, a2_hash))
        raw_z_on_a2 = builder.getblock(z_on_a2, 0)
        builder.invalidateblock(z_on_a2)
        assert_equal(builder.getblockcount(), h - 1)

        self.mine_parent(1)
        a3_branch_hash = parent.getbestblockhash()
        assert_equal(parent.getblockcount(), a_height + 3)
        z_on_a3 = self.mint(builder)
        assert_equal(builder.getblockcount(), h)
        assert_equal(self.anchor(builder, z_on_a3), (a_height + 3, a3_branch_hash))
        raw_z_on_a3 = builder.getblock(z_on_a3, 0)

        a1_raw_hdr = parent.getblockheader(a1_hash, False)
        a1_json_hdr = parent.getblockheader(a1_hash, True)
        assert_equal(len(a1_raw_hdr), 160)

        self.log.info("Bitcoin switches to rival branch B..B4 while keeping A..A3 as a valid fork")
        alt_addr = parent.getnewaddress()
        parent.invalidateblock(a_hash)
        self.mine_parent(2, addr=alt_addr)
        b_hash = parent.getblockhash(a_height)
        b1_hash = parent.getblockhash(a_height + 1)
        assert b_hash != a_hash
        self.wait_until(lambda: builder.getblockcount() == h - 1, timeout=60)
        y_on_b1 = self.mint(builder)
        assert_equal(self.anchor(builder, y_on_b1), (a_height + 1, b1_hash))
        raw_y_on_b1 = builder.getblock(y_on_b1, 0)
        builder.invalidateblock(y_on_b1)

        self.mine_parent(3, addr=alt_addr)
        parent.reconsiderblock(a_hash)
        b2_hash = parent.getblockhash(a_height + 2)
        b4_hash = parent.getbestblockhash()
        assert_equal(parent.getblockcount(), a_height + 4)
        self.wait_until(lambda: member.getblockcount() == h - 1, timeout=60)
        self.wait_until(lambda: builder.getblockcount() == h - 1, timeout=60)
        y_on_b4 = self.mint(builder)
        assert_equal(self.anchor(builder, y_on_b4), (a_height + 4, b4_hash))
        raw_y_on_b4 = builder.getblock(y_on_b4, 0)

        b_raw_hdr = parent.getblockheader(b_hash, False)
        b_json_hdr = parent.getblockheader(b_hash, True)
        b2_raw_hdr = parent.getblockheader(b2_hash, False)
        b2_json_hdr = parent.getblockheader(b2_hash, True)
        assert_equal(len(b_raw_hdr), 160)
        assert_equal(len(b2_raw_hdr), 160)

        self.log.info("Case 1: Batched getblockhash T0 -> T_other -> T0 flip must never permit signing Z on A2")
        with self.proxy.lock:
            self.proxy.mode = "flip_allow_forbidden"
            self.proxy.intercepted = 0
            self.proxy.forged_hash_by_height = {
                a_height: b_hash,
                a_height + 1: a1_hash,
                a_height + 2: a2_hash,
            }
        self.assert_refused_same_history(member, raw_z_on_a2, wif, "Case 1 batched getblockhash flip")
        with self.proxy.lock:
            intercepted_1 = self.proxy.intercepted
        self.proxy.reset_forgeries()
        assert intercepted_1 >= 1, "proxy did not intercept Case 1 ancestry read"
        self.assert_refused_same_history(member, raw_z_on_a2, wif, "Case 1 post-flip cache check")

        self.log.info("Case 2: Forged previousblockhash in getblockheader(A1) on batched + fallback walk must reject")
        forged_a1_json = dict(a1_json_hdr)
        forged_a1_json["previousblockhash"] = b_hash
        forged_a1_raw = forge_raw_prev_hash(a1_raw_hdr, b_hash)
        with self.proxy.lock:
            self.proxy.mode = "forge_prev_batched_and_fallback"
            self.proxy.intercepted = 0
            self.proxy.forged_hash_by_height = {
                a_height: b_hash,
                a_height + 1: a1_hash,
                a_height + 2: a2_hash,
                a_height + 3: a3_branch_hash,
            }
            self.proxy.forged_raw_header_by_hash = {a1_hash: forged_a1_raw}
            self.proxy.forged_json_header_by_hash = {a1_hash: forged_a1_json}
        self.assert_refused_same_history(
            member, raw_z_on_a3, wif, "Case 2 R1 VIOLATION if forged A1 previousblockhash accepted"
        )
        with self.proxy.lock:
            intercepted_2 = self.proxy.intercepted
        self.proxy.reset_forgeries()
        assert intercepted_2 >= 2, f"proxy did not intercept batched + fallback header reads ({intercepted_2})"
        self.assert_refused_same_history(member, raw_z_on_a3, wif, "Case 2 post-forgery cache check")

        self.log.info("Case 3: Forged previousblockhash in getblockheader(A1) on 1-step single-header walk must reject")
        with self.proxy.lock:
            self.proxy.mode = "forge_prev_single_header"
            self.proxy.intercepted = 0
            self.proxy.forged_raw_header_by_hash = {a1_hash: forged_a1_raw}
            self.proxy.forged_json_header_by_hash = {a1_hash: forged_a1_json}
        self.assert_refused_same_history(
            member, raw_w_on_a1, wif, "Case 3 R1 VIOLATION if single-header forged A1 previousblockhash accepted"
        )
        with self.proxy.lock:
            intercepted_3 = self.proxy.intercepted
        self.proxy.reset_forgeries()
        assert intercepted_3 >= 1, "proxy did not intercept Case 3 single-header read"
        self.assert_refused_same_history(member, raw_w_on_a1, wif, "Case 3 post-forgery cache check")

        self.log.info("Case 4a: Tampered 80-byte header (SHA256d != hash) on batched + fallback walk refuses lock release")
        tampered_b2_raw = flip_raw_header_byte(b2_raw_hdr, 79)
        tampered_b2_json = dict(b2_json_hdr)
        tampered_b2_json["nonce"] = (int(b2_json_hdr["nonce"]) ^ 1)
        with self.proxy.lock:
            self.proxy.mode = "tamper_raw_batched"
            self.proxy.intercepted = 0
            self.proxy.forged_raw_header_by_hash = {b2_hash: tampered_b2_raw}
            self.proxy.forged_json_header_by_hash = {b2_hash: tampered_b2_json}
        self.assert_refused_same_history(
            member, raw_y_on_b4, wif, "Case 4a tampered 80-byte header on batched + fallback walk"
        )
        with self.proxy.lock:
            intercepted_4a = self.proxy.intercepted
        self.proxy.reset_forgeries()
        assert intercepted_4a >= 2, f"proxy did not intercept batched + fallback tampered B2 header ({intercepted_4a})"

        self.log.info("Case 4b: Tampered final header at ancestor_height on 1-step single-header walk refuses lock release")
        tampered_b_raw = flip_raw_header_byte(b_raw_hdr, 79)
        tampered_b_json = dict(b_json_hdr)
        tampered_b_json["nonce"] = (int(b_json_hdr["nonce"]) ^ 1)
        with self.proxy.lock:
            self.proxy.mode = "tamper_final_single_header"
            self.proxy.intercepted = 0
            self.proxy.forged_raw_header_by_hash = {b_hash: tampered_b_raw}
            self.proxy.forged_json_header_by_hash = {b_hash: tampered_b_json}
        self.assert_refused_same_history(
            member, raw_y_on_b1, wif, "Case 4b tampered final header at ancestor_height on single-header walk"
        )
        with self.proxy.lock:
            intercepted_4b = self.proxy.intercepted
        self.proxy.reset_forgeries()
        assert intercepted_4b >= 1, "single-header walk did not fetch/verify final header at ancestor_height"

        self.log.info("Case 5: Symmetric getblockhash flip never poisons s_walks against disjoint branch B..B4")
        with self.proxy.lock:
            self.proxy.mode = "flip_refuse_valid"
            self.proxy.intercepted = 0
            # At height a_height, lie with `a_hash` while heights above remain B1..B4 on the active chain:
            # raw 80-byte header(B1) bytes [4..36] == B != A catches the broken link and falls back cleanly.
            self.proxy.forged_hash_by_height = {a_height: a_hash}
        member.recertifyposblock(raw_y_on_b4, wif, [wif])
        with self.proxy.lock:
            intercepted_5 = self.proxy.intercepted
        self.proxy.reset_forgeries()
        assert intercepted_5 >= 1, "proxy did not intercept Case 5 ancestry read"
        # Confirm Case 4b did not poison s_walks for B1 either (after y_on_b4's 1-round grace).
        try:
            member.recertifyposblock(raw_y_on_b1, wif, [wif])
        except JSONRPCException as e:
            assert "signs no other block there for" in e.error["message"], e.error["message"]
            import time
            time.sleep(0.9)
            member.recertifyposblock(raw_y_on_b1, wif, [wif])

        self.log.info("Case 6: %d-block replacement verifies every 80-byte link in chunked batched round trips", DEEP)
        y_connected = self.mint(member)
        assert member.getblockheader(y_connected)["poscertified"]
        self.mine_parent(1)
        a3_height = parent.getblockcount()
        a3_hash = parent.getbestblockhash()
        x3 = self.mint(member)
        h3 = member.getblockcount()
        assert_equal(self.anchor(member, x3), (a3_height, a3_hash))

        parent.invalidateblock(a3_hash)
        self.mine_parent(DEEP, addr=alt_addr)
        self.wait_until(lambda: member.getblockcount() == h3 - 1, timeout=60)

        headers_before = member.getmainchainrpcstats()["bymethod"].get("getblockheader", 0)
        with self.proxy.lock:
            self.proxy.http_requests = 0
        y3 = self.mint(member)
        with self.proxy.lock:
            http_reqs = self.proxy.http_requests
        headers_delta = member.getmainchainrpcstats()["bymethod"].get("getblockheader", 0) - headers_before
        self.log.info(
            "300-block rebuild signed in %d HTTP round trips (%d raw 80-byte headers verified)",
            http_reqs,
            headers_delta,
        )
        assert_equal(self.anchor(member, y3), (parent.getblockcount(), parent.getbestblockhash()))
        assert member.getblockheader(y3)["poscertified"]
        assert headers_delta >= DEEP, f"intermediate headers were not verified ({headers_delta} < {DEEP})"
        assert http_reqs < 25, f"ancestry was walked one HTTP request per block ({http_reqs} requests)"


if __name__ == "__main__":
    PosAncestryVerifiedLinksTest().main()
