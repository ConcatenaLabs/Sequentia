#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Cryptographically verified parent-chain ancestry links under RPC flips.

Tests GetMainchainAncestorHash through a stand-in HTTP JSON-RPC proxy:
1. A T0 -> T_other -> T0 flip returning a non-ancestor at `ancestor_height`
   (both in the 4-call tip-bracket shape and in a batched getblockhash range)
   must NEVER let CannotShareHistory permit a second signature on the replaced
   anchor's own Bitcoin history, and must NEVER cache the wrong hash.
2. The symmetric flip on a genuinely disjoint branch must NEVER poison `s_walks`
   with the replaced anchor and must allow signing the disjoint branch.
3. A 300-block reorganization verifies every intermediate `previousblockhash`
   link in chunked batched HTTP round trips rather than one connection per block.
"""

import base64
import http.server
import json
import os
import shutil
import threading
import time
import urllib.error
import urllib.request

from test_framework.address import byte_to_base58
from test_framework.authproxy import JSONRPCException
from test_framework.key import ECKey
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, get_auth_cookie, get_datadir_path, p2p_port, rpc_port

PARENT_BLOCK_SECONDS = 600
DEEP = 300


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    return byte_to_base58(k.get_bytes() + b"\x01", 239), k.get_pubkey().get_bytes().hex()


class FlipProxy:
    """HTTP JSON-RPC proxy between the member and its Bitcoin daemon."""

    def __init__(self, listen_port, target_port, auth):
        self.target_port = target_port
        self.auth_hdr = "Basic " + base64.b64encode(("%s:%s" % auth).encode()).decode()
        self.lock = threading.Lock()
        self.mode = None
        self.forged_header_by_hash = {}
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

    def handle(self, body):
        with self.lock:
            self.http_requests += 1
            mode = self.mode
            hdr_map = dict(self.forged_header_by_hash)
            hash_map = dict(self.forged_hash_by_height)

        if not mode:
            return self.forward_raw(body)

        req = json.loads(body)
        if not isinstance(req, list):
            return self.forward_raw(body)

        methods = [c.get("method") for c in req]
        # Shape A (4-call tip bracket): [getbestblockhash, getblockheader, getblockhash, getbestblockhash]
        if methods == ["getbestblockhash", "getblockheader", "getblockhash", "getbestblockhash"]:
            out = []
            touched = False
            for idx, c in enumerate(req):
                if idx == 1 and c.get("params") and c["params"][0] in hdr_map:
                    out.append({"result": hdr_map[c["params"][0]], "error": None, "id": c["id"]})
                    touched = True
                elif idx == 2 and c.get("params") and c["params"][0] in hash_map:
                    out.append({"result": hash_map[c["params"][0]], "error": None, "id": c["id"]})
                    touched = True
                else:
                    out.append(self.call_one(c))
            if touched:
                with self.lock:
                    self.intercepted += 1
            return json.dumps(out).encode()

        # Shape B (batched getblockhash range [ancestor_height .. at_height]):
        # simulate a T0 -> T_other -> T0 flip across heights inside the batch.
        if methods and all(m == "getblockhash" for m in methods):
            out = []
            touched = False
            for c in req:
                h = c.get("params", [None])[0]
                if h in hash_map:
                    out.append({"result": hash_map[h], "error": None, "id": c["id"]})
                    touched = True
                else:
                    out.append(self.call_one(c))
            if touched:
                with self.lock:
                    self.intercepted += 1
            return json.dumps(out).encode()

        return self.forward_raw(body)


class PosAncestryVerifiedLinksTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.stakers = [make_staker() for _ in range(3)]
        self.proxy = None

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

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
        parentgenesis = self.nodes[0].getblockhash(0)
        self.parent_time = self.nodes[0].getblockheader(parentgenesis)["time"]
        rpc_u, rpc_p = get_auth_cookie(get_datadir_path(self.options.tmpdir, 0), chain)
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
            chain=[chain, chain],
        )
        self.start_node(1)
        specs = [
            f"-staker={pub}:1{self.nodes[1].getblsregistration(wif)['spec']}"
            for wif, pub in self.stakers
        ]
        self.stop_node(1)
        shutil.rmtree(os.path.join(self.nodes[1].datadir, chain))
        self.start_node(1, extra_args=validator(1, self.proxy_port, specs))
        self.start_node(2, extra_args=validator(2, rpc_port(0), specs))
        self.nodes[0].createwallet(wallet_name="w", descriptors=True)
        self.parent_addr = self.nodes[0].getnewaddress()

    def cleanup_proxy(self):
        if self.proxy is not None:
            self.proxy.close()
            self.proxy = None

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
        raise AssertionError(f"no staker could mint a block: {last}")

    def anchor(self, node, block):
        b = node.getblock(block)
        return b["anchorheight"], b["anchorhash"]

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

        self.log.info("Certify X at height H on Bitcoin block A, and build Z at height H on A's descendant A2")
        self.mine_parent(1)
        a_height = parent.getblockcount()
        a_hash = parent.getbestblockhash()
        x = self.mint(member)
        h = member.getblockcount()
        assert_equal(self.anchor(member, x), (a_height, a_hash))
        assert member.getblockheader(x)["poscertified"]

        self.mine_parent(2)
        a1_hash = parent.getblockhash(a_height + 1)
        a2_hash = parent.getbestblockhash()
        a2_confirmed_hdr = parent.getblockheader(a2_hash)
        assert a2_confirmed_hdr["confirmations"] >= 1

        z_on_a2 = self.mint(builder)
        assert_equal(builder.getblockcount(), h)
        assert_equal(self.anchor(builder, z_on_a2), (a_height + 2, a2_hash))
        raw_z_on_a2 = builder.getblock(z_on_a2, 0)

        self.log.info("Bitcoin switches to rival branch B..B3 while keeping A..A2 as a valid fork")
        parent.invalidateblock(a_hash)
        self.mine_parent(4)
        parent.reconsiderblock(a_hash)
        b_hash = parent.getblockhash(a_height)
        b3_hash = parent.getbestblockhash()
        assert b_hash != a_hash
        self.wait_until(lambda: member.getblockcount() == h - 1, timeout=60)
        self.wait_until(lambda: builder.getblockcount() == h - 1, timeout=60)
        y_on_b3 = self.mint(builder)
        assert_equal(self.anchor(builder, y_on_b3), (a_height + 3, b3_hash))
        raw_y_on_b3 = builder.getblock(y_on_b3, 0)

        self.log.info("Case 1: T0 -> T_other -> T0 flip must NEVER permit signing Z on A's own history")
        with self.proxy.lock:
            self.proxy.mode = "flip_allow_forbidden"
            self.proxy.intercepted = 0
            # Under a 4-call tip bracket, getblockheader(A2) reports confirmations=1 while
            # getblockhash(a_height) reports B != A between two identical getbestblockhash=B3 replies.
            # Under batched getblockhash(a_height .. a_height+2), heights a_height+1..a_height+2 report
            # A1, A2 (matching cursor A2!) while a_height reports B != A.
            self.proxy.forged_header_by_hash = {a2_hash: a2_confirmed_hdr}
            self.proxy.forged_hash_by_height = {
                a_height: b_hash,
                a_height + 1: a1_hash,
                a_height + 2: a2_hash,
            }

        signed_forbidden = False
        try:
            member.recertifyposblock(raw_z_on_a2, wif, [wif])
            signed_forbidden = True
        except JSONRPCException as e:
            assert "can share a Bitcoin history" in e.error["message"], e.error["message"]

        with self.proxy.lock:
            intercepted_1 = self.proxy.intercepted
            self.proxy.mode = None
            self.proxy.forged_header_by_hash = {}
            self.proxy.forged_hash_by_height = {}

        assert not signed_forbidden, (
            "R1 VIOLATED: member signed Z (anchored on A2, descendant of replaced anchor A) "
            "under a T0 -> T_other -> T0 ancestry RPC flip"
        )
        assert intercepted_1 >= 1, "proxy did not intercept the ancestry read"

        # Confirm s_walks was NOT poisoned: with the proxy completely honest, Z stays refused.
        try:
            member.recertifyposblock(raw_z_on_a2, wif, [wif])
            raise AssertionError("R1 VIOLATED: Z was signed after the flip ended (cached wrong ancestor)")
        except JSONRPCException as e:
            assert "can share a Bitcoin history" in e.error["message"], e.error["message"]

        self.log.info("Case 2: Symmetric T0 -> T_other -> T0 flip must NEVER poison s_walks against disjoint branch B3")
        with self.proxy.lock:
            self.proxy.mode = "flip_refuse_valid"
            self.proxy.intercepted = 0
            # At height a_height, lie with `a_hash` while heights above remain B1..B3 on the active chain:
            # header(B1).previousblockhash == B != A must catch the broken link and fall back cleanly.
            self.proxy.forged_header_by_hash = {}
            self.proxy.forged_hash_by_height = {a_height: a_hash}

        member.recertifyposblock(raw_y_on_b3, wif, [wif])
        with self.proxy.lock:
            intercepted_2 = self.proxy.intercepted
            self.proxy.mode = None
            self.proxy.forged_hash_by_height = {}
        assert intercepted_2 >= 1, "proxy did not intercept Case 2 ancestry read"

        self.log.info("Case 3: %d-block replacement verifies every link in chunked batched HTTP round trips", DEEP)
        y_connected = self.mint(member)
        assert member.getblockheader(y_connected)["poscertified"]
        self.mine_parent(1)
        a3_height = parent.getblockcount()
        a3_hash = parent.getbestblockhash()
        x3 = self.mint(member)
        h3 = member.getblockcount()
        assert_equal(self.anchor(member, x3), (a3_height, a3_hash))

        parent.invalidateblock(a3_hash)
        self.mine_parent(DEEP)
        self.wait_until(lambda: member.getblockcount() == h3 - 1, timeout=60)

        headers_before = member.getmainchainrpcstats()["bymethod"].get("getblockheader", 0)
        with self.proxy.lock:
            self.proxy.http_requests = 0
        y3 = self.mint(member)
        with self.proxy.lock:
            http_reqs = self.proxy.http_requests
        headers_delta = member.getmainchainrpcstats()["bymethod"].get("getblockheader", 0) - headers_before
        self.log.info(
            "300-block rebuild signed in %d HTTP round trips (%d header links verified)",
            http_reqs,
            headers_delta,
        )
        assert_equal(self.anchor(member, y3), (parent.getblockcount(), parent.getbestblockhash()))
        assert member.getblockheader(y3)["poscertified"]
        assert headers_delta >= DEEP, f"intermediate headers were not verified ({headers_delta} < {DEEP})"
        assert http_reqs < 25, f"ancestry was walked one HTTP request per block ({http_reqs} requests)"


if __name__ == "__main__":
    PosAncestryVerifiedLinksTest().main()
