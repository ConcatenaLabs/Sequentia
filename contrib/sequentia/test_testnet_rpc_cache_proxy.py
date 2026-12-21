#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Unit tests for contrib/sequentia/testnet-rpc-cache-proxy.py."""

import importlib.util
import json
import pathlib
import threading
import time
import unittest
from unittest import mock

_PROXY_PATH = pathlib.Path(__file__).with_name("testnet-rpc-cache-proxy.py")
_SPEC = importlib.util.spec_from_file_location("testnet_rpc_cache_proxy", _PROXY_PATH)
proxy = importlib.util.module_from_spec(_SPEC)
_SPEC.loader.exec_module(proxy)


def _rpc(method, params=None, rid=1, jsonrpc="1.0"):
    req = {"jsonrpc": jsonrpc, "id": rid, "method": method}
    if params is not None:
        req["params"] = params
    return json.dumps(req).encode()


def _call(body):
    h = object.__new__(proxy.H)
    return json.loads(h._serve(body))


def _wait_for_waiters(key, expected, timeout=5.0):
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        with proxy._guard:
            fl = proxy._inflight.get(key)
            if fl is not None and fl.waiters >= expected:
                return True
        time.sleep(0.005)
    return False


class TestRpcCacheProxy(unittest.TestCase):
    def setUp(self):
        with proxy._guard:
            proxy._cache.clear()
            proxy._inflight.clear()
            proxy._stats["hits"] = 0
            proxy._stats["coalesced"] = 0
            proxy._stats["upstream"] = 0

    def test_chain_state_methods_never_cached_across_reorg(self):
        """Regression test for #468: flipping parent A -> B -> A must never
        serve a cached chain-state reply after the upstream flips."""
        chain_state = {
            "branch": "A",
            "header_conf": {"A": 2, "B": -1},
            "tip": {"A": "aaa", "B": "bbb"},
        }
        calls = []

        def fake_upstream(body):
            req = json.loads(body)
            m = req["method"]
            calls.append((m, req.get("params")))
            b = chain_state["branch"]
            if m == "getblockheader":
                res = {"hash": "h1", "confirmations": chain_state["header_conf"][b]}
            elif m == "getblockhash":
                res = chain_state["tip"][b]
            elif m == "getbestblockhash":
                res = chain_state["tip"][b]
            elif m == "getblockcount":
                res = 100 if b == "A" else 101
            elif m == "getblockchaininfo":
                res = {"bestblockhash": chain_state["tip"][b], "blocks": 100}
            elif m == "getchaintips":
                res = [{"hash": chain_state["tip"][b], "status": "active"}]
            elif m == "getblock":
                res = {"hash": "h1", "confirmations": chain_state["header_conf"][b]}
            else:
                res = None
            return json.dumps({"result": res, "error": None, "id": req.get("id")}).encode()

        with mock.patch.object(proxy, "_upstream", side_effect=fake_upstream):
            chain_state["branch"] = "B"
            self.assertEqual(_call(_rpc("getblockheader", ["h1"]))["result"]["confirmations"], -1)
            self.assertEqual(_call(_rpc("getblockheader", ["h1", True]))["result"]["confirmations"], -1)
            self.assertEqual(_call(_rpc("getblockhash", [100]))["result"], "bbb")
            self.assertEqual(_call(_rpc("getbestblockhash", []))["result"], "bbb")
            self.assertEqual(_call(_rpc("getblockcount", []))["result"], 101)
            self.assertEqual(_call(_rpc("getblockchaininfo", []))["result"]["bestblockhash"], "bbb")
            self.assertEqual(_call(_rpc("getchaintips", []))["result"][0]["hash"], "bbb")
            self.assertEqual(_call(_rpc("getblock", ["h1", 1]))["result"]["confirmations"], -1)

            chain_state["branch"] = "A"
            self.assertEqual(_call(_rpc("getblockheader", ["h1"]))["result"]["confirmations"], 2)
            self.assertEqual(_call(_rpc("getblockheader", ["h1", True]))["result"]["confirmations"], 2)
            self.assertEqual(_call(_rpc("getblockhash", [100]))["result"], "aaa")
            self.assertEqual(_call(_rpc("getbestblockhash", []))["result"], "aaa")
            self.assertEqual(_call(_rpc("getblockcount", []))["result"], 100)
            self.assertEqual(_call(_rpc("getblockchaininfo", []))["result"]["bestblockhash"], "aaa")
            self.assertEqual(_call(_rpc("getchaintips", []))["result"][0]["hash"], "aaa")
            self.assertEqual(_call(_rpc("getblock", ["h1", 1]))["result"]["confirmations"], 2)

        self.assertEqual(len(calls), 16)
        self.assertEqual(len(proxy._cache), 0)

    def test_inflight_coalescing_deduplicates_burst_without_post_cache(self):
        """Simultaneous chain-state calls share one upstream RPC, each keeps
        its own JSON-RPC id, and a follow-up call hits upstream again."""
        entered = threading.Event()
        release = threading.Event()
        upstream_calls = []

        def slow_upstream(body):
            req = json.loads(body)
            upstream_calls.append(req["id"])
            if len(upstream_calls) == 1:
                entered.set()
                release.wait(timeout=15)
            return json.dumps({
                "result": {"hash": "h1", "confirmations": len(upstream_calls)},
                "error": None,
                "id": req["id"],
            }).encode()

        results = {}
        threads = []
        key = json.dumps(["1.0", "getblockheader", ["h1", True]], sort_keys=True)

        def worker(idx):
            results[idx] = _call(_rpc("getblockheader", ["h1", True], rid=f"req-{idx}"))

        with mock.patch.object(proxy, "_upstream", side_effect=slow_upstream):
            t0 = threading.Thread(target=worker, args=(0,))
            t0.start()
            try:
                self.assertTrue(entered.wait(timeout=5))
                for i in range(1, 16):
                    t = threading.Thread(target=worker, args=(i,))
                    t.start()
                    threads.append(t)
                self.assertTrue(_wait_for_waiters(key, 15))
            finally:
                release.set()
                t0.join(timeout=5)
                self.assertFalse(t0.is_alive())
                for t in threads:
                    t.join(timeout=5)
                    self.assertFalse(t.is_alive())

            self.assertEqual(len(upstream_calls), 1)
            self.assertEqual(len(results), 16)
            for i in range(16):
                self.assertEqual(results[i]["id"], f"req-{i}")
                self.assertEqual(results[i]["result"]["confirmations"], 1)

            after = _call(_rpc("getblockheader", ["h1", True], rid="after"))
            self.assertEqual(len(upstream_calls), 2)
            self.assertEqual(after["id"], "after")
            self.assertEqual(after["result"]["confirmations"], 2)
            self.assertEqual(len(proxy._inflight), 0)

    def test_immutable_raw_hex_methods_cached_and_named_or_verbose_excluded(self):
        calls = []

        def fake_upstream(body):
            req = json.loads(body)
            calls.append((req["method"], req.get("params")))
            # Simulate Bitcoin Core returning verbose dict for named positional override.
            if req["method"] == "getrawtransaction" and isinstance(req.get("params"), dict):
                return json.dumps({"result": {"txid": "tx1", "confirmations": 3}, "error": None, "id": req["id"]}).encode()
            return json.dumps({"result": "deadbeef", "error": None, "id": req["id"]}).encode()

        with mock.patch.object(proxy, "_upstream", side_effect=fake_upstream):
            self.assertEqual(_call(_rpc("getblockheader", ["h1", False], rid="a"))["result"], "deadbeef")
            r2 = _call(_rpc("getblockheader", ["h1", False], rid="b"))
            self.assertEqual(r2["result"], "deadbeef")
            self.assertEqual(r2["id"], "b")

            self.assertEqual(_call(_rpc("getblock", ["h1", 0], rid="c"))["result"], "deadbeef")
            self.assertEqual(_call(_rpc("getblock", ["h1", 0], rid="d"))["result"], "deadbeef")

            self.assertEqual(_call(_rpc("getrawtransaction", ["tx1"], rid="e"))["result"], "deadbeef")
            self.assertEqual(_call(_rpc("getrawtransaction", ["tx1"], rid="f"))["result"], "deadbeef")

            # Verbose positional and named-dict getrawtransaction are never cached.
            self.assertEqual(_call(_rpc("getrawtransaction", ["tx1", True], rid="g"))["result"], "deadbeef")
            self.assertEqual(_call(_rpc("getrawtransaction", ["tx1", True], rid="h"))["result"], "deadbeef")
            self.assertEqual(_call(_rpc("getrawtransaction", {"args": ["tx1", True]}, rid="i"))["result"]["confirmations"], 3)
            self.assertEqual(_call(_rpc("getrawtransaction", {"args": ["tx1", True]}, rid="j"))["result"]["confirmations"], 3)

        self.assertEqual(len(calls), 7)

    def test_non_hex_or_invalid_upstream_envelope_not_cached_and_keeps_caller_id(self):
        calls = []

        def weird_upstream(body):
            req = json.loads(body)
            calls.append(req["id"])
            if req["id"] == "nonhex":
                return json.dumps({"result": {"confirmations": 1}, "error": None, "id": "wrong"}).encode()
            if req["id"] == "wshex":
                return json.dumps({"result": "dead beef", "error": None, "id": "wrong"}).encode()
            if req["id"] == "noenv":
                return json.dumps({"unexpected": True}).encode()
            return b"not-json-at-all"

        with mock.patch.object(proxy, "_upstream", side_effect=weird_upstream):
            r1 = _call(_rpc("getblockheader", ["h1", False], rid="nonhex"))
            self.assertEqual(r1["id"], "nonhex")
            self.assertEqual(len(proxy._cache), 0)

            r_ws = _call(_rpc("getblockheader", ["h1", False], rid="wshex"))
            self.assertEqual(r_ws["id"], "wshex")
            self.assertEqual(len(proxy._cache), 0)

            r2 = _call(_rpc("getblockheader", ["h1", False], rid="noenv"))
            self.assertEqual(r2["id"], "noenv")
            self.assertIsNotNone(r2["error"])
            self.assertEqual(len(proxy._cache), 0)

            r3 = _call(_rpc("getblockheader", ["h1", False], rid="badjson"))
            self.assertEqual(r3["id"], "badjson")
            self.assertIsNotNone(r3["error"])
            self.assertEqual(len(proxy._cache), 0)

        self.assertEqual(len(calls), 4)

    def test_upstream_exception_wakes_followers_with_matching_error_and_ids(self):
        entered = threading.Event()
        release = threading.Event()
        upstream_calls = []

        def failing_upstream(body):
            upstream_calls.append(json.loads(body)["id"])
            entered.set()
            release.wait(timeout=15)
            raise RuntimeError("boom")

        out = {}
        key = json.dumps(["1.0", "getchaintips", []], sort_keys=True)

        def worker(k):
            out[k] = _call(_rpc("getchaintips", [], rid=k))

        with mock.patch.object(proxy, "_upstream", side_effect=failing_upstream):
            t1 = threading.Thread(target=worker, args=("leader",))
            t2 = threading.Thread(target=worker, args=("follower",))
            t2_started = False
            t1.start()
            try:
                self.assertTrue(entered.wait(timeout=5))
                t2.start()
                t2_started = True
                self.assertTrue(_wait_for_waiters(key, 1))
            finally:
                release.set()
                t1.join(timeout=5)
                self.assertFalse(t1.is_alive())
                if t2_started:
                    t2.join(timeout=5)
                    self.assertFalse(t2.is_alive())

        self.assertEqual(upstream_calls, ["leader"])
        self.assertEqual(out["leader"]["id"], "leader")
        self.assertEqual(out["follower"]["id"], "follower")
        self.assertEqual(out["leader"]["error"], out["follower"]["error"])
        self.assertEqual(out["leader"]["error"]["message"], "proxy: upstream error")
        self.assertEqual(len(proxy._inflight), 0)

    def test_cache_cap_enforced_strictly(self):
        def fake_upstream(body):
            req = json.loads(body)
            return json.dumps({"result": "deadbeef", "error": None, "id": req["id"]}).encode()

        with mock.patch.object(proxy, "CACHE_MAX", 3), \
             mock.patch.object(proxy, "_upstream", side_effect=fake_upstream):
            for i in range(6):
                _call(_rpc("getblockheader", [f"h{i}", False], rid=i))
                self.assertLessEqual(len(proxy._cache), 3)
            self.assertEqual(len(proxy._cache), 3)

    def test_denied_batch_and_invalid_requests_rejected(self):
        self.assertEqual(_call(_rpc("stop", [], rid=9))["error"]["code"], -32601)
        self.assertEqual(_call(_rpc("sendtoaddress", [], rid=10))["error"]["code"], -32601)
        self.assertEqual(_call(json.dumps([{"method": "getblockcount", "params": [], "id": 1}]).encode())["error"]["code"], -32600)
        self.assertEqual(_call(b"42")["error"]["code"], -32600)
        self.assertEqual(_call(b"{not json")["error"]["code"], -32700)
        r20 = _call(_rpc("stop", [], rid=11, jsonrpc="2.0"))
        self.assertEqual(r20.get("jsonrpc"), "2.0")
        self.assertNotIn("result", r20)
        self.assertEqual(r20["error"]["code"], -32601)

    def test_follower_timeout_returns_error_without_stranding(self):
        entered = threading.Event()
        release = threading.Event()

        def slow_upstream(body):
            entered.set()
            release.wait(timeout=15)
            req = json.loads(body)
            return json.dumps({"result": "aaa", "error": None, "id": req["id"]}).encode()

        out = {}

        with mock.patch.object(proxy, "UPSTREAM_TIMEOUT", -9.95), \
             mock.patch.object(proxy, "_upstream", side_effect=slow_upstream):
            t1 = threading.Thread(target=lambda: out.__setitem__("leader", _call(_rpc("getbestblockhash", [], rid="L"))))
            t2 = threading.Thread(target=lambda: out.__setitem__("follower", _call(_rpc("getbestblockhash", [], rid="F"))))
            t2_started = False
            t1.start()
            try:
                self.assertTrue(entered.wait(timeout=5))
                t2.start()
                t2_started = True
                t2.join(timeout=5)
                self.assertFalse(t2.is_alive())
                self.assertEqual(out["follower"]["id"], "F")
                self.assertEqual(out["follower"]["error"]["message"], "proxy: upstream timeout")
            finally:
                release.set()
                t1.join(timeout=5)
                self.assertFalse(t1.is_alive())
                if t2_started and t2.is_alive():
                    t2.join(timeout=5)
        self.assertEqual(out["leader"]["result"], "aaa")
        self.assertEqual(len(proxy._inflight), 0)


if __name__ == "__main__":
    unittest.main()
