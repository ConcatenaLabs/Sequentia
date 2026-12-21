#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Caching, request-deduplicating Bitcoin-RPC proxy for a many-node anchored
testnet on a single machine.

The Sequentia mainchain-RPC client speaks plain HTTP + Basic auth; a public
Bitcoin endpoint is HTTPS and rate-limited. A naive forwarding proxy (one curl
per request, no cache) collapses under a 100-node committee: every node validates
the same anchor against the same parent block, so the public endpoint sees a
flood of *identical* requests, throttles, and the nodes stall in ConnectTip
"waiting for parent chain daemon" — the chain never advances past the first block.

This proxy prevents upstream stampedes without holding stale chain state:
  * per-key in-flight coalescing (singleflight): simultaneous identical calls
    (e.g. a 100-node validation burst) share one upstream call instead of
    stampeding it;
  * a short-TTL response cache ONLY for immutable content-addressed replies
    (raw hex from getblockheader(..., false), getblock(..., 0), and non-verbose
    getrawtransaction). Chain-state replies (verbose getblockheader,
    getblockhash, getbestblockhash, getblockcount, getblockchaininfo,
    getchaintips, verbose getblock, etc.) are never cached after the upstream
    call completes, so a parent reorg cannot serve a stale verdict after a
    node's anchor watcher has dropped the branch.

Auth headers are ignored (the public endpoint needs none) — point the nodes'
-mainchainrpcuser/-password at anything.

What it keeps about its callers: the time each client address last made a
call, in memory only, for a day (SEEN_TTL), for at most SEEN_MAX addresses
(SEQ_PROXY_SEEN_MAX, default 100000); an entry older than a day is dropped,
and a restart forgets them all. Nothing else is recorded, and no request is
logged. The record answers one question, whether a given address has been
using this endpoint lately, and only to the machine the proxy runs on, so it
says how far it can be trusted: "since" is when the record began (the
proxy's start), and "dropped_last" is the last time it was full and left a
new caller out (null when never). An address absent from the record has made
no call since "since", except possibly at "dropped_last" and before. The
answers, to loopback callers only (anyone else gets 404):
  GET /last-seen?addr=<address>
      {"addr": ..., "last": <seconds or null>, "since": <seconds>, "dropped_last": <seconds or null>}
  GET /last-seen
      {"since": ..., "dropped_last": ..., "seen": {<address>: <seconds>, ...}}

Run it and leave it open:  python3 testnet-rpc-cache-proxy.py
"""

import http.server
import json
import os
import re
import socketserver
import subprocess
import threading
import time
import urllib.parse

# Upstream Bitcoin RPC endpoint and listen address are env-configurable so the
# same proxy serves testnet3, testnet4, or any gateway:
#   SEQ_PROXY_TARGET   upstream URL (default: a public testnet3 endpoint)
#   SEQ_PROXY_HEADER   an extra HTTP header to send upstream, e.g. an API key
#                      'x-api-key: <KEY>' for gateways like Tatum (optional)
#   SEQ_PROXY_PORT     local listen port (default 18332)
# testnet4 via Tatum:
#   SEQ_PROXY_TARGET=https://bitcoin-testnet4.gateway.tatum.io/ \
#   SEQ_PROXY_HEADER='x-api-key: <your-tatum-key>' python3 testnet-rpc-cache-proxy.py
TARGET = os.environ.get("SEQ_PROXY_TARGET", "https://bitcoin-testnet-rpc.publicnode.com/")
EXTRA_HEADER = os.environ.get("SEQ_PROXY_HEADER", "")     # e.g. "x-api-key: ..."
LISTEN = (os.environ.get("SEQ_PROXY_BIND", "127.0.0.1"), int(os.environ.get("SEQ_PROXY_PORT", "18332")))
UA = "curl/8.5.0"
TTL = 10.0                       # seconds a cached result stays fresh
UPSTREAM_TIMEOUT = 25            # curl -m

_cache = {}                      # key -> (expiry, result_obj) for immutable replies only
_inflight = {}                   # key -> _InFlight (singleflight coalescing)
_guard = threading.Lock()
_stats = {"hits": 0, "coalesced": 0, "upstream": 0}
CACHE_MAX = 10000                # bound cached immutable entries

SEEN_TTL = 86400.0               # seconds a caller's last-call time is kept
SEEN_MAX = int(os.environ.get("SEQ_PROXY_SEEN_MAX", "100000"))  # addresses kept at most
_seen = {}                       # client address -> unix time of its last call
_seen_guard = threading.Lock()
_seen_pruned = [0.0]
_seen_since = time.time()        # when the record began
_seen_dropped = [None]           # last time a new caller was left out: the record was full


def _norm_addr(addr):
    """An IPv4 caller on a dual-stack socket arrives as ::ffff:a.b.c.d."""
    return addr[7:] if addr.startswith("::ffff:") and "." in addr else addr


def _prune(now):
    _seen_pruned[0] = now
    for a in [a for a, t in _seen.items() if now - t > SEEN_TTL]:
        del _seen[a]


def _note_caller(addr, now=None):
    """Record a call. When the record is full, a new address is left out and
    the time noted, so that the record says it may have missed a caller:
    evicting an entry instead would let a flood of addresses erase one."""
    now = time.time() if now is None else now
    a = _norm_addr(addr)
    with _seen_guard:
        if now - _seen_pruned[0] > 60:
            _prune(now)
        if a not in _seen and len(_seen) >= SEEN_MAX:
            if now - _seen_pruned[0] > 1:
                _prune(now)
            if len(_seen) >= SEEN_MAX:
                _seen_dropped[0] = now
                return
        _seen[a] = now


def _last_seen(addr=None, now=None):
    """The record of one address, or of all, with how far it can be trusted."""
    now = time.time() if now is None else now
    with _seen_guard:
        dropped = None if _seen_dropped[0] is None else int(_seen_dropped[0])
        head = {"since": int(_seen_since), "dropped_last": dropped}
        if addr is not None:
            a = _norm_addr(addr)
            t = _seen.get(a)
            return dict({"addr": a, "last": int(t) if t is not None and now - t <= SEEN_TTL else None}, **head)
        return dict(head, seen={a: int(t) for a, t in _seen.items() if now - t <= SEEN_TTL})


def _is_loopback(addr):
    a = _norm_addr(addr)
    return a == "::1" or a.startswith("127.")

# When this proxy is exposed beyond localhost (e.g. over a tailnet to an external
# tester), block everything that isn't a read-only block/chain query: node
# control, mining, and all wallet/key RPCs. The Sequentia mainchain client only
# ever calls read-only block/header/chain methods, which pass through.
_DENY = {"stop", "setban", "clearbanned", "setnetworkactive", "addnode",
         "disconnectnode", "invalidateblock", "reconsiderblock", "submitblock",
         "submitheader", "generatetoaddress", "generateblock", "setmocktime",
         "pruneblockchain", "savemempool", "addconnection"}
_DENY_PREFIX = ("wallet", "import", "dump", "backup", "encrypt", "send", "sign",
                "sethdseed", "createwallet", "loadwallet", "unloadwallet",
                "getnewaddress", "getrawchangeaddress", "listunspent",
                "listtransactions", "abandontransaction", "rescan", "keypool")


def _denied(method):
    if not isinstance(method, str):
        return True
    m = method.lower()
    return m in _DENY or any(m.startswith(p) for p in _DENY_PREFIX)


class _InFlight:
    """One upstream RPC call shared by all callers that arrive while it runs."""

    def __init__(self):
        self.done = threading.Event()
        self.outcome = None          # JSON-RPC dict rendered with each caller's id
        self.waiters = 0             # followers attached under _guard


def _is_false_or_zero(val):
    return val is False or (isinstance(val, int) and not isinstance(val, bool) and val == 0)


_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")


def _is_hex_str(val):
    return isinstance(val, str) and len(val) > 0 and len(val) % 2 == 0 and _HEX_RE.match(val) is not None


def _proxy_error(code, message, rid=None, jsonrpc=None):
    if jsonrpc == "2.0":
        return {"jsonrpc": "2.0", "error": {"code": code, "message": message}, "id": rid}
    return {"result": None, "error": {"code": code, "message": message}, "id": rid}


def _valid_rpc_envelope(parsed, req_version):
    if not isinstance(parsed, dict):
        return False
    if "jsonrpc" in parsed and req_version is not None and parsed["jsonrpc"] != req_version:
        return False
    has_result = "result" in parsed and parsed["result"] is not None
    has_error = "error" in parsed and parsed["error"] is not None
    if has_result and has_error:
        return False
    if has_error:
        return isinstance(parsed["error"], dict)
    return "result" in parsed and parsed.get("error") is None


def _cacheable(method, params):
    """True only for positional content-addressed raw-hex requests whose replies
    cannot change on a parent chain reorganisation. Named dict parameters are
    excluded because Bitcoin Core accepts positional overrides inside named
    objects. Chain-state queries (verbose getblockheader, getblockhash,
    getbestblockhash, getblockcount, getblockchaininfo, getchaintips, verbose
    getblock/getrawtransaction) are never cached after completion."""
    if not isinstance(method, str) or not isinstance(params, list):
        return False
    if method == "getblockheader":
        return len(params) >= 2 and params[1] is False
    if method == "getblock":
        return len(params) >= 2 and _is_false_or_zero(params[1])
    if method == "getrawtransaction":
        return len(params) == 1 or (len(params) >= 2 and _is_false_or_zero(params[1]))
    return False


def _prune_cache(now, keep_at_most=None):
    for k in [k for k, (exp, _) in _cache.items() if exp <= now]:
        del _cache[k]
    limit = CACHE_MAX if keep_at_most is None else max(0, keep_at_most)
    if len(_cache) > limit:
        for k, _ in sorted(_cache.items(), key=lambda kv: kv[1][0])[:len(_cache) - limit]:
            del _cache[k]


def _upstream(body):
    # application/json (not text/plain): stricter gateways (e.g. Tatum) reject
    # text/plain; standard endpoints accept JSON either way.
    cmd = ["curl", "-s", "-m", str(UPSTREAM_TIMEOUT), "-A", UA,
           "--data-binary", "@-", "-H", "content-type: application/json"]
    if EXTRA_HEADER:
        cmd += ["-H", EXTRA_HEADER]
    cmd.append(TARGET)
    p = subprocess.run(cmd, input=body, capture_output=True, timeout=UPSTREAM_TIMEOUT + 5)
    return p.stdout


def _with_id(obj, rid):
    try:
        o = dict(obj)
        o["id"] = rid
        return json.dumps(o).encode()
    except Exception:
        return json.dumps(obj).encode()


class H(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path != "/last-seen" or not _is_loopback(self.client_address[0]):
            self._reply(404, b'{"error":"not found"}')
            return
        q = urllib.parse.parse_qs(url.query)
        out = _last_seen(q["addr"][0]) if "addr" in q else _last_seen()
        self._reply(200, json.dumps(out).encode())

    def _reply(self, code, out):
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def do_POST(self):
        _note_caller(self.client_address[0])
        n = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(n)
        out = self._serve(body)
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(out)))
        self.end_headers()
        self.wfile.write(out)

    def _serve(self, body):
        try:
            req = json.loads(body)
        except Exception:
            return json.dumps({"result": None, "error": {"code": -32700, "message": "proxy: bad request"}, "id": None}).encode()
        if isinstance(req, list):                      # batch bypasses the deny-check; refuse it
            return b'{"result":null,"error":{"code":-32600,"message":"proxy: batch not permitted"},"id":null}'
        if not isinstance(req, dict):
            return b'{"result":null,"error":{"code":-32600,"message":"proxy: invalid request"},"id":null}'

        method, params, rid = req.get("method"), req.get("params", []), req.get("id")
        req_version = req.get("jsonrpc")
        if _denied(method):
            return json.dumps(_proxy_error(-32601, "proxy: method not permitted", rid, req_version)).encode()
        key = json.dumps([req_version, method, params], sort_keys=True)
        cacheable = _cacheable(method, params)
        now = time.time()

        with _guard:
            if cacheable:
                ent = _cache.get(key)
                if ent and ent[0] > now:
                    _stats["hits"] += 1
                    return _with_id(ent[1], rid)
            flight = _inflight.get(key)
            leader = flight is None
            if leader:
                flight = _InFlight()
                _inflight[key] = flight
            else:
                flight.waiters += 1

        if not leader:
            if not flight.done.wait(timeout=UPSTREAM_TIMEOUT + 10):
                return json.dumps(_proxy_error(-1, "proxy: upstream timeout", rid, req_version)).encode()
            with _guard:
                _stats["coalesced"] += 1
            outcome = flight.outcome or _proxy_error(-1, "proxy: upstream error", rid, req_version)
            return _with_id(outcome, rid)

        outcome = _proxy_error(-1, "proxy: upstream error", rid, req_version)
        try:
            raw = _upstream(body)
            if not raw:
                outcome = _proxy_error(-1, "proxy: empty upstream", rid, req_version)
            else:
                try:
                    parsed = json.loads(raw)
                except Exception:
                    parsed = None
                if _valid_rpc_envelope(parsed, req_version):
                    outcome = parsed
                else:
                    outcome = _proxy_error(-1, "proxy: invalid upstream response", rid, req_version)

            can_store = (
                cacheable
                and "result" in outcome
                and outcome.get("error") is None
                and _is_hex_str(outcome.get("result"))
            )
            with _guard:
                _stats["upstream"] += 1
                upstream_n = _stats["upstream"]
                hits_n = _stats["hits"]
                coalesced_n = _stats["coalesced"]
                if can_store and CACHE_MAX > 0:
                    now_done = time.time()
                    if key not in _cache and len(_cache) >= CACHE_MAX:
                        _prune_cache(now_done, keep_at_most=CACHE_MAX - 1)
                    _cache[key] = (now_done + TTL, outcome)
                cached_n = len(_cache)
            if upstream_n % 50 == 0:
                print("upstream=%d  cache_hits=%d  coalesced=%d  cached_keys=%d"
                      % (upstream_n, hits_n, coalesced_n, cached_n), flush=True)
        except Exception:
            outcome = _proxy_error(-1, "proxy: upstream error", rid, req_version)
        finally:
            flight.outcome = outcome
            with _guard:
                if _inflight.get(key) is flight:
                    del _inflight[key]
            flight.done.set()
        return _with_id(outcome, rid)

    def log_message(self, *a):
        pass


class S(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    # Default socketserver backlog is 5 — far too small for ~100 nodes opening
    # connections at once (the rest get reset, and those nodes stall). Queue many.
    request_queue_size = 256


if __name__ == "__main__":
    print("Caching proxy on http://%s:%d -> %s  (TTL %ss). Leave open."
          % (LISTEN[0], LISTEN[1], TARGET, TTL), flush=True)
    S(LISTEN, H).serve_forever()
