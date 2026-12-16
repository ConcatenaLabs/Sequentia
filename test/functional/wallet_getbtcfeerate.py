#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Test getbtcfeerate RPC timeout validation, bounding, and fallback handling."""

import json
import socket
import threading
import time

from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import (
    assert_equal,
    assert_raises_rpc_error,
)


class MockParentRPCServer:
    """Minimal HTTP JSON-RPC server on 127.0.0.1 with controllable behaviour."""

    def __init__(self):
        self.mode = "estimate"
        self._stop = threading.Event()
        self._held_sockets = []
        self._lock = threading.Lock()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self.port = self._sock.getsockname()[1]
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self._thread = threading.Thread(target=self._serve, daemon=True)
        self._thread.start()

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle, args=(conn,), daemon=True)
            t.start()

    def _handle(self, conn):
        mode = self.mode
        if mode == "stall":
            with self._lock:
                self._held_sockets.append(conn)
            self._stop.wait(10)
            try:
                conn.close()
            except OSError:
                pass
            return

        if mode == "trickle":
            with self._lock:
                self._held_sockets.append(conn)
            try:
                conn.settimeout(2.0)
                buf = b""
                while b"\r\n\r\n" not in buf:
                    chunk = conn.recv(4096)
                    if not chunk:
                        return
                    buf += chunk
                conn.sendall(
                    b"HTTP/1.1 200 OK\r\n"
                    b"Content-Type: application/json\r\n"
                    b"Connection: close\r\n"
                    b"Content-Length: 100000\r\n\r\n"
                )
                # Write 1 byte every 100 ms and never complete the response
                # (bounded at 8 s so a missing wall-clock deadline fails clearly
                # rather than hanging forever).
                for _ in range(80):
                    if self._stop.wait(0.1):
                        break
                    conn.sendall(b" ")
            except OSError:
                pass
            finally:
                try:
                    conn.close()
                except OSError:
                    pass
            return

        try:
            conn.settimeout(2.0)
            buf = b""
            while b"\r\n\r\n" not in buf:
                chunk = conn.recv(4096)
                if not chunk:
                    return
                buf += chunk
            header_bytes, body = buf.split(b"\r\n\r\n", 1)
            content_len = 0
            for line in header_bytes.decode("ascii", errors="ignore").split("\r\n"):
                if line.lower().startswith("content-length:"):
                    content_len = int(line.split(":", 1)[1].strip())
            while len(body) < content_len:
                chunk = conn.recv(4096)
                if not chunk:
                    break
                body += chunk
            payload = json.loads(body.decode("utf-8"))

            def make_reply(req_obj):
                req_id = req_obj.get("id", 1)
                if mode == "estimate":
                    return {"result": {"feerate": 0.00025}, "error": None, "id": req_id}
                if mode == "bad_feerate":
                    return {"result": {"feerate": "not_a_number"}, "error": None, "id": req_id}
                return {"result": {}, "error": None, "id": req_id}

            if isinstance(payload, list):
                resp_obj = [make_reply(item) for item in payload]
            else:
                resp_obj = make_reply(payload)

            resp_body = json.dumps(resp_obj).encode("utf-8")
            resp = (
                b"HTTP/1.1 200 OK\r\n"
                b"Content-Type: application/json\r\n"
                b"Connection: close\r\n"
                + f"Content-Length: {len(resp_body)}\r\n\r\n".encode("ascii")
                + resp_body
            )
            conn.sendall(resp)
        except OSError:
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def close(self):
        self._stop.set()
        try:
            self._sock.close()
        except OSError:
            pass
        with self._lock:
            for s in self._held_sockets:
                try:
                    s.close()
                except OSError:
                    pass
            self._held_sockets.clear()
        self._thread.join(timeout=2)


class GetBtcFeeRateTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 1

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.mock_parent = MockParentRPCServer()
        self.extra_args = [[
            "-mainchainrpchost=127.0.0.1",
            f"-mainchainrpcport={self.mock_parent.port}",
            "-mainchainrpcuser=testuser",
            "-mainchainrpcpassword=testpass",
            "-mainchainrpctimeout=2",
        ]]
        self.setup_nodes()

    def run_test(self):
        node = self.nodes[0]
        try:
            # Negative timeout must be rejected with RPC_INVALID_PARAMETER.
            assert_raises_rpc_error(
                -8,
                "timeout must be non-negative",
                node.getbtcfeerate,
                6,
                -1,
            )

            # Valid estimate with timeout=0 (uses CallMainChainRPC).
            self.mock_parent.mode = "estimate"
            res0 = node.getbtcfeerate(6, 0)
            assert_equal(res0, {"sat_vb": 25, "estimated": True})

            # Valid estimate with small positive timeout (uses CallMainChainRPCCalls).
            res_pos = node.getbtcfeerate(6, 2000)
            assert_equal(res_pos, {"sat_vb": 25, "estimated": True})

            # Oversized timeout is clamped cleanly rather than overflowing or failing.
            res_huge = node.getbtcfeerate(6, 10_000_000_000)
            assert_equal(res_huge, {"sat_vb": 25, "estimated": True})

            # Malformed feerate (AmountFromValue throws UniValue) falls back to floor.
            self.mock_parent.mode = "bad_feerate"
            res_bad = node.getbtcfeerate(6, 2000)
            assert_equal(res_bad, {"sat_vb": 1, "estimated": False})

            # Stalled parent bounded by small positive timeout (well below -mainchainrpctimeout=2s).
            self.mock_parent.mode = "stall"
            t0 = time.monotonic()
            res_stall = node.getbtcfeerate(6, 300)
            elapsed = time.monotonic() - t0
            assert_equal(res_stall, {"sat_vb": 1, "estimated": False})
            assert elapsed < 2.0, f"expected bounded timeout (<2.0s), took {elapsed:.2f}s"

            # Trickle server: writes 1 byte every 100 ms and never completes the response.
            # Proves a positive timeout enforces a wall-clock deadline, not just an idle timeout.
            self.mock_parent.mode = "trickle"
            t0 = time.monotonic()
            res_trickle_short = node.getbtcfeerate(6, 300)
            elapsed_short = time.monotonic() - t0
            assert_equal(res_trickle_short, {"sat_vb": 1, "estimated": False})
            assert elapsed_short < 2.0, f"expected trickle deadline (<2.0s), took {elapsed_short:.2f}s"

            # Positive timeout >= -mainchainrpctimeout*1000 must still enforce the
            # wall-clock deadline and clamp it to -mainchainrpctimeout (2 s).
            t0 = time.monotonic()
            res_trickle_clamped = node.getbtcfeerate(6, 15000)
            elapsed_clamped = time.monotonic() - t0
            assert_equal(res_trickle_clamped, {"sat_vb": 1, "estimated": False})
            assert elapsed_clamped < 4.0, f"expected clamped trickle deadline (<4.0s), took {elapsed_clamped:.2f}s"
        finally:
            self.mock_parent.close()


if __name__ == "__main__":
    GetBtcFeeRateTest().main()
