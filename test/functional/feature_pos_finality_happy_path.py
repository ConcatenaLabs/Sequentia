#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""Five committee nodes certify, finalize and archive an activated block."""

import asyncio
from base64 import b32encode
from hashlib import sha3_256

from test_framework.p2p import NetworkThread
from test_framework.pos_finality import FinalityNetwork
from test_framework.test_framework import BitcoinTestFramework, TestStatus
from test_framework.util import assert_equal, p2p_port


class HappyPath(FinalityNetwork, BitcoinTestFramework):
    def set_test_params(self):
        self.configure()

    def args(self, i):
        return super().args(i) + [f"-onion=127.0.0.1:{p2p_port(10)}", "-proxyrandomize=0"]

    def mesh(self):
        # Four independent outbound clock samples require distinct addresses.
        # Map synthetic destinations one-to-one to the local committee.
        def destination(i):
            data = bytes([i]) * 32
            version = bytes([3])
            checksum = sha3_256(b".onion checksum" + data + version).digest()[:2]
            return b32encode(data + checksum + version).decode().lower() + ".onion"

        routes = {destination(i): p2p_port(i) for i in range(1, 6)}
        self.relay_tasks = set()

        async def relay(reader, writer):
            task = asyncio.current_task()
            self.relay_tasks.add(task)

            async def copy(source, target):
                try:
                    while data := await source.read(65536):
                        target.write(data)
                        await target.drain()
                finally:
                    target.close()

            try:
                assert await reader.readexactly(3) == bytes([5, 1, 0])
                writer.write(bytes([5, 0]))
                assert await reader.readexactly(4) == bytes([5, 1, 0, 3])
                size = (await reader.readexactly(1))[0]
                host = (await reader.readexactly(size)).decode()
                port = int.from_bytes(await reader.readexactly(2), "big")
                assert routes[host] == port
                remote, output = await asyncio.open_connection("127.0.0.1", routes[host])
                writer.write(bytes([5, 0, 0, 1]) + bytes(6))
                await asyncio.gather(copy(reader, output), copy(remote, writer))
            except (ConnectionError, asyncio.IncompleteReadError):
                pass
            finally:
                writer.close()
                self.relay_tasks.discard(task)

        self.relay = asyncio.run_coroutine_threadsafe(
            asyncio.start_server(relay, "127.0.0.1", p2p_port(10)), NetworkThread.network_event_loop).result(5)
        for i, node in enumerate(self.members, 1):
            for host, port in routes.items():
                if port != p2p_port(i):
                    node.addnode(f"{host}:{port}", "onetry")
        self.wait_until(lambda: all(sum(not p["inbound"] for p in n.getpeerinfo()) == 4
                                    for n in self.members), timeout=15)

    def shutdown(self):
        if hasattr(self, "relay"):
            async def close_relay():
                self.relay.close()
                tasks = list(self.relay_tasks)
                for task in tasks:
                    task.cancel()
                await asyncio.gather(*tasks, return_exceptions=True)
                await self.relay.wait_closed()

            try:
                asyncio.run_coroutine_threadsafe(close_relay(), NetworkThread.network_event_loop).result(5)
            except Exception:
                self.log.exception("Relay shutdown failed")
                self.success = TestStatus.FAILED
        return super().shutdown()

    def run_test(self):
        self.produce()
        self.wait_final(2)
        self.wait_until(lambda: all(n.getblockcount() >= 4 for n in self.members), timeout=40)
        for cmd in ("posrndcert", "posfinalsig", "posfinproof"):
            assert all(any(p["bytesrecv_per_msg"].get(cmd) for p in node.getpeerinfo())
                       for node in self.members), cmd
        for node in self.members:
            status = node.getblockheader(node.getblockhash(2))
            assert_equal(status["poscertified"], False)
            assert_equal(status["posstatus"], "final")
            assert_equal(status["anchorstatus"], "standing")
            assert_equal(status["proofheight"], 2)
            assert_equal(status["anchordepth"], self.parent.getblockcount()-status["anchorheight"]+1)
            for field in ("peers_synced", "chain_operational", "healthy_chain"):
                assert status[field], field
            target = b"SEQFIN" + (2).to_bytes(4, "little") + bytes(4) + bytes.fromhex(node.getblockhash(2))[::-1]
            assert sum(self.archived(node, h, target) for h in (3, 4)) == 1


if __name__ == "__main__":
    HappyPath().main()
