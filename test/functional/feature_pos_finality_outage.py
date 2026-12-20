#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""Losing the entire parent RPC endpoint suspends activated finality."""

import time

from feature_pos_signing_record_anchor import ParentGate
from feature_pos_finality_happy_path import HappyPath
from test_framework.util import assert_equal, rpc_port


class Outage(HappyPath):
    def set_test_params(self):
        self.configure()

    def args(self, i):
        return super().args(i) + ["-posfinalitywait=5"]

    def run_test(self):
        self.produce()
        self.wait_final(2)
        self.wait_until(lambda: all(n.getblockheader(n.getblockhash(2))["chain_operational"] for n in self.members))
        self.wait_until(lambda: all(n.getblockcount() >= 3 for n in self.members))
        # Close the listening socket, including getbestblockhash. Leave
        # Bitcoin at the same tip so recovery cannot rely on a tip change.
        self.gate.close()
        del self.gate

        def offline():
            for node in self.members:
                for height in (2, node.getblockcount()):
                    status = node.getblockheader(node.getblockhash(height))
                    if status["anchorstatus"] != "undecided" or status["posfinal"] or status["chain_operational"]:
                        return False
            return True

        def sent():
            return [sum(p["bytessent_per_msg"].get("posfinalsig", 0) for p in n.getpeerinfo())
                    for n in self.members]

        self.wait_until(offline, timeout=8)
        baseline = sent()
        for _ in range(12):
            time.sleep(0.5)
            assert offline()
            assert_equal(sent(), baseline)
        self.log.info("All members undecided with no outgoing finality shares across a full signing wait")
        target = max(n.getblockcount() for n in self.members) + 1
        self.gate = ParentGate(rpc_port(9), rpc_port(0))
        self.wait_final(target)
        self.wait_until(lambda: all(n.getblockheader(n.getblockhash(target))["chain_operational"] for n in self.members))
        assert sum(sent()) > sum(baseline)
        for node in self.members:
            assert_equal(node.getblockheader(node.getblockhash(target))["anchorstatus"], "standing")


if __name__ == "__main__":
    Outage().main()
