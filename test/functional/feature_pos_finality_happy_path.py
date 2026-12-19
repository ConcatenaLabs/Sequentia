#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""Five committee nodes certify, finalize and archive an activated block."""

from test_framework.pos_finality import FinalityNetwork
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class HappyPath(FinalityNetwork, BitcoinTestFramework):
    def set_test_params(self):
        self.configure()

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
