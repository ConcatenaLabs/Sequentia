#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""Replace a certified tip by an escape, restart a signer and sync a cold node."""

from test_framework.pos_finality import FinalityNetwork
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port


class EscapeAndSync(FinalityNetwork, BitcoinTestFramework):
    cold = True

    def set_test_params(self):
        self.configure(7)

    def mesh(self):
        self.stalled = self.members[4:]
        self.members = self.members[:4]
        super().mesh()
        for i, j in ((5, 6), (6, 5)):
            self.nodes[i].addnode(f"127.0.0.1:{p2p_port(j)}", "onetry")

    def run_test(self):
        a, b, producer, observer = self.members
        cold = self.nodes[7]
        keys = [k for k, _ in self.stakers]
        for node, group in zip((a, b, producer), (keys[1:3], keys[3:], keys[:1])):
            assert node.startposproducer(group)["producing"]
        self.wait_walks()
        self.wait_until(lambda: all(n.getblockcount() == 2 for n in self.members), timeout=60)
        original = producer.getblockhash(2)
        for i in (1, 2):
            self.stop_node(i)
        self.members = [producer, observer]
        status = producer.getblockheader(original)
        assert_equal(status["posstatus"], "certified")
        assert_equal(status["finalityepoch"], 0)
        # The second partition has the same parent and no certification
        # quorum. Only the first partition has an outgoing finality stall.
        parent = producer.getblock(producer.getblockhash(1), 0)
        for node in self.stalled:
            node.submitblock(parent)
        self.wait_until(lambda: all(n.getblockcount() == 1 for n in self.stalled))
        assert self.stalled[0].startposproducer(keys[:1])["producing"]
        self.advance(4)
        self.log.info("Waiting for the 240 second finality stall with one signer")
        self.wait_until(lambda: all(n.getblockhash(2) != original for n in self.members), timeout=300)
        self.wait_until(lambda: all(n.getblockcount() >= 2 for n in self.stalled), timeout=300)
        for node in self.stalled:
            assert self.archived(node, 2, b"SEQESC")
            assert_equal(node.getblockheader(node.getblockhash(2))["finalityepoch"], 1)
        self.stop_node(5)
        self.stop_node(6)
        for node in self.members:
            escape = node.getblockheader(node.getblockhash(2))
            assert self.archived(node, 2, b"SEQESC")
            assert_equal(escape["finalityepoch"], 1)
            assert_equal(escape["blocks_since_epoch_change"], 0)
            assert escape["recent_epoch_change"]
            assert not node.getblockheader(original)["posfinal"]
        self.log.info("Escape replaced the lower epoch, restoring quorum")
        assert producer.startposproducer(keys[1:3])["producing"]
        assert observer.startposproducer(keys[3:])["producing"]
        # Bound each certification and finality transition independently.
        # Later-round assembly can vary the total time for a long interval.
        for height in range(4, 165):
            self.wait_final(height, timeout=120)
            if height in (4, 40, 80, 120, 164):
                self.log.info("Final through height %d", height)
        self.stop_node(3)
        self.start_node(7, extra_args=self.args(7))
        assert_equal(cold.getblockcount(), 0)
        cold.addnode(f"127.0.0.1:{p2p_port(4)}", "onetry")
        self.members = [observer, cold]
        self.wait_final(163, timeout=120)
        assert cold.getblockheader(cold.getblockhash(2))["proofheight"] > 2
        self.wait_until(lambda: cold.getposfinality()["peers_synced"], timeout=45)
        peer = cold.getpeerinfo()[0]
        # A single bounded request with its transport header fits in 584 bytes.
        assert peer["bytessent_per_msg"].get("getposhdrs", 0) > 584
        for cmd in ("getposev", "getposconf", "getposfsigs"):
            assert peer["bytessent_per_msg"].get(cmd, 0), cmd
        for cmd in ("headers", "posevsync", "posconfsync", "posfsigsync"):
            assert peer["bytesrecv_per_msg"].get(cmd, 0), cmd
        self.start_node(3, extra_args=self.args(3))
        assert not producer.getposfinality()["peers_synced"]
        for i, j in ((3, 4), (4, 3)):
            self.nodes[i].addnode(f"127.0.0.1:{p2p_port(j)}", "onetry")
        self.members.append(producer)
        self.wait_until(lambda: all(n.getposfinality()["peers_synced"] for n in self.members), timeout=45)
        self.wait_walks()
        self.wait_final(producer.getblockcount()+2, timeout=90)
        assert any(p["bytessent_per_msg"].get("posfinalsig") for p in producer.getpeerinfo())


if __name__ == "__main__":
    EscapeAndSync().main()
