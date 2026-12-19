#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""An activated committee replaces a finalized two-block suffix after a Bitcoin reorg."""

from feature_pos_finality_conflict_revote import Witness, le, wire
from feature_pos_round_messages import raw_message
from test_framework.p2p import MESSAGEMAP
from test_framework.pos_finality import FinalityNetwork
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal


class Replacement(FinalityNetwork, BitcoinTestFramework):
    def set_test_params(self):
        self.configure(4)
        self.stakers = self.stakers[:4]

    def args(self, i):
        return super().args(i) + ["-posblockspacing=6", "-posrevotewait=15", "-checkblockindex=1", "-debug=validation"]

    def run_test(self):
        self.produce()
        self.wait_until(lambda: all(n.getblockcount() >= 4 for n in self.members))
        self.advance(1)
        orphan = self.parent.getbestblockhash()
        for h in range(2, 7):
            self.wait_final(h)
        first = self.members[0]
        base = first.getblockhash(4)
        old = {h: first.getblockhash(h) for h in (5, 6)}
        for block in old.values():
            assert_equal(first.getblockheader(block)["anchorhash"], orphan)
        self.log.info("Replacing the Bitcoin anchor of finalized heights 5 and 6")
        for name in (b"headers block cmpctblock posproposal poscmpctprop getposprop poscert getposcert "
                     b"posprevote posprecommit posnominate getposround posround getposmsgs posrndcert "
                     b"posconfprf posrevnom posrevprev posrevprec posrevpolka posfinalsig posfinproof "
                     b"posevidence poshdrpair getposhdrs").split():
            MESSAGEMAP[name] = raw_message(name)
        witness = first.add_p2p_connection(Witness(), dstaddr="127.0.0.1")
        self.parent.invalidateblock(orphan)
        self.advance(4)
        self.wait_until(lambda: all(n.getbestblockhash() == base for n in self.members), timeout=20)
        for node in self.members:
            for block in old.values():
                status = node.getblockheader(block)
                assert_equal(status["anchorstatus"], "replaced")
                assert not status["posfinal"]
        self.log.info("All members rolled back to height 4")
        # Wait for DUAL at height 5, with the replaced block in its citations.
        prefix = bytes([2]) + le(5) + wire(base) + le(0)
        self.wait_until(lambda: any(raw.startswith(prefix) and wire(old[5]) in raw
                                    for _, raw in witness.events[b"posconfprf"]), timeout=90)
        self.wait_until(lambda: all(any(p["bytessent_per_msg"].get("posconfprf")
                                        for p in node.getpeerinfo()) for node in self.members))
        first.disconnect_p2ps()
        self.log.info("Restarting one validator with the replacement conflict open")
        self.restart_node(1, extra_args=self.args(1))
        self.mesh()
        self.wait_walks()
        assert first.getposfinality()["peers_synced"]
        assert_equal(first.getbestblockhash(), base)
        self.log.info("Restarting the committee before the revote")
        for i in range(1, len(self.members)+1):
            self.stop_node(i)
        for i in range(1, len(self.members)+1):
            self.start_node(i, extra_args=self.args(i))
        self.mesh()
        self.wait_walks()
        for node in self.members:
            assert node.getposfinality()["peers_synced"]
            assert_equal(node.getbestblockhash(), base)
        self.produce()
        for height in old:
            # Allow for later ordinary rounds and the conflict revote,
            # while keeping the deadline below the escape threshold.
            self.wait_final(height, timeout=180)
            for node in self.members:
                block = node.getblockhash(height)
                assert block != old[height]
                status = node.getblockheader(block)
                assert_equal(status["finalityepoch"], 0)
                assert_equal(status["anchorstatus"], "standing")
                assert status["posfinal"]
                assert not status["finalityconflict"]
            self.log.info("Finalized replacement at height %d without an escape", height)


if __name__ == "__main__":
    Replacement().main()
