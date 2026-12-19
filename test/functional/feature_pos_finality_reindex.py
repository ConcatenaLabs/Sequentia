#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""Resync after a signer rebuilds its block index and its first outbound peer stalls."""

from feature_pos_finality_conflict_revote import Witness
from feature_pos_round_messages import raw_message
from test_framework.p2p import MESSAGEMAP
from test_framework.pos_finality import FinalityNetwork
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, p2p_port


class Restart(FinalityNetwork, BitcoinTestFramework):
    def set_test_params(self):
        self.configure(2)

    def run_test(self):
        self.produce()
        self.wait_final(2)
        signer, other = self.members
        self.wait_until(lambda: any(p["bytessent_per_msg"].get("posfinalsig") for p in signer.getpeerinfo()))
        held = signer.getblockhash(2)
        self.stop_node(1)
        self.start_node(1, extra_args=self.args(1) + ["-reindex"])
        self.wait_until(lambda: signer.getblockcount() >= 2, timeout=40)
        assert_equal(signer.getblockhash(2), held)
        assert not signer.getposfinality()["peers_synced"]
        for cmd in b"getposev getposhdrs posrndcert posfinalsig posfinproof getposround posround poscert headers block cmpctblock".split():
            MESSAGEMAP[cmd] = raw_message(cmd)
        silent = signer.add_outbound_p2p_connection(Witness(), p2p_idx=0)
        self.wait_until(lambda: bool(silent.events[b"getposev"]))
        silent.wait_for_disconnect(timeout=25)
        assert not signer.getposfinality()["peers_synced"]
        signer.addnode(f"127.0.0.1:{p2p_port(2)}", "onetry")
        other.addnode(f"127.0.0.1:{p2p_port(1)}", "onetry")
        self.wait_walks()
        assert signer.startposproducer([k for k, _ in self.stakers[::2]])["producing"]
        self.wait_final(signer.getblockcount()+1)


if __name__ == "__main__":
    Restart().main()
