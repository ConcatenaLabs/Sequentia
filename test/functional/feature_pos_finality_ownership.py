#!/usr/bin/env python3
# Distributed under the MIT software license, see COPYING.
"""Historical BLS claims survive activation and the mempool switches rules at its parent."""

from feature_pos_round_cert_forms import make_staker
from test_framework.authproxy import JSONRPCException
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut, CTxOutAsset
from test_framework.pos_finality import FinalityNetwork
from test_framework.script import CScript, OP_TRUE
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error


class Ownership(FinalityNetwork, BitcoinTestFramework):
    def set_test_params(self):
        self.configure(2)

    def args(self, i):
        # Keep the historical output small relative to the producing stake.
        args = [arg.replace(":1:", ":100000000:") if arg.startswith("-staker=") else arg
                for arg in super().args(i)]
        args[args.index("-con_pos_finality_height=2")] = "-con_pos_finality_height=3"
        return args + ["-posstakeauthheight=0", "-posunbonding=10", "-checkblockindex=1"]

    def run_test(self):
        a, b = self.members
        keys = [key for key, _ in self.stakers]
        owner = self.stakers[0][1]
        reg = a.getblsregistration(keys[0])
        genesis = a.getblock(a.getblockhash(0), 2)
        txid, coin = next((tx["txid"], o) for tx in genesis["tx"] for o in tx["vout"]
                          if o["scriptPubKey"]["hex"] == "51" and o.get("value", 0) > 0)

        def claim(prev, index, value, pub):
            script = a.getstakescript(pub, 10, None, reg["blspubkey"], reg["pop"])["script"]
            tx = CTransaction()
            tx.vin = [CTxIn(COutPoint(int(prev, 16), index))]
            tx.vout = [CTxOut(100000000, bytes.fromhex(script)),
                       CTxOut(value-100100000, CScript([OP_TRUE])), CTxOut(100000)]
            for output in tx.vout:
                output.nAsset = CTxOutAsset(bytes([1]) + bytes.fromhex(coin["asset"])[::-1])
            return tx.serialize().hex()

        _, loser = make_staker()
        amount = int(coin["value"] * 100000000)
        b.setnetworkactive(False)
        self.wait_until(lambda: not b.getpeerinfo())
        raw = claim(txid, coin["n"], amount, loser)
        first = a.sendrawtransaction(raw)
        assert_equal(b.sendrawtransaction(raw), first)
        pending = claim(first, 1, amount-100100000, make_staker()[1])
        queued = b.sendrawtransaction(pending)
        assert queued in b.getrawmempool()

        def mine_parent():
            for i, leader in enumerate(keys):
                try:
                    a.generateposblock(leader, keys[:i]+keys[i+1:])
                    return True
                except JSONRPCException:
                    continue
            return False

        self.wait_until(mine_parent, timeout=30)
        parent = a.getblockhash(1)
        assert first in a.getblock(parent)["tx"]
        assert_equal(b.submitblock(a.getblock(parent, 0)), None)
        assert queued in b.getrawmempool()
        # The historical committee still includes both registrations at height 2.
        assert_equal(len(a.getposcommittee()["members"]), len(keys) + 1)
        self.wait_until(mine_parent, timeout=30)
        historical = a.getblockhash(2)
        assert_equal(b.submitblock(a.getblock(historical, 0)), None)
        assert queued not in b.getrawmempool()
        assert_equal(len(a.getposcommittee()["members"]), len(keys))
        b.setnetworkactive(True)
        self.mesh()
        self.produce()
        self.wait_final(4)
        assert_raises_rpc_error(-26, "bad-stake-bls-duplicate", a.sendrawtransaction, pending)
        self.restart_node(2, extra_args=self.args(2))
        self.mesh()
        self.wait_walks()
        self.restart_node(2, extra_args=self.args(2) + ["-reindex"])
        self.wait_until(lambda: b.getblockcount() >= 4, timeout=40)
        assert_equal(b.getblockhash(2), historical)
        self.mesh()
        self.wait_walks()
        for node in self.members:
            info = node.getstakerinfo(True)
            assert info[owner]["blspubkey"] == reg["blspubkey"]
            assert info[loser]["blspubkey"] == ""
            assert node.getblockheader(node.getblockhash(4))["posfinal"]

        b.setnetworkactive(False)
        ancestor = b.getblockhash(3)
        b.invalidateblock(ancestor)
        assert_equal(b.getblockcount(), 2)
        b.reconsiderblock(ancestor)
        self.wait_until(lambda: b.getblockcount() >= 4)
        assert b.getblockheader(b.getblockhash(4))["posfinal"]


if __name__ == "__main__":
    Ownership().main()
