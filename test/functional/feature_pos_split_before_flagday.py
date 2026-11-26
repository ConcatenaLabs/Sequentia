#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""A split payout record made before the split mode's flag day stays inert for good.

On a chain where the split mode activates after -posstakeauthheight, a record in the
split format created in between is exempt from the statement and from the rule that a
record must be explicit, because a node without the mode sees an ordinary output. That
is safe only if such a record can never start to count. Recognition is keyed on the
height that created the record, so it cannot:

  * a blinded split record with no statement, made between the two heights, is mined
    and appears in no registry;
  * it stays out across the flag day, a restart and a reindex;
  * from the flag day the same record is refused without a statement, and refused
    blinded even with one, in the mempool and in a certified block.
"""

from io import BytesIO
import hashlib
import os
import shutil
import struct
import time

from test_framework.address import byte_to_base58
from test_framework.authproxy import JSONRPCException
from test_framework.key import ECKey, sign_schnorr
from test_framework.messages import COIN, COutPoint, CTransaction, CTxIn, CTxOut, CTxOutNonce
from test_framework.pos_forge import forged_block, restore
from test_framework.script import CScript, OP_RETURN
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_raises_rpc_error, pos_sign_after_share_lock

AUTH_HEIGHT = 5
SPLIT_HEIGHT = 16
UNBONDING = 5
NOTICE = 4
FEE = 100_000
RECORD_VALUE = 100_000
OP_TRUE = CScript([0x51])
COMMITTEE_STAKE = 1000 * COIN


class Key:
    def __init__(self):
        self.k = ECKey()
        self.k.generate(compressed=True)
        self.wif = byte_to_base58(self.k.get_bytes() + b'\x01', 239)
        self.pub = self.k.get_pubkey().get_bytes().hex()


class PosSplitBeforeFlagDayTest(BitcoinTestFramework):
    def set_test_params(self):
        self.num_nodes = 1
        self.setup_clean_chain = True
        self.stakers = [Key() for _ in range(4)]
        self.common = [
            "-con_pos=1", "-poshardeningheight=0", "-posvrf=1", "-posbls=1", "-pospubliccommittee=1",
            "-poscommitteesize=4", "-posslotinterval=1", "-con_max_block_sig_size=8000",
            "-posunbonding=%d" % UNBONDING, "-pospayoutnotice=%d" % NOTICE, "-signblockscript=51",
            "-con_blocksubsidy=0", "-initialfreecoins=1000000000000", "-con_connect_genesis_outputs=1",
            "-anyonecanspendaremine=1", "-validatepegin=0", "-acceptnonstdtxn=1", "-persistmempool=0", "-par=1",
            "-blindedaddresses=0", "-posstakeauthheight=%d" % AUTH_HEIGHT, "-con_splitpayoutheight=%d" % SPLIT_HEIGHT,
        ]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self):
        self.add_nodes(1, [list(self.common)])
        self.start_node(0, extra_args=self.common + ["-staker=%s:%d" % (s.pub, COMMITTEE_STAKE) for s in self.stakers])
        self.specs = ["-staker=%s:%d%s" % (s.pub, COMMITTEE_STAKE, self.nodes[0].getblsregistration(s.wif)["spec"])
                      for s in self.stakers]
        self.stop_node(0)
        shutil.rmtree(os.path.join(self.nodes[0].datadir, self.chain))
        self.start_node(0, extra_args=self.common + self.specs)

    def produce(self):
        node = self.nodes[0]
        wifs = [s.wif for s in self.stakers]
        last = None
        for _ in range(90):
            for leader in wifs:
                try:
                    h = pos_sign_after_share_lock(node.generateposblock, leader, [w for w in wifs if w != leader])["hash"]
                    self.last_leader = leader
                    return h
                except JSONRPCException as e:
                    last = e.error
            time.sleep(0.5)
        raise AssertionError("could not produce: %s" % last)

    def build(self, outputs):
        txid, n, value = self.coins.pop()
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(COutPoint(int(txid, 16), n))]
        rest = value - sum(v for v, _ in outputs) - FEE
        tx.vout = [CTxOut(v, s) for v, s in outputs] + [CTxOut(rest, OP_TRUE), CTxOut(FEE)]
        return tx, (txid, n, value)

    def blind(self, tx, coin):
        node = self.nodes[0]
        blinding = bytes.fromhex(Key().pub)
        change = len(tx.vout) - 2
        for i in (0, change):
            tx.vout[i].nNonce = CTxOutNonce()
            tx.vout[i].nNonce.vchCommitment = blinding
        asset = node.getsidechaininfo()["pegged_asset"]
        from decimal import Decimal
        raw = node.rawblindrawtransaction(tx.serialize().hex(), ["00" * 32], [Decimal(coin[2]) / COIN], [asset], ["00" * 32])
        out = CTransaction()
        out.deserialize(BytesIO(bytes.fromhex(raw)))
        return out

    def statement(self, key, record, coin, expiry):
        tag = hashlib.sha256(b"Sequentia/stake-record-auth/v1").digest()
        msg = (bytes.fromhex(self.genesis)[::-1] + hashlib.sha256(bytes(record)).digest() +
               bytes.fromhex(coin[0])[::-1] + struct.pack("<I", coin[1]) + struct.pack("<I", expiry))
        h = hashlib.sha256(tag + tag + msg).digest()
        return CScript([OP_RETURN, b"SEQREC", 0, expiry, sign_schnorr(key.k.get_bytes(), h)])

    def refused(self, tx, reason):
        node = self.nodes[0]
        assert_raises_rpc_error(-26, reason, node.sendrawtransaction, tx.serialize().hex())
        base = self.produce()
        forged = forged_block(node, base, [tx.serialize().hex()], self.last_leader, [s.wif for s in self.stakers])
        assert_equal(node.submitblock(forged["hex"]), reason)
        restore(node, base, self.wait_until)

    def payouts(self):
        return self.nodes[0].getpayoutinfo()

    def run_test(self):
        node = self.nodes[0]
        self.genesis = node.getblockhash(0)
        self.produce()
        genesis = node.getblock(self.genesis, 2)
        first = next((tx["txid"], o["n"], int(o["value"] * COIN)) for tx in genesis["tx"] for o in tx["vout"]
                     if o["scriptPubKey"]["hex"] == "51" and o.get("value", 0) > 0)
        self.coins = [first]
        fan, _ = self.build([(100 * COIN, OP_TRUE)] * 12)
        fan_id = node.sendrawtransaction(fan.serialize().hex())
        self.produce()
        self.coins = [(fan_id, i, 100 * COIN) for i in range(12)]

        victim = Key()
        while node.getblockcount() < AUTH_HEIGHT:
            self.produce()

        self.log.info("Between the two heights: a blinded split record with no statement is mined, and counts for nothing")
        activation = SPLIT_HEIGHT + NOTICE + 20
        record = bytes.fromhex(node.getpayoutscript(victim.pub, activation, "split", None, 500)["script"])
        tx, coin = self.build([(RECORD_VALUE, record)])
        blinded = self.blind(tx, coin)
        txid = node.sendrawtransaction(blinded.serialize().hex())
        h = self.produce()
        assert txid in node.getblock(h)["tx"]
        assert node.getblockcount() < SPLIT_HEIGHT
        assert victim.pub not in self.payouts()

        self.log.info("It stays out across the flag day")
        while node.getblockcount() < SPLIT_HEIGHT + 1:
            self.produce()
            assert victim.pub not in self.payouts()

        self.log.info("From the flag day the same record is refused without a statement")
        later = bytes.fromhex(node.getpayoutscript(victim.pub, activation + 1, "split", None, 500)["script"])
        tx, _ = self.build([(RECORD_VALUE, later)])
        self.refused(tx, "bad-record-auth")

        self.log.info("From the flag day a true statement cannot make it blinded")
        coin = self.coins.pop()
        self.coins.append(coin)
        statement = self.statement(victim, later, coin, node.getblockcount() + 30)
        tx, coin = self.build([(RECORD_VALUE, later), (0, statement)])
        self.refused(self.blind(tx, coin), "bad-record-blinded")

        self.log.info("Restart and reindex do not bring the old record in")
        for extra in ([], ["-reindex"]):
            tip = node.getbestblockhash()
            self.restart_node(0, extra_args=self.common + self.specs + extra)
            node = self.nodes[0]
            self.wait_until(lambda: node.getbestblockhash() == tip, timeout=60)
            assert victim.pub not in self.payouts()


if __name__ == '__main__':
    PosSplitBeforeFlagDayTest().main()
