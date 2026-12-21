#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Split payouts, second generation: rounds paid a bucket at a time.

The first generation paid every delegator of a pot in one transaction, so a
pool's size was bounded by what a block holds (audit A11). From
-posrecordsv2height the pots of one epoch become a ROUND, shared among everyone
who stood behind the pool when the epoch began, in buckets of about 32
delegators; any claim pays one bucket of each round it touches, and the round's
bitmap records which are paid.

What this asserts, with 40 delegators (two buckets):
 - a claim for one delegator makes the round and pays exactly its bucket, each
   member its floor-division share of 99% of the round;
 - a second claim pays the other bucket and closes the round, its remainder
   going back into a pot; every eligible delegator is paid once, exactly;
 - a delegator who joined during the epoch gets nothing from its round;
 - a hand-built spend of a round that pays the wrong amounts is refused;
 - in a pool of two (weights 100 and 50, one bucket) the claim that makes a
   round also closes it: when the shares divide the pot exactly, the fee and
   margin take everything the round leaves and no pot output remains; when the
   division leaves a crumb the round must re-pot, the pot output keeps exactly
   the dust threshold, out of the margin: one atom less is refused as dust.
   Both claims relay under the default policy;
 - rounds are a pure function of the UTXO set: they survive a restart.
"""

from decimal import Decimal

from test_framework.address import byte_to_base58
from test_framework.key import ECKey
from test_framework.messages import COutPoint, CTransaction, CTxIn, CTxOut, tx_from_hex
from test_framework.script import CScript, hash160
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, assert_greater_than, assert_raises_rpc_error

UNBONDING = 5
NOTICE = 10
EPOCH = 20
COIN = 100_000_000
DELEGATORS = 40
LEND = 10                      # SEQ each delegator lends
OWN = 100                      # the pool's own config stake, SEQ
PAIR_OWN = 100                 # the pool of two: its own config stake, SEQ
PAIR_LEND = 50                 # and its one delegator's, SEQ
WITHHOLD = 99                  # POS_SPLIT_WITHHOLD_RATIO


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    return byte_to_base58(k.get_bytes() + b'\x01', 239), k.get_pubkey().get_bytes().hex()


def p2wpkh_hex(pubkey_hex):
    return "0014" + hash160(bytes.fromhex(pubkey_hex)).hex()


def parse_round(spk_hex):
    """(signer, epoch, weight, distributable, buckets, paid bitmap) of a round
    script, or None. Data: epoch(4) weight(8) signer weight(8)
    distributable(8) buckets(2) salt(32) bitmap."""
    b = bytes.fromhex(spk_hex)
    if not b.startswith(b"\x06SEQRND\x75\x21"):
        return None
    signer = b[9:42].hex()
    at = 43
    n = b[at]
    at += 1
    if n == 0x4c:
        n = b[at]
        at += 1
    data = b[at:at + n]
    epoch = int.from_bytes(data[0:4], 'little')
    weight = int.from_bytes(data[4:12], 'little')
    dist = int.from_bytes(data[20:28], 'little')
    buckets = int.from_bytes(data[28:30], 'little')
    paid = data[62:]
    return signer, epoch, weight, dist, buckets, paid


class PosSplitRoundsTest(BitcoinTestFramework):
    def set_test_params(self):
        # Node 1 runs the default relay policy: every claim must reach it. The
        # setup's funding transaction spends a bare OP_TRUE coin, which only
        # node 0 relays.
        self.num_nodes = 2
        self.setup_clean_chain = True
        self.a_wif, self.a_pub = make_staker()
        self.b_wif, self.b_pub = make_staker()
        self.extra_args = [[
            "-con_pos=1",
            "-poshardeningheight=0",   # the split record is funded from an OP_TRUE coin
            "-posvrf=1", "-posunbonding=%d" % UNBONDING, "-posslotinterval=1",
            "-pospayoutnotice=%d" % NOTICE, "-possplitepoch=%d" % EPOCH,
            "-signblockscript=51", "-initialfreecoins=1000000000000", "-anyonecanspendaremine=1",
            "-con_blocksubsidy=0", "-con_connect_genesis_outputs=1",
            "-staker=%s:%d" % (self.a_pub, OWN * COIN), "-staker=%s:%d" % (self.b_pub, PAIR_OWN * COIN),
            "-validatepegin=0", "-txindex=1",
        ]]
        self.extra_args = [self.extra_args[0] + ["-acceptnonstdtxn=1"], self.extra_args[0]]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def mine(self, n=1):
        for _ in range(n):
            self.nodes[0].generateposblock(self.a_wif)

    def find_free_coin(self, node):
        genesis = node.getblock(node.getblockhash(0), 2)
        for tx in genesis['tx']:
            for vout in tx['vout']:
                if vout['scriptPubKey']['hex'] == '51' and vout.get('value', 0) > 0:
                    if node.gettxout(tx['txid'], vout['n']):
                        return tx['txid'], vout['n'], int(vout['value'] * COIN)
        raise AssertionError("no unspent OP_TRUE genesis output")

    def relayed(self, txid):
        """A claim is standard: it reaches the node with the default policy."""
        self.wait_until(lambda: txid in self.nodes[1].getrawmempool(), timeout=30)

    def paid_in(self, txid):
        """atoms paid to each P2WPKH script, and round / pot outputs, of a claim."""
        tx = self.nodes[0].getrawtransaction(txid, True)
        paid, rounds, pots = {}, [], 0
        for n, v in enumerate(tx["vout"]):
            spk = v["scriptPubKey"]["hex"]
            atoms = int(round(Decimal(str(v.get("value", 0))) * COIN)) if v.get("value") else 0
            r = parse_round(spk)
            if r:
                rounds.append((n, atoms, r))
            elif spk.startswith("06" + b"SEQPOT".hex()):
                pots += atoms
            else:
                paid[spk] = paid.get(spk, 0) + atoms
        return paid, rounds, pots

    def spend_free(self, outputs, fee):
        """Send a transaction spending the setup's OP_TRUE change into
        `outputs`, a new OP_TRUE change and a fee of exactly `fee` atoms."""
        txid, n, value = self.free
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(COutPoint(int(txid, 16), n))]
        change = value - sum(o.nValue.getAmount() for o in outputs) - fee
        tx.vout = outputs + [CTxOut(change, CScript([0x51])), CTxOut(fee)]
        sent = self.nodes[0].sendrawtransaction(tx.serialize().hex(), 0)
        self.free = (sent, len(outputs), change)
        return sent

    def assert_pot_at_dust_floor(self, txid):
        """The claim's pot output holds exactly its dust threshold: the claim
        relayed under the default policy, and the same claim with one atom of
        the pot output moved to the fee is refused there as dust."""
        tx = tx_from_hex(self.nodes[0].getrawtransaction(txid))
        pot_spk = "06" + b"SEQPOT".hex()
        pot = [n for n, o in enumerate(tx.vout) if o.scriptPubKey.hex().startswith(pot_spk)]
        fee = [n for n, o in enumerate(tx.vout) if o.is_fee()]
        assert_equal((len(pot), len(fee)), (1, 1))
        tx.vout[pot[0]].nValue.setToAmount(tx.vout[pot[0]].nValue.getAmount() - 1)
        tx.vout[fee[0]].nValue.setToAmount(tx.vout[fee[0]].nValue.getAmount() + 1)
        result = self.nodes[1].testmempoolaccept([tx.serialize().hex()])[0]
        assert_equal(result["allowed"], False)
        assert_equal(result["reject-reason"], "dust")

    def pair_claim(self, pot, pot_at_dust_floor=False):
        """A round of the pool of two holding one pot of exactly `pot` atoms:
        the pot is the only fee of the pool's own block at the start of a fresh
        epoch. Once it matures, claim it for the delegator; the claim makes the
        round and, with its only bucket, closes it. With `pot_at_dust_floor`,
        the claim must leave a pot output of exactly the dust threshold."""
        n0 = self.nodes[0]
        w0 = n0.get_wallet_rpc(self.default_wallet_name)
        while (n0.getblockcount() + 1) % EPOCH != 0:
            self.mine(1)
        txid = self.spend_free([], pot)
        assert_equal(n0.getrawmempool(), [txid])
        n0.generateposblock(self.b_wif)
        self.mine(100)  # coinbase maturity

        claim = w0.claimpoolrewards(self.b_pub, self.pair)
        self.relayed(claim["txid"])
        assert_equal(claim["rounds"], 1)
        paid, rounds, repotted = self.paid_in(claim["txid"])
        assert_equal(rounds, [])
        dist = pot - pot // 100
        weight = PAIR_OWN + PAIR_LEND
        shares = {p2wpkh_hex(self.b_pub): dist * PAIR_OWN // weight, p2wpkh_hex(self.pair): dist * PAIR_LEND // weight}
        for spk, atoms in shares.items():
            assert_equal(paid[spk], atoms)
        delivered = sum(shares.values())
        assert_equal(int(Decimal(str(claim["distributed"][self.asset])) * COIN), delivered)
        withheld = int(Decimal(str(claim["fee"])) * COIN) + int(Decimal(str(claim["margin"])) * COIN)
        assert_equal(withheld + repotted, pot - delivered)
        assert_greater_than(delivered + 1, withheld * WITHHOLD)
        if repotted:
            assert_equal(claim["repotted"], {self.asset: Decimal(repotted) / COIN})
        else:
            assert_equal(claim["repotted"], {})
        if pot_at_dust_floor:
            assert_greater_than(repotted, 0)
            self.assert_pot_at_dust_floor(claim["txid"])
        self.mine(1)
        assert_equal(n0.getrawtransaction(claim["txid"], True)["confirmations"], 1)
        return pot - delivered, delivered, repotted

    def run_test(self):
        n0 = self.nodes[0]
        w0 = n0.get_wallet_rpc(self.default_wallet_name)
        self.mine(1)

        self.log.info("A split pool with %d delegators", DELEGATORS)
        activation = n0.getblockcount() + NOTICE + 5
        rec = n0.getpayoutscript(self.a_pub, activation, "split", None, 0)
        w0_spk = bytes.fromhex(w0.getaddressinfo(w0.getnewaddress())["scriptPubKey"])
        txid, voutn, in_amount = self.find_free_coin(n0)
        fund = CTransaction()
        fund.nVersion = 2
        fund.vin = [CTxIn(COutPoint(int(txid, 16), voutn))]
        fee = 100_000
        endowment = 5000 * COIN
        fund.vout = [
            CTxOut(1_000_000, bytes.fromhex(rec["script"])),
            CTxOut(endowment, w0_spk),
            CTxOut(in_amount - 1_000_000 - endowment - fee, CScript([0x51])),
            CTxOut(0, bytes.fromhex(n0.getrecordauthorization(self.a_wif, rec["script"], txid, voutn, 0)["script"])),
            CTxOut(fee),
        ]
        fund_txid = n0.sendrawtransaction(fund.serialize().hex())
        self.free = (fund_txid, 2, fund.vout[2].nValue.getAmount())
        self.mine(1)
        controllers = []
        for i in range(DELEGATORS):
            controllers.append(w0.delegatestake(self.a_pub, LEND)["controller"])
            if i % 10 == 9:
                self.mine(1)
        self.mine(1)
        assert_equal(len(set(controllers)), DELEGATORS)
        assert_equal(n0.getstakerinfo()[self.a_pub], (OWN + DELEGATORS * LEND) * COIN)

        self.log.info("Fee blocks inside one epoch fill its pots")
        while n0.getblockcount() < activation:
            self.mine(1)
        # Start of a fresh epoch, then a few fee-paying blocks inside it.
        while (n0.getblockcount() + 1) % EPOCH != 0:
            self.mine(1)
        self.mine(1)
        epoch = n0.getblockcount() // EPOCH
        n0.createwallet("late")
        wl = n0.get_wallet_rpc("late")
        w0.settxfee(Decimal("1"))
        w0.sendtoaddress(address=wl.getnewaddress(), amount=100, fee_asset_label="bitcoin")
        self.mine(1)
        self.log.info("A delegator who joins during the epoch")
        late = wl.delegatestake(self.a_pub, LEND)["controller"]
        self.mine(1)
        for _ in range(3):
            w0.sendtoaddress(address=w0.getnewaddress(), amount=1, fee_asset_label="bitcoin")
            self.mine(1)
        assert_equal(n0.getblockcount() // EPOCH, epoch)
        w0.settxfee(0)
        self.mine(100)  # coinbase maturity

        self.log.info("A claim for one delegator makes the round and pays its bucket")
        first = controllers[0]
        claim1 = w0.claimpoolrewards(self.a_pub, first)
        self.relayed(claim1["txid"])
        assert_equal(claim1["rounds"], 1)
        paid1, rounds1, _ = self.paid_in(claim1["txid"])
        assert_equal(len(rounds1), 1)
        _, round_atoms, (signer, r_epoch, weight, dist, buckets, bitmap) = rounds1[0]
        assert_equal(signer, self.a_pub)
        assert_equal(r_epoch, epoch)
        assert_equal(buckets, 2)
        assert_equal(weight, (OWN + DELEGATORS * LEND) * COIN)
        assert_equal(bin(bitmap[0]).count("1"), 1)
        share = {}
        for k, w in [(self.a_pub, OWN)] + [(c, LEND) for c in controllers]:
            share[p2wpkh_hex(k)] = (dist - dist // 100) * w * COIN // weight
        assert p2wpkh_hex(first) in paid1
        for spk, atoms in paid1.items():
            if spk in share:
                assert_equal(atoms, share[spk])
        assert p2wpkh_hex(late) not in paid1
        self.mine(1)

        self.log.info("Its bucket is paid: a second claim for the same delegator finds nothing")
        assert_raises_rpc_error(-4, "nothing to pay", w0.claimpoolrewards, self.a_pub, first)

        self.log.info("A claim for a delegator in the other bucket closes the round")
        other = next(c for c in controllers if p2wpkh_hex(c) not in paid1)
        claim2 = w0.claimpoolrewards(self.a_pub, other)
        self.relayed(claim2["txid"])
        paid2, rounds2, repotted = self.paid_in(claim2["txid"])
        assert_equal(rounds2, [])
        assert_greater_than(repotted, 0)
        self.mine(1)
        everyone = dict(paid1)
        for spk, atoms in paid2.items():
            if spk in share:
                assert spk not in paid1, "a delegator was paid twice"
            everyone[spk] = everyone.get(spk, 0) + atoms
        for spk, atoms in share.items():
            assert_equal(everyone.get(spk, 0), atoms)
        assert p2wpkh_hex(late) not in everyone, "the latecomer was paid from the epoch it joined in"

        self.log.info("A spend of a round paying the wrong amounts is refused")
        w0.settxfee(Decimal("1"))
        for _ in range(2):
            w0.sendtoaddress(address=w0.getnewaddress(), amount=1, fee_asset_label="bitcoin")
            self.mine(1)
        w0.settxfee(0)
        self.mine(100)
        claim3 = w0.claimpoolrewards(self.a_pub, first)
        self.relayed(claim3["txid"])
        self.mine(1)
        _, rounds3, _ = self.paid_in(claim3["txid"])
        n, atoms, _ = rounds3[0]
        steal = CTransaction()
        steal.nVersion = 2
        steal.vin = [CTxIn(COutPoint(int(claim3["txid"], 16), n))]
        steal.vout = [CTxOut(atoms - 500, bytes.fromhex(p2wpkh_hex(other))), CTxOut(500)]
        assert_raises_rpc_error(-26, "bad-pot-claim", n0.sendrawtransaction, steal.serialize().hex())

        self.log.info("A pool of two: weights 100 and 50, so a round has one bucket")
        self.asset = n0.dumpassetlabels()["bitcoin"]
        activation = n0.getblockcount() + NOTICE + 5
        rec = n0.getpayoutscript(self.b_pub, activation, "split", None, 0)
        auth = n0.getrecordauthorization(self.b_wif, rec["script"], self.free[0], self.free[1], 0)["script"]
        self.spend_free([CTxOut(1_000_000, bytes.fromhex(rec["script"])), CTxOut(0, bytes.fromhex(auth))], 100_000)
        n0.createwallet("pair")
        wp = n0.get_wallet_rpc("pair")
        w0.sendtoaddress(address=wp.getnewaddress(), amount=PAIR_LEND + 10, fee_asset_label="bitcoin")
        self.mine(1)
        self.pair = wp.delegatestake(self.b_pub, PAIR_LEND)["controller"]
        self.mine(1)
        assert_equal(n0.getstakerinfo()[self.b_pub], (PAIR_OWN + PAIR_LEND) * COIN)
        assert_equal(n0.getpayoutinfo(self.b_pub)[self.b_pub][0]["mode"], "split")
        while n0.getblockcount() < activation:
            self.mine(1)

        self.log.info("Shares that divide the pot exactly: the claim takes all the round leaves")
        # 99% of 51,403,542 is 50,889,507, a multiple of 3: the round leaves
        # 514,035 atoms, exactly 1/99 of what it pays, and keeps none of it.
        left, delivered, repotted = self.pair_claim(51_403_542)
        assert_equal(left, 514_035)
        assert_equal(left, delivered // WITHHOLD)
        assert_equal(repotted, 0)

        self.log.info("A crumb the round must re-pot: the pot output keeps the dust threshold")
        # 99% of 65,200,001 is 64,548,001: the shares leave one atom over the
        # 1/99 the round may give up, and the round must re-pot that atom. The
        # pot output holds exactly the dust threshold (above the one atom the
        # rule needs, far below the 652,001 the round leaves); one atom of it
        # moved to the fee would still meet every claim rule, and is refused
        # only as dust.
        left, delivered, repotted = self.pair_claim(65_200_001, pot_at_dust_floor=True)
        assert_equal(left, 652_001)
        assert_equal(left - delivered // WITHHOLD, 1)
        assert_greater_than(repotted, 1)
        assert_greater_than(left, repotted)

        self.log.info("Rounds are a pure function of the UTXO set: they survive a restart")
        before = n0.listpools(self.a_pub, 0, False, True)
        self.restart_node(0)
        n0 = self.nodes[0]
        assert_equal(n0.listpools(self.a_pub, 0, False, True), before)


if __name__ == '__main__':
    PosSplitRoundsTest().main()
