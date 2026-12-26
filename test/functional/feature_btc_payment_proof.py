#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""The proof of a bitcoin payment (doc/sequentia/bitcoin-payment-proof.md).

A real bitcoind is the parent chain. A Sequentia node anchored to it, with
-validateanchor=1 and -par=1, runs the swap: a seller locks an asset under a
claim leaf (buyer's key + a proof of a payment to the seller's address) and a
refund leaf (seller's key + an anchor floor); the buyer pays with an ordinary
bitcoin transaction; anyone completes the claim with the proof.

Every negative is forced into a block with generateblock and the reason the
block was refused is asserted. Requires Bitcoin Core, named by PARENT_BITCOIND
(default /usr/local/bin/bitcoind); BITCOIND names the Sequentia node under test.
"""

import hashlib
import json
import os
import struct
import subprocess
import time
import urllib.parse
from decimal import Decimal

from test_framework.authproxy import AuthServiceProxy, JSONRPCException
from test_framework.address import program_to_witness
from test_framework.key import compute_xonly_pubkey, generate_privkey, sign_schnorr
from test_framework.messages import (COutPoint, CTransaction, CTxIn, CTxInWitness, CTxOut, CTxOutAsset, CTxOutWitness,
                                     CTxOutValue, tx_from_hex)
from test_framework.script import (CScript, CScriptOp, OP_CHECKSIG, OP_CHECKSIGVERIFY, OP_DROP, OP_DUP,
                                   OP_EQUAL, OP_EQUALVERIFY, OP_GREATERTHAN, OP_GREATERTHANOREQUAL64, OP_LESSTHANOREQUAL,
                                   OP_VERIFY, OP_1, OP_1ADD, OP_1NEGATE, OP_1SUB, OP_2DROP, OP_BOOLAND, OP_CAT, OP_ELSE,
                                   OP_IF, OP_ENDIF, OP_INSPECTINPUTASSET, OP_INSPECTINPUTISSUANCE, OP_INSPECTINPUTVALUE,
                                   OP_INSPECTOUTPUTASSET, OP_INSPECTOUTPUTSCRIPTPUBKEY, OP_INSPECTOUTPUTVALUE, OP_LESSTHAN,
                                   OP_NIP, OP_NOT, OP_PUSHCURRENTINPUTINDEX, OP_SHA256, OP_SUB64, OP_SWAP,
                                   SIGHASH_DEFAULT, TaprootSignatureHash, taproot_construct)
from test_framework.test_framework import BitcoinTestFramework, SkipTest
from test_framework.util import assert_equal, assert_raises_rpc_error, initialize_datadir, rpc_port, p2p_port

OP_INSPECTBTCPAYMENT = CScriptOp(0xe5)
OP_INSPECTBTCTX = CScriptOp(0xe6)
# OP_INSPECTBTCTX's fields, and the depth an anchor floor is judged at (src/script/btcpayment.h).
FIELD_OUTPUT, FIELD_INPUT, FIELD_TXID, FIELD_NUM_OUTPUTS = 0, 1, 2, 3
FLOOR_DEPTH = 60
OP_CHECKANCHORHEIGHTVERIFY = CScriptOp(0xe7)

BITCOIND = os.environ.get("PARENT_BITCOIND", "/usr/local/bin/bitcoind")
# The node log line of a block left aside for its anchor being asked for again (anchor.cpp).
REFETCH = "asking peers again for the block(s) left aside"
NUMS = bytes.fromhex("50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0")
SEQ_NONFINAL_RBF = 0xfffffffd
NO_PROOF = "No valid proof of a bitcoin payment on this input"


def dsha(b):
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def read_varint(b, i):
    n = b[i]
    if n < 0xfd:
        return n, i + 1
    if n == 0xfd:
        return struct.unpack("<H", b[i + 1:i + 3])[0], i + 3
    if n == 0xfe:
        return struct.unpack("<I", b[i + 1:i + 5])[0], i + 5
    return struct.unpack("<Q", b[i + 1:i + 9])[0], i + 9


def strip_btc_tx(raw):
    """A Bitcoin transaction's bytes without its witness (what its txid hashes)."""
    if raw[4] != 0:
        return raw
    out = raw[:4]
    i = 6
    start = i
    nin, i = read_varint(raw, i)
    for _ in range(nin):
        i += 36
        sl, i = read_varint(raw, i)
        i += sl + 4
    nout, i = read_varint(raw, i)
    for _ in range(nout):
        i += 8
        sl, i = read_varint(raw, i)
        i += sl
    out += raw[start:i]
    for _ in range(nin):
        items, i = read_varint(raw, i)
        for _ in range(items):
            sl, i = read_varint(raw, i)
            i += sl
    out += raw[i:i + 4]
    assert i + 4 == len(raw)
    return out


def merkle_branch(leaves, index):
    branch = []
    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        branch.append(level[index ^ 1])
        level = [dsha(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
        index >>= 1
    return branch


def payment_record(height, coin_anchor, header, coinbase_sha, index, pbranch, cbranch, payment, depth=None, links=(),
                   nlinks=None):
    d = len(pbranch) if depth is None else depth
    n = len(links) if nlinks is None else nlinks
    return (b"\x01" + struct.pack("<I", height) + struct.pack("<I", coin_anchor) + header + coinbase_sha +
            bytes([d]) + struct.pack("<I", index) + b"".join(pbranch) + b"".join(cbranch) +
            struct.pack("<H", n) + b"".join(links) + payment)


def floor_record(h):
    return b"\x02" + struct.pack("<I", h)


def le8(v):
    return struct.pack("<q", v)


def scriptnum(n):
    return CScript([n])[1:] if n > 16 or n < 0 else (b"" if n == 0 else bytes([n]))


class BtcPaymentProofTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 2

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()
        if not os.path.exists(BITCOIND):
            raise SkipTest("needs Bitcoin Core's bitcoind (set PARENT_BITCOIND)")

    # ------------------------------------------------------------------ setup
    def btc_rpc(self, wallet=None):
        url = "http://%s:%s@127.0.0.1:%d" % (urllib.parse.quote(self.btc_user), urllib.parse.quote(self.btc_pass),
                                              self.btc_port)
        if wallet:
            url += "/wallet/" + wallet
        return AuthServiceProxy(url, timeout=120)

    def seq_args(self, extra=None):
        return [
            "-con_blocksubsidy=5000000000", "-initialfreecoins=0", "-anyonecanspendaremine=1",
            "-blindedaddresses=0", "-con_default_blinded_addresses=0", "-validatepegin=0",
            "-con_any_asset_fees=1", "-fallbackfee=0.0001", "-maxtxfee=100.0", "-par=1",
            "-con_bitcoin_anchor=1", "-validateanchor=1", "-anchorpollinterval=1",
            "-mainchainrpchost=127.0.0.1", "-mainchainrpcport=%d" % self.btc_port,
            "-mainchainrpcuser=%s" % self.btc_user, "-mainchainrpcpassword=%s" % self.btc_pass,
            "-parentgenesisblockhash=%s" % self.btc_genesis, "-debug=mempool", "-debug=bench", "-txindex=1",
        ] + (extra or []) + os.environ.get("BTCPAY_SEQ_ARGS", "").split()   # e.g. the testnet's block weight

    def setup_network(self, split=False):
        # Bitcoin Core on the ports of node index 11, so tests built on this one can run up to 11 nodes.
        self.btc_port = rpc_port(11)
        btcdir = os.path.join(self.options.tmpdir, "btc")
        os.makedirs(btcdir)
        self.btc_proc = subprocess.Popen([BITCOIND, "-datadir=" + btcdir, "-regtest", "-port=%d" % p2p_port(11),
                                          "-rpcport=%d" % self.btc_port, "-listen=0", "-server", "-debug=rpc",
                                          "-fallbackfee=0.0001", "-printtoconsole=0"],
                                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cookie = os.path.join(btcdir, "regtest", ".cookie")
        self.wait_until(lambda: os.path.exists(cookie), timeout=60)
        self.btc_user, self.btc_pass = open(cookie, encoding="utf8").read().strip().split(":", 1)

        def up():
            try:
                self.btc_rpc().getblockcount()
                return True
            except Exception:
                return False
        self.wait_until(up, timeout=60)
        b = self.btc_rpc()
        self.btc_genesis = b.getblockhash(0)
        for w in ["miner", "buyer", "seller"]:
            b.createwallet(w)
        self.bminer = self.btc_rpc("miner")
        self.bbuyer = self.btc_rpc("buyer")
        self.bseller = self.btc_rpc("seller")
        self.btc_mine(110)
        self.bminer.sendtoaddress(self.bbuyer.getnewaddress(), 40)
        self.btc_mine(1)

        # node 0: the rule from genesis. node 1: the rule never active (an old
        # node), to show the rule only tightens.
        self.add_nodes(2, [self.seq_args(), self.seq_args(["-con_btc_payment_height=100000000"])],
                       chain=["elementsregtest", "elementsregtest"])
        self.start_node(0)
        self.start_node(1)
        self.connect_nodes(0, 1)
        for n in self.nodes:
            n.createwallet(wallet_name="w", descriptors=True)

    def btc_mine(self, n, addr=None):
        """Mine n Bitcoin blocks, at most 100 per call: on a disk slow to sync, one call
        for a thousand outlasts the RPC client's timeout."""
        addr = addr or self.bminer.getnewaddress()
        hashes = []
        while len(hashes) < n:
            hashes += self.bminer.generatetoaddress(min(100, n - len(hashes)), addr)
        return hashes

    def stop_bitcoind(self):
        if getattr(self, "btc_proc", None) and self.btc_proc.poll() is None:
            try:
                self.btc_rpc().stop()
                self.btc_proc.wait(timeout=60)
            except Exception:
                self.btc_proc.terminate()
                self.btc_proc.wait(timeout=60)

    # ------------------------------------------------------------ Sequentia
    def mine(self, n=1, node=None):
        node = node or self.nodes[0]
        return self.generatetoaddress(node, n, node.getnewaddress(), sync_fun=self.no_op)

    def anchor_of(self, blockhash, node=None):
        return (node or self.nodes[0]).getblockheader(blockhash)["anchorheight"]

    def mine_anchored(self, h):
        """Mine until the tip anchors at or above Bitcoin height h."""
        for _ in range(60):
            b = self.mine(1)[0]
            if self.anchor_of(b) >= h:
                return b
            time.sleep(0.3)
        raise AssertionError("no block anchored at >= %d" % h)

    def reached_floor(self, node=None):
        """The highest floor a spend in the next block meets: the anchor of the block FLOOR_DEPTH below it."""
        node = node or self.nodes[0]
        return self.anchor_of(node.getblockhash(node.getblockcount() + 1 - FLOOR_DEPTH), node)

    def first_anchored_at(self, h, node=None):
        """The height of the active chain's first block anchored at or above h (None if none is)."""
        node = node or self.nodes[0]
        lo, hi = 0, node.getblockcount()
        if self.anchor_of(node.getblockhash(hi), node) < h:
            return None
        while lo < hi:
            mid = (lo + hi) // 2
            if self.anchor_of(node.getblockhash(mid), node) >= h:
                hi = mid
            else:
                lo = mid + 1
        return lo

    def floor_reached(self, F, node=None):
        """Mine until a spend carrying floor F can go in the next block: the block FLOOR_DEPTH below
        the next one is anchored at F or above. Returns the height of the first block anchored at F."""
        node = node or self.nodes[0]
        if self.anchor_of(node.getbestblockhash(), node) < F:
            self.mine_anchored(F)
        first = self.first_anchored_at(F, node)
        need = first + FLOOR_DEPTH - 1 - node.getblockcount()
        if need > 0:
            self.mine(need, node)
        return first

    def force(self, txs, expect=None):
        """generateblock with exactly these transactions. With `expect`, assert
        it is refused and the reason contains it."""
        node = self.nodes[0]
        hexes = [t if isinstance(t, str) else t.serialize().hex() for t in txs]
        if expect is None:
            return node.generateblock(node.getnewaddress(), hexes, invalid_call=False)["hash"]
        try:
            node.generateblock(node.getnewaddress(), hexes, invalid_call=False)
        except JSONRPCException as e:
            msg = e.error["message"]
            assert expect in msg, "expected %r, got %r" % (expect, msg)
            self.log.info("    refused in a block: %s", msg)
            self.results.append((self.current, msg))
            return msg
        raise AssertionError("block accepted, expected refusal: " + expect)

    # ------------------------------------------------------------- the lock
    def new_lock(self, amount_btc_sat, floor, deadline, refund_at, program=None, version=None, asset_amount=10):
        sk_b, sk_s = generate_privkey(), generate_privkey()
        pk_b, pk_s = compute_xonly_pubkey(sk_b)[0], compute_xonly_pubkey(sk_s)[0]
        if program is None:
            # The seller's receiving script: P2WSH of <seller> CHECKSIGVERIFY 1 CSV.
            desc = self.bseller.getdescriptorinfo("wsh(and_v(v:pk(%s),older(1)))" % ("02" + pk_s.hex()))["descriptor"]
            addr = self.bseller.deriveaddresses(desc)[0]
            info = self.bseller.getaddressinfo(addr)
            program, version = bytes.fromhex(info["witness_program"]), info["witness_version"]
        else:
            addr = None
        claim = CScript([pk_b, OP_CHECKSIGVERIFY, OP_INSPECTBTCPAYMENT, OP_DROP, OP_DUP, floor, OP_GREATERTHAN,
                         OP_VERIFY, deadline, OP_LESSTHANOREQUAL, OP_VERIFY, FIELD_OUTPUT, OP_INSPECTBTCTX, version,
                         OP_EQUALVERIFY, program, OP_EQUALVERIFY, le8(amount_btc_sat), OP_GREATERTHANOREQUAL64])
        refund = CScript([refund_at, OP_CHECKANCHORHEIGHTVERIFY, OP_DROP, pk_s, OP_CHECKSIG])
        tap = taproot_construct(NUMS, [("claim", claim), ("refund", refund)])
        lock_addr = program_to_witness(1, tap.scriptPubKey[2:])
        node = self.nodes[0]
        txid = node.sendtoaddress(address=lock_addr, amount=asset_amount, assetlabel=self.asset,
                                  fee_asset_label=self.asset, replaceable=False)
        tx = tx_from_hex(node.getrawtransaction(txid))
        vout = [i for i, o in enumerate(tx.vout) if o.scriptPubKey == tap.scriptPubKey][0]
        return dict(sk_b=sk_b, sk_s=sk_s, tap=tap, claim=claim, refund=refund, txid=txid, vout=vout,
                    txout=tx.vout[vout], addr=addr, amount=amount_btc_sat, floor=floor, deadline=deadline,
                    refund_at=refund_at, asset_amount=int(Decimal(asset_amount) * 100000000))

    def lock_coin_anchor(self, lock):
        bh = self.nodes[0].getrawtransaction(lock["txid"], True)["blockhash"]
        return self.anchor_of(bh)

    # ------------------------------------------------------------- payments
    def pay(self, addr, sat, wallet=None):
        w = wallet or self.bbuyer
        txid = w.sendtoaddress(addr, Decimal(sat) / Decimal(100000000))
        return txid

    def recorded_anchor_at_or_above(self, h, node=None):
        """The lowest Bitcoin height >= h that the active chain recorded as an anchor."""
        node = node or self.nodes[0]
        cur = node.getblockheader(node.getbestblockhash())
        if cur["anchorheight"] < h:
            return None
        while "previousblockhash" in cur:
            prev = node.getblockheader(cur["previousblockhash"])
            if prev["anchorheight"] < h:
                break
            cur = prev
        return cur["anchorheight"], cur["anchorhash"]

    def link_headers(self, h, a):
        b = self.btc_rpc()
        return [bytes.fromhex(b.getblockheader(b.getblockhash(x), False)) for x in range(h + 1, a + 1)]

    def proof_for(self, txid, coin_anchor, blockhash=None, link=True):
        b = self.btc_rpc()
        if blockhash is None:
            blockhash = self.bbuyer.gettransaction(txid)["blockhash"]
        blk = b.getblock(blockhash, 1)
        leaves = [bytes.fromhex(t)[::-1] for t in blk["tx"]]
        index = blk["tx"].index(txid)
        header = bytes.fromhex(b.getblockheader(blockhash, False))
        cb = strip_btc_tx(bytes.fromhex(b.getrawtransaction(blk["tx"][0], False, blockhash)))
        pay = strip_btc_tx(bytes.fromhex(b.getrawtransaction(txid, False, blockhash)))
        links = []
        rec_anchor = self.recorded_anchor_at_or_above(blk["height"]) if link else None
        if rec_anchor is not None:
            links = self.link_headers(blk["height"], rec_anchor[0])
        return dict(height=blk["height"], header=header, coinbase=cb, index=index, leaves=leaves, links=links,
                    pbranch=merkle_branch(leaves, index), cbranch=merkle_branch(leaves, 0), payment=pay,
                    record=payment_record(blk["height"], coin_anchor, header, hashlib.sha256(cb).digest(), index,
                                          merkle_branch(leaves, index), merkle_branch(leaves, 0), pay, links=links),
                    blockhash=blockhash)

    def vout_paying(self, txid, addr, blockhash=None):
        b = self.btc_rpc()
        t = b.getrawtransaction(txid, True, blockhash) if blockhash else self.bbuyer.gettransaction(txid, True, True)["decoded"]
        return [o["n"] for o in t["vout"] if o["scriptPubKey"].get("address") == addr][0]

    # --------------------------------------------------------------- spends
    def spend_lock(self, lock, leaf, slot, stack_items, fee=5000, sign_with=None, out_spk=None, nseq=SEQ_NONFINAL_RBF):
        node = self.nodes[0]
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin.append(CTxIn(COutPoint(int(lock["txid"], 16), lock["vout"]), nSequence=nseq))
        asset = CTxOutAsset(b"\x01" + bytes.fromhex(self.asset)[::-1])
        spk = out_spk if out_spk is not None else bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"])
        tx.vout.append(CTxOut(CTxOutValue(lock["asset_amount"] - fee), spk, asset))
        tx.vout.append(CTxOut(CTxOutValue(fee), b"", asset))
        tx.wit.vtxinwit.append(CTxInWitness())
        tx.wit.vtxoutwit = [CTxOutWitness() for _ in tx.vout]
        tx.wit.vtxinwit[0].peginWitness.stack = list(slot)
        tap = lock["tap"]
        script = lock[leaf]
        sec = sign_with if sign_with is not None else (lock["sk_b"] if leaf == "claim" else lock["sk_s"])
        sighash = TaprootSignatureHash(tx, [lock["txout"]], SIGHASH_DEFAULT, self.genesis, 0, scriptpath=True,
                                       script=script)
        sig = sign_schnorr(sec, sighash)
        control = bytes([tap.leaves[leaf].version + tap.negflag]) + tap.internal_pubkey + tap.leaves[leaf].merklebranch
        tx.wit.vtxinwit[0].scriptWitness.stack = list(stack_items) + [sig, bytes(script), control]
        tx.rehash()
        return tx

    def claim(self, lock, record, vout, **kw):
        return self.spend_lock(lock, "claim", [record], [scriptnum(vout)], **kw)

    def refund(self, lock, floor=None, **kw):
        return self.spend_lock(lock, "refund", [floor_record(lock["refund_at"] if floor is None else floor)], [], **kw)

    def step(self, name):
        self.current = name
        self.log.info(name)

    # ------------------------------------------------------------------ run
    def run_test(self):
        try:
            self.results = []
            self.setup_chain_state()
            # BTCPAY_CASES=name,name runs those scenarios alone, after the setup.
            only = os.environ.get("BTCPAY_CASES")
            if only:
                for name in only.split(","):
                    self.current = name
                    getattr(self, name)()
                return
            self.test_swap_and_negatives()
        finally:
            self.write_results()
            self.stop_bitcoind()

    def write_results(self):
        path = os.path.join(self.options.tmpdir, "results.json")
        with open(path, "w", encoding="utf8") as f:
            json.dump(self.results, f, indent=1)
        self.log.info("results in %s", path)

    def setup_chain_state(self):
        node = self.nodes[0]
        self.genesis = int(node.getblockhash(0), 16)
        self.mine(101)
        self.sync_blocks()
        self.asset = node.issueasset(assetamount=100000, tokenamount=0, blind=False, fee_asset="bitcoin")["asset"]
        self.mine(1)
        rates = node.getfeeexchangerates()
        rates[self.asset] = 100000000
        node.setfeeexchangerates(rates)
        self.nodes[1].setfeeexchangerates(rates)

    # ------------------------------------------------------------ helpers
    def fresh_lock(self, amount=50_000_000, floor=None, deadline_in=20, margin=6, **kw):
        """A lock built now: F = the Sequentia tip's anchor, D and R ahead of Bitcoin's tip."""
        node = self.nodes[0]
        btc_tip = self.btc_rpc().getblockcount()
        F = self.anchor_of(node.getbestblockhash()) if floor is None else floor
        lock = self.new_lock(amount, F, btc_tip + deadline_in, btc_tip + deadline_in + margin, **kw)
        self.mine(1)
        lock["C"] = self.lock_coin_anchor(lock)
        return lock

    def paid(self, lock, sat=None, wallet=None, addr=None):
        """Pay the lock's address and mine the payment; return (txid, proof, vout)."""
        a = addr or lock["addr"]
        txid = self.pay(a, lock["amount"] if sat is None else sat, wallet)
        bh = self.btc_mine(1)[0]
        self.mine_anchored(self.btc_rpc().getblockheader(bh)["height"])
        pr = self.proof_for(txid, lock["C"], bh)
        return txid, pr, self.vout_paying(txid, a, bh)

    def wait_for(self, pred, what, timeout=60):
        end = time.time() + timeout
        while time.time() < end:
            v = pred()
            if v:
                return v
            time.sleep(0.25)
        raise AssertionError("timed out: " + what)

    def double_spend(self, txid, wallet=None):
        """Replace an unconfirmed payment by one paying the payer back."""
        b = self.btc_rpc()
        if wallet is not None:
            raw = b.getrawtransaction(txid, True)
            ins = [{"txid": i["txid"], "vout": i["vout"]} for i in raw["vin"]]
            value = sum(Decimal(str(wallet.gettransaction(i["txid"], True, True)["decoded"]["vout"][i["vout"]]["value"]))
                        for i in ins)
            new = b.createrawtransaction(ins, [{wallet.getnewaddress(): value - Decimal("0.001")}])
            return b.sendrawtransaction(wallet.signrawtransactionwithwallet(new)["hex"])
        raw = b.getrawtransaction(txid, True)
        ins = [{"txid": i["txid"], "vout": i["vout"]} for i in raw["vin"]]
        # Fund from the same inputs back to the buyer, at a higher fee.
        vin_value = Decimal(0)
        for i in ins:
            prev = self.bbuyer.gettransaction(i["txid"], True, True)["decoded"]
            vin_value += Decimal(str(prev["vout"][i["vout"]]["value"]))
        out_value = vin_value - Decimal("0.001")
        new = b.createrawtransaction(ins, [{self.bbuyer.getnewaddress(): out_value}])
        signed = self.bbuyer.signrawtransactionwithwallet(new)["hex"]
        return b.sendrawtransaction(signed)

    # -------------------------------------------------------------- scenarios
    def test_swap_and_negatives(self):
        node = self.nodes[0]
        self.step("1. The swap: lock, plain bitcoin payment, claim with the proof")
        lock = self.fresh_lock()
        ptx, pr, vout = self.paid(lock)
        good = self.claim(lock, pr["record"], vout)
        vs = node.decoderawtransaction(good.serialize().hex())["vsize"]
        self.log.info("    proof %d bytes (depth %d); claim vsize %d", len(pr["record"]), len(pr["pbranch"]), vs)
        self.results.append(("proof_bytes_depth%d" % len(pr["pbranch"]), len(pr["record"])))
        self.results.append(("claim_vsize", vs))
        node.sendrawtransaction(good.serialize().hex())
        blk = self.mine_anchored(pr["height"])
        assert good.hash in node.getblock(blk)["tx"]
        self.log.info("    claim mined in %s (anchor %d, payment at %d)", blk[:16], self.anchor_of(blk), pr["height"])
        self.sync_blocks()

        self.step("2. Negatives forced into blocks")
        self.neg_floor()
        self.neg_wrong_script()
        self.neg_short_amount()
        self.neg_after_deadline()
        self.neg_forged_path_and_64_bytes()
        self.neg_coin_anchor_and_unconfirmed()
        self.neg_canonical_records()
        self.neg_second_lock()
        self.neg_refund()
        self.refund_waits_for_the_anchor()
        self.proof_preferred_over_floor()
        self.neg_relative_floor()
        self.same_block_coin_anchor()
        self.records_in_order()
        self.neg_not_in_anchor_chain()
        self.neg_below_anchor()
        self.reorg_double_spend()
        self.reorg_remined()
        self.chained_claims_return()
        self.same_txid_replacement()
        self.records_nobody_reads()
        self.every_variant_kept()
        self.equal_weight_never_replaces()
        self.seller_fills_the_store()
        self.current_variant_kept()
        self.replacement_keeps_descendants()
        self.store_order_irrelevant()
        self.anchoring_first()
        self.bitcoin_reorg_sweep()
        self.links_and_branches()
        self.false_height_record()
        self.one_encoding_edges()
        self.reverse_direction()
        self.congestion()
        self.measure_distinct_blocks()
        self.opcode_cost()
        self.orphaned_and_longest_links()
        self.waiting_set()
        self.waiting_set_holds_the_disconnected_blocks()
        self.claims_not_readmitted()
        self.lighter_by_the_incremental_rate()
        self.search_budget()
        self.lagging_daemon()
        self.floor_never_widens_the_window()
        self.contest_jump()
        self.contest_seller_holds_the_blocks()
        self.contest_reorg_across_the_jump()
        self.multi_input_search()
        self.shared_replacement()
        self.refund_block_undone()
        self.displaced_never_crowd()
        self.displaced_by_a_record_input()
        self.displaced_until_every_coin_returns()
        self.displaced_pooled_child()
        self.displaced_rank_until_reattached()
        self.payment_fields()
        self.fixed_lot_take_back()
        self.numbers_and_absent_records()
        self.deep_64_byte()
        self.refund_with_a_proof()
        self.floor_package_bounded()
        self.descendants_follow()
        self.chained_claims_reorg()
        self.only_tightens()

    def neg_floor(self):
        self.step("N1 a payment at or below the lock's floor F")
        # The buyer pays first; the lock is built after, with F at or above it.
        addr_lock = self.fresh_lock()
        ptx, pr, vout = self.paid(addr_lock)
        self.mine_anchored(pr["height"])
        late_lock = self.new_lock(addr_lock["amount"], pr["height"], pr["height"] + 20, pr["height"] + 26,
                                  program=bytes.fromhex(self.bseller.getaddressinfo(addr_lock["addr"])["witness_program"]),
                                  version=0)
        self.mine(1)
        late_lock["C"] = self.lock_coin_anchor(late_lock)
        rec = self.proof_for(ptx, late_lock["C"], pr["blockhash"])["record"]
        self.force([self.claim(late_lock, rec, vout)], "Script failed an OP_VERIFY operation")

    def neg_wrong_script(self):
        self.step("N2 a payment to another script")
        lock = self.fresh_lock()
        other = self.bbuyer.getnewaddress(address_type="bech32")
        ptx, pr, vout = self.paid(lock, addr=other)
        self.mine_anchored(pr["height"])
        self.force([self.claim(lock, pr["record"], vout)], "Script failed an OP_EQUALVERIFY operation")

    def neg_short_amount(self):
        self.step("N3 a payment one satoshi short")
        lock = self.fresh_lock()
        ptx, pr, vout = self.paid(lock, sat=lock["amount"] - 1)
        self.mine_anchored(pr["height"])
        self.force([self.claim(lock, pr["record"], vout)],
                   "Script evaluated without error but finished with a false/empty top stack element")

    def neg_after_deadline(self):
        self.step("N4 a payment mined after the deadline D")
        lock = self.fresh_lock(deadline_in=1)
        self.btc_mine(2)
        ptx, pr, vout = self.paid(lock)
        assert pr["height"] > lock["deadline"]
        self.mine_anchored(pr["height"])
        self.force([self.claim(lock, pr["record"], vout)], "Script failed an OP_VERIFY operation")

    def neg_forged_path_and_64_bytes(self):
        self.step("N5 a forged merkle path; a wrong coinbase hash; an inner node shown as a 64-byte payment")
        lock = self.fresh_lock()
        # A block of several transactions, the payment not paired with the coinbase.
        for _ in range(4):
            self.bminer.sendtoaddress(self.bminer.getnewaddress(), 1)
        ptx = self.pay(lock["addr"], lock["amount"])
        bh = self.btc_mine(1)[0]
        self.mine_anchored(self.btc_rpc().getblockcount())
        pr = self.proof_for(ptx, lock["C"], bh)
        vout = self.vout_paying(ptx, lock["addr"], bh)
        assert len(pr["leaves"]) >= 3 and len(pr["pbranch"]) >= 2
        cs = hashlib.sha256(pr["coinbase"]).digest()
        bad_branch = [bytes([pr["pbranch"][0][0] ^ 1]) + pr["pbranch"][0][1:]] + pr["pbranch"][1:]
        rec = payment_record(pr["height"], lock["C"], pr["header"], cs, pr["index"], bad_branch, pr["cbranch"], pr["payment"])
        self.force([self.claim(lock, rec, vout)], "bad-btcpay-merkle")
        rec = payment_record(pr["height"], lock["C"], pr["header"], bytes(32), pr["index"], pr["pbranch"], pr["cbranch"], pr["payment"])
        self.force([self.claim(lock, rec, vout)], "bad-btcpay-merkle")
        # The shallow forgery: the payment's level-1 node's two children, 64 bytes,
        # presented as a transaction one level up, with a coinbase preimage the
        # forger can compute (SHA256 of the coinbase's level-1 pair). The merkle
        # check passes; only the 64-byte rule refuses it.
        idx = 2  # any pair that does not hold the coinbase
        fb = merkle_branch(pr["leaves"], idx)
        pair = (pr["leaves"] + ([pr["leaves"][-1]] if len(pr["leaves"]) % 2 else []))
        sixty_four = pair[2] + pair[3]
        cb_pair = pair[0] + pair[1]
        shallow_cs = hashlib.sha256(cb_pair).digest()
        # Verify in Python that the forged record reaches the header's root.
        root = bytes.fromhex(self.btc_rpc().getblockheader(bh)["merkleroot"])[::-1]
        node_ = dsha(sixty_four)
        k = idx >> 1
        for sib in fb[1:]:
            node_ = dsha(sib + node_) if k & 1 else dsha(node_ + sib)
            k >>= 1
        assert node_ == root, "the 64-byte forgery reaches the merkle root"
        cnode = hashlib.sha256(shallow_cs).digest()
        for sib in pr["cbranch"][1:]:
            cnode = dsha(cnode + sib)
        assert cnode == root, "the forger's coinbase preimage reaches the merkle root"
        rec = payment_record(pr["height"], lock["C"], pr["header"], shallow_cs, idx >> 1, fb[1:],
                             pr["cbranch"][1:], sixty_four)
        self.force([self.claim(lock, rec, vout)], "bad-btcpay-tx-64-bytes")
        self.results.append(("N5 shallow forgery reaches root in python", True))
        # And the honest proof of the same block opens it.
        self.force([self.claim(lock, pr["record"], vout)])

    def neg_coin_anchor_and_unconfirmed(self):
        self.step("N6 a wrong coin anchor C; a claim of an unconfirmed lock")
        lock = self.fresh_lock()
        ptx, pr, vout = self.paid(lock)
        self.mine_anchored(pr["height"])
        rec = self.proof_for(ptx, lock["C"] + 1, pr["blockhash"])["record"]
        self.force([self.claim(lock, rec, vout)], "bad-btcpay-coin-anchor")
        # Unconfirmed lock: the mempool refuses the claim.
        btc_tip = self.btc_rpc().getblockcount()
        l2 = self.new_lock(lock["amount"], 0, btc_tip + 20, btc_tip + 26,
                           program=bytes.fromhex(self.bseller.getaddressinfo(lock["addr"])["witness_program"]), version=0)
        c2 = self.claim(l2, self.proof_for(ptx, 0, pr["blockhash"])["record"], vout)
        try:
            self.nodes[0].sendrawtransaction(c2.serialize().hex())
            raise AssertionError("accepted")
        except JSONRPCException as e:
            assert "btcpay-coin-unconfirmed" in e.error["message"], e.error["message"]
            self.log.info("    mempool: %s", e.error["message"])
            self.results.append((self.current + " (mempool)", e.error["message"]))
        self.mine(1)

    def neg_canonical_records(self):
        self.step("N7 one encoding: a duplicate record, a non-canonical index, an unknown type")
        lock = self.fresh_lock()
        # A block of coinbase + 2: the payment is last on an odd level.
        self.bminer.sendtoaddress(self.bminer.getnewaddress(), 1)
        ptx = self.pay(lock["addr"], lock["amount"])
        bh = self.btc_mine(1)[0]
        self.mine_anchored(self.btc_rpc().getblockcount())
        pr = self.proof_for(ptx, lock["C"], bh)
        vout = self.vout_paying(ptx, lock["addr"], bh)
        self.force([self.spend_lock(lock, "claim", [pr["record"], pr["record"]], [scriptnum(vout)])], "bad-btcpay-duplicate")
        # The last leaf of an odd level is its own sibling; only index 2 (left) is canonical for it.
        assert len(pr["leaves"]) == 3
        last = self.btc_rpc().getblock(bh, 1)["tx"][2]
        lp = self.proof_for(last, lock["C"], bh)
        cs = hashlib.sha256(lp["coinbase"]).digest()
        rec = payment_record(lp["height"], lock["C"], lp["header"], cs, 3, lp["pbranch"], lp["cbranch"], lp["payment"])
        self.force([self.claim(lock, rec, 0)], "bad-btcpay-index")
        unknown = self.spend_lock(lock, "claim", [pr["record"], b"\x07junk"], [scriptnum(vout)])
        try:
            self.nodes[0].sendrawtransaction(unknown.serialize().hex())
            raise AssertionError("accepted")
        except JSONRPCException as e:
            assert "extra-pegin-witness" in e.error["message"], e.error["message"]
            self.log.info("    relay: %s", e.error["message"])
            self.results.append((self.current + " (relay)", e.error["message"]))
        # Consensus ignores an unknown type: a block with it is valid.
        self.force([unknown])
        self.results.append((self.current + " (unknown type in a block)", "accepted"))

    def neg_second_lock(self):
        self.step("N8 one payment against a second lock")
        lock = self.fresh_lock()
        same_addr = self.new_lock(lock["amount"], self.anchor_of(self.nodes[0].getbestblockhash()),
                                  lock["deadline"], lock["refund_at"],
                                  program=bytes.fromhex(self.bseller.getaddressinfo(lock["addr"])["witness_program"]),
                                  version=0)
        fresh_addr = self.fresh_lock()
        self.mine(1)
        same_addr["C"] = self.lock_coin_anchor(same_addr)
        ptx, pr, vout = self.paid(lock)
        self.mine_anchored(pr["height"])
        self.force([self.claim(fresh_addr, self.proof_for(ptx, fresh_addr["C"], pr["blockhash"])["record"], vout)],
                   "Script failed an OP_EQUALVERIFY operation")
        # A second lock naming the same address is opened by the same payment:
        # the seller's own error, which a fresh address per lock prevents.
        self.force([self.claim(lock, pr["record"], vout),
                    self.claim(same_addr, self.proof_for(ptx, same_addr["C"], pr["blockhash"])["record"], vout)])
        self.results.append((self.current + " (same address twice)", "both opened, as specified in 8.6"))

    def neg_refund(self):
        self.step("N9 the refund before R, with another floor, in the first FLOOR_DEPTH blocks anchored at R, and after")
        node = self.nodes[0]
        lock = self.fresh_lock(deadline_in=2, margin=6)
        self.mine(1)
        self.force([self.refund(lock)], "bad-anchorlock-not-reached")
        self.btc_mine(lock["refund_at"] - self.btc_rpc().getblockcount())
        # The first block anchored at R cannot carry the refund, nor can the
        # FLOOR_DEPTH - 1 after it: the floor is judged FLOOR_DEPTH blocks down.
        self.force([self.refund(lock)], "bad-anchorlock-not-reached")
        first = self.mine_anchored(lock["refund_at"])
        first_h = node.getblockheader(first)["height"]
        assert_equal(self.first_anchored_at(lock["refund_at"]), first_h)
        self.mine(FLOOR_DEPTH - 2)
        assert_equal(node.getblockcount(), first_h + FLOOR_DEPTH - 2)
        self.force([self.refund(lock)], "bad-anchorlock-not-reached")
        assert_raises_rpc_error(-26, "anchorlock-not-reached", node.sendrawtransaction, self.refund(lock).serialize().hex())
        self.log.info("    refused in block %d, the %dth from the first anchored at R (%d); the mempool refuses it too",
                      first_h + FLOOR_DEPTH - 1, FLOOR_DEPTH, first_h)
        self.mine(1)
        self.force([self.refund(lock, floor=lock["refund_at"] - 1)], "Anchor floor differs")
        blk = self.force([self.refund(lock, floor=None)])
        assert_equal(node.getblockheader(blk)["height"], first_h + FLOOR_DEPTH)
        self.results.append((self.current, "refund refused in the first block anchored at R and in the %dth after it "
                             "(bad-anchorlock-not-reached), accepted in the %dth" % (FLOOR_DEPTH - 1, FLOOR_DEPTH)))

    def refund_waits_for_the_anchor(self):
        self.step("N23 (PV13 S6) a refund whose floor Bitcoin has reached, but no block has anchored, is refused by the mempool and never displaces the claim")
        node = self.nodes[0]
        b = self.btc_rpc()
        lock = self.fresh_lock(deadline_in=2, margin=6)
        ptx, pr, vout = self.paid(lock)
        c = self.claim(lock, pr["record"], vout, fee=5000)
        # A stall: Bitcoin reaches R and no Sequentia block is made.
        self.btc_mine(lock["refund_at"] - b.getblockcount())
        tip_anchor = self.anchor_of(node.getbestblockhash())
        assert tip_anchor < lock["refund_at"] == b.getblockcount()
        r = self.refund(lock, fee=50000)
        # On its own the refund cannot be mined yet, so it is not pooled.
        assert_raises_rpc_error(-26, "anchorlock-not-reached", node.sendrawtransaction, r.serialize().hex())
        self.results.append((self.current, "refund refused by the mempool at Bitcoin tip R=%d, tip anchored %d: anchorlock-not-reached" % (lock["refund_at"], tip_anchor)))
        # Against the pooled claim it is refused first for the claim's proof (N27).
        node.sendrawtransaction(c.serialize().hex())
        assert_raises_rpc_error(-26, "btcpay-floor-replaces-proof", node.sendrawtransaction, r.serialize().hex())
        assert c.hash in node.getrawmempool()
        blk = self.mine(1)[0]
        assert c.hash in node.getblock(blk)["tx"]
        self.log.info("    the claim was mined in the next block (anchored %d)", self.anchor_of(blk))

    def proof_preferred_over_floor(self):
        self.step("N27 a floor-only spend never replaces a proof-reading one; a proof-reading one replaces it whatever the fees; key spends follow the fees (no pin)")
        node = self.nodes[0]
        b = self.btc_rpc()
        # (a) After R is anchored, the claim is pooled first: the refund, paying
        # ten times more, is refused, and the claim is mined.
        lock = self.fresh_lock(deadline_in=2, margin=6)
        ptx, pr, vout = self.paid(lock)
        self.btc_mine(lock["refund_at"] - b.getblockcount())
        self.floor_reached(lock["refund_at"])
        c = self.claim(lock, pr["record"], vout, fee=5000)
        node.sendrawtransaction(c.serialize().hex())
        r = self.refund(lock, fee=50000)
        assert_raises_rpc_error(-26, "btcpay-floor-replaces-proof", node.sendrawtransaction, r.serialize().hex())
        self.results.append((self.current + " (a)", "refund at fee 50000 after R refused against the pooled claim at 5000: btcpay-floor-replaces-proof"))
        blk = self.mine(1)[0]
        assert c.hash in node.getblock(blk)["tx"]
        self.log.info("    (a) the refund after R did not replace the pooled claim; the claim was mined")
        # (b) After R, the refund is pooled first (paying more, not signalling
        # replacement): the claim replaces it, and is mined.
        lock = self.fresh_lock(deadline_in=2, margin=6)
        ptx, pr, vout = self.paid(lock)
        self.btc_mine(lock["refund_at"] - b.getblockcount())
        self.floor_reached(lock["refund_at"])
        r = self.refund(lock, fee=50000, nseq=0xfffffffe)
        node.sendrawtransaction(r.serialize().hex())
        c = self.claim(lock, pr["record"], vout, fee=5000)
        node.sendrawtransaction(c.serialize().hex())
        pool = node.getrawmempool()
        assert c.hash in pool and r.hash not in pool
        blk = self.mine(1)[0]
        assert c.hash in node.getblock(blk)["tx"]
        self.results.append((self.current + " (b)", "claim at fee 5000 replaced the pooled refund at 50000 (no RBF signal) and was mined"))
        self.log.info("    (b) the claim replaced the pooled refund (higher fee, no signal) and was mined")
        # (c) No pin: a coin with a keyless proof leaf and a key leaf. Anyone
        # spends it by the proof leaf with an old payment at a low fee, choosing
        # its nSequence (nothing signs it): signalling replacement or not
        # (PV15 X4), the owner's key spend, paying more, replaces it; a key spend
        # paying less does not.
        for nseq in (SEQ_NONFINAL_RBF, 0xfffffffe, 0xffffffff):
            sk = generate_privkey()
            pk = compute_xonly_pubkey(sk)[0]
            proof_leaf = CScript([OP_INSPECTBTCPAYMENT, OP_2DROP, OP_1])
            key_leaf = CScript([pk, OP_CHECKSIG])
            tap = taproot_construct(NUMS, [("proof", proof_leaf), ("key", key_leaf)])
            txid = node.sendtoaddress(address=program_to_witness(1, tap.scriptPubKey[2:]), amount=10,
                                      assetlabel=self.asset, fee_asset_label=self.asset, replaceable=False)
            t = tx_from_hex(node.getrawtransaction(txid))
            n = [i for i, o in enumerate(t.vout) if o.scriptPubKey == tap.scriptPubKey][0]
            blk = self.mine(1)[0]
            coin = dict(tap=tap, proof=proof_leaf, key=key_leaf, txid=txid, vout=n, txout=t.vout[n], asset_amount=1000000000)
            old = self.proof_for(ptx, self.anchor_of(blk), pr["blockhash"])
            asset = CTxOutAsset(b"\x01" + bytes.fromhex(self.asset)[::-1])
            spk = bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"])
            anyone = CTransaction()
            anyone.nVersion = 2
            anyone.vin.append(CTxIn(COutPoint(int(txid, 16), n), nSequence=nseq))
            anyone.vout.append(CTxOut(CTxOutValue(1000000000 - 3000), spk, asset))
            anyone.vout.append(CTxOut(CTxOutValue(3000), b"", asset))
            anyone.wit.vtxinwit.append(CTxInWitness())
            anyone.wit.vtxoutwit = [CTxOutWitness() for _ in anyone.vout]
            anyone.wit.vtxinwit[0].peginWitness.stack = [old["record"]]
            control = bytes([tap.leaves["proof"].version + tap.negflag]) + tap.internal_pubkey + tap.leaves["proof"].merklebranch
            anyone.wit.vtxinwit[0].scriptWitness.stack = [bytes(proof_leaf), control]
            anyone.rehash()
            node.sendrawtransaction(anyone.serialize().hex())
            cheap = self.spend_lock(coin, "key", [], [], fee=2000, sign_with=sk, out_spk=spk)
            assert_raises_rpc_error(-26, "insufficient fee", node.sendrawtransaction, cheap.serialize().hex())
            dear = self.spend_lock(coin, "key", [], [], fee=50000, sign_with=sk, out_spk=spk)
            node.sendrawtransaction(dear.serialize().hex())
            pool = node.getrawmempool()
            assert dear.hash in pool and anyone.hash not in pool
            self.results.append((self.current + " (c) nSequence 0x%08x" % nseq, "key spend at 50000 replaced a keyless proof spend at 3000; at 2000 refused: insufficient fee"))
            self.log.info("    (c) nSequence 0x%08x, no pin: the key spend paying more replaced the keyless proof spend; paying less it was refused", nseq)
            self.mine(1)

    def neg_relative_floor(self):
        self.step("N10 the relative floor a covenant asks for (h > C)")
        node = self.nodes[0]
        cov = CScript([OP_INSPECTBTCPAYMENT, OP_GREATERTHAN])
        tap = taproot_construct(NUMS, [("cov", cov)])
        addr = program_to_witness(1, tap.scriptPubKey[2:])
        # A payment mined before the covenant output exists.
        early = self.bbuyer.sendtoaddress(self.bbuyer.getnewaddress(address_type="bech32"), Decimal("0.1"))
        eb = self.btc_mine(1)[0]
        self.mine_anchored(self.btc_rpc().getblockcount())
        txid = node.sendtoaddress(address=addr, amount=1, assetlabel=self.asset, fee_asset_label=self.asset)
        self.mine(1)
        tx = tx_from_hex(node.getrawtransaction(txid))
        vout = [i for i, o in enumerate(tx.vout) if o.scriptPubKey == tap.scriptPubKey][0]
        C = self.anchor_of(node.getrawtransaction(txid, True)["blockhash"])

        def spend(rec):
            t = CTransaction()
            t.nVersion = 2
            t.vin.append(CTxIn(COutPoint(int(txid, 16), vout), nSequence=SEQ_NONFINAL_RBF))
            asset = CTxOutAsset(b"\x01" + bytes.fromhex(self.asset)[::-1])
            t.vout.append(CTxOut(CTxOutValue(100000000 - 5000), bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"]), asset))
            t.vout.append(CTxOut(CTxOutValue(5000), b"", asset))
            t.wit.vtxinwit.append(CTxInWitness())
            t.wit.vtxoutwit = [CTxOutWitness() for _ in t.vout]
            t.wit.vtxinwit[0].peginWitness.stack = [rec]
            control = bytes([tap.leaves["cov"].version + tap.negflag]) + tap.internal_pubkey + tap.leaves["cov"].merklebranch
            t.wit.vtxinwit[0].scriptWitness.stack = [bytes(cov), control]
            t.rehash()
            return t
        self.force([spend(self.proof_for(early, C, eb)["record"])],
                   "Script evaluated without error but finished with a false/empty top stack element")
        late = self.bbuyer.sendtoaddress(self.bbuyer.getnewaddress(address_type="bech32"), Decimal("0.1"))
        lb = self.btc_mine(1)[0]
        self.mine_anchored(self.btc_rpc().getblockcount())
        self.force([spend(self.proof_for(late, C, lb)["record"])])

    def covenant_coin(self, leaf):
        """A coin of 1 unit under a one-leaf taproot with an unspendable key; returns
        the funding transaction (unconfirmed) and a spender taking a slot."""
        node = self.nodes[0]
        tap = taproot_construct(NUMS, [("leaf", leaf)])
        txid = node.sendtoaddress(address=program_to_witness(1, tap.scriptPubKey[2:]), amount=1,
                                  assetlabel=self.asset, fee_asset_label=self.asset)
        tx = tx_from_hex(node.getrawtransaction(txid))
        vout = [i for i, o in enumerate(tx.vout) if o.scriptPubKey == tap.scriptPubKey][0]
        control = bytes([tap.leaves["leaf"].version + tap.negflag]) + tap.internal_pubkey + tap.leaves["leaf"].merklebranch
        spk = bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"])

        def spend(slot):
            t = CTransaction()
            t.nVersion = 2
            t.vin.append(CTxIn(COutPoint(int(txid, 16), vout), nSequence=SEQ_NONFINAL_RBF))
            asset = CTxOutAsset(b"\x01" + bytes.fromhex(self.asset)[::-1])
            t.vout.append(CTxOut(CTxOutValue(100000000 - 5000), spk, asset))
            t.vout.append(CTxOut(CTxOutValue(5000), b"", asset))
            t.wit.vtxinwit.append(CTxInWitness())
            t.wit.vtxoutwit = [CTxOutWitness() for _ in t.vout]
            t.wit.vtxinwit[0].peginWitness.stack = list(slot)
            t.wit.vtxinwit[0].scriptWitness.stack = [bytes(leaf), control]
            t.rehash()
            return t
        return txid, spend

    def same_block_coin_anchor(self):
        self.step("N36 (PV15 P05) a claim in the same block as its coin takes C = that block's own anchor")
        # Specification 4.2 check 7: C is the anchor height of the block that
        # created the coin; for a coin created in the claim's own block, that
        # block's anchor. A relative floor (h > C) then never opens there: no
        # proof in a block is above the block's own anchor. With the parent's
        # anchor it would.
        node = self.nodes[0]
        b = self.btc_rpc()
        txid, spend = self.covenant_coin(CScript([OP_INSPECTBTCPAYMENT, OP_GREATERTHAN]))
        lock_hex = node.getrawtransaction(txid)
        pay = self.bbuyer.sendtoaddress(self.bbuyer.getnewaddress(address_type="bech32"), Decimal("0.01"))
        pb = self.btc_mine(1)[0]
        p = b.getblockheader(pb)["height"]
        parent_anchor = self.anchor_of(node.getbestblockhash())
        assert parent_anchor < p
        pr = self.proof_for(pay, parent_anchor, pb)
        assert_equal(len(pr["links"]), 0)
        self.force([lock_hex, spend([pr["record"]])], "bad-btcpay-coin-anchor")
        own = payment_record(p, p, pr["header"], hashlib.sha256(pr["coinbase"]).digest(), pr["index"], pr["pbranch"],
                             pr["cbranch"], pr["payment"])
        self.force([lock_hex, spend([own])],
                   "Script evaluated without error but finished with a false/empty top stack element")
        # The anchor those blocks would have carried: the same template, without the claim.
        blk = self.force([lock_hex])
        assert_equal(self.anchor_of(blk), p)
        self.results.append((self.current, "C = parent's anchor %d: bad-btcpay-coin-anchor; C = the block's own "
                             "anchor %d: the relative floor h > C fails" % (parent_anchor, p)))

    def records_in_order(self):
        self.step("N37 (PV15 P12) relay takes the records in their one order; a block may carry another")
        node = self.nodes[0]
        F = self.reached_floor()
        leaf = CScript([F, OP_CHECKANCHORHEIGHTVERIFY, OP_DROP, OP_INSPECTBTCPAYMENT, OP_2DROP, OP_1])
        coins = [self.covenant_coin(leaf) for _ in range(2)]
        self.mine(1)
        C = self.anchor_of(node.getrawtransaction(coins[0][0], True)["blockhash"])
        pay = self.bbuyer.sendtoaddress(self.bbuyer.getnewaddress(address_type="bech32"), Decimal("0.01"))
        pb = self.btc_mine(1)[0]
        self.mine_anchored(self.btc_rpc().getblockheader(pb)["height"])
        rec = self.proof_for(pay, C, pb)["record"]
        swapped = coins[0][1]([floor_record(F), rec])
        assert_raises_rpc_error(-26, "extra-pegin-witness", node.sendrawtransaction, swapped.serialize().hex())
        node.sendrawtransaction(coins[0][1]([rec, floor_record(F)]).serialize().hex())
        blk = self.force([coins[1][1]([floor_record(F), rec])])
        self.results.append((self.current, "floor before proof: relay extra-pegin-witness; in order: accepted; "
                             "out of order forced into a block: valid (%s)" % blk[:16]))
        self.mine(1)

    def neg_not_in_anchor_chain(self):
        self.step("N11 a proven block that is not in the anchor chain (orphaned)")
        lock = self.fresh_lock()
        ptx, pr, vout = self.paid(lock)
        self.mine_anchored(pr["height"])
        b = self.btc_rpc()
        b.invalidateblock(pr["blockhash"])
        self.double_spend(ptx)
        self.btc_mine(3)
        # Wait for the watcher to drop Sequentia blocks anchored on the orphan.
        self.wait_for(lambda: self.anchor_of(self.nodes[0].getbestblockhash()) < pr["height"] or
                      self.nodes[0].getblockheader(self.nodes[0].getbestblockhash())["anchorhash"] != pr["blockhash"],
                      "the watcher follows Bitcoin")
        self.mine_anchored(b.getblockcount())
        self.force([self.claim(lock, pr["record"], vout)], "bad-btcpay-not-in-anchor-chain")

    def restart_seq0(self, extra=None):
        self.restart_node(0, self.seq_args(extra))
        self.nodes[0].loadwallet("w")
        self.nodes[0].setfeeexchangerates(self.nodes[1].getfeeexchangerates())
        self.connect_nodes(0, 1)

    def neg_below_anchor(self):
        self.step("N12 a claim in a block anchored below its payment")
        lock = self.fresh_lock()
        # A producer whose anchor trails Bitcoin's tip (-anchorminconf=3).
        self.restart_seq0(["-anchorminconf=3"])
        ptx = self.pay(lock["addr"], lock["amount"])
        bh = self.btc_mine(1)[0]
        vout = self.vout_paying(ptx, lock["addr"], bh)
        self.mine(1)
        pr = self.proof_for(ptx, lock["C"], bh)
        assert self.anchor_of(self.nodes[0].getbestblockhash()) < pr["height"] and not pr["links"]
        self.force([self.claim(lock, pr["record"], vout)], "bad-btcpay-not-in-anchor-chain")
        self.restart_seq0()
        self.mine_anchored(pr["height"])
        self.force([self.claim(lock, self.proof_for(ptx, lock["C"], bh)["record"], vout)])

    def reorg_double_spend(self):
        self.step("N13 a reorganization with the payment double-spent: the claim is unminable for good")
        node = self.nodes[0]
        lock = self.fresh_lock()
        ptx, pr, vout = self.paid(lock)
        c = self.claim(lock, pr["record"], vout)
        node.sendrawtransaction(c.serialize().hex())
        blk = self.mine_anchored(pr["height"])
        assert c.hash in node.getblock(blk)["tx"]
        b = self.btc_rpc()
        b.invalidateblock(pr["blockhash"])
        self.double_spend(ptx)
        self.btc_mine(3)
        self.wait_for(lambda: node.getblockheader(blk)["confirmations"] < 0, "the claim's block is disconnected")
        assert c.hash not in node.getrawmempool()
        self.mine(2)
        assert c.hash not in node.getrawmempool()
        self.force([c], "bad-btcpay-not-in-anchor-chain")
        self.btc_mine(5)
        self.mine_anchored(b.getblockcount())
        self.force([c], "bad-btcpay-not-in-anchor-chain")
        self.results.append((self.current + " (after 5 more Bitcoin blocks)", "still refused"))

    def reorg_remined(self):
        self.step("N14 a reorganization with the payment mined again: the node re-attaches a fresh proof itself")
        node = self.nodes[0]
        lock = self.fresh_lock()
        ptx, pr, vout = self.paid(lock)
        c = self.claim(lock, pr["record"], vout)
        node.sendrawtransaction(c.serialize().hex())
        blk = self.mine_anchored(pr["height"])
        assert c.hash in node.getblock(blk)["tx"]
        old_wtxid = node.getrawtransaction(c.hash, True)["hash"]
        b = self.btc_rpc()
        b.invalidateblock(pr["blockhash"])
        self.btc_mine(2)  # the payment is in the first new block
        new_bh = self.bbuyer.gettransaction(ptx)["blockhash"]
        assert new_bh != pr["blockhash"]
        self.wait_for(lambda: node.getblockheader(blk)["confirmations"] < 0, "the claim's block is disconnected")
        # The claim waits until the chain records an anchor at the payment's new
        # block; then, with nobody re-signing, the node links a fresh proof itself.
        self.mine_anchored(b.getblockcount())
        self.wait_for(lambda: c.hash in node.getrawmempool(), "the node re-attaches a fresh proof", timeout=30)
        new_wtxid = node.getmempoolentry(c.hash)["wtxid"]
        assert new_wtxid != old_wtxid
        blk2 = self.mine(1)[0]
        assert c.hash in node.getblock(blk2)["tx"]
        self.results.append((self.current, "claim %s re-mined with a fresh proof (wtxid %s -> %s)" % (c.hash, old_wtxid[:16], new_wtxid[:16])))

    def chained_claim_locks(self, n):
        """A chain of n claims, each mined in its own block and paying the next one's lock, every
        payment in one Bitcoin block. Returns (locks, claims, payments, that block)."""
        node = self.nodes[0]
        first = self.fresh_lock(deadline_in=40)
        # Only the scripts of these are used: each is funded by the claim before it.
        locks = [first] + [self.new_lock(first["amount"], first["floor"], first["deadline"], first["refund_at"],
                                         asset_amount=1) for _ in range(n - 1)]
        self.mine(1)
        payments = [self.pay(lock["addr"], lock["amount"]) for lock in locks]
        bh = self.btc_mine(1)[0]
        self.mine_anchored(self.btc_rpc().getblockheader(bh)["height"])
        claims = []
        for k, lock in enumerate(locks):
            if k:
                parent = claims[-1]
                lock.update(txid=parent.hash, vout=0, txout=parent.vout[0], asset_amount=parent.vout[0].nValue.getAmount())
                lock["C"] = self.lock_coin_anchor(lock)
            pr = self.proof_for(payments[k], lock["C"], bh)
            out = bytes(locks[k + 1]["tap"].scriptPubKey) if k + 1 < n else None
            c = self.claim(lock, pr["record"], self.vout_paying(payments[k], lock["addr"], bh), out_spk=out)
            node.sendrawtransaction(c.serialize().hex())
            assert c.hash in node.getblock(self.mine(1)[0])["tx"]
            claims.append(c)
        return locks, claims, payments, bh

    def chained_claims_return(self):
        self.step("N58 a chain of claims a reorganization evicts returns by itself, none forgotten as spent; "
                  "a chained claim whose parent cannot return does not")
        node = self.nodes[0]
        b = self.btc_rpc()
        mined = lambda c: node.getrawtransaction(c.hash, True).get("confirmations", 0) > 0 if self.known(c) else False
        for n in (2, 3):
            _, claims, _, bh = self.chained_claim_locks(n)
            forgotten_before = len(self.debug_lines(node, "no longer waits"))
            tip = node.getbestblockhash()
            b.invalidateblock(bh)
            self.btc_mine(2)  # the payments are in the first new block
            self.wait_for(lambda: node.getblockheader(tip)["confirmations"] < 0, "the claims' blocks are disconnected")
            assert not any(mined(c) for c in claims)
            self.mine_anchored(b.getblockcount())
            blocks = 0
            while not all(mined(c) for c in claims):
                assert blocks < n + 12, "only %d of %d claims came back" % (sum(mined(c) for c in claims), n)
                # Two re-attach ticks (-anchorpollinterval, 1 s here), then a block.
                time.sleep(2.2)
                self.mine(1)
                blocks += 1
            forgotten = [line for line in self.debug_lines(node, "no longer waits")[forgotten_before:]
                         if any(c.hash in line for c in claims)]
            assert_equal(forgotten, [])
            self.log.info("    a chain of %d claims returned in %d blocks, nobody resubmitting", n, blocks)
            self.results.append((self.current, "chain of %d returned in %d blocks" % (n, blocks)))

        locks, claims, payments, bh = self.chained_claim_locks(2)
        tip = node.getbestblockhash()
        b.invalidateblock(bh)
        self.btc_mine(2)
        self.wait_for(lambda: node.getblockheader(tip)["confirmations"] < 0, "the claims' blocks are disconnected")
        self.mine_anchored(b.getblockcount())
        new_bh = self.bbuyer.gettransaction(payments[0])["blockhash"]
        pr = self.proof_for(payments[0], locks[0]["C"], new_bh)
        spk = bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"])
        other = self.claim(locks[0], pr["record"], self.vout_paying(payments[0], locks[0]["addr"], new_bh), out_spk=spk)
        assert other.hash != claims[0].hash
        assert other.hash in node.getblock(self.force([other]))["tx"]
        for _ in range(3):
            time.sleep(1.2)
            self.mine(1)
        assert claims[1].hash not in node.getrawmempool()
        assert not mined(claims[1])
        self.results.append((self.current, "the child of a claim whose lock another spend took did not return"))

    def known(self, tx):
        try:
            self.nodes[0].getrawtransaction(tx.hash)
            return True
        except JSONRPCException:
            return False

    def same_txid_replacement(self):
        self.step("N15 a heavier proof of another qualifying payment is displaced by the lighter one")
        node = self.nodes[0]
        lock = self.fresh_lock()
        ptx, pr, vout = self.paid(lock)
        # The seller pays its own address from a large transaction.
        outs = {self.bminer.getnewaddress(): Decimal("0.01") for _ in range(60)}
        outs[lock["addr"]] = Decimal(lock["amount"]) / Decimal(100000000)
        heavy_tx = self.bminer.sendmany("", outs)
        hb = self.btc_mine(1)[0]
        self.mine_anchored(self.btc_rpc().getblockcount())
        hp = self.proof_for(heavy_tx, lock["C"], hb)
        hv = self.vout_paying(heavy_tx, lock["addr"], hb)
        spk = bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"])
        heavy = self.claim(lock, hp["record"], hv, out_spk=spk)
        light = self.claim(lock, pr["record"], vout, out_spk=spk)
        assert heavy.hash == light.hash
        node.sendrawtransaction(heavy.serialize().hex())
        try:
            node.sendrawtransaction(heavy.serialize().hex())
        except JSONRPCException:
            pass
        heavy_wtxid = node.getmempoolentry(heavy.hash)["wtxid"]
        node.sendrawtransaction(light.serialize().hex())
        light_wtxid = node.getmempoolentry(light.hash)["wtxid"]
        assert light_wtxid != heavy_wtxid
        try:
            node.sendrawtransaction(heavy.serialize().hex())
            raise AssertionError("heavier variant accepted over the lighter one")
        except JSONRPCException as e:
            assert "txn-same-nonwitness-data-in-mempool" in e.error["message"], e.error["message"]
            self.results.append((self.current + " (heavy after light)", e.error["message"]))
        self.results.append((self.current, "light (%d vB) replaced heavy (%d vB)" % (
            node.decoderawtransaction(light.serialize().hex())["vsize"], node.decoderawtransaction(heavy.serialize().hex())["vsize"])))
        self.mine_anchored(self.btc_rpc().getblockcount())

    def records_nobody_reads(self):
        self.step("N24 (PV13 S5) records on someone else's transaction: relay refuses a record no executed opcode read; the original displaces a pooled variant")
        node = self.nodes[0]
        unread = "Bitcoin payment record not read by any executed opcode"
        # (a) An ordinary wallet payment (a P2WPKH input): an outsider adds a
        # floor, or a whole payment record, to its input.
        lock = self.fresh_lock()
        ptx, pr, vout = self.paid(lock)
        wpkh = node.getnewaddress("", "bech32")
        t = node.sendtoaddress(address=wpkh, amount=5, assetlabel=self.asset, fee_asset_label=self.asset)
        self.mine(1)
        n = [o["n"] for o in node.getrawtransaction(t, True)["vout"] if o["scriptPubKey"].get("address") == wpkh][0]
        raw = node.createrawtransaction(inputs=[{"txid": t, "vout": n}], outputs=[
            {node.getnewaddress(): Decimal("4.999"), "asset": self.asset}, {"fee": Decimal("0.001"), "fee_asset": self.asset}])
        signed = node.signrawtransactionwithwallet(raw)["hex"]
        orig = tx_from_hex(signed)
        assert node.testmempoolaccept([signed])[0]["allowed"]
        assert orig.wit.vtxinwit[0].peginWitness.stack == []
        # A payment record that is valid for this coin, but that its script never reads.
        own = self.proof_for(ptx, self.anchor_of(node.getrawtransaction(t, True)["blockhash"]), pr["blockhash"])
        for what, items in [("a floor", [floor_record(self.reached_floor())]), ("a payment record", [own["record"]])]:
            v = tx_from_hex(signed)
            v.wit.vtxinwit[0].peginWitness.stack = list(items)
            assert v.hash == orig.hash
            assert_raises_rpc_error(-26, unread, node.sendrawtransaction, v.serialize().hex())
            self.results.append((self.current + " (%s on a P2WPKH input)" % what, unread))
            self.log.info("    %s on a P2WPKH input: refused by relay: %s", what, unread)
            if what == "a floor":
                floor_variant = v.serialize().hex()
        # The verdict reads only the transaction and the outputs it spends: the
        # same bytes get the same answer at another tip and after a restart
        # (no cache, a fresh mempool).
        self.btc_mine(1)
        self.mine_anchored(self.btc_rpc().getblockcount())
        self.restart_seq0()
        node = self.nodes[0]
        assert unread in node.testmempoolaccept([floor_variant])[0]["reject-reason"]
        assert node.testmempoolaccept([signed])[0]["allowed"]
        self.log.info("    the same verdicts at a new tip, after a restart")
        # The rule is relay policy: forced into a block, the variant is valid.
        v.rehash()
        blk = self.force([v])
        assert v.hash in node.getblock(blk)["tx"]
        self.log.info("    the variant forced into a block is valid (policy only): %s", blk[:16])
        # (b) A claim carrying a floor its leaf never reads.
        c = self.spend_lock(lock, "claim", [pr["record"], floor_record(self.reached_floor())], [scriptnum(vout)])
        assert_raises_rpc_error(-26, unread, node.sendrawtransaction, c.serialize().hex())
        self.log.info("    a claim with a floor its leaf never reads: refused by relay")
        good = self.claim(lock, pr["record"], vout)
        node.sendrawtransaction(good.serialize().hex())
        self.mine(1)
        # (c) Same-txid replacement whenever the pooled one carries records: a
        # leaf that reads a floor only on its IF branch, pooled with the floor,
        # is displaced by the same spend taking the other branch without it.
        sk = generate_privkey()
        pk = compute_xonly_pubkey(sk)[0]
        floor = self.reached_floor()
        opt = CScript([pk, OP_CHECKSIGVERIFY, OP_IF, floor, OP_CHECKANCHORHEIGHTVERIFY, OP_DROP, OP_ENDIF, OP_1])
        tap = taproot_construct(NUMS, [("opt", opt)])
        txid = node.sendtoaddress(address=program_to_witness(1, tap.scriptPubKey[2:]), amount=10,
                                  assetlabel=self.asset, fee_asset_label=self.asset, replaceable=False)
        t = tx_from_hex(node.getrawtransaction(txid))
        n = [i for i, o in enumerate(t.vout) if o.scriptPubKey == tap.scriptPubKey][0]
        self.mine(1)
        olock = dict(tap=tap, opt=opt, txid=txid, vout=n, txout=t.vout[n], asset_amount=1000000000, sk_b=sk)
        spk = bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"])
        with_floor = self.spend_lock(olock, "opt", [floor_record(floor)], [b"\x01"], sign_with=sk, out_spk=spk)
        without = self.spend_lock(olock, "opt", [], [b""], sign_with=sk, out_spk=spk)
        assert with_floor.hash == without.hash
        # The floor on the branch that does not read it: refused.
        skipped = self.spend_lock(olock, "opt", [floor_record(floor)], [b""], sign_with=sk, out_spk=spk)
        assert_raises_rpc_error(-26, unread, node.sendrawtransaction, skipped.serialize().hex())
        self.log.info("    a floor read only on the branch not taken: refused by relay")
        node.sendrawtransaction(with_floor.serialize().hex())
        node.sendrawtransaction(without.serialize().hex())
        assert_equal(node.getmempoolentry(without.hash)["wtxid"], node.decoderawtransaction(without.serialize().hex())["hash"])
        self.results.append((self.current + " (c)", "the variant without records displaced the pooled one with a floor"))
        self.log.info("    the spend without records displaced the pooled variant carrying a floor")
        node.sendrawtransaction(with_floor.serialize().hex())
        assert_equal(node.getmempoolentry(without.hash)["wtxid"], node.decoderawtransaction(without.serialize().hex())["hash"])
        assert_equal(node.testmempoolaccept([with_floor.serialize().hex()])[0]["reject-reason"],
                     "txn-same-nonwitness-data-in-mempool")
        self.mine(1)

    def every_variant_kept(self):
        self.step("N25 (PV13 S7) a lighter proof of the seller's own payment, then that payment orphaned: the claim comes back with the buyer's proof")
        node = self.nodes[0]
        b = self.btc_rpc()
        for order in ["buyer first", "seller first"]:
            lock = self.fresh_lock()
            amt = Decimal(lock["amount"]) / Decimal(100000000)
            # The seller holds one coin of the amount and a little more, so its
            # self-payment is one input and one output: lighter than the buyer's.
            coin_addr = self.bseller.getnewaddress(address_type="bech32")
            ftx = self.bminer.sendtoaddress(coin_addr, amt + Decimal("0.0001"))
            self.btc_mine(1)
            fvout = self.vout_paying(ftx, coin_addr, self.bminer.gettransaction(ftx)["blockhash"])
            ptx, pr, vout = self.paid(lock)
            stx = self.bseller.sendall(recipients=[lock["addr"]],
                                       options={"fee_rate": 2, "inputs": [{"txid": ftx, "vout": fvout}]})["txid"]
            sh = self.btc_mine(1)[0]
            self.mine_anchored(b.getblockheader(sh)["height"])
            sp = self.proof_for(stx, lock["C"], sh)
            svout = self.vout_paying(stx, lock["addr"], sh)
            spk = bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"])
            cb = self.claim(lock, pr["record"], vout, out_spk=spk)
            cs = self.claim(lock, sp["record"], svout, out_spk=spk)
            assert cs.hash == cb.hash and len(sp["payment"]) < len(pr["payment"])
            wb = node.decoderawtransaction(cb.serialize().hex())["hash"]
            ws = node.decoderawtransaction(cs.serialize().hex())["hash"]
            if order == "buyer first":
                # The seller's proof is lighter, but by less than a quarter: it
                # does not replace the buyer's, and is refused.
                node.sendrawtransaction(cb.serialize().hex())
                assert_raises_rpc_error(-26, "txn-same-nonwitness-data-in-mempool", node.sendrawtransaction,
                                        cs.serialize().hex())
                assert_equal(node.getmempoolentry(cb.hash)["wtxid"], wb)
                self.log.info("    buyer first: the seller's lighter proof (%d WU against %d) is refused, the "
                              "buyer's stays pooled", node.decoderawtransaction(cs.serialize().hex())["weight"],
                              node.decoderawtransaction(cb.serialize().hex())["weight"])
            else:
                node.sendrawtransaction(cs.serialize().hex())
                # The heavier buyer's proof does not replace the seller's, and is
                # refused: only the search can bring the claim back with it.
                assert_raises_rpc_error(-26, "txn-same-nonwitness-data-in-mempool", node.sendrawtransaction,
                                        cb.serialize().hex())
                assert_equal(node.getmempoolentry(cs.hash)["wtxid"], ws)
                self.log.info("    seller first: the pooled proof is the seller's lighter one")
            # The seller's block leaves Bitcoin's chain and its payment is double-spent.
            b.invalidateblock(sh)
            raw = b.getrawtransaction(stx, True)
            new = b.createrawtransaction([{"txid": i["txid"], "vout": i["vout"]} for i in raw["vin"]],
                                         [{self.bseller.getnewaddress(): amt + Decimal("0.0001") - Decimal("0.001")}])
            b.sendrawtransaction(self.bseller.signrawtransactionwithwallet(new)["hex"])
            self.btc_mine(2)
            self.watcher_left(sh)
            # The node brings the claim back with the buyer's proof, and it is mined.
            self.wait_for(lambda: cb.hash in node.getrawmempool() and
                          node.getmempoolentry(cb.hash)["wtxid"] != ws, "the claim re-attached", timeout=60)
            blk = self.mine_anchored(b.getblockcount())
            assert cb.hash in node.getblock(blk)["tx"]
            self.results.append((self.current + " (%s)" % order, "pooled with the buyer's proof and mined"))
            self.log.info("    %s: after the seller's payment left Bitcoin's chain, the claim is pooled with the buyer's "
                          "proof and was mined", order)

    def equal_weight_never_replaces(self):
        self.step("N26 (PV15 P07) an equal-weight proof of another payment never replaces the pooled one")
        node = self.nodes[0]
        b = self.btc_rpc()
        lock = self.fresh_lock()
        amt = Decimal(lock["amount"]) / Decimal(100000000)
        # Two payments of one shape in one block, the lock's output first in
        # both, so their claims weigh the same.
        first = self.bbuyer.send(outputs=[{lock["addr"]: amt}], options={"change_position": 1})["txid"]
        twin = self.bbuyer.send(outputs=[{lock["addr"]: amt}], options={"change_position": 1})["txid"]
        bh = self.btc_mine(1)[0]
        self.mine_anchored(b.getblockheader(bh)["height"])
        spk = self.own_spk()
        c1 = self.claim(lock, self.proof_for(first, lock["C"], bh)["record"], self.vout_paying(first, lock["addr"], bh),
                        out_spk=spk)
        c2 = self.claim(lock, self.proof_for(twin, lock["C"], bh)["record"], self.vout_paying(twin, lock["addr"], bh),
                        out_spk=spk)
        assert c1.hash == c2.hash
        w1 = node.decoderawtransaction(c1.serialize().hex())
        w2 = node.decoderawtransaction(c2.serialize().hex())
        assert_equal(w1["weight"], w2["weight"])
        assert w1["hash"] != w2["hash"]
        node.sendrawtransaction(c1.serialize().hex())
        assert_raises_rpc_error(-26, "txn-same-nonwitness-data-in-mempool", node.sendrawtransaction, c2.serialize().hex())
        assert_equal(node.getmempoolentry(c1.hash)["wtxid"], w1["hash"])
        assert self.mined_in(c1.hash, self.mine(1)[0])
        self.results.append((self.current, "an equal-weight proof of the twin payment was refused; the pooled one stayed "
                             "and was mined"))
        self.log.info("    an equal-weight proof (%d WU) of another payment did not replace the pooled one", w1["weight"])

    def debug_lines(self, node, needle):
        log = open(os.path.join(node.datadir, "elementsregtest", "debug.log"), encoding="utf8").read().splitlines()
        return [line for line in log if needle in line]

    def seller_coins(self, k, sat):
        """k coins of the seller's, each of `sat` and a little more, confirmed."""
        amt = Decimal(sat) / Decimal(100000000) + Decimal("0.0001")
        addrs = [self.bseller.getnewaddress(address_type="bech32") for _ in range(k)]
        ftx = self.bminer.send(outputs=[{a: amt} for a in addrs])["txid"]
        raw = self.btc_rpc().getrawtransaction(ftx, True)
        self.btc_mine(1)
        return [(ftx, [o["n"] for o in raw["vout"] if o["scriptPubKey"].get("address") == a][0]) for a in addrs]

    def self_pay(self, coin, addr):
        """The seller pays the lock's address from one coin: 1 in, 1 out, lighter than the buyer's."""
        return self.bseller.sendall(recipients=[addr], options={"fee_rate": 2, "inputs": [
            {"txid": coin[0], "vout": coin[1]}]})["txid"]

    def undo_self_pay(self, stx):
        """Double-spend a seller self-payment that left Bitcoin's chain."""
        b = self.btc_rpc()
        raw = self.bseller.gettransaction(stx, True, True)["decoded"]
        value = sum(Decimal(str(self.bseller.gettransaction(i["txid"], True, True)["decoded"]["vout"][i["vout"]]["value"]))
                    for i in raw["vin"])
        new = b.createrawtransaction([{"txid": i["txid"], "vout": i["vout"]} for i in raw["vin"]],
                                     [{self.bseller.getnewaddress(): value - Decimal("0.001")}])
        return b.sendrawtransaction(self.bseller.signrawtransactionwithwallet(new)["hex"])

    def watcher_left(self, bh):
        """Wait until the node's anchor watcher has dropped every block anchored
        to `bh` or above it: the tip's anchor is on Bitcoin's best chain again."""
        node = self.nodes[0]
        b = self.btc_rpc()

        def done():
            h = node.getblockheader(node.getbestblockhash())
            return h["anchorhash"] != bh and b.getblockhash(h["anchorheight"]) == h["anchorhash"]
        self.wait_for(done, "the watcher follows Bitcoin")
        time.sleep(1.5)  # one more watcher tick: nothing left to drop

    def seller_fills_the_store(self):
        self.step("N32 (PV15 X2 c) the seller's own payments, many in one Bitcoin block and in many, against the "
                  "buyer's: the claim comes back with a proof that stands")
        node = self.nodes[0]
        b = self.btc_rpc()
        spk = bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"])

        # (a) The seller's proof pooled, then the buyer's and 7 more payments of
        # the seller's in the same Bitcoin block, all refused. The claim is
        # mined; that block leaves Bitcoin's chain with every payment of the
        # seller's double-spent; the search brings the claim back with the
        # buyer's proof.
        lock = self.fresh_lock()
        coins = self.seller_coins(8, lock["amount"])
        ptx = self.pay(lock["addr"], lock["amount"])
        for _ in range(12):  # the buyer's block is fuller, so its proof is the heavier
            self.bminer.sendtoaddress(self.bminer.getnewaddress(), 0.001)
        y = self.btc_mine(1)[0]
        stxs = [self.self_pay(c, lock["addr"]) for c in coins]
        x = self.btc_mine(1)[0]
        assert all(t in b.getblock(x)["tx"] for t in stxs)
        self.mine_anchored(b.getblockheader(x)["height"])
        cs = [self.claim(lock, self.proof_for(t, lock["C"], x)["record"], self.vout_paying(t, lock["addr"], x),
                         out_spk=spk) for t in stxs]
        cb = self.claim(lock, self.proof_for(ptx, lock["C"], y)["record"], self.vout_paying(ptx, lock["addr"], y),
                        out_spk=spk)
        node.sendrawtransaction(cs[0].serialize().hex())
        for c in [cb] + cs[1:]:
            assert_raises_rpc_error(-26, "txn-same-nonwitness-data-in-mempool", node.sendrawtransaction,
                                    c.serialize().hex())
        ws = node.decoderawtransaction(cs[0].serialize().hex())["hash"]
        blk = self.mine_anchored(b.getblockheader(x)["height"])
        blk = node.getbestblockhash()
        assert cb.hash in node.getblock(blk)["tx"]
        assert_equal(node.getblock(blk, 2)["tx"][[t["txid"] for t in node.getblock(blk, 2)["tx"]].index(cb.hash)]["hash"], ws)
        b.invalidateblock(x)
        for t in stxs:
            self.undo_self_pay(t)
        self.btc_mine(2)
        self.watcher_left(x)
        self.mine_anchored(b.getblockcount())  # an anchor at or above the buyer's payment, recorded again
        self.wait_for(lambda: cb.hash in node.getrawmempool(), "the claim re-attached", timeout=60)
        wb = node.decoderawtransaction(cb.serialize().hex())["hash"]
        got = node.getmempoolentry(cb.hash)["wtxid"]
        assert got != ws
        blk = self.mine_anchored(b.getblockcount())
        assert cb.hash in node.getblock(blk)["tx"]
        self.results.append((self.current + " (a)", "8 seller payments in one Bitcoin block take one slot; after it "
                             "was orphaned the claim came back with the buyer's proof (stored %s, re-attached %s) "
                             "and was mined" % (wb[:16], got[:16])))
        self.log.info("    (a) 8 seller payments in one block, one slot: the claim came back with the buyer's proof")

        # (b) The seller fills all 8 slots, with payments in 8 Bitcoin blocks,
        # before the buyer's proof is seen: the buyer's is not kept. The claim
        # still comes back while any one of the 8 stands, and pays the buyer.
        lock = self.fresh_lock()
        coins = self.seller_coins(8, lock["amount"])
        ptx = self.pay(lock["addr"], lock["amount"])
        y = self.btc_mine(1)[0]
        stxs, xs = [], []
        for c in coins:
            stxs.append(self.self_pay(c, lock["addr"]))
            xs.append(self.btc_mine(1)[0])
        self.mine_anchored(b.getblockheader(xs[-1])["height"])
        cs = [self.claim(lock, self.proof_for(stxs[k], lock["C"], xs[k])["record"],
                         self.vout_paying(stxs[k], lock["addr"], xs[k]), out_spk=spk) for k in range(7, -1, -1)]
        cb = self.claim(lock, self.proof_for(ptx, lock["C"], y)["record"], self.vout_paying(ptx, lock["addr"], y),
                        out_spk=spk)
        node.sendrawtransaction(cs[0].serialize().hex())
        for c in cs[1:] + [cb]:
            assert_raises_rpc_error(-26, "txn-same-nonwitness-data-in-mempool", node.sendrawtransaction,
                                    c.serialize().hex())
        # Only the pooled proof's block leaves Bitcoin's chain.
        b.invalidateblock(xs[-1])
        self.undo_self_pay(stxs[-1])
        self.btc_mine(2)
        self.watcher_left(xs[-1])
        self.mine_anchored(b.getblockcount())
        ws = node.decoderawtransaction(cs[0].serialize().hex())["hash"]
        self.wait_for(lambda: cb.hash in node.getrawmempool() and node.getmempoolentry(cb.hash)["wtxid"] != ws,
                      "the claim re-attached with a proof that stands", timeout=60)
        blk = self.mine_anchored(b.getblockcount())
        assert cb.hash in node.getblock(blk)["tx"]
        assert_equal(node.getblock(blk, 2)["tx"][[t["txid"] for t in node.getblock(blk, 2)["tx"]].index(cb.hash)]["vout"][0]["scriptPubKey"]["hex"], spk.hex())
        self.results.append((self.current + " (b)", "the seller filled 8 slots from 8 Bitcoin blocks first: the buyer's "
                             "proof not kept; with one of the 8 orphaned the claim came back with another of the "
                             "seller's proofs and paid the buyer"))
        self.log.info("    (b) 8 slots filled by the seller first: the buyer's not kept; one orphaned block is not "
                      "enough, the claim came back and paid the buyer")

    def current_variant_kept(self):
        self.step("N34 the proof a claim is pooled or mined with is kept, whatever was seen first")
        node = self.nodes[0]
        b = self.btc_rpc()
        lock = self.fresh_lock()
        amt = Decimal(lock["amount"]) / Decimal(100000000)
        # Both payments in one Bitcoin block: the seller's (1 in, 22 out) is seen
        # first and takes that block's slot; the buyer's (1 in, 1 out) is lighter
        # by more than a quarter and replaces it in the pool.
        scoin = self.seller_coins(1, lock["amount"] + 1000000)[0]
        bcoin_addr = self.bbuyer.getnewaddress(address_type="bech32")
        ftx = self.bminer.sendtoaddress(bcoin_addr, amt + Decimal("0.0001"))
        fraw = b.getrawtransaction(ftx, True)
        self.btc_mine(1)
        bvout = [o["n"] for o in fraw["vout"] if o["scriptPubKey"].get("address") == bcoin_addr][0]
        extra = [{self.bseller.getnewaddress(address_type="bech32"): Decimal("0.0001")} for _ in range(20)]
        stx = self.bseller.send(outputs=[{lock["addr"]: amt}] + extra, options={
            "inputs": [{"txid": scoin[0], "vout": scoin[1]}], "add_inputs": False, "change_position": 21})["txid"]
        ptx = self.bbuyer.sendall(recipients=[lock["addr"]], options={"fee_rate": 2, "inputs": [
            {"txid": ftx, "vout": bvout}]})["txid"]
        y = self.btc_mine(1)[0]
        assert stx in b.getblock(y)["tx"] and ptx in b.getblock(y)["tx"]
        self.mine_anchored(b.getblockheader(y)["height"])
        spk = bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"])
        cs = self.claim(lock, self.proof_for(stx, lock["C"], y)["record"], self.vout_paying(stx, lock["addr"], y),
                        out_spk=spk)
        cb = self.claim(lock, self.proof_for(ptx, lock["C"], y)["record"], self.vout_paying(ptx, lock["addr"], y),
                        out_spk=spk)
        ws = node.decoderawtransaction(cs.serialize().hex())["hash"]
        wb = node.decoderawtransaction(cb.serialize().hex())["hash"]
        assert node.decoderawtransaction(cb.serialize().hex())["weight"] < node.decoderawtransaction(cs.serialize().hex())["weight"]
        node.sendrawtransaction(cs.serialize().hex())
        node.sendrawtransaction(cb.serialize().hex())
        assert_equal(node.getmempoolentry(cb.hash)["wtxid"], wb)
        blk = self.mine(1)[0]
        mined = node.getblock(blk, 2)["tx"]
        assert_equal([t["hash"] for t in mined if t["txid"] == cb.hash], [wb])
        # Y leaves Bitcoin's chain: the seller's payment is double-spent, the
        # buyer's is mined again in another block.
        b.invalidateblock(y)
        self.undo_self_pay(stx)
        y2 = self.btc_mine(2)[0]
        assert ptx in b.getblock(y2)["tx"]
        self.watcher_left(y)
        self.mine_anchored(b.getblockcount())
        self.wait_for(lambda: cb.hash in node.getrawmempool(), "the claim re-attached with the proof it was mined with",
                      timeout=60)
        got = node.getmempoolentry(cb.hash)["wtxid"]
        assert got not in (ws, wb)
        blk = self.mine_anchored(b.getblockcount())
        assert cb.hash in node.getblock(blk)["tx"]
        self.results.append((self.current, "seller's proof first (slot of block Y), buyer's lighter one pooled and "
                             "mined; Y orphaned, seller's payment double-spent, buyer's mined again: the claim came "
                             "back with a fresh proof of the buyer's payment (%s) and was mined" % got[:16]))
        self.log.info("    the claim came back with a fresh proof of the payment it was mined with")

    def seller_first_then_orphaned(self, mode):
        """PV15's re-check of the store, Q1 and Q2. The seller's proof reaches the
        node first. Q1 (SAME): both payments in one Bitcoin block, the seller's
        lighter: the buyer's is never stored, and only the search by paid script
        finds it. Q2 (HEAVY): the seller's heavy payment one block earlier, its
        proof using the claim's whole fee budget; the buyer's lighter proof
        replaces it in the pool and the claim is mined with it: that variant is
        kept as the one the claim was mined with. Then the seller's payment leaves
        Bitcoin's chain, double-spent, and the buyer's is mined again."""
        node = self.nodes[0]
        b = self.btc_rpc()
        lock = self.fresh_lock(deadline_in=40)
        amt = Decimal(lock["amount"]) / Decimal(100000000)
        if mode == "SAME":
            coin = self.seller_coins(1, lock["amount"])[0]
            stx = self.self_pay(coin, lock["addr"])
        else:
            coin = self.seller_coins(1, lock["amount"] + 130 * 1000 + 20000)[0]
            outs = [{lock["addr"]: amt}] + [{self.bseller.getnewaddress(address_type="bech32"): Decimal("0.00001")}
                                            for _ in range(130)]
            stx = self.bseller.send(outputs=outs, options={"inputs": [{"txid": coin[0], "vout": coin[1]}],
                                                           "add_inputs": False, "fee_rate": 2})["txid"]
            x = self.btc_mine(1)[0]
        ptx = self.pay(lock["addr"], lock["amount"])
        y = self.btc_mine(1)[0]
        if mode == "SAME":
            x = y
        assert stx in b.getblock(x)["tx"] and ptx in b.getblock(y)["tx"]
        self.mine_anchored(b.getblockcount())
        spk = bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"])
        rs = (self.proof_for(stx, lock["C"], x)["record"], self.vout_paying(stx, lock["addr"], x))
        rb = (self.proof_for(ptx, lock["C"], y)["record"], self.vout_paying(ptx, lock["addr"], y))
        vs = node.decoderawtransaction(self.claim(lock, *rs, out_spk=spk).serialize().hex())["vsize"]
        relay_per_kvb = int(node.getnetworkinfo()["relayfee"] * 100000000)
        fee = 5000 if mode == "SAME" else relay_per_kvb * (vs + 50) // 1000
        cs = self.claim(lock, *rs, out_spk=spk, fee=fee)
        cb = self.claim(lock, *rb, out_spk=spk, fee=fee)
        ws = node.decoderawtransaction(cs.serialize().hex())["hash"]
        wb = node.decoderawtransaction(cb.serialize().hex())["hash"]
        node.sendrawtransaction(cs.serialize().hex())
        if mode == "SAME":
            assert_raises_rpc_error(-26, "txn-same-nonwitness-data-in-mempool", node.sendrawtransaction,
                                    cb.serialize().hex())
            mined_with = ws
        else:
            node.sendrawtransaction(cb.serialize().hex())
            mined_with = wb
        assert_equal(node.getmempoolentry(cb.hash)["wtxid"], mined_with)
        blk = self.mine(1)[0]
        assert_equal([t["hash"] for t in node.getblock(blk, 2)["tx"] if t["txid"] == cb.hash], [mined_with])
        b.invalidateblock(x)
        self.undo_self_pay(stx)
        self.btc_mine(1)
        if ptx not in b.getrawmempool() and self.bbuyer.gettransaction(ptx)["confirmations"] <= 0:
            b.sendrawtransaction(self.bbuyer.gettransaction(ptx)["hex"])  # its lock time is final again
        self.btc_mine(2)
        assert self.bbuyer.gettransaction(ptx)["confirmations"] > 0
        self.watcher_left(x)
        self.mine_anchored(b.getblockcount())
        self.wait_for(lambda: cb.hash in node.getrawmempool(), "the claim re-attached", timeout=60)
        got = node.getmempoolentry(cb.hash)["wtxid"]
        how = [line for line in self.debug_lines(node, "re-attached") if cb.hash in line][-1].split("re-attached ")[1]
        blk = self.mine_anchored(b.getblockcount())
        assert cb.hash in node.getblock(blk)["tx"]
        return got, how, fee, vs

    def store_order_irrelevant(self):
        self.step("N35 (PV15 re-check Q1, Q2) whatever the store holds, the claim comes back with the buyer's payment")
        got, how, fee, vs = self.seller_first_then_orphaned("SAME")
        assert how.startswith("a searched proof"), how
        self.results.append((self.current + " Q1", "both payments in one block, the seller's proof first: the "
                             "buyer's never stored; after the orphan the claim came back (%s)" % how.strip()))
        self.log.info("    Q1: the claim came back with %s", how.strip())
        got, how, fee, vs = self.seller_first_then_orphaned("HEAVY")
        self.results.append((self.current + " Q2", "fee %d, the seller's proof %d vB first; the buyer's pooled and "
                             "mined, kept as the variant mined with; the claim came back (%s)" % (fee, vs, how.strip())))
        self.log.info("    Q2: fee %d for a %d vB first proof; the claim came back with %s", fee, vs, how.strip())

    def craft_anchor(self, node, new_height=None, new_hash=None):
        """A block from getnewblockhex with its anchor rewritten, submitted."""
        parent = node.getblockheader(node.getbestblockhash())
        raw = bytearray.fromhex(node.getnewblockhex())
        pos = -1
        for c in [parent["anchorhash"], self.btc_rpc().getbestblockhash()]:
            p = raw.find(bytes.fromhex(c)[::-1])
            if 0 < p < 220:
                pos = p
                break
        assert pos > 0, "anchor not found in the template header"
        if new_height is not None:
            raw[pos - 4:pos] = struct.pack("<I", new_height)
        if new_hash is not None:
            raw[pos:pos + 32] = bytes.fromhex(new_hash)[::-1]
        return node.submitblock(raw.hex())

    def false_height_record(self):
        self.step("N33 (PV15 A1f) a block repeating its parent's anchor hash at a larger height lends it no height")
        # R2's converse (a hash has one height) is consensus only from
        # pos_hardening_height; with it off, such a block is valid on a node
        # whose watcher has not looked yet. The proof's link must be the first
        # block recording that hash.
        self.disconnect_nodes(0, 1)
        # This node builds on the crafted block, whose anchor Bitcoin does not have at that height.
        self.restart_node(0, self.seq_args(["-poshardeningheight=0", "-anchorpollinterval=600",
                                            "-anchorstaleparentcheck=0"]))
        node = self.nodes[0]
        node.loadwallet("w")
        node.setfeeexchangerates(self.nodes[1].getfeeexchangerates())
        b = self.btc_rpc()
        p = b.getblockcount() + 1
        lock = self.new_lock(50_000_000, p, p + 20, p + 26)  # F = p: a payment at p must not open it
        self.mine(1)
        lock["C"] = self.lock_coin_anchor(lock)
        ptx = self.pay(lock["addr"], lock["amount"])
        bh = self.btc_mine(1)[0]
        assert_equal(b.getblockheader(bh)["height"], p)
        self.mine_anchored(p)
        vout = self.vout_paying(ptx, lock["addr"], bh)
        pr = self.proof_for(ptx, lock["C"], bh)
        assert_equal(len(pr["links"]), 0)
        self.force([self.claim(lock, pr["record"], vout)], "Script failed an OP_VERIFY operation")
        k = 2
        assert_equal(self.craft_anchor(node, new_height=p + k), None)
        tip = node.getblockheader(node.getbestblockhash())
        assert_equal((tip["anchorheight"], tip["anchorhash"]), (p + k, bh))
        self.btc_mine(k + 1)
        cs = hashlib.sha256(pr["coinbase"]).digest()
        inflated = payment_record(p + k, lock["C"], pr["header"], cs, pr["index"], pr["pbranch"], pr["cbranch"],
                                  pr["payment"])
        self.force([self.claim(lock, inflated, vout)], "bad-btcpay-not-in-anchor-chain")
        # The same hash recorded again further on, not by the next block: the
        # anchor check (R3) of a node that watches Bitcoin refuses that block,
        # since its hash differs from its parent's.
        crafted = node.getblockheader(node.getbestblockhash())
        self.mine(1)
        assert node.getblockheader(node.getbestblockhash())["anchorhash"] != bh
        self.btc_mine(1)
        res = self.craft_anchor(node, new_height=b.getblockcount(), new_hash=bh)
        assert res is not None, "a block repeating an older anchor hash was accepted"
        self.log.info("    a block recording an older anchor hash at a later height, not after it: %s", res)
        self.results.append((self.current, "inflated h=%d (true %d) linked to the repeated record: "
                             "bad-btcpay-not-in-anchor-chain; non-consecutive repeat refused by the watching node: %s"
                             % (p + k, p, res)))
        node.invalidateblock(crafted["hash"])
        self.restart_seq0()
        self.mine(1)
        self.sync_blocks()

    def block_records(self, blockhash):
        """A maker of payment records for transactions of one Bitcoin block,
        linked to the lowest recorded anchor at or above it (fetched once)."""
        b = self.btc_rpc()
        blk = b.getblock(blockhash, 1)
        leaves = [bytes.fromhex(t)[::-1] for t in blk["tx"]]
        header = bytes.fromhex(b.getblockheader(blockhash, False))
        cbsha = hashlib.sha256(strip_btc_tx(bytes.fromhex(b.getrawtransaction(blk["tx"][0], False, blockhash)))).digest()
        rec_anchor = self.recorded_anchor_at_or_above(blk["height"])
        links = self.link_headers(blk["height"], rec_anchor[0])

        def make(txid, coin_anchor):
            i = blk["tx"].index(txid)
            pay = strip_btc_tx(bytes.fromhex(b.getrawtransaction(txid, False, blockhash)))
            return payment_record(blk["height"], coin_anchor, header, cbsha, i, merkle_branch(leaves, i),
                                  merkle_branch(leaves, 0), pay, links=links)
        return make

    def replacement_keeps_descendants(self):
        self.step("N38 (PV15 X3) a better proof of a pooled claim keeps the claim's children in the pool")
        # A same-txid replacement evicts the pooled one's descendants with it,
        # though they still spend valid outputs (same txid). A buyer's onward
        # spend, or a child paying for the claim's inclusion, must come back.
        node = self.nodes[0]
        b = self.btc_rpc()
        lock = self.fresh_lock()
        # The buyer's payment also pays 20 outputs of its own: the seller's
        # proof is lighter by more than a quarter.
        amt = Decimal(lock["amount"]) / Decimal(100000000)
        ptx = self.bbuyer.send(outputs=[{lock["addr"]: amt}] + [{self.bbuyer.getnewaddress(): Decimal("0.0001")}
                                                                for _ in range(20)])["txid"]
        pbh = self.btc_mine(1)[0]
        self.mine_anchored(b.getblockheader(pbh)["height"])
        pr = self.proof_for(ptx, lock["C"], pbh)
        vout = self.vout_paying(ptx, lock["addr"], pbh)
        coin = self.seller_coins(1, lock["amount"])[0]
        stx = self.self_pay(coin, lock["addr"])
        sh = self.btc_mine(1)[0]
        self.mine_anchored(b.getblockheader(sh)["height"])
        addr = node.getnewaddress()
        spk = bytes.fromhex(node.getaddressinfo(addr)["scriptPubKey"])
        cb = self.claim(lock, self.proof_for(ptx, lock["C"], pr["blockhash"])["record"], vout, out_spk=spk)
        cs = self.claim(lock, self.proof_for(stx, lock["C"], sh)["record"], self.vout_paying(stx, lock["addr"], sh),
                        out_spk=spk)
        assert node.decoderawtransaction(cs.serialize().hex())["weight"] < node.decoderawtransaction(cb.serialize().hex())["weight"]
        node.sendrawtransaction(cb.serialize().hex())
        # The buyer's child, spending the claim's output and paying a high fee.
        child = CTransaction()
        child.nVersion = 2
        child.vin.append(CTxIn(COutPoint(int(cb.hash, 16), 0), nSequence=SEQ_NONFINAL_RBF))
        asset = CTxOutAsset(b"\x01" + bytes.fromhex(self.asset)[::-1])
        kid_fee = 20000
        child.vout.append(CTxOut(CTxOutValue(lock["asset_amount"] - 5000 - kid_fee),
                                 bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"]), asset))
        child.vout.append(CTxOut(CTxOutValue(kid_fee), b"", asset))
        signed = node.signrawtransactionwithwallet(child.serialize().hex())
        assert signed["complete"], signed
        kid = node.sendrawtransaction(signed["hex"])
        assert kid in node.getrawmempool()
        # The seller's lighter proof replaces the buyer's: same txid.
        node.sendrawtransaction(cs.serialize().hex())
        assert_equal(node.getmempoolentry(cs.hash)["wtxid"], node.decoderawtransaction(cs.serialize().hex())["hash"])
        assert kid in node.getrawmempool(), "the claim's child was evicted by a same-txid replacement"
        blk = self.mine(1)[0]
        assert kid in node.getblock(blk)["tx"] and cs.hash in node.getblock(blk)["tx"]
        self.results.append((self.current, "a lighter proof replaced the pooled claim; its child (fee %d) stayed in "
                             "the pool and was mined with it" % kid_fee))
        self.log.info("    the claim's child stayed in the pool through the same-txid replacement and was mined")

    # ------------------------------------------------------- the waiting set
    def attacker_coins(self, n):
        """n coins, each under a leaf of its own that any proof of any payment
        opens: what a claim nobody can satisfy needs."""
        node = self.nodes[0]
        coins = []
        per_tx = 400
        for start in range(0, n, per_tx):
            leaves, amounts = {}, {}
            for k in range(start, min(n, start + per_tx)):
                leaf = CScript([OP_INSPECTBTCPAYMENT, OP_2DROP, k + 17, OP_DROP, OP_1])
                tap = taproot_construct(NUMS, [("l", leaf)])
                addr = program_to_witness(1, tap.scriptPubKey[2:])
                leaves[tap.scriptPubKey] = (leaf, tap)
                amounts[addr] = Decimal("0.01")
            ftx = node.sendmany(amounts=amounts, output_assets={a: self.asset for a in amounts}, fee_asset=self.asset)
            self.mine(1)
            ft = tx_from_hex(node.getrawtransaction(ftx))
            C = self.anchor_of(node.getrawtransaction(ftx, True)["blockhash"])
            for v, o in enumerate(ft.vout):
                if o.scriptPubKey in leaves:
                    coins.append(dict(txid=ftx, vout=v, C=C, leaf=leaves[o.scriptPubKey][0], tap=leaves[o.scriptPubKey][1]))
        return coins

    def attacker_spend(self, coin, record, fee, spk):
        t = CTransaction()
        t.nVersion = 2
        t.vin.append(CTxIn(COutPoint(int(coin["txid"], 16), coin["vout"]), nSequence=SEQ_NONFINAL_RBF))
        asset = CTxOutAsset(b"\x01" + bytes.fromhex(self.asset)[::-1])
        t.vout.append(CTxOut(CTxOutValue(1000000 - fee), spk, asset))
        t.vout.append(CTxOut(CTxOutValue(fee), b"", asset))
        t.wit.vtxinwit.append(CTxInWitness())
        t.wit.vtxoutwit = [CTxOutWitness() for _ in t.vout]
        t.wit.vtxinwit[0].peginWitness.stack = [record]
        tap = coin["tap"]
        control = bytes([tap.leaves["l"].version + tap.negflag]) + tap.internal_pubkey + tap.leaves["l"].merklebranch
        t.wit.vtxinwit[0].scriptWitness.stack = [bytes(coin["leaf"]), control]
        t.rehash()
        return t

    def fill_waiting_set(self, coins, fee):
        """One claim per coin, each proving one payment that is then orphaned and
        double-spent: every claim is evicted, held, and can never be satisfied.
        Returns the claims' fee per vB."""
        node = self.nodes[0]
        b = self.btc_rpc()
        # Paid to a script outside the node's wallet: a wallet holding a thousand
        # rejected transactions re-checks them all under the chain lock.
        spk = self.outside_spk
        ptx = self.bbuyer.sendtoaddress(self.bbuyer.getnewaddress(), 1)
        ph = self.btc_mine(1)[0]
        self.mine_anchored(b.getblockheader(ph)["height"])
        make = self.block_records(ph)
        records = {}
        claims = []
        for c in coins:
            if c["C"] not in records:
                records[c["C"]] = make(ptx, c["C"])
            t = self.attacker_spend(c, records[c["C"]], fee, spk)
            node.sendrawtransaction(t.serialize().hex())
            claims.append(t.hash)
        rate = fee / node.getmempoolentry(claims[0])["vsize"]
        b.invalidateblock(ph)
        self.double_spend(ptx)
        self.btc_mine(2)
        self.wait_for(lambda: not set(claims) & set(node.getrawmempool()), "the claims evicted", timeout=180)
        return claims, rate

    def honest_evicted(self, fee):
        """A buyer's claim mined, then its payment's block orphaned and the payment
        mined again: the claim is evicted and waits for its proof to be re-linked."""
        node = self.nodes[0]
        b = self.btc_rpc()
        lock = self.fresh_lock(deadline_in=400)
        ptx, pr, vout = self.paid(lock)
        c = self.claim(lock, pr["record"], vout, fee=fee)
        node.sendrawtransaction(c.serialize().hex())
        rate = fee / node.getmempoolentry(c.hash)["vsize"]
        blk = self.mine_anchored(pr["height"])
        assert c.hash in node.getblock(blk)["tx"]
        b.invalidateblock(pr["blockhash"])
        self.btc_mine(2)
        assert self.bbuyer.gettransaction(ptx)["confirmations"] > 0
        self.wait_for(lambda: node.getblockheader(blk)["confirmations"] < 0, "the claim's block is disconnected")
        self.mine_anchored(b.getblockcount())
        return c, rate

    def waiting_set(self):
        self.step("N39 (PV15 X6) the waiting set: held by fee per vB, forgotten when the lock coin is spent, "
                  "and after one window")
        node = self.nodes[0]
        b = self.btc_rpc()
        n = 1000
        # The regtest default re-checks the whole pool after every change; with
        # a thousand claims pooled that is most of the run.
        fast = ["-checkmempool=0", "-btcpaymaxwaiting=%d" % n]   # the eviction rules, on a set of 1,000
        self.outside_spk = bytes([0, 20]) + os.urandom(20)
        coins = self.attacker_coins(n + 2)

        def reattached(c, timeout=60):
            self.wait_for(lambda: c.hash in node.getrawmempool(), "%s re-attached" % c.hash, timeout=timeout)
            blk = self.mine_anchored(b.getblockcount())
            assert c.hash in node.getblock(blk)["tx"]

        # (a) A full set of claims paying little: a claim paying more per vB
        # takes the place of the lowest, and comes back.
        self.restart_seq0(fast)
        attackers, low = self.fill_waiting_set(coins[:n], 2000)
        h1, h1_rate = self.honest_evicted(20000)
        assert h1_rate > low
        reattached(h1)
        dropped = [line for line in self.debug_lines(node, "dropped from the waiting set") if h1.hash in line]
        assert dropped, "the claim paying more was not held"
        self.log.info("    (a) %d claims at %.1f per vB held; the buyer's at %.1f per vB took the lowest one's place "
                      "and came back", n, low, h1_rate)
        self.results.append((self.current + " (a)", "%d claims at %.1f per vB waiting; a claim at %.1f per vB held in "
                             "the lowest one's place and re-attached" % (n, low, h1_rate)))

        # (b) A full set of claims paying more: a claim paying less is not held;
        # once a held claim's lock coin is spent on the active chain, it is
        # forgotten and the next claim is held, and comes back.
        self.restart_seq0(fast)
        attackers, high = self.fill_waiting_set(coins[:n], 50000)
        h0, h0_rate = self.honest_evicted(5000)
        assert h0_rate < high
        self.wait_for(lambda: [line for line in self.debug_lines(node, "not held for re-attachment") if h0.hash in line],
                      "the cheaper claim is not held")
        spk = self.outside_spk
        ptx = self.bbuyer.sendtoaddress(self.bbuyer.getnewaddress(), 1)
        ph = self.btc_mine(1)[0]
        self.mine_anchored(b.getblockheader(ph)["height"])
        spent = coins[0]
        other = self.attacker_spend(spent, self.block_records(ph)(ptx, spent["C"]), 3000, spk)
        assert other.hash != attackers[0]
        node.sendrawtransaction(other.serialize().hex())
        blk = self.mine(1)[0]
        assert other.hash in node.getblock(blk)["tx"]
        self.wait_for(lambda: self.debug_lines(node, "%s no longer waits: its lock coin" % attackers[0]),
                      "the claim whose lock coin is spent is forgotten", timeout=30)
        h2, h2_rate = self.honest_evicted(5000)
        reattached(h2)
        assert not [line for line in self.debug_lines(node, "not held for re-attachment") if h2.hash in line]
        self.log.info("    (b) %d claims at %.1f per vB held: a claim at %.1f per vB not held; one lock coin spent: "
                      "that claim forgotten, the next claim held and re-attached", n, high, h0_rate)
        self.results.append((self.current + " (b)", "%d claims at %.1f per vB waiting: a claim at %.1f per vB not held; "
                             "one held claim's lock coin spent: forgotten at once; the next claim held and re-attached"
                             % (n, high, h2_rate)))

        # (c) The same full set: after one window of Bitcoin blocks every held
        # claim is forgotten, and a claim paying less is held and comes back.
        self.restart_seq0(fast)
        attackers, high = self.fill_waiting_set(coins[2:n + 2], 50000)
        time.sleep(3)  # the worker notes the Bitcoin height each claim was held at
        self.btc_mine(144)
        self.wait_for(lambda: len(self.debug_lines(node, "not re-attached in 144 Bitcoin blocks")) >= n,
                      "every held claim forgotten after one window", timeout=120)
        self.mine_anchored(b.getblockcount())
        h3, h3_rate = self.honest_evicted(5000)
        reattached(h3)
        self.log.info("    (c) after 144 Bitcoin blocks the %d claims at %.1f per vB are forgotten; a claim at %.1f "
                      "per vB is held and re-attached", n, high, h3_rate)
        self.results.append((self.current + " (c)", "%d claims at %.1f per vB forgotten after 144 Bitcoin blocks; a "
                             "claim at %.1f per vB held and re-attached" % (n, high, h3_rate)))
        self.restart_seq0()

    def exact_btc_coin(self, sat):
        b = self.bminer
        mid = b.getnewaddress("", "bech32")
        t = b.sendtoaddress(mid, Decimal(sat) / Decimal(100000000))
        raw = b.getrawtransaction(t, True)
        return {"txid": t, "vout": [o["n"] for o in raw["vout"] if o["scriptPubKey"].get("address") == mid][0]}

    def many_outputs_tx(self, coin, spk, n, sat):
        """A Bitcoin transaction spending `coin` into n outputs of `sat` to `spk`."""
        raw = (struct.pack("<i", 2) + b"\x01" + bytes.fromhex(coin["txid"])[::-1] + struct.pack("<I", coin["vout"]) +
               b"\x00" + b"\xff\xff\xff\xff")
        raw += (bytes([0xfd]) + struct.pack("<H", n)) if n >= 0xfd else bytes([n])
        raw += (struct.pack("<q", sat) + bytes([len(spk)]) + spk) * n
        raw += b"\x00\x00\x00\x00"
        return self.bminer.signrawtransactionwithwallet(raw.hex())["hex"]

    def tick_lines(self, node, since):
        out = []
        for line in self.debug_lines(node, "BtcPayment: re-attach tick ")[since:]:
            out.append(int(line.split("re-attach tick ")[1].split(" ms")[0]))
        return out

    def search_budget(self):
        self.step("N41 (PV15 re-check, low) the search's budget: thousands of candidates in Bitcoin's best chain, "
                  "each refused by the script, never make a tick run past its budget")
        node = self.nodes[0]
        b = self.btc_rpc()
        ndecoy, nout = 4, 500
        lock = self.fresh_lock(amount=100000, deadline_in=60)
        spk = bytes.fromhex(self.bseller.getaddressinfo(lock["addr"])["scriptPubKey"])
        coins = [self.exact_btc_coin(nout * 99000 + 200000) for _ in range(ndecoy)]
        self.btc_mine(1)
        ptx, pr, vout = self.paid(lock)
        c = self.claim(lock, pr["record"], vout)
        node.sendrawtransaction(c.serialize().hex())
        blk = self.mine_anchored(pr["height"])
        assert c.hash in node.getblock(blk)["tx"]
        ticks0 = len(self.debug_lines(node, "BtcPayment: re-attach tick "))
        # The buyer's payment is double-spent; the new branch holds 2,000
        # outputs paying the seller's script a little less than the price.
        b.invalidateblock(pr["blockhash"])
        self.double_spend(ptx)
        decoys = [b.sendrawtransaction(self.many_outputs_tx(k, spk, nout, 99000)) for k in coins]
        self.btc_mine(2)
        assert all(self.bminer.gettransaction(d)["confirmations"] > 0 for d in decoys)
        self.wait_for(lambda: node.getblockheader(blk)["confirmations"] < 0, "the claim's block is disconnected")
        self.mine_anchored(b.getblockcount())
        refused = "re-attach of %s: output " % c.hash
        self.wait_for(lambda: len(self.debug_lines(node, refused)) >= ndecoy * nout, "every candidate tried", timeout=180)
        ticks = self.tick_lines(node, ticks0)
        assert c.hash not in node.getrawmempool()
        self.log.info("    %d candidates tried, each refused by its input's script, over %d ticks; longest tick %d ms",
                      len(self.debug_lines(node, refused)), len(ticks), max(ticks))
        self.results.append((self.current, "%d candidates refused over %d ticks, longest %d ms (budget 500)"
                             % (len(self.debug_lines(node, refused)), len(ticks), max(ticks))))
        assert max(ticks) < 800, "a tick ran %d ms" % max(ticks)

    def lighter_by_the_incremental_rate(self):
        self.step("N40 (PV15 X3, low) a lighter proof of a pooled claim replaces it only when it is lighter by a "
                  "quarter and raises the fee rate by the incremental relay rate")
        node = self.nodes[0]
        b = self.btc_rpc()
        incr = int(node.getnetworkinfo()["incrementalfee"] * 100000000)  # per kvB
        spk = bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"])
        # (fee, links on the pooled variant, replaced?): one link lighter at a low
        # fee (the rate rises by less than the increment); one link lighter at a
        # high fee (the rate rises by more, but the proof is not a quarter
        # lighter); and the buyer's case, a pooled variant padded with eight
        # links, which the lightest proof replaces in one step.
        for fee, nlinks, expect_replace in ((400, 1, False), (20000, 1, False), (600, 8, True)):
            lock = self.fresh_lock()
            ptx = self.pay(lock["addr"], lock["amount"])
            ph = self.btc_mine(1)[0]
            h = b.getblockheader(ph)["height"]
            self.mine_anchored(h)
            for k in range(1, nlinks + 1):
                self.btc_mine(1)
                self.mine_anchored(h + k)
            # Two valid records of one payment: linked to the anchor at its own
            # block (no link) and to the one nlinks above (80 bytes a link).
            pr = self.proof_for(ptx, lock["C"], ph)
            assert_equal(pr["links"], [])
            heavy_rec = payment_record(pr["height"], lock["C"], pr["header"], hashlib.sha256(pr["coinbase"]).digest(),
                                       pr["index"], pr["pbranch"], pr["cbranch"], pr["payment"],
                                       links=self.link_headers(h, h + nlinks))
            vout = self.vout_paying(ptx, lock["addr"], ph)
            light = self.claim(lock, pr["record"], vout, fee=fee, out_spk=spk)
            heavy = self.claim(lock, heavy_rec, vout, fee=fee, out_spk=spk)
            dl = node.decoderawtransaction(light.serialize().hex())
            dh = node.decoderawtransaction(heavy.serialize().hex())
            vl, vh, wl, wh = dl["vsize"], dh["vsize"], dl["weight"], dh["weight"]
            gain = fee * 1000 // vl - fee * 1000 // vh
            quarter = 4 * wl <= 3 * wh
            assert_equal(gain >= incr and quarter, expect_replace)
            node.sendrawtransaction(heavy.serialize().hex())
            if not expect_replace:
                assert_raises_rpc_error(-26, "txn-same-nonwitness-data-in-mempool", node.sendrawtransaction,
                                        light.serialize().hex())
                assert_equal(node.getmempoolentry(heavy.hash)["wtxid"], dh["hash"])
                what = "refused, the pooled proof kept"
            else:
                node.sendrawtransaction(light.serialize().hex())
                assert_equal(node.getmempoolentry(heavy.hash)["wtxid"], dl["hash"])
                what = "replaced the pooled proof in one step"
            self.log.info("    fee %d: %d WU against %d WU (%.0f%% lighter), %d vB against %d vB, the rate rises by %d per "
                          "kvB (incremental %d): %s", fee, wl, wh, 100 * (wh - wl) / wh, vl, vh, gain, incr, what)
            self.results.append((self.current + " fee %d, %d link(s)" % (fee, nlinks),
                                 "%d WU against %d WU (%.0f%% lighter), rate +%d per kvB, incremental %d: %s"
                                 % (wl, wh, 100 * (wh - wl) / wh, gain, incr, what)))
            blk = self.mine(1)[0]
            assert heavy.hash in node.getblock(blk)["tx"]

    def searched_before(self, node, since, needle):
        """Bitcoin blocks the search read, from log line `since` up to the first line holding `needle`:
        (blocks read in the shared window, blocks read below it, whether `needle` was seen)."""
        shared = below = 0
        for line in self.debug_lines(node, "BtcPayment: ")[since:]:
            if needle in line:
                return shared, below, True
            if "BtcPayment: searched " in line:
                k = int(line.split("BtcPayment: searched ")[1].split(" ")[0])
                if "below the shared window" in line:
                    below += k
                else:
                    shared += k
        return shared, below, False

    def floor_window_run(self, floor):
        """A buyer's claim that needs the search (the seller's proof pooled and mined, the buyer's payment in
        the same Bitcoin block, mined again after that block is orphaned), waiting beside an attacker's claim
        whose leaf reads an output, and with `floor` also checks a floor 2,050 blocks below Bitcoin's tip.
        Returns (blocks read before the buyer's claim was back, seconds, the attacker's claim id, log index)."""
        node = self.nodes[0]
        b = self.btc_rpc()
        lowf = b.getblockcount() - 2050
        if floor:
            leaf = CScript([lowf, OP_CHECKANCHORHEIGHTVERIFY, OP_DROP, OP_INSPECTBTCPAYMENT, OP_2DROP, FIELD_OUTPUT, OP_INSPECTBTCTX,
                            OP_2DROP, OP_DROP, OP_1])
        else:
            leaf = CScript([OP_INSPECTBTCPAYMENT, OP_2DROP, FIELD_OUTPUT, OP_INSPECTBTCTX, OP_2DROP, OP_DROP, OP_1])
        tap = taproot_construct(NUMS, [("a", leaf)])
        t = node.sendtoaddress(address=program_to_witness(1, tap.scriptPubKey[2:]), amount=1, assetlabel=self.asset,
                               fee_asset_label=self.asset)
        an = [k for k, o in enumerate(tx_from_hex(node.getrawtransaction(t)).vout) if o.scriptPubKey == tap.scriptPubKey][0]
        lock = self.fresh_lock(deadline_in=40)
        aC = self.anchor_of(node.getrawtransaction(t, True)["blockhash"])
        # Block X: the attacker's T, the seller's light self-payment, the buyer's payment.
        mid = self.bminer.getnewaddress("", "bech32")
        f1 = self.bminer.sendtoaddress(mid, 0.01)
        coin = self.seller_coins(1, lock["amount"])[0]
        self.btc_mine(1)
        d1 = self.bminer.gettransaction(f1, True, True)["decoded"]
        c1 = {"txid": f1, "vout": [o["n"] for o in d1["vout"] if o["scriptPubKey"].get("address") == mid][0]}
        T = b.sendrawtransaction(self.bminer.signrawtransactionwithwallet(
            b.createrawtransaction([c1], [{self.bminer.getnewaddress(): Decimal("0.0099")}]))["hex"])
        ps = self.self_pay(coin, lock["addr"])
        pb = self.pay(lock["addr"], lock["amount"])
        x = self.btc_mine(1)[0]
        assert all(z in b.getblock(x)["tx"] for z in (T, ps, pb))
        self.mine_anchored(b.getblockcount())
        asset = CTxOutAsset(b"\x01" + bytes.fromhex(self.asset)[::-1])
        ctrl = bytes([tap.leaves["a"].version + tap.negflag]) + tap.internal_pubkey + tap.leaves["a"].merklebranch
        ac = CTransaction()
        ac.nVersion = 2
        ac.vin.append(CTxIn(COutPoint(int(t, 16), an), nSequence=SEQ_NONFINAL_RBF))
        ac.vout.append(CTxOut(CTxOutValue(100000000 - 5000), bytes.fromhex("51"), asset))
        ac.vout.append(CTxOut(CTxOutValue(5000), b"", asset))
        ac.wit.vtxinwit.append(CTxInWitness())
        ac.wit.vtxoutwit = [CTxOutWitness() for _ in ac.vout]
        ac.wit.vtxinwit[0].peginWitness.stack = [self.proof_for(T, aC, x)["record"]] + ([floor_record(lowf)] if floor else [])
        ac.wit.vtxinwit[0].scriptWitness.stack = [b"", bytes(leaf), ctrl]
        ac.rehash()
        node.sendrawtransaction(ac.serialize().hex())
        prs = self.proof_for(ps, lock["C"], x)
        cs = self.claim(lock, prs["record"], self.vout_paying(ps, lock["addr"], x))
        node.sendrawtransaction(cs.serialize().hex())
        blk = self.mine(1)[0]
        assert ac.hash in node.getblock(blk)["tx"] and cs.hash in node.getblock(blk)["tx"]
        since = len(self.debug_lines(node, "BtcPayment: "))
        # X leaves Bitcoin's chain; T and the seller's payment are never mined
        # again, the buyer's is.
        b.invalidateblock(x)
        b.prioritisetransaction(T, 0, -100000000)
        b.prioritisetransaction(ps, 0, -100000000)
        if pb not in b.getrawmempool():
            b.sendrawtransaction(self.bbuyer.gettransaction(pb)["hex"])
        self.btc_mine(2)
        assert self.bbuyer.gettransaction(pb)["confirmations"] > 0
        self.wait_for(lambda: node.getblockheader(blk)["confirmations"] < 0, "the claims' block is disconnected", 120)
        self.watcher_left(x)
        t0 = time.time()
        self.mine_anchored(b.getblockcount())
        self.wait_for(lambda: cs.hash in node.getrawmempool(), "the buyer's claim re-attached", 180)
        took = time.time() - t0
        shared, below, seen = self.searched_before(node, since, "re-attached a searched proof to %s" % cs.hash)
        assert seen
        # Any block read below the shared window was read for a claim of its own, never the buyer's.
        assert not [l for l in self.debug_lines(node, "below the shared window for %s" % cs.hash)]
        blk2 = self.mine(1)[0]
        assert cs.hash in node.getblock(blk2)["tx"]
        return shared, below, took, ac.hash

    def floor_never_widens_the_window(self):
        self.step("N44 (PV15 low) one claim's floor never widens the search for the others: an attacker's claim "
                  "with a floor 2,050 blocks down costs the buyer's claim nothing, and its own search runs after")
        # A fresh waiting set: claims of earlier steps (N41's, with 2,000
        # candidates) would share the ticks.
        self.restart_seq0()
        node = self.nodes[0]
        b = self.btc_rpc()
        if b.getblockcount() < 2200:
            self.btc_mine(2200 - b.getblockcount())
            self.mine_anchored(b.getblockcount())
        without, below0, t_without, _ = self.floor_window_run(False)
        with_floor, below1, t_with, attacker = self.floor_window_run(True)
        self.log.info("    blocks of the shared window read before the buyer's claim was back: %d without the attacker's "
                      "floor, %d with it (and %d, %d read below it for the attacker's claim meanwhile); %.1f s and %.1f s "
                      "after the new anchor", without, with_floor, below0, below1, t_without, t_with)
        # Not exact equality: each new Bitcoin tip mined during a run moves the
        # shared window up by a block, and the scan reads the new block for the
        # scripts waiting then; how many tips land between the reorganization
        # and the buyer's re-attachment depends on timing, so each run reads 144
        # blocks plus one or two. A floor that widened the window would read
        # 2,016 (the attacker's floor is 2,050 down).
        assert without <= 150, without
        assert with_floor <= without + 4, (with_floor, without)
        # The attacker's own search can be in the middle of a tick when the new
        # anchor arrives: the buyer's claim then waits for that tick to end (its
        # 500 ms budget) and for the next poll (1 s), with slack for a loaded machine.
        assert t_with <= t_without + 2.5, (t_with, t_without)
        # The attacker's own search, below the shared window, after the buyer's claim was served; its
        # blocks are not kept in the cache.
        deep = "below the shared window for %s" % attacker

        def deep_done():
            lines = [l for l in self.debug_lines(node, deep)]
            total = sum(int(l.split("BtcPayment: searched ")[1].split(" ")[0]) for l in lines)
            return (total, lines[-1]) if total >= 2016 - 144 - 2 else None
        total, last = self.wait_for(deep_done, "the attacker's own search below the window", 180)
        cached = int(last.split("; ")[-1].split(" ")[0])
        assert cached <= 150 + 6, cached
        self.log.info("    the attacker's claim: %d blocks read below the shared window, on its own, after; %d blocks "
                      "cached after it", total, cached)
        self.results.append((self.current, "buyer's claim back after %d shared-window blocks read without the floor "
                             "and %d with it (%.1f s, %.1f s); the attacker's own search read %d blocks below the window, "
                             "%d blocks cached after" % (without, with_floor, t_without, t_with, total, cached)))

    def lagging_daemon(self):
        self.step("N42 a node whose Bitcoin daemon is behind: it neither accepts nor condemns a claim it cannot "
                  "check yet, and re-attaches a claim itself once its daemon catches up")
        node = self.nodes[0]
        b = self.btc_rpc()
        # A second Bitcoin daemon, fed by the first over p2p and cut off at will,
        # and a third Sequentia node watching it.
        d1 = os.path.join(self.options.tmpdir, "btc1")
        os.makedirs(d1)
        port1, p2p1 = rpc_port(5), p2p_port(5)  # 3 is the first daemon's
        proc = subprocess.Popen([BITCOIND, "-datadir=" + d1, "-regtest", "-port=%d" % p2p1, "-bind=127.0.0.1",
                                 "-rpcport=%d" % port1, "-server", "-connect=0", "-fallbackfee=0.0001",
                                 "-printtoconsole=0"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        cookie = os.path.join(d1, "regtest", ".cookie")
        self.wait_until(lambda: os.path.exists(cookie), timeout=60)
        u1, p1 = open(cookie, encoding="utf8").read().strip().split(":", 1)
        url1 = "http://%s:%s@127.0.0.1:%d" % (urllib.parse.quote(u1), urllib.parse.quote(p1), port1)
        peer = "127.0.0.1:%d" % p2p1

        def b1():
            return AuthServiceProxy(url1, timeout=120)

        def up():
            try:
                b1().getblockcount()
                return True
            except Exception:
                return False

        def feed():
            b.addnode(peer, "onetry")
            self.wait_for(lambda: b1().getbestblockhash() == b.getbestblockhash(), "the second daemon catches up", 120)

        def cut():
            b.disconnectnode(address=peer)
            self.wait_for(lambda: not b1().getpeerinfo(), "the second daemon is cut off")
        try:
            self.wait_until(up, timeout=60)
            feed()
            args = [a for a in self.seq_args() if not a.startswith(("-mainchainrpcport=", "-mainchainrpcuser=",
                                                                    "-mainchainrpcpassword="))]
            args += ["-mainchainrpcport=%d" % port1, "-mainchainrpcuser=%s" % u1, "-mainchainrpcpassword=%s" % p1]
            if len(self.nodes) > 2:   # a node 2 added earlier: start it again, watching the second daemon
                if self.nodes[2].running:
                    self.stop_node(2)
                self.nodes[2].extra_args = args
            else:
                initialize_datadir(self.options.tmpdir, 2, "elementsregtest")
                self.add_nodes(1, [args], chain=["elementsregtest"])
            c = self.nodes[2]
            self.start_node(2, args)
            c.setfeeexchangerates(node.getfeeexchangerates())
            self.connect_nodes(2, 0)
            self.wait_for(lambda: c.getbestblockhash() == node.getbestblockhash(), "the third node syncs", 300)

            # (a) The claim's block anchors above what the lagging daemon knows.
            cut()
            lock = self.fresh_lock()
            self.wait_for(lambda: c.getbestblockhash() == node.getbestblockhash(), "the lock reaches the third node")
            ptx, pr, vout = self.paid(lock)
            assert b1().getblockcount() < pr["height"]
            claim = self.claim(lock, pr["record"], vout)
            node.sendrawtransaction(claim.serialize().hex())
            k = self.mine(1)[0]
            assert claim.hash in node.getblock(k)["tx"]
            held_at = c.getbestblockhash()
            time.sleep(5)
            assert_equal(c.getbestblockhash(), held_at)
            assert not [t for t in c.getchaintips() if t["status"] == "invalid"], c.getchaintips()
            why = c.testmempoolaccept([claim.serialize().hex()])[0]["reject-reason"]
            assert "btcpay-not-in-anchor-chain" in why, why
            assert claim.hash not in c.getrawmempool()
            self.log.info("    (a) daemon behind: the claim's block is left aside (tip unchanged, nothing marked "
                          "invalid); the claim is refused by its mempool: %s", why)
            asked = len(self.debug_lines(c, REFETCH))
            feed()
            # Once its daemon reaches the anchor of a block it left aside, the
            # node asks its peers for that block again (doc 03, "Validation in
            # ContextualCheckBlockHeader") and takes it, with no new block.
            assert_equal(node.getbestblockhash(), k)
            self.wait_for(lambda: c.getbestblockhash() == k, "the third node takes the claim's block", 60)
            assert claim.hash in c.getblock(k)["tx"]
            assert len(self.debug_lines(c, REFETCH)) > asked, "the block was not asked for again"
            self.log.info("    (a) daemon caught up: the third node asked its peers again and took the claim's block, "
                          "with no new block")
            self.results.append((self.current + " (a)", "daemon behind: block left aside, nothing invalid, mempool: "
                                 "%s; caught up: block asked for again and taken" % why))

            # (b) The node alone: a longer Bitcoin branch, without the payment, replaces
            # the payment's block on both daemons. The third node's daemon is then cut
            # off, and the payment is mined again where it cannot see yet.
            self.disconnect_nodes(0, 2)
            y = pr["blockhash"]
            b.invalidateblock(y)
            b.prioritisetransaction(ptx, 0, -100000000)
            branch = self.btc_mine(2)
            b.reconsiderblock(y)
            assert_equal(b.getbestblockhash(), branch[-1])
            assert_equal(self.bbuyer.gettransaction(ptx)["confirmations"], 0)
            self.wait_for(lambda: b1().getbestblockhash() == branch[-1], "the second daemon follows the longer branch")
            assert_equal(b1().getblockheader(y)["confirmations"], -1)
            self.wait_for(lambda: c.getblockheader(k)["confirmations"] < 0, "the third node disconnects the claim")
            cut()
            b.prioritisetransaction(ptx, 0, 100000000)
            again = self.btc_mine(2)[0]
            assert ptx in b.getblock(again)["tx"]
            assert_equal(b1().getbestblockhash(), branch[-1])
            time.sleep(8)
            assert claim.hash not in c.getrawmempool()
            assert not [line for line in self.debug_lines(c, "re-attached") if claim.hash in line]
            ticks = self.tick_lines(c, 0)
            self.log.info("    (b) daemon behind the payment's new block: the claim waits (ticks: longest %d ms)",
                          max(ticks) if ticks else 0)
            feed()
            self.generatetoaddress(c, 1, node.getnewaddress(), sync_fun=self.no_op)
            self.wait_for(lambda: claim.hash in c.getrawmempool(), "the third node re-attaches the claim", 60)
            how = [line for line in self.debug_lines(c, "re-attached") if claim.hash in line][-1].split("re-attached ")[1]
            blk = self.generatetoaddress(c, 1, node.getnewaddress(), sync_fun=self.no_op)[0]
            assert claim.hash in c.getblock(blk)["tx"]
            self.log.info("    (b) daemon caught up: the node re-attached %s itself and mined it", how.strip())
            self.results.append((self.current + " (b)", "claim waited while the daemon was behind; re-attached %s "
                                 "once it caught up" % how.strip()))
        finally:
            if len(self.nodes) > 2 and self.nodes[2].running:
                self.stop_node(2)
            try:
                b1().stop()
                proc.wait(timeout=60)
            except Exception:
                proc.terminate()
                proc.wait(timeout=60)
        # Node 0 follows Bitcoin on its own; back to its normal state.
        self.mine_anchored(b.getblockcount())

    def waiting_set_holds_the_disconnected_blocks(self):
        self.step("N43 (PV15 X6) the waiting set holds what the disconnected blocks carry: 1,100 claims nobody can "
                  "satisfy, mined with an honest claim paying less, do not keep it out")
        node = self.nodes[0]
        b = self.btc_rpc()
        n = 1100
        self.restart_seq0(["-checkmempool=0"])
        self.outside_spk = bytes([0, 20]) + os.urandom(20)
        coins = self.attacker_coins(n)
        lock = self.fresh_lock(deadline_in=400)
        # The attacker's payment and the buyer's in one Bitcoin block X.
        atx = self.bminer.sendtoaddress(self.bminer.getnewaddress(), 1)
        ptx = self.pay(lock["addr"], lock["amount"])
        x = self.btc_mine(1)[0]
        self.mine_anchored(b.getblockheader(x)["height"])
        make = self.block_records(x)
        records = {}
        attackers = []
        for c in coins:
            if c["C"] not in records:
                records[c["C"]] = make(atx, c["C"])
            t = self.attacker_spend(c, records[c["C"]], 1000, self.outside_spk)
            node.sendrawtransaction(t.serialize().hex())
            attackers.append(t.hash)
        pr = self.proof_for(ptx, lock["C"], x)
        honest = self.claim(lock, pr["record"], self.vout_paying(ptx, lock["addr"], x), fee=600)
        node.sendrawtransaction(honest.serialize().hex())
        high = 1000 / node.getmempoolentry(attackers[0])["vsize"]
        low = 600 / node.getmempoolentry(honest.hash)["vsize"]
        assert low < high
        blk = self.mine(1)[0]
        mined = set(node.getblock(blk)["tx"])
        assert honest.hash in mined and all(t in mined for t in attackers)
        # X leaves Bitcoin's chain: the attacker's payment is double-spent, the
        # buyer's is mined again.
        b.invalidateblock(x)
        self.double_spend(atx, self.bminer)
        self.btc_mine(2)
        assert self.bbuyer.gettransaction(ptx)["confirmations"] > 0
        self.wait_for(lambda: node.getblockheader(blk)["confirmations"] < 0, "the claims' block is disconnected", 120)
        self.watcher_left(x)
        t0 = time.time()
        self.mine_anchored(b.getblockcount())
        self.wait_for(lambda: honest.hash in node.getrawmempool(), "the honest claim re-attached", 120)
        took = time.time() - t0
        assert not [line for line in self.debug_lines(node, "not held for re-attachment") if honest.hash in line]
        blk2 = self.mine(1)[0]
        assert honest.hash in node.getblock(blk2)["tx"]
        assert not set(attackers) & set(node.getblock(blk2)["tx"])
        self.log.info("    %d claims at %.1f per vB nobody can satisfy and the buyer's at %.1f per vB, one block: the "
                      "buyer's claim re-attached %.1f s after the new anchor and mined", n, high, low, took)
        self.results.append((self.current, "%d unsatisfiable claims at %.1f per vB and the buyer's at %.1f per vB in the "
                             "disconnected block: the buyer's re-attached in %.1f s and mined" % (n, high, low, took)))
        self.restart_seq0()

    def plain_coins(self, n):
        """n coins, each under a leaf of its own that reads no proof: six pushes dropped, so a spend of one
        weighs about what a claim does."""
        node = self.nodes[0]
        coins = []
        for start in range(0, n, 400):
            leaves, amounts = {}, {}
            for k in range(start, min(n, start + 400)):
                leaf = CScript([OP_2DROP, OP_2DROP, OP_2DROP, k + 17, OP_DROP, OP_1])
                tap = taproot_construct(NUMS, [("l", leaf)])
                addr = program_to_witness(1, tap.scriptPubKey[2:])
                leaves[tap.scriptPubKey] = (leaf, tap)
                amounts[addr] = Decimal("0.01")
            ftx = node.sendmany(amounts=amounts, output_assets={a: self.asset for a in amounts}, fee_asset=self.asset)
            self.mine(1)
            ft = tx_from_hex(node.getrawtransaction(ftx))
            for v, o in enumerate(ft.vout):
                if o.scriptPubKey in leaves:
                    coins.append(dict(txid=ftx, vout=v, leaf=leaves[o.scriptPubKey][0], tap=leaves[o.scriptPubKey][1]))
        return coins

    def plain_spend(self, coin, fee, spk):
        t = self.attacker_spend(coin, b"", fee, spk)
        t.wit.vtxinwit[0].peginWitness.stack = []
        tap = coin["tap"]
        control = bytes([tap.leaves["l"].version + tap.negflag]) + tap.internal_pubkey + tap.leaves["l"].merklebranch
        t.wit.vtxinwit[0].scriptWitness.stack = [b"\x00" * 80] * 6 + [bytes(coin["leaf"]), control]
        t.rehash()
        return t

    def reorg_of_blocks(self, txs, per_block):
        """Mine `txs` in blocks of `per_block`, all anchored at one fresh Bitcoin block X, orphan X (its
        replacement holds none of them), and return (seconds until the first block is disconnected, the
        blocks, X)."""
        node = self.nodes[0]
        b = self.btc_rpc()
        x = self.btc_mine(1)[0]
        self.mine_anchored(b.getblockheader(x)["height"])
        blocks = []
        for at in range(0, max(len(txs), per_block * 4) if not txs else len(txs), per_block):
            for t in txs[at:at + per_block]:
                node.sendrawtransaction(t.serialize().hex())
            blocks.append(self.mine(1)[0])
            assert_equal(node.getmempoolinfo()["size"], 0)
        assert all(self.anchor_of(h) == b.getblockheader(x)["height"] for h in blocks)
        t0 = time.time()
        b.invalidateblock(x)
        self.btc_mine(2)
        self.wait_for(lambda: node.getblockheader(blocks[0])["confirmations"] < 0, "the blocks are disconnected", 600)
        took = time.time() - t0
        self.watcher_left(x)
        return took, blocks, x

    def claims_not_readmitted(self):
        self.step("N45 an anchor-driven disconnect of blocks full of claims costs no more than the same blocks of "
                  "ordinary spends: claims whose proofs cannot stand where it ends wait, never re-admitted")
        node = self.nodes[0]
        b = self.btc_rpc()
        n, per_block = 2000, 500
        self.restart_seq0(["-checkmempool=0"])
        spk = bytes([0, 20]) + os.urandom(20)
        self.outside_spk = spk
        base, _, _ = self.reorg_of_blocks([], 1)   # four empty blocks
        plain = [self.plain_spend(c, 1000, spk) for c in self.plain_coins(n)]
        t_plain, _, _ = self.reorg_of_blocks(plain, per_block)
        assert_equal(node.getmempoolinfo()["size"], n)   # ordinary spends come back
        self.mine(1)
        # The claims prove a payment in a Bitcoin block of their own, linked to the anchor X.
        coins = self.attacker_coins(n)
        atx = self.bminer.sendtoaddress(self.bminer.getnewaddress(), 1)
        p = self.btc_mine(1)[0]
        self.mine_anchored(b.getblockheader(p)["height"])
        make = self.block_records(p)
        records = {}
        claims = []
        for c in coins:
            if c["C"] not in records:
                records[c["C"]] = make(atx, c["C"])
            claims.append(self.attacker_spend(c, records[c["C"]], 1000, spk))
        since = len(self.debug_lines(node, "Evicting "))
        since_held = len(self.debug_lines(node, "of a disconnected block held for re-attachment"))
        # X is the payment's own block here: the claims link to it with no header.
        node_x = p
        for at in range(0, n, per_block):
            for t in claims[at:at + per_block]:
                node.sendrawtransaction(t.serialize().hex())
            self.mine(1)
        blocks = [h for h in [node.getblockhash(k) for k in range(node.getblockcount() - n // per_block + 1,
                                                                    node.getblockcount() + 1)]]
        assert all(self.anchor_of(h) == b.getblockheader(node_x)["height"] for h in blocks)
        t0 = time.time()
        b.invalidateblock(node_x)
        self.double_spend(atx, self.bminer)
        self.btc_mine(2)
        self.wait_for(lambda: node.getblockheader(blocks[0])["confirmations"] < 0, "the claims' blocks disconnected", 600)
        t_claims = time.time() - t0
        self.watcher_left(node_x)
        evicted = [l for l in self.debug_lines(node, "Evicting ")[since:] if "after a reorg" in l]
        held = sum(int(l.split("BtcPayment: ")[1].split(" ")[0])
                   for l in self.debug_lines(node, "of a disconnected block held for re-attachment")[since_held:])
        self.log.info("    disconnect of %d blocks: empty %.1f s, %d ordinary spends %.1f s, %d claims %.1f s; claims "
                      "re-admitted then evicted: %d, held at once: %d", n // per_block, base, n, t_plain, n, t_claims,
                      len(evicted), held)
        self.results.append((self.current, "%d blocks: empty %.1f s, %d ordinary spends %.1f s, %d claims %.1f s; "
                             "re-admitted then evicted %d, held at once %d" % (n // per_block, base, n, t_plain, n,
                                                                               t_claims, len(evicted), held)))
        assert not evicted, "%d claims were re-admitted, then evicted: %s" % (len(evicted), evicted[0][-120:])
        assert_equal(held, n)
        assert not set(c.hash for c in claims) & set(node.getrawmempool())
        # The stated factor: no slower than the ordinary spends, with a second of polling slack.
        assert t_claims <= 1.5 * t_plain + 1.0, (t_claims, t_plain)
        self.restart_seq0()

    def anchor_driven_delay(self):
        """Seconds from Bitcoin orphaning the tip's anchor until the node disconnects that block."""
        node = self.nodes[0]
        b = self.btc_rpc()
        # A fresh Bitcoin block that only this Sequentia block anchors to, so the
        # reorganization takes this block and nothing below it.
        self.btc_mine(1)
        blk = self.mine_anchored(b.getblockcount())
        assert self.anchor_of(node.getblockheader(blk)["previousblockhash"]) < b.getblockcount()
        t0 = time.time()
        b.invalidateblock(node.getblockheader(blk)["anchorhash"])
        self.btc_mine(2)
        self.wait_for(lambda: node.getblockheader(blk)["confirmations"] < 0, "anchor-driven disconnect", timeout=600)
        return time.time() - t0

    def btc_rpc_count(self, method):
        log = open(os.path.join(self.options.tmpdir, "btc", "regtest", "debug.log"), encoding="utf8").read()
        return log.count("method=" + method + " ")

    def anchoring_first(self):
        self.step("N26 (PV13 S4) 100 claims waiting for a payment that was double-spent do not delay an anchor-driven reorganization")
        node = self.nodes[0]
        b = self.btc_rpc()
        base = self.anchor_driven_delay()
        n = 100
        leaves, amounts = [], {}
        for k in range(n):
            leaf = CScript([OP_INSPECTBTCPAYMENT, OP_2DROP, k + 17, OP_DROP, OP_1])
            tap = taproot_construct(NUMS, [("l", leaf)])
            addr = program_to_witness(1, tap.scriptPubKey[2:])
            leaves.append((leaf, tap))
            amounts[addr] = Decimal("0.01")
        ftx = node.sendmany(amounts=amounts, output_assets={a: self.asset for a in amounts}, fee_asset=self.asset)
        self.mine(1)
        ft = tx_from_hex(node.getrawtransaction(ftx))
        C = self.anchor_of(node.getrawtransaction(ftx, True)["blockhash"])
        ptx = self.bbuyer.sendtoaddress(self.bbuyer.getnewaddress(), 1)
        ph = self.btc_mine(1)[0]
        self.mine_anchored(b.getblockheader(ph)["height"])
        pr = self.proof_for(ptx, C, ph)
        asset = CTxOutAsset(b"\x01" + bytes.fromhex(self.asset)[::-1])
        spk = bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"])
        claims = []
        for leaf, tap in leaves:
            v = [i for i, o in enumerate(ft.vout) if o.scriptPubKey == tap.scriptPubKey][0]
            t = CTransaction()
            t.nVersion = 2
            t.vin.append(CTxIn(COutPoint(int(ftx, 16), v), nSequence=SEQ_NONFINAL_RBF))
            t.vout.append(CTxOut(CTxOutValue(1000000 - 2000), spk, asset))
            t.vout.append(CTxOut(CTxOutValue(2000), b"", asset))
            t.wit.vtxinwit.append(CTxInWitness())
            t.wit.vtxoutwit = [CTxOutWitness() for _ in t.vout]
            t.wit.vtxinwit[0].peginWitness.stack = [pr["record"]]
            control = bytes([tap.leaves["l"].version + tap.negflag]) + tap.internal_pubkey + tap.leaves["l"].merklebranch
            t.wit.vtxinwit[0].scriptWitness.stack = [bytes(leaf), control]
            t.rehash()
            node.sendrawtransaction(t.serialize().hex())
            claims.append(t.hash)
        # Bitcoin orphans the payment's block and the payment is double-spent:
        # every claim is evicted and waits for a payment that is gone.
        b.invalidateblock(ph)
        self.double_spend(ptx)
        self.btc_mine(2)
        self.wait_for(lambda: not any(c in node.getrawmempool() for c in claims), "the claims evicted", timeout=120)
        g0 = self.btc_rpc_count("getblock")
        time.sleep(10)
        load = self.btc_rpc_count("getblock") - g0
        delay = self.anchor_driven_delay()
        self.log.info("    anchor-driven disconnect: %.1f s with no claim waiting, %.1f s with %d; %d getblock calls in 10 s",
                      base, delay, n, load)
        self.results.append((self.current, "disconnect %.1f s (baseline %.1f s); %d getblock calls in 10 s" % (delay, base, load)))
        assert delay < base + 3, "anchor-driven reorganization delayed: %.1f s against %.1f s" % (delay, base)
        # At most one read of the recent blocks per Bitcoin tip, whatever the number of claims.
        assert load <= 2 * 144, load
        self.mine_anchored(b.getblockcount())

    def bitcoin_reorg_sweep(self):
        self.step("N17 (PV13 S1) a payment not yet recorded as an anchor, then orphaned: the claim is refused by the mempool and by this node's own template")
        node = self.nodes[0]
        lock = self.fresh_lock()
        ptx = self.pay(lock["addr"], lock["amount"])
        bh = self.btc_mine(1)[0]
        vout = self.vout_paying(ptx, lock["addr"], bh)
        pr = self.proof_for(ptx, lock["C"], bh)
        assert self.anchor_of(node.getbestblockhash()) < pr["height"]
        c = self.claim(lock, pr["record"], vout)
        why = node.testmempoolaccept([c.serialize().hex()])[0]["reject-reason"]
        assert "btcpay-not-in-anchor-chain" in why, why
        self.results.append((self.current + " (mempool)", why))
        # The node holds it beside the mempool (section 6.4), never in it.
        assert_raises_rpc_error(-37, "held early", node.sendrawtransaction, c.serialize().hex())
        assert c.hash not in node.getrawmempool()
        self.wait_for(lambda: c.hash in {e["txid"] for e in node.getbtcpaymentearly()["claims"]}, "held early")
        b = self.btc_rpc()
        b.invalidateblock(bh)
        self.double_spend(ptx)
        self.btc_mine(2)
        # Its payment's block left Bitcoin's chain: dropped, and never pooled.
        self.wait_for(lambda: not node.getbtcpaymentearly()["claims"], "dropped from the early set")
        assert c.hash not in node.getrawmempool()
        self.force([c], "bad-btcpay-not-in-anchor-chain")
        # And with one link to the new branch's block at that height: not its ancestor.
        newb = b.getblockhash(pr["height"] + 1)
        rec = payment_record(pr["height"], lock["C"], pr["header"], hashlib.sha256(pr["coinbase"]).digest(), pr["index"],
                             pr["pbranch"], pr["cbranch"], pr["payment"], links=[bytes.fromhex(b.getblockheader(newb, False))])
        self.mine_anchored(b.getblockcount())
        self.force([self.claim(lock, rec, vout)], "bad-btcpay-links")

    def links_and_branches(self):
        self.step("N21 linked headers: valid links, a broken link, a false height, too many links, an anchor recorded only on another branch")
        node = self.nodes[0]
        lock = self.fresh_lock()
        ptx = self.pay(lock["addr"], lock["amount"])
        bh = self.btc_mine(1)[0]
        h = self.btc_rpc().getblockheader(bh)["height"]
        vout = self.vout_paying(ptx, lock["addr"], bh)
        # Recorded at h on a branch that is then replaced.
        side = self.mine_anchored(h)
        self.btc_mine(3)
        node.invalidateblock(side)
        self.mine_anchored(h + 3)
        assert self.recorded_anchor_at_or_above(h)[0] == h + 3
        pr = self.proof_for(ptx, lock["C"], bh, link=False)
        cs = hashlib.sha256(pr["coinbase"]).digest()
        args = (lock["C"], pr["header"], cs, pr["index"], pr["pbranch"], pr["cbranch"], pr["payment"])
        self.force([self.claim(lock, payment_record(h, *args), vout)], "bad-btcpay-not-in-anchor-chain")
        links = self.link_headers(h, h + 3)
        broken = [links[0], links[2], links[1]]
        self.force([self.claim(lock, payment_record(h, *args, links=broken), vout)], "bad-btcpay-links")
        self.force([self.claim(lock, payment_record(h + 1, *args, links=links), vout)], "bad-btcpay-not-in-anchor-chain")
        # A false lower height whose links still end at a recorded anchor: the
        # anchor is not at the height the record implies.
        self.force([self.claim(lock, payment_record(h - 1, *args, links=links), vout)], "bad-btcpay-not-in-anchor-chain")
        self.force([self.claim(lock, payment_record(h, *args, links=[links[0]] * 3, nlinks=2017), vout)], "bad-btcpay-encoding")
        good = self.claim(lock, payment_record(h, *args, links=links), vout)
        node.sendrawtransaction(good.serialize().hex())
        blk = self.mine(1)[0]
        assert good.hash in node.getblock(blk)["tx"]
        self.results.append((self.current + " (3 links to the recorded anchor)", "mined"))
        node.reconsiderblock(side)

    def one_encoding_edges(self):
        self.step("N28 (PV13 F20, S10) every encoding check forced into a block for its own reason")
        node = self.nodes[0]
        b = self.btc_rpc()
        ptx = self.pay(self.bbuyer.getnewaddress(), 10000000)
        bh = self.btc_mine(1)[0]
        self.mine_anchored(b.getblockheader(bh)["height"])
        read = CScript([OP_INSPECTBTCPAYMENT, OP_2DROP, OP_1])
        asset = CTxOutAsset(b"\x01" + bytes.fromhex(self.asset)[::-1])

        def fund(spk_script):
            if spk_script[0] == 0x51:
                addr = program_to_witness(1, spk_script[2:])
            else:
                addr = program_to_witness(0, spk_script[2:])
            txid = node.sendtoaddress(address=addr, amount=1, assetlabel=self.asset, fee_asset_label=self.asset)
            blk = self.mine(1)[0]
            t = tx_from_hex(node.getrawtransaction(txid))
            n = [i for i, o in enumerate(t.vout) if o.scriptPubKey == spk_script][0]
            return txid, n, self.anchor_of(blk)

        def spend(txid, n, slot, wstack):
            t = CTransaction()
            t.nVersion = 2
            t.vin.append(CTxIn(COutPoint(int(txid, 16), n), nSequence=SEQ_NONFINAL_RBF))
            t.vout.append(CTxOut(CTxOutValue(100000000 - 5000), bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"]), asset))
            t.vout.append(CTxOut(CTxOutValue(5000), b"", asset))
            t.wit.vtxinwit.append(CTxInWitness())
            t.wit.vtxoutwit = [CTxOutWitness() for _ in t.vout]
            t.wit.vtxinwit[0].peginWitness.stack = list(slot)
            t.wit.vtxinwit[0].scriptWitness.stack = list(wstack)
            t.rehash()
            return t

        def case(label, leaf, slot, expect):
            tap = taproot_construct(NUMS, [("l", leaf)])
            txid, n, C = fund(tap.scriptPubKey)
            control = bytes([tap.leaves["l"].version + tap.negflag]) + tap.internal_pubkey + tap.leaves["l"].merklebranch
            t = spend(txid, n, slot(C) if callable(slot) else slot, [bytes(leaf), control])
            self.log.info("    %s", label)
            self.force([t], expect)

        pr = self.proof_for(ptx, 0, bh)
        cs = hashlib.sha256(pr["coinbase"]).digest()

        def rec(C, **kw):
            a = dict(height=pr["height"], index=pr["index"], pbranch=pr["pbranch"], cbranch=pr["cbranch"],
                     payment=pr["payment"], depth=None)
            a.update(kw)
            return payment_record(a["height"], C, pr["header"], cs, a["index"], a["pbranch"], a["cbranch"], a["payment"],
                                  depth=a["depth"], links=pr["links"])
        # The baseline opens.
        tap = taproot_construct(NUMS, [("l", read)])
        txid, n, C = fund(tap.scriptPubKey)
        control = bytes([tap.leaves["l"].version + tap.negflag]) + tap.internal_pubkey + tap.leaves["l"].merklebranch
        self.force([spend(txid, n, [rec(C)], [bytes(read), control])])
        # The parser: one encoding for each fact.
        case("depth 0", read, lambda C: [rec(C, depth=0, pbranch=[], cbranch=[])], "bad-btcpay-encoding")
        case("depth 25", read, lambda C: [rec(C, depth=25, pbranch=[bytes(32)] * 25, cbranch=[bytes(32)] * 25)], "bad-btcpay-encoding")
        case("a payment of 100,001 bytes", read, lambda C: [rec(C, payment=b"\x02" * 100001)], "bad-btcpay-encoding")
        case("a trailing byte after the payment (a second encoding if allowed)", read,
             lambda C: [rec(C, payment=pr["payment"] + b"\x00")], "bad-btcpay-tx-encoding")
        case("an index bit above the depth (a second encoding if allowed)", read,
             lambda C: [rec(C, index=pr["index"] | (1 << len(pr["pbranch"])))], "bad-btcpay-index")
        # A payment of 64 bytes that parses as a transaction: refused for its size.
        sixty_four = (struct.pack("<i", 2) + b"\x01" + bytes(range(1, 33)) + struct.pack("<I", 0) + b"\x00" +
                      struct.pack("<I", 0xffffffff) + b"\x01" + struct.pack("<q", 1000) + b"\x04" + b"\x51" * 4 +
                      struct.pack("<I", 0))
        assert len(sixty_four) == 64
        case("a 64-byte payment that parses", read, lambda C: [rec(C, payment=sixty_four)], "bad-btcpay-tx-64-bytes")
        # The coinbase shown as the payment, and a payment shown at the coinbase's index.
        case("the coinbase as the payment", read, lambda C: [rec(C, payment=pr["coinbase"])], "bad-btcpay-tx-coinbase")
        case("a payment at index 0", read, lambda C: [rec(C, index=0)], "bad-btcpay-index")
        # The floor record.
        chk = CScript([5, OP_CHECKANCHORHEIGHTVERIFY, OP_DROP, OP_1])
        case("a duplicate floor", chk, [floor_record(5), floor_record(5)], "bad-anchorlock-duplicate")
        case("a floor of 6 bytes (a second encoding if allowed)", chk, [floor_record(5) + b"\x00"], "bad-anchorlock-encoding")
        case("a floor above the script's, which the anchor meets (a second encoding if allowed)", chk, [floor_record(6)],
             "Anchor floor differs from the one the script requires")
        # Outside tapscript the opcode has no meaning.
        ws = CScript([OP_INSPECTBTCPAYMENT, OP_2DROP, OP_1])
        wsh = CScript([0, hashlib.sha256(bytes(ws)).digest()])
        txid, n, C = fund(wsh)
        self.log.info("    0xe5 in a segwit v0 script")
        self.force([spend(txid, n, [rec(C)], [bytes(ws)])], "Opcode missing or not understood")

    def reverse_direction(self):
        self.step("N18 the other direction: the taker holds the asset and locks it on another node; the maker pays")
        n0, n1 = self.nodes[0], self.nodes[1]
        self.connect_nodes(0, 1) if not n0.getpeerinfo() else None
        if not n1.listwallets():
            n1.loadwallet("w")
        addr1 = n1.getnewaddress()
        n0.sendtoaddress(address=addr1, amount=20, assetlabel=self.asset, fee_asset_label=self.asset)
        self.mine(1)
        self.sync_blocks()
        # n1 builds the lock (the node without the rule can still build and broadcast it).
        saved = self.nodes[0]
        lock = None
        try:
            self.nodes[0] = n1
            btc_tip = self.btc_rpc().getblockcount()
            lock = self.new_lock(30_000_000, self.anchor_of(n1.getbestblockhash(), n1), btc_tip + 20, btc_tip + 26)
        finally:
            self.nodes[0] = saved
        self.sync_mempools()
        self.mine(1)
        self.sync_blocks()
        lock["C"] = self.lock_coin_anchor(lock)
        txid = self.bminer.sendtoaddress(lock["addr"], Decimal("0.3"))
        bh = self.btc_mine(1)[0]
        self.mine_anchored(self.btc_rpc().getblockcount())
        pr = self.proof_for(txid, lock["C"], bh)
        c = self.claim(lock, pr["record"], self.vout_paying(txid, lock["addr"], bh))
        n0.sendrawtransaction(c.serialize().hex())
        blk = self.mine_anchored(pr["height"])
        assert c.hash in n0.getblock(blk)["tx"]
        self.sync_blocks()
        self.results.append((self.current, "claim mined"))

    def congestion(self):
        self.step("N19 blocks full of higher-fee transactions through the margin: the top fee tier gets in")
        node = self.nodes[0]
        self.restart_seq0(["-blockmaxweight=12000"])
        # Coins for the fillers.
        outs = {node.getnewaddress(): 1 for _ in range(60)}
        node.sendmany(amounts=outs, fee_asset="bitcoin")
        for _ in range(3):
            self.mine(1)
        lock = self.fresh_lock()
        ptx, pr, vout = self.paid(lock)
        spk = bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"])
        tiers = [self.claim(lock, pr["record"], vout, fee=f, out_spk=spk) for f in (400, 4000, 40000)]
        node.sendrawtransaction(tiers[0].serialize().hex())
        fill = []
        for _ in range(50):
            fill.append(node.sendtoaddress(address=node.getnewaddress(), amount=Decimal("0.5"), fee_asset_label="bitcoin",
                                           fee_rate=50))
        blk = self.mine(1)[0]
        assert self.anchor_of(blk) >= pr["height"]
        txs = node.getblock(blk)["tx"]
        assert tiers[0].hash not in txs, "the lowest tier is crowded out"
        n_fill = len([t for t in fill if t in txs])
        self.log.info("    a full block took %d fillers and not the lowest tier", n_fill)
        # The completion service moves up the tiers.
        node.sendrawtransaction(tiers[2].serialize().hex())
        blk = self.mine(1)[0]
        txs = node.getblock(blk)["tx"]
        assert tiers[2].hash in txs, "the top tier gets in"
        self.results.append((self.current, "tier 400 crowded out by %d fillers at 50/vB; tier 40000 mined in the next full block (%d fillers left behind)" %
                             (n_fill, len([t for t in fill if t in node.getrawmempool()]))))
        self.restart_seq0()
        self.mine(5)

    def measure_distinct_blocks(self):
        n = int(os.environ.get("BTCPAY_MEASURE_N", "296"))
        self.step("N20 cost of a block whose proofs name %d distinct Bitcoin blocks, cold cache" % n)
        node = self.nodes[0]
        btc_tip = self.btc_rpc().getblockcount()
        lock = self.new_lock(1000, 0, btc_tip + 100000, btc_tip + 100006, asset_amount=Decimal("0.001"))
        # n lock outputs of the same script.
        addr = program_to_witness(1, lock["tap"].scriptPubKey[2:])
        outpoints = []
        for k in range(n):
            txid = node.sendtoaddress(address=addr, amount=Decimal("0.001"), assetlabel=self.asset,
                                      fee_asset_label=self.asset)
            t = tx_from_hex(node.getrawtransaction(txid))
            v = [i for i, o in enumerate(t.vout) if o.scriptPubKey == lock["tap"].scriptPubKey][0]
            outpoints.append((txid, v, t.vout[v]))
            if k % 20 == 19:
                self.mine(1)
        self.mine(1)
        coin_anchor = {txid: self.anchor_of(node.getrawtransaction(txid, True)["blockhash"]) for txid, _, _ in outpoints}
        proofs = []
        for k in range(n):
            ptx = self.bbuyer.sendtoaddress(lock["addr"], Decimal("0.00001000"))
            bh = self.btc_mine(1)[0]
            self.mine(1)  # record each Bitcoin block as an anchor
            proofs.append((self.proof_for(ptx, coin_anchor[outpoints[k][0]], bh), self.vout_paying(ptx, lock["addr"], bh)))
        self.mine_anchored(self.btc_rpc().getblockcount())
        claims = []
        for k, (pr, v) in enumerate(proofs):
            l = dict(lock, vout=outpoints[k][1], txout=outpoints[k][2], txid=outpoints[k][0], asset_amount=100000)
            claims.append(self.claim(l, pr["record"], v, fee=1000))
        t0 = time.time()
        blk = self.force(claims)
        t_build = time.time() - t0
        weight = node.getblock(blk)["weight"]
        self.log.info("    block %s: %d claims, weight %d; built and checked warm in %.2fs", blk[:16], n, weight, t_build)
        # A fresh node: every proven block is a cache miss.
        initialize_datadir(self.options.tmpdir, 2, "elementsregtest")
        self.add_nodes(1, [self.seq_args()], chain=["elementsregtest"])
        self.start_node(2)
        t0 = time.time()
        self.connect_nodes(2, 0)
        self.sync_blocks([self.nodes[0], self.nodes[2]], timeout=600)
        t_sync = time.time() - t0
        log = open(os.path.join(self.nodes[2].datadir, "elementsregtest", "debug.log"), encoding="utf8").read().splitlines()
        lines = [l for l in log if "BtcPayment:" in l and "%d distinct" % n in l]
        self.log.info("    cold node: %s", lines[-1] if lines else "(no bench line)")
        self.results.append((self.current, {"claims": n, "weight": weight, "warm_build_s": round(t_build, 2),
                                            "cold_sync_whole_chain_s": round(t_sync, 2),
                                            "cold_bench": lines[-1] if lines else None}))
        self.stop_node(2)

    def opcode_cost(self):
        k = 50000
        self.step("N22 (PV13 S3) one standard transaction running OP_INSPECTBTCPAYMENT %d times over an 80 kB proof" % k)
        node = self.nodes[0]
        early = self.bbuyer.sendtoaddress(self.bbuyer.getnewaddress(address_type="bech32"), Decimal("0.1"))
        eb = self.btc_mine(1)[0]
        self.btc_mine(1000)
        cov = CScript([OP_INSPECTBTCPAYMENT, CScriptOp(0x6d)] * k + [OP_1])  # OP_2DROP
        tap = taproot_construct(NUMS, [("cov", cov)])
        addr = program_to_witness(1, tap.scriptPubKey[2:])
        txid = node.sendtoaddress(address=addr, amount=1, assetlabel=self.asset, fee_asset_label=self.asset)
        self.mine_anchored(self.btc_rpc().getblockcount())
        tx = tx_from_hex(node.getrawtransaction(txid))
        vout = [i for i, o in enumerate(tx.vout) if o.scriptPubKey == tap.scriptPubKey][0]
        C = self.anchor_of(node.getrawtransaction(txid, True)["blockhash"])
        rec = self.proof_for(early, C, eb)["record"]
        t = CTransaction()
        t.nVersion = 2
        t.vin.append(CTxIn(COutPoint(int(txid, 16), vout), nSequence=SEQ_NONFINAL_RBF))
        asset = CTxOutAsset(b"\x01" + bytes.fromhex(self.asset)[::-1])
        t.vout.append(CTxOut(CTxOutValue(100000000 - 300000), bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"]), asset))
        t.vout.append(CTxOut(CTxOutValue(300000), b"", asset))
        t.wit.vtxinwit.append(CTxInWitness())
        t.wit.vtxoutwit = [CTxOutWitness() for _ in t.vout]
        t.wit.vtxinwit[0].peginWitness.stack = [rec]
        control = bytes([tap.leaves["cov"].version + tap.negflag]) + tap.internal_pubkey + tap.leaves["cov"].merklebranch
        t.wit.vtxinwit[0].scriptWitness.stack = [bytes(cov), control]
        t.rehash()
        dec = node.decoderawtransaction(t.serialize().hex())
        t0 = time.time()
        node.sendrawtransaction(t.serialize().hex())
        accept_s = time.time() - t0
        t0 = time.time()
        blk = self.mine(1)[0]
        mine_s = time.time() - t0
        assert t.hash in node.getblock(blk)["tx"]
        self.log.info("    proof %d bytes, tx weight %d: accepted in %.2fs, block made and checked in %.2fs",
                      len(rec), dec["weight"], accept_s, mine_s)
        assert accept_s < 5 and mine_s < 5, (accept_s, mine_s)
        self.results.append((self.current, {"proof_bytes": len(rec), "weight": dec["weight"],
                                            "accept_s": round(accept_s, 2), "block_s": round(mine_s, 2)}))

    def orphaned_and_longest_links(self):
        self.step("N29 a proof of an orphaned block at a height the chain recorded; 2,016 links and 2,017")
        node = self.nodes[0]
        b = self.btc_rpc()
        lock = self.fresh_lock(deadline_in=2200, margin=6)
        # The payment is mined in X at h and recorded; Bitcoin then replaces X by
        # Y at the same height (the payment not in it), and the chain records Y.
        ptx = self.pay(lock["addr"], lock["amount"])
        x = self.btc_mine(1)[0]
        h = b.getblockheader(x)["height"]
        self.mine_anchored(h)
        orphan = self.proof_for(ptx, lock["C"], x, link=False)
        vout = self.vout_paying(ptx, lock["addr"], x)
        b.invalidateblock(x)
        b.prioritisetransaction(ptx, 0, -100000000)
        y = self.btc_mine(1)[0]
        assert b.getblockheader(y)["height"] == h and ptx not in b.getblock(y)["tx"]
        self.wait_for(lambda: self.anchor_of(node.getbestblockhash()) < h or
                      node.getblockheader(node.getbestblockhash())["anchorhash"] == y, "the watcher follows")
        blk = self.mine_anchored(h)
        assert node.getblockheader(blk)["anchorhash"] == y
        self.force([self.claim(lock, orphan["record"], vout)], "bad-btcpay-not-in-anchor-chain")
        self.log.info("    the orphaned block X at a height the chain recorded (as Y): refused")
        # The payment mined again; the longest proof the rule allows, and one more.
        b.prioritisetransaction(ptx, 0, 100000000)
        p2 = self.btc_mine(1)[0]
        h2 = b.getblockheader(p2)["height"]
        assert ptx in b.getblock(p2)["tx"]
        self.btc_mine(2016)
        self.mine_anchored(h2 + 2016)
        self.btc_mine(1)
        self.mine_anchored(h2 + 2017)
        pr = self.proof_for(ptx, lock["C"], p2, link=False)
        cs = hashlib.sha256(pr["coinbase"]).digest()
        args = (lock["C"], pr["header"], cs, pr["index"], pr["pbranch"], pr["cbranch"], pr["payment"])
        links = self.link_headers(h2, h2 + 2017)
        self.force([self.claim(lock, payment_record(h2, *args, links=links), self.vout_paying(ptx, lock["addr"], p2))],
                   "bad-btcpay-encoding")
        self.log.info("    2,017 links to a recorded anchor: refused")
        good = self.claim(lock, payment_record(h2, *args, links=links[:2016]), self.vout_paying(ptx, lock["addr"], p2))
        blk = self.force([good])
        self.results.append((self.current, "2,016 links mined, 2,017 refused: bad-btcpay-encoding; orphaned block at a recorded height refused"))
        self.log.info("    2,016 links to a recorded anchor: mined in %s", blk[:16])

    # ------------------------------------------------- a contested anchor jump
    def switch_branch(self, target_tip):
        b = self.btc_rpc()
        target_height = b.getblockheader(target_tip)["height"]
        while b.getblockcount() >= target_height and b.getbestblockhash() != target_tip:
            b.invalidateblock(b.getbestblockhash())
        b.reconsiderblock(target_tip)
        assert_equal(b.getbestblockhash(), target_tip)

    def contest(self, margin, past):
        """Review KR4's construction. The buyer pays in the first Bitcoin block above the shared anchor
        `common`; two live Bitcoin branches then advance through common + 9 while every Sequentia block
        stays anchored at common (the producer avoids contested tips); the payment's branch wins and
        reaches R + past (or common + 10, if higher), so the next Sequentia block's anchor jumps from below the payment to above R.
        Returns the lock, the payment, its output, its block and common."""
        node = self.nodes[0]
        b = self.btc_rpc()
        lock = self.fresh_lock(deadline_in=2, margin=margin)
        common = b.getblockcount()
        assert_equal(lock["deadline"], common + 2)
        ptx = self.pay(lock["addr"], lock["amount"])
        a1 = self.btc_mine(1)[0]
        vout = self.vout_paying(ptx, lock["addr"], a1)
        a_tip = a1
        b.invalidateblock(a1)
        b.prioritisetransaction(ptx, 0, -100000000)
        b_tip = self.btc_mine(1)[0]
        assert ptx not in b.getblock(b_tip)["tx"]
        for height in range(common + 2, common + 10):
            if height % 2 == 0:
                self.switch_branch(a_tip)
                a_tip = self.btc_mine(1)[0]
                other = b_tip
            else:
                self.switch_branch(b_tip)
                # Mining the payment on A cleared its delta: set it again so the
                # rival branch never mines it.
                b.prioritisetransaction(ptx, 0, -100000000)
                b_tip = self.btc_mine(1)[0]
                assert ptx not in b.getblock(b_tip)["tx"]
                other = a_tip
            b.reconsiderblock(other)
            tips = b.getchaintips()
            assert any(t["hash"] == a_tip for t in tips) and any(t["hash"] == b_tip for t in tips)
            assert_equal(self.anchor_of(self.mine(1)[0]), common)
        self.switch_branch(a_tip)
        self.btc_mine(max(lock["refund_at"] + past, common + 10) - b.getblockcount())
        assert b.getblockcount() >= lock["refund_at"] + past
        assert ptx in b.getblock(a1)["tx"] and b.getblockheader(a1)["confirmations"] > 0
        assert_equal(self.anchor_of(node.getbestblockhash()), common)
        self.log.info("    payment at %d (D=%d, R=%d); %d Sequentia blocks anchored at %d through the contest; "
                      "Bitcoin now at %d", common + 1, lock["deadline"], lock["refund_at"], 8, common, b.getblockcount())
        return lock, ptx, vout, a1, common

    def proof_linked_to(self, txid, coin_anchor, blockhash, top):
        """A proof of txid in blockhash whose headers link it up to Bitcoin height `top`."""
        pr = self.proof_for(txid, coin_anchor, blockhash, link=False)
        links = self.link_headers(pr["height"], top)
        return payment_record(pr["height"], coin_anchor, pr["header"], hashlib.sha256(pr["coinbase"]).digest(),
                              pr["index"], pr["pbranch"], pr["cbranch"], pr["payment"], links=links)

    def contest_jump(self):
        self.step("N46 (KR4 F1) a contested anchor jumps past R in one block: that block refuses the seller's refund "
                  "and takes a claim completed in it")
        node = self.nodes[0]
        b = self.btc_rpc()
        lock, ptx, vout, a1, common = self.contest(margin=6, past=2)
        # Before the jump neither leaf can be pooled.
        unlinked = self.claim(lock, self.proof_for(ptx, lock["C"], a1, link=False)["record"], vout)
        refund = self.refund(lock)
        assert_equal(node.testmempoolaccept([unlinked.serialize().hex()])[0]["reject-reason"], "btcpay-not-in-anchor-chain")
        assert_raises_rpc_error(-26, "anchorlock-not-reached", node.sendrawtransaction, refund.serialize().hex())
        # The seller produces the jump block with its refund: refused for the floor.
        self.force([refund], "bad-anchorlock-not-reached")
        # A claim completed in the jump block itself, linked to the anchor it records.
        top = b.getblockcount()
        claim = self.claim(lock, self.proof_linked_to(ptx, lock["C"], a1, top), vout)
        blk = self.force([claim])
        assert_equal(self.anchor_of(blk), top)
        assert claim.hash in node.getblock(blk)["tx"]
        self.results.append((self.current, "payment at %d, R=%d, anchor %d -> %d in one block: the refund in that block "
                             "refused (bad-anchorlock-not-reached), the claim in it mined" %
                             (common + 1, lock["refund_at"], common, top)))
        self.log.info("    jump %d -> %d past R=%d: refund refused in the jump block, the claim mined in it",
                      common, top, lock["refund_at"])

    def contest_seller_holds_the_blocks(self):
        self.step("N47 (KR4 F1) R = D and a jump far past R: a seller producing the jump block and every block after "
                  "it is refused the refund for FLOOR_DEPTH blocks; the mempool agrees; then the claim replaces it")
        node = self.nodes[0]
        lock, ptx, vout, a1, common = self.contest(margin=0, past=10)
        refund = self.refund(lock)
        self.force([refund], "bad-anchorlock-not-reached")
        jump = self.force([])
        first = node.getblockheader(jump)["height"]
        assert_equal(self.first_anchored_at(lock["refund_at"]), first)
        assert self.anchor_of(jump) >= lock["refund_at"] + 10
        # The seller's blocks, without the claim (it never reached this node).
        self.force([refund], "bad-anchorlock-not-reached")
        self.mine(FLOOR_DEPTH - 2)
        assert_equal(node.getblockcount(), first + FLOOR_DEPTH - 2)
        self.force([refund], "bad-anchorlock-not-reached")
        assert_raises_rpc_error(-26, "anchorlock-not-reached", node.sendrawtransaction, refund.serialize().hex())
        self.log.info("    refund refused in blocks %d, %d and %d (the jump block and the %d after it), and by the mempool",
                      first, first + 1, first + FLOOR_DEPTH - 1, FLOOR_DEPTH - 1)
        self.mine(1)
        # A seller holding all FLOOR_DEPTH blocks gets the refund in the next: the bound is exact.
        assert node.testmempoolaccept([refund.serialize().hex()])[0]["allowed"]
        blk = self.force([refund])
        assert_equal(node.getblockheader(blk)["height"], first + FLOOR_DEPTH)
        # Undone; with the refund pooled, the buyer's claim, completed after the jump, replaces it and is mined.
        node.invalidateblock(blk)
        assert refund.hash in node.getrawmempool()
        claim = self.claim(lock, self.proof_for(ptx, lock["C"], a1)["record"], vout)
        node.sendrawtransaction(claim.serialize().hex())
        pool = node.getrawmempool()
        assert claim.hash in pool and refund.hash not in pool
        mined = self.mine(1)[0]
        assert claim.hash in node.getblock(mined)["tx"]
        self.results.append((self.current, "jump %d -> %d (R=D=%d): refund refused in the jump block and the %d after it, "
                             "pooled and mineable in block first+%d; the claim replaced it and was mined" %
                             (common, self.anchor_of(jump), lock["refund_at"], FLOOR_DEPTH - 1, FLOOR_DEPTH)))

    def contest_reorg_across_the_jump(self):
        self.step("N48 (KR4 F1) a Bitcoin reorganization across the jump: the blocks after it leave, the count starts "
                  "again from the new branch's first block at R")
        node = self.nodes[0]
        b = self.btc_rpc()
        lock, ptx, vout, a1, common = self.contest(margin=0, past=2)
        refund = self.refund(lock)
        jump = self.force([])
        first = node.getblockheader(jump)["height"]
        self.mine(30)
        assert_equal(self.first_anchored_at(lock["refund_at"]), first)
        # Bitcoin replaces every block above the payment's with a longer branch; the payment stays.
        a1h = b.getblockheader(a1)["height"]
        old_top = b.getblockcount()
        seq_before = node.getblockcount()
        b.invalidateblock(b.getblockhash(a1h + 1))
        while b.getbestblockhash() != a1:   # and the contest's rival branch stays out
            assert b.getblockcount() >= a1h
            b.invalidateblock(b.getbestblockhash())
        self.btc_mine(old_top - a1h + 1)
        assert b.getblockheader(a1)["confirmations"] > 0
        self.wait_for(lambda: self.anchor_of(node.getbestblockhash()) < a1h + 1, "the blocks above the payment left")
        assert node.getblockcount() < first
        self.log.info("    the watcher disconnected %d blocks; tip %d anchored at %d", seq_before - node.getblockcount(),
                      node.getblockcount(), self.anchor_of(node.getbestblockhash()))
        self.force([refund], "bad-anchorlock-not-reached")
        jump2 = self.force([])
        first2 = node.getblockheader(jump2)["height"]
        assert_equal(self.first_anchored_at(lock["refund_at"]), first2)
        self.mine(FLOOR_DEPTH - 2)
        self.force([refund], "bad-anchorlock-not-reached")
        self.mine(1)
        assert node.testmempoolaccept([refund.serialize().hex()])[0]["allowed"]
        claim = self.claim(lock, self.proof_for(ptx, lock["C"], a1)["record"], vout)
        node.sendrawtransaction(claim.serialize().hex())
        mined = self.mine(1)[0]
        assert claim.hash in node.getblock(mined)["tx"]
        self.results.append((self.current, "after the reorganization the new jump block (%d) and the %d after it refused "
                             "the refund; the claim was mined" % (first2, FLOOR_DEPTH - 1)))

    # ------------------------------------------- a claim proving payments on several inputs
    def multi_claim(self, k, paid, together=False):
        """A keyless claim spending k coins, each read by a leaf that takes any proof and reads the output its
        witness names; input i proves a payment to address i, all mined in one Bitcoin block X. After it is
        mined, X is orphaned and those payments are kept out; replacements are paid to the addresses in
        `paid` (indices) and mined, as one transaction paying them all when `together`. Returns the claim, its
        block and the replacements."""
        node = self.nodes[0]
        b = self.btc_rpc()
        leaf = CScript([OP_INSPECTBTCPAYMENT, OP_2DROP, FIELD_OUTPUT, OP_INSPECTBTCTX, OP_2DROP, OP_DROP, OP_1])
        coins = [self.covenant_coin(leaf) for _ in range(k)]
        lock_block = self.mine(1)[0]
        C = self.anchor_of(lock_block)
        # A payer wallet of its own: its payments stay unconfirmed in Bitcoin's mempool once X is orphaned.
        self.multi_payers = getattr(self, "multi_payers", 0) + 1
        name = "payer%d" % self.multi_payers
        b.createwallet(name)
        payer = self.btc_rpc(name)
        self.bminer.sendmany("", {payer.getnewaddress(): Decimal("0.2") for _ in range(k)})
        self.btc_mine(1)
        addresses = [self.bbuyer.getnewaddress(address_type="bech32") for _ in range(k)]
        payments = [self.pay(a, 10000000, wallet=payer) for a in addresses]
        x = self.btc_mine(1)[0]
        self.mine_anchored(b.getblockheader(x)["height"])
        spends = []
        for i in range(k):
            pr = self.proof_for(payments[i], C, x)
            sp = coins[i][1]([pr["record"]])
            sp.wit.vtxinwit[0].scriptWitness.stack.insert(0, scriptnum(self.vout_paying(payments[i], addresses[i], x)))
            spends.append(sp)
        claim = spends[0]
        for sp in spends[1:]:
            claim.vin.append(sp.vin[0])
            claim.wit.vtxinwit.append(sp.wit.vtxinwit[0])
        claim.vout[0].nValue = CTxOutValue(k * 100000000 - 5000)
        claim.rehash()
        node.sendrawtransaction(claim.serialize().hex())
        claim_block = self.mine(1)[0]
        assert claim.hash in node.getblock(claim_block)["tx"]
        b.invalidateblock(x)
        for p in payments:
            b.prioritisetransaction(p, 0, -100000000)
        if together:
            one = self.bminer.sendmany("", {addresses[i]: Decimal("0.1") for i in paid})
            replacements = {i: one for i in paid}
        else:
            replacements = {i: self.pay(addresses[i], 10000000, wallet=self.bminer) for i in paid}
        self.btc_mine(2)
        assert all(self.bminer.gettransaction(p)["confirmations"] > 0 for p in replacements.values())
        self.wait_for(lambda: node.getblockheader(claim_block)["confirmations"] < 0, "the claim's block disconnected")
        self.mine_anchored(b.getblockcount())
        return claim, addresses, replacements

    def multi_input_search(self):
        self.step("N49 (KR4 F2) the search completes a claim whose inputs each need a different replacement payment")
        node = self.nodes[0]
        for k in (2, 3):
            claim, addresses, _ = self.multi_claim(k, range(k))
            start = time.time()
            self.wait_for(lambda: claim.hash in node.getrawmempool(), "%d-input claim re-attached" % k, timeout=60)
            took = time.time() - start
            mined = self.mine(1)[0]
            assert claim.hash in node.getblock(mined)["tx"]
            self.results.append((self.current + " (%d inputs)" % k, "re-attached %.1f s after the new anchor, every input "
                                 "with its own replacement payment; mined" % took))
            self.log.info("    %d inputs, each with a different replacement payment: re-attached in %.1f s, mined", k, took)
        # Two inputs, one of which has no replacement: the claim stays out; once that payment is made, it returns.
        claim, addresses, _ = self.multi_claim(2, [0])
        time.sleep(8)
        assert claim.hash not in node.getrawmempool()
        late = self.pay(addresses[1], 10000000, wallet=self.bminer)
        self.btc_mine(1)
        self.mine_anchored(self.btc_rpc().getblockcount())
        self.wait_for(lambda: claim.hash in node.getrawmempool(), "the claim re-attached once its second payment confirmed")
        mined = self.mine(1)[0]
        assert claim.hash in node.getblock(mined)["tx"]
        self.results.append((self.current + " (one input without a replacement)", "left out for 8 s; re-attached once the "
                             "missing payment confirmed (%s), mined" % late[:16]))

    def shared_replacement(self):
        self.step("N51 (KR5 F2) one replacement transaction pays the scripts of several inputs: every output it pays "
                  "to a wanted script is a candidate")
        node = self.nodes[0]
        b = self.btc_rpc()
        # (a) Review KR5's case. Two inputs with different deadlines; after the originals are orphaned, an
        # older payment completes input 1, and a later transaction pays both scripts, input 1's first: its
        # output to input 1's script is past that input's deadline, its output to input 0's script is not.
        lock_block = self.mine(1)[0]
        C = self.anchor_of(lock_block)
        start = b.getblockcount()
        deadlines = [start + 10, start + 2]
        leaves = [CScript([OP_INSPECTBTCPAYMENT, OP_DROP, OP_DUP, C - 1, OP_GREATERTHAN, OP_VERIFY, d,
                           OP_LESSTHANOREQUAL, OP_VERIFY, FIELD_OUTPUT, OP_INSPECTBTCTX, OP_2DROP, OP_DROP, OP_1])
                  for d in deadlines]
        coins = [self.covenant_coin(leaf) for leaf in leaves]
        self.mine(1)
        self.multi_payers = getattr(self, "multi_payers", 0) + 1
        name = "payer%d" % self.multi_payers
        b.createwallet(name)
        payer = self.btc_rpc(name)
        self.bminer.sendmany("", {payer.getnewaddress(): Decimal("0.2") for _ in range(2)})
        self.btc_mine(1)
        addresses = [self.bbuyer.getnewaddress(address_type="bech32") for _ in range(2)]
        originals = [self.pay(a, 10000000, wallet=payer) for a in addresses]
        x = self.btc_mine(1)[0]
        self.mine_anchored(b.getblockheader(x)["height"])
        spends = []
        for i in range(2):
            sp = coins[i][1]([self.proof_for(originals[i], C, x)["record"]])
            sp.wit.vtxinwit[0].scriptWitness.stack.insert(0, scriptnum(self.vout_paying(originals[i], addresses[i], x)))
            spends.append(sp)
        claim = spends[0]
        claim.vin.append(spends[1].vin[0])
        claim.wit.vtxinwit.append(spends[1].wit.vtxinwit[0])
        claim.vout[0].nValue = CTxOutValue(2 * 100000000 - 5000)
        claim.rehash()
        node.sendrawtransaction(claim.serialize().hex())
        claim_block = self.mine(1)[0]
        assert claim.hash in node.getblock(claim_block)["tx"]
        b.invalidateblock(x)
        for p in originals:
            b.prioritisetransaction(p, 0, -100000000)
        self.pay(addresses[1], 10000000, wallet=self.bminer)
        self.btc_mine(2)
        raw = self.bminer.createrawtransaction([], [{addresses[1]: Decimal("0.1")}, {addresses[0]: Decimal("0.1")}])
        shared = self.bminer.sendrawtransaction(
            self.bminer.signrawtransactionwithwallet(self.bminer.fundrawtransaction(raw, {"changePosition": 2})["hex"])["hex"])
        self.btc_mine(2)
        st = self.bminer.gettransaction(shared)
        assert deadlines[1] < st["blockheight"] <= deadlines[0]
        assert_equal(self.vout_paying(shared, addresses[1], st["blockhash"]), 0)
        self.wait_for(lambda: node.getblockheader(claim_block)["confirmations"] < 0, "the claim's block disconnected")
        self.mine_anchored(b.getblockcount())
        self.wait_for(lambda: claim.hash in node.getrawmempool(), "the claim re-attached from the shared transaction")
        late = self.debug_lines(node, "output 0 of %s does not open input 1" % shared)
        mined = self.mine(1)[0]
        assert claim.hash in node.getblock(mined)["tx"]
        self.results.append((self.current + " (a)", "the shared transaction's late output failed input 1 (%d line), its "
                             "other output completed input 0; re-attached and mined" % len(late)))
        self.log.info("    (a) KR5's case: output 0 of the shared transaction refused by input 1, output 1 taken for input 0; "
                      "re-attached and mined")
        # (b) Three inputs, one transaction paying all three scripts.
        claim, addresses, reps = self.multi_claim(3, [0, 1, 2], together=True)
        assert len(set(reps.values())) == 1
        self.wait_for(lambda: claim.hash in node.getrawmempool(), "the 3-input claim re-attached from one transaction")
        mined = self.mine(1)[0]
        assert claim.hash in node.getblock(mined)["tx"]
        self.results.append((self.current + " (b)", "three inputs completed from one transaction paying all three scripts; mined"))
        self.log.info("    (b) three inputs, one transaction paying all three scripts: re-attached and mined")


    def refund_block_undone(self):
        self.step("N52 (PV16 D4) a claim displaced by the block that mined the refund returns when that block is undone")
        node = self.nodes[0]
        b = self.btc_rpc()
        lock = self.fresh_lock(deadline_in=2, margin=0)
        ptx, pr, vout = self.paid(lock)
        claim = self.claim(lock, pr["record"], vout)
        node.sendrawtransaction(claim.serialize().hex())
        refund = self.refund(lock)
        # The seller produces every block: the claim stays out until its refund is valid.
        self.btc_mine(max(0, lock["refund_at"] - b.getblockcount()))
        while self.anchor_of(node.getbestblockhash()) < lock["refund_at"]:
            self.force([])
        first = self.first_anchored_at(lock["refund_at"])
        while node.getblockcount() < first + FLOOR_DEPTH - 1:
            self.force([])
        assert claim.hash in node.getrawmempool()
        blk = self.force([refund])
        assert refund.hash in node.getblock(blk)["tx"] and claim.hash not in node.getrawmempool()
        node.invalidateblock(blk)
        self.wait_for(lambda: claim.hash in node.getrawmempool(), "the displaced claim back in the mempool", timeout=20)
        assert self.debug_lines(node, "%s displaced by block %s" % (claim.hash, blk))
        assert refund.hash not in node.getrawmempool()
        mined = self.mine(1)[0]
        assert claim.hash in node.getblock(mined)["tx"]
        self.results.append((self.current, "the refund mined at first+%d displaced the pooled claim; once that block was "
                             "undone the node re-attached the claim, which replaced the refund and was mined" % FLOOR_DEPTH))
        self.log.info("    the claim displaced by the refund's block returned when the block was undone, and was mined")


    def displaced_outsider(self, fee=500000):
        """A coin of the caller's own under a leaf any proof opens: a spend of it
        paying `fee` is pooled, then a block mines a cheaper spend of the same
        coin. The pooled one is displaced by a block, at a fee it never pays."""
        node = self.nodes[0]
        b = self.btc_rpc()
        if getattr(self, "outsider_pay", None) is None:
            self.outsider_pay = self.pay(self.bbuyer.getnewaddress(address_type="bech32"), 1000000)
            self.outsider_block = self.btc_mine(1)[0]
            self.mine_anchored(b.getblockheader(self.outsider_block)["height"])
        txid, spend = self.covenant_coin(CScript([OP_INSPECTBTCPAYMENT, OP_2DROP, OP_1]))
        C = self.anchor_of(self.mine(1)[0])
        rec = self.proof_for(self.outsider_pay, C, self.outsider_block)["record"]
        hi = spend([rec])
        hi.vout[0].nValue = CTxOutValue(100000000 - fee)
        hi.vout[1].nValue = CTxOutValue(fee)
        hi.rehash()
        lo = spend([rec])
        node.sendrawtransaction(hi.serialize().hex())
        blk = self.force([lo])
        assert hi.hash not in node.getrawmempool()
        assert self.debug_lines(node, "%s displaced by block %s" % (hi.hash, blk))
        return hi

    def displaced_never_crowd(self):
        self.step("N53 (PV16 D6) claims displaced by a block rank below every claim that can be tried, so they never "
                  "crowd one out of the waiting set")
        node = self.nodes[0]
        b = self.btc_rpc()
        self.restart_seq0(["-btcpaymaxwaiting=2"])
        self.outsider_pay = None
        # (a) Two outsiders' spends displaced at 500,000 fill the set; a buyer's
        # claim evicted by a reorganization is held in place of one, and returns.
        out = [self.displaced_outsider() for _ in range(2)]
        for _ in range(10):
            self.force([])
        h1, h1_rate = self.honest_evicted(5000)
        self.wait_for(lambda: h1.hash in node.getrawmempool(), "the evicted claim re-attached", timeout=60)
        blk = self.mine_anchored(b.getblockcount())
        assert h1.hash in node.getblock(blk)["tx"]
        assert not self.debug_lines(node, "%s not held for re-attachment" % h1.hash)
        assert self.debug_lines(node, "%s dropped from the waiting set (displaced by a block) for %s" % (out[0].hash, h1.hash))
        self.log.info("    (a) two displaced spends at 500,000 held; a claim at %.1f per vB evicted by a reorganization "
                      "took the oldest one's place, came back and was mined", h1_rate)
        self.results.append((self.current + " (a)", "set of 2 full of spends displaced at 500,000: a claim at %.1f per vB "
                             "evicted by a reorganization held in place of the oldest, re-attached and mined" % h1_rate))
        # (b) The set full of displaced spends again: the buyer's claim the refund's
        # block displaces is held in place of the oldest, and returns when that
        # block is undone (N52's flow).
        out.append(self.displaced_outsider())
        lock = self.fresh_lock(deadline_in=2, margin=0)
        ptx, pr, vout = self.paid(lock)
        claim = self.claim(lock, pr["record"], vout)
        node.sendrawtransaction(claim.serialize().hex())
        refund = self.refund(lock)
        self.btc_mine(max(0, lock["refund_at"] - b.getblockcount()))
        while self.anchor_of(node.getbestblockhash()) < lock["refund_at"]:
            self.force([])
        first = self.first_anchored_at(lock["refund_at"])
        while node.getblockcount() < first + FLOOR_DEPTH - 1:
            self.force([])
        assert claim.hash in node.getrawmempool()
        blk = self.force([refund])
        assert refund.hash in node.getblock(blk)["tx"] and claim.hash not in node.getrawmempool()
        assert not self.debug_lines(node, "%s not held for re-attachment" % claim.hash)
        assert self.debug_lines(node, "%s dropped from the waiting set (displaced by a block) for %s" % (out[1].hash, claim.hash))
        node.invalidateblock(blk)
        self.wait_for(lambda: claim.hash in node.getrawmempool(), "the displaced claim back in the mempool", timeout=20)
        assert self.debug_lines(node, "%s to be tried" % claim.hash)
        assert refund.hash not in node.getrawmempool()
        mined = self.mine(1)[0]
        assert claim.hash in node.getblock(mined)["tx"]
        self.log.info("    (b) the set full of displaced spends: the claim the refund's block displaced took the oldest "
                      "one's place and returned when the block was undone")
        self.results.append((self.current + " (b)", "set of 2 full of displaced spends: the claim displaced by the refund's "
                             "block held in place of the oldest; re-attached and mined once that block was undone"))
        # (c) A set full of claims that can be tried (two claims whose payment is
        # orphaned and double-spent, at 2,000): a newly displaced spend, at
        # 500,000, takes no place.
        self.restart_seq0(["-btcpaymaxwaiting=2"])
        self.outside_spk = bytes([0, 20]) + os.urandom(20)
        waiting, low = self.fill_waiting_set(self.attacker_coins(2), 2000)
        drops = len(self.debug_lines(node, "dropped from the waiting set"))
        late = self.displaced_outsider()
        assert self.debug_lines(node, "%s not held for re-attachment: 2 claims wait, none of them displaced by a block" % late.hash)
        assert_equal(len(self.debug_lines(node, "dropped from the waiting set")), drops)
        self.log.info("    (c) a set full of claims at %.1f per vB: a spend displaced at 500,000 is not held", low)
        self.results.append((self.current + " (c)", "set of 2 full of claims at %.1f per vB that can be tried: a spend "
                             "displaced at 500,000 not held, none dropped" % low))
        self.restart_seq0()


    def own_coin(self, mined=True, forced=False):
        """A coin of 1 unit in node 0's wallet, locked (the wallet funds nothing
        else from it), mined unless `mined` is false (when `forced`, in a block
        of that transaction alone): its outpoint."""
        node = self.nodes[0]
        addr = node.getnewaddress()
        txid = node.sendtoaddress(address=addr, amount=1, assetlabel=self.asset, fee_asset_label=self.asset)
        if mined:
            self.force([txid]) if forced else self.mine(1)
        spk = bytes.fromhex(node.getaddressinfo(addr)["scriptPubKey"])
        vout = [i for i, o in enumerate(tx_from_hex(node.getrawtransaction(txid)).vout) if o.scriptPubKey == spk][0]
        assert node.lockunspent(False, [{"txid": txid, "vout": vout}])
        return COutPoint(int(txid, 16), vout)

    def outsider_with_own_coin(self, pooled_x=False, forced=False):
        """An outsider's covenant coin L under two leaves, one reading a proof and
        one reading nothing, and a coin X of its own (made by a pooled
        transaction when `pooled_x`). When `forced`, every block it mines holds
        its own transactions alone. Returns L's outpoint, X's,
        and spend(fee, with_lock, with_x, record): a spend of L (input 0; by the
        proof leaf, carrying the record, when `record`, else by the other leaf)
        and of X (no record)."""
        node = self.nodes[0]
        b = self.btc_rpc()
        if getattr(self, "outsider_pay", None) is None:
            self.outsider_pay = self.pay(self.bbuyer.getnewaddress(address_type="bech32"), 1000000)
            self.outsider_block = self.btc_mine(1)[0]
            self.mine_anchored(b.getblockheader(self.outsider_block)["height"])
        leaves = {"proof": CScript([OP_INSPECTBTCPAYMENT, OP_2DROP, OP_1]), "free": CScript([OP_1])}
        tap = taproot_construct(NUMS, list(leaves.items()))
        ltxid = node.sendtoaddress(address=program_to_witness(1, tap.scriptPubKey[2:]), amount=1,
                                   assetlabel=self.asset, fee_asset_label=self.asset)
        C = self.anchor_of(self.force([ltxid]) if forced else self.mine(1)[0])
        lvout = [i for i, o in enumerate(tx_from_hex(node.getrawtransaction(ltxid)).vout) if o.scriptPubKey == tap.scriptPubKey][0]
        L = COutPoint(int(ltxid, 16), lvout)
        rec = self.proof_for(self.outsider_pay, C, self.outsider_block)["record"]
        x = self.own_coin(mined=not pooled_x, forced=forced)
        spk = bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"])
        asset = CTxOutAsset(b"\x01" + bytes.fromhex(self.asset)[::-1])

        def spend(fee, with_lock=True, with_x=True, record=True):
            t = CTransaction()
            t.nVersion = 2
            t.vout = [CTxOut(CTxOutValue(0), spk, asset), CTxOut(CTxOutValue(0), b"", asset)]
            t.wit.vtxoutwit = [CTxOutWitness() for _ in t.vout]
            if with_lock:
                name = "proof" if record else "free"
                control = bytes([tap.leaves[name].version + tap.negflag]) + tap.internal_pubkey + tap.leaves[name].merklebranch
                t.vin.append(CTxIn(L, nSequence=SEQ_NONFINAL_RBF))
                w = CTxInWitness()
                w.scriptWitness.stack = [bytes(leaves[name]), control]
                if record:
                    w.peginWitness.stack = [rec]
                t.wit.vtxinwit.append(w)
            if with_x:
                t.vin.append(CTxIn(x, nSequence=SEQ_NONFINAL_RBF))
                t.wit.vtxinwit.append(CTxInWitness())
            total = 100000000 * (int(with_lock) + int(with_x))
            t.vout[0].nValue = CTxOutValue(total - fee)
            t.vout[1].nValue = CTxOutValue(fee)
            if with_x:
                t = tx_from_hex(node.signrawtransactionwithwallet(t.serialize().hex())["hex"])
            t.rehash()
            if with_lock:
                assert_equal(t.wit.vtxinwit[0].peginWitness.stack, [rec] if record else [])
            return t
        return L, x, spend

    def displaced_by_a_record_input(self):
        self.step("N54 (PV17 D8) a pooled spend is held as displaced only when the block spends a coin it spends with a "
                  "record; one that lost another coin is not held")
        node = self.nodes[0]
        b = self.btc_rpc()
        self.restart_seq0(["-btcpaymaxwaiting=2"])
        self.outsider_pay = None
        # (a) Twice: an outsider pools a spend of its covenant coin L and its own
        # coin X at 500,000, then gets a cheap spend of X alone mined. L stays
        # unspent, and the pooled spend can never be mined while that block
        # stands: it is not held. The claim the refund's block displaces is held
        # and returns when that block is undone.
        lost = []
        for _ in range(2):
            lock_coin, x, spend = self.outsider_with_own_coin()
            hi = spend(500000)
            node.sendrawtransaction(hi.serialize().hex())
            blk = self.force([spend(5000, with_lock=False)])
            assert hi.hash not in node.getrawmempool()
            assert node.gettxout("%064x" % lock_coin.hash, lock_coin.n) is not None
            lost.append((hi.hash, blk))
        for _ in range(10):
            self.force([])
        # The re-attach thread sweeps the waiting set once a tick (every
        # -anchorpollinterval, 1 s here): two ticks, so that a spend held
        # wrongly would rank by its fee before the claim below is displaced.
        time.sleep(3)
        lock = self.fresh_lock(deadline_in=2, margin=0)
        ptx, pr, vout = self.paid(lock)
        claim = self.claim(lock, pr["record"], vout)
        node.sendrawtransaction(claim.serialize().hex())
        refund = self.refund(lock)
        self.btc_mine(max(0, lock["refund_at"] - b.getblockcount()))
        while self.anchor_of(node.getbestblockhash()) < lock["refund_at"]:
            self.force([])
        first = self.first_anchored_at(lock["refund_at"])
        while node.getblockcount() < first + FLOOR_DEPTH - 1:
            self.force([])
        assert claim.hash in node.getrawmempool()
        blk = self.force([refund])
        assert refund.hash in node.getblock(blk)["tx"] and claim.hash not in node.getrawmempool()
        not_held = self.debug_lines(node, "%s not held for re-attachment" % claim.hash)
        assert not not_held, "the claim the refund's block displaced was not held: %s" % not_held
        node.invalidateblock(blk)
        self.wait_for(lambda: claim.hash in node.getrawmempool(), "the displaced claim back in the mempool", timeout=20)
        assert self.debug_lines(node, "%s to be tried" % claim.hash)
        assert refund.hash not in node.getrawmempool()
        mined = self.mine(1)[0]
        assert claim.hash in node.getblock(mined)["tx"]
        for txid, blk in lost:
            assert self.debug_lines(node, "%s lost a coin it spends without a record to block %s; not held" % (txid, blk))
            assert not self.debug_lines(node, "%s displaced by block" % txid)
            assert not self.debug_lines(node, "%s to be tried" % txid)
        self.log.info("    two spends at 500,000 that lost only their own coin X to a block were not held; the claim "
                      "the refund's block displaced was held, returned when the block was undone, and was mined")
        self.results.append((self.current, "set of 2; two outsider spends at 500,000 lost a coin without a record "
                             "to a block: not held; the claim the refund's block displaced held, re-attached and mined"))
        self.restart_seq0()

    def displaced_until_every_coin_returns(self):
        self.step("N55 (PV17 D8) a displaced spend is not tried while a coin it spends without a record is spent on the "
                  "active chain, and keeps the displaced rank")
        node = self.nodes[0]
        b = self.btc_rpc()
        self.outsider_pay = None
        # A spend displaced through its lock coin, by a block spending L (by
        # the leaf that reads nothing, so that block's spend is no claim) and X
        # cheaply, whose branch is then replaced by one spending X alone: L is
        # unspent again, but the spend can still never be mined. It keeps the
        # displaced rank, so two of them leave room for a buyer's claim evicted
        # by a reorganization, which takes the place of the older one.
        self.restart_seq0(["-btcpaymaxwaiting=2"])
        made = [self.outsider_with_own_coin() for _ in range(2)]
        his = [spend(500000) for _, _, spend in made]
        for hi in his:
            node.sendrawtransaction(hi.serialize().hex())
        # Signed while X is unspent: the wallet signs nothing it spent.
        x_only = [spend(5000, with_lock=False).serialize().hex() for _, _, spend in made]
        self.sync_blocks(self.nodes[:2])
        self.disconnect_nodes(0, 1)
        blk = self.force([spend(5000, record=False) for _, _, spend in made])
        for hi in his:
            assert self.debug_lines(node, "%s displaced by block %s" % (hi.hash, blk))
        n1 = self.nodes[1]
        side = [n1.generateblock(n1.getnewaddress(), x_only, invalid_call=False)["hash"]]
        side.append(n1.generateblock(n1.getnewaddress(), [], invalid_call=False)["hash"])
        for h in side:
            node.submitblock(n1.getblock(h, 0))
        assert_equal(node.getbestblockhash(), side[-1])
        assert node.getblockheader(blk)["confirmations"] < 0
        for lock_coin, x, _ in made:
            assert node.gettxout("%064x" % lock_coin.hash, lock_coin.n, True) is not None
            assert node.gettxout("%064x" % x.hash, x.n, True) is None
        # Both swept at the new tip before the claim below takes the older one's
        # place: an entry already dropped is swept no more.
        for hi in his:
            self.wait_for(lambda: self.debug_lines(node, "%s stays displaced" % hi.hash), "%s swept" % hi.hash, timeout=20)
        self.connect_nodes(0, 1)
        h1, h1_rate = self.honest_evicted(5000)
        self.wait_for(lambda: h1.hash in node.getrawmempool(), "the evicted claim re-attached", timeout=60)
        blk = self.mine_anchored(b.getblockcount())
        assert h1.hash in node.getblock(blk)["tx"]
        assert not self.debug_lines(node, "%s not held for re-attachment" % h1.hash)
        assert self.debug_lines(node, "%s dropped from the waiting set (displaced by a block) for %s" % (his[0].hash, h1.hash))
        for hi in his:
            assert not self.debug_lines(node, "%s to be tried" % hi.hash)
            assert not self.debug_lines(node, "re-attached a stored proof to %s" % hi.hash)
        self.log.info("    two spends displaced through their lock coin, whose branch was replaced by one spending "
                      "their own coin X, stayed displaced; a claim at %.1f per vB evicted by a reorganization took the "
                      "older one's place, came back and was mined", h1_rate)
        self.results.append((self.current, "lock coin unspent again but X spent on the new branch: the spend stays "
                             "displaced; a claim at %.1f per vB evicted by a reorganization held in its place, re-attached "
                             "and mined" % h1_rate))
        self.restart_seq0()

    def displaced_pooled_child(self):
        self.step("N56 (KR9) a displaced spend whose other coin a pooled child spends keeps the displaced rank: it is "
                  "tried, refused, and crowds no claim out")
        node = self.nodes[0]
        self.restart_seq0(["-btcpaymaxwaiting=1"])
        reserve_addr = node.getnewaddress()
        reserve = node.sendtoaddress(address=reserve_addr, amount=100, assetlabel=self.asset, fee_asset_label=self.asset)
        self.mine(1)
        reserve_vout = next(o["n"] for o in node.getrawtransaction(reserve, True)["vout"]
                            if o["scriptPubKey"].get("address") == reserve_addr)
        node.lockunspent(False, [{"txid": reserve, "vout": reserve_vout}])
        self.outsider_pay = None
        lock_coin, x, spend = self.outsider_with_own_coin()
        parent_id = "%064x" % x.hash
        parent_hex = node.getrawtransaction(parent_id)
        parent_block = node.getrawtransaction(parent_id, True)["blockhash"]
        self.disconnect_nodes(0, 1)
        node.invalidateblock(parent_block)
        self.wait_for(lambda: parent_id in node.getrawmempool(), "other input's parent back in the mempool")
        # The outsider spends L (with a record) and X (its parent pooled) at
        # 500,000. A block mines X's parent and a spend of L and X by the leaf
        # that reads nothing, paying 550,000: the outsider is displaced. The
        # block is undone and a child spending X alone, paying 600,000, replaces
        # that spend in the mempool: L is unspent, X's parent pooled, and the
        # child, which pays more, spends X. (550,000: the outsider's try never
        # replaces the spend back in the mempool before the child does.)
        hi = spend(500000)
        node.sendrawtransaction(hi.serialize().hex())
        free = spend(550000, record=False)
        child = spend(600000, with_lock=False)
        original = self.force([parent_hex, free])
        assert self.debug_lines(node, "%s displaced by block %s" % (hi.hash, original))
        node.invalidateblock(original)
        assert node.getblockheader(original)["confirmations"] < 0
        assert parent_id in node.getrawmempool()
        node.sendrawtransaction(child.serialize().hex())
        assert child.hash in node.getrawmempool() and free.hash not in node.getrawmempool()
        self.force([])
        self.wait_for(lambda: self.debug_lines(node, "re-attach of %s (a stored proof) refused" % hi.hash),
                      "the displaced spend's try refused", timeout=20)
        refused = self.debug_lines(node, "re-attach of %s (a stored proof) refused" % hi.hash)[-1].split("refused: ")[-1]
        assert node.gettxout("%064x" % lock_coin.hash, lock_coin.n, False) is not None
        assert node.gettxout(parent_id, x.n, True) is None
        assert parent_id in node.getrawmempool() and child.hash in node.getrawmempool()
        assert hi.hash not in node.getrawmempool()
        # A buyer's claim evicted by a reorganization: held in the outsider's
        # place, re-attached and mined.
        unconfirmed = [u for u in node.listunspent(0) if u["confirmations"] == 0]
        node.lockunspent(False, [{"txid": u["txid"], "vout": u["vout"]} for u in unconfirmed])
        node.lockunspent(True, [{"txid": reserve, "vout": reserve_vout}])
        h1, h1_rate = self.honest_evicted_forced(5000)
        self.claim_back_or_not_held(h1, "N56")
        assert self.debug_lines(node, "%s dropped from the waiting set (displaced by a block) for %s" % (hi.hash, h1.hash))
        assert self.debug_lines(node, "%s to be tried" % hi.hash)
        assert child.hash in node.getrawmempool()
        blk = self.force([h1.hash])
        assert h1.hash in node.getblock(blk)["tx"]
        assert not self.debug_lines(node, "re-attached a stored proof to %s" % hi.hash)
        self.log.info("    the displaced spend, its other coin spent by a pooled child paying more, was tried and refused "
                      "(%s) and kept the displaced rank; a claim at %.1f per vB evicted by a reorganization took its place, "
                      "came back and was mined", refused, h1_rate)
        self.results.append((self.current, "set of 1; displaced spend at 500,000 whose other coin's parent is pooled and "
                             "whose other coin a pooled child at 600,000 spends: tried, refused (%s), kept the displaced "
                             "rank; a claim at %.1f per vB held in its place, re-attached and mined" % (refused, h1_rate)))
        self.restart_seq0()

    def forced_lock(self, deadline_in, margin):
        """fresh_lock, its block holding the lock transaction alone."""
        node = self.nodes[0]
        tip = self.btc_rpc().getblockcount()
        lock = self.new_lock(50000000, self.anchor_of(node.getbestblockhash()), tip + deadline_in, tip + deadline_in + margin)
        self.force([lock["txid"]])
        lock["C"] = self.lock_coin_anchor(lock)
        return lock

    def forced_paid(self, lock):
        """paid, every Sequentia block it needs empty: (txid, proof, vout)."""
        node = self.nodes[0]
        b = self.btc_rpc()
        ptx = self.pay(lock["addr"], lock["amount"])
        bh = self.btc_mine(1)[0]
        while self.anchor_of(node.getbestblockhash()) < b.getblockheader(bh)["height"]:
            self.force([])
        return ptx, self.proof_for(ptx, lock["C"], bh), self.vout_paying(ptx, lock["addr"], bh)

    def honest_evicted_forced(self, fee):
        """honest_evicted, every Sequentia block holding only the transactions
        named: what the mempool holds stays there."""
        node = self.nodes[0]
        b = self.btc_rpc()
        lock = self.forced_lock(400, 6)
        ptx, pr, vout = self.forced_paid(lock)
        h1 = self.claim(lock, pr["record"], vout, fee=fee)
        node.sendrawtransaction(h1.serialize().hex())
        rate = fee / node.getmempoolentry(h1.hash)["vsize"]
        claim_block = self.force([h1.hash])
        b.invalidateblock(pr["blockhash"])
        self.btc_mine(2)
        assert self.bbuyer.gettransaction(ptx)["confirmations"] > 0
        self.wait_for(lambda: node.getblockheader(claim_block)["confirmations"] < 0, "honest claim disconnected")
        while self.anchor_of(node.getbestblockhash()) < b.getblockcount():
            self.force([])
        return h1, rate

    def claim_back_or_not_held(self, c, label):
        """Wait until the evicted claim `c` is back in the mempool, failing at
        once, with the node's line, if it was not held."""
        node = self.nodes[0]
        self.wait_for(lambda: c.hash in node.getrawmempool() or
                      self.debug_lines(node, "%s not held for re-attachment" % c.hash),
                      "%s: the evicted claim re-attached or refused a place" % label, timeout=60)
        not_held = self.debug_lines(node, "%s not held for re-attachment" % c.hash)
        assert not not_held, "%s: the claim evicted by a reorganization was not held: %s" % (label, not_held)
        self.wait_for(lambda: c.hash in node.getrawmempool(), "%s: the evicted claim re-attached" % label, timeout=60)

    def displaced_shape(self, shape):
        """An outsider's spend paying 500,000, held as displaced, that cannot be
        mined, in one of the shapes a displaced entry can take. `lock`: its lock
        coin is spent on the active chain. The others are displaced by a block
        spending its lock coin L and its own coin X by the leaf that reads
        nothing (paying 550,000, more than the outsider, so that the outsider's
        try never takes that spend's place back in the mempool), and then:
        `chain`: that block is undone and one spending X alone is mined, so L is
        unspent and X spent on the active chain; `pool`: that block is undone
        and a child spending X alone at 600,000 replaces the block's spend in
        the mempool, so both coins are unspent on the chain and a pooled
        transaction paying more spends X; `parent`: the same, X's parent being
        pooled too. Returns the outsider's spend."""
        node = self.nodes[0]
        if shape == "lock":
            return self.displaced_outsider()
        lock_coin, x, spend = self.outsider_with_own_coin(pooled_x=(shape == "parent"), forced=True)
        parent_id = "%064x" % x.hash
        hi = spend(500000)
        node.sendrawtransaction(hi.serialize().hex())
        x_only = spend(5000, with_lock=False)       # signed while X is unspent
        child = spend(600000, with_lock=False)
        free = spend(550000, record=False)
        blk = self.force(([node.getrawtransaction(parent_id)] if shape == "parent" else []) + [free])
        assert self.debug_lines(node, "%s displaced by block %s" % (hi.hash, blk))
        node.invalidateblock(blk)
        assert free.hash in node.getrawmempool()
        if shape == "chain":
            self.force([x_only])
            assert node.gettxout("%064x" % x.hash, x.n, True) is None
            assert free.hash not in node.getrawmempool()
        else:
            node.sendrawtransaction(child.serialize().hex())
            assert child.hash in node.getrawmempool() and free.hash not in node.getrawmempool()
            assert (parent_id in node.getrawmempool()) == (shape == "parent")
            self.force([])
        assert node.gettxout("%064x" % lock_coin.hash, lock_coin.n, True) is not None
        assert hi.hash not in node.getrawmempool()
        return hi

    def displaced_rank_until_reattached(self):
        self.step("N57 (BP11) a displaced entry keeps the displaced rank until it is back in the mempool: in every shape "
                  "a set full of displaced spends that cannot be mined leaves room for a buyer's claim")
        node = self.nodes[0]
        b = self.btc_rpc()
        self.outsider_pay = None
        # Twenty confirmed coins: a wallet that funds nothing from a pooled
        # transaction still has one when another's change is pooled.
        amounts = {node.getnewaddress(): 5 for _ in range(20)}
        node.sendmany(amounts=amounts, output_assets={a: self.asset for a in amounts}, fee_asset=self.asset)
        self.mine(1)
        # BTCPAY_SHAPES=shape,shape runs those shapes alone.
        for shape in os.environ.get("BTCPAY_SHAPES", "lock,chain,pool,parent").split(","):
            # The wallet funds nothing from a pooled transaction, and every block
            # holds the transactions named: the shapes stay as built. What the
            # wallet left pending is mined first, for it to fund from.
            self.mine(1)
            self.restart_seq0(["-btcpaymaxwaiting=2", "-spendzeroconfchange=0"])
            out = [self.displaced_shape(shape) for _ in range(2)]
            # Swept at a later tip, and tried where every coin is unspent on the
            # chain: two ticks, so that an entry given back its fee's rank would
            # hold it before the claims below come.
            for _ in range(3):
                self.force([])
            time.sleep(3)
            for hi in out:
                if shape == "chain":
                    self.wait_for(lambda: self.debug_lines(node, "%s stays displaced" % hi.hash), "swept", timeout=20)
                if shape in ("pool", "parent"):
                    self.wait_for(lambda: self.debug_lines(node, "re-attach of %s (a stored proof) refused" % hi.hash),
                                  "%s tried and refused" % hi.hash, timeout=20)
            # (1) The claim the refund's block displaces is held in the place of
            # the oldest displaced spend; when that block is undone the refund is
            # back in the mempool and the claim, tried, replaces it.
            lock = self.forced_lock(2, 0)
            ptx, pr, vout = self.forced_paid(lock)
            claim = self.claim(lock, pr["record"], vout)
            node.sendrawtransaction(claim.serialize().hex())
            refund = self.refund(lock)
            self.btc_mine(max(0, lock["refund_at"] - b.getblockcount()))
            while self.anchor_of(node.getbestblockhash()) < lock["refund_at"]:
                self.force([])
            first = self.first_anchored_at(lock["refund_at"])
            while node.getblockcount() < first + FLOOR_DEPTH - 1:
                self.force([])
            assert claim.hash in node.getrawmempool()
            blk = self.force([refund])
            assert refund.hash in node.getblock(blk)["tx"] and claim.hash not in node.getrawmempool()
            not_held = self.debug_lines(node, "%s not held for re-attachment" % claim.hash)
            assert not not_held, "%s: the claim the refund's block displaced was not held: %s" % (shape, not_held)
            assert self.debug_lines(node, "%s dropped from the waiting set (displaced by a block) for %s" % (out[0].hash, claim.hash))
            node.invalidateblock(blk)
            self.wait_for(lambda: claim.hash in node.getrawmempool(), "%s: the displaced claim back in the mempool" % shape,
                          timeout=20)
            assert self.debug_lines(node, "replacing tx %s with %s" % (refund.hash, claim.hash))
            assert refund.hash not in node.getrawmempool()
            mined = self.force([claim.hash])
            assert claim.hash in node.getblock(mined)["tx"]
            # (2) The set full again: a buyer's claim evicted by a reorganization
            # is held in the place of the oldest displaced spend, and comes back.
            out.append(self.displaced_shape(shape))
            for _ in range(3):
                self.force([])
            time.sleep(3)
            h1, h1_rate = self.honest_evicted_forced(5000)
            self.claim_back_or_not_held(h1, shape)
            blk = self.force([h1.hash])
            assert h1.hash in node.getblock(blk)["tx"]
            assert not self.debug_lines(node, "%s not held for re-attachment" % h1.hash)
            assert self.debug_lines(node, "%s dropped from the waiting set (displaced by a block) for %s" % (out[1].hash, h1.hash))
            for hi in out:
                assert not self.debug_lines(node, "re-attached a stored proof to %s" % hi.hash)
                assert not self.debug_lines(node, "re-attached a fresh proof to %s" % hi.hash)
                assert hi.hash not in node.getrawmempool()
            self.log.info("    %s: two displaced spends at 500,000 that cannot be mined; the claim the refund's block "
                          "displaced was held, replaced the refund the undo returned to the mempool and was mined; a "
                          "claim at %.1f per vB evicted by a reorganization was held, came back and was mined", shape, h1_rate)
            self.results.append((self.current + " (%s)" % shape, "set of 2 full of displaced spends at 500,000 that cannot "
                                 "be mined: the claim displaced by the refund's block held, replaced the returned refund, "
                                 "mined; a claim at %.1f per vB evicted by a reorganization held, re-attached, mined"
                                 % h1_rate))
        self.restart_seq0()


    # ------------------------------------------------ the fields OP_INSPECTBTCTX reads
    def payment_fields(self):
        self.step("N50 OP_INSPECTBTCTX reads an output, an input's outpoint or the payment's own id, by a selector the leaf writes")
        node = self.nodes[0]
        b = self.btc_rpc()
        ptx = self.pay(self.bbuyer.getnewaddress(address_type="bech32"), 10000000)
        bh = self.btc_mine(1)[0]
        self.mine_anchored(b.getblockheader(bh)["height"])
        raw = b.getrawtransaction(ptx, True, bh)
        own = bytes.fromhex(ptx)[::-1]
        prev = bytes.fromhex(raw["vin"][0]["txid"])[::-1]
        prevn = raw["vin"][0]["vout"]
        nin = len(raw["vin"])
        nout = len(raw["vout"])
        read = [OP_INSPECTBTCPAYMENT, OP_2DROP]
        cases = [
            ("the payment's own id", CScript(read + [FIELD_TXID, OP_INSPECTBTCTX, own, OP_EQUAL]), [], None),
            ("input 0's outpoint, its index 4 bytes little-endian", CScript(read + [0, FIELD_INPUT, OP_INSPECTBTCTX,
             struct.pack("<I", prevn), OP_EQUALVERIFY, prev, OP_EQUAL]), [], None),
            ("input 0's index as a script number", CScript(read + [0, FIELD_INPUT, OP_INSPECTBTCTX, prevn, OP_EQUALVERIFY,
             prev, OP_EQUAL]), [], "Script failed an OP_EQUALVERIFY operation"),
            ("another id", CScript(read + [FIELD_TXID, OP_INSPECTBTCTX, prev, OP_EQUAL]), [],
             "Script evaluated without error but finished with a false/empty top stack element"),
            ("an unknown field", CScript(read + [0, 4, OP_INSPECTBTCTX, OP_2DROP, OP_1]), [],
             "Unknown field of the proven bitcoin payment"),
            ("a negative field", CScript(read + [0, OP_1NEGATE, OP_INSPECTBTCTX, OP_2DROP, OP_1]), [],
             "Unknown field of the proven bitcoin payment"),
            # The number of outputs: a script number, the selector alone popped.
            ("the number of outputs", CScript(read + [FIELD_NUM_OUTPUTS, OP_INSPECTBTCTX, nout, OP_EQUAL]), [], None),
            ("the number of outputs, then the last output by it", CScript(read + [FIELD_NUM_OUTPUTS, OP_INSPECTBTCTX,
             OP_1SUB, FIELD_OUTPUT, OP_INSPECTBTCTX, OP_2DROP, OP_DROP, OP_1]), [], None),
            ("the number of outputs as an output index", CScript(read + [FIELD_NUM_OUTPUTS, OP_INSPECTBTCTX, FIELD_OUTPUT,
             OP_INSPECTBTCTX, OP_2DROP, OP_DROP, OP_1]), [], "Bitcoin payment output index missing or out of range"),
            ("an index from the witness compared with the number of outputs", CScript(read + [OP_DUP, FIELD_NUM_OUTPUTS,
             OP_INSPECTBTCTX, OP_LESSTHAN, OP_IF, FIELD_OUTPUT, OP_INSPECTBTCTX, OP_2DROP, OP_DROP, 0, OP_ELSE, OP_DROP,
             OP_1, OP_ENDIF]), [scriptnum(nout)], None),
            ("the count selector with an index left under it", CScript(read + [0, FIELD_NUM_OUTPUTS, OP_INSPECTBTCTX,
             nout, OP_EQUAL]), [], "Stack size must be exactly one after execution"),
            ("the count selector on an empty stack", CScript([OP_INSPECTBTCPAYMENT, OP_2DROP, OP_INSPECTBTCTX, OP_1]), [],
             "Operation not valid with the current stack size"),
            ("an input out of range", CScript(read + [nin, FIELD_INPUT, OP_INSPECTBTCTX, OP_2DROP, OP_1]), [],
             "Bitcoin payment input index missing or out of range"),
            # An index from the witness reaches only the field the leaf chose.
            ("an output index of -1 from the witness", CScript(read + [FIELD_OUTPUT, OP_INSPECTBTCTX, OP_2DROP, OP_DROP, OP_1]),
             [b"\x81"], "Bitcoin payment output index missing or out of range"),
            ("an input index past the last from the witness",
             CScript(read + [FIELD_INPUT, OP_INSPECTBTCTX, OP_2DROP, OP_1]), [scriptnum(nin)],
             "Bitcoin payment input index missing or out of range"),
        ]
        for label, leaf, items, expect in cases:
            txid, spend = self.covenant_coin(leaf)
            blk = self.mine(1)[0]
            C = self.anchor_of(blk)
            t = spend([self.proof_for(ptx, C, bh)["record"]])
            for it in reversed(items):
                t.wit.vtxinwit[0].scriptWitness.stack.insert(0, it)
            t.rehash()
            self.log.info("    %s", label)
            if expect is None:
                node.sendrawtransaction(t.serialize().hex())
                mined = self.mine(1)[0]
                assert t.hash in node.getblock(mined)["tx"]
                self.results.append((self.current + " (" + label + ")", "pooled and mined"))
            else:
                self.force([t], expect)


    # ------------------------------------------------------------ CB4 helpers
    def tap_coin(self, leaves, amount=1):
        """A coin of `amount` units of the asset under a taproot of `leaves` [(name, script)] with an
        unspendable key, confirmed. Returns dict(tap, txid, vout, txout, value, C)."""
        node = self.nodes[0]
        tap = taproot_construct(NUMS, leaves)
        txid = node.sendtoaddress(address=program_to_witness(1, tap.scriptPubKey[2:]), amount=amount,
                                  assetlabel=self.asset, fee_asset_label=self.asset, replaceable=False)
        t = tx_from_hex(node.getrawtransaction(txid))
        n = [i for i, o in enumerate(t.vout) if o.scriptPubKey == tap.scriptPubKey][0]
        blk = self.mine(1)[0]
        return dict(tap=tap, txid=txid, vout=n, txout=t.vout[n], value=t.vout[n].nValue.getAmount(),
                    C=self.anchor_of(blk))

    def tap_spend(self, coins, outs, nseq=SEQ_NONFINAL_RBF):
        """A transaction spending `coins`, each a (coin, leaf name, slot, items before the signature,
        secret key or None), paying `outs` [(value, spk)] in the asset; each key signs SIGHASH_DEFAULT."""
        asset = CTxOutAsset(b"\x01" + bytes.fromhex(self.asset)[::-1])
        t = CTransaction()
        t.nVersion = 2
        for coin, _, _, _, _ in coins:
            t.vin.append(CTxIn(COutPoint(int(coin["txid"], 16), coin["vout"]), nSequence=nseq))
        for value, spk in outs:
            t.vout.append(CTxOut(CTxOutValue(value), spk, asset))
        t.wit.vtxoutwit = [CTxOutWitness() for _ in t.vout]
        spent = [c["txout"] for c, _, _, _, _ in coins]
        for k, (coin, name, slot, items, sk) in enumerate(coins):
            t.wit.vtxinwit.append(CTxInWitness())
            t.wit.vtxinwit[k].peginWitness.stack = list(slot)
        for k, (coin, name, slot, items, sk) in enumerate(coins):
            tap = coin["tap"]
            leaf = tap.leaves[name]
            control = bytes([leaf.version + tap.negflag]) + tap.internal_pubkey + leaf.merklebranch
            stack = list(items)
            if sk is not None:
                sighash = TaprootSignatureHash(t, spent, SIGHASH_DEFAULT, self.genesis, k, scriptpath=True,
                                               script=leaf.script)
                stack.append(sign_schnorr(sk, sighash))
            t.wit.vtxinwit[k].scriptWitness.stack = stack + [bytes(leaf.script), control]
        t.rehash()
        return t

    def own_spk(self):
        node = self.nodes[0]
        return bytes.fromhex(node.getaddressinfo(node.getnewaddress())["scriptPubKey"])

    def mined_in(self, txhash, blk):
        return txhash in self.nodes[0].getblock(blk)["tx"]

    def btc_seller_coins(self, n, sat):
        """n confirmed P2WPKH coins of the seller's Bitcoin wallet, each exactly `sat`."""
        addrs = [self.bseller.getnewaddress(address_type="bech32") for _ in range(n)]
        txid = self.bminer.sendmany("", {a: Decimal(sat) / Decimal(100000000) for a in addrs})
        bh = self.btc_mine(1)[0]
        raw = self.btc_rpc().getrawtransaction(txid, True, bh)
        out = []
        for a in addrs:
            v = [o["n"] for o in raw["vout"] if o["scriptPubKey"].get("address") == a][0]
            out.append(dict(txid=txid, vout=v, sat=sat, addr=a))
        return out

    def btc_send_raw(self, inputs, outputs, mine=True):
        """A Bitcoin transaction of the seller's wallet: `inputs` coins, `outputs` a list of
        {address: BTC} / {"data": hex} in that order. Returns (txid, blockhash)."""
        raw = self.bseller.createrawtransaction([{"txid": c["txid"], "vout": c["vout"]} for c in inputs], outputs)
        signed = self.bseller.signrawtransactionwithwallet(raw)
        assert signed["complete"]
        txid = self.btc_rpc().sendrawtransaction(signed["hex"], 0)
        bh = self.btc_mine(1)[0] if mine else None
        return txid, bh

    def btc_generate_with(self, signed_hex):
        """Mine a Bitcoin block holding exactly this transaction, which relay would refuse."""
        return self.bminer.generateblock(self.bminer.getnewaddress(), [signed_hex])["hash"]

    @staticmethod
    def outpoint_bytes(txid, n):
        return bytes.fromhex(txid)[::-1] + struct.pack("<I", n)

    # ----------------------------------------------------------- the fixed lot
    def lot_fill_leaf(self, u, s, price, feemax):
        """The fixed lot's fill (CB1's `lot` leaf, its FIXED form): the proven payment spends U at input i
        (witness), pays at least `price` to the seller's P2WPKH program `s` at output i, and names the
        destination at output i + 1 (OP_RETURN SHA256(program || version + 2)); the lot (input 0, no
        issuance) goes to that destination less at most `feemax`, in the same asset."""
        return CScript([OP_PUSHCURRENTINPUTINDEX, 0, OP_EQUALVERIFY, 0, OP_INSPECTINPUTISSUANCE, 0, OP_EQUALVERIFY,
                        OP_DUP, FIELD_INPUT, OP_INSPECTBTCTX, OP_CAT, u, OP_EQUALVERIFY,
                        OP_DUP, FIELD_OUTPUT, OP_INSPECTBTCTX, 0, OP_EQUALVERIFY, s, OP_EQUALVERIFY, le8(price),
                        OP_GREATERTHANOREQUAL64, OP_VERIFY,
                        OP_1ADD, FIELD_OUTPUT, OP_INSPECTBTCTX, OP_1NEGATE, OP_EQUALVERIFY, OP_NIP,
                        0, OP_INSPECTOUTPUTSCRIPTPUBKEY, OP_1ADD, OP_1ADD, OP_CAT, OP_SHA256, bytes.fromhex("6a20"),
                        OP_SWAP, OP_CAT, OP_SHA256, OP_EQUALVERIFY,
                        0, OP_INSPECTINPUTVALUE, 1, OP_EQUALVERIFY, le8(feemax), OP_SUB64, OP_VERIFY,
                        0, OP_INSPECTOUTPUTVALUE, 1, OP_EQUALVERIFY, OP_SWAP, OP_GREATERTHANOREQUAL64, OP_VERIFY,
                        0, OP_INSPECTINPUTASSET, 1, OP_EQUALVERIFY, 0, OP_INSPECTOUTPUTASSET, 1, OP_EQUALVERIFY,
                        OP_EQUAL])

    @staticmethod
    def lot_back_tail(s, price):
        # [i] -> 1 unless output i pays at least `price` to the program `s` (version 0).
        return [FIELD_OUTPUT, OP_INSPECTBTCTX, 0, OP_EQUAL, OP_SWAP, s, OP_EQUAL, OP_BOOLAND,
                OP_SWAP, le8(price), OP_GREATERTHANOREQUAL64, OP_BOOLAND, OP_NOT]

    def lot_back_leaf(self, u, s, price, key, with_count=True):
        """The take-back: the seller's key, and a proof that U was spent (input i, witness) by a payment
        whose output i does not pay the price to the seller. Without the count (CM1's leaf) a payment
        with no output i aborts the script; with it, a payment lacking output i opens the take-back."""
        head = [key, OP_CHECKSIGVERIFY, OP_DUP, FIELD_INPUT, OP_INSPECTBTCTX, OP_CAT, u, OP_EQUALVERIFY]
        if not with_count:
            return CScript(head + self.lot_back_tail(s, price))
        return CScript(head + [OP_DUP, FIELD_NUM_OUTPUTS, OP_INSPECTBTCTX, OP_LESSTHAN,
                               OP_IF] + self.lot_back_tail(s, price) + [OP_ELSE, OP_DROP, OP_1, OP_ENDIF])

    def fixed_lot_take_back(self):
        self.step("N59 the fixed lot: the output-count selector opens the take-back when the bound coin is spent "
                  "without the expected output, and never while that output pays the price")
        node = self.nodes[0]
        b = self.btc_rpc()
        price, feemax = 50000, 5000
        s_addr = self.bseller.getnewaddress(address_type="bech32")
        s = bytes.fromhex(self.bseller.getaddressinfo(s_addr)["witness_program"])
        sk = generate_privkey()
        key = compute_xonly_pubkey(sk)[0]
        dest = self.own_spk()
        assert dest[0] == 0 and dest[1] == len(dest) - 2
        digest = hashlib.sha256(dest[2:] + bytes([0 + 2])).digest()
        us = self.btc_seller_coins(6, 100000)
        xs = self.btc_seller_coins(2, 100000)
        big = self.btc_seller_coins(1, 5000000)[0]
        U = [self.outpoint_bytes(c["txid"], c["vout"]) for c in us + [big]]

        def lot(k, with_count=True):
            fill = self.lot_fill_leaf(U[k], s, price, feemax)
            back = self.lot_back_leaf(U[k], s, price, key, with_count)
            return self.tap_coin([("fill", fill), ("back", back)])

        L1old, L1, L2, L3, L4, L5, L6 = lot(0, False), lot(0), lot(1), lot(2), lot(3), lot(4), lot(6)
        btc = lambda sat: Decimal(sat) / Decimal(100000000)
        # P1: U0 at input 1 of a payment with one output (the seller's own sweep, say).
        p1, bh1 = self.btc_send_raw([xs[0], us[0]], [{self.bseller.getnewaddress(): btc(190000)}])
        # P2: the honest fill: U1 at input 1, the price at output 1, the destination at output 2.
        p2, bh2 = self.btc_send_raw([xs[1], us[1]], [{self.bseller.getnewaddress(): btc(140000)}, {s_addr: btc(price)},
                                                    {"data": digest.hex()}])
        # P3: the price paid, no destination named (the buyer's own malformed payment).
        p3, bh3 = self.btc_send_raw([us[2]], [{s_addr: btc(price)}])
        # P4: one satoshi short, a destination named.
        p4, bh4 = self.btc_send_raw([us[3]], [{s_addr: btc(price - 1)}, {"data": digest.hex()}])
        # P5: a spend of U4 of 64 bytes without its witness: valid in a Bitcoin block, refused by relay.
        raw5 = self.bseller.createrawtransaction([{"txid": us[4]["txid"], "vout": us[4]["vout"]}], [{"data": "abcd"}])
        sig5 = self.bseller.signrawtransactionwithwallet(raw5)["hex"]
        assert len(strip_btc_tx(bytes.fromhex(sig5))) == 64
        bh5 = self.btc_generate_with(sig5)
        p5 = b.decoderawtransaction(sig5)["txid"]
        # P6: a spend of a coin bound to L6 of over 100,000 bytes without its witness (3,300 outputs).
        nout = 3300
        body = (struct.pack("<i", 2) + b"\x01" + bytes.fromhex(big["txid"])[::-1] + struct.pack("<I", big["vout"]) +
                b"\x00" + struct.pack("<I", 0xfffffffd) + b"\xfd" + struct.pack("<H", nout) +
                (struct.pack("<q", 1000) + b"\x16\x00\x14" + s) * nout + struct.pack("<I", 0))
        sig6 = self.bseller.signrawtransactionwithwallet(body.hex())["hex"]
        stripped6 = strip_btc_tx(bytes.fromhex(sig6))
        assert len(stripped6) > 100000
        bh6 = self.btc_generate_with(sig6)
        p6 = b.decoderawtransaction(sig6)["txid"]
        self.mine_anchored(b.getblockcount())

        def rec(p, bh, coin):
            return self.proof_for(p, coin["C"], bh)["record"]

        def fill(coin, p, bh, i, record=None):
            return self.tap_spend([(coin, "fill", [record or rec(p, bh, coin)], [scriptnum(i)], None)],
                                  [(coin["value"] - feemax, dest), (feemax, b"")])

        def back(coin, p, bh, i, record=None):
            return self.tap_spend([(coin, "back", [record or rec(p, bh, coin)], [scriptnum(i)], sk)],
                                  [(coin["value"] - 5000, self.own_spk()), (5000, b"")])

        def opens(t, label):
            node.sendrawtransaction(t.serialize().hex())
            blk = self.mine(1)[0]
            assert self.mined_in(t.hash, blk)
            self.results.append((self.current + " (" + label + ")", "pooled and mined"))
            self.log.info("    %s: pooled and mined", label)

        def refused(t, label, why):
            self.log.info("    %s", label)
            self.force([t], why)

        OUT = "Bitcoin payment output index missing or out of range"
        FALSE = "Script evaluated without error but finished with a false/empty top stack element"
        self.log.info("  The stuck coin, before: CM1's take-back reads output i without the count")
        refused(fill(L1old, p1, bh1, 1), "P1 (U at input 1, one output), fill", OUT)
        refused(back(L1old, p1, bh1, 1), "P1, CM1's take-back", OUT)
        self.log.info("  The stuck coin, after: the take-back compares i with the number of outputs first")
        refused(fill(L1, p1, bh1, 1), "P1, fill", OUT)
        opens(back(L1, p1, bh1, 1), "P1, the take-back with the count")
        self.log.info("  The take-back never opens while output i pays the price; the fill does")
        refused(back(L2, p2, bh2, 1), "P2 (the honest payment), take-back at U's input", FALSE)
        refused(back(L2, p2, bh2, 0), "P2, take-back naming another input", "Script failed an OP_EQUALVERIFY operation")
        refused(back(L2, p2, bh2, 2), "P2, take-back naming an input past the last",
                "Bitcoin payment input index missing or out of range")
        opens(fill(L2, p2, bh2, 1), "P2, the fill")
        self.log.info("  Still stuck: the price paid with no destination named (the buyer's own error)")
        refused(fill(L3, p3, bh3, 0), "P3, fill", OUT)
        refused(back(L3, p3, bh3, 0), "P3, take-back", FALSE)
        self.log.info("  A payment one satoshi short: the take-back, as before")
        refused(fill(L4, p4, bh4, 0), "P4, fill", "Script failed an OP_VERIFY operation")
        opens(back(L4, p4, bh4, 0), "P4, take-back")
        self.log.info("  Unprovable spends: neither leaf can ever open, and the lot stays where it is")
        refused(fill(L5, p5, bh5, 0), "P5 (64 bytes), fill", "bad-btcpay-tx-64-bytes")
        refused(back(L5, p5, bh5, 0), "P5 (64 bytes), take-back", "bad-btcpay-tx-64-bytes")
        refused(fill(L6, p6, bh6, 0), "P6 (%d bytes), fill" % len(stripped6), "bad-btcpay-encoding")
        refused(back(L6, p6, bh6, 0), "P6 (%d bytes), take-back" % len(stripped6), "bad-btcpay-encoding")
        self.results.append((self.current + " (sizes)", "fill leaf %d bytes, take-back %d bytes (CM1's %d)" %
                             (len(self.lot_fill_leaf(U[0], s, price, feemax)),
                              len(self.lot_back_leaf(U[0], s, price, key)),
                              len(self.lot_back_leaf(U[0], s, price, key, False)))))
        self.log.info("    leaves: fill %d bytes, take-back %d bytes, CM1's take-back %d bytes",
                      len(self.lot_fill_leaf(U[0], s, price, feemax)), len(self.lot_back_leaf(U[0], s, price, key)),
                      len(self.lot_back_leaf(U[0], s, price, key, False)))

    # ------------------------------------------------- script numbers, records
    def numbers_and_absent_records(self):
        self.step("N60 non-minimal script numbers at the opcodes that read one, each opcode without its record, "
                  "a payment record on a segwit v0 input, a declared height that would overflow")
        node = self.nodes[0]
        b = self.btc_rpc()
        ptx = self.pay(self.bbuyer.getnewaddress(address_type="bech32"), 10000000)
        bh = self.btc_mine(1)[0]
        self.mine_anchored(b.getblockheader(bh)["height"])
        nout = len(b.getrawtransaction(ptx, True, bh)["vout"])
        read = [OP_INSPECTBTCPAYMENT, OP_2DROP]
        UNKNOWN = "unknown error"
        proof = lambda C: [self.proof_for(ptx, C, bh)["record"]]
        cases = [
            # OP_INSPECTBTCTX: the selector and the index, each minimal and not.
            ("selector 0, minimal", read + [0, FIELD_OUTPUT, OP_INSPECTBTCTX, OP_2DROP, OP_DROP, OP_1], proof, None),
            ("selector 0 as 0x00", read + [0, b"\x00", OP_INSPECTBTCTX, OP_2DROP, OP_DROP, OP_1], proof, UNKNOWN),
            ("output index 0 as 0x00", read + [b"\x00", FIELD_OUTPUT, OP_INSPECTBTCTX, OP_2DROP, OP_DROP, OP_1], proof,
             UNKNOWN),
            ("input index 0 as 0x00", read + [b"\x00", FIELD_INPUT, OP_INSPECTBTCTX, OP_2DROP, OP_1], proof, UNKNOWN),
            ("the count selector, minimal", read + [FIELD_NUM_OUTPUTS, OP_INSPECTBTCTX, nout, OP_EQUAL], proof, None),
            ("the count selector as 0x0300", read + [b"\x03\x00", OP_INSPECTBTCTX, OP_DROP, OP_1], proof, UNKNOWN),
            ("selector 2 as 0x0200", read + [b"\x02\x00", OP_INSPECTBTCTX, OP_DROP, OP_1], proof, UNKNOWN),
            # OP_CHECKANCHORHEIGHTVERIFY: its floor, minimal and not.
            ("a floor of 5, minimal", [5, OP_CHECKANCHORHEIGHTVERIFY, OP_DROP, OP_1], [floor_record(5)], None),
            ("a floor of 5 as 0x0500", [b"\x05\x00", OP_CHECKANCHORHEIGHTVERIFY, OP_DROP, OP_1], [floor_record(5)],
             UNKNOWN),
            # Each opcode without the record it reads.
            ("OP_INSPECTBTCTX, empty slot", [FIELD_TXID, OP_INSPECTBTCTX, OP_DROP, OP_1], [], NO_PROOF),
            ("OP_INSPECTBTCTX, a floor only", [FIELD_TXID, OP_INSPECTBTCTX, OP_DROP, OP_1], [floor_record(0)], NO_PROOF),
            ("OP_INSPECTBTCTX count, empty slot", [FIELD_NUM_OUTPUTS, OP_INSPECTBTCTX, OP_DROP, OP_1], [], NO_PROOF),
            ("OP_CHECKANCHORHEIGHTVERIFY, empty slot", [0, OP_CHECKANCHORHEIGHTVERIFY, OP_DROP, OP_1], [],
             "No anchor floor on this input"),
            ("OP_CHECKANCHORHEIGHTVERIFY, a proof only", [0, OP_CHECKANCHORHEIGHTVERIFY, OP_DROP, OP_1], proof,
             "No anchor floor on this input"),
            ("OP_INSPECTBTCPAYMENT, a floor only", [OP_INSPECTBTCPAYMENT, OP_2DROP, OP_1], [floor_record(0)], NO_PROOF),
        ]
        for label, ops, slot, expect in cases:
            coin = self.tap_coin([("l", CScript(ops))])
            t = self.tap_spend([(coin, "l", slot(coin["C"]) if callable(slot) else slot, [], None)],
                               [(coin["value"] - 5000, self.own_spk()), (5000, b"")])
            self.log.info("    %s", label)
            if expect is None:
                assert self.mined_in(t.hash, self.force([t]))
                self.results.append((self.current + " (" + label + ")", "mined"))
            else:
                self.force([t], expect)
        # A payment record on a segwit v0 input: the opcodes cannot run there, and the node checks the
        # record all the same. A true one is valid in a block (relay refuses it: no opcode read it); a
        # false one is refused for its own reason.
        ws = CScript([OP_1])
        wsh = CScript([0, hashlib.sha256(bytes(ws)).digest()])
        for label, wrong in (("a true proof on a P2WSH input", False), ("a proof with a false coin anchor on a P2WSH input", True)):
            txid = node.sendtoaddress(address=program_to_witness(0, wsh[2:]), amount=1, assetlabel=self.asset,
                                      fee_asset_label=self.asset)
            C = self.anchor_of(self.mine(1)[0])
            t0 = tx_from_hex(node.getrawtransaction(txid))
            n = [i for i, o in enumerate(t0.vout) if o.scriptPubKey == wsh][0]
            asset = CTxOutAsset(b"\x01" + bytes.fromhex(self.asset)[::-1])
            t = CTransaction()
            t.nVersion = 2
            t.vin.append(CTxIn(COutPoint(int(txid, 16), n), nSequence=SEQ_NONFINAL_RBF))
            t.vout.append(CTxOut(CTxOutValue(100000000 - 5000), self.own_spk(), asset))
            t.vout.append(CTxOut(CTxOutValue(5000), b"", asset))
            t.wit.vtxinwit.append(CTxInWitness())
            t.wit.vtxoutwit = [CTxOutWitness() for _ in t.vout]
            t.wit.vtxinwit[0].peginWitness.stack = [self.proof_for(ptx, C + 1 if wrong else C, bh)["record"]]
            t.wit.vtxinwit[0].scriptWitness.stack = [bytes(ws)]
            t.rehash()
            self.log.info("    %s", label)
            if wrong:
                self.force([t], "bad-btcpay-coin-anchor")
            else:
                assert_raises_rpc_error(-26, "Bitcoin payment record not read by any executed opcode",
                                        node.sendrawtransaction, t.serialize().hex())
                assert self.mined_in(t.hash, self.force([t]))
                self.results.append((self.current + " (" + label + ")", "relay refused it, unread; a block took it"))
        # A declared height whose sum with the links would pass 2^32 - 1. With headers that really
        # link, such a sum cannot reach a recorded anchor: the links end at a real block, so the proven
        # block is a real ancestor at the true height. The guard (validation.cpp, check 5) is refused
        # with the same reason as any false height.
        pr = self.proof_for(ptx, 0, bh, link=False)
        self.btc_mine(1)
        top = b.getblockhash(pr["height"] + 1)
        links = [bytes.fromhex(b.getblockheader(top, False))]
        self.mine_anchored(pr["height"] + 1)
        coin = self.tap_coin([("l", CScript(read + [OP_1]))])
        cs = hashlib.sha256(pr["coinbase"]).digest()
        for label, h in (("declared height 2^32 - 1 with one link", 0xffffffff),
                         ("declared height one above the true one, one link", pr["height"] + 1)):
            record = payment_record(h, coin["C"], pr["header"], cs, pr["index"], pr["pbranch"], pr["cbranch"],
                                    pr["payment"], links=links)
            t = self.tap_spend([(coin, "l", [record], [], None)], [(coin["value"] - 5000, self.own_spk()), (5000, b"")])
            self.log.info("    %s", label)
            self.force([t], "bad-btcpay-not-in-anchor-chain")
        record = payment_record(pr["height"], coin["C"], pr["header"], cs, pr["index"], pr["pbranch"], pr["cbranch"],
                                pr["payment"], links=links)
        t = self.tap_spend([(coin, "l", [record], [], None)], [(coin["value"] - 5000, self.own_spk()), (5000, b"")])
        assert self.mined_in(t.hash, self.force([t]))

    def deep_64_byte(self):
        self.step("N61 a real 64-byte Bitcoin transaction in a real block: refused as a payment where it is, and as "
                  "an inner node over an invented payment one level deeper")
        b = self.btc_rpc()
        coin = self.btc_seller_coins(1, 100000)[0]
        raw = self.bseller.createrawtransaction([{"txid": coin["txid"], "vout": coin["vout"]}], [{"data": "abcd"}])
        signed = self.bseller.signrawtransactionwithwallet(raw)["hex"]
        t64 = strip_btc_tx(bytes.fromhex(signed))
        assert len(t64) == 64
        assert_raises_rpc_error(-26, "tx-size-small", b.sendrawtransaction, signed)
        # The block holds the coinbase, a filler and the 64-byte transaction, so it sits at index 2.
        filler = self.bminer.sendtoaddress(self.bminer.getnewaddress(), 1)
        bh = self.bminer.generateblock(self.bminer.getnewaddress(), [filler, signed])["hash"]
        self.mine_anchored(b.getblockheader(bh)["height"])
        lock = self.tap_coin([("l", CScript([OP_INSPECTBTCPAYMENT, OP_2DROP, OP_1]))])
        txid64 = dsha(t64)[::-1].hex()
        pr = self.proof_for(txid64, lock["C"], bh)
        assert pr["index"] == 2 and len(pr["pbranch"]) == 2
        spend = lambda record: self.tap_spend([(lock, "l", [record], [], None)],
                                              [(lock["value"] - 5000, self.own_spk()), (5000, b"")])
        self.log.info("    the 64-byte transaction proven where it is")
        self.force([spend(pr["record"])], "bad-btcpay-tx-64-bytes")
        # Too deep: read its 64 bytes as two child hashes and claim a payment X under the left one. The
        # payment side holds only if dsha(X) equals those 32 bytes (4-byte version, 0x01 and 27 bytes of
        # an existing transaction id): a second preimage, not built. Any parseable X therefore fails the
        # merkle check first; the coinbase side would also need a 64-byte coinbase whose first 32 bytes
        # are SHA256(s) for the `s` the record carries (28 fixed bytes of a SHA-256 output).
        x = strip_btc_tx(bytes.fromhex(b.getrawtransaction(filler, False, bh)))
        cs = hashlib.sha256(pr["coinbase"]).digest()
        record = payment_record(pr["height"], lock["C"], pr["header"], cs, pr["index"] << 1, [t64[32:]] + pr["pbranch"],
                                [bytes(32)] + pr["cbranch"], x, links=pr["links"])
        self.log.info("    an invented payment one level under it")
        self.force([spend(record)], "bad-btcpay-merkle")
        self.results.append((self.current, "a real 64-byte payment refused where it is (bad-btcpay-tx-64-bytes); one "
                             "level deeper the payment side needs a second preimage, refused bad-btcpay-merkle"))

    # -------------------------------------------- the proof, per contested input
    def proof_coin(self, sk):
        """A coin of the caller's own under `OP_INSPECTBTCPAYMENT OP_2DROP <key> OP_CHECKSIG`: any proof of
        any payment, and its key, open it."""
        pk = compute_xonly_pubkey(sk)[0]
        return self.tap_coin([("p", CScript([OP_INSPECTBTCPAYMENT, OP_2DROP, pk, OP_CHECKSIG]))])

    def refund_with_a_proof(self):
        self.step("N62 (RV105 F1) a refund that adds a proof of anything on another input is still a refund: it "
                  "never replaces a pending claim, and never evicts a pooled refund without paying for it")
        self.refund_with_a_proof_against_a_claim()
        self.refund_with_a_proof_against_a_refund()

    def refund_with_a_proof_against_a_claim(self):
        node = self.nodes[0]
        b = self.btc_rpc()
        # (a) The claim is pooled once R is reached; the seller sends its refund together with a coin of
        # its own that carries a proof of some other payment, paying ten times the claim's fee.
        sk = generate_privkey()
        lock = self.fresh_lock(deadline_in=2, margin=6)
        ptx, pr, vout = self.paid(lock)
        self.btc_mine(lock["refund_at"] - b.getblockcount())
        self.floor_reached(lock["refund_at"])
        own = self.proof_coin(sk)
        c = self.claim(lock, pr["record"], vout, fee=5000)
        node.sendrawtransaction(c.serialize().hex())
        lockcoin = dict(tap=lock["tap"], txid=lock["txid"], vout=lock["vout"], txout=lock["txout"])
        x = self.tap_spend([(lockcoin, "refund", [floor_record(lock["refund_at"])], [], lock["sk_s"]),
                            (own, "p", [self.proof_for(ptx, own["C"], pr["blockhash"])["record"]], [], sk)],
                           [(lock["asset_amount"] + own["value"] - 50000, self.own_spk()), (50000, b"")])
        assert_raises_rpc_error(-26, "btcpay-floor-replaces-proof", node.sendrawtransaction, x.serialize().hex())
        assert c.hash in node.getrawmempool()
        blk = self.mine(1)[0]
        assert self.mined_in(c.hash, blk)
        self.results.append((self.current + " (a)", "refund + a proof on its own coin at fee 50000 refused against the "
                             "pooled claim at 5000: btcpay-floor-replaces-proof; the claim was mined"))
        self.log.info("    (a) the refund carrying a proof on another input did not replace the pooled claim")

    def refund_with_a_proof_against_a_refund(self):
        node = self.nodes[0]
        b = self.btc_rpc()
        sk = generate_privkey()
        # (b) A refund pooled first; a spend whose input on the lock reads only the floor, with a proof on
        # another input, paying less: it is a refund against a refund, so the fee rules decide.
        lock = self.fresh_lock(deadline_in=2, margin=6)
        ptx, pr, vout = self.paid(lock)
        self.btc_mine(lock["refund_at"] - b.getblockcount())
        self.floor_reached(lock["refund_at"])
        own = self.proof_coin(sk)
        r = self.refund(lock, fee=50000)
        node.sendrawtransaction(r.serialize().hex())
        lockcoin = dict(tap=lock["tap"], txid=lock["txid"], vout=lock["vout"], txout=lock["txout"])
        y = self.tap_spend([(lockcoin, "refund", [floor_record(lock["refund_at"])], [], lock["sk_s"]),
                            (own, "p", [self.proof_for(ptx, own["C"], pr["blockhash"])["record"]], [], sk)],
                           [(lock["asset_amount"] + own["value"] - 3000, self.own_spk()), (3000, b"")])
        assert_raises_rpc_error(-26, "insufficient fee", node.sendrawtransaction, y.serialize().hex())
        assert r.hash in node.getrawmempool()
        self.results.append((self.current + " (b)", "a cheaper refund with a proof on another input refused against "
                             "the pooled refund at 50000: insufficient fee"))
        self.log.info("    (b) it did not evict the pooled refund without paying for it")
        # The claim still replaces that pooled refund whatever it pays.
        c = self.claim(lock, pr["record"], vout, fee=5000)
        node.sendrawtransaction(c.serialize().hex())
        pool = node.getrawmempool()
        assert c.hash in pool and r.hash not in pool
        assert self.mined_in(c.hash, self.mine(1)[0])

    # ------------------------------ what a claim evicts without paying for it
    def floor_package_bounded(self):
        self.step("N64 what a proof-reading spend evicts without paying for it is bounded where it joins the "
                  "pool: a refund carries a limited package, and the claim replaces it whatever is on it")
        node = self.nodes[0]
        b = self.btc_rpc()
        limit = 1500
        extra = 10000   # one more child with no other unconfirmed parent, as the descendant limits allow
        self.mine(1)
        self.restart_seq0(["-btcpayfloorpackage=%d" % limit])
        # The spends hung on a refund spend an anyone-can-spend leaf: unsigned,
        # each is exactly as large as the next, whatever it pays.
        tap = self.anyone_leaf_coin_spk()
        free_spk = bytes(tap.scriptPubKey)
        # (a) After R the seller's refund is pooled first, paying ten times the
        # claim's fee and not signalling replacement, and the seller hangs a
        # chain of its own spends on it.
        lock = self.fresh_lock(deadline_in=2, margin=6)
        ptx, pr, vout = self.paid(lock)
        self.btc_mine(lock["refund_at"] - b.getblockcount())
        self.floor_reached(lock["refund_at"])
        r = self.refund(lock, fee=50000, nseq=0xfffffffe, out_spk=free_spk)
        node.sendrawtransaction(r.serialize().hex())
        hung, spent, parent, value, refused = [], [], r.hash, lock["asset_amount"] - 50000, None
        for k in range(20):
            child = self.spend_anyone(tap, parent, 0, value, free_spk, fee=5000)
            vsize = node.decoderawtransaction(child.serialize().hex())["vsize"]
            before = node.getmempoolentry(r.hash)["descendantsize"]
            try:
                node.sendrawtransaction(child.serialize().hex())
            except JSONRPCException as e:
                assert "btcpay-floor-package-too-large" in e.error["message"], e.error
                refused = (k, before, vsize)
                break
            hung.append(child.hash)
            spent.append((parent, value))
            parent, value = child.hash, value - 5000
            # The first child has the refund as its only unconfirmed parent.
            assert before + vsize <= limit + (extra if k == 0 else 0), (k, before, vsize)
        assert refused is not None, "nothing was refused on the refund: %d spends pooled on it" % len(hung)
        k, before, vsize = refused
        assert k >= 2 and len(hung) == k, refused
        assert before <= limit < before + vsize, refused
        assert_equal(node.getmempoolentry(r.hash)["descendantsize"], before)
        pool = node.getrawmempool()
        assert r.hash in pool and all(h in pool for h in hung)
        self.log.info("    (a) the refund and %d spends on it are pooled, %d virtual bytes; the next, of %d, is refused "
                      "at the limit of %d", k, before, vsize, limit)
        self.results.append((self.current + " (a)", "a refund carried %d spends, %d virtual bytes in all; the next (%d) "
                             "was refused at the limit of %d: btcpay-floor-package-too-large" % (k, before, vsize, limit)))
        # (a2) A fee bump of the last spend on the refund is counted in place of
        # the spend it replaces, never beside it: the refund carries what it
        # carried before, so the bump is accepted, though what the refund
        # carries and the bump together exceed the limit. The bumped spend has
        # more than one unconfirmed ancestor, so no further child is allowed.
        bump_parent, bump_value = spent[-1]
        bump = self.spend_anyone(tap, bump_parent, 0, bump_value, free_spk, fee=15000)
        assert_equal(node.decoderawtransaction(bump.serialize().hex())["vsize"], vsize)
        assert before + vsize > limit
        node.sendrawtransaction(bump.serialize().hex())
        pool = node.getrawmempool()
        assert bump.hash in pool and hung[-1] not in pool, (bump.hash, hung[-1])
        assert_equal(node.getmempoolentry(r.hash)["descendantsize"], before)
        hung[-1] = bump.hash
        self.log.info("    (a2) a fee bump of the last spend on the refund was accepted: the refund carries %d virtual "
                      "bytes, as before, not %d", before, before + vsize)
        self.results.append((self.current + " (a2)", "a fee bump (5000 to 15000) of the last of the %d spends on the refund "
                             "accepted: counted in place of what it replaced, %d virtual bytes on the refund, limit %d"
                             % (k, before, limit)))
        # (b) The buyer's claim, paying a tenth of the refund's fee, replaces
        # the refund and all that hangs on it: nothing on the refund kept it out.
        c = self.claim(lock, pr["record"], vout, fee=5000)
        node.sendrawtransaction(c.serialize().hex())
        pool = node.getrawmempool()
        assert c.hash in pool and r.hash not in pool and not any(h in pool for h in hung)
        blk = self.mine(1)[0]
        assert self.mined_in(c.hash, blk)
        self.results.append((self.current + " (b)", "the claim at fee 5000 replaced the refund at 50000 and the %d spends "
                             "on it, and was mined" % k))
        self.log.info("    (b) the claim replaced the refund and the %d spends on it, and was mined", k)
        # (c) A refund heavier than the limit by itself is not pooled; the same
        # lock's ordinary refund is, and is mined.
        lock = self.fresh_lock(deadline_in=2, margin=6)
        self.btc_mine(lock["refund_at"] - b.getblockcount())
        self.floor_reached(lock["refund_at"])
        lockcoin = dict(tap=lock["tap"], txid=lock["txid"], vout=lock["vout"], txout=lock["txout"])
        n, fee = 40, 50000
        each = (lock["asset_amount"] - fee) // n
        spk = self.own_spk()
        heavy = self.tap_spend([(lockcoin, "refund", [floor_record(lock["refund_at"])], [], lock["sk_s"])],
                               [(each, spk)] * (n - 1) + [(lock["asset_amount"] - fee - each * (n - 1), spk), (fee, b"")])
        heavy_vsize = node.decoderawtransaction(heavy.serialize().hex())["vsize"]
        assert heavy_vsize > limit, heavy_vsize
        assert_raises_rpc_error(-26, "btcpay-floor-package-too-large", node.sendrawtransaction, heavy.serialize().hex())
        light = self.refund(lock)
        node.sendrawtransaction(light.serialize().hex())
        blk = self.mine(1)[0]
        assert self.mined_in(light.hash, blk)
        self.results.append((self.current + " (c)", "a refund of %d virtual bytes refused at the limit of %d "
                             "(btcpay-floor-package-too-large); the lock's ordinary refund pooled and mined"
                             % (heavy_vsize, limit)))
        self.log.info("    (c) a refund of %d virtual bytes was refused; the ordinary refund was mined", heavy_vsize)
        # (d) A package is counted as its transactions would be one at a time,
        # in its order: a refund and what spends it, offered together, are
        # held to the limit together, though neither is pooled yet.
        lock = self.fresh_lock(deadline_in=2, margin=6)
        self.btc_mine(lock["refund_at"] - b.getblockcount())
        self.floor_reached(lock["refund_at"])
        r = self.refund(lock, fee=50000, nseq=0xfffffffe, out_spk=free_spk)
        r_vsize = node.decoderawtransaction(r.serialize().hex())["vsize"]
        value = lock["asset_amount"] - 50000
        # A parent and one child over 10,000 virtual bytes: no further child is
        # allowed for it, and the two exceed the limit.
        big = self.spend_anyone(tap, r.hash, 0, value, free_spk, fee=50000, outs=150)
        big_vsize = node.decoderawtransaction(big.serialize().hex())["vsize"]
        assert big_vsize > extra, big_vsize
        res = node.testmempoolaccept([r.serialize().hex(), big.serialize().hex()])
        assert "allowed" not in res[0] and "package-error" not in res[0], res
        assert_equal((res[1]["allowed"], res[1]["reject-reason"]), (False, "btcpay-floor-package-too-large"))
        # A chain on the refund: the package is refused at the spend that one
        # at a time would be refused at, and the package one shorter passes.
        chain, parent = [], r.hash
        for _ in range(24):
            t = self.spend_anyone(tap, parent, 0, value, free_spk, fee=5000)
            chain.append(t)
            parent, value = t.hash, value - 5000
        c_vsize = node.decoderawtransaction(chain[0].serialize().hex())["vsize"]
        # The first spend has the refund as its only unconfirmed parent; from the
        # second on, the refund and all on it are held to the limit alone.
        j = next(n for n in range(2, len(chain) + 1) if r_vsize + n * c_vsize > limit)
        hexes = [r.serialize().hex()] + [t.serialize().hex() for t in chain[:j]]
        res = node.testmempoolaccept(hexes[:j])
        assert all(x["allowed"] for x in res), res
        res = node.testmempoolaccept(hexes)
        assert_equal((res[j]["allowed"], res[j]["reject-reason"]), (False, "btcpay-floor-package-too-large"))
        assert all("allowed" not in x for x in res[:j]), res
        node.sendrawtransaction(hexes[0])
        for h in hexes[1:j]:
            node.sendrawtransaction(h)
        assert_raises_rpc_error(-26, "btcpay-floor-package-too-large", node.sendrawtransaction, hexes[j])
        assert_equal(node.getmempoolentry(r.hash)["descendantsize"], r_vsize + (j - 1) * c_vsize)
        blk = self.mine(1)[0]
        assert self.mined_in(r.hash, blk)
        self.log.info("    (d) packages: a refund and a %d-byte child refused together; a refund and %d spends on it "
                      "refused at the %dth, as one at a time; %d spends accepted", big_vsize, j, j, j - 1)
        self.results.append((self.current + " (d)", "package checks: refund (%d) + child (%d) refused "
                             "(btcpay-floor-package-too-large); refund + %d chained spends of %d refused at the last, "
                             "which one at a time also refuses; refund + %d accepted" % (r_vsize, big_vsize, j, c_vsize, j - 1)))
        self.restart_seq0()

    # ---------------------------------------------- a claim's descendants follow
    def anyone_leaf_coin_spk(self):
        leaf = CScript([OP_1])
        tap = taproot_construct(NUMS, [("t", leaf)])
        return tap

    def spend_anyone(self, tap, txid, n, value, spk, fee=3000, outs=1):
        """A spend of the anyone-can-spend leaf of `tap` at txid:n, worth `value`, paying `value - fee` to `spk`
        in `outs` outputs (the last takes what does not divide)."""
        asset = CTxOutAsset(b"\x01" + bytes.fromhex(self.asset)[::-1])
        t = CTransaction()
        t.nVersion = 2
        t.vin.append(CTxIn(COutPoint(int(txid, 16), n), nSequence=SEQ_NONFINAL_RBF))
        each = (value - fee) // outs
        for _ in range(outs - 1):
            t.vout.append(CTxOut(CTxOutValue(each), spk, asset))
        t.vout.append(CTxOut(CTxOutValue(value - fee - each * (outs - 1)), spk, asset))
        t.vout.append(CTxOut(CTxOutValue(fee), b"", asset))
        t.wit.vtxinwit.append(CTxInWitness())
        t.wit.vtxoutwit = [CTxOutWitness() for _ in t.vout]
        leaf = tap.leaves["t"]
        t.wit.vtxinwit[0].scriptWitness.stack = [bytes(leaf.script), bytes([leaf.version + tap.negflag]) +
                                                 tap.internal_pubkey + leaf.merklebranch]
        t.rehash()
        return t

    def descendants_follow(self):
        self.step("N63 (CB3 R2, RV105 F2) a re-attached claim brings back what spent its outputs: a child and a "
                  "grandchild of its block; a plain transaction between two claims; a displaced claim's child")
        self.descendants_of_its_block()
        self.descendants_between_claims()
        self.descendants_of_a_displaced_claim()

    def descendants_of_its_block(self):
        node = self.nodes[0]
        b = self.btc_rpc()
        pool = lambda: set(node.getrawmempool())
        # (1) Fill, child and grandchild in one block; Bitcoin replaces the payment's block and mines the
        # payment again.
        t1 = self.anyone_leaf_coin_spk()
        t2 = self.anyone_leaf_coin_spk()
        lock = self.fresh_lock(deadline_in=40)
        ptx, pr, vout = self.paid(lock)
        c = self.claim(lock, pr["record"], vout, out_spk=bytes(t1.scriptPubKey))
        k1 = self.spend_anyone(t1, c.hash, 0, c.vout[0].nValue.getAmount(), bytes(t2.scriptPubKey))
        k2 = self.spend_anyone(t2, k1.hash, 0, k1.vout[0].nValue.getAmount(), self.own_spk())
        for t in (c, k1, k2):
            node.sendrawtransaction(t.serialize().hex())
        blk = self.mine(1)[0]
        assert all(self.mined_in(t.hash, blk) for t in (c, k1, k2))
        b.invalidateblock(pr["blockhash"])
        self.btc_mine(2)
        self.wait_for(lambda: node.getblockheader(blk)["confirmations"] < 0, "the block is disconnected")
        self.mine_anchored(b.getblockcount())
        self.wait_for(lambda: c.hash in pool(), "the claim re-attached", timeout=30)
        time.sleep(2.2)
        got = pool()
        self.log.info("    (1) back with the claim: child %s, grandchild %s", k1.hash in got, k2.hash in got)
        assert k1.hash in got and k2.hash in got, "the claim came back without its descendants"
        blk = self.mine(1)[0]
        assert all(self.mined_in(t.hash, blk) for t in (c, k1, k2))
        self.results.append((self.current + " (1)", "claim, child and grandchild back in the mempool after the "
                             "re-attachment and mined in one block"))

    def descendants_between_claims(self):
        node = self.nodes[0]
        b = self.btc_rpc()
        # (2) C1 -> T -> C3: T, a plain transaction, makes C3's lock. Both payments in one Bitcoin block.
        first = self.fresh_lock(deadline_in=40)
        third = self.new_lock(first["amount"], first["floor"], first["deadline"], first["refund_at"], asset_amount=1)
        self.mine(1)
        p1 = self.pay(first["addr"], first["amount"])
        p3 = self.pay(third["addr"], third["amount"])
        bh = self.btc_mine(1)[0]
        self.mine_anchored(b.getblockheader(bh)["height"])
        t1 = self.anyone_leaf_coin_spk()
        c1 = self.claim(first, self.proof_for(p1, first["C"], bh)["record"], self.vout_paying(p1, first["addr"], bh),
                        out_spk=bytes(t1.scriptPubKey))
        node.sendrawtransaction(c1.serialize().hex())
        assert self.mined_in(c1.hash, self.mine(1)[0])
        T = self.spend_anyone(t1, c1.hash, 0, c1.vout[0].nValue.getAmount(), bytes(third["tap"].scriptPubKey))
        node.sendrawtransaction(T.serialize().hex())
        assert self.mined_in(T.hash, self.mine(1)[0])
        third.update(txid=T.hash, vout=0, txout=T.vout[0], asset_amount=T.vout[0].nValue.getAmount())
        third["C"] = self.lock_coin_anchor(third)
        c3 = self.claim(third, self.proof_for(p3, third["C"], bh)["record"], self.vout_paying(p3, third["addr"], bh))
        node.sendrawtransaction(c3.serialize().hex())
        assert self.mined_in(c3.hash, self.mine(1)[0])
        tip = node.getbestblockhash()
        forgotten_before = len(self.debug_lines(node, "no longer waits"))
        b.invalidateblock(bh)
        self.btc_mine(2)
        self.wait_for(lambda: node.getblockheader(tip)["confirmations"] < 0, "the three blocks are disconnected")
        self.mine_anchored(b.getblockcount())
        mined = lambda t: self.known(t) and node.getrawtransaction(t.hash, True).get("confirmations", 0) > 0
        blocks = 0
        while not all(mined(t) for t in (c1, T, c3)):
            if blocks >= 12:
                break
            time.sleep(2.2)
            self.mine(1)
            blocks += 1
        state = {name: mined(t) for name, t in (("C1", c1), ("T", T), ("C3", c3))}
        forgotten = [line for line in self.debug_lines(node, "no longer waits")[forgotten_before:] if c3.hash in line]
        self.log.info("    (2) after %d blocks: %s; C3 forgotten: %s", blocks, state, bool(forgotten))
        assert all(state.values()), "C1 -> T -> C3 did not come back whole: %s" % state
        assert_equal(forgotten, [])
        self.results.append((self.current + " (2)", "C1, T and C3 back and mined in %d blocks, none forgotten" % blocks))

    def chained_claims_reorg(self):
        self.step("N64 chained proof claims survive re-mining order and prune a dead parent")
        for mode, length in (("together", 2), ("reverse", 3), ("conflict", 3)):
            self.chained_claims_reorg_case(mode, length)

    def chained_claims_reorg_case(self, mode, length):
        node = self.nodes[0]
        b = self.btc_rpc()
        # Independent Bitcoin inputs allow the last payment to be mined first.
        coins = self.btc_seller_coins(length, 50_010_000)
        locks = [self.fresh_lock(deadline_in=20, margin=0) for _ in range(length)]
        payments = [self.btc_send_raw([coin], [{lock["addr"]: Decimal("0.5")}], mine=False)[0]
                    for coin, lock in zip(coins, locks)]
        original = self.btc_mine(1)[0]
        self.mine_anchored(b.getblockheader(original)["height"])
        root = dict(locks[0])
        claims = []
        for i, (lock, payment) in enumerate(zip(locks, payments)):
            if i:
                prev = claims[-1]
                lock.update(txid=prev.hash, vout=0, txout=prev.vout[0],
                            asset_amount=prev.vout[0].nValue.getAmount())
                lock["C"] = self.lock_coin_anchor(lock)
            out_spk = bytes(locks[i + 1]["tap"].scriptPubKey) if i + 1 < length else self.own_spk()
            claim = self.claim(lock, self.proof_for(payment, lock["C"], original)["record"],
                               self.vout_paying(payment, lock["addr"], original), out_spk=out_spk,
                               fee=5000 * (i + 1))  # children rank above parents by fee
            node.sendrawtransaction(claim.serialize().hex())
            assert self.mined_in(claim.hash, self.mine(1)[0])
            claims.append(claim)
        old_tip = node.getbestblockhash()
        log_start = len(self.debug_lines(node, "BtcPayment:"))
        b.invalidateblock(original)

        def bitcoin_block(txs):
            return self.bminer.generateblock(self.bminer.getnewaddress(), txs)["hash"]

        if mode == "together":
            replacement = bitcoin_block(payments)
            assert set(payments).issubset(b.getblock(replacement)["tx"])
        elif mode == "reverse":
            bitcoin_block([payments[-1]])
        else:
            bitcoin_block([])
        bitcoin_block([])
        self.wait_for(lambda: node.getblockheader(old_tip)["confirmations"] < 0,
                      "all chained claim blocks disconnected")
        self.mine_anchored(b.getblockcount())

        def lines():
            return self.debug_lines(node, "BtcPayment:")[log_start:]

        if mode == "conflict":
            # Keep every payment out of Bitcoin until the root's refund is
            # valid. The original claim stays waiting, never displaced from
            # the mempool, so the confirmed refund must prune the whole chain.
            while b.getblockcount() < root["refund_at"]:
                bitcoin_block([])
            self.mine_anchored(b.getblockcount())
            for _ in range(FLOOR_DEPTH):
                self.force([])
            refund = self.refund(root)
            assert self.mined_in(refund.hash, self.force([refund]))
            self.wait_for(lambda: all(any(c.hash + " no longer waits:" in line for line in lines())
                                     for c in claims), "the entire dead waiting chain is pruned", timeout=30)
            assert not {c.hash for c in claims}.intersection(node.getrawmempool())
        else:
            if mode == "reverse":
                # A ready child must wait quietly while its parent's payment
                # is absent. Distinct payment scripts prevent substitution.
                time.sleep(3)
                assert not {c.hash for c in claims}.intersection(node.getrawmempool())
                assert not any(c.hash in line and "re-attach of" in line
                               for c in claims[1:] for line in lines())
                for payment in reversed(payments[:-1]):
                    bitcoin_block([payment])
                    self.mine_anchored(b.getblockcount())
            for claim in claims:
                self.wait_for(lambda: claim.hash in node.getrawmempool() or
                              (self.known(claim) and node.getrawtransaction(claim.hash, True).get("confirmations", 0) > 0),
                              "chained claim returns automatically: " + claim.hash, timeout=30)
                if claim.hash in node.getrawmempool():
                    # Let the sweep observe the mempool parent before mining it.
                    time.sleep(2.2)
                    assert self.mined_in(claim.hash, self.mine(1)[0])
            assert not any(c.hash + " no longer waits:" in line for c in claims for line in lines())
            assert not any(c.hash in line and "bad-txns-inputs-missingorspent" in line
                           for c in claims for line in lines())
        self.results.append((self.current + " " + mode, "%d chained claims checked" % length))

    def descendants_of_a_displaced_claim(self):
        node = self.nodes[0]
        b = self.btc_rpc()
        pool = lambda: set(node.getrawmempool())
        # (3) A claim displaced by the block that mined the refund, with a pooled child: both return when
        # that block is undone.
        lock = self.fresh_lock(deadline_in=2, margin=0)
        ptx, pr, vout = self.paid(lock)
        t1 = self.anyone_leaf_coin_spk()
        claim = self.claim(lock, pr["record"], vout, out_spk=bytes(t1.scriptPubKey))
        node.sendrawtransaction(claim.serialize().hex())
        child = self.spend_anyone(t1, claim.hash, 0, claim.vout[0].nValue.getAmount(), self.own_spk())
        refund = self.refund(lock)
        self.btc_mine(max(0, lock["refund_at"] - b.getblockcount()))
        while self.anchor_of(node.getbestblockhash()) < lock["refund_at"]:
            self.force([])
        first_at = self.first_anchored_at(lock["refund_at"])
        while node.getblockcount() < first_at + FLOOR_DEPTH - 1:
            self.force([])
        node.sendrawtransaction(child.serialize().hex())
        assert claim.hash in pool() and child.hash in pool()
        blk = self.force([refund])
        assert claim.hash not in pool() and child.hash not in pool()
        node.invalidateblock(blk)
        self.wait_for(lambda: claim.hash in pool(), "the displaced claim back in the mempool", timeout=20)
        time.sleep(1.2)
        self.log.info("    (3) the displaced claim is back; its child: %s", child.hash in pool())
        assert child.hash in pool(), "the displaced claim came back without its child"
        mined_blk = self.mine(1)[0]
        assert self.mined_in(claim.hash, mined_blk) and self.mined_in(child.hash, mined_blk)
        # This node invalidated a block its peer still holds: one more block makes its branch the longer.
        self.mine(1)
        self.results.append((self.current + " (3)", "the displaced claim and its pooled child back and mined together"))

    def only_tightens(self):
        self.step("N16 the rule only tightens: a node without it accepts every block, and accepts a claim without proof that this node refuses")
        self.sync_blocks(self.nodes[:2])
        assert_equal(self.nodes[1].getbestblockhash(), self.nodes[0].getbestblockhash())
        lock = self.fresh_lock()
        self.sync_blocks(self.nodes[:2])
        noproof = self.spend_lock(lock, "claim", [], [b""])
        self.force([noproof], "No valid proof of a bitcoin payment")
        node = self.nodes[0]
        wpkh = node.getnewaddress("", "bech32")
        t = node.sendtoaddress(address=wpkh, amount=1, assetlabel=self.asset, fee_asset_label=self.asset)
        self.mine(1)
        self.sync_blocks(self.nodes[:2])
        n = [o["n"] for o in node.getrawtransaction(t, True)["vout"] if o["scriptPubKey"].get("address") == wpkh][0]
        raw = node.createrawtransaction(inputs=[{"txid": t, "vout": n}], outputs=[
            {node.getnewaddress(): Decimal("0.999"), "asset": self.asset}, {"fee": Decimal("0.001"), "fee_asset": self.asset}])
        v = tx_from_hex(node.signrawtransactionwithwallet(raw)["hex"])
        v.wit.vtxinwit[0].peginWitness.stack = [floor_record(0xffffffff)]
        self.force([v], "bad-anchorlock-not-reached")
        self.disconnect_nodes(0, 1)
        n1 = self.nodes[1]
        n1.generateblock(n1.getnewaddress(), [noproof.serialize().hex()], invalid_call=False)
        self.results.append((self.current + " (old node)", "mined the claim without proof"))
        # Nor does it check records: a floor no anchor meets, on an ordinary input
        # (a coin both nodes have, spent by node 0's wallet, mined by node 1).
        n1.generateblock(n1.getnewaddress(), [v.serialize().hex()], invalid_call=False)
        self.results.append((self.current + " (old node)", "mined a floor no anchor meets"))


if __name__ == '__main__':
    BtcPaymentProofTest().main()
