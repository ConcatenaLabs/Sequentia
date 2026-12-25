#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Escape blocks confirm stake-neutral transactions on both final and certified tips.

Reproduces issue #554 across two concurrent partitions sharing one 240-second
stall window:

1. Case 1 (active tip is final, plus anchor-poll observation skew): two online
   committee members (below quorum) observe the third Bitcoin block 6+ seconds
   apart under a 10-second anchor poll interval; the worse-ranked member waits
   past the poll-interval skew so the better-ranked member still produces the
   sole escape block, confirming an ordinary mempool payment and an early-set
   Bitcoin payment claim (+ dependent), paying fees to the required coinbase
   script, and excluding stake-creating mempool/early-set transactions.
2. Case 2 (active tip is a certified-but-unfinalized suffix): two online
   committee members (below quorum) converge on one escape block on the final
   parent that replays an ordinary transaction from the dropped certified block,
   confirms a mempool transaction depending on it, an independent mempool
   payment, and an early-set Bitcoin payment claim (+ dependent), excludes the
   dropped block's stake transaction, its mempool descendant, and a
   stake-creating early-set claim, and becomes final once quorum returns.
"""

import base64
from decimal import Decimal
import hashlib
import http.client
import http.server
import json
import os
import struct
import subprocess
import threading
import time
import urllib.parse

from feature_btc_payment_proof import BITCOIND, NUMS, OP_INSPECTBTCPAYMENT, merkle_branch, payment_record, strip_btc_tx
from feature_pos_round_cert_forms import make_staker
from feature_pos_signing_record_anchor import ParentGate
from test_framework.authproxy import AuthServiceProxy, JSONRPCException
from test_framework.messages import (
    COutPoint,
    CTransaction,
    CTxIn,
    CTxInWitness,
    CTxOut,
    CTxOutAsset,
    CTxOutValue,
    CTxOutWitness,
)
from test_framework.pos_finality import FinalityNetwork
from test_framework.script import CScript, OP_0, OP_2DROP, OP_TRUE, hash160, taproot_construct
from test_framework.test_framework import BitcoinTestFramework
from test_framework.util import assert_equal, get_auth_cookie, get_datadir_path, p2p_port, rpc_port

COIN = 100_000_000
FEE = 100_000
HELD_EARLY = -37
OP_TRUE_WSH = b"\x00\x20" + hashlib.sha256(b"\x51").digest()


def p2wpkh_hex(pub_hex):
    return CScript([OP_0, hash160(bytes.fromhex(pub_hex))]).hex()


def compute_escape_ranks(genesis_hex, scope_anchor_hex, height, parent_hex, pub_hexes):
    """Return staker indices ordered from rank 0 (best) to rank N-1 (worst) for equal weights."""
    genesis = bytes.fromhex(genesis_hex)[::-1]
    anchor = bytes.fromhex(scope_anchor_hex)[::-1]
    parent = bytes.fromhex(parent_hex)[::-1]
    seed = hashlib.sha256(anchor + struct.pack("<I", height)).digest()
    tag = b"\x11SEQ/ESCAPE_RANK/1"
    scored = []
    for idx, pub_hex in enumerate(pub_hexes):
        pk = bytes.fromhex(pub_hex)
        draw = hashlib.sha256(tag + genesis + seed + parent + bytes([len(pk)]) + pk).digest()
        draw_int = int.from_bytes(draw, "little")
        scored.append((-draw_int, pk, idx))
    scored.sort()
    return [idx for _, _, idx in scored]


class TipLagGate:
    """HTTP JSON-RPC relay to the parent chain daemon that can freeze tip-discovery
    replies at a captured snapshot so one node observes a newly mined Bitcoin block
    later than its peer without experiencing RPC errors."""

    TIP_METHODS = {"getbestblockhash", "getblockcount", "getblockchaininfo", "getchaintips"}

    def __init__(self, port, upstream_port, auth_header):
        self.upstream_port = upstream_port
        self.auth_header = auth_header
        self.lock = threading.Lock()
        self.frozen_replies = None
        gate = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_POST(self):
                body = self.rfile.read(int(self.headers.get("Content-Length", 0)))
                with gate.lock:
                    snap = gate.frozen_replies
                req = None
                if snap is not None:
                    try:
                        req = json.loads(body)
                    except ValueError:
                        req = None
                    if isinstance(req, dict) and req.get("method") in gate.TIP_METHODS:
                        reply = json.dumps({
                            "result": snap[req["method"]],
                            "error": None,
                            "id": req.get("id"),
                        }).encode()
                        self.send_response(200)
                        self.send_header("Content-Type", "application/json")
                        self.send_header("Content-Length", str(len(reply)))
                        self.end_headers()
                        self.wfile.write(reply)
                        return

                conn = http.client.HTTPConnection("127.0.0.1", gate.upstream_port, timeout=30)
                headers = {k: v for k, v in self.headers.items() if k.lower() in ("authorization", "content-type")}
                conn.request("POST", self.path, body, headers)
                resp = conn.getresponse()
                data = resp.read()
                conn.close()

                if snap is not None and isinstance(req, list) and resp.status == 200:
                    try:
                        resp_list = json.loads(data)
                        if isinstance(resp_list, list) and len(resp_list) == len(req):
                            for req_item, resp_item in zip(req, resp_list):
                                if isinstance(req_item, dict) and req_item.get("method") in gate.TIP_METHODS:
                                    resp_item["result"] = snap[req_item["method"]]
                                    resp_item["error"] = None
                            data = json.dumps(resp_list).encode()
                    except ValueError:
                        pass

                self.send_response(resp.status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", port), Handler)
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def _query_upstream(self, method):
        body = json.dumps({"jsonrpc": "1.0", "id": "snap", "method": method, "params": []}).encode()
        conn = http.client.HTTPConnection("127.0.0.1", self.upstream_port, timeout=30)
        conn.request("POST", "/", body, {"Content-Type": "application/json", "Authorization": self.auth_header})
        resp = conn.getresponse()
        payload = json.loads(resp.read().decode())
        conn.close()
        assert payload.get("error") is None, f"upstream {method} error: {payload}"
        return payload["result"]

    def freeze(self):
        snap = {m: self._query_upstream(m) for m in self.TIP_METHODS}
        with self.lock:
            self.frozen_replies = snap

    def unfreeze(self):
        with self.lock:
            self.frozen_replies = None

    def close(self):
        self.server.shutdown()
        self.server.server_close()


class EscapeFillTransactions(FinalityNetwork, BitcoinTestFramework):
    def set_test_params(self):
        # nodes[0] = unused when bitcoind runs as parent (or regtest parent fallback)
        # Partition 1 (Case 2): nodes[1]=producer_a, nodes[2]=producer_b,
        #                       nodes[3]=quorum_node, nodes[4]=observer
        # Partition 2 (Case 1): nodes[5]=stalled_a (rank 0), nodes[6]=stalled_b (rank 1)
        self.configure(6)
        self.stakers = [make_staker() for _ in range(5)]

    def btc_rpc(self, wallet=None):
        url = "http://%s:%s@127.0.0.1:%d" % (
            urllib.parse.quote(self.btc_user),
            urllib.parse.quote(self.btc_pass),
            self.btc_port,
        )
        if wallet:
            url += "/wallet/" + wallet
        return AuthServiceProxy(url, timeout=120)

    def setup_network(self):
        self.add_nodes(self.num_nodes)
        self.use_bitcoind = os.path.exists(BITCOIND)
        if self.use_bitcoind:
            self.btc_port = rpc_port(11)
            btcdir = os.path.join(self.options.tmpdir, "btc")
            os.makedirs(btcdir)
            self.btc_proc = subprocess.Popen(
                [
                    BITCOIND,
                    "-datadir=" + btcdir,
                    "-regtest",
                    "-port=%d" % p2p_port(11),
                    "-rpcport=%d" % self.btc_port,
                    "-listen=0",
                    "-server",
                    "-fallbackfee=0.0001",
                    "-printtoconsole=0",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
            cookie = os.path.join(btcdir, "regtest", ".cookie")
            self.wait_until(lambda: os.path.exists(cookie), timeout=60)
            self.btc_user, self.btc_pass = open(cookie, encoding="utf8").read().strip().split(":", 1)
            self.wait_until(lambda: self._btc_ready(), timeout=60)
            b = self.btc_rpc()
            parent_genesis = b.getblockhash(0)
            b.createwallet("miner")
            self.bminer = self.btc_rpc("miner")
            self.btc_addr = self.bminer.getnewaddress()
            self.bminer.generatetoaddress(105, self.btc_addr)
            upstream_port = self.btc_port
            user, password = self.btc_user, self.btc_pass
        else:
            self.start_node(
                0,
                extra_args=[
                    "-bind=127.0.0.1",
                    "-validatepegin=0",
                    "-initialfreecoins=0",
                    "-con_blocksubsidy=5000000000",
                    "-anyonecanspendaremine=1",
                    "-signblockscript=51",
                    "-par=1",
                ],
            )
            self.parent = self.nodes[0]
            self.parent.createwallet(wallet_name="w", descriptors=True)
            self.address = self.parent.getnewaddress()
            self.generatetoaddress(self.parent, 12, self.address, sync_fun=self.no_op)
            upstream_port = rpc_port(0)
            user, password = get_auth_cookie(get_datadir_path(self.options.tmpdir, 0), self.chain)
            parent_genesis = self.parent.getblockhash(0)

        auth_token = base64.b64encode(f"{user}:{password}".encode()).decode()
        auth_header = f"Basic {auth_token}"
        self.gate = ParentGate(rpc_port(9), upstream_port)
        self.gate_a = TipLagGate(rpc_port(10), upstream_port, auth_header)
        self.gate_b = TipLagGate(rpc_port(8), upstream_port, auth_header)

        self.common = [
            "-validatepegin=0",
            "-anyonecanspendaremine=1",
            "-signblockscript=51",
            "-con_pos=1",
            "-posvrf=1",
            "-posbls=1",
            "-pospubliccommittee=1",
            "-poscommitteesize=9",
            "-posslotinterval=1",
            "-posblockspacing=4",
            "-posblockspacingheight=1",
            "-con_max_block_sig_size=8000",
            "-con_blocksubsidy=0",
            "-initialfreecoins=1000000000000",
            "-con_connect_genesis_outputs=1",
            "-acceptnonstdtxn=1",
            "-par=1",
            "-debug=net",
            "-debug=mempool",
            "-con_bitcoin_anchor=1",
            "-validateanchor=1",
            "-anchorminconf=1",
            "-mainchainrpchost=127.0.0.1",
            f"-mainchainrpcuser={user}",
            f"-mainchainrpcpassword={password}",
            "-parentgenesisblockhash=" + parent_genesis,
            "-con_pos_finality_height=2",
            "-posfinalitywait=12",
            "-posrevotewait=2",
            "-posescapestallmtpgap=0",
            "-poswindowms=1300",
        ]
        self.start_node(
            1,
            extra_args=self.common
            + [f"-mainchainrpcport={rpc_port(9)}", "-anchorpollinterval=1", "-bind=127.0.0.1"]
            + [f"-staker={pub}:1" for _, pub in self.stakers],
        )
        self.common += [
            f"-staker={pub}:1" + self.nodes[1].getblsregistration(key)["spec"]
            for key, pub in self.stakers
        ]
        self.stop_node(1)
        self.members = self.nodes[1:self.num_nodes]
        for i in range(1, len(self.members) + 1):
            self.start_node(i, extra_args=self.args(i))
        self.mesh()

    def _btc_ready(self):
        try:
            self.btc_rpc().getblockcount()
            return True
        except Exception:
            return False

    def args(self, i):
        if i == 5:
            # stalled_a (rank 0): dedicated parent gate so its observation of the
            # 3rd Bitcoin block can lag rank 1 by 6+ seconds.
            rpc_p, poll_s = rpc_port(10), 1
        elif i == 6:
            # stalled_b (rank 1): 10-second anchor poll interval -> 15-second stagger step.
            rpc_p, poll_s = rpc_port(8), 10
        else:
            rpc_p, poll_s = rpc_port(9), 1
        return self.common + [
            f"-mainchainrpcport={rpc_p}",
            f"-anchorpollinterval={poll_s}",
            f"-bind=127.0.0.1:{p2p_port(i)}",
            "-listen=1",
        ]

    def advance(self, blocks):
        if self.use_bitcoind:
            return self.bminer.generatetoaddress(blocks, self.btc_addr)
        return self.generatetoaddress(self.parent, blocks, self.address, sync_fun=self.no_op)

    def shutdown(self):
        try:
            return super().shutdown()
        finally:
            for attr in ("gate_a", "gate_b"):
                if hasattr(self, attr):
                    getattr(self, attr).close()
            if getattr(self, "btc_proc", None) and self.btc_proc.poll() is None:
                try:
                    self.btc_rpc().stop()
                    self.btc_proc.wait(timeout=60)
                except Exception:
                    self.btc_proc.terminate()
                    self.btc_proc.wait(timeout=60)

    def mesh(self):
        self.stalled = self.members[4:]
        self.members = self.members[:4]
        super().mesh()
        for i, j in ((5, 6), (6, 5)):
            self.nodes[i].addnode(f"127.0.0.1:{p2p_port(j)}", "onetry")
        self.wait_until(
            lambda: all(sum(not p["inbound"] for p in n.getpeerinfo()) >= 1 for n in self.stalled),
            timeout=15,
        )

    @staticmethod
    def find_free_coin(node):
        genesis = node.getblock(node.getblockhash(0), 2)
        for tx in genesis["tx"]:
            for vout in tx["vout"]:
                if vout["scriptPubKey"]["hex"] == "51" and vout.get("value", 0) > 0:
                    if node.gettxout(tx["txid"], vout["n"]):
                        asset = CTxOutAsset(bytes([1]) + bytes.fromhex(vout["asset"])[::-1])
                        return tx["txid"], vout["n"], int(round(vout["value"] * COIN)), asset
        raise AssertionError("no unspent OP_TRUE genesis output found")

    @staticmethod
    def build_tx(inputs, outputs, asset, fee=FEE):
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(COutPoint(int(txid, 16), vout), nSequence=0xFFFFFFFE) for txid, vout in inputs]
        tx.vout = [CTxOut(val, spk, nAsset=asset) for val, spk in outputs]
        tx.vout.append(CTxOut(fee, nAsset=asset))
        return tx.serialize().hex()

    @staticmethod
    def build_early_claim(prev_txid, prev_vout, amount, out_spk, asset, record, claim_leaf, control_block, fee=FEE):
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(COutPoint(int(prev_txid, 16), prev_vout), nSequence=0xFFFFFFFE)]
        tx.vout = [
            CTxOut(CTxOutValue(amount - fee), out_spk, asset),
            CTxOut(CTxOutValue(fee), b"", asset),
        ]
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].peginWitness.stack = [record]
        tx.wit.vtxinwit[0].scriptWitness.stack = [bytes(claim_leaf), control_block]
        tx.wit.vtxoutwit = [CTxOutWitness() for _ in tx.vout]
        tx.rehash()
        return tx

    @staticmethod
    def build_early_child(parent_tx, out_spk, asset, fee=FEE):
        amount = parent_tx.vout[0].nValue.getAmount()
        tx = CTransaction()
        tx.nVersion = 2
        tx.vin = [CTxIn(COutPoint(int(parent_tx.hash, 16), 0), nSequence=0xFFFFFFFE)]
        tx.vout = [
            CTxOut(CTxOutValue(amount - fee), out_spk, asset),
            CTxOut(CTxOutValue(fee), b"", asset),
        ]
        tx.wit.vtxinwit = [CTxInWitness()]
        tx.wit.vtxinwit[0].scriptWitness.stack = [b"\x51"]
        tx.wit.vtxoutwit = [CTxOutWitness() for _ in tx.vout]
        tx.rehash()
        return tx

    @staticmethod
    def send_held(node, tx):
        try:
            node.sendrawtransaction(tx.serialize().hex())
        except JSONRPCException as e:
            assert_equal(e.error["code"], HELD_EARLY)
            return
        raise AssertionError(f"expected HELD_EARLY (-37) for {tx.hash}")

    def wait_early_held(self, node, txid, deps=None, verified=None, timeout=20):
        def check():
            for c in node.getbtcpaymentearly()["claims"]:
                if c["txid"] != txid:
                    continue
                if deps is not None and len(c["dependents"]) != deps:
                    return False
                if verified is not None and c["verified"] != verified:
                    return False
                return True
            return False

        self.wait_until(check, timeout=timeout)

    def build_btc_payment_record(self, btc_blockhash, pay_txid, coin_anchor_height):
        b = self.btc_rpc()
        blk = b.getblock(btc_blockhash, 1)
        leaves = [bytes.fromhex(t)[::-1] for t in blk["tx"]]
        index = blk["tx"].index(pay_txid)
        header = bytes.fromhex(b.getblockheader(btc_blockhash, False))
        cb = strip_btc_tx(bytes.fromhex(b.getrawtransaction(blk["tx"][0], False, btc_blockhash)))
        pay = strip_btc_tx(bytes.fromhex(b.getrawtransaction(pay_txid, False, btc_blockhash)))
        return payment_record(
            blk["height"],
            coin_anchor_height,
            header,
            hashlib.sha256(cb).digest(),
            index,
            merkle_branch(leaves, index),
            merkle_branch(leaves, 0),
            pay,
        )

    def wait_mempool_txs(self, nodes, txids, timeout=20):
        expected = set(txids)
        for node in nodes:
            self.wait_until(
                lambda n=node: expected.issubset(set(n.getrawmempool())),
                timeout=timeout,
            )

    def verify_escape_coinbase_fee(self, node, block, expected_fee_atoms):
        coinbase = block["tx"][0]
        header = node.getblockheader(block["hash"])
        # Match the block's leader key from the PoS challenge script.
        leader_pub = None
        for _, pub in self.stakers:
            if pub in header["signblock_challenge"]:
                leader_pub = pub
                break
        assert leader_pub is not None, f"leader pubkey not found in challenge {header['signblock_challenge']}"
        expected_spk = p2wpkh_hex(leader_pub)
        paid = 0
        for out in coinbase["vout"]:
            val = int(round(out.get("value", 0) * COIN))
            if val > 0:
                assert_equal(out["scriptPubKey"]["hex"], expected_spk)
                paid += val
        assert_equal(paid, expected_fee_atoms)

    def run_test(self):
        producer_a, producer_b, quorum_node, observer = self.members
        stalled_a, stalled_b = self.stalled
        keys = [k for k, _ in self.stakers]
        pubs = [p for _, p in self.stakers]
        op_true = CScript([OP_TRUE])
        claim_leaf = CScript([OP_INSPECTBTCPAYMENT, OP_2DROP, OP_TRUE])
        tap = taproot_construct(NUMS, [("claim", claim_leaf)])
        lock_spk = tap.scriptPubKey
        leaf_info = tap.leaves["claim"]
        control_block = bytes([leaf_info.version + tap.negflag]) + NUMS + leaf_info.merklebranch

        # Split the genesis OP_TRUE coin into 6 ordinary outputs (0..5) plus 4
        # Taproot Bitcoin-payment lock outputs (6..9) in block 1 (pre-finality).
        gen_txid, gen_vout, gen_amt, policy_asset = self.find_free_coin(producer_a)
        split_amt = 10 * COIN
        split_outs = [(split_amt, op_true) for _ in range(6)]
        if self.use_bitcoind:
            split_outs.extend((split_amt, lock_spk) for _ in range(4))
        split_outs.append((gen_amt - len(split_outs) * split_amt - FEE, op_true))
        fund_hex = self.build_tx([(gen_txid, gen_vout)], split_outs, policy_asset)
        # Nodes at genesis are still in IBD and do not relay mempool transactions yet.
        fund_txid = producer_a.sendrawtransaction(fund_hex)
        for node in self.members[1:]:
            node.sendrawtransaction(fund_hex)
        self.wait_mempool_txs(self.members, [fund_txid])

        # Start all 5 stakers on Partition 1 to mine block 1 (confirming fund_txid).
        assert producer_a.startposproducer(keys[:1])["producing"]
        assert producer_b.startposproducer(keys[1:2])["producing"]
        assert quorum_node.startposproducer(keys[2:])["producing"]
        self.wait_until(lambda: all(n.getblockcount() >= 1 for n in self.members), timeout=60)
        b1_hash = producer_a.getblockhash(1)
        b1_hdr = producer_a.getblockheader(b1_hash)
        b1_anchor_height = b1_hdr["anchorheight"]
        b1_anchor_hash = b1_hdr["anchorhash"]
        genesis_hash = producer_a.getblockhash(0)
        assert fund_txid in producer_a.getblock(b1_hash)["tx"]

        # Submit one ordinary tx and one stake-creating tx (for offline staker pubs[2]
        # so neither online producer gains quorum) so they confirm in block 2
        # (certified, not yet final because -posfinalitywait=12).
        stake_script = bytes.fromhex(producer_a.getstakescript(pubs[2], 10)["script"])
        suffix_ord_hex = self.build_tx([(fund_txid, 0)], [(split_amt - FEE, op_true)], policy_asset)
        suffix_stake_hex = self.build_tx(
            [(fund_txid, 1)],
            [(5 * COIN, stake_script), (split_amt - 5 * COIN - FEE, op_true)],
            policy_asset,
        )
        suffix_ord_txid = producer_a.sendrawtransaction(suffix_ord_hex)
        suffix_stake_txid = producer_a.sendrawtransaction(suffix_stake_hex)
        for node in self.members[1:]:
            for raw in (suffix_ord_hex, suffix_stake_hex):
                try:
                    node.sendrawtransaction(raw)
                except JSONRPCException as e:
                    if "already" not in str(e).lower():
                        raise
        self.wait_until(
            lambda: all(
                n.getblockcount() >= 2 or {suffix_ord_txid, suffix_stake_txid}.issubset(set(n.getrawmempool()))
                for n in self.members
            ),
            timeout=20,
        )

        # Wait for height 2 to connect on Partition 1, then immediately take quorum offline
        # before the 12-second finality wait elapses.
        self.wait_until(lambda: all(n.getblockcount() >= 2 for n in self.members), timeout=60)
        self.stop_node(3)
        self.members = [producer_a, producer_b, observer]
        original_h2 = producer_a.getblockhash(2)
        h2_blk = producer_a.getblock(original_h2)
        assert_equal(producer_a.getblockheader(original_h2)["posstatus"], "certified")
        assert_equal(producer_a.getblockheader(original_h2)["finalityepoch"], 0)
        assert suffix_ord_txid in h2_blk["tx"], "suffix_ord_tx must confirm in certified block 2"
        assert suffix_stake_txid in h2_blk["tx"], "suffix_stake_tx must confirm in certified block 2"
        self.wait_walks()

        # Partition 1 mempool (Case 2, on top of certified-but-unfinalized block 2):
        # - suffix_dep_ord_txid spends suffix_ord_txid (must confirm with suffix_ord_txid!)
        # - suffix_dep_stake_txid spends suffix_stake_txid's change (must be excluded!)
        # - suffix_indep_txid spends fund_txid:2 from final block 1 (must confirm!)
        suffix_dep_ord_txid = producer_a.sendrawtransaction(
            self.build_tx([(suffix_ord_txid, 0)], [(split_amt - 2 * FEE, op_true)], policy_asset)
        )
        suffix_dep_stake_txid = producer_a.sendrawtransaction(
            self.build_tx([(suffix_stake_txid, 1)], [(split_amt - 5 * COIN - 2 * FEE, op_true)], policy_asset)
        )
        suffix_indep_txid = producer_a.sendrawtransaction(
            self.build_tx([(fund_txid, 2)], [(split_amt - FEE, op_true)], policy_asset)
        )
        self.wait_mempool_txs(self.members, [suffix_dep_ord_txid, suffix_dep_stake_txid, suffix_indep_txid])

        # Partition 2 (Case 1, active tip is final block 1) with two online stakers.
        parent_hex = producer_a.getblock(b1_hash, 0)
        for node in self.stalled:
            node.submitblock(parent_hex)
        self.wait_until(lambda: all(n.getblockcount() == 1 for n in self.stalled))
        tip_ord_txid = stalled_a.sendrawtransaction(
            self.build_tx([(fund_txid, 3)], [(split_amt - FEE, op_true)], policy_asset)
        )
        tip_stake_txid = stalled_a.sendrawtransaction(
            self.build_tx(
                [(fund_txid, 4)],
                [(5 * COIN, stake_script), (split_amt - 5 * COIN - FEE, op_true)],
                policy_asset,
            )
        )
        tip_stake_desc_txid = stalled_a.sendrawtransaction(
            self.build_tx([(tip_stake_txid, 1)], [(split_amt - 5 * COIN - 2 * FEE, op_true)], policy_asset)
        )
        self.wait_mempool_txs(self.stalled, [tip_ord_txid, tip_stake_txid, tip_stake_desc_txid])

        # Assign exact rank 0 to stalled_a and rank 1 to stalled_b so we can
        # deterministically delay rank 0's observation of the 3rd Bitcoin block.
        ranked = compute_escape_ranks(genesis_hash, b1_anchor_hash, 2, b1_hash, pubs)
        rank0_idx, rank1_idx = ranked[0], ranked[1]
        assert stalled_a.startposproducer([keys[rank0_idx]])["producing"]
        assert stalled_b.startposproducer([keys[rank1_idx]])["producing"]

        # Verify Partition 1 is stalled at certified height 2 and Partition 2 at final height 1.
        assert_equal(producer_a.getblockcount(), 2)
        assert_equal(producer_a.getblockhash(2), original_h2)
        assert_equal(stalled_a.getblockcount(), 1)

        # Let both partitions record their stall start time, then advance Bitcoin by
        # 2 blocks (still < 3 blocks, so neither partition can escape yet) and wait
        # for every node to observe height b1_anchor_height + 2.
        time.sleep(2.0)
        stall_started = time.monotonic()
        self.advance(2)
        self.wait_until(
            lambda: all(
                n.getbtcpaymentearly()["bitcoin_view"] >= b1_anchor_height + 2
                for n in (producer_a, producer_b, stalled_a, stalled_b)
            ),
            timeout=30,
        )

        # Wait until ~225 s into the 240 s stall window before mining the 3rd Bitcoin
        # block (+3) so early-set claims stay well inside -btcpayearlyexpiry (10 * 4 s = 40 s)
        # when Case 2's escape fires at 240 s.
        self.log.info("Waiting ~225 s into the 240-second stall before mining the +3 Bitcoin block")
        while time.monotonic() - stall_started < 225.0:
            time.sleep(0.5)

        # Freeze Partition 2's tip view at +2 while mining the 3rd Bitcoin block (+3)
        # so Partition 1 (Case 2) receives early-set claims shortly before 240 s,
        # and Partition 2 (Case 1) can exercise skewed observation right after 240 s.
        self.gate_a.freeze()
        self.gate_b.freeze()
        target_btc_height = b1_anchor_height + 3
        c1_early_ok = c1_early_child = c1_early_stake = None
        c2_early_ok = c2_early_child = c2_early_stake = None
        if self.use_bitcoind:
            pay_txid = self.bminer.sendtoaddress(self.btc_addr, Decimal("0.01"))
            target_btc_hash = self.advance(1)[0]
            self.wait_until(
                lambda: all(
                    n.getbtcpaymentearly()["bitcoin_view"] >= target_btc_height
                    for n in (producer_a, producer_b)
                ),
                timeout=20,
            )
            rec = self.build_btc_payment_record(target_btc_hash, pay_txid, b1_anchor_height)
            c2_early_ok = self.build_early_claim(
                fund_txid, 6, split_amt, OP_TRUE_WSH, policy_asset, rec, claim_leaf, control_block
            )
            c2_early_child = self.build_early_child(c2_early_ok, OP_TRUE_WSH, policy_asset)
            c2_early_stake = self.build_early_claim(
                fund_txid, 7, split_amt, stake_script, policy_asset, rec, claim_leaf, control_block, fee=2 * FEE
            )
            self.send_held(producer_a, c2_early_ok)
            self.send_held(producer_a, c2_early_child)
            self.send_held(producer_a, c2_early_stake)
            for node in (producer_a, producer_b):
                self.wait_early_held(node, c2_early_ok.hash, deps=1, verified=True)
                self.wait_early_held(node, c2_early_stake.hash, deps=0, verified=True)
                assert c2_early_ok.hash not in node.getrawmempool()
                assert c2_early_stake.hash not in node.getrawmempool()

            c1_early_ok = self.build_early_claim(
                fund_txid, 8, split_amt, OP_TRUE_WSH, policy_asset, rec, claim_leaf, control_block
            )
            c1_early_child = self.build_early_child(c1_early_ok, OP_TRUE_WSH, policy_asset)
            c1_early_stake = self.build_early_claim(
                fund_txid, 9, split_amt, stake_script, policy_asset, rec, claim_leaf, control_block, fee=2 * FEE
            )
        else:
            self.advance(1)

        self.log.info("Waiting for the 240-second stall window on Case 2 while Case 1 awaits +3 Bitcoin observation")
        self.wait_until(lambda: all(n.getblockhash(2) != original_h2 for n in self.members), timeout=300)
        while time.monotonic() - stall_started < 242.0:
            time.sleep(0.5)

        # Partition 2 (Case 1) has already satisfied the 240 s stall floor, waiting only
        # on the 3rd Bitcoin block. Let rank 1 (stalled_b, -anchorpollinterval=10 -> 15 s
        # stagger step) observe the 3rd Bitcoin block 6+ seconds BEFORE rank 0 (stalled_a).
        assert_equal(stalled_a.getblockcount(), 1)
        assert_equal(stalled_b.getblockcount(), 1)
        self.gate_b.unfreeze()
        self.wait_until(
            lambda: stalled_b.getbtcpaymentearly()["bitcoin_view"] >= target_btc_height,
            timeout=25,
        )
        skew_t0 = time.monotonic()
        if self.use_bitcoind:
            for tx in (c1_early_ok, c1_early_child, c1_early_stake):
                self.send_held(stalled_b, tx)
            # Relay from stalled_b (or direct hold at snapshot+1) places the early
            # claims on rank 0 before its parent gate unfreezes.
            self.wait_early_held(stalled_a, c1_early_ok.hash, deps=1)
            self.wait_early_held(stalled_a, c1_early_stake.hash, deps=0)

        while time.monotonic() - skew_t0 < 6.0:
            time.sleep(0.2)
        # After 6 full seconds (twice the old 3 s stagger), rank 1 must still be
        # waiting so rank 0 can win without a competing escape.
        assert_equal(stalled_b.getblockcount(), 1)
        assert_equal(stalled_a.getblockcount(), 1)
        self.gate_a.unfreeze()
        self.wait_until(lambda: all(n.getblockcount() >= 2 for n in self.stalled), timeout=30)

        # --- Verify Case 1 (final active tip + 6 s anchor-poll skew across rank 0 and rank 1) ---
        c1_hashes = {n.getblockhash(2) for n in self.stalled}
        assert_equal(len(c1_hashes), 1)
        c1_hash = c1_hashes.pop()
        c1_hdr = stalled_a.getblockheader(c1_hash)
        assert pubs[rank0_idx] in c1_hdr["signblock_challenge"], (
            f"rank 0 ({pubs[rank0_idx]}) must win despite 6 s observation lag; got {c1_hdr['signblock_challenge']}"
        )
        for node in self.stalled:
            assert self.archived(node, 2, b"SEQESC")
            assert_equal(node.getblockheader(c1_hash)["finalityepoch"], 1)
            tips_h2 = [t["hash"] for t in node.getchaintips() if t["height"] == 2]
            assert_equal(tips_h2, [c1_hash])
        c1_blk = stalled_a.getblock(c1_hash, 2)
        c1_txids = [tx["txid"] for tx in c1_blk["tx"]]
        assert tip_ord_txid in c1_txids, "Case 1 escape must confirm ordinary payment"
        assert tip_stake_txid not in c1_txids, "Case 1 escape must exclude stake tx"
        assert tip_stake_desc_txid not in c1_txids, "Case 1 escape must exclude descendant of stake tx"
        if self.use_bitcoind:
            assert c1_early_ok.hash in c1_txids, "Case 1 escape must confirm early-set Bitcoin payment claim"
            assert c1_early_child.hash in c1_txids, "Case 1 escape must confirm early-set claim dependent"
            assert c1_txids.index(c1_early_ok.hash) < c1_txids.index(c1_early_child.hash)
            assert c1_early_stake.hash not in c1_txids, "Case 1 escape must exclude stake-creating early claim"
            assert_equal(len(c1_txids), 4)
            self.verify_escape_coinbase_fee(stalled_a, c1_blk, 3 * FEE)
        else:
            assert_equal(len(c1_txids), 2)
            self.verify_escape_coinbase_fee(stalled_a, c1_blk, FEE)
        self.log.info(
            "Case 1 verified: rank 0 won despite 6 s anchor-poll skew, confirmed early claim + payment, excluded stake txs"
        )
        self.stop_node(5)
        self.stop_node(6)

        # --- Verify Case 2 (dropped certified suffix, two online stakers) ---
        c2_hashes = {n.getblockhash(2) for n in self.members}
        assert_equal(len(c2_hashes), 1)
        c2_hash = c2_hashes.pop()
        assert c2_hash != original_h2
        for node in self.members:
            assert_equal(node.getblockcount(), 2)
            assert self.archived(node, 2, b"SEQESC")
            assert_equal(node.getblockheader(c2_hash)["finalityepoch"], 1)
            assert not node.getblockheader(original_h2)["posfinal"]
            tips_h2 = {t["hash"] for t in node.getchaintips() if t["height"] == 2}
            assert_equal(tips_h2, {original_h2, c2_hash})
        c2_blk = producer_a.getblock(c2_hash, 2)
        c2_txids = [tx["txid"] for tx in c2_blk["tx"]]
        assert suffix_ord_txid in c2_txids, "Case 2 escape must replay ordinary tx from dropped suffix"
        assert suffix_dep_ord_txid in c2_txids, "Case 2 escape must confirm mempool tx spending replayed suffix tx"
        assert suffix_indep_txid in c2_txids, "Case 2 escape must confirm independent mempool tx"
        assert suffix_stake_txid not in c2_txids, "Case 2 escape must exclude stake tx from dropped suffix"
        assert suffix_dep_stake_txid not in c2_txids, "Case 2 escape must exclude mempool descendant of dropped stake tx"
        if self.use_bitcoind:
            assert c2_early_ok.hash in c2_txids, "Case 2 escape must confirm early-set Bitcoin payment claim"
            assert c2_early_child.hash in c2_txids, "Case 2 escape must confirm early-set claim dependent"
            assert c2_txids.index(c2_early_ok.hash) < c2_txids.index(c2_early_child.hash)
            assert c2_early_stake.hash not in c2_txids, "Case 2 escape must exclude stake-creating early claim"
            assert_equal(len(c2_txids), 6)
            self.verify_escape_coinbase_fee(producer_a, c2_blk, 5 * FEE)
        else:
            assert_equal(len(c2_txids), 4)
            self.verify_escape_coinbase_fee(producer_a, c2_blk, 3 * FEE)
        self.log.info(
            "Case 2 verified: escape replayed suffix tx + mempool txs + early claim, excluded stake txs & early stake claim"
        )

        # Restore quorum on Partition 1 and verify the escape block finalizes once a
        # certified block builds on top of it, and excluded stake txs subsequently confirm.
        self.start_node(3, extra_args=self.args(3))
        for i in (1, 2, 4):
            self.connect_nodes(3, i)
        self.members.append(self.nodes[3])
        self.wait_until(
            lambda: all(
                n.getblockcount() >= 2
                and n.getblockhash(2) == c2_hash
                and n.getposfinality()["peers_synced"]
                for n in self.members
            ),
            timeout=60,
        )
        self.wait_walks()
        assert self.nodes[3].startposproducer(keys[2:])["producing"]
        self.wait_final(3, timeout=120)
        for node in self.members:
            assert node.getblockheader(c2_hash)["posfinal"], "escape block must become final after certified child"
        # Verify the excluded stake tx returned to the mempool and confirms in
        # a subsequent ordinary block now that quorum is restored.

        def stake_confirmed():
            h = producer_a.getblockcount()
            for height in range(3, h + 1):
                if suffix_stake_txid in producer_a.getblock(producer_a.getblockhash(height))["tx"]:
                    return True
            return False
        self.wait_until(stake_confirmed, timeout=60)
        self.log.info("Quorum returned: escape block finalized and excluded stake tx subsequently confirmed")


if __name__ == "__main__":
    EscapeFillTransactions().main()
