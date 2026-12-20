#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""When finality reconciliation may release a finalized block, and what follows.

The release is decided in one lock hold, on conditions read from the node's
current state, after the rival branch has passed ordinary validation on scratch
state. Each case below gives a stalled node a rival branch and checks the
decision against something that changed, or that the walk alone cannot see:

  1. the checkpoint floor rises above the fork during a walk longer than a poll;
  2. the node's own branch finalizes a block between the walk's verdict and the
     release;
  3. the operator invalidated an ancestor of the evidence;
  4. a rival block whose content is invalid carries a valid full certificate and
     creates stake from nothing;
  5. a certified rival exactly as high as a tip of sub-quorum blocks (equal
     work, ranked by fork choice's own comparator);
  6. above valid evidence, a block whose certificate is corrupt and a block whose
     content is invalid: the node ends on the evidence and never rests between;
  8. the activation stops part-way (a body changed on disk after it was
     validated) where the node's own branch out-ranks what connected: back on
     its own block, which restarts the patience;
  9. the same where what connected out-ranks the node's own branch: it stays
     there, and that rival block becomes final;
  7. Bitcoin replaces the evidence's anchor between the release's Bitcoin
     answers and the release: the node adopts the evidence, and the anchor
     watcher's next pass drops the blocks that lost their anchor.

Topology: node0 = parent ("Bitcoin"); node1 = the stalled node; node2 builds the
rival branches and is never connected to node1 while one is being judged.
"""
import os
import struct
import threading
import time

from test_framework.address import byte_to_base58
from test_framework.key import ECKey
from test_framework.messages import CTransaction, CTxOut, CTxOutAsset, from_hex
from test_framework.test_framework import BitcoinTestFramework
from test_framework import util
from test_framework.util import assert_equal, get_auth_cookie, get_datadir_path, get_rpc_proxy, p2p_port, pos_sign_after_share_lock, rpc_port, rpc_url

PARENT_BLOCK_SECONDS = 600
PATIENCE = 60
RELEASE_DELAY_MS = 8000
RELEASE = "releasing local finality"


def make_staker():
    k = ECKey()
    k.generate(compressed=True)
    return byte_to_base58(k.get_bytes() + b'\x01', 239), k.get_pubkey().get_bytes().hex()


def dsha(b):
    import hashlib
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()


def compact(n):
    return bytes([n]) if n < 253 else b"\xfd" + struct.pack("<H", n)


def compact_at(raw, o):
    n = raw[o]
    if n < 253:
        return n, o + 1
    if n == 253:
        return int.from_bytes(raw[o + 1:o + 3], "little"), o + 3
    return int.from_bytes(raw[o + 1:o + 5], "little"), o + 5


def header_end(raw):
    """Where the anchored, signed header ends: after the challenge and the certificate."""
    n, o = compact_at(raw, 112)
    o += n
    n, o = compact_at(raw, o)
    return o + n


def with_corrupt_aggregate(block_hex):
    """The block with one bit of its BLS aggregate flipped. The block hash leaves the certificate out."""
    raw = bytearray.fromhex(block_hex)
    n, o = compact_at(raw, 112)
    o += n
    _, o = compact_at(raw, o)
    o += 1 + raw[o]
    if raw[o] == 0x4c:
        o += 1
    assert_equal(raw[o], 96)
    raw[o + 1 + 40] ^= 0x01
    return raw.hex()


class PosReconcileReleaseTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 3
        self.stakers = [make_staker() for _ in range(3)]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def setup_network(self, split=False):
        self.nodes = []
        chain = "elementsregtest"
        self.add_nodes(1, [["-port=%d" % p2p_port(0), "-rpcport=%d" % rpc_port(0), "-validatepegin=0", "-initialfreecoins=0",
                            "-con_blocksubsidy=5000000000", "-anyonecanspendaremine=1", "-signblockscript=51"]], chain=[chain])
        self.start_node(0)
        parentgenesis = self.nodes[0].getblockhash(0)
        self.parent_time = self.nodes[0].getblockheader(parentgenesis)["time"]
        rpc_u, rpc_p = get_auth_cookie(get_datadir_path(self.options.tmpdir, 0), chain)

        def validator(i, stakers):
            return ["-validatepegin=0", "-anyonecanspendaremine=1", "-signblockscript=51", "-acceptnonstdtxn=1", "-par=1",
                    "-initialfreecoins=100000000000000", "-con_connect_genesis_outputs=1", "-blindedaddresses=0",
                    "-con_pos=1", "-posvrf=1", "-posbls=1", "-pospubliccommittee=1", "-poscommitteesize=3", "-posslotinterval=1",
                    "-con_max_block_sig_size=4000", "-con_blocksubsidy=5000000000", "-posfinalitydelayms=200",
                    "-posreconcilepatience=%d" % PATIENCE, "-poscheckpointdepth=2", "-debug=validation",
                    "-posreconcilestepsperpoll=1", "-posreconcilereleasedelayms=%d" % RELEASE_DELAY_MS,
                    "-con_bitcoin_anchor=1", "-validateanchor=1", "-anchorpollinterval=1", "-anchorminconf=1",
                    "-mainchainrpchost=127.0.0.1", "-mainchainrpcport=%d" % rpc_port(0),
                    "-mainchainrpcuser=%s" % rpc_u, "-mainchainrpcpassword=%s" % rpc_p,
                    "-parentgenesisblockhash=%s" % parentgenesis, "-port=%d" % p2p_port(i), "-rpcport=%d" % rpc_port(i),
                    ] + stakers
        plain = ["-staker=%s:1" % pub for _, pub in self.stakers]
        self.add_nodes(2, [validator(1, plain), validator(2, plain)], chain=[chain, chain])
        self.start_node(1)
        self.specs = ["-staker=%s:1%s" % (pub, self.nodes[1].getblsregistration(wif)["spec"]) for wif, pub in self.stakers]
        self.stop_node(1)
        import os
        import shutil
        shutil.rmtree(os.path.join(self.nodes[1].datadir, chain))
        self.validator = validator
        self.start_node(1, extra_args=validator(1, self.specs))
        self.start_node(2, extra_args=validator(2, self.specs))
        self.nodes[0].createwallet(wallet_name="w", descriptors=True)
        self.parent_addr = self.nodes[0].getnewaddress()

    # ---- building ----
    def mine_parent(self, n):
        for _ in range(n):
            self.parent_time += PARENT_BLOCK_SECONDS
            self.nodes[0].setmocktime(self.parent_time)
            self.generatetoaddress(self.nodes[0], 1, self.parent_addr, sync_fun=self.no_op)

    def mint(self, node, signers=None):
        """One certified block (or, with signers=0, a leader-only block where a stall allows it)."""
        wifs = [w for w, _ in self.stakers]
        last = None
        for _ in range(20):
            for wif in wifs:
                others = [w for w in wifs if w != wif]
                if signers is not None:
                    others = others[:signers]
                try:
                    return pos_sign_after_share_lock(node.generateposblock, wif, others)["hash"]
                except Exception as e:
                    last = e
            time.sleep(0.5)
        raise AssertionError("no staker could mint a block: %s" % last)

    def branch(self, node, n):
        out = []
        for _ in range(n):
            out.append(self.mint(node))
            time.sleep(1.1)      # a new stamp, so a second branch has other hashes
        return out

    def split(self):
        """One chain for both, then the stalled node finalizes a block of its own."""
        stalled, builder = self.nodes[1], self.nodes[2]
        self.connect_nodes(1, 2)
        self.sync_blocks([stalled, builder])
        self.disconnect_nodes(1, 2)
        own = self.mint(stalled)
        self.wait_until(lambda: stalled.getposfinality().get("finalized_hash") == own, timeout=30)
        own_time = stalled.getblockheader(own)["time"]
        self.wait_until(lambda: time.time() > own_time + 1.5, timeout=60)
        return own, stalled.getposfinality()["finalized_height"]

    def give(self, blocks):
        for h in blocks:
            res = self.nodes[1].submitblock(self.nodes[2].getblock(h, 0))
            assert res in (None, "inconclusive", "duplicate"), res

    def abandon_rival(self, first):
        """The builder gives up a rival the stalled node kept, so the next case starts on one chain."""
        self.nodes[2].invalidateblock(first)

    def log_has(self, node, text):
        with open(node.debug_log_path, encoding="utf-8", errors="replace") as fh:
            return text in fh.read()

    def mark(self, node):
        with open(node.debug_log_path, "rb") as fh:
            fh.seek(0, 2)
            return fh.tell()

    def log_since(self, node, mark):
        with open(node.debug_log_path, encoding="utf-8", errors="replace") as fh:
            fh.seek(mark)
            return fh.read()

    def with_extra_tx(self, node, block_hash, tx_hex):
        """`block_hash`'s body with one more transaction, both Merkle commitments fixed, not yet signed."""
        blk = node.getblock(block_hash, 2)
        raw = bytes.fromhex(node.getblock(block_hash, 0))
        hexes = [t["hex"] for t in blk["tx"]] + [tx_hex]
        util.node_fastmerkle = node
        root_hex = util.calcfastmerkleroot([from_hex(CTransaction(), h).calc_witness_hash() for h in hexes])
        commit = dsha(bytes.fromhex(root_hex)[::-1] + bytes(32)).hex()
        at = hexes[0].find("6a24aa21a9ed")
        assert at > 0
        hexes[0] = hexes[0][:at + 12] + commit + hexes[0][at + 12 + 64:]
        level = [bytes.fromhex(node.decoderawtransaction(h)["txid"])[::-1] for h in hexes]
        while len(level) > 1:
            if len(level) % 2:
                level.append(level[-1])
            level = [dsha(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
        end = header_end(raw)
        n, o = compact_at(raw, 112)
        challenge_end = o + n
        return (raw[:36] + level[0] + raw[68:challenge_end] + raw[challenge_end:end] +
                compact(len(hexes)) + b"".join(bytes.fromhex(h) for h in hexes)).hex()

    def certified_with_tx(self, node, tx_hex):
        """A block on `node`'s tip carrying `tx_hex`, certified by every staker. Not submitted."""
        wifs = [w for w, _ in self.stakers]
        for wif in wifs:
            try:
                base = pos_sign_after_share_lock(node.generateposblock, wif, [w for w in wifs if w != wif])["hash"]
                break
            except Exception:
                continue
        raw = self.with_extra_tx(node, base, tx_hex)
        node.invalidateblock(base)
        return pos_sign_after_share_lock(node.recertifyposblock, raw, wif, wifs)

    def corrupt_on_disk(self, node, raw_hex):
        """Flip one bit of a stored block's BLS aggregate in place, at the same file position: the block
        hash leaves the certificate out, so the index still points at it and reading it back succeeds."""
        raw = bytes.fromhex(raw_hex)
        bad = bytes.fromhex(with_corrupt_aggregate(raw_hex))
        at = next(i for i in range(len(raw)) if raw[i] != bad[i])
        blocks = os.path.join(node.chain_path, "blocks")
        for name in sorted(os.listdir(blocks)):
            if not (name.startswith("blk") and name.endswith(".dat")):
                continue
            path = os.path.join(blocks, name)
            with open(path, "rb+") as fh:
                data = fh.read()
                pos = data.find(raw)
                if pos < 0:
                    continue
                assert data.find(raw, pos + 1) < 0
                fh.seek(pos + at)
                fh.write(bad[at:at + 1])
                fh.flush()
                os.fsync(fh.fileno())
                return
        raise AssertionError("the block's body is not on disk")

    def sample_tips(self, node, seconds, release_check=None):
        """Every tip an RPC can see for `seconds`, in the background.

        When `release_check` is given, record `(tip, bool(release_check()))` tuples
        with `release_check()` evaluated immediately after `getbestblockhash()`.
        """
        seen, stop = [], threading.Event()
        url = node.url or rpc_url(node.datadir, node.index, node.chain, node.rpchost)
        rpc = get_rpc_proxy(url, node.index, timeout=node.rpc_timeout)

        def run():
            end = time.time() + seconds
            while time.time() < end and not stop.is_set():
                try:
                    tip = rpc.getbestblockhash()
                except Exception:
                    pass
                else:
                    if release_check is None:
                        seen.append(tip)
                    else:
                        seen.append((tip, bool(release_check())))
                time.sleep(0.05)
        th = threading.Thread(target=run)
        th.start()
        return seen, stop, th

    def stake_from_nothing_tx(self):
        """A transaction paying a stake output twice what its one input holds."""
        builder = self.nodes[2]
        genesis = builder.getblock(builder.getblockhash(0), 2)
        coin = next((t["txid"], v["n"], v["value"], v["asset"]) for t in genesis["tx"] for v in t["vout"]
                    if v.get("value") and v["scriptPubKey"]["hex"] == "51" and builder.gettxout(t["txid"], v["n"]))
        wif, pub = self.stakers[0]
        reg = builder.getblsregistration(wif)
        script = builder.getstakescript(pub, None, None, reg["blspubkey"], reg["pop"])["script"]
        auth = builder.getblsauthorization(wif, script, coin[0], coin[1], 0, builder.getblockcount() + 100)["script"]
        raw = builder.createrawtransaction([{"txid": coin[0], "vout": coin[1]}], [{"fee": 0.001}])
        tx = from_hex(CTransaction(), raw)
        asset = CTxOutAsset()
        asset.setToAsset(bytes.fromhex(coin[3])[::-1])
        tx.vout.insert(0, CTxOut(int(coin[2] * 10**8) * 2, bytes.fromhex(script), asset))
        tx.vout.insert(1, CTxOut(0, bytes.fromhex(auth), asset))
        return tx.serialize().hex()

    def chaintip_status(self, node, block_hash):
        return next((t["status"] for t in node.getchaintips() if t["hash"] == block_hash), None)

    # ---- the cases ----
    def run_test(self):
        stalled = self.nodes[1]
        self.mine_parent(110)
        self.mint(stalled)
        self.case_floor_during_walk()
        self.case_final_between_verdict_and_release()
        self.case_failed_ancestor()
        self.case_stake_from_nothing()
        self.case_equal_work()
        self.case_bad_blocks_above_evidence()
        self.case_partial_activation_back_to_own()
        self.case_partial_activation_rival_final()
        self.case_stale_bitcoin_answer()

    def case_floor_during_walk(self):
        stalled, builder = self.nodes[1], self.nodes[2]
        self.log.info("1. The checkpoint floor rises above the fork while the walk is running")
        own, final_h = self.split()
        rival = self.branch(builder, 4)
        self.give(rival)
        payload = stalled.getcheckpointpayload()
        assert_equal(payload["blockhash"], own)
        m = self.mark(stalled)
        # One walk step per poll: the walk outlasts the floor's rise.
        self.wait_until(lambda: "PoS reconciliation walk:" in self.log_since(stalled, m), timeout=PATIENCE + 30)
        parent = self.nodes[0]
        raw = parent.createrawtransaction([], [{"data": payload["payload"]}])
        funded = parent.fundrawtransaction(raw, {"fee_asset": "bitcoin"})["hex"]
        parent.sendrawtransaction(parent.signrawtransactionwithwallet(funded)["hex"])
        self.mine_parent(2)
        self.wait_until(lambda: stalled.getcheckpointinfo().get("finalized_hash") == own, timeout=30)
        self.wait_until(lambda: "the evidence lies below the checkpoint floor" in self.log_since(stalled, m), timeout=60)
        assert RELEASE not in self.log_since(stalled, m)
        assert_equal(stalled.getbestblockhash(), own)
        assert_equal(stalled.getposfinality()["finalized_hash"], own)
        self.abandon_rival(rival[0])

    def case_final_between_verdict_and_release(self):
        stalled, builder = self.nodes[1], self.nodes[2]
        self.log.info("2. The node's own branch finalizes a block between the verdict and the release")
        own, final_h = self.split()
        rival = self.branch(builder, 4)
        self.give(rival)
        m = self.mark(stalled)
        self.wait_until(lambda: "validated from the fork" in self.log_since(stalled, m), timeout=PATIENCE + 60)
        # The release waits RELEASE_DELAY_MS after its Bitcoin checks: finalize in that gap.
        newer = self.mint(stalled)
        self.wait_until(lambda: stalled.getposfinality().get("finalized_hash") == newer, timeout=5)
        self.wait_until(lambda: "the finalized point is no longer the block judged" in self.log_since(stalled, m), timeout=RELEASE_DELAY_MS / 1000 + 10)
        time.sleep(3)
        assert RELEASE not in self.log_since(stalled, m)
        assert_equal(stalled.getbestblockhash(), newer)
        self.abandon_rival(rival[0])

    def case_failed_ancestor(self):
        stalled, builder = self.nodes[1], self.nodes[2]
        self.log.info("3. An ancestor of the evidence is invalidated between the verdict and the release")
        own, final_h = self.split()
        rival = self.branch(builder, 4)
        self.give(rival)
        m = self.mark(stalled)
        self.wait_until(lambda: "validated from the fork" in self.log_since(stalled, m), timeout=PATIENCE + 60)
        stalled.invalidateblock(rival[1])
        self.wait_until(lambda: "a block of the evidence's branch has failed or lost its data" in self.log_since(stalled, m),
                        timeout=RELEASE_DELAY_MS / 1000 + 10)
        # And the walk does not take it again while it is marked invalid.
        time.sleep(10)
        assert RELEASE not in self.log_since(stalled, m)
        assert_equal(stalled.getbestblockhash(), own)
        stalled.reconsiderblock(rival[1])
        self.wait_until(lambda: stalled.getbestblockhash() == rival[-1], timeout=60)

    def case_stake_from_nothing(self):
        stalled, builder = self.nodes[1], self.nodes[2]
        self.log.info("4. Evidence with a full certificate whose content creates stake from nothing is refused")
        own, final_h = self.split()
        rival = self.branch(builder, 3)
        x = self.certified_with_tx(builder, self.stake_from_nothing_tx())
        assert x["countersignatures"] >= 2
        self.give(rival)
        m = self.mark(stalled)
        assert stalled.submitblock(x["hex"]) in (None, "inconclusive")
        self.wait_until(lambda: "bad-txns-in-ne-out" in self.log_since(stalled, m), timeout=PATIENCE + 60)
        time.sleep(3)
        assert RELEASE not in self.log_since(stalled, m)
        assert_equal(stalled.getbestblockhash(), own)
        self.abandon_rival(rival[0])

    def case_equal_work(self):
        stalled, builder = self.nodes[1], self.nodes[2]
        self.log.info("5. A certified rival as high as a tip of sub-quorum blocks out-ranks it, and heals")
        own, final_h = self.split()
        for _ in range(3):
            self.mine_parent(4)
            self.mint(stalled, signers=0)
        tip_h = stalled.getblockcount()
        assert_equal(stalled.getposfinality()["finalized_hash"], own)
        rival = self.branch(builder, tip_h - builder.getblockcount())
        assert_equal(builder.getblockcount(), tip_h)
        self.give(rival)
        self.wait_until(lambda: stalled.getbestblockhash() == rival[-1], timeout=PATIENCE + 60)

    def case_bad_blocks_above_evidence(self):
        stalled, builder = self.nodes[1], self.nodes[2]
        self.log.info("6. Above the evidence, a corrupt certificate and invalid content: the node ends on the evidence")
        own, final_h = self.split()
        rival = self.branch(builder, 4)
        evidence = rival[3]
        # Two children of the evidence: x with a real full certificate and content that creates stake
        # from nothing, and c, a real block whose certificate is corrupted in transit.
        x = self.certified_with_tx(builder, self.stake_from_nothing_tx())
        time.sleep(1.1)
        c = self.mint(builder)
        self.give(rival)
        m = self.mark(stalled)
        assert stalled.submitblock(x["hex"]) in (None, "inconclusive")
        assert stalled.submitblock(with_corrupt_aggregate(builder.getblock(c, 0))) in (None, "inconclusive")
        self.wait_until(lambda: "validated from the fork" in self.log_since(stalled, m), timeout=PATIENCE + 60)
        samples, stop, th = self.sample_tips(
            stalled,
            RELEASE_DELAY_MS / 1000 + 20,
            release_check=lambda: RELEASE in self.log_since(stalled, m),
        )
        self.wait_until(lambda: RELEASE in self.log_since(stalled, m), timeout=RELEASE_DELAY_MS / 1000 + 10)
        self.wait_until(lambda: stalled.getbestblockhash() == evidence and self.chaintip_status(stalled, x["hash"]) == "invalid",
                        timeout=60)
        time.sleep(3)
        stop.set()
        th.join()
        log = self.log_since(stalled, m)
        assert "bad-txns-in-ne-out" in log
        assert "withdrawing the release" not in log
        seen = [tip for tip, _ in samples]
        # Never on a bad block above the evidence, even transiently.
        assert not (set(seen) & {x["hash"], c}), seen
        # Finality must not move off `own` before RELEASE is logged.
        pre_release_moves = [(tip, released) for tip, released in samples if tip != own and not released]
        assert not pre_release_moves, pre_release_moves
        # ActivateBestChain releases cs_main between chainwork-advancing steps, so
        # samples after RELEASE may catch intermediate blocks along the valid rival
        # branch, but progression to `evidence` must be monotonic and never regress.
        order = [own, rival[0], rival[1], rival[2], evidence]
        assert set(seen) <= set(order), seen
        positions = [order.index(h) for h in seen]
        assert positions == sorted(positions), seen
        assert evidence in seen, seen
        after_evidence = seen[seen.index(evidence):]
        assert set(after_evidence) == {evidence}, after_evidence
        assert_equal(stalled.getbestblockhash(), evidence)
        # The real body of c is still welcome.
        self.give([c])
        self.wait_until(lambda: stalled.getbestblockhash() == c, timeout=30)

    def case_partial_activation_back_to_own(self):
        stalled, builder = self.nodes[1], self.nodes[2]
        self.log.info("8. The activation stops part-way below the node's own height: back on its own block, patience restarted")
        own, final_h = self.split()
        own2 = self.mint(stalled)
        self.wait_until(lambda: stalled.getposfinality().get("finalized_hash") == own2, timeout=30)
        rival = self.branch(builder, 5)      # the evidence is rival[4], three above own2
        self.give(rival)
        m = self.mark(stalled)
        self.wait_until(lambda: "validated from the fork" in self.log_since(stalled, m), timeout=PATIENCE + 60)
        # Inside the release delay: rival[1]'s stored body changes at the same position. The release
        # is set, and the activation connects rival[0] and stops at rival[1].
        self.corrupt_on_disk(stalled, builder.getblock(rival[1], 0))
        self.wait_until(lambda: RELEASE in self.log_since(stalled, m), timeout=RELEASE_DELAY_MS / 1000 + 10)
        self.wait_until(lambda: "withdrawing the release" in self.log_since(stalled, m), timeout=30)
        self.wait_until(lambda: stalled.getbestblockhash() == own2, timeout=30)
        log = self.log_since(stalled, m)
        assert "new best=%s" % rival[0] in log
        assert "new best=%s" % rival[1] not in log
        self.wait_until(lambda: stalled.getposfinality().get("finalized_hash") == own2, timeout=30)
        # Re-finalizing its own block restarted the patience.
        self.wait_until(lambda: stalled.getanchorstatus()["reconcile"].get("patience_remaining") is not None, timeout=10)
        assert stalled.getanchorstatus()["reconcile"]["patience_remaining"] > PATIENCE - 20
        self.abandon_rival(rival[0])

    def case_partial_activation_rival_final(self):
        stalled, builder = self.nodes[1], self.nodes[2]
        self.log.info("9. The activation stops part-way above the node's own height: it stays there, and that block becomes final")
        own, final_h = self.split()
        rival = self.branch(builder, 4)      # the evidence is rival[3]
        self.give(rival)
        m = self.mark(stalled)
        self.wait_until(lambda: "validated from the fork" in self.log_since(stalled, m), timeout=PATIENCE + 60)
        self.corrupt_on_disk(stalled, builder.getblock(rival[2], 0))
        self.wait_until(lambda: RELEASE in self.log_since(stalled, m), timeout=RELEASE_DELAY_MS / 1000 + 10)
        self.wait_until(lambda: "withdrawing the release" in self.log_since(stalled, m), timeout=30)
        self.wait_until(lambda: stalled.getbestblockhash() == rival[1], timeout=30)
        self.wait_until(lambda: stalled.getposfinality().get("finalized_hash") == rival[1], timeout=30)
        assert_equal(self.chaintip_status(stalled, own), "valid-fork")
        # The real body goes on to the evidence by the ordinary rules.
        self.give([rival[2]])
        self.wait_until(lambda: stalled.getbestblockhash() == rival[3], timeout=30)

    def case_stale_bitcoin_answer(self):
        stalled, builder, parent = self.nodes[1], self.nodes[2], self.nodes[0]
        self.log.info("7. Bitcoin replaces the evidence's anchor after the release's Bitcoin answers: adopted, then repaired")
        own, final_h = self.split()
        rival = self.branch(builder, 1)
        self.mine_parent(1)
        p1 = parent.getbestblockhash()
        time.sleep(3)                        # the builder's watcher sees p1
        upper = self.branch(builder, 3)
        assert_equal(builder.getblockheader(upper[-1])["anchorhash"], p1)
        assert builder.getblockheader(rival[0])["anchorhash"] != p1
        self.give(rival + upper)
        m = self.mark(stalled)
        self.wait_until(lambda: "validated from the fork" in self.log_since(stalled, m), timeout=PATIENCE + 60)
        # Inside the release delay, after the answers: Bitcoin replaces p1.
        parent.invalidateblock(p1)
        self.mine_parent(2)
        self.wait_until(lambda: RELEASE in self.log_since(stalled, m), timeout=RELEASE_DELAY_MS / 1000 + 10)
        # Adopted on the stale answer ...
        self.wait_until(lambda: "new best=%s" % upper[-1] in self.log_since(stalled, m), timeout=30)
        # ... and repaired on the watcher's next pass.
        self.wait_until(lambda: all(self.chaintip_status(stalled, h) in ("invalid", None) for h in upper) and
                        self.chaintip_status(stalled, upper[-1]) == "invalid", timeout=60)
        self.wait_until(lambda: stalled.getbestblockhash() in (own, rival[0]), timeout=30)
        final = stalled.getposfinality()["finalized_hash"]
        assert final in (own, rival[0]), final


if __name__ == '__main__':
    PosReconcileReleaseTest().main()
