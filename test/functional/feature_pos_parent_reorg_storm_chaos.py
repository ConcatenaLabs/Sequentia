#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Deterministic parent-chain reorg-storm and difficulty-burst chaos regtest suite.

Captures the adversarial parent-chain conditions observed on Bitcoin Testnet 4
so migrating to BIP 95 Bitcoin Testnet 5 loses zero regression coverage:

  (a) Rapid multi-block minimum-difficulty bursts advancing parent height (+10)
      without advancing median-time-past across the escaping-stall MTP gap
      (PosEscapingStallAllowed vs CheckEscapingStallMtpGap at +0 s, +599 s, and
      the exact +600 s boundary).
  (b) Equal-height competing parent-chain branches (6 blocks each), verifying
      uncontested fork-point back-off (-anchoravoidcontested), committed-branch
      progression, and clean tip switch + Sequentia rollback when the rival
      branch overtakes.
  (c) Deep 8-block and 20-block parent-chain reorgs mid-PoS certification and
      SEQCKPT checkpoint scanning, confirming immediate finality and buried
      checkpoint floors retreat cleanly when their parent-chain blocks are
      orphaned, with full multi-node recovery and zero wedged state.
  (d) Opt-in BIP 95 -parentchain=testnet5 daemon startup and placeholder-guarded
      parent genesis validation.

Topology:
  node0: primary parent chain ("Bitcoin" view watched by Sequentia nodes)
  node1: rival parent miner used to build deterministic equal-height and
         6..20-block competing parent branches
  node2: Sequentia PoS committee producer / coordinator (3-seat committee, quorum 2)
  node3: Sequentia PoS follower / explorer-style validator node
  node4: opt-in -parentchain=testnet5 custom-chain smoke validator
"""

from test_framework.address import byte_to_base58
from test_framework.authproxy import JSONRPCException
import time
from test_framework.key import ECKey
from test_framework.test_framework import BitcoinTestFramework
from test_framework.test_node import ErrorMatch
from test_framework.util import (
    assert_equal,
    assert_greater_than_or_equal,
    assert_raises_rpc_error,
    get_auth_cookie,
    get_datadir_path,
    p2p_port,
    rpc_port,
)

COMMITTEE_SIZE = 3       # quorum = 2
MTP_GAP_SECONDS = 600    # -posescapestallmtpgap
CHECKPOINT_DEPTH = 3     # parent confirmations required to finalize SEQCKPT
PARENT_WARMUP = 12       # fills the 11-block median-time-past window


def make_staker(seed_byte):
    key = ECKey()
    key.set(bytes([seed_byte]) * 32, True)
    wif = byte_to_base58(key.get_bytes() + b"\x01", 239)
    pub = key.get_pubkey().get_bytes().hex()
    return wif, pub


class PosParentReorgStormChaosTest(BitcoinTestFramework):
    def set_test_params(self):
        self.setup_clean_chain = True
        self.num_nodes = 5
        # Fixed deterministic keys so sortition and schedules never vary across runs.
        self.stakers = [make_staker(0x21 + i) for i in range(COMMITTEE_SIZE)]

    def skip_test_if_missing_module(self):
        self.skip_if_no_wallet()

    def parent_node_args(self, idx):
        return [
            f"-port={p2p_port(idx)}",
            f"-rpcport={rpc_port(idx)}",
            "-validatepegin=0",
            "-initialfreecoins=0",
            "-con_blocksubsidy=5000000000",
            "-anyonecanspendaremine=1",
            "-signblockscript=51",
            "-blindedaddresses=0",
            "-addresstype=bech32",
            "-changetype=bech32",
            "-fallbackfee=0.0001",
            "-txindex=1",
        ]

    def seq_node_args(self, idx, extra=None):
        base = [
            f"-port={p2p_port(idx)}",
            f"-rpcport={rpc_port(idx)}",
            "-validatepegin=0",
            "-initialfreecoins=0",
            "-con_blocksubsidy=5000000000",
            "-anyonecanspendaremine=1",
            "-signblockscript=51",
            "-blindedaddresses=0",
            "-con_pos=1",
            "-posvrf=1",
            "-posbls=1",
            "-pospubliccommittee=1",
            f"-poscommitteesize={COMMITTEE_SIZE}",
            "-con_max_block_sig_size=8000",
            "-posslotinterval=1",
            "-posroundms=25",
            "-poswindowms=25",
            "-posescapestallmtpheight=1",
            f"-posescapestallmtpgap={MTP_GAP_SECONDS}",
            "-con_bitcoin_anchor=1",
            "-validateanchor=1",
            "-anchorpollinterval=1",
            "-anchorminconf=1",
            "-anchoravoidcontested=1",
            "-anchorcontestwindow=2",
            f"-poscheckpointdepth={CHECKPOINT_DEPTH}",
            "-mainchainrpchost=127.0.0.1",
            f"-mainchainrpcport={rpc_port(0)}",
            f"-mainchainrpcuser={self.parent_rpc_u}",
            f"-mainchainrpcpassword={self.parent_rpc_p}",
            f"-parentgenesisblockhash={self.parent_genesis}",
        ] + self.staker_specs
        return base + (extra or [])

    def setup_network(self, split=False):
        self.nodes = []
        chain = "elementsregtest"

        self.add_nodes(2, [self.parent_node_args(0), self.parent_node_args(1)], chain=[chain, chain])
        self.start_node(0)
        self.start_node(1)
        self.connect_nodes(0, 1)

        self.parent_genesis = self.nodes[0].getblockhash(0)
        self.parent_clock = self.nodes[0].getblockheader(self.parent_genesis)["time"]
        self.staker_specs = [
            f"-staker={pub}:1" + self.nodes[0].getblsregistration(wif)["spec"]
            for wif, pub in self.stakers
        ]

        datadir0 = get_datadir_path(self.options.tmpdir, 0)
        self.parent_rpc_u, self.parent_rpc_p = get_auth_cookie(datadir0, chain)

        self.add_nodes(
            2,
            [self.seq_node_args(2), self.seq_node_args(3)],
            chain=[chain, chain],
        )
        self.start_node(2)
        self.start_node(3)
        self.connect_nodes(2, 3)

        # node4 is used in Phase 4 for -parentchain=testnet5 opt-in checks.
        self.add_nodes(1, [[]], chain=[chain])

        self.nodes[0].createwallet(wallet_name="w0", descriptors=True)
        self.nodes[1].createwallet(wallet_name="w1", descriptors=True)
        self.addr0 = self.nodes[0].getnewaddress()
        self.addr1 = self.nodes[1].getnewaddress()

    def mine_parent_blocks(self, node, addr, count, step_seconds):
        hashes = []
        for _ in range(count):
            self.parent_clock += step_seconds
            for p in (self.nodes[0], self.nodes[1]):
                p.setmocktime(self.parent_clock)
            hashes.append(self.generatetoaddress(node, 1, addr, sync_fun=self.no_op)[0])
        return hashes

    def mine_parent_at_exact_times(self, node, addr, timestamps):
        hashes = []
        for ts in timestamps:
            self.parent_clock = max(self.parent_clock, ts)
            node.setmocktime(ts)
            hashes.append(self.generatetoaddress(node, 1, addr, sync_fun=self.no_op)[0])
        return hashes

    def submit_branch(self, src_node, dst_node, start_height, end_height):
        for h in range(start_height, end_height + 1):
            bhash = src_node.getblockhash(h)
            dst_node.submitblock(src_node.getblock(bhash, 0))

    def _call_generateposblock(self, seq_node, leader_wif, committee_wifs):
        deadline = time.time() + 5.0
        while True:
            try:
                return seq_node.generateposblock(leader_wif, committee_wifs)
            except JSONRPCException as exc:
                if "signs no other block there for" in exc.error.get("message", "") and time.time() < deadline:
                    time.sleep(0.05)
                    continue
                raise

    def produce_quorum_block(self, seq_node):
        wifs = [w for w, _ in self.stakers]
        return self._call_generateposblock(seq_node, wifs[0], wifs[1:])

    def produce_subquorum_block(self, seq_node):
        wifs = [w for w, _ in self.stakers]
        return self._call_generateposblock(seq_node, wifs[0], [])

    def commit_seq_checkpoint(self, parent_node, seq_node):
        ckpt = seq_node.getcheckpointpayload()
        raw = parent_node.createrawtransaction([], [{"data": ckpt["payload"]}])
        funded = parent_node.fundrawtransaction(raw, {"replaceable": True, "fee_asset": "bitcoin"})["hex"]
        signed = parent_node.signrawtransactionwithwallet(funded)["hex"]
        txid = parent_node.sendrawtransaction(signed)
        return ckpt, txid

    def wait_seq_convergence(self, expected_height, expected_tip=None, timeout=60):
        seq_a, seq_b = self.nodes[2], self.nodes[3]

        def converged():
            if seq_a.getblockcount() != expected_height or seq_b.getblockcount() != expected_height:
                return False
            tip_a = seq_a.getbestblockhash()
            tip_b = seq_b.getbestblockhash()
            if tip_a != tip_b:
                return False
            if expected_tip is not None and tip_a != expected_tip:
                return False
            if expected_height > 0:
                if seq_a.getanchorstatus()["anchorstatus"] != "ok":
                    return False
                if seq_b.getanchorstatus()["anchorstatus"] != "ok":
                    return False
            return True

        self.wait_until(converged, timeout=timeout)

    def run_test(self):
        parent_a, parent_b, seq_prod, seq_follow, t5_node = self.nodes

        # Fund parent wallets and level the 11-block MTP window at a single
        # timestamp so base_mtp == tip_time at the start of Phase 1.
        self.mine_parent_blocks(parent_a, self.addr0, 101, step_seconds=1)
        self.wait_until(lambda: parent_b.getbestblockhash() == parent_a.getbestblockhash(), timeout=30)
        self.mine_parent_blocks(parent_b, self.addr1, 101, step_seconds=1)
        self.wait_until(lambda: parent_a.getbestblockhash() == parent_b.getbestblockhash(), timeout=30)
        flat_t0 = self.parent_clock + 10
        self.mine_parent_at_exact_times(parent_a, self.addr0, [flat_t0] * PARENT_WARMUP)
        self.wait_until(lambda: parent_b.getbestblockhash() == parent_a.getbestblockhash(), timeout=30)

        # =====================================================================
        # Phase 1: Rapid multi-block minimum-difficulty burst advancing parent
        # height (+16) without advancing MTP across CheckEscapingStallMtpGap.
        # =====================================================================
        self.log.info("Phase 1: difficulty-1 height burst vs CheckEscapingStallMtpGap boundary")
        b1 = self.produce_quorum_block(seq_prod)
        assert_equal(b1["height"], 1)
        assert_equal(b1["countersignatures"], COMMITTEE_SIZE)
        self.wait_seq_convergence(1, b1["hash"])

        anchor1_h = seq_prod.getblockheader(b1["hash"])["anchorheight"]
        anchor1_hash = seq_prod.getblockheader(b1["hash"])["anchorhash"]
        anchor1_hdr = parent_a.getblockheader(anchor1_hash)
        base_mtp = anchor1_hdr["mediantime"]
        tip_time = anchor1_hdr["time"]
        assert_equal(base_mtp, tip_time)

        # Burst 5 blocks at identical timestamp (MTP delta = 0 s, height +5 >= +3):
        # PosEscapingStallAllowed is true, CheckEscapingStallMtpGap is TOO_SOON.
        self.mine_parent_at_exact_times(parent_a, self.addr0, [tip_time] * 5)
        assert_equal(parent_a.getblockcount(), anchor1_h + 5)
        assert_equal(parent_a.getblockheader(parent_a.getbestblockhash())["mediantime"], base_mtp)
        with seq_prod.assert_debug_log(["bad-pos-escape-stall-too-soon"]):
            assert_raises_rpc_error(
                -32603, "ProcessNewBlock, block not accepted", self.produce_subquorum_block, seq_prod
            )
        assert_equal(seq_prod.getblockcount(), 1)

        # Burst 6 blocks at base_mtp + 599 -> 11-block window is [5 x T0, 6 x (T0+599)],
        # so MTP is exactly base_mtp + 599 (1 s short of the 600 s requirement).
        target_599 = base_mtp + MTP_GAP_SECONDS - 1
        self.mine_parent_at_exact_times(parent_a, self.addr0, [target_599] * 6)
        assert_equal(parent_a.getblockcount(), anchor1_h + 11)
        burst_599_mtp = parent_a.getblockheader(parent_a.getbestblockhash())["mediantime"]
        assert_equal(burst_599_mtp - base_mtp, MTP_GAP_SECONDS - 1)
        with seq_prod.assert_debug_log(["bad-pos-escape-stall-too-soon"]):
            assert_raises_rpc_error(
                -32603, "ProcessNewBlock, block not accepted", self.produce_subquorum_block, seq_prod
            )
        assert_equal(seq_prod.getblockcount(), 1)

        # Mine 5 blocks at base_mtp + 600 -> 11-block window is [6 x (T0+599), 5 x (T0+600)],
        # so the 11-block median is STILL base_mtp + 599 and sub-quorum is still refused.
        target_600 = base_mtp + MTP_GAP_SECONDS
        self.mine_parent_at_exact_times(parent_a, self.addr0, [target_600] * 5)
        assert_equal(
            parent_a.getblockheader(parent_a.getbestblockhash())["mediantime"] - base_mtp,
            MTP_GAP_SECONDS - 1,
        )
        with seq_prod.assert_debug_log(["bad-pos-escape-stall-too-soon"]):
            assert_raises_rpc_error(
                -32603, "ProcessNewBlock, block not accepted", self.produce_subquorum_block, seq_prod
            )
        assert_equal(seq_prod.getblockcount(), 1)

        # The 6th block at base_mtp + 600 flips the 11-block median to the exact
        # +600 s boundary; sub-quorum escaping-stall block is now accepted.
        self.mine_parent_at_exact_times(parent_a, self.addr0, [target_600])
        exact_600_mtp = parent_a.getblockheader(parent_a.getbestblockhash())["mediantime"]
        assert_equal(exact_600_mtp - base_mtp, MTP_GAP_SECONDS)

        b2 = self.produce_subquorum_block(seq_prod)
        assert_equal(b2["height"], 2)
        assert_equal(b2["countersignatures"], 1)
        self.wait_seq_convergence(2, b2["hash"])

        # Restore full committee quorum at height 3.
        b3 = self.produce_quorum_block(seq_prod)
        assert_equal(b3["height"], 3)
        assert_equal(b3["countersignatures"], COMMITTEE_SIZE)
        self.wait_seq_convergence(3, b3["hash"])
        self.wait_until(lambda: parent_b.getbestblockhash() == parent_a.getbestblockhash(), timeout=30)
        self.parent_clock = parent_a.getblockheader(parent_a.getbestblockhash())["time"]

        # =====================================================================
        # Phase 2: Equal-height competing parent-chain branches (6 blocks each),
        # uncontested fork-point back-off, and tip switch onto the winning rival.
        # =====================================================================
        self.log.info("Phase 2: equal-height 6-block competing parent branches and tip switch")
        self.disconnect_nodes(0, 1)
        fork_h = parent_a.getblockcount()
        fork_hash = parent_a.getbestblockhash()

        # Ensure Sequentia has a block anchored cleanly at fork_h before the split.
        b_pre_fork = self.produce_quorum_block(seq_prod)
        assert_equal(seq_prod.getblockheader(b_pre_fork["hash"])["anchorheight"], fork_h)
        self.wait_seq_convergence(4, b_pre_fork["hash"])

        # Mine 6 blocks on parent_a and 6 different blocks on parent_b, then
        # submit parent_b's 6 blocks to parent_a so parent_a holds two equal-height
        # branches of length 6.
        self.mine_parent_blocks(parent_a, self.addr0, 6, step_seconds=10)
        self.mine_parent_blocks(parent_b, self.addr1, 6, step_seconds=11)
        assert_equal(parent_a.getblockcount(), fork_h + 6)
        assert_equal(parent_b.getblockcount(), fork_h + 6)
        branch_a_tip = parent_a.getbestblockhash()
        branch_b_equal_tip = parent_b.getbestblockhash()
        assert branch_a_tip != branch_b_equal_tip

        self.submit_branch(parent_b, parent_a, fork_h + 1, fork_h + 6)
        rival_tips = [t for t in parent_a.getchaintips() if t["hash"] == branch_b_equal_tip]
        assert_equal(len(rival_tips), 1)
        assert_equal(rival_tips[0]["height"], fork_h + 6)
        assert_equal(rival_tips[0]["branchlen"], 6)
        assert_equal(parent_a.getbestblockhash(), branch_a_tip)

        # With -anchoravoidcontested=1, a new Sequentia block backs off to the
        # uncontested fork point fork_h rather than anchoring onto contested branch A.
        b_backed_off = self.produce_quorum_block(seq_prod)
        assert_equal(b_backed_off["height"], 5)
        assert_equal(seq_prod.getblockheader(b_backed_off["hash"])["anchorheight"], fork_h)
        assert_equal(seq_prod.getblockheader(b_backed_off["hash"])["anchorhash"], fork_hash)
        self.wait_seq_convergence(5, b_backed_off["hash"])

        # Extend branch A by 3 blocks so branch B falls outside -anchorcontestwindow=2,
        # allowing Sequentia height 6 to anchor onto branch A; then branch B catches up
        # to equal height and mines +1 block to overtake branch A (9-block tip switch).
        self.mine_parent_blocks(parent_a, self.addr0, 3, step_seconds=10)
        assert_equal(parent_a.getblockcount(), fork_h + 9)
        b_on_a = self.produce_quorum_block(seq_prod)
        assert_equal(b_on_a["height"], 6)
        assert_greater_than_or_equal(seq_prod.getblockheader(b_on_a["hash"])["anchorheight"], fork_h + 1)
        self.wait_seq_convergence(6, b_on_a["hash"])

        self.mine_parent_blocks(parent_b, self.addr1, 4, step_seconds=10)
        assert_equal(parent_b.getblockcount(), fork_h + 10)
        self.submit_branch(parent_b, parent_a, fork_h + 7, fork_h + 10)
        assert_equal(parent_a.getbestblockhash(), parent_b.getbestblockhash())

        # Both Sequentia nodes must roll back block 6 (anchored on orphaned branch A)
        # back to block 5 (anchored on common fork_h), then cleanly build on branch B.
        self.wait_seq_convergence(5, b_backed_off["hash"])
        b_on_b = self.produce_quorum_block(seq_prod)
        assert_equal(b_on_b["height"], 6)
        assert b_on_b["hash"] != b_on_a["hash"]
        assert_equal(seq_prod.getblockheader(b_on_b["hash"])["anchorheight"], fork_h + 10)
        self.wait_seq_convergence(6, b_on_b["hash"])

        # Re-sync parent_a and parent_b before Phase 3.
        self.connect_nodes(0, 1)
        self.wait_until(lambda: parent_a.getbestblockhash() == parent_b.getbestblockhash(), timeout=30)

        # =====================================================================
        # Phase 3a: 8-block parent reorg mid-certification + buried SEQCKPT
        # checkpoint retreat and re-finalization on the winning branch.
        # =====================================================================
        self.log.info("Phase 3a: 8-block parent reorg with buried SEQCKPT retreat and recovery")
        self.disconnect_nodes(0, 1)
        fork8_h = parent_a.getblockcount()
        fork8_seq_tip = seq_prod.getbestblockhash()
        fork8_seq_h = seq_prod.getblockcount()

        # Advance parent_a by 5 blocks, produce 3 certified Sequentia blocks,
        # commit SEQCKPT on parent_a, and mine 3 more blocks (total 8 blocks on
        # parent_a above fork8_h) so the checkpoint is buried CHECKPOINT_DEPTH=3 deep.
        self.mine_parent_blocks(parent_a, self.addr0, 5, step_seconds=10)
        orphaned_seq_blocks_8 = []
        for _ in range(3):
            orphaned_seq_blocks_8.append(self.produce_quorum_block(seq_prod)["hash"])
        assert_equal(seq_prod.getblockcount(), fork8_seq_h + 3)
        self.wait_seq_convergence(fork8_seq_h + 3, orphaned_seq_blocks_8[-1])

        ckpt8, _ = self.commit_seq_checkpoint(parent_a, seq_prod)
        self.mine_parent_blocks(parent_a, self.addr0, CHECKPOINT_DEPTH, step_seconds=10)
        assert_equal(parent_a.getblockcount(), fork8_h + 8)

        self.wait_until(
            lambda: seq_prod.getcheckpointinfo()["finalized_height"] == ckpt8["height"]
            and seq_follow.getcheckpointinfo()["finalized_height"] == ckpt8["height"],
            timeout=30,
        )

        # parent_b mines a 9-block branch from fork8_h (without ckpt8's tx) and
        # hands it to parent_a, causing an 8-block parent-chain reorg.
        self.mine_parent_blocks(parent_b, self.addr1, 9, step_seconds=10)
        self.submit_branch(parent_b, parent_a, fork8_h + 1, fork8_h + 9)
        assert_equal(parent_a.getbestblockhash(), parent_b.getbestblockhash())

        # Both Sequentia nodes must roll back to fork8_seq_h and drop the orphaned
        # checkpoint floor back to -1.
        self.wait_seq_convergence(fork8_seq_h, fork8_seq_tip)
        self.wait_until(
            lambda: seq_prod.getcheckpointinfo()["finalized_height"] == -1
            and seq_follow.getcheckpointinfo()["finalized_height"] == -1,
            timeout=30,
        )

        # Rebuild 4 quorum-certified blocks on the winning 9-block parent branch
        # and bury a fresh checkpoint so finalized_height advances cleanly.
        for _ in range(4):
            self.produce_quorum_block(seq_prod)
        rebuilt8_tip = seq_prod.getbestblockhash()
        self.wait_seq_convergence(fork8_seq_h + 4, rebuilt8_tip)

        ckpt8_new, _ = self.commit_seq_checkpoint(parent_a, seq_prod)
        self.mine_parent_blocks(parent_a, self.addr0, CHECKPOINT_DEPTH, step_seconds=10)
        self.submit_branch(parent_a, parent_b, fork8_h + 10, parent_a.getblockcount())
        assert_equal(parent_a.getbestblockhash(), parent_b.getbestblockhash())
        self.wait_until(
            lambda: seq_prod.getcheckpointinfo()["finalized_height"] == ckpt8_new["height"]
            and seq_follow.getcheckpointinfo()["finalized_height"] == ckpt8_new["height"],
            timeout=30,
        )

        # =====================================================================
        # Phase 3b: 20-block deep parent-chain reorg storm across multi-step
        # PoS certification and buried checkpoints, including reorg-of-reorg.
        # =====================================================================
        self.log.info("Phase 3b: 20-block deep parent reorg storm + reorg-of-reorg recovery")
        fork20_h = parent_a.getblockcount()
        fork20_seq_h = seq_prod.getblockcount()
        fork20_seq_tip = seq_prod.getbestblockhash()

        # Grow a 20-block parent branch on parent_a in four stages, anchoring
        # certified Sequentia blocks across the whole 20-block span and burying
        # a new checkpoint inside the span.
        branch20_seq = []
        self.mine_parent_blocks(parent_a, self.addr0, 5, step_seconds=10)
        for _ in range(2):
            branch20_seq.append(self.produce_quorum_block(seq_prod)["hash"])

        self.mine_parent_blocks(parent_a, self.addr0, 5, step_seconds=10)
        for _ in range(2):
            branch20_seq.append(self.produce_quorum_block(seq_prod)["hash"])

        ckpt20, _ = self.commit_seq_checkpoint(parent_a, seq_prod)
        self.mine_parent_blocks(parent_a, self.addr0, 5, step_seconds=10)
        branch20_seq.append(self.produce_quorum_block(seq_prod)["hash"])

        self.mine_parent_blocks(parent_a, self.addr0, 5, step_seconds=10)
        branch20_seq.append(self.produce_quorum_block(seq_prod)["hash"])

        assert_equal(parent_a.getblockcount(), fork20_h + 20)
        branch20_parent_tip = parent_a.getbestblockhash()
        self.wait_seq_convergence(fork20_seq_h + 6, branch20_seq[-1])
        self.wait_until(
            lambda: seq_prod.getcheckpointinfo()["finalized_height"] == ckpt20["height"]
            and seq_follow.getcheckpointinfo()["finalized_height"] == ckpt20["height"],
            timeout=30,
        )

        # parent_b mines 21 blocks from fork20_h -> 20-block deep parent reorg!
        self.mine_parent_blocks(parent_b, self.addr1, 21, step_seconds=10)
        assert_equal(parent_b.getblockcount(), fork20_h + 21)
        branch21_parent_tip = parent_b.getbestblockhash()
        self.submit_branch(parent_b, parent_a, fork20_h + 1, fork20_h + 21)
        assert_equal(parent_a.getbestblockhash(), branch21_parent_tip)

        # Sequentia rolls back all 6 blocks anchored across the 20 orphaned
        # parent blocks, and checkpoint finality retreats to ckpt8_new (on the
        # common trunk at fork20_h).
        self.wait_seq_convergence(fork20_seq_h, fork20_seq_tip)
        self.wait_until(
            lambda: seq_prod.getcheckpointinfo()["finalized_height"] == ckpt8_new["height"]
            and seq_follow.getcheckpointinfo()["finalized_height"] == ckpt8_new["height"],
            timeout=30,
        )

        # Reorg-of-reorg: parent_a extends the original 20-block branch by +2
        # (to fork20_h + 22, overtaking branch21_parent_tip); both Sequentia
        # nodes reconsider and restore the original 6 certified blocks and
        # re-finalize ckpt20!
        parent_a.invalidateblock(parent_b.getblockhash(fork20_h + 1))
        assert_equal(parent_a.getbestblockhash(), branch20_parent_tip)
        self.mine_parent_blocks(parent_a, self.addr0, 2, step_seconds=10)
        parent_a.reconsiderblock(parent_b.getblockhash(fork20_h + 1))
        assert_equal(parent_a.getblockcount(), fork20_h + 22)
        self.wait_seq_convergence(fork20_seq_h + 6, branch20_seq[-1])
        self.wait_until(
            lambda: seq_prod.getcheckpointinfo()["finalized_height"] == ckpt20["height"]
            and seq_follow.getcheckpointinfo()["finalized_height"] == ckpt20["height"],
            timeout=30,
        )
        for node in (seq_prod, seq_follow):
            rec_set = set(node.getanchorstatus()["recoveryset"])
            # The restored 20-block branch left recoveryset upon reconnecting,
            # while the permanently orphaned Phase 2 and Phase 3a roots remain tracked.
            assert branch20_seq[0] not in rec_set
            assert b_on_a["hash"] in rec_set
            assert orphaned_seq_blocks_8[0] in rec_set

        # Permanent 22-block parent reorg: parent_b mines to fork20_h + 23 and
        # wins permanently; Sequentia rolls back cleanly and builds fresh blocks.
        self.mine_parent_blocks(parent_b, self.addr1, 2, step_seconds=10)
        assert_equal(parent_b.getblockcount(), fork20_h + 23)
        self.submit_branch(parent_b, parent_a, fork20_h + 22, fork20_h + 23)
        assert_equal(parent_a.getbestblockhash(), parent_b.getbestblockhash())

        self.wait_seq_convergence(fork20_seq_h, fork20_seq_tip)
        for _ in range(3):
            self.produce_quorum_block(seq_prod)
        final_seq_tip = seq_prod.getbestblockhash()
        assert final_seq_tip not in branch20_seq
        self.wait_seq_convergence(fork20_seq_h + 3, final_seq_tip)

        # =====================================================================
        # Phase 4: Opt-in BIP 95 -parentchain=testnet5 daemon checks.
        # =====================================================================
        self.log.info("Phase 4: opt-in -parentchain=testnet5 startup and placeholder guard")
        t5_common = [
            f"-port={p2p_port(4)}",
            f"-rpcport={rpc_port(4)}",
            "-validatepegin=0",
            "-signblockscript=51",
            "-anyonecanspendaremine=1",
            "-con_blocksubsidy=5000000000",
            "-parentchain=testnet5",
            "-con_bitcoin_anchor=1",
            "-validateanchor=1",
            "-anchorminconf=1",
            "-mainchainrpchost=127.0.0.1",
            f"-mainchainrpcport={rpc_port(0)}",
            f"-mainchainrpcuser={self.parent_rpc_u}",
            f"-mainchainrpcpassword={self.parent_rpc_p}",
        ]

        # With -con_has_parent_chain=1 (default) and no -parentgenesisblockhash,
        # startup is refused by the testnet5 genesis placeholder guard.
        t5_node.assert_start_raises_init_error(
            extra_args=t5_common + ["-con_has_parent_chain=1"],
            expected_msg="-parentchain=testnet5 has no finalized parent genesis hash pinned yet",
            match=ErrorMatch.PARTIAL_REGEX,
        )

        # With -con_has_parent_chain=0 (pure header anchoring, matching Sequentia PoS),
        # the node starts cleanly with -parentchain=testnet5 and produces anchored blocks.
        # At parent height fork20_h + 23, the rival fork at fork20_h + 22 is still within
        # -anchorcontestwindow=2, so the first block backs off to fork20_h; advancing
        # parent_a 2 more blocks moves the rival outside the window and advances to tip.
        self.start_node(4, extra_args=t5_common + ["-con_has_parent_chain=0"])
        t5_node.createwallet(wallet_name="wt5", descriptors=True)
        t5_addr = t5_node.getnewaddress()
        self.generatetoaddress(t5_node, 1, t5_addr, sync_fun=self.no_op)
        assert_equal(t5_node.getblockcount(), 1)
        assert_equal(t5_node.getanchorstatus()["anchorstatus"], "ok")
        assert_equal(
            t5_node.getblockheader(t5_node.getbestblockhash())["anchorheight"],
            fork20_h,
        )
        self.mine_parent_blocks(parent_a, self.addr0, 2, step_seconds=10)
        self.generatetoaddress(t5_node, 1, t5_addr, sync_fun=self.no_op)
        assert_equal(t5_node.getblockcount(), 2)
        assert_equal(t5_node.getanchorstatus()["anchorstatus"], "ok")
        assert_equal(
            t5_node.getblockheader(t5_node.getbestblockhash())["anchorheight"],
            parent_a.getblockcount(),
        )
        self.stop_node(4)


if __name__ == "__main__":
    PosParentReorgStormChaosTest().main()
