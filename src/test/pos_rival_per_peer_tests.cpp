// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <boost/test/unit_test.hpp>

#include <anchor.h>
#include <blockencodings.h>
#include <chainparams.h>
#include <compat.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <net.h>
#include <net_processing.h>
#include <netaddress.h>
#include <netmessagemaker.h>
#include <node/miner.h>
#include <pos.h>
#include <pos_cert_service.h>
#include <pow.h>
#include <protocol.h>
#include <script/script.h>
#include <streams.h>
#include <test/util/script.h>
#include <test/util/setup_common.h>
#include <util/time.h>
#include <validation.h>
#include <validationinterface.h>
#include <version.h>

#include <atomic>
#include <chrono>
#include <memory>
#include <string>
#include <vector>

using node::BlockAssembler;

namespace {

struct InvalidCheckCounter final : public CValidationInterface {
    int invalid_count{0};
    uint256 last_invalid;

    void BlockChecked(const CBlock& block, const BlockValidationState& state) override
    {
        if (state.IsInvalid()) {
            ++invalid_count;
            last_invalid = block.GetHash();
        }
    }
};

struct PosRivalPerPeerSetup : public RegTestingSetup {
    int m_saved_committee_size;
    bool m_saved_public_committee;
    int m_saved_steps_per_poll;
    int m_nonce_tag{0};
    uint32_t m_time_cursor{0};

    PosRivalPerPeerSetup()
        : m_saved_committee_size(g_pos_committee_size),
          m_saved_public_committee(g_pos_public_committee),
          m_saved_steps_per_poll(g_pos_reconcile_steps_per_poll)
    {
        g_pos_committee_size = 1;
        g_pos_public_committee = false;
        g_pos_reconcile_steps_per_poll = 0;
        m_time_cursor = Params().GenesisBlock().nTime;
        PosResetRivalVerifierForTesting();
    }

    ~PosRivalPerPeerSetup()
    {
        PosResetRivalVerifierForTesting();
        g_pos_committee_size = m_saved_committee_size;
        g_pos_public_committee = m_saved_public_committee;
        g_pos_reconcile_steps_per_poll = m_saved_steps_per_poll;
    }

    std::shared_ptr<const CBlock> MakeBlock(const uint256& prev_hash, bool valid)
    {
        ChainstateManager& chainman = *Assert(m_node.chainman);
        auto ptemplate = BlockAssembler(chainman.ActiveChainstate(), *m_node.mempool, Params())
                             .CreateNewBlock(CScript{} << (++m_nonce_tag) << OP_TRUE);
        auto pblock = std::make_shared<CBlock>(ptemplate->block);
        pblock->hashPrevBlock = prev_hash;
        pblock->nTime = ++m_time_cursor;

        const CBlockIndex* prev_index = WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(prev_hash));
        BOOST_REQUIRE(prev_index != nullptr);

        CMutableTransaction cb(*pblock->vtx[0]);
        cb.vout.resize(2);
        cb.witness.vtxoutwit.resize(2);
        cb.vout[1].scriptPubKey = P2WSH_OP_TRUE;
        cb.vout[1].nValue = cb.vout[0].nValue;
        cb.vout[0].nValue = 0;
        cb.witness.vtxinwit.resize(1);
        cb.witness.vtxinwit[0].scriptWitness.SetNull();
        cb.vin[0].scriptSig = CScript{} << (prev_index->nHeight + 1) << (++m_nonce_tag) << OP_0;
        pblock->vtx[0] = MakeTransactionRef(std::move(cb));

        if (!valid) {
            // Premature spend of the same block's coinbase: passes AcceptBlock
            // (header + stateless/contextual block checks) and fails ConnectBlock.
            CMutableTransaction premature;
            premature.vin.emplace_back(COutPoint(pblock->vtx[0]->GetHash(), 1), CScript(), 0);
            premature.vout.push_back(pblock->vtx[0]->vout[1]);
            pblock->vtx.push_back(MakeTransactionRef(std::move(premature)));
        }

        GenerateCoinbaseCommitment(*pblock, prev_index, Params().GetConsensus());
        pblock->hashMerkleRoot = BlockMerkleRoot(*pblock);
        while (!CheckProofOfWork(pblock->GetHash(), pblock->nBits, Params().GetConsensus())) {
            ++pblock->nNonce;
        }

        BlockValidationState header_state;
        BOOST_REQUIRE(chainman.ProcessNewBlockHeaders({pblock->GetBlockHeader()}, header_state, Params()));
        return pblock;
    }

    uint256 ConnectActiveChain(int blocks)
    {
        ChainstateManager& chainman = *Assert(m_node.chainman);
        uint256 tip = WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip()->GetBlockHash());
        for (int i = 0; i < blocks; ++i) {
            auto blk = MakeBlock(tip, /*valid=*/true);
            BOOST_REQUIRE(chainman.ProcessNewBlock(Params(), blk, /*force_processing=*/true, nullptr));
            tip = blk->GetHash();
            BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip()->GetBlockHash()), tip);
        }
        return tip;
    }

    CBlockIndex* StoreFromPeer(int64_t peer_id, const std::shared_ptr<const CBlock>& blk, bool expect_stored = true)
    {
        ChainstateManager& chainman = *Assert(m_node.chainman);
        PosP2PBlockSenderScope sender(peer_id);
        LOCK(::cs_main);
        BlockValidationState state;
        CBlockIndex* pindex = nullptr;
        bool new_block = false;
        const bool accepted =
            chainman.ActiveChainstate().AcceptBlock(blk, state, &pindex, /*fRequested=*/true, nullptr, &new_block);
        BOOST_REQUIRE(pindex != nullptr);
        if (expect_stored) {
            BOOST_REQUIRE(accepted);
            BOOST_REQUIRE(pindex->nStatus & BLOCK_HAVE_DATA);
        } else {
            BOOST_CHECK(!accepted);
            BOOST_CHECK_EQUAL(state.GetResult(), BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE);
            BOOST_CHECK_EQUAL(state.GetRejectReason(), "pos-rival-cap-full");
            BOOST_CHECK(!new_block);
            BOOST_CHECK_EQUAL(pindex->nStatus & BLOCK_FAILED_MASK, 0U);
            BOOST_CHECK_EQUAL(pindex->nStatus & BLOCK_HAVE_DATA, 0U);
        }
        if (pindex->nStatus & BLOCK_HAVE_DATA) {
            pindex->m_pos_countersigs = 1;
            if (peer_id >= 0) {
                chainman.PosNotePeerBlockDelivered(peer_id, pindex, /*was_requested=*/false);
            }
        }
        return pindex;
    }

    void HandshakePeer(PeerManager& peerman, CNode& peer)
    {
        peerman.InitializeNode(&peer);
        const ServiceFlags services{NODE_NETWORK | NODE_WITNESS};
        const int64_t now{GetTime()};
        in_addr local_raw{};
        local_raw.s_addr = htonl(0x7f000001);
        const CService peer_us{CNetAddr{local_raw}, 8333};
        const CNetMsgMaker msg_maker{PROTOCOL_VERSION};
        const auto msg_version =
            msg_maker.Make(NetMsgType::VERSION, PROTOCOL_VERSION, static_cast<uint64_t>(services), now, static_cast<uint64_t>(services), peer_us);
        CDataStream version_stream{msg_version.data, SER_NETWORK, PROTOCOL_VERSION};
        std::atomic<bool> interrupt{false};
        peerman.ProcessMessage(peer, NetMsgType::VERSION, version_stream, std::chrono::microseconds{0}, interrupt);

        const auto msg_verack = msg_maker.Make(NetMsgType::VERACK);
        CDataStream verack_stream{msg_verack.data, SER_NETWORK, PROTOCOL_VERSION};
        peerman.ProcessMessage(peer, NetMsgType::VERACK, verack_stream, std::chrono::microseconds{0}, interrupt);
        BOOST_REQUIRE(peer.fSuccessfullyConnected);
        BOOST_REQUIRE(!peer.fDisconnect);
    }

    void DeliverBlockFromPeer(PeerManager& peerman, CNode& peer, const std::shared_ptr<const CBlock>& blk, bool request_first = false)
    {
        if (request_first) {
            ChainstateManager& chainman = *Assert(m_node.chainman);
            const CBlockIndex* idx = WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(blk->GetHash()));
            BOOST_REQUIRE(idx != nullptr);
            (void)peerman.FetchBlock(peer.GetId(), *idx);
        }
        CDataStream stream{SER_NETWORK, PROTOCOL_VERSION};
        stream << *blk;
        std::atomic<bool> interrupt{false};
        peerman.ProcessMessage(peer, NetMsgType::BLOCK, stream, std::chrono::microseconds{0}, interrupt);
    }

    void EnableCompactBlocks(PeerManager& peerman, CNode& peer)
    {
        const CNetMsgMaker msg_maker{PROTOCOL_VERSION};
        const auto msg_sendcmpct = msg_maker.Make(NetMsgType::SENDCMPCT, /*fAnnounceUsingCMPCTBLOCK=*/true, uint64_t{2});
        CDataStream sendcmpct_stream{msg_sendcmpct.data, SER_NETWORK, PROTOCOL_VERSION};
        std::atomic<bool> interrupt{false};
        peerman.ProcessMessage(peer, NetMsgType::SENDCMPCT, sendcmpct_stream, std::chrono::microseconds{0}, interrupt);
    }

    void DeliverCmpctBlockFromPeer(PeerManager& peerman, CNode& peer, const std::shared_ptr<const CBlock>& blk)
    {
        const CBlockHeaderAndShortTxIDs cmpct{*blk, /*fUseWTXID=*/true};
        CDataStream stream{SER_NETWORK, PROTOCOL_VERSION};
        stream << cmpct;
        std::atomic<bool> interrupt{false};
        peerman.ProcessMessage(peer, NetMsgType::CMPCTBLOCK, stream, std::chrono::microseconds{0}, interrupt);
    }

    void DeliverBlockTxnFromPeer(PeerManager& peerman, CNode& peer, const uint256& hash, const CTransactionRef& tx)
    {
        BlockTransactions txn;
        txn.blockhash = hash;
        txn.txn = {tx};
        CDataStream stream{SER_NETWORK, PROTOCOL_VERSION};
        stream << txn;
        std::atomic<bool> interrupt{false};
        peerman.ProcessMessage(peer, NetMsgType::BLOCKTXN, stream, std::chrono::microseconds{0}, interrupt);
    }

    std::vector<CBlockIndex*> BuildAndStoreBranch(int64_t peer_id, const uint256& fork_hash, int len, bool valid_blocks, bool expect_stored = true)
    {
        std::vector<CBlockIndex*> indices;
        uint256 prev = fork_hash;
        for (int i = 0; i < len; ++i) {
            auto blk = MakeBlock(prev, valid_blocks);
            indices.push_back(StoreFromPeer(peer_id, blk, expect_stored));
            prev = blk->GetHash();
        }
        return indices;
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(pos_rival_per_peer_tests, PosRivalPerPeerSetup)

BOOST_AUTO_TEST_CASE(flood_from_one_peer_walks_only_current_tip_and_drops_its_branches)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    const uint256 fork_hash = ConnectActiveChain(1);   // height 1
    const uint256 final_hash = ConnectActiveChain(1);  // height 2 (finalized point)

    // Attacker peer 1 stores 10 distinct 3-block invalid rival branches (reaching height 4).
    std::vector<std::vector<CBlockIndex*>> bad_branches;
    for (int i = 0; i < 10; ++i) {
        bad_branches.push_back(BuildAndStoreBranch(/*peer_id=*/1, fork_hash, /*len=*/3, /*valid_blocks=*/false));
    }
    // Honest peer 2 stores 1 valid 3-block rival branch (reaching height 4).
    const std::vector<CBlockIndex*> honest_branch =
        BuildAndStoreBranch(/*peer_id=*/2, fork_hash, /*len=*/3, /*valid_blocks=*/true);

    InvalidCheckCounter counter;
    RegisterValidationInterface(&counter);
    const PosRivalVerdict verdict =
        PosVerifyRivalBranches(chainman, /*final_height=*/2, final_hash, /*required_height=*/4, /*budget_ms=*/1000);
    SyncWithValidationInterfaceQueue();
    UnregisterValidationInterface(&counter);

    // Single pass walked only peer 1's current announced tip (1 failure), dropped
    // all 10 branches stored from peer 1, and validated peer 2's branch.
    BOOST_REQUIRE(verdict.certified != nullptr);
    BOOST_CHECK_EQUAL(verdict.certified->GetBlockHash(), honest_branch.back()->GetBlockHash());
    BOOST_CHECK_EQUAL(counter.invalid_count, 1);
    BOOST_CHECK_EQUAL(counter.last_invalid, bad_branches.back().front()->GetBlockHash());

    {
        LOCK(::cs_main);
        for (const auto& branch : bad_branches) {
            for (const CBlockIndex* q : branch) {
                BOOST_CHECK_EQUAL(q->nStatus & BLOCK_HAVE_DATA, 0U);
            }
        }
        for (const CBlockIndex* h : honest_branch) {
            BOOST_CHECK((h->nStatus & BLOCK_HAVE_DATA) != 0);
        }
    }
}

BOOST_AUTO_TEST_CASE(shared_honest_prefix_preserved_when_attacker_extension_fails)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    const uint256 fork_hash = ConnectActiveChain(1);   // height 1
    const uint256 final_hash = ConnectActiveChain(1);  // height 2

    // Attacker peer 1 (lower NodeId -> walked before peer 2) stores 4 extra bad
    // branches plus a shared valid 2-block prefix B1 -> B2 extended with bad F3.
    std::vector<std::vector<CBlockIndex*>> extra_bad;
    for (int i = 0; i < 4; ++i) {
        extra_bad.push_back(BuildAndStoreBranch(/*peer_id=*/1, fork_hash, /*len=*/3, /*valid_blocks=*/false));
    }
    const auto b1_blk = MakeBlock(fork_hash, /*valid=*/true);
    const auto b2_blk = MakeBlock(b1_blk->GetHash(), /*valid=*/true);
    const auto f3_blk = MakeBlock(b2_blk->GetHash(), /*valid=*/false);
    CBlockIndex* const b1 = StoreFromPeer(/*peer_id=*/1, b1_blk);
    CBlockIndex* const b2 = StoreFromPeer(/*peer_id=*/1, b2_blk);
    CBlockIndex* const f3 = StoreFromPeer(/*peer_id=*/1, f3_blk);

    // Honest peer 2 announces B1 -> B2 -> H3 -> H4 and only delivers H3 -> H4
    // (B1 -> B2 already have data on disk from peer 1, as in headers-first sync).
    const auto h3_blk = MakeBlock(b2_blk->GetHash(), /*valid=*/true);
    const auto h4_blk = MakeBlock(h3_blk->GetHash(), /*valid=*/true);
    CBlockIndex* const h3 = StoreFromPeer(/*peer_id=*/2, h3_blk);
    CBlockIndex* const h4 = StoreFromPeer(/*peer_id=*/2, h4_blk);
    WITH_LOCK(::cs_main, chainman.PosNotePeerAnnouncement(/*peer_id=*/2, h4, /*from_requested_block=*/false));

    InvalidCheckCounter counter;
    RegisterValidationInterface(&counter);
    const PosRivalVerdict verdict =
        PosVerifyRivalBranches(chainman, /*final_height=*/2, final_hash, /*required_height=*/4, /*budget_ms=*/1000);
    SyncWithValidationInterfaceQueue();
    UnregisterValidationInterface(&counter);

    // Peer 1 failed on F3 (1 failure total), F3 + extra_bad dropped, B1 -> B2
    // stayed intact, and peer 2's branch validated at H3 (height 4) in the SAME pass.
    BOOST_CHECK_EQUAL(counter.invalid_count, 1);
    BOOST_CHECK_EQUAL(counter.last_invalid, f3->GetBlockHash());
    BOOST_REQUIRE(verdict.certified != nullptr);
    BOOST_CHECK_EQUAL(verdict.certified->GetBlockHash(), h3->GetBlockHash());

    {
        LOCK(::cs_main);
        BOOST_CHECK((b1->nStatus & BLOCK_HAVE_DATA) != 0);
        BOOST_CHECK((b2->nStatus & BLOCK_HAVE_DATA) != 0);
        BOOST_CHECK((h3->nStatus & BLOCK_HAVE_DATA) != 0);
        BOOST_CHECK((h4->nStatus & BLOCK_HAVE_DATA) != 0);
        BOOST_CHECK_EQUAL(f3->nStatus & BLOCK_HAVE_DATA, 0U);
        for (const auto& branch : extra_bad) {
            for (const CBlockIndex* q : branch) {
                BOOST_CHECK_EQUAL(q->nStatus & BLOCK_HAVE_DATA, 0U);
            }
        }
    }
}

BOOST_AUTO_TEST_CASE(disconnect_cleans_tracking_without_leaking_to_local_slot)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    const uint256 fork_hash = ConnectActiveChain(1);
    const uint256 final_hash = ConnectActiveChain(1);

    for (int i = 0; i < 5; ++i) {
        BuildAndStoreBranch(/*peer_id=*/7, fork_hash, /*len=*/3, /*valid_blocks=*/false);
    }
    {
        LOCK(::cs_main);
        BOOST_CHECK_EQUAL(chainman.PosTrackedRivalBlocksForTesting(), 15U);
        BOOST_CHECK(chainman.PosTrackedPeerCountForTesting() > 0);
        chainman.PosForgetPeer(/*peer_id=*/7);
        BOOST_CHECK_EQUAL(chainman.PosTrackedRivalBlocksForTesting(), 0U);
        BOOST_CHECK_EQUAL(chainman.PosTrackedPeerCountForTesting(), 0U);
        BOOST_CHECK(chainman.PosGetLocalRivalTip() == nullptr);
    }

    InvalidCheckCounter counter;
    RegisterValidationInterface(&counter);
    const PosRivalVerdict pass1 =
        PosVerifyRivalBranches(chainman, /*final_height=*/2, final_hash, /*required_height=*/4, /*budget_ms=*/1000);
    BOOST_CHECK(pass1.certified == nullptr);
    BOOST_CHECK_EQUAL(counter.invalid_count, 0);

    // Next pass starts fresh from newly connected peer 8's announced tip.
    PosResetRivalVerifierForTesting();
    const std::vector<CBlockIndex*> honest =
        BuildAndStoreBranch(/*peer_id=*/8, fork_hash, /*len=*/3, /*valid_blocks=*/true);
    const PosRivalVerdict pass2 =
        PosVerifyRivalBranches(chainman, /*final_height=*/2, final_hash, /*required_height=*/4, /*budget_ms=*/1000);
    UnregisterValidationInterface(&counter);

    BOOST_REQUIRE(pass2.certified != nullptr);
    BOOST_CHECK_EQUAL(pass2.certified->GetBlockHash(), honest.back()->GetBlockHash());
    BOOST_CHECK_EQUAL(counter.invalid_count, 0);
}

BOOST_AUTO_TEST_CASE(block_mutated_with_disconnected_supplier_does_not_blame_announcer)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    const uint256 fork_hash = ConnectActiveChain(1);
    const uint256 final_hash = ConnectActiveChain(1);

    // Attacker peer 1 stores a mutated body T1 (bad merkle root -> BLOCK_MUTATED
    // in ConnectBlock) extended by T2 -> T3, then disconnects.
    const auto t1_valid = MakeBlock(fork_hash, /*valid=*/true);
    CBlock t1_mut(*t1_valid);
    CMutableTransaction cb(*t1_mut.vtx[0]);
    cb.nVersion ^= 1;
    t1_mut.vtx[0] = MakeTransactionRef(std::move(cb));
    BOOST_REQUIRE_EQUAL(t1_mut.GetHash(), t1_valid->GetHash());

    CBlockIndex* const t1 = StoreFromPeer(/*peer_id=*/1, t1_valid);
    {
        LOCK(::cs_main);
        const FlatFilePos pos =
            chainman.m_blockman.SaveBlockToDisk(t1_mut, t1->nHeight, chainman.ActiveChain(), Params(), nullptr);
        BOOST_REQUIRE(!pos.IsNull());
        t1->nFile = pos.nFile;
        t1->nDataPos = pos.nPos;
    }
    CBlockIndex* const t2 = StoreFromPeer(/*peer_id=*/1, MakeBlock(t1->GetBlockHash(), /*valid=*/true));
    CBlockIndex* const t3 = StoreFromPeer(/*peer_id=*/1, MakeBlock(t2->GetBlockHash(), /*valid=*/true));
    WITH_LOCK(::cs_main, chainman.PosForgetPeer(/*peer_id=*/1));
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.PosGetBlockBodySupplier(t1)),
                      ChainstateManager::PosRivalPeerTracker::DISCONNECTED_SOURCE);

    // Honest peer 2 holds another stored rival branch, then announces T3.
    const std::vector<CBlockIndex*> h_other =
        BuildAndStoreBranch(/*peer_id=*/2, fork_hash, /*len=*/3, /*valid_blocks=*/true);
    WITH_LOCK(::cs_main, chainman.PosNotePeerAnnouncement(/*peer_id=*/2, t3, /*from_requested_block=*/false));

    const PosRivalVerdict verdict =
        PosVerifyRivalBranches(chainman, /*final_height=*/2, final_hash, /*required_height=*/4, /*budget_ms=*/1000);
    BOOST_CHECK(verdict.certified == nullptr);

    // T1's mutated body is discarded, while honest peer 2 is not blamed and
    // keeps all of its other stored rival blocks.
    {
        LOCK(::cs_main);
        BOOST_CHECK_EQUAL(t1->nStatus & BLOCK_HAVE_DATA, 0U);
        for (const CBlockIndex* h : h_other) {
            BOOST_CHECK((h->nStatus & BLOCK_HAVE_DATA) != 0);
        }
    }
}

BOOST_AUTO_TEST_CASE(disconnect_mid_pass_prunes_queued_branch_next_step)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    const uint256 fork_hash = ConnectActiveChain(1);
    const uint256 final_hash = ConnectActiveChain(1);

    // Peer 1 (walked first) has valid B1 followed by invalid F2 -> F3.
    CBlockIndex* const b1 = StoreFromPeer(/*peer_id=*/1, MakeBlock(fork_hash, /*valid=*/true));
    CBlockIndex* const f2 = StoreFromPeer(/*peer_id=*/1, MakeBlock(b1->GetBlockHash(), /*valid=*/false));
    StoreFromPeer(/*peer_id=*/1, MakeBlock(f2->GetBlockHash(), /*valid=*/false));

    // Honest peer 2 (walked second) has a valid 3-block rival branch.
    const std::vector<CBlockIndex*> honest =
        BuildAndStoreBranch(/*peer_id=*/2, fork_hash, /*len=*/3, /*valid_blocks=*/true);

    // Step mid-pass: Scan (1) -> LowerBase (2) -> init view (3) -> ConnectNext B1 (4).
    g_pos_reconcile_steps_per_poll = 1;
    InvalidCheckCounter counter;
    RegisterValidationInterface(&counter);
    for (int i = 0; i < 4; ++i) {
        const PosRivalVerdict partial =
            PosVerifyRivalBranches(chainman, /*final_height=*/2, final_hash, /*required_height=*/4, /*budget_ms=*/1000);
        BOOST_CHECK(partial.certified == nullptr);
    }
    SyncWithValidationInterfaceQueue();
    BOOST_CHECK_EQUAL(counter.invalid_count, 0);

    // Peer 1 disconnects mid-walk before F2 is ever stepped.
    WITH_LOCK(::cs_main, chainman.PosForgetPeer(/*peer_id=*/1));

    g_pos_reconcile_steps_per_poll = 0;
    const PosRivalVerdict verdict =
        PosVerifyRivalBranches(chainman, /*final_height=*/2, final_hash, /*required_height=*/4, /*budget_ms=*/1000);
    SyncWithValidationInterfaceQueue();
    UnregisterValidationInterface(&counter);

    // Peer 1's remaining branch was dropped on the very next step without
    // walking F2, and peer 2's branch validated immediately.
    BOOST_CHECK_EQUAL(counter.invalid_count, 0);
    BOOST_REQUIRE(verdict.certified != nullptr);
    BOOST_CHECK_EQUAL(verdict.certified->GetBlockHash(), honest.back()->GetBlockHash());
}

BOOST_AUTO_TEST_CASE(unload_resets_rival_verifier_without_stale_deref)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    const uint256 fork_hash = ConnectActiveChain(1);
    const uint256 final_hash = ConnectActiveChain(1);

    const std::vector<CBlockIndex*> honest =
        BuildAndStoreBranch(/*peer_id=*/1, fork_hash, /*len=*/3, /*valid_blocks=*/true);
    const PosRivalVerdict verified =
        PosVerifyRivalBranches(chainman, /*final_height=*/2, final_hash, /*required_height=*/4, /*budget_ms=*/1000);
    BOOST_REQUIRE(verified.certified != nullptr);
    BOOST_CHECK_EQUAL(verified.certified->GetBlockHash(), honest.back()->GetBlockHash());

    // Unloading destroys all CBlockIndex* objects; the next verifier call must
    // drop cached m_verified / m_queue safely via the unload generation counter.
    SyncWithValidationInterfaceQueue();
    WITH_LOCK(::cs_main, chainman.Unload());

    const PosRivalVerdict after_unload =
        PosVerifyRivalBranches(chainman, /*final_height=*/2, final_hash, /*required_height=*/4, /*budget_ms=*/1000);
    BOOST_CHECK(after_unload.certified == nullptr);
    BOOST_CHECK(!after_unload.rival_seen);
}

BOOST_AUTO_TEST_CASE(unload_mid_pass_drops_queue_without_stale_deref)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    const uint256 fork_hash = ConnectActiveChain(1);
    const uint256 final_hash = ConnectActiveChain(1);

    BuildAndStoreBranch(/*peer_id=*/1, fork_hash, /*len=*/3, /*valid_blocks=*/true);
    BuildAndStoreBranch(/*peer_id=*/2, fork_hash, /*len=*/3, /*valid_blocks=*/true);

    // Populate m_queue and m_base mid-pass, then unload before the walk finishes.
    g_pos_reconcile_steps_per_poll = 1;
    const PosRivalVerdict step1 =
        PosVerifyRivalBranches(chainman, /*final_height=*/2, final_hash, /*required_height=*/4, /*budget_ms=*/1000);
    BOOST_CHECK(step1.certified == nullptr);
    BOOST_CHECK(step1.rival_seen);

    SyncWithValidationInterfaceQueue();
    WITH_LOCK(::cs_main, chainman.Unload());

    g_pos_reconcile_steps_per_poll = 0;
    const PosRivalVerdict after_unload =
        PosVerifyRivalBranches(chainman, /*final_height=*/2, final_hash, /*required_height=*/4, /*budget_ms=*/1000);
    BOOST_CHECK(after_unload.certified == nullptr);
    BOOST_CHECK(!after_unload.rival_seen);
}

BOOST_AUTO_TEST_CASE(max_blocks_total_enforced_with_shared_blocks)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    const uint256 fork_hash = ConnectActiveChain(1);
    ConnectActiveChain(1);

    WITH_LOCK(::cs_main, chainman.PosSetRivalTrackingCapsForTesting(/*max_per_peer=*/4, /*max_total=*/6));

    // Peer 1 stores 4 blocks S1..S4; peer 2 announces S4 so all 4 are shared.
    const std::vector<CBlockIndex*> shared =
        BuildAndStoreBranch(/*peer_id=*/1, fork_hash, /*len=*/4, /*valid_blocks=*/true);
    WITH_LOCK(::cs_main, chainman.PosNotePeerAnnouncement(/*peer_id=*/2, shared.back(), /*from_requested_block=*/false));
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.PosTrackedRivalBlocksForTesting()), 4U);

    // Peer 2 announces and adds 2 unique blocks U1..U2 on a rival branch -> total reaches cap 6.
    // Peer 2 evicts 2 of its shared entries to stay at max_per_peer=4 while S1..S4 remain tracked via peer 1.
    const auto u1_blk = MakeBlock(fork_hash, /*valid=*/true);
    const auto u2_blk = MakeBlock(u1_blk->GetHash(), /*valid=*/true);
    WITH_LOCK(::cs_main, chainman.PosNotePeerAnnouncement(/*peer_id=*/2, chainman.m_blockman.LookupBlockIndex(u2_blk->GetHash()), /*from_requested_block=*/false));
    const std::vector<CBlockIndex*> p2_unique{
        StoreFromPeer(/*peer_id=*/2, u1_blk),
        StoreFromPeer(/*peer_id=*/2, u2_blk),
    };
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.PosTrackedRivalBlocksForTesting()), 6U);

    // Have peer 3 also announce S4 so S1..S4 are all shared between peer 1 and peer 3.
    WITH_LOCK(::cs_main, chainman.PosNotePeerAnnouncement(/*peer_id=*/3, shared.back(), /*from_requested_block=*/false));
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.PosTrackedRivalBlocksForTesting()), 6U);

    // Now EVERY block attributed to peer 1 (S1..S4) is shared with peer 3.
    // Peer 1 attempting to add new unique blocks MUST NOT push m_block_peers past max_total=6,
    // and unattributed overflow bodies are discarded.
    const std::vector<CBlockIndex*> p1_overflow =
        BuildAndStoreBranch(/*peer_id=*/1, fork_hash, /*len=*/3, /*valid_blocks=*/true, /*expect_stored=*/false);
    BOOST_CHECK_LE(WITH_LOCK(::cs_main, return chainman.PosTrackedRivalBlocksForTesting()), 6U);
    {
        LOCK(::cs_main);
        for (const CBlockIndex* q : p1_overflow) {
            BOOST_CHECK_EQUAL(q->nStatus & BLOCK_HAVE_DATA, 0U);
        }
    }

    // A brand-new peer 4 also cannot push m_block_peers past max_total=6.
    const std::vector<CBlockIndex*> p4_overflow =
        BuildAndStoreBranch(/*peer_id=*/4, fork_hash, /*len=*/2, /*valid_blocks=*/true, /*expect_stored=*/false);
    BOOST_CHECK_LE(WITH_LOCK(::cs_main, return chainman.PosTrackedRivalBlocksForTesting()), 6U);
    {
        LOCK(::cs_main);
        for (const CBlockIndex* q : p4_overflow) {
            BOOST_CHECK_EQUAL(q->nStatus & BLOCK_HAVE_DATA, 0U);
        }
    }

    // Peer 2 HAS unique off-tip blocks once it announces and switches to a new branch V1:
    // evicting unique off-tip U1 shrinks m_block_peers so V1 fits within max_total=6.
    const auto v1_blk = MakeBlock(fork_hash, /*valid=*/true);
    WITH_LOCK(::cs_main, chainman.PosNotePeerAnnouncement(/*peer_id=*/2, chainman.m_blockman.LookupBlockIndex(v1_blk->GetHash()), /*from_requested_block=*/false));
    CBlockIndex* const v1 = StoreFromPeer(/*peer_id=*/2, v1_blk);
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.PosTrackedRivalBlocksForTesting()), 6U);
    {
        LOCK(::cs_main);
        BOOST_CHECK_EQUAL(p2_unique.front()->nStatus & BLOCK_HAVE_DATA, 0U);
        BOOST_CHECK((v1->nStatus & BLOCK_HAVE_DATA) != 0);
    }
}

BOOST_AUTO_TEST_CASE(max_blocks_per_peer_prefers_off_tip_and_never_orphans_tip_branch)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    const uint256 fork_hash = ConnectActiveChain(1);
    ConnectActiveChain(1);

    WITH_LOCK(::cs_main, chainman.PosSetRivalTrackingCapsForTesting(/*max_per_peer=*/4, /*max_total=*/16));

    // Peer 1 stores T1 -> T2 first, then 2 off-tip blocks O1 -> O2, then switches
    // its tip back to T2 and extends with T3 -> T4.
    const std::vector<CBlockIndex*> t_prefix =
        BuildAndStoreBranch(/*peer_id=*/1, fork_hash, /*len=*/2, /*valid_blocks=*/true);
    const std::vector<CBlockIndex*> off_tip =
        BuildAndStoreBranch(/*peer_id=*/1, fork_hash, /*len=*/2, /*valid_blocks=*/true);
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.PosPeerTrackedBlockCountForTesting(1)), 4U);

    WITH_LOCK(::cs_main, chainman.PosNotePeerAnnouncement(/*peer_id=*/1, t_prefix.back(), /*from_requested_block=*/false));
    CBlockIndex* const t3 = StoreFromPeer(/*peer_id=*/1, MakeBlock(t_prefix.back()->GetBlockHash(), /*valid=*/true));
    CBlockIndex* const t4 = StoreFromPeer(/*peer_id=*/1, MakeBlock(t3->GetBlockHash(), /*valid=*/true));

    // Eviction preferred off-tip O1, O2 (discarding their bodies) over older on-tip T1, T2.
    {
        LOCK(::cs_main);
        BOOST_CHECK_EQUAL(chainman.PosPeerTrackedBlockCountForTesting(1), 4U);
        BOOST_CHECK_EQUAL(off_tip[0]->nStatus & BLOCK_HAVE_DATA, 0U);
        BOOST_CHECK_EQUAL(off_tip[1]->nStatus & BLOCK_HAVE_DATA, 0U);
        BOOST_CHECK((t_prefix[0]->nStatus & BLOCK_HAVE_DATA) != 0);
        BOOST_CHECK((t_prefix[1]->nStatus & BLOCK_HAVE_DATA) != 0);
        BOOST_CHECK((t3->nStatus & BLOCK_HAVE_DATA) != 0);
        BOOST_CHECK((t4->nStatus & BLOCK_HAVE_DATA) != 0);
    }

    // Extending T4 with T5 when all 4 tracked blocks are on peer 1's current branch
    // stops attributing excess blocks rather than silently evicting/orphaning T1,
    // and discards the unattributed overflow body so disk storage stays bounded.
    CBlockIndex* const tip5 = StoreFromPeer(/*peer_id=*/1, MakeBlock(t4->GetBlockHash(), /*valid=*/true), /*expect_stored=*/false);
    {
        LOCK(::cs_main);
        BOOST_CHECK_EQUAL(tip5->nStatus & BLOCK_HAVE_DATA, 0U);
        BOOST_CHECK((t_prefix[0]->nStatus & BLOCK_HAVE_DATA) != 0);
        BOOST_CHECK((t_prefix[1]->nStatus & BLOCK_HAVE_DATA) != 0);
        BOOST_CHECK((t3->nStatus & BLOCK_HAVE_DATA) != 0);
        BOOST_CHECK((t4->nStatus & BLOCK_HAVE_DATA) != 0);
        BOOST_CHECK_EQUAL(chainman.PosPeerTrackedBlockCountForTesting(1), 4U);
        BOOST_CHECK_EQUAL(chainman.PosTrackedRivalBlocksForTesting(), 4U);
        chainman.PosForgetPeer(/*peer_id=*/1);
        BOOST_CHECK_EQUAL(chainman.PosTrackedRivalBlocksForTesting(), 0U);
    }
}

BOOST_AUTO_TEST_CASE(cap_full_discards_unattributed_overflow_rival_bodies)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    const uint256 fork_hash = ConnectActiveChain(1);   // height 1
    const uint256 final_hash = ConnectActiveChain(1);  // height 2

    WITH_LOCK(::cs_main, chainman.PosSetRivalTrackingCapsForTesting(/*max_per_peer=*/3, /*max_total=*/3));

    // Honest peer 5 stores a valid 3-block rival tip branch (fills max_total=3).
    const auto h1_blk = MakeBlock(fork_hash, /*valid=*/true);
    const auto h2_blk = MakeBlock(h1_blk->GetHash(), /*valid=*/true);
    const auto h3_blk = MakeBlock(h2_blk->GetHash(), /*valid=*/true);
    CBlockIndex* const h1 = StoreFromPeer(/*peer_id=*/5, h1_blk);
    CBlockIndex* const h2 = StoreFromPeer(/*peer_id=*/5, h2_blk);
    CBlockIndex* const h3 = StoreFromPeer(/*peer_id=*/5, h3_blk);
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.PosTrackedRivalBlocksForTesting()), 3U);

    const uint64_t usage_before_overflow = chainman.m_blockman.CalculateCurrentUsage();
    const unsigned int blk0_size_before = chainman.m_blockman.GetBlockFileInfo(0)->nSize;

    // Attacker peer 1 offers multiple invalid 3-block rival branches: first
    // without announcing a tip header beforehand, then after announcing its
    // branch tip via PosNotePeerAnnouncement. Every overflow block must be
    // rejected pre-write with zero bytes appended to blk*.dat.
    std::vector<CBlockIndex*> attacker_blocks;
    for (int i = 0; i < 2; ++i) {
        const auto branch =
            BuildAndStoreBranch(/*peer_id=*/1, fork_hash, /*len=*/3, /*valid_blocks=*/false, /*expect_stored=*/false);
        attacker_blocks.insert(attacker_blocks.end(), branch.begin(), branch.end());
    }
    for (int i = 0; i < 2; ++i) {
        std::vector<std::shared_ptr<const CBlock>> blks;
        uint256 prev = fork_hash;
        for (int j = 0; j < 3; ++j) {
            auto blk = MakeBlock(prev, /*valid=*/false);
            prev = blk->GetHash();
            blks.push_back(std::move(blk));
        }
        CBlockIndex* const announced_tip =
            WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(blks.back()->GetHash()));
        BOOST_REQUIRE(announced_tip != nullptr);
        WITH_LOCK(::cs_main, chainman.PosNotePeerAnnouncement(/*peer_id=*/1, announced_tip, /*from_requested_block=*/false));
        for (const auto& blk : blks) {
            attacker_blocks.push_back(StoreFromPeer(/*peer_id=*/1, blk, /*expect_stored=*/false));
        }
    }

    size_t stored = 0;
    {
        LOCK(::cs_main);
        for (const CBlockIndex* q : attacker_blocks) {
            if (q->nStatus & BLOCK_HAVE_DATA) ++stored;
        }
        BOOST_CHECK_EQUAL(stored, 0U);
        BOOST_CHECK_EQUAL(chainman.PosTrackedRivalBlocksForTesting(), 3U);
    }
    BOOST_CHECK_EQUAL(chainman.m_blockman.CalculateCurrentUsage(), usage_before_overflow);
    BOOST_CHECK_EQUAL(chainman.m_blockman.GetBlockFileInfo(0)->nSize, blk0_size_before);

    // Re-delivering a block already attributed to peer 5 from another peer (peer 6)
    // must never discard peer 5's body.
    StoreFromPeer(/*peer_id=*/6, h3_blk);
    WITH_LOCK(::cs_main, chainman.PosNoteBlockStored(h3, /*source_id=*/6));
    {
        LOCK(::cs_main);
        BOOST_CHECK((h1->nStatus & BLOCK_HAVE_DATA) != 0);
        BOOST_CHECK((h2->nStatus & BLOCK_HAVE_DATA) != 0);
        BOOST_CHECK((h3->nStatus & BLOCK_HAVE_DATA) != 0);
    }

    // Two cooperating peers cannot bypass max_total by having peer 5 announce h4's
    // header while peer 6 delivers its body: h4 is rejected before SaveBlockToDisk.
    const auto h4_blk = MakeBlock(h3_blk->GetHash(), /*valid=*/true);
    CBlockIndex* const h4_hdr = WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(h4_blk->GetHash()));
    BOOST_REQUIRE(h4_hdr != nullptr);
    WITH_LOCK(::cs_main, chainman.PosNotePeerAnnouncement(/*peer_id=*/5, h4_hdr, /*from_requested_block=*/false));
    CBlockIndex* const h4 = StoreFromPeer(/*peer_id=*/6, h4_blk, /*expect_stored=*/false);
    {
        LOCK(::cs_main);
        BOOST_CHECK_EQUAL(h4->nStatus & BLOCK_HAVE_DATA, 0U);
        BOOST_CHECK_EQUAL(h4->nStatus & BLOCK_FAILED_MASK, 0U);
        BOOST_CHECK_EQUAL(chainman.PosTrackedRivalBlocksForTesting(), 3U);
    }
    BOOST_CHECK_EQUAL(chainman.m_blockman.CalculateCurrentUsage(), usage_before_overflow);
    BOOST_CHECK_EQUAL(chainman.m_blockman.GetBlockFileInfo(0)->nSize, blk0_size_before);

    // PosVerifyRivalBranches still certifies peer 5's honest branch with zero failures.
    InvalidCheckCounter counter;
    RegisterValidationInterface(&counter);
    const PosRivalVerdict verdict =
        PosVerifyRivalBranches(chainman, /*final_height=*/2, final_hash, /*required_height=*/4, /*budget_ms=*/1000);
    SyncWithValidationInterfaceQueue();
    UnregisterValidationInterface(&counter);

    BOOST_CHECK_EQUAL(counter.invalid_count, 0);
    BOOST_REQUIRE(verdict.certified != nullptr);
    BOOST_CHECK_EQUAL(verdict.certified->GetBlockHash(), h3->GetBlockHash());
}

BOOST_AUTO_TEST_CASE(cap_full_does_not_discard_active_chain_extension)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    const uint256 fork_hash = ConnectActiveChain(1);       // height 1
    const uint256 active_tip_hash = ConnectActiveChain(4); // height 5

    WITH_LOCK(::cs_main, chainman.PosSetRivalTrackingCapsForTesting(/*max_per_peer=*/3, /*max_total=*/3));

    // Rival peer 5 fills max_total=3 with a 3-block rival branch (heights 2..4).
    const std::vector<CBlockIndex*> rival =
        BuildAndStoreBranch(/*peer_id=*/5, fork_hash, /*len=*/3, /*valid_blocks=*/true);
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.PosTrackedRivalBlocksForTesting()), 3U);

    // Peer 2 delivers a direct tip + 1 extension (fRequested = false) while the rival
    // cap is completely saturated: it must be accepted and connect cleanly.
    const auto next_blk = MakeBlock(active_tip_hash, /*valid=*/true);
    bool new_block = false;
    {
        PosP2PBlockSenderScope sender(/*peer_id=*/2);
        BOOST_REQUIRE(chainman.ProcessNewBlock(Params(), next_blk, /*force_processing=*/false, &new_block));
    }
    BOOST_CHECK(new_block);
    {
        LOCK(::cs_main);
        const CBlockIndex* next_idx = chainman.m_blockman.LookupBlockIndex(next_blk->GetHash());
        BOOST_REQUIRE(next_idx != nullptr);
        BOOST_CHECK((next_idx->nStatus & BLOCK_HAVE_DATA) != 0);
        BOOST_CHECK_EQUAL(chainman.ActiveChain().Tip(), next_idx);
        BOOST_CHECK_EQUAL(chainman.PosTrackedRivalBlocksForTesting(), 3U);
        for (const CBlockIndex* r : rival) {
            BOOST_CHECK((r->nStatus & BLOCK_HAVE_DATA) != 0);
        }
    }

    // Explicitly requested out-of-order block extending ActiveChain().Tip() by 2 blocks
    // (fRequested = true) must be accepted so connecting its parent advances through both.
    const auto ext1_blk = MakeBlock(next_blk->GetHash(), /*valid=*/true);
    const auto ext2_blk = MakeBlock(ext1_blk->GetHash(), /*valid=*/true);
    {
        PosP2PBlockSenderScope sender(/*peer_id=*/2, /*explicitly_requested=*/true);
        LOCK(::cs_main);
        BlockValidationState state;
        CBlockIndex* ext2_idx = nullptr;
        bool ext2_new = false;
        BOOST_REQUIRE(chainman.ActiveChainstate().AcceptBlock(ext2_blk, state, &ext2_idx, /*fRequested=*/true, nullptr, &ext2_new));
        BOOST_REQUIRE(ext2_idx != nullptr);
        BOOST_CHECK((ext2_idx->nStatus & BLOCK_HAVE_DATA) != 0);
    }
    {
        PosP2PBlockSenderScope sender(/*peer_id=*/2);
        BOOST_REQUIRE(chainman.ProcessNewBlock(Params(), ext1_blk, /*force_processing=*/false, nullptr));
    }
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip()->GetBlockHash()), ext2_blk->GetHash());

    // Unrequested tip + 2 sibling flood (fRequested = false, missing tip + 1 parent)
    // must NOT bypass the saturated rival cap and must write 0 bytes to blk*.dat.
    const auto missing_parent_blk = MakeBlock(ext2_blk->GetHash(), /*valid=*/true);
    const uint64_t usage_before_flood = chainman.m_blockman.CalculateCurrentUsage();
    const unsigned int blk0_size_before_flood = chainman.m_blockman.GetBlockFileInfo(0)->nSize;
    for (int i = 0; i < 4; ++i) {
        const auto flood_blk = MakeBlock(missing_parent_blk->GetHash(), /*valid=*/true);
        PosP2PBlockSenderScope sender(/*peer_id=*/9);
        LOCK(::cs_main);
        BlockValidationState state;
        CBlockIndex* flood_idx = nullptr;
        bool flood_new = false;
        const bool accepted =
            chainman.ActiveChainstate().AcceptBlock(flood_blk, state, &flood_idx, /*fRequested=*/false, nullptr, &flood_new);
        BOOST_REQUIRE(flood_idx != nullptr);
        BOOST_CHECK(!accepted);
        BOOST_CHECK_EQUAL(state.GetResult(), BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE);
        BOOST_CHECK_EQUAL(state.GetRejectReason(), "pos-rival-cap-full");
        BOOST_CHECK(!flood_new);
        BOOST_CHECK_EQUAL(flood_idx->nStatus & BLOCK_HAVE_DATA, 0U);
        BOOST_CHECK_EQUAL(flood_idx->nStatus & BLOCK_FAILED_MASK, 0U);
    }
    BOOST_CHECK_EQUAL(chainman.m_blockman.CalculateCurrentUsage(), usage_before_flood);
    BOOST_CHECK_EQUAL(chainman.m_blockman.GetBlockFileInfo(0)->nSize, blk0_size_before_flood);
}

BOOST_AUTO_TEST_CASE(non_local_gossip_scope_does_not_populate_local_blocks)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    const uint256 fork_hash = ConnectActiveChain(1);
    ConnectActiveChain(1);

    // Storing a block under PRODUCER_GOSSIP_SOURCE must not populate m_local_blocks.
    const auto gossip_blk1 = MakeBlock(fork_hash, /*valid=*/true);
    StoreFromPeer(ChainstateManager::PosRivalPeerTracker::PRODUCER_GOSSIP_SOURCE, gossip_blk1);
    BOOST_CHECK(WITH_LOCK(::cs_main, return chainman.PosGetLocalRivalTip()) == nullptr);

    // A locally submitted rival populates m_local_blocks.
    const auto local_blk = MakeBlock(fork_hash, /*valid=*/true);
    CBlockIndex* const local_idx = StoreFromPeer(ChainstateManager::PosRivalPeerTracker::LOCAL_SOURCE, local_blk);
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.PosGetLocalRivalTip()), local_idx);

    // Further fresh or duplicate AcceptBlock calls under PRODUCER_GOSSIP_SOURCE
    // must never displace the local rival.
    const auto gossip_blk2 = MakeBlock(fork_hash, /*valid=*/true);
    StoreFromPeer(ChainstateManager::PosRivalPeerTracker::PRODUCER_GOSSIP_SOURCE, gossip_blk2);
    StoreFromPeer(ChainstateManager::PosRivalPeerTracker::PRODUCER_GOSSIP_SOURCE, gossip_blk1);
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.PosGetLocalRivalTip()), local_idx);
}

BOOST_AUTO_TEST_CASE(failed_supplier_pruned_from_later_queued_branch_in_same_pass)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    const uint256 fork_hash = ConnectActiveChain(1);
    const uint256 final_hash = ConnectActiveChain(1);

    // Peer 3 stores bad branch G1 -> G2 -> G3, then switches its tip to valid H1 -> H2 -> H3.
    // G1..G3 stay attributed to peer 3 in m_block_peers, so failing peer 2 does not discard them.
    const std::vector<CBlockIndex*> g_branch =
        BuildAndStoreBranch(/*peer_id=*/3, fork_hash, /*len=*/3, /*valid_blocks=*/false);
    const std::vector<CBlockIndex*> h_branch =
        BuildAndStoreBranch(/*peer_id=*/3, fork_hash, /*len=*/3, /*valid_blocks=*/true);

    // Peer 2 supplies bad branch F1 -> F2 -> F3, peer 1 announces F3 (queued 1st),
    // and peer 2 switches its own announced tip to G3 (queued 2nd).
    const std::vector<CBlockIndex*> f_branch =
        BuildAndStoreBranch(/*peer_id=*/2, fork_hash, /*len=*/3, /*valid_blocks=*/false);
    {
        LOCK(::cs_main);
        chainman.PosNotePeerAnnouncement(/*peer_id=*/1, f_branch.back(), /*from_requested_block=*/false);
        chainman.PosNotePeerAnnouncement(/*peer_id=*/2, g_branch.back(), /*from_requested_block=*/false);
    }

    InvalidCheckCounter counter;
    RegisterValidationInterface(&counter);
    const PosRivalVerdict verdict =
        PosVerifyRivalBranches(chainman, /*final_height=*/2, final_hash, /*required_height=*/4, /*budget_ms=*/1000);
    SyncWithValidationInterfaceQueue();
    UnregisterValidationInterface(&counter);

    // Failing F1 marks supplier peer 2 in m_failed_sources, which must prune
    // peer 2's later queued G3 entry even though G3 still has data on disk.
    // Only F1 is walked (1 failure), never G1, and peer 3's H3 validates.
    BOOST_CHECK_EQUAL(counter.invalid_count, 1);
    BOOST_CHECK_EQUAL(counter.last_invalid, f_branch.front()->GetBlockHash());
    BOOST_REQUIRE(verdict.certified != nullptr);
    BOOST_CHECK_EQUAL(verdict.certified->GetBlockHash(), h_branch.back()->GetBlockHash());
}

BOOST_AUTO_TEST_CASE(discarded_overflow_block_erases_map_block_source_and_preserves_last_block_time)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    PeerManager& peerman = *Assert(m_node.peerman);
    const uint256 fork_hash = ConnectActiveChain(1); // height 1
    ConnectActiveChain(2);                           // height 3 (active tip)

    WITH_LOCK(::cs_main, chainman.PosSetRivalTrackingCapsForTesting(/*max_per_peer=*/3, /*max_total=*/3));

    // Fill max_total=3 with three height-2 rival siblings from peer 5.
    for (int i = 0; i < 3; ++i) {
        StoreFromPeer(/*peer_id=*/5, MakeBlock(fork_hash, /*valid=*/true));
    }
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.PosTrackedRivalBlocksForTesting()), 3U);

    // Prepare an invalid height-2 rival block ov1 (strictly lower height/work than
    // active tip at height 3, so ov1 never triggers ActivateBestChain / BlockChecked on
    // its own delivery) extended by height-3 ov2 and height-4 ov3 (which triggers
    // deferred ActivateBestChain validation of ov1).
    const auto ov1_blk = MakeBlock(fork_hash, /*valid=*/false);
    const auto ov2_blk = MakeBlock(ov1_blk->GetHash(), /*valid=*/true);
    const auto ov3_blk = MakeBlock(ov2_blk->GetHash(), /*valid=*/true);

    in_addr addr1_raw{}, addr2_raw{};
    addr1_raw.s_addr = htonl(0x7f00000a);
    addr2_raw.s_addr = htonl(0x7f00000b);
    CNode peer_overflow{
        /*id=*/10,
        /*nLocalServicesIn=*/NODE_NETWORK,
        /*sock=*/nullptr,
        /*addrIn=*/CAddress{CService{CNetAddr{addr1_raw}, 8333}, NODE_NETWORK},
        /*nKeyedNetGroupIn=*/10,
        /*nLocalHostNonceIn=*/0,
        /*addrBindIn=*/CAddress{},
        /*addrNameIn=*/std::string{},
        /*conn_type_in=*/ConnectionType::INBOUND,
        /*inbound_onion=*/false};
    CNode peer_second{
        /*id=*/11,
        /*nLocalServicesIn=*/NODE_NETWORK,
        /*sock=*/nullptr,
        /*addrIn=*/CAddress{CService{CNetAddr{addr2_raw}, 8333}, NODE_NETWORK},
        /*nKeyedNetGroupIn=*/11,
        /*nLocalHostNonceIn=*/0,
        /*addrBindIn=*/CAddress{},
        /*addrNameIn=*/std::string{},
        /*conn_type_in=*/ConnectionType::INBOUND,
        /*inbound_onion=*/false};

    HandshakePeer(peerman, peer_overflow);
    HandshakePeer(peerman, peer_second);
    RegisterValidationInterface(&peerman);

    // With max_total saturated, peer_overflow's ov1 is rejected pre-write with zero
    // bytes written to blk*.dat, no peer punishment, unchanged m_last_block_time, and
    // mapBlockSource[ov1] erased.
    const uint64_t usage_before_ov1 = chainman.m_blockman.CalculateCurrentUsage();
    BOOST_REQUIRE(peer_overflow.m_last_block_time.load() == std::chrono::seconds{0});
    DeliverBlockFromPeer(peerman, peer_overflow, ov1_blk, /*request_first=*/true);
    {
        LOCK(::cs_main);
        const CBlockIndex* ov1_idx = chainman.m_blockman.LookupBlockIndex(ov1_blk->GetHash());
        BOOST_REQUIRE(ov1_idx != nullptr);
        BOOST_CHECK_EQUAL(ov1_idx->nStatus & BLOCK_HAVE_DATA, 0U);
        BOOST_CHECK_EQUAL(ov1_idx->nStatus & BLOCK_FAILED_MASK, 0U);
    }
    BOOST_CHECK_EQUAL(chainman.m_blockman.CalculateCurrentUsage(), usage_before_ov1);
    BOOST_CHECK(peer_overflow.m_last_block_time.load() == std::chrono::seconds{0});

    // Free rival capacity and have peer_second deliver ov1 (strictly lower work than
    // active tip, so retained without firing BlockChecked yet).
    WITH_LOCK(::cs_main, chainman.PosSetRivalTrackingCapsForTesting(/*max_per_peer=*/10, /*max_total=*/10));
    BOOST_REQUIRE(peer_second.m_last_block_time.load() == std::chrono::seconds{0});
    DeliverBlockFromPeer(peerman, peer_second, ov1_blk, /*request_first=*/true);
    {
        LOCK(::cs_main);
        const CBlockIndex* ov1_idx = chainman.m_blockman.LookupBlockIndex(ov1_blk->GetHash());
        BOOST_REQUIRE(ov1_idx != nullptr);
        BOOST_REQUIRE((ov1_idx->nStatus & BLOCK_HAVE_DATA) != 0);
        BOOST_CHECK_EQUAL(ov1_idx->nStatus & BLOCK_FAILED_MASK, 0U);
    }
    BOOST_CHECK(peer_second.m_last_block_time.load() > std::chrono::seconds{0});

    // Extending ov1 past active tip height 3 via ov2 -> ov3 triggers deferred BlockChecked on ov1.
    DeliverBlockFromPeer(peerman, peer_second, ov2_blk, /*request_first=*/true);
    DeliverBlockFromPeer(peerman, peer_second, ov3_blk, /*request_first=*/false);
    SyncWithValidationInterfaceQueue();

    {
        LOCK(peer_overflow.cs_sendProcessing);
        peerman.SendMessages(&peer_overflow);
    }
    {
        LOCK(peer_second.cs_sendProcessing);
        peerman.SendMessages(&peer_second);
    }
    // If mapBlockSource[ov1] leaked to peer_overflow, peer_overflow is punished instead of peer_second.
    BOOST_CHECK(!peer_overflow.fDisconnect);
    BOOST_CHECK(peer_second.fDisconnect);

    UnregisterValidationInterface(&peerman);
    peerman.FinalizeNode(peer_second);
    peerman.FinalizeNode(peer_overflow);
}

BOOST_AUTO_TEST_CASE(evicted_rival_block_erases_stale_map_block_source)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    PeerManager& peerman = *Assert(m_node.peerman);
    const uint256 genesis_hash = Params().GenesisBlock().GetHash(); // height 0
    const uint256 fork_hash = ConnectActiveChain(1);                // height 1
    ConnectActiveChain(2);                                          // height 3 (active tip)

    WITH_LOCK(::cs_main, chainman.PosSetRivalTrackingCapsForTesting(/*max_per_peer=*/3, /*max_total=*/10));

    // Invalid off-tip rival block U1 (height 2 < active tip height 3) and extension U2 -> U3 (height 4).
    const auto u1_blk = MakeBlock(fork_hash, /*valid=*/false);
    const auto u2_blk = MakeBlock(u1_blk->GetHash(), /*valid=*/true);
    const auto u3_blk = MakeBlock(u2_blk->GetHash(), /*valid=*/true);

    // Peer A's replacement 3-block tip branch N1 -> N2 -> N3 off genesis (heights 1..3 <= active tip).
    const auto n1_blk = MakeBlock(genesis_hash, /*valid=*/true);
    const auto n2_blk = MakeBlock(n1_blk->GetHash(), /*valid=*/true);
    const auto n3_blk = MakeBlock(n2_blk->GetHash(), /*valid=*/true);

    in_addr addr1_raw{}, addr2_raw{};
    addr1_raw.s_addr = htonl(0x7f000014);
    addr2_raw.s_addr = htonl(0x7f000015);
    CNode peer_a{
        /*id=*/20,
        /*nLocalServicesIn=*/NODE_NETWORK,
        /*sock=*/nullptr,
        /*addrIn=*/CAddress{CService{CNetAddr{addr1_raw}, 8333}, NODE_NETWORK},
        /*nKeyedNetGroupIn=*/20,
        /*nLocalHostNonceIn=*/0,
        /*addrBindIn=*/CAddress{},
        /*addrNameIn=*/std::string{},
        /*conn_type_in=*/ConnectionType::INBOUND,
        /*inbound_onion=*/false};
    CNode peer_b{
        /*id=*/21,
        /*nLocalServicesIn=*/NODE_NETWORK,
        /*sock=*/nullptr,
        /*addrIn=*/CAddress{CService{CNetAddr{addr2_raw}, 8333}, NODE_NETWORK},
        /*nKeyedNetGroupIn=*/21,
        /*nLocalHostNonceIn=*/0,
        /*addrBindIn=*/CAddress{},
        /*addrNameIn=*/std::string{},
        /*conn_type_in=*/ConnectionType::INBOUND,
        /*inbound_onion=*/false};

    HandshakePeer(peerman, peer_a);
    HandshakePeer(peerman, peer_b);
    RegisterValidationInterface(&peerman);

    // Peer A delivers off-tip invalid rival block U1 (retained with mapBlockSource[U1] = peer A).
    DeliverBlockFromPeer(peerman, peer_a, u1_blk, /*request_first=*/true);
    {
        LOCK(::cs_main);
        const CBlockIndex* u1_idx = chainman.m_blockman.LookupBlockIndex(u1_blk->GetHash());
        BOOST_REQUIRE(u1_idx != nullptr);
        BOOST_REQUIRE((u1_idx->nStatus & BLOCK_HAVE_DATA) != 0);
        BOOST_CHECK_EQUAL(u1_idx->nStatus & BLOCK_FAILED_MASK, 0U);
    }

    // Peer A announces new tip branch N1 -> N2 -> N3 and fills max_per_peer=3, evicting off-tip U1
    // through DiscardBlocksData (which must clear mapBlockSource[U1]).
    {
        LOCK(::cs_main);
        CBlockIndex* const n3_idx = chainman.m_blockman.LookupBlockIndex(n3_blk->GetHash());
        BOOST_REQUIRE(n3_idx != nullptr);
        chainman.PosNotePeerAnnouncement(peer_a.GetId(), n3_idx, /*from_requested_block=*/false);
    }
    DeliverBlockFromPeer(peerman, peer_a, n1_blk, /*request_first=*/true);
    DeliverBlockFromPeer(peerman, peer_a, n2_blk, /*request_first=*/true);
    DeliverBlockFromPeer(peerman, peer_a, n3_blk, /*request_first=*/true);
    {
        LOCK(::cs_main);
        const CBlockIndex* u1_idx = chainman.m_blockman.LookupBlockIndex(u1_blk->GetHash());
        const CBlockIndex* n1_idx = chainman.m_blockman.LookupBlockIndex(n1_blk->GetHash());
        const CBlockIndex* n2_idx = chainman.m_blockman.LookupBlockIndex(n2_blk->GetHash());
        const CBlockIndex* n3_idx = chainman.m_blockman.LookupBlockIndex(n3_blk->GetHash());
        BOOST_REQUIRE(u1_idx != nullptr);
        BOOST_REQUIRE(n1_idx != nullptr);
        BOOST_REQUIRE(n2_idx != nullptr);
        BOOST_REQUIRE(n3_idx != nullptr);
        BOOST_CHECK_EQUAL(u1_idx->nStatus & BLOCK_HAVE_DATA, 0U);
        BOOST_CHECK((n1_idx->nStatus & BLOCK_HAVE_DATA) != 0);
        BOOST_CHECK((n2_idx->nStatus & BLOCK_HAVE_DATA) != 0);
        BOOST_CHECK((n3_idx->nStatus & BLOCK_HAVE_DATA) != 0);
    }

    // Peer B now delivers U1 and extends it past active tip (U2 -> U3) so deferred
    // BlockChecked fires on U1: Peer B must be blamed, never evicted Peer A.
    DeliverBlockFromPeer(peerman, peer_b, u1_blk, /*request_first=*/true);
    {
        LOCK(::cs_main);
        const CBlockIndex* u1_idx = chainman.m_blockman.LookupBlockIndex(u1_blk->GetHash());
        BOOST_REQUIRE(u1_idx != nullptr);
        BOOST_REQUIRE((u1_idx->nStatus & BLOCK_HAVE_DATA) != 0);
        BOOST_CHECK_EQUAL(u1_idx->nStatus & BLOCK_FAILED_MASK, 0U);
    }
    DeliverBlockFromPeer(peerman, peer_b, u2_blk, /*request_first=*/true);
    DeliverBlockFromPeer(peerman, peer_b, u3_blk, /*request_first=*/false);
    SyncWithValidationInterfaceQueue();

    {
        LOCK(peer_a.cs_sendProcessing);
        peerman.SendMessages(&peer_a);
    }
    {
        LOCK(peer_b.cs_sendProcessing);
        peerman.SendMessages(&peer_b);
    }
    BOOST_CHECK(!peer_a.fDisconnect);
    BOOST_CHECK(peer_b.fDisconnect);

    UnregisterValidationInterface(&peerman);
    peerman.FinalizeNode(peer_b);
    peerman.FinalizeNode(peer_a);
}

BOOST_AUTO_TEST_CASE(cap_full_rejects_unsolicited_cmpctblock_tip_plus_two)
{
    struct MockTimeGuard {
        ~MockTimeGuard() { SetMockTime(0); }
    } mock_time_guard;

    struct BlockCheckRecord {
        uint256 hash;
        BlockValidationResult result;
        std::string reject_reason;
    };
    struct BlockCheckRecorder final : public CValidationInterface {
        std::vector<BlockCheckRecord> records;

        void BlockChecked(const CBlock& block, const BlockValidationState& state) override
        {
            records.push_back({block.GetHash(), state.GetResult(), state.GetRejectReason()});
        }
    };

    ChainstateManager& chainman = *Assert(m_node.chainman);
    PeerManager& peerman = *Assert(m_node.peerman);
    const uint256 fork_hash = ConnectActiveChain(1);       // height 1
    const uint256 active_tip_hash = ConnectActiveChain(4); // height 5

    WITH_LOCK(::cs_main, chainman.PosSetRivalTrackingCapsForTesting(/*max_per_peer=*/3, /*max_total=*/3));

    // Rival peer 5 fills max_total=3 with a 3-block rival branch (heights 2..4).
    const std::vector<CBlockIndex*> rival =
        BuildAndStoreBranch(/*peer_id=*/5, fork_hash, /*len=*/3, /*valid_blocks=*/true);
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.PosTrackedRivalBlocksForTesting()), 3U);

    // Prepare header-only tip + 1 and three tip + 2 blocks extending ActiveChain().Tip():
    // 1. coinbase-only tip + 2 (reconstructs immediately from CMPCTBLOCK),
    // 2. 2-tx tip + 2 whose non-coinbase tx is missing from mempool (installs partialBlock + GETBLOCKTXN),
    // 3. valid coinbase-only tip + 2 genuinely requested via FetchBlock from peer_req.
    const auto tip_plus_1_blk = MakeBlock(active_tip_hash, /*valid=*/true);
    const auto tip_plus_2_blk = MakeBlock(tip_plus_1_blk->GetHash(), /*valid=*/true);
    const auto tip_plus_2_missing_tx_blk = MakeBlock(tip_plus_1_blk->GetHash(), /*valid=*/false);
    const auto tip_plus_2_req_blk = MakeBlock(tip_plus_1_blk->GetHash(), /*valid=*/true);
    BOOST_REQUIRE_EQUAL(tip_plus_1_blk->vtx.size(), 1U);
    BOOST_REQUIRE_EQUAL(tip_plus_2_blk->vtx.size(), 1U);
    BOOST_REQUIRE_EQUAL(tip_plus_2_missing_tx_blk->vtx.size(), 2U);
    BOOST_REQUIRE_EQUAL(tip_plus_2_req_blk->vtx.size(), 1U);

    // Set mocktime to the tip timestamp so PeerManagerImpl::CanDirectFetch() returns true
    // and CMPCTBLOCK enters compact-block reconstruction instead of bailing out early.
    const int64_t tip_time = WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip()->GetBlockTime());
    SetMockTime(tip_time);

    in_addr addr_raw{}, addr_req_raw{};
    addr_raw.s_addr = htonl(0x7f00001e);
    addr_req_raw.s_addr = htonl(0x7f00001f);
    const ServiceFlags services{NODE_NETWORK | NODE_WITNESS};
    CNode peer{
        /*id=*/30,
        /*nLocalServicesIn=*/services,
        /*sock=*/nullptr,
        /*addrIn=*/CAddress{CService{CNetAddr{addr_raw}, 8333}, services},
        /*nKeyedNetGroupIn=*/30,
        /*nLocalHostNonceIn=*/0,
        /*addrBindIn=*/CAddress{},
        /*addrNameIn=*/std::string{},
        /*conn_type_in=*/ConnectionType::INBOUND,
        /*inbound_onion=*/false};
    CNode peer_req{
        /*id=*/31,
        /*nLocalServicesIn=*/services,
        /*sock=*/nullptr,
        /*addrIn=*/CAddress{CService{CNetAddr{addr_req_raw}, 8333}, services},
        /*nKeyedNetGroupIn=*/31,
        /*nLocalHostNonceIn=*/0,
        /*addrBindIn=*/CAddress{},
        /*addrNameIn=*/std::string{},
        /*conn_type_in=*/ConnectionType::INBOUND,
        /*inbound_onion=*/false};

    HandshakePeer(peerman, peer);
    EnableCompactBlocks(peerman, peer);
    HandshakePeer(peerman, peer_req);

    BlockCheckRecorder recorder;
    RegisterValidationInterface(&peerman);
    RegisterValidationInterface(&recorder);

    // 1. Unsolicited complete tip + 2 CMPCTBLOCK under a saturated cap must reach the cap
    // gate and fire BlockChecked with BLOCK_RECENT_CONSENSUS_CHANGE / "pos-rival-cap-full",
    // writing zero bytes with no permanent failure mark and no peer disconnect.
    const uint64_t usage_before = chainman.m_blockman.CalculateCurrentUsage();
    const unsigned int blk0_size_before = chainman.m_blockman.GetBlockFileInfo(0)->nSize;
    DeliverCmpctBlockFromPeer(peerman, peer, tip_plus_2_blk);
    SyncWithValidationInterfaceQueue();
    {
        LOCK(peer.cs_sendProcessing);
        peerman.SendMessages(&peer);
    }
    BOOST_CHECK_EQUAL(recorder.records.size(), 1U);
    if (!recorder.records.empty()) {
        BOOST_CHECK_EQUAL(recorder.records[0].hash, tip_plus_2_blk->GetHash());
        BOOST_CHECK_EQUAL(recorder.records[0].result, BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE);
        BOOST_CHECK_EQUAL(recorder.records[0].reject_reason, "pos-rival-cap-full");
    }
    {
        LOCK(::cs_main);
        const CBlockIndex* idx2 = chainman.m_blockman.LookupBlockIndex(tip_plus_2_blk->GetHash());
        BOOST_REQUIRE(idx2 != nullptr);
        BOOST_CHECK_EQUAL(idx2->nStatus & BLOCK_HAVE_DATA, 0U);
        BOOST_CHECK_EQUAL(idx2->nStatus & BLOCK_FAILED_MASK, 0U);
        BOOST_CHECK_EQUAL(chainman.PosTrackedRivalBlocksForTesting(), 3U);
    }
    BOOST_CHECK_EQUAL(chainman.m_blockman.CalculateCurrentUsage(), usage_before);
    BOOST_CHECK_EQUAL(chainman.m_blockman.GetBlockFileInfo(0)->nSize, blk0_size_before);
    BOOST_CHECK(!peer.fDisconnect);

    // 2. Unsolicited tip + 2 CMPCTBLOCK with a missing tx installs a partialBlock entry in
    // mapBlocksInFlight and sends GETBLOCKTXN. An immediate full BLOCK for that hash must
    // NOT be treated as an explicitly requested full block and must be rejected pre-write
    // with BLOCK_RECENT_CONSENSUS_CHANGE / "pos-rival-cap-full" and 0-byte disk growth.
    recorder.records.clear();
    auto getblocktxn_bytes = [&peer]() {
        CNodeStats stats;
        peer.CopyStats(stats);
        return stats.mapSendBytesPerMsgCmd[NetMsgType::GETBLOCKTXN];
    };
    const uint64_t getblocktxn_before = getblocktxn_bytes();
    DeliverCmpctBlockFromPeer(peerman, peer, tip_plus_2_missing_tx_blk);
    SyncWithValidationInterfaceQueue();
    BOOST_CHECK_GT(getblocktxn_bytes(), getblocktxn_before);
    BOOST_CHECK(recorder.records.empty());
    {
        LOCK(::cs_main);
        const CBlockIndex* idx2_missing = chainman.m_blockman.LookupBlockIndex(tip_plus_2_missing_tx_blk->GetHash());
        BOOST_REQUIRE(idx2_missing != nullptr);
        BOOST_CHECK_EQUAL(idx2_missing->nStatus & BLOCK_HAVE_DATA, 0U);
    }
    DeliverBlockFromPeer(peerman, peer, tip_plus_2_missing_tx_blk, /*request_first=*/false);
    SyncWithValidationInterfaceQueue();
    {
        LOCK(peer.cs_sendProcessing);
        peerman.SendMessages(&peer);
    }
    BOOST_CHECK_EQUAL(recorder.records.size(), 1U);
    if (!recorder.records.empty()) {
        BOOST_CHECK_EQUAL(recorder.records[0].hash, tip_plus_2_missing_tx_blk->GetHash());
        BOOST_CHECK_EQUAL(recorder.records[0].result, BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE);
        BOOST_CHECK_EQUAL(recorder.records[0].reject_reason, "pos-rival-cap-full");
    }
    {
        LOCK(::cs_main);
        const CBlockIndex* idx2_missing = chainman.m_blockman.LookupBlockIndex(tip_plus_2_missing_tx_blk->GetHash());
        BOOST_REQUIRE(idx2_missing != nullptr);
        BOOST_CHECK_EQUAL(idx2_missing->nStatus & BLOCK_HAVE_DATA, 0U);
        BOOST_CHECK_EQUAL(idx2_missing->nStatus & BLOCK_FAILED_MASK, 0U);
        BOOST_CHECK_EQUAL(chainman.PosTrackedRivalBlocksForTesting(), 3U);
    }
    BOOST_CHECK_EQUAL(chainman.m_blockman.CalculateCurrentUsage(), usage_before);
    BOOST_CHECK_EQUAL(chainman.m_blockman.GetBlockFileInfo(0)->nSize, blk0_size_before);
    BOOST_CHECK(!peer.fDisconnect);

    // 3. A genuinely requested full BLOCK (FetchBlock -> partialBlock == nullptr) at tip + 2
    // must reject unsolicited delivery from a different peer while allowing the requested
    // peer to bypass the saturated cap and store the body pending tip + 1.
    {
        const CBlockIndex* idx_req =
            WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(tip_plus_2_req_blk->GetHash()));
        BOOST_REQUIRE(idx_req != nullptr);
        (void)peerman.FetchBlock(peer_req.GetId(), *idx_req);
    }
    recorder.records.clear();
    DeliverBlockFromPeer(peerman, peer, tip_plus_2_req_blk, /*request_first=*/false);
    SyncWithValidationInterfaceQueue();
    BOOST_CHECK_EQUAL(recorder.records.size(), 1U);
    if (!recorder.records.empty()) {
        BOOST_CHECK_EQUAL(recorder.records[0].hash, tip_plus_2_req_blk->GetHash());
        BOOST_CHECK_EQUAL(recorder.records[0].result, BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE);
        BOOST_CHECK_EQUAL(recorder.records[0].reject_reason, "pos-rival-cap-full");
    }
    {
        LOCK(::cs_main);
        const CBlockIndex* idx_req = chainman.m_blockman.LookupBlockIndex(tip_plus_2_req_blk->GetHash());
        BOOST_REQUIRE(idx_req != nullptr);
        BOOST_CHECK_EQUAL(idx_req->nStatus & BLOCK_HAVE_DATA, 0U);
        BOOST_CHECK_EQUAL(idx_req->nStatus & BLOCK_FAILED_MASK, 0U);
        BOOST_CHECK_EQUAL(chainman.PosTrackedRivalBlocksForTesting(), 3U);
    }
    BOOST_CHECK_EQUAL(chainman.m_blockman.CalculateCurrentUsage(), usage_before);
    BOOST_CHECK_EQUAL(chainman.m_blockman.GetBlockFileInfo(0)->nSize, blk0_size_before);
    BOOST_CHECK(!peer.fDisconnect);

    recorder.records.clear();
    DeliverBlockFromPeer(peerman, peer_req, tip_plus_2_req_blk, /*request_first=*/false);
    SyncWithValidationInterfaceQueue();
    BOOST_CHECK(recorder.records.empty());
    {
        LOCK(::cs_main);
        const CBlockIndex* idx_req = chainman.m_blockman.LookupBlockIndex(tip_plus_2_req_blk->GetHash());
        BOOST_REQUIRE(idx_req != nullptr);
        BOOST_CHECK((idx_req->nStatus & BLOCK_HAVE_DATA) != 0);
        BOOST_CHECK_EQUAL(idx_req->nStatus & BLOCK_FAILED_MASK, 0U);
        BOOST_CHECK_EQUAL(chainman.PosTrackedRivalBlocksForTesting(), 3U);
    }
    BOOST_CHECK(!peer_req.fDisconnect);

    // 4. A valid direct tip + 1 CMPCTBLOCK under the same saturated cap must still be
    // accepted via the direct tip-extension bypass and advance ActiveChain().Tip()
    // through tip + 1 to the already-stored requested tip + 2 block.
    DeliverCmpctBlockFromPeer(peerman, peer, tip_plus_1_blk);
    SyncWithValidationInterfaceQueue();
    {
        LOCK(peer.cs_sendProcessing);
        peerman.SendMessages(&peer);
    }
    {
        LOCK(peer_req.cs_sendProcessing);
        peerman.SendMessages(&peer_req);
    }
    {
        LOCK(::cs_main);
        const CBlockIndex* idx1 = chainman.m_blockman.LookupBlockIndex(tip_plus_1_blk->GetHash());
        const CBlockIndex* idx_req = chainman.m_blockman.LookupBlockIndex(tip_plus_2_req_blk->GetHash());
        BOOST_REQUIRE(idx1 != nullptr);
        BOOST_REQUIRE(idx_req != nullptr);
        BOOST_CHECK((idx1->nStatus & BLOCK_HAVE_DATA) != 0);
        BOOST_CHECK((idx_req->nStatus & BLOCK_HAVE_DATA) != 0);
        BOOST_CHECK_EQUAL(chainman.ActiveChain().Tip(), idx_req);
        BOOST_CHECK_EQUAL(chainman.PosTrackedRivalBlocksForTesting(), 3U);
        for (const CBlockIndex* r : rival) {
            BOOST_CHECK((r->nStatus & BLOCK_HAVE_DATA) != 0);
        }
    }
    BOOST_CHECK(!peer.fDisconnect);
    BOOST_CHECK(!peer_req.fDisconnect);

    UnregisterValidationInterface(&recorder);
    UnregisterValidationInterface(&peerman);
    peerman.FinalizeNode(peer_req);
    peerman.FinalizeNode(peer);
}

// A full cap admits only a body this node asked the peer for. A compact block
// the peer sent unasked does not become one when its transactions are fetched;
// one that answers a request, or whose failure made this node ask for the full
// block, does.
BOOST_AUTO_TEST_CASE(cap_full_tells_requested_compact_blocks_apart)
{
    struct MockTimeGuard {
        ~MockTimeGuard() { SetMockTime(0); }
    } mock_time_guard;

    ChainstateManager& chainman = *Assert(m_node.chainman);
    PeerManager& peerman = *Assert(m_node.peerman);
    const uint256 fork_hash = ConnectActiveChain(1);       // height 1
    const uint256 active_tip_hash = ConnectActiveChain(4); // height 5

    WITH_LOCK(::cs_main, chainman.PosSetRivalTrackingCapsForTesting(/*max_per_peer=*/3, /*max_total=*/3));
    (void)BuildAndStoreBranch(/*peer_id=*/5, fork_hash, /*len=*/3, /*valid_blocks=*/true);

    // Three tip + 2 blocks, each with a transaction the mempool does not have.
    const auto tip_plus_1_blk = MakeBlock(active_tip_hash, /*valid=*/true);
    const auto unasked_blk = MakeBlock(tip_plus_1_blk->GetHash(), /*valid=*/false);
    const auto asked_blk = MakeBlock(tip_plus_1_blk->GetHash(), /*valid=*/false);
    const auto fallback_blk = MakeBlock(tip_plus_1_blk->GetHash(), /*valid=*/false);
    SetMockTime(WITH_LOCK(::cs_main, return chainman.ActiveChain().Tip()->GetBlockTime()));

    in_addr addr_raw{};
    addr_raw.s_addr = htonl(0x7f000028);
    const ServiceFlags services{NODE_NETWORK | NODE_WITNESS};
    CNode peer{
        /*id=*/40,
        /*nLocalServicesIn=*/services,
        /*sock=*/nullptr,
        /*addrIn=*/CAddress{CService{CNetAddr{addr_raw}, 8333}, services},
        /*nKeyedNetGroupIn=*/40,
        /*nLocalHostNonceIn=*/0,
        /*addrBindIn=*/CAddress{},
        /*addrNameIn=*/std::string{},
        /*conn_type_in=*/ConnectionType::INBOUND,
        /*inbound_onion=*/false};
    HandshakePeer(peerman, peer);
    EnableCompactBlocks(peerman, peer);
    RegisterValidationInterface(&peerman);

    const auto index_of = [&](const std::shared_ptr<const CBlock>& blk) {
        const CBlockIndex* idx = WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(blk->GetHash()));
        BOOST_REQUIRE(idx != nullptr);
        return idx;
    };
    const auto has_body = [&](const std::shared_ptr<const CBlock>& blk) {
        const CBlockIndex* idx = index_of(blk);
        return WITH_LOCK(::cs_main, return (idx->nStatus & BLOCK_HAVE_DATA) != 0);
    };
    const auto getdata_bytes = [&peer] {
        CNodeStats stats;
        peer.CopyStats(stats);
        return stats.mapSendBytesPerMsgCmd[NetMsgType::GETDATA];
    };

    DeliverCmpctBlockFromPeer(peerman, peer, unasked_blk);
    DeliverBlockTxnFromPeer(peerman, peer, unasked_blk->GetHash(), unasked_blk->vtx[1]);
    BOOST_CHECK(!has_body(unasked_blk));

    (void)peerman.FetchBlock(peer.GetId(), *index_of(asked_blk));
    DeliverCmpctBlockFromPeer(peerman, peer, asked_blk);
    BOOST_CHECK(!has_body(asked_blk));
    DeliverBlockTxnFromPeer(peerman, peer, asked_blk->GetHash(), asked_blk->vtx[1]);
    BOOST_CHECK(has_body(asked_blk));

    // Transactions of another block do not fit, so the full block is asked for.
    DeliverCmpctBlockFromPeer(peerman, peer, fallback_blk);
    const uint64_t getdata_before = getdata_bytes();
    DeliverBlockTxnFromPeer(peerman, peer, fallback_blk->GetHash(), asked_blk->vtx[1]);
    BOOST_CHECK_GT(getdata_bytes(), getdata_before);
    BOOST_CHECK(!has_body(fallback_blk));
    DeliverBlockFromPeer(peerman, peer, fallback_blk, /*request_first=*/false);
    BOOST_CHECK(has_body(fallback_blk));

    SyncWithValidationInterfaceQueue();
    UnregisterValidationInterface(&peerman);
    peerman.FinalizeNode(peer);
}

BOOST_AUTO_TEST_CASE(outbound_and_certified_reserve_headroom)
{
    struct CertResetGuard {
        ~CertResetGuard() { PosCertificateService::GetInstance().ResetForTesting(); }
    } cert_guard;

    ChainstateManager& chainman = *Assert(m_node.chainman);
    const uint256 fork_hash = ConnectActiveChain(1); // height 1
    (void)ConnectActiveChain(3);                     // height 4

    // Reserve 2 of 6 global rival slots for outbound peers and certified blocks.
    // Inbound peers may use at most 6 - 2 = 4 unique rival blocks.
    WITH_LOCK(::cs_main, chainman.PosSetRivalTrackingCapsForTesting(/*max_per_peer=*/4, /*max_total=*/6, /*outbound_reserved=*/2));
    WITH_LOCK(::cs_main, chainman.PosNotePeerOutbound(/*peer_id=*/10, /*is_outbound=*/true));

    // Inbound peers 1 and 2 fill the 4-block inbound quota (2 blocks each).
    (void)BuildAndStoreBranch(/*peer_id=*/1, fork_hash, /*len=*/2, /*valid_blocks=*/true);
    (void)BuildAndStoreBranch(/*peer_id=*/2, fork_hash, /*len=*/2, /*valid_blocks=*/true);
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.PosTrackedRivalBlocksForTesting()), 4U);

    // A third inbound peer sending an uncertified rival block must be refused
    // so it cannot encroach on the reserved outbound/certified headroom.
    const auto inbound_overflow = MakeBlock(fork_hash, /*valid=*/true);
    (void)StoreFromPeer(/*peer_id=*/3, inbound_overflow, /*expect_stored=*/false);
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.PosTrackedRivalBlocksForTesting()), 4U);

    // An outbound peer uses the reserved headroom even while inbound quota is full.
    const auto out_blk = MakeBlock(fork_hash, /*valid=*/true);
    (void)StoreFromPeer(/*peer_id=*/10, out_blk, /*expect_stored=*/true);
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.PosTrackedRivalBlocksForTesting()), 5U);

    // An inbound peer delivering a block with a verified quorum certificate also
    // uses the reserved headroom up to max_total.
    const auto cert_blk = MakeBlock(fork_hash, /*valid=*/true);
    PosCertificateService::GetInstance().InjectVerifiedCertForTesting(
        cert_blk->GetBlockHeader(), /*height=*/2, /*signer_count=*/1);
    BOOST_REQUIRE(PosCertificateService::GetInstance().HasVerifiedCertificate(cert_blk->GetHash()));
    (void)StoreFromPeer(/*peer_id=*/4, cert_blk, /*expect_stored=*/true);
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.PosTrackedRivalBlocksForTesting()), 6U);

    // Once max_total is completely full, even an outbound peer is capped.
    const auto out_overflow = MakeBlock(fork_hash, /*valid=*/true);
    (void)StoreFromPeer(/*peer_id=*/10, out_overflow, /*expect_stored=*/false);
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.PosTrackedRivalBlocksForTesting()), 6U);
}

BOOST_AUTO_TEST_CASE(outbound_branch_walked_before_inbound)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    const uint256 deep_fork = ConnectActiveChain(1);    // height 1
    const uint256 shallow_fork = ConnectActiveChain(1); // height 2
    const uint256 final_hash = ConnectActiveChain(1);   // height 3 (finalized point)

    // Inbound peer 1 announces a shallower invalid fork (fork height 2 -> height 4).
    (void)BuildAndStoreBranch(/*peer_id=*/1, shallow_fork, /*len=*/2, /*valid_blocks=*/false);

    // Outbound peer 2 announces a deeper valid fork (fork height 1 -> height 4).
    WITH_LOCK(::cs_main, chainman.PosNotePeerOutbound(/*peer_id=*/2, /*is_outbound=*/true));
    const std::vector<CBlockIndex*> outbound_branch =
        BuildAndStoreBranch(/*peer_id=*/2, deep_fork, /*len=*/3, /*valid_blocks=*/true);

    InvalidCheckCounter counter;
    RegisterValidationInterface(&counter);
    const PosRivalVerdict verdict =
        PosVerifyRivalBranches(chainman, /*final_height=*/3, final_hash, /*required_height=*/4, /*budget_ms=*/1000);
    SyncWithValidationInterfaceQueue();
    UnregisterValidationInterface(&counter);

    // Outbound peer 2's branch must be walked first and produce valid evidence
    // without touching inbound peer 1's shallower invalid branch.
    BOOST_REQUIRE(verdict.certified != nullptr);
    BOOST_CHECK_EQUAL(verdict.certified->GetBlockHash(), outbound_branch.back()->GetBlockHash());
    BOOST_CHECK_EQUAL(counter.invalid_count, 0);
}

BOOST_AUTO_TEST_CASE(deeper_outbound_no_evidence_falls_through_to_shallower_inbound_across_budgets)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    const uint256 deep_fork = ConnectActiveChain(1);    // height 1
    const uint256 mid_fork = ConnectActiveChain(1);     // height 2
    const uint256 shallow_fork = ConnectActiveChain(1); // height 3
    const uint256 final_hash = ConnectActiveChain(1);   // height 4 (finalized point)

    // Deeper outbound peer 10 connects cleanly to height 5 without quorum evidence (sub-quorum / escape).
    WITH_LOCK(::cs_main, chainman.PosNotePeerOutbound(/*peer_id=*/10, /*is_outbound=*/true));
    const std::vector<CBlockIndex*> outbound_no_quorum =
        BuildAndStoreBranch(/*peer_id=*/10, deep_fork, /*len=*/4, /*valid_blocks=*/true);
    {
        LOCK(::cs_main);
        outbound_no_quorum.back()->m_pos_countersigs = 0;
    }

    // Second outbound peer 11 at height 2 -> 5 fails ConnectBlock midway.
    WITH_LOCK(::cs_main, chainman.PosNotePeerOutbound(/*peer_id=*/11, /*is_outbound=*/true));
    (void)BuildAndStoreBranch(/*peer_id=*/11, mid_fork, /*len=*/3, /*valid_blocks=*/false);

    // Shallower inbound peer 1 at height 3 -> 5 carries valid quorum evidence.
    const std::vector<CBlockIndex*> inbound_valid =
        BuildAndStoreBranch(/*peer_id=*/1, shallow_fork, /*len=*/2, /*valid_blocks=*/true);

    // Drive reconciliation across multiple bounded polling budgets (2 steps per poll).
    g_pos_reconcile_steps_per_poll = 2;
    InvalidCheckCounter counter;
    RegisterValidationInterface(&counter);
    PosRivalVerdict verdict;
    int polls = 0;
    for (; polls < 20 && verdict.certified == nullptr; ++polls) {
        verdict = PosVerifyRivalBranches(chainman, /*final_height=*/4, final_hash, /*required_height=*/5, /*budget_ms=*/1000);
    }
    SyncWithValidationInterfaceQueue();
    UnregisterValidationInterface(&counter);

    BOOST_CHECK_GT(polls, 1);
    BOOST_REQUIRE(verdict.certified != nullptr);
    BOOST_CHECK_EQUAL(verdict.certified->GetBlockHash(), inbound_valid.back()->GetBlockHash());
    BOOST_CHECK_EQUAL(counter.invalid_count, 1);
}

BOOST_AUTO_TEST_CASE(failed_inbound_admission_under_occupied_reserve_rolls_back_cleanly)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    const uint256 fork_hash = ConnectActiveChain(1); // height 1
    (void)ConnectActiveChain(3);                     // height 4

    // Effective inbound cap = 6 - 2 = 4 unique blocks; per-peer cap = 4.
    WITH_LOCK(::cs_main, chainman.PosSetRivalTrackingCapsForTesting(/*max_per_peer=*/4, /*max_total=*/6, /*outbound_reserved=*/2));
    WITH_LOCK(::cs_main, chainman.PosNotePeerOutbound(/*peer_id=*/10, /*is_outbound=*/true));

    // Inbound peer 1 stores a 3-block branch; peer 2 shares its first 2 blocks, leaving only b1[2] unique to peer 1.
    const std::vector<CBlockIndex*> b1 =
        BuildAndStoreBranch(/*peer_id=*/1, fork_hash, /*len=*/3, /*valid_blocks=*/true);
    WITH_LOCK(::cs_main, chainman.PosNotePeerAnnouncement(/*peer_id=*/2, b1[1], /*from_requested_block=*/false));
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.PosTrackedRivalBlocksForTesting()), 3U);

    // Outbound peer 10 stores 2 blocks, occupying reserved headroom (total tracked = 5 >= inbound cap 4).
    (void)BuildAndStoreBranch(/*peer_id=*/10, fork_hash, /*len=*/2, /*valid_blocks=*/true);
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.PosTrackedRivalBlocksForTesting()), 5U);

    // Peer 1 announces a new rival branch header (moving peer 1's tip off b1[2]) and tries to store its body.
    // Bringing total 5 strictly below effective_total 4 requires 2 unique victims, while peer 1 has only 1 (b1[2]).
    const auto new_blk = MakeBlock(fork_hash, /*valid=*/true);
    CBlockIndex* const new_idx = WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(new_blk->GetHash()));
    BOOST_REQUIRE(new_idx != nullptr);
    WITH_LOCK(::cs_main, chainman.PosNotePeerAnnouncement(/*peer_id=*/1, new_idx, /*from_requested_block=*/false));

    (void)StoreFromPeer(/*peer_id=*/1, new_blk, /*expect_stored=*/false);

    // Failed admission MUST leave all prior attributions and stored bodies 100% intact.
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.PosTrackedRivalBlocksForTesting()), 5U);
    {
        LOCK(::cs_main);
        for (const CBlockIndex* blk_idx : b1) {
            BOOST_CHECK((blk_idx->nStatus & BLOCK_HAVE_DATA) != 0);
        }
        BOOST_CHECK_EQUAL(chainman.PosGetBlockBodySupplier(b1[2]), 1);
    }

    // Also check per-peer cap rollback: raise max_total to 8 (effective inbound = 6, so unique quota passes),
    // tighten max_per_peer to 2 while peer 1 holds 3 blocks and moves tip back to b1[2] (0 off-branch victims!).
    WITH_LOCK(::cs_main, chainman.PosSetRivalTrackingCapsForTesting(/*max_per_peer=*/2, /*max_total=*/8, /*outbound_reserved=*/2));
    const auto child_of_b1 = MakeBlock(b1[2]->GetBlockHash(), /*valid=*/true);
    CBlockIndex* const child_idx = WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(child_of_b1->GetHash()));
    BOOST_REQUIRE(child_idx != nullptr);
    WITH_LOCK(::cs_main, chainman.PosNotePeerAnnouncement(/*peer_id=*/1, child_idx, /*from_requested_block=*/false));
    (void)StoreFromPeer(/*peer_id=*/1, child_of_b1, /*expect_stored=*/false);
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainman.PosTrackedRivalBlocksForTesting()), 5U);
    {
        LOCK(::cs_main);
        for (const CBlockIndex* blk_idx : b1) {
            BOOST_CHECK((blk_idx->nStatus & BLOCK_HAVE_DATA) != 0);
        }
    }
}

BOOST_AUTO_TEST_CASE(deep_branch_undo_or_memory_failure_does_not_starve_shallower_rival)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    CChainState& chainstate = chainman.ActiveChainstate();

    const uint256 deep_fork = ConnectActiveChain(1);    // height 1
    const uint256 mid_hash = ConnectActiveChain(1);     // height 2
    const uint256 shallow_fork = ConnectActiveChain(1); // height 3
    const uint256 final_hash = ConnectActiveChain(1);   // height 4 (finalized point)

    // Priority outbound peer 10 announces a deep branch (fork height 1 -> height 5) with 80 outputs in its last block
    // so connecting that deep branch consumes substantially more scratch coins-cache memory than a 2-block branch.
    WITH_LOCK(::cs_main, chainman.PosNotePeerOutbound(/*peer_id=*/10, /*is_outbound=*/true));
    std::vector<CBlockIndex*> deep_branch =
        BuildAndStoreBranch(/*peer_id=*/10, deep_fork, /*len=*/3, /*valid_blocks=*/true);
    {
        auto heavy_tmpl = BlockAssembler(chainstate, *m_node.mempool, Params())
                              .CreateNewBlock(CScript{} << (++m_nonce_tag) << OP_TRUE);
        auto heavy_blk = std::make_shared<CBlock>(heavy_tmpl->block);
        heavy_blk->hashPrevBlock = deep_branch.back()->GetBlockHash();
        heavy_blk->nTime = ++m_time_cursor;
        const CBlockIndex* prev_idx = deep_branch.back();
        CMutableTransaction cb(*heavy_blk->vtx[0]);
        cb.vout.resize(82);
        cb.witness.vtxoutwit.resize(82);
        const CAmount each = cb.vout[0].nValue.GetAmount() / 81;
        cb.vout[0].nValue = 0;
        for (size_t k = 1; k < 82; ++k) {
            cb.vout[k].scriptPubKey = P2WSH_OP_TRUE;
            cb.vout[k].nValue = each;
        }
        cb.witness.vtxinwit.resize(1);
        cb.witness.vtxinwit[0].scriptWitness.SetNull();
        cb.vin[0].scriptSig = CScript{} << (prev_idx->nHeight + 1) << (++m_nonce_tag) << OP_0;
        heavy_blk->vtx[0] = MakeTransactionRef(std::move(cb));
        GenerateCoinbaseCommitment(*heavy_blk, prev_idx, Params().GetConsensus());
        heavy_blk->hashMerkleRoot = BlockMerkleRoot(*heavy_blk);
        while (!CheckProofOfWork(heavy_blk->GetHash(), heavy_blk->nBits, Params().GetConsensus())) {
            ++heavy_blk->nNonce;
        }
        BlockValidationState hs;
        BOOST_REQUIRE(chainman.ProcessNewBlockHeaders({heavy_blk->GetBlockHeader()}, hs, Params()));
        deep_branch.push_back(StoreFromPeer(/*peer_id=*/10, heavy_blk, /*expect_stored=*/true));
    }

    // Inbound peer 1 announces an independently reachable shallower branch (fork height 3 -> height 5).
    const std::vector<CBlockIndex*> shallow_branch =
        BuildAndStoreBranch(/*peer_id=*/1, shallow_fork, /*len=*/2, /*valid_blocks=*/true);

    // 1. Missing historical undo data on active block at height 2 (needed ONLY for deep_fork at height 1,
    // NOT for shallow_fork at height 3!): LowerBase failure on height 2 MUST NOT drop shallow_branch!
    {
        CBlockIndex* mid_idx = WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(mid_hash));
        BOOST_REQUIRE(mid_idx != nullptr);
        uint32_t saved_status = 0;
        unsigned int saved_undo_pos = 0;
        {
            LOCK(::cs_main);
            saved_status = mid_idx->nStatus;
            saved_undo_pos = mid_idx->nUndoPos;
            mid_idx->nStatus &= ~BLOCK_HAVE_UNDO;
            mid_idx->nUndoPos = 0;
        }
        struct RestoreUndo {
            CBlockIndex* idx;
            uint32_t st;
            unsigned int upos;
            ~RestoreUndo()
            {
                LOCK(::cs_main);
                idx->nStatus = st;
                idx->nUndoPos = upos;
            }
        } restore_undo{mid_idx, saved_status, saved_undo_pos};

        PosResetRivalVerifierForTesting();
        const PosRivalVerdict v_undo =
            PosVerifyRivalBranches(chainman, /*final_height=*/4, final_hash, /*required_height=*/5, /*budget_ms=*/1000);
        BOOST_REQUIRE(v_undo.certified != nullptr);
        BOOST_CHECK_EQUAL(v_undo.certified->GetBlockHash(), shallow_branch.back()->GetBlockHash());
    }

    // 2. Scratch-memory cap exceeded on deep priority branch (m_coinstip_cache_size_bytes sized so unwinding 1 block +
    // connecting 2 light blocks fits easily, while unwinding 3 blocks + connecting the 82-output deep block exceeds cap):
    // deep_branch over-memory failure MUST NOT impose a global DropPass/backoff that starves shallow_branch!
    {
        const size_t saved_cache_cap = WITH_LOCK(::cs_main, return chainstate.m_coinstip_cache_size_bytes);
        struct RestoreCap {
            CChainState* cs;
            size_t cap;
            ~RestoreCap()
            {
                LOCK(::cs_main);
                cs->m_coinstip_cache_size_bytes = cap;
            }
        } restore_cap{&chainstate, saved_cache_cap};

        {
            LOCK(::cs_main);
            chainstate.m_coinstip_cache_size_bytes = 3000;
        }
        PosResetRivalVerifierForTesting();
        PosRivalVerdict v_mem =
            PosVerifyRivalBranches(chainman, /*final_height=*/4, final_hash, /*required_height=*/5, /*budget_ms=*/1000);
        if (!v_mem.certified) {
            v_mem = PosVerifyRivalBranches(chainman, /*final_height=*/4, final_hash, /*required_height=*/5, /*budget_ms=*/1000);
        }
        BOOST_REQUIRE(v_mem.certified != nullptr);
        BOOST_CHECK_EQUAL(v_mem.certified->GetBlockHash(), shallow_branch.back()->GetBlockHash());
    }
}

BOOST_AUTO_TEST_SUITE_END()
