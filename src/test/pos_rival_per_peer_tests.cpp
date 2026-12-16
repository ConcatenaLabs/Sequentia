// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <boost/test/unit_test.hpp>

#include <anchor.h>
#include <chainparams.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <node/miner.h>
#include <pos.h>
#include <pow.h>
#include <script/script.h>
#include <test/util/script.h>
#include <test/util/setup_common.h>
#include <validation.h>
#include <validationinterface.h>

#include <memory>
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

    CBlockIndex* StoreFromPeer(int64_t peer_id, const std::shared_ptr<const CBlock>& blk)
    {
        ChainstateManager& chainman = *Assert(m_node.chainman);
        PosP2PBlockSenderScope sender(peer_id);
        LOCK(::cs_main);
        BlockValidationState state;
        CBlockIndex* pindex = nullptr;
        bool new_block = false;
        BOOST_REQUIRE(chainman.ActiveChainstate().AcceptBlock(blk, state, &pindex, /*fRequested=*/true, nullptr, &new_block));
        BOOST_REQUIRE(pindex != nullptr);
        BOOST_REQUIRE(pindex->nStatus & BLOCK_HAVE_DATA);
        pindex->m_pos_countersigs = 1;
        if (peer_id >= 0) {
            chainman.PosNotePeerBlockDelivered(peer_id, pindex, /*was_requested=*/false);
        }
        return pindex;
    }

    std::vector<CBlockIndex*> BuildAndStoreBranch(int64_t peer_id, const uint256& fork_hash, int len, bool valid_blocks)
    {
        std::vector<CBlockIndex*> indices;
        uint256 prev = fork_hash;
        for (int i = 0; i < len; ++i) {
            auto blk = MakeBlock(prev, valid_blocks);
            indices.push_back(StoreFromPeer(peer_id, blk));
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

BOOST_AUTO_TEST_SUITE_END()
