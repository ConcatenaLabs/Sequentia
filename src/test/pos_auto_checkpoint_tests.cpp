// Distributed under the MIT software license, see COPYING.
#include <anchor.h>
#include <chain.h>
#include <chainparams.h>
#include <consensus/consensus.h>
#include <pos.h>
#include <pos_auto_checkpoint.h>
#include <pos_finality_forkchoice.h>
#include <pos_finality_store.h>
#include <test/util/setup_common.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

namespace {
constexpr int DEPTH = 2016;

struct AutoCheckpointSetup : TestChain100Setup {
    ChainstateManager& manager{*m_node.chainman};
    CChain& active{WITH_LOCK(cs_main, return std::ref(manager.ActiveChain())).get()};
    CBlockIndex* const base{WITH_LOCK(cs_main, return active.Tip())};
    const bool pos{g_con_pos}, anchors{g_con_bitcoin_anchor}, validate{g_validate_anchor};
    const int activation{g_pos_finality_height}, depth{g_pos_auto_checkpoint_depth};
    uint32_t created{0};
    int bitcoin{0};

    AutoCheckpointSetup()
    {
        g_con_pos = g_con_bitcoin_anchor = g_validate_anchor = true;
        g_pos_finality_height = base->nHeight + 1;
        SetAnchorStandingJudgeForTesting([](const auto& refs) {
            return std::vector<AnchorStanding>(refs.size(), AnchorStanding::Standing);
        });
        Bitcoin(1000);
    }
    ~AutoCheckpointSetup()
    {
        LOCK(cs_main);
        active.SetTip(base);
        g_con_pos = pos;
        g_con_bitcoin_anchor = anchors;
        g_validate_anchor = validate;
        g_pos_finality_height = activation;
        g_pos_auto_checkpoint_depth = depth;
        SetMainchainValidatedTipForTesting({}, -1, {});
        SetAnchorStandingJudgeForTesting({});
    }
    void Bitcoin(int height)
    {
        bitcoin = height;
        SetMainchainValidatedTipForTesting(uint256{1}, height, uint256{1}, /*continuous=*/true);
    }
    //! A block anchored to the Bitcoin tip.
    CBlockIndex* Add(CBlockIndex* parent) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        CBlockHeader header;
        header.hashPrevBlock = parent->GetBlockHash();
        header.nTime = parent->nTime + 1 + created++;
        header.nBits = parent->nBits;
        CBlockIndex* b = manager.m_blockman.AddToBlockIndex(header);
        b->RaiseValidity(BLOCK_VALID_TRANSACTIONS);
        b->m_anchor_height = bitcoin;
        b->m_anchor_hash = uint256{1};
        return b;
    }
    void Finalize(const CBlockIndex& b) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        PosFinalProof proof;
        proof.height = b.nHeight;
        proof.epoch = b.finality_epoch;
        proof.block = b.GetBlockHash();
        proof.parent = b.pprev->GetBlockHash();
        proof.signers = {1, {1}};
        proof.sig.resize(96);
        BOOST_REQUIRE(manager.FinalityStores().final.Put(proof));
    }
    //! The scheduler's tick, with every anchor verdict at hand.
    void Update() EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        PosCurrentFork(manager);
        PosUpdateAutoCheckpoint(manager);
    }
    //! Extend the active chain by one final block.
    CBlockIndex* Extend() EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        CBlockIndex* b = Add(active.Tip());
        active.SetTip(b);
        Finalize(*b);
        Update();
        return b;
    }
    int Limit() EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        const CBlockIndex* b = PosAutoCheckpointLimit(manager);
        return b ? b->nHeight : -1;
    }
    const PosAutoCheckpointState& State() EXCLUSIVE_LOCKS_REQUIRED(cs_main) { return PosAutoCheckpoint(manager.FinalityStores()); }
    //! Drop everything held in memory, as a restart does.
    void Reload() EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        manager.FinalityStores().auto_checkpoint.reset();
        PosInvalidateFork(manager.FinalityStores());
    }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(pos_auto_checkpoint_tests, AutoCheckpointSetup)

BOOST_AUTO_TEST_CASE(period_is_the_stake_lock_and_fixed)
{
    for (const auto& chain : {CBaseChainParams::SEQUENTIA, CBaseChainParams::TESTNET}) {
        BOOST_CHECK_EQUAL(CreateChainParams(ArgsManager{}, chain)->GetConsensus().pos_unbond_anchor_depth, DEFAULT_POS_AUTO_CHECKPOINT_DEPTH);
        ArgsManager args;
        args.ForceSetArg("-posautocheckpointdepth", "100");
        BOOST_CHECK_THROW(CreateChainParams(args, chain), std::runtime_error);
    }
    SelectParams(CBaseChainParams::REGTEST);
}

// A rival final branch wins on height until the block it leaves out has been
// final here for the whole period, and never afterwards.
BOOST_AUTO_TEST_CASE(rival_final_branch_below_and_above_the_limit)
{
    LOCK(cs_main);
    CBlockIndex* const first = Extend();
    const int seen = bitcoin;
    Bitcoin(seen + 1);
    CBlockIndex* const second = Extend();
    CBlockIndex* low = Add(base);
    for (int i = 0; i < 5; ++i) low = Add(low);
    Finalize(*low);
    CBlockIndex* high = Add(second);
    for (int i = 0; i < 9; ++i) high = Add(high);

    Bitcoin(seen + DEPTH - 1);
    CBlockIndex* tip = Extend();
    BOOST_CHECK_EQUAL(Limit(), -1);
    BOOST_CHECK(!PosAutoCheckpointRefuses(manager, *low));
    BOOST_CHECK(PosCurrentFork(manager).best == low);

    Bitcoin(seen + DEPTH);
    tip = Extend();
    BOOST_CHECK_EQUAL(Limit(), first->nHeight);
    BOOST_CHECK_EQUAL(State().checkpoint->bitcoin, seen);
    BOOST_CHECK(PosAutoCheckpointRefuses(manager, *low));
    BOOST_CHECK(PosAutoCheckpointRefuses(manager, *low->GetAncestor(first->nHeight)));
    BOOST_CHECK(PosCurrentFork(manager).best == tip);
    BOOST_CHECK(PosCurrentFork(manager).conflict_id.empty());
    // A header not in the index yet, at the limit, above it and below it.
    BOOST_CHECK(PosAutoCheckpointRefuses(manager, uint256{7}, *base));
    BOOST_CHECK(PosAutoCheckpointRefuses(manager, uint256{7}, *low));
    BOOST_CHECK(PosAutoCheckpointRefuses(manager, uint256{7}, *base->pprev));
    BOOST_CHECK(!PosAutoCheckpointRefuses(manager, first->GetBlockHash(), *base));
    BOOST_CHECK(!PosAutoCheckpointRefuses(manager, uint256{7}, *first));

    // The branch that leaves above the limit is still judged on its merits.
    BOOST_CHECK(!PosAutoCheckpointRefuses(manager, *high));
    Finalize(*high);
    BOOST_CHECK(PosCurrentFork(manager).best == high);
    // One Bitcoin block later it is below the limit too, whether or not the
    // conflict was settled: the rule does not wait for anybody.
    Bitcoin(seen + DEPTH + 1);
    Extend();
    BOOST_CHECK_EQUAL(Limit(), second->nHeight);
    BOOST_CHECK(!PosAutoCheckpointRefuses(manager, *high));

    g_pos_auto_checkpoint_depth = 0;
    BOOST_CHECK(!PosAutoCheckpointRefuses(manager, *low));
}

// The period runs from what the node saw, not from the depth of the anchors.
BOOST_AUTO_TEST_CASE(synced_history_starts_the_count)
{
    LOCK(cs_main);
    CBlockIndex* old = Add(base);
    Finalize(*old);
    active.SetTip(old);
    // The anchors are far behind Bitcoin: the node is still syncing.
    Bitcoin(bitcoin + 3 * DEPTH);
    Update();
    BOOST_CHECK(State().pending.empty());
    BOOST_CHECK_EQUAL(Limit(), -1);
    // At the tip it takes the first mark, and nothing is locked yet.
    const int seen = bitcoin;
    CBlockIndex* const tip = Extend();
    BOOST_CHECK_EQUAL(State().pending.size(), 1U);
    BOOST_CHECK_EQUAL(Limit(), -1);
    // Bitcoin runs ahead while the node is cut off: still nothing.
    Bitcoin(seen + DEPTH + POS_AUTO_CHECKPOINT_MAX_LAG);
    Update();
    BOOST_CHECK_EQUAL(Limit(), -1);
    Extend();
    BOOST_CHECK_EQUAL(Limit(), tip->nHeight);
}

BOOST_AUTO_TEST_CASE(marks_follow_the_active_chain)
{
    LOCK(cs_main);
    CBlockIndex* const first = Extend();
    Extend(); // same Bitcoin block: no second mark
    BOOST_CHECK_EQUAL(State().pending.size(), 1U);
    const int seen = bitcoin;
    for (int i = 1; i <= 3; ++i) {
        Bitcoin(seen + i);
        Extend();
    }
    BOOST_CHECK_EQUAL(State().pending.size(), 4U);
    // A reorganization drops the marks above the fork; the block that takes
    // their place starts its own count.
    CBlockIndex* rival = Add(first);
    for (int i = 0; i < 9; ++i) rival = Add(rival);
    active.SetTip(rival);
    Finalize(*rival);
    Bitcoin(seen + 4);
    Update();
    BOOST_REQUIRE_EQUAL(State().pending.size(), 2U);
    BOOST_CHECK(State().pending.begin()->second.hash == first->GetBlockHash());
    BOOST_CHECK(State().pending.rbegin()->second.hash == rival->GetBlockHash());
    BOOST_CHECK_EQUAL(State().pending.rbegin()->first, seen + 4);
    Reload();
    BOOST_CHECK_EQUAL(State().pending.size(), 2U);
}

BOOST_AUTO_TEST_CASE(restart_and_reindex_keep_the_limit)
{
    LOCK(cs_main);
    CBlockIndex* const first = Extend();
    CBlockIndex* const rival = Add(base);
    Bitcoin(bitcoin + DEPTH);
    Extend();
    Reload();
    BOOST_CHECK_EQUAL(Limit(), first->nHeight);
    BOOST_CHECK(PosAutoCheckpointRefuses(manager, *rival));
    // During a reindex the checkpoint block has no index entry yet. The block
    // at its height must be that one, and lower blocks cannot be judged.
    auto& saved = PosAutoCheckpoint(manager.FinalityStores()).checkpoint;
    saved->hash = uint256{9};
    BOOST_CHECK(!PosAutoCheckpointLimit(manager));
    BOOST_CHECK(PosAutoCheckpointRefuses(manager, *rival));
    BOOST_CHECK(!PosAutoCheckpointRefuses(manager, uint256{9}, *base));
    BOOST_CHECK(!PosAutoCheckpointRefuses(manager, *base));
    Update();
    BOOST_CHECK(PosAutoCheckpoint(manager.FinalityStores()).checkpoint->hash == uint256{9});
}

// Only Bitcoin moves the limit back, to the last ancestor that stands.
BOOST_AUTO_TEST_CASE(a_failed_anchor_lowers_the_limit)
{
    LOCK(cs_main);
    CBlockIndex* const first = Extend();
    CBlockIndex* const second = Extend();
    Bitcoin(bitcoin + 1);
    CBlockIndex* const third = Extend();
    Bitcoin(bitcoin + DEPTH);
    Extend();
    BOOST_CHECK_EQUAL(Limit(), third->nHeight);
    CBlockIndex* const below = Add(base);
    CBlockIndex* recovery = Add(first);

    // The watcher invalidates second and disconnects back to first.
    active.SetTip(first);
    for (CBlockIndex* b : {second, third}) b->nStatus |= BLOCK_FAILED_VALID;
    BOOST_CHECK_EQUAL(Limit(), first->nHeight);
    BOOST_CHECK(!PosAutoCheckpointRefuses(manager, *recovery));
    BOOST_CHECK(PosAutoCheckpointRefuses(manager, *below));
    Update();
    // Bitcoin returns before anything replaced them: the limit is back.
    for (CBlockIndex* b : {second, third}) b->nStatus &= ~BLOCK_FAILED_MASK;
    BOOST_CHECK_EQUAL(Limit(), third->nHeight);
    BOOST_CHECK(PosAutoCheckpointRefuses(manager, *recovery));

    // This time the chain goes on along another branch, for good.
    for (CBlockIndex* b : {second, third}) b->nStatus |= BLOCK_FAILED_VALID;
    active.SetTip(recovery);
    Update();
    for (CBlockIndex* b : {second, third}) b->nStatus &= ~BLOCK_FAILED_MASK;
    BOOST_CHECK_EQUAL(Limit(), first->nHeight);
    BOOST_CHECK(!PosAutoCheckpointRefuses(manager, *recovery));
    BOOST_CHECK(!PosAutoCheckpointRefuses(manager, *third));
    Reload();
    BOOST_CHECK_EQUAL(Limit(), first->nHeight);
    BOOST_CHECK(PosAutoCheckpointRefuses(manager, *below));
}

BOOST_AUTO_TEST_SUITE_END()
