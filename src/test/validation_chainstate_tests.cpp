// Copyright (c) 2020-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
#include <chainparams.h>
#include <pos.h>
#include <random.h>
#include <uint256.h>
#include <consensus/validation.h>
#include <consensus/consensus.h>
#include <node/blockstorage.h>
#include <sync.h>
#include <rpc/blockchain.h>
#include <script/script.h>
#include <test/util/chainstate.h>
#include <test/util/setup_common.h>
#include <util/time.h>
#include <validation.h>
#include <validationinterface.h>

#include <atomic>
#include <functional>
#include <memory>
#include <vector>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(validation_chainstate_tests, TestingSetup)

//! Test resizing coins-related CChainState caches during runtime.
//!
BOOST_AUTO_TEST_CASE(validation_chainstate_resize_caches)
{
    ChainstateManager manager;
    WITH_LOCK(::cs_main, manager.m_blockman.m_block_tree_db = std::make_unique<CBlockTreeDB>(1 << 20, true));
    CTxMemPool mempool;

    //! Create and add a Coin with DynamicMemoryUsage of 80 bytes to the given view.
    auto add_coin = [](CCoinsViewCache& coins_view) -> COutPoint {
        Coin newcoin;
        uint256 txid = InsecureRand256();
        COutPoint outp{txid, 0};
        newcoin.nHeight = 1;
        newcoin.out.nValue = InsecureRand32();
        newcoin.out.scriptPubKey.assign((uint32_t)56, 1);
        coins_view.AddCoin(outp, std::move(newcoin), false);

        return outp;
    };

    CChainState& c1 = WITH_LOCK(cs_main, return manager.InitializeChainstate(&mempool));
    c1.InitCoinsDB(
        /*cache_size_bytes=*/1 << 23, /*in_memory=*/true, /*should_wipe=*/false);
    WITH_LOCK(::cs_main, c1.InitCoinsCache(1 << 23));
    BOOST_REQUIRE(c1.LoadGenesisBlock()); // Need at least one block loaded to be able to flush caches

    // Add a coin to the in-memory cache, upsize once, then downsize.
    {
        LOCK(::cs_main);
        auto outpoint = add_coin(c1.CoinsTip());

        // Set a meaningless bestblock value in the coinsview cache - otherwise we won't
        // flush during ResizecoinsCaches() and will subsequently hit an assertion.
        c1.CoinsTip().SetBestBlock(InsecureRand256());

        BOOST_CHECK(c1.CoinsTip().HaveCoinInCache(outpoint));

        c1.ResizeCoinsCaches(
            1 << 24,  // upsizing the coinsview cache
            1 << 22  // downsizing the coinsdb cache
        );

        // View should still have the coin cached, since we haven't destructed the cache on upsize.
        BOOST_CHECK(c1.CoinsTip().HaveCoinInCache(outpoint));

        c1.ResizeCoinsCaches(
            1 << 22,  // downsizing the coinsview cache
            1 << 23  // upsizing the coinsdb cache
        );

        // The view cache should be empty since we had to destruct to downsize.
        BOOST_CHECK(!c1.CoinsTip().HaveCoinInCache(outpoint));
    }

    // Avoid triggering the address sanitizer.
    WITH_LOCK(::cs_main, manager.Unload());
}

//! Test UpdateTip behavior for both active and background chainstates.
//!
//! When run on the background chainstate, UpdateTip should do a subset
//! of what it does for the active chainstate.
BOOST_FIXTURE_TEST_CASE(chainstate_update_tip, TestChain100Setup)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    uint256 curr_tip = ::g_best_block;

    // Mine 10 more blocks, putting at us height 110 where a valid assumeutxo value can
    // be found.
    mineBlocks(10);

    // After adding some blocks to the tip, best block should have changed.
    BOOST_CHECK(::g_best_block != curr_tip);

    BOOST_REQUIRE(CreateAndActivateUTXOSnapshot(m_node, m_path_root));

    // Ensure our active chain is the snapshot chainstate.
    BOOST_CHECK(chainman.IsSnapshotActive());

    curr_tip = ::g_best_block;

    // Mine a new block on top of the activated snapshot chainstate.
    mineBlocks(1);  // Defined in TestChain100Setup.

    // After adding some blocks to the snapshot tip, best block should have changed.
    BOOST_CHECK(::g_best_block != curr_tip);

    curr_tip = ::g_best_block;

    BOOST_CHECK_EQUAL(chainman.GetAll().size(), 2);

    CChainState& background_cs{*[&] {
        for (CChainState* cs : chainman.GetAll()) {
            if (cs != &chainman.ActiveChainstate()) {
                return cs;
            }
        }
        assert(false);
    }()};

    // Create a block to append to the validation chain.
    std::vector<CMutableTransaction> noTxns;
    CScript scriptPubKey = CScript() << ToByteVector(coinbaseKey.GetPubKey()) << OP_CHECKSIG;
    CBlock validation_block = this->CreateBlock(noTxns, scriptPubKey, background_cs);
    auto pblock = std::make_shared<const CBlock>(validation_block);
    BlockValidationState state;
    CBlockIndex* pindex = nullptr;
    const CChainParams& chainparams = Params();
    bool newblock = false;

    // TODO: much of this is inlined from ProcessNewBlock(); just reuse PNB()
    // once it is changed to support multiple chainstates.
    {
        LOCK(::cs_main);
        bool checked = CheckBlock(*pblock, state, chainparams.GetConsensus());
        BOOST_CHECK(checked);
        bool accepted = background_cs.AcceptBlock(
            pblock, state, &pindex, true, nullptr, &newblock);
        BOOST_CHECK(accepted);
    }
    // UpdateTip is called here
    bool block_added = background_cs.ActivateBestChain(state, pblock);

    // Ensure tip is as expected
    BOOST_CHECK_EQUAL(background_cs.m_chain.Tip()->GetBlockHash(), validation_block.GetHash());

    // g_best_block should be unchanged after adding a block to the background
    // validation chain.
    BOOST_CHECK(block_added);
    BOOST_CHECK_EQUAL(curr_tip, ::g_best_block);
}

// Certification changes must update membership as well as comparator order.
BOOST_FIXTURE_TEST_CASE(certification_updates_legacy_candidates, TestChain100Setup)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    CChainState& chainstate = chainman.ActiveChainstate();
    LOCK(::cs_main);
    struct Restore {
        bool pos{g_con_pos};
        bool pruned{node::fHavePruned};
        int& height;
        int saved;
        CBlockIndex* pruned_block{nullptr};
        uint32_t pruned_status{0};
        explicit Restore(int& value) : height(value), saved(value) {}
        ~Restore() {
            if (pruned_block) pruned_block->nStatus = pruned_status;
            node::fHavePruned = pruned;
            g_con_pos = pos;
            height = saved;
        }
    } restore(g_pos_finality_height);
    BOOST_REQUIRE_EQUAL(chainstate.setBlockIndexCandidates.size(), 1U);
    g_con_pos = true;
    CBlockIndex* tip = chainstate.m_chain.Tip();
    g_pos_finality_height = tip->nHeight + 1;
    const bool old_certified = tip->m_pos_certified;
    const auto old_score = tip->m_pos_vrf_score;
    PosSetCertified(chainman, tip, false);
    tip->m_pos_vrf_score = 0;

    // Copy the processed tip's metadata to a sibling with a worse VRF score.
    // Its data path and transaction-valid ancestors are identical to the tip's.
    const uint256 hash = uint256S("536");
    auto* sibling = new CBlockIndex(*tip);
    auto inserted = chainman.m_blockman.m_block_index.emplace(hash, sibling);
    BOOST_REQUIRE(inserted.second);
    sibling->phashBlock = &inserted.first->first;
    sibling->m_pos_vrf_score = 1;
    BOOST_CHECK_EQUAL(chainstate.setBlockIndexCandidates.count(sibling), 0);
    chainstate.CheckBlockIndex();

    const auto epoch = chainstate.m_candidate_eligibility_epoch;
    PosSetCertified(chainman, sibling, true);
    BOOST_CHECK_EQUAL(chainstate.m_candidate_eligibility_epoch, epoch + 1);
    BOOST_CHECK_EQUAL(chainstate.setBlockIndexCandidates.count(sibling), 1);
    chainstate.CheckBlockIndex();

    PosSetCertified(chainman, sibling, false);
    BOOST_CHECK_EQUAL(chainstate.setBlockIndexCandidates.count(sibling), 0);
    BOOST_CHECK_EQUAL(chainstate.setBlockIndexCandidates.count(tip), 1);
    chainstate.CheckBlockIndex();

    PosSetCertified(chainman, sibling, true);
    PosSetCertified(chainman, tip, true);
    BOOST_CHECK_EQUAL(chainstate.setBlockIndexCandidates.count(sibling), 0);
    chainstate.CheckBlockIndex();
    PosSetCertified(chainman, tip, false);
    BOOST_CHECK_EQUAL(chainstate.setBlockIndexCandidates.count(sibling), 1);
    chainstate.CheckBlockIndex();

    // Pruned nodes must still promote an outranking sibling whose ancestor data was pruned.
    PosSetCertified(chainman, sibling, false);
    BOOST_CHECK_EQUAL(chainstate.setBlockIndexCandidates.count(sibling), 0);
    CBlockIndex* block1 = chainstate.m_chain[1];
    BOOST_REQUIRE(block1 != nullptr);
    restore.pruned_block = block1;
    restore.pruned_status = block1->nStatus;
    node::fHavePruned = true;
    block1->nStatus &= ~(BLOCK_HAVE_DATA | BLOCK_HAVE_UNDO);
    PosSetCertified(chainman, sibling, true);
    BOOST_CHECK_EQUAL(chainstate.setBlockIndexCandidates.count(sibling), 1);
    chainstate.CheckBlockIndex();
    block1->nStatus = restore.pruned_status;
    restore.pruned_block = nullptr;
    node::fHavePruned = restore.pruned;

    // Activated membership is maintained by finality fork choice.
    g_pos_finality_height = tip->nHeight;
    PosSetCertified(chainman, sibling, false);
    BOOST_CHECK_EQUAL(chainstate.setBlockIndexCandidates.count(sibling), 1);
    chainstate.CheckBlockIndex();

    chainstate.setBlockIndexCandidates.erase(sibling);
    chainman.m_blockman.m_block_index.erase(inserted.first);
    delete sibling;
    g_pos_finality_height = tip->nHeight + 1;
    PosSetCertified(chainman, tip, old_certified);
    tip->m_pos_vrf_score = old_score;
}

namespace {
//! The walks below, set from the callback queue bound Q
//! (MAX_BLOCKS_IN_VALIDATION_QUEUE). Each disconnection queues one block
//! callback, and before each disconnection InvalidateBlock waits, without
//! cs_main, for the queue to drain whenever more than Q block callbacks are
//! pending. So the callback of disconnection k has returned before
//! disconnection k + Q + 1 starts. The walk disconnects L = 2Q + 20 blocks,
//! down to the fork point, and the branch on the fork point is K = Q + 8
//! blocks long:
//! - the change, made at the first callback, comes with at most Q + 1 blocks
//!   disconnected, the tip at least Q + 19 blocks above the fork point, so the
//!   branch top sorts below the tip;
//! - the tip falls below the branch top at disconnection L - K + 1 = Q + 13,
//!   and the callbacks of disconnections Q + 13 to L - Q - 1 = Q + 19 return
//!   before the last disconnection, L, starts: each of these K - Q - 1 = 7
//!   checks the candidate set during the walk with the branch top above the
//!   tip.
constexpr int QUEUE_BOUND{static_cast<int>(MAX_BLOCKS_IN_VALIDATION_QUEUE)};
constexpr int WALK_LENGTH{2 * QUEUE_BOUND + 20};
constexpr int BRANCH_LENGTH{QUEUE_BOUND + 8};
constexpr int MIN_CHECKS_TOP_ABOVE_TIP{BRANCH_LENGTH - QUEUE_BOUND - 1};

//! Changes the block index once, at the first block disconnection it is told
//! of, on the scheduler thread: the way a block from a peer, or an operator's
//! reconsiderblock, reaches the node while InvalidateBlock has released
//! cs_main between two disconnections. At each later disconnection it is told
//! of, while the walk still runs and the branch top sorts above the tip, it
//! checks, as any thread taking cs_main in that gap may, that the branch top
//! is a candidate for the tip, and runs CheckBlockIndex.
//!
//! It cannot deadlock with the walk, which runs on the test's thread. It takes
//! cs_main and nothing else the walk holds. InvalidateBlock holds
//! m_chainstate_mutex, which nothing here takes; it waits for this queue only
//! without cs_main; and nothing it does with cs_main held waits for this
//! queue. The change, made with cs_main held, must not wait for this queue or
//! take m_chainstate_mutex either: AcceptBlock and ResetBlockFailureFlags do
//! neither, PreciousBlock would (through ActivateBestChain).
class ChangeIndexMidWalk final : public CValidationInterface
{
public:
    //! Run with cs_main held; returns whether it made the change.
    using Change = std::function<bool()>;

    ChangeIndexMidWalk(CChainState& chainstate, Change change, const CBlockIndex* walk_end, const uint256& top)
        : m_chainstate{chainstate}, m_change{std::move(change)}, m_walk_end{walk_end}, m_top{top} {}

    void BlockDisconnected(const std::shared_ptr<const CBlock>&, const CBlockIndex*) override
    {
        LOCK(::cs_main);
        const bool walking{m_chainstate.m_chain.Contains(m_walk_end)};
        if (!m_changed) {
            m_changed = true;
            m_change_made = m_change();
            m_changed_during_walk = walking;
            CBlockIndex* const top{m_chainstate.m_blockman.LookupBlockIndex(m_top)};
            m_top_below_tip_when_changed = top && top->nChainWork < m_chainstate.m_chain.Tip()->nChainWork;
            m_top_candidate_when_changed = top && m_chainstate.setBlockIndexCandidates.count(top) > 0;
            m_chainstate.CheckBlockIndex();
            return;
        }
        CBlockIndex* const top{m_chainstate.m_blockman.LookupBlockIndex(m_top)};
        if (!walking || !top || top->nChainWork <= m_chainstate.m_chain.Tip()->nChainWork) return;
        ++m_checks_top_above_tip;
        // Counted for the test to report, rather than left to the assertion
        // in CheckBlockIndex, which would abort the run.
        if (m_chainstate.setBlockIndexCandidates.count(top) == 0) {
            ++m_top_missing_above_tip;
            return;
        }
        m_chainstate.CheckBlockIndex();
    }

    std::atomic<bool> m_change_made{false};
    std::atomic<bool> m_changed_during_walk{false};
    std::atomic<bool> m_top_below_tip_when_changed{false};
    std::atomic<bool> m_top_candidate_when_changed{false};
    std::atomic<int> m_checks_top_above_tip{0};
    std::atomic<int> m_top_missing_above_tip{0};

private:
    CChainState& m_chainstate;
    const Change m_change;
    const CBlockIndex* const m_walk_end;
    const uint256 m_top;
    bool m_changed GUARDED_BY(::cs_main){false};
};

//! Mines `length` blocks on the tip. Their coinbases pay OP_TRUE, so that none
//! of them is a block mineBlocks would make on the same parent.
void MineBranch(TestChain100Setup& setup, int length)
{
    for (int i = 0; i < length; ++i) {
        setup.CreateAndProcessBlock({}, CScript() << OP_TRUE);
        SetMockTime(GetTime() + 1);
    }
}

//! Invalidates `walk_end`, the first block above the fork point, with
//! `change` made during the walk (ChangeIndexMidWalk), and checks that the
//! branch top `top` was a candidate whenever it sorted above the tip, both
//! during the walk and after it, and that fork choice then adopts it.
void InvalidateWithChangeMidWalk(CChainState& chainstate, CBlockIndex* walk_end, const uint256& top,
                                 ChangeIndexMidWalk::Change change)
{
    const int fork_height{walk_end->nHeight - 1};

    // Nothing queued earlier stands between the walk and the subscriber.
    SyncWithValidationInterfaceQueue();
    const auto subscriber = std::make_shared<ChangeIndexMidWalk>(chainstate, std::move(change), walk_end, top);
    RegisterSharedValidationInterface(subscriber);

    BlockValidationState state;
    BOOST_REQUIRE(chainstate.InvalidateBlock(state, walk_end));

    SyncWithValidationInterfaceQueue();
    UnregisterSharedValidationInterface(subscriber);

    // Made during the walk, with the branch top below the tip: no candidate.
    BOOST_REQUIRE(subscriber->m_change_made.load());
    BOOST_CHECK(subscriber->m_changed_during_walk.load());
    BOOST_CHECK(subscriber->m_top_below_tip_when_changed.load());
    BOOST_CHECK(!subscriber->m_top_candidate_when_changed.load());

    // The case under test: a candidate as soon as the walk, still running,
    // has taken the tip below it.
    BOOST_CHECK_GE(subscriber->m_checks_top_above_tip.load(), MIN_CHECKS_TOP_ABOVE_TIP);
    BOOST_CHECK_EQUAL(subscriber->m_top_missing_above_tip.load(), 0);

    {
        LOCK(::cs_main);
        CBlockIndex* const top_index{chainstate.m_blockman.LookupBlockIndex(top)};
        BOOST_REQUIRE(top_index);
        BOOST_CHECK_EQUAL(chainstate.m_chain.Height(), fork_height);
        BOOST_CHECK(chainstate.setBlockIndexCandidates.count(top_index) > 0);
    }
    chainstate.CheckBlockIndex();

    // Fork choice adopts the branch.
    BOOST_REQUIRE(chainstate.ActivateBestChain(state));
    BOOST_CHECK_EQUAL(WITH_LOCK(::cs_main, return chainstate.m_chain.Tip()->GetBlockHash()), top);
}
} // namespace

//! InvalidateBlock makes a block that arrives during its walk, sorting below
//! the tip, a candidate for the tip as soon as the walk takes the tip below
//! it (#450), not only once the walk is done.
//!
//! The block is the top of a branch on the fork point whose other blocks the
//! node holds. It arrives at the first disconnection, so a map of future
//! candidates built before the walk does not hold it. If the walk does not
//! map it, it is missing from setBlockIndexCandidates once the tip is below
//! it, and CheckBlockIndex, which every block or header arriving then runs,
//! aborts on "setBlockIndexCandidates.count(pindex) ||
//! PosFinalityGateRefuses(pindex)". The anchor watcher meets this whenever
//! peers relay the branch that replaces the blocks it is dropping.
BOOST_FIXTURE_TEST_CASE(invalidateblock_keeps_block_arriving_mid_walk_a_candidate, TestChain100Setup)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    CChainState& chainstate = chainman.ActiveChainstate();
    const int fork_height = WITH_LOCK(::cs_main, return chainstate.m_chain.Height());

    // The branch, whose top block is kept from the node for now.
    MineBranch(*this, BRANCH_LENGTH - 1);
    const auto top = std::make_shared<const CBlock>(CreateBlock({}, CScript() << OP_TRUE, chainstate));
    CBlockIndex* const branch_root = WITH_LOCK(::cs_main, return chainstate.m_chain[fork_height + 1]);
    BOOST_REQUIRE(branch_root);
    BOOST_REQUIRE_EQUAL(WITH_LOCK(::cs_main, return chainstate.m_chain.Height()), fork_height + BRANCH_LENGTH - 1);

    // A longer active chain on the fork point, with the branch below it and
    // every block of it valid again.
    BlockValidationState state;
    BOOST_REQUIRE(chainstate.InvalidateBlock(state, branch_root));
    mineBlocks(WALK_LENGTH);
    WITH_LOCK(::cs_main, chainstate.ResetBlockFailureFlags(branch_root));
    CBlockIndex* const walk_end = WITH_LOCK(::cs_main, return chainstate.m_chain[fork_height + 1]);
    BOOST_REQUIRE(walk_end);
    BOOST_REQUIRE(walk_end != branch_root);
    BOOST_REQUIRE_EQUAL(WITH_LOCK(::cs_main, return chainstate.m_chain.Height()), fork_height + WALK_LENGTH);

    InvalidateWithChangeMidWalk(chainstate, walk_end, top->GetHash(),
                                [&chainstate, top]() EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
                                    BlockValidationState accept_state;
                                    CBlockIndex* pindex{nullptr};
                                    bool new_block{false};
                                    return CheckBlock(*top, accept_state, Params().GetConsensus()) &&
                                           chainstate.AcceptBlock(top, accept_state, &pindex, /*fRequested=*/true, nullptr, &new_block);
                                });
}

//! InvalidateBlock makes a block whose failure marks are cleared during its
//! walk (an operator's reconsiderblock), sorting below the tip, a candidate
//! for the tip as soon as the walk takes the tip below it (#450).
//!
//! The branch on the fork point was invalidated before the walk, so a map of
//! future candidates built before the walk holds none of it, and clearing its
//! marks gives none of its blocks a new sequence id. If the walk does not map
//! it again, its blocks are missing from setBlockIndexCandidates once the tip
//! is below them, as in the case above.
BOOST_FIXTURE_TEST_CASE(invalidateblock_keeps_branch_revived_mid_walk_a_candidate, TestChain100Setup)
{
    ChainstateManager& chainman = *Assert(m_node.chainman);
    CChainState& chainstate = chainman.ActiveChainstate();
    const int fork_height = WITH_LOCK(::cs_main, return chainstate.m_chain.Height());

    // The branch, invalidated.
    MineBranch(*this, BRANCH_LENGTH);
    CBlockIndex* const branch_root = WITH_LOCK(::cs_main, return chainstate.m_chain[fork_height + 1]);
    BOOST_REQUIRE(branch_root);
    BOOST_REQUIRE_EQUAL(WITH_LOCK(::cs_main, return chainstate.m_chain.Height()), fork_height + BRANCH_LENGTH);
    const uint256 top = WITH_LOCK(::cs_main, return chainstate.m_chain.Tip()->GetBlockHash());
    BlockValidationState state;
    BOOST_REQUIRE(chainstate.InvalidateBlock(state, branch_root));

    // A longer active chain on the fork point.
    mineBlocks(WALK_LENGTH);
    CBlockIndex* const walk_end = WITH_LOCK(::cs_main, return chainstate.m_chain[fork_height + 1]);
    BOOST_REQUIRE(walk_end);
    BOOST_REQUIRE(walk_end != branch_root);
    BOOST_REQUIRE_EQUAL(WITH_LOCK(::cs_main, return chainstate.m_chain.Height()), fork_height + WALK_LENGTH);

    InvalidateWithChangeMidWalk(chainstate, walk_end, top,
                                [&chainstate, branch_root]() EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
                                    chainstate.ResetBlockFailureFlags(branch_root);
                                    return branch_root->IsValid(BLOCK_VALID_TRANSACTIONS);
                                });
}

BOOST_AUTO_TEST_SUITE_END()
