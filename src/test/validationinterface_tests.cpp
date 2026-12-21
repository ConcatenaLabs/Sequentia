// Copyright (c) 2020 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <boost/test/unit_test.hpp>
#include <consensus/validation.h>
#include <primitives/block.h>
#include <scheduler.h>
#include <script/standard.h>
#include <test/util/setup_common.h>
#include <txmempool.h>
#include <util/check.h>
#include <util/time.h>
#include <validation.h>
#include <validationinterface.h>

#include <atomic>
#include <chrono>
#include <future>

BOOST_FIXTURE_TEST_SUITE(validationinterface_tests, TestingSetup)

struct TestSubscriberNoop final : public CValidationInterface {
    void BlockChecked(const CBlock&, const BlockValidationState&) override {}
};

BOOST_AUTO_TEST_CASE(unregister_validation_interface_race)
{
    std::atomic<bool> generate{true};

    // Start thread to generate notifications
    std::thread gen{[&] {
        const CBlock block_dummy;
        BlockValidationState state_dummy;
        while (generate) {
            GetMainSignals().BlockChecked(block_dummy, state_dummy);
        }
    }};

    // Start thread to consume notifications
    std::thread sub{[&] {
        // keep going for about 1 sec, which is 250k iterations
        for (int i = 0; i < 250000; i++) {
            auto sub = std::make_shared<TestSubscriberNoop>();
            RegisterSharedValidationInterface(sub);
            UnregisterSharedValidationInterface(sub);
        }
        // tell the other thread we are done
        generate = false;
    }};

    gen.join();
    sub.join();
    BOOST_CHECK(!generate);
}

class TestInterface : public CValidationInterface
{
public:
    TestInterface(std::function<void()> on_call = nullptr, std::function<void()> on_destroy = nullptr)
        : m_on_call(std::move(on_call)), m_on_destroy(std::move(on_destroy))
    {
    }
    virtual ~TestInterface()
    {
        if (m_on_destroy) m_on_destroy();
    }
    void BlockChecked(const CBlock& block, const BlockValidationState& state) override
    {
        if (m_on_call) m_on_call();
    }
    static void Call()
    {
        CBlock block;
        BlockValidationState state;
        GetMainSignals().BlockChecked(block, state);
    }
    std::function<void()> m_on_call;
    std::function<void()> m_on_destroy;
};

// Regression test to ensure UnregisterAllValidationInterfaces calls don't
// destroy a validation interface while it is being called. Bug:
// https://github.com/bitcoin/bitcoin/pull/18551
BOOST_AUTO_TEST_CASE(unregister_all_during_call)
{
    bool destroyed = false;
    RegisterSharedValidationInterface(std::make_shared<TestInterface>(
        [&] {
            // First call should decrements reference count 2 -> 1
            UnregisterAllValidationInterfaces();
            BOOST_CHECK(!destroyed);
            // Second call should not decrement reference count 1 -> 0
            UnregisterAllValidationInterfaces();
            BOOST_CHECK(!destroyed);
        },
        [&] { destroyed = true; }));
    TestInterface::Call();
    BOOST_CHECK(destroyed);
}

//! A subscriber whose first block or transaction callback does not return
//! until it is released, the way a wallet's does while one of its RPCs holds
//! the wallet's lock (#479).
class HeldSubscriber final : public CValidationInterface
{
public:
    //! Lets the held callback, and every later one, return. Idempotent.
    void Release()
    {
        if (!m_released.exchange(true)) m_release.set_value();
    }
    //! Whether the scheduler thread has reached a callback of this subscriber.
    bool Reached() const { return m_reached; }

protected:
    void TransactionAddedToMempool(const CTransactionRef&, uint64_t) override { Hold(); }
    void BlockConnected(const std::shared_ptr<const CBlock>&, const CBlockIndex*) override { Hold(); }
    void BlockDisconnected(const std::shared_ptr<const CBlock>&, const CBlockIndex*) override { Hold(); }

private:
    void Hold()
    {
        m_reached = true;
        m_gate.wait();
    }

    std::promise<void> m_release;
    std::shared_future<void> m_gate{m_release.get_future().share()};
    std::atomic<bool> m_released{false};
    std::atomic<bool> m_reached{false};
};

//! Releases and unregisters the subscriber however the case ends, so that a
//! failed check never leaves the scheduler thread held for the teardown.
//! Declare it after the future of the work it holds up, so that it goes first:
//! that future's destructor waits for the work to finish.
struct HeldSubscriberGuard {
    std::shared_ptr<HeldSubscriber> sub{std::make_shared<HeldSubscriber>()};
    HeldSubscriberGuard() { RegisterSharedValidationInterface(sub); }
    ~HeldSubscriberGuard()
    {
        sub->Release();
        UnregisterSharedValidationInterface(sub);
        SyncWithValidationInterfaceQueue();
    }
};

template <typename Predicate>
static bool WaitFor(Predicate predicate)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{60};
    while (!predicate()) {
        if (std::chrono::steady_clock::now() > deadline) return false;
        UninterruptibleSleep(std::chrono::milliseconds{5});
    }
    return true;
}

// #479: the anchor watcher drops a block whose Bitcoin anchor was replaced
// (InvalidateBlock) and moves to the best remaining chain (ActivateBestChain).
// The drop puts the block's transactions back in the mempool, one queued
// callback each. With a subscriber holding the scheduler thread, as a wallet
// does while an RPC holds its lock, neither call may wait for those callbacks.
BOOST_FIXTURE_TEST_CASE(block_drop_does_not_wait_for_held_subscriber, TestChain100Setup)
{
    constexpr int TXS{12};
    static_assert(TXS > 10, "more transactions put back than the callbacks of any kind that used to make the drop wait");
    CChainState& chainstate{m_node.chainman->ActiveChainstate()};
    const int start_height{WITH_LOCK(cs_main, return chainstate.m_chain.Height())};
    // Mature coinbases for the block's transactions to spend, one each.
    mineBlocks(TXS - 1);
    const CScript script{GetScriptForRawPubKey(coinbaseKey.GetPubKey())};
    std::vector<CMutableTransaction> txs;
    for (int i = 0; i < TXS; ++i) {
        txs.push_back(CreateValidMempoolTransaction(m_coinbase_txns[i], /*input_vout=*/0, /*input_height=*/i + 1, coinbaseKey,
                                                    script, /*output_amount=*/49 * COIN, /*submit=*/false));
    }
    CreateAndProcessBlock(txs, script);
    CBlockIndex* const dropped{WITH_LOCK(cs_main, return chainstate.m_chain.Tip())};
    BOOST_REQUIRE_EQUAL(dropped->nHeight, start_height + TXS);
    BOOST_REQUIRE_EQUAL(dropped->nTx, 1U + TXS);
    BOOST_REQUIRE_EQUAL(m_node.mempool->size(), 0U);
    SyncWithValidationInterfaceQueue();
    BOOST_REQUIRE_EQUAL(GetMainSignals().BlockCallbacksPending(), 0U);

    std::future<std::pair<bool, bool>> drop;
    HeldSubscriberGuard held;
    drop = std::async(std::launch::async, [&] {
        BlockValidationState state;
        const bool invalidated{chainstate.InvalidateBlock(state, dropped)};
        BlockValidationState abc_state;
        return std::make_pair(invalidated, chainstate.ActivateBestChain(abc_state));
    });
    BOOST_REQUIRE_MESSAGE(drop.wait_for(std::chrono::seconds{60}) == std::future_status::ready,
                          "the drop waited for the held subscriber");
    const auto [invalidated, activated] = drop.get();
    BOOST_CHECK(invalidated);
    BOOST_CHECK(activated);
    BOOST_CHECK_EQUAL(WITH_LOCK(cs_main, return chainstate.m_chain.Height()), start_height + TXS - 1);
    BOOST_CHECK_EQUAL(m_node.mempool->size(), size_t{TXS});

    // The drop returned while the subscriber held its callback for the
    // dropped block, with a transaction callback queued behind it for each
    // transaction put back: more than the 10 callbacks of any kind that used
    // to make both calls wait.
    BOOST_REQUIRE(WaitFor([&] { return held.sub->Reached(); }));
    BOOST_CHECK_GE(GetMainSignals().CallbacksPending(), size_t{TXS});
    BOOST_CHECK_EQUAL(GetMainSignals().BlockCallbacksPending(), 1U);

    held.sub->Release();
    SyncWithValidationInterfaceQueue();
    BOOST_CHECK_EQUAL(GetMainSignals().CallbacksPending(), 0U);
    BOOST_CHECK_EQUAL(GetMainSignals().BlockCallbacksPending(), 0U);
}

// The bound the wait exists for still holds: an invalidation deeper than
// MAX_BLOCKS_IN_VALIDATION_QUEUE, behind a subscriber that takes nothing,
// stops with that many blocks and one more in the queue, and finishes once
// the subscriber takes them.
BOOST_FIXTURE_TEST_CASE(deep_invalidation_waits_beyond_queue_bound, TestChain100Setup)
{
    constexpr int DEPTH{static_cast<int>(MAX_BLOCKS_IN_VALIDATION_QUEUE) + 5};
    CChainState& chainstate{m_node.chainman->ActiveChainstate()};
    const int start_height{WITH_LOCK(cs_main, return chainstate.m_chain.Height())};
    CBlockIndex* const target{WITH_LOCK(cs_main, return chainstate.m_chain[start_height - DEPTH + 1])};
    SyncWithValidationInterfaceQueue();
    BOOST_REQUIRE_EQUAL(GetMainSignals().BlockCallbacksPending(), 0U);

    std::future<bool> drop;
    HeldSubscriberGuard held;
    drop = std::async(std::launch::async, [&] {
        BlockValidationState state;
        return chainstate.InvalidateBlock(state, target);
    });
    const size_t stop_at{MAX_BLOCKS_IN_VALIDATION_QUEUE + 1};
    BOOST_REQUIRE(WaitFor([&] { return GetMainSignals().BlockCallbacksPending() >= stop_at; }));
    // Room for a disconnection the bound failed to stop.
    UninterruptibleSleep(std::chrono::milliseconds{200});
    BOOST_CHECK(drop.wait_for(std::chrono::seconds{0}) == std::future_status::timeout);
    BOOST_CHECK_EQUAL(GetMainSignals().BlockCallbacksPending(), stop_at);
    BOOST_CHECK_EQUAL(WITH_LOCK(cs_main, return chainstate.m_chain.Height()), start_height - static_cast<int>(stop_at));

    held.sub->Release();
    BOOST_REQUIRE(drop.wait_for(std::chrono::seconds{60}) == std::future_status::ready);
    BOOST_CHECK(drop.get());
    BOOST_CHECK_EQUAL(WITH_LOCK(cs_main, return chainstate.m_chain.Height()), start_height - DEPTH);
    SyncWithValidationInterfaceQueue();
    BOOST_CHECK_EQUAL(GetMainSignals().BlockCallbacksPending(), 0U);
}

// An invalidation whose last disconnection takes the queue past
// MAX_BLOCKS_IN_VALIDATION_QUEUE has nothing left to disconnect, so it returns
// while the subscriber still holds every one of those blocks (#479).
BOOST_FIXTURE_TEST_CASE(invalidation_ending_beyond_queue_bound_does_not_wait, TestChain100Setup)
{
    constexpr int DEPTH{static_cast<int>(MAX_BLOCKS_IN_VALIDATION_QUEUE) + 1};
    CChainState& chainstate{m_node.chainman->ActiveChainstate()};
    const int start_height{WITH_LOCK(cs_main, return chainstate.m_chain.Height())};
    CBlockIndex* const target{WITH_LOCK(cs_main, return chainstate.m_chain[start_height - DEPTH + 1])};
    SyncWithValidationInterfaceQueue();
    BOOST_REQUIRE_EQUAL(GetMainSignals().BlockCallbacksPending(), 0U);

    std::future<bool> drop;
    HeldSubscriberGuard held;
    drop = std::async(std::launch::async, [&] {
        BlockValidationState state;
        return chainstate.InvalidateBlock(state, target);
    });
    BOOST_REQUIRE_MESSAGE(drop.wait_for(std::chrono::seconds{60}) == std::future_status::ready,
                          "the invalidation waited for the held subscriber after its last disconnection");
    BOOST_CHECK(drop.get());
    BOOST_CHECK_EQUAL(WITH_LOCK(cs_main, return chainstate.m_chain.Height()), start_height - DEPTH);
    BOOST_CHECK_EQUAL(GetMainSignals().BlockCallbacksPending(), size_t{DEPTH});

    held.sub->Release();
    SyncWithValidationInterfaceQueue();
    BOOST_CHECK_EQUAL(GetMainSignals().BlockCallbacksPending(), 0U);
}

BOOST_AUTO_TEST_SUITE_END()
