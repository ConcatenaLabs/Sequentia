// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/fee_drip.h>

#include <arith_uint256.h>
#include <chain.h>
#include <chainparams.h>
#include <coins.h>
#include <consensus/consensus.h>
#include <consensus/tx_check.h>
#include <consensus/validation.h>
#include <crypto/sha256.h>
#include <exchangerates.h>
#include <node/miner.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <test/util/setup_common.h>
#include <util/strencodings.h>
#include <util/time.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <set>
#include <type_traits>
#include <vector>

using node::BlockAssembler;
using node::BuildFeeDripTx;
using node::CBlockTemplate;
using node::ChooseFeeDrip;
using node::FEE_DRIP_MAX_ATTEMPTS;
using node::FEE_DRIP_MAX_INPUTS;
using node::FEE_DRIP_MAX_POTS_PER_BLOCK;
using node::FEE_DRIP_MAX_RESTORED;
using node::FEE_DRIP_MAX_TRACKED;
using node::FEE_DRIP_MAX_TRACKED_PER_ASSET;
using node::FeeDripAmount;
using node::FeeDripCandidate;
using node::FeeDripCoin;
using node::FeeDripCoinAmount;
using node::FeeDripCoins;
using node::FeeDripContract;
using node::FeeDripPlan;
using node::FeeDripTracker;
using node::FeeDripWeight;
using node::g_fee_drip_tracker;
using node::PlanFeeDrip;
using node::TrimFeeDrip;

namespace {
//! The denominator of every test that does not name another.
constexpr uint64_t DENOM{node::DEFAULT_FEE_DRIP_DENOM};

const FeeDripContract& Contract()
{
    static const FeeDripContract contract = node::DeriveFeeDrip(DENOM);
    return contract;
}

const CScript& FeeDripScript() { return Contract().script_pubkey; }

const CAsset ASSET{uint256S("0a")};
const CAsset ASSET_B{uint256S("0b")};
const CAsset ASSET_C{uint256S("0c")};

CAsset NumberedAsset(uint32_t i) { return CAsset(ArithToUint256(arith_uint256(0x50000 + i))); }

std::string Sha256Hex(const std::vector<unsigned char>& bytes)
{
    uint256 hash;
    CSHA256().Write(bytes.data(), bytes.size()).Finalize(hash.begin());
    return HexStr(hash);
}

COutPoint Outpoint(uint32_t i) { return COutPoint(ArithToUint256(arith_uint256(0x10000 + i)), 0); }

//! Coins of these amounts, all created at `height`.
std::vector<FeeDripCoin> Coins(const std::vector<CAmount>& amounts, int height)
{
    std::vector<FeeDripCoin> coins;
    for (const CAmount amount : amounts) coins.push_back({Outpoint(coins.size()), amount, height, false});
    return coins;
}

//! An Elements-mode chain, where an output with an empty script is a fee.
struct ElementsSetup : public BasicTestingSetup {
    ElementsSetup() : BasicTestingSetup("custom") {}
};

//! A chain with Simplicity active from genesis, and a tracker as init makes it.
struct FeeDripSetup : public TestingSetup {
    const CAsset m_saved_policy_asset{::policyAsset};
    const bool m_saved_any_asset_fees{g_con_any_asset_fees};
    const std::map<CAsset, CAmount> m_saved_rates{ExchangeRateMap::GetInstance().GetRates()};
    BlockAssembler::Options m_options;
    FeeDripSetup() : TestingSetup("custom", "", {"-evbparams=simplicity:-1:::"})
    {
        ::policyAsset = Params().GetConsensus().subsidy_asset;
        g_con_any_asset_fees = true;
        SetRates({});
        g_fee_drip_tracker = std::make_shared<FeeDripTracker>(Params(), DENOM);
    }
    ~FeeDripSetup()
    {
        g_fee_drip_tracker.reset();
        ExchangeRateMap::GetInstance().SetRates(m_saved_rates);
        g_con_any_asset_fees = m_saved_any_asset_fees;
        ::policyAsset = m_saved_policy_asset;
    }
    //! A coin at the fee-drip script, created by the genesis block.
    void AddCoin(uint32_t i, const CConfidentialAsset& asset, const CConfidentialValue& value) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        m_node.chainman->ActiveChainstate().CoinsTip().AddCoin(Outpoint(i), Coin(CTxOut(asset, value, FeeDripScript()), 0, false), false);
    }
    //! The policy asset at par, and these.
    void SetRates(std::map<CAsset, CAmount> rates)
    {
        rates.emplace(::policyAsset, exchange_rate_scale);
        ExchangeRateMap::GetInstance().SetRates(rates);
    }
    std::unique_ptr<CBlockTemplate> Template() EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        // CreateNewBlock runs TestBlockValidity on what it returns.
        return BlockAssembler(m_node.chainman->ActiveChainstate(), *m_node.mempool, Params(), m_options).CreateNewBlock(CScript() << OP_TRUE);
    }
    //! What the tracker offers for the block after `tip`, whatever its value.
    std::vector<FeeDripCandidate> Candidates(FeeDripTracker& tracker, const uint256& tip, int height, const CCoinsView& coins)
    {
        const CFeeRate free{0};
        return tracker.Candidates(tip, coins, height, {free, 0, /*unpriced=*/true}, [](const COutPoint&) { return false; });
    }
    //! Mine one block through full validation.
    void Mine()
    {
        CBlock block = WITH_LOCK(::cs_main, return Template()->block);
        node::RegenerateCommitments(block, *m_node.chainman);
        // This chain signs blocks with OP_TRUE.
        const CScript op_true(OP_TRUE);
        block.m_signblock_witness.stack.emplace_back(op_true.begin(), op_true.end());
        const uint256 hash = block.GetHash();
        m_node.chainman->ProcessNewBlock(Params(), std::make_shared<const CBlock>(block), true, nullptr);
        LOCK(::cs_main);
        BOOST_REQUIRE(m_node.chainman->ActiveChain().Tip()->GetBlockHash() == hash);
    }
};

//! A block and its index entry, on nothing but the parent given.
struct FakeBlock {
    CBlock block;
    uint256 hash;
    CBlockIndex index;
    FakeBlock(const CBlockIndex& prev, const uint256& hash_in, std::vector<CMutableTransaction> txs) : hash(hash_in)
    {
        for (CMutableTransaction& tx : txs) block.vtx.push_back(MakeTransactionRef(std::move(tx)));
        index.pprev = const_cast<CBlockIndex*>(&prev);
        index.nHeight = prev.nHeight + 1;
        index.phashBlock = &hash;
    }
    FakeBlock(const FakeBlock&) = delete;
};

CAmount Claimed(const CBlock& block, const CAsset& asset)
{
    CAmount total = 0;
    for (const CTxOut& out : block.vtx[0]->vout) {
        if (out.nAsset.GetAsset() == asset) total += out.nValue.GetAmount();
    }
    return total;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(fee_drip_tests, ElementsSetup)

BOOST_AUTO_TEST_CASE(amount_is_the_ceiling_of_a_1440th)
{
    BOOST_CHECK_EQUAL(FeeDripAmount(0, DENOM), 0U);
    BOOST_CHECK_EQUAL(FeeDripAmount(1, DENOM), 1U);
    BOOST_CHECK_EQUAL(FeeDripAmount(1439, DENOM), 1U);
    BOOST_CHECK_EQUAL(FeeDripAmount(1440, DENOM), 1U);
    BOOST_CHECK_EQUAL(FeeDripAmount(1441, DENOM), 2U);
    BOOST_CHECK_EQUAL(FeeDripAmount(2880, DENOM), 2U);
    BOOST_CHECK_EQUAL(FeeDripAmount(2881, DENOM), 3U);
    BOOST_CHECK_EQUAL(FeeDripAmount(1'000'000, DENOM), 695U);
    // No overflow at the top of the range: 2^64 - 1 = 1440 * q + 735.
    const uint64_t max = std::numeric_limits<uint64_t>::max();
    BOOST_CHECK_EQUAL(max % 1440, 735U);
    BOOST_CHECK_EQUAL(FeeDripAmount(max, DENOM), 12810238940076077U + 1);
    BOOST_CHECK_EQUAL(FeeDripAmount(max - 735, DENOM), 12810238940076077U);
    BOOST_CHECK_EQUAL(FeeDripAmount(max - 734, DENOM), 12810238940076077U + 1);
}

BOOST_AUTO_TEST_CASE(denominator_commitments)
{
    // Cover both output parities and both orders of the two leaves.
    const struct {
        uint64_t denom;
        const char* script;
        const char* control;
        const char* witness;
    } vectors[] = {
        {1440, "5120583c3a46f329e53f91c25e80802b3c5a6a6754599c24e52ba1c989039c9c8c4c",
         "bf50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0ecfec3a4024910953b0874c99dad2061a30b1dd1cf5393ad92815dd4ec989668",
         "00000000000005a0"},
        {720, "51206c766bd76595ca443495fce9c9a8105e82a2cf84fc314784b1b3c0bd2d170dd8",
         "bf50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac095d680eb9564dbabaa4f01685661a2f01eeb321ab5fb7606f8c62c958f97f322",
         "00000000000002d0"},
        {1, "5120154578b34afa7f33a5cad1f352cfe597c7b04670340ff4b4cfdc5521fc5a1d03",
         "be50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0d5b889c4f1a17473ccb935c512ee86ee4254089852202f83574f468bd1d9cee7",
         "0000000000000001"},
        {65535, "5120f04aefcbdc58da191d6c809507c75561e1252a0eb824cab3b4b2f26b8cf88caf",
         "be50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac003f34245b6f41780ba069edd502a456221d7bcf1d0cbd18dfe6f32c3e194b06f",
         "000000000000ffff"},
        {3, "512051da79ff2ec9e915cfceb504fa3adf4b0e9079fa7ba965a3e0c09cf28b01b948",
         "bf50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac00c5f063c3765fa421bdba9e2955992b72f94be54fdd192e89eb7510e6d4b257c",
         "0000000000000003"},
    };
    for (const auto& test : vectors) {
        const auto contract = node::DeriveFeeDrip(test.denom);
        BOOST_CHECK_EQUAL(HexStr(contract.script_pubkey), test.script);
        BOOST_CHECK_EQUAL(HexStr(contract.control_block), test.control);
        BOOST_CHECK_EQUAL(HexStr(contract.witness), test.witness);
    }
}

BOOST_AUTO_TEST_CASE(denominator_limits)
{
    const auto at_par = [](CAmount amount) { return amount; };
    for (const int denom : {720, 1, 65535}) {
        BOOST_CHECK(node::FeeDripDenomValid(denom));
        BOOST_CHECK_EQUAL(FeeDripAmount(denom, denom), 1U);
        BOOST_CHECK_EQUAL(FeeDripAmount(denom + 1, denom), 2U);
        const auto dust = Coins({denom}, 0);
        BOOST_CHECK(!PlanFeeDrip(dust, denom - 1, denom));
        const auto sweep = ChooseFeeDrip(dust, denom, CFeeRate{0}, 0, at_par, denom);
        BOOST_REQUIRE(sweep && sweep->sweep);
        BOOST_CHECK_EQUAL(sweep->Release(), denom);
        const auto coins = Coins({denom + 1}, 0);
        const auto plan = PlanFeeDrip(coins, 1, denom);
        const auto chosen = ChooseFeeDrip(coins, 1, CFeeRate{0}, 0, at_par, denom);
        BOOST_REQUIRE(plan && !plan->sweep);
        BOOST_REQUIRE(chosen && !chosen->sweep);
        BOOST_CHECK_EQUAL(plan->Release(), denom == 1 ? 1 : 2);
        BOOST_CHECK_EQUAL(chosen->Release(), plan->Release());
        BOOST_CHECK_EQUAL(chosen->drip_denom, denom);
    }
    for (const int denom : {0, 65536}) {
        BOOST_CHECK(!node::FeeDripDenomValid(denom));
        BOOST_CHECK_THROW(node::DeriveFeeDrip(denom), std::invalid_argument);
        BOOST_CHECK_THROW(FeeDripAmount(1, denom), std::invalid_argument);
        BOOST_CHECK_THROW(PlanFeeDrip({}, 1, denom), std::invalid_argument);
        BOOST_CHECK_THROW(ChooseFeeDrip({}, 1, CFeeRate{0}, 0, at_par, denom), std::invalid_argument);
        BOOST_CHECK_THROW(FeeDripTracker(Params(), denom), std::invalid_argument);
    }
}

// The denominator is always named, and never mistaken for a limit.
BOOST_AUTO_TEST_CASE(denominator_is_explicit)
{
    static_assert(!std::is_constructible_v<FeeDripTracker, const CChainParams&>);
    static_assert(!std::is_constructible_v<FeeDripTracker, const CChainParams&, int, int>);
    static_assert(std::is_constructible_v<FeeDripTracker, const CChainParams&, int, int, int>);

    FeeDripPlan plan;
    plan.coins = Coins({5000}, 0);
    plan.total = 5000;
    BOOST_CHECK_THROW(plan.Release(), std::invalid_argument);
    BOOST_CHECK_THROW(BuildFeeDripTx(plan, ASSET, Contract()), std::invalid_argument);
    BOOST_CHECK_THROW(BuildFeeDripTx(plan, ASSET, FeeDripContract{}), std::invalid_argument);
    // A plan is only built with the contract of its own denominator.
    plan.drip_denom = 720;
    BOOST_CHECK_THROW(BuildFeeDripTx(plan, ASSET, Contract()), std::invalid_argument);
    const FeeDripContract contract = node::DeriveFeeDrip(720);
    BOOST_CHECK(BuildFeeDripTx(plan, ASSET, contract).vout[0].scriptPubKey == contract.script_pubkey);
}

BOOST_FIXTURE_TEST_CASE(tracker_selects_configured_denominator, FeeDripSetup)
{
    LOCK(::cs_main);
    CChainState& chainstate = m_node.chainman->ActiveChainstate();
    AddCoin(0, ASSET, 1'000'000);
    for (const int denom : {720, 1, 65535}) {
        FeeDripTracker tracker(Params(), denom);
        chainstate.CoinsTip().AddCoin(Outpoint(denom), Coin(CTxOut(ASSET, denom + 1, tracker.Script()), 0, false), false);
        BOOST_REQUIRE(tracker.Sync(chainstate));
        BOOST_CHECK_EQUAL(tracker.TrackedCount(), 1U);
        const auto found = Candidates(tracker, chainstate.m_chain.Tip()->GetBlockHash(), 1, chainstate.CoinsTip());
        BOOST_REQUIRE_EQUAL(found.size(), 1U);
        const auto& plan = found.front().plan;
        BOOST_CHECK_EQUAL(plan.drip_denom, denom);
        BOOST_CHECK_EQUAL(plan.Release(), denom == 1 ? 1 : 2);
        const auto tx = BuildFeeDripTx(plan, ASSET, tracker.Contract());
        BOOST_CHECK(tx.vout[0].scriptPubKey == tracker.Script());
        TxValidationState state;
        BOOST_CHECK(CheckTemplateTxScripts(CTransaction(tx), chainstate.CoinsTip(), chainstate.m_chain.Tip(), Params().GetConsensus(), state));
    }
}

BOOST_AUTO_TEST_CASE(transactions_carry_the_pinned_bytes)
{
    BOOST_CHECK_EQUAL(HexStr(FeeDripScript()), "5120583c3a46f329e53f91c25e80802b3c5a6a6754599c24e52ba1c989039c9c8c4c");
    BOOST_CHECK_EQUAL(FeeDripScript().size(), 34U);
    for (const bool sweep : {false, true}) {
        const std::optional<FeeDripPlan> plan = PlanFeeDrip(Coins(sweep ? std::vector<CAmount>{7, 5} : std::vector<CAmount>{1000, 441}, 100), 112, DENOM);
        BOOST_REQUIRE(plan);
        BOOST_CHECK_EQUAL(plan->sweep, sweep);
        const CMutableTransaction tx = BuildFeeDripTx(*plan, ASSET, Contract());
        TxValidationState state;
        BOOST_CHECK(CheckTransaction(CTransaction(tx), state));
        BOOST_CHECK_EQUAL(tx.nVersion, 2);
        BOOST_CHECK_EQUAL(tx.nLockTime, 0U);
        BOOST_REQUIRE_EQUAL(tx.vin.size(), 2U);
        BOOST_REQUIRE_EQUAL(tx.witness.vtxinwit.size(), 2U);
        for (size_t i = 0; i < tx.vin.size(); ++i) {
            BOOST_CHECK_EQUAL(tx.vin[i].nSequence, sweep ? 12U : 1U);
            BOOST_CHECK(tx.vin[i].scriptSig.empty());
            const auto& stack = tx.witness.vtxinwit[i].scriptWitness.stack;
            BOOST_REQUIRE_EQUAL(stack.size(), 4U);
            BOOST_CHECK_EQUAL(HexStr(stack[0]), "00000000000005a0");
            // templates/seqdex_fee_drip/fills.json, paths.drip and paths.sweep.
            BOOST_CHECK_EQUAL(stack[1].size(), sweep ? 1554U : 1736U);
            BOOST_CHECK_EQUAL(Sha256Hex(stack[1]), sweep ? "4410b284de4dcf09b82dbfa7e4ba45c8c99965fb79839a5df344cf64554e2932" :
                                                           "f78d01f1951c0e1c17cff2860b292db7b4ad109c5e40d83c3200275b4a894faf");
            BOOST_CHECK_EQUAL(HexStr(stack[2]), "1a176032f6cc58f8f1f99e6ff39f817d5b02599588c02fd9fb9520d2c20f5010");
            BOOST_CHECK_EQUAL(HexStr(stack[3]), "bf50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0ecfec3a4024910953b0874c99dad2061a30b1dd1cf5393ad92815dd4ec989668");
        }
        BOOST_REQUIRE_EQUAL(tx.vout.size(), sweep ? 1U : 2U);
        BOOST_CHECK(tx.vout.back().IsFee());
        BOOST_CHECK_EQUAL(tx.vout.back().nValue.GetAmount(), sweep ? 12 : 2);
        if (!sweep) {
            BOOST_CHECK(tx.vout[0].scriptPubKey == FeeDripScript());
            BOOST_CHECK_EQUAL(tx.vout[0].nValue.GetAmount(), 1439);
        }
    }
}

BOOST_AUTO_TEST_CASE(drip_or_sweep)
{
    BOOST_CHECK(!PlanFeeDrip({}, 100, DENOM));
    // The block that creates a coin cannot spend it; the next one can.
    BOOST_CHECK(!PlanFeeDrip(Coins({5000}, 100), 100, DENOM));
    std::optional<FeeDripPlan> plan = PlanFeeDrip(Coins({5000}, 100), 101, DENOM);
    BOOST_REQUIRE(plan);
    BOOST_CHECK(!plan->sweep);
    BOOST_CHECK_EQUAL(plan->total, 5000U);

    // 1,441 atoms drip after one block; 1,440 wait 1,440 blocks to be swept.
    plan = PlanFeeDrip(Coins({1441}, 100), 101, DENOM);
    BOOST_REQUIRE(plan);
    BOOST_CHECK(!plan->sweep);
    BOOST_CHECK(!PlanFeeDrip(Coins({1440}, 100), 1539, DENOM));
    plan = PlanFeeDrip(Coins({1440}, 100), 1540, DENOM);
    BOOST_REQUIRE(plan);
    BOOST_CHECK(plan->sweep);
    BOOST_CHECK_EQUAL(plan->total, 1440U);

    // Coins too small alone drip together.
    plan = PlanFeeDrip(Coins({721, 720}, 100), 101, DENOM);
    BOOST_REQUIRE(plan);
    BOOST_CHECK(!plan->sweep);
    BOOST_CHECK_EQUAL(plan->total, 1441U);
}

BOOST_AUTO_TEST_CASE(sweep_waits_for_its_youngest_coin)
{
    BOOST_CHECK(!PlanFeeDrip(Coins({10}, 100), 109, DENOM));
    std::optional<FeeDripPlan> plan = PlanFeeDrip(Coins({10}, 100), 110, DENOM);
    BOOST_REQUIRE(plan);
    BOOST_CHECK(plan->sweep);
    BOOST_CHECK_EQUAL(plan->total, 10U);

    // Two coins of 10 need 20 blocks between them, but one alone needs 10.
    plan = PlanFeeDrip(Coins({10, 10}, 100), 119, DENOM);
    BOOST_REQUIRE(plan);
    BOOST_CHECK_EQUAL(plan->total, 10U);
    plan = PlanFeeDrip(Coins({10, 10}, 100), 120, DENOM);
    BOOST_REQUIRE(plan);
    BOOST_CHECK_EQUAL(plan->total, 20U);

    // A young coin does not hold back an old one, nor join it early.
    std::vector<FeeDripCoin> coins = Coins({10, 3}, 100);
    coins[1].height = 108;
    plan = PlanFeeDrip(coins, 110, DENOM);
    BOOST_REQUIRE(plan);
    BOOST_REQUIRE_EQUAL(plan->coins.size(), 1U);
    BOOST_CHECK(plan->coins[0].outpoint == coins[0].outpoint);
    plan = PlanFeeDrip(coins, 121, DENOM);
    BOOST_REQUIRE(plan);
    BOOST_CHECK_EQUAL(plan->total, 13U);

    // Sixteen young coins do not hide an older, smaller one.
    coins = Coins(std::vector<CAmount>(16, 50), 100);
    coins.push_back({Outpoint(99), 2, 90, false});
    plan = PlanFeeDrip(coins, 101, DENOM);
    BOOST_REQUIRE(plan);
    BOOST_CHECK(plan->sweep);
    BOOST_CHECK_EQUAL(plan->total, 2U);

    // Every sweep, at every age, keeps the program's rule.
    coins = Coins({400, 300, 200, 100, 50, 25, 12, 6, 3, 1}, 0);
    for (size_t i = 0; i < coins.size(); ++i) coins[i].height = 37 * i;
    for (int height = 1; height < 1500; ++height) {
        plan = PlanFeeDrip(coins, height, DENOM);
        if (!plan) continue;
        BOOST_CHECK(plan->sweep);
        uint64_t total = 0;
        for (const FeeDripCoin& coin : plan->coins) {
            total += coin.amount;
            BOOST_CHECK(static_cast<uint64_t>(height - coin.height) >= plan->total);
        }
        BOOST_CHECK_EQUAL(total, plan->total);
    }
}

BOOST_AUTO_TEST_CASE(sweep_takes_the_best_subset)
{
    // The largest first would take 6 and stop.
    std::optional<FeeDripPlan> plan = PlanFeeDrip(Coins({6, 5, 5}, 100), 110, DENOM);
    BOOST_REQUIRE(plan);
    BOOST_CHECK(plan->sweep);
    BOOST_CHECK_EQUAL(plan->total, 10U);
    BOOST_REQUIRE_EQUAL(plan->coins.size(), 2U);
    BOOST_CHECK_EQUAL(plan->coins[0].amount, 5);
    BOOST_CHECK_EQUAL(plan->coins[1].amount, 5);
    // As much from fewer coins.
    plan = PlanFeeDrip(Coins({5, 5, 10}, 100), 110, DENOM);
    BOOST_REQUIRE(plan);
    BOOST_CHECK_EQUAL(plan->total, 10U);
    BOOST_CHECK_EQUAL(plan->coins.size(), 1U);

    // Against every subset, for coins of random amounts and ages.
    for (int round = 0; round < 300; ++round) {
        std::vector<FeeDripCoin> coins = Coins(std::vector<CAmount>(1 + InsecureRandRange(9)), 0);
        for (FeeDripCoin& coin : coins) {
            coin.amount = 1 + InsecureRandRange(150);
            coin.height = 1000 - InsecureRandRange(300);
        }
        uint64_t best = 0;
        for (uint32_t mask = 1; mask < (1U << coins.size()); ++mask) {
            uint64_t total = 0, age = 1440;
            for (size_t i = 0; i < coins.size(); ++i) {
                if (!(mask >> i & 1)) continue;
                total += coins[i].amount;
                age = std::min<uint64_t>(age, 1001 - coins[i].height);
            }
            if (total <= age) best = std::max(best, total);
        }
        plan = PlanFeeDrip(coins, 1001, DENOM);
        BOOST_CHECK_EQUAL(plan ? plan->total : 0, best);
        if (!plan) continue;
        uint64_t total = 0;
        std::set<COutPoint> used;
        for (const FeeDripCoin& coin : plan->coins) {
            total += coin.amount;
            used.insert(coin.outpoint);
            BOOST_CHECK(plan->total <= static_cast<uint64_t>(1001 - coin.height));
        }
        BOOST_CHECK_EQUAL(total, plan->total);
        BOOST_CHECK_EQUAL(used.size(), plan->coins.size());
    }
}

// At the largest denominator the best subset is still found, among as many coins
// as one transaction may spend, and in bounded time.
BOOST_AUTO_TEST_CASE(sweep_at_the_largest_denominator)
{
    constexpr uint64_t MAX_DENOM{node::MAX_FEE_DRIP_DENOM};
    constexpr int HEIGHT{100'000};
    // Every sum up to the denominator: 1 + 2 + 4 + ... + 32,768.
    std::vector<CAmount> amounts;
    for (size_t i = 0; i < FEE_DRIP_MAX_INPUTS; ++i) amounts.push_back(CAmount{1} << i);
    for (const int age : {1, 2, 40'000, 65'534, 65'535, 99'999}) {
        const auto plan = PlanFeeDrip(Coins(amounts, HEIGHT - age), HEIGHT, MAX_DENOM);
        BOOST_REQUIRE(plan);
        BOOST_CHECK(plan->sweep);
        BOOST_CHECK_EQUAL(plan->total, std::min<uint64_t>(age, MAX_DENOM));
    }
    // Coins that add up to sixteen times the denominator, and more of them than
    // are looked at.
    auto plan = ChooseFeeDrip(Coins(std::vector<CAmount>(64, MAX_DENOM), 0), HEIGHT, CFeeRate{0}, 0, [](CAmount amount) { return amount; }, MAX_DENOM);
    BOOST_REQUIRE(plan && plan->sweep);
    BOOST_CHECK_EQUAL(plan->total, MAX_DENOM);
    BOOST_CHECK_EQUAL(plan->coins.size(), 1U);

    // Against every subset: the most, from the fewest coins.
    int64_t elapsed = 0;
    for (int round = 0; round < 50; ++round) {
        std::vector<FeeDripCoin> coins = Coins(std::vector<CAmount>(round ? 1 + InsecureRandRange(11) : FEE_DRIP_MAX_INPUTS), 0);
        for (FeeDripCoin& coin : coins) {
            coin.amount = 1 + InsecureRandRange(round % 2 ? 20'000 : MAX_DENOM);
            coin.height = HEIGHT - 1 - InsecureRandRange(80'000);
        }
        uint64_t best = 0;
        size_t fewest = 0;
        for (uint32_t mask = 1; mask < (1U << coins.size()); ++mask) {
            uint64_t total = 0, limit = MAX_DENOM;
            size_t count = 0;
            for (size_t i = 0; i < coins.size(); ++i) {
                if (!(mask >> i & 1)) continue;
                ++count;
                total += coins[i].amount;
                limit = std::min<uint64_t>(limit, HEIGHT - coins[i].height);
            }
            if (total > limit || total < best || (total == best && count >= fewest)) continue;
            best = total;
            fewest = count;
        }
        const int64_t start = GetTimeMillis();
        // The sweeps only: a drip of the same coins may release more or less.
        std::optional<FeeDripPlan> sweep;
        for (const FeeDripPlan& found : node::FeeDripPlans(coins, HEIGHT, MAX_DENOM)) {
            if (found.sweep && (!sweep || found.total > sweep->total)) sweep = found;
        }
        elapsed += GetTimeMillis() - start;
        BOOST_CHECK_EQUAL(sweep ? sweep->total : 0, best);
        BOOST_CHECK_EQUAL(sweep ? sweep->coins.size() : 0, fewest);
        if (!sweep) continue;
        uint64_t total = 0;
        std::set<COutPoint> used;
        for (const FeeDripCoin& coin : sweep->coins) {
            total += coin.amount;
            used.insert(coin.outpoint);
            BOOST_CHECK(sweep->total <= static_cast<uint64_t>(HEIGHT - coin.height));
        }
        BOOST_CHECK_EQUAL(total, sweep->total);
        BOOST_CHECK_EQUAL(used.size(), sweep->coins.size());
    }
    BOOST_TEST_MESSAGE("50 sweeps at the largest denominator: " << elapsed << "ms");
    BOOST_CHECK(elapsed < 5000);
}

BOOST_AUTO_TEST_CASE(trims_what_does_not_pay_for_itself)
{
    // The weight is known without building the transaction.
    for (const bool sweep : {false, true}) {
        for (size_t n = 1; n <= FEE_DRIP_MAX_INPUTS; ++n) {
            FeeDripPlan plan;
            plan.drip_denom = DENOM;
            plan.sweep = sweep;
            plan.coins = Coins(std::vector<CAmount>(n, sweep ? 1 : MAX_MONEY / 16), 100);
            for (const FeeDripCoin& coin : plan.coins) plan.total += coin.amount;
            BOOST_CHECK_EQUAL(FeeDripWeight(sweep, n), (uint64_t)GetTransactionWeight(CTransaction(BuildFeeDripTx(plan, ASSET, Contract()))));
        }
    }

    const auto at_par = [](CAmount amount) { return amount; };
    const CFeeRate rate{100};
    // Fifteen atoms of dust would cost more than they add, and do not get to
    // make the whole drip too dear.
    std::vector<CAmount> amounts{200'000};
    amounts.resize(FEE_DRIP_MAX_INPUTS, 1);
    std::optional<FeeDripPlan> plan = PlanFeeDrip(Coins(amounts, 100), 101, DENOM);
    BOOST_REQUIRE(plan);
    BOOST_CHECK_EQUAL(plan->coins.size(), FEE_DRIP_MAX_INPUTS);
    BOOST_CHECK(plan->Release() < rate.GetFee((FeeDripWeight(false, FEE_DRIP_MAX_INPUTS) + 3) / 4));
    BOOST_REQUIRE(TrimFeeDrip(*plan, rate, 0, at_par));
    BOOST_REQUIRE_EQUAL(plan->coins.size(), 1U);
    BOOST_CHECK_EQUAL(plan->total, 200'000U);

    // Exactly at the floor, and one atom below; the coinbase output counts.
    const CAmount floor = rate.GetFee((FeeDripWeight(false, 1) + 400 + 3) / 4);
    plan = PlanFeeDrip(Coins({floor * 1440}, 100), 101, DENOM);
    BOOST_CHECK(TrimFeeDrip(*plan, rate, 400, at_par));
    BOOST_CHECK(!TrimFeeDrip(*plan, rate, 800, at_par));
    plan = PlanFeeDrip(Coins({(floor - 1) * 1440}, 100), 101, DENOM);
    BOOST_CHECK(!TrimFeeDrip(*plan, rate, 400, at_par));

    // Coins too small to drip but together stay together, and free keeps all.
    plan = PlanFeeDrip(Coins({721, 720, 1}, 100), 101, DENOM);
    BOOST_CHECK(TrimFeeDrip(*plan, CFeeRate{0}, 0, at_par));
    BOOST_CHECK_EQUAL(plan->coins.size(), 3U);
}

// A drip and a sweep are each held to the fee floor at their own weight, and the
// better one is taken: dust cannot turn a sweep into a drip of next to nothing.
BOOST_AUTO_TEST_CASE(young_dust_does_not_suppress_a_sweep)
{
    const auto at_par = [](CAmount amount) { return amount; };
    const CFeeRate rate{100};
    std::vector<FeeDripCoin> coins = Coins({1440, 1}, 0);
    coins[1].height = 1439;
    std::optional<FeeDripPlan> plan = PlanFeeDrip(coins, 1440, DENOM);
    BOOST_REQUIRE(plan);
    BOOST_CHECK(plan->sweep);
    BOOST_CHECK_EQUAL(plan->Release(), 1440);
    // The drip of all 1,441 atoms releases 2, well below the floor.
    for (const CFeeRate& floor : {CFeeRate{0}, rate}) {
        plan = ChooseFeeDrip(coins, 1440, floor, 0, at_par, DENOM);
        BOOST_REQUIRE(plan);
        BOOST_CHECK(plan->sweep);
        BOOST_CHECK_EQUAL(plan->total, 1440U);
        BOOST_REQUIRE_EQUAL(plan->coins.size(), 1U);
        BOOST_CHECK(plan->coins[0].outpoint == coins[0].outpoint);
    }
    // One block earlier the 1,440 atoms are not ready: a free drip, or nothing.
    coins[1].height = 1438;
    plan = ChooseFeeDrip(coins, 1439, CFeeRate{0}, 0, at_par, DENOM);
    BOOST_REQUIRE(plan);
    BOOST_CHECK(!plan->sweep);
    BOOST_CHECK_EQUAL(plan->Release(), 2);
    BOOST_CHECK(!ChooseFeeDrip(coins, 1439, rate, 0, at_par, DENOM));

    // Beside a coin that drips, whichever is worth more.
    plan = ChooseFeeDrip(Coins({1440 * 1000, 1440}, 0), 1440, rate, 0, at_par, DENOM);
    BOOST_REQUIRE(plan);
    BOOST_CHECK(plan->sweep);
    plan = ChooseFeeDrip(Coins({1440 * 2000, 1440}, 0), 1440, rate, 0, at_par, DENOM);
    BOOST_REQUIRE(plan);
    BOOST_CHECK(!plan->sweep);
    BOOST_CHECK_EQUAL(plan->total, 1440U * 2000);

    // The sweep releasing the most (51 + 49) costs more than it brings, and so
    // does each half of it; the one coin of 99 pays.
    const CFeeRate dear{120};
    const CAmount one = dear.GetFee((FeeDripWeight(true, 1) + 3) / 4);
    BOOST_REQUIRE(one > 51 && one <= 99);
    coins = Coins({99, 51, 49}, 0);
    plan = PlanFeeDrip(coins, 100, DENOM);
    BOOST_REQUIRE(plan);
    BOOST_CHECK_EQUAL(plan->total, 100U);
    plan = ChooseFeeDrip(coins, 100, dear, 0, at_par, DENOM);
    BOOST_REQUIRE(plan);
    BOOST_CHECK(plan->sweep);
    BOOST_CHECK_EQUAL(plan->total, 99U);
}

BOOST_AUTO_TEST_CASE(limits)
{
    // The sixteen largest coins.
    std::vector<CAmount> amounts;
    for (int i = 1; i <= 20; ++i) amounts.push_back(1000 * i);
    std::optional<FeeDripPlan> plan = PlanFeeDrip(Coins(amounts, 100), 101, DENOM);
    BOOST_REQUIRE(plan);
    BOOST_CHECK_EQUAL(plan->coins.size(), FEE_DRIP_MAX_INPUTS);
    BOOST_CHECK_EQUAL(plan->total, 200000U); // 5,000 to 20,000

    // Never more than MAX_MONEY in total; a smaller coin that fits still joins.
    plan = PlanFeeDrip(Coins({MAX_MONEY, MAX_MONEY, 5}, 100), 101, DENOM);
    BOOST_REQUIRE(plan);
    BOOST_CHECK_EQUAL(plan->total, static_cast<uint64_t>(MAX_MONEY));
    plan = PlanFeeDrip(Coins({MAX_MONEY - 5, 6, 5}, 100), 101, DENOM);
    BOOST_REQUIRE(plan);
    BOOST_CHECK_EQUAL(plan->coins.size(), 2U);
    BOOST_CHECK_EQUAL(plan->total, static_cast<uint64_t>(MAX_MONEY));
    TxValidationState state;
    BOOST_CHECK(CheckTransaction(CTransaction(BuildFeeDripTx(*plan, ASSET, Contract())), state));

    // Amounts no output can hold are passed over.
    BOOST_CHECK(!PlanFeeDrip(Coins({0, -1, MAX_MONEY + 1}, 100), 5000, DENOM));

    // A coinbase output waits for its maturity.
    std::vector<FeeDripCoin> coins = Coins({5000}, 100);
    coins[0].coinbase = true;
    const int maturity = CoinbaseMaturityAt(200);
    BOOST_CHECK(!PlanFeeDrip(coins, 100 + maturity - 1, DENOM));
    BOOST_CHECK(PlanFeeDrip(coins, 100 + maturity, DENOM));
}

BOOST_AUTO_TEST_CASE(only_explicit_coins_at_the_script)
{
    BOOST_CHECK(FeeDripCoinAmount(CTxOut(ASSET, 5, FeeDripScript()), FeeDripScript()) == std::optional<CAmount>{5});
    BOOST_CHECK(!FeeDripCoinAmount(CTxOut(ASSET, 5, CScript() << OP_TRUE), FeeDripScript()));
    BOOST_CHECK(!FeeDripCoinAmount(CTxOut(ASSET, 0, FeeDripScript()), FeeDripScript()));
    BOOST_CHECK(!FeeDripCoinAmount(CTxOut(ASSET, MAX_MONEY + 1, FeeDripScript()), FeeDripScript()));
    CConfidentialValue blinded_value;
    blinded_value.vchCommitment.assign(33, 0x08);
    CConfidentialAsset blinded_asset;
    blinded_asset.vchCommitment.assign(33, 0x0a);
    BOOST_CHECK(!FeeDripCoinAmount(CTxOut(ASSET, blinded_value, FeeDripScript()), FeeDripScript()));
    BOOST_CHECK(!FeeDripCoinAmount(CTxOut(blinded_asset, 5, FeeDripScript()), FeeDripScript()));
}

// The tracker follows blocks that extend its own and ignores any other, and a
// disconnected block gives back the coins it had spent.
BOOST_FIXTURE_TEST_CASE(tracker_follows_the_chain, FeeDripSetup)
{
    LOCK(::cs_main);
    CChainState& chainstate = m_node.chainman->ActiveChainstate();
    const CBlockIndex& genesis = *chainstate.m_chain.Tip();
    FeeDripTracker& tracker = *g_fee_drip_tracker;
    BOOST_REQUIRE(tracker.Sync(chainstate));
    CCoinsViewCache coins(&chainstate.CoinsTip());
    const auto at = [&](const CBlockIndex& tip) { return Candidates(tracker, tip.GetBlockHash(), tip.nHeight + 1, coins); };
    BOOST_CHECK(at(genesis).empty());

    CMutableTransaction create;
    create.vin.emplace_back(Outpoint(1));
    create.vout.emplace_back(ASSET, 5000, FeeDripScript());
    create.vout.emplace_back(ASSET, 7, CScript() << OP_TRUE);
    const COutPoint created(create.GetHash(), 0);
    CMutableTransaction spend = BuildFeeDripTx(*PlanFeeDrip({{created, 5000, 1, false}}, 2, DENOM), ASSET, Contract());
    spend.vin.emplace_back(Outpoint(2)); // no fee-drip coin: nothing to restore
    spend.witness.vtxinwit.emplace_back();
    const COutPoint rolled(spend.GetHash(), 0);
    const FakeBlock one(genesis, uint256S("01"), {create});
    const FakeBlock two(one.index, uint256S("02"), {spend});

    tracker.Connect(two.block, two.index); // does not follow genesis
    BOOST_CHECK(at(genesis).empty());
    tracker.Connect(one.block, one.index);
    BOOST_CHECK(at(genesis).empty()); // no longer the tracked block
    std::vector<FeeDripCandidate> found = at(one.index);
    BOOST_REQUIRE_EQUAL(found.size(), 1U);
    BOOST_CHECK(found[0].asset == ASSET);
    BOOST_REQUIRE_EQUAL(found[0].plan.coins.size(), 1U);
    BOOST_CHECK(found[0].plan.coins[0].outpoint == created);
    BOOST_CHECK_EQUAL(found[0].plan.coins[0].amount, 5000);
    BOOST_CHECK_EQUAL(found[0].plan.coins[0].height, 1);
    tracker.Connect(two.block, two.index);
    found = at(two.index);
    BOOST_REQUIRE_EQUAL(found.size(), 1U);
    BOOST_CHECK(found[0].plan.coins[0].outpoint == rolled);

    tracker.Disconnect(one.block, one.index); // not the tracked block
    BOOST_CHECK_EQUAL(at(two.index).size(), 1U);
    coins.AddCoin(created, Coin(create.vout[0], 1, false), false);
    tracker.Disconnect(two.block, two.index);
    // Asked about another tip, it says nothing and forgets nothing.
    BOOST_CHECK_EQUAL(tracker.RestoredCount(), 1U);
    BOOST_CHECK(at(two.index).empty());
    BOOST_CHECK_EQUAL(tracker.RestoredCount(), 1U);
    found = at(one.index);
    BOOST_CHECK_EQUAL(tracker.RestoredCount(), 0U);
    BOOST_REQUIRE_EQUAL(found.size(), 1U);
    BOOST_CHECK(found[0].plan.coins[0].outpoint == created);
    BOOST_CHECK_EQUAL(found[0].plan.coins[0].height, 1);
    tracker.Disconnect(one.block, one.index);
    BOOST_CHECK(at(genesis).empty());
    BOOST_CHECK_EQUAL(tracker.TrackedCount(), 0U);
    BOOST_CHECK_EQUAL(tracker.ScanCount(), 1U);
}

// Up to 144 blocks behind the tracker reads the blocks; further, the UTXO set.
BOOST_FIXTURE_TEST_CASE(tracker_catches_up_or_rescans, FeeDripSetup)
{
    CChainState& chainstate = m_node.chainman->ActiveChainstate();
    FeeDripTracker within_limit(Params(), DENOM), past_limit(Params(), DENOM);
    {
        LOCK(::cs_main);
        AddCoin(1, ::policyAsset, 1'000'000'000);
        BOOST_REQUIRE(within_limit.Sync(chainstate));
        BOOST_REQUIRE(past_limit.Sync(chainstate));
        BOOST_CHECK_EQUAL(within_limit.ScanCount(), 1U);
    }
    // Every block drips, so every block moves the coin.
    const auto same_as_a_scan = [&](FeeDripTracker& tracker) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        const CBlockIndex& tip = *chainstate.m_chain.Tip();
        FeeDripTracker fresh(Params(), DENOM);
        BOOST_REQUIRE(fresh.Sync(chainstate));
        const auto a = Candidates(tracker, tip.GetBlockHash(), tip.nHeight + 1, chainstate.CoinsTip());
        const auto b = Candidates(fresh, tip.GetBlockHash(), tip.nHeight + 1, chainstate.CoinsTip());
        BOOST_REQUIRE_EQUAL(a.size(), 1U);
        BOOST_REQUIRE_EQUAL(b.size(), 1U);
        BOOST_CHECK(a[0].plan.coins[0].outpoint == b[0].plan.coins[0].outpoint);
        BOOST_CHECK_EQUAL(a[0].plan.total, b[0].plan.total);
        BOOST_CHECK(a[0].plan.total < 1'000'000'000U);
        BOOST_CHECK_EQUAL(tracker.TrackedCount(), 1U);
    };
    for (int i = 0; i < 144; ++i) Mine();
    {
        LOCK(::cs_main);
        BOOST_REQUIRE(within_limit.Sync(chainstate));
        BOOST_CHECK_EQUAL(within_limit.ScanCount(), 1U);
        same_as_a_scan(within_limit);
    }
    Mine();
    {
        LOCK(::cs_main);
        BOOST_REQUIRE(past_limit.Sync(chainstate)); // 145 behind
        BOOST_CHECK_EQUAL(past_limit.ScanCount(), 2U);
        same_as_a_scan(past_limit);
    }
    // And back, over blocks that are no longer in the chain.
    BlockValidationState state;
    CBlockIndex* undone = WITH_LOCK(::cs_main, return chainstate.m_chain[143]);
    BOOST_REQUIRE(chainstate.InvalidateBlock(state, undone));
    LOCK(::cs_main);
    BOOST_REQUIRE_EQUAL(chainstate.m_chain.Height(), 142);
    BOOST_REQUIRE(past_limit.Sync(chainstate));
    BOOST_CHECK_EQUAL(past_limit.ScanCount(), 2U);
    BOOST_CHECK_EQUAL(past_limit.RestoredCount(), 1U); // what is left of the three
    same_as_a_scan(past_limit);
    BOOST_CHECK_EQUAL(past_limit.RestoredCount(), 0U);
}

BOOST_FIXTURE_TEST_CASE(tracker_is_bounded, FeeDripSetup)
{
    LOCK(::cs_main);
    CChainState& chainstate = m_node.chainman->ActiveChainstate();
    const CBlockIndex& genesis = *chainstate.m_chain.Tip();
    SetRates({{ASSET, exchange_rate_scale}});
    FeeDripTracker tracker(Params(), DENOM, /*max_coins=*/10, /*max_per_asset=*/4);
    BOOST_REQUIRE(tracker.Sync(chainstate));

    // One asset's smallest coins go first.
    CMutableTransaction tx;
    tx.vin.emplace_back(Outpoint(1));
    for (int i = 1; i <= 6; ++i) tx.vout.emplace_back(ASSET, 10'000 * i, FeeDripScript());
    // Then the pots without a rate, whatever they hold.
    for (int i = 0; i < 20; ++i) tx.vout.emplace_back(NumberedAsset(i), MAX_MONEY / 100, FeeDripScript());
    for (int i = 1; i <= 4; ++i) tx.vout.emplace_back(::policyAsset, 10'000 * i, FeeDripScript());
    const FakeBlock one(genesis, uint256S("01"), {tx});
    tracker.Connect(one.block, one.index);
    BOOST_CHECK_EQUAL(tracker.TrackedCount(), 10U);
    std::vector<FeeDripCandidate> found = Candidates(tracker, one.hash, 2, chainstate.CoinsTip());
    BOOST_REQUIRE_EQUAL(found.size(), 4U);
    BOOST_CHECK(found[0].asset == ::policyAsset);
    BOOST_CHECK_EQUAL(found[0].plan.total, 100'000U);
    BOOST_CHECK(found[1].asset == ASSET);
    BOOST_CHECK_EQUAL(found[1].plan.total, 180'000U); // 30,000 to 60,000

    // A node that never asks does not collect restored coins without end: past
    // the limit it forgets the lot, and the next template scans.
    const std::vector<unsigned char> control_block = BuildFeeDripTx(found[0].plan, ASSET, Contract()).witness.vtxinwit[0].scriptWitness.stack.back();
    const auto spends = [&](size_t n) {
        CMutableTransaction spend;
        for (size_t i = 0; i < n; ++i) spend.vin.emplace_back(Outpoint(1000 + i));
        spend.witness.vtxinwit.resize(n);
        for (CTxInWitness& witness : spend.witness.vtxinwit) witness.scriptWitness.stack = {control_block};
        return spend;
    };
    const FakeBlock two(one.index, uint256S("02"), {spends(FEE_DRIP_MAX_RESTORED)});
    tracker.Connect(two.block, two.index);
    tracker.Disconnect(two.block, two.index);
    BOOST_CHECK_EQUAL(tracker.RestoredCount(), FEE_DRIP_MAX_RESTORED);
    BOOST_CHECK_EQUAL(tracker.TrackedCount(), 10U);
    const FakeBlock three(one.index, uint256S("03"), {spends(FEE_DRIP_MAX_RESTORED + 1)});
    tracker.Connect(three.block, three.index);
    tracker.Disconnect(three.block, three.index);
    BOOST_CHECK_EQUAL(tracker.RestoredCount(), 0U);
    BOOST_CHECK_EQUAL(tracker.TrackedCount(), 0U);
    BOOST_CHECK(Candidates(tracker, one.hash, 2, chainstate.CoinsTip()).empty());
    BOOST_REQUIRE(tracker.Sync(chainstate));
    BOOST_CHECK_EQUAL(tracker.ScanCount(), 2U);
}

// Pots of listed assets fill the tracker to its real limits, and still a larger
// coin of one of them gets in, and any of the policy asset.
BOOST_FIXTURE_TEST_CASE(saturated_tracker_takes_better_coins, FeeDripSetup)
{
    constexpr uint32_t ASSETS{25};
    static_assert(ASSETS * FEE_DRIP_MAX_TRACKED_PER_ASSET > FEE_DRIP_MAX_TRACKED);
    std::map<CAsset, CAmount> rates;
    for (uint32_t a = 0; a < ASSETS; ++a) rates.emplace(NumberedAsset(a), exchange_rate_scale);
    SetRates(rates);
    FeeDripCoins coins(FEE_DRIP_MAX_TRACKED, FEE_DRIP_MAX_TRACKED_PER_ASSET);
    uint32_t n = 0;
    const auto add = [&](const CAsset& asset, CAmount amount) {
        const COutPoint outpoint = Outpoint(n++);
        coins.Add(asset, {outpoint, amount, 0, false});
        return outpoint;
    };
    // Late enough for every coin here to be swept, so both ends are looked at.
    const auto held = [&](const CAsset& asset) {
        std::map<COutPoint, CAmount> found;
        for (const FeeDripCoin& coin : coins.Select(asset, 1'000'000, [](const COutPoint&) { return false; })) found.emplace(coin.outpoint, coin.amount);
        return found;
    };
    for (uint32_t a = 0; a < ASSETS; ++a) {
        for (uint32_t i = 0; i < FEE_DRIP_MAX_TRACKED_PER_ASSET; ++i) add(NumberedAsset(a), 2 + i);
    }
    BOOST_CHECK_EQUAL(coins.Size(), FEE_DRIP_MAX_TRACKED);

    for (uint32_t a = 0; a < ASSETS; ++a) {
        const CAsset asset = NumberedAsset(a);
        const auto before = held(asset);
        const auto least = std::min_element(before.begin(), before.end(), [](const auto& x, const auto& y) { return x.second < y.second; });
        BOOST_REQUIRE(least != before.end());
        // Smaller than all the asset holds: refused. Larger: in, for the smallest.
        const COutPoint dust = add(asset, 1);
        BOOST_CHECK(!held(asset).count(dust));
        BOOST_CHECK(held(asset).count(least->first));
        const COutPoint large = add(asset, 1'000'000);
        BOOST_CHECK(held(asset).count(large));
        BOOST_CHECK(!held(asset).count(least->first));
        BOOST_CHECK_EQUAL(coins.Size(), FEE_DRIP_MAX_TRACKED);
    }

    // The policy asset gets in with any amount, and no dust gets it out.
    const COutPoint first = add(::policyAsset, 5), second = add(::policyAsset, 3);
    BOOST_CHECK_EQUAL(coins.Size(), FEE_DRIP_MAX_TRACKED);
    for (uint32_t a = 0; a < ASSETS; ++a) {
        for (int i = 0; i < 200; ++i) add(NumberedAsset(a), 1'000'000);
    }
    // Nor do pots this node collects nothing from.
    for (uint32_t a = 0; a < 200; ++a) add(NumberedAsset(1000 + a), MAX_MONEY);
    BOOST_CHECK_EQUAL(coins.Size(), FEE_DRIP_MAX_TRACKED);
    BOOST_CHECK(held(::policyAsset) == (std::map<COutPoint, CAmount>{{first, 5}, {second, 3}}));
    BOOST_CHECK(held(NumberedAsset(1000)).empty());
}

// What goes first when the tracker is full.
BOOST_FIXTURE_TEST_CASE(tracker_drops_the_worthless_first, FeeDripSetup)
{
    const auto count = [](const FeeDripCoins& coins, const CAsset& asset) {
        return coins.Select(asset, 1, [](const COutPoint&) { return false; }).size();
    };
    SetRates({{ASSET, exchange_rate_scale}, {ASSET_B, 0}});
    uint32_t n = 0;
    FeeDripCoins coins(8, 6);
    const auto add = [&](const CAsset& asset, CAmount amount) { coins.Add(asset, {Outpoint(n++), amount, 0, false}); };
    // Listed at zero is refused, and protects nothing.
    for (int i = 0; i < 2; ++i) add(ASSET, 10 + i);
    for (int i = 0; i < 4; ++i) add(ASSET_B, MAX_MONEY);
    for (int i = 0; i < 2; ++i) add(::policyAsset, 100);
    add(ASSET, 1);
    BOOST_CHECK_EQUAL(count(coins, ASSET_B), 0U);
    BOOST_CHECK_EQUAL(count(coins, ASSET), 3U);
    BOOST_CHECK_EQUAL(count(coins, ::policyAsset), 2U);
    // Nor does a rate, where only the policy asset can be collected.
    g_con_any_asset_fees = false;
    for (int i = 0; i < 3; ++i) add(::policyAsset, 1);
    add(::policyAsset, 1);
    BOOST_CHECK_EQUAL(count(coins, ASSET), 0U);
    BOOST_CHECK_EQUAL(count(coins, ::policyAsset), 6U);
    g_con_any_asset_fees = true;
    // With nothing but the policy asset held, a coin of another is refused.
    FeeDripCoins policy_only(2, 6);
    for (int i = 0; i < 2; ++i) policy_only.Add(::policyAsset, {Outpoint(n++), 1, 0, false});
    policy_only.Add(ASSET, {Outpoint(n++), MAX_MONEY, 0, false});
    BOOST_CHECK_EQUAL(count(policy_only, ASSET), 0U);
    BOOST_CHECK_EQUAL(count(policy_only, ::policyAsset), 2U);
}

// However many assets have a rate, the best come back, in order.
BOOST_FIXTURE_TEST_CASE(many_priced_pots_keep_the_best, FeeDripSetup)
{
    LOCK(::cs_main);
    CChainState& chainstate = m_node.chainman->ActiveChainstate();
    constexpr uint32_t POTS{10'000};
    std::map<CAsset, CAmount> rates;
    for (uint32_t i = 0; i < POTS; ++i) {
        // 7,919 is prime to POTS: every rank once, in no order of asset.
        AddCoin(i, NumberedAsset(i), 1440 * (1 + int64_t{i} * 7919 % POTS));
        rates.emplace(NumberedAsset(i), exchange_rate_scale);
    }
    AddCoin(POTS, ::policyAsset, 1);
    SetRates(rates);
    FeeDripTracker tracker(Params(), DENOM);
    BOOST_REQUIRE(tracker.Sync(chainstate));
    BOOST_CHECK_EQUAL(tracker.TrackedCount(), POTS + 1);
    const std::vector<FeeDripCandidate> found = Candidates(tracker, chainstate.m_chain.Tip()->GetBlockHash(), 1, chainstate.CoinsTip());
    BOOST_REQUIRE_EQUAL(found.size(), FEE_DRIP_MAX_ATTEMPTS);
    BOOST_CHECK(found[0].asset == ::policyAsset);
    for (size_t i = 1; i < found.size(); ++i) BOOST_CHECK_EQUAL(found[i].value, CAmount(POTS - (i - 1)));
}

// Where any asset pays fees, the policy asset follows the whitelist too, which
// starts empty on the public chains.
BOOST_FIXTURE_TEST_CASE(policy_asset_follows_the_whitelist, FeeDripSetup)
{
    LOCK(::cs_main);
    AddCoin(1, ::policyAsset, 1'000'000'000);
    BOOST_CHECK_EQUAL(Template()->block.vtx.size(), 2U);
    ExchangeRateMap::GetInstance().SetRates({});
    BOOST_REQUIRE(ExchangeRateMap::GetInstance().GetRates().empty());
    BOOST_CHECK_EQUAL(Template()->block.vtx.size(), 1U);
    BOOST_CHECK_EQUAL(g_fee_drip_tracker->TrackedCount(), 1U);
    // Then it is an asset without a rate like any other, collected on request.
    m_options.drip_unpriced = true;
    BOOST_CHECK_EQUAL(Claimed(Template()->block, ::policyAsset), 694'445);
    // Listed at zero, it is refused even so.
    ExchangeRateMap::GetInstance().SetRates({{::policyAsset, 0}});
    BOOST_CHECK_EQUAL(Template()->block.vtx.size(), 1U);
    // Where it alone pays fees, no whitelist is asked.
    m_options.drip_unpriced = false;
    g_con_any_asset_fees = false;
    BOOST_CHECK_EQUAL(Claimed(Template()->block, ::policyAsset), 694'445);
}

// Among pots worth the same, which come first changes with every block.
BOOST_FIXTURE_TEST_CASE(equal_pots_take_turns, FeeDripSetup)
{
    LOCK(::cs_main);
    CChainState& chainstate = m_node.chainman->ActiveChainstate();
    constexpr uint32_t POTS{64};
    for (uint32_t i = 0; i < POTS; ++i) AddCoin(i, NumberedAsset(i), 1'000'000);
    for (const bool priced : {false, true}) {
        std::map<CAsset, CAmount> rates;
        for (uint32_t i = 0; priced && i < POTS; ++i) rates.emplace(NumberedAsset(i), exchange_rate_scale);
        SetRates(rates);
        FeeDripTracker tracker(Params(), DENOM);
        BOOST_REQUIRE(tracker.Sync(chainstate));
        std::vector<std::unique_ptr<FakeBlock>> blocks;
        std::set<CAsset> served, first;
        const CBlockIndex* tip = chainstate.m_chain.Tip();
        for (int n = 0; n < 60; ++n) {
            const std::vector<FeeDripCandidate> found = Candidates(tracker, tip->GetBlockHash(), tip->nHeight + 1, chainstate.CoinsTip());
            const std::vector<FeeDripCandidate> again = Candidates(tracker, tip->GetBlockHash(), tip->nHeight + 1, chainstate.CoinsTip());
            BOOST_REQUIRE_EQUAL(found.size(), FEE_DRIP_MAX_ATTEMPTS);
            BOOST_REQUIRE_EQUAL(again.size(), FEE_DRIP_MAX_ATTEMPTS);
            for (size_t i = 0; i < found.size(); ++i) BOOST_CHECK(found[i].asset == again[i].asset);
            first.insert(found[0].asset);
            for (size_t i = 0; i < FEE_DRIP_MAX_POTS_PER_BLOCK; ++i) served.insert(found[i].asset);
            blocks.push_back(std::make_unique<FakeBlock>(*tip, InsecureRand256(), std::vector<CMutableTransaction>{}));
            tracker.Connect(blocks.back()->block, blocks.back()->index);
            tip = &blocks.back()->index;
        }
        // Sixteen in sixty-four each time: all but surely every one by now.
        BOOST_CHECK_EQUAL(served.size(), POTS);
        BOOST_CHECK(first.size() > 20);
    }
}

// However many pots there are, only the few that may be tried are planned.
BOOST_FIXTURE_TEST_CASE(many_pots_plan_fast, FeeDripSetup)
{
    LOCK(::cs_main);
    CChainState& chainstate = m_node.chainman->ActiveChainstate();
    constexpr uint32_t POTS{50'000};
    for (uint32_t i = 0; i < POTS; ++i) AddCoin(i, NumberedAsset(i), 1'000'000);
    AddCoin(POTS, ::policyAsset, 1'000'000'000);
    BOOST_REQUIRE(g_fee_drip_tracker->Sync(chainstate));
    BOOST_CHECK_EQUAL(g_fee_drip_tracker->TrackedCount(), POTS + 1);
    const uint256 tip = chainstate.m_chain.Tip()->GetBlockHash();
    const int64_t start = GetTimeMillis();
    for (int i = 0; i < 10; ++i) {
        const std::vector<FeeDripCandidate> found = Candidates(*g_fee_drip_tracker, tip, 1, chainstate.CoinsTip());
        BOOST_REQUIRE_EQUAL(found.size(), FEE_DRIP_MAX_ATTEMPTS);
        BOOST_CHECK(found[0].asset == ::policyAsset);
    }
    const int64_t elapsed = GetTimeMillis() - start;
    BOOST_TEST_MESSAGE("10 plans over 50,000 pots: " << elapsed << "ms");
    // Building every transaction would write 80 MB each time.
    BOOST_CHECK(elapsed < 5000);
}

// The template runs the pinned program for real, and TestBlockValidity passes
// with the coinbase claiming every asset's fee.
BOOST_FIXTURE_TEST_CASE(template_drips_every_asset_once, FeeDripSetup)
{
    LOCK(::cs_main);
    CConfidentialValue blinded_value;
    blinded_value.vchCommitment.assign(33, 0x08);
    for (uint32_t i = 0; i < 20; ++i) AddCoin(i, ::policyAsset, 100'000 + i);
    AddCoin(100, ASSET, 1'000'000);
    AddCoin(101, ASSET, blinded_value);
    AddCoin(102, ASSET_B, 1); // swept: it has waited one block
    AddCoin(103, ASSET_C, 2); // one block short

    m_options.drip_unpriced = true;
    const std::unique_ptr<CBlockTemplate> tmpl = Template();
    BOOST_REQUIRE(tmpl);
    const CBlock& block = tmpl->block;
    BOOST_REQUIRE_EQUAL(block.vtx.size(), 4U);
    BOOST_CHECK_EQUAL(block.vtx[1]->vin.size(), FEE_DRIP_MAX_INPUTS); // the policy asset first
    const CAmount policy_total = 16 * 100'000 + (4 + 19) * 16 / 2;
    BOOST_CHECK_EQUAL(block.vtx[1]->vout[0].nValue.GetAmount(), policy_total - (CAmount)FeeDripAmount(policy_total, DENOM));
    BOOST_CHECK_EQUAL(Claimed(block, ::policyAsset), (CAmount)FeeDripAmount(policy_total, DENOM));
    BOOST_CHECK_EQUAL(Claimed(block, ASSET), 695);
    BOOST_CHECK_EQUAL(Claimed(block, ASSET_B), 1);
    BOOST_CHECK_EQUAL(Claimed(block, ASSET_C), 0);
    BOOST_CHECK(GetBlockWeight(block) < (int64_t)DEFAULT_BLOCK_MAX_WEIGHT);

    // No tracker, no drips: what -dripstakerfees=0 leaves.
    g_fee_drip_tracker.reset();
    BOOST_CHECK_EQUAL(Template()->block.vtx.size(), 1U);
}

BOOST_FIXTURE_TEST_CASE(template_keeps_its_limits, FeeDripSetup)
{
    LOCK(::cs_main);
    for (uint32_t i = 0; i < 40; ++i) AddCoin(i, NumberedAsset(i), 1'000'000);
    // Pots in assets without a rate are left alone unless asked for.
    BOOST_CHECK_EQUAL(Template()->block.vtx.size(), 1U);
    m_options.drip_unpriced = true;
    BOOST_CHECK_EQUAL(Template()->block.vtx.size(), 1 + FEE_DRIP_MAX_POTS_PER_BLOCK);

    m_options.nBlockMaxWeight = 20'000;
    const std::unique_ptr<CBlockTemplate> tmpl = Template();
    BOOST_CHECK(tmpl->block.vtx.size() > 1);
    BOOST_CHECK(tmpl->block.vtx.size() < 1 + FEE_DRIP_MAX_POTS_PER_BLOCK);
    BOOST_CHECK(GetBlockWeight(tmpl->block) <= 20'000);

    // Where only the policy asset pays fees, a coinbase could not claim these.
    m_options.nBlockMaxWeight = DEFAULT_BLOCK_MAX_WEIGHT;
    g_con_any_asset_fees = false;
    BOOST_CHECK_EQUAL(Template()->block.vtx.size(), 1U);
}

// A drip has to be worth the least fee rate the block takes, at this node's rate.
BOOST_FIXTURE_TEST_CASE(template_wants_drips_worth_their_weight, FeeDripSetup)
{
    LOCK(::cs_main);
    AddCoin(1, ::policyAsset, 1'000'000'000);
    AddCoin(2, ASSET, 1'000'000);   // releases 695 atoms
    AddCoin(3, ASSET_B, 1'000'000);
    AddCoin(4, ASSET_C, 1'000'000);
    SetRates({{ASSET, exchange_rate_scale}, {ASSET_B, exchange_rate_scale / 100}, {ASSET_C, 0}});
    std::unique_ptr<CBlockTemplate> tmpl = Template();
    BOOST_CHECK_EQUAL(tmpl->block.vtx.size(), 3U);
    BOOST_CHECK_EQUAL(Claimed(tmpl->block, ::policyAsset), 694'445);
    BOOST_CHECK_EQUAL(Claimed(tmpl->block, ASSET), 695);
    // One listed at zero is refused, not without a rate.
    m_options.drip_unpriced = true;
    BOOST_CHECK_EQUAL(Template()->block.vtx.size(), 3U);
    m_options.blockMinFeeRate = CFeeRate{0};
    tmpl = Template();
    BOOST_CHECK_EQUAL(tmpl->block.vtx.size(), 4U);
    BOOST_CHECK_EQUAL(Claimed(tmpl->block, ASSET_B), 695);
}

// A pot that fails gives its place to the next, for a bounded number of tries.
BOOST_FIXTURE_TEST_CASE(template_fills_the_place_of_a_failed_drip, FeeDripSetup)
{
    LOCK(::cs_main);
    CChainState& chainstate = m_node.chainman->ActiveChainstate();
    constexpr uint32_t POTS{FEE_DRIP_MAX_ATTEMPTS + 1};
    std::map<CAsset, CAmount> rates;
    // In order of value: 0 first.
    for (uint32_t i = 0; i < POTS; ++i) {
        AddCoin(i, NumberedAsset(i), 1'440'000 * (100 - i));
        rates.emplace(NumberedAsset(i), exchange_rate_scale);
    }
    SetRates(rates);
    const auto claimed = [&](uint32_t i) { return Claimed(Template()->block, NumberedAsset(i)); };
    BOOST_CHECK_EQUAL(claimed(15), 85'000);
    BOOST_CHECK_EQUAL(claimed(16), 0);
    // The tracker still has the coin, the chain does not.
    BOOST_REQUIRE(chainstate.CoinsTip().SpendCoin(Outpoint(0)));
    const std::unique_ptr<CBlockTemplate> tmpl = Template();
    BOOST_CHECK_EQUAL(tmpl->block.vtx.size(), 1 + FEE_DRIP_MAX_POTS_PER_BLOCK);
    BOOST_CHECK_EQUAL(Claimed(tmpl->block, NumberedAsset(0)), 0);
    BOOST_CHECK_EQUAL(Claimed(tmpl->block, NumberedAsset(16)), 84'000);
    BOOST_CHECK_EQUAL(Claimed(tmpl->block, NumberedAsset(17)), 0);
    // With all it would try gone, it does not go on to the one after.
    for (uint32_t i = 1; i < FEE_DRIP_MAX_ATTEMPTS; ++i) BOOST_REQUIRE(chainstate.CoinsTip().SpendCoin(Outpoint(i)));
    BOOST_CHECK_EQUAL(Template()->block.vtx.size(), 1U);
}

// A template that fails validation with drips in it is built again without.
BOOST_FIXTURE_TEST_CASE(template_falls_back_to_no_drips, FeeDripSetup)
{
    LOCK(::cs_main);
    AddCoin(1, ::policyAsset, 1'000'000'000);
    std::vector<size_t> built;
    m_options.alter_block_for_testing = [&](CBlock& block) {
        built.push_back(block.vtx.size());
        if (block.vtx.size() == 1) return;
        CMutableTransaction coinbase(*block.vtx[0]); // claims an atom too many
        coinbase.vout[0].nValue = coinbase.vout[0].nValue.GetAmount() + 1;
        block.vtx[0] = MakeTransactionRef(std::move(coinbase));
    };
    BlockAssembler assembler(m_node.chainman->ActiveChainstate(), *m_node.mempool, Params(), m_options);
    for (int i = 0; i < 2; ++i) { // the next template tries them again
        built.clear();
        const std::unique_ptr<CBlockTemplate> tmpl = assembler.CreateNewBlock(CScript() << OP_TRUE);
        BOOST_REQUIRE(tmpl);
        BOOST_CHECK_EQUAL(tmpl->block.vtx.size(), 1U);
        BOOST_CHECK(built == (std::vector<size_t>{2, 1}));
    }
    m_options.alter_block_for_testing = nullptr;
    BOOST_CHECK_EQUAL(Template()->block.vtx.size(), 2U);
}

// A relayed drip that releases too little gives way to the node's own, at the
// tracker's denominator; without a tracker it is mined as it is.
BOOST_FIXTURE_TEST_CASE(template_replaces_a_low_drip_only_with_a_tracker, FeeDripSetup)
{
    LOCK2(::cs_main, m_node.mempool->cs);
    CChainState& chainstate = m_node.chainman->ActiveChainstate();
    constexpr uint64_t OTHER_DENOM{720};
    const FeeDripContract contract = node::DeriveFeeDrip(OTHER_DENOM);
    chainstate.CoinsTip().AddCoin(Outpoint(1), Coin(CTxOut(::policyAsset, 1'000'000, contract.script_pubkey), 0, false), false);
    const auto plan = PlanFeeDrip({{Outpoint(1), 1'000'000, 0, false}}, 1, OTHER_DENOM);
    BOOST_REQUIRE(plan);
    CMutableTransaction low = BuildFeeDripTx(*plan, ::policyAsset, contract);
    low.vout[0].nValue = 1'000'000 - 1'000;
    low.vout[1].nValue = 1'000;
    m_node.mempool->addUnchecked(TestMemPoolEntryHelper().Fee(1'000).FromTx(low));
    m_options.blockMinFeeRate = CFeeRate{0};

    g_fee_drip_tracker = std::make_shared<FeeDripTracker>(Params(), OTHER_DENOM);
    std::unique_ptr<CBlockTemplate> tmpl = Template();
    BOOST_REQUIRE_EQUAL(tmpl->block.vtx.size(), 2U);
    BOOST_CHECK(tmpl->block.vtx[1]->GetHash() == BuildFeeDripTx(*plan, ::policyAsset, contract).GetHash());
    BOOST_CHECK_EQUAL(Claimed(tmpl->block, ::policyAsset), 1'389); // ceil(1,000,000 / 720)

    // Of another denominator, the coin is not one of the tracker's.
    g_fee_drip_tracker = std::make_shared<FeeDripTracker>(Params(), DENOM);
    tmpl = Template();
    BOOST_REQUIRE_EQUAL(tmpl->block.vtx.size(), 2U);
    BOOST_CHECK(tmpl->block.vtx[1]->GetHash() == low.GetHash());

    g_fee_drip_tracker.reset();
    tmpl = Template();
    BOOST_REQUIRE_EQUAL(tmpl->block.vtx.size(), 2U);
    BOOST_CHECK(tmpl->block.vtx[1]->GetHash() == low.GetHash());
    BOOST_CHECK_EQUAL(Claimed(tmpl->block, ::policyAsset), 1'000);
}

// The verdict on a hand-built spend is the script's alone: a drip one atom too
// large, or a sweep one block too early, is refused.
BOOST_FIXTURE_TEST_CASE(program_refuses_more, FeeDripSetup)
{
    LOCK(::cs_main);
    CChainState& chainstate = m_node.chainman->ActiveChainstate();
    AddCoin(1, ASSET, 1'000'000);
    AddCoin(2, ASSET, 10);
    const auto accepts = [&](const CMutableTransaction& tx) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        TxValidationState state;
        return CheckTemplateTxScripts(CTransaction(tx), chainstate.CoinsTip(), chainstate.m_chain.Tip(), Params().GetConsensus(), state);
    };
    const std::optional<FeeDripPlan> drip = PlanFeeDrip({{Outpoint(1), 1'000'000, 0, false}}, 1, DENOM);
    BOOST_REQUIRE(drip);
    CMutableTransaction tx = BuildFeeDripTx(*drip, ASSET, Contract());
    BOOST_CHECK(accepts(tx));
    tx.vout[0].nValue = tx.vout[0].nValue.GetAmount() - 1;
    tx.vout[1].nValue = tx.vout[1].nValue.GetAmount() + 1;
    BOOST_CHECK(!accepts(tx));

    const std::optional<FeeDripPlan> sweep = PlanFeeDrip({{Outpoint(2), 10, 0, false}}, 10, DENOM);
    BOOST_REQUIRE(sweep);
    tx = BuildFeeDripTx(*sweep, ASSET, Contract());
    BOOST_CHECK(accepts(tx));
    tx.vin[0].nSequence = 9;
    BOOST_CHECK(!accepts(tx));
}

BOOST_AUTO_TEST_SUITE_END()
