// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <coins.h>
#include <exchangerates.h>
#include <node/miner.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <policy/rbf.h>
#include <test/util/setup_common.h>
#include <tinyformat.h>
#include <txmempool.h>
#include <validation.h>

#include <boost/test/unit_test.hpp>

#include <limits>
#include <map>
#include <vector>

/**
 * SEQUENTIA: the reference unit is an abstract factor and is never itself a
 * token. There is no mode in which an asset IS the reference unit, so no asset
 * is valued without being listed in the whitelist, the policy asset included.
 * What bootstraps a never configured node is the SEED that the map is
 * constructed with, not a special case in the converters.
 */
namespace {
//! Two distinct, non-null assets so "policy asset" and "some other asset" are
//! genuinely different keys.
const CAsset ASSET_POLICY{uint256S("01")};
const CAsset ASSET_OTHER{uint256S("02")};

//! The whitelist is a process-wide singleton, so leave it and ::policyAsset as
//! we found them for whatever test runs next in this binary.
struct ExchangeRatesTestingSetup : public BasicTestingSetup {
    CAsset m_saved_policy_asset{::policyAsset};
    ~ExchangeRatesTestingSetup()
    {
        ::policyAsset = m_saved_policy_asset;
        ExchangeRateMap::GetInstance().ResetToBootstrapRates();
    }
};

//! Put the singleton back into the state a freshly started node has, for the
//! ::policyAsset in force right now. Set ::policyAsset before calling this.
ExchangeRateMap& FreshMap()
{
    ExchangeRateMap& rates = ExchangeRateMap::GetInstance();
    rates.ResetToBootstrapRates();
    return rates;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(exchangerates_tests, ExchangeRatesTestingSetup)

//! The seed, not a special case, is what lets a fresh node accept policy-asset
//! fees out of the box: constructing/resetting the map lists the policy asset at
//! exchange_rate_scale, and it converts 1:1 both ways.
BOOST_AUTO_TEST_CASE(bootstrap_seed_accepts_the_policy_asset)
{
    ::policyAsset = ASSET_POLICY;
    ExchangeRateMap& rates = FreshMap();

    BOOST_CHECK_EQUAL(rates.size(), 1U);
    BOOST_CHECK(rates.count(::policyAsset) == 1);
    BOOST_CHECK_EQUAL(rates.at(::policyAsset).m_scaled_value, exchange_rate_scale);

    BOOST_CHECK_EQUAL(rates.ConvertAmountToValue(1000, ::policyAsset).GetValue(), 1000);
    BOOST_CHECK_EQUAL(rates.ConvertValueToAmount(CValue(1000), ::policyAsset), 1000);

    // The seed lists ONLY the policy asset; every other asset starts unlisted.
    BOOST_CHECK_EQUAL(rates.ConvertAmountToValue(1000, ASSET_OTHER).GetValue(), 0);
    BOOST_CHECK_EQUAL(rates.ConvertValueToAmount(CValue(1000), ASSET_OTHER), 0);
}

//! An unlisted policy asset is unlisted like any other asset: no implicit 1:1.
//! Replacing the whitelist replaces the seed too, so a producer whose policy
//! omits the policy asset refuses fees paid in it.
BOOST_AUTO_TEST_CASE(unlisted_policy_asset_values_to_zero)
{
    ::policyAsset = ASSET_POLICY;
    ExchangeRateMap& rates = FreshMap();

    rates.SetRates({{ASSET_OTHER, exchange_rate_scale}});

    BOOST_CHECK(rates.count(::policyAsset) == 0);
    BOOST_CHECK_EQUAL(rates.ConvertAmountToValue(1000, ::policyAsset).GetValue(), 0);
    BOOST_CHECK_EQUAL(rates.ConvertValueToAmount(CValue(1000), ::policyAsset), 0);

    // The listed asset is unaffected: this is about being listed, not about
    // which asset it is.
    BOOST_CHECK_EQUAL(rates.ConvertAmountToValue(1000, ASSET_OTHER).GetValue(), 1000);

    // An empty whitelist accepts nothing at all, policy asset included.
    rates.SetRates({});
    BOOST_CHECK_EQUAL(rates.ConvertAmountToValue(1000, ::policyAsset).GetValue(), 0);
    BOOST_CHECK_EQUAL(rates.ConvertAmountToValue(1000, ASSET_OTHER).GetValue(), 0);
}

//! An explicit rate for the policy asset overrides the seeded one, in both
//! directions, and is treated exactly like any other asset's rate.
BOOST_AUTO_TEST_CASE(explicit_rate_overrides_the_seed)
{
    ::policyAsset = ASSET_POLICY;
    ExchangeRateMap& rates = FreshMap();

    // Half the reference value per atom.
    rates.SetRates({{::policyAsset, exchange_rate_scale / 2}});
    BOOST_CHECK_EQUAL(rates.ConvertAmountToValue(1000, ::policyAsset).GetValue(), 500);
    BOOST_CHECK_EQUAL(rates.ConvertValueToAmount(CValue(500), ::policyAsset), 1000);

    // Twice the reference value per atom.
    rates.SetRates({{::policyAsset, 2 * exchange_rate_scale}});
    BOOST_CHECK_EQUAL(rates.ConvertAmountToValue(1000, ::policyAsset).GetValue(), 2000);
    BOOST_CHECK_EQUAL(rates.ConvertValueToAmount(CValue(2000), ::policyAsset), 1000);
}

//! A rate of 0 is an explicit refusal and holds for the policy asset too: it is
//! how a producer declines an asset on the record rather than by omission.
BOOST_AUTO_TEST_CASE(explicit_zero_rate_refuses)
{
    ::policyAsset = ASSET_POLICY;
    ExchangeRateMap& rates = FreshMap();

    rates.SetRates({{::policyAsset, 0}, {ASSET_OTHER, 0}});
    BOOST_CHECK_EQUAL(rates.ConvertAmountToValue(1000, ::policyAsset).GetValue(), 0);
    BOOST_CHECK_EQUAL(rates.ConvertValueToAmount(CValue(1000), ::policyAsset), 0);
    BOOST_CHECK_EQUAL(rates.ConvertAmountToValue(1000, ASSET_OTHER).GetValue(), 0);
    BOOST_CHECK_EQUAL(rates.ConvertValueToAmount(CValue(1000), ASSET_OTHER), 0);
}

//! getfeeacceptancepolicy reports exactly the accept set. With no implicit
//! default left there is nothing to materialise, so an omitted policy asset is
//! genuinely absent and a refused one is present with rate 0.
BOOST_AUTO_TEST_CASE(acceptance_policy_reports_exactly_the_accept_set)
{
    ::policyAsset = ASSET_POLICY;
    ExchangeRateMap& rates = FreshMap();

    // Out of the box: the seeded policy asset and nothing else.
    UniValue seeded = rates.AcceptancePolicyToJSON();
    BOOST_CHECK_EQUAL(seeded.size(), 1U);
    BOOST_CHECK(seeded.exists(::policyAsset.GetHex()));
    BOOST_CHECK_EQUAL(seeded[::policyAsset.GetHex()]["rate"].get_int64(), exchange_rate_scale);

    // Omitted: absent from the report, and refused by the converter. The two now
    // agree, where before the converter accepted what the report did not list.
    rates.SetRates({{ASSET_OTHER, exchange_rate_scale}});
    UniValue omitted = rates.AcceptancePolicyToJSON();
    BOOST_CHECK_EQUAL(omitted.size(), 1U);
    BOOST_CHECK(!omitted.exists(::policyAsset.GetHex()));
    BOOST_CHECK(omitted.exists(ASSET_OTHER.GetHex()));
    BOOST_CHECK_EQUAL(rates.ConvertAmountToValue(1000, ::policyAsset).GetValue(), 0);

    // Explicitly refused: listed at 0, which is the same acceptance outcome
    // stated on the record.
    rates.SetRates({{::policyAsset, 0}});
    UniValue refused = rates.AcceptancePolicyToJSON();
    BOOST_CHECK_EQUAL(refused.size(), 1U);
    BOOST_CHECK_EQUAL(refused[::policyAsset.GetHex()]["rate"].get_int64(), 0);
    BOOST_CHECK_EQUAL(rates.ConvertAmountToValue(1000, ::policyAsset).GetValue(), 0);
}

//! ClearRates empties the whitelist outright. It leaves no residual policy-asset
//! entry, and ResetToBootstrapRates is what gets back to the out-of-box state.
BOOST_AUTO_TEST_CASE(clear_rates_leaves_nothing_accepted)
{
    ::policyAsset = ASSET_POLICY;
    ExchangeRateMap& rates = FreshMap();

    rates.ClearRates();
    BOOST_CHECK_EQUAL(rates.size(), 0U);
    BOOST_CHECK_EQUAL(rates.ConvertAmountToValue(1000, ::policyAsset).GetValue(), 0);
    BOOST_CHECK_EQUAL(rates.ConvertAmountToValue(1000, ASSET_OTHER).GetValue(), 0);

    rates.ResetToBootstrapRates();
    BOOST_CHECK_EQUAL(rates.ConvertAmountToValue(1000, ::policyAsset).GetValue(), 1000);
}

//! The bootstrap seed follows ::policyAsset, whatever -feeasset selected: it is
//! "the fee asset this node was configured with", not a hard-coded token.
BOOST_AUTO_TEST_CASE(bootstrap_seed_follows_the_configured_fee_asset)
{
    ::policyAsset = ASSET_OTHER;
    ExchangeRateMap& rates = FreshMap();

    BOOST_CHECK_EQUAL(rates.ConvertAmountToValue(1000, ASSET_OTHER).GetValue(), 1000);
    BOOST_CHECK_EQUAL(rates.ConvertAmountToValue(1000, ASSET_POLICY).GetValue(), 0);
}

// A rate raised far enough puts the fee of a transaction already in the
// mempool past what admission accepts (fee-value-out-of-range): RecomputeFees
// holds each fee value at MAX_MONEY, so no package total and no mempool total
// overflows, and lowering the rate again gives back the exact totals.
namespace {
//! A node's validation signals, which a mempool removal reports to, with the
//! whitelist restored as above.
struct RecomputeFeesSetup : public TestingSetup {
    CAsset m_saved_policy_asset{::policyAsset};
    ~RecomputeFeesSetup()
    {
        ::policyAsset = m_saved_policy_asset;
        ExchangeRateMap::GetInstance().ResetToBootstrapRates();
    }
};
} // namespace

BOOST_FIXTURE_TEST_CASE(recompute_fees_holds_fee_values_in_range, RecomputeFeesSetup)
{
    struct MaxMoneyGuard {
        const CAmount saved{MAX_MONEY};
        ~MaxMoneyGuard() { MAX_MONEY = saved; }
    } guard;
    MAX_MONEY = 400000000 * COIN; // the cap of the chains that allow fees above INT64_MAX / 1000
    ExchangeRateMap& rates = FreshMap();
    rates.SetRates({{ASSET_OTHER, exchange_rate_scale}});
    const CAmount fee = COIN; // worth exchange_rate_scale reference atoms at that rate
    // More transactions than int64 holds at MAX_MONEY each, plus a parent and
    // child, whose package totals sum two of them.
    const int count = (int)(std::numeric_limits<int64_t>::max() / MAX_MONEY) + 20;
    CTxMemPool pool;
    std::vector<uint256> txids;
    uint256 parent_id, child_id;
    {
        LOCK2(cs_main, pool.cs);
        const auto add = [&](const COutPoint& prevout) {
            CMutableTransaction tx;
            tx.vin.emplace_back(prevout);
            tx.vout.emplace_back(ASSET_OTHER, 1000, CScript() << OP_TRUE);
            const CTransactionRef ref = MakeTransactionRef(tx);
            pool.addUnchecked(CTxMemPoolEntry(ref, fee, ASSET_OTHER, rates.ConvertAmountToValue(fee, ASSET_OTHER),
                                              /*time=*/0, /*entry_height=*/1, /*spends_coinbase=*/false,
                                              /*sigops_cost=*/4, LockPoints(), {}));
            txids.push_back(ref->GetHash());
            return ref->GetHash();
        };
        for (int i = 0; i < count; ++i) add(COutPoint(uint256S(strprintf("%x", 0x10000 + i)), 0));
        parent_id = add(COutPoint(uint256S("ab"), 0));
        child_id = add(COutPoint(parent_id, 0));
        BOOST_CHECK_EQUAL(pool.GetTotalFee().GetValue(), (int64_t)txids.size() * exchange_rate_scale);
    }

    // A rate that saturates the conversion of every fee.
    rates.SetRates({{ASSET_OTHER, std::numeric_limits<CAmount>::max()}});
    BOOST_REQUIRE_EQUAL(rates.ConvertAmountToValue(fee, ASSET_OTHER).GetValue(), std::numeric_limits<int64_t>::max());
    pool.RecomputeFees();
    {
        LOCK(pool.cs);
        BOOST_CHECK_EQUAL(pool.size(), txids.size()); // still worth something: none evicted
        for (const uint256& txid : txids) {
            const auto it = pool.mapTx.find(txid);
            BOOST_REQUIRE(it != pool.mapTx.end());
            BOOST_CHECK_EQUAL(it->GetFeeValue().GetValue(), MAX_MONEY);
            BOOST_CHECK_EQUAL(it->GetModifiedFee(), MAX_MONEY);
        }
        // The sum is past int64: held at its ceiling, never wrapped.
        BOOST_CHECK_EQUAL(pool.GetTotalFee().GetValue(), std::numeric_limits<int64_t>::max());
        BOOST_CHECK_EQUAL(pool.mapTx.find(parent_id)->GetModFeesWithDescendants().GetValue(), 2 * MAX_MONEY);
        BOOST_CHECK_EQUAL(pool.mapTx.find(child_id)->GetModFeesWithAncestors().GetValue(), 2 * MAX_MONEY);
        // A rate this high orders by the bound: equal fee values, equal size.
        BOOST_CHECK(CFeeRate(pool.mapTx.find(parent_id)->GetFeeValue().GetValue(), 1000) == CFeeRate(MAX_MONEY));
    }

    // The rate back where it was: every total exactly as before.
    rates.SetRates({{ASSET_OTHER, exchange_rate_scale}});
    pool.RecomputeFees();
    {
        LOCK(pool.cs);
        BOOST_CHECK_EQUAL(pool.GetTotalFee().GetValue(), (int64_t)txids.size() * exchange_rate_scale);
        for (const uint256& txid : txids) BOOST_CHECK_EQUAL(pool.mapTx.find(txid)->GetFeeValue().GetValue(), exchange_rate_scale);
        BOOST_CHECK_EQUAL(pool.mapTx.find(parent_id)->GetModFeesWithDescendants().GetValue(), 2 * exchange_rate_scale);
        BOOST_CHECK_EQUAL(pool.mapTx.find(child_id)->GetModFeesWithAncestors().GetValue(), 2 * exchange_rate_scale);
        // Removing them takes the exact total down to nothing.
        for (const uint256& txid : txids) {
            const auto it = pool.mapTx.find(txid);
            if (it != pool.mapTx.end()) pool.removeRecursive(it->GetTx(), MemPoolRemovalReason::EXPIRY);
        }
        BOOST_CHECK_EQUAL(pool.size(), 0U);
        BOOST_CHECK_EQUAL(pool.GetTotalFee().GetValue(), 0);
    }
}

namespace {
//! A chain of `length` transactions added to `pool`, each paying `fee` of
//! ASSET_OTHER (valued at the rate in force) in an explicit fee output, the
//! first spending `funding`, which `coins` is given: all CTxMemPool::check()
//! needs to re-validate them.
std::vector<CTransactionRef> AddFeeChain(CTxMemPool& pool, CCoinsViewCache& coins, const COutPoint& funding,
                                         int length, CAmount fee) EXCLUSIVE_LOCKS_REQUIRED(cs_main, pool.cs)
{
    CAmount value = 100 * COIN;
    coins.AddCoin(funding, Coin(CTxOut(ASSET_OTHER, value, CScript() << OP_TRUE), /*nHeightIn=*/1, /*fCoinBaseIn=*/false),
                  /*possible_overwrite=*/false);
    std::vector<CTransactionRef> chain;
    COutPoint prevout = funding;
    for (int i = 0; i < length; ++i) {
        CMutableTransaction tx;
        tx.vin.emplace_back(prevout);
        value -= fee;
        tx.vout.emplace_back(ASSET_OTHER, value, CScript() << OP_TRUE);
        tx.vout.emplace_back(ASSET_OTHER, fee, CScript());
        const CTransactionRef ref = MakeTransactionRef(tx);
        pool.addUnchecked(CTxMemPoolEntry(ref, fee, ASSET_OTHER, ExchangeRateMap::GetInstance().ConvertAmountToValue(fee, ASSET_OTHER),
                                          /*time=*/0, /*entry_height=*/1, /*spends_coinbase=*/false,
                                          /*sigops_cost=*/4, LockPoints(), {}));
        chain.push_back(ref);
        prevout = COutPoint(ref->GetHash(), 0);
    }
    return chain;
}

struct MaxMoneyGuard {
    const CAmount saved{MAX_MONEY};
    ~MaxMoneyGuard() { MAX_MONEY = saved; }
};

constexpr CAmount AMOUNT_MAX{std::numeric_limits<CAmount>::max()};
constexpr CAmount AMOUNT_MIN{std::numeric_limits<CAmount>::min()};
} // namespace

// A prioritisation and a re-valued fee put a modified fee and the package
// totals built on it past what 64 bits hold. They are kept exactly:
// CTxMemPool::check() holds at every step, whoever reads a CAmount reads the
// bound, and withdrawing the prioritisations and restoring the rate gives back
// every total exactly as it was.
BOOST_FIXTURE_TEST_CASE(modified_fees_stay_exact_past_int64, RecomputeFeesSetup)
{
    MaxMoneyGuard guard;
    MAX_MONEY = 400000000 * COIN;
    ExchangeRateMap& rates = FreshMap();
    // A fee atom worth two reference atoms, so a fee's value is not the fee.
    rates.SetRates({{ASSET_OTHER, 2 * exchange_rate_scale}});
    const CAmount fee = COIN;
    const CAmount value = 2 * COIN;
    CTxMemPool pool(/*estimator=*/nullptr, /*check_ratio=*/1);
    CCoinsView no_coins;
    CCoinsViewCache coins(&no_coins);
    LOCK2(cs_main, pool.cs);
    const CBlockIndex* tip = m_node.chainman->ActiveChain().Tip();
    const std::vector<CTransactionRef> chain = AddFeeChain(pool, coins, COutPoint(uint256S("ab"), 0), 3, fee);
    const uint256 p = chain[0]->GetHash(), c = chain[1]->GetHash(), g = chain[2]->GetHash();
    const auto entry = [&](const uint256& txid) -> const CTxMemPoolEntry& {
        const auto it = pool.mapTx.find(txid);
        BOOST_REQUIRE(it != pool.mapTx.end());
        return *it;
    };
    // Every total, from the three modified fees: exact, read as a CAmount at
    // its bounds, and what check() finds.
    const auto expect = [&](__int128 mp, __int128 mc, __int128 mg) {
        BOOST_CHECK(entry(p).GetModifiedFeeWide() == mp);
        BOOST_CHECK(entry(c).GetModifiedFeeWide() == mc);
        BOOST_CHECK(entry(g).GetModifiedFeeWide() == mg);
        BOOST_CHECK(entry(p).GetModFeesWithAncestorsWide() == mp);
        BOOST_CHECK(entry(c).GetModFeesWithAncestorsWide() == mp + mc);
        BOOST_CHECK(entry(g).GetModFeesWithAncestorsWide() == mp + mc + mg);
        BOOST_CHECK(entry(p).GetModFeesWithDescendantsWide() == mp + mc + mg);
        BOOST_CHECK(entry(c).GetModFeesWithDescendantsWide() == mc + mg);
        BOOST_CHECK(entry(g).GetModFeesWithDescendantsWide() == mg);
        BOOST_CHECK_EQUAL(entry(p).GetModifiedFee(), ClampFeeTotal(mp));
        BOOST_CHECK_EQUAL(entry(g).GetModifiedFee(), ClampFeeTotal(mg));
        BOOST_CHECK_EQUAL(entry(g).GetModFeesWithAncestors().GetValue(), ClampFeeTotal(mp + mc + mg));
        BOOST_CHECK_EQUAL(entry(p).GetModFeesWithDescendants().GetValue(), ClampFeeTotal(mp + mc + mg));
        pool.check(tip, coins, /*spendheight=*/2);
    };
    expect(value, value, value);
    // The fee delta is the prioritisation alone, in reference atoms: none yet,
    // however the fee's value differs from the fee.
    BOOST_CHECK_EQUAL(pool.info(GenTxid::Txid(p)).nFeeDelta, 0);

    // The parent prioritised as far as a CAmount goes: its packages pass 64 bits.
    pool.PrioritiseTransaction(p, AMOUNT_MAX);
    expect((__int128)value + AMOUNT_MAX, value, value);
    BOOST_CHECK_EQUAL(entry(p).GetModifiedFee(), AMOUNT_MAX);
    BOOST_CHECK_EQUAL(entry(g).GetModFeesWithAncestors().GetValue(), AMOUNT_MAX);
    BOOST_CHECK_EQUAL(pool.info(GenTxid::Txid(p)).nFeeDelta, AMOUNT_MAX);
    // Further is held where the prioritisation is held: nothing moves.
    pool.PrioritiseTransaction(p, AMOUNT_MAX);
    expect((__int128)value + AMOUNT_MAX, value, value);

    // A rate that saturates every fee's conversion: each held at MAX_MONEY.
    rates.SetRates({{ASSET_OTHER, AMOUNT_MAX}});
    pool.RecomputeFees();
    expect((__int128)MAX_MONEY + AMOUNT_MAX, MAX_MONEY, MAX_MONEY);
    // The grandchild prioritised down as far as a CAmount goes.
    pool.PrioritiseTransaction(g, AMOUNT_MIN);
    expect((__int128)MAX_MONEY + AMOUNT_MAX, MAX_MONEY, (__int128)MAX_MONEY + AMOUNT_MIN);
    BOOST_CHECK_EQUAL(pool.info(GenTxid::Txid(g)).nFeeDelta, AMOUNT_MIN);

    // Both withdrawn, through the bounds (AMOUNT_MAX + AMOUNT_MIN is -1)...
    pool.PrioritiseTransaction(p, AMOUNT_MIN);
    pool.PrioritiseTransaction(p, 1);
    pool.PrioritiseTransaction(g, AMOUNT_MAX);
    pool.PrioritiseTransaction(g, 1);
    expect(MAX_MONEY, MAX_MONEY, MAX_MONEY);
    // ...and the rate restored: every total exactly as at the start.
    rates.SetRates({{ASSET_OTHER, 2 * exchange_rate_scale}});
    pool.RecomputeFees();
    expect(value, value, value);
    BOOST_CHECK_EQUAL(pool.info(GenTxid::Txid(p)).nFeeDelta, 0);
    BOOST_CHECK_EQUAL(pool.info(GenTxid::Txid(g)).nFeeDelta, 0);
}

// A package total past 64 bits, from a prioritised parent at a saturating
// rate: an ancestor the block assembler takes into the block, a descendant
// evicted, and an ancestor mined each take off exactly what they put in.
BOOST_FIXTURE_TEST_CASE(package_fees_come_back_exactly_as_relatives_leave, RecomputeFeesSetup)
{
    MaxMoneyGuard guard;
    MAX_MONEY = 400000000 * COIN;
    ExchangeRateMap& rates = FreshMap();
    rates.SetRates({{ASSET_OTHER, exchange_rate_scale}});
    CTxMemPool pool(/*estimator=*/nullptr, /*check_ratio=*/1);
    CCoinsView no_coins;
    CCoinsViewCache coins(&no_coins);
    LOCK2(cs_main, pool.cs);
    const CBlockIndex* tip = m_node.chainman->ActiveChain().Tip();
    const std::vector<CTransactionRef> chain = AddFeeChain(pool, coins, COutPoint(uint256S("ac"), 0), 4, COIN);
    std::vector<CTxMemPool::txiter> it;
    for (const CTransactionRef& tx : chain) it.push_back(pool.mapTx.find(tx->GetHash()));
    rates.SetRates({{ASSET_OTHER, AMOUNT_MAX}});
    pool.RecomputeFees();
    pool.PrioritiseTransaction(chain[0]->GetHash(), AMOUNT_MAX);
    const __int128 top = (__int128)MAX_MONEY + AMOUNT_MAX; // the parent's modified fee
    const __int128 m = MAX_MONEY;                          // each other one's
    BOOST_CHECK(it[3]->GetModFeesWithAncestorsWide() == top + 3 * m);
    BOOST_CHECK(it[0]->GetModFeesWithDescendantsWide() == top + 3 * m);
    pool.check(tip, coins, /*spendheight=*/2);

    // The block assembler takes the first two into a block: the last one's
    // package then holds its parent and itself, exactly.
    {
        node::CTxMemPoolModifiedEntry mod(it[3]);
        BOOST_CHECK(mod.nModFeesWithAncestors == top + 3 * m);
        BOOST_CHECK_EQUAL(mod.GetModFeesWithAncestors().GetValue(), AMOUNT_MAX);
        node::update_for_parent_inclusion{it[0]}(mod);
        node::update_for_parent_inclusion{it[1]}(mod);
        BOOST_CHECK(mod.nModFeesWithAncestors == 2 * m);
        BOOST_CHECK_EQUAL(mod.GetModFeesWithAncestors().GetValue(), 2 * MAX_MONEY);
    }

    // The last one evicted: every ancestor's descendant total loses it exactly.
    pool.removeRecursive(*chain[3], MemPoolRemovalReason::EXPIRY);
    BOOST_CHECK(it[0]->GetModFeesWithDescendantsWide() == top + 2 * m);
    BOOST_CHECK(it[1]->GetModFeesWithDescendantsWide() == 2 * m);
    BOOST_CHECK(it[2]->GetModFeesWithDescendantsWide() == m);
    pool.check(tip, coins, /*spendheight=*/2);

    // The first one mined: every descendant's ancestor total loses it exactly,
    // and its prioritisation goes with it.
    AddCoins(coins, *chain[0], /*nHeight=*/2);
    pool.removeForBlock({chain[0]}, /*nBlockHeight=*/2);
    BOOST_CHECK(it[1]->GetModFeesWithAncestorsWide() == m);
    BOOST_CHECK(it[2]->GetModFeesWithAncestorsWide() == 2 * m);
    BOOST_CHECK(it[1]->GetModFeesWithDescendantsWide() == 2 * m);
    pool.check(tip, coins, /*spendheight=*/3);

    // The rate restored: the totals left are exactly their fee values.
    rates.SetRates({{ASSET_OTHER, exchange_rate_scale}});
    pool.RecomputeFees();
    BOOST_CHECK(it[1]->GetModFeesWithAncestorsWide() == exchange_rate_scale);
    BOOST_CHECK(it[2]->GetModFeesWithAncestorsWide() == 2 * exchange_rate_scale);
    BOOST_CHECK(it[1]->GetModFeesWithDescendantsWide() == 2 * exchange_rate_scale);
    BOOST_CHECK_EQUAL(pool.GetTotalFee().GetValue(), 2 * exchange_rate_scale);
    pool.check(tip, coins, /*spendheight=*/3);
}

// Fees carrying a prioritisation may be anything a CAmount holds: what a
// replacement pays over its conflicts is held at the bound, never wrapped.
BOOST_AUTO_TEST_CASE(replacement_fee_difference_is_held_at_the_bound)
{
    const CFeeRate relay{1000};
    BOOST_CHECK(!PaysForRBF(AMOUNT_MIN, 0, 1000, relay, uint256::ONE).has_value());
    BOOST_CHECK(!PaysForRBF(AMOUNT_MIN, AMOUNT_MAX, 1000, relay, uint256::ONE).has_value());
    BOOST_CHECK(PaysForRBF(AMOUNT_MAX, AMOUNT_MIN, 1000, relay, uint256::ONE).has_value());
    BOOST_CHECK(PaysForRBF(AMOUNT_MAX, AMOUNT_MAX, 1000, relay, uint256::ONE).has_value());
}

BOOST_AUTO_TEST_SUITE_END()
