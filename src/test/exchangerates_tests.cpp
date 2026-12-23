// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <exchangerates.h>
#include <policy/feerate.h>
#include <policy/policy.h>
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

BOOST_AUTO_TEST_SUITE_END()
