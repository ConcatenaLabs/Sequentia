// Copyright (c) 2016-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/amount.h>
#include <policy/feerate.h>

#include <limits>

#include <boost/test/unit_test.hpp>

BOOST_AUTO_TEST_SUITE(amount_tests)

BOOST_AUTO_TEST_CASE(MoneyRangeTest)
{
    BOOST_CHECK_EQUAL(MoneyRange(CAmount(-1)), false);
    BOOST_CHECK_EQUAL(MoneyRange(CAmount(0)), true);
    BOOST_CHECK_EQUAL(MoneyRange(CAmount(1)), true);
    BOOST_CHECK_EQUAL(MoneyRange(MAX_MONEY), true);
    BOOST_CHECK_EQUAL(MoneyRange(MAX_MONEY + CAmount(1)), false);
}

BOOST_AUTO_TEST_CASE(GetFeeTest)
{
    CFeeRate feeRate, altFeeRate;

    feeRate = CFeeRate(0);
    // Must always return 0
    BOOST_CHECK_EQUAL(feeRate.GetFee(0), CAmount(0));
    BOOST_CHECK_EQUAL(feeRate.GetFee(1e5), CAmount(0));

    feeRate = CFeeRate(1000);
    // Must always just return the arg
    BOOST_CHECK_EQUAL(feeRate.GetFee(0), CAmount(0));
    BOOST_CHECK_EQUAL(feeRate.GetFee(1), CAmount(1));
    BOOST_CHECK_EQUAL(feeRate.GetFee(121), CAmount(121));
    BOOST_CHECK_EQUAL(feeRate.GetFee(999), CAmount(999));
    BOOST_CHECK_EQUAL(feeRate.GetFee(1e3), CAmount(1e3));
    BOOST_CHECK_EQUAL(feeRate.GetFee(9e3), CAmount(9e3));

    feeRate = CFeeRate(-1000);
    // Must always just return -1 * arg
    BOOST_CHECK_EQUAL(feeRate.GetFee(0), CAmount(0));
    BOOST_CHECK_EQUAL(feeRate.GetFee(1), CAmount(-1));
    BOOST_CHECK_EQUAL(feeRate.GetFee(121), CAmount(-121));
    BOOST_CHECK_EQUAL(feeRate.GetFee(999), CAmount(-999));
    BOOST_CHECK_EQUAL(feeRate.GetFee(1e3), CAmount(-1e3));
    BOOST_CHECK_EQUAL(feeRate.GetFee(9e3), CAmount(-9e3));

    feeRate = CFeeRate(123);
    // Rounds up the result, if not integer
    BOOST_CHECK_EQUAL(feeRate.GetFee(0), CAmount(0));
    BOOST_CHECK_EQUAL(feeRate.GetFee(8), CAmount(1)); // Special case: returns 1 instead of 0
    BOOST_CHECK_EQUAL(feeRate.GetFee(9), CAmount(2));
    BOOST_CHECK_EQUAL(feeRate.GetFee(121), CAmount(15));
    BOOST_CHECK_EQUAL(feeRate.GetFee(122), CAmount(16));
    BOOST_CHECK_EQUAL(feeRate.GetFee(999), CAmount(123));
    BOOST_CHECK_EQUAL(feeRate.GetFee(1e3), CAmount(123));
    BOOST_CHECK_EQUAL(feeRate.GetFee(9e3), CAmount(1107));

    feeRate = CFeeRate(-123);
    // Truncates the result, if not integer
    BOOST_CHECK_EQUAL(feeRate.GetFee(0), CAmount(0));
    BOOST_CHECK_EQUAL(feeRate.GetFee(8), CAmount(-1)); // Special case: returns -1 instead of 0
    BOOST_CHECK_EQUAL(feeRate.GetFee(9), CAmount(-1));

    // check alternate constructor
    feeRate = CFeeRate(1000);
    altFeeRate = CFeeRate(feeRate);
    BOOST_CHECK_EQUAL(feeRate.GetFee(100), altFeeRate.GetFee(100));

    // Check full constructor
    BOOST_CHECK(CFeeRate(CAmount(-1), 0) == CFeeRate(0));
    BOOST_CHECK(CFeeRate(CAmount(0), 0) == CFeeRate(0));
    BOOST_CHECK(CFeeRate(CAmount(1), 0) == CFeeRate(0));
    // default value
    BOOST_CHECK(CFeeRate(CAmount(-1), 1000) == CFeeRate(-1));
    BOOST_CHECK(CFeeRate(CAmount(0), 1000) == CFeeRate(0));
    BOOST_CHECK(CFeeRate(CAmount(1), 1000) == CFeeRate(1));
    // lost precision (can only resolve satoshis per kB)
    BOOST_CHECK(CFeeRate(CAmount(1), 1001) == CFeeRate(0));
    BOOST_CHECK(CFeeRate(CAmount(2), 1001) == CFeeRate(1));
    // some more integer checks
    BOOST_CHECK(CFeeRate(CAmount(26), 789) == CFeeRate(32));
    BOOST_CHECK(CFeeRate(CAmount(27), 789) == CFeeRate(34));
    // Maximum size in bytes, should not crash
    CFeeRate(MAX_MONEY, std::numeric_limits<uint32_t>::max()).GetFeePerK();
}

BOOST_AUTO_TEST_CASE(BinaryOperatorTest)
{
    CFeeRate a, b;
    a = CFeeRate(1);
    b = CFeeRate(2);
    BOOST_CHECK(a < b);
    BOOST_CHECK(b > a);
    BOOST_CHECK(a == a);
    BOOST_CHECK(a <= b);
    BOOST_CHECK(a <= a);
    BOOST_CHECK(b >= a);
    BOOST_CHECK(b >= b);
    // a should be 0.00000002 BTC/kvB now
    a += a;
    BOOST_CHECK(a == b);
}

BOOST_AUTO_TEST_CASE(ToStringTest)
{
    // SEQUENTIA: assert against the build's currency-unit constants so the
    // test is correct both with and without --enable-any-asset-fees (which
    // renames BTC/sat to RFU/rfa, the reference fee units).
    CFeeRate feeRate;
    feeRate = CFeeRate(1);
    BOOST_CHECK_EQUAL(feeRate.ToString(), "0.00000001 " + CURRENCY_UNIT + "/kvB");
    BOOST_CHECK_EQUAL(feeRate.ToString(FeeEstimateMode::BTC_KVB), "0.00000001 " + CURRENCY_UNIT + "/kvB");
    BOOST_CHECK_EQUAL(feeRate.ToString(FeeEstimateMode::SAT_VB), "0.001 " + CURRENCY_ATOM + "/vB");
}

// A fee above INT64_MAX / 1000, which a MAX_MONEY of 4e16 allows: the rate
// from it and the fee back are exact, a fee is rounded up to the atom however
// large it is, and a rate or fee past the range of a CAmount is held at its
// bound rather than overflowing.
BOOST_AUTO_TEST_CASE(FeeRateWideFees)
{
    constexpr CAmount int64_max = std::numeric_limits<CAmount>::max();
    constexpr CAmount int64_min = std::numeric_limits<CAmount>::min();
    const CAmount max_money = 400000000 * COIN;
    BOOST_REQUIRE(max_money > int64_max / 1000);

    BOOST_CHECK(CFeeRate(max_money, 250) == CFeeRate(CAmount{160000000000000000}));
    BOOST_CHECK_EQUAL(CFeeRate(max_money, 250).GetFee(250), max_money);
    BOOST_CHECK_EQUAL(CFeeRate(max_money, 1000).GetFeePerK(), max_money);
    const CAmount just_above = int64_max / 1000 + 1;
    BOOST_CHECK(CFeeRate(just_above, 1000) == CFeeRate(just_above));
    BOOST_CHECK_EQUAL(CFeeRate(just_above).GetFee(1000), just_above);
    BOOST_CHECK_EQUAL(CFeeRate(just_above).GetFee(2000), 2 * just_above);
    BOOST_CHECK(CFeeRate(int64_max, 1000) == CFeeRate(int64_max));
    BOOST_CHECK_EQUAL(CFeeRate(int64_max).GetFeePerK(), int64_max);

    // Negative fees (a prioritisation can make one): the same, mirrored.
    BOOST_CHECK(CFeeRate(-max_money, 250) == CFeeRate(CAmount{-160000000000000000}));
    BOOST_CHECK_EQUAL(CFeeRate(-max_money, 250).GetFee(250), -max_money);

    // Rounded up to the atom past 2^53, where a double cannot hold the
    // product: 9007199254740993 * 999 / 1000 = 8998192055486252.007.
    const CAmount rate = (CAmount{1} << 53) + 1;
    BOOST_CHECK_EQUAL(CFeeRate(rate).GetFee(999), CAmount{8998192055486253});

    // Past the range of a CAmount: held at its bounds.
    BOOST_CHECK(CFeeRate(max_money, 1) == CFeeRate(int64_max));
    BOOST_CHECK(CFeeRate(int64_min, 1) == CFeeRate(int64_min));
    BOOST_CHECK_EQUAL(CFeeRate(int64_max).GetFee(std::numeric_limits<uint32_t>::max()), int64_max);
    BOOST_CHECK_EQUAL(CFeeRate(max_money, 250).GetFee(std::numeric_limits<uint32_t>::max()), int64_max);
    BOOST_CHECK_EQUAL(CFeeRate(int64_min).GetFee(1000000), int64_min);
}

BOOST_AUTO_TEST_SUITE_END()
