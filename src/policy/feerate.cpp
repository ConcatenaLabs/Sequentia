// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <asset.h>
#include <exchangerates.h>
#include <policy/feerate.h>
#include <policy/value.h>
#include <primitives/transaction.h>

#include <tinyformat.h>

#include <algorithm>
#include <limits>

//! `value`, held within the range of a CAmount.
static CAmount ClampToAmount(__int128 value)
{
    return (CAmount)std::clamp<__int128>(value, std::numeric_limits<CAmount>::min(), std::numeric_limits<CAmount>::max());
}

CFeeRate::CFeeRate(const CAmount& nFeePaid, uint32_t num_bytes)
{
    const int64_t nSize{num_bytes};

    // In 128 bits: a fee above INT64_MAX / 1000 (about 9.2e15, below a
    // MAX_MONEY of 4e16) overflows the product in 64. A rate past the range
    // of a CAmount is held at its bound.
    if (nSize > 0) {
        nSatoshisPerK = ClampToAmount((__int128)nFeePaid * 1000 / nSize);
    } else {
        nSatoshisPerK = 0;
    }
}

CAmount CFeeRate::GetFee(uint32_t num_bytes) const
{
    const int64_t nSize{num_bytes};

    // The fee rounded up to the next whole atom, exactly, in 128 bits: the
    // product overflows 64 bits for a high enough rate, and a double holds
    // only 53 bits of it. C++ division truncates toward zero, which is the
    // ceiling for a negative quotient. A fee past the range of a CAmount is
    // held at its bound.
    const __int128 product = (__int128)nSatoshisPerK * nSize;
    CAmount nFee{ClampToAmount(product >= 0 ? (product + 999) / 1000 : product / 1000)};

    if (nFee == 0 && nSize != 0) {
        if (nSatoshisPerK > 0) nFee = CAmount(1);
        if (nSatoshisPerK < 0) nFee = CAmount(-1);
    }

    return nFee;
}

CAmount CFeeRate::GetFee(uint32_t num_bytes, const CAsset& asset) const
{
    CValue nFee = CValue(this->GetFee(num_bytes));
    if (g_con_any_asset_fees) {
        nFee = ExchangeRateMap::GetInstance().ConvertValueToAmount(nFee, asset); 
    }
    return nFee.GetValue();
}

std::string CFeeRate::ToString(const FeeEstimateMode& fee_estimate_mode) const
{
    switch (fee_estimate_mode) {
    case FeeEstimateMode::SAT_VB: return strprintf("%d.%03d %s/vB", nSatoshisPerK / 1000, nSatoshisPerK % 1000, CURRENCY_ATOM);
    default:                      return strprintf("%d.%08d %s/kvB", nSatoshisPerK / COIN, nSatoshisPerK % COIN, CURRENCY_UNIT);
    }
}
