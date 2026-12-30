// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/fee_drip.h>

#include <chainparams.h>
#include <coins.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <crypto/common.h>
#include <crypto/siphash.h>
#include <deploymentstatus.h>
#include <exchangerates.h>
#include <hash.h>
#include <node/blockstorage.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <primitives/block.h>
#include <pubkey.h>
#include <script/interpreter.h>
#include <util/strencodings.h>
#include <util/system.h>
#include <util/time.h>
#include <validation.h>

#include <algorithm>
#include <limits>
#include <tuple>
#include <utility>

namespace node {
std::shared_ptr<FeeDripTracker> g_fee_drip_tracker;

namespace {
// Both pruned programs commit to the same Simplicity leaf.
const char* const INTERNAL_KEY_HEX{"50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"};
const char* const CMR_HEX{"1a176032f6cc58f8f1f99e6ff39f817d5b02599588c02fd9fb9520d2c20f5010"};

//! Two outputs: the remainder back to the script, then the fee.
const char* const DRIP_PROGRAM_HEX{
    "e9c0ba0509b300000000000000010420c1569c03204601166000000000001fffe0d61680198196ce838004dbaae00840"
    "a1066ac4109b000047c38bc10848a19d10ce721679ffdbe34cfe6be9cdcd3872421a13fbb72313429844b4efcd84c5d0"
    "60681881a42decdba0100711d800838180e02929a2206bfd458330327e3b3ab62d007ea5fbbd7f181d4ba63491d58693"
    "69b3a5978300e04064038b7e101c356950929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
    "070f0a80e04071a7c3830389006c038e3e141c50f408424508303c50060068245903c3f870201880e45588000838e89b"
    "200000002047c38c018055a700c41007257e1c141a9b3808424508303c850300341028346e706fa822e240ce3b26a622"
    "ac64ef6267cb85490d6e5da9996799bd2b6386b7f0c0300991f3132d38060080395a9141f9740806a0b8700c01c52f86"
    "00e5290284d900000000821060a80e2d03981b2000000100690b201c640730c0dbc8e13569c0710401cc5a7e1c0c1027"
    "332830c40a0dcba0f18814262838c39028373481e3b0284c4fb84c4140dc0708038b881427e1c101081426cc00000000"
    "000000001163fffe0c02a373366e670c38fc7870a85985a483107248150b21b420e4902a16436f36e30e41c61c7c0e15"
    "0b405b06e18839240a8590dc46839240a8590dc546dc61c7e1661c7e1c70a85985ac6e36371a98720e30e3e070a85a02"
    "d84d4010838e16040a10608d2d0420507cccd31a0840a0dc9938e38dc9b38e38e3ee140b40dca540a0dca638e40a1362"
    "00000805e81c3f129c71c2c42cc8141b9bb3f37871870b101cdaa0506e84630e38e3f3c861c71c2c87e09f0e230401d0"
    "626e83530e385880e83403a15be1c4a0d8424506e8450f4218140cc0741a81d0c3f0e1e0e0e03203a0e80e866070be82"
    "c03a0940e82103a1abe1c480e2021228373e61e8570281981cfbf40e01d02a273f26e8150ba04c14273fa903a0c44c80"
    "e81303a1fc4d27e81f0403481c048141f8efe1c4408424508303d0ea06006820506e80340a0dd0f81e8330284c4dd002"
    "720506e8a40f41d8142627d86e88938c38e38e38e16a01d11a074579f95671c709c14dd1747e8bb1469720420506e7a8"
    "c4c02058336810074621fa328c151fa334100de07071f98238e38dd0dc71c70b169c0b0040b605c523f40d0201c72072"
    "080e4501c980b96a033172ec069173040358b98f01b43cce01cd401cd901cdf81ce281ce49028374181f9d0373be70a8"
    "5880d48141f9ec38e393601008160cdb4108141ba114e2890300c80e06070d039f5039fc03a0100e80e03a0700e82909"
    "d05c4e8312f4178ba0c42e83401987103303a0e42741f13a104bd07e2e8410ba1100661c40cc0e84903a15c2742e13a1"
    "7cbd0ba2e85f0ba1880661c40cc0e86709d0d8c5f8bdd59a0d0ed8d3bb22cb0ef50f71e3a577040de5bfe99608095e7d"
    "53356765e86d1743785d0e40330e20660743c10283743d05d1aa0a131481d1e66e7e4500746b01d2423f4920c38e3740"
    "30a00e92581d24a06ee89a131d380e40803a49ff0c41c108141ba35d2074820559b71042050c4d9036007ef6efd012f8"
    "f5096994bf0c8e8b5574a1fe670198fb13dda573ba5e7e8a438e3f0938547e8ad38e3f49a8e38e38e385a02d837161f8"
    "b451a706c81cde04e6e8dcdfe6bc8106e70c51a6190204e9309b9c1481ce00a80e6fc0e9411b9be1401cde83501c0c0e"
    "0e40a12074844dd1ac70a8dd213f86c041ba3043d27a03a49e06003a52ff0d00d203a029028374831028374a143d23c0"
    "284c4dd20a39028374ab43d2440284c4fb0fd29238e385880e94881d2b33f121c77c3483a476424508303d2a40300341"
    "22c81e94df4a68100c4074b184e92c81d2580703240e90d09c4807300074b384e2703a0205a0074050b88007406038a8"
    "0e33038ec2e4080e8110722c8141ba5c46e9719c2a03a5c6074b88fcb4384d1a68c81d06013a0b80e82006240a120748"
    "f4dd2f41401cd201d2f2b2000000000663f29ce151fa48271c70b68590dcae074a0b94e0743809d2843749c5028374ba"
    "83d2a10284c4dd26f39028374c483d2a90284c4fb0fd29538ef86a0401d2f916b0b401a80e06070b03879028374c14c3"
    "72d4e1501d30403a64c6e9961c61e9c2acdb90200e9979fa62a7187a70a80e98a81d3373f1d01cb148a00e9660b201d2"
    "ce170001d2d0170b01d2d2071201c8709c9803a5ac2e4a80e96c0393a172a0074b6c1cb0039c3039e0079f3039f509cf"
    "e01d2e20740005d00a03a5ca2e80c01d2e71740b00e97483a0780e95601d2b20ba5a403a5dc2e96c80e9780ba5c003a5"
    "e40e97505d2ef01d2f5174c70074bdc5d33001d2f9174cd8074bec5d33f01d2fd174d2c074bfc1d3630ba6d603a6042e"
    "9b900e98203a6fc0"};

//! One output: the whole pot as fee.
const char* const SWEEP_PROGRAM_HEX{
    "e990ba0509b300000000000000010420c1569c03204601166000000000001fffe0d61680198196ce838004dbaae00840"
    "a1066ac4109b000047c38bc10848a19d10ce721679ffdbe34cfe6be9cdcd3872421a13fbb72313429844b4efcd84c5d0"
    "60681881a42decdba0100711d800838180e02929a2206bfd458330327e3b3ab62d007ea5fbbd7f181d4ba63491d58693"
    "69b3a5978300e04064038b7e101c356950929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"
    "070f0a80e04071a7c3830389006c038e3e141c50f408424508303c50060068245903c3f870201880e45588000838e89b"
    "200000002047c38c018055a700c41007257e1c141a9b3808424508303c850300341028346e706fa822e240ce3b26a622"
    "ac64ef6267cb85490d6e5da9996799bd2b6386b7f0c0300991f3132d38060080395a9141f9740806a0b8700c01c52f86"
    "00e5290284d900000000821060a80e2d03981b2000000100690b201c640730c0dbc8e13569c0710401cc5a7e1c0c1027"
    "332830c40a0dcba0f18814262838c39028373481e3b0284c4fb84c4140dc0708038b881427e1c101081426cc00000000"
    "000000001163fffe0c02a373366e670c38fc7870a85985a483107248150b21b420e4902a16436f36e30e41c61c7c0e15"
    "0b405b06e18839240a8590dc46839240a8590dc546dc61c7e1661c7e1c70a85985ac6e36371a98720e30e3e070a85a02"
    "d84d4010838e16040a10608d2d0420507cccd31a0840a0dc9938e38dc9b38e38e3ee140b40dca540a0dca638e40a1362"
    "00000805e81c3f129c71c2c42cc8141b9bb3f37871870b101cdaa0506e84630e38e3f3c861c71c2c87e09f0e230401d0"
    "626e83530e385880e83403a15be1c4a0d8424506e8450f4218140cc0741a81d0c3f0e1e0e0e03203a0e80e866070be82"
    "c03a0940e82103a1abe1c480e2021228373e61e8570281981cfbf40e01d02a273f26e8150ba04c14273fa903a0c44c80"
    "e81303a1fc4d27e81f0403481c048141f8efe1c4408424508303d0ea06006820506e80340a0dd0f81e8330284c4dd002"
    "720506e8a40f41d8142627d86e88938c38e38e38e16a01d11a074579f95671c709c14dd1747e8bb1469720420506e7a8"
    "c4c02058336810074621fa328c151fa334100de07071f98238e38dd0dc71c70b169c0b0040b605c523f40d0201c72072"
    "080e4501c980b96a033172ec069173040358b98f01b43cce01cd401cd901cdf81ce281ce49028374181f9d0373be70a8"
    "5880d48141f9ec38e393601008160cdb4108141ba114e2890300c80e06070d039f5039fc03a0100e80e03a0700e82909"
    "d05c4e8312f4178ba0c42e83401987103303a0e42741f13a104bd07e2e8410ba1100661c40cc0e84903a15c2742e13a1"
    "7cbd0ba2e85f0ba1880661c40cc0e86709d0d8c5f8bdd59a0d0ed8d3bb22cb0ef50f71e3a577040de5bfe99608095e7d"
    "53356765e86d1743785d0e40330e20660743c10283743d05d1aa0a131481d1e66e7e4500746b01d2423f4920c38e3740"
    "30a00e92581d24a06ee89a131d380e40803a49ff0c41c108141ba35d2074820559b710420507d0903a38c5406803a4c2"
    "7e8a938e3f0e38547e2938fd26e38e38e38e1680b58dc607e93c9c2a03a4f20749e1364000000000805e84f37486ce15"
    "0b120507e006e9448a00e94401d287481bcdd1a670a8dd210f86c041ba2f83d27703a49806003a529f0d00d203a01d02"
    "8374825028374a083d2390284c4dd20739028374aa83d2410284c4fb0fd28f38e385880e94701d2b03f121c77c3483a4"
    "70424508303d2a1030034122c81e94c74a5c100c4074b0c4e92b01d2550703240e90b89c48072f40e96589c4e074028b"
    "400e807171000e809071501c66071d85c8101d01c0e459028374b7cfc981466dc810074b7d22803a4e40d4172740749d"
    "41ca40b95e03a4f00e5b84e6340e93d8b98b01d27d6ddb6cb3b160a7cf69eab1685eb9ba9ca821e6aa8fa7254b32c41e"
    "adb8dbafede0c0399509cce01d282073401734a03a50a2e6b0074a1c5cdb00e944839be03a4980749482e93900e9470b"
    "a4f203a5202e94000e94903a514174a3c074a545d2bc01d297174b40074a645d2d601d29b174b7c074a745d2eb01d29f"
    "074c0c2e98580e9510ba62403a5480e98f00"};

//! Beyond this many blocks, reading the UTXO set again beats reading the blocks.
constexpr int MAX_CATCH_UP_BLOCKS{144};

bool LargerFirst(const FeeDripCoin& a, const FeeDripCoin& b)
{
    return std::tie(b.amount, a.height, a.outpoint) < std::tie(a.amount, b.height, b.outpoint);
}

//! The sweeps worth considering: of the FEE_DRIP_MAX_INPUTS largest coins that
//! have waited for their own amount, for each number of coins the subset worth
//! the most whose total does not exceed the age of its youngest coin. One that
//! releases no more than another with fewer coins is left out.
std::vector<FeeDripPlan> PlanSweeps(const std::vector<FeeDripCoin>& ready, int height, uint64_t drip_denom)
{
    std::vector<FeeDripPlan> plans;
    // Any subset that can be swept is made of coins that can be swept alone.
    std::vector<FeeDripCoin> coins;
    for (const FeeDripCoin& coin : ready) {
        if (coin.amount <= static_cast<CAmount>(drip_denom) && coin.amount <= int64_t{height} - coin.height) coins.push_back(coin);
    }
    if (coins.empty()) return plans;
    std::sort(coins.begin(), coins.end(), LargerFirst);
    if (coins.size() > FEE_DRIP_MAX_INPUTS) coins.resize(FEE_DRIP_MAX_INPUTS);

    // Oldest first, so that the last coin added is the youngest and sets the
    // limit, which only falls from one coin to the next.
    std::sort(coins.begin(), coins.end(), [](const FeeDripCoin& a, const FeeDripCoin& b) {
        return std::tie(a.height, b.amount, a.outpoint) < std::tie(b.height, a.amount, b.outpoint);
    });
    // No sum past the denominator, the age of the oldest coin or all the coins
    // together is of use: at most MAX_FEE_DRIP_DENOM + 1 entries of four bytes.
    const uint64_t ceiling = std::min<uint64_t>(drip_denom, int64_t{height} - coins.front().height);
    uint64_t max_sum = 0;
    for (const FeeDripCoin& coin : coins) max_sum = std::min<uint64_t>(max_sum + coin.amount, ceiling);

    //! The fewest of the coins already seen that add up to a sum; none if there
    //! are no such coins.
    struct Subset {
        uint16_t members{0}; //!< bit i: coins[i]
        uint8_t count{0};
    };
    static_assert(FEE_DRIP_MAX_INPUTS <= std::numeric_limits<uint16_t>::digits);
    std::vector<Subset> fewest(max_sum + 1);
    // By number of coins: the largest total, and the coins it is made of.
    std::vector<std::pair<uint64_t, uint16_t>> best(coins.size() + 1, {0, 0});
    for (size_t i = 0; i < coins.size(); ++i) {
        const uint64_t amount = coins[i].amount;
        const uint64_t limit = std::min<uint64_t>(int64_t{height} - coins[i].height, max_sum);
        // Downwards, so that fewest[sum - amount] is still without this coin.
        for (uint64_t sum = limit; sum >= amount; --sum) {
            const Subset& without = fewest[sum - amount];
            if (sum != amount && without.count == 0) continue;
            const uint8_t count = without.count + 1;
            Subset& subset = fewest[sum];
            if (subset.count != 0 && subset.count <= count) continue;
            subset.members = without.members | (1U << i);
            subset.count = count;
            if (sum > best[count].first) best[count] = {sum, subset.members};
        }
    }
    uint64_t most = 0;
    for (const auto& [total, members] : best) {
        if (total <= most) continue;
        most = total;
        FeeDripPlan plan;
        plan.drip_denom = drip_denom;
        plan.sweep = true;
        plan.total = total;
        for (size_t i = 0; i < coins.size(); ++i) {
            if (members >> i & 1) plan.coins.push_back(coins[i]);
        }
        std::sort(plan.coins.begin(), plan.coins.end(), LargerFirst);
        plans.push_back(std::move(plan));
    }
    return plans;
}

//! Whether this node collects anything from pots of `asset` unless told to
//! collect what has no price (-dripunpricedstakerfees).
bool WorthTracking(const CAsset& asset)
{
    if (asset == ::policyAsset) return true;
    CAmount rate;
    return g_con_any_asset_fees && ExchangeRateMap::GetInstance().GetRate(asset, rate) && rate > 0;
}
} // namespace

FeeDripContract DeriveFeeDrip(uint64_t denom)
{
    if (!FeeDripDenomValid(denom)) throw std::invalid_argument("Invalid fee drip denominator");
    static const XOnlyPubKey internal_key{ParseHex(INTERNAL_KEY_HEX)};
    static const auto cmr = ParseHex(CMR_HEX);
    static const uint256 program_leaf = ComputeTapleafHash(TAPROOT_LEAF_TAPSIMPLICITY, CScript(cmr.begin(), cmr.end()));

    FeeDripContract contract;
    contract.denom = denom;
    contract.witness.resize(8);
    WriteBE64(contract.witness.data(), denom);
    auto hasher = TaggedHash("TapData");
    hasher.write(MakeByteSpan(contract.witness));
    const uint256 data_leaf = hasher.GetSHA256();

    auto& control = contract.control_block;
    control.push_back(TAPROOT_LEAF_TAPSIMPLICITY);
    control.insert(control.end(), internal_key.begin(), internal_key.end());
    control.insert(control.end(), data_leaf.begin(), data_leaf.end());
    // The verifier sorts the two hashes in byte order before hashing the branch.
    const uint256 root = ComputeTaprootMerkleRoot(control, program_leaf);
    const auto tweaked = internal_key.CreateTapTweak(&root);
    if (!tweaked) throw std::runtime_error("Invalid fee drip Taproot tweak");
    const auto& [key, parity] = *tweaked;
    control[0] |= parity;
    contract.script_pubkey << OP_1 << std::vector<unsigned char>(key.begin(), key.end());
    return contract;
}

std::optional<CAmount> FeeDripCoinAmount(const CTxOut& out, const CScript& script)
{
    if (out.scriptPubKey != script || !out.nAsset.IsExplicit() || !out.nValue.IsExplicit()) return std::nullopt;
    const CAmount amount = out.nValue.GetAmount();
    if (amount <= 0 || !MoneyRange(amount)) return std::nullopt;
    return amount;
}

std::vector<FeeDripPlan> FeeDripPlans(const std::vector<FeeDripCoin>& coins, int height, uint64_t drip_denom)
{
    if (!FeeDripDenomValid(drip_denom)) throw std::invalid_argument("Invalid fee drip denominator");
    std::vector<FeeDripCoin> ready;
    for (const FeeDripCoin& coin : coins) {
        if (coin.amount <= 0 || !MoneyRange(coin.amount)) continue;
        // The coin's one-block relative lock, and a coinbase's own maturity.
        const int64_t age = int64_t{height} - coin.height;
        if (age < (coin.coinbase ? std::max(1, CoinbaseMaturityAt(height)) : 1)) continue;
        ready.push_back(coin);
    }
    if (ready.empty()) return {};

    // The largest coins, leaving out any that would take the sum past MAX_MONEY.
    std::sort(ready.begin(), ready.end(), LargerFirst);
    FeeDripPlan plan;
    plan.drip_denom = drip_denom;
    for (const FeeDripCoin& coin : ready) {
        if (plan.coins.size() == FEE_DRIP_MAX_INPUTS) break;
        if (plan.total + coin.amount > static_cast<uint64_t>(MAX_MONEY)) continue;
        plan.total += coin.amount;
        plan.coins.push_back(coin);
    }
    std::vector<FeeDripPlan> plans = PlanSweeps(ready, height, drip_denom);
    if (plan.total > drip_denom) plans.insert(plans.begin(), std::move(plan));
    return plans;
}

std::optional<FeeDripPlan> PlanFeeDrip(const std::vector<FeeDripCoin>& coins, int height, uint64_t drip_denom)
{
    std::optional<FeeDripPlan> best;
    for (FeeDripPlan& plan : FeeDripPlans(coins, height, drip_denom)) {
        if (!best || plan.Release() > best->Release()) best = std::move(plan);
    }
    return best;
}

uint64_t FeeDripWeight(bool sweep, size_t inputs)
{
    // Every input weighs the same, and so does every amount and denominator.
    static const auto measure = [](bool sweep, size_t inputs) -> uint64_t {
        const FeeDripContract contract = DeriveFeeDrip(DEFAULT_FEE_DRIP_DENOM);
        FeeDripPlan plan;
        plan.drip_denom = contract.denom;
        plan.sweep = sweep;
        plan.coins.resize(inputs);
        return GetTransactionWeight(CTransaction(BuildFeeDripTx(plan, CAsset(uint256::ONE), contract)));
    };
    static const uint64_t drip_one = measure(false, 1), drip_input = measure(false, 2) - drip_one;
    static const uint64_t sweep_one = measure(true, 1), sweep_input = measure(true, 2) - sweep_one;
    return sweep ? sweep_one + (inputs - 1) * sweep_input : drip_one + (inputs - 1) * drip_input;
}

std::optional<CAmount> TrimFeeDrip(FeeDripPlan& plan, const CFeeRate& min_fee_rate, uint64_t output_weight, const std::function<CAmount(CAmount)>& value)
{
    // The largest coins come first, so what is worth keeping is a prefix.
    FeeDripPlan prefix, best;
    prefix.sweep = plan.sweep;
    prefix.drip_denom = plan.drip_denom;
    CAmount best_net = -1;
    for (const FeeDripCoin& coin : plan.coins) {
        prefix.coins.push_back(coin);
        prefix.total += coin.amount;
        // A total this small is swept, not dripped.
        if (!prefix.sweep && prefix.total <= plan.drip_denom) continue;
        const uint64_t weight = FeeDripWeight(prefix.sweep, prefix.coins.size()) + output_weight;
        const CAmount net = value(prefix.Release()) - min_fee_rate.GetFee(GetVirtualTransactionSize(weight, 0, 0));
        if (net >= 0 && net >= best_net) {
            best_net = net;
            best = prefix;
        }
    }
    if (best.coins.empty()) return std::nullopt;
    plan = std::move(best);
    return best_net;
}

std::optional<FeeDripPlan> ChooseFeeDrip(const std::vector<FeeDripCoin>& coins, int height, const CFeeRate& min_fee_rate, uint64_t output_weight,
                                         const std::function<CAmount(CAmount)>& value, uint64_t drip_denom)
{
    std::optional<FeeDripPlan> best;
    CAmount best_net = -1;
    for (FeeDripPlan& plan : FeeDripPlans(coins, height, drip_denom)) {
        const std::optional<CAmount> net = TrimFeeDrip(plan, min_fee_rate, output_weight, value);
        if (!net || *net <= best_net) continue;
        best_net = *net;
        best = std::move(plan);
    }
    return best;
}

CMutableTransaction BuildFeeDripTx(const FeeDripPlan& plan, const CAsset& asset, const FeeDripContract& contract)
{
    if (!FeeDripDenomValid(plan.drip_denom) || plan.drip_denom != contract.denom) {
        throw std::invalid_argument("Fee drip plan and contract do not match");
    }
    static const std::vector<unsigned char> drip_program = ParseHex(DRIP_PROGRAM_HEX);
    static const std::vector<unsigned char> sweep_program = ParseHex(SWEEP_PROGRAM_HEX);
    static const std::vector<unsigned char> cmr = ParseHex(CMR_HEX);

    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.nLockTime = 0;
    // A height-based relative lock: the sweep's says how long its coins waited.
    const uint32_t sequence = plan.sweep ? static_cast<uint32_t>(plan.total) : 1;
    for (const FeeDripCoin& coin : plan.coins) {
        tx.vin.emplace_back(coin.outpoint, CScript(), sequence);
    }
    const CAmount fee = plan.Release();
    if (!plan.sweep) tx.vout.emplace_back(asset, static_cast<CAmount>(plan.total) - fee, contract.script_pubkey);
    tx.vout.emplace_back(asset, fee, CScript());

    tx.witness.vtxinwit.resize(tx.vin.size());
    for (CTxInWitness& witness : tx.witness.vtxinwit) {
        witness.scriptWitness.stack = {contract.witness, plan.sweep ? sweep_program : drip_program, cmr, contract.control_block};
    }
    return tx;
}

bool DefaultDripStakerFees(const CChainParams& params)
{
    const std::string chain = params.NetworkIDString();
    return params.GetConsensus().elements_mode && chain != CBaseChainParams::LIQUID1 &&
           chain != CBaseChainParams::LIQUID1TEST && chain != CBaseChainParams::LIQUIDTESTNET;
}

bool FeeDripActiveAfter(const CBlockIndex* prev, const CChainParams& params)
{
    const Consensus::Params& consensus = params.GetConsensus();
    return prev != nullptr && consensus.elements_mode &&
           DeploymentActiveAfter(prev, consensus, Consensus::DEPLOYMENT_TAPROOT) &&
           DeploymentActiveAfter(prev, consensus, Consensus::DEPLOYMENT_SIMPLICITY) &&
           consensus.SimplicityBudget4ActiveAt(prev->nHeight + 1);
}

bool FeeDripCoins::Larger::operator()(const Entry* a, const Entry* b) const
{
    return LargerFirst(a->coin, b->coin);
}

bool FeeDripCoins::SweptSooner::operator()(const Entry* a, const Entry* b) const
{
    const int64_t at_a = a->coin.height + a->coin.amount, at_b = b->coin.height + b->coin.amount;
    return std::tie(at_a, a->coin.outpoint) < std::tie(at_b, b->coin.outpoint);
}

void FeeDripCoins::Add(const CAsset& asset, const FeeDripCoin& coin)
{
    Erase(coin.outpoint);
    const Entry added{asset, coin};
    const auto held = m_pots.find(asset);
    if (held != m_pots.end() && held->second.by_amount.size() >= m_max_per_asset) {
        // One of the asset's own coins makes room, so the total does not grow.
        if (!DropSmallest(held->second, added, /*always=*/false)) return;
    } else if (m_coins.size() >= m_max_coins && !MakeRoom(added)) {
        return;
    }
    const Entry* entry = &m_coins.emplace(coin.outpoint, added).first->second;
    Pot& pot = m_pots[asset];
    pot.by_amount.insert(entry);
    pot.by_sweep.insert(entry);
}

bool FeeDripCoins::DropSmallest(const Pot& pot, const Entry& entry, bool always)
{
    const Entry* smallest = *pot.by_amount.rbegin();
    if (!always && !Larger()(&entry, smallest)) return false;
    Erase(COutPoint(smallest->coin.outpoint));
    return true;
}

bool FeeDripCoins::MakeRoom(const Entry& entry)
{
    if (DropWorthlessPot()) return true;
    // Every pot left is worth something: no more of them than there are rates.
    if (!WorthTracking(entry.asset)) return false;
    const auto own = m_pots.find(entry.asset);
    const Pot* largest{nullptr};
    for (const auto& [asset, pot] : m_pots) {
        if (asset != ::policyAsset && (!largest || pot.by_amount.size() > largest->by_amount.size())) largest = &pot;
    }
    if (largest && (entry.asset == ::policyAsset || own == m_pots.end() || largest->by_amount.size() > own->second.by_amount.size())) {
        return DropSmallest(*largest, entry, /*always=*/true);
    }
    return own != m_pots.end() && DropSmallest(own->second, entry, /*always=*/false);
}

void FeeDripCoins::Erase(const COutPoint& outpoint)
{
    const auto it = m_coins.find(outpoint);
    if (it == m_coins.end()) return;
    const auto pot = m_pots.find(it->second.asset);
    pot->second.by_amount.erase(&it->second);
    pot->second.by_sweep.erase(&it->second);
    if (pot->second.by_amount.empty()) m_pots.erase(pot);
    m_coins.erase(it);
}

bool FeeDripCoins::DropWorthlessPot()
{
    // The assets passed over are at most those this node has a rate for, and the
    // policy asset.
    auto it = m_pots.upper_bound(m_last_dropped);
    for (size_t i = 0; i < m_pots.size(); ++i, ++it) {
        if (it == m_pots.end()) it = m_pots.begin();
        if (WorthTracking(it->first)) continue;
        m_last_dropped = it->first;
        for (const Entry* entry : it->second.by_amount) m_coins.erase(COutPoint(entry->coin.outpoint));
        m_pots.erase(it);
        return true;
    }
    return false;
}

std::vector<FeeDripCoin> FeeDripCoins::Select(const CAsset& asset, int height, const std::function<bool(const COutPoint&)>& spent) const
{
    std::vector<FeeDripCoin> coins;
    const auto pot = m_pots.find(asset);
    if (pot == m_pots.end()) return coins;
    const Entry* last{nullptr};
    size_t inspected = 0;
    for (const Entry* entry : pot->second.by_amount) {
        if (++inspected > FEE_DRIP_MAX_INSPECTED) break;
        last = entry;
        if (!spent(entry->coin.outpoint)) coins.push_back(entry->coin);
    }
    if (inspected <= FEE_DRIP_MAX_INSPECTED) return coins; // that was all of them
    inspected = 0;
    for (const Entry* entry : pot->second.by_sweep) {
        // None from here on can be swept yet, alone or with others.
        if (++inspected > FEE_DRIP_MAX_INSPECTED || entry->coin.height + entry->coin.amount > height) break;
        // Only those the first pass did not reach.
        if (Larger()(last, entry) && !spent(entry->coin.outpoint)) coins.push_back(entry->coin);
    }
    return coins;
}

void FeeDripTracker::Connect(const CBlock& block, const CBlockIndex& index)
{
    LOCK(m_mutex);
    if (m_block != (index.pprev ? index.pprev->GetBlockHash() : uint256())) return;
    for (size_t i = 0; i < block.vtx.size(); ++i) {
        const CTransaction& tx = *block.vtx[i];
        const bool coinbase = tx.IsCoinBase();
        if (!coinbase) {
            for (const CTxIn& in : tx.vin) {
                if (in.m_is_pegin) continue;
                m_coins.Erase(in.prevout);
                m_restored.erase(in.prevout);
            }
        }
        for (uint32_t n = 0; n < tx.vout.size(); ++n) {
            if (const std::optional<CAmount> amount = FeeDripCoinAmount(tx.vout[n], Script())) {
                m_coins.Add(tx.vout[n].nAsset.GetAsset(), {COutPoint(tx.GetHash(), n), *amount, index.nHeight, coinbase});
            }
        }
    }
    m_block = index.GetBlockHash();
}

void FeeDripTracker::Disconnect(const CBlock& block, const CBlockIndex& index)
{
    LOCK(m_mutex);
    if (m_block != index.GetBlockHash()) return;
    for (auto it = block.vtx.rbegin(); it != block.vtx.rend(); ++it) {
        const CTransaction& tx = **it;
        for (uint32_t n = 0; n < tx.vout.size(); ++n) {
            m_coins.Erase(COutPoint(tx.GetHash(), n));
            m_restored.erase(COutPoint(tx.GetHash(), n));
        }
        if (tx.IsCoinBase()) continue;
        for (size_t i = 0; i < tx.vin.size() && i < tx.witness.vtxinwit.size(); ++i) {
            // The program takes no annex, so its control block is always last.
            const auto& stack = tx.witness.vtxinwit[i].scriptWitness.stack;
            if (tx.vin[i].m_is_pegin || stack.empty() || stack.back() != m_contract.control_block) continue;
            if (m_restored.size() >= FEE_DRIP_MAX_RESTORED && !m_restored.count(tx.vin[i].prevout)) {
                // Forget everything rather than some of it; Sync() then scans.
                m_coins = FeeDripCoins(m_max_coins, m_max_per_asset);
                m_restored.clear();
                m_block.SetNull();
                return;
            }
            m_restored.insert(tx.vin[i].prevout);
        }
    }
    m_block = index.pprev ? index.pprev->GetBlockHash() : uint256();
}

void FeeDripTracker::BlockConnected(const std::shared_ptr<const CBlock>& block, const CBlockIndex* pindex)
{
    Connect(*block, *pindex);
}

void FeeDripTracker::BlockDisconnected(const std::shared_ptr<const CBlock>& block, const CBlockIndex* pindex)
{
    Disconnect(*block, *pindex);
}

bool FeeDripTracker::Sync(CChainState& chainstate)
{
    AssertLockHeld(::cs_main);
    const CBlockIndex* tip = chainstate.m_chain.Tip();
    if (!tip) return false;
    const uint256 tracked = WITH_LOCK(m_mutex, return m_block);
    if (tracked == tip->GetBlockHash()) return true;
    const CBlockIndex* from = tracked.IsNull() ? nullptr : chainstate.m_blockman.LookupBlockIndex(tracked);
    if (!from) return Rescan(chainstate);
    const CBlockIndex* fork = LastCommonAncestor(from, tip);
    if (!fork || (from->nHeight - fork->nHeight) + (tip->nHeight - fork->nHeight) > MAX_CATCH_UP_BLOCKS) return Rescan(chainstate);

    // A notification may move the tracker while the blocks are read. Connect and
    // Disconnect then ignore what no longer follows, and the last check sees it.
    CBlock block;
    for (const CBlockIndex* index = from; index != fork; index = index->pprev) {
        if (!ReadBlockFromDisk(block, index, m_params.GetConsensus())) return Rescan(chainstate);
        Disconnect(block, *index);
    }
    for (int height = fork->nHeight + 1; height <= tip->nHeight; ++height) {
        const CBlockIndex* index = tip->GetAncestor(height);
        if (!ReadBlockFromDisk(block, index, m_params.GetConsensus())) return Rescan(chainstate);
        Connect(block, *index);
    }
    if (WITH_LOCK(m_mutex, return m_block) == tip->GetBlockHash()) return true;
    return Rescan(chainstate);
}

bool FeeDripTracker::Rescan(CChainState& chainstate)
{
    AssertLockHeld(::cs_main);
    const int64_t start = GetTimeMillis();
    chainstate.ForceFlushStateToDisk();
    const std::unique_ptr<CCoinsViewCursor> cursor(chainstate.CoinsDB().Cursor());
    const CBlockIndex* tip = chainstate.m_chain.Tip();
    if (!cursor || !tip || cursor->GetBestBlock() != tip->GetBlockHash()) return false;
    FeeDripCoins found(m_max_coins, m_max_per_asset);
    for (; cursor->Valid(); cursor->Next()) {
        COutPoint outpoint;
        Coin coin;
        if (!cursor->GetKey(outpoint) || !cursor->GetValue(coin)) return error("%s: unable to read the UTXO set", __func__);
        if (const std::optional<CAmount> amount = FeeDripCoinAmount(coin.out, Script())) {
            found.Add(coin.out.nAsset.GetAsset(), {outpoint, *amount, static_cast<int>(coin.nHeight), coin.IsCoinBase()});
        }
    }
    LogPrintf("Staker fee drip: found %u coin(s) in the UTXO set at height %d (%dms)\n",
              (unsigned)found.Size(), tip->nHeight, GetTimeMillis() - start);
    LOCK(m_mutex);
    m_coins = std::move(found);
    m_restored.clear();
    m_block = tip->GetBlockHash();
    ++m_scans;
    return true;
}

std::vector<FeeDripCandidate> FeeDripTracker::Candidates(const uint256& tip, const CCoinsView& coins, int height, const FeeDripPolicy& policy,
                                                         const std::function<bool(const COutPoint&)>& spent)
{
    ExchangeRateMap& exchange = ExchangeRateMap::GetInstance();
    std::map<CAsset, CAmount> rates;
    if (g_con_any_asset_fees) {
        rates = exchange.GetRates();
    } else {
        // A coinbase claims only policy-asset fees, at face value.
        rates[::policyAsset] = exchange_rate_scale;
    }
    const auto turn = [&](const CAsset& asset) { return SipHashUint256(tip.GetUint64(0), tip.GetUint64(1), asset.id); };

    LOCK(m_mutex);
    std::vector<FeeDripCandidate> candidates;
    if (tip.IsNull() || m_block != tip) return candidates;
    for (const COutPoint& outpoint : m_restored) {
        Coin coin;
        if (!coins.GetCoin(outpoint, coin) || coin.IsSpent()) continue;
        if (const std::optional<CAmount> amount = FeeDripCoinAmount(coin.out, Script())) {
            m_coins.Add(coin.out.nAsset.GetAsset(), {outpoint, *amount, static_cast<int>(coin.nHeight), coin.IsCoinBase()});
        }
    }
    m_restored.clear();

    const auto better = [&](const FeeDripCandidate& a, const FeeDripCandidate& b) {
        return std::make_tuple(b.asset == ::policyAsset, b.value, turn(a.asset), a.asset) <
               std::make_tuple(a.asset == ::policyAsset, a.value, turn(b.asset), b.asset);
    };
    // As many as there are rates, however many pots there are. Only the best
    // FEE_DRIP_MAX_ATTEMPTS plans are kept, in order.
    for (const auto& [listed, rate] : rates) {
        if (rate <= 0) continue; // listed as refused
        const CAsset& asset = listed;
        const auto value = [&](CAmount amount) {
            return g_con_any_asset_fees ? exchange.ConvertAmountToValue(amount, asset).GetValue() : amount;
        };
        std::optional<FeeDripPlan> plan = ChooseFeeDrip(m_coins.Select(asset, height, spent), height, policy.min_fee_rate, policy.output_weight, value, m_drip_denom);
        if (!plan) continue;
        const CAmount worth = value(plan->Release());
        FeeDripCandidate candidate{asset, std::move(*plan), worth};
        if (candidates.size() == FEE_DRIP_MAX_ATTEMPTS) {
            if (!better(candidate, candidates.back())) continue;
            candidates.pop_back();
        }
        const auto place = std::upper_bound(candidates.begin(), candidates.end(), candidate, better);
        candidates.insert(place, std::move(candidate));
    }
    if (!policy.unpriced || !g_con_any_asset_fees || candidates.size() == FEE_DRIP_MAX_ATTEMPTS) return candidates;

    // Nothing ranks these but their turn, so plan only those that come up: a
    // heap of the FEE_DRIP_MAX_UNPRICED_INSPECTED first, the last of them on top.
    std::vector<std::pair<uint64_t, CAsset>> unpriced;
    m_coins.ForEachAsset([&](const CAsset& asset) {
        if (rates.count(asset)) return;
        const std::pair<uint64_t, CAsset> next{turn(asset), asset};
        if (unpriced.size() == FEE_DRIP_MAX_UNPRICED_INSPECTED) {
            if (!(next < unpriced.front())) return;
            std::pop_heap(unpriced.begin(), unpriced.end());
            unpriced.pop_back();
        }
        unpriced.push_back(next);
        std::push_heap(unpriced.begin(), unpriced.end());
    });
    std::sort_heap(unpriced.begin(), unpriced.end());
    for (const auto& next : unpriced) {
        if (candidates.size() == FEE_DRIP_MAX_ATTEMPTS) break;
        const CAsset& asset = next.second;
        if (std::optional<FeeDripPlan> plan = PlanFeeDrip(m_coins.Select(asset, height, spent), height, m_drip_denom)) {
            candidates.push_back({asset, std::move(*plan), 0});
        }
    }
    return candidates;
}
} // namespace node
