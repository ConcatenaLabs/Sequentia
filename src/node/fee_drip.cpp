// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/fee_drip.h>

#include <chainparams.h>
#include <coins.h>
#include <consensus/consensus.h>
#include <consensus/validation.h>
#include <crypto/siphash.h>
#include <deploymentstatus.h>
#include <exchangerates.h>
#include <node/blockstorage.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <primitives/block.h>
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
// `seqdex/fee-drip` version 1 (ConcatenaLabs/sequentia-contracts,
// templates/seqdex_fee_drip): descriptor.json and fills.json, verbatim. The
// program declares no witness, so each path prunes to one constant program.
const char* const SCRIPT_PUBKEY_HEX{"51209d2823db10dc3773a010bcde61857bfd10c657714d6614c4070aafd9759f4659"};
const char* const CMR_HEX{"2bf03ecf941c34189d816e8f1b3869834e7b0b8bd2bfc401854809efb7c49c45"};
const char* const CONTROL_BLOCK_HEX{"be50929b74c1a04954b78b4b6035e97a5e078a5a0f28ec96d547bfee9ace803ac0"};

//! Two outputs: the remainder back to the script, then the fee.
const char* const DRIP_PROGRAM_HEX{
    "e9a726c00011f0e2f0421228494d11035fea2c198193f1d9d5b16803f52fddebf8c0ea5d31a48eac349b4d9d2cbc1806"
    "20696011f080e02b4a8494dba60d024aa5bc5a5b01af4bd2f03c52d0794764b6aa3dff74d67401d6003818559b740200"
    "d3f0e0c0e1203701b7e141c35e810848a19d10ce721679ffdbe34cfe6be9cdcd3872421a13fbb72313429844b4efcd84"
    "c5d060681881a491640f117108201880e20b10001071813640000000408f87180300ab4e0188200e2bf870506a6ce021"
    "091420c0f1001801a08141a373837d4117120671d935311563277b133e5c2a486b72ed4ccb3ccde95b1c35bf8601804c"
    "8f989969c0300401c8348a1070281ac2e1e03007153e1803938134a6c8000000041083054071681c97b2000000100690"
    "b201c64072701b791e26ad380e20803943f0e060e5884e1c830c40a106078c40c0264838c390284181e3c0300991f789"
    "88281bc0e14071790284fc3820210284d98000000000000000022c7fffc180546e2337121871f8f4e150b30b490620e4"
    "902a16436841c920542c86de6dc61c838c38f81c2a1680b60dc3107248150b21b88d07248150b21b8a8db8c38fc2cc38"
    "fc38e150b30b58dc6c6e3530e41c61c7c0e150b405b09a8021071c2c081420c11a5a0840a0f999a634108141b93271c7"
    "1b93671c71c7dc281681b94a8141b94c71c81426c40000100bd0267e2538e38588599028373787e6f4e30e162039b640"
    "a0dcd19871c71f9e530e38e1643f04f8711820dcde07a0480e82f0301b9c030e385880e82803a0c3e1c4a0de424506e8"
    "3f0f4110140cc0741e01d077f0e1e0e1403203a1040e840070ee83103a0a40e82503a113e1c480e23212280f41af3ec0"
    "8064073f5d03e0740c09cfe1ba0602e8160509d000903a0d04c80e81603a1604d27e8220403481c048141f8f7e1c4408"
    "424508303d0a606006820506e80740a0dd00c1e8360284c4dd008720506e8030f41f0142627d86e81338c38e38e38e16"
    "a01d100074441f95a71c709c14dd0327e81a1469720420506e7b0c4c020583368100744e9fa0a4c151fa0b0100de0707"
    "1f98438e38dd0e271c70b169c0b0040b605c523f40e0201c72072080e4501c980b968033172e8069173020358b98e01b"
    "43ccf01cd501cda01ce081ce381ce59028374191f9d2373c270a85880d48141f9ee38e393601008160cdb4108141ba11"
    "ce2890300c80e06070d039f7039fe03a0180e81003a0780e82b09d0604e8332f4188ba0cc2e83601987103303a0ec274"
    "2013a10cbd0822e8430ba1180661c40cc0e84b03a1642742f13a184bd0be2e8610ba1900661c40cc0e86909d0dcc5f8b"
    "dd59a0d0ed8d3bb22cb0ef50f71e3a577040de5bfe99608095e7d53356765e86f1743885d0e80330e20660743d102837"
    "43e05d1b00a131481d1ec6e7ec500746c81d21b3f4539871c6e8081469c0320401d22406fe89d132d380e40803a453f0"
    "c41c148141ba36d2074830559b71042050d6fbde88156de9b1e0dfb29877294add09a3d482a1afbd0f72b003f16b5e70"
    "b3a7e8a738e3f0a38fd15e71c2c02cc6e8cc393660000000000000b400817468b4e0d90204e8d4373779af2041b9bf14"
    "698640840a0dcdf240e6f45407378074960dcdd8a00e6e81a80e08070c2050903a4226e8f938546e909fc36020dd1801"
    "e92a81d24f03001d26df86806901d00e8141ba41a8141ba4181e91e0142626e9051c8141ba4121e9220142627d87e90c"
    "9c71c2c4074a040e9449f890e3be1a41d23b212284181e93f81801a091640f4a7ba53a0806203a5382749640e92b8381"
    "920748644e2403978074a904e2703a0145a0074038b88007404838a80e33038ec2e4080e80e0722c8141ba47c6e91f9c"
    "2a0399503a5707e5b9c268d34640e82d09d0560740e8312050903a4786e9280a00e6800e96459000000000331f94e70a"
    "8fd26438e38e16e0b31b95e0e941f2a00e86e13a50a6e939a0506e93907a544050989ba4e0720506e93787a554050989"
    "f61fa52c71df0d40803a3185ac2d006a038181c2c0e1e40a0dcca1b96a70a80e97a01d2fc373767e6f4e1566dc810074"
    "c0cdc6a7e373854074c040e9849f8d40e56a450074b1c5900e9648b700e9658b8380e966838781c8209c9403a5a22e48"
    "80e9698393217290074b581cac039bf039e0079eb039ed09cfa01d2dd073f0173fa03a5c02e80401d2e21740780e9720"
    "3a05c0e95381d2ad0ba59c03a5d22e96a80e9758ba5b803a5da0e97305d2ea01d2f0174c60074bc85d32d01d2f4174cc"
    "c074bd85d33d01d2f8"};

//! One output: the whole pot as fee.
const char* const SWEEP_PROGRAM_HEX{
    "e976a6c00011f0e2f0421228494d11035fea2c198193f1d9d5b16803f52fddebf8c0ea5d31a48eac349b4d9d2cbc1806"
    "20696011f080e02b4a8494dba60d024aa5bc5a5b01af4bd2f03c52d0794764b6aa3dff74d67401d6003818559b740200"
    "d3f0e0c0e1203701b7e141c35e810848a19d10ce721679ffdbe34cfe6be9cdcd3872421a13fbb72313429844b4efcd84"
    "c5d060681881a491640f117108201880e20b10001071813640000000408f87180300ab4e0188200e2bf870506a6ce021"
    "091420c0f1001801a08141a373837d4117120671d935311563277b133e5c2a486b72ed4ccb3ccde95b1c35bf8601804c"
    "8f989969c0300401c8348a1070281ac2e1e03007153e1803938134a6c8000000041083054071681c97b2000000100690"
    "b201c64072701b791e26ad380e20803943f0e060e5884e1c830c40a106078c40c0264838c390284181e3c0300991f789"
    "88281bc0e14071790284fc3820210284d98000000000000000022c7fffc180546e2337121871f8f4e150b30b490620e4"
    "902a16436841c920542c86de6dc61c838c38f81c2a1680b60dc3107248150b21b88d07248150b21b8a8db8c38fc2cc38"
    "fc38e150b30b58dc6c6e3530e41c61c7c0e150b405b09a8021071c2c081420c11a5a0840a0f999a634108141b93271c7"
    "1b93671c71c7dc281681b94a8141b94c71c81426c40000100bd0267e2538e38588599028373787e6f4e30e162039b640"
    "a0dcd19871c71f9e530e38e1643f04f8711820dcde07a0480e82f0301b9c030e385880e82803a0c3e1c4a0de424506e8"
    "3f0f4110140cc0741e01d077f0e1e0e1403203a1040e840070ee83103a0a40e82503a113e1c480e23212280f41af3ec0"
    "8064073f5d03e0740c09cfe1ba0602e8160509d000903a0d04c80e81603a1604d27e8220403481c048141f8f7e1c4408"
    "424508303d0a606006820506e80740a0dd00c1e8360284c4dd008720506e8030f41f0142627d86e81338c38e38e38e16"
    "a01d100074441f95a71c709c14dd0327e81a1469720420506e7b0c4c020583368100744e9fa0a4c151fa0b0100de0707"
    "1f98438e38dd0e271c70b169c0b0040b605c523f40e0201c72072080e4501c980b968033172e8069173020358b98e01b"
    "43ccf01cd501cda01ce081ce381ce59028374191f9d2373c270a85880d48141f9ee38e393601008160cdb4108141ba11"
    "ce2890300c80e06070d039f7039fe03a0180e81003a0780e82b09d0604e8332f4188ba0cc2e83601987103303a0ec274"
    "2013a10cbd0822e8430ba1180661c40cc0e84b03a1642742f13a184bd0be2e8610ba1900661c40cc0e86909d0dcc5f8b"
    "dd59a0d0ed8d3bb22cb0ef50f71e3a577040de5bfe99608095e7d53356765e86f1743885d0e80330e20660743d102837"
    "43e05d1b00a131481d1ec6e7ec500746c81d21b3f4539871c6e8081469c0320401d22406fe89d132d380e40803a453f0"
    "c41c148141ba36d2074830559b710420507d0903a39c5406803a4767e8ac38e3f0f38fc5270a8590fd05a9b300000000"
    "000005a0040b001c5007492ec8000000001981a3a128fd0642816040a0fbcdd1c028038d40e92c240dc6e8f138546e90"
    "5fc36020dd1701e92681d24703001d265f86806901cffa0506e902a0506e90207a468050989ba404720506e90087a478"
    "050989f61fa42271c70b101d27903a5027e2438ef8690748cc848a10607a4ee060068245903d296e94a8201880e94a09"
    "d25103a49e0e06481d211138900e5a01d29c1389c0e7f45a0073fe2e2001d0020e2a038cc0e3b0b90203a0181c8b2050"
    "6e91b1f93028cdb90200e95824500749b01a82e4e80e93783948172b40749c81cb609cc201d2751730403a4eed847103"
    "22a6fb285acaf6c8c02d9d80c173301b3821bbc656540f5f7f563135f418073181399303a4f80e65c2e6700749fc5cd1"
    "80e9408b9ae01d2830736c0749180e92605d26d01d2881749d0074a285d27b01d28c074a142e94480e9478ba56e03a52"
    "22e96600e9498ba5a403a52a2e96e00e94b8"};

//! Beyond this many blocks, reading the UTXO set again beats reading the blocks.
constexpr int MAX_CATCH_UP_BLOCKS{144};

const std::vector<unsigned char>& ControlBlock()
{
    static const std::vector<unsigned char> control_block = ParseHex(CONTROL_BLOCK_HEX);
    return control_block;
}

bool LargerFirst(const FeeDripCoin& a, const FeeDripCoin& b)
{
    return std::tie(b.amount, a.height, a.outpoint) < std::tie(a.amount, b.height, b.outpoint);
}

//! The sweeps worth considering: of the FEE_DRIP_MAX_INPUTS largest coins that
//! have waited for their own amount, for each number of coins the subset worth
//! the most whose total does not exceed the age of its youngest coin. One that
//! releases no more than another with fewer coins is left out.
std::vector<FeeDripPlan> PlanSweeps(const std::vector<FeeDripCoin>& ready, int height)
{
    std::vector<FeeDripPlan> plans;
    // Any subset that can be swept is made of coins that can be swept alone.
    std::vector<FeeDripCoin> coins;
    for (const FeeDripCoin& coin : ready) {
        if (coin.amount <= static_cast<CAmount>(FEE_DRIP_DUST_FLOOR) && coin.amount <= int64_t{height} - coin.height) coins.push_back(coin);
    }
    if (coins.empty()) return plans;
    std::sort(coins.begin(), coins.end(), LargerFirst);
    if (coins.size() > FEE_DRIP_MAX_INPUTS) coins.resize(FEE_DRIP_MAX_INPUTS);

    // Oldest first, so that the last coin added is the youngest and sets the
    // limit. fewest[i][s]: the fewest of the first i coins that add up to s.
    std::sort(coins.begin(), coins.end(), [](const FeeDripCoin& a, const FeeDripCoin& b) {
        return std::tie(a.height, b.amount, a.outpoint) < std::tie(b.height, a.amount, b.outpoint);
    });
    constexpr size_t SUMS{FEE_DRIP_DUST_FLOOR + 1};
    constexpr uint8_t NONE{std::numeric_limits<uint8_t>::max()};
    std::vector<std::vector<uint8_t>> fewest(coins.size() + 1, std::vector<uint8_t>(SUMS, NONE));
    fewest[0][0] = 0;
    // By number of coins: the largest total, and how many coins that is among.
    std::vector<std::pair<size_t, size_t>> best(coins.size() + 1, {0, 0});
    for (size_t i = 1; i <= coins.size(); ++i) {
        const size_t amount = coins[i - 1].amount;
        fewest[i] = fewest[i - 1];
        for (size_t sum = amount; sum < SUMS; ++sum) {
            const uint8_t without = fewest[i - 1][sum - amount];
            if (without != NONE && without + 1 < fewest[i][sum]) fewest[i][sum] = without + 1;
        }
        const size_t limit = std::min<size_t>(int64_t{height} - coins[i - 1].height, FEE_DRIP_DUST_FLOOR);
        for (size_t sum = 1; sum <= limit; ++sum) {
            if (fewest[i][sum] != NONE && sum > best[fewest[i][sum]].first) best[fewest[i][sum]] = {sum, i};
        }
    }
    size_t most = 0;
    for (const auto& [total, among] : best) {
        if (total <= most) continue;
        most = total;
        FeeDripPlan plan;
        plan.sweep = true;
        plan.total = total;
        for (size_t i = among, sum = total; sum > 0; --i) {
            if (fewest[i][sum] == fewest[i - 1][sum]) continue;
            plan.coins.push_back(coins[i - 1]);
            sum -= coins[i - 1].amount;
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

const CScript& FeeDripScript()
{
    static const CScript script = [] {
        const std::vector<unsigned char> bytes = ParseHex(SCRIPT_PUBKEY_HEX);
        return CScript(bytes.begin(), bytes.end());
    }();
    return script;
}

std::optional<CAmount> FeeDripCoinAmount(const CTxOut& out)
{
    if (out.scriptPubKey != FeeDripScript() || !out.nAsset.IsExplicit() || !out.nValue.IsExplicit()) return std::nullopt;
    const CAmount amount = out.nValue.GetAmount();
    if (amount <= 0 || !MoneyRange(amount)) return std::nullopt;
    return amount;
}

std::vector<FeeDripPlan> FeeDripPlans(const std::vector<FeeDripCoin>& coins, int height)
{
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
    for (const FeeDripCoin& coin : ready) {
        if (plan.coins.size() == FEE_DRIP_MAX_INPUTS) break;
        if (plan.total + coin.amount > static_cast<uint64_t>(MAX_MONEY)) continue;
        plan.total += coin.amount;
        plan.coins.push_back(coin);
    }
    std::vector<FeeDripPlan> plans = PlanSweeps(ready, height);
    if (plan.total > FEE_DRIP_DUST_FLOOR) plans.insert(plans.begin(), std::move(plan));
    return plans;
}

std::optional<FeeDripPlan> PlanFeeDrip(const std::vector<FeeDripCoin>& coins, int height)
{
    std::optional<FeeDripPlan> best;
    for (FeeDripPlan& plan : FeeDripPlans(coins, height)) {
        if (!best || plan.Release() > best->Release()) best = std::move(plan);
    }
    return best;
}

uint64_t FeeDripWeight(bool sweep, size_t inputs)
{
    // Every input weighs the same, and so does every amount.
    static const auto measure = [](bool sweep, size_t inputs) -> uint64_t {
        FeeDripPlan plan;
        plan.sweep = sweep;
        plan.coins.resize(inputs);
        return GetTransactionWeight(CTransaction(BuildFeeDripTx(plan, CAsset(uint256::ONE))));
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
    CAmount best_net = -1;
    for (const FeeDripCoin& coin : plan.coins) {
        prefix.coins.push_back(coin);
        prefix.total += coin.amount;
        // A total this small is swept, not dripped.
        if (!prefix.sweep && prefix.total <= FEE_DRIP_DUST_FLOOR) continue;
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
                                         const std::function<CAmount(CAmount)>& value)
{
    std::optional<FeeDripPlan> best;
    CAmount best_net = -1;
    for (FeeDripPlan& plan : FeeDripPlans(coins, height)) {
        const std::optional<CAmount> net = TrimFeeDrip(plan, min_fee_rate, output_weight, value);
        if (!net || *net <= best_net) continue;
        best_net = *net;
        best = std::move(plan);
    }
    return best;
}

CMutableTransaction BuildFeeDripTx(const FeeDripPlan& plan, const CAsset& asset)
{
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
    if (!plan.sweep) tx.vout.emplace_back(asset, static_cast<CAmount>(plan.total) - fee, FeeDripScript());
    tx.vout.emplace_back(asset, fee, CScript());

    tx.witness.vtxinwit.resize(tx.vin.size());
    for (CTxInWitness& witness : tx.witness.vtxinwit) {
        witness.scriptWitness.stack = {{}, plan.sweep ? sweep_program : drip_program, cmr, ControlBlock()};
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
            if (const std::optional<CAmount> amount = FeeDripCoinAmount(tx.vout[n])) {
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
            if (tx.vin[i].m_is_pegin || stack.empty() || stack.back() != ControlBlock()) continue;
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
        if (const std::optional<CAmount> amount = FeeDripCoinAmount(coin.out)) {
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
        if (const std::optional<CAmount> amount = FeeDripCoinAmount(coin.out)) {
            m_coins.Add(coin.out.nAsset.GetAsset(), {outpoint, *amount, static_cast<int>(coin.nHeight), coin.IsCoinBase()});
        }
    }
    m_restored.clear();

    const auto better = [&](const FeeDripCandidate& a, const FeeDripCandidate& b) {
        return std::make_tuple(b.asset == ::policyAsset, b.value, turn(a.asset), a.asset) <
               std::make_tuple(a.asset == ::policyAsset, a.value, turn(b.asset), b.asset);
    };
    // As many as there are rates, however many pots there are. Only the best
    // FEE_DRIP_MAX_ATTEMPTS plans so far are kept, in order.
    for (const auto& [listed, rate] : rates) {
        if (rate <= 0) continue; // listed as refused
        const CAsset& asset = listed;
        const auto value = [&](CAmount amount) {
            return g_con_any_asset_fees ? exchange.ConvertAmountToValue(amount, asset).GetValue() : amount;
        };
        std::optional<FeeDripPlan> plan = ChooseFeeDrip(m_coins.Select(asset, height, spent), height, policy.min_fee_rate, policy.output_weight, value);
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
        if (std::optional<FeeDripPlan> plan = PlanFeeDrip(m_coins.Select(asset, height, spent), height)) {
            candidates.push_back({asset, std::move(*plan), 0});
        }
    }
    return candidates;
}
} // namespace node
