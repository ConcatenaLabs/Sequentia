// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_FEE_DRIP_H
#define BITCOIN_NODE_FEE_DRIP_H

#include <asset.h>
#include <consensus/amount.h>
#include <primitives/transaction.h>
#include <script/script.h>
#include <sync.h>
#include <uint256.h>
#include <validationinterface.h>

#include <cstddef>
#include <cstdint>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdexcept>
#include <vector>

class CBlock;
class CBlockIndex;
class CChainParams;
class CChainState;
class CCoinsView;
class CFeeRate;
class CTxOut;

extern RecursiveMutex cs_main;

/** SEQUENTIA: the staker fee drip (`seqdex/fee-drip` version 1), block assembly
 *  only.
 *
 *  Each denominator selects a keyless Simplicity script for all explicit
 *  assets. Anyone can release up to min(ceil(S / denom), S - 1) of a balance S
 *  per block as a fee: the two-output drip path always returns at least one
 *  atom to the script. A balance of at most `denom` atoms can be released whole,
 *  by the one-output sweep path, once each of its coins is S blocks old.
 *  The assembler can include releases without a signature.
 *  Collecting these fees is optional block assembly policy. */
namespace node {

static constexpr uint64_t DEFAULT_FEE_DRIP_DENOM{1440};
static constexpr uint64_t MIN_FEE_DRIP_DENOM{1};
static constexpr uint64_t MAX_FEE_DRIP_DENOM{65535};

constexpr bool FeeDripDenomValid(uint64_t denom)
{
    return MIN_FEE_DRIP_DENOM <= denom && denom <= MAX_FEE_DRIP_DENOM;
}

//! The most coins the program lets one transaction spend.
static constexpr size_t FEE_DRIP_MAX_INPUTS{16};
//! The most pots addFeeDrips() serves in one template, after the selection.
//! Relayed drips replaced during it are not counted. Each input runs a
//! Simplicity program, and anyone can open a pot in an asset of their own, so the
//! work is bounded here; the policy asset goes first, then the pots this node
//! values most.
static constexpr size_t FEE_DRIP_MAX_POTS_PER_BLOCK{16};
//! The most drips one template tries, those that turn out not to fit or not to be
//! valid included. It applies separately to the replacements of relayed drips
//! during the selection and to the pots addFeeDrips() tries after it.
static constexpr size_t FEE_DRIP_MAX_ATTEMPTS{32};
//! The coins of one pot looked at for a plan, from each end that matters: the
//! largest, and those that could be swept first.
static constexpr size_t FEE_DRIP_MAX_INSPECTED{64};
//! The pots without an exchange rate looked at for one template, when those are
//! collected at all.
static constexpr size_t FEE_DRIP_MAX_UNPRICED_INSPECTED{4096};
//! The coins the tracker holds, for one asset and in all. See FeeDripCoins::Add
//! for what goes past either.
static constexpr size_t FEE_DRIP_MAX_TRACKED_PER_ASSET{4096};
static constexpr size_t FEE_DRIP_MAX_TRACKED{100'000};
//! The coins disconnected blocks had spent that the tracker remembers. Past it,
//! the next template reads the UTXO set again.
static constexpr size_t FEE_DRIP_MAX_RESTORED{4096};

//! Whether to release the pots of assets without an exchange rate.
static constexpr bool DEFAULT_DRIP_UNPRICED_STAKER_FEES{false};

struct FeeDripContract {
    uint64_t denom{0};
    CScript script_pubkey;
    std::vector<unsigned char> control_block;
    std::vector<unsigned char> witness;
};

FeeDripContract DeriveFeeDrip(uint64_t denom);

//! ceil(total / denom), without overflow even for the largest 64-bit total. The
//! two-output drip path pays min(ceil(S / denom), S - 1): see
//! FeeDripPlan::Release().
constexpr uint64_t FeeDripAmount(uint64_t total, uint64_t denom)
{
    if (!FeeDripDenomValid(denom)) throw std::invalid_argument("Invalid fee drip denominator");
    return total / denom + (total % denom != 0);
}

struct FeeDripCoin {
    COutPoint outpoint;
    CAmount amount{0};
    int height{0};
    bool coinbase{false};
};

//! The amount of a coin the program can spend: at the fee-drip `script`, with its
//! asset and a positive amount both explicit. Nothing otherwise.
std::optional<CAmount> FeeDripCoinAmount(const CTxOut& out, const CScript& script);

struct FeeDripPlan {
    //! The largest first.
    std::vector<FeeDripCoin> coins;
    uint64_t total{0};
    //! Release the whole pot (one output) rather than a drip (two).
    bool sweep{false};
    //! Must be set: at 0 a plan can be neither priced as a drip nor built.
    uint64_t drip_denom{0};

    //! What the plan pays as fee: all of S when swept, min(ceil(S / denom), S - 1)
    //! when dripped.
    CAmount Release() const
    {
        if (sweep) return static_cast<CAmount>(total);
        // Even at denominator 1 the drip path requires a positive remainder.
        const uint64_t fee = FeeDripAmount(total, drip_denom);
        return static_cast<CAmount>(fee == total && total > 0 ? total - 1 : fee);
    }
};

//! What could be spent of one asset's coins in the block at `height`: a drip of
//! the largest, if they hold more than drip_denom, then the dust sweeps
//! that release the most for their number of coins, the fewest coins first.
std::vector<FeeDripPlan> FeeDripPlans(const std::vector<FeeDripCoin>& coins, int height, uint64_t drip_denom);

//! Of those, the one that releases the most, if any.
std::optional<FeeDripPlan> PlanFeeDrip(const std::vector<FeeDripCoin>& coins, int height, uint64_t drip_denom);

//! The weight of the transaction a plan with this many coins stands for.
uint64_t FeeDripWeight(bool sweep, size_t inputs);

//! Leave out the smallest coins that do not pay for their own weight, so that
//! dust sent to a pot cannot make its release too dear to include. Returns what
//! the rest is worth over `min_fee_rate`, counting `output_weight` for the
//! coinbase output that collects it; nothing, and the plan unchanged, when no
//! part of it covers that. `value` is what an amount of the asset is worth.
std::optional<CAmount> TrimFeeDrip(FeeDripPlan& plan, const CFeeRate& min_fee_rate, uint64_t output_weight, const std::function<CAmount(CAmount)>& value);

//! Of FeeDripPlans(), each trimmed, the one worth the most over `min_fee_rate`.
//! Drip and sweep are held to it separately, each at its own weight, so that a
//! young atom cannot turn a sweep into a drip that pays next to nothing.
std::optional<FeeDripPlan> ChooseFeeDrip(const std::vector<FeeDripCoin>& coins, int height, const CFeeRate& min_fee_rate, uint64_t output_weight,
                                         const std::function<CAmount(CAmount)>& value, uint64_t drip_denom);

//! The transaction a plan stands for, witnesses included. `contract` is the one
//! of the plan's denominator; any other throws std::invalid_argument.
CMutableTransaction BuildFeeDripTx(const FeeDripPlan& plan, const CAsset& asset, const FeeDripContract& contract);

//! Whether -dripstakerfees is on when not given: on Sequentia chains.
bool DefaultDripStakerFees(const CChainParams& params);

//! Whether the program can run in the block after `prev`: Taproot and
//! Simplicity active, with the wider budget its witness is sized for.
bool FeeDripActiveAfter(const CBlockIndex* prev, const CChainParams& params);

//! What the block being assembled asks of a pot.
struct FeeDripPolicy {
    const CFeeRate& min_fee_rate;
    //! The weight of one coinbase output.
    uint64_t output_weight{0};
    //! Include the assets without an exchange rate, whatever they release.
    bool unpriced{DEFAULT_DRIP_UNPRICED_STAKER_FEES};
};

struct FeeDripCandidate {
    CAsset asset;
    FeeDripPlan plan;
    //! What it releases, in this node's fee value; 0 without an exchange rate.
    CAmount value{0};
};

//! Unspent fee-drip coins by asset, no more than the limits given.
class FeeDripCoins
{
public:
    FeeDripCoins(size_t max_coins, size_t max_per_asset) : m_max_coins(max_coins), m_max_per_asset(max_per_asset) {}

    /** Hold `coin`, within both limits. A coin larger than one already held for
     *  its asset is never the one refused.
     *
     *  Past max_per_asset it replaces the asset's smallest coin, if larger; no
     *  other asset is touched. Past max_coins, room is made by the first of:
     *   1. a whole pot this node collects nothing from: listed at zero
     *      (refused), or without an exchange rate;
     *   2. the smallest coin of the largest priced pot other than the policy
     *      asset's, if larger than the coin's own pot (always, for a coin of the
     *      policy asset);
     *   3. the smallest coin of the asset itself, if the new one is larger.
     *  So no other asset's coin ever displaces one of the policy asset. */
    void Add(const CAsset& asset, const FeeDripCoin& coin);
    void Erase(const COutPoint& outpoint);
    size_t Size() const { return m_coins.size(); }

    //! The coins of `asset` a plan for the block at `height` could want, without
    //! those `spent` names: at most FEE_DRIP_MAX_INSPECTED of each order.
    std::vector<FeeDripCoin> Select(const CAsset& asset, int height, const std::function<bool(const COutPoint&)>& spent) const;

    template <typename Fn>
    void ForEachAsset(Fn&& fn) const
    {
        for (const auto& pot : m_pots) fn(pot.first);
    }

private:
    struct Entry {
        CAsset asset;
        FeeDripCoin coin;
    };
    struct Larger {
        bool operator()(const Entry* a, const Entry* b) const;
    };
    //! By the block a coin could be swept in on its own.
    struct SweptSooner {
        bool operator()(const Entry* a, const Entry* b) const;
    };
    //! Both orders point into m_coins, whose entries never move.
    struct Pot {
        std::set<const Entry*, Larger> by_amount;
        std::set<const Entry*, SweptSooner> by_sweep;
    };

    //! Drop a pot this node collects nothing from. False if there is none.
    bool DropWorthlessPot();
    //! Make room for one more coin past max_coins; false if `entry` is refused.
    bool MakeRoom(const Entry& entry);
    //! Drop the smallest coin of `pot`, if `entry` is larger or `always`.
    bool DropSmallest(const Pot& pot, const Entry& entry, bool always);

    size_t m_max_coins;
    size_t m_max_per_asset;
    std::map<COutPoint, Entry> m_coins;
    std::map<CAsset, Pot> m_pots;
    //! The asset the last pot dropped was of; the search goes on from there.
    CAsset m_last_dropped;
};

/** The unspent fee-drip coins of the active chain, so that a template does
 *  not normally scan the UTXO set.
 *
 *  Read from the UTXO set once, normally at startup, then kept by the blocks
 *  connected and disconnected since. Those notifications arrive late, so a
 *  template first brings the tracker to its own tip from the blocks on disk,
 *  normally none or one; a notification that no longer extends the tracked block
 *  is ignored. Sync() scans again (Rescan()) only as a recovery: without a tracked
 *  block, outside the catch-up limit, or when catching up fails. A template
 *  that meets one of these waits for the scan.
 *
 *  What it holds is bounded (FEE_DRIP_MAX_TRACKED). A coin left out for that
 *  costs this node its release until the UTXO set is next read, and nothing
 *  else: blocks are as valid without it. */
class FeeDripTracker final : public CValidationInterface
{
public:
    FeeDripTracker(const CChainParams& params, uint64_t drip_denom)
        : FeeDripTracker(params, drip_denom, FEE_DRIP_MAX_TRACKED, FEE_DRIP_MAX_TRACKED_PER_ASSET) {}
    //! With other limits. No argument has a default, so that a limit is never
    //! taken for the denominator.
    FeeDripTracker(const CChainParams& params, uint64_t drip_denom, size_t max_coins, size_t max_per_asset)
        : m_params(params), m_drip_denom(drip_denom), m_contract(DeriveFeeDrip(drip_denom)),
          m_max_coins(max_coins), m_max_per_asset(max_per_asset), m_coins(max_coins, max_per_asset) {}

    uint64_t Denom() const { return m_drip_denom; }
    const FeeDripContract& Contract() const { return m_contract; }
    const CScript& Script() const { return m_contract.script_pubkey; }

    //! Bring the tracker to the active tip. False if the chain cannot be read.
    bool Sync(CChainState& chainstate) EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !m_mutex);

    //! The pots worth trying in the block after `tip`, at `height`, the best
    //! first and at most FEE_DRIP_MAX_ATTEMPTS: the policy asset, then what
    //! releases the most value, then (if asked) the assets without a rate. Equal
    //! ones are ordered by a hash keyed with `tip`, so none is always first.
    //! With con_any_asset_fees=1 the policy asset follows the node's fee
    //! whitelist (setfeeexchangerates, exchangerates.json or a price server) like
    //! any other: at the rate listed there, refused at zero, and without a rate
    //! when absent, as with an empty whitelist, which is how the public chains
    //! start. Being first is all it has over the rest. With con_any_asset_fees=0
    //! it is the only asset released, at face value.
    //! Nothing, and nothing changed, if the tracked block is not `tip`. `coins`
    //! is the UTXO set there; `spent` names coins the block already spends.
    std::vector<FeeDripCandidate> Candidates(const uint256& tip, const CCoinsView& coins, int height, const FeeDripPolicy& policy,
                                             const std::function<bool(const COutPoint&)>& spent) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    //! Follow one block, if it extends (or is) the tracked one.
    void Connect(const CBlock& block, const CBlockIndex& index) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void Disconnect(const CBlock& block, const CBlockIndex& index) EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

    //! For tests: coins held, restored coins held, and UTXO set scans.
    size_t TrackedCount() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex) { return WITH_LOCK(m_mutex, return m_coins.Size()); }
    size_t RestoredCount() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex) { return WITH_LOCK(m_mutex, return m_restored.size()); }
    unsigned int ScanCount() const EXCLUSIVE_LOCKS_REQUIRED(!m_mutex) { return WITH_LOCK(m_mutex, return m_scans); }

protected:
    void BlockConnected(const std::shared_ptr<const CBlock>& block, const CBlockIndex* pindex) override EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);
    void BlockDisconnected(const std::shared_ptr<const CBlock>& block, const CBlockIndex* pindex) override EXCLUSIVE_LOCKS_REQUIRED(!m_mutex);

private:
    bool Rescan(CChainState& chainstate) EXCLUSIVE_LOCKS_REQUIRED(::cs_main, !m_mutex);

    const CChainParams& m_params;
    const uint64_t m_drip_denom;
    const FeeDripContract m_contract;
    const size_t m_max_coins;
    const size_t m_max_per_asset;
    mutable Mutex m_mutex;
    //! The block the coins below are those of; null before the first scan.
    uint256 m_block GUARDED_BY(m_mutex);
    FeeDripCoins m_coins GUARDED_BY(m_mutex);
    //! Coins a disconnected block had spent with this program. The block does not
    //! say what they held, so Candidates() looks them up. A node that builds no
    //! template never does; at most FEE_DRIP_MAX_RESTORED are kept.
    std::set<COutPoint> m_restored GUARDED_BY(m_mutex);
    unsigned int m_scans GUARDED_BY(m_mutex){0};
};

//! Set while -dripstakerfees is on; null adds nothing to any template. Init and
//! shutdown change it under cs_main; block assembly, which holds cs_main, copies it
//! once per use.
extern std::shared_ptr<FeeDripTracker> g_fee_drip_tracker;

} // namespace node

#endif // BITCOIN_NODE_FEE_DRIP_H
