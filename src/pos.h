// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// SEQUENTIA: Proof-of-Stake leader election (proof of concept).
//
// Replaces Elements' fixed-federation signed-block challenge with a per-block
// challenge whose required signer is a stake-weighted leader, elected
// deterministically from a seed derived from the previous block and its Bitcoin
// anchor (see doc/sequentia/04-proof-of-stake.md). The block signature itself
// still rides the existing signed-block machinery (CheckProof), so PoS only
// changes *which* key must sign each block, not how the signature is verified.

#ifndef BITCOIN_POS_H
#define BITCOIN_POS_H

#include <arith_uint256.h>
#include <asset.h>
#include <consensus/consensus.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <script/script.h>
#include <sync.h>
#include <uint256.h>

#include <algorithm>
#include <cstdint>
#include <functional>
#include <limits>
#include <map>
#include <atomic>
#include <optional>
#include <tuple>
#include <set>
#include <string>
#include <vector>

class CBlockIndex;
class CBlockHeader;
class CKey;

/** When set, the chain uses Proof-of-Stake leader election for block validity
 *  (layered on g_signed_blocks). */
extern bool g_con_pos;

/** SEQUENTIA split payouts: the flag-day height, mirrored from
 *  Consensus::Params::split_payout_height by chainparams.cpp so the common
 *  layer (this module cannot see chainparams) and validation agree from one
 *  source at runtime. 0 = the mode is part of the rules from genesis. */
extern int g_split_payout_height;

/** SEQUENTIA split payouts, second generation (pos_records_v2_height): a
 *  ROUND, the rewards a split pool earned in one epoch, in one asset, being
 *  paid out a bucket of delegators at a time.
 *
 *  The first generation paid every delegator of a pot in one transaction, so a
 *  pool's delegators were bounded by what a block can hold (audit A11), and
 *  then capped at 100. A round is shared among everyone who stood behind the
 *  pool when its epoch began, however many, in buckets of about
 *  POS_ROUND_BUCKET_TARGET: anyone may pay any unpaid bucket, a small
 *  transaction whatever the pool's size, and the round's bitmap records which
 *  buckets are paid. See doc/sequentia/split-payouts-design.md. */
struct PosRound {
    uint32_t epoch{0};          //!< the epoch whose pots this round holds
    uint64_t weight{0};         //!< total eligible weight when the round was created
    //! The pool's own weight among it. Every other participant's weight can
    //! only shrink after the round is made (stake leaves, records are
    //! immutable), but the signer's own stake counts again once it stops
    //! delegating it elsewhere, so it is capped at what it was.
    uint64_t signer_weight{0};
    int64_t distributable{0};   //!< the round's value when it was created
    uint16_t buckets{1};        //!< a power of two, 1..POS_ROUND_MAX_BUCKETS
    uint256 salt;               //!< keys the bucket assignment
    std::vector<unsigned char> paid; //!< bitmap of paid buckets

    bool IsPaid(int b) const { return (paid[b / 8] >> (b % 8)) & 1; }
    void SetPaid(int b) { paid[b / 8] |= (unsigned char)(1 << (b % 8)); }
    int Unpaid() const
    {
        int n = 0;
        for (int b = 0; b < buckets; ++b) n += !IsPaid(b);
        return n;
    }
    friend bool operator==(const PosRound& a, const PosRound& b)
    {
        return a.epoch == b.epoch && a.weight == b.weight && a.signer_weight == b.signer_weight &&
               a.distributable == b.distributable &&
               a.buckets == b.buckets && a.salt == b.salt && a.paid == b.paid;
    }
};

/** An unspent pot output: what a claim would sweep. `coinbase` says whether a
 *  coinbase created it (a block's fees) or a claim did (a re-pot of what it
 *  could not pay out): only the first is held to coinbase maturity. `round` is
 *  set for a second-generation round output (PosRound) instead of a pot. */
struct PosPotRef {
    CAsset asset;
    int64_t value{0};
    int height{0};
    bool coinbase{false};
    std::optional<PosRound> round;
};

/** Seconds per leader slot under the legacy election, and wherever no separate
 *  slot-gate unit is in force (see PosSlotGateSeconds): a slot-s leader may
 *  only produce a block once this many seconds * s have elapsed since the
 *  parent block. Also the unit that converts block-count locks to wall-clock
 *  (see PosRequiredUnbondingSeconds). It is NOT the chain's cadence: that is
 *  Consensus::Params::pos_block_spacing, 60 s on the Sequentia chains, where
 *  nMaxBlockWeight = 400,000 makes a saturated chain grow at exactly Bitcoin's
 *  total rate (400,000 / 60 s == 4,000,000 / 600 s). */
extern int64_t g_pos_slot_interval;
static const int64_t DEFAULT_POS_SLOT_INTERVAL = 30;

/** Number of committee members that must countersign each block (the paper's
 *  blocksigners, principle 6). The committee is the first
 *  g_pos_committee_size entries of the slot's leader schedule, and a block is
 *  certified once a majority of the committee has signed it. 1 disables
 *  committee certification (leader-only signing). Bounded at 16 by the script
 *  smallint encoding; the paper's 100-member committee needs signature
 *  aggregation (future work). */
extern int g_pos_committee_size;
static const int DEFAULT_POS_COMMITTEE_SIZE = 1;
static const int MAX_POS_COMMITTEE_SIZE = 16;

/** When set (with g_con_pos), leader election uses *private* VRF sortition
 *  (doc/sequentia/04-proof-of-stake.md §4) instead of the public deterministic schedule:
 *  each block carries the leader's VRF proof over the slot seed in a tagged
 *  coinbase OP_RETURN, and the proof's output determines the leader's
 *  time-gated slot. Only the key holder can compute its slot in advance. */
extern bool g_pos_vrf;

/** When set (with g_pos_vrf), committee certification uses MuSig2 signature
 *  aggregation (doc/sequentia/04-proof-of-stake.md §6) instead of script multisig: the
 *  block challenge commits to the leader key plus one 32-byte aggregate of
 *  the committee member set (named by the coinbase SEQCMT commitments), and
 *  the block carries a single 64-byte BIP340 signature by all named members
 *  regardless of committee size — lifting the 16-member script-multisig cap
 *  to the paper's 100. */
extern bool g_pos_agg_committee;

/** Committee-size cap under MuSig2 aggregation (-posaggcommittee): the
 *  paper's 100-member committee. Without aggregation the cap is
 *  MAX_POS_COMMITTEE_SIZE (script multisig). */
static const int MAX_POS_AGG_COMMITTEE_SIZE = 100;

/** When set (with g_pos_vrf), committee certification uses non-interactive
 *  BLS12-381 aggregate signatures instead of MuSig2
 *  (doc/sequentia/proposals/autonomous-committee.md §7): each committee member
 *  signs the block hash with a BLS key derived from its staking key and
 *  commits its BLS public key plus a proof-of-possession in the coinbase; the
 *  block carries one 96-byte BLS aggregate signature, and the challenge commits
 *  to the 48-byte aggregate of the member BLS keys. Unlike MuSig2 (interactive,
 *  n-of-n), BLS shares are non-interactive, which is what lets a gossip
 *  committee aggregate "whichever members respond". Supersedes g_pos_agg_committee
 *  when both are set. */
extern bool g_pos_bls;

/** When set (requires g_pos_vrf + g_pos_bls), committee MEMBERSHIP is public
 *  and fixed-size (doc/sequentia/committee-public-selection-impl-spec.md,
 *  Option A): the certifying committee for a slot is the first
 *  min(#eligible stakers, g_pos_committee_size) entries of the deterministic
 *  public schedule (PosCommittee), and the quorum derives from that ACTUAL
 *  size (PosPublicQuorum). This restores quorum intersection — any two quorums
 *  overlap in at least 2 members at every size — so two disjoint quorums can
 *  never certify rival same-height blocks, which threshold VRF sortition
 *  cannot guarantee once the staker pool exceeds the committee target (its
 *  eligible count is a random variable while the quorum is fixed). Leader
 *  election stays private-VRF. Under this mode the per-member VRF eligibility
 *  proofs in the certificate are vestigial and are not verified. NETWORK-WIDE
 *  consensus rule: every node on a chain must agree on the value. */
extern bool g_pos_public_committee;

/** Sanity bound on -poscommitteesize under g_pos_public_committee. The
 *  recommended cap is 250 (quorum 126, the classical one-third Byzantine
 *  bound); the bound only guards against absurd configurations. */
static const int MAX_POS_PUBLIC_COMMITTEE_SIZE = 1000;

/** Upper bound on a VRF sortition slot, capping the time gate
 *  (slot * g_pos_slot_interval seconds after the parent block) regardless of
 *  how stake weights are scaled. */
static const uint64_t POS_VRF_MAX_SLOT = 1 << 20;

/** The set of stakers eligible to be elected as block leaders, and their
 *  stake weights. Two layers:
 *   - a *config* layer from chain configuration (-staker=<pubkeyhex>:<weight>),
 *     the bootstrap/genesis stake set; and
 *   - a *UTXO* layer derived from the chainstate: every unspent staking output
 *     (see BuildStakeScript) adds its amount (in policy-asset atoms) to its
 *     staker's weight. Rebuilt from the UTXO set at startup and mirrored
 *     incrementally on every tip connect/disconnect, so it is reorg-safe and a
 *     pure function of the active chain. Unbonding is the CSV-gated spend of
 *     the staking output, enforced by the script itself (the paper's stake
 *     locktime, principle 11).
 *  A staker's effective weight is the sum of both layers. */
/** How a block producer's fee reward is paid out. */
enum class PosPayoutMode : uint8_t {
    LEADER = 0,   //!< default: the coinbase pays the elected leader (no record)
    DIRECT = 1,   //!< the coinbase pays a scriptPubKey the operator committed to
    LOTTERY = 2,  //!< the coinbase pays one participant, drawn by stake weight
    //! The coinbase pays the pool's POT (BuildPotScript), and a consensus rule
    //! constrains any spend of a pot output to a CLAIM that distributes it to
    //! the pool's delegators in exact proportion to the weight each had lent
    //! when the pot output was created. Commission uses the lottery's own
    //! mechanism: a bp/10000 chance, drawn from the unbiasable election seed,
    //! that the block pays the leader instead of the pot -- exact in
    //! expectation, and it keeps the coinbase a single required script.
    //! Recognised only from Consensus::Params::split_payout_height; see
    //! doc/sequentia/split-payouts-design.md.
    SPLIT = 3,
};

/** A payout policy an operator has committed to, effective from `activation`. */
struct PosPayoutPolicy {
    PosPayoutMode mode{PosPayoutMode::LEADER};
    int64_t activation{0};      //!< block height from which this policy binds
    CScript script;             //!< DIRECT: the committed payout scriptPubKey
    uint32_t commission_bp{0};  //!< LOTTERY: basis points the operator keeps

    friend bool operator==(const PosPayoutPolicy& a, const PosPayoutPolicy& b)
    {
        return a.mode == b.mode && a.activation == b.activation &&
               a.script == b.script && a.commission_bp == b.commission_bp;
    }
};

/** One unspent delegation record: the signer it names and the height of the
 *  block that created it. */
struct PosDelegationRecord {
    CPubKey signer;
    int height{0};

    friend bool operator==(const PosDelegationRecord& a, const PosDelegationRecord& b)
    {
        return a.signer == b.signer && a.height == b.height;
    }
};
/** Unspent delegation records: controller -> the outpoint of each record -> the record. */
using PosDelegationRecords = std::map<CPubKey, std::map<COutPoint, PosDelegationRecord>>;
/** Unspent payout records: signer -> activation height -> the outpoint of each record -> its policy. */
using PosPayoutRecords = std::map<CPubKey, std::map<int64_t, std::map<COutPoint, PosPayoutPolicy>>>;

/** Notice period, in blocks, before a newly announced payout policy may bind.
 *  A delegator can leave a pool unilaterally and instantly, so a mandatory delay
 *  between announcing a payout change and its taking effect is what makes
 *  "audit the pool before you commit" mean anything: an operator cannot flip the
 *  rewards to themselves and collect before their delegators can react. Without
 *  it, auditing is worthless -- you would inspect a pool, delegate, and be
 *  redirected on the very next block. It bounds the loss to zero for a delegator
 *  who is watching; it cannot help one who is not. */
extern uint32_t g_pos_payout_notice;
static const uint32_t DEFAULT_POS_PAYOUT_NOTICE = 2880; // ~1 day at 30s slots

/** Basis-point denominator for a LOTTERY operator commission. */
static const uint32_t POS_COMMISSION_DENOM = 10000;

//! A staker's registering outputs: creation height -> (BLS key, output count).
using PosBlsByHeight = std::map<int, std::pair<std::vector<unsigned char>, uint32_t>>;

//! How many blocks a stake statement the wallet signs stays valid, counted from
//! the next block: long enough to outlast an ordinary wait in the mempool, and
//! no longer than that needs. A chain stall does not use it up, since it counts
//! blocks. -posauthexpiry overrides it.
static const int DEFAULT_POS_AUTH_EXPIRY_BLOCKS = 144;
//! The window of a statement signed for a transaction another party assembles
//! (getblsauthorization, getrecordauthorization): such a statement may be bound
//! to a coin its signer does not control, so nothing it does later voids it, and
//! it stays valid until this runs out, even after a later registration. Enough
//! for the transaction to be broadcast and a few blocks to be missed, and no more.
static const int DEFAULT_POS_THIRD_PARTY_AUTH_EXPIRY_BLOCKS = 12;
//! The longest window a node will sign for on request.
static const int MAX_POS_AUTH_EXPIRY_BLOCKS = 10080;

//! Immutable raw election inputs captured under a single StakeRegistry::m_mutex
//! hold (zero nested registry locks, zero g_committee_cache_mutex acquisition,
//! zero cryptographic decoding under the lock).
struct RawElectionInputs {
    uint64_t election_version{0};
    uint64_t config_version{0};
    std::map<CPubKey, uint64_t> weights;
    std::map<CPubKey, std::vector<unsigned char>> bls_keys;
    bool has_local_overrides{false};
};
class StakeRegistry
{
private:
    mutable Mutex m_mutex;
    std::map<CPubKey, uint64_t> m_config GUARDED_BY(m_mutex);
    std::map<CPubKey, uint64_t> m_utxo GUARDED_BY(m_mutex);
    //! Registered BLS public key per staker (impl spec Option A, phase 2). Under
    //! the public fixed-size committee with the bitfield certificate, a staker's
    //! BLS signing key must be registered so validators can aggregate and verify
    //! a certificate that names members only by a bitfield over the committee.
    //! The BLS pubkey is derived from the staking key (PosBlsSeedFromKey), so it
    //! is stable per staker, and its proof-of-possession is verified once at
    //! registration. Two layers, mirroring the weight: a config/genesis layer
    //! (SetBls) and a UTXO layer (m_bls_utxo) that a staking output carries and
    //! whose lifecycle is tied to the staker's UTXO weight (dropped when the
    //! last staking output is spent), so it is reorg-safe by construction. The
    //! config layer takes precedence when both are present.
    std::map<CPubKey, std::vector<unsigned char>> m_bls GUARDED_BY(m_mutex);
    //! Each staker's unspent registering outputs, by creation height: the key
    //! they carry and how many there are. The key in force is the one at the
    //! greatest height, so a newer authorized registration replaces an older
    //! one while both are unspent. One block holds one key per staker (a
    //! consensus rule), so a height has one key and the choice is a pure
    //! function of the UTXO set. A staker may hold BLS-less outputs beside
    //! registered ones, and losing the registered output to a spend or a reorg
    //! drops its entry even though weight remains, exactly as a restart's
    //! rebuild from the UTXO set would.
    std::map<CPubKey, PosBlsByHeight> m_bls_utxo GUARDED_BY(m_mutex);
    //! SEQUENTIA delegation: controller pubkey -> the signer that produces blocks
    //! with the controller's weight. Derived from unspent delegation-record
    //! outputs (BuildDelegationScript), so it is a pure function of the UTXO set,
    //! exactly like the weight and the UTXO BLS layer. A controller with no
    //! record signs for itself.
    //!
    //! The record lives in its OWN small output, never inside the staking output.
    //! That is what lets a staker re-point (or reclaim) its block-signing rights
    //! WITHOUT spending the stake -- essential once a staking output carries a
    //! multi-year vesting lock (liquid_locktime) and therefore cannot be spent at
    //! all. It also separates the hot block-signing key from the cold key that
    //! can actually move the coins.
    //!
    //! Resolution is ONE HOP, never chained: if A delegates to B and B delegates
    //! to C, A's weight goes to B and B's own weight goes to C. Chasing chains
    //! would admit cycles.
    //!
    //! Derived from m_deleg_records (RefreshDelegationLocked), never written
    //! on its own.
    std::map<CPubKey, CPubKey> m_deleg_utxo GUARDED_BY(m_mutex);
    //! The unspent delegation records themselves, each under its OUTPOINT. A
    //! record enters and leaves the registry as the coin it is, never by its
    //! content: a block may create one record and spend another that names
    //! the same (controller, signer) in a different encoding (a push the parser
    //! accepts in more than one form), in either order. Matched by content,
    //! the spend would erase whichever record is in force, even the one just
    //! created, while the UTXO set (and so every restart's rebuild) holds it.
    //!
    //! Consensus keeps at most one record per controller at the end of every
    //! block (ConnectBlock: bad-delegation-conflict, bad-delegation-exists);
    //! two coexist only between the transactions of a block that replaces
    //! one. Whenever more than one is held, the record in force is the one at
    //! the greatest outpoint: a pure function of the set of records, so the
    //! running registry, a reverted one and a rebuild from the UTXO set agree
    //! whatever order they saw the records in.
    PosDelegationRecords m_deleg_records GUARDED_BY(m_mutex);
    //! SEQUENTIA payout policies: signer -> (activation height -> policy), from
    //! unspent payout records. A pure function of the UTXO set, like the layers
    //! above. Several records may coexist for one signer -- a pending one during
    //! its notice period, and the one it will replace -- so they are keyed by
    //! activation height and resolved by height at lookup, never by "latest
    //! seen". Consensus forbids two records sharing a (signer, activation).
    //!
    //! Derived from m_payout_records (RefreshPayoutLocked), never written on
    //! its own.
    std::map<CPubKey, std::map<int64_t, PosPayoutPolicy>> m_payout_utxo GUARDED_BY(m_mutex);
    //! The unspent payout records, each under its outpoint, for the reason
    //! given at m_deleg_records. Where two share a (signer, activation), the
    //! one in force is the one at the greatest outpoint.
    PosPayoutRecords m_payout_records GUARDED_BY(m_mutex);
    //! SEQUENTIA split payouts: UTXO stake bucketed by CREATION HEIGHT, kept
    //! alongside m_utxo (which stays the flat sum every election reads). A
    //! claim pays each delegator from a pot output only for weight that
    //! existed before that pot output did, and a stake UTXO's creation height
    //! is the proof of when it existed: a UTXO alive now with height g was
    //! alive continuously since g. Height 0 is the config/genesis era.
    std::map<CPubKey, std::map<int, uint64_t>> m_utxo_tranches GUARDED_BY(m_mutex);
    //! Creation height of each controller's delegation record in force,
    //! derived with m_deleg_utxo from m_deleg_records. A record is one
    //! immutable UTXO, so "record height < pot height and record still names
    //! this signer" proves the delegation stood, unchanged, for the whole
    //! interval.
    std::map<CPubKey, int> m_deleg_height GUARDED_BY(m_mutex);
    //! Unspent pot outputs per signer, for the claim BUILDER only (validation
    //! reads the claim's own inputs).
    std::map<CPubKey, std::map<COutPoint, PosPotRef>> m_pot_utxo GUARDED_BY(m_mutex);

    using BlsKey = std::vector<unsigned char>;
    using BlsClaims = std::map<BlsKey, std::pair<int, CPubKey>>;
    mutable std::optional<BlsClaims> m_bls_owners GUARDED_BY(m_mutex);
    const BlsClaims& BlsOwnersLocked() const EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    const BlsKey* BlsLocked(const CPubKey& pk, bool canonical) const EXCLUSIVE_LOCKS_REQUIRED(m_mutex);

    //! Effective weight per SIGNER (WeightsLocked), kept until the next change
    //! to a layer it is derived from. The registry changes once per connected or
    //! disconnected block and is read many times in between (leader election,
    //! committee seats, certificate checks, RPCs), and rebuilding the merged,
    //! delegation-resolved map is O(n): 3.5 ms for one key at 10,000 stakers.
    mutable std::optional<std::map<CPubKey, uint64_t>> m_weights_cache GUARDED_BY(m_mutex);
    //! Identifies the election-relevant state (weights, delegations, BLS keys)
    //! across EVERY registry instance: taken from a process-wide counter at
    //! construction and at each change, so no two states ever share a value,
    //! even in two registries that happen to live at the same address one after
    //! the other. Derived results (the committee seats) are cached against it.
    uint64_t m_election_version GUARDED_BY(m_mutex){NextElectionVersion()};
    std::atomic<uint64_t> m_config_version{0};

    static uint64_t NextElectionVersion()
    {
        static std::atomic<uint64_t> counter{0};
        return ++counter;
    }
    static uint64_t NextConfigVersion()
    {
        static std::atomic<uint64_t> counter{0};
        return ++counter;
    }
    //! Every change to weights, delegations or BLS keys calls this.
    void TouchElectionLocked() EXCLUSIVE_LOCKS_REQUIRED(m_mutex)
    {
        m_weights_cache.reset();
        m_bls_owners.reset();
        m_election_version = NextElectionVersion();
    }
    void TouchConfigLocked() EXCLUSIVE_LOCKS_REQUIRED(m_mutex)
    {
        TouchElectionLocked();
        m_config_version.store(NextConfigVersion(), std::memory_order_relaxed);
    }
    const std::map<CPubKey, uint64_t>& CachedWeightsLocked() const EXCLUSIVE_LOCKS_REQUIRED(m_mutex)
    {
        if (!m_weights_cache) m_weights_cache = WeightsLocked();
        return *m_weights_cache;
    }

    //! Re-derive a controller's entries in m_deleg_utxo and m_deleg_height from
    //! its unspent records: the record at the greatest outpoint, or none.
    void RefreshDelegationLocked(const CPubKey& controller) EXCLUSIVE_LOCKS_REQUIRED(m_mutex)
    {
        auto it = m_deleg_records.find(controller);
        if (it != m_deleg_records.end() && it->second.empty()) {
            m_deleg_records.erase(it);
            it = m_deleg_records.end();
        }
        if (it == m_deleg_records.end()) {
            m_deleg_utxo.erase(controller);
            m_deleg_height.erase(controller);
            return;
        }
        const PosDelegationRecord& in_force = it->second.rbegin()->second;
        m_deleg_utxo[controller] = in_force.signer;
        m_deleg_height[controller] = in_force.height;
    }
    //! Re-derive a signer's policy at `activation` in m_payout_utxo from its
    //! unspent records: the record at the greatest outpoint, or none.
    void RefreshPayoutLocked(const CPubKey& signer, int64_t activation) EXCLUSIVE_LOCKS_REQUIRED(m_mutex)
    {
        const PosPayoutPolicy* in_force = nullptr;
        auto it = m_payout_records.find(signer);
        if (it != m_payout_records.end()) {
            auto jt = it->second.find(activation);
            if (jt != it->second.end() && jt->second.empty()) {
                it->second.erase(jt);
                jt = it->second.end();
            }
            if (jt != it->second.end()) in_force = &jt->second.rbegin()->second;
            if (it->second.empty()) m_payout_records.erase(it);
        }
        if (in_force) {
            m_payout_utxo[signer][activation] = *in_force;
            return;
        }
        auto pit = m_payout_utxo.find(signer);
        if (pit == m_payout_utxo.end()) return;
        pit->second.erase(activation);
        if (pit->second.empty()) m_payout_utxo.erase(pit);
    }
    //! Re-derive every view from the records (a wholesale replacement).
    void RefreshAllRecordsLocked() EXCLUSIVE_LOCKS_REQUIRED(m_mutex)
    {
        m_deleg_utxo.clear();
        m_deleg_height.clear();
        m_payout_utxo.clear();
        std::vector<CPubKey> controllers;
        for (const auto& e : m_deleg_records) controllers.push_back(e.first);
        for (const CPubKey& c : controllers) RefreshDelegationLocked(c);
        std::vector<std::pair<CPubKey, int64_t>> payouts;
        for (const auto& [signer, by_activation] : m_payout_records) {
            for (const auto& e : by_activation) payouts.emplace_back(signer, e.first);
        }
        for (const auto& [signer, activation] : payouts) RefreshPayoutLocked(signer, activation);
    }

    //! The signer for a controller (itself when it has delegated nothing).
    CPubKey SignerForLocked(const CPubKey& controller) const EXCLUSIVE_LOCKS_REQUIRED(m_mutex)
    {
        auto it = m_deleg_utxo.find(controller);
        return it == m_deleg_utxo.end() ? controller : it->second;
    }
    //! config + utxo weight, keyed by CONTROLLER (before delegation is applied).
    std::map<CPubKey, uint64_t> MergedLocked() const EXCLUSIVE_LOCKS_REQUIRED(m_mutex)
    {
        std::map<CPubKey, uint64_t> merged = m_config;
        for (const auto& e : m_utxo) merged[e.first] += e.second;
        return merged;
    }
    //! Merged weight re-keyed onto signers (delegation applied, one hop).
    std::map<CPubKey, uint64_t> WeightsLocked() const EXCLUSIVE_LOCKS_REQUIRED(m_mutex)
    {
        std::map<CPubKey, uint64_t> out;
        for (const auto& e : MergedLocked()) out[SignerForLocked(e.first)] += e.second;
        return out;
    }

public:
    static StakeRegistry& GetCanonicalInstance()
    {
        if (t_scratch) return *t_scratch;
        static StakeRegistry instance;
        return instance;
    }

    static StakeRegistry& GetInstance()
    {
        if (t_scratch) return *t_scratch;
        return GetCanonicalInstance();
    }
    //! While set, GetInstance() on this thread answers with this copy, so the
    //! ordinary validation code can judge a block off the active chain against
    //! the stake state its own parent leaves (PosVerifyRivalBranches).
    static inline thread_local StakeRegistry* t_scratch{nullptr};

    //! Become a copy of `other`'s state, under an election version of its own
    //! (derived results are cached per version, so a scratch copy that then
    //! moves never shares one with the registry it came from).
    void CopyStateFrom(const StakeRegistry& other)
    {
        LOCK2(m_mutex, other.m_mutex);
        TouchElectionLocked();
        m_config_version.store(other.m_config_version.load(std::memory_order_relaxed), std::memory_order_relaxed);
        m_config = other.m_config;
        m_utxo = other.m_utxo;
        m_bls = other.m_bls;
        m_bls_utxo = other.m_bls_utxo;
        m_deleg_utxo = other.m_deleg_utxo;
        m_deleg_records = other.m_deleg_records;
        m_payout_utxo = other.m_payout_utxo;
        m_payout_records = other.m_payout_records;
        m_utxo_tranches = other.m_utxo_tranches;
        m_deleg_height = other.m_deleg_height;
        m_pot_utxo = other.m_pot_utxo;
    }

    //! Clear the configuration layer (chain parameter (re)load).
    void Clear()
    {
        LOCK(m_mutex);
        TouchConfigLocked();
        m_config.clear();
        m_utxo.clear();
        m_bls.clear();
        m_bls_utxo.clear();
        m_deleg_utxo.clear();
        m_deleg_records.clear();
        m_payout_utxo.clear();
        m_payout_records.clear();
        m_utxo_tranches.clear();
        m_deleg_height.clear();
        m_pot_utxo.clear();
    }
    //! Set a configured staker's weight.
    void SetStake(const CPubKey& pubkey, uint64_t weight)
    {
        LOCK(m_mutex);
        TouchConfigLocked();
        m_config[pubkey] = weight;
    }
    //! Register a CONFIG-layer staker's BLS public key (impl spec Option A,
    //! phase 2). The caller has verified its proof-of-possession.
    void SetBls(const CPubKey& pubkey, const std::vector<unsigned char>& bls_pubkey)
    {
        LOCK(m_mutex);
        TouchConfigLocked();
        m_bls[pubkey] = bls_pubkey;
    }
    //! Config takes precedence over the newest live output. Only the canonical
    //! owner can use that key for finality. Historical certificate validation
    //! and same-staker registration checks need the unfiltered registration.
    std::vector<unsigned char> GetBls(const CPubKey& pubkey, bool canonical = true) const
    {
        LOCK(m_mutex);
        const auto* key = BlsLocked(pubkey, canonical);
        return key ? *key : BlsKey{};
    }
    //! The staker's configured BLS key, or an empty vector. A configured key is
    //! the operator's and no output replaces it.
    std::vector<unsigned char> GetConfigBls(const CPubKey& pubkey) const
    {
        LOCK(m_mutex);
        auto it = m_bls.find(pubkey);
        return it == m_bls.end() ? std::vector<unsigned char>() : it->second;
    }
    //! The UTXO-layer key that would be in force if `spent` (creation height ->
    //! number of registering outputs) were spent; empty if none would remain.
    std::vector<unsigned char> GetBlsWithout(const CPubKey& pubkey, const std::map<int, uint32_t>& spent) const
    {
        LOCK(m_mutex);
        auto it = m_bls_utxo.find(pubkey);
        if (it == m_bls_utxo.end()) return {};
        for (auto h = it->second.rbegin(); h != it->second.rend(); ++h) {
            auto s = spent.find(h->first);
            if (s == spent.end() || s->second < h->second.second) return h->second.first;
        }
        return {};
    }
    bool HasBls(const CPubKey& pubkey, bool canonical = true) const
    {
        LOCK(m_mutex);
        return BlsLocked(pubkey, canonical) != nullptr;
    }
    //! Return another staker holding `bls_pubkey` in its config layer or in any
    //! live unspent registering output, ignoring `except`, or an invalid CPubKey
    //! if none holds it. Every live registering output reserves its BLS key
    //! until spent, so spending a rotated registration output can never restore
    //! an older key that another staker registered in the meantime.
    CPubKey FindBlsKeyOwner(const std::vector<unsigned char>& bls_pubkey, const CPubKey& except = CPubKey()) const
    {
        if (bls_pubkey.empty()) return CPubKey();
        LOCK(m_mutex);
        for (const auto& [pk, key] : m_bls) {
            if (pk != except && key == bls_pubkey) return pk;
        }
        for (const auto& [pk, by_height] : m_bls_utxo) {
            if (pk == except) continue;
            for (const auto& [h, entry] : by_height) {
                (void)h;
                if (entry.second > 0 && entry.first == bls_pubkey) return pk;
            }
        }
        return CPubKey();
    }
    //! Replace the UTXO-derived layers wholesale (startup rebuild): weights,
    //! the UTXO BLS registrations and the stake records, all pure functions of
    //! the UTXO set.
    void SetUtxoStake(std::map<CPubKey, uint64_t>&& utxo,
                      std::map<CPubKey, std::vector<unsigned char>>&& bls_utxo = {},
                      PosDelegationRecords&& deleg_records = {},
                      PosPayoutRecords&& payout_records = {},
                      std::map<CPubKey, std::map<int, uint64_t>>&& utxo_tranches = {},
                      std::map<CPubKey, std::map<COutPoint, PosPotRef>>&& pot_utxo = {},
                      std::map<CPubKey, PosBlsByHeight>&& bls_by_height = {})
    {
        LOCK(m_mutex);
        TouchElectionLocked();
        m_utxo = std::move(utxo);
        m_bls_utxo = std::move(bls_by_height);
        // A caller that supplies keys without the outputs behind them (the unit
        // tests) means one output each, of the genesis era.
        if (m_bls_utxo.empty()) {
            for (const auto& e : bls_utxo) m_bls_utxo[e.first][0] = {e.second, 1};
        }
        m_deleg_records = std::move(deleg_records);
        m_payout_records = std::move(payout_records);
        RefreshAllRecordsLocked();
        m_utxo_tranches = std::move(utxo_tranches);
        m_pot_utxo = std::move(pot_utxo);
        // A caller that supplies weights without tranches (tests, mostly) gets
        // the whole weight in the genesis-era bucket, which makes it eligible
        // for every pot -- the least surprising reading of "no height given".
        if (m_utxo_tranches.empty()) {
            for (const auto& e : m_utxo) m_utxo_tranches[e.first][0] = e.second;
        }
    }
    //! A staking output entered the UTXO set. A non-empty bls_pubkey registers
    //! (or re-affirms) the staker's UTXO-layer committee BLS key at this height;
    //! ConnectBlock has verified its PoP and, where the rule is active, its
    //! authorization by the staking key.
    void AddUtxoStake(const CPubKey& pubkey, uint64_t amount,
                      const std::vector<unsigned char>& bls_pubkey = {}, int height = 0)
    {
        LOCK(m_mutex);
        TouchElectionLocked();
        m_utxo[pubkey] += amount;
        m_utxo_tranches[pubkey][height] += amount;
        if (!bls_pubkey.empty()) {
            auto& entry = m_bls_utxo[pubkey][height];
            entry.first = bls_pubkey;
            ++entry.second;
        }
    }
    //! A staking output left the UTXO set (spent, or its creation reverted).
    //! `carried_bls` says whether that output registered a BLS key, at creation
    //! height `height`: its entry goes with the last output of that height, so
    //! the registry keeps matching a rebuild from the UTXO set. Every entry goes
    //! when the staker's last output of any kind is gone.
    void SubUtxoStake(const CPubKey& pubkey, uint64_t amount, int height = 0, bool carried_bls = false)
    {
        LOCK(m_mutex);
        TouchElectionLocked();
        auto it = m_utxo.find(pubkey);
        if (it == m_utxo.end() || it->second < amount) {
            // Should be unreachable: connect/disconnect are exact inverses
            // (PosApplyBlockStake / PosRevertBlockStake) and the startup
            // rebuild is a pure function of the UTXO set. If it ever happens
            // the registry is already inconsistent with consensus; leave the
            // stored weight untouched rather than silently discarding it.
            return;
        }
        it->second -= amount;
        // The same subtraction against the height bucket the output was
        // created in (the caller reads it off the spent coin).
        auto tit = m_utxo_tranches.find(pubkey);
        if (tit != m_utxo_tranches.end()) {
            auto bit = tit->second.find(height);
            if (bit != tit->second.end()) {
                bit->second = bit->second >= amount ? bit->second - amount : 0;
                if (bit->second == 0) tit->second.erase(bit);
            }
            if (tit->second.empty()) m_utxo_tranches.erase(tit);
        }
        if (carried_bls) {
            auto cit = m_bls_utxo.find(pubkey);
            if (cit != m_bls_utxo.end()) {
                auto hit = cit->second.find(height);
                if (hit != cit->second.end() && --hit->second.second == 0) cit->second.erase(hit);
                if (cit->second.empty()) m_bls_utxo.erase(cit);
            }
        }
        if (it->second == 0) {
            m_utxo.erase(it);
            m_bls_utxo.erase(pubkey);
        }
    }

    bool Empty() const
    {
        LOCK(m_mutex);
        return m_config.empty() && m_utxo.empty();
    }
    size_t Size() const
    {
        LOCK(m_mutex);
        return CachedWeightsLocked().size();
    }
    //! The weight a SIGNER commands: its own, plus every controller's that has
    //! delegated to it. This is the number the leader election, the sortition and
    //! the eligibility floor all see, so a pool operator is ranked on the weight
    //! it has been lent -- while the coins themselves never move.
    uint64_t GetWeight(const CPubKey& pubkey) const
    {
        LOCK(m_mutex);
        const std::map<CPubKey, uint64_t>& weights = CachedWeightsLocked();
        auto it = weights.find(pubkey);
        return it == weights.end() ? 0 : it->second;
    }
    //! Effective weights, keyed by signer (delegation applied).
    std::map<CPubKey, uint64_t> Weights() const
    {
        LOCK(m_mutex);
        return CachedWeightsLocked();
    }
    //! The same as Weights(), computed without the cache (tests compare the two).
    std::map<CPubKey, uint64_t> WeightsUncached() const
    {
        LOCK(m_mutex);
        return WeightsLocked();
    }
    //! The election state's identity: equal values mean the same weights,
    //! delegations and BLS keys (see m_election_version).
    uint64_t ElectionVersion() const
    {
        LOCK(m_mutex);
        return m_election_version;
    }
    //! Raw weights keyed by controller, before delegation (introspection/tests).
    std::map<CPubKey, uint64_t> ControllerWeights() const
    {
        LOCK(m_mutex);
        return MergedLocked();
    }
    //! The signer a controller's weight currently counts for.
    CPubKey SignerFor(const CPubKey& controller) const
    {
        LOCK(m_mutex);
        return SignerForLocked(controller);
    }
    bool HasDelegation(const CPubKey& controller) const
    {
        LOCK(m_mutex);
        return m_deleg_utxo.count(controller) > 0;
    }
    std::map<CPubKey, CPubKey> Delegations() const
    {
        LOCK(m_mutex);
        return m_deleg_utxo;
    }
    //! Every unspent delegation record, by controller and outpoint.
    PosDelegationRecords DelegationRecords() const
    {
        LOCK(m_mutex);
        return m_deleg_records;
    }
    //! A delegation record entered the UTXO set at `out`.
    void AddUtxoDelegation(const COutPoint& out, const CPubKey& controller, const CPubKey& signer, int height = 0)
    {
        LOCK(m_mutex);
        TouchElectionLocked();
        m_deleg_records[controller][out] = PosDelegationRecord{signer, height};
        RefreshDelegationLocked(controller);
    }
    //! The delegation record at `out` left the UTXO set (spent, or its creation
    //! reverted). Only that coin goes: another record of the same controller,
    //! whatever it names and however it is encoded, stays, so a rotation that
    //! creates the new record before the old one is spent keeps the new one.
    void SubUtxoDelegation(const COutPoint& out, const CPubKey& controller)
    {
        LOCK(m_mutex);
        TouchElectionLocked();
        auto it = m_deleg_records.find(controller);
        if (it != m_deleg_records.end()) it->second.erase(out);
        RefreshDelegationLocked(controller);
    }

    //! Every unspent payout record, by signer, activation height and outpoint.
    PosPayoutRecords PayoutRecords() const
    {
        LOCK(m_mutex);
        return m_payout_records;
    }
    //! A payout record entered the UTXO set at `out`.
    void AddUtxoPayout(const COutPoint& out, const CPubKey& signer, const PosPayoutPolicy& policy)
    {
        LOCK(m_mutex);
        m_payout_records[signer][policy.activation][out] = policy;
        RefreshPayoutLocked(signer, policy.activation);
    }
    //! The payout record at `out`, announcing `policy`, left the UTXO set. Only
    //! that coin goes, as for SubUtxoDelegation.
    void SubUtxoPayout(const COutPoint& out, const CPubKey& signer, const PosPayoutPolicy& policy)
    {
        LOCK(m_mutex);
        auto it = m_payout_records.find(signer);
        if (it != m_payout_records.end()) {
            auto jt = it->second.find(policy.activation);
            if (jt != it->second.end()) jt->second.erase(out);
        }
        RefreshPayoutLocked(signer, policy.activation);
    }
    //! Whether a record already exists for this exact (signer, activation).
    bool HasPayoutAt(const CPubKey& signer, int64_t activation) const
    {
        LOCK(m_mutex);
        auto it = m_payout_utxo.find(signer);
        return it != m_payout_utxo.end() && it->second.count(activation) > 0;
    }
    //! The policy binding a signer at `height`: the record with the greatest
    //! activation <= height. Nullopt when the signer has announced none yet, or
    //! when every announced policy is still inside its notice period.
    std::optional<PosPayoutPolicy> PayoutFor(const CPubKey& signer, int64_t height) const
    {
        LOCK(m_mutex);
        auto it = m_payout_utxo.find(signer);
        if (it == m_payout_utxo.end() || it->second.empty()) return std::nullopt;
        // upper_bound(height) is the first activation strictly after height.
        auto jt = it->second.upper_bound(height);
        if (jt == it->second.begin()) return std::nullopt; // all still pending
        --jt;
        return jt->second;
    }
    std::map<CPubKey, std::map<int64_t, PosPayoutPolicy>> Payouts() const
    {
        LOCK(m_mutex);
        return m_payout_utxo;
    }
    //! A pot output entered the UTXO set.
    void AddUtxoPot(const CPubKey& signer, const COutPoint& out, const CAsset& asset,
                    int64_t value, int height, bool coinbase, std::optional<PosRound> round = std::nullopt)
    {
        LOCK(m_mutex);
        m_pot_utxo[signer][out] = PosPotRef{asset, value, height, coinbase, std::move(round)};
    }
    //! A pot output left the UTXO set (claimed, or its creation reverted).
    void SubUtxoPot(const CPubKey& signer, const COutPoint& out)
    {
        LOCK(m_mutex);
        auto it = m_pot_utxo.find(signer);
        if (it == m_pot_utxo.end()) return;
        it->second.erase(out);
        if (it->second.empty()) m_pot_utxo.erase(it);
    }
    //! The unspent pot outputs a claim for `signer` would sweep.
    std::map<COutPoint, PosPotRef> PotsFor(const CPubKey& signer) const
    {
        LOCK(m_mutex);
        auto it = m_pot_utxo.find(signer);
        return it == m_pot_utxo.end() ? std::map<COutPoint, PosPotRef>() : it->second;
    }

    //! `controller`'s weight counting only stake created strictly before
    //! `height`. Config/genesis-era stake lives in bucket 0 and counts for any
    //! positive height.
    uint64_t WeightBefore(const CPubKey& controller, int height) const
    {
        LOCK(m_mutex);
        uint64_t w = 0;
        auto cit = m_config.find(controller);
        if (cit != m_config.end() && height > 0) w += cit->second;
        auto tit = m_utxo_tranches.find(controller);
        if (tit != m_utxo_tranches.end()) {
            for (const auto& b : tit->second) {
                if (b.first >= height) break; // ordered map
                w += b.second;
            }
        }
        return w;
    }

    //! The participants a pot output created at `height` pays: every controller
    //! whose weight counts for `signer` NOW and already did when the pot output
    //! was created. Exactness rests on UTXO immutability -- a delegation record
    //! or stake output alive now with creation height < `height` has stood,
    //! unchanged, since then. The one approximation: a signer that had
    //! delegated its own weight elsewhere at pot time and has since reclaimed
    //! it is counted; the corner involves only the operator's own stake.
    std::map<CPubKey, uint64_t> ParticipantsBefore(const CPubKey& signer, int height) const
    {
        LOCK(m_mutex);
        std::map<CPubKey, uint64_t> out;
        std::set<CPubKey> controllers;
        for (const auto& e : m_config) controllers.insert(e.first);
        for (const auto& e : m_utxo_tranches) controllers.insert(e.first);
        for (const CPubKey& c : controllers) {
            if (SignerForLocked(c) != signer) continue;
            if (c != signer) {
                auto hit = m_deleg_height.find(c);
                if (hit == m_deleg_height.end() || hit->second >= height) continue;
            }
            uint64_t w = 0;
            auto cit = m_config.find(c);
            if (cit != m_config.end() && height > 0) w += cit->second;
            auto tit = m_utxo_tranches.find(c);
            if (tit != m_utxo_tranches.end()) {
                for (const auto& b : tit->second) {
                    if (b.first >= height) break;
                    w += b.second;
                }
            }
            if (w > 0) out[c] = w;
        }
        return out;
    }

    //! Every controller whose weight counts for `signer`, with that weight. The
    //! signer itself is included when it has not delegated its own stake away.
    //! This is the LOTTERY draw's participant set.
    std::map<CPubKey, uint64_t> ParticipantsFor(const CPubKey& signer) const
    {
        LOCK(m_mutex);
        std::map<CPubKey, uint64_t> out;
        for (const auto& e : MergedLocked()) {
            if (e.second > 0 && SignerForLocked(e.first) == signer) out[e.first] = e.second;
        }
        return out;
    }
    //! UTXO-layer weight only (for introspection/tests).
    uint64_t GetUtxoWeight(const CPubKey& pubkey) const
    {
        LOCK(m_mutex);
        auto it = m_utxo.find(pubkey);
        return it == m_utxo.end() ? 0 : it->second;
    }

    /** Parse a "<pubkeyhex>:<weight>" specification and add it to the
     *  configuration layer. Returns false (with an error string) on
     *  malformed input. */
    bool AddFromSpec(const std::string& spec, std::string& error);

    /** Monotonic counter incremented only on local config-layer changes
     *  (Clear / SetStake / SetBls), readable without locking. */
    uint64_t ConfigVersion() const
    {
        return m_config_version.load(std::memory_order_relaxed);
    }

    /** True when local config-layer weight or BLS overrides (-staker / SetStake /
     *  SetBls) are active beyond on-chain UTXO stake. */
    bool HasLocalElectionOverrides() const
    {
        LOCK(m_mutex);
        return !m_config.empty() || !m_bls.empty();
    }

    /** Deterministic fingerprint of local config-layer stake weights and BLS
     *  key overrides, stable across restarts for identical configuration. */
    uint256 ConfigFingerprint() const;

    /** Capture raw election inputs (effective signer weights, registered BLS
     *  public keys, and local-override flag) under a single m_mutex hold with
     *  zero nested locks and zero committee-cache or cryptographic work. */
    void CaptureRawElectionInputs(RawElectionInputs& out, bool canonical = true) const;
};

/** Derive the per-block election seed (whitepaper §3.5) from the parent's
 *  Bitcoin anchor hash and the height — both header fields, so the seed is
 *  identical on every node. Using the anchor (Bitcoin's PoW) instead of the SEQ
 *  block hash removes last-revealer grinding (a producer cannot bias the anchor;
 *  audit M1): its only freedom is which recent Bitcoin block to anchor to, which
 *  the anchor-freshness fork choice makes self-defeating. (An earlier attempt to
 *  chain the leader's VRF score here was reverted — that value is set after
 *  block-index creation and is not a reliable, node-consistent seed input.) */
uint256 ComputePosSeed(const uint256& parent_anchor_hash, uint32_t height);

/** Return the registered stakers ranked best-first (lowest weighted ticket
 *  first) for the given seed. */
std::vector<CPubKey> PosSchedule(const StakeRegistry& registry, const uint256& seed);

/** Rank of a staker in the schedule for a seed, or nullopt if not registered. */
std::optional<size_t> PosRank(const StakeRegistry& registry, const uint256& seed, const CPubKey& pubkey);

/** The committee for a slot: the first min(g_pos_committee_size, #stakers)
 *  entries of the slot's leader schedule, in schedule order. */
std::vector<CPubKey> PosCommittee(const StakeRegistry& registry, const uint256& seed);

/** Countersignature quorum for a committee of m members: a strict majority
 *  (the paper's 51-of-100). */
int PosQuorum(size_t committee_size);

// --- Public fixed-size committee (g_pos_public_committee; impl spec Option A) ---

/** The ACTUAL committee size under the public fixed-size committee:
 *  min(#eligible stakers, g_pos_committee_size). Depends only on the registry
 *  (the seed decides WHO is in the committee, not how many). Counted in
 *  members; from g_pos_hardening_height the committee is counted in SEATS
 *  instead (PosPublicCommitteeSeats). */
int PosPublicCommitteeSize(const StakeRegistry& registry, bool canonical = true);
/** PosPublicCommitteeSize without its cache (tests compare the two). */
int PosPublicCommitteeSizeUncached(const StakeRegistry& registry, bool canonical = true);

/** SEQUENTIA: from g_pos_hardening_height (the audit hardening fork) the public
 *  committee holds g_pos_committee_size SEATS, apportioned to stakers in
 *  proportion to stake, rather than one place per staker (audit A13). */
bool PosSeatsActiveAt(int height);

/** The public committee for a slot: its members, in bitfield order, and the
 *  seats each holds. Below g_pos_hardening_height every member holds one seat and
 *  the members are the schedule prefix (PosPublicCommittee's old rule).
 *
 *  From it, the g_pos_committee_size seats are apportioned among the eligible,
 *  BLS-registered stakers by stake: each has a quota K*w/W, receives its whole
 *  part, and the seats left over go to the fractional parts by one systematic
 *  draw from the seed, so each staker's expected seats equal its quota exactly
 *  and no staker gets more than one seat beyond its whole part. One place per
 *  staker capped a large stake at a single seat and handed the remaining
 *  seats almost uniformly to whoever held many small identities: a coalition
 *  split into minimum-stake identities captured committees far beyond its
 *  stake. Seats proportional to stake make splitting worthless. Members (the
 *  stakers holding at least one seat) are ordered by their ticket for the
 *  seed, which is also the order of the draw. */
struct PosCommitteeSeats {
    std::vector<CPubKey> members;
    std::vector<int> seats;          //!< seats[i] belongs to members[i]
    int total{0};                    //!< sum of seats
};
PosCommitteeSeats PosPublicCommitteeSeats(const StakeRegistry& registry, const uint256& seed, int height);
/** PosPublicCommitteeSeats without its cache (tests compare the two). */
PosCommitteeSeats PosPublicCommitteeSeatsUncached(const StakeRegistry& registry, const uint256& seed, int height);
/** Lock-free committee-seat derivation from captured RawElectionInputs. */
PosCommitteeSeats PosComputePublicCommitteeSeatsFromInputs(
    const std::map<CPubKey, uint64_t>& weights,
    const std::map<CPubKey, std::vector<unsigned char>>& bls_keys,
    const uint256& seed,
    int height);
/** Lock-free certification quorum derivation from captured RawElectionInputs. */
int PosComputeSlotQuorumFromInputs(
    const std::map<CPubKey, uint64_t>& weights,
    const std::map<CPubKey, std::vector<unsigned char>>& bls_keys,
    int height);

/** Total seats of the public committee for a slot at `height`, which the quorum
 *  is a strict majority of: min(g_pos_committee_size, eligible registered
 *  stakers), as members below g_pos_hardening_height and as stake-apportioned
 *  seats from it. */
int PosPublicSeatTotal(const StakeRegistry& registry, int height);

/** Countersignature quorum for an actual committee of k members under the
 *  public fixed-size committee: a strict majority, plus one when k is odd, so
 *  that any two quorums overlap in at least 2 members at EVERY size (one
 *  tolerated equivocator; identical to PosQuorum at every even k, including
 *  the paper's 51-of-100 and the recommended 126-of-250). Never exceeds k. */
int PosPublicQuorum(int k);

/** The certification quorum for the current slot: PosPublicQuorum of the
 *  actual size under g_pos_public_committee, else the fixed
 *  PosQuorum(g_pos_committee_size) of the nominal size. */
int PosSlotQuorum(const StakeRegistry& registry);
/** PosSlotQuorum for a block at `height`, in seats from g_pos_hardening_height. */
int PosSlotQuorumAt(const StakeRegistry& registry, int height);

/** The ordered public committee for a slot under g_pos_public_committee: the
 *  schedule prefix (PosSchedule order) restricted to BLS-registered stakers and
 *  capped at g_pos_committee_size. The ORDER is the bitfield index order of the
 *  certificate, so producer and validator must derive it identically. */
std::vector<CPubKey> PosPublicCommittee(const StakeRegistry& registry, const uint256& seed, bool canonical = true);
/** PosPublicCommittee for a block at `height`: the seat-holding members, in
 *  bitfield order, from g_pos_hardening_height (PosPublicCommitteeSeats). */
std::vector<CPubKey> PosPublicCommitteeAt(const StakeRegistry& registry, const uint256& seed, int height);

/** The public committee for a slot as a set, for membership checks. */
std::set<CPubKey> PosPublicCommitteeSet(const StakeRegistry& registry, const uint256& seed);
std::set<CPubKey> PosPublicCommitteeSetAt(const StakeRegistry& registry, const uint256& seed, int height);

/** Cap on the number of committee members a certificate may name (and a node
 *  collects shares for): the configured committee size under the public
 *  fixed-size committee (the schedule prefix cannot exceed it), else the
 *  aggregate-committee hard cap (threshold sortition can legitimately draw
 *  above the expected size, but never above this). */
int PosMaxCommitteeMembers();

/** Build the per-block challenge script for a leader: "<pubkey> OP_CHECKSIG". */
CScript BuildPosChallenge(const CPubKey& pubkey);

/** Build the per-block challenge for a leader plus committee certification:
 *  "<leader> OP_CHECKSIGVERIFY <q> <c_1> ... <c_m> <m> OP_CHECKMULTISIG".
 *  q defaults to PosQuorum(m) (the public-schedule mode, where the committee
 *  is exactly the schedule prefix); under VRF sortition the caller passes the
 *  chain's fixed quorum (a majority of the *expected* committee size), since
 *  the claimed member count varies. With an empty committee this degrades to
 *  the plain leader-only challenge. */
CScript BuildPosBlockChallenge(const CPubKey& leader, const std::vector<CPubKey>& committee, int quorum_override = 0);

/** Extract the leader pubkey from a "<pubkey> OP_CHECKSIG" challenge, or
 *  nullopt if the script is not of that exact form. */
std::optional<CPubKey> PosChallengeToPubKey(const CScript& challenge);

/** Build the aggregate-committee block challenge (-posaggcommittee):
 *      OP_1 <leader(33)> <agg_key(32)>
 *  where agg_key is the MuSig2 aggregate (x-only) of the committee member
 *  set. The script is a versioned commitment, not interpreter-executed:
 *  CheckProof verifies the leader's ECDSA signature and the single BIP340
 *  aggregate signature directly, and ContextualCheckBlock checks that
 *  agg_key matches the MuSig2 aggregate of exactly the members named (and
 *  proven sortition-eligible) by the coinbase SEQCMT commitments. */
CScript BuildPosAggChallenge(const CPubKey& leader, const std::vector<unsigned char>& agg_key32);

/** Build the BLS aggregate-committee block challenge (-posbls):
 *      OP_2 <leader(33)>
 *  Just the elected leader and the OP_2 version marker. Unlike the MuSig2 form,
 *  the committee's aggregate key is NOT in the challenge: the whole BLS
 *  certificate (the member set and the aggregate signature) lives in the block's
 *  proof *solution*, which is excluded from the block hash. That makes the hash
 *  the committee signs independent of which members sign — so members sign
 *  immediately and non-interactively and any node aggregates whatever shares
 *  arrive (doc/sequentia/proposals/autonomous-committee.md §7). CheckProof
 *  verifies the leader's ECDSA signature and the BLS aggregate (against the
 *  member keys in the solution); ContextualCheckBlock checks every member's
 *  sortition eligibility. */
CScript BuildPosBlsChallenge(const CPubKey& leader);

/** The decoded parts of a PoS block challenge. For a leader-only challenge the
 *  committee is empty and quorum 0. For the aggregate-committee form, agg_key
 *  holds the 32-byte MuSig2 aggregate and the committee list is empty (the
 *  member set is named by the block's coinbase SEQCMT commitments). */
struct PosChallengeParts {
    CPubKey leader;
    std::vector<CPubKey> committee;
    int quorum{0};
    std::vector<unsigned char> agg_key;  //!< 32-byte MuSig2 aggregate (OP_1 form)
    bool is_bls{false};                  //!< OP_2 BLS form (certificate is in the solution)
};

/** Parse any form of PoS block challenge (leader-only, leader plus committee
 *  multisig certification, or leader plus aggregate key), or nullopt for any
 *  other script. */
std::optional<PosChallengeParts> ParsePosBlockChallenge(const CScript& challenge);

/** The script a con_pos block's coinbase fee outputs must pay to: the elected
 *  leader's own key as a native-segwit (Bitcoin-format) P2WPKH output. Sequentia
 *  has no block subsidy, so a producer is paid only in the transaction fees of
 *  the block it leads; binding the coinbase to this script (consensus, gated by
 *  Consensus::Params::pos_coinbase_leader_height) makes fees unspendable by
 *  anyone but the elected leader. Producer and validator both derive it from the
 *  same leader pubkey so they agree byte-for-byte. */
CScript PosLeaderFeeScript(const CPubKey& leader);

/** Compute the election seed for the block that would extend `pindexPrev`. */
uint256 PosSeedForChild(const CBlockIndex* pindexPrev);

/** Consensus::Params::pos_hardening_height, mirrored for code that has no chain
 *  parameters to hand (set by chainparams). 0 = never. */
extern int g_pos_hardening_height;

/** SEQUENTIA (audit A12): block timestamps judged against the local clock.
 *
 *  Consensus bounds a block's time from below by its parent's (spacing, slot
 *  gate, median time past) and from above only by each receiver's clock plus
 *  MAX_FUTURE_BLOCK_TIME, two hours. A block stamped ahead of real time is
 *  therefore valid, and every successor must be stamped after it. These are
 *  node-side rules on top, none of them consensus:
 *
 *  - a producer whose parent is stamped ahead of its clock counts the spacing
 *    and slot gate from when it SAW the parent, rather than waiting for its
 *    clock to reach the parent's stamp (PosProposalStartMs);
 *  - a committee member whose clock agrees with its peers' does not back a
 *    proposal stamped more than POS_PROPOSAL_AHEAD_SECONDS beyond both its
 *    clock and the earliest time consensus allows (PosProposalTooFarAhead);
 *    with a doubtful clock it backs proposals as before, and says so;
 *  - a committee member starts the round schedule from round 0's stamp, but
 *    never later than POS_PARENT_AHEAD_SLACK_SECONDS after it received that
 *    proposal (PosRoundOriginMs), so a stamp ahead of real time does not hold
 *    the rounds back until the clock reaches it (#286).
 *
 *  POS_PROPOSAL_AHEAD_SECONDS is therefore how far ahead of real time the
 *  chain can run. It stays above twice POS_CLOCK_AGREEMENT_SECONDS: a leader
 *  and a member whose clocks both agree with the peers' can be that far apart,
 *  and below it honest members would split over an honest proposal. */
static constexpr int64_t POS_PROPOSAL_AHEAD_SECONDS = 150;
/** How closely the local clock must agree with the peers' median to be trusted. */
static constexpr int64_t POS_CLOCK_AGREEMENT_SECONDS = 60;
static_assert(POS_PROPOSAL_AHEAD_SECONDS > 2 * POS_CLOCK_AGREEMENT_SECONDS);
/** A parent, or round 0's proposal, stamped at most this far ahead of the
 *  local clock is ordinary skew, scheduled from its stamp as before: every
 *  member reads the same stamp, so every member is in the same round. */
static constexpr int64_t POS_PARENT_AHEAD_SLACK_SECONDS = 5;

/** Whether the local clock agrees with the peers' (`peer_offset`, the median of
 *  their clocks minus ours, nullopt while too few have reported). */
bool PosClockAgreesWithPeers(const std::optional<int64_t>& peer_offset);
/** Whether the clock is trusted for the RPC `chain_operational` report only;
 *  consensus and gossip policy use PosClockAgreesWithPeers. With a `peer_offset`
 *  that alone decides. Without one (peers sharing an address count once there,
 *  so a node behind few distinct addresses may never have it), the median of our
 *  own clock (0) and `outbound_offsets`, the connected outbound peers' offsets,
 *  must be as close, with at least `required_outbound` (and one) reporting. */
bool PosOutboundClockTrusted(const std::optional<int64_t>& peer_offset,
                             const std::vector<int64_t>& outbound_offsets,
                             size_t required_outbound);
/** Whether a proposal stamped `stamp`, which consensus allows from
 *  `consensus_min`, is too far in the future to back at local time `now`. Never
 *  true with an untrusted clock. */
bool PosProposalTooFarAhead(int64_t stamp, int64_t consensus_min, int64_t now, bool clock_trusted);
/** When a producer may propose (ms): at `earliest_sec`, the earliest stamp
 *  consensus allows; or, when the parent is stamped ahead of the local clock,
 *  the same interval after `parent_seen_ms`, the moment this node saw it. */
int64_t PosProposalStartMs(int64_t parent_time, int64_t earliest_sec, int64_t parent_seen_ms, int64_t now_ms);
/** Where a member starts the round schedule (ms) from a proposal stamped
 *  `stamp` (seconds) that it received at `received_ms`: the stamp, which every
 *  member shares, unless that lies more than POS_PARENT_AHEAD_SLACK_SECONDS
 *  after the receipt, in which case the receipt plus that slack. */
int64_t PosRoundOriginMs(int64_t stamp, int64_t received_ms);
/** Whether a block rejected for `reason` may become valid once this node's
 *  view of the parent chain catches up: its anchor is not known yet, not on
 *  the parent chain's best chain now, or the parent chain cannot be asked. */
bool PosAnchorRejectIsProvisional(const std::string& reason);

/** Consensus::Params::pos_records_v2_height, mirrored like the one above.
 *  0 = never. */
extern int g_pos_records_v2_height;

/** Whether `script` is a stake record a signature spends: a staking output,
 *  an unbonding output, a delegation record or a payout record. From
 *  pos_records_v2_height these are spent under SCRIPT_SEQ_RECORD_INPUT (audit
 *  M4). The pot, which no signature spends, is not one. */
bool IsSignedPosRecordScript(const CScript& script);

/** The seed the payout draws (lottery winner, commission) of the block that
 *  would extend `pindexPrev` use. Below g_pos_hardening_height it is the
 *  election seed, which the PARENT's anchor fixes, so the parent's producer,
 *  choosing among the recent Bitcoin blocks it could anchor to, could compute
 *  the next block's draw for each and pick the one paying itself or a friend
 *  (audit T2-PAY-1). From that height it is fixed by the anchor of the block
 *  three below: whoever chose that anchor could not know who would lead the
 *  block it decides, since two elections that depend on anchors others choose
 *  lie in between. Only that one anchor feeds it; mixing in the parent's would
 *  hand the lever back. */
uint256 PosPayoutSeedForChild(const CBlockIndex* pindexPrev);

// --- VRF sortition (g_pos_vrf; doc/sequentia/04-proof-of-stake.md §4) ---

class CBlock;

/** Sum of all registered stake weights. */
uint64_t PosTotalWeight(const StakeRegistry& registry);

/** The stake-weighted sortition slot for a VRF output `beta` under stake
 *  `weight` (total stake `total_weight`):
 *      slot = min( floor( top64(beta / weight) * total_weight / 2^64 ),
 *                  POS_VRF_MAX_SLOT )
 *  Uniform beta gives slot ~ uniform in [0, total/weight): more stake means a
 *  statistically earlier slot, the continuous analogue of the public
 *  schedule's rank. The rank-r liveness gate becomes
 *  nTime >= parent.nTime + slot * g_pos_slot_interval. */
uint64_t PosVrfSlot(const uint256& beta, uint64_t weight, uint64_t total_weight);

/** Exponential-race (weighted-sampling) sortition: a Sybil-neutral alternative
 *  to PosVrfSlot. score = -ln(beta / 2^256) / weight is Exponential(weight), so
 *  electing the lowest score is exactly stake-proportional AND unchanged by
 *  splitting a stake into many identities (min of exponentials is exponential
 *  with the summed rate). Fixed-point and deterministic (no floating point).
 *  PosVrfScoreExp returns the fine Q32 score used to ORDER candidates in the
 *  election; PosVrfSlotExp returns floor(score) (capped at POS_VRF_MAX_SLOT)
 *  for the time-gate nTime >= parent.nTime + slot * g_pos_slot_interval. */
arith_uint256 PosVrfScoreExp(const uint256& beta, uint64_t weight, uint64_t total_weight);
uint64_t PosVrfSlotExp(const uint256& beta, uint64_t weight, uint64_t total_weight);

namespace Consensus { struct Params; }
/** Whether the exponential-race sortition (PosVrfSlotExp / PosVrfScoreExp) is
 *  the active leader-election rule for a block at height `height`. Gated by
 *  consensus.pos_exprace_height: 0 keeps the legacy PosVrfSlot / raw-beta
 *  election; a positive H switches the whole network to the exp-race from
 *  height H onward (a coordinated hard fork). Every election site (time-gate in
 *  validation/miner/producer and the BackedForRound ordering) MUST gate on this
 *  single predicate so all nodes flip together at exactly the same height.
 *
 *  SENTINEL ASYMMETRY: for THIS parameter 0 means DISABLED (the "> 0" test
 *  below), unlike consensus.pos_coinbase_leader_height where 0 means ACTIVE FROM
 *  GENESIS. A chain wanting the exp-race from its first elected block sets 1,
 *  not 0 (Sequentia mainnet does). Keep the "> 0" guard: it is what leaves the
 *  fork off by default on regtest and custom chains (-posexpraceheight). */
bool PosExpRaceActive(const Consensus::Params& params, int height);

/** SEQUENTIA: seconds after the parent at which a leader holding sortition
 *  `slot` may produce. THE single definition of the leader time-gate, shared by
 *  consensus (CheckPosStakeRules), the block assembler, the autonomous producer
 *  and the RPCs that report it, so the four can never disagree about when a
 *  slot opens -- a disagreement there means a producer building blocks its own
 *  peers reject as bad-posvrf-early.
 *
 *  From pos_slot_gate_height a score unit buys pos_slot_gate_seconds; before
 *  it, and under the legacy rank election at any height, it buys one whole
 *  g_pos_slot_interval, which is the scale that rank was designed for. */
int64_t PosSlotGateSeconds(const Consensus::Params& params, int height, uint64_t slot);

/** Build the tagged coinbase OP_RETURN output script carrying the leader's
 *  VRF proof: OP_RETURN PUSH("SEQVRF" || proof). */
CScript BuildPosVrfCommitment(const std::vector<unsigned char>& proof);

/** Extract the VRF proof from a block's coinbase commitment, or nullopt if no
 *  (or a malformed) commitment is present. */
std::optional<std::vector<unsigned char>> ExtractPosVrfProof(const CBlock& block);

/** Committee membership under VRF sortition: with private sortition nobody can
 *  rank stakers (each beta is secret until published), so membership is
 *  threshold-based, Algorand-style: staker i with VRF output beta is a
 *  committee member for the slot iff
 *      PosVrfSlot(beta, weight, total_weight) < g_pos_committee_size.
 *  P(slot < T) = T * weight / total_weight, so the expected committee size is
 *  exactly g_pos_committee_size, distributed weight-proportionally. The
 *  certification quorum stays a strict majority of the *expected* size
 *  (PosQuorum(g_pos_committee_size)), the paper's 51-of-100. */
bool PosVrfIsCommitteeMember(const uint256& beta, uint64_t weight, uint64_t total_weight);

/** Escaping stall (whitepaper §3.8): the number of parent-chain (Bitcoin)
 *  blocks the chain must have advanced past the last certified block's anchor
 *  before a block may be certified below the committee quorum (the "h+3"
 *  rule — the new block references a Bitcoin block 3 past the parent's). */
static const uint32_t POS_ESCAPING_STALL_ANCHOR_GAP = 3;

/** Whether a block anchoring at `block_anchor_height` may be certified below
 *  the normal countersignature quorum, given its parent (last certified block)
 *  anchored at `parent_anchor_height`. True iff the parent chain has advanced
 *  at least POS_ESCAPING_STALL_ANCHOR_GAP blocks — a genuine stall, since a
 *  healthy chain re-anchors only gradually and cannot reference a Bitcoin
 *  block that does not yet exist. Computed purely from the SEQ-committed anchor
 *  heights, so every node agrees. See doc/sequentia/04-proof-of-stake.md.
 *
 *  CAVEAT (incident 2026-07-17): a height gap is NOT a time gap. During a
 *  testnet4 difficulty-1 block-storm the parent chain advances several heights
 *  in seconds, so this test alone passes with the chain fully alive (a
 *  leader-only block was minted 30 s after a quorum-certified parent, seeding
 *  a finality partition). Consensus therefore ALSO requires the parent-chain
 *  median-time-past gap between the two anchors (CheckEscapingStallMtpGap,
 *  anchor.h) whenever the sub-quorum relaxation is actually exercised. */
inline bool PosEscapingStallAllowed(uint32_t parent_anchor_height, uint32_t block_anchor_height)
{
    // Subtraction (not addition) avoids any wraparound near UINT32_MAX.
    return block_anchor_height >= parent_anchor_height &&
           block_anchor_height - parent_anchor_height >= POS_ESCAPING_STALL_ANCHOR_GAP;
}

/** A committee member's eligibility claim carried in the block: its key and
 *  its VRF proof over the slot seed. */
struct PosVrfMember {
    CPubKey pubkey;
    std::vector<unsigned char> proof;
};

/** Build the tagged coinbase OP_RETURN output carrying one committee member's
 *  eligibility proof: OP_RETURN PUSH("SEQCMT" || pubkey(33) || proof). */
CScript BuildPosVrfMemberCommitment(const CPubKey& member, const std::vector<unsigned char>& proof);

/** Extract all committee-member eligibility commitments from a block's
 *  coinbase (malformed entries are skipped). */
std::vector<PosVrfMember> ExtractPosVrfMembers(const CBlock& block);

/** A BLS committee member, as carried in the block's proof solution: its staking
 *  (secp256k1) key and VRF proof (proving sortition eligibility, exactly as
 *  PosVrfMember), plus its 48-byte BLS public key and a 96-byte BLS
 *  proof-of-possession (binding the member to that BLS key and closing the
 *  rogue-key attack). */
struct PosBlsMember {
    CPubKey pubkey;
    std::vector<unsigned char> proof;       //!< VRF proof over the slot seed
    std::vector<unsigned char> bls_pubkey;  //!< 48-byte compressed BLS public key
    std::vector<unsigned char> bls_pop;     //!< 96-byte BLS proof-of-possession
};

/** The decoded BLS committee certificate carried in a block's proof solution. */
struct PosBlsCertificate {
    std::vector<unsigned char> leader_sig;  //!< the leader's ECDSA signature over the block hash
    std::vector<unsigned char> agg_sig;     //!< 96-byte BLS aggregate of the members' shares
    std::vector<PosBlsMember> members;       //!< the signing committee
};

/** Encode a BLS committee certificate into a block proof solution:
 *      <leader_sig> <agg_sig(96)> <member_1(258)> ... <member_m(258)>
 *  each member being secp_pubkey(33) || vrf_proof(81) || bls_pubkey(48) || bls_pop(96).
 *  The certificate lives in the solution (excluded from the block hash), so the
 *  hash the committee signs does not depend on who signs. */
CScript BuildPosBlsSolution(const std::vector<unsigned char>& leader_sig,
                            const std::vector<unsigned char>& agg_sig,
                            const std::vector<PosBlsMember>& members);

/** Decode a BLS committee certificate solution, or nullopt if malformed (wrong
 *  field sizes, an invalid member key, or more members than the committee cap). */
std::optional<PosBlsCertificate> ParsePosBlsSolution(const CScript& solution);

// --- Bitfield BLS certificate (g_pos_public_committee; impl spec Option A ph.2) ---

/** The BLS signing seed for a staking key: a domain-separated hash of the key,
 *  so a staker needs no separate BLS key to manage. Its public key
 *  (BlsDerivePubKey) is what a staker registers (StakeRegistry::SetBls). */
std::vector<unsigned char> PosBlsSeedFromKey(const CKey& key);

/** The decoded bitfield BLS certificate. Under the public fixed-size committee
 *  the member SET is public (the ordered PosCommittee schedule prefix), so the
 *  certificate names its signers by a bitfield over that order instead of
 *  carrying each member's key and proof — collapsing a ~257-byte-per-member
 *  certificate to the leader signature, one aggregate, and ~one bit per seat. */
struct PosBlsBitfieldCert {
    std::vector<unsigned char> leader_sig;  //!< the leader's ECDSA signature over the block hash
    std::vector<unsigned char> agg_sig;     //!< 96-byte BLS aggregate of the signers' shares
    std::vector<unsigned char> bitfield;    //!< bit i set == committee[i] signed (LSB-first)
    //! From g_pos_hardening_height: the seats the signers hold together, carried so
    //! that a header alone tells how much of the committee certified it. Checked
    //! against the registry when the block connects. -1 when absent.
    int seats{-1};
};

/** Encode a bitfield BLS certificate into a block proof solution:
 *      <leader_sig> <agg_sig(96)> <bitfield(ceil(committee/8))>
 *  The signed block hash excludes the solution, so it is member-independent. */
CScript BuildPosBlsBitfieldSolution(const std::vector<unsigned char>& leader_sig,
                                    const std::vector<unsigned char>& agg_sig,
                                    const std::vector<unsigned char>& bitfield,
                                    int seats = -1);

/** Decode a bitfield BLS certificate solution, or nullopt if malformed. */
std::optional<PosBlsBitfieldCert> ParsePosBlsBitfieldSolution(const CScript& solution);

/** Verify a bitfield BLS certificate's aggregate signature and membership
 *  against the registry at `pindexPrev`'s stake state (the global registry must
 *  mirror that tip; true in ConnectBlock and for a gossiped cert whose parent
 *  is the active tip). Recomputes the ordered public committee from the seed,
 *  resolves each set bit to that member's REGISTERED BLS key, rejects bits
 *  beyond the committee (phantom signers), and checks the one aggregate against
 *  all signer keys (the batch verification: one pairing check, not one per
 *  member). Returns the number of signers, or -1 on any failure (reason set to
 *  a bad-posbls-* string). Does NOT check the leader signature (self-contained,
 *  done in CheckProof) or the quorum policy (the caller applies it, since the
 *  escaping-stall floor differs from the pin-a-height full-quorum rule). */
int PosVerifyBitfieldCertificate(const CBlockHeader& header, const CBlockIndex* pindexPrev,
                                 const StakeRegistry& registry, std::string& reason);

/** The round-bound counterpart of PosVerifyBitfieldCertificate, for a block at
 *  or above the round-certificate height: decodes the certificate, derives the
 *  committee and its quorum from the registry at `pindexPrev`'s stake state,
 *  and applies PosCheckRoundCertificate with the anchor-height half of valve
 *  eligibility (the caller checks the parent-chain time half for the escape
 *  form). Sets `form` when the certificate decodes. Returns the seat total, or
 *  -1 with `reason` set (bad-posround-malformed when it does not decode). */
enum class PosRoundCertForm : uint8_t;
struct PosRoundCommitteeRecord;
int PosVerifyRoundCertificate(const CBlockHeader& header, const CBlockIndex* pindexPrev,
                              const StakeRegistry& registry, std::string& reason, PosRoundCertForm* form = nullptr,
                              PosRoundCommitteeRecord* committee_out = nullptr);

/** Test bit i (LSB-first) of a signer bitfield. */
bool PosBitfieldTest(const std::vector<unsigned char>& bitfield, size_t i);
/** Set bit i (LSB-first) of a signer bitfield, growing it as needed. */
void PosBitfieldSet(std::vector<unsigned char>& bitfield, size_t i);
/** Count set bits in a signer bitfield. */
int PosBitfieldPopcount(const std::vector<unsigned char>& bitfield);

// --- Round-bound certificates (from the round-certificate height) ---
//
// A certificate is a quorum of PRECOMMITS OF ONE ROUND: a member prevotes a
// block in a numbered round, precommits it only on a quorum of prevotes of that
// round (a polka), and a block is certified by a quorum of one round's
// precommits. Message delay alone then cannot certify two blocks at one height
// and parent: that takes seats that sign twice in one round, or that leave a
// block they precommitted with no polka of that round or a later one to justify
// it (the lock, PosRoundLockAllows in pos_signing_record.h). Below the
// activation height the bitfield certificate over the bare block hash
// (PosBlsBitfieldCert) stays the rule, for ever: a block is judged by the rule
// of its own height (PosRoundCertsActiveAt).
//
// What each committee message signs is SHA256 of a tag and its fields, in this
// order, every integer little-endian at a fixed width and every hash in the
// node's internal byte order (uint256 as stored); `genesis` is the chain's
// genesis block hash, which binds every vote to one chain:
//   prevote    "SEQ/PREVOTE/1"   || genesis || height(u32) || parent || round(u32) || block
//   precommit  "SEQ/PRECOMMIT/1" || genesis || height(u32) || parent || round(u32) || block
//   nominate   "SEQ/NOMINATE/1"  || genesis || height(u32) || parent || round(u32) || block || vr(i32, -1 = none)
//   valve      "SEQ/VALVE/1"     || genesis || block
// A vote also carries its signer's member index (its place in the committee's
// member list, as in the certificate's bitfield); the index is not signed, and
// one key signs once for all the seats it holds. Each vote kind is signed under
// its own BLS domain as well (bls.h BlsDomain).
uint256 PosPrevoteDigest(const uint256& genesis, uint32_t height, const uint256& parent, uint32_t round, const uint256& block);
uint256 PosPrecommitDigest(const uint256& genesis, uint32_t height, const uint256& parent, uint32_t round, const uint256& block);
uint256 PosNominateDigest(const uint256& genesis, uint32_t height, const uint256& parent, uint32_t round,
                          const uint256& block, int32_t vr);
uint256 PosValveDigest(const uint256& genesis, const uint256& block);

uint256 PosFinalSigDigest(const uint256& genesis, uint32_t height, uint32_t epoch,
    const uint256& block);
uint256 PosQuorumCertHdrDigest(const uint256& genesis, uint32_t height, const uint256& parent,
    uint32_t round, const uint256& block, Span<const unsigned char> bits,
    Span<const unsigned char> sig);
uint256 PosRevoteCertHdrDigest(const uint256& genesis, uint32_t height, const uint256& scope,
    uint32_t gen, uint32_t round, const uint256& block,
    const uint256& root, Span<const unsigned char> bits, Span<const unsigned char> sig);
uint256 PosRevoteNominateDigest(const uint256& genesis, uint32_t height, const uint256& scope,
    uint32_t gen, uint32_t round, const uint256& block,
    int32_t vr, const uint256& root);
uint256 PosRevotePrevoteDigest(const uint256& genesis, uint32_t height, const uint256& scope,
    uint32_t gen, uint32_t round, const uint256& block,
    const uint256& root);
uint256 PosRevotePrecommitDigest(const uint256& genesis, uint32_t height, const uint256& scope,
    uint32_t gen, uint32_t round, const uint256& block,
    const uint256& root);
uint256 PosConflictProofRootVoid(const uint256& genesis, uint32_t height, const uint256& scope,
    uint32_t gen, const uint256& parent1, const uint256& block1,
    uint32_t round1);
uint256 PosConflictProofRootDual(const uint256& genesis, uint32_t height, const uint256& scope,
    uint32_t gen, const uint256& parent1, const uint256& block1,
    uint32_t round1, const uint256& parent2, const uint256& block2,
    uint32_t round2);

uint256 PosEvidenceRefHash(const CPubKey& staker, uint32_t height);

/** Expands a committee once for repeated constant-time leader draws. */
class PosSeatOwners {
    std::vector<size_t> owners;

public:
    explicit PosSeatOwners(const PosCommitteeSeats& committee);
    size_t Owner(uint64_t draw) const { return owners[draw % owners.size()]; }
};
size_t PosRevoteLeaderIndex(const uint256& genesis, uint32_t height, const uint256& scope_anchor,
                            uint32_t gen, uint32_t round, const PosSeatOwners& owners);

/** The round-certificate height, mirrored from Consensus::Params by
 *  chainparams.cpp (this module cannot see chainparams), and the genesis hash it
 *  was written for (null: bound to none). POS_ROUND_CERTS_NEVER: not scheduled. */
static constexpr int POS_ROUND_CERTS_NEVER = std::numeric_limits<int>::max();
extern int g_pos_round_certs_height;
extern uint256 g_pos_round_certs_genesis;

/** Whether a block at `height` of the chain whose genesis hash is `genesis` is
 *  certified by the round-bound forms (PosRoundCert) rather than the bitfield
 *  certificate. Never while the height is POS_ROUND_CERTS_NEVER. A height
 *  bound to another chain's genesis does not apply here, and the chain has the
 *  rule from its first block, as every fresh chain should. Otherwise from the
 *  height on; every height below keeps the bitfield certificate for good, so a
 *  reorganization that returns below it validates by the old rule. */
bool PosRoundCertsActiveAt(const uint256& genesis, int height);
/** Where the round-bound forms are the rule, for the producer, the round
 *  engine, its message handlers and its RPC: a public BLS committee with a cap
 *  above one seat, at a scheduled height. With a cap of one there is no
 *  committee: a block's challenge is the single signer's, its certificate the
 *  leader's signature at every height (CheckProof), so nothing is scheduled. */
bool PosRoundCertsApply(const uint256& genesis, int height);
/** Whether the test-only round signer (signposroundcert, which bypasses a
 *  member's lock) may run on the chain named `network`: never on test,
 *  sequentia or main. */
bool PosRoundTestSignerAllowed(const std::string& network);
/** Minimum outbound peer connections required for local RPC `peers_synced`
 *  reporting: 4 on mainnet, 2 on testnet, max(1, configured) on custom chains. */
size_t PosMinOutboundPeers(const std::string& network, size_t configured);

/** Round-bound certificate forms. Revotes require finality activation. */
enum class PosRoundCertForm : uint8_t {
    QUORUM, //!< Q seats' precommits of one round: certified for fork choice and finality
    REVOTE_QUORUM = 0x52,
    ESCAPE = 1, //!< escape signatures on a valve-eligible block: uncertified, as a below-quorum block
};

/** The escape form's marker: the one-byte push "V" where the quorum form has its round. */
static constexpr unsigned char POS_ESCAPE_CERT_MARKER = 0x56;

/** A decoded round-bound certificate, carried in the block's proof solution:
 *      quorum: <leader_sig> <round(4, uint32 LE)> <agg_sig(96)> <bitfield> <seat total>
 *      escape: <leader_sig> <0x56>                <agg_sig(96)> <bitfield> <seat total>
 *  Revotes replace the round with 0x52, round, generation and root.
 *  A block revote also carries a sixth push containing its cold citations. The bitfield is the
 *  bitfield certificate's (bit i: committee member i signed, LSB-first), and a
 *  member's bit counts every seat it holds. */
struct PosRoundCert {
    PosRoundCertForm form{PosRoundCertForm::QUORUM};
    std::vector<unsigned char> leader_sig; //!< the leader's ECDSA signature over the block hash
    uint32_t round{0};                     //!< the precommits' round (quorum form only)
    std::vector<unsigned char> agg_sig;    //!< 96-byte BLS aggregate of the signers' precommits or escape signatures
    std::vector<unsigned char> bitfield;
    int seats{0};                          //!< the seats the signers hold together
    uint32_t gen{0};
    uint256 root;
    std::vector<unsigned char> seqcp; //!< Push 6 including tag, absent from citations
};

/** The empty signer bitfield of a committee of `members`: exactly
 *  ceil(members / 8) zero bytes, the only length the certificate rule accepts.
 *  An encoder sets signer bits in it; PosBitfieldSet alone grows a bitfield only
 *  to its highest set bit, which is too short whenever no member of the last
 *  byte signs. */
std::vector<unsigned char> PosRoundBitfield(size_t members);

/** Encode a round-bound certificate for a committee of `members` into a block
 *  proof solution, its bitfield first brought to ceil(members / 8) bytes. */
CScript BuildPosRoundCertSolution(const PosRoundCert& cert, size_t members);

/** Encode a round-bound certificate exactly as given, bitfield and all (for
 *  tests of the grammar and of refused encodings). */
CScript EncodePosRoundCertSolution(const PosRoundCert& cert);

/** Decode a round-bound certificate solution, or nullopt unless it is exactly
 *  one of the two forms: five pushes, each minimal (CheckMinimalPush), the
 *  second a four-byte round or the one byte POS_ESCAPE_CERT_MARKER, a 96-byte
 *  aggregate, a non-empty bitfield within the committee cap, and a seat total
 *  from 1 to the committee cap as a minimal script number. */
std::optional<PosRoundCert> ParsePosRoundCertSolution(const CScript& solution, bool finality = false, bool citation = false);

/** The committee a round-bound certificate is checked against: each member's
 *  registered BLS key (empty when it has none) and its seats, in bitfield order. */
struct PosRoundCommittee {
    std::vector<std::vector<unsigned char>> bls;
    std::vector<int> seats;
};

/** What a round-bound certificate's signers must have signed, and what it must
 *  carry, as the caller derives it from the block and its parent. */
struct PosRoundCertContext {
    uint256 genesis;
    uint32_t height{0};
    uint256 parent;
    uint256 block;
    int quorum{0};            //!< Q of the parent's stake state, in seats
    bool valve_eligible{false}; //!< the block may escape a stall (the caller has checked both Bitcoin conditions)
};

/** The committee a parent's state leaves its children: what a certificate for
 *  a child of that parent is checked against when the parent is not the tip
 *  (validation.cpp PosRecordRoundCommittee). */
struct PosRoundCommitteeRecord {
    int height{0};
    uint256 parent;
    int quorum{0};
    std::vector<std::vector<unsigned char>> bls;
    std::vector<int> seats;
    std::vector<CPubKey> identities;
    std::map<CPubKey, uint64_t> leader_weights;
    bool has_leader_weights{false};
    uint256 election_config_fingerprint;
    bool has_election_config_fingerprint{false};

    uint64_t GetLeaderWeight(const CPubKey& pk) const
    {
        const auto it = leader_weights.find(pk);
        return it == leader_weights.end() ? 0 : it->second;
    }

    bool IsEligibleLeader(const CPubKey& pk) const;

    SERIALIZE_METHODS(PosRoundCommitteeRecord, obj) { READWRITE(obj.height, obj.parent, obj.quorum, obj.bls, obj.seats); }
};

/** The committee a parent's state leaves its children at a round-certificate
 *  height, recorded by the parent's hash the first time a child is checked
 *  against that state (connect, or the accept-time check of a tip child), and
 *  saved with the block index's flush in posroundcommittees.dat. Every
 *  certificate for a child of that parent, held or not, is judged by it when
 *  the parent is not the tip. An entry goes once its children's height is
 *  final here and the active chain's block at that height is not held with the
 *  escape form, and always 1,440 heights below the newest. About 13 KB an entry
 *  at 250 members: a few entries usually, about 19 MB at the 1,440 bound.
 *  Defined in validation.cpp. */
uint256 PosElectionConfigFingerprint();
void PosRecordRoundCommittee(const PosRoundCommitteeRecord& record);
std::optional<PosRoundCommitteeRecord> PosRoundCommitteeOf(const uint256& parent);
/** Prune (`escape_held_at(h)`: the active block at h is held with the escape
 *  form) and save, if anything changed. Called with the block index's flush;
 *  false when the file could not be written (the entries stay to be written
 *  again, and the flush fails with it). */
[[nodiscard]] bool PosRoundCommitteesFlush(int final_height, const std::function<bool(int)>& escape_held_at);
size_t PosRoundCommitteesCount();
void PosRoundCommitteesResetForTesting();
/** A quorum certificate offered for a block held with the escape form, checked
 *  against the committee that block was connected with. Returns the seat
 *  total, or -1 with `reason` set. Defined in validation.cpp. */
int PosVerifyAdoptedRoundCertificate(const CBlockHeader& header, const PosRoundCommitteeRecord& record, std::string& reason);

/** The certificate rule from the round-certificate height, for a decoded
 *  certificate against its committee. One encoding only: the leader signature
 *  is strict DER with a low S, and the bitfield is exactly ceil(members / 8)
 *  bytes. The bitfield names members (no bit
 *  beyond the committee, no member without a registered key, no BLS key named
 *  twice); the stated seat total equals the seats they hold. The quorum form:
 *  that total is at least the quorum, and the aggregate verifies over the
 *  precommit digest of the certificate's round and this block. The escape
 *  form: the block is valve-eligible, at least one seat signs, and the
 *  aggregate verifies over the valve digest. Returns the seat total, or -1
 *  with `reason` set to a bad-posround-* string. Defined in validation.cpp,
 *  beside PosVerifyBitfieldCertificate, so tools linking pos.o need no blst. */
int PosCheckRoundCertificate(const PosRoundCert& cert, const PosRoundCommittee& committee,
                             const PosRoundCertContext& ctx, std::string& reason);

// --- On-chain stake registration (locked staking outputs) ---

class CTxOut;
class CBlockUndo;
class CCoinsView;

/** Minimum CSV unbonding delay (in blocks) for an output to count as stake;
 *  also the default delay for BuildStakeScript. */
extern uint32_t g_pos_unbonding_period;
static const uint32_t DEFAULT_POS_UNBONDING_PERIOD = 10;

/** SEQUENTIA: minimum stake weight (in policy-asset atoms) a key must hold to
 *  be an eligible blocksigner — leader or committee member (whitepaper §3.3:
 *  0.01% of supply = 40,000 SEQ). Stake below this is ignored by election,
 *  sortition, and the eligible-total denominator. 0 disables the floor (the
 *  default; the Sequentia chain sets it via -posminstake). */
extern uint64_t g_pos_min_stake;

/** Height from which the escaping-stall parent-chain MTP evidence is part of
 *  the rules, mirrored from Consensus::Params::pos_escape_stall_mtp_height
 *  when the chain is selected. Lives in the common layer because
 *  chainparams.cpp assigns it and sequentia-cli / sequentia-tx link
 *  libbitcoin_common without libbitcoin_server.
 *
 *  0 = not gated (rule off), positive H = enforced from height H, matching
 *  pos_exprace_height. A chain launched with the rule in place uses 1. */
extern int g_pos_escape_stall_mtp_height;

/** True when that evidence is part of the rules at `height`. */
inline bool PosEscapeStallMtpHeightActive(int height)
{
    return g_pos_escape_stall_mtp_height > 0 && height >= g_pos_escape_stall_mtp_height;
}

/** Whether `weight` clears the eligibility floor: registered (>=1) and at least
 *  the configured minimum. The single chokepoint for stake eligibility. */
inline bool PosIsEligibleStake(uint64_t weight)
{
    return weight >= std::max<uint64_t>(g_pos_min_stake, 1);
}

inline bool PosRoundCommitteeRecord::IsEligibleLeader(const CPubKey& pk) const
{
    const uint64_t w = GetLeaderWeight(pk);
    return w > 0 && PosIsEligibleStake(w);
}

/** The canonical staking output script:
 *      <csv_blocks> OP_CHECKSEQUENCEVERIFY OP_DROP [<bls_pubkey(48)> OP_DROP
 *      <bls_pop(96)> OP_DROP] [<liquid_locktime> OP_CHECKLOCKTIMEVERIFY OP_DROP]
 *      <pubkey> OP_CHECKSIG
 *  A bare (unhashed) script so validators can recognize stake at output
 *  creation. Spending requires the staker's signature and csv_blocks of
 *  relative-height maturity (BIP112) — unbonding is the spend itself. When
 *  bls_pubkey/bls_pop are non-empty (impl spec Option A phase 2, runtime
 *  committee registration) they are pushed and OP_DROPed (spend semantics
 *  unchanged), so the BLS key rides in the UTXO and the registry's UTXO layer
 *  learns it as a pure function of the UTXO set (reorg-safe like the weight).
 *  The 48-byte BLS-pubkey push is unambiguous: a staking pubkey is 33 or 65
 *  bytes, never 48.
 *
 *  SEQUENTIA vesting: when liquid_locktime is non-zero the output additionally
 *  carries an ABSOLUTE timelock (BIP65), so it cannot be spent — and therefore
 *  cannot be sold or transferred — until that height/time. It still accrues
 *  stake weight the whole time, because weight is credited for a staking UTXO
 *  merely EXISTING (StakeFromTxOut); the coin is never moved or signed over to
 *  produce a block. That is what makes a "staking-only period" expressible: the
 *  tokens stake and earn fees while being unsellable. Non-transferability falls
 *  out of non-spendability, so no covenant is needed.
 *
 *  A relative (CSV) lock cannot serve this purpose: BIP68 locks are 16-bit, so
 *  the time-based encoding tops out at 65535*512s = 388 days. Absolute locks are
 *  32-bit and reach any calendar date. Prefer a time-based (unix-time)
 *  liquid_locktime over a height: block heights drift against a calendar over a
 *  multi-year vesting schedule. */
CScript BuildStakeScript(const CPubKey& pubkey, uint32_t csv_blocks,
                         const std::vector<unsigned char>& bls_pubkey = {},
                         const std::vector<unsigned char>& bls_pop = {},
                         int64_t liquid_locktime = 0);

/** The canonical DELEGATION-RECORD script:
 *      <"SEQDEL"> OP_DROP <signer_pubkey> OP_DROP <controller_pubkey> OP_CHECKSIG
 *
 *  A bare script, like the staking output, so validators recognize it at output
 *  creation and the delegation layer stays a pure function of the UTXO set.
 *  While this output is unspent, all of `controller`'s stake weight counts for
 *  `signer`, which is the key that must produce and sign blocks. The record is
 *  spendable by the CONTROLLER alone: only the owner of the stake may re-point
 *  or reclaim its block-signing rights.
 *
 *  Why the record lives in its own output rather than inside the staking script:
 *    - Rotation. Re-pointing to a new signer spends only this tiny output, never
 *      the stake. A staking output with a multi-year vesting lock cannot be spent
 *      at all, so a signer named inside it could never be changed -- a compromised
 *      operator key would be irrevocable for the whole lock.
 *    - Custody. The staking output's own pubkey never has to be online. Delegate
 *      to a hot signing key (your own, or a pool's) and keep the key that can
 *      actually move the coins offline. A signer can never spend the stake.
 *
 *  Rewards are unaffected by this file: the coinbase must pay the elected leader
 *  (the SIGNER), enforced in ConnectBlock -- unless that signer has committed a
 *  payout policy (BuildPayoutScript), which may redirect or share the reward. */
CScript BuildDelegationScript(const CPubKey& controller, const CPubKey& signer);


/** The canonical PAYOUT-RECORD script:
 *      <"SEQPAY"> OP_DROP <activation> OP_DROP <mode> OP_DROP <param> OP_DROP
 *      <signer_pubkey> OP_CHECKSIG
 *  param is the payout scriptPubKey (DIRECT) or the commission in basis points
 *  (LOTTERY). Bare, like the staking and delegation scripts, and spendable by
 *  the signer alone. Consensus requires activation >= creation_height +
 *  g_pos_payout_notice, and forbids two unspent records sharing one
 *  (signer, activation). The policy in force at height h is the record with the
 *  greatest activation <= h; older records linger harmlessly until spent. */
CScript BuildPayoutScript(const CPubKey& signer, const PosPayoutPolicy& policy);

/** Whether `policy` is the signer's payout policy in force at `height`, as the
 *  registry stands before that block. From pos_hardening_height that record may
 *  not be spent: removing it would end the policy with no notice. */
bool PosPayoutInForce(const StakeRegistry& registry, const CPubKey& signer,
                      const PosPayoutPolicy& policy, int64_t height);

/** SEQUENTIA split payouts: the POT, where a split pool's block rewards
 *  accumulate until a claim distributes them.
 *
 *      <"SEQPOT"> OP_DROP <signer_pubkey> OP_DROP OP_TRUE
 *
 *  Anyone-can-spend at the script layer ON PURPOSE: the consensus overlay
 *  (CheckPosPotClaim) is the entire spend condition, and it fully determines
 *  the outputs, so the only thing "anyone" can do with a pot is distribute it
 *  correctly and keep the bounded claimer's margin. A signature here would
 *  make claiming operator-permissioned, which is the opposite of the point:
 *  nobody's payout may depend on the operator staying interested. */
//! "direct", "lottery" or "split" -- the one string every RPC and UI prints.
const char* PosPayoutModeName(PosPayoutMode mode);

CScript BuildPotScript(const CPubKey& signer);
std::optional<CPubKey> ParsePotScript(const CScript& script);
/** The pot a txout carries: (signer, asset, value). Explicit outputs only --
 *  a blinded output carrying the pot script was never a pot (consensus only
 *  creates explicit ones) and is treated as the ordinary anyone-can-spend
 *  script it is. */
struct PotOut {
    CPubKey signer;
    CAsset asset;
    int64_t value{0};
};
std::optional<PotOut> PotFromTxOut(const CTxOut& out);

/** Blocks per split-payout epoch (Consensus::Params::pos_split_epoch, mirrored).
 *  A round holds the pots of one epoch and pays those who stood behind the pool
 *  when the epoch began. */
extern int g_pos_split_epoch;
static constexpr int DEFAULT_POS_SPLIT_EPOCH = 1440;
/** A round's buckets hold about this many delegators each. */
static constexpr size_t POS_ROUND_BUCKET_TARGET = 32;
/** At most this many buckets (the bitmap is 256 bytes). Beyond 65,536
 *  delegators a bucket holds more than the target. */
static constexpr int POS_ROUND_MAX_BUCKETS = 2048;

/** The round script:
 *      <"SEQRND"> OP_DROP <signer_pubkey> OP_DROP <round data> OP_DROP OP_TRUE
 *  Anyone-can-spend at the script layer, like the pot: the claim rules are the
 *  whole spend condition. */
CScript BuildRoundScript(const CPubKey& signer, const PosRound& round);
std::optional<std::pair<CPubKey, PosRound>> ParseRoundScript(const CScript& script);
struct RoundOut {
    CPubKey signer;
    CAsset asset;
    int64_t value{0};
    PosRound round;
};
/** The round a txout carries, explicit outputs only. Consensus recognises one
 *  only when it was created at or above pos_records_v2_height (PosSplitV2Coin). */
std::optional<RoundOut> RoundFromTxOut(const CTxOut& out);
/** Whether a pot or round output created at `coin_height` follows the second
 *  generation's rules. */
bool PosSplitV2Coin(uint32_t coin_height);
/** Buckets for a round of `participants` delegators. */
int PosRoundBucketCount(size_t participants);
/** The bucket `controller` falls in. */
int PosRoundBucket(const uint256& salt, const CPubKey& controller, int buckets);
/** A new round's salt: a hash of the pot outpoints it was made from, sorted.
 *  Unknown when the delegators' keys were fixed (before the epoch began), so
 *  nobody can arrange to share a bucket with a victim. */
uint256 PosRoundSalt(const std::vector<COutPoint>& sorted_pots);
/** What paying `bucket` of `round` owes each of its delegators, by the registry
 *  as it stands: floor(99% of the round's value at creation x weight / the
 *  round's weight), for shares of at least POS_SPLIT_MIN_PAYOUT. */
std::map<CPubKey, int64_t> PosRoundBucketOwed(const CPubKey& signer, const PosRound& round, int bucket);

/** The bucket a claim pays of `round` and what it owes (PosRoundBucketOwed). */
struct PosRoundPick {
    int bucket{-1};
    std::map<CPubKey, int64_t> owed;
    int64_t paid{0}; //!< the sum of `owed`
};
/** Which bucket of `round`, a round output holding `held`, a claim pays: the
 *  bucket of `target` when one is given, else the unpaid bucket owed the most,
 *  preferring one for which `relays(bucket, paid)` holds. Nullopt when there
 *  is none to pay.
 *
 *  A bucket that pays more than its round holds is never chosen, and
 *  `unpayable`, when given, says one was passed over: consensus refuses the
 *  claim that pays it (CheckPosPotClaimV2), and anyone can make a round
 *  output for a pool, stating any value, for a few atoms. Chosen, one such
 *  output would fail the whole claim, and every claim after it, of the
 *  pool's real rounds. */
std::optional<PosRoundPick> PosPickRoundBucket(const CPubKey& signer, const PosRound& round, int64_t held,
                                               const std::optional<CPubKey>& target,
                                               const std::function<bool(int, int64_t)>& relays,
                                               bool* unpayable = nullptr);

/** The smallest per-delegator payment a claim may make, in atoms. A consensus
 *  constant rather than the (node-configurable) relay dust: every validator
 *  must agree on which delegators a claim must pay. Shares below this roll
 *  into the fresh pot and accumulate for the next claim. */
static const int64_t POS_SPLIT_MIN_PAYOUT = 1000;
/** A claim may withhold (network fee + claimer's margin, net of any coins the
 *  claimer brought) at most 1/POS_SPLIT_WITHHOLD_RATIO of what it delivers to
 *  delegators. This one invariant replaces a claim interval, a keeper-cut
 *  constant and a minimum-pot constant: grief-claiming must deliver 99x its
 *  own damage, and claims happen exactly when a pot is worth claiming. */
static const int64_t POS_SPLIT_WITHHOLD_RATIO = 99;
/** Each pot input RESERVES 1/POS_SPLIT_RESERVE_DENOM of itself to fund its own
 *  distribution: delegator shares are computed over the other 99%. Without the
 *  reserve the shares would sum to the whole pot and the claim could never pay
 *  its own fee -- the withhold cap above and this reserve are two sides of the
 *  same 1%: the cap bounds what may be taken, the reserve is where it comes
 *  from, and whatever the fee does not use rolls back into the pot. */
static const int64_t POS_SPLIT_RESERVE_DENOM = 100;

/** The exact amounts a claim of `pot_inputs` (asset, value, creation height)
 *  must pay, per delegator per asset, plus what was swept per asset. Pure
 *  function of the registry (itself a pure function of the UTXO set), so the
 *  claim builder and every validator compute identical numbers. */
/** From g_pos_hardening_height, a pot created at or above it is shared among at
 *  most this many of the pool's delegators: the largest by lent weight (ties by
 *  key), in proportion among themselves. A claim pays every participant in one
 *  transaction, one output each (~264 weight units), so with no bound a pool of
 *  ~1,500 delegators had a pot no block could hold, and anyone could lock a pool
 *  that way with dust delegations; even below that, distributions crowded out
 *  ordinary transactions. 100 participants cost about a fifteenth of a block. */
static constexpr size_t POS_SPLIT_MAX_PARTICIPANTS = 100;

struct PosPotShares {
    std::map<CPubKey, std::map<CAsset, int64_t>> owed;
    std::map<CAsset, int64_t> swept;
};
PosPotShares PosComputePotShares(const CPubKey& signer,
                                 const std::vector<std::tuple<CAsset, int64_t, int>>& pot_inputs);

/** Validate a transaction against the pot-claim rules. `spent_coins` aligns
 *  with tx.vin (the coins being spent, with their creation heights). Returns
 *  true for any transaction that spends no pot output. */
class Coin;
bool CheckPosPotClaim(const CTransaction& tx, const std::vector<Coin>& spent_coins,
                      int spend_height, std::string& reason);

/** How a claim built by claimpoolrewards pays the network fee and the
 *  claimer's margin, both in one fee asset. A construction choice, not a
 *  consensus rule: the claim is checked by CheckPosPotClaim before it is sent.
 *  The two come from the outputs of rounds the claim continues (`rounds_room`
 *  between them, each round's room already bounded by the rules) and from the
 *  fee asset's pot output of value `pot` (0: none), of which the rules let the
 *  claim take `pot_room`; together at most `cap`, the withhold cap. So that
 *  every output relays, the pot output either keeps at least `pot_dust` or,
 *  when the claim may take all of it, goes; and the margin is 0 or at least
 *  `margin_dust`. The margin is as large as that allows. A margin that would
 *  fall below `margin_dust` is not taken: it stays in the pot output (or the
 *  rounds' outputs), unless the fee alone would leave the pot output below
 *  `pot_dust`; the claim then takes the whole pot output, and the atoms it
 *  holds beyond the fee go to the fee.
 *
 *  Every input is an amount in the fee asset, so nonnegative: a negative input
 *  gives nullopt. Amounts are expected within MoneyRange, but any value up to
 *  INT64_MAX is planned without overflow. nullopt also when no take covers
 *  `fee`. */
struct PosClaimTake {
    int64_t fee{0};         //!< the fee output: `fee`, plus what a pot output taken whole holds beyond it, too little for a margin
    int64_t margin{0};      //!< the claimer's output (0: none)
    int64_t from_pot{0};    //!< taken from the pot output (all of it: the output goes)
    int64_t from_rounds{0}; //!< taken from the continuing rounds' outputs
};
std::optional<PosClaimTake> PosPlanClaimTake(int64_t fee, int64_t cap, int64_t margin_dust, int64_t rounds_room,
                                             int64_t pot, int64_t pot_room, int64_t pot_dust);

/** The size of a claim built by claimpoolrewards, counted before it is built.
 *  A claim is one transaction that every node has to relay, so it stays within
 *  the standard weight (MAX_STANDARD_TX_WEIGHT); what does not fit waits for
 *  the next claim, which anyone may make. The claim rules share out exactly
 *  the pots and rounds a claim spends (a new round is made of the pots its
 *  claim sweeps), so a claim may take any of them. Construction choices, not
 *  consensus rules. A claim spends pots and rounds with an empty scriptSig and
 *  pays explicit outputs, so it carries no witness, and each part weighs
 *  WITNESS_SCALE_FACTOR times its serialized size. */
int64_t PosClaimInputWeight();
int64_t PosClaimOutputWeight(const CAsset& asset, const CScript& script);
/** What every claim carries besides its rounds: the header (input and output
 *  counts up to 65,535 take three bytes each), the fee output, and a margin
 *  output to an address of any type (at most a 34-byte script). */
int64_t PosClaimFixedWeight();
/** The most pots one claim sweeps: half of `max_weight`, which leaves the
 *  other half for the payments and the round, pot, margin and fee outputs. */
size_t PosClaimMaxPots(int64_t max_weight);
/** The order a claim takes a pool's pots in. Oldest first (by creation height,
 *  then outpoint) by default, so pots are claimed first in, first out; a claim
 *  always spends the pots it takes in that order. A claim the oldest pots
 *  cannot pay for (no share clears the minimum payout, or the fee is more than
 *  they may give up) takes the pots worth the most instead, by `worth`
 *  (descending), then oldest first: otherwise a pool whose oldest pots are
 *  dust would retry them forever, and the value behind them would never be
 *  claimed. */
void PosSortPotsOldestFirst(std::vector<std::pair<COutPoint, PosPotRef>>& pots);
void PosSortPotsByWorth(std::vector<std::pair<COutPoint, PosPotRef>>& pots,
                        const std::function<int64_t(const PosPotRef&)>& worth);
/** Keeps the oldest `max_pots` of `pots`, oldest first. */
void PosKeepOldestPots(std::vector<std::pair<COutPoint, PosPotRef>>& pots, size_t max_pots);
/** Keeps the `max_pots` of `pots` of the largest value (pots of one asset, as
 *  those of a new round are), then the oldest, oldest first. */
void PosKeepLargestPots(std::vector<std::pair<COutPoint, PosPotRef>>& pots, size_t max_pots);

/** The pots one first-generation claim sweeps. */
struct PosClaimPots {
    std::vector<std::pair<COutPoint, PosPotRef>> taken; //!< oldest first
    int64_t weight{0}; //!< the claim's weight as counted: at least what it weighs when built
};
/** Which of `pots` (of the pool `signer`) one first-generation claim sweeps:
 *  in the order given, every pot that keeps the claim's counted weight within
 *  `max_weight`, up to `max_pots` of them. The weight counted is
 *  PosClaimFixedWeight, the inputs, a pot output per asset swept, and a
 *  payment for every (controller, asset) whose share of the pots taken
 *  (PosComputePotShares, which adds up pot by pot) reaches
 *  POS_SPLIT_MIN_PAYOUT: a pot from below the hardening height can owe any
 *  number of delegators, so the payments, not the inputs, can fill a claim. A
 *  pot that does not fit is left out, and a later one may still fit, so one
 *  that owes more delegators than any claim can pay never stops the others. */
PosClaimPots PosSelectClaimPotsV1(const CPubKey& signer, const std::vector<std::pair<COutPoint, PosPotRef>>& pots,
                                  int64_t max_weight, size_t max_pots);

/** A round a claim may pay, as claimpoolrewards plans it: the bucket it pays
 *  is chosen, and so is whether the claim closes it. */
struct PosClaimRound {
    CAsset asset;
    int64_t paid{0};   //!< what its bucket delivers
    bool relays{true}; //!< it closes, or its round output holds at least its dust threshold
    size_t inputs{0};  //!< the round output it spends, or the pots a new round is made of
    //! Outputs it may share with the claim's other rounds, one per (asset,
    //! script) in the whole claim: a payment to each controller of its bucket,
    //! and its asset's pot output when it closes.
    std::vector<std::pair<CAsset, CScript>> shared;
    //! Outputs of its own: its round output when it continues.
    std::vector<std::pair<CAsset, CScript>> own;
};
struct PosClaimSelection {
    std::vector<size_t> taken;       //!< the rounds the claim pays (indexes, ascending)
    int64_t weight{0};               //!< the claim's weight as counted: at least what it weighs when built
    std::optional<CAsset> fee_asset; //!< none when no round taken is in an asset of `fee_assets`
    int64_t fee_room{-1};            //!< what the fee and margin may take in the fee asset
    std::map<CAsset, int64_t> delivered; //!< what the rounds taken deliver, per asset
    size_t held_back{0};             //!< rounds left out: they would continue below dust in the fee asset
    size_t left_out{0};              //!< rounds left out: no room for them in this claim
};
/** Which of `rounds` one claim pays. In order, every round that keeps the
 *  claim's counted weight (PosClaimFixedWeight, the inputs, each shared output
 *  once and every own output of the rounds taken) within `max_weight`, up to
 *  `max_rounds` of them; a round that does not fit is left out, and a later one
 *  may still fit. The fee is paid in the asset of `fee_assets` with the most
 *  room: 1/POS_SPLIT_WITHHOLD_RATIO of what the rounds deliver in it, and at
 *  most that share of each round's payment summed. Relay holds every output in
 *  that asset to its dust threshold, so a round in it that does not relay is
 *  held back, and the rounds are chosen again without it: the room it took
 *  goes to rounds that were left out for it. A round held back stays held back
 *  even if the fee asset changes.
 *
 *  A claim needs a fee asset. When the rounds taken in order have none (the
 *  rounds of `fee_assets` were left out for room that rounds in other assets
 *  took), the claim takes first the round of `fee_assets` with the most room
 *  that relays and fits on its own, and the others in order beside it. With
 *  `fee_first` it does so from the start: claimpoolrewards tries a claim again
 *  that way when its fee is more than the rounds taken in order may give up.
 *  Either way `taken` lists the rounds in their order in `rounds`.
 *
 *  Every pass but the last holds back a round or chooses that first round,
 *  which is chosen once, so the choice ends. */
PosClaimSelection PosSelectClaimRounds(const std::vector<PosClaimRound>& rounds, const std::set<CAsset>& fee_assets,
                                       int64_t max_weight, size_t max_rounds, bool fee_first = false);

/** The (signer, policy) a payout-record script names, or nullopt. */
std::optional<std::pair<CPubKey, PosPayoutPolicy>> ParsePayoutScript(const CScript& script);
std::optional<std::pair<CPubKey, PosPayoutPolicy>> PayoutFromTxOut(const CTxOut& out);

/** The scriptPubKey a block's coinbase MUST pay its fees to, given the elected
 *  leader, the block height, and the block's election seed. This is the single
 *  seam shared by the producer (which builds the coinbase) and ConnectBlock
 *  (which enforces it), so the two can never disagree.
 *
 *  LEADER  -> P2WPKH(leader): the default, and the pre-existing behaviour.
 *  DIRECT  -> the operator's committed script.
 *  LOTTERY -> P2WPKH of one participant, drawn deterministically from the seed,
 *             weighted by stake. The seed is SHA256(parent Bitcoin anchor hash ||
 *             height), supplied by Bitcoin's proof of work, so no operator can
 *             bias the draw. Over many blocks each delegator earns its exact
 *             proportional share with no per-delegator accounting -- at the cost
 *             of lumpy, infrequent payouts rather than a smoothed income. */
CScript PosRequiredCoinbaseScript(const CPubKey& leader, int64_t height, const uint256& seed);

/** The (controller, signer) a delegation-record script names, or nullopt if the
 *  script is not of the canonical form. */
std::optional<std::pair<CPubKey, CPubKey>> ParseDelegationScript(const CScript& script);

/** Whether `spent` (the coins a transaction spends) include one only `key` can
 *  spend: a P2PK, P2PKH or P2WPKH output of the key, its staking or unbonding
 *  output, or a delegation or payout record it controls. From
 *  pos_hardening_height a delegation record may only be created by a
 *  transaction that spends such a coin of its controller, and a payout record
 *  by one that spends such a coin of its signer. From pos_stake_auth_height the
 *  record also needs the key's own statement (PosRecordAuthHash). */
bool PosTxSpendsKey(const CPubKey& key, const std::vector<Coin>& spent);

/** The (controller, signer) a txout registers, or nullopt if it is not a
 *  delegation record. Value and asset are unconstrained: the record carries no
 *  weight of its own, it only re-points weight the staking outputs already hold. */
std::optional<std::pair<CPubKey, CPubKey>> DelegationFromTxOut(const CTxOut& out);

/** Whether `out` gives stake weight to an uncompressed (65-byte) key: a staking
 *  output of one, or a delegation to one as signer. Such a key can never prove a
 *  VRF output, so the weight could never produce and only diluted everyone
 *  else's slots (audit CC5). Refused from pos_hardening_height. */
bool PosOutputWeightsUncompressedKey(const CTxOut& out);

/** A parsed staking script. bls_pubkey/bls_pop are empty when the output carries
 *  no committee registration (the old form, or a leader-only staker).
 *  liquid_locktime is 0 when the output carries no absolute vesting lock. */
struct ParsedStake {
    CPubKey pubkey;
    uint32_t csv{0};
    std::vector<unsigned char> bls_pubkey;
    std::vector<unsigned char> bls_pop;
    int64_t liquid_locktime{0};
};

/** Parse a staking script (either form), or nullopt if not of the canonical
 *  template. */
std::optional<ParsedStake> ParseStakeScriptFull(const CScript& script);

/** Parse a staking script, returning (pubkey, raw BIP68 CSV value), or nullopt
 *  if the script is not of the canonical form. The CSV value may be height-based
 *  or time-based (SEQUENCE_LOCKTIME_TYPE_FLAG set). */
std::optional<std::pair<CPubKey, uint32_t>> ParseStakeScript(const CScript& script);

/** The BLS committee registration (pubkey, proof-of-possession) carried by a
 *  staking output, or nullopt if it carries none. The PoP is NOT verified here
 *  (no crypto in libbitcoin_common); ConnectBlock verifies it in the node
 *  library and rejects a block whose new staking output has an invalid PoP. */
std::optional<std::pair<std::vector<unsigned char>, std::vector<unsigned char>>>
ParseStakeBlsRegistration(const CScript& script);

/** A key's signed statement, as carried in an authorization output: the last
 *  block height it is valid in, and its BIP340 signature. */
struct PosAuthStatement {
    uint32_t expiry{0};
    std::vector<unsigned char> sig;
};
//! A transaction's statements of one kind, by the output each names.
using PosAuthMap = std::map<uint32_t, PosAuthStatement>;

//! Why a statement does or does not authorize an output at a height.
enum class PosAuthCheck { VALID, INVALID, EXPIRED };

/** The staking key's authorization of a BLS registration, carried beside the
 *  staking output in the same transaction (the staking script and its spend
 *  path do not change):
 *      OP_RETURN <"SEQBLS"> <stake_vout> <expiry_height> <BIP340 signature(64)>
 *  From Consensus::Params::pos_stake_auth_height every registering output needs
 *  exactly one, naming its index, in a block at or below its expiry height. */
CScript BuildStakeAuthScript(uint32_t stake_vout, uint32_t expiry, const std::vector<unsigned char>& sig);

/** The statement of a canonical authorization output with the output it names,
 *  or nullopt. */
std::optional<std::pair<uint32_t, PosAuthStatement>> ParseStakeAuthScript(const CScript& script);

/** What the staking key signs: a tagged hash of the chain's genesis hash, the
 *  SHA256 of the registering output's whole script, the outpoint of the
 *  transaction's first input and the expiry height. The script holds the
 *  staking key, the BLS key and its proof, the unbonding delay and any vesting
 *  lock, so the output it authorizes is exactly the one the key named, lock and
 *  delay included. The outpoint can be spent once, so an authorization serves
 *  one transaction; the expiry bounds when one that was never mined can first
 *  be mined, since its signer may not control that outpoint; the genesis hash
 *  keeps it on its own chain; the tag keeps it apart from every transaction
 *  signature. It is a statement about one output, separate from any signature
 *  on the transaction. */
uint256 PosStakeAuthHash(const uint256& genesis_hash, const CScript& stake_script, const COutPoint& first_input,
                         uint32_t expiry);

/** Sign PosStakeAuthHash with the staking key. */
bool PosSignStakeAuth(const CKey& key, const uint256& genesis_hash, const CScript& stake_script,
                      const COutPoint& first_input, uint32_t expiry, std::vector<unsigned char>& sig);

/** The authorization outputs of `tx` by the output each names, or nullopt if
 *  two name the same output. */
std::optional<PosAuthMap> PosStakeAuths(const CTransaction& tx);

/** Whether the registering output `stake_vout` of `tx` is authorized by its
 *  staking key in a block at `height`. A coinbase never is: it has no outpoint
 *  to bind to. EXPIRED is reported only for a statement whose signature holds. */
PosAuthCheck PosVerifyStakeAuth(const CTransaction& tx, const PosAuthMap& auths, uint32_t stake_vout,
                                const ParsedStake& stake, const uint256& genesis_hash, int height);

/** The authorizing key's statement for a delegation or payout record, carried
 *  beside the record in the same transaction:
 *      OP_RETURN <"SEQREC"> <record_vout> <expiry_height> <BIP340 signature(64)>
 *  From Consensus::Params::pos_stake_auth_height every record a transaction
 *  creates needs exactly one, by the record's controller (delegation) or signer
 *  (payout), in a block at or below its expiry height, and must be an explicit
 *  output, so that its key can always spend it. */
CScript BuildRecordAuthScript(uint32_t record_vout, uint32_t expiry, const std::vector<unsigned char>& sig);

/** The statement of a canonical record authorization with the output it names,
 *  or nullopt. */
std::optional<std::pair<uint32_t, PosAuthStatement>> ParseRecordAuthScript(const CScript& script);

/** What the record's key signs: a tagged hash of the chain's genesis hash, the
 *  SHA256 of the record's whole script (so everything the record says), the
 *  outpoint of the transaction's first input, which can be spent once, and the
 *  expiry height. It is a statement about one record, separate from any
 *  signature on the transaction. */
uint256 PosRecordAuthHash(const uint256& genesis_hash, const CScript& record, const COutPoint& first_input,
                          uint32_t expiry);

/** Sign PosRecordAuthHash with the record's key. */
bool PosSignRecordAuth(const CKey& key, const uint256& genesis_hash, const CScript& record,
                       const COutPoint& first_input, uint32_t expiry, std::vector<unsigned char>& sig);

/** The record authorizations of `tx` by the output each names, or nullopt if
 *  two name the same output. */
std::optional<PosAuthMap> PosRecordAuths(const CTransaction& tx);

/** Whether output `record_vout` of `tx` carries `key`'s statement for a block at
 *  `height`. A coinbase never does: it has no outpoint to bind to. EXPIRED is
 *  reported only for a statement whose signature holds. */
PosAuthCheck PosVerifyRecordAuth(const CTransaction& tx, const PosAuthMap& auths, uint32_t record_vout,
                                 const CPubKey& key, const uint256& genesis_hash, int height);

/** Carry the stake statements of `old_tx` into its unsigned replacement `mtx`,
 *  for a block at `next_height`. Takes no key, so it never signs: every
 *  statement keeps its signature and expiry, and only the output index, which is
 *  outside the signed message, follows its output. It needs the statement to
 *  verify and be unexpired, the same first input (moved back to the front if the
 *  rebuild shuffled it), and the same output, with outputs that are equal told
 *  apart by their order. Returns why it cannot, leaving `mtx` as it was. */
std::optional<std::string> PosCarryAuthStatements(const CTransaction& old_tx, CMutableTransaction& mtx,
                                                  const uint256& genesis_hash, int next_height);

/** Whether `tx` creates a registration or record whose own statement has expired
 *  by `height`, so it cannot be mined unless the chain reorganizes back below the
 *  statement's expiry height. A statement naming anything else is an inert data
 *  output and does not count. */
bool PosTxAuthExpired(const CTransaction& tx, int height, const Consensus::Params& params);

/** The wall-clock lock duration (seconds) a staking CSV value enforces:
 *  time-based CSV in 512-second units, height-based CSV times the slot
 *  interval, so both encodings compare on one axis. nullopt if `csv` is not a
 *  valid relative lock (disable flag or stray bits). */
std::optional<int64_t> PosStakeLockSeconds(uint32_t csv);

/** The minimum unbonding lock the chain requires, in seconds
 *  (g_pos_unbonding_period blocks x slot interval). */
int64_t PosRequiredUnbondingSeconds();

/** If the output is a qualifying staking output — canonical script, explicit
 *  policy-asset amount, and an unbonding lock of at least
 *  PosRequiredUnbondingSeconds() — return its staker key and weight (atoms). */
std::optional<std::pair<CPubKey, uint64_t>> StakeFromTxOut(const CTxOut& out);

// --- SEQUENTIA two-step unbonding (Consensus::Params::pos_unbond_height) ---

/** The unbonding output a staker's coins pass through on their way out:
 *      <"SEQUNBOND"> OP_DROP <pubkey> OP_CHECKSIG
 *  It carries no stake weight (it is not a staking script), and consensus lets
 *  it be spent only pos_unbond_anchor_depth parent-chain blocks after the
 *  anchor of the block that created it. */
CScript BuildUnbondScript(const CPubKey& pubkey);
/** The staker key of an unbonding output, or nullopt if `script` is not one. */
std::optional<CPubKey> ParseUnbondScript(const CScript& script);

/** Most that the policy-asset value leaving a set of staking inputs may fall
 *  short of the stake and unbonding outputs that receive it, in parts per
 *  thousand of that value: the network fee of the unbonding transaction may
 *  come out of the stake, up to 1% of it. A larger fee is always possible by
 *  adding other inputs; the bound only stops a staker from routing its stake
 *  out through a fee paid to a producer it controls, which would bypass the
 *  unbonding wait for everything but a sliver. */
static const CAmount POS_UNBOND_MAX_FEE_PERMILLE = 10;

class CCoinsViewCache;
/** Consensus check of the two-step unbonding rules for one transaction.
 *  `spend_anchor` is the anchor height of the block the spend lands in, and
 *  `anchor_at(h)` the anchor height of the block at height h on the same chain
 *  (-1 if unknown, which fails the check). On a chain without anchoring both
 *  are plain block heights. Returns false with a reject reason on violation. */
bool CheckPosUnbondingTx(const CTransaction& tx, const CCoinsViewCache& inputs,
                         int spend_anchor, const std::function<int(int)>& anchor_at,
                         int anchor_depth, std::string& reason);

/** Mirror a connected block into the UTXO stake layer: outputs that create
 *  staking UTXOs add weight; inputs that spend them (from the block's undo
 *  data) subtract it. Must be called exactly once per tip connect. */
void PosApplyBlockStake(const CBlock& block, const CBlockUndo& undo, int height);

/** Exact inverse of PosApplyBlockStake, for tip disconnects (reorgs). */
void PosRevertBlockStake(const CBlock& block, const CBlockUndo& undo, int height);

/** Rebuild the UTXO stake layer by scanning the (flushed) UTXO set. */
bool RebuildUtxoStake(CCoinsView& view);

/** Register the genesis block's staking output(s) before any chainstate
 *  activation, so PoS blocks re-validated during a reload/reindex are checked
 *  against a registry that already contains the genesis staker. */
void SeedGenesisStake(const CBlock& genesis);

// --- Operator-configured static checkpoints (-poscheckpoint=height:hash) ---
//
// A long-range-attack backstop supplied by the operator up front, so it protects
// a *fresh* sync before any block is downloaded: a block presented at a
// configured height must carry the configured hash, else it (and any branch
// built on it) is rejected in ContextualCheckBlockHeader. Reject-only — they
// never make a node seek or download a particular branch. These live in the
// common layer (here) rather than the node-layer anchor module because
// chainparams.cpp configures them and must link them into libbitcoin_common
// (and tools such as sequentia-tx), which does not link the node module.

/** Drop all configured checkpoints (chain-parameter (re)load). */
void ClearConfiguredPosCheckpoints();

/** Register a configured checkpoint. Fails on a negative height or a height
 *  already configured with a different hash. */
bool AddConfiguredPosCheckpoint(int height, const uint256& hash, std::string& error);

/** An ECDSA signature in the one encoding CKey::Sign produces: strict DER, at
 *  most 72 bytes, with a low S. CPubKey::Verify parses DER laxly, so a signature
 *  it accepts can be re-encoded by anyone (padding R or S, a longer length, the
 *  high S) into other bytes that verify too. Where the signature's bytes count
 *  (a block's weight) or its form is a rule, only this one encoding is taken. */
bool IsStrictLowSEcdsaSignature(const std::vector<unsigned char>& sig);

/** All configured checkpoints, keyed by Sequentia height. */
std::map<int, uint256> GetConfiguredPosCheckpoints();

#endif // BITCOIN_POS_H
