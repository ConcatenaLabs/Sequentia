// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pos.h>
#include <chainparamsbase.h>

#include <arith_uint256.h>
#include <chain.h>
#include <coins.h>
#include <logging.h>
#include <policy/policy.h>
#include <primitives/block.h>
#include <script/interpreter.h>
#include <script/standard.h>
#include <undo.h>
#include <vrf.h>
#include <bls.h>
#include <consensus/params.h>
#include <consensus/validation.h>
#include <crypto/common.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <key.h>
#include <random.h>
#include <util/overflow.h>
#include <util/strencodings.h>

#include <algorithm>
#include <atomic>
#include <cstring>
#include <limits>

// g_con_pos is defined in primitives/block.cpp (the consensus library) so the
// standalone libelementsconsensus resolves CProof's serialization; it is
// declared extern in pos.h.
uint32_t g_pos_unbonding_period = DEFAULT_POS_UNBONDING_PERIOD;
int64_t g_pos_slot_interval = DEFAULT_POS_SLOT_INTERVAL;
int g_pos_committee_size = DEFAULT_POS_COMMITTEE_SIZE;
bool g_pos_vrf = false;
bool g_pos_agg_committee = false;
bool g_pos_bls = false;
bool g_pos_public_committee = false;
uint64_t g_pos_min_stake = 0;
int g_split_payout_height = 0;
int g_pos_escape_stall_mtp_height = 0;
// SEQUENTIA: the coinbase maturity in force, mirrored out of
// Consensus::Params by chainparams.cpp. It lives HERE, in the common
// layer, for the same reason as the line above: chainparams.cpp assigns
// it and sequentia-tx / sequentia-util link libbitcoin_common WITHOUT
// libbitcoin_node, where consensus/tx_verify.cpp (the reader) is built.
int g_coinbase_maturity = 0;
int g_coinbase_maturity_height = 0;

bool StakeRegistry::AddFromSpec(const std::string& spec, std::string& error)
{
    // <pubkeyhex>:<weight>  or, with a BLS committee registration (impl spec
    // Option A phase 2),  <pubkeyhex>:<weight>:<blspubkeyhex>:<pophex>.
    std::vector<std::string> f;
    size_t start = 0;
    for (;;) {
        size_t colon = spec.find(':', start);
        if (colon == std::string::npos) { f.push_back(spec.substr(start)); break; }
        f.push_back(spec.substr(start, colon - start));
        start = colon + 1;
    }
    if (f.size() != 2 && f.size() != 4) {
        error = strprintf("staker spec '%s' must be <pubkeyhex>:<weight> or <pubkeyhex>:<weight>:<blspubkeyhex>:<pophex>", spec);
        return false;
    }
    const std::string& pubkey_hex = f[0];
    const std::string& weight_str = f[1];
    if (!IsHex(pubkey_hex)) {
        error = strprintf("staker pubkey '%s' is not valid hex", pubkey_hex);
        return false;
    }
    std::vector<unsigned char> pubkey_bytes = ParseHex(pubkey_hex);
    CPubKey pubkey(pubkey_bytes);
    // Note: use the context-free IsValid() (structural: header byte + length),
    // not IsFullyValid(), because the stake registry is loaded while parsing
    // chain parameters, before the secp256k1 verification context is started.
    // Full on-curve validity is exercised later during election/signature
    // verification, after ECC_Start().
    if (!pubkey.IsValid()) {
        error = strprintf("staker pubkey '%s' is not a structurally valid public key", pubkey_hex);
        return false;
    }
    int64_t weight = 0;
    if (!ParseInt64(weight_str, &weight) || weight <= 0) {
        error = strprintf("staker weight '%s' must be a positive integer", weight_str);
        return false;
    }
    if (f.size() == 4) {
        // Optional BLS committee registration. The proof-of-possession is
        // verified once, here at registration; blst is independent of the
        // secp256k1 context, so this is safe before ECC_Start().
        if (!IsHex(f[2]) || !IsHex(f[3])) {
            error = strprintf("staker BLS registration for '%s' is not valid hex", pubkey_hex);
            return false;
        }
        std::vector<unsigned char> bls_pubkey = ParseHex(f[2]);
        std::vector<unsigned char> bls_pop = ParseHex(f[3]);
        if (bls_pubkey.size() != BLS_PK_SIZE || bls_pop.size() != BLS_SIG_SIZE) {
            error = strprintf("staker BLS key/pop for '%s' have wrong sizes (want %d/%d bytes)", pubkey_hex, BLS_PK_SIZE, BLS_SIG_SIZE);
            return false;
        }
        // Structural check only: the cryptographic proof-of-possession is NOT
        // verified here. This runs in every tool that parses -staker (including
        // ones that do not link blst), and the config/genesis staker set is
        // trusted; a bad key is also self-punishing (its shares never verify and
        // the block's aggregate is rejected at connect). Runtime UTXO-layer
        // registration (future work) verifies the PoP on-chain, where blst is
        // linked. The registered key MUST be BlsDerivePubKey(PosBlsSeedFromKey).
        SetBls(pubkey, bls_pubkey);
    }
    SetStake(pubkey, (uint64_t)weight);
    return true;
}

uint256 StakeRegistry::ConfigFingerprint() const
{
    LOCK(m_mutex);
    CHashWriter hw(SER_GETHASH, 0);
    hw << m_config << m_bls;
    return hw.GetHash();
}

const StakeRegistry::BlsClaims& StakeRegistry::BlsOwnersLocked() const
{
    if (!m_bls_owners) {
        BlsClaims owners;
        // The maps visit stakers in public key order, so equal heights keep
        // the smallest identity. Rotated but unspent outputs still reserve keys.
        for (const auto& [pk, key] : m_bls) owners.try_emplace(key, -1, pk);
        for (const auto& [pk, history] : m_bls_utxo) {
            for (const auto& [height, entry] : history) {
                if (!entry.second) continue;
                auto it = owners.try_emplace(entry.first, height, pk).first;
                if (height < it->second.first) it->second = {height, pk};
            }
        }
        m_bls_owners = std::move(owners);
    }
    return *m_bls_owners;
}

const StakeRegistry::BlsKey* StakeRegistry::BlsLocked(const CPubKey& pk, bool canonical) const
{
    const BlsKey* key = nullptr;
    if (auto cfg = m_bls.find(pk); cfg != m_bls.end()) {
        key = &cfg->second;
    } else if (auto it = m_bls_utxo.find(pk); it != m_bls_utxo.end()) {
        for (auto h = it->second.rbegin(); h != it->second.rend(); ++h) {
            if (!h->second.second) continue;
            key = &h->second.first;
            break;
        }
    }
    if (!key || key->empty()) return nullptr;
    return !canonical || BlsOwnersLocked().at(*key).second == pk ? key : nullptr;
}

void StakeRegistry::CaptureRawElectionInputs(RawElectionInputs& out, bool canonical) const
{
    LOCK(m_mutex);
    out.election_version = m_election_version;
    out.config_version = m_config_version.load(std::memory_order_relaxed);
    out.weights = CachedWeightsLocked();
    out.bls_keys.clear();
    for (const auto& [pk, w] : out.weights) {
        (void)w;
        if (const auto* key = BlsLocked(pk, canonical)) out.bls_keys.emplace(pk, *key);
    }
    out.has_local_overrides = !m_config.empty() || !m_bls.empty();
}

uint256 ComputePosSeed(const uint256& parent_anchor_hash, uint32_t height)
{
    CSHA256 sha;
    sha.Write(parent_anchor_hash.begin(), parent_anchor_hash.size());
    unsigned char height_le[4];
    height_le[0] = (unsigned char)(height & 0xff);
    height_le[1] = (unsigned char)((height >> 8) & 0xff);
    height_le[2] = (unsigned char)((height >> 16) & 0xff);
    height_le[3] = (unsigned char)((height >> 24) & 0xff);
    sha.Write(height_le, 4);
    uint256 out;
    sha.Finalize(out.begin());
    return out;
}

namespace {
//! The weighted ticket of a staker: H(seed || pubkey) interpreted as a 256-bit
//! integer, divided by the staker's stake weight. Lower is better, so more
//! stake (larger divisor) statistically yields a lower ticket and thus a
//! better (lower) rank.
arith_uint256 WeightedTicket(const uint256& seed, const CPubKey& pubkey, uint64_t weight)
{
    CHashWriter ss(SER_GETHASH, 0);
    ss.write(MakeByteSpan(seed));
    ss.write(MakeByteSpan(pubkey));
    uint256 ticket = ss.GetSHA256();
    arith_uint256 value = UintToArith256(ticket);
    if (weight == 0) {
        return value; // unreachable for registered stakers (weight > 0)
    }
    value /= arith_uint256(weight);
    return value;
}
} // namespace

std::vector<CPubKey> PosSchedule(const StakeRegistry& registry, const uint256& seed)
{
    std::vector<std::pair<arith_uint256, CPubKey>> ranked;
    ranked.reserve(registry.Size());
    for (const auto& entry : registry.Weights()) {
        if (!PosIsEligibleStake(entry.second)) continue; // below the min-stake floor
        ranked.emplace_back(WeightedTicket(seed, entry.first, entry.second), entry.first);
    }
    std::sort(ranked.begin(), ranked.end(), [](const auto& a, const auto& b) {
        if (a.first != b.first) return a.first < b.first;
        return a.second < b.second; // deterministic tie-break by pubkey
    });
    std::vector<CPubKey> schedule;
    schedule.reserve(ranked.size());
    for (const auto& r : ranked) schedule.push_back(r.second);
    return schedule;
}

std::optional<size_t> PosRank(const StakeRegistry& registry, const uint256& seed, const CPubKey& pubkey)
{
    if (!PosIsEligibleStake(registry.GetWeight(pubkey))) return std::nullopt;
    std::vector<CPubKey> schedule = PosSchedule(registry, seed);
    for (size_t i = 0; i < schedule.size(); ++i) {
        if (schedule[i] == pubkey) return i;
    }
    return std::nullopt;
}

std::vector<CPubKey> PosCommittee(const StakeRegistry& registry, const uint256& seed)
{
    std::vector<CPubKey> schedule = PosSchedule(registry, seed);
    size_t m = std::min<size_t>(schedule.size(), (size_t)std::max(g_pos_committee_size, 0));
    schedule.resize(m);
    return schedule;
}

int PosQuorum(size_t committee_size)
{
    if (committee_size == 0) return 0;
    return (int)(committee_size / 2) + 1;
}

std::vector<CPubKey> PosPublicCommittee(const StakeRegistry& registry, const uint256& seed, bool canonical)
{
    // The public committee is the schedule prefix, but under the bitfield
    // certificate a member must have a registered BLS key (validators name
    // signers by a bitfield and look their keys up), so ineligible-by-missing-
    // key stakers are skipped in schedule order before the cap is applied. The
    // leader role has no such requirement (it signs with ECDSA).
    std::vector<CPubKey> schedule = PosSchedule(registry, seed);
    std::vector<CPubKey> committee;
    const size_t cap = (size_t)std::max(g_pos_committee_size, 0);
    for (const CPubKey& s : schedule) {
        if (!registry.HasBls(s, canonical)) continue;
        committee.push_back(s);
        if (committee.size() >= cap) break;
    }
    return committee;
}

bool PosSeatsActiveAt(int height)
{
    return g_pos_hardening_height > 0 && height >= g_pos_hardening_height;
}

namespace {
//! Results derived from the registry, kept for the election state they were
//! computed from (StakeRegistry::ElectionVersion, unique across instances) and
//! for the globals they read. The committee for a height is asked for many
//! times while the tip stays put: by the producer on every poll, by each
//! certificate and block check, by RPCs. Computing it is O(n log n) in the
//! stakers (12 ms at 10,000), so it is computed once per state.
struct CommitteeCacheKey {
    uint64_t version;
    uint256 seed;
    bool seats_active;
    bool canonical;
    int committee_size;
    uint64_t min_stake;
    bool operator==(const CommitteeCacheKey& o) const
    {
        return version == o.version && seed == o.seed && seats_active == o.seats_active && canonical == o.canonical &&
               committee_size == o.committee_size && min_stake == o.min_stake;
    }
};
Mutex g_committee_cache_mutex;
//! A few entries: the heights and seeds in play at once (the tip's child, a
//! sibling's certificate) are few, and the version changes every block.
std::vector<std::pair<CommitteeCacheKey, PosCommitteeSeats>> g_committee_cache GUARDED_BY(g_committee_cache_mutex);
constexpr size_t COMMITTEE_CACHE_ENTRIES = 8;
struct SizeCacheKey {
    uint64_t version;
    bool canonical;
    int committee_size;
    uint64_t min_stake;
};
std::optional<std::pair<SizeCacheKey, int>> g_committee_size_cache GUARDED_BY(g_committee_cache_mutex);
} // namespace

PosCommitteeSeats PosPublicCommitteeSeats(const StakeRegistry& registry, const uint256& seed, int height)
{
    // The version is read before computing and again after: a result is kept
    // only when the registry did not change in between, so it never stands for
    // a mix of two states.
    const CommitteeCacheKey key{registry.ElectionVersion(), seed, PosSeatsActiveAt(height), PosFinalityActiveAt(height),
                                g_pos_committee_size, g_pos_min_stake};
    {
        LOCK(g_committee_cache_mutex);
        for (const auto& [k, v] : g_committee_cache) {
            if (k == key) return v;
        }
    }
    PosCommitteeSeats out = PosPublicCommitteeSeatsUncached(registry, seed, height);
    if (registry.ElectionVersion() != key.version) return out; // changed meanwhile: do not keep
    LOCK(g_committee_cache_mutex);
    if (g_committee_cache.size() >= COMMITTEE_CACHE_ENTRIES) g_committee_cache.erase(g_committee_cache.begin());
    g_committee_cache.emplace_back(key, out);
    return out;
}

PosCommitteeSeats PosComputePublicCommitteeSeatsFromInputs(
    const std::map<CPubKey, uint64_t>& weights,
    const std::map<CPubKey, std::vector<unsigned char>>& bls_keys,
    const uint256& seed,
    int height)
{
    PosCommitteeSeats out;
    if (!PosSeatsActiveAt(height)) {
        std::vector<std::pair<arith_uint256, CPubKey>> ranked;
        ranked.reserve(weights.size());
        for (const auto& entry : weights) {
            if (!PosIsEligibleStake(entry.second)) continue;
            ranked.emplace_back(WeightedTicket(seed, entry.first, entry.second), entry.first);
        }
        std::sort(ranked.begin(), ranked.end(), [](const auto& a, const auto& b) {
            if (a.first != b.first) return a.first < b.first;
            return a.second < b.second;
        });
        const size_t cap = (size_t)std::max(g_pos_committee_size, 0);
        for (const auto& r : ranked) {
            if (!bls_keys.count(r.second)) continue;
            out.members.push_back(r.second);
            if (out.members.size() >= cap) break;
        }
        out.seats.assign(out.members.size(), 1);
        out.total = (int)out.members.size();
        return out;
    }
    const uint64_t K = (uint64_t)std::max(g_pos_committee_size, 0);
    std::vector<std::pair<uint256, std::pair<CPubKey, uint64_t>>> pool;
    uint64_t W = 0;
    for (const auto& [pk, w] : weights) {
        if (!PosIsEligibleStake(w) || !bls_keys.count(pk)) continue;
        CHashWriter ss(SER_GETHASH, 0);
        ss << std::string("SEQSEAT") << seed << pk;
        pool.push_back({ss.GetHash(), {pk, w}});
        W += w;
    }
    if (K == 0 || pool.empty() || W == 0) return out;
    const uint64_t seats_total = std::min<uint64_t>(K, pool.size());
    std::sort(pool.begin(), pool.end(), [](const auto& a, const auto& b) {
        if (a.first != b.first) return a.first < b.first;
        return a.second.first < b.second.first;
    });
    std::vector<uint64_t> whole(pool.size()), rem(pool.size());
    uint64_t assigned = 0;
    for (size_t i = 0; i < pool.size(); ++i) {
        const unsigned __int128 n = (unsigned __int128)seats_total * pool[i].second.second;
        whole[i] = (uint64_t)(n / W);
        rem[i] = (uint64_t)(n % W);
        assigned += whole[i];
    }
    const uint64_t left = seats_total - assigned;
    CHashWriter us(SER_GETHASH, 0);
    us << std::string("SEQSEATOFFSET") << seed;
    const uint256 offset_hash = us.GetHash();
    unsigned __int128 wide = 0;
    for (int b = 0; b < 16; ++b) wide = (wide << 8) | offset_hash.begin()[b];
    const uint64_t u = (uint64_t)(wide % W);
    unsigned __int128 cum = 0;
    uint64_t drawn = 0;
    for (size_t i = 0; i < pool.size(); ++i) {
        const unsigned __int128 lo = cum, hi = cum + rem[i];
        cum = hi;
        int seats = (int)whole[i];
        if (drawn < left) {
            const unsigned __int128 t = (unsigned __int128)u + (unsigned __int128)drawn * W;
            if (t >= lo && t < hi) {
                ++seats;
                ++drawn;
            }
        }
        if (seats > 0) {
            out.members.push_back(pool[i].second.first);
            out.seats.push_back(seats);
            out.total += seats;
        }
    }
    return out;
}

int PosComputeSlotQuorumFromInputs(
    const std::map<CPubKey, uint64_t>& weights,
    const std::map<CPubKey, std::vector<unsigned char>>& bls_keys,
    int height)
{
    (void)height;
    if (g_pos_public_committee) {
        size_t pool = 0;
        for (const auto& entry : weights) {
            if (PosIsEligibleStake(entry.second) && bls_keys.count(entry.first)) {
                ++pool;
            }
        }
        const int actual = (int)std::min<size_t>(pool, (size_t)std::max(g_pos_committee_size, 0));
        return PosPublicQuorum(actual);
    }
    return PosQuorum((size_t)std::max(g_pos_committee_size, 1));
}

PosCommitteeSeats PosPublicCommitteeSeatsUncached(const StakeRegistry& registry, const uint256& seed, int height)
{
    PosCommitteeSeats out;
    if (!PosSeatsActiveAt(height)) {
        out.members = PosPublicCommittee(registry, seed, PosFinalityActiveAt(height));
        out.seats.assign(out.members.size(), 1);
        out.total = (int)out.members.size();
        return out;
    }
    const uint64_t K = (uint64_t)std::max(g_pos_committee_size, 0);
    // Eligible, BLS-registered stakers, in ticket order for this seed.
    std::vector<std::pair<uint256, std::pair<CPubKey, uint64_t>>> pool;
    uint64_t W = 0;
    for (const auto& [pk, w] : registry.Weights()) {
        if (!PosIsEligibleStake(w) || !registry.HasBls(pk, PosFinalityActiveAt(height))) continue;
        CHashWriter ss(SER_GETHASH, 0);
        ss << std::string("SEQSEAT") << seed << pk;
        pool.push_back({ss.GetHash(), {pk, w}});
        W += w;
    }
    if (K == 0 || pool.empty() || W == 0) return out;
    // As many seats as eligible stakers when they are fewer than the cap, as
    // the member count was before: equal stakes then give everyone one seat
    // and the quorum is unchanged.
    const uint64_t seats_total = std::min<uint64_t>(K, pool.size());
    std::sort(pool.begin(), pool.end(), [](const auto& a, const auto& b) {
        if (a.first != b.first) return a.first < b.first;
        return a.second.first < b.second.first;
    });
    // Quota K*w/W as whole seats plus a remainder in units of 1/W seat; the
    // remainders sum to exactly (K - whole seats) * W.
    std::vector<uint64_t> whole(pool.size()), rem(pool.size());
    uint64_t assigned = 0;
    for (size_t i = 0; i < pool.size(); ++i) {
        const unsigned __int128 n = (unsigned __int128)seats_total * pool[i].second.second;
        whole[i] = (uint64_t)(n / W);
        rem[i] = (uint64_t)(n % W);
        assigned += whole[i];
    }
    // The seats left over, in one systematic draw: thresholds u, u+W, u+2W, ...
    // across the running sum of remainders, u uniform in [0, W) from the seed.
    // Each staker gets one extra seat with probability rem/W, never two.
    const uint64_t left = seats_total - assigned;
    CHashWriter us(SER_GETHASH, 0);
    us << std::string("SEQSEATOFFSET") << seed;
    // 128 bits of the hash, reduced modulo W: the bias is below 2^-76.
    const uint256 offset_hash = us.GetHash();
    unsigned __int128 wide = 0;
    for (int b = 0; b < 16; ++b) wide = (wide << 8) | offset_hash.begin()[b];
    const uint64_t u = (uint64_t)(wide % W);
    unsigned __int128 cum = 0;
    uint64_t drawn = 0;
    for (size_t i = 0; i < pool.size(); ++i) {
        const unsigned __int128 lo = cum, hi = cum + rem[i];
        cum = hi;
        int seats = (int)whole[i];
        if (drawn < left) {
            const unsigned __int128 t = (unsigned __int128)u + (unsigned __int128)drawn * W;
            if (t >= lo && t < hi) {
                ++seats;
                ++drawn;
            }
        }
        if (seats > 0) {
            out.members.push_back(pool[i].second.first);
            out.seats.push_back(seats);
            out.total += seats;
        }
    }
    return out;
}

int PosPublicSeatTotal(const StakeRegistry& registry, int height)
{
    // min(cap, eligible registered stakers) either way; from the hardening
    // height they are seats apportioned by stake rather than one per member.
    return PosPublicCommitteeSize(registry, PosFinalityActiveAt(height));
}

std::vector<CPubKey> PosPublicCommitteeAt(const StakeRegistry& registry, const uint256& seed, int height)
{
    if (!PosSeatsActiveAt(height)) return PosPublicCommittee(registry, seed, PosFinalityActiveAt(height));
    return PosPublicCommitteeSeats(registry, seed, height).members;
}

std::set<CPubKey> PosPublicCommitteeSetAt(const StakeRegistry& registry, const uint256& seed, int height)
{
    const std::vector<CPubKey> members = PosPublicCommitteeAt(registry, seed, height);
    return std::set<CPubKey>(members.begin(), members.end());
}

int PosSlotQuorumAt(const StakeRegistry& registry, int height)
{
    if (g_pos_public_committee) return PosPublicQuorum(PosPublicSeatTotal(registry, height));
    return PosSlotQuorum(registry);
}

int PosPublicCommitteeSize(const StakeRegistry& registry, bool canonical)
{
    const SizeCacheKey key{registry.ElectionVersion(), canonical, g_pos_committee_size, g_pos_min_stake};
    {
        LOCK(g_committee_cache_mutex);
        if (g_committee_size_cache && g_committee_size_cache->first.version == key.version &&
            g_committee_size_cache->first.canonical == canonical &&
            g_committee_size_cache->first.committee_size == key.committee_size &&
            g_committee_size_cache->first.min_stake == key.min_stake) {
            return g_committee_size_cache->second;
        }
    }
    const int size = PosPublicCommitteeSizeUncached(registry, canonical);
    if (registry.ElectionVersion() != key.version) return size;
    LOCK(g_committee_cache_mutex);
    g_committee_size_cache = std::make_pair(key, size);
    return size;
}

int PosPublicCommitteeSizeUncached(const StakeRegistry& registry, bool canonical)
{
    // Seat count is min(#eligible registered stakers, cap) and does not depend
    // on the seed (the seed only orders/selects WHICH stakers fill the seats).
    size_t pool = 0;
    for (const auto& entry : registry.Weights()) {
        if (PosIsEligibleStake(entry.second) && registry.HasBls(entry.first, canonical)) pool++;
    }
    return (int)std::min<size_t>(pool, (size_t)std::max(g_pos_committee_size, 0));
}

int PosPublicQuorum(int k)
{
    if (k <= 0) return 0;
    // Strict majority, plus one at odd k: any two quorums then overlap in
    // 2q - k >= 2 members at every size, so a double-certification needs at
    // least two equivocating signers regardless of parity. Identical to
    // PosQuorum at every even k.
    int q = k / 2 + 1 + (k & 1);
    return std::min(k, q);
}

int PosSlotQuorum(const StakeRegistry& registry)
{
    if (g_pos_public_committee) return PosPublicQuorum(PosPublicCommitteeSize(registry));
    return PosQuorum((size_t)std::max(g_pos_committee_size, 1));
}

std::set<CPubKey> PosPublicCommitteeSet(const StakeRegistry& registry, const uint256& seed)
{
    std::vector<CPubKey> members = PosPublicCommittee(registry, seed);
    return std::set<CPubKey>(members.begin(), members.end());
}

int PosMaxCommitteeMembers()
{
    if (g_pos_public_committee) return std::max(g_pos_committee_size, 1);
    return MAX_POS_AGG_COMMITTEE_SIZE;
}

CScript BuildPosChallenge(const CPubKey& pubkey)
{
    return CScript() << ToByteVector(pubkey) << OP_CHECKSIG;
}

CScript BuildPosBlockChallenge(const CPubKey& leader, const std::vector<CPubKey>& committee, int quorum_override)
{
    // A committee of one adds nothing over the leader's own signature, so the
    // committee form is only used from size two upward.
    if (committee.size() <= 1) {
        return BuildPosChallenge(leader);
    }
    int quorum = quorum_override > 0 ? quorum_override : PosQuorum(committee.size());
    CScript script;
    script << ToByteVector(leader) << OP_CHECKSIGVERIFY;
    script << (int64_t)quorum;
    for (const CPubKey& member : committee) {
        script << ToByteVector(member);
    }
    script << (int64_t)committee.size() << OP_CHECKMULTISIG;
    return script;
}

std::optional<CPubKey> PosChallengeToPubKey(const CScript& challenge)
{
    // Expect exactly: PUSH(33|65 bytes) <pubkey> OP_CHECKSIG
    CScript::const_iterator pc = challenge.begin();
    opcodetype opcode;
    std::vector<unsigned char> data;
    if (!challenge.GetOp(pc, opcode, data)) return std::nullopt;
    if (data.empty()) return std::nullopt; // not a push of pubkey bytes
    CPubKey pubkey(data);
    if (!pubkey.IsFullyValid()) return std::nullopt;
    if (!challenge.GetOp(pc, opcode, data)) return std::nullopt;
    if (opcode != OP_CHECKSIG) return std::nullopt;
    if (pc != challenge.end()) return std::nullopt; // trailing data
    return pubkey;
}

namespace {
//! Decode an OP_1..OP_16 smallint, or -1 for anything else.
int DecodeSmallInt(opcodetype opcode)
{
    if (opcode >= OP_1 && opcode <= OP_16) {
        return (int)opcode - (int)(OP_1 - 1);
    }
    return -1;
}
} // namespace

CScript BuildPosAggChallenge(const CPubKey& leader, const std::vector<unsigned char>& agg_key32)
{
    return CScript() << OP_1 << ToByteVector(leader) << agg_key32;
}

CScript BuildPosBlsChallenge(const CPubKey& leader)
{
    return CScript() << OP_2 << ToByteVector(leader);
}

CScript PosLeaderFeeScript(const CPubKey& leader)
{
    return GetScriptForDestination(WitnessV0KeyHash(leader));
}

std::optional<PosChallengeParts> ParsePosBlockChallenge(const CScript& challenge)
{
    // Leader-only form.
    if (auto leader = PosChallengeToPubKey(challenge)) {
        PosChallengeParts parts;
        parts.leader = *leader;
        return parts;
    }

    // Aggregate-committee form: OP_1 <leader> <agg_key(32)>. The leading OP_1
    // is a version marker that cannot start either other form (both begin
    // with a pubkey push), so parsing is unambiguous.
    {
        CScript::const_iterator pc = challenge.begin();
        opcodetype opcode;
        std::vector<unsigned char> data;
        if (challenge.GetOp(pc, opcode, data) && opcode == OP_1) {
            PosChallengeParts parts;
            if (!challenge.GetOp(pc, opcode, data) || data.empty()) return std::nullopt;
            parts.leader = CPubKey(data);
            if (!parts.leader.IsFullyValid()) return std::nullopt;
            if (!challenge.GetOp(pc, opcode, data) || data.size() != 32) return std::nullopt;
            parts.agg_key = data;
            if (pc != challenge.end()) return std::nullopt; // trailing data
            return parts;
        }
    }

    // BLS aggregate-committee form: OP_2 <leader>. OP_2 is the version marker
    // for the BLS form (OP_1 is MuSig2), again unambiguous since the other forms
    // begin with a pubkey push. The committee certificate is not here — it is in
    // the proof solution (so the signed block hash is member-independent).
    {
        CScript::const_iterator pc = challenge.begin();
        opcodetype opcode;
        std::vector<unsigned char> data;
        if (challenge.GetOp(pc, opcode, data) && opcode == OP_2) {
            PosChallengeParts parts;
            if (!challenge.GetOp(pc, opcode, data) || data.empty()) return std::nullopt;
            parts.leader = CPubKey(data);
            if (!parts.leader.IsFullyValid()) return std::nullopt;
            if (pc != challenge.end()) return std::nullopt; // trailing data
            parts.is_bls = true;
            return parts;
        }
    }

    // Committee form:
    // <leader> OP_CHECKSIGVERIFY <q> <c_1> ... <c_m> <m> OP_CHECKMULTISIG
    PosChallengeParts parts;
    CScript::const_iterator pc = challenge.begin();
    opcodetype opcode;
    std::vector<unsigned char> data;

    if (!challenge.GetOp(pc, opcode, data) || data.empty()) return std::nullopt;
    parts.leader = CPubKey(data);
    if (!parts.leader.IsFullyValid()) return std::nullopt;
    if (!challenge.GetOp(pc, opcode, data) || opcode != OP_CHECKSIGVERIFY) return std::nullopt;

    if (!challenge.GetOp(pc, opcode, data)) return std::nullopt;
    parts.quorum = DecodeSmallInt(opcode);
    if (parts.quorum < 1) return std::nullopt;

    // Pubkeys until the trailing <m> smallint.
    while (true) {
        if (!challenge.GetOp(pc, opcode, data)) return std::nullopt;
        if (data.empty()) {
            // Should be the committee size smallint.
            int m = DecodeSmallInt(opcode);
            if (m < 1 || (size_t)m != parts.committee.size()) return std::nullopt;
            break;
        }
        CPubKey member(data);
        if (!member.IsFullyValid()) return std::nullopt;
        if (parts.committee.size() >= (size_t)MAX_POS_COMMITTEE_SIZE) return std::nullopt;
        parts.committee.push_back(member);
    }
    if (parts.quorum > (int)parts.committee.size()) return std::nullopt;
    if (!challenge.GetOp(pc, opcode, data) || opcode != OP_CHECKMULTISIG) return std::nullopt;
    if (pc != challenge.end()) return std::nullopt; // trailing data
    return parts;
}

int g_pos_hardening_height = 0;

bool PosClockAgreesWithPeers(const std::optional<int64_t>& peer_offset)
{
    return peer_offset && *peer_offset >= -POS_CLOCK_AGREEMENT_SECONDS && *peer_offset <= POS_CLOCK_AGREEMENT_SECONDS;
}

bool PosOutboundClockTrusted(const std::optional<int64_t>& peer_offset,
                             const std::vector<int64_t>& outbound_offsets,
                             size_t required_outbound)
{
    if (peer_offset) return PosClockAgreesWithPeers(peer_offset);
    if (outbound_offsets.empty() || outbound_offsets.size() < required_outbound) return false;

    std::vector<int64_t> samples{outbound_offsets};
    samples.push_back(0); // our own clock
    std::sort(samples.begin(), samples.end());
    const size_t mid = samples.size() / 2;
    if (samples.size() % 2 == 1) return PosClockAgreesWithPeers(samples[mid]);
    // (lo + hi) / 2 rounded toward zero, as CMedianFilter does, but without
    // overflow. Zero is among the samples, so lo and hi never differ in sign.
    const int64_t lo = samples[mid - 1], hi = samples[mid];
    return PosClockAgreesWithPeers(lo / 2 + hi / 2 + (lo % 2 + hi % 2) / 2);
}

bool PosProposalTooFarAhead(int64_t stamp, int64_t consensus_min, int64_t now, bool clock_trusted)
{
    if (!clock_trusted) return false;
    // Never stricter than consensus: the earliest stamp it allows is always
    // acceptable, however far ahead the parent already is.
    return stamp > std::max(now + POS_PROPOSAL_AHEAD_SECONDS, consensus_min);
}

int64_t PosProposalStartMs(int64_t parent_time, int64_t earliest_sec, int64_t parent_seen_ms, int64_t now_ms)
{
    if (parent_time * 1000 <= now_ms + POS_PARENT_AHEAD_SLACK_SECONDS * 1000) return earliest_sec * 1000;
    return parent_seen_ms + std::max<int64_t>(0, earliest_sec - parent_time) * 1000;
}

bool PosAnchorRejectIsProvisional(const std::string& reason)
{
    return reason == "anchor-unknown" || reason == "anchor-stale" || reason == "anchor-unverifiable";
}

int64_t PosRoundOriginMs(int64_t stamp, int64_t received_ms)
{
    return std::min<int64_t>(stamp * 1000, received_ms + POS_PARENT_AHEAD_SLACK_SECONDS * 1000);
}

int g_pos_records_v2_height = 0;

uint256 PosPayoutSeedForChild(const CBlockIndex* pindexPrev)
{
    if (pindexPrev == nullptr) return uint256();
    const int height = pindexPrev->nHeight + 1;
    if (g_pos_hardening_height <= 0 || height < g_pos_hardening_height || height < 3) {
        return PosSeedForChild(pindexPrev);
    }
    // Block N-3 is two steps below the parent (N-1). Walked by hand: this file
    // is linked into tools that do not carry CBlockIndex::GetAncestor.
    const CBlockIndex* source = pindexPrev->pprev ? pindexPrev->pprev->pprev : nullptr;
    if (source == nullptr) return PosSeedForChild(pindexPrev);
    // The height keeps the draws of consecutive blocks apart: many blocks share
    // an anchor, and so may share the source block's.
    CHashWriter ss(SER_GETHASH, 0);
    ss << std::string("SEQPAYSEED") << source->m_anchor_hash << (int32_t)height;
    return ss.GetSHA256();
}

uint256 PosSeedForChild(const CBlockIndex* pindexPrev)
{
    if (pindexPrev == nullptr) return uint256();
    // Seed from the parent's Bitcoin anchor hash + the height. Both are header
    // fields fixed at block-index creation, so the seed is identical on every
    // node (unlike m_pos_vrf_score, which is set later and proved unreliable as a
    // seed input). The anchor is Bitcoin's PoW, so a SEQ producer cannot bias it.
    // The parent's anchor is fixed once the parent exists, so within a Bitcoin
    // interval all same-height candidates share the seed; a producer's only
    // freedom is which recent Bitcoin block its *own* block anchors to, which
    // sets the seed of the NEXT block. Under threshold VRF sortition that
    // choice is blind (membership is each staker's private VRF output). Under
    // the public fixed-size committee the producer can compute the committee
    // each candidate anchor would give and pick among them: a bounded,
    // memoryless best-of-k, covered by the committee cap rather than by the
    // seed (doc/sequentia/04-proof-of-stake.md §3).
    return ComputePosSeed(pindexPrev->m_anchor_hash, (uint32_t)(pindexPrev->nHeight + 1));
}

// --- VRF sortition (doc/sequentia/04-proof-of-stake.md §4) ---

namespace {
const unsigned char POS_VRF_TAG[6] = {'S', 'E', 'Q', 'V', 'R', 'F'};
const unsigned char POS_CMT_TAG[6] = {'S', 'E', 'Q', 'C', 'M', 'T'};
} // namespace

uint64_t PosTotalWeight(const StakeRegistry& registry)
{
    uint64_t total = 0;
    for (const auto& entry : registry.Weights()) {
        if (!PosIsEligibleStake(entry.second)) continue; // only eligible stake counts
        total += entry.second;
    }
    return total;
}

uint64_t PosVrfSlot(const uint256& beta, uint64_t weight, uint64_t total_weight)
{
    if (weight == 0 || total_weight == 0) return POS_VRF_MAX_SLOT;
    arith_uint256 q = UintToArith256(beta);
    q /= arith_uint256(weight);
    // top 64 bits of q, scaled by the total weight: fits in 128 bits.
    arith_uint256 slot_a = (q >> 192) * arith_uint256(total_weight);
    slot_a >>= 64;
    uint64_t slot = slot_a.GetLow64();
    return std::min<uint64_t>(slot, POS_VRF_MAX_SLOT);
}

// --- Exponential-race (weighted-sampling) sortition -----------------------
// A Sybil-neutral alternative to PosVrfSlot. With U = beta / 2^256 uniform in
// (0,1), the score
//     score = -ln(U) / weight
// is Exponential(weight); the minimum of independent scores is
// Exponential(sum of weights), so P(staker i is the minimum) = weight_i / total
// AND splitting a weight into several identities leaves that probability
// unchanged (min of Exp(w/2)+Exp(w/2) = Exp(w)). Election by lowest score is
// therefore exactly stake-proportional and split-proof, unlike raw beta.
//
// Fixed-point, deterministic (no floating point -> identical on every node),
// using the identity
//     -ln(U) = ln(2^256 / beta) = (256 - log2 beta) * ln2.
// log2 beta = n + log2(mantissa), n = bitlength-1; the fractional part comes
// from the classic bit-by-bit squaring of the mantissa. All values are Q32
// fixed-point. Validated against a 256-bit reference: split-neutral to <1% and
// exactly proportional over 200k-round simulations.
namespace {
const int      POS_EXP_FRAC = 32;                   // fixed-point fractional bits
const int      POS_EXP_P    = 61;                   // mantissa scale bits
const uint64_t POS_EXP_LN2_Q32 = 2977044472ULL;     // round(ln2 * 2^32)

// Fractional-aware log2(beta) in Q32, given n = bitlength(beta) - 1.
uint64_t PosExpLog2Q32(const arith_uint256& beta, int n)
{
    // mantissa v in [2^P, 2^{P+1}): represents mant = v / 2^P in [1, 2).
    arith_uint256 vbig = (n >= POS_EXP_P) ? (beta >> (n - POS_EXP_P))
                                          : (beta << (POS_EXP_P - n));
    uint64_t v = vbig.GetLow64();
    uint64_t frac = 0;
    for (int i = 1; i <= POS_EXP_FRAC; ++i) {
        arith_uint256 sq = arith_uint256(v) * arith_uint256(v); // <= 2^124
        sq >>= POS_EXP_P;                                       // back to Q_P
        v = sq.GetLow64();                                      // in [2^P, 2^{P+2})
        if (v >> (POS_EXP_P + 1)) {                             // mant^2 >= 2
            frac |= (uint64_t)1 << (POS_EXP_FRAC - i);
            v >>= 1;
        }
    }
    return ((uint64_t)n << POS_EXP_FRAC) | frac;
}

// score = -ln(U) * total / weight, in Q32 fixed-point. beta == 0 or a zero
// weight yields a sentinel above any real score (never elected / max slot).
arith_uint256 PosExpScoreInf()
{
    return arith_uint256((uint64_t)POS_VRF_MAX_SLOT + 1) << POS_EXP_FRAC;
}
} // namespace

arith_uint256 PosVrfScoreExp(const uint256& beta, uint64_t weight, uint64_t total_weight)
{
    if (weight == 0 || total_weight == 0) return PosExpScoreInf();
    arith_uint256 b = UintToArith256(beta);
    int bits = (int)b.bits();
    if (bits == 0) return PosExpScoreInf();                 // beta == 0 -> -ln(0) = inf
    int n = bits - 1;
    uint64_t log2b = PosExpLog2Q32(b, n);                   // Q32, in [0, 256<<32)
    uint64_t Lc = ((uint64_t)256 << POS_EXP_FRAC) - log2b;  // (256 - log2 beta), Q32
    arith_uint256 neg_ln = (arith_uint256(Lc) * arith_uint256(POS_EXP_LN2_Q32)) >> POS_EXP_FRAC;
    return (neg_ln * arith_uint256(total_weight)) / arith_uint256(weight);
}

uint64_t PosVrfSlotExp(const uint256& beta, uint64_t weight, uint64_t total_weight)
{
    arith_uint256 slot = PosVrfScoreExp(beta, weight, total_weight) >> POS_EXP_FRAC;
    if (slot > arith_uint256((uint64_t)POS_VRF_MAX_SLOT)) return POS_VRF_MAX_SLOT;
    return slot.GetLow64();
}

bool PosExpRaceActive(const Consensus::Params& params, int height)
{
    return params.pos_exprace_height > 0 && height >= params.pos_exprace_height;
}

int64_t PosSlotGateSeconds(const Consensus::Params& params, int height, uint64_t slot)
{
    // The exp-race score is a RATE, not a rank: its minimum over all stakers is
    // Exponential(1), with an unbounded tail. Scaling that by a whole slot
    // interval silences the chain for floor(min score) intervals whenever the
    // draw runs long -- 4.97% of rounds at a 60 s cadence, 3.78% of throughput.
    // A smaller unit lets the cadence absorb more of the tail. The legacy slot
    // IS a bounded rank and keeps the whole-interval scale it was designed for.
    const int64_t unit = (PosExpRaceActive(params, height) &&
                          params.PosSlotGateActiveAt(height))
                             ? params.pos_slot_gate_seconds
                             : (g_pos_slot_interval > 0 ? g_pos_slot_interval : 1);
    // Both slot functions already cap at POS_VRF_MAX_SLOT; clamping again keeps
    // the multiplication in range for any caller that computes a slot itself.
    return (int64_t)std::min<uint64_t>(slot, POS_VRF_MAX_SLOT) * unit;
}



CScript BuildPosVrfCommitment(const std::vector<unsigned char>& proof)
{
    std::vector<unsigned char> data(POS_VRF_TAG, POS_VRF_TAG + sizeof(POS_VRF_TAG));
    data.insert(data.end(), proof.begin(), proof.end());
    return CScript() << OP_RETURN << data;
}

std::optional<std::vector<unsigned char>> ExtractPosVrfProof(const CBlock& block)
{
    if (block.vtx.empty()) return std::nullopt;
    for (const CTxOut& out : block.vtx[0]->vout) {
        const CScript& spk = out.scriptPubKey;
        // Expect exactly: OP_RETURN PUSH(tag || proof)
        CScript::const_iterator pc = spk.begin();
        opcodetype opcode;
        std::vector<unsigned char> data;
        if (!spk.GetOp(pc, opcode, data) || opcode != OP_RETURN) continue;
        if (!spk.GetOp(pc, opcode, data)) continue;
        if (data.size() != sizeof(POS_VRF_TAG) + VRF_PROOF_SIZE) continue;
        if (!std::equal(POS_VRF_TAG, POS_VRF_TAG + sizeof(POS_VRF_TAG), data.begin())) continue;
        return std::vector<unsigned char>(data.begin() + sizeof(POS_VRF_TAG), data.end());
    }
    return std::nullopt;
}

bool PosVrfIsCommitteeMember(const uint256& beta, uint64_t weight, uint64_t total_weight)
{
    if (!PosIsEligibleStake(weight)) return false; // below the min-stake floor
    return PosVrfSlot(beta, weight, total_weight) < (uint64_t)std::max(g_pos_committee_size, 0);
}

CScript BuildPosVrfMemberCommitment(const CPubKey& member, const std::vector<unsigned char>& proof)
{
    std::vector<unsigned char> data(POS_CMT_TAG, POS_CMT_TAG + sizeof(POS_CMT_TAG));
    data.insert(data.end(), member.begin(), member.end());
    data.insert(data.end(), proof.begin(), proof.end());
    return CScript() << OP_RETURN << data;
}

std::vector<PosVrfMember> ExtractPosVrfMembers(const CBlock& block)
{
    std::vector<PosVrfMember> members;
    if (block.vtx.empty()) return members;
    for (const CTxOut& out : block.vtx[0]->vout) {
        const CScript& spk = out.scriptPubKey;
        CScript::const_iterator pc = spk.begin();
        opcodetype opcode;
        std::vector<unsigned char> data;
        if (!spk.GetOp(pc, opcode, data) || opcode != OP_RETURN) continue;
        if (!spk.GetOp(pc, opcode, data)) continue;
        if (data.size() != sizeof(POS_CMT_TAG) + CPubKey::COMPRESSED_SIZE + VRF_PROOF_SIZE) continue;
        if (!std::equal(POS_CMT_TAG, POS_CMT_TAG + sizeof(POS_CMT_TAG), data.begin())) continue;
        PosVrfMember member;
        member.pubkey = CPubKey(data.begin() + sizeof(POS_CMT_TAG),
                                data.begin() + sizeof(POS_CMT_TAG) + CPubKey::COMPRESSED_SIZE);
        if (!member.pubkey.IsValid()) continue;
        member.proof.assign(data.begin() + sizeof(POS_CMT_TAG) + CPubKey::COMPRESSED_SIZE, data.end());
        members.push_back(member);
    }
    return members;
}

CScript BuildPosBlsSolution(const std::vector<unsigned char>& leader_sig,
                            const std::vector<unsigned char>& agg_sig,
                            const std::vector<PosBlsMember>& members)
{
    CScript s;
    s << leader_sig << agg_sig;
    for (const PosBlsMember& m : members) {
        std::vector<unsigned char> blob;
        blob.reserve(CPubKey::COMPRESSED_SIZE + VRF_PROOF_SIZE + BLS_PK_SIZE + BLS_SIG_SIZE);
        blob.insert(blob.end(), m.pubkey.begin(), m.pubkey.end());
        blob.insert(blob.end(), m.proof.begin(), m.proof.end());
        blob.insert(blob.end(), m.bls_pubkey.begin(), m.bls_pubkey.end());
        blob.insert(blob.end(), m.bls_pop.begin(), m.bls_pop.end());
        s << blob;
    }
    return s;
}

std::optional<PosBlsCertificate> ParsePosBlsSolution(const CScript& solution)
{
    PosBlsCertificate cert;
    CScript::const_iterator pc = solution.begin();
    opcodetype opcode;
    std::vector<unsigned char> data;
    if (!solution.GetOp(pc, opcode, data) || data.empty()) return std::nullopt;
    cert.leader_sig = data;
    if (!solution.GetOp(pc, opcode, data) || data.size() != BLS_SIG_SIZE) return std::nullopt;
    cert.agg_sig = data;
    const size_t member_size = CPubKey::COMPRESSED_SIZE + VRF_PROOF_SIZE + BLS_PK_SIZE + BLS_SIG_SIZE;
    while (solution.GetOp(pc, opcode, data)) {
        if (data.size() != member_size) return std::nullopt;
        if (cert.members.size() >= (size_t)MAX_POS_AGG_COMMITTEE_SIZE) return std::nullopt;
        PosBlsMember m;
        size_t off = 0;
        m.pubkey = CPubKey(data.begin() + off, data.begin() + off + CPubKey::COMPRESSED_SIZE);
        off += CPubKey::COMPRESSED_SIZE;
        if (!m.pubkey.IsValid()) return std::nullopt;
        m.proof.assign(data.begin() + off, data.begin() + off + VRF_PROOF_SIZE);
        off += VRF_PROOF_SIZE;
        m.bls_pubkey.assign(data.begin() + off, data.begin() + off + BLS_PK_SIZE);
        off += BLS_PK_SIZE;
        m.bls_pop.assign(data.begin() + off, data.begin() + off + BLS_SIG_SIZE);
        cert.members.push_back(std::move(m));
    }
    return cert;
}

bool PosBitfieldTest(const std::vector<unsigned char>& bitfield, size_t i)
{
    const size_t byte = i >> 3;
    if (byte >= bitfield.size()) return false;
    return (bitfield[byte] >> (i & 7)) & 1;
}

void PosBitfieldSet(std::vector<unsigned char>& bitfield, size_t i)
{
    const size_t byte = i >> 3;
    if (byte >= bitfield.size()) bitfield.resize(byte + 1, 0);
    bitfield[byte] |= (unsigned char)(1u << (i & 7));
}

int PosBitfieldPopcount(const std::vector<unsigned char>& bitfield)
{
    int n = 0;
    for (unsigned char b : bitfield) {
        while (b) { n += b & 1; b >>= 1; }
    }
    return n;
}

CScript BuildPosBlsBitfieldSolution(const std::vector<unsigned char>& leader_sig,
                                    const std::vector<unsigned char>& agg_sig,
                                    const std::vector<unsigned char>& bitfield,
                                    int seats)
{
    CScript s;
    s << leader_sig << agg_sig << bitfield;
    if (seats >= 0) s << (int64_t)seats;
    return s;
}

std::optional<PosBlsBitfieldCert> ParsePosBlsBitfieldSolution(const CScript& solution)
{
    PosBlsBitfieldCert cert;
    CScript::const_iterator pc = solution.begin();
    opcodetype opcode;
    std::vector<unsigned char> data;
    if (!solution.GetOp(pc, opcode, data) || data.empty()) return std::nullopt;
    cert.leader_sig = data;
    if (!solution.GetOp(pc, opcode, data) || data.size() != BLS_SIG_SIZE) return std::nullopt;
    cert.agg_sig = data;
    if (!solution.GetOp(pc, opcode, data) || data.empty()) return std::nullopt; // a certificate names >= 1 signer
    // Cap the bitfield at the committee cap (in bytes) to bound work.
    if (data.size() > (size_t)(MAX_POS_PUBLIC_COMMITTEE_SIZE + 7) / 8) return std::nullopt;
    cert.bitfield = data;
    if (pc != solution.end()) {
        // The seat total (g_pos_hardening_height): one small non-negative number.
        if (!solution.GetOp(pc, opcode, data)) return std::nullopt;
        int64_t seats = 0;
        if (opcode == OP_0) {
            seats = 0;
        } else if (opcode >= OP_1 && opcode <= OP_16) {
            seats = (int)opcode - (int)(OP_1 - 1);
        } else {
            if (data.empty() || data.size() > 4) return std::nullopt;
            try {
                seats = CScriptNum(data, /*fRequireMinimal=*/true, 4).getint();
            } catch (const scriptnum_error&) {
                return std::nullopt;
            }
        }
        if (seats < 0 || seats > MAX_POS_PUBLIC_COMMITTEE_SIZE) return std::nullopt;
        cert.seats = (int)seats;
        if (pc != solution.end()) return std::nullopt; // trailing data
    }
    return cert;
}

// --- Round-bound certificates ---

int g_pos_round_certs_height = POS_ROUND_CERTS_NEVER;
uint256 g_pos_round_certs_genesis;

namespace {
//! SHA256 of `tag` followed by the fields, written as pos.h lays them out.
class RoundDigest
{
    CSHA256 m_h;

public:
    explicit RoundDigest(const char* tag) { m_h.Write((const unsigned char*)tag, strlen(tag)); }
    RoundDigest& Hash(const uint256& h)
    {
        m_h.Write(h.begin(), 32);
        return *this;
    }
    RoundDigest& U32(uint32_t v)
    {
        unsigned char b[4];
        WriteLE32(b, v);
        m_h.Write(b, 4);
        return *this;
    }
    RoundDigest& Bytes(Span<const unsigned char> bytes)
    {
        m_h.Write(bytes.data(), bytes.size());
        return *this;
    }
    RoundDigest& Certificate(Span<const unsigned char> bits, Span<const unsigned char> sig)
    {
        // The raw bitfield has at most 125 bytes, hence a one-byte CompactSize.
        if (bits.empty() || bits.size() > 125 || sig.size() != BLS_SIG_SIZE) {
            throw std::invalid_argument("certificate digest field length");
        }
        const unsigned char length = bits.size();
        m_h.Write(&length, 1);
        return Bytes(bits).Bytes(sig);
    }
    uint256 Final()
    {
        uint256 out;
        m_h.Finalize(out.begin());
        return out;
    }
};
} // namespace

uint256 PosPrevoteDigest(const uint256& genesis, uint32_t height, const uint256& parent, uint32_t round, const uint256& block)
{
    return RoundDigest("SEQ/PREVOTE/1").Hash(genesis).U32(height).Hash(parent).U32(round).Hash(block).Final();
}

uint256 PosPrecommitDigest(const uint256& genesis, uint32_t height, const uint256& parent, uint32_t round, const uint256& block)
{
    return RoundDigest("SEQ/PRECOMMIT/1").Hash(genesis).U32(height).Hash(parent).U32(round).Hash(block).Final();
}

uint256 PosNominateDigest(const uint256& genesis, uint32_t height, const uint256& parent, uint32_t round,
                          const uint256& block, int32_t vr)
{
    // vr as the two's-complement bits of an int32, little-endian: -1 is ff ff ff ff.
    return RoundDigest("SEQ/NOMINATE/1").Hash(genesis).U32(height).Hash(parent).U32(round).Hash(block).U32((uint32_t)vr).Final();
}

uint256 PosValveDigest(const uint256& genesis, const uint256& block)
{
    return RoundDigest("SEQ/VALVE/1").Hash(genesis).Hash(block).Final();
}

uint256 PosFinalSigDigest(const uint256& genesis, uint32_t height, uint32_t epoch,
    const uint256& block)
{
    return RoundDigest("SEQ/FINAL/2").Hash(genesis).U32(height).U32(epoch).Hash(block).Final();
}

uint256 PosQuorumCertHdrDigest(const uint256& genesis, uint32_t height, const uint256& parent,
    uint32_t round, const uint256& block, Span<const unsigned char> bits,
    Span<const unsigned char> sig)
{
    return RoundDigest("SEQ/QUORUM_CERT_HDR/1").Hash(genesis).U32(height)
        .Hash(parent).U32(round).Hash(block)
        .Certificate(bits, sig).Final();
}

uint256 PosRevoteCertHdrDigest(const uint256& genesis, uint32_t height, const uint256& scope,
    uint32_t gen, uint32_t round, const uint256& block,
    const uint256& root, Span<const unsigned char> bits, Span<const unsigned char> sig)
{
    return RoundDigest("SEQ/REVOTE_CERT_HDR/1").Hash(genesis).U32(height)
        .Hash(scope).U32(gen).U32(round).Hash(block)
        .Hash(root)
        .Certificate(bits, sig).Final();
}

uint256 PosRevoteNominateDigest(const uint256& genesis, uint32_t height, const uint256& scope,
    uint32_t gen, uint32_t round, const uint256& block,
    int32_t vr, const uint256& root)
{
    return RoundDigest("SEQ/REVOTE_NOMINATE/1").Hash(genesis).U32(height)
        .Hash(scope).U32(gen).U32(round).Hash(block).U32(vr)
        .Hash(root).Final();
}

uint256 PosRevotePrevoteDigest(const uint256& genesis, uint32_t height, const uint256& scope,
    uint32_t gen, uint32_t round, const uint256& block,
    const uint256& root)
{
    return RoundDigest("SEQ/REVOTE_PREVOTE/1").Hash(genesis).U32(height)
        .Hash(scope).U32(gen).U32(round).Hash(block)
        .Hash(root).Final();
}

uint256 PosRevotePrecommitDigest(const uint256& genesis, uint32_t height, const uint256& scope,
    uint32_t gen, uint32_t round, const uint256& block,
    const uint256& root)
{
    return RoundDigest("SEQ/REVOTE_PRECOMMIT/1").Hash(genesis).U32(height)
        .Hash(scope).U32(gen).U32(round).Hash(block)
        .Hash(root).Final();
}

uint256 PosConflictProofRootVoid(const uint256& genesis, uint32_t height, const uint256& scope,
    uint32_t gen, const uint256& parent1, const uint256& block1,
    uint32_t round1)
{
    return RoundDigest("SEQ/CONFLICT/VOID/1").Hash(genesis).U32(height)
        .Hash(scope).U32(gen)
        .Hash(parent1).Hash(block1).U32(round1).Final();
}

uint256 PosConflictProofRootDual(const uint256& genesis, uint32_t height, const uint256& scope,
    uint32_t gen, const uint256& parent1, const uint256& block1,
    uint32_t round1, const uint256& parent2, const uint256& block2,
    uint32_t round2)
{
    return RoundDigest("SEQ/CONFLICT/DUAL/1").Hash(genesis).U32(height)
        .Hash(scope).U32(gen)
        .Hash(parent1).Hash(block1).U32(round1)
        .Hash(parent2).Hash(block2).U32(round2).Final();
}


uint256 PosEvidenceRefHash(const CPubKey& staker, uint32_t height)
{
    if (!staker.IsCompressed()) throw std::invalid_argument("uncompressed evidence identity");
    CHashWriter hw(SER_GETHASH, 0);
    hw.write(MakeByteSpan(staker));
    hw << height;
    return hw.GetHash();
}

PosSeatOwners::PosSeatOwners(const PosCommitteeSeats& committee)
{
    if (committee.members.size() != committee.seats.size() || committee.total <= 0 ||
        committee.total > MAX_POS_PUBLIC_COMMITTEE_SIZE) throw std::invalid_argument("invalid committee");
    for (size_t i = 0; i < committee.seats.size(); ++i) {
        const int seats = committee.seats[i];
        if (seats <= 0 || seats > committee.total - int(owners.size())) throw std::invalid_argument("invalid seats");
        owners.insert(owners.end(), seats, i);
    }
    if (int(owners.size()) != committee.total) throw std::invalid_argument("invalid seat total");
}

size_t PosRevoteLeaderIndex(const uint256& genesis, uint32_t height, const uint256& scope_anchor,
                            uint32_t gen, uint32_t round, const PosSeatOwners& owners)
{
    const auto digest = RoundDigest("SEQ/REVOTE_LEADER/1").Hash(genesis)
        .Hash(ComputePosSeed(scope_anchor, height)).U32(height).U32(gen).U32(round).Final();
    return owners.Owner(ReadLE64(digest.begin()));
}

bool PosRoundTestSignerAllowed(const std::string& network)
{
    return network != CBaseChainParams::TESTNET && network != CBaseChainParams::SEQUENTIA && network != CBaseChainParams::MAIN;
}

size_t PosMinOutboundPeers(const std::string& network, size_t configured)
{
    if (PosRoundTestSignerAllowed(network)) return std::max<size_t>(1, configured);
    if (network == CBaseChainParams::TESTNET) return 2;
    return 4;
}

bool PosRoundCertsApply(const uint256& genesis, int height)
{
    return g_pos_bls && g_pos_public_committee && g_pos_committee_size > 1 && PosRoundCertsActiveAt(genesis, height);
}

bool PosRoundCertsActiveAt(const uint256& genesis, int height)
{
    if (PosFinalityActiveAt(height)) return true;
    if (g_pos_round_certs_height == POS_ROUND_CERTS_NEVER) return false;
    if (!g_pos_round_certs_genesis.IsNull() && g_pos_round_certs_genesis != genesis) return true;
    return height >= g_pos_round_certs_height;
}

namespace {
//! Push `data` the shortest way (CheckMinimalPush): a single byte from 1 to 16
//! as OP_1..OP_16 and 0x81 as OP_1NEGATE, anything else as a data push.
void PushMinimal(CScript& s, const std::vector<unsigned char>& data)
{
    if (data.size() == 1 && data[0] >= 1 && data[0] <= 16) {
        s << (opcodetype)(OP_1 + data[0] - 1);
    } else if (data.size() == 1 && data[0] == 0x81) {
        s << OP_1NEGATE;
    } else {
        s << data;
    }
}

//! The bytes a minimal push pushes (the inverse of PushMinimal).
std::vector<unsigned char> PushedBytes(opcodetype op, const std::vector<unsigned char>& data)
{
    if (op >= OP_1 && op <= OP_16) return {(unsigned char)(op - OP_1 + 1)};
    if (op == OP_1NEGATE) return {0x81};
    return data;
}
} // namespace

std::vector<unsigned char> PosRoundBitfield(size_t members)
{
    return std::vector<unsigned char>((members + 7) / 8, 0);
}

CScript BuildPosRoundCertSolution(const PosRoundCert& cert, size_t members)
{
    PosRoundCert sized = cert;
    if (sized.bitfield.size() < (members + 7) / 8) sized.bitfield.resize((members + 7) / 8, 0);
    return EncodePosRoundCertSolution(sized);
}

CScript EncodePosRoundCertSolution(const PosRoundCert& cert)
{
    CScript s;
    PushMinimal(s, cert.leader_sig);
    if (cert.form == PosRoundCertForm::ESCAPE) {
        s << std::vector<unsigned char>{POS_ESCAPE_CERT_MARKER};
    } else if (cert.form == PosRoundCertForm::REVOTE_QUORUM) {
        std::vector<unsigned char> marker(41, 0x52);
        WriteLE32(marker.data() + 1, cert.round);
        WriteLE32(marker.data() + 5, cert.gen);
        std::copy(cert.root.begin(), cert.root.end(), marker.begin() + 9);
        s << marker;
    } else {
        std::vector<unsigned char> round(4);
        WriteLE32(round.data(), cert.round);
        s << round;
    }
    s << cert.agg_sig;
    PushMinimal(s, cert.bitfield);
    s << (int64_t)cert.seats;
    if (!cert.seqcp.empty()) s << cert.seqcp;
    return s;
}

std::optional<PosRoundCert> ParsePosRoundCertSolution(const CScript& solution, bool finality, bool citation)
{
    if (finality && solution.size() > (citation ? 400 : 1424)) return std::nullopt;
    size_t first_five{0};
    std::vector<std::pair<opcodetype, std::vector<unsigned char>>> pushes;
    CScript::const_iterator pc = solution.begin();
    while (pc != solution.end()) {
        opcodetype opcode;
        std::vector<unsigned char> data;
        if (!solution.GetOp(pc, opcode, data)) return std::nullopt;
        // Pushes only (OP_0, data pushes, OP_1NEGATE, OP_1..OP_16), each the
        // shortest encoding of what it pushes.
        if (opcode > OP_16 || opcode == OP_RESERVED) return std::nullopt;
        if (opcode <= OP_PUSHDATA4 && !CheckMinimalPush(data, opcode)) return std::nullopt;
        if (pushes.size() == 4) first_five = pc - solution.begin();
        if (pushes.size() >= (finality && !citation ? 6U : 5U)) return std::nullopt;
        pushes.emplace_back(opcode, std::move(data));
    }
    if (pushes.size() < 5 || (finality && first_five > 400)) return std::nullopt;
    PosRoundCert cert;
    // Minimal pushes put a single byte from 1 to 16 as OP_1..OP_16 and 0x81 as
    // OP_1NEGATE, so a one-byte bitfield comes as an opcode: read every field as
    // the bytes its push pushes. (The round is four bytes and the marker 0x56,
    // so both are always data pushes.)
    for (auto& [op, data] : pushes) data = PushedBytes(op, data);
    if (pushes[0].second.empty()) return std::nullopt;
    cert.leader_sig = pushes[0].second;
    if (finality && (cert.leader_sig.size() > 71 || !IsStrictLowSEcdsaSignature(cert.leader_sig))) return std::nullopt;
    const auto& mark = pushes[1];
    if (mark.first == 4 && mark.second.size() == 4) {
        cert.form = PosRoundCertForm::QUORUM;
        cert.round = ReadLE32(mark.second.data());
    } else if (mark.first == 1 && mark.second.size() == 1 && mark.second[0] == POS_ESCAPE_CERT_MARKER) {
        if (citation) return std::nullopt;
        cert.form = PosRoundCertForm::ESCAPE;
    } else if (finality && mark.second.size() == 41 && mark.second[0] == 0x52) {
        cert.form = PosRoundCertForm::REVOTE_QUORUM;
        cert.round = ReadLE32(mark.second.data() + 1);
        cert.gen = ReadLE32(mark.second.data() + 5);
        if (!cert.gen) return std::nullopt;
        std::copy(mark.second.begin() + 9, mark.second.end(), cert.root.begin());
        if (!citation) {
            if (pushes.size() != 6 || solution.size() - first_five > 1024) return std::nullopt;
            cert.seqcp = pushes[5].second;
            if (cert.seqcp.size() < 10 || memcmp(cert.seqcp.data(), "SEQCP", 5)) return std::nullopt;
        }
    } else {
        return std::nullopt;
    }
    if (pushes.size() == 6 && cert.seqcp.empty()) return std::nullopt;
    if (pushes[2].second.size() != BLS_SIG_SIZE) return std::nullopt;
    cert.agg_sig = pushes[2].second;
    if (pushes[3].second.empty()) return std::nullopt;
    if (pushes[3].second.size() > (size_t)(MAX_POS_PUBLIC_COMMITTEE_SIZE + 7) / 8) return std::nullopt;
    cert.bitfield = pushes[3].second;
    // The seat total: OP_1..OP_16, or a minimal script number of at most four bytes.
    const auto& [op, num] = pushes[4];
    int64_t seats;
    if (op >= OP_1 && op <= OP_16) {
        seats = (int)op - (int)(OP_1 - 1);
    } else if (op <= OP_PUSHDATA4 && op != OP_0 && num.size() <= 4) {
        try {
            seats = CScriptNum(num, /*fRequireMinimal=*/true, 4).getint();
        } catch (const scriptnum_error&) {
            return std::nullopt;
        }
    } else {
        return std::nullopt; // OP_0 (no seats), OP_1NEGATE, or a longer number
    }
    if (seats < 1 || seats > MAX_POS_PUBLIC_COMMITTEE_SIZE) return std::nullopt;
    cert.seats = (int)seats;
    return cert;
}

// PosVerifyBitfieldCertificate is defined in validation.cpp (the node library,
// which links blst) rather than here in libbitcoin_common, so that lightweight
// tools linking pos.o (sequentia-tx/util) do not pull in the BLS aggregate
// verification and its blst dependency. It is declared in pos.h.

// --- On-chain stake registration (locked staking outputs) ---

CScript BuildStakeScript(const CPubKey& pubkey, uint32_t csv_blocks,
                         const std::vector<unsigned char>& bls_pubkey,
                         const std::vector<unsigned char>& bls_pop,
                         int64_t liquid_locktime)
{
    CScript s;
    s << (int64_t)csv_blocks << OP_CHECKSEQUENCEVERIFY << OP_DROP;
    if (!bls_pubkey.empty() || !bls_pop.empty()) {
        // Committee registration: push and drop the BLS key and its PoP so they
        // are committed in the UTXO without affecting the spend path.
        s << bls_pubkey << OP_DROP << bls_pop << OP_DROP;
    }
    if (liquid_locktime > 0) {
        // Vesting: an absolute timelock making the stake unspendable (hence
        // unsellable) until liquid_locktime, while it keeps accruing weight.
        s << liquid_locktime << OP_CHECKLOCKTIMEVERIFY << OP_DROP;
    }
    s << ToByteVector(pubkey) << OP_CHECKSIG;
    return s;
}

//! Marker distinguishing a delegation record from any other bare script. The
//! staking script begins with a small CSV number push followed by
//! OP_CHECKSEQUENCEVERIFY, so the two templates can never be confused.
static const std::vector<unsigned char> DELEGATION_MARKER = {'S', 'E', 'Q', 'D', 'E', 'L'};

CScript BuildDelegationScript(const CPubKey& controller, const CPubKey& signer)
{
    CScript s;
    s << DELEGATION_MARKER << OP_DROP;
    s << ToByteVector(signer) << OP_DROP;
    s << ToByteVector(controller) << OP_CHECKSIG;
    return s;
}

std::optional<std::pair<CPubKey, CPubKey>> ParseDelegationScript(const CScript& script)
{
    CScript::const_iterator pc = script.begin();
    opcodetype opcode;
    std::vector<unsigned char> data;

    if (!script.GetOp(pc, opcode, data) || data != DELEGATION_MARKER) return std::nullopt;
    if (!script.GetOp(pc, opcode, data) || opcode != OP_DROP) return std::nullopt;
    if (!script.GetOp(pc, opcode, data) || data.empty()) return std::nullopt;
    CPubKey signer(data);
    if (!signer.IsFullyValid()) return std::nullopt;
    if (!script.GetOp(pc, opcode, data) || opcode != OP_DROP) return std::nullopt;
    if (!script.GetOp(pc, opcode, data) || data.empty()) return std::nullopt;
    CPubKey controller(data);
    if (!controller.IsFullyValid()) return std::nullopt;
    if (!script.GetOp(pc, opcode, data) || opcode != OP_CHECKSIG) return std::nullopt;
    if (pc != script.end()) return std::nullopt;
    return std::make_pair(controller, signer);
}

bool PosTxSpendsKey(const CPubKey& key, const std::vector<Coin>& spent)
{
    const uint160 key_id{key.GetID()};
    for (const Coin& coin : spent) {
        if (coin.IsSpent()) continue; // a peg-in input spends no coin
        const CScript& spk = coin.out.scriptPubKey;
        std::vector<std::vector<unsigned char>> solutions;
        switch (Solver(spk, solutions)) {
        case TxoutType::PUBKEY:
            if (CPubKey(solutions[0]) == key) return true;
            break;
        case TxoutType::PUBKEYHASH:
        case TxoutType::WITNESS_V0_KEYHASH:
            if (uint160(solutions[0]) == key_id) return true;
            break;
        default:
            break;
        }
        if (auto stake = ParseStakeScript(spk); stake && stake->first == key) return true;
        if (auto unbond = ParseUnbondScript(spk); unbond && *unbond == key) return true;
        if (auto deleg = ParseDelegationScript(spk); deleg && deleg->first == key) return true;
        if (auto payout = ParsePayoutScript(spk); payout && payout->first == key) return true;
    }
    return false;
}

std::optional<std::pair<CPubKey, CPubKey>> DelegationFromTxOut(const CTxOut& out)
{
    return ParseDelegationScript(out.scriptPubKey);
}

static int64_t StakeDecodeScriptInt64(const std::vector<unsigned char>& vch);

uint32_t g_pos_payout_notice = DEFAULT_POS_PAYOUT_NOTICE;

static const std::vector<unsigned char> PAYOUT_MARKER = {'S', 'E', 'Q', 'P', 'A', 'Y'};
//! An operator's committed payout script is bounded: it rides in a bare output,
//! and an unbounded push would bloat every node's UTXO set.
static const size_t MAX_PAYOUT_SCRIPT_SIZE = 110;

CScript BuildPayoutScript(const CPubKey& signer, const PosPayoutPolicy& policy)
{
    CScript s;
    s << PAYOUT_MARKER << OP_DROP;
    s << policy.activation << OP_DROP;
    s << (int64_t)(uint8_t)policy.mode << OP_DROP;
    if (policy.mode == PosPayoutMode::DIRECT) {
        s << std::vector<unsigned char>(policy.script.begin(), policy.script.end());
    } else {
        s << (int64_t)policy.commission_bp;
    }
    s << OP_DROP;
    s << ToByteVector(signer) << OP_CHECKSIG;
    return s;
}

//! Read a numeric token (OP_0, OP_1..OP_16, or a minimal push of <= max_size).
static bool ReadScriptNumToken(opcodetype opcode, const std::vector<unsigned char>& data,
                               size_t max_size, int64_t& out)
{
    if (opcode == OP_0) { out = 0; return true; }
    if (opcode >= OP_1 && opcode <= OP_16) { out = (int)opcode - (int)(OP_1 - 1); return true; }
    if (data.empty() || data.size() > max_size) return false;
    try {
        CScriptNum(data, /*fRequireMinimal=*/true, max_size); // enforces minimality
    } catch (const scriptnum_error&) {
        return false;
    }
    out = StakeDecodeScriptInt64(data);
    return true;
}

std::optional<std::pair<CPubKey, PosPayoutPolicy>> ParsePayoutScript(const CScript& script)
{
    CScript::const_iterator pc = script.begin();
    opcodetype opcode;
    std::vector<unsigned char> data;

    if (!script.GetOp(pc, opcode, data) || data != PAYOUT_MARKER) return std::nullopt;
    if (!script.GetOp(pc, opcode, data) || opcode != OP_DROP) return std::nullopt;

    PosPayoutPolicy policy;
    // <activation>
    if (!script.GetOp(pc, opcode, data)) return std::nullopt;
    if (!ReadScriptNumToken(opcode, data, 5, policy.activation)) return std::nullopt;
    if (policy.activation <= 0 || policy.activation > 0xffffffffLL) return std::nullopt;
    if (!script.GetOp(pc, opcode, data) || opcode != OP_DROP) return std::nullopt;

    // <mode>
    int64_t mode = 0;
    if (!script.GetOp(pc, opcode, data)) return std::nullopt;
    if (!ReadScriptNumToken(opcode, data, 1, mode)) return std::nullopt;
    if (mode != (int64_t)PosPayoutMode::DIRECT && mode != (int64_t)PosPayoutMode::LOTTERY &&
        mode != (int64_t)PosPayoutMode::SPLIT) return std::nullopt;
    policy.mode = (PosPayoutMode)mode;
    if (!script.GetOp(pc, opcode, data) || opcode != OP_DROP) return std::nullopt;

    // <param>: the payout scriptPubKey (DIRECT) or the commission (LOTTERY).
    if (!script.GetOp(pc, opcode, data)) return std::nullopt;
    if (policy.mode == PosPayoutMode::DIRECT) {
        if (data.empty() || data.size() > MAX_PAYOUT_SCRIPT_SIZE) return std::nullopt;
        policy.script = CScript(data.begin(), data.end());
    } else {
        int64_t bp = 0;
        if (!ReadScriptNumToken(opcode, data, 3, bp)) return std::nullopt;
        if (bp < 0 || bp > (int64_t)POS_COMMISSION_DENOM) return std::nullopt;
        policy.commission_bp = (uint32_t)bp;
    }
    if (!script.GetOp(pc, opcode, data) || opcode != OP_DROP) return std::nullopt;

    if (!script.GetOp(pc, opcode, data) || data.empty()) return std::nullopt;
    CPubKey signer(data);
    if (!signer.IsFullyValid()) return std::nullopt;
    if (!script.GetOp(pc, opcode, data) || opcode != OP_CHECKSIG) return std::nullopt;
    if (pc != script.end()) return std::nullopt;
    return std::make_pair(signer, policy);
}

bool PosPayoutInForce(const StakeRegistry& registry, const CPubKey& signer,
                      const PosPayoutPolicy& policy, int64_t height)
{
    const std::optional<PosPayoutPolicy> current = registry.PayoutFor(signer, height);
    return current && *current == policy;
}

bool PosOutputWeightsUncompressedKey(const CTxOut& out)
{
    if (auto stake = StakeFromTxOut(out)) return !stake->first.IsCompressed();
    if (auto deleg = DelegationFromTxOut(out)) return !deleg->second.IsCompressed();
    return false;
}

std::optional<std::pair<CPubKey, PosPayoutPolicy>> PayoutFromTxOut(const CTxOut& out)
{
    return ParsePayoutScript(out.scriptPubKey);
}

//! Whether a payout record is part of the rules given the height of the block
//! that CREATED it. A split record below the flag day is an inert output on a
//! node without the rule (its ParsePayoutScript rejects the mode byte), so it
//! must be inert here too, or the two would diverge before the flag day.
//! Keying on the record's creation height rather than the current height keeps
//! the registry a pure function of the UTXO set: the same record is inert or
//! recognised identically on every node, at every rescan, forever.
static bool PayoutRecordRecognized(const PosPayoutPolicy& policy, int creation_height)
{
    if (policy.mode != PosPayoutMode::SPLIT) return true;
    return g_split_payout_height == 0 || creation_height >= g_split_payout_height;
}

const char* PosPayoutModeName(PosPayoutMode mode)
{
    switch (mode) {
    case PosPayoutMode::DIRECT: return "direct";
    case PosPayoutMode::LOTTERY: return "lottery";
    case PosPayoutMode::SPLIT: return "split";
    case PosPayoutMode::LEADER: break;
    }
    return "leader";
}

static const std::vector<unsigned char> POT_MARKER = {'S', 'E', 'Q', 'P', 'O', 'T'};

CScript BuildPotScript(const CPubKey& signer)
{
    CScript s;
    s << POT_MARKER << OP_DROP;
    s << ToByteVector(signer) << OP_DROP;
    s << OP_TRUE;
    return s;
}

std::optional<CPubKey> ParsePotScript(const CScript& script)
{
    CScript::const_iterator pc = script.begin();
    opcodetype opcode;
    std::vector<unsigned char> data;
    if (!script.GetOp(pc, opcode, data) || data != POT_MARKER) return std::nullopt;
    if (!script.GetOp(pc, opcode, data) || opcode != OP_DROP) return std::nullopt;
    if (!script.GetOp(pc, opcode, data) || data.empty()) return std::nullopt;
    CPubKey signer(data);
    if (!signer.IsFullyValid()) return std::nullopt;
    if (!script.GetOp(pc, opcode, data) || opcode != OP_DROP) return std::nullopt;
    if (!script.GetOp(pc, opcode, data) || opcode != OP_TRUE) return std::nullopt;
    if (pc != script.end()) return std::nullopt;
    return signer;
}

std::optional<PotOut> PotFromTxOut(const CTxOut& out)
{
    if (!out.nValue.IsExplicit() || !out.nAsset.IsExplicit()) return std::nullopt;
    if (out.nValue.GetAmount() <= 0) return std::nullopt;
    auto signer = ParsePotScript(out.scriptPubKey);
    if (!signer) return std::nullopt;
    return PotOut{*signer, out.nAsset.GetAsset(), out.nValue.GetAmount()};
}

int g_pos_split_epoch = DEFAULT_POS_SPLIT_EPOCH;

static const std::vector<unsigned char> ROUND_MARKER = {'S', 'E', 'Q', 'R', 'N', 'D'};
//! epoch, weight, signer weight, distributable, buckets, salt; the bitmap follows.
static constexpr size_t ROUND_DATA_FIXED = 4 + 8 + 8 + 8 + 2 + 32;

CScript BuildRoundScript(const CPubKey& signer, const PosRound& round)
{
    std::vector<unsigned char> data;
    const auto put = [&data](uint64_t v, int bytes) {
        for (int i = 0; i < bytes; ++i) data.push_back((unsigned char)(v >> (8 * i)));
    };
    put(round.epoch, 4);
    put(round.weight, 8);
    put(round.signer_weight, 8);
    put((uint64_t)round.distributable, 8);
    put(round.buckets, 2);
    data.insert(data.end(), round.salt.begin(), round.salt.end());
    data.insert(data.end(), round.paid.begin(), round.paid.end());
    CScript s;
    s << ROUND_MARKER << OP_DROP;
    s << ToByteVector(signer) << OP_DROP;
    s << data << OP_DROP;
    s << OP_TRUE;
    return s;
}

std::optional<std::pair<CPubKey, PosRound>> ParseRoundScript(const CScript& script)
{
    CScript::const_iterator pc = script.begin();
    opcodetype opcode;
    std::vector<unsigned char> data;
    if (!script.GetOp(pc, opcode, data) || data != ROUND_MARKER) return std::nullopt;
    if (!script.GetOp(pc, opcode, data) || opcode != OP_DROP) return std::nullopt;
    if (!script.GetOp(pc, opcode, data) || data.size() != CPubKey::COMPRESSED_SIZE) return std::nullopt;
    CPubKey signer(data);
    if (!signer.IsFullyValid()) return std::nullopt;
    if (!script.GetOp(pc, opcode, data) || opcode != OP_DROP) return std::nullopt;
    std::vector<unsigned char> rd;
    if (!script.GetOp(pc, opcode, rd) || rd.size() < ROUND_DATA_FIXED) return std::nullopt;
    if (!script.GetOp(pc, opcode, data) || opcode != OP_DROP) return std::nullopt;
    if (!script.GetOp(pc, opcode, data) || opcode != OP_TRUE) return std::nullopt;
    if (pc != script.end()) return std::nullopt;
    size_t at = 0;
    const auto get = [&rd, &at](int bytes) {
        uint64_t v = 0;
        for (int i = 0; i < bytes; ++i) v |= (uint64_t)rd[at + i] << (8 * i);
        at += bytes;
        return v;
    };
    PosRound round;
    round.epoch = (uint32_t)get(4);
    round.weight = get(8);
    round.signer_weight = get(8);
    round.distributable = (int64_t)get(8);
    round.buckets = (uint16_t)get(2);
    std::copy(rd.begin() + at, rd.begin() + at + 32, round.salt.begin());
    at += 32;
    // Canonical: a power-of-two bucket count within bounds, a bitmap of exactly
    // the bytes it needs and no bit set beyond the last bucket.
    if (round.buckets == 0 || round.buckets > POS_ROUND_MAX_BUCKETS || (round.buckets & (round.buckets - 1))) return std::nullopt;
    if (round.weight == 0 || round.signer_weight > round.weight) return std::nullopt;
    if (round.distributable <= 0 || !MoneyRange(round.distributable)) return std::nullopt;
    const size_t bytes = (round.buckets + 7) / 8;
    if (rd.size() != ROUND_DATA_FIXED + bytes) return std::nullopt;
    round.paid.assign(rd.begin() + at, rd.end());
    if (round.buckets % 8 && (round.paid.back() >> (round.buckets % 8))) return std::nullopt;
    return std::make_pair(signer, round);
}

std::optional<RoundOut> RoundFromTxOut(const CTxOut& out)
{
    if (!out.nValue.IsExplicit() || !out.nAsset.IsExplicit()) return std::nullopt;
    if (out.nValue.GetAmount() <= 0) return std::nullopt;
    auto parsed = ParseRoundScript(out.scriptPubKey);
    if (!parsed) return std::nullopt;
    return RoundOut{parsed->first, out.nAsset.GetAsset(), out.nValue.GetAmount(), std::move(parsed->second)};
}

bool PosSplitV2Coin(uint32_t coin_height)
{
    return g_pos_records_v2_height > 0 && coin_height >= (uint32_t)g_pos_records_v2_height;
}

int PosRoundBucketCount(size_t participants)
{
    const size_t want = (participants + POS_ROUND_BUCKET_TARGET - 1) / POS_ROUND_BUCKET_TARGET;
    int buckets = 1;
    while ((size_t)buckets < want && buckets < POS_ROUND_MAX_BUCKETS) buckets <<= 1;
    return buckets;
}

int PosRoundBucket(const uint256& salt, const CPubKey& controller, int buckets)
{
    static const std::string tag = "SEQBKT";
    CSHA256 sha;
    sha.Write((const unsigned char*)tag.data(), tag.size());
    sha.Write(salt.begin(), salt.size());
    sha.Write(controller.data(), controller.size());
    unsigned char out[CSHA256::OUTPUT_SIZE];
    sha.Finalize(out);
    const uint32_t v = (uint32_t)out[0] | ((uint32_t)out[1] << 8) | ((uint32_t)out[2] << 16) | ((uint32_t)out[3] << 24);
    return (int)(v & (uint32_t)(buckets - 1));
}

uint256 PosRoundSalt(const std::vector<COutPoint>& sorted_pots)
{
    CHashWriter hw(SER_GETHASH, 0);
    hw << std::string("SEQRNDSALT");
    for (const COutPoint& o : sorted_pots) hw << o;
    return hw.GetSHA256();
}

std::map<CPubKey, int64_t> PosRoundBucketOwed(const CPubKey& signer, const PosRound& round, int bucket)
{
    const StakeRegistry& registry = StakeRegistry::GetInstance();
    std::map<CPubKey, int64_t> owed;
    const int64_t distributable = round.distributable - round.distributable / POS_SPLIT_RESERVE_DENOM;
    const int start = (int)std::min<int64_t>((int64_t)round.epoch * g_pos_split_epoch, std::numeric_limits<int>::max());
    for (const auto& [controller, current] : registry.ParticipantsBefore(signer, start)) {
        if (PosRoundBucket(round.salt, controller, round.buckets) != bucket) continue;
        const uint64_t weight = controller == signer ? std::min(current, round.signer_weight) : current;
        const int64_t cut = (int64_t)(((unsigned __int128)distributable * weight) / round.weight);
        if (cut >= POS_SPLIT_MIN_PAYOUT) owed[controller] = cut;
    }
    return owed;
}

std::optional<PosRoundPick> PosPickRoundBucket(const CPubKey& signer, const PosRound& round, int64_t held,
                                               const std::optional<CPubKey>& target,
                                               const std::function<bool(int, int64_t)>& relays,
                                               bool* unpayable)
{
    if (unpayable) *unpayable = false;
    // What a bucket pays, or nullopt when that is more than the round holds.
    // Summed wide: the shares of a round output stating terms of its own
    // choosing need not fit in 64 bits together.
    const auto payable = [&](const std::map<CPubKey, int64_t>& owed) -> std::optional<int64_t> {
        __int128 paid = 0;
        for (const auto& e : owed) paid += e.second;
        if (paid > held) {
            if (unpayable) *unpayable = true;
            return std::nullopt;
        }
        return (int64_t)paid;
    };
    PosRoundPick pick;
    if (target) {
        const int bucket = PosRoundBucket(round.salt, *target, round.buckets);
        if (round.IsPaid(bucket)) return std::nullopt;
        std::map<CPubKey, int64_t> owed = PosRoundBucketOwed(signer, round, bucket);
        if (!owed.count(*target)) return std::nullopt; // nothing for the target here
        const std::optional<int64_t> paid = payable(owed);
        if (!paid || *paid == 0) return std::nullopt;
        pick.bucket = bucket;
        pick.owed = std::move(owed);
        pick.paid = *paid;
        return pick;
    }
    // The bucket owed the most, preferring one whose payment relays. Shares do
    // not depend on the order buckets are paid in.
    bool best_relays = false;
    for (int b = 0; b < round.buckets; ++b) {
        if (round.IsPaid(b)) continue;
        std::map<CPubKey, int64_t> owed = PosRoundBucketOwed(signer, round, b);
        if (owed.empty()) continue;
        const std::optional<int64_t> paid = payable(owed);
        if (!paid || *paid == 0) continue;
        const bool r = relays(b, *paid);
        if (pick.bucket < 0 || (r && !best_relays) || (r == best_relays && *paid > pick.paid)) {
            pick.bucket = b;
            pick.owed = std::move(owed);
            pick.paid = *paid;
            best_relays = r;
        }
    }
    if (pick.bucket < 0) return std::nullopt;
    return pick;
}

PosPotShares PosComputePotShares(const CPubKey& signer,
                                 const std::vector<std::tuple<CAsset, int64_t, int>>& pot_inputs)
{
    const StakeRegistry& registry = StakeRegistry::GetInstance();
    PosPotShares shares;
    for (const auto& [asset, value, height] : pot_inputs) {
        shares.swept[asset] += value;
        // 1% of every pot input is reserved to fund the claim itself (the fee,
        // and the claimer's margin, both bounded by the withhold cap). Shares
        // are computed over the remaining 99%; whatever of the reserve the
        // claim does not spend rolls back into the fresh pot.
        const int64_t distributable = value - value / POS_SPLIT_RESERVE_DENOM;
        // The participant set is PER POT OUTPUT, by its creation height: a
        // delegator earns exactly from the blocks produced while its weight
        // stood behind the pool, and someone who delegates one block before a
        // claim is eligible for precisely the pots created after they arrived,
        // which is none of these.
        std::map<CPubKey, uint64_t> participants = registry.ParticipantsBefore(signer, height);
        // The participant cap (POS_SPLIT_MAX_PARTICIPANTS), by the pot's own
        // creation height, so the set stays a pure function of the UTXO set.
        if (g_pos_hardening_height > 0 && height >= g_pos_hardening_height &&
            participants.size() > POS_SPLIT_MAX_PARTICIPANTS) {
            std::vector<std::pair<CPubKey, uint64_t>> ranked(participants.begin(), participants.end());
            std::sort(ranked.begin(), ranked.end(), [](const auto& a, const auto& b) {
                if (a.second != b.second) return a.second > b.second;
                return a.first < b.first;
            });
            ranked.resize(POS_SPLIT_MAX_PARTICIPANTS);
            participants = std::map<CPubKey, uint64_t>(ranked.begin(), ranked.end());
        }
        uint64_t total = 0;
        for (const auto& e : participants) total += e.second;
        if (total == 0) continue; // nobody eligible: this input's value rolls
        for (const auto& e : participants) {
            // 128-bit intermediate: value (up to 2^51 atoms) times weight (up
            // to the same) overflows 64 bits comfortably.
            const int64_t cut = (int64_t)(((unsigned __int128)distributable * e.second) / total);
            if (cut > 0) shares.owed[e.first][asset] += cut;
        }
    }
    return shares;
}

//! A coin still in the mempool (CCoinsViewMemPool reports this height).
static constexpr uint32_t POS_COIN_UNCONFIRMED = 0x7FFFFFFF;

//! SEQUENTIA split payouts, second generation: a claim spending rounds and
//! pots created at or above pos_records_v2_height. See PosRound and
//! doc/sequentia/split-payouts-design.md.
//!
//! The pots it sweeps, grouped by (epoch, asset), each become a new round;
//! every round, new or spent, pays exactly one more bucket. A round that still
//! has unpaid buckets continues in a round output with the same identity and
//! that one bit added; one whose last bucket this claim pays closes, and what
//! it leaves goes back into a pot. Each round may give up at most 1/99 of what
//! it delivers towards the fee and the claimer's margin, and the claim as a
//! whole stays under the first generation's withhold cap.
static bool CheckPosPotClaimV2(const CTransaction& tx, const std::vector<Coin>& spent_coins, std::string& reason)
{
    struct Work {
        CAsset asset;
        PosRound round;              //!< before this claim (new: no bucket paid)
        int64_t in_value{0};
        bool fresh{false};
        bool repot_only{false};      //!< nobody to pay: the value goes back into a pot
        std::vector<COutPoint> pots; //!< fresh rounds: the pots they are made of
        int bucket{-1};              //!< the bucket this claim pays
        bool closing{false};         //!< no round output: its last bucket is paid now
        int64_t out_value{0};
        std::map<CPubKey, int64_t> owed;
    };
    std::optional<CPubKey> signer;
    std::map<std::tuple<uint32_t, CAsset, uint256>, Work> spent_rounds;
    std::map<std::pair<uint32_t, CAsset>, Work> fresh;
    std::map<CAsset, int64_t> external;
    const auto one_pool = [&](const CPubKey& s) {
        if (signer && *signer != s) {
            reason = "claim sweeps pots of two different pools";
            return false;
        }
        signer = s;
        return true;
    };
    for (size_t i = 0; i < spent_coins.size() && i < tx.vin.size(); ++i) {
        const Coin& coin = spent_coins[i];
        if (coin.IsSpent()) continue;
        if (auto r = RoundFromTxOut(coin.out); r && PosSplitV2Coin(coin.nHeight)) {
            if (!one_pool(r->signer)) return false;
            const auto key = std::make_tuple(r->round.epoch, r->asset, r->round.salt);
            if (spent_rounds.count(key)) {
                reason = "claim spends two rounds with one identity";
                return false;
            }
            Work& w = spent_rounds[key];
            w.asset = r->asset;
            w.round = r->round;
            w.in_value = r->value;
        } else if (auto pot = PotFromTxOut(coin.out)) {
            if (!PosSplitV2Coin(coin.nHeight)) {
                reason = "claim mixes first- and second-generation pots";
                return false;
            }
            // A pot's epoch is its block's: one still in the mempool has none yet.
            if (coin.nHeight >= POS_COIN_UNCONFIRMED) {
                reason = "claim sweeps an unconfirmed pot";
                return false;
            }
            if (!one_pool(pot->signer)) return false;
            const uint32_t epoch = coin.nHeight / (uint32_t)g_pos_split_epoch;
            Work& w = fresh[{epoch, pot->asset}];
            w.asset = pot->asset;
            w.fresh = true;
            w.round.epoch = epoch;
            w.in_value += pot->value;
            w.pots.push_back(tx.vin[i].prevout);
        } else {
            if (!coin.out.nValue.IsExplicit() || !coin.out.nAsset.IsExplicit()) {
                reason = "claim spends a blinded input";
                return false;
            }
            external[coin.out.nAsset.GetAsset()] += coin.out.nValue.GetAmount();
        }
    }
    if (!signer) return true;
    const StakeRegistry& registry = StakeRegistry::GetInstance();

    // New rounds: who stood behind the pool when the epoch began, as the
    // registry stands now (a pure function of the UTXO set).
    for (auto& [key, w] : fresh) {
        if (!MoneyRange(w.in_value)) {
            reason = "claim sweeps more than MAX_MONEY in one asset";
            return false;
        }
        const int start = (int)std::min<int64_t>((int64_t)w.round.epoch * g_pos_split_epoch, std::numeric_limits<int>::max());
        const std::map<CPubKey, uint64_t> members = registry.ParticipantsBefore(*signer, start);
        uint64_t total = 0;
        for (const auto& e : members) total += e.second;
        std::sort(w.pots.begin(), w.pots.end());
        w.round.salt = PosRoundSalt(w.pots);
        if (total == 0) {
            w.repot_only = true;
            continue;
        }
        w.round.weight = total;
        w.round.signer_weight = members.count(*signer) ? members.at(*signer) : 0;
        w.round.distributable = w.in_value;
        w.round.buckets = (uint16_t)PosRoundBucketCount(members.size());
        w.round.paid.assign((w.round.buckets + 7) / 8, 0);
    }

    // Round and pot outputs. A round output continues one round of this claim,
    // with the same identity and exactly one more bucket paid.
    std::vector<bool> taken(tx.vout.size(), false);
    std::map<CAsset, int64_t> pot_out;
    std::map<CAsset, int> pot_count;
    for (size_t n = 0; n < tx.vout.size(); ++n) {
        const CTxOut& out = tx.vout[n];
        if (out.IsFee()) continue;
        if (!out.nValue.IsExplicit() || !out.nAsset.IsExplicit()) {
            reason = "claim creates a blinded output";
            return false;
        }
        if (auto r = RoundFromTxOut(out)) {
            if (r->signer != *signer) {
                reason = "claim creates a round for a different pool";
                return false;
            }
            Work* w = nullptr;
            auto sit = spent_rounds.find({r->round.epoch, r->asset, r->round.salt});
            if (sit != spent_rounds.end()) w = &sit->second;
            auto fit = fresh.find({r->round.epoch, r->asset});
            if (!w && fit != fresh.end() && !fit->second.repot_only && fit->second.round.salt == r->round.salt) w = &fit->second;
            if (!w || w->bucket >= 0) {
                reason = "claim creates a round output that continues no round of the claim, or one twice";
                return false;
            }
            if (r->round.weight != w->round.weight || r->round.signer_weight != w->round.signer_weight ||
                r->round.distributable != w->round.distributable ||
                r->round.buckets != w->round.buckets) {
                reason = "claim changes a round's terms";
                return false;
            }
            int added = -1;
            for (int b = 0; b < w->round.buckets; ++b) {
                const bool before = w->round.IsPaid(b), after = r->round.IsPaid(b);
                if (before && !after) {
                    reason = "claim marks a paid bucket unpaid";
                    return false;
                }
                if (!before && after) {
                    if (added >= 0) {
                        reason = "claim pays two buckets of one round";
                        return false;
                    }
                    added = b;
                }
            }
            if (added < 0) {
                reason = "claim continues a round without paying a bucket of it";
                return false;
            }
            if (r->round.Unpaid() == 0) {
                reason = "claim keeps a fully paid round; it must close into a pot";
                return false;
            }
            w->bucket = added;
            w->out_value = r->value;
            taken[n] = true;
        } else if (auto pot = ParsePotScript(out.scriptPubKey)) {
            if (*pot != *signer) {
                reason = "claim re-pots value under a different pool";
                return false;
            }
            if (++pot_count[out.nAsset.GetAsset()] > 1) {
                reason = "claim creates two pot outputs in one asset";
                return false;
            }
            pot_out[out.nAsset.GetAsset()] += out.nValue.GetAmount();
            taken[n] = true;
        }
    }

    // What each round pays, and what it must keep.
    std::map<CAsset, int64_t> need_pot;
    std::map<CPubKey, std::map<CAsset, int64_t>> owed;
    std::vector<Work*> all;
    for (auto& e : spent_rounds) all.push_back(&e.second);
    for (auto& e : fresh) all.push_back(&e.second);
    for (Work* w : all) {
        if (w->repot_only) {
            need_pot[w->asset] += w->in_value;
            continue;
        }
        if (w->bucket < 0) {
            // No round output: this claim pays its last unpaid bucket.
            if (w->round.Unpaid() != 1) {
                reason = "claim drops a round that still has more than one bucket to pay";
                return false;
            }
            for (int b = 0; b < w->round.buckets; ++b) {
                if (!w->round.IsPaid(b)) w->bucket = b;
            }
            w->closing = true;
        }
        int64_t paid = 0;
        for (const auto& [controller, cut] : PosRoundBucketOwed(*signer, w->round, w->bucket)) {
            owed[controller][w->asset] += cut;
            paid += cut;
        }
        if (paid > w->in_value) {
            reason = "claim pays a bucket more than its round holds";
            return false;
        }
        const int64_t keep = w->in_value - paid - paid / POS_SPLIT_WITHHOLD_RATIO;
        if (w->closing) {
            need_pot[w->asset] += keep;
        } else if (w->out_value < keep) {
            reason = strprintf("claim leaves a round %d of the %d it must keep", w->out_value, keep);
            return false;
        }
    }
    for (const auto& [asset, need] : need_pot) {
        const int64_t got = pot_out.count(asset) ? pot_out.at(asset) : 0;
        if (got < need) {
            reason = strprintf("claim re-pots %d of the %d a closing round leaves", got, need);
            return false;
        }
    }

    // Every delegator of a paid bucket is paid exactly what it is owed, at the
    // P2WPKH of its controller key; nobody else is paid at those scripts.
    std::map<CScript, CPubKey> payee;
    for (const auto& e : owed) payee[GetScriptForDestination(WitnessV0KeyHash(e.first.GetID()))] = e.first;
    std::map<CAsset, int64_t> fee, keeper, delivered;
    std::map<CPubKey, std::map<CAsset, int64_t>> paid_to;
    for (size_t n = 0; n < tx.vout.size(); ++n) {
        if (taken[n]) continue;
        const CTxOut& out = tx.vout[n];
        if (out.IsFee()) {
            fee[out.nAsset.GetAsset()] += out.nValue.GetAmount();
            continue;
        }
        const CAsset asset = out.nAsset.GetAsset();
        auto pit = payee.find(out.scriptPubKey);
        if (pit != payee.end()) {
            paid_to[pit->second][asset] += out.nValue.GetAmount();
            delivered[asset] += out.nValue.GetAmount();
        } else {
            keeper[asset] += out.nValue.GetAmount();
        }
    }
    for (const auto& [controller, by_asset] : owed) {
        for (const auto& [asset, amount] : by_asset) {
            const auto pit = paid_to.find(controller);
            const int64_t got = (pit != paid_to.end() && pit->second.count(asset)) ? pit->second.at(asset) : 0;
            if (got != amount) {
                reason = strprintf("claim pays a delegator %d of the %d it is owed", got, amount);
                return false;
            }
        }
    }
    for (const auto& [controller, by_asset] : paid_to) {
        for (const auto& e : by_asset) {
            if (!owed.at(controller).count(e.first)) {
                reason = "claim pays a delegator in an asset it is not owed";
                return false;
            }
        }
    }

    // The first generation's withhold cap, per asset the claim touches.
    std::set<CAsset> assets;
    for (Work* w : all) assets.insert(w->asset);
    for (const CAsset& asset : assets) {
        const int64_t ext = external.count(asset) ? external.at(asset) : 0;
        const int64_t withheld_raw = (fee.count(asset) ? fee.at(asset) : 0) + (keeper.count(asset) ? keeper.at(asset) : 0) - ext;
        const int64_t withheld = withheld_raw > 0 ? withheld_raw : 0;
        const int64_t got = delivered.count(asset) ? delivered.at(asset) : 0;
        if (withheld * POS_SPLIT_WITHHOLD_RATIO > got) {
            reason = strprintf("claim withholds %d against %d delivered; the cap is 1/%d",
                               withheld, got, POS_SPLIT_WITHHOLD_RATIO);
            return false;
        }
    }
    return true;
}

bool CheckPosPotClaim(const CTransaction& tx, const std::vector<Coin>& spent_coins,
                      int spend_height, std::string& reason)
{
    // From pos_records_v2_height, a claim that touches a second-generation pot
    // or round follows the second generation's rules (CheckPosPotClaimV2).
    if (g_pos_records_v2_height > 0 && spend_height >= g_pos_records_v2_height) {
        for (const Coin& coin : spent_coins) {
            if (coin.IsSpent() || !PosSplitV2Coin(coin.nHeight)) continue;
            if (PotFromTxOut(coin.out) || RoundFromTxOut(coin.out)) {
                return CheckPosPotClaimV2(tx, spent_coins, reason);
            }
        }
    }
    // 1) Which inputs are pots. A transaction spending none is not a claim and
    //    none of this applies to it.
    std::optional<CPubKey> signer;
    std::vector<std::tuple<CAsset, int64_t, int>> pot_inputs;
    std::map<CAsset, int64_t> external; // the claimer's own coins, per asset
    for (size_t i = 0; i < spent_coins.size() && i < tx.vin.size(); ++i) {
        const Coin& coin = spent_coins[i];
        if (coin.IsSpent()) continue; // absent undo data; not ours to judge
        if (auto pot = PotFromTxOut(coin.out)) {
            if (signer && *signer != pot->signer) {
                reason = "claim sweeps pots of two different pools";
                return false;
            }
            signer = pot->signer;
            pot_inputs.emplace_back(pot->asset, pot->value, (int)coin.nHeight);
        } else {
            // Tallied after this loop, once we know whether this is a claim
            // at all: a blinded input could smuggle value past the withhold
            // cap, so a claim may not have any.
            if (coin.out.nValue.IsExplicit() && coin.out.nAsset.IsExplicit()) {
                external[coin.out.nAsset.GetAsset()] += coin.out.nValue.GetAmount();
            }
        }
    }
    if (!signer) return true;
    // Re-check: every non-pot input must have been explicit (the early inputs
    // were scanned before we knew this was a claim).
    for (size_t i = 0; i < spent_coins.size() && i < tx.vin.size(); ++i) {
        const Coin& coin = spent_coins[i];
        if (coin.IsSpent()) continue;
        if (PotFromTxOut(coin.out)) continue;
        if (!coin.out.nValue.IsExplicit() || !coin.out.nAsset.IsExplicit()) {
            reason = "claim spends a blinded input";
            return false;
        }
    }

    const PosPotShares shares = PosComputePotShares(*signer, pot_inputs);

    // 2) Classify every output. All must be explicit: a blinded output could
    //    hide who was really paid.
    std::map<CAsset, int64_t> fee, keeper, repot, paid;
    std::map<CAsset, int> repot_count;
    // scriptPubKey -> (controller, asset->owed) for exact-match tests
    std::map<CPubKey, CScript> payout_script;
    for (const auto& e : shares.owed) {
        payout_script[e.first] = GetScriptForDestination(WitnessV0KeyHash(e.first.GetID()));
    }
    std::map<CPubKey, std::map<CAsset, int64_t>> paid_to;
    for (const CTxOut& out : tx.vout) {
        if (out.IsFee()) {
            fee[out.nAsset.GetAsset()] += out.nValue.GetAmount();
            continue;
        }
        if (!out.nValue.IsExplicit() || !out.nAsset.IsExplicit()) {
            reason = "claim creates a blinded output";
            return false;
        }
        const CAsset asset = out.nAsset.GetAsset();
        const int64_t value = out.nValue.GetAmount();
        if (auto pot = ParsePotScript(out.scriptPubKey)) {
            if (*pot != *signer) {
                reason = "claim re-pots value under a different pool";
                return false;
            }
            if (++repot_count[asset] > 1) {
                reason = "claim creates two pot outputs in one asset";
                return false;
            }
            repot[asset] += value;
            continue;
        }
        // A delegator's payout slot: the P2WPKH of a controller this claim
        // owes. The match is by script, so the claimer cannot route its own
        // margin through a delegator's address either.
        bool matched = false;
        for (const auto& e : payout_script) {
            if (out.scriptPubKey == e.second) {
                paid_to[e.first][asset] += value;
                paid[asset] += value;
                matched = true;
                break;
            }
        }
        if (!matched) keeper[asset] += value;
    }

    // 3) Every delegator owed a payable amount is paid exactly that; nobody is
    //    paid anything else. Sub-threshold shares stay in the pot (the repot
    //    output), where they accumulate for the next claim instead of being
    //    rounded away every block.
    for (const auto& d : shares.owed) {
        for (const auto& a : d.second) {
            const int64_t owed = a.second;
            const auto pit = paid_to.find(d.first);
            const int64_t got = (pit != paid_to.end() && pit->second.count(a.first)) ? pit->second.at(a.first) : 0;
            if (owed >= POS_SPLIT_MIN_PAYOUT) {
                if (got != owed) {
                    reason = strprintf("claim pays a delegator %d of the %d it is owed", got, owed);
                    return false;
                }
            } else if (got != 0) {
                reason = "claim pays a delegator more than its share";
                return false;
            }
        }
    }
    for (const auto& pt : paid_to) {
        for (const auto& a : pt.second) {
            if (!shares.owed.count(pt.first) || !shares.owed.at(pt.first).count(a.first)) {
                reason = "claim pays a delegator in an asset it is not owed";
                return false;
            }
        }
    }

    // 4) The withhold cap, per swept asset: fee plus the claimer's margin, net
    //    of coins the claimer brought, may not exceed 1/99 of what delegators
    //    actually received. This single invariant is the claim interval, the
    //    keeper bound and the anti-grief rule at once: burning the pot requires
    //    delivering 99 times the burn.
    for (const auto& sw : shares.swept) {
        const CAsset& asset = sw.first;
        const int64_t ext = external.count(asset) ? external.at(asset) : 0;
        const int64_t withheld_raw = (fee.count(asset) ? fee.at(asset) : 0)
                                   + (keeper.count(asset) ? keeper.at(asset) : 0) - ext;
        const int64_t withheld = withheld_raw > 0 ? withheld_raw : 0;
        const int64_t delivered = paid.count(asset) ? paid.at(asset) : 0;
        if (withheld * POS_SPLIT_WITHHOLD_RATIO > delivered) {
            reason = strprintf("claim withholds %d against %d delivered; the cap is 1/%d",
                               withheld, delivered, POS_SPLIT_WITHHOLD_RATIO);
            return false;
        }
    }
    return true;
}

std::optional<PosClaimTake> PosPlanClaimTake(int64_t fee, int64_t cap, int64_t margin_dust, int64_t rounds_room,
                                             int64_t pot, int64_t pot_room, int64_t pot_dust)
{
    // Amounts are never negative; a caller that computed one is refused rather
    // than planned for. With every input in [0, INT64_MAX], the only sums that
    // can overflow are the two range tops below, which saturate: they are only
    // ever compared with `fee` and bounded by `cap`, both at most INT64_MAX, so
    // saturating changes no result. Every difference below is of two
    // nonnegative values, or of `best` and `fee` once best >= fee.
    if (fee < 0 || cap < 0 || margin_dust < 0 || rounds_room < 0 || pot < 0 || pot_room < 0 || pot_dust < 0) {
        return std::nullopt;
    }
    // The total taken is what the pot gives up plus anything from 0 to
    // rounds_room from the rounds. The pot either keeps at least its dust
    // threshold (and never nothing: an output of 0 is not worth making) or,
    // when the rules allow the claim all of it, gives it all up and goes. Two
    // ranges of totals are therefore possible, and the cap bounds both.
    const int64_t pot_floor = std::max<int64_t>(pot_dust, 1);
    const int64_t partial = pot > 0 ? std::min(pot_room, pot - pot_floor) : 0;
    const bool may_drop = pot > 0 && pot_room >= pot;
    std::vector<std::pair<int64_t, int64_t>> ranges;
    if (partial >= 0) ranges.emplace_back(0, SaturatingAdd(partial, rounds_room));
    if (may_drop) ranges.emplace_back(pot, SaturatingAdd(pot, rounds_room));
    int64_t best = -1;
    for (const auto& [lo, hi] : ranges) {
        if (lo <= cap) best = std::max(best, std::min(hi, cap));
    }
    if (best < fee) return std::nullopt;

    PosClaimTake take;
    int64_t total;
    if (best - fee >= margin_dust) {
        total = best;
        take.fee = fee;
        take.margin = best - fee;
    } else {
        // Too little beyond the fee for a margin. Take the fee alone where that
        // is possible, which leaves the rest to the delegators; else the least
        // above it, which is the whole pot when the fee would leave it below
        // dust. What that takes beyond the fee, less than a margin's dust
        // threshold, goes to the fee.
        total = -1;
        for (const auto& [lo, hi] : ranges) {
            const int64_t at = std::max(lo, fee);
            if (hi >= fee && at <= cap && (total < 0 || at < total)) total = at;
        }
        take.fee = total;
    }
    take.from_pot = (may_drop && total >= pot) ? pot : std::min(total, std::max<int64_t>(partial, 0));
    take.from_rounds = total - take.from_pot;
    return take;
}

int64_t PosClaimInputWeight()
{
    return (int64_t)::GetSerializeSize(CTxIn(COutPoint(uint256(), 0)), PROTOCOL_VERSION) * WITNESS_SCALE_FACTOR;
}

int64_t PosClaimOutputWeight(const CAsset& asset, const CScript& script)
{
    return (int64_t)::GetSerializeSize(CTxOut(asset, 1, script), PROTOCOL_VERSION) * WITNESS_SCALE_FACTOR;
}

int64_t PosClaimFixedWeight()
{
    // The empty transaction's counts take a byte each; up to 65,535 they take
    // three, two more each.
    return GetTransactionWeight(CTransaction(CMutableTransaction())) + 4 * WITNESS_SCALE_FACTOR +
           PosClaimOutputWeight(CAsset(), CScript()) +
           PosClaimOutputWeight(CAsset(), CScript() << OP_1 << std::vector<unsigned char>(WITNESS_V1_TAPROOT_SIZE, 0));
}

size_t PosClaimMaxPots(int64_t max_weight)
{
    return max_weight > 0 ? (size_t)(max_weight / 2 / PosClaimInputWeight()) : 0;
}

void PosSortPotsOldestFirst(std::vector<std::pair<COutPoint, PosPotRef>>& pots)
{
    std::sort(pots.begin(), pots.end(), [](const auto& a, const auto& b) {
        return std::tie(a.second.height, a.first) < std::tie(b.second.height, b.first);
    });
}

void PosSortPotsByWorth(std::vector<std::pair<COutPoint, PosPotRef>>& pots,
                        const std::function<int64_t(const PosPotRef&)>& worth)
{
    // Each pot's worth once (it may cost a lookup), then the pots in its order.
    std::vector<std::pair<int64_t, std::pair<COutPoint, PosPotRef>>> ranked;
    ranked.reserve(pots.size());
    for (auto& pot : pots) ranked.emplace_back(worth(pot.second), std::move(pot));
    std::sort(ranked.begin(), ranked.end(), [](const auto& a, const auto& b) {
        if (a.first != b.first) return a.first > b.first;
        return std::tie(a.second.second.height, a.second.first) < std::tie(b.second.second.height, b.second.first);
    });
    pots.clear();
    for (auto& e : ranked) pots.push_back(std::move(e.second));
}

void PosKeepOldestPots(std::vector<std::pair<COutPoint, PosPotRef>>& pots, size_t max_pots)
{
    PosSortPotsOldestFirst(pots);
    if (pots.size() > max_pots) pots.resize(max_pots);
}

void PosKeepLargestPots(std::vector<std::pair<COutPoint, PosPotRef>>& pots, size_t max_pots)
{
    PosSortPotsByWorth(pots, [](const PosPotRef& ref) { return ref.value; });
    if (pots.size() > max_pots) pots.resize(max_pots);
    PosSortPotsOldestFirst(pots);
}

PosClaimPots PosSelectClaimPotsV1(const CPubKey& signer, const std::vector<std::pair<COutPoint, PosPotRef>>& pots,
                                  int64_t max_weight, size_t max_pots)
{
    const int64_t input_weight = PosClaimInputWeight();
    const CScript pot_script = BuildPotScript(signer);
    PosClaimPots sel;
    sel.weight = PosClaimFixedWeight();
    std::map<CPubKey, std::map<CAsset, int64_t>> owed; // over the pots taken
    std::set<CAsset> swept;
    for (const auto& pot : pots) {
        // A pot adds an input, at most a pot output and a payment per
        // delegator, so no weight below comes near overflow, whatever
        // `max_weight` is; shares are summed saturating.
        const int64_t room = max_weight - sel.weight;
        if (sel.taken.size() >= max_pots || room < input_weight) break;
        const PosPotRef& ref = pot.second;
        const PosPotShares shares = PosComputePotShares(signer, {std::make_tuple(ref.asset, ref.value, ref.height)});
        int64_t add = input_weight;
        if (!swept.count(ref.asset)) add += PosClaimOutputWeight(ref.asset, pot_script);
        for (const auto& [controller, by_asset] : shares.owed) {
            if (add > room) break;
            const auto known = owed.find(controller);
            for (const auto& [asset, cut] : by_asset) {
                int64_t before = 0;
                if (known != owed.end()) {
                    const auto it = known->second.find(asset);
                    if (it != known->second.end()) before = it->second;
                }
                // A share that reaches the minimum with this pot is a new payment.
                if (before < POS_SPLIT_MIN_PAYOUT && SaturatingAdd(before, cut) >= POS_SPLIT_MIN_PAYOUT) {
                    add += PosClaimOutputWeight(asset, GetScriptForDestination(WitnessV0KeyHash(controller.GetID())));
                }
            }
        }
        if (add > room) continue; // the next claim, or none, can take it
        sel.weight += add;
        swept.insert(ref.asset);
        for (const auto& [controller, by_asset] : shares.owed) {
            for (const auto& [asset, cut] : by_asset) {
                int64_t& sum = owed[controller][asset];
                sum = SaturatingAdd(sum, cut);
            }
        }
        sel.taken.push_back(pot);
    }
    PosSortPotsOldestFirst(sel.taken);
    return sel;
}

PosClaimSelection PosSelectClaimRounds(const std::vector<PosClaimRound>& rounds, const std::set<CAsset>& fee_assets,
                                       int64_t max_weight, size_t max_rounds, bool fee_first)
{
    const int64_t input_weight = PosClaimInputWeight();
    // What round `r` adds to a claim of `weight` whose shared outputs are
    // `counted`, its shared outputs new to the claim put in `outputs`; nullopt
    // when that takes the claim past `max_weight`. `add` never passes `room` by
    // more than one output's weight, so no sum below can overflow.
    const auto adds = [&](const PosClaimRound& r, int64_t weight, const std::set<std::pair<CAsset, CScript>>& counted,
                          std::set<std::pair<CAsset, CScript>>& outputs) -> std::optional<int64_t> {
        const int64_t room = max_weight - weight;
        if (room < 0 || r.inputs > (uint64_t)(room / input_weight)) return std::nullopt;
        int64_t add = (int64_t)r.inputs * input_weight;
        for (const auto& out : r.shared) {
            if (counted.count(out) || !outputs.insert(out).second) continue;
            add += PosClaimOutputWeight(out.first, out.second);
            if (add > room) return std::nullopt;
        }
        for (const auto& out : r.own) {
            add += PosClaimOutputWeight(out.first, out.second);
            if (add > room) return std::nullopt;
        }
        return add;
    };
    std::vector<bool> held(rounds.size(), false);
    // The round of `fee_assets` with the most room that relays and fits on its
    // own (the first of those with as much), for a claim to take first.
    const auto fee_round = [&]() -> std::optional<size_t> {
        std::optional<size_t> best;
        if (max_rounds == 0) return best;
        for (size_t i = 0; i < rounds.size(); ++i) {
            const PosClaimRound& r = rounds[i];
            if (held[i] || !r.relays || !fee_assets.count(r.asset)) continue;
            std::set<std::pair<CAsset, CScript>> outputs;
            if (!adds(r, PosClaimFixedWeight(), {}, outputs)) continue;
            if (!best || r.paid / POS_SPLIT_WITHHOLD_RATIO > rounds[*best].paid / POS_SPLIT_WITHHOLD_RATIO) best = i;
        }
        return best;
    };
    std::optional<size_t> first;
    bool first_chosen = false;
    if (fee_first) {
        first = fee_round();
        first_chosen = true;
    }
    PosClaimSelection sel;
    while (true) {
        // The rounds that fit: the first round, if there is one, then the
        // others in order.
        sel.taken.clear();
        sel.left_out = 0;
        sel.weight = PosClaimFixedWeight();
        std::set<std::pair<CAsset, CScript>> counted;
        const auto take = [&](size_t i) {
            std::set<std::pair<CAsset, CScript>> outputs; // shared outputs new to the claim
            const std::optional<int64_t> add = sel.taken.size() < max_rounds
                                                   ? adds(rounds[i], sel.weight, counted, outputs)
                                                   : std::nullopt;
            if (!add) {
                ++sel.left_out; // the next claim can pay it
                return;
            }
            sel.weight += *add;
            counted.insert(outputs.begin(), outputs.end());
            sel.taken.push_back(i);
        };
        if (first) take(*first);
        for (size_t i = 0; i < rounds.size(); ++i) {
            if (!held[i] && i != first) take(i);
        }
        std::sort(sel.taken.begin(), sel.taken.end());

        // The fee asset: the accepted one with the most room.
        sel.fee_asset.reset();
        sel.fee_room = -1;
        sel.delivered.clear();
        std::map<CAsset, int64_t> allowance;
        for (const size_t i : sel.taken) {
            const PosClaimRound& r = rounds[i];
            sel.delivered[r.asset] = SaturatingAdd(sel.delivered[r.asset], r.paid);
            allowance[r.asset] = SaturatingAdd(allowance[r.asset], r.paid / POS_SPLIT_WITHHOLD_RATIO);
        }
        for (const auto& [asset, amount] : sel.delivered) {
            if (!fee_assets.count(asset)) continue;
            const int64_t room = std::min(amount / POS_SPLIT_WITHHOLD_RATIO, allowance[asset]);
            if (room > sel.fee_room) {
                sel.fee_room = room;
                sel.fee_asset = asset;
            }
        }
        if (!sel.fee_asset) {
            // None of the rounds taken is in an accepted asset: take one that
            // is first, if any fits, and the others beside it. That round
            // relays, so it is never held back, and the claim has a fee asset.
            if (first_chosen) return sel;
            first = fee_round();
            first_chosen = true;
            if (!first) return sel;
            continue;
        }

        // A round that would continue in the fee asset below its dust
        // threshold is held back, and the rounds are chosen again.
        bool again = false;
        for (const size_t i : sel.taken) {
            if (rounds[i].asset == *sel.fee_asset && !rounds[i].relays) {
                held[i] = true;
                ++sel.held_back;
                again = true;
            }
        }
        if (!again) return sel;
    }
}

//! A uniform 64-bit draw from the block's election seed, domain-separated by tag.
static uint64_t PayoutDraw(const uint256& seed, const std::string& tag)
{
    CSHA256 sha;
    sha.Write(seed.begin(), seed.size());
    sha.Write((const unsigned char*)tag.data(), tag.size());
    unsigned char out[CSHA256::OUTPUT_SIZE];
    sha.Finalize(out);
    uint64_t v = 0;
    for (int i = 0; i < 8; ++i) v |= (uint64_t)out[i] << (8 * i);
    return v;
}

CScript PosRequiredCoinbaseScript(const CPubKey& leader, int64_t height, const uint256& seed)
{
    const StakeRegistry& registry = StakeRegistry::GetInstance();
    const auto policy = registry.PayoutFor(leader, height);
    if (!policy) return PosLeaderFeeScript(leader);   // no committed policy

    if (policy->mode == PosPayoutMode::DIRECT) return policy->script;

    // SPLIT: the reward goes into the pool's pot, to be distributed by a claim
    // in exact proportion to lent weight. Commission reuses the lottery's own
    // mechanism -- a bp/10000 chance, drawn from the unbiasable seed, that the
    // block pays the leader instead -- which is exact in expectation and keeps
    // the coinbase a single required script.
    if (policy->mode == PosPayoutMode::SPLIT) {
        if (policy->commission_bp > 0 &&
            PayoutDraw(seed, "seqpay:commission") % POS_COMMISSION_DENOM < policy->commission_bp) {
            return PosLeaderFeeScript(leader);
        }
        return BuildPotScript(leader);
    }

    // LOTTERY: draw one participant, weighted by the stake it lent this signer.
    // The seed is SHA256(parent Bitcoin anchor hash || height) -- supplied by
    // Bitcoin's proof of work -- so the leader cannot grind the outcome.
    if (policy->commission_bp > 0 &&
        PayoutDraw(seed, "seqpay:commission") % POS_COMMISSION_DENOM < policy->commission_bp) {
        return PosLeaderFeeScript(leader);
    }
    const std::map<CPubKey, uint64_t> participants = registry.ParticipantsFor(leader);
    uint64_t total = 0;
    for (const auto& e : participants) total += e.second;
    if (total == 0) return PosLeaderFeeScript(leader); // nothing staked; pay the leader

    uint64_t ticket = PayoutDraw(seed, "seqpay:winner") % total;
    for (const auto& e : participants) { // std::map iteration: deterministic order
        if (ticket < e.second) return PosLeaderFeeScript(e.first);
        ticket -= e.second;
    }
    return PosLeaderFeeScript(leader); // unreachable: ticket < total
}

//! Decode a script number's little-endian sign-magnitude encoding to int64.
//! CScriptNum::getint() saturates at INT_MAX, which would silently corrupt a
//! locktime past 2038, so decode the full width here. The caller must already
//! have validated minimality (by constructing a CScriptNum).
static int64_t StakeDecodeScriptInt64(const std::vector<unsigned char>& vch)
{
    if (vch.empty()) return 0;
    int64_t result = 0;
    for (size_t i = 0; i != vch.size(); ++i) result |= static_cast<int64_t>(vch[i]) << (8 * i);
    if (vch.back() & 0x80) {
        return -(static_cast<int64_t>(result & ~(int64_t{0x80} << (8 * (vch.size() - 1)))));
    }
    return result;
}

std::optional<ParsedStake> ParseStakeScriptFull(const CScript& script)
{
    CScript::const_iterator pc = script.begin();
    opcodetype opcode;
    std::vector<unsigned char> data;

    // <csv>: an OP_1..OP_16 smallint or a minimal CScriptNum push, carrying a
    // BIP68 relative-locktime value — either height-based (no type flag) or
    // time-based (CTxIn::SEQUENCE_LOCKTIME_TYPE_FLAG set, 512-second units).
    if (!script.GetOp(pc, opcode, data)) return std::nullopt;
    int64_t csv = -1;
    if (opcode >= OP_1 && opcode <= OP_16) {
        csv = (int)opcode - (int)(OP_1 - 1);
    } else if (!data.empty() && data.size() <= 4) {
        try {
            csv = CScriptNum(data, /*fRequireMinimal=*/true).getint();
        } catch (const scriptnum_error&) {
            return std::nullopt;
        }
    } else {
        return std::nullopt;
    }
    if (csv < 1) return std::nullopt; // must be a positive relative lock
    // Canonical for staking: only the type flag and the 16-bit value may be
    // set (no disable flag, no stray reserved bits) — so the encoding is
    // unambiguous across nodes.
    const uint32_t allowed = CTxIn::SEQUENCE_LOCKTIME_TYPE_FLAG | CTxIn::SEQUENCE_LOCKTIME_MASK;
    if ((uint64_t)csv & ~(uint64_t)allowed) return std::nullopt;
    if ((csv & CTxIn::SEQUENCE_LOCKTIME_MASK) == 0) return std::nullopt; // value must be non-zero

    if (!script.GetOp(pc, opcode, data) || opcode != OP_CHECKSEQUENCEVERIFY) return std::nullopt;
    if (!script.GetOp(pc, opcode, data) || opcode != OP_DROP) return std::nullopt;
    if (!script.GetOp(pc, opcode, data)) return std::nullopt;
    // Optional committee registration: a 48-byte push here is the BLS pubkey
    // (a staking pubkey is 33 or 65 bytes, never 48, so this is unambiguous),
    // followed by OP_DROP, the 96-byte PoP, OP_DROP, then the staking pubkey.
    ParsedStake out;
    if (data.size() == BLS_PK_SIZE) {
        out.bls_pubkey = data;
        if (!script.GetOp(pc, opcode, data) || opcode != OP_DROP) return std::nullopt;
        if (!script.GetOp(pc, opcode, data) || data.size() != BLS_SIG_SIZE) return std::nullopt;
        out.bls_pop = data;
        if (!script.GetOp(pc, opcode, data) || opcode != OP_DROP) return std::nullopt;
        if (!script.GetOp(pc, opcode, data)) return std::nullopt;
    }
    // Optional absolute vesting lock: <liquid_locktime> OP_CHECKLOCKTIMEVERIFY
    // OP_DROP. Disambiguated by one-token lookahead rather than by push size:
    // the token just read is the locktime only if OP_CHECKLOCKTIMEVERIFY
    // follows it, otherwise it is the staking pubkey and we rewind.
    {
        const CScript::const_iterator before_lookahead = pc;
        opcodetype next_op;
        std::vector<unsigned char> next_data;
        if (script.GetOp(pc, next_op, next_data) && next_op == OP_CHECKLOCKTIMEVERIFY) {
            int64_t locktime = -1;
            if (opcode >= OP_1 && opcode <= OP_16) {
                locktime = (int)opcode - (int)(OP_1 - 1);
            } else if (!data.empty() && data.size() <= 5) {
                // 5-byte bignums, as OP_CHECKLOCKTIMEVERIFY itself accepts.
                // Constructing the CScriptNum enforces minimal encoding.
                try {
                    CScriptNum(data, /*fRequireMinimal=*/true, /*nMaxNumSize=*/5);
                } catch (const scriptnum_error&) {
                    return std::nullopt;
                }
                locktime = StakeDecodeScriptInt64(data);
            } else {
                return std::nullopt;
            }
            // Must be positive (0 is no lock; negative fails CLTV outright) and
            // within the uint32 range of nLockTime -- a larger value can never
            // be satisfied, which would burn the stake rather than vest it.
            if (locktime <= 0 || locktime > 0xffffffffLL) return std::nullopt;
            out.liquid_locktime = locktime;
            if (!script.GetOp(pc, opcode, data) || opcode != OP_DROP) return std::nullopt;
            if (!script.GetOp(pc, opcode, data)) return std::nullopt;
        } else {
            pc = before_lookahead; // no vesting lock; the token read is the pubkey
        }
    }
    if (data.empty()) return std::nullopt;
    CPubKey pubkey(data);
    if (!pubkey.IsFullyValid()) return std::nullopt;
    if (!script.GetOp(pc, opcode, data) || opcode != OP_CHECKSIG) return std::nullopt;
    if (pc != script.end()) return std::nullopt;
    out.pubkey = pubkey;
    out.csv = (uint32_t)csv;
    return out;
}

std::optional<std::pair<CPubKey, uint32_t>> ParseStakeScript(const CScript& script)
{
    auto full = ParseStakeScriptFull(script);
    if (!full) return std::nullopt;
    return std::make_pair(full->pubkey, full->csv);
}

std::optional<std::pair<std::vector<unsigned char>, std::vector<unsigned char>>>
ParseStakeBlsRegistration(const CScript& script)
{
    auto full = ParseStakeScriptFull(script);
    if (!full || full->bls_pubkey.empty()) return std::nullopt;
    return std::make_pair(full->bls_pubkey, full->bls_pop);
}

static const std::vector<unsigned char> STAKE_AUTH_MARKER = {'S', 'E', 'Q', 'B', 'L', 'S'};
static const size_t STAKE_AUTH_SIG_SIZE = 64;

static const std::vector<unsigned char> RECORD_AUTH_MARKER = {'S', 'E', 'Q', 'R', 'E', 'C'};

//! An authorization output: OP_RETURN <marker> <output index> <expiry height> <signature(64)>.
static CScript BuildAuthScript(const std::vector<unsigned char>& marker, uint32_t vout, uint32_t expiry,
                               const std::vector<unsigned char>& sig)
{
    CScript s;
    s << OP_RETURN << marker << (int64_t)vout << (int64_t)expiry << sig;
    return s;
}

CScript BuildStakeAuthScript(uint32_t stake_vout, uint32_t expiry, const std::vector<unsigned char>& sig)
{
    return BuildAuthScript(STAKE_AUTH_MARKER, stake_vout, expiry, sig);
}

CScript BuildRecordAuthScript(uint32_t record_vout, uint32_t expiry, const std::vector<unsigned char>& sig)
{
    return BuildAuthScript(RECORD_AUTH_MARKER, record_vout, expiry, sig);
}

//! A non-negative script number of at most four bytes, or -1.
static int64_t ParseAuthNumber(opcodetype opcode, const std::vector<unsigned char>& data)
{
    if (opcode == OP_0) return 0;
    if (opcode >= OP_1 && opcode <= OP_16) return (int)opcode - (int)(OP_1 - 1);
    if (data.empty() || data.size() > 4) return -1;
    try {
        const int64_t n = CScriptNum(data, /*fRequireMinimal=*/true).getint();
        return n < 0 ? -1 : n;
    } catch (const scriptnum_error&) {
        return -1;
    }
}

static std::optional<std::pair<uint32_t, PosAuthStatement>> ParseAuthScript(const CScript& script, const std::vector<unsigned char>& marker)
{
    CScript::const_iterator pc = script.begin();
    opcodetype opcode;
    std::vector<unsigned char> data;
    if (!script.GetOp(pc, opcode, data) || opcode != OP_RETURN) return std::nullopt;
    if (!script.GetOp(pc, opcode, data) || data != marker) return std::nullopt;
    if (!script.GetOp(pc, opcode, data)) return std::nullopt;
    const int64_t vout = ParseAuthNumber(opcode, data);
    if (vout < 0) return std::nullopt;
    if (!script.GetOp(pc, opcode, data)) return std::nullopt;
    const int64_t expiry = ParseAuthNumber(opcode, data);
    if (expiry < 1) return std::nullopt;
    if (!script.GetOp(pc, opcode, data) || data.size() != STAKE_AUTH_SIG_SIZE) return std::nullopt;
    if (pc != script.end()) return std::nullopt;
    // One encoding only: the bytes must be exactly what the builder writes.
    if (script != BuildAuthScript(marker, (uint32_t)vout, (uint32_t)expiry, data)) return std::nullopt;
    return std::make_pair((uint32_t)vout, PosAuthStatement{(uint32_t)expiry, data});
}

std::optional<std::pair<uint32_t, PosAuthStatement>> ParseStakeAuthScript(const CScript& script)
{
    return ParseAuthScript(script, STAKE_AUTH_MARKER);
}

std::optional<std::pair<uint32_t, PosAuthStatement>> ParseRecordAuthScript(const CScript& script)
{
    return ParseAuthScript(script, RECORD_AUTH_MARKER);
}

//! The fields every statement ends with: the first input's outpoint and the
//! expiry height.
static void WriteAuthBinding(CHashWriter& h, const COutPoint& first_input, uint32_t expiry)
{
    h.write(AsBytes(Span{first_input.hash.begin(), first_input.hash.size()}));
    unsigned char n[4];
    WriteLE32(n, first_input.n);
    h.write(AsBytes(Span{n, sizeof(n)}));
    WriteLE32(n, expiry);
    h.write(AsBytes(Span{n, sizeof(n)}));
}

//! Both statements have one shape: genesis hash, SHA256 of the script they
//! authorize, first input, expiry. Only the tag tells them apart.
static uint256 ScriptAuthHash(const CHashWriter& tagged, const uint256& genesis_hash, const CScript& script,
                              const COutPoint& first_input, uint32_t expiry)
{
    uint256 script_hash;
    CSHA256().Write(script.data(), script.size()).Finalize(script_hash.begin());
    CHashWriter h = tagged;
    h.write(AsBytes(Span{genesis_hash.begin(), genesis_hash.size()}));
    h.write(AsBytes(Span{script_hash.begin(), script_hash.size()}));
    WriteAuthBinding(h, first_input, expiry);
    return h.GetSHA256();
}

uint256 PosStakeAuthHash(const uint256& genesis_hash, const CScript& stake_script, const COutPoint& first_input,
                         uint32_t expiry)
{
    static const CHashWriter HASHER = TaggedHash("Sequentia/stake-bls-auth/v1");
    return ScriptAuthHash(HASHER, genesis_hash, stake_script, first_input, expiry);
}

bool PosSignStakeAuth(const CKey& key, const uint256& genesis_hash, const CScript& stake_script,
                      const COutPoint& first_input, uint32_t expiry, std::vector<unsigned char>& sig)
{
    const uint256 hash = PosStakeAuthHash(genesis_hash, stake_script, first_input, expiry);
    sig.resize(STAKE_AUTH_SIG_SIZE);
    uint256 aux;
    GetStrongRandBytes(aux.begin(), aux.size());
    return key.SignSchnorr(hash, sig, /*merkle_root=*/nullptr, aux);
}

std::optional<PosAuthMap> PosStakeAuths(const CTransaction& tx)
{
    PosAuthMap auths;
    for (const CTxOut& out : tx.vout) {
        auto auth = ParseStakeAuthScript(out.scriptPubKey);
        if (auth && !auths.emplace(auth->first, std::move(auth->second)).second) return std::nullopt;
    }
    return auths;
}

//! The signature first, so that EXPIRED only ever describes a true statement.
static PosAuthCheck CheckAuthStatement(const PosAuthStatement& statement, const uint256& hash, const CPubKey& key, int height)
{
    if (!XOnlyPubKey(key).VerifySchnorr(hash, statement.sig)) return PosAuthCheck::INVALID;
    return (int64_t)height > (int64_t)statement.expiry ? PosAuthCheck::EXPIRED : PosAuthCheck::VALID;
}

PosAuthCheck PosVerifyStakeAuth(const CTransaction& tx, const PosAuthMap& auths, uint32_t stake_vout,
                                const ParsedStake& stake, const uint256& genesis_hash, int height)
{
    if (tx.IsCoinBase() || tx.vin.empty() || stake_vout >= tx.vout.size()) return PosAuthCheck::INVALID;
    const auto it = auths.find(stake_vout);
    if (it == auths.end()) return PosAuthCheck::INVALID;
    const uint256 hash = PosStakeAuthHash(genesis_hash, tx.vout[stake_vout].scriptPubKey, tx.vin[0].prevout, it->second.expiry);
    return CheckAuthStatement(it->second, hash, stake.pubkey, height);
}

uint256 PosRecordAuthHash(const uint256& genesis_hash, const CScript& record, const COutPoint& first_input, uint32_t expiry)
{
    static const CHashWriter HASHER = TaggedHash("Sequentia/stake-record-auth/v1");
    return ScriptAuthHash(HASHER, genesis_hash, record, first_input, expiry);
}

bool PosSignRecordAuth(const CKey& key, const uint256& genesis_hash, const CScript& record,
                       const COutPoint& first_input, uint32_t expiry, std::vector<unsigned char>& sig)
{
    const uint256 hash = PosRecordAuthHash(genesis_hash, record, first_input, expiry);
    sig.resize(STAKE_AUTH_SIG_SIZE);
    uint256 aux;
    GetStrongRandBytes(aux.begin(), aux.size());
    return key.SignSchnorr(hash, sig, /*merkle_root=*/nullptr, aux);
}

std::optional<PosAuthMap> PosRecordAuths(const CTransaction& tx)
{
    PosAuthMap auths;
    for (const CTxOut& out : tx.vout) {
        auto auth = ParseRecordAuthScript(out.scriptPubKey);
        if (auth && !auths.emplace(auth->first, std::move(auth->second)).second) return std::nullopt;
    }
    return auths;
}

PosAuthCheck PosVerifyRecordAuth(const CTransaction& tx, const PosAuthMap& auths, uint32_t record_vout,
                                 const CPubKey& key, const uint256& genesis_hash, int height)
{
    if (tx.IsCoinBase() || tx.vin.empty() || record_vout >= tx.vout.size()) return PosAuthCheck::INVALID;
    const auto it = auths.find(record_vout);
    if (it == auths.end()) return PosAuthCheck::INVALID;
    const uint256 hash = PosRecordAuthHash(genesis_hash, tx.vout[record_vout].scriptPubKey, tx.vin[0].prevout, it->second.expiry);
    return CheckAuthStatement(it->second, hash, key, height);
}

std::optional<std::string> PosCarryAuthStatements(const CTransaction& old_tx, CMutableTransaction& mtx,
                                                  const uint256& genesis_hash, int next_height)
{
    const auto refuse = [](const std::string& why) {
        return why + ", and a fee bump never signs a new one: once it has left the mempool, abandon it "
                     "(abandontransaction) and issue the operation again (registerstake, delegatestake, "
                     "announcepayout or withdrawstake)";
    };
    // An expired statement needs no abandon: the wallet frees the inputs of a
    // transaction the node refuses for that.
    const auto refuse_expired = [] {
        return std::string("this transaction's stake statement has expired, and a fee bump never signs a new one: "
                           "its coins become spendable again once it has left the mempool, so issue the operation "
                           "again (registerstake, delegatestake, announcepayout or withdrawstake)");
    };
    const auto stake_auths = PosStakeAuths(old_tx);
    const auto record_auths = PosRecordAuths(old_tx);
    if (!stake_auths || !record_auths) return refuse("this transaction carries two stake statements for one output");
    if (stake_auths->empty() && record_auths->empty()) return std::nullopt;

    size_t first = 0;
    while (first < mtx.vin.size() && mtx.vin[first].prevout != old_tx.vin.at(0).prevout) ++first;
    const bool all_explicit = std::all_of(mtx.vout.begin(), mtx.vout.end(), [](const CTxOut& out) {
        return out.nValue.IsExplicit() && out.nAsset.IsExplicit();
    });
    // A blinded output's proofs are tied to the order of the inputs.
    if (first == mtx.vin.size() || (first != 0 && !all_explicit)) {
        return refuse("the replacement would change the first input its stake statement is bound to");
    }

    // Worked out in full before anything is written, so a refusal changes nothing.
    std::vector<std::pair<size_t, CScript>> rewrites;
    const auto carry = [&](const PosAuthMap& auths, bool is_record) -> std::optional<std::string> {
        for (const auto& [old_n, statement] : auths) {
            PosAuthCheck check{PosAuthCheck::INVALID};
            if (old_n < old_tx.vout.size()) {
                const CScript& named = old_tx.vout[old_n].scriptPubKey;
                if (is_record) {
                    const auto deleg = ParseDelegationScript(named);
                    const auto payout = deleg ? std::nullopt : ParsePayoutScript(named);
                    if (deleg || payout) {
                        check = PosVerifyRecordAuth(old_tx, auths, old_n, deleg ? deleg->first : payout->first, genesis_hash, next_height);
                    }
                } else if (const auto stake = ParseStakeScriptFull(named); stake && !stake->bls_pubkey.empty()) {
                    check = PosVerifyStakeAuth(old_tx, auths, old_n, *stake, genesis_hash, next_height);
                }
            }
            if (check == PosAuthCheck::EXPIRED) return refuse_expired();
            if (check != PosAuthCheck::VALID) return refuse("this transaction carries a stake statement that does not verify");

            // The same occurrence of the same output.
            size_t occurrence = 0;
            for (uint32_t n = 0; n < old_n; ++n) occurrence += old_tx.vout[n] == old_tx.vout[old_n];
            std::optional<uint32_t> new_n;
            for (uint32_t n = 0; n < mtx.vout.size() && !new_n; ++n) {
                if (mtx.vout[n] == old_tx.vout[old_n] && occurrence-- == 0) new_n = n;
            }
            if (!new_n) return refuse("the replacement would change the output a stake statement names");

            const CScript carried = is_record ? BuildRecordAuthScript(old_n, statement.expiry, statement.sig)
                                              : BuildStakeAuthScript(old_n, statement.expiry, statement.sig);
            size_t at = 0;
            while (at < mtx.vout.size() && mtx.vout[at].scriptPubKey != carried) ++at;
            if (at == mtx.vout.size()) return refuse("the replacement lost a stake statement");
            rewrites.emplace_back(at, is_record ? BuildRecordAuthScript(*new_n, statement.expiry, statement.sig)
                                                : BuildStakeAuthScript(*new_n, statement.expiry, statement.sig));
        }
        return std::nullopt;
    };
    if (auto refusal = carry(*stake_auths, /*is_record=*/false)) return refusal;
    if (auto refusal = carry(*record_auths, /*is_record=*/true)) return refusal;

    if (first != 0) {
        std::swap(mtx.vin[0], mtx.vin[first]);
        if (first < mtx.witness.vtxinwit.size()) std::swap(mtx.witness.vtxinwit[0], mtx.witness.vtxinwit[first]);
    }
    for (const auto& [at, script] : rewrites) mtx.vout[at].scriptPubKey = script;
    return std::nullopt;
}

bool PosTxAuthExpired(const CTransaction& tx, int height, const Consensus::Params& params)
{
    if (!params.PosStakeAuthActiveAt(height)) return false;
    const auto stake_auths = PosStakeAuths(tx);
    const auto record_auths = PosRecordAuths(tx);
    // Nearly every transaction carries no statement: this runs over the whole
    // mempool at each block, so those stop here.
    if ((!stake_auths || stake_auths->empty()) && (!record_auths || record_auths->empty())) return false;
    const auto expired = [&](const std::optional<PosAuthMap>& auths, uint32_t n) {
        if (!auths) return false;
        const auto it = auths->find(n);
        return it != auths->end() && (int64_t)height > (int64_t)it->second.expiry;
    };
    for (uint32_t n = 0; n < tx.vout.size(); ++n) {
        const CTxOut& out = tx.vout[n];
        if (StakeFromTxOut(out)) {
            if (!g_pos_public_committee) continue;
            const auto full = ParseStakeScriptFull(out.scriptPubKey);
            if (full && !full->bls_pubkey.empty() && expired(stake_auths, n)) return true;
            continue;
        }
        const auto payout = PayoutFromTxOut(out);
        // A split record below its flag day is inert and needs no statement.
        if (payout && payout->second.mode == PosPayoutMode::SPLIT && !params.SplitPayoutActiveAt(height)) continue;
        if ((payout || DelegationFromTxOut(out)) && expired(record_auths, n)) return true;
    }
    return false;
}

//! The effective slot interval in seconds (>=1), used to put height- and
//! time-based locks on one comparable axis.
static int64_t EffectiveSlotSeconds()
{
    return g_pos_slot_interval > 0 ? g_pos_slot_interval : 1;
}

std::optional<int64_t> PosStakeLockSeconds(uint32_t csv)
{
    if (csv & CTxIn::SEQUENCE_LOCKTIME_DISABLE_FLAG) return std::nullopt; // not a relative lock
    const uint32_t allowed = CTxIn::SEQUENCE_LOCKTIME_TYPE_FLAG | CTxIn::SEQUENCE_LOCKTIME_MASK;
    if (csv & ~allowed) return std::nullopt; // stray reserved bits
    uint32_t value = csv & CTxIn::SEQUENCE_LOCKTIME_MASK;
    if (value == 0) return std::nullopt;
    if (csv & CTxIn::SEQUENCE_LOCKTIME_TYPE_FLAG) {
        // Time-based: 512-second units (the only form that can express a lock
        // beyond the 16-bit height cap, e.g. the whitepaper's >2016-BTC-block
        // unbonding at fast slot intervals).
        return (int64_t)value << CTxIn::SEQUENCE_LOCKTIME_GRANULARITY;
    }
    return (int64_t)value * EffectiveSlotSeconds(); // height-based
}

int64_t PosRequiredUnbondingSeconds()
{
    return (int64_t)g_pos_unbonding_period * EffectiveSlotSeconds();
}

std::optional<std::pair<CPubKey, uint64_t>> StakeFromTxOut(const CTxOut& out)
{
    // Stake must be a transparent amount of the policy asset: confidential
    // outputs hide the amount, so they cannot carry verifiable weight.
    if (!out.nValue.IsExplicit() || !out.nAsset.IsExplicit()) return std::nullopt;
    if (out.nAsset.GetAsset() != ::policyAsset) return std::nullopt;
    CAmount amount = out.nValue.GetAmount();
    if (amount <= 0) return std::nullopt;
    auto parsed = ParseStakeScript(out.scriptPubKey);
    if (!parsed) return std::nullopt;
    // The unbonding lock must be at least the chain minimum, compared as a
    // wall-clock duration so height- and time-based CSV are judged uniformly.
    auto lock = PosStakeLockSeconds(parsed->second);
    if (!lock || *lock < PosRequiredUnbondingSeconds()) return std::nullopt;
    return std::make_pair(parsed->first, (uint64_t)amount);
}

//! Marker of the unbonding output. Like the delegation record it begins with a
//! data push, so it can never be mistaken for a staking script (which begins
//! with a CSV number and OP_CHECKSEQUENCEVERIFY).
static const std::vector<unsigned char> UNBOND_MARKER = {'S', 'E', 'Q', 'U', 'N', 'B', 'O', 'N', 'D'};

bool IsSignedPosRecordScript(const CScript& script)
{
    return ParseStakeScriptFull(script) || ParseUnbondScript(script) ||
           ParseDelegationScript(script) || ParsePayoutScript(script);
}

CScript BuildUnbondScript(const CPubKey& pubkey)
{
    CScript s;
    s << UNBOND_MARKER << OP_DROP;
    s << ToByteVector(pubkey) << OP_CHECKSIG;
    return s;
}

std::optional<CPubKey> ParseUnbondScript(const CScript& script)
{
    CScript::const_iterator pc = script.begin();
    opcodetype opcode;
    std::vector<unsigned char> data;
    if (!script.GetOp(pc, opcode, data) || data != UNBOND_MARKER) return std::nullopt;
    if (!script.GetOp(pc, opcode, data) || opcode != OP_DROP) return std::nullopt;
    if (!script.GetOp(pc, opcode, data) || data.empty()) return std::nullopt;
    CPubKey pubkey(data);
    if (!pubkey.IsFullyValid()) return std::nullopt;
    if (!script.GetOp(pc, opcode, data) || opcode != OP_CHECKSIG) return std::nullopt;
    if (pc != script.end()) return std::nullopt;
    return pubkey;
}

bool CheckPosUnbondingTx(const CTransaction& tx, const CCoinsViewCache& inputs,
                         int spend_anchor, const std::function<int(int)>& anchor_at,
                         int anchor_depth, std::string& reason)
{
    if (tx.IsCoinBase()) return true;
    // 1) Unbonding inputs wait out the depth; staking inputs are tallied per key.
    std::map<CPubKey, CAmount> staked_in;
    for (const CTxIn& in : tx.vin) {
        if (in.m_is_pegin) continue;
        const Coin& coin = inputs.AccessCoin(in.prevout);
        if (coin.IsSpent()) continue; // missing inputs are reported elsewhere
        if (ParseUnbondScript(coin.out.scriptPubKey)) {
            const int created = anchor_at((int)coin.nHeight);
            if (created < 0 || spend_anchor < created + anchor_depth) {
                reason = "bad-unbond-premature";
                return false;
            }
            continue;
        }
        if (auto st = StakeFromTxOut(coin.out)) staked_in[st->first] += (CAmount)st->second;
    }
    if (staked_in.empty()) return true;
    // 2) What leaves a key's stake must go back into stake or into unbonding
    //    for the same key. The only slack is the network fee, capped.
    std::map<CPubKey, CAmount> kept;
    CAmount fee = 0;
    for (const CTxOut& out : tx.vout) {
        if (out.IsFee()) {
            if (out.nAsset.IsExplicit() && out.nAsset.GetAsset() == ::policyAsset && out.nValue.IsExplicit()) {
                fee += out.nValue.GetAmount();
            }
            continue;
        }
        if (auto st = StakeFromTxOut(out)) {
            kept[st->first] += (CAmount)st->second;
            continue;
        }
        if (auto pk = ParseUnbondScript(out.scriptPubKey)) {
            if (out.nValue.IsExplicit() && out.nAsset.IsExplicit() && out.nAsset.GetAsset() == ::policyAsset) {
                kept[*pk] += out.nValue.GetAmount();
            }
        }
    }
    CAmount shortfall = 0, staked_total = 0;
    for (const auto& [pk, amount] : staked_in) {
        const CAmount back = kept.count(pk) ? kept[pk] : 0;
        if (amount > back) shortfall += amount - back;
        staked_total += amount;
    }
    if (shortfall > std::min(fee, staked_total / 1000 * POS_UNBOND_MAX_FEE_PERMILLE)) {
        reason = "bad-unbond-required";
        return false;
    }
    return true;
}

void PosApplyBlockStake(const CBlock& block, const CBlockUndo& undo, int height)
{
    StakeRegistry& registry = StakeRegistry::GetInstance();
    // New staking outputs add weight (and, if they carry a committee BLS
    // registration whose PoP ConnectBlock has verified, register the key).
    // Creation heights ride along: the split-payout claim rules pay a delegator
    // from a pot output only for weight that existed before that output did.
    for (const CTransactionRef& tx : block.vtx) {
        for (size_t n = 0; n < tx->vout.size(); ++n) {
            const CTxOut& out = tx->vout[n];
            if (auto stake = StakeFromTxOut(out)) {
                std::vector<unsigned char> bls_pubkey;
                if (auto reg = ParseStakeBlsRegistration(out.scriptPubKey)) bls_pubkey = reg->first;
                registry.AddUtxoStake(stake->first, stake->second, bls_pubkey, height);
                if (!StakeRegistry::t_scratch) LogPrintf("PoS: staking output adds %llu to %s\n", (unsigned long long)stake->second, HexStr(stake->first));
            }
            if (auto pot = PotFromTxOut(out)) {
                registry.AddUtxoPot(pot->signer, COutPoint(tx->GetHash(), n), pot->asset, pot->value, height, tx->IsCoinBase());
            }
            if (auto round = RoundFromTxOut(out); round && PosSplitV2Coin(height)) {
                registry.AddUtxoPot(round->signer, COutPoint(tx->GetHash(), n), round->asset, round->value, height,
                                    false, round->round);
            }
        }
    }
    // Spent outputs (recorded in the block's undo data) leave the registry.
    // Walked per transaction so a spent pot's OUTPOINT is at hand: undo data
    // carries the coin but not where it lived.
    for (size_t t = 1; t < block.vtx.size() && t - 1 < undo.vtxundo.size(); ++t) {
        const CTransactionRef& tx = block.vtx[t];
        const CTxUndo& txundo = undo.vtxundo[t - 1];
        for (size_t j = 0; j < txundo.vprevout.size() && j < tx->vin.size(); ++j) {
            const Coin& coin = txundo.vprevout[j];
            if (auto stake = StakeFromTxOut(coin.out)) {
                registry.SubUtxoStake(stake->first, stake->second, (int)coin.nHeight,
                                      ParseStakeBlsRegistration(coin.out.scriptPubKey).has_value());
                if (!StakeRegistry::t_scratch) LogPrintf("PoS: staking output spend removes %llu from %s\n", (unsigned long long)stake->second, HexStr(stake->first));
            }
            if (auto pot = PotFromTxOut(coin.out)) {
                registry.SubUtxoPot(pot->signer, tx->vin[j].prevout);
            }
            if (auto round = RoundFromTxOut(coin.out); round && PosSplitV2Coin(coin.nHeight)) {
                registry.SubUtxoPot(round->signer, tx->vin[j].prevout);
            }
        }
    }
    // Delegation and payout records: one transaction at a time, in block order,
    // each removing what it spends before adding what it creates -- exactly how
    // the UTXO set changes. Each record enters and leaves under its own
    // outpoint, never by its content: a block may create a record (in any
    // encoding the parser accepts) before another transaction spends an older
    // one naming the same keys, and a spend matched by content would erase the
    // record just created from a running node while the UTXO set, and so a
    // restarted node's rebuild, holds it: two nodes, two committees.
    for (size_t t = 0; t < block.vtx.size(); ++t) {
        const CTransactionRef& tx = block.vtx[t];
        if (t >= 1 && t - 1 < undo.vtxundo.size()) {
            const CTxUndo& txundo = undo.vtxundo[t - 1];
            for (size_t j = 0; j < txundo.vprevout.size() && j < tx->vin.size(); ++j) {
                const Coin& coin = txundo.vprevout[j];
                if (auto deleg = DelegationFromTxOut(coin.out)) {
                    registry.SubUtxoDelegation(tx->vin[j].prevout, deleg->first);
                }
                if (auto payout = PayoutFromTxOut(coin.out)) {
                    if (PayoutRecordRecognized(payout->second, (int)coin.nHeight)) {
                        registry.SubUtxoPayout(tx->vin[j].prevout, payout->first, payout->second);
                    }
                }
            }
        }
        for (size_t n = 0; n < tx->vout.size(); ++n) {
            const CTxOut& out = tx->vout[n];
            if (auto deleg = DelegationFromTxOut(out)) {
                registry.AddUtxoDelegation(COutPoint(tx->GetHash(), n), deleg->first, deleg->second, height);
                if (!StakeRegistry::t_scratch) LogPrintf("PoS: %s delegates its stake weight to %s\n", HexStr(deleg->first), HexStr(deleg->second));
            }
            if (auto payout = PayoutFromTxOut(out)) {
                // A split record below its flag day is exactly as inert here as
                // it is to a node that has never heard of the mode; recognising
                // it would diverge from that node before the flag day.
                if (PayoutRecordRecognized(payout->second, height)) {
                    registry.AddUtxoPayout(COutPoint(tx->GetHash(), n), payout->first, payout->second);
                    if (!StakeRegistry::t_scratch) LogPrintf("PoS: %s announces a payout policy effective at height %d\n",
                              HexStr(payout->first), (int)payout->second.activation);
                }
            }
        }
    }
}

void PosRevertBlockStake(const CBlock& block, const CBlockUndo& undo, int height)
{
    StakeRegistry& registry = StakeRegistry::GetInstance();
    // Delegation and payout records first, the exact inverse of their
    // per-transaction application in PosApplyBlockStake: last transaction
    // first, each removing what it created and restoring what it spent.
    for (size_t k = block.vtx.size(); k-- > 0;) {
        const CTransactionRef& tx = block.vtx[k];
        for (size_t n = 0; n < tx->vout.size(); ++n) {
            const CTxOut& out = tx->vout[n];
            if (auto deleg = DelegationFromTxOut(out)) {
                registry.SubUtxoDelegation(COutPoint(tx->GetHash(), n), deleg->first);
            }
            if (auto payout = PayoutFromTxOut(out)) {
                if (PayoutRecordRecognized(payout->second, height)) {
                    registry.SubUtxoPayout(COutPoint(tx->GetHash(), n), payout->first, payout->second);
                }
            }
        }
        if (k >= 1 && k - 1 < undo.vtxundo.size()) {
            const CTxUndo& txundo = undo.vtxundo[k - 1];
            for (size_t j = 0; j < txundo.vprevout.size() && j < tx->vin.size(); ++j) {
                const Coin& coin = txundo.vprevout[j];
                if (auto deleg = DelegationFromTxOut(coin.out)) {
                    registry.AddUtxoDelegation(tx->vin[j].prevout, deleg->first, deleg->second, (int)coin.nHeight);
                }
                if (auto payout = PayoutFromTxOut(coin.out)) {
                    if (PayoutRecordRecognized(payout->second, (int)coin.nHeight)) {
                        registry.AddUtxoPayout(tx->vin[j].prevout, payout->first, payout->second);
                    }
                }
            }
        }
    }
    // Exact inverse of PosApplyBlockStake, which added created outputs then
    // subtracted spent ones. Undoing in reverse order — re-add the spent
    // outputs FIRST, then subtract the created ones — keeps every per-pubkey
    // running total non-negative, so it is a true inverse even for a staking
    // output created and spent within this same block (where the pubkey's
    // post-block weight is zero and its map entry was erased). Doing the
    // subtraction first there would hit SubUtxoStake's underflow guard and
    // corrupt the registry.
    for (size_t t = 1; t < block.vtx.size() && t - 1 < undo.vtxundo.size(); ++t) {
        const CTransactionRef& tx = block.vtx[t];
        const CTxUndo& txundo = undo.vtxundo[t - 1];
        for (size_t j = 0; j < txundo.vprevout.size() && j < tx->vin.size(); ++j) {
            const Coin& coin = txundo.vprevout[j];
            if (auto stake = StakeFromTxOut(coin.out)) {
                std::vector<unsigned char> bls_pubkey;
                if (auto reg = ParseStakeBlsRegistration(coin.out.scriptPubKey)) bls_pubkey = reg->first;
                registry.AddUtxoStake(stake->first, stake->second, bls_pubkey, (int)coin.nHeight);
            }
            if (auto pot = PotFromTxOut(coin.out)) {
                registry.AddUtxoPot(pot->signer, tx->vin[j].prevout, pot->asset, pot->value, (int)coin.nHeight, coin.IsCoinBase());
            }
            if (auto round = RoundFromTxOut(coin.out); round && PosSplitV2Coin(coin.nHeight)) {
                registry.AddUtxoPot(round->signer, tx->vin[j].prevout, round->asset, round->value, (int)coin.nHeight,
                                    false, round->round);
            }
        }
    }
    for (const CTransactionRef& tx : block.vtx) {
        for (size_t n = 0; n < tx->vout.size(); ++n) {
            const CTxOut& out = tx->vout[n];
            if (auto stake = StakeFromTxOut(out)) {
                registry.SubUtxoStake(stake->first, stake->second, height,
                                      ParseStakeBlsRegistration(out.scriptPubKey).has_value());
            }
            if (auto pot = PotFromTxOut(out)) {
                registry.SubUtxoPot(pot->signer, COutPoint(tx->GetHash(), n));
            }
            if (auto round = RoundFromTxOut(out); round && PosSplitV2Coin(height)) {
                registry.SubUtxoPot(round->signer, COutPoint(tx->GetHash(), n));
            }
        }
    }
}

bool RebuildUtxoStake(CCoinsView& view)
{
    std::map<CPubKey, uint64_t> utxo_stake;
    std::map<CPubKey, PosBlsByHeight> utxo_bls;
    PosDelegationRecords utxo_deleg;
    PosPayoutRecords utxo_payout;
    std::map<CPubKey, std::map<int, uint64_t>> utxo_tranches;
    std::map<CPubKey, std::map<COutPoint, PosPotRef>> pot_utxo;
    std::unique_ptr<CCoinsViewCursor> pcursor(view.Cursor());
    if (!pcursor) return false;
    while (pcursor->Valid()) {
        COutPoint key;
        Coin coin;
        if (!pcursor->GetKey(key) || !pcursor->GetValue(coin)) return false;
        // Count ALL staking outputs, including genesis (height 0) ones. This is
        // what lets a chain bootstrap from a genesis-seeded staking output with
        // no -staker config layer (the founder's pre-mined stake): the registry
        // is a pure function of the UTXO set. Consistency across fresh / IBD /
        // restarted nodes holds because the UTXO layer is *always* re-derived by
        // this scan at init (SetUtxoStake replaces it wholesale), and the
        // incremental path (PosApply/RevertBlockStake) never adds genesis (it is
        // special-cased out of ConnectBlock) — it only ever *spends* a genesis
        // staking output, which this scan also reflects (the coin is gone).
        if (auto stake = StakeFromTxOut(coin.out)) {
            utxo_stake[stake->first] += stake->second;
            utxo_tranches[stake->first][(int)coin.nHeight] += stake->second;
            // A staking output's BLS registration (its PoP and authorization
            // were verified when the output's block connected; the UTXO set is
            // trusted here), by creation height: the newest is the one in force,
            // and one block holds one key per staker (a consensus rule).
            if (auto reg = ParseStakeBlsRegistration(coin.out.scriptPubKey)) {
                auto& entry = utxo_bls[stake->first][(int)coin.nHeight];
                entry.first = reg->first;
                ++entry.second;
            }
        }
        // Unspent delegation records re-point weight onto signers, each kept
        // under its outpoint exactly as PosApplyBlockStake keeps it, so the
        // record in force (StakeRegistry::m_deleg_records) is the same however
        // the UTXOs are ordered. Consensus keeps at most one unspent record
        // per controller (ConnectBlock: bad-delegation-conflict,
        // bad-delegation-exists).
        if (auto deleg = DelegationFromTxOut(coin.out)) {
            utxo_deleg[deleg->first][key] = PosDelegationRecord{deleg->second, (int)coin.nHeight};
        }
        // Unspent payout records. Keyed by activation height, so a pending policy
        // and the one it will replace coexist unambiguously (a consensus rule
        // forbids two records sharing a (signer, activation)), and by outpoint.
        if (auto payout = PayoutFromTxOut(coin.out)) {
            // Split records created below the flag day stay inert here for the
            // same reason PosApplyBlockStake leaves them inert: a node without
            // the mode never sees them at all, and this scan must agree with it.
            if (PayoutRecordRecognized(payout->second, (int)coin.nHeight)) {
                utxo_payout[payout->first][payout->second.activation][key] = payout->second;
            }
        }
        if (auto pot = PotFromTxOut(coin.out)) {
            pot_utxo[pot->signer][key] = PosPotRef{pot->asset, pot->value, (int)coin.nHeight, coin.IsCoinBase()};
        }
        if (auto round = RoundFromTxOut(coin.out); round && PosSplitV2Coin(coin.nHeight)) {
            pot_utxo[round->signer][key] = PosPotRef{round->asset, round->value, (int)coin.nHeight, false, round->round};
        }
        pcursor->Next();
    }
    StakeRegistry::GetInstance().SetUtxoStake(std::move(utxo_stake), {},
                                              std::move(utxo_deleg), std::move(utxo_payout),
                                              std::move(utxo_tranches),
                                              std::move(pot_utxo),
                                              std::move(utxo_bls));
    return true;
}

void SeedGenesisStake(const CBlock& genesis)
{
    // Register the genesis block's staking output(s) into the registry BEFORE any
    // chainstate (re)activation at startup. Genesis stake is otherwise registered
    // only by the UTXO scan (RebuildUtxoStake), which runs AFTER the chain is
    // loaded/activated; but chain (re)activation validates PoS blocks via
    // CheckPosStakeRules, and the very first block's leader is the genesis staker.
    // On a reload that re-validates blocks during load (a node restarted with the
    // coins tip behind the block index, or -reindex/-reindex-chainstate), the
    // first block would be checked against an empty registry and rejected
    // ("leader-not-staker"), marking the whole chain invalid and stranding the
    // node at genesis. Genesis is special-cased out of the incremental
    // ConnectBlock stake path, so this is the only early entry point. Idempotent
    // with the later UTXO scan, which replaces the registry wholesale.
    StakeRegistry& registry = StakeRegistry::GetInstance();
    for (const CTransactionRef& tx : genesis.vtx) {
        for (const CTxOut& out : tx->vout) {
            if (auto stake = StakeFromTxOut(out)) {
                // Thread the genesis staker's committee BLS registration too (as
                // RebuildUtxoStake does), so a public committee (-pospubliccommittee)
                // can bootstrap on this early path: restart / -reindex re-validates
                // block 1 BEFORE the later UTXO scan, and its leader is the genesis
                // staker, who must be a BLS-registered committee member to certify.
                // Without it the founder is registered here with weight but no BLS
                // key, block 1's certificate fails to verify, and the chain strands
                // at genesis. Idempotent with the UTXO scan (replaces the registry).
                std::vector<unsigned char> bls;
                if (auto reg = ParseStakeBlsRegistration(out.scriptPubKey)) bls = reg->first;
                registry.AddUtxoStake(stake->first, stake->second, bls);
            }
        }
    }
}

// --- Operator-configured static checkpoints (-poscheckpoint=height:hash) ---
// In the common layer (not the node-layer anchor module) so chainparams.cpp and
// tools such as sequentia-tx — which link libbitcoin_common but not the node
// library — can configure and link them. Reject-only; enforced in
// ContextualCheckBlockHeader. Guarded by their own mutex.
namespace {
std::atomic<uint64_t> g_checkpoint_revision{0};
Mutex g_pos_config_cp_mutex;
std::map<int, uint256> g_pos_config_checkpoints GUARDED_BY(g_pos_config_cp_mutex);
} // namespace

uint64_t PosCheckpointRevision()
{
    return g_checkpoint_revision.load();
}

void ClearConfiguredPosCheckpoints()
{
    LOCK(g_pos_config_cp_mutex);
    g_pos_config_checkpoints.clear();
    ++g_checkpoint_revision;
}

bool AddConfiguredPosCheckpoint(int height, const uint256& hash, std::string& error)
{
    if (height < 0) { error = "checkpoint height must be non-negative"; return false; }
    LOCK(g_pos_config_cp_mutex);
    auto it = g_pos_config_checkpoints.find(height);
    if (it != g_pos_config_checkpoints.end() && it->second != hash) {
        error = strprintf("conflicting checkpoint at height %d", height);
        return false;
    }
    g_pos_config_checkpoints[height] = hash;
    ++g_checkpoint_revision;
    return true;
}

std::map<int, uint256> GetConfiguredPosCheckpoints()
{
    LOCK(g_pos_config_cp_mutex);
    return g_pos_config_checkpoints;
}

bool IsStrictLowSEcdsaSignature(const std::vector<unsigned char>& sig)
{
    // CheckSignatureEncoding allows the empty signature; this does not. With
    // SCRIPT_NO_SIGHASH_BYTE it checks the bytes as a DER signature without a
    // sighash byte: at most 72 of them, every length exact, no padding, and S
    // at most half the curve order.
    return !sig.empty() &&
           CheckSignatureEncoding(sig, SCRIPT_VERIFY_DERSIG | SCRIPT_VERIFY_LOW_S | SCRIPT_NO_SIGHASH_BYTE, nullptr);
}
