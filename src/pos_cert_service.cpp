// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pos_cert_service.h>

#include <chain.h>
#include <chainparams.h>
#include <hash.h>
#include <logging.h>
#include <net_processing.h>
#include <netmessagemaker.h>
#include <node/blockstorage.h>
#include <pos_producer.h>
#include <pos_signing_record.h>
#include <protocol.h>
#include <shutdown.h>
#include <supervision.h>
#include <txdb.h>
#include <undo.h>
#include <util/thread.h>
#include <util/time.h>
#include <validation.h>
#include <vrf.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cmath>
#include <cstring>

namespace {

int64_t RawSteadyMillis()
{
    return std::max<int64_t>(
        1,
        std::chrono::duration_cast<std::chrono::milliseconds>(
            std::chrono::steady_clock::now().time_since_epoch())
            .count());
}

uint256 HashBlsPopPair(const std::vector<unsigned char>& pk, const std::vector<unsigned char>& pop)
{
    CHashWriter hw(SER_GETHASH, 0);
    hw << pk << pop;
    return hw.GetHash();
}

struct ScratchRegistryScope {
    ScratchRegistryScope(StakeRegistry& stake, SupervisionRegistry& sup)
    {
        StakeRegistry::t_scratch = &stake;
        SupervisionRegistry::t_scratch = &sup;
    }
    ~ScratchRegistryScope()
    {
        StakeRegistry::t_scratch = nullptr;
        SupervisionRegistry::t_scratch = nullptr;
    }
};

static constexpr size_t MAX_VERIFIED_POP_CACHE = 4096;
static constexpr size_t MAX_REQUESTED_BLOCKS = 256;
static constexpr size_t MAX_INFLIGHT_PEERS = 16;
static constexpr size_t MAX_PENDING_ANNOUNCERS = 8;
static constexpr int64_t BODY_FETCH_COOLDOWN_MS = 10000;
static constexpr int64_t TRANSIENT_FAST_RETRY_MS = 250;
static constexpr int64_t TRANSIENT_SLOW_RETRY_MS = 1000;
static constexpr size_t MAX_DECODED_BLS_CACHE = 20000;

using BlsRawKeyArray = std::array<unsigned char, BLS_PK_SIZE>;

struct BlsRawKeyHasher {
    size_t operator()(const BlsRawKeyArray& k) const noexcept
    {
        uint64_t h = 14695981039346656037ULL;
        for (unsigned char b : k) {
            h ^= static_cast<uint64_t>(b);
            h *= 1099511628211ULL;
        }
        return static_cast<size_t>(h);
    }
};

struct DecodedBlsCacheState {
    Mutex mutex;
    std::list<BlsRawKeyArray> lru GUARDED_BY(mutex);
    std::unordered_map<
        BlsRawKeyArray,
        std::pair<std::shared_ptr<const BlsDecodedPubKey>, std::list<BlsRawKeyArray>::iterator>,
        BlsRawKeyHasher>
        map GUARDED_BY(mutex);
    uint64_t misses GUARDED_BY(mutex){0};
};

DecodedBlsCacheState& GetDecodedBlsCache()
{
    static DecodedBlsCacheState* const cache = new DecodedBlsCacheState();
    return *cache;
}

} // namespace

std::shared_ptr<const BlsDecodedPubKey> PosCertDecodeBlsKeyCached(Span<const unsigned char> pk)
{
    if (pk.size() != BLS_PK_SIZE) return nullptr;
    BlsRawKeyArray key{};
    std::memcpy(key.data(), pk.data(), BLS_PK_SIZE);

    DecodedBlsCacheState& cache = GetDecodedBlsCache();
    {
        LOCK(cache.mutex);
        auto it = cache.map.find(key);
        if (it != cache.map.end()) {
            cache.lru.splice(cache.lru.end(), cache.lru, it->second.second);
            return it->second.first;
        }
    }

    // Decompress outside cache.mutex so the cache lock is held for nanoseconds only.
    std::shared_ptr<const BlsDecodedPubKey> decoded = BlsDecodePubKey(pk);
    {
        LOCK(cache.mutex);
        ++cache.misses;
        auto it = cache.map.find(key);
        if (it != cache.map.end()) {
            cache.lru.splice(cache.lru.end(), cache.lru, it->second.second);
            return it->second.first;
        }
        if (!decoded) {
            return nullptr;
        }
        while (cache.map.size() >= MAX_DECODED_BLS_CACHE && !cache.lru.empty()) {
            const BlsRawKeyArray oldest = cache.lru.front();
            cache.lru.pop_front();
            cache.map.erase(oldest);
        }
        cache.lru.push_back(key);
        auto lru_it = std::prev(cache.lru.end());
        cache.map.emplace(key, std::make_pair(decoded, lru_it));
    }
    return decoded;
}

uint64_t PosCertDecodedBlsMissesForTesting()
{
    DecodedBlsCacheState& cache = GetDecodedBlsCache();
    LOCK(cache.mutex);
    return cache.misses;
}

size_t PosCertDecodedBlsCacheSizeForTesting()
{
    DecodedBlsCacheState& cache = GetDecodedBlsCache();
    LOCK(cache.mutex);
    return cache.map.size();
}

void PosCertResetDecodedBlsCacheForTesting()
{
    DecodedBlsCacheState& cache = GetDecodedBlsCache();
    LOCK(cache.mutex);
    cache.map.clear();
    cache.lru.clear();
    cache.misses = 0;
}

uint256 PosGossipContentId(const CBlockHeader& header)
{
    CHashWriter id(SER_GETHASH, 0);
    id << header.GetHash() << header.proof.solution;
    return id.GetHash();
}

uint256 PosComputeCertRulesId(const Consensus::Params& consensus)
{
    CHashWriter hw(SER_GETHASH, 0);
    const uint8_t flags = (g_con_pos ? 1u : 0u) |
                          (g_pos_vrf ? 2u : 0u) |
                          (g_pos_bls ? 4u : 0u) |
                          (g_pos_public_committee ? 8u : 0u);
    hw << flags
       << (int32_t)g_pos_committee_size
       << (uint64_t)g_pos_min_stake
       << (int32_t)g_pos_hardening_height
       << (uint32_t)consensus.max_block_signature_size
       << StakeRegistry::GetCanonicalInstance().ConfigVersion();
    return hw.GetHash();
}

bool ParsePosCertHeader(const CBlockHeader& header,
                        const Consensus::Params& consensus,
                        int& signer_units_out)
{
    signer_units_out = 0;
    if (!g_con_pos || !g_pos_bls || g_pos_committee_size <= 1) return false;
    if (header.proof.solution.empty() || header.proof.solution.size() > consensus.max_block_signature_size) {
        return false;
    }
    const std::optional<PosChallengeParts> parts = ParsePosBlockChallenge(header.proof.challenge);
    if (!parts || !parts->is_bls || !parts->leader.IsFullyValid()) return false;

    if (g_pos_public_committee) {
        std::optional<PosBlsBitfieldCert> cert = ParsePosBlsBitfieldSolution(header.proof.solution);
        if (!cert || cert->leader_sig.empty() || cert->agg_sig.size() != BLS_SIG_SIZE) return false;
        const int popcount = PosBitfieldPopcount(cert->bitfield);
        if (popcount < 1) return false;
        if (cert->seats == 0 || cert->seats < -1) return false;
        signer_units_out = cert->seats >= 0 ? cert->seats : popcount;
        return signer_units_out > 0;
    }

    std::optional<PosBlsCertificate> cert = ParsePosBlsSolution(header.proof.solution);
    if (!cert || cert->leader_sig.empty() || cert->agg_sig.size() != BLS_SIG_SIZE) return false;
    const int max_members = PosMaxCommitteeMembers();
    if (cert->members.empty() || (int)cert->members.size() > max_members) return false;
    std::set<CPubKey> seen;
    for (const PosBlsMember& m : cert->members) {
        if (!m.pubkey.IsFullyValid()) return false;
        if (!seen.insert(m.pubkey).second) return false;
    }
    signer_units_out = (int)cert->members.size();
    return signer_units_out > 0;
}

bool CheckPosCertCheapStructure(const CBlockHeader& header,
                                const Consensus::Params& consensus,
                                PosCertCheapParsed& out)
{
    out = PosCertCheapParsed{};
    if (!g_con_pos || !g_pos_bls || g_pos_committee_size <= 1) return false;
    if (header.proof.solution.size() > consensus.max_block_signature_size) return false;

    const std::optional<PosChallengeParts> parts = ParsePosBlockChallenge(header.proof.challenge);
    if (!parts || !parts->is_bls || !parts->leader.IsFullyValid()) return false;

    out.block_hash = header.GetHash();
    out.content_id = PosGossipContentId(header);
    out.leader = parts->leader;
    out.is_public_mode = g_pos_public_committee;

    if (g_pos_public_committee) {
        std::optional<PosBlsBitfieldCert> cert = ParsePosBlsBitfieldSolution(header.proof.solution);
        if (!cert) return false;
        const int popcount = PosBitfieldPopcount(cert->bitfield);
        if (popcount < 1) return false;
        if (!parts->leader.Verify(out.block_hash, cert->leader_sig)) return false;
        out.set_bits = popcount;
        out.bitfield_cert = std::move(*cert);
        return true;
    }

    std::optional<PosBlsCertificate> cert = ParsePosBlsSolution(header.proof.solution);
    if (!cert) return false;
    const int max_members = PosMaxCommitteeMembers();
    if (cert->members.empty() || (int)cert->members.size() > max_members) return false;
    std::set<CPubKey> seen;
    for (const PosBlsMember& m : cert->members) {
        if (!m.pubkey.IsFullyValid()) return false;
        if (!seen.insert(m.pubkey).second) return false;
    }
    if (!parts->leader.Verify(out.block_hash, cert->leader_sig)) return false;
    out.set_bits = (int)cert->members.size();
    out.full_cert = std::move(*cert);
    return true;
}

std::shared_ptr<const PosElectionSnapshot> PosElectionSnapshot::Build(
    const uint256& block_hash,
    int height,
    const uint256& anchor_hash,
    const uint256& child_seed,
    const uint256& rules_id,
    RawElectionInputs&& raw)
{
    auto snap = std::make_shared<PosElectionSnapshot>();
    snap->block_hash = block_hash;
    snap->height = height;
    snap->anchor_hash = anchor_hash;
    snap->child_seed = child_seed;
    snap->rules_id = rules_id;
    snap->election_version = raw.election_version;
    snap->has_local_overrides = raw.has_local_overrides;
    snap->weights = std::move(raw.weights);
    snap->bls_keys = std::move(raw.bls_keys);

    uint64_t total = 0;
    for (const auto& [pk, w] : snap->weights) {
        (void)pk;
        if (PosIsEligibleStake(w)) total += w;
    }
    snap->total_eligible_weight = total;

    snap->direct_child_height = height + 1;
    snap->quorum = PosComputeSlotQuorumFromInputs(snap->weights, snap->bls_keys, snap->direct_child_height);
    snap->seats_active = PosSeatsActiveAt(snap->direct_child_height);
    if (g_pos_public_committee) {
        snap->committee = PosComputePublicCommitteeSeatsFromInputs(
            snap->weights, snap->bls_keys, snap->child_seed, snap->direct_child_height);
    }

    // Realistic heap memory footprint including std::make_shared control block,
    // std::map RB-tree node + allocator headers, and std::vector buffers.
    constexpr size_t RBTREE_NODE_OVERHEAD = 4 * sizeof(void*) + 16;
    constexpr size_t VEC_ALLOC_OVERHEAD = 16;
    size_t mem = sizeof(PosElectionSnapshot) + 32;
    mem += snap->weights.size() * (sizeof(std::pair<const CPubKey, uint64_t>) + RBTREE_NODE_OVERHEAD);
    for (const auto& [pk, raw_bls] : snap->bls_keys) {
        (void)pk;
        mem += sizeof(std::pair<const CPubKey, std::vector<unsigned char>>) + RBTREE_NODE_OVERHEAD;
        if (raw_bls.capacity() > 0) {
            mem += raw_bls.capacity() + VEC_ALLOC_OVERHEAD;
        }
    }
    if (snap->committee.members.capacity() > 0) {
        mem += snap->committee.members.capacity() * sizeof(CPubKey) + VEC_ALLOC_OVERHEAD;
    }
    if (snap->committee.seats.capacity() > 0) {
        mem += snap->committee.seats.capacity() * sizeof(int) + VEC_ALLOC_OVERHEAD;
    }
    snap->memory_bytes = mem;
    return snap;
}

PosElectionSnapshot::ChildEvaluation PosElectionSnapshot::EvaluateForChild(
    int eval_child_height,
    const uint256& eval_child_seed) const
{
    if (eval_child_height == direct_child_height && eval_child_seed == child_seed) {
        return ChildEvaluation{quorum, seats_active, committee};
    }
    ChildEvaluation ev;
    ev.quorum = PosComputeSlotQuorumFromInputs(weights, bls_keys, eval_child_height);
    ev.seats_active = PosSeatsActiveAt(eval_child_height);
    if (g_pos_public_committee) {
        ev.committee = PosComputePublicCommitteeSeatsFromInputs(weights, bls_keys, eval_child_seed, eval_child_height);
    }
    return ev;
}

PosCertificateService& PosCertificateService::GetInstance()
{
    static PosCertificateService instance;
    return instance;
}

PosCertificateService::PosCertificateService() = default;

PosCertificateService::~PosCertificateService()
{
    Stop();
}

int64_t PosCertificateService::NowSteadyMs() const
{
    AssertLockNotHeld(m_mutex);
    std::function<int64_t()> clock_fn;
    {
        LOCK(m_mutex);
        clock_fn = m_steady_clock;
    }
    if (clock_fn) return std::max<int64_t>(1, clock_fn());
    return RawSteadyMillis();
}

void PosCertificateService::Start(ChainstateManager& chainman,
                                  const CChainParams& chainparams,
                                  CConnman* connman,
                                  PeerManager* peerman)
{
    LOCK(m_lifecycle_mutex);
    if (m_worker_thread.joinable()) {
        LOCK(m_mutex);
        m_chainman = &chainman;
        m_chainparams = &chainparams;
        m_connman = connman;
        m_peerman = peerman;
        return;
    }
    {
        LOCK(m_mutex);
        m_chainman = &chainman;
        m_chainparams = &chainparams;
        m_connman = connman;
        m_peerman = peerman;
        m_stop = false;
        m_running = true;
        m_startup_ready = false;
    }
    m_worker_thread = std::thread(&util::TraceThread, "pos-cert-worker", [this] { WorkerLoop(); });
}

void PosCertificateService::Stop()
{
    LOCK(m_lifecycle_mutex);
    {
        LOCK(m_mutex);
        m_stop = true;
        m_running = false;
        m_startup_ready = false;
        m_cv.notify_all();
        m_idle_cv.notify_all();
    }
    if (m_worker_thread.joinable()) {
        m_worker_thread.join();
    }
    ResetForTesting();
    {
        LOCK(m_mutex);
        m_connman = nullptr;
        m_peerman = nullptr;
        m_chainman = nullptr;
        m_chainparams = nullptr;
    }
}

bool PosCertificateService::IsRunning() const
{
    LOCK(m_mutex);
    return m_running;
}

bool PosCertificateService::IsStartupReady() const
{
    LOCK(m_mutex);
    return m_startup_ready;
}

void PosCertificateService::UpdateAuthoritativeTipLocked(const uint256& tip_hash, int tip_height)
{
    m_latest_tip_height = tip_height;
    m_latest_tip_hash = tip_hash;
    ++m_tip_epoch;

    // Prune per-height provisional pin deadlines strictly at or below the new authoritative tip.
    while (!m_provisional_height_pin_start_ms.empty() &&
           m_provisional_height_pin_start_ms.begin()->first <= m_latest_tip_height) {
        m_provisional_height_pin_start_ms.erase(m_provisional_height_pin_start_ms.begin());
    }
}

void PosCertificateService::SeedStartupTip()
{
    ChainstateManager* chainman = nullptr;
    const CChainParams* chainparams = nullptr;
    {
        LOCK(m_mutex);
        chainman = m_chainman;
        chainparams = m_chainparams;
    }
    if (!chainman || !chainparams || !g_con_pos) return;

    uint256 tip_hash;
    int tip_height = -1;
    uint256 anchor_hash;
    uint256 child_seed;
    RawElectionInputs raw;
    {
        LOCK(::cs_main);
        const CBlockIndex* tip = chainman->ActiveChain().Tip();
        if (!tip) return;
        tip_hash = tip->GetBlockHash();
        tip_height = tip->nHeight;
        anchor_hash = tip->m_anchor_hash;
        child_seed = PosSeedForChild(tip);
        StakeRegistry::GetCanonicalInstance().CaptureRawElectionInputs(raw);
    }
    const uint256 rules_id = PosComputeCertRulesId(chainparams->GetConsensus());
    auto snap = PosElectionSnapshot::Build(tip_hash, tip_height, anchor_hash, child_seed, rules_id, std::move(raw));

    {
        LOCK(m_mutex);
        ++m_startup_epoch;

        // 1. Clear any pre-startup snapshots and raw ingress.
        m_active_snapshot_lru.clear();
        m_active_snapshots.clear();
        m_active_snapshot_bytes = 0;
        m_rival_snapshot_lru.clear();
        m_rival_snapshots.clear();
        m_rival_snapshot_bytes = 0;
        m_raw_active_ingress.clear();
        m_raw_rival_ingress.clear();

        // 2. Cancel any pre-startup queued (non-executing) pairing jobs while leaving any actively
        // executing job entry intact for its RAII InflightCleanup (neutralized by m_startup_epoch).
        for (auto& [pid, pb] : m_peer_buckets) {
            (void)pid;
            pb.jobs.clear();
            pb.in_drr_ring = false;
        }
        m_drr_active_peers.clear();
        m_reserved_global_peer.reset();
        for (auto it = m_inflight.begin(); it != m_inflight.end();) {
            if (!it->second.executing) {
                it = m_inflight.erase(it);
            } else {
                ++it;
            }
        }

        // 3. Scrub any pre-startup context-scoped verdicts from m_terminal_cache.
        for (auto it = m_terminal_cache.begin(); it != m_terminal_cache.end();) {
            if (!it->first.parent_hash.IsNull() ||
                it->second.verdict == TerminalVerdict::ContextInvalid ||
                it->second.verdict == TerminalVerdict::ContextRejected ||
                it->second.verdict == TerminalVerdict::VerifiedSubQuorum) {
                m_terminal_lru.erase(it->second.lru_it);
                it = m_terminal_cache.erase(it);
            } else {
                ++it;
            }
        }

        // 4. Open authoritative admission, publish authoritative tip & snapshot, and wake worker.
        m_startup_ready = true;
        UpdateAuthoritativeTipLocked(tip_hash, tip_height);
        StoreActiveSnapshotLocked(std::move(snap));
        if (!m_pending.empty()) {
            TriggerWakeOverflowLocked();
        }
        m_worker_poke = true;
        if (m_auto_worker_drain) m_cv.notify_one();
    }
}

void PosCertificateService::StoreActiveSnapshotLocked(std::shared_ptr<const PosElectionSnapshot> snap)
{
    if (!snap) return;

    auto it = m_active_snapshots.find(snap->block_hash);
    if (it != m_active_snapshots.end()) {
        if (m_active_snapshot_bytes >= it->second.first->memory_bytes) {
            m_active_snapshot_bytes -= it->second.first->memory_bytes;
        } else {
            m_active_snapshot_bytes = 0;
        }
        m_active_snapshot_lru.splice(m_active_snapshot_lru.end(), m_active_snapshot_lru, it->second.second);
        it->second.first = snap;
        m_active_snapshot_bytes += snap->memory_bytes;
    } else {
        m_active_snapshot_lru.push_back(snap->block_hash);
        auto lru_it = std::prev(m_active_snapshot_lru.end());
        m_active_snapshots.emplace(snap->block_hash, std::make_pair(snap, lru_it));
        m_active_snapshot_bytes += snap->memory_bytes;
    }

    // Evict out-of-window depths (> 64 below authoritative tip or disconnected > tip) first,
    // else oldest LRU, NEVER evicting the current authoritative tip snapshot (even if > 64 MiB).
    while (m_active_snapshots.size() > MAX_ACTIVE_SNAPSHOTS ||
           m_active_snapshot_bytes > MAX_ACTIVE_SNAPSHOT_BYTES) {
        if (m_active_snapshots.size() <= 1) break;
        auto victim_lru = m_active_snapshot_lru.end();
        for (auto lit = m_active_snapshot_lru.begin(); lit != m_active_snapshot_lru.end(); ++lit) {
            if (!m_latest_tip_hash.IsNull() && *lit == m_latest_tip_hash) continue;
            const auto sit = m_active_snapshots.find(*lit);
            if (sit == m_active_snapshots.end()) continue;
            const int h = sit->second.first->height;
            if (m_latest_tip_height >= 0 &&
                (h > m_latest_tip_height || m_latest_tip_height - h > ANCESTOR_RECOVERY_MAX_DEPTH)) {
                victim_lru = lit;
                break;
            }
            if (victim_lru == m_active_snapshot_lru.end()) {
                victim_lru = lit;
            }
        }
        if (victim_lru == m_active_snapshot_lru.end()) break;
        auto sit = m_active_snapshots.find(*victim_lru);
        if (sit != m_active_snapshots.end()) {
            if (m_active_snapshot_bytes >= sit->second.first->memory_bytes) {
                m_active_snapshot_bytes -= sit->second.first->memory_bytes;
            } else {
                m_active_snapshot_bytes = 0;
            }
            m_active_snapshots.erase(sit);
        }
        m_active_snapshot_lru.erase(victim_lru);
    }

    WakeParentHashLocked(snap->block_hash);
    m_worker_poke = true;
    if (m_auto_worker_drain) m_cv.notify_one();
}

void PosCertificateService::StoreActiveSnapshot(std::shared_ptr<const PosElectionSnapshot> snap)
{
    if (!snap) return;
    LOCK(m_mutex);
    // Background snapshot storage NEVER modifies m_latest_tip_height or m_latest_tip_hash.
    StoreActiveSnapshotLocked(std::move(snap));
}

size_t PosCertificateService::ComputeInflightOnlySnapshotBytesLocked(
    std::unordered_set<const PosElectionSnapshot*>* live_ptrs_out) const
{
    std::unordered_set<const PosElectionSnapshot*> seen;
    auto collect_ptr = [&](const std::shared_ptr<const PosElectionSnapshot>& sp) {
        if (!sp) return;
        seen.insert(sp.get());
    };
    collect_ptr(m_executing_snapshot);
    for (const auto& [pid, pb] : m_peer_buckets) {
        (void)pid;
        for (const PairingJob& j : pb.jobs) {
            collect_ptr(j.snapshot);
        }
    }

    if (live_ptrs_out) *live_ptrs_out = seen;

    size_t orphan_bytes = 0;
    for (const PosElectionSnapshot* ptr : seen) {
        const auto ait = m_active_snapshots.find(ptr->block_hash);
        if (ait != m_active_snapshots.end() && ait->second.first.get() == ptr) continue;
        const auto rit = m_rival_snapshots.find(ptr->block_hash);
        if (rit != m_rival_snapshots.end() && rit->second.first.get() == ptr) continue;
        orphan_bytes += ptr->memory_bytes;
    }
    return orphan_bytes;
}

void PosCertificateService::StoreRivalSnapshot(std::shared_ptr<const PosElectionSnapshot> snap)
{
    if (!snap) return;
    LOCK(m_mutex);
    if (snap->memory_bytes > MAX_RIVAL_SNAPSHOT_BYTES) {
        return;
    }

    std::unordered_set<const PosElectionSnapshot*> live_inflight_ptrs;
    size_t inflight_only_bytes = ComputeInflightOnlySnapshotBytesLocked(&live_inflight_ptrs);

    auto existing_it = m_rival_snapshots.find(snap->block_hash);
    const bool replacing = (existing_it != m_rival_snapshots.end());
    size_t net_pool_delta_on_replace = snap->memory_bytes;
    if (replacing) {
        const PosElectionSnapshot* old_ptr = existing_it->second.first.get();
        if (old_ptr == snap.get()) {
            m_rival_snapshot_lru.splice(m_rival_snapshot_lru.end(), m_rival_snapshot_lru, existing_it->second.second);
            WakeParentHashLocked(snap->block_hash);
            m_worker_poke = true;
            if (m_auto_worker_drain) m_cv.notify_one();
            return;
        }
        // If old_ptr is NOT pinned by an in-flight job, replacing it frees old_ptr->memory_bytes;
        // if it IS pinned by an in-flight job, replacing it moves old_ptr into inflight_only_bytes (0 net RAM freed).
        if (!live_inflight_ptrs.count(old_ptr)) {
            net_pool_delta_on_replace = (snap->memory_bytes > old_ptr->memory_bytes)
                                            ? (snap->memory_bytes - old_ptr->memory_bytes)
                                            : 0;
        }
    }
    // If `snap` itself was already in `inflight_only_bytes`, admitting it into m_rival_snapshots adds 0 net live RAM.
    const bool snap_already_counted_inflight =
        live_inflight_ptrs.count(snap.get()) > 0 &&
        (!replacing || existing_it->second.first.get() != snap.get()) &&
        (!m_active_snapshots.count(snap->block_hash) ||
         m_active_snapshots.find(snap->block_hash)->second.first.get() != snap.get());
    if (snap_already_counted_inflight) {
        net_pool_delta_on_replace = 0;
    }

    auto total_live_with_candidate = [&]() EXCLUSIVE_LOCKS_REQUIRED(m_mutex) -> size_t {
        size_t base = m_rival_snapshot_bytes + inflight_only_bytes;
        if (replacing) {
            const PosElectionSnapshot* old_ptr = existing_it->second.first.get();
            if (!live_inflight_ptrs.count(old_ptr)) {
                base = (base >= old_ptr->memory_bytes) ? (base - old_ptr->memory_bytes) : 0;
            }
        }
        return base + (snap_already_counted_inflight ? 0 : snap->memory_bytes);
    };

    // Evict unreferenced rival snapshots first (those whose removal actually frees live heap bytes!).
    for (auto lit = m_rival_snapshot_lru.begin();
         lit != m_rival_snapshot_lru.end() &&
         ((m_rival_snapshots.size() + (replacing ? 0 : 1) > MAX_RIVAL_SNAPSHOTS) ||
          (total_live_with_candidate() > MAX_RIVAL_SNAPSHOT_BYTES));) {
        if (replacing && *lit == snap->block_hash) {
            ++lit;
            continue;
        }
        auto oit = m_rival_snapshots.find(*lit);
        if (oit == m_rival_snapshots.end()) {
            lit = m_rival_snapshot_lru.erase(lit);
            continue;
        }
        if (live_inflight_ptrs.count(oit->second.first.get())) {
            // Evicting a job-pinned snapshot does not free RAM; skip on the byte-reclaim pass.
            ++lit;
            continue;
        }
        if (m_rival_snapshot_bytes >= oit->second.first->memory_bytes) {
            m_rival_snapshot_bytes -= oit->second.first->memory_bytes;
        } else {
            m_rival_snapshot_bytes = 0;
        }
        m_rival_snapshots.erase(oit);
        lit = m_rival_snapshot_lru.erase(lit);
    }
    (void)net_pool_delta_on_replace;

    // Enforce hard 16 MiB total live rival + in-flight snapshot memory budget!
    if (total_live_with_candidate() > MAX_RIVAL_SNAPSHOT_BYTES) {
        return;
    }

    // If only the 32-count cap is exceeded (all remaining pool entries are job-pinned within 16 MiB),
    // evict oldest LRU entry from the pool index (its bytes remain accounted in inflight_only_bytes).
    while (!replacing && m_rival_snapshots.size() >= MAX_RIVAL_SNAPSHOTS && !m_rival_snapshot_lru.empty()) {
        const uint256 oldest_hash = m_rival_snapshot_lru.front();
        m_rival_snapshot_lru.pop_front();
        auto oit = m_rival_snapshots.find(oldest_hash);
        if (oit != m_rival_snapshots.end()) {
            if (m_rival_snapshot_bytes >= oit->second.first->memory_bytes) {
                m_rival_snapshot_bytes -= oit->second.first->memory_bytes;
            } else {
                m_rival_snapshot_bytes = 0;
            }
            m_rival_snapshots.erase(oit);
        }
    }

    existing_it = m_rival_snapshots.find(snap->block_hash);
    if (existing_it != m_rival_snapshots.end()) {
        if (m_rival_snapshot_bytes >= existing_it->second.first->memory_bytes) {
            m_rival_snapshot_bytes -= existing_it->second.first->memory_bytes;
        } else {
            m_rival_snapshot_bytes = 0;
        }
        m_rival_snapshot_lru.splice(m_rival_snapshot_lru.end(), m_rival_snapshot_lru, existing_it->second.second);
        existing_it->second.first = snap;
        m_rival_snapshot_bytes += snap->memory_bytes;
    } else {
        m_rival_snapshot_lru.push_back(snap->block_hash);
        auto lru_it = std::prev(m_rival_snapshot_lru.end());
        m_rival_snapshots.emplace(snap->block_hash, std::make_pair(snap, lru_it));
        m_rival_snapshot_bytes += snap->memory_bytes;
    }

    WakeParentHashLocked(snap->block_hash);
    m_worker_poke = true;
    if (m_auto_worker_drain) m_cv.notify_one();
}

void PosCertificateService::NotifyBlockIndexed(const uint256& block_hash)
{
    if (block_hash.IsNull()) return;
    LOCK(m_mutex);
    if (!m_running) return;
    WakeParentHashLocked(block_hash);
    m_worker_poke = true;
    if (m_auto_worker_drain) m_cv.notify_one();
}

void PosCertificateService::NotifyActiveTipSnapshot(const uint256& block_hash,
                                                    int height,
                                                    const uint256& anchor_hash,
                                                    const uint256& child_seed,
                                                    RawElectionInputs&& raw)
{
    if (block_hash.IsNull()) return;
    LOCK(m_mutex);
    if (!m_running || !m_startup_ready) return;
    UpdateAuthoritativeTipLocked(block_hash, height);
    while (m_raw_active_ingress.size() >= MAX_SNAPSHOT_INGRESS) {
        m_raw_active_ingress.pop_front();
    }
    m_raw_active_ingress.push_back(RawSnapshotIngress{block_hash, height, anchor_hash, child_seed, std::move(raw)});
    WakeParentHashLocked(block_hash);
    m_worker_poke = true;
    if (m_auto_worker_drain) m_cv.notify_one();
}

void PosCertificateService::NotifyRivalSnapshot(const uint256& block_hash,
                                                int height,
                                                const uint256& anchor_hash,
                                                const uint256& child_seed,
                                                RawElectionInputs&& raw)
{
    if (block_hash.IsNull()) return;
    LOCK(m_mutex);
    if (!m_running || !m_startup_ready) return;
    while (m_raw_rival_ingress.size() >= MAX_SNAPSHOT_INGRESS) {
        m_raw_rival_ingress.pop_front();
    }
    m_raw_rival_ingress.push_back(RawSnapshotIngress{block_hash, height, anchor_hash, child_seed, std::move(raw)});
    WakeParentHashLocked(block_hash);
    m_worker_poke = true;
    if (m_auto_worker_drain) m_cv.notify_one();
}

void PosCertificateService::NotifyBlockDataDiscarded(const uint256& block_hash)
{
    if (block_hash.IsNull()) return;
    LOCK(m_mutex);
    if (!m_running) return;
    // Ignore hashes that are neither in m_verified_certs nor m_provisional_certs so irrelevant
    // block-data discards cannot overflow or evict retained certificate discard notifications.
    if (!m_verified_certs.count(block_hash) && !m_provisional_certs.count(block_hash)) {
        return;
    }
    if (m_discarded_events_set.count(block_hash)) {
        return;
    }
    if (m_discarded_events.size() >= MAX_VERIFIED_CERTS) {
        m_discard_overflow = true;
    } else {
        m_discarded_events_set.insert(block_hash);
        m_discarded_events.push_back(block_hash);
    }
    m_worker_poke = true;
    if (m_auto_worker_drain) m_cv.notify_one();
}

void PosCertificateService::NotifyBlocksRevived(std::vector<uint256> hashes)
{
    if (hashes.empty()) return;
    LOCK(m_mutex);
    if (!m_running) return;
    for (const uint256& h : hashes) {
        if (h.IsNull()) continue;
        EraseInvalidatedHashLocked(h);
        WakeParentHashLocked(h);
    }
    for (auto& [bh, entry] : m_provisional_certs) {
        if (entry.invalidated && !IsInvalidatedLocked(bh, entry.parent_hash)) {
            entry.invalidated = false;
        }
    }
    if (m_revived_events.size() >= MAX_REVIVED_EVENT_BATCHES) {
        m_revival_overflow = true;
        TriggerWakeOverflowLocked();
    } else {
        m_revived_events.push_back(std::move(hashes));
    }
    m_worker_poke = true;
    if (m_auto_worker_drain) m_cv.notify_one();
}

void PosCertificateService::RecordInvalidatedHashLocked(const uint256& block_hash)
{
    if (block_hash.IsNull()) return;
    auto it = m_invalidated_hashes.find(block_hash);
    if (it != m_invalidated_hashes.end()) {
        m_invalidated_lru.splice(m_invalidated_lru.end(), m_invalidated_lru, it->second);
        return;
    }
    while (m_invalidated_hashes.size() >= MAX_INVALIDATED_HASHES && !m_invalidated_lru.empty()) {
        const uint256 oldest = m_invalidated_lru.front();
        m_invalidated_lru.pop_front();
        m_invalidated_hashes.erase(oldest);
    }
    m_invalidated_lru.push_back(block_hash);
    auto lru_it = std::prev(m_invalidated_lru.end());
    m_invalidated_hashes.emplace(block_hash, lru_it);
}

void PosCertificateService::EraseInvalidatedHashLocked(const uint256& block_hash)
{
    auto it = m_invalidated_hashes.find(block_hash);
    if (it == m_invalidated_hashes.end()) return;
    m_invalidated_lru.erase(it->second);
    m_invalidated_hashes.erase(it);
}

bool PosCertificateService::IsInvalidatedLocked(const uint256& block_hash, const uint256& parent_hash) const
{
    return (!block_hash.IsNull() && m_invalidated_hashes.count(block_hash) > 0) ||
           (!parent_hash.IsNull() && m_invalidated_hashes.count(parent_hash) > 0);
}

void PosCertificateService::NotifyBlockInvalidated(const uint256& block_hash)
{
    if (block_hash.IsNull()) return;
    const int64_t now_ms = NowSteadyMs();
    LOCK(m_mutex);
    RecordInvalidatedHashLocked(block_hash);

    auto it = m_provisional_certs.find(block_hash);
    if (it != m_provisional_certs.end()) {
        it->second.invalidated = true;
    }
    for (auto& [h, entry] : m_provisional_certs) {
        (void)h;
        if (entry.parent_hash == block_hash) {
            entry.invalidated = true;
        }
    }

    // Cancel any queued (non-executing) PairingJobs whose block_hash or parent_hash matches block_hash,
    // erasing their m_inflight entries while retaining them in m_pending in case of later revival.
    bool freed_any_slot = false;
    for (auto& [pid, pb] : m_peer_buckets) {
        for (auto jit = pb.jobs.begin(); jit != pb.jobs.end();) {
            if (jit->parsed.block_hash == block_hash || jit->key.parent_hash == block_hash) {
                std::vector<NodeId> job_peers;
                auto iit = m_inflight.find(jit->key);
                if (iit != m_inflight.end()) {
                    job_peers = iit->second.peers;
                    if (!iit->second.executing) {
                        m_inflight.erase(iit);
                    }
                }
                if (jit->key.provisional) {
                    auto pit = m_pending.find(jit->key.content_id);
                    if (pit != m_pending.end() &&
                        jit->snapshot &&
                        pit->second.last_provisional_base_hash == jit->snapshot->block_hash) {
                        pit->second.last_provisional_base_hash.SetNull();
                    }
                } else {
                    const NodeId owner = jit->primary_peer;
                    if (AdmitPendingLocked(jit->header, jit->parsed, owner, now_ms)) {
                        auto pit = m_pending.find(jit->key.content_id);
                        if (pit != m_pending.end()) {
                            for (NodeId ann : job_peers) {
                                if (ann >= 0 &&
                                    std::find(pit->second.announcers.begin(), pit->second.announcers.end(), ann) ==
                                        pit->second.announcers.end() &&
                                    pit->second.announcers.size() < MAX_PENDING_ANNOUNCERS) {
                                    pit->second.announcers.push_back(ann);
                                }
                            }
                        }
                    }
                }
                jit = pb.jobs.erase(jit);
                freed_any_slot = true;
            } else {
                ++jit;
            }
        }
        if (pb.jobs.empty()) {
            if (m_reserved_global_peer && *m_reserved_global_peer == pid) {
                m_reserved_global_peer.reset();
            }
            if (pb.in_drr_ring) {
                pb.in_drr_ring = false;
                m_drr_active_peers.erase(
                    std::remove(m_drr_active_peers.begin(), m_drr_active_peers.end(), pid),
                    m_drr_active_peers.end());
            }
        }
    }

    if (freed_any_slot && !m_pending.empty()) {
        m_slot_freed_retry = true;
        m_worker_poke = true;
        if (m_auto_worker_drain) m_cv.notify_one();
    }
}

double PosCertificateService::PeerNetAvailableTokensLocked(NodeId peer_id, const InflightKey* stop_before_key) const
{
    const auto bit = m_peer_buckets.find(peer_id);
    if (bit == m_peer_buckets.end()) {
        return PEER_BUCKET_BURST;
    }
    double backlog_cost = 0.0;
    for (const PairingJob& j : bit->second.jobs) {
        if (stop_before_key && j.key == *stop_before_key) {
            break;
        }
        backlog_cost += static_cast<double>(std::max(1, j.cost));
    }
    return bit->second.tokens - backlog_cost;
}

void PosCertificateService::NotifyPeerDisconnected(NodeId peer_id)
{
    const int64_t now_ms = NowSteadyMs();
    LOCK(m_mutex);
    RefillTokensLocked(now_ms);

    // 1. Prune pending entries belonging to peer_id, transferring ownership AND ready-queue membership
    // if a surviving announcer remains within per-peer pending caps.
    auto pit = m_peer_pending_by_seq.find(peer_id);
    if (pit != m_peer_pending_by_seq.end()) {
        std::vector<uint256> owned_cids;
        owned_cids.reserve(pit->second.size());
        for (const auto& [seq, cid] : pit->second) {
            (void)seq;
            owned_cids.push_back(cid);
        }
        for (const uint256& cid : owned_cids) {
            auto eit = m_pending.find(cid);
            if (eit == m_pending.end()) continue;
            PendingEntry& entry = eit->second;
            entry.announcers.erase(
                std::remove(entry.announcers.begin(), entry.announcers.end(), peer_id),
                entry.announcers.end());
            NodeId new_owner = -1;
            for (NodeId candidate : entry.announcers) {
                if (candidate < 0 || candidate == peer_id) continue;
                const auto cseq_it = m_peer_pending_by_seq.find(candidate);
                const size_t cand_count = (cseq_it == m_peer_pending_by_seq.end()) ? 0 : cseq_it->second.size();
                const auto cbytes_it = m_peer_pending_bytes.find(candidate);
                const size_t cand_bytes = (cbytes_it == m_peer_pending_bytes.end()) ? 0 : cbytes_it->second;
                if (cand_count + 1 <= MAX_PEER_PENDING_ENTRIES &&
                    cand_bytes + entry.bytes <= MAX_PEER_PENDING_BYTES) {
                    new_owner = candidate;
                    break;
                }
            }
            if (new_owner >= 0) {
                m_peer_pending_by_seq[peer_id].erase(entry.seq);
                if (m_peer_pending_bytes[peer_id] >= entry.bytes) {
                    m_peer_pending_bytes[peer_id] -= entry.bytes;
                } else {
                    m_peer_pending_bytes[peer_id] = 0;
                }
                entry.owner_peer = new_owner;
                m_peer_pending_by_seq[new_owner][entry.seq] = cid;
                m_peer_pending_bytes[new_owner] += entry.bytes;

                if (entry.in_ready) {
                    // Hand off ready-queue membership directly from peer_id to new_owner so entry stays in_ready!
                    auto old_bit = m_peer_buckets.find(peer_id);
                    if (old_bit != m_peer_buckets.end()) {
                        auto& old_rc = old_bit->second.ready_cids;
                        const size_t before = old_rc.size();
                        old_rc.erase(std::remove(old_rc.begin(), old_rc.end(), cid), old_rc.end());
                        const size_t removed = before - old_rc.size();
                        if (m_ready_count >= removed) {
                            m_ready_count -= removed;
                        } else {
                            m_ready_count = 0;
                        }
                    }
                    PeerBucketState& new_pb = m_peer_buckets[new_owner];
                    new_pb.ready_cids.push_back(cid);
                    ++m_ready_count;
                    if (!new_pb.in_ready_ring) {
                        new_pb.in_ready_ring = true;
                        m_ready_drr_ring.push_back(new_owner);
                    }
                }
            } else {
                ErasePendingByCidLocked(cid);
            }
        }
        m_peer_pending_by_seq.erase(peer_id);
        m_peer_pending_bytes.erase(peer_id);
    }

    // Scrub peer_id from non-owned pending entry announcer lists.
    for (auto& [cid, entry] : m_pending) {
        (void)cid;
        entry.announcers.erase(
            std::remove(entry.announcers.begin(), entry.announcers.end(), peer_id),
            entry.announcers.end());
    }

    // 2. Clean ready & pairing DRR queues for peer_id, re-homing multi-announcer queued jobs!
    bool freed_inflight_slot = false;
    std::deque<PairingJob> displaced_jobs;
    auto bit = m_peer_buckets.find(peer_id);
    if (bit != m_peer_buckets.end()) {
        if (m_ready_count >= bit->second.ready_cids.size()) {
            m_ready_count -= bit->second.ready_cids.size();
        } else {
            m_ready_count = 0;
        }
        for (const uint256& cid : bit->second.ready_cids) {
            auto eit = m_pending.find(cid);
            if (eit != m_pending.end()) {
                eit->second.in_ready = false;
            }
        }
        displaced_jobs = std::move(bit->second.jobs);
        m_peer_buckets.erase(bit);
    }

    m_ready_drr_ring.erase(
        std::remove(m_ready_drr_ring.begin(), m_ready_drr_ring.end(), peer_id),
        m_ready_drr_ring.end());
    m_drr_active_peers.erase(
        std::remove(m_drr_active_peers.begin(), m_drr_active_peers.end(), peer_id),
        m_drr_active_peers.end());
    if (m_reserved_global_peer && *m_reserved_global_peer == peer_id) {
        m_reserved_global_peer.reset();
    }

    for (PairingJob& job : displaced_jobs) {
        auto iit = m_inflight.find(job.key);
        if (iit == m_inflight.end()) continue;
        auto& peers = iit->second.peers;
        peers.erase(std::remove(peers.begin(), peers.end(), peer_id), peers.end());
        if (peers.empty()) {
            if (job.key.provisional) {
                auto pend_it = m_pending.find(job.key.content_id);
                if (pend_it != m_pending.end() &&
                    job.snapshot &&
                    pend_it->second.last_provisional_base_hash == job.snapshot->block_hash) {
                    pend_it->second.last_provisional_base_hash.SetNull();
                }
            }
            m_inflight.erase(iit);
            freed_inflight_slot = true;
            continue;
        }

        // Select surviving announcer with the most available net tokens (preferring buckets under MAX_PEER_QUEUED_JOBS,
        // falling back to best surviving announcer so an already-admitted multi-announcer job is never orphaned or lost).
        NodeId best_under_cap = -1;
        double best_under_cap_tokens = -1e18;
        NodeId best_any = -1;
        double best_any_tokens = -1e18;
        for (NodeId cand : peers) {
            if (cand < 0 || cand == peer_id) continue;
            const auto cbit = m_peer_buckets.find(cand);
            const size_t cjobs = (cbit == m_peer_buckets.end()) ? 0 : cbit->second.jobs.size();
            const double net_tok = PeerNetAvailableTokensLocked(cand);
            if (best_any < 0 || net_tok > best_any_tokens) {
                best_any = cand;
                best_any_tokens = net_tok;
            }
            if (cjobs < MAX_PEER_QUEUED_JOBS && (best_under_cap < 0 || net_tok > best_under_cap_tokens)) {
                best_under_cap = cand;
                best_under_cap_tokens = net_tok;
            }
        }
        const NodeId target_peer = (best_under_cap >= 0) ? best_under_cap : best_any;
        if (target_peer < 0) {
            m_inflight.erase(iit);
            freed_inflight_slot = true;
            continue;
        }

        job.primary_peer = target_peer;
        iit->second.bucket_peer = target_peer;
        PeerBucketState& target_pb = m_peer_buckets[target_peer];
        target_pb.jobs.push_back(std::move(job));
        if (!target_pb.in_drr_ring) {
            target_pb.in_drr_ring = true;
            target_pb.deficit = std::min<double>(target_pb.deficit, target_pb.tokens);
            m_drr_active_peers.push_back(target_peer);
        }
        m_worker_poke = true;
        if (m_auto_worker_drain) m_cv.notify_one();
    }

    // 3. Scrub peer_id from other m_inflight entries (never erasing executing jobs; maintaining strict 1-to-1 invariant).
    for (auto iit = m_inflight.begin(); iit != m_inflight.end();) {
        auto& st = iit->second;
        st.peers.erase(std::remove(st.peers.begin(), st.peers.end(), peer_id), st.peers.end());
        if (!st.executing && !m_peer_buckets.count(st.bucket_peer)) {
            iit = m_inflight.erase(iit);
            freed_inflight_slot = true;
        } else {
            ++iit;
        }
    }

    // 4. Scrub peer_id from verified/provisional sources and 1-to-1 intrusive requested-blocks LRU.
    for (auto& [bh, ve] : m_verified_certs) {
        (void)bh;
        ve.sources.erase(std::remove(ve.sources.begin(), ve.sources.end(), peer_id), ve.sources.end());
        ve.last_fetch_ms.erase(peer_id);
    }
    for (auto& [bh, pe] : m_provisional_certs) {
        (void)bh;
        pe.sources.erase(std::remove(pe.sources.begin(), pe.sources.end(), peer_id), pe.sources.end());
        pe.last_fetch_ms.erase(peer_id);
    }
    for (auto it = m_requested_blocks.begin(); it != m_requested_blocks.end();) {
        it->second.peers.erase(peer_id);
        if (it->second.peers.empty()) {
            m_requested_blocks_lru.erase(it->second.lru_it);
            it = m_requested_blocks.erase(it);
        } else {
            ++it;
        }
    }

    if (freed_inflight_slot && !m_pending.empty()) {
        m_slot_freed_retry = true;
        m_worker_poke = true;
        if (m_auto_worker_drain) m_cv.notify_one();
    }
}

void PosCertificateService::EraseProvisionalCertLocked(const uint256& block_hash)
{
    auto it = m_provisional_certs.find(block_hash);
    if (it == m_provisional_certs.end()) return;
    m_provisional_lru.erase(it->second.order_it);
    m_provisional_certs.erase(it);
}

void PosCertificateService::PruneExpiredProvisionalLocked(int64_t now_ms)
{
    while (!m_provisional_lru.empty()) {
        const uint256 oldest_hash = m_provisional_lru.front();
        auto it = m_provisional_certs.find(oldest_hash);
        if (it == m_provisional_certs.end()) {
            m_provisional_lru.pop_front();
            continue;
        }
        if (it->second.first_seen_ms > 0 && now_ms - it->second.first_seen_ms >= POS_CERT_HOLD_MS) {
            m_provisional_lru.pop_front();
            m_provisional_certs.erase(it);
        } else {
            break;
        }
    }
}

void PosCertificateService::RecordProvisionalHeightPinLocked(int height, int64_t first_seen_ms)
{
    while (!m_provisional_height_pin_start_ms.empty() &&
           m_provisional_height_pin_start_ms.begin()->first <= m_latest_tip_height) {
        m_provisional_height_pin_start_ms.erase(m_provisional_height_pin_start_ms.begin());
    }
    // Non-refreshing per-height deadline: try_emplace records ONLY the first provisional pin at `height`,
    // so rotating distinct provisional block hashes at tip+1 never extends the hold past POS_CERT_HOLD_MS!
    m_provisional_height_pin_start_ms.try_emplace(height, first_seen_ms);
    while (m_provisional_height_pin_start_ms.size() > MAX_PROVISIONAL_HEIGHT_PINS) {
        auto victim = std::prev(m_provisional_height_pin_start_ms.end());
        if (m_latest_tip_height >= 0 && victim->first == m_latest_tip_height + 1 &&
            m_provisional_height_pin_start_ms.begin()->first != m_latest_tip_height + 1) {
            victim = m_provisional_height_pin_start_ms.begin();
        }
        m_provisional_height_pin_start_ms.erase(victim);
    }
}

bool PosCertificateService::HasProvisionalPinAt(int height, int64_t now_ms) const
{
    const int64_t effective_now = now_ms >= 0 ? std::max<int64_t>(1, now_ms) : NowSteadyMs();
    LOCK(m_mutex);
    const auto hit = m_provisional_height_pin_start_ms.find(height);
    if (hit == m_provisional_height_pin_start_ms.end() ||
        hit->second <= 0 ||
        effective_now - hit->second >= POS_CERT_HOLD_MS) {
        return false;
    }
    for (const auto& [hash, entry] : m_provisional_certs) {
        (void)hash;
        if (entry.height == height && !entry.invalidated && entry.first_seen_ms > 0 &&
            effective_now - entry.first_seen_ms < POS_CERT_HOLD_MS) {
            return true;
        }
    }
    return false;
}

bool PosCertificateService::HasAdmittedCert(const uint256& block_hash) const
{
    const int64_t now_ms = NowSteadyMs();
    LOCK(m_mutex);
    if (m_verified_certs.count(block_hash) > 0) return true;
    const auto pit = m_provisional_certs.find(block_hash);
    return pit != m_provisional_certs.end() &&
           !pit->second.invalidated &&
           now_ms - pit->second.first_seen_ms < POS_CERT_HOLD_MS;
}

void PosCertificateService::RecordRequestedBlockLocked(const uint256& block_hash, const std::vector<NodeId>& targets)
{
    if (block_hash.IsNull()) return;
    std::vector<NodeId> valid_targets;
    valid_targets.reserve(targets.size());
    for (NodeId pid : targets) {
        if (pid >= 0) valid_targets.push_back(pid);
    }
    if (valid_targets.empty()) return;

    auto it = m_requested_blocks.find(block_hash);
    if (it != m_requested_blocks.end()) {
        m_requested_blocks_lru.splice(m_requested_blocks_lru.end(), m_requested_blocks_lru, it->second.lru_it);
        for (NodeId pid : valid_targets) {
            it->second.peers.insert(pid);
        }
        return;
    }

    while (m_requested_blocks.size() >= MAX_REQUESTED_BLOCKS && !m_requested_blocks_lru.empty()) {
        const uint256 oldest = m_requested_blocks_lru.front();
        m_requested_blocks_lru.pop_front();
        m_requested_blocks.erase(oldest);
    }

    m_requested_blocks_lru.push_back(block_hash);
    auto lru_it = std::prev(m_requested_blocks_lru.end());
    RequestedBlockEntry entry;
    entry.lru_it = lru_it;
    for (NodeId pid : valid_targets) {
        entry.peers.insert(pid);
    }
    m_requested_blocks.emplace(block_hash, std::move(entry));
}

bool PosCertificateService::ConsumeRequestedBlock(const uint256& block_hash, NodeId peer_id)
{
    LOCK(m_mutex);
    const auto it = m_requested_blocks.find(block_hash);
    if (it == m_requested_blocks.end()) return false;
    if (it->second.peers.erase(peer_id) == 0) {
        return false;
    }
    if (it->second.peers.empty()) {
        m_requested_blocks_lru.erase(it->second.lru_it);
        m_requested_blocks.erase(it);
    }
    return true;
}

std::optional<PosCertificateService::TerminalVerdict> PosCertificateService::LookupTerminalLocked(
    const TerminalKey& key)
{
    auto it = m_terminal_cache.find(key);
    if (it == m_terminal_cache.end()) return std::nullopt;
    m_terminal_lru.splice(m_terminal_lru.end(), m_terminal_lru, it->second.lru_it);
    return it->second.verdict;
}

void PosCertificateService::InsertTerminalLocked(const TerminalKey& key,
                                                 TerminalVerdict verdict,
                                                 const uint256& block_hash)
{
    auto it = m_terminal_cache.find(key);
    if (it != m_terminal_cache.end()) {
        it->second.verdict = verdict;
        if (!block_hash.IsNull()) it->second.block_hash = block_hash;
        m_terminal_lru.splice(m_terminal_lru.end(), m_terminal_lru, it->second.lru_it);
        return;
    }
    m_terminal_lru.push_back(key);
    auto lru_it = std::prev(m_terminal_lru.end());
    m_terminal_cache.emplace(key, TerminalEntry{verdict, block_hash, lru_it});
    while (m_terminal_cache.size() > MAX_TERMINAL_CACHE && !m_terminal_lru.empty()) {
        const TerminalKey oldest = m_terminal_lru.front();
        m_terminal_lru.pop_front();
        m_terminal_cache.erase(oldest);
    }
}

void PosCertificateService::EraseTerminalLocked(const TerminalKey& key)
{
    auto it = m_terminal_cache.find(key);
    if (it == m_terminal_cache.end()) return;
    m_terminal_lru.erase(it->second.lru_it);
    m_terminal_cache.erase(it);
}

void PosCertificateService::RecordVerifiedCertLocked(const CBlockHeader& header,
                                                     const uint256& content_id,
                                                     int height,
                                                     int signer_count,
                                                     int active_tip_height,
                                                     const std::vector<NodeId>& peers)
{
    const Consensus::Params& consensus = m_chainparams ? m_chainparams->GetConsensus() : Params().GetConsensus();
    int parsed_header_signers = 0;
    if (!ParsePosCertHeader(header, consensus, parsed_header_signers)) {
        return;
    }
    const int effective_signers =
        signer_count > 0 ? std::min(signer_count, parsed_header_signers) : parsed_header_signers;

    const uint256 block_hash = header.GetHash();
    EraseProvisionalCertLocked(block_hash);

    auto existing = m_verified_certs.find(block_hash);
    if (existing != m_verified_certs.end()) {
        VerifiedCertEntry& ve = existing->second;
        if (ve.height != height) {
            auto old_hit = m_verified_by_height.find(ve.height);
            if (old_hit != m_verified_by_height.end()) {
                old_hit->second.erase(block_hash);
                if (old_hit->second.empty()) m_verified_by_height.erase(old_hit);
            }
            ve.height = height;
            m_verified_by_height[height].insert(block_hash);
        }
        // Never overwrite an already-stored fuller certificate with a weaker header!
        if (parsed_header_signers >= ve.signer_count && effective_signers >= ve.signer_count) {
            ve.header = header;
            ve.signer_count = std::max(ve.signer_count, effective_signers);
        } else if (signer_count > 0 && parsed_header_signers < signer_count) {
            // Caller passed a stale weaker header paired with an upgraded index count; do not mark sub-quorum cid verified.
            return;
        }
        if (std::find(ve.verified_content_ids.begin(), ve.verified_content_ids.end(), content_id) ==
            ve.verified_content_ids.end()) {
            ve.verified_content_ids.push_back(content_id);
            while (ve.verified_content_ids.size() > MAX_CONTENT_IDS_PER_HASH) {
                const uint256 evicted_cid = ve.verified_content_ids.front();
                ve.verified_content_ids.pop_front();
                EraseTerminalLocked(TerminalKey{evicted_cid, uint256(), uint256()});
            }
        }
        for (NodeId pid : peers) {
            if (pid < 0) continue;
            if (std::find(ve.sources.begin(), ve.sources.end(), pid) == ve.sources.end()) {
                if (ve.sources.size() >= MAX_SOURCES_PER_HASH) ve.sources.pop_front();
                ve.sources.push_back(pid);
            }
        }
        InsertTerminalLocked(TerminalKey{content_id, uint256(), uint256()}, TerminalVerdict::VerifiedQuorum, block_hash);
        return;
    }

    auto evict_oldest_at_height = [&](std::map<int, std::set<uint256>>::iterator hit) EXCLUSIVE_LOCKS_REQUIRED(m_mutex) {
        uint256 victim_hash;
        uint64_t oldest_seq = UINT64_MAX;
        bool found = false;
        for (const uint256& cand_hash : hit->second) {
            const auto vit = m_verified_certs.find(cand_hash);
            const uint64_t seq = (vit != m_verified_certs.end()) ? vit->second.inserted_seq : 0;
            if (!found || seq < oldest_seq) {
                found = true;
                oldest_seq = seq;
                victim_hash = cand_hash;
            }
        }
        if (!found) return;
        hit->second.erase(victim_hash);
        if (hit->second.empty()) {
            m_verified_by_height.erase(hit);
        }
        auto vit = m_verified_certs.find(victim_hash);
        if (vit != m_verified_certs.end()) {
            for (const uint256& cid : vit->second.verified_content_ids) {
                EraseTerminalLocked(TerminalKey{cid, uint256(), uint256()});
            }
            m_verified_certs.erase(vit);
        }
    };

    const int ref_tip = active_tip_height >= 0 ? active_tip_height : m_latest_tip_height;

    // 1. Evict stale heights strictly below ref_tip (lowest height first).
    while (m_verified_certs.size() >= MAX_VERIFIED_CERTS && !m_verified_by_height.empty() &&
           m_verified_by_height.begin()->first < ref_tip) {
        auto lowest = m_verified_by_height.begin();
        if (height < lowest->first) {
            // Still record VerifiedQuorum in terminal cache so duplicates do not re-run pairings.
            InsertTerminalLocked(TerminalKey{content_id, uint256(), uint256()}, TerminalVerdict::VerifiedQuorum, block_hash);
            return;
        }
        evict_oldest_at_height(lowest);
    }

    // 2. If still at cap, evict from furthest future height while protecting tip and tip+1;
    // when all 256 entries are at tip / tip+1 and incoming is at tip / tip+1, evict the oldest entry.
    while (m_verified_certs.size() >= MAX_VERIFIED_CERTS && !m_verified_by_height.empty()) {
        auto highest = std::prev(m_verified_by_height.end());
        if (highest->first <= ref_tip + 1) {
            if (height == ref_tip + 1 || height == ref_tip) {
                if (height == ref_tip + 1 && m_verified_by_height.begin()->first <= ref_tip) {
                    evict_oldest_at_height(m_verified_by_height.begin());
                } else {
                    evict_oldest_at_height(highest);
                }
                break;
            }
            InsertTerminalLocked(TerminalKey{content_id, uint256(), uint256()}, TerminalVerdict::VerifiedQuorum, block_hash);
            return;
        }
        if (height >= highest->first) {
            InsertTerminalLocked(TerminalKey{content_id, uint256(), uint256()}, TerminalVerdict::VerifiedQuorum, block_hash);
            return;
        }
        evict_oldest_at_height(highest);
    }

    VerifiedCertEntry ve;
    ve.inserted_seq = ++m_next_verified_seq;
    ve.header = header;
    ve.height = height;
    ve.signer_count = effective_signers;
    ve.verified_content_ids.push_back(content_id);
    for (NodeId pid : peers) {
        if (pid < 0) continue;
        if (std::find(ve.sources.begin(), ve.sources.end(), pid) == ve.sources.end()) {
            if (ve.sources.size() >= MAX_SOURCES_PER_HASH) ve.sources.pop_front();
            ve.sources.push_back(pid);
        }
    }
    m_verified_certs.emplace(block_hash, std::move(ve));
    m_verified_by_height[height].insert(block_hash);
    InsertTerminalLocked(TerminalKey{content_id, uint256(), uint256()}, TerminalVerdict::VerifiedQuorum, block_hash);
}

void PosCertificateService::AttachVerifiedSourceLocked(const uint256& block_hash,
                                                       NodeId peer_id,
                                                       bool& should_fetch_out,
                                                       int64_t now_ms)
{
    should_fetch_out = false;
    if (peer_id < 0 || block_hash.IsNull()) return;
    auto it = m_verified_certs.find(block_hash);
    if (it == m_verified_certs.end()) return;
    VerifiedCertEntry& ve = it->second;
    if (std::find(ve.sources.begin(), ve.sources.end(), peer_id) == ve.sources.end()) {
        if (ve.sources.size() >= MAX_SOURCES_PER_HASH) ve.sources.pop_front();
        ve.sources.push_back(peer_id);
    }
    auto fit = ve.last_fetch_ms.find(peer_id);
    if (fit == ve.last_fetch_ms.end() || now_ms - fit->second >= BODY_FETCH_COOLDOWN_MS) {
        ve.last_fetch_ms[peer_id] = now_ms;
        should_fetch_out = true;
    }
}

void PosCertificateService::AttachProvisionalSourceLocked(const uint256& block_hash,
                                                          const uint256& content_id,
                                                          int candidate_signers_or_zero,
                                                          NodeId peer_id,
                                                          bool& matched_out,
                                                          bool& should_fetch_out,
                                                          int64_t now_ms)
{
    matched_out = false;
    should_fetch_out = false;
    if (block_hash.IsNull()) return;
    auto it = m_provisional_certs.find(block_hash);
    if (it == m_provisional_certs.end() || it->second.invalidated) return;
    ProvisionalCertEntry& pe = it->second;
    if (pe.first_seen_ms <= 0 || now_ms - pe.first_seen_ms >= POS_CERT_HOLD_MS) return;

    const bool covered = (pe.relayed_content_ids.count(content_id) > 0) ||
                         (candidate_signers_or_zero > 0 && candidate_signers_or_zero <= pe.signer_count);
    if (!covered) return;

    matched_out = true;
    if (peer_id < 0) return;
    if (std::find(pe.sources.begin(), pe.sources.end(), peer_id) == pe.sources.end()) {
        if (pe.sources.size() >= MAX_SOURCES_PER_HASH) pe.sources.pop_front();
        pe.sources.push_back(peer_id);
    }
    auto fit = pe.last_fetch_ms.find(peer_id);
    if (fit == pe.last_fetch_ms.end() || now_ms - fit->second >= BODY_FETCH_COOLDOWN_MS) {
        pe.last_fetch_ms[peer_id] = now_ms;
        should_fetch_out = true;
    }
}

void PosCertificateService::NoteLocalCertificate(const CBlockHeader& header,
                                                 int height,
                                                 int signer_count,
                                                 int active_tip_height)
{
    if (!g_con_pos || !g_pos_bls || g_pos_committee_size <= 1) return;
    if (header.proof.solution.empty()) return;
    const CChainParams* chainparams = nullptr;
    {
        LOCK(m_mutex);
        chainparams = m_chainparams;
    }
    const Consensus::Params& consensus = chainparams ? chainparams->GetConsensus() : Params().GetConsensus();
    int parsed_signers = 0;
    if (!ParsePosCertHeader(header, consensus, parsed_signers)) return;

    const uint256 cid = PosGossipContentId(header);
    LOCK(m_mutex);
    RecordVerifiedCertLocked(header, cid, height, signer_count, active_tip_height, {});
}

std::optional<CBlockHeader> PosCertificateService::GetCertificate(const uint256& block_hash)
{
    if (block_hash.IsNull()) return std::nullopt;
    const int64_t now_ms = NowSteadyMs();
    {
        LOCK(m_mutex);
        const auto it = m_verified_certs.find(block_hash);
        if (it != m_verified_certs.end()) {
            return it->second.header;
        }
        const auto pit = m_provisional_certs.find(block_hash);
        if (pit != m_provisional_certs.end() &&
            !pit->second.invalidated &&
            pit->second.first_seen_ms > 0 &&
            now_ms - pit->second.first_seen_ms < POS_CERT_HOLD_MS) {
            return pit->second.header;
        }
    }

    if (const std::shared_ptr<PosProducer> prod = GetActivePosProducer()) {
        if (std::optional<CBlockHeader> cert = prod->GetCertificate(block_hash)) {
            return cert;
        }
    }

    ChainstateManager* chainman = nullptr;
    const CChainParams* chainparams = nullptr;
    {
        LOCK(m_mutex);
        chainman = m_chainman;
        chainparams = m_chainparams;
    }
    if (!chainman || !chainparams || !g_con_pos || !g_pos_bls || g_pos_committee_size <= 1) {
        return std::nullopt;
    }

    const CBlockIndex* pindex = nullptr;
    bool have_data = false;
    bool is_trimmed = false;
    {
        LOCK(::cs_main);
        pindex = chainman->m_blockman.LookupBlockIndex(block_hash);
        if (!pindex || !PosIndexCertifies(pindex)) {
            return std::nullopt;
        }
        if (!pindex->trimmed()) {
            CBlockHeader hdr = pindex->GetBlockHeader();
            if (!hdr.proof.solution.empty()) return hdr;
        }
        is_trimmed = pindex->trimmed();
        have_data = (pindex->nStatus & BLOCK_HAVE_DATA) != 0;
    }

    // Rare trimmed-header / disk fallback is strictly rate-limited (burst 4, refill 2/s)
    // so GETPOSCERT on the P2P message-handler thread can never trigger unbounded disk reads.
    {
        LOCK(m_mutex);
        if (m_getcert_disk_last_refill_ms == 0) {
            m_getcert_disk_last_refill_ms = now_ms;
        } else if (now_ms > m_getcert_disk_last_refill_ms) {
            const double elapsed_s = (now_ms - m_getcert_disk_last_refill_ms) / 1000.0;
            m_getcert_disk_tokens = std::min<double>(
                GETCERT_DISK_BURST, m_getcert_disk_tokens + elapsed_s * GETCERT_DISK_RATE);
            m_getcert_disk_last_refill_ms = now_ms;
        }
        if (m_getcert_disk_tokens < 1.0) {
            return std::nullopt;
        }
        m_getcert_disk_tokens -= 1.0;
    }

    if (is_trimmed && pindex) {
        LOCK(::cs_main);
        if (chainman->m_blockman.m_block_tree_db) {
            CBlockIndex tmp;
            const CBlockIndex* full = chainman->m_blockman.m_block_tree_db->RegenerateFullIndex(pindex, &tmp);
            if (full && !full->trimmed()) {
                CBlockHeader hdr = full->GetBlockHeader();
                if (!hdr.proof.solution.empty()) return hdr;
            }
        }
    }
    if (have_data && pindex) {
        CBlock block;
        if (node::ReadBlockFromDisk(block, pindex, chainparams->GetConsensus())) {
            CBlockHeader hdr = block.GetBlockHeader();
            if (!hdr.proof.solution.empty()) return hdr;
        }
    }
    return std::nullopt;
}

PosCertificateService::ParentLookupInfo PosCertificateService::LookupParentInfo(
    const uint256& block_hash,
    const uint256& parent_hash) const
{
    ParentLookupInfo info;
    ChainstateManager* chainman = nullptr;
    {
        LOCK(m_mutex);
        chainman = m_chainman;
    }
    if (!chainman) return info;

    LOCK(::cs_main);
    if (const CBlockIndex* tip = chainman->ActiveChain().Tip()) {
        info.active_tip_height = tip->nHeight;
        info.active_tip_hash = tip->GetBlockHash();
    }
    info.ibd = (info.active_tip_height != 0 || node::fImporting || node::fReindex) &&
               chainman->ActiveChainstate().IsInitialBlockDownload();
    if (const CBlockIndex* self = chainman->m_blockman.LookupBlockIndex(block_hash)) {
        info.self_failed = (self->nStatus & BLOCK_FAILED_MASK) != 0;
        info.self_have_data = (self->nStatus & BLOCK_HAVE_DATA) != 0;
    }
    const CBlockIndex* parent = chainman->m_blockman.LookupBlockIndex(parent_hash);
    if (!parent) return info;

    info.found = true;
    info.parent_failed = (parent->nStatus & BLOCK_FAILED_MASK) != 0;
    info.parent_height = parent->nHeight;
    info.parent_anchor_hash = parent->m_anchor_hash;
    info.child_seed = PosSeedForChild(parent);
    info.on_active = chainman->ActiveChain().Contains(parent);
    info.is_tip = (parent == chainman->ActiveChain().Tip());
    if (!info.on_active) {
        if (const CBlockIndex* fork = chainman->ActiveChain().FindFork(parent)) {
            info.nearest_active_ancestor_hash = fork->GetBlockHash();
        }
    }
    return info;
}

bool PosCertificateService::IsLeaderEligibleAgainstRecent(const CPubKey& leader) const
{
    std::shared_ptr<const PosElectionSnapshot> snap;
    const CChainParams* chainparams = nullptr;
    {
        LOCK(m_mutex);
        chainparams = m_chainparams;
        if (!m_latest_tip_hash.IsNull()) {
            const auto it = m_active_snapshots.find(m_latest_tip_hash);
            if (it != m_active_snapshots.end()) snap = it->second.first;
        }
        if (!snap && !m_active_snapshot_lru.empty()) {
            const auto it = m_active_snapshots.find(m_active_snapshot_lru.back());
            if (it != m_active_snapshots.end()) snap = it->second.first;
        }
    }
    if (snap && chainparams && snap->rules_id == PosComputeCertRulesId(chainparams->GetConsensus())) {
        return snap->IsEligibleLeader(leader);
    }
    const uint64_t w = StakeRegistry::GetCanonicalInstance().GetWeight(leader);
    return w > 0 && PosIsEligibleStake(w);
}

bool PosCertificateService::HaveBlockBody(const uint256& block_hash) const
{
    if (const std::shared_ptr<PosProducer> prod = GetActivePosProducer()) {
        if (prod->GetProposalBlock(block_hash) != nullptr) return true;
    }
    ChainstateManager* chainman = nullptr;
    {
        LOCK(m_mutex);
        chainman = m_chainman;
    }
    if (!chainman) return false;
    LOCK(::cs_main);
    const CBlockIndex* pindex = chainman->m_blockman.LookupBlockIndex(block_hash);
    return pindex && (pindex->nStatus & BLOCK_HAVE_DATA);
}

void PosCertificateService::PurgeExpiredPendingLocked(int64_t now_ms)
{
    std::vector<uint256> expired;
    for (const auto& [seq, cid] : m_pending_by_seq) {
        (void)seq;
        const auto it = m_pending.find(cid);
        if (it == m_pending.end()) continue;
        if (now_ms - it->second.inserted_ms >= PENDING_TTL_MS) {
            expired.push_back(cid);
        }
    }
    for (const uint256& cid : expired) {
        ErasePendingByCidLocked(cid);
    }
}

void PosCertificateService::ErasePendingByCidLocked(const uint256& cid)
{
    auto it = m_pending.find(cid);
    if (it == m_pending.end()) return;
    const PendingEntry entry = std::move(it->second);
    m_pending.erase(it);

    m_pending_by_seq.erase(entry.seq);
    if (m_pending_total_bytes >= entry.bytes) {
        m_pending_total_bytes -= entry.bytes;
    } else {
        m_pending_total_bytes = 0;
    }

    auto pit = m_pending_by_parent.find(entry.header.hashPrevBlock);
    if (pit != m_pending_by_parent.end()) {
        pit->second.erase(cid);
        if (pit->second.empty()) {
            m_pending_by_parent.erase(pit);
            m_worker_resolve_parents.erase(entry.header.hashPrevBlock);
        }
    }

    auto bit = m_pending_by_block.find(entry.parsed.block_hash);
    if (bit != m_pending_by_block.end()) {
        bit->second.erase(cid);
        if (bit->second.empty()) m_pending_by_block.erase(bit);
    }

    auto oit = m_peer_pending_by_seq.find(entry.owner_peer);
    if (oit != m_peer_pending_by_seq.end()) {
        oit->second.erase(entry.seq);
        if (oit->second.empty()) m_peer_pending_by_seq.erase(oit);
    }
    auto obit = m_peer_pending_bytes.find(entry.owner_peer);
    if (obit != m_peer_pending_bytes.end()) {
        if (obit->second >= entry.bytes) {
            obit->second -= entry.bytes;
        } else {
            obit->second = 0;
        }
        if (obit->second == 0 && !m_peer_pending_by_seq.count(entry.owner_peer)) {
            m_peer_pending_bytes.erase(obit);
        }
    }

    if (entry.in_ready) {
        auto rbit = m_peer_buckets.find(entry.owner_peer);
        if (rbit != m_peer_buckets.end()) {
            auto& rc = rbit->second.ready_cids;
            const size_t before = rc.size();
            rc.erase(std::remove(rc.begin(), rc.end(), cid), rc.end());
            const size_t removed = before - rc.size();
            if (m_ready_count >= removed) {
                m_ready_count -= removed;
            } else {
                m_ready_count = 0;
            }
        }
    }
}

bool PosCertificateService::AdmitPendingLocked(const CBlockHeader& header,
                                               const PosCertCheapParsed& parsed,
                                               NodeId peer_id,
                                               int64_t now_ms,
                                               bool* inserted_new_out)
{
    if (inserted_new_out) *inserted_new_out = false;
    PurgeExpiredPendingLocked(now_ms);

    auto existing = m_pending.find(parsed.content_id);
    if (existing != m_pending.end()) {
        if (peer_id >= 0 &&
            std::find(existing->second.announcers.begin(), existing->second.announcers.end(), peer_id) ==
                existing->second.announcers.end() &&
            existing->second.announcers.size() < MAX_PENDING_ANNOUNCERS) {
            existing->second.announcers.push_back(peer_id);
        }
        return true;
    }

    const size_t entry_bytes = std::max<size_t>(1, ::GetSerializeSize(header, PROTOCOL_VERSION));
    if (entry_bytes > MAX_PEER_PENDING_BYTES || entry_bytes > MAX_PENDING_BYTES) {
        return false;
    }

    // 1. Per-peer hard caps (32 entries / 64 KiB): evict submitter's own oldest entry.
    while (m_peer_pending_by_seq[peer_id].size() + 1 > MAX_PEER_PENDING_ENTRIES ||
           m_peer_pending_bytes[peer_id] + entry_bytes > MAX_PEER_PENDING_BYTES) {
        auto& own_map = m_peer_pending_by_seq[peer_id];
        if (own_map.empty()) return false;
        const uint256 victim_cid = own_map.begin()->second;
        ErasePendingByCidLocked(victim_cid);
    }

    // 2. Global caps (512 entries / 256 KiB) with fair-share protection (4 entries / 32 KiB).
    while (m_pending.size() + 1 > MAX_PENDING_ENTRIES ||
           m_pending_total_bytes + entry_bytes > MAX_PENDING_BYTES) {
        const size_t own_count = m_peer_pending_by_seq.count(peer_id) ? m_peer_pending_by_seq[peer_id].size() : 0;
        const size_t own_bytes = m_peer_pending_bytes.count(peer_id) ? m_peer_pending_bytes[peer_id] : 0;
        const bool submitter_heavy = (own_count + 1 > FAIR_SHARE_PENDING_ENTRIES) ||
                                     (own_bytes + entry_bytes > FAIR_SHARE_PENDING_BYTES);
        if (submitter_heavy) {
            if (own_count == 0) return false;
            const uint256 victim_cid = m_peer_pending_by_seq[peer_id].begin()->second;
            ErasePendingByCidLocked(victim_cid);
        } else {
            NodeId heaviest_peer = -1;
            size_t heaviest_bytes = 0;
            size_t heaviest_count = 0;
            uint64_t heaviest_oldest_seq = UINT64_MAX;
            for (const auto& [cand_peer, seq_map] : m_peer_pending_by_seq) {
                if (seq_map.empty()) continue;
                const size_t cb = m_peer_pending_bytes[cand_peer];
                const size_t cc = seq_map.size();
                const uint64_t cseq = seq_map.begin()->first;
                if (heaviest_peer < 0 ||
                    cb > heaviest_bytes ||
                    (cb == heaviest_bytes && cc > heaviest_count) ||
                    (cb == heaviest_bytes && cc == heaviest_count && cseq < heaviest_oldest_seq)) {
                    heaviest_peer = cand_peer;
                    heaviest_bytes = cb;
                    heaviest_count = cc;
                    heaviest_oldest_seq = cseq;
                }
            }
            if (heaviest_peer < 0) return false;
            const uint256 victim_cid = m_peer_pending_by_seq[heaviest_peer].begin()->second;
            ErasePendingByCidLocked(victim_cid);
        }
    }

    const uint64_t seq = ++m_next_pending_seq;
    PendingEntry entry;
    entry.seq = seq;
    entry.header = header;
    entry.parsed = parsed;
    entry.owner_peer = peer_id;
    if (peer_id >= 0) entry.announcers.push_back(peer_id);
    entry.bytes = entry_bytes;
    entry.inserted_ms = now_ms;

    m_pending.emplace(parsed.content_id, std::move(entry));
    m_pending_by_seq.emplace(seq, parsed.content_id);
    m_pending_total_bytes += entry_bytes;
    m_pending_by_parent[header.hashPrevBlock].insert(parsed.content_id);
    m_pending_by_block[parsed.block_hash].insert(parsed.content_id);
    m_peer_pending_by_seq[peer_id].emplace(seq, parsed.content_id);
    m_peer_pending_bytes[peer_id] += entry_bytes;
    if (inserted_new_out) *inserted_new_out = true;
    return true;
}

void PosCertificateService::MarkPendingRetryLocked(const CBlockHeader& header,
                                                   const PosCertCheapParsed& parsed,
                                                   NodeId peer_id,
                                                   int64_t now_ms,
                                                   int64_t backoff_ms,
                                                   bool waiting_for_job_slot,
                                                   bool admit_if_missing)
{
    auto pit = m_pending.find(parsed.content_id);
    if (pit == m_pending.end()) {
        if (!admit_if_missing || !AdmitPendingLocked(header, parsed, peer_id, now_ms)) {
            return;
        }
        pit = m_pending.find(parsed.content_id);
        if (pit == m_pending.end()) return;
    }
    PendingEntry& entry = pit->second;
    const int64_t due_ms = now_ms + std::max<int64_t>(1, backoff_ms);
    if (!entry.needs_retry || due_ms < entry.next_retry_ms) {
        entry.next_retry_ms = due_ms;
    }
    entry.needs_retry = true;
    if (waiting_for_job_slot) {
        entry.waiting_for_job_slot = true;
    }
    m_worker_poke = true;
    if (m_auto_worker_drain) m_cv.notify_one();
}

void PosCertificateService::RecordResolveParentLocked(const uint256& parent_hash)
{
    if (parent_hash.IsNull()) return;
    if (m_worker_resolve_parents.count(parent_hash)) return;
    if (m_worker_resolve_parents.size() < MAX_PENDING_ENTRIES) {
        m_worker_resolve_parents.insert(parent_hash);
    } else {
        m_resolve_parents_overflow = true;
    }
}

void PosCertificateService::TriggerWakeOverflowLocked()
{
    if (!m_wake_overflow_scan) {
        m_wake_overflow_scan = true;
        m_wake_overflow_cursor_seq = 0;
        m_wake_overflow_target_seq = m_next_pending_seq;
        m_wake_overflow_restart_needed = false;
    } else if (m_wake_overflow_cursor_seq == 0) {
        m_wake_overflow_target_seq = m_next_pending_seq;
    } else {
        // Active scan already advanced past cursor > 0: mark restart needed so entries behind cursor are revisited!
        m_wake_overflow_restart_needed = true;
    }
}

void PosCertificateService::WakeParentHashLocked(const uint256& hash)
{
    if (hash.IsNull()) return;
    if (!m_pending_by_parent.count(hash) && !m_pending_by_block.count(hash)) {
        return;
    }
    if (m_wake_parents_set.count(hash)) return;
    if (m_wake_parents_queue.size() < MAX_WAKE_PARENTS) {
        m_wake_parents_set.insert(hash);
        m_wake_parents_queue.push_back(hash);
    } else {
        TriggerWakeOverflowLocked();
    }
}

bool PosCertificateService::TryQueueReadyLocked(PendingEntry& entry)
{
    if (entry.in_ready) return true;
    if (m_ready_count >= MAX_READY) {
        return false;
    }
    PeerBucketState& pb = m_peer_buckets[entry.owner_peer];
    pb.ready_cids.push_back(entry.parsed.content_id);
    entry.in_ready = true;
    entry.needs_retry = false;
    entry.waiting_for_job_slot = false;
    entry.next_retry_ms = 0;
    ++m_ready_count;
    if (!pb.in_ready_ring) {
        pb.in_ready_ring = true;
        m_ready_drr_ring.push_back(entry.owner_peer);
    }
    return true;
}

void PosCertificateService::ProcessWakeParentsAndOverflowLocked()
{
    while (!m_wake_parents_queue.empty()) {
        if (m_ready_count >= MAX_READY) {
            return;
        }
        const uint256 h = m_wake_parents_queue.front();
        bool all_queued = true;

        auto queue_set = [&](const std::set<uint256>& cids) {
            for (const uint256& cid : cids) {
                auto pit = m_pending.find(cid);
                if (pit == m_pending.end()) continue;
                if (!TryQueueReadyLocked(pit->second)) {
                    all_queued = false;
                    break;
                }
            }
        };

        auto p_it = m_pending_by_parent.find(h);
        if (p_it != m_pending_by_parent.end()) {
            queue_set(p_it->second);
        }
        if (all_queued) {
            auto b_it = m_pending_by_block.find(h);
            if (b_it != m_pending_by_block.end()) {
                queue_set(b_it->second);
            }
        }

        if (!all_queued) {
            return;
        }
        m_wake_parents_queue.pop_front();
        m_wake_parents_set.erase(h);
    }

    if (m_wake_overflow_scan && m_ready_count < MAX_READY) {
        if (m_wake_overflow_target_seq == 0) {
            m_wake_overflow_target_seq = m_next_pending_seq;
        }
        size_t scanned = 0;
        auto it = m_pending_by_seq.upper_bound(m_wake_overflow_cursor_seq);
        while (it != m_pending_by_seq.end() && scanned < WAKE_OVERFLOW_SCAN_CHUNK) {
            const uint64_t seq = it->first;
            const uint256 cid = it->second;
            ++it;
            ++scanned;
            auto pit = m_pending.find(cid);
            if (pit != m_pending.end()) {
                if (!TryQueueReadyLocked(pit->second)) {
                    return;
                }
            }
            m_wake_overflow_cursor_seq = seq;
        }
        if (it == m_pending_by_seq.end() || m_wake_overflow_cursor_seq >= m_wake_overflow_target_seq) {
            if (m_wake_overflow_restart_needed && !m_pending_by_seq.empty()) {
                m_wake_overflow_restart_needed = false;
                m_wake_overflow_cursor_seq = 0;
                m_wake_overflow_target_seq = m_next_pending_seq;
            } else {
                m_wake_overflow_scan = false;
                m_wake_overflow_restart_needed = false;
                m_wake_overflow_cursor_seq = 0;
                m_wake_overflow_target_seq = 0;
            }
        }
    }
}

void PosCertificateService::PromoteRetryPendingLocked(int64_t now_ms, bool slot_freed, int64_t& wait_ms_out)
{
    if (m_pending.empty() || m_peer_pending_by_seq.empty()) return;

    std::vector<NodeId> peers;
    peers.reserve(m_peer_pending_by_seq.size());
    size_t start_idx = 0;
    bool found_start = false;
    for (const auto& [pid, seq_map] : m_peer_pending_by_seq) {
        if (seq_map.empty()) continue;
        if (!found_start && pid > m_retry_rr_cursor) {
            start_idx = peers.size();
            found_start = true;
        }
        peers.push_back(pid);
    }
    if (peers.empty()) return;

    size_t promoted = 0;
    const size_t n_peers = peers.size();
    bool made_progress = true;
    while (made_progress && promoted < MAX_READY_DRAIN_PER_TICK && m_ready_count < MAX_READY) {
        made_progress = false;
        for (size_t offset = 0; offset < n_peers && promoted < MAX_READY_DRAIN_PER_TICK && m_ready_count < MAX_READY; ++offset) {
            const NodeId pid = peers[(start_idx + offset) % n_peers];
            auto oit = m_peer_pending_by_seq.find(pid);
            if (oit == m_peer_pending_by_seq.end()) continue;
            for (const auto& [seq, cid] : oit->second) {
                (void)seq;
                auto pit = m_pending.find(cid);
                if (pit == m_pending.end()) continue;
                PendingEntry& entry = pit->second;
                if (entry.in_ready || !entry.needs_retry) continue;
                const bool due = (slot_freed && entry.waiting_for_job_slot) || (now_ms >= entry.next_retry_ms);
                if (!due) continue;
                if (TryQueueReadyLocked(entry)) {
                    m_retry_rr_cursor = pid;
                    ++promoted;
                    made_progress = true;
                }
                break; // Round-robin one due item per peer per pass!
            }
        }
    }

    int64_t earliest_due_ms = INT64_MAX;
    for (const auto& [cid, entry] : m_pending) {
        (void)cid;
        if (!entry.in_ready && entry.needs_retry && entry.next_retry_ms > 0) {
            earliest_due_ms = std::min<int64_t>(earliest_due_ms, entry.next_retry_ms);
        }
    }
    if (earliest_due_ms != INT64_MAX) {
        const int64_t rem = std::max<int64_t>(1, earliest_due_ms - now_ms);
        wait_ms_out = std::min<int64_t>(wait_ms_out, rem);
    }
}

std::vector<PosCertificateService::ReadyItem> PosCertificateService::DrainReadyTickLocked(
    int64_t now_ms,
    int64_t& wait_ms_out)
{
    std::vector<ReadyItem> batch;
    if (m_ready_count == 0) return batch;

    if (m_ready_tick_window_start_ms == 0 || now_ms - m_ready_tick_window_start_ms >= READY_TICK_MS) {
        m_ready_tick_window_start_ms = now_ms;
        m_ready_drained_in_window = 0;
    }
    if (m_ready_drained_in_window >= MAX_READY_DRAIN_PER_TICK) {
        const int64_t rem = READY_TICK_MS - (now_ms - m_ready_tick_window_start_ms);
        wait_ms_out = std::min<int64_t>(wait_ms_out, std::max<int64_t>(1, rem));
        return batch;
    }

    const size_t budget = MAX_READY_DRAIN_PER_TICK - m_ready_drained_in_window;
    while (batch.size() < budget && !m_ready_drr_ring.empty() && m_ready_count > 0) {
        const NodeId pid = m_ready_drr_ring.front();
        m_ready_drr_ring.pop_front();
        auto bit = m_peer_buckets.find(pid);
        if (bit == m_peer_buckets.end() || bit->second.ready_cids.empty()) {
            if (bit != m_peer_buckets.end()) bit->second.in_ready_ring = false;
            continue;
        }
        PeerBucketState& pb = bit->second;
        pb.ready_deficit += 1;
        while (pb.ready_deficit > 0 && !pb.ready_cids.empty() && batch.size() < budget) {
            const uint256 cid = pb.ready_cids.front();
            pb.ready_cids.pop_front();
            if (m_ready_count > 0) --m_ready_count;
            --pb.ready_deficit;
            auto pit = m_pending.find(cid);
            if (pit != m_pending.end()) {
                pit->second.in_ready = false;
                batch.push_back(ReadyItem{cid, pid});
            }
        }
        if (!pb.ready_cids.empty()) {
            m_ready_drr_ring.push_back(pid);
        } else {
            pb.in_ready_ring = false;
            pb.ready_deficit = 0;
        }
    }

    m_ready_drained_in_window += batch.size();
    if (m_ready_count > 0 && m_ready_drained_in_window >= MAX_READY_DRAIN_PER_TICK) {
        const int64_t rem = READY_TICK_MS - (now_ms - m_ready_tick_window_start_ms);
        wait_ms_out = std::min<int64_t>(wait_ms_out, std::max<int64_t>(1, rem));
    }
    return batch;
}

std::shared_ptr<const PosElectionSnapshot> PosCertificateService::LookupAuthoritativeSnapshot(
    const uint256& parent_hash,
    const uint256& rules_id)
{
    LOCK(m_mutex);
    if (!m_startup_ready) return nullptr;
    const auto ait = m_active_snapshots.find(parent_hash);
    if (ait != m_active_snapshots.end() && ait->second.first->rules_id == rules_id) {
        m_active_snapshot_lru.splice(m_active_snapshot_lru.end(), m_active_snapshot_lru, ait->second.second);
        return ait->second.first;
    }
    const auto rit = m_rival_snapshots.find(parent_hash);
    if (rit != m_rival_snapshots.end() && rit->second.first->rules_id == rules_id) {
        m_rival_snapshot_lru.splice(m_rival_snapshot_lru.end(), m_rival_snapshot_lru, rit->second.second);
        return rit->second.first;
    }
    return nullptr;
}

std::shared_ptr<const PosElectionSnapshot> PosCertificateService::LookupProvisionalBaseSnapshot(
    const uint256& nearest_ancestor_hash,
    const uint256& active_tip_hash,
    const uint256& rules_id) const
{
    LOCK(m_mutex);
    if (!m_startup_ready) return nullptr;
    if (!nearest_ancestor_hash.IsNull()) {
        const auto ait = m_active_snapshots.find(nearest_ancestor_hash);
        if (ait != m_active_snapshots.end() && ait->second.first->rules_id == rules_id) {
            return ait->second.first;
        }
    }
    if (!active_tip_hash.IsNull()) {
        const auto tit = m_active_snapshots.find(active_tip_hash);
        if (tit != m_active_snapshots.end() && tit->second.first->rules_id == rules_id) {
            return tit->second.first;
        }
    }
    if (!m_latest_tip_hash.IsNull()) {
        const auto lit = m_active_snapshots.find(m_latest_tip_hash);
        if (lit != m_active_snapshots.end() && lit->second.first->rules_id == rules_id) {
            return lit->second.first;
        }
    }
    for (auto it = m_active_snapshot_lru.rbegin(); it != m_active_snapshot_lru.rend(); ++it) {
        const auto sit = m_active_snapshots.find(*it);
        if (sit != m_active_snapshots.end() && sit->second.first->rules_id == rules_id) {
            return sit->second.first;
        }
    }
    return nullptr;
}

std::shared_ptr<const PosElectionSnapshot> PosCertificateService::MaybeCaptureDepthZeroTip(
    const uint256& expected_tip_hash,
    const uint256& rules_id,
    int64_t* retry_backoff_ms_out)
{
    if (retry_backoff_ms_out) *retry_backoff_ms_out = 0;
    const int64_t now_ms = NowSteadyMs();
    ChainstateManager* chainman = nullptr;
    {
        LOCK(m_mutex);
        if (!m_startup_ready || !m_chainman) return nullptr;
        chainman = m_chainman;
    }

    // 1. Verify tip-hash match and !IsInitialBlockDownload() BEFORE consuming a tip-capture token!
    {
        LOCK(::cs_main);
        const CBlockIndex* tip = chainman->ActiveChain().Tip();
        if (!tip || tip->GetBlockHash() != expected_tip_hash) {
            if (retry_backoff_ms_out && tip && chainman->ActiveChain().Contains(
                    chainman->m_blockman.LookupBlockIndex(expected_tip_hash))) {
                *retry_backoff_ms_out = TRANSIENT_FAST_RETRY_MS;
            }
            return nullptr;
        }
        if ((tip->nHeight > 0 || node::fImporting || node::fReindex) &&
            chainman->ActiveChainstate().IsInitialBlockDownload()) {
            if (retry_backoff_ms_out) *retry_backoff_ms_out = TRANSIENT_SLOW_RETRY_MS;
            return nullptr;
        }
    }

    // 2. Spend 1 token from the dedicated tip-capture token bucket (burst 8, refill 4/s).
    {
        LOCK(m_mutex);
        if (!m_startup_ready) return nullptr;
        const auto ait = m_active_snapshots.find(expected_tip_hash);
        if (ait != m_active_snapshots.end() && ait->second.first->rules_id == rules_id) {
            return ait->second.first;
        }
        if (m_tip_capture_last_refill_ms == 0) {
            m_tip_capture_last_refill_ms = now_ms;
        } else if (now_ms > m_tip_capture_last_refill_ms) {
            const double elapsed_s = (now_ms - m_tip_capture_last_refill_ms) / 1000.0;
            m_tip_capture_tokens = std::min<double>(
                TIP_CAPTURE_BURST, m_tip_capture_tokens + elapsed_s * TIP_CAPTURE_RATE);
            m_tip_capture_last_refill_ms = now_ms;
        }
        if (m_tip_capture_tokens < 1.0) {
            if (retry_backoff_ms_out) *retry_backoff_ms_out = TRANSIENT_FAST_RETRY_MS;
            return nullptr;
        }
        m_tip_capture_tokens -= 1.0;
    }

    // 3. Capture canonical election inputs paired atomically with expected_tip_hash under cs_main.
    int tip_height = -1;
    uint256 anchor_hash;
    uint256 child_seed;
    RawElectionInputs raw;
    bool captured = false;
    bool ibd_now = false;
    {
        LOCK(::cs_main);
        const CBlockIndex* tip = chainman->ActiveChain().Tip();
        if (tip && tip->GetBlockHash() == expected_tip_hash) {
            if ((tip->nHeight > 0 || node::fImporting || node::fReindex) &&
                chainman->ActiveChainstate().IsInitialBlockDownload()) {
                ibd_now = true;
            } else {
                tip_height = tip->nHeight;
                anchor_hash = tip->m_anchor_hash;
                child_seed = PosSeedForChild(tip);
                StakeRegistry::GetCanonicalInstance().CaptureRawElectionInputs(raw);
                captured = true;
            }
        }
    }
    if (!captured) {
        LOCK(m_mutex);
        m_tip_capture_tokens = std::min<double>(TIP_CAPTURE_BURST, m_tip_capture_tokens + 1.0);
        if (retry_backoff_ms_out) {
            *retry_backoff_ms_out = ibd_now ? TRANSIENT_SLOW_RETRY_MS : TRANSIENT_FAST_RETRY_MS;
        }
        return nullptr;
    }

    auto snap = PosElectionSnapshot::Build(expected_tip_hash, tip_height, anchor_hash, child_seed, rules_id, std::move(raw));
    StoreActiveSnapshot(snap);
    return snap;
}

std::shared_ptr<const PosElectionSnapshot> PosCertificateService::MaybeRecoverActiveAncestor(
    const uint256& target_hash,
    const uint256& rules_id,
    int64_t* retry_backoff_ms_out)
{
    if (retry_backoff_ms_out) *retry_backoff_ms_out = 0;
    const int64_t now_ms = NowSteadyMs();
    ChainstateManager* chainman = nullptr;
    const CChainParams* chainparams = nullptr;
    {
        LOCK(m_mutex);
        if (!m_startup_ready) return nullptr;
        if (m_recovery_active) {
            if (retry_backoff_ms_out) *retry_backoff_ms_out = TRANSIENT_FAST_RETRY_MS;
            return nullptr;
        }
        chainman = m_chainman;
        chainparams = m_chainparams;
        if (!chainman || !chainparams) return nullptr;
        if (m_recovery_last_refill_ms == 0) {
            m_recovery_last_refill_ms = now_ms;
        } else if (now_ms > m_recovery_last_refill_ms) {
            const double elapsed_s = (now_ms - m_recovery_last_refill_ms) / 1000.0;
            m_recovery_tokens = std::min<double>(
                ANCESTOR_RECOVERY_BURST, m_recovery_tokens + elapsed_s * ANCESTOR_RECOVERY_RATE);
            m_recovery_last_refill_ms = now_ms;
        }
        if (m_recovery_tokens < 1.0) {
            if (retry_backoff_ms_out) *retry_backoff_ms_out = TRANSIENT_FAST_RETRY_MS;
            return nullptr;
        }
        m_recovery_tokens -= 1.0;
        m_recovery_active = true;
    }

    struct RecoveryGuard {
        PosCertificateService* svc;
        bool refund_token{true};
        ~RecoveryGuard()
        {
            LOCK(svc->m_mutex);
            if (refund_token) {
                svc->m_recovery_tokens = std::min<double>(
                    PosCertificateService::ANCESTOR_RECOVERY_BURST, svc->m_recovery_tokens + 1.0);
            }
            svc->m_recovery_active = false;
        }
    } guard{this, true};

    std::vector<const CBlockIndex*> rewind_blocks;
    int target_height = -1;
    uint256 target_anchor_hash;
    uint256 target_child_seed;
    StakeRegistry scratch_stake;
    SupervisionRegistry scratch_sup;
    {
        LOCK(::cs_main);
        if (chainman->ActiveChainstate().IsInitialBlockDownload()) {
            if (retry_backoff_ms_out) *retry_backoff_ms_out = TRANSIENT_SLOW_RETRY_MS;
            return nullptr;
        }
        const CBlockIndex* tip = chainman->ActiveChain().Tip();
        const CBlockIndex* target = chainman->m_blockman.LookupBlockIndex(target_hash);
        if (!tip || !target || !chainman->ActiveChain().Contains(target)) return nullptr;
        const int depth = tip->nHeight - target->nHeight;
        if (depth < 1 || depth > ANCESTOR_RECOVERY_MAX_DEPTH) return nullptr;

        rewind_blocks.reserve((size_t)depth);
        for (const CBlockIndex* cur = tip; cur != target; cur = cur->pprev) {
            if (!cur || !(cur->nStatus & BLOCK_HAVE_DATA) || !(cur->nStatus & BLOCK_HAVE_UNDO)) {
                if (retry_backoff_ms_out) *retry_backoff_ms_out = TRANSIENT_SLOW_RETRY_MS;
                return nullptr;
            }
            rewind_blocks.push_back(cur);
        }
        guard.refund_token = false; // Valid undo walk begins; consume the token.
        scratch_stake.CopyStateFrom(StakeRegistry::GetCanonicalInstance());
        target_height = target->nHeight;
        target_anchor_hash = target->m_anchor_hash;
        target_child_seed = PosSeedForChild(target);
    }

    const Consensus::Params& consensus = chainparams->GetConsensus();
    {
        ScratchRegistryScope scratch_scope(scratch_stake, scratch_sup);
        for (const CBlockIndex* blk : rewind_blocks) {
            CBlock block;
            CBlockUndo undo;
            if (!node::ReadBlockFromDisk(block, blk, consensus) || !node::UndoReadFromDisk(undo, blk)) {
                if (retry_backoff_ms_out) *retry_backoff_ms_out = TRANSIENT_SLOW_RETRY_MS;
                return nullptr;
            }
            PosRevertBlockStake(block, undo, blk->nHeight);
        }
    }

    RawElectionInputs raw;
    scratch_stake.CaptureRawElectionInputs(raw);
    auto snap = PosElectionSnapshot::Build(
        target_hash, target_height, target_anchor_hash, target_child_seed, rules_id, std::move(raw));
    {
        LOCK(m_mutex);
        ++m_stats.ancestor_undo_recoveries;
    }
    StoreActiveSnapshot(snap);
    return snap;
}

PosCertificateService::PrePairingStatus PosCertificateService::EvaluatePrePairing(
    const CBlockHeader& header,
    const PosCertCheapParsed& parsed,
    const PosElectionSnapshot& snapshot,
    int eval_child_height,
    const uint256& eval_child_seed,
    bool provisional,
    int& candidate_signers_out)
{
    (void)header;
    candidate_signers_out = 0;

    // 1. Zero-stake / min-stake leader filter (0 pairings).
    if (!snapshot.IsEligibleLeader(parsed.leader)) {
        LOCK(m_mutex);
        ++m_stats.pre_pairing_leader_rejects;
        return PrePairingStatus::LeaderIneligible;
    }

    // 2. Candidate signer/seat count & pre-pairing quorum check (0 pairings, 0 G1 decompressions).
    const PosElectionSnapshot::ChildEvaluation ev = snapshot.EvaluateForChild(eval_child_height, eval_child_seed);
    int candidate_signers = 0;
    if (parsed.is_public_mode) {
        if (!parsed.bitfield_cert) return PrePairingStatus::RegistryMismatch;
        const PosBlsBitfieldCert& cert = *parsed.bitfield_cert;
        if (ev.seats_active != (cert.seats >= 0)) {
            return PrePairingStatus::RegistryMismatch;
        }
        int resolved_members = 0;
        int signed_seats = 0;
        for (size_t i = 0; i < ev.committee.members.size(); ++i) {
            if (!PosBitfieldTest(cert.bitfield, i)) continue;
            if (!snapshot.HasRawBlsKey(ev.committee.members[i])) {
                return PrePairingStatus::RegistryMismatch;
            }
            ++resolved_members;
            signed_seats += ev.committee.seats[i];
        }
        if (parsed.set_bits != resolved_members || resolved_members <= 0) {
            return PrePairingStatus::RegistryMismatch;
        }
        if (ev.seats_active && cert.seats != signed_seats) {
            return PrePairingStatus::RegistryMismatch;
        }
        candidate_signers = signed_seats;
    } else {
        if (!parsed.full_cert) return PrePairingStatus::RegistryMismatch;
        candidate_signers = (int)parsed.full_cert->members.size();
    }

    if (candidate_signers < ev.quorum) {
        LOCK(m_mutex);
        ++m_stats.pre_pairing_subquorum_rejects;
        return PrePairingStatus::SubQuorum;
    }

    // 3. Pre-pairing fuller filter (0 pairings).
    {
        LOCK(m_mutex);
        const auto vit = m_verified_certs.find(parsed.block_hash);
        if (vit != m_verified_certs.end() && candidate_signers <= vit->second.signer_count) {
            ++m_stats.pre_pairing_fuller_dups;
            candidate_signers_out = candidate_signers;
            return PrePairingStatus::FullerDuplicate;
        }
        if (provisional) {
            const auto pit = m_provisional_certs.find(parsed.block_hash);
            if (pit != m_provisional_certs.end() && !pit->second.invalidated &&
                candidate_signers <= pit->second.signer_count) {
                ++m_stats.pre_pairing_fuller_dups;
                candidate_signers_out = candidate_signers;
                return PrePairingStatus::FullerDuplicate;
            }
        }
    }

    candidate_signers_out = candidate_signers;
    return PrePairingStatus::Passed;
}

bool PosCertificateService::EnqueuePairingJob(PairingJob&& job, const std::vector<NodeId>& peers, int64_t now_ms)
{
    LOCK(m_mutex);
    if (!m_startup_ready) return false;
    const bool parent_tombstoned = !job.key.parent_hash.IsNull() && m_invalidated_hashes.count(job.key.parent_hash) > 0;
    const bool self_tombstoned = !job.parsed.block_hash.IsNull() && m_invalidated_hashes.count(job.parsed.block_hash) > 0;
    if (parent_tombstoned || (self_tombstoned && !job.allow_self_failed)) {
        return false;
    }
    RefillTokensLocked(now_ms);
    job.startup_epoch = m_startup_epoch;

    auto iit = m_inflight.find(job.key);
    if (iit != m_inflight.end()) {
        for (NodeId pid : peers) {
            if (pid < 0) continue;
            if (std::find(iit->second.peers.begin(), iit->second.peers.end(), pid) == iit->second.peers.end() &&
                iit->second.peers.size() < MAX_INFLIGHT_PEERS) {
                iit->second.peers.push_back(pid);
            }
        }

        // Fair dedup re-homing: if the job is still queued (not actively executing) behind a token-starved or
        // backlogged first submitter while a richer announcer can run it sooner within MAX_PEER_QUEUED_JOBS,
        // move the queued job directly to the richer announcer's bucket!
        if (!iit->second.executing) {
            const NodeId old_peer = iit->second.bucket_peer;
            auto old_bit = m_peer_buckets.find(old_peer);
            if (old_bit != m_peer_buckets.end()) {
                const double old_net = PeerNetAvailableTokensLocked(old_peer, &job.key);
                NodeId best_cand = -1;
                double best_net = old_net;
                for (NodeId cand : iit->second.peers) {
                    if (cand < 0 || cand == old_peer) continue;
                    const auto cbit = m_peer_buckets.find(cand);
                    const size_t cjobs = (cbit == m_peer_buckets.end()) ? 0 : cbit->second.jobs.size();
                    if (cjobs >= MAX_PEER_QUEUED_JOBS) continue;
                    const double cand_net = PeerNetAvailableTokensLocked(cand);
                    if (cand_net > best_net) {
                        best_net = cand_net;
                        best_cand = cand;
                    }
                }
                if (best_cand >= 0) {
                    auto& old_jobs = old_bit->second.jobs;
                    auto jit = std::find_if(old_jobs.begin(), old_jobs.end(),
                                            [&](const PairingJob& j) { return j.key == job.key; });
                    if (jit != old_jobs.end()) {
                        PairingJob moved = std::move(*jit);
                        old_jobs.erase(jit);
                        if (old_jobs.empty()) {
                            if (m_reserved_global_peer && *m_reserved_global_peer == old_peer) {
                                m_reserved_global_peer.reset();
                            }
                            if (old_bit->second.in_drr_ring) {
                                old_bit->second.in_drr_ring = false;
                                m_drr_active_peers.erase(
                                    std::remove(m_drr_active_peers.begin(), m_drr_active_peers.end(), old_peer),
                                    m_drr_active_peers.end());
                            }
                        }
                        moved.primary_peer = best_cand;
                        iit->second.bucket_peer = best_cand;
                        PeerBucketState& new_pb = m_peer_buckets[best_cand];
                        new_pb.jobs.push_back(std::move(moved));
                        if (!new_pb.in_drr_ring) {
                            new_pb.in_drr_ring = true;
                            new_pb.deficit = std::min<double>(new_pb.deficit, new_pb.tokens);
                            m_drr_active_peers.push_back(best_cand);
                        }
                        m_worker_poke = true;
                        if (m_auto_worker_drain) m_cv.notify_one();
                    }
                }
            }
        }
        return true;
    }

    if (m_inflight.size() >= MAX_INFLIGHT) {
        return false;
    }

    std::vector<NodeId> tracked_peers;
    for (NodeId pid : peers) {
        if (pid < 0) continue;
        if (std::find(tracked_peers.begin(), tracked_peers.end(), pid) == tracked_peers.end() &&
            tracked_peers.size() < MAX_INFLIGHT_PEERS) {
            tracked_peers.push_back(pid);
        }
    }
    if (tracked_peers.empty()) tracked_peers.push_back(job.primary_peer);

    // Enforce per-peer queued job cap (MAX_PEER_QUEUED_JOBS = 8), choosing the eligible announcer
    // with the most available net tokens (breaking ties in favor of job.primary_peer).
    NodeId chosen_peer = -1;
    bool chosen_set = false;
    double chosen_net = -1e18;
    for (NodeId cand : tracked_peers) {
        const auto cbit = m_peer_buckets.find(cand);
        const size_t cjobs = (cbit == m_peer_buckets.end()) ? 0 : cbit->second.jobs.size();
        if (cjobs >= MAX_PEER_QUEUED_JOBS) continue;
        const double cand_net = PeerNetAvailableTokensLocked(cand);
        if (!chosen_set || cand_net > chosen_net ||
            (cand_net == chosen_net && cand == job.primary_peer)) {
            chosen_set = true;
            chosen_peer = cand;
            chosen_net = cand_net;
        }
    }
    if (!chosen_set) {
        return false; // All announcers are at MAX_PEER_QUEUED_JOBS; retry once a slot frees.
    }

    job.primary_peer = chosen_peer;
    m_inflight.emplace(job.key, InflightState{std::move(tracked_peers), chosen_peer, /*executing=*/false});
    PeerBucketState& pb = m_peer_buckets[chosen_peer];
    pb.jobs.push_back(std::move(job));
    if (!pb.in_drr_ring) {
        pb.in_drr_ring = true;
        pb.deficit = std::min<double>(pb.deficit, pb.tokens);
        m_drr_active_peers.push_back(chosen_peer);
    }
    m_worker_poke = true;
    if (m_auto_worker_drain) m_cv.notify_one();
    return true;
}

PosCertOutcome PosCertificateService::SubmitCertificate(const CBlockHeader& header, NodeId peer_id)
{
    // Non-PoS / non-BLS nodes ignore POSCERT completely without caching ObjectiveInvalid or punishing peers.
    if (!g_con_pos || !g_pos_bls || g_pos_committee_size <= 1) {
        return PosCertOutcome::Ignore;
    }

    const CChainParams* chainparams = nullptr;
    bool startup_ready = false;
    {
        LOCK(m_mutex);
        chainparams = m_chainparams;
        startup_ready = m_startup_ready;
    }
    // Before SeedStartupTip() completes post-RebuildUtxoStake initialization, never evaluate against
    // an un-rebuilt StakeRegistry, never cache verdicts, and never punish peers.
    if (!startup_ready) {
        return PosCertOutcome::Ignore;
    }

    const Consensus::Params& consensus = chainparams ? chainparams->GetConsensus() : Params().GetConsensus();
    const uint256 content_id = PosGossipContentId(header);
    const int64_t now_ms = NowSteadyMs();

    // Step 1: Terminal cache lookup FIRST by content_id (strictly BEFORE ECDSA!).
    {
        bool should_fetch = false;
        uint256 cached_block_hash;
        std::optional<TerminalVerdict> cached;
        {
            LOCK(m_mutex);
            const TerminalKey gkey{content_id, uint256(), uint256()};
            cached = LookupTerminalLocked(gkey);
            if (cached) {
                ++m_stats.terminal_hits_before_ecdsa;
                if (*cached == TerminalVerdict::VerifiedQuorum) {
                    cached_block_hash = header.GetHash();
                    AttachVerifiedSourceLocked(cached_block_hash, peer_id, should_fetch, now_ms);
                    if (IsInvalidatedLocked(cached_block_hash, header.hashPrevBlock)) {
                        should_fetch = false;
                    }
                }
            }
        }
        if (cached) {
            if (*cached == TerminalVerdict::ObjectiveInvalid) {
                PunishPeers({peer_id}, 10, "invalid poscert");
                return PosCertOutcome::ObjectiveInvalid;
            }
            if (*cached == TerminalVerdict::VerifiedQuorum) {
                if (should_fetch) {
                    const ParentLookupInfo cur = LookupParentInfo(cached_block_hash, header.hashPrevBlock);
                    if (!cur.self_failed && !cur.parent_failed && !cur.self_have_data && !HaveBlockBody(cached_block_hash)) {
                        RequestBodyFromPeers(cached_block_hash, header.hashPrevBlock, {peer_id}, /*force_rearm=*/false);
                    }
                }
                return PosCertOutcome::DuplicateVerified;
            }
        }
    }

    // Step 2: Cheap structural & leader-ECDSA check (zero BLS/VRF, outside all locks).
    PosCertCheapParsed parsed;
    const bool cheap_ok = CheckPosCertCheapStructure(header, consensus, parsed);
    {
        LOCK(m_mutex);
        ++m_stats.ecdsa_checks;
        if (!cheap_ok) {
            InsertTerminalLocked(TerminalKey{content_id, uint256(), uint256()}, TerminalVerdict::ObjectiveInvalid);
        }
    }
    if (!cheap_ok) {
        PunishPeers({peer_id}, 10, "invalid poscert");
        return PosCertOutcome::ObjectiveInvalid;
    }

    // Step 3: Parent lookup & context-verdict cache check (cert-before-parent!).
    const ParentLookupInfo pinfo = LookupParentInfo(parsed.block_hash, header.hashPrevBlock);
    if (!pinfo.found) {
        if (!IsLeaderEligibleAgainstRecent(parsed.leader)) {
            return PosCertOutcome::DroppedIneligibleOrCap;
        }
        bool admitted = false;
        {
            LOCK(m_mutex);
            admitted = AdmitPendingLocked(header, parsed, peer_id, now_ms);
        }
        if (!admitted) {
            return PosCertOutcome::DroppedIneligibleOrCap;
        }
        const ParentLookupInfo recheck = LookupParentInfo(parsed.block_hash, header.hashPrevBlock);
        if (recheck.found) {
            NotifyBlockIndexed(header.hashPrevBlock);
        }
        return PosCertOutcome::MissingParent;
    }

    const uint256 rules_id = PosComputeCertRulesId(consensus);
    return EvaluateAndScheduleWithParent(header, parsed, peer_id, pinfo, rules_id, /*from_worker=*/false);
}

PosCertOutcome PosCertificateService::EvaluateAndScheduleWithParent(
    const CBlockHeader& header,
    const PosCertCheapParsed& parsed,
    NodeId peer_id,
    const ParentLookupInfo& pinfo,
    const uint256& rules_id,
    bool from_worker)
{
    const uint256& parent_hash = header.hashPrevBlock;
    const int64_t now_ms = NowSteadyMs();

    const bool index_failed = pinfo.parent_failed || pinfo.self_failed;
    bool invalidated_tombstone = false;
    // Re-check startup readiness and global/context-scoped terminal verdicts (0 pairings!).
    {
        bool should_fetch = false;
        std::optional<TerminalVerdict> global_verdict;
        std::optional<TerminalVerdict> ctx_verdict;
        {
            LOCK(m_mutex);
            if (!m_startup_ready) {
                return PosCertOutcome::Ignore;
            }
            invalidated_tombstone = IsInvalidatedLocked(parsed.block_hash, parent_hash);
            global_verdict = LookupTerminalLocked(TerminalKey{parsed.content_id, uint256(), uint256()});
            if (global_verdict && *global_verdict == TerminalVerdict::VerifiedQuorum) {
                AttachVerifiedSourceLocked(parsed.block_hash, peer_id, should_fetch, now_ms);
                if (invalidated_tombstone || index_failed) {
                    should_fetch = false;
                }
            }
            if (!global_verdict) {
                ctx_verdict = LookupTerminalLocked(TerminalKey{parsed.content_id, parent_hash, rules_id});
                if (ctx_verdict) {
                    ++m_stats.context_cache_hits;
                }
            }
        }
        if (global_verdict) {
            if (*global_verdict == TerminalVerdict::ObjectiveInvalid) {
                PunishPeers({peer_id}, 10, "invalid poscert");
                return PosCertOutcome::ObjectiveInvalid;
            }
            if (*global_verdict == TerminalVerdict::VerifiedQuorum) {
                if (should_fetch && !pinfo.self_have_data && !HaveBlockBody(parsed.block_hash)) {
                    RequestBodyFromPeers(parsed.block_hash, parent_hash, {peer_id}, /*force_rearm=*/false);
                }
                return PosCertOutcome::DuplicateVerified;
            }
        }
        if (ctx_verdict) {
            if (*ctx_verdict == TerminalVerdict::ContextInvalid) {
                if (pinfo.is_tip && !StakeRegistry::GetCanonicalInstance().HasLocalElectionOverrides()) {
                    PunishPeers({peer_id}, 10, "invalid poscert");
                }
                return PosCertOutcome::ContextInvalid;
            }
            if (*ctx_verdict == TerminalVerdict::ContextRejected) {
                return PosCertOutcome::ContextRejected;
            }
            if (*ctx_verdict == TerminalVerdict::VerifiedSubQuorum) {
                return PosCertOutcome::VerifiedSubQuorum;
            }
        }
    }

    // If the parent itself is failed, or invalidated via tombstone without an indexed BLOCK_FAILED_MASK entry,
    // hold in m_pending for potential revival with 0 pairings.
    if (pinfo.parent_failed || (invalidated_tombstone && !pinfo.self_failed)) {
        if (!from_worker && IsLeaderEligibleAgainstRecent(parsed.leader)) {
            LOCK(m_mutex);
            (void)AdmitPendingLocked(header, parsed, peer_id, now_ms);
        }
        return PosCertOutcome::MissingSnapshot;
    }

    // Look up authoritative snapshot (and on worker thread, attempt depth-0 tip capture or depth 1..64 undo recovery;
    // never spend disk undo-walk tokens when pinfo.self_failed).
    int64_t recovery_backoff_ms = 0;
    std::shared_ptr<const PosElectionSnapshot> auth_snap = LookupAuthoritativeSnapshot(parent_hash, rules_id);
    if (!auth_snap && from_worker && pinfo.on_active) {
        if (pinfo.ibd) {
            recovery_backoff_ms = TRANSIENT_SLOW_RETRY_MS;
        } else if (pinfo.is_tip) {
            auth_snap = MaybeCaptureDepthZeroTip(parent_hash, rules_id, &recovery_backoff_ms);
        } else if (!pinfo.self_failed &&
                   pinfo.active_tip_height > pinfo.parent_height &&
                   pinfo.active_tip_height - pinfo.parent_height <= ANCESTOR_RECOVERY_MAX_DEPTH) {
            auth_snap = MaybeRecoverActiveAncestor(parent_hash, rules_id, &recovery_backoff_ms);
        }
    }

    // When self is marked failed on an off-active parent (or non-tip ancestor without an in-memory snapshot),
    // hold in m_pending for potential revival without running provisional verification or undo disk reads.
    if (!auth_snap && pinfo.self_failed && (!pinfo.on_active || !pinfo.is_tip)) {
        if (!from_worker && IsLeaderEligibleAgainstRecent(parsed.leader)) {
            LOCK(m_mutex);
            (void)AdmitPendingLocked(header, parsed, peer_id, now_ms);
        }
        return PosCertOutcome::MissingSnapshot;
    }

    if (auth_snap) {
        std::vector<NodeId> all_peers;
        if (peer_id >= 0) all_peers.push_back(peer_id);
        {
            LOCK(m_mutex);
            auto pit = m_pending.find(parsed.content_id);
            if (pit != m_pending.end()) {
                for (NodeId ann : pit->second.announcers) {
                    if (std::find(all_peers.begin(), all_peers.end(), ann) == all_peers.end()) {
                        all_peers.push_back(ann);
                    }
                }
            }
        }

        const int child_height = pinfo.parent_height + 1;
        int candidate_signers = 0;
        const PrePairingStatus pre = EvaluatePrePairing(
            header, parsed, *auth_snap, child_height, pinfo.child_seed, /*provisional=*/false, candidate_signers);

        if (pre == PrePairingStatus::LeaderIneligible || pre == PrePairingStatus::RegistryMismatch) {
            const bool blame_peer = pinfo.is_tip && !auth_snap->has_local_overrides;
            const TerminalVerdict tv = blame_peer ? TerminalVerdict::ContextInvalid : TerminalVerdict::ContextRejected;
            {
                LOCK(m_mutex);
                InsertTerminalLocked(TerminalKey{parsed.content_id, parent_hash, rules_id}, tv);
                ErasePendingByCidLocked(parsed.content_id);
            }
            if (blame_peer) {
                PunishPeers(all_peers, 10, "invalid poscert");
                return PosCertOutcome::ContextInvalid;
            }
            return PosCertOutcome::ContextRejected;
        }
        if (pre == PrePairingStatus::SubQuorum) {
            {
                LOCK(m_mutex);
                InsertTerminalLocked(TerminalKey{parsed.content_id, parent_hash, rules_id}, TerminalVerdict::VerifiedSubQuorum);
                ErasePendingByCidLocked(parsed.content_id);
            }
            return PosCertOutcome::VerifiedSubQuorum;
        }
        if (pre == PrePairingStatus::FullerDuplicate) {
            bool should_fetch = false;
            {
                LOCK(m_mutex);
                AttachVerifiedSourceLocked(parsed.block_hash, peer_id, should_fetch, now_ms);
                if (index_failed || invalidated_tombstone) {
                    should_fetch = false;
                }
                ErasePendingByCidLocked(parsed.content_id);
            }
            if (should_fetch && !pinfo.self_have_data && !HaveBlockBody(parsed.block_hash)) {
                RequestBodyFromPeers(parsed.block_hash, parent_hash, {peer_id}, /*force_rearm=*/false);
            }
            return PosCertOutcome::DuplicateVerified;
        }

        PairingJob job;
        job.key = InflightKey{parsed.content_id, parent_hash, rules_id, /*provisional=*/false};
        job.header = header;
        job.parsed = parsed;
        job.snapshot = auth_snap;
        job.child_height = child_height;
        job.child_seed = pinfo.child_seed;
        job.candidate_signers = candidate_signers;
        job.cost = parsed.is_public_mode ? std::max(1, parsed.set_bits / 64) : (1 + parsed.set_bits);
        job.parent_was_tip = pinfo.is_tip;
        job.allow_self_failed = pinfo.self_failed;
        job.primary_peer = peer_id;

        if (EnqueuePairingJob(std::move(job), all_peers, now_ms)) {
            LOCK(m_mutex);
            ErasePendingByCidLocked(parsed.content_id);
            return PosCertOutcome::QueuedForVerification;
        }

        // Inflight or per-peer job queue full: retain in m_pending with retry flag so it runs as soon as a slot frees!
        {
            LOCK(m_mutex);
            MarkPendingRetryLocked(
                header, parsed, peer_id, now_ms, TRANSIENT_FAST_RETRY_MS,
                /*waiting_for_job_slot=*/true, /*admit_if_missing=*/!from_worker);
        }
        return PosCertOutcome::MissingSnapshot;
    }

    // Authoritative snapshot unavailable right now: on P2P ingress, admit to m_pending (and if already provisionally
    // verified from an earlier peer, attach the new announcer and trigger a cooldown-gated body request immediately!).
    if (!from_worker) {
        bool admitted = false;
        bool inserted_new = false;
        bool prov_matched = false;
        bool prov_should_fetch = false;
        {
            LOCK(m_mutex);
            admitted = AdmitPendingLocked(header, parsed, peer_id, now_ms, &inserted_new);
            if (!pinfo.on_active) {
                AttachProvisionalSourceLocked(
                    parsed.block_hash, parsed.content_id, /*candidate_signers_or_zero=*/0,
                    peer_id, prov_matched, prov_should_fetch, now_ms);
            }
            if (admitted) {
                auto pit = m_pending.find(parsed.content_id);
                if (pit != m_pending.end() && (inserted_new || (!pit->second.in_ready && !prov_matched))) {
                    if (!TryQueueReadyLocked(pit->second)) {
                        RecordResolveParentLocked(parent_hash);
                    }
                }
                m_worker_poke = true;
                if (m_auto_worker_drain) m_cv.notify_one();
            }
        }
        if (prov_matched && prov_should_fetch && !pinfo.self_have_data && !HaveBlockBody(parsed.block_hash)) {
            RequestBodyFromPeers(parsed.block_hash, parent_hash, {peer_id}, /*force_rearm=*/false);
        }
        if (!admitted) return PosCertOutcome::DroppedIneligibleOrCap;
        return PosCertOutcome::MissingSnapshot;
    }

    // Worker pass with active-chain parent whose snapshot capture/recovery hit a transient limit: schedule retry!
    if (pinfo.on_active) {
        if (recovery_backoff_ms > 0) {
            LOCK(m_mutex);
            MarkPendingRetryLocked(
                header, parsed, peer_id, now_ms, recovery_backoff_ms,
                /*waiting_for_job_slot=*/false, /*admit_if_missing=*/false);
        }
        return PosCertOutcome::MissingSnapshot;
    }

    // Worker pass for off-active rival parent (!pinfo.on_active) without authoritative snapshot:
    // run provisional verification against the nearest active ancestor or tip snapshot.
    int64_t prov_backoff_ms = 0;
    std::shared_ptr<const PosElectionSnapshot> base_snap =
        LookupProvisionalBaseSnapshot(pinfo.nearest_active_ancestor_hash, pinfo.active_tip_hash, rules_id);
    if (!base_snap && !pinfo.active_tip_hash.IsNull()) {
        if (pinfo.ibd) {
            prov_backoff_ms = TRANSIENT_SLOW_RETRY_MS;
        } else {
            base_snap = MaybeCaptureDepthZeroTip(pinfo.active_tip_hash, rules_id, &prov_backoff_ms);
        }
    }
    if (!base_snap) {
        const int64_t retry_ms = prov_backoff_ms > 0 ? prov_backoff_ms : TRANSIENT_FAST_RETRY_MS;
        LOCK(m_mutex);
        MarkPendingRetryLocked(
            header, parsed, peer_id, now_ms, retry_ms,
            /*waiting_for_job_slot=*/false, /*admit_if_missing=*/false);
        return PosCertOutcome::MissingSnapshot;
    }

    std::vector<NodeId> all_peers;
    if (peer_id >= 0) all_peers.push_back(peer_id);
    bool already_tried_base = false;
    {
        LOCK(m_mutex);
        auto pit = m_pending.find(parsed.content_id);
        if (pit != m_pending.end()) {
            already_tried_base = (pit->second.last_provisional_base_hash == base_snap->block_hash);
            for (NodeId ann : pit->second.announcers) {
                if (std::find(all_peers.begin(), all_peers.end(), ann) == all_peers.end()) {
                    all_peers.push_back(ann);
                }
            }
        }
    }

    if (already_tried_base) {
        // Attach any newly arrived announcers to an existing provisional entry and request body if needed.
        std::vector<NodeId> fetch_peers;
        {
            LOCK(m_mutex);
            for (NodeId ann : all_peers) {
                bool matched = false;
                bool should_fetch = false;
                AttachProvisionalSourceLocked(
                    parsed.block_hash, parsed.content_id, /*candidate_signers_or_zero=*/0,
                    ann, matched, should_fetch, now_ms);
                if (matched && should_fetch) fetch_peers.push_back(ann);
            }
        }
        if (!fetch_peers.empty() && !pinfo.self_have_data && !HaveBlockBody(parsed.block_hash)) {
            RequestBodyFromPeers(parsed.block_hash, parent_hash, fetch_peers, /*force_rearm=*/false);
        }
        return PosCertOutcome::MissingSnapshot;
    }

    const int child_height = pinfo.parent_height + 1;
    int candidate_signers = 0;
    const PrePairingStatus pre = EvaluatePrePairing(
        header, parsed, *base_snap, child_height, pinfo.child_seed, /*provisional=*/true, candidate_signers);
    if (pre == PrePairingStatus::FullerDuplicate) {
        std::vector<NodeId> fetch_peers;
        {
            LOCK(m_mutex);
            auto pit = m_pending.find(parsed.content_id);
            if (pit != m_pending.end()) {
                pit->second.last_provisional_base_hash = base_snap->block_hash;
            }
            for (NodeId ann : all_peers) {
                bool matched = false;
                bool should_fetch = false;
                AttachProvisionalSourceLocked(
                    parsed.block_hash, parsed.content_id, candidate_signers,
                    ann, matched, should_fetch, now_ms);
                if (matched && should_fetch) fetch_peers.push_back(ann);
            }
        }
        if (!fetch_peers.empty() && !pinfo.self_have_data && !HaveBlockBody(parsed.block_hash)) {
            RequestBodyFromPeers(parsed.block_hash, parent_hash, fetch_peers, /*force_rearm=*/false);
        }
        return PosCertOutcome::MissingSnapshot;
    }

    if (pre != PrePairingStatus::Passed) {
        LOCK(m_mutex);
        auto pit = m_pending.find(parsed.content_id);
        if (pit != m_pending.end()) {
            pit->second.last_provisional_base_hash = base_snap->block_hash;
        }
        return PosCertOutcome::MissingSnapshot;
    }

    PairingJob job;
    job.key = InflightKey{parsed.content_id, parent_hash, rules_id, /*provisional=*/true};
    job.header = header;
    job.parsed = parsed;
    job.snapshot = base_snap;
    job.child_height = child_height;
    job.child_seed = pinfo.child_seed;
    job.candidate_signers = candidate_signers;
    job.cost = parsed.is_public_mode ? std::max(1, parsed.set_bits / 64) : (1 + parsed.set_bits);
    job.parent_was_tip = false;
    job.primary_peer = peer_id;

    if (EnqueuePairingJob(std::move(job), all_peers, now_ms)) {
        LOCK(m_mutex);
        auto pit = m_pending.find(parsed.content_id);
        if (pit != m_pending.end()) {
            pit->second.last_provisional_base_hash = base_snap->block_hash;
        }
    } else {
        // Only record last_provisional_base_hash after EnqueuePairingJob succeeds; retry once a slot frees!
        LOCK(m_mutex);
        MarkPendingRetryLocked(
            header, parsed, peer_id, now_ms, TRANSIENT_FAST_RETRY_MS,
            /*waiting_for_job_slot=*/true, /*admit_if_missing=*/false);
    }
    return PosCertOutcome::MissingSnapshot;
}

void PosCertificateService::RefillTokensLocked(int64_t now_ms)
{
    if (m_global_last_refill_ms == 0) {
        m_global_last_refill_ms = now_ms;
    } else if (now_ms > m_global_last_refill_ms) {
        const double elapsed_s = (now_ms - m_global_last_refill_ms) / 1000.0;
        m_global_tokens = std::min<double>(GLOBAL_BUCKET_BURST, m_global_tokens + elapsed_s * GLOBAL_BUCKET_RATE);
        m_global_last_refill_ms = now_ms;
    }

    for (auto it = m_peer_buckets.begin(); it != m_peer_buckets.end();) {
        PeerBucketState& pb = it->second;
        if (pb.last_refill_ms == 0) {
            pb.last_refill_ms = now_ms;
        } else if (now_ms > pb.last_refill_ms) {
            const double elapsed_s = (now_ms - pb.last_refill_ms) / 1000.0;
            pb.tokens = std::min<double>(PEER_BUCKET_BURST, pb.tokens + elapsed_s * PEER_BUCKET_RATE);
            pb.last_refill_ms = now_ms;
        }
        if (pb.jobs.empty() && pb.ready_cids.empty() && !pb.in_drr_ring && !pb.in_ready_ring &&
            pb.tokens >= PEER_BUCKET_BURST) {
            if (m_reserved_global_peer && *m_reserved_global_peer == it->first) {
                m_reserved_global_peer.reset();
            }
            it = m_peer_buckets.erase(it);
        } else {
            ++it;
        }
    }
}

std::optional<std::pair<PosCertificateService::PairingJob, std::vector<NodeId>>>
PosCertificateService::PopNextFairPairingJobLocked(int64_t now_ms, int64_t& wait_ms_out)
{
    RefillTokensLocked(now_ms);

    auto dispatch_from_peer = [&](NodeId pid, PeerBucketState& pb, double cost)
        EXCLUSIVE_LOCKS_REQUIRED(m_mutex) -> std::pair<PairingJob, std::vector<NodeId>> {
        pb.tokens = std::max(0.0, pb.tokens - cost);
        m_global_tokens = std::max(0.0, m_global_tokens - cost);
        pb.deficit = std::max(0.0, pb.deficit - cost);

        PairingJob selected = std::move(pb.jobs.front());
        pb.jobs.pop_front();
        if (pb.jobs.empty() && pb.in_drr_ring) {
            pb.in_drr_ring = false;
            m_drr_active_peers.erase(
                std::remove(m_drr_active_peers.begin(), m_drr_active_peers.end(), pid),
                m_drr_active_peers.end());
        }

        std::vector<NodeId> peers;
        auto iit = m_inflight.find(selected.key);
        if (iit != m_inflight.end()) {
            iit->second.executing = true;
            iit->second.bucket_peer = -1;
            peers = iit->second.peers;
        } else {
            peers.push_back(selected.primary_peer);
        }
        m_stats.pairing_tokens_consumed += (uint64_t)selected.cost;
        return std::make_pair(std::move(selected), std::move(peers));
    };

    // 1. Honor sticky global-token reservation so cheap jobs cannot starve an already-selected expensive job!
    if (m_reserved_global_peer) {
        const NodeId rpid = *m_reserved_global_peer;
        auto rbit = m_peer_buckets.find(rpid);
        if (rbit == m_peer_buckets.end() || rbit->second.jobs.empty()) {
            m_reserved_global_peer.reset();
        } else {
            PeerBucketState& rpb = rbit->second;
            const double cost = static_cast<double>(std::max(1, rpb.jobs.front().cost));
            if (rpb.tokens < cost || rpb.deficit < cost) {
                m_reserved_global_peer.reset();
            } else if (m_global_tokens >= cost) {
                m_reserved_global_peer.reset();
                return dispatch_from_peer(rpid, rpb, cost);
            } else {
                const int64_t global_wait_ms = std::max<int64_t>(
                    1, static_cast<int64_t>(std::ceil(((cost - m_global_tokens) / GLOBAL_BUCKET_RATE) * 1000.0)));
                wait_ms_out = std::min<int64_t>(wait_ms_out, global_wait_ms);
                return std::nullopt;
            }
        }
    }

    if (m_drr_active_peers.empty()) return std::nullopt;

    int64_t min_needed_wait_ms = READY_TICK_MS;

    // 2. Select next winning peer strictly via per-peer deficit + per-peer tokens (independent of m_global_tokens).
    for (int pass = 0; pass < 2 && !m_drr_active_peers.empty(); ++pass) {
        const size_t n_active = m_drr_active_peers.size();
        int64_t min_fast_forward_rounds = INT64_MAX;
        bool any_peer_token_eligible = false;

        for (size_t visited = 0; visited < n_active && !m_drr_active_peers.empty(); ++visited) {
            const NodeId pid = m_drr_active_peers.front();
            m_drr_active_peers.pop_front();
            auto bit = m_peer_buckets.find(pid);
            if (bit == m_peer_buckets.end() || bit->second.jobs.empty()) {
                if (bit != m_peer_buckets.end()) {
                    bit->second.in_drr_ring = false;
                }
                continue;
            }
            PeerBucketState& pb = bit->second;
            const PairingJob& head = pb.jobs.front();
            const double cost = static_cast<double>(std::max(1, head.cost));

            if (pb.tokens >= cost) {
                any_peer_token_eligible = true;
                if (pass == 0) {
                    pb.deficit = std::min<double>(PEER_BUCKET_BURST, pb.deficit + DRR_QUANTUM);
                }
                if (pb.deficit >= cost) {
                    // Rotate pid to back of m_drr_active_peers first; if global tokens suffice dispatch now,
                    // otherwise reserve global tokens exclusively for pid until m_global_tokens reaches cost!
                    m_drr_active_peers.push_back(pid);
                    if (m_global_tokens >= cost) {
                        return dispatch_from_peer(pid, pb, cost);
                    }
                    m_reserved_global_peer = pid;
                    const int64_t global_wait_ms = std::max<int64_t>(
                        1, static_cast<int64_t>(std::ceil(((cost - m_global_tokens) / GLOBAL_BUCKET_RATE) * 1000.0)));
                    wait_ms_out = std::min<int64_t>(wait_ms_out, global_wait_ms);
                    return std::nullopt;
                }
                const int64_t needed_rounds =
                    std::max<int64_t>(1, static_cast<int64_t>(std::ceil((cost - pb.deficit) / DRR_QUANTUM)));
                min_fast_forward_rounds = std::min<int64_t>(min_fast_forward_rounds, needed_rounds);
                m_drr_active_peers.push_back(pid);
                continue;
            }

            const int64_t peer_wait_ms = std::max<int64_t>(
                1, static_cast<int64_t>(std::ceil(((cost - pb.tokens) / PEER_BUCKET_RATE) * 1000.0)));
            min_needed_wait_ms = std::min<int64_t>(min_needed_wait_ms, peer_wait_ms);
            m_drr_active_peers.push_back(pid);
        }

        if (!any_peer_token_eligible || min_fast_forward_rounds == INT64_MAX) {
            break;
        }
        const double bonus = static_cast<double>(min_fast_forward_rounds) * DRR_QUANTUM;
        for (NodeId pid : m_drr_active_peers) {
            auto bit = m_peer_buckets.find(pid);
            if (bit == m_peer_buckets.end() || bit->second.jobs.empty()) continue;
            const double cost = static_cast<double>(std::max(1, bit->second.jobs.front().cost));
            if (bit->second.tokens >= cost) {
                bit->second.deficit = std::min<double>(PEER_BUCKET_BURST, bit->second.deficit + bonus);
            }
        }
    }

    wait_ms_out = std::min<int64_t>(wait_ms_out, std::max<int64_t>(1, min_needed_wait_ms));
    return std::nullopt;
}

void PosCertificateService::ExecutePairingJob(const PairingJob& job, const std::vector<NodeId>& peers)
{
    struct InflightCleanup {
        PosCertificateService* svc;
        InflightKey key;
        ~InflightCleanup()
        {
            LOCK(svc->m_mutex);
            svc->m_executing_snapshot.reset();
            svc->m_inflight.erase(key);
            if (!svc->m_pending.empty()) {
                svc->m_slot_freed_retry = true;
                svc->m_worker_poke = true;
                if (svc->m_auto_worker_drain) svc->m_cv.notify_one();
            }
        }
    } cleanup{this, job.key};

    std::function<void(const uint256&)> pre_delivery_hook;
    {
        LOCK(m_mutex);
        const bool parent_tombstoned = !job.key.parent_hash.IsNull() && m_invalidated_hashes.count(job.key.parent_hash) > 0;
        const bool self_tombstoned = !job.parsed.block_hash.IsNull() && m_invalidated_hashes.count(job.parsed.block_hash) > 0;
        if (!m_startup_ready || m_startup_epoch != job.startup_epoch ||
            parent_tombstoned || (self_tombstoned && !job.allow_self_failed)) {
            return;
        }
        m_executing_snapshot = job.snapshot;
        pre_delivery_hook = m_pre_delivery_hook;
        ++m_stats.pairing_verifications;
        if (job.key.provisional) {
            ++m_stats.provisional_verifications;
        }
    }

    const PosElectionSnapshot& snap = *job.snapshot;
    const PosElectionSnapshot::ChildEvaluation ev = snap.EvaluateForChild(job.child_height, job.child_seed);
    const uint256& block_hash = job.parsed.block_hash;

    if (job.parsed.is_public_mode) {
        const PosBlsBitfieldCert& cert = *job.parsed.bitfield_cert;
        std::vector<std::shared_ptr<const BlsDecodedPubKey>> owned_pks;
        std::vector<const BlsDecodedPubKey*> pks;
        owned_pks.reserve((size_t)job.parsed.set_bits);
        pks.reserve((size_t)job.parsed.set_bits);
        int signed_seats = 0;
        bool reg_ok = (ev.seats_active == (cert.seats >= 0));
        for (size_t i = 0; reg_ok && i < ev.committee.members.size(); ++i) {
            if (!PosBitfieldTest(cert.bitfield, i)) continue;
            std::shared_ptr<const BlsDecodedPubKey> dec = snap.DecodeBlsKey(ev.committee.members[i]);
            if (!dec) {
                reg_ok = false;
                break;
            }
            pks.push_back(dec.get());
            owned_pks.push_back(std::move(dec));
            signed_seats += ev.committee.seats[i];
        }
        if (!reg_ok || (int)pks.size() != job.parsed.set_bits || pks.empty() ||
            (ev.seats_active && cert.seats != signed_seats) || signed_seats < ev.quorum) {
            if (!job.key.provisional) {
                const ParentLookupInfo cur = LookupParentInfo(block_hash, job.key.parent_hash);
                const bool blame = job.parent_was_tip && cur.is_tip && !snap.has_local_overrides;
                bool active_epoch = false;
                {
                    LOCK(m_mutex);
                    active_epoch = m_startup_ready && (m_startup_epoch == job.startup_epoch);
                    if (active_epoch) {
                        InsertTerminalLocked(
                            TerminalKey{job.key.content_id, job.key.parent_hash, job.key.rules_id},
                            signed_seats < ev.quorum && reg_ok
                                ? TerminalVerdict::VerifiedSubQuorum
                                : (blame ? TerminalVerdict::ContextInvalid : TerminalVerdict::ContextRejected));
                    }
                }
                if (active_epoch && blame && !(signed_seats < ev.quorum && reg_ok)) {
                    PunishPeers(peers, 10, "invalid poscert");
                }
            }
            return;
        }

        const bool agg_ok = BlsFastAggregateVerifyDecoded(
            pks, Span<const unsigned char>(block_hash.begin(), 32), cert.agg_sig);
        if (!agg_ok) {
            if (!job.key.provisional) {
                const ParentLookupInfo cur = LookupParentInfo(block_hash, job.key.parent_hash);
                const bool blame = job.parent_was_tip && cur.is_tip && !snap.has_local_overrides;
                bool active_epoch = false;
                {
                    LOCK(m_mutex);
                    active_epoch = m_startup_ready && (m_startup_epoch == job.startup_epoch);
                    if (active_epoch) {
                        InsertTerminalLocked(
                            TerminalKey{job.key.content_id, job.key.parent_hash, job.key.rules_id},
                            blame ? TerminalVerdict::ContextInvalid : TerminalVerdict::ContextRejected);
                    }
                }
                if (active_epoch && blame) {
                    PunishPeers(peers, 10, "invalid poscert");
                }
            }
            return;
        }

        if (pre_delivery_hook) pre_delivery_hook(block_hash);
        const ParentLookupInfo cur = LookupParentInfo(block_hash, job.key.parent_hash);
        if (job.key.provisional) {
            DeliverProvisionalQuorum(
                job.header, block_hash, job.key.content_id, job.child_height, signed_seats, peers, job.startup_epoch);
        } else {
            DeliverVerifiedQuorum(
                job.header, block_hash, job.key.content_id, job.child_height, signed_seats,
                cur.active_tip_height, peers, job.startup_epoch);
        }
        return;
    }

    // Full-member mode: PoP, aggregate signature, and VRF proofs are objective for ANY parent!
    const PosBlsCertificate& cert = *job.parsed.full_cert;
    std::vector<std::shared_ptr<const BlsDecodedPubKey>> owned_pks;
    std::vector<const BlsDecodedPubKey*> decoded_pks;
    owned_pks.reserve(cert.members.size());
    decoded_pks.reserve(cert.members.size());

    for (const PosBlsMember& m : cert.members) {
        const uint256 pop_hash = HashBlsPopPair(m.bls_pubkey, m.bls_pop);
        bool pop_cached = false;
        {
            LOCK(m_mutex);
            pop_cached = m_verified_pops.count(pop_hash) > 0;
        }
        if (!pop_cached) {
            if (!BlsVerifyPossession(m.bls_pubkey, m.bls_pop)) {
                {
                    LOCK(m_mutex);
                    InsertTerminalLocked(TerminalKey{job.key.content_id, uint256(), uint256()}, TerminalVerdict::ObjectiveInvalid);
                    ErasePendingByCidLocked(job.key.content_id);
                }
                PunishPeers(peers, 10, "invalid poscert");
                return;
            }
            {
                LOCK(m_mutex);
                if (m_verified_pops.insert(pop_hash).second) {
                    m_verified_pops_order.push_back(pop_hash);
                    while (m_verified_pops_order.size() > MAX_VERIFIED_POP_CACHE) {
                        m_verified_pops.erase(m_verified_pops_order.front());
                        m_verified_pops_order.pop_front();
                    }
                }
            }
        }
        std::shared_ptr<const BlsDecodedPubKey> dec = PosCertDecodeBlsKeyCached(
            Span<const unsigned char>(m.bls_pubkey.data(), m.bls_pubkey.size()));
        if (!dec) {
            {
                LOCK(m_mutex);
                InsertTerminalLocked(TerminalKey{job.key.content_id, uint256(), uint256()}, TerminalVerdict::ObjectiveInvalid);
                ErasePendingByCidLocked(job.key.content_id);
            }
            PunishPeers(peers, 10, "invalid poscert");
            return;
        }
        decoded_pks.push_back(dec.get());
        owned_pks.push_back(std::move(dec));
    }

    if (!BlsFastAggregateVerifyDecoded(decoded_pks, Span<const unsigned char>(block_hash.begin(), 32), cert.agg_sig)) {
        {
            LOCK(m_mutex);
            InsertTerminalLocked(TerminalKey{job.key.content_id, uint256(), uint256()}, TerminalVerdict::ObjectiveInvalid);
            ErasePendingByCidLocked(job.key.content_id);
        }
        PunishPeers(peers, 10, "invalid poscert");
        return;
    }

    std::vector<uint256> betas(cert.members.size());
    for (size_t i = 0; i < cert.members.size(); ++i) {
        if (!VrfVerify(cert.members[i].pubkey, Span<const unsigned char>(job.child_seed.begin(), 32),
                       cert.members[i].proof, betas[i])) {
            {
                LOCK(m_mutex);
                InsertTerminalLocked(TerminalKey{job.key.content_id, uint256(), uint256()}, TerminalVerdict::ObjectiveInvalid);
                ErasePendingByCidLocked(job.key.content_id);
            }
            PunishPeers(peers, 10, "invalid poscert");
            return;
        }
    }

    for (size_t i = 0; i < cert.members.size(); ++i) {
        const uint64_t w = snap.GetWeight(cert.members[i].pubkey);
        if (w == 0 || !PosVrfIsCommitteeMember(betas[i], w, snap.total_eligible_weight)) {
            if (!job.key.provisional) {
                const ParentLookupInfo cur = LookupParentInfo(block_hash, job.key.parent_hash);
                const bool blame = job.parent_was_tip && cur.is_tip && !snap.has_local_overrides;
                bool active_epoch = false;
                {
                    LOCK(m_mutex);
                    active_epoch = m_startup_ready && (m_startup_epoch == job.startup_epoch);
                    if (active_epoch) {
                        InsertTerminalLocked(
                            TerminalKey{job.key.content_id, job.key.parent_hash, job.key.rules_id},
                            blame ? TerminalVerdict::ContextInvalid : TerminalVerdict::ContextRejected);
                    }
                }
                if (active_epoch && blame) {
                    PunishPeers(peers, 10, "invalid poscert");
                }
            }
            return;
        }
    }

    if (pre_delivery_hook) pre_delivery_hook(block_hash);
    const int signer_count = (int)cert.members.size();
    const ParentLookupInfo cur = LookupParentInfo(block_hash, job.key.parent_hash);
    if (job.key.provisional) {
        DeliverProvisionalQuorum(
            job.header, block_hash, job.key.content_id, job.child_height, signer_count, peers, job.startup_epoch);
    } else {
        DeliverVerifiedQuorum(
            job.header, block_hash, job.key.content_id, job.child_height, signer_count,
            cur.active_tip_height, peers, job.startup_epoch);
    }
}

void PosCertificateService::DeliverVerifiedQuorum(const CBlockHeader& header,
                                                  const uint256& block_hash,
                                                  const uint256& content_id,
                                                  int height,
                                                  int signer_count,
                                                  int active_tip_height,
                                                  const std::vector<NodeId>& peers,
                                                  uint64_t startup_epoch)
{
    const ParentLookupInfo fresh_pinfo = LookupParentInfo(block_hash, header.hashPrevBlock);
    const bool index_failed = fresh_pinfo.self_failed || fresh_pinfo.parent_failed;

    const int64_t now_ms = NowSteadyMs();
    {
        LOCK(m_mutex);
        if (!m_startup_ready || m_startup_epoch != startup_epoch) {
            return;
        }
        const bool tombstoned = IsInvalidatedLocked(block_hash, header.hashPrevBlock);
        // If tombstoned without a BLOCK_FAILED_MASK entry in m_blockman, abort completely so
        // PosSigningIndexStanding never falls back to an active parent to create a permanent hold.
        if (tombstoned && !index_failed) {
            return;
        }
        RecordVerifiedCertLocked(header, content_id, height, signer_count, active_tip_height, peers);
        if (!index_failed) {
            auto vit = m_verified_certs.find(block_hash);
            if (vit != m_verified_certs.end()) {
                for (NodeId pid : peers) {
                    if (pid >= 0) vit->second.last_fetch_ms[pid] = now_ms;
                }
            }
        }
        ErasePendingByCidLocked(content_id);
    }

    PosSigningNoteCertificate(
        PosCertifiedBlock{block_hash, height, header.hashPrevBlock, header.m_anchor_height, header.m_anchor_hash},
        PosCertRoute::CERTIFICATE);
    if (index_failed) {
        // Keep pin_invalidated latched so PosSigningCachedCertPinAt imposes zero 30 s producer pin,
        // while PosSigningIndexStanding reads BLOCK_FAILED_MASK from m_blockman for the one-round escape;
        // do not set a finality hold, do not touch producer certified cache, do not fetch body, and do not relay.
        PosSigningNoteInvalidated(block_hash);
        if (!PosSigningFlushPendingHold()) {
            LogPrintf("PoS gossip: failed to flush durable certificate hold marker for %s at height %d\n",
                      block_hash.GetHex(), height);
        }
        return;
    }

    if (!PosSigningFlushPendingHold()) {
        LogPrintf("PoS gossip: failed to flush durable certificate hold marker for %s at height %d\n",
                  block_hash.GetHex(), height);
    }

    // Close any nanosecond race where InvalidateBlock ran concurrently with PosSigningNoteCertificate.
    const ParentLookupInfo post_pinfo = LookupParentInfo(block_hash, header.hashPrevBlock);
    bool raced_invalidation = post_pinfo.self_failed || post_pinfo.parent_failed;
    if (!raced_invalidation) {
        LOCK(m_mutex);
        raced_invalidation = IsInvalidatedLocked(block_hash, header.hashPrevBlock);
    }
    if (raced_invalidation) {
        PosSigningNoteInvalidated(block_hash);
        return;
    }

    PosNoteCompetingCertificate(block_hash, height);

    ChainstateManager* chainman = nullptr;
    {
        LOCK(m_mutex);
        chainman = m_chainman;
    }

    bool upgraded = false;
    if (chainman && PosUpgradeCertificate(*chainman, header)) {
        upgraded = true;
        BlockValidationState state;
        if (!chainman->ActiveChainstate().ActivateBestChain(state)) {
            LogPrintf("PoS: fork choice after a certificate upgrade failed: %s\n", state.ToString());
        }
    }

    if (const std::shared_ptr<PosProducer> prod = GetActivePosProducer()) {
        prod->OnVerifiedCertificate(header, height, signer_count);
    }

    if (upgraded) {
        return;
    }

    if (!HaveBlockBody(block_hash)) {
        RequestBodyFromPeers(block_hash, header.hashPrevBlock, peers, /*force_rearm=*/false);
    }
    RelayCertToPeers(header, peers);
}

void PosCertificateService::DeliverProvisionalQuorum(const CBlockHeader& header,
                                                     const uint256& block_hash,
                                                     const uint256& content_id,
                                                     int height,
                                                     int signer_count,
                                                     const std::vector<NodeId>& peers,
                                                     uint64_t startup_epoch)
{
    const ParentLookupInfo fresh_pinfo = LookupParentInfo(block_hash, header.hashPrevBlock);
    if (fresh_pinfo.self_failed || fresh_pinfo.parent_failed) {
        return;
    }

    const int64_t now_ms = NowSteadyMs();
    bool should_relay = false;
    {
        LOCK(m_mutex);
        if (!m_startup_ready || m_startup_epoch != startup_epoch ||
            IsInvalidatedLocked(block_hash, header.hashPrevBlock)) {
            return;
        }
        PruneExpiredProvisionalLocked(now_ms);
        ++m_stats.provisional_holds;
        auto [it, inserted] = m_provisional_certs.try_emplace(block_hash);
        ProvisionalCertEntry& pe = it->second;
        if (inserted) {
            m_provisional_lru.push_back(block_hash);
            pe.order_it = std::prev(m_provisional_lru.end());
            pe.header = header;
            pe.height = height;
            pe.parent_hash = header.hashPrevBlock;
            pe.signer_count = signer_count;
            pe.first_seen_ms = now_ms;
            pe.invalidated = false;
        } else if (signer_count > pe.signer_count) {
            pe.header = header;
            pe.signer_count = signer_count;
        }
        RecordProvisionalHeightPinLocked(height, pe.first_seen_ms);
        for (NodeId pid : peers) {
            if (pid < 0) continue;
            if (std::find(pe.sources.begin(), pe.sources.end(), pid) == pe.sources.end()) {
                if (pe.sources.size() >= MAX_SOURCES_PER_HASH) pe.sources.pop_front();
                pe.sources.push_back(pid);
            }
            pe.last_fetch_ms[pid] = now_ms;
        }
        should_relay = pe.relayed_content_ids.insert(content_id).second;

        // Evict in strict age order (oldest first_seen_ms at front of m_provisional_lru), never unordered_map::begin()!
        while (m_provisional_certs.size() > MAX_VERIFIED_CERTS && !m_provisional_lru.empty()) {
            auto victim_lit = m_provisional_lru.begin();
            if (*victim_lit == block_hash) {
                ++victim_lit;
                if (victim_lit == m_provisional_lru.end()) break;
            }
            const uint256 victim_hash = *victim_lit;
            m_provisional_lru.erase(victim_lit);
            m_provisional_certs.erase(victim_hash);
        }
    }

    PosNoteCompetingCertificate(block_hash, height);

    if (const std::shared_ptr<PosProducer> prod = GetActivePosProducer()) {
        prod->WakeFromCertService();
    }

    if (!HaveBlockBody(block_hash)) {
        RequestBodyFromPeers(block_hash, header.hashPrevBlock, peers, /*force_rearm=*/false);
    }
    if (should_relay) {
        RelayCertToPeers(header, peers);
    }
}

void PosCertificateService::HandleBodyDiscardedEvent(const uint256& block_hash)
{
    uint256 parent_hash;
    std::vector<NodeId> sources;
    bool known_cert = false;
    {
        LOCK(m_mutex);
        ++m_stats.body_discard_events;
        auto vit = m_verified_certs.find(block_hash);
        if (vit != m_verified_certs.end()) {
            known_cert = true;
            parent_hash = vit->second.header.hashPrevBlock;
            vit->second.last_fetch_ms.clear();
            sources.assign(vit->second.sources.begin(), vit->second.sources.end());
        } else {
            auto pit = m_provisional_certs.find(block_hash);
            if (pit != m_provisional_certs.end() && !pit->second.invalidated) {
                known_cert = true;
                parent_hash = pit->second.parent_hash;
                pit->second.last_fetch_ms.clear();
                sources.assign(pit->second.sources.begin(), pit->second.sources.end());
            }
        }
    }
    if (!known_cert) return;

    if (const std::shared_ptr<PosProducer> prod = GetActivePosProducer()) {
        prod->RearmProposalFetch(block_hash);
    }
    if (!HaveBlockBody(block_hash)) {
        RequestBodyFromPeers(block_hash, parent_hash, sources, /*force_rearm=*/true);
    }
}

void PosCertificateService::ReconcileDiscardedOverflow(
    const std::unordered_set<uint256, SaltedTxidHasher>& already_handled)
{
    std::vector<uint256> candidates;
    {
        LOCK(m_mutex);
        candidates.reserve(m_verified_certs.size() + m_provisional_certs.size());
        for (const auto& [bh, ve] : m_verified_certs) {
            (void)ve;
            if (!already_handled.count(bh)) candidates.push_back(bh);
        }
        for (const auto& [bh, pe] : m_provisional_certs) {
            if (!pe.invalidated && !already_handled.count(bh)) candidates.push_back(bh);
        }
    }
    for (const uint256& bh : candidates) {
        if (!HaveBlockBody(bh)) {
            HandleBodyDiscardedEvent(bh);
        }
    }
}

void PosCertificateService::HandleBlocksRevivedEvent(const std::vector<uint256>& hashes)
{
    {
        LOCK(m_mutex);
        ++m_stats.revival_events;
    }

    for (const uint256& h : hashes) {
        if (h.IsNull()) continue;
        bool in_verified = false;
        CBlockHeader header;
        int height = 0;
        int signer_count = 0;
        std::vector<NodeId> sources;
        {
            LOCK(m_mutex);
            auto vit = m_verified_certs.find(h);
            if (vit != m_verified_certs.end()) {
                in_verified = true;
                header = vit->second.header;
                height = vit->second.height;
                signer_count = vit->second.signer_count;
                sources.assign(vit->second.sources.begin(), vit->second.sources.end());
            }
        }
        if (!in_verified) continue;

        PosNoteCompetingCertificate(h, height);
        if (const std::shared_ptr<PosProducer> prod = GetActivePosProducer()) {
            prod->OnVerifiedCertificate(header, height, signer_count);
        }
        if (!HaveBlockBody(h)) {
            if (const std::shared_ptr<PosProducer> prod = GetActivePosProducer()) {
                prod->RearmProposalFetch(h);
            }
            RequestBodyFromPeers(h, header.hashPrevBlock, sources, /*force_rearm=*/true);
        }
    }
}

void PosCertificateService::ReconcileRevivedOverflow()
{
    ChainstateManager* chainman = nullptr;
    std::vector<uint256> inv_copy;
    {
        LOCK(m_mutex);
        chainman = m_chainman;
        inv_copy.assign(m_invalidated_lru.begin(), m_invalidated_lru.end());
    }

    std::vector<uint256> cleared_tombstones;
    if (chainman && !inv_copy.empty()) {
        LOCK(::cs_main);
        for (const uint256& h : inv_copy) {
            const CBlockIndex* pindex = chainman->m_blockman.LookupBlockIndex(h);
            if (!pindex || !(pindex->nStatus & BLOCK_FAILED_MASK)) {
                cleared_tombstones.push_back(h);
            }
        }
    } else {
        cleared_tombstones = std::move(inv_copy);
    }

    std::vector<uint256> verified_hashes;
    {
        LOCK(m_mutex);
        for (const uint256& h : cleared_tombstones) {
            EraseInvalidatedHashLocked(h);
        }
        for (auto& [bh, pe] : m_provisional_certs) {
            if (pe.invalidated && !IsInvalidatedLocked(bh, pe.parent_hash)) {
                pe.invalidated = false;
            }
        }
        TriggerWakeOverflowLocked();
        verified_hashes.reserve(m_verified_certs.size());
        for (const auto& [bh, ve] : m_verified_certs) {
            (void)ve;
            verified_hashes.push_back(bh);
        }
    }

    std::vector<uint256> non_failed_verified;
    if (chainman) {
        LOCK(::cs_main);
        for (const uint256& bh : verified_hashes) {
            const CBlockIndex* pindex = chainman->m_blockman.LookupBlockIndex(bh);
            if (!pindex || !(pindex->nStatus & BLOCK_FAILED_MASK)) {
                non_failed_verified.push_back(bh);
            }
        }
    } else {
        non_failed_verified = std::move(verified_hashes);
    }

    if (!non_failed_verified.empty()) {
        HandleBlocksRevivedEvent(non_failed_verified);
    }
}

void PosCertificateService::PunishPeers(const std::vector<NodeId>& peers, int howmuch, const std::string& reason)
{
    PeerManager* peerman = nullptr;
    std::function<void(NodeId, int, const std::string&)> hook;
    {
        LOCK(m_mutex);
        peerman = m_peerman;
        hook = m_misbehaving_hook;
    }
    for (NodeId pid : peers) {
        if (pid < 0) continue;
        if (hook) hook(pid, howmuch, reason);
        if (peerman) peerman->Misbehaving(pid, howmuch, reason);
    }
}

void PosCertificateService::RequestBodyFromPeers(const uint256& block_hash,
                                                 const uint256& parent_hash,
                                                 const std::vector<NodeId>& peers,
                                                 bool force_rearm)
{
    CConnman* connman = nullptr;
    std::function<void(const uint256&, NodeId)> fetch_hook;
    std::vector<NodeId> targets;
    {
        LOCK(m_mutex);
        connman = m_connman;
        fetch_hook = m_fetch_hook;
        for (NodeId pid : peers) {
            if (pid >= 0 && std::find(targets.begin(), targets.end(), pid) == targets.end()) {
                targets.push_back(pid);
            }
        }
        if (!targets.empty()) {
            RecordRequestedBlockLocked(block_hash, targets);
        }
    }

    if (const std::shared_ptr<PosProducer> prod = GetActivePosProducer()) {
        for (NodeId pid : targets) {
            prod->NoteProposalSource(block_hash, parent_hash, pid);
        }
        if (force_rearm) {
            prod->RearmProposalFetch(block_hash);
        } else {
            prod->FetchProposal(block_hash);
        }
    }

    if (targets.empty() && force_rearm && connman) {
        std::vector<NodeId> fallback_peers;
        connman->ForEachNode([&](CNode* pnode) {
            if (fallback_peers.size() >= 2) return;
            if (!pnode->fDisconnect && (pnode->GetCommonVersion() >= PROTOCOL_VERSION)) {
                fallback_peers.push_back(pnode->GetId());
            }
        });
        {
            LOCK(m_mutex);
            if (!fallback_peers.empty()) {
                RecordRequestedBlockLocked(block_hash, fallback_peers);
            }
        }
        targets = std::move(fallback_peers);
    }

    for (NodeId pid : targets) {
        if (fetch_hook) fetch_hook(block_hash, pid);
        if (connman) {
            connman->ForNode(pid, [&](CNode* pnode) {
                connman->PushMessage(
                    pnode,
                    CNetMsgMaker(pnode->GetCommonVersion()).Make(
                        NetMsgType::GETDATA,
                        std::vector<CInv>{CInv(MSG_BLOCK | MSG_WITNESS_FLAG, block_hash)}));
                return true;
            });
        }
    }
}

void PosCertificateService::RelayCertToPeers(const CBlockHeader& header, const std::vector<NodeId>& exclude_peers)
{
    CConnman* connman = nullptr;
    std::function<void(const CBlockHeader&, const std::set<NodeId>&)> relay_hook;
    {
        LOCK(m_mutex);
        connman = m_connman;
        relay_hook = m_relay_hook;
    }
    const std::set<NodeId> excluded(exclude_peers.begin(), exclude_peers.end());
    if (relay_hook) relay_hook(header, excluded);
    if (connman) {
        connman->ForEachNode([&](CNode* pnode) {
            if (excluded.count(pnode->GetId())) return;
            connman->PushMessage(
                pnode,
                CNetMsgMaker(pnode->GetCommonVersion()).Make(NetMsgType::POSCERT, header));
        });
    }
}

void PosCertificateService::DrainSnapshotIngress()
{
    std::deque<RawSnapshotIngress> active_batch;
    std::deque<RawSnapshotIngress> rival_batch;
    const CChainParams* chainparams = nullptr;
    uint64_t epoch_before = 0;
    {
        LOCK(m_mutex);
        if (!m_startup_ready) {
            m_raw_active_ingress.clear();
            m_raw_rival_ingress.clear();
            return;
        }
        chainparams = m_chainparams;
        epoch_before = m_startup_epoch;
        active_batch.swap(m_raw_active_ingress);
        rival_batch.swap(m_raw_rival_ingress);
    }
    if (active_batch.empty() && rival_batch.empty()) return;
    const Consensus::Params& consensus = chainparams ? chainparams->GetConsensus() : Params().GetConsensus();
    const uint256 rules_id = PosComputeCertRulesId(consensus);

    for (RawSnapshotIngress& item : active_batch) {
        auto snap = PosElectionSnapshot::Build(
            item.block_hash, item.height, item.anchor_hash, item.child_seed, rules_id, std::move(item.raw));
        LOCK(m_mutex);
        if (!m_startup_ready || m_startup_epoch != epoch_before) return;
        StoreActiveSnapshotLocked(std::move(snap));
    }
    for (RawSnapshotIngress& item : rival_batch) {
        auto snap = PosElectionSnapshot::Build(
            item.block_hash, item.height, item.anchor_hash, item.child_seed, rules_id, std::move(item.raw));
        {
            LOCK(m_mutex);
            if (!m_startup_ready || m_startup_epoch != epoch_before) return;
        }
        StoreRivalSnapshot(std::move(snap));
    }
}

bool PosCertificateService::RunWorkerStep(int64_t& next_wait_ms)
{
    next_wait_ms = READY_TICK_MS;

    // 1. Build any newly captured authoritative snapshots outside all locks.
    DrainSnapshotIngress();

    // 2. Process BodyDiscarded & BlocksRevived events (including lossless overflow reconciliation).
    std::deque<uint256> discarded;
    bool discard_overflow = false;
    std::deque<std::vector<uint256>> revived;
    bool revival_overflow = false;
    {
        LOCK(m_mutex);
        discarded.swap(m_discarded_events);
        m_discarded_events_set.clear();
        discard_overflow = std::exchange(m_discard_overflow, false);
        revived.swap(m_revived_events);
        revival_overflow = std::exchange(m_revival_overflow, false);

        const bool resolve_overflow = std::exchange(m_resolve_parents_overflow, false);
        if (resolve_overflow) {
            m_worker_resolve_parents.clear();
            for (const auto& [ph, cids] : m_pending_by_parent) {
                (void)cids;
                WakeParentHashLocked(ph);
            }
        } else if (!m_worker_resolve_parents.empty()) {
            std::vector<uint256> resolve_parents(m_worker_resolve_parents.begin(), m_worker_resolve_parents.end());
            m_worker_resolve_parents.clear();
            for (const uint256& ph : resolve_parents) {
                WakeParentHashLocked(ph);
            }
        }
    }
    for (const uint256& h : discarded) {
        HandleBodyDiscardedEvent(h);
    }
    if (discard_overflow) {
        std::unordered_set<uint256, SaltedTxidHasher> discarded_set(discarded.begin(), discarded.end());
        ReconcileDiscardedOverflow(discarded_set);
    }
    for (const std::vector<uint256>& batch : revived) {
        HandleBlocksRevivedEvent(batch);
    }
    if (revival_overflow) {
        ReconcileRevivedOverflow();
    }

    // 3. Purge TTL-expired pending/provisional entries, promote woken parents / overflow chunks / due retries,
    // and drain m_ready tick.
    const int64_t now_ms = NowSteadyMs();
    std::vector<ReadyItem> ready_batch;
    const CChainParams* chainparams = nullptr;
    bool startup_ready = false;
    {
        LOCK(m_mutex);
        chainparams = m_chainparams;
        startup_ready = m_startup_ready;
        const bool slot_freed = std::exchange(m_slot_freed_retry, false);
        PurgeExpiredPendingLocked(now_ms);
        PruneExpiredProvisionalLocked(now_ms);
        if (startup_ready) {
            ProcessWakeParentsAndOverflowLocked();
            PromoteRetryPendingLocked(now_ms, slot_freed, next_wait_ms);
            ready_batch = DrainReadyTickLocked(now_ms, next_wait_ms);
        }
    }

    if (startup_ready && !ready_batch.empty()) {
        const Consensus::Params& consensus = chainparams ? chainparams->GetConsensus() : Params().GetConsensus();
        const uint256 rules_id = PosComputeCertRulesId(consensus);
        for (const ReadyItem& ri : ready_batch) {
            CBlockHeader hdr;
            PosCertCheapParsed parsed;
            NodeId owner_peer = ri.peer_id;
            bool still_pending = false;
            {
                LOCK(m_mutex);
                const auto pit = m_pending.find(ri.content_id);
                if (pit != m_pending.end()) {
                    still_pending = true;
                    hdr = pit->second.header;
                    parsed = pit->second.parsed;
                    owner_peer = pit->second.owner_peer;
                }
            }
            if (!still_pending) continue;
            const ParentLookupInfo pinfo = LookupParentInfo(parsed.block_hash, hdr.hashPrevBlock);
            if (!pinfo.found) continue;
            (void)EvaluateAndScheduleWithParent(hdr, parsed, owner_peer, pinfo, rules_id, /*from_worker=*/true);
        }
    }

    // 4. Pop and execute one fair DRR pairing job outside m_mutex.
    const int64_t job_now_ms = NowSteadyMs();
    std::optional<std::pair<PairingJob, std::vector<NodeId>>> next_job;
    {
        LOCK(m_mutex);
        if (m_startup_ready) {
            next_job = PopNextFairPairingJobLocked(job_now_ms, next_wait_ms);
        }
    }
    if (next_job) {
        ExecutePairingJob(next_job->first, next_job->second);
        return true;
    }

    return !ready_batch.empty() || !discarded.empty() || discard_overflow || !revived.empty() || revival_overflow;
}

void PosCertificateService::WorkerLoop()
{
    for (;;) {
        {
            WAIT_LOCK(m_mutex, lock);
            if (m_stop || ShutdownRequested()) return;
            m_worker_poke = false;
            ++m_worker_busy_ops;
        }

        int64_t next_wait_ms = READY_TICK_MS;
        bool did_work = false;
        bool auto_drain = true;
        {
            LOCK(m_mutex);
            auto_drain = m_auto_worker_drain;
        }
        if (auto_drain) {
            did_work = RunWorkerStep(next_wait_ms);
        }

        {
            WAIT_LOCK(m_mutex, lock);
            --m_worker_busy_ops;
            m_idle_cv.notify_all();
            if (m_stop || ShutdownRequested()) return;
            if ((!did_work && !m_worker_poke) || !m_auto_worker_drain) {
                const int64_t sleep_ms = std::clamp<int64_t>(next_wait_ms, 1, READY_TICK_MS);
                m_cv.wait_for(lock, std::chrono::milliseconds(sleep_ms), [&]() EXCLUSIVE_LOCKS_REQUIRED(m_mutex) {
                    if (m_stop || ShutdownRequested()) return true;
                    if (!m_auto_worker_drain) return false;
                    return m_worker_poke ||
                           !m_raw_active_ingress.empty() ||
                           !m_raw_rival_ingress.empty() ||
                           !m_discarded_events.empty() ||
                           m_discard_overflow ||
                           !m_revived_events.empty() ||
                           m_revival_overflow ||
                           !m_worker_resolve_parents.empty() ||
                           m_resolve_parents_overflow ||
                           m_slot_freed_retry ||
                           (!m_wake_parents_queue.empty() && m_ready_count < MAX_READY);
                });
            }
        }
    }
}

PosCertServiceStats PosCertificateService::GetStats() const
{
    LOCK(m_mutex);
    PosCertServiceStats s = m_stats;
    s.pending_entries = m_pending.size();
    s.pending_bytes = m_pending_total_bytes;
    s.ready_entries = m_ready_count;
    s.inflight_entries = m_inflight.size();
    s.verified_certs = m_verified_certs.size();
    s.terminal_cache_entries = m_terminal_cache.size();
    s.active_snapshots = m_active_snapshots.size();
    s.active_snapshot_bytes = m_active_snapshot_bytes;
    s.rival_snapshots = m_rival_snapshots.size();
    s.rival_snapshot_bytes = m_rival_snapshot_bytes + ComputeInflightOnlySnapshotBytesLocked();
    s.wake_overflow_scan = m_wake_overflow_scan;
    return s;
}

void PosCertificateService::FlushForTesting()
{
    for (;;) {
        int64_t wait_ms = READY_TICK_MS;
        const bool did_work = RunWorkerStep(wait_ms);
        if (did_work) continue;

        WAIT_LOCK(m_mutex, lock);
        if (m_worker_busy_ops > 0) {
            m_idle_cv.wait_for(lock, std::chrono::milliseconds(10));
            continue;
        }
        const bool has_immediate =
            !m_raw_active_ingress.empty() ||
            !m_raw_rival_ingress.empty() ||
            !m_discarded_events.empty() ||
            m_discard_overflow ||
            !m_revived_events.empty() ||
            m_revival_overflow ||
            !m_worker_resolve_parents.empty() ||
            m_resolve_parents_overflow ||
            (m_startup_ready && m_slot_freed_retry) ||
            (m_startup_ready && !m_wake_parents_queue.empty() && m_ready_count < MAX_READY) ||
            (m_startup_ready && m_wake_overflow_scan && m_ready_count < MAX_READY);
        if (!has_immediate) break;
    }
}

void PosCertificateService::ResetForTesting()
{
    {
        WAIT_LOCK(m_mutex, lock);
        while (m_worker_busy_ops > 0) {
            m_idle_cv.wait_for(lock, std::chrono::milliseconds(10));
        }
        m_startup_ready = false;
        ++m_startup_epoch;
        m_terminal_lru.clear();
        m_terminal_cache.clear();
        m_next_verified_seq = 0;
        m_verified_certs.clear();
        m_verified_by_height.clear();
        m_provisional_lru.clear();
        m_provisional_certs.clear();
        m_provisional_height_pin_start_ms.clear();
        m_invalidated_lru.clear();
        m_invalidated_hashes.clear();
        m_requested_blocks_lru.clear();
        m_requested_blocks.clear();
        m_verified_pops.clear();
        m_verified_pops_order.clear();
        m_latest_tip_height = -1;
        m_latest_tip_hash.SetNull();
        m_tip_epoch = 0;
        m_active_snapshot_bytes = 0;
        m_active_snapshot_lru.clear();
        m_active_snapshots.clear();
        m_rival_snapshot_bytes = 0;
        m_rival_snapshot_lru.clear();
        m_rival_snapshots.clear();
        m_executing_snapshot.reset();
        m_raw_active_ingress.clear();
        m_raw_rival_ingress.clear();
        m_tip_capture_tokens = TIP_CAPTURE_BURST;
        m_tip_capture_last_refill_ms = 0;
        m_recovery_tokens = ANCESTOR_RECOVERY_BURST;
        m_recovery_last_refill_ms = 0;
        m_recovery_active = false;
        m_getcert_disk_tokens = GETCERT_DISK_BURST;
        m_getcert_disk_last_refill_ms = 0;
        m_next_pending_seq = 0;
        m_pending_total_bytes = 0;
        m_pending_by_seq.clear();
        m_pending.clear();
        m_pending_by_parent.clear();
        m_pending_by_block.clear();
        m_peer_pending_by_seq.clear();
        m_peer_pending_bytes.clear();
        m_wake_parents_set.clear();
        m_wake_parents_queue.clear();
        m_wake_overflow_scan = false;
        m_wake_overflow_restart_needed = false;
        m_wake_overflow_target_seq = 0;
        m_wake_overflow_cursor_seq = 0;
        m_worker_resolve_parents.clear();
        m_resolve_parents_overflow = false;
        m_slot_freed_retry = false;
        m_retry_rr_cursor = -1;
        m_ready_count = 0;
        m_ready_drr_ring.clear();
        m_ready_tick_window_start_ms = 0;
        m_ready_drained_in_window = 0;
        m_inflight.clear();
        m_global_tokens = GLOBAL_BUCKET_BURST;
        m_global_last_refill_ms = 0;
        m_peer_buckets.clear();
        m_drr_active_peers.clear();
        m_reserved_global_peer.reset();
        m_discarded_events_set.clear();
        m_discarded_events.clear();
        m_discard_overflow = false;
        m_revived_events.clear();
        m_revival_overflow = false;
        m_stats = PosCertServiceStats{};
        m_worker_poke = false;
        m_steady_clock = nullptr;
        m_misbehaving_hook = nullptr;
        m_relay_hook = nullptr;
        m_fetch_hook = nullptr;
        m_pre_delivery_hook = nullptr;
        m_auto_worker_drain = true;
    }
    PosCertResetDecodedBlsCacheForTesting();
}

void PosCertificateService::MarkStartupReadyForTesting(bool ready)
{
    LOCK(m_mutex);
    m_startup_ready = ready;
    if (ready) {
        m_worker_poke = true;
        if (m_auto_worker_drain) m_cv.notify_one();
    }
}

void PosCertificateService::SetSteadyClockForTesting(std::function<int64_t()> clock)
{
    LOCK(m_mutex);
    m_steady_clock = std::move(clock);
}

void PosCertificateService::SetAutoWorkerDrainForTesting(bool enabled)
{
    LOCK(m_mutex);
    m_auto_worker_drain = enabled;
    if (enabled) {
        m_worker_poke = true;
        m_cv.notify_one();
    }
}

void PosCertificateService::StepWorkerTickForTesting()
{
    int64_t next_wait_ms = READY_TICK_MS;
    (void)RunWorkerStep(next_wait_ms);
}

bool PosCertificateService::HasPendingContentForTesting(const uint256& content_id) const
{
    LOCK(m_mutex);
    return m_pending.count(content_id) > 0;
}

bool PosCertificateService::HasVerifiedCertForTesting(const uint256& block_hash) const
{
    LOCK(m_mutex);
    return m_verified_certs.count(block_hash) > 0;
}

size_t PosCertificateService::PeerPendingCountForTesting(NodeId peer_id) const
{
    LOCK(m_mutex);
    const auto it = m_peer_pending_by_seq.find(peer_id);
    return it == m_peer_pending_by_seq.end() ? 0 : it->second.size();
}

size_t PosCertificateService::PeerPendingBytesForTesting(NodeId peer_id) const
{
    LOCK(m_mutex);
    const auto it = m_peer_pending_bytes.find(peer_id);
    return it == m_peer_pending_bytes.end() ? 0 : it->second;
}

size_t PosCertificateService::WorkerResolveParentsSizeForTesting() const
{
    LOCK(m_mutex);
    return m_worker_resolve_parents.size();
}

void PosCertificateService::GetAuthoritativeTipForTesting(int& height_out, uint256& hash_out) const
{
    LOCK(m_mutex);
    height_out = m_latest_tip_height;
    hash_out = m_latest_tip_hash;
}

void PosCertificateService::InjectActiveSnapshotForTesting(std::shared_ptr<const PosElectionSnapshot> snap)
{
    if (!snap) return;
    StoreActiveSnapshot(std::move(snap));
}

void PosCertificateService::InjectRivalSnapshotForTesting(std::shared_ptr<const PosElectionSnapshot> snap)
{
    if (!snap) return;
    StoreRivalSnapshot(std::move(snap));
}

void PosCertificateService::EvictActiveSnapshotForTesting(const uint256& block_hash)
{
    LOCK(m_mutex);
    auto it = m_active_snapshots.find(block_hash);
    if (it != m_active_snapshots.end()) {
        if (m_active_snapshot_bytes >= it->second.first->memory_bytes) {
            m_active_snapshot_bytes -= it->second.first->memory_bytes;
        } else {
            m_active_snapshot_bytes = 0;
        }
        m_active_snapshot_lru.erase(it->second.second);
        m_active_snapshots.erase(it);
    }
}

void PosCertificateService::SetMisbehavingHookForTesting(
    std::function<void(NodeId, int, const std::string&)> hook)
{
    LOCK(m_mutex);
    m_misbehaving_hook = std::move(hook);
}

void PosCertificateService::SetRelayHookForTesting(
    std::function<void(const CBlockHeader&, const std::set<NodeId>&)> hook)
{
    LOCK(m_mutex);
    m_relay_hook = std::move(hook);
}

void PosCertificateService::SetBodyFetchHookForTesting(
    std::function<void(const uint256&, NodeId)> hook)
{
    LOCK(m_mutex);
    m_fetch_hook = std::move(hook);
}

void PosCertificateService::SetPreDeliveryHookForTesting(
    std::function<void(const uint256&)> hook)
{
    LOCK(m_mutex);
    m_pre_delivery_hook = std::move(hook);
}
