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
#include <undo.h>
#include <util/thread.h>
#include <util/time.h>
#include <validation.h>
#include <vrf.h>

#include <algorithm>
#include <chrono>
#include <cmath>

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

} // namespace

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

    for (const auto& [pk, raw_bls] : snap->bls_keys) {
        if (raw_bls.size() == BLS_PK_SIZE) {
            if (auto dec = BlsDecodePubKey(Span<const unsigned char>(raw_bls.data(), raw_bls.size()))) {
                snap->decoded_bls.emplace(pk, std::move(dec));
            }
        }
    }

    snap->direct_child_height = height + 1;
    snap->quorum = PosComputeSlotQuorumFromInputs(snap->weights, snap->bls_keys, snap->direct_child_height);
    snap->seats_active = PosSeatsActiveAt(snap->direct_child_height);
    if (g_pos_public_committee) {
        snap->committee = PosComputePublicCommitteeSeatsFromInputs(
            snap->weights, snap->bls_keys, snap->child_seed, snap->direct_child_height);
        snap->committee_decoded_bls.reserve(snap->committee.members.size());
        for (const CPubKey& m : snap->committee.members) {
            const auto dit = snap->decoded_bls.find(m);
            snap->committee_decoded_bls.push_back(dit != snap->decoded_bls.end() ? dit->second.get() : nullptr);
        }
    }

    size_t mem = sizeof(PosElectionSnapshot);
    mem += snap->weights.size() * (sizeof(CPubKey) + sizeof(uint64_t) + 48);
    mem += snap->bls_keys.size() * (sizeof(CPubKey) + BLS_PK_SIZE + 64);
    mem += snap->decoded_bls.size() * (sizeof(CPubKey) + 128);
    mem += snap->committee.members.size() * (sizeof(CPubKey) + sizeof(int) + sizeof(void*));
    snap->memory_bytes = mem;
    return snap;
}

PosElectionSnapshot::ChildEvaluation PosElectionSnapshot::EvaluateForChild(
    int eval_child_height,
    const uint256& eval_child_seed) const
{
    if (eval_child_height == direct_child_height && eval_child_seed == child_seed) {
        return ChildEvaluation{quorum, seats_active, committee, committee_decoded_bls};
    }
    ChildEvaluation ev;
    ev.quorum = PosComputeSlotQuorumFromInputs(weights, bls_keys, eval_child_height);
    ev.seats_active = PosSeatsActiveAt(eval_child_height);
    if (g_pos_public_committee) {
        ev.committee = PosComputePublicCommitteeSeatsFromInputs(weights, bls_keys, eval_child_seed, eval_child_height);
        ev.committee_decoded_bls.reserve(ev.committee.members.size());
        for (const CPubKey& m : ev.committee.members) {
            const auto dit = decoded_bls.find(m);
            ev.committee_decoded_bls.push_back(dit != decoded_bls.end() ? dit->second.get() : nullptr);
        }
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
    StoreActiveSnapshot(std::move(snap), tip_height);
}

void PosCertificateService::StoreActiveSnapshot(std::shared_ptr<const PosElectionSnapshot> snap, int active_tip_height)
{
    if (!snap) return;
    LOCK(m_mutex);
    if (active_tip_height >= 0) {
        m_latest_tip_height = active_tip_height;
        if (snap->height == active_tip_height) {
            m_latest_tip_hash = snap->block_hash;
        }
    }
    auto it = m_active_snapshots.find(snap->block_hash);
    if (it != m_active_snapshots.end()) {
        m_active_snapshot_lru.splice(m_active_snapshot_lru.end(), m_active_snapshot_lru, it->second.second);
        it->second.first = snap;
    } else {
        m_active_snapshot_lru.push_back(snap->block_hash);
        auto lru_it = std::prev(m_active_snapshot_lru.end());
        m_active_snapshots.emplace(snap->block_hash, std::make_pair(snap, lru_it));
    }

    while (m_active_snapshots.size() > MAX_ACTIVE_SNAPSHOTS) {
        // Evict out-of-window depths (> 64 below tip or disconnected > tip) first, else oldest LRU, never m_latest_tip_hash.
        auto victim_lru = m_active_snapshot_lru.end();
        for (auto lit = m_active_snapshot_lru.begin(); lit != m_active_snapshot_lru.end(); ++lit) {
            if (*lit == m_latest_tip_hash) continue;
            const auto sit = m_active_snapshots.find(*lit);
            if (sit == m_active_snapshots.end()) continue;
            const int h = sit->second.first->height;
            if (m_latest_tip_height >= 0 && (h > m_latest_tip_height || m_latest_tip_height - h > ANCESTOR_RECOVERY_MAX_DEPTH)) {
                victim_lru = lit;
                break;
            }
            if (victim_lru == m_active_snapshot_lru.end()) {
                victim_lru = lit;
            }
        }
        if (victim_lru == m_active_snapshot_lru.end()) break;
        m_active_snapshots.erase(*victim_lru);
        m_active_snapshot_lru.erase(victim_lru);
    }

    WakeParentHashLocked(snap->block_hash);
    m_worker_poke = true;
    if (m_auto_worker_drain) m_cv.notify_one();
}

void PosCertificateService::StoreRivalSnapshot(std::shared_ptr<const PosElectionSnapshot> snap)
{
    if (!snap) return;
    LOCK(m_mutex);
    if (snap->memory_bytes > MAX_RIVAL_SNAPSHOT_BYTES) {
        return;
    }
    auto it = m_rival_snapshots.find(snap->block_hash);
    if (it != m_rival_snapshots.end()) {
        if (m_rival_snapshot_bytes >= it->second.first->memory_bytes) {
            m_rival_snapshot_bytes -= it->second.first->memory_bytes;
        } else {
            m_rival_snapshot_bytes = 0;
        }
        m_rival_snapshot_lru.splice(m_rival_snapshot_lru.end(), m_rival_snapshot_lru, it->second.second);
        it->second.first = snap;
        m_rival_snapshot_bytes += snap->memory_bytes;
    } else {
        m_rival_snapshot_lru.push_back(snap->block_hash);
        auto lru_it = std::prev(m_rival_snapshot_lru.end());
        m_rival_snapshots.emplace(snap->block_hash, std::make_pair(snap, lru_it));
        m_rival_snapshot_bytes += snap->memory_bytes;
    }

    while (m_rival_snapshots.size() > MAX_RIVAL_SNAPSHOTS || m_rival_snapshot_bytes > MAX_RIVAL_SNAPSHOT_BYTES) {
        if (m_rival_snapshot_lru.empty()) break;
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
    if (!m_running) return;
    m_latest_tip_height = height;
    m_latest_tip_hash = block_hash;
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
    if (!m_running) return;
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
    if (m_discarded_events.size() >= MAX_VERIFIED_CERTS) {
        m_discarded_events.pop_front();
    }
    m_discarded_events.push_back(block_hash);
    m_worker_poke = true;
    if (m_auto_worker_drain) m_cv.notify_one();
}

void PosCertificateService::NotifyBlocksRevived(std::vector<uint256> hashes)
{
    if (hashes.empty()) return;
    LOCK(m_mutex);
    if (!m_running) return;
    for (const uint256& h : hashes) {
        if (!h.IsNull()) {
            auto pit = m_provisional_certs.find(h);
            if (pit != m_provisional_certs.end()) {
                pit->second.invalidated = false;
            }
            WakeParentHashLocked(h);
        }
    }
    if (m_revived_events.size() >= 64) {
        m_revived_events.pop_front();
    }
    m_revived_events.push_back(std::move(hashes));
    m_worker_poke = true;
    if (m_auto_worker_drain) m_cv.notify_one();
}

void PosCertificateService::NotifyBlockInvalidated(const uint256& block_hash)
{
    if (block_hash.IsNull()) return;
    LOCK(m_mutex);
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
}

void PosCertificateService::NotifyPeerDisconnected(NodeId peer_id)
{
    LOCK(m_mutex);
    // 1. Prune pending entries belonging to peer_id (transferring ownership if another announcer remains within cap).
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
                if (candidate == peer_id) continue;
                const size_t cand_count = m_peer_pending_by_seq[candidate].size();
                const size_t cand_bytes = m_peer_pending_bytes[candidate];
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
            } else {
                ErasePendingByCidLocked(cid);
            }
        }
        m_peer_pending_by_seq.erase(peer_id);
        m_peer_pending_bytes.erase(peer_id);
    }

    // Also remove peer_id from non-owned pending entry announcer lists.
    for (auto& [cid, entry] : m_pending) {
        (void)cid;
        entry.announcers.erase(
            std::remove(entry.announcers.begin(), entry.announcers.end(), peer_id),
            entry.announcers.end());
    }

    // 2. Clean ready & pairing DRR queues for peer_id.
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
        for (const PairingJob& job : bit->second.jobs) {
            auto iit = m_inflight.find(job.key);
            if (iit != m_inflight.end()) {
                iit->second.erase(std::remove(iit->second.begin(), iit->second.end(), peer_id), iit->second.end());
                if (iit->second.empty()) {
                    m_inflight.erase(iit);
                }
            }
        }
        m_peer_buckets.erase(bit);
    }
    m_ready_drr_ring.erase(
        std::remove(m_ready_drr_ring.begin(), m_ready_drr_ring.end(), peer_id),
        m_ready_drr_ring.end());
    m_drr_active_peers.erase(
        std::remove(m_drr_active_peers.begin(), m_drr_active_peers.end(), peer_id),
        m_drr_active_peers.end());

    // 3. Remove peer_id from inflight peer lists, verified/provisional sources, and requested blocks.
    for (auto& [k, peers] : m_inflight) {
        (void)k;
        peers.erase(std::remove(peers.begin(), peers.end(), peer_id), peers.end());
    }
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
        it->second.erase(peer_id);
        if (it->second.empty()) {
            it = m_requested_blocks.erase(it);
        } else {
            ++it;
        }
    }
}

bool PosCertificateService::HasProvisionalPinAt(int height, int64_t now_ms) const
{
    const int64_t effective_now = now_ms >= 0 ? std::max<int64_t>(1, now_ms) : NowSteadyMs();
    LOCK(m_mutex);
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

bool PosCertificateService::ConsumeRequestedBlock(const uint256& block_hash, NodeId peer_id)
{
    LOCK(m_mutex);
    const auto it = m_requested_blocks.find(block_hash);
    if (it == m_requested_blocks.end()) return false;
    it->second.erase(peer_id);
    if (it->second.empty()) {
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
    const uint256 block_hash = header.GetHash();
    m_provisional_certs.erase(block_hash);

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
        if (signer_count >= ve.signer_count) {
            ve.header = header;
            ve.signer_count = signer_count;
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

    const int ref_tip = active_tip_height >= 0 ? active_tip_height : m_latest_tip_height;

    // 1. Evict stale heights strictly below ref_tip (lowest height first).
    while (m_verified_certs.size() >= MAX_VERIFIED_CERTS && !m_verified_by_height.empty() &&
           m_verified_by_height.begin()->first < ref_tip) {
        auto lowest = m_verified_by_height.begin();
        if (height < lowest->first) {
            return;
        }
        const uint256 victim_hash = *lowest->second.begin();
        lowest->second.erase(lowest->second.begin());
        if (lowest->second.empty()) {
            m_verified_by_height.erase(lowest);
        }
        auto vit = m_verified_certs.find(victim_hash);
        if (vit != m_verified_certs.end()) {
            for (const uint256& cid : vit->second.verified_content_ids) {
                EraseTerminalLocked(TerminalKey{cid, uint256(), uint256()});
            }
            m_verified_certs.erase(vit);
        }
    }

    // 2. If still at cap, evict from furthest future height while protecting tip and tip+1.
    while (m_verified_certs.size() >= MAX_VERIFIED_CERTS && !m_verified_by_height.empty()) {
        auto highest = std::prev(m_verified_by_height.end());
        if (highest->first <= ref_tip + 1 || height >= highest->first) {
            // If all 256 entries are already at tip / tip+1 and incoming is also tip+1,
            // evict only within tip+1 if tip itself holds entries, otherwise stop.
            if (height == ref_tip + 1 && m_verified_by_height.begin()->first <= ref_tip) {
                auto low = m_verified_by_height.begin();
                const uint256 victim_hash = *low->second.begin();
                low->second.erase(low->second.begin());
                if (low->second.empty()) m_verified_by_height.erase(low);
                auto vit = m_verified_certs.find(victim_hash);
                if (vit != m_verified_certs.end()) {
                    for (const uint256& cid : vit->second.verified_content_ids) {
                        EraseTerminalLocked(TerminalKey{cid, uint256(), uint256()});
                    }
                    m_verified_certs.erase(vit);
                }
                break;
            }
            return;
        }
        auto victim_set_it = std::prev(highest->second.end());
        const uint256 victim_hash = *victim_set_it;
        highest->second.erase(victim_set_it);
        if (highest->second.empty()) {
            m_verified_by_height.erase(highest);
        }
        auto vit = m_verified_certs.find(victim_hash);
        if (vit != m_verified_certs.end()) {
            for (const uint256& cid : vit->second.verified_content_ids) {
                EraseTerminalLocked(TerminalKey{cid, uint256(), uint256()});
            }
            m_verified_certs.erase(vit);
        }
    }

    VerifiedCertEntry ve;
    ve.header = header;
    ve.height = height;
    ve.signer_count = signer_count;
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

void PosCertificateService::NoteLocalCertificate(const CBlockHeader& header,
                                                 int height,
                                                 int signer_count,
                                                 int active_tip_height)
{
    if (!g_con_pos || !g_pos_bls || g_pos_committee_size <= 1) return;
    if (header.proof.solution.empty()) return;
    const uint256 cid = PosGossipContentId(header);
    LOCK(m_mutex);
    RecordVerifiedCertLocked(header, cid, height, signer_count, active_tip_height, {});
}

std::optional<CBlockHeader> PosCertificateService::GetCertificate(const uint256& block_hash)
{
    if (block_hash.IsNull()) return std::nullopt;
    {
        LOCK(m_mutex);
        const auto it = m_verified_certs.find(block_hash);
        if (it != m_verified_certs.end()) {
            return it->second.header;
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
        have_data = (pindex->nStatus & BLOCK_HAVE_DATA) != 0;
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
        if (pit->second.empty()) m_pending_by_parent.erase(pit);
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
                                               int64_t now_ms)
{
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
            // Heavy submitter ONLY evicts its own oldest entry (or is refused) — NEVER another peer's!
            if (own_count == 0) return false;
            const uint256 victim_cid = m_peer_pending_by_seq[peer_id].begin()->second;
            ErasePendingByCidLocked(victim_cid);
        } else {
            // Light submitter hitting global cap: evict oldest from peer holding the most bytes.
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
    return true;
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
        m_wake_overflow_scan = true;
        m_wake_overflow_target_seq = m_next_pending_seq;
    }
}

bool PosCertificateService::TryQueueReadyLocked(PendingEntry& entry)
{
    if (entry.in_ready) return true;
    if (m_ready_count >= MAX_READY) {
        // Leave in m_pending for continuation on subsequent ticks.
        return false;
    }
    PeerBucketState& pb = m_peer_buckets[entry.owner_peer];
    pb.ready_cids.push_back(entry.parsed.content_id);
    entry.in_ready = true;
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
            return; // Keep remaining wake parents queued until m_ready drains.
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
            return; // Leave h at front of m_wake_parents_queue for continuation.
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
                    return; // m_ready full; resume from cursor on next tick without advancing past cid.
                }
            }
            m_wake_overflow_cursor_seq = seq;
        }
        if (it == m_pending_by_seq.end() || m_wake_overflow_cursor_seq >= m_wake_overflow_target_seq) {
            m_wake_overflow_scan = false;
            m_wake_overflow_cursor_seq = 0;
            m_wake_overflow_target_seq = 0;
        }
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
        // Per-peer deficit round-robin (1 item quantum per rotation across ready peers).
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
    const uint256& rules_id)
{
    const int64_t now_ms = NowSteadyMs();
    ChainstateManager* chainman = nullptr;
    {
        LOCK(m_mutex);
        chainman = m_chainman;
        if (!chainman) return nullptr;
        if (m_recovery_last_refill_ms == 0) {
            m_recovery_last_refill_ms = now_ms;
        } else if (now_ms > m_recovery_last_refill_ms) {
            const double elapsed_s = (now_ms - m_recovery_last_refill_ms) / 1000.0;
            m_recovery_tokens = std::min<double>(ANCESTOR_RECOVERY_RATE, m_recovery_tokens + elapsed_s * ANCESTOR_RECOVERY_RATE);
            m_recovery_last_refill_ms = now_ms;
        }
        // Always permit first seed if active ring lacks expected_tip_hash and tokens >= 1.0.
        if (m_recovery_tokens < 1.0) return nullptr;
        m_recovery_tokens -= 1.0;
    }

    int tip_height = -1;
    uint256 anchor_hash;
    uint256 child_seed;
    RawElectionInputs raw;
    {
        LOCK(::cs_main);
        const CBlockIndex* tip = chainman->ActiveChain().Tip();
        if (!tip || tip->GetBlockHash() != expected_tip_hash) return nullptr;
        // A fresh genesis-only chain always reports IsInitialBlockDownload() until
        // block 1 connects because genesis nTime predates nMaxTipAge; allow depth-0
        // genesis capture whenever not importing/reindexing.
        if ((tip->nHeight > 0 || node::fImporting || node::fReindex) &&
            chainman->ActiveChainstate().IsInitialBlockDownload()) {
            return nullptr;
        }
        tip_height = tip->nHeight;
        anchor_hash = tip->m_anchor_hash;
        child_seed = PosSeedForChild(tip);
        StakeRegistry::GetCanonicalInstance().CaptureRawElectionInputs(raw);
    }
    auto snap = PosElectionSnapshot::Build(expected_tip_hash, tip_height, anchor_hash, child_seed, rules_id, std::move(raw));
    StoreActiveSnapshot(snap, tip_height);
    return snap;
}

std::shared_ptr<const PosElectionSnapshot> PosCertificateService::MaybeRecoverActiveAncestor(
    const uint256& target_hash,
    const uint256& rules_id)
{
    const int64_t now_ms = NowSteadyMs();
    ChainstateManager* chainman = nullptr;
    const CChainParams* chainparams = nullptr;
    {
        LOCK(m_mutex);
        if (m_recovery_active) return nullptr;
        chainman = m_chainman;
        chainparams = m_chainparams;
        if (!chainman || !chainparams) return nullptr;
        if (m_recovery_last_refill_ms == 0) {
            m_recovery_last_refill_ms = now_ms;
        } else if (now_ms > m_recovery_last_refill_ms) {
            const double elapsed_s = (now_ms - m_recovery_last_refill_ms) / 1000.0;
            m_recovery_tokens = std::min<double>(ANCESTOR_RECOVERY_RATE, m_recovery_tokens + elapsed_s * ANCESTOR_RECOVERY_RATE);
            m_recovery_last_refill_ms = now_ms;
        }
        if (m_recovery_tokens < 1.0) return nullptr;
        m_recovery_tokens -= 1.0;
        m_recovery_active = true;
    }

    struct RecoveryGuard {
        PosCertificateService* svc;
        ~RecoveryGuard()
        {
            LOCK(svc->m_mutex);
            svc->m_recovery_active = false;
        }
    } guard{this};

    std::vector<const CBlockIndex*> rewind_blocks;
    int target_height = -1;
    uint256 target_anchor_hash;
    uint256 target_child_seed;
    int tip_height = -1;
    StakeRegistry scratch_stake;
    SupervisionRegistry scratch_sup;
    {
        LOCK(::cs_main);
        if (chainman->ActiveChainstate().IsInitialBlockDownload()) return nullptr;
        const CBlockIndex* tip = chainman->ActiveChain().Tip();
        const CBlockIndex* target = chainman->m_blockman.LookupBlockIndex(target_hash);
        if (!tip || !target || !chainman->ActiveChain().Contains(target)) return nullptr;
        const int depth = tip->nHeight - target->nHeight;
        if (depth < 1 || depth > ANCESTOR_RECOVERY_MAX_DEPTH) return nullptr;

        rewind_blocks.reserve((size_t)depth);
        for (const CBlockIndex* cur = tip; cur != target; cur = cur->pprev) {
            if (!cur || !(cur->nStatus & BLOCK_HAVE_DATA) || !(cur->nStatus & BLOCK_HAVE_UNDO)) {
                return nullptr;
            }
            rewind_blocks.push_back(cur);
        }
        // Pair canonical StakeRegistry copy atomically with tip under cs_main.
        scratch_stake.CopyStateFrom(StakeRegistry::GetCanonicalInstance());
        target_height = target->nHeight;
        target_anchor_hash = target->m_anchor_hash;
        target_child_seed = PosSeedForChild(target);
        tip_height = tip->nHeight;
    }

    const Consensus::Params& consensus = chainparams->GetConsensus();
    {
        ScratchRegistryScope scratch_scope(scratch_stake, scratch_sup);
        for (const CBlockIndex* blk : rewind_blocks) {
            CBlock block;
            CBlockUndo undo;
            if (!node::ReadBlockFromDisk(block, blk, consensus) || !node::UndoReadFromDisk(undo, blk)) {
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
    StoreActiveSnapshot(snap, tip_height);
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

    // 2. Candidate signer/seat count & pre-pairing quorum check (0 pairings).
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
            if (i >= ev.committee_decoded_bls.size() || ev.committee_decoded_bls[i] == nullptr) {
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
            if (pit != m_provisional_certs.end() && candidate_signers <= pit->second.signer_count) {
                ++m_stats.pre_pairing_fuller_dups;
                candidate_signers_out = candidate_signers;
                return PrePairingStatus::FullerDuplicate;
            }
        }
    }

    candidate_signers_out = candidate_signers;
    return PrePairingStatus::Passed;
}

bool PosCertificateService::EnqueuePairingJob(PairingJob&& job, const std::vector<NodeId>& peers)
{
    LOCK(m_mutex);
    auto iit = m_inflight.find(job.key);
    if (iit != m_inflight.end()) {
        for (NodeId pid : peers) {
            if (pid < 0) continue;
            if (std::find(iit->second.begin(), iit->second.end(), pid) == iit->second.end() &&
                iit->second.size() < MAX_INFLIGHT_PEERS) {
                iit->second.push_back(pid);
            }
        }
        return true;
    }
    if (m_inflight.size() >= MAX_INFLIGHT) {
        return false; // Leave in m_pending for retry once an inflight slot frees.
    }

    std::vector<NodeId> tracked_peers;
    for (NodeId pid : peers) {
        if (std::find(tracked_peers.begin(), tracked_peers.end(), pid) == tracked_peers.end() &&
            tracked_peers.size() < MAX_INFLIGHT_PEERS) {
            tracked_peers.push_back(pid);
        }
    }
    if (tracked_peers.empty()) tracked_peers.push_back(job.primary_peer);

    const NodeId bucket_peer = job.primary_peer;
    m_inflight.emplace(job.key, std::move(tracked_peers));
    PeerBucketState& pb = m_peer_buckets[bucket_peer];
    pb.jobs.push_back(std::move(job));
    if (!pb.in_drr_ring) {
        pb.in_drr_ring = true;
        pb.deficit = std::min<double>(pb.deficit, pb.tokens);
        m_drr_active_peers.push_back(bucket_peer);
    }
    m_worker_poke = true;
    if (m_auto_worker_drain) m_cv.notify_one();
    return true;
}

PosCertOutcome PosCertificateService::SubmitCertificate(const CBlockHeader& header, NodeId peer_id)
{
    const CChainParams* chainparams = nullptr;
    {
        LOCK(m_mutex);
        chainparams = m_chainparams;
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
                }
            }
        }
        if (cached) {
            if (*cached == TerminalVerdict::ObjectiveInvalid) {
                PunishPeers({peer_id}, 10, "invalid poscert");
                return PosCertOutcome::ObjectiveInvalid;
            }
            if (*cached == TerminalVerdict::VerifiedQuorum) {
                if (should_fetch && !HaveBlockBody(cached_block_hash)) {
                    RequestBodyFromPeers(cached_block_hash, header.hashPrevBlock, {peer_id}, /*force_rearm=*/false);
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
        // Re-check m_blockman after inserting into m_pending to close any race with concurrent AcceptBlockHeader.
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

    // Re-check global & context-scoped terminal verdicts (0 pairings!).
    {
        bool should_fetch = false;
        std::optional<TerminalVerdict> global_verdict;
        std::optional<TerminalVerdict> ctx_verdict;
        {
            LOCK(m_mutex);
            global_verdict = LookupTerminalLocked(TerminalKey{parsed.content_id, uint256(), uint256()});
            if (global_verdict && *global_verdict == TerminalVerdict::VerifiedQuorum) {
                AttachVerifiedSourceLocked(parsed.block_hash, peer_id, should_fetch, now_ms);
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

    // If parent or block is currently marked failed, hold in m_pending (for potential revival) with 0 pairings.
    if (pinfo.parent_failed || pinfo.self_failed) {
        if (!from_worker && IsLeaderEligibleAgainstRecent(parsed.leader)) {
            LOCK(m_mutex);
            (void)AdmitPendingLocked(header, parsed, peer_id, now_ms);
        }
        return PosCertOutcome::MissingSnapshot;
    }

    // Look up authoritative snapshot (and on worker thread, attempt depth-0 tip capture or depth 1..64 undo recovery).
    std::shared_ptr<const PosElectionSnapshot> auth_snap = LookupAuthoritativeSnapshot(parent_hash, rules_id);
    if (!auth_snap && from_worker && !pinfo.ibd && pinfo.on_active) {
        if (pinfo.is_tip) {
            auth_snap = MaybeCaptureDepthZeroTip(parent_hash, rules_id);
        } else if (pinfo.active_tip_height > pinfo.parent_height &&
                   pinfo.active_tip_height - pinfo.parent_height <= ANCESTOR_RECOVERY_MAX_DEPTH) {
            auth_snap = MaybeRecoverActiveAncestor(parent_hash, rules_id);
        }
    }

    if (auth_snap) {
        // Authoritative path: run Step 4 pre-pairing filters (0 pairing tokens!).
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
                ErasePendingByCidLocked(parsed.content_id);
            }
            if (should_fetch && !pinfo.self_have_data && !HaveBlockBody(parsed.block_hash)) {
                RequestBodyFromPeers(parsed.block_hash, parent_hash, {peer_id}, /*force_rearm=*/false);
            }
            return PosCertOutcome::DuplicateVerified;
        }

        // Step 5: Enqueue onto fair DRR pairing scheduler on pos-cert-worker (0 pairings on P2P thread!).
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
        job.primary_peer = peer_id;

        if (EnqueuePairingJob(std::move(job), all_peers)) {
            LOCK(m_mutex);
            ErasePendingByCidLocked(parsed.content_id);
            return PosCertOutcome::QueuedForVerification;
        }

        // m_inflight at cap 64: retain in m_pending so worker retries once an inflight slot frees.
        if (!from_worker) {
            LOCK(m_mutex);
            (void)AdmitPendingLocked(header, parsed, peer_id, now_ms);
        }
        return PosCertOutcome::MissingSnapshot;
    }

    // Authoritative snapshot unavailable right now: queue in m_pending.
    if (!from_worker) {
        bool admitted = false;
        {
            LOCK(m_mutex);
            admitted = AdmitPendingLocked(header, parsed, peer_id, now_ms);
            if (admitted) {
                m_worker_resolve_parents.insert(parent_hash);
                m_worker_poke = true;
                if (m_auto_worker_drain) m_cv.notify_one();
            }
        }
        if (!admitted) return PosCertOutcome::DroppedIneligibleOrCap;
        return PosCertOutcome::MissingSnapshot;
    }

    // Worker pass with no authoritative snapshot: if parent is off-active (!pinfo.on_active),
    // run provisional rival verification against the nearest active ancestor or tip snapshot.
    if (!pinfo.on_active) {
        std::shared_ptr<const PosElectionSnapshot> base_snap =
            LookupProvisionalBaseSnapshot(pinfo.nearest_active_ancestor_hash, pinfo.active_tip_hash, rules_id);
        if (!base_snap && !pinfo.ibd && !pinfo.active_tip_hash.IsNull()) {
            base_snap = MaybeCaptureDepthZeroTip(pinfo.active_tip_hash, rules_id);
        }
        if (base_snap) {
            std::vector<NodeId> all_peers;
            if (peer_id >= 0) all_peers.push_back(peer_id);
            bool already_tried_base = false;
            {
                LOCK(m_mutex);
                auto pit = m_pending.find(parsed.content_id);
                if (pit != m_pending.end()) {
                    if (pit->second.last_provisional_base_hash == base_snap->block_hash) {
                        already_tried_base = true;
                    } else {
                        pit->second.last_provisional_base_hash = base_snap->block_hash;
                    }
                    for (NodeId ann : pit->second.announcers) {
                        if (std::find(all_peers.begin(), all_peers.end(), ann) == all_peers.end()) {
                            all_peers.push_back(ann);
                        }
                    }
                }
            }
            if (!already_tried_base) {
                const int child_height = pinfo.parent_height + 1;
                int candidate_signers = 0;
                const PrePairingStatus pre = EvaluatePrePairing(
                    header, parsed, *base_snap, child_height, pinfo.child_seed, /*provisional=*/true, candidate_signers);
                if (pre == PrePairingStatus::Passed) {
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
                    (void)EnqueuePairingJob(std::move(job), all_peers);
                }
            }
        }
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
    if (m_drr_active_peers.empty()) return std::nullopt;

    int64_t min_needed_wait_ms = READY_TICK_MS;

    for (int pass = 0; pass < 2 && !m_drr_active_peers.empty(); ++pass) {
        const size_t n_active = m_drr_active_peers.size();
        int64_t min_fast_forward_rounds = INT64_MAX;
        bool any_token_eligible = false;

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
            const double cost = (double)std::max(1, head.cost);

            if (pb.tokens >= cost && m_global_tokens >= cost) {
                any_token_eligible = true;
                if (pass == 0) {
                    pb.deficit = std::min<double>(PEER_BUCKET_BURST, pb.deficit + DRR_QUANTUM);
                }
                if (pb.deficit >= cost) {
                    pb.tokens -= cost;
                    m_global_tokens -= cost;
                    pb.deficit -= cost;

                    PairingJob selected = std::move(pb.jobs.front());
                    pb.jobs.pop_front();
                    if (!pb.jobs.empty()) {
                        m_drr_active_peers.push_back(pid);
                    } else {
                        pb.in_drr_ring = false;
                    }

                    std::vector<NodeId> peers;
                    auto iit = m_inflight.find(selected.key);
                    if (iit != m_inflight.end()) {
                        peers = iit->second;
                    } else {
                        peers.push_back(selected.primary_peer);
                    }
                    m_stats.pairing_tokens_consumed += (uint64_t)selected.cost;
                    return std::make_pair(std::move(selected), std::move(peers));
                }
                const int64_t needed_rounds =
                    std::max<int64_t>(1, (int64_t)std::ceil((cost - pb.deficit) / DRR_QUANTUM));
                min_fast_forward_rounds = std::min<int64_t>(min_fast_forward_rounds, needed_rounds);
                m_drr_active_peers.push_back(pid);
                continue;
            }

            // Peer or global bucket needs refill: compute exact wait time and rotate to next peer.
            double peer_wait_ms = 0.0;
            if (pb.tokens < cost) {
                peer_wait_ms = std::ceil(((cost - pb.tokens) / PEER_BUCKET_RATE) * 1000.0);
            }
            double global_wait_ms = 0.0;
            if (m_global_tokens < cost) {
                global_wait_ms = std::ceil(((cost - m_global_tokens) / GLOBAL_BUCKET_RATE) * 1000.0);
            }
            const int64_t needed = (int64_t)std::max({1.0, peer_wait_ms, global_wait_ms});
            min_needed_wait_ms = std::min<int64_t>(min_needed_wait_ms, needed);
            m_drr_active_peers.push_back(pid);
        }

        if (!any_token_eligible || min_fast_forward_rounds == INT64_MAX) {
            break;
        }
        // Fast-forward equal quantum rounds across all token-eligible peers in O(1) without sleeping.
        const double bonus = (double)min_fast_forward_rounds * DRR_QUANTUM;
        for (NodeId pid : m_drr_active_peers) {
            auto bit = m_peer_buckets.find(pid);
            if (bit == m_peer_buckets.end() || bit->second.jobs.empty()) continue;
            const double cost = (double)std::max(1, bit->second.jobs.front().cost);
            if (bit->second.tokens >= cost && m_global_tokens >= cost) {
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
            svc->m_inflight.erase(key);
        }
    } cleanup{this, job.key};

    {
        LOCK(m_mutex);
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
        std::vector<const BlsDecodedPubKey*> pks;
        pks.reserve((size_t)job.parsed.set_bits);
        int signed_seats = 0;
        bool reg_ok = (ev.seats_active == (cert.seats >= 0));
        for (size_t i = 0; reg_ok && i < ev.committee.members.size(); ++i) {
            if (!PosBitfieldTest(cert.bitfield, i)) continue;
            if (i >= ev.committee_decoded_bls.size() || ev.committee_decoded_bls[i] == nullptr) {
                reg_ok = false;
                break;
            }
            pks.push_back(ev.committee_decoded_bls[i]);
            signed_seats += ev.committee.seats[i];
        }
        if (!reg_ok || (int)pks.size() != job.parsed.set_bits || pks.empty() ||
            (ev.seats_active && cert.seats != signed_seats) || signed_seats < ev.quorum) {
            if (!job.key.provisional) {
                const ParentLookupInfo cur = LookupParentInfo(block_hash, job.key.parent_hash);
                const bool blame = job.parent_was_tip && cur.is_tip && !snap.has_local_overrides;
                {
                    LOCK(m_mutex);
                    InsertTerminalLocked(
                        TerminalKey{job.key.content_id, job.key.parent_hash, job.key.rules_id},
                        signed_seats < ev.quorum && reg_ok
                            ? TerminalVerdict::VerifiedSubQuorum
                            : (blame ? TerminalVerdict::ContextInvalid : TerminalVerdict::ContextRejected));
                }
                if (blame && !(signed_seats < ev.quorum && reg_ok)) {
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
                {
                    LOCK(m_mutex);
                    InsertTerminalLocked(
                        TerminalKey{job.key.content_id, job.key.parent_hash, job.key.rules_id},
                        blame ? TerminalVerdict::ContextInvalid : TerminalVerdict::ContextRejected);
                }
                if (blame) {
                    PunishPeers(peers, 10, "invalid poscert");
                }
            }
            return;
        }

        const ParentLookupInfo cur = LookupParentInfo(block_hash, job.key.parent_hash);
        if (job.key.provisional) {
            DeliverProvisionalQuorum(job.header, block_hash, job.key.content_id, job.child_height, signed_seats, peers);
        } else {
            DeliverVerifiedQuorum(
                job.header, block_hash, job.key.content_id, job.child_height, signed_seats, cur.active_tip_height, peers);
        }
        return;
    }

    // Full-member mode: PoP, aggregate signature, and VRF proofs are objective for ANY parent!
    const PosBlsCertificate& cert = *job.parsed.full_cert;
    std::vector<std::vector<unsigned char>> bls_pks;
    bls_pks.reserve(cert.members.size());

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
        bls_pks.push_back(m.bls_pubkey);
    }

    if (!BlsFastAggregateVerify(bls_pks, Span<const unsigned char>(block_hash.begin(), 32), cert.agg_sig)) {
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

    // Registry-dependent sortition eligibility check against snapshot.
    for (size_t i = 0; i < cert.members.size(); ++i) {
        const uint64_t w = snap.GetWeight(cert.members[i].pubkey);
        if (w == 0 || !PosVrfIsCommitteeMember(betas[i], w, snap.total_eligible_weight)) {
            if (!job.key.provisional) {
                const ParentLookupInfo cur = LookupParentInfo(block_hash, job.key.parent_hash);
                const bool blame = job.parent_was_tip && cur.is_tip && !snap.has_local_overrides;
                {
                    LOCK(m_mutex);
                    InsertTerminalLocked(
                        TerminalKey{job.key.content_id, job.key.parent_hash, job.key.rules_id},
                        blame ? TerminalVerdict::ContextInvalid : TerminalVerdict::ContextRejected);
                }
                if (blame) {
                    PunishPeers(peers, 10, "invalid poscert");
                }
            }
            return;
        }
    }

    const int signer_count = (int)cert.members.size();
    const ParentLookupInfo cur = LookupParentInfo(block_hash, job.key.parent_hash);
    if (job.key.provisional) {
        DeliverProvisionalQuorum(job.header, block_hash, job.key.content_id, job.child_height, signer_count, peers);
    } else {
        DeliverVerifiedQuorum(
            job.header, block_hash, job.key.content_id, job.child_height, signer_count, cur.active_tip_height, peers);
    }
}

void PosCertificateService::DeliverVerifiedQuorum(const CBlockHeader& header,
                                                  const uint256& block_hash,
                                                  const uint256& content_id,
                                                  int height,
                                                  int signer_count,
                                                  int active_tip_height,
                                                  const std::vector<NodeId>& peers)
{
    {
        LOCK(m_mutex);
        RecordVerifiedCertLocked(header, content_id, height, signer_count, active_tip_height, peers);
        ErasePendingByCidLocked(content_id);
    }

    PosNoteCompetingCertificate(block_hash, height);
    PosSigningNoteCertificate(
        PosCertifiedBlock{block_hash, height, header.hashPrevBlock, header.m_anchor_height, header.m_anchor_hash},
        PosCertRoute::CERTIFICATE);
    if (!PosSigningFlushPendingHold()) {
        LogPrintf("PoS gossip: failed to flush durable certificate hold marker for %s at height %d\n",
                  block_hash.GetHex(), height);
    }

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
        return; // PosUpgradeCertificate already relayed via PosCertificateToRelay and block body is on disk.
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
                                                     const std::vector<NodeId>& peers)
{
    const int64_t now_ms = NowSteadyMs();
    bool should_relay = false;
    {
        LOCK(m_mutex);
        ++m_stats.provisional_holds;
        auto [it, inserted] = m_provisional_certs.try_emplace(block_hash);
        ProvisionalCertEntry& pe = it->second;
        if (inserted) {
            pe.header = header;
            pe.height = height;
            pe.parent_hash = header.hashPrevBlock;
            pe.signer_count = signer_count;
            pe.first_seen_ms = now_ms; // Non-refreshing 30 s POS_CERT_HOLD_MS pin!
        } else if (signer_count > pe.signer_count) {
            pe.header = header;
            pe.signer_count = signer_count;
        }
        for (NodeId pid : peers) {
            if (pid < 0) continue;
            if (std::find(pe.sources.begin(), pe.sources.end(), pid) == pe.sources.end()) {
                if (pe.sources.size() >= MAX_SOURCES_PER_HASH) pe.sources.pop_front();
                pe.sources.push_back(pid);
            }
        }
        should_relay = pe.relayed_content_ids.insert(content_id).second;
        while (m_provisional_certs.size() > MAX_VERIFIED_CERTS) {
            auto victim = m_provisional_certs.begin();
            if (victim->first == block_hash) ++victim;
            if (victim == m_provisional_certs.end()) break;
            m_provisional_certs.erase(victim);
        }
    }

    // Competing-certificate finality hold + body fetch + relay + 30 s production pin;
    // NEVER call PosSigningNoteCertificate permanently, PosUpgradeCertificate, or Misbehaving!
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
            if (pit != m_provisional_certs.end()) {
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
            auto [it, inserted] = m_requested_blocks.try_emplace(block_hash);
            if (inserted) {
                m_requested_blocks_order.push_back(block_hash);
                while (m_requested_blocks_order.size() > MAX_REQUESTED_BLOCKS) {
                    m_requested_blocks.erase(m_requested_blocks_order.front());
                    m_requested_blocks_order.pop_front();
                }
            }
            for (NodeId pid : targets) {
                it->second.insert(pid);
            }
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
        // Fallback if original announcers disconnected before discard/revival: ask up to 2 connected witness peers.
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
                auto [it, inserted] = m_requested_blocks.try_emplace(block_hash);
                if (inserted) {
                    m_requested_blocks_order.push_back(block_hash);
                    while (m_requested_blocks_order.size() > MAX_REQUESTED_BLOCKS) {
                        m_requested_blocks.erase(m_requested_blocks_order.front());
                        m_requested_blocks_order.pop_front();
                    }
                }
                for (NodeId pid : fallback_peers) it->second.insert(pid);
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
    int latest_tip_height = -1;
    {
        LOCK(m_mutex);
        chainparams = m_chainparams;
        latest_tip_height = m_latest_tip_height;
        active_batch.swap(m_raw_active_ingress);
        rival_batch.swap(m_raw_rival_ingress);
    }
    if (active_batch.empty() && rival_batch.empty()) return;
    const Consensus::Params& consensus = chainparams ? chainparams->GetConsensus() : Params().GetConsensus();
    const uint256 rules_id = PosComputeCertRulesId(consensus);

    for (RawSnapshotIngress& item : active_batch) {
        auto snap = PosElectionSnapshot::Build(
            item.block_hash, item.height, item.anchor_hash, item.child_seed, rules_id, std::move(item.raw));
        StoreActiveSnapshot(std::move(snap), latest_tip_height);
    }
    for (RawSnapshotIngress& item : rival_batch) {
        auto snap = PosElectionSnapshot::Build(
            item.block_hash, item.height, item.anchor_hash, item.child_seed, rules_id, std::move(item.raw));
        StoreRivalSnapshot(std::move(snap));
    }
}

bool PosCertificateService::RunWorkerStep(int64_t& next_wait_ms)
{
    next_wait_ms = READY_TICK_MS;

    // 1. Build any newly captured authoritative snapshots outside all locks.
    DrainSnapshotIngress();

    // 2. Process BodyDiscarded & BlocksRevived events.
    std::deque<uint256> discarded;
    std::deque<std::vector<uint256>> revived;
    std::vector<uint256> resolve_parents;
    {
        LOCK(m_mutex);
        discarded.swap(m_discarded_events);
        revived.swap(m_revived_events);
        resolve_parents.assign(m_worker_resolve_parents.begin(), m_worker_resolve_parents.end());
        m_worker_resolve_parents.clear();
        for (const uint256& ph : resolve_parents) {
            WakeParentHashLocked(ph);
        }
    }
    for (const uint256& h : discarded) {
        HandleBodyDiscardedEvent(h);
    }
    for (const std::vector<uint256>& batch : revived) {
        HandleBlocksRevivedEvent(batch);
    }

    // 3. Purge TTL-expired pending entries, promote woken parents / overflow chunks into m_ready, and drain m_ready tick.
    const int64_t now_ms = NowSteadyMs();
    std::vector<ReadyItem> ready_batch;
    const CChainParams* chainparams = nullptr;
    {
        LOCK(m_mutex);
        chainparams = m_chainparams;
        PurgeExpiredPendingLocked(now_ms);
        ProcessWakeParentsAndOverflowLocked();
        ready_batch = DrainReadyTickLocked(now_ms, next_wait_ms);
    }

    if (!ready_batch.empty()) {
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
            if (!pinfo.found) continue; // Still awaiting parent block index entry.
            (void)EvaluateAndScheduleWithParent(hdr, parsed, owner_peer, pinfo, rules_id, /*from_worker=*/true);
        }
    }

    // 4. Pop and execute one fair DRR pairing job outside m_mutex.
    const int64_t job_now_ms = NowSteadyMs();
    std::optional<std::pair<PairingJob, std::vector<NodeId>>> next_job;
    {
        LOCK(m_mutex);
        next_job = PopNextFairPairingJobLocked(job_now_ms, next_wait_ms);
    }
    if (next_job) {
        ExecutePairingJob(next_job->first, next_job->second);
        // After freeing an m_inflight slot, check if more jobs or ready items are immediately runnable.
        return true;
    }

    return !ready_batch.empty() || !discarded.empty() || !revived.empty();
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
                           !m_revived_events.empty() ||
                           !m_worker_resolve_parents.empty() ||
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
    s.rival_snapshots = m_rival_snapshots.size();
    s.rival_snapshot_bytes = m_rival_snapshot_bytes;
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
            !m_revived_events.empty() ||
            !m_worker_resolve_parents.empty() ||
            (!m_wake_parents_queue.empty() && m_ready_count < MAX_READY) ||
            (m_wake_overflow_scan && m_ready_count < MAX_READY);
        if (!has_immediate) break;
    }
}

void PosCertificateService::ResetForTesting()
{
    WAIT_LOCK(m_mutex, lock);
    while (m_worker_busy_ops > 0) {
        m_idle_cv.wait_for(lock, std::chrono::milliseconds(10));
    }
    m_terminal_lru.clear();
    m_terminal_cache.clear();
    m_verified_certs.clear();
    m_verified_by_height.clear();
    m_provisional_certs.clear();
    m_requested_blocks.clear();
    m_requested_blocks_order.clear();
    m_verified_pops.clear();
    m_verified_pops_order.clear();
    m_latest_tip_height = -1;
    m_latest_tip_hash.SetNull();
    m_active_snapshot_lru.clear();
    m_active_snapshots.clear();
    m_rival_snapshot_bytes = 0;
    m_rival_snapshot_lru.clear();
    m_rival_snapshots.clear();
    m_raw_active_ingress.clear();
    m_raw_rival_ingress.clear();
    m_recovery_tokens = ANCESTOR_RECOVERY_RATE;
    m_recovery_last_refill_ms = 0;
    m_recovery_active = false;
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
    m_wake_overflow_target_seq = 0;
    m_wake_overflow_cursor_seq = 0;
    m_worker_resolve_parents.clear();
    m_ready_count = 0;
    m_ready_drr_ring.clear();
    m_ready_tick_window_start_ms = 0;
    m_ready_drained_in_window = 0;
    m_inflight.clear();
    m_global_tokens = GLOBAL_BUCKET_BURST;
    m_global_last_refill_ms = 0;
    m_peer_buckets.clear();
    m_drr_active_peers.clear();
    m_discarded_events.clear();
    m_revived_events.clear();
    m_stats = PosCertServiceStats{};
    m_worker_poke = false;
    m_steady_clock = nullptr;
    m_misbehaving_hook = nullptr;
    m_relay_hook = nullptr;
    m_fetch_hook = nullptr;
    m_auto_worker_drain = true;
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

void PosCertificateService::InjectActiveSnapshotForTesting(std::shared_ptr<const PosElectionSnapshot> snap)
{
    if (!snap) return;
    StoreActiveSnapshot(snap, snap->height);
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
