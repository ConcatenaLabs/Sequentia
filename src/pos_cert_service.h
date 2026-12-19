// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_POS_CERT_SERVICE_H
#define BITCOIN_POS_CERT_SERVICE_H

#include <bls.h>
#include <consensus/params.h>
#include <net.h>
#include <pos.h>
#include <primitives/block.h>
#include <pubkey.h>
#include <sync.h>
#include <uint256.h>
#include <util/hasher.h>

#include <atomic>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <list>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <utility>
#include <vector>

class CChainParams;
class CConnman;
class ChainstateManager;
class PeerManager;

/** Identity of a gossiped block or certificate for deduplication: its block
 *  hash together with its proof solution, which the block hash excludes. */
uint256 PosGossipContentId(const CBlockHeader& header);

/** Compute the active certificate-verification rules identifier from consensus
 *  and PoS globals plus the canonical StakeRegistry config-override version. */
uint256 PosComputeCertRulesId(const Consensus::Params& consensus);

/** Structural validation of a BLS PoS certificate header (zero ECDSA/BLS/VRF
 *  cryptographic work), outputting its consensus signer unit count (seats when
 *  present in public committee mode, distinct signer count otherwise). */
bool ParsePosCertHeader(const CBlockHeader& header,
                        const Consensus::Params& consensus,
                        int& signer_units_out);

/** Lazily decode a 48-byte compressed G1 BLS public key through a shared
 *  bounded LRU cache (cap 20,000), returning nullptr if malformed. */
std::shared_ptr<const BlsDecodedPubKey> PosCertDecodeBlsKeyCached(Span<const unsigned char> pk);

/** Testing introspection and reset for the shared decoded G1 BLS key cache. */
uint64_t PosCertDecodedBlsMissesForTesting();
size_t PosCertDecodedBlsCacheSizeForTesting();
void PosCertResetDecodedBlsCacheForTesting();

/** Parsed output of CheckPosCertCheapStructure (zero BLS/VRF work). */
struct PosCertCheapParsed {
    uint256 block_hash;
    uint256 content_id;
    CPubKey leader;
    bool is_public_mode{false};
    int set_bits{0};
    int parsed_signers{0};
    std::optional<PosBlsBitfieldCert> bitfield_cert;
    std::optional<PosRoundCert> round_cert;
    std::optional<PosBlsCertificate> full_cert;
};

/** Cheap structural and leader-ECDSA validation of a POSCERT header with zero
 *  BLS pairing or VRF operations. */
bool CheckPosCertCheapStructure(const CBlockHeader& header,
                                const Consensus::Params& consensus,
                                PosCertCheapParsed& out);

/** Immutable election snapshot for one parent block's stake state, built
 *  outside all locks from compact RawElectionInputs; G1 BLS keys are decoded
 *  lazily on demand through PosCertDecodeBlsKeyCached. */
struct PosElectionSnapshot {
    uint256 block_hash;
    int height{-1};
    uint256 anchor_hash;
    uint256 child_seed;
    uint256 rules_id;
    uint64_t election_version{0};
    bool has_local_overrides{false};

    std::map<CPubKey, uint64_t> weights;
    std::map<CPubKey, std::vector<unsigned char>> bls_keys;
    uint64_t total_eligible_weight{0};

    int direct_child_height{0};
    int quorum{0};
    bool seats_active{false};
    PosCommitteeSeats committee;
    size_t memory_bytes{0};

    static std::shared_ptr<const PosElectionSnapshot> Build(
        const uint256& block_hash,
        int height,
        const uint256& anchor_hash,
        const uint256& child_seed,
        const uint256& rules_id,
        RawElectionInputs&& raw);

    uint64_t GetWeight(const CPubKey& pk) const
    {
        const auto it = weights.find(pk);
        return it == weights.end() ? 0 : it->second;
    }

    bool IsEligibleLeader(const CPubKey& pk) const
    {
        const uint64_t w = GetWeight(pk);
        return w > 0 && PosIsEligibleStake(w);
    }

    bool HasRawBlsKey(const CPubKey& pk) const
    {
        const auto it = bls_keys.find(pk);
        return it != bls_keys.end() && it->second.size() == BLS_PK_SIZE;
    }

    const std::vector<unsigned char>* GetRawBlsKey(const CPubKey& pk) const
    {
        const auto it = bls_keys.find(pk);
        if (it == bls_keys.end() || it->second.size() != BLS_PK_SIZE) return nullptr;
        return &it->second;
    }

    std::shared_ptr<const BlsDecodedPubKey> DecodeBlsKey(const CPubKey& pk) const
    {
        const auto it = bls_keys.find(pk);
        if (it == bls_keys.end() || it->second.size() != BLS_PK_SIZE) return nullptr;
        return PosCertDecodeBlsKeyCached(Span<const unsigned char>(it->second.data(), it->second.size()));
    }

    struct ChildEvaluation {
        int quorum{0};
        bool seats_active{false};
        PosCommitteeSeats committee;
    };

    ChildEvaluation EvaluateForChild(int eval_child_height, const uint256& eval_child_seed) const;
};

/** Outcome of POSCERT admission or worker verification. */
enum class PosCertOutcome {
    Ignore,
    VerifiedQuorum,
    ProvisionalQuorum,
    DuplicateVerified,
    VerifiedSubQuorum,
    ObjectiveInvalid,
    ContextInvalid,
    ContextRejected,
    MissingParent,
    MissingSnapshot,
    QueuedForVerification,
    DroppedIneligibleOrCap,
};

/** Introspection counters and queue sizes for PosCertificateService. */
struct PosCertServiceStats {
    uint64_t terminal_hits_before_ecdsa{0};
    uint64_t context_cache_hits{0};
    uint64_t ecdsa_checks{0};
    uint64_t pairing_verifications{0};
    uint64_t pairing_tokens_consumed{0};
    uint64_t pre_pairing_leader_rejects{0};
    uint64_t pre_pairing_subquorum_rejects{0};
    uint64_t pre_pairing_fuller_dups{0};
    uint64_t provisional_verifications{0};
    uint64_t provisional_holds{0};
    uint64_t ancestor_undo_recoveries{0};
    uint64_t body_discard_events{0};
    uint64_t revival_events{0};

    size_t pending_entries{0};
    size_t pending_bytes{0};
    size_t ready_entries{0};
    size_t inflight_entries{0};
    size_t verified_certs{0};
    size_t terminal_cache_entries{0};
    size_t active_snapshots{0};
    size_t active_snapshot_bytes{0};
    size_t rival_snapshots{0};
    size_t rival_snapshot_bytes{0};
    bool wake_overflow_scan{false};
};

/** Unified PoS certificate admission, caching, fair scheduling, and serving
 *  service shared by producers and non-producers alike.
 *
 *  Lock discipline:
 *  PosCertificateService::m_mutex is a strict leaf lock. It is NEVER held
 *  across cs_main, StakeRegistry::m_mutex, PosProducer::m_gossip_mutex,
 *  pos_signing_record locks, crypto, disk I/O, RPC, or network callbacks. */
class PosCertificateService
{
public:
    static constexpr size_t MAX_TERMINAL_CACHE = 20000;
    static constexpr size_t MAX_VERIFIED_CERTS = 256;
    static constexpr size_t MAX_AWAITING_UPGRADE_CERTS = 256;
    static constexpr size_t MAX_CONTENT_IDS_PER_HASH = 8;
    static constexpr size_t MAX_SOURCES_PER_HASH = 8;
    static constexpr size_t MAX_ACTIVE_SNAPSHOTS = 65;
    static constexpr size_t MAX_ACTIVE_SNAPSHOT_BYTES = 64 * 1024 * 1024;
    static constexpr size_t MAX_RIVAL_SNAPSHOTS = 32;
    static constexpr size_t MAX_RIVAL_SNAPSHOT_BYTES = 16 * 1024 * 1024;
    static constexpr size_t MAX_SNAPSHOT_INGRESS = 16;
    static constexpr size_t MAX_INFLIGHT = 64;
    static constexpr size_t MAX_PEER_QUEUED_JOBS = 8;
    static constexpr size_t MAX_CONCURRENT_CONTENT_PER_BLOCK = 2;
    static constexpr size_t MAX_INVALIDATED_HASHES = 512;
    static constexpr size_t MAX_PROVISIONAL_HEIGHT_PINS = 256;
    static constexpr size_t MAX_REVIVED_EVENT_BATCHES = 64;

    static constexpr size_t MAX_PENDING_ENTRIES = 512;
    static constexpr size_t MAX_PENDING_BYTES = 256 * 1024;
    static constexpr size_t MAX_PEER_PENDING_ENTRIES = 32;
    static constexpr size_t MAX_PEER_PENDING_BYTES = 64 * 1024;
    static constexpr size_t FAIR_SHARE_PENDING_ENTRIES = 4;
    static constexpr size_t FAIR_SHARE_PENDING_BYTES = 32 * 1024;
    static constexpr int64_t PENDING_TTL_MS = 120 * 1000;

    static constexpr size_t MAX_READY = 256;
    static constexpr int64_t READY_TICK_MS = 250;
    static constexpr size_t MAX_READY_DRAIN_PER_TICK = 8;
    static constexpr size_t MAX_WAKE_PARENTS = 128;
    static constexpr size_t WAKE_OVERFLOW_SCAN_CHUNK = 32;

    static constexpr double PEER_BUCKET_BURST = 128.0;
    static constexpr double PEER_BUCKET_RATE = 16.0;
    static constexpr double GLOBAL_BUCKET_BURST = 512.0;
    static constexpr double GLOBAL_BUCKET_RATE = 64.0;
    static constexpr double DRR_QUANTUM = 16.0;

    static constexpr int ANCESTOR_RECOVERY_MAX_DEPTH = 64;
    static constexpr double TIP_CAPTURE_BURST = 8.0;
    static constexpr double TIP_CAPTURE_RATE = 4.0;
    static constexpr double ANCESTOR_RECOVERY_BURST = 8.0;
    static constexpr double ANCESTOR_RECOVERY_RATE = 4.0;
    static constexpr double GETCERT_DISK_BURST = 8.0;
    static constexpr double GETCERT_DISK_RATE = 4.0;
    static constexpr double GETCERT_PEER_DISK_BURST = 2.0;
    static constexpr double GETCERT_PEER_DISK_RATE = 1.0;
    static constexpr size_t MAX_GETCERT_PEER_BUCKETS = 256;

    static PosCertificateService& GetInstance();

    PosCertificateService();
    ~PosCertificateService();

    PosCertificateService(const PosCertificateService&) = delete;
    PosCertificateService& operator=(const PosCertificateService&) = delete;

    void Start(ChainstateManager& chainman,
               const CChainParams& chainparams,
               CConnman* connman,
               PeerManager* peerman);
    void Stop();
    bool IsRunning() const;
    bool IsStartupReady() const;

    /** Seed the active tip snapshot at startup and open authoritative admission
     *  (cs_main may be held or not). */
    void SeedStartupTip();

    /** Unified POSCERT ingress for both producer and non-producer nodes. */
    PosCertOutcome SubmitCertificate(const CBlockHeader& header, NodeId peer_id);

    /** Unified GETPOSCERT lookup: in-memory verified/provisional caches, active
     *  producer cache, untrimmed CBlockIndex header, and rate-limited disk fallback. */
    std::optional<CBlockHeader> GetCertificate(const uint256& block_hash, NodeId peer_id = -1);

    /** Return an in-memory verified quorum header for `block_hash` when not
     *  tombstoned and carrying strictly more signers than `current_signers`.
     *  Safe to call while holding cs_main (acquires only leaf m_mutex). */
    std::optional<CBlockHeader> GetFullerVerifiedHeader(const uint256& block_hash, int current_signers) const;

    /** Record a locally connected, upgraded, or assembled verified quorum
     *  certificate into m_verified_certs and m_terminal_cache. */
    void NoteLocalCertificate(const CBlockHeader& header,
                              int height,
                              int signer_count,
                              int active_tip_height);

    /** Wake pending certificates waiting on `block_hash` entering m_blockman.
     *  Safe to call while holding cs_main (acquires only leaf m_mutex). */
    void NotifyBlockIndexed(const uint256& block_hash);

    /** Enqueue an active-chain snapshot captured after ConnectTip or
     *  DisconnectTip stake application/reversion. Safe under cs_main. */
    void NotifyActiveTipSnapshot(const uint256& block_hash,
                                 int height,
                                 const uint256& anchor_hash,
                                 const uint256& child_seed,
                                 RawElectionInputs&& raw);

    /** Enqueue a rival-branch snapshot captured inside PosVerifyRivalBranches.
     *  Safe under cs_main. */
    void NotifyRivalSnapshot(const uint256& block_hash,
                             int height,
                             const uint256& anchor_hash,
                             const uint256& child_seed,
                             RawElectionInputs&& raw);

    /** Enqueue Event::BodyDiscarded{block_hash} onto pos-cert-worker.
     *  Safe under cs_main. */
    void NotifyBlockDataDiscarded(const uint256& block_hash);

    /** Enqueue Event::BlocksRevived{hashes} onto pos-cert-worker.
     *  Safe under cs_main. */
    void NotifyBlocksRevived(std::vector<uint256> hashes);

    /** Record `block_hash` invalidated, cancel queued jobs for it or its
     *  children, and clear any provisional rival production pin. Safe under cs_main. */
    void NotifyBlockInvalidated(const uint256& block_hash);

    /** Prune pending/ready/in-flight/source state for a disconnected peer. */
    void NotifyPeerDisconnected(NodeId peer_id);

    /** Lock-only leaf query for a non-expired provisional rival production pin
     *  at `height` (capped at POS_CERT_HOLD_MS per height). Zero cs_main, zero RPC. */
    bool HasProvisionalPinAt(int height, int64_t now_ms = -1) const;

    /** True if `block_hash` holds a verified or live provisional certificate. */
    bool HasAdmittedCert(const uint256& block_hash) const;

    /** Leaf-lock-only query: true if `block_hash` holds a non-invalidated
     *  verified quorum certificate in memory. Safe to call while holding cs_main. */
    bool HasVerifiedCertificate(const uint256& block_hash) const;

    /** True if `PosCertificateService` requested `block_hash` from `peer_id`
     *  via GETDATA; consumes `peer_id`'s request for force-processing. */
    bool ConsumeRequestedBlock(const uint256& block_hash, NodeId peer_id);

    // --- Testing & introspection ---
    PosCertServiceStats GetStats() const;
    void FlushForTesting();
    void ResetForTesting();
    void MarkStartupReadyForTesting(bool ready = true);
    void SetSteadyClockForTesting(std::function<int64_t()> clock);
    void SetAutoWorkerDrainForTesting(bool enabled);
    void StepWorkerTickForTesting(int64_t* next_wait_ms_out = nullptr);
    double GetCertDiskTokensForTesting(NodeId peer_id = -1) const;
    bool HasPendingContentForTesting(const uint256& content_id) const;
    bool HasVerifiedCertForTesting(const uint256& block_hash) const;
    size_t PeerPendingCountForTesting(NodeId peer_id) const;
    size_t PeerPendingBytesForTesting(NodeId peer_id) const;
    size_t WorkerResolveParentsSizeForTesting() const;
    void GetAuthoritativeTipForTesting(int& height_out, uint256& hash_out) const;
    void InjectActiveSnapshotForTesting(std::shared_ptr<const PosElectionSnapshot> snap);
    void InjectRivalSnapshotForTesting(std::shared_ptr<const PosElectionSnapshot> snap);
    void InjectVerifiedCertForTesting(const CBlockHeader& header, int height, int signer_count);
    void EvictActiveSnapshotForTesting(const uint256& block_hash);
    void SetMisbehavingHookForTesting(std::function<void(NodeId, int, const std::string&)> hook);
    void SetRelayHookForTesting(std::function<void(const CBlockHeader&, const std::set<NodeId>&)> hook);
    void SetBodyFetchHookForTesting(std::function<void(const uint256&, NodeId)> hook);
    void SetPreVerifyHookForTesting(std::function<void(const uint256&)> hook);
    void SetPreDeliveryHookForTesting(std::function<void(const uint256&)> hook);

private:
    struct TerminalKey {
        uint256 content_id;
        uint256 parent_hash;
        uint256 rules_id;

        bool operator==(const TerminalKey& o) const
        {
            return content_id == o.content_id &&
                   parent_hash == o.parent_hash &&
                   rules_id == o.rules_id;
        }
    };

    struct TerminalKeyHasher {
        SaltedTxidHasher h;
        size_t operator()(const TerminalKey& k) const noexcept
        {
            size_t r = h(k.content_id);
            r ^= h(k.parent_hash) + 0x9e3779b97f4a7c15ULL + (r << 6) + (r >> 2);
            r ^= h(k.rules_id) + 0x9e3779b97f4a7c15ULL + (r << 6) + (r >> 2);
            return r;
        }
    };

    enum class TerminalVerdict : uint8_t {
        ObjectiveInvalid,
        VerifiedQuorum,
        ContextInvalid,
        ContextRejected,
        VerifiedSubQuorum,
    };

    struct TerminalEntry {
        TerminalVerdict verdict{TerminalVerdict::ObjectiveInvalid};
        uint256 block_hash;
        uint256 parent_hash;
        std::list<TerminalKey>::iterator lru_it;
    };

    struct TerminalVerifiedBlockState {
        std::unordered_map<uint256, size_t, SaltedTxidHasher> by_rules;
        uint256 parent_hash;

        size_t CountForRules(const uint256& rules_id) const
        {
            const auto it = by_rules.find(rules_id);
            return it == by_rules.end() ? 0 : it->second;
        }
    };

    struct ProvisionalBaseKey {
        uint256 block_hash;
        uint256 rules_id;

        bool IsNull() const { return block_hash.IsNull(); }
        void Reset()
        {
            block_hash.SetNull();
            rules_id.SetNull();
        }
        bool operator==(const ProvisionalBaseKey& o) const
        {
            return !block_hash.IsNull() && block_hash == o.block_hash && rules_id == o.rules_id;
        }
        bool operator!=(const ProvisionalBaseKey& o) const { return !(*this == o); }
    };

    struct VerifiedCertEntry {
        uint64_t inserted_seq{0};
        CBlockHeader header;
        int height{0};
        int signer_count{0};
        uint256 rules_id;
        uint64_t last_invalidated_gen{0};
        std::deque<uint256> verified_content_ids;
        std::deque<NodeId> sources;
        std::map<NodeId, int64_t> last_fetch_ms;
    };

    struct AwaitingUpgradeCertEntry {
        uint64_t seq{0};
        CBlockHeader header;
        int height{0};
        int signer_count{0};
        uint256 rules_id;
        uint64_t last_invalidated_gen{0};
        bool indexed_non_quorum{false};
    };

    struct ProvisionalCertEntry {
        CBlockHeader header;
        int height{0};
        uint256 parent_hash;
        int signer_count{0};
        uint256 rules_id;
        int64_t first_seen_ms{0};
        bool invalidated{false};
        bool self_invalidated{false};
        bool parent_invalidated{false};
        bool self_revival_notified{false};
        uint64_t invalidated_gen{0};
        std::list<uint256>::iterator order_it;
        std::deque<NodeId> sources;
        std::map<NodeId, int64_t> last_fetch_ms;
        std::unordered_set<uint256, SaltedTxidHasher> relayed_content_ids;
    };

    struct InvalidatedTombstone {
        std::list<uint256>::iterator lru_it;
        uint64_t gen{0};
    };

    struct RequestedBlockEntry {
        uint256 parent_hash;
        std::set<NodeId> peers;
        std::list<uint256>::iterator lru_it;
    };

    struct RawSnapshotIngress {
        uint256 block_hash;
        int height{0};
        uint256 anchor_hash;
        uint256 child_seed;
        RawElectionInputs raw;
    };

    struct PendingEntry {
        uint64_t seq{0};
        CBlockHeader header;
        PosCertCheapParsed parsed;
        NodeId owner_peer{-1};
        std::vector<NodeId> announcers;
        size_t bytes{0};
        int64_t inserted_ms{0};
        bool in_ready{false};
        bool needs_retry{false};
        bool waiting_for_job_slot{false};
        int64_t next_retry_ms{0};
        ProvisionalBaseKey last_provisional_base;
    };

    struct ReadyItem {
        uint256 content_id;
        NodeId peer_id{-1};
    };

    struct WakeParentItem {
        uint256 hash;
        uint64_t next_parent_seq{0};
        uint64_t next_block_seq{0};
        bool parent_done{false};
        bool rewake_once_done{false};
    };

    struct GetCertPeerBucket {
        double tokens{GETCERT_PEER_DISK_BURST};
        int64_t last_refill_ms{0};
        std::list<NodeId>::iterator lru_it;
    };

    struct DiscardedEventItem {
        uint256 block_hash;
        uint64_t enqueued_inv_gen{0};
    };

    struct RevivedEventBatch {
        std::vector<uint256> hashes;
        uint64_t enqueued_inv_gen{0};
    };

    struct InflightKey {
        uint256 content_id;
        uint256 parent_hash;
        uint256 rules_id;
        bool provisional{false};

        bool operator==(const InflightKey& o) const
        {
            return content_id == o.content_id &&
                   parent_hash == o.parent_hash &&
                   rules_id == o.rules_id &&
                   provisional == o.provisional;
        }
    };

    struct InflightKeyHasher {
        SaltedTxidHasher h;
        size_t operator()(const InflightKey& k) const noexcept
        {
            size_t r = h(k.content_id);
            r ^= h(k.parent_hash) + 0x9e3779b97f4a7c15ULL + (r << 6) + (r >> 2);
            r ^= h(k.rules_id) + 0x9e3779b97f4a7c15ULL + (r << 6) + (r >> 2);
            r ^= (k.provisional ? 0x517cc1b727220a95ULL : 0ULL);
            return r;
        }
    };

    struct InflightState {
        std::vector<NodeId> peers;
        NodeId bucket_peer{-1};
        bool executing{false};
        uint256 block_hash;
        int parsed_signers{0};
        ProvisionalBaseKey provisional_base;
    };

    struct PairingJob {
        InflightKey key;
        CBlockHeader header;
        PosCertCheapParsed parsed;
        std::shared_ptr<const PosElectionSnapshot> snapshot;
        std::optional<PosRoundCommitteeRecord> persisted_round_committee;
        ProvisionalBaseKey provisional_base;
        int child_height{0};
        uint256 child_seed;
        int candidate_signers{0};
        int cost{1};
        bool parent_was_tip{false};
        bool allow_self_failed{false};
        NodeId primary_peer{-1};
        uint64_t startup_epoch{0};
    };

    struct PeerBucketState {
        double tokens{PEER_BUCKET_BURST};
        int64_t last_refill_ms{0};
        double deficit{DRR_QUANTUM};
        bool in_drr_ring{false};
        std::deque<PairingJob> jobs;

        size_t ready_deficit{0};
        bool in_ready_ring{false};
        std::deque<uint256> ready_cids;
    };

    struct ParentLookupInfo {
        bool found{false};
        bool parent_failed{false};
        bool self_failed{false};
        bool self_have_data{false};
        bool self_connected_validated{false};
        bool self_carries_quorum{false};
        int parent_height{-1};
        uint256 parent_anchor_hash;
        uint256 child_seed;
        bool on_active{false};
        bool is_tip{false};
        int active_tip_height{-1};
        uint256 active_tip_hash;
        uint256 nearest_active_ancestor_hash;
        bool ibd{false};
    };

    int64_t NowSteadyMs() const LOCKS_EXCLUDED(m_mutex);
    void WorkerLoop();
    bool RunWorkerStep(int64_t& next_wait_ms);

    // Snapshot builders & recovery (outside m_mutex)
    void DrainSnapshotIngress();
    std::shared_ptr<const PosElectionSnapshot> LookupAuthoritativeSnapshot(
        const uint256& parent_hash,
        const uint256& rules_id);
    std::shared_ptr<const PosElectionSnapshot> LookupProvisionalBaseSnapshot(
        const uint256& nearest_ancestor_hash,
        const uint256& active_tip_hash,
        const uint256& rules_id) const;
    std::shared_ptr<const PosElectionSnapshot> MaybeCaptureDepthZeroTip(
        const uint256& expected_tip_hash,
        const uint256& rules_id,
        int64_t* retry_backoff_ms_out = nullptr);
    std::shared_ptr<const PosElectionSnapshot> MaybeRecoverActiveAncestor(
        const uint256& target_hash,
        const uint256& rules_id,
        int64_t* retry_backoff_ms_out = nullptr);
    void UpdateAuthoritativeTipLocked(const uint256& tip_hash, int tip_height) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void StoreActiveSnapshotLocked(std::shared_ptr<const PosElectionSnapshot> snap, int64_t now_ms)
        EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void StoreActiveSnapshot(std::shared_ptr<const PosElectionSnapshot> snap);
    void StoreRivalSnapshot(std::shared_ptr<const PosElectionSnapshot> snap);
    size_t ComputeInflightOnlySnapshotBytesLocked(
        std::unordered_set<const PosElectionSnapshot*>* live_ptrs_out = nullptr) const EXCLUSIVE_LOCKS_REQUIRED(m_mutex);

    // Parent & leader checks (outside m_mutex)
    ParentLookupInfo LookupParentInfo(const uint256& block_hash, const uint256& parent_hash) const;
    bool IsBlockOrAncestryFailed(const uint256& block_hash, const uint256& parent_hash) const;
    bool IsLeaderEligibleAgainstRecent(const CPubKey& leader) const;
    bool HaveBlockBody(const uint256& block_hash) const;
    bool TrySpendGetCertDiskToken(NodeId peer_id, int64_t now_ms) LOCKS_EXCLUDED(m_mutex);

    // Terminal cache, verified certs, provisional certs, requested blocks & invalidation (under m_mutex)
    uint256 CurrentRulesIdLocked() const EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    std::optional<TerminalVerdict> LookupTerminalLocked(const TerminalKey& key) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void InsertTerminalLocked(const TerminalKey& key,
                              TerminalVerdict verdict,
                              const uint256& block_hash = uint256(),
                              const uint256& parent_hash = uint256())
        EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void EraseTerminalLocked(const TerminalKey& key) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    bool HasVerifiedQuorumForBlockLocked(const uint256& block_hash,
                                         const uint256& rules_id,
                                         const uint256& content_id = uint256()) const
        EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void RecordVerifiedCertLocked(const CBlockHeader& header,
                                  const uint256& content_id,
                                  int height,
                                  int signer_count,
                                  int parsed_header_signers,
                                  int active_tip_height,
                                  const uint256& rules_id,
                                  const std::vector<NodeId>& peers) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void RecordAwaitingUpgradeLocked(const CBlockHeader& header,
                                     int height,
                                     int signer_count,
                                     const uint256& rules_id,
                                     uint64_t last_invalidated_gen,
                                     bool indexed_non_quorum) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void MaybeRearmTerminalUpgrade(const CBlockHeader& header,
                                   const uint256& block_hash,
                                   const uint256& rules_id,
                                   const Consensus::Params& consensus,
                                   const ParentLookupInfo* pre_pinfo = nullptr);
    void CancelQueuedProvisionalJobsForBlockLocked(const uint256& block_hash) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void AttachVerifiedSourceLocked(const uint256& block_hash, NodeId peer_id, bool& should_fetch_out, int64_t now_ms)
        EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void AttachProvisionalSourceLocked(const uint256& block_hash,
                                       const uint256& content_id,
                                       int candidate_signers_or_zero,
                                       NodeId peer_id,
                                       bool& matched_out,
                                       bool& should_fetch_out,
                                       int64_t now_ms) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void EraseProvisionalCertLocked(const uint256& block_hash) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void PruneExpiredProvisionalLocked(int64_t now_ms) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void RecordProvisionalHeightPinLocked(int height, int64_t first_seen_ms) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void RecordRequestedBlockLocked(const uint256& block_hash, const uint256& parent_hash, const std::vector<NodeId>& targets)
        EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void RecordInvalidatedHashLocked(const uint256& block_hash, uint64_t gen) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void EraseInvalidatedHashLocked(const uint256& block_hash) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    bool IsInvalidatedLocked(const uint256& block_hash, const uint256& parent_hash) const
        EXCLUSIVE_LOCKS_REQUIRED(m_mutex);

    // Fair m_pending, m_wake_parents, retry & m_ready (under m_mutex)
    size_t CountPeerDistinctContentForBlockLocked(const uint256& block_hash,
                                                  NodeId peer_id,
                                                  const uint256& include_cid) const EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    NodeId FindPendingRehomePeerLocked(const uint256& block_hash,
                                       const uint256& content_id,
                                       size_t entry_bytes,
                                       const std::vector<NodeId>& candidates,
                                       NodeId exclude_peer) const EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    bool CanAdmitOrReplacePerBlockContentLocked(const uint256& block_hash,
                                                const uint256& content_id,
                                                int parsed_signers,
                                                NodeId peer_id) const EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    bool EnsurePerBlockContentSlotLocked(const uint256& block_hash,
                                         const uint256& content_id,
                                         int parsed_signers,
                                         NodeId peer_id,
                                         int64_t now_ms) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void ClearPendingProvisionalBaseLocked(const uint256& content_id, const ProvisionalBaseKey& base)
        EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void ReAdmitAuthoritativePendingLocked(const InflightKey* active_job_key,
                                           const CBlockHeader& header,
                                           const PosCertCheapParsed& parsed,
                                           NodeId primary_peer,
                                           const std::vector<NodeId>& fallback_peers,
                                           int64_t now_ms) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void PurgeExpiredPendingLocked(int64_t now_ms) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void ErasePendingByCidLocked(const uint256& cid) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    bool AdmitPendingLocked(const CBlockHeader& header,
                            const PosCertCheapParsed& parsed,
                            NodeId peer_id,
                            int64_t now_ms,
                            bool* inserted_new_out = nullptr) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void MarkPendingRetryLocked(const CBlockHeader& header,
                                const PosCertCheapParsed& parsed,
                                NodeId peer_id,
                                int64_t now_ms,
                                int64_t backoff_ms,
                                bool waiting_for_job_slot,
                                bool admit_if_missing) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void RecordResolveParentLocked(const uint256& parent_hash) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void TriggerWakeOverflowLocked() EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void WakeParentHashLocked(const uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    bool TryQueueReadyLocked(PendingEntry& entry) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void ProcessWakeParentsAndOverflowLocked() EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void PromoteRetryPendingLocked(int64_t now_ms, bool slot_freed, int64_t& wait_ms_out)
        EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    std::vector<ReadyItem> DrainReadyTickLocked(int64_t now_ms, int64_t& wait_ms_out) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);

    // Pre-pairing filters & pairing enqueue/execution
    enum class PrePairingStatus {
        Passed,
        LeaderIneligible,
        RegistryMismatch,
        SubQuorum,
        FullerDuplicate,
    };
    PrePairingStatus EvaluatePrePairing(const CBlockHeader& header,
                                        const PosCertCheapParsed& parsed,
                                        const PosElectionSnapshot& snapshot,
                                        int eval_child_height,
                                        const uint256& eval_child_seed,
                                        bool provisional,
                                        int& candidate_signers_out);
    PrePairingStatus EvaluatePrePairingWithRoundRecord(const PosCertCheapParsed& parsed,
                                                       const PosRoundCommitteeRecord& record,
                                                       const uint256& rules_id,
                                                       int& candidate_signers_out);
    PosCertOutcome EvaluateAndScheduleWithParent(const CBlockHeader& header,
                                                 const PosCertCheapParsed& parsed,
                                                 NodeId peer_id,
                                                 const ParentLookupInfo& pinfo,
                                                 const uint256& rules_id,
                                                 bool from_worker);
    enum class EnqueueStatus {
        Queued,
        RetryLater,
        Dropped,
    };
    double PeerNetAvailableTokensLocked(NodeId peer_id, const InflightKey* stop_before_key = nullptr) const
        EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    EnqueueStatus EnqueuePairingJob(PairingJob&& job, const std::vector<NodeId>& peers, int64_t now_ms, bool from_worker);
    void RefillTokensLocked(int64_t now_ms) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    std::optional<std::pair<PairingJob, std::vector<NodeId>>> PopNextFairPairingJobLocked(
        int64_t now_ms, int64_t& wait_ms_out) EXCLUSIVE_LOCKS_REQUIRED(m_mutex);
    void ExecutePairingJob(const PairingJob& job, const std::vector<NodeId>& peers);

    // Side-effect delivery (strictly outside m_mutex and cs_main)
    void DeliverVerifiedQuorum(const PairingJob& job,
                               int signer_count,
                               int active_tip_height,
                               const std::vector<NodeId>& peers,
                               const std::optional<PosRoundCommitteeRecord>& round_committee_rec = std::nullopt);
    void DeliverProvisionalQuorum(const PairingJob& job,
                                  int signer_count,
                                  const std::vector<NodeId>& peers);
    void HandlePendingIndexUpgrades(const std::deque<uint256>& hashes);
    void HandleBodyDiscardedEvent(const uint256& block_hash, uint64_t max_inv_gen);
    void ReconcileDiscardedOverflow(const std::unordered_set<uint256, SaltedTxidHasher>& already_handled,
                                    uint64_t overflow_inv_gen);
    void HandleBlocksRevivedEvent(const RevivedEventBatch& batch);
    void ReconcileRevivedOverflow(uint64_t overflow_inv_gen);
    void PunishPeers(const std::vector<NodeId>& peers, int howmuch, const std::string& reason);
    void RequestBodyFromPeers(const uint256& block_hash, const uint256& parent_hash, const std::vector<NodeId>& peers, bool force_rearm);
    void RelayCertToPeers(const CBlockHeader& header, const std::vector<NodeId>& exclude_peers);

    mutable Mutex m_lifecycle_mutex;
    std::thread m_worker_thread GUARDED_BY(m_lifecycle_mutex);

    mutable Mutex m_mutex;
    std::condition_variable m_cv;
    std::condition_variable m_idle_cv;

    bool m_running GUARDED_BY(m_mutex){false};
    bool m_startup_ready GUARDED_BY(m_mutex){false};
    uint64_t m_startup_epoch GUARDED_BY(m_mutex){1};
    bool m_stop GUARDED_BY(m_mutex){false};
    bool m_worker_poke GUARDED_BY(m_mutex){false};
    bool m_auto_worker_drain GUARDED_BY(m_mutex){true};
    uint64_t m_worker_busy_ops GUARDED_BY(m_mutex){0};

    ChainstateManager* m_chainman GUARDED_BY(m_mutex){nullptr};
    const CChainParams* m_chainparams GUARDED_BY(m_mutex){nullptr};
    CConnman* m_connman GUARDED_BY(m_mutex){nullptr};
    PeerManager* m_peerman GUARDED_BY(m_mutex){nullptr};

    std::function<int64_t()> m_steady_clock GUARDED_BY(m_mutex);
    std::function<void(NodeId, int, const std::string&)> m_misbehaving_hook GUARDED_BY(m_mutex);
    std::function<void(const CBlockHeader&, const std::set<NodeId>&)> m_relay_hook GUARDED_BY(m_mutex);
    std::function<void(const uint256&, NodeId)> m_fetch_hook GUARDED_BY(m_mutex);
    std::function<void(const uint256&)> m_pre_verify_hook GUARDED_BY(m_mutex);
    std::function<void(const uint256&)> m_pre_delivery_hook GUARDED_BY(m_mutex);

    // Terminal cache (cap 20,000, O(1) incremental LRU)
    std::list<TerminalKey> m_terminal_lru GUARDED_BY(m_mutex);
    std::unordered_map<TerminalKey, TerminalEntry, TerminalKeyHasher> m_terminal_cache GUARDED_BY(m_mutex);
    std::unordered_map<uint256, TerminalVerifiedBlockState, SaltedTxidHasher> m_terminal_verified_block_refcount GUARDED_BY(m_mutex);

    // Verified quorum certificates (cap 256 hashes, coordinated eviction)
    uint64_t m_next_verified_seq GUARDED_BY(m_mutex){0};
    std::unordered_map<uint256, VerifiedCertEntry, SaltedTxidHasher> m_verified_certs GUARDED_BY(m_mutex);
    std::map<int, std::set<uint256>> m_verified_by_height GUARDED_BY(m_mutex);
    uint64_t m_next_awaiting_upgrade_seq GUARDED_BY(m_mutex){0};
    std::unordered_map<uint256, AwaitingUpgradeCertEntry, SaltedTxidHasher> m_awaiting_upgrade_certs GUARDED_BY(m_mutex);

    // Provisional rival holds (memory-only, age-ordered LRU + per-height 30 s POS_CERT_HOLD_MS cap)
    std::list<uint256> m_provisional_lru GUARDED_BY(m_mutex);
    std::unordered_map<uint256, ProvisionalCertEntry, SaltedTxidHasher> m_provisional_certs GUARDED_BY(m_mutex);
    std::map<int, int64_t> m_provisional_height_pin_start_ms GUARDED_BY(m_mutex);

    // Bounded invalidated block tombstones (cap 512, O(1) intrusive LRU) + monotonic generation
    uint64_t m_invalidation_gen GUARDED_BY(m_mutex){0};
    std::list<uint256> m_invalidated_lru GUARDED_BY(m_mutex);
    std::unordered_map<uint256, InvalidatedTombstone, SaltedTxidHasher> m_invalidated_hashes GUARDED_BY(m_mutex);

    // Requested blocks via GETDATA(MSG_BLOCK | MSG_WITNESS_FLAG) (cap 256, 1-to-1 intrusive LRU)
    std::list<uint256> m_requested_blocks_lru GUARDED_BY(m_mutex);
    std::unordered_map<uint256, RequestedBlockEntry, SaltedTxidHasher> m_requested_blocks GUARDED_BY(m_mutex);

    // Verified BLS PoP cache (cap 4,096)
    std::unordered_set<uint256, SaltedTxidHasher> m_verified_pops GUARDED_BY(m_mutex);
    std::deque<uint256> m_verified_pops_order GUARDED_BY(m_mutex);

    // Authoritative snapshots: active ring (cap 65, <= 64 MiB protecting tip) + rival pool (cap 32, <= 16 MiB incl. in-flight)
    int m_latest_tip_height GUARDED_BY(m_mutex){-1};
    uint256 m_latest_tip_hash GUARDED_BY(m_mutex);
    uint64_t m_tip_epoch GUARDED_BY(m_mutex){0};
    size_t m_active_snapshot_bytes GUARDED_BY(m_mutex){0};
    std::list<uint256> m_active_snapshot_lru GUARDED_BY(m_mutex);
    std::unordered_map<uint256, std::pair<std::shared_ptr<const PosElectionSnapshot>, std::list<uint256>::iterator>, SaltedTxidHasher>
        m_active_snapshots GUARDED_BY(m_mutex);

    size_t m_rival_snapshot_bytes GUARDED_BY(m_mutex){0};
    std::list<uint256> m_rival_snapshot_lru GUARDED_BY(m_mutex);
    std::unordered_map<uint256, std::pair<std::shared_ptr<const PosElectionSnapshot>, std::list<uint256>::iterator>, SaltedTxidHasher>
        m_rival_snapshots GUARDED_BY(m_mutex);
    std::shared_ptr<const PosElectionSnapshot> m_executing_snapshot GUARDED_BY(m_mutex);

    std::deque<RawSnapshotIngress> m_raw_active_ingress GUARDED_BY(m_mutex);
    std::deque<RawSnapshotIngress> m_raw_rival_ingress GUARDED_BY(m_mutex);

    // Dedicated rate limiters: depth-0/provisional tip capture (burst 8, 4/s), ancestor undo recovery (burst 8, 4/s, max 1 concurrent),
    // and rare GETPOSCERT disk fallback (global burst 8 / refill 4/s + per-peer burst 2 / refill 1/s).
    double m_tip_capture_tokens GUARDED_BY(m_mutex){TIP_CAPTURE_BURST};
    int64_t m_tip_capture_last_refill_ms GUARDED_BY(m_mutex){0};
    double m_recovery_tokens GUARDED_BY(m_mutex){ANCESTOR_RECOVERY_BURST};
    int64_t m_recovery_last_refill_ms GUARDED_BY(m_mutex){0};
    bool m_recovery_active GUARDED_BY(m_mutex){false};
    double m_getcert_disk_tokens GUARDED_BY(m_mutex){GETCERT_DISK_BURST};
    int64_t m_getcert_disk_last_refill_ms GUARDED_BY(m_mutex){0};
    std::list<NodeId> m_getcert_peer_lru GUARDED_BY(m_mutex);
    std::unordered_map<NodeId, GetCertPeerBucket> m_getcert_peer_disk_tokens GUARDED_BY(m_mutex);

    // Fair m_pending queue (cap 512 / 256 KiB; per-peer 32 / 64 KiB; fair-share 4 / 32 KiB; TTL 120 s)
    uint64_t m_next_pending_seq GUARDED_BY(m_mutex){0};
    size_t m_pending_total_bytes GUARDED_BY(m_mutex){0};
    std::map<uint64_t, uint256> m_pending_by_seq GUARDED_BY(m_mutex);
    std::unordered_map<uint256, PendingEntry, SaltedTxidHasher> m_pending GUARDED_BY(m_mutex);
    std::unordered_map<uint256, std::map<uint64_t, uint256>, SaltedTxidHasher> m_pending_by_parent GUARDED_BY(m_mutex);
    std::unordered_map<uint256, std::map<uint64_t, uint256>, SaltedTxidHasher> m_pending_by_block GUARDED_BY(m_mutex);
    std::map<NodeId, std::map<uint64_t, uint256>> m_peer_pending_by_seq GUARDED_BY(m_mutex);
    std::map<NodeId, size_t> m_peer_pending_bytes GUARDED_BY(m_mutex);

    // m_wake_parents (cap 128) + overflow 32-entry chunk scan + retry promotion + m_ready (cap 256, 250 ms DRR max 8/tick)
    std::unordered_set<uint256, SaltedTxidHasher> m_wake_parents_set GUARDED_BY(m_mutex);
    std::deque<WakeParentItem> m_wake_parents_queue GUARDED_BY(m_mutex);
    bool m_wake_overflow_scan GUARDED_BY(m_mutex){false};
    bool m_wake_overflow_restart_needed GUARDED_BY(m_mutex){false};
    uint64_t m_wake_overflow_target_seq GUARDED_BY(m_mutex){0};
    uint64_t m_wake_overflow_cursor_seq GUARDED_BY(m_mutex){0};
    std::unordered_set<uint256, SaltedTxidHasher> m_worker_resolve_parents GUARDED_BY(m_mutex);
    bool m_resolve_parents_overflow GUARDED_BY(m_mutex){false};
    bool m_slot_freed_retry GUARDED_BY(m_mutex){false};
    NodeId m_retry_rr_cursor GUARDED_BY(m_mutex){-1};

    size_t m_ready_count GUARDED_BY(m_mutex){0};
    std::deque<NodeId> m_ready_drr_ring GUARDED_BY(m_mutex);
    int64_t m_ready_tick_window_start_ms GUARDED_BY(m_mutex){0};
    size_t m_ready_drained_in_window GUARDED_BY(m_mutex){0};

    // Single-flight dedup (cap 64, per-peer 8) + per-peer token bucket + global DRR pairing scheduler
    std::unordered_map<InflightKey, InflightState, InflightKeyHasher> m_inflight GUARDED_BY(m_mutex);
    double m_global_tokens GUARDED_BY(m_mutex){GLOBAL_BUCKET_BURST};
    int64_t m_global_last_refill_ms GUARDED_BY(m_mutex){0};
    std::map<NodeId, PeerBucketState> m_peer_buckets GUARDED_BY(m_mutex);
    std::deque<NodeId> m_drr_active_peers GUARDED_BY(m_mutex);
    std::optional<NodeId> m_reserved_global_peer GUARDED_BY(m_mutex);

    // Worker events (index cert upgrades, BodyDiscarded, BlocksRevived) with lossless overflow flags & generations
    std::unordered_set<uint256, SaltedTxidHasher> m_upgrade_check_set GUARDED_BY(m_mutex);
    std::deque<uint256> m_upgrade_check_queue GUARDED_BY(m_mutex);
    std::unordered_set<uint256, SaltedTxidHasher> m_discarded_events_set GUARDED_BY(m_mutex);
    std::deque<DiscardedEventItem> m_discarded_events GUARDED_BY(m_mutex);
    bool m_discard_overflow GUARDED_BY(m_mutex){false};
    uint64_t m_discard_overflow_inv_gen GUARDED_BY(m_mutex){0};
    std::deque<RevivedEventBatch> m_revived_events GUARDED_BY(m_mutex);
    bool m_revival_overflow GUARDED_BY(m_mutex){false};
    uint64_t m_revival_overflow_inv_gen GUARDED_BY(m_mutex){0};

    // Stats
    PosCertServiceStats m_stats GUARDED_BY(m_mutex);
};

#endif // BITCOIN_POS_CERT_SERVICE_H
