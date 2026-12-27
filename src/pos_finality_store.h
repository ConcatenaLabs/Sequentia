// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_POS_FINALITY_STORE_H
#define BITCOIN_POS_FINALITY_STORE_H

#include <dbwrapper.h>
#include <pos_finality_types.h>
#include <util/hasher.h>
#include <chrono>
#include <list>
#include <map>
#include <optional>
#include <unordered_map>

using PosIdentity = std::pair<CPubKey, uint32_t>;
using PosCompetition = std::pair<uint32_t, uint256>;

/** The fields of a retained final proof that fork choice reads. */
struct PosFinalProofEntry {
    uint256 block;
    uint32_t height{0}, epoch{0};
};

/** Stores take verified inputs. The owner serializes transitions under cs_main.
 * Byte strings use the same exact decoders on receipt and on reload. */
class PosFinalProofStore {
    CDBWrapper& db;
    struct Position { uint32_t height, epoch; };
    // Owned by the store, so reset/reindex/teardown cannot retain entries.
    // Populated atomically on first enumeration and maintained after commits.
    // Signatures and member bits stay on disk, where Get reads them.
    mutable std::optional<std::map<uint256,Position>> entries;
    std::optional<std::pair<uint64_t,PosFinalProofEntry>> last_put;
    void LoadCache() const;
public:
    uint64_t revision{0};
    explicit PosFinalProofStore(CDBWrapper& d) : db(d) {}
    // Drop cached entries when the block index is unloaded for reset/reindex.
    void ResetCache() { entries.reset(); last_put.reset(); ++revision; }
    bool Put(const PosFinalProof& proof);
    void ForEach(const std::function<void(const PosFinalProofEntry&)>& visit) const;
    // The latest write and the revision it produced. A caller that saw the
    // preceding revision needs no enumeration to learn what changed.
    const std::optional<std::pair<uint64_t,PosFinalProofEntry>>& LastPut() const { return last_put; }
    // False only when no row exists. Never reads the disk.
    bool MayContain(const uint256& hash) const { return !entries || entries->count(hash); }
    std::optional<PosFinalProof> Get(const uint256& hash) const;
    bool Prune(uint32_t tip, const std::function<bool(const PosFinalProofEntry&)>& active_or_standing_or_conflict);
};

class CChain;
class PosEvidenceAndConflictStore;
using PosActiveCompetition = std::function<bool(const PosCompetition&)>;
class PosRevoteCertSideIndex {
    CDBWrapper& db;
    PosEvidenceAndConflictStore& evidence;
public:
    using Weight = std::function<int(const PosRoundCert&)>;
    PosRevoteCertSideIndex(CDBWrapper& d, PosEvidenceAndConflictStore& store) : db(d), evidence(store) {}
    std::optional<PosRoundCertMsg> Best(const uint256& block, uint32_t gen, uint32_t round) const;
    int64_t Conflict(const PosCompetition& key) const;
    /** Recount after carry filtering, including any incumbent that became void.
     * The witness builder supplies verified evidence for a voided certificate. */
    bool Admit(const uint256& scope, const PosRoundCertMsg& msg, const PosRoundCommitteeRecord& committee, const Weight& count,
               const std::function<PosConflictProof(const PosRoundCertMsg&)>& witness,
               const std::set<CPubKey>& carry, const PosActiveCompetition& active);
};

template<typename Page>
class PosSnapshot {
    using Rows = decltype(Page::rows);
    using Key = decltype(Page::next);
    std::map<Key, typename Rows::value_type> rows;
    friend class PosEvidenceAndConflictStore;
    using Clock = std::chrono::steady_clock;
    const Clock::time_point expiry{Clock::now() + std::chrono::minutes{5}};
    void Add(const Key& key, const typename Rows::value_type& row)
    {
        if (Bytes() + ROW_BYTES > limit) throw std::runtime_error("snapshot capacity");
        rows.emplace(key,row);
    }
    // Include tree nodes, vectors and the largest decoded payload.
    static constexpr size_t ROW_BYTES = std::is_same_v<Page,PosEvSync> ? 1024 :
        std::is_same_v<Page,PosConfSync> ? 65536 : 512;
    size_t limit;
public:
    explicit PosSnapshot(size_t max_bytes = SIZE_MAX) : limit(max_bytes) {}
    size_t Bytes() const { return rows.size()*ROW_BYTES; }
    // Keep this handle for all pages, including across rate-limit pauses.
    // Expiration requires a fresh walk from zero, never a terminal page.
    Page Read(const Key& cursor, Clock::time_point now = Clock::now()) const
    {
        if (now >= expiry) throw std::runtime_error("expired finality snapshot");
        Page page;
        auto it = rows.lower_bound(cursor);
        while (it != rows.end() && page.rows.size() < Page::LIMIT) page.rows.push_back((it++)->second);
        if (it != rows.end()) {
            page.more_available = 1;
            page.next = it->first;
        }
        return page;
    }
};

class ChainstateManager;
/** Caller establishes P3 and carry eligibility before side-index admission. */
bool PosAdmitVerifiedUpgrade(ChainstateManager& chainman, const CBlockHeader& header,
                             const PosRevoteCertSideIndex::Weight& non_excluded,
                             const std::function<PosConflictProof(const PosRoundCertMsg&)>& witness,
                             const std::set<CPubKey>& carry, const PosActiveCompetition& active);

class PosEvidenceAndConflictStore {
    CDBWrapper& db;
    uint256 genesis;
    friend class PosRevoteCertSideIndex;
    using Lru = std::list<uint256>;
    struct Resident {
        Lru::iterator position;
        PosBytes bytes;
    };
    Lru lru; // unprotected references only
    std::unordered_map<uint256, Resident, SaltedTxidHasher> hot;
    std::unordered_map<uint256, uint32_t, SaltedTxidHasher> protected_refs;
    std::map<uint256, PosConflictProof> proofs;
    std::map<std::string, int64_t> limits;
    size_t capacity;
    void Touch(const PosEvidenceRecord& e);
    bool Admit(CDBBatch& batch, const PosConflictProof& proof, const PosActiveCompetition& active,
               const PosRoundCommitteeRecord& committee, const std::set<CPubKey>& carry);
public:
    static constexpr size_t MAX_RAW = 16384;
    PosEvidenceAndConflictStore(CDBWrapper& d, uint256 chain, size_t limit = MAX_RAW);
    bool Put(const PosEvidenceRecord& record, bool archive = false, const std::string& peer_key = {}, int64_t now = 0,
             const std::optional<PosHeaderPair>& dependency = {}, const uint256& block = {});
    bool ReconcilePins(const CChain& chain);
    bool Unpin(const PosIdentity& pair);
    bool Excluded(const PosIdentity& pair) const;
    bool ResidentRaw(const PosIdentity& pair) const { return hot.count(PosEvidenceRefHash(pair.first, pair.second)); }
    size_t ProofCount() const { return proofs.size(); }
    std::optional<PosEvidenceRecord> Get(const PosIdentity& pair) const;
    bool Admit(const PosConflictProof& proof, const std::function<bool(const PosCompetition&)>& active,
               const PosRoundCommitteeRecord& committee, const std::set<CPubKey>& carry);
    bool ValidateVoidRefs(const PosConflictProof& proof, const PosRoundCommitteeRecord& committee,
                          const std::set<CPubKey>& carry) const;
    bool AddSignature(const uint256& scope, const CPubKey& member, const PosFinalSig& sig);
    PosSnapshot<PosEvSync> Snapshot(const GetPosEvMsg& request,
        const std::function<bool(const PosIdentity&)>& on_lineage, size_t limit = SIZE_MAX) const;
    PosSnapshot<PosConfSync> Snapshot(const GetPosConfMsg& request, size_t limit = SIZE_MAX) const;
    PosSnapshot<PosFSigSync> Snapshot(const GetPosFSigsMsg& request, size_t limit = SIZE_MAX) const;
};

struct PosFinalityStores {
    CDBWrapper db;
    bool startup_synced{false};
    std::shared_ptr<struct PosFinalityNetwork> network;
    std::shared_ptr<struct PosForkCache> fork_cache;
    std::shared_ptr<struct PosAutoCheckpointState> auto_checkpoint;
    uint64_t ack_revision{0};
    bool activation_seen{false};
    int64_t startup_btc{-1};
    // Unavailable dependencies already logged at this tip.
    std::pair<uint256,std::set<std::string>> unavailable;
    std::chrono::steady_clock::time_point started{std::chrono::steady_clock::now()};
    std::map<uint256,std::chrono::steady_clock::time_point> observed;
    bool PutCommittee(const PosRoundCommitteeRecord& record);
    std::optional<PosRoundCommitteeRecord> Committee(const uint256& parent) const;
    PosFinalProofStore final;
    PosEvidenceAndConflictStore evidence;
    PosRevoteCertSideIndex certs;
    PosFinalityStores(const fs::path& dir, const uint256& genesis)
        : db(dir, 4 << 20), final(db), evidence(db, genesis), certs(db, evidence) {}
};

bool PosUseCommitteeHistory(const std::shared_ptr<PosFinalityStores>& stores);

#endif // BITCOIN_POS_FINALITY_STORE_H
