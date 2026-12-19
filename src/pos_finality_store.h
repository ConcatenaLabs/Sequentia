// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_POS_FINALITY_STORE_H
#define BITCOIN_POS_FINALITY_STORE_H

#include <dbwrapper.h>
#include <pos_finality_types.h>

using PosIdentity = std::pair<CPubKey, uint32_t>;
using PosCompetition = std::pair<uint32_t, uint256>;

/** Stores take verified inputs. The owner serializes transitions under cs_main.
 * Byte strings use the same exact decoders on receipt and on reload. */
class PosFinalProofStore {
    CDBWrapper& db;
public:
    explicit PosFinalProofStore(CDBWrapper& d) : db(d) {}
    bool Put(const PosFinalProof& proof);
    std::optional<PosFinalProof> Get(const uint256& hash) const;
    bool Prune(uint32_t tip, const std::function<bool(const PosFinalProof&)>& active_or_standing_or_conflict);
};

class PosRevoteCertSideIndex {
    CDBWrapper& db;
    uint256 genesis;
public:
    using Weight = std::function<int(const PosRoundCert&)>;
    PosRevoteCertSideIndex(CDBWrapper& d, uint256 chain) : db(d), genesis(chain) {}
    std::optional<PosRoundCertMsg> Best(const uint256& block, uint32_t gen, uint32_t round) const;
    int64_t Conflict(const PosCompetition& key) const;
    /** Recount after carry filtering, including any incumbent that became void.
     * The witness builder supplies verified evidence for a voided certificate. */
    bool Admit(const uint256& scope, const PosRoundCertMsg& msg, int quorum, const Weight& count,
               const std::function<PosConflictProof(const PosRoundCertMsg&)>& witness);
};

template<typename Page>
class PosSnapshot {
    using Rows = decltype(Page::rows);
    using Key = decltype(Page::next);
    std::map<Key, typename Rows::value_type> rows;
public:
    void Add(const Key& key, const typename Rows::value_type& row) { rows.emplace(key, row); }
    Page Read(const Key& cursor) const
    {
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
                             const std::function<PosConflictProof(const PosRoundCertMsg&)>& witness);

class PosEvidenceAndConflictStore {
    CDBWrapper& db;
    uint256 genesis;
    struct Resident {
        uint64_t used;
        uint256 id;
        PosBytes bytes;
    };
    std::map<PosIdentity, Resident> hot;
    std::map<uint256, PosConflictProof> proofs;
    std::map<int64_t, std::pair<int64_t, unsigned>> limits;
    uint64_t clock{0};
    size_t capacity;
    std::set<PosIdentity> Protected(const std::map<uint256, PosConflictProof>& candidates) const;
    void Touch(const PosEvidenceRecord& e, const std::set<PosIdentity>& keep);
public:
    static constexpr size_t MAX_RAW = 16384;
    PosEvidenceAndConflictStore(CDBWrapper& d, uint256 chain, size_t limit = MAX_RAW);
    bool Put(const PosEvidenceRecord& record, bool archive = false, int64_t peer = -1, int64_t now = 0,
             const std::optional<PosHeaderPair>& dependency = {});
    bool Unpin(const PosIdentity& pair);
    bool Excluded(const PosIdentity& pair) const;
    bool ResidentRaw(const PosIdentity& pair) const { return hot.count(pair); }
    size_t ProofCount() const { return proofs.size(); }
    std::optional<PosEvidenceRecord> Get(const PosIdentity& pair) const;
    bool Admit(const PosConflictProof& proof, const std::function<bool(const PosCompetition&)>& active,
               const PosRoundCommitteeRecord& committee, const std::set<CPubKey>& carry);
    bool ValidateVoidRefs(const PosConflictProof& proof, const PosRoundCommitteeRecord& committee,
                          const std::set<CPubKey>& carry) const;
    bool AddSignature(const uint256& scope, const CPubKey& member, const PosFinalSig& sig);
    PosSnapshot<PosEvSync> Snapshot(const GetPosEvMsg& request,
        const std::function<bool(const PosIdentity&)>& on_lineage) const;
    PosSnapshot<PosConfSync> Snapshot(const GetPosConfMsg& request) const;
    PosSnapshot<PosFSigSync> Snapshot(const GetPosFSigsMsg& request) const;
};

struct PosFinalityStores {
    CDBWrapper db;
    bool PutCommittee(const PosRoundCommitteeRecord& record);
    std::optional<PosRoundCommitteeRecord> Committee(const uint256& parent) const;
    PosFinalProofStore final;
    PosRevoteCertSideIndex certs;
    PosEvidenceAndConflictStore evidence;
    PosFinalityStores(const fs::path& dir, const uint256& genesis)
        : db(dir, 4 << 20), final(db), certs(db, genesis), evidence(db, genesis) {}
};

void PosUseCommitteeHistory(const std::shared_ptr<PosFinalityStores>& stores);

#endif
