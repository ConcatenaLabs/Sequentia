// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_POS_FINALITY_ENGINE_H
#define BITCOIN_POS_FINALITY_ENGINE_H

#include <chain.h>
#include <pos_finality_consensus.h>
#include <pos_finality_store.h>
#include <pos_signing_record.h>

using PosExcluded = std::set<CPubKey>;
using PosCoordinate = std::pair<uint32_t, uint32_t>;
using PosHistory = PosFinalityJournal::History;
using PosCommitteeLookup = std::function<std::optional<PosRoundCommitteeRecord>(const uint256&)>;

extern int g_pos_exclusion_heights;
PosExcluded PosCarryExcl(const CBlockIndex& parent, const PosRoundCommitteeRecord& committee,
                         const PosCommitteeLookup& lookup = PosRoundCommitteeOf);
bool PosEscapeReleases(const CBlockIndex& held, const CBlockIndex& target, const CChain* active);

struct PosCandidate {
    int signatures{0};
    std::optional<PosCoordinate> cert, polka;
    bool admitted{false};
};
struct PosDecision {
    int64_t conflict{-1};
    std::map<uint256, PosCandidate> candidates;
    std::optional<uint256> Winner() const;
    bool Certified(const uint256& block) const;
    bool Unresolved() const;
};

/** One verified committee shared across the actual parents of a competition.
 * Local exclusions are read from the pair index even for a newly loaded scope. */
struct PosLiveScope {
    PosCompetition key;
    uint256 anchor;
    PosRoundCommitteeRecord committee;
    PosExcluded carry, excluded;
    int total{0};
    int Weight(const PosBytes& bits, const PosExcluded& omit) const;
    int Live(const PosBytes& bits) const { return Weight(bits, excluded); }
    int Leader(const uint256& genesis, uint32_t gen, uint32_t round) const;
};

/** Serialized by cs_main. History supplies validated blocks and their ancestry.
 * Missing links, committees and P3 dependencies must be fetched before retrying. */
class PosFinalityEngine {
    PosFinalityStores& stores;
    const uint256 genesis;
    PosHistory history;
    PosCommitteeLookup lookup;
    const CChain& active;
    PosFinalityJournal journal;
    using Slot = std::pair<uint32_t, uint256>;
    std::map<Slot, std::pair<uint256, PosMemberBits>> signatures;
    std::map<uint256, PosRevotePolka> polkas;
    bool Admit(const PosLiveScope&, const PosRoundCertMsg&);
    void Recount(uint32_t height);
    bool CheckFinal(const PosFinalSig&, const CPubKey* = nullptr) const;
    bool CheckCitation(const PosLiveScope&, const PosCitation&) const;
    bool Justified(const PosLiveScope&, uint32_t gen, uint32_t round, const uint256& root) const;
    PosConflictProof Void(const PosLiveScope&, const PosRoundCertMsg&) const;
    bool KeepSignature(const PosLiveScope&, const PosFinalSig&);
    bool KeepPolka(const PosLiveScope&, const PosRevotePolka&);
public:
    PosFinalityEngine(PosFinalityStores& data, const uint256& chain, PosHistory blocks,
                      const CChain& current, PosCommitteeLookup committees = PosRoundCommitteeOf)
        : stores(data), genesis(chain), history(std::move(blocks)), lookup(std::move(committees)),
          active(current), journal(data.db) {}
    PosLiveScope Scope(const CBlockIndex& parent) const;
    PosDecision Decision(const PosLiveScope&) const;
    bool Evidence(const PosLiveScope&, const PosEvidenceRecord&, const PosFinalityJournal::Incomparable&,
                  const std::optional<PosHeaderPair>& = {}, const std::string& peer = {}, int64_t now = 0);
    bool Conflict(const PosLiveScope&, const PosConflictProof&);
    bool Certificate(const PosLiveScope&, const PosRoundCertMsg&);
    bool Signature(const PosFinalSig&);
    bool Polka(const PosLiveScope&, const PosRevotePolka&);
    void Prune(uint32_t final_height);
};

#endif
