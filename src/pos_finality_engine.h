// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_POS_FINALITY_ENGINE_H
#define BITCOIN_POS_FINALITY_ENGINE_H

#include <chain.h>
#include <pos_finality_consensus.h>
#include <pos_finality_store.h>
#include <pos_signing_record.h>
#include <stdexcept>

using PosExcluded = std::set<CPubKey>;
using PosCoordinate = std::pair<uint32_t, uint32_t>;
using PosHistory = PosFinalityJournal::History;
using PosCommitteeLookup = std::function<std::optional<PosRoundCommitteeRecord>(const uint256&)>;

PosExcluded PosCarryExcl(const CBlockIndex& parent, const PosRoundCommitteeRecord& committee,
                         const PosCommitteeLookup& lookup = PosRoundCommitteeOf);
bool PosEscapeReleases(const CBlockIndex& held, const CBlockIndex& target, const CChain* active);
/** The Bitcoin blocks of finalized progress after which a branch is compared
 *  by the length of its final history, and the confirmations its proof needs:
 *  one block on top, so that a one-block reorganization cannot undo it. */
static constexpr int64_t POS_FINAL_HISTORY{2};
static constexpr int POS_FINAL_HISTORY_DEPTH{2};
/** What the two blocks alone show of a release by a settled conflict, of a
 *  final vote for held before one for target: target is further along its
 *  branch, in Bitcoin blocks. Necessary, never enough: PosForkView::Releases
 *  and PosForkView::Explains also look at the proofs. */
bool PosSettlementReleases(const CBlockIndex& held, const CBlockIndex& target);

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

static constexpr int DEFAULT_POS_REVOTE_WAIT = 30;
/** Seconds a node follows a branch before it settles a conflict in its favor,
 *  however fast Bitcoin blocks come. */
static constexpr int DEFAULT_POS_SETTLE_WAIT = 600;
static constexpr int64_t POS_REVOTE_VOTER_HOLD_MS = 29000;
/** Propagation and assembly slack added above the local anchor poll interval
 *  so consecutive eligible committee ranks wait strictly longer than the poll
 *  skew between nodes when producing an escape block. Producer policy only;
 *  consensus is unchanged. */
static constexpr int64_t POS_ESCAPE_STAGGER_SLACK_MS = 5000;
/** Upper bound on total escape stagger delay (3 minutes), bounding the worst
 *  case across a 250-member committee while separating the top ranks. */
static constexpr int64_t POS_ESCAPE_MAX_STAGGER_MS = 180000;

int64_t PosEscapeStaggerStepMs(int64_t anchor_poll_seconds);
int64_t PosEscapeStaggerStepMs();
int64_t PosEscapeStaggerDelayMs(size_t rank, int64_t step_ms);
static_assert(DEFAULT_POS_REVOTE_WAIT * 1000 > POS_REVOTE_VOTER_HOLD_MS);

extern int g_pos_finality_wait, g_pos_revote_wait, g_pos_settle_wait;
using PosPredicate = std::function<bool(const CBlockIndex&)>;
struct PosLock {
    uint256 block;
    PosCoordinate slot;
};
struct PosTransition {
    std::optional<uint256> winner, binding, nomination;
    std::optional<PosLock> lock, replacement, justification;
    bool leader{false}, ancestor_ok{true}, backing{true}, released{false}, conflict{true};
    std::optional<uint256> Choose();
};

struct PosRevoteClock {
    int64_t generation{-1}, start{0};
    PosRoundSchedule schedule;
    bool running{false};
    uint32_t initial_round{0};
    bool Start(int64_t conflict, int64_t now, const PosRoundSchedule& ordinary, uint32_t cited);
    bool Jump(int64_t now, uint32_t peer, bool nomination, bool polka, int seats, int threshold);
};

struct PosAssembly {
    PosRevote value;
    uint256 parent;
    std::map<uint16_t, PosBytes> shares;
    std::set<uint16_t> own;
    std::optional<int64_t> quorum, rival_free;
    /** Complete when every eligible seat has voted, 2 s after the votes reach
     *  PosRivalFreeSeats (the last votes in flight still get in, so that more
     *  exclusions leave a quorum), or 15 s after the quorum. */
    bool Ready(int64_t now, int seats, int eligible, int threshold, int total);
};

struct PosSigningView {
    int64_t now; // monotonic milliseconds
    bool enabled;
    // final must be ancestor-closed on the active chain (PosForkView::Finality).
    PosPredicate final, standing;
    PosFinalityJournal::Incomparable anchors;
};

/** A requested scope is inactive or its dependencies have not arrived yet. */
struct PosFinalityUnavailable : std::runtime_error {
    using std::runtime_error::runtime_error;
};

enum class PosEvidenceResult { Accepted, Deferred, Rejected };

/** Serialized by cs_main. History supplies validated blocks and their ancestry.
 * Missing links, committees and P3 dependencies must be fetched before retrying. */
class PosFinalityEngine {
    friend struct PosFinalityTestAccess;
    friend struct PosFinalityNetwork;
    // Called only after citation verification, with current evidence exclusions.
    bool VerifyConflictEvidence(const PosLiveScope&, const PosConflictProof&) const;
    bool AdmitConflict(const PosLiveScope&, const PosConflictProof&);
    PosFinalityStores& stores;
    uint32_t finalized{0};
    static constexpr size_t MAX_COLLECTIONS{16 * 8};
    const uint256 genesis;
    PosHistory history;
    // Historical obligations and conflict citations survive anchor invalidation.
    PosHistory retained;
    PosPredicate replaced;
    std::function<std::optional<bool>(const CBlockIndex&, const CBlockIndex&)> explains;
    PosCommitteeLookup lookup;
    const CChain& active;
    PosFinalityJournal journal;
    struct Wait {
        uint256 block;
        uint32_t gen;
        int64_t since;
    };
    std::map<PosCompetition, Wait> waits;
    std::optional<std::pair<uint256,int64_t>> stall;
    std::optional<std::pair<uint256,int64_t>> escape_ready;
    std::map<PosCompetition, PosRevoteClock> clocks;
    using HoldKey = std::pair<std::pair<PosCompetition,CPubKey>,std::pair<PosCoordinate,uint256>>;
    std::map<HoldKey,int64_t> holds;
    std::map<uint256,PosAssembly> collections;
    bool synced{false};
    using Slot = std::pair<uint32_t, uint256>;
    std::map<Slot, std::pair<uint256, PosMemberBits>> signatures;
    std::map<uint256, PosRevotePolka> polkas;
    bool Admit(const PosLiveScope&, const PosRoundCertMsg&);

    bool CheckCitation(const PosLiveScope&, const PosCitation&, PosSignatureCheck = {}) const;
    bool Justified(const PosLiveScope&, uint32_t gen, uint32_t round, const uint256& root) const;
    PosConflictProof Void(const PosLiveScope&, const PosRoundCertMsg&) const;
    bool CompleteProof(const PosLiveScope&, const PosFinalSig&);
    void ReleaseHolds(const PosCompetition&, const uint256&);
    bool KeepSignature(const PosLiveScope&, const PosFinalSig&);
    bool KeepPolka(const PosLiveScope&, const PosRevotePolka&);
public:
    PosFinalityEngine(PosFinalityStores& data, const uint256& chain, PosHistory blocks,
                      const CChain& current, PosCommitteeLookup committees = PosRoundCommitteeOf,
                      PosHistory records = {}, PosPredicate stale = {})
        : stores(data), genesis(chain), history(std::move(blocks)), retained(records ? std::move(records) : history),
          replaced(std::move(stale)), lookup(std::move(committees)),
          active(current), journal(data.db) {}
    PosLiveScope Scope(const CBlockIndex& parent) const;
    /** The one journal of this database: every signing path shares it, so
     *  its index in memory is built once and kept. */
    PosFinalityJournal& Journal() { return journal; }
    /** How to tell whether a settled conflict explains final votes for the
     *  first block and then for the second. Without it, none does. */
    void SetExplains(std::function<std::optional<bool>(const CBlockIndex&, const CBlockIndex&)> fn) { explains = std::move(fn); }
    PosDecision Decision(const PosLiveScope&) const;
    PosEvidenceResult Evidence(const PosLiveScope&, const PosEvidenceRecord&, const PosFinalityJournal::Incomparable&,
                  const std::optional<PosHeaderPair>& = {}, const std::string& peer = {}, int64_t now = 0, bool verify_only = false, PosSignatureCheck = {});
    bool VerifyCitations(const PosLiveScope&, const PosConflictProof&, PosSignatureCheck = {}) const;
    bool Conflict(const PosLiveScope&, const PosConflictProof&);
    bool Certificate(const PosLiveScope&, const PosRoundCertMsg&);
    bool CheckFinal(const PosFinalSig&, const CPubKey* = nullptr, PosSignatureCheck = {}) const;
    bool Signature(const PosFinalSig&, bool prechecked = false);
    bool VerifyConflict(const PosLiveScope&, const PosConflictProof&) const;
    bool VerifyVote(const PosLiveScope&, const PosRevoteVote&, bool precommit, PosSignatureCheck = {}) const;
    bool VerifyLeader(const PosLiveScope&, const PosRoundCertMsg&, PosSignatureCheck = {}) const;
    bool VerifyCertificate(const PosLiveScope&, const PosRoundCertMsg&, PosSignatureCheck = {}) const;
    bool Polka(const PosLiveScope&, const PosRevotePolka&, PosSignatureCheck = {});
    void Recount(uint32_t height);
    void Prune(uint32_t final_height);
    void Resynced(int64_t now);
    bool MayVote(const PosLiveScope&, const CPubKey&, uint32_t gen, uint32_t round, int64_t now);
    bool Waited(const CBlockIndex&, const PosDecision&, const PosSigningView&);
    std::optional<PosBytes> FinalSign(const CBlockIndex&, uint16_t member, const PosSigningView&,
                                      const PosFinalityJournal::Sign&);
    std::map<CPubKey, size_t> EscapeRanks(const PosLiveScope&) const;
    std::optional<size_t> EscapeRank(const PosLiveScope&, const CPubKey&) const;
    void ResetEscapeReady() { escape_ready.reset(); }
    const CBlockIndex* EscapeParent(const CPubKey&, int64_t btc_height, int64_t mtp_gap, const PosSigningView&,
                                    std::optional<size_t> known_rank = std::nullopt);
    std::optional<PosRevotePolka> Prevotes(const PosLiveScope&, const std::vector<PosRevoteVote>&);
    bool CatchUp(const PosLiveScope&, int64_t now, const PosRevote&, const std::optional<PosRevoteNomination>&,
                 const std::vector<PosRevoteVote>&, bool precommits);
    bool Precommit(const PosLiveScope&, const PosRevoteVote&, int64_t now, bool own);
    std::optional<PosRoundCertMsg> Assemble(const PosRevote&, const CPubKey&, const PosBytes& witness,
        const PosSigningView&, const std::function<PosBytes(const uint256&)>&);
    std::optional<PosConflictProof> Preferred(const PosLiveScope&) const;
    std::optional<PosRevotePolka> Prior(const PosLiveScope&, const PosRevote&) const;
    bool Nomination(const PosLiveScope&, const PosRevoteNomination&, PosSignatureCheck = {}) const;
    std::optional<uint32_t> CurrentRound(const PosCompetition& key,uint32_t gen,int64_t now) const
    {
        auto it = clocks.find(key);
        if (it == clocks.end() || !it->second.running || it->second.generation+1 != gen) return {};
        return it->second.schedule.At(now).round;
    }
    PosRevoteClock& Clock(const PosLiveScope&, int64_t now, const PosRoundSchedule&);
    std::optional<PosBytes> Act(const PosLiveScope&, PosFinalityEntry, PosTransition,
        const std::optional<PosRevoteNomination>&, const PosSigningView&, const PosFinalityJournal::Sign&);
};

#endif // BITCOIN_POS_FINALITY_ENGINE_H
