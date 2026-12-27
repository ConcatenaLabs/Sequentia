// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_POS_FINALITY_FORKCHOICE_H
#define BITCOIN_POS_FINALITY_FORKCHOICE_H

#include <anchor.h>
#include <pos_finality_engine.h>
#include <vector>

struct PosAnchorPath {
    AnchorStanding status{AnchorStanding::Unknown};
    int depth{-1};
};

struct PosProofResult {
    const CBlockIndex* proof{nullptr};
    PosAnchorPath path;
};

/** The first blocks of two rival branches after their last common one. */
struct PosBranches {
    uint256 winner, rival;
    bool operator<(const PosBranches& o) const { return std::tie(winner,rival) < std::tie(o.winner,o.rival); }
    SERIALIZE_METHODS(PosBranches, obj) { READWRITE(obj.winner, obj.rival); }
};

/** The preferred branch against one rival, both with standing proofs. */
struct PosContest {
    PosBranches branches;
    int height{0};           //!< of the first blocks after the divergence
    bool checkpoint{false};  //!< only the preferred branch matches a checkpoint
    //! Bitcoin heights: the last common block, the first block of the
    //! preferred branch and its highest final one with enough confirmations
    //! (-1: none), and the rival's highest final block.
    int64_t common{0}, winner_start{0}, winner_final{-1}, rival_final{0};
};

/** How long after it began to follow a branch a node still allows for members
 *  that have not heard of it and vote for the rival. */
static constexpr int64_t POS_SETTLE_GRACE_MS{60000};

using PosJudge = std::function<PosAnchorPath(const CBlockIndex&)>;
using PosDecide = std::function<PosDecision(const CBlockIndex&)>;
struct PosForkView {
private:
    // The tips the evaluation and the height index reflect.
    const CBlockIndex* evaluated_tip{nullptr};
    const CBlockIndex* finality_tip{nullptr};
    const CBlockIndex* highest_proof{nullptr};
    bool finality_indexed{false};
    bool unknown_paths{false};
    // Every supplied proof stands on the evaluated active chain.
    bool extendable{false};
    // No standing proof lies off the indexed chain.
    bool index_covers_standing{false};
    // finality_by_height[0] describes this height.
    int index_base_height{0};
    std::vector<PosProofResult> finality_by_height;
    void IndexFinality(const CChain&);
    void EnsureIndex(const CChain&);
    const CBlockIndex* Strongest(std::vector<const CBlockIndex*> tips, const std::map<int,uint256>& checkpoints);
    void Contests(const std::map<int,uint256>& checkpoints);
public:
    // Work counters for deterministic scaling tests, reset by Evaluate.
    size_t finality_checks{0};
    bool incomplete{false};
    size_t rival_checks{0};
    std::vector<const CBlockIndex*> standing;
    std::set<const CBlockIndex*> disqualified, conflicting;
    const CBlockIndex* best{nullptr};
    std::vector<PosContest> contests;
    // What this node observed, unlike everything above: since when it has
    // followed the preferred branch of each contest, and the conflicts it has
    // settled. Both carry the height of the divergence.
    struct Following {
        int height;
        int64_t since;   //!< Bitcoin height once members had time to follow too
        int64_t started; //!< monotonic milliseconds
        bool counting{true}; //!< Bitcoin blocks still raise since
    };
    std::map<PosBranches,Following> followed;
    std::map<PosBranches,int> settled;
    std::string conflict_id, acknowledged;
    std::unordered_map<const CBlockIndex*,PosAnchorPath> paths;
    PosJudge judge;
    explicit PosForkView(PosJudge check) : judge(std::move(check)) {}
    PosAnchorPath Path(const CBlockIndex&);
    bool HasUnknownPaths() const { return unknown_paths; }
    bool ChainAnchorsStand(const CBlockIndex& b) { return Path(b).status == AnchorStanding::Standing; }
    void Evaluate(std::vector<const CBlockIndex*> proofs, const std::map<int,uint256>& checkpoints, const CChain* active = nullptr);
    // Whether the last evaluation can be extended to the current active tip.
    bool CanExtend(const CChain& active) const;
    // Extend the last evaluation to the active tip and, when given, one more
    // eligible proof. The result equals a full evaluation of all proofs. On
    // false the view is unusable until Evaluate is called.
    bool Extend(const CChain& active, const CBlockIndex* proof);
    // Highest standing proof on the active chain, or null.
    const CBlockIndex* HighestProof(const CChain& active);
    PosProofResult Finality(const CBlockIndex&, const CChain&);
    bool IsBlockPosFinal(const CBlockIndex& b, const CChain& active) { return Finality(b,active).proof; }
    bool Acknowledged() const { return !conflict_id.empty() && acknowledged == conflict_id; }
    bool Acknowledge(PosFinalityStores&, const std::string&);
    // Update followed and settled for the active chain at this Bitcoin height
    // (negative: unknown). Returns the settlements added (true) or dropped.
    std::vector<std::pair<PosBranches,bool>> Settle(const CChain& active, int64_t bitcoin, int64_t now_ms);
    // Whether the conflict of this standing proof with the preferred branch is
    // settled against it.
    bool Settled(const CBlockIndex& proof) const;
    // Whether a settled conflict releases a final vote for held, so that its
    // signer can vote for candidate.
    bool Releases(const CBlockIndex& held, const CBlockIndex& candidate) const;
    // Whether the proofs known here can explain, by such a release, the final
    // votes of one signer for held and then for target.
    bool Explains(const CBlockIndex& held, const CBlockIndex& target) const;
    bool Unresolved(const CBlockIndex&) const;
    CBlockIndex* Select(CBlockIndex* checkpoint, const std::vector<CBlockIndex*>&, const PosDecide&);
};
uint64_t PosCheckpointRevision();
void PosInvalidateFork(PosFinalityStores&) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
// The validity or archive metadata of one block changed. Without a retained
// proof for it, the previous evaluation remains a valid base for extension.
void PosInvalidateForkBlock(PosFinalityStores&, const uint256& block) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
// Borrowed under cs_main until the next fork evaluation.
PosForkView& PosCurrentFork(ChainstateManager& manager, const std::vector<CBlockIndex*>& branches = {}, const CBlockIndex* query = nullptr, bool cached_only = false) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
using PosAnchorRef = std::pair<uint32_t,uint256>;
AnchorStanding PosCachedAnchor(ChainstateManager&,const PosAnchorRef&) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
PosFinalityJournal::AnchorVerdict PosCachedRelation(ChainstateManager&,const CBlockIndex&,const CBlockIndex&) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
/** Whether a conflict between final blocks, settled on this node, releases a
 *  final vote for held on a rival branch. */
bool PosConflictReleases(ChainstateManager&,const CBlockIndex& held,const CBlockIndex& candidate) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
/** PosForkView::Explains, or nothing while an anchor is undecided. */
std::optional<bool> PosConflictExplains(ChainstateManager&,const CBlockIndex& held,const CBlockIndex& target) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
void PosRefreshAnchors(ChainstateManager&);
/** Log why finality work is paused, once per reason at each active tip. */
void PosLogUnavailable(ChainstateManager&, const PosFinalityUnavailable&);
void PosNoteActivation(PosFinalityStores&, const CChain&, int64_t btc, std::chrono::steady_clock::time_point now);
bool PosEscapeStall(PosFinalityStores&, const CChain&, PosForkView&, int64_t btc, int64_t wall,
                    std::chrono::steady_clock::time_point now);
#endif // BITCOIN_POS_FINALITY_FORKCHOICE_H
