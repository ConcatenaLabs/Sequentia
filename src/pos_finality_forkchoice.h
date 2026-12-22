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

using PosJudge = std::function<PosAnchorPath(const CBlockIndex&)>;
using PosDecide = std::function<PosDecision(const CBlockIndex&)>;
struct PosForkView {
private:
    const CBlockIndex* finality_tip{nullptr};
    bool finality_indexed{false};
    bool unknown_paths{false};
    std::vector<PosProofResult> finality_by_height;
    void IndexFinality(const CChain&);
public:
    // Work counters for deterministic scaling tests, reset by Evaluate.
    size_t finality_checks{0};
    bool incomplete{false};
    size_t rival_checks{0};
    std::vector<const CBlockIndex*> standing;
    std::set<const CBlockIndex*> disqualified, conflicting;
    const CBlockIndex* best{nullptr};
    std::string conflict_id, acknowledged;
    std::unordered_map<const CBlockIndex*,PosAnchorPath> paths;
    PosJudge judge;
    explicit PosForkView(PosJudge check) : judge(std::move(check)) {}
    PosAnchorPath Path(const CBlockIndex&);
    bool HasUnknownPaths() const { return unknown_paths; }
    bool ChainAnchorsStand(const CBlockIndex& b) { return Path(b).status == AnchorStanding::Standing; }
    void Evaluate(std::vector<const CBlockIndex*> proofs, const std::map<int,uint256>& checkpoints, const CChain* active = nullptr);
    PosProofResult Finality(const CBlockIndex&, const CChain&);
    bool IsBlockPosFinal(const CBlockIndex& b, const CChain& active) { return Finality(b,active).proof; }
    bool Acknowledged() const { return !conflict_id.empty() && acknowledged == conflict_id; }
    bool Acknowledge(PosFinalityStores&, const std::string&);
    bool Unresolved(const CBlockIndex&) const;
    CBlockIndex* Select(CBlockIndex* checkpoint, const std::vector<CBlockIndex*>&, const PosDecide&);
};
uint64_t PosCheckpointRevision();
void PosInvalidateFork(PosFinalityStores&) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
// Borrowed under cs_main until the next fork evaluation.
PosForkView& PosCurrentFork(ChainstateManager& manager, const std::vector<CBlockIndex*>& branches = {}, const CBlockIndex* query = nullptr, bool cached_only = false) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
using PosAnchorRef = std::pair<uint32_t,uint256>;
AnchorStanding PosCachedAnchor(ChainstateManager&,const PosAnchorRef&) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
PosFinalityJournal::AnchorVerdict PosCachedRelation(ChainstateManager&,const CBlockIndex&,const CBlockIndex&) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
void PosRefreshAnchors(ChainstateManager&);
void PosNoteActivation(PosFinalityStores&, const CChain&, int64_t btc, std::chrono::steady_clock::time_point now);
bool PosEscapeStall(PosFinalityStores&, const CChain&, const PosForkView&, int64_t btc, int64_t wall,
                    std::chrono::steady_clock::time_point now);
#endif // BITCOIN_POS_FINALITY_FORKCHOICE_H
