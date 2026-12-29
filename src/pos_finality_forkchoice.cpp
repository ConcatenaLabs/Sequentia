// Distributed under the MIT software license, see COPYING.
#include <pos_finality_forkchoice.h>

#include <crypto/sha256.h>
#include <logging.h>
#include <node/blockstorage.h>
#include <pos_auto_checkpoint.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <validation.h>
#include <algorithm>
#include <unordered_set>

namespace {
bool Descends(const CBlockIndex* b, const CBlockIndex* a)
{
    return b->GetAncestor(a->nHeight) == a;
}

bool Rivals(const CBlockIndex* a, const CBlockIndex* b)
{
    return !Descends(a,b) && !Descends(b,a);
}

bool Stronger(const CBlockIndex* a, const CBlockIndex* b)
{
    if (a->finality_epoch != b->finality_epoch) return a->finality_epoch > b->finality_epoch;
    if (a->nHeight != b->nHeight) return a->nHeight > b->nHeight;
    if (a == b) return false;
    const int h = LastCommonAncestor(a,b)->nHeight+1;
    return a->GetAncestor(h)->GetBlockHash() < b->GetAncestor(h)->GetBlockHash();
}

bool Checkpointed(const CBlockIndex& p, int h, const std::map<int,uint256>& checkpoints)
{
    for (auto it = checkpoints.lower_bound(h); it != checkpoints.end() && it->first <= p.nHeight; ++it) {
        if (p.GetAncestor(it->first)->GetBlockHash() == it->second) return true;
    }
    return false;
}

// Bitcoin blocks between the first block of p's branch and p.
int64_t Progress(const CBlockIndex& p, int h)
{
    return int64_t{p.m_anchor_height}-p.GetAncestor(h)->m_anchor_height;
}

// Below pos_conflict_height: a proof this far past the divergence prevails over
// a rival proof of a higher epoch.
bool Deep(const CBlockIndex& p, int h, const std::map<int,uint256>& checkpoints)
{
    return p.nHeight-h >= 1440 || Progress(p,h) >= 6 || Checkpointed(p,h,checkpoints);
}
constexpr uint8_t ACK{'a'};
constexpr uint8_t SETTLED{'c'};
}

PosAnchorPath PosForkView::Path(const CBlockIndex& b)
{
    std::vector<const CBlockIndex*> pending;
    auto* p = &b;
    while (p && PosFinalityActiveAt(p->nHeight) && !paths.count(p)) {
        pending.push_back(p);
        p = p->pprev;
    }
    PosAnchorPath path{AnchorStanding::Standing,INT_MAX};
    if (p && paths.count(p)) path = paths.at(p);
    while (!pending.empty()) {
        auto item = pending.back();
        pending.pop_back();
        auto a = judge(*item);
        if (a.status == AnchorStanding::Stale || path.status == AnchorStanding::Standing) path.status = a.status;
        path.depth = path.status == AnchorStanding::Standing ? std::min(path.depth,a.depth) : -1;
        paths[item] = path;
        unknown_paths |= path.status == AnchorStanding::Unknown;
    }
    return path;
}

const CBlockIndex* PosForkView::Strongest(std::vector<const CBlockIndex*> tips, const std::map<int,uint256>& checkpoints)
{
    struct Branch {
        bool checkpoint{false};
        int64_t history{-1};
        uint32_t epoch{0};
        int height{0};
        std::vector<const CBlockIndex*> tips;
    };
    // From the lowest divergence up: choose one of the branches there by all
    // the proofs it holds, then look for the next divergence inside it. A
    // conflict inside a branch cannot make that branch lose to another one.
    while (tips.size() > 1) {
        const CBlockIndex* fork = tips.front();
        for (auto t : tips) fork = LastCommonAncestor(fork,t);
        const int h = fork->nHeight+1;
        std::map<const CBlockIndex*,Branch> branches;
        for (auto t : tips) branches[t->GetAncestor(h)].tips.push_back(t);
        for (auto p : standing) {
            if (p->nHeight < h || disqualified.count(p)) continue;
            const auto it = branches.find(p->GetAncestor(h));
            if (it == branches.end()) continue;
            auto& b = it->second;
            b.checkpoint |= Checkpointed(*p,h,checkpoints);
            b.epoch = std::max<uint32_t>(b.epoch,p->finality_epoch);
            b.height = std::max(b.height,p->nHeight);
            const auto progress = Progress(*p,h);
            if (progress > b.history && Path(*p).depth >= POS_FINAL_HISTORY_DEPTH) b.history = progress;
        }
        const auto preferred = [](const auto& x, const auto& y) {
            const auto& [rx,a] = x;
            const auto& [ry,b] = y;
            if (a.checkpoint != b.checkpoint) return a.checkpoint;
            const bool la = a.history >= POS_FINAL_HISTORY, lb = b.history >= POS_FINAL_HISTORY;
            if (la != lb) return la;
            if (la) {
                if (a.history != b.history) return a.history > b.history;
            } else {
                if (a.epoch != b.epoch) return a.epoch > b.epoch;
                if (a.height != b.height) return a.height > b.height;
            }
            return rx->GetBlockHash() < ry->GetBlockHash();
        };
        tips = std::min_element(branches.begin(),branches.end(),preferred)->second.tips;
    }
    return tips.empty() ? nullptr : tips.front();
}

void PosForkView::Contests(const std::map<int,uint256>& checkpoints)
{
    std::map<uint256,PosContest> found;
    for (auto p : standing) {
        if (!Rivals(best,p)) continue;
        const int h = LastCommonAncestor(best,p)->nHeight+1;
        if (!PosConflictRuleAt(h)) continue;
        const auto *a = best->GetAncestor(h), *b = p->GetAncestor(h);
        auto [it,inserted] = found.try_emplace(b->GetBlockHash());
        auto& c = it->second;
        if (inserted) {
            c.branches = {a->GetBlockHash(),b->GetBlockHash()};
            c.height = h;
            c.checkpoint = Checkpointed(*best,h,checkpoints);
            c.winner_start = a->m_anchor_height;
            c.common = a->pprev->m_anchor_height;
            for (auto q : standing) {
                if (q->nHeight >= h && q->GetAncestor(h) == a && Path(*q).depth >= POS_FINAL_HISTORY_DEPTH)
                    c.winner_final = std::max<int64_t>(c.winner_final,q->m_anchor_height);
            }
        }
        c.checkpoint &= !Checkpointed(*p,h,checkpoints);
        c.rival_final = std::max<int64_t>(c.rival_final,p->m_anchor_height);
        if (c.checkpoint || c.winner_final-c.winner_start >= POS_FINAL_HISTORY) disqualified.insert(p);
    }
    for (auto& [root,c] : found) contests.push_back(std::move(c));
}

std::vector<std::pair<PosBranches,bool>> PosForkView::Settle(const CChain& active, int64_t bitcoin, int64_t now_ms)
{
    std::vector<std::pair<PosBranches,bool>> changes;
    const auto follows = [&](const PosBranches& b, int h) { return active[h] && active[h]->GetBlockHash() == b.winner; };
    // Only a switch to another branch undoes a settlement. A chain that has
    // not reached the divergence yet, as during a reindex, says nothing.
    for (auto it = settled.begin(); it != settled.end();) {
        if (!active[it->second] || follows(it->first,it->second)) {
            ++it;
            continue;
        }
        changes.emplace_back(it->first,false);
        it = settled.erase(it);
    }
    for (auto it = followed.begin(); it != followed.end();) {
        const bool contested = unknown_paths || std::any_of(contests.begin(),contests.end(),[&](const auto& c) {
            return !(c.branches < it->first) && !(it->first < c.branches);
        });
        if (!contested || !follows(it->first,it->second.height)) {
            it = followed.erase(it);
            continue;
        }
        // The first call after the grace period still raises the height: no
        // call may have seen the Bitcoin blocks found during it. This holds
        // too while an undecided anchor hides the contest.
        auto& following = (it++)->second;
        if (following.counting && bitcoin >= 0) {
            following.since = std::max(following.since,bitcoin);
            following.counting = now_ms-following.started < POS_SETTLE_GRACE_MS;
        }
    }
    if (bitcoin < 0) return changes;
    for (const auto& c : contests) {
        if (!follows(c.branches,c.height) || settled.count(c.branches)) continue;
        const auto& following = followed.try_emplace(c.branches,Following{c.height,bitcoin,now_ms}).first->second;
        const auto elapsed = now_ms-following.started;
        if (unknown_paths || (!c.checkpoint && elapsed < int64_t{1000}*g_pos_settle_wait)) continue;
        // Honest members follow the preferred branch within the grace period
        // and stop voting for any other, so no proof still withheld is
        // anchored later. Counting from the last common block bounds a branch
        // this node has not seen at all.
        const auto hidden = std::max(following.since,c.rival_final)-c.common;
        const auto history = c.winner_final < 0 ? -1 : c.winner_final-c.winner_start;
        if (!c.checkpoint && (history < POS_FINAL_HISTORY || history <= hidden)) continue;
        settled.emplace(c.branches,c.height);
        changes.emplace_back(c.branches,true);
    }
    return changes;
}

bool PosForkView::Settled(const CBlockIndex& proof) const
{
    if (!best || !Rivals(best,&proof)) return false;
    const int h = LastCommonAncestor(best,&proof)->nHeight+1;
    return settled.count({best->GetAncestor(h)->GetBlockHash(),proof.GetAncestor(h)->GetBlockHash()});
}

bool PosForkView::Releases(const CBlockIndex& held, const CBlockIndex& candidate) const
{
    // Settled answers for held only when the conflict was settled at the
    // block where held leaves the preferred branch. A conflict inside that
    // branch may still be open, so the candidate must be on best's own line.
    return Settled(held) && !Rivals(best,&candidate) && PosSettlementReleases(held,candidate);
}

void PosForkView::Evaluate(std::vector<const CBlockIndex*> proofs, const std::map<int,uint256>& checkpoints, const CChain* active)
{
    paths.clear();
    unknown_paths = false;
    standing.clear();
    finality_indexed = false;
    finality_by_height.clear();
    highest_proof = nullptr;
    evaluated_tip = active ? active->Tip() : nullptr;
    extendable = false;
    finality_checks = 0;
    rival_checks = 0;
    conflicting.clear();
    disqualified.clear();
    contests.clear();
    conflict_id.clear();
    best = nullptr;
    // Epoch is monotone along the active chain. Merge its height order with
    // the sorted side proofs so only incomparable branches need pair checks.
    std::unordered_set<const CBlockIndex*> on_chain;
    std::vector<const CBlockIndex*> side, ordered;
    for (auto p : proofs) {
        if (active && active->Contains(p)) on_chain.insert(p);
        else side.push_back(p);
    }
    std::sort(side.begin(),side.end(),[](auto a,auto b){return Stronger(b,a);});
    auto it = side.begin();
    if (!on_chain.empty()) {
        for (int h = g_pos_finality_height; h <= active->Height(); ++h) {
            auto p = (*active)[h];
            if (!on_chain.count(p)) continue;
            while (it != side.end() && Stronger(p,*it)) ordered.push_back(*it++);
            ordered.push_back(p);
        }
    }
    ordered.insert(ordered.end(),it,side.end());
    std::vector<const CBlockIndex*> off_chain;
    std::set<std::pair<int,std::string>> roots;
    // The preferred proof by the rule below pos_conflict_height, and whether
    // two proofs diverge there.
    const CBlockIndex* earlier = nullptr;
    bool earlier_conflict = false;
    for (auto q : ordered) {
        if (!PosFinalityActiveAt(q->nHeight) || !ChainAnchorsStand(*q)) continue;
        for (auto p : on_chain.count(q) ? off_chain : standing) {
            ++rival_checks;
            if (!Rivals(p,q)) continue;
            const int div = LastCommonAncestor(p,q)->nHeight+1;
            for (auto branch : {p,q}) {
                conflicting.insert(branch);
                roots.emplace(div,HexStr(branch->GetAncestor(div)->GetBlockHash()));
            }
            if (PosConflictRuleAt(div)) continue;
            earlier_conflict = true;
            if (!disqualified.count(p) && p->finality_epoch < q->finality_epoch && Deep(*p,div,checkpoints))
                disqualified.insert(q);
        }
        if (!on_chain.count(q)) off_chain.push_back(q);
        standing.push_back(q);
        if (!disqualified.count(q) && (!earlier || Stronger(q,earlier))) earlier = q;
    }
    if (off_chain.empty()) {
        if (!standing.empty()) best = standing.back();
    } else {
        // The earlier rule chooses at every divergence below the height. The
        // proofs left diverge only at or above it.
        auto descending = standing;
        if (earlier_conflict) {
            descending.erase(std::remove_if(descending.begin(),descending.end(),[&](auto p) {
                return disqualified.count(p) || (Rivals(earlier,p) && !PosConflictRuleAt(LastCommonAncestor(earlier,p)->nHeight+1));
            }),descending.end());
        }
        // Only the last proof of each branch can win.
        std::sort(descending.begin(),descending.end(),[](auto a,auto b){return a->nHeight > b->nHeight;});
        std::vector<const CBlockIndex*> tips;
        for (auto p : descending) {
            if (std::none_of(tips.begin(),tips.end(),[&](auto t){return Descends(t,p);})) tips.push_back(p);
        }
        best = Strongest(tips,checkpoints);
        Contests(checkpoints);
    }
    extendable = active && side.empty() && standing.size() == proofs.size();
    if (active) IndexFinality(*active);
    if (roots.size() < 2) return;
    std::string preimage{"SEQ/CONFLICT_SET/1"};
    for (const auto& [height,hash] : roots) preimage += "|" + ToString(height) + ":" + hash;
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(reinterpret_cast<const unsigned char*>(preimage.data()),preimage.size()).Finalize(digest);
    conflict_id = HexStr(digest);
}

void PosForkView::IndexFinality(const CChain& active)
{
    // Build a suffix maximum using the exact reporting order: anchor depth,
    // then lowest proof height. Disqualified standing proofs count too.
    finality_indexed = false;
    highest_proof = nullptr;
    index_covers_standing = true;
    index_base_height = std::max(0,g_pos_finality_height);
    const int count = active.Height() < index_base_height ? 0 : active.Height()-index_base_height+1;
    finality_by_height.assign(count,PosProofResult{});
    for (auto p : standing) {
        ++finality_checks;
        if (!active.Contains(p)) {
            index_covers_standing = false;
            continue;
        }
        if (!highest_proof || p->nHeight > highest_proof->nHeight) highest_proof = p;
        if (p->nHeight >= index_base_height) finality_by_height[p->nHeight-index_base_height] = {p,Path(*p)};
    }
    PosProofResult selected;
    for (int i = count-1; i >= 0; --i) {
        const auto candidate = finality_by_height[i];
        if (candidate.proof && (!selected.proof || candidate.path.depth >= selected.path.depth))
            selected = candidate;
        finality_by_height[i] = selected;
    }
    finality_tip = active.Tip();
    finality_indexed = true;
}

void PosForkView::EnsureIndex(const CChain& active)
{
    // Standalone callers may Evaluate without an active chain, or switch
    // chains between queries. Cache against the tip, never the CChain address.
    const bool same_base = finality_indexed && index_base_height == std::max(0,g_pos_finality_height);
    if (same_base && finality_tip == active.Tip()) return;
    if (same_base && index_covers_standing && finality_tip && active.Contains(finality_tip)) {
        // Blocks above the indexed tip carry no standing proof.
        if (active.Height() >= index_base_height) finality_by_height.resize(active.Height()-index_base_height+1);
        finality_tip = active.Tip();
        return;
    }
    IndexFinality(active);
}

bool PosForkView::CanExtend(const CChain& active) const
{
    // The epoch is monotone along a chain, so equal epochs at both tips
    // exclude an escape block between them.
    return extendable && !unknown_paths && !incomplete && evaluated_tip && active.Contains(evaluated_tip) &&
        active.Tip()->finality_epoch == evaluated_tip->finality_epoch;
}

bool PosForkView::Extend(const CChain& active, const CBlockIndex* proof)
{
    if (!CanExtend(active)) return false;
    EnsureIndex(active);
    if (!index_covers_standing) return false;
    if (proof && highest_proof && proof->nHeight <= highest_proof->nHeight) {
        // Rewriting a proof that already stands changes nothing. Standing
        // proofs on a single chain are in height order.
        const auto it = std::lower_bound(standing.begin(),standing.end(),proof->nHeight,
            [](const CBlockIndex* p,int height){return p->nHeight < height;});
        if (it == standing.end() || *it != proof) return false;
        proof = nullptr;
    }
    if (proof) {
        if (!PosFinalityActiveAt(proof->nHeight) || !active.Contains(proof) ||
            (highest_proof && proof->finality_epoch != highest_proof->finality_epoch)) return false;
        const auto path = Path(*proof);
        if (path.status != AnchorStanding::Standing) return false;
        // Path depth never increases with height and ties select the lowest
        // proof, so entries up to the previous highest proof cannot change.
        const int from = highest_proof ? highest_proof->nHeight+1 : index_base_height;
        for (int h = from; h <= proof->nHeight; ++h) finality_by_height[h-index_base_height] = {proof,path};
        standing.push_back(proof);
        best = highest_proof = proof;
    }
    evaluated_tip = active.Tip();
    return true;
}

const CBlockIndex* PosForkView::HighestProof(const CChain& active)
{
    EnsureIndex(active);
    return highest_proof;
}

PosProofResult PosForkView::Finality(const CBlockIndex& b, const CChain& active)
{
    PosProofResult result{nullptr,Path(b)};
    result.path.depth = -1;
    if (!PosFinalityActiveAt(b.nHeight) || !active.Contains(&b)) return result;
    EnsureIndex(active);
    if (b.nHeight < index_base_height) return result;
    const size_t i = b.nHeight-index_base_height;
    if (i >= finality_by_height.size() || !finality_by_height[i].proof) return result;
    return finality_by_height[i];
}

bool PosForkView::Acknowledge(PosFinalityStores& stores, const std::string& id)
{
    if (id.empty() || id != conflict_id || !stores.db.Write(ACK,id,true)) return false;
    ++stores.ack_revision;
    acknowledged = id;
    return true;
}

bool PosForkView::Unresolved(const CBlockIndex& b) const
{
    if (conflict_id.empty() || Acknowledged()) return false;
    for (auto p : standing) {
        if (!Rivals(&b,p)) continue;
        const bool rule = PosConflictRuleAt(LastCommonAncestor(&b,p)->nHeight+1);
        if (rule ? !Settled(*p) : !disqualified.count(p)) return true;
    }
    return false;
}

CBlockIndex* PosForkView::Select(CBlockIndex* checkpoint, const std::vector<CBlockIndex*>& candidates,
                                 const PosDecide& decide)
{
    // Exclude losing and unresolved suffixes before evaluating escape ties.
    // Every winning certified child selects its whole equal-depth escape prefix.
    auto floor = best ? best : checkpoint;
    std::set<const CBlockIndex*> selected;
    std::vector<CBlockIndex*> eligible;
    CBlockIndex* tip = const_cast<CBlockIndex*>(floor);
    std::unordered_map<const CBlockIndex*,bool> allowed{{floor,true}};
    for (auto b : candidates) {
        if (!Descends(b,floor) || !ChainAnchorsStand(*b)) continue;
        std::vector<CBlockIndex*> suffix;
        auto p = b;
        for (; !allowed.count(p); p = p->pprev) suffix.push_back(p);
        bool valid = allowed.at(p);
        for (auto it = suffix.rbegin(); it != suffix.rend(); ++it) {
            auto child = *it;
            if (valid && !IsEscapeBlock(child)) {
                const auto d = decide(*child->pprev);
                valid = !d.Unresolved() && d.Certified(child->GetBlockHash()) && d.Winner() == child->GetBlockHash();
                if (valid) {
                    for (auto e = child->pprev; e != floor && IsEscapeBlock(e); e = e->pprev) selected.insert(e);
                }
            }
            allowed.emplace(child,valid);
        }
        if (valid) eligible.push_back(b);
    }
    for (auto b : eligible) {
        if (!tip || b->finality_epoch > tip->finality_epoch) {
            tip = b;
            continue;
        }
        if (b->finality_epoch < tip->finality_epoch) continue;
        if (Rivals(b,tip)) {
            const int div = LastCommonAncestor(b,tip)->nHeight+1;
            auto x = b->GetAncestor(div), y = tip->GetAncestor(div);
            if (IsEscapeBlock(x) && IsEscapeBlock(y)) {
                if (selected.count(x) != selected.count(y)) {
                    if (selected.count(x)) tip = b;
                    continue;
                }
                if (!selected.count(x) && b->nHeight == tip->nHeight) {
                    if (x->GetBlockHash() < y->GetBlockHash()) tip = b;
                    continue;
                }
            }
        }
        if (Stronger(b,tip)) tip = b;
    }
    return tip;
}

struct PosForkCache {
    using Ref = std::pair<uint32_t,uint256>;
    using Key = std::tuple<uint256,uint64_t,uint64_t,uint64_t,int>;
    // The key the view answers for, and the key an extension can start from.
    // The second survives changes that cannot alter the evaluated proofs.
    std::optional<Key> evaluated, extension_base;
    void Invalidate()
    {
        evaluated.reset();
        extension_base.reset();
    }
    std::optional<std::pair<int,uint256>> bitcoin, previous;
    uint64_t generation{0};
    std::map<Ref,PosAnchorPath> anchors;
    const CBlockIndex* trimmed_tip{nullptr};
    size_t trimmed_anchors{0};
    void Trim(const CChain& active)
    {
        constexpr size_t limit = 4096;
        if (anchors.size() <= limit) return;
        const CBlockIndex* tip = active.Tip();
        // Extending the trimmed chain only adds entries to keep.
        if (tip && trimmed_tip && anchors.size() <= trimmed_anchors && active.Contains(trimmed_tip)) return;
        // A standing path needs every activated ancestor. Only cached
        // entries outside that path consume the side branch allowance.
        std::set<Ref> keep;
        size_t kept_in_cache = 0;
        for (auto* b = tip; b && PosFinalityActiveAt(b->nHeight); b = b->pprev) {
            auto [it, inserted] = keep.emplace(b->m_anchor_height,b->m_anchor_hash);
            if (inserted) kept_in_cache += anchors.count(*it);
        }
        for (auto it = anchors.begin(); anchors.size() - kept_in_cache > limit;) {
            if (keep.count(it->first)) ++it;
            else it = anchors.erase(it);
        }
        trimmed_tip = tip;
        trimmed_anchors = kept_in_cache + limit;
    }
    std::set<Ref> pending;
    using Relation = std::pair<Ref,Ref>;
    std::set<Relation> requests;
    std::map<Relation,PosAnchorRelation> relations;
    PosForkView view{[this](const CBlockIndex& b) {
        auto it = anchors.find({b.m_anchor_height,b.m_anchor_hash});
        return !bitcoin || it == anchors.end() ? PosAnchorPath{} : it->second;
    }};
};

void PosInvalidateFork(PosFinalityStores& stores)
{
    // Local validity changes do not invalidate Bitcoin verdicts.
    if (stores.fork_cache) stores.fork_cache->Invalidate();
}

void PosInvalidateForkBlock(PosFinalityStores& stores, const uint256& block)
{
    if (stores.final.MayContain(block)) PosInvalidateFork(stores);
    else if (stores.fork_cache) stores.fork_cache->evaluated.reset();
}

static PosForkCache& AnchorCache(PosFinalityStores& stores)
{
    if (!stores.fork_cache) {
        auto fresh = std::make_shared<PosForkCache>();
        std::unique_ptr<CDBIterator> it(stores.db.NewIterator());
        for (it->Seek(SETTLED); it->Valid(); it->Next()) {
            std::pair<uint8_t,PosBranches> key;
            int height;
            if (!it->GetKey(key) || key.first != SETTLED) break;
            if (!it->GetValue(height)) throw dbwrapper_error("damaged conflict settlement");
            fresh->view.settled.emplace(key.second,height);
        }
        stores.fork_cache = std::move(fresh);
    }
    auto& cache = *stores.fork_cache;
    uint64_t generation;
    auto tip = MainchainValidatedTip(&generation);
    if (!g_con_bitcoin_anchor || !g_validate_anchor) tip.reset();
    if (cache.bitcoin != tip || cache.generation != generation) {
        // The watcher advances this generation only when continuity is lost.
        // With no validated tip, keep the cache dormant until observation
        // completes; no verdict can be used during that interval.
        if (cache.generation != generation || (tip && cache.previous &&
            (tip->first < cache.previous->first ||
             (tip->first == cache.previous->first && tip != cache.previous)))) {
            cache.anchors.clear();
            cache.trimmed_tip = nullptr;
            cache.trimmed_anchors = 0;
            cache.pending.clear();
            cache.requests.clear();
            cache.relations.clear();
            cache.previous.reset();
        }
        if (tip) {
            if (cache.previous) {
                const int64_t advance = int64_t{tip->first}-cache.previous->first;
                for (auto& [ref,path] : cache.anchors) {
                    if (path.status == AnchorStanding::Standing)
                        path.depth = std::min<int64_t>(INT_MAX,int64_t{path.depth}+advance);
                }
            }
            cache.previous = tip;
        }
        cache.Invalidate();
        cache.bitcoin = tip;
        cache.generation = generation;
    }
    return cache;
}

AnchorStanding PosCachedAnchor(ChainstateManager& manager,const PosAnchorRef& ref)
{
    auto& cache = AnchorCache(manager.FinalityStores());
    if (!cache.bitcoin) return AnchorStanding::Unknown;
    if (int64_t{ref.first} == cache.bitcoin->first && ref.second == cache.bitcoin->second)
        return AnchorStanding::Standing;
    auto it = cache.anchors.find(ref);
    if (it != cache.anchors.end()) return it->second.status;
    if (cache.pending.size() < 4096) cache.pending.insert(ref);
    return AnchorStanding::Unknown;
}

PosFinalityJournal::AnchorVerdict PosCachedRelation(ChainstateManager& manager,const CBlockIndex& a,const CBlockIndex& b)
{
    using Standing = PosFinalityJournal::Standing;
    PosAnchorRef x{a.m_anchor_height,a.m_anchor_hash}, y{b.m_anchor_height,b.m_anchor_hash};
    auto left = PosCachedAnchor(manager,x), right = PosCachedAnchor(manager,y);
    if (left == AnchorStanding::Unknown || right == AnchorStanding::Unknown)
        return {Standing::UNDECIDED,PosAnchorRelation::UNKNOWN};
    const auto status = left == AnchorStanding::Standing ? Standing::STANDING : Standing::REPLACED;
    if (left == AnchorStanding::Standing && right == AnchorStanding::Standing)
        return {status,PosAnchorRelation::COMPARABLE};
    if (x.first == y.first) return {status,x == y ? PosAnchorRelation::COMPARABLE : PosAnchorRelation::INCOMPARABLE};
    if (x < y) std::swap(x,y);
    auto& cache = AnchorCache(manager.FinalityStores());
    auto it = cache.relations.find({x,y});
    if (it != cache.relations.end()) return {status,it->second};
    if (cache.requests.size() < 512) cache.requests.emplace(x,y);
    return {status,PosAnchorRelation::UNKNOWN};
}

bool PosConflictReleases(ChainstateManager& manager,const CBlockIndex& held,const CBlockIndex& candidate)
{
    auto& view = PosCurrentFork(manager,{},nullptr,true);
    return !view.incomplete && !view.HasUnknownPaths() && view.Releases(held,candidate);
}

void PosRefreshAnchors(ChainstateManager& manager)
{
    std::vector<PosAnchorRef> refs;
    std::optional<PosForkCache::Relation> relation;
    uint64_t generation;
    std::optional<std::pair<int,uint256>> tip;
    {
        LOCK(cs_main);
        if (!manager.m_pos_stores || !PosFinalityActiveAt(manager.ActiveHeight()+1)) return;
        auto& cache = AnchorCache(*manager.m_pos_stores);
        tip = cache.bitcoin;
        generation = cache.generation;
        if (!tip) return;
        while (!cache.pending.empty() && refs.size() < 144) refs.push_back(cache.pending.extract(cache.pending.begin()).value());
        if (!cache.requests.empty()) relation = cache.requests.extract(cache.requests.begin()).value();
    }
    if (refs.empty() && !relation) return;
    std::vector<AnchorStanding> answers;
    if (!refs.empty()) answers = CheckMainchainAnchorsStandingFresh(refs,1000);
    auto result = PosAnchorRelation::UNKNOWN;
    if (relation) {
        const auto& [x,y] = *relation;
        result = PosSigningAnchorRelate()(x.first,x.second,y.first,y.second);
    }
    LOCK(cs_main);
    if (!manager.m_pos_stores) return;
    auto& cache = AnchorCache(*manager.m_pos_stores);
    if (tip != cache.bitcoin || generation != cache.generation) return;
    if (relation && result != PosAnchorRelation::UNKNOWN) {
        if (cache.relations.size() >= 4096) cache.relations.erase(cache.relations.begin());
        cache.relations[*relation] = result;
    }
    for (size_t i = 0; i < refs.size(); ++i) {
        const auto depth = int64_t{tip->first}+1-refs[i].first;
        if (refs[i].second.IsNull() || depth <= 0) continue;
        if (i >= answers.size() || answers[i] == AnchorStanding::Unknown) {
            if (cache.pending.size() < 4096) cache.pending.insert(refs[i]);
            continue;
        }
        if (cache.anchors.emplace(refs[i],PosAnchorPath{answers[i],int(std::min<int64_t>(INT_MAX,depth))}).second)
            cache.evaluated.reset();
    }
    cache.Trim(manager.ActiveChain());
}

PosForkView& PosCurrentFork(ChainstateManager& manager, const std::vector<CBlockIndex*>& branches, const CBlockIndex* query,bool cached_only)
{
    AssertLockHeld(cs_main);
    auto& stores = manager.FinalityStores();
    auto& active = manager.ActiveChain();
    auto& cache = AnchorCache(stores);
    auto tip = cache.bitcoin;
    const auto generation = cache.generation;
    const PosForkCache::Key key{active.Tip() ? active.Tip()->GetBlockHash() : uint256{},
                                stores.final.revision,stores.ack_revision,PosCheckpointRevision(),g_pos_finality_height};
    auto& view = cache.view;
    const bool reuse = cache.evaluated == key && (cached_only || !view.incomplete);
    std::vector<const CBlockIndex*> proofs;
    auto eligible = [&](const PosFinalProofEntry& proof) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        const CBlockIndex* b = manager.m_blockman.LookupBlockIndex(proof.block);
        const bool usable = b && b->nHeight == int(proof.height) && b->finality_epoch == proof.epoch &&
            b->IsValid(BLOCK_VALID_TRANSACTIONS) && !IsEscapeBlock(b);
        return usable ? b : nullptr;
    };
    // An excluded row can become eligible later without a store change.
    bool all_eligible = true;
    auto load_proofs = [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        cache.extension_base.reset();
        stores.final.ForEach([&](const PosFinalProofEntry& proof) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
            const auto* b = eligible(proof);
            if (!b) all_eligible = false;
            // A change of the checkpoint invalidates the evaluation.
            else if (!PosAutoCheckpointRefuses(manager,*b)) proofs.push_back(b);
        });
    };
    // Extend the previous evaluation when only the tip advanced and at most
    // one proof was written. Everything else is evaluated in full.
    const CBlockIndex* appended = nullptr;
    auto can_extend = [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        if (!cache.extension_base || !view.CanExtend(active)) return false;
        const auto& [base_tip,base_revision,base_ack,base_checkpoints,base_activation] = *cache.extension_base;
        if (base_ack != std::get<2>(key) || base_checkpoints != std::get<3>(key) ||
            base_activation != std::get<4>(key)) return false;
        if (base_revision == stores.final.revision) return true;
        const auto& last = stores.final.LastPut();
        if (!last || last->first != stores.final.revision || base_revision+1 != last->first) return false;
        appended = eligible(last->second);
        return appended != nullptr && !PosAutoCheckpointRefuses(manager,*appended);
    };
    const bool extend = !reuse && can_extend();
    if (!reuse) {
        cache.evaluated.reset();
        if (!extend) load_proofs();
    }
    using Ref = PosForkCache::Ref;
    std::set<Ref,std::greater<Ref>> missing;
    std::unordered_set<const CBlockIndex*> seen;
    auto collect = [&](const CBlockIndex* b) {
        while (tip && b && PosFinalityActiveAt(b->nHeight) && seen.insert(b).second) {
            if ((reuse || extend) && view.paths.count(b) && view.paths.at(b).status != AnchorStanding::Unknown) break;
            const Ref ref{b->m_anchor_height,b->m_anchor_hash};
            if (!cache.anchors.count(ref)) missing.insert(ref);
            b = b->pprev;
        }
    };
    collect(active.Tip());
    collect(query);
    for (auto p : proofs) collect(p);
    for (auto p : branches) collect(p);
    const auto deadline = std::chrono::steady_clock::now()+std::chrono::seconds{2};
    auto it = missing.begin();
    size_t resolved = 0;
    if (cached_only) for (const auto& ref : missing) {
        if (cache.pending.size() >= 4096) break;
        cache.pending.insert(ref);
    }
    while (!cached_only && it != missing.end()) {
        std::vector<Ref> refs;
        while (it != missing.end() && refs.size() < 144) refs.push_back(*it++);
        const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline-std::chrono::steady_clock::now()).count();
        if (left <= 0) break;
        const auto answers = CheckMainchainAnchorsStandingFresh(refs,left);
        if (answers.size() != refs.size()) break;
        for (size_t i = 0; i < refs.size(); ++i) {
            const int64_t depth = int64_t{tip->first}+1-refs[i].first;
            if (answers[i] == AnchorStanding::Unknown || refs[i].second.IsNull() || depth <= 0) continue;
            cache.anchors.emplace(refs[i],PosAnchorPath{answers[i],int(std::min<int64_t>(INT_MAX,depth))});
            ++resolved;
        }
    }
    cache.Trim(manager.ActiveChain());
    uint64_t current;
    const bool changed = tip && (MainchainValidatedTip(&current) != tip || current != generation);
    if (changed) {
        // Reconcile the observation through the same continuity guard before
        // publishing paths. A clean extension preserves completed verdicts.
        AnchorCache(stores);
        if (reuse || extend) load_proofs();
    }
    if (extend && !changed) {
        cache.extension_base.reset();
        // Without a base the repeated call evaluates in full.
        if (!view.Extend(active,appended)) return PosCurrentFork(manager,branches,query,cached_only);
        view.Path(*active.Tip());
        cache.evaluated = cache.extension_base = key;
    } else if (!reuse || changed) {
        view.Evaluate(std::move(proofs),GetConfiguredPosCheckpoints(),&active);
        view.acknowledged.clear();
        if (!stores.db.Read(ACK,view.acknowledged) && stores.db.Exists(ACK)) throw dbwrapper_error("damaged conflict acknowledgement");
        if (active.Tip()) view.Path(*active.Tip());
        cache.evaluated = key;
        if (all_eligible) cache.extension_base = key;
    }
    // Keep cached-only evaluations until a refreshed verdict invalidates them.
    // A synchronous evaluation can retry missing dependencies immediately.
    view.incomplete = cached_only && (changed || !missing.empty() || view.HasUnknownPaths());
    if (!changed && !view.incomplete && active.Tip()) {
        const auto stored = view.settled;
        const auto changes = view.Settle(active,tip ? tip->first : -1,PosSigningSteadyMs());
        if (!changes.empty()) {
            CDBBatch batch(stores.db);
            for (const auto& [branches,added] : changes) {
                const auto row = std::make_pair(SETTLED,branches);
                if (added) batch.Write(row,view.settled.at(branches));
                else batch.Erase(row);
            }
            try {
                stores.db.WriteBatch(batch,true);
            } catch (const dbwrapper_error&) {
                // As on disk, and evaluated anew, so that it is tried again.
                view.settled = stored;
                cache.Invalidate();
                throw;
            }
        }
        for (const auto& [branches,added] : changes) {
            LogPrintf("PoS: conflict between final branches %s: %s preferred over %s\n",added ? "settled" : "reopened",
                branches.winner.ToString(),branches.rival.ToString());
        }
    }
    if (changed) cache.Invalidate();
    else if (!cached_only && resolved != missing.size()) cache.evaluated.reset();
    return view;
}

void PosLogUnavailable(ChainstateManager& manager, const PosFinalityUnavailable& error)
{
    LOCK(cs_main);
    const auto* tip = manager.ActiveChain().Tip();
    const uint256 hash = tip ? tip->GetBlockHash() : uint256{};
    if (manager.m_pos_stores) {
        auto& [logged,reasons] = manager.m_pos_stores->unavailable;
        if (logged != hash) {
            logged = hash;
            reasons.clear();
        }
        if (!reasons.insert(error.what()).second) return;
    }
    LogPrintf("PoS: finality work paused at tip %s: %s\n",hash.ToString(),error.what());
}

void PosNoteActivation(PosFinalityStores& stores, const CChain& active, int64_t btc,
                       std::chrono::steady_clock::time_point now)
{
    if (!active.Tip() || !PosFinalityActiveAt(active.Height())) return;
    if (!stores.activation_seen) {
        stores.activation_seen = true;
        stores.started = now;
        stores.startup_btc = btc;
    }
    if (stores.startup_btc < 0) stores.startup_btc = btc;
}

bool PosEscapeStall(PosFinalityStores& stores, const CChain& active, PosForkView& view,
                    int64_t btc, int64_t wall, std::chrono::steady_clock::time_point now)
{
    const auto* tip = active.Tip();
    if (!tip || !PosFinalityActiveAt(tip->nHeight)) return false;
    PosNoteActivation(stores,active,btc,now);
    const CBlockIndex* proof = view.HighestProof(active);
    if (IsEscapeBlock(tip) && !proof) return true;
    auto start = stores.started;
    auto anchor = stores.startup_btc;
    if (proof) {
        const auto hash = proof->GetBlockHash();
        if (!stores.observed.count(hash)) {
            int64_t timestamp;
            if (!stores.db.Read(std::make_pair(uint8_t{'t'},hash),timestamp)) timestamp = proof->GetBlockTime();
            const auto age = timestamp > wall ? 0 : std::min<int64_t>(600,wall-std::max<int64_t>(0,timestamp));
            stores.observed.clear();
            stores.observed.emplace(hash,now-std::chrono::seconds{age});
        }
        start = stores.observed.at(hash);
        anchor = proof->m_anchor_height;
    }
    return IsEscapeBlock(tip) || (anchor >= 0 && btc-anchor >= 6) || now-start >= std::chrono::seconds{600};
}
