// Distributed under the MIT software license, see COPYING.
#include <pos_finality_forkchoice.h>

#include <crypto/sha256.h>
#include <node/blockstorage.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <validation.h>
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

bool Deep(const CBlockIndex& p, int h, const std::map<int,uint256>& checkpoints)
{
    if (p.nHeight-h >= 1440 || int64_t{p.m_anchor_height}-p.GetAncestor(h)->m_anchor_height >= 6) return true;
    for (auto it = checkpoints.lower_bound(h); it != checkpoints.end() && it->first <= p.nHeight; ++it) {
        if (p.GetAncestor(it->first)->GetBlockHash() == it->second) return true;
    }
    return false;
}
constexpr uint8_t ACK{'a'};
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

void PosForkView::Evaluate(std::vector<const CBlockIndex*> proofs, const std::map<int,uint256>& checkpoints, const CChain* active)
{
    paths.clear();
    unknown_paths = false;
    standing.clear();
    finality_indexed = false;
    finality_by_height.clear();
    finality_checks = 0;
    rival_checks = 0;
    conflicting.clear();
    disqualified.clear();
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
            if (!disqualified.count(p) && p->finality_epoch < q->finality_epoch && Deep(*p,div,checkpoints))
                disqualified.insert(q);
        }
        if (!on_chain.count(q)) off_chain.push_back(q);
        standing.push_back(q);
        if (!disqualified.count(q) && (!best || Stronger(q,best))) best = q;
    }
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
    // then lowest proof height. Disqualified standing proofs still count,
    // just as they did in the original Finality scan.
    finality_indexed = false;
    finality_by_height.assign(active.Height()+1,PosProofResult{});
    for (auto p : standing) {
        ++finality_checks;
        if (active.Contains(p)) finality_by_height[p->nHeight] = {p,Path(*p)};
    }
    PosProofResult selected;
    for (int h = active.Height(); h >= 0; --h) {
        const auto candidate = finality_by_height[h];
        if (candidate.proof && (!selected.proof || candidate.path.depth >= selected.path.depth))
            selected = candidate;
        finality_by_height[h] = selected;
    }
    finality_tip = active.Tip();
    finality_indexed = true;
}

PosProofResult PosForkView::Finality(const CBlockIndex& b, const CChain& active)
{
    PosProofResult result{nullptr,Path(b)};
    result.path.depth = -1;
    if (!PosFinalityActiveAt(b.nHeight) || !active.Contains(&b)) return result;
    // Standalone callers may Evaluate without an active chain, or switch
    // chains between queries. Cache against the tip, never the CChain address.
    if (!finality_indexed || finality_tip != active.Tip()) IndexFinality(active);
    const auto indexed = finality_by_height[b.nHeight];
    return indexed.proof ? indexed : result;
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
    for (auto p : standing) if (!disqualified.count(p) && Rivals(&b,p)) return true;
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
    std::optional<Key> evaluated;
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
        if (tip && tip == trimmed_tip && anchors.size() <= trimmed_anchors) return;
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
    if (stores.fork_cache) stores.fork_cache->evaluated.reset();
}

static PosForkCache& AnchorCache(PosFinalityStores& stores)
{
    if (!stores.fork_cache) stores.fork_cache = std::make_shared<PosForkCache>();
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
        cache.evaluated.reset();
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
    auto load_proofs = [&] {
        stores.final.ForEach([&](const auto& proof) {
            const auto* b = manager.m_blockman.LookupBlockIndex(proof.block);
            if (b && b->nHeight == int(proof.height) && b->finality_epoch == proof.epoch &&
                b->IsValid(BLOCK_VALID_TRANSACTIONS) && !IsEscapeBlock(b)) proofs.push_back(b);
        });
    };
    if (!reuse) {
        cache.evaluated.reset();
        load_proofs();
    }
    using Ref = PosForkCache::Ref;
    std::set<Ref,std::greater<Ref>> missing;
    std::unordered_set<const CBlockIndex*> seen;
    auto collect = [&](const CBlockIndex* b) {
        while (tip && b && PosFinalityActiveAt(b->nHeight) && seen.insert(b).second) {
            if (reuse && view.paths.count(b) && view.paths.at(b).status != AnchorStanding::Unknown) break;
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
        if (reuse) load_proofs();
    }
    if (!reuse || changed) {
        view.Evaluate(std::move(proofs),GetConfiguredPosCheckpoints(),&active);
        view.acknowledged.clear();
        if (!stores.db.Read(ACK,view.acknowledged) && stores.db.Exists(ACK)) throw dbwrapper_error("damaged conflict acknowledgement");
        if (active.Tip()) view.Path(*active.Tip());
        cache.evaluated = key;
    }
    // Keep cached-only evaluations until a refreshed verdict invalidates them.
    // A synchronous evaluation can retry missing dependencies immediately.
    view.incomplete = cached_only && (changed || !missing.empty() || view.HasUnknownPaths());
    if (changed || (!cached_only && resolved != missing.size())) cache.evaluated.reset();
    return view;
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

bool PosEscapeStall(PosFinalityStores& stores, const CChain& active, const PosForkView& view,
                    int64_t btc, int64_t wall, std::chrono::steady_clock::time_point now)
{
    const auto* tip = active.Tip();
    if (!tip || !PosFinalityActiveAt(tip->nHeight)) return false;
    PosNoteActivation(stores,active,btc,now);
    const CBlockIndex* proof = nullptr;
    for (auto p : view.standing) if (active.Contains(p) && (!proof || p->nHeight > proof->nHeight)) proof = p;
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
