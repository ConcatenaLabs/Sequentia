// Distributed under the MIT software license, see COPYING.
#include <pos_finality_forkchoice.h>

#include <crypto/sha256.h>
#include <node/blockstorage.h>
#include <util/strencodings.h>
#include <validation.h>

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
    }
    return path;
}

void PosForkView::Evaluate(std::vector<const CBlockIndex*> proofs, const std::map<int,uint256>& checkpoints)
{
    paths.clear();
    standing.clear();
    conflicting.clear();
    disqualified.clear();
    conflict_id.clear();
    best = nullptr;
    std::sort(proofs.begin(),proofs.end(),[](auto a,auto b){return Stronger(b,a);});
    std::set<std::pair<int,std::string>> roots;
    for (auto q : proofs) {
        if (!PosFinalityActiveAt(q->nHeight) || !ChainAnchorsStand(*q)) continue;
        for (auto p : standing) {
            if (!Rivals(p,q)) continue;
            const int div = LastCommonAncestor(p,q)->nHeight+1;
            for (auto branch : {p,q}) {
                conflicting.insert(branch);
                roots.emplace(div,HexStr(branch->GetAncestor(div)->GetBlockHash()));
            }
            if (!disqualified.count(p) && p->finality_epoch < q->finality_epoch && Deep(*p,div,checkpoints))
                disqualified.insert(q);
        }
        standing.push_back(q);
        if (!disqualified.count(q) && (!best || Stronger(q,best))) best = q;
    }
    if (roots.size() < 2) return;
    std::string preimage{"SEQ/CONFLICT_SET/1"};
    for (const auto& [height,hash] : roots) preimage += "|" + std::to_string(height) + ":" + hash;
    unsigned char digest[CSHA256::OUTPUT_SIZE];
    CSHA256().Write(reinterpret_cast<const unsigned char*>(preimage.data()),preimage.size()).Finalize(digest);
    conflict_id = HexStr(digest);
}

PosProofResult PosForkView::Finality(const CBlockIndex& b, const CChain& active)
{
    PosProofResult result{nullptr,Path(b)};
    result.path.depth = -1;
    if (!PosFinalityActiveAt(b.nHeight) || !active.Contains(&b)) return result;
    for (auto d : standing) {
        if (d->nHeight < b.nHeight || !active.Contains(d)) continue;
        const auto path = Path(*d);
        if (!result.proof || path.depth > result.path.depth ||
            (path.depth == result.path.depth && (d->nHeight < result.proof->nHeight ||
             (d->nHeight == result.proof->nHeight && d->GetBlockHash() < result.proof->GetBlockHash()))))
            result = {d,path};
    }
    return result;
}

bool PosForkView::Acknowledge(PosFinalityStores& stores, const std::string& id)
{
    if (id.empty() || id != conflict_id || !stores.db.Write(ACK,id,true)) return false;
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
    CBlockIndex* tip = nullptr;
    if (!best) tip = checkpoint;
    for (auto b : candidates) {
        if (!Descends(b,floor) || !ChainAnchorsStand(*b)) continue;
        bool valid = true;
        for (auto p = b; p != floor; p = p->pprev) {
            if (IsEscapeBlock(p)) continue;
            const auto d = decide(*p->pprev);
            if (d.Unresolved() || !d.Certified(p->GetBlockHash()) || d.Winner() != p->GetBlockHash()) {
                valid = false;
                break;
            }
        }
        if (!valid) continue;
        eligible.push_back(b);
        for (auto p = b; p != floor; p = p->pprev) {
            if (!IsEscapeBlock(p)) {
                for (auto e = p->pprev; e != floor && IsEscapeBlock(e); e = e->pprev) selected.insert(e);
            }
        }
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
                if (selected.count(x) != selected.count(y) ? selected.count(x) : x->GetBlockHash() < y->GetBlockHash()) tip = b;
                continue;
            }
        }
        if (Stronger(b,tip)) tip = b;
    }
    return tip;
}

PosForkView PosCurrentFork(ChainstateManager& manager, const std::vector<CBlockIndex*>& branches, const CBlockIndex* query)
{
    AssertLockHeld(cs_main);
    auto& stores = manager.FinalityStores();
    const auto tip = MainchainValidatedTip();
    std::vector<const CBlockIndex*> proofs;
    stores.final.ForEach([&](const auto& proof) {
        const auto* b = manager.m_blockman.LookupBlockIndex(proof.block);
        if (b && b->nHeight == int(proof.height) && b->finality_epoch == proof.epoch &&
            b->IsValid(BLOCK_VALID_TRANSACTIONS) && !IsEscapeBlock(b)) proofs.push_back(b);
    });
    // Freeze a single verdict per distinct anchor. A changing or unavailable
    // daemon leaves the snapshot undecided, including cached ancestors.
    using Ref = std::pair<uint32_t,uint256>;
    std::map<Ref,PosAnchorPath> cache;
    std::set<const CBlockIndex*> seen;
    auto collect = [&](const CBlockIndex* b) {
        for (; b && PosFinalityActiveAt(b->nHeight) && seen.insert(b).second; b = b->pprev)
            cache.try_emplace({b->m_anchor_height,b->m_anchor_hash});
    };
    collect(manager.ActiveChain().Tip());
    collect(query);
    for (auto p : proofs) collect(p);
    for (auto p : branches) collect(p);
    if (tip && g_con_bitcoin_anchor && g_validate_anchor) {
        auto it = cache.begin();
        const auto deadline = std::chrono::steady_clock::now()+std::chrono::seconds{2};
        while (it != cache.end()) {
            std::vector<Ref> refs;
            while (it != cache.end() && refs.size() < 144) refs.push_back((it++)->first);
            const auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline-std::chrono::steady_clock::now()).count();
            if (left <= 0) break;
            const auto answers = CheckMainchainAnchorsStandingFresh(refs,left);
            if (answers.size() != refs.size()) break;
            for (size_t i = 0; i < refs.size(); ++i) {
                const int64_t depth = int64_t{tip->first}+1-refs[i].first;
                if (refs[i].second.IsNull() || (answers[i] == AnchorStanding::Standing && depth <= 0)) continue;
                cache[refs[i]] = {answers[i],int(depth)};
            }
        }
        if (tip != MainchainValidatedTip()) cache.clear();
    }
    PosForkView view([cache = std::move(cache)](const CBlockIndex& b) {
        auto it = cache.find({b.m_anchor_height,b.m_anchor_hash});
        return it == cache.end() ? PosAnchorPath{} : it->second;
    });
    view.Evaluate(std::move(proofs),GetConfiguredPosCheckpoints());
    if (!stores.db.Read(ACK,view.acknowledged) && stores.db.Exists(ACK)) throw dbwrapper_error("damaged conflict acknowledgement");
    return view;
}

bool PosEscapeStall(PosFinalityStores& stores, const CChain& active, const PosForkView& view,
                    int64_t btc, int64_t wall, std::chrono::steady_clock::time_point now)
{
    const auto* tip = active.Tip();
    if (!tip || !PosFinalityActiveAt(tip->nHeight)) return false;
    const CBlockIndex* proof = nullptr;
    for (auto p : view.standing) if (active.Contains(p) && (!proof || p->nHeight > proof->nHeight)) proof = p;
    if (IsEscapeBlock(tip) && !proof) return true;
    if (stores.startup_btc < 0) stores.startup_btc = btc;
    auto start = stores.started;
    auto anchor = stores.startup_btc;
    if (proof) {
        const auto hash = proof->GetBlockHash();
        if (!stores.observed.count(hash)) {
            int64_t timestamp;
            if (!stores.db.Read(std::make_pair(uint8_t{'t'},hash),timestamp)) timestamp = proof->GetBlockTime();
            const auto age = timestamp > wall ? 600 : std::min<int64_t>(600,wall-std::max<int64_t>(0,timestamp));
            stores.observed.clear();
            stores.observed.emplace(hash,now-std::chrono::seconds{age});
        }
        start = stores.observed.at(hash);
        anchor = proof->m_anchor_height;
    }
    return IsEscapeBlock(tip) || (anchor >= 0 && btc-anchor >= 6) || now-start >= std::chrono::seconds{600};
}
