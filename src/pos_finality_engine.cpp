// Distributed under the MIT software license, see COPYING.
#include <pos_finality_engine.h>

#include <anchor.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <hash.h>
#include <pos_round_nominate.h>
#include <util/system.h>
#include <vrf.h>
#include <algorithm>
#include <limits>
#include <numeric>

int g_pos_exclusion_heights{100};

namespace {
template<class K> auto Key(uint8_t tag, const K& key) { return std::make_pair(tag, key); }

// Prefix iteration avoids scanning unrelated heights on every decision.
template<class Suffix, class Value, class Prefix, class Fn>
void Each(CDBWrapper& db, const Prefix& prefix, Fn fn)
{
    std::unique_ptr<CDBIterator> it(db.NewIterator());
    for (it->Seek(prefix); it->Valid(); it->Next()) {
        Prefix first;
        if (!it->GetKey(first) || first != prefix) break;
        std::pair<Prefix, Suffix> row;
        Value value;
        if (!it->GetKey(row) || !it->GetValue(value)) throw dbwrapper_error("corrupt finality row");
        fn(row.second, value);
    }
}

uint256 Choice(const PosRevote& v)
{
    CHashWriter hash(SER_DISK,0);
    hash << v.height << v.scope << v.gen << v.round << v.block << v.root;
    return hash.GetHash();
}

int Total(const PosRoundCommitteeRecord& c)
{
    int seats = 0;
    if (c.identities.size() != c.seats.size() || c.bls.size() != c.seats.size() || c.quorum <= 0)
        throw dbwrapper_error("incomplete finality committee");
    for (int n : c.seats) {
        if (n <= 0 || n > MAX_POS_PUBLIC_COMMITTEE_SIZE - seats) throw dbwrapper_error("invalid committee weight");
        seats += n;
    }
    if (seats < c.quorum) throw dbwrapper_error("invalid committee threshold");
    return seats;
}

bool Fits(const PosRoundCommitteeRecord& c, const PosExcluded& group)
{
    int spare = Total(c) - c.quorum;
    for (size_t i = 0; i < c.seats.size(); ++i) if (group.count(c.identities[i])) spare -= c.seats[i];
    return spare >= 0;
}

bool Eligible(const PosLiveScope& s, const CPubKey& key, uint32_t round, const PosBytes& proof, PosSignatureCheck check = {})
{
    if (!round || !s.committee.IsEligibleLeader(key)) return false;
    uint64_t total = 0;
    for (const auto& entry : s.committee.leader_weights) if (PosIsEligibleStake(entry.second)) total += entry.second;
    uint256 beta;
    const auto alpha = PosRoundVrfAlpha(ComputePosSeed(s.anchor, s.key.first), round);
    return total && check(VrfVerify(key, alpha, proof, beta)) &&
        PosRoundProposerEligible(PosRoundProposerScore(beta, s.committee.GetLeaderWeight(key), total));
}

bool Linked(const CBlockIndex* b, const PosLiveScope& s, const uint256& parent)
{
    return b && b->pprev && b->nHeight == int(s.key.first) && !IsEscapeBlock(b) &&
        b->pprev->GetBlockHash() == parent && PosScopeParent(b->pprev)->GetBlockHash() == s.key.second;
}

bool Aggregate(const PosLiveScope& s, const PosBytes& bits, BlsDomain domain, const uint256& digest, const PosBytes& sig, PosSignatureCheck check = {})
{
    std::vector<PosBytes> keys;
    for (size_t i = 0; i < s.committee.bls.size(); ++i) {
        if (PosBitfieldTest(bits,i)) keys.push_back(s.committee.bls[i]);
    }
    return bits.size() == (s.committee.seats.size()+7)/8 && PosBitfieldPopcount(bits) == int(keys.size()) &&
        std::set<PosBytes>(keys.begin(),keys.end()).size() == keys.size() &&
        check(BlsFastAggregateVerifyIn(domain, keys, digest, sig));
}

void Raise(std::optional<PosCoordinate>& slot, uint32_t gen, uint32_t round)
{
    if (!slot || *slot < PosCoordinate{gen,round}) slot = PosCoordinate{gen,round};
}
} // namespace

PosExcluded PosCarryExcl(const CBlockIndex& parent, const PosRoundCommitteeRecord& c, const PosCommitteeLookup& lookup)
{
    const auto* scope = PosScopeParent(&parent);
    const int low = std::max(g_pos_finality_height, c.height - g_pos_exclusion_heights);
    std::map<int,PosExcluded> groups;
    for (auto p = scope; p && p->nHeight >= low; p = p->pprev) {
        for (const auto& [id,h] : p->pos_archived_pairs) {
            if (h >= uint32_t(low) && h < uint32_t(c.height)) groups[h].insert(id);
        }
    }
    for (auto it = groups.begin(); it != groups.end();) {
        const auto* ancestor = scope ? scope->GetAncestor(it->first-1) : nullptr;
        if (!ancestor) throw PosFinalityUnavailable("missing carry ancestor");
        const auto prior = lookup(ancestor->GetBlockHash());
        if (!prior) throw PosFinalityUnavailable("missing carry committee");
        if (prior->height != it->first) throw dbwrapper_error("inconsistent carry committee");
        if (!Fits(*prior,it->second)) it = groups.erase(it);
        else ++it;
    }
    PosExcluded result;
    while (!groups.empty()) {
        result.clear();
        for (const auto& item : groups) result.insert(item.second.begin(),item.second.end());
        if (Fits(c,result)) break;
        if (groups.size() == 1) {
            while (!Fits(c,result)) result.erase(std::prev(result.end()));
            break;
        }
        groups.erase(groups.begin());
    }
    return result;
}

bool PosEscapeReleases(const CBlockIndex& held, const CBlockIndex& target, const CChain* active)
{
    for (auto e = target.pprev; e && e->finality_epoch > held.finality_epoch; e = e->pprev) {
        if (IsEscapeBlock(e) && (!active || active->Contains(e)) && held.nHeight >= e->nHeight &&
            held.GetAncestor(e->nHeight) != e && held.GetAncestor(e->nHeight-1) == e->pprev) return true;
    }
    return false;
}

bool PosSettlementReleases(const CBlockIndex& held, const CBlockIndex& target)
{
    const auto* fork = LastCommonAncestor(&held,&target);
    if (!fork || fork == &held || fork == &target) return false;
    const auto progress = [&](const CBlockIndex& b) {
        return int64_t{b.m_anchor_height}-b.GetAncestor(fork->nHeight+1)->m_anchor_height;
    };
    return progress(target) >= POS_FINAL_HISTORY && progress(target) > progress(held);
}

std::optional<uint256> PosDecision::Winner() const
{
    std::optional<uint256> best;
    std::tuple<int,uint32_t,int,uint32_t> score;
    for (const auto& [block,b] : candidates) {
        if (!b.admitted && !b.cert && !b.polka) continue;
        const bool cert = b.cert && b.cert->first && b.cert->first > conflict;
        const bool polka = b.polka && b.polka->first > conflict;
        const auto slot = cert ? *b.cert : polka ? *b.polka : PosCoordinate{};
        const auto rank = std::make_tuple(cert ? 4 : polka ? 3 : b.signatures ? 2 : b.cert ? 1 : 0,
                                         slot.first,b.signatures,slot.second);
        // Iteration is in serialized hash order. Keep the first on a tie.
        if (!best || rank > score) {
            score = rank;
            best = block;
        }
    }
    return best;
}

bool PosDecision::Certified(const uint256& block) const
{
    auto it = candidates.find(block);
    return it != candidates.end() && it->second.cert && it->second.cert->first > conflict;
}

bool PosDecision::Unresolved() const
{
    const auto b = Winner();
    return conflict >= 0 && (!b || !Certified(*b));
}

int PosLiveScope::Weight(const PosBytes& bits, const PosExcluded& omit) const
{
    int n = 0;
    for (size_t i = 0; i < committee.seats.size(); ++i) {
        if (PosBitfieldTest(bits,i) && !omit.count(committee.identities[i])) n += committee.seats[i];
    }
    return n;
}

int PosLiveScope::Leader(const uint256& genesis, uint32_t gen, uint32_t round) const
{
    PosSeatOwners owners({committee.identities,committee.seats,total});
    return PosRevoteLeaderIndex(genesis,key.first,anchor,gen,round,owners);
}

PosLiveScope PosFinalityEngine::Scope(const CBlockIndex& parent) const
{
    if (parent.nHeight < 0 || parent.nHeight == std::numeric_limits<int>::max() ||
        !PosFinalityActiveAt(int64_t{parent.nHeight}+1))
        throw PosFinalityUnavailable("inactive finality scope");
    const auto* base = PosScopeParent(&parent);
    if (!base) throw PosFinalityUnavailable("missing scope parent");
    const auto c = lookup(parent.GetBlockHash());
    if (!c) throw PosFinalityUnavailable("missing finality committee");
    if (c->height != parent.nHeight+1 || c->parent != parent.GetBlockHash())
        throw dbwrapper_error("inconsistent finality committee");
    PosLiveScope s;
    s.key = {c->height,base->GetBlockHash()};
    s.anchor = base->m_anchor_hash;
    s.committee = *c;
    s.total = Total(*c);
    s.carry = PosCarryExcl(parent,*c,lookup);
    s.excluded = s.carry;
    for (const auto& id : c->identities) if (stores.evidence.Excluded({id,s.key.first})) s.excluded.insert(id);
    return s;
}

PosDecision PosFinalityEngine::Decision(const PosLiveScope& s) const
{
    PosDecision result;
    result.conflict = stores.certs.Conflict(s.key);
    Each<std::pair<uint32_t,uint256>,uint32_t>(stores.db,Key('A',s.key),[&](const auto& id, auto) {
        result.candidates[id.second].admitted = true;
    });
    Each<uint256,PosBytes>(stores.db,Key('p',s.key),[&](const auto&, const auto& bytes) {
        auto p = PosDecode<PosRevotePolka>(bytes);
        if (s.Live(p.signers.bits) >= s.committee.quorum) Raise(result.candidates[p.block].polka,p.gen,p.round);
    });
    // Suppress only positively replaced anchors in the live ranking.
    // The durable admission, conflict generation and signing locks survive.
    if (replaced) {
        for (auto it = result.candidates.begin(); it != result.candidates.end();) {
            const auto* b = retained(it->first);
            if (b && replaced(*b)) it = result.candidates.erase(it);
            else ++it;
        }
    }
    for (auto& entry : result.candidates) {
        const auto& block = entry.first;
        auto& b = entry.second;
        Each<PosCoordinate,PosBytes>(stores.db,Key('C',block),[&](const auto&, const auto& bytes) {
            auto msg = PosDecode<PosRoundCertMsg>(bytes);
            if (s.Live(msg.cert.bitfield) >= s.committee.quorum) Raise(b.cert,msg.cert.gen,msg.cert.round);
        });
        Each<CPubKey,PosBytes>(stores.db,Key('S',std::make_pair(s.key,block)),[&](const auto& id,const auto& bytes) {
            const auto f = PosDecode<PosFinalSig>(bytes);
            if (!s.excluded.count(id)) b.signatures += s.committee.seats.at(f.member);
        });
    }
    return result;
}

bool PosFinalityEngine::CheckFinal(const PosFinalSig& f, const CPubKey* id, PosSignatureCheck check) const
{
    auto b = retained(f.block);
    if (!b || !b->pprev || b->pprev->GetBlockHash() != f.parent || !PosFinalityActiveAt(f.height) ||
        b->nHeight != int(f.height) || b->finality_epoch != f.epoch || IsEscapeBlock(b)) return false;
    const auto c = lookup(f.parent);
    return c && c->height == b->nHeight && f.member < c->bls.size() && f.member < c->identities.size() &&
        (!id || c->identities[f.member] == *id) && check(BlsVerifyIn(BlsDomain::FINAL,c->bls[f.member],
            PosFinalSigDigest(genesis,f.height,f.epoch,f.block),f.sig));
}

PosEvidenceResult PosFinalityEngine::Evidence(const PosLiveScope& s, const PosEvidenceRecord& e,
    const PosFinalityJournal::Incomparable& relate, const std::optional<PosHeaderPair>& pair,
    const std::string& peer, int64_t now, bool verify_only, PosSignatureCheck check)
{
    if (e.height != s.key.first) return PosEvidenceResult::Rejected;
    const auto& c = s.committee;
    auto parent = [&](const uint256& hash) {
        auto p = history(hash);
        return p && p->nHeight+1 == c.height && PosScopeParent(p)->GetBlockHash() == s.key.second;
    };
    auto verify = [&](const auto& v, BlsDomain domain, const uint256& digest) {
        return v.member < c.identities.size() && c.identities[v.member] == e.staker &&
            check(BlsVerifyIn(domain,c.bls[v.member],digest,v.sig));
    };
    try {
        // The codec checks the pair grammar, hash order and shared coordinates.
        PosEncode(e);
        if (e.type <= 2) {
            const bool pc = e.type == 1;
            for (auto raw : {&e.first,&e.second}) {
                if (raw->size() == 170) {
                    auto v = PosDecode<PosVote>(*raw);
                    v.kind = pc ? PosVoteKind::PRECOMMIT : PosVoteKind::PREVOTE;
                    if (!parent(v.parent) || !verify(v,v.Domain(),v.Digest(genesis))) return PosEvidenceResult::Rejected;
                } else {
                    auto v = PosDecode<PosRevoteVote>(*raw);
                    auto digest = pc ? PosRevotePrecommitDigest : PosRevotePrevoteDigest;
                    if (v.scope != s.key.second || !verify(v,pc ? BlsDomain::REVOTE_PRECOMMIT : BlsDomain::REVOTE_PREVOTE,
                        digest(genesis,v.height,v.scope,v.gen,v.round,v.block,v.root))) return PosEvidenceResult::Rejected;
                }
            }
        } else if (e.type == 4) {
            auto a = PosDecode<PosFinalSig>(e.first);
            auto b = PosDecode<PosFinalSig>(e.second);
            if (!CheckFinal(a,&e.staker,check) || !CheckFinal(b,&e.staker,check)) return PosEvidenceResult::Rejected;
            auto x = retained(a.block), y = retained(b.block);
            if (x->GetAncestor(y->nHeight) == y || y->GetAncestor(x->nHeight) == x ||
                PosEscapeReleases(*x,*y,nullptr) || PosEscapeReleases(*y,*x,nullptr)) return PosEvidenceResult::Rejected;
            if (explains) {
                for (const auto& answer : {explains(*x,*y),explains(*y,*x)}) {
                    if (!answer) return PosEvidenceResult::Deferred;
                    if (*answer) return PosEvidenceResult::Rejected;
                }
            }
            if (!relate) return PosEvidenceResult::Deferred;
            const auto forward = relate(*x,*y), reverse = relate(*y,*x);
            for (auto verdict : {forward,reverse}) {
                if (verdict.first == PosFinalityJournal::Standing::UNDECIDED ||
                    verdict.second == PosAnchorRelation::UNKNOWN) return PosEvidenceResult::Deferred;
            }
            if (forward.second != PosAnchorRelation::COMPARABLE || reverse.second != PosAnchorRelation::COMPARABLE)
                return PosEvidenceResult::Rejected;
        } else if (e.first.size() <= 104) {
            if (!pair || pair->ev_id != e.Id()) return PosEvidenceResult::Rejected;
            PosEncode(*pair);
            const auto g = pair->gen, r = pair->round;
            auto header = [&](const PosBytes& raw, const PosHeaderTail& t) {
                const auto stub = PosDecode<PosHeaderStub>(raw);
                const auto b = history(t.block);
                if (!Linked(b,s,t.parent)) return false;
                if (g) {
                    if (c.identities[s.Leader(genesis,g,r)] != e.staker) return false;
                } else if (r) {
                    if (!Eligible(Scope(*b->pprev),e.staker,r,pair->vrf,check)) return false;
                } else {
                    if (b->trimmed()) return false;
                    auto parts = ParsePosBlockChallenge(b->get_proof().challenge);
                    if (!parts || parts->leader != e.staker) return false;
                }
                const auto digest = g ? PosRevoteCertHdrDigest(genesis,e.height,s.key.second,g,r,t.block,t.root,t.bits,t.sig)
                                      : PosQuorumCertHdrDigest(genesis,e.height,t.parent,r,t.block,t.bits,t.sig);
                return digest == stub.digest && check(e.staker.Verify(digest,stub.sig));
            };
            if (!header(e.first,pair->first) || !header(e.second,pair->second)) return PosEvidenceResult::Rejected;
        } else {
            bool ordinary = false, revote = false, failed = false;
            auto verify_nomination = [&](const uint256& digest,const PosBytes& sig) {
                if (e.staker.Verify(digest,sig)) return true;
                failed = true;
                return false;
            };
            try {
                auto a = PosDecode<PosNominationStub>(e.first), b = PosDecode<PosNominationStub>(e.second);
                auto valid = [&](const auto& n) {
                    return parent(n.parent) && n.height == e.height && Eligible(Scope(*history(n.parent)),e.staker,n.round,n.vrf,check) &&
                        verify_nomination(PosNominateDigest(genesis,n.height,n.parent,n.round,n.block,n.vr),n.sig);
                };
                ordinary = a.parent == b.parent && a.round == b.round && (a.block != b.block || a.vr != b.vr) && valid(a) && valid(b);
            } catch (const std::ios_base::failure&) {}
            try {
                auto a = PosDecode<PosRevoteNomination>(e.first), b = PosDecode<PosRevoteNomination>(e.second);
                auto valid = [&](const auto& n) {
                    return n.height == e.height && n.scope == s.key.second && n.member == s.Leader(genesis,n.gen,n.round) &&
                        c.identities[n.member] == e.staker && verify_nomination(
                            PosRevoteNominateDigest(genesis,n.height,n.scope,n.gen,n.round,n.block,n.vr,n.root),n.sig);
                };
                revote = a.gen == b.gen && a.round == b.round && (a.block != b.block || a.vr != b.vr || a.root != b.root) &&
                         valid(a) && valid(b);
            } catch (const std::ios_base::failure&) {}
            if (!ordinary && !revote && failed) check(false);
            if (ordinary == revote) return PosEvidenceResult::Rejected;
        }
    } catch (const std::ios_base::failure&) { return PosEvidenceResult::Rejected; }
    if (verify_only) return PosEvidenceResult::Accepted;
    if (!stores.evidence.Put(e,false,peer,now,pair)) return PosEvidenceResult::Rejected;
    Recount(e.height);
    return PosEvidenceResult::Accepted;
}

bool PosFinalityEngine::Justified(const PosLiveScope& s, uint32_t gen, uint32_t round, const uint256& root) const
{
    if (!gen) return root.IsNull();
    PosBytes bytes;
    if (!stores.db.Read(Key('D',root),bytes)) return false;
    const auto proof = PosDecode<PosConflictProof>(bytes);
    return proof.height == s.key.first && proof.scope == s.key.second && proof.gen == gen-1 &&
        proof.Key(genesis).second == root && std::all_of(proof.citations.begin(),proof.citations.end(),
            [&](const auto& x){return x.cert.round < round;});
}

bool PosFinalityEngine::CheckCitation(const PosLiveScope& s, const PosCitation& x, PosSignatureCheck check) const
{
    auto b = retained(x.block);
    const auto& q = x.cert;
    if (!Linked(b,s,x.parent) || s.Weight(q.bitfield,s.carry) < s.committee.quorum ||
        s.Weight(q.bitfield,{}) != q.seats || !Justified(s,q.gen,q.round,q.root)) return false;
    const auto h = s.key.first;
    if (!q.gen) {
        if (b->trimmed()) return false;
        auto header = b->GetBlockHeader();
        header.proof.pos_witness = x.witness;
        const auto c = lookup(x.parent);
        return c && header.GetHash() == x.block && PosVerifyFinalCertificate(header,b->pprev,q,*c,genesis,false,check);
    }
    const auto leader = s.Leader(genesis,q.gen,q.round);
    return check(s.committee.identities[leader].Verify(PosRevoteCertHdrDigest(genesis,h,s.key.second,q.gen,q.round,
        x.block,q.root,q.bitfield,q.agg_sig),q.leader_sig)) && Aggregate(s,q.bitfield,BlsDomain::REVOTE_PRECOMMIT,
        PosRevotePrecommitDigest(genesis,h,s.key.second,q.gen,q.round,x.block,q.root),q.agg_sig,check);
}

bool PosFinalityEngine::VerifyCitations(const PosLiveScope& s, const PosConflictProof& p, PosSignatureCheck check) const
{
    if (PosCompetition{p.height,p.scope} != s.key) return false;
    try { PosEncode(p); } catch (const std::ios_base::failure&) { return false; }
    for (const auto& x : p.citations) if (!CheckCitation(s,x,check)) return false;
    return true;
}

bool PosFinalityEngine::VerifyConflict(const PosLiveScope& s, const PosConflictProof& p) const
{
    return VerifyCitations(s,p) && VerifyConflictEvidence(s,p);
}

bool PosFinalityEngine::VerifyConflictEvidence(const PosLiveScope& s, const PosConflictProof& p) const
{
    if (p.type == PosColdConflict::VOID_PROOF &&
        (s.Live(p.citations.front().cert.bitfield) >= s.committee.quorum ||
         !stores.evidence.ValidateVoidRefs(p,s.committee,s.carry))) return false;
    return true;
}

bool PosFinalityEngine::Conflict(const PosLiveScope& s, const PosConflictProof& p)
{
    return VerifyConflict(s,p) && AdmitConflict(s,p);
}

bool PosFinalityEngine::AdmitConflict(const PosLiveScope& s, const PosConflictProof& p)
{
    // Each citation's dependencies have already been admitted in increasing generation order.
    return stores.evidence.Admit(p,[&](const auto& k){return k == s.key;},s.committee,s.carry);
}

PosConflictProof PosFinalityEngine::Void(const PosLiveScope& s, const PosRoundCertMsg& msg) const
{
    PosConflictProof p;
    p.height = msg.height;
    p.scope = s.key.second;
    p.type = PosColdConflict::VOID_PROOF;
    p.gen = msg.cert.gen;
    p.citations.push_back({msg.parent,msg.block,msg.cert,msg.witness});
    p.citations.front().cert.seqcp.clear();
    std::vector<std::pair<int,uint256>> removed;
    const auto& c = s.committee;
    int remaining = s.Weight(msg.cert.bitfield,s.carry);
    for (size_t i = 0; i < c.seats.size(); ++i) {
        auto& id = c.identities[i];
        if (PosBitfieldTest(msg.cert.bitfield,i) && !s.carry.count(id) && s.excluded.count(id))
            removed.emplace_back(c.seats[i],PosEvidenceRefHash(id,msg.height));
    }
    // Largest first makes the final (pivotal) removal the lightest one.
    std::sort(removed.rbegin(),removed.rend());
    for (const auto& [weight,ref] : removed) {
        p.refs.push_back(ref);
        if ((remaining -= weight) < c.quorum) break;
    }
    std::sort(p.refs.begin(),p.refs.end());
    return p;
}

bool PosFinalityEngine::VerifyLeader(const PosLiveScope& s, const PosRoundCertMsg& m, PosSignatureCheck check) const
{
    const auto* b = history(m.block);
    const auto& q = m.cert;
    if (m.height != s.key.first || !Linked(b,s,m.parent) || q.form == PosRoundCertForm::ESCAPE) return false;
    if (q.gen) return check(s.committee.identities.at(s.Leader(genesis,q.gen,q.round)).Verify(
        PosRevoteCertHdrDigest(genesis,m.height,s.key.second,q.gen,q.round,m.block,q.root,q.bitfield,q.agg_sig),
        q.leader_sig));
    if (b->trimmed()) return false;
    auto parts = ParsePosBlockChallenge(b->get_proof().challenge);
    if (!parts || !parts->is_bls) return false;
    auto leader = parts->leader;
    if (q.round) {
        if (m.witness.size() != 114) return false;
        leader = CPubKey(m.witness.begin(),m.witness.begin()+33);
        if (!Eligible(s,leader,q.round,PosBytes(m.witness.begin()+33,m.witness.end()),check)) return false;
    }
    return check(leader.Verify(PosQuorumCertHdrDigest(genesis,m.height,m.parent,q.round,m.block,q.bitfield,q.agg_sig),
                         q.leader_sig));
}

bool PosFinalityEngine::VerifyCertificate(const PosLiveScope& s, const PosRoundCertMsg& msg, PosSignatureCheck check) const
{
    if (msg.height != s.key.first || msg.cert.form == PosRoundCertForm::ESCAPE || !history(msg.block)) return false;
    try { PosEncode(msg); } catch (const std::ios_base::failure&) { return false; }
    if (!CheckCitation(s,{msg.parent,msg.block,msg.cert,msg.witness},check)) return false;
    if (msg.cert.gen) {
        const auto* b = history(msg.block);
        if (b->trimmed()) return false;
        auto header = b->GetBlockHeader();
        header.proof.pos_witness.clear();
        if (!PosVerifyFinalCertificate(header,b->pprev,msg.cert,
            Scope(*b->pprev).committee,genesis,false,check)) return false;
    }
    return true;
}

bool PosFinalityEngine::Certificate(const PosLiveScope& s, const PosRoundCertMsg& msg)
{
    if (!VerifyCertificate(s,msg)) return false;
    const bool admitted = Admit(s,msg);
    if (admitted && s.Live(msg.cert.bitfield) >= s.committee.quorum) ReleaseHolds(s.key,msg.block);
    return admitted;
}

bool PosFinalityEngine::Admit(const PosLiveScope& s, const PosRoundCertMsg& msg)
{
    return stores.certs.Admit(s.key.second,msg,s.committee,[&](const auto& q){return s.Live(q.bitfield);},
        [&](const auto& m){return Void(s,m);},s.carry,[&](const auto& k){return k == s.key;});
}

void PosFinalityEngine::Recount(uint32_t height)
{
    using Candidate = std::pair<std::pair<uint256,uint32_t>,uint256>;
    Each<Candidate,uint32_t>(stores.db,Key('A',height),[&](const auto& id,auto) {
        Each<PosCoordinate,PosBytes>(stores.db,Key('C',id.second),[&](const auto& slot,const auto& bytes) {
            if (slot.first != id.first.second) return;
            const auto msg = PosDecode<PosRoundCertMsg>(bytes);
            if (auto parent = history(msg.parent)) {
                auto s = Scope(*parent);
                if (s.Live(msg.cert.bitfield) < s.committee.quorum) Admit(s,msg);
            }
        });
    });
}

void PosFinalityEngine::Prune(uint32_t final_height)
{
    CDBBatch batch(stores.db);
    using PolkaKey = std::pair<PosCompetition,uint256>;
    Each<PolkaKey,PosBytes>(stores.db,uint8_t{'p'},[&](const auto& key,const auto&) {
        if (uint64_t(key.first.first)+16 < final_height) batch.Erase(Key('p',key));
    });
    using Signature = std::pair<PosCompetition,std::pair<uint256,CPubKey>>;
    Each<Signature,PosBytes>(stores.db,uint8_t{'S'},[&](const auto& key,const auto&) {
        if (uint64_t(key.first.first)+16 < final_height) batch.Erase(Key('S',key));
    });
    using Header = std::pair<std::pair<PosCompetition,CPubKey>,PosCoordinate>;
    Each<Header,PosBytes>(stores.db,uint8_t{'j'},[&](const auto& key,const auto&) {
        if (uint64_t(key.first.first.first)+16 < final_height) batch.Erase(Key('j',key));
    });
    if (batch.SizeEstimate() && !stores.db.WriteBatch(batch,true)) throw dbwrapper_error("cannot prune finality rows");
    finalized = final_height;
    auto prune = [final_height](auto& pool, auto height) {
        for (auto it = pool.begin(); it != pool.end();) {
            if (uint64_t(height(*it))+16 < final_height) it = pool.erase(it);
            else ++it;
        }
    };
    prune(collections,[](const auto& row){return row.second.value.height;});
    prune(waits,[](const auto& row){return row.first.first;});
    prune(clocks,[](const auto& row){return row.first.first;});
    for (auto it = signatures.begin(); it != signatures.end();) {
        if (uint64_t(it->first.first)+16 < final_height) it = signatures.erase(it);
        else ++it;
    }
    for (auto it = polkas.begin(); it != polkas.end();) {
        if (uint64_t(it->second.height)+16 < final_height) it = polkas.erase(it);
        else ++it;
    }
}

bool PosFinalityEngine::KeepSignature(const PosLiveScope& s, const PosFinalSig& f)
{
    Slot slot{f.height,f.block};
    if (!signatures.count(slot)) {
        std::set<uint32_t> heights;
        std::map<uint256,std::vector<Slot>> parents;
        std::vector<Slot> blocks;
        for (const auto& [k,row] : signatures) {
            heights.insert(k.first);
            if (k.first == f.height) {
                parents[row.first].push_back(k);
                blocks.push_back(k);
            }
        }
        if (!heights.count(f.height) && heights.size() >= 16) {
            // Keep the earliest unfinalized heights. Finalized entries
            // yield first, then the furthest speculative height.
            if (f.height <= finalized) return false;
            const auto victim = *heights.begin() <= finalized ? *heights.begin() : *heights.rbegin();
            if (victim > finalized && f.height > victim) return false;
            auto it = signatures.lower_bound({victim,{}});
            while (it != signatures.end() && it->first.first == victim) it = signatures.erase(it);
        }
        auto rank = [&](const Slot& k) {
            auto* b = retained(k.second);
            auto d = Decision(Scope(*b->pprev));
            const auto win = d.Winner();
            const auto& item = d.candidates[k.second];
            return std::make_tuple(active.Contains(b) || win == k.second,
                d.Certified(k.second) || (item.polka && item.polka->first > d.conflict),
                bool(item.cert),item.signatures);
        };
        auto lower = [&](const Slot& a,const Slot& b) {
            const auto x = rank(a), y = rank(b);
            return x < y || (x == y && b.second < a.second);
        };
        if (!parents.count(f.parent) && parents.size() == 4) {
            const std::vector<Slot>* victim = nullptr;
            Slot best;
            for (const auto& row : parents) {
                auto top = *std::max_element(row.second.begin(),row.second.end(),lower);
                if (!victim || lower(top,best)) {
                    best = top;
                    victim = &row.second;
                }
            }
            if (!lower(best,slot)) return false;
            for (const auto& k : *victim) signatures.erase(k);
        } else if (blocks.size() == 8 || parents[f.parent].size() == 4) {
            const auto& pool = parents[f.parent].size() == 4 ? parents[f.parent] : blocks;
            const auto worst = *std::min_element(pool.begin(),pool.end(),lower);
            if (!lower(worst,slot)) return false;
            signatures.erase(worst);
        }
        // A restart or hot eviction can leave durable shares behind.
        // Seed the tally once so the quorum shortcut never undercounts.
        PosMemberBits tally{uint16_t(s.committee.seats.size()),{}};
        Each<CPubKey,PosBytes>(stores.db,Key('S',std::make_pair(s.key,f.block)),[&](const auto&,const auto& bytes) {
            PosBitfieldSet(tally.bits,PosDecode<PosFinalSig>(bytes).member);
        });
        signatures.emplace(slot,std::make_pair(f.parent,std::move(tally)));
    }
    PosBitfieldSet(signatures.at(slot).second.bits,f.member);
    return true;
}

bool PosFinalityEngine::Signature(const PosFinalSig& f, bool prechecked)
{
    const auto* b = history(f.block);
    if (!b || !b->pprev || (!prechecked && !CheckFinal(f))) return false;
    auto s = Scope(*b->pprev);
    if (!KeepSignature(s,f)) return false;
    const auto& c = s.committee;
    if (!stores.evidence.AddSignature(s.key.second,c.identities[f.member],f)) return false;
    return CompleteProof(s,f);
}

bool PosFinalityEngine::CompleteProof(const PosLiveScope& s, const PosFinalSig& f)
{
    if (stores.final.Get(f.block)) return true;
    const auto& c = s.committee;
    if (auto it = signatures.find({f.height,f.block}); it != signatures.end()) {
        // Local shares are written directly by the signing journal.
        auto& bits = it->second.second.bits;
        PosBitfieldSet(bits,f.member);
        if (s.Weight(bits,{}) < c.quorum) return true;
    }
    PosFinalProof proof;
    static_cast<PosFinalTarget&>(proof) = f;
    proof.signers = {uint16_t(c.seats.size()),PosRoundBitfield(c.seats.size())};
    proof.chain.ancestor = f.block;
    std::vector<PosBytes> shares;
    Each<CPubKey,PosBytes>(stores.db,Key('S',std::make_pair(s.key,f.block)),[&](const auto&,const auto& bytes) {
        const auto v = PosDecode<PosFinalSig>(bytes);
        PosBitfieldSet(proof.signers.bits,v.member);
        shares.push_back(v.sig);
    });
    if (s.Weight(proof.signers.bits,{}) < c.quorum) return true;
    const auto aggregate = BlsAggregate(shares);
    if (!aggregate) return false;
    proof.sig = *aggregate;
    return PosVerifyFinalProof(proof,history(f.block),c,genesis) && stores.final.Put(proof);
}

bool PosFinalityEngine::KeepPolka(const PosLiveScope& s, const PosRevotePolka& p)
{
    const auto bytes = PosEncode(p);
    const auto id = Hash(bytes);
    const auto choice = Choice(p);
    const auto durable = Key('p',std::make_pair(s.key,choice));
    PosBytes old;
    if (stores.db.Read(durable,old) &&
        s.Live(PosDecode<PosRevotePolka>(old).signers.bits) >= s.Live(p.signers.bits)) return false;
    auto parent = [&](const PosRevotePolka& q) {
        const auto* b = history(q.block);
        return b ? b->pprev : nullptr;
    };
    const auto* actual = parent(p);
    if (!actual) return false;
    // Resolve scores lazily, once per scope, only when a bucket overflows.
    std::map<PosCompetition,PosDecision> decisions;
    auto score = [&](const PosRevotePolka& q) {
        PosCompetition key{q.height,q.scope};
        auto it = decisions.find(key);
        if (it == decisions.end())
            it = decisions.emplace(key,Decision(key == s.key ? s : Scope(*parent(q)))).first;
        auto current = active[int(q.height)-1];
        const bool live = current && PosScopeParent(current)->GetBlockHash() == q.scope;
        return std::make_tuple(live,q.gen,it->second.candidates[q.block].signatures,q.round);
    };
    auto lower = [&](const auto& x,const auto& y) {
        const auto a = score(x), b = score(y);
        return a < b || (a == b && y.block < x.block);
    };
    using Bucket = std::vector<uint256>;
    std::map<uint32_t,Bucket> heights, rounds;
    std::map<uint256,Bucket> parents;
    Bucket same, remove;
    for (const auto& [hash,q] : polkas) {
        auto prev = parent(q);
        if (!prev || Choice(q) == choice) {
            remove.push_back(hash);
            continue;
        }
        heights[q.height].push_back(hash);
        if (p.height != q.height) continue;
        parents[prev->GetBlockHash()].push_back(hash);
        if (actual != prev) continue;
        rounds[q.round].push_back(hash);
        if (p.round == q.round) same.push_back(hash);
    }
    auto less_id = [&](const auto& a,const auto& b) { return lower(polkas.at(a),polkas.at(b)); };
    auto admit = [&](const auto& buckets,const auto& key,size_t limit) {
        if (buckets.count(key) || buckets.size() < limit) return true;
        const Bucket* victim = nullptr;
        uint256 lowest;
        for (const auto& row : buckets) {
            const auto top = *std::max_element(row.second.begin(),row.second.end(),less_id);
            if (!victim || less_id(top,lowest)) {
                lowest = top;
                victim = &row.second;
            }
        }
        if (!lower(polkas.at(lowest),p)) return false;
        remove.insert(remove.end(),victim->begin(),victim->end());
        return true;
    };
    if (!admit(heights,p.height,16) || !admit(parents,actual->GetBlockHash(),4) || !admit(rounds,p.round,8)) return false;
    if (same.size() >= 4) {
        const auto worst = *std::min_element(same.begin(),same.end(),less_id);
        if (!lower(polkas.at(worst),p)) return false;
        remove.push_back(worst);
    }
    // Keep the hot choices and one best live polka outside those choices
    // per scope. Reconcile disk rows even after a cold cache restart.
    std::set<PosCompetition> affected{s.key};
    std::set<uint256> retained{choice};
    for (const auto& [hash,q] : polkas) {
        if (std::find(remove.begin(),remove.end(),hash) == remove.end()) retained.insert(Choice(q));
        else affected.emplace(q.height,q.scope);
    }
    CDBBatch batch(stores.db);
    for (const auto& key : affected) {
        std::optional<PosRevotePolka> best;
        Each<uint256,PosBytes>(stores.db,Key('p',key),[&](const auto& suffix,const auto& raw) {
            auto q = PosDecode<PosRevotePolka>(raw);
            if (retained.count(suffix)) return;
            batch.Erase(Key('p',std::make_pair(key,suffix)));
            auto* prev = parent(q);
            if (!prev || Choice(q) == choice) return;
            const auto& scope = key == s.key ? s : Scope(*prev);
            if (scope.Live(q.signers.bits) >= scope.committee.quorum && (!best || lower(*best,q))) best = q;
        });
        if (best) batch.Write(Key('p',std::make_pair(key,Choice(*best))),PosEncode(*best));
    }
    batch.Write(durable,bytes);
    if (!stores.db.WriteBatch(batch,true)) return false;
    for (const auto& hash : remove) polkas.erase(hash);
    polkas.emplace(id,p);
    return true;
}

bool PosFinalityEngine::Polka(const PosLiveScope& s, const PosRevotePolka& p, PosSignatureCheck check)
{
    const auto* b = history(p.block);
    if (!p.gen || PosCompetition{p.height,p.scope} != s.key || !b || !b->pprev ||
        !Linked(b,s,b->pprev->GetBlockHash()) || !Justified(s,p.gen,p.round,p.root) ||
        p.signers.count != s.committee.seats.size() || s.Live(p.signers.bits) < s.committee.quorum ||
        !Aggregate(s,p.signers.bits,BlsDomain::REVOTE_PREVOTE,
            PosRevotePrevoteDigest(genesis,p.height,p.scope,p.gen,p.round,p.block,p.root),p.sig,check)) return false;
    return KeepPolka(s,p);
}

int g_pos_finality_wait{15}, g_pos_revote_wait{DEFAULT_POS_REVOTE_WAIT}, g_pos_settle_wait{DEFAULT_POS_SETTLE_WAIT};

std::optional<uint256> PosTransition::Choose()
{
    auto matched = [&](std::optional<uint256> b) -> std::optional<uint256> {
        return leader || nomination == b ? b : std::nullopt;
    };
    if (binding) { // Rows 1 and 2. Losing leaders abstain.
        if (leader && binding != winner) return {};
        return matched(binding);
    }
    if (lock && (!ancestor_ok || released)) lock.reset();
    if (lock && !backing) {
        if (replacement && replacement->block == lock->block && replacement->slot >= lock->slot)
            lock = replacement; // Row 4
        else lock.reset(); // Row 3
    }
    if (winner) {
        if (lock && lock->block != *winner) lock.reset();
        return matched(winner); // Rows 5 and 7
    }
    if (!lock) return conflict ? std::nullopt : nomination; // Row 8
    if (!justification || justification->slot < lock->slot) return {};
    if (justification->block == lock->block) return matched(lock->block);
    if (!leader && justification->slot > lock->slot) return matched(justification->block);
    return {}; // Row 6
}

bool PosRevoteClock::Start(int64_t conflict, int64_t now, const PosRoundSchedule& ordinary, uint32_t cited)
{
    if (conflict < 0 || conflict >= UINT32_MAX || conflict < generation || cited == UINT32_MAX) return false;
    if (conflict > generation) {
        generation = conflict;
        start = now + int64_t{1000} * g_pos_revote_wait;
        running = false;
    }
    if (!running) initial_round = std::max(ordinary.At(start).round,cited+1);
    if (now < start) return false;
    if (!running) {
        schedule = ordinary;
        schedule.origin_ms = start - (schedule.StartUs(initial_round)+999)/1000;
        running = true;
    }
    return true;
}

bool PosRevoteClock::Jump(int64_t now, uint32_t peer, bool nomination, bool polka, int seats, int threshold)
{
    if (!running || now < start) return false;
    const auto local = schedule.At(now).round;
    if (peer <= local) return false;
    const auto offset = (schedule.StartUs(peer)+999)/1000;
    if (!polka && (threshold <= 0 || seats < threshold) &&
        !(nomination && peer == local+1 && now >= schedule.origin_ms + offset - 7000)) return false;
    schedule.origin_ms = now-offset;
    return true;
}

bool PosAssembly::Ready(int64_t now, int seats, int eligible, int threshold, int total)
{
    const bool majority = seats >= PosRivalFreeSeats(total, threshold);
    if (!majority) rival_free.reset();
    if (seats < threshold || threshold <= 0) return false;
    if (!quorum) quorum = now;
    if (majority && !rival_free) rival_free = now;
    return seats == eligible || (rival_free && now-*rival_free >= 2000) || now-*quorum >= 15000;
}

void PosFinalityEngine::Resynced(int64_t now)
{
    waits.clear();
    clocks.clear();
    collections.clear();
    holds.clear();
    stall.reset();
    escape_ready.reset();
    Each<HoldKey,uint8_t>(stores.db,uint8_t{'v'},[&](const auto& k,auto){holds[k] = now;});
    stores.startup_synced = synced = true;
}

bool PosFinalityEngine::MayVote(const PosLiveScope& s, const CPubKey& id, uint32_t gen, uint32_t round, int64_t now)
{
    if (!synced || s.excluded.count(id) || stores.evidence.Excluded({id,s.key.first})) return false;
    const auto d = Decision(s);
    for (auto it = holds.begin(); it != holds.end();) {
        const auto& k = it->first;
        if (k.first == std::make_pair(s.key,id)) {
            auto found = d.candidates.find(k.second.second);
            // A replaced winner still satisfied the precommit collection
            // hold. Its certificate does not release the signing lock.
            bool certified = found != d.candidates.end() && found->second.cert;
            if (found == d.candidates.end()) {
                const auto& [gen,round] = k.second.first;
                const auto cert = stores.certs.Best(k.second.second,gen,round);
                certified = cert && s.Live(cert->cert.bitfield) >= s.committee.quorum;
            }
            if (now - it->second >= POS_REVOTE_VOTER_HOLD_MS || certified) {
                if (!stores.db.Erase(Key('v',k),true)) return false;
                it = holds.erase(it);
                continue;
            }
            if (PosCoordinate{gen,round} > k.second.first) return false;
        }
        ++it;
    }
    if (d.conflict+1 != gen || (d.Winner() && !d.Unresolved())) return false;
    if (!gen) return true;
    const auto& clock = clocks[s.key];
    return clock.running && clock.generation == d.conflict && now >= clock.start &&
           clock.schedule.At(now).round == round;
}

bool PosFinalityEngine::Waited(const CBlockIndex& b, const PosDecision& d, const PosSigningView& view)
{
    if (!b.pprev || !PosFinalityActiveAt(b.nHeight)) return false;
    const PosCompetition key{b.nHeight,PosScopeParent(b.pprev)->GetBlockHash()};
    const auto hash = b.GetBlockHash();
    auto fail = [&] {
        auto it = waits.find(key);
        if (it != waits.end() && it->second.block == hash) waits.erase(it);
        return false;
    };
    if (!synced || !view.enabled || !active.Contains(&b) || !view.standing(b) || !d.Certified(hash) ||
        d.Winner() != hash || IsEscapeBlock(&b) || view.final(b)) return fail();
    for (auto p = b.pprev; p && PosFinalityActiveAt(p->nHeight); p = p->pprev) {
        // Finality is ancestor-closed on the active chain. Keep checking the
        // unfinalized escape suffix, but never revisit the finalized prefix.
        if (view.final(*p)) break;
        if (!IsEscapeBlock(p)) return fail();
    }
    const auto gen = d.candidates.at(hash).cert->first;
    auto& w = waits[key];
    if (w.block != hash || w.gen != gen) w = {hash,gen,view.now};
    return view.now-w.since >= int64_t{1000}*g_pos_finality_wait;
}

namespace {
PosFinalityEntry Entry(const CBlockIndex& b, const CPubKey& id)
{
    PosFinalityEntry e;
    e.staker = id;
    e.block = b.GetBlockHash();
    e.height = b.nHeight;
    e.parent = b.pprev->GetBlockHash();
    e.scope = PosScopeParent(b.pprev)->GetBlockHash();
    e.epoch = b.finality_epoch;
    return e;
}
}

std::optional<PosBytes> PosFinalityEngine::FinalSign(const CBlockIndex& b, uint16_t i, const PosSigningView& view,
                                                   const PosFinalityJournal::Sign& sign)
{
    if (!b.pprev) return {};
    const auto s = Scope(*b.pprev);
    if (i >= s.committee.seats.size() || s.excluded.count(s.committee.identities[i]) ||
        !Waited(b,Decision(s),view)) return {};
    const auto& id = s.committee.identities[i];
    // A final vote this block extends on the active chain needs no judgement,
    // so only the others are read: the cost does not grow with the record.
    const auto outstanding = journal.Outstanding(id,b,active,retained);
    if (!outstanding) return {};
    for (const auto& prior : outstanding->rivals) {
        auto held = retained(prior.block);
        if (!held) return {};
        if (held->GetAncestor(b.nHeight) == &b || b.GetAncestor(held->nHeight) == held) continue;
        if (!view.anchors || view.anchors(*held,b).first == PosFinalityJournal::Standing::UNDECIDED) return {};
    }
    auto saved = journal.Record(Entry(b,id),active,retained,view.anchors,[&]() -> PosBytes {
        auto bytes = sign();
        const auto f = PosDecode<PosFinalSig>(bytes);
        return CheckFinal(f,&id) ? bytes : PosBytes{};
    });
    if (saved && !CompleteProof(s,PosDecode<PosFinalSig>(*saved))) throw dbwrapper_error("cannot retain local final proof");
    return saved;
}

std::map<CPubKey, size_t> PosFinalityEngine::EscapeRanks(const PosLiveScope& s) const
{
    std::map<CPubKey, size_t> result;
    const uint256 seed = ComputePosSeed(s.anchor, s.key.first);
    std::vector<std::pair<CPubKey, uint64_t>> eligible;
    eligible.reserve(s.committee.identities.size());
    uint64_t total_weight = 0;
    for (size_t i = 0; i < s.committee.identities.size() && i < s.committee.seats.size(); ++i) {
        const CPubKey& pk = s.committee.identities[i];
        if (s.excluded.count(pk)) continue;
        uint64_t w = s.committee.has_leader_weights ? s.committee.GetLeaderWeight(pk) : 0;
        if (w == 0) w = static_cast<uint64_t>(std::max(1, s.committee.seats[i]));
        eligible.emplace_back(pk, w);
        total_weight += w;
    }
    if (eligible.empty() || total_weight == 0) return result;
    std::vector<std::pair<arith_uint256, CPubKey>> ranked;
    ranked.reserve(eligible.size());
    for (const auto& [pk, w] : eligible) {
        CHashWriter hw(SER_GETHASH, 0);
        hw << std::string("SEQ/ESCAPE_RANK/1") << genesis << seed << s.committee.parent << pk;
        const uint256 draw = hw.GetSHA256();
        ranked.emplace_back(PosVrfScoreExp(draw, w, total_weight), pk);
    }
    std::sort(ranked.begin(), ranked.end(), [](const auto& a, const auto& b) {
        return PosRoundRanksBefore(a.first, a.second, b.first, b.second);
    });
    for (size_t rank = 0; rank < ranked.size(); ++rank) {
        result.emplace(ranked[rank].second, rank);
    }
    return result;
}

int64_t PosEscapeStaggerStepMs(int64_t anchor_poll_seconds)
{
    const int64_t clamped_s = std::clamp<int64_t>(anchor_poll_seconds, 1, POS_ESCAPE_MAX_STAGGER_MS / 1000);
    return std::min(POS_ESCAPE_MAX_STAGGER_MS, clamped_s * 1000 + POS_ESCAPE_STAGGER_SLACK_MS);
}

int64_t PosEscapeStaggerStepMs()
{
    int64_t network_floor_s = 1;
    const std::string& chain = Params().NetworkIDString();
    if (chain == CBaseChainParams::TESTNET) {
        network_floor_s = 15;
    } else if (chain == CBaseChainParams::SEQUENTIA || chain == CBaseChainParams::MAIN) {
        network_floor_s = DEFAULT_ANCHOR_POLL_INTERVAL;
    }
    const int64_t configured_s = gArgs.GetIntArg("-anchorpollinterval", DEFAULT_ANCHOR_POLL_INTERVAL);
    return PosEscapeStaggerStepMs(std::max(network_floor_s, configured_s));
}

int64_t PosEscapeStaggerDelayMs(size_t rank, int64_t step_ms)
{
    if (rank == 0 || step_ms <= 0) return 0;
    const int64_t effective_step = std::min(step_ms, POS_ESCAPE_MAX_STAGGER_MS);
    if (rank > static_cast<size_t>(POS_ESCAPE_MAX_STAGGER_MS / effective_step)) {
        return POS_ESCAPE_MAX_STAGGER_MS;
    }
    return static_cast<int64_t>(rank) * effective_step;
}

std::optional<size_t> PosFinalityEngine::EscapeRank(const PosLiveScope& s, const CPubKey& id) const
{
    if (s.excluded.count(id)) return std::nullopt;
    const auto ranks = EscapeRanks(s);
    const auto it = ranks.find(id);
    if (it == ranks.end()) return std::nullopt;
    return it->second;
}

const CBlockIndex* PosFinalityEngine::EscapeParent(const CPubKey& id, int64_t btc_height, int64_t mtp_gap,
                                                   const PosSigningView& view, std::optional<size_t> known_rank)
{
    if (!synced || !view.enabled || !g_pos_finality_height) return nullptr;
    auto p = active.Tip();
    while (p && PosFinalityActiveAt(p->nHeight) && !IsEscapeBlock(p) && !view.final(*p)) p = p->pprev;
    if (!p || p->nHeight < g_pos_finality_height-1 || !view.standing(*p)) {
        escape_ready.reset();
        return nullptr;
    }
    const uint256 parent_hash = p->GetBlockHash();
    if (!stall || stall->first != parent_hash) {
        stall = {parent_hash, view.now};
        escape_ready.reset();
    }
    if (view.now-stall->second < 240000 || btc_height-p->m_anchor_height < 3 || mtp_gap < g_pos_escape_stall_mtp_gap) {
        escape_ready.reset();
        return nullptr;
    }
    const auto s = Scope(*p);
    const auto rank = known_rank ? known_rank : EscapeRank(s, id);
    if (!rank || s.excluded.count(id)) return nullptr;
    const auto d = Decision(s);
    const auto w = d.Winner();
    if (w && d.Certified(*w)) {
        const auto* wb = history(*w);
        if (wb && active.Contains(wb) && view.standing(*wb)) {
            if (!Waited(*wb,d,view)) {
                escape_ready.reset();
                return nullptr;
            }
        } else {
            waits.erase(s.key);
        }
    }
    if (!escape_ready || escape_ready->first != parent_hash) {
        escape_ready = {parent_hash, view.now};
    }
    const int64_t delay_ms = PosEscapeStaggerDelayMs(*rank, PosEscapeStaggerStepMs());
    if (view.now - escape_ready->second < delay_ms) return nullptr;
    return p;
}


bool PosFinalityEngine::Precommit(const PosLiveScope& s, const PosRevoteVote& v, int64_t now, bool own)
{
    auto* b = history(v.block);
    if (!b || !b->pprev || !Linked(b,s,b->pprev->GetBlockHash()) || PosCompetition{v.height,v.scope} != s.key ||
        v.member >= s.committee.seats.size() || !Justified(s,v.gen,v.round,v.root)) return false;
    const auto choice = Choice(v);
    const auto held = collections.find(choice);
    if (held != collections.end()) {
        const auto it = held->second.shares.find(v.member);
        if (it != held->second.shares.end() && (!own || held->second.own.count(v.member))) return it->second == v.sig;
    }
    const auto digest = v.gen ? PosRevotePrecommitDigest(genesis,v.height,v.scope,v.gen,v.round,v.block,v.root)
                              : PosPrecommitDigest(genesis,v.height,b->pprev->GetBlockHash(),v.round,v.block);
    if (!BlsVerifyIn(v.gen ? BlsDomain::REVOTE_PRECOMMIT : BlsDomain::PRECOMMIT,
        s.committee.bls[v.member],digest,v.sig)) return false;
    if (stores.certs.Conflict(s.key) >= v.gen || Decision(s).Certified(v.block)) {
        collections.erase(choice);
        return false;
    }
    if (!collections.count(choice) && collections.size() >= MAX_COLLECTIONS) {
        using Rank = std::tuple<bool,bool,bool,int,uint32_t,uint32_t,int64_t>;
        std::map<PosCompetition,std::pair<PosLiveScope,PosDecision>> scopes;
        auto rank = [&](const PosAssembly& a) -> std::optional<Rank> {
            const auto& q = a.value;
            const auto* block = history(q.block);
            const auto* actual = block ? block->pprev : (!q.gen ? history(a.parent) : nullptr);
            if (!actual || actual->nHeight+1 != int(q.height) || PosScopeParent(actual)->GetBlockHash() != q.scope) return {};
            PosCompetition key{q.height,q.scope};
            auto it = scopes.find(key);
            if (it == scopes.end()) {
                auto scope = key == s.key ? s : Scope(*actual);
                it = scopes.emplace(key,std::make_pair(scope,Decision(scope))).first;
            }
            const auto& [scope,d] = it->second;
            if (d.conflict >= q.gen || d.Certified(q.block)) return {};
            PosBytes bits;
            for (const auto& share : a.shares) PosBitfieldSet(bits,share.first);
            const int seats = scope.Live(bits);
            auto* parent = active[int(q.height)-1];
            return Rank{!a.own.empty(),parent && PosScopeParent(parent)->GetBlockHash() == q.scope,
                        seats >= scope.committee.quorum,seats,q.gen,q.height,-int64_t(q.round)};
        };
        PosAssembly incoming;
        incoming.value = v;
        incoming.parent = b->pprev->GetBlockHash();
        incoming.shares.emplace(v.member,v.sig);
        if (own) incoming.own.insert(v.member);
        auto priority = rank(incoming);
        if (!priority) return false;
        auto victim = collections.end();
        for (auto it = collections.begin(); it != collections.end();) {
            auto score = rank(it->second);
            if (!score) {
                it = collections.erase(it);
                continue;
            }
            if (score < priority) {
                priority = score;
                victim = it;
            }
            ++it;
        }
        if (collections.size() >= MAX_COLLECTIONS) {
            if (victim == collections.end()) return false;
            collections.erase(victim);
        }
    }
    auto& a = collections[choice];
    a.value = v;
    a.parent = b->pprev->GetBlockHash();
    a.shares.emplace(v.member,v.sig);
    if (own) a.own.insert(v.member);
    PosBytes bits;
    for (const auto& x : a.shares) PosBitfieldSet(bits,x.first);
    if (s.Live(bits) >= s.committee.quorum && !a.quorum) a.quorum = now;
    if (a.quorum && !a.own.empty()) {
        const auto d = Decision(s);
        auto cert = d.candidates.find(v.block);
        if (cert != d.candidates.end() && cert->second.cert) return true;
        for (const auto i : a.own) {
            const HoldKey k{{s.key,s.committee.identities[i]},{{v.gen,v.round},v.block}};
            if (!holds.count(k)) {
                if (!stores.db.Write(Key('v',k),uint8_t{1},true)) throw dbwrapper_error("cannot persist voter hold");
                holds[k] = *a.quorum;
            }
        }
    }
    return true;
}

std::optional<PosRoundCertMsg> PosFinalityEngine::Assemble(const PosRevote& v, const CPubKey& id,
    const PosBytes& witness, const PosSigningView& view, const std::function<PosBytes(const uint256&)>& sign)
{
    auto it = collections.find(Choice(v));
    auto b = history(v.block);
    if (!synced || !view.enabled || it == collections.end() || !b || !b->pprev || b->trimmed() || !view.standing(*b)) return {};
    auto s = Scope(*b->pprev);
    auto d = Decision(s);
    if (d.conflict+1 != v.gen || (d.Winner() && !d.Unresolved()) || s.excluded.count(id) ||
        stores.evidence.Excluded({id,v.height})) return {};
    PosRoundCertMsg msg{v.height,b->pprev->GetBlockHash(),v.block,{},witness};
    auto& q = msg.cert;
    q.gen = v.gen;
    q.round = v.round;
    q.root = v.root;
    if (v.gen) {
        if (!witness.empty() || s.committee.identities[s.Leader(genesis,v.gen,v.round)] != id) return {};
        PosBytes raw;
        if (!stores.db.Read(Key('D',v.root),raw)) return {};
        q.form = PosRoundCertForm::REVOTE_QUORUM;
        // Later ordinary rounds carry a live leader witness. SEQCP
        // commits only the cold citations, without those witnesses.
        PosColdConflict cold = PosDecode<PosConflictProof>(raw);
        for (auto& citation : cold.citations) citation.witness.clear();
        q.seqcp = PosEncode(cold);
    } else if (v.round) {
        if (witness.size() != 114 || CPubKey(witness.begin(),witness.begin()+33) != id ||
            !Eligible(s,id,v.round,PosBytes(witness.begin()+33,witness.end()))) return {};
    } else {
        auto parts = ParsePosBlockChallenge(b->get_proof().challenge);
        if (!witness.empty() || !parts || parts->leader != id) return {};
    }
    q.bitfield = PosRoundBitfield(s.committee.seats.size());
    std::vector<PosBytes> sigs;
    int eligible = 0;
    for (size_t i = 0; i < s.committee.seats.size(); ++i) {
        if (s.excluded.count(s.committee.identities[i])) continue;
        eligible += s.committee.seats[i];
        auto share = it->second.shares.find(i);
        if (share == it->second.shares.end()) continue;
        PosBitfieldSet(q.bitfield,i);
        sigs.push_back(share->second);
        q.seats += s.committee.seats[i];
    }
    if (!it->second.Ready(view.now,q.seats,eligible,s.committee.quorum,s.total)) return {};
    const auto agg = BlsAggregate(sigs);
    if (!agg) return {};
    q.agg_sig = *agg;
    auto e = Entry(*b,id);
    e.kind = PosSignKind::CERT_HDR_SIGN;
    e.gen = q.gen;
    e.round = q.round;
    e.root = q.root;
    e.digest = q.gen ? PosRevoteCertHdrDigest(genesis,v.height,v.scope,q.gen,q.round,v.block,q.root,q.bitfield,*agg)
                     : PosQuorumCertHdrDigest(genesis,v.height,msg.parent,q.round,v.block,q.bitfield,*agg);
    auto sig = journal.Record(e,active,retained,view.anchors,[&]{return sign(e.digest);});
    if (!sig) return {};
    q.leader_sig = *sig;
    return msg;
}

std::optional<PosConflictProof> PosFinalityEngine::Preferred(const PosLiveScope& s) const
{
    const auto g = stores.certs.Conflict(s.key);
    if (g < 0 || g == UINT32_MAX) return {};
    GetPosConfMsg request;
    request.height = s.key.first;
    request.scope = s.key.second;
    request.min_gen = g;
    const auto snapshot = stores.evidence.Snapshot(request);
    PosConfSync page;
    std::optional<PosConflictProof> best;
    auto order = [](const auto& p) {
        auto bytes = PosCitationBytes(p);
        const auto size = bytes.size();
        return std::make_tuple(p.type,p.citations.front().Key(),p.citations.back().Key(),size,std::move(bytes));
    };
    do {
        page = snapshot.Read(page.next);
        for (const auto& proof : page.rows) if (!best || order(proof) < order(*best)) best = proof;
    } while (page.more_available);
    return best;
}

PosRevoteClock& PosFinalityEngine::Clock(const PosLiveScope& s, int64_t now, const PosRoundSchedule& schedule)
{
    auto& clock = clocks[s.key];
    if (synced && Decision(s).Unresolved()) {
        if (auto p = Preferred(s)) {
            uint32_t cited = 0;
            for (const auto& x : p->citations) cited = std::max(cited,x.cert.round);
            clock.Start(p->gen,now,schedule,cited);
        }
    }
    return clock;
}

std::optional<PosRevotePolka> PosFinalityEngine::Prior(const PosLiveScope& s, const PosRevote& v) const
{
    std::optional<PosRevotePolka> best;
    Each<uint256,PosBytes>(stores.db,Key('p',s.key),[&](const auto&,const auto& raw) {
        auto p = PosDecode<PosRevotePolka>(raw);
        if (p.block == v.block && p.gen == v.gen && p.root == v.root && p.round < v.round &&
            s.Live(p.signers.bits) >= s.committee.quorum && (!best || best->round < p.round)) best = p;
    });
    if (best && best->round > INT32_MAX) return {};
    return best;
}

bool PosFinalityEngine::Nomination(const PosLiveScope& s, const PosRevoteNomination& n, PosSignatureCheck check) const
{
    if (!n.gen || PosCompetition{n.height,n.scope} != s.key || n.member != s.Leader(genesis,n.gen,n.round) ||
        !Justified(s,n.gen,n.round,n.root) || n.vr < -1 || !IsStrictLowSEcdsaSignature(n.sig)) return false;
    const auto& id = s.committee.identities[n.member];
    if (s.excluded.count(id) || !check(id.Verify(PosRevoteNominateDigest(genesis,n.height,n.scope,n.gen,n.round,n.block,n.vr,n.root),n.sig)))
        return false;
    if (n.vr == -1) return true;
    if (uint32_t(n.vr) >= n.round) return false;
    auto through = n;
    through.round = uint32_t(n.vr)+1;
    auto p = Prior(s,through);
    return p && p->round == uint32_t(n.vr);
}

std::optional<PosBytes> PosFinalityEngine::Act(const PosLiveScope& s, PosFinalityEntry e, PosTransition row,
    const std::optional<PosRevoteNomination>& nomination, const PosSigningView& view, const PosFinalityJournal::Sign& sign)
{
    const auto* b = history(e.block);
    const auto& c = s.committee;
    if (!view.enabled || !e.gen || PosCompetition{e.height,e.scope} != s.key || !Linked(b,s,e.parent) || !view.standing(*b) ||
        !MayVote(s,e.staker,e.gen,e.round,view.now) || !Justified(s,e.gen,e.round,e.root) ||
        std::find(c.identities.begin(),c.identities.end(),e.staker) == c.identities.end()) return {};
    const auto& schedule = clocks.at(s.key).schedule;
    const auto d = Decision(s);
    if (!d.Unresolved() || !d.candidates.count(e.block)) return {};
    row.winner = d.Winner();
    row.conflict = true;
    row.leader = e.kind == PosSignKind::REVOTE_NOMINATE;
    PosRevote v{e.height,e.scope,e.gen,e.round,e.block,e.root};
    if (row.leader) {
        auto proof = Preferred(s);
        auto prior = Prior(s,v);
        if (!proof || proof->Key(genesis).second != e.root || e.staker != c.identities[s.Leader(genesis,e.gen,e.round)] ||
            view.now < schedule.NominateAtMs(e.round) || !schedule.NominationCounts(e.round,view.now) ||
            e.vr != (prior ? int32_t(prior->round) : -1)) return {};
    } else {
        if (!nomination || !Nomination(s,*nomination) || Choice(*nomination) != Choice(v)) return {};
        row.nomination = nomination->block;
    }
    const auto outstanding = journal.Outstanding(e.staker,*b,active,retained);
    if (!outstanding) return {};
    for (const auto& f : outstanding->rivals) {
        auto held = retained(f.block);
        if (!held) return {};
        if (held->GetAncestor(b->nHeight) != b && b->GetAncestor(held->nHeight) != held) {
            if (!view.anchors) return {};
            const auto verdict = view.anchors(*held,*b);
            if (verdict.first == PosFinalityJournal::Standing::UNDECIDED) return {};
            if (!PosEscapeReleases(*held,*b,&active) && !journal.Released(*held,*b) && verdict != PosFinalityJournal::AnchorVerdict{
                PosFinalityJournal::Standing::REPLACED,PosAnchorRelation::INCOMPARABLE}) return {};
        }
    }
    if (outstanding->own) row.binding = e.block;
    // A durable precommit also recovers the lock after a restart. A higher
    // generation takes precedence even if the numeric round is smaller.
    const auto votes = journal.Votes(e.staker,e.height);
    for (const auto& prior : votes) {
        if ((prior.kind == PosSignKind::REVOTE_PRECOMMIT || prior.kind == PosSignKind::PRECOMMIT) &&
            prior.height == e.height && prior.scope == e.scope) {
            const PosCoordinate slot{prior.gen,prior.round};
            if (!row.lock || row.lock->slot < slot) row.lock = PosLock{prior.block,slot};
        }
    }
    if (row.lock) {
        const auto* held = retained(row.lock->block);
        if (!held) return {};
        row.released = PosEscapeReleases(*held,*b,&active) || journal.Released(*held,*b);
        if (held != b && view.anchors) {
            auto verdict = view.anchors(*held,*b);
            if (verdict.first == PosFinalityJournal::Standing::UNDECIDED) return {};
            row.released |= verdict == PosFinalityJournal::AnchorVerdict{
                PosFinalityJournal::Standing::REPLACED,PosAnchorRelation::INCOMPARABLE};
        }
        auto it = d.candidates.find(row.lock->block);
        if (it != d.candidates.end()) {
            auto best = std::max(it->second.cert,it->second.polka);
            if (best && *best >= row.lock->slot) row.replacement = PosLock{row.lock->block,*best};
        }
    }
    const bool precommit = e.kind == PosSignKind::REVOTE_PRECOMMIT;
    if (precommit) {
        bool own = false, polka = false;
        for (const auto& prev : votes) {
            if (prev.kind == PosSignKind::REVOTE_PREVOTE && prev.height == e.height && prev.scope == e.scope &&
                prev.gen == e.gen && prev.round == e.round && prev.block == e.block && prev.root == e.root) own = true;
        }
        Each<uint256,PosBytes>(stores.db,Key('p',s.key),[&](const auto&,const auto& raw) {
            auto p = PosDecode<PosRevotePolka>(raw);
            if (Choice(p) == Choice(v) && s.Live(p.signers.bits) >= c.quorum) polka = true;
        });
        // Unlike a round's certify vote (PrecommitDue), this one never leaves
        // before its step, however many prevotes are held.
        if (!own || !polka || !schedule.MayPrecommit(e.round,view.now)) return {};
    } else if ((!row.leader && (e.kind != PosSignKind::REVOTE_PREVOTE || !schedule.MayPrevote(e.round,view.now))) ||
               row.Choose() != e.block) return {};
    // The journal's precommit row is also the durable lock on (block,gen,round).
    auto bytes = journal.Record(e,active,retained,view.anchors,[&]() -> PosBytes {
        const auto raw = sign();
        if (row.leader) {
            auto n = PosDecode<PosRevoteNomination>(raw);
            if (!Nomination(s,n)) return {};
        } else {
            auto vote = PosDecode<PosRevoteVote>(raw);
            auto digest = precommit ? PosRevotePrecommitDigest : PosRevotePrevoteDigest;
            if (vote.member >= c.seats.size() || c.identities[vote.member] != e.staker ||
                !BlsVerifyIn(precommit ? BlsDomain::REVOTE_PRECOMMIT : BlsDomain::REVOTE_PREVOTE,
                    c.bls[vote.member],digest(genesis,e.height,e.scope,e.gen,e.round,e.block,e.root),vote.sig)) return {};
        }
        return raw;
    });
    if (bytes && precommit && !Precommit(s,PosDecode<PosRevoteVote>(*bytes),view.now,true)) return {};
    return bytes;
}

void PosFinalityEngine::ReleaseHolds(const PosCompetition& key, const uint256& block)
{
    for (auto it = holds.begin(); it != holds.end();) {
        const auto& k = it->first;
        if (k.first.first != key || k.second.second != block) {
            ++it;
            continue;
        }
        if (!stores.db.Erase(Key('v',k),true)) throw dbwrapper_error("cannot release voter hold");
        it = holds.erase(it);
    }
    for (auto it = collections.begin(); it != collections.end();) {
        if (it->second.value.block == block) it = collections.erase(it);
        else ++it;
    }
}

namespace {
std::map<uint16_t,PosBytes> Matching(const uint256& genesis, const PosLiveScope& s, const PosRevote& v,
                                      const std::vector<PosRevoteVote>& votes, bool precommit, PosBytes& bits)
{
    std::map<uint16_t,PosBytes> valid;
    bits = PosRoundBitfield(s.committee.seats.size());
    const auto domain = precommit ? BlsDomain::REVOTE_PRECOMMIT : BlsDomain::REVOTE_PREVOTE;
    const auto digest = (precommit ? PosRevotePrecommitDigest : PosRevotePrevoteDigest)(
        genesis,v.height,v.scope,v.gen,v.round,v.block,v.root);
    for (const auto& vote : votes) {
        const auto i = vote.member;
        if (i >= s.committee.seats.size() || valid.count(i) || s.excluded.count(s.committee.identities[i]) ||
            Choice(vote) != Choice(v) || !BlsVerifyIn(domain,s.committee.bls[i],digest,vote.sig)) continue;
        valid.emplace(i,vote.sig);
        PosBitfieldSet(bits,i);
    }
    return valid;
}
}

std::optional<PosRevotePolka> PosFinalityEngine::Prevotes(const PosLiveScope& s, const std::vector<PosRevoteVote>& votes)
{
    if (votes.empty()) return {};
    const auto& v = votes.front();
    if (!v.gen || PosCompetition{v.height,v.scope} != s.key || !Justified(s,v.gen,v.round,v.root)) return {};
    PosRevotePolka p;
    static_cast<PosRevote&>(p) = v;
    p.signers.count = s.committee.seats.size();
    const auto valid = Matching(genesis,s,v,votes,false,p.signers.bits);
    if (s.Live(p.signers.bits) < s.committee.quorum) return {};
    std::vector<PosBytes> shares;
    for (const auto& item : valid) shares.push_back(item.second);
    auto aggregate = BlsAggregate(shares);
    if (!aggregate) return {};
    p.sig = *aggregate;
    if (!Polka(s,p)) return {};
    return p;
}

bool PosFinalityEngine::CatchUp(const PosLiveScope& s, int64_t now, const PosRevote& v,
    const std::optional<PosRevoteNomination>& nomination, const std::vector<PosRevoteVote>& votes, bool precommits)
{
    auto& clock = clocks[s.key];
    const auto d = Decision(s);
    if (!synced || !d.Unresolved() || d.conflict != clock.generation || v.gen != d.conflict+1 ||
        !d.candidates.count(v.block) || PosCompetition{v.height,v.scope} != s.key ||
        !Justified(s,v.gen,v.round,v.root)) return false;
    const bool nominated = nomination && Choice(*nomination) == Choice(v) && Nomination(s,*nomination);
    bool polka = false;
    Each<uint256,PosBytes>(stores.db,Key('p',s.key),[&](const auto&,const auto& raw) {
        auto p = PosDecode<PosRevotePolka>(raw);
        if (Choice(p) == Choice(v) && s.Live(p.signers.bits) >= s.committee.quorum) polka = true;
    });
    PosBytes bits;
    Matching(genesis,s,v,votes,precommits,bits);
    return clock.Jump(now,v.round,nominated,polka,s.Live(bits),s.total-s.committee.quorum+1);
}

bool PosFinalityEngine::VerifyVote(const PosLiveScope& s, const PosRevoteVote& v, bool pc, PosSignatureCheck check) const
{
    auto* b = history(v.block);
    if (!b || !b->pprev || !Linked(b,s,b->pprev->GetBlockHash()) || !v.gen ||
        PosCompetition{v.height,v.scope} != s.key || v.member >= s.committee.seats.size() ||
        s.excluded.count(s.committee.identities[v.member]) || !Justified(s,v.gen,v.round,v.root)) return false;
    const auto digest = pc ? PosRevotePrecommitDigest : PosRevotePrevoteDigest;
    return check(BlsVerifyIn(pc ? BlsDomain::REVOTE_PRECOMMIT : BlsDomain::REVOTE_PREVOTE,
        s.committee.bls[v.member],digest(genesis,v.height,v.scope,v.gen,v.round,v.block,v.root),v.sig));
}
