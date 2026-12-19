// Distributed under the MIT software license, see COPYING.
#include <pos_finality_engine.h>

#include <hash.h>
#include <pos_round_nominate.h>
#include <vrf.h>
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

bool Eligible(const PosLiveScope& s, const CPubKey& key, uint32_t round, const PosBytes& proof)
{
    if (!round || !s.committee.IsEligibleLeader(key)) return false;
    uint64_t total = 0;
    for (const auto& entry : s.committee.leader_weights) if (PosIsEligibleStake(entry.second)) total += entry.second;
    uint256 beta;
    const auto alpha = PosRoundVrfAlpha(ComputePosSeed(s.anchor, s.key.first), round);
    return total && VrfVerify(key, alpha, proof, beta) &&
        PosRoundProposerEligible(PosRoundProposerScore(beta, s.committee.GetLeaderWeight(key), total));
}

bool Linked(const CBlockIndex* b, const PosLiveScope& s, const uint256& parent)
{
    return b && b->pprev && b->nHeight == int(s.key.first) && !IsEscapeBlock(b) &&
        b->pprev->GetBlockHash() == parent && PosScopeParent(b->pprev)->GetBlockHash() == s.key.second;
}

bool Aggregate(const PosLiveScope& s, const PosBytes& bits, BlsDomain domain, const uint256& digest, const PosBytes& sig)
{
    std::vector<PosBytes> keys;
    for (size_t i = 0; i < s.committee.bls.size(); ++i) {
        if (PosBitfieldTest(bits,i)) keys.push_back(s.committee.bls[i]);
    }
    return bits.size() == (s.committee.seats.size()+7)/8 && PosBitfieldPopcount(bits) == int(keys.size()) &&
        std::set<PosBytes>(keys.begin(),keys.end()).size() == keys.size() &&
        BlsFastAggregateVerifyIn(domain, keys, digest, sig);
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
        const auto prior = lookup(scope->GetAncestor(it->first-1)->GetBlockHash());
        if (!prior || prior->height != it->first) throw dbwrapper_error("missing carry committee");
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
    const auto* base = PosScopeParent(&parent);
    const auto c = lookup(parent.GetBlockHash());
    if (!c || c->height != parent.nHeight+1 || c->parent != parent.GetBlockHash() || !PosFinalityActiveAt(c->height))
        throw dbwrapper_error("missing finality committee");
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
    for (auto& [block,b] : result.candidates) {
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

bool PosFinalityEngine::CheckFinal(const PosFinalSig& f, const CPubKey* id) const
{
    auto b = history(f.block);
    if (!b || !b->pprev || b->pprev->GetBlockHash() != f.parent || !PosFinalityActiveAt(f.height) ||
        b->nHeight != int(f.height) || b->finality_epoch != f.epoch || IsEscapeBlock(b)) return false;
    const auto c = lookup(f.parent);
    return c && c->height == b->nHeight && f.member < c->bls.size() && f.member < c->identities.size() &&
        (!id || c->identities[f.member] == *id) && BlsVerifyIn(BlsDomain::FINAL,c->bls[f.member],
            PosFinalSigDigest(genesis,f.height,f.epoch,f.block),f.sig);
}

bool PosFinalityEngine::Evidence(const PosLiveScope& s, const PosEvidenceRecord& e,
    const PosFinalityJournal::Incomparable& relate, const std::optional<PosHeaderPair>& pair,
    const std::string& peer, int64_t now)
{
    if (e.height != s.key.first) return false;
    const auto& c = s.committee;
    auto parent = [&](const uint256& hash) {
        auto p = history(hash);
        return p && p->nHeight+1 == c.height && PosScopeParent(p)->GetBlockHash() == s.key.second;
    };
    auto verify = [&](const auto& v, BlsDomain domain, const uint256& digest) {
        return v.member < c.identities.size() && c.identities[v.member] == e.staker &&
            BlsVerifyIn(domain,c.bls[v.member],digest,v.sig);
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
                    if (!parent(v.parent) || !verify(v,v.Domain(),v.Digest(genesis))) return false;
                } else {
                    auto v = PosDecode<PosRevoteVote>(*raw);
                    auto digest = pc ? PosRevotePrecommitDigest : PosRevotePrevoteDigest;
                    if (v.scope != s.key.second || !verify(v,pc ? BlsDomain::REVOTE_PRECOMMIT : BlsDomain::REVOTE_PREVOTE,
                        digest(genesis,v.height,v.scope,v.gen,v.round,v.block,v.root))) return false;
                }
            }
        } else if (e.type == 4) {
            auto a = PosDecode<PosFinalSig>(e.first);
            auto b = PosDecode<PosFinalSig>(e.second);
            if (!relate || !CheckFinal(a,&e.staker) || !CheckFinal(b,&e.staker)) return false;
            auto x = history(a.block), y = history(b.block);
            if (x->GetAncestor(y->nHeight) == y || y->GetAncestor(x->nHeight) == x ||
                PosEscapeReleases(*x,*y,nullptr) || PosEscapeReleases(*y,*x,nullptr)) return false;
            for (auto verdict : {relate(*x,*y),relate(*y,*x)}) {
                if (verdict.first == PosFinalityJournal::Standing::UNDECIDED ||
                    verdict.second != PosAnchorRelation::COMPARABLE) return false;
            }
        } else if (e.first.size() <= 104) {
            if (!pair || pair->ev_id != e.Id()) return false;
            PosEncode(*pair);
            const auto g = pair->gen, r = pair->round;
            auto header = [&](const PosBytes& raw, const PosHeaderTail& t) {
                const auto stub = PosDecode<PosHeaderStub>(raw);
                const auto b = history(t.block);
                if (!Linked(b,s,t.parent)) return false;
                if (g) {
                    if (c.identities[s.Leader(genesis,g,r)] != e.staker) return false;
                } else if (r) {
                    if (!Eligible(Scope(*b->pprev),e.staker,r,pair->vrf)) return false;
                } else {
                    if (b->trimmed()) return false;
                    auto parts = ParsePosBlockChallenge(b->get_proof().challenge);
                    if (!parts || parts->leader != e.staker) return false;
                }
                const auto digest = g ? PosRevoteCertHdrDigest(genesis,e.height,s.key.second,g,r,t.block,t.root,t.bits,t.sig)
                                      : PosQuorumCertHdrDigest(genesis,e.height,t.parent,r,t.block,t.bits,t.sig);
                return digest == stub.digest && e.staker.Verify(digest,stub.sig);
            };
            if (!header(e.first,pair->first) || !header(e.second,pair->second)) return false;
        } else {
            bool ordinary = false, revote = false;
            try {
                auto a = PosDecode<PosNominationStub>(e.first), b = PosDecode<PosNominationStub>(e.second);
                auto valid = [&](const auto& n) {
                    return parent(n.parent) && n.height == e.height && Eligible(Scope(*history(n.parent)),e.staker,n.round,n.vrf) &&
                        e.staker.Verify(PosNominateDigest(genesis,n.height,n.parent,n.round,n.block,n.vr),n.sig);
                };
                ordinary = a.parent == b.parent && a.round == b.round && (a.block != b.block || a.vr != b.vr) && valid(a) && valid(b);
            } catch (const std::ios_base::failure&) {}
            try {
                auto a = PosDecode<PosRevoteNomination>(e.first), b = PosDecode<PosRevoteNomination>(e.second);
                auto valid = [&](const auto& n) {
                    return n.height == e.height && n.scope == s.key.second && n.member == s.Leader(genesis,n.gen,n.round) &&
                        c.identities[n.member] == e.staker && e.staker.Verify(
                            PosRevoteNominateDigest(genesis,n.height,n.scope,n.gen,n.round,n.block,n.vr,n.root),n.sig);
                };
                revote = a.gen == b.gen && a.round == b.round && (a.block != b.block || a.vr != b.vr || a.root != b.root) &&
                         valid(a) && valid(b);
            } catch (const std::ios_base::failure&) {}
            if (ordinary == revote) return false;
        }
    } catch (const std::ios_base::failure&) { return false; }
    if (!stores.evidence.Put(e,false,peer,now,pair)) return false;
    Recount(e.height);
    return true;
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

bool PosFinalityEngine::CheckCitation(const PosLiveScope& s, const PosCitation& x) const
{
    auto b = history(x.block);
    const auto& q = x.cert;
    if (!Linked(b,s,x.parent) || s.Weight(q.bitfield,s.carry) < s.committee.quorum ||
        s.Weight(q.bitfield,{}) != q.seats || !Justified(s,q.gen,q.round,q.root)) return false;
    const auto h = s.key.first;
    if (!q.gen) {
        if (b->trimmed()) return false;
        auto header = b->GetBlockHeader();
        header.proof.pos_witness = x.witness;
        const auto c = lookup(x.parent);
        return c && header.GetHash() == x.block && PosVerifyFinalCertificate(header,b->pprev,q,*c,genesis,false);
    }
    const auto leader = s.Leader(genesis,q.gen,q.round);
    return s.committee.identities[leader].Verify(PosRevoteCertHdrDigest(genesis,h,s.key.second,q.gen,q.round,
        x.block,q.root,q.bitfield,q.agg_sig),q.leader_sig) && Aggregate(s,q.bitfield,BlsDomain::REVOTE_PRECOMMIT,
        PosRevotePrecommitDigest(genesis,h,s.key.second,q.gen,q.round,x.block,q.root),q.agg_sig);
}

bool PosFinalityEngine::Conflict(const PosLiveScope& s, const PosConflictProof& p)
{
    if (PosCompetition{p.height,p.scope} != s.key) return false;
    try { PosEncode(p); } catch (const std::ios_base::failure&) { return false; }
    for (const auto& x : p.citations) if (!CheckCitation(s,x)) return false;
    if (p.type == PosColdConflict::VOID_PROOF &&
        (s.Live(p.citations.front().cert.bitfield) >= s.committee.quorum ||
         !stores.evidence.ValidateVoidRefs(p,s.committee,s.carry))) return false;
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

bool PosFinalityEngine::Certificate(const PosLiveScope& s, const PosRoundCertMsg& msg)
{
    if (msg.height != s.key.first || msg.cert.form == PosRoundCertForm::ESCAPE) return false;
    try { PosEncode(msg); } catch (const std::ios_base::failure&) { return false; }
    if (!CheckCitation(s,{msg.parent,msg.block,msg.cert,msg.witness})) return false;
    if (msg.cert.gen) {
        const auto* b = history(msg.block);
        if (b->trimmed()) return false;
        auto header = b->GetBlockHeader();
        header.proof.pos_witness.clear();
        if (!PosVerifyFinalCertificate(header,b->pprev,msg.cert,
            Scope(*b->pprev).committee,genesis,false)) return false;
    }
    return Admit(s,msg);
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
            if (f.height < *heights.begin()) return false;
            while (!signatures.empty() && signatures.begin()->first.first == *heights.begin()) signatures.erase(signatures.begin());
        }
        auto rank = [&](const Slot& k) {
            auto* b = history(k.second);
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
        signatures.emplace(slot,std::make_pair(f.parent,PosMemberBits{uint16_t(s.committee.seats.size()),{}}));
    }
    PosBitfieldSet(signatures.at(slot).second.bits,f.member);
    return true;
}

bool PosFinalityEngine::Signature(const PosFinalSig& f)
{
    if (!CheckFinal(f)) return false;
    auto s = Scope(*history(f.parent));
    if (!KeepSignature(s,f)) return false;
    const auto& c = s.committee;
    if (!stores.evidence.AddSignature(s.key.second,c.identities[f.member],f)) return false;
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
    const auto id = Hash(PosEncode(p));
    if (polkas.count(id)) return false;
    std::set<uint32_t> heights, rounds;
    std::set<uint256> scopes;
    std::vector<uint256> same;
    for (const auto& [hash,q] : polkas) {
        heights.insert(q.height);
        if (p.height != q.height) continue;
        scopes.insert(q.scope);
        if (p.scope != q.scope) continue;
        rounds.insert(q.round);
        if (p.round == q.round) same.push_back(hash);
    }
    auto evict = [&](auto predicate) {
        for (auto it = polkas.begin(); it != polkas.end();) {
            if (predicate(it->second)) it = polkas.erase(it);
            else ++it;
        }
    };
    if (!heights.count(p.height) && heights.size() == 16) {
        if (p.height < *heights.begin()) return false;
        evict([&](const auto& q){return q.height == *heights.begin();});
    }
    if (!scopes.count(p.scope) && scopes.size() == 4) {
        if (*scopes.rbegin() < p.scope) return false;
        evict([&](const auto& q){return q.height == p.height && q.scope == *scopes.rbegin();});
    }
    if (!rounds.count(p.round) && rounds.size() == 8) {
        if (p.round < *rounds.begin()) return false;
        evict([&](const auto& q){return q.height == p.height && q.scope == p.scope && q.round == *rounds.begin();});
    }
    if (same.size() == 4) {
        auto d = Decision(s);
        auto lower = [&](const auto& x,const auto& y) {
            auto a = std::make_pair(x.gen,d.candidates[x.block].signatures);
            auto b = std::make_pair(y.gen,d.candidates[y.block].signatures);
            return a < b || (a == b && y.block < x.block);
        };
        auto worst = *std::min_element(same.begin(),same.end(),[&](const auto& a,const auto& b){
            return lower(polkas.at(a),polkas.at(b));
        });
        if (!lower(polkas.at(worst),p)) return false;
        polkas.erase(worst);
    }
    polkas.emplace(id,p);
    return true;
}

bool PosFinalityEngine::Polka(const PosLiveScope& s, const PosRevotePolka& p)
{
    const auto* b = history(p.block);
    if (!p.gen || PosCompetition{p.height,p.scope} != s.key || !b || !b->pprev ||
        !Linked(b,s,b->pprev->GetBlockHash()) || !Justified(s,p.gen,p.round,p.root) ||
        p.signers.count != s.committee.seats.size() || s.Live(p.signers.bits) < s.committee.quorum ||
        !Aggregate(s,p.signers.bits,BlsDomain::REVOTE_PREVOTE,
            PosRevotePrevoteDigest(genesis,p.height,p.scope,p.gen,p.round,p.block,p.root),p.sig)) return false;
    if (!KeepPolka(s,p)) return false;
    const auto bytes = PosEncode(p);
    return stores.db.Write(Key('p',std::make_pair(s.key,Hash(bytes))),bytes,true);
}
