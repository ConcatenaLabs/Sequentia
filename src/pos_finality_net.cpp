// Distributed under the MIT software license, see COPYING.
#include <pos_finality_net.h>
#include <pos_finality_forkchoice.h>
#include <chainparams.h>
#include <hash.h>
#include <node/blockstorage.h>
#include <util/system.h>
#include <validation.h>
#include <variant>

namespace {
using namespace NetMsgType;
using Result = PosNetworkResult;
using Packet = std::pair<std::string,PosBytes>;
struct Output {
    std::vector<Packet> direct, flood;
    bool reconcile{false};
    void Send(CConnman& conn, CNode* source) const
    {
        auto push = [&](CNode* node, const auto& list) {
            for (const auto& [type,data] : list) {
                CSerializedNetMsg msg;
                msg.m_type = type;
                msg.data = data;
                conn.PushMessage(node,std::move(msg));
            }
        };
        if (source) push(source,direct);
        if (!flood.empty()) conn.ForEachNode([&](CNode* node){
            if (node != source) push(node,flood);
        });
    }
};

template<typename Page> struct Server {
    std::optional<PosSnapshot<Page>> snapshot;
    PosBytes filter;
    decltype(Page::next) next{};
    int64_t start{0};
    size_t pages{0};
    template<typename Request,typename Factory>
    Page Serve(const Request& request, const decltype(next)& cursor, int64_t now, Factory create)
    {
        if (now-start >= 10000) { start = now; pages = 0; }
        if (++pages > 256) throw std::runtime_error("page quota");
        if (cursor == decltype(next){}) {
            snapshot.emplace(create());
            filter = PosEncode(request);
        } else if (!snapshot || cursor != next || filter != PosEncode(request)) {
            throw std::runtime_error("discontinuous finality cursor");
        }
        auto page = snapshot->Read(cursor);
        next = page.next;
        if (!page.more_available) snapshot.reset();
        return page;
    }
};

using Request = std::variant<GetPosEvMsg,GetPosConfMsg,GetPosFSigsMsg>;
struct Walk {
    uint256 tip;
    std::deque<Request> tasks;
    std::set<PosIdentity> seen;
    std::map<uint32_t,size_t> counts;
    std::map<PosCompetition,std::map<std::pair<uint32_t,uint256>,PosConflictProof>> pending;
    std::set<uint256> fetching;
    int64_t deadline{0}, batch{0}, retry{0}, started{0};
    unsigned pages{0};
    bool done{false};
    void Fail(int64_t now)
    {
        *this = Walk{};
        retry = now+5000;
    }
};

size_t Required()
{
    if (!PosRoundTestSignerAllowed(Params().NetworkIDString())) return 2;
    return std::clamp<size_t>(gArgs.GetArgs("-connect").size()+gArgs.GetArgs("-addnode").size(),1,2);
}

template<typename Page,typename Cursor,typename KeyFn>
void Continuity(const Page& page,const Cursor& cursor,KeyFn key)
{
    if (cursor != Cursor{} && (page.rows.empty() || key(page.rows.front()) != cursor))
        throw std::runtime_error("mismatched first key");
}

struct Connection {
    Walk walk;
    Server<PosEvSync> ev;
    Server<PosConfSync> conf;
    Server<PosFSigSync> sig;
    std::map<uint256,PosHeaderPair> pairs;
    std::map<uint256,PosEvidenceRecord> waiting;
};
template<typename K> auto Key(uint8_t tag,const K& k) { return std::make_pair(tag,k); }
bool Detached(const PosEvidenceRecord& e) { return e.type == 5 && e.first.size() <= 104; }

PosFinalityJournal::AnchorVerdict Relate(const CBlockIndex& a, const CBlockIndex& b)
{
    using Standing = PosFinalityJournal::Standing;
    auto status = CheckMainchainAnchorsStandingFresh({{a.m_anchor_height,a.m_anchor_hash},
                                                     {b.m_anchor_height,b.m_anchor_hash}},1000);
    if (status.size() != 2 || status[0] == AnchorStanding::Unknown || status[1] == AnchorStanding::Unknown)
        return {Standing::UNDECIDED,PosAnchorRelation::UNKNOWN};
    if (status[0] == AnchorStanding::Standing && status[1] == AnchorStanding::Standing)
        return {Standing::STANDING,PosAnchorRelation::COMPARABLE};
    return {status[0] == AnchorStanding::Standing ? Standing::STANDING : Standing::REPLACED,
            PosSigningAnchorRelate()(a.m_anchor_height,a.m_anchor_hash,b.m_anchor_height,b.m_anchor_hash)};
}
using RoundKey = std::tuple<PosCompetition,uint32_t,uint32_t,uint256,uint256>;
RoundKey Round(const PosRevote& v) { return {{v.height,v.scope},v.gen,v.round,v.block,v.root}; }
struct Ballots {
    std::optional<PosRevoteNomination> nomination;
    std::vector<PosRevoteVote> prevotes, precommits;
};
} // namespace

bool PosFinalityCommand(const std::string& cmd)
{
    static const std::set<std::string> commands{POSFINALSIG,POSFINPROOF,POSREVNOM,POSREVPREV,POSREVPREC,
        POSREVPOLKA,POSCONFPRF,POSCONFSYNC,POSRNDCERT,POSEVIDENCE,GETPOSEV,POSEVSYNC,GETPOSCONF,
        GETPOSFSIGS,POSFSIGSYNC,POSHDRPAIR};
    return commands.count(cmd);
}

/** One instance per chainstate manager. All transitions under cs_main.
 * Network sends and chain activation take place after dropping cs_main. */
struct PosFinalityNetwork {
    ChainstateManager& manager;
    CChain& chain;
    PosFinalityStores& stores;
    const uint256 genesis;
    PosFinalityEngine engine;
    std::map<NodeId,Connection> peers;
    std::map<RoundKey,Ballots> rounds;
    std::map<uint256,std::pair<PosEvidenceRecord,std::string>> deferred;
    PosHeaderFailures failures, variants;
    int64_t last_retry{0};
    explicit PosFinalityNetwork(ChainstateManager& m)
        : manager(m), chain(m.ActiveChain()), stores(m.FinalityStores()), genesis(Params().GetConsensus().hashGenesisBlock),
          engine(stores,genesis,[this](const auto& h){return Block(h);},chain) {}

    const CBlockIndex* Block(const uint256& h) const
    {
        const auto* b = manager.m_blockman.LookupBlockIndex(h);
        return b && b->IsValid(BLOCK_VALID_TRANSACTIONS) ? b : nullptr;
    }

    PosLiveScope Scope(uint32_t height, const uint256& actual = {}) const
    {
        if (!PosFinalityActiveAt(height) || height > INT_MAX) throw std::runtime_error("inactive height");
        auto* p = actual.IsNull() ? chain[int(height)-1] : Block(actual);
        if (!p || p->nHeight+1 != int(height)) throw std::runtime_error("unknown parent");
        return engine.Scope(*p);
    }

    void Serve(Connection& peer, const std::string& cmd, Span<const unsigned char> bytes, int64_t now, Output& out)
    {
        if (cmd == GETPOSEV) {
            auto r = PosDecode<GetPosEvMsg>(bytes);
            if (!PosFinalityActiveAt(r.from)) return;
            auto cursor = std::make_pair(r.cursor_height,r.cursor_id);
            r.cursor_height = 0;
            r.cursor_id.SetNull();
            auto page = peer.ev.Serve(r,cursor,now,[&] {
                std::map<uint32_t,PosExcluded> members;
                return stores.evidence.Snapshot(r,[&](const PosIdentity& pair){
                    const auto h = pair.second;
                    if (h > uint32_t(chain.Height()+1)) return false;
                    if (!members.count(h)) {
                        const auto s = Scope(h);
                        members[h].insert(s.committee.identities.begin(),s.committee.identities.end());
                    }
                    return bool(members[h].count(pair.first));
                });
            });
            for (const auto& e : page.rows) if (Detached(e)) {
                PosBytes pair;
                if (!stores.db.Read(Key('T',e.Identity()),pair) || PosDecode<PosHeaderPair>(pair).ev_id != e.Id())
                    throw std::runtime_error("missing header pair");
                out.direct.emplace_back(POSHDRPAIR,std::move(pair));
            }
            out.direct.emplace_back(POSEVSYNC,PosEncode(page));
        } else if (cmd == GETPOSCONF) {
            auto r = PosDecode<GetPosConfMsg>(bytes);
            if (!PosFinalityActiveAt(r.height)) return;
            auto cursor = std::make_pair(r.cursor_gen,r.cursor_root);
            r.cursor_gen = 0;
            r.cursor_root.SetNull();
            auto page = peer.conf.Serve(r,cursor,now,[&]{return stores.evidence.Snapshot(r);});
            out.direct.emplace_back(POSCONFSYNC,PosEncode(page,genesis));
        } else {
            auto r = PosDecode<GetPosFSigsMsg>(bytes);
            if (!PosFinalityActiveAt(r.height)) return;
            auto cursor = std::make_pair(r.cursor_block,r.start_member);
            r.start_member = 0;
            r.cursor_block.SetNull();
            auto page = peer.sig.Serve(r,cursor,now,[&]{return stores.evidence.Snapshot(r);});
            out.direct.emplace_back(POSFSIGSYNC,PosEncode(page));
        }
    }

    void Changed(const PosLiveScope& s, int64_t before, int64_t now, Output& out)
    {
        out.reconcile = true;
        if (stores.certs.Conflict(s.key) <= before) return;
        engine.Clock(s,now,{now,PosRoundWindowMs()*1000});
        if (auto proof = engine.Preferred(s)) out.flood.emplace_back(POSCONFPRF,PosEncode(*proof));
    }

    bool Evidence(Connection& peer, const PosEvidenceRecord& e, const std::string& ip, int64_t now, Output& out, bool sync)
    {
        auto s = Scope(e.height);
        std::optional<PosHeaderPair> pair;
        if (Detached(e)) {
            auto it = peer.pairs.find(e.Id());
            if (it == peer.pairs.end()) {
                if (!sync && peer.waiting.size() < 64) peer.waiting.emplace(e.Id(),e);
                return false;
            }
            pair = it->second;
            peer.pairs.erase(it);
        }
        auto before = stores.certs.Conflict(s.key);
        auto result = engine.Evidence(s,e,Relate,pair,ip,now/1000);
        if (result == PosEvidenceResult::Deferred && deferred.size() < 256)
            deferred.emplace(e.Id(),std::make_pair(e,ip));
        if (result != PosEvidenceResult::Accepted) {
            return sync && stores.evidence.Get(e.Identity()) &&
                engine.Evidence(s,e,Relate,pair,{},0,true) == PosEvidenceResult::Accepted;
        }
        if (pair) out.flood.emplace_back(POSHDRPAIR,PosEncode(*pair));
        out.flood.emplace_back(POSEVIDENCE,PosEncode(e));
        Changed(Scope(e.height),before,now,out);
        return true;
    }

    bool Conflict(Connection& peer, const PosConflictProof& p, const std::string& ip, int64_t now, Output& out)
    {
        if (p.citations.empty()) return false;
        for (const auto& e : p.records) if (!Evidence(peer,e,ip,now,out,true)) return false;
        auto s = Scope(p.height,p.citations.front().parent);
        auto before = stores.certs.Conflict(s.key);
        if (!engine.Conflict(s,p)) return stores.db.Exists(Key('D',p.Key(genesis).second)) && engine.VerifyConflict(s,p);
        if (before >= p.gen) out.flood.emplace_back(POSCONFPRF,PosEncode(p));
        Changed(s,before,now,out);
        return true;
    }

    Result Signature(const PosFinalSig& f, Output& out)
    {
        auto* b = Block(f.block);
        if (!b || !b->pprev || !PosRoundCommitteeOf(f.parent)) return Result::DROP;
        if (!engine.CheckFinal(f)) return Result::BAD_SIGNATURE;
        auto s = Scope(f.height,f.parent);
        auto k = Key('S',std::make_pair(s.key,std::make_pair(f.block,s.committee.identities[f.member])));
        if (stores.db.Exists(k)) return Result::VERIFIED;
        const bool known = bool(stores.final.Get(f.block));
        if (!engine.Signature(f)) return Result::DROP;
        out.flood.emplace_back(POSFINALSIG,PosEncode(f));
        if (!known) {
            if (auto proof = stores.final.Get(f.block)) out.flood.emplace_back(POSFINPROOF,PosEncode(*proof));
        }
        out.reconcile = true;
        return Result::VERIFIED;
    }

    Result Proof(const PosFinalProof& p, Output& out)
    {
        auto* b = Block(p.block);
        if (!b || !b->pprev || p.chain.distance > b->nHeight ||
            b->GetAncestor(b->nHeight-p.chain.distance)->GetBlockHash() != p.chain.ancestor) return Result::DROP;
        auto c = PosRoundCommitteeOf(p.parent);
        if (!c || stores.final.Get(p.block)) return Result::DROP;
        if (!PosVerifyFinalProof(p,b,*c,genesis)) return Result::BAD_SIGNATURE;
        if (!stores.final.Put(p)) throw dbwrapper_error("cannot retain proof");
        out.flood.emplace_back(POSFINPROOF,PosEncode(p));
        out.reconcile = true;
        return Result::VERIFIED;
    }

    void DetectHeader(Connection& peer, const PosLiveScope& s, const PosRoundCertMsg& m,
                      const std::string& ip, int64_t now, Output& out)
    {
        const auto& c = m.cert;
        CPubKey leader;
        PosBytes vrf;
        if (c.gen) leader = s.committee.identities.at(s.Leader(genesis,c.gen,c.round));
        else if (c.round) {
            leader = CPubKey(m.witness.begin(),m.witness.begin()+33);
            vrf.assign(m.witness.begin()+33,m.witness.end());
        } else {
            auto parts = ParsePosBlockChallenge(Block(m.block)->get_proof().challenge);
            if (!parts) return;
            leader = parts->leader;
        }
        const auto slot = Key('j',std::make_pair(std::make_pair(s.key,leader),PosCoordinate{c.gen,c.round}));
        PosBytes previous;
        if (!stores.db.Read(slot,previous)) {
            if (stores.db.Exists(slot) || !stores.db.Write(slot,PosEncode(m),true))
                throw dbwrapper_error("cannot retain signed header");
            return;
        }
        auto old = PosDecode<PosRoundCertMsg>(previous);
        auto stub = [&](const auto& msg) {
            const auto& q = msg.cert;
            auto digest = q.gen ? PosRevoteCertHdrDigest(genesis,msg.height,s.key.second,q.gen,q.round,
                msg.block,q.root,q.bitfield,q.agg_sig) :
                PosQuorumCertHdrDigest(genesis,msg.height,msg.parent,q.round,msg.block,q.bitfield,q.agg_sig);
            return PosEncode(PosHeaderStub{digest,q.leader_sig});
        };
        auto tail = [](const auto& v) {
            return PosHeaderTail{v.parent,v.block,v.cert.root,v.cert.bitfield,v.cert.agg_sig};
        };
        PosEvidenceRecord e{5,m.height,leader,stub(old),stub(m)};
        if (PosDecode<PosHeaderStub>(e.first).digest == PosDecode<PosHeaderStub>(e.second).digest) return;
        PosHeaderPair pair{{},c.gen,c.round,vrf,tail(old),tail(m)};
        if (Hash(e.second) < Hash(e.first)) {
            std::swap(pair.first,pair.second);
            std::swap(e.first,e.second);
        }
        pair.ev_id = e.Id();
        peer.pairs[pair.ev_id] = pair;
        Evidence(peer,e,ip,now,out,false);
    }

    Result Certificate(Connection& peer,const PosRoundCertMsg& m,const std::string& ip,int64_t now,Output& out)
    {
        auto s = Scope(m.height,m.parent);
        if (!engine.VerifyCertificate(s,m)) return Result::DROP;
        DetectHeader(peer,s,m,ip,now,out);
        s = Scope(m.height,m.parent);
        auto before = stores.certs.Conflict(s.key);
        if (engine.Certificate(s,m)) {
            out.flood.emplace_back(POSRNDCERT,PosEncode(m));
            Changed(s,before,now,out);
        }
        return Result::VERIFIED;
    }

    Result Revote(const std::string& cmd, Span<const unsigned char> data, int64_t now, Output& out)
    {
        std::optional<PosRevoteNomination> nomination;
        std::optional<PosRevotePolka> polka;
        PosRevoteVote vote;
        PosRevote v;
        if (cmd == POSREVNOM) v = *(nomination = PosDecode<PosRevoteNomination>(data));
        else if (cmd == POSREVPOLKA) v = *(polka = PosDecode<PosRevotePolka>(data));
        else v = vote = PosDecode<PosRevoteVote>(data);
        auto* b = Block(v.block);
        if (!b || !b->pprev || int(v.height) != b->nHeight) return Result::DROP;
        auto s = Scope(v.height,b->pprev->GetBlockHash());
        auto d = engine.Decision(s);
        if (v.scope != s.key.second || !d.Unresolved() || d.conflict+1 != v.gen ||
            !d.candidates.count(v.block)) return Result::DROP;
        const bool pc = cmd == POSREVPREC;
        auto& clock = engine.Clock(s,now,{now,PosRoundWindowMs()*1000});
        if (nomination) {
            if (!engine.Nomination(s,*nomination)) return Result::DROP;
        } else if (polka) {
            if (!engine.Polka(s,*polka)) return Result::DROP;
            out.reconcile = true;
        } else if (!engine.VerifyVote(s,vote,pc)) return Result::DROP;
        auto key = Round(v);
        if (rounds.size() >= 128 && !rounds.count(key)) rounds.erase(rounds.begin());
        auto& pool = rounds[key];
        auto& votes = pc ? pool.precommits : pool.prevotes;
        if (nomination) {
            if (pool.nomination) return Result::DROP;
            pool.nomination = nomination;
        } else if (!polka) {
            if (std::any_of(votes.begin(),votes.end(),[&](const auto& x){return x.member == vote.member;}))
                return Result::DROP;
            if (pc && !engine.Precommit(s,vote,now,false)) return Result::DROP;
            votes.push_back(vote);
        }
        if (clock.running && clock.schedule.At(now).round < v.round)
            engine.CatchUp(s,now,v,nomination,votes,pc);
        out.flood.emplace_back(cmd,PosBytes(data.begin(),data.end()));
        if (cmd == POSREVPREV) {
            if (auto p = engine.Prevotes(s,votes)) {
                out.flood.emplace_back(POSREVPOLKA,PosEncode(*p));
                out.reconcile = true;
            }
        }
        return Result::VERIFIED;
    }

    bool healthy{true};
    bool Enough() const
    {
        size_t count = 0;
        for (const auto& [id,peer] : peers) if (peer.walk.done) ++count;
        return count >= Required();
    }

    void Restore()
    {
        stores.startup_synced = false;
        std::unique_ptr<CDBIterator> it(stores.db.NewIterator());
        for (it->Seek(uint8_t{'L'});it->Valid();it->Next()) {
            uint8_t tag;
            if (!it->GetKey(tag) || tag != 'L') break;
            std::pair<uint8_t,CPubKey> k;
            PosFinalityEntry entry;
            if (!it->GetKey(k) || !it->GetValue(entry) || entry.staker != k.second || entry.kind != PosSignKind::FINAL_SIG)
                throw dbwrapper_error("invalid finality journal");
            auto f = PosDecode<PosFinalSig>(entry.bytes);
            if (!engine.CheckFinal(f,&entry.staker) || f.block != entry.block || f.parent != entry.parent ||
                entry.scope != PosScopeParent(Block(f.parent))->GetBlockHash())
                throw dbwrapper_error("invalid local finality signature");
            auto index = Key('S',std::make_pair(PosCompetition{f.height,entry.scope},std::make_pair(f.block,entry.staker)));
            PosBytes saved;
            if (stores.db.Exists(index)) {
                if (!stores.db.Read(index,saved) || saved != entry.bytes) throw dbwrapper_error("inconsistent signature index");
            } else if (!stores.evidence.AddSignature(entry.scope,entry.staker,f)) {
                throw dbwrapper_error("cannot restore signature");
            }
        }
    }

    void Start(Walk& w,int64_t now)
    {
        w = Walk{};
        w.started = now;
        w.tip = chain.Tip()->GetBlockHash();
        const int end = chain.Height()+1;
        for (int h = std::max(g_pos_finality_height,chain.Height()-g_pos_exclusion_heights); h <= end;) {
            GetPosEvMsg request;
            request.from = h;
            request.to = std::min(h+99,end);
            w.tasks.emplace_back(request);
            h = request.to+1;
        }
        auto& view = PosCurrentFork(manager);
        std::set<PosCompetition> scopes;
        for (int h = end; h >= g_pos_finality_height; --h) {
            auto* p = chain[h-1];
            if (h < end && view.IsBlockPosFinal(*chain[h],chain)) break;
            scopes.emplace(h,PosScopeParent(p)->GetBlockHash());
        }
        std::unique_ptr<CDBIterator> it(stores.db.NewIterator());
        for (it->Seek(uint8_t{'G'});it->Valid();it->Next()) {
            std::pair<uint8_t,PosCompetition> k;
            if (!it->GetKey(k) || k.first != 'G') break;
            auto [h,scope] = k.second;
            if (h <= uint32_t(end) && PosFinalityActiveAt(h) &&
                PosScopeParent(chain[h-1])->GetBlockHash() == scope && engine.Decision(Scope(h)).Unresolved())
                scopes.insert(k.second);
        }
        for (const auto& k : scopes) {
            GetPosConfMsg request;
            request.height = k.first;
            request.scope = k.second;
            w.tasks.emplace_back(request);
        }
        for (const auto& k : scopes) {
            GetPosFSigsMsg request;
            request.height = k.first;
            request.scope = k.second;
            w.tasks.emplace_back(request);
        }
    }

    void Resolve(Connection& peer, const PosCompetition& key, const std::string& ip,int64_t now,Output& out)
    {
        auto& w = peer.walk;
        auto& pending = w.pending[key];
        while (!pending.empty()) {
            auto& proof = pending.begin()->second;
            for (const auto& x : proof.citations) {
                if (!x.cert.gen || stores.db.Exists(Key('D',x.cert.root))) continue;
                if (w.fetching.size() >= 256 || !w.fetching.insert(x.cert.root).second)
                    throw std::runtime_error("unresolved conflict dependency");
                GetPosConfMsg dep;
                dep.height = key.first;
                dep.scope = key.second;
                dep.target = x.cert.root;
                w.tasks.emplace_front(dep);
                return;
            }
            if (!Conflict(peer,proof,ip,now,out)) throw std::runtime_error("invalid conflict proof");
            pending.erase(pending.begin());
        }
        w.pending.erase(key);
    }

    Result Page(Connection& peer,const std::string& cmd,Span<const unsigned char> data,
                const std::string& ip,int64_t now,Output& out)
    {
        auto& w = peer.walk;
        if (w.done || !w.deadline || w.tasks.empty()) return Result::DROP;
        if (now >= w.deadline || chain.Tip()->GetBlockHash() != w.tip)
            throw std::runtime_error("stale startup page");
        w.deadline = 0;
        auto& task = w.tasks.front();
        if (auto r = std::get_if<GetPosEvMsg>(&task); r && cmd == POSEVSYNC) {
            auto page = PosDecode<PosEvSync>(data);
            Continuity(page,std::make_pair(r->cursor_height,r->cursor_id),[](const auto& e){return e.Key();});
            for (const auto& e : page.rows) {
                if (e.height < r->from || e.height > r->to || !w.seen.insert(e.Identity()).second)
                    throw std::runtime_error("invalid evidence projection");
                auto s = Scope(e.height);
                const auto& ids = s.committee.identities;
                if (++w.counts[e.height] > ids.size() || std::find(ids.begin(),ids.end(),e.staker) == ids.end() ||
                    !Evidence(peer,e,ip,now,out,true)) throw std::runtime_error("invalid evidence");
            }
            if (page.more_available) {
                if (page.next.first > r->to) throw std::runtime_error("invalid evidence cursor");
                std::tie(r->cursor_height,r->cursor_id) = page.next;
            } else {
                w.tasks.pop_front();
                w.seen.clear();
                w.counts.clear();
            }
        } else if (auto r = std::get_if<GetPosConfMsg>(&task); r && cmd == POSCONFSYNC) {
            auto page = PosDecode<PosConfSync>(data,genesis);
            Continuity(page,std::make_pair(r->cursor_gen,r->cursor_root),[&](const auto& p){return p.Key(genesis);});
            PosCompetition key{r->height,r->scope};
            if (!r->target.IsNull() && (page.rows.size() != 1 || page.more_available))
                throw std::runtime_error("missing requested conflict");
            for (const auto& p : page.rows) {
                auto id = p.Key(genesis);
                if (key != PosCompetition{p.height,p.scope} || p.gen < r->min_gen ||
                    (!r->target.IsNull() && r->target != id.second) || !w.pending[key].emplace(id,p).second)
                    throw std::runtime_error("invalid conflict projection");
            }
            if (page.more_available) std::tie(r->cursor_gen,r->cursor_root) = page.next;
            else w.tasks.pop_front();
            Resolve(peer,key,ip,now,out);
        } else if (auto r = std::get_if<GetPosFSigsMsg>(&task); r && cmd == POSFSIGSYNC) {
            auto page = PosDecode<PosFSigSync>(data);
            Continuity(page,std::make_pair(r->cursor_block,r->start_member),[](const auto& f){return std::make_pair(f.block,f.member);});
            for (const auto& f : page.rows) {
                if (f.height != r->height || Scope(f.height,f.parent).key.second != r->scope ||
                    Signature(f,out) != Result::VERIFIED) throw std::runtime_error("invalid signature projection");
            }
            if (page.more_available) std::tie(r->cursor_block,r->start_member) = page.next;
            else w.tasks.pop_front();
        } else throw std::runtime_error("unexpected finality page");
        if (w.tasks.empty() && w.pending.empty()) w.done = true;
        return Result::VERIFIED;
    }

    void Tick(CNode& node, int64_t now, Output& out)
    {
        if (!healthy || manager.ActiveChainstate().IsInitialBlockDownload() || !PosFinalityActiveAt(chain.Height()+1)) {
            stores.startup_synced = false;
            peers.clear();
            return;
        }
        auto& peer = peers[node.GetId()];
        if (!deferred.empty() && now-last_retry >= 1000) {
            last_retry = now;
            auto item = deferred.extract(deferred.begin());
            Evidence(peer,item.mapped().first,item.mapped().second,now,out,false);
        }
        if (node.IsInboundConn() || node.IsFeelerConn() || node.IsAddrFetchConn()) return;
        auto& w = peer.walk;
        if (w.done) {
            if (!stores.startup_synced && w.tip != chain.Tip()->GetBlockHash()) w = Walk{};
            else {
                if (!stores.startup_synced && Enough()) {
                    for (auto& [id,p] : peers) if (p.walk.done && p.walk.tip != w.tip) p.walk = Walk{};
                    if (Enough()) engine.Resynced(now);
                }
                return;
            }
        }
        if (w.deadline && now >= w.deadline) w.Fail(now);
        if (w.deadline || now < w.retry) return;
        if (w.tasks.empty() || w.tip != chain.Tip()->GetBlockHash() || now-w.started >= 300000) Start(w,now);
        if (now-w.batch >= 10000) { w.batch = now; w.pages = 0; }
        if (w.pages >= 256) return;
        auto& task = w.tasks.front();
        std::visit([&](auto& request) {
            using T = std::decay_t<decltype(request)>;
            const auto* command = std::is_same_v<T,GetPosEvMsg> ? GETPOSEV :
                std::is_same_v<T,GetPosConfMsg> ? GETPOSCONF : GETPOSFSIGS;
            out.direct.emplace_back(command,PosEncode(request));
        },task);
        ++w.pages;
        w.deadline = now+5000;
    }

    Result Receive(CNode& node, const std::string& cmd, Span<const unsigned char> data, bool known, Output& out)
    {
        auto& peer = peers[node.GetId()];
        const auto now = PosSigningSteadyMs();
        const auto ip = node.addr.ToStringIP(), subnet = HexStr(node.addr.GetGroup({}));
        if (!failures.Allow(ip,subnet,now)) return Result::DROP;
        if (cmd == GETPOSEV || cmd == GETPOSCONF || cmd == GETPOSFSIGS) {
            Serve(peer,cmd,data,now,out);
            return Result::DROP;
        }
        if (cmd == POSCONFSYNC || cmd == POSEVSYNC || cmd == POSFSIGSYNC) {
            try {
                return Page(peer,cmd,data,ip,now,out);
            } catch (const std::exception&) {
                peer.walk.Fail(now);
                throw;
            }
        }
        if (cmd == POSHDRPAIR) {
            auto p = PosDecode<PosHeaderPair>(data);
            if (peer.pairs.size() >= 64) peer.pairs.erase(peer.pairs.begin());
            peer.pairs[p.ev_id] = p;
            auto it = peer.waiting.find(p.ev_id);
            if (it != peer.waiting.end()) {
                auto record = it->second;
                peer.waiting.erase(it);
                Evidence(peer,record,ip,now,out,false);
            }
            return Result::DROP;
        }
        if (cmd == POSFINALSIG) return Signature(PosDecode<PosFinalSig>(data),out);
        if (cmd == POSFINPROOF) return Proof(PosDecode<PosFinalProof>(data),out);
        if (cmd == POSEVIDENCE)
            return Evidence(peer,PosDecode<PosEvidenceRecord>(data),ip,now,out,false) ? Result::VERIFIED : Result::DROP;
        if (cmd == POSCONFPRF)
            return Conflict(peer,PosDecode<PosConflictProof>(data),ip,now,out) ? Result::VERIFIED : Result::DROP;
        if (cmd == POSRNDCERT) {
            if (!known && node.IsInboundConn()) {
                if (!variants.Allow(ip,subnet,now)) return Result::DROP;
                variants.Failed(ip,subnet,now);
            }
            return Certificate(peer,PosDecode<PosRoundCertMsg>(data),ip,now,out);
        }
        return Revote(cmd,data,now,out);
    }
};

static PosFinalityNetwork& Network(ChainstateManager& manager) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    auto& net = manager.FinalityStores().network;
    if (!net) net = std::make_shared<PosFinalityNetwork>(manager);
    return *net;
}

void PosForgetFinality(ChainstateManager& manager,NodeId id)
{
    LOCK(cs_main);
    if (manager.m_pos_stores && manager.m_pos_stores->network) {
        auto& net = *manager.m_pos_stores->network;
        net.peers.erase(id);
        if (!net.Enough()) net.stores.startup_synced = false;
    }
}

PosNetworkResult PosReceiveFinality(ChainstateManager& manager,CConnman& conn,CNode& node,
                                    const std::string& cmd,Span<const unsigned char> data,bool known)
{
    Result result{Result::DROP};
    Output out;
    {
        LOCK(cs_main);
        if (!PosFinalityActiveAt(int64_t{manager.ActiveHeight()}+1)) return result;
        try {
            auto& net = Network(manager);
            result = net.Receive(node,cmd,data,known,out);
            if (result == Result::BAD_SIGNATURE)
                net.failures.Failed(node.addr.ToStringIP(),HexStr(node.addr.GetGroup({})),PosSigningSteadyMs());
        } catch (const dbwrapper_error& e) {
            if (manager.m_pos_stores) {
                manager.m_pos_stores->startup_synced = false;
                if (manager.m_pos_stores->network) manager.m_pos_stores->network->healthy = false;
            }
            LogPrintf("PoS: finality storage failure: %s\n",e.what());
        } catch (const std::runtime_error& e) {
            LogPrint(BCLog::NET,"PoS: dropped %s: %s\n",cmd,e.what());
        }
        if (out.reconcile) PosInvalidateFork(manager.FinalityStores());
    }
    out.Send(conn,&node);
    if (out.reconcile) {
        BlockValidationState state;
        if (!manager.ActiveChainstate().ActivateBestChain(state))
            LogPrintf("PoS: cannot reconcile proof state: %s\n",state.ToString());
    }
    return result;
}

bool PosRestoreFinality(ChainstateManager& manager)
{
    AssertLockHeld(cs_main);
    try {
        Network(manager).Restore();
        return true;
    } catch (const std::exception& e) {
        LogPrintf("PoS: cannot restore finality records: %s\n",e.what());
        return false;
    }
}

void PosSyncFinality(ChainstateManager& manager,CConnman& conn,CNode& node)
{
    Output out;
    {
        LOCK(cs_main);
        if (!manager.m_pos_stores || !manager.m_pos_stores->network) return;
        auto& net = *manager.m_pos_stores->network;
        try {
            net.Tick(node,PosSigningSteadyMs(),out);
        } catch (const dbwrapper_error& e) {
            net.healthy = net.stores.startup_synced = false;
            LogPrintf("PoS: finality state unavailable: %s\n",e.what());
        } catch (const std::runtime_error& e) {
            net.peers[node.GetId()].walk.Fail(PosSigningSteadyMs());
            LogPrint(BCLog::NET,"PoS: sync interrupted: %s\n",e.what());
        }
        if (out.reconcile) PosInvalidateFork(net.stores);
    }
    out.Send(conn,&node);
    if (out.reconcile) {
        BlockValidationState state;
        if (!manager.ActiveChainstate().ActivateBestChain(state))
            LogPrintf("PoS: cannot reconcile evidence: %s\n",state.ToString());
    }
}
