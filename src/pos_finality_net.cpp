// Distributed under the MIT software license, see COPYING.
#include <pos_finality_net.h>
#include <pos_finality_forkchoice.h>
#include <chainparams.h>
#include <hash.h>
#include <policy/policy.h>
#include <vrf.h>
#include <pos_round_nominate.h>
#include <node/blockstorage.h>
#include <util/system.h>
#include <validation.h>
#include <variant>
#include <timedata.h>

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
    int64_t start{0}, expires{0};
    size_t pages{0}, starts{0};
    void Expire(int64_t now)
    {
        if (snapshot && now >= expires) snapshot.reset();
    }
    template<typename Request,typename Factory>
    Page Serve(const Request& request, const decltype(next)& cursor, int64_t now, bool reserved, Factory create)
    {
        if (now-start >= PosEvidenceSnapshotPacing::WINDOW_MS) { start = now; pages = starts = 0; }
        if (++pages > 256) throw std::runtime_error("page quota");
        if (cursor == decltype(next){}) {
            // A range walk needs two evidence projections and up to
            // sixteen independent per-scope conflict and signature walks.
            if (++starts > (reserved ? 256U : std::is_same_v<Page,PosEvSync> ? PosEvidenceSnapshotPacing::MAX_STARTS : 16U))
                throw std::runtime_error("snapshot rate");
            snapshot.reset();
            snapshot.emplace(create());
            expires = now+300000;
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
    std::set<uint256> fetching, roots;
    std::set<std::pair<uint256,uint16_t>> signatures;
    std::deque<PosEvidenceRecord> evidence;
    std::deque<std::pair<uint256,PosFinalSig>> shares;
    int64_t deadline{0}, batch{0}, retry{0}, started{0};
    unsigned pages{0};
    bool done{false};
    void Fail(int64_t now)
    {
        auto count = pages;
        auto since = batch;
        *this = Walk{};
        pages = count;
        batch = since;
        retry = now+5000;
    }
};

size_t Required()
{
    return PosSyncTarget(PosRoundTestSignerAllowed(Params().NetworkIDString()),
                         gArgs.GetArgs("-connect"),gArgs.GetArgs("-addnode"));
}

template<typename Page,typename Cursor,typename KeyFn>
void Continuity(const Page& page,const Cursor& cursor,KeyFn key)
{
    if (page.more_available && (page.rows.empty() || !(key(page.rows.back()) < page.next)))
        throw std::ios_base::failure("non-advancing cursor");
    if (cursor != Cursor{} && (page.rows.empty() || key(page.rows.front()) != cursor))
        throw std::ios_base::failure("mismatched first key");
}

//! How often each peer is sent the last final proof of the active chain.
constexpr int64_t POS_PROOF_ANNOUNCE_MS{60000};

struct Connection {
    Walk walk;
    // Retain request pacing across a change of the local chain tip.
    PosEvidenceSnapshotPacing evidence_requests, conf_requests{16}, target_requests{16}, sig_requests{16};
    CNetAddr ip;
    bool reserved{false};
    int64_t next_proof{0};
    Server<PosEvSync> ev;
    // A targeted dependency request must not displace the open range.
    Server<PosConfSync> conf, target;
    Server<PosFSigSync> sig;
    struct Pending {
        int64_t deadline;
        std::deque<Packet> items;
    };
    std::map<uint256,Pending> headers;
    std::map<uint256,PosHeaderPair> pairs;
    std::map<uint256,PosEvidenceRecord> waiting;
};
template<typename K> auto Key(uint8_t tag,const K& k) { return std::make_pair(tag,k); }
bool Detached(const PosEvidenceRecord& e) { return e.type == 5 && e.first.size() <= 104; }

using RoundKey = std::tuple<PosCompetition,uint32_t,uint32_t,uint256,uint256>;
RoundKey Round(const PosRevote& v) { return {{v.height,v.scope},v.gen,v.round,v.block,v.root}; }
struct Ballots {
    std::optional<PosRevoteNomination> nomination;
    std::vector<PosRevoteVote> prevotes, precommits;
};
} // namespace

bool PosSnapshotStartBudget::Start(PosSnapshotWalk walk,const std::string& address,const std::string& subnet,int64_t now,bool shared_address)
{
    // An inbound proxy can present multiple unrelated clients at a single
    // non-routable address. Allow eight connection windows in that aggregate
    // while keeping both the aggregate and each connection bounded.
    const auto starts = walk == PosSnapshotWalk::EVIDENCE ? PosEvidenceSnapshotPacing::MAX_STARTS : 16U;
    const auto limit = starts * (shared_address ? 8 : 1);
    const Key ip{walk,"ip/"+address}, net{walk,"net/"+subnet};
    auto expire = [now](auto& queue) {
        while (!queue.empty() && now-queue.front() >= PosEvidenceSnapshotPacing::WINDOW_MS) queue.pop_front();
    };
    if (windows.size() >= 4095) {
        for (auto it = windows.begin(); it != windows.end();) {
            expire(it->second);
            it = it->second.empty() ? windows.erase(it) : std::next(it);
        }
    }
    for (const auto& key : {ip,net}) {
        auto it = windows.find(key);
        if (it == windows.end()) continue;
        expire(it->second);
        if (it->second.size() >= (key == net ? 4 * limit : limit)) return false;
    }
    while (windows.size()+!windows.count(ip)+!windows.count(net) > 4096) {
        auto oldest = windows.end();
        for (auto it = windows.begin(); it != windows.end(); ++it) {
            if (it->first == ip || it->first == net) continue;
            if (oldest == windows.end() || it->second.front() < oldest->second.front()) oldest = it;
        }
        windows.erase(oldest);
    }
    for (const auto& key : {ip,net}) windows[key].push_back(now);
    return true;
}

size_t PosSyncTarget(bool custom,const std::vector<std::string>& connections,const std::vector<std::string>& added)
{
    if (!custom) return 2;
    std::set<std::string> configured;
    for (const auto* options : {&connections,&added}) {
        for (const auto& addr : *options) if (!addr.empty() && addr != "0") configured.insert(addr);
    }
    return std::clamp<size_t>(configured.size(),1,2);
}

bool PosSyncQuorum(size_t target,const std::vector<CNetAddr>& completed)
{
    return std::set<CNetAddr>(completed.begin(),completed.end()).size() >= target;
}

std::pair<std::string,std::string> PosFailureKeys(const CNetAddr& address, NodeId peer)
{
    if (!address.IsRoutable()) {
        const auto connection = strprintf("peer/%d", peer);
        return {connection,connection};
    }
    // The leading bits of an overlay key say nothing about who operates it.
    // A shared window would let one identity silence unrelated peers.
    if (address.IsTor() || address.IsI2P() || address.IsCJDNS()) {
        const auto id = address.ToStringIP();
        return {id,id};
    }
    return {address.ToStringIP(),HexStr(address.GetGroup({}))};
}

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
    const CBlockIndex* proposal{nullptr};
    PosFinalityEngine engine;
    const PosFinalityJournal::Incomparable relate = [this](const auto& a,const auto& b) {
        return PosCachedRelation(manager,a,b);
    };
    std::map<NodeId,Connection> peers;
    std::map<RoundKey,Ballots> rounds;
    std::map<uint256,std::pair<PosEvidenceRecord,std::string>> deferred;
    PosHeaderFailures failures, reserved_failures, variants;
    PosSnapshotStartBudget snapshot_starts;
    uint256 retried;
    int64_t last_retry{0};
    std::map<PosCompetition,int64_t> notified;
    uint32_t pruned{0};
    uint256 pruned_block;
    std::optional<std::tuple<uint256,uint64_t,uint64_t>> prune_check;
    int64_t last_prune_check{0};
    explicit PosFinalityNetwork(ChainstateManager& m)
        : manager(m), chain(m.ActiveChain()), stores(m.FinalityStores()), genesis(Params().GetConsensus().hashGenesisBlock),
          engine(stores,genesis,[this](const auto& h){
              return proposal && proposal->GetBlockHash() == h ? proposal : Block(h);
          },chain,PosRoundCommitteeOf,[this](const auto& h){
              return proposal && proposal->GetBlockHash() == h ? proposal : Retained(h);
          },[this](const auto& b){
              return PosCachedAnchor(manager,{b.m_anchor_height,b.m_anchor_hash}) == AnchorStanding::Stale;
          })
    {
        engine.Journal().SetRelease([this](const auto& held,const auto& candidate) {
            return PosConflictReleases(manager,held,candidate);
        });
    }

    // A disconnected block can still bind a signer. Its failure flags
    // neither release the obligation nor authorize live message admission.
    const CBlockIndex* Retained(const uint256& h) const
    {
        const auto* b = manager.m_blockman.LookupBlockIndex(h);
        return b && (b->nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_TRANSACTIONS ? b : nullptr;
    }

    const CBlockIndex* Block(const uint256& h) const
    {
        const auto* b = manager.m_blockman.LookupBlockIndex(h);
        return b && b->IsValid(BLOCK_VALID_TRANSACTIONS) ? b : nullptr;
    }

    PosLiveScope Scope(uint32_t height, const uint256& actual = {}, bool retained = false) const
    {
        if (!PosFinalityActiveAt(height) || height > INT_MAX) throw PosFinalityUnavailable("inactive height");
        auto* p = actual.IsNull() ? chain[int(height)-1] : (retained ? Retained(actual) : Block(actual));
        if (!p || int64_t{p->nHeight}+1 != height) throw PosFinalityUnavailable("unknown parent");
        return engine.Scope(*p);
    }

    PosRoundSchedule OrdinarySchedule(const PosLiveScope& s,int64_t now) const
    {
        const auto& params = Params().GetConsensus();
        const auto* p = Block(s.committee.parent);
        if (!p) throw std::runtime_error("unknown schedule parent");
        int64_t t = std::max<int64_t>(p->GetMedianTimePast()+1,p->nTime + PosSlotGateSeconds(params,s.key.first,0));
        if (params.PosBlockSpacingActiveAt(s.key.first))
            t = std::max<int64_t>(t,int64_t{p->nTime}+params.pos_block_spacing);
        return {now + 1000*(t-GetAdjustedTime()),PosRoundWindowMs()*1000};
    }

    // Two outstanding header walks per connection. Each queues at most six
    // messages, leaving room for 64 pairs and 64 records within 100 KiB.
    bool Missing(Connection& peer,const uint256& block,const std::string& cmd,
                 Span<const unsigned char> data,int64_t now,Output& out)
    {
        if (Retained(block)) return false;
        if (block.IsNull() || data.size() > 1495) return true;
        auto it = peer.headers.find(block);
        if (it == peer.headers.end()) {
            if (peer.headers.size() >= 2) return true;
            GetPosHdrsMsg request;
            request.version = PROTOCOL_VERSION;
            request.locator = chain.GetLocator().vHave;
            PosShortenLocator(request.locator);
            request.stop = block;
            out.direct.emplace_back(GETPOSHDRS,PosEncode(request));
            it = peer.headers.emplace(block,Connection::Pending{now+10000,{}}).first;
        }
        auto& items = it->second.items;
        if (!cmd.empty() && items.size() < 6) {
            items.emplace_back(cmd,PosBytes(data.begin(),data.end()));
        } else if (cmd == POSFINPROOF || cmd == POSRNDCERT) {
            auto share = std::find_if(items.begin(),items.end(),[](const auto& item){ return item.first == POSFINALSIG; });
            if (share != items.end()) *share = {cmd,PosBytes(data.begin(),data.end())};
        }
        return true;
    }

    size_t Capacity(bool reserved,int64_t now)
    {
        size_t count = 0, bytes = 0;
        for (auto& [id,peer] : peers) {
            auto charge = [&](auto& server) {
                server.Expire(now);
                if (!server.snapshot) return;
                ++count;
                bytes += server.snapshot->Bytes();
            };
            charge(peer.ev);
            charge(peer.conf);
            charge(peer.target);
            charge(peer.sig);
        }
        const size_t limit = (reserved ? 256 : 128)*1024*1024;
        if (count >= (reserved ? 64U : 32U) || bytes >= limit) throw std::runtime_error("snapshot quota");
        return limit-bytes;
    }

    void Serve(Connection& peer, const std::string& cmd, Span<const unsigned char> bytes,
               const std::string& ip,const std::string& subnet,bool shared_address,int64_t now, Output& out)
    {
        auto start = [&](PosSnapshotWalk walk) {
            if (!peer.reserved && !snapshot_starts.Start(walk,ip,subnet,now,shared_address))
                throw std::runtime_error("snapshot address rate");
        };
        if (cmd == GETPOSEV) {
            auto r = PosDecode<GetPosEvMsg>(bytes);
            if (!PosFinalityActiveAt(r.from)) return;
            auto cursor = std::make_pair(r.cursor_height,r.cursor_id);
            r.cursor_height = 0;
            r.cursor_id.SetNull();
            auto page = peer.ev.Serve(r,cursor,now,peer.reserved,[&] {
                start(PosSnapshotWalk::EVIDENCE);
                std::map<uint32_t,PosExcluded> members;
                return stores.evidence.Snapshot(r,[&](const PosIdentity& pair){
                    const auto h = pair.second;
                    if (h > uint32_t(chain.Height()+1)) return false;
                    if (!members.count(h)) {
                        const auto c = PosRoundCommitteeOf(chain[h-1]->GetBlockHash());
                        if (!c) throw std::runtime_error("missing projection committee");
                        members[h].insert(c->identities.begin(),c->identities.end());
                    }
                    return bool(members[h].count(pair.first));
                },Capacity(peer.reserved,now));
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
            auto page = (r.target.IsNull() ? peer.conf : peer.target).Serve(r,cursor,now,peer.reserved,[&]{
                start(r.target.IsNull() ? PosSnapshotWalk::CONFLICT : PosSnapshotWalk::TARGET);
                return stores.evidence.Snapshot(r,Capacity(peer.reserved,now));
            });
            out.direct.emplace_back(POSCONFSYNC,PosEncode(page,genesis));
        } else {
            auto r = PosDecode<GetPosFSigsMsg>(bytes);
            if (!PosFinalityActiveAt(r.height)) return;
            auto cursor = std::make_pair(r.cursor_block,r.start_member);
            r.start_member = 0;
            r.cursor_block.SetNull();
            auto page = peer.sig.Serve(r,cursor,now,peer.reserved,[&]{
                start(PosSnapshotWalk::SIGNATURE);
                return stores.evidence.Snapshot(r,Capacity(peer.reserved,now));
            });
            out.direct.emplace_back(POSFSIGSYNC,PosEncode(page));
        }
    }

    void Changed(const PosLiveScope& s, int64_t before, int64_t now, Output& out)
    {
        out.reconcile = true;
        if (stores.certs.Conflict(s.key) <= before || !Block(s.committee.parent)) return;
        engine.Clock(s,now,OrdinarySchedule(s,now));
        if (auto proof = engine.Preferred(s)) out.flood.emplace_back(POSCONFPRF,PosEncode(*proof));
    }

    uint256 EvidenceParent(const PosEvidenceRecord& e, const std::optional<PosHeaderPair>& pair) const
    {
        if (pair) return pair->first.parent;
        if (e.type == 4) {
            auto a = PosDecode<PosFinalSig>(e.first);
            return a.height == e.height ? a.parent : PosDecode<PosFinalSig>(e.second).parent;
        }
        uint256 scope, block;
        if (e.type <= 2) {
            if (e.first.size() == 170) return PosDecode<PosVote>(e.first).parent;
            auto v = PosDecode<PosRevoteVote>(e.first);
            scope = v.scope;
            block = v.block;
        } else {
            try { return PosDecode<PosNominationStub>(e.first).parent; }
            catch (const std::ios_base::failure&) {}
            auto n = PosDecode<PosRevoteNomination>(e.first);
            scope = n.scope;
            block = n.block;
        }
        if (auto* b = Block(block); b && b->pprev) return b->pprev->GetBlockHash();
        if (auto* p = Block(scope); p && p->nHeight+1 == int(e.height)) return scope;
        return {};
    }

    PosEvidenceResult Evidence(Connection& peer, const PosEvidenceRecord& e, const std::string& ip, int64_t now,
                  Output& out, bool sync, uint256 actual_parent = {})
    {
        const auto saved = stores.evidence.Get(e.Identity());
        if (saved && e.Id() == saved->Id()) {
            peer.pairs.erase(e.Id());
            return PosEvidenceResult::Accepted;
        }
        if (!sync && saved && !(e.Id() < saved->Id())) {
            peer.pairs.erase(e.Id());
            return PosEvidenceResult::Rejected;
        }
        std::optional<PosHeaderPair> pair;
        if (Detached(e)) {
            auto it = peer.pairs.find(e.Id());
            if (it == peer.pairs.end()) {
                if (!sync && peer.waiting.size() < 64) peer.waiting.emplace(e.Id(),e);
                return PosEvidenceResult::Rejected;
            }
            pair = it->second;
            if (!sync) peer.pairs.erase(it);
        }
        if (actual_parent.IsNull() || e.type == 4) actual_parent = EvidenceParent(e,pair);
        auto s = Scope(e.height,actual_parent,e.type == 4);
        auto before = stores.certs.Conflict(s.key);
        const bool verify_only = sync && saved && !(e.Id() < saved->Id());
        auto result = engine.Evidence(s,e,relate,pair,ip,now/1000,verify_only,{true});
        if (result == PosEvidenceResult::Deferred) {
            if (deferred.size() < 256) deferred.emplace(e.Id(),std::make_pair(e,ip));
            return result;
        }
        if (verify_only) return result;
        if (result != PosEvidenceResult::Accepted) {
            if (sync && saved && result == PosEvidenceResult::Rejected) return engine.Evidence(s,e,relate,pair,{},0,true,{true});
            return result;
        }
        peer.pairs.erase(e.Id());
        if (pair) out.flood.emplace_back(POSHDRPAIR,PosEncode(*pair));
        out.flood.emplace_back(POSEVIDENCE,PosEncode(e));
        Changed(Scope(e.height,actual_parent,e.type == 4),before,now,out);
        return result;
    }

    bool Conflict(Connection& peer, const PosConflictProof& p, const std::string& ip, int64_t now, Output& out,
                  bool* pending = nullptr, bool* valid = nullptr)
    {
        if (valid) *valid = false;
        if (p.citations.empty() || p.gen == UINT32_MAX) return false;
        PosBytes raw, stored;
        try { raw = PosEncode(p); } catch (const std::ios_base::failure&) { return false; }
        // Only a verified proof is stored. An identical replay needs no second
        // verification; any other bytes under the same root take the full path.
        if (stores.db.Read(Key('D',p.Key(genesis).second),stored) && stored == raw) {
            if (valid) *valid = true;
            return true;
        }
        auto outer = Scope(p.height,p.citations.front().parent,true);
        if (!engine.VerifyCitations(outer,p,{true})) return false;
        for (const auto& e : p.records) {
            const auto result = Evidence(peer,e,ip,now,out,true,p.citations.front().parent);
            if (result != PosEvidenceResult::Accepted) {
                if (pending) *pending = result == PosEvidenceResult::Deferred;
                return false;
            }
        }
        auto s = Scope(p.height,p.citations.front().parent,true);
        auto before = stores.certs.Conflict(s.key);
        // Evidence admission can change exclusions, but not citation signatures.
        if (!engine.VerifyConflictEvidence(s,p)) return false;
        if (valid) *valid = true;
        if (!engine.AdmitConflict(s,p))
            return stores.db.Exists(Key('D',p.Key(genesis).second));
        if (before >= p.gen) out.flood.emplace_back(POSCONFPRF,std::move(raw));
        Changed(s,before,now,out);
        return true;
    }

    // Index only block slots. Read the identity's exact durable row at each
    // slot so committee rotation and different member indices are immaterial.
    using Slot = std::pair<PosCompetition,uint256>;
    std::optional<std::set<Slot>> signed_blocks;
    bool DetectFinal(const PosFinalSig& f,const CPubKey& id,const PosCompetition& key,
                     const std::string& ip,int64_t now,Output& out)
    {
        if (!signed_blocks) {
            std::set<Slot> slots;
            std::unique_ptr<CDBIterator> it(stores.db.NewIterator());
            for (it->Seek(uint8_t{'S'});it->Valid();it->Next()) {
                std::pair<uint8_t,std::pair<PosCompetition,std::pair<uint256,CPubKey>>> k;
                if (!it->GetKey(k) || k.first != 'S') break;
                slots.emplace(k.second.first,k.second.second.first);
            }
            signed_blocks.emplace(std::move(slots));
        }
        for (const auto& [scope,other] : *signed_blocks) {
            if (other == f.block) continue;
            auto* a = Retained(other);
            auto* b = Retained(f.block);
            if (!a || !b || a->GetAncestor(b->nHeight) == b || b->GetAncestor(a->nHeight) == a) continue;
            PosBytes raw;
            if (!stores.db.Read(Key('S',std::make_pair(scope,std::make_pair(other,id))),raw)) continue;
            PosEvidenceRecord e{4,std::max(f.height,scope.first),id,PosEncode(f),raw};
            if (Hash(e.second) < Hash(e.first)) std::swap(e.first,e.second);
            Connection local;
            if (Evidence(local,e,ip,now,out,false) == PosEvidenceResult::Deferred) return false;
        }
        signed_blocks->emplace(key,f.block);
        return true;
    }

    Result Signature(const PosFinalSig& f, Output& out,const std::string& ip,int64_t now,bool* pending = nullptr,bool prechecked = false)
    {
        auto* b = Block(f.block);
        if (!b || !b->pprev || !PosRoundCommitteeOf(f.parent)) return Result::DROP;
        if (b->nHeight != int(f.height) || b->pprev->GetBlockHash() != f.parent) return Result::DROP;
        auto s = Scope(f.height,f.parent);
        if (f.member >= s.committee.identities.size()) return Result::DROP;
        auto k = Key('S',std::make_pair(s.key,std::make_pair(f.block,s.committee.identities[f.member])));
        PosBytes existing;
        const bool known_share = stores.db.Read(k,existing);
        if (known_share && existing == PosEncode(f)) return Result::VERIFIED;
        if (!prechecked && !engine.CheckFinal(f,nullptr,{true})) return Result::DROP;
        if (known_share) return Result::VERIFIED;
        if (!DetectFinal(f,s.committee.identities[f.member],s.key,ip,now,out)) {
            if (pending) *pending = true;
            return Result::DROP;
        }
        const bool known = bool(stores.final.Get(f.block));
        if (!engine.Signature(f,true)) return Result::DROP;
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
        if (!PosVerifyFinalProof(p,b,*c,genesis,{true})) return Result::DROP;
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
            auto* b = Block(m.block);
            if (!b || b->trimmed()) return;
            auto parts = ParsePosBlockChallenge(b->get_proof().challenge);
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
        if (peer.pairs.size() >= 64) peer.pairs.erase(peer.pairs.begin());
        peer.pairs[pair.ev_id] = pair;
        Evidence(peer,e,ip,now,out,false,m.parent);
    }

    Result Certificate(Connection& peer,const PosRoundCertMsg& m,const std::string& ip,int64_t now,Output& out)
    {
        if (!Block(m.block)) return Result::DROP;
        if (auto best = stores.certs.Best(m.block,m.cert.gen,m.cert.round); best && PosEncode(*best) == PosEncode(m)) {
            DetectHeader(peer,Scope(m.height,m.parent),m,ip,now,out);
            return Result::VERIFIED;
        }
        auto s = Scope(m.height,m.parent);
        if (!engine.VerifyLeader(s,m,{true})) return Result::DROP;
        DetectHeader(peer,s,m,ip,now,out);
        s = Scope(m.height,m.parent);
        if (!engine.VerifyCertificate(s,m,{true})) return Result::DROP;
        auto before = stores.certs.Conflict(s.key);
        if (engine.Certificate(s,m)) {
            out.flood.emplace_back(POSRNDCERT,PosEncode(m));
            Changed(s,before,now,out);
        }
        return Result::VERIFIED;
    }

    Ballots* Pool(const PosRevote& v,int64_t now)
    {
        auto key = Round(v);
        if (!rounds.count(key) && rounds.size() >= 128) {
            auto victim = rounds.end();
            int64_t worst = 0;
            for (auto it = rounds.begin(); it != rounds.end(); ++it) {
                const auto& [scope,gen,r,block,root] = it->first;
                const auto cur = engine.CurrentRound(scope,gen,now);
                if (cur && r == *cur) continue;
                const int64_t rank = !cur || r < *cur ? 2LL*UINT32_MAX-r : r;
                if (victim == rounds.end() || rank > worst) {
                    victim = it;
                    worst = rank;
                }
            }
            if (victim == rounds.end()) return nullptr;
            const auto cur = engine.CurrentRound({v.height,v.scope},v.gen,now);
            if (cur && v.round > *cur && worst <= v.round) return nullptr;
            rounds.erase(victim);
        }
        return &rounds[key];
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
        auto& clock = engine.Clock(s,now,OrdinarySchedule(s,now));
        if (!polka) {
            if (clock.generation != d.conflict) return Result::DROP;
            const uint64_t current = clock.running ? clock.schedule.At(now).round : clock.initial_round;
            if (!PosAcceptIndividualRound(v.round,current)) return Result::DROP;
            for (const auto& [k,box] : rounds) {
                if (std::get<0>(k) != s.key || std::get<1>(k) != v.gen || std::get<2>(k) != v.round) continue;
                if (nomination && box.nomination) return Result::DROP;
                const auto& held = pc ? box.precommits : box.prevotes;
                if (!nomination && std::any_of(held.begin(),held.end(),[&](const auto& x){return x.member == vote.member;}))
                    return Result::DROP;
            }
        }
        if (nomination) {
            if (!engine.Nomination(s,*nomination,{true})) return Result::DROP;
        } else if (polka) {
            if (!engine.Polka(s,*polka,{true})) return Result::DROP;
            engine.CatchUp(s,now,v,{}, {},false);
            out.reconcile = true;
            out.flood.emplace_back(cmd,PosBytes(data.begin(),data.end()));
            return Result::VERIFIED;
        } else if (!engine.VerifyVote(s,vote,pc,{true})) return Result::DROP;
        auto* selected = Pool(v,now);
        if (!selected) return Result::DROP;
        auto& pool = *selected;
        auto& votes = pc ? pool.precommits : pool.prevotes;
        if (nomination) {
            if (pool.nomination) return Result::DROP;
            pool.nomination = nomination;
        } else {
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
    std::vector<CNetAddr> SyncedAddresses() const
    {
        std::vector<CNetAddr> addresses;
        for (const auto& [id,peer] : peers) if (peer.walk.done) addresses.push_back(peer.ip);
        return addresses;
    }
    bool Enough() const { return PosSyncQuorum(Required(),SyncedAddresses()); }

    /** Whether blocks are still to be downloaded. A chain with finality from
     *  its first block counts as in initial download until that block exists,
     *  and the block needs these signatures. So a node at the genesis block has
     *  nothing to wait for, unless a peer has shown it a longer chain. */
    bool Downloading() const EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        if (!manager.ActiveChainstate().IsInitialBlockDownload()) return false;
        return node::fImporting || node::fReindex || chain.Height() != 0 || !PosFinalityActiveAt(1) ||
            !pindexBestHeader || pindexBestHeader->nHeight != 0;
    }

    /** What holds every signature of this node, or empty. Reads only. */
    std::string Hold() const EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        if (!healthy) return "finality storage unavailable (see debug.log)";
        if (!PosSigningRecordDamage().empty()) return "signing record unreadable (see getsigningrecord)";
        if (Downloading()) return "initial block download";
        const auto addresses = SyncedAddresses();
        if (!PosSyncQuorum(Required(),addresses)) {
            return strprintf("finality sync: %u of %u outbound peers at distinct addresses",
                             std::set<CNetAddr>(addresses.begin(),addresses.end()).size(),Required());
        }
        if (!stores.startup_synced) return "finality sync in progress";
        return {};
    }

    bool restore_pending{false};
    int64_t last_restore{0};
    void Restore()
    {
        restore_pending = false;
        last_restore = PosSigningSteadyMs();
        std::unique_ptr<CDBIterator> it(stores.db.NewIterator());
        for (it->Seek(uint8_t{'L'});it->Valid();it->Next()) {
            uint8_t tag;
            if (!it->GetKey(tag) || tag != 'L') break;
            std::pair<uint8_t,CPubKey> k;
            PosFinalityEntry entry;
            if (!it->GetKey(k) || !it->GetValue(entry) || entry.staker != k.second || entry.kind != PosSignKind::FINAL_SIG)
                throw dbwrapper_error("invalid finality journal");
            auto f = PosDecode<PosFinalSig>(entry.bytes);
            if (f.height != entry.height || f.block != entry.block || f.parent != entry.parent || f.epoch != entry.epoch)
                throw dbwrapper_error("inconsistent finality obligation");
            if (uint64_t(f.height)+16 < pruned) continue;
            if (!Block(f.block) || !Block(f.parent) || !PosRoundCommitteeOf(f.parent)) {
                restore_pending = true;
                continue;
            }
            if (!engine.CheckFinal(f,&entry.staker) || f.block != entry.block || f.parent != entry.parent ||
                entry.scope != PosScopeParent(Block(f.parent))->GetBlockHash())
                throw dbwrapper_error("invalid local finality signature");
            auto index = Key('S',std::make_pair(PosCompetition{f.height,entry.scope},std::make_pair(f.block,entry.staker)));
            PosBytes saved;
            if (stores.db.Exists(index)) {
                if (!stores.db.Read(index,saved) || saved != entry.bytes) throw dbwrapper_error("inconsistent signature index");
            } else {
                if (!stores.evidence.AddSignature(entry.scope,entry.staker,f))
                    throw dbwrapper_error("cannot restore signature");
                signed_blocks.reset();
            }
        }
    }

    void Prepare()
    {
        auto* tip = chain.Tip();
        const auto hash = tip->GetBlockHash();
        if (auto saved = PosRoundCommitteeOf(hash)) {
            if (saved->height != tip->nHeight+1 || !saved->has_leader_weights ||
                !saved->has_election_config_fingerprint ||
                saved->election_config_fingerprint != PosElectionConfigFingerprint())
                throw dbwrapper_error("inconsistent tip committee");
            return;
        }
        const auto c = PosNextCommittee(*tip);
        if (!stores.PutCommittee(c)) throw dbwrapper_error("cannot persist tip committee");
        PosRecordRoundCommittee(c);
    }

    bool Ready()
    {
        if (!PosFinalityActiveAt(chain.Height()+1) || !Hold().empty()) return false;
        Prepare();
        auto s = Scope(chain.Height()+1);
        return s.committee.has_leader_weights && s.committee.has_election_config_fingerprint;
    }

    bool ForkComplete(PosForkView& fork) const
    {
        return !fork.incomplete && (!MainchainValidatedTip() ||
            fork.Path(*chain.Tip()).status != AnchorStanding::Unknown);
    }

    int Prune(PosForkView& fork)
    {
        int last = g_pos_finality_height-1;
        if (const auto* p = fork.HighestProof(chain)) last = std::max(last,p->nHeight);
        if (fork.incomplete) return last;
        const bool rollback = uint32_t(last) < pruned || (!pruned_block.IsNull() &&
            (!chain[pruned] || chain[pruned]->GetBlockHash() != pruned_block || !stores.final.Get(pruned_block)));
        if (!rollback && uint32_t(last) <= pruned) return last;
        engine.Prune(last);
        signed_blocks.reset();
        pruned = last;
        pruned_block = last >= g_pos_finality_height ? chain[last]->GetBlockHash() : uint256{};
        if (rollback) Restore();
        while (!notified.empty() && uint64_t(notified.begin()->first.first)+16 < pruned)
            notified.erase(notified.begin());
        while (!rounds.empty() && uint64_t(std::get<0>(rounds.begin()->first).first)+16 < pruned)
            rounds.erase(rounds.begin());
        return last;
    }

    void ResyncComplete(int64_t now)
    {
        auto& fork = PosCurrentFork(manager,{},nullptr,true);
        if (!ForkComplete(fork)) return;
        engine.Resynced(now);
        PosSigningView view{now,true,
            [&](const auto& b){return fork.IsBlockPosFinal(b,chain);},
            [&](const auto& b){return fork.ChainAnchorsStand(b);},relate};
        for (int h = chain.Height()+1; h >= g_pos_finality_height; --h) {
            auto* b = chain[h];
            if (b && view.final(*b)) break;
            auto scope = Scope(h);
            auto decision = engine.Decision(scope);
            if (decision.Unresolved()) engine.Clock(scope,now,OrdinarySchedule(scope,now));
            if (b) engine.Waited(*b,decision,view);
        }
    }

    bool Start(Walk& w,int64_t now)
    {
        auto& view = PosCurrentFork(manager,{},nullptr,true);
        if (!ForkComplete(view)) return false;
        auto count = w.pages;
        auto since = w.batch;
        w = Walk{};
        w.pages = count;
        w.batch = since;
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
        return true;
    }

    bool Waiting(Connection& peer,const PosEvidenceRecord& e,int64_t now,Output& out)
    {
        if (auto saved = stores.evidence.Get(e.Identity()); saved && e.Id() == saved->Id()) return false;
        auto missing = [&](const uint256& block) { return Missing(peer,block,{}, {},now,out); };
        if (e.type == 4) {
            for (const auto* raw : {&e.first,&e.second}) {
                auto f = PosDecode<PosFinalSig>(*raw);
                if (missing(f.block) || missing(f.parent) || !PosRoundCommitteeOf(f.parent)) return true;
            }
            return deferred.count(e.Id());
        }
        if (Detached(e)) {
            auto it = peer.pairs.find(e.Id());
            return it == peer.pairs.end() || missing(it->second.first.block) || missing(it->second.second.block);
        }
        if (e.type <= 2 && e.first.size() == 170 && missing(PosDecode<PosVote>(e.second).parent)) return true;
        const auto parent = EvidenceParent(e,{});
        return !parent.IsNull() && (missing(parent) || !PosRoundCommitteeOf(parent));
    }

    bool Drain(Connection& peer,const std::string& ip,int64_t now,Output& out)
    {
        auto& w = peer.walk;
        while (!w.evidence.empty()) {
            auto& e = w.evidence.front();
            if (Waiting(peer,e,now,out)) return false;
            const auto result = Evidence(peer,e,ip,now,out,true);
            if (result == PosEvidenceResult::Deferred) return false;
            // A database written before such pairs were released may hold one.
            if (result != PosEvidenceResult::Accepted && result != PosEvidenceResult::Released)
                throw std::ios_base::failure("invalid evidence");
            w.evidence.pop_front();
        }
        while (!w.shares.empty()) {
            const auto& [scope,f] = w.shares.front();
            if (Missing(peer,f.block,{}, {},now,out)) return false;
            const auto* b = Retained(f.block);
            if (!b->pprev || b->pprev->GetBlockHash() != f.parent || b->nHeight != int(f.height) ||
                b->finality_epoch != f.epoch || IsEscapeBlock(b)) throw std::ios_base::failure("invalid signature");
            if (!PosRoundCommitteeOf(f.parent)) return false;
            if (!engine.CheckFinal(f,nullptr,{true})) throw std::ios_base::failure("invalid signature");
            if (PosScopeParent(b->pprev)->GetBlockHash() != scope) throw std::ios_base::failure("invalid signature scope");
            bool pending = false;
            if (Block(f.block)) {
                Signature(f,out,ip,now,&pending,true);
            } else {
                // A retained share can prove equivocation but cannot contribute
                // to a live aggregate for a failed block.
                const auto s = engine.Scope(*b->pprev);
                const auto& id = s.committee.identities[f.member];
                const auto key = Key('S',std::make_pair(s.key,std::make_pair(f.block,id)));
                if (!stores.db.Exists(key)) {
                    pending = !DetectFinal(f,id,s.key,ip,now,out);
                    if (!pending && !stores.evidence.AddSignature(s.key.second,id,f))
                        throw dbwrapper_error("cannot retain historical signature");
                }
            }
            if (pending) return false;
            // A verified share can itself establish a pending evidence dependency.
            // Wait for adjudication of evidence involving this share before
            // completing the walk, independently of unrelated live evidence.
            const auto raw = PosEncode(f);
            if (std::any_of(deferred.begin(),deferred.end(),[&](const auto& item) {
                const auto& record = item.second.first;
                return record.first == raw || record.second == raw;
            })) return false;
            w.shares.pop_front();
        }
        while (!w.pending.empty()) {
            const auto key = w.pending.begin()->first;
            Resolve(peer,key,ip,now,out);
            if (w.pending.count(key)) return !w.tasks.empty() && std::holds_alternative<GetPosConfMsg>(w.tasks.front()) &&
                !std::get<GetPosConfMsg>(w.tasks.front()).target.IsNull();
        }
        if (w.tasks.empty()) w.done = true;
        return true;
    }

    void Resolve(Connection& peer, const PosCompetition& key, const std::string& ip,int64_t now,Output& out)
    {
        auto& w = peer.walk;
        auto& pending = w.pending[key];
        while (!pending.empty()) {
            auto& proof = pending.begin()->second;
            for (const auto& x : proof.citations) {
                if (Missing(peer,x.block,{}, {},now,out) || !PosRoundCommitteeOf(x.parent)) return;
                if (!x.cert.gen || stores.db.Exists(Key('D',x.cert.root))) continue;
                if (w.fetching.size() >= 256 || !w.fetching.insert(x.cert.root).second) return;
                GetPosConfMsg dep;
                dep.height = key.first;
                dep.scope = key.second;
                dep.target = x.cert.root;
                w.tasks.emplace_front(dep);
                return;
            }
            for (const auto& e : proof.records) if (Waiting(peer,e,now,out)) return;
            bool pending_anchors = false, valid_conflict = false;
            if (!Conflict(peer,proof,ip,now,out,&pending_anchors,&valid_conflict)) {
                if (pending_anchors) return;
                if (!valid_conflict) throw std::ios_base::failure("invalid conflict proof");
            }
            pending.erase(pending.begin());
        }
        w.pending.erase(key);
    }

    Result Page(Connection& peer,const std::string& cmd,Span<const unsigned char> data,
                const std::string& ip,int64_t now,Output& out)
    {
        auto& w = peer.walk;
        if (w.done || !w.deadline || w.tasks.empty()) return Result::DROP;
        if (now >= w.deadline || now-w.started >= 300000 || chain.Tip()->GetBlockHash() != w.tip)
        {
            w.Fail(now);
            return Result::DROP;
        }
        w.deadline = 0;
        auto& task = w.tasks.front();
        if (auto r = std::get_if<GetPosEvMsg>(&task); r && cmd == POSEVSYNC) {
            auto page = PosDecode<PosEvSync>(data);
            Continuity(page,std::make_pair(r->cursor_height,r->cursor_id),[](const auto& e){return e.Key();});
            for (const auto& e : page.rows) {
                if (e.height < r->from || e.height > r->to || !w.seen.insert(e.Identity()).second)
                    throw std::ios_base::failure("invalid evidence projection");
                auto s = Scope(e.height);
                const auto& ids = s.committee.identities;
                if (++w.counts[e.height] > ids.size() || std::find(ids.begin(),ids.end(),e.staker) == ids.end())
                    throw std::ios_base::failure("invalid evidence");
                w.evidence.push_back(e);
            }
            if (page.more_available) {
                if (page.next.first > r->to) throw std::ios_base::failure("invalid evidence cursor");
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
            if (!r->target.IsNull() && (page.rows.size() > 1 || page.more_available))
                throw std::ios_base::failure("invalid requested conflict");
            for (const auto& p : page.rows) {
                auto id = p.Key(genesis);
                if (key != PosCompetition{p.height,p.scope} || p.gen < r->min_gen ||
                    (!r->target.IsNull() && r->target != id.second) || !w.roots.insert(id.second).second || !w.pending[key].emplace(id,p).second)
                    throw std::ios_base::failure("invalid conflict projection");
            }
            if (page.more_available) std::tie(r->cursor_gen,r->cursor_root) = page.next;
            else w.tasks.pop_front();
        } else if (auto r = std::get_if<GetPosFSigsMsg>(&task); r && cmd == POSFSIGSYNC) {
            auto page = PosDecode<PosFSigSync>(data);
            Continuity(page,std::make_pair(r->cursor_block,r->start_member),[](const auto& f){return std::make_pair(f.block,f.member);});
            for (const auto& f : page.rows) {
                if (f.height != r->height || !w.signatures.emplace(f.block,f.member).second)
                    throw std::ios_base::failure("invalid signature projection");
                w.shares.emplace_back(r->scope,f);
            }
            if (page.more_available) std::tie(r->cursor_block,r->start_member) = page.next;
            else w.tasks.pop_front();
        } else throw std::ios_base::failure("unexpected finality page");
        Drain(peer,ip,now,out);
        return Result::VERIFIED;
    }

    void Tick(CNode& node, int64_t now, Output& out,bool known)
    {
        if (!healthy || Downloading() || !PosFinalityActiveAt(chain.Height()+1)) {
            stores.startup_synced = false;
            peers.clear();
            return;
        }
        Prepare();
        uint64_t generation;
        MainchainValidatedTip(&generation);
        const auto check = std::make_tuple(chain.Tip()->GetBlockHash(),stores.final.revision,generation);
        if (prune_check != check || now-last_prune_check >= 1000) {
            prune_check = check;
            last_prune_check = now;
            auto& fork = PosCurrentFork(manager,{},nullptr,true);
            if (ForkComplete(fork)) Prune(fork);
        }
        if (restore_pending && now-last_restore >= 1000) Restore();
        auto& peer = peers[node.GetId()];
        peer.ip = node.addr;
        peer.reserved = known || !node.IsInboundConn();
        auto& budget = peer.reserved ? reserved_failures : failures;
        const auto [address,subnet] = PosFailureKeys(node.addr,node.GetId());
        const auto ip = node.addr.ToStringIP();
        peer.ev.Expire(now);
        peer.conf.Expire(now);
        peer.target.Expire(now);
        peer.sig.Expire(now);
        for (auto it = peer.headers.begin(); it != peer.headers.end();) {
            if (now >= it->second.deadline) { it = peer.headers.erase(it); continue; }
            if (!Retained(it->first)) { ++it; continue; }
            auto batch = peer.headers.extract(it++);
            for (const auto& [cmd,bytes] : batch.mapped().items) {
                if (!budget.Allow(address,subnet,now)) break;
                try {
                    if (cmd == POSRNDCERT)
                        Certificate(peer,PosDecode<PosRoundCertMsg>(bytes),node.addr.ToStringIP(),now,out);
                    else if (cmd == POSFINALSIG) Signature(PosDecode<PosFinalSig>(bytes),out,node.addr.ToStringIP(),now);
                    else Proof(PosDecode<PosFinalProof>(bytes),out);
                } catch (const dbwrapper_error&) { throw; }
                  catch (const PosBadSignature&) { throw; }
                  catch (const std::runtime_error&) { continue; }
            }
        }
        if (!deferred.empty() && now-last_retry >= 1000) {
            last_retry = now;
            auto next = deferred.upper_bound(retried);
            if (next == deferred.end()) next = deferred.begin();
            retried = next->first;
            auto item = deferred.extract(next);
            try {
                const auto& [record,source] = item.mapped();
                const auto result = Evidence(peer,record,source,now,out,false);
                if (result == PosEvidenceResult::Released || (result == PosEvidenceResult::Rejected && record.type == 4)) {
                    Signature(PosDecode<PosFinalSig>(record.first),out,source,now);
                    Signature(PosDecode<PosFinalSig>(record.second),out,source,now);
                }
            } catch (const dbwrapper_error&) { throw; }
              catch (const std::runtime_error&) { deferred.insert(std::move(item)); }
        }
        if (now >= peer.next_proof) {
            // A block archives the proofs of its ancestors only. A peer on
            // another branch learns the last one from this message.
            peer.next_proof = now+POS_PROOF_ANNOUNCE_MS;
            if (const auto* last = PosCurrentFork(manager,{},nullptr,true).HighestProof(chain)) {
                if (const auto proof = stores.final.Get(last->GetBlockHash())) out.direct.emplace_back(POSFINPROOF,PosEncode(*proof));
            }
        }
        if (node.IsInboundConn() || node.IsFeelerConn() || node.IsAddrFetchConn()) return;
        auto& w = peer.walk;
        if (w.done) {
            if (!stores.startup_synced && w.tip != chain.Tip()->GetBlockHash()) w = Walk{};
            else {
                if (!stores.startup_synced && Enough()) {
                    for (auto& [id,p] : peers) if (p.walk.done && p.walk.tip != w.tip) p.walk = Walk{};
                    if (Enough()) ResyncComplete(now);
                }
                return;
            }
        }
        // Let the activation parent announcement precede the first walk.
        // A peer still processing that block ignores activated traffic.
        if (!w.started && !w.retry && chain.Height()+1 == g_pos_finality_height) {
            w.retry = now+3000;
            return;
        }
        if (w.deadline && now >= w.deadline) {
            // Empty terminal pages have no nonce. Do not reuse a connection
            // with a late reply for the same command. Other walks continue.
            w.Fail(now);
            node.fDisconnect = true;
            return;
        }
        if (w.deadline || now < w.retry) return;
        if (!budget.Allow(address,subnet,now)) return;
        if (!w.started || w.tip != chain.Tip()->GetBlockHash() || now-w.started >= 300000) {
            if (!Start(w,now)) return;
        } else {
            try {
                if (!Drain(peer,ip,now,out) || w.done) return;
            } catch (const PosBadSignature&) {
                w.Fail(now);
                node.fDisconnect = true;
                throw;
            } catch (const std::ios_base::failure&) {
                w.Fail(now);
                node.fDisconnect = true;
                return;
            }
        }
        if (now-w.batch >= 10000) { w.batch = now; w.pages = 0; }
        if (w.pages >= 256) return;
        auto& task = w.tasks.front();
        const bool paced = std::visit([&](const auto& request) {
            using T = std::decay_t<decltype(request)>;
            if constexpr (std::is_same_v<T,GetPosEvMsg>) {
                return request.cursor_height || !request.cursor_id.IsNull() || peer.evidence_requests.Start(now);
            } else if constexpr (std::is_same_v<T,GetPosConfMsg>) {
                return request.cursor_gen || !request.cursor_root.IsNull() ||
                    (request.target.IsNull() ? peer.conf_requests : peer.target_requests).Start(now);
            } else {
                return request.start_member || !request.cursor_block.IsNull() || peer.sig_requests.Start(now);
            }
        },task);
        if (!paced) return;
        std::visit([&](auto& request) {
            using T = std::decay_t<decltype(request)>;
            const auto* command = std::is_same_v<T,GetPosEvMsg> ? GETPOSEV :
                std::is_same_v<T,GetPosConfMsg> ? GETPOSCONF : GETPOSFSIGS;
            out.direct.emplace_back(command,PosEncode(request));
        },task);
        ++w.pages;
        w.deadline = now+POS_SYNC_PAGE_TIMEOUT_MS;
    }

    Result Receive(CNode& node, const std::string& cmd, Span<const unsigned char> data, bool known, Output& out)
    {
        auto& peer = peers[node.GetId()];
        peer.reserved = known || !node.IsInboundConn();
        const auto now = PosSigningSteadyMs();
        const auto [address,subnet] = PosFailureKeys(node.addr,node.GetId());
        const auto ip = node.addr.ToStringIP();
        auto& budget = known || !node.IsInboundConn() ? reserved_failures : failures;
        if (!budget.Allow(address,subnet,now)) return Result::DROP;
        Prepare();
        if (cmd == GETPOSEV || cmd == GETPOSCONF || cmd == GETPOSFSIGS) {
            Serve(peer,cmd,data,node.addr.ToStringIP(),HexStr(node.addr.GetGroup({})),!node.addr.IsRoutable(),now,out);
            return Result::DROP;
        }
        if (cmd == POSCONFSYNC || cmd == POSEVSYNC || cmd == POSFSIGSYNC) {
            try {
                return Page(peer,cmd,data,ip,now,out);
            } catch (const PosBadSignature&) {
                peer.walk.Fail(now);
                node.fDisconnect = true;
                throw;
            } catch (const std::ios_base::failure&) {
                node.fDisconnect = true;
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
        if (cmd == POSFINALSIG) {
            auto f = PosDecode<PosFinalSig>(data);
            if (!PosFinalityActiveAt(f.height)) return Result::DROP;
            return Missing(peer,f.block,cmd,data,now,out) ? Result::DROP : Signature(f,out,ip,now);
        }
        if (cmd == POSFINPROOF) {
            auto p = PosDecode<PosFinalProof>(data);
            if (!PosFinalityActiveAt(p.height)) return Result::DROP;
            return Missing(peer,p.block,cmd,data,now,out) ? Result::DROP : Proof(p,out);
        }
        if (cmd == POSEVIDENCE)
            return Evidence(peer,PosDecode<PosEvidenceRecord>(data),ip,now,out,false) == PosEvidenceResult::Accepted ? Result::VERIFIED : Result::DROP;
        if (cmd == POSCONFPRF)
            return Conflict(peer,PosDecode<PosConflictProof>(data),ip,now,out) ? Result::VERIFIED : Result::DROP;
        if (cmd == POSRNDCERT) {
            if (!known && node.IsInboundConn()) {
                if (!variants.Allow(address,subnet,now)) return Result::DROP;
                variants.Failed(address,subnet,now);
            }
            auto m = PosDecode<PosRoundCertMsg>(data);
            if (!PosFinalityActiveAt(m.height)) return Result::DROP;
            return Missing(peer,m.block,cmd,data,now,out) ? Result::DROP : Certificate(peer,m,ip,now,out);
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

PosFinalityEngine& PosFinalityNetworkTestAccess::Engine(ChainstateManager& manager)
{
    return Network(manager).engine;
}

void PosFinalityNetworkTestAccess::Stage(ChainstateManager& manager,NodeId id,const Request& request,int64_t now)
{
    auto& net = Network(manager);
    auto& w = net.peers[id].walk;
    w = Walk{};
    w.started = now;
    w.deadline = now+POS_SYNC_PAGE_TIMEOUT_MS;
    w.tip = net.chain.Tip()->GetBlockHash();
    w.tasks.emplace_back(request);
}

PosFinalityNetworkTestAccess::State PosFinalityNetworkTestAccess::Inspect(ChainstateManager& manager,NodeId id)
{
    auto& net = Network(manager);
    const auto& w = net.peers[id].walk;
    return {net.deferred.size(),net.rounds.size(),w.evidence.size(),w.shares.size(),
            net.restore_pending,bool(net.signed_blocks),net.healthy,net.pruned};
}

void PosFinalityNetworkTestAccess::PrimeSignatureIndex(ChainstateManager& manager)
{
    Network(manager).signed_blocks.emplace();
}

void PosFinalityNetworkTestAccess::FillDeferred(ChainstateManager& manager)
{
    auto& net = Network(manager);
    for (uint32_t i = 1; net.deferred.size() < 256; ++i) net.deferred.try_emplace(uint256{uint8_t(i)});
}

void PosFinalityNetworkTestAccess::FillRounds(ChainstateManager& manager,const PosRevote& v)
{
    auto& net = Network(manager);
    for (uint32_t i = 1; net.rounds.size() < 128; ++i) {
        auto other = v;
        other.block = uint256{uint8_t(i)};
        net.rounds.try_emplace(Round(other));
    }
}

PosRevoteClock& PosFinalityNetworkTestAccess::Clock(ChainstateManager& manager,const PosLiveScope& s,int64_t now)
{
    auto& net = Network(manager);
    return net.engine.Clock(s,now,net.OrdinarySchedule(s,now));
}

bool PosFinalityNetworkTestAccess::Revote(ChainstateManager& manager,const std::string& cmd,const PosBytes& bytes,int64_t now)
{
    Output out;
    return Network(manager).Revote(cmd,bytes,now,out) == Result::VERIFIED &&
        std::find(out.flood.begin(),out.flood.end(),Packet{cmd,bytes}) != out.flood.end();
}

void PosFinalityNetworkTestAccess::ResyncComplete(ChainstateManager& manager,int64_t now)
{
    Network(manager).ResyncComplete(now);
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
            try {
                result = net.Receive(node,cmd,data,known,out);
            } catch (const PosBadSignature&) {
                result = Result::BAD_SIGNATURE;
            }
            if (result == Result::BAD_SIGNATURE) {
                auto& budget = known || !node.IsInboundConn() ? net.reserved_failures : net.failures;
                const auto [address,subnet] = PosFailureKeys(node.addr,node.GetId());
                budget.Failed(address,subnet,PosSigningSteadyMs());
            }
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

bool PosIndexFinalityJournal(ChainstateManager& manager)
{
    try {
        std::shared_ptr<PosFinalityStores> stores;
        {
            LOCK(cs_main);
            manager.FinalityStores();
            stores = manager.m_pos_stores;
        }
        PosFinalityJournal(stores->db).IndexBodies();
        return true;
    } catch (const std::exception& e) {
        LogPrintf("PoS: cannot index the finality journal: %s\n",e.what());
        return false;
    }
}

bool PosRestoreFinality(ChainstateManager& manager)
{
    AssertLockHeld(cs_main);
    try {
        manager.FinalityStores().startup_synced = false;
        Network(manager).Restore();
        return true;
    } catch (const std::exception& e) {
        LogPrintf("PoS: cannot restore finality records: %s\n",e.what());
        return false;
    }
}

PosNetworkResult PosSyncFinality(ChainstateManager& manager,CConnman& conn,CNode& node,bool known)
{
    Result result = Result::DROP;
    if (!g_pos_finality_height) return result;
    Output out;
    bool replay = false;
    {
        LOCK(cs_main);
        if (!manager.m_pos_stores || !manager.m_pos_stores->network) return result;
        auto& net = *manager.m_pos_stores->network;
        try {
            net.Tick(node,PosSigningSteadyMs(),out,known);
        } catch (const PosBadSignature&) {
            auto& budget = known || !node.IsInboundConn() ? net.reserved_failures : net.failures;
            const auto [address,subnet] = PosFailureKeys(node.addr,node.GetId());
            budget.Failed(address,subnet,PosSigningSteadyMs());
            result = Result::BAD_SIGNATURE;
        } catch (const dbwrapper_error& e) {
            net.healthy = net.stores.startup_synced = false;
            LogPrintf("PoS: finality state unavailable: %s\n",e.what());
        } catch (const std::runtime_error& e) {
            net.peers[node.GetId()].walk.Fail(PosSigningSteadyMs());
            if (!net.Enough()) net.stores.startup_synced = false;
            LogPrint(BCLog::NET,"PoS: sync interrupted: %s\n",e.what());
        }
        if (out.reconcile) PosInvalidateFork(net.stores);
        replay = manager.ActiveChainstate().PosRivalReplayDue(PosSigningSteadyMs());
    }
    out.Send(conn,&node);
    if (out.reconcile || replay) {
        BlockValidationState state;
        if (!manager.ActiveChainstate().ActivateBestChain(state))
            LogPrintf("PoS: cannot reconcile evidence: %s\n",state.ToString());
    }
    return result;
}

uint64_t PosArchiveWeight(const CMutableTransaction& archives)
{
    // Allow the output count to cross a CompactSize boundary.
    uint64_t bytes = archives.vout.empty() ? 0 : 4;
    for (const auto& output : archives.vout) bytes += ::GetSerializeSize(output,PROTOCOL_VERSION);
    return bytes * WITNESS_SCALE_FACTOR;
}

void PosAddArchives(ChainstateManager& manager,const CBlockIndex& parent,CMutableTransaction& tx)
{
    AssertLockHeld(cs_main);
    auto& stores = manager.FinalityStores();
    auto& view = PosCurrentFork(manager,{},nullptr,true);
    auto append = [&](PosBytes tag,const PosBytes& bytes) {
        tag.insert(tag.end(),bytes.begin(),bytes.end());
        tx.vout.emplace_back(policyAsset,0,CScript{} << OP_RETURN << tag);
    };
    std::set<uint32_t> archived;
    for (auto* p = &parent; p && PosFinalityActiveAt(p->nHeight); p = p->pprev) {
        if (p->pos_archived_height) archived.insert(p->pos_archived_height);
        if (archived.count(p->nHeight) || !view.ChainAnchorsStand(*p)) continue;
        if (auto proof = stores.final.Get(p->GetBlockHash())) {
            append({'S','E','Q','F','I','N'},PosEncode(PosArchiveFinal{*proof}));
            break;
        }
    }
    const int h = parent.nHeight+1;
    PosArchiveEvidence ev;
    for (int lo = std::max(g_pos_finality_height,h-g_pos_exclusion_heights); lo <= h && ev.rows.size() < 32;) {
        GetPosEvMsg request;
        request.from = lo;
        request.to = std::min(h,lo+99);
        auto snapshot = stores.evidence.Snapshot(request,[](const auto&){return true;});
        PosEvSync page;
        do {
            page = snapshot.Read(page.next);
            for (const auto& e : page.rows) {
                if (e.type > 2) continue;
                auto c = PosRoundCommitteeOf(parent.GetAncestor(e.height-1)->GetBlockHash());
                if (c && ValidateSeqEvRecord(e,h,&parent,*c,Params().GetConsensus().hashGenesisBlock))
                    ev.rows.push_back(e);
                if (ev.rows.size() == 32) break;
            }
        } while (page.more_available && ev.rows.size() < 32);
        lo = request.to+1;
    }
    if (!ev.rows.empty()) append({'S','E','Q','E','V'},PosEncode(ev));
}

namespace {
/** A body checked against the active parent has no indexed certificate yet.
 * Never expose its temporary index to fork choice or the peer handler. */
struct ProposalContext {
    PosFinalityNetwork& net;
    uint256 hash;
    CBlockIndex index;
    ProposalContext(PosFinalityNetwork& n,const CBlock& b) : net(n), hash(b.GetHash()), index(b)
    {
        auto* parent = net.chain.Tip();
        if (!parent || parent->GetBlockHash() != b.hashPrevBlock || int(b.block_height) != parent->nHeight+1)
            throw std::runtime_error("stale proposal");
        index.phashBlock = &hash;
        index.pprev = parent;
        index.nHeight = b.block_height;
        index.finality_epoch = parent->finality_epoch;
        net.proposal = &index;
    }
    ~ProposalContext() { net.proposal = nullptr; }
};

PosFinalityEntry Ordinary(const CBlockIndex& b, const CPubKey& id,PosSignKind kind,uint32_t round)
{
    PosFinalityEntry e;
    e.staker = id;
    e.kind = kind;
    e.height = b.nHeight;
    e.epoch = b.finality_epoch;
    e.round = round;
    e.parent = b.pprev->GetBlockHash();
    e.block = b.GetBlockHash();
    e.scope = PosScopeParent(b.pprev)->GetBlockHash();
    return e;
}

bool EligibleProposal(PosFinalityNetwork& net,const CBlock& b)
{
    if (!net.Ready() || b.hashPrevBlock != net.chain.Tip()->GetBlockHash()) return false;
    PosArchives a;
    if (!PosReadArchives(b,a) || a.escape) return false;
    auto& view = PosCurrentFork(net.manager,{},nullptr,true);
    if (!view.ChainAnchorsStand(*net.chain.Tip())) return false;
    return PosCachedAnchor(net.manager,{b.m_anchor_height,b.m_anchor_hash}) == AnchorStanding::Standing;
}
} // namespace

static void SigningFailure(ChainstateManager& manager,const dbwrapper_error& error)
{
    LOCK(cs_main);
    if (manager.m_pos_stores) {
        manager.m_pos_stores->startup_synced = false;
        if (manager.m_pos_stores->network) manager.m_pos_stores->network->healthy = false;
    }
    LogPrintf("PoS: signing storage unavailable: %s\n",error.what());
}

void PosRelayOrdinaryCertificate(CConnman& conn,const PosRoundCertMsg& msg)
{
    Output out;
    out.flood.emplace_back(POSRNDCERT,PosEncode(msg));
    out.Send(conn,nullptr);
}

bool PosCanPropose(ChainstateManager& manager,const CBlockIndex& tip) try
{
    LOCK(cs_main);
    auto& net = Network(manager);
    if (!net.Ready() || net.chain.Tip() != &tip) return false;
    auto d = net.engine.Decision(net.engine.Scope(tip));
    return d.conflict < 0 && !d.Winner();
} catch (const dbwrapper_error& error) {
    SigningFailure(manager,error);
    return {};
} catch (const PosFinalityUnavailable& error) {
    PosLogUnavailable(manager,error);
    return {};
}

std::string PosSigningHold(ChainstateManager& manager) try
{
    LOCK(cs_main);
    const CBlockIndex* tip = manager.ActiveChain().Tip();
    if (!tip || !PosFinalityActiveAt(tip->nHeight+1)) return {};
    if (auto hold = Network(manager).Hold(); !hold.empty()) return hold;
    if (!PosCurrentFork(manager,{},nullptr,true).ChainAnchorsStand(*tip)) return "Bitcoin anchor of the chain tip not confirmed";
    return {};
} catch (const dbwrapper_error& error) {
    SigningFailure(manager,error);
    return "finality storage unavailable (see debug.log)";
} catch (const PosFinalityUnavailable& error) {
    PosLogUnavailable(manager,error);
    return "finality state unavailable (see debug.log)";
}

bool PosSaveProposal(ChainstateManager& manager,CBlock& b,const CKey& key,bool& taken) try
{
    LOCK(cs_main);
    taken = false;
    auto& net = Network(manager);
    if (!EligibleProposal(net,b) || !PosCanPropose(manager,*net.chain.Tip())) return false;
    const bool saved = net.engine.Journal().Proposal(key.GetPubKey(),b,net.chain,
        [&](const auto& h){ return net.Retained(h); },net.relate,[&] {
        PosBytes sig;
        if (!key.Sign(b.GetHash(),sig)) sig.clear();
        return sig;
    });
    taken = !saved && net.engine.Journal().ProposalReduced(key.GetPubKey(),b);
    return saved;
} catch (const dbwrapper_error& error) {
    SigningFailure(manager,error);
    return {};
} catch (const PosFinalityUnavailable& error) {
    PosLogUnavailable(manager,error);
    return {};
}

PosLockState PosOrdinaryLocks(ChainstateManager& manager,const CPubKey& id,const CBlockIndex& tip,
                              uint32_t round,bool& prevoted,bool& precommitted) try
{
    LOCK(cs_main);
    PosLockState state;
    prevoted = precommitted = false;
    auto& net = Network(manager);
    // Only the votes at this height are read, whatever the record holds.
    for (const auto& e : net.engine.Journal().Votes(id,uint32_t(tip.nHeight+1))) {
        if (int(e.height) != tip.nHeight+1 || e.scope != PosScopeParent(&tip)->GetBlockHash() || e.gen) continue;
        if (e.round == round) {
            prevoted |= e.kind == PosSignKind::PREVOTE;
            precommitted |= e.kind == PosSignKind::PRECOMMIT;
        }
        if (e.kind != PosSignKind::PRECOMMIT) continue;
        CBlockHeader header;
        if (!net.stores.db.Read(Key('u',e.block),header) || header.GetHash() != e.block)
            throw dbwrapper_error("missing precommit anchor");
        state.precommits.push_back({e.block,header.m_anchor_height,header.m_anchor_hash,e.round});
        auto standing = PosCachedAnchor(manager,{header.m_anchor_height,header.m_anchor_hash});
        state.signed_at_height.emplace_back(e.block,standing == AnchorStanding::Standing ? PosAnchorStanding::STANDS :
            standing == AnchorStanding::Stale ? PosAnchorStanding::GONE : PosAnchorStanding::UNDECIDED);
    }
    return state;
} catch (const dbwrapper_error& error) {
    SigningFailure(manager,error);
    throw;
}

std::optional<PosBytes> PosOrdinarySign(ChainstateManager& manager,const CBlock& b,PosFinalityEntry request,
                                        const PosFinalityJournal::Sign& sign) try
{
    LOCK(cs_main);
    auto& net = Network(manager);
    if (!EligibleProposal(net,b)) return {};
    ProposalContext proposal(net,b);
    auto e = Ordinary(proposal.index,request.staker,request.kind,request.round);
    e.vr = request.vr;
    auto s = net.engine.Scope(*proposal.index.pprev);
    if (!net.engine.MayVote(s,e.staker,0,e.round,PosSigningSteadyMs())) return {};
    if (e.kind == PosSignKind::PRECOMMIT && !net.stores.db.Write(Key('u',e.block),b.GetBlockHeader(),true)) return {};
    return net.engine.Journal().Record(e,net.chain,[&](const auto& h){
        return h == e.block ? &proposal.index : net.Retained(h);
    },net.relate,sign);
} catch (const dbwrapper_error& error) {
    SigningFailure(manager,error);
    return {};
} catch (const PosFinalityUnavailable& error) {
    PosLogUnavailable(manager,error);
    return {};
}

std::optional<PosRoundCertMsg> PosOrdinaryAssemble(ChainstateManager& manager,const CBlock& b,uint32_t round,
    const std::vector<PosVote>& votes,const std::vector<CKey>& keys) try
{
    LOCK(cs_main);
    auto& net = Network(manager);
    if (!EligibleProposal(net,b)) return {};
    ProposalContext proposal(net,b);
    auto s = net.engine.Scope(*proposal.index.pprev);
    auto now = PosSigningSteadyMs();
    PosRevoteVote v;
    v.height = b.block_height;
    v.scope = s.key.second;
    v.block = proposal.hash;
    v.round = round;
    for (const auto& vote : votes) {
        if (vote.round != round || vote.block != v.block || vote.parent != b.hashPrevBlock ||
            vote.kind != PosVoteKind::PRECOMMIT || vote.member >= s.committee.identities.size()) continue;
        v.member = vote.member;
        v.sig = vote.sig;
        const auto& id = s.committee.identities[v.member];
        bool own = std::any_of(keys.begin(),keys.end(),[&](const auto& k){ return k.GetPubKey() == id; });
        net.engine.Precommit(s,v,now,own);
    }
    PosSigningView view{now,true,{},[&](const auto& x){return &x == &proposal.index;},net.relate};
    for (const auto& k : keys) {
        auto id = k.GetPubKey();
        PosBytes witness;
        if (round) {
            auto proof = VrfProve(k,PosRoundVrfAlpha(ComputePosSeed(s.anchor,v.height),round));
            if (!proof) continue;
            witness.assign(id.begin(),id.end());
            witness.insert(witness.end(),proof->begin(),proof->end());
        }
        auto cert = net.engine.Assemble(v,id,witness,view,[&](const uint256& digest){
            PosBytes sig;
            if (!k.Sign(digest,sig)) sig.clear();
            return sig;
        });
        if (cert) return cert;
    }
    return {};
} catch (const dbwrapper_error& error) {
    SigningFailure(manager,error);
    return {};
} catch (const PosFinalityUnavailable& error) {
    PosLogUnavailable(manager,error);
    return {};
}

// A certificate can arrive in the block before its standalone message.
// Relay only the admitted representative. Never rewrite the stored block.
void PosRelayConnectedCertificate(ChainstateManager& manager,CConnman& conn,const CBlock& block)
{
    Output out;
    {
        LOCK(cs_main);
        if (manager.ActiveChainstate().IsInitialBlockDownload() || !manager.m_pos_stores) return;
        try {
            auto& net = Network(manager);
            auto cert = ParsePosRoundCertSolution(block.proof.solution,true);
            if (!cert || cert->form == PosRoundCertForm::ESCAPE) return;
            auto s = net.Scope(block.block_height,block.hashPrevBlock);
            auto d = net.engine.Decision(s);
            const auto hash = block.GetHash();
            if (!d.Certified(hash)) return;
            auto [gen,round] = *d.candidates.at(hash).cert;
            auto best = net.stores.certs.Best(hash,gen,round);
            if (!best) return;
            if (gen) {
                PosBytes proof;
                if (!net.stores.db.Read(Key('D',best->cert.root),proof)) return;
                out.flood.emplace_back(POSCONFPRF,std::move(proof));
            }
            out.flood.emplace_back(POSRNDCERT,PosEncode(*best));
        } catch (const dbwrapper_error& e) {
            manager.m_pos_stores->startup_synced = false;
            manager.m_pos_stores->network->healthy = false;
            LogPrintf("PoS: certificate lookup failed: %s\n",e.what());
        } catch (const std::runtime_error& e) {
            LogPrint(BCLog::NET,"PoS: skipping certificate relay: %s\n",e.what());
        }
    }
    out.Send(conn,nullptr);
}

namespace {
void DriveRevote(PosFinalityNetwork& net,const PosLiveScope& s,const PosDecision& d,
                 const std::vector<CKey>& keys,const PosSigningView& view,Output& out)
{
    if (!d.Unresolved() || d.conflict >= UINT32_MAX) return;
    const auto winner = d.Winner();
    if (!winner) return;
    auto& engine = net.engine;
    auto& clock = engine.Clock(s,view.now,net.OrdinarySchedule(s,view.now));
    if (!clock.running) return;
    auto proof = engine.Preferred(s);
    if (!proof) return;
    const auto gen = uint32_t(d.conflict+1);
    const auto r = clock.schedule.At(view.now).round;
    std::vector<PosRevote> choices{{s.key.first,s.key.second,gen,r,*winner,proof->Key(net.genesis).second}};
    for (const auto& [key,box] : net.rounds) {
        if (!box.nomination) continue;
        const auto& n = *box.nomination;
        if (n.height != s.key.first || n.scope != s.key.second || n.gen != gen || n.round != r ||
            !engine.Nomination(s,n)) continue;
        if (n.block == *winner) choices.front() = n;
        else choices.push_back(n);
    }
    // Act applies the voter's own binding to each nominated candidate.
    for (const auto& v : choices) {
        const auto* b = net.Block(v.block);
        if (!b || !b->pprev) continue;
        auto* selected = net.Pool(v,view.now);
        if (!selected) continue;
        auto& pool = *selected;
        const auto& c = s.committee;
        auto leader = s.Leader(net.genesis,gen,r);
        for (const auto& k : keys) {
            auto id = k.GetPubKey();
            auto it = std::find(c.identities.begin(),c.identities.end(),id);
            if (it == c.identities.end()) continue;
            const uint16_t member = it-c.identities.begin();
            auto entry = Ordinary(*b,id,PosSignKind::REVOTE_NOMINATE,r);
            entry.gen = gen;
            entry.root = v.root;
            if (member == leader && !pool.nomination) {
                if (auto prior = engine.Prior(s,v)) entry.vr = prior->round;
                auto raw = engine.Act(s,entry,{},std::nullopt,view,[&]() -> PosBytes {
                    PosRevoteNomination n;
                    static_cast<PosRevote&>(n) = v;
                    n.member = member;
                    n.vr = entry.vr;
                    if (!k.Sign(PosRevoteNominateDigest(net.genesis,v.height,v.scope,gen,r,v.block,n.vr,v.root),n.sig))
                        return {};
                    return PosEncode(n);
                });
                if (raw) {
                    pool.nomination = PosDecode<PosRevoteNomination>(*raw);
                    out.flood.emplace_back(POSCONFPRF,PosEncode(*proof));
                    out.flood.emplace_back(POSREVNOM,*raw);
                }
            }
            if (!pool.nomination) continue;
            entry.vr = -1;
            for (bool pc : {false,true}) {
                auto& votes = pc ? pool.precommits : pool.prevotes;
                if (std::any_of(votes.begin(),votes.end(),[&](const auto& vote){return vote.member == member;})) continue;
                entry.kind = pc ? PosSignKind::REVOTE_PRECOMMIT : PosSignKind::REVOTE_PREVOTE;
                auto raw = engine.Act(s,entry,{},pool.nomination,view,[&]() -> PosBytes {
                    PosRevoteVote vote;
                    static_cast<PosRevote&>(vote) = v;
                    vote.member = member;
                    auto digest = pc ? PosRevotePrecommitDigest : PosRevotePrevoteDigest;
                    auto sig = BlsSignIn(pc ? BlsDomain::REVOTE_PRECOMMIT : BlsDomain::REVOTE_PREVOTE,
                                         PosBlsSeedFromKey(k),digest(net.genesis,v.height,v.scope,gen,r,v.block,v.root));
                    if (!sig) return {};
                    vote.sig = *sig;
                    return PosEncode(vote);
                });
                if (!raw) continue;
                votes.push_back(PosDecode<PosRevoteVote>(*raw));
                out.flood.emplace_back(pc ? POSREVPREC : POSREVPREV,*raw);
                if (!pc) {
                    if (auto polka = engine.Prevotes(s,votes)) {
                        out.flood.emplace_back(POSREVPOLKA,PosEncode(*polka));
                        out.reconcile = true;
                    }
                }
            }
        }
    }
    for (auto& [slot,box] : net.rounds) {
        if (!box.nomination || box.precommits.empty()) continue;
        const auto& n = *box.nomination;
        if (n.scope != s.key.second || n.height != s.key.first || n.gen != gen || n.block != *winner) continue;
        for (const auto& k : keys) {
            auto msg = engine.Assemble(n,k.GetPubKey(),{},view,[&](const uint256& digest){
                PosBytes sig;
                if (!k.Sign(digest,sig)) sig.clear();
                return sig;
            });
            if (msg && engine.Certificate(s,*msg)) {
                out.flood.emplace_back(POSRNDCERT,PosEncode(*msg));
                out.reconcile = true;
                return;
            }
        }
    }
}
} // namespace

bool PosDriveFinality(ChainstateManager& manager,CConnman* conn,const std::vector<CKey>& keys) try
{
    if (!conn) return false;
    Output out;
    std::shared_ptr<CBlock> escape;
    // Check the MTP gap without holding the chain lock. A changed parent
    // or Bitcoin tip discards this observation.
    const auto sampled = MainchainValidatedTip();
    const CBlockIndex* checked{nullptr};
    if (sampled) {
        LOCK(cs_main);
        auto& net = Network(manager);
        if (!net.Ready()) return false;
        auto& fork = PosCurrentFork(manager,{},nullptr,true);
        if (!net.ForkComplete(fork)) return true;
        checked = net.chain.Tip();
        while (checked && PosFinalityActiveAt(checked->nHeight) && !IsEscapeBlock(checked) &&
               !fork.IsBlockPosFinal(*checked,net.chain)) checked = checked->pprev;
    }
    const bool gap_ready = checked && int64_t{sampled->first}-checked->m_anchor_height >= 3 &&
        CheckEscapingStallMtpGap(checked->m_anchor_hash,sampled->second,checked->nHeight+1,false) == EscapeStallTimeVerdict::ALLOWED;
    {
        LOCK(cs_main);
        auto& net = Network(manager);
        if (!net.Ready()) return false;
        auto& chain = net.chain;
        auto& fork = PosCurrentFork(manager,{},nullptr,true);
        if (!net.ForkComplete(fork)) return true;
        const auto now = PosSigningSteadyMs();
        PosSigningView view{now,true,
            [&](const auto& b){return fork.IsBlockPosFinal(b,chain);},
            [&](const auto& b){return fork.ChainAnchorsStand(b);},net.relate};
        const int last = net.Prune(fork);
        for (int h = last+1; h <= chain.Height()+1; ++h) {
            auto s = net.Scope(h);
            auto d = net.engine.Decision(s);
            if (d.Unresolved() && (!net.notified.count(s.key) || net.notified.at(s.key) < d.conflict)) {
                if (auto p = net.engine.Preferred(s)) {
                    net.notified[s.key] = d.conflict;
                    out.flood.emplace_back(POSCONFPRF,PosEncode(*p));
                }
            }
            DriveRevote(net,s,d,keys,view,out);
            auto* b = chain[h];
            if (!b || !net.engine.Waited(*b,d,view)) continue;
            for (const auto& k : keys) {
                const auto& ids = s.committee.identities;
                auto it = std::find(ids.begin(),ids.end(),k.GetPubKey());
                if (it == ids.end()) continue;
                auto block = b->GetBlockHash();
                if (net.stores.db.Exists(Key('S',std::make_pair(s.key,std::make_pair(block,*it))))) continue;
                const uint16_t i = it-ids.begin();
                auto raw = net.engine.FinalSign(*b,i,view,[&]() -> PosBytes {
                    PosFinalSig f;
                    f.height = h;
                    f.epoch = b->finality_epoch;
                    f.parent = b->pprev->GetBlockHash();
                    f.block = block;
                    f.member = i;
                    auto sig = BlsSignIn(BlsDomain::FINAL,PosBlsSeedFromKey(k),
                                         PosFinalSigDigest(net.genesis,h,f.epoch,block));
                    if (!sig) return {};
                    f.sig = *sig;
                    return PosEncode(f);
                });
                if (!raw) continue;
                net.DetectFinal(PosDecode<PosFinalSig>(*raw),*it,s.key,{},now,out);
                out.flood.emplace_back(POSFINALSIG,*raw);
                out.reconcile = true;
                if (auto proof = net.stores.final.Get(block)) {
                    out.flood.emplace_back(POSFINPROOF,PosEncode(*proof));
                    break;
                }
            }
        }
        const auto btc = MainchainValidatedTip();
        if (!btc) {
            net.engine.ResetEscapeReady();
        } else if (!out.reconcile && !keys.empty()) {
            auto p = chain.Tip();
            while (p && PosFinalityActiveAt(p->nHeight) && !IsEscapeBlock(p) && !view.final(*p)) p = p->pprev;
            if (p && p->nHeight >= g_pos_finality_height - 1) {
                const int64_t gap = gap_ready && checked == p && btc == sampled ? g_pos_escape_stall_mtp_gap : -1;
                const bool preconditions_met =
                    btc->first - p->m_anchor_height >= 3 && gap >= g_pos_escape_stall_mtp_gap;
                std::vector<std::pair<const CKey*, std::optional<size_t>>> ordered;
                ordered.reserve(keys.size());
                if (preconditions_met) {
                    std::map<CPubKey, size_t> ranks;
                    try {
                        ranks = net.engine.EscapeRanks(net.engine.Scope(*p));
                    } catch (const PosFinalityUnavailable&) {
                    }
                    for (const auto& k : keys) {
                        auto it = ranks.find(k.GetPubKey());
                        ordered.emplace_back(&k, it == ranks.end() ? std::nullopt : std::make_optional(it->second));
                    }
                    if (ordered.size() > 1) {
                        std::stable_sort(ordered.begin(), ordered.end(), [](const auto& a, const auto& b) {
                            if (a.second && b.second) return *a.second < *b.second;
                            return a.second.has_value() && !b.second.has_value();
                        });
                    }
                } else {
                    // Still call EscapeParent once so the engine tracks the stall
                    // start time and clears escape_ready when preconditions fail.
                    ordered.emplace_back(&keys.front(), std::nullopt);
                }
                for (const auto& [key_ptr, known_rank] : ordered) {
                    const CKey& key = *key_ptr;
                    const auto id = key.GetPubKey();
                    if (net.engine.EscapeParent(id, btc->first, gap, view, known_rank) != p) continue;
                    const auto s = net.engine.Scope(*p);
                    const auto& ids = s.committee.identities;
                    const auto i = std::find(ids.begin(), ids.end(), id) - ids.begin();
                    if (i >= int64_t(ids.size())) continue;
                    // Reuse any previously persisted escape for (id, parent, anchor)
                    // before assembling or signing a fresh filled template.
                    if (btc->first >= 0) {
                        const std::pair<uint32_t, uint256> anchor_key{static_cast<uint32_t>(btc->first), btc->second};
                        if (auto prior = net.engine.Journal().LoadEscape(id, p->GetBlockHash(), p->nHeight + 1, anchor_key)) {
                            if (prior->vtx.empty()) continue; // compacted: the slot is taken
                            const int64_t max_stamp = GetTime<std::chrono::seconds>().count() + POS_PARENT_AHEAD_SLACK_SECONDS;
                            auto saved = ParsePosRoundCertSolution(prior->proof.solution, true);
                            BlockValidationState saved_state;
                            if (prior->GetBlockTime() > max_stamp || !saved ||
                                !PosVerifyFinalCertificate(*prior, p, *saved, s.committee, net.genesis, true)) {
                                continue;
                            }
                            if (!TestEscapeBlockValidity(manager, *prior, *p, saved_state) &&
                                saved_state.GetRejectReason() != "escape-parent-rewind-failed") {
                                continue;
                            }
                            escape = std::make_shared<CBlock>(std::move(*prior));
                            break;
                        }
                    }
                    auto sign_and_validate = [&](CBlock& candidate) -> bool {
                        PosRoundCert cert;
                        cert.form = PosRoundCertForm::ESCAPE;
                        cert.seats = s.committee.seats[i];
                        cert.bitfield = PosRoundBitfield(ids.size());
                        PosBitfieldSet(cert.bitfield, i);
                        const auto hash = candidate.GetHash();
                        auto sig = BlsSignIn(BlsDomain::VALVE, PosBlsSeedFromKey(key), PosValveDigest(net.genesis, hash));
                        if (!sig || !key.Sign(hash, cert.leader_sig)) return false;
                        cert.agg_sig = *sig;
                        candidate.proof.solution = EncodePosRoundCertSolution(cert);
                        PosArchives archives;
                        BlockValidationState state;
                        if (!PosReadArchives(candidate, archives) || !archives.escape) return false;
                        if (!PosVerifyFinalCertificate(candidate, p, cert, s.committee, net.genesis, true)) return false;
                        // Template assembly validated with proof.solution empty; check the complete
                        // signed block (solution size and final weight included) before journaling.
                        if (!TestEscapeBlockValidity(manager, candidate, *p, state)) {
                            LogPrintf("PoS: escape candidate with %u transaction(s) failed pre-journal validation (%s)\n",
                                      (unsigned)(candidate.vtx.size() > 0 ? candidate.vtx.size() - 1 : 0), state.ToString());
                            return false;
                        }
                        return true;
                    };
                    auto body = PosEscapeTemplate(manager, *p, key, *btc, /*allow_txs=*/true);
                    if (!body) continue;
                    if (!sign_and_validate(*body)) {
                        if (body->vtx.size() <= 1) continue;
                        LogPrintf("PoS: falling back to coinbase-only escape template before journaling\n");
                        body = PosEscapeTemplate(manager, *p, key, *btc, /*allow_txs=*/false);
                        if (!body || !sign_and_validate(*body)) continue;
                    }
                    if (!net.engine.Journal().SaveEscape(id, *body)) continue;
                    auto saved = ParsePosRoundCertSolution(body->proof.solution, true);
                    if (!saved || !PosVerifyFinalCertificate(*body, p, *saved, s.committee, net.genesis, true)) continue;
                    escape = std::move(body);
                    break;
                }
            }
        }
        if (out.reconcile) PosInvalidateFork(net.stores);
    }
    out.Send(*conn,nullptr);
    if (escape) {
        if (!manager.ProcessNewBlock(Params(),escape,true,nullptr)) LogPrintf("PoS: escape block refused\n");
        return false;
    }
    if (out.reconcile) {
        BlockValidationState state;
        if (!manager.ActiveChainstate().ActivateBestChain(state)) return false;
    }
    return true;
} catch (const dbwrapper_error& error) {
    SigningFailure(manager,error);
    return {};
} catch (const PosFinalityUnavailable& error) {
    PosLogUnavailable(manager,error);
    return {};
}
