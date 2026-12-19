// Distributed under the MIT software license, see COPYING.
#include <chainparams.h>
#include <chainparamsbase.h>
#include <key.h>
#include <pos_finality_forkchoice.h>
#include <rpc/blockchain.h>
#include <rpc/server.h>
#include <validation.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/system.h>
#include <vrf.h>
#include <pos_round_nominate.h>

#include <boost/test/unit_test.hpp>

namespace {
struct EngineSetup : BasicTestingSetup {
    int activation{g_pos_finality_height};
    bool pos{g_con_pos}, heights{g_con_blockheightinheader}, signed_blocks{g_signed_blocks};
    uint64_t minimum{g_pos_min_stake};
    const uint256 genesis{Params().GetConsensus().hashGenesisBlock};
    PosFinalityStores stores{gArgs.GetDataDirNet() / "engine",genesis};
    CChain chain;
    std::map<uint256,std::unique_ptr<CBlockIndex>> blocks;
    PosRoundCommitteeRecord committee;
    CKey keys[4];
    CBlockIndex *base, *x, *y;
    PosHistory history = [&](const uint256& hash) -> const CBlockIndex* {
        return blocks.count(hash) ? blocks.at(hash).get() : nullptr;
    };
    PosCommitteeLookup lookup = [&](const uint256& hash) {
        auto c = committee;
        c.parent = hash;
        c.height = history(hash)->nHeight+1;
        return std::make_optional(c);
    };
    PosFinalityEngine engine{stores,genesis,history,chain,lookup};
    PosSigningView view{0,true,[](const auto&){return false;},[](const auto&){return true;},{}};
    PosJudge standing = [](const auto& b){return PosAnchorPath{AnchorStanding::Standing,100-int(b.m_anchor_height)};};
    EngineSetup()
    {
        g_pos_finality_height = 1;
        g_pos_min_stake = 0;
        g_con_pos = g_con_blockheightinheader = g_signed_blocks = true;
        committee.quorum = 3;
        committee.has_leader_weights = true;
        for (int i = 0; i < 4; ++i) {
            keys[i].MakeNewKey(true);
            committee.identities.push_back(keys[i].GetPubKey());
            committee.seats.push_back(1);
            committee.bls.push_back(BlsDerivePubKey(Material(i)).value());
            committee.leader_weights[keys[i].GetPubKey()] = 100;
        }
        base = Add(nullptr);
        x = Add(base);
        y = Add(base);
        chain.SetTip(x);
        engine.Resynced(0);
    }
    ~EngineSetup()
    {
        g_pos_finality_height = activation;
        g_pos_min_stake = minimum;
        g_con_pos = pos;
        g_signed_blocks = signed_blocks;
        g_con_blockheightinheader = heights;
    }
    CBlockIndex* Add(CBlockIndex* parent, bool escape = false)
    {
        CBlockHeader header;
        header.nTime = blocks.size()+1;
        header.block_height = parent ? parent->nHeight+1 : 0;
        if (parent) header.hashPrevBlock = parent->GetBlockHash();
        header.proof.challenge = BuildPosBlsChallenge(keys[0].GetPubKey());
        auto it = blocks.emplace(header.GetHash(),std::make_unique<CBlockIndex>(header)).first;
        auto p = it->second.get();
        p->nHeight = header.block_height;
        p->pprev = parent;
        p->phashBlock = &it->first;
        if (parent) {
            p->BuildSkip();
            PosArchives archives;
            archives.escape = escape;
            PosSetArchiveMetadata(*p,archives);
        }
        return p;
    }
    PosBytes Material(int i) { return PosBytes(32,i+1); }
    PosBytes Sign(int i, const uint256& digest)
    {
        PosBytes sig;
        if (!keys[i].Sign(digest,sig)) throw std::runtime_error("signature failed");
        return sig;
    }
    PosBytes Share(int i,BlsDomain domain,const uint256& digest)
    {
        return BlsSignIn(domain,Material(i),digest).value();
    }
    PosBytes Agg(int count,BlsDomain domain,const uint256& digest)
    {
        std::vector<PosBytes> shares;
        for (int i=0; i<count; ++i) shares.push_back(Share(i,domain,digest));
        return BlsAggregate(shares).value();
    }
    PosRoundCertMsg Cert(const CBlockIndex* b,int count = 3)
    {
        PosRoundCertMsg m{uint32_t(b->nHeight),b->pprev->GetBlockHash(),b->GetBlockHash(),{},{}};
        auto& q = m.cert;
        q.seats = count;
        q.bitfield = {uint8_t((1<<count)-1)};
        q.agg_sig = Agg(count,BlsDomain::PRECOMMIT,PosPrecommitDigest(genesis,m.height,m.parent,0,m.block));
        q.leader_sig = Sign(0,PosQuorumCertHdrDigest(genesis,m.height,m.parent,0,m.block,q.bitfield,q.agg_sig));
        return m;
    }
    PosFinalSig Final(const CBlockIndex* b, uint16_t i)
    {
        PosFinalSig f;
        f.height = b->nHeight;
        f.block = b->GetBlockHash();
        f.parent = b->pprev->GetBlockHash();
        f.epoch = b->finality_epoch;
        f.member = i;
        f.sig = Share(i,BlsDomain::FINAL,PosFinalSigDigest(genesis,f.height,f.epoch,f.block));
        return f;
    }
    PosEvidenceRecord Pair(uint8_t type,int h,int i,PosBytes a,PosBytes b)
    {
        if (Hash(b)<Hash(a)) std::swap(a,b);
        return {type,uint32_t(h),keys[i].GetPubKey(),a,b};
    }
    PosBytes Vote(CBlockIndex* b,int i,PosVoteKind kind)
    {
        PosVote v{kind,uint32_t(b->nHeight),b->pprev->GetBlockHash(),0,b->GetBlockHash(),uint16_t(i),{}};
        v.sig = Share(i,v.Domain(),v.Digest(genesis));
        return PosEncode(v);
    }
};
}

BOOST_FIXTURE_TEST_SUITE(pos_finality_engine_tests, EngineSetup)

BOOST_AUTO_TEST_CASE(carry_window_and_immutable_filter)
{
    auto z = Add(x);
    auto p = Add(z);
    const auto& ids = committee.identities;
    x->pos_archived_pairs = {{ids[0],1}};
    z->pos_archived_pairs = {{ids[1],2}};
    p->pos_archived_pairs = {{ids[2],3},{ids[3],3}};
    BOOST_CHECK(engine.Scope(*p).carry == PosExcluded{ids[1]});
    auto escape = Add(p,true);
    escape->pos_archived_pairs = {{ids[3],4}};
    BOOST_CHECK(engine.Scope(*escape).carry == PosExcluded{ids[1]});
    auto current = *lookup(p->GetBlockHash());
    auto previous = [&](const auto& hash) {
        auto c = lookup(hash);
        c->seats[0] = 2;
        return c;
    };
    BOOST_CHECK(PosCarryExcl(*p,current,previous) == PosExcluded{std::min(ids[2],ids[3])});
    auto s = engine.Scope(*x);
    BOOST_CHECK(!engine.Certificate(s,Cert(z)));
    BOOST_CHECK_EQUAL(engine.Decision(s).conflict,-1);
    BOOST_CHECK(engine.Decision(s).candidates.empty());
    BOOST_CHECK(engine.Certificate(s,Cert(z,4)));
}

BOOST_AUTO_TEST_CASE(void_recertification_and_delayed_fuller_variant)
{
    auto s = engine.Scope(*base);
    const auto id = x->GetBlockHash();
    BOOST_REQUIRE(engine.Certificate(s,Cert(x)));
    BOOST_CHECK(engine.Decision(s).Certified(id));
    const auto pc = PosVoteKind::PRECOMMIT;
    auto e = Pair(1,1,1,Vote(x,1,pc),Vote(y,1,pc));
    BOOST_REQUIRE(engine.Evidence(s,e,{}));
    s = engine.Scope(*base);
    auto d = engine.Decision(s);
    BOOST_REQUIRE_EQUAL(d.conflict,0);
    BOOST_CHECK(d.Unresolved() && d.Winner() == id && !d.Certified(id));
    BOOST_CHECK(engine.Certificate(s,Cert(x,4)));
    BOOST_CHECK(engine.Decision(s).Unresolved());
    BOOST_CHECK(!engine.MayVote(s,keys[0].GetPubKey(),0,1,30000));
    auto proof = engine.Preferred(s);
    BOOST_REQUIRE(proof && proof->type == PosColdConflict::VOID_PROOF);
    auto invalid = *proof;
    invalid.citations[0].parent = id;
    BOOST_CHECK(!engine.Conflict(s,invalid));
    auto root = proof->Key(genesis).second;
    PosRevotePolka p;
    static_cast<PosRevote&>(p) = {1,s.key.second,1,1,id,root};
    p.signers = {4,{15}};
    p.sig = Agg(4,BlsDomain::REVOTE_PREVOTE,PosRevotePrevoteDigest(genesis,1,p.scope,1,1,id,root));
    BOOST_REQUIRE(engine.Polka(s,p));
    BOOST_CHECK(engine.Decision(s).Unresolved());
    auto m = Cert(x,4);
    auto& q = m.cert;
    q.form = PosRoundCertForm::REVOTE_QUORUM;
    q.gen = q.round = 1;
    q.root = root;
    q.seqcp = PosEncode<PosColdConflict>(*proof);
    q.agg_sig = Agg(4,BlsDomain::REVOTE_PRECOMMIT,PosRevotePrecommitDigest(genesis,1,p.scope,1,1,id,root));
    q.leader_sig = Sign(s.Leader(genesis,1,1),PosRevoteCertHdrDigest(genesis,1,p.scope,1,1,id,root,q.bitfield,q.agg_sig));
    BOOST_REQUIRE(engine.Certificate(s,m));
    BOOST_CHECK(engine.Decision(s).Certified(id));
    BOOST_CHECK_EQUAL(engine.Decision(s).conflict,0);
    BOOST_CHECK(!engine.MayVote(s,keys[0].GetPubKey(),0,2,45000));
}

BOOST_AUTO_TEST_CASE(shared_escape_votes_and_strict_final_evidence)
{
    auto e1 = Add(base,true), e2 = Add(base,true);
    auto a = Add(e1), b = Add(e2);
    auto s = engine.Scope(*e1);
    auto ev = Pair(2,2,2,Vote(a,2,PosVoteKind::PREVOTE),Vote(b,2,PosVoteKind::PREVOTE));
    BOOST_CHECK(!ValidateSeqEvRecord(ev,2,e1,s.committee,genesis));
    BOOST_CHECK(engine.Evidence(s,ev,{}));
    BOOST_CHECK(engine.Scope(*e2).excluded.count(ev.staker));
    using Journal = PosFinalityJournal;
    using Standing = Journal::Standing;
    auto relation = [](Standing verdict,PosAnchorRelation rel) {
        return [=](const auto&,const auto&){return Journal::AnchorVerdict{verdict,rel};};
    };
    auto f = Pair(4,2,0,PosEncode(Final(x,0)),PosEncode(Final(a,0)));
    auto comparable = relation(Standing::STANDING,PosAnchorRelation::COMPARABLE);
    BOOST_CHECK(!engine.Evidence(s,f,comparable));
    auto other = Add(y);
    f = Pair(4,2,0,PosEncode(Final(x,0)),PosEncode(Final(other,0)));
    BOOST_CHECK(!engine.Evidence(s,f,relation(Standing::UNDECIDED,PosAnchorRelation::COMPARABLE)));
    BOOST_CHECK(!engine.Evidence(s,f,relation(Standing::REPLACED,PosAnchorRelation::INCOMPARABLE)));
    BOOST_CHECK(engine.Evidence(s,f,comparable));
    BOOST_CHECK(engine.Scope(*x).excluded.count(f.staker));
    BOOST_CHECK(!engine.Scope(*base).excluded.count(f.staker));
}

BOOST_AUTO_TEST_CASE(header_pair_and_nominations)
{
    const auto s = engine.Scope(*base);
    auto make = [&](int count) {
        auto m = Cert(x,count);
        auto& q = m.cert;
        PosHeaderStub stub{PosQuorumCertHdrDigest(genesis,1,m.parent,0,m.block,q.bitfield,q.agg_sig),q.leader_sig};
        return std::make_pair(PosEncode(stub),PosHeaderTail{m.parent,m.block,{},q.bitfield,q.agg_sig});
    };
    auto a = make(3), b = make(4);
    if (Hash(b.first)<Hash(a.first)) std::swap(a,b);
    auto e = Pair(5,1,0,a.first,b.first);
    PosHeaderPair pair{e.Id(),0,0,{},a.second,b.second};
    BOOST_CHECK(!engine.Evidence(s,e,{}));
    BOOST_CHECK(engine.Evidence(s,e,{},pair));
    PosNominationStub n{1,s.key.second,1,x->GetBlockHash(),-1,{},{}};
    for (; n.round < 100; ++n.round) {
        auto alpha = PosRoundVrfAlpha(ComputePosSeed(s.anchor,1),n.round);
        n.vrf = VrfProve(keys[1],alpha).value();
        uint256 beta;
        if (VrfVerify(keys[1].GetPubKey(),alpha,n.vrf,beta) && PosRoundProposerEligible(PosRoundProposerScore(beta,100,400))) break;
    }
    auto nominate = [&](const uint256& block) {
        n.block = block;
        n.sig = Sign(1,PosNominateDigest(genesis,1,n.parent,n.round,block,n.vr));
        return PosEncode(n);
    };
    BOOST_CHECK(engine.Evidence(s,Pair(5,1,1,nominate(x->GetBlockHash()),nominate(y->GetBlockHash())),{}));
    PosRevoteNomination v;
    static_cast<PosRevote&>(v) = {1,s.key.second,1,2,{},uint256{42}};
    v.member = s.Leader(genesis,1,2);
    while (v.member < 2 && v.round < 100) {
        ++v.round;
        v.member = s.Leader(genesis,1,v.round);
    }
    auto revote = [&](const uint256& block) {
        v.block = block;
        v.sig = Sign(v.member,PosRevoteNominateDigest(genesis,1,v.scope,v.gen,v.round,block,v.vr,v.root));
        return PosEncode(v);
    };
    BOOST_CHECK(engine.Evidence(s,Pair(5,1,v.member,revote(x->GetBlockHash()),revote(y->GetBlockHash())),{}));
}

BOOST_AUTO_TEST_CASE(ranking_pending_signatures_and_proofs)
{
    const uint256 a{1}, b{2};
    PosDecision d;
    d.candidates[a].admitted = d.candidates[b].admitted = true;
    BOOST_CHECK(d.Winner() == a);
    d.candidates[b].cert = PosCoordinate{0,200};
    BOOST_CHECK(d.Winner() == b);
    d.candidates[a].signatures = 1;
    BOOST_CHECK(d.Winner() == a);
    d.conflict = 0;
    d.candidates[b].polka = PosCoordinate{1,1};
    BOOST_CHECK(d.Winner() == b);
    d.candidates[a].cert = PosCoordinate{1,2};
    BOOST_CHECK(d.Winner() == a);
    d.candidates[b].cert = PosCoordinate{1,3};
    BOOST_CHECK(d.Winner() == a);
    d.candidates[b].signatures = 1;
    BOOST_CHECK(d.Winner() == b);

    auto f = Final(x,0);
    BOOST_REQUIRE(engine.Signature(f));
    BOOST_CHECK(!engine.Signature(f));
    auto s = engine.Scope(*base);
    BOOST_CHECK(!engine.Decision(s).Winner());
    BOOST_REQUIRE(engine.Certificate(s,Cert(x)));
    BOOST_CHECK_EQUAL(engine.Decision(s).candidates.at(f.block).signatures,1);
    BOOST_REQUIRE(engine.Signature(Final(x,1)));
    BOOST_CHECK(!stores.final.Get(f.block));
    BOOST_REQUIRE(engine.Signature(Final(x,2)));
    auto proof = stores.final.Get(f.block);
    BOOST_REQUIRE(proof);
    BOOST_CHECK(PosVerifyFinalProof(*proof,x,s.committee,genesis));
    engine.Prune(50);
    BOOST_CHECK_EQUAL(engine.Decision(s).candidates.at(f.block).signatures,3);
}

BOOST_AUTO_TEST_CASE(strict_ancestors_continuous_wait_and_journal)
{
    auto z = Add(x);
    chain.SetTip(z);
    auto s = engine.Scope(*x);
    BOOST_REQUIRE(engine.Certificate(s,Cert(z)));
    auto d = engine.Decision(s);
    auto hash = z->GetBlockHash();
    BOOST_CHECK(!engine.Waited(*z,d,view));
    view.now = 60000;
    BOOST_CHECK(!engine.Waited(*z,d,view));
    view.final = [&](const auto& item){return &item == x;};
    BOOST_CHECK(!engine.Waited(*z,d,view));
    view.now += 14999;
    d.candidates[hash].signatures = 1;
    BOOST_CHECK(!engine.Waited(*z,d,view));
    ++view.now;
    BOOST_CHECK(engine.Waited(*z,d,view));
    auto bytes = engine.FinalSign(*z,0,view,[&]{return PosEncode(Final(z,0));});
    BOOST_REQUIRE(bytes);
    BOOST_CHECK_EQUAL(PosFinalityJournal(stores.db).Finals(keys[0].GetPubKey()).size(),1U);
    d.candidates[hash].cert = PosCoordinate{1,1};
    BOOST_CHECK(!engine.Waited(*z,d,view));
    view.now += 15000;
    view.standing = [](const auto&){return false;};
    BOOST_CHECK(!engine.Waited(*z,d,view));
    view.standing = [](const auto&){return true;};
    BOOST_CHECK(!engine.Waited(*z,d,view));
}

BOOST_AUTO_TEST_CASE(escape_stalls_and_scoped_release)
{
    auto id = keys[0].GetPubKey();
    BOOST_CHECK(!engine.EscapeParent(id,3,600,view));
    view.now = 240000;
    BOOST_CHECK(!engine.EscapeParent(id,2,600,view));
    BOOST_CHECK(!engine.EscapeParent(id,3,599,view));
    BOOST_CHECK(engine.EscapeParent(id,3,600,view) == base);
    auto s = engine.Scope(*base);
    BOOST_REQUIRE(engine.Certificate(s,Cert(x)));
    BOOST_CHECK(!engine.Waited(*x,engine.Decision(s),view));
    BOOST_CHECK(!engine.EscapeParent(id,3,600,view));
    view.now += 15000;
    BOOST_CHECK(engine.EscapeParent(id,3,600,view) == base);
    auto escape = Add(base,true), child = Add(escape);
    BOOST_CHECK(!PosEscapeReleases(*x,*child,&chain));
    chain.SetTip(child);
    BOOST_CHECK(PosEscapeReleases(*x,*child,&chain));
    BOOST_CHECK(!PosEscapeReleases(*escape,*child,&chain));
    auto cousin = Add(Add(y,true));
    BOOST_CHECK(!PosEscapeReleases(*Add(x),*cousin,nullptr));
}

BOOST_AUTO_TEST_CASE(transition_table)
{
    uint256 a{1},b{2};
    PosTransition r;
    r.nomination = r.binding = r.winner = a;
    BOOST_CHECK(r.Choose() == a);
    r.winner = b;
    r.leader = true;
    BOOST_CHECK(!r.Choose());
    r.leader = false;
    BOOST_CHECK(r.Choose() == a);
    r.nomination = b;
    BOOST_CHECK(!r.Choose());
    r.binding.reset();
    r.backing = false;
    r.lock = PosLock{a,{1,4}};
    r.replacement = PosLock{a,{0,200}};
    BOOST_CHECK(r.Choose() == b && !r.lock);
    r.lock = PosLock{b,{1,4}};
    r.replacement = PosLock{b,{2,1}};
    BOOST_CHECK(r.Choose() == b && r.lock && r.lock->slot.first == 2);
    r.backing = true;
    r.winner.reset();
    BOOST_CHECK(!r.Choose());
    r.justification = r.lock;
    BOOST_CHECK(r.Choose() == b);
    r.nomination = a;
    r.justification = PosLock{a,{2,1}};
    BOOST_CHECK(!r.Choose());
    r.justification->slot.second++;
    BOOST_CHECK(r.Choose() == a);
    r.winner = a;
    BOOST_CHECK(r.Choose() == a && !r.lock);
    BOOST_CHECK(r.Choose() == a);
    r.winner.reset();
    BOOST_CHECK(!r.Choose());
    r.conflict = false;
    BOOST_CHECK(r.Choose() == a);
}

BOOST_AUTO_TEST_CASE(settle_jump_and_exhaustion)
{
    PosRevoteClock clock;
    PosRoundSchedule ordinary;
    BOOST_CHECK(!clock.Start(0,0,ordinary,12));
    BOOST_CHECK(!clock.Start(0,14999,ordinary,12));
    BOOST_CHECK(!clock.Jump(14999,15,true,true,4,2));
    BOOST_REQUIRE(clock.Start(0,15000,ordinary,12));
    BOOST_CHECK_EQUAL(clock.schedule.At(15000).round,13U);
    const auto edge = clock.schedule.origin_ms + (clock.schedule.StartUs(14)+999)/1000 - 7000;
    BOOST_CHECK(!clock.Jump(edge-1,14,true,false,1,2));
    BOOST_CHECK(clock.Jump(edge,14,true,false,1,2));
    BOOST_CHECK(!clock.Jump(edge,17,true,false,1,2));
    BOOST_CHECK(clock.Jump(edge,17,false,false,2,2));
    BOOST_CHECK(clock.Jump(edge,20,false,true,0,2));
    BOOST_CHECK(!clock.Start(1,edge,ordinary,20));
    BOOST_CHECK(!clock.Start(UINT32_MAX,edge,ordinary,20));
    BOOST_CHECK(!clock.Start(1,edge,ordinary,UINT32_MAX));
}

BOOST_AUTO_TEST_CASE(assembly_grace_hold_and_restart)
{
    const auto s = engine.Scope(*base);
    const auto id = keys[0].GetPubKey();
    PosRevoteVote v;
    static_cast<PosRevote&>(v) = {1,s.key.second,0,0,x->GetBlockHash(),{}};
    auto supply = [&](int i) {
        v.member = i;
        v.sig = Share(i,BlsDomain::PRECOMMIT,PosPrecommitDigest(genesis,1,s.key.second,0,v.block));
        BOOST_REQUIRE(engine.Precommit(s,v,view.now,i==0));
    };
    supply(0);
    supply(1);
    BOOST_CHECK(engine.MayVote(s,id,0,1,0));
    supply(2);
    BOOST_CHECK(!engine.MayVote(s,id,0,1,28999));
    PosFinalityEngine restart(stores,genesis,history,chain,lookup);
    restart.Resynced(30000);
    BOOST_CHECK(!restart.MayVote(s,id,0,1,58999));
    BOOST_CHECK(restart.MayVote(s,id,0,1,59000));
    int signed_count = 0;
    auto sign = [&](const uint256& digest){++signed_count; return Sign(0,digest);};
    view.now = 14999;
    BOOST_CHECK(!engine.Assemble(v,id,{},view,sign));
    view.now = 15000;
    supply(3);
    const auto cert = engine.Assemble(v,id,{},view,sign);
    BOOST_REQUIRE(cert);
    BOOST_CHECK_EQUAL(cert->cert.seats,4);
    BOOST_REQUIRE(engine.Assemble(v,id,{},view,sign));
    BOOST_CHECK_EQUAL(signed_count,1);
    BOOST_REQUIRE(engine.Certificate(s,*cert));
    BOOST_CHECK(!engine.MayVote(s,id,0,1,15000));
    BOOST_REQUIRE(engine.Certificate(s,Cert(y)));
    PosRoundSchedule schedule;
    auto& clock = engine.Clock(s,15000,schedule);
    engine.Clock(s,30000,schedule);
    BOOST_CHECK(engine.MayVote(s,id,1,clock.schedule.At(30000).round,30000));
    PosAssembly a;
    BOOST_CHECK(a.Ready(0,4,4,3));
    PosAssembly partial;
    BOOST_CHECK(!partial.Ready(0,3,4,3));
    BOOST_CHECK(!partial.Ready(14999,3,4,3));
    BOOST_CHECK(partial.Ready(15000,3,4,3));
    BOOST_CHECK(!partial.Ready(15000,2,3,3));
}

BOOST_AUTO_TEST_CASE(nonfinal_precedence)
{
    PosForkView fork(standing);
    auto e = Add(base,true), f = Add(base,true);
    if (f->GetBlockHash() < e->GetBlockHash()) std::swap(e,f);
    auto child = Add(f), higher = Add(x);
    PosDecision shared;
    auto decide = [&](const CBlockIndex& parent){
        if (IsEscapeBlock(&parent)) return shared;
        PosDecision d;
        d.candidates[(&parent == base ? x : higher)->GetBlockHash()].cert = PosCoordinate{0,1};
        return d;
    };
    BOOST_CHECK(fork.Select(base,{higher,x,y},decide) == higher);
    BOOST_CHECK(fork.Select(base,{higher,f,x,e},decide) == e);
    shared.conflict = 0;
    BOOST_CHECK(fork.Select(base,{child,f,e},decide) == e);
    shared.candidates[child->GetBlockHash()].cert = PosCoordinate{1,1};
    BOOST_CHECK(fork.Select(base,{child,f,e},decide) == child);
    fork.Evaluate({x},{});
    BOOST_CHECK(fork.Select(base,{e,f,x,child},decide) == x);
    fork.Evaluate({},{});
    auto conflict = [](const auto&){PosDecision d; d.conflict = 1; return d;};
    BOOST_CHECK(fork.Select(base,{x,y,higher},conflict) == base);
}

BOOST_AUTO_TEST_CASE(proof_order_deep_bounds_and_ack)
{
    PosForkView fork(standing);
    auto p = Add(x), q = Add(Add(Add(base,true),true)), r = Add(Add(base,true));
    fork.Evaluate({q,p,r},{});
    BOOST_CHECK(fork.best == q && fork.Unresolved(*p) && !fork.Unresolved(*base));
    auto id = fork.conflict_id;
    BOOST_REQUIRE_EQUAL(id.size(),64U);
    BOOST_CHECK(!fork.Acknowledge(stores,""));
    BOOST_CHECK(!fork.Acknowledge(stores,"incorrect"));
    BOOST_CHECK(fork.Acknowledge(stores,id));
    std::string persisted;
    BOOST_CHECK(stores.db.Read(uint8_t{'a'},persisted) && persisted == id);
    auto next = Add(q);
    fork.Evaluate({p,r,q,next},{});
    BOOST_CHECK(fork.best == next && fork.Acknowledged() && !fork.Unresolved(*p));
    fork.Evaluate({p,r,q,next,y},{});
    BOOST_CHECK(!fork.Acknowledged() && fork.conflict_id != id);
    fork.Evaluate({q,r,p},{{1,y->GetBlockHash()}});
    BOOST_CHECK(fork.best == q);
    fork.Evaluate({r,p,q},{{1,x->GetBlockHash()}});
    BOOST_CHECK(fork.best == p && fork.disqualified.size() == 2);
    fork.acknowledged.clear();
    p->m_anchor_height = 5;
    fork.Evaluate({p,q,r},{});
    BOOST_CHECK(fork.Unresolved(*p));
    p->m_anchor_height = 6;
    fork.Evaluate({q,r,p},{});
    BOOST_CHECK(!fork.Unresolved(*p) && fork.Unresolved(*q) && !fork.conflict_id.empty());
    BOOST_CHECK(fork.best == p && fork.disqualified.count(q));
    p->m_anchor_height = 0;
    while (p->nHeight < 1440) p = Add(p);
    fork.Evaluate({q,p},{});
    BOOST_CHECK(fork.best == q);
    p = Add(p);
    fork.Evaluate({q,p},{});
    BOOST_CHECK(fork.best == p);
    auto t = Add(base);
    fork.Evaluate({x,t,y},{});
    const auto min = std::min({x->GetBlockHash(),y->GetBlockHash(),t->GetBlockHash()});
    BOOST_CHECK(fork.best->GetBlockHash() == min);
}

BOOST_AUTO_TEST_CASE(inherited_proof_and_rpc_status)
{
    auto child = Add(x), tip = Add(child);
    chain.SetTip(tip);
    std::map<const CBlockIndex*,PosAnchorPath> anchors;
    anchors[x] = {AnchorStanding::Standing,10};
    anchors[child] = {AnchorStanding::Standing,6};
    anchors[tip] = {AnchorStanding::Standing,3};
    anchors[y] = {AnchorStanding::Standing,8};
    PosForkView fork([&](const auto& b){return anchors.at(&b);});
    auto report = [&](bool cert = true,bool stalled = false,bool synced = true,bool trusted = true){
        UniValue out(UniValue::VOBJ);
        PosFinalityFields(out,*x,chain,fork,cert,stalled,synced,trusted);
        return out;
    };
    fork.Evaluate({tip,child},{});
    auto obj = report();
    BOOST_CHECK(obj["posfinal"].get_bool() && obj["healthy_chain"].get_bool());
    BOOST_CHECK_EQUAL(obj["anchordepth"].get_int(),6);
    BOOST_CHECK_EQUAL(obj["proofheight"].get_int(),2);
    BOOST_CHECK_EQUAL(obj["posstatus"].get_str(),"final");
    BOOST_CHECK_EQUAL(obj["blocks_since_epoch_change"].get_int(),-1);
    BOOST_CHECK(!obj["recent_epoch_change"].get_bool());
    BOOST_CHECK_EQUAL(obj["finalityepoch"].get_int(),0);
    BOOST_CHECK(obj["current_conflict_id"].get_str().empty());
    BOOST_CHECK(!report(true,true)["chain_operational"].get_bool());
    BOOST_CHECK(!report(true,false,false)["peers_synced"].get_bool());
    BOOST_CHECK(!report(true,false,true,false)["healthy_chain"].get_bool());
    anchors[child].status = AnchorStanding::Unknown;
    fork.Evaluate({tip,child},{});
    obj = report();
    BOOST_CHECK(!obj["posfinal"].get_bool());
    BOOST_CHECK_EQUAL(obj["anchordepth"].get_int(),-1);
    BOOST_CHECK_EQUAL(obj["proofheight"].get_int(),-1);
    BOOST_CHECK_EQUAL(obj["anchorstatus"].get_str(),"standing");
    BOOST_CHECK_EQUAL(obj["posstatus"].get_str(),"certified");
    BOOST_CHECK_EQUAL(report(false)["posstatus"].get_str(),"unverified");
    anchors[tip].status = AnchorStanding::Stale;
    fork.Evaluate({tip},{});
    BOOST_CHECK(fork.Path(*tip).status == AnchorStanding::Stale);
    anchors[child].status = AnchorStanding::Standing;
    fork.Evaluate({child,y},{});
    obj = report();
    BOOST_CHECK_EQUAL(obj["posstatus"].get_str(),"conflict");
    BOOST_CHECK(obj["finalityconflict"].get_bool() && obj["unresolvedconflict"].get_bool());
    BOOST_CHECK(obj["chain_operational"].get_bool() && !obj["healthy_chain"].get_bool());
    BOOST_CHECK_EQUAL(obj["conflictproofs"].size(),2U);
    BOOST_CHECK(!obj["conflictproofs"][0]["disqualified_by_sec6_3"].get_bool());
    BOOST_CHECK(fork.Acknowledge(stores,fork.conflict_id));
    obj = report();
    BOOST_CHECK(obj["finalityconflict_acked"].get_bool() && !obj["unresolvedconflict"].get_bool());
    BOOST_CHECK_EQUAL(obj["finalityconflict_acked_id"].get_str(),fork.conflict_id);
}

BOOST_AUTO_TEST_CASE(epoch_and_stall_boundaries)
{
    auto e = Add(base,true), child = Add(e);
    chain.SetTip(child);
    PosForkView fork(standing);
    auto status = [&](const CBlockIndex* p) {
        UniValue out(UniValue::VOBJ);
        PosFinalityFields(out,*p,chain,fork,false,false,true,true);
        return out;
    };
    e->m_anchor_height = 20;
    child->m_anchor_height = 25;
    BOOST_CHECK_EQUAL(status(e)["blocks_since_epoch_change"].get_int(),0);
    BOOST_CHECK(status(child)["recent_epoch_change"].get_bool());
    chain.SetTip(Add(child));
    BOOST_CHECK(status(child)["recent_epoch_change"].get_bool());
    child->m_anchor_height = 26;
    BOOST_CHECK(!status(child)["recent_epoch_change"].get_bool());
    fork.judge = [](const auto&){return PosAnchorPath{};};
    BOOST_CHECK(status(child)["recent_epoch_change"].get_bool());
    auto now = stores.started;
    BOOST_CHECK(!PosEscapeStall(stores,chain,fork,20,0,now));
    BOOST_CHECK(PosEscapeStall(stores,chain,fork,26,0,now));
    BOOST_CHECK(PosEscapeStall(stores,chain,fork,20,600,now+std::chrono::seconds{600}));
    chain.SetTip(e);
    BOOST_CHECK(PosEscapeStall(stores,chain,fork,20,0,now));
    chain.SetTip(base);
    BOOST_CHECK(!PosEscapeStall(stores,chain,fork,26,600,now));
}

BOOST_AUTO_TEST_CASE(public_parameter_locks)
{
    for (const auto* flag : {"-posfinalitywait","-posrevotewait","-posexclusionheights"}) {
        ArgsManager args;
        args.ForceSetArg(flag,"1");
        for (auto network : {CBaseChainParams::MAIN,CBaseChainParams::SEQUENTIA,CBaseChainParams::TESTNET})
            BOOST_CHECK_THROW(CreateChainParams(args,network),std::runtime_error);
        BOOST_CHECK_NO_THROW(CreateChainParams(args,CBaseChainParams::REGTEST));
    }
}

BOOST_FIXTURE_TEST_CASE(activated_rpc_contract, TestChain100Setup)
{
    struct Restore {
        int old{g_pos_finality_height};
        bool pos{g_con_pos};
        ~Restore() { CBlockIndex::SetNodeContext(nullptr); g_pos_finality_height = old; g_con_pos = pos; }
    } restore;
    CBlockIndex::SetNodeContext(&m_node);
    const CBlockIndex* tip;
    {
        LOCK(cs_main);
        tip = m_node.chainman->ActiveChain().Tip();
    }
    if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
    auto call = [&](const std::string& method,const std::string& value) {
        JSONRPCRequest request;
        request.context = &m_node;
        request.strMethod = method;
        request.params = UniValue(UniValue::VARR);
        if (method != "getposfinality") request.params.push_back(value);
        return tableRPC.execute(request);
    };
    g_con_pos = true;
    g_pos_finality_height = tip->nHeight;
    const auto hash = tip->GetBlockHash().GetHex();
    for (auto method : {"getposfinality","getblock","getblockheader"}) {
        const auto result = call(method,hash);
        for (auto field : {"poscertified","posfinal","anchordepth","proofheight","anchorstatus","finalityepoch",
             "blocks_since_epoch_change","recent_epoch_change","finalityconflict","current_conflict_id",
             "finalityconflict_acked","finalityconflict_acked_id","unresolvedconflict","posstatus","conflictproofs",
             "escapestall","peers_synced","chain_operational","healthy_chain"})
            BOOST_CHECK_MESSAGE(!result[field].isNull(),method << " missing " << field);
        BOOST_CHECK(!result["poscertified"].get_bool() && !result["posfinal"].get_bool());
        BOOST_CHECK(!result["healthy_chain"].get_bool() && !result["peers_synced"].get_bool());
        BOOST_CHECK_EQUAL(result["anchordepth"].get_int(),-1);
        BOOST_CHECK_EQUAL(result["anchorstatus"].get_str(),"undecided");
    }
    BOOST_CHECK_THROW(call("ackposfinalityconflict",""),UniValue);
    BOOST_CHECK_THROW(call("ackposfinalityconflict","wrong"),UniValue);
    BOOST_CHECK(call("getblockheader",tip->pprev->GetBlockHash().GetHex())["posfinal"].isNull());
    g_pos_finality_height = 0;
    BOOST_CHECK(call("getposfinality","")["window_ms"].isNum());
}
BOOST_AUTO_TEST_CASE(revote_signed_round)
{
    auto s = engine.Scope(*base);
    BOOST_REQUIRE(engine.Certificate(s,Cert(x)));
    BOOST_REQUIRE(engine.Certificate(s,Cert(y)));
    auto d = engine.Decision(s);
    BOOST_REQUIRE(d.Unresolved());
    auto proof = engine.Preferred(s);
    BOOST_REQUIRE(proof);
    const auto root = proof->Key(genesis).second;
    auto& clock = engine.Clock(s,0,{});
    engine.Clock(s,15000,{});
    BOOST_REQUIRE(clock.running);
    const auto round = clock.schedule.At(15000).round;
    PosRevoteNomination n;
    static_cast<PosRevote&>(n) = {1,s.key.second,1,round,*d.Winner(),root};
    n.member = s.Leader(genesis,1,round);
    n.sig = Sign(n.member,PosRevoteNominateDigest(genesis,n.height,n.scope,n.gen,n.round,n.block,n.vr,n.root));
    PosFinalityEntry entry;
    entry.height = 1;
    entry.gen = 1;
    entry.round = round;
    entry.parent = entry.scope = s.key.second;
    entry.block = n.block;
    entry.root = root;
    entry.kind = PosSignKind::REVOTE_NOMINATE;
    entry.staker = keys[n.member].GetPubKey();
    auto nominate = [&]{return PosEncode(n);};
    BOOST_CHECK(!engine.Act(s,entry,{},std::nullopt,view,nominate));
    view.now = clock.schedule.NominateAtMs(round)+1;
    BOOST_REQUIRE(engine.Act(s,entry,{},std::nullopt,view,nominate));
    auto votes = [&](const PosRevote& value, bool pc) {
        std::vector<PosRevoteVote> result;
        for (int i = 0; i < 4; ++i) {
            PosRevoteVote vote;
            static_cast<PosRevote&>(vote) = value;
            vote.member = i;
            vote.sig = Share(i,pc ? BlsDomain::REVOTE_PRECOMMIT : BlsDomain::REVOTE_PREVOTE,
                (pc ? PosRevotePrecommitDigest : PosRevotePrevoteDigest)(
                    genesis,1,value.scope,1,value.round,value.block,value.root));
            result.push_back(vote);
        }
        return result;
    };
    auto prevotes = votes(n,false), pcs = votes(n,true);
    entry.staker = keys[0].GetPubKey();
    entry.kind = PosSignKind::REVOTE_PREVOTE;
    view.now = clock.schedule.PrevoteStartMs(round)+1;
    BOOST_CHECK(!engine.Act(s,entry,{},std::nullopt,view,[&]{return PosEncode(prevotes[0]);}));
    BOOST_REQUIRE(engine.Act(s,entry,{},n,view,[&]{return PosEncode(prevotes[0]);}));
    entry.kind = PosSignKind::REVOTE_PRECOMMIT;
    view.now = clock.schedule.PrecommitStartMs(round)+1;
    BOOST_CHECK(!engine.Act(s,entry,{},n,view,[&]{return PosEncode(pcs[0]);}));
    BOOST_CHECK(!engine.Prevotes(s,{prevotes[0],prevotes[0],prevotes[1]}));
    BOOST_REQUIRE(engine.Prevotes(s,prevotes));
    BOOST_REQUIRE(engine.Act(s,entry,{},n,view,[&]{return PosEncode(pcs[0]);}));
    auto later = n;
    later.round += 3;
    auto jump = votes(later,false);
    BOOST_CHECK(!engine.CatchUp(s,view.now,later,{}, {jump[0],jump[0]},false));
    BOOST_CHECK(engine.CatchUp(s,view.now,later,{}, {jump[0],jump[1]},false));
    BOOST_REQUIRE(engine.Prior(s,later));
    for (int i=1; i<4; ++i) BOOST_CHECK(engine.Precommit(s,pcs[i],view.now,false));
    auto msg = engine.Assemble(n,keys[n.member].GetPubKey(),{},view,[&](const auto& digest){return Sign(n.member,digest);});
    BOOST_REQUIRE(msg);
    BOOST_REQUIRE(engine.Certificate(s,*msg));
    BOOST_CHECK(engine.Decision(s).Certified(n.block));
}

BOOST_AUTO_TEST_CASE(protected_signature_pool_and_last_local_share)
{
    std::vector<CBlockIndex*> ordered;
    for (int i=0; i<5; ++i) ordered.push_back(Add(base));
    std::sort(ordered.begin(),ordered.end(),[](auto a,auto b){return a->GetBlockHash()<b->GetBlockHash();});
    for (int i=0; i<4; ++i) BOOST_REQUIRE(engine.Signature(Final(ordered[i],1)));
    BOOST_CHECK(!engine.Signature(Final(ordered[4],1)));
    chain.SetTip(ordered[4]);
    BOOST_REQUIRE(engine.Signature(Final(ordered[4],1)));
    auto s = engine.Scope(*base);
    BOOST_REQUIRE(engine.Certificate(s,Cert(ordered[4])));
    BOOST_REQUIRE(engine.Signature(Final(ordered[4],2)));
    BOOST_CHECK(!engine.Waited(*ordered[4],engine.Decision(s),view));
    view.now = 15000;
    BOOST_REQUIRE(engine.FinalSign(*ordered[4],0,view,[&]{return PosEncode(Final(ordered[4],0));}));
    BOOST_CHECK(stores.final.Get(ordered[4]->GetBlockHash()));
}
BOOST_AUTO_TEST_SUITE_END()
