// Distributed under the MIT software license, see COPYING.
#include <anchor.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <key.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <node/blockstorage.h>
#include <primitives/bitcoin/block.h>
#include <pow.h>
#include <pos_finality_forkchoice.h>
#include <pos_finality_net.h>
#include <rpc/blockchain.h>
#include <rpc/server.h>
#include <validation.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/string.h>
#include <util/system.h>
#include <vrf.h>
#include <pos_round_nominate.h>

#include <algorithm>
#include <chrono>

#include <boost/test/unit_test.hpp>
#include <limits>

struct PosFinalityTestAccess {
    static CBlockIndex* Select(CChainState& state) EXCLUSIVE_LOCKS_REQUIRED(cs_main) { return state.FindMostWorkChain(); }
    static void Received(CChainState& state,const CBlock& body,CBlockIndex* index,const FlatFilePos& pos)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        state.ReceivedBlockTransactions(body,index,pos);
    }
    static bool Replay(CChainState& state) EXCLUSIVE_LOCKS_REQUIRED(cs_main) { return state.ReplayRivals(); }
    static const auto& Rivals(const CChainState& state) { return state.m_rivals; }
    static bool Walking(const CChainState& state) { return state.m_rival_walks[0] || state.m_rival_walks[1]; }
    static bool Leads(CChainState& state,int walk,const CBlockIndex* b) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        return state.RivalWalkLeadsTo(state.m_rival_walks[walk].get(),*b,*state.m_chain.FindFork(b));
    }
    static void Limit(CChainState& state) EXCLUSIVE_LOCKS_REQUIRED(cs_main) { state.LimitRivalWalks(); }
    static void Reload(CChainState& state) { state.m_rivals_loaded = false; }
    //! Steps the rivals' walk needs to reach this block.
    static int Steps(CChainState& state,CBlockIndex* b) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        CChainState::FinalityBudget budget;
        budget.remaining = 1000;
        budget.deadline += std::chrono::hours{1};
        return state.CheckFinalityBranch(b,budget,&state.m_rival_walks[0]) ? 1000-budget.remaining : -1;
    }
    static bool Check(CChainState& state,CBlockIndex* b,int& steps) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        CChainState::FinalityBudget budget;
        budget.remaining = steps;
        const bool result = state.CheckFinalityBranch(b,budget);
        steps -= budget.remaining;
        return result;
    }
    static bool Keep(PosFinalityEngine& engine,const PosLiveScope& scope,const PosRevotePolka& p)
    {
        return engine.KeepPolka(scope,p);
    }
    static const auto& Polkas(const PosFinalityEngine& engine) { return engine.polkas; }
    static bool Empty(const PosFinalityEngine& e) { return e.waits.empty() && e.collections.empty() && e.clocks.empty(); }
    static bool Populated(const PosFinalityEngine& e) { return !e.waits.empty() && !e.collections.empty() && !e.clocks.empty(); }
    static size_t Capacity() { return PosFinalityEngine::MAX_COLLECTIONS; }
    static uint32_t Finalized(const PosFinalityEngine& engine) { return engine.finalized; }
    static void SetWait(PosFinalityEngine& engine,const PosCompetition& scope,const uint256& block,int64_t since)
    {
        engine.waits[scope] = {block,0,since};
        engine.stall = {block,since};
    }
    static bool HasWait(const PosFinalityEngine& engine,const PosCompetition& scope,const uint256& block,int64_t since)
    {
        auto it = engine.waits.find(scope);
        return it != engine.waits.end() && it->second.since == since && engine.stall && *engine.stall == std::make_pair(block,since);
    }
};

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

BOOST_AUTO_TEST_CASE(scope_dependencies_and_storage_errors)
{
    bool missing = true, storage_error = false;
    auto committees = [&](const uint256& hash) -> std::optional<PosRoundCommitteeRecord> {
        if (storage_error) throw dbwrapper_error("committee read failed");
        if (missing) return {};
        return lookup(hash);
    };
    PosFinalityEngine local{stores,genesis,history,chain,committees};
    BOOST_CHECK_THROW(local.Scope(*base),PosFinalityUnavailable);
    missing = false;
    BOOST_CHECK_NO_THROW(local.Scope(*base));
    storage_error = true;
    BOOST_CHECK_THROW(local.Scope(*base),dbwrapper_error);
    storage_error = false;
    committee.seats[0] = 0;
    BOOST_CHECK_THROW(local.Scope(*base),dbwrapper_error);
    committee.seats[0] = 1;
    CBlockIndex invalid;
    invalid.nHeight = std::numeric_limits<int>::max();
    BOOST_CHECK_THROW(local.Scope(invalid),PosFinalityUnavailable);
    invalid.nHeight = -1;
    BOOST_CHECK_THROW(local.Scope(invalid),PosFinalityUnavailable);
    g_pos_finality_height = 2;
    BOOST_CHECK_THROW(local.Scope(*base),PosFinalityUnavailable);
    g_pos_finality_height = 1;
    BOOST_CHECK_NO_THROW(local.Scope(*base));
    x->pos_archived_pairs.emplace_back(keys[0].GetPubKey(),1);
    PosFinalityEngine carry{stores,genesis,history,chain,[&](const uint256& hash) {
        return hash == base->GetBlockHash() ? std::optional<PosRoundCommitteeRecord>{} : lookup(hash);
    }};
    BOOST_CHECK_THROW(carry.Scope(*x),PosFinalityUnavailable);
    BOOST_CHECK_NO_THROW(local.Scope(*x));
}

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
    BOOST_REQUIRE(engine.Evidence(s,e,{}) == PosEvidenceResult::Accepted);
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
    BOOST_CHECK(engine.Evidence(s,ev,{}) == PosEvidenceResult::Accepted);
    BOOST_CHECK(engine.Scope(*e2).excluded.count(ev.staker));
    using Journal = PosFinalityJournal;
    using Standing = Journal::Standing;
    auto relation = [](Standing verdict,PosAnchorRelation rel) {
        return [=](const auto&,const auto&){return Journal::AnchorVerdict{verdict,rel};};
    };
    auto f = Pair(4,2,0,PosEncode(Final(x,0)),PosEncode(Final(a,0)));
    auto comparable = relation(Standing::STANDING,PosAnchorRelation::COMPARABLE);
    BOOST_CHECK(engine.Evidence(s,f,comparable) == PosEvidenceResult::Rejected);
    auto other = Add(y);
    f = Pair(4,2,0,PosEncode(Final(x,0)),PosEncode(Final(other,0)));
    BOOST_CHECK(engine.Evidence(s,f,relation(Standing::UNDECIDED,PosAnchorRelation::COMPARABLE)) == PosEvidenceResult::Deferred);
    BOOST_CHECK(engine.Evidence(s,f,relation(Standing::STANDING,PosAnchorRelation::UNKNOWN)) == PosEvidenceResult::Deferred);
    BOOST_CHECK(!stores.evidence.Excluded(f.Identity()));
    BOOST_CHECK(engine.Evidence(s,f,relation(Standing::REPLACED,PosAnchorRelation::INCOMPARABLE)) == PosEvidenceResult::Rejected);
    BOOST_CHECK(engine.Evidence(s,f,comparable) == PosEvidenceResult::Accepted);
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
    BOOST_CHECK(engine.Evidence(s,e,{}) == PosEvidenceResult::Rejected);
    BOOST_CHECK(engine.Evidence(s,e,{},pair) == PosEvidenceResult::Accepted);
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
    BOOST_CHECK(engine.Evidence(s,Pair(5,1,1,nominate(x->GetBlockHash()),nominate(y->GetBlockHash())),{}) == PosEvidenceResult::Accepted);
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
    BOOST_CHECK(engine.Evidence(s,Pair(5,1,v.member,revote(x->GetBlockHash()),revote(y->GetBlockHash())),{}) == PosEvidenceResult::Accepted);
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
    const auto header = std::make_pair(uint8_t{'j'},std::make_pair(std::make_pair(s.key,keys[0].GetPubKey()),PosCoordinate{}));
    BOOST_REQUIRE(stores.db.Write(header,PosEncode(Cert(x))));
    engine.Prune(17);
    BOOST_CHECK(stores.db.Exists(header));
    BOOST_CHECK_EQUAL(engine.Decision(s).candidates.at(f.block).signatures,3);
    engine.Prune(18);
    BOOST_CHECK(!stores.db.Exists(header));
    BOOST_CHECK_EQUAL(engine.Decision(s).candidates.at(f.block).signatures,0);
    BOOST_CHECK(stores.final.Get(f.block));
}

BOOST_AUTO_TEST_CASE(restored_quorum_and_late_share)
{
    BOOST_REQUIRE(engine.Signature(Final(x,0)));
    BOOST_REQUIRE(engine.Signature(Final(x,1)));
    PosFinalityEngine restart{stores,genesis,history,chain,lookup};
    BOOST_REQUIRE(restart.Signature(Final(x,2)));
    BOOST_REQUIRE(stores.final.Get(x->GetBlockHash()));
    const auto revision = stores.final.revision;
    BOOST_REQUIRE(restart.Signature(Final(x,3)));
    BOOST_CHECK_EQUAL(stores.final.revision,revision);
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
    auto s = engine.Scope(*base);
    CPubKey id;
    for (const auto& k : keys) {
        if (engine.EscapeRank(s, k.GetPubKey()) == 0U) { id = k.GetPubKey(); break; }
    }
    BOOST_REQUIRE(id.IsValid());
    BOOST_CHECK(!engine.EscapeParent(id,3,600,view));
    view.now = 240000;
    BOOST_CHECK(!engine.EscapeParent(id,2,600,view));
    BOOST_CHECK(!engine.EscapeParent(id,3,599,view));
    BOOST_CHECK(engine.EscapeParent(id,3,600,view) == base);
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

BOOST_AUTO_TEST_CASE(escape_election_stagger)
{
    // Stagger step is strictly longer than the configured anchor poll interval
    // (poll + 5 s) across regtest, default, and testnet, with overflow-safe
    // total delay capped at POS_ESCAPE_MAX_STAGGER_MS (180 s).
    BOOST_CHECK_EQUAL(PosEscapeStaggerStepMs(1), 6000);
    BOOST_CHECK_EQUAL(PosEscapeStaggerStepMs(5), 10000);
    BOOST_CHECK_EQUAL(PosEscapeStaggerStepMs(15), 20000);
    BOOST_CHECK_GT(PosEscapeStaggerStepMs(15), 15000);
    BOOST_CHECK_EQUAL(PosEscapeStaggerStepMs(0), 6000);
    BOOST_CHECK_EQUAL(PosEscapeStaggerStepMs(-10), 6000);
    BOOST_CHECK_EQUAL(PosEscapeStaggerStepMs(1000000), POS_ESCAPE_MAX_STAGGER_MS);

    BOOST_CHECK_EQUAL(PosEscapeStaggerDelayMs(0, 20000), 0);
    BOOST_CHECK_EQUAL(PosEscapeStaggerDelayMs(1, 20000), 20000);
    BOOST_CHECK_EQUAL(PosEscapeStaggerDelayMs(8, 20000), 160000);
    BOOST_CHECK_EQUAL(PosEscapeStaggerDelayMs(9, 20000), POS_ESCAPE_MAX_STAGGER_MS);
    BOOST_CHECK_EQUAL(PosEscapeStaggerDelayMs(249, 20000), POS_ESCAPE_MAX_STAGGER_MS);
    BOOST_CHECK_EQUAL(PosEscapeStaggerDelayMs(std::numeric_limits<size_t>::max(), 20000), POS_ESCAPE_MAX_STAGGER_MS);
    BOOST_CHECK_EQUAL(PosEscapeStaggerDelayMs(1, 170000), 170000);
    BOOST_CHECK_EQUAL(PosEscapeStaggerDelayMs(2, 170000), POS_ESCAPE_MAX_STAGGER_MS);

    const int64_t step_ms = PosEscapeStaggerStepMs();
    BOOST_CHECK_EQUAL(step_ms, 10000);

    auto s = engine.Scope(*base);
    std::vector<CPubKey> by_rank(std::size(keys));
    for (const auto& k : keys) {
        const auto r = engine.EscapeRank(s, k.GetPubKey());
        BOOST_REQUIRE(r && *r < std::size(keys));
        BOOST_CHECK(!by_rank[*r].IsValid());
        by_rank[*r] = k.GetPubKey();
    }
    // Start stall at t=0, but Bitcoin does not reach +3 until t=1,800,000 ms
    // (30 minutes later). Staggering must measure from when all preconditions
    // first hold, not from stall start, so ranks do not all fire at once.
    BOOST_CHECK(!engine.EscapeParent(by_rank[0], 0, 0, view));
    view.now = 1800000;
    BOOST_CHECK(engine.EscapeParent(by_rank[0], 3, 600, view) == base);
    for (size_t r = 1; r < by_rank.size(); ++r) {
        view.now = 1800000 + static_cast<int64_t>(r) * step_ms - 1;
        BOOST_CHECK(!engine.EscapeParent(by_rank[r], 3, 600, view));
        view.now = 1800000 + static_cast<int64_t>(r) * step_ms;
        BOOST_CHECK(engine.EscapeParent(by_rank[r], 3, 600, view) == base);
    }
    // Interrupting Bitcoin-tip availability clears escape_ready so staggering
    // restarts cleanly when conditions hold again.
    engine.ResetEscapeReady();
    view.now = 1900000;
    BOOST_CHECK(engine.EscapeParent(by_rank[0], 3, 600, view) == base);
    BOOST_CHECK(!engine.EscapeParent(by_rank[1], 3, 600, view));
    view.now = 1900000 + step_ms;
    BOOST_CHECK(engine.EscapeParent(by_rank[1], 3, 600, view) == base);
    // Excluding rank 0 omits it and compresses remaining ranks to 0..N-2.
    s.excluded.insert(by_rank[0]);
    BOOST_CHECK(!engine.EscapeRank(s, by_rank[0]).has_value());
    std::set<size_t> remaining;
    for (size_t r = 1; r < by_rank.size(); ++r) {
        const auto nr = engine.EscapeRank(s, by_rank[r]);
        BOOST_REQUIRE(nr);
        remaining.insert(*nr);
    }
    BOOST_CHECK_EQUAL(remaining.size(), by_rank.size() - 1);
    BOOST_CHECK(*remaining.begin() == 0U && *remaining.rbegin() == by_rank.size() - 2);

    // Testnet 15 s anchor-poll skew: rank 1 observes the 3rd Bitcoin block a
    // full 15 s before rank 0; rank 0 still fires 5 s ahead of rank 1.
    {
        struct RestorePollArg {
            std::string prev{gArgs.GetArg("-anchorpollinterval", ToString(DEFAULT_ANCHOR_POLL_INTERVAL))};
            ~RestorePollArg()
            {
                gArgs.ForceSetArg("-anchorpollinterval", prev);
            }
        } restore_poll;
        gArgs.ForceSetArg("-anchorpollinterval", "15");
        BOOST_CHECK_EQUAL(PosEscapeStaggerStepMs(), 20000);
        // On testnet (-chain=test), lowering -anchorpollinterval=1 locally still
        // enforces the 15 s network poll floor (20 s step) so peers cannot undercut
        // members polling at the network default.
        {
            const std::string prev_chain = Params().NetworkIDString();
            struct RestoreChain {
                std::string chain;
                int fh{g_pos_finality_height};
                bool pos{g_con_pos}, heights{g_con_blockheightinheader}, sign{g_signed_blocks};
                uint64_t min_stake{g_pos_min_stake};
                ~RestoreChain()
                {
                    SelectParams(chain);
                    g_pos_finality_height = fh;
                    g_con_pos = pos;
                    g_con_blockheightinheader = heights;
                    g_signed_blocks = sign;
                    g_pos_min_stake = min_stake;
                }
            } restore_chain{prev_chain};
            SelectParams(CBaseChainParams::TESTNET);
            gArgs.ForceSetArg("-anchorpollinterval", "1");
            BOOST_CHECK_EQUAL(PosEscapeStaggerStepMs(), 20000);
            gArgs.ForceSetArg("-anchorpollinterval", "15");
        }

        PosFinalityEngine engine_r0{stores, genesis, history, chain, lookup};
        PosFinalityEngine engine_r1{stores, genesis, history, chain, lookup};
        engine_r0.Resynced(0);
        engine_r1.Resynced(0);

        PosSigningView v0 = view, v1 = view;
        v0.now = v1.now = 0;
        BOOST_CHECK(!engine_r0.EscapeParent(by_rank[0], 2, 0, v0));
        BOOST_CHECK(!engine_r1.EscapeParent(by_rank[1], 2, 0, v1));

        // Rank 1 observes Bitcoin height 3 at t=1,800,000 ms; rank 0 has not polled yet.
        v1.now = 1800000;
        BOOST_CHECK(!engine_r1.EscapeParent(by_rank[1], 3, 600, v1));
        v1.now = 1803000; // past the old 3 s stagger
        BOOST_CHECK(!engine_r1.EscapeParent(by_rank[1], 3, 600, v1));
        v1.now = 1814999;
        BOOST_CHECK(!engine_r1.EscapeParent(by_rank[1], 3, 600, v1));

        // Rank 0 polls 15 s later (t=1,815,000 ms) and produces immediately,
        // while rank 1 remains held until t=1,820,000 ms.
        v0.now = v1.now = 1815000;
        BOOST_CHECK(engine_r0.EscapeParent(by_rank[0], 3, 600, v0) == base);
        BOOST_CHECK(!engine_r1.EscapeParent(by_rank[1], 3, 600, v1));
        v1.now = 1819999;
        BOOST_CHECK(!engine_r1.EscapeParent(by_rank[1], 3, 600, v1));
        v1.now = 1820000;
        BOOST_CHECK(engine_r1.EscapeParent(by_rank[1], 3, 600, v1) == base);

        // 250-member committee cap: rank 249 fires at escape_ready + 180 s, not 249 * 20 s.
        PosRoundCommitteeRecord big;
        big.quorum = 126;
        big.has_leader_weights = true;
        std::vector<CKey> big_keys(250);
        for (int i = 0; i < 250; ++i) {
            big_keys[i].MakeNewKey(true);
            big.identities.push_back(big_keys[i].GetPubKey());
            big.seats.push_back(1);
            PosBytes mat(32, 0);
            mat[0] = static_cast<uint8_t>(i + 1);
            mat[1] = static_cast<uint8_t>((i >> 8) + 1);
            big.bls.push_back(BlsDerivePubKey(mat).value());
            big.leader_weights[big_keys[i].GetPubKey()] = 100;
        }
        PosFinalityEngine engine_250{stores, genesis, history, chain, [&](const uint256& hash) {
            auto c = big;
            c.parent = hash;
            c.height = history(hash)->nHeight + 1;
            return std::make_optional(c);
        }};
        engine_250.Resynced(0);
        const auto s250 = engine_250.Scope(*base);
        const auto ranks250 = engine_250.EscapeRanks(s250);
        BOOST_REQUIRE_EQUAL(ranks250.size(), 250U);
        CPubKey last_pk;
        for (const auto& [pk, r] : ranks250) {
            if (r == 249U) {
                last_pk = pk;
                break;
            }
        }
        BOOST_REQUIRE(last_pk.IsValid());
        PosSigningView v250 = view;
        v250.now = 0;
        BOOST_CHECK(!engine_250.EscapeParent(last_pk, 2, 0, v250));
        v250.now = 1800000;
        BOOST_CHECK(!engine_250.EscapeParent(last_pk, 3, 600, v250));
        v250.now = 1800000 + POS_ESCAPE_MAX_STAGGER_MS - 1;
        BOOST_CHECK(!engine_250.EscapeParent(last_pk, 3, 600, v250));
        v250.now = 1800000 + POS_ESCAPE_MAX_STAGGER_MS;
        BOOST_CHECK(engine_250.EscapeParent(last_pk, 3, 600, v250) == base);
    }

    // Stake-weighted ordering: a dominant staker wins rank 0 most of the time.
    PosLiveScope weighted = engine.Scope(*base);
    weighted.committee.has_leader_weights = true;
    weighted.committee.leader_weights.clear();
    weighted.committee.leader_weights[keys[0].GetPubKey()] = 100000;
    for (size_t i = 1; i < std::size(keys); ++i) weighted.committee.leader_weights[keys[i].GetPubKey()] = 1000;
    int heavy_first = 0;
    for (uint8_t trial = 1; trial <= 40; ++trial) {
        weighted.anchor = uint256{static_cast<uint8_t>(trial + 100)};
        if (engine.EscapeRank(weighted, keys[0].GetPubKey()) == 0U) ++heavy_first;
    }
    BOOST_CHECK_GT(heavy_first, 25);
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
    BOOST_CHECK(!clock.Start(0,29999,ordinary,12));
    BOOST_CHECK(!clock.Jump(29999,15,true,true,4,2));
    BOOST_REQUIRE(clock.Start(0,30000,ordinary,12));
    BOOST_CHECK_EQUAL(clock.schedule.At(30000).round,13U);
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
    engine.Clock(s,45000,schedule);
    BOOST_CHECK(engine.MayVote(s,id,1,clock.schedule.At(45000).round,45000));
    PosAssembly a;
    BOOST_CHECK(a.Ready(0,4,4,3,4));
    PosAssembly partial;
    BOOST_CHECK(!partial.Ready(0,3,4,3,4));
    BOOST_CHECK(!partial.Ready(14999,3,4,3,4));
    BOOST_CHECK(partial.Ready(15000,3,4,3,4));
    BOOST_CHECK(!partial.Ready(15000,2,3,3,4));
    // 250 seats: 2 s after 188 the leader stops waiting; below, it waits as before.
    PosAssembly full;
    BOOST_CHECK(!full.Ready(0,126,250,126,250));
    BOOST_CHECK(!full.Ready(1,187,250,126,250));
    BOOST_CHECK(!full.Ready(100,188,250,126,250));
    BOOST_CHECK(!full.Ready(2099,230,250,126,250));
    BOOST_CHECK(full.Ready(2100,230,250,126,250));
    BOOST_CHECK(full.Ready(15000,187,250,126,250));
    // Falling below 188 (an exclusion) starts the 2 s again; all seats need none.
    PosAssembly again;
    BOOST_CHECK(!again.Ready(0,188,250,126,250));
    BOOST_CHECK(!again.Ready(1000,187,250,126,250));
    BOOST_CHECK(!again.Ready(2500,188,250,126,250));
    BOOST_CHECK(again.Ready(4500,188,250,126,250));
    BOOST_CHECK(PosAssembly{}.Ready(0,250,250,126,250));
    // So does falling below the quorum.
    PosAssembly below;
    BOOST_CHECK(!below.Ready(0,188,250,126,250));
    BOOST_CHECK(!below.Ready(1000,125,250,126,250));
    BOOST_CHECK(!below.Ready(2500,188,250,126,250));
    BOOST_CHECK(below.Ready(4500,188,250,126,250));
    // Never later than 15 s after the quorum.
    PosAssembly late;
    BOOST_CHECK(!late.Ready(0,126,250,126,250));
    BOOST_CHECK(!late.Ready(14000,188,250,126,250));
    BOOST_CHECK(late.Ready(15000,188,250,126,250));
    // Excluded seats do not lower the bar: 188 live seats, or all of them.
    BOOST_CHECK(!PosAssembly{}.Ready(0,187,200,126,250));
    BOOST_CHECK(PosAssembly{}.Ready(0,180,180,126,250));
}

BOOST_AUTO_TEST_CASE(finality_ten_thousand_block_scaling)
{
    constexpr int count = 10000;
    std::vector<const CBlockIndex*> proofs;
    auto* tip = base;
    for (int h = 1; h <= count; ++h) {
        tip = Add(tip);
        tip->m_anchor_height = h;
        proofs.push_back(tip);
    }
    auto* child = Add(tip);
    chain.SetTip(child);
    size_t judged = 0;
    PosForkView fork([&](const auto& b) {
        ++judged;
        return PosAnchorPath{AnchorStanding::Standing,count+2-int(b.m_anchor_height)};
    });
    const auto start = std::chrono::steady_clock::now();
    fork.Evaluate(proofs,{},&chain);
    BOOST_CHECK_EQUAL(fork.rival_checks,0U);
    BOOST_CHECK_EQUAL(fork.finality_checks,proofs.size());
    BOOST_CHECK_EQUAL(judged,proofs.size());
    for (auto* p : proofs) {
        const auto result = fork.Finality(*p,chain);
        BOOST_CHECK(result.proof == p);
        BOOST_CHECK_EQUAL(result.path.depth,count+2-p->nHeight);
    }
    // Query count must not multiply the number of historical proof visits.
    BOOST_CHECK_EQUAL(fork.finality_checks,proofs.size());
    BOOST_CHECK_EQUAL(judged,proofs.size());
    PosDecision decision;
    decision.candidates[child->GetBlockHash()].cert = PosCoordinate{0,1};
    size_t final_calls = 0;
    view.final = [&](const auto& b) {
        ++final_calls;
        return fork.IsBlockPosFinal(b,chain);
    };
    BOOST_CHECK(!engine.Waited(*child,decision,view));
    view.now += int64_t{1000}*g_pos_finality_wait;
    for (int tick = 0; tick < count; ++tick) BOOST_CHECK(engine.Waited(*child,decision,view));
    BOOST_CHECK_EQUAL(final_calls,2U*(count+1));
    BOOST_CHECK_EQUAL(fork.finality_checks,proofs.size());
    BOOST_TEST_MESSAGE("10000-block evaluation, finality queries and wait ticks: " <<
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-start).count() << " ms");
}

BOOST_AUTO_TEST_CASE(finality_index_matches_scan_across_forks)
{
    auto* a = Add(x);
    auto* b = Add(a);
    auto* rival = Add(Add(base,true));
    std::map<const CBlockIndex*,PosAnchorPath> anchors;
    for (auto* p : {x,y,a,b,rival->pprev,rival}) anchors[p] = {AnchorStanding::Standing,10};
    PosForkView fork([&](const auto& p){return anchors.at(&p);});
    auto compare = [&](const CBlockIndex& block) {
        PosProofResult expected{nullptr,fork.Path(block)};
        expected.path.depth = -1;
        if (PosFinalityActiveAt(block.nHeight) && chain.Contains(&block)) {
            for (auto* p : fork.standing) {
                if (p->nHeight < block.nHeight || !chain.Contains(p)) continue;
                const auto path = fork.Path(*p);
                if (!expected.proof || path.depth > expected.path.depth ||
                    (path.depth == expected.path.depth && p->nHeight < expected.proof->nHeight))
                    expected = {p,path};
            }
        }
        const auto actual = fork.Finality(block,chain);
        BOOST_CHECK(actual.proof == expected.proof);
        BOOST_CHECK(actual.path.status == expected.path.status);
        BOOST_CHECK_EQUAL(actual.path.depth,expected.path.depth);
        BOOST_CHECK_EQUAL(fork.HasUnknownPaths(),std::any_of(fork.paths.begin(),fork.paths.end(),[](const auto& entry) {
            return entry.second.status == AnchorStanding::Unknown;
        }));
    };
    for (auto status : {AnchorStanding::Standing,AnchorStanding::Unknown,AnchorStanding::Stale}) {
        anchors[a].status = status;
        for (int depth : {3,10,20}) {
            anchors[b].depth = depth;
            chain.SetTip(b);
            fork.Evaluate({b,a,x,rival},{},&chain);
            for (auto* p : {base,x,a,b,y,rival}) compare(*p);
            // Reusing a CChain object must not reuse the old branch's index.
            chain.SetTip(rival);
            for (auto* p : {base,x,a,b,y,rival}) compare(*p);
            fork.Evaluate({b,a,x,rival},{{1,x->GetBlockHash()}});
            for (auto* p : {base,x,a,b,y,rival}) compare(*p);
        }
    }
}

BOOST_AUTO_TEST_CASE(finality_extension_matches_full_evaluation)
{
    std::set<const CBlockIndex*> undecided;
    PosForkView fork([&](const auto& b) {
        if (undecided.count(&b)) return PosAnchorPath{};
        return PosAnchorPath{AnchorStanding::Standing,1000-int(b.m_anchor_height)};
    });
    std::vector<const CBlockIndex*> proofs;
    auto compare = [&] {
        PosForkView cold(fork.judge);
        cold.Evaluate(proofs,{},&chain);
        BOOST_CHECK(fork.best == cold.best);
        BOOST_CHECK(fork.standing == cold.standing);
        BOOST_CHECK(fork.disqualified == cold.disqualified);
        BOOST_CHECK(fork.conflicting == cold.conflicting);
        BOOST_CHECK_EQUAL(fork.conflict_id,cold.conflict_id);
        BOOST_CHECK(fork.HighestProof(chain) == cold.HighestProof(chain));
        const CBlockIndex* highest = nullptr;
        for (auto* p : cold.standing)
            if (chain.Contains(p) && (!highest || p->nHeight > highest->nHeight)) highest = p;
        BOOST_CHECK(fork.HighestProof(chain) == highest);
        for (const auto& [hash,block] : blocks) {
            const auto actual = fork.Finality(*block,chain), expected = cold.Finality(*block,chain);
            BOOST_CHECK(actual.proof == expected.proof);
            BOOST_CHECK(actual.path.status == expected.path.status);
            BOOST_CHECK_EQUAL(actual.path.depth,expected.path.depth);
            BOOST_CHECK_EQUAL(fork.Unresolved(*block),cold.Unresolved(*block));
        }
    };
    auto evaluate = [&] {
        fork.Evaluate(proofs,{},&chain);
        compare();
    };
    auto* tip = x;
    chain.SetTip(tip);
    BOOST_CHECK(!fork.Extend(chain,nullptr));
    evaluate();
    // Ordinary extension. Neighbouring blocks share anchors, so depths tie,
    // and gaps between proofs leave several heights to fill at once.
    for (int i = 0; i < 30; ++i) {
        tip = Add(tip);
        tip->m_anchor_height = i/3;
        chain.SetTip(tip);
        if (i%4 == 1) compare(); // Queries between the tip change and the extension.
        const CBlockIndex* proof = i%4 == 0 || i%7 == 0 ? tip->pprev : nullptr;
        if (proof) proofs.push_back(proof);
        BOOST_REQUIRE(fork.Extend(chain,proof));
        BOOST_CHECK_EQUAL(fork.finality_checks,0U);
        compare();
    }
    // Rewriting a standing proof changes nothing.
    BOOST_CHECK(fork.Extend(chain,proofs.front()));
    BOOST_CHECK(fork.Extend(chain,proofs.back()));
    compare();
    // A proof below the highest one requires a full evaluation.
    auto* lower = chain[4];
    BOOST_REQUIRE(std::find(proofs.begin(),proofs.end(),lower) == proofs.end());
    BOOST_CHECK(!fork.Extend(chain,lower));
    proofs.push_back(lower);
    evaluate();
    // So does an undecided anchor below the next extension.
    auto* waiting = Add(tip);
    undecided.insert(waiting);
    chain.SetTip(waiting);
    BOOST_CHECK(fork.Extend(chain,nullptr));
    BOOST_CHECK(fork.Path(*waiting).status == AnchorStanding::Unknown);
    BOOST_CHECK(!fork.Extend(chain,nullptr));
    undecided.clear();
    evaluate();
    // Reorganization above every proof, then below the highest proof.
    auto* sibling = Add(tip);
    chain.SetTip(sibling);
    BOOST_CHECK(!fork.Extend(chain,nullptr));
    evaluate();
    auto* highest = const_cast<CBlockIndex*>(fork.HighestProof(chain));
    BOOST_REQUIRE(highest);
    auto* branch = Add(highest->pprev);
    chain.SetTip(branch);
    BOOST_CHECK(!fork.Extend(chain,nullptr));
    evaluate();
    BOOST_CHECK(fork.HighestProof(chain) != highest);
    // The former highest proof is now a side proof.
    chain.SetTip(Add(branch));
    BOOST_CHECK(!fork.Extend(chain,nullptr));
    evaluate();
    chain.SetTip(sibling);
    evaluate();
    BOOST_CHECK(fork.Extend(chain,nullptr));
    // An escape block starts a new epoch. Extension resumes within it.
    auto* escape = Add(sibling,true);
    chain.SetTip(escape);
    BOOST_CHECK(!fork.Extend(chain,nullptr));
    evaluate();
    auto* child = Add(escape);
    chain.SetTip(child);
    BOOST_CHECK(fork.Extend(chain,nullptr));
    compare();
    BOOST_CHECK(!fork.Extend(chain,child));
    proofs.push_back(child);
    evaluate();
    auto* next = Add(child);
    chain.SetTip(next);
    proofs.push_back(next);
    BOOST_CHECK(fork.Extend(chain,next));
    compare();
    // A side proof conflicts, and keeps later extensions on the full path.
    BOOST_CHECK(!fork.Extend(chain,y));
    proofs.push_back(y);
    evaluate();
    BOOST_CHECK(!fork.conflict_id.empty());
    auto* last = Add(next);
    chain.SetTip(last);
    BOOST_CHECK(!fork.Extend(chain,last));
    proofs.push_back(last);
    evaluate();
    BOOST_CHECK(fork.HighestProof(chain) == last);
}

BOOST_AUTO_TEST_CASE(finality_index_starts_at_activation)
{
    auto* a = Add(x);
    auto* b = Add(a);
    PosForkView fork(standing);
    // The active chain ends below activation.
    g_pos_finality_height = 3;
    chain.SetTip(x);
    fork.Evaluate({x},{},&chain);
    BOOST_CHECK(!fork.HighestProof(chain));
    BOOST_CHECK(!fork.Finality(*x,chain).proof);
    // It reaches activation without and then with a proof.
    fork.Evaluate({},{},&chain);
    chain.SetTip(a);
    BOOST_CHECK(fork.Extend(chain,nullptr));
    BOOST_CHECK(!fork.HighestProof(chain));
    chain.SetTip(b);
    BOOST_CHECK(fork.Extend(chain,b));
    BOOST_CHECK(fork.HighestProof(chain) == b);
    BOOST_CHECK(fork.Finality(*b,chain).proof == b);
    for (auto* p : {base,x,a}) {
        const auto result = fork.Finality(*p,chain);
        BOOST_CHECK(!result.proof);
        BOOST_CHECK_EQUAL(result.path.depth,-1);
    }
    // A changed activation height rebuilds the index.
    g_pos_finality_height = 1;
    BOOST_CHECK(fork.Finality(*x,chain).proof == b);
    BOOST_CHECK(fork.HighestProof(chain) == b);
}

BOOST_AUTO_TEST_CASE(waited_checks_unfinalized_escape_suffix)
{
    auto* escape = Add(x,true);
    auto* child = Add(escape);
    chain.SetTip(child);
    PosDecision decision;
    decision.candidates[child->GetBlockHash()].cert = PosCoordinate{0,1};
    PosForkView fork(standing);
    view.final = [&](const auto& b){return fork.IsBlockPosFinal(b,chain);};
    fork.Evaluate({}, {}, &chain);
    BOOST_CHECK(!engine.Waited(*child,decision,view));
    view.now += int64_t{1000}*g_pos_finality_wait;
    BOOST_CHECK(!engine.Waited(*child,decision,view));
    fork.Evaluate({x},{},&chain);
    BOOST_CHECK(!engine.Waited(*child,decision,view));
    view.now += int64_t{1000}*g_pos_finality_wait;
    BOOST_CHECK(engine.Waited(*child,decision,view));
    // Replacing an ancestor anchor removes inherited finality and resets wait.
    fork.judge = [](const auto&){return PosAnchorPath{AnchorStanding::Stale,-1};};
    fork.Evaluate({x},{},&chain);
    BOOST_CHECK(!engine.Waited(*child,decision,view));
}

BOOST_AUTO_TEST_CASE(historical_proofs_are_not_redundant_across_epochs)
{
    auto* old = Add(x);
    old->m_anchor_height = POS_FINAL_HISTORY;
    auto* newest = Add(Add(old,true));
    // The only proof with a Bitcoin block on top is the older one.
    newest->m_anchor_height = newest->pprev->m_anchor_height = 99;
    auto* rival = Add(Add(base,true));
    chain.SetTip(newest);
    PosForkView fork(standing);
    fork.Evaluate({old,newest},{},&chain);
    BOOST_CHECK(fork.Finality(*x,chain).proof == old);
    fork.Evaluate({newest},{},&chain);
    BOOST_CHECK(fork.Finality(*x,chain).proof == newest);
    // The older proof shows a long final history to a newly arriving rival.
    // Retaining only the highest proof cannot reconstruct that rule.
    fork.Evaluate({old,newest,rival},{},&chain);
    BOOST_CHECK(fork.best == newest && fork.disqualified.count(rival));
    fork.Evaluate({newest,rival},{},&chain);
    BOOST_CHECK(!fork.disqualified.count(rival));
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
    auto short_child = Add(e), tall = Add(child);
    auto both = [&](const CBlockIndex& p) {
        PosDecision d;
        auto win = &p == e ? short_child : &p == f ? child : tall;
        d.candidates[win->GetBlockHash()].cert = PosCoordinate{1,2};
        return d;
    };
    BOOST_CHECK(fork.Select(base,{short_child,tall},both) == tall);
    BOOST_CHECK(fork.Select(base,{tall,short_child},both) == tall);
    BOOST_CHECK(fork.Select(base,{e,Add(f,true)},both)->finality_epoch == 2);
    fork.Evaluate({x},{});
    BOOST_CHECK(fork.Select(base,{e,f,x,child},decide) == x);
    BOOST_CHECK(fork.Select(base,{e,f,child},decide) == x);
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
    // Two Bitcoin blocks of final history, with one more on top, prevail over
    // any number of escape blocks. One is not enough, however many blocks.
    p->m_anchor_height = 1;
    while (p->nHeight < 1500) {
        p = Add(p);
        p->m_anchor_height = 1;
    }
    fork.Evaluate({p,q,r},{});
    BOOST_CHECK(fork.best == q && fork.disqualified.empty());
    p->m_anchor_height = 2;
    fork.Evaluate({q,r,p},{});
    BOOST_CHECK(fork.best == p && fork.disqualified.count(q));
    BOOST_CHECK(fork.Unresolved(*p) && fork.Unresolved(*q));
    auto t = Add(base);
    fork.Evaluate({x,t,y},{});
    const auto min = std::min({x->GetBlockHash(),y->GetBlockHash(),t->GetBlockHash()});
    BOOST_CHECK(fork.best->GetBlockHash() == min);
}

/** Two rival branches of final blocks and a Bitcoin tip. */
struct ConflictSetup : EngineSetup {
    int bitcoin{0};
    int64_t now{0};
    std::set<const CBlockIndex*> gone, undecided;
    std::vector<const CBlockIndex*> proofs;
    PosForkView fork{[&](const auto& b) {
        if (undecided.count(&b)) return PosAnchorPath{AnchorStanding::Unknown,-1};
        if (gone.count(&b)) return PosAnchorPath{AnchorStanding::Stale,-1};
        return PosAnchorPath{AnchorStanding::Standing,bitcoin+1-int(b.m_anchor_height)};
    }};
    CBlockIndex* Block(CBlockIndex* parent,int anchor,bool escape = false,bool final = true)
    {
        auto* b = Add(parent,escape);
        b->m_anchor_height = anchor;
        if (final && !escape) proofs.push_back(b);
        return b;
    }
    /** The node learns what there is to know at this Bitcoin height and moves
     *  to the preferred branch. It evaluates again a minute later, unless the
     *  test is about what happens within that minute. */
    const CBlockIndex* Step(int height,const std::map<int,uint256>& checkpoints = {},bool minute = true)
    {
        // Ten minutes for each Bitcoin block.
        now += int64_t{600000}*std::max(0,height-bitcoin);
        bitcoin = height;
        for (int i = 0; i < 2; ++i) {
            fork.Evaluate(proofs,checkpoints,&chain);
            fork.Settle(chain,bitcoin,now);
            if (chain.Contains(fork.best)) break;
            chain.SetTip(const_cast<CBlockIndex*>(fork.best));
        }
        if (minute) {
            now += POS_SETTLE_GRACE_MS;
            fork.Settle(chain,bitcoin,now);
        }
        return fork.best;
    }
};

BOOST_FIXTURE_TEST_CASE(longer_final_history_wins, ConflictSetup)
{
    // One escape block more prevails at first, whichever branch is higher.
    auto* a = Block(x,0);
    auto* e = Block(base,3,true);
    auto* b = Block(e,3);
    BOOST_CHECK(Step(3) == b);
    // The other branch reaches the threshold only with a Bitcoin block on top.
    auto* a2 = Block(a,2);
    BOOST_CHECK(Step(2) == b);
    BOOST_CHECK(Step(3) == a2);
    // Then the length of the final history decides, not who arrived first,
    // and only the final blocks with a Bitcoin block on top count.
    auto* b2 = Block(b,5);
    BOOST_CHECK(Step(5) == a2);
    const bool lower = e->GetBlockHash() < x->GetBlockHash();
    BOOST_CHECK(Step(6) == (lower ? b2 : a2)); // Equal: the lower hash.
    auto* b3 = Block(b2,6);
    BOOST_CHECK(Step(7) == b3);
    // The order of arrival does not matter.
    for (int i = 0; i < 6; ++i) {
        std::next_permutation(proofs.begin(),proofs.end());
        BOOST_CHECK(Step(7) == b3);
    }
    // A checkpoint prevails over everything.
    BOOST_CHECK(Step(7,{{1,x->GetBlockHash()}}) == a2);
    BOOST_CHECK(!fork.Unresolved(*a2) && fork.Unresolved(*b3));
}

/** Restores the height from which the length of the final history decides. */
struct ConflictHeight {
    int old{g_pos_conflict_height};
    explicit ConflictHeight(int height) { g_pos_conflict_height = height; }
    ~ConflictHeight() { g_pos_conflict_height = old; }
};

BOOST_FIXTURE_TEST_CASE(conflict_below_the_height_keeps_the_earlier_rule, ConflictSetup)
{
    // x and y are at height 1, below the activation.
    ConflictHeight activation(2);
    auto* p = Block(x,5);
    auto* q = Block(Block(base,0,true),0);
    // The higher epoch prevails over five Bitcoin blocks of final history.
    BOOST_CHECK(Step(10) == q && fork.disqualified.empty());
    BOOST_CHECK(fork.Unresolved(*q) && fork.Unresolved(*p));
    // Nothing settles, however long it takes, and no vote is released.
    for (int h = 11; h <= 20; ++h) {
        BOOST_CHECK(Step(h) == q && fork.Unresolved(*q));
        BOOST_CHECK(fork.contests.empty() && fork.followed.empty() && fork.settled.empty());
    }
    auto* next = Block(q,9,false,false);
    BOOST_CHECK(!PosSettlementReleases(*x,*next) && !fork.Releases(*x,*next));
    // Six Bitcoin blocks prevail over the epoch, buried or not.
    p->m_anchor_height = 6;
    BOOST_CHECK(Step(20) == p && fork.disqualified.count(q));
    BOOST_CHECK(!fork.Unresolved(*p) && fork.Unresolved(*q));
    // So do 1440 blocks, and one fewer does not.
    p->m_anchor_height = 0;
    while (p->nHeight < 1440) p = Add(p);
    proofs = {q,p};
    BOOST_CHECK(Step(20) == q);
    proofs = {q,Add(p)};
    BOOST_CHECK(Step(20) == proofs[1] && !fork.Unresolved(*proofs[1]));
    // The divergence at the activation itself follows the new rule.
    g_pos_conflict_height = 1;
    BOOST_CHECK(Step(20) == q);
    BOOST_CHECK(PosSettlementReleases(*x,*next));
}

BOOST_FIXTURE_TEST_CASE(conflicts_on_both_sides_of_the_height, ConflictSetup)
{
    // x and y diverge below the height, and x's branch splits again above it.
    ConflictHeight activation(3);
    auto* stem = Block(x,1);
    auto* longer = Block(Block(stem,1),4);
    auto* epoch = Block(Block(stem,1,true),1);
    auto* other = Block(y,3);
    for (int i = 0; i < 24; ++i) {
        // The earlier rule takes x's branch for its epoch, the new one the
        // longer history inside it, although its own epoch is lower.
        BOOST_REQUIRE(Step(5) == longer);
        BOOST_REQUIRE(fork.disqualified.count(epoch) && !fork.disqualified.count(other));
        BOOST_REQUIRE_EQUAL(fork.contests.size(),1U);
        BOOST_REQUIRE_EQUAL(fork.contests[0].height,3);
        std::next_permutation(proofs.begin(),proofs.end());
    }
    // The upper conflict settles. The lower one needs an operator or a
    // history long enough for the earlier rule.
    for (int h = 6; h <= 12; ++h) {
        longer = Block(longer,h);
        BOOST_CHECK(Step(h) == longer);
    }
    BOOST_CHECK(fork.Settled(*epoch) && !fork.Settled(*other));
    BOOST_CHECK(fork.Unresolved(*longer));
    BOOST_CHECK(fork.Releases(*epoch,*Block(longer,12,false,false)));
    BOOST_CHECK(!fork.Releases(*other,*Block(longer,12,false,false)));
    // A proof that the earlier rule rejects does not count for its branch.
    auto* late = Block(Block(y,3,true),3);
    late = Block(Block(late,3,true),3);
    BOOST_CHECK(Step(13) == longer && fork.disqualified.count(late));
    BOOST_CHECK(!fork.disqualified.count(longer));
}

BOOST_FIXTURE_TEST_CASE(nested_divergences_resolve_from_the_top, ConflictSetup)
{
    // Inside x's branch the longer history prevails over an escape block. x's
    // branch is then compared with y's by that history.
    auto* inner = Block(Block(x,0,true),0);
    auto* longer = Block(Block(x,0),4);
    auto* outer = Block(y,3);
    BOOST_CHECK(Step(5) == longer);
    BOOST_CHECK(fork.disqualified.count(inner) && fork.disqualified.count(outer));
    BOOST_CHECK_EQUAL(fork.contests.size(),2U);
    outer = Block(outer,5);
    BOOST_CHECK(Step(6) == outer);
    BOOST_CHECK_EQUAL(fork.contests.size(),1U);
    BOOST_CHECK_EQUAL(fork.contests[0].rival_final,4);
}

BOOST_FIXTURE_TEST_CASE(conflict_inside_a_branch_does_not_reopen_it, ConflictSetup)
{
    // The rival's branch is a. The preferred one splits after r into s, with
    // the longest history, and c, higher but shorter than a. Compared in
    // pairs they would beat each other in a circle: s beats a, a beats c and
    // c beats s.
    auto* a = Block(x,6);
    auto* r = Block(y,7);
    BOOST_CHECK(Step(8) == r);
    auto* s = Block(r,9);
    BOOST_CHECK(Step(10) == s && !fork.Unresolved(*s));
    a = Block(a,8);
    BOOST_CHECK(Step(10) == s && !fork.Unresolved(*s));
    auto* c = r;
    for (int i = 0; i < 6; ++i) c = Block(c,7);
    std::sort(proofs.begin(),proofs.end());
    for (int i = 0; i < 1000; ++i) {
        BOOST_REQUIRE(Step(10) == c);
        std::next_permutation(proofs.begin(),proofs.end());
    }
    // The old conflict stays settled. The new one is not, so a member that
    // voted for a may now vote for c's branch and not for s's.
    BOOST_CHECK(fork.Settled(*a));
    BOOST_CHECK(fork.Releases(*a,*Block(c,10,false,false)));
    BOOST_CHECK(!fork.Releases(*a,*Block(s,10,false,false)));
    BOOST_CHECK(fork.Unresolved(*s) && fork.Unresolved(*c) && !fork.Unresolved(*r));
}

BOOST_FIXTURE_TEST_CASE(settlement_allows_for_late_members, ConflictSetup)
{
    // Members may take a minute to follow. A Bitcoin block found meanwhile can
    // still anchor a final block of the rival, and counts as if the node had
    // switched then.
    auto* win = x->GetBlockHash() < y->GetBlockHash() ? x : y;
    auto* lose = win == x ? y : x;
    proofs = {x,y};
    BOOST_CHECK(Step(0,{},false) == win);
    now -= 600000-30000;
    BOOST_CHECK(Step(1) == win);
    BOOST_CHECK_EQUAL(fork.followed.begin()->second.since,1);
    auto* tip = Block(win,2);
    BOOST_CHECK(Step(3) == tip && !fork.Unresolved(*tip));
    Block(lose,1);
    BOOST_CHECK(Step(3) == tip && !fork.Unresolved(*tip));

    // After the minute the count stands.
    BOOST_CHECK_EQUAL(fork.followed.begin()->second.since,1);
    // A rival that starts later than the last common block leaves room for
    // another one, not seen yet, that starts with it.
    proofs.clear();
    fork.followed.clear();
    fork.settled.clear();
    chain.SetTip(base);
    now += 600000;
    lose->m_anchor_height = 1;
    win->m_anchor_height = 1;
    tip->m_anchor_height = 3;
    proofs = {win,lose,tip};
    bitcoin = 3;
    BOOST_CHECK(Step(3) == tip);
    tip = Block(tip,4);
    BOOST_CHECK(Step(5) == tip && fork.Unresolved(*tip)); // 3 against 3
    tip = Block(tip,5);
    BOOST_CHECK(Step(6) == tip && !fork.Unresolved(*tip));
}

BOOST_FIXTURE_TEST_CASE(settlement_counts_blocks_no_call_has_seen, ConflictSetup)
{
    // Bitcoin blocks 1 and 2 come within the minute, but nothing evaluates the
    // conflict until after it. The rival's late members may still have used
    // them.
    auto* win = x->GetBlockHash() < y->GetBlockHash() ? x : y;
    auto* lose = win == x ? y : x;
    proofs = {x,y};
    BOOST_CHECK(Step(0,{},false) == win);
    auto* tip = Block(win,2);
    now += 61000-3*600000;
    BOOST_CHECK(Step(3) == tip && fork.Unresolved(*tip));
    BOOST_CHECK_EQUAL(fork.followed.begin()->second.since,3);
    BOOST_CHECK(!fork.followed.begin()->second.counting);
    tip = Block(tip,3);
    BOOST_CHECK(Step(4) == tip && fork.Unresolved(*tip));
    Block(lose,2);
    BOOST_CHECK(Step(4) == tip && fork.Unresolved(*tip));
    tip = Block(tip,4);
    BOOST_CHECK(Step(5) == tip && !fork.Unresolved(*tip));
}

BOOST_FIXTURE_TEST_CASE(settlement_takes_ten_minutes_in_a_block_storm, ConflictSetup)
{
    auto* win = x->GetBlockHash() < y->GetBlockHash() ? x : y;
    proofs = {x,y};
    BOOST_CHECK(Step(0) == win);
    // Eight Bitcoin blocks in eight seconds, right after the first minute.
    auto* tip = win;
    for (int h = 1; h <= 8; ++h) {
        tip = Block(tip,h);
        now += 1000-600000;
        BOOST_CHECK(Step(h,{},false) == tip && fork.Unresolved(*tip));
    }
    now = 599999;
    BOOST_CHECK(Step(8,{},false) == tip && fork.Unresolved(*tip));
    now = 600000;
    BOOST_CHECK(Step(8,{},false) == tip && !fork.Unresolved(*tip));
}

BOOST_FIXTURE_TEST_CASE(a_released_vote_is_never_evidence, ConflictSetup)
{
    // Whatever settles the conflict, a member is released only for a block that
    // the evidence rule, from the two blocks alone, also accepts.
    auto* held = Block(y,2,false,false);
    const auto check = [&](const std::map<int,uint256>& checkpoints) {
        int released = 0;
        for (int anchor = 0; anchor <= 6; ++anchor) {
            const auto* target = Block(const_cast<CBlockIndex*>(fork.best),std::max<int>(anchor,fork.best->m_anchor_height),false,false);
            for (const auto* vote : {static_cast<const CBlockIndex*>(y),static_cast<const CBlockIndex*>(held)}) {
                if (!fork.Releases(*vote,*target)) continue;
                ++released;
                BOOST_CHECK(PosSettlementReleases(*vote,*target));
            }
        }
        BOOST_CHECK_EQUAL(checkpoints.empty() ? released > 0 : released == 9,true);
    };
    // A checkpoint settles it before the winner has any final history.
    const std::map<int,uint256> checkpoints{{x->nHeight,x->GetBlockHash()}};
    proofs = {x,y};
    BOOST_CHECK(Step(0,checkpoints) == x && !fork.Unresolved(*x));
    check(checkpoints);
    // The final history does, at exactly the progress of the vote given up.
    fork.settled.clear();
    fork.followed.clear();
    auto* tip = Block(x,2);
    for (int h : {3,4,5}) {
        BOOST_CHECK(Step(h) == tip);
        tip = Block(tip,h);
    }
    BOOST_CHECK(Step(6) == tip && !fork.Unresolved(*tip));
    check({});
}

BOOST_FIXTURE_TEST_CASE(undecided_anchor_does_not_stop_the_count, ConflictSetup)
{
    auto* win = x->GetBlockHash() < y->GetBlockHash() ? x : y;
    proofs = {x,y};
    BOOST_CHECK(Step(0,{},false) == win);
    // Bitcoin goes up to block 2 while an anchor is undecided and the contest
    // cannot be seen, and back to 1 before it can.
    undecided = {win == x ? y : x};
    now += 30000-2*600000;
    BOOST_CHECK(Step(2,{},false) == win);
    BOOST_CHECK(fork.contests.empty() && fork.HasUnknownPaths());
    undecided.clear();
    now += 31000;
    BOOST_CHECK(Step(1,{},false) == win);
    BOOST_CHECK_EQUAL(fork.followed.begin()->second.since,2);
    BOOST_CHECK(!fork.followed.begin()->second.counting);
}

BOOST_FIXTURE_TEST_CASE(conflict_settles_past_any_hidden_history, ConflictSetup)
{
    // Same epoch, equal height: followed since Bitcoin block 0.
    auto* win = x->GetBlockHash() < y->GetBlockHash() ? x : y;
    auto* lose = win == x ? y : x;
    proofs = {x,y};
    BOOST_CHECK(Step(0) == win);
    auto* held = Block(lose,0,false,false);
    auto* tip = win;
    for (int h = 1; h <= 2; ++h) {
        tip = Block(tip,h);
        BOOST_CHECK(Step(h) == tip);
        BOOST_CHECK(fork.Unresolved(*tip));
        BOOST_CHECK(!fork.Releases(*held,*Add(tip)));
    }
    // Block 3 buries the proof anchored to block 2.
    BOOST_CHECK(Step(3) == tip);
    BOOST_CHECK(!fork.Unresolved(*tip) && !fork.conflict_id.empty());
    BOOST_CHECK(fork.Unresolved(*lose));
    BOOST_CHECK(!fork.Unresolved(*base));
    BOOST_CHECK(fork.Settled(*lose) && !fork.Settled(*tip));
    auto* next = Block(tip,3,false,false);
    BOOST_CHECK(fork.Releases(*held,*next) && fork.Releases(*lose,*next));
    BOOST_CHECK(!fork.Releases(*next,*held));
    BOOST_CHECK(!fork.Releases(*Block(tip,3,false,false),*next)); // No conflict there.
    // Any other node can check that a member had this way out.
    BOOST_CHECK(PosSettlementReleases(*held,*next) && !PosSettlementReleases(*next,*held));
    BOOST_CHECK(!PosSettlementReleases(*lose,*win));
    // A proof the losers withheld, as late as they could have made it, neither
    // changes the branch nor reopens the conflict.
    Block(lose,1);
    BOOST_CHECK(Step(3) == tip && !fork.Unresolved(*tip));
}

BOOST_FIXTURE_TEST_CASE(settlement_counts_from_the_last_switch, ConflictSetup)
{
    // The network was split: x's branch has five Bitcoin blocks of history
    // when it meets y's, shorter by one.
    auto* a = Block(x,5);
    auto* b = Block(y,4);
    proofs = {b};
    BOOST_CHECK(Step(6) == b);
    BOOST_CHECK(fork.contests.empty());
    proofs = {a,b};
    BOOST_CHECK(Step(6) == a);
    // The rival may hide a proof anchored up to block 6, the switch. It does,
    // is longer again and wins. The count starts again.
    auto* shown = Block(b,6);
    BOOST_CHECK(Step(7) == shown && fork.Unresolved(*shown));
    BOOST_CHECK(fork.settled.empty());
    BOOST_CHECK_EQUAL(fork.followed.size(),1U);
    BOOST_CHECK_EQUAL(fork.followed.begin()->second.since,7);
    shown = Block(shown,7);
    BOOST_CHECK(Step(8) == shown && fork.Unresolved(*shown));
    shown = Block(shown,8);
    BOOST_CHECK(Step(8) == shown && fork.Unresolved(*shown));
    BOOST_CHECK(Step(9) == shown && !fork.Unresolved(*shown));
}

BOOST_FIXTURE_TEST_CASE(settlement_waits_for_a_later_start, ConflictSetup)
{
    // The escape block started three Bitcoin blocks later than the rival. Its
    // history has to make up for them.
    auto* tip = Block(Block(base,3,true),3);
    proofs.push_back(x);
    BOOST_CHECK(Step(3) == tip);
    for (int h = 4; h <= 7; ++h) {
        tip = Block(tip,h);
        BOOST_CHECK(Step(h) == tip && fork.Unresolved(*tip));
    }
    BOOST_CHECK(Step(8) == tip && !fork.Unresolved(*tip));
}

BOOST_FIXTURE_TEST_CASE(settlement_survives_a_bitcoin_reorg, ConflictSetup)
{
    auto* win = x->GetBlockHash() < y->GetBlockHash() ? x : y;
    proofs = {x,y};
    BOOST_CHECK(Step(0) == win);
    auto* one = Block(win,1);
    auto* two = Block(one,2);
    BOOST_CHECK(Step(2) == two && fork.Unresolved(*two));
    // The proof that was about to settle the conflict loses its anchor.
    gone = {two};
    BOOST_CHECK(Step(3) == one && fork.Unresolved(*one));
    auto* again = Block(one,3);
    BOOST_CHECK(Step(4) == again && !fork.Unresolved(*again));
    // Once settled, it takes a change of branch to reopen it.
    gone.insert(again);
    BOOST_CHECK(Step(5) == one && !fork.Unresolved(*one));
    chain.SetTip(const_cast<CBlockIndex*>(base));
    BOOST_CHECK(fork.Settle(chain,5,now).empty() && fork.settled.size() == 1); // Not there yet.
    chain.SetTip(win == x ? y : x);
    const auto dropped = fork.Settle(chain,5,now);
    BOOST_CHECK(dropped.size() == 1 && !dropped[0].second && fork.settled.empty());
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

BOOST_AUTO_TEST_CASE(min_outbound_peers_by_network)
{
    BOOST_CHECK_EQUAL(PosMinOutboundPeers(CBaseChainParams::TESTNET, 0), 2U);
    BOOST_CHECK_EQUAL(PosMinOutboundPeers(CBaseChainParams::TESTNET, 5), 2U);
    BOOST_CHECK_EQUAL(PosMinOutboundPeers(CBaseChainParams::SEQUENTIA, 0), 4U);
    BOOST_CHECK_EQUAL(PosMinOutboundPeers(CBaseChainParams::SEQUENTIA, 1), 4U);
    BOOST_CHECK_EQUAL(PosMinOutboundPeers(CBaseChainParams::MAIN, 0), 4U);
    BOOST_CHECK_EQUAL(PosMinOutboundPeers("elementsregtest", 0), 1U);
    BOOST_CHECK_EQUAL(PosMinOutboundPeers("elementsregtest", 3), 3U);
    BOOST_CHECK_EQUAL(PosMinOutboundPeers("anycustomchain", 2), 2U);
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

BOOST_AUTO_TEST_CASE(cross_generation_hold_and_pruning)
{
    const auto s = engine.Scope(*base);
    const auto id = keys[0].GetPubKey();
    PosRevoteVote v;
    static_cast<PosRevote&>(v) = {1,s.key.second,0,12,x->GetBlockHash(),{}};
    for (int i = 0; i < 3; ++i) {
        v.member = i;
        v.sig = Share(i,BlsDomain::PRECOMMIT,PosPrecommitDigest(genesis,1,s.key.second,12,v.block));
        BOOST_REQUIRE(engine.Precommit(s,v,15000,i==0));
    }
    // The conflict is on two other blocks. Neither releases the hold on X.
    BOOST_REQUIRE(engine.Certificate(s,Cert(y)));
    BOOST_REQUIRE(engine.Certificate(s,Cert(Add(base))));
    auto& clock = engine.Clock(s,0,{});
    BOOST_REQUIRE(clock.Start(0,30000,{},11));
    BOOST_REQUIRE_EQUAL(clock.schedule.At(30000).round,12U);
    BOOST_CHECK(!engine.MayVote(s,id,1,12,30000));
    clock.schedule.origin_ms += 14000;
    BOOST_CHECK(engine.MayVote(s,id,1,12,44000));
    PosDecision d;
    d.candidates[v.block].cert = PosCoordinate{1,12};
    BOOST_CHECK(!engine.Waited(*x,d,view));
    BOOST_REQUIRE(PosFinalityTestAccess::Populated(engine));
    engine.Prune(17);
    BOOST_CHECK(PosFinalityTestAccess::Populated(engine));
    engine.Prune(18);
    BOOST_CHECK(PosFinalityTestAccess::Empty(engine));
}

BOOST_AUTO_TEST_CASE(bounded_assemblies)
{
    auto s = engine.Scope(*base);
    PosRevoteVote v;
    static_cast<PosRevote&>(v) = {1,s.key.second,0,0,x->GetBlockHash(),{}};
    v.member = 0;
    for (size_t i = 0; i <= PosFinalityTestAccess::Capacity(); ++i) {
        v.round = i;
        v.sig = Share(0,BlsDomain::PRECOMMIT,PosPrecommitDigest(genesis,1,s.key.second,v.round,v.block));
        BOOST_CHECK_EQUAL(engine.Precommit(s,v,0,false),i < PosFinalityTestAccess::Capacity());
    }
    BOOST_CHECK(engine.Precommit(s,v,0,true));
    engine.Prune(18);
    BOOST_CHECK(engine.Precommit(s,v,0,false));
}

BOOST_AUTO_TEST_CASE(polka_parent_and_generation_retention)
{
    auto a = Add(base,true), b = Add(base,true);
    chain.SetTip(a);
    auto s = engine.Scope(*a);
    auto keep = [&](CBlockIndex* parent,uint32_t gen,uint32_t round) {
        auto block = Add(parent);
        PosRevotePolka p;
        static_cast<PosRevote&>(p) = {2,s.key.second,gen,round,block->GetBlockHash(),uint256{1}};
        p.signers = {4,{15}};
        p.sig = Agg(4,BlsDomain::REVOTE_PREVOTE,PosRevotePrevoteDigest(genesis,2,p.scope,gen,round,p.block,p.root));
        BOOST_REQUIRE(PosFinalityTestAccess::Keep(engine,s,p));
        return p;
    };
    for (auto parent : {a,b}) {
        for (int i = 0; i < 4; ++i) keep(parent,2,12);
    }
    PosRevotePolka rejected;
    static_cast<PosRevote&>(rejected) = {2,s.key.second,1,12,Add(a)->GetBlockHash(),uint256{1}};
    rejected.signers = {4,{15}};
    rejected.sig.resize(96);
    BOOST_CHECK(!PosFinalityTestAccess::Keep(engine,s,rejected));
    BOOST_CHECK(!engine.Decision(s).candidates.count(rejected.block));
    const auto& hot = PosFinalityTestAccess::Polkas(engine);
    BOOST_CHECK_EQUAL(hot.size(),8U);
    for (int round = 13; round < 20; ++round) keep(a,1,round);
    auto winner = keep(a,3,1);
    BOOST_CHECK(hot.count(Hash(PosEncode(winner))));
    BOOST_CHECK(engine.Decision(s).Winner() == winner.block);
    for (int i = 0; i < 3; ++i) keep(Add(base,true),4,2);
    BOOST_CHECK_EQUAL(std::count_if(hot.begin(),hot.end(),[&](const auto& row) {
        return history(row.second.block)->pprev == b;
    }),0);
    BOOST_CHECK(hot.count(Hash(PosEncode(winner))));
    engine.Prune(19);
    BOOST_CHECK(hot.empty());
    BOOST_CHECK(!engine.Decision(s).candidates.count(winner.block));
}

BOOST_AUTO_TEST_CASE(shortest_equal_identity_citation)
{
    const auto s = engine.Scope(*base);
    auto first = Cert(x), second = Cert(y);
    PosConflictProof proof;
    proof.height = 1;
    proof.scope = s.key.second;
    proof.type = PosColdConflict::DUAL;
    proof.citations = {{first.parent,first.block,first.cert,{}},{second.parent,second.block,second.cert,{}}};
    if (proof.citations.back().Key() < proof.citations.front().Key()) std::swap(proof.citations[0],proof.citations[1]);
    auto shorter = proof;
    // The store receives checked inputs. Vary one DER length while keeping
    // the conflict identity and the other citation unchanged.
    auto& signature = shorter.citations.back().cert.leader_sig;
    for (int i = 0; i < 4096 && signature.size() == proof.citations.back().cert.leader_sig.size(); ++i)
        signature = Sign(0,Hash(PosBytes{uint8_t(i),uint8_t(i>>8)}));
    if (PosCitationBytes(proof).size() < PosCitationBytes(shorter).size()) std::swap(proof,shorter);
    BOOST_REQUIRE_LT(PosCitationBytes(shorter).size(),PosCitationBytes(proof).size());
    auto admit = [&](const auto& p) {
        return stores.evidence.Admit(p,[](const auto&){return true;},s.committee,{});
    };
    BOOST_REQUIRE(admit(proof));
    BOOST_REQUIRE(admit(shorter));
    BOOST_CHECK(!admit(proof));
    BOOST_CHECK(PosCitationBytes(*engine.Preferred(s)) == PosCitationBytes(shorter));
    auto other = shorter;
    auto& sig = other.citations.front().cert.leader_sig;
    for (int i = 0; i < 4096; ++i) {
        sig = Sign(0,Hash(PosBytes{1,uint8_t(i),uint8_t(i>>8)}));
        if (sig.size() == shorter.citations.front().cert.leader_sig.size()) break;
    }
    BOOST_REQUIRE_EQUAL(PosCitationBytes(other).size(),PosCitationBytes(shorter).size());
    const auto best = std::min(PosCitationBytes(other),PosCitationBytes(shorter));
    BOOST_CHECK_EQUAL(admit(other),best != PosCitationBytes(shorter));
    BOOST_CHECK(PosCitationBytes(*engine.Preferred(s)) == best);
}

BOOST_AUTO_TEST_CASE(escape_when_winner_cannot_start_wait)
{
    auto s = engine.Scope(*base);
    CPubKey id;
    for (const auto& k : keys) {
        if (engine.EscapeRank(s, k.GetPubKey()) == 0U) { id = k.GetPubKey(); break; }
    }
    BOOST_REQUIRE(id.IsValid());
    BOOST_REQUIRE(engine.Certificate(s,Cert(x)));
    BOOST_CHECK(!engine.EscapeParent(id,3,600,view));
    view.now = 240000;
    BOOST_CHECK(!engine.EscapeParent(id,3,600,view));
    view.standing = [&](const auto& b){return &b != x;};
    BOOST_CHECK(engine.EscapeParent(id,3,600,view) == base);
    view.now += 15000;
    view.standing = [](const auto&){return true;};
    BOOST_CHECK(!engine.EscapeParent(id,3,600,view));
    chain.SetTip(y);
    BOOST_CHECK(engine.EscapeParent(id,3,600,view) == base);
}

BOOST_AUTO_TEST_CASE(report_failed_authentication_only)
{
    auto s = engine.Scope(*base);
    auto m = Cert(x);
    auto carry = s;
    carry.carry.insert(keys[0].GetPubKey());
    BOOST_CHECK(engine.VerifyLeader(carry,m,{true}));
    BOOST_CHECK(!engine.VerifyCertificate(carry,m,{true}));
    m.cert.leader_sig = Sign(1,uint256{7});
    BOOST_CHECK_THROW(engine.VerifyLeader(s,m,{true}),PosBadSignature);
    auto f = Final(x,0);
    f.sig[1] ^= 1;
    BOOST_CHECK_THROW(engine.CheckFinal(f,nullptr,{true}),PosBadSignature);
    auto pair = Pair(4,1,0,PosEncode(f),PosEncode(Final(y,0)));
    BOOST_CHECK_THROW(engine.Evidence(s,pair,{}, {},{},0,false,{true}),PosBadSignature);
    f.member = 10;
    BOOST_CHECK(!engine.CheckFinal(f,nullptr,{true}));
    BOOST_REQUIRE(engine.Certificate(s,Cert(x)));
    BOOST_REQUIRE(engine.Certificate(s,Cert(y)));
    auto proof = *engine.Preferred(s);
    proof.citations[0].cert.leader_sig = Sign(0,uint256{9});
    BOOST_CHECK_THROW(engine.VerifyCitations(s,proof,{true}),PosBadSignature);
}

BOOST_AUTO_TEST_CASE(continuous_winner_wait)
{
    const auto s = engine.Scope(*base);
    CPubKey id;
    for (const auto& k : keys) {
        if (engine.EscapeRank(s, k.GetPubKey()) == 0U) { id = k.GetPubKey(); break; }
    }
    BOOST_REQUIRE(id.IsValid());
    BOOST_REQUIRE(engine.Certificate(s,Cert(x)));
    auto d = engine.Decision(s);
    BOOST_CHECK(!engine.EscapeParent(id,3,600,view));
    view.now = 240000;
    BOOST_CHECK(!engine.EscapeParent(id,3,600,view));
    BOOST_CHECK(!engine.Waited(*x,d,view));
    view.now += 10000;
    BOOST_CHECK(!engine.Waited(*y,d,view));
    view.now += 5000;
    BOOST_CHECK(engine.Waited(*x,d,view));
    const auto gap = g_pos_escape_stall_mtp_gap;
    g_pos_escape_stall_mtp_gap = 301;
    BOOST_CHECK(!engine.EscapeParent(id,3,300,view));
    BOOST_CHECK(engine.EscapeParent(id,3,301,view) == base);
    g_pos_escape_stall_mtp_gap = gap;
    d.candidates.at(x->GetBlockHash()).cert = PosCoordinate{1,1};
    BOOST_CHECK(!engine.Waited(*x,d,view));
    view.now += 15000;
    BOOST_CHECK(!engine.EscapeParent(id,3,600,view));
}

BOOST_AUTO_TEST_CASE(activation_grace_and_future_proof)
{
    PosForkView fork(standing);
    auto now = stores.started + std::chrono::seconds{900};
    chain.SetTip(base);
    BOOST_CHECK(!PosEscapeStall(stores,chain,fork,1,1,now));
    chain.SetTip(x);
    BOOST_CHECK(!PosEscapeStall(stores,chain,fork,10,900,now));
    BOOST_CHECK(!PosEscapeStall(stores,chain,fork,15,1499,now+std::chrono::seconds{599}));
    BOOST_CHECK(PosEscapeStall(stores,chain,fork,16,1499,now+std::chrono::seconds{599}));
    x->m_anchor_height = 16;
    fork.Evaluate({x},{});
    BOOST_REQUIRE(stores.db.Write(std::make_pair(uint8_t{'t'},x->GetBlockHash()),int64_t{1501}));
    BOOST_CHECK(!PosEscapeStall(stores,chain,fork,16,1500,now));
    BOOST_CHECK(PosEscapeStall(stores,chain,fork,16,2100,now+std::chrono::seconds{600}));
}

BOOST_AUTO_TEST_CASE(protect_earliest_unfinalized)
{
    auto* p = x;
    for (int i = 0; i < 16; ++i) {
        BOOST_REQUIRE(engine.Signature(Final(p,0)));
        p = Add(p);
    }
    BOOST_CHECK(!engine.Signature(Final(p,0)));
    BOOST_CHECK(engine.Signature(Final(x,1)));
    engine.Prune(18);
    BOOST_CHECK(engine.Signature(Final(p,0)));
}

BOOST_FIXTURE_TEST_CASE(fork_cache_ten_thousand_proofs, TestChain100Setup)
{
    LOCK(cs_main);
    auto& manager = *m_node.chainman;
    auto& active = manager.ActiveChain();
    struct Restore {
        CChain& chain;
        CBlockIndex* tip;
        bool anchors{g_con_bitcoin_anchor}, validate{g_validate_anchor};
        int activation{g_pos_finality_height};
        ~Restore() {
            chain.SetTip(tip);
            g_con_bitcoin_anchor = anchors;
            g_validate_anchor = validate;
            g_pos_finality_height = activation;
            SetMainchainValidatedTipForTesting({},-1,{});
            SetAnchorStandingJudgeForTesting({});
        }
    } restore{active,active.Tip()};
    g_con_bitcoin_anchor = g_validate_anchor = true;
    g_pos_finality_height = active.Height()+1;
    auto& store = manager.FinalityStores();
    CDBBatch batch(store.db);
    auto* tip = active.Tip();
    constexpr int count = 10000;
    for (int i = 0; i < count; ++i) {
        CBlockHeader header;
        header.hashPrevBlock = tip->GetBlockHash();
        header.nTime = tip->nTime+1;
        header.nBits = tip->nBits;
        tip = manager.m_blockman.AddToBlockIndex(header);
        tip->RaiseValidity(BLOCK_VALID_TRANSACTIONS);
        tip->m_anchor_height = 1;
        tip->m_anchor_hash = uint256{1};
        PosFinalProof proof;
        proof.height = tip->nHeight;
        proof.block = tip->GetBlockHash();
        proof.parent = tip->pprev->GetBlockHash();
        proof.signers = {1,{1}};
        proof.sig.resize(96);
        batch.Write(std::make_pair(uint8_t{'F'},proof.block),PosEncode(proof));
    }
    // Cold startup fixture: one durable batch, no per-row fsync in the timer.
    BOOST_REQUIRE(store.db.WriteBatch(batch,true));
    active.SetTip(tip);
    SetMainchainValidatedTipForTesting(uint256{1},1,uint256{1});
    size_t anchor_queries = 0;
    SetAnchorStandingJudgeForTesting([&](const auto& refs) {
        anchor_queries += refs.size();
        return std::vector<AnchorStanding>(refs.size(),AnchorStanding::Standing);
    });
    const auto start = std::chrono::steady_clock::now();
    auto& fork = PosCurrentFork(manager);
    BOOST_REQUIRE(fork.best == tip);
    BOOST_CHECK_EQUAL(fork.standing.size(),count);
    BOOST_CHECK_EQUAL(fork.rival_checks,0U);
    BOOST_CHECK_EQUAL(fork.finality_checks,count);
    for (int tick = 0; tick < count; ++tick) {
        BOOST_CHECK(&PosCurrentFork(manager,{},nullptr,true) == &fork);
        BOOST_CHECK(fork.Finality(*tip,active).proof == tip);
    }
    BOOST_CHECK_EQUAL(fork.finality_checks,count);
    BOOST_CHECK_EQUAL(anchor_queries,1U);
    BOOST_TEST_MESSAGE("10000-proof cold fork and 10000 cached ticks: " <<
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-start).count() << " ms");
    // A write after the cache is populated must appear on the next evaluation.
    auto proof = store.final.Get(tip->GetBlockHash());
    BOOST_REQUIRE(proof);
    BOOST_REQUIRE(store.final.Put(*proof));
    BOOST_CHECK(PosCurrentFork(manager).best == tip);
    BOOST_CHECK_EQUAL(anchor_queries,1U);
}

BOOST_FIXTURE_TEST_CASE(conflict_settlement_survives_a_restart, TestChain100Setup)
{
    LOCK(cs_main);
    auto& manager = *m_node.chainman;
    auto& active = manager.ActiveChain();
    struct Restore {
        CChain& chain;
        CBlockIndex* tip;
        bool anchors{g_con_bitcoin_anchor}, validate{g_validate_anchor};
        int activation{g_pos_finality_height};
        ~Restore() {
            chain.SetTip(tip);
            g_con_bitcoin_anchor = anchors;
            g_validate_anchor = validate;
            g_pos_finality_height = activation;
            SetMainchainValidatedTipForTesting({},-1,{});
            SetAnchorStandingJudgeForTesting({});
            PosSigningSetSteadyClockForTesting({});
        }
    } restore{active,active.Tip()};
    g_con_bitcoin_anchor = g_validate_anchor = true;
    g_pos_finality_height = active.Height()+1;
    auto& store = manager.FinalityStores();
    SetAnchorStandingJudgeForTesting([](const auto& refs) {
        return std::vector<AnchorStanding>(refs.size(),AnchorStanding::Standing);
    });
    int64_t now = 0;
    PosSigningSetSteadyClockForTesting([&] { return now; });
    auto bitcoin = [&](int h) { now += 600000; SetMainchainValidatedTipForTesting(uint256{uint8_t(h)},h,uint256{uint8_t(h)}); };
    int made = 0;
    auto block = [&](CBlockIndex* parent,int anchor,bool final = true) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        CBlockHeader header;
        header.hashPrevBlock = parent->GetBlockHash();
        header.nTime = parent->nTime+1+made++;
        header.nBits = parent->nBits;
        auto* b = manager.m_blockman.AddToBlockIndex(header);
        b->RaiseValidity(BLOCK_VALID_TRANSACTIONS);
        b->m_anchor_height = anchor;
        b->m_anchor_hash = uint256{uint8_t(anchor)};
        if (!final) return b;
        PosFinalProof proof;
        proof.height = b->nHeight;
        proof.block = b->GetBlockHash();
        proof.parent = parent->GetBlockHash();
        proof.signers = {1,{1}};
        proof.sig.resize(96);
        BOOST_REQUIRE(store.final.Put(proof));
        return b;
    };
    auto* fork_point = active.Tip();
    fork_point->m_anchor_height = 12;
    bitcoin(12);
    auto* rival = block(fork_point,12);
    auto* first = block(fork_point,12);
    auto* tip = block(first,12);
    active.SetTip(tip);
    BOOST_CHECK(PosCurrentFork(manager).best == tip);
    BOOST_CHECK(PosCurrentFork(manager).Unresolved(*tip));
    // A restart before the settlement starts the count again.
    store.fork_cache.reset();
    bitcoin(13);
    BOOST_CHECK(PosCurrentFork(manager).Unresolved(*tip));
    now += POS_SETTLE_GRACE_MS;
    BOOST_CHECK_EQUAL(PosCurrentFork(manager).followed.begin()->second.since,13);
    tip = block(tip,14);
    active.SetTip(tip);
    bitcoin(14);
    BOOST_CHECK(PosCurrentFork(manager).Unresolved(*tip));
    BOOST_CHECK(!PosConflictReleases(manager,*rival,*tip));
    bitcoin(15);
    {
        // A settlement that cannot be stored does not count and is tried again.
        // Pruning the candidates, which follows a change of tip, still ends.
        store.db.m_writes_left_for_testing = 0;
        for (int i = 0; i < 2; ++i) BOOST_CHECK_THROW(PosCurrentFork(manager),dbwrapper_error);
        const bool pos = std::exchange(g_con_pos,true);
        BOOST_CHECK_NO_THROW(manager.ActiveChainstate().PruneBlockIndexCandidates());
        g_con_pos = pos;
        BOOST_CHECK_THROW(PosConflictReleases(manager,*rival,*tip),dbwrapper_error);
        store.db.m_writes_left_for_testing.reset();
    }
    BOOST_CHECK(!PosCurrentFork(manager).Unresolved(*tip));
    BOOST_CHECK(!PosCurrentFork(manager).conflict_id.empty());
    BOOST_CHECK(PosConflictReleases(manager,*rival,*tip));
    // A restart after it does not reopen the conflict.
    store.fork_cache.reset();
    BOOST_CHECK(!PosCurrentFork(manager).Unresolved(*tip));
    BOOST_CHECK(PosConflictReleases(manager,*rival,*tip));
    // Following the rival does, on disk too. If that cannot be stored, an anchor
    // left without an answer is asked for again.
    auto* open = block(rival,16,false);
    bitcoin(16);
    active.SetTip(open);
    auto standing = AnchorStanding::Unknown;
    SetAnchorStandingJudgeForTesting([&](const auto& refs) { return std::vector<AnchorStanding>(refs.size(),standing); });
    store.db.m_writes_left_for_testing = 0;
    BOOST_CHECK_THROW(PosCurrentFork(manager),dbwrapper_error);
    store.db.m_writes_left_for_testing.reset();
    standing = AnchorStanding::Standing;
    BOOST_CHECK(PosCurrentFork(manager).Path(*open).status == AnchorStanding::Standing);
    active.SetTip(tip);
    BOOST_CHECK(PosCurrentFork(manager).Unresolved(*tip));
    store.fork_cache.reset();
    BOOST_CHECK(PosCurrentFork(manager).Unresolved(*tip));
}

BOOST_FIXTURE_TEST_CASE(fork_cache_extends_only_appended_proofs, TestChain100Setup)
{
    LOCK(cs_main);
    auto& manager = *m_node.chainman;
    auto& active = manager.ActiveChain();
    struct Restore {
        CChain& chain;
        CBlockIndex* tip;
        bool anchors{g_con_bitcoin_anchor}, validate{g_validate_anchor};
        int activation{g_pos_finality_height};
        ~Restore() {
            chain.SetTip(tip);
            g_con_bitcoin_anchor = anchors;
            g_validate_anchor = validate;
            g_pos_finality_height = activation;
            SetMainchainValidatedTipForTesting({},-1,{});
            SetAnchorStandingJudgeForTesting({});
        }
    } restore{active,active.Tip()};
    g_con_bitcoin_anchor = g_validate_anchor = true;
    g_pos_finality_height = active.Height()+1;
    SetMainchainValidatedTipForTesting(uint256{1},1000,uint256{1});
    SetAnchorStandingJudgeForTesting([](const auto& refs) {
        return std::vector<AnchorStanding>(refs.size(),AnchorStanding::Standing);
    });
    auto& store = manager.FinalityStores();
    uint32_t created = 0;
    auto add = [&](CBlockIndex* parent) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        CBlockHeader header;
        header.hashPrevBlock = parent->GetBlockHash();
        header.nTime = parent->nTime+1+created++;
        header.nBits = parent->nBits;
        auto* b = manager.m_blockman.AddToBlockIndex(header);
        b->RaiseValidity(BLOCK_VALID_TRANSACTIONS);
        b->m_anchor_height = b->nHeight/2;
        b->m_anchor_hash = uint256{1};
        PosInvalidateForkBlock(store,b->GetBlockHash());
        return b;
    };
    auto put = [&](const CBlockIndex& b) {
        PosFinalProof proof;
        proof.height = b.nHeight;
        proof.epoch = b.finality_epoch;
        proof.block = b.GetBlockHash();
        proof.parent = b.pprev->GetBlockHash();
        proof.signers = {1,{1}};
        proof.sig.resize(96);
        BOOST_REQUIRE(store.final.Put(proof));
    };
    // Evaluate resets the work counter, so a surviving mark shows that the
    // previous evaluation was extended.
    constexpr size_t mark = 1000000;
    auto& fork = PosCurrentFork(manager);
    auto extended = [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        fork.finality_checks = mark;
        PosCurrentFork(manager);
        const bool result = fork.finality_checks == mark;
        std::vector<const CBlockIndex*> proofs;
        store.final.ForEach([&](const auto& proof) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
            const auto* b = manager.m_blockman.LookupBlockIndex(proof.block);
            if (b && b->finality_epoch == proof.epoch) proofs.push_back(b);
        });
        PosForkView cold(fork.judge);
        cold.Evaluate(proofs,GetConfiguredPosCheckpoints(),&active);
        BOOST_CHECK(fork.best == cold.best);
        BOOST_CHECK(fork.standing == cold.standing);
        BOOST_CHECK_EQUAL(fork.conflict_id,cold.conflict_id);
        BOOST_CHECK(fork.HighestProof(active) == cold.HighestProof(active));
        for (int h = g_pos_finality_height; h <= active.Height(); ++h) {
            const auto actual = fork.Finality(*active[h],active), expected = cold.Finality(*active[h],active);
            BOOST_CHECK(actual.proof == expected.proof);
            BOOST_CHECK(actual.path.status == expected.path.status);
            BOOST_CHECK_EQUAL(actual.path.depth,expected.path.depth);
        }
        return result;
    };
    // The sequence of an initial download: receive a block, store the proof
    // it archives for its parent, then advance the tip.
    auto* tip = add(active.Tip());
    active.SetTip(tip);
    BOOST_CHECK(extended());
    for (int i = 0; i < 20; ++i) {
        auto* child = add(tip);
        BOOST_CHECK(extended());
        put(*tip);
        active.SetTip(child);
        BOOST_CHECK(extended());
        tip = child;
    }
    BOOST_CHECK_EQUAL(fork.standing.size(),20U);
    // The same proof arriving again changes the revision only.
    put(*tip->pprev);
    BOOST_CHECK(extended());
    // Two unseen writes, explicit invalidation, metadata of a proved block,
    // a checkpoint, a new Bitcoin tip and pruning all evaluate in full.
    auto* first = add(tip);
    auto* second = add(first);
    active.SetTip(second);
    put(*tip);
    put(*first);
    BOOST_CHECK(!extended());
    PosInvalidateFork(store);
    BOOST_CHECK(!extended());
    PosInvalidateForkBlock(store,first->GetBlockHash());
    BOOST_CHECK(!extended());
    std::string reason;
    BOOST_REQUIRE(AddConfiguredPosCheckpoint(first->nHeight,first->GetBlockHash(),reason));
    BOOST_CHECK(!extended());
    ClearConfiguredPosCheckpoints();
    BOOST_CHECK(!extended());
    SetMainchainValidatedTipForTesting(uint256{2},1001,uint256{2},true);
    BOOST_CHECK(!extended());
    BOOST_REQUIRE(store.final.Prune(5000,[&](const auto& proof){return proof.block != tip->GetBlockHash();}));
    BOOST_CHECK(!extended());
    store.final.ResetCache();
    BOOST_CHECK(!extended());
    // Reorganization above the highest proof.
    auto* sibling = add(first);
    active.SetTip(sibling);
    BOOST_CHECK(!extended());
    // A side proof keeps every later change on the full path.
    put(*second);
    BOOST_CHECK(!extended());
    auto* rival = add(sibling);
    active.SetTip(rival);
    put(*sibling);
    BOOST_CHECK(!extended());
    BOOST_CHECK(!fork.conflict_id.empty());
}

BOOST_AUTO_TEST_CASE(proof_cache_write_prune_and_reload)
{
    const auto dir = gArgs.GetDataDirNet() / "proof-cache";
    PosFinalProof old, high;
    old.height = 1;
    old.block = x->GetBlockHash();
    old.signers = {1,{1}};
    old.sig.resize(96);
    high = old;
    high.height = 2000;
    high.block = y->GetBlockHash();
    {
        PosFinalityStores saved(dir,genesis);
        size_t count = 0;
        saved.final.ForEach([&](const auto&){++count;});
        BOOST_CHECK_EQUAL(count,0U);
        BOOST_REQUIRE(saved.final.Put(old));
        BOOST_REQUIRE(saved.final.Put(high));
        old.epoch = 2;
        BOOST_REQUIRE(saved.final.Put(old));
        BOOST_REQUIRE(saved.final.LastPut());
        BOOST_CHECK_EQUAL(saved.final.LastPut()->first,saved.final.revision);
        BOOST_CHECK(saved.final.LastPut()->second.block == old.block);
        BOOST_CHECK_EQUAL(saved.final.LastPut()->second.epoch,2U);
        BOOST_CHECK(saved.final.MayContain(old.block));
        BOOST_CHECK(!saved.final.MayContain(base->GetBlockHash()));
        // Enumeration omits the payload. Get returns the complete row.
        BOOST_REQUIRE(saved.final.Get(old.block));
        BOOST_CHECK(PosEncode(*saved.final.Get(old.block)) == PosEncode(old));
        saved.final.ForEach([&](const auto& proof) {
            ++count;
            if (proof.block == old.block) BOOST_CHECK_EQUAL(proof.epoch,2U);
        });
        BOOST_CHECK_EQUAL(count,2U);
        auto revision = saved.final.revision;
        BOOST_REQUIRE(saved.final.Prune(2000,[](const auto&){return true;}));
        BOOST_CHECK_EQUAL(saved.final.revision,revision);
        BOOST_REQUIRE(saved.final.Prune(2000,[&](const auto& proof){return proof.block == high.block;}));
        BOOST_CHECK_EQUAL(saved.final.revision,revision+1);
        BOOST_CHECK(!saved.final.LastPut());
        BOOST_CHECK(!saved.final.MayContain(old.block));
        count = 0;
        saved.final.ForEach([&](const auto& proof) {
            ++count;
            BOOST_CHECK(proof.block == high.block);
        });
        BOOST_CHECK_EQUAL(count,1U);
        BOOST_CHECK(!saved.final.Get(old.block));
        saved.final.ResetCache();
        BOOST_CHECK(saved.final.MayContain(old.block));
        count = 0;
        saved.final.ForEach([&](const auto& proof) {
            ++count;
            BOOST_CHECK(proof.block == high.block);
        });
        BOOST_CHECK_EQUAL(count,1U);
    }
    PosFinalityStores reloaded(dir,genesis);
    size_t count = 0;
    reloaded.final.ForEach([&](const auto& proof) {
        ++count;
        BOOST_CHECK(proof.block == high.block);
    });
    BOOST_CHECK_EQUAL(count,1U);
    BOOST_CHECK(!reloaded.final.Get(old.block));
    BOOST_REQUIRE(reloaded.final.Get(high.block));
}

BOOST_FIXTURE_TEST_CASE(fork_cache_batches, TestChain100Setup)
{
    WAIT_LOCK(cs_main,lock);
    auto& manager = *m_node.chainman;
    auto& active = manager.ActiveChain();
    struct Restore {
        bool anchors{g_con_bitcoin_anchor}, validate{g_validate_anchor};
        int activation{g_pos_finality_height};
        ~Restore() {
            g_con_bitcoin_anchor = anchors;
            g_validate_anchor = validate;
            g_pos_finality_height = activation;
            SetMainchainValidatedTipForTesting({},-1,{});
            SetAnchorStandingJudgeForTesting({});
            PosSigningSetSteadyClockForTesting({});
        }
    } restore;
    g_con_bitcoin_anchor = g_validate_anchor = true;
    g_pos_finality_height = 1;
    for (int i = 1; i <= active.Height(); ++i) {
        active[i]->m_anchor_height = i;
        active[i]->m_anchor_hash = active[i]->GetBlockHash();
    }
    std::vector<int> order;
    SetAnchorStandingJudgeForTesting([&](const auto& refs) {
        for (auto& r : refs) order.push_back(r.first);
        return std::vector<AnchorStanding>(refs.size(),AnchorStanding::Standing);
    });
    SetMainchainValidatedTipForTesting(uint256{1},100,uint256{1});
    BOOST_CHECK_EQUAL(PosCurrentFork(manager).Path(*active.Tip()).depth,1);
    BOOST_CHECK_EQUAL(order.size(),100U);
    BOOST_CHECK(std::is_sorted(order.rbegin(),order.rend()));
    PosCurrentFork(manager);
    BOOST_CHECK_EQUAL(order.size(),100U);
    order.clear();
    SetMainchainValidatedTipForTesting(uint256{2},101,uint256{2},true);
    BOOST_CHECK_EQUAL(PosCurrentFork(manager,{},nullptr,true).Path(*active.Tip()).depth,2);
    BOOST_CHECK(!PosCurrentFork(manager,{},nullptr,true).incomplete);
    BOOST_CHECK(order.empty());
    order.clear();
    DropAnchorCachesForTesting(-1);
    auto& incomplete = PosCurrentFork(manager,{},nullptr,true);
    BOOST_CHECK(incomplete.incomplete);
    incomplete.acknowledged = "cached";
    BOOST_CHECK_EQUAL(PosCurrentFork(manager,{},nullptr,true).acknowledged,"cached");
    using Access = PosFinalityNetworkTestAccess;
    auto& engine = Access::Engine(manager);
    manager.FinalityStores().startup_synced = false;
    Access::ResyncComplete(manager,1000);
    BOOST_CHECK(!manager.FinalityStores().startup_synced);
    BOOST_CHECK(PosFinalityTestAccess::Empty(engine));
    PosCurrentFork(manager);
    BOOST_CHECK_EQUAL(order.size(),100U);
    order.clear();
    auto& store = manager.FinalityStores();
    PosFinalProof f;
    f.signers = {1,{1}};
    f.sig.resize(96);
    for (int i = 1; i <= active.Height(); ++i) {
        f.height = i;
        f.block = active[i]->GetBlockHash();
        f.parent = active[i-1]->GetBlockHash();
        BOOST_REQUIRE(store.final.Put(f));
    }
    auto& fork = PosCurrentFork(manager);
    BOOST_CHECK(fork.best == active.Tip());
    BOOST_CHECK_EQUAL(fork.standing.size(),100U);
    BOOST_CHECK_EQUAL(fork.paths.size(),100U);
    BOOST_CHECK_EQUAL(fork.rival_checks,0U);
    const auto generation = store.ack_revision;
    BOOST_CHECK(!fork.Acknowledge(store,""));
    BOOST_CHECK_EQUAL(store.ack_revision,generation);
    BOOST_CHECK(fork.conflicting.empty());
    BOOST_CHECK(order.empty());
    BOOST_CHECK(&fork == &PosCurrentFork(manager));
    // A full node prunes durable share, header and polka rows in its peer tick.
    PosRoundCommitteeRecord committee;
    committee.parent = active.Tip()->GetBlockHash();
    committee.height = active.Height()+1;
    committee.has_leader_weights = true;
    PosRecordRoundCommittee(committee);
    CNode peer{42,NODE_NETWORK,nullptr,CAddress{},0,0,CAddress{},"",ConnectionType::INBOUND,false};
    const auto scope = PosCompetition{1,active[0]->GetBlockHash()};
    CKey member;
    member.MakeNewKey(true);
    const auto share = std::make_pair(uint8_t{'S'},std::make_pair(scope,std::make_pair(active[1]->GetBlockHash(),member.GetPubKey())));
    const auto header = std::make_pair(uint8_t{'j'},std::make_pair(std::make_pair(scope,member.GetPubKey()),PosCoordinate{0,0}));
    const auto polka = std::make_pair(uint8_t{'p'},std::make_pair(scope,uint256{1}));
    BOOST_REQUIRE(store.db.Write(share,PosBytes{}));
    BOOST_REQUIRE(store.db.Write(header,PosBytes{}));
    BOOST_REQUIRE(store.db.Write(polka,PosBytes{}));
    int64_t now = 100000;
    PosSigningSetSteadyClockForTesting([&]{return now;});
    Access::PrimeSignatureIndex(manager);
    BOOST_CHECK(Access::Inspect(manager,peer.GetId()).signed_blocks);
    {
        REVERSE_LOCK(lock);
        PosSyncFinality(manager,*m_node.connman,peer,false);
    }
    BOOST_CHECK_EQUAL(Access::Inspect(manager,peer.GetId()).pruned,100U);
    BOOST_CHECK(!store.db.Exists(share));
    BOOST_CHECK(!store.db.Exists(header));
    BOOST_CHECK(!store.db.Exists(polka));
    BOOST_CHECK(!Access::Inspect(manager,peer.GetId()).signed_blocks);
    fork.acknowledged = "cached";
    PosInvalidateFork(store);
    {
        REVERSE_LOCK(lock);
        PosSyncFinality(manager,*m_node.connman,peer,false);
    }
    BOOST_CHECK_EQUAL(fork.acknowledged,"cached");
    now += 1000;
    {
        REVERSE_LOCK(lock);
        PosSyncFinality(manager,*m_node.connman,peer,false);
    }
    BOOST_CHECK(fork.acknowledged.empty());
    const PosCompetition tip_scope{100,active[99]->GetBlockHash()};
    PosFinalityTestAccess::SetWait(engine,tip_scope,active.Tip()->GetBlockHash(),1000);
    Access::PrimeSignatureIndex(manager);
    SetMainchainValidatedTipForTesting(uint256{4},102,uint256{4},true);
    {
        REVERSE_LOCK(lock);
        PosSyncFinality(manager,*m_node.connman,peer,false);
    }
    BOOST_CHECK_EQUAL(Access::Inspect(manager,peer.GetId()).pruned,100U);
    BOOST_CHECK(Access::Inspect(manager,peer.GetId()).signed_blocks);
    BOOST_CHECK(PosFinalityTestAccess::HasWait(engine,tip_scope,active.Tip()->GetBlockHash(),1000));
    // An incomplete refill cannot roll back the pruning point or resync.
    DropAnchorCachesForTesting(-1);
    BOOST_CHECK(PosCurrentFork(manager,{},nullptr,true).incomplete);
    {
        REVERSE_LOCK(lock);
        PosSyncFinality(manager,*m_node.connman,peer,false);
    }
    BOOST_CHECK_EQUAL(Access::Inspect(manager,peer.GetId()).pruned,100U);
    BOOST_CHECK(Access::Inspect(manager,peer.GetId()).signed_blocks);
    Access::ResyncComplete(manager,2000);
    BOOST_CHECK(PosFinalityTestAccess::HasWait(engine,tip_scope,active.Tip()->GetBlockHash(),1000));
    PosCurrentFork(manager);
    SetAnchorStandingJudgeForTesting([](const auto& refs) {
        std::vector<AnchorStanding> result;
        for (const auto& ref : refs) result.push_back(ref.first == 100 ? AnchorStanding::Stale : AnchorStanding::Standing);
        return result;
    });
    SetMainchainValidatedTipForTesting(uint256{5},102,uint256{5});
    BOOST_REQUIRE(PosCurrentFork(manager).best == active[99]);
    {
        REVERSE_LOCK(lock);
        PosSyncFinality(manager,*m_node.connman,peer,false);
    }
    BOOST_CHECK_EQUAL(Access::Inspect(manager,peer.GetId()).pruned,99U);
    BOOST_CHECK_EQUAL(PosFinalityTestAccess::Finalized(engine),99U);
    order.clear();
    // An unchanged active tip must not hide a changed checkpoint set.
    std::string reason;
    fork.acknowledged = "stale";
    BOOST_REQUIRE(AddConfiguredPosCheckpoint(99,active[99]->GetBlockHash(),reason));
    BOOST_CHECK(PosCurrentFork(manager).acknowledged.empty());
    fork.acknowledged = "stale";
    ClearConfiguredPosCheckpoints();
    BOOST_CHECK(PosCurrentFork(manager).acknowledged.empty());
    BOOST_REQUIRE(store.final.Prune(1600,[](const auto&){return false;}));
    BOOST_CHECK(!PosCurrentFork(manager).best);
    bool unknown = true;
    SetAnchorStandingJudgeForTesting([&](const auto& refs) {
        for (auto& r : refs) order.push_back(r.first);
        std::vector<AnchorStanding> result(refs.size(),AnchorStanding::Standing);
        if (unknown) result.back() = AnchorStanding::Unknown;
        return result;
    });
    SetMainchainValidatedTipForTesting(uint256{3},101,uint256{3});
    BOOST_CHECK(!PosCurrentFork(manager).ChainAnchorsStand(*active.Tip()));
    unknown = false;
    order.clear();
    BOOST_CHECK(PosCurrentFork(manager).ChainAnchorsStand(*active.Tip()));
    BOOST_REQUIRE_EQUAL(order.size(),1U);
    BOOST_CHECK_EQUAL(order.front(),1);
    order.clear();
    SetAnchorStandingJudgeForTesting([&](const auto& refs) {
        DropAnchorCachesForTesting(-1);
        return std::vector<AnchorStanding>(refs.size(),AnchorStanding::Standing);
    });
    DropAnchorCachesForTesting(-1);
    BOOST_CHECK(!PosCurrentFork(manager).ChainAnchorsStand(*active.Tip()));
}

BOOST_FIXTURE_TEST_CASE(anchor_cache_capacity, TestChain100Setup)
{
    WAIT_LOCK(cs_main,lock);
    auto& manager = *m_node.chainman;
    struct Restore {
        bool anchors{g_con_bitcoin_anchor}, validate{g_validate_anchor};
        int activation{g_pos_finality_height};
        ~Restore() {
            g_con_bitcoin_anchor = anchors;
            g_validate_anchor = validate;
            g_pos_finality_height = activation;
            SetMainchainValidatedTipForTesting({},-1,{});
            SetAnchorStandingJudgeForTesting({});
        }
    } restore;
    g_con_bitcoin_anchor = g_validate_anchor = true;
    g_pos_finality_height = 1;
    auto& active = manager.ActiveChain();
    auto* original = active.Tip();
    constexpr int count = 4250;
    std::vector<CBlockIndex> chain(count);
    std::vector<uint256> hashes(count);
    auto* tip = original;
    for (int i = 0; i < count; ++i) {
        auto& b = chain[i];
        b.pprev = tip;
        b.nHeight = tip->nHeight+1;
        b.m_anchor_height = i+1;
        b.m_anchor_hash = hashes[i] = ArithToUint256(arith_uint256(i+1));
        b.phashBlock = &hashes[i];
        tip = &b;
    }
    g_pos_finality_height = original->nHeight+1;
    active.SetTip(tip);
    SetMainchainValidatedTipForTesting(uint256{42},10000,uint256{42});
    SetAnchorStandingJudgeForTesting([](const auto& refs) {
        return std::vector<AnchorStanding>(refs.size(),AnchorStanding::Standing);
    });
    BOOST_CHECK(PosCurrentFork(manager).ChainAnchorsStand(*tip));
    for (uint32_t h = 1; h <= 4096; ++h)
        PosCachedAnchor(manager,{h,ArithToUint256(arith_uint256(5000))});
    {
        REVERSE_LOCK(lock);
        for (int i = 0; i < 29; ++i) PosRefreshAnchors(manager);
    }
    CBlockIndex query;
    const uint256 hash = ArithToUint256(arith_uint256(5000));
    query.phashBlock = &hash;
    query.pprev = tip;
    query.nHeight = tip->nHeight+1;
    query.m_anchor_height = 4097;
    query.m_anchor_hash = hash;
    BOOST_CHECK(PosCurrentFork(manager,{},&query).ChainAnchorsStand(*tip));
    int sides = 0, standing = 0;
    for (uint32_t h = 1; h <= 4097; ++h)
        sides += PosCachedAnchor(manager,{h,hash}) == AnchorStanding::Standing;
    for (const auto& b : chain)
        standing += PosCachedAnchor(manager,{b.m_anchor_height,b.m_anchor_hash}) == AnchorStanding::Standing;
    BOOST_CHECK_EQUAL(sides,4096);
    BOOST_CHECK_EQUAL(standing,count);
    active.SetTip(original);
}

BOOST_FIXTURE_TEST_CASE(activated_signed_branch_replay, RegTestingSetup)
{
    StakeRegistry local;
    struct Settings {
        bool pos{g_con_pos}, anchors{g_con_bitcoin_anchor}, validate{g_validate_anchor}, vrf{g_pos_vrf};
        bool pub{g_pos_public_committee}, bls{g_pos_bls}, heights{g_con_blockheightinheader}, signed_blocks{g_signed_blocks};
        int size{g_pos_committee_size}, activation{g_pos_finality_height};
        uint64_t minimum{g_pos_min_stake};
        decltype(g_pos_escape_stall_mtp_gap) gap{g_pos_escape_stall_mtp_gap};
        StakeRegistry* registry{StakeRegistry::t_scratch};
        ~Settings() {
            StakeRegistry::t_scratch = registry;
            g_con_pos = pos;
            g_con_bitcoin_anchor = anchors;
            g_validate_anchor = validate;
            g_pos_vrf = vrf;
            g_pos_public_committee = pub;
            g_pos_bls = bls;
            g_con_blockheightinheader = heights;
            g_signed_blocks = signed_blocks;
            g_pos_committee_size = size;
            g_pos_finality_height = activation;
            g_pos_min_stake = minimum;
            g_pos_escape_stall_mtp_gap = gap;
            PosRoundCommitteesResetForTesting();
            SetMainchainValidatedTipForTesting({},-1,{});
            SetAnchorStandingJudgeForTesting({});
            PosSigningSetSteadyClockForTesting({});
            SetMockTime(0);
        }
    } settings;
    StakeRegistry::t_scratch = &local;
    g_con_pos = g_con_bitcoin_anchor = g_validate_anchor = g_pos_vrf = g_pos_public_committee = true;
    g_signed_blocks = g_pos_bls = g_con_blockheightinheader = true;
    g_pos_finality_height = 1;
    g_pos_min_stake = 0;
    g_pos_escape_stall_mtp_gap = 0;
    g_pos_committee_size = 4;
    SetMainchainValidatedTipForTesting(uint256{1},30,uint256{1});
    SetAnchorStandingJudgeForTesting([](const auto& refs) {
        return std::vector<AnchorStanding>(refs.size(),AnchorStanding::Standing);
    });
    CKey leader;
    leader.MakeNewKey(true);
    const auto id = leader.GetPubKey();
    const PosBytes material(32,1);
    local.SetStake(id,100);
    local.SetBls(id,BlsDerivePubKey(material).value());
    auto& manager = *m_node.chainman;
    auto& state = manager.ActiveChainstate();
    auto* base = WITH_LOCK(cs_main,return state.m_chain.Tip());
    const auto genesis = base->GetBlockHash();
    auto submit = [&](int offset,bool vrf,CBlockIndex* parent = nullptr,bool escape = false,bool mixed = false) {
        LOCK(cs_main);
        if (!parent) parent = base;
        const auto h = uint32_t(parent->nHeight+1);
        CBlock body;
        body.nVersion = 0x20000000;
        body.block_height = h;
        body.hashPrevBlock = parent->GetBlockHash();
        body.nTime = parent->nTime+3600+offset;
        body.nBits = base->nBits;
        // An escape block needs an anchor three Bitcoin blocks past its parent's.
        body.m_anchor_height = std::max(12U,parent->m_anchor_height)+(escape ? 3 : 0);
        body.m_anchor_hash = uint256{uint8_t(body.m_anchor_height-11)};
        body.proof.challenge = BuildPosBlsChallenge(id);
        CMutableTransaction tx;
        tx.vin.emplace_back(COutPoint(),CScript() << int64_t(h) << OP_0);
        const auto script = vrf ? BuildPosVrfCommitment(VrfProve(leader,PosSeedForChild(parent)).value()) : CScript() << OP_RETURN;
        tx.vout.emplace_back(Params().GetConsensus().pegged_asset,0,script);
        if (escape) tx.vout.emplace_back(Params().GetConsensus().pegged_asset,0,CScript() << OP_RETURN << PosBytes{'S','E','Q','E','S','C'});
        body.vtx = {MakeTransactionRef(tx)};
        body.hashMerkleRoot = BlockMerkleRoot(body);
        auto hash = body.GetHash();
        PosRoundCert cert;
        cert.bitfield = {1};
        cert.seats = 1;
        cert.agg_sig = BlsSignIn(BlsDomain::PRECOMMIT,material,PosPrecommitDigest(genesis,h,body.hashPrevBlock,0,hash)).value();
        if (escape && !mixed) {
            cert.form = PosRoundCertForm::ESCAPE;
            cert.agg_sig = BlsSignIn(BlsDomain::VALVE,material,PosValveDigest(genesis,hash)).value();
            BOOST_REQUIRE(leader.Sign(hash,cert.leader_sig));
        } else BOOST_REQUIRE(leader.Sign(PosQuorumCertHdrDigest(genesis,h,body.hashPrevBlock,0,hash,cert.bitfield,cert.agg_sig),cert.leader_sig));
        if (offset == 3) cert.agg_sig.front() ^= 1;
        body.proof.solution = EncodePosRoundCertSolution(cert);
        auto* index = manager.m_blockman.AddToBlockIndex(body);
        auto pos = manager.m_blockman.SaveBlockToDisk(body,h,state.m_chain,Params(),nullptr);
        BOOST_REQUIRE(!pos.IsNull());
        PosFinalityTestAccess::Received(state,body,index,pos);
        return index;
    };
    auto* first = submit(0,true);
    {
        LOCK(cs_main);
        BOOST_CHECK(PosFinalityTestAccess::Select(state) == first);
        BOOST_CHECK(!manager.FinalityStores().db.Exists(std::make_pair(uint8_t{'O'},first->GetBlockHash())));
    }
    BlockValidationState validity;
    BOOST_REQUIRE(state.ActivateBestChain(validity,nullptr));
    CBlockIndex* target;
    {
        LOCK(cs_main);
        BOOST_REQUIRE(state.m_chain.Tip() == first);
        BOOST_CHECK(first->nStatus & BLOCK_HAVE_UNDO);
        BOOST_CHECK(manager.FinalityStores().activation_seen);
        auto* invalid = submit(1,false);
        BOOST_CHECK(PosFinalityTestAccess::Select(state) == first);
        BOOST_CHECK(invalid->nStatus & BLOCK_FAILED_VALID);
        auto* mutated = submit(3,true);
        BOOST_CHECK(PosFinalityTestAccess::Select(state) == first);
        BOOST_CHECK(!(mutated->nStatus & (BLOCK_FAILED_MASK | BLOCK_HAVE_DATA)));
        auto* second = submit(2,true);
        auto* bad_child = submit(4,false,second);
        // Two verified live certificates now conflict, so wait at the checkpoint.
        BOOST_CHECK(PosFinalityTestAccess::Select(state) == base);
        BOOST_CHECK(bad_child->nStatus & BLOCK_FAILED_VALID);
        BOOST_CHECK(!(second->nStatus & BLOCK_HAVE_UNDO));
        int steps = 3;
        BOOST_CHECK(PosFinalityTestAccess::Check(state,second,steps));
        BOOST_CHECK_EQUAL(steps,0);
        BOOST_CHECK(state.CoinsTip().GetBestBlock() == first->GetBlockHash());
        BOOST_CHECK(StakeRegistry::t_scratch == &local);
        target = second;
        while (target->nHeight < 36) target = submit(0,true,target);
        PosFinalProof proof;
        proof.height = target->nHeight;
        proof.block = target->GetBlockHash();
        proof.parent = target->pprev->GetBlockHash();
        proof.signers = {1,{1}};
        proof.sig = BlsSignIn(BlsDomain::FINAL,material,PosFinalSigDigest(genesis,proof.height,0,proof.block)).value();
        BOOST_REQUIRE(manager.FinalityStores().final.Put(proof));
    }
    BOOST_REQUIRE(state.ActivateBestChain(validity,nullptr));
    LOCK(cs_main);
    BOOST_CHECK(state.m_chain.Tip() == target);

    // A branch that leaves out the final block is replayed apart, so that the
    // committees of its blocks are known and its proofs can be verified.
    // The clock goes on from the real one, which earlier slices have used.
    int64_t now = PosSigningSteadyMs()+100000;
    PosSigningSetSteadyClockForTesting([&] { return now += 10; });
    SetMockTime(target->nTime);
    const auto replay = [&](int times) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        for (int i = 0; i < times; ++i) {
            now += 10000;
            PosFinalityTestAccess::Replay(state);
        }
    };
    const auto& rivals = PosFinalityTestAccess::Rivals(state);
    auto* root = submit(5,true);
    auto* child = submit(6,true,root);
    BOOST_CHECK(state.PosRivalBranch(*root) && !state.PosRivalBranch(*target) && !state.PosRivalBranch(*base));
    BOOST_CHECK(state.PosRivalWanted(*child));
    {
        // Below the height of the conflict rule nothing is fetched or replayed.
        ConflictHeight later(2);
        BOOST_CHECK(!state.PosRivalBranch(*root) && !state.PosRivalWanted(*child));
    }
    {
        // Nor below a checkpoint in Bitcoin, for as long as it stands.
        Sidechain::Bitcoin::CMutableTransaction tx;
        tx.vout.emplace_back(0,CScript() << OP_RETURN << BuildCheckpointPayload(target->GetBlockHash(),target->nHeight));
        Sidechain::Bitcoin::CBlock bitcoin;
        bitcoin.vtx.push_back(Sidechain::Bitcoin::MakeTransactionRef(Sidechain::Bitcoin::CTransaction(tx)));
        ClearPosCheckpointsForTesting();
        ScanRawBlockForCheckpoints(bitcoin,900000,uint256{9});
        CacheAnchorVerdictForTesting(900000,uint256{9},AnchorCheckResult::OK);
        UpdatePosFinalityForTesting(manager,900000+DEFAULT_POS_CHECKPOINT_DEPTH);
        BOOST_CHECK(state.PosRivalBranch(*child) && !state.PosRivalWanted(*child));
        BOOST_CHECK_EQUAL(rivals.size(),2U);
        replay(1);
        BOOST_CHECK(rivals.empty());
        // Bitcoin has gone back, and the checkpoint is no longer deep enough.
        UpdatePosFinalityForTesting(manager,900000);
        BOOST_CHECK(state.PosRivalWanted(*child));
        ClearPosCheckpointsForTesting();
    }
    BOOST_CHECK(!PosRoundCommitteeOf(root->GetBlockHash()));
    const auto before = now;
    PosFinalityTestAccess::Replay(state);
    // Three times as long as the slice took go to other work. It took one tick
    // of this clock at least, and at most all of them.
    BOOST_CHECK(!state.PosRivalReplayDue(now+29) && state.PosRivalReplayDue(now+3*(now-before)));
    replay(20);
    // The committee after each block is known as soon as it is replayed, before
    // any child of it is there.
    BOOST_CHECK(rivals.empty());
    BOOST_CHECK(PosRoundCommitteeOf(root->GetBlockHash()) && PosRoundCommitteeOf(child->GetBlockHash()));
    BOOST_CHECK(state.m_chain.Tip() == target && state.CoinsTip().GetBestBlock() == target->GetBlockHash());

    // A bad body and a block the rules refuse do not touch their sibling,
    // although the committee of their parent is known.
    auto* forged = submit(3,true,child);
    auto* refused = submit(8,false,child);
    auto* honest = submit(7,true,child);
    BOOST_CHECK_EQUAL(rivals.size(),3U);
    replay(20);
    BOOST_CHECK(!(forged->nStatus & (BLOCK_HAVE_DATA | BLOCK_FAILED_MASK)));
    BOOST_CHECK(refused->nStatus & BLOCK_FAILED_VALID);
    BOOST_CHECK(rivals.empty() && PosRoundCommitteeOf(honest->GetBlockHash()));

    // The walk goes on after the active chain has grown. Each block here is one
    // step only if the chain is not disconnected again.
    // A child of the tip can lose to a sibling, so it is listed until it connects.
    auto* grown = submit(0,true,target);
    BOOST_CHECK(rivals.count(grown));
    BOOST_REQUIRE(state.ActivateBestChain(validity,nullptr));
    BOOST_REQUIRE(state.m_chain.Tip() == grown);
    BOOST_CHECK(!rivals.count(grown));
    auto* next = submit(9,true,honest);
    now += 10000;
    BOOST_CHECK_EQUAL(PosFinalityTestAccess::Steps(state,next),1);
    BOOST_CHECK(rivals.empty() && PosRoundCommitteeOf(next->GetBlockHash()));
    BOOST_CHECK(state.CoinsTip().GetBestBlock() == grown->GetBlockHash());

    // An escape block waits until the blocks of a quorum have been replayed,
    // whatever the order of arrival.
    auto* escape = submit(10,true,next,true);
    auto* quorum = submit(11,true,next);
    BOOST_CHECK(rivals.at(escape).escape && !rivals.at(quorum).escape);
    now += 1000;
    PosFinalityTestAccess::Replay(state);
    BOOST_CHECK(!rivals.count(quorum) && rivals.count(escape));
    // A slice ends after 100 ms of real time, so a busy machine needs several.
    replay(20);
    BOOST_CHECK(!rivals.count(escape));
    // It has a walk of its own: the other one has not started over.
    auto* after = submit(14,true,quorum);
    now += 10000;
    BOOST_CHECK_EQUAL(PosFinalityTestAccess::Steps(state,after),1);
    // It does not start over when the active chain loses a block either.
    BOOST_REQUIRE(state.InvalidateBlock(validity,grown));
    BOOST_REQUIRE(state.m_chain.Tip() == target);
    auto* later = submit(15,true,after);
    now += 10000;
    BOOST_CHECK_EQUAL(PosFinalityTestAccess::Steps(state,later),1);
    BOOST_CHECK(state.CoinsTip().GetBestBlock() == target->GetBlockHash());

    // A walk does not lead to the block it stands on: with nothing left to do it
    // would never record what a listed block lacks.
    BOOST_CHECK(!PosFinalityTestAccess::Leads(state,0,later));

    // A quorum builds on an escape block. Its branch moves to the first walk and
    // stays there: the other one is not taken again for each block.
    auto* restart = submit(18,true,later,true);
    BOOST_CHECK(PosFinalityTestAccess::Leads(state,0,restart));
    replay(8);
    auto* second = submit(19,true,restart);
    replay(8);
    auto* third = submit(20,true,second);
    replay(8);
    BOOST_CHECK(rivals.empty() && PosRoundCommitteeOf(third->GetBlockHash()));
    BOOST_CHECK(PosFinalityTestAccess::Leads(state,1,restart) && !PosFinalityTestAccess::Leads(state,0,third));

    // Without room in the coins cache both walks are freed, and a block that
    // cannot be replayed waits before the next try.
    BOOST_CHECK(PosFinalityTestAccess::Walking(state));
    const auto room = state.m_coinstip_cache_size_bytes;
    state.m_coinstip_cache_size_bytes = 0;
    PosFinalityTestAccess::Limit(state);
    BOOST_CHECK(!PosFinalityTestAccess::Walking(state));
    auto* large = submit(16,true,later);
    replay(1);
    BOOST_CHECK(rivals.at(large).delay > 0 && rivals.at(large).retry > now);
    state.m_coinstip_cache_size_bytes = room;
    replay(20);
    BOOST_CHECK(rivals.empty() && PosRoundCommitteeOf(large->GetBlockHash()));

    // Whichever write of a replay fails, the block stays listed until its replay
    // is recorded, and is replayed again later.
    auto& db = manager.FinalityStores().db;
    auto* unstored = submit(17,true,large);
    const auto record = std::make_pair(uint8_t{'r'},unstored->GetBlockHash());
    int writes = 0;
    for (; !db.Exists(record) && writes < 100; ++writes) {
        BOOST_REQUIRE(rivals.count(unstored));
        db.m_writes_left_for_testing = writes;
        now += 3600000;
        BOOST_CHECK_NO_THROW(PosFinalityTestAccess::Replay(state));
        db.m_writes_left_for_testing.reset();
        BOOST_CHECK(rivals.count(unstored) || db.Exists(record));
    }
    BOOST_CHECK(writes > 3 && writes < 100);
    BOOST_CHECK(rivals.empty() && PosRoundCommitteeOf(unstored->GetBlockHash()));
    // The record is the last write. Only that one fails here.
    const auto again = [&](int left) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        BOOST_REQUIRE(db.Erase(record));
        PosFinalityTestAccess::Reload(state);
        db.m_writes_left_for_testing = left;
        now += 3600000;
        do replay(1); while (rivals.count(unstored) && *db.m_writes_left_for_testing >= 0);
        const int used = left-*db.m_writes_left_for_testing;
        db.m_writes_left_for_testing.reset();
        return used;
    };
    const int all = again(1000);
    BOOST_CHECK(rivals.empty() && db.Exists(record));
    again(all-1);
    BOOST_CHECK(rivals.count(unstored) && !db.Exists(record));
    now += 3600000;
    replay(20);
    BOOST_CHECK(rivals.empty() && db.Exists(record));

    // A block that was connected once, but whose committee was never recorded,
    // is replayed too: its children need the committee.
    auto* former = submit(12,true,quorum);
    former->RaiseValidity(BLOCK_VALID_SCRIPTS);
    replay(20);
    BOOST_CHECK(rivals.empty() && PosRoundCommitteeOf(former->GetBlockHash()));
    former->nStatus = (former->nStatus & ~BLOCK_VALID_MASK) | BLOCK_VALID_TRANSACTIONS;

    // The scratch state is freed when no block has come for a while.
    BOOST_CHECK(PosFinalityTestAccess::Walking(state));
    replay(30);
    BOOST_CHECK(PosFinalityTestAccess::Walking(state));
    replay(62);
    BOOST_CHECK(!PosFinalityTestAccess::Walking(state) && !state.PosRivalReplayDue(now+60000));
    // What has been replayed is remembered: a restart does not replay it again.
    PosFinalityTestAccess::Reload(state);
    replay(1);
    BOOST_CHECK(rivals.empty() && !PosFinalityTestAccess::Walking(state));
    // A branch that parts above the last final block is no rival. A node left
    // on a stale tip downloads it as usual and must not wait for a replay.
    state.ResetBlockFailureFlags(grown);
    BOOST_REQUIRE(state.ActivateBestChain(validity,nullptr));
    BOOST_REQUIRE(state.m_chain.Tip() == grown);
    std::vector<CBlockIndex*> parked;
    for (int i = 0; i < 16; ++i) parked.push_back(submit(100+i,true,target,true,true));
    auto* ordinary = parked.front();
    BOOST_CHECK(!state.PosRivalBranch(*ordinary) && !state.PosRivalWanted(*ordinary));
    BOOST_CHECK(state.PosKeepsFinal(*ordinary) && !state.PosKeepsFinal(*root));
    replay(3);
    BOOST_CHECK(!PosRoundCommitteeOf(ordinary->GetBlockHash()) && !PosFinalityTestAccess::Walking(state));
    // They take no place of the escape blocks of a rival branch.
    BOOST_CHECK_EQUAL(rivals.size(),16U);
    for (int i = 0; i < 16; ++i) {
        auto* rival = submit(200+i,true,former,true);
        BOOST_CHECK_EQUAL(state.PosRivalWanted(*rival),i < 15);
    }

    // A block whose archives and certificate differ on whether it is an escape
    // block is refused on arrival, whatever its branch, and not marked failed.
    CBlock mixed;
    BOOST_REQUIRE(node::ReadBlockFromDisk(mixed,ordinary,Params().GetConsensus()));
    // As if the body had not come yet. The blocks here are made by hand, so the
    // consistency check of the index does not apply.
    const bool check_index = std::exchange(fCheckBlockIndex,false);
    ordinary->nStatus &= ~BLOCK_HAVE_DATA;
    BlockValidationState refusal;
    BOOST_CHECK(!state.AcceptBlock(std::make_shared<const CBlock>(mixed),refusal,nullptr,true,nullptr,nullptr));
    BOOST_CHECK_EQUAL(refusal.GetRejectReason(),"bad-pos-archive-form");
    BOOST_CHECK(!(ordinary->nStatus & BLOCK_FAILED_MASK));
    ordinary->nStatus |= BLOCK_HAVE_DATA;
    fCheckBlockIndex = check_index;
}

BOOST_FIXTURE_TEST_CASE(chainstate_scratch_budget_and_failure, TestChain100Setup)
{
    LOCK(cs_main);
    auto& manager = *m_node.chainman;
    auto& state = manager.ActiveChainstate();
    auto& active = state.m_chain;
    auto* tip = active.Tip();
    struct Restore {
        bool pos{g_con_pos};
        int activation{g_pos_finality_height};
        ~Restore() { g_con_pos = pos; g_pos_finality_height = activation; }
    } restore;
    g_pos_finality_height = tip->nHeight;
    CBlock body;
    BOOST_REQUIRE(node::ReadBlockFromDisk(body,tip,Params().GetConsensus()));
    auto sibling = [&]() {
        do { ++body.nNonce; } while (!CheckProofOfWork(body.GetHash(),body.nBits,Params().GetConsensus()));
        auto p = manager.m_blockman.AddToBlockIndex(body);
        const auto pos = manager.m_blockman.SaveBlockToDisk(body,p->nHeight,active,Params(),nullptr);
        p->nFile = pos.nFile;
        p->nDataPos = pos.nPos;
        p->nTx = body.vtx.size();
        p->nChainTx = tip->nChainTx;
        p->nStatus |= BLOCK_HAVE_DATA;
        p->RaiseValidity(BLOCK_VALID_TRANSACTIONS);
        state.setBlockIndexCandidates.insert(p);
        return p;
    };
    auto* good = sibling();
    auto* bad = sibling();
    int steps = 1;
    BOOST_CHECK(!PosFinalityTestAccess::Check(state,good,steps));
    BOOST_CHECK_EQUAL(steps,1);
    steps = 1;
    BOOST_REQUIRE(PosFinalityTestAccess::Check(state,good,steps));
    BOOST_CHECK_EQUAL(steps,1);
    BOOST_CHECK(!(good->nStatus & BLOCK_HAVE_UNDO));
    BOOST_CHECK(!good->IsValid(BLOCK_VALID_SCRIPTS));
    BOOST_CHECK(state.CoinsTip().GetBestBlock() == tip->GetBlockHash());
    steps = 4;
    BOOST_CHECK(PosFinalityTestAccess::Check(state,good,steps));
    BOOST_CHECK_EQUAL(steps,0);
    // A plain regtest body has no stake challenge.
    g_con_pos = true;
    steps = 4;
    BOOST_CHECK(!PosFinalityTestAccess::Check(state,bad,steps));
    BOOST_CHECK(bad->nStatus & BLOCK_FAILED_VALID);
    BOOST_CHECK(!state.setBlockIndexCandidates.count(bad));
    steps = 4;
    BOOST_CHECK(!PosFinalityTestAccess::Check(state,bad,steps));
    BOOST_CHECK_EQUAL(steps,0);
    state.ResetBlockFailureFlags(bad);
    BOOST_CHECK(state.setBlockIndexCandidates.count(bad));
    steps = 1;
    BOOST_CHECK(!PosFinalityTestAccess::Check(state,good,steps));
    BOOST_CHECK_EQUAL(steps,1);
}

BOOST_FIXTURE_TEST_CASE(chainstate_floor_restore_and_live_valves, TestChain100Setup)
{
    LOCK(cs_main);
    auto& manager = *m_node.chainman;
    auto& state = manager.ActiveChainstate();
    auto& active = state.m_chain;
    auto* tip = active.Tip();
    auto& pool = state.setBlockIndexCandidates;
    struct Restore {
        bool pos{g_con_pos}, anchors{g_con_bitcoin_anchor}, validate{g_validate_anchor};
        int activation{g_pos_finality_height};
        ~Restore() {
            g_con_pos = pos;
            g_con_bitcoin_anchor = anchors;
            g_validate_anchor = validate;
            g_pos_finality_height = activation;
            PosRoundCommitteesResetForTesting();
            SetMainchainValidatedTipForTesting({},-1,{});
            SetAnchorStandingJudgeForTesting({});
        }
    } restore;
    g_con_bitcoin_anchor = g_con_pos = true;
    g_pos_finality_height = 97;
    g_validate_anchor = false;
    CBlockHeader extension;
    extension.hashPrevBlock = tip->GetBlockHash();
    extension.nBits = tip->nBits;
    auto* child = manager.m_blockman.AddToBlockIndex(extension);
    child->nChainTx = tip->nChainTx+1;
    child->nStatus |= BLOCK_HAVE_DATA;
    child->RaiseValidity(BLOCK_VALID_TRANSACTIONS);
    pool.insert(child);
    BOOST_REQUIRE(*pool.rbegin() == child);
    BOOST_CHECK(PosFinalityTestAccess::Select(state) == tip);
    int steps = 4;
    BOOST_CHECK(PosFinalityTestAccess::Check(state,child,steps));
    BOOST_CHECK_EQUAL(steps,0);
    g_validate_anchor = true;
    SetMainchainValidatedTipForTesting({},-1,{});
    BOOST_CHECK(PosFinalityTestAccess::Select(state) == tip);
    pool.erase(child);
    for (int i = 97; i <= 100; ++i) {
        active[i]->m_anchor_hash = active[i]->GetBlockHash();
        active[i]->m_anchor_height = i;
    }
    SetMainchainValidatedTipForTesting(uint256{1},101,uint256{1});
    SetAnchorStandingJudgeForTesting([](const auto& refs) {
        return std::vector<AnchorStanding>(refs.size(),AnchorStanding::Standing);
    });
    auto& store = manager.FinalityStores();
    auto* floor = active[98];
    auto* escape = active[99];
    PosFinalProof f;
    f.height = 98;
    f.signers = {1,{1}};
    f.sig.resize(96);
    f.block = floor->GetBlockHash();
    f.parent = floor->pprev->GetBlockHash();
    BOOST_REQUIRE(store.final.Put(f));
    BOOST_REQUIRE(store.db.Write(uint8_t{'a'},uint8_t{255}));
    BOOST_CHECK(PosFinalityTestAccess::Select(state) == tip);
    BOOST_REQUIRE(store.db.Erase(uint8_t{'a'}));
    CKey key;
    key.MakeNewKey(true);
    PosRoundCert cert;
    cert.form = PosRoundCertForm::ESCAPE;
    cert.seats = 1;
    cert.agg_sig.resize(96);
    cert.bitfield = {1};
    BOOST_REQUIRE(key.Sign(uint256::ONE,cert.leader_sig));
    for (auto b : {escape,tip}) {
        b->nStatus |= BLOCK_POS_ESCAPE;
        b->finality_epoch = b->nHeight-98;
        BOOST_REQUIRE(b->SetProofSolution(EncodePosRoundCertSolution(cert)));
        PosRoundCommitteeRecord committee;
        committee.parent = b->pprev->GetBlockHash();
        committee.height = b->nHeight;
        committee.quorum = 1;
        committee.seats = {1};
        committee.identities = {key.GetPubKey()};
        committee.bls = {BlsDerivePubKey(PosBytes(32,1)).value()};
        PosRecordRoundCommittee(committee);
    }
    state.ReaddBlockIndexCandidates();
    BOOST_REQUIRE(pool.count(escape));
    extension.hashPrevBlock = active[97]->GetBlockHash();
    auto* rival = manager.m_blockman.AddToBlockIndex(extension);
    rival->nChainTx = floor->nChainTx;
    rival->nStatus |= BLOCK_HAVE_DATA;
    rival->RaiseValidity(BLOCK_VALID_TRANSACTIONS);
    pool.insert(rival);
    // A partial reactivation can stop at a previously pruned ancestor.
    pool.erase(tip);
    state.PruneBlockIndexCandidates();
    BOOST_CHECK(pool.count(tip) && pool.count(floor));
    BOOST_CHECK(!pool.count(escape) && !pool.count(active[97]) && !pool.count(rival));
    BOOST_CHECK(PosFinalityTestAccess::Select(state) == tip);
    PosVote vote{PosVoteKind::PRECOMMIT,99,f.block,0,escape->GetBlockHash(),0,PosBytes(96)};
    auto a = PosEncode(vote);
    vote.block = tip->GetBlockHash();
    auto b = PosEncode(vote);
    if (Hash(b)<Hash(a)) std::swap(a,b);
    BOOST_REQUIRE(store.evidence.Put({1,99,key.GetPubKey(),a,b}));
    // The synthetic child has no decided anchor. It holds the current
    // choice until removed, then the exclusion invalidates the suffix.
    BOOST_REQUIRE(pool.count(child));
    BOOST_CHECK(PosFinalityTestAccess::Select(state) == tip);
    pool.erase(child);
    pool.erase(floor);
    BOOST_CHECK(PosFinalityTestAccess::Select(state) == floor);
    BOOST_CHECK(pool.count(floor));
    rival->nStatus |= BLOCK_FAILED_VALID;
    state.ResetBlockFailureFlags(rival);
    BOOST_CHECK(pool.count(rival));
    pool.erase(rival);
    state.ReconsiderAnchoredBlock(rival,[](auto){return true;});
    BOOST_CHECK(pool.count(rival));
    // Restore a shorter higher-epoch proof that was outside the old floor.
    rival->nStatus |= BLOCK_POS_ESCAPE;
    rival->finality_epoch = 1;
    rival->m_anchor_hash = rival->GetBlockHash();
    rival->m_anchor_height = 98;
    rival->RaiseValidity(BLOCK_VALID_SCRIPTS);
    extension.hashPrevBlock = rival->GetBlockHash();
    auto* restored = manager.m_blockman.AddToBlockIndex(extension);
    restored->nChainTx = escape->nChainTx;
    restored->nStatus |= BLOCK_HAVE_DATA;
    restored->finality_epoch = 1;
    restored->m_anchor_hash = restored->GetBlockHash();
    restored->m_anchor_height = 99;
    restored->RaiseValidity(BLOCK_VALID_SCRIPTS);
    f.block = restored->GetBlockHash();
    f.parent = rival->GetBlockHash();
    f.height = 99;
    f.epoch = 1;
    BOOST_REQUIRE(store.final.Put(f));
    pool.erase(restored);
    BOOST_CHECK(PosFinalityTestAccess::Select(state) == restored);
    BOOST_CHECK(pool.count(restored));
    state.PruneBlockIndexCandidates();
    BOOST_CHECK(!pool.count(floor));
    restored->nStatus &= ~BLOCK_HAVE_DATA;
    BOOST_CHECK(PosFinalityTestAccess::Select(state) == tip);
}

BOOST_AUTO_TEST_CASE(public_parameter_locks)
{
    for (const auto* flag : {"-posfinalitywait","-posrevotewait","-possettlewait","-posexclusionheights"}) {
        ArgsManager args;
        args.ForceSetArg(flag,"1");
        for (auto network : {CBaseChainParams::MAIN,CBaseChainParams::SEQUENTIA,CBaseChainParams::TESTNET})
            BOOST_CHECK_THROW(CreateChainParams(args,network),std::runtime_error);
        BOOST_CHECK_NO_THROW(CreateChainParams(args,CBaseChainParams::REGTEST));
    }
    ArgsManager args;
    args.ForceSetArg("-con_pos_conflict_height","7");
    for (auto network : {CBaseChainParams::MAIN,CBaseChainParams::SEQUENTIA,CBaseChainParams::TESTNET})
        BOOST_CHECK_THROW(CreateChainParams(args,network),std::runtime_error);
    BOOST_CHECK_EQUAL(CreateChainParams(args,CBaseChainParams::REGTEST)->GetConsensus().pos_conflict_height,7);
    args.ForceSetArg("-con_pos_conflict_height","0");
    BOOST_CHECK_THROW(CreateChainParams(args,CBaseChainParams::REGTEST),std::runtime_error);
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
    PosRoundCommitteeRecord incomplete;
    incomplete.parent = tip->pprev->GetBlockHash();
    incomplete.height = tip->nHeight;
    PosRecordRoundCommittee(incomplete);
    for (auto method : {"getposfinality","getblock","getblockheader"}) {
        BOOST_CHECK_EQUAL(call(method,hash)["posstatus"].get_str(),"unverified");
        const auto help = call("help",method).get_str();
        for (auto field : {"posfinal","anchordepth","proofheight","anchorstatus","finalityepoch",
             "blocks_since_epoch_change","recent_epoch_change","finalityconflict","current_conflict_id",
             "finalityconflict_acked","finalityconflict_acked_id","unresolvedconflict","posstatus","conflictproofs",
             "escapestall","peers_synced","chain_operational","healthy_chain"})
            BOOST_CHECK_MESSAGE(help.find(field) != std::string::npos,method << " help missing " << field);
    }
    PosRoundCommitteesResetForTesting();
    BOOST_CHECK_THROW(call("ackposfinalityconflict",""),UniValue);
    BOOST_CHECK_THROW(call("ackposfinalityconflict","wrong"),UniValue);
    BOOST_CHECK(call("getblockheader",tip->pprev->GetBlockHash().GetHex())["posfinal"].isNull());
    {
        LOCK(cs_main);
        auto& store = m_node.chainman->FinalityStores();
        BOOST_REQUIRE(store.db.Write(uint8_t{'a'},uint8_t{255}));
        PosInvalidateFork(store);
    }
    const auto degraded = call("getposfinality","");
    BOOST_CHECK(!degraded["posfinal"].get_bool() && !degraded["chain_operational"].get_bool());
    BOOST_CHECK_EQUAL(degraded["anchorstatus"].get_str(),"undecided");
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
    engine.Clock(s,30000,{});
    BOOST_REQUIRE(clock.running);
    const auto round = clock.schedule.At(30000).round;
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
    auto excluded = s;
    excluded.excluded.insert(keys[0].GetPubKey());
    BOOST_CHECK(!engine.VerifyVote(excluded,prevotes[0],false,{true}));
    BOOST_CHECK(!engine.VerifyVote(excluded,pcs[0],true,{true}));
    BOOST_CHECK(engine.VerifyVote(s,prevotes[0],false,{true}));
    BOOST_CHECK_THROW(engine.VerifyVote(s,pcs[0],false,{true}),PosBadSignature);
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
    later.root.SetNull();
    BOOST_CHECK(!engine.Prior(s,later));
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
