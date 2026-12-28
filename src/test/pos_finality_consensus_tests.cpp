// Distributed under the MIT software license, see COPYING.
#include <banman.h>
#include <block_proof.h>
#include <blockencodings.h>
#include <chain.h>
#include <chainparams.h>
#include <consensus/merkle.h>
#include <consensus/validation.h>
#include <exchangerates.h>
#include <hash.h>
#include <key.h>
#include <mainchainrpc.h>
#include <net_processing.h>
#include <netmessagemaker.h>
#include <netbase.h>
#include <node/blockstorage.h>
#include <policy/btcpaywait.h>
#include <policy/policy.h>
#include <pos_finality_consensus.h>
#include <pos_finality_net.h>
#include <pos_finality_store.h>
#include <pos_producer.h>
#include <pos_round_nominate.h>
#include <pos_signing_record.h>
#include <primitives/bitcoin/block.h>
#include <primitives/bitcoin/transaction.h>
#include <script/btcpayment.h>
#include <script/standard.h>
#include <test/util/logging.h>
#include <test/util/setup_common.h>
#include <timedata.h>
#include <txmempool.h>
#include <util/string.h>
#include <undo.h>
#include <validation.h>
#include <validationinterface.h>
#include <vrf.h>

#include <boost/test/unit_test.hpp>

#include <chrono>
#include <deque>
#include <future>
#include <map>
#include <set>

namespace {
struct FinalitySetup : BasicTestingSetup {
    int activation{g_pos_finality_height}, size{g_pos_committee_size}, hardening{g_pos_hardening_height};
    bool pos{g_con_pos}, bls{g_pos_bls}, pub{g_pos_public_committee}, heights{g_con_blockheightinheader}, signed_blocks{g_signed_blocks};
    uint64_t minimum{g_pos_min_stake};
    CKey signer;
    PosBytes material = PosBytes(32, 1);
    StakeRegistry registry;
    uint256 genesis{Params().GetConsensus().hashGenesisBlock};
    uint256 hashes[5]{uint256{1},uint256{2},uint256{3},uint256{4},uint256{5}};
    CBlockIndex index[5];
    CBlock block;
    Consensus::Params params{Params().GetConsensus()};
    FinalitySetup()
    {
        g_pos_finality_height = g_pos_hardening_height = 1;
        g_pos_committee_size = 4;
        g_pos_min_stake = 0;
        g_signed_blocks = g_con_pos = g_pos_bls = g_pos_public_committee = g_con_blockheightinheader = true;
        params.max_block_signature_size = 320; // Small custom committee before activation
        signer.MakeNewKey(true);
        registry.SetStake(signer.GetPubKey(), 100);
        registry.SetBls(signer.GetPubKey(), BlsDerivePubKey(material).value());
        for (int i = 0; i < 5; ++i) {
            index[i].phashBlock = &hashes[i];
            index[i].nHeight = i;
            if (i) index[i].pprev = &index[i-1];
            index[i].m_anchor_hash = hashes[i];
        }
        block.proof.challenge = BuildPosBlsChallenge(signer.GetPubKey());
        Parent(0);
    }
    ~FinalitySetup()
    {
        g_pos_finality_height = activation;
        g_pos_hardening_height = hardening;
        g_pos_committee_size = size;
        g_pos_min_stake = minimum;
        g_signed_blocks = signed_blocks;
        g_con_pos = pos;
        g_pos_bls = bls;
        g_pos_public_committee = pub;
        g_con_blockheightinheader = heights;
        PosRoundCommitteesResetForTesting();
    }
    void Parent(int i)
    {
        block.hashPrevBlock = hashes[i];
        block.block_height = i+1;
        block.proof.pos_witness.clear();
    }
    PosBytes Sign(const uint256& digest)
    {
        PosBytes out;
        if (!signer.Sign(digest,out)) throw std::runtime_error("signing failed");
        return out;
    }
    PosBytes Share(BlsDomain d, const uint256& hash) { return BlsSignIn(d,material,hash).value(); }
    PosRoundCert Ordinary(uint256 parent, uint256 hash, uint32_t round = 0)
    {
        PosRoundCert q;
        q.round = round;
        q.bitfield = {1};
        q.seats = 1;
        q.agg_sig = Share(BlsDomain::PRECOMMIT, PosPrecommitDigest(genesis,block.block_height,parent,round,hash));
        q.leader_sig = Sign(PosQuorumCertHdrDigest(genesis,block.block_height,parent,round,hash,q.bitfield,q.agg_sig));
        return q;
    }
    PosRoundCert Revote(PosColdConflict cold)
    {
        auto h = block.block_height;
        auto hash = block.GetHash();
        auto scope = PosScopeParent(&index[h-1])->GetBlockHash();
        PosRoundCert cert;
        cert.form = PosRoundCertForm::REVOTE_QUORUM;
        cert.gen = cold.gen + 1;
        cert.round = 2;
        cert.bitfield = {1};
        cert.seats = 1;
        cert.root = cold.Root(genesis,h,scope);
        cert.seqcp = PosEncode(cold);
        cert.agg_sig = Share(BlsDomain::REVOTE_PRECOMMIT,PosRevotePrecommitDigest(genesis,h,scope,cert.gen,2,hash,cert.root));
        cert.leader_sig = Sign(PosRevoteCertHdrDigest(genesis,h,scope,cert.gen,2,hash,cert.root,cert.bitfield,cert.agg_sig));
        return cert;
    }
    int Verify(PosRoundCommitteeRecord* c = nullptr)
    {
        std::string reason;
        return PosVerifyRoundCertificate(block,&index[block.block_height-1],registry,reason,nullptr,c);
    }
    PosEvidenceRecord Evidence(uint32_t height, uint8_t type = 1)
    {
        PosVote v;
        v.height = height;
        v.parent = hashes[height-1];
        v.kind = type == 1 ? PosVoteKind::PRECOMMIT : PosVoteKind::PREVOTE;
        v.sig = Share(v.Domain(),v.Digest(genesis));
        PosEvidenceRecord e{type,height,signer.GetPubKey(),PosEncode(v),{}};
        v.block = hashes[4];
        v.sig = Share(v.Domain(),v.Digest(genesis));
        e.second = PosEncode(v);
        if (Hash(e.second) < Hash(e.first)) std::swap(e.first,e.second);
        return e;
    }
    void Coinbase(PosBytes data, int count = 1, int amount = 0)
    {
        CMutableTransaction tx;
        tx.vin.resize(1);
        while (count--) tx.vout.emplace_back(CConfidentialAsset{},CConfidentialValue(amount),CScript() << OP_RETURN << data);
        block.vtx = {MakeTransactionRef(tx)};
    }
};
} // namespace

BOOST_FIXTURE_TEST_SUITE(pos_finality_consensus_tests, FinalitySetup)

BOOST_AUTO_TEST_CASE(header_hash_and_round_witness)
{
    const auto hash = block.GetHash();
    const auto fingerprint = PosElectionConfigFingerprint();
    ++g_pos_finality_height;
    BOOST_CHECK(fingerprint != PosElectionConfigFingerprint());
    --g_pos_finality_height;
    auto q = Ordinary(hashes[0], hash);
    block.proof.solution = EncodePosRoundCertSolution(q);
    BOOST_REQUIRE(CheckProof(block,params));
    BOOST_CHECK_EQUAL(Verify(),1);
    const auto framed = GetSerializeSize(block.GetBlockHeader(), PROTOCOL_VERSION);
    g_pos_finality_height = 2;
    BOOST_CHECK_EQUAL(GetSerializeSize(block.GetBlockHeader(),PROTOCOL_VERSION)+1, framed);
    BOOST_CHECK(!CheckProof(block,params));
    g_pos_finality_height = 1;
    const auto seed = ComputePosSeed(index[0].m_anchor_hash,1);
    for (uint32_t r = 1; r <= 100; ++r) {
        auto alpha = PosRoundVrfAlpha(seed,r);
        auto proof = VrfProve(signer,alpha).value();
        uint256 beta;
        BOOST_REQUIRE(VrfVerify(signer.GetPubKey(),alpha,proof,beta));
        if (!PosRoundProposerEligible(PosRoundProposerScore(beta,100,100))) continue;
        q = Ordinary(hashes[0],hash,r);
        block.proof.solution = EncodePosRoundCertSolution(q);
        BOOST_CHECK(!CheckProof(block,params));
        auto pk = signer.GetPubKey();
        block.proof.pos_witness.assign(pk.begin(),pk.end());
        block.proof.pos_witness.insert(block.proof.pos_witness.end(),proof.begin(),proof.end());
        break;
    }
    BOOST_REQUIRE(q.round);
    BOOST_REQUIRE(CheckProof(block,params));
    BOOST_CHECK_EQUAL(Verify(),1);
    BOOST_CHECK(block.GetHash() == hash);
    CBlockIndex indexed(block);
    CDiskBlockIndex disk(&indexed);
    disk.nHeight = 1;
    disk.nStatus = BLOCK_POS_ARCHIVES | BLOCK_POS_ESCAPE;
    disk.finality_epoch = 1;
    disk.SetInitialProof(block.proof);
    disk.pos_archived_height = 1;
    disk.pos_archived_pairs.emplace_back(signer.GetPubKey(),1);
    CDataStream saved(SER_DISK, CLIENT_VERSION);
    saved << disk;
    CDiskBlockIndex loaded;
    saved >> loaded;
    BOOST_CHECK(saved.empty() && IsEscapeBlock(&loaded));
    BOOST_CHECK_EQUAL(loaded.finality_epoch,1U);
    BOOST_CHECK(loaded.pos_archived_pairs == disk.pos_archived_pairs);
    BOOST_CHECK(loaded.get_proof().pos_witness == block.proof.pos_witness);
    CDataStream stream(SER_NETWORK, PROTOCOL_VERSION);
    stream << block.GetBlockHeader() << block.GetBlockHeader();
    CBlockHeader a,b;
    stream >> a >> b;
    BOOST_CHECK(stream.empty() && a.GetHash() == b.GetHash() && b.proof.pos_witness == block.proof.pos_witness);
    stream << a;
    stream[stream.size()-115] = std::byte{113};
    BOOST_CHECK_THROW(stream >> b, std::ios_base::failure);
    q.bitfield = {3};
    block.proof.solution = EncodePosRoundCertSolution(q);
    BOOST_CHECK(CheckProof(block,params));
    BOOST_CHECK(Verify() < 0);
}

BOOST_AUTO_TEST_CASE(cold_citations_across_escape_depths)
{
    for (int depth = 0; depth <= 2; ++depth) {
        if (depth) index[depth].nStatus |= BLOCK_POS_ESCAPE;
        Parent(depth);
        BOOST_REQUIRE(PosScopeParent(&index[depth]) == &index[0]);
        auto hash = block.GetHash();
        for (uint8_t type : {1,2}) {
            PosColdConflict cold;
            cold.type = type;
            for (int i = 0; i < type; ++i) {
                uint256 actual = depth ? uint256{uint8_t(10+i)} : hashes[0];
                cold.citations.push_back({actual, hashes[i], Ordinary(actual,hashes[i]), {}});
            }
            auto cert = Revote(cold);
            block.proof.solution = EncodePosRoundCertSolution(cert);
            BOOST_CHECK(block.GetHash() == hash);
            BOOST_CHECK(CheckProof(block,params));
            BOOST_CHECK_EQUAL(Verify(),1);
            cert.bitfield = {3};
            block.proof.solution = EncodePosRoundCertSolution(cert);
            BOOST_CHECK(Verify() < 0);
            cold.citations.front().cert.agg_sig[5] ^= 1;
            block.proof.solution = EncodePosRoundCertSolution(Revote(cold));
            BOOST_CHECK(CheckProof(block,params));
            BOOST_CHECK(Verify() < 0);
        }
    }
    Parent(0);
    PosColdConflict p{1,0,{{hashes[2],hashes[3],Ordinary(hashes[2],hashes[3]),{}}}};
    block.proof.solution = EncodePosRoundCertSolution(Revote(p));
    BOOST_CHECK(Verify() < 0);
}

BOOST_AUTO_TEST_CASE(escape_bijection_and_archives)
{
    PosArchives a;
    PosBytes tag{'S','E','Q','E','S','C'};
    Coinbase({'S','E','Q','C','P'});
    BOOST_CHECK(!PosReadArchives(block,a));
    Coinbase(tag,0);
    BOOST_CHECK(PosReadArchives(block,a) && !a.escape);
    Coinbase(tag);
    BOOST_CHECK(PosReadArchives(block,a) && a.escape);
    Coinbase(tag,2);
    BOOST_CHECK(!PosReadArchives(block,a));
    Coinbase(tag,1,1);
    BOOST_CHECK(!PosReadArchives(block,a));
    PosRoundCommitteeRecord c;
    block.proof.solution = EncodePosRoundCertSolution(Ordinary(hashes[0],block.GetHash()));
    BOOST_REQUIRE_EQUAL(Verify(&c),1);
    const auto path = gArgs.GetDataDirNet() / "history";
    {
        PosFinalityStores initial(path,genesis);
        BOOST_REQUIRE(initial.PutCommittee(c));
    }
    auto stores = std::make_shared<PosFinalityStores>(path,genesis);
    PosUseCommitteeHistory(stores);
    PosRecordRoundCommittee(c);
    BOOST_REQUIRE(PosRoundCommitteesFlush(2000, nullptr));
    BOOST_CHECK_EQUAL(PosRoundCommitteesCount(),0U);
    PosRoundCommitteesResetForTesting();
    auto restored = PosRoundCommitteeOf(hashes[0]);
    BOOST_REQUIRE(restored);
    BOOST_CHECK(restored->identities == c.identities);
    BOOST_CHECK(restored->leader_weights == c.leader_weights);
    BOOST_CHECK(restored->bls == c.bls);
    auto e = Evidence(1);
    BOOST_CHECK(ValidateSeqEvRecord(e,1,&index[0],c,genesis));
    BOOST_CHECK(!ValidateSeqEvRecord(e,102,&index[0],c,genesis));
    index[1].pos_archived_pairs.push_back(e.Identity());
    BOOST_CHECK(!ValidateSeqEvRecord(e,2,&index[1],c,genesis));
    index[1].pos_archived_pairs.clear();
    e.second.back() ^= 1;
    BOOST_CHECK(!ValidateSeqEvRecord(e,1,&index[0],c,genesis));
    e = Evidence(1);
    PosArchiveEvidence records{{e,Evidence(2,2)}};
    auto raw = PosEncode(records);
    BOOST_CHECK_GT(raw.size(),520U);
    raw.insert(raw.begin(),{'S','E','Q','E','V'});
    Coinbase(raw);
    BOOST_CHECK(PosReadArchives(block,a));
    std::reverse(records.rows.begin(),records.rows.end());
    BOOST_CHECK_THROW(PosEncode(records),std::ios_base::failure);
    records.rows[0] = e;
    BOOST_CHECK_THROW(PosEncode(records),std::ios_base::failure);
    PosFinalProof f;
    f.height = 1;
    f.block = hashes[1];
    f.parent = hashes[0];
    f.signers = {1,{1}};
    f.sig = Share(BlsDomain::FINAL,PosFinalSigDigest(genesis,1,0,f.block));
    BOOST_CHECK(PosVerifyFinalProof(f,&index[1],c,genesis));
    Parent(2);
    block.proof.solution = EncodePosRoundCertSolution(Ordinary(hashes[2],block.GetHash()));
    raw = PosEncode(PosArchiveFinal{f});
    raw.insert(raw.begin(),{'S','E','Q','F','I','N'});
    Coinbase(raw);
    CBlockUndo undo;
    BlockValidationState state;
    BOOST_CHECK(PosValidateArchives(block,undo,&index[2],genesis,a,state));
    index[2].pos_archived_height = 1;
    BOOST_CHECK(!PosValidateArchives(block,undo,&index[2],genesis,a,state));
}

BOOST_AUTO_TEST_CASE(durable_proofs_variants_and_exclusions)
{
    const auto dir = gArgs.GetDataDirNet() / "finality";
    auto e = Evidence(1);
    auto alt = Evidence(1,2);
    if (e.Id() < alt.Id()) std::swap(e,alt);
    PosRoundCertMsg msg{1,hashes[0],hashes[1],Ordinary(hashes[0],hashes[1]),{}};
    PosRoundCommitteeRecord committee;
    committee.height = committee.quorum = 1;
    auto weight = [](const auto& q){ return q.seats; };
    auto active = [](const PosCompetition&){ return true; };
    {
        PosFinalityStores stores(dir,genesis);
        PosFinalProof f;
        f.height = 1;
        f.block = hashes[1];
        f.signers = {1,{1}};
        f.sig = Share(BlsDomain::FINAL,PosFinalSigDigest(genesis,1,0,f.block));
        BOOST_CHECK(stores.final.Put(f));
        BOOST_CHECK(stores.final.Prune(2000, [](const auto&){return true;}));
        BOOST_CHECK(stores.certs.Admit(hashes[0],msg,committee,weight,{},{},active));
        BOOST_CHECK(!stores.certs.Admit(hashes[0],msg,committee,weight,{},{},active));
        msg.cert.seats = 2;
        BOOST_CHECK(stores.certs.Admit(hashes[0],msg,committee,weight,{},{},active));
        PosEvidenceAndConflictStore store(stores.db,genesis,1);
        BOOST_CHECK(store.Put(e));
        BOOST_CHECK(store.Put(alt,false,"group",1));
        BOOST_CHECK(store.Get(e.Identity())->Id() == alt.Id());
        BOOST_CHECK(store.Put(e,true));
        BOOST_CHECK(!store.Put(alt,false,"group",1));
        auto next = Evidence(2);
        BOOST_CHECK(store.Put(next));
        BOOST_CHECK(!store.ResidentRaw(e.Identity()) && store.Excluded(e.Identity()));
        auto page = store.Snapshot(GetPosEvMsg{1,2,0,{},{}},[](const auto&){return true;}).Read(e.Key());
        BOOST_CHECK_EQUAL(page.rows.size(),2U);
        PosConflictProof p;
        p.height = p.type = 1;
        p.citations.push_back({msg.parent,msg.block,msg.cert,{}});
        p.refs.push_back(PosEvidenceRefHash(e.staker,1));
        PosRoundCommitteeRecord c;
        c.height = c.quorum = 1;
        c.seats = {1};
        c.identities = {e.staker};
        BOOST_CHECK(!store.Admit(p,active,c,{e.staker}));
        BOOST_CHECK(store.Admit(p,active,c,{}));
        p.height = 2;
        p.refs.front() = PosEvidenceRefHash(e.staker,2);
        c.height = 2;
        BOOST_CHECK(!store.Admit(p,active,c,{}));
        BOOST_CHECK_EQUAL(store.ProofCount(),1U);
    }
    PosFinalityStores restored(dir,genesis);
    BOOST_CHECK(restored.final.Get(hashes[1]));
    BOOST_REQUIRE(restored.certs.Best(hashes[1],0,0));
    BOOST_CHECK_EQUAL(restored.certs.Best(hashes[1],0,0)->cert.seats,2);
    BOOST_CHECK(restored.evidence.Get(e.Identity())->Id() == e.Id());
    BOOST_CHECK(restored.evidence.Excluded(e.Identity()));
    BOOST_CHECK_EQUAL(restored.evidence.ProofCount(),1U);
    BOOST_CHECK(restored.evidence.Unpin(e.Identity()));
    BOOST_CHECK(restored.evidence.Get(e.Identity())->Id() == alt.Id());
    BOOST_CHECK(restored.final.Prune(1441, [](const auto&){return false;}));
    BOOST_CHECK(restored.final.Get(hashes[1]));
    BOOST_CHECK(restored.final.Prune(1442, [](const auto&){return false;}));
    BOOST_CHECK(!restored.final.Get(hashes[1]));
}

BOOST_AUTO_TEST_CASE(void_witness_and_frozen_walk)
{
    PosFinalityStores stores(gArgs.GetDataDirNet() / "variants",genesis);
    PosRoundCertMsg msg{1,hashes[0],hashes[1],Ordinary(hashes[0],hashes[1]),{}};
    auto proof = [&](const PosRoundCertMsg& m) {
        PosConflictProof p;
        p.type = p.height = 1;
        p.scope = hashes[0];
        p.citations.push_back({m.parent,m.block,m.cert,{}});
        p.refs.push_back(PosEvidenceRefHash(signer.GetPubKey(),1));
        return p;
    };
    PosRoundCommitteeRecord c;
    c.height = c.quorum = 1;
    c.identities = {signer.GetPubKey()};
    c.seats = {1};
    const auto active = [](const auto&){return true;};
    BOOST_REQUIRE(stores.evidence.Put(Evidence(1)));
    auto zero = [](const auto&){ return 0; };
    auto one = [](const auto&){ return 1; };
    BOOST_REQUIRE(stores.certs.Admit(hashes[0],msg,c,one,proof,{},active));
    BOOST_CHECK(stores.certs.Admit(hashes[0],msg,c,zero,proof,{},active));
    BOOST_CHECK_EQUAL(stores.certs.Conflict({1,hashes[0]}),0);
    BOOST_CHECK(!stores.certs.Admit(hashes[0],msg,c,zero,proof,{},active));
    BOOST_CHECK(stores.certs.Admit(hashes[0],msg,c,one,proof,{},active));
    GetPosConfMsg r;
    r.height = 1;
    r.scope = hashes[0];
    auto conflicts = stores.evidence.Snapshot(r).Read({});
    BOOST_REQUIRE_EQUAL(conflicts.rows.size(),1U);
    r.known.push_back(conflicts.rows[0].Key(genesis).second);
    BOOST_CHECK(stores.evidence.Snapshot(r).Read({}).rows.empty());
    GetPosFSigsMsg request;
    PosFinalSig sig;
    sig.sig.resize(96);
    for (uint16_t i = 0; i <= 250; ++i) {
        sig.member = i;
        CKey member;
        member.MakeNewKey(true);
        BOOST_REQUIRE(stores.evidence.AddSignature({},member.GetPubKey(),sig));
    }
    const auto snapshot = stores.evidence.Snapshot(request);
    const auto page = snapshot.Read({});
    BOOST_REQUIRE_EQUAL(page.rows.size(),250U);
    BOOST_CHECK(page.more_available && page.next.second == 250);
    const auto last = snapshot.Read(page.next);
    BOOST_REQUIRE_EQUAL(last.rows.size(),1U);
    BOOST_CHECK(last.rows.front().member == 250 && !last.more_available);
}

BOOST_AUTO_TEST_CASE(frozen_replacements_and_crash_pins)
{
    const auto path = gArgs.GetDataDirNet() / "walk";
    auto high = Evidence(1), low = Evidence(1,2);
    if (high.Id() < low.Id()) std::swap(high,low);
    {
        PosFinalityStores stores(path,genesis);
        auto& db = stores.evidence;
        std::map<uint256,PosEvidenceRecord> improvements;
        for (int i = 0; i < 65; ++i) {
            CKey member;
            member.MakeNewKey(true);
            auto a = high, b = low;
            a.staker = b.staker = member.GetPubKey();
            if (a.Id() < b.Id()) std::swap(a,b);
            BOOST_REQUIRE(db.Put(a));
            improvements.emplace(a.Id(),b);
        }
        const auto walk = db.Snapshot(GetPosEvMsg{1,1,0,{},{}},[](const auto&){ return true; });
        auto page = walk.Read({});
        BOOST_REQUIRE(page.more_available && page.rows.size() == 64);
        const auto& better = improvements.at(page.next.second);
        BOOST_CHECK(!db.Put(better,false,"net",100,PosHeaderPair{}));
        BOOST_REQUIRE(db.Put(better,false,"net",100));
        const auto& other = improvements.begin()->second;
        BOOST_CHECK(!db.Put(other,false,"net",109));
        BOOST_CHECK(db.Put(other,false,"net",110));
        auto last = walk.Read(page.next);
        BOOST_REQUIRE_EQUAL(last.rows.size(),1U);
        BOOST_CHECK(last.rows.front().Id() == page.next.second);
        BOOST_CHECK(last.rows.front().Identity() == better.Identity());
        BOOST_CHECK_THROW(walk.Read({},std::chrono::steady_clock::now()+std::chrono::hours{1}),std::runtime_error);
        BOOST_REQUIRE(db.Put(low));
        BOOST_REQUIRE(db.Put(high,true,{},0,{},hashes[1]));
    }
    CChain active;
    active.SetTip(&index[0]);
    PosFinalityStores stores(path,genesis);
    auto& db = stores.evidence;
    BOOST_REQUIRE(db.Get(high.Identity())->Id() == high.Id());
    BOOST_REQUIRE(db.ReconcilePins(active));
    BOOST_CHECK(db.Get(high.Identity())->Id() == low.Id());
    index[1].pos_archived_pairs = {high.Identity()};
    active.SetTip(&index[1]);
    BOOST_REQUIRE(db.ReconcilePins(active));
    BOOST_CHECK(db.Get(high.Identity())->Id() == high.Id());
    BOOST_REQUIRE(db.Unpin(high.Identity()));
    BOOST_CHECK(db.Get(high.Identity())->Id() == low.Id());
}

BOOST_AUTO_TEST_CASE(atomic_certificate_conflicts)
{
    const auto path = gArgs.GetDataDirNet() / "conflicts";
    auto zero = [](const auto&){return 0;};
    auto one = [](const auto&){return 1;};
    auto active = [](const auto&){return true;};
    PosRoundCommitteeRecord c;
    c.height = c.quorum = 1;
    c.seats = {1};
    c.identities = {signer.GetPubKey()};
    PosRoundCertMsg msg{1,hashes[0],hashes[1],Ordinary(hashes[0],hashes[1]),{}};
    const auto evidence = Evidence(1);
    {
        PosFinalityStores stores(path,genesis);
        auto& certs = stores.certs;
        auto witness = [&](const PosRoundCertMsg& m) {
            PosConflictProof p;
            p.type = p.height = 1;
            p.scope = hashes[0];
            p.gen = m.cert.gen;
            p.citations.push_back({m.parent,m.block,m.cert,{}});
            p.refs = {PosEvidenceRefHash(evidence.staker,1)};
            return p;
        };
        BOOST_REQUIRE(certs.Admit(hashes[0],msg,c,one,witness,{},active));
        BOOST_CHECK(!certs.Admit(hashes[0],msg,c,zero,witness,{},active));
        BOOST_CHECK(certs.Best(msg.block,0,0));
        BOOST_CHECK_EQUAL(certs.Conflict({1,hashes[0]}),-1);
        BOOST_REQUIRE(stores.evidence.Put(evidence));
        BOOST_REQUIRE(stores.evidence.Admit(witness(msg),active,c,{}));
        BOOST_CHECK(!certs.Admit(hashes[0],msg,c,zero,witness,{},active));
        BOOST_CHECK(!certs.Best(msg.block,0,0));
        msg.cert.form = PosRoundCertForm::REVOTE_QUORUM;
        for (uint32_t gen = 1; gen <= 5; ++gen) {
            msg.cert.gen = gen;
            BOOST_REQUIRE(certs.Admit(hashes[0],msg,c,zero,witness,{},active));
        }
        BOOST_CHECK_EQUAL(stores.evidence.ProofCount(),4U);
        msg.cert.gen = UINT32_MAX;
        BOOST_CHECK(certs.Admit(hashes[0],msg,c,zero,{}, {},active));
        BOOST_CHECK_EQUAL(certs.Conflict({1,hashes[0]}),int64_t{UINT32_MAX});
        for (uint8_t i = 10; i < 42; ++i) {
            const uint256 scope{i};
            msg.parent = scope;
            for (uint8_t j : {uint8_t(i*2),uint8_t(i*2+1)}) {
                msg.block = uint256{j};
                msg.cert = Ordinary(scope,msg.block);
                const bool accepted = certs.Admit(scope,msg,c,one,{}, {},active);
                if (j == i*2) BOOST_REQUIRE(accepted);
                else BOOST_CHECK_EQUAL(bool(certs.Best(msg.block,0,0)),accepted);
            }
        }
        BOOST_CHECK_EQUAL(stores.evidence.ProofCount(),32U);
    }
    PosFinalityStores reopened(path,genesis);
    BOOST_CHECK_EQUAL(reopened.evidence.ProofCount(),32U);
    BOOST_CHECK(reopened.evidence.ResidentRaw(evidence.Identity()));
}

BOOST_AUTO_TEST_CASE(signing_slots_across_reopen)
{
    const auto path = gArgs.GetDataDirNet() / "journal";
    CChain active;
    active.SetTip(&index[2]);
    auto history = [&](const uint256& h)->const CBlockIndex* {
        for (auto& i : index) if (i.GetBlockHash() == h) return &i;
        return nullptr;
    };
    PosFinalityEntry e;
    e.height = 1;
    e.parent = e.scope = hashes[0];
    e.block = hashes[1];
    e.staker = signer.GetPubKey();
    auto record = [&](auto& journal, auto fn){ return journal.Record(e,active,history,{},fn); };
    {
        CDBWrapper db(path,1<<20);
        PosFinalityJournal journal(db);
        PosFinalSig f;
        f.height = 1;
        f.block = e.block;
        f.parent = e.parent;
        f.sig = Share(BlsDomain::FINAL,PosFinalSigDigest(genesis,1,0,e.block));
        BOOST_REQUIRE(record(journal,[&]{ return PosEncode(f); }));
        e.kind = PosSignKind::GEN0_NOMINATE;
        e.round = 1;
        PosNominationStub n{1,e.parent,1,e.block,-1,PosBytes(81),Sign(PosNominateDigest(genesis,1,e.parent,1,e.block,-1))};
        BOOST_REQUIRE(record(journal,[&]{ return PosEncode(n); }));
        e.kind = PosSignKind::CERT_HDR_SIGN;
        e.digest = hashes[2];
        BOOST_REQUIRE(record(journal,[&]{ return Sign(e.digest); }));
        e.round = 2;
        BOOST_CHECK(!record(journal,[]{ return PosBytes{}; }));
        db.CompactRange(uint8_t{0},uint8_t{255});
    }
    CDBWrapper db(path,1<<20);
    PosFinalityJournal journal(db);
    BOOST_REQUIRE_EQUAL(journal.Finals(e.staker).size(),1U);
    int calls = 0;
    auto again = [&]{ ++calls; return Sign(e.digest); };
    BOOST_CHECK(!record(journal,again));
    e.round = 1;
    BOOST_CHECK(record(journal,again));
    e.digest = hashes[3];
    BOOST_CHECK(!record(journal,again));
    e.kind = PosSignKind::GEN0_NOMINATE;
    e.digest.SetNull();
    e.vr = 0;
    BOOST_CHECK(!record(journal,again));
    // A different block at the signed height remains bound across a BLS rotation.
    registry.SetBls(e.staker, BlsDerivePubKey(PosBytes(32,2)).value());
    index[3].nHeight = 1;
    index[3].pprev = &index[0];
    e.kind = PosSignKind::FINAL_SIG;
    e.round = 0;
    e.vr = -1;
    e.block = hashes[3];
    BOOST_CHECK(!record(journal,again));
    BOOST_CHECK_EQUAL(calls,0);
    // A lawful escape releases only its own descendants.
    index[3].nStatus |= BLOCK_POS_ESCAPE;
    index[3].finality_epoch = 1;
    index[4].nHeight = 2;
    index[4].finality_epoch = 1;
    e.block = hashes[4];
    e.parent = hashes[3];
    e.height = 2;
    e.epoch = 1;
    BOOST_CHECK(!record(journal,again));
    active.SetTip(&index[4]);
    PosFinalSig after;
    after.height = 2;
    after.epoch = 1;
    after.block = e.block;
    after.parent = e.parent;
    after.sig = Share(BlsDomain::FINAL,PosFinalSigDigest(genesis,2,1,e.block));
    BOOST_CHECK(record(journal,[&]{return PosEncode(after);}));
    BOOST_CHECK_EQUAL(journal.Finals(e.staker).size(),2U);
    BOOST_CHECK_EQUAL(calls,0);
}
BOOST_AUTO_TEST_CASE(outbound_identity_and_round_bounds)
{
    CNetAddr a,b;
    a.SetInternal("first");
    b.SetInternal("second");
    BOOST_CHECK_EQUAL(PosSyncTarget(true,{"0",""},{"one"}),1U);
    BOOST_CHECK_EQUAL(PosSyncTarget(true,{"one"},{"two"}),2U);
    BOOST_CHECK_EQUAL(PosSyncTarget(false,{},{}),2U);
    BOOST_CHECK(!PosSyncQuorum(2,{a,a}));
    BOOST_CHECK(PosSyncQuorum(2,{a,b}));
    BOOST_CHECK(!PosSyncQuorum(1,{}));
    BOOST_CHECK(!PosAcceptIndividualRound(2,4));
    BOOST_CHECK(PosAcceptIndividualRound(3,4));
    BOOST_CHECK(PosAcceptIndividualRound(12,4));
    BOOST_CHECK(!PosAcceptIndividualRound(13,4));
    BOOST_CHECK(PosAcceptIndividualRound(UINT32_MAX,UINT32_MAX));
    BOOST_CHECK(!PosAcceptIndividualRound(0,UINT32_MAX));
}

BOOST_AUTO_TEST_CASE(evidence_snapshot_request_pacing)
{
    BOOST_CHECK_EQUAL(POS_SYNC_PAGE_TIMEOUT_MS,15000);
    PosEvidenceSnapshotPacing budget;
    BOOST_CHECK(budget.Start(1000));
    BOOST_CHECK(budget.Start(2000));
    BOOST_CHECK(!budget.Start(3000));
    BOOST_CHECK(!budget.Start(25999));
    BOOST_CHECK(budget.Start(26000));
    BOOST_CHECK(!budget.Start(26999));
    BOOST_CHECK(budget.Start(27000));
}

BOOST_AUTO_TEST_CASE(all_snapshot_walks_have_independent_address_windows)
{
    PosSnapshotStartBudget server;
    for (const auto walk : {PosSnapshotWalk::EVIDENCE,PosSnapshotWalk::CONFLICT,PosSnapshotWalk::TARGET,PosSnapshotWalk::SIGNATURE}) {
        const size_t limit = walk == PosSnapshotWalk::EVIDENCE ? 2 : 16;
        PosEvidenceSnapshotPacing client(limit);
        for (size_t i = 0; i < limit; ++i) {
            BOOST_CHECK(client.Start(1000));
            BOOST_CHECK(server.Start(walk,"a","net",1000));
        }
        BOOST_CHECK(!client.Start(1001));
        BOOST_CHECK(!server.Start(walk,"a","net",1001));
        for (const auto& address : {"b","c","d"}) {
            for (size_t i = 0; i < limit; ++i) BOOST_CHECK(server.Start(walk,address,"net",1001));
        }
        BOOST_CHECK(!server.Start(walk,"e","net",1001));
        BOOST_CHECK(server.Start(walk,"e","other",1001));
        BOOST_CHECK(!client.Start(25999));
        BOOST_CHECK(client.Start(26000));
        BOOST_CHECK(server.Start(walk,"b","net",16000));
        // Loopback proxies represent many connections at one socket address.
        // Reconnecting consumes the same bounded shared window.
        for (size_t i = 0; i < limit*8; ++i) BOOST_CHECK(server.Start(walk,"local","proxy",1000,true));
        BOOST_CHECK(!server.Start(walk,"local","proxy",1001,true));
        BOOST_CHECK(server.Start(walk,"local","proxy",11000,true));
    }
}

BOOST_AUTO_TEST_CASE(snapshot_window_eviction)
{
    PosSnapshotStartBudget server;
    for (int i = 0; i < 2048; ++i) {
        const auto address = ToString(i);
        BOOST_REQUIRE(server.Start(PosSnapshotWalk::EVIDENCE,address,address,i));
        BOOST_REQUIRE(server.Start(PosSnapshotWalk::EVIDENCE,address,address,i));
    }
    BOOST_CHECK(server.Start(PosSnapshotWalk::EVIDENCE,"new","new",2048));
    BOOST_CHECK(!server.Start(PosSnapshotWalk::EVIDENCE,"2047","2047",2048));
    BOOST_CHECK(server.Start(PosSnapshotWalk::EVIDENCE,"0","0",2048));
}

BOOST_FIXTURE_TEST_CASE(archive_weight_at_capacity, RegTestingSetup)
{
    LOCK(cs_main);
    auto& manager = *m_node.chainman;
    auto* parent = manager.ActiveChain().Tip();
    const int activation = g_pos_finality_height;
    g_pos_finality_height = 1;
    const auto genesis = Params().GetConsensus().hashGenesisBlock;
    PosRoundCommitteeRecord c;
    c.parent = parent->GetBlockHash();
    c.height = 1;
    c.quorum = 17;
    auto& store = manager.FinalityStores().evidence;
    for (uint16_t i = 0; i < 32; ++i) {
        CKey key;
        key.MakeNewKey(true);
        PosBytes material(32,i+1);
        c.seats.push_back(1);
        c.identities.push_back(key.GetPubKey());
        c.bls.push_back(BlsDerivePubKey(material).value());
        PosVote v{PosVoteKind::PRECOMMIT,1,c.parent,0,uint256{1},i,{}};
        v.sig = BlsSignIn(v.Domain(),material,v.Digest(genesis)).value();
        PosEvidenceRecord e{1,1,key.GetPubKey(),PosEncode(v),{}};
        v.block = uint256{2};
        v.sig = BlsSignIn(v.Domain(),material,v.Digest(genesis)).value();
        e.second = PosEncode(v);
        if (Hash(e.second) < Hash(e.first)) std::swap(e.first,e.second);
        BOOST_CHECK(store.Put(e));
    }
    PosRecordRoundCommittee(c);
    CMutableTransaction archives;
    BOOST_CHECK_EQUAL(PosArchiveWeight(archives),0U);
    PosAddArchives(manager,*parent,archives);
    g_pos_finality_height = activation;
    PosRoundCommitteesResetForTesting();
    BOOST_REQUIRE_EQUAL(archives.vout.size(),1U);
    const auto weight = PosArchiveWeight(archives);
    BOOST_CHECK_GT(weight,40000U);
    const uint64_t selected = MAX_BLOCK_WEIGHT - weight - 4000;
    BOOST_CHECK_LE(selected+4000+4*GetSerializeSize(archives.vout.front(),PROTOCOL_VERSION),MAX_BLOCK_WEIGHT);
    BOOST_CHECK_THROW(store.Snapshot(GetPosEvMsg{1,1},[](const auto&){return true;},1024),std::runtime_error);
}

BOOST_FIXTURE_TEST_CASE(network_finality_equivocation, RegTestingSetup)
{
    auto& manager = *m_node.chainman;
    struct Restore {
        bool pos{g_con_pos}, heights{g_con_blockheightinheader}, sign{g_signed_blocks};
        bool anchors{g_con_bitcoin_anchor}, validate{g_validate_anchor};
        int activation{g_pos_finality_height};
        ~Restore()
        {
            g_con_pos = pos;
            g_con_blockheightinheader = heights;
            g_signed_blocks = sign;
            g_pos_finality_height = activation;
            g_con_bitcoin_anchor = anchors;
            g_validate_anchor = validate;
            PosRoundCommitteesResetForTesting();
            SetMainchainValidatedTipForTesting({},-1,{});
        }
    } restore;
    g_con_pos = g_con_blockheightinheader = g_signed_blocks = g_con_bitcoin_anchor = g_validate_anchor = true;
    g_pos_finality_height = 1;
    SetMainchainValidatedTipForTesting(uint256{42},12,uint256{42});
    const auto genesis = Params().GetConsensus().hashGenesisBlock;
    CKey leader;
    leader.MakeNewKey(true);
    const auto id = leader.GetPubKey();
    const PosBytes material(32,1);
    PosRoundCommitteeRecord c;
    c.parent = WITH_LOCK(cs_main,return manager.ActiveChain().Tip()->GetBlockHash());
    c.height = 1;
    c.quorum = 2;
    c.has_leader_weights = true;
    c.leader_weights[id] = 1;
    c.seats = {1,1};
    CKey other;
    other.MakeNewKey(true);
    c.identities = {id,other.GetPubKey()};
    c.bls = {BlsDerivePubKey(material).value(),BlsDerivePubKey(PosBytes(32,2)).value()};
    PosRecordRoundCommittee(c);
    CNode peer{41,NODE_NETWORK,nullptr,CAddress{},0,0,CAddress{},"",ConnectionType::INBOUND,false};
    auto receive = [&](const auto& f) {
        auto data = PosEncode(f);
        return PosReceiveFinality(manager,*m_node.connman,peer,NetMsgType::POSFINALSIG,data,false);
    };
    auto make = [&](int nonce) {
        LOCK(cs_main);
        CBlockHeader header;
        header.nVersion = 0x20000000;
        header.block_height = 1;
        header.nTime = 100+nonce;
        header.m_anchor_height = 12;
        header.m_anchor_hash = uint256{42};
        header.proof.challenge = BuildPosBlsChallenge(id);
        header.hashPrevBlock = c.parent;
        auto* b = manager.m_blockman.AddToBlockIndex(header);
        b->RaiseValidity(BLOCK_VALID_TRANSACTIONS);
        PosFinalSig f;
        f.block = b->GetBlockHash();
        f.height = 1;
        f.parent = c.parent;
        f.sig = BlsSignIn(BlsDomain::FINAL,material,PosFinalSigDigest(genesis,1,0,f.block)).value();
        return f;
    };
    auto a = make(1), b = make(2);
    BOOST_REQUIRE(receive(a) == PosNetworkResult::VERIFIED);
    BOOST_REQUIRE(receive(b) == PosNetworkResult::VERIFIED);
    {
        LOCK(cs_main);
        auto& stores = manager.FinalityStores();
        auto e = stores.evidence.Get({id,1});
        BOOST_REQUIRE(e);
        BOOST_CHECK_EQUAL(int(e->type),4);
        BOOST_CHECK(Hash(e->first)<Hash(e->second));
        PosFinalityEngine engine(stores,genesis,[&](const auto& h){return manager.m_blockman.LookupBlockIndex(h);},
                                 manager.ActiveChain());
        auto s = engine.Scope(*manager.ActiveChain().Tip());
        BOOST_CHECK(s.excluded.count(id));
        for (auto& f : {a,b})
            BOOST_REQUIRE(stores.db.Write(std::make_pair(uint8_t{'A'},std::make_pair(s.key,std::make_pair(uint32_t{0},f.block))),uint32_t{1}));
        auto decision = engine.Decision(s);
        BOOST_CHECK_EQUAL(decision.candidates.at(a.block).signatures,0);
        BOOST_CHECK_EQUAL(decision.candidates.at(b.block).signatures,0);
        PosFinalityEntry obligation;
        obligation.staker = id;
        obligation.height = 1;
        obligation.parent = obligation.scope = c.parent;
        obligation.block = uint256{5};
        a.block = obligation.block;
        a.sig = BlsSignIn(BlsDomain::FINAL,material,PosFinalSigDigest(genesis,1,0,a.block)).value();
        obligation.bytes = PosEncode(a);
        BOOST_REQUIRE(stores.db.Write(std::make_pair(std::make_pair(uint8_t{'L'},id),uint256{1}),obligation));
        BOOST_CHECK(PosRestoreFinality(manager));
        BOOST_CHECK_EQUAL(PosFinalityJournal(stores.db).Finals(id).size(),1U);
    }
    auto forged = make(3);
    forged.sig.back() ^= 1;
    for (int i = 0; i < 10; ++i) BOOST_CHECK(receive(forged) == PosNetworkResult::BAD_SIGNATURE);
    BOOST_CHECK(receive(forged) == PosNetworkResult::DROP);
}

namespace {
struct FinalityNetworkSetup : RegTestingSetup {
    const bool pos{g_con_pos}, heights{g_con_blockheightinheader}, sign{g_signed_blocks};
    const bool anchors{g_con_bitcoin_anchor}, validate{g_validate_anchor};
    const int activation{g_pos_finality_height};
    ChainstateManager& manager{*m_node.chainman};
    const uint256 genesis{Params().GetConsensus().hashGenesisBlock};
    CBlockIndex* base;
    PosRoundCommitteeRecord committee;
    CKey keys[4];
    int64_t now{100000};
    uint32_t nonce{0};
    CNode peer{42,NODE_NETWORK,nullptr,CAddress{},0,0,CAddress{},"",ConnectionType::OUTBOUND_FULL_RELAY,false};
    using Access = PosFinalityNetworkTestAccess;

    FinalityNetworkSetup()
    {
        WAIT_LOCK(cs_main,lock);
        g_con_pos = g_con_blockheightinheader = g_signed_blocks = g_con_bitcoin_anchor = g_validate_anchor = true;
        g_pos_finality_height = 1;
        PosSigningSetSteadyClockForTesting([this]{return now;});
        SetMainchainValidatedTipForTesting(uint256{42},12,uint256{42});
        base = manager.ActiveChain().Tip();
        committee.quorum = 3;
        committee.has_leader_weights = true;
        for (int i = 0; i < 4; ++i) {
            keys[i].MakeNewKey(true);
            const auto id = keys[i].GetPubKey();
            committee.identities.push_back(id);
            committee.seats.push_back(1);
            committee.bls.push_back(BlsDerivePubKey(Material(i)).value());
            committee.leader_weights[id] = 100;
        }
        Committee(base);
    }
    ~FinalityNetworkSetup()
    {
        g_con_pos = pos;
        g_con_blockheightinheader = heights;
        g_signed_blocks = sign;
        g_con_bitcoin_anchor = anchors;
        g_validate_anchor = validate;
        g_pos_finality_height = activation;
        PosSigningSetSteadyClockForTesting({});
        PosRoundCommitteesResetForTesting();
        SetMainchainValidatedTipForTesting({},-1,{});
        SetAnchorStandingJudgeForTesting({});
    }
    PosBytes Material(int i) { return PosBytes(32,i+1); }
    void Committee(CBlockIndex* parent)
    {
        auto c = committee;
        c.parent = parent->GetBlockHash();
        c.height = parent->nHeight+1;
        PosRecordRoundCommittee(c);
    }
    CBlockHeader Header(CBlockIndex* parent,const uint256& anchor = uint256{42})
    {
        CBlockHeader header;
        header.nVersion = 0x20000000;
        header.block_height = parent->nHeight+1;
        header.hashPrevBlock = parent->GetBlockHash();
        header.nTime = parent->nTime+1+nonce++;
        header.m_anchor_height = 12;
        header.m_anchor_hash = anchor;
        header.proof.challenge = BuildPosBlsChallenge(keys[0].GetPubKey());
        return header;
    }
    CBlockIndex* Add(const CBlockHeader& header)
    {
        auto* b = manager.m_blockman.AddToBlockIndex(header);
        b->RaiseValidity(BLOCK_VALID_TRANSACTIONS);
        return b;
    }
    PosFinalSig Final(const CBlockHeader& header,int i = 0)
    {
        PosFinalSig f;
        f.height = header.block_height;
        f.parent = header.hashPrevBlock;
        f.block = header.GetHash();
        f.member = i;
        f.sig = BlsSignIn(BlsDomain::FINAL,Material(i),PosFinalSigDigest(genesis,f.height,f.epoch,f.block)).value();
        return f;
    }
    PosEvidenceRecord Evidence(const PosFinalSig& a,const PosFinalSig& b)
    {
        PosEvidenceRecord e{4,std::max(a.height,b.height),keys[a.member].GetPubKey(),PosEncode(a),PosEncode(b)};
        if (Hash(e.second) < Hash(e.first)) std::swap(e.first,e.second);
        return e;
    }
    PosRoundCertMsg Cert(const CBlockIndex& b, int first = 0)
    {
        PosRoundCertMsg m{uint32_t(b.nHeight),b.pprev->GetBlockHash(),b.GetBlockHash(),{}, {}};
        m.cert.seats = 3;
        m.cert.bitfield = {static_cast<unsigned char>(7 << first)};
        std::vector<PosBytes> shares;
        for (int i = first; i < first+3; ++i) shares.push_back(BlsSignIn(BlsDomain::PRECOMMIT,Material(i),
            PosPrecommitDigest(genesis,m.height,m.parent,0,m.block)).value());
        m.cert.agg_sig = BlsAggregate(shares).value();
        BOOST_REQUIRE(keys[0].Sign(PosQuorumCertHdrDigest(genesis,m.height,m.parent,0,m.block,m.cert.bitfield,m.cert.agg_sig),m.cert.leader_sig));
        return m;
    }
    PosFinalityEngine& Engine() { return Access::Engine(manager); }
    PosFinalityStores& Stores() { return manager.FinalityStores(); }
    template<typename Lock> PosNetworkResult Receive(Lock& lock,const std::string& cmd,const PosBytes& bytes)
    {
        REVERSE_LOCK(lock);
        return PosReceiveFinality(manager,*m_node.connman,peer,cmd,bytes,false);
    }
    void Stage(const Access::Request& request)
    {
        Access::Stage(manager,peer.GetId(),request,now);
    }
    auto State() { return Access::Inspect(manager,peer.GetId()); }
};
}

BOOST_FIXTURE_TEST_CASE(missing_scope_keeps_network_healthy, FinalityNetworkSetup)
{
    WAIT_LOCK(cs_main,lock);
    auto* a = Add(Header(base));
    auto* b = Add(Header(base));
    PosArchives archives;
    archives.escape = true;
    PosSetArchiveMetadata(*a,archives);
    PosSetArchiveMetadata(*b,archives);
    auto first = Cert(*Add(Header(a))), second = Cert(*Add(Header(b)));
    uint32_t round = 1;
    PosBytes vrf;
    for (; round < 1000; ++round) {
        const auto alpha = PosRoundVrfAlpha(ComputePosSeed(base->m_anchor_hash,2),round);
        vrf = VrfProve(keys[0],alpha).value();
        uint256 beta;
        if (VrfVerify(keys[0].GetPubKey(),alpha,vrf,beta) &&
            PosRoundProposerEligible(PosRoundProposerScore(beta,100,400))) break;
    }
    BOOST_REQUIRE(round < 1000);
    auto stub = [&](PosRoundCertMsg& m) {
        m.cert.round = round;
        const auto digest = PosQuorumCertHdrDigest(genesis,2,m.parent,round,m.block,m.cert.bitfield,m.cert.agg_sig);
        BOOST_REQUIRE(keys[0].Sign(digest,m.cert.leader_sig));
        return PosEncode(PosHeaderStub{digest,m.cert.leader_sig});
    };
    PosEvidenceRecord evidence{5,2,keys[0].GetPubKey(),stub(first),stub(second)};
    if (Hash(evidence.second) < Hash(evidence.first)) {
        std::swap(evidence.first,evidence.second);
        std::swap(first,second);
        std::swap(a,b);
    }
    Committee(a);
    auto tail = [](const PosRoundCertMsg& m) {
        return PosHeaderTail{m.parent,m.block,{},m.cert.bitfield,m.cert.agg_sig};
    };
    PosHeaderPair pair{evidence.Id(),0,round,vrf,tail(first),tail(second)};
    Receive(lock,NetMsgType::POSHDRPAIR,PosEncode(pair));
    BOOST_CHECK(Receive(lock,NetMsgType::POSEVIDENCE,PosEncode(evidence)) == PosNetworkResult::DROP);
    BOOST_CHECK(State().healthy);
    BOOST_CHECK(!peer.fDisconnect);
    Committee(b);
    Receive(lock,NetMsgType::POSHDRPAIR,PosEncode(pair));
    BOOST_CHECK(Receive(lock,NetMsgType::POSEVIDENCE,PosEncode(evidence)) == PosNetworkResult::VERIFIED);
    BOOST_CHECK(State().healthy);
    evidence.height = UINT32_MAX;
    pair.ev_id = evidence.Id();
    Receive(lock,NetMsgType::POSHDRPAIR,PosEncode(pair));
    BOOST_CHECK(Receive(lock,NetMsgType::POSEVIDENCE,PosEncode(evidence)) == PosNetworkResult::DROP);
    BOOST_CHECK(State().healthy);
}

BOOST_FIXTURE_TEST_CASE(conflict_replay_preserves_signature_verdicts, FinalityNetworkSetup)
{
    WAIT_LOCK(cs_main,lock);
    const auto first = Cert(*Add(Header(base))), second = Cert(*Add(Header(base)));
    PosConflictProof proof;
    proof.type = PosColdConflict::DUAL;
    proof.height = 1;
    proof.scope = first.parent;
    proof.citations = {{first.parent,first.block,first.cert,{}},{second.parent,second.block,second.cert,{}}};
    if (proof.citations[1].Key() < proof.citations[0].Key()) std::swap(proof.citations[0],proof.citations[1]);
    const auto bytes = PosEncode(proof,genesis);
    BOOST_REQUIRE(Receive(lock,NetMsgType::POSCONFPRF,bytes) == PosNetworkResult::VERIFIED);
    BOOST_CHECK(Receive(lock,NetMsgType::POSCONFPRF,bytes) == PosNetworkResult::VERIFIED);
    BOOST_CHECK_EQUAL(Stores().evidence.ProofCount(),1U);
    auto invalid = proof;
    invalid.citations[0].cert.agg_sig.back() ^= 1;
    BOOST_CHECK(invalid.Key(genesis) == proof.Key(genesis));
    // Without its parent the scope is unavailable. Only the stored bytes
    // are recognized before the scope and the citations are examined.
    const auto status = base->nStatus;
    base->nStatus &= ~BLOCK_VALID_MASK;
    BOOST_CHECK(Receive(lock,NetMsgType::POSCONFPRF,bytes) == PosNetworkResult::VERIFIED);
    BOOST_CHECK(Receive(lock,NetMsgType::POSCONFPRF,PosEncode(invalid,genesis)) == PosNetworkResult::DROP);
    base->nStatus = status;
    BOOST_CHECK(Receive(lock,NetMsgType::POSCONFPRF,PosEncode(invalid,genesis)) == PosNetworkResult::BAD_SIGNATURE);
    // Authenticate the changed certificate header so aggregate verification is reached.
    auto& citation = invalid.citations[0];
    BOOST_REQUIRE(keys[0].Sign(PosQuorumCertHdrDigest(genesis,1,citation.parent,0,citation.block,
        citation.cert.bitfield,citation.cert.agg_sig),citation.cert.leader_sig));
    BOOST_CHECK(Receive(lock,NetMsgType::POSCONFPRF,PosEncode(invalid,genesis)) == PosNetworkResult::BAD_SIGNATURE);
    Stage(GetPosConfMsg{1,proof.scope});
    PosConfSync page;
    page.rows = {invalid};
    BOOST_CHECK(Receive(lock,NetMsgType::POSCONFSYNC,PosEncode(page,genesis)) == PosNetworkResult::BAD_SIGNATURE);
    BOOST_CHECK(peer.fDisconnect);
    BOOST_CHECK(State().healthy);
}

BOOST_FIXTURE_TEST_CASE(proxy_peer_budgets_are_independent, FinalityNetworkSetup)
{
    WAIT_LOCK(cs_main,lock);
    CNetAddr loopback;
    BOOST_REQUIRE(LookupHost("127.0.0.1",loopback,false));
    const CAddress address{CService{loopback,18444},NODE_NETWORK};
    CNode bad{43,NODE_NETWORK,nullptr,address,0,0,CAddress{},"",ConnectionType::INBOUND,false};
    CNode good{44,NODE_NETWORK,nullptr,address,0,0,CAddress{},"",ConnectionType::INBOUND,false};
    const auto header = Header(base);
    const auto bytes = PosEncode(Cert(*Add(header)));
    auto receive = [&](CNode& node) {
        REVERSE_LOCK(lock);
        return PosReceiveFinality(manager,*m_node.connman,node,NetMsgType::POSRNDCERT,bytes,false);
    };
    for (int i = 0; i < 10; ++i) BOOST_REQUIRE(receive(bad) == PosNetworkResult::VERIFIED);
    BOOST_CHECK(receive(bad) == PosNetworkResult::DROP);
    BOOST_CHECK(receive(good) == PosNetworkResult::VERIFIED);
    const auto valid = Final(header);
    auto invalid = valid;
    invalid.sig.back() ^= 1;
    auto signature = [&](CNode& node,const PosFinalSig& f) {
        const auto data = PosEncode(f);
        REVERSE_LOCK(lock);
        return PosReceiveFinality(manager,*m_node.connman,node,NetMsgType::POSFINALSIG,data,false);
    };
    for (int i = 0; i < 10; ++i) BOOST_REQUIRE(signature(bad,invalid) == PosNetworkResult::BAD_SIGNATURE);
    BOOST_CHECK(signature(bad,valid) == PosNetworkResult::DROP);
    BOOST_CHECK(signature(good,valid) == PosNetworkResult::VERIFIED);
}

BOOST_AUTO_TEST_CASE(proxy_failure_budgets_are_independent)
{
    for (const auto* host : {"127.0.0.1","::1","192.168.1.1"}) {
        CNetAddr address;
        BOOST_REQUIRE(LookupHost(host,address,false));
        const auto bad = PosFailureKeys(address,1), good = PosFailureKeys(address,2);
        BOOST_CHECK(bad != good);
        PosHeaderFailures failures;
        for (int i = 0; i < 10; ++i) failures.Failed(bad.first,bad.second,i);
        BOOST_CHECK(!failures.Allow(bad.first,bad.second,10));
        BOOST_CHECK(failures.Allow(good.first,good.second,10));
        BOOST_CHECK(failures.Allow(bad.first,bad.second,10000));
    }
    {
        CNetAddr address;
        BOOST_REQUIRE(LookupHost("8.8.8.8",address,false));
        BOOST_REQUIRE(address.IsRoutable());
        const auto a = PosFailureKeys(address,1), b = PosFailureKeys(address,2);
        BOOST_CHECK(a == b);
        BOOST_CHECK_EQUAL(a.first,address.ToStringIP());
        PosHeaderFailures failures;
        for (int i = 0; i < 10; ++i) failures.Failed(a.first,a.second,i);
        BOOST_CHECK(!failures.Allow(b.first,b.second,10));
        BOOST_CHECK(!failures.Allow("another identity",b.second,10));
    }
    // BIP155 network identifiers and address lengths of Tor v3, I2P and CJDNS.
    for (const auto& [network,size] : std::vector<std::pair<uint8_t,size_t>>{{4,32},{5,32},{6,16}}) {
        auto identity = [network=network,size=size](unsigned char last) {
            PosBytes raw(size,0xfc);
            raw.back() = last;
            CDataStream stream(SER_NETWORK,PROTOCOL_VERSION | ADDRV2_FORMAT);
            stream << network << raw;
            CNetAddr address;
            stream >> address;
            return address;
        };
        const auto address = identity(1), neighbor = identity(2);
        BOOST_REQUIRE(address.IsTor() || address.IsI2P() || address.IsCJDNS());
        BOOST_REQUIRE(address.IsRoutable() && neighbor.IsRoutable());
        BOOST_REQUIRE(address.GetGroup({}) == neighbor.GetGroup({}));
        const auto a = PosFailureKeys(address,1), b = PosFailureKeys(address,2), other = PosFailureKeys(neighbor,3);
        BOOST_CHECK(a == b);
        BOOST_CHECK_EQUAL(a.first,address.ToStringIP());
        PosHeaderFailures failures;
        for (int i = 0; i < 10; ++i) failures.Failed(a.first,a.second,i);
        BOOST_CHECK(!failures.Allow(b.first,b.second,10));
        BOOST_CHECK(failures.Allow(other.first,other.second,10));
    }
}

BOOST_FIXTURE_TEST_CASE(corrupt_generation_stops_signing, FinalityNetworkSetup)
{
    WAIT_LOCK(cs_main,lock);
    SetMockTime(base->GetBlockTime());
    GetPosEvMsg range;
    range.from = range.to = 1;
    Stage(range);
    BOOST_REQUIRE(Receive(lock,NetMsgType::POSEVSYNC,PosEncode(PosEvSync{})) == PosNetworkResult::VERIFIED);
    Stores().startup_synced = true;
    const auto first = Cert(*Add(Header(base))), second = Cert(*Add(Header(base)));
    PosConflictProof proof;
    proof.type = PosColdConflict::DUAL;
    proof.height = 1;
    proof.scope = first.parent;
    proof.citations = {{first.parent,first.block,first.cert,{}},{second.parent,second.block,second.cert,{}}};
    if (proof.citations[1].Key() < proof.citations[0].Key()) std::swap(proof.citations[0],proof.citations[1]);
    BOOST_REQUIRE(State().healthy);
    BOOST_REQUIRE(PosCanPropose(manager,*base));
    // One byte cannot decode as a generation.
    const auto row = std::make_pair(uint8_t{'G'},PosCompetition{1,proof.scope});
    BOOST_REQUIRE(Stores().db.Write(row,uint8_t{0}));
    BOOST_CHECK(Receive(lock,NetMsgType::POSCONFPRF,PosEncode(proof,genesis)) == PosNetworkResult::DROP);
    BOOST_CHECK(!State().healthy);
    BOOST_CHECK(!Stores().startup_synced);
    BOOST_CHECK(!PosCanPropose(manager,*base));
    // The failure stays latched even when the row can be read again.
    BOOST_REQUIRE(Stores().db.Erase(row));
    Stores().startup_synced = true;
    BOOST_CHECK(!State().healthy);
    BOOST_CHECK(!PosCanPropose(manager,*base));
    SetMockTime(0);
}

BOOST_FIXTURE_TEST_CASE(unavailable_scope_logged_once_per_tip, FinalityNetworkSetup)
{
    WAIT_LOCK(cs_main,lock);
    auto* parent = Add(Header(base));
    auto* first = Add(Header(parent));
    auto* second = Add(Header(parent));
    // The carried exclusion needs the committee after parent, which is missing.
    for (auto* tip : {first,second}) {
        Committee(tip);
        tip->pos_archived_pairs.emplace_back(keys[0].GetPubKey(),2);
    }
    manager.ActiveChain().SetTip(first);
    SetMockTime(first->GetBlockTime());
    GetPosEvMsg range;
    range.from = range.to = 1;
    Stage(range);
    BOOST_REQUIRE(Receive(lock,NetMsgType::POSEVSYNC,PosEncode(PosEvSync{})) == PosNetworkResult::VERIFIED);
    Stores().startup_synced = true;
    int lines = 0;
    {
        DebugLogHelper helper("missing carry committee",[&](const std::string* line) {
            if (line) ++lines;
            return false;
        });
        for (int i = 0; i < 3; ++i) BOOST_CHECK(!PosCanPropose(manager,*first));
        BOOST_CHECK_EQUAL(lines,1);
        manager.ActiveChain().SetTip(second);
        for (int i = 0; i < 3; ++i) BOOST_CHECK(!PosCanPropose(manager,*second));
        BOOST_CHECK_EQUAL(lines,2);
    }
    BOOST_CHECK(State().healthy);
    BOOST_CHECK(Stores().startup_synced);
    manager.ActiveChain().SetTip(base);
    SetMockTime(0);
}

BOOST_FIXTURE_TEST_CASE(replaced_admission_preserves_conflict, FinalityNetworkSetup)
{
    WAIT_LOCK(cs_main,lock);
    auto* old = Add(Header(base,uint256{43}));
    auto* current = Add(Header(base));
    auto& engine = Engine();
    const auto scope = engine.Scope(*base);
    BOOST_REQUIRE(engine.Certificate(scope,Cert(*old)));
    old->nStatus |= BLOCK_FAILED_VALID | BLOCK_FAILED_ANCHOR;
    // Failure flags alone do not establish Bitcoin replacement.
    BOOST_CHECK(engine.Decision(scope).Winner() == old->GetBlockHash());
    SetAnchorStandingJudgeForTesting([](const auto& refs) {
        return std::vector<AnchorStanding>(refs.size(),AnchorStanding::Stale);
    });
    {
        REVERSE_LOCK(lock);
        PosRefreshAnchors(manager);
    }
    BOOST_CHECK(!engine.Decision(scope).Winner());
    BOOST_REQUIRE(engine.Certificate(scope,Cert(*current)));
    auto d = engine.Decision(scope);
    BOOST_CHECK_EQUAL(d.conflict,0);
    BOOST_CHECK(d.Unresolved());
    BOOST_CHECK(d.Winner() == current->GetBlockHash());
    const auto proof = engine.Preferred(scope);
    BOOST_REQUIRE(proof);
    BOOST_CHECK(engine.VerifyConflict(scope,*proof));
    SetMainchainValidatedTipForTesting(uint256{43},12,uint256{43});
    d = engine.Decision(scope);
    BOOST_CHECK_EQUAL(d.conflict,0);
    BOOST_CHECK(d.candidates.count(old->GetBlockHash()));
}

BOOST_FIXTURE_TEST_CASE(sync_retained_conflict_and_share, FinalityNetworkSetup)
{
    WAIT_LOCK(cs_main,lock);
    const auto header = Header(base,uint256{43});
    auto* old = Add(header);
    const auto first = Cert(*old), second = Cert(*Add(Header(base)));
    old->nStatus |= BLOCK_FAILED_VALID | BLOCK_FAILED_ANCHOR;
    PosConflictProof proof;
    proof.type = PosColdConflict::DUAL;
    proof.height = 1;
    proof.scope = first.parent;
    proof.citations = {{first.parent,first.block,first.cert,{}},{second.parent,second.block,second.cert,{}}};
    if (proof.citations[1].Key() < proof.citations[0].Key()) std::swap(proof.citations[0],proof.citations[1]);
    Stage(GetPosConfMsg{1,proof.scope});
    PosConfSync page;
    page.rows = {proof};
    BOOST_CHECK(Receive(lock,NetMsgType::POSCONFSYNC,PosEncode(page,genesis)) == PosNetworkResult::VERIFIED);
    BOOST_CHECK(Engine().Decision(Engine().Scope(*base)).Unresolved());
    BOOST_CHECK_EQUAL(Stores().evidence.ProofCount(),1U);
    Stage(GetPosFSigsMsg{1,proof.scope});
    PosFSigSync shares;
    shares.rows = {Final(header)};
    BOOST_CHECK(Receive(lock,NetMsgType::POSFSIGSYNC,PosEncode(shares)) == PosNetworkResult::VERIFIED);
    BOOST_CHECK_EQUAL(State().shares,0U);
    BOOST_CHECK(!peer.fDisconnect);
}

BOOST_FIXTURE_TEST_CASE(duplicate_connected_certificate_exposes_leader, FinalityNetworkSetup)
{
    WAIT_LOCK(cs_main,lock);
    auto* b = Add(Header(base));
    const auto a = Cert(*b), variant = Cert(*b,1);
    // ConnectBlock admits the original without observing it on the wire.
    BOOST_REQUIRE(Engine().Certificate(Engine().Scope(*base),a));
    BOOST_REQUIRE(Receive(lock,NetMsgType::POSRNDCERT,PosEncode(variant)) == PosNetworkResult::VERIFIED);
    const auto leader = keys[0].GetPubKey();
    BOOST_REQUIRE(!Stores().evidence.Get({leader,1}));
    BOOST_REQUIRE(PosEncode(*Stores().certs.Best(a.block,0,0)) == PosEncode(a));
    BOOST_CHECK(Receive(lock,NetMsgType::POSRNDCERT,PosEncode(a)) == PosNetworkResult::VERIFIED);
    BOOST_CHECK(Engine().Scope(*base).excluded.count(leader));
    const auto record = Stores().evidence.Get({leader,1});
    BOOST_REQUIRE(record);
    BOOST_CHECK_EQUAL(int(record->type),5);
}

BOOST_FIXTURE_TEST_CASE(duplicate_connected_certificate_trimmed_does_not_abort, FinalityNetworkSetup)
{
    WAIT_LOCK(cs_main,lock);
    auto* b = Add(Header(base));
    const auto a = Cert(*b);
    BOOST_REQUIRE(Engine().Certificate(Engine().Scope(*base),a));
    b->set_stored();
    BOOST_REQUIRE(b->trim());
    BOOST_REQUIRE(b->trimmed());
    BOOST_CHECK(Receive(lock,NetMsgType::POSRNDCERT,PosEncode(a)) == PosNetworkResult::VERIFIED);
    BOOST_CHECK(!peer.fDisconnect);
}

BOOST_FIXTURE_TEST_CASE(retained_final_signature_defers_until_anchor_known, FinalityNetworkSetup)
{
    WAIT_LOCK(cs_main,lock);
    const auto a = Header(base,uint256{43}), b = Header(base);
    auto* old = Add(a);
    Add(b);
    const auto f = Final(a), g = Final(b);
    BOOST_REQUIRE(Receive(lock,NetMsgType::POSFINALSIG,PosEncode(f)) == PosNetworkResult::VERIFIED);
    old->nStatus |= BLOCK_FAILED_VALID | BLOCK_FAILED_ANCHOR;
    BOOST_CHECK(Engine().CheckFinal(f));
    BOOST_CHECK(Receive(lock,NetMsgType::POSFINALSIG,PosEncode(g)) == PosNetworkResult::DROP);
    BOOST_CHECK_EQUAL(State().deferred,1U);
    SetAnchorStandingJudgeForTesting([](const auto& refs) {
        return std::vector<AnchorStanding>(refs.size(),AnchorStanding::Standing);
    });
    {
        REVERSE_LOCK(lock);
        PosRefreshAnchors(manager);
    }
    BOOST_CHECK(Receive(lock,NetMsgType::POSFINALSIG,PosEncode(g)) == PosNetworkResult::VERIFIED);
    BOOST_CHECK(Stores().evidence.Get(Evidence(f,g).Identity()));
}

BOOST_FIXTURE_TEST_CASE(missing_block_prioritizes_proof_and_certificate, FinalityNetworkSetup)
{
    WAIT_LOCK(cs_main,lock);
    const auto header = Header(base);
    auto f = Final(header);
    for (int i = 0; i < 6; ++i)
        BOOST_CHECK(Receive(lock,NetMsgType::POSFINALSIG,PosEncode(f)) == PosNetworkResult::DROP);
    PosFinalProof proof;
    static_cast<PosFinalTarget&>(proof) = f;
    proof.chain.ancestor = f.block;
    proof.signers = {4,{7}};
    proof.sig = BlsAggregate({f.sig,Final(header,1).sig,Final(header,2).sig}).value();
    BOOST_CHECK(Receive(lock,NetMsgType::POSFINPROOF,PosEncode(proof)) == PosNetworkResult::DROP);
    CBlockIndex index(header);
    index.nHeight = 1;
    index.pprev = base;
    index.phashBlock = &f.block;
    auto cert = Cert(index);
    BOOST_CHECK(Receive(lock,NetMsgType::POSRNDCERT,PosEncode(cert)) == PosNetworkResult::DROP);
    Add(header);
    SetMockTime(base->GetBlockTime());
    {
        REVERSE_LOCK(lock);
        PosSyncFinality(manager,*m_node.connman,peer,false);
    }
    SetMockTime(0);
    BOOST_CHECK(Stores().final.Get(f.block));
    BOOST_CHECK(Stores().certs.Best(f.block,0,0));
    BOOST_CHECK(Receive(lock,NetMsgType::POSRNDCERT,PosEncode(cert)) == PosNetworkResult::VERIFIED);
    BOOST_CHECK(Receive(lock,NetMsgType::POSFINALSIG,PosEncode(f)) == PosNetworkResult::VERIFIED);
    f.sig.back() ^= 1;
    BOOST_CHECK(Receive(lock,NetMsgType::POSFINALSIG,PosEncode(f)) == PosNetworkResult::BAD_SIGNATURE);
    cert.cert.agg_sig.back() ^= 1;
    BOOST_CHECK(Receive(lock,NetMsgType::POSRNDCERT,PosEncode(cert)) == PosNetworkResult::BAD_SIGNATURE);
}

BOOST_FIXTURE_TEST_CASE(released_final_votes_are_not_evidence, FinalityNetworkSetup)
{
    // A member that voted for the losing branch votes for the winning one once
    // the conflict is settled. The pair must not exclude it.
    WAIT_LOCK(cs_main,lock);
    const auto comparable = [](const auto&,const auto&) {
        return PosFinalityJournal::AnchorVerdict{PosFinalityJournal::Standing::STANDING,PosAnchorRelation::COMPARABLE};
    };
    const auto lost = Header(base), first = Header(base);
    Add(lost);
    auto* parent = Add(first);
    Committee(parent);
    auto result = [&](uint32_t anchor) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        auto header = Header(parent);
        header.m_anchor_height = anchor;
        Add(header);
        return Engine().Evidence(Engine().Scope(*parent),Evidence(Final(lost),Final(header)),comparable,{},{},0,true);
    };
    BOOST_CHECK(result(12) == PosEvidenceResult::Accepted);
    BOOST_CHECK(result(13) == PosEvidenceResult::Accepted);
    BOOST_CHECK(result(14) == PosEvidenceResult::Released);
    // Branches that diverge below the activation keep the earlier rule.
    const int activation = g_pos_conflict_height;
    g_pos_conflict_height = base->nHeight+2;
    BOOST_CHECK(result(14) == PosEvidenceResult::Accepted);
    g_pos_conflict_height = base->nHeight+1;
    BOOST_CHECK(result(15) == PosEvidenceResult::Released);
    g_pos_conflict_height = activation;

    // A peer that kept such a pair is not at fault. The pair is not stored. A
    // malformed one is still a fault.
    auto header = Header(parent);
    header.m_anchor_height = 14;
    Add(header);
    const auto pair = Evidence(Final(lost),Final(header));
    auto& chain = manager.ActiveChain();
    chain.SetTip(parent);
    const auto receive = [&](const PosEvidenceRecord& e) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        Stage(GetPosEvMsg{2,2});
        PosEvSync page;
        page.rows = {e};
        return Receive(lock,NetMsgType::POSEVSYNC,PosEncode(page));
    };
    BOOST_CHECK(receive(pair) == PosNetworkResult::VERIFIED);
    BOOST_CHECK(!peer.fDisconnect);
    BOOST_CHECK(!Stores().evidence.Get(pair.Identity()));
    auto wrong = Final(header);
    wrong.sig.back() ^= 1;
    BOOST_CHECK(receive(Evidence(Final(lost),wrong)) == PosNetworkResult::BAD_SIGNATURE);
    BOOST_CHECK(peer.fDisconnect);
    chain.SetTip(base);
}

BOOST_FIXTURE_TEST_CASE(sync_evidence_verifies_nonidentical_representatives, FinalityNetworkSetup)
{
    WAIT_LOCK(cs_main,lock);
    const auto a = Header(base), b = Header(base);
    Add(a);
    auto* rival = Add(b);
    const auto f = Final(a), g = Final(b);
    const auto saved = Evidence(f,g);
    BOOST_REQUIRE(Engine().Evidence(Engine().Scope(*base),saved,[](const auto&,const auto&) {
        return PosFinalityJournal::AnchorVerdict{PosFinalityJournal::Standing::STANDING,PosAnchorRelation::COMPARABLE};
    }) == PosEvidenceResult::Accepted);
    auto invalid = saved;
    for (int i = 1; i <= 255 && !(saved.Id() < invalid.Id()); ++i) {
        auto incorrect = g;
        incorrect.sig.back() ^= i;
        invalid = Evidence(f,incorrect);
    }
    BOOST_REQUIRE(saved.Id() < invalid.Id());
    BOOST_CHECK(Receive(lock,NetMsgType::POSEVIDENCE,PosEncode(invalid)) == PosNetworkResult::DROP);
    BOOST_CHECK(!peer.fDisconnect);
    Stage(GetPosEvMsg{1,1});
    PosEvSync page;
    page.rows = {invalid};
    BOOST_CHECK(Receive(lock,NetMsgType::POSEVSYNC,PosEncode(page)) == PosNetworkResult::BAD_SIGNATURE);
    BOOST_CHECK(peer.fDisconnect);
    BOOST_REQUIRE(Stores().evidence.Get(saved.Identity()));
    BOOST_CHECK(Stores().evidence.Get(saved.Identity())->Id() == saved.Id());
    peer.fDisconnect = false;
    PosConflictProof proof;
    proof.height = 1;
    proof.scope = base->GetBlockHash();
    proof.type = PosColdConflict::VOID_PROOF;
    const auto m = Cert(*rival);
    proof.citations = {{m.parent,m.block,m.cert,{}}};
    proof.refs = {PosEvidenceRefHash(saved.staker,saved.height)};
    proof.records = {invalid};
    BOOST_CHECK(Receive(lock,NetMsgType::POSCONFPRF,PosEncode(proof)) == PosNetworkResult::BAD_SIGNATURE);
    BOOST_CHECK(Stores().evidence.Get(saved.Identity())->Id() == saved.Id());
}

BOOST_FIXTURE_TEST_CASE(deferred_equivocation_capacity_holds_share_and_walk, FinalityNetworkSetup)
{
    WAIT_LOCK(cs_main,lock);
    auto a = Header(base), b = Header(base,uint256{43});
    Add(a);
    Add(b);
    auto f = Final(a), g = Final(b);
    BOOST_REQUIRE(Receive(lock,NetMsgType::POSFINALSIG,PosEncode(f)) == PosNetworkResult::VERIFIED);
    Access::FillDeferred(manager);
    BOOST_CHECK(Receive(lock,NetMsgType::POSFINALSIG,PosEncode(g)) == PosNetworkResult::DROP);
    const PosCompetition scope{1,base->GetBlockHash()};
    const auto key = std::make_pair(uint8_t{'S'},std::make_pair(scope,std::make_pair(g.block,keys[0].GetPubKey())));
    BOOST_CHECK(!Stores().db.Exists(key));
    BOOST_CHECK_EQUAL(State().deferred,256U);
    Stage(GetPosFSigsMsg{1,scope.second});
    PosFSigSync shares;
    shares.rows = {g};
    BOOST_CHECK(Receive(lock,NetMsgType::POSFSIGSYNC,PosEncode(shares)) == PosNetworkResult::VERIFIED);
    BOOST_CHECK(!peer.fDisconnect);
    BOOST_CHECK_EQUAL(State().shares,1U);
    BOOST_CHECK(!Stores().db.Exists(key));
    Stage(GetPosEvMsg{1,1});
    PosEvSync evidence;
    evidence.rows = {Evidence(f,g)};
    BOOST_CHECK(Receive(lock,NetMsgType::POSEVSYNC,PosEncode(evidence)) == PosNetworkResult::VERIFIED);
    BOOST_CHECK_EQUAL(State().evidence,1U);
    BOOST_CHECK(!peer.fDisconnect);
}

BOOST_FIXTURE_TEST_CASE(sync_invalid_share_and_conflict_disconnect, FinalityNetworkSetup)
{
    WAIT_LOCK(cs_main,lock);
    const auto header = Header(base);
    auto* b = Add(header);
    auto f = Final(header);
    ++f.epoch;
    Stage(GetPosFSigsMsg{1,base->GetBlockHash()});
    PosFSigSync shares;
    shares.rows = {f};
    BOOST_CHECK(Receive(lock,NetMsgType::POSFSIGSYNC,PosEncode(shares)) == PosNetworkResult::DROP);
    BOOST_CHECK(peer.fDisconnect);
    peer.fDisconnect = false;
    const auto m = Cert(*b);
    PosConflictProof proof;
    proof.height = 1;
    proof.scope = base->GetBlockHash();
    proof.type = PosColdConflict::VOID_PROOF;
    proof.citations = {{m.parent,m.block,m.cert,{}}};
    proof.refs = {PosEvidenceRefHash(keys[0].GetPubKey(),1)};
    Stage(GetPosConfMsg{1,proof.scope});
    PosConfSync page;
    page.rows = {proof};
    BOOST_CHECK(Receive(lock,NetMsgType::POSCONFSYNC,PosEncode(page,genesis)) == PosNetworkResult::DROP);
    BOOST_CHECK(peer.fDisconnect);
}

BOOST_FIXTURE_TEST_CASE(sync_capacity_capped_conflict_completes, FinalityNetworkSetup)
{
    WAIT_LOCK(cs_main,lock);
    const auto first = Cert(*Add(Header(base)));
    std::map<uint256,PosConflictProof> proofs;
    for (int i = 0; i < 5; ++i) {
        const auto second = Cert(*Add(Header(base)));
        PosConflictProof p;
        p.type = PosColdConflict::DUAL;
        p.height = 1;
        p.scope = first.parent;
        p.citations = {{first.parent,first.block,first.cert,{}},{second.parent,second.block,second.cert,{}}};
        if (p.citations[1].Key() < p.citations[0].Key()) std::swap(p.citations[0],p.citations[1]);
        proofs.emplace(p.Key(genesis).second,p);
    }
    const auto scope = Engine().Scope(*base);
    for (auto it = proofs.begin(); it != std::prev(proofs.end()); ++it)
        BOOST_REQUIRE(Engine().Conflict(scope,it->second));
    const auto& capped = proofs.rbegin()->second;
    BOOST_REQUIRE(Engine().VerifyConflict(scope,capped));
    BOOST_REQUIRE(!Engine().Conflict(scope,capped));
    Stage(GetPosConfMsg{1,capped.scope});
    PosConfSync page;
    page.rows = {capped};
    BOOST_CHECK(Receive(lock,NetMsgType::POSCONFSYNC,PosEncode(page,genesis)) == PosNetworkResult::VERIFIED);
    BOOST_CHECK(!peer.fDisconnect);
    BOOST_CHECK_EQUAL(Stores().evidence.ProofCount(),4U);
}

BOOST_FIXTURE_TEST_CASE(deferred_incomparable_shares_recovered, FinalityNetworkSetup)
{
    WAIT_LOCK(cs_main,lock);
    const auto a = Header(base), b = Header(base,uint256{43});
    Add(a);
    Add(b);
    const auto f = Final(a), g = Final(b);
    BOOST_REQUIRE(Receive(lock,NetMsgType::POSFINALSIG,PosEncode(f)) == PosNetworkResult::VERIFIED);
    BOOST_CHECK(Receive(lock,NetMsgType::POSFINALSIG,PosEncode(g)) == PosNetworkResult::DROP);
    BOOST_REQUIRE_EQUAL(State().deferred,1U);
    const auto row = std::make_pair(uint8_t{'S'},std::make_pair(PosCompetition{1,g.parent},std::make_pair(g.block,keys[0].GetPubKey())));
    BOOST_CHECK(!Stores().db.Exists(row));
    SetAnchorStandingJudgeForTesting([](const auto& refs) {
        return std::vector<AnchorStanding>(refs.size(),AnchorStanding::Stale);
    });
    SetMockTime(base->GetBlockTime());
    now += 1000;
    {
        REVERSE_LOCK(lock);
        PosRefreshAnchors(manager);
        PosSyncFinality(manager,*m_node.connman,peer,false);
    }
    BOOST_CHECK_EQUAL(State().deferred,0U);
    BOOST_CHECK(Stores().db.Exists(row));
    BOOST_CHECK(!Stores().evidence.Get(Evidence(f,g).Identity()));
    SetMockTime(0);
}

BOOST_FIXTURE_TEST_CASE(incomplete_anchors_keep_ordinary_rounds_running, FinalityNetworkSetup)
{
    WAIT_LOCK(cs_main,lock);
    auto* tip = Add(Header(base,uint256{43}));
    Committee(tip);
    manager.ActiveChain().SetTip(tip);
    SetMockTime(tip->GetBlockTime());
    Stage(GetPosEvMsg{1,1});
    BOOST_REQUIRE(Receive(lock,NetMsgType::POSEVSYNC,PosEncode(PosEvSync{})) == PosNetworkResult::VERIFIED);
    Stores().startup_synced = true;
    BOOST_REQUIRE(PosCurrentFork(manager,{},nullptr,true).incomplete);
    {
        REVERSE_LOCK(lock);
        BOOST_CHECK(PosDriveFinality(manager,m_node.connman.get(),{}));
        SetMainchainValidatedTipForTesting({},-1,{});
        BOOST_CHECK(PosDriveFinality(manager,m_node.connman.get(),{}));
    }
    manager.ActiveChain().SetTip(base);
    SetMockTime(0);
}

BOOST_FIXTURE_TEST_CASE(sync_pool_drop_completes_share_row, FinalityNetworkSetup)
{
    WAIT_LOCK(cs_main,lock);
    auto* p = base;
    for (int i = 0; i < 16; ++i) {
        auto header = Header(p);
        p = Add(header);
        BOOST_REQUIRE(Engine().Signature(Final(header)));
        Committee(p);
    }
    const auto header = Header(p);
    Add(header);
    auto f = Final(header);
    Stage(GetPosFSigsMsg{17,p->GetBlockHash()});
    PosFSigSync page;
    page.rows = {f};
    BOOST_CHECK(Receive(lock,NetMsgType::POSFSIGSYNC,PosEncode(page)) == PosNetworkResult::VERIFIED);
    BOOST_CHECK(!peer.fDisconnect);
    BOOST_CHECK_EQUAL(State().shares,0U);
    BOOST_CHECK(!Stores().db.Exists(std::make_pair(uint8_t{'S'},std::make_pair(PosCompetition{17,f.parent},std::make_pair(f.block,keys[0].GetPubKey())))));
}

BOOST_FIXTURE_TEST_CASE(revote_settle_window_and_full_ballot_pool, FinalityNetworkSetup)
{
    WAIT_LOCK(cs_main,lock);
    auto* a = Add(Header(base));
    auto* b = Add(Header(base));
    auto& engine = Engine();
    auto scope = engine.Scope(*base);
    BOOST_REQUIRE(engine.Certificate(scope,Cert(*a)));
    BOOST_REQUIRE(engine.Certificate(scope,Cert(*b)));
    scope = engine.Scope(*base);
    BOOST_REQUIRE(engine.Decision(scope).Unresolved());
    auto proof = engine.Preferred(scope);
    BOOST_REQUIRE(proof);
    engine.Resynced(now);
    auto& clock = Access::Clock(manager,scope,now);
    BOOST_REQUIRE(!clock.running);
    PosRevoteNomination n;
    static_cast<PosRevote&>(n) = {1,scope.key.second,1,clock.initial_round,a->GetBlockHash(),proof->Key(genesis).second};
    n.member = scope.Leader(genesis,n.gen,n.round);
    n.vr = -1;
    BOOST_REQUIRE(keys[n.member].Sign(PosRevoteNominateDigest(genesis,n.height,n.scope,n.gen,n.round,n.block,n.vr,n.root),n.sig));
    BOOST_CHECK(Access::Revote(manager,NetMsgType::POSREVNOM,PosEncode(n),now));
    PosRevoteVote vote;
    static_cast<PosRevote&>(vote) = n;
    vote.member = 0;
    vote.sig = BlsSignIn(BlsDomain::REVOTE_PREVOTE,Material(0),PosRevotePrevoteDigest(genesis,vote.height,vote.scope,vote.gen,vote.round,vote.block,vote.root)).value();
    BOOST_CHECK(Access::Revote(manager,NetMsgType::POSREVPREV,PosEncode(vote),now));
    vote.sig = BlsSignIn(BlsDomain::REVOTE_PRECOMMIT,Material(0),PosRevotePrecommitDigest(genesis,vote.height,vote.scope,vote.gen,vote.round,vote.block,vote.root)).value();
    BOOST_CHECK(Access::Revote(manager,NetMsgType::POSREVPREC,PosEncode(vote),now));
    now = clock.start;
    BOOST_REQUIRE(Access::Clock(manager,scope,now).running);
    Access::FillRounds(manager,n);
    BOOST_REQUIRE_EQUAL(State().rounds,128U);
    PosRevotePolka polka;
    static_cast<PosRevote&>(polka) = n;
    polka.round += 2;
    polka.signers = {4,{7}};
    std::vector<PosBytes> shares;
    for (int i = 0; i < 3; ++i) shares.push_back(BlsSignIn(BlsDomain::REVOTE_PREVOTE,Material(i),
        PosRevotePrevoteDigest(genesis,polka.height,polka.scope,polka.gen,polka.round,polka.block,polka.root)).value());
    polka.sig = BlsAggregate(shares).value();
    BOOST_CHECK(Access::Revote(manager,NetMsgType::POSREVPOLKA,PosEncode(polka),now));
    BOOST_CHECK_EQUAL(State().rounds,128U);
    BOOST_CHECK_EQUAL(clock.schedule.At(now).round,polka.round);
}

BOOST_FIXTURE_TEST_CASE(rival_restore_without_active_tip_change, FinalityNetworkSetup)
{
    WAIT_LOCK(cs_main,lock);
    auto header = Header(base);
    auto f = Final(header);
    PosFinalityEntry e;
    e.staker = keys[0].GetPubKey();
    e.height = f.height;
    e.block = f.block;
    e.parent = e.scope = f.parent;
    e.bytes = PosEncode(f);
    BOOST_REQUIRE(Stores().db.Write(std::make_pair(std::make_pair(uint8_t{'L'},e.staker),e.block),e));
    BOOST_REQUIRE(PosRestoreFinality(manager));
    BOOST_REQUIRE(State().restore_pending);
    Add(header);
    SetMockTime(base->GetBlockTime());
    now += 1000;
    {
        REVERSE_LOCK(lock);
        PosSyncFinality(manager,*m_node.connman,peer,false);
    }
    BOOST_CHECK(!State().restore_pending);
    BOOST_CHECK(manager.ActiveChain().Tip() == base);
    BOOST_CHECK(Stores().db.Exists(std::make_pair(uint8_t{'S'},std::make_pair(PosCompetition{1,e.scope},std::make_pair(e.block,e.staker)))));
    Access::PrimeSignatureIndex(manager);
    BOOST_REQUIRE(PosRestoreFinality(manager));
    BOOST_CHECK(State().signed_blocks);
    SetMockTime(0);
}

BOOST_FIXTURE_TEST_CASE(peer_header_prefix_and_body_resume, RegTestingSetup)
{
    auto& manager = *m_node.chainman;
    auto& peers = *m_node.peerman;
    auto* genesis_index = WITH_LOCK(cs_main, return manager.ActiveChain().Tip());
    CNode peer{23,NODE_NETWORK,nullptr,CAddress{},0,0,CAddress{},"",ConnectionType::OUTBOUND_FULL_RELAY,false};
    peer.m_permissionFlags = NetPermissionFlags::Download;
    peers.InitializeNode(&peer);
    struct Restore {
        ChainstateManager& manager;
        PeerManager& peers;
        CNode& peer;
        CBlockIndex* original;
        decltype(CaptureMessage) capture{CaptureMessage};
        bool pos{g_con_pos}, vrf{g_pos_vrf}, public_committee{g_pos_public_committee}, bls{g_pos_bls};
        bool heights{g_con_blockheightinheader}, signed_blocks{g_signed_blocks};
        int activation{g_pos_finality_height}, size{g_pos_committee_size};
        ~Restore()
        {
            CaptureMessage = capture;
            gArgs.ForceSetArg("-capturemessages","0");
            peers.FinalizeNode(peer);
            LOCK(cs_main);
            manager.ActiveChainstate().m_chain.SetTip(original);
            g_con_pos = pos;
            g_pos_vrf = vrf;
            g_pos_public_committee = public_committee;
            g_pos_bls = bls;
            g_con_blockheightinheader = heights;
            g_signed_blocks = signed_blocks;
            g_pos_finality_height = activation;
            g_pos_committee_size = size;
        }
    } restore{manager,peers,peer,genesis_index};
    const CNetMsgMaker make(PROTOCOL_VERSION);
    auto deliver = [&](const auto& msg) {
        CDataStream data(msg.data,SER_NETWORK,PROTOCOL_VERSION);
        std::atomic<bool> interrupt{false};
        peers.ProcessMessage(peer,msg.m_type,data,std::chrono::microseconds{0},interrupt);
    };
    const uint64_t services = NODE_NETWORK | NODE_WITNESS;
    deliver(make.Make(NetMsgType::VERSION,PROTOCOL_VERSION,services,GetTime(),services,CService{}));
    deliver(make.Make(NetMsgType::VERACK));
    BOOST_REQUIRE(peer.fSuccessfullyConnected);
    g_con_pos = g_pos_vrf = g_pos_public_committee = g_pos_bls = g_con_blockheightinheader = g_signed_blocks = true;
    g_pos_finality_height = 2;
    BOOST_CHECK_NO_THROW(deliver(make.Make(NetMsgType::GETPOSHDRS,uint8_t{0})));
    BOOST_CHECK(!peer.fDisconnect);
    g_pos_finality_height = 1;
    g_pos_committee_size = 4;
    CKey leader;
    leader.MakeNewKey(true);
    PosRoundCert cert;
    cert.bitfield = {1};
    cert.agg_sig.resize(96);
    cert.seats = 1;
    BOOST_REQUIRE(leader.Sign(uint256::ONE,cert.leader_sig));
    std::vector<CBlock> headers;
    uint256 prev = genesis_index->GetBlockHash();
    for (int h = 1; h <= 720; ++h) {
        auto& b = headers.emplace_back();
        b.nVersion = 0x20000000;
        b.hashPrevBlock = prev;
        b.nTime = genesis_index->nTime + 60*h;
        b.block_height = h;
        b.proof.challenge = BuildPosBlsChallenge(leader.GetPubKey());
        b.proof.solution = EncodePosRoundCertSolution(cert);
        prev = b.GetHash();
    }
    std::vector<CInv> requests;
    std::vector<uint256> locators;
    std::vector<CBlock> response;
    gArgs.ForceSetArg("-capturemessages","1");
    CaptureMessage = [&](const CAddress&, const std::string& command, Span<const unsigned char> bytes, bool incoming) {
        if (incoming) return;
        CDataStream data(bytes,SER_NETWORK,PROTOCOL_VERSION);
        if (command == NetMsgType::GETDATA) data >> requests;
        if (command == NetMsgType::GETPOSHDRS) {
            BOOST_CHECK_LE(bytes.size(),560U);
            const auto request = PosDecode<GetPosHdrsMsg>(bytes);
            BOOST_REQUIRE(!request.locator.empty());
            BOOST_CHECK_LE(request.locator.size(),16U);
            BOOST_CHECK(request.stop.IsNull());
            locators.push_back(request.locator.front());
        }
        if (command == NetMsgType::HEADERS) data >> response;
    };
    auto send = [&] {
        LOCK(peer.cs_sendProcessing);
        peers.SendMessages(&peer);
    };
    BlockValidationState missing;
    BOOST_CHECK(!manager.ProcessNewBlockHeaders({headers.front()},missing,Params(),nullptr));
    BOOST_REQUIRE_EQUAL(missing.GetRejectReason(),"pos-header-needs-body");
    deliver(make.Make(NetMsgType::HEADERS,std::vector<CBlock>(headers.begin(),headers.begin()+200)));
    send();
    CNodeStateStats stats;
    BOOST_REQUIRE(peers.GetNodeStateStats(peer.GetId(),stats));
    BOOST_REQUIRE_EQUAL(stats.vHeightInFlight.size(),1U);
    BOOST_CHECK_EQUAL(stats.vHeightInFlight.front(),1);
    BOOST_REQUIRE_EQUAL(requests.size(),1U);
    BOOST_CHECK(requests.front().hash == headers.front().GetHash());
    // Supply the connected index without running a producer.
    {
        LOCK(cs_main);
        auto* first = manager.m_blockman.AddToBlockIndex(headers.front());
        first->RaiseValidity(BLOCK_VALID_SCRIPTS);
        manager.ActiveChainstate().m_chain.SetTip(first);
    }
    locators.clear();
    send();
    BOOST_REQUIRE(!locators.empty());
    BOOST_CHECK(locators.back() == headers.front().GetHash());
    {
        LOCK(cs_main);
        CBlockIndex* last = nullptr;
        for (const auto& h : headers) last = manager.m_blockman.AddToBlockIndex(h);
        manager.ActiveChainstate().m_chain.SetTip(last);
    }
    g_pos_finality_height = 201;
    prev = genesis_index->GetBlockHash();
    int height = 0;
    while (height < 720) {
        response.clear();
        const auto command = height >= 200 ? NetMsgType::GETPOSHDRS : NetMsgType::GETHEADERS;
        deliver(make.Make(command,CBlockLocator({prev}),uint256{}));
        BOOST_REQUIRE(!response.empty());
        if (!height) BOOST_CHECK_EQUAL(response.size(),200U);
        else {
            BOOST_CHECK_LE(response.size(),144U);
            BOOST_CHECK_LE(GetSerializeSize(response,PROTOCOL_VERSION),100U*1024);
        }
        BOOST_CHECK(response.front().hashPrevBlock == prev);
        height += response.size();
        prev = response.back().GetHash();
        BOOST_REQUIRE_EQUAL(response.back().block_height,uint32_t(height));
    }
    BOOST_CHECK_EQUAL(height,720);

    // An assembled rival can leave the active chain before its
    // certificate reaches a peer that needs its block for a revote.
    CBlock rival = headers.back();
    ++rival.nTime;
    {
        LOCK(cs_main);
        auto* side = manager.m_blockman.AddToBlockIndex(rival);
        side->RaiseValidity(BLOCK_VALID_SCRIPTS);
    }
    response.clear();
    deliver(make.Make(NetMsgType::GETPOSHDRS,CBlockLocator({rival.hashPrevBlock}),rival.GetHash()));
    BOOST_REQUIRE_EQUAL(response.size(),1U);
    BOOST_CHECK(response.front().GetHash() == rival.GetHash());
}

// From the finality height a header's certificate is checked before the
// parent chain daemon is asked about the header's anchor (rule R3): a header
// no committee certified is refused for its certificate and costs no round
// trip to the daemon, which runs under cs_main. Below the finality height the
// anchor is checked among the other header checks, before any certificate.
BOOST_FIXTURE_TEST_CASE(certificate_checked_before_the_anchor_is_asked, RegTestingSetup)
{
    auto& manager = *m_node.chainman;
    struct Restore {
        bool pos{g_con_pos}, vrf{g_pos_vrf}, public_committee{g_pos_public_committee}, bls{g_pos_bls};
        bool heights{g_con_blockheightinheader}, signed_blocks{g_signed_blocks};
        bool anchor{g_con_bitcoin_anchor}, validate{g_validate_anchor};
        int activation{g_pos_finality_height}, size{g_pos_committee_size}, round_certs{g_pos_round_certs_height};
        Consensus::Params& consensus{const_cast<Consensus::Params&>(Params().GetConsensus())};
        uint32_t sig_size{consensus.max_block_signature_size};
        ~Restore()
        {
            consensus.max_block_signature_size = sig_size;
            g_pos_round_certs_height = round_certs;
            g_con_pos = pos;
            g_pos_vrf = vrf;
            g_pos_public_committee = public_committee;
            g_pos_bls = bls;
            g_con_blockheightinheader = heights;
            g_signed_blocks = signed_blocks;
            g_con_bitcoin_anchor = anchor;
            g_validate_anchor = validate;
            g_pos_finality_height = activation;
            g_pos_committee_size = size;
            gArgs.ForceSetArg("-mainchainrpcport", "1");
        }
    } restore;
    g_con_pos = g_pos_vrf = g_pos_public_committee = g_pos_bls = g_con_blockheightinheader = g_signed_blocks = true;
    g_con_bitcoin_anchor = g_validate_anchor = true;
    g_pos_committee_size = 4;
    g_pos_round_certs_height = 1;
    // Room for a certificate, as a chain started with BLS committees has.
    restore.consensus.max_block_signature_size = 300 * MAX_POS_AGG_COMMITTEE_SIZE + 2000;
    // A daemon nobody answers at: every call fails at once, and is counted.
    gArgs.ForceSetArg("-mainchainrpchost", "127.0.0.1");
    gArgs.ForceSetArg("-mainchainrpcport", "1");
    gArgs.ForceSetArg("-mainchainrpcuser", "testuser");
    gArgs.ForceSetArg("-mainchainrpcpassword", "testpass");

    const CBlockIndex* genesis = WITH_LOCK(cs_main, return manager.ActiveChain().Tip());
    CKey leader;
    leader.MakeNewKey(true);
    CBlock header;
    header.nVersion = 0x20000000;
    header.hashPrevBlock = genesis->GetBlockHash();
    header.nTime = genesis->nTime + 60;
    header.block_height = 1;
    header.proof.challenge = BuildPosBlsChallenge(leader.GetPubKey());
    header.m_anchor_height = genesis->m_anchor_height + 1;
    header.m_anchor_hash = uint256S("ab");
    // The leader signs the header (the certificate is outside its hash); no
    // committee has certified it.
    PosRoundCert cert;
    cert.bitfield = {1};
    cert.agg_sig.resize(96);
    cert.seats = 1;
    BOOST_REQUIRE(leader.Sign(header.GetHash(), cert.leader_sig));
    header.proof.solution = EncodePosRoundCertSolution(cert);

    // At the finality height: refused for the certificate, the daemon not asked.
    g_pos_finality_height = 1;
    uint64_t calls = GetMainchainRPCCallCount();
    BlockValidationState state;
    BOOST_CHECK(!manager.ProcessNewBlockHeaders({header}, state, Params(), nullptr));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "pos-header-needs-body");
    BOOST_CHECK_EQUAL(GetMainchainRPCCallCount(), calls);

    // Below the finality height: the anchor is asked about, as before.
    g_pos_finality_height = 100;
    calls = GetMainchainRPCCallCount();
    state = BlockValidationState();
    BOOST_CHECK(!manager.ProcessNewBlockHeaders({header}, state, Params(), nullptr));
    BOOST_CHECK_EQUAL(state.GetRejectReason(), "anchor-unverifiable");
    BOOST_CHECK_GT(GetMainchainRPCCallCount(), calls);
    // Nothing of it was kept as a verdict on the header.
    BOOST_CHECK(WITH_LOCK(cs_main, return manager.m_blockman.LookupBlockIndex(header.GetHash())) == nullptr);
}

BOOST_AUTO_TEST_CASE(saturated_header_windows)
{
    PosHeaderFailures failures;
    for (int i = 0; i < 2048; ++i) failures.Failed(ToString(i),ToString(i),0);
    for (int i = 1; i < 10; ++i) failures.Failed("0","0",i);
    BOOST_CHECK(!failures.Allow("0","outside",10));
    BOOST_CHECK(!failures.Allow("outside","0",10));
    BOOST_CHECK(failures.Allow("outside","outside",10));
    for (int i = 0; i < 10; ++i) failures.Failed("outside","outside",20);
    BOOST_CHECK(!failures.Allow("outside","unseen",21));
    BOOST_CHECK(!failures.Allow("unseen","outside",21));
    BOOST_CHECK(!failures.Allow("0","unseen",21));
    for (int i = 0; i < 10; ++i) failures.Failed("outside","outside",10020);
    BOOST_CHECK(!failures.Allow("outside","outside",10021));
}

BOOST_AUTO_TEST_CASE(migrate_flat_committees)
{
    PosRoundCommitteeRecord c;
    block.proof.solution = EncodePosRoundCertSolution(Ordinary(hashes[0],block.GetHash()));
    BOOST_REQUIRE_EQUAL(Verify(&c),1);
    PosRecordRoundCommittee(c);
    BOOST_REQUIRE(PosRoundCommitteesFlush(-1,nullptr));
    PosRoundCommitteesResetForTesting();
    BOOST_REQUIRE_EQUAL(PosRoundCommitteesCount(),1U);
    auto stores = std::make_shared<PosFinalityStores>(gArgs.GetDataDirNet() / "migration",genesis);
    const auto row = std::make_pair(uint8_t{'K'},c.parent);
    BOOST_REQUIRE(stores->db.Write(row,uint8_t{0}));
    BOOST_CHECK_NO_THROW(PosUseCommitteeHistory(stores));
    BOOST_REQUIRE(stores->db.Erase(row));
    PosUseCommitteeHistory(stores);
    BOOST_REQUIRE_EQUAL(PosRoundCommitteesCount(),1U);
    BOOST_REQUIRE(stores->Committee(c.parent));
    BOOST_CHECK(stores->Committee(c.parent)->identities == c.identities);
}

BOOST_AUTO_TEST_CASE(missing_protected_evidence)
{
    PosFinalityStores stores(gArgs.GetDataDirNet() / "broken",genesis);
    const auto e = Evidence(1);
    BOOST_REQUIRE(stores.evidence.Put(e));
    PosConflictProof p;
    p.height = p.type = 1;
    p.citations.push_back({hashes[0],hashes[1],Ordinary(hashes[0],hashes[1]),{}});
    p.refs.push_back(PosEvidenceRefHash(e.staker,1));
    PosRoundCommitteeRecord c;
    c.height = c.quorum = 1;
    c.seats = {1};
    c.identities = {e.staker};
    BOOST_REQUIRE(stores.evidence.Admit(p,[](const auto&){return true;},c,{}));
    BOOST_REQUIRE(stores.db.Erase(std::make_pair(uint8_t{'E'},e.Identity())));
    BOOST_CHECK_THROW(PosEvidenceAndConflictStore(stores.db,genesis),dbwrapper_error);
}

BOOST_AUTO_TEST_CASE(header_walk_and_failure_windows)
{
    for (const int activation_height : {1, 145, 201, 512}) {
        for (const size_t size : {400U, 1500U}) {
            int next = 1;
            while (next <= 1100) {
                PosHeaderBudget outbound, inbound;
                const int first = next;
                while (next <= 1100 && next-first < 512 && outbound.Append(next >= activation_height,size)) {
                    BOOST_REQUIRE(inbound.Append(next >= activation_height,size));
                    ++next;
                }
                BOOST_REQUIRE_GT(next,first);
                if (next > activation_height) {
                    BOOST_CHECK_LE(next-first,144);
                    BOOST_CHECK_LE((next-first)*size+1,100U*1024);
                }
            }
        }
    }
    BOOST_CHECK(PosUsePlainHeaders(1));
    BOOST_CHECK(!PosUsePlainHeaders(1,false));
    BOOST_CHECK(!PosUsePlainHeaders(0));
    index[1].RaiseValidity(BLOCK_VALID_TRANSACTIONS);
    index[1].nStatus |= BLOCK_HAVE_DATA;
    BOOST_CHECK(!PosHeaderParentReady(index[1]));
    index[1].nStatus |= BLOCK_POS_ARCHIVES;
    BOOST_CHECK(PosHeaderParentReady(index[1]));
    index[1].nStatus |= BLOCK_FAILED_VALID;
    BOOST_CHECK(!PosHeaderParentReady(index[1]));
    PosHeaderBudget receive;
    for (unsigned i = 0; i < 512; ++i) BOOST_CHECK_EQUAL(receive.Append(true,400),i < 144);
    PosHeaderFailures failures;
    for (int i = 0; i < 10; ++i) {
        BOOST_REQUIRE(failures.Allow("a","group",i));
        failures.Failed("a","group",i);
    }
    BOOST_CHECK(!failures.Allow("a","other",9999));
    BOOST_CHECK(!failures.Allow("b","group",9999));
    BOOST_CHECK(failures.Allow("b","other",9999));
    BOOST_CHECK(failures.Allow("a","group",10000));
    auto cert = Ordinary(hashes[0],block.GetHash());
    block.proof.solution = EncodePosRoundCertSolution(cert);
    PosRoundCommitteeRecord c;
    BOOST_REQUIRE_EQUAL(Verify(&c),1);
    BlockValidationState missing, valid, invalid, no_committee;
    BOOST_CHECK(!PosCheckFinalHeader(block,index[0],c,genesis,missing));
    BOOST_CHECK_EQUAL(missing.GetRejectReason(),"pos-header-needs-body");
    index[0].RaiseValidity(BLOCK_VALID_TRANSACTIONS);
    BOOST_CHECK(PosCheckFinalHeader(block,index[0],c,genesis,valid));
    index[0].RaiseValidity(BLOCK_VALID_SCRIPTS);
    BOOST_CHECK(!PosCheckFinalHeader(block,index[0],{},genesis,no_committee));
    BOOST_CHECK_EQUAL(no_committee.GetRejectReason(),"pos-header-needs-body");
    BOOST_CHECK(PosCheckFinalHeader(block,index[0],c,genesis,valid));
    cert.agg_sig[0] ^= 1;
    cert.leader_sig = Sign(PosQuorumCertHdrDigest(genesis,1,hashes[0],0,block.GetHash(),cert.bitfield,cert.agg_sig));
    block.proof.solution = EncodePosRoundCertSolution(cert);
    BOOST_CHECK(!PosCheckFinalHeader(block,index[0],c,genesis,invalid));
    BOOST_CHECK(invalid.GetResult() == BlockValidationResult::BLOCK_MUTATED);
    BOOST_CHECK_EQUAL(invalid.GetRejectReason(),"bad-pos-finality-cert");
}

BOOST_FIXTURE_TEST_CASE(reject_malformed_archive_in_template, TestingSetup)
{
    LOCK(cs_main);
    auto& chain = m_node.chainman->ActiveChainstate();
    auto* tip = chain.m_chain.Tip();
    BOOST_REQUIRE(tip);
    struct Settings {
        bool pos{g_con_pos}, vrf{g_pos_vrf}, bls{g_pos_bls}, pub{g_pos_public_committee};
        int size{g_pos_committee_size}, activation{g_pos_finality_height};
        uint64_t minimum{g_pos_min_stake};
        StakeRegistry* registry{StakeRegistry::t_scratch};
        ~Settings()
        {
            StakeRegistry::t_scratch = registry;
            g_con_pos = pos;
            g_pos_vrf = vrf;
            g_pos_bls = bls;
            g_pos_public_committee = pub;
            g_pos_committee_size = size;
            g_pos_finality_height = activation;
            g_pos_min_stake = minimum;
        }
    };
    StakeRegistry local;
    Settings settings;
    StakeRegistry::t_scratch = &local;
    g_con_pos = g_pos_vrf = g_pos_bls = g_pos_public_committee = true;
    g_pos_min_stake = 0;
    g_pos_finality_height = 1;
    g_pos_committee_size = 4;
    CKey leader;
    leader.MakeNewKey(true);
    local.SetStake(leader.GetPubKey(),100);
    local.SetBls(leader.GetPubKey(),BlsDerivePubKey(PosBytes(32,1)).value());
    CBlock candidate;
    candidate.nVersion = 0x20000000;
    candidate.block_height = tip->nHeight+1;
    candidate.hashPrevBlock = tip->GetBlockHash();
    candidate.nTime = tip->GetBlockTime()+3600;
    candidate.nBits = tip->nBits;
    candidate.proof.challenge = BuildPosBlsChallenge(leader.GetPubKey());
    CMutableTransaction coinbase;
    coinbase.vin.emplace_back(COutPoint(),CScript() << 1 << OP_0);
    const auto& asset = Params().GetConsensus().pegged_asset;
    coinbase.vout.emplace_back(asset,0,BuildPosVrfCommitment(VrfProve(leader,PosSeedForChild(tip)).value()));
    coinbase.vout.emplace_back(asset,0,CScript() << OP_RETURN << PosBytes{'S','E','Q','C','P'});
    candidate.vtx = {MakeTransactionRef(coinbase)};
    BlockValidationState state;
    BOOST_CHECK(!TestBlockValidity(state,Params(),chain,candidate,tip,false,false));
    BOOST_CHECK_EQUAL(state.GetRejectReason(),"bad-pos-archives");
    BOOST_CHECK(state.GetResult() == BlockValidationResult::BLOCK_CONSENSUS);
}

BOOST_AUTO_TEST_CASE(template_and_rival_archive_context)
{
    CBlockUndo undo;
    PosArchives a;
    Coinbase({'S','E','Q','C','P'});
    BlockValidationState bad;
    BOOST_CHECK(!PosValidateArchives(block,undo,&index[0],genesis,a,bad,true));
    BOOST_CHECK(bad.GetResult() == BlockValidationResult::BLOCK_CONSENSUS);
    Coinbase({'S','E','Q','E','S','C'});
    block.hashMerkleRoot = BlockMerkleRoot(block);
    BlockValidationState ok;
    BOOST_REQUIRE(PosValidateArchives(block,undo,&index[0],genesis,a,ok,true));
    block.proof.solution = CScript{} << Sign(block.GetHash());
    BOOST_REQUIRE(PosValidateArchives(block,undo,&index[0],genesis,a,ok,true));
    a.records.push_back(Evidence(1));
    PosSetArchiveMetadata(index[1],a);
    BOOST_REQUIRE(PosScopeParent(&index[1]) == &index[0]);
    Parent(1);
    PosColdConflict cold{1,0,{{hashes[1],hashes[3],Ordinary(hashes[1],hashes[3]),{}}}};
    block.proof.solution = EncodePosRoundCertSolution(Revote(cold));
    PosRoundCommitteeRecord c;
    BOOST_REQUIRE_EQUAL(Verify(&c),1);
    PosSetArchiveMetadata(index[2],{});
    BOOST_CHECK_EQUAL(index[2].finality_epoch,1U);
    PosFinalProof f;
    f.height = 2;
    f.epoch = 1;
    f.block = hashes[2];
    f.parent = hashes[1];
    f.signers = {1,{1}};
    f.sig = Share(BlsDomain::FINAL,PosFinalSigDigest(genesis,2,1,f.block));
    BOOST_CHECK(PosVerifyFinalProof(f,&index[2],c,genesis));
    a.proof = f;
    a.escape = false;
    PosSetArchiveMetadata(index[3],a);
    BOOST_CHECK_EQUAL(index[3].pos_archived_height,2U);
    Parent(0);
    block.proof.solution = EncodePosRoundCertSolution(Ordinary(hashes[0],block.GetHash()));
    BOOST_REQUIRE_EQUAL(Verify(&c),1);
    BOOST_CHECK(!ValidateSeqEvRecord(a.records.front(),2,&index[1],c,genesis));
}

BOOST_AUTO_TEST_CASE(bls_ownership_order_and_recovery)
{
    BOOST_CHECK(!PosVerifyFinalCertificate(block,nullptr,{}, {},genesis,false));
    CKey other;
    other.MakeNewKey(true);
    const auto low = std::min(other.GetPubKey(),signer.GetPubKey());
    const auto high = std::max(other.GetPubKey(),signer.GetPubKey());
    const auto key = registry.GetBls(signer.GetPubKey());
    StakeRegistry reg;
    g_pos_finality_height = 17;
    auto check = [&](const CPubKey& owner, const CPubKey& loser) {
        BOOST_CHECK(reg.GetBls(owner) == key);
        BOOST_CHECK(reg.GetBls(loser).empty());
        BOOST_CHECK(reg.FindBlsKeyOwner(key,owner) == loser);
        BOOST_CHECK(PosPublicCommitteeSeats(reg,genesis,17).members == std::vector<CPubKey>{owner});
        // Weighted allocation can give both seats to one of the eligible stakers.
        BOOST_CHECK_EQUAL(PosPublicCommitteeSeats(reg,genesis,16).total,2);
        BOOST_CHECK_EQUAL(PosSlotQuorumAt(reg,16),2);
        BOOST_CHECK_EQUAL(PosSlotQuorumAt(reg,17),1);
        BOOST_CHECK(reg.GetBls(loser, /*canonical=*/false) == key);
        RawElectionInputs raw;
        reg.CaptureRawElectionInputs(raw);
        BOOST_CHECK(raw.bls_keys.count(owner) && !raw.bls_keys.count(loser));
        reg.CaptureRawElectionInputs(raw, /*canonical=*/false);
        BOOST_CHECK(raw.bls_keys.count(owner) && raw.bls_keys.count(loser));
    };
    reg.AddUtxoStake(low,100,key,8);
    reg.AddUtxoStake(high,100,key,5);
    reg.AddUtxoStake(high,100,key,10);
    check(high,low);
    reg.SubUtxoStake(high,100,5,true);
    check(low,high);
    reg.AddUtxoStake(high,100,key,8);
    check(low,high);
    reg.SetBls(high,key);
    check(high,low);
    reg.SetBls(low,key);
    check(low,high);
}

BOOST_AUTO_TEST_CASE(bls_duplicate_mempool_at_finality)
{
    struct Restore {
        StakeRegistry* saved{StakeRegistry::t_scratch};
        ~Restore() { StakeRegistry::t_scratch = saved; }
    } restore;
    StakeRegistry::t_scratch = &registry;
    g_pos_finality_height = 17;
    params.pos_stake_auth_height = 0;
    CKey other;
    other.MakeNewKey(true);
    CMutableTransaction tx;
    tx.vin.emplace_back(COutPoint(uint256{1},0));
    tx.vout.emplace_back(params.pegged_asset,1000,BuildStakeScript(other.GetPubKey(),g_pos_unbonding_period,
        registry.GetBls(signer.GetPubKey()),BlsProvePossession(material).value()));
    PosRecordState state;
    std::string reason, debug;
    BOOST_REQUIRE(PosCheckTxRecords(CTransaction(tx),{Coin()},16,params,state,reason,debug));
    state = {};
    BOOST_CHECK(!PosCheckTxRecords(CTransaction(tx),{Coin()},17,params,state,reason,debug));
    BOOST_CHECK_EQUAL(reason,"bad-stake-bls-duplicate");
}

BOOST_AUTO_TEST_CASE(activation_and_archive_rejections)
{
    BOOST_CHECK(PosFinalityActiveAt(uint32_t{0x80000000}));
    BOOST_CHECK(PosFinalityActiveAt(UINT32_MAX));
    CBlockUndo undo;
    PosArchives archives;
    block.proof.solution = EncodePosRoundCertSolution(Ordinary(hashes[0],block.GetHash()));
    auto reject = [&](BlockValidationResult expected) {
        BlockValidationState state;
        BOOST_CHECK(!PosValidateArchives(block,undo,&index[0],genesis,archives,state));
        BOOST_CHECK(state.GetResult() == expected);
    };
    const PosBytes escape{'S','E','Q','E','S','C'};
    Coinbase(escape);
    reject(BlockValidationResult::BLOCK_MUTATED);
    for (bool trailing : {false,true}) {
        CMutableTransaction tx(*block.vtx.front());
        auto& script = tx.vout.front().scriptPubKey;
        if (trailing) script << OP_0;
        else script.insert(script.begin()+1,OP_PUSHDATA1);
        block.vtx = {MakeTransactionRef(tx)};
        reject(BlockValidationResult::BLOCK_CONSENSUS);
        Coinbase(escape);
    }
    Coinbase(escape,2);
    reject(BlockValidationResult::BLOCK_CONSENSUS);
    Coinbase(escape,1,1);
    reject(BlockValidationResult::BLOCK_CONSENSUS);
    for (const std::string tag : {"SEQCP", "SEQFIN", "SEQEV"}) {
        Coinbase(PosBytes(tag.begin(),tag.end()));
        reject(BlockValidationResult::BLOCK_CONSENSUS);
    }
}

BOOST_AUTO_TEST_CASE(activated_committee_cache_bound)
{
    PosRoundCommitteeRecord c;
    c.height = 1;
    c.parent = hashes[0];
    PosRecordRoundCommittee(c);
    c.height = 1442;
    c.parent = hashes[1];
    PosRecordRoundCommittee(c);
    BOOST_REQUIRE(PosRoundCommitteesFlush(-1,nullptr));
    BOOST_CHECK_EQUAL(PosRoundCommitteesCount(),1U);
    for (int i = 0; i < 1450; ++i) {
        CHashWriter hash(SER_GETHASH,0);
        hash << i;
        c.parent = hash.GetHash();
        PosRecordRoundCommittee(c);
    }
    BOOST_CHECK_EQUAL(PosRoundCommitteesCount(),1440U);
    BOOST_REQUIRE(PosRoundCommitteesFlush(-1,nullptr));
    PosRoundCommitteesResetForTesting();
    BOOST_CHECK_EQUAL(PosRoundCommitteesCount(),1440U);
}

BOOST_AUTO_TEST_CASE(escape_retry_restores_exact_body)
{
    struct Restore { bool anchors{g_con_bitcoin_anchor}; ~Restore() { g_con_bitcoin_anchor = anchors; } } restore;
    g_con_bitcoin_anchor = true;
    block.m_anchor_height = 12;
    block.m_anchor_hash = uint256{42};
    CDBWrapper db(gArgs.GetDataDirNet() / "escape",1<<20);
    Coinbase({'S','E','Q','E','S','C'});
    block.hashMerkleRoot = BlockMerkleRoot(block);
    auto q = Ordinary(hashes[0],block.GetHash());
    q.form = PosRoundCertForm::ESCAPE;
    q.leader_sig = Sign(block.GetHash());
    q.agg_sig = Share(BlsDomain::VALVE,PosValveDigest(genesis,block.GetHash()));
    block.proof.solution = EncodePosRoundCertSolution(q);
    const auto saved = block.GetHash();
    BOOST_REQUIRE(PosFinalityJournal(db).SaveEscape(signer.GetPubKey(),block));
    ++block.nTime;
    block.proof.solution.clear();
    BOOST_REQUIRE(PosFinalityJournal(db).SaveEscape(signer.GetPubKey(),block));
    BOOST_CHECK(block.GetHash() == saved);
    BOOST_CHECK(block.proof.solution == EncodePosRoundCertSolution(q));
    ++block.m_anchor_height;
    block.m_anchor_hash = uint256{99};
    q.leader_sig = Sign(block.GetHash());
    q.agg_sig = Share(BlsDomain::VALVE,PosValveDigest(genesis,block.GetHash()));
    block.proof.solution = EncodePosRoundCertSolution(q);
    const auto advanced = block.GetHash();
    BOOST_REQUIRE(advanced != saved);
    BOOST_REQUIRE(PosFinalityJournal(db).SaveEscape(signer.GetPubKey(),block));
    BOOST_CHECK(block.GetHash() == advanced);
    ++block.nTime;
    block.proof.solution.clear();
    BOOST_REQUIRE(PosFinalityJournal(db).SaveEscape(signer.GetPubKey(),block));
    BOOST_CHECK(block.GetHash() == advanced);
}

//! The key of a row by height (PosStoredBody), field by field.
struct StoredBodyKey {
    uint32_t height{0}, anchor_height{0};
    uint8_t kind{0};
    CPubKey id;
    uint256 parent, anchor_hash;
    SERIALIZE_METHODS(StoredBodyKey, obj)
    {
        READWRITE(Using<BigEndianFormatter<4>>(obj.height), obj.kind, obj.id, obj.parent, obj.anchor_height, obj.anchor_hash);
    }
};

// Stored blocks lose their transactions below the final height, and never the
// slot: a reorganization that reopens it must not obtain a second signature.
BOOST_AUTO_TEST_CASE(journal_compacts_stored_blocks)
{
    struct Restore { bool anchors{g_con_bitcoin_anchor}; ~Restore() { g_con_bitcoin_anchor = anchors; } } restore;
    g_con_bitcoin_anchor = true;
    constexpr uint32_t DEPTH = PosFinalityJournal::BODY_DEPTH;
    CDBWrapper db(gArgs.GetDataDirNet() / "compact",1<<20);
    const auto id = signer.GetPubKey();
    CChain active;
    active.SetTip(&index[0]);
    const auto history = [](const uint256&) -> const CBlockIndex* { return nullptr; };
    unsigned signatures = 0;
    auto propose = [&] {
        return PosFinalityJournal(db).Proposal(id,block,active,history,{},[&]{++signatures; return Sign(block.GetHash());});
    };
    auto escape = [&] {
        block.hashMerkleRoot = BlockMerkleRoot(block);
        auto q = Ordinary(hashes[0],block.GetHash());
        q.form = PosRoundCertForm::ESCAPE;
        q.leader_sig = Sign(block.GetHash());
        q.agg_sig = Share(BlsDomain::VALVE,PosValveDigest(genesis,block.GetHash()));
        block.proof.solution = EncodePosRoundCertSolution(q);
        return PosFinalityJournal(db).SaveEscape(id,block);
    };
    const auto slot = std::make_pair(id,hashes[0]);
    const auto proposal_key = std::make_pair(uint8_t{'b'},std::make_pair(slot,uint256{42}));
    const auto escape_key = std::make_pair(uint8_t{'i'},std::make_pair(slot,std::make_pair(uint32_t{12},uint256{42})));
    const auto legacy_key = std::make_pair(uint8_t{'i'},slot);
    auto stored = [&](const auto& key) {
        CBlock b;
        BOOST_REQUIRE(db.Read(key,b));
        return b;
    };
    block.m_anchor_height = 12;
    block.m_anchor_hash = uint256{42};

    Coinbase(PosBytes(5000,1));
    BOOST_REQUIRE(propose());
    const CBlock proposal = block;
    Coinbase({'S','E','Q','E','S','C'});
    BOOST_REQUIRE(escape());
    const CBlock saved_escape = block;

    // At the depth the bodies are whole, and a retry returns them.
    PosFinalityJournal(db).Compact(1 + DEPTH);
    BOOST_CHECK_EQUAL(stored(proposal_key).vtx.size(),1U);
    BOOST_CHECK_EQUAL(stored(escape_key).vtx.size(),1U);
    block = proposal;
    ++block.nTime;
    BOOST_REQUIRE(propose());
    BOOST_CHECK(block.GetHash() == proposal.GetHash() && block.vtx.size() == 1);
    BOOST_CHECK_EQUAL(signatures,1U);

    // One height further only the signed header remains.
    PosFinalityJournal(db).Compact(2 + DEPTH);
    for (const auto& [now, before] : {std::make_pair(stored(proposal_key),proposal), std::make_pair(stored(escape_key),saved_escape)}) {
        BOOST_CHECK(now.vtx.empty());
        BOOST_CHECK(now.GetHash() == before.GetHash());
        BOOST_CHECK(now.proof.solution == before.proof.solution);
        BOOST_CHECK_LT(GetSerializeSize(now,PROTOCOL_VERSION),600U);
    }
    {
        // Nothing is left to visit on the next call.
        std::unique_ptr<CDBIterator> it(db.NewIterator());
        uint8_t tag{0};
        it->Seek(uint8_t{'h'});
        BOOST_CHECK(!it->Valid() || !it->GetKey(tag) || tag != 'h');
    }

    // The slot stays taken, for the same block and for another one.
    block = proposal;
    BOOST_CHECK(!propose());
    ++block.nTime;
    BOOST_CHECK(!propose());
    BOOST_CHECK_EQUAL(signatures,1U);
    block = saved_escape;
    BOOST_CHECK(!escape());
    ++block.nTime;
    BOOST_CHECK(!escape());
    // A producer looks for its escape before building one: it learns that the
    // slot is taken, and the row does not pass for damaged storage.
    auto load = [&](CDBWrapper& from) { return PosFinalityJournal(from).LoadEscape(id,hashes[0],1,{12U,uint256{42}}); };
    auto loaded = load(db);
    BOOST_REQUIRE(loaded);
    BOOST_CHECK(loaded->vtx.empty() && loaded->GetHash() == saved_escape.GetHash());
    // A reduced escape that its key did not sign is damaged storage.
    CBlock forged = stored(escape_key);
    ++forged.nTime;
    BOOST_REQUIRE(db.Write(escape_key,forged,true));
    BOOST_CHECK_THROW(load(db),dbwrapper_error);
    block = saved_escape;
    BOOST_CHECK_THROW(escape(),dbwrapper_error);
    // Another anchor is another slot, as before.
    BOOST_CHECK(PosFinalityJournal(db).ProposalReduced(id,proposal));
    block = proposal;
    block.m_anchor_hash = uint256{43};
    BOOST_CHECK(!PosFinalityJournal(db).ProposalReduced(id,block));
    BOOST_CHECK(propose());
    BOOST_CHECK(!PosFinalityJournal(db).ProposalReduced(id,block));
    BOOST_CHECK_EQUAL(signatures,2U);

    // Blocks stored by an earlier version have no row by height. The scan at
    // start finds them, the escape without its anchor in the key included.
    CDBWrapper old(gArgs.GetDataDirNet() / "compact-old",1<<20);
    BOOST_REQUIRE(old.Write(proposal_key,proposal,true));
    BOOST_REQUIRE(old.Write(escape_key,saved_escape,true));
    BOOST_REQUIRE(old.Write(legacy_key,saved_escape,true));
    CBlock recent = proposal;
    recent.block_height = 100;
    const auto recent_key = std::make_pair(uint8_t{'b'},std::make_pair(slot,uint256{44}));
    recent.m_anchor_hash = uint256{44};
    BOOST_REQUIRE(old.Write(recent_key,recent,true));
    // Keys that cannot be decoded, each sorting before the good ones.
    BOOST_REQUIRE(old.Write(std::make_pair(uint8_t{'b'},uint8_t{0}),uint8_t{0},true));
    BOOST_REQUIRE(old.Write(std::make_pair(uint8_t{'h'},uint8_t{0}),uint8_t{0},true));
    // Rows by height whose keys do not read back to the same bytes, as many as a
    // pass reduces: a good key and one byte more, and a public key that is none.
    const auto body_key = [&](uint8_t kind, uint32_t anchor) {
        StoredBodyKey k;
        k.kind = kind;
        k.id = id;
        k.parent = hashes[0];
        k.anchor_height = anchor;
        return std::make_pair(uint8_t{'h'},k);
    };
    for (uint32_t i = 0; i < PosFinalityJournal::MAX_COMPACT; ++i) {
        BOOST_REQUIRE(old.Write(std::make_pair(body_key('b',i),uint8_t{0}),uint8_t{0}));
    }
    BOOST_REQUIRE(old.Write(body_key('x',0),uint8_t{0}));
    BOOST_REQUIRE(old.Write(std::make_pair(proposal_key,uint8_t{0}),proposal,true));
    PosFinalityJournal(old).IndexBodies(1); // a batch for each row
    PosFinalityJournal(old).Compact(2 + DEPTH);
    CBlock b;
    BOOST_REQUIRE(old.Read(proposal_key,b) && b.vtx.empty() && b.GetHash() == proposal.GetHash());
    BOOST_REQUIRE(old.Read(escape_key,b) && b.vtx.empty() && b.GetHash() == saved_escape.GetHash());
    BOOST_REQUIRE(old.Read(legacy_key,b) && b.vtx.empty() && b.GetHash() == saved_escape.GetHash());
    BOOST_REQUIRE(old.Read(recent_key,b) && b.vtx.size() == 1);
    BOOST_REQUIRE(old.Erase(escape_key,true));
    block = saved_escape;
    BOOST_CHECK(!PosFinalityJournal(old).SaveEscape(id,block));
    loaded = load(old);
    BOOST_REQUIRE(loaded);
    BOOST_CHECK(loaded->vtx.empty() && loaded->GetHash() == saved_escape.GetHash());
    PosFinalityJournal(old).Compact(101 + DEPTH);
    BOOST_REQUIRE(old.Read(recent_key,b) && b.vtx.empty());

    // A backlog is reduced a bounded number of blocks at a time, lowest first.
    CDBWrapper many(gArgs.GetDataDirNet() / "compact-many",1<<20);
    constexpr uint32_t EXTRA = 5, ROWS = PosFinalityJournal::MAX_COMPACT + EXTRA;
    auto row_key = [&](uint32_t h) { return std::make_pair(uint8_t{'b'},std::make_pair(slot,ArithToUint256(arith_uint256{h}))); };
    for (uint32_t h = 1; h <= ROWS; ++h) {
        CBlock row = proposal;
        row.block_height = h;
        row.m_anchor_hash = ArithToUint256(arith_uint256{h});
        BOOST_REQUIRE(many.Write(row_key(h),row));
    }
    auto whole = [&] {
        std::vector<uint32_t> heights;
        for (uint32_t h = 1; h <= ROWS; ++h) {
            CBlock row;
            BOOST_REQUIRE(many.Read(row_key(h),row));
            if (!row.vtx.empty()) heights.push_back(h);
        }
        return heights;
    };
    PosFinalityJournal(many).IndexBodies();
    PosFinalityJournal(many).Compact(1000);
    const auto left = whole();
    BOOST_REQUIRE_EQUAL(left.size(),EXTRA);
    BOOST_CHECK_EQUAL(left.front(),ROWS - EXTRA + 1);
    PosFinalityJournal(many).Compact(1000);
    BOOST_CHECK(whole().empty());
}

// A key is kept from leading only where building again would be refused again.
BOOST_AUTO_TEST_CASE(taken_slots_expire)
{
    const auto id = signer.GetPubKey();
    CKey key;
    key.MakeNewKey(true);
    const auto other = key.GetPubKey();
    const uint256 parent{1}, tip{2}, below{3}, next{4};
    PosTakenSlots slots;
    slots.Add(parent,uint256{},below,id,0);
    BOOST_CHECK(!slots.Has(parent,uint256{},id,0));
    // Anchored at the tip: until the tip or the parent changes.
    slots.Add(parent,tip,tip,id,0);
    BOOST_CHECK(slots.Has(parent,tip,id,1000 * PosTakenSlots::RETRY_MS));
    BOOST_CHECK(!slots.Has(parent,tip,other,0));
    BOOST_CHECK(!slots.Has(parent,next,id,0));
    BOOST_CHECK(!slots.Has(next,tip,id,0));
    // Anchored below the tip, whose own slot may be free: for a while only.
    slots.Add(parent,tip,below,other,100);
    BOOST_CHECK(slots.Has(parent,tip,id,100));
    BOOST_CHECK(slots.Has(parent,tip,other,99 + PosTakenSlots::RETRY_MS));
    BOOST_CHECK(!slots.Has(parent,tip,other,100 + PosTakenSlots::RETRY_MS));
    slots.Add(parent,next,next,other,0);
    BOOST_CHECK(!slots.Has(parent,tip,id,0));
    BOOST_CHECK(!slots.Has(parent,next,id,0));
}

// A signing gate reaches cs_main while it holds its lock, and the journal is
// used under cs_main: the two must not share a lock.
BOOST_AUTO_TEST_CASE(journal_does_not_wait_for_a_signing_gate)
{
    CDBWrapper db(gArgs.GetDataDirNet() / "gate",1<<20);
    std::future<void> compact;
    bool done;
    {
        PosSigningGate gate{PosSigningEntry{}};
        compact = std::async(std::launch::async,[&]{ PosFinalityJournal(db).Compact(100); });
        done = compact.wait_for(std::chrono::seconds(20)) == std::future_status::ready;
    }
    compact.get();
    BOOST_CHECK(done);
}

// Whatever the order of proposals, escapes, restarts, final heights that rise
// and fall back, and upgrades from a version that did not index its blocks, one
// slot (key, parent, anchor) only ever gives out one block, and gives it whole.
BOOST_AUTO_TEST_CASE(journal_never_signs_a_second_block)
{
    struct Restore { bool anchors{g_con_bitcoin_anchor}; ~Restore() { g_con_bitcoin_anchor = anchors; } } restore;
    g_con_bitcoin_anchor = true;
    constexpr uint32_t DEPTH = PosFinalityJournal::BODY_DEPTH;
    const auto path = gArgs.GetDataDirNet() / "one-block-per-slot";
    auto db = std::make_unique<CDBWrapper>(path,1<<20);
    auto journal = std::make_unique<PosFinalityJournal>(*db);
    const auto id = signer.GetPubKey();
    const auto history = [](const uint256&) -> const CBlockIndex* { return nullptr; };
    FastRandomContext random(uint256{7});
    CChain active;
    using Slot = std::tuple<bool,int,uint32_t>; // escape, parent, anchor
    std::map<Slot,uint256> given;
    std::map<Slot,unsigned> signatures;
    size_t whole{0}, refused{0}, second{0}, bodyless{0}, loads{0}, reduced{0};
    for (int step = 0; step < 6000; ++step) {
        const auto action = random.randrange(20);
        if (action < 16) {
            const bool escape = action >= 11;
            const int parent = random.randrange(5);
            const uint32_t anchor = 1 + random.randrange(3);
            const Slot slot{escape,parent,anchor};
            active.SetTip(&index[parent]);
            Parent(parent);
            block.m_anchor_height = 10 + anchor;
            block.m_anchor_hash = ArithToUint256(arith_uint256{100 + anchor});
            block.nTime = 1000 + step; // never the same block twice
            bool sent;
            if (escape && random.randbool()) {
                // As a producer does before it builds an escape.
                if (const auto prior = journal->LoadEscape(id,hashes[parent],parent+1,{block.m_anchor_height,block.m_anchor_hash})) {
                    BOOST_REQUIRE(given.count(slot));
                    BOOST_CHECK(prior->GetHash() == given.at(slot));
                    ++loads;
                    reduced += prior->vtx.empty();
                    continue;
                }
                BOOST_REQUIRE(!given.count(slot));
            }
            if (escape) {
                Coinbase({'S','E','Q','E','S','C'});
                block.hashMerkleRoot = BlockMerkleRoot(block);
                PosRoundCert q;
                q.form = PosRoundCertForm::ESCAPE;
                q.bitfield = {1};
                q.seats = 1;
                q.leader_sig = Sign(block.GetHash());
                q.agg_sig = Share(BlsDomain::VALVE,PosValveDigest(genesis,block.GetHash()));
                block.proof.solution = EncodePosRoundCertSolution(q);
                sent = journal->SaveEscape(id,block);
            } else {
                Coinbase(PosBytes(50,1));
                sent = journal->Proposal(id,block,active,history,{},[&]{++signatures[slot]; return Sign(block.GetHash());});
            }
            if (!sent) {
                // Only a slot that has given its block out may refuse.
                BOOST_REQUIRE(given.count(slot));
                ++refused;
                continue;
            }
            ++whole;
            bodyless += block.vtx.empty();
            second += given.emplace(slot,block.GetHash()).first->second != block.GetHash();
        } else if (action < 18) {
            // Final heights rise, and fall back as after a Bitcoin reorganization.
            journal->Compact(random.randrange(DEPTH + 8));
        } else if (action == 18) {
            journal.reset();
            db.reset();
            db = std::make_unique<CDBWrapper>(path,1<<20);
            journal = std::make_unique<PosFinalityJournal>(*db);
        } else {
            // The record as a version without the index leaves it.
            CDBBatch batch(*db);
            std::unique_ptr<CDBIterator> it(db->NewIterator());
            for (it->Seek(uint8_t{'h'}); it->Valid(); it->Next()) {
                std::pair<uint8_t,StoredBodyKey> key;
                if (!it->GetKey(key) || key.first != 'h') break;
                batch.Erase(key);
            }
            batch.Erase(uint8_t{'k'});
            BOOST_REQUIRE(db->WriteBatch(batch,true));
            journal->IndexBodies(); // as the next start does
        }
    }
    BOOST_CHECK_EQUAL(second,0U);
    BOOST_CHECK_EQUAL(bodyless,0U);
    for (const auto& [slot, count] : signatures) BOOST_CHECK_EQUAL(count,1U);
    // Every slot was used, and both answers were common.
    BOOST_CHECK_EQUAL(given.size(),30U);
    BOOST_CHECK_GT(whole,30U);
    BOOST_CHECK_GT(refused,1000U);
    BOOST_CHECK(reduced > 100 && reduced < loads);
}

BOOST_AUTO_TEST_CASE(journal_parent_slots_and_anchor_release)
{
    CDBWrapper db(gArgs.GetDataDirNet() / "anchors",1<<20);
    PosFinalityJournal journal(db);
    CChain active;
    active.SetTip(&index[2]);
    unsigned lookups = 0;
    auto history = [&](const uint256& hash) -> const CBlockIndex* {
        ++lookups;
        for (const auto& i : index) if (i.GetBlockHash() == hash) return &i;
        return nullptr;
    };
    PosFinalityEntry e;
    e.height = 1;
    e.parent = e.scope = hashes[0];
    e.block = hashes[1];
    e.staker = signer.GetPubKey();
    using Standing = PosFinalityJournal::Standing;
    auto record = [&](Standing status, PosAnchorRelation relation) {
        return journal.Record(e,active,history,[&](const auto&,const auto&){return std::make_pair(status,relation);},[&]{
            PosFinalSig f;
            f.height = e.height;
            f.parent = e.parent;
            f.block = e.block;
            f.sig = Share(BlsDomain::FINAL,PosFinalSigDigest(genesis,e.height,0,e.block));
            return PosEncode(f);
        });
    };
    BOOST_REQUIRE(record(Standing::STANDING,PosAnchorRelation::COMPARABLE));
    lookups = 0;
    BOOST_REQUIRE(record(Standing::UNDECIDED,PosAnchorRelation::UNKNOWN));
    BOOST_CHECK_EQUAL(lookups,1U);
    active.SetTip(&index[0]);
    block.m_anchor_hash = hashes[4];
    unsigned signatures = 0;
    auto propose = [&](Standing status,PosAnchorRelation relation) {
        return journal.Proposal(e.staker,block,active,history,
            [&](const auto&,const auto&){return std::make_pair(status,relation);},
            [&]{++signatures; return Sign(block.GetHash());});
    };
    BOOST_CHECK(!propose(Standing::REPLACED,PosAnchorRelation::COMPARABLE));
    BOOST_CHECK(!propose(Standing::STANDING,PosAnchorRelation::INCOMPARABLE));
    BOOST_REQUIRE(propose(Standing::REPLACED,PosAnchorRelation::INCOMPARABLE));
    BOOST_CHECK(!propose(Standing::UNDECIDED,PosAnchorRelation::UNKNOWN));
    BOOST_CHECK(!propose(Standing::REPLACED,PosAnchorRelation::COMPARABLE));
    BOOST_CHECK_EQUAL(signatures,1U);
    index[4].pprev = &index[0];
    index[4].nHeight = 1;
    index[4].finality_epoch = 1;
    index[4].nStatus |= BLOCK_POS_ESCAPE;
    active.SetTip(&index[4]);
    block.hashPrevBlock = hashes[4];
    block.block_height = 2;
    BOOST_CHECK(propose(Standing::STANDING,PosAnchorRelation::COMPARABLE));
    active.SetTip(&index[2]);
    index[4].pprev = &index[3];
    index[4].nStatus &= ~BLOCK_POS_ESCAPE;
    index[3].pprev = &index[0];
    index[3].nHeight = 1;
    e.block = hashes[3];
    BOOST_CHECK(!record(Standing::UNDECIDED,PosAnchorRelation::INCOMPARABLE));
    BOOST_CHECK(!record(Standing::REPLACED,PosAnchorRelation::COMPARABLE));
    BOOST_CHECK(!record(Standing::REPLACED,PosAnchorRelation::UNKNOWN));
    // A conflict settled against the block already voted for releases the vote.
    BOOST_CHECK(!journal.Allows(e.staker,index[3],active,history,{}));
    journal.SetRelease([&](const auto& held,const auto& candidate) { return &held == &index[1] && &candidate == &index[3]; });
    BOOST_CHECK(journal.Allows(e.staker,index[3],active,history,{}));
    journal.SetRelease({});
    BOOST_CHECK(record(Standing::REPLACED,PosAnchorRelation::INCOMPARABLE));

    CKey leader;
    leader.MakeNewKey(true);
    e.staker = leader.GetPubKey();
    e.kind = PosSignKind::GEN0_NOMINATE;
    e.round = 1;
    e.height = 2;
    e.epoch = 1;
    index[4].nHeight = 2;
    for (int i : {1,3}) {
        index[i].nStatus |= BLOCK_POS_ESCAPE;
        index[i].finality_epoch = index[i+1].finality_epoch = 1;
        e.parent = hashes[i];
        e.block = hashes[i+1];
        BOOST_CHECK(journal.Record(e,active,history,{},[&]{
            return PosEncode(PosNominationStub{2,e.parent,1,e.block,-1,PosBytes(81),
                Sign(PosNominateDigest(genesis,2,e.parent,1,e.block,-1))});
        }));
    }
}

// The policy that admits a block body a peer delivered, over every verdict
// the header check can give.
BOOST_AUTO_TEST_CASE(peer_block_admission_policy)
{
    LOCK(cs_main);
    auto cert = Ordinary(hashes[0],block.GetHash());
    block.proof.solution = EncodePosRoundCertSolution(cert);
    PosRoundCommitteeRecord c;
    BOOST_REQUIRE_EQUAL(Verify(&c),1);
    index[0].RaiseValidity(BLOCK_VALID_TRANSACTIONS);
    BlockValidationState verified, unknown, forged;
    BOOST_REQUIRE(PosCheckFinalHeader(block,index[0],c,genesis,verified));
    BOOST_REQUIRE(!PosCheckFinalHeader(block,index[0],{},genesis,unknown));
    BOOST_REQUIRE_EQUAL(unknown.GetRejectReason(),"pos-header-needs-body");
    cert.agg_sig[0] ^= 1;
    cert.leader_sig = Sign(PosQuorumCertHdrDigest(genesis,1,hashes[0],0,block.GetHash(),cert.bitfield,cert.agg_sig));
    block.proof.solution = EncodePosRoundCertSolution(cert);
    BOOST_REQUIRE(!PosCheckFinalHeader(block,index[0],c,genesis,forged));
    BOOST_REQUIRE_EQUAL(forged.GetRejectReason(),"bad-pos-finality-cert");

    for (const bool requested : {false,true}) {
        for (const bool indexed : {false,true}) {
            // A verified certificate is admitted however the body arrived.
            BlockValidationState ok;
            BOOST_CHECK(PosAdmitPeerBlock(verified,requested,indexed,ok));
            BOOST_CHECK(ok.IsValid());
            // A forged one never is: asking for the body excuses nothing, and
            // neither does holding its header.
            BlockValidationState bad;
            BOOST_CHECK(!PosAdmitPeerBlock(forged,requested,indexed,bad));
            BOOST_CHECK(bad.GetResult() == BlockValidationResult::BLOCK_MUTATED);
            BOOST_CHECK_EQUAL(bad.GetRejectReason(),"bad-pos-finality-cert");
            // One that cannot be judged yet passes only as the answer to a request.
            BlockValidationState pending;
            BOOST_CHECK_EQUAL(PosAdmitPeerBlock(unknown,requested,indexed,pending),requested);
            if (requested) {
                BOOST_CHECK(pending.IsValid());
            } else {
                BOOST_CHECK(pending.GetResult() == BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE);
                BOOST_CHECK_EQUAL(pending.GetRejectReason(),"pos-block-unrequested");
            }
        }
    }

    // The escape form's two further verdicts. A time gap this node cannot
    // measure yet refuses a header it does not hold, as it refuses the
    // announcement, and leaves a held one to the checks that follow. A gap
    // that is too short is the certificate's failure in both cases.
    BlockValidationState gap_unknown, too_soon;
    gap_unknown.Invalid(BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE,"pos-escape-stall-unverifiable");
    too_soon.Invalid(BlockValidationResult::BLOCK_MUTATED,"bad-pos-escape-stall-too-soon");
    for (const bool requested : {false,true}) {
        BlockValidationState fresh, held, fresh_soon, held_soon;
        BOOST_CHECK(!PosAdmitPeerBlock(gap_unknown,requested,false,fresh));
        BOOST_CHECK(fresh.GetResult() == BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE);
        BOOST_CHECK_EQUAL(fresh.GetRejectReason(),"pos-escape-stall-unverifiable");
        BOOST_CHECK(PosAdmitPeerBlock(gap_unknown,requested,true,held));
        BOOST_CHECK(held.IsValid());
        BOOST_CHECK(!PosAdmitPeerBlock(too_soon,requested,false,fresh_soon));
        BOOST_CHECK(!PosAdmitPeerBlock(too_soon,requested,true,held_soon));
        BOOST_CHECK(fresh_soon.GetResult() == BlockValidationResult::BLOCK_MUTATED);
        BOOST_CHECK_EQUAL(held_soon.GetRejectReason(),"bad-pos-escape-stall-too-soon");
    }
}

namespace {
// A chainstate at the finality height with one staker, who certifies blocks,
// and peers that speak to it through the message handler.
struct PeerBlockSetup : TestingSetup {
    struct Settings {
        bool pos{g_con_pos}, vrf{g_pos_vrf}, bls{g_pos_bls}, pub{g_pos_public_committee};
        bool heights{g_con_blockheightinheader}, signed_blocks{g_signed_blocks};
        int size{g_pos_committee_size}, activation{g_pos_finality_height}, hardening{g_pos_hardening_height};
        uint64_t minimum{g_pos_min_stake};
        arith_uint256 work{nMinimumChainWork};
        StakeRegistry* registry{StakeRegistry::t_scratch};
        ~Settings()
        {
            SetMockTime(0);
            StakeRegistry::t_scratch = registry;
            nMinimumChainWork = work;
            g_con_pos = pos;
            g_pos_vrf = vrf;
            g_pos_bls = bls;
            g_pos_public_committee = pub;
            g_con_blockheightinheader = heights;
            g_signed_blocks = signed_blocks;
            g_pos_committee_size = size;
            g_pos_finality_height = activation;
            g_pos_hardening_height = hardening;
            g_pos_min_stake = minimum;
            PosRoundCommitteesResetForTesting();
        }
    };
    StakeRegistry local;
    Settings settings;
    const uint256 chain_genesis{Params().GetConsensus().hashGenesisBlock};
    const PosBytes material = PosBytes(32,1);
    CKey leader;
    int seats{1};
    ChainstateManager& chainman{*m_node.chainman};
    CChainState& chainstate{chainman.ActiveChainstate()};
    CBlockIndex* const tip{WITH_LOCK(cs_main, return chainstate.m_chain.Tip())};

    PeerBlockSetup()
    {
        StakeRegistry::t_scratch = &local;
        g_signed_blocks = g_con_pos = g_pos_vrf = g_pos_bls = g_pos_public_committee = g_con_blockheightinheader = true;
        g_pos_min_stake = 0;
        g_pos_finality_height = g_pos_hardening_height = 1;
        g_pos_committee_size = 4;
        // A body nobody asked for stops right after its header is accepted: what
        // these tests observe is the index entry, not the rest of AcceptBlock.
        nMinimumChainWork = ~arith_uint256();
        leader.MakeNewKey(true);
        local.SetStake(leader.GetPubKey(),100);
        local.SetBls(leader.GetPubKey(),BlsDerivePubKey(material).value());
        BOOST_REQUIRE(tip);
    }

    // A block on `parent` certified by the one staker; `forge` breaks the
    // aggregate and has the leader sign the broken one, so the certificate
    // still parses and only its signatures fail.
    std::shared_ptr<CBlock> make(const CBlockIndex* parent, uint32_t time, bool forge,
                                 const std::vector<CTransactionRef>& txs = {})
    {
        auto b = std::make_shared<CBlock>();
        b->nVersion = 0x20000000;
        b->hashPrevBlock = parent->GetBlockHash();
        b->block_height = parent->nHeight+1;
        b->nTime = time;
        b->vtx = txs;
        b->hashMerkleRoot = BlockMerkleRoot(*b);
        b->proof.challenge = BuildPosBlsChallenge(leader.GetPubKey());
        const uint256 hash = b->GetHash();
        PosRoundCert q;
        q.bitfield = {1};
        q.seats = seats;
        q.agg_sig = BlsSignIn(BlsDomain::PRECOMMIT,material,
                              PosPrecommitDigest(chain_genesis,b->block_height,b->hashPrevBlock,0,hash)).value();
        if (forge) q.agg_sig[0] ^= 1;
        BOOST_REQUIRE(leader.Sign(PosQuorumCertHdrDigest(chain_genesis,b->block_height,b->hashPrevBlock,0,hash,
                                                         q.bitfield,q.agg_sig),q.leader_sig));
        b->proof.solution = EncodePosRoundCertSolution(q);
        BOOST_REQUIRE(b->GetHash() == hash);
        return b;
    }

    // The committee `parent`'s child is judged by, from the registry.
    PosRoundCommitteeRecord CommitteeAfter(const CBlockIndex* parent)
    {
        PosRoundCommitteeRecord committee;
        std::string reason;
        (void)PosVerifyRoundCertificate(*make(parent,1,false),parent,local,reason,nullptr,&committee);
        BOOST_REQUIRE_EQUAL(committee.seats.size(),1U);
        return committee;
    }

    // The entry of a header alone, as a peer's admitted announcement leaves it.
    CBlockIndex* Hold(const std::shared_ptr<CBlock>& b)
    {
        PosP2PBlockSenderScope sender(/*peer_id=*/7,/*explicitly_requested=*/true);
        LOCK(cs_main);
        BlockValidationState state;
        CBlockIndex* held = nullptr;
        BOOST_REQUIRE(chainstate.AcceptBlock(b,state,&held,/*fRequested=*/false,nullptr,nullptr));
        BOOST_REQUIRE(held);
        BOOST_REQUIRE_EQUAL(held->nStatus & (BLOCK_FAILED_MASK | BLOCK_HAVE_DATA),0U);
        return held;
    }

    // Distinct for every `tag`. A block with two of them passes every check up
    // to CheckBlock's own, which gives a verdict nothing else gives.
    static CTransactionRef Coinbase(int tag)
    {
        CMutableTransaction tx;
        tx.vin.resize(1);
        tx.vin[0].scriptSig = CScript() << tag << OP_0;
        tx.vout.emplace_back(CAsset(),CAmount{0},CScript() << OP_TRUE);
        return MakeTransactionRef(std::move(tx));
    }
};

// What validation reported, for a block judged on a peer's delivery.
struct VerdictRecorder final : CValidationInterface {
    std::vector<std::string> reasons;
    VerdictRecorder() { RegisterValidationInterface(this); }
    ~VerdictRecorder() { UnregisterValidationInterface(this); }
    void BlockChecked(const CBlock&, const BlockValidationState& state) override { reasons.push_back(state.GetRejectReason()); }
    std::string Take()
    {
        const std::string all = Join(reasons,",");
        reasons.clear();
        return all;
    }
};

// A connected inbound peer that relays compact blocks.
struct TestPeer {
    PeerManager& manager;
    BanMan* banman;
    CNode node;
    static CAddress Address(uint32_t ip)
    {
        in_addr raw{};
        raw.s_addr = htonl(ip);
        return CAddress{CService{CNetAddr{raw},8333},ServiceFlags(NODE_NETWORK | NODE_WITNESS)};
    }
    TestPeer(PeerManager& peers, NodeId id, BanMan* bans = nullptr)
        : manager(peers), banman(bans),
          node{id,ServiceFlags(NODE_NETWORK | NODE_WITNESS),nullptr,Address(0x5d000100+uint32_t(id)),
               0,0,CAddress{},"",ConnectionType::INBOUND,false}
    {
        manager.InitializeNode(&node);
        const uint64_t services = NODE_NETWORK | NODE_WITNESS;
        Send(NetMsgType::VERSION,PROTOCOL_VERSION,services,GetTime(),services,CService{});
        Send(NetMsgType::VERACK);
        BOOST_REQUIRE(node.fSuccessfullyConnected);
        Send(NetMsgType::SENDCMPCT,true,uint64_t{2});
    }
    ~TestPeer() { manager.FinalizeNode(node); }

    template <typename... Args>
    void Send(const std::string& type, Args&&... args)
    {
        const auto msg = CNetMsgMaker(PROTOCOL_VERSION).Make(type,std::forward<Args>(args)...);
        CDataStream data(msg.data,SER_NETWORK,PROTOCOL_VERSION);
        std::atomic<bool> interrupt{false};
        manager.ProcessMessage(node,type,data,std::chrono::microseconds{0},interrupt);
    }
    void Compact(const CBlock& b) { Send(NetMsgType::CMPCTBLOCK,CBlockHeaderAndShortTxIDs(b,true)); }
    void Transactions(const CBlock& b, const CTransactionRef& tx)
    {
        BlockTransactions txn;
        txn.blockhash = b.GetHash();
        txn.txn = {tx};
        Send(NetMsgType::BLOCKTXN,txn);
    }
    uint64_t Sent(const std::string& type)
    {
        CNodeStats stats;
        node.CopyStats(stats);
        return stats.mapSendBytesPerMsgCmd[type];
    }
    size_t InFlight()
    {
        CNodeStateStats stats;
        BOOST_REQUIRE(manager.GetNodeStateStats(node.GetId(),stats));
        return stats.vHeightInFlight.size();
    }
    // Whether the peer's conduct has earned it a disconnection. The handshake
    // is masked so that sending does nothing beyond acting on that.
    bool Dropped()
    {
        node.fSuccessfullyConnected = false;
        {
            LOCK(node.cs_sendProcessing);
            manager.SendMessages(&node);
        }
        node.fSuccessfullyConnected = true;
        return node.fDisconnect || (banman && banman->IsDiscouraged(node.addr));
    }
};

struct RegisteredPeers {
    PeerManager& manager;
    explicit RegisteredPeers(PeerManager& peers) : manager(peers) { RegisterValidationInterface(&manager); }
    ~RegisteredPeers() { UnregisterValidationInterface(&manager); }
};
} // namespace

// A block body a peer delivers gains no block-index entry and no place in the
// block files before its certificate has passed what a header announcement
// must pass. Driven through AcceptBlock on a chainstate, with the body tagged
// as a peer's the way the message handler tags it.
BOOST_FIXTURE_TEST_CASE(peer_block_gated_before_index, PeerBlockSetup)
{
    struct Outcome {
        bool accepted;
        BlockValidationState state;
        CBlockIndex* index;
    };
    // peer < 0: a block of this node's own, as over RPC or from its producer.
    auto deliver = [&](const std::shared_ptr<CBlock>& b, int64_t peer, bool asked, bool forced) {
        std::optional<PosP2PBlockSenderScope> sender;
        if (peer >= 0) sender.emplace(peer,asked);
        LOCK(cs_main);
        Outcome out;
        CBlockIndex* accepted_index = nullptr;
        out.accepted = chainstate.AcceptBlock(b,out.state,&accepted_index,forced,nullptr,nullptr);
        out.index = chainman.m_blockman.LookupBlockIndex(b->GetHash());
        return out;
    };
    auto entries = [&] { return WITH_LOCK(cs_main, return chainman.m_blockman.m_block_index.size()); };
    auto status = [&](const CBlockIndex* p) { return WITH_LOCK(cs_main, return p->nStatus); };
    auto stored = [&] { return WITH_LOCK(cs_main, return chainman.m_blockman.CalculateCurrentUsage()); };
    auto refused = [&](const Outcome& out, const char* reason, BlockValidationResult result) {
        BOOST_CHECK(!out.accepted);
        BOOST_CHECK(out.state.GetResult() == result);
        BOOST_CHECK_EQUAL(out.state.GetRejectReason(),reason);
        BOOST_CHECK(out.index == nullptr);
    };
    const uint32_t base = static_cast<uint32_t>(tip->GetBlockTime())+3600;

    // The seats the staker holds, from the committee the tip's state elects.
    PosRoundCommitteeRecord committee;
    {
        std::string reason;
        const auto probe = make(tip,base,false);
        (void)PosVerifyRoundCertificate(*probe,tip,local,reason,nullptr,&committee);
        BOOST_REQUIRE_EQUAL(committee.seats.size(),1U);
        seats = committee.seats[0];
        BOOST_REQUIRE_EQUAL(PosVerifyRoundCertificate(*make(tip,base,false),tip,local,reason,nullptr,&committee),seats);
    }
    const size_t entries_before = entries();
    const uint64_t stored_before = stored();

    // Nothing has recorded the tip's committee: it is read from the registry.
    BOOST_REQUIRE(!PosRoundCommitteeOf(tip->GetBlockHash()));
    const auto forged = make(tip,base,true);
    refused(deliver(forged,7,false,false),"bad-pos-finality-cert",BlockValidationResult::BLOCK_MUTATED);
    // Asked for, and forced through as a requested block: refused all the same.
    refused(deliver(forged,7,true,true),"bad-pos-finality-cert",BlockValidationResult::BLOCK_MUTATED);
    BOOST_CHECK_EQUAL(entries(),entries_before);
    BOOST_CHECK_EQUAL(stored(),stored_before);

    // The same block from this node itself reaches the index: the refusals
    // above were the admission check's and nothing earlier in the path.
    const auto own = deliver(forged,-1,false,false);
    BOOST_CHECK(own.accepted);
    BOOST_REQUIRE(own.index != nullptr);
    BOOST_CHECK_EQUAL(entries(),entries_before+1);

    // A certified block from a peer is admitted, asked for or not.
    const auto certified = make(tip,base+1,false);
    const auto admitted = deliver(certified,7,false,false);
    BOOST_CHECK(admitted.accepted);
    BOOST_REQUIRE(admitted.index != nullptr);
    BOOST_CHECK_EQUAL(status(admitted.index) & BLOCK_FAILED_MASK,0U);
    BOOST_CHECK_EQUAL(entries(),entries_before+2);

    // With the committee on record, as after any child of the tip was judged,
    // a body and a header announcement meet the same check with the same verdict.
    PosRecordRoundCommittee(committee);
    BOOST_REQUIRE(PosRoundCommitteeOf(tip->GetBlockHash()));
    const auto forged_recorded = make(tip,base+2,true);
    refused(deliver(forged_recorded,7,false,false),"bad-pos-finality-cert",BlockValidationResult::BLOCK_MUTATED);
    {
        BlockValidationState announced;
        BOOST_CHECK(!chainman.ProcessNewBlockHeaders({forged_recorded->GetBlockHeader()},announced,Params()));
        BOOST_CHECK(announced.GetResult() == BlockValidationResult::BLOCK_MUTATED);
        BOOST_CHECK_EQUAL(announced.GetRejectReason(),"bad-pos-finality-cert");
        BOOST_CHECK(WITH_LOCK(cs_main, return chainman.m_blockman.LookupBlockIndex(forged_recorded->GetHash())) == nullptr);
    }
    const auto certified_recorded = make(tip,base+3,false);
    BOOST_CHECK(deliver(certified_recorded,7,false,false).index != nullptr);
    BOOST_CHECK_EQUAL(entries(),entries_before+3);

    // A header this node holds, and a body for it that carries another, forged
    // certificate: the block hash is the same, the body is refused, and the
    // refusal is the certificate's, so the entry is not marked failed.
    const auto swapped = make(tip,base+1,true);
    BOOST_REQUIRE(swapped->GetHash() == certified->GetHash());
    const auto held = deliver(swapped,7,true,true);
    BOOST_CHECK(!held.accepted);
    BOOST_CHECK(held.state.GetResult() == BlockValidationResult::BLOCK_MUTATED);
    BOOST_CHECK_EQUAL(held.state.GetRejectReason(),"bad-pos-finality-cert");
    BOOST_REQUIRE(held.index == admitted.index);
    BOOST_CHECK_EQUAL(status(held.index) & (BLOCK_FAILED_MASK | BLOCK_HAVE_DATA),0U);

    // A child of a block whose committee this node does not know: the
    // certificate cannot be judged yet. Unasked, the body leaves nothing
    // behind and costs the peer nothing; only the answer to this node's own
    // request for it is let through.
    BOOST_REQUIRE(!PosRoundCommitteeOf(certified->GetHash()));
    const auto child = make(admitted.index,base+3601,false);
    refused(deliver(child,7,false,false),"pos-block-unrequested",BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE);
    BOOST_CHECK_EQUAL(entries(),entries_before+3);
    BOOST_CHECK(deliver(child,7,true,false).index != nullptr);
    BOOST_CHECK_EQUAL(entries(),entries_before+4);

    // Not one byte reached the block files along the way.
    BOOST_CHECK_EQUAL(stored(),stored_before);
}

// The admission check is the first thing a peer's body meets: a refused one is
// not worked on by CheckBlock, and leaves nothing behind. The bodies here have
// no transactions, so CheckBlock's verdict on them is its own.
BOOST_FIXTURE_TEST_CASE(peer_block_refused_before_check_block, PeerBlockSetup)
{
    const uint32_t base = static_cast<uint32_t>(tip->GetBlockTime())+3600;
    seats = CommitteeAfter(tip).seats[0];
    const auto certified = make(tip,base,false);
    CBlockIndex* const held = Hold(certified);
    const auto entries = [&] { return WITH_LOCK(cs_main, return chainman.m_blockman.m_block_index.size()); };
    const auto stored = [&] { return WITH_LOCK(cs_main, return chainman.m_blockman.CalculateCurrentUsage()); };
    const size_t entries_before = entries();
    const uint64_t stored_before = stored();

    VerdictRecorder verdicts;
    // peer < 0: a block of this node's own.
    const auto process = [&](const std::shared_ptr<CBlock>& b, int64_t peer, bool asked) {
        std::optional<PosP2PBlockSenderScope> sender;
        if (peer >= 0) sender.emplace(peer,asked);
        bool new_block = true;
        BOOST_CHECK(!chainman.ProcessNewBlock(Params(),b,/*force_processing=*/true,&new_block));
        BOOST_CHECK(!new_block);
        BOOST_CHECK(!b->fChecked);
        BOOST_CHECK_EQUAL(entries(),entries_before);
        return verdicts.Take();
    };

    const auto forged = make(tip,base+1,true);
    BOOST_CHECK_EQUAL(process(forged,7,false),"bad-pos-finality-cert");
    BOOST_CHECK_EQUAL(process(forged,7,true),"bad-pos-finality-cert");
    // The same body from this node itself does reach CheckBlock, and so does a
    // certified one from a peer.
    BOOST_CHECK_EQUAL(process(forged,-1,false),"bad-blk-length");
    BOOST_CHECK_EQUAL(process(make(tip,base+2,false),7,false),"bad-blk-length");

    // For a header already held, the certificate the body carries is judged.
    const auto swapped = make(tip,base,true);
    BOOST_REQUIRE(swapped->GetHash() == certified->GetHash());
    BOOST_CHECK_EQUAL(process(swapped,7,true),"bad-pos-finality-cert");
    BOOST_CHECK_EQUAL(process(certified,7,false),"bad-blk-length");

    // One that cannot be judged yet reaches CheckBlock only as an answer.
    const auto child = make(held,base+3600,false);
    BOOST_CHECK_EQUAL(process(child,7,false),"pos-block-unrequested");
    BOOST_CHECK_EQUAL(process(child,7,true),"bad-blk-length");

    // No verdict above, CheckBlock's included, is kept as the block's.
    BOOST_CHECK_EQUAL(WITH_LOCK(cs_main, return held->nStatus) & (BLOCK_FAILED_MASK | BLOCK_HAVE_DATA),0U);
    BOOST_CHECK_EQUAL(stored(),stored_before);

    // The precheck by itself, as the compact block path uses it.
    LOCK(cs_main);
    BlockValidationState fine, bad, pending;
    BOOST_CHECK(chainman.PosPrecheckPeerBlock(*certified,false,fine));
    BOOST_CHECK(fine.IsValid());
    BOOST_CHECK(!chainman.PosPrecheckPeerBlock(*swapped,true,bad));
    BOOST_CHECK(bad.GetResult() == BlockValidationResult::BLOCK_MUTATED);
    BOOST_CHECK(!chainman.PosPrecheckPeerBlock(*child,false,pending));
    BOOST_CHECK(pending.GetResult() == BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE);
    BOOST_CHECK_EQUAL(chainman.m_blockman.m_block_index.size(),entries_before);
}

// A body this node asked a peer for stays asked for when it arrives as a
// compact block and its transactions, or as the full block after the compact
// one failed. The parent's committee is unknown throughout, so an answer is
// let through to CheckBlock, which refuses it for its second coinbase, and
// anything else is refused as unrequested.
BOOST_FIXTURE_TEST_CASE(compact_block_keeps_request, PeerBlockSetup)
{
    const uint32_t base = static_cast<uint32_t>(tip->GetBlockTime())+3600;
    seats = CommitteeAfter(tip).seats[0];
    CBlockIndex* const parent = Hold(make(tip,base,false));
    BOOST_REQUIRE(!PosRoundCommitteeOf(parent->GetBlockHash()));
    std::vector<std::shared_ptr<CBlock>> blocks;
    std::vector<CBlockIndex*> held;
    for (int i = 0; i < 3; ++i) {
        blocks.push_back(make(parent,base+3600+i,false,{Coinbase(2*i+1),Coinbase(2*i+2)}));
        held.push_back(Hold(blocks.back()));
    }
    // The tip is recent, so blocks near it are fetched directly.
    SetMockTime(tip->GetBlockTime());
    PeerManager& peers = *m_node.peerman;
    RegisteredPeers registered(peers);
    VerdictRecorder verdicts;

    {
        // Asked for, and answered with a compact block that lacks a transaction.
        TestPeer peer(peers,50);
        (void)peers.FetchBlock(peer.node.GetId(),*held[0]);
        peer.Compact(*blocks[0]);
        BOOST_CHECK_GT(peer.Sent(NetMsgType::GETBLOCKTXN),0U);
        BOOST_CHECK_EQUAL(verdicts.Take(),"");
        peer.Transactions(*blocks[0],blocks[0]->vtx[1]);
        BOOST_CHECK_EQUAL(verdicts.Take(),"bad-cb-multiple");
        BOOST_CHECK_EQUAL(peer.InFlight(),0U);
        // Not a fault a compact block is punished for.
        BOOST_CHECK(!peer.Dropped());
    }
    {
        // The transactions do not fit: the full block is asked for, while the
        // failed compact one stays on the books.
        TestPeer peer(peers,51);
        (void)peers.FetchBlock(peer.node.GetId(),*held[1]);
        peer.Compact(*blocks[1]);
        BOOST_CHECK_EQUAL(peer.Sent(NetMsgType::GETDATA),0U);
        peer.Transactions(*blocks[1],Coinbase(100));
        BOOST_CHECK_GT(peer.Sent(NetMsgType::GETDATA),0U);
        BOOST_CHECK_EQUAL(peer.InFlight(),1U);
        BOOST_CHECK_EQUAL(verdicts.Take(),"");
        peer.Send(NetMsgType::BLOCK,*blocks[1]);
        BOOST_CHECK_EQUAL(verdicts.Take(),"bad-cb-multiple");
    }
    {
        // Not asked for: nothing is rebuilt from it, whether or not the peer
        // follows up with the block, and the peer is not at fault.
        TestPeer peer(peers,52), other(peers,53);
        other.Send(NetMsgType::BLOCK,*blocks[2]);
        BOOST_CHECK_EQUAL(verdicts.Take(),"pos-block-unrequested");
        BOOST_CHECK(!other.Dropped());
        peer.Compact(*blocks[2]);
        BOOST_CHECK_EQUAL(verdicts.Take(),"");
        BOOST_CHECK_EQUAL(peer.Sent(NetMsgType::GETBLOCKTXN),0U);
        BOOST_CHECK(!peer.Dropped());
        // It announced the block all the same, and is now asked for the body.
        BOOST_CHECK_GT(peer.Sent(NetMsgType::GETDATA),0U);
        peer.Send(NetMsgType::BLOCK,*blocks[2]);
        BOOST_CHECK_EQUAL(verdicts.Take(),"bad-cb-multiple");
    }
}

// A forged certificate on a header this node holds costs the sender its
// connection when it comes in a compact block too, on either message of one,
// and counts against the budget every other delivery counts against.
BOOST_FIXTURE_TEST_CASE(compact_block_bad_certificate_punished, PeerBlockSetup)
{
    const uint32_t base = static_cast<uint32_t>(tip->GetBlockTime())+3600;
    seats = CommitteeAfter(tip).seats[0];
    const std::vector<CTransactionRef> txs{Coinbase(1),Coinbase(2)};
    const auto certified = make(tip,base,false,txs);
    const auto forged = make(tip,base,true,txs);
    BOOST_REQUIRE(forged->GetHash() == certified->GetHash());
    CBlockIndex* const held = Hold(certified);
    // Held while its parent's committee was unknown, so not yet found out.
    const auto forged_child = make(held,base+3600,true,{Coinbase(3),Coinbase(4)});
    CBlockIndex* const held_child = Hold(forged_child);
    SetMockTime(tip->GetBlockTime());
    PeerManager& peers = *m_node.peerman;
    RegisteredPeers registered(peers);
    VerdictRecorder verdicts;

    {
        // One failure, found when the transactions arrive: the committee
        // became known only after the compact block was taken up.
        TestPeer peer(peers,60,m_node.banman.get());
        (void)peers.FetchBlock(peer.node.GetId(),*held_child);
        peer.Compact(*forged_child);
        BOOST_CHECK_GT(peer.Sent(NetMsgType::GETBLOCKTXN),0U);
        BOOST_CHECK(!peer.Dropped());
        PosRecordRoundCommittee(CommitteeAfter(held));
        // Stands in for the parent having connected, for this delivery only.
        const uint32_t status = WITH_LOCK(cs_main, return held->nStatus);
        WITH_LOCK(cs_main, held->RaiseValidity(BLOCK_VALID_SCRIPTS));
        peer.Transactions(*forged_child,forged_child->vtx[1]);
        WITH_LOCK(cs_main, held->nStatus = status);
        BOOST_CHECK_EQUAL(verdicts.Take(),"bad-pos-finality-cert");
        BOOST_CHECK(peer.Dropped());
    }
    // Nine more on the compact block itself, from other addresses of the same
    // network group. Each is refused before a block is rebuilt from it.
    for (int i = 1; i < 10; ++i) {
        TestPeer peer(peers,60+i,m_node.banman.get());
        peer.Compact(*forged);
        BOOST_CHECK_EQUAL(verdicts.Take(),"");
        BOOST_CHECK_EQUAL(peer.Sent(NetMsgType::GETBLOCKTXN),0U);
        BOOST_CHECK_EQUAL(peer.InFlight(),0U);
        BOOST_CHECK(peer.Dropped());
    }
    {
        // The budget is spent: what was not asked for is ignored, unchecked,
        // compact or full, though the header is held.
        TestPeer peer(peers,80,m_node.banman.get());
        peer.Compact(*forged);
        peer.Send(NetMsgType::BLOCK,*forged);
        peer.Compact(*certified);
        BOOST_CHECK_EQUAL(verdicts.Take(),"");
        BOOST_CHECK_EQUAL(peer.Sent(NetMsgType::GETBLOCKTXN),0U);
        BOOST_CHECK_EQUAL(peer.InFlight(),0U);
        BOOST_CHECK(!peer.Dropped());
        // What was asked for is still looked at, and still punished.
        (void)peers.FetchBlock(peer.node.GetId(),*held);
        peer.Compact(*forged);
        BOOST_CHECK_EQUAL(peer.InFlight(),0U);
        BOOST_CHECK(peer.Dropped());
    }
    BOOST_CHECK_EQUAL(WITH_LOCK(cs_main, return held->nStatus) & (BLOCK_FAILED_MASK | BLOCK_HAVE_DATA),0U);
}

// The journal answers from an index in memory. Over a record of 10,000 signed
// heights every answer must be the one a pass over the whole record gives, and
// a signature on the tip must not read the record at all.
BOOST_AUTO_TEST_CASE(journal_index_answers_as_a_full_scan_at_scale)
{
    using Journal = PosFinalityJournal;
    using Standing = Journal::Standing;
    constexpr int HEIGHTS = 10000;
    const int prefix = int(Journal::MAX_PREFIX);
    // Deep enough that a reorganization can reach below what memory holds.
    BOOST_REQUIRE(HEIGHTS > 2 * prefix && size_t(HEIGHTS) > 2 * Journal::MAX_VOTE_HEIGHTS);
    CDBWrapper db(gArgs.GetDataDirNet() / "scale", 8 << 20, /*fMemory=*/true);
    const CPubKey id = signer.GetPubKey();

    std::deque<uint256> names;
    std::deque<CBlockIndex> blocks;
    std::map<uint256, const CBlockIndex*> known;
    auto make = [&](CBlockIndex* parent, uint32_t branch, const uint256& anchor, bool escape = false) {
        const int height = parent ? parent->nHeight + 1 : 0;
        names.push_back((CHashWriter(SER_GETHASH, 0) << branch << height).GetHash());
        auto& b = blocks.emplace_back();
        b.phashBlock = &names.back();
        b.pprev = parent;
        b.nHeight = height;
        b.finality_epoch = parent ? parent->finality_epoch + (escape ? 1 : 0) : 0;
        if (escape) b.nStatus |= BLOCK_POS_ESCAPE;
        b.m_anchor_hash = anchor;
        b.BuildSkip();
        known.emplace(b.GetBlockHash(), &b);
        return &b;
    };
    auto anchor = [](uint32_t n) { return (CHashWriter(SER_GETHASH, 0) << uint8_t{'a'} << n).GetHash(); };

    uint64_t lookups = 0;
    const Journal::History history = [&](const uint256& hash) -> const CBlockIndex* {
        ++lookups;
        const auto it = known.find(hash);
        return it == known.end() ? nullptr : it->second;
    };
    // What Bitcoin says of an anchor: replaced or standing, or nothing yet.
    std::set<uint256> gone;
    bool undecided = false;
    const Journal::Incomparable relate = [&](const CBlockIndex& held, const CBlockIndex& candidate) {
        if (undecided) return Journal::AnchorVerdict{Standing::UNDECIDED, PosAnchorRelation::UNKNOWN};
        const bool replaced = gone.count(held.m_anchor_hash) > 0;
        return Journal::AnchorVerdict{replaced ? Standing::REPLACED : Standing::STANDING,
            replaced && !gone.count(candidate.m_anchor_hash) ? PosAnchorRelation::INCOMPARABLE : PosAnchorRelation::COMPARABLE};
    };

    // The rule itself, as a pass over every final vote on disk.
    auto precedes = [](const CBlockIndex* held, const CBlockIndex& c, const CChain& chain) {
        return chain.Contains(held) && c.GetAncestor(held->nHeight) == held;
    };
    auto scan_allows = [&](const Journal& journal, const CBlockIndex& c, const CChain& chain) {
        for (const auto& prior : journal.Finals(id)) {
            const auto found = known.find(prior.block);
            if (found == known.end()) return false;
            const auto* held = found->second;
            if (held->nHeight != int(prior.height) || held->finality_epoch != prior.epoch) return false;
            if (precedes(held, c, chain)) continue;
            if (c.GetAncestor(held->nHeight) == held || held->GetAncestor(c.nHeight) == &c) continue;
            if (held->m_anchor_hash != c.m_anchor_hash &&
                relate(*held, c) == Journal::AnchorVerdict{Standing::REPLACED, PosAnchorRelation::INCOMPARABLE}) continue;
            bool released = false;
            for (auto p = c.pprev; p && p->finality_epoch > prior.epoch; p = p->pprev) {
                if (IsEscapeBlock(p) && chain.Contains(p) && held->nHeight >= p->nHeight &&
                    held->GetAncestor(p->nHeight) != p && held->GetAncestor(p->nHeight - 1) == p->pprev) {
                    released = true;
                    break;
                }
            }
            if (!released) return false;
        }
        return true;
    };
    auto scan_outstanding = [&](const Journal& journal, const CBlockIndex& c, const CChain& chain) {
        std::pair<bool, std::set<uint256>> out{false, {}};
        for (const auto& prior : journal.Finals(id)) {
            if (prior.block == c.GetBlockHash()) out.first = true;
            if (!precedes(known.at(prior.block), c, chain)) out.second.insert(prior.block);
        }
        return out;
    };
    // One candidate: the journal against the pass, for the verdict and for
    // what it hands the engine to judge.
    auto same = [&](Journal& journal, const CBlockIndex& c, const CChain& chain) {
        const bool expected = scan_allows(journal, c, chain);
        BOOST_CHECK_EQUAL(journal.Allows(id, c, chain, history, relate), expected);
        const auto outstanding = journal.Outstanding(id, c, chain, history);
        BOOST_REQUIRE(outstanding);
        const auto reference = scan_outstanding(journal, c, chain);
        std::set<uint256> held;
        for (const auto& rival : outstanding->rivals) BOOST_CHECK(held.insert(rival.block).second);
        BOOST_CHECK(held == reference.second);
        BOOST_CHECK_EQUAL(outstanding->own, reference.first);
        return expected;
    };

    const PosBytes share = Share(BlsDomain::FINAL, uint256{7});
    auto entry = [&](const CBlockIndex& b, PosSignKind kind = PosSignKind::FINAL_SIG, uint32_t round = 0) {
        PosFinalityEntry e;
        e.kind = kind;
        e.round = round;
        e.staker = id;
        e.height = b.nHeight;
        e.epoch = b.finality_epoch;
        e.parent = b.pprev->GetBlockHash();
        e.scope = PosScopeParent(b.pprev)->GetBlockHash();
        e.block = b.GetBlockHash();
        return e;
    };
    auto record = [&](Journal& journal, PosFinalityEntry e, const CChain& chain) {
        return bool(journal.Record(e, chain, history, relate, [&]() -> PosBytes {
            if (e.kind == PosSignKind::FINAL_SIG) {
                PosFinalSig f;
                f.height = e.height;
                f.epoch = e.epoch;
                f.block = e.block;
                f.parent = e.parent;
                f.sig = share;
                return PosEncode(f);
            }
            PosVote v;
            v.height = e.height;
            v.parent = e.parent;
            v.round = e.round;
            v.block = e.block;
            v.sig = share;
            return PosEncode(v);
        }));
    };
    auto encode = [](const PosFinalityEntry& e) {
        CDataStream stream(SER_DISK, 0);
        stream << e;
        return stream.str();
    };
    auto scan_votes = [&](uint32_t height) {
        std::vector<std::string> rows;
        const auto key = std::make_pair(uint8_t{'Z'}, id);
        std::unique_ptr<CDBIterator> it(db.NewIterator());
        for (it->Seek(key); it->Valid(); it->Next()) {
            std::pair<uint8_t, CPubKey> at;
            if (!it->GetKey(at) || at != key) break;
            PosFinalityEntry e;
            BOOST_REQUIRE(it->GetValue(e));
            if (e.height == height) rows.push_back(encode(e));
        }
        return rows;
    };
    auto votes = [&](Journal& journal, uint32_t height) {
        std::vector<std::string> rows;
        for (const auto& e : journal.Votes(id, height)) rows.push_back(encode(e));
        return rows;
    };

    // Sign 10,000 heights in order, as a member on every committee would: a
    // prevote, a certify vote and a final vote for each block.
    std::vector<CBlockIndex*> main{make(nullptr, 0, anchor(0))};
    for (int h = 1; h <= HEIGHTS; ++h) main.push_back(make(main.back(), 0, anchor(h / 10)));
    CChain active;
    Journal journal(db);
    BOOST_CHECK(journal.Votes(id, 1).empty());
    for (int h = 1; h <= HEIGHTS; ++h) {
        active.SetTip(main[h]);
        for (auto kind : {PosSignKind::PREVOTE, PosSignKind::PRECOMMIT, PosSignKind::FINAL_SIG}) {
            BOOST_REQUIRE(record(journal, entry(*main[h], kind), active));
        }
        BOOST_REQUIRE_EQUAL(journal.Votes(id, h).size(), 2U);
    }
    BOOST_REQUIRE_EQUAL(journal.Finals(id).size(), size_t(HEIGHTS));
    // One pass built each index, over a record still empty. No signature read
    // the record after that, and each looked up its own block only.
    BOOST_CHECK_EQUAL(journal.Cost().scans, 3U); // the two indexes, and Finals() just above
    BOOST_CHECK_EQUAL(journal.Cost().rows, uint64_t(HEIGHTS));
    BOOST_CHECK_EQUAL(lookups, uint64_t{3} * HEIGHTS);

    // A proposal on the tip of that record: no row read, no block looked up,
    // and far less time than one pass over the record takes.
    uint256 next_hash{(CHashWriter(SER_GETHASH, 0) << std::string{"next"}).GetHash()};
    CBlockIndex next;
    next.phashBlock = &next_hash;
    next.pprev = main[HEIGHTS];
    next.nHeight = HEIGHTS + 1;
    next.m_anchor_hash = anchor(HEIGHTS / 10 + 1);
    known.emplace(next_hash, &next);
    {
        using Clock = std::chrono::steady_clock;
        constexpr int INDEXED = 2000, SCANNED = 20;
        const auto cost = journal.Cost();
        lookups = 0;
        const auto begin = Clock::now();
        for (int i = 0; i < INDEXED; ++i) BOOST_REQUIRE(journal.Allows(id, next, active, history, relate));
        const auto indexed = std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - begin).count();
        BOOST_CHECK_EQUAL(journal.Cost().scans, cost.scans);
        BOOST_CHECK_EQUAL(journal.Cost().rows, cost.rows);
        BOOST_CHECK_EQUAL(lookups, 0U);
        const auto middle = Clock::now();
        for (int i = 0; i < SCANNED; ++i) BOOST_REQUIRE(scan_allows(journal, next, active));
        const auto scanned = std::chrono::duration_cast<std::chrono::nanoseconds>(Clock::now() - middle).count();
        BOOST_TEST_MESSAGE("authorization on the tip of " << HEIGHTS << " signed heights: " << indexed / INDEXED
            << " ns from the index, " << scanned / SCANNED << " ns by a pass over the record");
        BOOST_CHECK(indexed / INDEXED < scanned / SCANNED);
    }

    // Vote rows by height: from the index near the tip, from the record below.
    const uint32_t floor = HEIGHTS - Journal::MAX_VOTE_HEIGHTS + 1;
    for (uint32_t h : {uint32_t{1}, uint32_t{2}, uint32_t{5000}, floor - 1, floor, floor + 1, uint32_t(HEIGHTS - 1),
                       uint32_t(HEIGHTS), uint32_t(HEIGHTS + 1)}) {
        BOOST_CHECK(votes(journal, h) == scan_votes(h));
        BOOST_CHECK_EQUAL(scan_votes(h).size(), h <= uint32_t(HEIGHTS) ? 2U : 0U);
    }
    {
        const auto cost = journal.Cost();
        for (int i = 0; i < 100; ++i) BOOST_REQUIRE_EQUAL(journal.Votes(id, HEIGHTS - i).size(), 2U);
        BOOST_CHECK_EQUAL(journal.Cost().scans, cost.scans);
        BOOST_REQUIRE_EQUAL(journal.Votes(id, floor - 1).size(), 2U);
        BOOST_CHECK_EQUAL(journal.Cost().scans, cost.scans + 1);
    }

    // Candidates that make the index move: blocks of the active chain at and
    // below what memory holds, and branches forking at every depth, plain and
    // by an escape.
    std::vector<const CBlockIndex*> candidates{&next};
    for (int h : {1, 2, 5000, HEIGHTS - prefix - 1, HEIGHTS - prefix, HEIGHTS - prefix + 1, HEIGHTS - 1, HEIGHTS}) {
        candidates.push_back(main[h]);
    }
    uint32_t branch = 1;
    std::map<int, CBlockIndex*> plain, escaped;
    for (int fork : {0, 100, 5000, HEIGHTS - 10, HEIGHTS - 1}) {
        plain[fork] = make(main[fork], branch++, anchor(1000000 + fork));
        candidates.push_back(plain[fork]);
        candidates.push_back(make(plain[fork], branch++, plain[fork]->m_anchor_hash));
        auto* escape = make(main[fork], branch++, anchor(2000000 + fork), true);
        candidates.push_back(escape);
        escaped[fork] = make(escape, branch++, escape->m_anchor_hash);
        candidates.push_back(escaped[fork]);
    }
    auto sweep = [&](Journal& j, const CChain& chain) {
        std::pair<unsigned, unsigned> verdicts{0, 0};
        for (const bool unknown : {false, true}) {
            undecided = unknown;
            for (const auto* c : candidates) ++(same(j, *c, chain) ? verdicts.first : verdicts.second);
        }
        undecided = false;
        return verdicts;
    };
    // Every anchor stands: a branch is refused, the active chain is not.
    auto verdicts = sweep(journal, active);
    BOOST_CHECK(verdicts.first > 0 && verdicts.second > 0);
    BOOST_CHECK(!journal.Allows(id, *plain[HEIGHTS - 10], active, history, relate));
    // Bitcoin replaced the anchors of the upper half.
    for (int h = 5010; h <= HEIGHTS; h += 10) gone.insert(anchor(h / 10));
    verdicts = sweep(journal, active);
    BOOST_CHECK(verdicts.first > 0 && verdicts.second > 0);
    BOOST_CHECK(journal.Allows(id, *plain[HEIGHTS - 10], active, history, relate));
    BOOST_CHECK(!journal.Allows(id, *plain[100], active, history, relate));
    gone.clear();
    // An escape on the active chain releases the suffix it replaced.
    for (int fork : {HEIGHTS - 10, 100}) {
        CChain other;
        other.SetTip(escaped[fork]->pprev);
        BOOST_CHECK(journal.Allows(id, *escaped[fork], other, history, relate));
        verdicts = sweep(journal, other);
        BOOST_CHECK(verdicts.first > 0 && verdicts.second > 0);
    }

    // Bitcoin replaces the last anchors and the chain follows: the member
    // signs the new branch, with final votes of the old one left behind.
    const int fork = HEIGHTS - 10;
    gone = {anchor((fork + 1) / 10), anchor(HEIGHTS / 10)};
    CChain reorged;
    auto* tip = plain[fork];
    for (int i = 0; i < 5; ++i) {
        reorged.SetTip(tip);
        BOOST_CHECK(scan_allows(journal, *tip, reorged));
        // The height reopened on the same parent: its round 0 holds the votes
        // for the block Bitcoin dropped, so the new block is voted on later.
        if (i == 0) BOOST_CHECK(!record(journal, entry(*tip, PosSignKind::PREVOTE), reorged));
        BOOST_CHECK(record(journal, entry(*tip, PosSignKind::PREVOTE, 1), reorged));
        BOOST_CHECK(record(journal, entry(*tip, PosSignKind::PRECOMMIT, 1), reorged));
        BOOST_CHECK(record(journal, entry(*tip), reorged));
        tip = make(tip, branch++, tip->m_anchor_hash);
    }
    candidates.push_back(tip);
    sweep(journal, reorged);
    sweep(journal, active);
    // Bitcoin returns to the anchors it replaced: both branches bind again,
    // because no final vote was ever forgotten.
    gone.clear();
    BOOST_CHECK(!journal.Allows(id, *tip, reorged, history, relate));
    BOOST_CHECK(!journal.Allows(id, next, active, history, relate));
    sweep(journal, reorged);
    sweep(journal, active);
    for (uint32_t h : {uint32_t(fork), uint32_t(fork + 1), uint32_t(fork + 5), uint32_t(fork + 6)}) {
        BOOST_CHECK(votes(journal, h) == scan_votes(h));
    }

    // A journal opened on the same record builds the same index from disk.
    Journal second(db);
    sweep(second, active);
    sweep(second, reorged);
    for (uint32_t h : {uint32_t{1}, floor, uint32_t(fork + 1), uint32_t(HEIGHTS)}) {
        BOOST_CHECK(votes(second, h) == scan_votes(h));
    }
    // A row written through one journal is seen by the other before its next answer.
    gone = {anchor((fork + 1) / 10), anchor(HEIGHTS / 10)};
    reorged.SetTip(tip);
    for (auto kind : {PosSignKind::PREVOTE, PosSignKind::FINAL_SIG}) {
        BOOST_CHECK(record(second, entry(*tip, kind), reorged));
    }
    BOOST_CHECK(votes(journal, tip->nHeight) == scan_votes(tip->nHeight));
    // Two for the block of the first chain at this height, one for this one.
    BOOST_CHECK_EQUAL(votes(journal, tip->nHeight).size(), 3U);
    BOOST_CHECK_EQUAL(journal.Finals(id).size(), size_t(HEIGHTS) + 6);
    gone.clear();
    sweep(journal, active);
    sweep(journal, reorged);

    // Back on the tip, the record is not read again.
    BOOST_CHECK(!journal.Allows(id, next, active, history, relate));
    const auto settled = journal.Cost();
    for (int i = 0; i < 500; ++i) BOOST_CHECK(!journal.Allows(id, next, active, history, relate));
    BOOST_CHECK_EQUAL(journal.Cost().scans, settled.scans);
    BOOST_CHECK_EQUAL(journal.Cost().rows, settled.rows);
}

BOOST_AUTO_TEST_CASE(malformed_signing_output)
{
    CDBWrapper db(gArgs.GetDataDirNet() / "bad-output",1<<20);
    PosFinalityJournal journal(db);
    PosFinalityEntry e;
    e.height = 1;
    e.parent = e.scope = hashes[0];
    e.block = hashes[1];
    e.staker = signer.GetPubKey();
    CChain chain;
    chain.SetTip(&index[1]);
    BOOST_CHECK(!journal.Record(e,chain,[&](const auto&){ return &index[1]; },{},[]{ return PosBytes{1}; }));
}

struct EscapePosSetup : public TestingSetup {
    EscapePosSetup()
        : TestingSetup("elementsregtest", "", {"-con_pos=1", "-con_blocksubsidy=0"}) {}
};

BOOST_FIXTURE_TEST_CASE(escape_template_case1_fills_and_filters, EscapePosSetup)
{
    auto& manager = *m_node.chainman;
    struct Restore {
        bool pos{g_con_pos}, vrf{g_pos_vrf}, bls{g_pos_bls}, pub{g_pos_public_committee};
        bool heights{g_con_blockheightinheader}, sign{g_signed_blocks};
        bool anchors{g_con_bitcoin_anchor}, validate{g_validate_anchor};
        bool any_asset{g_con_any_asset_fees};
        int activation{g_pos_finality_height}, size{g_pos_committee_size};
        int hardening{g_pos_hardening_height};
        uint32_t unbonding{g_pos_unbonding_period};
        uint64_t min_stake{g_pos_min_stake};
        StakeRegistry* prev_scratch{StakeRegistry::t_scratch};
        ~Restore()
        {
            StakeRegistry::t_scratch = prev_scratch;
            g_con_pos = pos;
            g_pos_vrf = vrf;
            g_pos_bls = bls;
            g_pos_public_committee = pub;
            g_con_blockheightinheader = heights;
            g_signed_blocks = sign;
            g_con_bitcoin_anchor = anchors;
            g_validate_anchor = validate;
            g_con_any_asset_fees = any_asset;
            g_pos_finality_height = activation;
            g_pos_committee_size = size;
            g_pos_hardening_height = hardening;
            g_pos_unbonding_period = unbonding;
            g_pos_min_stake = min_stake;
            ExchangeRateMap::GetInstance().ResetToBootstrapRates();
            PosRoundCommitteesResetForTesting();
        }
    } restore;
    g_con_pos = g_pos_vrf = g_pos_bls = g_pos_public_committee = true;
    g_con_blockheightinheader = g_signed_blocks = g_con_bitcoin_anchor = true;
    g_con_any_asset_fees = true;
    g_validate_anchor = false;
    g_pos_finality_height = 1;
    g_pos_hardening_height = 0;
    g_pos_unbonding_period = 1;
    g_pos_committee_size = 4;
    g_pos_min_stake = 0;

    CKey leader, other;
    leader.MakeNewKey(true);
    other.MakeNewKey(true);
    StakeRegistry local;
    local.SetStake(leader.GetPubKey(), 1000 * COIN);
    local.SetBls(leader.GetPubKey(), BlsDerivePubKey(PosBytes(32, 7)).value());
    StakeRegistry::t_scratch = &local;

    const CAsset asset_b(uint256{222});
    ExchangeRateMap::GetInstance()[asset_b] = CAssetExchangeRate(exchange_rate_scale);

    LOCK2(cs_main, m_node.mempool->cs);
    CBlockIndex* tip = manager.ActiveChain().Tip();
    BOOST_REQUIRE(tip != nullptr);
    CCoinsViewCache& coins = manager.ActiveChainstate().CoinsTip();
    TestMemPoolEntryHelper entry;

    auto seed_coin = [&](uint8_t id, const CAsset& asset, CAmount amt, const CScript& spk) {
        const COutPoint op(uint256{id}, 0);
        coins.AddCoin(op, Coin(CTxOut(asset, amt, spk), 0, false), false);
        return op;
    };
    const CScript op_true = CScript() << OP_TRUE;
    const CScript stake_spk = BuildStakeScript(other.GetPubKey(), 10);
    BOOST_REQUIRE(StakeFromTxOut(CTxOut(::policyAsset, 5 * COIN, stake_spk)).has_value());
    const COutPoint op_seq = seed_coin(101, ::policyAsset, 10 * COIN, op_true);
    const COutPoint op_asset_b = seed_coin(102, asset_b, 10 * COIN, op_true);
    const COutPoint op_stake_src = seed_coin(103, ::policyAsset, 10 * COIN, op_true);
    const COutPoint op_stake_utxo = seed_coin(104, ::policyAsset, 10 * COIN, stake_spk);
    const COutPoint op_deleg_src = seed_coin(105, ::policyAsset, 10 * COIN, op_true);
    const COutPoint op_deleg_utxo = seed_coin(106, ::policyAsset, 1 * COIN, BuildDelegationScript(other.GetPubKey(), leader.GetPubKey()));
    const COutPoint op_payout_src = seed_coin(107, ::policyAsset, 10 * COIN, op_true);
    PosPayoutPolicy dummy_pol;
    dummy_pol.activation = 100;
    dummy_pol.mode = PosPayoutMode::DIRECT;
    dummy_pol.script = op_true;
    const COutPoint op_payout_utxo = seed_coin(108, ::policyAsset, 1 * COIN, BuildPayoutScript(other.GetPubKey(), dummy_pol));
    const COutPoint op_pot_src = seed_coin(109, ::policyAsset, 10 * COIN, op_true);
    const COutPoint op_pot_utxo = seed_coin(110, ::policyAsset, 1 * COIN, BuildPotScript(leader.GetPubKey()));

    auto make_tx = [](const COutPoint& in, const CAsset& asset, CAmount fee,
                      const std::vector<CTxOut>& outs) {
        CMutableTransaction tx;
        tx.nVersion = 2;
        tx.vin.emplace_back(in);
        for (const auto& o : outs) tx.vout.push_back(o);
        tx.vout.emplace_back(asset, fee, CScript());
        return tx;
    };

    // Two valid ordinary transactions (SEQ fee and second-asset fee).
    const auto pay_seq = make_tx(op_seq, ::policyAsset, 10000, {CTxOut(::policyAsset, 10 * COIN - 10000, op_true)});
    const auto pay_b = make_tx(op_asset_b, asset_b, 20000, {CTxOut(asset_b, 10 * COIN - 20000, op_true)});
    m_node.mempool->addUnchecked(entry.Fee(10000).Time(GetTime()).FromTx(pay_seq));
    m_node.mempool->addUnchecked(CTxMemPoolEntry(
        MakeTransactionRef(pay_b), 20000, asset_b, CValue(20000), GetTime(), 1, false, 4, LockPoints(), {}));

    // Excluded transactions: stake creation + ordinary child, stake spend, delegation creation + child,
    // delegation spend, payout creation, payout spend, pot creation, pot spend.
    const auto stake_create = make_tx(op_stake_src, ::policyAsset, 15000, {
        CTxOut(::policyAsset, 5 * COIN, stake_spk),
        CTxOut(::policyAsset, 5 * COIN - 15000, op_true),
    });
    const auto stake_child = make_tx(COutPoint(stake_create.GetHash(), 1), ::policyAsset, 25000, {
        CTxOut(::policyAsset, 5 * COIN - 40000, op_true),
    });
    const auto stake_spend = make_tx(op_stake_utxo, ::policyAsset, 15000, {
        CTxOut(::policyAsset, 10 * COIN - 15000, op_true),
    });
    const auto deleg_create = make_tx(op_deleg_src, ::policyAsset, 15000, {
        CTxOut(::policyAsset, 1 * COIN, BuildDelegationScript(other.GetPubKey(), leader.GetPubKey())),
        CTxOut(::policyAsset, 9 * COIN - 15000, op_true),
    });
    const auto deleg_child = make_tx(COutPoint(deleg_create.GetHash(), 1), ::policyAsset, 25000, {
        CTxOut(::policyAsset, 9 * COIN - 40000, op_true),
    });
    const auto deleg_spend = make_tx(op_deleg_utxo, ::policyAsset, 15000, {
        CTxOut(::policyAsset, 1 * COIN - 15000, op_true),
    });
    const auto payout_create = make_tx(op_payout_src, ::policyAsset, 15000, {
        CTxOut(::policyAsset, 1 * COIN, BuildPayoutScript(other.GetPubKey(), dummy_pol)),
        CTxOut(::policyAsset, 9 * COIN - 15000, op_true),
    });
    const auto payout_spend = make_tx(op_payout_utxo, ::policyAsset, 15000, {
        CTxOut(::policyAsset, 1 * COIN - 15000, op_true),
    });
    const auto pot_create = make_tx(op_pot_src, ::policyAsset, 15000, {
        CTxOut(::policyAsset, 1 * COIN, BuildPotScript(leader.GetPubKey())),
        CTxOut(::policyAsset, 9 * COIN - 15000, op_true),
    });
    const auto pot_spend = make_tx(op_pot_utxo, ::policyAsset, 15000, {
        CTxOut(::policyAsset, 1 * COIN - 15000, op_true),
    });
    for (const auto& excluded : {stake_create, stake_child, stake_spend, deleg_create, deleg_child,
                                 deleg_spend, payout_create, payout_spend, pot_create, pot_spend}) {
        m_node.mempool->addUnchecked(entry.Fee(15000).Time(GetTime()).FromTx(excluded));
    }

    auto verify_filled = [&](const CScript& expected_payee) {
        auto esc = PosEscapeTemplate(manager, *tip, leader, {tip->m_anchor_height + 3, uint256{99}});
        BOOST_REQUIRE(esc != nullptr);
        BOOST_REQUIRE_EQUAL(esc->vtx.size(), 3U);
        std::set<uint256> included;
        for (size_t i = 1; i < esc->vtx.size(); ++i) included.insert(esc->vtx[i]->GetHash());
        BOOST_CHECK(included.count(pay_seq.GetHash()) == 1);
        BOOST_CHECK(included.count(pay_b.GetHash()) == 1);
        CAmountMap paid;
        for (const auto& out : esc->vtx[0]->vout) {
            if (out.nValue.IsExplicit() && out.nValue.GetAmount() > 0) {
                BOOST_CHECK(out.scriptPubKey == expected_payee);
                paid[out.nAsset.GetAsset()] += out.nValue.GetAmount();
            }
        }
        BOOST_CHECK_EQUAL(paid[::policyAsset], 10000);
        BOOST_CHECK_EQUAL(paid[asset_b], 20000);
        BlockValidationState state;
        BOOST_CHECK(TestBlockValidity(state, Params(), manager.ActiveChainstate(), *esc, tip, false, true));
    };

    // 1) Default leader payout script.
    verify_filled(PosRequiredCoinbaseScript(leader.GetPubKey(), tip->nHeight + 1, PosPayoutSeedForChild(tip)));

    // 2) DIRECT payout policy active at tip->nHeight + 1.
    PosPayoutPolicy direct;
    direct.activation = tip->nHeight + 1;
    direct.mode = PosPayoutMode::DIRECT;
    direct.script = GetScriptForDestination(WitnessV0KeyHash(other.GetPubKey().GetID()));
    local.AddUtxoPayout(COutPoint(uint256{200}, 0), leader.GetPubKey(), direct);
    verify_filled(direct.script);

    // 3) SPLIT payout policy active (coinbase pays BuildPotScript, valid in escape).
    PosPayoutPolicy split;
    split.activation = tip->nHeight + 1;
    split.mode = PosPayoutMode::SPLIT;
    split.commission_bp = 0;
    local.AddUtxoPayout(COutPoint(uint256{201}, 0), leader.GetPubKey(), split);
    verify_filled(BuildPotScript(leader.GetPubKey()));
}

BOOST_FIXTURE_TEST_CASE(escape_template_fallbacks_to_empty, EscapePosSetup)
{
    auto& manager = *m_node.chainman;
    struct Restore {
        bool pos{g_con_pos}, vrf{g_pos_vrf}, bls{g_pos_bls}, pub{g_pos_public_committee};
        bool heights{g_con_blockheightinheader}, sign{g_signed_blocks};
        bool anchors{g_con_bitcoin_anchor}, validate{g_validate_anchor};
        int activation{g_pos_finality_height}, size{g_pos_committee_size};
        uint32_t unbonding{g_pos_unbonding_period};
        uint64_t min_stake{g_pos_min_stake};
        StakeRegistry* prev_scratch{StakeRegistry::t_scratch};
        ~Restore()
        {
            StakeRegistry::t_scratch = prev_scratch;
            g_con_pos = pos;
            g_pos_vrf = vrf;
            g_pos_bls = bls;
            g_pos_public_committee = pub;
            g_con_blockheightinheader = heights;
            g_signed_blocks = sign;
            g_con_bitcoin_anchor = anchors;
            g_validate_anchor = validate;
            g_pos_finality_height = activation;
            g_pos_committee_size = size;
            g_pos_unbonding_period = unbonding;
            g_pos_min_stake = min_stake;
            PosRoundCommitteesResetForTesting();
        }
    } restore;
    g_con_pos = g_pos_vrf = g_pos_bls = g_pos_public_committee = true;
    g_con_blockheightinheader = g_signed_blocks = g_con_bitcoin_anchor = true;
    g_validate_anchor = false;
    g_pos_finality_height = 1;
    g_pos_unbonding_period = 1;
    g_pos_committee_size = 4;
    g_pos_min_stake = 0;

    CKey leader, other;
    leader.MakeNewKey(true);
    other.MakeNewKey(true);
    StakeRegistry local;
    local.SetStake(leader.GetPubKey(), 1000 * COIN);
    local.SetBls(leader.GetPubKey(), BlsDerivePubKey(PosBytes(32, 9)).value());
    StakeRegistry::t_scratch = &local;

    LOCK2(cs_main, m_node.mempool->cs);
    CBlockIndex* tip = manager.ActiveChain().Tip();
    BOOST_REQUIRE(tip != nullptr);
    const COutPoint op_valid(uint256{151}, 0);
    manager.ActiveChainstate().CoinsTip().AddCoin(
        op_valid, Coin(CTxOut(::policyAsset, 10 * COIN, CScript() << OP_TRUE), 0, false), false);
    CMutableTransaction pay;
    pay.nVersion = 2;
    pay.vin.emplace_back(op_valid);
    pay.vout.emplace_back(::policyAsset, 10 * COIN - 10000, CScript() << OP_TRUE);
    pay.vout.emplace_back(::policyAsset, 10000, CScript());
    TestMemPoolEntryHelper entry;
    m_node.mempool->addUnchecked(entry.Fee(10000).Time(GetTime()).FromTx(pay));

    // 1) DIRECT payout script that would mutate stake -> falls back to coinbase-only escape.
    PosPayoutPolicy bad_stake_pol;
    bad_stake_pol.activation = tip->nHeight + 1;
    bad_stake_pol.mode = PosPayoutMode::DIRECT;
    bad_stake_pol.script = BuildStakeScript(other.GetPubKey(), 10);
    BOOST_REQUIRE(StakeFromTxOut(CTxOut(::policyAsset, 1, bad_stake_pol.script)).has_value());
    local.AddUtxoPayout(COutPoint(uint256{152}, 0), leader.GetPubKey(), bad_stake_pol);
    auto esc1 = PosEscapeTemplate(manager, *tip, leader, {tip->m_anchor_height + 3, uint256{88}});
    BOOST_REQUIRE(esc1 != nullptr);
    BOOST_CHECK_EQUAL(esc1->vtx.size(), 1U);
    BlockValidationState state;
    BOOST_CHECK(TestBlockValidity(state, Params(), manager.ActiveChainstate(), *esc1, tip, false, true));

    // 2) DIRECT payout script colliding with SEQESC archive tag -> falls back to coinbase-only escape.
    PosPayoutPolicy bad_tag_pol;
    bad_tag_pol.activation = tip->nHeight + 1;
    bad_tag_pol.mode = PosPayoutMode::DIRECT;
    bad_tag_pol.script = CScript() << OP_RETURN << PosBytes{'S', 'E', 'Q', 'E', 'S', 'C'};
    local.AddUtxoPayout(COutPoint(uint256{153}, 0), leader.GetPubKey(), bad_tag_pol);
    auto esc2 = PosEscapeTemplate(manager, *tip, leader, {tip->m_anchor_height + 3, uint256{89}});
    BOOST_REQUIRE(esc2 != nullptr);
    BOOST_CHECK_EQUAL(esc2->vtx.size(), 1U);
    BOOST_CHECK(TestBlockValidity(state, Params(), manager.ActiveChainstate(), *esc2, tip, false, true));

    // 3) Invalid mempool transaction (script fails OP_FALSE) -> falls back to coinbase-only escape.
    StakeRegistry clean;
    clean.SetStake(leader.GetPubKey(), 1000 * COIN);
    clean.SetBls(leader.GetPubKey(), BlsDerivePubKey(PosBytes(32, 9)).value());
    StakeRegistry::t_scratch = &clean;
    const COutPoint op_bad(uint256{154}, 0);
    manager.ActiveChainstate().CoinsTip().AddCoin(
        op_bad, Coin(CTxOut(::policyAsset, 10 * COIN, CScript() << OP_FALSE), 0, false), false);
    CMutableTransaction bad_tx;
    bad_tx.nVersion = 2;
    bad_tx.vin.emplace_back(op_bad);
    bad_tx.vout.emplace_back(::policyAsset, 10 * COIN - 20000, CScript() << OP_TRUE);
    bad_tx.vout.emplace_back(::policyAsset, 20000, CScript());
    m_node.mempool->addUnchecked(entry.Fee(20000).Time(GetTime()).FromTx(bad_tx));
    auto esc3 = PosEscapeTemplate(manager, *tip, leader, {tip->m_anchor_height + 3, uint256{90}});
    BOOST_REQUIRE(esc3 != nullptr);
    BOOST_CHECK_EQUAL(esc3->vtx.size(), 1U);
    BOOST_CHECK(TestBlockValidity(state, Params(), manager.ActiveChainstate(), *esc3, tip, false, true));

    // 4) Escape whose earliest valid timestamp exceeds now + POS_PARENT_AHEAD_SLACK_SECONDS
    //    returns nullptr instead of signing/journaling a future-deferred block.
    const uint32_t orig_time = tip->nTime;
    tip->nTime = static_cast<uint32_t>(GetTime() + 120);
    BOOST_CHECK(PosEscapeTemplate(manager, *tip, leader, {tip->m_anchor_height + 3, uint256{91}}, true) == nullptr);
    BOOST_CHECK(PosEscapeTemplate(manager, *tip, leader, {tip->m_anchor_height + 3, uint256{91}}, false) == nullptr);
    tip->nTime = orig_time;

    // 5) Positive peer clock offset (+30s) in GetAdjustedTime() must NOT suppress
    //    escape production: clamp preferred timestamp to now + POS_PARENT_AHEAD_SLACK_SECONDS.
    {
        struct ResetTime { ~ResetTime() { TestOnlyResetTimeData(); } } reset_time;
        TestOnlyResetTimeData();
        for (int i = 1; i <= 4; ++i) {
            CNetAddr addr;
            addr.SetInternal("escape-offset-" + ToString(i));
            AddTimeData(addr, 30);
        }
        BOOST_REQUIRE_EQUAL(GetTimeOffset(), 30);
        auto esc_off = PosEscapeTemplate(manager, *tip, leader, {tip->m_anchor_height + 3, uint256{92}}, false);
        BOOST_REQUIRE(esc_off != nullptr);
        BOOST_CHECK_LE(esc_off->GetBlockTime(), GetTime() + POS_PARENT_AHEAD_SLACK_SECONDS);
    }

    // 6) TestEscapeBlockValidity fails closed when parent is not on the active chain.
    CBlockIndex orphan(*tip);
    const uint256 orphan_hash{250};
    orphan.phashBlock = &orphan_hash;
    BlockValidationState orphan_state;
    BOOST_CHECK(!TestEscapeBlockValidity(manager, *esc3, orphan, orphan_state));
    BOOST_CHECK_EQUAL(orphan_state.GetRejectReason(), "escape-parent-not-active");
}

BOOST_FIXTURE_TEST_CASE(escape_template_case2_rewinds_suffix_and_replays, EscapePosSetup)
{
    auto& manager = *m_node.chainman;
    struct Restore {
        bool pos{g_con_pos}, vrf{g_pos_vrf}, bls{g_pos_bls}, pub{g_pos_public_committee};
        bool heights{g_con_blockheightinheader}, sign{g_signed_blocks};
        bool anchors{g_con_bitcoin_anchor}, validate{g_validate_anchor};
        int activation{g_pos_finality_height}, size{g_pos_committee_size};
        int hardening{g_pos_hardening_height};
        uint32_t unbonding{g_pos_unbonding_period};
        int round_certs{g_pos_round_certs_height};
        uint64_t min_stake{g_pos_min_stake};
        StakeRegistry* prev_scratch{StakeRegistry::t_scratch};
        ~Restore()
        {
            StakeRegistry::t_scratch = prev_scratch;
            g_con_pos = pos;
            g_pos_vrf = vrf;
            g_pos_bls = bls;
            g_pos_public_committee = pub;
            g_con_blockheightinheader = heights;
            g_signed_blocks = sign;
            g_con_bitcoin_anchor = anchors;
            g_validate_anchor = validate;
            g_pos_finality_height = activation;
            g_pos_committee_size = size;
            g_pos_hardening_height = hardening;
            g_pos_unbonding_period = unbonding;
            g_pos_round_certs_height = round_certs;
            g_pos_min_stake = min_stake;
            PosRoundCommitteesResetForTesting();
            SetMainchainValidatedTipForTesting({}, -1, {});
            SetAnchorStandingJudgeForTesting({});
        }
    } restore;
    g_con_pos = g_pos_vrf = g_pos_bls = g_pos_public_committee = true;
    g_con_blockheightinheader = g_signed_blocks = g_con_bitcoin_anchor = true;
    g_validate_anchor = true;
    g_pos_round_certs_height = 1;
    g_pos_finality_height = 1;
    g_pos_hardening_height = 0;
    g_pos_unbonding_period = 1;
    g_pos_committee_size = 4;
    g_pos_min_stake = 0;
    SetAnchorStandingJudgeForTesting([](const auto& refs) {
        return std::vector<AnchorStanding>(refs.size(), AnchorStanding::Standing);
    });

    CKey leader, other;
    leader.MakeNewKey(true);
    other.MakeNewKey(true);
    const PosBytes bls_mat(32, 11);
    const auto bls_pk = BlsDerivePubKey(bls_mat).value();
    const uint256 genesis_hash = Params().GetConsensus().hashGenesisBlock;

    // Register leader in a scratch registry and also record the parent's payout policy.
    StakeRegistry live_reg;
    live_reg.SetStake(leader.GetPubKey(), 1000 * COIN);
    live_reg.SetBls(leader.GetPubKey(), bls_pk);
    PosPayoutPolicy parent_pol;
    parent_pol.activation = 1;
    parent_pol.mode = PosPayoutMode::DIRECT;
    parent_pol.script = GetScriptForDestination(WitnessV0KeyHash(other.GetPubKey().GetID()));
    live_reg.AddUtxoPayout(COutPoint(uint256{160}, 0), leader.GetPubKey(), parent_pol);
    StakeRegistry::t_scratch = &live_reg;

    CBlockIndex* parent{nullptr};
    const CScript op_true = CScript() << OP_TRUE;
    COutPoint op_b1_ord, op_b1_stake, op_mem_indep, op_mem_stake;
    CMutableTransaction tx_b1_ord, tx_b1_stake, tx_mem_dep_ord, tx_mem_dep_stake, tx_mem_indep, tx_mem_stake;
    std::shared_ptr<CBlock> b1;
    {
        LOCK(cs_main);
        parent = manager.ActiveChain().Tip();
        BOOST_REQUIRE(parent != nullptr);
        CCoinsViewCache& coins = manager.ActiveChainstate().CoinsTip();
        auto seed = [&](uint8_t id) {
            COutPoint op(uint256{id}, 0);
            coins.AddCoin(op, Coin(CTxOut(::policyAsset, 10 * COIN, op_true), 0, false), false);
            return op;
        };
        op_b1_ord = seed(161);
        op_b1_stake = seed(162);
        op_mem_indep = seed(163);
        op_mem_stake = seed(164);

        // Build a real certified-but-unfinalized block B1 on top of `parent` containing:
        // - tx_b1_ord: ordinary payment (should be replayed into the escape block)
        // - tx_b1_stake: stake creation + ordinary change (must be excluded from escape)
        tx_b1_ord.nVersion = 2;
        tx_b1_ord.vin.emplace_back(op_b1_ord);
        tx_b1_ord.vout.emplace_back(::policyAsset, 10 * COIN - 10000, op_true);
        tx_b1_ord.vout.emplace_back(::policyAsset, 10000, CScript());

        const CScript stake_spk = BuildStakeScript(other.GetPubKey(), 10);
        BOOST_REQUIRE(StakeFromTxOut(CTxOut(::policyAsset, 5 * COIN, stake_spk)).has_value());
        tx_b1_stake.nVersion = 2;
        tx_b1_stake.vin.emplace_back(op_b1_stake);
        tx_b1_stake.vout.emplace_back(::policyAsset, 5 * COIN, stake_spk);
        tx_b1_stake.vout.emplace_back(::policyAsset, 5 * COIN - 10000, op_true);
        tx_b1_stake.vout.emplace_back(::policyAsset, 10000, CScript());

        b1 = std::make_shared<CBlock>();
        const auto& consensus = Params().GetConsensus();
        b1->nVersion = 0x20000000;
        b1->hashPrevBlock = parent->GetBlockHash();
        b1->block_height = parent->nHeight + 1;
        // Anchor unchanged from parent so CheckMainchainAnchor skips RPC while g_validate_anchor=true.
        b1->m_anchor_height = parent->m_anchor_height;
        b1->m_anchor_hash = parent->m_anchor_hash.IsNull() ? uint256{171} : parent->m_anchor_hash;
        if (parent->m_anchor_hash.IsNull()) parent->m_anchor_hash = b1->m_anchor_hash;
        SetMainchainValidatedTipForTesting(b1->m_anchor_hash, b1->m_anchor_height, b1->m_anchor_hash);
        b1->nTime = static_cast<uint32_t>(std::max<int64_t>(GetTime() - 1800, parent->GetMedianTimePast() + 1));
        b1->nBits = 0;
        b1->nNonce = 0;
        b1->proof.challenge = BuildPosBlsChallenge(leader.GetPubKey());
        const auto vrf = VrfProve(leader, PosSeedForChild(parent)).value();
        CMutableTransaction cb;
        cb.vin.resize(1);
        cb.vin[0].prevout.SetNull();
        cb.vin[0].scriptSig = CScript{} << (parent->nHeight + 1) << OP_0;
        cb.vout.emplace_back(::policyAsset, 0, BuildPosVrfCommitment(vrf));
        cb.vout.emplace_back(::policyAsset, 20000, parent_pol.script);
        b1->vtx.push_back(MakeTransactionRef(std::move(cb)));
        b1->vtx.push_back(MakeTransactionRef(tx_b1_ord));
        b1->vtx.push_back(MakeTransactionRef(tx_b1_stake));
        GenerateCoinbaseCommitment(*b1, parent, consensus);
        b1->hashMerkleRoot = BlockMerkleRoot(*b1);

        PosRoundCert q;
        q.form = PosRoundCertForm::QUORUM;
        q.round = 0;
        q.bitfield = {1};
        q.seats = 1;
        q.agg_sig = BlsSignIn(BlsDomain::PRECOMMIT, bls_mat,
                              PosPrecommitDigest(genesis_hash, b1->block_height, parent->GetBlockHash(), 0, b1->GetHash())).value();
        BOOST_REQUIRE(leader.Sign(PosQuorumCertHdrDigest(genesis_hash, b1->block_height, parent->GetBlockHash(),
                                                         0, b1->GetHash(), q.bitfield, q.agg_sig),
                                  q.leader_sig));
        b1->proof.solution = EncodePosRoundCertSolution(q);
    }

    // Connect B1 so it becomes the active tip with disk block + undo data.
    bool new_block = false;
    BOOST_REQUIRE(manager.ProcessNewBlock(Params(), b1, true, &new_block));
    {
        LOCK(cs_main);
        BOOST_REQUIRE(manager.ActiveChain().Tip() != parent);
        BOOST_REQUIRE_EQUAL(manager.ActiveChain().Height(), parent->nHeight + 1);
        BOOST_CHECK_EQUAL(live_reg.GetWeight(other.GetPubKey()), uint64_t(5 * COIN));
    }
    // Disable live Bitcoin RPC check for the escape template's +3 anchor in this unit test.
    g_validate_anchor = false;

    // Populate active mempool on top of B1.
    std::shared_ptr<CBlock> esc;
    {
        LOCK2(cs_main, m_node.mempool->cs);
        TestMemPoolEntryHelper entry;
        // Spends tx_b1_ord (valid once tx_b1_ord is replayed from B1!).
        tx_mem_dep_ord.nVersion = 2;
        tx_mem_dep_ord.vin.emplace_back(tx_b1_ord.GetHash(), 0);
        tx_mem_dep_ord.vout.emplace_back(::policyAsset, 10 * COIN - 25000, op_true);
        tx_mem_dep_ord.vout.emplace_back(::policyAsset, 15000, CScript());
        m_node.mempool->addUnchecked(entry.Fee(15000).Time(GetTime()).FromTx(tx_mem_dep_ord));

        // Spends ordinary change of tx_b1_stake (MUST be excluded because tx_b1_stake is excluded!).
        tx_mem_dep_stake.nVersion = 2;
        tx_mem_dep_stake.vin.emplace_back(tx_b1_stake.GetHash(), 1);
        tx_mem_dep_stake.vout.emplace_back(::policyAsset, 5 * COIN - 25000, op_true);
        tx_mem_dep_stake.vout.emplace_back(::policyAsset, 15000, CScript());
        m_node.mempool->addUnchecked(entry.Fee(15000).Time(GetTime()).FromTx(tx_mem_dep_stake));

        // Independent ordinary tx spending a coin from `parent`.
        tx_mem_indep.nVersion = 2;
        tx_mem_indep.vin.emplace_back(op_mem_indep);
        tx_mem_indep.vout.emplace_back(::policyAsset, 10 * COIN - 12000, op_true);
        tx_mem_indep.vout.emplace_back(::policyAsset, 12000, CScript());
        m_node.mempool->addUnchecked(entry.Fee(12000).Time(GetTime()).FromTx(tx_mem_indep));

        // Stake creation in mempool (MUST be excluded!).
        tx_mem_stake.nVersion = 2;
        tx_mem_stake.vin.emplace_back(op_mem_stake);
        tx_mem_stake.vout.emplace_back(::policyAsset, 5 * COIN, BuildStakeScript(other.GetPubKey(), 10));
        tx_mem_stake.vout.emplace_back(::policyAsset, 5 * COIN - 15000, op_true);
        tx_mem_stake.vout.emplace_back(::policyAsset, 15000, CScript());
        m_node.mempool->addUnchecked(entry.Fee(15000).Time(GetTime()).FromTx(tx_mem_stake));

        const uint256 tip_before = manager.ActiveChain().Tip()->GetBlockHash();
        const uint256 coins_before = manager.ActiveChainstate().CoinsTip().GetBestBlock();

        esc = PosEscapeTemplate(manager, *parent, leader, {parent->m_anchor_height + 3, uint256{173}});
        BOOST_REQUIRE(esc != nullptr);
        BOOST_CHECK(esc->hashPrevBlock == parent->GetBlockHash());
        BOOST_CHECK_EQUAL(esc->block_height, uint32_t(parent->nHeight + 1));

        // Live chainstate, coins view, and stake registry must remain completely untouched.
        BOOST_CHECK(manager.ActiveChain().Tip()->GetBlockHash() == tip_before);
        BOOST_CHECK(manager.ActiveChainstate().CoinsTip().GetBestBlock() == coins_before);
        BOOST_CHECK_EQUAL(live_reg.GetWeight(other.GetPubKey()), uint64_t(5 * COIN));

        // Must include tx_b1_ord, tx_mem_dep_ord, tx_mem_indep; exclude all stake txs and descendants.
        std::set<uint256> included;
        for (size_t i = 1; i < esc->vtx.size(); ++i) included.insert(esc->vtx[i]->GetHash());
        BOOST_CHECK_EQUAL(included.size(), 3U);
        BOOST_CHECK(included.count(tx_b1_ord.GetHash()) == 1);
        BOOST_CHECK(included.count(tx_mem_dep_ord.GetHash()) == 1);
        BOOST_CHECK(included.count(tx_mem_indep.GetHash()) == 1);
        BOOST_CHECK(included.count(tx_b1_stake.GetHash()) == 0);
        BOOST_CHECK(included.count(tx_mem_dep_stake.GetHash()) == 0);
        BOOST_CHECK(included.count(tx_mem_stake.GetHash()) == 0);

        // Coinbase must pay sum of fees (10000 + 15000 + 12000 = 37000) to parent's required script.
        CAmount paid = 0;
        for (const auto& out : esc->vtx[0]->vout) {
            if (out.nValue.IsExplicit() && out.nValue.GetAmount() > 0) {
                BOOST_CHECK(out.scriptPubKey == parent_pol.script);
                paid += out.nValue.GetAmount();
            }
        }
        BOOST_CHECK_EQUAL(paid, 37000);

        BlockValidationState state;
        BOOST_CHECK(TestEscapeBlockValidity(manager, *esc, *parent, state));

        // 65-block suffix (> MAX_ESCAPE_REWIND_DEPTH): filled assembly falls back
        // to coinbase-only, and TestEscapeBlockValidity still validates the
        // coinbase-only escape via streaming stake/supervision rewind.
    }
    // Extend B1 by 64 more blocks (total suffix depth = 65 > 64).
    g_validate_anchor = true;
    CBlockIndex* cur_tip = nullptr;
    {
        LOCK(cs_main);
        cur_tip = manager.ActiveChain().Tip();
    }
    for (int step = 0; step < 64; ++step) {
        auto blk = std::make_shared<CBlock>();
        {
            LOCK(cs_main);
            cur_tip = manager.ActiveChain().Tip();
            const auto& consensus = Params().GetConsensus();
            blk->nVersion = 0x20000000;
            blk->hashPrevBlock = cur_tip->GetBlockHash();
            blk->block_height = cur_tip->nHeight + 1;
            blk->m_anchor_height = cur_tip->m_anchor_height;
            blk->m_anchor_hash = cur_tip->m_anchor_hash;
            blk->nBits = 0;
            blk->nNonce = 0;
            blk->proof.challenge = BuildPosBlsChallenge(leader.GetPubKey());
            const auto vrf = VrfProve(leader, PosSeedForChild(cur_tip)).value();
            const auto beta = VrfProofToHash(vrf).value();
            const uint64_t w = live_reg.GetWeight(leader.GetPubKey());
            const uint64_t total_w = PosTotalWeight(live_reg);
            const uint64_t slot = PosExpRaceActive(consensus, blk->block_height)
                                      ? PosVrfSlotExp(beta, w, total_w)
                                      : PosVrfSlot(beta, w, total_w);
            const int64_t slot_open = static_cast<int64_t>(cur_tip->nTime) +
                                      PosSlotGateSeconds(consensus, blk->block_height, slot);
            blk->nTime = static_cast<uint32_t>(std::max({cur_tip->GetMedianTimePast() + 1,
                                                         static_cast<int64_t>(cur_tip->nTime) + 1,
                                                         slot_open}));
            CMutableTransaction cb;
            cb.vin.resize(1);
            cb.vin[0].prevout.SetNull();
            cb.vin[0].scriptSig = CScript{} << (cur_tip->nHeight + 1) << OP_0;
            cb.vout.emplace_back(::policyAsset, 0, BuildPosVrfCommitment(vrf));
            blk->vtx.push_back(MakeTransactionRef(std::move(cb)));
            GenerateCoinbaseCommitment(*blk, cur_tip, consensus);
            blk->hashMerkleRoot = BlockMerkleRoot(*blk);
            PosRoundCert q;
            q.form = PosRoundCertForm::QUORUM;
            q.round = 0;
            q.bitfield = {1};
            q.seats = 1;
            q.agg_sig = BlsSignIn(BlsDomain::PRECOMMIT, bls_mat,
                                  PosPrecommitDigest(genesis_hash, blk->block_height, cur_tip->GetBlockHash(), 0, blk->GetHash())).value();
            BOOST_REQUIRE(leader.Sign(PosQuorumCertHdrDigest(genesis_hash, blk->block_height, cur_tip->GetBlockHash(),
                                                             0, blk->GetHash(), q.bitfield, q.agg_sig),
                                      q.leader_sig));
            blk->proof.solution = EncodePosRoundCertSolution(q);
        }
        bool added = false;
        BOOST_REQUIRE(manager.ProcessNewBlock(Params(), blk, true, &added));
    }
    g_validate_anchor = false;
    {
        LOCK(cs_main);
        BOOST_REQUIRE_EQUAL(manager.ActiveChain().Height() - parent->nHeight, 65);
        auto esc_deep = PosEscapeTemplate(manager, *parent, leader, {parent->m_anchor_height + 3, uint256{174}}, true);
        BOOST_REQUIRE(esc_deep != nullptr);
        BOOST_CHECK_EQUAL(esc_deep->vtx.size(), 1U);
        BlockValidationState deep_state;
        BOOST_CHECK(TestEscapeBlockValidity(manager, *esc_deep, *parent, deep_state));
        // Previously built/journaled filled escape `esc` also still revalidates at depth 65.
        BlockValidationState deep_filled_state;
        BOOST_CHECK(TestEscapeBlockValidity(manager, *esc, *parent, deep_filled_state));
    }
}

BOOST_AUTO_TEST_CASE(escape_journal_load_early_and_validate)
{
    struct Restore { bool anchors{g_con_bitcoin_anchor}; ~Restore() { g_con_bitcoin_anchor = anchors; } } restore;
    g_con_bitcoin_anchor = true;
    block.m_anchor_height = 12;
    block.m_anchor_hash = uint256{42};
    CDBWrapper db(gArgs.GetDataDirNet() / "escape-load", 1 << 20);
    PosFinalityJournal journal(db);

    // Absent before saving.
    BOOST_CHECK(!journal.LoadEscape(signer.GetPubKey(), block.hashPrevBlock, block.block_height, {12U, uint256{42}}).has_value());

    // Save a filled escape block (coinbase + ordinary tx).
    Coinbase({'S', 'E', 'Q', 'E', 'S', 'C'});
    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.vin.emplace_back(uint256{77}, 0);
    tx.vout.emplace_back(::policyAsset, 1000, CScript() << OP_TRUE);
    block.vtx.push_back(MakeTransactionRef(tx));
    block.hashMerkleRoot = BlockMerkleRoot(block);

    auto q = Ordinary(hashes[0], block.GetHash());
    q.form = PosRoundCertForm::ESCAPE;
    q.leader_sig = Sign(block.GetHash());
    q.agg_sig = Share(BlsDomain::VALVE, PosValveDigest(genesis, block.GetHash()));
    block.proof.solution = EncodePosRoundCertSolution(q);
    const auto saved_hash = block.GetHash();
    BOOST_REQUIRE(journal.SaveEscape(signer.GetPubKey(), block));

    // Early lookup returns the exact byte-identical filled block.
    auto loaded = journal.LoadEscape(signer.GetPubKey(), block.hashPrevBlock, block.block_height, {12U, uint256{42}});
    BOOST_REQUIRE(loaded.has_value());
    BOOST_CHECK(loaded->GetHash() == saved_hash);
    BOOST_CHECK_EQUAL(loaded->vtx.size(), 2U);
    BOOST_CHECK(loaded->vtx[1]->GetHash() == tx.GetHash());
    BOOST_CHECK(loaded->proof.solution == EncodePosRoundCertSolution(q));

    // Different anchor is not found.
    BOOST_CHECK(!journal.LoadEscape(signer.GetPubKey(), block.hashPrevBlock, block.block_height, {13U, uint256{43}}).has_value());

    // Invalid (unsigned) escape is rejected by SaveEscape and never persisted.
    CBlock bad = block;
    bad.m_anchor_height = 14;
    bad.m_anchor_hash = uint256{44};
    bad.proof.solution.clear();
    BOOST_CHECK(!journal.SaveEscape(signer.GetPubKey(), bad));
    BOOST_CHECK(!journal.LoadEscape(signer.GetPubKey(), bad.hashPrevBlock, bad.block_height, {14U, uint256{44}}).has_value());

    // Legacy anchor-less journal entry ('i', (id, parent)) loads when its anchor matches.
    const auto legacy_key = std::make_pair(uint8_t{'i'}, std::make_pair(signer.GetPubKey(), block.hashPrevBlock));
    CBlock legacy_blk = block;
    legacy_blk.m_anchor_height = 15;
    legacy_blk.m_anchor_hash = uint256{45};
    auto ql = Ordinary(hashes[0], legacy_blk.GetHash());
    ql.form = PosRoundCertForm::ESCAPE;
    ql.leader_sig = Sign(legacy_blk.GetHash());
    ql.agg_sig = Share(BlsDomain::VALVE, PosValveDigest(genesis, legacy_blk.GetHash()));
    legacy_blk.proof.solution = EncodePosRoundCertSolution(ql);
    BOOST_REQUIRE(db.Write(legacy_key, legacy_blk, true));
    auto loaded_legacy = journal.LoadEscape(signer.GetPubKey(), block.hashPrevBlock, block.block_height, {15U, uint256{45}});
    BOOST_REQUIRE(loaded_legacy.has_value());
    BOOST_CHECK(loaded_legacy->GetHash() == legacy_blk.GetHash());
    BOOST_CHECK(!journal.LoadEscape(signer.GetPubKey(), block.hashPrevBlock, block.block_height, {16U, uint256{46}}).has_value());

    // Corrupted transaction body (merkle root mismatch) is rejected by SaveEscape
    // before persistence, and throws dbwrapper_error if present on disk during LoadEscape.
    CBlock corrupt = legacy_blk;
    corrupt.vtx.pop_back();
    const auto corrupt_key = std::make_pair(uint8_t{'i'}, std::make_pair(std::make_pair(signer.GetPubKey(), block.hashPrevBlock), std::make_pair(uint32_t{17}, uint256{47})));
    corrupt.m_anchor_height = 17;
    corrupt.m_anchor_hash = uint256{47};
    auto qc = Ordinary(hashes[0], corrupt.GetHash());
    qc.form = PosRoundCertForm::ESCAPE;
    qc.leader_sig = Sign(corrupt.GetHash());
    qc.agg_sig = Share(BlsDomain::VALVE, PosValveDigest(genesis, corrupt.GetHash()));
    corrupt.proof.solution = EncodePosRoundCertSolution(qc);
    BOOST_CHECK(!journal.SaveEscape(signer.GetPubKey(), corrupt));
    BOOST_CHECK(!journal.LoadEscape(signer.GetPubKey(), block.hashPrevBlock, block.block_height, {17U, uint256{47}}).has_value());
    BOOST_REQUIRE(db.Write(corrupt_key, corrupt, true));
    BOOST_CHECK_THROW(journal.LoadEscape(signer.GetPubKey(), block.hashPrevBlock, block.block_height, {17U, uint256{47}}), dbwrapper_error);
}

BOOST_FIXTURE_TEST_CASE(escape_case2_suffix_bounded_replay_and_mempool_overlay, EscapePosSetup)
{
    auto& manager = *m_node.chainman;
    struct Restore {
        bool pos{g_con_pos}, vrf{g_pos_vrf}, bls{g_pos_bls}, pub{g_pos_public_committee};
        bool heights{g_con_blockheightinheader}, sign{g_signed_blocks};
        bool anchors{g_con_bitcoin_anchor}, validate{g_validate_anchor};
        int activation{g_pos_finality_height}, size{g_pos_committee_size};
        int hardening{g_pos_hardening_height};
        uint32_t unbonding{g_pos_unbonding_period};
        int round_certs{g_pos_round_certs_height};
        uint64_t min_stake{g_pos_min_stake};
        StakeRegistry* prev_scratch{StakeRegistry::t_scratch};
        ~Restore()
        {
            StakeRegistry::t_scratch = prev_scratch;
            g_con_pos = pos;
            g_pos_vrf = vrf;
            g_pos_bls = bls;
            g_pos_public_committee = pub;
            g_con_blockheightinheader = heights;
            g_signed_blocks = sign;
            g_con_bitcoin_anchor = anchors;
            g_validate_anchor = validate;
            g_pos_finality_height = activation;
            g_pos_committee_size = size;
            g_pos_hardening_height = hardening;
            g_pos_unbonding_period = unbonding;
            g_pos_round_certs_height = round_certs;
            g_pos_min_stake = min_stake;
            PosRoundCommitteesResetForTesting();
            SetMainchainValidatedTipForTesting({}, -1, {});
            SetAnchorStandingJudgeForTesting({});
        }
    } restore;
    g_con_pos = g_pos_vrf = g_pos_bls = g_pos_public_committee = true;
    g_con_blockheightinheader = g_signed_blocks = g_con_bitcoin_anchor = true;
    g_validate_anchor = true;
    g_pos_round_certs_height = 1;
    g_pos_finality_height = 1;
    g_pos_hardening_height = 0;
    g_pos_unbonding_period = 1;
    g_pos_committee_size = 4;
    g_pos_min_stake = 0;
    SetAnchorStandingJudgeForTesting([](const auto& refs) {
        return std::vector<AnchorStanding>(refs.size(), AnchorStanding::Standing);
    });

    CKey leader, other;
    leader.MakeNewKey(true);
    other.MakeNewKey(true);
    const PosBytes bls_mat(32, 19);
    const auto bls_pk = BlsDerivePubKey(bls_mat).value();
    const uint256 genesis_hash = Params().GetConsensus().hashGenesisBlock;

    StakeRegistry live_reg;
    live_reg.SetStake(leader.GetPubKey(), 1000 * COIN);
    live_reg.SetBls(leader.GetPubKey(), bls_pk);
    StakeRegistry::t_scratch = &live_reg;

    const CScript op_true = CScript() << OP_TRUE;
    CBlockIndex* parent{nullptr};
    std::shared_ptr<CBlock> b1;
    std::vector<uint256> excluded_stake_chain;
    std::vector<uint256> excluded_overcap_chain;
    std::vector<uint256> included_cpfp_pkg;
    CMutableTransaction tx_good, tx_shared_parent, tx_mem_child, tx_mem_zero_child;
    CAmount total_b1_fees = 0;

    {
        LOCK(cs_main);
        parent = manager.ActiveChain().Tip();
        BOOST_REQUIRE(parent != nullptr);
        CCoinsViewCache& coins = manager.ActiveChainstate().CoinsTip();
        auto seed = [&](uint8_t id) {
            COutPoint op(uint256{id}, 0);
            coins.AddCoin(op, Coin(CTxOut(::policyAsset, 10 * COIN, op_true), 0, false), false);
            return op;
        };
        const COutPoint op_stake_root = seed(210);
        const COutPoint op_overcap_root = seed(211);
        const COutPoint op_cpfp_root = seed(212);
        const COutPoint op_good_root = seed(213);
        const COutPoint op_shared_root = seed(214);

        b1 = std::make_shared<CBlock>();
        const auto& consensus = Params().GetConsensus();
        b1->nVersion = 0x20000000;
        b1->hashPrevBlock = parent->GetBlockHash();
        b1->block_height = parent->nHeight + 1;
        b1->m_anchor_height = parent->m_anchor_height;
        b1->m_anchor_hash = parent->m_anchor_hash.IsNull() ? uint256{219} : parent->m_anchor_hash;
        if (parent->m_anchor_hash.IsNull()) parent->m_anchor_hash = b1->m_anchor_hash;
        SetMainchainValidatedTipForTesting(b1->m_anchor_hash, b1->m_anchor_height, b1->m_anchor_hash);
        b1->nTime = static_cast<uint32_t>(std::max<int64_t>(GetTime() - 1800, parent->GetMedianTimePast() + 1));
        b1->nBits = 0;
        b1->nNonce = 0;
        b1->proof.challenge = BuildPosBlsChallenge(leader.GetPubKey());
        const auto vrf = VrfProve(leader, PosSeedForChild(parent)).value();
        b1->vtx.emplace_back(); // placeholder for coinbase

        // 1) Stake-mutating root followed by 250 ordinary chained descendants.
        CMutableTransaction stake_root;
        stake_root.nVersion = 2;
        stake_root.vin.emplace_back(op_stake_root);
        stake_root.vout.emplace_back(::policyAsset, 5 * COIN, BuildStakeScript(other.GetPubKey(), 10));
        CAmount rem = 5 * COIN - 2000;
        stake_root.vout.emplace_back(::policyAsset, rem, op_true);
        stake_root.vout.emplace_back(::policyAsset, 2000, CScript());
        total_b1_fees += 2000;
        uint256 prev_hash = stake_root.GetHash();
        uint32_t prev_vout = 1;
        excluded_stake_chain.push_back(prev_hash);
        b1->vtx.push_back(MakeTransactionRef(stake_root));
        for (int i = 0; i < 250; ++i) {
            CMutableTransaction child;
            child.nVersion = 2;
            child.vin.emplace_back(prev_hash, prev_vout);
            rem -= 1000;
            child.vout.emplace_back(::policyAsset, rem, op_true);
            child.vout.emplace_back(::policyAsset, 1000, CScript());
            total_b1_fees += 1000;
            prev_hash = child.GetHash();
            prev_vout = 0;
            excluded_stake_chain.push_back(prev_hash);
            b1->vtx.push_back(MakeTransactionRef(child));
        }

        // 2) Chain of 28 zero-fee txs (> DEFAULT_ANCESTOR_LIMIT = 25) + high-fee child.
        rem = 10 * COIN;
        COutPoint over_in = op_overcap_root;
        for (unsigned int i = 0; i < DEFAULT_ANCESTOR_LIMIT + 3; ++i) {
            CMutableTransaction ztx;
            ztx.nVersion = 2;
            ztx.vin.emplace_back(over_in);
            ztx.vout.emplace_back(::policyAsset, rem, op_true);
            const uint256 h = ztx.GetHash();
            excluded_overcap_chain.push_back(h);
            b1->vtx.push_back(MakeTransactionRef(ztx));
            over_in = COutPoint(h, 0);
        }
        CMutableTransaction over_child;
        over_child.nVersion = 2;
        over_child.vin.emplace_back(over_in);
        over_child.vout.emplace_back(::policyAsset, rem - 500000, op_true);
        over_child.vout.emplace_back(::policyAsset, 500000, CScript());
        total_b1_fees += 500000;
        excluded_overcap_chain.push_back(over_child.GetHash());
        b1->vtx.push_back(MakeTransactionRef(over_child));

        // 3) Valid 3-tx CPFP package (<= DEFAULT_ANCESTOR_LIMIT): 2 zero-fee parents + paying child.
        rem = 10 * COIN;
        COutPoint cpfp_in = op_cpfp_root;
        for (int i = 0; i < 2; ++i) {
            CMutableTransaction ztx;
            ztx.nVersion = 2;
            ztx.vin.emplace_back(cpfp_in);
            ztx.vout.emplace_back(::policyAsset, rem, op_true);
            const uint256 h = ztx.GetHash();
            included_cpfp_pkg.push_back(h);
            b1->vtx.push_back(MakeTransactionRef(ztx));
            cpfp_in = COutPoint(h, 0);
        }
        CMutableTransaction cpfp_child;
        cpfp_child.nVersion = 2;
        cpfp_child.vin.emplace_back(cpfp_in);
        cpfp_child.vout.emplace_back(::policyAsset, rem - 50000, op_true);
        cpfp_child.vout.emplace_back(::policyAsset, 50000, CScript());
        total_b1_fees += 50000;
        included_cpfp_pkg.push_back(cpfp_child.GetHash());
        b1->vtx.push_back(MakeTransactionRef(cpfp_child));

        // 4) Independent valid ordinary payment + parent tx also tested in mempool overlay.
        tx_good.nVersion = 2;
        tx_good.vin.emplace_back(op_good_root);
        tx_good.vout.emplace_back(::policyAsset, 10 * COIN - 10000, op_true);
        tx_good.vout.emplace_back(::policyAsset, 10000, CScript());
        total_b1_fees += 10000;
        b1->vtx.push_back(MakeTransactionRef(tx_good));

        tx_shared_parent.nVersion = 2;
        tx_shared_parent.vin.emplace_back(op_shared_root);
        tx_shared_parent.vout.emplace_back(::policyAsset, 5 * COIN - 50000, op_true);
        tx_shared_parent.vout.emplace_back(::policyAsset, 5 * COIN, op_true);
        tx_shared_parent.vout.emplace_back(::policyAsset, 50000, CScript());
        total_b1_fees += 50000;
        b1->vtx.push_back(MakeTransactionRef(tx_shared_parent));

        const CScript required_cb = PosRequiredCoinbaseScript(leader.GetPubKey(), parent->nHeight + 1, PosPayoutSeedForChild(parent));
        CMutableTransaction cb;
        cb.vin.resize(1);
        cb.vin[0].prevout.SetNull();
        cb.vin[0].scriptSig = CScript{} << (parent->nHeight + 1) << OP_0;
        cb.vout.emplace_back(::policyAsset, 0, BuildPosVrfCommitment(vrf));
        cb.vout.emplace_back(::policyAsset, total_b1_fees, required_cb);
        b1->vtx[0] = MakeTransactionRef(std::move(cb));
        GenerateCoinbaseCommitment(*b1, parent, consensus);
        b1->hashMerkleRoot = BlockMerkleRoot(*b1);

        PosRoundCert q;
        q.form = PosRoundCertForm::QUORUM;
        q.round = 0;
        q.bitfield = {1};
        q.seats = 1;
        q.agg_sig = BlsSignIn(BlsDomain::PRECOMMIT, bls_mat,
                              PosPrecommitDigest(genesis_hash, b1->block_height, parent->GetBlockHash(), 0, b1->GetHash())).value();
        BOOST_REQUIRE(leader.Sign(PosQuorumCertHdrDigest(genesis_hash, b1->block_height, parent->GetBlockHash(),
                                                         0, b1->GetHash(), q.bitfield, q.agg_sig),
                                  q.leader_sig));
        b1->proof.solution = EncodePosRoundCertSolution(q);
    }

    bool new_block = false;
    BOOST_REQUIRE(manager.ProcessNewBlock(Params(), b1, true, &new_block));
    g_validate_anchor = false;

    // Seed mempool with tx_shared_parent (high-fee, already in B1) plus two children:
    // - tx_mem_child (pays 15,000 sats -> must be included)
    // - tx_mem_zero_child (pays 0 sats -> MUST be excluded once UpdatePackagesForAdded
    //   subtracts tx_shared_parent's 50,000-sat fee from its ancestor totals!)
    {
        LOCK2(cs_main, m_node.mempool->cs);
        TestMemPoolEntryHelper entry;
        m_node.mempool->addUnchecked(entry.Fee(50000).Time(GetTime()).FromTx(tx_shared_parent));
        tx_mem_child.nVersion = 2;
        tx_mem_child.vin.emplace_back(tx_shared_parent.GetHash(), 0);
        tx_mem_child.vout.emplace_back(::policyAsset, 5 * COIN - 65000, op_true);
        tx_mem_child.vout.emplace_back(::policyAsset, 15000, CScript());
        m_node.mempool->addUnchecked(entry.Fee(15000).Time(GetTime()).FromTx(tx_mem_child));

        tx_mem_zero_child.nVersion = 2;
        tx_mem_zero_child.vin.emplace_back(tx_shared_parent.GetHash(), 1);
        tx_mem_zero_child.vout.emplace_back(::policyAsset, 5 * COIN, op_true);
        m_node.mempool->addUnchecked(entry.Fee(0).Time(GetTime()).FromTx(tx_mem_zero_child));

        auto esc = PosEscapeTemplate(manager, *parent, leader, {parent->m_anchor_height + 3, uint256{220}});
        BOOST_REQUIRE(esc != nullptr);
        std::set<uint256> included;
        for (size_t i = 1; i < esc->vtx.size(); ++i) included.insert(esc->vtx[i]->GetHash());

        for (const uint256& h : excluded_stake_chain) {
            BOOST_CHECK_MESSAGE(included.count(h) == 0, "stake chain tx must be excluded");
        }
        for (const uint256& h : excluded_overcap_chain) {
            BOOST_CHECK_MESSAGE(included.count(h) == 0, "over-cap CPFP chain tx must be excluded");
        }
        for (const uint256& h : included_cpfp_pkg) {
            BOOST_CHECK_MESSAGE(included.count(h) == 1, "bounded CPFP package tx must be included");
        }
        BOOST_CHECK(included.count(tx_good.GetHash()) == 1);
        BOOST_CHECK(included.count(tx_shared_parent.GetHash()) == 1);
        BOOST_CHECK(included.count(tx_mem_child.GetHash()) == 1);
        BOOST_CHECK(included.count(tx_mem_zero_child.GetHash()) == 0);
        BOOST_CHECK_EQUAL(included.size(), 6U);

        BlockValidationState state;
        BOOST_CHECK(TestEscapeBlockValidity(manager, *esc, *parent, state));
    }
}

BOOST_FIXTURE_TEST_CASE(escape_template_includes_and_filters_btcpay_early_claims, EscapePosSetup)
{
    auto& manager = *m_node.chainman;
    CChainState& cs = manager.ActiveChainstate();
    Consensus::Params& mutable_consensus = const_cast<Consensus::Params&>(Params().GetConsensus());
    const int saved_btcpay_h = mutable_consensus.btc_payment_height;
    const uint256 saved_btcpay_gen = mutable_consensus.btc_payment_chain_genesis;
    const bool saved_require_std = fRequireStandard;

    struct Restore {
        ChainstateManager* cm;
        Consensus::Params* cons;
        int orig_btcpay_h;
        uint256 orig_btcpay_gen;
        bool orig_std;
        bool pos{g_con_pos}, vrf{g_pos_vrf}, bls{g_pos_bls}, pub{g_pos_public_committee};
        bool heights{g_con_blockheightinheader}, sign{g_signed_blocks};
        bool anchors{g_con_bitcoin_anchor}, validate{g_validate_anchor};
        int activation{g_pos_finality_height}, size{g_pos_committee_size};
        int hardening{g_pos_hardening_height}, round_certs{g_pos_round_certs_height};
        uint32_t unbonding{g_pos_unbonding_period};
        uint64_t min_stake{g_pos_min_stake};
        StakeRegistry* prev_scratch{StakeRegistry::t_scratch};
        ~Restore()
        {
            SetMainchainValidatedTipForTesting({}, -1, {});
            SetAnchorStandingJudgeForTesting({});
            cons->btc_payment_height = std::numeric_limits<int>::max();
            cons->btc_payment_chain_genesis.SetNull();
            BtcPaymentReattachTick(*cm);
            cons->btc_payment_height = orig_btcpay_h;
            cons->btc_payment_chain_genesis = orig_btcpay_gen;
            fRequireStandard = orig_std;
            StakeRegistry::t_scratch = prev_scratch;
            g_con_pos = pos;
            g_pos_vrf = vrf;
            g_pos_bls = bls;
            g_pos_public_committee = pub;
            g_con_blockheightinheader = heights;
            g_signed_blocks = sign;
            g_con_bitcoin_anchor = anchors;
            g_validate_anchor = validate;
            g_pos_finality_height = activation;
            g_pos_committee_size = size;
            g_pos_hardening_height = hardening;
            g_pos_round_certs_height = round_certs;
            g_pos_unbonding_period = unbonding;
            g_pos_min_stake = min_stake;
            PosRoundCommitteesResetForTesting();
        }
    } restore{&manager, &mutable_consensus, saved_btcpay_h, saved_btcpay_gen, saved_require_std};

    mutable_consensus.btc_payment_height = 0;
    mutable_consensus.btc_payment_chain_genesis.SetNull();
    fRequireStandard = false;
    g_con_pos = g_pos_vrf = g_pos_bls = g_pos_public_committee = true;
    g_con_blockheightinheader = g_signed_blocks = g_con_bitcoin_anchor = true;
    g_validate_anchor = false;
    g_pos_round_certs_height = 1;
    g_pos_finality_height = 1;
    g_pos_hardening_height = 0;
    g_pos_unbonding_period = 1;
    g_pos_committee_size = 4;
    g_pos_min_stake = 0;
    SetAnchorStandingJudgeForTesting([](const auto& refs) {
        return std::vector<AnchorStanding>(refs.size(), AnchorStanding::Standing);
    });

    CKey leader, other;
    leader.MakeNewKey(true);
    other.MakeNewKey(true);
    const PosBytes bls_mat(32, 23);
    const auto bls_pk = BlsDerivePubKey(bls_mat).value();
    const uint256 genesis_hash = Params().GetConsensus().hashGenesisBlock;

    StakeRegistry live_reg;
    live_reg.SetStake(leader.GetPubKey(), 1000 * COIN);
    live_reg.SetBls(leader.GetPubKey(), bls_pk);
    StakeRegistry::t_scratch = &live_reg;

    // Taproot output spending via OP_INSPECTBTCPAYMENT OP_2DROP OP_TRUE.
    const CScript leaf_script = CScript() << OP_INSPECTBTCPAYMENT << OP_2DROP << OP_TRUE;
    const XOnlyPubKey internal_key{ParseHex("79be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798")};
    TaprootBuilder tr_builder;
    tr_builder.Add(0, leaf_script, TAPROOT_LEAF_TAPSCRIPT);
    tr_builder.Finalize(internal_key);
    const CScript tr_spk = GetScriptForDestination(tr_builder.GetOutput());
    const auto spend_data = tr_builder.GetSpendData();
    const std::vector<unsigned char> control_block = *spend_data.scripts.at({leaf_script, TAPROOT_LEAF_TAPSCRIPT}).begin();
    const CScript op_true = CScript() << OP_TRUE;
    const CScript stake_spk = BuildStakeScript(other.GetPubKey(), 10);
    const CScript pot_spk = BuildPotScript(leader.GetPubKey());
    // Sigop-heavy P2WSH script (120 witness OP_CHECKSIGs inside an unexecuted branch ->
    // 120 sigop cost -> 600 vB sigop-adjusted vsize vs ~173 vB unadjusted weight vsize).
    CScript heavy_wsh_redeem;
    heavy_wsh_redeem << OP_FALSE << OP_IF;
    for (int i = 0; i < 120; ++i) heavy_wsh_redeem << OP_CHECKSIG;
    heavy_wsh_redeem << OP_ENDIF << OP_TRUE;
    uint256 heavy_wsh_hash;
    CSHA256().Write(heavy_wsh_redeem.data(), heavy_wsh_redeem.size()).Finalize(heavy_wsh_hash.begin());
    const CScript heavy_wsh_spk = CScript() << OP_0 << std::vector<unsigned char>(heavy_wsh_hash.begin(), heavy_wsh_hash.end());

    auto make_btc_anchor = [](uint32_t nonce, std::vector<unsigned char>& pay_stripped,
                              uint256& cb_sha256, std::vector<uint256>& leaves,
                              Sidechain::Bitcoin::CBlockHeader& btc_hdr) {
        Sidechain::Bitcoin::CMutableTransaction btc_mtx;
        btc_mtx.nVersion = 2;
        btc_mtx.vin.emplace_back(Sidechain::Bitcoin::COutPoint(InsecureRand256(), 0));
        btc_mtx.vout.emplace_back(10000, CScript() << OP_TRUE);
        CDataStream ss_pay(SER_NETWORK, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS);
        ss_pay << btc_mtx;
        pay_stripped.assign(UCharCast(ss_pay.data()), UCharCast(ss_pay.data() + ss_pay.size()));
        const std::vector<unsigned char> fake_cb{'c', 'b', 'e', static_cast<unsigned char>(nonce)};
        CSHA256().Write(fake_cb.data(), fake_cb.size()).Finalize(cb_sha256.begin());
        leaves = {Hash(fake_cb), Hash(pay_stripped)};
        btc_hdr.nVersion = 0x20000000;
        btc_hdr.hashPrevBlock = InsecureRand256();
        btc_hdr.hashMerkleRoot = Hash(leaves[0], leaves[1]);
        btc_hdr.nTime = 1700000000 + nonce;
        btc_hdr.nBits = 0x207fffff;
        btc_hdr.nNonce = nonce;
        return btc_hdr.GetHash();
    };

    auto make_claim = [&](const COutPoint& prevout, CAmount input_amt, CAmount fee,
                          const CScript& out_spk, uint32_t target_h, uint32_t coin_anchor_h,
                          const Sidechain::Bitcoin::CBlockHeader& btc_hdr, const uint256& cb_sha256,
                          const std::vector<uint256>& leaves, const std::vector<unsigned char>& pay_stripped) {
        const std::vector<unsigned char> rec = BtcPayment::BuildPaymentRecord(
            target_h, coin_anchor_h, btc_hdr, cb_sha256, /*index=*/1,
            BtcPayment::MerkleBranch(leaves, 1), BtcPayment::MerkleBranch(leaves, 0),
            /*links=*/{}, pay_stripped);
        CMutableTransaction claim;
        claim.nVersion = 2;
        claim.vin.emplace_back(prevout);
        claim.vout.emplace_back(::policyAsset, input_amt - fee, out_spk);
        claim.vout.emplace_back(::policyAsset, fee, CScript());
        claim.witness.vtxinwit.resize(1);
        claim.witness.vtxinwit[0].scriptWitness.stack = {
            std::vector<unsigned char>(leaf_script.begin(), leaf_script.end()),
            control_block,
        };
        claim.witness.vtxinwit[0].m_pegin_witness.stack = {rec};
        return MakeTransactionRef(std::move(claim));
    };

    auto make_child = [&](const CTransactionRef& parent_tx, CAmount fee, const CScript& out_spk) {
        const CAmount in_amt = parent_tx->vout[0].nValue.GetAmount();
        CMutableTransaction child;
        child.nVersion = 2;
        child.vin.emplace_back(parent_tx->GetHash(), 0);
        child.vout.emplace_back(::policyAsset, in_amt - fee, out_spk);
        child.vout.emplace_back(::policyAsset, fee, CScript());
        return MakeTransactionRef(std::move(child));
    };

    auto make_heavy_wsh_child = [&](const CTransactionRef& parent_tx, CAmount fee, const CScript& out_spk) {
        const CAmount in_amt = parent_tx->vout[0].nValue.GetAmount();
        CMutableTransaction child;
        child.nVersion = 2;
        child.vin.emplace_back(parent_tx->GetHash(), 0);
        child.vout.emplace_back(::policyAsset, in_amt - fee, out_spk);
        child.vout.emplace_back(::policyAsset, fee, CScript());
        child.witness.vtxinwit.resize(1);
        child.witness.vtxinwit[0].scriptWitness.stack = {
            std::vector<unsigned char>(heavy_wsh_redeem.begin(), heavy_wsh_redeem.end()),
        };
        return MakeTransactionRef(std::move(child));
    };

    CBlockIndex* parent = nullptr;
    COutPoint lock_c1_ok, lock_c1_prefix, lock_c1_heavy, lock_c1_stake, op_c1_mem;
    COutPoint lock_c2_ok, lock_c2_prefix, lock_c2_heavy, lock_c2_stake, op_b1_lock_src, op_b1_stake, op_c2_mem;
    {
        LOCK(cs_main);
        parent = manager.ActiveChain().Tip();
        BOOST_REQUIRE(parent != nullptr);
        parent->m_anchor_height = 100;
        if (parent->m_anchor_hash.IsNull()) parent->m_anchor_hash = uint256{100};
        CCoinsViewCache& coins = cs.CoinsTip();
        auto seed = [&](uint8_t id, const CScript& spk) {
            const COutPoint op(uint256{id}, 0);
            coins.AddCoin(op, Coin(CTxOut(::policyAsset, 10 * COIN, spk), parent->nHeight, false), false);
            return op;
        };
        lock_c1_ok = seed(230, tr_spk);
        lock_c1_prefix = seed(231, tr_spk);
        lock_c1_stake = seed(232, tr_spk);
        op_c1_mem = seed(233, op_true);
        lock_c2_ok = seed(234, tr_spk);
        lock_c2_prefix = seed(235, tr_spk);
        lock_c2_stake = seed(236, tr_spk);
        op_b1_lock_src = seed(237, op_true);
        op_b1_stake = seed(238, op_true);
        op_c2_mem = seed(239, op_true);
        lock_c1_heavy = seed(240, tr_spk);
        lock_c2_heavy = seed(241, tr_spk);
    }

    // Enable early set and publish Bitcoin height 103 for Case 1 (parent is active tip).
    BtcPaymentReattachTick(manager);
    std::vector<unsigned char> pay_103;
    uint256 cb_103;
    std::vector<uint256> leaves_103;
    Sidechain::Bitcoin::CBlockHeader hdr_103;
    const uint256 hash_103 = make_btc_anchor(103, pay_103, cb_103, leaves_103, hdr_103);
    BtcPayEarlyNoteMainchainTip(manager, /*count=*/103, hash_103, uint256(), /*extension=*/false);
    SetMainchainValidatedTipForTesting(hash_103, 103, hash_103);

    const auto c1_early_ok = make_claim(lock_c1_ok, 10 * COIN, 60000, op_true, 103, 100, hdr_103, cb_103, leaves_103, pay_103);
    const auto c1_early_ok_child = make_child(c1_early_ok, 30000, op_true);
    // Excluded follower gives a huge CPFP boost (10000 + 80000 = 90000 > c1_mem_tx's ~180/vB),
    // while c1_early_prefix alone pays only ~43/vB (< c1_mem_tx): rejecting the stake follower
    // must recompute prefix priority so c1_mem_tx still precedes c1_early_prefix.
    const auto c1_early_prefix = make_claim(lock_c1_prefix, 10 * COIN, 10000, op_true, 103, 100, hdr_103, cb_103, leaves_103, pay_103);
    const auto c1_early_prefix_stake_child = make_child(c1_early_prefix, 80000, stake_spk);
    // Sigop-heavy dependent: unadjusted package feerate (~201/vB) beats c1_mem_tx (~177/vB),
    // whereas sigop-adjusted package feerate (~103/vB) falls well below c1_mem_tx.
    const auto c1_early_heavy = make_claim(lock_c1_heavy, 10 * COIN, 25000, heavy_wsh_spk, 103, 100, hdr_103, cb_103, leaves_103, pay_103);
    const auto c1_early_heavy_child = make_heavy_wsh_child(c1_early_heavy, 65000, op_true);
    const auto c1_early_stake = make_claim(lock_c1_stake, 10 * COIN, 80000, stake_spk, 103, 100, hdr_103, cb_103, leaves_103, pay_103);
    {
        LOCK(cs_main);
        BOOST_REQUIRE(BtcPayEarlyOffer(cs, c1_early_ok) == BtcPayEarlyOutcome::HELD);
        BOOST_REQUIRE(BtcPayEarlyOfferChild(cs, c1_early_ok_child) == BtcPayEarlyOutcome::HELD);
        BOOST_REQUIRE(BtcPayEarlyOffer(cs, c1_early_prefix) == BtcPayEarlyOutcome::HELD);
        BOOST_REQUIRE(BtcPayEarlyOfferChild(cs, c1_early_prefix_stake_child) == BtcPayEarlyOutcome::HELD);
        BOOST_REQUIRE(BtcPayEarlyOffer(cs, c1_early_heavy) == BtcPayEarlyOutcome::HELD);
        BOOST_REQUIRE(BtcPayEarlyOfferChild(cs, c1_early_heavy_child) == BtcPayEarlyOutcome::HELD);
        BOOST_REQUIRE(BtcPayEarlyOffer(cs, c1_early_stake) == BtcPayEarlyOutcome::HELD);
    }
    BOOST_REQUIRE_EQUAL(BtcPayEarlyCandidates(103, hash_103).size(), 4U);

    // Case 1: active tip is final `parent`, mempool holds one ordinary tx whose feerate
    // (~177/vB) sits between c1_early_ok (~233/vB) and sigop-adjusted c1_early_heavy (~103/vB).
    CMutableTransaction c1_mem_tx;
    c1_mem_tx.nVersion = 2;
    c1_mem_tx.vin.emplace_back(op_c1_mem);
    c1_mem_tx.vout.emplace_back(::policyAsset, 10 * COIN - 25000, op_true);
    c1_mem_tx.vout.emplace_back(::policyAsset, 25000, CScript());
    {
        LOCK2(cs_main, m_node.mempool->cs);
        TestMemPoolEntryHelper entry;
        m_node.mempool->addUnchecked(entry.Fee(25000).Time(GetTime()).FromTx(c1_mem_tx));
    }

    {
        LOCK(cs_main);
        auto esc1 = PosEscapeTemplate(manager, *parent, leader, {103, hash_103});
        BOOST_REQUIRE(esc1 != nullptr);
        std::vector<uint256> order1;
        for (size_t i = 1; i < esc1->vtx.size(); ++i) order1.push_back(esc1->vtx[i]->GetHash());
        const auto pos_of = [&](const uint256& h) {
            return std::find(order1.begin(), order1.end(), h);
        };
        BOOST_REQUIRE_EQUAL(order1.size(), 6U);
        BOOST_CHECK(pos_of(c1_early_ok->GetHash()) != order1.end());
        BOOST_CHECK(pos_of(c1_early_ok_child->GetHash()) != order1.end());
        BOOST_CHECK(pos_of(c1_mem_tx.GetHash()) != order1.end());
        BOOST_CHECK(pos_of(c1_early_heavy->GetHash()) != order1.end());
        BOOST_CHECK(pos_of(c1_early_heavy_child->GetHash()) != order1.end());
        BOOST_CHECK(pos_of(c1_early_prefix->GetHash()) != order1.end());
        BOOST_CHECK(pos_of(c1_early_prefix_stake_child->GetHash()) == order1.end());
        BOOST_CHECK(pos_of(c1_early_stake->GetHash()) == order1.end());
        // c1_early_ok + child precede c1_mem_tx; c1_mem_tx precedes sigop-heavy child AND
        // precedes c1_early_prefix (whose rejected stake follower must not boost it ahead).
        BOOST_CHECK(pos_of(c1_early_ok->GetHash()) < pos_of(c1_early_ok_child->GetHash()));
        BOOST_CHECK(pos_of(c1_early_ok_child->GetHash()) < pos_of(c1_mem_tx.GetHash()));
        BOOST_CHECK(pos_of(c1_mem_tx.GetHash()) < pos_of(c1_early_heavy->GetHash()));
        BOOST_CHECK(pos_of(c1_early_heavy->GetHash()) < pos_of(c1_early_heavy_child->GetHash()));
        BOOST_CHECK(pos_of(c1_early_heavy_child->GetHash()) < pos_of(c1_early_prefix->GetHash()));

        const CScript expected_payee = PosRequiredCoinbaseScript(leader.GetPubKey(), parent->nHeight + 1, PosPayoutSeedForChild(parent));
        CAmount paid1 = 0;
        for (const auto& out : esc1->vtx[0]->vout) {
            if (out.nValue.IsExplicit() && out.nValue.GetAmount() > 0) {
                BOOST_CHECK(out.scriptPubKey == expected_payee);
                paid1 += out.nValue.GetAmount();
            }
        }
        BOOST_CHECK_EQUAL(paid1, 60000 + 30000 + 25000 + 25000 + 65000 + 10000);
        BlockValidationState st1;
        BOOST_CHECK(TestEscapeBlockValidity(manager, *esc1, *parent, st1));
    }

    // Clear mempool before building certified suffix block B1 for Case 2.
    {
        LOCK2(cs_main, m_node.mempool->cs);
        m_node.mempool->clear();
    }

    // Case 2: connect certified-but-unfinalized suffix block B1 at height 1 (anchor 100)
    // containing an ordinary tx creating a new Taproot lock output `tx_b1_lock:0` and a stake tx.
    CMutableTransaction tx_b1_lock, tx_b1_stake;
    std::shared_ptr<CBlock> b1;
    g_validate_anchor = true;
    {
        LOCK(cs_main);
        SetMainchainValidatedTipForTesting(parent->m_anchor_hash, parent->m_anchor_height, parent->m_anchor_hash);
        tx_b1_lock.nVersion = 2;
        tx_b1_lock.vin.emplace_back(op_b1_lock_src);
        tx_b1_lock.vout.emplace_back(::policyAsset, 10 * COIN - 10000, tr_spk);
        tx_b1_lock.vout.emplace_back(::policyAsset, 10000, CScript());

        tx_b1_stake.nVersion = 2;
        tx_b1_stake.vin.emplace_back(op_b1_stake);
        tx_b1_stake.vout.emplace_back(::policyAsset, 5 * COIN, stake_spk);
        tx_b1_stake.vout.emplace_back(::policyAsset, 5 * COIN - 10000, op_true);
        tx_b1_stake.vout.emplace_back(::policyAsset, 10000, CScript());

        b1 = std::make_shared<CBlock>();
        const auto& consensus = Params().GetConsensus();
        b1->nVersion = 0x20000000;
        b1->hashPrevBlock = parent->GetBlockHash();
        b1->block_height = parent->nHeight + 1;
        b1->m_anchor_height = parent->m_anchor_height;
        b1->m_anchor_hash = parent->m_anchor_hash;
        b1->nTime = static_cast<uint32_t>(std::max<int64_t>(GetTime() - 1800, parent->GetMedianTimePast() + 1));
        b1->nBits = 0;
        b1->nNonce = 0;
        b1->proof.challenge = BuildPosBlsChallenge(leader.GetPubKey());
        const auto vrf = VrfProve(leader, PosSeedForChild(parent)).value();
        const CScript b1_payee = PosRequiredCoinbaseScript(leader.GetPubKey(), parent->nHeight + 1, PosPayoutSeedForChild(parent));
        CMutableTransaction cb;
        cb.vin.resize(1);
        cb.vin[0].prevout.SetNull();
        cb.vin[0].scriptSig = CScript{} << (parent->nHeight + 1) << OP_0;
        cb.vout.emplace_back(::policyAsset, 0, BuildPosVrfCommitment(vrf));
        cb.vout.emplace_back(::policyAsset, 20000, b1_payee);
        b1->vtx.push_back(MakeTransactionRef(std::move(cb)));
        b1->vtx.push_back(MakeTransactionRef(tx_b1_lock));
        b1->vtx.push_back(MakeTransactionRef(tx_b1_stake));
        GenerateCoinbaseCommitment(*b1, parent, consensus);
        b1->hashMerkleRoot = BlockMerkleRoot(*b1);
        PosRoundCert q;
        q.form = PosRoundCertForm::QUORUM;
        q.round = 0;
        q.bitfield = {1};
        q.seats = 1;
        q.agg_sig = BlsSignIn(BlsDomain::PRECOMMIT, bls_mat,
                              PosPrecommitDigest(genesis_hash, b1->block_height, parent->GetBlockHash(), 0, b1->GetHash())).value();
        BOOST_REQUIRE(leader.Sign(PosQuorumCertHdrDigest(genesis_hash, b1->block_height, parent->GetBlockHash(),
                                                         0, b1->GetHash(), q.bitfield, q.agg_sig),
                                  q.leader_sig));
        b1->proof.solution = EncodePosRoundCertSolution(q);
    }
    bool added_b1 = false;
    BOOST_REQUIRE(manager.ProcessNewBlock(Params(), b1, true, &added_b1));
    g_validate_anchor = false;

    // Publish Bitcoin height 104 while B1 (anchor 100) is the active tip, and offer
    // early claims against B1:
    // - c2_early_ok + c2_early_ok_child: valid claim on parent coin + ordinary dependent
    // - c2_early_prefix + c2_early_prefix_deleg_child: valid claim + delegation-creating dependent
    // - c2_early_stake: stake-creating claim
    // - c2_early_on_b1_lock: claim spending tx_b1_lock:0 (whose coin_anchor=100 was valid on B1
    //   at anchor 100, but becomes invalid if tx_b1_lock is replayed in an escape at anchor 104!)
    std::vector<unsigned char> pay_104;
    uint256 cb_104;
    std::vector<uint256> leaves_104;
    Sidechain::Bitcoin::CBlockHeader hdr_104;
    const uint256 hash_104 = make_btc_anchor(104, pay_104, cb_104, leaves_104, hdr_104);
    BtcPayEarlyNoteMainchainTip(manager, /*count=*/104, hash_104, uint256(), /*extension=*/false);
    SetMainchainValidatedTipForTesting(hash_104, 104, hash_104);

    const auto c2_early_ok = make_claim(lock_c2_ok, 10 * COIN, 65000, op_true, 104, 100, hdr_104, cb_104, leaves_104, pay_104);
    const auto c2_early_ok_child = make_child(c2_early_ok, 30000, op_true);
    // Excluded pot follower gives a huge CPFP boost (9000 + 85000 = 94000), while c2_early_prefix
    // alone (~39/vB) is below c2_mem_tx (~180/vB): must not overtake c2_mem_tx.
    const auto c2_early_prefix = make_claim(lock_c2_prefix, 10 * COIN, 9000, op_true, 104, 100, hdr_104, cb_104, leaves_104, pay_104);
    const auto c2_early_prefix_pot_child = make_child(c2_early_prefix, 85000, pot_spk);
    const auto c2_early_heavy = make_claim(lock_c2_heavy, 10 * COIN, 25000, heavy_wsh_spk, 104, 100, hdr_104, cb_104, leaves_104, pay_104);
    const auto c2_early_heavy_child = make_heavy_wsh_child(c2_early_heavy, 65000, op_true);
    const auto c2_early_stake = make_claim(lock_c2_stake, 10 * COIN, 75000, stake_spk, 104, 100, hdr_104, cb_104, leaves_104, pay_104);
    const auto c2_early_on_b1_lock = make_claim(COutPoint(tx_b1_lock.GetHash(), 0), 10 * COIN - 10000, 70000, op_true,
                                                104, 100, hdr_104, cb_104, leaves_104, pay_104);
    {
        LOCK(cs_main);
        BOOST_REQUIRE(manager.ActiveChain().Tip() != parent);
        BOOST_REQUIRE(BtcPayEarlyOffer(cs, c2_early_ok) == BtcPayEarlyOutcome::HELD);
        BOOST_REQUIRE(BtcPayEarlyOfferChild(cs, c2_early_ok_child) == BtcPayEarlyOutcome::HELD);
        BOOST_REQUIRE(BtcPayEarlyOffer(cs, c2_early_prefix) == BtcPayEarlyOutcome::HELD);
        BOOST_REQUIRE(BtcPayEarlyOfferChild(cs, c2_early_prefix_pot_child) == BtcPayEarlyOutcome::HELD);
        BOOST_REQUIRE(BtcPayEarlyOffer(cs, c2_early_heavy) == BtcPayEarlyOutcome::HELD);
        BOOST_REQUIRE(BtcPayEarlyOfferChild(cs, c2_early_heavy_child) == BtcPayEarlyOutcome::HELD);
        BOOST_REQUIRE(BtcPayEarlyOffer(cs, c2_early_stake) == BtcPayEarlyOutcome::HELD);
        BOOST_REQUIRE(BtcPayEarlyOffer(cs, c2_early_on_b1_lock) == BtcPayEarlyOutcome::HELD);
    }
    BOOST_REQUIRE_EQUAL(BtcPayEarlyCandidates(104, hash_104).size(), 5U);

    CMutableTransaction c2_mem_tx;
    c2_mem_tx.nVersion = 2;
    c2_mem_tx.vin.emplace_back(op_c2_mem);
    c2_mem_tx.vout.emplace_back(::policyAsset, 10 * COIN - 25000, op_true);
    c2_mem_tx.vout.emplace_back(::policyAsset, 25000, CScript());
    {
        LOCK2(cs_main, m_node.mempool->cs);
        TestMemPoolEntryHelper entry;
        m_node.mempool->addUnchecked(entry.Fee(25000).Time(GetTime()).FromTx(c2_mem_tx));
    }

    {
        LOCK(cs_main);
        auto esc2 = PosEscapeTemplate(manager, *parent, leader, {104, hash_104});
        BOOST_REQUIRE(esc2 != nullptr);
        BOOST_CHECK(esc2->hashPrevBlock == parent->GetBlockHash());

        std::vector<uint256> order2;
        for (size_t i = 1; i < esc2->vtx.size(); ++i) order2.push_back(esc2->vtx[i]->GetHash());
        const auto pos_of = [&](const uint256& h) {
            return std::find(order2.begin(), order2.end(), h);
        };
        BOOST_REQUIRE_EQUAL(order2.size(), 7U);
        BOOST_CHECK(pos_of(tx_b1_lock.GetHash()) != order2.end());
        BOOST_CHECK(pos_of(c2_early_ok->GetHash()) != order2.end());
        BOOST_CHECK(pos_of(c2_early_ok_child->GetHash()) != order2.end());
        BOOST_CHECK(pos_of(c2_mem_tx.GetHash()) != order2.end());
        BOOST_CHECK(pos_of(c2_early_heavy->GetHash()) != order2.end());
        BOOST_CHECK(pos_of(c2_early_heavy_child->GetHash()) != order2.end());
        BOOST_CHECK(pos_of(c2_early_prefix->GetHash()) != order2.end());
        BOOST_CHECK(pos_of(tx_b1_stake.GetHash()) == order2.end());
        BOOST_CHECK(pos_of(c2_early_prefix_pot_child->GetHash()) == order2.end());
        BOOST_CHECK(pos_of(c2_early_stake->GetHash()) == order2.end());
        BOOST_CHECK(pos_of(c2_early_on_b1_lock->GetHash()) == order2.end());
        // Fee-per-vB ordering between early packages and mempool in Case 2:
        BOOST_CHECK(pos_of(c2_early_ok->GetHash()) < pos_of(c2_early_ok_child->GetHash()));
        BOOST_CHECK(pos_of(c2_early_ok_child->GetHash()) < pos_of(c2_mem_tx.GetHash()));
        BOOST_CHECK(pos_of(c2_mem_tx.GetHash()) < pos_of(c2_early_heavy->GetHash()));
        BOOST_CHECK(pos_of(c2_early_heavy->GetHash()) < pos_of(c2_early_heavy_child->GetHash()));
        BOOST_CHECK(pos_of(c2_early_heavy_child->GetHash()) < pos_of(c2_early_prefix->GetHash()));

        const CScript expected_payee = PosRequiredCoinbaseScript(leader.GetPubKey(), parent->nHeight + 1, PosPayoutSeedForChild(parent));
        CAmount paid2 = 0;
        for (const auto& out : esc2->vtx[0]->vout) {
            if (out.nValue.IsExplicit() && out.nValue.GetAmount() > 0) {
                BOOST_CHECK(out.scriptPubKey == expected_payee);
                paid2 += out.nValue.GetAmount();
            }
        }
        BOOST_CHECK_EQUAL(paid2, 10000 + 65000 + 30000 + 25000 + 25000 + 65000 + 9000);
        BlockValidationState st2;
        BOOST_CHECK(TestEscapeBlockValidity(manager, *esc2, *parent, st2));
    }

    // Valid same-block lock-and-claim replay in Case 2: connect certified block B2 at
    // height 2 anchored at (104, hash_104) containing a lock output created in B2 and a
    // same-block claim spending it with coin_anchor = 104, then build an escape on
    // `parent` (dropping B1 and B2) anchored at (105, hash_105) with a 1-header link
    // or at (104, hash_104) — both the lock and same-block claim must replay cleanly!
    {
        LOCK2(cs_main, m_node.mempool->cs);
        m_node.mempool->clear();
    }
    COutPoint op_b2_sameblock_src;
    CMutableTransaction tx_b2_lock;
    CTransactionRef tx_b2_sameblock_claim;
    std::shared_ptr<CBlock> b2;
    g_validate_anchor = true;
    {
        LOCK(cs_main);
        CBlockIndex* tip_b1 = manager.ActiveChain().Tip();
        BOOST_REQUIRE(tip_b1 != nullptr && tip_b1 != parent);
        op_b2_sameblock_src = COutPoint(uint256{242}, 0);
        cs.CoinsTip().AddCoin(op_b2_sameblock_src, Coin(CTxOut(::policyAsset, 10 * COIN, op_true), parent->nHeight, false), false);

        tx_b2_lock.nVersion = 2;
        tx_b2_lock.vin.emplace_back(op_b2_sameblock_src);
        tx_b2_lock.vout.emplace_back(::policyAsset, 10 * COIN - 10000, tr_spk);
        tx_b2_lock.vout.emplace_back(::policyAsset, 10000, CScript());
        // Same-block claim spending tx_b2_lock:0 with coin_anchor = 104 (matching B2 and escape anchor 104).
        tx_b2_sameblock_claim = make_claim(COutPoint(tx_b2_lock.GetHash(), 0), 10 * COIN - 10000, 15000, op_true,
                                           104, 104, hdr_104, cb_104, leaves_104, pay_104);

        b2 = std::make_shared<CBlock>();
        const auto& consensus = Params().GetConsensus();
        b2->nVersion = 0x20000000;
        b2->hashPrevBlock = tip_b1->GetBlockHash();
        b2->block_height = tip_b1->nHeight + 1;
        b2->m_anchor_height = 104;
        b2->m_anchor_hash = hash_104;
        const auto vrf = VrfProve(leader, PosSeedForChild(tip_b1)).value();
        const auto beta = VrfProofToHash(vrf).value();
        const uint64_t w = live_reg.GetWeight(leader.GetPubKey());
        const uint64_t total_w = PosTotalWeight(live_reg);
        const uint64_t slot = PosExpRaceActive(consensus, b2->block_height)
                                  ? PosVrfSlotExp(beta, w, total_w)
                                  : PosVrfSlot(beta, w, total_w);
        b2->nTime = static_cast<uint32_t>(std::max({tip_b1->GetMedianTimePast() + 1,
                                                    static_cast<int64_t>(tip_b1->nTime) + 1,
                                                    static_cast<int64_t>(tip_b1->nTime) + PosSlotGateSeconds(consensus, b2->block_height, slot)}));
        b2->nBits = 0;
        b2->nNonce = 0;
        b2->proof.challenge = BuildPosBlsChallenge(leader.GetPubKey());
        const CScript b2_payee = PosRequiredCoinbaseScript(leader.GetPubKey(), tip_b1->nHeight + 1, PosPayoutSeedForChild(tip_b1));
        CMutableTransaction cb;
        cb.vin.resize(1);
        cb.vin[0].prevout.SetNull();
        cb.vin[0].scriptSig = CScript{} << (tip_b1->nHeight + 1) << OP_0;
        cb.vout.emplace_back(::policyAsset, 0, BuildPosVrfCommitment(vrf));
        cb.vout.emplace_back(::policyAsset, 25000, b2_payee);
        b2->vtx.push_back(MakeTransactionRef(std::move(cb)));
        b2->vtx.push_back(MakeTransactionRef(tx_b2_lock));
        b2->vtx.push_back(tx_b2_sameblock_claim);
        GenerateCoinbaseCommitment(*b2, tip_b1, consensus);
        b2->hashMerkleRoot = BlockMerkleRoot(*b2);
        PosRoundCert q;
        q.form = PosRoundCertForm::QUORUM;
        q.round = 0;
        q.bitfield = {1};
        q.seats = 1;
        q.agg_sig = BlsSignIn(BlsDomain::PRECOMMIT, bls_mat,
                              PosPrecommitDigest(genesis_hash, b2->block_height, tip_b1->GetBlockHash(), 0, b2->GetHash())).value();
        BOOST_REQUIRE(leader.Sign(PosQuorumCertHdrDigest(genesis_hash, b2->block_height, tip_b1->GetBlockHash(),
                                                         0, b2->GetHash(), q.bitfield, q.agg_sig),
                                  q.leader_sig));
        b2->proof.solution = EncodePosRoundCertSolution(q);
    }
    // Disable live Bitcoin RPC anchor check while AcceptBlock stores B2 (whose anchor
    // 104 > B1's 100), then activate with g_validate_anchor=true via the mocked judge.
    g_validate_anchor = false;
    bool added_b2 = false;
    BOOST_REQUIRE(manager.ProcessNewBlock(Params(), b2, true, &added_b2));
    SetMainchainValidatedTipForTesting(hash_104, 104, hash_104);
    g_validate_anchor = true;
    {
        BlockValidationState act_st;
        BOOST_REQUIRE(manager.ActiveChainstate().ActivateBestChain(act_st));
    }
    g_validate_anchor = false;
    {
        LOCK(cs_main);
        BOOST_REQUIRE_EQUAL(manager.ActiveChain().Height(), parent->nHeight + 2);
        auto esc_sameblock = PosEscapeTemplate(manager, *parent, leader, {104, hash_104});
        BOOST_REQUIRE(esc_sameblock != nullptr);
        std::set<uint256> inc;
        for (size_t i = 1; i < esc_sameblock->vtx.size(); ++i) inc.insert(esc_sameblock->vtx[i]->GetHash());
        BOOST_CHECK(inc.count(tx_b2_lock.GetHash()) == 1);
        BOOST_CHECK(inc.count(tx_b2_sameblock_claim->GetHash()) == 1);
        BOOST_CHECK(inc.count(c2_early_on_b1_lock->GetHash()) == 0);
        BlockValidationState st_sb;
        BOOST_CHECK(TestEscapeBlockValidity(manager, *esc_sameblock, *parent, st_sb));
    }
}
BOOST_AUTO_TEST_CASE(short_locator_keeps_the_wide_steps)
{
    std::vector<uint256> locator;
    for (int i = 0; i < 28; ++i) locator.emplace_back(uint8_t(i));
    PosShortenLocator(locator);
    BOOST_REQUIRE_EQUAL(locator.size(),16U);
    BOOST_CHECK(locator[3] == uint256{uint8_t{3}} && locator[4] == uint256{uint8_t{16}} && locator.back() == uint256{uint8_t{27}});
    const auto same = locator;
    PosShortenLocator(locator);
    BOOST_CHECK(locator == same);
}

BOOST_AUTO_TEST_SUITE_END()
