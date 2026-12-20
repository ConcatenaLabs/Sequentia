// Distributed under the MIT software license, see COPYING.
#include <pos_finality_types.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <crypto/common.h>
#include <hash.h>
#include <key.h>
#include <protocol.h>
#include <test/util/setup_common.h>
#include <util/system.h>

#include <boost/test/unit_test.hpp>

namespace {
template<typename T>
void RoundTrip(const T& value, size_t length, size_t cap)
{
    const uint256 genesis = Params().GetConsensus().hashGenesisBlock;
    auto raw = PosEncode(value,genesis);
    BOOST_REQUIRE_EQUAL(raw.size(), length);
    BOOST_CHECK(PosEncode(PosDecode<T>(raw,genesis),genesis) == raw);
    raw.pop_back();
    BOOST_CHECK_THROW(PosDecode<T>(raw,genesis), std::ios_base::failure);
    raw = PosEncode(value,genesis);
    raw.push_back(0);
    BOOST_CHECK_THROW(PosDecode<T>(raw,genesis), std::ios_base::failure);
    raw.resize(cap + 1);
    BOOST_CHECK_THROW(PosDecode<T>(raw,genesis), std::ios_base::failure);
}
PosBytes Der()
{
    PosBytes d{0x30,69,2,33,0,0x80};
    d.resize(37, 1);
    d.insert(d.end(), {2,32});
    d.resize(71, 1);
    return d;
}
PosRoundCert WireCert()
{
    PosRoundCert c;
    c.leader_sig = Der();
    c.round = 1;
    c.agg_sig.resize(96, 1);
    c.bitfield.resize(125, 255);
    c.seats = 1000;
    return c;
}
PosEvidenceRecord Evidence(const CPubKey& id)
{
    PosNominationStub n;
    n.height = n.round = 1;
    n.vrf.resize(81);
    n.sig = Der();
    PosEvidenceRecord e{5, 1, id, PosEncode(n), {}};
    n.block = uint256::ONE;
    e.second = PosEncode(n);
    if (Hash(e.second) < Hash(e.first)) std::swap(e.first, e.second);
    return e;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(pos_finality_wire_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(commands_and_network_gates)
{
    const auto& commands = getAllNetMessageTypes();
    const std::vector<std::string> names{"posfinalsig","posfinproof","posrevnom","posrevprev","posrevprec",
        "posrevpolka","posconfprf","posconfsync","posrndcert","posevidence","getposev","posevsync",
        "getposconf","getposfsigs","posfsigsync","getposhdrs","poshdrpair"};
    for (const auto& n : names) {
        BOOST_CHECK(n.size() <= 11);
        BOOST_CHECK_EQUAL(std::count(commands.begin(), commands.end(), n), 1);
    }
    for (auto network : {CBaseChainParams::TESTNET, CBaseChainParams::SEQUENTIA}) {
        ArgsManager args;
        args.ForceSetArg("-poscheckpoint", "4:" + uint256::ONE.GetHex());
        const auto params = CreateChainParams(args, network);
        const auto& c = params->GetConsensus();
        const int expected_finality = network == CBaseChainParams::TESTNET ? 265500 : 0;
        BOOST_CHECK_EQUAL(c.pos_finality_height, expected_finality);
        if (network == CBaseChainParams::TESTNET) {
            BOOST_CHECK_EQUAL(c.pos_stake_auth_height, 265500);
            BOOST_CHECK_EQUAL(c.btc_payment_height, 265500);
            BOOST_CHECK_EQUAL(c.pos_round_certs_height, POS_ROUND_CERTS_NEVER);
        }
        BOOST_CHECK(GetConfiguredPosCheckpoints().at(4) == uint256::ONE);
        args.ForceSetArg("-poscheckpoint", "4:aa");
        BOOST_CHECK_THROW(CreateChainParams(args, network), std::runtime_error);
        args.ForceSetArg("-poscheckpoint", "4:" + uint256::ONE.GetHex());
        args.ForceSetArg("-con_pos_finality_height", "1");
        BOOST_CHECK_THROW(CreateChainParams(args, network), std::runtime_error);
    }
    ClearConfiguredPosCheckpoints();
    ArgsManager custom;
    custom.ForceSetArg("-con_pos_finality_height", "17");
    BOOST_CHECK_THROW(CreateChainParams(custom, "elementsregtest"), std::runtime_error);
    for (const auto& option : {"-con_pos", "-posvrf", "-pospubliccommittee", "-posbls"}) custom.ForceSetArg(option, "1");
    custom.ForceSetArg("-poscommitteesize", "4");
    BOOST_CHECK_EQUAL(CreateChainParams(custom, "elementsregtest")->GetConsensus().pos_finality_height, 17);
    SelectParams(CBaseChainParams::REGTEST);
}

BOOST_AUTO_TEST_CASE(domains_and_weighted_leader)
{
    std::vector<BlsDomain> domains{BlsDomain::FINAL, BlsDomain::REVOTE_PREVOTE, BlsDomain::REVOTE_PRECOMMIT,
                                   BlsDomain::PREVOTE, BlsDomain::PRECOMMIT, BlsDomain::VALVE};
    PosBytes material(32, 1);
    auto pk = BlsDerivePubKey(material).value();
    uint256 digest = PosFinalSigDigest({}, 1, 0, {});
    for (auto d : domains) {
        auto sig = BlsSignIn(d, material, digest).value();
        BOOST_CHECK(!BlsVerify(pk, digest, sig));
        for (auto other : domains) BOOST_CHECK_EQUAL(BlsVerifyIn(other, pk, digest, sig), d == other);
    }
    PosCommitteeSeats c{{CPubKey{},CPubKey{},CPubKey{}},{1,3,6},10};
    PosSeatOwners owners(c);
    int counts[3]{};
    for (int i = 0; i < 10; ++i) ++counts[owners.Owner(i)];
    for (int i = 0; i < 3; ++i) BOOST_CHECK_EQUAL(counts[i], c.seats[i]);
    for (uint32_t r = 0; r < 1024; ++r) {
        CHashWriter hw(SER_GETHASH, 0);
        std::string tag{"SEQ/REVOTE_LEADER/1"};
        hw.write(MakeByteSpan(tag));
        hw << uint256{} << ComputePosSeed({},7) << uint32_t{7} << uint32_t{2} << r;
        auto seat = ReadLE64(hw.GetSHA256().begin()) % 10;
        BOOST_CHECK_EQUAL(PosRevoteLeaderIndex({},7,{},2,r,owners), seat == 0 ? 0 : seat < 4 ? 1 : 2);
    }
}

BOOST_AUTO_TEST_CASE(wire_bounds_and_minimal_lengths)
{
    GetPosHdrsMsg headers;
    headers.locator.resize(16);
    RoundTrip(headers, 549, 560);
    auto raw = PosEncode(headers);
    raw[4] = 253;
    raw.insert(raw.begin()+5, {16,0});
    BOOST_CHECK_THROW(PosDecode<GetPosHdrsMsg>(raw), std::ios_base::failure);
    headers.locator.clear();
    BOOST_CHECK_THROW(PosEncode(headers), std::ios_base::failure);
    PosFinalSig sig;
    sig.sig.resize(96);
    RoundTrip(sig,170,170);
    PosFinalProof f;
    f.sig = sig.sig;
    f.signers = {1000,PosBytes(125, 255)};
    f.chain.distance = 144;
    f.chain.locator.resize(16);
    RoundTrip(f,843,850);
    f.signers.count--;
    BOOST_CHECK_THROW(PosEncode(f), std::ios_base::failure);
    PosRevoteVote v;
    v.gen = 1;
    v.sig = sig.sig;
    RoundTrip(v,206,206);
    PosRevotePolka p;
    p.gen = 1;
    p.sig = sig.sig;
    p.signers = {1000,PosBytes(125, 1)};
    RoundTrip(p,332,344);
    PosRevoteNomination n;
    n.gen = 1;
    n.sig = Der();
    RoundTrip(n,186,196);
    n.sig[39] = 0x7f;
    std::fill(n.sig.begin()+40,n.sig.end(),255);
    BOOST_CHECK_THROW(PosEncode(n), std::ios_base::failure);
    PosHeaderPair hp;
    hp.round = 1;
    hp.vrf.resize(81);
    hp.first.bits.resize(125);
    hp.first.sig.resize(96);
    hp.second = hp.first;
    RoundTrip(hp,765,765);
    hp.gen = 1;
    BOOST_CHECK_THROW(PosEncode(hp), std::ios_base::failure);
    hp.vrf.clear();
    RoundTrip(hp,684,765);
    RoundTrip(PosHeaderStub{{},Der()},104,105);
    PosNominationStub stub;
    stub.round = 1;
    stub.vrf.resize(81);
    stub.sig = Der();
    RoundTrip(stub,229,230);
    CKey key;
    key.MakeNewKey(true);
    auto e = Evidence(key.GetPubKey());
    RoundTrip(e,498,512);
    std::swap(e.first,e.second);
    BOOST_CHECK_THROW(PosEncode(e), std::ios_base::failure);
    auto pair = [&](auto vote, uint8_t type, size_t size) {
        vote.height = 1;
        vote.sig.resize(96);
        PosEvidenceRecord rec{type,1,key.GetPubKey(),PosEncode(vote),{}};
        vote.block = uint256::ONE;
        rec.second = PosEncode(vote);
        if (Hash(rec.second) < Hash(rec.first)) std::swap(rec.first,rec.second);
        RoundTrip(rec,size,512);
    };
    pair(PosVote{},1,380);
    pair(v,2,452);
    pair(sig,4,380);
    PosArchiveEvidence archive;
    for (uint32_t i = 1; i <= 32; ++i) {
        v.height = i;
        v.block.SetNull();
        PosEvidenceRecord row{2,i,key.GetPubKey(),PosEncode(v),{}};
        v.block = uint256::ONE;
        row.second = PosEncode(v);
        if (Hash(row.second) < Hash(row.first)) std::swap(row.first,row.second);
        archive.rows.push_back(row);
    }
    RoundTrip(archive,14465,16375);
    archive.rows.push_back(archive.rows.back());
    BOOST_CHECK_THROW(PosEncode(archive),std::ios_base::failure);
    f.signers.count = 1000;
    RoundTrip(PosArchiveFinal{f},264,270);
}

BOOST_AUTO_TEST_CASE(citations_and_conflict_limits)
{
    CKey key;
    key.MakeNewKey(true);
    auto pk = key.GetPubKey();
    PosBytes witness(pk.begin(),pk.end());
    witness.resize(114);
    PosConflictProof proof;
    proof.height = proof.type = 1;
    proof.citations.push_back({{}, {}, WireCert(), witness});
    for (int i = 0; i < 16; ++i) {
        key.MakeNewKey(true);
        proof.records.push_back(Evidence(key.GetPubKey()));
    }
    auto ref = [](const auto& e){ return PosEvidenceRefHash(e.staker,e.height); };
    std::sort(proof.records.begin(), proof.records.end(), [&](const auto& a, const auto& b){ return ref(a)<ref(b); });
    for (const auto& e : proof.records) proof.refs.push_back(ref(e));
    for (uint32_t i = 0; i < 484; ++i) {
        uint256 h;
        WriteLE32(h.begin(),i);
        proof.refs.push_back(h);
    }
    std::sort(proof.refs.begin(), proof.refs.end());
    RoundTrip(proof,24499,24818);
    PosConfSync conflicts;
    for (uint8_t i = 1; i <= 8; ++i) {
        proof.citations[0].block = uint256{i};
        conflicts.rows.push_back(proof);
    }
    std::sort(conflicts.rows.begin(), conflicts.rows.end(), [](const auto& a,const auto& b){
        const auto& genesis = Params().GetConsensus().hashGenesisBlock;
        return a.Key(genesis) < b.Key(genesis);
    });
    RoundTrip(conflicts,196030,204800);
    proof.citations[0].block.SetNull();
    PosEvSync events;
    for (int i = 0; i < 64; ++i) {
        key.MakeNewKey(true);
        events.rows.push_back(Evidence(key.GetPubKey()));
    }
    std::sort(events.rows.begin(), events.rows.end(), [](const auto& a,const auto& b){ return a.Key()<b.Key(); });
    RoundTrip(events,31910,33792);
    proof.refs.clear();
    proof.records.clear();
    proof.type = 2;
    proof.citations.push_back({{},uint256::ONE,WireCert(),witness});
    RoundTrip(proof,1013,1203);
    auto too_long = PosEncode(proof);
    too_long.resize(1204);
    BOOST_CHECK_THROW(PosDecode<PosConflictProof>(too_long),std::ios_base::failure);
    PosRoundCertMsg msg{1,{},{},WireCert(),witness};
    RoundTrip(msg,490,1495);
    msg.witness.clear();
    BOOST_CHECK_THROW(PosEncode(msg), std::ios_base::failure);
    for (auto& c : proof.citations) {
        c.witness.clear();
        c.cert.form = PosRoundCertForm::REVOTE_QUORUM;
        c.cert.gen = 1;
    }
    proof.gen = 1;
    PosColdConflict cold = proof;
    RoundTrip(cold,828,1021);
    msg.cert = cold.citations.front().cert;
    msg.cert.gen = msg.cert.round = 2;
    msg.cert.seqcp = PosEncode(cold);
    RoundTrip(msg,1244,1495);
    msg.cert.seqcp.push_back(0);
    BOOST_CHECK_THROW(PosEncode(msg), std::ios_base::failure);
}

BOOST_AUTO_TEST_CASE(inclusive_sync_envelopes)
{
    GetPosEvMsg e;
    e.to = 109;
    e.known.resize(512);
    RoundTrip(e,16431,17408);
    ++e.to;
    BOOST_CHECK_THROW(PosEncode(e), std::ios_base::failure);
    GetPosConfMsg c;
    c.known.resize(16);
    RoundTrip(c,621,640);
    GetPosFSigsMsg f;
    f.known.resize(512);
    RoundTrip(f,16489,17408);
    RoundTrip(PosConfSync{},38,204800);
    RoundTrip(PosEvSync{},38,33792);
    PosFSigSync page;
    for (int i = 0; i < 250; ++i) {
        auto& row = page.rows.emplace_back();
        row.member = i;
        row.sig.resize(96);
    }
    page.more_available = 1;
    page.next.second = 250;
    RoundTrip(page,42536,45056);
    page.next.second = 249;
    BOOST_CHECK_THROW(PosEncode(page), std::ios_base::failure);
    page.more_available = 2;
    BOOST_CHECK_THROW(PosEncode(page), std::ios_base::failure);
}
BOOST_AUTO_TEST_SUITE_END()
