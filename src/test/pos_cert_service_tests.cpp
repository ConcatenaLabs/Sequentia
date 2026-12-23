// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pos_cert_service.h>

#include <anchor.h>
#include <bls.h>
#include <chainparams.h>
#include <consensus/merkle.h>
#include <fs.h>
#include <key.h>
#include <net.h>
#include <net_processing.h>
#include <netmessagemaker.h>
#include <node/miner.h>
#include <pos.h>
#include <pos_producer.h>
#include <pos_signing_record.h>
#include <primitives/block.h>
#include <protocol.h>
#include <random.h>
#include <test/util/net.h>
#include <test/util/setup_common.h>
#include <util/settings.h>
#include <validation.h>
#include <vrf.h>

#include <boost/test/unit_test.hpp>

#include <map>
#include <memory>
#include <set>
#include <utility>
#include <vector>

namespace {

struct CertServicePosSetup : public TestingSetup {
    bool saved_signed{false};
    bool saved_anchor{false};
    bool saved_validate{false};
    bool saved_pos{false};
    bool saved_vrf{false};
    bool saved_bls{false};
    bool saved_agg{false};
    bool saved_public{false};
    int saved_comm{1};
    uint64_t saved_min_stake{0};
    int saved_hardening{0};
    int saved_round_certs{POS_ROUND_CERTS_NEVER};

    CertServicePosSetup()
        : TestingSetup("elementsregtest", "", {"-con_pos=1", "-posroundms=5000", "-con_max_block_sig_size=32000"})
    {
        ::policyAsset = Params().GetConsensus().pegged_asset;
        saved_signed = g_signed_blocks;
        saved_anchor = g_con_bitcoin_anchor;
        saved_validate = g_validate_anchor;
        saved_pos = g_con_pos;
        saved_vrf = g_pos_vrf;
        saved_bls = g_pos_bls;
        saved_agg = g_pos_agg_committee;
        saved_public = g_pos_public_committee;
        saved_comm = g_pos_committee_size;
        saved_min_stake = g_pos_min_stake;
        saved_hardening = g_pos_hardening_height;
        saved_round_certs = g_pos_round_certs_height;

        g_signed_blocks = true;
        g_con_bitcoin_anchor = false;
        g_validate_anchor = false;
        g_con_pos = true;
        g_pos_vrf = true;
        g_pos_bls = true;
        g_pos_agg_committee = false;
        g_pos_public_committee = true;
        g_pos_committee_size = 4;
        g_pos_min_stake = 10 * COIN;
        g_pos_hardening_height = 1;

        PosSigningRecordResetForTesting();
        PosRoundCommitteesResetForTesting();
        fs::remove(gArgs.GetDataDirNet() / "possigned.dat");
        fs::remove(gArgs.GetDataDirNet() / "poscerts.dat");
        fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
        fs::remove(gArgs.GetDataDirNet() / "posroundcommittees.dat");
        std::string rec_err;
        BOOST_REQUIRE(PosSigningRecordLoad(Params().GetConsensus().hashGenesisBlock, rec_err));
        StakeRegistry::GetCanonicalInstance().Clear();
        PosCertificateService::GetInstance().ResetForTesting();
    }

    ~CertServicePosSetup()
    {
        PosCertificateService::GetInstance().FlushForTesting();
        PosCertificateService::GetInstance().ResetForTesting();
        PosSigningSetSteadyClockForTesting(nullptr);
        PosSigningRecordResetForTesting();
        PosRoundCommitteesResetForTesting();
        fs::remove(gArgs.GetDataDirNet() / "possigned.dat");
        fs::remove(gArgs.GetDataDirNet() / "poscerts.dat");
        fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
        fs::remove(gArgs.GetDataDirNet() / "posroundcommittees.dat");
        StakeRegistry::GetCanonicalInstance().Clear();

        g_signed_blocks = saved_signed;
        g_con_bitcoin_anchor = saved_anchor;
        g_validate_anchor = saved_validate;
        g_con_pos = saved_pos;
        g_pos_vrf = saved_vrf;
        g_pos_bls = saved_bls;
        g_pos_agg_committee = saved_agg;
        g_pos_public_committee = saved_public;
        g_pos_committee_size = saved_comm;
        g_pos_min_stake = saved_min_stake;
        g_pos_hardening_height = saved_hardening;
        g_pos_round_certs_height = saved_round_certs;

        ::policyAsset = CAsset();
        gArgs.LockSettings([](util::Settings& s) {
            s.command_line_options.clear();
        });
    }

    struct TestStaker {
        CKey key;
        CPubKey pub;
        std::vector<unsigned char> bls_sk;
        std::vector<unsigned char> bls_pk;
        std::vector<unsigned char> bls_pop;
    };

    static TestStaker MakeStaker()
    {
        TestStaker s;
        s.key.MakeNewKey(true);
        s.pub = s.key.GetPubKey();
        s.bls_sk = PosBlsSeedFromKey(s.key);
        auto pk = BlsDerivePubKey(s.bls_sk);
        auto pop = BlsProvePossession(s.bls_sk);
        BOOST_REQUIRE(pk.has_value() && pop.has_value());
        s.bls_pk = *pk;
        s.bls_pop = *pop;
        return s;
    }

    static CBlockHeader SignPublicBitfieldCert(
        const uint256& parent_hash,
        const uint256& child_seed,
        int child_height,
        uint32_t nTime,
        const TestStaker& leader,
        const std::vector<TestStaker>& all_stakers,
        const PosCommitteeSeats& committee,
        size_t signers_to_include)
    {
        CBlockHeader hdr;
        hdr.nVersion = 0x20000000;
        hdr.hashPrevBlock = parent_hash;
        hdr.nTime = nTime;
        hdr.block_height = child_height;
        hdr.proof.challenge = BuildPosBlsChallenge(leader.pub);
        const uint256 bh = hdr.GetHash();

        std::vector<unsigned char> lsig;
        BOOST_REQUIRE(leader.key.Sign(bh, lsig));

        std::map<CPubKey, std::vector<unsigned char>> sk_by_pub;
        for (const TestStaker& s : all_stakers) {
            sk_by_pub[s.pub] = s.bls_sk;
        }

        std::vector<std::vector<unsigned char>> sigs;
        std::vector<unsigned char> bf;
        int signed_seats = 0;
        const size_t count = std::min(signers_to_include, committee.members.size());
        for (size_t i = 0; i < count; ++i) {
            const auto it = sk_by_pub.find(committee.members[i]);
            BOOST_REQUIRE(it != sk_by_pub.end());
            auto sig = BlsSign(it->second, Span<const unsigned char>(bh.begin(), 32));
            BOOST_REQUIRE(sig.has_value());
            sigs.push_back(*sig);
            PosBitfieldSet(bf, i);
            signed_seats += committee.seats[i];
        }
        auto agg = BlsAggregate(sigs);
        BOOST_REQUIRE(agg.has_value());
        hdr.proof.solution = BuildPosBlsBitfieldSolution(
            lsig, *agg, bf, PosSeatsActiveAt(child_height) ? signed_seats : -1);
        return hdr;
    }

    static CBlockHeader SignFullMemberCert(
        const uint256& parent_hash,
        const uint256& child_seed,
        int child_height,
        uint32_t nTime,
        const TestStaker& leader,
        const std::vector<TestStaker>& signers)
    {
        CBlockHeader hdr;
        hdr.nVersion = 0x20000000;
        hdr.hashPrevBlock = parent_hash;
        hdr.nTime = nTime;
        hdr.block_height = child_height;
        hdr.proof.challenge = BuildPosBlsChallenge(leader.pub);
        const uint256 bh = hdr.GetHash();

        std::vector<unsigned char> lsig;
        BOOST_REQUIRE(leader.key.Sign(bh, lsig));

        std::vector<PosBlsMember> members;
        std::vector<std::vector<unsigned char>> sigs;
        for (const TestStaker& s : signers) {
            PosBlsMember m;
            m.pubkey = s.pub;
            auto vrf = VrfProve(s.key, Span<const unsigned char>(child_seed.begin(), 32));
            BOOST_REQUIRE(vrf.has_value());
            m.proof = *vrf;
            m.bls_pubkey = s.bls_pk;
            m.bls_pop = s.bls_pop;
            members.push_back(std::move(m));

            auto sig = BlsSign(s.bls_sk, Span<const unsigned char>(bh.begin(), 32));
            BOOST_REQUIRE(sig.has_value());
            sigs.push_back(*sig);
        }
        auto agg = BlsAggregate(sigs);
        BOOST_REQUIRE(agg.has_value());
        hdr.proof.solution = BuildPosBlsSolution(lsig, *agg, members);
        return hdr;
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(pos_cert_service_tests, CertServicePosSetup)

BOOST_AUTO_TEST_CASE(capture_raw_election_inputs_and_snapshot_committee_parity)
{
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 6; ++i) stakers.push_back(MakeStaker());

    std::map<CPubKey, uint64_t> utxo_weights;
    std::map<CPubKey, std::vector<unsigned char>> utxo_bls;
    PosDelegationRecords deleg;
    for (int i = 0; i < 5; ++i) {
        utxo_weights[stakers[i].pub] = (uint64_t)(50 + 25 * i) * COIN;
        utxo_bls[stakers[i].pub] = stakers[i].bls_pk;
    }
    // Controller stakers[5] delegates weight to stakers[0].
    utxo_weights[stakers[5].pub] = 40 * COIN;
    deleg[stakers[5].pub][COutPoint(uint256S("0xd1"), 0)] = PosDelegationRecord{stakers[0].pub, 0};
    reg.SetUtxoStake(std::move(utxo_weights), std::move(utxo_bls), std::move(deleg));

    RawElectionInputs raw;
    reg.CaptureRawElectionInputs(raw);
    BOOST_CHECK(!raw.has_local_overrides);
    BOOST_CHECK_EQUAL(raw.weights[stakers[0].pub], 90 * COIN);
    BOOST_CHECK_EQUAL(raw.bls_keys.size(), 5U);

    const uint256 parent_hash = InsecureRand256();
    const uint256 anchor_hash = InsecureRand256();
    const uint256 seed_h5 = ComputePosSeed(anchor_hash, 5);
    const uint256 rules_id = PosComputeCertRulesId(Params().GetConsensus());
    auto snap = PosElectionSnapshot::Build(parent_hash, 4, anchor_hash, seed_h5, rules_id, std::move(raw));

    BOOST_CHECK_EQUAL(snap->total_eligible_weight, PosTotalWeight(reg));
    BOOST_CHECK_EQUAL(snap->quorum, PosSlotQuorumAt(reg, 5));
    const PosCommitteeSeats expected_seats = PosPublicCommitteeSeats(reg, seed_h5, 5);
    BOOST_CHECK(snap->committee.members == expected_seats.members);
    BOOST_CHECK(snap->committee.seats == expected_seats.seats);
    BOOST_CHECK_EQUAL(snap->committee.total, expected_seats.total);
    for (const CPubKey& m : snap->committee.members) {
        BOOST_CHECK(snap->DecodeBlsKey(m) != nullptr);
    }

    // Adding a local config staker sets has_local_overrides = true and advances ConfigVersion().
    const uint64_t cfg_before = reg.ConfigVersion();
    reg.SetStake(stakers[5].pub, 100 * COIN);
    BOOST_CHECK_GT(reg.ConfigVersion(), cfg_before);
    RawElectionInputs raw_override;
    reg.CaptureRawElectionInputs(raw_override);
    BOOST_CHECK(raw_override.has_local_overrides);
}

BOOST_AUTO_TEST_CASE(terminal_cache_before_ecdsa_context_verdicts_and_override_blame)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());

    // Pure on-chain UTXO stake (!HasLocalElectionOverrides()).
    {
        std::map<CPubKey, uint64_t> uw;
        std::map<CPubKey, std::vector<unsigned char>> ub;
        for (const TestStaker& s : stakers) {
            uw[s.pub] = 100 * COIN;
            ub[s.pub] = s.bls_pk;
        }
        reg.SetUtxoStake(std::move(uw), std::move(ub));
    }
    BOOST_REQUIRE(!reg.HasLocalElectionOverrides());
    svc.SeedStartupTip();

    std::vector<std::pair<NodeId, int>> misbehaving_events;
    std::vector<std::pair<uint256, NodeId>> fetch_events;
    svc.SetMisbehavingHookForTesting([&](NodeId peer, int score, const std::string&) {
        misbehaving_events.emplace_back(peer, score);
    });
    svc.SetBodyFetchHookForTesting([&](const uint256& bh, NodeId peer) {
        fetch_events.emplace_back(bh, peer);
    });

    const CBlockIndex* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    BOOST_REQUIRE(tip != nullptr);
    const uint256 child_seed = PosSeedForChild(tip);
    const PosCommitteeSeats committee = PosPublicCommitteeSeats(reg, child_seed, tip->nHeight + 1);

    // 1. ObjectiveInvalid terminal cache hit BEFORE ECDSA.
    CBlockHeader bad_ecdsa = SignPublicBitfieldCert(
        tip->GetBlockHash(), child_seed, tip->nHeight + 1, tip->GetBlockTime() + 60,
        stakers[0], stakers, committee, 3);
    // Corrupt block nTime AFTER signing so leader ECDSA fails.
    bad_ecdsa.nTime += 1;

    BOOST_CHECK(svc.SubmitCertificate(bad_ecdsa, 10) == PosCertOutcome::ObjectiveInvalid);
    const uint64_t ecdsa_after_first = svc.GetStats().ecdsa_checks;
    BOOST_CHECK_EQUAL(ecdsa_after_first, 1U);
    BOOST_CHECK_EQUAL(misbehaving_events.size(), 1U);
    BOOST_CHECK_EQUAL(svc.GetStats().pairing_tokens_consumed, 0U);

    // Replay from peer 11 hits terminal cache BEFORE ECDSA (ecdsa_checks stays 1!).
    BOOST_CHECK(svc.SubmitCertificate(bad_ecdsa, 11) == PosCertOutcome::ObjectiveInvalid);
    BOOST_CHECK_EQUAL(svc.GetStats().ecdsa_checks, ecdsa_after_first);
    BOOST_CHECK_EQUAL(svc.GetStats().terminal_hits_before_ecdsa, 1U);
    BOOST_CHECK_EQUAL(misbehaving_events.size(), 2U);

    // 2. Valid quorum cert -> VerifiedQuorum, then replay -> DuplicateVerified BEFORE ECDSA (attaches new source!).
    CBlockHeader valid_cert = SignPublicBitfieldCert(
        tip->GetBlockHash(), child_seed, tip->nHeight + 1, tip->GetBlockTime() + 120,
        stakers[0], stakers, committee, 3);
    BOOST_CHECK(svc.SubmitCertificate(valid_cert, 12) == PosCertOutcome::QueuedForVerification);
    svc.FlushForTesting();
    BOOST_CHECK(svc.GetCertificate(valid_cert.GetHash()).has_value());
    const uint64_t ecdsa_before_dup = svc.GetStats().ecdsa_checks;
    const uint64_t tokens_before_dup = svc.GetStats().pairing_tokens_consumed;
    fetch_events.clear();

    BOOST_CHECK(svc.SubmitCertificate(valid_cert, 13) == PosCertOutcome::DuplicateVerified);
    BOOST_CHECK_EQUAL(svc.GetStats().ecdsa_checks, ecdsa_before_dup);
    BOOST_CHECK_EQUAL(svc.GetStats().pairing_tokens_consumed, tokens_before_dup);
    // Peer 13 attached as bounded source and asked for body since !BLOCK_HAVE_DATA.
    BOOST_REQUIRE_EQUAL(fetch_events.size(), 1U);
    BOOST_CHECK_EQUAL(fetch_events[0].second, 13);

    // 3. Authoritative tip-child bad aggregate signature WITHOUT local overrides -> ContextInvalid (Misbehaving(10)),
    // and replay hits (content_id, parent_hash, rules_id) with 0 pairings!
    CBlockHeader bad_agg = SignPublicBitfieldCert(
        tip->GetBlockHash(), child_seed, tip->nHeight + 1, tip->GetBlockTime() + 180,
        stakers[0], stakers, committee, 3);
    {
        auto bf = ParsePosBlsBitfieldSolution(bad_agg.proof.solution);
        BOOST_REQUIRE(bf.has_value());
        // Replace aggregate sig with staker[0]'s single share (wrong for 3-bit mask).
        const uint256 bh = bad_agg.GetHash();
        auto wrong_sig = BlsSign(stakers[0].bls_sk, Span<const unsigned char>(bh.begin(), 32));
        BOOST_REQUIRE(wrong_sig.has_value());
        bad_agg.proof.solution = BuildPosBlsBitfieldSolution(bf->leader_sig, *wrong_sig, bf->bitfield, bf->seats);
    }
    misbehaving_events.clear();
    BOOST_CHECK(svc.SubmitCertificate(bad_agg, 14) == PosCertOutcome::QueuedForVerification);
    svc.FlushForTesting();
    BOOST_CHECK_EQUAL(misbehaving_events.size(), 1U);
    const uint64_t tokens_after_bad_agg = svc.GetStats().pairing_tokens_consumed;

    // Replay of bad_agg hits context cache with 0 pairings!
    BOOST_CHECK(svc.SubmitCertificate(bad_agg, 15) == PosCertOutcome::ContextInvalid);
    BOOST_CHECK_EQUAL(svc.GetStats().pairing_tokens_consumed, tokens_after_bad_agg);
    BOOST_CHECK_GE(svc.GetStats().context_cache_hits, 1U);
    BOOST_CHECK_EQUAL(misbehaving_events.size(), 2U);

    // 4. WITH local election overrides (-staker / SetStake), authoritative tip-child aggregate failure is ContextRejected (NO ban!).
    reg.SetStake(stakers[0].pub, 100 * COIN);
    BOOST_REQUIRE(reg.HasLocalElectionOverrides());
    svc.SeedStartupTip();

    const PosCommitteeSeats committee_ov = PosPublicCommitteeSeats(reg, child_seed, tip->nHeight + 1);
    CBlockHeader bad_agg_ov = SignPublicBitfieldCert(
        tip->GetBlockHash(), child_seed, tip->nHeight + 1, tip->GetBlockTime() + 240,
        stakers[0], stakers, committee_ov, 3);
    {
        auto bf = ParsePosBlsBitfieldSolution(bad_agg_ov.proof.solution);
        BOOST_REQUIRE(bf.has_value());
        const uint256 bh = bad_agg_ov.GetHash();
        auto wrong_sig = BlsSign(stakers[0].bls_sk, Span<const unsigned char>(bh.begin(), 32));
        BOOST_REQUIRE(wrong_sig.has_value());
        bad_agg_ov.proof.solution = BuildPosBlsBitfieldSolution(bf->leader_sig, *wrong_sig, bf->bitfield, bf->seats);
    }
    misbehaving_events.clear();
    BOOST_CHECK(svc.SubmitCertificate(bad_agg_ov, 16) == PosCertOutcome::QueuedForVerification);
    svc.FlushForTesting();
    BOOST_CHECK(misbehaving_events.empty()); // ContextRejected -> zero Misbehaving!
    const uint64_t tokens_after_ov = svc.GetStats().pairing_tokens_consumed;
    BOOST_CHECK(svc.SubmitCertificate(bad_agg_ov, 16) == PosCertOutcome::ContextRejected);
    BOOST_CHECK_EQUAL(svc.GetStats().pairing_tokens_consumed, tokens_after_ov);
    svc.FlushForTesting();
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(cheap_structural_leader_ecdsa_and_full_member_objective_failures)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    TestStaker leader = MakeStaker();
    TestStaker m1 = MakeStaker();
    TestStaker m2 = MakeStaker();
    for (const TestStaker* s : {&leader, &m1, &m2}) {
        reg.SetStake(s->pub, 100 * COIN);
        reg.SetBls(s->pub, s->bls_pk);
    }
    svc.SeedStartupTip();

    int misbehaving_count = 0;
    svc.SetMisbehavingHookForTesting([&](NodeId, int score, const std::string&) {
        if (score == 10) ++misbehaving_count;
    });

    const CBlockIndex* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    BOOST_REQUIRE(tip != nullptr);

    // 1. Oversize solution rejected before pairings.
    {
        CBlockHeader oversize;
        oversize.nVersion = 0x20000000;
        oversize.hashPrevBlock = tip->GetBlockHash();
        oversize.nTime = tip->GetBlockTime() + 30;
        oversize.proof.challenge = BuildPosBlsChallenge(leader.pub);
        oversize.proof.solution = CScript() << std::vector<unsigned char>(Params().GetConsensus().max_block_signature_size + 10, 0xaa);
        BOOST_CHECK(svc.SubmitCertificate(oversize, 20) == PosCertOutcome::ObjectiveInvalid);
    }

    // 2. Non-BLS challenge rejected.
    {
        CBlockHeader non_bls;
        non_bls.nVersion = 0x20000000;
        non_bls.hashPrevBlock = tip->GetBlockHash();
        non_bls.nTime = tip->GetBlockTime() + 31;
        non_bls.proof.challenge = BuildPosChallenge(leader.pub);
        non_bls.proof.solution = CScript() << std::vector<unsigned char>(64, 0x11);
        BOOST_CHECK(svc.SubmitCertificate(non_bls, 20) == PosCertOutcome::ObjectiveInvalid);
    }

    // 3. Public mode all-zero bitfield rejected.
    {
        CBlockHeader zero_bf;
        zero_bf.nVersion = 0x20000000;
        zero_bf.hashPrevBlock = tip->GetBlockHash();
        zero_bf.nTime = tip->GetBlockTime() + 32;
        zero_bf.proof.challenge = BuildPosBlsChallenge(leader.pub);
        std::vector<unsigned char> lsig;
        BOOST_REQUIRE(leader.key.Sign(zero_bf.GetHash(), lsig));
        zero_bf.proof.solution = BuildPosBlsBitfieldSolution(lsig, std::vector<unsigned char>(BLS_SIG_SIZE, 0x22), {0x00}, 0);
        BOOST_CHECK(svc.SubmitCertificate(zero_bf, 20) == PosCertOutcome::ObjectiveInvalid);
    }

    // 4. Switch to full-member mode: test 0 members, >100 members, and duplicate member pubkey (all 0 pairings!).
    g_pos_public_committee = false;
    g_pos_committee_size = 3; // quorum = 2, max members = 100
    BOOST_CHECK_EQUAL(PosMaxCommitteeMembers(), 100);

    // Duplicate member pubkey:
    {
        CBlockHeader dup_mem = SignFullMemberCert(
            tip->GetBlockHash(), PosSeedForChild(tip), tip->nHeight + 1, tip->GetBlockTime() + 40,
            leader, {m1, m1});
        BOOST_CHECK(svc.SubmitCertificate(dup_mem, 21) == PosCertOutcome::ObjectiveInvalid);
    }

    // 101 members (> PosMaxCommitteeMembers() == 100):
    {
        CBlockHeader too_many;
        too_many.nVersion = 0x20000000;
        too_many.hashPrevBlock = tip->GetBlockHash();
        too_many.nTime = tip->GetBlockTime() + 41;
        too_many.proof.challenge = BuildPosBlsChallenge(leader.pub);
        std::vector<unsigned char> lsig;
        BOOST_REQUIRE(leader.key.Sign(too_many.GetHash(), lsig));
        std::vector<PosBlsMember> members;
        for (int i = 0; i < 101; ++i) {
            TestStaker s = MakeStaker();
            PosBlsMember m;
            m.pubkey = s.pub;
            m.proof.assign(VRF_PROOF_SIZE, 0x11);
            m.bls_pubkey = s.bls_pk;
            m.bls_pop = s.bls_pop;
            members.push_back(std::move(m));
        }
        too_many.proof.solution = BuildPosBlsSolution(lsig, std::vector<unsigned char>(BLS_SIG_SIZE, 0x33), members);
        BOOST_CHECK(svc.SubmitCertificate(too_many, 21) == PosCertOutcome::ObjectiveInvalid);
    }

    BOOST_CHECK_EQUAL(svc.GetStats().pairing_tokens_consumed, 0U);
    BOOST_CHECK_EQUAL(misbehaving_count, 5);

    // 5. Full-member PoP / aggregate / VRF verification failure on a NON-TIP parent is still ObjectiveInvalid (Misbehaving(10))!
    auto non_tip = std::make_unique<CBlockIndex>();
    const uint256 non_tip_hash = InsecureRand256();
    {
        LOCK(cs_main);
        non_tip->pprev = const_cast<CBlockIndex*>(tip);
        non_tip->nHeight = tip->nHeight + 1;
        non_tip->nTime = tip->nTime + 60;
        non_tip->nStatus = BLOCK_VALID_TREE;
        auto it = m_node.chainman->m_blockman.m_block_index.emplace(non_tip_hash, non_tip.get()).first;
        non_tip->phashBlock = &it->first;
        non_tip->BuildSkip();
    }
    struct CleanupNonTip {
        ChainstateManager* cm;
        uint256 h;
        ~CleanupNonTip() { LOCK(cs_main); cm->m_blockman.m_block_index.erase(h); }
    } cleanup_nt{m_node.chainman.get(), non_tip_hash};

    RawElectionInputs raw;
    reg.CaptureRawElectionInputs(raw);
    const uint256 rules_id = PosComputeCertRulesId(Params().GetConsensus());
    const uint256 non_tip_seed = PosSeedForChild(non_tip.get());
    svc.InjectRivalSnapshotForTesting(
        PosElectionSnapshot::Build(non_tip_hash, non_tip->nHeight, non_tip->m_anchor_hash, non_tip_seed, rules_id, std::move(raw)));

    // Bad PoP on non-tip parent -> ObjectiveInvalid (Misbehaving(10) even though HasLocalElectionOverrides() is true and parent != tip!):
    misbehaving_count = 0;
    {
        CBlockHeader bad_pop = SignFullMemberCert(
            non_tip_hash, non_tip_seed, non_tip->nHeight + 1, non_tip->GetBlockTime() + 60,
            leader, {m1, m2});
        auto parsed_sol = ParsePosBlsSolution(bad_pop.proof.solution);
        BOOST_REQUIRE(parsed_sol.has_value());
        parsed_sol->members[0].bls_pop[0] ^= 0xff;
        bad_pop.proof.solution = BuildPosBlsSolution(parsed_sol->leader_sig, parsed_sol->agg_sig, parsed_sol->members);
        BOOST_CHECK(svc.SubmitCertificate(bad_pop, 22) == PosCertOutcome::QueuedForVerification);
        svc.FlushForTesting();
        BOOST_CHECK_EQUAL(misbehaving_count, 1);
    }

    // Bad VRF proof (with valid PoP and valid BLS aggregate!) on non-tip parent -> ObjectiveInvalid (Misbehaving(10)):
    {
        CBlockHeader bad_vrf = SignFullMemberCert(
            non_tip_hash, non_tip_seed, non_tip->nHeight + 1, non_tip->GetBlockTime() + 61,
            leader, {m1, m2});
        auto parsed_sol = ParsePosBlsSolution(bad_vrf.proof.solution);
        BOOST_REQUIRE(parsed_sol.has_value());
        parsed_sol->members[0].proof[0] ^= 0xff;
        bad_vrf.proof.solution = BuildPosBlsSolution(parsed_sol->leader_sig, parsed_sol->agg_sig, parsed_sol->members);
        BOOST_CHECK(svc.SubmitCertificate(bad_vrf, 23) == PosCertOutcome::QueuedForVerification);
        svc.FlushForTesting();
        BOOST_CHECK_EQUAL(misbehaving_count, 2);
    }
    svc.FlushForTesting();
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(pre_pairing_leader_subquorum_and_fuller_filters_zero_pairings)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }
    TestStaker unstaked = MakeStaker();
    TestStaker low_stake = MakeStaker();
    reg.SetStake(low_stake.pub, 1 * COIN); // below g_pos_min_stake (10 * COIN)
    svc.SeedStartupTip();

    int misbehaving_count = 0;
    int relay_count = 0;
    svc.SetMisbehavingHookForTesting([&](NodeId, int, const std::string&) { ++misbehaving_count; });
    svc.SetRelayHookForTesting([&](const CBlockHeader&, const std::set<NodeId>&) { ++relay_count; });

    const CBlockIndex* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    const uint256 seed = PosSeedForChild(tip);
    const PosCommitteeSeats committee = PosPublicCommitteeSeats(reg, seed, tip->nHeight + 1);
    BOOST_REQUIRE_EQUAL(committee.total, 4);

    // 1. Zero-stake and below-min-stake leaders rejected with 0 pairings.
    CBlockHeader zero_leader = SignPublicBitfieldCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 60,
        unstaked, stakers, committee, 3);
    CBlockHeader low_leader = SignPublicBitfieldCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 61,
        low_stake, stakers, committee, 3);
    BOOST_CHECK(svc.SubmitCertificate(zero_leader, 30) == PosCertOutcome::ContextRejected);
    BOOST_CHECK(svc.SubmitCertificate(low_leader, 30) == PosCertOutcome::ContextRejected);
    BOOST_CHECK_EQUAL(svc.GetStats().pre_pairing_leader_rejects, 2U);
    BOOST_CHECK_EQUAL(svc.GetStats().pairing_tokens_consumed, 0U);

    // 2. Pre-pairing sub-quorum filter (2 of 4 < quorum 3): VerifiedSubQuorum, 0 pairings, no ban, no pin, no relay!
    CBlockHeader subq = SignPublicBitfieldCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 62,
        stakers[0], stakers, committee, 2);
    BOOST_CHECK(svc.SubmitCertificate(subq, 31) == PosCertOutcome::VerifiedSubQuorum);
    BOOST_CHECK_EQUAL(svc.GetStats().pre_pairing_subquorum_rejects, 1U);
    BOOST_CHECK_EQUAL(svc.GetStats().pairing_tokens_consumed, 0U);
    BOOST_CHECK_EQUAL(misbehaving_count, 0);
    BOOST_CHECK_EQUAL(relay_count, 0);
    BOOST_CHECK(!PosSigningCachedCertPinAt(tip->nHeight + 1));

    // 3. Pre-pairing fuller filter: admit 3-of-4, then another distinct 3-of-4 (same hash, different signer subset)
    // is filtered with 0 pairings & 0 relay; then 4-of-4 upgrades and relays!
    CBlockHeader cert_3a = SignPublicBitfieldCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 100,
        stakers[0], stakers, committee, 3);
    BOOST_CHECK(svc.SubmitCertificate(cert_3a, 32) == PosCertOutcome::QueuedForVerification);
    svc.FlushForTesting();
    BOOST_CHECK_EQUAL(relay_count, 1);
    const uint64_t tokens_after_3a = svc.GetStats().pairing_tokens_consumed;

    // Build a different 3-of-4 solution (signers {1, 2, 3} instead of {0, 1, 2}) on the exact same block hash.
    CBlockHeader cert_3b = cert_3a;
    {
        const uint256 bh = cert_3b.GetHash();
        std::vector<unsigned char> lsig;
        BOOST_REQUIRE(stakers[0].key.Sign(bh, lsig));
        std::map<CPubKey, std::vector<unsigned char>> sk_by_pub;
        for (const TestStaker& s : stakers) sk_by_pub[s.pub] = s.bls_sk;
        std::vector<std::vector<unsigned char>> sigs;
        std::vector<unsigned char> bf;
        int seats = 0;
        for (size_t i = 1; i < 4; ++i) {
            sigs.push_back(*BlsSign(sk_by_pub[committee.members[i]], Span<const unsigned char>(bh.begin(), 32)));
            PosBitfieldSet(bf, i);
            seats += committee.seats[i];
        }
        cert_3b.proof.solution = BuildPosBlsBitfieldSolution(lsig, *BlsAggregate(sigs), bf, seats);
    }
    BOOST_REQUIRE(PosGossipContentId(cert_3b) != PosGossipContentId(cert_3a));
    BOOST_CHECK(svc.SubmitCertificate(cert_3b, 33) == PosCertOutcome::DuplicateVerified);
    BOOST_CHECK_EQUAL(svc.GetStats().pre_pairing_fuller_dups, 1U);
    BOOST_CHECK_EQUAL(svc.GetStats().pairing_tokens_consumed, tokens_after_3a);
    BOOST_CHECK_EQUAL(relay_count, 1);

    // Strictly fuller 4-of-4 passes pre-pairing fuller filter, verifies, upgrades m_verified_certs, and relays!
    CBlockHeader cert_4 = SignPublicBitfieldCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 100,
        stakers[0], stakers, committee, 4);
    BOOST_REQUIRE_EQUAL(cert_4.GetHash(), cert_3a.GetHash());
    BOOST_CHECK(svc.SubmitCertificate(cert_4, 34) == PosCertOutcome::QueuedForVerification);
    svc.FlushForTesting();
    BOOST_CHECK_EQUAL(relay_count, 2);
    auto served = svc.GetCertificate(cert_4.GetHash());
    BOOST_REQUIRE(served.has_value());
    BOOST_CHECK(served->proof.solution == cert_4.proof.solution);
    svc.FlushForTesting();
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(fair_pending_queue_ttl_disconnect_wake_overflow_and_ready_drr)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }
    svc.SeedStartupTip();

    int64_t clock_ms = 10000;
    svc.SetSteadyClockForTesting([&]() { return clock_ms; });
    svc.SetAutoWorkerDrainForTesting(false);

    auto make_missing_parent_cert = [&](uint32_t salt, const uint256& missing_parent) {
        PosCommitteeSeats dummy_comm;
        for (const TestStaker& s : stakers) {
            dummy_comm.members.push_back(s.pub);
            dummy_comm.seats.push_back(1);
            dummy_comm.total += 1;
        }
        return SignPublicBitfieldCert(
            missing_parent, InsecureRand256(), 50, 1700000000 + salt,
            stakers[0], stakers, dummy_comm, 3);
    };

    // 1. Honest light peer 100 queues 2 entries.
    const CBlockHeader honest1 = make_missing_parent_cert(1, InsecureRand256());
    const CBlockHeader honest2 = make_missing_parent_cert(2, InsecureRand256());
    BOOST_REQUIRE(svc.SubmitCertificate(honest1, 100) == PosCertOutcome::MissingParent);
    BOOST_REQUIRE(svc.SubmitCertificate(honest2, 100) == PosCertOutcome::MissingParent);
    BOOST_CHECK_EQUAL(svc.PeerPendingCountForTesting(100), 2U);

    // 2. Hostile heavy peer 200 floods 50 missing-parent certs: capped at per-peer 32, evicting its own oldest!
    CBlockHeader heavy_first;
    for (uint32_t i = 0; i < 50; ++i) {
        CBlockHeader h = make_missing_parent_cert(100 + i, InsecureRand256());
        if (i == 0) heavy_first = h;
        BOOST_REQUIRE(svc.SubmitCertificate(h, 200) == PosCertOutcome::MissingParent);
    }
    BOOST_CHECK_EQUAL(svc.PeerPendingCountForTesting(200), PosCertificateService::MAX_PEER_PENDING_ENTRIES);
    BOOST_CHECK(!svc.HasPendingContentForTesting(PosGossipContentId(heavy_first)));
    BOOST_CHECK(svc.HasPendingContentForTesting(PosGossipContentId(honest1)));
    BOOST_CHECK(svc.HasPendingContentForTesting(PosGossipContentId(honest2)));

    // 3. Fill global cap (512 entries) across 16 heavy peers (200..215, 32 entries each = 512;
    // note peer 100 already holds 2, so heavy peer 215 evicts its own oldest at 30 instead of evicting peer 100!).
    for (NodeId pid = 201; pid <= 215; ++pid) {
        for (uint32_t j = 0; j < 32; ++j) {
            CBlockHeader h = make_missing_parent_cert((uint32_t)(pid * 100 + j), InsecureRand256());
            BOOST_REQUIRE(svc.SubmitCertificate(h, pid) == PosCertOutcome::MissingParent);
        }
    }
    BOOST_CHECK_EQUAL(svc.GetStats().pending_entries, PosCertificateService::MAX_PENDING_ENTRIES);
    // Honest light peer 100's 2 entries were NEVER evicted by any heavy peer!
    BOOST_CHECK_EQUAL(svc.PeerPendingCountForTesting(100), 2U);
    BOOST_CHECK(svc.HasPendingContentForTesting(PosGossipContentId(honest1)));
    BOOST_CHECK(svc.HasPendingContentForTesting(PosGossipContentId(honest2)));

    // 4. A new honest light peer 101 submitting 1 entry at global cap evicts oldest from the peer holding the most bytes!
    NodeId heaviest_peer = 200;
    size_t heaviest_bytes = 0;
    for (NodeId pid = 200; pid <= 215; ++pid) {
        const size_t b = svc.PeerPendingBytesForTesting(pid);
        if (b > heaviest_bytes) {
            heaviest_bytes = b;
            heaviest_peer = pid;
        }
    }
    const size_t heaviest_count_before = svc.PeerPendingCountForTesting(heaviest_peer);
    const CBlockHeader honest_new = make_missing_parent_cert(999999, InsecureRand256());
    BOOST_REQUIRE(svc.SubmitCertificate(honest_new, 101) == PosCertOutcome::MissingParent);
    BOOST_CHECK(svc.HasPendingContentForTesting(PosGossipContentId(honest_new)));
    BOOST_CHECK_EQUAL(svc.PeerPendingCountForTesting(heaviest_peer), heaviest_count_before - 1);
    BOOST_CHECK_EQUAL(svc.PeerPendingCountForTesting(100), 2U);

    // 5. Disconnect prune removes peer 201's entries cleanly.
    svc.NotifyPeerDisconnected(201);
    BOOST_CHECK_EQUAL(svc.PeerPendingCountForTesting(201), 0U);

    // 6. Wake > 128 distinct parents -> triggers m_wake_overflow_scan and drains m_ready at max 8 per 250 ms tick!
    std::vector<uint256> parents_to_wake;
    for (NodeId pid = 202; pid <= 207; ++pid) {
        for (uint32_t j = 0; j < 25; ++j) {
            const uint256 ph = InsecureRand256();
            parents_to_wake.push_back(ph);
            CBlockHeader h = make_missing_parent_cert((uint32_t)(800000 + pid * 100 + j), ph);
            (void)svc.SubmitCertificate(h, pid);
        }
    }
    for (const uint256& ph : parents_to_wake) {
        svc.NotifyBlockIndexed(ph);
    }
    BOOST_CHECK(svc.GetStats().wake_overflow_scan);

    // Step one worker tick at clock_ms: promotes chunk into m_ready and drains at most 8 items in this 250 ms window!
    const size_t ready_before = svc.GetStats().ready_entries;
    (void)ready_before;
    svc.StepWorkerTickForTesting();
    const size_t ready_after_tick1 = svc.GetStats().ready_entries;
    BOOST_CHECK_GT(ready_after_tick1, 0U);

    // Stepping again within the SAME 250 ms window drains 0 additional ready items (capped at 8/tick!).
    clock_ms += 50;
    svc.StepWorkerTickForTesting();

    // Advancing clock by >= 250 ms opens the next tick window and continues draining + sweeping 32-entry chunks.
    for (int t = 0; t < 45; ++t) {
        clock_ms += PosCertificateService::READY_TICK_MS;
        svc.StepWorkerTickForTesting();
    }
    BOOST_CHECK(!svc.GetStats().wake_overflow_scan);

    // 7. Advancing clock >= 120 s (PENDING_TTL_MS) expires all remaining pending entries.
    clock_ms += PosCertificateService::PENDING_TTL_MS + 1000;
    svc.StepWorkerTickForTesting();
    BOOST_CHECK_EQUAL(svc.GetStats().pending_entries, 0U);
    BOOST_CHECK_EQUAL(svc.GetStats().pending_bytes, 0U);

    svc.SetSteadyClockForTesting(nullptr);
    svc.SetAutoWorkerDrainForTesting(true);
    svc.FlushForTesting();
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(fair_drr_pairing_budget_and_singleflight_dedup)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    // Full-member mode with 20 members per cert (cost = 1 + 20 = 21 tokens per cert;
    // 7 certs from hostile peer = 147 > 128 per-peer burst!).
    g_pos_public_committee = false;
    g_pos_committee_size = 39; // quorum = 20

    TestStaker leader = MakeStaker();
    reg.SetStake(leader.pub, 500 * COIN);
    std::vector<TestStaker> pool;
    for (int i = 0; i < 60; ++i) {
        TestStaker s = MakeStaker();
        reg.SetStake(s.pub, 500 * COIN);
        pool.push_back(std::move(s));
    }

    const CBlockIndex* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    const uint256 seed = PosSeedForChild(tip);
    const uint64_t total_w = PosTotalWeight(reg);

    std::vector<TestStaker> elected;
    for (const TestStaker& s : pool) {
        auto pf = VrfProve(s.key, Span<const unsigned char>(seed.begin(), 32));
        BOOST_REQUIRE(pf.has_value());
        uint256 beta;
        BOOST_REQUIRE(VrfVerify(s.pub, Span<const unsigned char>(seed.begin(), 32), *pf, beta));
        if (PosVrfIsCommitteeMember(beta, 500 * COIN, total_w)) {
            elected.push_back(s);
            if (elected.size() == 20) break;
        }
    }
    BOOST_REQUIRE_EQUAL(elected.size(), 20U);

    svc.SeedStartupTip();
    int64_t clock_ms = 50000;
    svc.SetSteadyClockForTesting([&]() { return clock_ms; });
    svc.SetAutoWorkerDrainForTesting(false);

    // 1. Single-flight dedup: submitting the same valid cert from 3 peers before draining consumes 21 tokens ONCE.
    CBlockHeader sf_cert = SignFullMemberCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 60, leader, elected);
    BOOST_CHECK(svc.SubmitCertificate(sf_cert, 301) == PosCertOutcome::QueuedForVerification);
    BOOST_CHECK(svc.SubmitCertificate(sf_cert, 302) == PosCertOutcome::QueuedForVerification);
    BOOST_CHECK(svc.SubmitCertificate(sf_cert, 303) == PosCertOutcome::QueuedForVerification);
    BOOST_CHECK_EQUAL(svc.GetStats().inflight_entries, 1U);
    svc.StepWorkerTickForTesting();
    BOOST_CHECK_EQUAL(svc.GetStats().pairing_tokens_consumed, 21U);
    BOOST_CHECK(svc.GetCertificate(sf_cert.GetHash()).has_value());

    // 2. Hostile peer 400 floods 12 full-member certs with bad aggregate signatures (cost 21 each = 252 > 128 burst),
    // while honest peer 401 submits 1 valid full-member cert (cost 21).
    // Per-peer queued job cap (MAX_PEER_QUEUED_JOBS = 8) queues the first 8 and holds the remaining 4 in m_pending for retry!
    for (uint32_t i = 0; i < 12; ++i) {
        CBlockHeader flood = SignFullMemberCert(
            tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 200 + i, leader, elected);
        auto sol = ParsePosBlsSolution(flood.proof.solution);
        BOOST_REQUIRE(sol.has_value());
        sol->agg_sig[0] ^= 0x55;
        flood.proof.solution = BuildPosBlsSolution(sol->leader_sig, sol->agg_sig, sol->members);
        const PosCertOutcome expected =
            (i < PosCertificateService::MAX_PEER_QUEUED_JOBS)
                ? PosCertOutcome::QueuedForVerification
                : PosCertOutcome::MissingSnapshot;
        BOOST_REQUIRE(svc.SubmitCertificate(flood, 400) == expected);
    }

    CBlockHeader honest_cert = SignFullMemberCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 999, leader, elected);
    BOOST_REQUIRE(svc.SubmitCertificate(honest_cert, 401) == PosCertOutcome::QueuedForVerification);

    // Without advancing clock_ms at all, FlushForTesting drains all token-eligible work:
    // Peer 400 saturates after 6 certs (6 * 21 = 126 <= 128, leaving 2 tokens < 21),
    // and DRR serves honest peer 401's valid cert immediately!
    svc.FlushForTesting();
    BOOST_CHECK(svc.GetCertificate(honest_cert.GetHash()).has_value());
    // Remaining flood jobs from peer 400 stay throttled (<= 8 in inflight) until clock advances.
    BOOST_CHECK_GT(svc.GetStats().inflight_entries, 0U);
    BOOST_CHECK_LE(svc.GetStats().inflight_entries, PosCertificateService::MAX_PEER_QUEUED_JOBS);

    svc.NotifyPeerDisconnected(400);
    svc.SetSteadyClockForTesting(nullptr);
    svc.SetAutoWorkerDrainForTesting(true);
    svc.FlushForTesting();
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(cert_before_parent_and_post_restart_active_ancestor_undo_recovery)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }
    svc.SeedStartupTip();

    std::vector<CBlockHeader> relayed;
    std::vector<std::pair<uint256, NodeId>> fetched;
    svc.SetRelayHookForTesting([&](const CBlockHeader& h, const std::set<NodeId>&) { relayed.push_back(h); });
    svc.SetBodyFetchHookForTesting([&](const uint256& bh, NodeId pid) { fetched.emplace_back(bh, pid); });

    // 1. Produce block 1 (parent P) WITHOUT submitting it yet so P is NOT in m_blockman!
    const CBlockIndex* genesis_tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    BOOST_REQUIRE(genesis_tip != nullptr);

    // Build a valid header P at height 1 extending genesis_tip.
    const uint256 seed1 = PosSeedForChild(genesis_tip);
    const PosCommitteeSeats comm1 = PosPublicCommitteeSeats(reg, seed1, 1);
    const CBlockHeader parent_hdr = SignPublicBitfieldCert(
        genesis_tip->GetBlockHash(), seed1, 1, genesis_tip->GetBlockTime() + 60,
        stakers[0], stakers, comm1, 3);
    const uint256 parent_hash = parent_hdr.GetHash();
    BOOST_REQUIRE(WITH_LOCK(cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(parent_hash) == nullptr));

    // Build a valid quorum POSCERT C at height 2 extending P (whose parent P is NOT in m_blockman yet!).
    const uint256 seed2 = ComputePosSeed(parent_hdr.m_anchor_hash, 2);
    const PosCommitteeSeats comm2 = PosPublicCommitteeSeats(reg, seed2, 2);
    const CBlockHeader child_cert = SignPublicBitfieldCert(
        parent_hash, seed2, 2, parent_hdr.GetBlockTime() + 60,
        stakers[1], stakers, comm2, 3);

    // Also test an ineligible-leader cert for missing parent -> dropped immediately with 0 pending entries!
    TestStaker outsider = MakeStaker();
    const CBlockHeader outsider_cert = SignPublicBitfieldCert(
        parent_hash, seed2, 2, parent_hdr.GetBlockTime() + 61,
        outsider, stakers, comm2, 3);
    BOOST_CHECK(svc.SubmitCertificate(outsider_cert, 50) == PosCertOutcome::DroppedIneligibleOrCap);
    BOOST_CHECK_EQUAL(svc.GetStats().pending_entries, 0U);

    // Submit child_cert BEFORE parent_hdr arrives -> queued as MissingParent!
    BOOST_CHECK(svc.SubmitCertificate(child_cert, 51) == PosCertOutcome::MissingParent);
    BOOST_CHECK_EQUAL(svc.GetStats().pending_entries, 1U);
    BOOST_CHECK(!svc.GetCertificate(child_cert.GetHash()).has_value());

    // Now parent_hdr enters m_blockman via ProcessNewBlockHeaders, and its snapshot arrives!
    {
        BlockValidationState st;
        const CBlockIndex* pindex_last = nullptr;
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlockHeaders({parent_hdr}, st, Params(), &pindex_last));
        BOOST_REQUIRE(pindex_last != nullptr);
    }
    RawElectionInputs raw_p;
    reg.CaptureRawElectionInputs(raw_p);
    svc.NotifyActiveTipSnapshot(parent_hash, 1, parent_hdr.m_anchor_hash, seed2, std::move(raw_p));
    svc.FlushForTesting();

    // child_cert must now be woken, verified, noted in PosSigningRecord, fetched, and relayed!
    BOOST_CHECK_EQUAL(svc.GetStats().pending_entries, 0U);
    BOOST_CHECK(svc.GetCertificate(child_cert.GetHash()).has_value());
    BOOST_CHECK(PosSigningCachedCertPinAt(2));
    BOOST_CHECK(!relayed.empty() && relayed.back().GetHash() == child_cert.GetHash());
    BOOST_CHECK(!fetched.empty() && fetched.back().first == child_cert.GetHash());

    // 2. Post-restart active-ancestor undo recovery (depths 1..64):
    // Reset signing record from part 1's height-2 hold, produce 2 real connected PoS blocks (heights 1 and 2)
    // on active chain, evict height 1's snapshot, and submit a valid sibling cert at height 2 building on active ancestor height 1!
    PosSigningRecordResetForTesting();
    fs::remove(gArgs.GetDataDirNet() / "possigned.dat");
    fs::remove(gArgs.GetDataDirNet() / "poscerts.dat");
    {
        std::string rec_err;
        BOOST_REQUIRE(PosSigningRecordLoad(Params().GetConsensus().hashGenesisBlock, rec_err));
    }
    const std::vector<CKey> all_comm_keys{stakers[0].key, stakers[1].key, stakers[2].key, stakers[3].key};
    for (int b = 0; b < 2; ++b) {
        PosProduceResult res;
        std::string err;
        PosProduceError ek = PosProduceError::NONE;
        BOOST_REQUIRE_MESSAGE(
            ProducePosBlock(*m_node.chainman, *m_node.mempool, Params(), stakers[0].key, all_comm_keys, res, err, ek),
            err);
    }

    const CBlockIndex* tip2 = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    BOOST_REQUIRE(tip2 && tip2->nHeight == 2 && tip2->pprev != nullptr);
    const CBlockIndex* anc1 = tip2->pprev;

    svc.SeedStartupTip(); // Only tip2 (height 2) is in m_active_snapshots; anc1 (depth 1) is missing as after restart!
    svc.EvictActiveSnapshotForTesting(anc1->GetBlockHash());

    const uint256 anc1_seed = PosSeedForChild(anc1);
    const PosCommitteeSeats anc1_comm = PosPublicCommitteeSeats(reg, anc1_seed, 2);
    const CBlockHeader sibling_at_2 = SignPublicBitfieldCert(
        anc1->GetBlockHash(), anc1_seed, 2, anc1->GetBlockTime() + 90,
        stakers[0], stakers, anc1_comm, 3);

    const uint64_t recoveries_before = svc.GetStats().ancestor_undo_recoveries;
    (void)svc.SubmitCertificate(sibling_at_2, 52);
    svc.FlushForTesting();

    BOOST_CHECK_EQUAL(svc.GetStats().ancestor_undo_recoveries, recoveries_before + 1);
    BOOST_CHECK(svc.GetCertificate(sibling_at_2.GetHash()).has_value());
    svc.FlushForTesting();
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(provisional_rival_hold_relays_and_pins_without_permanent_note_or_ban)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    {
        std::map<CPubKey, uint64_t> uw;
        std::map<CPubKey, std::vector<unsigned char>> ub;
        for (const TestStaker& s : stakers) {
            uw[s.pub] = 100 * COIN;
            ub[s.pub] = s.bls_pk;
        }
        reg.SetUtxoStake(std::move(uw), std::move(ub));
    }
    svc.SeedStartupTip();

    int64_t clock_ms = 20000;
    svc.SetSteadyClockForTesting([&]() { return clock_ms; });

    int misbehaving_count = 0;
    std::vector<CBlockHeader> relayed;
    std::vector<uint256> fetched;
    svc.SetMisbehavingHookForTesting([&](NodeId, int, const std::string&) { ++misbehaving_count; });
    svc.SetRelayHookForTesting([&](const CBlockHeader& h, const std::set<NodeId>&) { relayed.push_back(h); });
    svc.SetBodyFetchHookForTesting([&](const uint256& bh, NodeId) { fetched.push_back(bh); });

    const CBlockIndex* genesis_tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    // Advance active tip to height 1, and insert an off-active rival parent R at height 1 (with NO rival snapshot!).
    const uint256 seed1 = PosSeedForChild(genesis_tip);
    const PosCommitteeSeats comm1 = PosPublicCommitteeSeats(reg, seed1, 1);
    const CBlockHeader rival_parent_hdr = SignPublicBitfieldCert(
        genesis_tip->GetBlockHash(), seed1, 1, genesis_tip->GetBlockTime() + 75,
        stakers[1], stakers, comm1, 3);

    {
        const std::vector<CKey> all_comm_keys{stakers[0].key, stakers[1].key, stakers[2].key, stakers[3].key};
        PosProduceResult res;
        std::string err;
        PosProduceError ek = PosProduceError::NONE;
        BOOST_REQUIRE_MESSAGE(
            ProducePosBlock(*m_node.chainman, *m_node.mempool, Params(), stakers[0].key, all_comm_keys, res, err, ek),
            err);
    }
    svc.SeedStartupTip();

    const CBlockIndex* rival_pindex = nullptr;
    {
        BlockValidationState st;
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlockHeaders({rival_parent_hdr}, st, Params(), &rival_pindex));
        BOOST_REQUIRE(rival_pindex != nullptr);
        LOCK(cs_main);
        BOOST_REQUIRE(!m_node.chainman->ActiveChain().Contains(rival_pindex));
    }

    // 1. Valid provisional rival cert extending rival_pindex (height 2):
    const uint256 rival_child_seed = PosSeedForChild(rival_pindex);
    const PosCommitteeSeats rival_comm2 = PosPublicCommitteeSeats(reg, rival_child_seed, 2);
    const CBlockHeader prov_cert = SignPublicBitfieldCert(
        rival_pindex->GetBlockHash(), rival_child_seed, 2, rival_pindex->GetBlockTime() + 60,
        stakers[2], stakers, rival_comm2, 3);

    BOOST_CHECK(svc.SubmitCertificate(prov_cert, 60) == PosCertOutcome::MissingSnapshot);
    svc.FlushForTesting();

    BOOST_CHECK_EQUAL(svc.GetStats().provisional_holds, 1U);
    BOOST_CHECK(svc.HasProvisionalPinAt(2, clock_ms));
    BOOST_CHECK(!svc.HasProvisionalPinAt(2, clock_ms + POS_CERT_HOLD_MS + 1)); // bounded 30 s!
    BOOST_CHECK(!relayed.empty() && relayed.back().GetHash() == prov_cert.GetHash());
    BOOST_CHECK(!fetched.empty() && fetched.back() == prov_cert.GetHash());
    BOOST_CHECK_EQUAL(misbehaving_count, 0);

    // Must NEVER call PosSigningNoteCertificate permanently (not in PosSigningHeldBlocks or poscerts.dat!).
    PosSigningFlushCertsForTesting();
    BOOST_CHECK(!PosSigningIsCertPersistedForTesting(prov_cert.GetHash()));
    for (const PosSigningHeld& h : PosSigningHeldBlocks()) {
        BOOST_CHECK(h.hash != prov_cert.GetHash());
    }

    // Invalidation clears provisional pin immediately:
    svc.NotifyBlockInvalidated(prov_cert.GetHash());
    BOOST_CHECK(!svc.HasProvisionalPinAt(2, clock_ms));

    // 2. Provisional failure (a new staker5 registered on rival branch R, absent from active ancestor)
    // MUST NOT call Misbehaving or poison m_terminal_cache; once R's authoritative rival snapshot arrives, it verifies!
    TestStaker staker5 = MakeStaker();
    RawElectionInputs rival_raw;
    reg.CaptureRawElectionInputs(rival_raw);
    rival_raw.weights[staker5.pub] = 500 * COIN;
    rival_raw.bls_keys[staker5.pub] = staker5.bls_pk;
    const uint256 rules_id = PosComputeCertRulesId(Params().GetConsensus());
    auto true_rival_snap = PosElectionSnapshot::Build(
        rival_pindex->GetBlockHash(), rival_pindex->nHeight, rival_pindex->m_anchor_hash,
        rival_child_seed, rules_id, std::move(rival_raw));

    std::vector<TestStaker> rival_stakers = stakers;
    rival_stakers.push_back(staker5);
    const CBlockHeader rival_only_cert = SignPublicBitfieldCert(
        rival_pindex->GetBlockHash(), rival_child_seed, 2, rival_pindex->GetBlockTime() + 90,
        staker5, rival_stakers, true_rival_snap->committee, 3);

    BOOST_CHECK(svc.SubmitCertificate(rival_only_cert, 61) == PosCertOutcome::MissingSnapshot);
    svc.FlushForTesting();
    BOOST_CHECK_EQUAL(misbehaving_count, 0); // ZERO ban on provisional mismatch!
    BOOST_CHECK(!svc.GetCertificate(rival_only_cert.GetHash()).has_value());

    // Now R's authoritative rival snapshot arrives -> wakes rival_only_cert from m_pending and verifies it!
    svc.InjectRivalSnapshotForTesting(true_rival_snap);
    svc.FlushForTesting();
    BOOST_CHECK(svc.GetCertificate(rival_only_cert.GetHash()).has_value());
    PosSigningFlushCertsForTesting();
    BOOST_CHECK(PosSigningIsCertPersistedForTesting(rival_only_cert.GetHash()));
    svc.FlushForTesting();
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(body_discarded_revival_coordinated_eviction_and_unified_getposcert)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }
    svc.SeedStartupTip();

    std::vector<std::pair<uint256, NodeId>> fetched;
    svc.SetBodyFetchHookForTesting([&](const uint256& bh, NodeId pid) { fetched.emplace_back(bh, pid); });

    const CBlockIndex* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    const uint256 seed = PosSeedForChild(tip);
    const PosCommitteeSeats comm = PosPublicCommitteeSeats(reg, seed, tip->nHeight + 1);
    const CBlockHeader cert1 = SignPublicBitfieldCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 60,
        stakers[0], stakers, comm, 3);

    // 1. Admit cert1, verify BodyDiscarded retains m_verified_certs and rearms fetch!
    BOOST_CHECK(svc.SubmitCertificate(cert1, 70) == PosCertOutcome::QueuedForVerification);
    svc.FlushForTesting();
    BOOST_REQUIRE(svc.GetCertificate(cert1.GetHash()).has_value());
    fetched.clear();

    svc.NotifyBlockDataDiscarded(cert1.GetHash());
    svc.FlushForTesting();
    BOOST_CHECK_EQUAL(svc.GetStats().body_discard_events, 1U);
    BOOST_CHECK(svc.GetCertificate(cert1.GetHash()).has_value());
    BOOST_REQUIRE(!fetched.empty());
    BOOST_CHECK_EQUAL(fetched.back().first, cert1.GetHash());
    BOOST_CHECK_EQUAL(fetched.back().second, 70);

    // 2. Effective block revival wakes a held cert whose parent was failed and then revived!
    const CBlockHeader parent_for_revive = SignPublicBitfieldCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 120,
        stakers[1], stakers, comm, 3);
    const CBlockIndex* pindex_rev = nullptr;
    {
        BlockValidationState st;
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlockHeaders({parent_for_revive}, st, Params(), &pindex_rev));
        BOOST_REQUIRE(pindex_rev != nullptr);
    }
    RawElectionInputs raw_rev;
    reg.CaptureRawElectionInputs(raw_rev);
    const uint256 rev_child_seed = PosSeedForChild(pindex_rev);
    const uint256 rules_id = PosComputeCertRulesId(Params().GetConsensus());
    svc.InjectRivalSnapshotForTesting(PosElectionSnapshot::Build(
        pindex_rev->GetBlockHash(), pindex_rev->nHeight, pindex_rev->m_anchor_hash,
        rev_child_seed, rules_id, std::move(raw_rev)));

    {
        LOCK(cs_main);
        const_cast<CBlockIndex*>(pindex_rev)->nStatus |= BLOCK_FAILED_VALID;
        m_node.chainman->m_failed_blocks.insert(const_cast<CBlockIndex*>(pindex_rev));
    }

    const PosCommitteeSeats rev_comm = PosPublicCommitteeSeats(reg, rev_child_seed, pindex_rev->nHeight + 1);
    const CBlockHeader child_of_failed = SignPublicBitfieldCert(
        pindex_rev->GetBlockHash(), rev_child_seed, pindex_rev->nHeight + 1, pindex_rev->GetBlockTime() + 60,
        stakers[0], stakers, rev_comm, 3);

    BOOST_CHECK(svc.SubmitCertificate(child_of_failed, 71) == PosCertOutcome::MissingSnapshot);
    svc.FlushForTesting();
    BOOST_CHECK(!svc.GetCertificate(child_of_failed.GetHash()).has_value());

    // Revive pindex_rev via ResetBlockFailureFlags -> enqueues Event::BlocksRevived and verifies child_of_failed!
    {
        LOCK(cs_main);
        m_node.chainman->ActiveChainstate().ResetBlockFailureFlags(const_cast<CBlockIndex*>(pindex_rev));
    }
    svc.FlushForTesting();
    BOOST_CHECK_GE(svc.GetStats().revival_events, 1U);
    BOOST_CHECK(svc.GetCertificate(child_of_failed.GetHash()).has_value());

    // 3. Unified GETPOSCERT over P2P with NO PosProducer running (non-producer node serves POSCERT!).
    BOOST_REQUIRE(GetActivePosProducer() == nullptr);
    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    in_addr raw_addr{};
    raw_addr.s_addr = htonl(0x7f000061);
    CNode* peer = new CNode(97, ServiceFlags(NODE_NETWORK | NODE_WITNESS), nullptr,
                            CAddress{CService{CNetAddr{raw_addr}, 8333}, ServiceFlags(NODE_NETWORK | NODE_WITNESS)},
                            97, 0, CAddress{}, std::string{}, ConnectionType::INBOUND, false);
    peer->SetCommonVersion(PROTOCOL_VERSION);
    m_node.peerman->InitializeNode(peer);
    connman.AddTestNode(*peer);
    {
        const CNetMsgMaker maker{PROTOCOL_VERSION};
        const uint64_t services = uint64_t(NODE_NETWORK | NODE_WITNESS);
        const CService peer_us{CNetAddr{raw_addr}, 8333};
        const auto ver = maker.Make(NetMsgType::VERSION, PROTOCOL_VERSION, services, int64_t{GetTime()}, services, peer_us);
        CDataStream ver_s{MakeByteSpan(ver.data), SER_NETWORK, PROTOCOL_VERSION};
        std::atomic<bool> intr{false};
        m_node.peerman->ProcessMessage(*peer, NetMsgType::VERSION, ver_s, std::chrono::microseconds{0}, intr);
        const auto verack = maker.Make(NetMsgType::VERACK);
        CDataStream verack_s{MakeByteSpan(verack.data), SER_NETWORK, PROTOCOL_VERSION};
        m_node.peerman->ProcessMessage(*peer, NetMsgType::VERACK, verack_s, std::chrono::microseconds{0}, intr);
        BOOST_REQUIRE(peer->fSuccessfullyConnected);
    }

    {
        CDataStream req{SER_NETWORK, PROTOCOL_VERSION};
        req << cert1.GetHash();
        std::atomic<bool> intr{false};
        m_node.peerman->ProcessMessage(*peer, NetMsgType::GETPOSCERT, req, std::chrono::microseconds{0}, intr);
    }
    CNodeStats st;
    peer->CopyStats(st);
    BOOST_CHECK_GT(st.mapSendBytesPerMsgCmd[NetMsgType::POSCERT], 0U);

    m_node.peerman->FinalizeNode(*peer);
    connman.ClearTestNodes();

    // 4. Coordinated eviction: evicting a future hash from m_verified_certs (> 256) removes its content_id
    // from m_terminal_cache while protecting tip+1!
    const CBlockHeader far_future = SignPublicBitfieldCert(
        pindex_rev->GetBlockHash(), rev_child_seed, 500, pindex_rev->GetBlockTime() + 500,
        stakers[2], stakers, rev_comm, 3);
    svc.NoteLocalCertificate(far_future, 500, 3, /*active_tip_height=*/0);
    BOOST_REQUIRE(svc.GetCertificate(far_future.GetHash()).has_value());

    for (uint32_t i = 0; i < PosCertificateService::MAX_VERIFIED_CERTS; ++i) {
        CBlockHeader h = cert1;
        h.hashMerkleRoot = InsecureRand256();
        svc.NoteLocalCertificate(h, /*height=*/1, 3, /*active_tip_height=*/0);
    }
    // far_future (height 500) was evicted in favor of tip+1 (height 1), AND its content_id was removed from m_terminal_cache!
    BOOST_CHECK(!svc.GetCertificate(far_future.GetHash()).has_value());
    const uint64_t ecdsa_before_replay = svc.GetStats().ecdsa_checks;
    (void)svc.SubmitCertificate(far_future, 75);
    svc.FlushForTesting();
    // Because coordinated eviction erased far_future's content_id from m_terminal_cache, replay is NOT short-circuited as DuplicateVerified before ECDSA!
    BOOST_CHECK_EQUAL(svc.GetStats().ecdsa_checks, ecdsa_before_replay + 1);
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(disconnect_rehomes_multi_announcer_inflight_job_and_cleans_all_orphans)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }
    svc.SeedStartupTip();
    svc.SetAutoWorkerDrainForTesting(false);

    const CBlockIndex* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    const uint256 seed = PosSeedForChild(tip);
    const PosCommitteeSeats comm = PosPublicCommitteeSeats(reg, seed, tip->nHeight + 1);

    // 1. Peer A (501) and Peer B (502) both announce cert C; A disconnects while C is queued.
    // Job MUST re-home to B, execute cleanly, and return inflight_entries to 0!
    const CBlockHeader cert_c = SignPublicBitfieldCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 60,
        stakers[0], stakers, comm, 3);
    BOOST_REQUIRE(svc.SubmitCertificate(cert_c, 501) == PosCertOutcome::QueuedForVerification);
    BOOST_REQUIRE(svc.SubmitCertificate(cert_c, 502) == PosCertOutcome::QueuedForVerification);
    BOOST_CHECK_EQUAL(svc.GetStats().inflight_entries, 1U);

    svc.NotifyPeerDisconnected(501);
    BOOST_CHECK_EQUAL(svc.GetStats().inflight_entries, 1U);

    svc.FlushForTesting();
    BOOST_CHECK_EQUAL(svc.GetStats().inflight_entries, 0U);
    BOOST_CHECK(svc.GetCertificate(cert_c.GetHash()).has_value());

    // 2. 64 multi-announcer disconnects MUST leave 0 orphan inflight entries and never brick admission!
    for (uint32_t i = 0; i < 64; ++i) {
        const NodeId pa = (NodeId)(1000 + i * 2);
        const NodeId pb = (NodeId)(1000 + i * 2 + 1);
        const CBlockHeader h = SignPublicBitfieldCert(
            tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 100 + i,
            stakers[0], stakers, comm, 3);
        (void)svc.SubmitCertificate(h, pa);
        (void)svc.SubmitCertificate(h, pb);
        svc.NotifyPeerDisconnected(pa);
        svc.NotifyPeerDisconnected(pb);
    }
    BOOST_CHECK_EQUAL(svc.GetStats().inflight_entries, 0U);

    const CBlockHeader after_64 = SignPublicBitfieldCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 500,
        stakers[1], stakers, comm, 3);
    BOOST_CHECK(svc.SubmitCertificate(after_64, 599) == PosCertOutcome::QueuedForVerification);
    svc.SetAutoWorkerDrainForTesting(true);
    svc.FlushForTesting();
    BOOST_CHECK(svc.GetCertificate(after_64.GetHash()).has_value());
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(disconnect_transfers_ready_pending_entry_to_surviving_announcer)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }
    svc.SeedStartupTip();

    int64_t clock_ms = 10000;
    svc.SetSteadyClockForTesting([&]() { return clock_ms; });
    svc.SetAutoWorkerDrainForTesting(false);

    const CBlockIndex* genesis_tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    const uint256 seed1 = PosSeedForChild(genesis_tip);
    const PosCommitteeSeats comm1 = PosPublicCommitteeSeats(reg, seed1, 1);

    // Build two real parent headers: filler_parent_hdr (carrying 8 sub-quorum fillers under Peer 601, woken FIRST)
    // and parent_hdr (carrying target_cert announced by BOTH Peer 601 and Peer 602, woken SECOND),
    // so target_cert is deterministically the 9th ready item left in_ready == true after 8 drain in tick 1!
    const CBlockHeader filler_parent_hdr = SignPublicBitfieldCert(
        genesis_tip->GetBlockHash(), seed1, 1, genesis_tip->GetBlockTime() + 55,
        stakers[0], stakers, comm1, 3);
    const uint256 filler_parent_hash = filler_parent_hdr.GetHash();
    const uint256 filler_seed2 = ComputePosSeed(filler_parent_hdr.m_anchor_hash, 2);
    const PosCommitteeSeats filler_comm2 = PosPublicCommitteeSeats(reg, filler_seed2, 2);

    const CBlockHeader parent_hdr = SignPublicBitfieldCert(
        genesis_tip->GetBlockHash(), seed1, 1, genesis_tip->GetBlockTime() + 60,
        stakers[0], stakers, comm1, 3);
    const uint256 parent_hash = parent_hdr.GetHash();
    const uint256 seed2 = ComputePosSeed(parent_hdr.m_anchor_hash, 2);
    const PosCommitteeSeats comm2 = PosPublicCommitteeSeats(reg, seed2, 2);

    for (uint32_t i = 0; i < 8; ++i) {
        CBlockHeader filler = SignPublicBitfieldCert(
            filler_parent_hash, filler_seed2, 2, filler_parent_hdr.GetBlockTime() + 60 + i,
            stakers[0], stakers, filler_comm2, 2);
        BOOST_REQUIRE(svc.SubmitCertificate(filler, 601) == PosCertOutcome::MissingParent);
    }
    const CBlockHeader target_cert = SignPublicBitfieldCert(
        parent_hash, seed2, 2, parent_hdr.GetBlockTime() + 200,
        stakers[1], stakers, comm2, 3);
    BOOST_REQUIRE(svc.SubmitCertificate(target_cert, 601) == PosCertOutcome::MissingParent);
    BOOST_REQUIRE(svc.SubmitCertificate(target_cert, 602) == PosCertOutcome::MissingParent);

    {
        BlockValidationState st;
        const CBlockIndex* pindex_last = nullptr;
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlockHeaders({filler_parent_hdr, parent_hdr}, st, Params(), &pindex_last));
    }
    {
        RawElectionInputs raw_fp;
        reg.CaptureRawElectionInputs(raw_fp);
        svc.InjectRivalSnapshotForTesting(PosElectionSnapshot::Build(
            filler_parent_hash, 1, filler_parent_hdr.m_anchor_hash, filler_seed2,
            PosComputeCertRulesId(Params().GetConsensus()), std::move(raw_fp)));
    }
    RawElectionInputs raw_p;
    reg.CaptureRawElectionInputs(raw_p);
    svc.NotifyActiveTipSnapshot(parent_hash, 1, parent_hdr.m_anchor_hash, seed2, std::move(raw_p));

    svc.StepWorkerTickForTesting();
    BOOST_REQUIRE_EQUAL(svc.GetStats().ready_entries, 1U);

    // Disconnect Peer A (601) BEFORE target_cert drains from m_ready:
    // Ownership AND ready-queue membership MUST transfer to Peer B (602)!
    svc.NotifyPeerDisconnected(601);
    BOOST_CHECK_EQUAL(svc.GetStats().ready_entries, 1U);

    clock_ms += PosCertificateService::READY_TICK_MS;
    svc.FlushForTesting();
    BOOST_CHECK(svc.GetCertificate(target_cert.GetHash()).has_value());

    svc.SetSteadyClockForTesting(nullptr);
    svc.SetAutoWorkerDrainForTesting(true);
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(requested_block_intrusive_lru_and_exact_peer_attribution)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }
    svc.SeedStartupTip();
    svc.SetBodyFetchHookForTesting([](const uint256&, NodeId) {});

    const CBlockIndex* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    const uint256 seed = PosSeedForChild(tip);
    const PosCommitteeSeats comm = PosPublicCommitteeSeats(reg, seed, tip->nHeight + 1);

    // 1. Cert H requested from Peer A (701); unsolicited Peer B (702) MUST NOT consume A's request!
    const CBlockHeader cert_h = SignPublicBitfieldCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 60,
        stakers[0], stakers, comm, 3);
    const uint256 h = cert_h.GetHash();
    BOOST_REQUIRE(svc.SubmitCertificate(cert_h, 701) == PosCertOutcome::QueuedForVerification);
    svc.FlushForTesting();

    BOOST_CHECK(!svc.ConsumeRequestedBlock(h, 702)); // Peer 702 was never asked!
    BOOST_CHECK(svc.ConsumeRequestedBlock(h, 701));  // Peer 701's request stayed live!
    BOOST_CHECK(!svc.ConsumeRequestedBlock(h, 701)); // Now consumed and erased.

    // 2. Re-request H (via BodyDiscarded) and then issue 255 distinct requests (total 256 = MAX_REQUESTED_BLOCKS):
    // H MUST remain live (not prematurely evicted by stale duplicate order entry or dangling iterator!).
    svc.NotifyBlockDataDiscarded(h);
    svc.FlushForTesting();

    for (uint32_t i = 0; i < 255; ++i) {
        const CBlockHeader other = SignPublicBitfieldCert(
            tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 100 + i,
            stakers[1], stakers, comm, 3);
        BOOST_CHECK(svc.SubmitCertificate(other, (NodeId)(703 + (i / 32))) == PosCertOutcome::QueuedForVerification);
        svc.FlushForTesting();
    }
    // 1 (H) + 255 (others) == 256 <= MAX_REQUESTED_BLOCKS: H MUST still be live for Peer 701!
    BOOST_CHECK(svc.ConsumeRequestedBlock(h, 701));
    svc.SetBodyFetchHookForTesting(nullptr);
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(per_peer_job_cap_honest_dedup_rehoming_and_capacity_retry)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    // Full-member mode with 20 members (cost = 21 tokens per cert).
    g_pos_public_committee = false;
    g_pos_committee_size = 39; // quorum = 20

    TestStaker leader = MakeStaker();
    reg.SetStake(leader.pub, 500 * COIN);
    std::vector<TestStaker> pool;
    for (int i = 0; i < 65; ++i) {
        TestStaker s = MakeStaker();
        reg.SetStake(s.pub, 500 * COIN);
        pool.push_back(std::move(s));
    }

    const CBlockIndex* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    const uint256 seed = PosSeedForChild(tip);
    const uint64_t total_w = PosTotalWeight(reg);
    std::vector<TestStaker> elected;
    for (const TestStaker& s : pool) {
        auto pf = VrfProve(s.key, Span<const unsigned char>(seed.begin(), 32));
        BOOST_REQUIRE(pf.has_value());
        uint256 beta;
        BOOST_REQUIRE(VrfVerify(s.pub, Span<const unsigned char>(seed.begin(), 32), *pf, beta));
        if (PosVrfIsCommitteeMember(beta, 500 * COIN, total_w)) {
            elected.push_back(s);
            if (elected.size() == 20) break;
        }
    }
    BOOST_REQUIRE_EQUAL(elected.size(), 20U);

    svc.SeedStartupTip();
    int64_t clock_ms = 50000;
    svc.SetSteadyClockForTesting([&]() { return clock_ms; });
    svc.SetAutoWorkerDrainForTesting(false);

    // 1. Per-peer queued job cap (8): Peer 800 submits 12 distinct jobs -> at most 8 enter m_inflight!
    for (uint32_t i = 0; i < 12; ++i) {
        CBlockHeader bad = SignFullMemberCert(
            tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 50 + i, leader, elected);
        auto sol = ParsePosBlsSolution(bad.proof.solution);
        BOOST_REQUIRE(sol.has_value());
        sol->agg_sig[0] ^= 0x33;
        bad.proof.solution = BuildPosBlsSolution(sol->leader_sig, sol->agg_sig, sol->members);
        (void)svc.SubmitCertificate(bad, 800);
    }
    BOOST_CHECK_LE(svc.GetStats().inflight_entries, 8U);

    // Drain Peer 800's burst (6 * 21 = 126 tokens spent, leaving 2 tokens < 21 so Peer 800 is throttled!).
    svc.FlushForTesting();

    // 2. Hostile first-announcer dedup pinning defense:
    // Throttled Peer 800 submits honest_rehome FIRST (sitting behind Peer 800's throttled backlog),
    // then honest Peer 801 submits the SAME honest_rehome -> MUST re-home to Peer 801 and finish WITHOUT clock advance!
    const CBlockHeader honest_rehome = SignFullMemberCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 300, leader, elected);
    (void)svc.SubmitCertificate(honest_rehome, 800);
    (void)svc.SubmitCertificate(honest_rehome, 801);
    svc.FlushForTesting();
    BOOST_CHECK(svc.GetCertificate(honest_rehome.GetHash()).has_value());

    svc.NotifyPeerDisconnected(800);
    svc.NotifyPeerDisconnected(801);
    BOOST_CHECK_EQUAL(svc.GetStats().inflight_entries, 0U);

    // 3. Global 64-slot capacity retry (zero stranding):
    // 8 peers (810..817) each queue 8 jobs = 64 inflight slots full; Honest Peer 899 submits valid cert_65!
    for (int p = 0; p < 8; ++p) {
        for (uint32_t j = 0; j < 8; ++j) {
            CBlockHeader filler = SignFullMemberCert(
                tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 400 + p * 10 + j, leader, elected);
            auto sol = ParsePosBlsSolution(filler.proof.solution);
            BOOST_REQUIRE(sol.has_value());
            sol->agg_sig[0] ^= 0x77;
            filler.proof.solution = BuildPosBlsSolution(sol->leader_sig, sol->agg_sig, sol->members);
            (void)svc.SubmitCertificate(filler, 810 + p);
        }
    }
    BOOST_CHECK_LE(svc.GetStats().inflight_entries, PosCertificateService::MAX_INFLIGHT);

    const CBlockHeader cert_65 = SignFullMemberCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 950, leader, elected);
    BOOST_CHECK(svc.SubmitCertificate(cert_65, 899) == PosCertOutcome::MissingSnapshot);
    BOOST_CHECK_GT(svc.GetStats().pending_entries, 0U);

    // Once inflight slots drain and global tokens refill across one fair DRR round, cert_65 MUST be promoted and verified!
    svc.FlushForTesting();
    for (int t = 0; t < 16 && !svc.GetCertificate(cert_65.GetHash()).has_value(); ++t) {
        clock_ms += PosCertificateService::READY_TICK_MS;
        svc.FlushForTesting();
    }
    BOOST_CHECK(svc.GetCertificate(cert_65.GetHash()).has_value());

    for (int p = 0; p < 8; ++p) svc.NotifyPeerDisconnected(810 + p);
    svc.SetSteadyClockForTesting(nullptr);
    svc.SetAutoWorkerDrainForTesting(true);
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(startup_boundary_prevents_pre_seed_cache_poisoning_and_bans)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();
    svc.ResetForTesting();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());

    int misbehaving_count = 0;
    svc.SetMisbehavingHookForTesting([&](NodeId, int, const std::string&) { ++misbehaving_count; });

    const CBlockIndex* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    const uint256 seed = PosSeedForChild(tip);

    // Build the true post-RebuildUtxoStake committee certificate while StakeRegistry is still empty (pre-rebuild!).
    std::map<CPubKey, uint64_t> uw;
    std::map<CPubKey, std::vector<unsigned char>> ub;
    for (const TestStaker& s : stakers) {
        uw[s.pub] = 100 * COIN;
        ub[s.pub] = s.bls_pk;
    }
    const PosCommitteeSeats post_rebuild_comm = PosComputePublicCommitteeSeatsFromInputs(uw, ub, seed, tip->nHeight + 1);
    const CBlockHeader valid_post_rebuild_cert = SignPublicBitfieldCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 60,
        stakers[0], stakers, post_rebuild_comm, 3);

    // Simulate pre-SeedStartupTip ConnectTip snapshot notification and P2P POSCERT arrival while registry is empty!
    RawElectionInputs empty_raw;
    reg.CaptureRawElectionInputs(empty_raw);
    svc.NotifyActiveTipSnapshot(tip->GetBlockHash(), tip->nHeight, tip->m_anchor_hash, seed, std::move(empty_raw));
    svc.FlushForTesting();

    (void)svc.SubmitCertificate(valid_post_rebuild_cert, 901);
    svc.FlushForTesting();

    // Pre-SeedStartupTip MUST NOT publish snapshots, MUST NOT cache ContextInvalid, and MUST NOT punish Peer 901!
    BOOST_CHECK_EQUAL(misbehaving_count, 0);
    BOOST_CHECK_EQUAL(svc.GetStats().terminal_cache_entries, 0U);
    BOOST_CHECK_EQUAL(svc.GetStats().active_snapshots, 0U);

    // Now RebuildUtxoStake (SetUtxoStake, which does NOT bump ConfigVersion/rules_id!) + SeedStartupTip() runs:
    reg.SetUtxoStake(std::move(uw), std::move(ub));
    svc.SeedStartupTip();

    BOOST_CHECK(svc.SubmitCertificate(valid_post_rebuild_cert, 901) == PosCertOutcome::QueuedForVerification);
    svc.FlushForTesting();
    BOOST_CHECK(svc.GetCertificate(valid_post_rebuild_cert.GetHash()).has_value());
    BOOST_CHECK_EQUAL(misbehaving_count, 0);
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(background_snapshot_store_never_rewinds_latest_tip_or_evicts_live_window)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }
    svc.SeedStartupTip();

    const uint256 rules_id = PosComputeCertRulesId(Params().GetConsensus());
    std::vector<uint256> hashes(70);
    for (int h = 1; h <= 66; ++h) {
        hashes[h] = InsecureRand256();
        RawElectionInputs raw;
        reg.CaptureRawElectionInputs(raw);
        svc.NotifyActiveTipSnapshot(hashes[h], h, InsecureRand256(), InsecureRand256(), std::move(raw));
        svc.FlushForTesting();
    }
    // Authoritative tip is height 66 (active window is heights 2..66).
    // Now simulate a slow background build finishing for height 10 and storing into m_active_snapshots:
    {
        RawElectionInputs raw10;
        reg.CaptureRawElectionInputs(raw10);
        auto slow_snap_10 = PosElectionSnapshot::Build(
            hashes[10], 10, InsecureRand256(), InsecureRand256(), rules_id, std::move(raw10));
        svc.InjectActiveSnapshotForTesting(slow_snap_10);
    }
    // Now insert heights 67..130 via InjectActiveSnapshotForTesting (simulating background snapshot builds after
    // slow_snap_10 rewound m_latest_tip_height to 10 on old head) so MAX_ACTIVE_SNAPSHOTS (65) eviction runs:
    // On old head, because slow_snap_10 overwrote m_latest_tip_height = 10, heights > 10 (including authoritative tip 66!)
    // are treated as out-of-window (h > m_latest_tip_height) and evicted first!
    for (int extra_h = 0; extra_h < 65; ++extra_h) {
        RawElectionInputs raw_e;
        reg.CaptureRawElectionInputs(raw_e);
        svc.InjectActiveSnapshotForTesting(PosElectionSnapshot::Build(
            InsecureRand256(), 1 + (extra_h % 10), InsecureRand256(), InsecureRand256(), rules_id, std::move(raw_e)));
    }

    // Verify snapshot 66 is STILL present in m_active_snapshots by indexing a valid chained CBlockIndex path 1..66
    // and checking immediate synchronous QueuedForVerification (which only happens when auth_snap is in memory!).
    const CBlockIndex* genesis_tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    std::vector<std::unique_ptr<CBlockIndex>> chain_nodes(67);
    {
        LOCK(cs_main);
        for (int h = 1; h <= 66; ++h) {
            chain_nodes[h] = std::make_unique<CBlockIndex>();
            chain_nodes[h]->pprev = (h == 1) ? const_cast<CBlockIndex*>(genesis_tip) : chain_nodes[h - 1].get();
            chain_nodes[h]->nHeight = h;
            chain_nodes[h]->nTime = genesis_tip->nTime + h * 10;
            chain_nodes[h]->nStatus = BLOCK_VALID_TREE;
            auto it = m_node.chainman->m_blockman.m_block_index.emplace(hashes[h], chain_nodes[h].get()).first;
            chain_nodes[h]->phashBlock = &it->first;
            chain_nodes[h]->BuildSkip();
        }
    }
    struct CleanupChainNodes {
        ChainstateManager* cm;
        const std::vector<uint256>& hs;
        ~CleanupChainNodes()
        {
            LOCK(cs_main);
            for (int h = 66; h >= 1; --h) cm->m_blockman.m_block_index.erase(hs[h]);
        }
    } cleanup66{m_node.chainman.get(), hashes};

    const uint256 seed67 = PosSeedForChild(chain_nodes[66].get());
    const PosCommitteeSeats comm67 = PosPublicCommitteeSeats(reg, seed67, 67);
    const CBlockHeader cert67 = SignPublicBitfieldCert(
        hashes[66], seed67, 67, chain_nodes[66]->GetBlockTime() + 60, stakers[0], stakers, comm67, 3);
    BOOST_CHECK(svc.SubmitCertificate(cert67, 910) == PosCertOutcome::QueuedForVerification);
    svc.FlushForTesting();
    BOOST_CHECK(svc.GetCertificate(cert67.GetHash()).has_value());
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(drr_global_token_reservation_prevents_expensive_job_starvation)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    // Full-member mode: committee_size = 11 -> quorum = 6 (cheap cert cost = 1 + 6 = 7 tokens),
    // while an honest full-committee cert with 64 signers costs 1 + 64 = 65 tokens (> 64/s 110ms refill!).
    // Pre-select 64 stakers with low VRF tickets against genesis child seed so all 64 pass sortition when registered!
    g_pos_public_committee = false;
    g_pos_committee_size = 11;

    const CBlockIndex* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    const uint256 seed = PosSeedForChild(tip);

    TestStaker leader = MakeStaker();
    reg.SetStake(leader.pub, 500 * COIN);
    std::vector<TestStaker> elected;
    while (elected.size() < 64) {
        TestStaker s = MakeStaker();
        auto pf = VrfProve(s.key, Span<const unsigned char>(seed.begin(), 32));
        BOOST_REQUIRE(pf.has_value());
        uint256 beta;
        BOOST_REQUIRE(VrfVerify(s.pub, Span<const unsigned char>(seed.begin(), 32), *pf, beta));
        // With 65 equal-weight stakers (leader + 64 signers), slot < 11 holds whenever top64(beta) < UINT64_MAX / 8.
        if (beta.GetUint64(3) < (UINT64_MAX / 8)) {
            reg.SetStake(s.pub, 500 * COIN);
            elected.push_back(std::move(s));
        }
    }
    const uint64_t total_w = PosTotalWeight(reg);
    for (const TestStaker& s : elected) {
        auto pf = VrfProve(s.key, Span<const unsigned char>(seed.begin(), 32));
        uint256 beta;
        BOOST_REQUIRE(VrfVerify(s.pub, Span<const unsigned char>(seed.begin(), 32), *pf, beta));
        BOOST_REQUIRE(PosVrfIsCommitteeMember(beta, 500 * COIN, total_w));
    }
    const std::vector<TestStaker> cheap_signers(elected.begin(), elected.begin() + 6); // cost = 7

    svc.SeedStartupTip();
    int64_t clock_ms = 100000;
    svc.SetSteadyClockForTesting([&]() { return clock_ms; });
    svc.SetAutoWorkerDrainForTesting(false);

    // Drain initial 512 global burst down to ~1 token using 73 cheap 7-token jobs (73 * 7 = 511) across warmup peers!
    for (int i = 0; i < 73; ++i) {
        CBlockHeader drain = SignFullMemberCert(
            tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 10 + i, leader, cheap_signers);
        auto sol = ParsePosBlsSolution(drain.proof.solution);
        sol->agg_sig[0] ^= 0x11;
        drain.proof.solution = BuildPosBlsSolution(sol->leader_sig, sol->agg_sig, sol->members);
        (void)svc.SubmitCertificate(drain, 920 + (i / 10));
    }
    svc.FlushForTesting();
    for (int p = 0; p < 8; ++p) svc.NotifyPeerDisconnected(920 + p);

    // Now m_global_tokens < 65! Honest peer 950 submits an expensive 65-token valid cert,
    // while cheap peers 930 & 931 submit a new 5-token job every 100 ms (6.4 global tokens/100ms >= 5)!
    const CBlockHeader expensive_honest = SignFullMemberCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 500, leader, elected);
    BOOST_REQUIRE(svc.SubmitCertificate(expensive_honest, 950) == PosCertOutcome::QueuedForVerification);

    for (int step = 0; step < 20; ++step) {
        for (NodeId cpid : {930, 931}) {
            CBlockHeader cheap = SignFullMemberCert(
                tip->GetBlockHash(), seed, tip->nHeight + 1,
                tip->GetBlockTime() + 1000 + step * 4 + (cpid - 930), leader, cheap_signers);
            auto sol = ParsePosBlsSolution(cheap.proof.solution);
            sol->agg_sig[0] ^= 0x22;
            cheap.proof.solution = BuildPosBlsSolution(sol->leader_sig, sol->agg_sig, sol->members);
            (void)svc.SubmitCertificate(cheap, cpid);
        }
        clock_ms += 115;
        svc.FlushForTesting();
        if (svc.GetCertificate(expensive_honest.GetHash()).has_value()) break;
    }

    BOOST_CHECK(svc.GetCertificate(expensive_honest.GetHash()).has_value());
    svc.NotifyPeerDisconnected(930);
    svc.NotifyPeerDisconnected(931);
    svc.SetSteadyClockForTesting(nullptr);
    svc.SetAutoWorkerDrainForTesting(true);
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(provisional_enqueue_retry_duplicate_sources_height_pin_cap_and_age_eviction)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }

    const CBlockIndex* genesis_tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    const uint256 seed1 = PosSeedForChild(genesis_tip);
    const PosCommitteeSeats comm1 = PosPublicCommitteeSeats(reg, seed1, 1);
    const CBlockHeader rival_parent_hdr = SignPublicBitfieldCert(
        genesis_tip->GetBlockHash(), seed1, 1, genesis_tip->GetBlockTime() + 75,
        stakers[1], stakers, comm1, 3);

    {
        const std::vector<CKey> all_comm_keys{stakers[0].key, stakers[1].key, stakers[2].key, stakers[3].key};
        PosProduceResult res;
        std::string err;
        PosProduceError ek = PosProduceError::NONE;
        BOOST_REQUIRE_MESSAGE(
            ProducePosBlock(*m_node.chainman, *m_node.mempool, Params(), stakers[0].key, all_comm_keys, res, err, ek),
            err);
    }
    svc.SeedStartupTip();

    const CBlockIndex* rival_pindex = nullptr;
    {
        BlockValidationState st;
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlockHeaders({rival_parent_hdr}, st, Params(), &rival_pindex));
        BOOST_REQUIRE(rival_pindex != nullptr);
    }

    int64_t clock_ms = 30000;
    svc.SetSteadyClockForTesting([&]() { return clock_ms; });
    svc.SetAutoWorkerDrainForTesting(false);

    int relay_count = 0;
    std::vector<std::pair<uint256, NodeId>> fetch_events;
    svc.SetRelayHookForTesting([&](const CBlockHeader&, const std::set<NodeId>&) { ++relay_count; });
    svc.SetBodyFetchHookForTesting([&](const uint256& bh, NodeId pid) { fetch_events.emplace_back(bh, pid); });

    const CBlockIndex* active_tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    const uint256 active_seed2 = PosSeedForChild(active_tip);
    const PosCommitteeSeats active_comm2 = PosPublicCommitteeSeats(reg, active_seed2, 2);

    // 1. Fill all 64 inflight slots across 8 peers (960..967), then submit provisional cert P1 and step 1 worker tick
    // so P1's provisional EnqueuePairingJob fails at capacity! Once inflight drains, P1 MUST retry and pin height 2!
    for (int p = 0; p < 8; ++p) {
        for (uint32_t j = 0; j < 8; ++j) {
            CBlockHeader filler = SignPublicBitfieldCert(
                active_tip->GetBlockHash(), active_seed2, 2, active_tip->GetBlockTime() + 60 + p * 10 + j,
                stakers[0], stakers, active_comm2, 3);
            auto bf = ParsePosBlsBitfieldSolution(filler.proof.solution);
            bf->agg_sig[0] ^= 0x44;
            filler.proof.solution = BuildPosBlsBitfieldSolution(bf->leader_sig, bf->agg_sig, bf->bitfield, bf->seats);
            BOOST_REQUIRE(svc.SubmitCertificate(filler, 960 + p) == PosCertOutcome::QueuedForVerification);
        }
    }
    BOOST_REQUIRE_EQUAL(svc.GetStats().inflight_entries, PosCertificateService::MAX_INFLIGHT);

    const uint256 rival_seed2 = PosSeedForChild(rival_pindex);
    const PosCommitteeSeats rival_comm2 = PosPublicCommitteeSeats(reg, rival_seed2, 2);
    const CBlockHeader p1 = SignPublicBitfieldCert(
        rival_pindex->GetBlockHash(), rival_seed2, 2, rival_pindex->GetBlockTime() + 60,
        stakers[2], stakers, rival_comm2, 3);
    BOOST_REQUIRE(svc.SubmitCertificate(p1, 970) == PosCertOutcome::MissingSnapshot);

    // Step worker while all 64 inflight slots are STILL full by disconnecting 0 peers yet? Wait: RunWorkerStep
    // drains ready BEFORE popping 1 pairing job, so P1 hits EnqueuePairingJob with inflight == 64 (refused!) right here!
    svc.StepWorkerTickForTesting();
    BOOST_CHECK(!svc.HasProvisionalPinAt(2, clock_ms));

    // Disconnect the 8 filler peers to free all inflight slots, advance 1 tick, and flush: P1 MUST now verify provisionally!
    for (int p = 0; p < 8; ++p) svc.NotifyPeerDisconnected(960 + p);
    clock_ms += PosCertificateService::READY_TICK_MS;
    svc.FlushForTesting();
    BOOST_CHECK(svc.HasProvisionalPinAt(2, clock_ms));
    const int64_t p1_pin_start_ms = clock_ms;
    BOOST_CHECK_EQUAL(relay_count, 1);

    // 2. Second honest peer (971) announces already-provisional P1 5 seconds later:
    // MUST attach Peer 971 and request body from Peer 971 WITHOUT re-relaying and WITHOUT refreshing first_seen_ms!
    clock_ms += 5000;
    fetch_events.clear();
    (void)svc.SubmitCertificate(p1, 971);
    svc.FlushForTesting();
    BOOST_CHECK_EQUAL(relay_count, 1);
    bool fetched_from_971 = false;
    for (const auto& [bh, pid] : fetch_events) {
        if (bh == p1.GetHash() && pid == 971) fetched_from_971 = true;
    }
    BOOST_CHECK(fetched_from_971);

    // 3. Rotating distinct provisional hashes P2, P3 at height 2 (tip + 1) at +15s and +25s MUST NOT extend
    // HasProvisionalPinAt(2) past p1_pin_start_ms + POS_CERT_HOLD_MS (30 s total)!
    clock_ms = p1_pin_start_ms + 15000;
    const CBlockHeader p2 = SignPublicBitfieldCert(
        rival_pindex->GetBlockHash(), rival_seed2, 2, rival_pindex->GetBlockTime() + 61,
        stakers[2], stakers, rival_comm2, 3);
    (void)svc.SubmitCertificate(p2, 972);
    svc.FlushForTesting();

    clock_ms = p1_pin_start_ms + 25000;
    const CBlockHeader p3 = SignPublicBitfieldCert(
        rival_pindex->GetBlockHash(), rival_seed2, 2, rival_pindex->GetBlockTime() + 62,
        stakers[2], stakers, rival_comm2, 3);
    (void)svc.SubmitCertificate(p3, 972);
    svc.FlushForTesting();
    BOOST_CHECK_GE(svc.GetStats().provisional_holds, 3U);

    // At 30.001 s after P1 first pinned height 2, HasProvisionalPinAt(2) MUST return false despite P2/P3!
    BOOST_CHECK(!svc.HasProvisionalPinAt(2, p1_pin_start_ms + POS_CERT_HOLD_MS + 1));

    // 4. Age-ordered provisional eviction (> 256 entries): oldest first_seen_ms is evicted first, newest stays admitted!
    clock_ms = p1_pin_start_ms + POS_CERT_HOLD_MS + 5000;
    CBlockHeader oldest_prov;
    CBlockHeader newest_prov;
    for (uint32_t i = 0; i < 260; ++i) {
        clock_ms += 10;
        CBlockHeader pi = SignPublicBitfieldCert(
            rival_pindex->GetBlockHash(), rival_seed2, 2, rival_pindex->GetBlockTime() + 200 + i,
            stakers[3], stakers, rival_comm2, 3);
        if (i == 0) oldest_prov = pi;
        if (i == 259) newest_prov = pi;
        (void)svc.SubmitCertificate(pi, (NodeId)(1200 + (i % 30)));
        if (i % 4 == 3) {
            clock_ms += PosCertificateService::READY_TICK_MS;
        }
        svc.FlushForTesting();
    }
    BOOST_CHECK(!svc.HasAdmittedCert(oldest_prov.GetHash()));
    BOOST_CHECK(svc.HasAdmittedCert(newest_prov.GetHash()));

    svc.SetSteadyClockForTesting(nullptr);
    svc.SetAutoWorkerDrainForTesting(true);
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(wake_overflow_mid_sweep_rewinds_and_revisits_entries_behind_cursor)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }
    svc.SeedStartupTip();

    int64_t clock_ms = 20000;
    svc.SetSteadyClockForTesting([&]() { return clock_ms; });
    svc.SetAutoWorkerDrainForTesting(false);

    const CBlockIndex* genesis_tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    const uint256 seed1 = PosSeedForChild(genesis_tip);
    const PosCommitteeSeats comm1 = PosPublicCommitteeSeats(reg, seed1, 1);

    // Prepare real parent P_early (NOT indexed yet!) and seq=1 child cert_early behind cursor!
    const CBlockHeader parent_early = SignPublicBitfieldCert(
        genesis_tip->GetBlockHash(), seed1, 1, genesis_tip->GetBlockTime() + 60,
        stakers[0], stakers, comm1, 3);
    const uint256 seed2 = ComputePosSeed(parent_early.m_anchor_hash, 2);
    const PosCommitteeSeats comm2 = PosPublicCommitteeSeats(reg, seed2, 2);
    const CBlockHeader cert_early = SignPublicBitfieldCert(
        parent_early.GetHash(), seed2, 2, parent_early.GetBlockTime() + 60,
        stakers[1], stakers, comm2, 3);

    // Insert cert_early FIRST (seq = 1, dedicated peer 1399 so ready DRR drains it on its first ready tick!).
    BOOST_REQUIRE(svc.SubmitCertificate(cert_early, 1399) == PosCertOutcome::MissingParent);

    // Insert 270 more missing-parent certs across 5 peers (1301..1305) so seq runs up to 271 (> 32 chunk size!).
    std::vector<uint256> wave1_parents;
    std::vector<uint256> wave2_parents;
    for (uint32_t i = 0; i < 270; ++i) {
        const uint256 ph = InsecureRand256();
        if (i < 135) wave1_parents.push_back(ph);
        else wave2_parents.push_back(ph);
        CBlockHeader dummy = SignPublicBitfieldCert(
            ph, seed2, 50, 1700500000 + i, stakers[0], stakers, comm2, 3);
        (void)svc.SubmitCertificate(dummy, (NodeId)(1301 + (i % 9)));
    }

    // Overflow #1 (> 128 parents):
    // Tick 1 empties the 128-entry m_wake_parents_queue into m_ready AND scans the first 32-entry chunk (seq 1..32),
    // queueing cert_early (seq=1, peer 1399) into m_ready and advancing m_wake_overflow_cursor_seq to 32 (< 271)!
    // Tick 2 (after +250 ms) drains 1 ready item from each peer in m_ready_drr_ring (including peer 1399's cert_early,
    // which sees parent_early still absent and returns to in_ready=false at seq=1 behind cursor=64!).
    for (const uint256& ph : wave1_parents) svc.NotifyBlockIndexed(ph);
    BOOST_REQUIRE(svc.GetStats().wake_overflow_scan);
    svc.StepWorkerTickForTesting();
    clock_ms += PosCertificateService::READY_TICK_MS;
    svc.StepWorkerTickForTesting();
    BOOST_REQUIRE(svc.GetStats().wake_overflow_scan);

    // Now overflow m_wake_parents AGAIN with 130 wave2 parents FIRST so m_wake_parents is full at 128,
    // and THEN index parent_early so parent_early's wake ALSO overflows while cursor > 1!
    for (const uint256& ph : wave2_parents) svc.NotifyBlockIndexed(ph);
    {
        BlockValidationState st;
        const CBlockIndex* pindex_last = nullptr;
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlockHeaders({parent_early}, st, Params(), &pindex_last));
    }
    RawElectionInputs raw_p;
    reg.CaptureRawElectionInputs(raw_p);
    svc.NotifyActiveTipSnapshot(parent_early.GetHash(), 1, parent_early.m_anchor_hash, seed2, std::move(raw_p));

    // Drain remaining ticks: overflow sweep MUST restart from 0 after finishing wave1 target and verify cert_early!
    for (int t = 0; t < 80; ++t) {
        clock_ms += PosCertificateService::READY_TICK_MS;
        svc.StepWorkerTickForTesting();
        if (svc.GetCertificate(cert_early.GetHash()).has_value()) break;
    }
    BOOST_CHECK(svc.GetCertificate(cert_early.GetHash()).has_value());

    svc.SetSteadyClockForTesting(nullptr);
    svc.SetAutoWorkerDrainForTesting(true);
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(invalidation_cancels_queued_and_aborts_inflight_delivery)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }
    svc.SeedStartupTip();
    svc.SetAutoWorkerDrainForTesting(false);

    int relay_count = 0;
    svc.SetRelayHookForTesting([&](const CBlockHeader&, const std::set<NodeId>&) { ++relay_count; });

    const CBlockIndex* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    const uint256 seed = PosSeedForChild(tip);
    const PosCommitteeSeats comm = PosPublicCommitteeSeats(reg, seed, tip->nHeight + 1);

    // 1. Queued job cancelled by NotifyBlockInvalidated BEFORE worker drains:
    const CBlockHeader cert_inv = SignPublicBitfieldCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 60,
        stakers[0], stakers, comm, 3);
    BOOST_REQUIRE(svc.SubmitCertificate(cert_inv, 1400) == PosCertOutcome::QueuedForVerification);
    BOOST_CHECK_EQUAL(svc.GetStats().inflight_entries, 1U);

    svc.NotifyBlockInvalidated(cert_inv.GetHash());
    BOOST_CHECK_EQUAL(svc.GetStats().inflight_entries, 0U);

    svc.FlushForTesting();
    BOOST_CHECK(!svc.GetCertificate(cert_inv.GetHash()).has_value());
    BOOST_CHECK(!PosSigningCachedCertPinAt(tip->nHeight + 1));
    BOOST_CHECK_EQUAL(relay_count, 0);

    // 2. Actively executing authoritative AND provisional jobs invalidated mid-flight right before delivery:
    // MUST abort cleanly without creating a provisional pin, signing-record hold, verified entry, or relay!
    const CBlockHeader cert_midflight = SignPublicBitfieldCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 70,
        stakers[1], stakers, comm, 3);
    svc.SetPreDeliveryHookForTesting([&](const uint256& bh) {
        svc.NotifyBlockInvalidated(bh);
    });
    BOOST_REQUIRE(svc.SubmitCertificate(cert_midflight, 1401) == PosCertOutcome::QueuedForVerification);
    svc.FlushForTesting();
    BOOST_CHECK_EQUAL(svc.GetStats().inflight_entries, 0U);
    BOOST_CHECK(!svc.HasVerifiedCertForTesting(cert_midflight.GetHash()));
    BOOST_CHECK(!PosSigningCachedCertPinAt(tip->nHeight + 1));
    BOOST_CHECK_EQUAL(relay_count, 0);

    // Also test NotifyBlocksRevived clearing m_invalidated_hashes tombstone so subsequent delivery succeeds!
    svc.SetPreDeliveryHookForTesting(nullptr);
    svc.NotifyBlocksRevived({cert_inv.GetHash()});
    svc.FlushForTesting();
    BOOST_CHECK(svc.HasVerifiedCertForTesting(cert_inv.GetHash()));

    // 3. Indexed header marked BLOCK_FAILED_VALID before POSCERT arrives (late certificate after operator invalidateblock):
    // records verified certificate in signing record with pin_invalidated latched (zero 30 s producer pin, zero relay, zero body fetch).
    PosSigningRecordResetForTesting();
    const CBlockHeader cert_late_failed = SignPublicBitfieldCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 80,
        stakers[2], stakers, comm, 3);
    const uint256 late_hash = cert_late_failed.GetHash();
    auto late_pindex = std::make_unique<CBlockIndex>(cert_late_failed);
    {
        LOCK(cs_main);
        late_pindex->pprev = const_cast<CBlockIndex*>(tip);
        late_pindex->nHeight = tip->nHeight + 1;
        late_pindex->nStatus = BLOCK_VALID_TREE | BLOCK_FAILED_VALID;
        auto it = m_node.chainman->m_blockman.m_block_index.emplace(late_hash, late_pindex.get()).first;
        late_pindex->phashBlock = &it->first;
        late_pindex->BuildSkip();
    }
    struct CleanupLate {
        ChainstateManager* cm;
        uint256 h;
        ~CleanupLate()
        {
            LOCK(cs_main);
            cm->m_blockman.m_block_index.erase(h);
        }
    } cleanup_late{m_node.chainman.get(), late_hash};

    relay_count = 0;
    int fetch_count = 0;
    svc.SetBodyFetchHookForTesting([&](const uint256&, NodeId) { ++fetch_count; });
    svc.NotifyBlockInvalidated(late_hash);
    BOOST_REQUIRE(svc.SubmitCertificate(cert_late_failed, 1402) == PosCertOutcome::QueuedForVerification);
    svc.FlushForTesting();
    BOOST_CHECK(svc.HasVerifiedCertForTesting(late_hash));
    BOOST_CHECK(!PosSigningCachedCertPinAt(tip->nHeight + 1));
    BOOST_CHECK_EQUAL(relay_count, 0);
    BOOST_CHECK_EQUAL(fetch_count, 0);

    svc.SetAutoWorkerDrainForTesting(true);
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(lossless_discard_and_revival_overflow_reconciliation)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }
    svc.SeedStartupTip();

    std::vector<std::pair<uint256, NodeId>> fetched;
    svc.SetBodyFetchHookForTesting([&](const uint256& bh, NodeId pid) { fetched.emplace_back(bh, pid); });

    const CBlockIndex* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    const uint256 seed = PosSeedForChild(tip);
    const PosCommitteeSeats comm = PosPublicCommitteeSeats(reg, seed, tip->nHeight + 1);

    // 1. Admit valid cert1, pause worker, notify discard on cert1 FIRST, then flood 300 irrelevant random discard events:
    // Irrelevant hashes MUST NOT evict cert1's discard event!
    const CBlockHeader cert1 = SignPublicBitfieldCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 60,
        stakers[0], stakers, comm, 3);
    BOOST_REQUIRE(svc.SubmitCertificate(cert1, 1500) == PosCertOutcome::QueuedForVerification);
    svc.FlushForTesting();
    BOOST_REQUIRE(svc.GetCertificate(cert1.GetHash()).has_value());

    svc.SetAutoWorkerDrainForTesting(false);
    fetched.clear();
    svc.NotifyBlockDataDiscarded(cert1.GetHash());
    for (int i = 0; i < 300; ++i) {
        svc.NotifyBlockDataDiscarded(InsecureRand256());
    }
    svc.FlushForTesting();
    bool rearmed_cert1 = false;
    for (const auto& [bh, pid] : fetched) {
        if (bh == cert1.GetHash() && pid == 1500) rearmed_cert1 = true;
    }
    BOOST_CHECK(rearmed_cert1);

    // 2. Revival queue overflow (> 64 batches): cert1 is notified in batch #0, followed by 70 dummy revival batches
    // while worker is paused -> lossless revival overflow reconciliation MUST still rearm body fetch for cert1!
    fetched.clear();
    svc.NotifyBlocksRevived({cert1.GetHash()});
    for (int i = 0; i < 70; ++i) {
        svc.NotifyBlocksRevived({InsecureRand256()});
    }
    svc.FlushForTesting();
    bool revived_cert1 = false;
    for (const auto& [bh, pid] : fetched) {
        if (bh == cert1.GetHash() && pid == 1500) revived_cert1 = true;
    }
    BOOST_CHECK(revived_cert1);

    // 3. Bound m_worker_resolve_parents at <= MAX_PENDING_ENTRIES (512) and prune on pending eviction/disconnect!
    std::vector<std::unique_ptr<CBlockIndex>> fake_parents;
    std::vector<uint256> fake_parent_hashes;
    {
        LOCK(cs_main);
        for (int i = 0; i < 650; ++i) {
            const uint256 ph = InsecureRand256();
            auto p = std::make_unique<CBlockIndex>();
            p->pprev = const_cast<CBlockIndex*>(tip);
            p->nHeight = 1;
            p->nTime = tip->nTime + 10 + i;
            p->nStatus = BLOCK_VALID_TREE;
            auto it = m_node.chainman->m_blockman.m_block_index.emplace(ph, p.get()).first;
            p->phashBlock = &it->first;
            p->BuildSkip();
            fake_parent_hashes.push_back(ph);
            fake_parents.push_back(std::move(p));
        }
    }
    struct CleanupFakeParents {
        ChainstateManager* cm;
        const std::vector<uint256>& hs;
        ~CleanupFakeParents()
        {
            LOCK(cs_main);
            for (const uint256& h : hs) cm->m_blockman.m_block_index.erase(h);
        }
    } cleanup_fp{m_node.chainman.get(), fake_parent_hashes};

    // Churn 650 distinct indexed-but-snapshotless parents across 10 heavy peers while worker is paused:
    for (int i = 0; i < 650; ++i) {
        const uint256 s2 = PosSeedForChild(fake_parents[i].get());
        const PosCommitteeSeats c2 = PosPublicCommitteeSeats(reg, s2, 2);
        const CBlockHeader ch = SignPublicBitfieldCert(
            fake_parent_hashes[i], s2, 2, fake_parents[i]->GetBlockTime() + 60, stakers[0], stakers, c2, 3);
        (void)svc.SubmitCertificate(ch, 1510 + (i % 10));
    }
    // 10 peers * 32 per-peer cap = 320 live pending entries -> m_worker_resolve_parents MUST stay <= 320 (never 650)!
    BOOST_CHECK_LE(svc.WorkerResolveParentsSizeForTesting(), svc.GetStats().pending_entries);
    BOOST_CHECK_LE(svc.WorkerResolveParentsSizeForTesting(), PosCertificateService::MAX_PENDING_ENTRIES);
    for (int p = 0; p < 10; ++p) svc.NotifyPeerDisconnected(1510 + p);
    BOOST_CHECK_EQUAL(svc.WorkerResolveParentsSizeForTesting(), 0U);

    svc.SetAutoWorkerDrainForTesting(true);
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(note_local_certificate_never_downgrades_fuller_cert)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }
    svc.SeedStartupTip();

    const CBlockIndex* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    const uint256 seed = PosSeedForChild(tip);
    const PosCommitteeSeats comm = PosPublicCommitteeSeats(reg, seed, tip->nHeight + 1);

    // 1. Admit full 4-of-4 verified cert, then call NoteLocalCertificate with a 1-of-4 header on the SAME block hash
    // while passing signer_count = 4 (simulating old sub-quorum disk body reconnected with upgraded m_pos_countersigs = 4).
    const CBlockHeader full_4 = SignPublicBitfieldCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 60,
        stakers[0], stakers, comm, 4);
    const CBlockHeader weak_1 = SignPublicBitfieldCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 60,
        stakers[0], stakers, comm, 1);
    BOOST_REQUIRE_EQUAL(full_4.GetHash(), weak_1.GetHash());

    BOOST_REQUIRE(svc.SubmitCertificate(full_4, 1600) == PosCertOutcome::QueuedForVerification);
    svc.FlushForTesting();
    BOOST_REQUIRE(svc.GetCertificate(full_4.GetHash())->proof.solution == full_4.proof.solution);

    svc.NoteLocalCertificate(weak_1, tip->nHeight + 1, /*signer_count=*/4, tip->nHeight + 1);
    const auto served = svc.GetCertificate(full_4.GetHash());
    BOOST_REQUIRE(served.has_value());
    BOOST_CHECK(served->proof.solution == full_4.proof.solution);

    // 2. End-to-end escaping-stall sub-quorum block connection, PosUpgradeCertificate, and reorg reconnection:
    // Connect a real 1-of-4 escaping-stall block (anchor height gap >= 3, g_validate_anchor = false):
    // - Sub-quorum connection MUST NOT insert into m_verified_certs!
    // - Upgrading it to 4-of-4 via full POSCERT keeps the 1-of-4 body on disk (BLOCK_HAVE_UNDO set) while upgrading pindex!
    // - Disconnecting and reconnecting that block from disk MUST pass the upgraded 4-of-4 solution to NoteLocalCertificate!
    svc.ResetForTesting();
    PosSigningRecordResetForTesting();
    fs::remove(gArgs.GetDataDirNet() / "possigned.dat");
    fs::remove(gArgs.GetDataDirNet() / "poscerts.dat");
    {
        std::string rec_err;
        BOOST_REQUIRE(PosSigningRecordLoad(Params().GetConsensus().hashGenesisBlock, rec_err));
    }
    g_con_bitcoin_anchor = true;
    g_validate_anchor = false;
    svc.SeedStartupTip();

    // Build a valid 4-of-4 block via ProducePosBlock? ProducePosBlock sets anchor height 0 when validate_anchor is false;
    // build a real valid block using ProducePosBlock first to get a valid template, or adjust anchor + re-sign!
    {
        const std::vector<CKey> all_comm_keys{stakers[0].key, stakers[1].key, stakers[2].key, stakers[3].key};
        g_con_bitcoin_anchor = false;
        PosProduceResult base_res;
        std::string err;
        PosProduceError ek = PosProduceError::NONE;
        BOOST_REQUIRE_MESSAGE(
            ProducePosBlock(*m_node.chainman, *m_node.mempool, Params(), stakers[0].key, all_comm_keys, base_res, err, ek),
            err);

        // Now at height 1 (tip1), build a real valid block at height 2 with m_anchor_height = tip1->m_anchor_height + 3
        // and only 1-of-4 BLS signature (escaping-stall sub-quorum!), plus a 4-of-4 full quorum header for the SAME block!
        const CBlockIndex* tip1 = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
        BOOST_REQUIRE(tip1 && tip1->nHeight == 1);

        // Find the elected slot-0 leader for height 2 so nTime = tip1->nTime + 60 passes slot gate without waiting.
        const uint256 seed_h2 = PosSeedForChild(tip1);
        const std::vector<CPubKey> sched2 = PosSchedule(reg, seed_h2);
        BOOST_REQUIRE(!sched2.empty());
        const TestStaker* leader2 = nullptr;
        for (const TestStaker& s : stakers) {
            if (s.pub == sched2[0]) {
                leader2 = &s;
                break;
            }
        }
        BOOST_REQUIRE(leader2 != nullptr);

        auto vrf_pf = VrfProve(leader2->key, Span<const unsigned char>(seed_h2.begin(), 32));
        BOOST_REQUIRE(vrf_pf.has_value());
        std::vector<CScript> vrf_commitments{BuildPosVrfCommitment(*vrf_pf)};
        auto tmpl = node::BlockAssembler(m_node.chainman->ActiveChainstate(), *m_node.mempool, Params())
                        .CreateNewBlock(PosLeaderFeeScript(leader2->pub), std::chrono::seconds(0), nullptr,
                                        &vrf_commitments, &leader2->pub, &*vrf_pf, nullptr);
        BOOST_REQUIRE(tmpl != nullptr);
        CBlock stall_blk = tmpl->block;
        stall_blk.nTime = std::max<uint32_t>(stall_blk.nTime, tip1->GetBlockTime() + 120);
        stall_blk.m_anchor_height = tip1->m_anchor_height + POS_ESCAPING_STALL_ANCHOR_GAP;
        stall_blk.m_anchor_hash = InsecureRand256();
        {
            LOCK(cs_main);
            unsigned int extra_nonce = 0;
            node::IncrementExtraNonce(&stall_blk, tip1, extra_nonce);
        }

        g_con_bitcoin_anchor = true;
        const uint256 stall_hash = stall_blk.GetHash();
        std::vector<unsigned char> lsig2;
        BOOST_REQUIRE(leader2->key.Sign(stall_hash, lsig2));

        const PosCommitteeSeats comm2 = PosPublicCommitteeSeats(reg, seed_h2, 2);
        std::map<CPubKey, std::vector<unsigned char>> sk_by_pub;
        for (const TestStaker& s : stakers) sk_by_pub[s.pub] = s.bls_sk;

        // 1-of-4 sub-quorum solution on stall_blk:
        {
            auto s0 = BlsSign(sk_by_pub[comm2.members[0]], Span<const unsigned char>(stall_hash.begin(), 32));
            std::vector<unsigned char> bf1;
            PosBitfieldSet(bf1, 0);
            stall_blk.proof.solution = BuildPosBlsBitfieldSolution(lsig2, *s0, bf1, comm2.seats[0]);
        }
        // 4-of-4 full-quorum header for the exact same stall_blk:
        CBlockHeader stall_full4_hdr = stall_blk.GetBlockHeader();
        {
            std::vector<std::vector<unsigned char>> sigs4;
            std::vector<unsigned char> bf4;
            int seats4 = 0;
            for (size_t i = 0; i < comm2.members.size(); ++i) {
                sigs4.push_back(*BlsSign(sk_by_pub[comm2.members[i]], Span<const unsigned char>(stall_hash.begin(), 32)));
                PosBitfieldSet(bf4, i);
                seats4 += comm2.seats[i];
            }
            stall_full4_hdr.proof.solution = BuildPosBlsBitfieldSolution(lsig2, *BlsAggregate(sigs4), bf4, seats4);
        }
        BOOST_REQUIRE_EQUAL(stall_full4_hdr.GetHash(), stall_hash);

        svc.SeedStartupTip();
        bool new_block = false;
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(Params(), std::make_shared<const CBlock>(stall_blk), true, &new_block));
        BOOST_REQUIRE_EQUAL(WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip()->GetBlockHash()), stall_hash);

        // Sub-quorum escaping-stall block MUST NOT be inserted into m_verified_certs!
        BOOST_CHECK(!svc.HasVerifiedCertForTesting(stall_hash));

        // Now upgrade stall_hash with the 4-of-4 full quorum certificate!
        BOOST_REQUIRE(svc.SubmitCertificate(stall_full4_hdr, 1605) == PosCertOutcome::QueuedForVerification);
        svc.FlushForTesting();
        BOOST_REQUIRE(svc.HasVerifiedCertForTesting(stall_hash));
        BOOST_CHECK(svc.GetCertificate(stall_hash)->proof.solution == stall_full4_hdr.proof.solution);

        // Disconnect and reconnect stall_hash from disk (where disk body still holds the 1-of-4 solution because undo existed!):
        // Even if m_verified_certs was cleared as across a restart, reconnecting stall_hash MUST populate the 4-of-4 solution!
        {
            BlockValidationState inv_st;
            CBlockIndex* stall_idx = WITH_LOCK(cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(stall_hash));
            BOOST_REQUIRE(stall_idx != nullptr);
            BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(inv_st, stall_idx));
            svc.ResetForTesting();
            svc.SeedStartupTip();
            {
                LOCK(cs_main);
                m_node.chainman->ActiveChainstate().ResetBlockFailureFlags(stall_idx);
            }
            BlockValidationState rec_st;
            BOOST_REQUIRE(m_node.chainman->ActiveChainstate().ActivateBestChain(rec_st));
        }
        BOOST_REQUIRE_EQUAL(WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip()->GetBlockHash()), stall_hash);
        const auto reconnected_cert = svc.GetCertificate(stall_hash);
        BOOST_REQUIRE(reconnected_cert.has_value());
        BOOST_CHECK(reconnected_cert->proof.solution == stall_full4_hdr.proof.solution);

        g_con_bitcoin_anchor = false;
    }
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(non_pos_non_bls_ignore_and_full_tip_plus_one_terminal_verdict)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }
    svc.SeedStartupTip();

    int misbehaving_count = 0;
    svc.SetMisbehavingHookForTesting([&](NodeId, int, const std::string&) { ++misbehaving_count; });

    const CBlockIndex* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    const uint256 seed = PosSeedForChild(tip);
    const PosCommitteeSeats comm = PosPublicCommitteeSeats(reg, seed, tip->nHeight + 1);
    const CBlockHeader sample = SignPublicBitfieldCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 60,
        stakers[0], stakers, comm, 3);

    // 1. Non-BLS / non-PoS nodes MUST return PosCertOutcome::Ignore with 0 misbehavior and 0 terminal cache entries!
    {
        g_pos_bls = false;
        BOOST_CHECK(svc.SubmitCertificate(sample, 1700) == PosCertOutcome::Ignore);
        g_pos_bls = true;

        g_con_pos = false;
        BOOST_CHECK(svc.SubmitCertificate(sample, 1701) == PosCertOutcome::Ignore);
        g_con_pos = true;
    }
    BOOST_CHECK_EQUAL(misbehaving_count, 0);
    BOOST_CHECK_EQUAL(svc.GetStats().terminal_cache_entries, 0U);

    // 2. When all 256 m_verified_certs entries are at tip+1 (height 1), verifying a 257th tip+1 cert MUST
    // evict the oldest tip+1 entry, admit the 257th cert, AND record VerifiedQuorum in m_terminal_cache!
    CBlockHeader oldest_tip1;
    for (uint32_t i = 0; i < PosCertificateService::MAX_VERIFIED_CERTS; ++i) {
        CBlockHeader h = sample;
        h.hashMerkleRoot = InsecureRand256();
        if (i == 0) oldest_tip1 = h;
        svc.NoteLocalCertificate(h, /*height=*/1, 3, /*active_tip_height=*/0);
    }
    BOOST_REQUIRE_EQUAL(svc.GetStats().verified_certs, PosCertificateService::MAX_VERIFIED_CERTS);

    const CBlockHeader cert_257 = SignPublicBitfieldCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 99,
        stakers[1], stakers, comm, 3);
    BOOST_REQUIRE(svc.SubmitCertificate(cert_257, 1702) == PosCertOutcome::QueuedForVerification);
    svc.FlushForTesting();

    BOOST_CHECK(svc.GetCertificate(cert_257.GetHash()).has_value());
    BOOST_CHECK(!svc.GetCertificate(oldest_tip1.GetHash()).has_value());

    const uint64_t ecdsa_before = svc.GetStats().ecdsa_checks;
    BOOST_CHECK(svc.SubmitCertificate(cert_257, 1703) == PosCertOutcome::DuplicateVerified);
    BOOST_CHECK_EQUAL(svc.GetStats().ecdsa_checks, ecdsa_before);
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(lazy_cached_bls_decode_and_snapshot_memory_budgets)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();
    svc.ResetForTesting();
    PosCertResetDecodedBlsCacheForTesting();

    // 1. Build a 2,500-staker snapshot: 4 real BLS-keyed committee candidates + 2,496 synthetic 48-byte BLS entries.
    // PosElectionSnapshot::Build MUST perform ZERO G1 decompressions!
    std::vector<TestStaker> real_stakers;
    for (int i = 0; i < 4; ++i) real_stakers.push_back(MakeStaker());

    RawElectionInputs big_raw;
    for (int i = 0; i < 4; ++i) {
        big_raw.weights[real_stakers[i].pub] = 100000 * COIN;
        big_raw.bls_keys[real_stakers[i].pub] = real_stakers[i].bls_pk;
        reg.SetStake(real_stakers[i].pub, 100000 * COIN);
        reg.SetBls(real_stakers[i].pub, real_stakers[i].bls_pk);
    }
    // Add 2,496 passive stakers with 10 COIN each (so the 4 real stakers dominate the 4 seats while snapshot holds 2,500 keys!).
    for (int i = 0; i < 2496; ++i) {
        CKey k;
        k.MakeNewKey(true);
        const CPubKey pub = k.GetPubKey();
        big_raw.weights[pub] = 10 * COIN;
        big_raw.bls_keys[pub] = real_stakers[i % 4].bls_pk;
    }

    const CBlockIndex* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    const uint256 seed = PosSeedForChild(tip);
    const uint256 rules_id = PosComputeCertRulesId(Params().GetConsensus());

    RawElectionInputs big_raw_copy = big_raw;
    auto snap1 = PosElectionSnapshot::Build(
        tip->GetBlockHash(), tip->nHeight, tip->m_anchor_hash, seed, rules_id, std::move(big_raw));
    BOOST_CHECK_EQUAL(PosCertDecodedBlsMissesForTesting(), 0U);
    // Realistic memory accounting (>= ~300 bytes per staker across weights + bls_keys RB-tree nodes + buffers).
    BOOST_CHECK_GT(snap1->memory_bytes, 2500U * 250U);

    // 2. Verify a certificate against snap1: ONLY the <= 4 signing committee keys are decoded lazily,
    // and building + verifying against a second snapshot snap2 hits the shared G1 cache (0 new misses!).
    svc.MarkStartupReadyForTesting(true);
    svc.InjectActiveSnapshotForTesting(snap1);

    const CBlockHeader cert1 = SignPublicBitfieldCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 60,
        real_stakers[0], real_stakers, snap1->committee, snap1->committee.members.size());
    BOOST_REQUIRE(svc.SubmitCertificate(cert1, 1800) == PosCertOutcome::QueuedForVerification);
    svc.FlushForTesting();
    BOOST_CHECK(svc.HasVerifiedCertForTesting(cert1.GetHash()));
    const uint64_t misses_after_first = PosCertDecodedBlsMissesForTesting();
    BOOST_CHECK_GT(misses_after_first, 0U);
    BOOST_CHECK_LE(misses_after_first, 4U);

    // Second snapshot with the same staker BLS keys: 0 additional G1 decompressions!
    auto snap2 = PosElectionSnapshot::Build(
        tip->GetBlockHash(), tip->nHeight, tip->m_anchor_hash, seed, rules_id, std::move(big_raw_copy));
    svc.InjectActiveSnapshotForTesting(snap2);
    const CBlockHeader cert2 = SignPublicBitfieldCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 61,
        real_stakers[0], real_stakers, snap2->committee, snap2->committee.members.size());
    BOOST_REQUIRE(svc.SubmitCertificate(cert2, 1801) == PosCertOutcome::QueuedForVerification);
    svc.FlushForTesting();
    BOOST_CHECK(svc.HasVerifiedCertForTesting(cert2.GetHash()));
    BOOST_CHECK_EQUAL(PosCertDecodedBlsMissesForTesting(), misses_after_first);

    // 3. Rival pool + in-flight queued PairingJob snapshot byte budget (<= 16 MiB total live rival snapshot RAM!):
    // Pause worker, pin rival snapshots via queued PairingJobs, and flood > 16 MiB of distinct rival snapshots ->
    // total live rival_snapshot_bytes (including orphan job-pinned snapshots) MUST NEVER exceed MAX_RIVAL_SNAPSHOT_BYTES!
    svc.SetAutoWorkerDrainForTesting(false);
    std::vector<std::unique_ptr<CBlockIndex>> rival_nodes;
    std::vector<uint256> rival_hashes;
    {
        LOCK(cs_main);
        for (int r = 0; r < 24; ++r) {
            const uint256 rh = InsecureRand256();
            auto p = std::make_unique<CBlockIndex>();
            p->pprev = const_cast<CBlockIndex*>(tip);
            p->nHeight = 1;
            p->nTime = tip->nTime + 50 + r;
            p->nStatus = BLOCK_VALID_TREE;
            auto it = m_node.chainman->m_blockman.m_block_index.emplace(rh, p.get()).first;
            p->phashBlock = &it->first;
            p->BuildSkip();
            rival_hashes.push_back(rh);
            rival_nodes.push_back(std::move(p));
        }
    }
    struct CleanupRivals {
        ChainstateManager* cm;
        const std::vector<uint256>& hs;
        ~CleanupRivals()
        {
            LOCK(cs_main);
            for (const uint256& h : hs) cm->m_blockman.m_block_index.erase(h);
        }
    } cleanup_riv{m_node.chainman.get(), rival_hashes};

    // Each 2,500-staker snapshot is ~0.85 MiB -> 24 of them would be ~20.4 MiB (> 16 MiB budget!).
    for (int r = 0; r < 24; ++r) {
        RawElectionInputs r_raw;
        for (int i = 0; i < 4; ++i) {
            r_raw.weights[real_stakers[i].pub] = 100000 * COIN;
            r_raw.bls_keys[real_stakers[i].pub] = real_stakers[i].bls_pk;
        }
        for (int i = 0; i < 2496; ++i) {
            CKey k;
            k.MakeNewKey(true);
            r_raw.weights[k.GetPubKey()] = 10 * COIN;
            r_raw.bls_keys[k.GetPubKey()] = real_stakers[i % 4].bls_pk;
        }
        const uint256 r_seed = PosSeedForChild(rival_nodes[r].get());
        auto r_snap = PosElectionSnapshot::Build(
            rival_hashes[r], 1, uint256(), r_seed, rules_id, std::move(r_raw));
        svc.InjectRivalSnapshotForTesting(r_snap);

        // Pin r_snap in a queued PairingJob if r_snap was admitted!
        const CBlockHeader r_cert = SignPublicBitfieldCert(
            rival_hashes[r], r_seed, 2, rival_nodes[r]->GetBlockTime() + 60,
            real_stakers[0], real_stakers, r_snap->committee, r_snap->committee.members.size());
        (void)svc.SubmitCertificate(r_cert, (NodeId)(1810 + r));
        BOOST_CHECK_LE(svc.GetStats().rival_snapshot_bytes, PosCertificateService::MAX_RIVAL_SNAPSHOT_BYTES);
    }

    for (int r = 0; r < 24; ++r) svc.NotifyPeerDisconnected((NodeId)(1810 + r));
    svc.SetAutoWorkerDrainForTesting(true);
    svc.FlushForTesting();
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(parent_invalidation_aborts_executing_job_and_readmits_vs_self_failed_late_cert)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }

    // Connect a real height-1 PoS block so we can invalidate it mid-execution of a height-2 authoritative job.
    const std::vector<CKey> comm_keys{stakers[0].key, stakers[1].key, stakers[2].key, stakers[3].key};
    PosProduceResult res1;
    std::string err;
    PosProduceError ek = PosProduceError::NONE;
    BOOST_REQUIRE_MESSAGE(
        ProducePosBlock(*m_node.chainman, *m_node.mempool, Params(), stakers[0].key, comm_keys, res1, err, ek),
        err);

    CBlockIndex* p1_idx = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    BOOST_REQUIRE(p1_idx && p1_idx->nHeight == 1);
    const uint256 p1_hash = p1_idx->GetBlockHash();

    PosSigningRecordResetForTesting();
    svc.ResetForTesting();
    svc.SeedStartupTip();
    svc.SetAutoWorkerDrainForTesting(false);

    int relay_count = 0;
    int fetch_count = 0;
    svc.SetRelayHookForTesting([&](const CBlockHeader&, const std::set<NodeId>&) { ++relay_count; });
    svc.SetBodyFetchHookForTesting([&](const uint256&, NodeId) { ++fetch_count; });

    const uint256 seed_h2 = PosSeedForChild(p1_idx);
    const PosCommitteeSeats comm_h2 = PosPublicCommitteeSeats(reg, seed_h2, 2);
    const CBlockHeader cert_h2 = SignPublicBitfieldCert(
        p1_hash, seed_h2, 2, p1_idx->GetBlockTime() + 60, stakers[0], stakers, comm_h2, 3);
    const uint256 cid_h2 = PosGossipContentId(cert_h2);

    BOOST_REQUIRE(svc.SubmitCertificate(cert_h2, 2100) == PosCertOutcome::QueuedForVerification);
    BOOST_CHECK(!svc.HasPendingContentForTesting(cid_h2));

    // 1. Invalidate the parent block p1_idx right before DeliverVerifiedQuorum runs:
    // MUST abort without RecordVerifiedCertLocked or PosSigningNoteCertificate, and MUST re-admit to m_pending!
    svc.SetPreDeliveryHookForTesting([&](const uint256& bh) {
        if (bh == cert_h2.GetHash()) {
            BlockValidationState inv_st;
            BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(inv_st, p1_idx));
        }
    });
    svc.FlushForTesting();

    BOOST_CHECK(!svc.HasVerifiedCertForTesting(cert_h2.GetHash()));
    BOOST_CHECK(svc.HasPendingContentForTesting(cid_h2));
    bool held_in_signing_record = false;
    for (const PosSigningHeld& h : PosSigningHeldBlocks()) {
        if (h.hash == cert_h2.GetHash()) held_in_signing_record = true;
    }
    BOOST_CHECK(!held_in_signing_record);
    BOOST_CHECK_EQUAL(relay_count, 0);
    BOOST_CHECK_EQUAL(fetch_count, 0);

    // Reviving p1_idx wakes the re-admitted pending entry and delivers VerifiedQuorum cleanly!
    svc.SetPreDeliveryHookForTesting(nullptr);
    {
        LOCK(cs_main);
        m_node.chainman->ActiveChainstate().ResetBlockFailureFlags(p1_idx);
    }
    {
        BlockValidationState act_st;
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().ActivateBestChain(act_st));
    }
    svc.FlushForTesting();
    BOOST_CHECK(svc.HasVerifiedCertForTesting(cert_h2.GetHash()));

    // 2. Contrast with self_failed && !parent_failed (case_late):
    // NotifyBlockInvalidated on self ONLY must NOT cancel a queued allow_self_failed job, and delivery records
    // case_late without a 30 s pin, fetch, or relay.
    PosSigningRecordResetForTesting();
    const CBlockHeader cert_self_failed = SignPublicBitfieldCert(
        p1_hash, seed_h2, 2, p1_idx->GetBlockTime() + 90, stakers[1], stakers, comm_h2, 3);
    const uint256 sf_hash = cert_self_failed.GetHash();
    auto sf_pindex = std::make_unique<CBlockIndex>(cert_self_failed);
    {
        LOCK(cs_main);
        sf_pindex->pprev = p1_idx;
        sf_pindex->nHeight = 2;
        sf_pindex->nChainWork = p1_idx->nChainWork;
        sf_pindex->nStatus = BLOCK_VALID_TREE | BLOCK_FAILED_VALID;
        auto it = m_node.chainman->m_blockman.m_block_index.emplace(sf_hash, sf_pindex.get()).first;
        sf_pindex->phashBlock = &it->first;
        sf_pindex->BuildSkip();
    }
    struct CleanupSf {
        ChainstateManager* cm;
        uint256 h;
        ~CleanupSf()
        {
            LOCK(cs_main);
            cm->m_blockman.m_block_index.erase(h);
        }
    } cleanup_sf{m_node.chainman.get(), sf_hash};

    relay_count = 0;
    fetch_count = 0;
    BOOST_REQUIRE(svc.SubmitCertificate(cert_self_failed, 2101) == PosCertOutcome::QueuedForVerification);
    BOOST_CHECK_EQUAL(svc.GetStats().inflight_entries, 1U);
    svc.NotifyBlockInvalidated(sf_hash);
    BOOST_CHECK_EQUAL(svc.GetStats().inflight_entries, 1U);

    svc.FlushForTesting();
    BOOST_CHECK(svc.HasVerifiedCertForTesting(sf_hash));
    BOOST_CHECK(!PosSigningCachedCertPinAt(2));
    BOOST_CHECK_EQUAL(relay_count, 0);
    BOOST_CHECK_EQUAL(fetch_count, 0);

    svc.SetAutoWorkerDrainForTesting(true);
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(side_branch_failed_ancestry_and_atomic_revival_overflow_guard)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }
    svc.SeedStartupTip();

    const CBlockIndex* genesis = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Genesis());
    BOOST_REQUIRE(genesis != nullptr);

    // Off-chain branch: genesis -> side_b1 (BLOCK_FAILED_VALID) -> side_b2 (UNMARKED!).
    const uint256 b1_hash = InsecureRand256();
    const uint256 b2_hash = InsecureRand256();
    auto side_b1 = std::make_unique<CBlockIndex>();
    auto side_b2 = std::make_unique<CBlockIndex>();
    {
        LOCK(cs_main);
        side_b1->pprev = const_cast<CBlockIndex*>(genesis);
        side_b1->nHeight = 1;
        side_b1->nTime = genesis->nTime + 60;
        side_b1->nStatus = BLOCK_VALID_TREE | BLOCK_FAILED_VALID;
        auto it1 = m_node.chainman->m_blockman.m_block_index.emplace(b1_hash, side_b1.get()).first;
        side_b1->phashBlock = &it1->first;
        side_b1->BuildSkip();

        side_b2->pprev = side_b1.get();
        side_b2->nHeight = 2;
        side_b2->nTime = side_b1->nTime + 60;
        side_b2->nStatus = BLOCK_VALID_TREE; // Unmarked descendant of failed side_b1!
        auto it2 = m_node.chainman->m_blockman.m_block_index.emplace(b2_hash, side_b2.get()).first;
        side_b2->phashBlock = &it2->first;
        side_b2->BuildSkip();
    }
    struct CleanupSide {
        ChainstateManager* cm;
        uint256 h1;
        uint256 h2;
        ~CleanupSide()
        {
            LOCK(cs_main);
            cm->m_blockman.m_block_index.erase(h2);
            cm->m_blockman.m_block_index.erase(h1);
        }
    } cleanup_side{m_node.chainman.get(), b1_hash, b2_hash};

    const uint256 seed3 = PosSeedForChild(side_b2.get());
    const PosCommitteeSeats comm3 = PosPublicCommitteeSeats(reg, seed3, 3);
    const CBlockHeader cert_on_b2 = SignPublicBitfieldCert(
        b2_hash, seed3, 3, side_b2->GetBlockTime() + 60, stakers[0], stakers, comm3, 3);

    // 1. LookupParentInfo MUST detect BLOCK_FAILED_MASK on side_b1 and refuse provisional/authoritative verification!
    BOOST_CHECK(svc.SubmitCertificate(cert_on_b2, 2200) == PosCertOutcome::MissingSnapshot);
    svc.FlushForTesting();
    BOOST_CHECK(!svc.HasAdmittedCert(cert_on_b2.GetHash()));
    BOOST_CHECK(!svc.HasProvisionalPinAt(3));
    BOOST_CHECK_EQUAL(svc.GetStats().pairing_verifications, 0U);

    // 2. Tombstone on unmarked descendant b2_hash MUST NOT be cleared by ReconcileRevivedOverflow while side_b1 is still failed!
    svc.SetAutoWorkerDrainForTesting(false);
    svc.NotifyBlockInvalidated(b2_hash);
    for (int i = 0; i < 70; ++i) {
        svc.NotifyBlocksRevived({InsecureRand256()});
    }
    svc.FlushForTesting();

    // Even if side_b1's failure flag is cleared in memory WITHOUT notifying revival yet, b2_hash's tombstone must still be intact!
    {
        LOCK(cs_main);
        side_b1->nStatus = BLOCK_VALID_TREE;
    }
    RawElectionInputs raw_b2;
    reg.CaptureRawElectionInputs(raw_b2);
    auto snap_b2 = PosElectionSnapshot::Build(
        b2_hash, 2, uint256(), seed3, PosComputeCertRulesId(Params().GetConsensus()), std::move(raw_b2));
    svc.InjectRivalSnapshotForTesting(snap_b2);

    const CBlockHeader cert2_on_b2 = SignPublicBitfieldCert(
        b2_hash, seed3, 3, side_b2->GetBlockTime() + 90, stakers[1], stakers, comm3, 3);
    (void)svc.SubmitCertificate(cert2_on_b2, 2201);
    svc.FlushForTesting();
    BOOST_CHECK(!svc.HasVerifiedCertForTesting(cert2_on_b2.GetHash()));

    // 3. Newer invalidation AFTER revival overflow MUST NOT have its tombstone erased when overflow reconciles!
    const uint256 newer_hash = InsecureRand256();
    auto newer_idx = std::make_unique<CBlockIndex>();
    {
        LOCK(cs_main);
        newer_idx->pprev = const_cast<CBlockIndex*>(genesis);
        newer_idx->nHeight = 1;
        newer_idx->nTime = genesis->nTime + 75;
        newer_idx->nStatus = BLOCK_VALID_TREE;
        auto it = m_node.chainman->m_blockman.m_block_index.emplace(newer_hash, newer_idx.get()).first;
        newer_idx->phashBlock = &it->first;
        newer_idx->BuildSkip();
    }
    struct CleanupNewer {
        ChainstateManager* cm;
        uint256 h;
        ~CleanupNewer()
        {
            LOCK(cs_main);
            cm->m_blockman.m_block_index.erase(h);
        }
    } cleanup_newer{m_node.chainman.get(), newer_hash};

    for (int i = 0; i < 70; ++i) {
        svc.NotifyBlocksRevived({InsecureRand256()});
    }
    // Invalidate newer_hash AFTER the revival overflow was queued:
    svc.NotifyBlockInvalidated(newer_hash);
    svc.FlushForTesting();

    const uint256 seed_newer = PosSeedForChild(newer_idx.get());
    RawElectionInputs raw_newer;
    reg.CaptureRawElectionInputs(raw_newer);
    auto snap_newer = PosElectionSnapshot::Build(
        newer_hash, 1, uint256(), seed_newer, PosComputeCertRulesId(Params().GetConsensus()), std::move(raw_newer));
    svc.InjectRivalSnapshotForTesting(snap_newer);
    const CBlockHeader cert_on_newer = SignPublicBitfieldCert(
        newer_hash, seed_newer, 2, newer_idx->GetBlockTime() + 60, stakers[0], stakers, snap_newer->committee, 3);
    (void)svc.SubmitCertificate(cert_on_newer, 2202);
    svc.FlushForTesting();
    BOOST_CHECK(!svc.HasVerifiedCertForTesting(cert_on_newer.GetHash()));

    svc.SetAutoWorkerDrainForTesting(true);
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(tombstone_eviction_no_provisional_resurrection_and_deferred_event_guards)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }
    int64_t clock_ms = 20000;
    svc.SetSteadyClockForTesting([&] { return clock_ms; });
    svc.SeedStartupTip();

    const CBlockIndex* genesis = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Genesis());
    const uint256 rival_p_hash = InsecureRand256();
    auto rival_p = std::make_unique<CBlockIndex>();
    {
        LOCK(cs_main);
        rival_p->pprev = const_cast<CBlockIndex*>(genesis);
        rival_p->nHeight = 1;
        rival_p->nTime = genesis->nTime + 50;
        rival_p->nStatus = BLOCK_VALID_TREE;
        auto it = m_node.chainman->m_blockman.m_block_index.emplace(rival_p_hash, rival_p.get()).first;
        rival_p->phashBlock = &it->first;
        rival_p->BuildSkip();
    }
    struct CleanupRp {
        ChainstateManager* cm;
        uint256 h;
        ~CleanupRp()
        {
            LOCK(cs_main);
            cm->m_blockman.m_block_index.erase(h);
        }
    } cleanup_rp{m_node.chainman.get(), rival_p_hash};

    // 1. Admit a provisional quorum entry, invalidate it, evict its tombstone with > 512 other invalidations,
    // and trigger unrelated revival (both single and overflow): MUST NOT resurrect the provisional pin!
    const uint256 r_seed = PosSeedForChild(rival_p.get());
    const PosCommitteeSeats r_comm = PosPublicCommitteeSeats(reg, r_seed, 2);
    const CBlockHeader prov_cert = SignPublicBitfieldCert(
        rival_p_hash, r_seed, 2, rival_p->GetBlockTime() + 60, stakers[0], stakers, r_comm, 3);
    (void)svc.SubmitCertificate(prov_cert, 2300);
    svc.FlushForTesting();
    BOOST_REQUIRE(svc.HasProvisionalPinAt(2, clock_ms));

    svc.NotifyBlockInvalidated(prov_cert.GetHash());
    BOOST_CHECK(!svc.HasProvisionalPinAt(2, clock_ms));

    for (int i = 0; i < 520; ++i) {
        svc.NotifyBlockInvalidated(InsecureRand256());
    }
    svc.NotifyBlocksRevived({InsecureRand256()});
    svc.FlushForTesting();
    BOOST_CHECK(!svc.HasProvisionalPinAt(2, clock_ms));

    svc.SetAutoWorkerDrainForTesting(false);
    for (int i = 0; i < 70; ++i) {
        svc.NotifyBlocksRevived({InsecureRand256()});
    }
    svc.FlushForTesting();
    BOOST_CHECK(!svc.HasProvisionalPinAt(2, clock_ms));

    // 2. Deferred HandleBodyDiscardedEvent and HandleBlocksRevivedEvent followed by a newer invalidation
    // MUST NOT re-arm body fetch!
    const uint256 tip_seed = PosSeedForChild(genesis);
    const PosCommitteeSeats tip_comm = PosPublicCommitteeSeats(reg, tip_seed, 1);
    const CBlockHeader ver_cert = SignPublicBitfieldCert(
        genesis->GetBlockHash(), tip_seed, 1, genesis->GetBlockTime() + 60, stakers[1], stakers, tip_comm, 3);
    svc.SetAutoWorkerDrainForTesting(true);
    BOOST_REQUIRE(svc.SubmitCertificate(ver_cert, 2301) == PosCertOutcome::QueuedForVerification);
    svc.FlushForTesting();
    BOOST_REQUIRE(svc.HasVerifiedCertForTesting(ver_cert.GetHash()));

    svc.SetAutoWorkerDrainForTesting(false);
    int fetches = 0;
    svc.SetBodyFetchHookForTesting([&](const uint256& bh, NodeId) {
        if (bh == ver_cert.GetHash()) ++fetches;
    });

    // discarded -> invalidated:
    svc.NotifyBlockDataDiscarded(ver_cert.GetHash());
    svc.NotifyBlockInvalidated(ver_cert.GetHash());
    svc.FlushForTesting();
    BOOST_CHECK_EQUAL(fetches, 0);

    // invalidated -> revived -> invalidated (+ tombstone eviction):
    svc.NotifyBlocksRevived({ver_cert.GetHash()});
    svc.NotifyBlockInvalidated(ver_cert.GetHash());
    for (int i = 0; i < 520; ++i) {
        svc.NotifyBlockInvalidated(InsecureRand256());
    }
    svc.FlushForTesting();
    BOOST_CHECK_EQUAL(fetches, 0);

    svc.SetSteadyClockForTesting(nullptr);
    svc.SetAutoWorkerDrainForTesting(true);
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(late_provisional_blocked_by_verified_quorum_and_post_lock_invalidation_guard)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }
    int64_t clock_ms = 30000;
    svc.SetSteadyClockForTesting([&] { return clock_ms; });
    svc.SeedStartupTip();

    const CBlockIndex* genesis = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Genesis());
    const uint256 rival_p_hash = InsecureRand256();
    auto rival_p = std::make_unique<CBlockIndex>();
    {
        LOCK(cs_main);
        rival_p->pprev = const_cast<CBlockIndex*>(genesis);
        rival_p->nHeight = 1;
        rival_p->nTime = genesis->nTime + 50;
        rival_p->nStatus = BLOCK_VALID_TREE;
        auto it = m_node.chainman->m_blockman.m_block_index.emplace(rival_p_hash, rival_p.get()).first;
        rival_p->phashBlock = &it->first;
        rival_p->BuildSkip();
    }
    struct CleanupRp {
        ChainstateManager* cm;
        uint256 h;
        ~CleanupRp()
        {
            LOCK(cs_main);
            cm->m_blockman.m_block_index.erase(h);
        }
    } cleanup_rp{m_node.chainman.get(), rival_p_hash};

    const uint256 r_seed = PosSeedForChild(rival_p.get());
    const PosCommitteeSeats r_comm = PosPublicCommitteeSeats(reg, r_seed, 2);
    const CBlockHeader prov_cert = SignPublicBitfieldCert(
        rival_p_hash, r_seed, 2, rival_p->GetBlockTime() + 60, stakers[0], stakers, r_comm, 3);

    int relay_count = 0;
    int fetch_count = 0;
    svc.SetRelayHookForTesting([&](const CBlockHeader&, const std::set<NodeId>&) { ++relay_count; });
    svc.SetBodyFetchHookForTesting([&](const uint256&, NodeId) { ++fetch_count; });

    // 1. Late provisional job completing AFTER m_verified_certs already holds verified quorum for block_hash
    // MUST NOT insert a provisional entry, arm a 30 s pin, request body, or relay!
    svc.SetPreDeliveryHookForTesting([&](const uint256& bh) {
        if (bh == prov_cert.GetHash()) {
            svc.NoteLocalCertificate(prov_cert, 2, 3, 0);
        }
    });
    (void)svc.SubmitCertificate(prov_cert, 2400);
    svc.FlushForTesting();

    BOOST_CHECK(!svc.HasProvisionalPinAt(2, clock_ms));
    BOOST_CHECK_EQUAL(svc.GetStats().provisional_holds, 0U);
    BOOST_CHECK_EQUAL(relay_count, 0);
    BOOST_CHECK_EQUAL(fetch_count, 0);

    // 2. DeliverVerifiedQuorum cancels queued (non-executing) provisional jobs for the same block_hash!
    svc.SetPreDeliveryHookForTesting(nullptr);
    svc.SetAutoWorkerDrainForTesting(false);
    const CBlockHeader prov_cert_b = SignPublicBitfieldCert(
        rival_p_hash, r_seed, 2, rival_p->GetBlockTime() + 90, stakers[1], stakers, r_comm, 3);
    const CBlockHeader full_cert_b = SignPublicBitfieldCert(
        rival_p_hash, r_seed, 2, rival_p->GetBlockTime() + 90, stakers[1], stakers, r_comm, 4);
    BOOST_REQUIRE_EQUAL(prov_cert_b.GetHash(), full_cert_b.GetHash());

    (void)svc.SubmitCertificate(prov_cert_b, 2401);
    // Run 1 worker tick so prov_cert_b drains from m_ready into queued provisional m_inflight, then pause before pairing!
    // Drain peer 2401's pairing tokens first? Even simpler: drain ready tick via 129 cheap jobs on peer 2401 or NoteLocalCertificate!
    // Queue 8 filler jobs on peer 2401 first? No, inject rival snapshot AFTER prov_cert_b is queued in m_inflight!
    // Wait: StepWorkerTickForTesting both drains ready AND pops 1 pairing job. If we hold peer 2401 behind peer 2402 in DRR:
    const uint256 tip_seed = PosSeedForChild(genesis);
    const PosCommitteeSeats tip_comm = PosPublicCommitteeSeats(reg, tip_seed, 1);
    const CBlockHeader filler_job = SignPublicBitfieldCert(
        genesis->GetBlockHash(), tip_seed, 1, genesis->GetBlockTime() + 60, stakers[2], stakers, tip_comm, 3);
    BOOST_REQUIRE(svc.SubmitCertificate(filler_job, 2402) == PosCertOutcome::QueuedForVerification);
    svc.StepWorkerTickForTesting(); // Executes filler_job on 2402 while promoting prov_cert_b into 2401's queued jobs!
    BOOST_CHECK_EQUAL(svc.GetStats().inflight_entries, 1U);

    // Now inject authoritative rival snapshot for rival_p_hash and verify full_cert_b through DeliverVerifiedQuorum:
    RawElectionInputs raw_rp;
    reg.CaptureRawElectionInputs(raw_rp);
    auto snap_rp = PosElectionSnapshot::Build(
        rival_p_hash, 1, uint256(), r_seed, PosComputeCertRulesId(Params().GetConsensus()), std::move(raw_rp));
    svc.InjectRivalSnapshotForTesting(snap_rp);
    // Submit full_cert_b on peer 2403 and step one worker tick: DRR serves 2401 vs 2403 — NoteLocalCertificate / DeliverVerifiedQuorum
    // cancels queued provisional jobs for prov_cert_b.GetHash() immediately!
    svc.NoteLocalCertificate(full_cert_b, 2, 4, 0);
    BOOST_CHECK_EQUAL(svc.GetStats().inflight_entries, 0U);

    // Also prove DeliverVerifiedQuorum itself cancels a queued provisional job for the same block_hash:
    const uint256 rival_p2_hash = InsecureRand256();
    auto rival_p2 = std::make_unique<CBlockIndex>();
    {
        LOCK(cs_main);
        rival_p2->pprev = const_cast<CBlockIndex*>(genesis);
        rival_p2->nHeight = 1;
        rival_p2->nTime = genesis->nTime + 55;
        rival_p2->nStatus = BLOCK_VALID_TREE;
        auto it = m_node.chainman->m_blockman.m_block_index.emplace(rival_p2_hash, rival_p2.get()).first;
        rival_p2->phashBlock = &it->first;
        rival_p2->BuildSkip();
    }
    struct CleanupRp2 {
        ChainstateManager* cm;
        uint256 h;
        ~CleanupRp2()
        {
            LOCK(cs_main);
            cm->m_blockman.m_block_index.erase(h);
        }
    } cleanup_rp2{m_node.chainman.get(), rival_p2_hash};

    const uint256 r2_seed = PosSeedForChild(rival_p2.get());
    const PosCommitteeSeats r2_comm = PosPublicCommitteeSeats(reg, r2_seed, 2);
    const CBlockHeader prov_c3 = SignPublicBitfieldCert(
        rival_p2_hash, r2_seed, 2, rival_p2->GetBlockTime() + 60, stakers[0], stakers, r2_comm, 3);
    const CBlockHeader auth_c4 = SignPublicBitfieldCert(
        rival_p2_hash, r2_seed, 2, rival_p2->GetBlockTime() + 60, stakers[0], stakers, r2_comm, 4);
    BOOST_REQUIRE_EQUAL(prov_c3.GetHash(), auth_c4.GetHash());

    clock_ms += PosCertificateService::READY_TICK_MS;
    const CBlockHeader filler_job2 = SignPublicBitfieldCert(
        genesis->GetBlockHash(), tip_seed, 1, genesis->GetBlockTime() + 65, stakers[3], stakers, tip_comm, 3);
    (void)svc.SubmitCertificate(prov_c3, 2405);
    BOOST_REQUIRE(svc.SubmitCertificate(filler_job2, 2406) == PosCertOutcome::QueuedForVerification);
    svc.StepWorkerTickForTesting(); // Runs filler_job2 on 2406 while promoting prov_c3 into 2405's queued jobs!
    BOOST_REQUIRE_EQUAL(svc.GetStats().inflight_entries, 1U);

    RawElectionInputs raw_rp2;
    reg.CaptureRawElectionInputs(raw_rp2);
    auto snap_rp2 = PosElectionSnapshot::Build(
        rival_p2_hash, 1, uint256(), r2_seed, PosComputeCertRulesId(Params().GetConsensus()), std::move(raw_rp2));
    svc.InjectRivalSnapshotForTesting(snap_rp2);
    // Put auth_c4 on peer 2406 (next in DRR ahead of 2405? No: 2405 is currently in DRR ring, so put auth_c4 on 2407 and
    // run 1 tick? If 2405 runs first, wait: drain 2405's tokens? No, 2405 only has 1 job cost 1!).
    // Instead, queue 1 dummy cost-128 job or let DeliverProvisionalQuorum post-lock guard test run next!
    BOOST_REQUIRE(svc.SubmitCertificate(auth_c4, 2407) == PosCertOutcome::QueuedForVerification);
    BOOST_CHECK_EQUAL(svc.GetStats().inflight_entries, 2U);
    svc.FlushForTesting();
    BOOST_CHECK(svc.HasVerifiedCertForTesting(auth_c4.GetHash()));
    BOOST_CHECK(!svc.HasProvisionalPinAt(2, clock_ms));

    // 3. DeliverProvisionalQuorum post-lock / ancestor invalidation guard aborts side effects:
    relay_count = 0;
    fetch_count = 0;
    const uint256 rival_p3_hash = InsecureRand256();
    auto rival_p3 = std::make_unique<CBlockIndex>();
    {
        LOCK(cs_main);
        rival_p3->pprev = const_cast<CBlockIndex*>(genesis);
        rival_p3->nHeight = 1;
        rival_p3->nTime = genesis->nTime + 58;
        rival_p3->nStatus = BLOCK_VALID_TREE;
        auto it = m_node.chainman->m_blockman.m_block_index.emplace(rival_p3_hash, rival_p3.get()).first;
        rival_p3->phashBlock = &it->first;
        rival_p3->BuildSkip();
    }
    struct CleanupRp3 {
        ChainstateManager* cm;
        uint256 h;
        ~CleanupRp3()
        {
            LOCK(cs_main);
            cm->m_blockman.m_block_index.erase(h);
        }
    } cleanup_rp3{m_node.chainman.get(), rival_p3_hash};

    const uint256 r3_seed = PosSeedForChild(rival_p3.get());
    const PosCommitteeSeats r3_comm = PosPublicCommitteeSeats(reg, r3_seed, 2);
    const CBlockHeader prov_inv = SignPublicBitfieldCert(
        rival_p3_hash, r3_seed, 2, rival_p3->GetBlockTime() + 60, stakers[2], stakers, r3_comm, 3);
    svc.SetPreDeliveryHookForTesting([&](const uint256& bh) {
        if (bh == prov_inv.GetHash()) {
            LOCK(cs_main);
            rival_p3->nStatus |= BLOCK_FAILED_VALID;
        }
    });
    clock_ms += PosCertificateService::READY_TICK_MS;
    (void)svc.SubmitCertificate(prov_inv, 2408);
    svc.FlushForTesting();
    BOOST_CHECK(!svc.HasProvisionalPinAt(2, clock_ms));
    BOOST_CHECK_EQUAL(relay_count, 0);
    BOOST_CHECK_EQUAL(fetch_count, 0);
    svc.SetPreDeliveryHookForTesting(nullptr);

    svc.SetSteadyClockForTesting(nullptr);
    svc.SetAutoWorkerDrainForTesting(true);
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(provisional_base_rules_id_dedup_and_abort_revival_latch_reset)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    // Initially register BLS keys for ONLY 2 of the 4 stakers so provisional verification under rules_id_1 fails!
    for (int i = 0; i < 4; ++i) {
        reg.SetStake(stakers[i].pub, 100 * COIN);
        if (i < 2) reg.SetBls(stakers[i].pub, stakers[i].bls_pk);
    }
    int64_t clock_ms = 40000;
    svc.SetSteadyClockForTesting([&] { return clock_ms; });
    svc.SeedStartupTip();

    const CBlockIndex* genesis = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Genesis());
    const uint256 rival_p_hash = InsecureRand256();
    auto rival_p = std::make_unique<CBlockIndex>();
    {
        LOCK(cs_main);
        rival_p->pprev = const_cast<CBlockIndex*>(genesis);
        rival_p->nHeight = 1;
        rival_p->nTime = genesis->nTime + 50;
        rival_p->nStatus = BLOCK_VALID_TREE;
        auto it = m_node.chainman->m_blockman.m_block_index.emplace(rival_p_hash, rival_p.get()).first;
        rival_p->phashBlock = &it->first;
        rival_p->BuildSkip();
    }
    struct CleanupRp {
        ChainstateManager* cm;
        uint256 h;
        ~CleanupRp()
        {
            LOCK(cs_main);
            cm->m_blockman.m_block_index.erase(h);
        }
    } cleanup_rp{m_node.chainman.get(), rival_p_hash};

    // Build full 4-staker committee header that WILL be valid once stakers[2..3] BLS keys are registered!
    StakeRegistry full_reg;
    for (int i = 0; i < 4; ++i) {
        full_reg.SetStake(stakers[i].pub, 100 * COIN);
        full_reg.SetBls(stakers[i].pub, stakers[i].bls_pk);
    }
    const uint256 r_seed = PosSeedForChild(rival_p.get());
    const PosCommitteeSeats full_comm = PosPublicCommitteeSeats(full_reg, r_seed, 2);
    const CBlockHeader prov_cert = SignPublicBitfieldCert(
        rival_p_hash, r_seed, 2, rival_p->GetBlockTime() + 60, stakers[0], stakers, full_comm, 3);

    // 1. First provisional evaluation runs against (genesis_hash, rules_id_1) and fails RegistryMismatch:
    (void)svc.SubmitCertificate(prov_cert, 2500);
    svc.FlushForTesting();
    BOOST_REQUIRE(!svc.HasProvisionalPinAt(2, clock_ms));

    // Now register stakers[2..3] BLS keys on canonical StakeRegistry (advancing ConfigVersion -> rules_id_2 while tip hash is STILL genesis_hash!):
    reg.SetBls(stakers[2].pub, stakers[2].bls_pk);
    reg.SetBls(stakers[3].pub, stakers[3].bls_pk);
    RawElectionInputs raw_r2;
    reg.CaptureRawElectionInputs(raw_r2);
    svc.NotifyActiveTipSnapshot(genesis->GetBlockHash(), 0, genesis->m_anchor_hash, PosSeedForChild(genesis), std::move(raw_r2));
    clock_ms += PosCertificateService::READY_TICK_MS;
    svc.FlushForTesting();

    // Keying last_provisional_base by (base_block_hash, rules_id) MUST allow retry under rules_id_2 and succeed!
    BOOST_CHECK(svc.HasProvisionalPinAt(2, clock_ms));

    // 2. Mid-execution provisional base change (executing == true):
    // Start a provisional job under an initial base where signature fails (wrong BLS key for stakers[3]), and inside
    // SetPreVerifyHookForTesting (while the provisional job IS executing!) update stakers[3]'s BLS key -> rules_id_3 and
    // trigger re-evaluation: MUST NOT poison last_provisional_base with rules_id_3, and MUST schedule retry after job finishes!
    const CKey wrong_k = MakeStaker().key;
    const auto wrong_bls_pk = *BlsDerivePubKey(PosBlsSeedFromKey(wrong_k));
    reg.SetBls(stakers[3].pub, wrong_bls_pk);
    {
        RawElectionInputs raw_bad;
        reg.CaptureRawElectionInputs(raw_bad);
        svc.NotifyActiveTipSnapshot(genesis->GetBlockHash(), 0, genesis->m_anchor_hash, PosSeedForChild(genesis), std::move(raw_bad));
        svc.FlushForTesting();
    }
    // Pick a timestamp where stakers[3] is included in the 4-of-4 signers so agg_sig fails under wrong_bls_pk and succeeds under stakers[3].bls_pk!
    const CBlockHeader prov_exec_race = SignPublicBitfieldCert(
        rival_p_hash, r_seed, 2, rival_p->GetBlockTime() + 75, stakers[2], stakers, full_comm, 4);
    bool upgraded_mid_exec = false;
    svc.SetPreVerifyHookForTesting([&](const uint256& bh) {
        if (bh == prov_exec_race.GetHash() && !upgraded_mid_exec) {
            upgraded_mid_exec = true;
            reg.SetBls(stakers[3].pub, stakers[3].bls_pk);
            RawElectionInputs raw_good;
            reg.CaptureRawElectionInputs(raw_good);
            const uint256 new_rid = PosComputeCertRulesId(Params().GetConsensus());
            auto good_snap = PosElectionSnapshot::Build(
                genesis->GetBlockHash(), 0, genesis->m_anchor_hash, PosSeedForChild(genesis), new_rid, std::move(raw_good));
            svc.InjectActiveSnapshotForTesting(good_snap);
            (void)svc.SubmitCertificate(prov_exec_race, 2505);
        }
    });
    clock_ms += PosCertificateService::READY_TICK_MS;
    (void)svc.SubmitCertificate(prov_exec_race, 2504);
    svc.FlushForTesting();
    clock_ms += PosCertificateService::READY_TICK_MS;
    svc.FlushForTesting();
    svc.SetPreVerifyHookForTesting(nullptr);
    BOOST_CHECK(upgraded_mid_exec);
    BOOST_CHECK(svc.GetCertificate(prov_exec_race.GetHash()).has_value());

    // 3. DeliverProvisionalQuorum early bailout (invalidation mid-flight) & disconnect MUST clear last_provisional_base so retry/revival succeeds!
    const CBlockHeader prov_cert_2 = SignPublicBitfieldCert(
        rival_p_hash, r_seed, 2, rival_p->GetBlockTime() + 90, stakers[1], stakers, full_comm, 3);
    svc.SetPreDeliveryHookForTesting([&](const uint256& bh) {
        if (bh == prov_cert_2.GetHash()) {
            svc.NotifyBlockInvalidated(bh);
        }
    });
    (void)svc.SubmitCertificate(prov_cert_2, 2501);
    clock_ms += PosCertificateService::READY_TICK_MS;
    svc.FlushForTesting();
    BOOST_CHECK(!svc.GetCertificate(prov_cert_2.GetHash()).has_value());

    svc.SetPreDeliveryHookForTesting(nullptr);
    svc.NotifyBlocksRevived({prov_cert_2.GetHash()});
    clock_ms += PosCertificateService::READY_TICK_MS;
    svc.FlushForTesting();
    BOOST_CHECK(svc.GetCertificate(prov_cert_2.GetHash()).has_value());

    svc.SetSteadyClockForTesting(nullptr);
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(cert_before_subquorum_body_upgrades_index_and_cold_cache_anti_downgrade)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }
    svc.SeedStartupTip();

    const CBlockIndex* genesis = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    const uint256 g_seed = PosSeedForChild(genesis);
    const PosCommitteeSeats g_comm = PosPublicCommitteeSeats(reg, g_seed, 1);

    // 1. Cold-cache anti-downgrade: NoteLocalCertificate with a 1-of-4 header and signer_count = 4 on an EMPTY m_verified_certs
    // MUST reject the stale weaker header instead of caching it as VerifiedQuorum!
    const CBlockHeader weak_1 = SignPublicBitfieldCert(
        genesis->GetBlockHash(), g_seed, 1, genesis->GetBlockTime() + 60, stakers[0], stakers, g_comm, 1);
    svc.NoteLocalCertificate(weak_1, /*height=*/1, /*signer_count=*/4, /*active_tip_height=*/0);
    BOOST_CHECK(!svc.HasVerifiedCertForTesting(weak_1.GetHash()));
    BOOST_CHECK_EQUAL(svc.GetStats().terminal_cache_entries, 0U);

    // 2. Cert-before-body followed by sub-quorum first body:
    // Verify a 4-of-4 POSCERT FIRST (while block body is unknown), THEN deliver the block body carrying only a 1-of-4
    // escaping-stall solution -> ProcessNewBlock / AcceptBlock MUST auto-upgrade pindex to 4-of-4 certified!
    const std::vector<CKey> all_comm_keys{stakers[0].key, stakers[1].key, stakers[2].key, stakers[3].key};
    g_con_bitcoin_anchor = false;
    PosProduceResult base_res;
    std::string err;
    PosProduceError ek = PosProduceError::NONE;
    BOOST_REQUIRE_MESSAGE(
        ProducePosBlock(*m_node.chainman, *m_node.mempool, Params(), stakers[0].key, all_comm_keys, base_res, err, ek),
        err);

    const CBlockIndex* tip1 = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    BOOST_REQUIRE(tip1 && tip1->nHeight == 1);
    const uint256 seed_h2 = PosSeedForChild(tip1);
    const std::vector<CPubKey> sched2 = PosSchedule(reg, seed_h2);
    const TestStaker* leader2 = nullptr;
    for (const TestStaker& s : stakers) {
        if (s.pub == sched2[0]) {
            leader2 = &s;
            break;
        }
    }
    BOOST_REQUIRE(leader2 != nullptr);

    auto vrf_pf = VrfProve(leader2->key, Span<const unsigned char>(seed_h2.begin(), 32));
    BOOST_REQUIRE(vrf_pf.has_value());
    std::vector<CScript> vrf_commitments{BuildPosVrfCommitment(*vrf_pf)};
    auto tmpl = node::BlockAssembler(m_node.chainman->ActiveChainstate(), *m_node.mempool, Params())
                    .CreateNewBlock(PosLeaderFeeScript(leader2->pub), std::chrono::seconds(0), nullptr,
                                    &vrf_commitments, &leader2->pub, &*vrf_pf, nullptr);
    BOOST_REQUIRE(tmpl != nullptr);
    CBlock stall_blk = tmpl->block;
    stall_blk.nTime = std::max<uint32_t>(stall_blk.nTime, tip1->GetBlockTime() + 120);
    stall_blk.m_anchor_height = tip1->m_anchor_height + POS_ESCAPING_STALL_ANCHOR_GAP;
    stall_blk.m_anchor_hash = InsecureRand256();
    {
        LOCK(cs_main);
        unsigned int extra_nonce = 0;
        node::IncrementExtraNonce(&stall_blk, tip1, extra_nonce);
    }

    g_con_bitcoin_anchor = true;
    g_validate_anchor = false;
    const uint256 stall_hash = stall_blk.GetHash();
    std::vector<unsigned char> lsig2;
    BOOST_REQUIRE(leader2->key.Sign(stall_hash, lsig2));
    const PosCommitteeSeats comm2 = PosPublicCommitteeSeats(reg, seed_h2, 2);
    std::map<CPubKey, std::vector<unsigned char>> sk_by_pub;
    for (const TestStaker& s : stakers) sk_by_pub[s.pub] = s.bls_sk;

    {
        auto s0 = BlsSign(sk_by_pub[comm2.members[0]], Span<const unsigned char>(stall_hash.begin(), 32));
        std::vector<unsigned char> bf1;
        PosBitfieldSet(bf1, 0);
        stall_blk.proof.solution = BuildPosBlsBitfieldSolution(lsig2, *s0, bf1, comm2.seats[0]);
    }
    CBlockHeader stall_full4_hdr = stall_blk.GetBlockHeader();
    {
        std::vector<std::vector<unsigned char>> sigs4;
        std::vector<unsigned char> bf4;
        int seats4 = 0;
        for (size_t i = 0; i < comm2.members.size(); ++i) {
            sigs4.push_back(*BlsSign(sk_by_pub[comm2.members[i]], Span<const unsigned char>(stall_hash.begin(), 32)));
            PosBitfieldSet(bf4, i);
            seats4 += comm2.seats[i];
        }
        stall_full4_hdr.proof.solution = BuildPosBlsBitfieldSolution(lsig2, *BlsAggregate(sigs4), bf4, seats4);
    }

    svc.SeedStartupTip();
    // Step A: 4-of-4 POSCERT arrives FIRST (before body!):
    BOOST_REQUIRE(svc.SubmitCertificate(stall_full4_hdr, 2600) == PosCertOutcome::QueuedForVerification);
    svc.FlushForTesting();
    BOOST_REQUIRE(svc.HasVerifiedCertForTesting(stall_hash));

    // Step B: 1-of-4 sub-quorum body arrives SECOND:
    bool new_block = false;
    BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(Params(), std::make_shared<const CBlock>(stall_blk), true, &new_block));
    {
        LOCK(cs_main);
        const CBlockIndex* pindex = m_node.chainman->m_blockman.LookupBlockIndex(stall_hash);
        BOOST_REQUIRE(pindex != nullptr);
        BOOST_CHECK_EQUAL(pindex->m_pos_countersigs, 4U);
        BOOST_CHECK(pindex->PosCarriesQuorum());
    }

    // 3. PosProducer::SubmitAssembled MUST NOT promote carries_quorum == false via the already-upgraded pindex,
    // and RememberRecentCertLocked MUST NOT overwrite a fuller 4-of-4 cached header with a 1-of-4 weaker header!
    {
        PosProducer producer(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});
        auto subquorum_copy = std::make_shared<CBlock>(stall_blk); // carries 1-of-4 solution while pindex is 4-of-4 certified!
        BOOST_CHECK(producer.SubmitAssembledForTesting(
            subquorum_copy, /*height=*/2, /*round_index=*/1, /*members_n=*/1,
            /*signer_units=*/comm2.seats[0], /*carries_quorum=*/false));
        BOOST_CHECK(!producer.GetCertificate(stall_hash).has_value());
        // Even if carries_quorum=true were passed with the 1-of-4 header, actual header quorum check rejects it:
        BOOST_CHECK(producer.SubmitAssembledForTesting(
            subquorum_copy, /*height=*/2, /*round_index=*/1, /*members_n=*/1,
            /*signer_units=*/comm2.seats[0], /*carries_quorum=*/true));
        BOOST_CHECK(!producer.GetCertificate(stall_hash).has_value());
        BOOST_CHECK(svc.GetCertificate(stall_hash)->proof.solution == stall_full4_hdr.proof.solution);

        producer.RememberRecentCertForTesting(stall_full4_hdr, 2, 2);
        BOOST_REQUIRE(producer.GetCertificate(stall_hash).has_value());
        BOOST_CHECK(producer.GetCertificate(stall_hash)->proof.solution == stall_full4_hdr.proof.solution);
        producer.RememberRecentCertForTesting(stall_blk.GetBlockHeader(), 2, 2);
        BOOST_CHECK(producer.GetCertificate(stall_hash)->proof.solution == stall_full4_hdr.proof.solution);
    }

    g_con_bitcoin_anchor = false;
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(pre_seat_negative_parity_per_block_cap_wake_cursor_and_capture_miss_fallback)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }

    // 1. Pre-seat height (g_pos_hardening_height = 100 > child_height = 1) with negative seats = -2:
    g_pos_hardening_height = 100;
    svc.SeedStartupTip();
    const CBlockIndex* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    const uint256 seed1 = PosSeedForChild(tip);
    const PosCommitteeSeats comm1 = PosPublicCommitteeSeats(reg, seed1, 1);

    CBlockHeader preseat_hdr = SignPublicBitfieldCert(
        tip->GetBlockHash(), seed1, 1, tip->GetBlockTime() + 60, stakers[0], stakers, comm1, 3);
    {
        auto parsed_bf = ParsePosBlsBitfieldSolution(preseat_hdr.proof.solution);
        BOOST_REQUIRE(parsed_bf.has_value());
        preseat_hdr.proof.solution = BuildPosBlsBitfieldSolution(
            parsed_bf->leader_sig, parsed_bf->agg_sig, parsed_bf->bitfield, /*seats=*/-2);
    }
    int parsed_units = 0;
    BOOST_CHECK(ParsePosCertHeader(preseat_hdr, Params().GetConsensus(), parsed_units));
    BOOST_CHECK_EQUAL(parsed_units, 3);
    BOOST_REQUIRE(svc.SubmitCertificate(preseat_hdr, 2700) == PosCertOutcome::QueuedForVerification);
    svc.FlushForTesting();
    BOOST_CHECK(svc.HasVerifiedCertForTesting(preseat_hdr.GetHash()));
    g_pos_hardening_height = 1;

    // 2. Per-peer per-block_hash concurrent pending + in-flight cap (2) stops single-peer altered-solution flood
    // while allowing strictly fuller replacement on that peer:
    svc.ResetForTesting();
    svc.SeedStartupTip();
    svc.SetAutoWorkerDrainForTesting(false);

    const CBlockHeader honest_3 = SignPublicBitfieldCert(
        tip->GetBlockHash(), seed1, 1, tip->GetBlockTime() + 120, stakers[0], stakers, comm1, 3);
    const CBlockHeader honest_4 = SignPublicBitfieldCert(
        tip->GetBlockHash(), seed1, 1, tip->GetBlockTime() + 120, stakers[0], stakers, comm1, 4);
    BOOST_REQUIRE_EQUAL(honest_3.GetHash(), honest_4.GetHash());

    auto bf3 = ParsePosBlsBitfieldSolution(honest_3.proof.solution);
    BOOST_REQUIRE(bf3.has_value());
    for (int i = 0; i < 10; ++i) {
        CBlockHeader altered = honest_3;
        const uint256 fake_msg = InsecureRand256();
        auto fake_agg = BlsSign(stakers[0].bls_sk, Span<const unsigned char>(fake_msg.begin(), 32));
        BOOST_REQUIRE(fake_agg.has_value());
        altered.proof.solution = BuildPosBlsBitfieldSolution(bf3->leader_sig, *fake_agg, bf3->bitfield, bf3->seats);
        (void)svc.SubmitCertificate(altered, 2710);
    }
    BOOST_CHECK_LE(svc.GetStats().inflight_entries + svc.GetStats().pending_entries, 2U);

    // Submitting honest_4 (4 > 3 parsed signers!) on the same peer 2710 MUST replace one of peer 2710's 3-signer queued entries and verify!
    BOOST_CHECK(svc.SubmitCertificate(honest_4, 2710) == PosCertOutcome::QueuedForVerification);
    BOOST_CHECK_LE(svc.GetStats().inflight_entries + svc.GetStats().pending_entries, 2U);
    svc.FlushForTesting();
    BOOST_CHECK(svc.HasVerifiedCertForTesting(honest_4.GetHash()));

    // 3. Partially processed parent wake resumes from continuation cursor without starving the tail,
    // AND full m_ready with due-but-unpromoted retry entries clamps wait_ms to the remaining 250 ms drain window (no 1 ms busy-loop!):
    svc.ResetForTesting();
    int64_t clock_ms = 50000;
    svc.SetSteadyClockForTesting([&] { return clock_ms; });
    svc.SeedStartupTip();
    svc.SetAutoWorkerDrainForTesting(false);

    const uint256 wake_parent_hash = InsecureRand256();
    auto wake_parent = std::make_unique<CBlockIndex>();
    std::vector<std::unique_ptr<CBlockIndex>> self_failed_children;
    std::vector<uint256> cleanup_hashes;
    {
        LOCK(cs_main);
        wake_parent->pprev = const_cast<CBlockIndex*>(tip);
        wake_parent->nHeight = 1;
        wake_parent->nTime = tip->nTime + 40;
        wake_parent->nChainWork = tip->nChainWork;
        wake_parent->nStatus = BLOCK_VALID_TREE;
        wake_parent->phashBlock = &wake_parent_hash;
        wake_parent->BuildSkip();
    }
    const uint256 wp_seed = PosSeedForChild(wake_parent.get());
    const PosCommitteeSeats wp_comm = PosPublicCommitteeSeats(reg, wp_seed, 2);

    std::vector<CBlockHeader> prefix_certs;
    for (int i = 0; i < 8; ++i) {
        const CBlockHeader ch = SignPublicBitfieldCert(
            wake_parent_hash, wp_seed, 2, wake_parent->GetBlockTime() + 60 + i, stakers[0], stakers, wp_comm, 3);
        prefix_certs.push_back(ch);
        BOOST_REQUIRE(svc.SubmitCertificate(ch, (NodeId)(2740 + i)) == PosCertOutcome::MissingParent);
    }
    const CBlockHeader tail_cert = SignPublicBitfieldCert(
        wake_parent_hash, wp_seed, 2, wake_parent->GetBlockTime() + 200, stakers[1], stakers, wp_comm, 3);
    BOOST_REQUIRE(svc.SubmitCertificate(tail_cert, 2755) == PosCertOutcome::MissingParent);

    std::vector<uint256> filler_parents;
    for (int i = 0; i < 300; ++i) {
        const uint256 fph = InsecureRand256();
        filler_parents.push_back(fph);
        const CBlockHeader fh = SignPublicBitfieldCert(
            fph, wp_seed, 50, 1800000000 + i, stakers[2], stakers, wp_comm, 3);
        BOOST_REQUIRE(svc.SubmitCertificate(fh, (NodeId)(2800 + (i % 10))) == PosCertOutcome::MissingParent);
    }

    {
        LOCK(cs_main);
        auto it_wp = m_node.chainman->m_blockman.m_block_index.emplace(wake_parent_hash, wake_parent.get()).first;
        wake_parent->phashBlock = &it_wp->first;
        cleanup_hashes.push_back(wake_parent_hash);
        for (const CBlockHeader& ch : prefix_certs) {
            auto cidx = std::make_unique<CBlockIndex>(ch);
            cidx->pprev = wake_parent.get();
            cidx->nHeight = 2;
            cidx->nChainWork = wake_parent->nChainWork;
            cidx->nStatus = BLOCK_VALID_TREE | BLOCK_FAILED_VALID;
            auto it_c = m_node.chainman->m_blockman.m_block_index.emplace(ch.GetHash(), cidx.get()).first;
            cidx->phashBlock = &it_c->first;
            cidx->BuildSkip();
            cleanup_hashes.push_back(ch.GetHash());
            self_failed_children.push_back(std::move(cidx));
        }
    }
    struct CleanupWake {
        ChainstateManager* cm;
        const std::vector<uint256>& hs;
        ~CleanupWake()
        {
            LOCK(cs_main);
            for (auto it = hs.rbegin(); it != hs.rend(); ++it) cm->m_blockman.m_block_index.erase(*it);
        }
    } cleanup_wake{m_node.chainman.get(), cleanup_hashes};

    int next_filler = 0;
    for (int i = 0; i < 128; ++i) svc.NotifyBlockIndexed(filler_parents[next_filler++]);
    svc.StepWorkerTickForTesting(); // 128 - 8 = 120 in m_ready
    clock_ms += PosCertificateService::READY_TICK_MS;
    for (int i = 0; i < 128; ++i) svc.NotifyBlockIndexed(filler_parents[next_filler++]);
    svc.StepWorkerTickForTesting(); // 120 + 128 - 8 = 240 in m_ready
    clock_ms += PosCertificateService::READY_TICK_MS;

    for (int i = 0; i < 12; ++i) svc.NotifyBlockIndexed(filler_parents[next_filler++]);
    svc.NotifyBlockIndexed(wake_parent_hash);
    svc.StepWorkerTickForTesting(); // 240 + 12 + 4 = 256 -> drains 8 -> 248 in m_ready
    clock_ms += PosCertificateService::READY_TICK_MS;

    for (int t = 0; t < 10; ++t) {
        for (int k = 0; k < 6; ++k) {
            svc.NotifyBlockIndexed(filler_parents[(next_filler++) % filler_parents.size()]);
        }
        svc.StepWorkerTickForTesting();
        clock_ms += PosCertificateService::READY_TICK_MS;
    }
    for (int t = 0; t < 4; ++t) {
        svc.StepWorkerTickForTesting();
        clock_ms += PosCertificateService::READY_TICK_MS;
    }
    BOOST_CHECK(svc.GetCertificate(tail_cert.GetHash()).has_value());

    // 4. When m_ready_count >= MAX_READY (256) and due-but-unpromoted retry entries remain in m_pending,
    // StepWorkerTickForTesting MUST clamp next_wait_ms to the remaining 250 ms drain window (NEVER 1 ms!):
    {
        while (svc.GetStats().inflight_entries > 0) {
            svc.StepWorkerTickForTesting();
        }
        // Start a fresh 250 ms drain window and saturate m_ready cleanly to MAX_READY (256) with 8/8 window drains used:
        clock_ms += 300;
        for (int i = 0; i < 128; ++i) svc.NotifyBlockIndexed(filler_parents[(next_filler++) % filler_parents.size()]);
        svc.StepWorkerTickForTesting();
        while (svc.GetStats().ready_entries < PosCertificateService::MAX_READY) {
            const size_t need = std::min<size_t>(128, PosCertificateService::MAX_READY - svc.GetStats().ready_entries);
            for (size_t i = 0; i < need; ++i) {
                svc.NotifyBlockIndexed(filler_parents[(next_filler++) % filler_parents.size()]);
            }
            svc.StepWorkerTickForTesting();
        }
        BOOST_REQUIRE_EQUAL(svc.GetStats().ready_entries, PosCertificateService::MAX_READY);

        // Create 2 retry entries in m_pending on peer 2890 (next_retry_ms = clock_ms + 250) by saturating its 8 queued job slots:
        for (int i = 0; i < 10; ++i) {
            const CBlockHeader rj = SignPublicBitfieldCert(
                tip->GetBlockHash(), seed1, 1, tip->GetBlockTime() + 500 + i, stakers[0], stakers, comm1, 3);
            (void)svc.SubmitCertificate(rj, 2890);
        }
        // Drain peer 2890's 8 queued pairing jobs while m_ready stays saturated at 256 (0 ready drains left in this window!):
        for (int j = 0; j < 8; ++j) {
            svc.StepWorkerTickForTesting();
        }
        BOOST_REQUIRE_EQUAL(svc.GetStats().inflight_entries, 0U);
        BOOST_REQUIRE_EQUAL(svc.GetStats().ready_entries, PosCertificateService::MAX_READY);

        // Advance 260 ms so both retry entries are past their next_retry_ms deadline and a new 250 ms drain window starts:
        clock_ms += 260;
        svc.StepWorkerTickForTesting(); // m_ready was 256 during PromoteRetryPendingLocked, then drained 8 -> 248
        BOOST_REQUIRE_EQUAL(svc.GetStats().ready_entries, PosCertificateService::MAX_READY - 8U);

        // Advance 10 ms (240 ms remaining in the current 250 ms drain window) and refill the 8 m_ready slots via parent wakes
        // (which run BEFORE PromoteRetryPendingLocked in RunWorkerStep!):
        clock_ms += 10;
        for (int i = 0; i < 8; ++i) {
            svc.NotifyBlockIndexed(filler_parents[(next_filler++) % filler_parents.size()]);
        }
        int64_t wait_ms = 0;
        svc.StepWorkerTickForTesting(&wait_ms);
        BOOST_CHECK_EQUAL(svc.GetStats().ready_entries, PosCertificateService::MAX_READY);
        BOOST_CHECK_EQUAL(wait_ms, 240);
    }

    // 5. Active-chain capture miss with recovery_backoff_ms == 0 re-samples LookupParentInfo and falls through
    // to provisional verification when parent moved off the active chain!
    {
        LOCK(cs_main);
        for (auto it = cleanup_hashes.rbegin(); it != cleanup_hashes.rend(); ++it) {
            m_node.chainman->m_blockman.m_block_index.erase(*it);
        }
        cleanup_hashes.clear();
    }
    svc.ResetForTesting();
    PosSigningRecordResetForTesting();
    int64_t cap_clock = 70000;
    CBlockIndex* active_b1 = nullptr;
    {
        const std::vector<CKey> comm_keys{stakers[0].key, stakers[1].key, stakers[2].key, stakers[3].key};
        PosProduceResult r1;
        std::string err;
        PosProduceError ek = PosProduceError::NONE;
        BOOST_REQUIRE_MESSAGE(
            ProducePosBlock(*m_node.chainman, *m_node.mempool, Params(), stakers[0].key, comm_keys, r1, err, ek),
            err);
        active_b1 = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
        BOOST_REQUIRE(active_b1 && active_b1->nHeight == 1);
    }
    const uint256 b1_hash = active_b1->GetBlockHash();
    const uint256 b1_seed = PosSeedForChild(active_b1);
    const PosCommitteeSeats b1_comm = PosPublicCommitteeSeats(reg, b1_seed, 2);
    const CBlockHeader cert_on_b1 = SignPublicBitfieldCert(
        b1_hash, b1_seed, 2, active_b1->GetBlockTime() + 60, stakers[0], stakers, b1_comm, 3);

    svc.SetSteadyClockForTesting([&]() -> int64_t { return cap_clock; });
    svc.SeedStartupTip();
    svc.SetAutoWorkerDrainForTesting(false);
    // Evict b1_hash's active snapshot so worker evaluation enters MaybeCaptureDepthZeroTip(b1_hash)!
    svc.EvictActiveSnapshotForTesting(b1_hash);
    BOOST_REQUIRE(svc.SubmitCertificate(cert_on_b1, 2895) == PosCertOutcome::MissingSnapshot);

    // Arm the mid-capture off-chain transition on MaybeCaptureDepthZeroTip's NowSteadyMs() call!
    int clock_calls_in_step = 0;
    svc.SetSteadyClockForTesting([&]() -> int64_t {
        ++clock_calls_in_step;
        // RunWorkerStep calls NowSteadyMs() once (call #1), EvaluateAndScheduleWithParent calls NowSteadyMs() (call #2),
        // and MaybeCaptureDepthZeroTip calls NowSteadyMs() (call #3) AFTER LookupParentInfo saw b1 on_active!
        if (clock_calls_in_step == 3) {
            BlockValidationState inv_st;
            BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(inv_st, active_b1));
            {
                LOCK(cs_main);
                active_b1->nStatus &= ~BLOCK_FAILED_MASK;
                m_node.chainman->m_failed_blocks.erase(active_b1);
            }
            svc.NotifyBlocksRevived({b1_hash});
            RawElectionInputs g_raw;
            reg.CaptureRawElectionInputs(g_raw);
            auto g_snap = PosElectionSnapshot::Build(
                tip->GetBlockHash(), 0, tip->m_anchor_hash, seed1,
                PosComputeCertRulesId(Params().GetConsensus()), std::move(g_raw));
            svc.InjectActiveSnapshotForTesting(g_snap);
        }
        return cap_clock;
    });
    svc.StepWorkerTickForTesting();
    svc.FlushForTesting();
    // Must have fallen right through to provisional verification and delivered a provisional hold at height 2!
    BOOST_CHECK(svc.HasProvisionalPinAt(2, cap_clock));

    // Restore active_b1 cleanly.
    {
        BlockValidationState act_st;
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().ActivateBestChain(act_st));
    }
    svc.SetSteadyClockForTesting(nullptr);
    svc.SetAutoWorkerDrainForTesting(true);
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(get_certificate_skips_invalidated_avoids_spurious_disk_tokens_and_epoch_gates_full_member)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }
    int64_t clock_ms = 60000;
    svc.SetSteadyClockForTesting([&] { return clock_ms; });
    svc.SeedStartupTip();

    const CBlockIndex* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    const uint256 seed1 = PosSeedForChild(tip);
    const PosCommitteeSeats comm1 = PosPublicCommitteeSeats(reg, seed1, 1);

    // 1. GetCertificate MUST refuse to serve both tombstoned verified certs AND case_late (self_failed && !parent_failed)
    // verified certs whose tombstone was evicted!
    const CBlockHeader valid_cert = SignPublicBitfieldCert(
        tip->GetBlockHash(), seed1, 1, tip->GetBlockTime() + 60, stakers[0], stakers, comm1, 3);
    BOOST_REQUIRE(svc.SubmitCertificate(valid_cert, 2900) == PosCertOutcome::QueuedForVerification);
    svc.FlushForTesting();
    BOOST_REQUIRE(svc.GetCertificate(valid_cert.GetHash()).has_value());

    svc.NotifyBlockInvalidated(valid_cert.GetHash());
    BOOST_CHECK(!svc.GetCertificate(valid_cert.GetHash()).has_value());

    const CBlockHeader late_sf_cert = SignPublicBitfieldCert(
        tip->GetBlockHash(), seed1, 1, tip->GetBlockTime() + 75, stakers[1], stakers, comm1, 3);
    auto late_sf_idx = std::make_unique<CBlockIndex>(late_sf_cert);
    {
        LOCK(cs_main);
        late_sf_idx->pprev = const_cast<CBlockIndex*>(tip);
        late_sf_idx->nHeight = 1;
        late_sf_idx->nChainWork = tip->nChainWork;
        late_sf_idx->nStatus = BLOCK_VALID_TREE | BLOCK_FAILED_VALID;
        auto it = m_node.chainman->m_blockman.m_block_index.emplace(late_sf_cert.GetHash(), late_sf_idx.get()).first;
        late_sf_idx->phashBlock = &it->first;
        late_sf_idx->BuildSkip();
    }
    struct CleanupLateSf {
        ChainstateManager* cm;
        uint256 h;
        ~CleanupLateSf()
        {
            LOCK(cs_main);
            cm->m_blockman.m_block_index.erase(h);
        }
    } cleanup_late_sf{m_node.chainman.get(), late_sf_cert.GetHash()};

    BOOST_REQUIRE(svc.SubmitCertificate(late_sf_cert, 2901) == PosCertOutcome::QueuedForVerification);
    svc.FlushForTesting();
    BOOST_REQUIRE(svc.HasVerifiedCertForTesting(late_sf_cert.GetHash()));
    BOOST_CHECK(!svc.GetCertificate(late_sf_cert.GetHash()).has_value());

    // 2. GetCertificate MUST NOT burn disk-fallback tokens when no disk read occurs, and per-peer disk tokens
    // prevent one peer from starving another peer's disk fallback!
    PosSigningRecordResetForTesting();
    const std::vector<CKey> comm_keys{stakers[0].key, stakers[1].key, stakers[2].key, stakers[3].key};
    PosProduceResult res1;
    std::string err;
    PosProduceError ek = PosProduceError::NONE;
    BOOST_REQUIRE_MESSAGE(
        ProducePosBlock(*m_node.chainman, *m_node.mempool, Params(), stakers[0].key, comm_keys, res1, err, ek),
        err);
    CBlockIndex* b1_idx = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    BOOST_REQUIRE(b1_idx && b1_idx->nHeight == 1);
    const uint256 b1_hash = b1_idx->GetBlockHash();

    svc.ResetForTesting();
    svc.SetSteadyClockForTesting([&] { return clock_ms; });
    svc.SeedStartupTip();
    {
        LOCK(cs_main);
        if (!b1_idx->trimmed()) {
            (void)b1_idx->SetProofSolution(CScript());
        }
    }

    // Certified-marked connected CBlockIndex with empty untrimmed solution and NO BLOCK_HAVE_DATA (e.g. pruned body):
    const uint256 nodisk_hash = InsecureRand256();
    auto nodisk_idx = std::make_unique<CBlockIndex>(CBlockHeader{});
    {
        LOCK(cs_main);
        nodisk_idx->pprev = const_cast<CBlockIndex*>(tip);
        nodisk_idx->nHeight = 1;
        nodisk_idx->nChainWork = tip->nChainWork;
        nodisk_idx->nStatus = BLOCK_VALID_SCRIPTS; // PosIndexCertifies == true, untrimmed empty solution, NO BLOCK_HAVE_DATA!
        nodisk_idx->m_pos_countersigs = 4;
        nodisk_idx->m_pos_cert_known = true;
        nodisk_idx->m_pos_certified = true;
        auto it = m_node.chainman->m_blockman.m_block_index.emplace(nodisk_hash, nodisk_idx.get()).first;
        nodisk_idx->phashBlock = &it->first;
        nodisk_idx->BuildSkip();
    }
    struct CleanupNoDisk {
        ChainstateManager* cm;
        uint256 h;
        ~CleanupNoDisk()
        {
            LOCK(cs_main);
            cm->m_blockman.m_block_index.erase(h);
        }
    } cleanup_nodisk{m_node.chainman.get(), nodisk_hash};

    for (int i = 0; i < 10; ++i) {
        BOOST_CHECK(!svc.GetCertificate(nodisk_hash, 2910).has_value());
    }
    BOOST_CHECK_EQUAL(svc.GetCertDiskTokensForTesting(), PosCertificateService::GETCERT_DISK_BURST);
    BOOST_CHECK_EQUAL(svc.GetCertDiskTokensForTesting(2910), PosCertificateService::GETCERT_PEER_DISK_BURST);

    // Noisy peer 2911 hammers disk-fallback b1_hash 6 times at fixed clock_ms: peer 2911 is throttled after
    // GETCERT_PEER_DISK_BURST (2) reads, while honest peer 2912 STILL gets served immediately!
    int p2911_hits = 0;
    for (int i = 0; i < 6; ++i) {
        if (svc.GetCertificate(b1_hash, 2911).has_value()) ++p2911_hits;
    }
    BOOST_CHECK_EQUAL(p2911_hits, (int)PosCertificateService::GETCERT_PEER_DISK_BURST);
    BOOST_CHECK(!svc.GetCertificate(b1_hash, 2911).has_value());
    BOOST_CHECK(svc.GetCertificate(b1_hash, 2912).has_value());

    // 3. Full-member objective failure (PoP / decode / aggregate / VRF) after startup-epoch change MUST NOT
    // punish peers or insert a terminal ObjectiveInvalid verdict into the new epoch!
    svc.ResetForTesting();
    g_pos_public_committee = false;
    g_pos_committee_size = 2;
    svc.SeedStartupTip();
    svc.SetAutoWorkerDrainForTesting(false);

    int misbehaving_count = 0;
    svc.SetMisbehavingHookForTesting([&](NodeId, int, const std::string&) { ++misbehaving_count; });

    const CBlockIndex* cur_tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    const uint256 fm_seed = PosSeedForChild(cur_tip);
    CBlockHeader bad_fm = SignFullMemberCert(
        cur_tip->GetBlockHash(), fm_seed, cur_tip->nHeight + 1, cur_tip->GetBlockTime() + 60,
        stakers[0], {stakers[0], stakers[1]});
    {
        auto parsed_fm = ParsePosBlsSolution(bad_fm.proof.solution);
        BOOST_REQUIRE(parsed_fm.has_value());
        // Corrupt bls_pop so full-member BlsVerifyPossession fails objectively!
        parsed_fm->members[0].bls_pop[0] ^= 0x01;
        bad_fm.proof.solution = BuildPosBlsSolution(parsed_fm->leader_sig, parsed_fm->agg_sig, parsed_fm->members);
    }

    BOOST_REQUIRE(svc.SubmitCertificate(bad_fm, 2920) == PosCertOutcome::QueuedForVerification);
    svc.SetPreVerifyHookForTesting([&](const uint256& bh) {
        if (bh == bad_fm.GetHash()) {
            // Advance m_startup_epoch mid-execution before BlsVerifyPossession fails!
            svc.SeedStartupTip();
        }
    });
    svc.FlushForTesting();
    svc.SetPreVerifyHookForTesting(nullptr);

    BOOST_CHECK_EQUAL(misbehaving_count, 0);
    BOOST_CHECK_EQUAL(svc.GetStats().terminal_cache_entries, 0U);

    g_pos_public_committee = true;
    g_pos_committee_size = 4;
    svc.SetSteadyClockForTesting(nullptr);
    svc.SetAutoWorkerDrainForTesting(true);
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(active_snapshot_eviction_inflight_budget_and_infeasible_rival_preservation)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();
    svc.ResetForTesting();

    std::vector<TestStaker> real_stakers;
    for (int i = 0; i < 4; ++i) real_stakers.push_back(MakeStaker());
    for (int i = 0; i < 4; ++i) {
        reg.SetStake(real_stakers[i].pub, 100000 * COIN);
        reg.SetBls(real_stakers[i].pub, real_stakers[i].bls_pk);
    }

    auto make_large_raw = [&]() {
        RawElectionInputs raw;
        for (int i = 0; i < 4; ++i) {
            raw.weights[real_stakers[i].pub] = 100000 * COIN;
            raw.bls_keys[real_stakers[i].pub] = real_stakers[i].bls_pk;
        }
        for (int i = 0; i < 2496; ++i) {
            CKey k;
            k.MakeNewKey(true);
            raw.weights[k.GetPubKey()] = 10 * COIN;
            raw.bls_keys[k.GetPubKey()] = real_stakers[i % 4].bls_pk;
        }
        return raw;
    };

    const CBlockIndex* genesis = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Genesis());
    const uint256 rules_id = PosComputeCertRulesId(Params().GetConsensus());
    svc.SeedStartupTip();
    svc.SetAutoWorkerDrainForTesting(false);

    // 1. Create 18 rival parents + 1 active parent, fill rival+inflight close to 16 MiB (with 17 pinned rivals + 1 unpinned rival),
    // then submit an oversized/infeasible 19th rival snapshot: the 1 unpinned rival MUST NOT be pointlessly evicted!
    std::vector<std::unique_ptr<CBlockIndex>> rival_nodes;
    std::vector<uint256> rival_hashes;
    {
        LOCK(cs_main);
        for (int r = 0; r < 22; ++r) {
            const uint256 rh = InsecureRand256();
            auto p = std::make_unique<CBlockIndex>();
            p->pprev = const_cast<CBlockIndex*>(genesis);
            p->nHeight = 1;
            p->nTime = genesis->nTime + 50 + r;
            p->nStatus = BLOCK_VALID_TREE;
            auto it = m_node.chainman->m_blockman.m_block_index.emplace(rh, p.get()).first;
            p->phashBlock = &it->first;
            p->BuildSkip();
            rival_hashes.push_back(rh);
            rival_nodes.push_back(std::move(p));
        }
    }
    struct CleanupRv {
        ChainstateManager* cm;
        const std::vector<uint256>& hs;
        ~CleanupRv()
        {
            LOCK(cs_main);
            for (const uint256& h : hs) cm->m_blockman.m_block_index.erase(h);
        }
    } cleanup_rv{m_node.chainman.get(), rival_hashes};

    // Admit & pin rival snapshots until another ~0.85 MiB snapshot cannot fit:
    int pinned_count = 0;
    for (int r = 0; r < 20; ++r) {
        const uint256 r_seed = PosSeedForChild(rival_nodes[r].get());
        auto r_snap = PosElectionSnapshot::Build(rival_hashes[r], 1, uint256(), r_seed, rules_id, make_large_raw());
        const size_t before_rivals = svc.GetStats().rival_snapshots;
        svc.InjectRivalSnapshotForTesting(r_snap);
        if (svc.GetStats().rival_snapshots <= before_rivals) break;
        const CBlockHeader r_cert = SignPublicBitfieldCert(
            rival_hashes[r], r_seed, 2, rival_nodes[r]->GetBlockTime() + 60,
            real_stakers[0], real_stakers, r_snap->committee, r_snap->committee.members.size());
        BOOST_REQUIRE(svc.SubmitCertificate(r_cert, (NodeId)(3100 + r)) == PosCertOutcome::QueuedForVerification);
        ++pinned_count;
    }
    BOOST_REQUIRE_GT(pinned_count, 10);

    // Admit 1 tiny unpinned rival snapshot (~2 KiB) that fits in the remaining slack (< 0.85 MiB):
    RawElectionInputs small_raw;
    for (int i = 0; i < 4; ++i) {
        small_raw.weights[real_stakers[i].pub] = 100000 * COIN;
        small_raw.bls_keys[real_stakers[i].pub] = real_stakers[i].bls_pk;
    }
    const uint256 unpinned_hash = rival_hashes[20];
    const uint256 unpinned_seed = PosSeedForChild(rival_nodes[20].get());
    auto small_unpinned = PosElectionSnapshot::Build(
        unpinned_hash, 1, uint256(), unpinned_seed, rules_id, std::move(small_raw));
    svc.InjectRivalSnapshotForTesting(small_unpinned);
    const size_t rivals_with_unpinned = svc.GetStats().rival_snapshots;
    BOOST_CHECK_EQUAL(rivals_with_unpinned, (size_t)pinned_count + 1U);

    // Now inject an infeasible ~0.85 MiB rival snapshot (cannot fit even if small_unpinned were evicted!):
    // small_unpinned MUST remain preserved in m_rival_snapshots!
    auto infeasible_rival = PosElectionSnapshot::Build(
        rival_hashes[21], 1, uint256(), PosSeedForChild(rival_nodes[21].get()), rules_id, make_large_raw());
    svc.InjectRivalSnapshotForTesting(infeasible_rival);
    BOOST_CHECK_EQUAL(svc.GetStats().rival_snapshots, rivals_with_unpinned);
    BOOST_CHECK_LE(svc.GetStats().rival_snapshot_bytes, PosCertificateService::MAX_RIVAL_SNAPSHOT_BYTES);

    // 2. Active snapshot replacement while a queued job pins the old active snapshot MUST NOT push
    // rival_snapshot_bytes (rival + inflight_only) past MAX_RIVAL_SNAPSHOT_BYTES (16 MiB)!
    const uint256 g_seed = PosSeedForChild(genesis);
    auto big_active_1 = PosElectionSnapshot::Build(
        genesis->GetBlockHash(), 0, genesis->m_anchor_hash, g_seed, rules_id, make_large_raw());
    svc.InjectActiveSnapshotForTesting(big_active_1);
    const CBlockHeader active_job_cert = SignPublicBitfieldCert(
        genesis->GetBlockHash(), g_seed, 1, genesis->GetBlockTime() + 60,
        real_stakers[0], real_stakers, big_active_1->committee, big_active_1->committee.members.size());
    BOOST_REQUIRE(svc.SubmitCertificate(active_job_cert, 3199) == PosCertOutcome::QueuedForVerification);

    // Replace genesis's active snapshot with a fresh pointer big_active_2 while big_active_1 is pinned and rival budget is full:
    auto big_active_2 = PosElectionSnapshot::Build(
        genesis->GetBlockHash(), 0, genesis->m_anchor_hash, g_seed, rules_id, make_large_raw());
    svc.InjectActiveSnapshotForTesting(big_active_2);
    BOOST_CHECK_LE(svc.GetStats().rival_snapshot_bytes, PosCertificateService::MAX_RIVAL_SNAPSHOT_BYTES);

    for (int r = 0; r < 20; ++r) svc.NotifyPeerDisconnected((NodeId)(3100 + r));
    svc.NotifyPeerDisconnected(3199);
    svc.SetAutoWorkerDrainForTesting(true);
    svc.FlushForTesting();
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(per_peer_per_block_cap_never_evicts_other_peer_cert)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();
    svc.ResetForTesting();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }
    svc.SeedStartupTip();
    svc.SetAutoWorkerDrainForTesting(false);

    const CBlockIndex* genesis = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    BOOST_REQUIRE(genesis != nullptr);

    // Prepare an unindexed parent P so certs building on P enter m_pending as MissingParent.
    const uint256 parent_hash = InsecureRand256();
    auto parent_idx = std::make_unique<CBlockIndex>(CBlockHeader{});
    {
        LOCK(cs_main);
        parent_idx->pprev = const_cast<CBlockIndex*>(genesis);
        parent_idx->nHeight = 1;
        parent_idx->nTime = genesis->nTime + 45;
        parent_idx->nChainWork = genesis->nChainWork;
        parent_idx->nStatus = BLOCK_VALID_TREE;
        parent_idx->phashBlock = &parent_hash;
        parent_idx->BuildSkip();
    }
    const uint256 p_seed = PosSeedForChild(parent_idx.get());
    const PosCommitteeSeats p_comm = PosPublicCommitteeSeats(reg, p_seed, 2);

    // Honest cert H (3 of 4 seats) submitted by honest peer A (3301):
    const CBlockHeader honest_h = SignPublicBitfieldCert(
        parent_hash, p_seed, 2, parent_idx->GetBlockTime() + 60, stakers[0], stakers, p_comm, 3);
    const uint256 honest_cid = PosGossipContentId(honest_h);
    BOOST_REQUIRE(svc.SubmitCertificate(honest_h, 3301) == PosCertOutcome::MissingParent);
    BOOST_REQUIRE(svc.HasPendingContentForTesting(honest_cid));
    BOOST_CHECK_EQUAL(svc.PeerPendingCountForTesting(3301), 1U);

    auto parsed_h = ParsePosBlsBitfieldSolution(honest_h.proof.solution);
    BOOST_REQUIRE(parsed_h.has_value());

    // Explicit raw INT32_MAX seats push is rejected at cheap structure without touching peer A's pending H:
    {
        CBlockHeader raw_int32_max = honest_h;
        const uint256 fake_msg = InsecureRand256();
        auto fake_agg = BlsSign(stakers[0].bls_sk, Span<const unsigned char>(fake_msg.begin(), 32));
        BOOST_REQUIRE(fake_agg.has_value());
        raw_int32_max.proof.solution =
            CScript() << parsed_h->leader_sig << *fake_agg << parsed_h->bitfield << (int64_t)INT32_MAX;
        BOOST_CHECK(svc.SubmitCertificate(raw_int32_max, 3399) == PosCertOutcome::ObjectiveInvalid);
        BOOST_CHECK(svc.HasPendingContentForTesting(honest_cid));
    }

    // Two maximum-parseable-seats forgeries (seats = MAX_POS_PUBLIC_COMMITTEE_SIZE > honest_h's 3 seats)
    // for the EXACT same block_hash from attacker peer X (3399):
    auto make_peer_x_forgery = [&](int claimed_seats) {
        CBlockHeader forged = honest_h;
        const uint256 fake_msg = InsecureRand256();
        auto fake_agg = BlsSign(stakers[1].bls_sk, Span<const unsigned char>(fake_msg.begin(), 32));
        BOOST_REQUIRE(fake_agg.has_value());
        forged.proof.solution = BuildPosBlsBitfieldSolution(
            parsed_h->leader_sig, *fake_agg, parsed_h->bitfield, claimed_seats);
        BOOST_REQUIRE_EQUAL(forged.GetHash(), honest_h.GetHash());
        return forged;
    };

    const CBlockHeader forgery_1 = make_peer_x_forgery(MAX_POS_PUBLIC_COMMITTEE_SIZE);
    const CBlockHeader forgery_2 = make_peer_x_forgery(MAX_POS_PUBLIC_COMMITTEE_SIZE);
    const CBlockHeader forgery_3 = make_peer_x_forgery(MAX_POS_PUBLIC_COMMITTEE_SIZE);

    BOOST_CHECK(svc.SubmitCertificate(forgery_1, 3399) == PosCertOutcome::MissingParent);
    BOOST_CHECK(svc.SubmitCertificate(forgery_2, 3399) == PosCertOutcome::MissingParent);

    // Honest cert H from peer A MUST NOT be evicted by peer X's higher-claimed-seats forgeries!
    BOOST_CHECK(svc.HasPendingContentForTesting(honest_cid));
    BOOST_CHECK_EQUAL(svc.PeerPendingCountForTesting(3301), 1U);

    // Peer X's 3rd forgery for the same block_hash MUST respect peer X's own cap of 2:
    BOOST_CHECK(svc.SubmitCertificate(forgery_3, 3399) == PosCertOutcome::DroppedIneligibleOrCap);
    BOOST_CHECK_EQUAL(svc.PeerPendingCountForTesting(3399), 2U);
    BOOST_CHECK(svc.HasPendingContentForTesting(honest_cid));

    // Index parent P, inject P's authoritative snapshot, and wake: H MUST verify cleanly while peer X's
    // deterministically invalid claimed-seats forgeries are cleaned up!
    {
        LOCK(cs_main);
        auto it = m_node.chainman->m_blockman.m_block_index.emplace(parent_hash, parent_idx.get()).first;
        parent_idx->phashBlock = &it->first;
        parent_idx->BuildSkip();
    }
    struct CleanupParent {
        ChainstateManager* cm;
        uint256 h;
        ~CleanupParent()
        {
            LOCK(cs_main);
            cm->m_blockman.m_block_index.erase(h);
        }
    } cleanup_p{m_node.chainman.get(), parent_hash};

    svc.NotifyBlockIndexed(parent_hash);
    svc.SetAutoWorkerDrainForTesting(true);
    svc.FlushForTesting();

    // Before rival snapshot arrives, provisional pre-pairing erases peer X's deterministic-failure forgeries
    // without caching a verdict, while honest H establishes a provisional hold:
    BOOST_CHECK_EQUAL(svc.PeerPendingCountForTesting(3399), 0U);
    BOOST_CHECK(svc.HasProvisionalPinAt(2));

    RawElectionInputs raw_p;
    reg.CaptureRawElectionInputs(raw_p);
    auto snap_p = PosElectionSnapshot::Build(
        parent_hash, 1, uint256(), p_seed, PosComputeCertRulesId(Params().GetConsensus()), std::move(raw_p));
    svc.InjectRivalSnapshotForTesting(snap_p);
    svc.FlushForTesting();

    BOOST_CHECK(svc.HasVerifiedCertForTesting(honest_h.GetHash()));
    const std::optional<CBlockHeader> got_h = svc.GetCertificate(honest_h.GetHash());
    BOOST_CHECK(got_h.has_value());
    if (got_h) {
        BOOST_CHECK(got_h->proof.solution == honest_h.proof.solution);
    }

    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(seed_startup_tip_mismatch_fallback_respects_leaf_lock_and_protected_tip_precheck)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();
    svc.ResetForTesting();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100000 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }
    // 2,000 BLS-registered stakers make PosElectionSnapshot::Build take ~2-4 ms outside cs_main,
    // plus 22,000 config-only entries make a single ParticipantsBefore hold StakeRegistry::m_mutex for ~15-25 ms.
    for (int i = 0; i < 24000; ++i) {
        CKey k;
        k.MakeNewKey(true);
        reg.SetStake(k.GetPubKey(), 20 * COIN);
        if (i < 2000) {
            reg.SetBls(k.GetPubKey(), stakers[i % 4].bls_pk);
        }
    }

    // 1. SeedStartupTip 4-attempt tip-mismatch fallback MUST capture fallback_raw BEFORE locking
    // PosCertificateService::m_mutex (never acquiring StakeRegistry::m_mutex while m_mutex is held).
    CKey bump_key;
    bump_key.MakeNewKey(true);
    const CPubKey bump_pub = bump_key.GetPubKey();
    std::atomic<uint64_t> next_bump_weight{30 * COIN};

    bool fallback_hit = false;
    bool leaf_lock_breached = false;
    for (int trial = 0; trial < 8 && (!fallback_hit || !leaf_lock_breached); ++trial) {
        svc.ResetForTesting();
        svc.SetAutoWorkerDrainForTesting(false);

        std::atomic<bool> stop_threads{false};
        std::atomic<bool> stake_lock_held{false};
        std::atomic<bool> trial_breach{false};

        std::thread stake_holder([&] {
            while (!stop_threads.load(std::memory_order_relaxed)) {
                reg.SetStake(bump_pub, next_bump_weight.fetch_add(COIN, std::memory_order_relaxed));
                stake_lock_held.store(true, std::memory_order_release);
                (void)reg.ParticipantsBefore(stakers[0].pub, 1);
                stake_lock_held.store(false, std::memory_order_release);
                std::this_thread::sleep_for(std::chrono::microseconds(60));
                reg.SetStake(bump_pub, next_bump_weight.fetch_add(COIN, std::memory_order_relaxed));
            }
        });

        std::thread leaf_probe([&] {
            while (!stop_threads.load(std::memory_order_relaxed)) {
                if (stake_lock_held.load(std::memory_order_acquire)) {
                    const auto t0 = std::chrono::steady_clock::now();
                    (void)svc.IsRunning();
                    const bool still_holding_stake = stake_lock_held.load(std::memory_order_acquire);
                    const auto elapsed_us =
                        std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - t0)
                            .count();
                    // If PosCertificateService::m_mutex blocked for >= 1500 us across a StakeRegistry::m_mutex
                    // hold and only unblocked once StakeRegistry::m_mutex released, SeedStartupTip held m_mutex
                    // while waiting on StakeRegistry::m_mutex!
                    if (elapsed_us >= 1500 && !still_holding_stake) {
                        trial_breach.store(true, std::memory_order_release);
                    }
                }
                std::this_thread::sleep_for(std::chrono::microseconds(200));
            }
        });

        while (!stake_lock_held.load(std::memory_order_acquire)) {
            std::this_thread::sleep_for(std::chrono::microseconds(100));
        }
        svc.SeedStartupTip();

        stop_threads.store(true, std::memory_order_release);
        stake_holder.join();
        leaf_probe.join();

        if (trial_breach.load(std::memory_order_acquire)) {
            leaf_lock_breached = true;
        }
        if (svc.IsStartupReady() && svc.GetStats().active_snapshots == 0U) {
            fallback_hit = true;
        }
        // Once fallback_hit is confirmed and no breach occurred, one clean pass suffices!
        if (fallback_hit && !leaf_lock_breached && trial >= 1) {
            break;
        }
    }

    BOOST_CHECK(fallback_hit);
    BOOST_CHECK(!leaf_lock_breached);
    svc.SetAutoWorkerDrainForTesting(true);
    svc.FlushForTesting();
    BOOST_CHECK_EQUAL(svc.GetStats().active_snapshots, 1U);

    // 2. StoreActiveSnapshotLocked feasibility pre-check with m_executing_snapshot & provisional cancellation requeue:
    reg.Clear();
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100000 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }
    auto make_big_raw = [&]() {
        RawElectionInputs raw;
        for (int i = 0; i < 4; ++i) {
            raw.weights[stakers[i].pub] = 100000 * COIN;
            raw.bls_keys[stakers[i].pub] = stakers[i].bls_pk;
        }
        for (int i = 0; i < 2496; ++i) {
            CKey k;
            k.MakeNewKey(true);
            raw.weights[k.GetPubKey()] = 1 * COIN; // sub-minimum stake: occupies full map RAM without shifting committee
            raw.bls_keys[k.GetPubKey()] = stakers[i % 4].bls_pk;
        }
        return raw;
    };

    svc.ResetForTesting();
    int64_t clock_ms = 80000;
    svc.SetSteadyClockForTesting([&] { return clock_ms; });
    svc.SeedStartupTip();
    svc.SetAutoWorkerDrainForTesting(false);

    const CBlockIndex* genesis = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Genesis());
    const uint256 rules_id = PosComputeCertRulesId(Params().GetConsensus());
    const uint256 g_seed = PosSeedForChild(genesis);

    std::vector<std::unique_ptr<CBlockIndex>> rival_nodes;
    std::vector<uint256> rival_hashes;
    {
        LOCK(cs_main);
        for (int r = 0; r < 21; ++r) {
            const uint256 rh = InsecureRand256();
            auto p = std::make_unique<CBlockIndex>(CBlockHeader{});
            p->pprev = const_cast<CBlockIndex*>(genesis);
            p->nHeight = 1;
            p->nTime = genesis->nTime + 50 + r;
            p->nChainWork = genesis->nChainWork;
            p->nStatus = BLOCK_VALID_TREE;
            auto it = m_node.chainman->m_blockman.m_block_index.emplace(rh, p.get()).first;
            p->phashBlock = &it->first;
            p->BuildSkip();
            rival_hashes.push_back(rh);
            rival_nodes.push_back(std::move(p));
        }
    }
    struct CleanupRivals {
        ChainstateManager* cm;
        const std::vector<uint256>& hs;
        ~CleanupRivals()
        {
            LOCK(cs_main);
            for (const uint256& h : hs) cm->m_blockman.m_block_index.erase(h);
        }
    } cleanup_rivals{m_node.chainman.get(), rival_hashes};

    // Pin rival snapshots up to ~15.5 MiB (< 16 MiB, so 1 more ~0.85 MiB orphan active snapshot exceeds 16 MiB!):
    int pinned_rivals = 0;
    for (int r = 0; r < 20; ++r) {
        const uint256 r_seed = PosSeedForChild(rival_nodes[r].get());
        auto r_snap = PosElectionSnapshot::Build(rival_hashes[r], 1, uint256(), r_seed, rules_id, make_big_raw());
        const size_t before = svc.GetStats().rival_snapshots;
        svc.InjectRivalSnapshotForTesting(r_snap);
        if (svc.GetStats().rival_snapshots <= before) break;
        const CBlockHeader r_cert = SignPublicBitfieldCert(
            rival_hashes[r], r_seed, 2, rival_nodes[r]->GetBlockTime() + 60,
            stakers[0], stakers, r_snap->committee, r_snap->committee.members.size());
        BOOST_REQUIRE(svc.SubmitCertificate(r_cert, (NodeId)(3400 + r)) == PosCertOutcome::QueuedForVerification);
        ++pinned_rivals;
    }
    BOOST_REQUIRE_GT(pinned_rivals, 10);

    // Inject big active snapshot for genesis (protected tip), and queue a provisional job on rival_nodes[20]
    // (which has NO rival snapshot, so its provisional job pins genesis's big active snapshot!):
    auto big_tip_1 = PosElectionSnapshot::Build(
        genesis->GetBlockHash(), 0, genesis->m_anchor_hash, g_seed, rules_id, make_big_raw());
    svc.InjectActiveSnapshotForTesting(big_tip_1);

    const uint256 prov_parent_hash = rival_hashes[20];
    const uint256 prov_seed = PosSeedForChild(rival_nodes[20].get());
    const PosCommitteeSeats prov_comm = big_tip_1->EvaluateForChild(2, prov_seed).committee;
    const CBlockHeader prov_cert = SignPublicBitfieldCert(
        prov_parent_hash, prov_seed, 2, rival_nodes[20]->GetBlockTime() + 60,
        stakers[0], stakers, prov_comm, 3);
    BOOST_REQUIRE(svc.SubmitCertificate(prov_cert, 3490) == PosCertOutcome::MissingSnapshot);
    svc.StepWorkerTickForTesting(); // Pops 1 rival job on 3400 AND promotes prov_cert into 3490's queued jobs pinning big_tip_1!
    BOOST_REQUIRE(svc.HasPendingContentForTesting(PosGossipContentId(prov_cert)));

    // Replace genesis's protected-tip active snapshot with big_tip_2 while big_tip_1 is pinned ONLY by queued prov_cert:
    // StoreActiveSnapshotLocked cancels queued prov_cert to stay within 16 MiB AND must requeue prov_cert so it is NOT stranded!
    auto big_tip_2 = PosElectionSnapshot::Build(
        genesis->GetBlockHash(), 0, genesis->m_anchor_hash, g_seed, rules_id, make_big_raw());
    svc.InjectActiveSnapshotForTesting(big_tip_2);
    BOOST_CHECK_LE(svc.GetStats().rival_snapshot_bytes, PosCertificateService::MAX_RIVAL_SNAPSHOT_BYTES);

    // Disconnect the rival-pinning peers and flush WITHOUT advancing clock to 120s TTL:
    // prov_cert MUST verify provisionally and pin height 2!
    for (int r = 0; r < pinned_rivals; ++r) svc.NotifyPeerDisconnected((NodeId)(3400 + r));
    clock_ms += PosCertificateService::READY_TICK_MS;
    svc.SetAutoWorkerDrainForTesting(true);
    svc.FlushForTesting();
    BOOST_CHECK(svc.HasProvisionalPinAt(2, clock_ms));

    svc.SetSteadyClockForTesting(nullptr);
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(pos_upgrade_certificate_refuses_unmarked_descendant_of_failed_ancestor)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();
    svc.ResetForTesting();
    PosSigningRecordResetForTesting();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }
    const std::vector<CKey> all_comm_keys{stakers[0].key, stakers[1].key, stakers[2].key, stakers[3].key};

    // 1. Produce block B1 at height 1 on genesis, then build a 1-of-4 sub-quorum stall-escape child B2 at height 2
    // plus a 4-of-4 fuller header B2_fuller_hdr:
    g_con_bitcoin_anchor = false;
    PosProduceResult res_b1;
    std::string err;
    PosProduceError ek = PosProduceError::NONE;
    BOOST_REQUIRE_MESSAGE(
        ProducePosBlock(*m_node.chainman, *m_node.mempool, Params(), stakers[0].key, all_comm_keys, res_b1, err, ek),
        err);
    CBlockIndex* b1_idx = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    BOOST_REQUIRE(b1_idx && b1_idx->nHeight == 1);

    const uint256 seed_b2 = PosSeedForChild(b1_idx);
    const std::vector<CPubKey> sched_b2 = PosSchedule(reg, seed_b2);
    const TestStaker* leader_b2 = nullptr;
    for (const TestStaker& s : stakers) {
        if (s.pub == sched_b2[0]) {
            leader_b2 = &s;
            break;
        }
    }
    BOOST_REQUIRE(leader_b2 != nullptr);

    auto vrf_b2 = VrfProve(leader_b2->key, Span<const unsigned char>(seed_b2.begin(), 32));
    BOOST_REQUIRE(vrf_b2.has_value());
    std::vector<CScript> vrf_comm_b2{BuildPosVrfCommitment(*vrf_b2)};
    auto tmpl_b2 = node::BlockAssembler(m_node.chainman->ActiveChainstate(), *m_node.mempool, Params())
                       .CreateNewBlock(PosLeaderFeeScript(leader_b2->pub), std::chrono::seconds(0), nullptr,
                                       &vrf_comm_b2, &leader_b2->pub, &*vrf_b2, nullptr);
    BOOST_REQUIRE(tmpl_b2 != nullptr);
    CBlock b2_sub_blk = tmpl_b2->block;
    b2_sub_blk.nTime = std::max<uint32_t>(b2_sub_blk.nTime, b1_idx->GetBlockTime() + 120);
    b2_sub_blk.m_anchor_height = b1_idx->m_anchor_height + POS_ESCAPING_STALL_ANCHOR_GAP;
    b2_sub_blk.m_anchor_hash = InsecureRand256();
    {
        LOCK(cs_main);
        unsigned int extra_nonce = 0;
        node::IncrementExtraNonce(&b2_sub_blk, b1_idx, extra_nonce);
    }

    g_con_bitcoin_anchor = true;
    g_validate_anchor = false;
    std::map<CPubKey, std::vector<unsigned char>> sk_by_pub;
    for (const TestStaker& s : stakers) sk_by_pub[s.pub] = s.bls_sk;
    const PosCommitteeSeats comm_b2 = PosPublicCommitteeSeats(reg, seed_b2, 2);
    const uint256 b2_hash = b2_sub_blk.GetHash();
    std::vector<unsigned char> lsig_b2;
    BOOST_REQUIRE(leader_b2->key.Sign(b2_hash, lsig_b2));
    {
        auto s0 = BlsSign(sk_by_pub[comm_b2.members[0]], Span<const unsigned char>(b2_hash.begin(), 32));
        std::vector<unsigned char> bf1;
        PosBitfieldSet(bf1, 0);
        b2_sub_blk.proof.solution = BuildPosBlsBitfieldSolution(lsig_b2, *s0, bf1, comm_b2.seats[0]);
    }
    CBlockHeader b2_full4_hdr = b2_sub_blk.GetBlockHeader();
    {
        std::vector<std::vector<unsigned char>> sigs4;
        std::vector<unsigned char> bf4;
        int seats4 = 0;
        for (size_t i = 0; i < comm_b2.members.size(); ++i) {
            sigs4.push_back(*BlsSign(sk_by_pub[comm_b2.members[i]], Span<const unsigned char>(b2_hash.begin(), 32)));
            PosBitfieldSet(bf4, i);
            seats4 += comm_b2.seats[i];
        }
        b2_full4_hdr.proof.solution = BuildPosBlsBitfieldSolution(lsig_b2, *BlsAggregate(sigs4), bf4, seats4);
    }
    g_con_bitcoin_anchor = false;

    // Move B1 onto an off-active side branch FIRST by building a longer active chain R1 -> R2 -> R3 on genesis
    // and clearing B1's temporary failure flag, THEN accept B2 onto off-active B1 (storing B2 on disk with
    // BLOCK_HAVE_DATA and 1-of-4 countersigs without connecting it to ActiveChain), and THEN call InvalidateBlock(B1)
    // while B1 -> B2 is off-active (which marks ONLY B1 with BLOCK_FAILED_VALID, leaving side-branch child B2 unmarked!):
    {
        BlockValidationState st;
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(st, b1_idx));
    }
    g_con_bitcoin_anchor = false;
    PosSigningRecordResetForTesting();
    for (int h = 1; h <= 3; ++h) {
        PosProduceResult r;
        BOOST_REQUIRE_MESSAGE(
            ProducePosBlock(*m_node.chainman, *m_node.mempool, Params(), stakers[h % 4].key, all_comm_keys, r, err, ek),
            err);
    }
    {
        LOCK(cs_main);
        m_node.chainman->ActiveChainstate().ResetBlockFailureFlags(b1_idx);
    }

    g_con_bitcoin_anchor = true;
    g_validate_anchor = false;
    bool new_blk = false;
    BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(Params(), std::make_shared<const CBlock>(b2_sub_blk), true, &new_blk));
    CBlockIndex* b2_idx = WITH_LOCK(cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(b2_hash));
    BOOST_REQUIRE(b2_idx != nullptr);
    BOOST_REQUIRE_EQUAL(WITH_LOCK(cs_main, return b2_idx->m_pos_countersigs), 1U);
    BOOST_REQUIRE(!WITH_LOCK(cs_main, return b2_idx->PosCarriesQuorum()));

    // Before invalidating B1, verify B2 IS upgradable (control check: PosCertificateIsFuller == true):
    BOOST_REQUIRE(PosCertificateIsFuller(*m_node.chainman, b2_full4_hdr));

    // Now invalidate off-active B1 -> marks ONLY B1 with BLOCK_FAILED_VALID, leaving side-branch child B2 unmarked!
    {
        BlockValidationState st;
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(st, b1_idx));
    }
    {
        LOCK(cs_main);
        BOOST_REQUIRE(!m_node.chainman->ActiveChain().Contains(b1_idx));
        BOOST_REQUIRE((b1_idx->nStatus & BLOCK_FAILED_VALID) != 0);
        // B2 itself carries NO BLOCK_FAILED_MASK flag!
        BOOST_REQUIRE_EQUAL(b2_idx->nStatus & BLOCK_FAILED_MASK, 0U);
        BOOST_REQUIRE((b2_idx->nStatus & BLOCK_HAVE_DATA) != 0);
    }

    // PosCertificateIsFuller and PosUpgradeCertificate MUST refuse upgrading B2 while ancestor B1 is failed!
    BOOST_CHECK(!PosCertificateIsFuller(*m_node.chainman, b2_full4_hdr));
    BOOST_CHECK(!PosUpgradeCertificate(*m_node.chainman, b2_full4_hdr));
    BOOST_CHECK_EQUAL(WITH_LOCK(cs_main, return b2_idx->m_pos_countersigs), 1U);

    // 2. AcceptBlock upgrade check: when a 4-of-4 certificate was verified FIRST and a 1-of-4 sub-quorum stall-escape
    // block body arrives SECOND, AcceptBlock MUST NOT re-announce the weaker 1-of-4 header after PosUpgradeCertificate!
    g_con_bitcoin_anchor = false;
    CBlockIndex* tip3 = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    BOOST_REQUIRE(tip3 && tip3->nHeight == 3);
    const uint256 seed_h4 = PosSeedForChild(tip3);
    const std::vector<CPubKey> sched_h4 = PosSchedule(reg, seed_h4);
    const TestStaker* leader_h4 = nullptr;
    for (const TestStaker& s : stakers) {
        if (s.pub == sched_h4[0]) {
            leader_h4 = &s;
            break;
        }
    }
    BOOST_REQUIRE(leader_h4 != nullptr);

    auto vrf_h4 = VrfProve(leader_h4->key, Span<const unsigned char>(seed_h4.begin(), 32));
    BOOST_REQUIRE(vrf_h4.has_value());
    std::vector<CScript> vrf_comm_h4{BuildPosVrfCommitment(*vrf_h4)};
    auto tmpl_h4 = node::BlockAssembler(m_node.chainman->ActiveChainstate(), *m_node.mempool, Params())
                       .CreateNewBlock(PosLeaderFeeScript(leader_h4->pub), std::chrono::seconds(0), nullptr,
                                       &vrf_comm_h4, &leader_h4->pub, &*vrf_h4, nullptr);
    BOOST_REQUIRE(tmpl_h4 != nullptr);
    CBlock h4_sub_blk = tmpl_h4->block;
    h4_sub_blk.nTime = std::max<uint32_t>(h4_sub_blk.nTime, tip3->GetBlockTime() + 120);
    h4_sub_blk.m_anchor_height = tip3->m_anchor_height + POS_ESCAPING_STALL_ANCHOR_GAP;
    h4_sub_blk.m_anchor_hash = InsecureRand256();
    {
        LOCK(cs_main);
        unsigned int extra_nonce = 0;
        node::IncrementExtraNonce(&h4_sub_blk, tip3, extra_nonce);
    }
    g_con_bitcoin_anchor = true;
    g_validate_anchor = false;
    const PosCommitteeSeats comm_h4 = PosPublicCommitteeSeats(reg, seed_h4, 4);
    const uint256 h4_hash = h4_sub_blk.GetHash();
    std::vector<unsigned char> lsig_h4;
    BOOST_REQUIRE(leader_h4->key.Sign(h4_hash, lsig_h4));
    {
        auto s0 = BlsSign(sk_by_pub[comm_h4.members[0]], Span<const unsigned char>(h4_hash.begin(), 32));
        std::vector<unsigned char> bf1;
        PosBitfieldSet(bf1, 0);
        h4_sub_blk.proof.solution = BuildPosBlsBitfieldSolution(lsig_h4, *s0, bf1, comm_h4.seats[0]);
    }
    CBlockHeader h4_full4_hdr = h4_sub_blk.GetBlockHeader();
    {
        std::vector<std::vector<unsigned char>> sigs4;
        std::vector<unsigned char> bf4;
        int seats4 = 0;
        for (size_t i = 0; i < comm_h4.members.size(); ++i) {
            sigs4.push_back(*BlsSign(sk_by_pub[comm_h4.members[i]], Span<const unsigned char>(h4_hash.begin(), 32)));
            PosBitfieldSet(bf4, i);
            seats4 += comm_h4.seats[i];
        }
        h4_full4_hdr.proof.solution = BuildPosBlsBitfieldSolution(lsig_h4, *BlsAggregate(sigs4), bf4, seats4);
    }

    svc.SeedStartupTip();
    BOOST_REQUIRE(svc.SubmitCertificate(h4_full4_hdr, 3499) == PosCertOutcome::QueuedForVerification);
    svc.FlushForTesting();
    BOOST_REQUIRE(svc.HasVerifiedCertForTesting(h4_hash));

    struct RelayCapture final : public CValidationInterface {
        uint256 target;
        std::vector<CBlockHeader> relayed;
        explicit RelayCapture(const uint256& t) : target(t) {}
        void PosCertificateToRelay(const CBlockHeader& header) override
        {
            if (header.GetHash() == target) relayed.push_back(header);
        }
    };
    auto cap = std::make_shared<RelayCapture>(h4_hash);
    RegisterSharedValidationInterface(cap);
    BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(Params(), std::make_shared<const CBlock>(h4_sub_blk), true, &new_blk));
    UnregisterSharedValidationInterface(cap);

    BOOST_CHECK_EQUAL(cap->relayed.size(), 1U);
    if (!cap->relayed.empty()) {
        BOOST_CHECK(cap->relayed[0].proof.solution == h4_full4_hdr.proof.solution);
    }

    g_con_bitcoin_anchor = false;
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(terminal_only_note_local_cert_cancels_queued_and_blocks_executing_provisional)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();
    svc.ResetForTesting();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }
    int64_t clock_ms = 90000;
    svc.SetSteadyClockForTesting([&] { return clock_ms; });
    svc.SeedStartupTip();
    svc.SetAutoWorkerDrainForTesting(false);

    const CBlockIndex* genesis = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Genesis());
    const uint256 g_seed = PosSeedForChild(genesis);
    const PosCommitteeSeats g_comm = PosPublicCommitteeSeats(reg, g_seed, 1);

    // Fill all MAX_VERIFIED_CERTS (256) slots at protected height 1 (tip + 1 when active_tip_height = 0):
    for (size_t i = 0; i < PosCertificateService::MAX_VERIFIED_CERTS; ++i) {
        const CBlockHeader fill_hdr = SignPublicBitfieldCert(
            genesis->GetBlockHash(), g_seed, 1, genesis->GetBlockTime() + 100 + (uint32_t)i,
            stakers[i % 4], stakers, g_comm, 3);
        svc.NoteLocalCertificate(fill_hdr, /*height=*/1, /*signer_count=*/3, /*active_tip_height=*/0);
    }
    BOOST_REQUIRE_EQUAL(svc.GetStats().verified_certs, PosCertificateService::MAX_VERIFIED_CERTS);

    const uint256 rival_p_hash = InsecureRand256();
    auto rival_p = std::make_unique<CBlockIndex>(CBlockHeader{});
    {
        LOCK(cs_main);
        rival_p->pprev = const_cast<CBlockIndex*>(genesis);
        rival_p->nHeight = 1;
        rival_p->nTime = genesis->nTime + 50;
        rival_p->nChainWork = genesis->nChainWork;
        rival_p->nStatus = BLOCK_VALID_TREE;
        auto it = m_node.chainman->m_blockman.m_block_index.emplace(rival_p_hash, rival_p.get()).first;
        rival_p->phashBlock = &it->first;
        rival_p->BuildSkip();
    }
    struct CleanupRp {
        ChainstateManager* cm;
        uint256 h;
        ~CleanupRp()
        {
            LOCK(cs_main);
            cm->m_blockman.m_block_index.erase(h);
        }
    } cleanup_rp{m_node.chainman.get(), rival_p_hash};

    const uint256 r_seed = PosSeedForChild(rival_p.get());
    const PosCommitteeSeats r_comm = PosPublicCommitteeSeats(reg, r_seed, 2);

    // 1. Queued provisional job at height 2 (> tip + 1): NoteLocalCertificate records VerifiedQuorum in
    // m_terminal_cache ONLY (m_verified_certs stays full at 256 height-1 entries) and MUST still cancel
    // the queued provisional job immediately!
    const CBlockHeader prov_h2_3 = SignPublicBitfieldCert(
        rival_p_hash, r_seed, 2, rival_p->GetBlockTime() + 60, stakers[0], stakers, r_comm, 3);
    const CBlockHeader local_h2_4 = SignPublicBitfieldCert(
        rival_p_hash, r_seed, 2, rival_p->GetBlockTime() + 60, stakers[0], stakers, r_comm, 4);
    BOOST_REQUIRE_EQUAL(prov_h2_3.GetHash(), local_h2_4.GetHash());

    BOOST_REQUIRE(svc.SubmitCertificate(prov_h2_3, 3501) == PosCertOutcome::MissingSnapshot);
    const CBlockHeader filler_job = SignPublicBitfieldCert(
        genesis->GetBlockHash(), g_seed, 1, genesis->GetBlockTime() + 900, stakers[1], stakers, g_comm, 3);
    BOOST_REQUIRE(svc.SubmitCertificate(filler_job, 3502) == PosCertOutcome::QueuedForVerification);
    svc.StepWorkerTickForTesting(); // Executes filler_job on 3502 and leaves prov_h2_3 queued in m_inflight on 3501!
    BOOST_REQUIRE_EQUAL(svc.GetStats().inflight_entries, 1U);

    svc.NoteLocalCertificate(local_h2_4, /*height=*/2, /*signer_count=*/4, /*active_tip_height=*/0);
    BOOST_REQUIRE(!svc.HasVerifiedCertForTesting(local_h2_4.GetHash())); // Terminal-only!
    BOOST_CHECK_EQUAL(svc.GetStats().inflight_entries, 0U);

    // 2. Already-executing provisional job at height 2 when terminal-only NoteLocalCertificate runs right
    // before DeliverProvisionalQuorum (even with a distinct content_id for the same block_hash!) MUST NOT
    // create a provisional entry or height pin!
    clock_ms += PosCertificateService::READY_TICK_MS;
    const CBlockHeader prov_exec_3 = SignPublicBitfieldCert(
        rival_p_hash, r_seed, 2, rival_p->GetBlockTime() + 120, stakers[2], stakers, r_comm, 3);
    const CBlockHeader local_exec_4 = SignPublicBitfieldCert(
        rival_p_hash, r_seed, 2, rival_p->GetBlockTime() + 120, stakers[2], stakers, r_comm, 4);
    BOOST_REQUIRE_EQUAL(prov_exec_3.GetHash(), local_exec_4.GetHash());

    svc.SetPreDeliveryHookForTesting([&](const uint256& bh) {
        if (bh == prov_exec_3.GetHash()) {
            svc.NoteLocalCertificate(local_exec_4, /*height=*/2, /*signer_count=*/4, /*active_tip_height=*/0);
        }
    });
    BOOST_REQUIRE(svc.SubmitCertificate(prov_exec_3, 3503) == PosCertOutcome::MissingSnapshot);
    svc.SetAutoWorkerDrainForTesting(true);
    svc.FlushForTesting();
    svc.SetPreDeliveryHookForTesting(nullptr);

    BOOST_REQUIRE(!svc.HasVerifiedCertForTesting(local_exec_4.GetHash())); // Still terminal-only!
    BOOST_CHECK(!svc.HasProvisionalPinAt(2, clock_ms));
    BOOST_CHECK_EQUAL(svc.GetStats().provisional_holds, 0U);

    svc.SetSteadyClockForTesting(nullptr);
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(producer_remember_recent_cert_refuses_downgrade_against_certified)
{
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }

    const CBlockIndex* genesis = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Genesis());
    const uint256 seed2 = PosSeedForChild(genesis);
    const PosCommitteeSeats comm2 = PosPublicCommitteeSeats(reg, seed2, 2);

    const CBlockHeader fuller_4 = SignPublicBitfieldCert(
        genesis->GetBlockHash(), seed2, 2, genesis->GetBlockTime() + 60, stakers[0], stakers, comm2, 4);
    const CBlockHeader weaker_3 = SignPublicBitfieldCert(
        genesis->GetBlockHash(), seed2, 2, genesis->GetBlockTime() + 60, stakers[0], stakers, comm2, 3);
    const uint256 target_hash = fuller_4.GetHash();
    BOOST_REQUIRE_EQUAL(target_hash, weaker_3.GetHash());

    PosProducer producer(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});

    // 1. Record fuller_4 into BOTH m_certified and m_recent_certs:
    producer.RecordCertifiedForTesting(fuller_4, /*height=*/2, /*active_tip_height=*/2);
    BOOST_REQUIRE(producer.HasCertifiedForTesting(target_hash));
    BOOST_REQUIRE(producer.GetCertificate(target_hash).has_value());
    BOOST_CHECK(producer.GetCertificate(target_hash)->proof.solution == fuller_4.proof.solution);

    // 2. Evict fuller_4 (height 2) from m_recent_certs ONLY by inserting POS_MAX_CACHED_CERTS (100)
    // assembled entries across heights 3..9 with active_tip_height = 10, leaving m_certified untouched:
    for (size_t i = 0; i < PosProducer::POS_MAX_CACHED_CERTS; ++i) {
        const int h = 3 + (int)(i / 15); // at most 15 per height (< POS_MAX_CERTS_PER_HEIGHT = 16)
        const PosCommitteeSeats ch_comm = PosPublicCommitteeSeats(reg, seed2, h);
        const CBlockHeader filler = SignPublicBitfieldCert(
            genesis->GetBlockHash(), seed2, h, genesis->GetBlockTime() + 500 + (uint32_t)i,
            stakers[i % 4], stakers, ch_comm, 3);
        producer.RememberRecentCertForTesting(filler, h, /*active_tip_height=*/10);
    }
    BOOST_REQUIRE(producer.HasCertifiedForTesting(target_hash));
    BOOST_REQUIRE(!producer.HasRecentCertForTesting(target_hash));
    BOOST_REQUIRE(producer.GetCertificate(target_hash).has_value());
    BOOST_CHECK(producer.GetCertificate(target_hash)->proof.solution == fuller_4.proof.solution);

    // 3. Now attempt to insert weaker_3 (3 < 4 signers!) at height 2 with active_tip_height = 1
    // (where height 9 > active_tip_height + 1 WOULD be evictable in m_recent_certs):
    // RememberRecentCertLocked MUST refuse weaker_3 because fuller_4 is still in m_certified!
    producer.RememberRecentCertForTesting(weaker_3, /*height=*/2, /*active_tip_height=*/1);
    BOOST_CHECK(!producer.HasRecentCertForTesting(target_hash));
    BOOST_CHECK(producer.GetCertificate(target_hash)->proof.solution == fuller_4.proof.solution);
    producer.RecordCertifiedForTesting(weaker_3, /*height=*/2, /*active_tip_height=*/1);
    BOOST_CHECK(!producer.HasRecentCertForTesting(target_hash));
    BOOST_CHECK(producer.GetCertificate(target_hash)->proof.solution == fuller_4.proof.solution);

    // Equal-strength fuller_4 IS permitted back into m_recent_certs under the exact same height/tip parameters:
    producer.RememberRecentCertForTesting(fuller_4, /*height=*/2, /*active_tip_height=*/1);
    BOOST_CHECK(producer.HasRecentCertForTesting(target_hash));
    BOOST_REQUIRE(producer.GetCertificate(target_hash).has_value());
    BOOST_CHECK(producer.GetCertificate(target_hash)->proof.solution == fuller_4.proof.solution);
    BOOST_CHECK(producer.CheckCertCacheConsistencyForTesting());
}

BOOST_AUTO_TEST_CASE(multi_announcer_fair_dedup_cap_and_richest_announcer_saturation)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();
    svc.ResetForTesting();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }

    int64_t clock_ms = 110000;
    svc.SetSteadyClockForTesting([&] { return clock_ms; });
    svc.SeedStartupTip();
    svc.SetAutoWorkerDrainForTesting(false);

    const CBlockIndex* genesis = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Genesis());
    const uint256 g_seed = PosSeedForChild(genesis);
    const PosCommitteeSeats g_comm = PosPublicCommitteeSeats(reg, g_seed, 1);

    auto make_forged_variant = [&](const CBlockHeader& base) {
        auto parsed = ParsePosBlsBitfieldSolution(base.proof.solution);
        BOOST_REQUIRE(parsed.has_value());
        const uint256 fake_msg = InsecureRand256();
        auto fake_agg = BlsSign(stakers[0].bls_sk, Span<const unsigned char>(fake_msg.begin(), 32));
        BOOST_REQUIRE(fake_agg.has_value());
        CBlockHeader forged = base;
        forged.proof.solution = BuildPosBlsBitfieldSolution(
            parsed->leader_sig, *fake_agg, parsed->bitfield, parsed->seats);
        BOOST_REQUIRE_EQUAL(forged.GetHash(), base.GetHash());
        return forged;
    };

    // Part 1: Fair-dedup re-home MUST NOT move C2 onto idle sybil R that already holds 2 distinct
    // content IDs for block B (which would breach R's per-block cap and let S admit C3 via magnet bounce).
    {
        const uint32_t b_time = genesis->GetBlockTime() + 60;
        const CBlockHeader b_base3 = SignPublicBitfieldCert(
            genesis->GetBlockHash(), g_seed, 1, b_time, stakers[0], stakers, g_comm, 3);
        const CBlockHeader b_base4 = SignPublicBitfieldCert(
            genesis->GetBlockHash(), g_seed, 1, b_time, stakers[0], stakers, g_comm, 4);
        BOOST_REQUIRE_EQUAL(b_base3.GetHash(), b_base4.GetHash());

        const CBlockHeader c1 = make_forged_variant(b_base3);
        const CBlockHeader c2 = make_forged_variant(b_base4);
        const CBlockHeader c3 = make_forged_variant(b_base3);
        const CBlockHeader d1 = make_forged_variant(b_base3);
        const CBlockHeader d2 = make_forged_variant(b_base3);

        const NodeId peer_s = 4101;
        const NodeId peer_r = 4102;

        // Give S two filler queued jobs on unrelated blocks so R (with 2 jobs) has strictly more net tokens than S (with 4 jobs).
        for (int i = 0; i < 2; ++i) {
            const CBlockHeader filler = SignPublicBitfieldCert(
                genesis->GetBlockHash(), g_seed, 1, genesis->GetBlockTime() + 200 + (uint32_t)i,
                stakers[1], stakers, g_comm, 3);
            BOOST_REQUIRE(svc.SubmitCertificate(filler, peer_s) == PosCertOutcome::QueuedForVerification);
        }

        // S fills 2 authoritative slots (C1, C2) for block B; R fills 2 authoritative slots (D1, D2) for block B.
        BOOST_REQUIRE(svc.SubmitCertificate(c1, peer_s) == PosCertOutcome::QueuedForVerification);
        BOOST_REQUIRE(svc.SubmitCertificate(c2, peer_s) == PosCertOutcome::QueuedForVerification);
        BOOST_REQUIRE(svc.SubmitCertificate(d1, peer_r) == PosCertOutcome::QueuedForVerification);
        BOOST_REQUIRE(svc.SubmitCertificate(d2, peer_r) == PosCertOutcome::QueuedForVerification);
        BOOST_REQUIRE_EQUAL(svc.GetStats().inflight_entries, 6U);

        // R announces C2 (4 > 3 passes CanAdmitOrReplacePerBlockContentLocked and enters fair-dedup).
        // Fair-dedup MUST refuse moving C2 onto R since R already holds {D1, D2} for B.
        BOOST_REQUIRE(svc.SubmitCertificate(c2, peer_r) == PosCertOutcome::QueuedForVerification);
        BOOST_REQUIRE_EQUAL(svc.GetStats().inflight_entries, 6U);

        // Because C2 remained on S, S still holds 2 slots {C1(3), C2(4)} on B and MUST NOT admit C3(3).
        BOOST_CHECK(svc.SubmitCertificate(c3, peer_s) == PosCertOutcome::DroppedIneligibleOrCap);
        BOOST_CHECK_EQUAL(svc.GetStats().inflight_entries, 6U);
    }

    // Part 2: EnqueuePairingJob peer selection MUST skip a richer co-announcer A that is saturated on B
    // with fuller forgeries F1/F2 and schedule honest peer H's valid certificate C on H (never dropping C!).
    {
        svc.ResetForTesting();
        svc.SetSteadyClockForTesting([&] { return clock_ms; });
        svc.SeedStartupTip();
        svc.SetAutoWorkerDrainForTesting(false);

        const uint256 parent_p_hash = InsecureRand256();
        auto parent_p = std::make_unique<CBlockIndex>(CBlockHeader{});
        parent_p->pprev = const_cast<CBlockIndex*>(genesis);
        parent_p->nHeight = 1;
        parent_p->nTime = genesis->nTime + 40;
        parent_p->nChainWork = genesis->nChainWork;
        parent_p->nStatus = BLOCK_VALID_TREE;

        const uint256 p_seed = PosSeedForChild(parent_p.get());
        const PosCommitteeSeats p_comm = PosPublicCommitteeSeats(reg, p_seed, 2);

        const uint32_t b2_time = parent_p->nTime + 60;
        const CBlockHeader honest_c = SignPublicBitfieldCert(
            parent_p_hash, p_seed, 2, b2_time, stakers[0], stakers, p_comm, 3);
        const CBlockHeader fuller_base = SignPublicBitfieldCert(
            parent_p_hash, p_seed, 2, b2_time, stakers[0], stakers, p_comm, 4);
        const CBlockHeader forgery_f1 = make_forged_variant(fuller_base);
        const CBlockHeader forgery_f2 = make_forged_variant(fuller_base);
        BOOST_REQUIRE_EQUAL(honest_c.GetHash(), forgery_f1.GetHash());
        BOOST_REQUIRE_EQUAL(honest_c.GetHash(), forgery_f2.GetHash());

        const NodeId peer_h = 4111;
        const NodeId peer_a = 4112;

        // Give H one queued job on genesis so fresh attacker A has strictly more net tokens than H.
        const CBlockHeader h_backlog = SignPublicBitfieldCert(
            genesis->GetBlockHash(), g_seed, 1, genesis->GetBlockTime() + 400,
            stakers[2], stakers, g_comm, 3);
        BOOST_REQUIRE(svc.SubmitCertificate(h_backlog, peer_h) == PosCertOutcome::QueuedForVerification);

        // Parent P is not indexed yet: H submits C -> pending owned by H.
        BOOST_REQUIRE(svc.SubmitCertificate(honest_c, peer_h) == PosCertOutcome::MissingParent);
        // Richer attacker A co-announces C and saturates A's 2 slots on B with fuller 4-signer forgeries F1/F2.
        BOOST_REQUIRE(svc.SubmitCertificate(honest_c, peer_a) == PosCertOutcome::MissingParent);
        BOOST_REQUIRE(svc.SubmitCertificate(forgery_f1, peer_a) == PosCertOutcome::MissingParent);
        BOOST_REQUIRE(svc.SubmitCertificate(forgery_f2, peer_a) == PosCertOutcome::MissingParent);

        // Now index parent P, inject its authoritative snapshot, and wake pending entries.
        {
            LOCK(cs_main);
            auto it = m_node.chainman->m_blockman.m_block_index.emplace(parent_p_hash, parent_p.get()).first;
            parent_p->phashBlock = &it->first;
            parent_p->BuildSkip();
        }
        struct CleanupP {
            ChainstateManager* cm;
            uint256 h;
            ~CleanupP()
            {
                LOCK(cs_main);
                cm->m_blockman.m_block_index.erase(h);
            }
        } cleanup_p{m_node.chainman.get(), parent_p_hash};

        RawElectionInputs raw;
        reg.CaptureRawElectionInputs(raw);
        auto snap_p = PosElectionSnapshot::Build(
            parent_p_hash, /*height=*/1, uint256(), p_seed,
            PosComputeCertRulesId(Params().GetConsensus()), std::move(raw));
        BOOST_REQUIRE(snap_p != nullptr);
        svc.InjectRivalSnapshotForTesting(snap_p);
        svc.NotifyBlockIndexed(parent_p_hash);

        svc.SetAutoWorkerDrainForTesting(true);
        svc.FlushForTesting();

        BOOST_CHECK(svc.HasVerifiedCertForTesting(honest_c.GetHash()));
        BOOST_CHECK(!svc.HasPendingContentForTesting(PosGossipContentId(honest_c)));
    }

    svc.SetSteadyClockForTesting(nullptr);
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(disconnect_and_displacement_rehome_cap_enforcement)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();
    svc.ResetForTesting();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }

    int64_t clock_ms = 120000;
    svc.SetSteadyClockForTesting([&] { return clock_ms; });
    svc.SeedStartupTip();
    svc.SetAutoWorkerDrainForTesting(false);

    const CBlockIndex* genesis = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Genesis());
    const uint256 g_seed = PosSeedForChild(genesis);
    const PosCommitteeSeats g_comm = PosPublicCommitteeSeats(reg, g_seed, 1);

    auto make_forged_variant = [&](const CBlockHeader& base) {
        auto parsed = ParsePosBlsBitfieldSolution(base.proof.solution);
        BOOST_REQUIRE(parsed.has_value());
        const uint256 fake_msg = InsecureRand256();
        auto fake_agg = BlsSign(stakers[0].bls_sk, Span<const unsigned char>(fake_msg.begin(), 32));
        BOOST_REQUIRE(fake_agg.has_value());
        CBlockHeader forged = base;
        forged.proof.solution = BuildPosBlsBitfieldSolution(
            parsed->leader_sig, *fake_agg, parsed->bitfield, parsed->seats);
        BOOST_REQUIRE_EQUAL(forged.GetHash(), base.GetHash());
        return forged;
    };

    // Part 1: Pending ownership transfer on disconnect MUST NOT push R past per-block cap (2).
    {
        const uint256 missing_parent = InsecureRand256();
        const CBlockHeader base3 = SignPublicBitfieldCert(
            missing_parent, g_seed, 1, genesis->GetBlockTime() + 60, stakers[0], stakers, g_comm, 3);
        const CBlockHeader c1 = make_forged_variant(base3);
        const CBlockHeader d1 = make_forged_variant(base3);
        const CBlockHeader d2 = make_forged_variant(base3);
        const NodeId peer_s = 4201;
        const NodeId peer_r = 4202;

        BOOST_REQUIRE(svc.SubmitCertificate(c1, peer_s) == PosCertOutcome::MissingParent);
        BOOST_REQUIRE(svc.SubmitCertificate(c1, peer_r) == PosCertOutcome::MissingParent);
        BOOST_REQUIRE(svc.SubmitCertificate(d1, peer_r) == PosCertOutcome::MissingParent);
        BOOST_REQUIRE(svc.SubmitCertificate(d2, peer_r) == PosCertOutcome::MissingParent);
        BOOST_REQUIRE_EQUAL(svc.PeerPendingCountForTesting(peer_s), 1U);
        BOOST_REQUIRE_EQUAL(svc.PeerPendingCountForTesting(peer_r), 2U);

        svc.NotifyPeerDisconnected(peer_s);
        BOOST_CHECK_EQUAL(svc.PeerPendingCountForTesting(peer_r), 2U);
        BOOST_CHECK(!svc.HasPendingContentForTesting(PosGossipContentId(c1)));
    }

    // Part 2: Inflight job transfer on disconnect MUST NOT push R past per-block cap (2) on block B.
    {
        svc.ResetForTesting();
        svc.SetSteadyClockForTesting([&] { return clock_ms; });
        svc.SeedStartupTip();
        svc.SetAutoWorkerDrainForTesting(false);

        const uint32_t b_time = genesis->GetBlockTime() + 90;
        const CBlockHeader base3 = SignPublicBitfieldCert(
            genesis->GetBlockHash(), g_seed, 1, b_time, stakers[0], stakers, g_comm, 3);
        const CBlockHeader base4 = SignPublicBitfieldCert(
            genesis->GetBlockHash(), g_seed, 1, b_time, stakers[0], stakers, g_comm, 4);
        const CBlockHeader c_auth = make_forged_variant(base4);
        const CBlockHeader d1 = make_forged_variant(base3);
        const CBlockHeader d2 = make_forged_variant(base3);
        const NodeId peer_s = 4211;
        const NodeId peer_r = 4212;

        // S holds 1 job (C_auth) while R holds 2 jobs (D1, D2) on B -> S has more net tokens than R.
        BOOST_REQUIRE(svc.SubmitCertificate(c_auth, peer_s) == PosCertOutcome::QueuedForVerification);
        BOOST_REQUIRE(svc.SubmitCertificate(d1, peer_r) == PosCertOutcome::QueuedForVerification);
        BOOST_REQUIRE(svc.SubmitCertificate(d2, peer_r) == PosCertOutcome::QueuedForVerification);
        // R co-announces C_auth (4 > 3 passes pre-check, attaches R as co-announcer without moving from richer S).
        BOOST_REQUIRE(svc.SubmitCertificate(c_auth, peer_r) == PosCertOutcome::QueuedForVerification);
        BOOST_REQUIRE_EQUAL(svc.GetStats().inflight_entries, 3U);

        svc.NotifyPeerDisconnected(peer_s);
        BOOST_CHECK_EQUAL(svc.GetStats().inflight_entries, 2U);
        BOOST_CHECK(!svc.HasPendingContentForTesting(PosGossipContentId(c_auth)));
    }

    // Part 3: Inflight job transfer on disconnect MUST NOT push R past MAX_PEER_QUEUED_JOBS (8),
    // and MUST preserve the authoritative entry via pending re-admit when R has pending/per-block room.
    {
        svc.ResetForTesting();
        svc.SetSteadyClockForTesting([&] { return clock_ms; });
        svc.SeedStartupTip();
        svc.SetAutoWorkerDrainForTesting(false);

        const NodeId peer_s = 4221;
        const NodeId peer_r = 4222;

        // Fill R's inflight bucket to MAX_PEER_QUEUED_JOBS (8) on unrelated blocks.
        for (size_t i = 0; i < PosCertificateService::MAX_PEER_QUEUED_JOBS; ++i) {
            const CBlockHeader other = SignPublicBitfieldCert(
                genesis->GetBlockHash(), g_seed, 1, genesis->GetBlockTime() + 300 + (uint32_t)i,
                stakers[i % 4], stakers, g_comm, 3);
            BOOST_REQUIRE(svc.SubmitCertificate(other, peer_r) == PosCertOutcome::QueuedForVerification);
        }
        BOOST_REQUIRE_EQUAL(svc.GetStats().inflight_entries, PosCertificateService::MAX_PEER_QUEUED_JOBS);

        // S queues valid 3-signer cert C_valid for block B; R co-announces C_valid.
        const CBlockHeader c_valid = SignPublicBitfieldCert(
            genesis->GetBlockHash(), g_seed, 1, genesis->GetBlockTime() + 500,
            stakers[0], stakers, g_comm, 3);
        const uint256 c_valid_cid = PosGossipContentId(c_valid);
        BOOST_REQUIRE(svc.SubmitCertificate(c_valid, peer_s) == PosCertOutcome::QueuedForVerification);
        BOOST_REQUIRE(svc.SubmitCertificate(c_valid, peer_r) == PosCertOutcome::QueuedForVerification);
        BOOST_REQUIRE_EQUAL(svc.GetStats().inflight_entries, PosCertificateService::MAX_PEER_QUEUED_JOBS + 1);

        // Disconnecting S MUST keep R at <= 8 inflight jobs and re-admit C_valid into R's m_pending!
        svc.NotifyPeerDisconnected(peer_s);
        BOOST_CHECK_EQUAL(svc.GetStats().inflight_entries, PosCertificateService::MAX_PEER_QUEUED_JOBS);
        BOOST_CHECK(svc.HasPendingContentForTesting(c_valid_cid));
        BOOST_CHECK_EQUAL(svc.PeerPendingCountForTesting(peer_r), 1U);

        // Once the worker drains R's backlog, the re-admitted C_valid verifies cleanly!
        svc.SetAutoWorkerDrainForTesting(true);
        svc.FlushForTesting();
        BOOST_CHECK(svc.HasVerifiedCertForTesting(c_valid.GetHash()));
    }

    // Part 4: Displacement victim fallback in EnsurePerBlockContentSlotLocked MUST re-admit a displaced
    // authoritative inflight job onto surviving co-announcer R's m_pending when R is at queue cap 8.
    {
        svc.ResetForTesting();
        svc.SetSteadyClockForTesting([&] { return clock_ms; });
        svc.SeedStartupTip();
        svc.SetAutoWorkerDrainForTesting(false);

        const NodeId peer_s = 4231;
        const NodeId peer_r = 4232;

        // Fill R's inflight bucket to MAX_PEER_QUEUED_JOBS (8) on unrelated blocks.
        for (size_t i = 0; i < PosCertificateService::MAX_PEER_QUEUED_JOBS; ++i) {
            const CBlockHeader other = SignPublicBitfieldCert(
                genesis->GetBlockHash(), g_seed, 1, genesis->GetBlockTime() + 700 + (uint32_t)i,
                stakers[i % 4], stakers, g_comm, 3);
            BOOST_REQUIRE(svc.SubmitCertificate(other, peer_r) == PosCertOutcome::QueuedForVerification);
        }

        const uint32_t b_time = genesis->GetBlockTime() + 900;
        const CBlockHeader c_weak = SignPublicBitfieldCert(
            genesis->GetBlockHash(), g_seed, 1, b_time, stakers[0], stakers, g_comm, 3);
        const CBlockHeader base4 = SignPublicBitfieldCert(
            genesis->GetBlockHash(), g_seed, 1, b_time, stakers[0], stakers, g_comm, 4);
        const CBlockHeader c_other4 = make_forged_variant(base4);
        const CBlockHeader c_strong4 = make_forged_variant(base4);
        const uint256 c_weak_cid = PosGossipContentId(c_weak);

        // S queues C_weak(3) and C_other4(4) on B; R co-announces C_weak(3).
        BOOST_REQUIRE(svc.SubmitCertificate(c_weak, peer_s) == PosCertOutcome::QueuedForVerification);
        BOOST_REQUIRE(svc.SubmitCertificate(c_weak, peer_r) == PosCertOutcome::QueuedForVerification);
        BOOST_REQUIRE(svc.SubmitCertificate(c_other4, peer_s) == PosCertOutcome::QueuedForVerification);

        // S now submits C_strong4(4), displacing strictly weakest C_weak(3). Since R is at queue cap 8,
        // C_weak MUST fall back to R's m_pending rather than being discarded!
        BOOST_REQUIRE(svc.SubmitCertificate(c_strong4, peer_s) == PosCertOutcome::QueuedForVerification);
        BOOST_CHECK(svc.HasPendingContentForTesting(c_weak_cid));
        BOOST_CHECK_EQUAL(svc.PeerPendingCountForTesting(peer_r), 1U);
    }

    svc.SetSteadyClockForTesting(nullptr);
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(off_tip_submit_assembled_quorum_check)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();
    svc.ResetForTesting();

    std::vector<TestStaker> stakers;
    std::vector<CKey> all_comm_keys;
    for (int i = 0; i < 4; ++i) {
        stakers.push_back(MakeStaker());
        all_comm_keys.push_back(stakers.back().key);
    }
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }
    std::map<CPubKey, std::vector<unsigned char>> sk_by_pub;
    for (const TestStaker& s : stakers) sk_by_pub[s.pub] = s.bls_sk;

    // Build side branch parent B1 at height 1, then build a longer active chain R1 -> R2 -> R3 so B1 is off-tip.
    PosProduceResult b1_res;
    std::string err;
    PosProduceError ek{};
    BOOST_REQUIRE_MESSAGE(
        ProducePosBlock(*m_node.chainman, *m_node.mempool, Params(), stakers[0].key, all_comm_keys, b1_res, err, ek),
        err);
    CBlockIndex* b1_idx = WITH_LOCK(cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(b1_res.hash));
    BOOST_REQUIRE(b1_idx != nullptr);

    // Construct a real valid block body on top of B1 before moving ActiveChain off B1.
    const uint256 seed_b2 = PosSeedForChild(b1_idx);
    const std::vector<CPubKey> sched_b2 = PosSchedule(reg, seed_b2);
    const TestStaker* leader_b2 = nullptr;
    for (const TestStaker& s : stakers) {
        if (s.pub == sched_b2[0]) {
            leader_b2 = &s;
            break;
        }
    }
    BOOST_REQUIRE(leader_b2 != nullptr);

    auto make_b2_template = [&](uint32_t time_offset, int anchor_gap) {
        auto vrf_b2 = VrfProve(leader_b2->key, Span<const unsigned char>(seed_b2.begin(), 32));
        BOOST_REQUIRE(vrf_b2.has_value());
        std::vector<CScript> vrf_comm{BuildPosVrfCommitment(*vrf_b2)};
        auto tmpl = node::BlockAssembler(m_node.chainman->ActiveChainstate(), *m_node.mempool, Params())
                        .CreateNewBlock(PosLeaderFeeScript(leader_b2->pub), std::chrono::seconds(0), nullptr,
                                        &vrf_comm, &leader_b2->pub, &*vrf_b2, nullptr);
        BOOST_REQUIRE(tmpl != nullptr);
        CBlock blk = tmpl->block;
        blk.nTime = std::max<uint32_t>(blk.nTime, b1_idx->GetBlockTime() + time_offset);
        blk.m_anchor_height = b1_idx->m_anchor_height + anchor_gap;
        blk.m_anchor_hash = InsecureRand256();
        {
            LOCK(cs_main);
            unsigned int extra_nonce = 0;
            node::IncrementExtraNonce(&blk, b1_idx, extra_nonce);
        }
        return blk;
    };

    // 1) Public-committee 1-of-4 sub-quorum block on B1.
    CBlock pub_sub_blk = make_b2_template(120, POS_ESCAPING_STALL_ANCHOR_GAP);
    {
        g_con_bitcoin_anchor = true;
        const PosCommitteeSeats comm = PosPublicCommitteeSeats(reg, seed_b2, 2);
        const uint256 h = pub_sub_blk.GetHash();
        std::vector<unsigned char> lsig;
        BOOST_REQUIRE(leader_b2->key.Sign(h, lsig));
        auto s0 = BlsSign(sk_by_pub[comm.members[0]], Span<const unsigned char>(h.begin(), 32));
        std::vector<unsigned char> bf;
        PosBitfieldSet(bf, 0);
        pub_sub_blk.proof.solution = BuildPosBlsBitfieldSolution(lsig, *s0, bf, comm.seats[0]);
        g_con_bitcoin_anchor = false;
    }

    // 2) Full-member 1-of-4 (sub-quorum) and 3-of-4 (quorum) blocks on B1.
    auto sign_full_member_block = [&](CBlock& blk, size_t n_signers) {
        const uint256 h = blk.GetHash();
        std::vector<unsigned char> lsig;
        BOOST_REQUIRE(leader_b2->key.Sign(h, lsig));
        std::vector<PosBlsMember> members;
        std::vector<std::vector<unsigned char>> sigs;
        for (size_t i = 0; i < n_signers; ++i) {
            PosBlsMember m;
            m.pubkey = stakers[i].pub;
            auto vrf = VrfProve(stakers[i].key, Span<const unsigned char>(seed_b2.begin(), 32));
            BOOST_REQUIRE(vrf.has_value());
            m.proof = *vrf;
            m.bls_pubkey = stakers[i].bls_pk;
            m.bls_pop = stakers[i].bls_pop;
            members.push_back(std::move(m));
            auto sig = BlsSign(stakers[i].bls_sk, Span<const unsigned char>(h.begin(), 32));
            BOOST_REQUIRE(sig.has_value());
            sigs.push_back(*sig);
        }
        auto agg = BlsAggregate(sigs);
        BOOST_REQUIRE(agg.has_value());
        blk.proof.solution = BuildPosBlsSolution(lsig, *agg, members);
    };

    CBlock fm_sub_blk = make_b2_template(180, POS_ESCAPING_STALL_ANCHOR_GAP);
    CBlock fm_quorum_blk = make_b2_template(240, POS_ESCAPING_STALL_ANCHOR_GAP);
    g_con_bitcoin_anchor = true;
    sign_full_member_block(fm_sub_blk, 1);
    sign_full_member_block(fm_quorum_blk, 3);
    g_con_bitcoin_anchor = false;

    // Move ActiveChain to a longer chain R1 -> R2 -> R3 so B1 is strictly off-tip.
    {
        BlockValidationState st;
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(st, b1_idx));
    }
    PosSigningRecordResetForTesting();
    for (int h = 1; h <= 3; ++h) {
        PosProduceResult r;
        BOOST_REQUIRE_MESSAGE(
            ProducePosBlock(*m_node.chainman, *m_node.mempool, Params(), stakers[h % 4].key, all_comm_keys, r, err, ek),
            err);
    }
    {
        LOCK(cs_main);
        m_node.chainman->ActiveChainstate().ResetBlockFailureFlags(b1_idx);
        BOOST_REQUIRE(m_node.chainman->ActiveChain().Tip() != b1_idx);
    }

    // Store pub_sub_blk on off-tip B1 (BLOCK_HAVE_DATA) and clear B1->m_pos_child_quorum & pub_sub_idx->m_pos_cert_known.
    g_con_bitcoin_anchor = true;
    g_validate_anchor = false;
    bool new_blk = false;
    BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(Params(), std::make_shared<const CBlock>(pub_sub_blk), true, &new_blk));
    CBlockIndex* pub_sub_idx = WITH_LOCK(cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(pub_sub_blk.GetHash()));
    BOOST_REQUIRE(pub_sub_idx != nullptr);

    // Part 1 (Public-committee mode): off-tip parent with m_pos_child_quorum <= 0 and m_pos_cert_known == false
    // MUST NOT treat actual_signers > 0 as verified_quorum = true!
    {
        LOCK(cs_main);
        b1_idx->m_pos_child_quorum = -1;
        pub_sub_idx->m_anchor_height = b1_idx->m_anchor_height; // ensures !may_escape_stall so old fallback branch fires
        pub_sub_idx->m_pos_cert_known = false;
        pub_sub_idx->m_pos_certified = false;
    }
    g_con_bitcoin_anchor = true;
    g_pos_public_committee = true;
    svc.SeedStartupTip();
    PosProducer producer(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});
    BOOST_REQUIRE(producer.SubmitAssembledForTesting(
        std::make_shared<CBlock>(pub_sub_blk), /*height=*/2, /*round_index=*/0,
        /*members_n=*/1, /*signer_units=*/1, /*carries_quorum=*/true));
    BOOST_CHECK(!producer.GetCertificate(pub_sub_blk.GetHash()).has_value());
    BOOST_CHECK(!svc.HasVerifiedCertForTesting(pub_sub_blk.GetHash()));

    // Part 2 (Full-member mode): off-tip parent with m_pos_child_quorum <= 0 MUST check against PosSlotQuorum(...) == 3:
    // - 1-of-4 sub-quorum is rejected (verified_quorum == false) even with !may_escape_stall.
    // - 3-of-4 quorum is accepted (verified_quorum == true) even when m_pos_cert_known == false and may_escape_stall == true.
    g_pos_public_committee = false;
    g_con_bitcoin_anchor = true;
    BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(Params(), std::make_shared<const CBlock>(fm_sub_blk), true, &new_blk));
    BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(Params(), std::make_shared<const CBlock>(fm_quorum_blk), true, &new_blk));
    CBlockIndex* fm_sub_idx = WITH_LOCK(cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(fm_sub_blk.GetHash()));
    CBlockIndex* fm_quorum_idx = WITH_LOCK(cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(fm_quorum_blk.GetHash()));
    BOOST_REQUIRE(fm_sub_idx != nullptr && fm_quorum_idx != nullptr);
    {
        LOCK(cs_main);
        b1_idx->m_pos_child_quorum = -1;
        fm_sub_idx->m_anchor_height = b1_idx->m_anchor_height; // !may_escape_stall
        fm_sub_idx->m_pos_cert_known = false;
        fm_sub_idx->m_pos_certified = false;
        fm_quorum_idx->m_pos_cert_known = false;
        fm_quorum_idx->m_pos_certified = false;
    }

    BOOST_REQUIRE(producer.SubmitAssembledForTesting(
        std::make_shared<CBlock>(fm_sub_blk), /*height=*/2, /*round_index=*/0,
        /*members_n=*/1, /*signer_units=*/1, /*carries_quorum=*/true));
    BOOST_CHECK(!producer.GetCertificate(fm_sub_blk.GetHash()).has_value());
    BOOST_CHECK(!svc.HasVerifiedCertForTesting(fm_sub_blk.GetHash()));

    BOOST_REQUIRE(producer.SubmitAssembledForTesting(
        std::make_shared<CBlock>(fm_quorum_blk), /*height=*/2, /*round_index=*/0,
        /*members_n=*/3, /*signer_units=*/3, /*carries_quorum=*/true));
    BOOST_CHECK(producer.GetCertificate(fm_quorum_blk.GetHash()).has_value());
    BOOST_CHECK(producer.HasCertifiedForTesting(fm_quorum_blk.GetHash()));
    BOOST_CHECK(svc.HasVerifiedCertForTesting(fm_quorum_blk.GetHash()));

    // Submitting a fuller 4-of-4 cert for the SAME hash via SubmitAssembled MUST upgrade m_certified too
    // so evicting m_recent_certs never regresses GetCertificate back to the stale 3-of-4 header.
    CBlock fm_quorum_blk_4 = fm_quorum_blk;
    sign_full_member_block(fm_quorum_blk_4, 4);
    BOOST_REQUIRE_EQUAL(fm_quorum_blk_4.GetHash(), fm_quorum_blk.GetHash());
    BOOST_REQUIRE(producer.SubmitAssembledForTesting(
        std::make_shared<CBlock>(fm_quorum_blk_4), /*height=*/2, /*round_index=*/0,
        /*members_n=*/4, /*signer_units=*/4, /*carries_quorum=*/true));
    for (size_t i = 0; i < PosProducer::POS_MAX_CACHED_CERTS; ++i) {
        const int h = 3 + (int)(i / 15);
        const PosCommitteeSeats ch_comm = PosPublicCommitteeSeats(reg, seed_b2, h);
        const CBlockHeader filler = SignPublicBitfieldCert(
            b1_idx->GetBlockHash(), seed_b2, h, b1_idx->GetBlockTime() + 500 + (uint32_t)i,
            stakers[i % 4], stakers, ch_comm, 3);
        producer.RememberRecentCertForTesting(filler, h, /*active_tip_height=*/10);
    }
    BOOST_REQUIRE(!producer.HasRecentCertForTesting(fm_quorum_blk.GetHash()));
    const auto upgraded_served = producer.GetCertificate(fm_quorum_blk.GetHash());
    BOOST_REQUIRE(upgraded_served.has_value());
    BOOST_CHECK(upgraded_served->proof.solution == fm_quorum_blk_4.proof.solution);

    g_con_bitcoin_anchor = false;
    g_pos_public_committee = true;
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(request_body_unrelated_invalidation_and_producer_getcert_fallback)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();
    svc.ResetForTesting();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }

    int64_t clock_ms = 130000;
    svc.SetSteadyClockForTesting([&] { return clock_ms; });
    svc.SeedStartupTip();
    svc.SetAutoWorkerDrainForTesting(false);

    const CBlockIndex* genesis = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Genesis());
    const uint256 g_seed = PosSeedForChild(genesis);
    const PosCommitteeSeats g_comm = PosPublicCommitteeSeats(reg, g_seed, 1);

    // Part 1: Invalidating an unrelated block hash U during RequestBodyFromPeers MUST NOT abort
    // fetching block B from remaining target peers; invalidating B itself MUST still abort.
    {
        const CBlockHeader cert_b = SignPublicBitfieldCert(
            genesis->GetBlockHash(), g_seed, 1, genesis->GetBlockTime() + 60,
            stakers[0], stakers, g_comm, 3);
        const uint256 bh = cert_b.GetHash();
        const uint256 unrelated_u = InsecureRand256();

        std::vector<NodeId> fetched_peers;
        svc.SetBodyFetchHookForTesting([&](const uint256& req_hash, NodeId pid) {
            if (req_hash == bh) {
                fetched_peers.push_back(pid);
                if (fetched_peers.size() == 1) {
                    svc.NotifyBlockInvalidated(unrelated_u);
                }
            }
        });

        BOOST_REQUIRE(svc.SubmitCertificate(cert_b, 4301) == PosCertOutcome::QueuedForVerification);
        BOOST_REQUIRE(svc.SubmitCertificate(cert_b, 4302) == PosCertOutcome::QueuedForVerification);
        svc.SetAutoWorkerDrainForTesting(true);
        svc.FlushForTesting();
        svc.SetBodyFetchHookForTesting(nullptr);

        BOOST_CHECK_EQUAL(fetched_peers.size(), 2U);
        BOOST_CHECK(std::find(fetched_peers.begin(), fetched_peers.end(), 4301) != fetched_peers.end());
        BOOST_CHECK(std::find(fetched_peers.begin(), fetched_peers.end(), 4302) != fetched_peers.end());

        // Control: with an active PosProducer registered, peer 2 MUST NOT be pre-recorded before
        // peer 1's fetch runs, and invalidating target block hash itself aborts subsequent peer fetches.
        auto active_prod = std::make_shared<PosProducer>(*m_node.chainman, *m_node.mempool, Params(), nullptr, std::vector<CKey>{});
        SetActivePosProducerForTesting(active_prod);
        svc.SetAutoWorkerDrainForTesting(false);
        const CBlockHeader cert_b2 = SignPublicBitfieldCert(
            genesis->GetBlockHash(), g_seed, 1, genesis->GetBlockTime() + 120,
            stakers[1], stakers, g_comm, 3);
        const uint256 bh2 = cert_b2.GetHash();
        std::vector<NodeId> aborted_peers;
        bool peer2_pre_recorded = false;
        svc.SetBodyFetchHookForTesting([&](const uint256& req_hash, NodeId pid) {
            if (req_hash == bh2) {
                aborted_peers.push_back(pid);
                if (aborted_peers.size() == 1) {
                    const NodeId other_pid = (pid == 4303) ? 4304 : 4303;
                    peer2_pre_recorded = svc.ConsumeRequestedBlock(bh2, other_pid);
                    svc.NotifyBlockInvalidated(bh2);
                }
            }
        });
        BOOST_REQUIRE(svc.SubmitCertificate(cert_b2, 4303) == PosCertOutcome::QueuedForVerification);
        BOOST_REQUIRE(svc.SubmitCertificate(cert_b2, 4304) == PosCertOutcome::QueuedForVerification);
        svc.SetAutoWorkerDrainForTesting(true);
        svc.FlushForTesting();
        svc.SetBodyFetchHookForTesting(nullptr);
        SetActivePosProducerForTesting(nullptr);
        BOOST_CHECK(!peer2_pre_recorded);
        BOOST_CHECK_EQUAL(aborted_peers.size(), 1U);
        // Neither the invalidated first peer nor the unasked second peer may remain solicited.
        BOOST_CHECK(!svc.ConsumeRequestedBlock(bh2, 4303));
        BOOST_CHECK(!svc.ConsumeRequestedBlock(bh2, 4304));

        // Parent invalidation mid-fetch MUST abort peer 2 AND clear peer 1's child solicitation entry.
        svc.SetAutoWorkerDrainForTesting(false);
        const CBlockHeader cert_b3 = SignPublicBitfieldCert(
            genesis->GetBlockHash(), g_seed, 1, genesis->GetBlockTime() + 150,
            stakers[2], stakers, g_comm, 3);
        const uint256 bh3 = cert_b3.GetHash();
        std::vector<NodeId> parent_aborted_peers;
        svc.SetBodyFetchHookForTesting([&](const uint256& req_hash, NodeId pid) {
            if (req_hash == bh3) {
                parent_aborted_peers.push_back(pid);
                if (parent_aborted_peers.size() == 1) {
                    svc.NotifyBlockInvalidated(genesis->GetBlockHash());
                }
            }
        });
        BOOST_REQUIRE(svc.SubmitCertificate(cert_b3, 4305) == PosCertOutcome::QueuedForVerification);
        BOOST_REQUIRE(svc.SubmitCertificate(cert_b3, 4306) == PosCertOutcome::QueuedForVerification);
        svc.SetAutoWorkerDrainForTesting(true);
        svc.FlushForTesting();
        svc.SetBodyFetchHookForTesting(nullptr);
        BOOST_CHECK_EQUAL(parent_aborted_peers.size(), 1U);
        BOOST_CHECK(!svc.ConsumeRequestedBlock(bh3, 4305));
        BOOST_CHECK(!svc.ConsumeRequestedBlock(bh3, 4306));
    }

    // Part 2: When m_recent_certs lacks B while m_certified holds B, PosProducer::GetCertificate(B)
    // MUST fall back to m_certified and serve the fuller header.
    {
        const PosCommitteeSeats comm2 = PosPublicCommitteeSeats(reg, g_seed, 2);
        const CBlockHeader fuller_4 = SignPublicBitfieldCert(
            genesis->GetBlockHash(), g_seed, 2, genesis->GetBlockTime() + 180,
            stakers[0], stakers, comm2, 4);
        const uint256 target_hash = fuller_4.GetHash();

        PosProducer producer(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});
        producer.RecordCertifiedForTesting(fuller_4, /*height=*/2, /*active_tip_height=*/2);
        BOOST_REQUIRE(producer.HasCertifiedForTesting(target_hash));

        // Evict target_hash from m_recent_certs ONLY, leaving it in m_certified.
        for (size_t i = 0; i < PosProducer::POS_MAX_CACHED_CERTS; ++i) {
            const int h = 3 + (int)(i / 15);
            const PosCommitteeSeats ch_comm = PosPublicCommitteeSeats(reg, g_seed, h);
            const CBlockHeader filler = SignPublicBitfieldCert(
                genesis->GetBlockHash(), g_seed, h, genesis->GetBlockTime() + 500 + (uint32_t)i,
                stakers[i % 4], stakers, ch_comm, 3);
            producer.RememberRecentCertForTesting(filler, h, /*active_tip_height=*/10);
        }
        BOOST_REQUIRE(producer.HasCertifiedForTesting(target_hash));
        BOOST_REQUIRE(!producer.HasRecentCertForTesting(target_hash));

        const auto served = producer.GetCertificate(target_hash);
        BOOST_REQUIRE(served.has_value());
        BOOST_CHECK(served->proof.solution == fuller_4.proof.solution);
    }

    svc.SetSteadyClockForTesting(nullptr);
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(round_cert_form_aware_upgrade_gates_across_escape_seat_counts)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();
    svc.ResetForTesting();
    PosRoundCommitteesResetForTesting();

    g_pos_round_certs_height = 2;
    g_con_bitcoin_anchor = false;
    g_validate_anchor = false;

    std::vector<TestStaker> stakers;
    std::vector<CKey> all_comm_keys;
    std::map<CPubKey, std::vector<unsigned char>> sk_by_pub;
    for (int i = 0; i < 4; ++i) {
        stakers.push_back(MakeStaker());
        all_comm_keys.push_back(stakers.back().key);
        reg.SetStake(stakers.back().pub, 100 * COIN);
        reg.SetBls(stakers.back().pub, stakers.back().bls_pk);
        sk_by_pub[stakers.back().pub] = stakers.back().bls_sk;
    }

    {
        PosProduceResult base_res;
        std::string err;
        PosProduceError ek = PosProduceError::NONE;
        BOOST_REQUIRE_MESSAGE(
            ProducePosBlock(*m_node.chainman, *m_node.mempool, Params(), stakers[0].key, all_comm_keys, base_res, err, ek),
            err);
    }

    struct RestoreMockTime {
        ~RestoreMockTime() { SetMockTime(0); }
    } restore_mock_time;

    const uint256& genesis_hash = Params().GetConsensus().hashGenesisBlock;

    auto sign_round_solution = [&](CBlock& blk,
                                   const CBlockIndex* parent,
                                   const TestStaker& leader,
                                   PosRoundCertForm form,
                                   uint32_t round,
                                   size_t signers_to_include) {
        const int child_height = parent->nHeight + 1;
        const PosCommitteeSeats comm = PosPublicCommitteeSeats(reg, PosSeedForChild(parent), child_height);
        const uint256 bh = blk.GetHash();
        std::vector<unsigned char> lsig;
        BOOST_REQUIRE(leader.key.Sign(bh, lsig));

        const uint256 digest = (form == PosRoundCertForm::QUORUM)
            ? PosPrecommitDigest(genesis_hash, (uint32_t)child_height, parent->GetBlockHash(), round, bh)
            : PosValveDigest(genesis_hash, bh);
        const BlsDomain domain = (form == PosRoundCertForm::QUORUM) ? BlsDomain::PRECOMMIT : BlsDomain::VALVE;

        std::vector<std::vector<unsigned char>> sigs;
        std::vector<unsigned char> bf((comm.members.size() + 7) / 8, 0);
        int signed_seats = 0;
        const size_t count = std::min(signers_to_include, comm.members.size());
        for (size_t i = 0; i < count; ++i) {
            const auto it = sk_by_pub.find(comm.members[i]);
            BOOST_REQUIRE(it != sk_by_pub.end());
            auto sig = BlsSignIn(domain, it->second, Span<const unsigned char>(digest.begin(), 32));
            BOOST_REQUIRE(sig.has_value());
            sigs.push_back(*sig);
            PosBitfieldSet(bf, i);
            signed_seats += comm.seats[i];
        }
        auto agg = BlsAggregate(sigs);
        BOOST_REQUIRE(agg.has_value());

        PosRoundCert rc;
        rc.form = form;
        rc.round = (form == PosRoundCertForm::QUORUM) ? round : 0;
        rc.leader_sig = std::move(lsig);
        rc.agg_sig = std::move(*agg);
        rc.bitfield = std::move(bf);
        rc.seats = signed_seats;
        blk.proof.solution = BuildPosRoundCertSolution(rc, comm.members.size());
    };

    auto build_template_on_tip = [&](uint32_t time_offset, const TestStaker*& leader_out, const CBlockIndex*& parent_out) {
        parent_out = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
        BOOST_REQUIRE(parent_out != nullptr);
        const uint256 seed = PosSeedForChild(parent_out);
        leader_out = nullptr;
        uint256 best_beta;
        std::vector<unsigned char> best_vrf_pf;
        for (const TestStaker& s : stakers) {
            auto pf = VrfProve(s.key, Span<const unsigned char>(seed.begin(), 32));
            BOOST_REQUIRE(pf.has_value());
            uint256 beta;
            BOOST_REQUIRE(VrfVerify(s.pub, Span<const unsigned char>(seed.begin(), 32), *pf, beta));
            if (!leader_out || beta < best_beta) {
                leader_out = &s;
                best_beta = beta;
                best_vrf_pf = *pf;
            }
        }
        BOOST_REQUIRE(leader_out != nullptr);

        std::vector<CScript> vrf_comm{BuildPosVrfCommitment(best_vrf_pf)};
        const bool saved_anchor_flag = g_con_bitcoin_anchor;
        g_con_bitcoin_anchor = false;
        auto tmpl = node::BlockAssembler(m_node.chainman->ActiveChainstate(), *m_node.mempool, Params())
                        .CreateNewBlock(PosLeaderFeeScript(leader_out->pub), std::chrono::seconds(0), nullptr,
                                        &vrf_comm, &leader_out->pub, &best_vrf_pf, nullptr);
        g_con_bitcoin_anchor = saved_anchor_flag;
        BOOST_REQUIRE(tmpl != nullptr);
        CBlock blk = tmpl->block;
        blk.nTime = std::max<uint32_t>(blk.nTime, parent_out->GetBlockTime() + time_offset);
        SetMockTime((int64_t)blk.nTime + 5);
        blk.m_anchor_height = parent_out->m_anchor_height + POS_ESCAPING_STALL_ANCHOR_GAP;
        blk.m_anchor_hash = InsecureRand256();
        blk.proof.challenge = BuildPosBlsChallenge(leader_out->pub);
        {
            LOCK(cs_main);
            unsigned int extra_nonce = 0;
            node::IncrementExtraNonce(&blk, parent_out, extra_nonce);
        }
        return blk;
    };

    g_con_bitcoin_anchor = true;
    g_validate_anchor = false;
    svc.SeedStartupTip();

    // 1. Quorum-first arrival (3-seat QUORUM verified in PosCertificateService FIRST, then ESCAPE block body
    // arrives SECOND with escape seat counts <, ==, and > 3-seat quorum): AcceptBlock / ConnectTip MUST upgrade
    // to PosCarriesQuorum() == true in ALL three cases!
    for (size_t esc_signers : {size_t{1}, size_t{3}, size_t{4}}) {
        const TestStaker* leader = nullptr;
        const CBlockIndex* parent = nullptr;
        CBlock esc_blk = build_template_on_tip(120, leader, parent);
        CBlock quorum_blk = esc_blk;
        sign_round_solution(esc_blk, parent, *leader, PosRoundCertForm::ESCAPE, 0, esc_signers);
        sign_round_solution(quorum_blk, parent, *leader, PosRoundCertForm::QUORUM, 0, /*signers_to_include=*/3);
        BOOST_REQUIRE_EQUAL(esc_blk.GetHash(), quorum_blk.GetHash());

        svc.SeedStartupTip();
        BOOST_REQUIRE(svc.SubmitCertificate(quorum_blk.GetBlockHeader(), 5101) == PosCertOutcome::QueuedForVerification);
        svc.FlushForTesting();
        BOOST_REQUIRE(svc.HasVerifiedCertForTesting(quorum_blk.GetHash()));

        bool new_blk = false;
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(Params(), std::make_shared<const CBlock>(esc_blk), true, &new_blk));
        const CBlockIndex* pindex = WITH_LOCK(cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(esc_blk.GetHash()));
        BOOST_REQUIRE(pindex != nullptr);
        BOOST_CHECK_MESSAGE(WITH_LOCK(cs_main, return pindex->PosCarriesQuorum()),
                            "quorum-first failed to upgrade escape block with " + std::to_string(esc_signers) + " seat(s)");
    }

    // 2. Escape-first arrival (ESCAPE block body connects FIRST with escape seat counts <, ==, and > 3-seat quorum,
    // then 3-seat QUORUM cert arrives via SubmitCertificate / DeliverVerifiedQuorum): MUST upgrade in ALL three cases!
    for (size_t esc_signers : {size_t{1}, size_t{3}, size_t{4}}) {
        const TestStaker* leader = nullptr;
        const CBlockIndex* parent = nullptr;
        CBlock esc_blk = build_template_on_tip(120, leader, parent);
        CBlock quorum_blk = esc_blk;
        sign_round_solution(esc_blk, parent, *leader, PosRoundCertForm::ESCAPE, 0, esc_signers);
        sign_round_solution(quorum_blk, parent, *leader, PosRoundCertForm::QUORUM, 0, /*signers_to_include=*/3);
        BOOST_REQUIRE_EQUAL(esc_blk.GetHash(), quorum_blk.GetHash());

        bool new_blk = false;
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(Params(), std::make_shared<const CBlock>(esc_blk), true, &new_blk));
        const CBlockIndex* pindex = WITH_LOCK(cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(esc_blk.GetHash()));
        BOOST_REQUIRE(pindex != nullptr);
        BOOST_REQUIRE(!WITH_LOCK(cs_main, return pindex->PosCarriesQuorum()));

        svc.SeedStartupTip();
        (void)svc.SubmitCertificate(quorum_blk.GetBlockHeader(), 5102);
        svc.FlushForTesting();
        BOOST_CHECK_MESSAGE(WITH_LOCK(cs_main, return pindex->PosCarriesQuorum()),
                            "escape-first failed to upgrade escape block with " + std::to_string(esc_signers) + " seat(s)");
    }

    // 3. NotifyBlockBodyArrived (HandlePendingIndexUpgrades) and NotifyBlocksRevived (HandleBlocksRevivedEvent)
    // and PosProducer::SubmitAssembled when ESCAPE block holds 4 seats (> 3-seat QUORUM)!
    {
        // 3a: HandlePendingIndexUpgrades with 4-seat escape vs 3-seat cached quorum cert.
        const TestStaker* leader = nullptr;
        const CBlockIndex* parent = nullptr;
        CBlock esc_blk = build_template_on_tip(120, leader, parent);
        CBlock quorum_blk = esc_blk;
        sign_round_solution(esc_blk, parent, *leader, PosRoundCertForm::ESCAPE, 0, /*signers_to_include=*/4);
        sign_round_solution(quorum_blk, parent, *leader, PosRoundCertForm::QUORUM, 0, /*signers_to_include=*/3);

        bool new_blk = false;
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(Params(), std::make_shared<const CBlock>(esc_blk), true, &new_blk));
        CBlockIndex* pindex = WITH_LOCK(cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(esc_blk.GetHash()));
        BOOST_REQUIRE(pindex != nullptr && !WITH_LOCK(cs_main, return pindex->PosCarriesQuorum()));
        BOOST_REQUIRE_EQUAL(WITH_LOCK(cs_main, return pindex->m_pos_countersigs), 4U);

        svc.InjectVerifiedCertForTesting(quorum_blk.GetBlockHeader(), pindex->nHeight, /*signer_count=*/3);
        svc.NotifyBlockIndexed(esc_blk.GetHash());
        svc.FlushForTesting();
        BOOST_CHECK(WITH_LOCK(cs_main, return pindex->PosCarriesQuorum()));
    }
    {
        // 3b: HandleBlocksRevivedEvent with 4-seat escape vs 3-seat cached quorum cert.
        const TestStaker* leader = nullptr;
        const CBlockIndex* parent = nullptr;
        CBlock esc_blk = build_template_on_tip(120, leader, parent);
        CBlock quorum_blk = esc_blk;
        sign_round_solution(esc_blk, parent, *leader, PosRoundCertForm::ESCAPE, 0, /*signers_to_include=*/4);
        sign_round_solution(quorum_blk, parent, *leader, PosRoundCertForm::QUORUM, 0, /*signers_to_include=*/3);

        bool new_blk = false;
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(Params(), std::make_shared<const CBlock>(esc_blk), true, &new_blk));
        CBlockIndex* pindex = WITH_LOCK(cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(esc_blk.GetHash()));
        BOOST_REQUIRE(pindex != nullptr && !WITH_LOCK(cs_main, return pindex->PosCarriesQuorum()));

        {
            BlockValidationState st;
            BOOST_REQUIRE(m_node.chainman->ActiveChainstate().InvalidateBlock(st, pindex));
        }
        svc.InjectVerifiedCertForTesting(quorum_blk.GetBlockHeader(), pindex->nHeight, /*signer_count=*/3);
        {
            LOCK(cs_main);
            m_node.chainman->ActiveChainstate().ResetBlockFailureFlags(pindex);
        }
        svc.NotifyBlocksRevived({esc_blk.GetHash()});
        svc.FlushForTesting();
        BOOST_CHECK(WITH_LOCK(cs_main, return pindex->PosCarriesQuorum()));
    }
    {
        // 3c: PosProducer::SubmitAssembled with 3-seat QUORUM when 4-seat ESCAPE is already stored on disk.
        const TestStaker* leader = nullptr;
        const CBlockIndex* parent = nullptr;
        CBlock esc_blk = build_template_on_tip(120, leader, parent);
        CBlock quorum_blk = esc_blk;
        sign_round_solution(esc_blk, parent, *leader, PosRoundCertForm::ESCAPE, 0, /*signers_to_include=*/4);
        sign_round_solution(quorum_blk, parent, *leader, PosRoundCertForm::QUORUM, 0, /*signers_to_include=*/3);

        bool new_blk = false;
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(Params(), std::make_shared<const CBlock>(esc_blk), true, &new_blk));
        CBlockIndex* pindex = WITH_LOCK(cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(esc_blk.GetHash()));
        BOOST_REQUIRE(pindex != nullptr && !WITH_LOCK(cs_main, return pindex->PosCarriesQuorum()));

        PosProducer producer(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});
        BOOST_REQUIRE(producer.SubmitAssembledForTesting(
            std::make_shared<CBlock>(quorum_blk), pindex->nHeight, /*round_index=*/0,
            /*members_n=*/3, /*signer_units=*/3, /*carries_quorum=*/true));
        BOOST_CHECK(WITH_LOCK(cs_main, return pindex->PosCarriesQuorum()));
    }

    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(persisted_round_committee_fallback_beyond_depth_64_and_delivery_gated_recording)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();
    svc.ResetForTesting();
    PosRoundCommitteesResetForTesting();
    fs::remove(gArgs.GetDataDirNet() / "posroundcommittees.dat");

    g_pos_round_certs_height = 1;
    g_con_bitcoin_anchor = false;
    g_validate_anchor = false;

    std::vector<TestStaker> stakers;
    std::map<CPubKey, std::vector<unsigned char>> sk_by_pub;
    for (int i = 0; i < 4; ++i) {
        stakers.push_back(MakeStaker());
        reg.SetStake(stakers.back().pub, 100 * COIN);
        reg.SetBls(stakers.back().pub, stakers.back().bls_pk);
        sk_by_pub[stakers.back().pub] = stakers.back().bls_sk;
    }

    struct RestoreMockTime {
        ~RestoreMockTime() { SetMockTime(0); }
    } restore_mock_time;

    const uint256& genesis_hash = Params().GetConsensus().hashGenesisBlock;
    const CBlockIndex* genesis = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Genesis());
    BOOST_REQUIRE(genesis != nullptr);

    auto make_round_quorum_hdr = [&](const uint256& parent_hash,
                                     const uint256& child_seed,
                                     int child_height,
                                     uint32_t nTime,
                                     const TestStaker& leader,
                                     size_t signers_to_include) {
        const PosCommitteeSeats comm = PosPublicCommitteeSeats(reg, child_seed, child_height);
        CBlockHeader hdr;
        hdr.nVersion = 0x20000000;
        hdr.hashPrevBlock = parent_hash;
        hdr.nTime = nTime;
        hdr.block_height = child_height;
        hdr.proof.challenge = BuildPosBlsChallenge(leader.pub);
        const uint256 bh = hdr.GetHash();

        std::vector<unsigned char> lsig;
        BOOST_REQUIRE(leader.key.Sign(bh, lsig));

        const uint256 digest = PosPrecommitDigest(genesis_hash, (uint32_t)child_height, parent_hash, /*round=*/0, bh);
        std::vector<std::vector<unsigned char>> sigs;
        std::vector<unsigned char> bf((comm.members.size() + 7) / 8, 0);
        int signed_seats = 0;
        const size_t count = std::min(signers_to_include, comm.members.size());
        for (size_t i = 0; i < count; ++i) {
            auto sig = BlsSignIn(BlsDomain::PRECOMMIT, sk_by_pub.at(comm.members[i]), Span<const unsigned char>(digest.begin(), 32));
            BOOST_REQUIRE(sig.has_value());
            sigs.push_back(*sig);
            PosBitfieldSet(bf, i);
            signed_seats += comm.seats[i];
        }
        auto agg = BlsAggregate(sigs);
        BOOST_REQUIRE(agg.has_value());

        PosRoundCert rc;
        rc.form = PosRoundCertForm::QUORUM;
        rc.round = 0;
        rc.leader_sig = std::move(lsig);
        rc.agg_sig = std::move(*agg);
        rc.bitfield = std::move(bf);
        rc.seats = signed_seats;
        hdr.proof.solution = BuildPosRoundCertSolution(rc, comm.members.size());
        return hdr;
    };

    // Part 1: PosRecordRoundCommittee MUST NOT run inside ExecutePairingJob before DeliverVerifiedQuorum's
    // startup-epoch and parent/self-tombstone gates!
    {
        svc.SeedStartupTip();
        const uint256 g_seed = PosSeedForChild(genesis);
        const CBlockHeader h1_hdr = make_round_quorum_hdr(
            genesis->GetBlockHash(), g_seed, /*child_height=*/1, genesis->GetBlockTime() + 60, stakers[0], 3);

        svc.SetPreDeliveryHookForTesting([&](const uint256& bh) {
            if (bh == h1_hdr.GetHash()) {
                svc.NotifyBlockInvalidated(genesis->GetBlockHash());
            }
        });
        BOOST_REQUIRE(svc.SubmitCertificate(h1_hdr, 5201) == PosCertOutcome::QueuedForVerification);
        svc.FlushForTesting();
        svc.SetPreDeliveryHookForTesting(nullptr);

        BOOST_CHECK(!PosRoundCommitteeOf(genesis->GetBlockHash()).has_value());
        BOOST_CHECK(!svc.HasVerifiedCertForTesting(h1_hdr.GetHash()));
    }

    // Part 2: Historical round-cert verification when parent is > 64 blocks deep (beyond ANCESTOR_RECOVERY_MAX_DEPTH)
    // AND blocks lack BLOCK_HAVE_UNDO (pruned node), consulting PosRoundCommitteeOf(parent_hash)!
    {
        svc.ResetForTesting();
        PosRoundCommitteesResetForTesting();

        // Synthesize an active chain of 70 blocks above genesis so genesis (height 0) is at depth 70 (> 64)
        // and clear BLOCK_HAVE_UNDO on all synthetic chain blocks.
        std::vector<std::unique_ptr<CBlockIndex>> synth_nodes;
        std::vector<uint256> synth_hashes;
        std::vector<std::pair<CBlockIndex*, uint32_t>> saved_undo_flags;
        CBlockIndex* saved_tip = nullptr;
        {
            LOCK(cs_main);
            saved_tip = m_node.chainman->ActiveChain().Tip();
            CBlockIndex* prev = const_cast<CBlockIndex*>(genesis);
            for (int h = 1; h <= 70; ++h) {
                const uint256 bh = InsecureRand256();
                synth_hashes.push_back(bh);
                auto idx = std::make_unique<CBlockIndex>(CBlockHeader{});
                idx->pprev = prev;
                idx->nHeight = h;
                idx->nTime = prev->nTime + 10;
                idx->nChainWork = prev->nChainWork;
                idx->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA; // Deliberately lacks BLOCK_HAVE_UNDO!
                auto it = m_node.chainman->m_blockman.m_block_index.emplace(bh, idx.get()).first;
                idx->phashBlock = &it->first;
                idx->BuildSkip();
                prev = idx.get();
                synth_nodes.push_back(std::move(idx));
            }
            m_node.chainman->ActiveChain().SetTip(prev);
        }
        struct CleanupChain {
            ChainstateManager* cm;
            CBlockIndex* orig_tip;
            std::vector<uint256>* hashes;
            ~CleanupChain()
            {
                LOCK(cs_main);
                cm->ActiveChain().SetTip(orig_tip);
                for (const uint256& h : *hashes) {
                    cm->m_blockman.m_block_index.erase(h);
                }
            }
        } cleanup_chain{m_node.chainman.get(), saved_tip, &synth_hashes};

        // Persist the height-1 committee record for parent = genesis (depth 70 > 64, no undo data).
        const uint256 g_seed = PosSeedForChild(genesis);
        const PosCommitteeSeats g_comm = PosPublicCommitteeSeats(reg, g_seed, 1);
        PosRoundCommitteeRecord persisted;
        persisted.height = 1;
        persisted.parent = genesis->GetBlockHash();
        persisted.quorum = PosSlotQuorumAt(reg, 1);
        persisted.seats = g_comm.seats;
        for (const CPubKey& m : g_comm.members) {
            persisted.bls.push_back(reg.GetBls(m));
        }
        for (const auto& [pk, w] : reg.Weights()) {
            if (w > 0) persisted.leader_weights.emplace(pk, w);
        }
        persisted.has_leader_weights = true;
        PosRecordRoundCommittee(persisted);
        BOOST_REQUIRE(PosRoundCommitteeOf(genesis->GetBlockHash()).has_value());

        // Seed service at height-70 tip ONLY (so height-0 genesis has NO snapshot in m_active_snapshots!).
        svc.SeedStartupTip();
        const CBlockHeader deep_quorum_hdr = make_round_quorum_hdr(
            genesis->GetBlockHash(), g_seed, /*child_height=*/1, genesis->GetBlockTime() + 90, stakers[1], 3);

        // Forged aggregate signature against persisted committee MUST be rejected without verifying!
        CBlockHeader forged_deep_hdr = deep_quorum_hdr;
        {
            auto parsed = ParsePosRoundCertSolution(deep_quorum_hdr.proof.solution);
            BOOST_REQUIRE(parsed.has_value());
            const uint256 bogus = InsecureRand256();
            parsed->agg_sig = *BlsSignIn(BlsDomain::PRECOMMIT, stakers[0].bls_sk, Span<const unsigned char>(bogus.begin(), 32));
            forged_deep_hdr.proof.solution = BuildPosRoundCertSolution(*parsed, g_comm.members.size());
        }
        (void)svc.SubmitCertificate(forged_deep_hdr, 5202);
        svc.FlushForTesting();
        BOOST_CHECK(!svc.HasVerifiedCertificate(forged_deep_hdr.GetHash()));

        // Valid round QUORUM certificate on depth-70 parent without undo data MUST verify via PosRoundCommitteeOf!
        (void)svc.SubmitCertificate(deep_quorum_hdr, 5203);
        svc.FlushForTesting();
        BOOST_CHECK(svc.HasVerifiedCertificate(deep_quorum_hdr.GetHash()));
        BOOST_CHECK_EQUAL(svc.GetStats().ancestor_undo_recoveries, 0U);
    }

    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(terminal_only_verified_quorum_has_verified_certificate_and_invalidation)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();
    svc.ResetForTesting();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }

    svc.SeedStartupTip();
    const CBlockIndex* genesis = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Genesis());
    const uint256 g_seed = PosSeedForChild(genesis);
    const PosCommitteeSeats g_comm = PosPublicCommitteeSeats(reg, g_seed, 1);

    // Fill all MAX_VERIFIED_CERTS (256) slots at protected height 1 (tip + 1 when active_tip_height = 0):
    for (size_t i = 0; i < PosCertificateService::MAX_VERIFIED_CERTS; ++i) {
        const CBlockHeader fill_hdr = SignPublicBitfieldCert(
            genesis->GetBlockHash(), g_seed, 1, genesis->GetBlockTime() + 100 + (uint32_t)i,
            stakers[i % 4], stakers, g_comm, 3);
        svc.NoteLocalCertificate(fill_hdr, /*height=*/1, /*signer_count=*/3, /*active_tip_height=*/0);
    }
    BOOST_REQUIRE_EQUAL(svc.GetStats().verified_certs, PosCertificateService::MAX_VERIFIED_CERTS);

    const uint256 rival_parent_hash = InsecureRand256();
    const CBlockHeader term_only_hdr = SignPublicBitfieldCert(
        rival_parent_hash, g_seed, /*child_height=*/2, genesis->GetBlockTime() + 900,
        stakers[0], stakers, g_comm, 3);
    const uint256 term_bh = term_only_hdr.GetHash();

    // At height 2 (> tip + 1) with all 256 m_verified_certs slots pinned at height 1,
    // NoteLocalCertificate stores VerifiedQuorum in m_terminal_cache ONLY.
    svc.NoteLocalCertificate(term_only_hdr, /*height=*/2, /*signer_count=*/3, /*active_tip_height=*/0);
    BOOST_REQUIRE(!svc.HasVerifiedCertForTesting(term_bh));

    // HasVerifiedCertificate MUST recognize the terminal-only VerifiedQuorum verdict AND honor parent & self invalidation!
    BOOST_CHECK(svc.HasVerifiedCertificate(term_bh));

    svc.NotifyBlockInvalidated(rival_parent_hash);
    BOOST_CHECK(!svc.HasVerifiedCertificate(term_bh));

    // Clear tombstones by re-seeding a fresh terminal-only entry on a second parent and testing self-invalidation too.
    const uint256 rival_parent2 = InsecureRand256();
    const CBlockHeader term_only_hdr2 = SignPublicBitfieldCert(
        rival_parent2, g_seed, /*child_height=*/2, genesis->GetBlockTime() + 950,
        stakers[1], stakers, g_comm, 3);
    const uint256 term_bh2 = term_only_hdr2.GetHash();
    svc.NoteLocalCertificate(term_only_hdr2, /*height=*/2, /*signer_count=*/3, /*active_tip_height=*/0);
    BOOST_REQUIRE(!svc.HasVerifiedCertForTesting(term_bh2));
    BOOST_CHECK(svc.HasVerifiedCertificate(term_bh2));

    svc.NotifyBlockInvalidated(term_bh2);
    BOOST_CHECK(!svc.HasVerifiedCertificate(term_bh2));

    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(persisted_round_committee_leader_eligibility_differential_and_reload)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();
    svc.ResetForTesting();
    PosRoundCommitteesResetForTesting();
    fs::remove(gArgs.GetDataDirNet() / "posroundcommittees.dat");

    const uint64_t saved_min_stake = g_pos_min_stake;
    struct RestoreMinStake {
        uint64_t saved;
        ~RestoreMinStake()
        {
            g_pos_min_stake = saved;
            SetMockTime(0);
        }
    } restore_min_stake{saved_min_stake};

    g_pos_min_stake = 40 * COIN;
    g_pos_round_certs_height = 1;
    g_con_bitcoin_anchor = false;
    g_validate_anchor = false;

    std::vector<TestStaker> comm_stakers;
    std::map<CPubKey, std::vector<unsigned char>> sk_by_pub;
    for (int i = 0; i < 4; ++i) {
        comm_stakers.push_back(MakeStaker());
        reg.SetStake(comm_stakers.back().pub, 100 * COIN);
        reg.SetBls(comm_stakers.back().pub, comm_stakers.back().bls_pk);
        sk_by_pub[comm_stakers.back().pub] = comm_stakers.back().bls_sk;
    }

    // Zero-weight staker (not in registry), below-minimum staker (20 < 40),
    // and an eligible leader without a registered BLS key (eligible to lead, not in committee).
    const TestStaker zero_leader = MakeStaker();
    const TestStaker submin_leader = MakeStaker();
    reg.SetStake(submin_leader.pub, 20 * COIN);
    reg.SetBls(submin_leader.pub, submin_leader.bls_pk);
    sk_by_pub[submin_leader.pub] = submin_leader.bls_sk;

    const TestStaker eligible_noncomm_leader = MakeStaker();
    reg.SetStake(eligible_noncomm_leader.pub, 60 * COIN);

    const uint256& genesis_hash = Params().GetConsensus().hashGenesisBlock;
    const CBlockIndex* genesis = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Genesis());
    BOOST_REQUIRE(genesis != nullptr);
    const uint256 g_seed = PosSeedForChild(genesis);
    const PosCommitteeSeats g_comm = PosPublicCommitteeSeats(reg, g_seed, 1);
    BOOST_REQUIRE_EQUAL(g_comm.members.size(), 4U);

    auto make_round_quorum_hdr = [&](uint32_t nTime, const TestStaker& leader) {
        CBlockHeader hdr;
        hdr.nVersion = 0x20000000;
        hdr.hashPrevBlock = genesis->GetBlockHash();
        hdr.nTime = nTime;
        hdr.block_height = 1;
        hdr.proof.challenge = BuildPosBlsChallenge(leader.pub);
        const uint256 bh = hdr.GetHash();

        std::vector<unsigned char> lsig;
        BOOST_REQUIRE(leader.key.Sign(bh, lsig));

        const uint256 digest = PosPrecommitDigest(genesis_hash, 1, genesis->GetBlockHash(), /*round=*/0, bh);
        std::vector<std::vector<unsigned char>> sigs;
        std::vector<unsigned char> bf((g_comm.members.size() + 7) / 8, 0);
        int signed_seats = 0;
        for (size_t i = 0; i < 3; ++i) {
            auto sig = BlsSignIn(BlsDomain::PRECOMMIT, sk_by_pub.at(g_comm.members[i]), Span<const unsigned char>(digest.begin(), 32));
            BOOST_REQUIRE(sig.has_value());
            sigs.push_back(*sig);
            PosBitfieldSet(bf, i);
            signed_seats += g_comm.seats[i];
        }
        auto agg = BlsAggregate(sigs);
        BOOST_REQUIRE(agg.has_value());

        PosRoundCert rc;
        rc.form = PosRoundCertForm::QUORUM;
        rc.round = 0;
        rc.leader_sig = std::move(lsig);
        rc.agg_sig = std::move(*agg);
        rc.bitfield = std::move(bf);
        rc.seats = signed_seats;
        hdr.proof.solution = BuildPosRoundCertSolution(rc, g_comm.members.size());
        return hdr;
    };

    // 1. Authoritative snapshot baseline at depth 0:
    svc.SeedStartupTip();
    const CBlockHeader snap_zero = make_round_quorum_hdr(genesis->GetBlockTime() + 60, zero_leader);
    const CBlockHeader snap_submin = make_round_quorum_hdr(genesis->GetBlockTime() + 61, submin_leader);
    const CBlockHeader snap_noncomm = make_round_quorum_hdr(genesis->GetBlockTime() + 62, eligible_noncomm_leader);
    const CBlockHeader snap_comm = make_round_quorum_hdr(genesis->GetBlockTime() + 63, comm_stakers[0]);

    const PosCertOutcome snap_out_zero = svc.SubmitCertificate(snap_zero, 5301);
    const PosCertOutcome snap_out_submin = svc.SubmitCertificate(snap_submin, 5302);
    const PosCertOutcome snap_out_noncomm = svc.SubmitCertificate(snap_noncomm, 5303);
    const PosCertOutcome snap_out_comm = svc.SubmitCertificate(snap_comm, 5304);
    svc.FlushForTesting();

    BOOST_CHECK(snap_out_zero == PosCertOutcome::ContextRejected);
    BOOST_CHECK(snap_out_submin == PosCertOutcome::ContextRejected);
    BOOST_CHECK(snap_out_noncomm == PosCertOutcome::QueuedForVerification);
    BOOST_CHECK(snap_out_comm == PosCertOutcome::QueuedForVerification);
    BOOST_CHECK(!svc.HasVerifiedCertificate(snap_zero.GetHash()));
    BOOST_CHECK(!svc.HasVerifiedCertificate(snap_submin.GetHash()));
    BOOST_CHECK(svc.HasVerifiedCertificate(snap_noncomm.GetHash()));
    BOOST_CHECK(svc.HasVerifiedCertificate(snap_comm.GetHash()));
    BOOST_CHECK_EQUAL(svc.GetStats().pre_pairing_leader_rejects, 2U);

    // Flush the recorded committee for `genesis` to posroundcommittees.dat and force an actual persistence reload!
    BOOST_REQUIRE(PosRoundCommitteeOf(genesis->GetBlockHash()).has_value());
    BOOST_REQUIRE(PosRoundCommitteesFlush(-1, nullptr));
    PosRoundCommitteesResetForTesting();
    BOOST_REQUIRE(PosRoundCommitteeOf(genesis->GetBlockHash()).has_value());

    // 2. Persisted-record fallback beyond depth 64 (depth 70, no undo data, reloaded from disk):
    std::vector<std::unique_ptr<CBlockIndex>> synth_nodes;
    std::vector<uint256> synth_hashes;
    CBlockIndex* saved_tip = nullptr;
    {
        LOCK(cs_main);
        saved_tip = m_node.chainman->ActiveChain().Tip();
        CBlockIndex* prev = const_cast<CBlockIndex*>(genesis);
        for (int h = 1; h <= 70; ++h) {
            const uint256 bh = InsecureRand256();
            synth_hashes.push_back(bh);
            auto idx = std::make_unique<CBlockIndex>(CBlockHeader{});
            idx->pprev = prev;
            idx->nHeight = h;
            idx->nTime = prev->nTime + 10;
            idx->nChainWork = prev->nChainWork;
            idx->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
            auto it = m_node.chainman->m_blockman.m_block_index.emplace(bh, idx.get()).first;
            idx->phashBlock = &it->first;
            idx->BuildSkip();
            prev = idx.get();
            synth_nodes.push_back(std::move(idx));
        }
        m_node.chainman->ActiveChain().SetTip(prev);
    }
    struct CleanupChain {
        ChainstateManager* cm;
        CBlockIndex* orig_tip;
        std::vector<uint256>* hashes;
        ~CleanupChain()
        {
            LOCK(cs_main);
            cm->ActiveChain().SetTip(orig_tip);
            for (const uint256& h : *hashes) {
                cm->m_blockman.m_block_index.erase(h);
            }
        }
    } cleanup_chain{m_node.chainman.get(), saved_tip, &synth_hashes};

    svc.ResetForTesting();
    svc.SeedStartupTip();

    const CBlockHeader rec_zero = make_round_quorum_hdr(genesis->GetBlockTime() + 160, zero_leader);
    const CBlockHeader rec_submin = make_round_quorum_hdr(genesis->GetBlockTime() + 161, submin_leader);
    const CBlockHeader rec_noncomm = make_round_quorum_hdr(genesis->GetBlockTime() + 162, eligible_noncomm_leader);
    const CBlockHeader rec_comm = make_round_quorum_hdr(genesis->GetBlockTime() + 163, comm_stakers[0]);

    (void)svc.SubmitCertificate(rec_zero, 5311);
    (void)svc.SubmitCertificate(rec_submin, 5312);
    (void)svc.SubmitCertificate(rec_noncomm, 5313);
    (void)svc.SubmitCertificate(rec_comm, 5314);
    svc.FlushForTesting();

    // Differential parity with snapshot admission: zero-weight and below-minimum leaders MUST be rejected,
    // while both non-committee and committee eligible leaders MUST verify cleanly!
    BOOST_CHECK_EQUAL(svc.HasVerifiedCertificate(rec_zero.GetHash()), svc.HasVerifiedCertificate(snap_zero.GetHash()));
    BOOST_CHECK_EQUAL(svc.HasVerifiedCertificate(rec_submin.GetHash()), svc.HasVerifiedCertificate(snap_submin.GetHash()));
    BOOST_CHECK(!svc.HasVerifiedCertificate(rec_zero.GetHash()));
    BOOST_CHECK(!svc.HasVerifiedCertificate(rec_submin.GetHash()));
    BOOST_CHECK(svc.HasVerifiedCertificate(rec_noncomm.GetHash()));
    BOOST_CHECK(svc.HasVerifiedCertificate(rec_comm.GetHash()));
    BOOST_CHECK_EQUAL(svc.GetStats().pre_pairing_leader_rejects, 2U);

    // Ensure neither ineligible-leader certificate entered signing-record held blocks.
    for (const PosSigningHeld& held : PosSigningHeldBlocks()) {
        BOOST_CHECK(held.hash != rec_zero.GetHash());
        BOOST_CHECK(held.hash != rec_submin.GetHash());
    }

    svc.ResetForTesting();
    PosRoundCommitteesResetForTesting();
    fs::remove(gArgs.GetDataDirNet() / "posroundcommittees.dat");
}

BOOST_AUTO_TEST_CASE(saturated_verified_certs_escape_to_quorum_upgrades_and_rules_id_invalidation)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();
    svc.ResetForTesting();
    PosRoundCommitteesResetForTesting();

    const uint64_t saved_min_stake = g_pos_min_stake;
    struct RestoreState {
        uint64_t min_stake;
        ~RestoreState()
        {
            g_pos_min_stake = min_stake;
            SetMockTime(0);
        }
    } restore_state{saved_min_stake};

    g_pos_round_certs_height = 2;
    g_con_bitcoin_anchor = false;
    g_validate_anchor = false;

    std::vector<TestStaker> stakers;
    std::vector<CKey> all_comm_keys;
    std::map<CPubKey, std::vector<unsigned char>> sk_by_pub;
    for (int i = 0; i < 4; ++i) {
        stakers.push_back(MakeStaker());
        all_comm_keys.push_back(stakers.back().key);
        reg.SetStake(stakers.back().pub, 100 * COIN);
        reg.SetBls(stakers.back().pub, stakers.back().bls_pk);
        sk_by_pub[stakers.back().pub] = stakers.back().bls_sk;
    }

    {
        PosProduceResult base_res;
        std::string err;
        PosProduceError ek = PosProduceError::NONE;
        BOOST_REQUIRE_MESSAGE(
            ProducePosBlock(*m_node.chainman, *m_node.mempool, Params(), stakers[0].key, all_comm_keys, base_res, err, ek),
            err);
    }

    const uint256& genesis_hash = Params().GetConsensus().hashGenesisBlock;

    auto sign_round_solution = [&](CBlock& blk,
                                   const CBlockIndex* parent,
                                   const TestStaker& leader,
                                   PosRoundCertForm form,
                                   uint32_t round,
                                   size_t signers_to_include) {
        const int child_height = parent->nHeight + 1;
        const PosCommitteeSeats comm = PosPublicCommitteeSeats(reg, PosSeedForChild(parent), child_height);
        const uint256 bh = blk.GetHash();
        std::vector<unsigned char> lsig;
        BOOST_REQUIRE(leader.key.Sign(bh, lsig));

        const uint256 digest = (form == PosRoundCertForm::QUORUM)
            ? PosPrecommitDigest(genesis_hash, (uint32_t)child_height, parent->GetBlockHash(), round, bh)
            : PosValveDigest(genesis_hash, bh);
        const BlsDomain domain = (form == PosRoundCertForm::QUORUM) ? BlsDomain::PRECOMMIT : BlsDomain::VALVE;

        std::vector<std::vector<unsigned char>> sigs;
        std::vector<unsigned char> bf((comm.members.size() + 7) / 8, 0);
        int signed_seats = 0;
        const size_t count = std::min(signers_to_include, comm.members.size());
        for (size_t i = 0; i < count; ++i) {
            auto sig = BlsSignIn(domain, sk_by_pub.at(comm.members[i]), Span<const unsigned char>(digest.begin(), 32));
            BOOST_REQUIRE(sig.has_value());
            sigs.push_back(*sig);
            PosBitfieldSet(bf, i);
            signed_seats += comm.seats[i];
        }
        auto agg = BlsAggregate(sigs);
        BOOST_REQUIRE(agg.has_value());

        PosRoundCert rc;
        rc.form = form;
        rc.round = (form == PosRoundCertForm::QUORUM) ? round : 0;
        rc.leader_sig = std::move(lsig);
        rc.agg_sig = std::move(*agg);
        rc.bitfield = std::move(bf);
        rc.seats = signed_seats;
        blk.proof.solution = BuildPosRoundCertSolution(rc, comm.members.size());
    };

    auto build_template_on_tip = [&](uint32_t time_offset, const TestStaker*& leader_out, const CBlockIndex*& parent_out) {
        parent_out = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
        BOOST_REQUIRE(parent_out != nullptr);
        const uint256 seed = PosSeedForChild(parent_out);
        leader_out = nullptr;
        uint256 best_beta;
        std::vector<unsigned char> best_vrf_pf;
        for (const TestStaker& s : stakers) {
            auto pf = VrfProve(s.key, Span<const unsigned char>(seed.begin(), 32));
            BOOST_REQUIRE(pf.has_value());
            uint256 beta;
            BOOST_REQUIRE(VrfVerify(s.pub, Span<const unsigned char>(seed.begin(), 32), *pf, beta));
            if (!leader_out || beta < best_beta) {
                leader_out = &s;
                best_beta = beta;
                best_vrf_pf = *pf;
            }
        }
        BOOST_REQUIRE(leader_out != nullptr);

        std::vector<CScript> vrf_comm{BuildPosVrfCommitment(best_vrf_pf)};
        const bool saved_anchor_flag = g_con_bitcoin_anchor;
        g_con_bitcoin_anchor = false;
        auto tmpl = node::BlockAssembler(m_node.chainman->ActiveChainstate(), *m_node.mempool, Params())
                        .CreateNewBlock(PosLeaderFeeScript(leader_out->pub), std::chrono::seconds(0), nullptr,
                                        &vrf_comm, &leader_out->pub, &best_vrf_pf, nullptr);
        g_con_bitcoin_anchor = saved_anchor_flag;
        BOOST_REQUIRE(tmpl != nullptr);
        CBlock blk = tmpl->block;
        blk.nTime = std::max<uint32_t>(blk.nTime, parent_out->GetBlockTime() + time_offset);
        SetMockTime((int64_t)blk.nTime + 5);
        blk.m_anchor_height = parent_out->m_anchor_height + POS_ESCAPING_STALL_ANCHOR_GAP;
        blk.m_anchor_hash = InsecureRand256();
        blk.proof.challenge = BuildPosBlsChallenge(leader_out->pub);
        {
            LOCK(cs_main);
            unsigned int extra_nonce = 0;
            node::IncrementExtraNonce(&blk, parent_out, extra_nonce);
        }
        return blk;
    };

    auto saturate_verified_certs_at = [&](const CBlockIndex* parent, int count) {
        const int h = parent->nHeight + 1;
        for (int i = 0; i < count; ++i) {
            CBlock dummy;
            dummy.nVersion = 0x20000000;
            dummy.hashPrevBlock = parent->GetBlockHash();
            dummy.nTime = parent->GetBlockTime() + 1000 + (uint32_t)i;
            dummy.block_height = h;
            dummy.proof.challenge = BuildPosBlsChallenge(stakers[i % 4].pub);
            sign_round_solution(dummy, parent, stakers[i % 4], PosRoundCertForm::QUORUM, 0, 3);
            svc.NoteLocalCertificate(dummy.GetBlockHeader(), h, /*signer_count=*/3, parent->nHeight);
        }
    };

    g_con_bitcoin_anchor = true;
    g_validate_anchor = false;
    svc.SeedStartupTip();

    // 1. Cert-first arrival with m_verified_certs saturated (verified QUORUM cert evicted from m_verified_certs
    // BEFORE the 4-seat ESCAPE block body arrives): body arrival MUST still upgrade ESCAPE -> QUORUM!
    {
        const TestStaker* leader = nullptr;
        const CBlockIndex* parent = nullptr;
        CBlock esc_blk = build_template_on_tip(120, leader, parent);
        CBlock quorum_blk = esc_blk;
        sign_round_solution(esc_blk, parent, *leader, PosRoundCertForm::ESCAPE, 0, /*signers_to_include=*/4);
        sign_round_solution(quorum_blk, parent, *leader, PosRoundCertForm::QUORUM, 0, /*signers_to_include=*/3);

        svc.SeedStartupTip();
        BOOST_REQUIRE(svc.SubmitCertificate(quorum_blk.GetBlockHeader(), 5401) == PosCertOutcome::QueuedForVerification);
        svc.FlushForTesting();
        BOOST_REQUIRE(svc.HasVerifiedCertForTesting(quorum_blk.GetHash()));

        saturate_verified_certs_at(parent, (int)PosCertificateService::MAX_VERIFIED_CERTS);
        BOOST_REQUIRE(!svc.HasVerifiedCertForTesting(quorum_blk.GetHash()));
        BOOST_CHECK(svc.HasVerifiedCertificate(quorum_blk.GetHash()));

        bool new_blk = false;
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(Params(), std::make_shared<const CBlock>(esc_blk), true, &new_blk));
        const CBlockIndex* pindex = WITH_LOCK(cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(esc_blk.GetHash()));
        BOOST_REQUIRE(pindex != nullptr);
        BOOST_CHECK_MESSAGE(WITH_LOCK(cs_main, return pindex->PosCarriesQuorum()),
                            "saturated m_verified_certs dropped cert-first ESCAPE -> QUORUM upgrade");
    }

    // 2. Body-first / terminal-only DuplicateVerified resubmission when m_verified_certs is saturated at tip + 1
    // and the target ESCAPE block sits on an off-tip / higher height (parent_h + 2 > active_tip + 1 -> terminal-only!):
    // resubmitting the verified QUORUM header (returning DuplicateVerified) MUST re-enter ESCAPE -> QUORUM upgrade!
    {
        const TestStaker* leader = nullptr;
        const CBlockIndex* parent = nullptr;
        CBlock esc_blk = build_template_on_tip(120, leader, parent);
        CBlock quorum_blk = esc_blk;
        sign_round_solution(esc_blk, parent, *leader, PosRoundCertForm::ESCAPE, 0, /*signers_to_include=*/4);
        sign_round_solution(quorum_blk, parent, *leader, PosRoundCertForm::QUORUM, 0, /*signers_to_include=*/3);

        // First connect the 4-seat ESCAPE body so it sits indexed as ESCAPE (!PosCarriesQuorum).
        bool new_blk = false;
        BOOST_REQUIRE(m_node.chainman->ProcessNewBlock(Params(), std::make_shared<const CBlock>(esc_blk), true, &new_blk));
        CBlockIndex* pindex = WITH_LOCK(cs_main, return m_node.chainman->m_blockman.LookupBlockIndex(esc_blk.GetHash()));
        BOOST_REQUIRE(pindex != nullptr && !WITH_LOCK(cs_main, return pindex->PosCarriesQuorum()));

        // Pin all 256 m_verified_certs slots at active_tip_height = parent->nHeight - 1 (protected heights
        // parent->nHeight - 1 and parent->nHeight), then record quorum_blk at pindex->nHeight == parent->nHeight + 1
        // with active_tip_height = parent->nHeight - 1 so RecordVerifiedCertLocked takes the terminal-only branch!
        BOOST_REQUIRE_GE(parent->nHeight, 1);
        const CBlockIndex* prev_parent = parent->pprev;
        BOOST_REQUIRE(prev_parent != nullptr);
        for (int i = 0; i < (int)PosCertificateService::MAX_VERIFIED_CERTS; ++i) {
            CBlock dummy;
            dummy.nVersion = 0x20000000;
            dummy.hashPrevBlock = prev_parent->GetBlockHash();
            dummy.nTime = prev_parent->GetBlockTime() + 3000 + (uint32_t)i;
            dummy.block_height = parent->nHeight;
            dummy.proof.challenge = BuildPosBlsChallenge(stakers[i % 4].pub);
            sign_round_solution(dummy, prev_parent, stakers[i % 4], PosRoundCertForm::QUORUM, 0, 3);
            svc.NoteLocalCertificate(dummy.GetBlockHeader(), parent->nHeight, /*signer_count=*/3, prev_parent->nHeight);
        }
        svc.NoteLocalCertificate(quorum_blk.GetBlockHeader(), pindex->nHeight, /*signer_count=*/3, prev_parent->nHeight);
        BOOST_REQUIRE(!svc.HasVerifiedCertForTesting(quorum_blk.GetHash()));
        BOOST_REQUIRE(svc.HasVerifiedCertificate(quorum_blk.GetHash()));
        BOOST_REQUIRE(!WITH_LOCK(cs_main, return pindex->PosCarriesQuorum()));

        const PosCertOutcome dup_out = svc.SubmitCertificate(quorum_blk.GetBlockHeader(), 5402);
        svc.FlushForTesting();
        BOOST_CHECK(dup_out == PosCertOutcome::DuplicateVerified);
        BOOST_CHECK_MESSAGE(WITH_LOCK(cs_main, return pindex->PosCarriesQuorum()),
                            "terminal-only DuplicateVerified resubmission failed to upgrade ESCAPE -> QUORUM");
    }

    // 3. Rules-ID change MUST invalidate positive verdicts in BOTH m_verified_certs AND terminal-only caches!
    {
        const CBlockIndex* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
        BOOST_REQUIRE(tip != nullptr && tip->pprev != nullptr);
        const CBlockIndex* prev_tip = tip->pprev;

        for (int i = 0; i < (int)PosCertificateService::MAX_VERIFIED_CERTS; ++i) {
            CBlock dummy;
            dummy.nVersion = 0x20000000;
            dummy.hashPrevBlock = prev_tip->GetBlockHash();
            dummy.nTime = prev_tip->GetBlockTime() + 5000 + (uint32_t)i;
            dummy.block_height = tip->nHeight;
            dummy.proof.challenge = BuildPosBlsChallenge(stakers[i % 4].pub);
            sign_round_solution(dummy, prev_tip, stakers[i % 4], PosRoundCertForm::QUORUM, 0, 3);
            svc.NoteLocalCertificate(dummy.GetBlockHeader(), tip->nHeight, /*signer_count=*/3, prev_tip->nHeight);
        }

        CBlock term_blk;
        term_blk.nVersion = 0x20000000;
        term_blk.hashPrevBlock = tip->GetBlockHash();
        term_blk.nTime = tip->GetBlockTime() + 500;
        term_blk.block_height = tip->nHeight + 1;
        term_blk.proof.challenge = BuildPosBlsChallenge(stakers[0].pub);
        sign_round_solution(term_blk, tip, stakers[0], PosRoundCertForm::QUORUM, 0, 3);
        svc.NoteLocalCertificate(term_blk.GetBlockHeader(), tip->nHeight + 1, /*signer_count=*/3, prev_tip->nHeight);
        BOOST_REQUIRE(!svc.HasVerifiedCertForTesting(term_blk.GetHash()));
        BOOST_REQUIRE(svc.HasVerifiedCertificate(term_blk.GetHash()));

        CBlock warm_blk;
        warm_blk.nVersion = 0x20000000;
        warm_blk.hashPrevBlock = tip->GetBlockHash();
        warm_blk.nTime = tip->GetBlockTime() + 2500;
        warm_blk.block_height = tip->nHeight + 1;
        warm_blk.proof.challenge = BuildPosBlsChallenge(stakers[1].pub);
        sign_round_solution(warm_blk, tip, stakers[1], PosRoundCertForm::QUORUM, 0, 3);
        svc.NoteLocalCertificate(warm_blk.GetBlockHeader(), tip->nHeight + 1, /*signer_count=*/3, tip->nHeight);
        BOOST_REQUIRE(svc.HasVerifiedCertForTesting(warm_blk.GetHash()));
        BOOST_REQUIRE(svc.HasVerifiedCertificate(warm_blk.GetHash()));
        BOOST_REQUIRE(svc.GetFullerVerifiedHeader(warm_blk.GetHash(), 0).has_value());

        // Changing effective rules (g_pos_min_stake enters PosComputeCertRulesId) MUST invalidate both positive caches!
        g_pos_min_stake += COIN;
        BOOST_CHECK(!svc.HasVerifiedCertificate(term_blk.GetHash()));
        BOOST_CHECK(!svc.HasVerifiedCertificate(warm_blk.GetHash()));
        BOOST_CHECK(!svc.GetFullerVerifiedHeader(warm_blk.GetHash(), 0).has_value());
    }

    svc.ResetForTesting();
    PosRoundCommitteesResetForTesting();
}

BOOST_AUTO_TEST_CASE(provisional_alt_cert_for_verified_block_hits_duplicate_fast_path_before_pairing)
{
    PosCertificateService& svc = PosCertificateService::GetInstance();
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();
    svc.ResetForTesting();

    std::vector<TestStaker> stakers;
    for (int i = 0; i < 4; ++i) stakers.push_back(MakeStaker());
    for (const TestStaker& s : stakers) {
        reg.SetStake(s.pub, 100 * COIN);
        reg.SetBls(s.pub, s.bls_pk);
    }

    int64_t clock_ms = 200000;
    svc.SetSteadyClockForTesting([&] { return clock_ms; });
    svc.SeedStartupTip();

    const CBlockIndex* genesis = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Genesis());
    BOOST_REQUIRE(genesis != nullptr);
    const uint256 g_seed = PosSeedForChild(genesis);
    const PosCommitteeSeats g_comm = PosPublicCommitteeSeats(reg, g_seed, 1);

    // Off-active rival parent with no authoritative rival snapshot, so worker attempts provisional path.
    const uint256 rival_p_hash = InsecureRand256();
    auto rival_p = std::make_unique<CBlockIndex>(CBlockHeader{});
    {
        LOCK(cs_main);
        rival_p->pprev = const_cast<CBlockIndex*>(genesis);
        rival_p->nHeight = 1;
        rival_p->nTime = genesis->nTime + 50;
        rival_p->nChainWork = genesis->nChainWork;
        rival_p->nStatus = BLOCK_VALID_TREE;
        auto it = m_node.chainman->m_blockman.m_block_index.emplace(rival_p_hash, rival_p.get()).first;
        rival_p->phashBlock = &it->first;
        rival_p->BuildSkip();
    }
    struct CleanupRp {
        ChainstateManager* cm;
        uint256 h;
        ~CleanupRp()
        {
            LOCK(cs_main);
            cm->m_blockman.m_block_index.erase(h);
        }
    } cleanup_rp{m_node.chainman.get(), rival_p_hash};

    const uint256 r_seed = PosSeedForChild(rival_p.get());
    const PosCommitteeSeats r_comm = PosPublicCommitteeSeats(reg, r_seed, 2);

    // 1. Warm verified block: record a 3-signer verified cert for block B, then submit an alternate 4-signer
    // provisional certificate (distinct content_id, same block_hash). Worker MUST hit duplicate fast path
    // before running any pairing!
    const CBlockHeader verified_3 = SignPublicBitfieldCert(
        rival_p_hash, r_seed, 2, rival_p->GetBlockTime() + 60, stakers[0], stakers, r_comm, 3);
    const CBlockHeader alt_prov_4 = SignPublicBitfieldCert(
        rival_p_hash, r_seed, 2, rival_p->GetBlockTime() + 60, stakers[0], stakers, r_comm, 4);
    BOOST_REQUIRE_EQUAL(verified_3.GetHash(), alt_prov_4.GetHash());
    BOOST_REQUIRE(PosGossipContentId(verified_3) != PosGossipContentId(alt_prov_4));

    svc.NoteLocalCertificate(verified_3, /*height=*/2, /*signer_count=*/3, /*active_tip_height=*/0);
    BOOST_REQUIRE(svc.HasVerifiedCertForTesting(verified_3.GetHash()));

    const uint64_t pairings_before_warm = svc.GetStats().pairing_verifications;
    const uint64_t prov_before_warm = svc.GetStats().provisional_verifications;
    BOOST_REQUIRE(svc.SubmitCertificate(alt_prov_4, 5501) == PosCertOutcome::MissingSnapshot);
    svc.FlushForTesting();
    BOOST_CHECK_EQUAL(svc.GetStats().pairing_verifications, pairings_before_warm);
    BOOST_CHECK_EQUAL(svc.GetStats().provisional_verifications, prov_before_warm);
    BOOST_CHECK_EQUAL(svc.GetStats().provisional_holds, 0U);

    // 2. Terminal-only verified block (saturated m_verified_certs at protected height 1):
    // alternate provisional cert for block B2 MUST ALSO hit duplicate fast path with zero pairings!
    for (size_t i = 0; i < PosCertificateService::MAX_VERIFIED_CERTS; ++i) {
        const CBlockHeader fill_hdr = SignPublicBitfieldCert(
            genesis->GetBlockHash(), g_seed, 1, genesis->GetBlockTime() + 100 + (uint32_t)i,
            stakers[i % 4], stakers, g_comm, 3);
        svc.NoteLocalCertificate(fill_hdr, /*height=*/1, /*signer_count=*/3, /*active_tip_height=*/0);
    }
    BOOST_REQUIRE_EQUAL(svc.GetStats().verified_certs, PosCertificateService::MAX_VERIFIED_CERTS);

    const CBlockHeader term_verified_3 = SignPublicBitfieldCert(
        rival_p_hash, r_seed, 2, rival_p->GetBlockTime() + 120, stakers[1], stakers, r_comm, 3);
    const CBlockHeader term_alt_prov_4 = SignPublicBitfieldCert(
        rival_p_hash, r_seed, 2, rival_p->GetBlockTime() + 120, stakers[1], stakers, r_comm, 4);
    BOOST_REQUIRE_EQUAL(term_verified_3.GetHash(), term_alt_prov_4.GetHash());

    svc.NoteLocalCertificate(term_verified_3, /*height=*/2, /*signer_count=*/3, /*active_tip_height=*/0);
    BOOST_REQUIRE(!svc.HasVerifiedCertForTesting(term_verified_3.GetHash()));
    BOOST_REQUIRE(svc.HasVerifiedCertificate(term_verified_3.GetHash()));

    const uint64_t pairings_before_term = svc.GetStats().pairing_verifications;
    const uint64_t prov_before_term = svc.GetStats().provisional_verifications;
    BOOST_REQUIRE(svc.SubmitCertificate(term_alt_prov_4, 5502) == PosCertOutcome::MissingSnapshot);
    svc.FlushForTesting();
    BOOST_CHECK_EQUAL(svc.GetStats().pairing_verifications, pairings_before_term);
    BOOST_CHECK_EQUAL(svc.GetStats().provisional_verifications, prov_before_term);
    BOOST_CHECK_EQUAL(svc.GetStats().provisional_holds, 0U);

    svc.SetSteadyClockForTesting(nullptr);
    svc.ResetForTesting();
}

BOOST_AUTO_TEST_CASE(persisted_round_committee_prc2_v2_fingerprint_refusal_refresh_and_v1_compat)
{
    StakeRegistry& reg = StakeRegistry::GetCanonicalInstance();
    reg.Clear();
    PosRoundCommitteesResetForTesting();
    const fs::path path = gArgs.GetDataDirNet() / "posroundcommittees.dat";
    fs::remove(path);

    const uint64_t saved_min_stake = g_pos_min_stake;
    const int saved_comm_size = g_pos_committee_size;
    struct RestoreCfg {
        uint64_t min_stake;
        int comm_size;
        fs::path file;
        ~RestoreCfg()
        {
            g_pos_min_stake = min_stake;
            g_pos_committee_size = comm_size;
            PosRoundCommitteesResetForTesting();
            fs::remove(file);
        }
    } restore_cfg{saved_min_stake, saved_comm_size, path};

    g_pos_min_stake = 40 * COIN;
    g_pos_committee_size = 5;

    const TestStaker s0 = MakeStaker();
    reg.SetStake(s0.pub, 100 * COIN);
    reg.SetBls(s0.pub, s0.bls_pk);

    const uint256 parent_hash = InsecureRand256();
    PosRoundCommitteeRecord rec1;
    rec1.height = 10;
    rec1.parent = parent_hash;
    rec1.quorum = 3;
    rec1.bls = {s0.bls_pk};
    rec1.seats = {4};
    rec1.leader_weights = {{s0.pub, 100 * COIN}};
    rec1.has_leader_weights = true;

    // 1. Persist v2 record and reload under identical election config -> accepted with matching fingerprint.
    const uint256 fp1 = PosElectionConfigFingerprint();
    PosRecordRoundCommittee(rec1);
    BOOST_REQUIRE(PosRoundCommitteesFlush(-1, nullptr));
    PosRoundCommitteesResetForTesting();
    const auto reloaded1 = PosRoundCommitteeOf(parent_hash);
    BOOST_REQUIRE(reloaded1.has_value());
    BOOST_CHECK(reloaded1->has_leader_weights);
    BOOST_CHECK(reloaded1->has_election_config_fingerprint);
    BOOST_CHECK_EQUAL(reloaded1->election_config_fingerprint, fp1);

    // 2. Change election configuration -> stale persisted record MUST be refused by PosRoundCommitteeOf!
    g_pos_min_stake = 50 * COIN;
    const uint256 fp2 = PosElectionConfigFingerprint();
    BOOST_REQUIRE(fp2 != fp1);
    BOOST_CHECK(!PosRoundCommitteeOf(parent_hash).has_value());

    // Refreshing the record under the new configuration replaces the complete record and persists cleanly!
    PosRoundCommitteeRecord rec2 = rec1;
    rec2.quorum = 4;
    rec2.seats = {5};
    PosRecordRoundCommittee(rec2);
    BOOST_REQUIRE(PosRoundCommitteesFlush(-1, nullptr));
    PosRoundCommitteesResetForTesting();
    const auto reloaded2 = PosRoundCommitteeOf(parent_hash);
    BOOST_REQUIRE(reloaded2.has_value());
    BOOST_CHECK_EQUAL(reloaded2->quorum, 4);
    BOOST_CHECK_EQUAL(reloaded2->seats[0], 5);
    BOOST_CHECK(reloaded2->has_election_config_fingerprint);
    BOOST_CHECK_EQUAL(reloaded2->election_config_fingerprint, fp2);

    // 3. Backward-compatible PRC2 v1 file (weights trailer, no fingerprint) loads without error and upgrades on refresh.
    PosRoundCommitteesResetForTesting();
    {
        FILE* f = fsbridge::fopen(path, "wb");
        BOOST_REQUIRE(f != nullptr);
        CAutoFile file(f, SER_DISK, CLIENT_VERSION);
        std::map<uint256, PosRoundCommitteeRecord> recs{{parent_hash, rec1}};
        std::map<uint256, std::map<CPubKey, uint64_t>> weights{{parent_hash, rec1.leader_weights}};
        const uint32_t magic = 0x32435250U;
        const uint8_t v1 = 1;
        file << recs << magic << v1 << weights;
    }
    const auto loaded_v1 = PosRoundCommitteeOf(parent_hash);
    BOOST_REQUIRE(loaded_v1.has_value());
    BOOST_CHECK(loaded_v1->has_leader_weights);
    BOOST_CHECK(!loaded_v1->has_election_config_fingerprint);
    BOOST_CHECK_EQUAL(loaded_v1->quorum, 3);

    // Refreshing replaces v1 with stamped v2 record.
    PosRecordRoundCommittee(rec2);
    BOOST_REQUIRE(PosRoundCommitteesFlush(-1, nullptr));
    PosRoundCommitteesResetForTesting();
    const auto upgraded = PosRoundCommitteeOf(parent_hash);
    BOOST_REQUIRE(upgraded.has_value());
    BOOST_CHECK(upgraded->has_election_config_fingerprint);
    BOOST_CHECK_EQUAL(upgraded->election_config_fingerprint, fp2);
    BOOST_CHECK_EQUAL(upgraded->quorum, 4);
}

BOOST_AUTO_TEST_SUITE_END()
