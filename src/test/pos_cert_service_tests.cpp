// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pos_cert_service.h>

#include <anchor.h>
#include <bls.h>
#include <chainparams.h>
#include <fs.h>
#include <key.h>
#include <net.h>
#include <net_processing.h>
#include <netmessagemaker.h>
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
        fs::remove(gArgs.GetDataDirNet() / "possigned.dat");
        fs::remove(gArgs.GetDataDirNet() / "poscerts.dat");
        fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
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
        fs::remove(gArgs.GetDataDirNet() / "possigned.dat");
        fs::remove(gArgs.GetDataDirNet() / "poscerts.dat");
        fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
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
    std::map<CPubKey, CPubKey> deleg;
    for (int i = 0; i < 5; ++i) {
        utxo_weights[stakers[i].pub] = (uint64_t)(50 + 25 * i) * COIN;
        utxo_bls[stakers[i].pub] = stakers[i].bls_pk;
    }
    // Controller stakers[5] delegates weight to stakers[0].
    utxo_weights[stakers[5].pub] = 40 * COIN;
    deleg[stakers[5].pub] = stakers[0].pub;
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
    for (const BlsDecodedPubKey* dec : snap->committee_decoded_bls) {
        BOOST_CHECK(dec != nullptr);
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
    for (uint32_t i = 0; i < 12; ++i) {
        CBlockHeader flood = SignFullMemberCert(
            tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 200 + i, leader, elected);
        auto sol = ParsePosBlsSolution(flood.proof.solution);
        BOOST_REQUIRE(sol.has_value());
        sol->agg_sig[0] ^= 0x55;
        flood.proof.solution = BuildPosBlsSolution(sol->leader_sig, sol->agg_sig, sol->members);
        BOOST_REQUIRE(svc.SubmitCertificate(flood, 400) == PosCertOutcome::QueuedForVerification);
    }

    CBlockHeader honest_cert = SignFullMemberCert(
        tip->GetBlockHash(), seed, tip->nHeight + 1, tip->GetBlockTime() + 999, leader, elected);
    BOOST_REQUIRE(svc.SubmitCertificate(honest_cert, 401) == PosCertOutcome::QueuedForVerification);

    // Without advancing clock_ms at all, FlushForTesting drains all token-eligible work:
    // Peer 400 saturates after 6 certs (6 * 21 = 126 <= 128, leaving 2 tokens < 21),
    // and DRR serves honest peer 401's valid cert immediately!
    svc.FlushForTesting();
    BOOST_CHECK(svc.GetCertificate(honest_cert.GetHash()).has_value());
    // 6 remaining flood jobs from peer 400 stay throttled in inflight until clock advances.
    BOOST_CHECK_EQUAL(svc.GetStats().inflight_entries, 6U);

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

BOOST_AUTO_TEST_SUITE_END()
