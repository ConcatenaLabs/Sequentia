// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <anchor.h>
#include <bls.h>
#include <chainparams.h>
#include <consensus/merkle.h>
#include <key.h>
#include <net.h>
#include <net_processing.h>
#include <netmessagemaker.h>
#include <node/miner.h>
#include <policy/policy.h>
#include <pos.h>
#include <pos_cert_service.h>
#include <pos_producer.h>
#include <pos_signing_record.h>
#include <primitives/block.h>
#include <protocol.h>
#include <test/util/net.h>
#include <test/util/setup_common.h>
#include <util/time.h>
#include <validation.h>
#include <vrf.h>

#include <boost/test/unit_test.hpp>

#include <memory>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(pos_gossip_tests, TestingSetup)

// A posshare names its author (pubkey) separately from the BLS key that signed
// it. Anyone holding some BLS key can therefore sign a block and name another
// committee member as the author. Such a forgery must neither shadow the
// member's own share nor cost the receiver a pairing.
BOOST_AUTO_TEST_CASE(forged_share_never_shadows_a_member)
{
    const bool saved_public = g_pos_public_committee;
    g_pos_public_committee = true;
    StakeRegistry& reg = StakeRegistry::GetInstance();
    reg.Clear();

    CKey key_a, key_b;
    key_a.MakeNewKey(true);
    key_b.MakeNewKey(true);
    const std::vector<unsigned char> bls_a(BLS_SK_SIZE, 0x0a), bls_b(BLS_SK_SIZE, 0x0b);
    reg.SetStake(key_a.GetPubKey(), 1);
    reg.SetStake(key_b.GetPubKey(), 1);
    reg.SetBls(key_a.GetPubKey(), *BlsDerivePubKey(bls_a));
    reg.SetBls(key_b.GetPubKey(), *BlsDerivePubKey(bls_b));

    PosProducer producer(*m_node.chainman, *m_node.mempool, Params(), /*connman=*/nullptr, {});
    // A block the node holds as a round candidate: shares for it are judged
    // in full, and relayed when valid.
    auto block = std::make_shared<CBlock>();
    block->nTime = 1;
    producer.AddCandidateForTesting(block, key_a.GetPubKey());
    const uint256 block_hash = block->GetHash();
    const uint256 other_hash = InsecureRand256();
    const auto make_share = [&](const CKey& author, const std::vector<unsigned char>& bls_sk, bool good_sig) {
        PosShare share;
        share.block_hash = block_hash;
        share.pubkey = author.GetPubKey();
        share.vrf_proof.assign(VRF_PROOF_SIZE, 0);
        share.bls_pubkey = *BlsDerivePubKey(bls_sk);
        share.bls_pop = *BlsProvePossession(bls_sk);
        const uint256& signed_hash = good_sig ? block_hash : other_hash;
        share.bls_share = *BlsSign(bls_sk, Span<const unsigned char>(signed_hash.begin(), 32));
        return share;
    };

    // B's genuine signature relabelled as A's: cryptographically sound, but not
    // under A's registered key, so it is dropped and not relayed.
    BOOST_CHECK(producer.OnShare(make_share(key_a, bls_b, /*good_sig=*/true)) == PosGossipAction::Ignore);

    // A share really from A is still judged on its merits after the forgery:
    // with a bad signature it reaches verification and is Invalid. Had the
    // forgery been recorded under (block, A) this would be dropped unseen, and
    // so would A's real share.
    BOOST_CHECK(producer.OnShare(make_share(key_a, bls_a, /*good_sig=*/false)) == PosGossipAction::Invalid);

    // A forgery is rejected before any pairing: even a bad signature under the
    // wrong key is Ignore, not Invalid, because it never reaches verification.
    BOOST_CHECK(producer.OnShare(make_share(key_a, bls_b, /*good_sig=*/false)) == PosGossipAction::Ignore);

    // A member with no registered key cannot sign a certificate at all.
    CKey key_c;
    key_c.MakeNewKey(true);
    reg.SetStake(key_c.GetPubKey(), 1);
    BOOST_CHECK(producer.OnShare(make_share(key_c, bls_b, /*good_sig=*/true)) == PosGossipAction::Ignore);

    // A's genuine share is accepted and relayed.
    BOOST_CHECK(producer.OnShare(make_share(key_a, bls_a, /*good_sig=*/true)) == PosGossipAction::Relay);

    // A share for a block the node knows nothing about is dropped before any
    // pairing, so even a bad signature costs nothing and is not judged.
    PosShare unknown = make_share(key_b, bls_b, /*good_sig=*/false);
    unknown.block_hash = InsecureRand256();
    BOOST_CHECK(producer.OnShare(unknown) == PosGossipAction::Ignore);

    reg.Clear();
    g_pos_public_committee = saved_public;
}

// The leader's staging signature is taken in the one encoding CKey::Sign
// produces. CPubKey::Verify parses DER laxly, so each re-encoding below still
// verifies; only the strict one passes IsStrictLowSEcdsaSignature.
BOOST_AUTO_TEST_CASE(leader_signature_in_its_one_encoding)
{
    static const unsigned char ORDER[32] = {
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
        0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41};
    CKey key;
    key.MakeNewKey(true);
    const CPubKey pub = key.GetPubKey();
    for (int i = 0; i < 16; ++i) {
        const uint256 hash = InsecureRand256();
        std::vector<unsigned char> sig;
        BOOST_REQUIRE(key.Sign(hash, sig));
        BOOST_CHECK(sig.size() <= 72);
        BOOST_CHECK(IsStrictLowSEcdsaSignature(sig));
        const size_t rl = sig[3], sl = sig[5 + rl];
        const std::vector<unsigned char> r(sig.begin() + 4, sig.begin() + 4 + rl), s(sig.begin() + 6 + rl, sig.end());
        BOOST_REQUIRE_EQUAL(s.size(), sl);

        // R padded with zero bytes, indefinite and long-form lengths.
        std::vector<unsigned char> padded{0x30, 0x80, 0x02, 0x83, 0x00, 0x00, 0x00};
        const size_t pad = 256;
        padded[5] = (unsigned char)((pad + rl) >> 8);
        padded[6] = (unsigned char)((pad + rl) & 0xff);
        padded.insert(padded.end(), pad, 0x00);
        padded.insert(padded.end(), r.begin(), r.end());
        padded.push_back(0x02);
        padded.push_back((unsigned char)sl);
        padded.insert(padded.end(), s.begin(), s.end());
        BOOST_CHECK(pub.Verify(hash, padded));
        BOOST_CHECK(!IsStrictLowSEcdsaSignature(padded));

        // A 73-byte encoding: R with leading zeros up to 73 bytes in all.
        std::vector<unsigned char> r2(73 - sig.size(), 0x00);
        r2.insert(r2.end(), r.begin(), r.end());
        std::vector<unsigned char> long_sig{0x30, (unsigned char)(4 + r2.size() + sl), 0x02, (unsigned char)r2.size()};
        long_sig.insert(long_sig.end(), r2.begin(), r2.end());
        long_sig.push_back(0x02);
        long_sig.push_back((unsigned char)sl);
        long_sig.insert(long_sig.end(), s.begin(), s.end());
        BOOST_CHECK_EQUAL(long_sig.size(), 73U);
        BOOST_CHECK(pub.Verify(hash, long_sig));
        BOOST_CHECK(!IsStrictLowSEcdsaSignature(long_sig));

        // The high S: order - S, minimally encoded.
        std::vector<unsigned char> s32(32 - s.size() + (s[0] == 0 ? 1 : 0), 0x00);
        s32.insert(s32.end(), s.begin() + (s[0] == 0 ? 1 : 0), s.end());
        BOOST_REQUIRE_EQUAL(s32.size(), 32U);
        std::vector<unsigned char> hs(32);
        int borrow = 0;
        for (int b = 31; b >= 0; --b) {
            int d = ORDER[b] - s32[b] - borrow;
            borrow = d < 0;
            hs[b] = (unsigned char)(d + (borrow ? 256 : 0));
        }
        size_t lead = 0;
        while (lead < 31 && hs[lead] == 0) ++lead;
        std::vector<unsigned char> hs_der(hs.begin() + lead, hs.end());
        if (hs_der[0] & 0x80) hs_der.insert(hs_der.begin(), 0x00);
        std::vector<unsigned char> high{0x30, (unsigned char)(4 + rl + hs_der.size()), 0x02, (unsigned char)rl};
        high.insert(high.end(), r.begin(), r.end());
        high.push_back(0x02);
        high.push_back((unsigned char)hs_der.size());
        high.insert(high.end(), hs_der.begin(), hs_der.end());
        BOOST_CHECK(pub.Verify(hash, high));
        BOOST_CHECK(!IsStrictLowSEcdsaSignature(high));
    }
    BOOST_CHECK(!IsStrictLowSEcdsaSignature({}));
}

BOOST_AUTO_TEST_CASE(conflicting_proposals_handle_unknown_race_and_stale_cap)
{
    const bool saved_anchor = g_con_bitcoin_anchor;
    const bool saved_validate = g_validate_anchor;
    const bool saved_pos = g_con_pos;
    const bool saved_vrf = g_pos_vrf;
    const bool saved_bls = g_pos_bls;
    const bool saved_public = g_pos_public_committee;
    const int saved_comm = g_pos_committee_size;
    g_con_bitcoin_anchor = true;
    g_validate_anchor = true;
    g_con_pos = true;
    g_pos_vrf = true;
    g_pos_bls = true;
    g_pos_public_committee = true;
    g_pos_committee_size = 20;

    StakeRegistry& reg = StakeRegistry::GetInstance();
    reg.Clear();
    CKey leader_a, leader_b;
    leader_a.MakeNewKey(true);
    leader_b.MakeNewKey(true);
    reg.SetStake(leader_a.GetPubKey(), 100 * COIN);
    reg.SetStake(leader_b.GetPubKey(), 100 * COIN);

    const CBlockIndex* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    BOOST_REQUIRE(tip != nullptr);
    const uint256 seed = PosSeedForChild(tip);
    const int64_t base_time = std::max<int64_t>(GetTime(), tip->GetBlockTime() + 60);
    SetMockTime(base_time + 10);

    const auto make_proposal = [&](const CKey& key, uint32_t ntime, uint32_t anchor_h, const uint256& anchor_hash) {
        auto b = std::make_shared<CBlock>();
        b->nVersion = 0x20000000;
        b->hashPrevBlock = tip->GetBlockHash();
        b->nTime = ntime;
        b->block_height = tip->nHeight + 1;
        b->m_anchor_height = anchor_h;
        b->m_anchor_hash = anchor_hash;
        b->proof.challenge = BuildPosBlsChallenge(key.GetPubKey());

        auto vrf_proof = VrfProve(key, Span<const unsigned char>(seed.begin(), 32));
        BOOST_REQUIRE(vrf_proof.has_value());
        CMutableTransaction cb;
        cb.vin.resize(1);
        cb.vin[0].prevout.SetNull();
        cb.vin[0].scriptSig = CScript() << (tip->nHeight + 1);
        cb.vout.emplace_back(CAsset(), CAmount{0}, BuildPosVrfCommitment(*vrf_proof));
        b->vtx.push_back(MakeTransactionRef(std::move(cb)));
        b->hashMerkleRoot = BlockMerkleRoot(*b);

        std::vector<unsigned char> sig;
        BOOST_REQUIRE(key.Sign(b->GetHash(), sig));
        b->proof.solution = CScript() << sig;
        return b;
    };

    const uint256 stale_anchor = InsecureRand256();
    const uint256 standing_anchor = InsecureRand256();

    // (a) Unreachable parent RPC (Unknown standing) neither excludes the honest
    // leader nor marks the unjudged re-proposal as seen.
    {
        PosProducer producer(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});
        auto p_old = make_proposal(leader_a, (uint32_t)base_time, 100, stale_anchor);
        auto p_new = make_proposal(leader_a, (uint32_t)(base_time + 1), 101, standing_anchor);
        BOOST_CHECK(producer.OnProposal(p_old) == PosGossipAction::Relay);
        BOOST_CHECK(producer.GetProposalBlock(p_old->GetHash()) != nullptr);

        SetAnchorStandingJudgeForTesting([](const auto& anchors) {
            return std::vector<AnchorStanding>(anchors.size(), AnchorStanding::Unknown);
        });
        BOOST_CHECK(producer.OnProposal(p_new) == PosGossipAction::Ignore);
        BOOST_CHECK(!producer.ProposalSeen(*p_new));
        BOOST_CHECK(producer.GetProposalBlock(p_old->GetHash()) != nullptr);

        // Once parent RPC answers (existing Stale, incoming Standing), p_new resets cleanly.
        SetAnchorStandingJudgeForTesting([&](const auto& anchors) {
            std::vector<AnchorStanding> out;
            for (const auto& [h, hash] : anchors) {
                out.push_back(hash == stale_anchor ? AnchorStanding::Stale : AnchorStanding::Standing);
            }
            return out;
        });
        BOOST_CHECK(producer.OnProposal(p_new) == PosGossipAction::Relay);
        BOOST_CHECK(producer.GetProposalBlock(p_new->GetHash()) != nullptr);
        BOOST_CHECK(producer.GetProposalBlock(p_old->GetHash()) == nullptr);
    }

    // (b) A fresh peer proposal admitted concurrently while CheckMainchainAnchorsStandingFresh
    // runs unlocked bumps m_collection_seq and is never wiped by ResetRound().
    {
        PosProducer producer(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});
        auto p_a_old = make_proposal(leader_a, (uint32_t)base_time, 100, stale_anchor);
        auto p_a_new = make_proposal(leader_a, (uint32_t)(base_time + 1), 101, standing_anchor);
        auto p_b_fresh = make_proposal(leader_b, (uint32_t)(base_time + 1), 101, standing_anchor);
        BOOST_CHECK(producer.OnProposal(p_a_old) == PosGossipAction::Relay);

        bool injected = false;
        SetAnchorStandingJudgeForTesting([&](const auto& anchors) {
            if (!injected) {
                injected = true;
                BOOST_CHECK(producer.OnProposal(p_b_fresh) == PosGossipAction::Relay);
            }
            std::vector<AnchorStanding> out;
            for (const auto& [h, hash] : anchors) {
                out.push_back(hash == stale_anchor ? AnchorStanding::Stale : AnchorStanding::Standing);
            }
            return out;
        });
        BOOST_CHECK(producer.OnProposal(p_a_new) == PosGossipAction::Relay);
        BOOST_CHECK(injected);
        BOOST_CHECK(producer.GetProposalBlock(p_b_fresh->GetHash()) != nullptr);
        BOOST_CHECK(producer.GetProposalBlock(p_a_new->GetHash()) != nullptr);
        BOOST_CHECK(producer.GetProposalBlock(p_a_old->GetHash()) == nullptr);
    }

    // (c) Repeated distinct stale proposals from one leader at one height are
    // capped after 1 parent RPC check.
    {
        PosProducer producer(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});
        auto p_standing = make_proposal(leader_a, (uint32_t)base_time, 101, standing_anchor);
        BOOST_CHECK(producer.OnProposal(p_standing) == PosGossipAction::Relay);

        size_t judge_calls = 0;
        SetAnchorStandingJudgeForTesting([&](const auto& anchors) {
            ++judge_calls;
            std::vector<AnchorStanding> out;
            for (const auto& [h, hash] : anchors) {
                out.push_back(hash == stale_anchor ? AnchorStanding::Stale : AnchorStanding::Standing);
            }
            return out;
        });
        for (uint32_t k = 1; k <= 5; ++k) {
            auto p_stale = make_proposal(leader_a, (uint32_t)(base_time + k), 100, stale_anchor);
            BOOST_CHECK(producer.OnProposal(p_stale) == PosGossipAction::Ignore);
        }
        BOOST_CHECK_EQUAL(judge_calls, 1U);
        BOOST_CHECK(producer.GetProposalBlock(p_standing->GetHash()) != nullptr);
    }

    SetAnchorStandingJudgeForTesting(nullptr);
    SetMockTime(0);
    reg.Clear();
    g_con_bitcoin_anchor = saved_anchor;
    g_validate_anchor = saved_validate;
    g_con_pos = saved_pos;
    g_pos_vrf = saved_vrf;
    g_pos_bls = saved_bls;
    g_pos_public_committee = saved_public;
    g_pos_committee_size = saved_comm;
}

// The message thread can take a proposal for the next height after a block
// connects and before the producer thread notices the new tip. That proposal
// must be there after the producer's next step, whether the tip moved forward,
// was replaced or moved back; proposals from before the change must not.
BOOST_AUTO_TEST_CASE(proposal_taken_before_the_producer_sees_the_tip_is_kept)
{
    const bool saved_anchor = g_con_bitcoin_anchor;
    const bool saved_validate = g_validate_anchor;
    const bool saved_pos = g_con_pos;
    const bool saved_vrf = g_pos_vrf;
    const bool saved_bls = g_pos_bls;
    const bool saved_public = g_pos_public_committee;
    const int saved_comm = g_pos_committee_size;
    const int saved_round_certs = g_pos_round_certs_height;
    g_con_bitcoin_anchor = false;
    g_validate_anchor = false;
    g_con_pos = true;
    g_pos_vrf = true;
    g_pos_bls = true;
    g_pos_public_committee = true;
    g_pos_committee_size = 20;

    StakeRegistry& reg = StakeRegistry::GetInstance();
    reg.Clear();
    CKey leader_a, leader_b;
    leader_a.MakeNewKey(true);
    leader_b.MakeNewKey(true);
    reg.SetStake(leader_a.GetPubKey(), 100 * COIN);
    reg.SetStake(leader_b.GetPubKey(), 100 * COIN);

    CChain& chain = m_node.chainman->ActiveChain();
    CBlockIndex* genesis = WITH_LOCK(cs_main, return chain.Tip());
    BOOST_REQUIRE(genesis != nullptr);
    const int64_t base_time = std::max<int64_t>(GetTime(), genesis->GetBlockTime() + 600);
    SetMockTime(base_time + 10);

    // Index entries only: the producer reads the tip, never these blocks.
    const auto add_index = [&](CBlockIndex* prev) {
        LOCK(cs_main);
        CBlockIndex* idx = m_node.chainman->m_blockman.InsertBlockIndex(InsecureRand256());
        idx->pprev = prev;
        idx->nHeight = prev->nHeight + 1;
        idx->nTime = prev->nTime + 60;
        idx->nBits = prev->nBits;
        idx->nStatus = prev->nStatus;
        idx->BuildSkip();
        return idx;
    };
    const auto set_tip = [&](CBlockIndex* idx) {
        LOCK(cs_main);
        chain.SetTip(idx);
        m_node.chainman->ActiveChainstate().CoinsTip().SetBestBlock(idx->GetBlockHash());
    };
    const auto make_proposal = [&](const CKey& key, const CBlockIndex* parent) {
        auto b = std::make_shared<CBlock>();
        b->nVersion = 0x20000000;
        b->hashPrevBlock = parent->GetBlockHash();
        b->nTime = (uint32_t)base_time;
        b->block_height = parent->nHeight + 1;
        b->proof.challenge = BuildPosBlsChallenge(key.GetPubKey());
        const uint256 seed = PosSeedForChild(parent);
        auto vrf_proof = VrfProve(key, Span<const unsigned char>(seed.begin(), 32));
        BOOST_REQUIRE(vrf_proof.has_value());
        CMutableTransaction cb;
        cb.vin.resize(1);
        cb.vin[0].prevout.SetNull();
        cb.vin[0].scriptSig = CScript() << (parent->nHeight + 1) << OP_0;
        cb.vout.emplace_back(CAsset(), CAmount{0}, BuildPosVrfCommitment(*vrf_proof));
        b->vtx.push_back(MakeTransactionRef(std::move(cb)));
        b->hashMerkleRoot = BlockMerkleRoot(*b);
        std::vector<unsigned char> sig;
        BOOST_REQUIRE(key.Sign(b->GetHash(), sig));
        b->proof.solution = CScript() << sig;
        return b;
    };

    CBlockIndex* first = add_index(genesis);
    CBlockIndex* second = add_index(first);
    CBlockIndex* sibling = add_index(first);

    for (const bool round_certs : {false, true}) {
        g_pos_round_certs_height = round_certs ? 1 : POS_ROUND_CERTS_NEVER;
        // `early` arrives once `to` is the tip but before the producer, which
        // last saw `from`, looks. A second proposal then shows what is left.
        const auto kept = [&](CBlockIndex* from, CBlockIndex* to) {
            PosProducer producer(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});
            set_tip(from);
            producer.StepForTesting();
            const auto old = make_proposal(leader_b, from);
            BOOST_CHECK(producer.OnProposal(old) == PosGossipAction::Relay);
            set_tip(to);
            const auto early = make_proposal(leader_a, to);
            producer.OnProposal(early);
            producer.OnProposal(early);
            producer.StepForTesting();
            const auto later = make_proposal(leader_b, to);
            BOOST_CHECK(producer.OnProposal(later) == PosGossipAction::Relay);
            BOOST_CHECK(producer.GetProposalBlock(later->GetHash()) != nullptr);
            BOOST_CHECK(producer.GetProposalBlock(old->GetHash()) == nullptr);
            return producer.GetProposalBlock(early->GetHash()) != nullptr;
        };
        BOOST_CHECK_MESSAGE(kept(first, second), "tip extended, round certificates " << round_certs);
        BOOST_CHECK_MESSAGE(kept(genesis, second), "tip extended by two, round certificates " << round_certs);

        // The tip replaced by another at its height: the proposal on the new
        // one stays, the one on the old one goes.
        {
            PosProducer producer(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});
            set_tip(second);
            producer.StepForTesting();
            const auto old = make_proposal(leader_b, second);
            BOOST_CHECK(producer.OnProposal(old) == PosGossipAction::Relay);
            set_tip(sibling);
            const auto early = make_proposal(leader_a, sibling);
            producer.OnProposal(early);
            producer.StepForTesting();
            const auto later = make_proposal(leader_b, sibling);
            BOOST_CHECK(producer.OnProposal(later) == PosGossipAction::Relay);
            BOOST_CHECK(producer.GetProposalBlock(early->GetHash()) != nullptr);
            BOOST_CHECK(producer.GetProposalBlock(later->GetHash()) != nullptr);
            BOOST_CHECK(producer.GetProposalBlock(old->GetHash()) == nullptr);
        }

        // The tip moved back: what was proposed there before goes, as Bitcoin
        // may have dropped the anchors of those proposals.
        for (const bool round_above : {false, true}) {
            PosProducer producer(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});
            set_tip(first);
            producer.StepForTesting();
            const auto old = make_proposal(leader_a, first);
            BOOST_CHECK(producer.OnProposal(old) == PosGossipAction::Relay);
            set_tip(second);
            producer.StepForTesting();
            if (round_above) {
                // The round of the height above has begun.
                BOOST_CHECK(producer.OnProposal(make_proposal(leader_a, second)) == PosGossipAction::Relay);
            }
            set_tip(first);
            const auto early = make_proposal(leader_b, first);
            producer.OnProposal(early);
            producer.StepForTesting();
            BOOST_CHECK(producer.GetProposalBlock(early->GetHash()) != nullptr);
            BOOST_CHECK(producer.GetProposalBlock(old->GetHash()) == nullptr);
        }
    }

    set_tip(genesis);
    SetMockTime(0);
    reg.Clear();
    g_con_bitcoin_anchor = saved_anchor;
    g_validate_anchor = saved_validate;
    g_con_pos = saved_pos;
    g_pos_vrf = saved_vrf;
    g_pos_bls = saved_bls;
    g_pos_public_committee = saved_public;
    g_pos_committee_size = saved_comm;
    g_pos_round_certs_height = saved_round_certs;
}

namespace {
struct ElementsPosSetup : public TestingSetup {
    ElementsPosSetup()
        : TestingSetup("elementsregtest", "", {"-con_pos=1", "-posroundms=5000"})
    {
        ::policyAsset = Params().GetConsensus().pegged_asset;
    }
    ~ElementsPosSetup()
    {
        ::policyAsset = CAsset();
        gArgs.LockSettings([](util::Settings& s) {
            s.command_line_options.clear();
        });
    }
};
} // namespace

BOOST_FIXTURE_TEST_CASE(propose_gossip_and_callers_handle_retryable_conflict_cleanly, ElementsPosSetup)
{
    const bool saved_signed = g_signed_blocks;
    const bool saved_anchor = g_con_bitcoin_anchor;
    const bool saved_validate = g_validate_anchor;
    const bool saved_pos = g_con_pos;
    const bool saved_vrf = g_pos_vrf;
    const bool saved_bls = g_pos_bls;
    const bool saved_agg = g_pos_agg_committee;
    const bool saved_public = g_pos_public_committee;
    const int saved_comm = g_pos_committee_size;
    g_signed_blocks = true;
    g_con_bitcoin_anchor = false;
    g_validate_anchor = false;
    g_con_pos = true;
    g_pos_vrf = true;
    g_pos_bls = true;
    g_pos_agg_committee = false;
    g_pos_public_committee = true;
    g_pos_committee_size = 2;

    PosSigningRecordResetForTesting();
    fs::remove(gArgs.GetDataDirNet() / "possigned.dat");
    fs::remove(gArgs.GetDataDirNet() / "poscerts.dat");
    std::string rec_err;
    BOOST_REQUIRE(PosSigningRecordLoad(Params().GetConsensus().hashGenesisBlock, rec_err));

    StakeRegistry& reg = StakeRegistry::GetInstance();
    reg.Clear();
    CKey key_a, key_b;
    key_a.MakeNewKey(true);
    key_b.MakeNewKey(true);
    reg.SetStake(key_a.GetPubKey(), 100 * COIN);
    reg.SetStake(key_b.GetPubKey(), 100 * COIN);
    reg.SetBls(key_a.GetPubKey(), *BlsDerivePubKey(PosBlsSeedFromKey(key_a)));
    reg.SetBls(key_b.GetPubKey(), *BlsDerivePubKey(PosBlsSeedFromKey(key_b)));

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    in_addr raw_addr{};
    raw_addr.s_addr = htonl(0x7f000033);
    CNode* peer = new CNode(51, NODE_NETWORK, nullptr,
                            CAddress{CService{CNetAddr{raw_addr}, 8333}, NODE_NETWORK},
                            51, 0, CAddress{}, std::string{}, ConnectionType::INBOUND, false);
    peer->SetCommonVersion(PROTOCOL_VERSION);
    m_node.peerman->InitializeNode(peer);
    peer->fSuccessfullyConnected = true;
    connman.AddTestNode(*peer);

    const int next_height = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Height()) + 1;

    // 1. Direct ProposeGossip + Step() rewind on RETRYABLE_CONFLICT.
    {
        PosProducer producer(*m_node.chainman, *m_node.mempool, Params(), &connman, {key_a});
        int64_t wait_ms = producer.StepForTesting();
        if (producer.ProposedHeightForTesting() == 0 && wait_ms > 0 && wait_ms <= 1000) {
            // Wait out the initial whole-second proposal alignment once.
            UninterruptibleSleep(std::chrono::milliseconds{wait_ms + 15});
        }

        // Arm a one-shot conflict between RunCheck and Record() inside ProposeGossip.
        bool conflict_fired = false;
        PosSigningSetBeforeRecordHookForTesting([&](const PosSigningEntry& e) {
            if (!conflict_fired && e.kind == (uint8_t)PosSignKind::PROPOSAL) {
                conflict_fired = true;
                PosSigningNoteBindingChange();
            }
        });

        producer.StepForTesting();
        BOOST_CHECK(conflict_fired);
        // Step() MUST rewind m_proposed_height back to 0 when ProposeGossip returns false on RETRYABLE_CONFLICT.
        BOOST_CHECK_EQUAL(producer.ProposedHeightForTesting(), 0);
        BOOST_CHECK(PosSigningRecordEntries().empty());

        // Next Step() poll immediately retries and succeeds cleanly.
        PosSigningSetBeforeRecordHookForTesting(nullptr);
        producer.StepForTesting();
        BOOST_CHECK_EQUAL(producer.ProposedHeightForTesting(), next_height);
        BOOST_CHECK_EQUAL(PosSigningRecordEntries().size(), 1U);
    }

    // 2. Byzantine branches in ProposeGossip (equivocate, fake_anchor, invalid)
    // also return false on non-OK Record() without leaving orphaned local candidates.
    for (int mode = 0; mode < 3; ++mode) {
        PosProducer byz_prod(*m_node.chainman, *m_node.mempool, Params(), &connman, {key_a});
        byz_prod.SetByzantineForTesting(mode == 0, mode == 1 ? 5 : 0, mode == 2);
        int proposal_records = 0;
        PosSigningSetBeforeRecordHookForTesting([&](const PosSigningEntry& e) {
            if (e.kind == (uint8_t)PosSignKind::PROPOSAL && ++proposal_records == 2) {
                // Fail the 2nd record() call (the Byzantine branch's block_b / fake / bad)!
                PosSigningNoteBindingChange();
            }
        });
        BOOST_CHECK(!byz_prod.ProposeGossipForTesting(key_a));
        PosSigningSetBeforeRecordHookForTesting(nullptr);
    }

    // 3. ProducePosBlock and PosRecertifyBlock distinguish RETRYABLE_CONFLICT from WRITE_ERROR.
    {
        PosSigningSetBeforeRecordHookForTesting([](const PosSigningEntry&) {
            PosSigningNoteBindingChange();
        });
        PosProduceResult res;
        std::string err;
        PosProduceError err_kind = PosProduceError::NONE;
        BOOST_CHECK(!ProducePosBlock(*m_node.chainman, *m_node.mempool, Params(), key_a, {key_b}, res, err, err_kind));
        BOOST_CHECK(err_kind == PosProduceError::MISC);
        BOOST_CHECK(err != POS_SIGNING_RECORD_WRITE_ERROR);

        CBlock recert_blk;
        recert_blk.nVersion = 0x20000000;
        recert_blk.hashPrevBlock = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip()->GetBlockHash());
        recert_blk.nTime = GetTime() + 60;
        recert_blk.proof.challenge = BuildPosBlsChallenge(key_a.GetPubKey());
        std::string recert_err;
        BOOST_CHECK_EQUAL(PosRecertifyBlock(*m_node.chainman, recert_blk, key_a, {key_a, key_b}, recert_err), -1);
        BOOST_CHECK(recert_err != POS_SIGNING_RECORD_WRITE_ERROR);
        PosSigningSetBeforeRecordHookForTesting(nullptr);
    }

    m_node.peerman->FinalizeNode(*peer);
    connman.ClearTestNodes();
    PosSigningRecordResetForTesting();
    fs::remove(gArgs.GetDataDirNet() / "possigned.dat");
    fs::remove(gArgs.GetDataDirNet() / "poscerts.dat");
    reg.Clear();
    g_signed_blocks = saved_signed;
    g_con_bitcoin_anchor = saved_anchor;
    g_validate_anchor = saved_validate;
    g_con_pos = saved_pos;
    g_pos_vrf = saved_vrf;
    g_pos_bls = saved_bls;
    g_pos_agg_committee = saved_agg;
    g_pos_public_committee = saved_public;
    g_pos_committee_size = saved_comm;
}

BOOST_FIXTURE_TEST_CASE(multi_hash_certified_heights_and_recent_certs_evict_by_lowest_height, ElementsPosSetup)
{
    const bool saved_signed = g_signed_blocks;
    const bool saved_pos = g_con_pos;
    const bool saved_vrf = g_pos_vrf;
    const bool saved_bls = g_pos_bls;
    const bool saved_public = g_pos_public_committee;
    const int saved_comm = g_pos_committee_size;
    g_signed_blocks = true;
    g_con_pos = true;
    g_pos_vrf = true;
    g_pos_bls = true;
    g_pos_public_committee = true;
    g_pos_committee_size = 2;

    PosSigningRecordResetForTesting();
    StakeRegistry& reg = StakeRegistry::GetInstance();
    reg.Clear();
    CKey key_a, key_b;
    key_a.MakeNewKey(true);
    key_b.MakeNewKey(true);
    const std::vector<unsigned char> bls_a = PosBlsSeedFromKey(key_a);
    const std::vector<unsigned char> bls_b = PosBlsSeedFromKey(key_b);
    reg.SetStake(key_a.GetPubKey(), 100 * COIN);
    reg.SetStake(key_b.GetPubKey(), 100 * COIN);
    reg.SetBls(key_a.GetPubKey(), *BlsDerivePubKey(bls_a));
    reg.SetBls(key_b.GetPubKey(), *BlsDerivePubKey(bls_b));

    // 1. Multi-height eviction: two sibling hashes at lowest height 1 are BOTH
    // evicted together with m_certified and m_recent_certs, while a numerically
    // tiny uint256 hash at height 100 is NOT evicted by hash-order begin()!
    {
        PosProducer producer(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});
        auto make_hdr = [](uint32_t ntime) {
            CBlockHeader h;
            h.nVersion = 0x20000000;
            h.nTime = ntime;
            return h;
        };

        // Pick 3 distinct headers and sort by uint256 hash: assign the two larger
        // hashes to lowest height 1, and the strictly smallest uint256 hash to height 100.
        std::vector<CBlockHeader> trio{make_hdr(1001), make_hdr(1002), make_hdr(1003)};
        std::sort(trio.begin(), trio.end(), [](const CBlockHeader& a, const CBlockHeader& b) {
            return a.GetHash() < b.GetHash();
        });
        const CBlockHeader h100_small = trio[0];
        const CBlockHeader h1_a = trio[1];
        const CBlockHeader h1_b = trio[2];
        BOOST_REQUIRE(h100_small.GetHash() < h1_a.GetHash());
        BOOST_REQUIRE(h100_small.GetHash() < h1_b.GetHash());
        BOOST_REQUIRE(h1_a.GetHash() != h1_b.GetHash());

        producer.RecordCertifiedForTesting(h1_a, 1, /*active_tip_height=*/100);
        producer.RecordCertifiedForTesting(h1_b, 1, /*active_tip_height=*/100);
        BOOST_CHECK_EQUAL(producer.CertifiedAtHeightForTesting(1).size(), 2U);

        std::vector<uint256> kept_hashes;
        for (int height = 2; height <= 99; ++height) {
            CBlockHeader hdr = make_hdr(3000 + (uint32_t)height);
            producer.RecordCertifiedForTesting(hdr, height, /*active_tip_height=*/100);
            kept_hashes.push_back(hdr.GetHash());
        }
        // Total certified hashes so far: 2 (at height 1) + 98 (heights 2..99) = 100.
        BOOST_CHECK(producer.HasCertifiedForTesting(h1_a.GetHash()));
        BOOST_CHECK(producer.HasCertifiedForTesting(h1_b.GetHash()));

        // Inserting height 100 (101st hash, with numerically smaller hash than h1_a/h1_b)
        // when active_tip_height = 100 MUST evict BOTH stale h1_a and h1_b at height 1 together!
        producer.RecordCertifiedForTesting(h100_small, 100, /*active_tip_height=*/100);
        kept_hashes.push_back(h100_small.GetHash());
        BOOST_CHECK(producer.CheckCertCacheConsistencyForTesting());

        BOOST_CHECK(producer.CertifiedAtHeightForTesting(1).empty());
        BOOST_CHECK(!producer.HasCertifiedForTesting(h1_a.GetHash()));
        BOOST_CHECK(!producer.HasCertifiedForTesting(h1_b.GetHash()));
        BOOST_CHECK(!producer.GetCertificate(h1_a.GetHash()).has_value());
        BOOST_CHECK(!producer.GetCertificate(h1_b.GetHash()).has_value());

        for (const uint256& kh : kept_hashes) {
            BOOST_CHECK(producer.HasCertifiedForTesting(kh));
            BOOST_CHECK(producer.GetCertificate(kh).has_value());
        }

        // SubmitAssembled's RememberRecentCertLocked path also evicts stale heights by lowest height, not hash order.
        PosProducer recent_only(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});
        recent_only.RememberRecentCertForTesting(h1_a, 1, /*active_tip_height=*/101);
        for (int height = 2; height <= 100; ++height) {
            recent_only.RememberRecentCertForTesting(make_hdr(5000 + (uint32_t)height), height, /*active_tip_height=*/101);
        }
        recent_only.RememberRecentCertForTesting(h100_small, 101, /*active_tip_height=*/101);
        BOOST_CHECK(recent_only.CheckCertCacheConsistencyForTesting());
        BOOST_CHECK(!recent_only.GetCertificate(h1_a.GetHash()).has_value());
        BOOST_CHECK(recent_only.GetCertificate(h100_small.GetHash()).has_value());
    }

    // 2. End-to-end OnCertificate with >100 valid BLS sibling certificates at tip+1
    // preserves the earliest verified arrivals up to POS_MAX_CERTS_PER_HEIGHT.
    {
        const CBlockIndex* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
        BOOST_REQUIRE(tip != nullptr);
        const auto committee = PosPublicCommitteeSeats(reg, PosSeedForChild(tip), tip->nHeight + 1);
        BOOST_REQUIRE_EQUAL(committee.members.size(), 2U);

        PosProducer producer(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});
        CBlockHeader first_hdr;
        CBlockHeader last_hdr;
        for (uint32_t i = 0; i < 102; ++i) {
            CBlockHeader hdr;
            hdr.nVersion = 0x20000000;
            hdr.hashPrevBlock = tip->GetBlockHash();
            hdr.nTime = tip->GetBlockTime() + 60 + i;
            hdr.block_height = tip->nHeight + 1;
            hdr.proof.challenge = BuildPosBlsChallenge(key_a.GetPubKey());
            const uint256 h = hdr.GetHash();
            std::vector<unsigned char> lsig;
            BOOST_REQUIRE(key_a.Sign(h, lsig));
            auto s1 = BlsSign(bls_a, Span<const unsigned char>(h.begin(), 32));
            auto s2 = BlsSign(bls_b, Span<const unsigned char>(h.begin(), 32));
            BOOST_REQUIRE(s1 && s2);
            auto agg = BlsAggregate({*s1, *s2});
            BOOST_REQUIRE(agg.has_value());
            std::vector<unsigned char> bf;
            PosBitfieldSet(bf, 0);
            PosBitfieldSet(bf, 1);
            hdr.proof.solution = BuildPosBlsBitfieldSolution(lsig, *agg, bf, PosSeatsActiveAt(tip->nHeight + 1) ? committee.total : -1);
            BOOST_REQUIRE(producer.OnCertificate(hdr) == PosGossipAction::Relay);
            if (i == 0) first_hdr = hdr;
            last_hdr = hdr;
        }
        BOOST_CHECK(producer.CheckCertCacheConsistencyForTesting());
        BOOST_CHECK(producer.HasCertifiedForTesting(first_hdr.GetHash()));
        BOOST_CHECK(producer.GetCertificate(first_hdr.GetHash()).has_value());
        BOOST_CHECK(!producer.HasCertifiedForTesting(last_hdr.GetHash()));
        BOOST_CHECK_EQUAL(producer.CertifiedAtHeightForTesting(tip->nHeight + 1).size(), PosProducer::POS_MAX_CERTS_PER_HEIGHT);
    }

    PosSigningRecordResetForTesting();
    reg.Clear();
    g_signed_blocks = saved_signed;
    g_con_pos = saved_pos;
    g_pos_vrf = saved_vrf;
    g_pos_bls = saved_bls;
    g_pos_public_committee = saved_public;
    g_pos_committee_size = saved_comm;
}

BOOST_FIXTURE_TEST_CASE(certified_body_completion_pin_fallthrough_and_cooldown_retry_seconds, ElementsPosSetup)
{
    const bool saved_signed = g_signed_blocks;
    const bool saved_anchor = g_con_bitcoin_anchor;
    const bool saved_validate = g_validate_anchor;
    const bool saved_pos = g_con_pos;
    const bool saved_vrf = g_pos_vrf;
    const bool saved_bls = g_pos_bls;
    const bool saved_agg = g_pos_agg_committee;
    const bool saved_public = g_pos_public_committee;
    const int saved_comm = g_pos_committee_size;
    g_signed_blocks = true;
    g_con_bitcoin_anchor = false;
    g_validate_anchor = false;
    g_con_pos = true;
    g_pos_vrf = true;
    g_pos_bls = true;
    g_pos_agg_committee = false;
    g_pos_public_committee = true;
    g_pos_committee_size = 2;

    PosSigningRecordResetForTesting();
    StakeRegistry& reg = StakeRegistry::GetInstance();
    reg.Clear();
    CKey key_a, key_b;
    key_a.MakeNewKey(true);
    key_b.MakeNewKey(true);
    const std::vector<unsigned char> bls_a = PosBlsSeedFromKey(key_a);
    const std::vector<unsigned char> bls_b = PosBlsSeedFromKey(key_b);
    reg.SetStake(key_a.GetPubKey(), 100 * COIN);
    reg.SetStake(key_b.GetPubKey(), 100 * COIN);
    reg.SetBls(key_a.GetPubKey(), *BlsDerivePubKey(bls_a));
    reg.SetBls(key_b.GetPubKey(), *BlsDerivePubKey(bls_b));

    ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
    in_addr raw_addr{};
    raw_addr.s_addr = htonl(0x7f00004d);
    CNode* peer = new CNode(77, NODE_NETWORK, nullptr,
                            CAddress{CService{CNetAddr{raw_addr}, 8333}, NODE_NETWORK},
                            77, 0, CAddress{}, std::string{}, ConnectionType::INBOUND, false);
    peer->SetCommonVersion(PROTOCOL_VERSION);
    m_node.peerman->InitializeNode(peer);
    peer->fSuccessfullyConnected = true;
    connman.AddTestNode(*peer);

    const CBlockIndex* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    BOOST_REQUIRE(tip != nullptr);

    // 1. RetryProposalFetches retries unfinished all-sources-in-cooldown fetch ONLY
    // after POS_PROPOSAL_FETCH_RETRY_SECONDS (seconds unit, not milliseconds!).
    {
        PosProducer producer(*m_node.chainman, *m_node.mempool, Params(), &connman, {});
        const uint256 prop_hash = InsecureRand256();
        const auto get_sent_bytes = [&]() {
            CNodeStats st;
            peer->CopyStats(st);
            return st.mapSendBytesPerMsgCmd[NetMsgType::GETPOSPROPOSAL];
        };

        // Recording a compact announcer mark alone must not trigger a full-body fetch
        // on background RetryProposalFetches ticks before FetchProposal is requested.
        producer.NoteProposalSource(prop_hash, tip->GetBlockHash(), 77);
        producer.RetryProposalFetchesForTesting(/*now_ms_override=*/500);
        BOOST_CHECK(!producer.IsProposalFetchPendingForTesting(prop_hash));
        BOOST_CHECK_EQUAL(get_sent_bytes(), 0U);

        producer.FetchProposal(prop_hash, /*now_ms_override=*/1000);
        BOOST_CHECK(producer.IsProposalFetchPendingForTesting(prop_hash));

        const uint64_t one_req_bytes = get_sent_bytes();
        BOOST_REQUIRE_GT(one_req_bytes, 0U);

        // Pending timeout in ms: before AnswerMs() (150 ms) nothing changes; at +1000 ms
        // pending clears into cooldown without re-asking peer 77 yet.
        producer.RetryProposalFetchesForTesting(/*now_ms_override=*/1050);
        BOOST_CHECK(producer.IsProposalFetchPendingForTesting(prop_hash));
        BOOST_CHECK_EQUAL(get_sent_bytes(), one_req_bytes);

        producer.RetryProposalFetchesForTesting(/*now_ms_override=*/2000);
        BOOST_CHECK(!producer.IsProposalFetchPendingForTesting(prop_hash));
        BOOST_CHECK_EQUAL(get_sent_bytes(), one_req_bytes);

        // +10 milliseconds or +9 seconds must NOT trigger cooldown retry (seconds unit!).
        producer.RetryProposalFetchesForTesting(/*now_ms_override=*/2010);
        BOOST_CHECK(!producer.IsProposalFetchPendingForTesting(prop_hash));
        BOOST_CHECK_EQUAL(get_sent_bytes(), one_req_bytes);

        producer.RetryProposalFetchesForTesting(/*now_ms_override=*/1000 + (POS_PROPOSAL_FETCH_RETRY_SECONDS - 1) * 1000);
        BOOST_CHECK(!producer.IsProposalFetchPendingForTesting(prop_hash));
        BOOST_CHECK_EQUAL(get_sent_bytes(), one_req_bytes);

        // At +POS_PROPOSAL_FETCH_RETRY_SECONDS (11,000 ms -> now_s = 11, 11 - 1 == 10),
        // RetryProposalFetches re-asks peer 77!
        producer.RetryProposalFetchesForTesting(/*now_ms_override=*/1000 + POS_PROPOSAL_FETCH_RETRY_SECONDS * 1000);
        BOOST_CHECK(producer.IsProposalFetchPendingForTesting(prop_hash));
        BOOST_CHECK_EQUAL(get_sent_bytes(), 2 * one_req_bytes);
    }

    // 2. DriveRound falls through after POS_CERT_HOLD_MS or PosSigningNoteInvalidated,
    // and OnProposal marks f.done = true on both ordinary proposals and certified bodies with BLOCK_HAVE_DATA.
    {
        int64_t steady_now = 5000;
        PosSigningSetSteadyClockForTesting([&] { return steady_now; });

        PosProducer producer(*m_node.chainman, *m_node.mempool, Params(), &connman, {key_b});
        const uint256 seed = PosSeedForChild(tip);
        const int height = tip->nHeight + 1;
        const auto committee = PosPublicCommitteeSeats(reg, seed, height);
        BOOST_REQUIRE_EQUAL(committee.members.size(), 2U);

        const uint32_t base_time = (uint32_t)(GetTimeMillis() / 1000) - 1;
        SetMockTime(base_time);

        const auto build_proposal = [&](const CKey& lkey, uint32_t extra_s) {
            auto vrf_proof = VrfProve(lkey, Span<const unsigned char>(seed.begin(), 32));
            BOOST_REQUIRE(vrf_proof.has_value());
            const CPubKey lpub = lkey.GetPubKey();
            std::vector<CScript> commits{BuildPosVrfCommitment(*vrf_proof)};
            SetMockTime(base_time + extra_s);
            auto tmpl = node::BlockAssembler(m_node.chainman->ActiveChainstate(), *m_node.mempool, Params())
                            .CreateNewBlock(PosRequiredCoinbaseScript(lpub, height, PosPayoutSeedForChild(tip)),
                                            std::chrono::seconds{0}, nullptr, &commits, &lpub, &*vrf_proof, nullptr);
            BOOST_REQUIRE(tmpl != nullptr);
            auto blk = std::make_shared<CBlock>(tmpl->block);
            {
                LOCK(cs_main);
                unsigned int extra_nonce = 0;
                node::IncrementExtraNonce(&*blk, m_node.chainman->ActiveChain().Tip(), extra_nonce);
            }
            SetMockTime(std::max<int64_t>(base_time + extra_s, blk->nTime) + 1);
            std::vector<unsigned char> lsig;
            BOOST_REQUIRE(lkey.Sign(blk->GetHash(), lsig));
            blk->proof.solution = CScript() << lsig;
            return blk;
        };

        // 2a. Ordinary uncertified proposal marks f.done = true at OnProposal (:2774).
        auto uncert_prop = build_proposal(key_b, 0);
        const uint256 uncert_hash = uncert_prop->GetHash();
        producer.NoteProposalSource(uncert_hash, tip->GetBlockHash(), 77);
        producer.FetchProposal(uncert_hash, 1000);
        BOOST_CHECK(!producer.IsProposalFetchDoneForTesting(uncert_hash));
        BOOST_CHECK(producer.OnProposal(uncert_prop) == PosGossipAction::Relay);
        BOOST_CHECK(producer.IsProposalFetchDoneForTesting(uncert_hash));

        // 2b. Certified-body path: certificate arrives first (body not yet held),
        // pinning height for POS_CERT_HOLD_MS; when body arrives via OnProposal and
        // stores BLOCK_HAVE_DATA, f.done becomes true.
        auto cert_prop = build_proposal(key_a, 1);
        const uint256 cert_hash = cert_prop->GetHash();
        CBlockHeader cert_hdr = cert_prop->GetBlockHeader();
        {
            std::vector<unsigned char> lsig;
            BOOST_REQUIRE(key_a.Sign(cert_hash, lsig));
            auto s1 = BlsSign(bls_a, Span<const unsigned char>(cert_hash.begin(), 32));
            auto s2 = BlsSign(bls_b, Span<const unsigned char>(cert_hash.begin(), 32));
            BOOST_REQUIRE(s1 && s2);
            auto agg = BlsAggregate({*s1, *s2});
            BOOST_REQUIRE(agg.has_value());
            std::vector<unsigned char> bf;
            PosBitfieldSet(bf, 0);
            PosBitfieldSet(bf, 1);
            cert_hdr.proof.solution = BuildPosBlsBitfieldSolution(lsig, *agg, bf, PosSeatsActiveAt(height) ? committee.total : -1);
        }

        producer.NoteProposalSource(cert_hash, tip->GetBlockHash(), 77);
        producer.FetchProposal(cert_hash, 2000);
        BOOST_CHECK(!producer.IsProposalFetchDoneForTesting(cert_hash));
        BOOST_REQUIRE(producer.OnCertificate(cert_hdr) == PosGossipAction::Relay);
        BOOST_CHECK(PosSigningCachedCertPinAt(height));

        int index_judge_calls = 0;
        PosSigningSetIndexJudge([&](const uint256&, const uint256&) {
            ++index_judge_calls;
            return PosIndexState{PosIndexStanding::OFF_ACTIVE};
        });

        // While pinned (steady_now < 5000 + POS_CERT_HOLD_MS), DriveRound returns 150 ms hold
        // without calling PosSigningCheckNow / JudgeAll (zero RPC / cs_main work on 150 ms polls).
        BOOST_CHECK_EQUAL(producer.DriveRoundForTesting(), 150);
        BOOST_CHECK_EQUAL(index_judge_calls, 0);

        // Advance steady clock to 5000 + POS_CERT_HOLD_MS: PosSigningCachedCertPinAt drops,
        // and DriveRound immediately falls through the pin to PosSigningCheckNow!
        steady_now = 5000 + POS_CERT_HOLD_MS;
        BOOST_CHECK(!PosSigningCachedCertPinAt(height));
        producer.DriveRoundForTesting();
        BOOST_CHECK_EQUAL(index_judge_calls, 1);
        PosSigningSetIndexJudge(nullptr);

        // Delivering the matching body via OnProposal stores & connects it (BLOCK_HAVE_DATA)
        // and marks f.done = true!
        BOOST_CHECK(producer.OnProposal(cert_prop) == PosGossipAction::Ignore);
        const bool have_data = WITH_LOCK(cs_main, {
            const CBlockIndex* p = m_node.chainman->m_blockman.LookupBlockIndex(cert_hash);
            return p && (p->nStatus & BLOCK_HAVE_DATA);
        });
        BOOST_CHECK(have_data);
        BOOST_CHECK(producer.IsProposalFetchDoneForTesting(cert_hash));

        SetMockTime(0);
        PosSigningSetIndexJudge(nullptr);
        PosSigningSetSteadyClockForTesting(nullptr);
    }

    m_node.peerman->FinalizeNode(*peer);
    connman.ClearTestNodes();
    PosSigningRecordResetForTesting();
    reg.Clear();
    g_signed_blocks = saved_signed;
    g_con_bitcoin_anchor = saved_anchor;
    g_validate_anchor = saved_validate;
    g_con_pos = saved_pos;
    g_pos_vrf = saved_vrf;
    g_pos_bls = saved_bls;
    g_pos_agg_committee = saved_agg;
    g_pos_public_committee = saved_public;
    g_pos_committee_size = saved_comm;
}

BOOST_FIXTURE_TEST_CASE(certified_caches_protect_next_height_earliest_arrivals_and_evict_stale_first, ElementsPosSetup)
{
    const bool saved_signed = g_signed_blocks;
    const bool saved_anchor = g_con_bitcoin_anchor;
    const bool saved_validate = g_validate_anchor;
    const bool saved_pos = g_con_pos;
    const bool saved_vrf = g_pos_vrf;
    const bool saved_bls = g_pos_bls;
    const bool saved_agg = g_pos_agg_committee;
    const bool saved_public = g_pos_public_committee;
    const int saved_comm = g_pos_committee_size;
    g_signed_blocks = true;
    g_con_bitcoin_anchor = false;
    g_validate_anchor = false;
    g_con_pos = true;
    g_pos_vrf = true;
    g_pos_bls = true;
    g_pos_agg_committee = false;
    g_pos_public_committee = true;
    g_pos_committee_size = 2;

    PosSigningRecordResetForTesting();
    StakeRegistry& reg = StakeRegistry::GetInstance();
    reg.Clear();
    CKey key_a, key_b;
    key_a.MakeNewKey(true);
    key_b.MakeNewKey(true);
    const std::vector<unsigned char> bls_a = PosBlsSeedFromKey(key_a);
    const std::vector<unsigned char> bls_b = PosBlsSeedFromKey(key_b);
    reg.SetStake(key_a.GetPubKey(), 100 * COIN);
    reg.SetStake(key_b.GetPubKey(), 100 * COIN);
    reg.SetBls(key_a.GetPubKey(), *BlsDerivePubKey(bls_a));
    reg.SetBls(key_b.GetPubKey(), *BlsDerivePubKey(bls_b));

    const auto make_hdr = [](uint32_t ntime) {
        CBlockHeader h;
        h.nVersion = 0x20000000;
        h.nTime = ntime;
        return h;
    };

    // 1. Higher-height flood (100 certified headers at tip+2..tip+101):
    // inserting the honest certificate at tip+1 MUST retain tip+1 and evict the
    // highest future height (tip+101) in both m_certified and m_recent_certs!
    {
        const int tip_h = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Height());
        BOOST_CHECK_EQUAL(tip_h, 0);

        PosProducer producer(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});
        std::map<int, uint256> future_hash_at;
        for (int h = tip_h + 2; h <= tip_h + 101; ++h) {
            const CBlockHeader hdr = make_hdr(10000 + (uint32_t)h);
            producer.RecordCertifiedForTesting(hdr, h);
            future_hash_at[h] = hdr.GetHash();
        }
        const CBlockHeader honest_tip1 = make_hdr(9999);
        producer.RecordCertifiedForTesting(honest_tip1, tip_h + 1);
        BOOST_CHECK(producer.CheckCertCacheConsistencyForTesting());

        BOOST_CHECK(producer.HasCertifiedForTesting(honest_tip1.GetHash()));
        BOOST_CHECK(producer.GetCertificate(honest_tip1.GetHash()).has_value());
        BOOST_CHECK_EQUAL(producer.CertifiedAtHeightForTesting(tip_h + 1).count(honest_tip1.GetHash()), 1U);
        // Furthest future height (tip+101) was evicted instead of tip+1!
        BOOST_CHECK(!producer.HasCertifiedForTesting(future_hash_at[tip_h + 101]));
        BOOST_CHECK(!producer.GetCertificate(future_hash_at[tip_h + 101]).has_value());
        BOOST_CHECK(producer.CertifiedAtHeightForTesting(tip_h + 101).empty());
        // Direct RememberRecentCertLocked path enforces the same protection.
        PosProducer recent_prod(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});
        for (int h = tip_h + 2; h <= tip_h + 101; ++h) {
            recent_prod.RememberRecentCertForTesting(make_hdr(20000 + (uint32_t)h), h);
        }
        recent_prod.RememberRecentCertForTesting(honest_tip1, tip_h + 1);
        BOOST_CHECK(recent_prod.GetCertificate(honest_tip1.GetHash()).has_value());
    }

    // 2. Same-height rival flood (100 later rival certificates at tip+1):
    // MUST preserve the earliest honest certificate at tip+1!
    {
        const CBlockIndex* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
        BOOST_REQUIRE(tip != nullptr);
        const int height = tip->nHeight + 1;
        const auto committee = PosPublicCommitteeSeats(reg, PosSeedForChild(tip), height);
        BOOST_REQUIRE_EQUAL(committee.members.size(), 2U);

        std::vector<CBlockHeader> signed_hdrs;
        signed_hdrs.reserve(105);
        for (uint32_t i = 0; i < 105; ++i) {
            CBlockHeader hdr;
            hdr.nVersion = 0x20000000;
            hdr.hashPrevBlock = tip->GetBlockHash();
            hdr.nTime = tip->GetBlockTime() + 60 + i;
            hdr.block_height = height;
            hdr.proof.challenge = BuildPosBlsChallenge(key_a.GetPubKey());
            const uint256 h = hdr.GetHash();
            std::vector<unsigned char> lsig;
            BOOST_REQUIRE(key_a.Sign(h, lsig));
            auto s1 = BlsSign(bls_a, Span<const unsigned char>(h.begin(), 32));
            auto s2 = BlsSign(bls_b, Span<const unsigned char>(h.begin(), 32));
            BOOST_REQUIRE(s1 && s2);
            auto agg = BlsAggregate({*s1, *s2});
            BOOST_REQUIRE(agg.has_value());
            std::vector<unsigned char> bf;
            PosBitfieldSet(bf, 0);
            PosBitfieldSet(bf, 1);
            hdr.proof.solution = BuildPosBlsBitfieldSolution(lsig, *agg, bf, PosSeatsActiveAt(height) ? committee.total : -1);
            signed_hdrs.push_back(std::move(hdr));
        }
        // Sort so index 0 has the numerically smallest uint256 hash (which old
        // hash-order begin() eviction would immediately evict once >100 rivals arrive!).
        std::sort(signed_hdrs.begin(), signed_hdrs.end(), [](const CBlockHeader& a, const CBlockHeader& b) {
            return a.GetHash() < b.GetHash();
        });

        PosProducer producer(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});
        for (const CBlockHeader& hdr : signed_hdrs) {
            BOOST_REQUIRE(producer.OnCertificate(hdr) == PosGossipAction::Relay);
        }
        const CBlockHeader& earliest_honest = signed_hdrs.front();
        const CBlockHeader& late_rival = signed_hdrs.back();
        BOOST_CHECK(producer.CheckCertCacheConsistencyForTesting());
        BOOST_CHECK(producer.HasCertifiedForTesting(earliest_honest.GetHash()));
        BOOST_CHECK(producer.GetCertificate(earliest_honest.GetHash()).has_value());
        BOOST_CHECK(!producer.HasCertifiedForTesting(late_rival.GetHash()));
        BOOST_CHECK(!producer.GetCertificate(late_rival.GetHash()).has_value());
    }

    // 3. Once the active tip advances, heights < active_tip_height ARE evicted
    // first (lowest height first) before any height >= active_tip_height!
    {
        PosProducer producer(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});
        std::map<int, uint256> hash_at;
        for (int h = 1; h <= 100; ++h) {
            const CBlockHeader hdr = make_hdr(30000 + (uint32_t)h);
            producer.RecordCertifiedForTesting(hdr, h);
            hash_at[h] = hdr.GetHash();
        }

        // Advance active chain tip synthetically to height 10, then insert height 101:
        // height 1 (< active_tip_height 10) MUST be evicted first, keeping height 100 & 101!
        std::vector<std::unique_ptr<CBlockIndex>> made;
        std::vector<uint256> added;
        CBlockIndex* old_tip = nullptr;
        {
            LOCK(cs_main);
            old_tip = m_node.chainman->ActiveChain().Tip();
            CBlockIndex* prev = old_tip;
            for (int h = prev->nHeight + 1; h <= 10; ++h) {
                made.push_back(std::make_unique<CBlockIndex>());
                CBlockIndex* p = made.back().get();
                p->pprev = prev;
                p->nHeight = h;
                p->nChainWork = (prev ? prev->nChainWork : arith_uint256{0}) + 1;
                p->nStatus = BLOCK_VALID_TREE;
                const auto it = m_node.chainman->m_blockman.m_block_index.emplace(GetRandHash(), p).first;
                p->phashBlock = &it->first;
                p->BuildSkip();
                added.push_back(it->first);
                prev = p;
            }
            m_node.chainman->ActiveChain().SetTip(prev);
        }

        const CBlockHeader hdr101 = make_hdr(30101);
        producer.RecordCertifiedForTesting(hdr101, 101);
        BOOST_CHECK(producer.CheckCertCacheConsistencyForTesting());

        BOOST_CHECK(!producer.HasCertifiedForTesting(hash_at[1]));
        BOOST_CHECK(!producer.GetCertificate(hash_at[1]).has_value());
        BOOST_CHECK(producer.HasCertifiedForTesting(hash_at[10]));
        BOOST_CHECK(producer.HasCertifiedForTesting(hash_at[11]));
        BOOST_CHECK(producer.HasCertifiedForTesting(hash_at[100]));
        BOOST_CHECK(producer.HasCertifiedForTesting(hdr101.GetHash()));

        {
            LOCK(cs_main);
            m_node.chainman->ActiveChain().SetTip(old_tip);
            for (const uint256& h : added) m_node.chainman->m_blockman.m_block_index.erase(h);
        }
    }

    // 4. Producer POSCERT !have_body handler sends GETDATA(MSG_BLOCK | MSG_WITNESS_FLAG)
    // alongside GETPOSPROPOSAL so non-producer relay peers holding the full block answer too.
    {
        ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
        in_addr raw_addr{};
        raw_addr.s_addr = htonl(0x7f000059);
        CNode* peer = new CNode(89, ServiceFlags(NODE_NETWORK | NODE_WITNESS), nullptr,
                                CAddress{CService{CNetAddr{raw_addr}, 8333}, ServiceFlags(NODE_NETWORK | NODE_WITNESS)},
                                89, 0, CAddress{}, std::string{}, ConnectionType::INBOUND, false);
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

        const CBlockIndex* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
        const int height = tip->nHeight + 1;
        const auto committee = PosPublicCommitteeSeats(reg, PosSeedForChild(tip), height);

        auto active_prod = std::make_shared<PosProducer>(*m_node.chainman, *m_node.mempool, Params(), &connman, std::vector<CKey>{});
        BOOST_REQUIRE(active_prod->Start());
        PosCertificateService::GetInstance().SeedStartupTip();

        CBlockHeader cert_hdr;
        cert_hdr.nVersion = 0x20000000;
        cert_hdr.hashPrevBlock = tip->GetBlockHash();
        cert_hdr.nTime = tip->GetBlockTime() + 500;
        cert_hdr.block_height = height;
        cert_hdr.proof.challenge = BuildPosBlsChallenge(key_a.GetPubKey());
        {
            const uint256 h = cert_hdr.GetHash();
            std::vector<unsigned char> lsig;
            BOOST_REQUIRE(key_a.Sign(h, lsig));
            auto s1 = BlsSign(bls_a, Span<const unsigned char>(h.begin(), 32));
            auto s2 = BlsSign(bls_b, Span<const unsigned char>(h.begin(), 32));
            auto agg = BlsAggregate({*s1, *s2});
            std::vector<unsigned char> bf;
            PosBitfieldSet(bf, 0);
            PosBitfieldSet(bf, 1);
            cert_hdr.proof.solution = BuildPosBlsBitfieldSolution(lsig, *agg, bf, PosSeatsActiveAt(height) ? committee.total : -1);
        }

        CDataStream cert_stream{SER_NETWORK, PROTOCOL_VERSION};
        cert_stream << cert_hdr;
        std::atomic<bool> intr{false};
        m_node.peerman->ProcessMessage(*peer, NetMsgType::POSCERT, cert_stream, std::chrono::microseconds{0}, intr);
        PosCertificateService::GetInstance().FlushForTesting();

        CNodeStats st;
        peer->CopyStats(st);
        BOOST_CHECK_GT(st.mapSendBytesPerMsgCmd[NetMsgType::GETPOSPROPOSAL], 0U);
        BOOST_CHECK_GT(st.mapSendBytesPerMsgCmd[NetMsgType::GETDATA], 0U);

        active_prod->Stop();
        m_node.peerman->FinalizeNode(*peer);
        connman.ClearTestNodes();
    }

    PosSigningRecordResetForTesting();
    reg.Clear();
    g_signed_blocks = saved_signed;
    g_con_bitcoin_anchor = saved_anchor;
    g_validate_anchor = saved_validate;
    g_con_pos = saved_pos;
    g_pos_vrf = saved_vrf;
    g_pos_bls = saved_bls;
    g_pos_agg_committee = saved_agg;
    g_pos_public_committee = saved_public;
    g_pos_committee_size = saved_comm;
}

BOOST_FIXTURE_TEST_CASE(cert_eviction_clears_seen_and_try_connect_certified_handles_multi_candidate_and_deferred, ElementsPosSetup)
{
    const bool saved_signed = g_signed_blocks;
    const bool saved_anchor = g_con_bitcoin_anchor;
    const bool saved_validate = g_validate_anchor;
    const bool saved_pos = g_con_pos;
    const bool saved_vrf = g_pos_vrf;
    const bool saved_bls = g_pos_bls;
    const bool saved_agg = g_pos_agg_committee;
    const bool saved_public = g_pos_public_committee;
    const int saved_comm = g_pos_committee_size;
    g_signed_blocks = true;
    g_con_bitcoin_anchor = false;
    g_validate_anchor = false;
    g_con_pos = true;
    g_pos_vrf = true;
    g_pos_bls = true;
    g_pos_agg_committee = false;
    g_pos_public_committee = true;
    g_pos_committee_size = 2;

    PosSigningRecordResetForTesting();
    fs::remove(gArgs.GetDataDirNet() / "possigned.dat");
    fs::remove(gArgs.GetDataDirNet() / "poscerts.dat");
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
    std::string rec_err;
    BOOST_REQUIRE(PosSigningRecordLoad(Params().GetConsensus().hashGenesisBlock, rec_err));

    StakeRegistry& reg = StakeRegistry::GetInstance();
    reg.Clear();
    CKey key_a, key_b;
    key_a.MakeNewKey(true);
    key_b.MakeNewKey(true);
    const std::vector<unsigned char> bls_a = PosBlsSeedFromKey(key_a);
    const std::vector<unsigned char> bls_b = PosBlsSeedFromKey(key_b);
    reg.SetStake(key_a.GetPubKey(), 100 * COIN);
    reg.SetStake(key_b.GetPubKey(), 100 * COIN);
    reg.SetBls(key_a.GetPubKey(), *BlsDerivePubKey(bls_a));
    reg.SetBls(key_b.GetPubKey(), *BlsDerivePubKey(bls_b));

    const CBlockIndex* genesis_tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    BOOST_REQUIRE(genesis_tip != nullptr);
    BOOST_REQUIRE_EQUAL(genesis_tip->nHeight, 0);
    const auto committee = PosPublicCommitteeSeats(reg, PosSeedForChild(genesis_tip), 1);
    BOOST_REQUIRE_EQUAL(committee.members.size(), 2U);

    const auto sign_bls_cert = [&](CBlockHeader& hdr, const CKey& leader_key) {
        hdr.proof.challenge = BuildPosBlsChallenge(leader_key.GetPubKey());
        const uint256 h = hdr.GetHash();
        std::vector<unsigned char> lsig;
        BOOST_REQUIRE(leader_key.Sign(h, lsig));
        auto s1 = BlsSign(bls_a, Span<const unsigned char>(h.begin(), 32));
        auto s2 = BlsSign(bls_b, Span<const unsigned char>(h.begin(), 32));
        BOOST_REQUIRE(s1 && s2);
        auto agg = BlsAggregate({*s1, *s2});
        BOOST_REQUIRE(agg.has_value());
        std::vector<unsigned char> bf;
        PosBitfieldSet(bf, 0);
        PosBitfieldSet(bf, 1);
        hdr.proof.solution = BuildPosBlsBitfieldSolution(lsig, *agg, bf, PosSeatsActiveAt(1) ? committee.total : -1);
    };

    // 1. (a) A 1-block tip advance + Step() followed by a 1-block DisconnectTip
    // MUST NOT drop new_tip + 1 from m_certified; (b) below-tip eviction keeps
    // the cert deduped in m_seen_certs so stale replays are ignored.
    {
        PosProducer producer(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});
        CBlockHeader cert_h1;
        cert_h1.nVersion = 0x20000000;
        cert_h1.hashPrevBlock = genesis_tip->GetBlockHash();
        cert_h1.nTime = genesis_tip->GetBlockTime() + 60;
        cert_h1.block_height = 1;
        sign_bls_cert(cert_h1, key_a);

        BOOST_REQUIRE(producer.OnCertificate(cert_h1) == PosGossipAction::Relay);
        BOOST_REQUIRE(producer.HasCertifiedForTesting(cert_h1.GetHash()));

        // Synthetically advance tip to height 1, run Step() (pruning), then disconnect back to 0:
        // cert_h1 at height 1 (new_tip + 1) MUST remain in m_certified!
        auto blk1_idx = std::make_unique<CBlockIndex>();
        uint256 blk1_dummy_hash = GetRandHash();
        {
            LOCK(cs_main);
            blk1_idx->pprev = const_cast<CBlockIndex*>(genesis_tip);
            blk1_idx->nHeight = 1;
            blk1_idx->nChainWork = genesis_tip->nChainWork + 1;
            blk1_idx->nStatus = BLOCK_VALID_TREE;
            const auto it = m_node.chainman->m_blockman.m_block_index.emplace(blk1_dummy_hash, blk1_idx.get()).first;
            blk1_idx->phashBlock = &it->first;
            blk1_idx->BuildSkip();
            m_node.chainman->ActiveChain().SetTip(blk1_idx.get());
        }
        producer.StepForTesting();
        {
            LOCK(cs_main);
            m_node.chainman->ActiveChain().SetTip(const_cast<CBlockIndex*>(genesis_tip));
            m_node.chainman->m_blockman.m_block_index.erase(blk1_dummy_hash);
        }
        BOOST_CHECK(producer.HasCertifiedForTesting(cert_h1.GetHash()));

        // Evict cert_h1 as a below-tip entry (height 1 < active_tip_height 10):
        // its content ID MUST stay in m_seen_certs so stale replay is ignored.
        for (int h = 11; h <= 11 + (int)PosProducer::POS_MAX_CACHED_CERTS; ++h) {
            CBlockHeader filler;
            filler.nVersion = 0x20000000;
            filler.nTime = 50000 + (uint32_t)h;
            producer.RecordCertifiedForTesting(filler, h, /*active_tip_height=*/10);
        }
        BOOST_REQUIRE(!producer.HasCertifiedForTesting(cert_h1.GetHash()));
        BOOST_CHECK(producer.OnCertificate(cert_h1) == PosGossipAction::Ignore);
    }

    // 2. (a) When ProcessNewBlock returns true WITHOUT advancing ActiveChain().Tip()
    // (a candidate failing ConnectBlock / deferred activation), TryConnectCertified()
    // MUST return false so the 30 s pin still expires cleanly;
    // (b) When two certified candidates exist at tip + 1 and the first fails/defers while
    // the second is valid, TryConnectCertified() advances past the first and connects the second!
    {
        PosSigningRecordResetForTesting();
        fs::remove(gArgs.GetDataDirNet() / "possigned.dat");
        fs::remove(gArgs.GetDataDirNet() / "poscerts.dat");
        fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
        BOOST_REQUIRE(PosSigningRecordLoad(Params().GetConsensus().hashGenesisBlock, rec_err));

        int64_t steady_now = 1000;
        PosSigningSetSteadyClockForTesting([&]() { return steady_now; });
        PosSigningSetIndexJudge([&](const uint256& h, const uint256& p) {
            return PosSigningIndexStanding(*m_node.chainman, h, p);
        });

        const uint256 slot_seed = PosSeedForChild(genesis_tip);
        const auto build_unsigned = [&](const CKey& lkey, uint32_t extra_time, bool add_missing_input_tx) {
            const CPubKey lpub = lkey.GetPubKey();
            auto lproof = VrfProve(lkey, Span<const unsigned char>(slot_seed.begin(), 32));
            BOOST_REQUIRE(lproof.has_value());
            std::vector<CScript> commitments{BuildPosVrfCommitment(*lproof)};
            const CScript payout = PosRequiredCoinbaseScript(lpub, 1, PosPayoutSeedForChild(genesis_tip));
            auto tmpl = node::BlockAssembler(m_node.chainman->ActiveChainstate(), *m_node.mempool, Params())
                            .CreateNewBlock(payout, std::chrono::seconds(0), nullptr, &commitments, &lpub, &(*lproof), nullptr);
            BOOST_REQUIRE(tmpl != nullptr);
            CBlock blk = tmpl->block;
            blk.nTime = std::max<uint32_t>(blk.nTime, genesis_tip->GetBlockTime() + 60) + extra_time;
            if (add_missing_input_tx) {
                // Remove the empty-block segwit commitment from coinbase (no tx carries witness data)
                // so CheckBlock + AcceptBlock succeed, ProcessNewBlock returns true via ActivateBestChain,
                // and ConnectBlock rejects the missing UTXO without advancing ActiveChain().Tip()!
                CMutableTransaction cb(*blk.vtx[0]);
                cb.vout.erase(std::remove_if(cb.vout.begin(), cb.vout.end(), [](const CTxOut& out) {
                    return out.scriptPubKey.size() >= 38 && out.scriptPubKey[0] == OP_RETURN &&
                           out.scriptPubKey[1] == 0x24 && out.scriptPubKey[2] == 0xaa &&
                           out.scriptPubKey[3] == 0x21 && out.scriptPubKey[4] == 0xa9 && out.scriptPubKey[5] == 0xed;
                }), cb.vout.end());
                cb.witness.SetNull();
                blk.vtx[0] = MakeTransactionRef(std::move(cb));

                CMutableTransaction bad_tx;
                bad_tx.vin.emplace_back(COutPoint(uint256(std::vector<unsigned char>(32, 0xfe)), 0));
                bad_tx.vout.emplace_back(::policyAsset, 1 * COIN, CScript() << OP_TRUE);
                blk.vtx.push_back(MakeTransactionRef(std::move(bad_tx)));
            }
            blk.hashMerkleRoot = BlockMerkleRoot(blk);
            return blk;
        };

        CBlock bad_blk = build_unsigned(key_b, 1, /*add_missing_input_tx=*/true);
        CBlock good_blk = build_unsigned(key_a, 2, /*add_missing_input_tx=*/false);
        uint32_t bump = 3;
        while (!(bad_blk.GetHash() < good_blk.GetHash())) {
            good_blk = build_unsigned(key_a, bump++, /*add_missing_input_tx=*/false);
        }
        BOOST_REQUIRE(bad_blk.GetHash() < good_blk.GetHash());

        CBlockHeader bad_cert = bad_blk.GetBlockHeader();
        sign_bls_cert(bad_cert, key_b);
        CBlockHeader good_cert = good_blk.GetBlockHeader();
        sign_bls_cert(good_cert, key_a);

        // First: only bad_blk + bad_cert present -> ProcessNewBlock returns true (ActivateBestChain
        // finishes after ConnectBlock rejects missing input), ActiveChain().Tip() stays at height 0,
        // and once steady_now passes POS_CERT_HOLD_MS (30,000 ms) + 1 escape round for the failed block,
        // Step() MUST fall through past TryConnectCertified and propose!
        {
            ConnmanTestMsg& connman = static_cast<ConnmanTestMsg&>(*m_node.connman);
            in_addr raw_addr{};
            raw_addr.s_addr = htonl(0x7f000062);
            CNode* peer = new CNode(92, NODE_NETWORK, nullptr,
                                    CAddress{CService{CNetAddr{raw_addr}, 8333}, NODE_NETWORK},
                                    92, 0, CAddress{}, std::string{}, ConnectionType::INBOUND, false);
            peer->SetCommonVersion(PROTOCOL_VERSION);
            m_node.peerman->InitializeNode(peer);
            peer->fSuccessfullyConnected = true;
            connman.AddTestNode(*peer);

            PosProducer pinned_prod(*m_node.chainman, *m_node.mempool, Params(), &connman, {key_a});
            // Ensure bad_blk carries the BLS challenge before hashing/signing!
            bad_blk.proof.challenge = BuildPosBlsChallenge(key_b.GetPubKey());
            bad_cert = bad_blk.GetBlockHeader();
            sign_bls_cert(bad_cert, key_b);

            pinned_prod.AddCandidateForTesting(std::make_shared<const CBlock>(bad_blk), key_b.GetPubKey());
            BOOST_REQUIRE(pinned_prod.OnCertificate(bad_cert) == PosGossipAction::Relay);
            BOOST_CHECK_EQUAL(WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Height()), 0);

            // Advance steady clock past the 30 s pin: Step() reaches RunCheck (starting 1-round escape on FAILED bad_blk),
            // and after 1 round (5,000 ms) proposes at height 1!
            steady_now += POS_CERT_HOLD_MS + 1000;
            int64_t wait1 = pinned_prod.StepForTesting();
            if (wait1 > 0 && wait1 <= 1000) {
                UninterruptibleSleep(std::chrono::milliseconds{wait1 + 15});
                pinned_prod.StepForTesting();
            }
            steady_now += PosSigningRoundMs() + 500;
            const int64_t wait2 = pinned_prod.StepForTesting();
            if (pinned_prod.ProposedHeightForTesting() == 0 && wait2 > 0 && wait2 <= 1000) {
                UninterruptibleSleep(std::chrono::milliseconds{wait2 + 15});
                pinned_prod.StepForTesting();
            }
            BOOST_CHECK_EQUAL(pinned_prod.ProposedHeightForTesting(), 1);

            m_node.peerman->FinalizeNode(*peer);
            connman.ClearTestNodes();
        }

        // Second: both bad_blk2 (hash < good_blk2) and good_blk2 cached at tip + 1 ->
        // TryConnectCertified() MUST advance past bad_blk2 and connect good_blk2!
        {
            CBlock bad_blk2 = build_unsigned(key_b, bump++, /*add_missing_input_tx=*/true);
            bad_blk2.proof.challenge = BuildPosBlsChallenge(key_b.GetPubKey());
            CBlock good_blk2 = build_unsigned(key_a, bump++, /*add_missing_input_tx=*/false);
            good_blk2.proof.challenge = BuildPosBlsChallenge(key_a.GetPubKey());
            while (!(bad_blk2.GetHash() < good_blk2.GetHash())) {
                good_blk2 = build_unsigned(key_a, bump++, /*add_missing_input_tx=*/false);
                good_blk2.proof.challenge = BuildPosBlsChallenge(key_a.GetPubKey());
            }
            CBlockHeader bad_cert2 = bad_blk2.GetBlockHeader();
            sign_bls_cert(bad_cert2, key_b);
            CBlockHeader good_cert2 = good_blk2.GetBlockHeader();
            sign_bls_cert(good_cert2, key_a);

            PosProducer multi_prod(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});
            multi_prod.StepForTesting(); // initialize m_last_tip to genesis_tip before seeding round candidates
            multi_prod.AddCandidateForTesting(std::make_shared<const CBlock>(bad_blk2), key_b.GetPubKey());
            multi_prod.AddCandidateForTesting(std::make_shared<const CBlock>(good_blk2), key_a.GetPubKey());
            multi_prod.RecordCertifiedForTesting(bad_cert2, 1);
            multi_prod.RecordCertifiedForTesting(good_cert2, 1);

            multi_prod.StepForTesting();
            BOOST_CHECK_EQUAL(WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Height()), 1);
            BOOST_CHECK_EQUAL(WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip()->GetBlockHash()),
                              good_blk2.GetHash());
        }

        PosSigningSetIndexJudge(nullptr);
        PosSigningSetSteadyClockForTesting(nullptr);
    }

    PosSigningRecordResetForTesting();
    fs::remove(gArgs.GetDataDirNet() / "possigned.dat");
    fs::remove(gArgs.GetDataDirNet() / "poscerts.dat");
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
    reg.Clear();
    g_signed_blocks = saved_signed;
    g_con_bitcoin_anchor = saved_anchor;
    g_validate_anchor = saved_validate;
    g_con_pos = saved_pos;
    g_pos_vrf = saved_vrf;
    g_pos_bls = saved_bls;
    g_pos_agg_committee = saved_agg;
    g_pos_public_committee = saved_public;
    g_pos_committee_size = saved_comm;
}

BOOST_FIXTURE_TEST_CASE(seen_certs_prevents_replay_loops_while_allowing_future_capacity_eviction, ElementsPosSetup)
{
    const bool saved_signed = g_signed_blocks;
    const bool saved_anchor = g_con_bitcoin_anchor;
    const bool saved_validate = g_validate_anchor;
    const bool saved_pos = g_con_pos;
    const bool saved_vrf = g_pos_vrf;
    const bool saved_bls = g_pos_bls;
    const bool saved_agg = g_pos_agg_committee;
    const bool saved_public = g_pos_public_committee;
    const int saved_comm = g_pos_committee_size;
    g_signed_blocks = true;
    g_con_bitcoin_anchor = false;
    g_validate_anchor = false;
    g_con_pos = true;
    g_pos_vrf = true;
    g_pos_bls = true;
    g_pos_agg_committee = false;
    g_pos_public_committee = true;
    g_pos_committee_size = 4;

    PosSigningRecordResetForTesting();
    fs::remove(gArgs.GetDataDirNet() / "possigned.dat");
    fs::remove(gArgs.GetDataDirNet() / "poscerts.dat");
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
    std::string rec_err;
    BOOST_REQUIRE(PosSigningRecordLoad(Params().GetConsensus().hashGenesisBlock, rec_err));

    StakeRegistry& reg = StakeRegistry::GetInstance();
    reg.Clear();
    CKey key_a, key_b, key_c, key_d;
    key_a.MakeNewKey(true);
    key_b.MakeNewKey(true);
    key_c.MakeNewKey(true);
    key_d.MakeNewKey(true);
    const std::vector<unsigned char> bls_a = PosBlsSeedFromKey(key_a);
    const std::vector<unsigned char> bls_b = PosBlsSeedFromKey(key_b);
    const std::vector<unsigned char> bls_c = PosBlsSeedFromKey(key_c);
    const std::vector<unsigned char> bls_d = PosBlsSeedFromKey(key_d);
    for (const auto& [k, b] : std::vector<std::pair<const CKey*, const std::vector<unsigned char>*>>{
             {&key_a, &bls_a}, {&key_b, &bls_b}, {&key_c, &bls_c}, {&key_d, &bls_d}}) {
        reg.SetStake(k->GetPubKey(), 100 * COIN);
        reg.SetBls(k->GetPubKey(), *BlsDerivePubKey(*b));
    }

    const CBlockIndex* genesis_tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    BOOST_REQUIRE(genesis_tip != nullptr);
    BOOST_REQUIRE_EQUAL(genesis_tip->nHeight, 0);

    const auto sign_bls_subset = [&](CBlockHeader& hdr, const CBlockIndex* parent, const CKey& leader_key,
                                     bool include_all) {
        const auto committee = PosPublicCommitteeSeats(reg, PosSeedForChild(parent), parent->nHeight + 1);
        BOOST_REQUIRE_EQUAL(committee.members.size(), 4U);
        const auto bls_for_pk = [&](const CPubKey& pk) -> const std::vector<unsigned char>& {
            if (pk == key_a.GetPubKey()) return bls_a;
            if (pk == key_b.GetPubKey()) return bls_b;
            if (pk == key_c.GetPubKey()) return bls_c;
            BOOST_REQUIRE(pk == key_d.GetPubKey());
            return bls_d;
        };
        hdr.proof.challenge = BuildPosBlsChallenge(leader_key.GetPubKey());
        const uint256 h = hdr.GetHash();
        std::vector<unsigned char> lsig;
        BOOST_REQUIRE(leader_key.Sign(h, lsig));
        std::vector<std::vector<unsigned char>> sigs;
        std::vector<unsigned char> bf;
        // For k=4, PosPublicQuorum(4) == 3, so both 3-of-4 and 4-of-4 are valid quorum certificates.
        const size_t count = include_all ? 4U : 3U;
        int signed_seats = 0;
        for (size_t i = 0; i < count; ++i) {
            auto s = BlsSign(bls_for_pk(committee.members[i]), Span<const unsigned char>(h.begin(), 32));
            BOOST_REQUIRE(s.has_value());
            sigs.push_back(*s);
            PosBitfieldSet(bf, i);
            signed_seats += committee.seats[i];
        }
        auto agg = BlsAggregate(sigs);
        BOOST_REQUIRE(agg.has_value());
        hdr.proof.solution = BuildPosBlsBitfieldSolution(
            lsig, *agg, bf, PosSeatsActiveAt(parent->nHeight + 1) ? signed_seats : -1);
    };

    // Build synthetic ancestors up to height 19 in m_block_index (keeping active tip at 0),
    // with RAII cleanup so any early assertion unwind never leaves raw pointers in m_block_index.
    std::vector<std::unique_ptr<CBlockIndex>> chain_nodes;
    std::vector<uint256> chain_hashes;
    struct ChainCleanup {
        ChainstateManager& chainman;
        const CBlockIndex* genesis_tip;
        std::vector<uint256>& hashes;
        ~ChainCleanup()
        {
            LOCK(cs_main);
            chainman.ActiveChain().SetTip(const_cast<CBlockIndex*>(genesis_tip));
            for (const uint256& bh : hashes) {
                chainman.m_blockman.m_block_index.erase(bh);
            }
        }
    } chain_cleanup{*m_node.chainman, genesis_tip, chain_hashes};
    {
        LOCK(cs_main);
        CBlockIndex* prev = const_cast<CBlockIndex*>(genesis_tip);
        for (int h = 1; h <= 19; ++h) {
            auto node = std::make_unique<CBlockIndex>();
            node->pprev = prev;
            node->nHeight = h;
            node->nTime = genesis_tip->GetBlockTime() + (uint32_t)(h * 60);
            node->nChainWork = prev->nChainWork + 1;
            node->nStatus = BLOCK_VALID_TREE;
            uint256 bh = GetRandHash();
            const auto it = m_node.chainman->m_blockman.m_block_index.emplace(bh, node.get()).first;
            node->phashBlock = &it->first;
            node->BuildSkip();
            prev = node.get();
            chain_hashes.push_back(bh);
            chain_nodes.push_back(std::move(node));
        }
    }

    PosProducer producer(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});

    // (a) Below-tip cert pruned by Step() stays in m_seen_certs and is ignored on replay.
    {
        CBlockHeader cert_h1;
        cert_h1.nVersion = 0x20000000;
        cert_h1.hashPrevBlock = genesis_tip->GetBlockHash();
        cert_h1.nTime = genesis_tip->GetBlockTime() + 60;
        cert_h1.block_height = 1;
        sign_bls_subset(cert_h1, genesis_tip, key_a, /*include_all=*/false);

        BOOST_REQUIRE(producer.OnCertificate(cert_h1) == PosGossipAction::Relay);
        BOOST_REQUIRE(producer.HasCertifiedForTesting(cert_h1.GetHash()));

        // Advance active tip to height 3 so Step() prunes height 1 (< 3 - 1).
        WITH_LOCK(cs_main, m_node.chainman->ActiveChain().SetTip(chain_nodes[2].get()));
        producer.StepForTesting();
        WITH_LOCK(cs_main, m_node.chainman->ActiveChain().SetTip(const_cast<CBlockIndex*>(genesis_tip)));

        BOOST_CHECK(!producer.HasCertifiedForTesting(cert_h1.GetHash()));
        BOOST_CHECK(producer.OnCertificate(cert_h1) == PosGossipAction::Ignore);
    }

    // (b) Two distinct valid certs for the same block hash do NOT alternate / replay each other.
    {
        CBlockHeader cert_3of4;
        cert_3of4.nVersion = 0x20000000;
        cert_3of4.hashPrevBlock = genesis_tip->GetBlockHash();
        cert_3of4.nTime = genesis_tip->GetBlockTime() + 120;
        cert_3of4.block_height = 1;
        sign_bls_subset(cert_3of4, genesis_tip, key_a, /*include_all=*/false);

        CBlockHeader cert_4of4 = cert_3of4;
        sign_bls_subset(cert_4of4, genesis_tip, key_a, /*include_all=*/true);
        BOOST_REQUIRE_EQUAL(cert_3of4.GetHash(), cert_4of4.GetHash());
        BOOST_REQUIRE(cert_3of4.proof.solution != cert_4of4.proof.solution);

        BOOST_REQUIRE(producer.OnCertificate(cert_3of4) == PosGossipAction::Relay);
        BOOST_REQUIRE(producer.OnCertificate(cert_4of4) == PosGossipAction::Relay);
        // Replaying the superseded 3-of-4 cert or the 4-of-4 cert MUST be ignored (zero relay loop).
        BOOST_CHECK(producer.OnCertificate(cert_3of4) == PosGossipAction::Ignore);
        BOOST_CHECK(producer.OnCertificate(cert_4of4) == PosGossipAction::Ignore);
    }

    // (c) A future-height cert (>= active_tip_height) evicted by cache capacity overflow (> 100 entries)
    // IS erased from m_seen_certs and CAN still be re-admitted on replay.
    {
        const CBlockIndex* parent19 = chain_nodes[18].get();
        CBlockHeader cert_future;
        cert_future.nVersion = 0x20000000;
        cert_future.hashPrevBlock = parent19->GetBlockHash();
        cert_future.nTime = parent19->GetBlockTime() + 60;
        cert_future.block_height = 20;
        sign_bls_subset(cert_future, parent19, key_a, /*include_all=*/false);

        BOOST_REQUIRE(producer.OnCertificate(cert_future) == PosGossipAction::Relay);
        BOOST_REQUIRE(producer.HasCertifiedForTesting(cert_future.GetHash()));

        // Fill cache with 100+ lower future-height entries (heights 2..19, 6 per height = 108)
        // at active_tip_height = 0 so height 20 is evicted by capacity overflow.
        uint32_t seq_t = 70000;
        for (int h = 2; h <= 19; ++h) {
            for (int k = 0; k < 6; ++k) {
                CBlockHeader filler;
                filler.nVersion = 0x20000000;
                filler.nTime = seq_t++;
                producer.RecordCertifiedForTesting(filler, h, /*active_tip_height=*/0);
            }
        }
        BOOST_REQUIRE(!producer.HasCertifiedForTesting(cert_future.GetHash()));

        // Once the active chain advances to height 19 (pruning stale fillers), replaying
        // cert_future at height 20 MUST be accepted (Relay) and re-admitted into m_certified!
        WITH_LOCK(cs_main, m_node.chainman->ActiveChain().SetTip(chain_nodes[18].get()));
        producer.StepForTesting();
        BOOST_CHECK(producer.OnCertificate(cert_future) == PosGossipAction::Relay);
        BOOST_CHECK(producer.HasCertifiedForTesting(cert_future.GetHash()));
    }

    PosSigningRecordResetForTesting();
    fs::remove(gArgs.GetDataDirNet() / "possigned.dat");
    fs::remove(gArgs.GetDataDirNet() / "poscerts.dat");
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
    reg.Clear();
    g_signed_blocks = saved_signed;
    g_con_bitcoin_anchor = saved_anchor;
    g_validate_anchor = saved_validate;
    g_con_pos = saved_pos;
    g_pos_vrf = saved_vrf;
    g_pos_bls = saved_bls;
    g_pos_agg_committee = saved_agg;
    g_pos_public_committee = saved_public;
    g_pos_committee_size = saved_comm;
}

BOOST_FIXTURE_TEST_CASE(invalid_poscert_flood_does_not_evict_seen_valid_certs, ElementsPosSetup)
{
    const bool saved_signed = g_signed_blocks;
    const bool saved_anchor = g_con_bitcoin_anchor;
    const bool saved_validate = g_validate_anchor;
    const bool saved_pos = g_con_pos;
    const bool saved_vrf = g_pos_vrf;
    const bool saved_bls = g_pos_bls;
    const bool saved_agg = g_pos_agg_committee;
    const bool saved_public = g_pos_public_committee;
    const int saved_comm = g_pos_committee_size;
    g_signed_blocks = true;
    g_con_bitcoin_anchor = false;
    g_validate_anchor = false;
    g_con_pos = true;
    g_pos_vrf = true;
    g_pos_bls = true;
    g_pos_agg_committee = false;
    g_pos_public_committee = true;
    g_pos_committee_size = 4;

    PosSigningRecordResetForTesting();
    fs::remove(gArgs.GetDataDirNet() / "possigned.dat");
    fs::remove(gArgs.GetDataDirNet() / "poscerts.dat");
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
    std::string rec_err;
    BOOST_REQUIRE(PosSigningRecordLoad(Params().GetConsensus().hashGenesisBlock, rec_err));

    StakeRegistry& reg = StakeRegistry::GetInstance();
    reg.Clear();
    CKey key_a, key_b, key_c, key_d;
    key_a.MakeNewKey(true);
    key_b.MakeNewKey(true);
    key_c.MakeNewKey(true);
    key_d.MakeNewKey(true);
    const std::vector<unsigned char> bls_a = PosBlsSeedFromKey(key_a);
    const std::vector<unsigned char> bls_b = PosBlsSeedFromKey(key_b);
    const std::vector<unsigned char> bls_c = PosBlsSeedFromKey(key_c);
    const std::vector<unsigned char> bls_d = PosBlsSeedFromKey(key_d);
    for (const auto& [k, b] : std::vector<std::pair<const CKey*, const std::vector<unsigned char>*>>{
             {&key_a, &bls_a}, {&key_b, &bls_b}, {&key_c, &bls_c}, {&key_d, &bls_d}}) {
        reg.SetStake(k->GetPubKey(), 100 * COIN);
        reg.SetBls(k->GetPubKey(), *BlsDerivePubKey(*b));
    }

    const CBlockIndex* genesis_tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    BOOST_REQUIRE(genesis_tip != nullptr);

    std::vector<std::unique_ptr<CBlockIndex>> chain_nodes;
    std::vector<uint256> chain_hashes;
    struct IndexCleanup {
        ChainstateManager* cm;
        const CBlockIndex* tip;
        std::vector<uint256>* hashes;
        ~IndexCleanup()
        {
            LOCK(cs_main);
            cm->ActiveChain().SetTip(const_cast<CBlockIndex*>(tip));
            for (const uint256& h : *hashes) cm->m_blockman.m_block_index.erase(h);
        }
    } cleanup{m_node.chainman.get(), genesis_tip, &chain_hashes};

    {
        LOCK(cs_main);
        CBlockIndex* prev = const_cast<CBlockIndex*>(genesis_tip);
        for (int h = 1; h <= 3; ++h) {
            auto node = std::make_unique<CBlockIndex>();
            node->pprev = prev;
            node->nHeight = h;
            node->nTime = prev->nTime + 60;
            node->nStatus = BLOCK_VALID_TREE;
            uint256 bh = GetRandHash();
            const auto it = m_node.chainman->m_blockman.m_block_index.emplace(bh, node.get()).first;
            node->phashBlock = &it->first;
            node->BuildSkip();
            prev = node.get();
            chain_hashes.push_back(bh);
            chain_nodes.push_back(std::move(node));
        }
    }

    PosProducer producer(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});

    CBlockHeader cert_h1;
    cert_h1.nVersion = 0x20000000;
    cert_h1.hashPrevBlock = genesis_tip->GetBlockHash();
    cert_h1.nTime = genesis_tip->GetBlockTime() + 60;
    cert_h1.block_height = 1;
    {
        const auto committee = PosPublicCommitteeSeats(reg, PosSeedForChild(genesis_tip), 1);
        BOOST_REQUIRE_EQUAL(committee.members.size(), 4U);
        const auto bls_for_pk = [&](const CPubKey& pk) -> const std::vector<unsigned char>& {
            if (pk == key_a.GetPubKey()) return bls_a;
            if (pk == key_b.GetPubKey()) return bls_b;
            if (pk == key_c.GetPubKey()) return bls_c;
            BOOST_REQUIRE(pk == key_d.GetPubKey());
            return bls_d;
        };
        cert_h1.proof.challenge = BuildPosBlsChallenge(key_a.GetPubKey());
        const uint256 h = cert_h1.GetHash();
        std::vector<unsigned char> lsig;
        BOOST_REQUIRE(key_a.Sign(h, lsig));
        std::vector<std::vector<unsigned char>> sigs;
        std::vector<unsigned char> bf;
        int signed_seats = 0;
        for (size_t i = 0; i < 3; ++i) {
            auto s = BlsSign(bls_for_pk(committee.members[i]), Span<const unsigned char>(h.begin(), 32));
            BOOST_REQUIRE(s.has_value());
            sigs.push_back(*s);
            PosBitfieldSet(bf, i);
            signed_seats += committee.seats[i];
        }
        auto agg = BlsAggregate(sigs);
        BOOST_REQUIRE(agg.has_value());
        cert_h1.proof.solution = BuildPosBlsBitfieldSolution(
            lsig, *agg, bf, PosSeatsActiveAt(1) ? signed_seats : -1);
    }

    // Admit valid below-tip cert and prune it from m_certified so dedup rests on m_seen_certs.
    BOOST_REQUIRE(producer.OnCertificate(cert_h1) == PosGossipAction::Relay);
    WITH_LOCK(cs_main, m_node.chainman->ActiveChain().SetTip(chain_nodes[2].get()));
    producer.StepForTesting();
    WITH_LOCK(cs_main, m_node.chainman->ActiveChain().SetTip(const_cast<CBlockIndex*>(genesis_tip)));
    BOOST_REQUIRE(!producer.HasCertifiedForTesting(cert_h1.GetHash()));
    BOOST_REQUIRE(producer.OnCertificate(cert_h1) == PosGossipAction::Ignore);

    // Flood 25,000 distinct invalid POSCERTs.
    CBlockHeader last_invalid;
    for (uint32_t i = 0; i < 25000; ++i) {
        CBlockHeader bad;
        bad.nVersion = 0x20000000;
        bad.hashPrevBlock = genesis_tip->GetBlockHash();
        bad.nTime = genesis_tip->GetBlockTime() + 1000 + i;
        bad.block_height = 1;
        bad.proof.challenge = CScript() << std::vector<unsigned char>{0x01, 0x02, 0x03};
        bad.proof.solution = CScript() << std::vector<unsigned char>{0x04, 0x05, 0x06};
        BOOST_REQUIRE(producer.OnCertificate(bad) == PosGossipAction::Invalid);
        if (i == 24999) last_invalid = bad;
    }

    // Valid below-tip cert MUST still be deduped (Ignore), never evicted by invalid POSCERTs.
    BOOST_CHECK(producer.OnCertificate(cert_h1) == PosGossipAction::Ignore);
    // Recent invalid cert is deduped in its separate bounded FIFO.
    BOOST_CHECK(producer.OnCertificate(last_invalid) == PosGossipAction::Ignore);

    PosSigningRecordResetForTesting();
    fs::remove(gArgs.GetDataDirNet() / "possigned.dat");
    fs::remove(gArgs.GetDataDirNet() / "poscerts.dat");
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
    reg.Clear();
    g_signed_blocks = saved_signed;
    g_con_bitcoin_anchor = saved_anchor;
    g_validate_anchor = saved_validate;
    g_con_pos = saved_pos;
    g_pos_vrf = saved_vrf;
    g_pos_bls = saved_bls;
    g_pos_agg_committee = saved_agg;
    g_pos_public_committee = saved_public;
    g_pos_committee_size = saved_comm;
}

BOOST_AUTO_TEST_CASE(invalid_proposal_keeps_schedule_origin_matching_deferred_peer)
{
    struct ScopeGuard {
        bool saved_signed{g_signed_blocks};
        bool saved_anchor{g_con_bitcoin_anchor};
        bool saved_validate{g_validate_anchor};
        bool saved_pos{g_con_pos};
        bool saved_vrf{g_pos_vrf};
        bool saved_bls{g_pos_bls};
        bool saved_agg{g_pos_agg_committee};
        bool saved_public{g_pos_public_committee};
        int saved_comm{g_pos_committee_size};
        ~ScopeGuard() {
            SetAnchorStandingJudgeForTesting(nullptr);
            DropAnchorCachesForTesting(-1);
            PosSigningRecordResetForTesting();
            SetMockTime(0);
            StakeRegistry::GetInstance().Clear();
            g_signed_blocks = saved_signed;
            g_con_bitcoin_anchor = saved_anchor;
            g_validate_anchor = saved_validate;
            g_con_pos = saved_pos;
            g_pos_vrf = saved_vrf;
            g_pos_bls = saved_bls;
            g_pos_agg_committee = saved_agg;
            g_pos_public_committee = saved_public;
            g_pos_committee_size = saved_comm;
        }
    } guard;

    g_signed_blocks = true;
    g_con_bitcoin_anchor = true;
    g_validate_anchor = true;
    g_con_pos = true;
    g_pos_vrf = true;
    g_pos_bls = true;
    g_pos_agg_committee = true;
    g_pos_public_committee = true;
    g_pos_committee_size = 20;

    PosSigningRecordResetForTesting();
    StakeRegistry& reg = StakeRegistry::GetInstance();
    reg.Clear();

    const CBlockIndex* tip = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
    BOOST_REQUIRE(tip != nullptr);
    const int next_height = tip->nHeight + 1;
    const uint256 seed = PosSeedForChild(tip);

    // Pick two equal-stake leaders and order them by the active election key
    // (exp-race score when active, else raw VRF beta) so leader_a strictly
    // outranks leader_b regardless of random key draw.
    CKey leader_a, leader_b;
    leader_a.MakeNewKey(true);
    leader_b.MakeNewKey(true);
    auto proof_a = VrfProve(leader_a, Span<const unsigned char>(seed.begin(), 32));
    auto proof_b = VrfProve(leader_b, Span<const unsigned char>(seed.begin(), 32));
    BOOST_REQUIRE(proof_a.has_value() && proof_b.has_value());
    uint256 beta_a, beta_b;
    BOOST_REQUIRE(VrfVerify(leader_a.GetPubKey(), Span<const unsigned char>(seed.begin(), 32), *proof_a, beta_a));
    BOOST_REQUIRE(VrfVerify(leader_b.GetPubKey(), Span<const unsigned char>(seed.begin(), 32), *proof_b, beta_b));

    const bool exprace = PosExpRaceActive(Params().GetConsensus(), next_height);
    if (exprace) {
        const auto score_a = PosVrfScoreExp(beta_a, 100 * COIN, 200 * COIN);
        const auto score_b = PosVrfScoreExp(beta_b, 100 * COIN, 200 * COIN);
        BOOST_REQUIRE(score_a != score_b);
        if (score_b < score_a) {
            std::swap(leader_a, leader_b);
            std::swap(proof_a, proof_b);
            std::swap(beta_a, beta_b);
        }
    } else {
        BOOST_REQUIRE(beta_a != beta_b);
        if (beta_b < beta_a) {
            std::swap(leader_a, leader_b);
            std::swap(proof_a, proof_b);
            std::swap(beta_a, beta_b);
        }
    }

    auto bls_pub_a = BlsDerivePubKey(PosBlsSeedFromKey(leader_a));
    auto bls_pub_b = BlsDerivePubKey(PosBlsSeedFromKey(leader_b));
    BOOST_REQUIRE(bls_pub_a.has_value() && bls_pub_b.has_value());
    reg.SetStake(leader_a.GetPubKey(), 100 * COIN);
    reg.SetBls(leader_a.GetPubKey(), *bls_pub_a);
    reg.SetStake(leader_b.GetPubKey(), 100 * COIN);
    reg.SetBls(leader_b.GetPubKey(), *bls_pub_b);

    const int64_t t0 = std::max<int64_t>(GetTime(), tip->GetBlockTime() + 60);
    const int64_t t1 = t0 + 5;
    SetMockTime(t0 + 1);

    const auto make_proposal = [&](const CKey& key, const std::vector<unsigned char>& vrf_proof,
                                   uint32_t ntime, uint32_t anchor_h, const uint256& anchor_hash,
                                   bool invalid_body, uint32_t salt = 0) {
        auto b = std::make_shared<CBlock>();
        b->nVersion = 0x20000000;
        b->hashPrevBlock = tip->GetBlockHash();
        b->nTime = ntime;
        b->block_height = next_height;
        b->m_anchor_height = anchor_h;
        b->m_anchor_hash = anchor_hash;
        b->proof.challenge = BuildPosBlsChallenge(key.GetPubKey());

        CMutableTransaction cb;
        cb.vin.resize(1);
        cb.vin[0].prevout.SetNull();
        cb.vin[0].scriptSig = CScript() << next_height << salt;
        cb.vout.emplace_back(CAsset(), CAmount{0}, BuildPosVrfCommitment(vrf_proof));
        b->vtx.push_back(MakeTransactionRef(std::move(cb)));
        if (invalid_body) {
            // Spends a nonexistent prevout so anchor-passing nodes reject the
            // block as invalid while anchor-blind nodes defer provisionally.
            CMutableTransaction bad_tx;
            bad_tx.vin.emplace_back(COutPoint(InsecureRand256(), 0));
            bad_tx.vout.emplace_back(CAsset(), CAmount{1}, CScript() << OP_TRUE);
            b->vtx.push_back(MakeTransactionRef(std::move(bad_tx)));
        }
        b->hashMerkleRoot = BlockMerkleRoot(*b);

        std::vector<unsigned char> sig;
        BOOST_REQUIRE(key.Sign(b->GetHash(), sig));
        b->proof.solution = CScript() << sig;
        return b;
    };

    const uint256 anchor_100 = InsecureRand256();
    const uint256 anchor_101 = InsecureRand256();
    auto bad_a = make_proposal(leader_a, *proof_a, (uint32_t)t0, 101, anchor_101, /*invalid_body=*/true);
    auto good_b = make_proposal(leader_b, *proof_b, (uint32_t)t1, 100, anchor_100, /*invalid_body=*/false);

    // 1. Peer 1 sees anchor_101 (parent tip 101) -> rejects bad_a as invalid (m_invalid_blocks).
    //    Peer 2 is behind at parent tip 100 and defers anchor_101 provisionally (m_anchor_deferred).
    //    Both MUST keep bad_a's schedule origin (t0) and identical exhaustion time (#419),
    //    while both skip bad_a and back good_b for round 0.
    PosProducer peer_saw_anchor(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});
    PosProducer peer_blind_anchor(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});
    peer_saw_anchor.SetParentTipSeenForTesting(101);
    peer_blind_anchor.SetParentTipSeenForTesting(100);
    BOOST_REQUIRE(peer_saw_anchor.OnProposal(bad_a) == PosGossipAction::Relay);
    BOOST_REQUIRE(peer_saw_anchor.OnProposal(good_b) == PosGossipAction::Relay);
    BOOST_REQUIRE(peer_blind_anchor.OnProposal(bad_a) == PosGossipAction::Relay);
    BOOST_REQUIRE(peer_blind_anchor.OnProposal(good_b) == PosGossipAction::Relay);

    // Advance past the collection window into round 0 so DriveRound validates bad_a.
    SetMockTime(t0 + 2);
    DropAnchorCachesForTesting(-1);
    CacheAnchorVerdictForTesting(101, anchor_101, AnchorCheckResult::OK);
    peer_saw_anchor.DriveRoundForTesting();
    BOOST_CHECK(peer_saw_anchor.IsInvalidBlockForTesting(bad_a->GetHash()));
    BOOST_CHECK(!peer_saw_anchor.IsAnchorDeferredForTesting(leader_a.GetPubKey()));
    BOOST_CHECK(!peer_saw_anchor.IsEquivocationExcludedForTesting(leader_a.GetPubKey()));

    DropAnchorCachesForTesting(-1);
    CacheAnchorVerdictForTesting(101, anchor_101, AnchorCheckResult::STALE);
    peer_blind_anchor.DriveRoundForTesting();
    BOOST_CHECK(peer_blind_anchor.IsAnchorDeferredForTesting(leader_a.GetPubKey()));
    BOOST_CHECK(!peer_blind_anchor.IsInvalidBlockForTesting(bad_a->GetHash()));

    const auto origin_saw = peer_saw_anchor.ScheduleOriginMsForTesting();
    const auto origin_blind = peer_blind_anchor.ScheduleOriginMsForTesting();
    BOOST_REQUIRE(origin_saw.has_value() && origin_blind.has_value());
    BOOST_CHECK_EQUAL(*origin_saw, t0 * 1000);
    BOOST_CHECK_EQUAL(*origin_saw, *origin_blind);
    const auto exhaust_saw = peer_saw_anchor.RoundsExhaustedAtMsForTesting(next_height);
    const auto exhaust_blind = peer_blind_anchor.RoundsExhaustedAtMsForTesting(next_height);
    BOOST_REQUIRE(exhaust_saw.has_value() && exhaust_blind.has_value());
    BOOST_CHECK_EQUAL(*exhaust_saw, *exhaust_blind);

    auto backed_saw = peer_saw_anchor.BackedForRoundForTesting(0);
    auto backed_blind = peer_blind_anchor.BackedForRoundForTesting(0);
    BOOST_REQUIRE(backed_saw != nullptr && backed_blind != nullptr);
    BOOST_CHECK(backed_saw->GetHash() == good_b->GetHash());
    BOOST_CHECK(backed_blind->GetHash() == good_b->GetHash());

    // 2. Opposite VRF ordering with unequal anchor heights and unequal parent tips:
    //    leader_b (worse VRF) claims fresher anchor 101 with earlier stamp t0;
    //    leader_a (better VRF) claims anchor 100 with later stamp t1.
    //    Because ScheduleOriginMs() is view-independent (pure election order),
    //    both peers agree on leader_a's origin t1 even though their parent tips differ.
    {
        auto b_fresher_invalid = make_proposal(leader_b, *proof_b, (uint32_t)t0, 101, anchor_101, /*invalid_body=*/true, /*salt=*/1);
        auto a_older_valid = make_proposal(leader_a, *proof_a, (uint32_t)t1, 100, anchor_100, /*invalid_body=*/false, /*salt=*/2);
        PosProducer p_tip101(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});
        PosProducer p_tip100(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});
        p_tip101.SetParentTipSeenForTesting(101);
        p_tip100.SetParentTipSeenForTesting(100);
        SetMockTime(t0 + 1);
        BOOST_REQUIRE(p_tip101.OnProposal(b_fresher_invalid) == PosGossipAction::Relay);
        BOOST_REQUIRE(p_tip101.OnProposal(a_older_valid) == PosGossipAction::Relay);
        BOOST_REQUIRE(p_tip100.OnProposal(b_fresher_invalid) == PosGossipAction::Relay);
        BOOST_REQUIRE(p_tip100.OnProposal(a_older_valid) == PosGossipAction::Relay);
        const auto o101 = p_tip101.ScheduleOriginMsForTesting();
        const auto o100 = p_tip100.ScheduleOriginMsForTesting();
        BOOST_REQUIRE(o101.has_value() && o100.has_value());
        BOOST_CHECK_EQUAL(*o101, t1 * 1000);
        BOOST_CHECK_EQUAL(*o101, *o100);
        // Freshness-sensitive backing order is preserved: tip 101 still tries
        // fresher anchor 101 first, while tip 100 caps 101 to 100 and picks leader_a.
        auto b101 = p_tip101.BackedForRoundForTesting(0);
        auto b100 = p_tip100.BackedForRoundForTesting(0);
        BOOST_REQUIRE(b101 != nullptr && b100 != nullptr);
        BOOST_CHECK(b101->GetHash() == b_fresher_invalid->GetHash());
        BOOST_CHECK(b100->GetHash() == a_older_valid->GetHash());
    }

    // 3. Shares for an invalid block are ignored on peer_saw_anchor while the
    //    identical valid share is relayed by peer_blind_anchor (positive control).
    SetMockTime(t0 + 2);
    PosShare bad_share;
    bad_share.block_hash = bad_a->GetHash();
    bad_share.pubkey = leader_b.GetPubKey();
    bad_share.vrf_proof = *proof_b;
    bad_share.bls_pubkey = *bls_pub_b;
    auto pop_b = BlsProvePossession(PosBlsSeedFromKey(leader_b));
    auto sig_b = BlsSign(PosBlsSeedFromKey(leader_b), Span<const unsigned char>(bad_share.block_hash.begin(), 32));
    BOOST_REQUIRE(pop_b.has_value() && sig_b.has_value());
    bad_share.bls_pop = *pop_b;
    bad_share.bls_share = *sig_b;
    BOOST_CHECK(peer_blind_anchor.OnShare(bad_share) == PosGossipAction::Relay);
    BOOST_CHECK(peer_saw_anchor.OnShare(bad_share) == PosGossipAction::Ignore);

    // 4. Same-anchor invalid-then-equivocate: even when the anchor-standing judge
    //    returns Unknown (blind parent daemon), BOTH peers unconditionally convict
    //    two distinct blocks on the same (height, parent, anchor), drop bad_a,
    //    and converge on good_b's schedule origin t1.
    auto equiv_a = make_proposal(leader_a, *proof_a, (uint32_t)t0, 101, anchor_101, /*invalid_body=*/false, /*salt=*/7);
    BOOST_REQUIRE(equiv_a->GetHash() != bad_a->GetHash());
    SetAnchorStandingJudgeForTesting([](const auto& anchors) {
        return std::vector<AnchorStanding>(anchors.size(), AnchorStanding::Unknown);
    });
    BOOST_CHECK(peer_saw_anchor.OnProposal(equiv_a) == PosGossipAction::Relay);
    BOOST_CHECK(peer_saw_anchor.IsEquivocationExcludedForTesting(leader_a.GetPubKey()));
    BOOST_CHECK(!peer_saw_anchor.IsInvalidBlockForTesting(bad_a->GetHash()));
    BOOST_CHECK(peer_blind_anchor.OnProposal(equiv_a) == PosGossipAction::Relay);
    BOOST_CHECK(peer_blind_anchor.IsEquivocationExcludedForTesting(leader_a.GetPubKey()));

    const auto origin_after_saw = peer_saw_anchor.ScheduleOriginMsForTesting();
    const auto origin_after_blind = peer_blind_anchor.ScheduleOriginMsForTesting();
    BOOST_REQUIRE(origin_after_saw.has_value() && origin_after_blind.has_value());
    BOOST_CHECK_EQUAL(*origin_after_saw, t1 * 1000);
    BOOST_CHECK_EQUAL(*origin_after_saw, *origin_after_blind);

    // 5. A collection holding ONLY an invalid block still exhausts on time and
    //    restarts cleanly, clearing m_invalid_blocks and resetting m_round_height (#411).
    PosProducer solo_invalid(*m_node.chainman, *m_node.mempool, Params(), nullptr, {});
    SetMockTime(t0 + 1);
    BOOST_REQUIRE(solo_invalid.OnProposal(bad_a) == PosGossipAction::Relay);
    SetMockTime(t0 + 2);
    DropAnchorCachesForTesting(-1);
    CacheAnchorVerdictForTesting(101, anchor_101, AnchorCheckResult::OK);
    solo_invalid.DriveRoundForTesting();
    BOOST_CHECK(solo_invalid.IsInvalidBlockForTesting(bad_a->GetHash()));
    BOOST_CHECK(solo_invalid.BackedForRoundForTesting(0) == nullptr);
    const auto solo_origin = solo_invalid.ScheduleOriginMsForTesting();
    const auto solo_exhaust = solo_invalid.RoundsExhaustedAtMsForTesting(next_height);
    BOOST_REQUIRE(solo_origin.has_value() && solo_exhaust.has_value());
    BOOST_CHECK_EQUAL(*solo_origin, t0 * 1000);

    // Advance past exhaustion and drive again -> RestartCollection fires.
    SetMockTime((*solo_exhaust / 1000) + 1);
    solo_invalid.DriveRoundForTesting();
    BOOST_CHECK_EQUAL(solo_invalid.RoundHeightForTesting(), 0);
    BOOST_CHECK(!solo_invalid.IsInvalidBlockForTesting(bad_a->GetHash()));
}

BOOST_AUTO_TEST_SUITE_END()
