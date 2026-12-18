// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// Round proposers, nominations and the nominee (§6).

#include <arith_uint256.h>
#include <bls.h>
#include <key.h>
#include <pos.h>
#include <pos_round.h>
#include <pos_round_nominate.h>
#include <streams.h>
#include <version.h>
#include <vrf.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

namespace {
uint256 H(unsigned char b)
{
    uint256 h;
    for (int i = 0; i < 32; ++i) h.begin()[i] = (unsigned char)(b + i);
    return h;
}

CKey Key(unsigned char b)
{
    CKey k;
    std::vector<unsigned char> sk(32, b);
    k.Set(sk.begin(), sk.end(), true);
    return k;
}

//! Five committee members (1, 5, 2, 1, 1 seats; Q = 6) and one staker.
struct World {
    uint256 genesis = H(0x01), parent = H(0x41), seed = H(0x61);
    uint32_t height = 50;
    std::vector<std::vector<unsigned char>> sks;
    PosRoundCommitteeView committee;
    CKey staker = Key(0x33);
    uint64_t weight = 1000, total = 1000;
    World()
    {
        const int seats[] = {1, 5, 2, 1, 1};
        for (int i = 0; i < 5; ++i) {
            sks.push_back(std::vector<unsigned char>(BLS_SK_SIZE, (unsigned char)(20 + i)));
            committee.bls.push_back(*BlsDerivePubKey(sks.back()));
            committee.seats.push_back(seats[i]);
        }
    }
    PosNominationContext Ctx() const
    {
        PosNominationContext c;
        c.genesis = genesis;
        c.seed = seed;
        c.total_weight = total;
        const CPubKey me = staker.GetPubKey();
        const uint64_t w = weight;
        c.weight = [me, w](const CPubKey& k) { return k == me ? w : 0; };
        c.committee = &committee;
        c.quorum = 6;
        return c;
    }
    //! The polka proof of `members`' prevotes of (round, block).
    void Polka(PosNomination& n, uint32_t round, const uint256& block, const std::vector<int>& members) const
    {
        const uint256 d = PosPrevoteDigest(genesis, height, parent, round, block);
        std::vector<std::vector<unsigned char>> sigs;
        n.polka_bitfield.assign(1, 0);
        for (int m : members) {
            sigs.push_back(*BlsSignIn(BlsDomain::PREVOTE, sks[m], Span<const unsigned char>(d.begin(), 32)));
            n.polka_bitfield[0] |= (unsigned char)(1 << m);
        }
        n.polka_agg = *BlsAggregate(sigs);
    }
    PosNomination Nominate(uint32_t round, const uint256& block, int32_t vr, const std::vector<int>& polka = {}) const
    {
        PosNomination n;
        n.height = height;
        n.parent = parent;
        n.round = round;
        n.block = block;
        n.vr = vr;
        if (vr >= 0) Polka(n, (uint32_t)vr, block, polka);
        n.staker = staker.GetPubKey();
        n.vrf_proof = *VrfProve(staker, PosRoundVrfAlpha(seed, round));
        BOOST_REQUIRE(staker.Sign(n.Digest(genesis), n.sig));
        return n;
    }
};

//! Anchors as (height, branch): the trunk (branch 0) is comparable with every
//! branch, equal branches are comparable, different branches are not; branch
//! 0xff is one the parent chain cannot answer for.
PosRoundBlock B(unsigned char block, unsigned char branch, uint32_t round = 0)
{
    PosRoundBlock b;
    b.block = H(block);
    b.anchor_height = 100;
    b.anchor_hash = uint256();
    b.anchor_hash.begin()[0] = branch;
    b.round = round;
    return b;
}
PosAnchorRelation Relate(uint32_t, const uint256& a, uint32_t, const uint256& b)
{
    const unsigned char x = a.begin()[0], y = b.begin()[0];
    if (x == 0xff || y == 0xff) return PosAnchorRelation::UNKNOWN;
    if (x == 0 || y == 0 || x == y) return PosAnchorRelation::COMPARABLE;
    return PosAnchorRelation::INCOMPARABLE;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(pos_round_nominate_tests, BasicTestingSetup)

// The election: the VRF input, the eligibility border in integers, about E
// proposers a round, the ranking and its tie rule.
BOOST_AUTO_TEST_CASE(round_proposer_election)
{
    const std::vector<unsigned char> alpha = PosRoundVrfAlpha(H(0x61), 0x01020304);
    BOOST_CHECK_EQUAL(alpha.size(), 11u + 32 + 4);
    BOOST_CHECK(std::string(alpha.begin(), alpha.begin() + 11) == "SEQ/ROUND/1");
    BOOST_CHECK(alpha[43] == 0x04 && alpha[46] == 0x01);
    const arith_uint256 border = arith_uint256(POS_ROUND_PROPOSERS_E) << 32;
    BOOST_CHECK(!PosRoundProposerEligible(border));
    BOOST_CHECK(PosRoundProposerEligible(border - 1));
    // Ten equal stakers over 2,000 rounds: each eligible with 1 - e^(-0.4), 3.3 a round.
    size_t eligible = 0;
    for (uint32_t r = 0; r < 2000; ++r) {
        for (int k = 0; k < 10; ++k) {
            CHashWriter hw(SER_GETHASH, 0);
            hw << r << k;
            if (PosRoundProposerEligible(PosRoundProposerScore(hw.GetHash(), 100, 1000))) ++eligible;
        }
    }
    BOOST_CHECK(eligible > 2000 * 30 / 10 && eligible < 2000 * 36 / 10);
    // The same inputs, the same score, every time.
    BOOST_CHECK(PosRoundProposerScore(H(9), 7, 1000) == PosRoundProposerScore(H(9), 7, 1000));
    const CPubKey a = Key(1).GetPubKey(), b = Key(2).GetPubKey();
    const bool a_low = std::lexicographical_compare(a.begin(), a.end(), b.begin(), b.end());
    BOOST_CHECK(PosRoundRanksBefore(arith_uint256(5), b, arith_uint256(6), a));
    BOOST_CHECK(PosRoundRanksBefore(arith_uint256(5), a, arith_uint256(5), b) == a_low);
    BOOST_CHECK(PosRoundRanksBefore(arith_uint256(5), b, arith_uint256(5), a) == !a_low);
}

// The wire form, both shapes; the id names the kind; long fields are refused
// from their length.
BOOST_AUTO_TEST_CASE(nomination_encoding)
{
    World w;
    for (const int32_t vr : {-1, 1}) {
        PosNomination n = w.Nominate(3, H(0x81), vr, {1, 2});
        if (vr < 0) n.body = {1, 2, 3};
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << n;
        PosNomination back;
        ss >> back;
        BOOST_CHECK(ss.empty());
        BOOST_CHECK(back.SameSigned(n) && back.polka_agg == n.polka_agg && back.polka_bitfield == n.polka_bitfield &&
                    back.body == n.body && back.vrf_proof == n.vrf_proof && back.sig == n.sig);
        BOOST_CHECK(back.Id() == n.Id());
    }
    CDataStream big(SER_NETWORK, PROTOCOL_VERSION);
    big << (uint32_t)50 << H(0x41) << (uint32_t)3 << H(0x81) << (int32_t)-1;
    WriteCompactSize(big, POS_NOMINATION_MAX_BODY + 1);
    PosNomination n;
    BOOST_CHECK_THROW(big >> n, std::ios_base::failure);
}

// The check, in its order: shape, VRF and eligibility, polka proof, signature.
BOOST_AUTO_TEST_CASE(nomination_check)
{
    World w;
    const PosNominationContext ctx = w.Ctx();
    // A round >= 2 at which the staker is a round proposer.
    uint32_t R = 2;
    for (;; ++R) {
        uint256 beta;
        const PosNomination probe = w.Nominate(R, H(0x81), -1);
        BOOST_REQUIRE(VrfVerify(probe.staker, PosRoundVrfAlpha(w.seed, R), probe.vrf_proof, beta));
        if (PosRoundProposerEligible(PosRoundProposerScore(beta, w.weight, w.total))) break;
    }
    // A fresh block (no polka), and one justified by a polka of round 1 (Q = 6: members 1 and 0).
    BOOST_CHECK(PosCheckNomination(w.Nominate(R, H(0x81), -1), ctx).ok);
    const PosNominationCheck good = PosCheckNomination(w.Nominate(R, H(0x81), 1, {0, 1}), ctx);
    BOOST_CHECK_MESSAGE(good.ok, good.reason);
    auto reason = [&](const PosNomination& n) { return PosCheckNomination(n, ctx).reason; };
    BOOST_CHECK_EQUAL(reason(w.Nominate(0, H(0x81), -1)), "bad-posnominate-round-zero");
    BOOST_CHECK_EQUAL(reason(w.Nominate(R, H(0x81), (int32_t)R, {0, 1})), "bad-posnominate-vr");
    PosNomination other_round = w.Nominate(R, H(0x81), -1);
    other_round.vrf_proof = w.Nominate(R + 1, H(0x81), -1).vrf_proof;
    BOOST_CHECK_EQUAL(reason(other_round), "bad-posnominate-vrf");
    // VRF before signature: a bad VRF and a bad signature report the VRF.
    other_round.sig = w.Nominate(R, H(0x82), -1).sig;
    BOOST_CHECK_EQUAL(reason(other_round), "bad-posnominate-vrf");
    {
        World poor;
        poor.weight = 1;
        poor.total = 1000000000000ULL;
        BOOST_CHECK_EQUAL(PosCheckNomination(poor.Nominate(R, H(0x81), -1), poor.Ctx()).reason, "bad-posnominate-not-eligible");
        poor.weight = 0;
        BOOST_CHECK_EQUAL(PosCheckNomination(poor.Nominate(R, H(0x81), -1), poor.Ctx()).reason, "bad-posnominate-not-staker");
    }
    BOOST_CHECK_EQUAL(reason(w.Nominate(R, H(0x81), 1, {1})), "bad-posnominate-polka-quorum"); // 5 seats
    PosNomination wrong_block = w.Nominate(R, H(0x81), 1, {0, 1});
    w.Polka(wrong_block, 1, H(0x82), {0, 1}); // prevotes for another block
    BOOST_CHECK_EQUAL(reason(wrong_block), "bad-posnominate-polka");
    // A bit for a key's non-canonical holder (member 3 holds member 1's key).
    {
        World copy;
        copy.committee.bls[3] = copy.committee.bls[1];
        PosNomination n = copy.Nominate(R, H(0x81), 1, {0, 1});
        n.polka_bitfield[0] = 0x09; // members 0 and 3
        BOOST_CHECK_EQUAL(PosCheckNomination(n, copy.Ctx()).reason, "bad-posnominate-polka-bitfield-duplicate");
    }
    PosNomination badsig = w.Nominate(R, H(0x81), -1);
    badsig.sig = w.Nominate(R, H(0x82), -1).sig;
    BOOST_CHECK_EQUAL(reason(badsig), "bad-posnominate-sig");
    // A padded twin of a good signature: not strict DER.
    PosNomination highs = w.Nominate(R, H(0x81), -1);
    highs.sig.push_back(0);
    BOOST_CHECK_EQUAL(reason(highs), "bad-posnominate-sig-noncanonical");
}

// The book: one per proposer per round, a second different one voids the
// proposer and is evidence; the member takes the best non-void one received
// before the propose step ended.
BOOST_AUTO_TEST_CASE(nomination_book_tie_rule)
{
    World w;
    PosNominationBook book;
    using NV = PosNominationBook::Verdict;
    const PosNomination n1 = w.Nominate(2, H(0x81), -1);
    BOOST_CHECK(book.Admit(n1, arith_uint256(10), 1000) == NV::FILED);
    BOOST_CHECK(book.Admit(n1, arith_uint256(10), 1001) == NV::DUPLICATE);
    // Another staker, lower score, received late; a third, higher score.
    World x;
    x.staker = Key(0x34);
    const PosNomination late = x.Nominate(2, H(0x83), -1);
    BOOST_CHECK(book.Admit(late, arith_uint256(5), 9000) == NV::FILED);
    auto before_end = [](int64_t t) { return t < 5000; };
    BOOST_CHECK(book.Best(w.height, w.parent, 2, before_end)->block == H(0x81));
    BOOST_CHECK(book.Best(w.height, w.parent, 2, nullptr)->block == H(0x83));
    // The first proposer nominates again, differently: void, the pair once.
    const PosNomination n2 = w.Nominate(2, H(0x82), -1);
    BOOST_CHECK(book.Admit(n2, arith_uint256(10), 1002) == NV::EVIDENCE);
    BOOST_CHECK(book.Admit(w.Nominate(2, H(0x84), -1), arith_uint256(10), 1003) == NV::DUPLICATE);
    BOOST_CHECK(book.IsVoid(w.height, w.parent, 2, w.staker.GetPubKey()));
    BOOST_CHECK(book.FirstOf(n2)->block == H(0x81));
    BOOST_CHECK(!book.Best(w.height, w.parent, 2, before_end)); // the only timely one is void
    BOOST_CHECK_EQUAL(book.Inventory(w.height, w.parent, 2).size(), 3u);
    BOOST_CHECK(book.ById(n2.Id()).has_value());
    book.DropParent(w.height, w.parent);
    BOOST_CHECK(book.Inventory(w.height, w.parent, 2).empty());
    BOOST_CHECK(!book.ById(n2.Id()).has_value());
}

// The nominee: the first candidate acceptable against every polka held.
BOOST_AUTO_TEST_CASE(nominee_choice)
{
    auto rel = PosAnchorRelate(Relate);
    const PosRoundBlock f = B(0x10, 1); // the proposer's fresh block, branch 1
    // No polka: the fresh block.
    BOOST_CHECK(PosNomineeAcceptable(f, {}, rel));
    // A polka (u, 2) on the same branch, unjustified: f is not acceptable, u is.
    const PosRoundBlock u = B(0x20, 1, 2);
    BOOST_CHECK(!PosNomineeAcceptable(f, {u}, rel));
    BOOST_CHECK(PosNomineeAcceptable(u, {u}, rel));
    // On another branch it demands nothing.
    BOOST_CHECK(PosNomineeAcceptable(f, {B(0x20, 2, 2)}, rel));
    // Justified by a polka of a round >= 2 for another comparable block (w, 3): f is
    // acceptable if w's own polka is answered too, here by f's branch being w's.
    const PosRoundBlock w3 = B(0x30, 1, 3);
    BOOST_CHECK(!PosNomineeAcceptable(f, {u, w3}, rel)); // w3 itself is unjustified against f
    BOOST_CHECK(PosNomineeAcceptable(w3, {u, w3}, rel));
    // Two polkas of one round on comparable blocks justify each other (non-strict).
    const PosRoundBlock a2 = B(0x40, 1, 2), b2 = B(0x41, 1, 2);
    BOOST_CHECK(PosNomineeAcceptable(a2, {a2, b2}, rel) && PosNomineeAcceptable(b2, {a2, b2}, rel));
    // An older polka does not justify.
    BOOST_CHECK(!PosNomineeAcceptable(b2, {B(0x40, 1, 3), B(0x41, 1, 1)}, rel));
    // Unknown relations: they demand a justification and never give one.
    BOOST_CHECK(!PosNomineeAcceptable(f, {B(0x20, 0xff, 2)}, rel));
    BOOST_CHECK(!PosNomineeAcceptable(f, {u, B(0x31, 0xff, 3)}, rel));
    // The order: polka blocks valid on the view, highest round first, equal
    // rounds by lower hash, then the own block; too far ahead or invalid: out.
    const int64_t now = 1000000;
    std::vector<PosNomineeCandidate> polka_blocks;
    for (const auto& [blk, rnd, valid, stamp] : std::vector<std::tuple<unsigned char, uint32_t, bool, int64_t>>{
             {0x52, 2, true, 990}, {0x51, 2, true, 990}, {0x60, 4, true, 1006}, {0x70, 5, false, 990}, {0x55, 3, true, 1005}}) {
        PosNomineeCandidate c;
        c.block = B(blk, 1, rnd);
        c.from_polka = true;
        c.valid_on_view = valid;
        c.stamp_s = stamp;
        polka_blocks.push_back(c);
    }
    PosNomineeCandidate own;
    own.block = f;
    own.valid_on_view = true;
    own.stamp_s = 999;
    const auto order = PosNomineeCandidates(polka_blocks, own, now);
    BOOST_REQUIRE_EQUAL(order.size(), 4u);
    BOOST_CHECK(order[0].block.block == H(0x55)); // round 3 (round 4 is 6 s ahead, round 5 invalid)
    BOOST_CHECK(order[1].block.block == H(0x51) && order[2].block.block == H(0x52));
    BOOST_CHECK(order[3].block.block == f.block);
    // With polkas (0x51, 2), (0x52, 2), (0x55, 3) held: 0x55 is the nominee.
    const std::vector<PosRoundBlock> held = {B(0x51, 1, 2), B(0x52, 1, 2), B(0x55, 1, 3)};
    BOOST_CHECK(PosChooseNominee(order, held, rel)->block.block == H(0x55));
}

// The proposal store: one per leader per anchor (a second block there is
// equivocation), the 8 highest anchors, and always the member's current one.
BOOST_AUTO_TEST_CASE(proposal_store_bounds)
{
    PosProposalStore st;
    using SV = PosProposalStore::Verdict;
    const CPubKey leader = Key(5).GetPubKey();
    auto anchor = [](unsigned char i) { uint256 a; a.begin()[0] = i; return a; };
    BOOST_CHECK(st.Add(leader, 50, H(0x41), 100, anchor(1), H(0x81), 100, anchor(1)) == SV::KEPT);
    BOOST_CHECK(st.Add(leader, 50, H(0x41), 100, anchor(1), H(0x81), 100, anchor(1)) == SV::DUPLICATE);
    BOOST_CHECK(st.Add(leader, 50, H(0x41), 100, anchor(1), H(0x82), 100, anchor(1)) == SV::EQUIVOCATION);
    BOOST_CHECK(*st.Get(leader, 50, H(0x41), anchor(1)) == H(0x81));
    // Nine more anchors, higher: the lowest goes, unless it is the current one.
    for (unsigned char i = 2; i <= 10; ++i) {
        BOOST_CHECK(st.Add(leader, 50, H(0x41), 100 + i, anchor(i), H(0x80 + i), 100, anchor(1)) == SV::KEPT);
    }
    BOOST_CHECK_EQUAL(st.Count(leader, 50, H(0x41)), 9u); // 8 highest + the current
    BOOST_CHECK(st.Get(leader, 50, H(0x41), anchor(1)).has_value());
    BOOST_CHECK(!st.Get(leader, 50, H(0x41), anchor(2)).has_value()); // evicted
    // An anchor below the 8 highest, not current: ignored.
    BOOST_CHECK(st.Add(leader, 50, H(0x41), 101, anchor(11), H(0x91), 100, anchor(1)) == SV::IGNORED);
    // Bitcoin returns to the evicted anchor 2: as the current one it is kept again.
    BOOST_CHECK(st.Add(leader, 50, H(0x41), 102, anchor(2), H(0x82), 102, anchor(2)) == SV::KEPT);
    st.PruneBelow(51);
    BOOST_CHECK_EQUAL(st.Count(leader, 50, H(0x41)), 0u);
}

BOOST_AUTO_TEST_SUITE_END()
