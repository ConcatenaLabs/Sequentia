// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// The member's decisions in a round (pos_round_voter.h): each rule a member's
// safety rests on, driven alone.

#include <bls.h>
#include <pos.h>
#include <pos_round.h>
#include <pos_round_voter.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

namespace {
uint256 H(unsigned char b)
{
    uint256 h;
    for (int i = 0; i < 32; ++i) h.begin()[i] = (unsigned char)(b + i);
    return h;
}
//! A block on a Bitcoin branch: the trunk (0) is comparable with every branch.
PosRoundBlock B(unsigned char block, unsigned char branch, uint32_t round)
{
    PosRoundBlock b;
    b.block = H(block);
    b.anchor_height = 100;
    b.anchor_hash.begin()[0] = branch;
    b.round = round;
    return b;
}
PosAnchorRelation Relate(uint32_t, const uint256& a, uint32_t, const uint256& b)
{
    const unsigned char x = a.begin()[0], y = b.begin()[0];
    if (x == 0 || y == 0 || x == y) return PosAnchorRelation::COMPARABLE;
    return PosAnchorRelation::INCOMPARABLE;
}
} // namespace

BOOST_FIXTURE_TEST_SUITE(pos_round_voter_tests, BasicTestingSetup)

// A locked member offered another block: no prevote, unless a later polka
// releases it; and none at all in a round already voted in.
BOOST_AUTO_TEST_CASE(voter_prevote_respects_the_lock)
{
    const PosAnchorRelate rel(Relate);
    PosLockState st;
    st.precommits.push_back(B(0x10, 1, 1)); // precommitted X in round 1
    const PosRoundBlock y = B(0x20, 1, 2);  // Y, comparable with X, offered in round 2
    BOOST_CHECK(!PosRoundMayCastPrevote(st, y, 2, rel, false, false));
    BOOST_CHECK(PosRoundMayCastPrevote(st, B(0x10, 1, 2), 2, rel, false, false)); // X itself
    PosLockState released = st;
    released.polkas.push_back(B(0x20, 1, 1)); // a polka of round 1 for Y
    BOOST_CHECK(PosRoundMayCastPrevote(released, y, 2, rel, false, false));
    BOOST_CHECK(!PosRoundMayCastPrevote(released, y, 2, rel, true, false));  // a prevote recorded in round 2
    BOOST_CHECK(!PosRoundMayCastPrevote(released, y, 2, rel, false, true));  // a precommit recorded in round 2
}

// A precommit step with no polka: nothing; Q seats' prevotes of this round: that block.
BOOST_AUTO_TEST_CASE(voter_precommit_needs_a_polka_of_the_round)
{
    const PosAnchorRelate rel(Relate);
    const PosLockState st;
    const auto all_valid = [](const uint256&) { return true; };
    std::vector<PosRoundTally> t = {{B(0x20, 1, 2), 5}, {B(0x30, 1, 1), 10}};
    BOOST_CHECK(!PosRoundPrecommitChoice(t, 2, 6, st, rel, all_valid, false)); // 5 of Q 6; the 10 are round 1's
    t[0].seats = 6;
    const auto pick = PosRoundPrecommitChoice(t, 2, 6, st, rel, all_valid, false);
    BOOST_REQUIRE(pick);
    BOOST_CHECK(pick->block == H(0x20));
    BOOST_CHECK(!PosRoundPrecommitChoice(t, 2, 6, st, rel, [](const uint256&) { return false; }, false)); // invalid here
    BOOST_CHECK(!PosRoundPrecommitChoice(t, 2, 6, st, rel, all_valid, true)); // one precommit per round
}

// A stop between the record and the send: the vote never leaves unrecorded,
// and the record comes first.
BOOST_AUTO_TEST_CASE(voter_records_before_it_sends)
{
    std::vector<std::string> steps;
    PosRoundVoteSink sink;
    sink.allowed = [&] { steps.push_back("check"); return true; };
    sink.sign = [&] { steps.push_back("sign"); return std::optional<std::vector<unsigned char>>(std::vector<unsigned char>(96, 1)); };
    bool durable = false;
    sink.record = [&] { steps.push_back("record"); return durable; };
    sink.send = [&](const std::vector<unsigned char>&) { steps.push_back("send"); };
    BOOST_CHECK(!PosRoundSignRecordSend(sink));
    BOOST_CHECK(steps == std::vector<std::string>({"check", "sign", "record"}));
    steps.clear();
    durable = true;
    BOOST_CHECK(PosRoundSignRecordSend(sink));
    BOOST_CHECK(steps == std::vector<std::string>({"check", "sign", "record", "send"}));
}

// Precommits of two rounds held at assembly: the certificate takes one round's.
BOOST_AUTO_TEST_CASE(voter_assembles_one_round)
{
    PosRoundCommitteeView view;
    std::vector<std::vector<unsigned char>> sks;
    const int seats[] = {1, 5, 2, 1, 1};
    for (int i = 0; i < 5; ++i) {
        sks.push_back(std::vector<unsigned char>(BLS_SK_SIZE, (unsigned char)(20 + i)));
        view.bls.push_back(*BlsDerivePubKey(sks.back()));
        view.seats.push_back(seats[i]);
    }
    const uint256 genesis = H(1), parent = H(0x41), block = H(0x81);
    auto vote = [&](uint32_t round, uint16_t m) {
        PosVote v;
        v.kind = PosVoteKind::PRECOMMIT;
        v.height = 50;
        v.parent = parent;
        v.round = round;
        v.block = block;
        v.member = m;
        const uint256 d = v.Digest(genesis);
        v.sig = *BlsSignIn(v.Domain(), sks[m], Span<const unsigned char>(d.begin(), 32));
        return v;
    };
    // Round 2: members 0 and 1 (6 seats); round 1: members 2 and 3 (3 seats).
    const std::vector<PosVote> held = {vote(2, 0), vote(1, 2), vote(2, 1), vote(1, 3)};
    const auto cert = PosRoundAssemble(view, held, 2, block, {0x30}, 6);
    BOOST_REQUIRE(cert);
    BOOST_CHECK_EQUAL(cert->seats, 6);
    BOOST_CHECK_EQUAL(cert->round, 2u);
    BOOST_CHECK(cert->bitfield == std::vector<unsigned char>{0x03});
    // The aggregate verifies over round 2's precommit digest, for exactly those keys.
    const uint256 d = PosPrecommitDigest(genesis, 50, parent, 2, block);
    BOOST_CHECK(BlsFastAggregateVerifyIn(BlsDomain::PRECOMMIT, {view.bls[0], view.bls[1]}, Span<const unsigned char>(d.begin(), 32), cert->agg_sig));
    BOOST_CHECK(!PosRoundAssemble(view, held, 2, block, {0x30}, 7)); // below the quorum
    BOOST_CHECK(!PosRoundAssemble(view, held, 1, block, {0x30}, 6)); // round 1 holds 3 seats
}

BOOST_AUTO_TEST_SUITE_END()
