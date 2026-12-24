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

#include <limits>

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
    sink.send = [&](const std::vector<unsigned char>&) { steps.push_back("send"); return true; };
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

// G8: the round step driven whole (PosRoundStepDecide), with what the
// producer gathers. Each case pins a composition the functions alone do not:
// the lock the producer feeds the prevote and the precommit, the nomination's
// polka, the stop, and the escape signature's binding.
namespace {
using SA = PosRoundStepAction;
PosRoundStepCandidate Cand(unsigned char block, unsigned char branch, bool valid = true, bool valve = false)
{
    PosRoundStepCandidate c;
    c.block = B(block, branch, 0);
    c.stamp_s = 1000;
    c.valid = valid;
    c.valve_eligible = valve;
    return c;
}
PosRoundStepIn StepAt(uint32_t round, PosRoundSchedule::Step step)
{
    PosRoundStepIn in;
    in.round = round;
    in.step = step;
    in.now_ms = 1000000; // the candidates' stamps are in bound
    in.quorum = 3;
    in.relate = PosAnchorRelate(Relate);
    return in;
}
size_t Count(const PosRoundStepOut& out, SA::Kind k)
{
    size_t n = 0;
    for (const SA& a : out.actions) n += a.kind == k;
    return n;
}
} // namespace

// RV130 M6: a member that precommitted X in round 1 is offered Y in round 3 by
// a nomination with no polka: its recorded precommit locks it, so no prevote;
// with its lock passed over (the producer feeding an empty lock state), it
// would prevote Y. The other member, with nothing recorded, prevotes Y.
BOOST_AUTO_TEST_CASE(voter_step_prevote_takes_the_recorded_lock)
{
    PosRoundStepIn in = StepAt(3, PosRoundSchedule::Step::PREVOTE);
    in.ranked = {Cand(0x10, 1), Cand(0x20, 1)};
    in.nomination = std::make_pair(H(0x20), -1);
    PosRoundStepMember locked;
    locked.lock.precommits.push_back(B(0x10, 1, 1));
    locked.last_precommit = 1;
    in.members = {locked, PosRoundStepMember{}};
    const PosRoundStepOut out = PosRoundStepDecide(in);
    BOOST_CHECK(out.prevote_choice == H(0x20));
    BOOST_REQUIRE_EQUAL(Count(out, SA::Kind::PREVOTE), 1u);
    BOOST_CHECK_EQUAL(out.actions.back().who, 1u);
    // A polka of round 2 for Y held: the lock is released, both prevote Y.
    in.prevote_seats[{2, H(0x20)}] = 3;
    BOOST_CHECK_EQUAL(Count(PosRoundStepDecide(in), SA::Kind::PREVOTE), 2u);
    // A prevote already recorded in round 3: none from that member.
    in.members[1].prevoted = true;
    BOOST_CHECK_EQUAL(Count(PosRoundStepDecide(in), SA::Kind::PREVOTE), 1u);
}

// RV130 C5 (G5): the nomination of round 3 carries Y's polka of round 2, which
// this member did not see. Y holds Q prevotes of round 3: the member, locked
// on X from round 1, precommits Y, its justification the nomination's polka.
// Without that polka in the precommit's lock state it would not.
BOOST_AUTO_TEST_CASE(voter_step_precommit_takes_the_nominated_polka)
{
    PosRoundStepIn in = StepAt(3, PosRoundSchedule::Step::PRECOMMIT);
    in.ranked = {Cand(0x10, 1), Cand(0x20, 1)};
    in.prevote_seats[{1, H(0x10)}] = 3; // X's polka of round 1
    in.prevote_seats[{3, H(0x20)}] = 4; // Y's of round 3
    PosRoundStepMember locked;
    locked.lock.precommits.push_back(B(0x10, 1, 1));
    locked.last_precommit = 1;
    in.members = {locked};
    BOOST_CHECK_EQUAL(Count(PosRoundStepDecide(in), SA::Kind::PRECOMMIT), 0u); // no nomination: locked
    in.nomination = std::make_pair(H(0x20), 2);
    const PosRoundStepOut out = PosRoundStepDecide(in);
    BOOST_REQUIRE_EQUAL(Count(out, SA::Kind::PRECOMMIT), 1u);
    BOOST_CHECK(out.actions.back().block == H(0x20));
    // A precommit already recorded in round 3: none.
    in.members[0].precommitted = true;
    BOOST_CHECK_EQUAL(Count(PosRoundStepDecide(in), SA::Kind::PRECOMMIT), 0u);
}

// The early precommit: in the prevote step, on PosRivalFreeSeats prevotes and
// not on a bare quorum, which waits for the precommit step as before.
BOOST_AUTO_TEST_CASE(voter_step_precommits_early_only_without_a_rival)
{
    PosRoundStepIn in = StepAt(0, PosRoundSchedule::Step::PREVOTE);
    in.quorum = 126;
    in.rival_free = PosRivalFreeSeats(250, 126);
    in.ranked = {Cand(0x10, 1), Cand(0x20, 1)};
    in.members = {PosRoundStepMember{}};
    in.prevote_seats[{0, H(0x20)}] = 187;
    PosRoundStepOut out = PosRoundStepDecide(in);
    BOOST_CHECK_EQUAL(Count(out, SA::Kind::PRECOMMIT), 0u);
    in.prevote_seats[{0, H(0x20)}] = 188;
    out = PosRoundStepDecide(in);
    // The member's own prevote goes first: a recorded precommit would bar it.
    BOOST_REQUIRE_EQUAL(out.actions.size(), 2u);
    BOOST_CHECK(out.actions[0].kind == SA::Kind::PREVOTE);
    BOOST_CHECK(out.actions[1].kind == SA::Kind::PRECOMMIT);
    BOOST_CHECK(out.actions[1].block == H(0x20));
    // Not in the propose step, not once stopped, not twice, not where it is off.
    in.step = PosRoundSchedule::Step::PROPOSE;
    BOOST_CHECK_EQUAL(Count(PosRoundStepDecide(in), SA::Kind::PRECOMMIT), 0u);
    in.step = PosRoundSchedule::Step::PREVOTE;
    in.stopped = true;
    BOOST_CHECK_EQUAL(Count(PosRoundStepDecide(in), SA::Kind::PRECOMMIT), 0u);
    in.stopped = false;
    in.members[0].precommitted = true;
    BOOST_CHECK_EQUAL(Count(PosRoundStepDecide(in), SA::Kind::PRECOMMIT), 0u);
    in.members[0].precommitted = false;
    in.rival_free = 0;
    BOOST_CHECK_EQUAL(Count(PosRoundStepDecide(in), SA::Kind::PRECOMMIT), 0u);
    // The lock still binds an early precommit.
    in.rival_free = 188;
    in.round = 3;
    in.prevote_seats.clear();
    in.prevote_seats[{3, H(0x20)}] = 250;
    in.members[0].lock.precommits.push_back(B(0x10, 1, 1));
    BOOST_CHECK_EQUAL(Count(PosRoundStepDecide(in), SA::Kind::PRECOMMIT), 0u);
    // A bare quorum in the precommit step: as before.
    in.members[0].lock = {};
    in.prevote_seats[{3, H(0x20)}] = 126;
    in.step = PosRoundSchedule::Step::PRECOMMIT;
    BOOST_CHECK_EQUAL(Count(PosRoundStepDecide(in), SA::Kind::PRECOMMIT), 1u);
}

// For every committee size and every number of dishonest seats the protocol
// assumes: excluding them all leaves a quorum, and no rival reaches one even
// if each of them votes for both blocks.
BOOST_AUTO_TEST_CASE(rival_free_seats_for_every_committee)
{
    BOOST_CHECK_EQUAL(PosRivalFreeSeats(250, 126), 188);
    for (int k = 1; k <= 1000; ++k) {
        const int q = PosPublicQuorum(k), t = PosRivalFreeSeats(k, q);
        BOOST_REQUIRE(t >= q && t <= k);
        for (int a = 0; 2 * a <= k - q; ++a) {
            BOOST_REQUIRE(t - a >= q);
            BOOST_REQUIRE((k - t) + a < q);
        }
    }
}

// §8: once stopped, no prevote, precommit or nomination. At the stop, each
// free member gives one escape signature on the best-ranked valve-eligible
// proposal valid here and in time; a member that precommitted in the last
// round is bound and gives none; one that has given one gives no other. The
// escape form is then due for assembly.
BOOST_AUTO_TEST_CASE(voter_step_stop_and_escape_signature)
{
    PosRoundStepIn in = StepAt(5, PosRoundSchedule::Step::PREVOTE);
    in.ranked = {Cand(0x10, 1), Cand(0x20, 1, /*valid=*/false, /*valve=*/true), Cand(0x30, 1, true, true)};
    in.nomination = std::make_pair(H(0x10), -1);
    in.stopped = true;
    in.escaping = true;
    PosRoundStepMember bound;
    bound.lock.precommits.push_back(B(0x10, 1, 4));
    bound.last_precommit = 4; // round 4: bound in round 5
    PosRoundStepMember given;
    given.escape_signed = true;
    in.members = {PosRoundStepMember{}, bound, given};
    PosRoundStepOut out = PosRoundStepDecide(in);
    BOOST_CHECK_EQUAL(Count(out, SA::Kind::PREVOTE), 0u);
    BOOST_CHECK(!out.prevote_step);
    BOOST_REQUIRE_EQUAL(Count(out, SA::Kind::ESCAPE_SIG), 1u);
    BOOST_CHECK_EQUAL(out.actions[0].who, 0u);
    BOOST_CHECK(out.actions[0].block == H(0x30)); // the first valve-eligible one valid here
    BOOST_REQUIRE_EQUAL(Count(out, SA::Kind::ASSEMBLE_ESCAPE), 1u);
    BOOST_CHECK(out.actions[1].block == H(0x30));
    // One silent round later (round 6), the bound member is free.
    in.round = 6;
    BOOST_CHECK_EQUAL(Count(PosRoundStepDecide(in), SA::Kind::ESCAPE_SIG), 2u);
    // Stopped in a nomination's propose step: no nomination.
    in.step = PosRoundSchedule::Step::PROPOSE;
    in.nominate_due = true;
    in.escaping = false;
    BOOST_CHECK_EQUAL(Count(PosRoundStepDecide(in), SA::Kind::NOMINATE), 0u);
    in.stopped = false;
    BOOST_CHECK_EQUAL(Count(PosRoundStepDecide(in), SA::Kind::NOMINATE), 1u);
}

// Assembly: Q seats' precommits of one round for a block whose body is held,
// in any round so far; not below Q, not without the body.
BOOST_AUTO_TEST_CASE(voter_step_assembly_due)
{
    PosRoundStepIn in = StepAt(2, PosRoundSchedule::Step::PROPOSE);
    in.ranked = {Cand(0x10, 1)};
    in.precommit_seats[{1, H(0x10)}] = 3;
    in.precommit_seats[{2, H(0x10)}] = 2;
    in.precommit_seats[{2, H(0x40)}] = 4; // no body
    const PosRoundStepOut out = PosRoundStepDecide(in);
    BOOST_REQUIRE_EQUAL(Count(out, SA::Kind::ASSEMBLE), 1u);
    BOOST_CHECK(out.actions[0].block == H(0x10));
    BOOST_CHECK_EQUAL(out.actions[0].round, 1u);
}

// §12, the second arm's releases: nothing binds, nothing holds; a binding
// block holds until the parent is final here or carries the escape evidence
// (anchored), or today's grace passes (unanchored); an undecided anchor holds
// whatever else is true.
BOOST_AUTO_TEST_CASE(voter_second_arm_releases)
{
    BOOST_CHECK(!PosRoundArmHolds(false, false, false, true, false, false));
    BOOST_CHECK(PosRoundArmHolds(true, false, false, true, false, false));
    BOOST_CHECK(!PosRoundArmHolds(true, false, true, true, false, false));  // the parent final
    BOOST_CHECK(!PosRoundArmHolds(true, false, false, true, true, false));  // its escape evidence
    BOOST_CHECK(PosRoundArmHolds(true, false, false, true, false, true));   // anchored: the grace frees nothing
    BOOST_CHECK(!PosRoundArmHolds(true, false, false, false, false, true)); // unanchored: the grace
    BOOST_CHECK(PosRoundArmHolds(true, false, false, false, true, false));  // unanchored: no evidence to have
    BOOST_CHECK(PosRoundArmHolds(true, true, true, true, true, true));      // undecided: nothing releases
}

// KR188 H4, §8 ("a round that is certifying comes first"): no escape signature
// while this member holds a polka of the current round, nor from a member that
// has prevoted in it.
BOOST_AUTO_TEST_CASE(voter_step_polka_of_the_round_holds_the_escape)
{
    PosRoundStepIn in = StepAt(5, PosRoundSchedule::Step::PRECOMMIT);
    in.ranked = {Cand(0x10, 1, true, true)};
    in.stopped = true;
    in.escaping = true;
    in.members = {PosRoundStepMember{}, PosRoundStepMember{}};
    in.members[1].prevoted = true;
    BOOST_CHECK_EQUAL(Count(PosRoundStepDecide(in), SA::Kind::ESCAPE_SIG), 1u); // the member that prevoted gives none
    in.prevote_seats[{5, H(0x20)}] = 3;                                          // a polka of round 5 held
    BOOST_CHECK_EQUAL(Count(PosRoundStepDecide(in), SA::Kind::ESCAPE_SIG), 0u);
    in.prevote_seats.clear();
    in.prevote_seats[{4, H(0x20)}] = 3;                                          // an older round's polka holds nothing
    BOOST_CHECK_EQUAL(Count(PosRoundStepDecide(in), SA::Kind::ESCAPE_SIG), 1u);
}

// KR188 H5: an action decided in round r is carried out only while its step
// lasts; one whose edge passed while the step was deciding is dropped.
BOOST_AUTO_TEST_CASE(voter_step_actions_expire_at_their_edge)
{
    PosRoundSchedule s;
    s.origin_ms = 1000000;
    s.window_us = 6750000;
    s.step0_us = 2360000;
    SA prevote{SA::Kind::PREVOTE, 0, H(0x10), 0, -1};
    SA precommit{SA::Kind::PRECOMMIT, 0, H(0x10), 0, -1};
    SA escape{SA::Kind::ESCAPE_SIG, 0, H(0x10), 0, -1};
    SA assemble{SA::Kind::ASSEMBLE, 0, H(0x10), 0, -1};
    BOOST_CHECK(PosRoundActionDue(s, prevote, 0, 1006750));
    BOOST_CHECK(!PosRoundActionDue(s, prevote, 0, 1009110));   // round 0's precommit step began
    BOOST_CHECK(PosRoundActionDue(s, precommit, 0, 1011469));
    BOOST_CHECK(!PosRoundActionDue(s, precommit, 0, 1011470)); // round 1 began: past a stop at 1
    BOOST_CHECK(PosRoundActionDue(s, escape, 0, 1011469));
    BOOST_CHECK(!PosRoundActionDue(s, escape, 0, 1011470));
    BOOST_CHECK(PosRoundActionDue(s, assemble, 0, 1999999));
}

// KR188 H9 and H10: an escape signature sets no round floor (§4); round
// arithmetic saturates at the top round instead of wrapping to round 0.
BOOST_AUTO_TEST_CASE(voter_round_floor_and_top_round)
{
    BOOST_CHECK(PosRoundVoteKindHasRound(PosVoteKind::PREVOTE));
    BOOST_CHECK(PosRoundVoteKindHasRound(PosVoteKind::PRECOMMIT));
    BOOST_CHECK(!PosRoundVoteKindHasRound(PosVoteKind::VALVE));
    const uint32_t top = std::numeric_limits<uint32_t>::max();
    BOOST_CHECK_EQUAL(PosRoundAfter(5, 2), 7u);
    // Past the top round: a round no clock reaches, never the top itself (KR190 L4).
    BOOST_CHECK_EQUAL(PosRoundAfter(top, 1), (uint64_t)top + 1);
    BOOST_CHECK(PosRoundAfter(top - 1, 2) > top);
    // A precommit in the top round binds every round after it there is.
    PosRoundStepIn in = StepAt(top, PosRoundSchedule::Step::PRECOMMIT);
    in.ranked = {Cand(0x10, 1, true, true)};
    in.stopped = true;
    in.escaping = true;
    PosRoundStepMember m;
    m.last_precommit = top;
    in.members = {m};
    BOOST_CHECK_EQUAL(Count(PosRoundStepDecide(in), SA::Kind::ESCAPE_SIG), 0u);
}

// KR190 H1-H2, RV138 L1: after the check and the record, the vote is asked
// whether it is still due; a recorded vote that is not is never sent. Only a
// kind with a round raises the round floor (KR188 H9).
BOOST_AUTO_TEST_CASE(voter_sink_checks_again_before_sending)
{
    std::vector<std::string> trace;
    PosRoundVoteSink sink;
    sink.allowed = [&] { trace.push_back("check"); return true; };
    sink.sign = [&] { trace.push_back("sign"); return std::optional<std::vector<unsigned char>>{std::vector<unsigned char>(96, 1)}; };
    sink.record = [&] { trace.push_back("record"); return true; };
    // Due at the first ask, not at the second (RV141 L1: asked after the check
    // too, so a wait in the check drops the vote before it binds).
    std::vector<bool> due;
    sink.still_due = [&] {
        trace.push_back("due?");
        const bool d = due.empty() ? true : due.front();
        if (!due.empty()) due.erase(due.begin());
        return d;
    };
    bool sent_ok = true;
    sink.send = [&](const std::vector<unsigned char>&) { trace.push_back("send"); return sent_ok; };
    sink.withhold = [&] { trace.push_back("withheld"); };
    sink.acted = [&] { trace.push_back("acted"); };
    sink.kind = PosVoteKind::PRECOMMIT;
    due = {false};
    BOOST_CHECK(!PosRoundSignRecordSend(sink));
    BOOST_CHECK(trace == (std::vector<std::string>{"check", "sign", "due?"})); // not due after the check: never recorded
    trace.clear();
    due = {true, false};
    BOOST_CHECK(!PosRoundSignRecordSend(sink));
    BOOST_CHECK(trace == (std::vector<std::string>{"check", "sign", "due?", "record", "acted", "due?", "withheld"})); // recorded, not sent
    trace.clear();
    due = {true, true};
    BOOST_CHECK(PosRoundSignRecordSend(sink));
    BOOST_CHECK(trace == (std::vector<std::string>{"check", "sign", "due?", "record", "acted", "due?", "send"}));
    trace.clear();
    sink.kind = PosVoteKind::VALVE;
    due = {true, true};
    BOOST_CHECK(PosRoundSignRecordSend(sink));
    BOOST_CHECK(trace == (std::vector<std::string>{"check", "sign", "due?", "record", "due?", "send"})); // no round floor
    trace.clear();
    // Refused at the send (a polka filed at the last moment): marked withheld.
    due = {true, true};
    sent_ok = false;
    BOOST_CHECK(!PosRoundSignRecordSend(sink));
    BOOST_CHECK(trace == (std::vector<std::string>{"check", "sign", "due?", "record", "due?", "send", "withheld"}));
}

// What still_due asks of the producer's votes: the edge, read again, and for an
// escape signature a polka of the round filed after the decision (KR190 H2).
BOOST_AUTO_TEST_CASE(voter_vote_still_due)
{
    PosRoundSchedule s;
    s.origin_ms = 1000000;
    s.window_us = 6750000;
    s.step0_us = 2360000;
    BOOST_CHECK(PosRoundVoteStillDue(s, PosVoteKind::PREVOTE, 0, 1006750, false));
    BOOST_CHECK(!PosRoundVoteStillDue(s, PosVoteKind::PREVOTE, 0, 1009110, false));   // the gate waited past the edge
    BOOST_CHECK(PosRoundVoteStillDue(s, PosVoteKind::PRECOMMIT, 0, 1011469, false));
    BOOST_CHECK(!PosRoundVoteStillDue(s, PosVoteKind::PRECOMMIT, 0, 1011470, false));
    BOOST_CHECK(PosRoundVoteStillDue(s, PosVoteKind::VALVE, 0, 1011000, false));
    BOOST_CHECK(!PosRoundVoteStillDue(s, PosVoteKind::VALVE, 0, 1011000, true));      // Q prevotes filed meanwhile
    BOOST_CHECK(!PosRoundVoteStillDue(s, PosVoteKind::VALVE, 0, 1011470, false));
}

// RV138 L2 and KR188 H6 at the stop: freshness by the time the query was sent,
// the joined rounds counted from the time its answer arrived.
BOOST_AUTO_TEST_CASE(voter_escape_stop_two_stamps)
{
    PosRoundSchedule s;
    s.origin_ms = 1000000;
    s.window_us = 6750000;
    s.step0_us = 2360000;
    using O = std::optional<uint64_t>;
    // Asked before the entry, arrived after it: no reading at that entry.
    BOOST_CHECK(PosRoundEscapeStopFrom(s, 1012000, PosDaemonAnswer{1011900, 1012100}, 1u) == std::nullopt);
    // Asked in round 1 before its edge (14.42 s), arrived after it: joined from the arrival, rounds 2 and 3.
    BOOST_CHECK(PosRoundEscapeStopFrom(s, 1012000, PosDaemonAnswer{1013000, 1015000}, 1u) == O(4u));
    // Arrived before the edge: rounds 1 and 2.
    BOOST_CHECK(PosRoundEscapeStopFrom(s, 1012000, PosDaemonAnswer{1013000, 1014000}, 1u) == O(3u));
    // Seen in the top round: the stop is past it, a round no clock reaches.
    const uint32_t top = std::numeric_limits<uint32_t>::max();
    const auto at_top = PosRoundEscapeStopFrom(s, 900000, PosDaemonAnswer{900500, 900600}, top);
    BOOST_REQUIRE(at_top);
    BOOST_CHECK(*at_top > top);
}

BOOST_AUTO_TEST_SUITE_END()
