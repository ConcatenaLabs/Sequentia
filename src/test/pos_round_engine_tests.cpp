// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// The round engine: its messages and their admission.

#include <arith_uint256.h>
#include <bls.h>
#include <pos.h>
#include <pos_round.h>
#include <pos_round_engine.h>
#include <pos_round_voter.h>
#include <pos_signing_record.h>
#include <streams.h>
#include <version.h>
#include <vrf.h>
#include <key.h>

#include <test/util/setup_common.h>
#include <util/string.h>

#include <boost/test/unit_test.hpp>

#include <map>
#include <memory>
#include <string>
#include <limits>
#include <netbase.h>
#include <vector>

namespace {

uint256 H(unsigned char b)
{
    uint256 h;
    for (int i = 0; i < 32; ++i) h.begin()[i] = (unsigned char)(b + i);
    return h;
}

std::vector<unsigned char> Sk(unsigned char b) { return std::vector<unsigned char>(BLS_SK_SIZE, b); }

//! A committee of five members holding 1, 5, 2, 1, 1 seats (10 seats).
struct Fixture {
    uint256 genesis = H(0x01), parent = H(0x41);
    uint32_t height = 50;
    std::vector<std::vector<unsigned char>> sks;
    PosRoundCommitteeView committee;
    uint32_t current = 3;
    PosRoundBook book;
    Fixture()
        : book(PosRoundBook::View{H(0x01),
                                  [this](uint32_t h, const uint256& p) -> const PosRoundCommitteeView* {
                                      return h == height && p == parent ? &committee : nullptr;
                                  },
                                  [this](uint32_t, const uint256&) { return current; }})
    {
        const int seats[] = {1, 5, 2, 1, 1};
        for (int i = 0; i < 5; ++i) {
            sks.push_back(Sk((unsigned char)(20 + i)));
            committee.bls.push_back(*BlsDerivePubKey(sks.back()));
            committee.seats.push_back(seats[i]);
        }
    }
    PosVote Vote(PosVoteKind kind, uint32_t round, const uint256& block, uint16_t member, int signer = -1) const
    {
        PosVote v;
        v.kind = kind;
        v.height = height;
        v.parent = parent;
        v.round = kind == PosVoteKind::VALVE ? 0 : round;
        v.block = block;
        v.member = member;
        const uint256 d = v.Digest(genesis);
        v.sig = *BlsSignIn(v.Domain(), sks[signer < 0 ? member : signer], Span<const unsigned char>(d.begin(), 32));
        return v;
    }
};

using V = PosRoundBook::Verdict;

//! Spend the node's failed-verification budget with known peers' failures from
//! twenty addresses (strangers alone can take only half of it).
template <typename AdmitFn>
void SpendBudget(const PosVote& forged, AdmitFn admit)
{
    for (int64_t a = 0; a < 20; ++a) {
        for (int i = 0; i < 10; ++i) admit(forged, 800000 + a, 5000 + a);
    }
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pos_round_engine_tests, BasicTestingSetup)

// The wire form of each kind: fixed width, the escape signature without a round,
// and a round trip.
BOOST_AUTO_TEST_CASE(round_vote_encoding)
{
    Fixture f;
    for (const PosVoteKind k : {PosVoteKind::PREVOTE, PosVoteKind::PRECOMMIT, PosVoteKind::VALVE}) {
        const PosVote v = f.Vote(k, 7, H(0x81), 2);
        CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
        ss << v;
        BOOST_CHECK_EQUAL(ss.size(), k == PosVoteKind::VALVE ? 4u + 32 + 32 + 2 + 96 : 4u + 32 + 4 + 32 + 2 + 96);
        PosVote w;
        w.kind = k;
        ss >> w;
        BOOST_CHECK(ss.empty());
        BOOST_CHECK(w.SameSigned(v));
        BOOST_CHECK_EQUAL(w.member, v.member);
        BOOST_CHECK(w.Id() == v.Id());
    }
    // A prevote and a precommit with the same fields have the same wire bytes and
    // different ids; another member index is another id but the same signed content.
    PosVote pv = f.Vote(PosVoteKind::PREVOTE, 7, H(0x81), 2);
    PosVote pc = pv;
    pc.kind = PosVoteKind::PRECOMMIT;
    BOOST_CHECK(pv.Id() != pc.Id());
    PosVote relabelled = pv;
    relabelled.member = 4;
    BOOST_CHECK(relabelled.Id() != pv.Id());
    BOOST_CHECK(relabelled.SameSigned(pv));
    // A signature of the wrong size does not serialize.
    PosVote bad = pv;
    bad.sig.resize(95);
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    BOOST_CHECK_THROW(ss << bad, std::ios_base::failure);
}

// The order of checks, each refusal for its own step, and nothing verified
// before the cheap steps pass (the failed-verification count shows it).
BOOST_AUTO_TEST_CASE(round_admission_order)
{
    Fixture f;
    const int64_t t = 1000000;
    const PosVote good = f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 0);
    // 1. Structure: a short signature.
    PosVote shortsig = good;
    shortsig.sig.resize(95);
    BOOST_CHECK(f.book.Admit(shortsig, 1, true, false, t) == V::PENALIZE);
    PosVote valve_with_round = f.Vote(PosVoteKind::VALVE, 0, H(0x81), 0);
    valve_with_round.round = 1;
    BOOST_CHECK(f.book.Admit(valve_with_round, 1, true, false, t) == V::PENALIZE);
    // 2. An unknown parent or height: dropped, never verified (a bad signature too).
    PosVote other_parent = good;
    other_parent.parent = H(0x42);
    other_parent.sig = std::vector<unsigned char>(96, 0);
    BOOST_CHECK(f.book.Admit(other_parent, 1, false, false, t) == V::DROP);
    PosVote other_height = good;
    other_height.height = 51;
    BOOST_CHECK(f.book.Admit(other_height, 1, false, false, t) == V::DROP);
    // 3. The window: current 3, so 2..4 on direct arrival; 5 never; 1 only fetched.
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PREVOTE, 5, H(0x81), 0), 1, true, false, t) == V::DROP);
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PREVOTE, 5, H(0x81), 0), 1, true, true, t) == V::DROP);
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PREVOTE, 1, H(0x81), 0), 1, true, false, t) == V::DROP);
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PREVOTE, 1, H(0x81), 0), 1, true, true, t) == V::FILED);
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PREVOTE, 2, H(0x81), 0), 1, true, false, t) == V::FILED);
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PREVOTE, 4, H(0x81), 0), 1, true, false, t) == V::FILED);
    // An escape signature has no round: no window.
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::VALVE, 0, H(0x81), 0), 1, true, false, t) == V::FILED);
    // 4. The member index: past the committee, or a member with no BLS key.
    PosVote past = good;
    past.member = 5;
    BOOST_CHECK(f.book.Admit(past, 1, true, false, t) == V::PENALIZE);
    f.committee.bls[3].clear();
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 3), 1, true, false, t) == V::PENALIZE);
    // None of the refusals above spent a verification.
    BOOST_CHECK_EQUAL(f.book.FailedLastSecond(t), 0u);
    // 6. Verified, then filed; the same again is a duplicate.
    BOOST_CHECK(f.book.Admit(good, 1, true, false, t) == V::FILED);
    BOOST_CHECK(f.book.Admit(good, 2, true, false, t) == V::DUPLICATE);
}

// Verify before filing: forged votes sent before every honest vote take no slot,
// and the honest votes are filed and counted when they arrive.
BOOST_AUTO_TEST_CASE(round_admission_forged_votes_first)
{
    Fixture f;
    const int64_t t = 2000000;
    for (uint16_t m = 0; m < 5; ++m) {
        PosVote forged = f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), m);
        forged.sig = f.Vote(PosVoteKind::PREVOTE, 3, H(0x82), m).sig; // a real signature over another block
        // From a known committee address: 10 points; from a stranger: cut at once.
        BOOST_CHECK(f.book.Admit(forged, 7, true, false, t) == V::BAD_SIGNATURE);
        BOOST_CHECK(f.book.Admit(forged, 100 + m, false, false, t) == V::DISCONNECT);
    }
    BOOST_CHECK_EQUAL(f.book.Seats(f.height, f.parent, 3, PosVoteKind::PREVOTE, H(0x81)), 0);
    for (uint16_t m = 0; m < 5; ++m) {
        BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), m), 8, true, false, t) == V::FILED);
    }
    BOOST_CHECK_EQUAL(f.book.Seats(f.height, f.parent, 3, PosVoteKind::PREVOTE, H(0x81)), 10);
}

// Equivocation: a second valid vote in a filed slot is evidence, kept and relayed
// once, never counted; a third is not relayed again.
BOOST_AUTO_TEST_CASE(round_admission_evidence_once)
{
    Fixture f;
    const int64_t t = 3000000;
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PRECOMMIT, 3, H(0x81), 1), 1, true, false, t) == V::FILED);
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PRECOMMIT, 3, H(0x82), 1), 1, true, false, t) == V::EVIDENCE);
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PRECOMMIT, 3, H(0x83), 1), 1, true, false, t) == V::DUPLICATE);
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PRECOMMIT, 3, H(0x82), 1), 1, true, false, t) == V::DUPLICATE);
    BOOST_CHECK_EQUAL(f.book.Seats(f.height, f.parent, 3, PosVoteKind::PRECOMMIT, H(0x81)), 5);
    BOOST_CHECK_EQUAL(f.book.Seats(f.height, f.parent, 3, PosVoteKind::PRECOMMIT, H(0x82)), 0);
    const auto ev = f.book.Evidence();
    BOOST_REQUIRE_EQUAL(ev.size(), 1u);
    BOOST_CHECK(ev[0].first.block == H(0x81) && ev[0].second.block == H(0x82));
    // Both are served by id; a bad second signature in a filed slot costs points.
    BOOST_CHECK(f.book.ById(ev[0].second.Id()).has_value());
    PosVote bad = f.Vote(PosVoteKind::PRECOMMIT, 3, H(0x84), 2);
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PRECOMMIT, 3, H(0x81), 2), 1, true, false, t) == V::FILED);
    bad.sig = f.Vote(PosVoteKind::PRECOMMIT, 3, H(0x85), 2).sig;
    BOOST_CHECK(f.book.Admit(bad, 1, true, false, t) == V::BAD_SIGNATURE);
    // One kind does not fill another's slot, nor one round another's.
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PREVOTE, 3, H(0x82), 1), 1, true, false, t) == V::FILED);
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PRECOMMIT, 4, H(0x82), 1), 1, true, false, t) == V::FILED);
}

// Votes belong to a BLS key. A one-seat member C registers the BLS key of a
// five-seat member V and re-labels V's votes with its own index: whichever copy
// arrives first, the signature counts V's five seats, once.
BOOST_AUTO_TEST_CASE(round_admission_attribution_by_key)
{
    for (const bool copy_first : {true, false}) {
        Fixture f;
        const int64_t t = 4000000;
        f.committee.bls[3] = f.committee.bls[1]; // member 3 (1 seat) holds member 1's key (5 seats)
        BOOST_CHECK_EQUAL(*f.committee.CanonicalHolder(f.committee.bls[1]), 1u);
        const PosVote original = f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 1);
        PosVote copy = original;
        copy.member = 3;
        BOOST_CHECK(f.book.Admit(copy_first ? copy : original, 1, true, false, t) == V::FILED);
        BOOST_CHECK(f.book.Admit(copy_first ? original : copy, 1, true, false, t) == V::DUPLICATE);
        BOOST_CHECK_EQUAL(f.book.Seats(f.height, f.parent, 3, PosVoteKind::PREVOTE, H(0x81)), 5);
        BOOST_CHECK_EQUAL(f.book.Votes(f.height, f.parent, 3, PosVoteKind::PREVOTE).size(), 1u);
        // A copier holding more seats than the key's registrant takes the count
        // with it: the signature still counts once, the larger holder's seats.
        f.committee.seats[3] = 6;
        BOOST_CHECK_EQUAL(*f.committee.CanonicalHolder(f.committee.bls[1]), 3u);
        BOOST_CHECK_EQUAL(f.book.Seats(f.height, f.parent, 3, PosVoteKind::PREVOTE, H(0x81)), 6);
    }
    // Ties go to the lowest index.
    Fixture g;
    g.committee.bls[4] = g.committee.bls[0];
    BOOST_CHECK_EQUAL(*g.committee.CanonicalHolder(g.committee.bls[0]), 0u);
    BOOST_CHECK(!g.committee.CanonicalHolder(std::vector<unsigned char>(48, 7)).has_value());
}

// Failed verifications: 10 per peer per 10 s, then the peer is cut; 200 a second
// for the node, then unknown peers are cut and known ones wait in a queue.
BOOST_AUTO_TEST_CASE(round_admission_failed_budget)
{
    Fixture f;
    int64_t t = 5000000;
    PosVote forged = f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 0);
    forged.sig = f.Vote(PosVoteKind::PREVOTE, 3, H(0x82), 0).sig;
    for (int i = 0; i < 10; ++i) BOOST_CHECK(f.book.Admit(forged, 1, true, false, t) == V::BAD_SIGNATURE);
    BOOST_CHECK(f.book.Admit(forged, 1, true, false, t) == V::DISCONNECT); // share spent: not verified
    BOOST_CHECK_EQUAL(f.book.FailedLastSecond(t), 10u);
    BOOST_CHECK(f.book.Admit(forged, 1, true, false, t + 10001) == V::BAD_SIGNATURE); // its window has passed
    // The node's budget: 200 failures within a second from 21 known peers.
    Fixture g;
    t = 6000000;
    PosVote forged2 = g.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 0);
    forged2.sig = g.Vote(PosVoteKind::PREVOTE, 3, H(0x82), 0).sig;
    size_t failed = 0;
    for (int64_t peer = 10; peer < 31 && failed < 200; ++peer) {
        for (int i = 0; i < 10 && failed < 200; ++i, ++failed) {
            BOOST_CHECK(g.book.Admit(forged2, peer, true, false, t + 1) == V::BAD_SIGNATURE);
        }
    }
    BOOST_CHECK_EQUAL(g.book.FailedLastSecond(t + 1), 200u);
    BOOST_CHECK(g.book.Admit(forged2, 99, false, false, t + 2) == V::DISCONNECT); // unknown: cut
    BOOST_CHECK(g.book.Admit(forged2, 98, true, false, t + 2) == V::QUEUED);      // known: waits
    // An honest vote from a known peer waits too while the budget is spent: it
    // is neither dropped nor filed, and is filed once the budget frees.
    const PosVote honest = g.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 1);
    BOOST_CHECK(g.book.Admit(honest, 98, true, false, t + 2) == V::QUEUED);
    BOOST_CHECK_EQUAL(g.book.WaitingCount(), 2u);
    BOOST_CHECK(g.book.DrainWaiting(t + 3, nullptr).empty()); // still spent
    BOOST_CHECK_EQUAL(g.book.Seats(g.height, g.parent, 3, PosVoteKind::PREVOTE, H(0x81)), 0);
    const auto done = g.book.DrainWaiting(t + 1002, nullptr);
    BOOST_REQUIRE_EQUAL(done.size(), 2u);
    BOOST_CHECK(done[0].second == V::BAD_SIGNATURE); // the forged one, verified at last
    BOOST_CHECK(done[1].second == V::FILED);
    BOOST_CHECK_EQUAL(g.book.Seats(g.height, g.parent, 3, PosVoteKind::PREVOTE, H(0x81)), 5);
    BOOST_CHECK_EQUAL(g.book.WaitingCount(), 0u);
    // Step 5 cuts a stranger as step 6 does: a bad second signature for a filed slot.
    Fixture k;
    t = 6500000;
    BOOST_CHECK(k.book.Admit(k.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 2), 1, true, false, t) == V::FILED);
    PosVote bad_twin = k.Vote(PosVoteKind::PREVOTE, 3, H(0x83), 2);
    bad_twin.sig = k.Vote(PosVoteKind::PREVOTE, 3, H(0x84), 2).sig;
    BOOST_CHECK(k.book.Admit(bad_twin, 40, false, false, t) == V::DISCONNECT);
    BOOST_CHECK(k.book.Admit(bad_twin, 41, true, false, t) == V::BAD_SIGNATURE);
}

// The queue: per peer and in all bounded, served round-robin with the peers
// that sent a valid committee message recently first, dropped with its peer.
BOOST_AUTO_TEST_CASE(round_admission_waiting_order)
{
    Fixture f;
    int64_t t = 6600000;
    PosVote forged = f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 0);
    forged.sig = f.Vote(PosVoteKind::PREVOTE, 3, H(0x82), 0).sig;
    SpendBudget(forged, [&](const PosVote& v, int64_t peer, int64_t addr) { f.book.Admit(v, peer, true, false, t, addr); });
    // Peer 5 (not recent) queues members 0 and 1; peer 6 (recent) queues members 2 and 3.
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 0), 5, true, false, t) == V::QUEUED);
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 1), 5, true, false, t) == V::QUEUED);
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 2), 6, true, false, t) == V::QUEUED);
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 3), 6, true, false, t) == V::QUEUED);
    const auto done = f.book.DrainWaiting(t + 1001, [](int64_t p) { return p == 6; });
    BOOST_REQUIRE_EQUAL(done.size(), 4u);
    // One per peer per pass, the recent peer first in each pass.
    BOOST_CHECK(done[0].first.peer == 6 && done[0].first.vote.member == 2);
    BOOST_CHECK(done[1].first.peer == 5 && done[1].first.vote.member == 0);
    BOOST_CHECK(done[2].first.peer == 6 && done[2].first.vote.member == 3);
    BOOST_CHECK(done[3].first.peer == 5 && done[3].first.vote.member == 1);
    // Bounds: WAITING_PER_PEER for one peer, then dropped; ForgetPeer empties it.
    Fixture g;
    SpendBudget(forged, [&](const PosVote& v, int64_t peer, int64_t addr) { g.book.Admit(v, peer, true, false, t, addr); });
    size_t queued = 0;
    for (size_t i = 0; i < PosRoundBook::WAITING_PER_PEER + 5; ++i) {
        PosVote v = g.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 4);
        v.block = ArithToUint256(arith_uint256(i + 1));
        const V verdict = g.book.Admit(v, 7, true, false, t);
        queued += verdict == V::QUEUED;
    }
    BOOST_CHECK_EQUAL(queued, PosRoundBook::WAITING_PER_PEER);
    g.book.ForgetPeer(7);
    BOOST_CHECK_EQUAL(g.book.WaitingCount(), 0u);
    BOOST_CHECK(g.book.DrainWaiting(t + 1001, nullptr).empty());
}

// The known committee addresses: 24 hours from the last valid message, a
// manual connection known whatever the book says, at most CAP kept.
BOOST_AUTO_TEST_CASE(round_committee_address_book)
{
    PosCommitteeAddressBook b;
    const int64_t t = 100000;
    BOOST_CHECK(!b.Known("10.0.0.1", t));
    b.Note("10.0.0.1", t);
    BOOST_CHECK(b.Known("10.0.0.1", t + PosCommitteeAddressBook::WINDOW_S));
    BOOST_CHECK(!b.Known("10.0.0.1", t + PosCommitteeAddressBook::WINDOW_S + 1));
    BOOST_CHECK(PosCommitteeAddressBook::KnownPeer(true, b, "10.0.0.9", t));
    BOOST_CHECK(!PosCommitteeAddressBook::KnownPeer(false, b, "10.0.0.9", t));
    BOOST_CHECK(PosCommitteeAddressBook::KnownPeer(false, b, "10.0.0.1", t));
    // The cap: the oldest goes when nothing has expired.
    PosCommitteeAddressBook c;
    // The bound is 4,096 (written out: a case that read the constant would follow it).
    for (size_t i = 0; i < 4096; ++i) c.Note("a" + ToString(i), t + (int64_t)i);
    BOOST_CHECK_EQUAL(c.Size(), 4096u);
    c.Note("new", t + 5000);
    BOOST_CHECK_EQUAL(c.Size(), 4096u);
    BOOST_CHECK(!c.Known("a0", t + 5000));
    BOOST_CHECK(c.Known("a1", t + 5000));
    BOOST_CHECK(c.Known("new", t + 5000));
    // Past the window, the expired go first.
    c.Note("later", t + PosCommitteeAddressBook::WINDOW_S + 5000);
    BOOST_CHECK(c.Size() < 4096u);
}

// Inventories and fetches by id; pruning by height.
BOOST_AUTO_TEST_CASE(round_inventory_and_prune)
{
    Fixture f;
    const int64_t t = 7000000;
    std::vector<uint256> ids;
    for (uint16_t m = 0; m < 5; ++m) {
        const PosVote v = f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), m);
        BOOST_CHECK(f.book.Admit(v, 1, true, false, t) == V::FILED);
        ids.push_back(v.Id());
    }
    std::vector<uint256> inv = f.book.Inventory(f.height, f.parent, 3, PosVoteKind::PREVOTE);
    std::sort(inv.begin(), inv.end());
    std::sort(ids.begin(), ids.end());
    BOOST_CHECK(inv == ids);
    BOOST_CHECK(f.book.Inventory(f.height, f.parent, 3, PosVoteKind::PRECOMMIT).empty());
    BOOST_CHECK(f.book.ById(ids[0]).has_value());
    BOOST_CHECK(!f.book.ById(H(0x99)).has_value());
    f.book.PruneBelow(f.height);
    BOOST_CHECK(f.book.ById(ids[0]).has_value());
    f.book.PruneBelow(f.height + 1);
    BOOST_CHECK(!f.book.ById(ids[0]).has_value());
    BOOST_CHECK_EQUAL(f.book.Seats(f.height, f.parent, 3, PosVoteKind::PREVOTE, H(0x81)), 0);
}

// What a node serves: inventories once per peer per 10 s and 20 a second; fetched
// messages within the counts and bytes per peer and overall; the rest later,
// oldest first, peers in turn.
BOOST_AUTO_TEST_CASE(round_serve_budget)
{
    PosRoundServeBudget b;
    int64_t t = 8000000;
    BOOST_CHECK(b.TakeInventory(1, t));
    BOOST_CHECK(!b.TakeInventory(1, t + 9999));
    BOOST_CHECK(b.TakeInventory(1, t + 10000));
    for (int64_t p = 2; p < 21; ++p) BOOST_CHECK(b.TakeInventory(p, t + 10000));
    BOOST_CHECK(!b.TakeInventory(21, t + 10000)); // 20 in that second
    BOOST_CHECK(b.TakeInventory(21, t + 11000));

    PosRoundServeBudget m;
    t = 9000000;
    // Bytes overall: 0.5 MB a second.
    size_t sent = 0;
    while (m.TakeMessage(1 + (int64_t)(sent % 3), 60000, t)) sent += 60000;
    BOOST_CHECK_EQUAL(sent, 480000u);
    // Bytes per peer: 1 MB per 10 s, even as the seconds turn (100 KB every half
    // second stays under the overall cap; the eleventh within 10 s is refused).
    PosRoundServeBudget p;
    size_t peer_bytes = 0;
    for (int s = 0; s < 20 && p.TakeMessage(5, 100000, t + s * 500); ++s) peer_bytes += 100000;
    BOOST_CHECK_EQUAL(peer_bytes, 1000000u);
    // A rate, not a lifetime cap: once the window has moved on, it is served again.
    BOOST_CHECK(p.TakeMessage(5, 100000, t + 10001));
    // Counts per peer: 500 per 10 s.
    PosRoundServeBudget c;
    size_t n = 0;
    for (int s = 0; s < 10; ++s) {
        for (int i = 0; i < 400 && c.TakeMessage(6, 100, t + s * 1000); ++i) ++n;
    }
    BOOST_CHECK_EQUAL(n, 500u);
    // Deferred: oldest first, one peer after another, within the caps.
    PosRoundServeBudget d;
    d.Defer(1, {H(1), H(2), H(3)});
    d.Defer(2, {H(4), H(5)});
    const auto out = d.DrainDeferred(t, [](const uint256& h) -> std::optional<size_t> {
        if (h == H(2)) return std::nullopt; // no longer held: skipped
        return 200000;
    });
    // 0.5 MB a second: two messages of 200 KB, the first of each peer.
    BOOST_REQUIRE_EQUAL(out.size(), 2u);
    BOOST_CHECK(out[0] == std::make_pair((int64_t)1, H(1)));
    BOOST_CHECK(out[1] == std::make_pair((int64_t)2, H(4)));
    const auto later = d.DrainDeferred(t + 1000, [](const uint256&) -> std::optional<size_t> { return 200000; });
    BOOST_REQUIRE_EQUAL(later.size(), 2u);
    BOOST_CHECK(later[0] == std::make_pair((int64_t)1, H(3))); // H(2) was skipped, H(3) is next
    BOOST_CHECK(later[1] == std::make_pair((int64_t)2, H(5)));
}

namespace {
//! A node as an engine sees it, in memory: one tip, its committee, its peers,
//! two clocks, and a log of what the engine sent.
struct FakeEnv final : public PosRoundEnv {
    uint256 genesis = H(0x01);
    int64_t now = 1000000;     //!< wall
    int64_t steady = 50000000; //!< steady
    std::optional<Parent> tip;
    std::map<uint256, PosRoundCommitteeView> committees;
    bool committee_missing{false};
    uint256 seed;
    std::map<CPubKey, uint64_t> stake;
    std::vector<int64_t> peers;
    mutable int work_reads{0};
    std::vector<std::pair<PosVote, int64_t>> sent;                  //!< broadcasts (vote, except)
    std::vector<std::pair<int64_t, PosVote>> votes_to;              //!< fetch answers
    std::vector<std::pair<int64_t, PosRoundQuery>> asked;           //!< getposround
    std::vector<std::pair<int64_t, std::vector<uint256>>> fetched;  //!< getposmsgs
    uint256 Genesis() const override { return genesis; }
    int64_t NowMs() const override { return now; }
    int64_t SteadyMs() const override { return steady; }
    std::optional<Work> ActiveWork() const override
    {
        ++work_reads;
        if (!tip) return std::nullopt;
        Work w;
        w.parent = *tip;
        if (!committee_missing) {
            if (auto it = committees.find(tip->hash); it != committees.end()) w.committee = it->second;
        }
        w.seed = seed;
        w.stake = stake;
        for (const auto& [k, v] : stake) w.total_stake += v;
        return w;
    }
    std::vector<int64_t> Peers() const override { return peers; }
    void Broadcast(const PosVote& v, int64_t except) override { sent.emplace_back(v, except); }
    void SendVote(int64_t peer, const PosVote& v) override { votes_to.emplace_back(peer, v); }
    void AskRound(int64_t peer, const PosRoundQuery& q) override { asked.emplace_back(peer, q); }
    void Fetch(int64_t peer, const std::vector<uint256>& h) override { fetched.emplace_back(peer, h); }
    std::vector<std::pair<PosNomination, int64_t>> noms_sent;
    std::vector<std::pair<int64_t, PosNomination>> noms_to;
    void BroadcastNomination(const PosNomination& n, int64_t except) override { noms_sent.emplace_back(n, except); }
    void SendNomination(int64_t peer, const PosNomination& n) override { noms_to.emplace_back(peer, n); }
    std::vector<std::tuple<uint256, uint256, int64_t>> sources; //!< BodySource (block, parent, peer)
    void BodySource(const uint256& b, const uint256& p, int64_t peer) override { sources.emplace_back(b, p, peer); }
    std::map<std::pair<uint32_t, uint256>, uint32_t> recorded;
    std::optional<uint32_t> RecordedRound(uint32_t h, const uint256& p) const override
    {
        const auto it = recorded.find({h, p});
        if (it == recorded.end()) return std::nullopt;
        return it->second;
    }
    void Attach(const uint256& parent, uint32_t height, const PosRoundCommitteeView& committee)
    {
        Parent p;
        p.hash = parent;
        p.height = height - 1;
        // The clock stays in round 0 for ten minutes: rounds are the schedule case's.
        p.origin_ms = now;
        p.window_ms = 600000;
        tip = p;
        committees[parent] = committee;
    }
};

//! Engines joined in memory, as net_processing joins them: node i sees node j
//! as peer j. A silent node answers nothing.
struct Net {
    struct Node {
        FakeEnv env;
        std::unique_ptr<PosRoundEngine> engine;
        bool silent{false};
    };
    std::vector<std::unique_ptr<Node>> nodes;
    Node& Add()
    {
        nodes.push_back(std::make_unique<Node>());
        nodes.back()->engine = std::make_unique<PosRoundEngine>(nodes.back()->env);
        return *nodes.back();
    }
    void Link(int64_t a, int64_t b)
    {
        nodes[a]->env.peers.push_back(b);
        nodes[b]->env.peers.push_back(a);
    }
    void Unlink(int64_t a)
    {
        for (int64_t i = 0; i < (int64_t)nodes.size(); ++i) {
            auto& ps = nodes[i]->env.peers;
            if (std::find(ps.begin(), ps.end(), a) != ps.end()) {
                ps.erase(std::remove(ps.begin(), ps.end(), a), ps.end());
                nodes[i]->engine->ForgetPeer(a);
            }
        }
        nodes[a]->env.peers.clear();
    }
    //! Deliver everything sent, until nothing is.
    void Pump()
    {
        for (bool more = true; more;) {
            more = false;
            for (int64_t i = 0; i < (int64_t)nodes.size(); ++i) {
                FakeEnv& e = nodes[i]->env;
                auto asked = std::move(e.asked);
                auto fetched = std::move(e.fetched);
                auto sent = std::move(e.sent);
                auto votes_to = std::move(e.votes_to);
                e.asked.clear(); e.fetched.clear(); e.sent.clear(); e.votes_to.clear();
                more |= !asked.empty() || !fetched.empty() || !sent.empty() || !votes_to.empty();
                for (const auto& [to, q] : asked) {
                    if (nodes[to]->silent) continue;
                    if (auto inv = nodes[to]->engine->AnswerQuery(q, i)) nodes[i]->engine->OnInventory(*inv, to);
                }
                for (const auto& [to, hashes] : fetched) {
                    if (nodes[to]->silent) continue;
                    for (const PosVote& v : nodes[to]->engine->Serve(hashes, i)) nodes[i]->engine->OnVote(v, to, true);
                }
                for (const auto& [v, except] : sent) {
                    for (const int64_t to : e.peers) {
                        if (to != except && !nodes[to]->silent) nodes[to]->engine->OnVote(v, i, true);
                    }
                }
                for (const auto& [to, v] : votes_to) nodes[to]->engine->OnVote(v, i, true);
                auto noms_sent = std::move(e.noms_sent);
                auto noms_to = std::move(e.noms_to);
                e.noms_sent.clear(); e.noms_to.clear();
                more |= !noms_sent.empty() || !noms_to.empty();
                for (const auto& [n, except] : noms_sent) {
                    for (const int64_t to : e.peers) {
                        if (to != except && !nodes[to]->silent) nodes[to]->engine->OnNomination(n, i, true);
                    }
                }
                for (const auto& [to, n] : noms_to) nodes[to]->engine->OnNomination(n, i, true);
            }
        }
    }
    //! Let `ms` pass on every node's steady clock, ticking every 100 ms.
    void Run(int64_t ms)
    {
        for (int64_t t = 0; t < ms; t += PosRoundEngine::TICK_MS) {
            for (auto& n : nodes) {
                n->env.steady += PosRoundEngine::TICK_MS;
                n->env.now += PosRoundEngine::TICK_MS;
                n->engine->Tick();
            }
            Pump();
        }
    }
    size_t Held(int64_t i, PosVoteKind kind) const { return nodes[i]->engine->Votes(0, kind).size(); }
    size_t HeldAll(int64_t i) const
    {
        return Held(i, PosVoteKind::PREVOTE) + Held(i, PosVoteKind::PRECOMMIT) + Held(i, PosVoteKind::VALVE);
    }
};

//! Fill `n` with the five prevotes, precommits and escape signatures of round 0.
void Fill(const Fixture& f, PosRoundEngine& n)
{
    for (uint16_t m = 0; m < 5; ++m) {
        BOOST_CHECK(n.OnVote(f.Vote(PosVoteKind::PREVOTE, 0, H(0x91), m), -1, true) == V::FILED);
        BOOST_CHECK(n.OnVote(f.Vote(PosVoteKind::PRECOMMIT, 0, H(0x91), m), -1, true) == V::FILED);
        BOOST_CHECK(n.OnVote(f.Vote(PosVoteKind::VALVE, 0, H(0x91), m), -1, true) == V::FILED);
    }
}
} // namespace

// The engine's plumbing: what it relays, what it answers, how a posround it
// asked for is fetched and a fetched vote known, what it serves.
BOOST_AUTO_TEST_CASE(round_engine_plumbing)
{
    Fixture f; // keys, committee and the vote maker
    f.current = 0;
    FakeEnv env;
    env.Attach(f.parent, f.height, f.committee);
    env.peers = {3, 4, 5};
    PosRoundEngine engine(env);
    engine.FollowTip();
    BOOST_REQUIRE(engine.Working());
    BOOST_CHECK(engine.Working()->first == f.height);

    // A new vote is relayed to every peer but its sender; a duplicate is not.
    const PosVote v0 = f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 0);
    BOOST_CHECK(engine.OnVote(v0, 7, true) == V::FILED);
    BOOST_REQUIRE_EQUAL(env.sent.size(), 1u);
    BOOST_CHECK_EQUAL(env.sent[0].second, 7);
    BOOST_CHECK(engine.OnVote(v0, 8, true) == V::DUPLICATE);
    BOOST_CHECK_EQUAL(env.sent.size(), 1u);
    // Evidence: the pair is relayed once.
    BOOST_CHECK(engine.OnVote(f.Vote(PosVoteKind::PREVOTE, 0, H(0x82), 0), 9, true) == V::EVIDENCE);
    BOOST_REQUIRE_EQUAL(env.sent.size(), 3u);
    BOOST_CHECK(env.sent[1].first.block == H(0x81) && env.sent[2].first.block == H(0x82));
    BOOST_CHECK_EQUAL(engine.Seats(0, PosVoteKind::PREVOTE, H(0x81)), 1);

    // getposround: one answer per peer per 10 s; only for the working parent.
    PosRoundQuery q{f.height, f.parent, 0, (uint8_t)PosVoteKind::PREVOTE};
    const auto inv = engine.AnswerQuery(q, 3);
    BOOST_REQUIRE(inv);
    BOOST_CHECK_EQUAL(inv->hashes.size(), 1u);
    BOOST_CHECK(!engine.AnswerQuery(q, 3));
    env.steady += 10000;
    BOOST_CHECK(engine.AnswerQuery(q, 3));
    BOOST_CHECK(!engine.AnswerQuery(PosRoundQuery{f.height, H(0x47), 0, 1}, 4));
    BOOST_CHECK(!engine.AnswerQuery(PosRoundQuery{f.height + 1, f.parent, 0, 1}, 4));

    // The catch-up queries were dealt one per peer at the first tick: peer 3
    // the prevotes, 4 the precommits, 5 the escape signatures.
    engine.Tick();
    BOOST_REQUIRE_EQUAL(env.asked.size(), 3u);
    BOOST_CHECK(env.asked[0].first == 3 && env.asked[0].second.kind == 1);
    BOOST_CHECK(env.asked[1].first == 4 && env.asked[1].second.kind == 2);
    BOOST_CHECK(env.asked[2].first == 5 && env.asked[2].second.kind == 3 && env.asked[2].second.round == 0);

    // posround: the answer to that query from that peer; what is not held is fetched from it.
    const PosVote v1 = f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 1);
    PosRoundInventory theirs;
    theirs.query = env.asked[0].second;
    theirs.hashes = {v0.Id(), v1.Id()};
    BOOST_CHECK(!engine.OnInventory(theirs, 4)); // asked of 3, not of 4
    BOOST_CHECK(env.fetched.empty());
    BOOST_CHECK(engine.OnInventory(theirs, 3));
    BOOST_REQUIRE_EQUAL(env.fetched.size(), 1u);
    BOOST_CHECK(env.fetched[0].first == 3 && env.fetched[0].second == std::vector<uint256>{v1.Id()});
    BOOST_CHECK(!engine.OnInventory(theirs, 3)); // answered: a second copy is not asked for
    // The fetched vote, of a round inside the direct window, is relayed all the same.
    const size_t before = env.sent.size();
    BOOST_CHECK(engine.OnVote(v1, 3, true) == V::FILED);
    BOOST_CHECK_EQUAL(env.sent.size(), before + 1);
    BOOST_CHECK_EQUAL(engine.Seats(0, PosVoteKind::PREVOTE, H(0x81)), 6);

    // getposmsgs: served within the caps; a hash not held is skipped.
    const std::vector<PosVote> served = engine.Serve({v0.Id(), H(0x99), v1.Id()}, 11);
    BOOST_CHECK_EQUAL(served.size(), 2u);
}

// A (RV123 P2): an unsolicited posround is no inventory. It claims nothing,
// records nothing, and the honest peer's answer fetches the vote, which is
// relayed. On 371f2ae5ad the attacker's claim took the fetch and silenced the vote.
BOOST_AUTO_TEST_CASE(round_engine_inventory_only_if_asked)
{
    Fixture f;
    f.current = 0;
    FakeEnv env;
    env.Attach(f.parent, f.height, f.committee);
    env.peers = {7};
    PosRoundEngine e(env);
    e.FollowTip();
    const PosVote honest = f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 1);
    PosRoundInventory inv;
    inv.query = PosRoundQuery{f.height, f.parent, 0, 1};
    inv.hashes = {honest.Id()};
    BOOST_CHECK(!e.OnInventory(inv, 66)); // the attacker, unasked
    BOOST_CHECK(env.fetched.empty());
    BOOST_CHECK_EQUAL(e.GetStats().fetches, 0u);
    // 2,000 unsolicited messages of 512 hashes: nothing kept.
    for (uint64_t m = 0; m < 2000; ++m) {
        PosRoundInventory j;
        j.query = inv.query;
        for (uint64_t k = 0; k < 512; ++k) j.hashes.push_back(ArithToUint256(arith_uint256(m * 512 + k + 1)));
        BOOST_CHECK(!e.OnInventory(j, 66));
    }
    BOOST_CHECK_EQUAL(e.GetStats().fetches, 0u);
    BOOST_CHECK(env.fetched.empty());
    // The honest peer, asked, answers; the vote is fetched from it and relayed.
    env.steady += PosRoundEngine::TICK_MS;
    e.Tick();
    BOOST_REQUIRE(!env.asked.empty());
    BOOST_CHECK(env.asked[0].first == 7 && env.asked[0].second == inv.query);
    BOOST_CHECK(e.OnInventory(inv, 7));
    BOOST_REQUIRE_EQUAL(env.fetched.size(), 1u);
    BOOST_CHECK_EQUAL(env.fetched[0].first, 7);
    BOOST_CHECK(e.OnVote(honest, 66, true) == V::FILED); // from anyone: no longer wanted
    BOOST_CHECK_EQUAL(env.sent.size(), 1u);              // and relayed (not a fetch from 66)
    BOOST_CHECK_EQUAL(e.GetStats().fetches, 0u);
}

// A: a fetch belongs to one peer; a silent peer loses it after FETCH_TIMEOUT_MS,
// a disconnected one at once, and its query is asked of another peer, which
// lists the votes again. (On 371f2ae5ad one silent claimant held a hash for 60 s
// against every peer.)
BOOST_AUTO_TEST_CASE(round_engine_fetch_given_up)
{
    Fixture f;
    f.current = 0;
    Net net;
    for (int i = 0; i < 3; ++i) net.Add().env.Attach(f.parent, f.height, f.committee);
    net.Link(0, 1);
    net.Link(0, 2);
    for (int i = 1; i < 3; ++i) {
        net.nodes[i]->engine->FollowTip();
        Fill(f, *net.nodes[i]->engine);
        net.nodes[i]->env.sent.clear();
    }
    // Node 0 starts late: asks 1 for prevotes and 2 for precommits; 1 goes silent
    // after answering, so its fetch must move.
    net.nodes[0]->engine->FollowTip();
    net.nodes[0]->engine->Tick();
    auto asks = std::move(net.nodes[0]->env.asked);
    net.nodes[0]->env.asked.clear();
    BOOST_REQUIRE_EQUAL(asks.size(), 2u);
    // Peer 1 answers the prevote query, then serves nothing.
    const PosRoundQuery qp = asks[0].second;
    BOOST_CHECK(net.nodes[0]->engine->OnInventory(*net.nodes[1]->engine->AnswerQuery(qp, 0), 1));
    BOOST_CHECK_EQUAL(net.nodes[0]->env.fetched.size(), 1u);
    net.nodes[0]->env.fetched.clear();
    net.nodes[1]->silent = true;
    net.Pump();
    BOOST_CHECK_EQUAL(net.Held(0, PosVoteKind::PREVOTE), 0u);
    // Peer 2 answers its own query, the precommits, and serves them.
    BOOST_CHECK_EQUAL(net.Held(0, PosVoteKind::PRECOMMIT), 0u);
    net.nodes[0]->engine->OnInventory(*net.nodes[2]->engine->AnswerQuery(asks[1].second, 0), 2);
    net.Pump();
    BOOST_CHECK_EQUAL(net.Held(0, PosVoteKind::PRECOMMIT), 5u);
    // Peer 1's fetch times out with no alternate: the prevote query is open
    // again, and goes to peer 2 (not tried for it) when its window reopens.
    net.Run(6000);
    BOOST_CHECK_EQUAL(net.nodes[0]->engine->GetStats().fetches, 0u);
    BOOST_CHECK_EQUAL(net.Held(0, PosVoteKind::PREVOTE), 0u);
    net.Run(5000);
    BOOST_CHECK_EQUAL(net.Held(0, PosVoteKind::PREVOTE), 5u);
    // Disconnection releases at once: a fresh fetch from a peer that then leaves.
    Fixture g;
    g.current = 0;
    Net n2;
    for (int i = 0; i < 3; ++i) n2.Add().env.Attach(g.parent, g.height, g.committee);
    n2.Link(0, 1);
    n2.Link(0, 2);
    for (int i = 1; i < 3; ++i) {
        n2.nodes[i]->engine->FollowTip();
        Fill(g, *n2.nodes[i]->engine);
        n2.nodes[i]->env.sent.clear();
    }
    n2.nodes[0]->env.peers = {1}; // only 1 is asked first
    n2.nodes[0]->engine->FollowTip();
    n2.nodes[0]->engine->Tick();
    BOOST_REQUIRE_EQUAL(n2.nodes[0]->env.asked.size(), 1u);
    const PosRoundQuery q1 = n2.nodes[0]->env.asked[0].second;
    n2.nodes[0]->env.asked.clear();
    n2.nodes[0]->engine->OnInventory(*n2.nodes[1]->engine->AnswerQuery(q1, 0), 1);
    n2.nodes[0]->env.fetched.clear(); // 1 never answers the fetch
    BOOST_CHECK_EQUAL(n2.nodes[0]->engine->GetStats().fetches, 5u);
    n2.nodes[0]->env.peers = {1, 2};
    n2.Unlink(1);
    BOOST_CHECK_EQUAL(n2.nodes[0]->engine->GetStats().fetches, 0u);
    BOOST_CHECK_EQUAL(n2.nodes[0]->engine->GetStats().tracked_peers, 0u);
    // The query is asked again, of 2, at the next tick.
    n2.Run(200);
    BOOST_CHECK_EQUAL(n2.Held(0, PosVoteKind::PREVOTE), 5u);
}

// C (RV123 P3): a switch to another parent at the same height. Queries in order
// of worth, dealt across peers, the rest retried as windows reopen: with four
// peers every vote is back within the first second; with one, the k-th query
// waits k - 1 windows. On 371f2ae5ad one of four inventories, 5 of 15 votes.
BOOST_AUTO_TEST_CASE(round_engine_switch_catchup)
{
    for (const int peers : {4, 1}) {
        Fixture f;
        f.current = 0;
        const uint256 other = H(0x43);
        Net net;
        net.Add().env.Attach(f.parent, f.height, f.committee); // node 0, the switcher
        for (int i = 0; i < peers; ++i) {
            Net::Node& n = net.Add();
            n.env.Attach(other, f.height, f.committee);
            n.engine->FollowTip();
            Fixture g = f;
            g.parent = other;
            Fill(g, *n.engine);
            n.env.sent.clear();
            net.Link(0, i + 1);
        }
        net.nodes[0]->engine->FollowTip();
        net.Run(1000);
        BOOST_CHECK_EQUAL(net.HeldAll(0), 0u); // its parent is another one
        net.nodes[0]->env.Attach(other, f.height, f.committee);
        net.nodes[0]->engine->FollowTip();
        net.Run(1000);
        if (peers == 4) {
            BOOST_CHECK_EQUAL(net.HeldAll(0), 15u);
        } else {
            // Prevotes at once; precommits after one window, escape signatures after two.
            BOOST_CHECK_EQUAL(net.HeldAll(0), 5u);
            net.Run(10000);
            BOOST_CHECK_EQUAL(net.HeldAll(0), 10u);
            net.Run(10500);
            BOOST_CHECK_EQUAL(net.HeldAll(0), 15u);
        }
        BOOST_CHECK_EQUAL(net.nodes[0]->engine->GetStats().queries_pending, 0u);
    }
}

// C: a restart and a parent connected late are caught up on as a switch is.
BOOST_AUTO_TEST_CASE(round_engine_restart_and_late_parent_catchup)
{
    Fixture f;
    f.current = 0;
    Net net;
    for (int i = 0; i < 3; ++i) net.Add().env.Attach(f.parent, f.height, f.committee);
    for (int i = 1; i < 3; ++i) {
        net.nodes[i]->engine->FollowTip();
        Fill(f, *net.nodes[i]->engine);
        net.nodes[i]->env.sent.clear();
        net.Link(0, i);
    }
    net.Link(1, 2);
    // A restart: node 0 starts with nothing at a height the others work on.
    net.nodes[0]->engine->FollowTip();
    net.Run(11000);
    BOOST_CHECK_EQUAL(net.HeldAll(0), 15u);
    // A late parent: node 0 had no committee for it at first (it lags), then has.
    Fixture g;
    g.current = 0;
    g.parent = H(0x51);
    g.height = f.height + 1;
    for (int i = 1; i < 3; ++i) {
        net.nodes[i]->env.Attach(g.parent, g.height, g.committee);
        net.nodes[i]->engine->FollowTip();
        Fill(g, *net.nodes[i]->engine);
    }
    net.Pump();
    net.nodes[0]->env.Attach(g.parent, g.height, g.committee);
    net.nodes[0]->env.committee_missing = true;
    net.nodes[0]->engine->FollowTip();
    BOOST_CHECK(!net.nodes[0]->engine->Working());
    net.nodes[0]->env.committee_missing = false;
    net.nodes[0]->engine->FollowTip();
    net.Run(22000);
    BOOST_CHECK_EQUAL(net.HeldAll(0), 15u);
}

// D: every per-peer state ends with the peer, and with its windows when the
// peer never returns.
BOOST_AUTO_TEST_CASE(round_engine_peer_cleanup)
{
    Fixture f;
    f.current = 0;
    FakeEnv env;
    env.Attach(f.parent, f.height, f.committee);
    PosRoundEngine e(env);
    e.FollowTip();
    PosVote forged = f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 0);
    forged.sig = f.Vote(PosVoteKind::PREVOTE, 0, H(0x82), 0).sig;
    const PosVote v0 = f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 0);
    BOOST_CHECK(e.OnVote(v0, -1, true) == V::FILED);
    // 150 one-shot peers: a bad vote, a query, a fetch beyond the caps.
    for (int64_t p = 100; p < 250; ++p) {
        e.OnVote(forged, p, true);
        e.AnswerQuery(PosRoundQuery{f.height, f.parent, 0, 1}, p);
        std::vector<uint256> many(POS_ROUND_MAX_HASHES, v0.Id());
        e.Serve(many, p);
    }
    BOOST_CHECK(e.GetStats().failed_peers > 0);
    BOOST_CHECK(e.GetStats().served_peers > 0);
    for (int64_t p = 100; p < 175; ++p) e.ForgetPeer(p);
    BOOST_CHECK_EQUAL(e.GetStats().failed_peers, 75u);
    // The rest never come back: their windows expire.
    env.steady += 11000;
    e.Tick();
    BOOST_CHECK_EQUAL(e.GetStats().failed_peers, 0u);
    // Deferred fetches drain to peers that are still connected only (the
    // forgotten ones are gone), then the idle state goes.
    for (int i = 0; i < 400; ++i) {
        env.steady += 1000;
        e.Tick();
    }
    BOOST_CHECK_EQUAL(e.GetStats().served_peers, 0u);
    BOOST_CHECK_EQUAL(e.GetStats().tracked_peers, 0u);
}

// E (RV123 P4): a step of the wall clock moves no window. On 371f2ae5ad a one-hour
// step back kept honest votes dropped for the hour.
BOOST_AUTO_TEST_CASE(round_engine_steady_clock)
{
    Fixture f;
    f.current = 0;
    FakeEnv env;
    env.Attach(f.parent, f.height, f.committee);
    env.peers = {7};
    PosRoundEngine e(env);
    e.FollowTip();
    PosVote forged = f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 0);
    forged.sig = f.Vote(PosVoteKind::PREVOTE, 0, H(0x82), 0).sig;
    SpendBudget(forged, [&](const PosVote& v, int64_t peer, int64_t addr) { e.OnVote(v, peer, true, addr); });
    env.now -= 3600 * 1000; // the wall clock steps back one hour
    // A known peer's honest vote waits for the budget, and is filed and relayed
    // once a steady second has passed.
    BOOST_CHECK(e.OnVote(f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 1), 7, true) == V::QUEUED);
    env.steady += 1001;
    e.Tick();
    BOOST_CHECK_EQUAL(e.Seats(0, PosVoteKind::PREVOTE, H(0x81)), 5);
    BOOST_CHECK_EQUAL(env.sent.size(), 1u);
    const std::vector<V> out = e.TakeOutcomes(7);
    BOOST_REQUIRE_EQUAL(out.size(), 1u);
    BOOST_CHECK(out[0] == V::FILED);
    // RV123 P1: honest votes from known peers, all five, while 200 strangers
    // spend the budget: queued, then filed and relayed (on 371f2ae5ad: 5 of 5 dropped).
    Fixture g;
    g.current = 0;
    FakeEnv env2;
    env2.Attach(g.parent, g.height, g.committee);
    PosRoundEngine e2(env2);
    e2.FollowTip();
    SpendBudget(forged, [&](const PosVote& v, int64_t peer, int64_t addr) { e2.OnVote(v, peer, true, addr); });
    for (uint16_t m = 1; m < 5; ++m) BOOST_CHECK(e2.OnVote(g.Vote(PosVoteKind::PREVOTE, 0, H(0x81), m), 7, true) == V::QUEUED);
    env2.steady += 2000;
    e2.Tick();
    BOOST_CHECK_EQUAL(e2.Seats(0, PosVoteKind::PREVOTE, H(0x81)), 9);
    BOOST_CHECK_EQUAL(env2.sent.size(), 4u);
}

// F (KR176 7): a committee missing for the active parent is computed again on the
// next FollowTip; on 371f2ae5ad an A-B-A left the engine without one for good.
BOOST_AUTO_TEST_CASE(round_engine_committee_snapshot)
{
    Fixture f;
    f.current = 0;
    FakeEnv env;
    env.Attach(f.parent, f.height, f.committee);
    env.committee_missing = true;
    PosRoundEngine e(env);
    e.FollowTip();
    BOOST_CHECK(!e.Working());
    BOOST_CHECK(e.OnVote(f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 0), 7, true) == V::DROP);
    env.committee_missing = false;
    e.FollowTip();
    BOOST_REQUIRE(e.Working());
    BOOST_CHECK(e.OnVote(f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 0), 7, true) == V::FILED);
    // Votes read no tip (I: the tip-change signal drives FollowTip, not votes).
    const int reads = env.work_reads;
    PosVote elsewhere = f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 1);
    elsewhere.parent = H(0x49);
    BOOST_CHECK(e.OnVote(elsewhere, 7, true) == V::DROP);
    BOOST_CHECK_EQUAL(env.work_reads, reads);
}

// G: inert where nothing is scheduled: nothing held, asked, answered or
// served, also after a reorganization below the round-certificate height.
BOOST_AUTO_TEST_CASE(round_engine_inert_unscheduled)
{
    Fixture f;
    f.current = 0;
    FakeEnv env;
    env.peers = {3, 4};
    PosRoundEngine e(env);
    e.FollowTip(); // no tip scheduled
    const PosRoundQuery q{f.height, f.parent, 0, 1};
    BOOST_CHECK(!e.AnswerQuery(q, 3));
    PosRoundInventory inv;
    inv.query = q;
    inv.hashes = {H(0x77)};
    BOOST_CHECK(!e.OnInventory(inv, 3));
    BOOST_CHECK(e.Serve({H(0x77)}, 3).empty());
    env.steady += 1000;
    e.Tick();
    BOOST_CHECK(env.asked.empty() && env.fetched.empty());
    // Active, with a vote; then the tip falls below the height: all of it goes.
    env.Attach(f.parent, f.height, f.committee);
    e.FollowTip();
    const PosVote v = f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 0);
    BOOST_CHECK(e.OnVote(v, 3, true) == V::FILED);
    BOOST_CHECK_EQUAL(e.Serve({v.Id()}, 4).size(), 1u);
    env.tip.reset();
    e.FollowTip();
    BOOST_CHECK(!e.Working());
    BOOST_CHECK(e.Serve({v.Id()}, 4).empty());
    BOOST_CHECK(!e.AnswerQuery(q, 4));
    env.steady += 1000;
    env.asked.clear();
    e.Tick();
    BOOST_CHECK(env.asked.empty());
    // Back on the same parent: the book was cleared.
    env.Attach(f.parent, f.height, f.committee);
    e.FollowTip();
    BOOST_CHECK(e.Votes(0, PosVoteKind::PREVOTE).empty());
}

// L: a query this node cannot serve (a kind it keeps none of) is refused before
// the asker's slot is taken, and the catch-up asks only kinds 1 to 3. On
// 371f2ae5ad a kind-4 query spent the peer's one inventory per 10 s.
BOOST_AUTO_TEST_CASE(round_engine_unservable_query_keeps_the_slot)
{
    Fixture f;
    f.current = 0;
    FakeEnv env;
    env.Attach(f.parent, f.height, f.committee);
    env.peers = {3, 4, 5, 6};
    PosRoundEngine e(env);
    e.FollowTip();
    BOOST_CHECK(!e.AnswerQuery(PosRoundQuery{f.height, f.parent, 0, 4}, 3));
    BOOST_CHECK(!e.AnswerQuery(PosRoundQuery{f.height, f.parent, 0, 9}, 3));
    BOOST_CHECK(!e.AnswerQuery(PosRoundQuery{f.height, H(0x47), 0, 1}, 3));
    BOOST_CHECK(e.AnswerQuery(PosRoundQuery{f.height, f.parent, 0, 1}, 3)); // the slot was still free
    e.Tick();
    BOOST_CHECK_EQUAL(env.asked.size(), 3u); // four peers, three kinds
    for (const auto& [peer, q] : env.asked) BOOST_CHECK(q.kind >= 1 && q.kind <= 3);
}

// M: one address, one share. A known address loses its standing on its first
// bad signature and is not noted again for 24 hours; a reconnect from it is a
// stranger, cut on its first bad signature; its failures count across its
// connections, so it cannot hold the budget spent.
BOOST_AUTO_TEST_CASE(round_admission_one_share_per_address)
{
    Fixture f;
    const int64_t t = 9500000;
    PosVote forged = f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 0);
    forged.sig = f.Vote(PosVoteKind::PREVOTE, 3, H(0x82), 0).sig;
    // Ten connections from one address, each known: ten failures in all, then cut.
    int bad = 0, cut = 0;
    for (int64_t peer = 1; peer <= 20; ++peer) {
        const V v = f.book.Admit(forged, peer, true, false, t, /*addr=*/77);
        bad += v == V::BAD_SIGNATURE;
        cut += v == V::DISCONNECT;
    }
    BOOST_CHECK_EQUAL(bad, 10);
    BOOST_CHECK_EQUAL(cut, 10);
    BOOST_CHECK_EQUAL(f.book.FailedLastSecond(t), 10u); // far from the node's 200
    // A forgotten connection does not refill the address's share.
    for (int64_t peer = 1; peer <= 20; ++peer) f.book.ForgetPeer(peer);
    BOOST_CHECK(f.book.Admit(forged, 21, true, false, t + 1, 77) == V::DISCONNECT);
    BOOST_CHECK(f.book.Admit(forged, 21, true, false, t + 10001, 77) == V::BAD_SIGNATURE);
    // The address book: demoted at the first bad signature, barred for 24 hours.
    PosCommitteeAddressBook b;
    const int64_t s0 = 1000;
    b.Note("10.0.0.7", s0); // one honest vote relayed
    BOOST_CHECK(b.Known("10.0.0.7", s0));
    b.Demote("10.0.0.7", s0 + 1);
    BOOST_CHECK(!b.Known("10.0.0.7", s0 + 1));
    b.Note("10.0.0.7", s0 + 2); // another honest vote: no standing back yet
    BOOST_CHECK(!b.Known("10.0.0.7", s0 + 2));
    BOOST_CHECK(!PosCommitteeAddressBook::KnownPeer(false, b, "10.0.0.7", s0 + 2));
    BOOST_CHECK(PosCommitteeAddressBook::KnownPeer(true, b, "10.0.0.7", s0 + 2)); // manual stays known
    b.Note("10.0.0.7", s0 + 2 + PosCommitteeAddressBook::WINDOW_S);
    BOOST_CHECK(b.Known("10.0.0.7", s0 + 2 + PosCommitteeAddressBook::WINDOW_S));
    // The reconnect, unknown now, is cut on its first bad signature.
    Fixture g;
    BOOST_CHECK(g.book.Admit(forged, 30, false, false, t, 77) == V::DISCONNECT);
}

// O: the same query is never asked of the same peer twice inside its window,
// whatever flips the active parent (A, B, A).
BOOST_AUTO_TEST_CASE(round_engine_query_cooldown)
{
    Fixture f;
    f.current = 0;
    const uint256 a = f.parent, b = H(0x43);
    FakeEnv env;
    env.peers = {3};
    env.Attach(b, f.height, f.committee);
    env.Attach(a, f.height, f.committee);
    PosRoundEngine e(env);
    e.FollowTip();
    env.steady += 200;
    e.Tick();
    for (int flip = 0; flip < 6; ++flip) {
        env.Attach(flip % 2 == 0 ? b : a, f.height, f.committee);
        e.FollowTip();
        env.steady += 200;
        e.Tick();
    }
    std::map<std::pair<uint256, uint8_t>, int> times;
    for (const auto& [peer, q] : env.asked) {
        BOOST_CHECK_EQUAL(peer, 3);
        ++times[{q.parent, q.kind}];
    }
    BOOST_CHECK(!times.empty());
    for (const auto& [key, n] : times) BOOST_CHECK_EQUAL(n, 1);
    // Past the window, it may be asked again.
    const size_t before = env.asked.size();
    env.steady += PosRoundServeBudget::PEER_WINDOW_MS + 1000;
    env.Attach(b, f.height, f.committee);
    e.FollowTip();
    e.Tick();
    BOOST_CHECK(env.asked.size() > before);
}

// The rounds' arithmetic at the 250-seat window (6.75 s) and s(0) = 2.36 s:
// the step lengths, their growth and cap, the round edges, the clock's
// position, and the round never going back within a run.
BOOST_AUTO_TEST_CASE(round_schedule_arithmetic)
{
    PosRoundSchedule s;
    s.origin_ms = 1000000;
    s.window_us = 6750000;
    s.step0_us = 2360000;
    BOOST_CHECK_EQUAL(s.StepUs(0), 2360000);
    BOOST_CHECK_EQUAL(s.StepUs(1), 2950000);
    BOOST_CHECK_EQUAL(s.StepUs(2), 3687500);
    BOOST_CHECK_EQUAL(s.StepUs(9), 17583370); // 2.36 s · 1.25^9, floored to the microsecond
    BOOST_CHECK_EQUAL(s.StepUs(10), 21979212);
    BOOST_CHECK_EQUAL(s.StepUs(11), 27474015);
    BOOST_CHECK_EQUAL(s.StepUs(12), 30000000); // the cap: 30 s
    BOOST_CHECK_EQUAL(PosRoundSchedule::STEP_CAP_US, 30000000);
    BOOST_CHECK_EQUAL(s.StepUs(1000), 30000000);
    BOOST_CHECK_EQUAL(s.LengthUs(0), 6750000 + 2 * 2360000); // 11.47 s
    BOOST_CHECK_EQUAL(s.LengthUs(1), 4 * 2950000);
    BOOST_CHECK_EQUAL(s.LengthUs(9), 70333480);
    BOOST_CHECK_EQUAL(s.LengthUs(10), 87916848);
    BOOST_CHECK_EQUAL(s.LengthUs(11), 109896060);
    BOOST_CHECK_EQUAL(s.LengthUs(12), 120000000); // capped rounds: 120 s
    // Round 9 ends 315.937392 s after E; round 12 starts 513.750300 s after E;
    // round 13 starts 633.750300 s after E.
    BOOST_CHECK_EQUAL(s.StartUs(10), 315937392);
    BOOST_CHECK_EQUAL(s.StartUs(12), 513750300);
    BOOST_CHECK_EQUAL(s.StartUs(13), 633750300);
    // Past the cap the start is arithmetic, and agrees with walking round by round.
    int64_t walk = 0;
    for (uint32_t r = 0; r < 40; ++r) {
        BOOST_CHECK_EQUAL(s.StartUs(r), walk);
        walk += s.LengthUs(r);
    }
    // The clock's position: before E, the window, the steps, the edges themselves.
    using St = PosRoundSchedule::Step;
    BOOST_CHECK(s.At(999999).step == St::BEFORE);
    BOOST_CHECK(s.At(1000000).round == 0 && s.At(1000000).step == St::PROPOSE);
    BOOST_CHECK(s.At(1006749).step == St::PROPOSE);
    BOOST_CHECK(s.At(1006750).step == St::PREVOTE);
    BOOST_CHECK_EQUAL(s.PrevoteStartMs(0), 1006750);
    BOOST_CHECK(s.At(1009110).step == St::PRECOMMIT);
    BOOST_CHECK_EQUAL(s.PrecommitStartMs(0), 1009110);
    BOOST_CHECK_EQUAL(s.EndMs(0), 1011470);
    BOOST_CHECK(s.At(1011469).round == 0);
    const PosRoundSchedule::Position r1 = s.At(1011470);
    BOOST_CHECK(r1.round == 1 && r1.step == St::PROPOSE);
    BOOST_CHECK_EQUAL(r1.step_start_ms, 1011470);
    BOOST_CHECK_EQUAL(r1.step_end_ms, 1011470 + 5900);
    BOOST_CHECK_EQUAL(s.NominateAtMs(1), 1011470 + 2950);
    BOOST_CHECK(s.At(1011470 + 5900).step == St::PREVOTE);
    BOOST_CHECK(s.At(1011470 + 8850).step == St::PRECOMMIT);
    BOOST_CHECK(s.At(1011470 + 11800).round == 2);
    // The step edges: a nomination for round 1 counts until its propose step
    // ends; a prevote is sent within the prevote step; prevotes count until the
    // precommit step ends; a precommit is sent within the precommit step.
    BOOST_CHECK(s.NominationCounts(1, 1011470 + 5899));
    BOOST_CHECK(!s.NominationCounts(1, 1011470 + 5900));
    BOOST_CHECK(s.NominationCounts(1, 1005000)); // early, from round 0
    BOOST_CHECK(!s.MayPrevote(1, 1011470 + 5899));
    BOOST_CHECK(s.MayPrevote(1, 1011470 + 5900));
    BOOST_CHECK(!s.MayPrevote(1, 1011470 + 8850));
    BOOST_CHECK(s.PrevotesCount(1, 1011470 + 11799));
    BOOST_CHECK(!s.PrevotesCount(1, 1011470 + 11800));
    BOOST_CHECK(!s.MayPrecommit(1, 1011470 + 8849));
    BOOST_CHECK(s.MayPrecommit(1, 1011470 + 8850));
    BOOST_CHECK(!s.MayPrecommit(1, 1011470 + 11800));
    // A precommit decided early, in the prevote step, is in time until the round ends.
    BOOST_CHECK(!s.PrecommitDue(1, 1011470 + 5899));
    BOOST_CHECK(s.PrecommitDue(1, 1011470 + 5900));
    BOOST_CHECK(s.PrecommitDue(1, 1011470 + 11799));
    BOOST_CHECK(!s.PrecommitDue(1, 1011470 + 11800));
    BOOST_CHECK(s.MayPrevote(0, 1006750) && !s.MayPrevote(0, 1006749));
    // The stamp bound: 5 s ahead of the member's own clock, not a millisecond more.
    BOOST_CHECK(PosRoundStampInBound(1005, 1000000));
    BOOST_CHECK(!PosRoundStampInBound(1006, 1000999));
    BOOST_CHECK(PosRoundStampInBound(1006, 1001000));
    BOOST_CHECK(PosRoundStampInBound(850, 1000000)); // behind the clock: no bound here (consensus has the floor)
    // Far into the capped rounds.
    const int64_t at = s.origin_ms + (s.StartUs(1000) + 1) / 1000 + 1;
    BOOST_CHECK_EQUAL(s.At(at).round, 1000u);
    BOOST_CHECK(s.At(at).step == St::PROPOSE);

    // The engine: the round follows the clock; it never goes back within a run.
    Fixture f;
    FakeEnv env;
    PosRoundEnv::Parent p;
    p.hash = f.parent;
    p.height = f.height - 1;
    p.origin_ms = 1000000;
    p.window_ms = 6750;
    env.tip = p;
    env.committees[f.parent] = f.committee;
    PosRoundEngine engine(env);
    env.now = 999000;
    engine.FollowTip();
    BOOST_CHECK(engine.Position()->step == St::BEFORE);
    env.now = 1011470 + 6000;
    BOOST_CHECK_EQUAL(engine.Position()->round, 1u);
    BOOST_CHECK(engine.ActingPosition());
    engine.NoteActed(1);
    // A clock that steps back into round 0: the member waits, it does not act.
    env.now = 1005000;
    BOOST_CHECK_EQUAL(engine.Position()->round, 0u);
    BOOST_CHECK(!engine.ActingPosition());
    env.now = 1011470 + 12000;
    BOOST_CHECK_EQUAL(engine.ActingPosition()->round, 2u);
    // The guard is per (height, parent): another parent starts afresh.
    p.hash = H(0x46);
    env.committees[p.hash] = f.committee;
    env.tip = p;
    engine.FollowTip();
    env.now = 1005000;
    BOOST_CHECK(engine.ActingPosition());
    // The window reads the clock's round: rounds above current + 1 are dropped.
    p.hash = f.parent;
    env.tip = p;
    engine.FollowTip();
    env.now = 1011470 + 6000; // round 1
    BOOST_CHECK(engine.OnVote(f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 0), 1, true) == V::DROP);
    BOOST_CHECK(engine.OnVote(f.Vote(PosVoteKind::PREVOTE, 2, H(0x81), 0), 1, true) == V::FILED);
}

// Nominations at the engine: only the working parent's current round, checked
// in order with failures on the votes' budget; one per proposer per round, a
// second different one voids it and is relayed once with the first; the member
// takes the best one received before the propose step ended; a polka proof the
// engine assembles from its prevotes is one a nomination may carry; catch-up
// asks and serves kind 4.
BOOST_AUTO_TEST_CASE(round_engine_nominations)
{
    Fixture f;
    FakeEnv env;
    env.Attach(f.parent, f.height, f.committee);
    env.peers = {3, 4};
    env.seed = H(0x61);
    auto key = [](unsigned char b) {
        CKey k;
        std::vector<unsigned char> sk(32, b);
        k.Set(sk.begin(), sk.end(), true);
        return k;
    };
    // Stakers: whole-stake keys, so each is a round proposer in most rounds.
    std::vector<CKey> stakers;
    for (unsigned char b = 0x31; b <= 0x3a; ++b) stakers.push_back(key(b));
    auto score = [&](const CKey& k, uint32_t r) {
        const std::vector<unsigned char> proof = *VrfProve(k, PosRoundVrfAlpha(env.seed, r));
        return PosRoundProposerScore(*VrfProofToHash(proof), 1000, 1000 * stakers.size());
    };
    // A round R >= 2 with at least two eligible stakers.
    uint32_t R = 2;
    std::vector<CKey> eligible;
    for (;; ++R) {
        eligible.clear();
        for (const CKey& k : stakers) {
            if (PosRoundProposerEligible(score(k, R))) eligible.push_back(k);
        }
        if (eligible.size() >= 2) break;
    }
    for (const CKey& k : stakers) env.stake[k.GetPubKey()] = 1000;
    // The clock in round R's propose step.
    PosRoundSchedule sched;
    sched.origin_ms = env.now;
    sched.window_us = 6750000;
    env.tip->origin_ms = env.now;
    env.tip->window_ms = 6750;
    env.now = sched.origin_ms + sched.StartUs(R) / 1000 + 10;
    PosRoundEngine e(env);
    e.FollowTip();
    BOOST_REQUIRE_EQUAL(e.CurrentRound(f.height, f.parent), R);
    auto nominate = [&](const CKey& k, uint32_t round, const uint256& block, int32_t vr,
                        std::optional<std::pair<std::vector<unsigned char>, std::vector<unsigned char>>> proof = std::nullopt) {
        PosNomination n;
        n.height = f.height;
        n.parent = f.parent;
        n.round = round;
        n.block = block;
        n.vr = vr;
        if (proof) {
            n.polka_agg = proof->first;
            n.polka_bitfield = proof->second;
        }
        n.staker = k.GetPubKey();
        n.vrf_proof = *VrfProve(k, PosRoundVrfAlpha(env.seed, round));
        BOOST_REQUIRE(k.Sign(n.Digest(f.genesis), n.sig));
        return n;
    };
    const CKey& a = eligible[0];
    const CKey& b = eligible[1];
    const PosNomination na = nominate(a, R, H(0x81), -1);
    BOOST_CHECK(e.OnNomination(na, 3, true) == V::FILED);
    BOOST_REQUIRE_EQUAL(env.noms_sent.size(), 1u);
    BOOST_CHECK_EQUAL(env.noms_sent[0].second, 3);
    BOOST_CHECK(e.OnNomination(na, 4, true) == V::DUPLICATE);
    // Another round, or another parent: dropped.
    BOOST_CHECK(e.OnNomination(nominate(a, R + 1, H(0x81), -1), 3, true) == V::DROP);
    // A bad signature: from a known peer it costs points, from a stranger the connection.
    PosNomination bad = nominate(b, R, H(0x82), -1);
    bad.sig = nominate(b, R, H(0x83), -1).sig;
    BOOST_CHECK(e.OnNomination(bad, 3, true) == V::BAD_SIGNATURE);
    BOOST_CHECK(e.OnNomination(bad, 9, false) == V::DISCONNECT);
    BOOST_CHECK_EQUAL(e.FailedLastSecond(), 2u);
    // The member's choice: the better ranked of a and b.
    const PosNomination nb = nominate(b, R, H(0x82), -1);
    BOOST_CHECK(e.OnNomination(nb, 4, true) == V::FILED);
    const bool a_first = PosRoundRanksBefore(score(a, R), a.GetPubKey(), score(b, R), b.GetPubKey());
    BOOST_CHECK(e.BestNomination(R)->block == (a_first ? H(0x81) : H(0x82)));
    // The better one nominates again, differently: void; the pair relayed once.
    const CKey& better = a_first ? a : b;
    const size_t sent = env.noms_sent.size();
    BOOST_CHECK(e.OnNomination(nominate(better, R, H(0x85), -1), 3, true) == V::EVIDENCE);
    BOOST_CHECK_EQUAL(env.noms_sent.size(), sent + 2);
    BOOST_CHECK(e.BestNomination(R)->block == (a_first ? H(0x82) : H(0x81)));
    // Received after the propose step ended: it does not count.
    env.now = sched.origin_ms + sched.StartUs(R) / 1000 + 2 * sched.StepUs(R) / 1000 + 1;
    for (size_t i = 2; i < eligible.size(); ++i) e.OnNomination(nominate(eligible[i], R, H(0x90 + i), -1), 3, true);
    BOOST_CHECK(e.BestNomination(R)->block == (a_first ? H(0x82) : H(0x81)));
    // Catch-up: kind 4 is answered with the nominations held, and served.
    const auto inv = e.AnswerQuery(PosRoundQuery{f.height, f.parent, R, 4}, 7);
    BOOST_REQUIRE(inv);
    BOOST_CHECK(inv->hashes.size() >= 3u);
    e.Serve({na.Id()}, 7);
    BOOST_REQUIRE_EQUAL(env.noms_to.size(), 1u);
    BOOST_CHECK(env.noms_to[0].first == 7 && env.noms_to[0].second.Id() == na.Id());
    // A polka of round R - 1 (members 0 and 1, six seats) filed as prevotes: its
    // proof, assembled by the engine, carries a nomination that another engine
    // checks and files.
    for (uint16_t m : {0, 1}) BOOST_CHECK(e.OnVote(f.Vote(PosVoteKind::PREVOTE, R - 1, H(0x88), m), 3, true) == V::FILED);
    BOOST_CHECK(!e.PolkaProof(R - 1, H(0x89)));
    const auto proof = e.PolkaProof(R - 1, H(0x88));
    BOOST_REQUIRE(proof);
    env.now = sched.origin_ms + sched.StartUs(R) / 1000 + 10;
    FakeEnv env2 = env;
    PosRoundEngine e2(env2);
    e2.FollowTip();
    const CKey& other = a_first ? b : a;
    BOOST_CHECK(e2.OnNomination(nominate(other, R, H(0x88), (int32_t)(R - 1), proof), 3, true) == V::FILED);
    // Refused before any cryptography (a proof one seat short, a key that is no
    // staker): 10 points, nothing spent. Refused by a verification (the round
    // VRF of another round, an aggregate over another block): a failed
    // verification, which cuts a stranger and counts against the budget.
    const size_t failed = e2.FailedLastSecond();
    const auto short_proof = std::make_pair(proof->first, std::vector<unsigned char>{0x02});
    BOOST_CHECK(e2.OnNomination(nominate(better, R, H(0x88), (int32_t)(R - 1), short_proof), 3, true) == V::PENALIZE);
    BOOST_CHECK(e2.OnNomination(nominate(key(0x77), R, H(0x88), -1), 9, false) == V::PENALIZE);
    BOOST_CHECK_EQUAL(e2.FailedLastSecond(), failed);
    PosNomination wrong_vrf = nominate(better, R, H(0x8a), -1);
    wrong_vrf.vrf_proof = nominate(better, R + 1, H(0x8a), -1).vrf_proof;
    BOOST_CHECK(e2.OnNomination(wrong_vrf, 9, false) == V::DISCONNECT);
    BOOST_CHECK(e2.OnNomination(wrong_vrf, 3, true) == V::BAD_SIGNATURE);
    const auto other_block = e.PolkaProof(R - 1, H(0x88));
    BOOST_CHECK(e2.OnNomination(nominate(better, R, H(0x8b), (int32_t)(R - 1), other_block), 3, true) == V::BAD_SIGNATURE);
    BOOST_CHECK_EQUAL(e2.FailedLastSecond(), failed + 3);
}

// A spent budget queues a nomination (ruling 2): verified when the budget
// frees inside its propose step, and counted; discarded unverified when the
// step ends first, never counted late.
BOOST_AUTO_TEST_CASE(round_engine_nominations_wait_for_the_budget)
{
    for (const bool frees_in_time : {true, false}) {
        Fixture f;
        FakeEnv env;
        env.Attach(f.parent, f.height, f.committee);
        env.seed = H(0x61);
        CKey k;
        std::vector<unsigned char> sk(32, 0x31);
        k.Set(sk.begin(), sk.end(), true);
        env.stake[k.GetPubKey()] = 1000;
        uint32_t R = 2;
        for (;; ++R) {
            const std::vector<unsigned char> proof = *VrfProve(k, PosRoundVrfAlpha(env.seed, R));
            if (PosRoundProposerEligible(PosRoundProposerScore(*VrfProofToHash(proof), 1000, 1000))) break;
        }
        PosRoundSchedule sched;
        sched.origin_ms = env.now;
        sched.window_us = 6750000;
        env.tip->origin_ms = env.now;
        env.tip->window_ms = 6750;
        env.now = sched.origin_ms + sched.StartUs(R) / 1000 + 10;
        PosRoundEngine e(env);
        e.FollowTip();
        // Known peers' bad votes spend the budget.
        PosVote forged = f.Vote(PosVoteKind::PREVOTE, R, H(0x81), 0);
        forged.sig = f.Vote(PosVoteKind::PREVOTE, R, H(0x82), 0).sig;
        SpendBudget(forged, [&](const PosVote& v, int64_t peer, int64_t addr) { e.OnVote(v, peer, true, addr); });
        PosNomination n;
        n.height = f.height;
        n.parent = f.parent;
        n.round = R;
        n.block = H(0x81);
        n.staker = k.GetPubKey();
        n.vrf_proof = *VrfProve(k, PosRoundVrfAlpha(env.seed, R));
        BOOST_REQUIRE(k.Sign(n.Digest(f.genesis), n.sig));
        BOOST_CHECK(e.OnNomination(n, 3, true) == V::QUEUED);
        BOOST_CHECK(!e.BestNomination(R));
        if (frees_in_time) {
            env.steady += 1001; // the budget frees; the clock is still in R's propose step
            env.now += 1001;
        } else {
            env.now += 2 * sched.StepUs(R) / 1000; // the propose step ends first
            env.steady += 1001;
        }
        e.Tick();
        BOOST_CHECK_EQUAL(e.BestNomination(R).has_value(), frees_in_time);
        BOOST_CHECK_EQUAL(env.noms_sent.size(), frees_in_time ? 1u : 0u);
        BOOST_CHECK_EQUAL(e.GetStats().waiting, 0u);
    }
}

// R3 (RV125 Q1b the other way): strangers spend at most half of the 200 a
// second, so a flood of strangers, a new one every 2 ms for 20 s, never makes
// a known peer's vote wait; only known peers' own failures filling the rest do.
BOOST_AUTO_TEST_CASE(round_admission_strangers_cannot_starve_known_peers)
{
    Fixture f;
    PosVote forged = f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 0);
    forged.sig = f.Vote(PosVoteKind::PREVOTE, 3, H(0x82), 0).sig;
    int64_t t = 7000000;
    int64_t stranger = 100000;
    uint16_t member = 0;
    for (int ms = 0; ms < 20000; ms += 2, t += 2) {
        f.book.Admit(forged, stranger++, false, false, t);
        if (ms % 4000 == 1000 && member < 5) {
            BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), member), 7, true, false, t) == V::FILED);
            ++member;
        }
    }
    BOOST_CHECK(f.book.FailedLastSecond(t) <= PosRoundBook::FAILED_STRANGERS_PER_SECOND);
    BOOST_CHECK_EQUAL(member, 5);
    // Known peers' failures fill the rest: then a known vote waits.
    Fixture g;
    t = 8000000;
    for (int64_t p = 0; p < 1000; ++p) g.book.Admit(forged, 200000 + p, false, false, t);
    for (int64_t a = 0; a < 10; ++a) {
        for (int i = 0; i < 10; ++i) g.book.Admit(forged, 300000 + a, true, false, t, /*addr=*/a);
    }
    BOOST_CHECK_EQUAL(g.book.FailedLastSecond(t), 200u);
    BOOST_CHECK(g.book.Admit(g.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 1), 7, true, false, t) == V::QUEUED);
}

// R4 (RV125 Q6 the other way): the queue is fair per address. One address
// over 16 connections queues no more than one peer's bound; when the queue is
// full a newcomer takes the place of the longest address's last vote.
BOOST_AUTO_TEST_CASE(round_admission_queue_fair_per_address)
{
    Fixture f;
    PosVote forged = f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 0);
    forged.sig = f.Vote(PosVoteKind::PREVOTE, 3, H(0x82), 0).sig;
    const int64_t t = 9000000;
    // Spend the budget with known failures (strangers alone cannot).
    for (int64_t a = 0; a < 20; ++a) {
        for (int i = 0; i < 10; ++i) f.book.Admit(forged, 400000 + a, true, false, t, 1000 + a);
    }
    auto junk = [&](uint64_t i) {
        PosVote v = f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 4);
        v.block = ArithToUint256(arith_uint256(i + 1));
        return v;
    };
    uint64_t n = 0;
    size_t queued = 0;
    for (int64_t conn = 0; conn < 16; ++conn) {
        for (size_t i = 0; i < PosRoundBook::WAITING_PER_PEER; ++i) queued += f.book.Admit(junk(n++), 500 + conn, true, false, t, /*addr=*/66) == V::QUEUED;
    }
    BOOST_CHECK_EQUAL(queued, PosRoundBook::WAITING_PER_PEER);
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 2), 7, true, false, t, /*addr=*/7) == V::QUEUED);
    // Full: sixteen addresses with a full share each.
    for (int64_t a = 1; a < 16; ++a) {
        for (size_t i = 0; i < PosRoundBook::WAITING_PER_PEER; ++i) f.book.Admit(junk(n++), 600 + a, true, false, t, 100 + a);
    }
    BOOST_CHECK(f.book.WaitingCount() <= PosRoundBook::WAITING_TOTAL);
    const size_t full = f.book.WaitingCount();
    BOOST_CHECK_EQUAL(full, PosRoundBook::WAITING_TOTAL);
    f.book.TakeDiscarded();
    // A newcomer takes the longest address's last place.
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 3), 8, true, false, t, /*addr=*/8) == V::QUEUED);
    BOOST_CHECK_EQUAL(f.book.WaitingCount(), full);
    BOOST_CHECK_EQUAL(f.book.TakeDiscarded().size(), 1u);
    // Again: still from a longest address, never the newcomer's own short one.
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 1), 8, true, false, t, /*addr=*/8) == V::QUEUED);
    BOOST_CHECK_EQUAL(f.book.WaitingCount(), full);
    const auto evicted = f.book.TakeDiscarded();
    BOOST_REQUIRE_EQUAL(evicted.size(), 1u);
    BOOST_CHECK(evicted[0].addr != 8);
}

// R6 (RV125 Q5 the other way): a local or non-routable address is no address:
// its peers share nothing, are demoted nothing; IPv6 is keyed by its /64.
BOOST_AUTO_TEST_CASE(round_address_keys)
{
    auto key = [](const std::string& ip) {
        CNetAddr a;
        BOOST_REQUIRE(LookupHost(ip, a, false));
        return PosRoundAddressKey(a);
    };
    BOOST_CHECK(!key("127.0.0.1"));
    BOOST_CHECK(!key("10.1.2.3"));
    BOOST_CHECK(!key("::1"));
    BOOST_CHECK(*key("8.8.8.8") == "8.8.8.8");
    BOOST_CHECK(*key("2001:4860:4860:1:aaaa::1") == *key("2001:4860:4860:1:bbbb::2"));
    BOOST_CHECK(*key("2001:4860:4860:1::1") != *key("2001:4860:4860:2::1"));
    // Peers keyed by their connection share no failure share: ten bad
    // signatures on one connection leave another one's honest vote verified.
    Fixture f;
    PosVote forged = f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 0);
    forged.sig = f.Vote(PosVoteKind::PREVOTE, 3, H(0x82), 0).sig;
    for (int i = 0; i < 10; ++i) f.book.Admit(forged, 70, true, false, 100, /*addr=*/-1);
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 1), 71, true, false, 100, /*addr=*/-1) == V::FILED);
}

// The round window at the top of the round numbers: current = 2^32 - 1.
BOOST_AUTO_TEST_CASE(round_window_at_the_top)
{
    Fixture f;
    f.current = std::numeric_limits<uint32_t>::max();
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PREVOTE, std::numeric_limits<uint32_t>::max(), H(0x81), 0), 1, true, false, 100) == V::FILED);
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PREVOTE, std::numeric_limits<uint32_t>::max() - 1, H(0x81), 1), 1, true, false, 100) == V::FILED);
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PREVOTE, std::numeric_limits<uint32_t>::max() - 2, H(0x81), 2), 1, true, false, 100) == V::DROP);
}

// R5: a fetched vote that queues and is then discarded with its peer opens its
// query again: a second peer holding the vote is asked, and the vote is filed.
BOOST_AUTO_TEST_CASE(round_engine_discarded_fetch_reopens_its_query)
{
    Fixture f;
    f.current = 0;
    Net net;
    for (int i = 0; i < 3; ++i) net.Add().env.Attach(f.parent, f.height, f.committee);
    net.Link(0, 1);
    net.Link(0, 2);
    for (int i = 1; i < 3; ++i) {
        net.nodes[i]->engine->FollowTip();
        Fill(f, *net.nodes[i]->engine);
        net.nodes[i]->env.sent.clear();
    }
    PosRoundEngine& e = *net.nodes[0]->engine;
    net.nodes[0]->env.peers = {1};
    e.FollowTip();
    e.Tick();
    BOOST_REQUIRE(!net.nodes[0]->env.asked.empty());
    const PosRoundQuery q = net.nodes[0]->env.asked[0].second;
    net.nodes[0]->env.asked.clear();
    BOOST_REQUIRE(e.OnInventory(*net.nodes[1]->engine->AnswerQuery(q, 0), 1));
    net.nodes[0]->env.fetched.clear();
    // Known peers' failures spend the budget; peer 1's fetched votes queue.
    PosVote forged = f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 0);
    forged.sig = f.Vote(PosVoteKind::PREVOTE, 0, H(0x82), 0).sig;
    for (int64_t a = 0; a < 20; ++a) {
        for (int i = 0; i < 10; ++i) e.OnVote(forged, 900 + a, true, 2000 + a);
    }
    for (const PosVote& v : net.nodes[1]->engine->Serve(net.nodes[1]->engine->AnswerQuery(q, 5)->hashes, 0)) {
        BOOST_CHECK(e.OnVote(v, 1, true) == V::QUEUED);
    }
    // Peer 1 leaves before its votes are verified: the query opens again and
    // goes to peer 2, which serves them.
    net.nodes[0]->env.peers = {1, 2};
    net.Unlink(1);
    BOOST_CHECK_EQUAL(e.GetStats().waiting, 0u);
    BOOST_CHECK(e.GetStats().queries_pending >= 1u);
    net.Run(1500);
    BOOST_CHECK_EQUAL(net.Held(0, (PosVoteKind)q.kind), 5u);
}

// R8: the bounds not pinned elsewhere, each at its edge.
BOOST_AUTO_TEST_CASE(round_bounds_pinned)
{
    // DEFERRED_PER_PEER: a peer's deferred requests stop at the bound.
    PosRoundServeBudget d;
    std::vector<uint256> many;
    for (uint64_t i = 0; i < 3 * 2048; ++i) many.push_back(ArithToUint256(arith_uint256(i + 1)));
    d.Defer(1, many);
    BOOST_CHECK_EQUAL(d.Deferred(1), 2048u); // 4 x 512, written out
    // MSGS_PER_SECOND: 2,000 messages a second overall, from any number of peers.
    PosRoundServeBudget m;
    size_t sent = 0;
    for (int64_t p = 0; p < 10; ++p) {
        for (int i = 0; i < 400; ++i) sent += m.TakeMessage(p, 10, 5000);
    }
    BOOST_CHECK_EQUAL(sent, PosRoundServeBudget::MSGS_PER_SECOND);

    // QUERY_TIMEOUT_MS and FETCH_TIMEOUT_MS, and the fetches' bound by construction.
    Fixture f;
    f.current = 0;
    FakeEnv env;
    env.Attach(f.parent, f.height, f.committee);
    env.peers = {1};
    PosRoundEngine e(env);
    e.FollowTip();
    e.Tick();
    BOOST_REQUIRE_EQUAL(env.asked.size(), 1u);
    // A silent peer: its query is freed at QUERY_TIMEOUT_MS, not before.
    env.steady += 4900; // the timeout is 5 s, written out
    e.Tick();
    BOOST_CHECK_EQUAL(e.GetStats().queries_out, 1u);
    env.steady += 200;
    e.Tick();
    BOOST_CHECK_EQUAL(env.asked.size(), 2u); // freed, and the peer asked the next query
    // An answer of 512 unknown hashes: fetched; given up at FETCH_TIMEOUT_MS.
    PosRoundInventory junk;
    junk.query = env.asked[1].second;
    for (uint64_t i = 0; i < POS_ROUND_MAX_HASHES; ++i) junk.hashes.push_back(ArithToUint256(arith_uint256(1000 + i)));
    BOOST_REQUIRE(e.OnInventory(junk, 1));
    BOOST_CHECK_EQUAL(e.GetStats().fetches, POS_ROUND_MAX_HASHES);
    env.steady += 4900; // the timeout is 5 s, written out
    e.Tick();
    BOOST_CHECK_EQUAL(e.GetStats().fetches, POS_ROUND_MAX_HASHES);
    env.steady += 200;
    e.Tick();
    BOOST_CHECK_EQUAL(e.GetStats().fetches, 0u);
    // TICK_MS: a tick inside the last one's interval does nothing.
    env.peers = {1, 2};
    const size_t asks = env.asked.size();
    env.steady += 50; // the tick is 100 ms, written out
    e.Tick();
    BOOST_CHECK_EQUAL(env.asked.size(), asks);
    env.steady += 100;
    e.Tick();
    BOOST_CHECK(env.asked.size() > asks);
}

// RECENT_MS: the queue serves peers with a valid message in the last 10
// minutes first, and only those.
BOOST_AUTO_TEST_CASE(round_queue_recent_first)
{
    for (const int64_t gap_ms : {5 * 60 * 1000, 11 * 60 * 1000}) {
        Fixture f;
        f.current = 0;
        FakeEnv env;
        env.Attach(f.parent, f.height, f.committee);
        env.tip->window_ms = 3600 * 1000; // still round 0 after 11 minutes
        PosRoundEngine e(env);
        e.FollowTip();
        BOOST_CHECK(e.OnVote(f.Vote(PosVoteKind::PRECOMMIT, 0, H(0x81), 0), 9, true) == V::FILED); // peer 9 is valid now
        env.steady += gap_ms;
        env.now += gap_ms;
        e.Tick();
        PosVote forged = f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 0);
        forged.sig = f.Vote(PosVoteKind::PREVOTE, 0, H(0x82), 0).sig;
        for (int64_t a = 0; a < 20; ++a) {
            for (int i = 0; i < 10; ++i) e.OnVote(forged, 900 + a, true, 2000 + a);
        }
        BOOST_CHECK(e.OnVote(f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 1), 5, true) == V::QUEUED);
        BOOST_CHECK(e.OnVote(f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 2), 9, true) == V::QUEUED);
        env.sent.clear();
        env.steady += 1001;
        e.Tick();
        BOOST_REQUIRE_EQUAL(env.sent.size(), 2u);
        // Within 10 minutes peer 9 is recent and goes first; after, the order is by peer.
        BOOST_CHECK_EQUAL(env.sent[0].second, gap_ms < 10 * 60 * 1000 ? 9 : 5); // 10 minutes, written out
    }
}

// NOMS_WAITING_PER_ROUND and NOMS_WAITING_BYTES: the nomination queue's bounds.
BOOST_AUTO_TEST_CASE(round_nomination_queue_bounds)
{
    for (const bool big : {false, true}) {
        Fixture f;
        FakeEnv env;
        env.Attach(f.parent, f.height, f.committee);
        env.seed = H(0x61);
        CKey k;
        std::vector<unsigned char> sk(32, 0x31);
        k.Set(sk.begin(), sk.end(), true);
        env.stake[k.GetPubKey()] = 1000;
        env.tip->origin_ms = env.now;
        env.tip->window_ms = 6750;
        PosRoundSchedule sched;
        sched.origin_ms = env.now;
        sched.window_us = 6750000;
        env.now = sched.origin_ms + sched.StartUs(2) / 1000 + 10;
        PosRoundEngine e(env);
        e.FollowTip();
        PosVote forged = f.Vote(PosVoteKind::PREVOTE, 2, H(0x81), 0);
        forged.sig = f.Vote(PosVoteKind::PREVOTE, 2, H(0x82), 0).sig;
        for (int64_t a = 0; a < 20; ++a) {
            for (int i = 0; i < 10; ++i) e.OnVote(forged, 900 + a, true, 2000 + a);
        }
        size_t queued = 0;
        for (uint64_t i = 0; i < 20; ++i) {
            PosNomination n;
            n.height = f.height;
            n.parent = f.parent;
            n.round = 2;
            n.block = ArithToUint256(arith_uint256(i + 1));
            if (big) n.body.assign(900000, 0x5a); // about 0.9 MB each: four fit in 4 MB
            n.staker = k.GetPubKey();
            n.vrf_proof = *VrfProve(k, PosRoundVrfAlpha(env.seed, 2));
            BOOST_REQUIRE(k.Sign(n.Digest(f.genesis), n.sig));
            queued += e.OnNomination(n, 3, true) == V::QUEUED;
        }
        // Small ones stop at the count; full-size ones at the bytes (4 of about 1 MB).
        BOOST_CHECK_EQUAL(queued, big ? 4u : 16u); // 4 MB of 0.9 MB bodies; 16 a round (written out)
    }
}

// C1: rounds never go back across a restart. The engine attaching a parent
// takes its floor from the record; with the clock a round behind it, the member
// does not act until the clock reaches the recorded round.
BOOST_AUTO_TEST_CASE(round_floor_from_the_record)
{
    Fixture f;
    FakeEnv env;
    env.Attach(f.parent, f.height, f.committee);
    env.tip->window_ms = 6750;
    PosRoundSchedule sched;
    sched.origin_ms = env.now;
    sched.window_us = 6750000;
    env.recorded[{f.height, f.parent}] = 2; // a precommit of round 2 before the restart
    env.now = sched.origin_ms + sched.StartUs(1) / 1000 + 10; // the clock in round 1
    PosRoundEngine e(env); // a fresh start
    e.FollowTip();
    BOOST_CHECK_EQUAL(e.Position()->round, 1u);
    BOOST_CHECK(!e.ActingPosition());
    env.now = sched.origin_ms + sched.StartUs(2) / 1000 + 10;
    BOOST_REQUIRE(e.ActingPosition());
    BOOST_CHECK_EQUAL(e.ActingPosition()->round, 2u);
    // Nothing recorded at another parent: no floor there.
    env.Attach(H(0x46), f.height, f.committee);
    env.tip->window_ms = 6750;
    env.tip->origin_ms = sched.origin_ms;
    env.now = sched.origin_ms + sched.StartUs(1) / 1000 + 10;
    e.FollowTip();
    BOOST_CHECK(e.ActingPosition());
}

// C3: round 0's window is the chain's at round heights; a local option moves it
// only on a custom chain, where it is that chain's configuration.
BOOST_AUTO_TEST_CASE(round_window_is_the_chains)
{
    for (const char* net : {"test", "sequentia"}) {
        BOOST_CHECK_EQUAL(PosRoundWindowMsFor(net, 1050, 250), PosRoundWindowMsFor(net, 6750, 250));
        BOOST_CHECK_EQUAL(PosRoundWindowMsFor(net, 1050, 250), 6750);
        BOOST_CHECK_EQUAL(PosRoundWindowMsFor(net, 0, 20), 1000);
    }
    BOOST_CHECK_EQUAL(PosRoundWindowMsFor("elementsregtest", 0, 250), 6750);
    BOOST_CHECK_EQUAL(PosRoundWindowMsFor("elementsregtest", 1050, 250), 1050);
}

// C2: one quorum function. At one seat a polka is that seat's prevote, and a
// nomination's polka proof of one seat checks.
BOOST_AUTO_TEST_CASE(round_quorum_at_one_seat)
{
    BOOST_CHECK_EQUAL(PosPublicQuorum(1), 1);
    Fixture f;
    PosRoundCommitteeView one;
    one.bls = {f.committee.bls[0]};
    one.seats = {1};
    f.committee = one;
    FakeEnv env;
    env.Attach(f.parent, f.height, one);
    PosRoundEngine e(env);
    e.FollowTip();
    BOOST_CHECK(e.OnVote(f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 0), 3, true) == V::FILED);
    BOOST_CHECK(e.PolkaProof(0, H(0x81)).has_value());
}

// G6 (RV130 q1c): a peer with a valid message in the last minute is verified
// without waiting for either half of the budget, which strangers and known
// addresses together have spent; its first failure ends that.
BOOST_AUTO_TEST_CASE(round_recent_peer_is_not_starved)
{
    Fixture f;
    f.current = 0;
    FakeEnv env;
    env.Attach(f.parent, f.height, f.committee);
    PosRoundEngine e(env);
    e.FollowTip();
    BOOST_CHECK(e.OnVote(f.Vote(PosVoteKind::PRECOMMIT, 0, H(0x81), 0), 7, true, 70) == V::FILED); // peer 7: valid now
    PosVote forged = f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 0);
    forged.sig = f.Vote(PosVoteKind::PREVOTE, 0, H(0x82), 0).sig;
    for (int64_t p = 0; p < 300; ++p) e.OnVote(forged, 100000 + p, false);           // strangers: their half
    for (int64_t a = 0; a < 100; ++a) e.OnVote(forged, 200000 + a, true, 3000 + a);  // 100 known addresses, once each
    BOOST_CHECK_EQUAL(e.FailedLastSecond(), 200u);
    BOOST_CHECK(e.OnVote(f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 1), 8, true, 80) == V::QUEUED); // not recent: waits
    BOOST_CHECK(e.OnVote(f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 2), 7, true, 70) == V::FILED);  // recent: at once
    // A failure from the recent peer: counted, and its bypass is over.
    PosVote bad = f.Vote(PosVoteKind::PREVOTE, 0, H(0x83), 3);
    bad.sig = f.Vote(PosVoteKind::PREVOTE, 0, H(0x84), 3).sig;
    BOOST_CHECK(e.OnVote(bad, 7, true, 70) == V::BAD_SIGNATURE);
    BOOST_CHECK(e.OnVote(f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 4), 7, true, 70) == V::QUEUED);
}

// G10 (RV130 L3): on a tie for the longest queue, the place is taken from the
// address whose newest entry is newest, not from one that has been waiting.
BOOST_AUTO_TEST_CASE(round_queue_tie_evicts_the_newest)
{
    Fixture f;
    PosVote forged = f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 0);
    forged.sig = f.Vote(PosVoteKind::PREVOTE, 3, H(0x82), 0).sig;
    int64_t t = 9900000;
    SpendBudget(forged, [&](const PosVote& v, int64_t peer, int64_t addr) { f.book.Admit(v, peer, true, false, t, addr); });
    auto junk = [&](uint64_t i) {
        PosVote v = f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 4);
        v.block = ArithToUint256(arith_uint256(i + 1));
        return v;
    };
    uint64_t n = 0;
    // Sixteen addresses with a full share each, the first filled first.
    for (int64_t a = 0; a < 16; ++a) {
        for (size_t i = 0; i < PosRoundBook::WAITING_PER_PEER; ++i) f.book.Admit(junk(n++), 700 + a, true, false, t + a, 500 + a);
    }
    BOOST_REQUIRE_EQUAL(f.book.WaitingCount(), 4096u);
    f.book.TakeDiscarded();
    BOOST_CHECK(f.book.Admit(f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 1), 9, true, false, t + 100, 999) == V::QUEUED);
    const auto evicted = f.book.TakeDiscarded();
    BOOST_REQUIRE_EQUAL(evicted.size(), 1u);
    BOOST_CHECK_EQUAL(evicted[0].addr, 515); // the last filled, newest entries
}

// G3: a query opens again only once none of its fetches remains: one fetched
// vote of an answer discarded while the rest of that answer is still being
// fetched does not reopen it.
BOOST_AUTO_TEST_CASE(round_reopen_waits_for_the_last_fetch)
{
    Fixture f;
    f.current = 0;
    FakeEnv env;
    env.Attach(f.parent, f.height, f.committee);
    env.peers = {1};
    PosRoundEngine e(env);
    e.FollowTip();
    e.Tick();
    BOOST_REQUIRE_EQUAL(env.asked.size(), 1u);
    const PosRoundQuery q = env.asked[0].second;
    PosRoundInventory inv;
    inv.query = q;
    const PosVote real = f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 1);
    inv.hashes.push_back(real.Id());
    for (uint64_t i = 0; i < 100; ++i) inv.hashes.push_back(ArithToUint256(arith_uint256(5000 + i)));
    BOOST_REQUIRE(e.OnInventory(inv, 1));
    const size_t pending = e.GetStats().queries_pending;
    // The budget spent by known peers; the real vote, fetched, queues; peer 1 leaves.
    PosVote forged = f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 0);
    forged.sig = f.Vote(PosVoteKind::PREVOTE, 0, H(0x82), 0).sig;
    SpendBudget(forged, [&](const PosVote& v, int64_t peer, int64_t addr) { e.OnVote(v, peer, true, addr); });
    // Peer 1's address queues 255 other votes, then the real one, last.
    auto junk = [&](uint64_t i) {
        PosVote v = f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 4);
        v.block = ArithToUint256(arith_uint256(i + 1));
        return v;
    };
    uint64_t n = 0;
    for (int i = 0; i < 255; ++i) e.OnVote(junk(n++), 1, true, 11);
    BOOST_CHECK(e.OnVote(real, 1, true, 11) == V::QUEUED);
    BOOST_CHECK_EQUAL(e.GetStats().fetches, 100u);
    // The queue filled with shorter queues of other addresses.
    for (int64_t a = 0; a < 15; ++a) {
        for (int i = 0; i < 255; ++i) e.OnVote(junk(n++), 40 + a, true, 400 + a);
    }
    for (int i = 0; e.GetStats().waiting < 4096 && i < 100; ++i) e.OnVote(junk(n++), 60, true, 600);
    BOOST_REQUIRE_EQUAL(e.GetStats().waiting, 4096u);
    // A newcomer takes the longest address's last place: the real fetched
    // vote. Its answer's 100 other fetches still live: the query stays shut.
    BOOST_CHECK(e.OnVote(junk(n++), 70, true, 700) == V::QUEUED);
    BOOST_CHECK_EQUAL(e.GetStats().fetches, 100u);
    BOOST_CHECK_EQUAL(e.GetStats().queries_pending, pending);
    // Once those are given up too (peer 1 leaves), the query opens again.
    e.ForgetPeer(1);
    BOOST_CHECK_EQUAL(e.GetStats().fetches, 0u);
    BOOST_CHECK_EQUAL(e.GetStats().queries_pending, pending + 1);
}

// §8's stop (A.47): the later of the boundary after the round the condition
// was first seen in and the end of the second round joined, joining counted
// from the daemon's first answer after the entry; no answer after the entry,
// no stop and no escape signature.
BOOST_AUTO_TEST_CASE(round_escape_stop_from_entry)
{
    PosRoundSchedule s;
    s.origin_ms = 1000000;
    s.window_us = 6750000;
    s.step0_us = 2360000;
    auto stop = [&](int64_t entered, std::optional<int64_t> answer, std::optional<uint32_t> seen) {
        std::optional<PosDaemonAnswer> a;
        if (answer) a = PosDaemonAnswer{*answer, *answer}; // asked and arrived at once
        return PosRoundEscapeStopFrom(s, entered, a, seen);
    };
    using O = std::optional<uint64_t>;
    // Entered long before; the condition arrives in round 7: the next boundary.
    BOOST_CHECK(stop(900000, 900500, 7u) == O(8u));
    BOOST_CHECK(stop(900000, 900500, 0u) == O(2u)); // seen in round 0, entered before E: rounds 0 and 1
    // Not seen: no stop.
    BOOST_CHECK(stop(900000, 900500, std::nullopt) == std::nullopt);
    // The daemon has not answered since the entry (a tip cached from before
    // it, or never): no stop, whatever the cached view says.
    BOOST_CHECK(stop(1000000, std::nullopt, 0u) == std::nullopt);
    BOOST_CHECK(stop(1000000, 999000, 0u) == std::nullopt);  // an answer from before the entry
    BOOST_CHECK(stop(1000000, 1000000, 0u) == std::nullopt); // not after it
    // Joining from the answer: before round 0's edge, rounds 0 and 1; between
    // the edge and the round's end, rounds 1 and 2.
    BOOST_CHECK(stop(990000, 1000000, 0u) == O(2u));
    BOOST_CHECK(stop(990000, 1006749, 0u) == O(2u));
    BOOST_CHECK(stop(990000, 1006750, 0u) == O(3u));
    BOOST_CHECK(stop(990000, 1011469, 0u) == O(3u));
    // Round 1 (11.47 s to 23.27 s): its edge is the propose midpoint, 14.42 s.
    BOOST_CHECK_EQUAL(s.NominateAtMs(1), 1014420);
    BOOST_CHECK(stop(1011000, 1014419, 1u) == O(3u));
    BOOST_CHECK(stop(1011000, 1014420, 1u) == O(4u));
    // A restart with a stale cached view: entered in round 1 before its edge;
    // the first fresh answer, at 1014000, still says no; the condition is seen
    // in round 2 once corrected. Two joined rounds from the answer: 1 and 2.
    BOOST_CHECK(stop(1012000, 1014000, 2u) == O(3u));
    // ... and had the correction come in round 4, past the joined rounds: the
    // next boundary after it.
    BOOST_CHECK(stop(1012000, 1014000, 4u) == O(5u));
    // A daemon first answering 300 s after an entry in round 1: 301.47 s from E
    // is in round 9 (245.6 s to 315.9 s, edge 263.2 s), past its edge, so the
    // member joins rounds 10 and 11, though the condition was seen in round 9.
    BOOST_CHECK(s.At(1000000 + 301470).round == 9u);
    BOOST_CHECK(stop(1001470, 1001470 + 300000, 9u) == O(12u));
    // A restart in the middle of capped round 12 (from 513.751 s; its edge,
    // the propose midpoint, 30 s in), the daemon answering at once.
    BOOST_CHECK_EQUAL(s.NominateAtMs(12), 1000000 + 513751 + 30000);
    BOOST_CHECK(stop(1000000 + 513751 + 9000, 1000000 + 513751 + 10000, 12u) == O(14u));
    BOOST_CHECK(stop(1000000 + 513751 + 39000, 1000000 + 513751 + 40000, 12u) == O(15u));
}

// G2: every sender of a vote that names a block is a source of its body: a
// filed vote, the same bytes from a second peer, and a vote filed later from
// the queue, once the budget allows. A vote refused names nobody.
BOOST_AUTO_TEST_CASE(round_votes_name_body_sources)
{
    Fixture f;
    f.current = 0;
    FakeEnv env;
    env.Attach(f.parent, f.height, f.committee);
    PosRoundEngine e(env);
    e.FollowTip();
    using Src = std::tuple<uint256, uint256, int64_t>;
    const PosVote vote = f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 0);
    BOOST_CHECK(e.OnVote(vote, 7, true, 70) == V::FILED);
    BOOST_REQUIRE_EQUAL(env.sources.size(), 1u);
    BOOST_CHECK(env.sources[0] == Src(H(0x81), f.parent, 7));
    BOOST_CHECK(e.OnVote(vote, 8, true, 80) == V::DUPLICATE); // the duplicate announcer
    BOOST_REQUIRE_EQUAL(env.sources.size(), 2u);
    BOOST_CHECK(env.sources[1] == Src(H(0x81), f.parent, 8));
    // A forged vote names nobody.
    PosVote forged = f.Vote(PosVoteKind::PREVOTE, 0, H(0x82), 1);
    forged.sig = f.Vote(PosVoteKind::PREVOTE, 0, H(0x83), 1).sig;
    BOOST_CHECK(e.OnVote(forged, 9, true, 90) == V::BAD_SIGNATURE);
    BOOST_CHECK_EQUAL(env.sources.size(), 2u);
    // The budget spent: a vote waits, naming nobody yet; filed from the queue,
    // its sender is named.
    SpendBudget(forged, [&](const PosVote& v, int64_t peer, int64_t addr) { e.OnVote(v, peer, true, addr); });
    const size_t before = env.sources.size();
    BOOST_CHECK(e.OnVote(f.Vote(PosVoteKind::PREVOTE, 0, H(0x84), 2), 11, true, 110) == V::QUEUED);
    BOOST_CHECK_EQUAL(env.sources.size(), before);
    env.steady += 1100;
    env.now += 1100;
    e.Tick();
    BOOST_REQUIRE_EQUAL(env.sources.size(), before + 1);
    BOOST_CHECK(env.sources.back() == Src(H(0x84), f.parent, 11));
}

// RV141 M1, KR193 H1: the producer's own-vote sink, built by
// PosRoundOwnVoteSink from the engine's tallies and the schedule. Committee
// 1, 5, 2, 1, 1 seats; quorum 7 here.
namespace {
struct OwnVote {
    Fixture f;
    FakeEnv env;
    std::unique_ptr<PosRoundEngine> e;
    PosRoundSchedule s;
    std::vector<std::string> trace;
    int64_t now{0};
    OwnVote()
    {
        f.current = 0;
        env.Attach(f.parent, f.height, f.committee);
        e = std::make_unique<PosRoundEngine>(env);
        e->FollowTip();
        s.origin_ms = 1000000;
        s.window_us = 6750000;
        s.step0_us = 2360000;
    }
    PosVote Unsigned(PosVoteKind kind, const uint256& block, uint16_t member) const
    {
        PosVote v = f.Vote(kind, 0, block, member);
        v.sig.clear();
        return v;
    }
    PosRoundOwnVoteParts Parts(const PosVote& v)
    {
        PosRoundOwnVoteParts p;
        p.allowed = [this] { trace.push_back("check"); return true; };
        p.sign = [this, v] {
            trace.push_back("sign");
            return std::optional<std::vector<unsigned char>>{f.Vote(v.kind, v.round, v.block, v.member).sig};
        };
        p.record = [this] { trace.push_back("record"); return true; };
        p.withhold = [this] { trace.push_back("withheld"); };
        p.clock = [this] { return now; };
        return p;
    }
    size_t Escapes() const { return e->Votes(0, PosVoteKind::VALVE).size(); }
};
} // namespace

// M3: the edge is read from the schedule at the clock, before the record: a
// prevote past its edge is neither recorded nor sent.
BOOST_AUTO_TEST_CASE(round_own_vote_sink_edge)
{
    OwnVote o;
    PosVote v = o.Unsigned(PosVoteKind::PREVOTE, H(0x81), 3);
    const PosRoundVoteSink sink = PosRoundOwnVoteSink(*o.e, o.s, v, 0, 7, o.Parts(v));
    o.now = 1009110; // the prevote step's edge has passed
    BOOST_CHECK(!PosRoundSignRecordSend(sink));
    BOOST_CHECK(o.trace == (std::vector<std::string>{"check", "sign"}));
    BOOST_CHECK(o.e->Votes(0, PosVoteKind::PREVOTE).empty());
    o.trace.clear();
    o.now = 1007000;
    BOOST_CHECK(PosRoundSignRecordSend(sink));
    BOOST_CHECK(o.trace == (std::vector<std::string>{"check", "sign", "record"}));
    BOOST_CHECK_EQUAL(o.e->Votes(0, PosVoteKind::PREVOTE).size(), 1u);
}

// M4: an escape signature asks the engine for a polka of its round before the
// record: with Q prevote seats held it is neither recorded nor sent.
BOOST_AUTO_TEST_CASE(round_own_vote_sink_polka)
{
    OwnVote o;
    BOOST_CHECK(o.e->OnVote(o.f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 1), 7, true) == V::FILED); // 5 seats
    BOOST_CHECK(o.e->OnVote(o.f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 2), 7, true) == V::FILED); // 7: a polka
    PosVote v = o.Unsigned(PosVoteKind::VALVE, H(0x82), 3);
    const PosRoundVoteSink sink = PosRoundOwnVoteSink(*o.e, o.s, v, 0, 7, o.Parts(v));
    o.now = 1011000; // inside the escape's window
    BOOST_CHECK(!PosRoundSignRecordSend(sink));
    BOOST_CHECK(o.trace == (std::vector<std::string>{"check", "sign"})); // never recorded
    BOOST_CHECK_EQUAL(o.Escapes(), 0u);
}

// M7: the kind is the vote's: an escape signature raises no round floor, a
// prevote does (§4; KR188 H9).
BOOST_AUTO_TEST_CASE(round_own_vote_sink_kind)
{
    OwnVote o;
    o.now = 1011000;
    PosVote esc = o.Unsigned(PosVoteKind::VALVE, H(0x82), 3);
    BOOST_CHECK(PosRoundSignRecordSend(PosRoundOwnVoteSink(*o.e, o.s, esc, 0, 7, o.Parts(esc))));
    BOOST_CHECK_EQUAL(o.Escapes(), 1u);
    BOOST_CHECK(!o.e->HighestActed());
    o.now = 1007000;
    PosVote pv = o.Unsigned(PosVoteKind::PREVOTE, H(0x81), 4);
    BOOST_CHECK(PosRoundSignRecordSend(PosRoundOwnVoteSink(*o.e, o.s, pv, 0, 7, o.Parts(pv))));
    BOOST_REQUIRE(o.e->HighestActed());
    BOOST_CHECK_EQUAL(*o.e->HighestActed(), 0u);
}

// KR193 H1: the Qth prevote admitted from the network after the escape's
// last still_due and before its filing. The filing re-checks under the
// engine's lock: the escape is not filed or relayed, and is marked withheld.
BOOST_AUTO_TEST_CASE(round_own_escape_qth_prevote_at_the_seam)
{
    OwnVote o;
    BOOST_CHECK(o.e->OnVote(o.f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 1), 7, true) == V::FILED); // 5 seats
    BOOST_CHECK(o.e->OnVote(o.f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 0), 7, true) == V::FILED); // 6: Q - 1
    PosVote v = o.Unsigned(PosVoteKind::VALVE, H(0x82), 3);
    PosRoundVoteSink sink = PosRoundOwnVoteSink(*o.e, o.s, v, 0, 7, o.Parts(v));
    o.now = 1011000;
    int asks = 0;
    const auto due = sink.still_due;
    sink.still_due = [&] {
        const bool d = due();
        // After the last ask has answered "due": member 2's prevote (2 seats) arrives.
        if (++asks == 2) BOOST_CHECK(o.e->OnVote(o.f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 2), 8, true) == V::FILED);
        return d;
    };
    const size_t relayed = o.env.sent.size();
    BOOST_CHECK(!PosRoundSignRecordSend(sink));
    BOOST_CHECK_EQUAL(asks, 2);
    BOOST_CHECK(o.trace == (std::vector<std::string>{"check", "sign", "record", "withheld"}));
    BOOST_CHECK_EQUAL(o.Escapes(), 0u);
    BOOST_CHECK_EQUAL(o.env.sent.size(), relayed + 1); // the prevote's relay only
    for (size_t i = relayed; i < o.env.sent.size(); ++i) BOOST_CHECK(o.env.sent[i].first.kind == PosVoteKind::PREVOTE);
    // Without the polka the same escape is filed and relayed.
    OwnVote p;
    BOOST_CHECK(p.e->OnVote(p.f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 1), 7, true) == V::FILED);
    PosVote w = p.Unsigned(PosVoteKind::VALVE, H(0x82), 3);
    p.now = 1011000;
    BOOST_CHECK(PosRoundSignRecordSend(PosRoundOwnVoteSink(*p.e, p.s, w, 0, 7, p.Parts(w))));
    BOOST_CHECK_EQUAL(p.Escapes(), 1u);
}

// KR197 H1 (RV145 L1), KR197's sequence: the budget spent, Q - 1 prevotes
// held, an own escape signature, the Qth prevote, then Tick. An own vote is
// verified and filed at once, never queued: the escape is filed and relayed
// before the polka, and the drain relays it no second time.
BOOST_AUTO_TEST_CASE(round_own_escape_with_the_budget_spent)
{
    OwnVote o;
    BOOST_CHECK(o.e->OnVote(o.f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 1), 7, true) == V::FILED); // 5 seats
    BOOST_CHECK(o.e->OnVote(o.f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 0), 7, true) == V::FILED); // 6: Q - 1
    PosVote forged = o.f.Vote(PosVoteKind::PREVOTE, 0, H(0x83), 4);
    forged.sig = o.f.Vote(PosVoteKind::PREVOTE, 0, H(0x84), 4).sig;
    SpendBudget(forged, [&](const PosVote& v, int64_t peer, int64_t addr) { o.e->OnVote(v, peer, true, addr); });
    // Spent: a peer's vote now waits.
    BOOST_CHECK(o.e->OnVote(o.f.Vote(PosVoteKind::PRECOMMIT, 0, H(0x81), 4), 9, true) == V::QUEUED);
    const auto escapes_sent = [&] {
        size_t n = 0;
        for (const auto& [v, except] : o.env.sent) n += v.kind == PosVoteKind::VALVE;
        return n;
    };
    PosVote esc = o.Unsigned(PosVoteKind::VALVE, H(0x82), 3);
    o.now = 1011000;
    BOOST_CHECK(PosRoundSignRecordSend(PosRoundOwnVoteSink(*o.e, o.s, esc, 0, 7, o.Parts(esc))));
    BOOST_CHECK(o.trace == (std::vector<std::string>{"check", "sign", "record"}));
    BOOST_CHECK_EQUAL(o.Escapes(), 1u);   // filed at once, not queued
    BOOST_CHECK_EQUAL(escapes_sent(), 1u); // and relayed, before any polka
    // The Qth prevote (member 2, two seats), then the drain.
    o.e->OnVote(o.f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 2), 8, true);
    o.env.steady += 1100;
    o.e->Tick();
    BOOST_CHECK(o.e->PolkaHeld(o.f.height, o.f.parent, 0, 7));
    BOOST_CHECK_EQUAL(escapes_sent(), 1u); // nothing of this node's left beside the polka
}

// KR197 H1: an own vote is reported sent only when filed or already held.
// One the book drops (no committee for its parent), or a second own vote in a
// filed slot (evidence), leaves nothing and is marked withheld.
BOOST_AUTO_TEST_CASE(round_own_vote_sent_only_when_filed)
{
    OwnVote o;
    o.now = 1007000;
    PosVote stranger = o.Unsigned(PosVoteKind::PREVOTE, H(0x81), 3);
    stranger.parent = H(0x47); // a parent this node holds no committee for
    BOOST_CHECK(!PosRoundSignRecordSend(PosRoundOwnVoteSink(*o.e, o.s, stranger, 0, 7, o.Parts(stranger))));
    BOOST_CHECK(o.trace == (std::vector<std::string>{"check", "sign", "record", "withheld"}));
    BOOST_CHECK(o.env.sent.empty());
    o.trace.clear();
    o.now = 1011000;
    PosVote a = o.Unsigned(PosVoteKind::VALVE, H(0x82), 3);
    BOOST_CHECK(PosRoundSignRecordSend(PosRoundOwnVoteSink(*o.e, o.s, a, 0, 7, o.Parts(a))));
    const size_t sent = o.env.sent.size();
    o.trace.clear();
    PosVote b = o.Unsigned(PosVoteKind::VALVE, H(0x85), 3); // the same slot, another block
    BOOST_CHECK(!PosRoundSignRecordSend(PosRoundOwnVoteSink(*o.e, o.s, b, 0, 7, o.Parts(b))));
    BOOST_CHECK(o.trace == (std::vector<std::string>{"check", "sign", "record", "withheld"}));
    BOOST_CHECK_EQUAL(o.env.sent.size(), sent); // not relayed, nor the pair
    o.trace.clear();
    // The same vote again is already held: sent.
    PosVote a2 = o.Unsigned(PosVoteKind::VALVE, H(0x82), 3);
    BOOST_CHECK(PosRoundSignRecordSend(PosRoundOwnVoteSink(*o.e, o.s, a2, 0, 7, o.Parts(a2))));
}

// RV145 L1: the working parent moves while an escape at (h, p) is signed. The
// polka check reads the escape's own (h, p); the book holds a committee only
// for the working parent, so the escape at p is dropped, and a dropped own vote
// is reported not sent (and so marked withheld) rather than sent.
BOOST_AUTO_TEST_CASE(round_own_escape_after_the_tip_moved)
{
    OwnVote o;
    BOOST_CHECK(o.e->OnVote(o.f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 1), 7, true) == V::FILED);
    BOOST_CHECK(o.e->OnVote(o.f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 2), 7, true) == V::FILED); // 7: a polka at (h, p)
    PosVote esc = o.f.Vote(PosVoteKind::VALVE, 0, H(0x82), 3);
    // The working parent moves to another block at the same height.
    o.env.Attach(H(0x42), o.f.height, o.f.committee);
    o.e->FollowTip();
    BOOST_REQUIRE(o.e->Working() && o.e->Working()->second == H(0x42));
    BOOST_CHECK(!o.e->PolkaHeld(o.f.height, H(0x42), 0, 7));
    const size_t sent = o.env.sent.size();
    BOOST_CHECK(!o.e->OnOwnEscape(esc, 0, 7));
    BOOST_CHECK_EQUAL(o.env.sent.size(), sent);
}

BOOST_AUTO_TEST_CASE(withheld_recorded_vote_advances_live_round_floor_before_and_after_restart)
{
    Fixture f;
    FakeEnv env;
    PosRoundEnv::Parent p;
    p.hash = f.parent;
    p.height = f.height - 1;
    p.origin_ms = 1000000;
    p.window_ms = 6750;
    env.tip = p;
    env.committees[f.parent] = f.committee;

    PosRoundEngine live_engine(env);
    live_engine.FollowTip();
    const std::optional<PosRoundSchedule> sched_opt = live_engine.Schedule();
    BOOST_REQUIRE(sched_opt.has_value());
    const PosRoundSchedule sched = *sched_opt;

    // Move wall clock into round 3's PREVOTE step and cast an own round-3 PREVOTE whose second still_due
    // check turns false right after durable recording (withholding transmission!).
    int64_t sink_clock = sched.PrevoteStartMs(3) + 50;
    env.now = sink_clock;
    BOOST_REQUIRE(live_engine.Position().has_value());
    BOOST_REQUIRE_EQUAL(live_engine.Position()->round, 3u);

    PosVote v3 = f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 3);
    v3.sig.clear();
    std::vector<std::string> trace;
    int clock_reads = 0;
    PosRoundOwnVoteParts parts;
    parts.allowed = [&] { trace.push_back("check"); return true; };
    parts.sign = [&] {
        trace.push_back("sign");
        return std::optional<std::vector<unsigned char>>{f.Vote(v3.kind, v3.round, v3.block, v3.member).sig};
    };
    parts.record = [&] {
        trace.push_back("record");
        auto& rec = env.recorded[{v3.height, v3.parent}];
        rec = std::max(rec, v3.round);
        return true;
    };
    parts.withhold = [&] { trace.push_back("withheld"); };
    parts.clock = [&] {
        // First still_due read (before record): inside round 3 PREVOTE; second read (after record): past edge -> withheld!
        return (++clock_reads == 1) ? sink_clock : sched.PrecommitStartMs(3) + 10;
    };

    const PosRoundVoteSink sink = PosRoundOwnVoteSink(live_engine, sched, v3, 3, 7, std::move(parts));
    BOOST_CHECK(!PosRoundSignRecordSend(sink));
    BOOST_CHECK(trace == (std::vector<std::string>{"check", "sign", "record", "withheld"}));
    BOOST_CHECK(live_engine.Votes(3, PosVoteKind::PREVOTE).empty());
    BOOST_CHECK(env.sent.empty());

    // Live round floor MUST already be 3 immediately after durable record, even though transmission was withheld!
    BOOST_REQUIRE(live_engine.HighestActed().has_value());
    BOOST_CHECK_EQUAL(*live_engine.HighestActed(), 3u);

    // Backward wall-clock adjustment to round 1: BOTH live engine and a restarted engine reading the same
    // durable record MUST refuse to act in round 1 (ActingPosition() == std::nullopt)!
    env.now = sched.PrevoteStartMs(1) + 50;
    BOOST_REQUIRE(live_engine.Position().has_value());
    BOOST_CHECK_EQUAL(live_engine.Position()->round, 1u);
    BOOST_CHECK(!live_engine.ActingPosition().has_value());

    PosRoundEngine restarted_engine(env);
    restarted_engine.FollowTip();
    BOOST_REQUIRE(restarted_engine.HighestActed().has_value());
    BOOST_CHECK_EQUAL(*restarted_engine.HighestActed(), 3u);
    BOOST_CHECK(!restarted_engine.ActingPosition().has_value());

    // Once wall clock returns to round 3, both live and restarted engines resume acting at round 3.
    env.now = sched.PrevoteStartMs(3) + 100;
    BOOST_REQUIRE(live_engine.ActingPosition().has_value());
    BOOST_CHECK_EQUAL(live_engine.ActingPosition()->round, 3u);
    BOOST_REQUIRE(restarted_engine.ActingPosition().has_value());
    BOOST_CHECK_EQUAL(restarted_engine.ActingPosition()->round, 3u);
}

BOOST_AUTO_TEST_CASE(round_schedule_fractional_ms_ceiling_boundaries_and_cap_rounds)
{
    using St = PosRoundSchedule::Step;

    // 1. Default s(0) = 2.36 s reaches the 30 s step cap at round 12; s(0) = 1 ms reaches it at round 47.
    PosRoundSchedule s_def;
    s_def.origin_ms = 1000000;
    s_def.window_us = 6750000;
    s_def.step0_us = 2360000;
    BOOST_CHECK_LT(s_def.StepUs(11), PosRoundSchedule::STEP_CAP_US);
    BOOST_CHECK_EQUAL(s_def.StepUs(12), PosRoundSchedule::STEP_CAP_US);

    PosRoundSchedule s_1ms;
    s_1ms.origin_ms = 1000000;
    s_1ms.window_us = 6750000;
    s_1ms.step0_us = 1000;
    BOOST_CHECK_LT(s_1ms.StepUs(46), PosRoundSchedule::STEP_CAP_US);
    BOOST_CHECK_EQUAL(s_1ms.StepUs(47), PosRoundSchedule::STEP_CAP_US);

    // 2. Across rounds 0..20 (including fractional-millisecond transitions such as round 2..12 where
    // PrevoteStartUs(12) = 573,750,300 us -> first PREVOTE ms = origin_ms + 573,751), every step start
    // helper MUST use ceiling rounding consistent with At() and EndMs().
    for (const PosRoundSchedule& s : {s_def, s_1ms}) {
        for (uint32_t r = 0; r <= 20; ++r) {
            const int64_t pv_ms = s.PrevoteStartMs(r);
            const int64_t pc_ms = s.PrecommitStartMs(r);
            const int64_t end_ms = s.EndMs(r);

            const PosRoundSchedule::Position before_pv = s.At(pv_ms - 1);
            const PosRoundSchedule::Position at_pv = s.At(pv_ms);
            BOOST_CHECK_EQUAL(before_pv.round, r);
            BOOST_CHECK(before_pv.step == St::PROPOSE);
            BOOST_CHECK_EQUAL(before_pv.step_end_ms, pv_ms);
            BOOST_CHECK_EQUAL(at_pv.round, r);
            BOOST_CHECK(at_pv.step == St::PREVOTE);
            BOOST_CHECK_EQUAL(at_pv.step_start_ms, pv_ms);

            const PosRoundSchedule::Position before_pc = s.At(pc_ms - 1);
            const PosRoundSchedule::Position at_pc = s.At(pc_ms);
            BOOST_CHECK_EQUAL(before_pc.round, r);
            BOOST_CHECK(before_pc.step == St::PREVOTE);
            BOOST_CHECK_EQUAL(before_pc.step_end_ms, pc_ms);
            BOOST_CHECK_EQUAL(at_pc.round, r);
            BOOST_CHECK(at_pc.step == St::PRECOMMIT);
            BOOST_CHECK_EQUAL(at_pc.step_start_ms, pc_ms);
            BOOST_CHECK_EQUAL(at_pc.step_end_ms, end_ms);

            const PosRoundSchedule::Position at_next = s.At(end_ms);
            BOOST_CHECK_EQUAL(at_next.round, r + 1);
            BOOST_CHECK(at_next.step == St::PROPOSE);
            BOOST_CHECK_EQUAL(at_next.step_start_ms, end_ms);
        }
    }
    // Round 12 fractional microsecond offset: 573,750,300 us -> 1000000 + 573751 ms.
    BOOST_CHECK_EQUAL(s_def.PrevoteStartMs(12), 1000000 + 573751);
}

BOOST_AUTO_TEST_CASE(round_schedule_widened_arithmetic_and_extreme_saturation)
{
    using St = PosRoundSchedule::Step;
    constexpr uint32_t MAX_R = std::numeric_limits<uint32_t>::max();
    constexpr int64_t MAX_MS = std::numeric_limits<int64_t>::max();
    constexpr int64_t MIN_MS = std::numeric_limits<int64_t>::min();

    // 1. Extreme negative timestamp span (now_ms - origin_ms < INT64_MIN, or |diff| * 1000 > INT64_MAX):
    // must classify cleanly as BEFORE without signed overflow.
    {
        PosRoundSchedule s;
        s.origin_ms = MAX_MS - 1000;
        s.window_us = 6750000;
        s.step0_us = 2360000;

        const PosRoundSchedule::Position p_min = s.At(MIN_MS + 1000);
        BOOST_CHECK_EQUAL(p_min.round, 0u);
        BOOST_CHECK(p_min.step == St::BEFORE);
        BOOST_CHECK_EQUAL(p_min.step_end_ms, s.origin_ms);

        const PosRoundSchedule::Position p_large_neg = s.At(0);
        BOOST_CHECK_EQUAL(p_large_neg.round, 0u);
        BOOST_CHECK(p_large_neg.step == St::BEFORE);
        BOOST_CHECK_EQUAL(p_large_neg.step_end_ms, s.origin_ms);
    }

    // 2. Max round (UINT32_MAX) boundaries and saturation past EndMs(UINT32_MAX):
    {
        PosRoundSchedule s;
        s.origin_ms = 1000000;
        s.window_us = 6750000;
        s.step0_us = 2360000;

        const int64_t max_nom = s.NominateAtMs(MAX_R);
        const int64_t max_pv = s.PrevoteStartMs(MAX_R);
        const int64_t max_pc = s.PrecommitStartMs(MAX_R);
        const int64_t max_end = s.EndMs(MAX_R);
        BOOST_CHECK_LT(max_nom, max_pv);
        BOOST_CHECK_LT(max_pv, max_pc);
        BOOST_CHECK_LT(max_pc, max_end);

        const PosRoundSchedule::Position at_max_pv = s.At(max_pv);
        BOOST_CHECK_EQUAL(at_max_pv.round, MAX_R);
        BOOST_CHECK(at_max_pv.step == St::PREVOTE);
        BOOST_CHECK_EQUAL(at_max_pv.step_start_ms, max_pv);
        BOOST_CHECK_EQUAL(at_max_pv.step_end_ms, max_pc);

        const PosRoundSchedule::Position at_max_pc = s.At(max_pc);
        BOOST_CHECK_EQUAL(at_max_pc.round, MAX_R);
        BOOST_CHECK(at_max_pc.step == St::PRECOMMIT);
        BOOST_CHECK_EQUAL(at_max_pc.step_start_ms, max_pc);
        BOOST_CHECK_EQUAL(at_max_pc.step_end_ms, max_end);

        // Beyond EndMs(UINT32_MAX), including INT64_MAX: round and step boundaries MUST saturate consistently at MAX_R!
        for (int64_t far_ms : {max_end, max_end + int64_t{500000000}, MAX_MS}) {
            const PosRoundSchedule::Position p_far = s.At(far_ms);
            BOOST_CHECK_EQUAL(p_far.round, MAX_R);
            BOOST_CHECK(p_far.step == St::PRECOMMIT);
            BOOST_CHECK_EQUAL(p_far.step_start_ms, max_pc);
            BOOST_CHECK_EQUAL(p_far.step_end_ms, max_end);
        }
    }

    // 3. Extreme positive origin_ms near INT64_MAX: boundary helpers and At() MUST saturate monotonically to INT64_MAX.
    {
        PosRoundSchedule s;
        s.origin_ms = MAX_MS - 500;
        s.window_us = 6750000;
        s.step0_us = 2360000;

        BOOST_CHECK_EQUAL(s.PrevoteStartMs(0), MAX_MS);
        BOOST_CHECK_EQUAL(s.PrecommitStartMs(0), MAX_MS);
        BOOST_CHECK_EQUAL(s.EndMs(0), MAX_MS);
        BOOST_CHECK_EQUAL(s.NominateAtMs(1), MAX_MS);
        BOOST_CHECK_EQUAL(s.EndMs(MAX_R), MAX_MS);

        const PosRoundSchedule::Position at_max = s.At(MAX_MS);
        BOOST_CHECK_EQUAL(at_max.round, 0u);
        BOOST_CHECK(at_max.step == St::PROPOSE);
        BOOST_CHECK_EQUAL(at_max.step_start_ms, s.origin_ms);
        BOOST_CHECK_EQUAL(at_max.step_end_ms, MAX_MS);
    }
}

BOOST_AUTO_TEST_SUITE_END()
