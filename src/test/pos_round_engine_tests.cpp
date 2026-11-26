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
#include <streams.h>
#include <version.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <map>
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
        BOOST_CHECK(f.book.Admit(forged, 7, true, false, t) == V::PENALIZE);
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
    BOOST_CHECK(f.book.Admit(bad, 1, true, false, t) == V::PENALIZE);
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
    for (int i = 0; i < 10; ++i) BOOST_CHECK(f.book.Admit(forged, 1, true, false, t) == V::PENALIZE);
    BOOST_CHECK(f.book.Admit(forged, 1, true, false, t) == V::DISCONNECT); // share spent: not verified
    BOOST_CHECK_EQUAL(f.book.FailedLastSecond(t), 10u);
    BOOST_CHECK(f.book.Admit(forged, 1, true, false, t + 10001) == V::PENALIZE); // its window has passed
    // The node's budget: 200 failures within a second from 21 known peers.
    Fixture g;
    t = 6000000;
    PosVote forged2 = g.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 0);
    forged2.sig = g.Vote(PosVoteKind::PREVOTE, 3, H(0x82), 0).sig;
    size_t failed = 0;
    for (int64_t peer = 10; peer < 31 && failed < 200; ++peer) {
        for (int i = 0; i < 10 && failed < 200; ++i, ++failed) {
            BOOST_CHECK(g.book.Admit(forged2, peer, true, false, t + 1) == V::PENALIZE);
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
    BOOST_CHECK(done[0].second == V::PENALIZE); // the forged one, verified at last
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
    BOOST_CHECK(k.book.Admit(bad_twin, 41, true, false, t) == V::PENALIZE);
}

// The queue: per peer and in all bounded, served round-robin with the peers
// that sent a valid committee message recently first, dropped with its peer.
BOOST_AUTO_TEST_CASE(round_admission_waiting_order)
{
    Fixture f;
    int64_t t = 6600000;
    PosVote forged = f.Vote(PosVoteKind::PREVOTE, 3, H(0x81), 0);
    forged.sig = f.Vote(PosVoteKind::PREVOTE, 3, H(0x82), 0).sig;
    for (int64_t peer = 1000; peer < 1200; ++peer) BOOST_CHECK(f.book.Admit(forged, peer, false, false, t) == V::DISCONNECT);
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
    for (int64_t peer = 1000; peer < 1200; ++peer) g.book.Admit(forged, peer, false, false, t);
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
    for (size_t i = 0; i < PosCommitteeAddressBook::CAP; ++i) c.Note("a" + std::to_string(i), t + (int64_t)i);
    BOOST_CHECK_EQUAL(c.Size(), PosCommitteeAddressBook::CAP);
    c.Note("new", t + 5000);
    BOOST_CHECK_EQUAL(c.Size(), PosCommitteeAddressBook::CAP);
    BOOST_CHECK(!c.Known("a0", t + 5000));
    BOOST_CHECK(c.Known("a1", t + 5000));
    BOOST_CHECK(c.Known("new", t + 5000));
    // Past the window, the expired go first.
    c.Note("later", t + PosCommitteeAddressBook::WINDOW_S + 5000);
    BOOST_CHECK(c.Size() < PosCommitteeAddressBook::CAP);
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
//! A node as an engine sees it, in memory: one tip, one committee, and a log of
//! what the engine sent.
struct FakeEnv final : public PosRoundEnv {
    uint256 genesis = H(0x01);
    int64_t now = 1000000;
    std::optional<Parent> tip;
    std::map<uint256, PosRoundCommitteeView> committees;
    std::vector<std::pair<PosVote, int64_t>> sent;
    std::vector<PosRoundQuery> asked;
    uint256 Genesis() const override { return genesis; }
    int64_t NowMs() const override { return now; }
    std::optional<Parent> ActiveTip() const override { return tip; }
    std::optional<PosRoundCommitteeView> Committee(const Parent& p) const override
    {
        auto it = committees.find(p.hash);
        if (it == committees.end()) return std::nullopt;
        return it->second;
    }
    void Broadcast(const PosVote& v, int64_t except) override { sent.emplace_back(v, except); }
    void AskRound(const PosRoundQuery& q) override { asked.push_back(q); }
};
} // namespace

// The engine's plumbing: what it relays, what it fetches and how it knows a
// fetched vote, what it serves, and what a switch of the active parent does.
BOOST_AUTO_TEST_CASE(round_engine_plumbing)
{
    Fixture f; // keys, committee and the vote maker
    f.current = 0;
    FakeEnv env;
    PosRoundEnv::Parent p;
    p.hash = f.parent;
    p.height = f.height - 1;
    env.tip = p;
    env.committees[f.parent] = f.committee;
    PosRoundEngine engine(env);
    engine.FollowTip();
    BOOST_REQUIRE(engine.Working());
    BOOST_CHECK(engine.Working()->first == f.height);
    BOOST_CHECK(env.asked.empty()); // a new height starts from nothing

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

    // getposround: one answer per peer per 10 s.
    PosRoundQuery q{f.height, f.parent, 0, (uint8_t)PosVoteKind::PREVOTE};
    const auto inv = engine.AnswerQuery(q, 3);
    BOOST_REQUIRE(inv);
    BOOST_CHECK_EQUAL(inv->hashes.size(), 1u);
    BOOST_CHECK(!engine.AnswerQuery(q, 3));
    env.now += 10000;
    BOOST_CHECK(engine.AnswerQuery(q, 3));

    // posround: only what is not held is fetched, and recorded against its peer.
    const PosVote v1 = f.Vote(PosVoteKind::PREVOTE, 0, H(0x81), 1);
    PosRoundInventory theirs;
    theirs.query = q;
    theirs.hashes = {v0.Id(), v1.Id()};
    const std::vector<uint256> want = engine.Missing(theirs, 4);
    BOOST_REQUIRE_EQUAL(want.size(), 1u);
    BOOST_CHECK(want[0] == v1.Id());
    BOOST_CHECK(engine.Missing(theirs, 5).empty()); // already asked
    // The vote that comes back from peer 4 is a fetched one: filed, not relayed.
    const size_t before = env.sent.size();
    BOOST_CHECK(engine.OnVote(v1, 4, true) == V::FILED);
    BOOST_CHECK_EQUAL(env.sent.size(), before);
    BOOST_CHECK_EQUAL(engine.Seats(0, PosVoteKind::PREVOTE, H(0x81)), 6);

    // getposmsgs: served within the caps; a hash not held is skipped.
    const std::vector<PosVote> served = engine.Serve({v0.Id(), H(0x99), v1.Id()}, 11);
    BOOST_CHECK_EQUAL(served.size(), 2u);
    BOOST_CHECK(engine.DrainDeferred().empty());

    // A switch of the active parent at the same height: the old parent's votes
    // and evidence go, and the engine asks at once for the new one's, at the
    // current round and the one before, every kind.
    const uint256 other = H(0x43);
    env.committees[other] = f.committee;
    p.hash = other;
    env.tip = p;
    engine.FollowTip();
    BOOST_CHECK(engine.Working()->second == other);
    BOOST_CHECK_EQUAL(engine.Seats(0, PosVoteKind::PREVOTE, H(0x81)), 0);
    BOOST_CHECK(engine.Votes(0, PosVoteKind::PREVOTE).empty());
    BOOST_REQUIRE_EQUAL(env.asked.size(), 4u); // round 0 only (no round before it), four kinds
    for (const PosRoundQuery& a : env.asked) BOOST_CHECK(a.height == f.height && a.parent == other && a.round == 0);
    // Votes for the old parent are now dropped.
    BOOST_CHECK(engine.OnVote(v0, 7, true) == V::DROP);
    // A new height: nothing asked.
    env.asked.clear();
    p.hash = H(0x44);
    p.height = f.height;
    env.committees[p.hash] = f.committee;
    env.tip = p;
    engine.FollowTip();
    BOOST_CHECK(env.asked.empty());
    BOOST_CHECK(engine.Working()->first == f.height + 1);
}

BOOST_AUTO_TEST_SUITE_END()
