// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pos.h>

#include <chrono>
#include <anchor.h>
#include <bls.h>

#include <chainparams.h>
#include <chainparamsbase.h>
#include <coins.h>
#include <consensus/params.h>
#include <key.h>
#include <musig.h>
#include <node/blockstorage.h>
#include <policy/policy.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/interpreter.h>
#include <script/standard.h>
#include <txdb.h>
#include <txmempool.h>
#include <undo.h>
#include <util/strencodings.h>
#include <util/system.h>
#include <validation.h>
#include <vrf.h>
#include <test/util/setup_common.h>
#include <tinyformat.h>

#include <boost/test/unit_test.hpp>

#include <cmath>
#include <limits>
#include <vector>

// These tests register small (weight 1..) stakes and assume permissive PoS
// globals. BasicTestingSetup selects the MAIN chain, which now sets the real
// Sequentia PoS parameters (g_pos_min_stake = 40,000 SEQ, committee 100, 30s
// slots) — under which weight-1 stakes are ineligible and the default committee
// is huge. Reset the PoS globals to test-friendly values per test so the suite
// is robust regardless of chain defaults and test ordering. Individual tests
// still override g_pos_committee_size / g_pos_slot_interval / g_pos_min_stake
// where they need specific values.
struct PosTestingSetup : public BasicTestingSetup {
    PosTestingSetup() {
        g_pos_min_stake = 0;
        g_pos_committee_size = DEFAULT_POS_COMMITTEE_SIZE;
        g_pos_slot_interval = DEFAULT_POS_SLOT_INTERVAL;
        g_pos_unbonding_period = DEFAULT_POS_UNBONDING_PERIOD;
        g_pos_public_committee = false;
    }
};

BOOST_FIXTURE_TEST_SUITE(pos_tests, PosTestingSetup)

static CPubKey MakeKey()
{
    CKey key;
    key.MakeNewKey(true);
    return key.GetPubKey();
}

//! The outpoint of the n-th stake record a test puts in a registry.
static COutPoint RecordOut(uint32_t n)
{
    return COutPoint(uint256S("0x5ec0"), n);
}

// The election seed is a deterministic function of its inputs.
BOOST_AUTO_TEST_CASE(pos_seed_deterministic)
{
    uint256 b = uint256S("0x02");  // parent Bitcoin anchor hash
    BOOST_CHECK(ComputePosSeed(b, 5) == ComputePosSeed(b, 5));
    // The height is part of the seed.
    BOOST_CHECK(ComputePosSeed(b, 5) != ComputePosSeed(b, 6));
    // The Bitcoin anchor is part of the seed (ties PoS to challenge 2).
    BOOST_CHECK(ComputePosSeed(b, 5) != ComputePosSeed(uint256S("0x03"), 5));
}

// The "<pubkey> OP_CHECKSIG" challenge round-trips, and malformed challenges
// are rejected.
BOOST_AUTO_TEST_CASE(pos_challenge_roundtrip)
{
    CPubKey pubkey = MakeKey();
    CScript challenge = BuildPosChallenge(pubkey);
    auto extracted = PosChallengeToPubKey(challenge);
    BOOST_REQUIRE(extracted.has_value());
    BOOST_CHECK(*extracted == pubkey);

    // Not a single-key checksig.
    BOOST_CHECK(!PosChallengeToPubKey(CScript() << OP_TRUE).has_value());
    BOOST_CHECK(!PosChallengeToPubKey(CScript() << ToByteVector(pubkey)).has_value());
    BOOST_CHECK(!PosChallengeToPubKey(CScript() << ToByteVector(pubkey) << OP_CHECKSIG << OP_TRUE).has_value());
}

// Every registered staker appears exactly once in the schedule, the ordering is
// deterministic, and a non-registered key has no rank.
BOOST_AUTO_TEST_CASE(pos_schedule_well_formed)
{
    StakeRegistry reg;
    std::vector<CPubKey> keys;
    for (int i = 0; i < 8; ++i) {
        CPubKey k = MakeKey();
        keys.push_back(k);
        reg.SetStake(k, 1);
    }
    uint256 seed = ComputePosSeed(uint256(), 1);
    std::vector<CPubKey> schedule = PosSchedule(reg, seed);
    BOOST_CHECK_EQUAL(schedule.size(), keys.size());

    // It is a permutation of the registered keys.
    std::set<CPubKey> as_set(schedule.begin(), schedule.end());
    BOOST_CHECK_EQUAL(as_set.size(), keys.size());
    for (const CPubKey& k : keys) BOOST_CHECK(as_set.count(k) == 1);

    // Deterministic and consistent with PosRank.
    BOOST_CHECK(PosSchedule(reg, seed) == schedule);
    for (size_t i = 0; i < schedule.size(); ++i) {
        auto rank = PosRank(reg, seed, schedule[i]);
        BOOST_REQUIRE(rank.has_value());
        BOOST_CHECK_EQUAL(*rank, i);
    }

    // A key that is not registered has no rank.
    BOOST_CHECK(!PosRank(reg, seed, MakeKey()).has_value());
}

// Higher stake weight wins rank 0 far more often across many seeds.
BOOST_AUTO_TEST_CASE(pos_weighting_is_proportional)
{
    StakeRegistry reg;
    CPubKey big = MakeKey();
    CPubKey small = MakeKey();
    reg.SetStake(big, 9);
    reg.SetStake(small, 1);

    int big_wins = 0;
    const int trials = 2000;
    for (int i = 0; i < trials; ++i) {
        uint256 seed = ComputePosSeed(uint256(), i);
        if (PosSchedule(reg, seed).front() == big) big_wins++;
    }
    // Expect ~90% for the 9:1 weighting; allow generous slack for randomness.
    BOOST_CHECK(big_wins > trials * 0.80);
    BOOST_CHECK(big_wins < trials * 0.98);
}

// Escaping stall (whitepaper §3.8): sub-quorum certification is permitted only
// once the parent-chain anchor has advanced by the gap (the "h+3" rule).
BOOST_AUTO_TEST_CASE(pos_escaping_stall_gap)
{
    BOOST_CHECK_EQUAL(POS_ESCAPING_STALL_ANCHOR_GAP, 3U);
    // Parent block anchored at height 100.
    BOOST_CHECK(!PosEscapingStallAllowed(100, 100)); // no advance
    BOOST_CHECK(!PosEscapingStallAllowed(100, 102)); // only +2
    BOOST_CHECK(PosEscapingStallAllowed(100, 103));  // +3: stalled, allowed
    BOOST_CHECK(PosEscapingStallAllowed(100, 130));  // further forward, allowed
    // Genesis / anchoring-disabled (heights 0) never allows it.
    BOOST_CHECK(!PosEscapingStallAllowed(0, 0));
    BOOST_CHECK(PosEscapingStallAllowed(0, 3));
}

// A node that is not watching Bitcoin (-validateanchor=0) cannot check the
// parent-chain time evidence behind a sub-quorum block, so it accepts it on the
// network's word. That is the one concrete, nameable thing delegating to peers
// costs, and it must never be silent: every such acceptance is counted.
BOOST_AUTO_TEST_CASE(pos_escaping_stall_unverified_is_counted)
{
    const bool saved_validate = g_validate_anchor;
    const int64_t saved_gap = g_pos_escape_stall_mtp_gap;
    const int saved_height = g_pos_escape_stall_mtp_height;
    g_pos_escape_stall_mtp_gap = 600;
    // The rule is only part of the rules from its activation height, and the
    // chain a unit test runs on does not set one. Turn it on from block 1, as
    // a chain launched with the rule in place does, or the gate would return
    // first and there would be nothing to count.
    g_pos_escape_stall_mtp_height = 1;
    g_validate_anchor = false;

    // No parent daemon is reachable from a unit test — which is the point: on
    // this path nothing is asked of one, so the anchor hashes are never used.
    const uint256 parent_anchor = uint256S("11");
    const uint256 block_anchor = uint256S("22");

    const UnverifiedEscapingStalls before = GetUnverifiedEscapingStalls();
    BOOST_CHECK(CheckEscapingStallMtpGap(parent_anchor, block_anchor, 4242) == EscapeStallTimeVerdict::ALLOWED);
    const UnverifiedEscapingStalls after = GetUnverifiedEscapingStalls();
    BOOST_CHECK_EQUAL(after.count, before.count + 1);
    BOOST_CHECK_EQUAL(after.last_height, 4242);

    // The producer weighing its own options passes record_unverified=false; its
    // probing must not read as something the node swallowed. It still passes a
    // real height, because the activation gate below needs one.
    BOOST_CHECK(CheckEscapingStallMtpGap(parent_anchor, block_anchor, 4242,
                                         /*record_unverified=*/false) == EscapeStallTimeVerdict::ALLOWED);
    BOOST_CHECK_EQUAL(GetUnverifiedEscapingStalls().count, after.count);

    // Below the activation height the rule does not apply, so nothing is being
    // taken on trust and nothing may be reported. The gate is checked BEFORE
    // the -validateanchor branch precisely so this case cannot be miscounted:
    // a node must not be charged with a delegation it never made. Height 0 is
    // below every real gate (a chain launched with the rule uses 1).
    BOOST_CHECK(CheckEscapingStallMtpGap(parent_anchor, block_anchor, 0) == EscapeStallTimeVerdict::ALLOWED);
    BOOST_CHECK_EQUAL(GetUnverifiedEscapingStalls().count, after.count);
    BOOST_CHECK_EQUAL(GetUnverifiedEscapingStalls().last_height, 4242);

    // With the gap disabled the evidence is not part of the rules at all, so
    // there is nothing being taken on trust to report.
    g_pos_escape_stall_mtp_gap = 0;
    BOOST_CHECK(CheckEscapingStallMtpGap(parent_anchor, block_anchor, 4243) == EscapeStallTimeVerdict::ALLOWED);
    BOOST_CHECK_EQUAL(GetUnverifiedEscapingStalls().count, after.count);
    BOOST_CHECK_EQUAL(GetUnverifiedEscapingStalls().last_height, 4242);

    g_validate_anchor = saved_validate;
    g_pos_escape_stall_mtp_gap = saved_gap;
    g_pos_escape_stall_mtp_height = saved_height;
}

// The minimum-stake floor (whitepaper §3.3) excludes sub-minimum stakers from
// the schedule, the rank lookup, the eligible-total weight, and VRF committee
// membership; with the floor at 0 (default) every registered staker is eligible.
BOOST_AUTO_TEST_CASE(pos_min_stake_eligibility)
{
    StakeRegistry reg;
    CPubKey big = MakeKey();   // above the floor
    CPubKey small = MakeKey(); // below the floor
    reg.SetStake(big, 100);
    reg.SetStake(small, 10);
    uint256 seed = ComputePosSeed(uint256(), 1);

    // Default: no floor — both eligible, both in the schedule and total.
    g_pos_min_stake = 0;
    BOOST_CHECK_EQUAL(PosSchedule(reg, seed).size(), 2U);
    BOOST_CHECK(PosRank(reg, seed, small).has_value());
    BOOST_CHECK_EQUAL(PosTotalWeight(reg), 110U);

    // Floor at 50: only `big` qualifies. `small` drops out everywhere.
    g_pos_min_stake = 50;
    std::vector<CPubKey> sched = PosSchedule(reg, seed);
    BOOST_CHECK_EQUAL(sched.size(), 1U);
    BOOST_CHECK(sched.front() == big);
    BOOST_CHECK(PosRank(reg, seed, big).has_value());
    BOOST_CHECK(!PosRank(reg, seed, small).has_value());
    BOOST_CHECK_EQUAL(PosTotalWeight(reg), 100U); // eligible-only denominator
    BOOST_CHECK(PosIsEligibleStake(100));
    BOOST_CHECK(!PosIsEligibleStake(10));
    BOOST_CHECK(!PosIsEligibleStake(49));
    BOOST_CHECK(PosIsEligibleStake(50));

    // A sub-floor staker is never a VRF committee member, whatever its beta.
    uint256 lucky = uint256(); // beta 0 → slot 0, normally a member
    BOOST_CHECK(!PosVrfIsCommitteeMember(lucky, 10, PosTotalWeight(reg)));
    BOOST_CHECK(PosVrfIsCommitteeMember(lucky, 100, PosTotalWeight(reg)));

    g_pos_min_stake = 0; // restore global for other tests
}

// The committee-certification challenge round-trips, the committee is the
// schedule prefix, and the quorum is a strict majority.
BOOST_AUTO_TEST_CASE(pos_committee_challenge_roundtrip)
{
    BOOST_CHECK_EQUAL(PosQuorum(0), 0);
    BOOST_CHECK_EQUAL(PosQuorum(1), 1);
    BOOST_CHECK_EQUAL(PosQuorum(2), 2);
    BOOST_CHECK_EQUAL(PosQuorum(3), 2);
    BOOST_CHECK_EQUAL(PosQuorum(5), 3);
    BOOST_CHECK_EQUAL(PosQuorum(16), 9);

    CPubKey leader = MakeKey();
    std::vector<CPubKey> committee;
    for (int i = 0; i < 5; ++i) committee.push_back(MakeKey());

    CScript challenge = BuildPosBlockChallenge(leader, committee);
    auto parts = ParsePosBlockChallenge(challenge);
    BOOST_REQUIRE(parts.has_value());
    BOOST_CHECK(parts->leader == leader);
    BOOST_CHECK(parts->committee == committee);
    BOOST_CHECK_EQUAL(parts->quorum, PosQuorum(committee.size()));

    // A single-member (or empty) committee degrades to the leader-only form.
    CScript solo = BuildPosBlockChallenge(leader, {committee[0]});
    auto solo_parts = ParsePosBlockChallenge(solo);
    BOOST_REQUIRE(solo_parts.has_value());
    BOOST_CHECK(solo_parts->leader == leader);
    BOOST_CHECK(solo_parts->committee.empty());

    // Tampered scripts are rejected.
    CScript trailing = challenge;
    trailing << OP_TRUE;
    BOOST_CHECK(!ParsePosBlockChallenge(trailing).has_value());
    CScript wrong_count;
    wrong_count << ToByteVector(leader) << OP_CHECKSIGVERIFY << (int64_t)3
                << ToByteVector(committee[0]) << ToByteVector(committee[1])
                << (int64_t)3 << OP_CHECKMULTISIG; // claims 3 keys, has 2
    BOOST_CHECK(!ParsePosBlockChallenge(wrong_count).has_value());
}

// The aggregate-committee challenge (OP_1 <leader> <agg_key>) round-trips and
// is distinguished from the other challenge forms; malformed variants are
// rejected. See doc/sequentia/04-proof-of-stake.md §6.
BOOST_AUTO_TEST_CASE(pos_agg_challenge_roundtrip)
{
    CPubKey leader = MakeKey();
    std::vector<CPubKey> members;
    for (int i = 0; i < 5; ++i) members.push_back(MakeKey());
    auto agg = MuSigAggregatePubkey(members);
    BOOST_REQUIRE(agg.has_value());
    BOOST_REQUIRE_EQUAL(agg->size(), 32U);

    CScript challenge = BuildPosAggChallenge(leader, *agg);
    auto parts = ParsePosBlockChallenge(challenge);
    BOOST_REQUIRE(parts.has_value());
    BOOST_CHECK(parts->leader == leader);
    BOOST_CHECK(parts->agg_key == *agg);
    BOOST_CHECK(parts->committee.empty());

    // The other forms parse with an empty agg_key.
    auto solo = ParsePosBlockChallenge(BuildPosChallenge(leader));
    BOOST_REQUIRE(solo.has_value());
    BOOST_CHECK(solo->agg_key.empty());
    auto multi = ParsePosBlockChallenge(BuildPosBlockChallenge(leader, members));
    BOOST_REQUIRE(multi.has_value());
    BOOST_CHECK(multi->agg_key.empty());

    // Malformed: trailing data, wrong agg-key size, invalid leader key.
    CScript trailing = challenge;
    trailing << OP_TRUE;
    BOOST_CHECK(!ParsePosBlockChallenge(trailing).has_value());
    std::vector<unsigned char> short_key(31, 0x42);
    BOOST_CHECK(!ParsePosBlockChallenge(CScript() << OP_1 << ToByteVector(leader) << short_key).has_value());
    std::vector<unsigned char> bogus_leader(33, 0x02);
    bogus_leader[0] = 0x05; // invalid pubkey header byte
    BOOST_CHECK(!ParsePosBlockChallenge(CScript() << OP_1 << bogus_leader << *agg).has_value());

    // The aggregate is order-independent, so any committee ordering produces
    // the same challenge.
    std::vector<CPubKey> shuffled(members.rbegin(), members.rend());
    auto agg2 = MuSigAggregatePubkey(shuffled);
    BOOST_REQUIRE(agg2.has_value());
    BOOST_CHECK(*agg2 == *agg);
}

// The committee is the first g_pos_committee_size entries of the schedule.
BOOST_AUTO_TEST_CASE(pos_committee_is_schedule_prefix)
{
    StakeRegistry reg;
    for (int i = 0; i < 8; ++i) reg.SetStake(MakeKey(), 1);
    uint256 seed = ComputePosSeed(uint256(), 3);

    int old_size = g_pos_committee_size;
    g_pos_committee_size = 5;
    std::vector<CPubKey> schedule = PosSchedule(reg, seed);
    std::vector<CPubKey> committee = PosCommittee(reg, seed);
    g_pos_committee_size = old_size;

    BOOST_REQUIRE_EQUAL(committee.size(), 5U);
    for (size_t i = 0; i < committee.size(); ++i) {
        BOOST_CHECK(committee[i] == schedule[i]);
    }
}

// The schedule changes with the seed (so leaders reshuffle each block).
BOOST_AUTO_TEST_CASE(pos_schedule_reshuffles)
{
    StakeRegistry reg;
    for (int i = 0; i < 10; ++i) reg.SetStake(MakeKey(), 1);

    int differing_leaders = 0;
    CPubKey prev_leader;
    for (int i = 0; i < 20; ++i) {
        uint256 seed = ComputePosSeed(uint256(), i);
        CPubKey leader = PosSchedule(reg, seed).front();
        if (i > 0 && leader != prev_leader) differing_leaders++;
        prev_leader = leader;
    }
    // With 10 equal stakers the rank-0 leader should change most of the time.
    BOOST_CHECK(differing_leaders >= 10);
}

// VRF sortition slots: deterministic, bounded, and stake-weighted (more stake
// gives statistically earlier slots).
BOOST_AUTO_TEST_CASE(pos_vrf_slot_math)
{
    uint256 beta = uint256S("0x8000000000000000000000000000000000000000000000000000000000000000");
    // Determinism and degenerate inputs.
    BOOST_CHECK_EQUAL(PosVrfSlot(beta, 1, 10), PosVrfSlot(beta, 1, 10));
    BOOST_CHECK_EQUAL(PosVrfSlot(beta, 0, 10), POS_VRF_MAX_SLOT);
    BOOST_CHECK_EQUAL(PosVrfSlot(beta, 1, 0), POS_VRF_MAX_SLOT);
    // beta = 2^255, w=1, W=10: q>>192 = 2^63, slot = 2^63*10/2^64 = 5.
    BOOST_CHECK_EQUAL(PosVrfSlot(beta, 1, 10), 5U);
    // Ten times the weight divides the slot by ten.
    BOOST_CHECK_EQUAL(PosVrfSlot(beta, 10, 10), 0U);
    // The cap holds for tiny weights and huge totals.
    BOOST_CHECK(PosVrfSlot(beta, 1, std::numeric_limits<uint64_t>::max()) <= POS_VRF_MAX_SLOT);

    // Statistical weighting: across many pseudorandom betas, the 9x staker's
    // average slot is far lower than the 1x staker's.
    uint64_t sum_big = 0, sum_small = 0;
    const int trials = 500;
    for (int i = 0; i < trials; ++i) {
        uint256 b = ComputePosSeed(uint256(), i);
        sum_big += PosVrfSlot(b, 9, 10);
        sum_small += PosVrfSlot(b, 1, 10);
    }
    BOOST_CHECK(sum_big * 3 < sum_small);
}

// Exponential-race sortition (PosVrfScoreExp / PosVrfSlotExp): the election is
// exactly stake-proportional AND split-neutral -- splitting a stake into many
// identities does not change its share of blocks, unlike raw-beta election.
// This exercises the real fixed-point functions over a full-election simulation.
BOOST_AUTO_TEST_CASE(pos_vrf_exprace)
{
    uint256 beta = uint256S("0x8000000000000000000000000000000000000000000000000000000000000000");
    // Degenerate inputs match PosVrfSlot's contract; the function is deterministic.
    BOOST_CHECK_EQUAL(PosVrfSlotExp(beta, 0, 10), POS_VRF_MAX_SLOT);
    BOOST_CHECK_EQUAL(PosVrfSlotExp(beta, 1, 0), POS_VRF_MAX_SLOT);
    BOOST_CHECK_EQUAL(PosVrfSlotExp(beta, 1, 10), PosVrfSlotExp(beta, 1, 10));
    // More weight -> statistically earlier slot.
    uint64_t sum_big = 0, sum_small = 0;
    for (int i = 0; i < 500; ++i) {
        uint256 b = ComputePosSeed(uint256(), i);
        sum_big += PosVrfSlotExp(b, 9, 10);
        sum_small += PosVrfSlotExp(b, 1, 10);
    }
    BOOST_CHECK(sum_big < sum_small);

    // One election round: every staker draws a beta; the time-gate offer is
    // max(slot,1)*interval; the field is the earliest-offering bucket; the
    // winner is the lowest FINE score in that field (as BackedForRound would
    // order it). Returns each staker's block count over `rounds` rounds.
    auto elect = [](const std::vector<uint64_t>& w, int rounds, uint32_t salt) {
        uint64_t total = 0; for (uint64_t x : w) total += x;
        std::vector<long> wins(w.size(), 0);
        uint32_t ctr = salt;
        for (int r = 0; r < rounds; ++r) {
            std::vector<arith_uint256> sc(w.size());
            std::vector<uint64_t> off(w.size());
            uint64_t first = std::numeric_limits<uint64_t>::max();
            for (size_t i = 0; i < w.size(); ++i) {
                uint256 b = ComputePosSeed(uint256(), ctr++);
                sc[i] = PosVrfScoreExp(b, w[i], total);
                arith_uint256 sl = sc[i] >> 32;
                uint64_t slot = (sl > arith_uint256((uint64_t)POS_VRF_MAX_SLOT))
                                    ? POS_VRF_MAX_SLOT : sl.GetLow64();
                off[i] = std::max<uint64_t>(slot, 1) * 30;
                first = std::min(first, off[i]);
            }
            int win = -1; arith_uint256 best;
            for (size_t i = 0; i < w.size(); ++i) {
                if (off[i] <= first + 6 && (win < 0 || sc[i] < best)) { best = sc[i]; win = (int)i; }
            }
            wins[win]++;
        }
        return wins;
    };

    const int rounds = 30000;

    // Proportionality: a whale and four minnows each get ~their stake share.
    {
        std::vector<uint64_t> w{80, 5, 5, 5, 5};
        auto wins = elect(w, rounds, 1000);
        double whale = double(wins[0]) / rounds;
        BOOST_TEST_MESSAGE("exp-race whale 80% -> " << (whale * 100) << "% of blocks");
        BOOST_CHECK(whale > 0.74 && whale < 0.86);          // ~0.80, within 7.5%
        for (int i = 1; i < 5; ++i) {
            double s = double(wins[i]) / rounds;
            BOOST_CHECK(s > 0.035 && s < 0.065);            // ~0.05
        }
    }

    // Split-neutrality: 30% as ONE identity vs 30% split into 15 must win the
    // same share of blocks (raw beta would jump from ~1.4x to ~1.5x here).
    {
        std::vector<uint64_t> whole{70, 30};
        auto w1 = elect(whole, rounds, 2000);
        double s1 = double(w1[1]) / rounds;

        std::vector<uint64_t> split{70};
        for (int i = 0; i < 15; ++i) split.push_back(2);    // 15 x 2% = 30%
        auto w15 = elect(split, rounds, 2000);
        long atk = 0; for (size_t i = 1; i < split.size(); ++i) atk += w15[i];
        double s15 = double(atk) / rounds;

        BOOST_TEST_MESSAGE("exp-race 30% as 1 -> " << (s1 * 100) << "%, as 15 -> " << (s15 * 100) << "%");
        BOOST_CHECK(s1 > 0.27 && s1 < 0.33);                // proportional, not inflated
        BOOST_CHECK(s15 > 0.27 && s15 < 0.33);
        BOOST_CHECK(std::abs(s1 - s15) < 0.03);             // splitting does not pay
    }
}

// The exp-race winner's beta is near its MAXIMUM (winning needs -ln(U) small,
// i.e. U -> 1), which the LEGACY PosVrfSlot reads as a slot of ~total/weight.
// So PosVrfIsCommitteeMember -- hardcoded to the legacy formula, and unable to
// be fork-gated because it takes no height -- rejects exactly those winners
// holding less than 1/g_pos_committee_size of the stake.
//
// This is why the gossip proposal path must NOT apply a committee-membership
// test to the leader (PosProducer::OnProposal): consensus does not require the
// leader to be a sortitioned member, and a relay filter stricter than consensus
// silently discarded every legitimate small-staker block after the pos_exprace
// fork. The test pins the arithmetic so the trap cannot be reintroduced.
BOOST_AUTO_TEST_CASE(pos_vrf_exprace_winner_fails_legacy_membership)
{
    const int old_size = g_pos_committee_size;
    g_pos_committee_size = 250;

    // Whale + a staker below 1/250, i.e. total/weight = 2000 > 250.
    const uint64_t small = 1, whale = 1999, total = small + whale;
    BOOST_CHECK(total / small > (uint64_t)g_pos_committee_size);

    int small_wins = 0, rejected_by_legacy = 0;
    for (uint32_t i = 0; i < 60000; ++i) {
        uint256 bs = ComputePosSeed(uint256S("0x11"), i);
        uint256 bw = ComputePosSeed(uint256S("0x22"), i);
        // Exp-race election: lowest score wins.
        if (PosVrfScoreExp(bs, small, total) < PosVrfScoreExp(bw, whale, total)) {
            ++small_wins;
            // ...and the legacy membership gate throws that very win away.
            if (!PosVrfIsCommitteeMember(bs, small, total)) ++rejected_by_legacy;
        }
    }
    BOOST_TEST_MESSAGE("small staker (1/" << (total / small) << " of stake) won "
                       << small_wins << " elections, " << rejected_by_legacy
                       << " rejected by the legacy membership gate");
    // It does win its fair share (~1/2000 of 60000 = ~30 rounds).
    BOOST_CHECK(small_wins > 5);
    // And essentially every win is thrown away: the winner's beta is near max,
    // so its legacy slot is ~2000, far above the 250 cap.
    BOOST_CHECK_EQUAL(rejected_by_legacy, small_wins);

    // Above the 1/committee threshold the legacy gate does NOT fire: the cliff
    // sits exactly at total/weight == g_pos_committee_size.
    const uint64_t okw = 20, okt = 1000;                    // 1/50, well above 1/250
    int ok_wins = 0, ok_rejected = 0;
    for (uint32_t i = 0; i < 60000; ++i) {
        uint256 b = ComputePosSeed(uint256S("0x33"), i);
        if (PosVrfScoreExp(b, okw, okt) < PosVrfScoreExp(ComputePosSeed(uint256S("0x44"), i), okt - okw, okt)) {
            ++ok_wins;
            if (!PosVrfIsCommitteeMember(b, okw, okt)) ++ok_rejected;
        }
    }
    BOOST_CHECK(ok_wins > 100);
    BOOST_CHECK_EQUAL(ok_rejected, 0);

    g_pos_committee_size = old_size;
}

// REGRESSION GUARD on the activation heights the bundled chains pin in code.
// PosExpRaceActive tests `pos_exprace_height > 0`, so 0 DISABLES the exp-race
// for this parameter, while 0 in the neighbouring pos_coinbase_leader_height
// means "active from genesis". Two adjacent parameters, opposite meanings of 0:
// a mainnet value of 0 reads as configured but silently launches the chain on
// the legacy raw-beta election. This pins all three bundled answers so that
// cannot happen unnoticed.
BOOST_AUTO_TEST_CASE(pos_exprace_activation_heights)
{
    ArgsManager empty;

    // Mainnet launches WITH the exponential race, from its first elected block.
    // Height 1, not 0: genesis carries no leader, committee or VRF proof, and 0
    // is this parameter's disabled sentinel. Mainnet is not live, so this is a
    // launch parameter, not a fork of live consensus.
    {
        const auto params = CreateChainParams(empty, CBaseChainParams::SEQUENTIA);
        const Consensus::Params& c = params->GetConsensus();
        BOOST_CHECK_EQUAL(c.pos_exprace_height, 1);
        BOOST_CHECK(!PosExpRaceActive(c, 0));            // genesis is not elected
        BOOST_CHECK(PosExpRaceActive(c, 1));             // first elected block
        for (int h : {2, 3, 100, 44300, 1000000}) {
            BOOST_CHECK(PosExpRaceActive(c, h));
        }
    }

    // Public testnet activated at exactly 44300 (agreed 2026-07-22, release
    // 23.3.7). The block BELOW it is still elected by the legacy rule.
    {
        const auto params = CreateChainParams(empty, CBaseChainParams::TESTNET);
        const Consensus::Params& c = params->GetConsensus();
        BOOST_CHECK_EQUAL(c.pos_exprace_height, 44300);
        BOOST_CHECK(!PosExpRaceActive(c, 44299));
        BOOST_CHECK(PosExpRaceActive(c, 44300));
        BOOST_CHECK(PosExpRaceActive(c, 44301));
    }

    // Regtest with no -posexpraceheight stays on the legacy election at EVERY
    // height. The "> 0" guard in PosExpRaceActive is what keeps this consensus
    // rule change off by default on regtest and custom chains; dropping the
    // guard to make mainnet's 0 mean "from genesis" would activate the fork on
    // every such chain at once.
    {
        const auto params = CreateChainParams(empty, CBaseChainParams::REGTEST);
        const Consensus::Params& c = params->GetConsensus();
        BOOST_CHECK_EQUAL(c.pos_exprace_height, 0);
        for (int h : {0, 1, 2, 44300, 1000000, std::numeric_limits<int>::max()}) {
            BOOST_CHECK(!PosExpRaceActive(c, h));
        }
    }

    // The chain-params constructors mutate process globals (MAX_MONEY, the
    // g_pos_* consensus values). Restore the fixture's chain so Sequentia's
    // caps do not leak into whichever test runs next.
    SelectParams(CBaseChainParams::MAIN);
}

// The coinbase VRF commitment round-trips and rejects malformed payloads.
BOOST_AUTO_TEST_CASE(pos_vrf_commitment_roundtrip)
{
    std::vector<unsigned char> proof(VRF_PROOF_SIZE, 0xAB);
    CScript commitment = BuildPosVrfCommitment(proof);

    CBlock block;
    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vout.emplace_back();
    coinbase.vout.back().scriptPubKey = CScript() << OP_TRUE; // unrelated output
    coinbase.vout.emplace_back();
    coinbase.vout.back().scriptPubKey = commitment;
    block.vtx.push_back(MakeTransactionRef(coinbase));

    auto extracted = ExtractPosVrfProof(block);
    BOOST_REQUIRE(extracted.has_value());
    BOOST_CHECK(*extracted == proof);

    // Wrong-size payload is ignored.
    CBlock bad;
    CMutableTransaction cb2;
    cb2.vin.resize(1);
    cb2.vout.emplace_back();
    std::vector<unsigned char> short_proof(VRF_PROOF_SIZE - 1, 0xAB);
    cb2.vout.back().scriptPubKey = BuildPosVrfCommitment(short_proof);
    bad.vtx.push_back(MakeTransactionRef(cb2));
    BOOST_CHECK(!ExtractPosVrfProof(bad).has_value());

    // Empty block.
    CBlock empty;
    BOOST_CHECK(!ExtractPosVrfProof(empty).has_value());
}

// VRF committee membership: threshold semantics, determinism, and the
// expected committee size is ~g_pos_committee_size, weight-proportionally.
BOOST_AUTO_TEST_CASE(pos_vrf_committee_membership)
{
    int old_size = g_pos_committee_size;

    // Threshold semantics match PosVrfSlot.
    g_pos_committee_size = 4;
    uint256 beta = uint256S("0x8000000000000000000000000000000000000000000000000000000000000000");
    // w=1, W=10 => slot 5 (see pos_vrf_slot_math): not < 4.
    BOOST_CHECK(!PosVrfIsCommitteeMember(beta, 1, 10));
    // w=10, W=10 => slot 0: member.
    BOOST_CHECK(PosVrfIsCommitteeMember(beta, 10, 10));
    // T >= W/w makes membership certain: w=1, W=4, slot in [0,4) < 4.
    for (int i = 0; i < 50; ++i) {
        uint256 b = ComputePosSeed(uint256(), i);
        BOOST_CHECK(PosVrfIsCommitteeMember(b, 1, 4));
    }

    // Statistical expected size: 4 unit-weight stakers, T=2 => each member
    // with probability 1/2; expected #members per slot = 2.
    g_pos_committee_size = 2;
    int members = 0;
    const int slots = 200;
    for (int i = 0; i < slots; ++i) {
        for (int k = 0; k < 4; ++k) {
            uint256 b = ComputePosSeed(uint256S(strprintf("0x%x", k)), i);
            if (PosVrfIsCommitteeMember(b, 1, 4)) members++;
        }
    }
    // E = 400; sd = sqrt(800*0.25) ~ 14. Allow generous bounds.
    BOOST_CHECK(members > 320);
    BOOST_CHECK(members < 480);

    g_pos_committee_size = old_size;
}

// Member eligibility commitments round-trip and reject malformed payloads.
BOOST_AUTO_TEST_CASE(pos_vrf_member_commitment_roundtrip)
{
    CPubKey member = MakeKey();
    std::vector<unsigned char> proof(VRF_PROOF_SIZE, 0xCD);

    CBlock block;
    CMutableTransaction coinbase;
    coinbase.vin.resize(1);
    coinbase.vout.emplace_back();
    coinbase.vout.back().scriptPubKey = BuildPosVrfCommitment(std::vector<unsigned char>(VRF_PROOF_SIZE, 0xAB)); // leader proof: different tag
    coinbase.vout.emplace_back();
    coinbase.vout.back().scriptPubKey = BuildPosVrfMemberCommitment(member, proof);
    block.vtx.push_back(MakeTransactionRef(coinbase));

    std::vector<PosVrfMember> members = ExtractPosVrfMembers(block);
    BOOST_REQUIRE_EQUAL(members.size(), 1U);
    BOOST_CHECK(members[0].pubkey == member);
    BOOST_CHECK(members[0].proof == proof);
    // The leader commitment is still independently extractable.
    BOOST_CHECK(ExtractPosVrfProof(block).has_value());

    // Truncated member payload is skipped.
    CBlock bad;
    CMutableTransaction cb2;
    cb2.vin.resize(1);
    cb2.vout.emplace_back();
    std::vector<unsigned char> short_proof(VRF_PROOF_SIZE - 1, 0xCD);
    cb2.vout.back().scriptPubKey = BuildPosVrfMemberCommitment(member, short_proof);
    bad.vtx.push_back(MakeTransactionRef(cb2));
    BOOST_CHECK(ExtractPosVrfMembers(bad).empty());
}

// Staking script: build/parse round-trip across CSV encodings, rejection of
// malformed scripts, and StakeFromTxOut qualification rules.
BOOST_AUTO_TEST_CASE(pos_stake_script_roundtrip)
{
    CPubKey staker = MakeKey();

    // Round-trips for smallint (OP_1..16), CScriptNum-push height CSV, and
    // time-based CSV (the BIP68 type flag set, 512-second units).
    const uint32_t time_csv = CTxIn::SEQUENCE_LOCKTIME_TYPE_FLAG | 2363u; // ~2 weeks
    for (uint32_t csv : {1u, 5u, 16u, 17u, 144u, 65535u, time_csv}) {
        CScript script = BuildStakeScript(staker, csv);
        auto parsed = ParseStakeScript(script);
        BOOST_REQUIRE_MESSAGE(parsed.has_value(), strprintf("csv=%u", csv));
        BOOST_CHECK(parsed->first == staker);
        BOOST_CHECK_EQUAL(parsed->second, csv);
    }

    // Rejections: zero csv, a stray reserved bit (0x10000), the disable flag,
    // wrong opcodes, trailing data, not a key.
    BOOST_CHECK(!ParseStakeScript(CScript() << (int64_t)0 << OP_CHECKSEQUENCEVERIFY << OP_DROP << ToByteVector(staker) << OP_CHECKSIG).has_value());
    BOOST_CHECK(!ParseStakeScript(CScript() << (int64_t)0x10000 << OP_CHECKSEQUENCEVERIFY << OP_DROP << ToByteVector(staker) << OP_CHECKSIG).has_value());
    BOOST_CHECK(!ParseStakeScript(CScript() << (int64_t)(CTxIn::SEQUENCE_LOCKTIME_DISABLE_FLAG | 5u) << OP_CHECKSEQUENCEVERIFY << OP_DROP << ToByteVector(staker) << OP_CHECKSIG).has_value());
    BOOST_CHECK(!ParseStakeScript(CScript() << (int64_t)5 << OP_CHECKLOCKTIMEVERIFY << OP_DROP << ToByteVector(staker) << OP_CHECKSIG).has_value());
    BOOST_CHECK(!ParseStakeScript(CScript() << (int64_t)5 << OP_CHECKSEQUENCEVERIFY << OP_DROP << ToByteVector(staker) << OP_CHECKSIGVERIFY).has_value());
    CScript trailing = BuildStakeScript(staker, 5);
    trailing << OP_TRUE;
    BOOST_CHECK(!ParseStakeScript(trailing).has_value());
    BOOST_CHECK(!ParseStakeScript(BuildPosChallenge(staker)).has_value());

    // StakeFromTxOut qualification.
    uint32_t old_unbonding = g_pos_unbonding_period;
    g_pos_unbonding_period = 10;
    CScript ok_script = BuildStakeScript(staker, 10);
    CTxOut ok_out(CConfidentialAsset(::policyAsset), CConfidentialValue(50000), ok_script);
    auto stake = StakeFromTxOut(ok_out);
    BOOST_REQUIRE(stake.has_value());
    BOOST_CHECK(stake->first == staker);
    BOOST_CHECK_EQUAL(stake->second, 50000U);

    // CSV below the unbonding floor does not count.
    CTxOut low_csv(CConfidentialAsset(::policyAsset), CConfidentialValue(50000), BuildStakeScript(staker, 9));
    BOOST_CHECK(!StakeFromTxOut(low_csv).has_value());
    // Wrong asset does not count.
    CAsset other_asset{uint256S("0xaa")};
    CTxOut wrong_asset(CConfidentialAsset(other_asset), CConfidentialValue(50000), ok_script);
    BOOST_CHECK(!StakeFromTxOut(wrong_asset).has_value());
    // Confidential (committed) value cannot carry verifiable weight.
    CConfidentialValue blinded;
    blinded.vchCommitment.assign(33, 0x08);
    blinded.vchCommitment[0] = 0x08;
    CTxOut blinded_out(CConfidentialAsset(::policyAsset), blinded, ok_script);
    BOOST_CHECK(!StakeFromTxOut(blinded_out).has_value());
    // Zero value does not count.
    CTxOut zero(CConfidentialAsset(::policyAsset), CConfidentialValue(0), ok_script);
    BOOST_CHECK(!StakeFromTxOut(zero).has_value());

    // A minimum unbonding lock beyond the 16-bit height-CSV range (the
    // whitepaper's ~2-week / >2016-BTC-block lock at fast slots) can only be
    // met by a time-based CSV; height-based outputs no longer qualify.
    int64_t old_slot = g_pos_slot_interval;
    g_pos_slot_interval = 10;             // 10s slots
    g_pos_unbonding_period = 120960;      // 2 weeks of 10s blocks (> 65535)
    // Required ~= 1,209,600 s. A max height CSV (65535 blocks = 655,350 s)
    // falls short; a time-based CSV of 2363 * 512 = 1,209,856 s clears it.
    CTxOut height_short(CConfidentialAsset(::policyAsset), CConfidentialValue(50000), BuildStakeScript(staker, 65535));
    BOOST_CHECK(!StakeFromTxOut(height_short).has_value());
    CScript time_script = BuildStakeScript(staker, CTxIn::SEQUENCE_LOCKTIME_TYPE_FLAG | 2363u);
    CTxOut time_ok(CConfidentialAsset(::policyAsset), CConfidentialValue(50000), time_script);
    auto time_stake = StakeFromTxOut(time_ok);
    BOOST_REQUIRE(time_stake.has_value());
    BOOST_CHECK_EQUAL(time_stake->second, 50000U);
    // Just-too-short time lock (one 512s unit under) is rejected.
    CScript time_short_script = BuildStakeScript(staker, CTxIn::SEQUENCE_LOCKTIME_TYPE_FLAG | 2361u);
    CTxOut time_short(CConfidentialAsset(::policyAsset), CConfidentialValue(50000), time_short_script);
    BOOST_CHECK(!StakeFromTxOut(time_short).has_value());

    g_pos_slot_interval = old_slot;
    g_pos_unbonding_period = old_unbonding;
}

// Registry layering: config + UTXO weights sum; UTXO add/sub mirror exactly.
BOOST_AUTO_TEST_CASE(pos_stake_registry_layers)
{
    StakeRegistry reg;
    CPubKey config_staker = MakeKey();
    CPubKey utxo_staker = MakeKey();
    CPubKey both = MakeKey();

    reg.SetStake(config_staker, 100);
    reg.SetStake(both, 100);
    reg.AddUtxoStake(utxo_staker, 250);
    reg.AddUtxoStake(both, 50);

    BOOST_CHECK_EQUAL(reg.GetWeight(config_staker), 100U);
    BOOST_CHECK_EQUAL(reg.GetWeight(utxo_staker), 250U);
    BOOST_CHECK_EQUAL(reg.GetWeight(both), 150U);
    BOOST_CHECK_EQUAL(reg.Size(), 3U);
    BOOST_CHECK_EQUAL(PosTotalWeight(reg), 500U);

    // Sub mirrors add; weight returns to the config layer alone.
    reg.SubUtxoStake(both, 50);
    BOOST_CHECK_EQUAL(reg.GetWeight(both), 100U);
    reg.SubUtxoStake(utxo_staker, 250);
    BOOST_CHECK_EQUAL(reg.GetWeight(utxo_staker), 0U);
    BOOST_CHECK_EQUAL(reg.Size(), 2U);
}

namespace {
//! A coinbase-shaped tx with no stake.
CMutableTransaction CoinbaseTx()
{
    CMutableTransaction tx;
    tx.vin.emplace_back();
    tx.vin[0].prevout.SetNull();
    tx.vout.emplace_back(CConfidentialAsset(::policyAsset), CConfidentialValue(0), CScript() << OP_TRUE);
    return tx;
}
CTxOut StakeOut(const CPubKey& p, uint32_t csv, CAmount amount)
{
    return CTxOut(CConfidentialAsset(::policyAsset), CConfidentialValue(amount), BuildStakeScript(p, csv));
}
} // namespace

// PosApplyBlockStake and PosRevertBlockStake must be exact inverses, including
// the corner case of a staking output created AND spent within the same block
// (the pubkey's post-block UTXO weight is zero and its registry entry erased).
// Undoing in the wrong order would leave spurious weight behind — a reorg-only
// consensus split. See src/pos.cpp.
BOOST_AUTO_TEST_CASE(pos_apply_revert_is_exact_inverse)
{
    StakeRegistry& reg = StakeRegistry::GetInstance();

    CPubKey p = MakeKey();   // created-and-spent within the block
    CPubKey q = MakeKey();   // pre-existing stake, untouched by the block
    const CAmount a = 70000;

    // tx1 creates p's staking output; tx2 spends it (same block).
    CMutableTransaction tx1;
    tx1.vin.emplace_back();
    tx1.vout.push_back(StakeOut(p, 100, a));
    CMutableTransaction tx2;
    tx2.vin.emplace_back(COutPoint(tx1.GetHash(), 0));
    tx2.vout.emplace_back(CConfidentialAsset(::policyAsset), CConfidentialValue(a), CScript() << OP_TRUE);

    CBlock block;
    block.vtx.push_back(MakeTransactionRef(CoinbaseTx()));
    block.vtx.push_back(MakeTransactionRef(tx1));
    block.vtx.push_back(MakeTransactionRef(tx2));

    // Undo data covers every tx but the coinbase. tx2 spent p's staking output.
    CBlockUndo undo;
    undo.vtxundo.emplace_back();                 // tx1: its inputs aren't stake
    CTxUndo tx2_undo;
    tx2_undo.vprevout.emplace_back(StakeOut(p, 100, a), /*nHeightIn=*/1, /*fCoinBaseIn=*/false);
    undo.vtxundo.push_back(tx2_undo);

    reg.Clear();
    reg.AddUtxoStake(q, 500); // a baseline staker the block must not disturb

    PosApplyBlockStake(block, undo, 100);
    // p was created and spent in the same block → net zero, entry erased.
    BOOST_CHECK_EQUAL(reg.GetWeight(p), 0U);
    BOOST_CHECK_EQUAL(reg.GetWeight(q), 500U);

    PosRevertBlockStake(block, undo, 100);
    // The exact inverse: p stays absent (the ordering bug would leave it at a),
    // q is untouched.
    BOOST_CHECK_EQUAL(reg.GetWeight(p), 0U);
    BOOST_CHECK_EQUAL(reg.GetWeight(q), 500U);
    BOOST_CHECK_EQUAL(reg.Size(), 1U);

    // Also the ordinary case: a block that only *creates* a staking output, and
    // one that only *spends* a pre-existing one, both invert cleanly.
    CMutableTransaction create_only;
    create_only.vin.emplace_back();
    create_only.vout.push_back(StakeOut(p, 100, a));
    CBlock cblock;
    cblock.vtx.push_back(MakeTransactionRef(CoinbaseTx()));
    cblock.vtx.push_back(MakeTransactionRef(create_only));
    CBlockUndo cundo;
    cundo.vtxundo.emplace_back();

    reg.Clear();
    PosApplyBlockStake(cblock, cundo, 101);
    BOOST_CHECK_EQUAL(reg.GetWeight(p), (uint64_t)a);
    PosRevertBlockStake(cblock, cundo, 101);
    BOOST_CHECK_EQUAL(reg.GetWeight(p), 0U);
    BOOST_CHECK_EQUAL(reg.Size(), 0U);

    reg.Clear();
}

// Checkpoint payloads round-trip and reject malformed input.
BOOST_AUTO_TEST_CASE(pos_checkpoint_payload_roundtrip)
{
    uint256 hash = uint256S("0x1234567890abcdef1234567890abcdef1234567890abcdef1234567890abcdef");
    for (uint32_t height : {0u, 1u, 65536u, 0xFFFFFFFFu}) {
        std::vector<unsigned char> payload = BuildCheckpointPayload(hash, height);
        BOOST_CHECK_EQUAL(payload.size(), 7U + 32U + 4U);
        auto parsed = ParseCheckpointPayload(payload);
        BOOST_REQUIRE(parsed.has_value());
        BOOST_CHECK(parsed->first == hash);
        BOOST_CHECK_EQUAL(parsed->second, height);
    }
    // Wrong tag.
    std::vector<unsigned char> bad = BuildCheckpointPayload(hash, 5);
    bad[0] ^= 0x01;
    BOOST_CHECK(!ParseCheckpointPayload(bad).has_value());
    // Wrong sizes.
    std::vector<unsigned char> shorter = BuildCheckpointPayload(hash, 5);
    shorter.pop_back();
    BOOST_CHECK(!ParseCheckpointPayload(shorter).has_value());
    std::vector<unsigned char> longer = BuildCheckpointPayload(hash, 5);
    longer.push_back(0);
    BOOST_CHECK(!ParseCheckpointPayload(longer).has_value());
    BOOST_CHECK(!ParseCheckpointPayload({}).has_value());
}

// Public fixed-size committee (impl spec Option A): the quorum derives from
// the ACTUAL committee size with a +1 at odd sizes, so any two quorums overlap
// in at least 2 members at every size; the committee itself is the schedule
// prefix capped at min(pool, cap).
BOOST_AUTO_TEST_CASE(pos_public_committee_quorum_and_size)
{
    // Quorum table: identical to PosQuorum at even k (51-of-100, 126-of-250),
    // one higher at odd k.
    BOOST_CHECK_EQUAL(PosPublicQuorum(0), 0);
    BOOST_CHECK_EQUAL(PosPublicQuorum(1), 1);
    BOOST_CHECK_EQUAL(PosPublicQuorum(2), 2);
    BOOST_CHECK_EQUAL(PosPublicQuorum(3), 3);
    BOOST_CHECK_EQUAL(PosPublicQuorum(4), 3);
    BOOST_CHECK_EQUAL(PosPublicQuorum(5), 4);
    BOOST_CHECK_EQUAL(PosPublicQuorum(59), 31);
    BOOST_CHECK_EQUAL(PosPublicQuorum(100), 51);
    BOOST_CHECK_EQUAL(PosPublicQuorum(249), 126);
    BOOST_CHECK_EQUAL(PosPublicQuorum(250), 126);
    BOOST_CHECK_EQUAL(PosPublicQuorum(251), 127);
    // The overlap invariant that makes disjoint quorums impossible: two
    // quorums out of k members share at least 2q - k >= 2 signers, at every
    // size from 2 upward, and the quorum never exceeds the committee.
    for (int k = 1; k <= 400; ++k) {
        const int q = PosPublicQuorum(k);
        BOOST_CHECK_LE(q, k);
        if (k >= 2) BOOST_CHECK_GE(2 * q - k, 2);
    }

    // Committee size and membership: min(pool, cap), exactly the schedule
    // prefix, and the slot quorum follows the flag. Under the bitfield
    // certificate a member must have a REGISTERED BLS key, so every staker is
    // registered here (a dummy 48-byte key; the committee filter checks only
    // presence, not the key's validity).
    StakeRegistry& reg = StakeRegistry::GetInstance();
    reg.Clear();
    std::vector<CPubKey> stakers;
    for (int i = 0; i < 5; ++i) {
        CPubKey p = MakeKey();
        stakers.push_back(p);
        reg.SetStake(p, 100);
        reg.SetBls(p, std::vector<unsigned char>(48, (unsigned char)(i + 1)));
    }
    const uint256 seed = ComputePosSeed(uint256S("0x07"), 42);

    g_pos_committee_size = 3;
    BOOST_CHECK_EQUAL(PosPublicCommitteeSize(reg), 3);
    std::set<CPubKey> committee = PosPublicCommitteeSet(reg, seed);
    BOOST_CHECK_EQUAL(committee.size(), 3U);
    {
        std::vector<CPubKey> schedule = PosSchedule(reg, seed);
        for (size_t i = 0; i < schedule.size(); ++i) {
            BOOST_CHECK_EQUAL(committee.count(schedule[i]), i < 3 ? 1U : 0U);
        }
    }

    g_pos_committee_size = 10; // pool below the cap: the committee is everyone
    BOOST_CHECK_EQUAL(PosPublicCommitteeSize(reg), 5);
    BOOST_CHECK_EQUAL(PosPublicCommitteeSet(reg, seed).size(), 5U);

    g_pos_public_committee = true;
    BOOST_CHECK_EQUAL(PosSlotQuorum(reg), PosPublicQuorum(5)); // 4-of-5 (odd bump)
    g_pos_committee_size = 4;
    BOOST_CHECK_EQUAL(PosSlotQuorum(reg), 3); // 3-of-4
    g_pos_public_committee = false;
    BOOST_CHECK_EQUAL(PosSlotQuorum(reg), PosQuorum(4)); // nominal when off

    g_pos_committee_size = DEFAULT_POS_COMMITTEE_SIZE;
    reg.Clear();
}

// Runtime UTXO-layer BLS registration (impl spec Option A phase 2): the BLS
// key rides in the staking output, round-trips through the script, and the
// registry's UTXO-BLS layer follows the staker's weight lifecycle (dropped
// when the last output is spent) so it is reorg-safe.
BOOST_AUTO_TEST_CASE(pos_stake_bls_registration)
{
    const CPubKey staker = MakeKey();
    const std::vector<unsigned char> blspub(48, 0x11), pop(96, 0x22);

    // Round-trip through the staking script (with and without a registration).
    CScript reg_script = BuildStakeScript(staker, 10, blspub, pop);
    auto full = ParseStakeScriptFull(reg_script);
    BOOST_REQUIRE(full.has_value());
    BOOST_CHECK(full->pubkey == staker);
    BOOST_CHECK_EQUAL(full->csv, 10U);
    BOOST_CHECK(full->bls_pubkey == blspub);
    BOOST_CHECK(full->bls_pop == pop);
    // The plain parser still returns pubkey + csv, and the spend template is
    // unchanged (the extra pushes are dropped).
    auto plain = ParseStakeScript(reg_script);
    BOOST_REQUIRE(plain.has_value());
    BOOST_CHECK(plain->first == staker);
    auto bls = ParseStakeBlsRegistration(reg_script);
    BOOST_REQUIRE(bls.has_value());
    BOOST_CHECK(bls->first == blspub);
    // An output with no registration parses fine and carries no BLS key.
    CScript plain_script = BuildStakeScript(staker, 10);
    auto full2 = ParseStakeScriptFull(plain_script);
    BOOST_REQUIRE(full2.has_value());
    BOOST_CHECK(full2->bls_pubkey.empty());
    BOOST_CHECK(!ParseStakeBlsRegistration(plain_script).has_value());
    // A malformed registration (wrong PoP size) is rejected wholesale.
    CScript bad;
    bad << (int64_t)10 << OP_CHECKSEQUENCEVERIFY << OP_DROP
        << blspub << OP_DROP << std::vector<unsigned char>(50, 0) << OP_DROP
        << ToByteVector(staker) << OP_CHECKSIG;
    BOOST_CHECK(!ParseStakeScriptFull(bad).has_value());

    // Registry UTXO-BLS lifecycle: the key is present while the staker has UTXO
    // weight and vanishes when the last output is spent.
    StakeRegistry& reg = StakeRegistry::GetInstance();
    reg.Clear();
    reg.AddUtxoStake(staker, 100, blspub);       // first output
    BOOST_CHECK(reg.HasBls(staker));
    BOOST_CHECK(reg.GetBls(staker) == blspub);
    reg.AddUtxoStake(staker, 50, blspub);        // second output, same key
    reg.SubUtxoStake(staker, 50, 0, true);       // spend one — key stays
    BOOST_CHECK(reg.HasBls(staker));
    reg.SubUtxoStake(staker, 100, 0, true);      // spend the last — key gone
    BOOST_CHECK(!reg.HasBls(staker));
    BOOST_CHECK(reg.GetBls(staker).empty());

    // The key belongs to the outputs that CARRY it, not to the staker's
    // weight. A BLS-less output beside a registered one keeps the weight when
    // the registered output goes (spent, or reorged away), and the key must go
    // with it, as a rebuild from the UTXO set would have it; otherwise a
    // running node and a restarted one disagree on committee membership.
    reg.Clear();
    reg.AddUtxoStake(staker, 100);               // no registration
    reg.AddUtxoStake(staker, 50, blspub);        // the registered output
    BOOST_CHECK(reg.HasBls(staker));
    reg.SubUtxoStake(staker, 50, 0, true);       // the registered output leaves
    BOOST_CHECK(!reg.HasBls(staker));
    BOOST_CHECK_EQUAL(reg.GetWeight(staker), 100U);
    reg.AddUtxoStake(staker, 50, blspub);        // it comes back (reconsidered)
    BOOST_CHECK(reg.HasBls(staker));
    reg.SubUtxoStake(staker, 100, 0, false);     // the BLS-less output leaves
    BOOST_CHECK(reg.HasBls(staker));             // key stays with its output
    BOOST_CHECK_EQUAL(reg.GetWeight(staker), 50U);

    // Config layer takes precedence over the UTXO layer.
    const std::vector<unsigned char> cfgkey(48, 0x33);
    reg.Clear();
    reg.SetBls(staker, cfgkey);
    reg.AddUtxoStake(staker, 100, blspub);
    BOOST_CHECK(reg.GetBls(staker) == cfgkey);

    // Wholesale rebuild (startup scan) restores the UTXO-BLS layer.
    reg.Clear();
    std::map<CPubKey, uint64_t> w{{staker, 100}};
    std::map<CPubKey, std::vector<unsigned char>> b{{staker, blspub}};
    reg.SetUtxoStake(std::move(w), std::move(b));
    BOOST_CHECK(reg.GetBls(staker) == blspub);
    reg.Clear();
}

// The staking key's authorization of a BLS registration: its codec, what it
// commits to, and the rule that a staker's newest registering output decides.
static constexpr uint32_t EXPIRY{1000};

BOOST_AUTO_TEST_CASE(pos_record_authorization)
{
    CKey key, other;
    key.MakeNewKey(/*fCompressed=*/true);
    other.MakeNewKey(/*fCompressed=*/true);
    const CPubKey controller = key.GetPubKey(), signer = other.GetPubKey();
    const CScript record = BuildDelegationScript(controller, signer);
    const CScript other_record = BuildDelegationScript(controller, controller);
    const uint256 genesis = uint256S("0x01"), other_genesis = uint256S("0x02");
    const COutPoint first(uint256S("0x0a"), 3), other_first(uint256S("0x0a"), 4);

    // The codec is canonical, and is not the BLS authorization's.
    std::vector<unsigned char> sig;
    BOOST_REQUIRE(PosSignRecordAuth(key, genesis, record, first, EXPIRY, sig));
    BOOST_REQUIRE_EQUAL(sig.size(), 64U);
    const CScript auth = BuildRecordAuthScript(1, EXPIRY, sig);
    BOOST_CHECK_EQUAL(auth.size(), 77U);
    const auto parsed = ParseRecordAuthScript(auth);
    BOOST_REQUIRE(parsed);
    BOOST_CHECK_EQUAL(parsed->first, 1U);
    BOOST_CHECK(parsed->second.sig == sig);
    BOOST_CHECK(!ParseStakeAuthScript(auth));
    BOOST_CHECK(!ParseRecordAuthScript(BuildStakeAuthScript(1, EXPIRY, sig)));
    CScript padded = auth;
    padded << OP_0;
    BOOST_CHECK(!ParseRecordAuthScript(padded));

    // The message commits to the chain, the record's bytes and the outpoint, and
    // lives in its own domain.
    const uint256 h = PosRecordAuthHash(genesis, record, first, EXPIRY);
    BOOST_CHECK(h != PosRecordAuthHash(other_genesis, record, first, EXPIRY));
    BOOST_CHECK(h != PosRecordAuthHash(genesis, other_record, first, EXPIRY));
    BOOST_CHECK(h != PosRecordAuthHash(genesis, record, other_first, EXPIRY));
    BOOST_CHECK(h != PosStakeAuthHash(genesis, record, first, EXPIRY)); // same shape, another tag

    const auto tx_with = [&](const COutPoint& in, const CScript& rec, const CScript& a) {
        CMutableTransaction m;
        m.vin.emplace_back(in);
        m.vout.emplace_back(CAsset(), 1, CScript() << OP_TRUE);
        m.vout.emplace_back(CAsset(), 1, rec);
        m.vout.emplace_back(CAsset(), 0, a);
        return CTransaction(m);
    };
    {
        const CTransaction tx = tx_with(first, record, auth);
        const auto auths = PosRecordAuths(tx);
        BOOST_REQUIRE(auths);
        BOOST_CHECK(PosVerifyRecordAuth(tx, *auths, 1, controller, genesis, EXPIRY) == PosAuthCheck::VALID);
        BOOST_CHECK(PosVerifyRecordAuth(tx, *auths, 1, signer, genesis, EXPIRY) != PosAuthCheck::VALID);         // the other key
        BOOST_CHECK(PosVerifyRecordAuth(tx, *auths, 0, controller, genesis, EXPIRY) != PosAuthCheck::VALID);     // names another output
        BOOST_CHECK(PosVerifyRecordAuth(tx, *auths, 9, controller, genesis, EXPIRY) != PosAuthCheck::VALID);     // past the end
        BOOST_CHECK(PosVerifyRecordAuth(tx, *auths, 1, controller, other_genesis, EXPIRY) != PosAuthCheck::VALID); // another chain
    }
    {
        // Copied to a transaction with another first input, or to another record.
        const CTransaction moved = tx_with(other_first, record, auth);
        BOOST_CHECK(PosVerifyRecordAuth(moved, *PosRecordAuths(moved), 1, controller, genesis, EXPIRY) != PosAuthCheck::VALID);
        const CTransaction changed = tx_with(first, other_record, auth);
        BOOST_CHECK(PosVerifyRecordAuth(changed, *PosRecordAuths(changed), 1, controller, genesis, EXPIRY) != PosAuthCheck::VALID);
    }
    {
        // Two statements naming one output void them both.
        CMutableTransaction m(tx_with(first, record, auth));
        m.vout.emplace_back(CAsset(), 0, auth);
        BOOST_CHECK(!PosRecordAuths(CTransaction(m)));
    }
    {
        // A coinbase has no outpoint to bind to.
        CMutableTransaction m(tx_with(COutPoint(), record, auth));
        m.vin[0].prevout.SetNull();
        const CTransaction cb(m);
        BOOST_REQUIRE(cb.IsCoinBase());
        BOOST_CHECK(PosVerifyRecordAuth(cb, *PosRecordAuths(cb), 1, controller, genesis, EXPIRY) != PosAuthCheck::VALID);
    }
    {
        // A payout record: the signature covers every field.
        PosPayoutPolicy policy;
        policy.mode = PosPayoutMode::DIRECT;
        policy.activation = 5000;
        policy.script = CScript() << OP_TRUE;
        PosPayoutPolicy redirected = policy;
        redirected.script = CScript() << OP_FALSE;
        const CScript payout = BuildPayoutScript(signer, policy);
        std::vector<unsigned char> payout_sig;
        BOOST_REQUIRE(PosSignRecordAuth(other, genesis, payout, first, EXPIRY, payout_sig));
        const CScript payout_auth = BuildRecordAuthScript(1, EXPIRY, payout_sig);
        const CTransaction ok = tx_with(first, payout, payout_auth);
        BOOST_CHECK(PosVerifyRecordAuth(ok, *PosRecordAuths(ok), 1, signer, genesis, EXPIRY) == PosAuthCheck::VALID);
        const CTransaction bad = tx_with(first, BuildPayoutScript(signer, redirected), payout_auth);
        BOOST_CHECK(PosVerifyRecordAuth(bad, *PosRecordAuths(bad), 1, signer, genesis, EXPIRY) != PosAuthCheck::VALID);
    }
}

BOOST_AUTO_TEST_CASE(pos_stake_bls_authorization)
{
    CKey key, other;
    key.MakeNewKey(/*fCompressed=*/true);
    other.MakeNewKey(/*fCompressed=*/true);
    const CPubKey staker = key.GetPubKey();
    const std::vector<unsigned char> bls(48, 0x11), bls2(48, 0x22), pop(96, 0x33);
    const uint256 genesis = uint256S("0x01"), other_genesis = uint256S("0x02");
    const COutPoint first(uint256S("0x0a"), 3), other_first(uint256S("0x0a"), 4);

    const CScript stake_script = BuildStakeScript(staker, 10, bls, pop);

    // The codec is canonical: one encoding, and nothing else parses.
    std::vector<unsigned char> sig;
    BOOST_REQUIRE(PosSignStakeAuth(key, genesis, stake_script, first, EXPIRY, sig));
    BOOST_REQUIRE_EQUAL(sig.size(), 64U);
    for (uint32_t n : {0U, 1U, 16U, 17U, 300U}) {
        const auto parsed = ParseStakeAuthScript(BuildStakeAuthScript(n, EXPIRY, sig));
        BOOST_REQUIRE(parsed.has_value());
        BOOST_CHECK_EQUAL(parsed->first, n);
        BOOST_CHECK(parsed->second.sig == sig);
    }
    BOOST_CHECK(BuildStakeAuthScript(16, EXPIRY, sig).size() <= MAX_OP_RETURN_RELAY);
    const std::vector<unsigned char> marker{'S', 'E', 'Q', 'B', 'L', 'S'};
    BOOST_CHECK(!ParseStakeAuthScript(CScript() << OP_RETURN << marker << std::vector<unsigned char>{1} << 1000 << sig)); // not minimal
    BOOST_CHECK(!ParseStakeAuthScript(CScript() << OP_RETURN << marker << 1 << 1000 << std::vector<unsigned char>(63, 1)));
    BOOST_CHECK(!ParseStakeAuthScript(CScript() << OP_RETURN << marker << 1 << 1000 << sig << OP_1));
    BOOST_CHECK(!ParseStakeAuthScript(CScript() << marker << 1 << 1000 << sig));
    BOOST_CHECK(!ParseStakeAuthScript(CScript() << OP_RETURN << marker << -1 << 1000 << sig));

    // The hash commits to every field, and to the whole output script: the
    // staker, the BLS key, the unbonding delay and any vesting lock.
    const uint256 h = PosStakeAuthHash(genesis, stake_script, first, EXPIRY);
    BOOST_CHECK(h != PosStakeAuthHash(other_genesis, stake_script, first, EXPIRY));
    BOOST_CHECK(h != PosStakeAuthHash(genesis, BuildStakeScript(other.GetPubKey(), 10, bls, pop), first, EXPIRY));
    BOOST_CHECK(h != PosStakeAuthHash(genesis, BuildStakeScript(staker, 10, bls2, pop), first, EXPIRY));
    BOOST_CHECK(h != PosStakeAuthHash(genesis, BuildStakeScript(staker, 11, bls, pop), first, EXPIRY));
    BOOST_CHECK(h != PosStakeAuthHash(genesis, BuildStakeScript(staker, 10, bls, pop, 4000000000), first, EXPIRY));
    BOOST_CHECK(h != PosStakeAuthHash(genesis, stake_script, other_first, EXPIRY));

    ParsedStake parsed;
    parsed.pubkey = staker;
    parsed.bls_pubkey = bls;
    parsed.bls_pop = pop;
    CMutableTransaction mtx;
    mtx.vin.emplace_back(first);
    mtx.vout.emplace_back(Params().GetConsensus().pegged_asset, 1000, stake_script);
    mtx.vout.emplace_back(Params().GetConsensus().pegged_asset, 0, BuildStakeAuthScript(0, EXPIRY, sig));
    {
        const CTransaction tx(mtx);
        const auto auths = PosStakeAuths(tx);
        BOOST_REQUIRE(auths.has_value());
        BOOST_CHECK(PosVerifyStakeAuth(tx, *auths, 0, parsed, genesis, EXPIRY) == PosAuthCheck::VALID);
        BOOST_CHECK(PosVerifyStakeAuth(tx, *auths, 1, parsed, genesis, EXPIRY) != PosAuthCheck::VALID);         // names another output
        BOOST_CHECK(PosVerifyStakeAuth(tx, *auths, 0, parsed, other_genesis, EXPIRY) != PosAuthCheck::VALID);   // another chain
        ParsedStake other_key = parsed;
        other_key.pubkey = other.GetPubKey();
        BOOST_CHECK(PosVerifyStakeAuth(tx, *auths, 0, other_key, genesis, EXPIRY) != PosAuthCheck::VALID);      // another staker
    }
    for (const CScript& changed : {BuildStakeScript(staker, 10, bls2, pop),         // another BLS key
                                   BuildStakeScript(staker, 12, bls, pop),          // another unbonding delay
                                   BuildStakeScript(staker, 10, bls, pop, 4000000000)}) { // a lock the statement does not name
        CMutableTransaction m = mtx;
        m.vout[0].scriptPubKey = changed;
        const CTransaction tx(m);
        BOOST_CHECK(PosVerifyStakeAuth(tx, *PosStakeAuths(tx), 0, parsed, genesis, EXPIRY) == PosAuthCheck::INVALID);
    }
    {
        CMutableTransaction moved = mtx;                                          // another first input
        moved.vin[0].prevout = other_first;
        const CTransaction tx(moved);
        BOOST_CHECK(PosVerifyStakeAuth(tx, *PosStakeAuths(tx), 0, parsed, genesis, EXPIRY) != PosAuthCheck::VALID);
    }
    {
        CMutableTransaction twice = mtx;                                          // two naming one output
        twice.vout.push_back(mtx.vout[1]);
        BOOST_CHECK(!PosStakeAuths(CTransaction(twice)).has_value());
    }
    {
        // A coinbase has no outpoint to bind to, even with a signature over its null one.
        CMutableTransaction cb = mtx;
        cb.vin[0].prevout.SetNull();
        std::vector<unsigned char> cb_sig;
        BOOST_REQUIRE(PosSignStakeAuth(key, genesis, stake_script, cb.vin[0].prevout, EXPIRY, cb_sig));
        cb.vout[1].scriptPubKey = BuildStakeAuthScript(0, EXPIRY, cb_sig);
        const CTransaction tx(cb);
        BOOST_REQUIRE(tx.IsCoinBase());
        BOOST_CHECK(PosVerifyStakeAuth(tx, *PosStakeAuths(tx), 0, parsed, genesis, EXPIRY) != PosAuthCheck::VALID);
    }

    // The newest registering output decides, and a spend gives way to the next.
    StakeRegistry& reg = StakeRegistry::GetInstance();
    reg.Clear();
    reg.AddUtxoStake(staker, 1000);
    reg.AddUtxoStake(staker, 38, bls, /*height=*/10);       // an older registration
    BOOST_CHECK(reg.GetBls(staker) == bls);
    reg.AddUtxoStake(staker, 500, bls2, /*height=*/20);     // a newer one replaces it
    BOOST_CHECK(reg.GetBls(staker) == bls2);
    BOOST_CHECK(reg.GetBlsWithout(staker, {{20, 1}}) == bls);
    BOOST_CHECK(reg.GetBlsWithout(staker, {{10, 1}}) == bls2);
    BOOST_CHECK(reg.GetBlsWithout(staker, {{10, 1}, {20, 1}}).empty());
    reg.AddUtxoStake(staker, 500, bls2, /*height=*/20);     // a second output at that height
    BOOST_CHECK(reg.GetBlsWithout(staker, {{20, 1}}) == bls2);
    reg.SubUtxoStake(staker, 500, 20, true);
    BOOST_CHECK(reg.GetBls(staker) == bls2);
    reg.SubUtxoStake(staker, 500, 20, true);                // the newest is gone
    BOOST_CHECK(reg.GetBls(staker) == bls);
    reg.AddUtxoStake(staker, 500, bls2, /*height=*/20);     // a reorg puts it back
    BOOST_CHECK(reg.GetBls(staker) == bls2);

    // A rebuild from the UTXO set agrees, whatever order the coins come in.
    PosBlsByHeight by_height;
    by_height[20] = {bls2, 1};
    by_height[10] = {bls, 1};
    std::map<CPubKey, PosBlsByHeight> rebuilt{{staker, by_height}};
    std::map<CPubKey, uint64_t> weights{{staker, 2038}};
    reg.Clear();
    reg.SetUtxoStake(std::move(weights), {}, {}, {}, {}, {}, std::move(rebuilt));
    BOOST_CHECK(reg.GetBls(staker) == bls2);

    // A configured key is the operator's and outranks every output.
    reg.SetBls(staker, std::vector<unsigned char>(48, 0x44));
    BOOST_CHECK(reg.GetBls(staker) == std::vector<unsigned char>(48, 0x44));
    BOOST_CHECK(reg.GetConfigBls(staker) == std::vector<unsigned char>(48, 0x44));

    reg.Clear();
}

// A statement is valid in a block at or below its signed expiry height, and only
// a statement whose signature holds is ever reported as expired.
BOOST_AUTO_TEST_CASE(pos_authorization_expiry)
{
    CKey key;
    key.MakeNewKey(/*fCompressed=*/true);
    const CPubKey staker = key.GetPubKey();
    const std::vector<unsigned char> bls(48, 0x11), pop(96, 0x33);
    const uint256 genesis = uint256S("0x01");
    const COutPoint first(uint256S("0x0a"), 3);
    const uint32_t expiry = 500;
    const CScript stake_script = BuildStakeScript(staker, 10, bls, pop);
    BOOST_CHECK(PosStakeAuthHash(genesis, stake_script, first, expiry) != PosStakeAuthHash(genesis, stake_script, first, expiry + 1));
    const CScript record = BuildDelegationScript(staker, staker);
    BOOST_CHECK(PosRecordAuthHash(genesis, record, first, expiry) != PosRecordAuthHash(genesis, record, first, expiry + 1));

    // Every width a height can take, and nothing else.
    const std::vector<unsigned char> sig64(64, 7);
    for (uint32_t e : {1U, 16U, 17U, 127U, 128U, 32767U, 32768U, 8388607U, 8388608U, 0x7fffffffU}) {
        const CScript s = BuildStakeAuthScript(300, e, sig64);
        const auto parsed = ParseStakeAuthScript(s);
        BOOST_REQUIRE(parsed.has_value());
        BOOST_CHECK_EQUAL(parsed->second.expiry, e);
        BOOST_CHECK(s.size() <= MAX_OP_RETURN_RELAY);
    }
    const std::vector<unsigned char> marker{'S', 'E', 'Q', 'B', 'L', 'S'};
    BOOST_CHECK(!ParseStakeAuthScript(CScript() << OP_RETURN << marker << 1 << 0 << sig64));    // zero
    BOOST_CHECK(!ParseStakeAuthScript(CScript() << OP_RETURN << marker << 1 << -5 << sig64));   // negative
    BOOST_CHECK(!ParseStakeAuthScript(CScript() << OP_RETURN << marker << 1 << int64_t{0x80000000} << sig64)); // five bytes
    BOOST_CHECK(!ParseStakeAuthScript(CScript() << OP_RETURN << marker << 1 << std::vector<unsigned char>{5, 0} << sig64)); // not minimal
    BOOST_CHECK(!ParseStakeAuthScript(CScript() << OP_RETURN << marker << 1 << sig64));         // absent

    std::vector<unsigned char> sig;
    BOOST_REQUIRE(PosSignStakeAuth(key, genesis, stake_script, first, expiry, sig));
    ParsedStake parsed;
    parsed.pubkey = staker;
    parsed.bls_pubkey = bls;
    parsed.bls_pop = pop;
    CMutableTransaction mtx;
    mtx.vin.emplace_back(first);
    mtx.vout.emplace_back(Params().GetConsensus().pegged_asset, 1000, stake_script);
    mtx.vout.emplace_back(Params().GetConsensus().pegged_asset, 0, BuildStakeAuthScript(0, expiry, sig));
    const CTransaction tx(mtx);
    const auto auths = *PosStakeAuths(tx);
    BOOST_CHECK(PosVerifyStakeAuth(tx, auths, 0, parsed, genesis, 1) == PosAuthCheck::VALID);
    BOOST_CHECK(PosVerifyStakeAuth(tx, auths, 0, parsed, genesis, expiry) == PosAuthCheck::VALID);
    BOOST_CHECK(PosVerifyStakeAuth(tx, auths, 0, parsed, genesis, expiry + 1) == PosAuthCheck::EXPIRED);

    // The expiry is signed: moving it voids the statement, at any height.
    CMutableTransaction moved = mtx;
    moved.vout[1].scriptPubKey = BuildStakeAuthScript(0, expiry + 100, sig);
    const CTransaction moved_tx(moved);
    BOOST_CHECK(PosVerifyStakeAuth(moved_tx, *PosStakeAuths(moved_tx), 0, parsed, genesis, expiry) == PosAuthCheck::INVALID);
    BOOST_CHECK(PosVerifyStakeAuth(moved_tx, *PosStakeAuths(moved_tx), 0, parsed, genesis, expiry + 200) == PosAuthCheck::INVALID);
}

// A fee bump carries a statement as it is or refuses. The function takes no key,
// so nothing that reaches it can come out carrying a signature it did not bring.
BOOST_AUTO_TEST_CASE(pos_fee_bump_carries_statements)
{
    CKey key;
    key.MakeNewKey(/*fCompressed=*/true);
    const CPubKey staker = key.GetPubKey();
    const std::vector<unsigned char> bls(48, 0x11), pop(96, 0x33);
    const uint256 genesis = uint256S("0x01");
    const COutPoint first(uint256S("0x0a"), 3), second(uint256S("0x0b"), 1);
    const uint32_t expiry = 500;
    const CAsset asset = Params().GetConsensus().pegged_asset;
    const CScript stake_script = BuildStakeScript(staker, 10, bls, pop);
    const CScript change = CScript() << OP_TRUE;
    ParsedStake parsed;
    parsed.pubkey = staker;
    parsed.bls_pubkey = bls;
    parsed.bls_pop = pop;
    const auto sign = [&]() {
        std::vector<unsigned char> sig;
        BOOST_REQUIRE(PosSignStakeAuth(key, genesis, stake_script, first, expiry, sig));
        return sig;
    };
    const auto with_outputs = [&](const std::vector<COutPoint>& ins, const std::vector<CTxOut>& outs) {
        CMutableTransaction m;
        for (const COutPoint& in : ins) m.vin.emplace_back(in);
        m.vout = outs;
        return m;
    };
    const std::vector<unsigned char> sig = sign();
    const CTxOut stake(asset, 1000, stake_script), pay(asset, 77, change);
    const CTxOut auth(asset, 0, BuildStakeAuthScript(0, expiry, sig));
    const CTransaction old_tx(with_outputs({first, second}, {stake, auth, pay}));
    const auto refused = [&](const CTransaction& from, CMutableTransaction m, const std::string& why, int height = 100) {
        const CMutableTransaction before = m;
        const auto refusal = PosCarryAuthStatements(from, m, genesis, height);
        BOOST_REQUIRE(refusal.has_value());
        BOOST_CHECK(refusal->find(why) != std::string::npos);
        BOOST_CHECK(refusal->find("issue the operation again") != std::string::npos);
        // A refusal changes nothing.
        BOOST_REQUIRE_EQUAL(m.vin.size(), before.vin.size());
        for (size_t i = 0; i < m.vin.size(); ++i) BOOST_CHECK(m.vin[i].prevout == before.vin[i].prevout);
        BOOST_CHECK(m.vout == before.vout);
    };

    {
        // Shuffled: the first input returns to the front, the index follows its
        // output, and the signature and expiry are the original bytes.
        CMutableTransaction m = with_outputs({second, first}, {pay, auth, stake});
        BOOST_CHECK(!PosCarryAuthStatements(old_tx, m, genesis, expiry));
        BOOST_CHECK(m.vin[0].prevout == first);
        BOOST_CHECK(m.vout[1].scriptPubKey == BuildStakeAuthScript(2, expiry, sig));
        const CTransaction tx(m);
        BOOST_CHECK(PosVerifyStakeAuth(tx, *PosStakeAuths(tx), 2, parsed, genesis, expiry) == PosAuthCheck::VALID);
    }
    refused(old_tx, with_outputs({first, second}, {stake, auth, pay}), "expired", expiry + 1);
    refused(old_tx, with_outputs({second}, {stake, auth, pay}), "first input");
    refused(old_tx, with_outputs({first}, {CTxOut(asset, 999, stake_script), auth, pay}), "output a stake statement names");
    refused(old_tx, with_outputs({first}, {CTxOut(asset, 1000, change), auth, pay}), "output a stake statement names");
    refused(old_tx, with_outputs({first}, {stake, pay}), "lost a stake statement");
    {
        // A shuffle cannot be undone once an output is blinded.
        CMutableTransaction m = with_outputs({second, first}, {stake, auth, pay});
        m.vout[2].nValue.vchCommitment = std::vector<unsigned char>(33, 0x08);
        refused(old_tx, m, "first input");
    }
    {
        // A placeholder in the transaction is never turned into a statement,
        // whatever the layout.
        const CTxOut fake(asset, 0, BuildStakeAuthScript(0, expiry, std::vector<unsigned char>(64, 0)));
        const CTransaction placeholder(with_outputs({first}, {stake, fake, pay}));
        refused(placeholder, with_outputs({first}, {stake, fake, pay}), "does not verify");
        // Nor one naming an output that registers nothing.
        const CTxOut stray(asset, 0, BuildStakeAuthScript(2, expiry, sig));
        const CTransaction misnamed(with_outputs({first}, {stake, stray, pay}));
        refused(misnamed, with_outputs({first}, {stake, stray, pay}), "does not verify");
        // Nor two for one output.
        const CTransaction doubled(with_outputs({first}, {stake, auth, auth, pay}));
        refused(doubled, with_outputs({first}, {stake, auth, auth, pay}), "two stake statements");
    }
    {
        // Twins: each statement follows its own output, by value where they differ...
        const std::vector<unsigned char> a = sign(), b = sign();
        BOOST_REQUIRE(a != b);
        const CTxOut small(asset, 1000, stake_script), large(asset, 2000, stake_script);
        const CTxOut auth_a(asset, 0, BuildStakeAuthScript(0, expiry, a)), auth_b(asset, 0, BuildStakeAuthScript(1, expiry, b));
        const CTransaction twins(with_outputs({first}, {small, large, auth_a, auth_b}));
        CMutableTransaction m = with_outputs({first}, {large, small, auth_b, auth_a});
        BOOST_CHECK(!PosCarryAuthStatements(twins, m, genesis, expiry));
        BOOST_CHECK(m.vout[2].scriptPubKey == BuildStakeAuthScript(0, expiry, b));
        BOOST_CHECK(m.vout[3].scriptPubKey == BuildStakeAuthScript(1, expiry, a));
        // ...and by order where they are identical, with no index used twice.
        const CTransaction same(with_outputs({first}, {small, small, auth_a, auth_b}));
        CMutableTransaction n = with_outputs({first}, {pay, small, small, auth_a, auth_b});
        BOOST_CHECK(!PosCarryAuthStatements(same, n, genesis, expiry));
        const CTransaction carried(n);
        const auto auths = PosStakeAuths(carried);
        BOOST_REQUIRE(auths.has_value());
        BOOST_CHECK_EQUAL(auths->size(), 2U);
        BOOST_CHECK(PosVerifyStakeAuth(carried, *auths, 1, parsed, genesis, expiry) == PosAuthCheck::VALID);
        BOOST_CHECK(PosVerifyStakeAuth(carried, *auths, 2, parsed, genesis, expiry) == PosAuthCheck::VALID);
    }
    {
        // A record's statement is carried the same way.
        CKey other;
        other.MakeNewKey(/*fCompressed=*/true);
        const CScript record = BuildDelegationScript(staker, other.GetPubKey());
        std::vector<unsigned char> record_sig;
        BOOST_REQUIRE(PosSignRecordAuth(key, genesis, record, first, expiry, record_sig));
        const CTxOut rec(asset, 500, record), rec_auth(asset, 0, BuildRecordAuthScript(0, expiry, record_sig));
        const CTransaction with_record(with_outputs({first}, {rec, rec_auth, pay}));
        CMutableTransaction m = with_outputs({first}, {pay, rec, rec_auth});
        BOOST_CHECK(!PosCarryAuthStatements(with_record, m, genesis, expiry));
        BOOST_CHECK(m.vout[2].scriptPubKey == BuildRecordAuthScript(1, expiry, record_sig));
    }
    {
        // A transaction without a statement passes through untouched.
        const CTransaction plain(with_outputs({first, second}, {pay}));
        CMutableTransaction m = with_outputs({second, first}, {pay});
        BOOST_CHECK(!PosCarryAuthStatements(plain, m, genesis, 100));
        BOOST_CHECK(m.vin[0].prevout == second);
    }
}

// The bitfield certificate codec (impl spec Option A phase 2): the signer
// bitfield round-trips through a proof solution, indexes members by their
// committee position, and rejects malformed solutions.
BOOST_AUTO_TEST_CASE(pos_bitfield_certificate_codec)
{
    // Bit helpers: LSB-first, growable, correct popcount.
    std::vector<unsigned char> bf;
    BOOST_CHECK(!PosBitfieldTest(bf, 0));
    PosBitfieldSet(bf, 0);
    PosBitfieldSet(bf, 3);
    PosBitfieldSet(bf, 9);   // grows into a second byte
    BOOST_CHECK(PosBitfieldTest(bf, 0));
    BOOST_CHECK(PosBitfieldTest(bf, 3));
    BOOST_CHECK(PosBitfieldTest(bf, 9));
    BOOST_CHECK(!PosBitfieldTest(bf, 1));
    BOOST_CHECK(!PosBitfieldTest(bf, 8));
    BOOST_CHECK(!PosBitfieldTest(bf, 99)); // out of range reads false
    BOOST_CHECK_EQUAL(PosBitfieldPopcount(bf), 3);
    BOOST_CHECK_EQUAL(bf.size(), 2U);

    // Solution round-trip: leader sig + 96-byte aggregate + bitfield.
    std::vector<unsigned char> leader_sig(72, 0xAB);
    std::vector<unsigned char> agg(96, 0xCD);
    CScript sol = BuildPosBlsBitfieldSolution(leader_sig, agg, bf);
    auto cert = ParsePosBlsBitfieldSolution(sol);
    BOOST_REQUIRE(cert.has_value());
    BOOST_CHECK(cert->leader_sig == leader_sig);
    BOOST_CHECK(cert->agg_sig == agg);
    BOOST_CHECK(cert->bitfield == bf);

    // Malformed: wrong aggregate size, empty bitfield, trailing junk.
    BOOST_CHECK(!ParsePosBlsBitfieldSolution(BuildPosBlsBitfieldSolution(leader_sig, std::vector<unsigned char>(64, 0), bf)).has_value());
    BOOST_CHECK(!ParsePosBlsBitfieldSolution(CScript() << leader_sig << agg).has_value()); // no bitfield
}

// SEQUENTIA vesting: the optional absolute (BIP65) lock in the staking script.
//
// The point of the whole construction is the pairing asserted below: a stake
// output carrying a liquid_locktime is UNSPENDABLE until that time -- so it
// cannot be sold or transferred -- yet StakeFromTxOut still credits its full
// weight, because weight is granted for a staking UTXO merely existing. That is
// a "staking-only period": the tokens stake and earn fees while illiquid.
BOOST_AUTO_TEST_CASE(pos_stake_script_vesting_locktime)
{
    CPubKey staker = MakeKey();
    const std::vector<unsigned char> bls_pk(48, 0x11);   // BLS_PK_SIZE
    const std::vector<unsigned char> bls_pop(96, 0x22);  // BLS_SIG_SIZE

    // Round-trip across smallint (OP_1..OP_16), multi-byte, the height/time
    // boundary, and the uint32 ceiling -- with and without BLS registration.
    for (int64_t lt : {int64_t{1}, int64_t{16}, int64_t{17}, int64_t{144},
                       int64_t{499999999}, int64_t{500000000}, int64_t{1893456000},
                       int64_t{0xffffffffLL}}) {
        for (bool with_bls : {false, true}) {
            CScript script = with_bls ? BuildStakeScript(staker, 10, bls_pk, bls_pop, lt)
                                      : BuildStakeScript(staker, 10, {}, {}, lt);
            auto parsed = ParseStakeScriptFull(script);
            BOOST_REQUIRE_MESSAGE(parsed.has_value(), strprintf("locktime=%d bls=%d", lt, with_bls));
            BOOST_CHECK(parsed->pubkey == staker);
            BOOST_CHECK_EQUAL(parsed->csv, 10U);
            BOOST_CHECK_EQUAL(parsed->liquid_locktime, lt);
            BOOST_CHECK(with_bls ? (parsed->bls_pubkey == bls_pk) : parsed->bls_pubkey.empty());
            // The BLS registration must still be recoverable alongside the lock.
            BOOST_CHECK_EQUAL(ParseStakeBlsRegistration(script).has_value(), with_bls);
        }
    }

    // Backward compatibility: a script with no lock parses, reporting 0.
    auto no_lock = ParseStakeScriptFull(BuildStakeScript(staker, 10));
    BOOST_REQUIRE(no_lock.has_value());
    BOOST_CHECK_EQUAL(no_lock->liquid_locktime, 0);
    auto no_lock_bls = ParseStakeScriptFull(BuildStakeScript(staker, 10, bls_pk, bls_pop));
    BOOST_REQUIRE(no_lock_bls.has_value());
    BOOST_CHECK_EQUAL(no_lock_bls->liquid_locktime, 0);

    // THE LOAD-BEARING PROPERTY: a vesting-locked stake still carries weight.
    uint32_t old_unbonding = g_pos_unbonding_period;
    g_pos_unbonding_period = 10;
    CScript vested = BuildStakeScript(staker, 10, {}, {}, /*liquid_locktime=*/1893456000);
    CTxOut vested_out(CConfidentialAsset(::policyAsset), CConfidentialValue(50000), vested);
    auto stake = StakeFromTxOut(vested_out);
    BOOST_REQUIRE(stake.has_value());
    BOOST_CHECK(stake->first == staker);
    BOOST_CHECK_EQUAL(stake->second, 50000U);

    // Rejections. The locktime must be positive, minimally encoded, and within
    // the uint32 range of nLockTime (a larger value could never be satisfied,
    // burning the stake rather than vesting it).
    const CScript prefix = CScript() << (int64_t)10 << OP_CHECKSEQUENCEVERIFY << OP_DROP;
    auto with_lock_bytes = [&](const std::vector<unsigned char>& lt_push) {
        CScript s = prefix;
        s << lt_push << OP_CHECKLOCKTIMEVERIFY << OP_DROP << ToByteVector(staker) << OP_CHECKSIG;
        return s;
    };
    // Zero (OP_0 pushes an empty vector).
    BOOST_CHECK(!ParseStakeScriptFull(CScript() << (int64_t)10 << OP_CHECKSEQUENCEVERIFY << OP_DROP
                                                << (int64_t)0 << OP_CHECKLOCKTIMEVERIFY << OP_DROP
                                                << ToByteVector(staker) << OP_CHECKSIG).has_value());
    // Negative (-5 in sign-magnitude).
    BOOST_CHECK(!ParseStakeScriptFull(with_lock_bytes({0x85})).has_value());
    // Non-minimal encoding of 5.
    BOOST_CHECK(!ParseStakeScriptFull(with_lock_bytes({0x05, 0x00})).has_value());
    // 2^32, one past the nLockTime ceiling.
    BOOST_CHECK(!ParseStakeScriptFull(with_lock_bytes({0x00, 0x00, 0x00, 0x00, 0x01})).has_value());
    // Six-byte push: beyond what OP_CHECKLOCKTIMEVERIFY itself accepts.
    BOOST_CHECK(!ParseStakeScriptFull(with_lock_bytes({0x01, 0x02, 0x03, 0x04, 0x05, 0x06})).has_value());
    // Missing the OP_DROP after OP_CHECKLOCKTIMEVERIFY.
    BOOST_CHECK(!ParseStakeScriptFull(CScript() << (int64_t)10 << OP_CHECKSEQUENCEVERIFY << OP_DROP
                                                << (int64_t)144 << OP_CHECKLOCKTIMEVERIFY
                                                << ToByteVector(staker) << OP_CHECKSIG).has_value());
    // Trailing junk after a well-formed vesting script is still rejected.
    CScript trailing = BuildStakeScript(staker, 10, {}, {}, 144);
    trailing << OP_TRUE;
    BOOST_CHECK(!ParseStakeScriptFull(trailing).has_value());
    // The lock must sit after the BLS block, not before it.
    BOOST_CHECK(!ParseStakeScriptFull(CScript() << (int64_t)10 << OP_CHECKSEQUENCEVERIFY << OP_DROP
                                                << (int64_t)144 << OP_CHECKLOCKTIMEVERIFY << OP_DROP
                                                << bls_pk << OP_DROP << bls_pop << OP_DROP
                                                << ToByteVector(staker) << OP_CHECKSIG).has_value());

    g_pos_unbonding_period = old_unbonding;
}

// SEQUENTIA delegation: a staker lends its block-signing rights to a signer (a
// pool operator, or its own hot key) via a separate record output, so the stake
// itself -- which may be frozen for years by a vesting lock -- never moves.
BOOST_AUTO_TEST_CASE(pos_delegation_script_roundtrip)
{
    CPubKey controller = MakeKey();
    CPubKey signer = MakeKey();

    CScript script = BuildDelegationScript(controller, signer);
    auto parsed = ParseDelegationScript(script);
    BOOST_REQUIRE(parsed.has_value());
    BOOST_CHECK(parsed->first == controller);
    BOOST_CHECK(parsed->second == signer);

    // A delegation record is not a staking output, and vice versa: the templates
    // cannot be confused (a stake script opens with a CSV number push).
    BOOST_CHECK(!ParseStakeScript(script).has_value());
    BOOST_CHECK(!ParseDelegationScript(BuildStakeScript(controller, 10)).has_value());
    BOOST_CHECK(!ParseDelegationScript(BuildStakeScript(controller, 10, {}, {}, 1893456000)).has_value());

    // The record carries no weight of its own.
    CTxOut rec(CConfidentialAsset(::policyAsset), CConfidentialValue(1000), script);
    BOOST_CHECK(!StakeFromTxOut(rec).has_value());
    BOOST_CHECK(DelegationFromTxOut(rec).has_value());

    // Rejections: bad marker, wrong opcodes, trailing junk, not a key.
    BOOST_CHECK(!ParseDelegationScript(CScript() << std::vector<unsigned char>{'X'} << OP_DROP
                                                 << ToByteVector(signer) << OP_DROP
                                                 << ToByteVector(controller) << OP_CHECKSIG).has_value());
    BOOST_CHECK(!ParseDelegationScript(CScript() << std::vector<unsigned char>{'S','E','Q','D','E','L'} << OP_DROP
                                                 << ToByteVector(signer) << OP_DROP
                                                 << ToByteVector(controller) << OP_CHECKSIGVERIFY).has_value());
    CScript trailing = BuildDelegationScript(controller, signer);
    trailing << OP_TRUE;
    BOOST_CHECK(!ParseDelegationScript(trailing).has_value());
    BOOST_CHECK(!ParseDelegationScript(CScript() << std::vector<unsigned char>{'S','E','Q','D','E','L'} << OP_DROP
                                                 << std::vector<unsigned char>(33, 0x01) << OP_DROP
                                                 << ToByteVector(controller) << OP_CHECKSIG).has_value());
}

// The registry: delegation re-keys weight onto the signer, one hop, and a
// rotation performed inside one block leaves the NEW signer in force.
BOOST_AUTO_TEST_CASE(pos_delegation_registry_weights)
{
    StakeRegistry& reg = StakeRegistry::GetInstance();
    reg.Clear();

    CPubKey alice = MakeKey();   // a staker who will delegate
    CPubKey pool1 = MakeKey();
    CPubKey pool2 = MakeKey();

    reg.AddUtxoStake(alice, 1000);
    BOOST_CHECK_EQUAL(reg.GetWeight(alice), 1000U);
    BOOST_CHECK_EQUAL(reg.GetWeight(pool1), 0U);
    BOOST_CHECK(reg.SignerFor(alice) == alice);

    // Delegating moves the WEIGHT to the pool. The coins have not moved: the
    // raw, controller-keyed weight is untouched.
    reg.AddUtxoDelegation(RecordOut(1), alice, pool1);
    BOOST_CHECK_EQUAL(reg.GetWeight(pool1), 1000U);
    BOOST_CHECK_EQUAL(reg.GetWeight(alice), 0U);
    BOOST_CHECK_EQUAL(reg.ControllerWeights().at(alice), 1000U);
    BOOST_CHECK(reg.SignerFor(alice) == pool1);
    BOOST_CHECK_EQUAL(reg.Weights().at(pool1), 1000U);

    // A pool's own stake adds to what it has been lent.
    reg.AddUtxoStake(pool1, 500);
    BOOST_CHECK_EQUAL(reg.GetWeight(pool1), 1500U);

    // Rotation within one block: the new record may enter before the old one
    // leaves, and the old one's removal must NOT erase the new one. Each record
    // is its own outpoint, so it cannot.
    reg.AddUtxoDelegation(RecordOut(2), alice, pool2);   // new record created
    reg.SubUtxoDelegation(RecordOut(1), alice);   // old record spent
    BOOST_CHECK(reg.SignerFor(alice) == pool2);
    BOOST_CHECK_EQUAL(reg.GetWeight(pool2), 1000U);
    BOOST_CHECK_EQUAL(reg.GetWeight(pool1), 500U); // only its own stake now

    // Reclaiming: spending the record with nothing to replace it.
    reg.SubUtxoDelegation(RecordOut(2), alice);
    BOOST_CHECK(reg.SignerFor(alice) == alice);
    BOOST_CHECK_EQUAL(reg.GetWeight(alice), 1000U);
    BOOST_CHECK_EQUAL(reg.GetWeight(pool2), 0U);

    // One hop, never chained: alice->pool1, pool1->pool2 sends alice's weight to
    // pool1 (not pool2). Chasing chains would admit cycles.
    reg.AddUtxoDelegation(RecordOut(3), alice, pool1);
    reg.AddUtxoDelegation(RecordOut(4), pool1, pool2);
    BOOST_CHECK_EQUAL(reg.GetWeight(pool1), 1000U); // alice's, lent one hop
    BOOST_CHECK_EQUAL(reg.GetWeight(pool2), 500U);  // pool1's own, lent onward
    BOOST_CHECK_EQUAL(reg.GetWeight(alice), 0U);

    // A cycle must terminate rather than hang. Give pool2 stake of its own, then
    // close the loop: alice->pool1->pool2->alice. Each hop resolves exactly once.
    reg.AddUtxoStake(pool2, 700);
    reg.AddUtxoDelegation(RecordOut(5), pool2, alice);
    BOOST_CHECK_EQUAL(reg.GetWeight(alice), 700U);  // pool2's own weight, one hop
    BOOST_CHECK_EQUAL(reg.GetWeight(pool1), 1000U); // alice's
    BOOST_CHECK_EQUAL(reg.GetWeight(pool2), 500U);  // pool1's

    reg.Clear();
}


// SEQUENTIA payout policies: how a producer's fee reward is paid.
BOOST_AUTO_TEST_CASE(pos_payout_script_roundtrip)
{
    CPubKey signer = MakeKey();

    PosPayoutPolicy direct;
    direct.mode = PosPayoutMode::DIRECT;
    direct.activation = 5000;
    direct.script = CScript() << OP_DUP << OP_HASH160 << std::vector<unsigned char>(20, 0x07) << OP_EQUALVERIFY << OP_CHECKSIG;
    auto pd = ParsePayoutScript(BuildPayoutScript(signer, direct));
    BOOST_REQUIRE(pd.has_value());
    BOOST_CHECK(pd->first == signer);
    BOOST_CHECK(pd->second == direct);

    for (uint32_t bp : {0u, 1u, 16u, 500u, 9999u, 10000u}) {
        PosPayoutPolicy lot;
        lot.mode = PosPayoutMode::LOTTERY;
        lot.activation = 1;
        lot.commission_bp = bp;
        auto pl = ParsePayoutScript(BuildPayoutScript(signer, lot));
        BOOST_REQUIRE_MESSAGE(pl.has_value(), strprintf("bp=%u", bp));
        BOOST_CHECK(pl->second == lot);
    }

    // Not confusable with the other bare templates.
    BOOST_CHECK(!ParseStakeScript(BuildPayoutScript(signer, direct)).has_value());
    BOOST_CHECK(!ParseDelegationScript(BuildPayoutScript(signer, direct)).has_value());
    BOOST_CHECK(!ParsePayoutScript(BuildDelegationScript(signer, signer)).has_value());
    BOOST_CHECK(!ParsePayoutScript(BuildStakeScript(signer, 10)).has_value());
    // It carries no stake weight and is not a delegation.
    CTxOut rec(CConfidentialAsset(::policyAsset), CConfidentialValue(1000), BuildPayoutScript(signer, direct));
    BOOST_CHECK(!StakeFromTxOut(rec).has_value());
    BOOST_CHECK(PayoutFromTxOut(rec).has_value());

    // Rejections: zero/negative activation, unknown mode, commission > 100%,
    // an empty or oversized direct script, trailing junk.
    PosPayoutPolicy bad = direct;
    bad.activation = 0;
    BOOST_CHECK(!ParsePayoutScript(BuildPayoutScript(signer, bad)).has_value());
    PosPayoutPolicy big_bp;
    big_bp.mode = PosPayoutMode::LOTTERY;
    big_bp.activation = 1;
    big_bp.commission_bp = POS_COMMISSION_DENOM + 1;
    BOOST_CHECK(!ParsePayoutScript(BuildPayoutScript(signer, big_bp)).has_value());
    PosPayoutPolicy empty_spk = direct;
    empty_spk.script = CScript();
    BOOST_CHECK(!ParsePayoutScript(BuildPayoutScript(signer, empty_spk)).has_value());
    PosPayoutPolicy huge = direct;
    const std::vector<unsigned char> huge_bytes(111, 0x51); // one past MAX_PAYOUT_SCRIPT_SIZE
    huge.script = CScript(huge_bytes.begin(), huge_bytes.end());
    BOOST_CHECK(!ParsePayoutScript(BuildPayoutScript(signer, huge)).has_value());
    CScript trailing = BuildPayoutScript(signer, direct);
    trailing << OP_TRUE;
    BOOST_CHECK(!ParsePayoutScript(trailing).has_value());
    // Mode 0 (LEADER) is not an announceable policy.
    BOOST_CHECK(!ParsePayoutScript(CScript() << std::vector<unsigned char>{'S','E','Q','P','A','Y'} << OP_DROP
                                             << (int64_t)5000 << OP_DROP << (int64_t)0 << OP_DROP
                                             << (int64_t)0 << OP_DROP
                                             << ToByteVector(signer) << OP_CHECKSIG).has_value());
}

// The policy in force at a height is the announced policy with the greatest
// activation <= that height, so a pending policy does not bind during its
// notice period and the one it replaces stays in force until it does.
BOOST_AUTO_TEST_CASE(pos_payout_notice_period_lookup)
{
    StakeRegistry& reg = StakeRegistry::GetInstance();
    reg.Clear();
    CPubKey signer = MakeKey();

    BOOST_CHECK(!reg.PayoutFor(signer, 100).has_value()); // none announced

    PosPayoutPolicy first;
    first.mode = PosPayoutMode::LOTTERY;
    first.activation = 100;
    first.commission_bp = 500;
    reg.AddUtxoPayout(RecordOut(1), signer, first);

    BOOST_CHECK(!reg.PayoutFor(signer, 99).has_value());  // still pending
    BOOST_REQUIRE(reg.PayoutFor(signer, 100).has_value()); // binds exactly at activation
    BOOST_CHECK(*reg.PayoutFor(signer, 100) == first);
    BOOST_CHECK(*reg.PayoutFor(signer, 5000) == first);

    // A hostile change announced for height 200 does NOT bind before then: the
    // old policy stays in force, which is the whole point of the notice period.
    PosPayoutPolicy hostile;
    hostile.mode = PosPayoutMode::DIRECT;
    hostile.activation = 200;
    hostile.script = CScript() << OP_TRUE;
    reg.AddUtxoPayout(RecordOut(2), signer, hostile);
    BOOST_CHECK(*reg.PayoutFor(signer, 150) == first);
    BOOST_CHECK(*reg.PayoutFor(signer, 199) == first);
    BOOST_CHECK(*reg.PayoutFor(signer, 200) == hostile);

    BOOST_CHECK(reg.HasPayoutAt(signer, 200));
    BOOST_CHECK(!reg.HasPayoutAt(signer, 201));

    // Spending the pending record (before it binds) reverts to the old policy.
    reg.SubUtxoPayout(RecordOut(2), signer, hostile);
    BOOST_CHECK(*reg.PayoutFor(signer, 250) == first);
    reg.SubUtxoPayout(RecordOut(1), signer, first);
    BOOST_CHECK(!reg.PayoutFor(signer, 250).has_value());
    reg.Clear();
}

// The coinbase payee: default, DIRECT redirect, and the LOTTERY draw. The draw
// must be deterministic (every node computes the same winner), unbiasable by the
// leader (the seed comes from Bitcoin), and proportional to stake over time.
BOOST_AUTO_TEST_CASE(pos_payout_required_coinbase_script)
{
    StakeRegistry& reg = StakeRegistry::GetInstance();
    reg.Clear();
    CPubKey pool = MakeKey(), alice = MakeKey(), bob = MakeKey();
    const uint256 seed = ComputePosSeed(uint256S("0xbeef"), 7);

    // No policy: the leader is paid, exactly as before this feature existed.
    BOOST_CHECK(PosRequiredCoinbaseScript(pool, 10, seed) == PosLeaderFeeScript(pool));

    // DIRECT: the committed script, whatever it is.
    PosPayoutPolicy direct;
    direct.mode = PosPayoutMode::DIRECT;
    direct.activation = 100;
    direct.script = CScript() << OP_TRUE;
    reg.AddUtxoPayout(RecordOut(1), pool, direct);
    BOOST_CHECK(PosRequiredCoinbaseScript(pool, 99, seed) == PosLeaderFeeScript(pool)); // pending
    BOOST_CHECK(PosRequiredCoinbaseScript(pool, 100, seed) == direct.script);           // bound
    reg.SubUtxoPayout(RecordOut(1), pool, direct);

    // LOTTERY with no commission and two delegators, 3:1 by stake.
    PosPayoutPolicy lot;
    lot.mode = PosPayoutMode::LOTTERY;
    lot.activation = 1;
    lot.commission_bp = 0;
    reg.AddUtxoPayout(RecordOut(2), pool, lot);
    reg.AddUtxoStake(alice, 3000);
    reg.AddUtxoStake(bob, 1000);
    reg.AddUtxoDelegation(RecordOut(3), alice, pool);
    reg.AddUtxoDelegation(RecordOut(4), bob, pool);

    // Deterministic: the same seed always yields the same winner.
    const CScript w1 = PosRequiredCoinbaseScript(pool, 10, seed);
    BOOST_CHECK(PosRequiredCoinbaseScript(pool, 10, seed) == w1);
    BOOST_CHECK(w1 == PosLeaderFeeScript(alice) || w1 == PosLeaderFeeScript(bob));

    // Proportional: across many seeds, alice (3x bob's stake) wins ~75%.
    int alice_wins = 0, bob_wins = 0, other = 0;
    const int trials = 4000;
    for (int i = 0; i < trials; ++i) {
        const CScript w = PosRequiredCoinbaseScript(pool, 10, ComputePosSeed(uint256(), i));
        if (w == PosLeaderFeeScript(alice)) alice_wins++;
        else if (w == PosLeaderFeeScript(bob)) bob_wins++;
        else other++;
    }
    BOOST_CHECK_EQUAL(other, 0);                       // the pool never pays itself: 0 commission
    BOOST_CHECK_EQUAL(alice_wins + bob_wins, trials);
    BOOST_CHECK(alice_wins > trials * 0.70);           // expect ~0.75
    BOOST_CHECK(alice_wins < trials * 0.80);

    // Commission: the operator keeps ~20% of blocks outright.
    reg.SubUtxoPayout(RecordOut(2), pool, lot);
    lot.commission_bp = 2000;
    reg.AddUtxoPayout(RecordOut(5), pool, lot);
    int pool_wins = 0;
    for (int i = 0; i < trials; ++i) {
        if (PosRequiredCoinbaseScript(pool, 10, ComputePosSeed(uint256(), i)) == PosLeaderFeeScript(pool)) pool_wins++;
    }
    BOOST_CHECK(pool_wins > trials * 0.15);
    BOOST_CHECK(pool_wins < trials * 0.25);

    // A pool with nothing delegated to it pays itself rather than nobody.
    CPubKey lonely = MakeKey();
    PosPayoutPolicy lot2 = lot;
    lot2.commission_bp = 0;
    reg.AddUtxoPayout(RecordOut(6), lonely, lot2);
    BOOST_CHECK(PosRequiredCoinbaseScript(lonely, 10, seed) == PosLeaderFeeScript(lonely));

    reg.Clear();
}

// Fix A: the block producer backs its new block's anchor down below any
// parent-chain height a live competing branch is contesting, but never for
// forks that have already fallen out of the contest window.
BOOST_AUTO_TEST_CASE(anchor_uncontested_height)
{
    using Br = std::vector<std::pair<int, int>>; // {tip height, branchlen}

    // No competing branches: the whole tip is uncontested.
    BOOST_CHECK_EQUAL(AnchorUncontestedHeight(1000, 2, {}), 1000);

    // A rival at the same height forking 3 blocks back: everything from the fork
    // point (997) upward is contested, so back off to 997.
    BOOST_CHECK_EQUAL(AnchorUncontestedHeight(1000, 2, Br{{1000, 3}}), 997);

    // The deepest live fork wins the back-off (lowest fork point among rivals):
    // 1000-3=997 vs 999-1=998 -> 997.
    BOOST_CHECK_EQUAL(AnchorUncontestedHeight(1000, 2, Br{{1000, 3}, {999, 1}}), 997);

    // Today's testnet4 shape: several equal-height rivals with deep branches.
    // Lowest fork point is 1000-23=977.
    BOOST_CHECK_EQUAL(AnchorUncontestedHeight(1000, 2, Br{{1000, 23}, {1000, 18}, {1000, 1}}), 977);

    // A rival whose tip is further than the window behind the active tip is
    // losing the race and ignored: with window 2, a tip at 997 (3 behind) does
    // not lower the anchor, so the tip stays uncontested.
    BOOST_CHECK_EQUAL(AnchorUncontestedHeight(1000, 2, Br{{997, 1}}), 1000);
    // Exactly at the window edge (2 behind) still counts.
    BOOST_CHECK_EQUAL(AnchorUncontestedHeight(1000, 2, Br{{998, 1}}), 997);

    // branchlen 0 (shares the active chain, e.g. a stray active-looking entry)
    // is never a fork.
    BOOST_CHECK_EQUAL(AnchorUncontestedHeight(1000, 2, Br{{1000, 0}}), 1000);

    // Window 0: only rivals reaching the exact active height contest it.
    BOOST_CHECK_EQUAL(AnchorUncontestedHeight(1000, 0, Br{{1000, 4}, {999, 1}}), 996);

    // Negative window is clamped to 0 (never widens acceptance oddly).
    BOOST_CHECK_EQUAL(AnchorUncontestedHeight(1000, -5, Br{{1000, 4}}), 996);

    // The parent block is already anchored above a rival's fork point: the chain
    // is committed against that rival, so it no longer lowers the target. This
    // is the 2026-10-01 testnet4 shape -- fork at 997, parent anchored at 998,
    // and a rival that keeps pace with the tip.
    BOOST_CHECK_EQUAL(AnchorUncontestedHeight(1000, 2, Br{{1000, 3}}, 998), 1000);
    // Anchored exactly at the fork point is still common ground: back off.
    BOOST_CHECK_EQUAL(AnchorUncontestedHeight(1000, 2, Br{{1000, 3}}, 997), 997);
    // Only the rivals forking below the committed height drop out; one forking
    // above it is still a live contest for the heights over its fork point.
    BOOST_CHECK_EQUAL(AnchorUncontestedHeight(1000, 2, Br{{1000, 3}, {1000, 1}}, 998), 999);
    // -1 (no committed anchor to honor) counts every live rival, as before.
    BOOST_CHECK_EQUAL(AnchorUncontestedHeight(1000, 2, Br{{1000, 3}}, -1), 997);
}


// SEQUENTIA split payouts: the pot script must round-trip exactly, and reject
// everything that is not byte-for-byte the canonical template -- a lookalike
// that parses would be claim-locked, and one that fails to parse would be
// anyone-can-spend money.
BOOST_AUTO_TEST_CASE(pos_pot_script_roundtrip)
{
    CKey key;
    key.MakeNewKey(true);
    const CPubKey signer = key.GetPubKey();

    const CScript pot = BuildPotScript(signer);
    // <6:"SEQPOT"> OP_DROP <33:signer> OP_DROP OP_TRUE
    BOOST_CHECK_EQUAL(pot.size(), 1u + 6 + 1 + 1 + 33 + 1 + 1);
    const auto parsed = ParsePotScript(pot);
    BOOST_REQUIRE(parsed.has_value());
    BOOST_CHECK(*parsed == signer);

    // Not pots: the empty script, a stake script, a delegation record, a payout
    // record, and a truncated pot.
    BOOST_CHECK(!ParsePotScript(CScript()));
    BOOST_CHECK(!ParsePotScript(BuildStakeScript(signer, 1000, {}, {}, 0)));
    BOOST_CHECK(!ParsePotScript(BuildDelegationScript(signer, signer)));
    CScript truncated(pot.begin(), pot.end() - 1);
    BOOST_CHECK(!ParsePotScript(truncated));

    // PotFromTxOut: explicit value and asset only. A blinded output carrying
    // the pot script was never a pot.
    CTxOut out;
    out.scriptPubKey = pot;
    out.nAsset = CConfidentialAsset(CAsset(uint256S("11")));
    out.nValue = CConfidentialValue(50000);
    BOOST_REQUIRE(PotFromTxOut(out).has_value());
    BOOST_CHECK_EQUAL(PotFromTxOut(out)->value, 50000);
    out.nValue = CConfidentialValue(); // null/blinded-shaped
    BOOST_CHECK(!PotFromTxOut(out).has_value());
}

// The share arithmetic: per-input eligibility by creation height, the 1%
// distribution reserve, and floor division. These numbers are consensus -- a
// validator that computes different ones forks -- so they are pinned here.
BOOST_AUTO_TEST_CASE(pos_split_shares)
{
    StakeRegistry& registry = StakeRegistry::GetInstance();
    registry.Clear();

    CKey k1, k2, k3;
    k1.MakeNewKey(true);
    k2.MakeNewKey(true);
    k3.MakeNewKey(true);
    const CPubKey pool = k1.GetPubKey();     // signer, with its own stake
    const CPubKey early = k2.GetPubKey();    // delegated before the pot
    const CPubKey late = k3.GetPubKey();     // delegated after the pot

    registry.AddUtxoStake(pool, 100, {}, /*height=*/10);
    registry.AddUtxoStake(early, 300, {}, /*height=*/10);
    registry.AddUtxoDelegation(RecordOut(1), early, pool, /*height=*/12);
    registry.AddUtxoStake(late, 600, {}, /*height=*/50);
    registry.AddUtxoDelegation(RecordOut(2), late, pool, /*height=*/52);

    // A pot created at height 40: only pool (own stake, no record needed) and
    // early (record at 12 < 40, stake at 10 < 40) are eligible; late is not.
    const CAsset asset(uint256S("22"));
    {
        const auto shares = PosComputePotShares(pool, {{asset, 10000, 40}});
        // reserve: 10000 - 100 = 9900 distributable over weights {100, 300}.
        BOOST_CHECK_EQUAL(shares.owed.at(pool).at(asset), 9900 * 100 / 400);
        BOOST_CHECK_EQUAL(shares.owed.at(early).at(asset), 9900 * 300 / 400);
        BOOST_CHECK(shares.owed.find(late) == shares.owed.end());
        BOOST_CHECK_EQUAL(shares.swept.at(asset), 10000);
    }
    // A pot created at height 60: all three are eligible, floors and all.
    {
        const auto shares = PosComputePotShares(pool, {{asset, 10000, 60}});
        BOOST_CHECK_EQUAL(shares.owed.at(pool).at(asset), 9900 * 100 / 1000);
        BOOST_CHECK_EQUAL(shares.owed.at(early).at(asset), 9900 * 300 / 1000);
        BOOST_CHECK_EQUAL(shares.owed.at(late).at(asset), 9900 * 600 / 1000);
    }
    // Both pots in one claim: sums per delegator, per input.
    {
        const auto shares = PosComputePotShares(pool, {{asset, 10000, 40}, {asset, 10000, 60}});
        BOOST_CHECK_EQUAL(shares.owed.at(early).at(asset), 9900 * 300 / 400 + 9900 * 300 / 1000);
        BOOST_CHECK_EQUAL(shares.owed.at(late).at(asset), 9900 * 600 / 1000);
        BOOST_CHECK_EQUAL(shares.swept.at(asset), 20000);
    }
    // A pot older than everyone: nobody eligible, everything rolls.
    {
        const auto shares = PosComputePotShares(pool, {{asset, 10000, 5}});
        BOOST_CHECK(shares.owed.empty());
        BOOST_CHECK_EQUAL(shares.swept.at(asset), 10000);
    }
    registry.Clear();
}

// Audit A13: from the hardening height the public committee's seats are
// apportioned by stake. These properties are consensus; pinned here.
// getposschedule reports PosSlotQuorumAt for the height it describes. Pin that
// function at odd and even committee sizes, below and from the seat-hardening
// height, so the RPC cannot drift back to a plain majority (issue #424).
BOOST_AUTO_TEST_CASE(pos_slot_quorum_at_odd_and_even_sizes)
{
    const int saved_hardening = g_pos_hardening_height;
    const int saved_size = g_pos_committee_size;
    const bool saved_public = g_pos_public_committee;
    StakeRegistry& registry = StakeRegistry::GetInstance();
    g_pos_public_committee = true;
    g_pos_hardening_height = 10;

    const struct { int size; int quorum; } cases[] = {{4, 3}, {6, 4}, {7, 5}, {8, 5}, {9, 6}};
    for (const auto& c : cases) {
        registry.Clear();
        g_pos_committee_size = c.size;
        for (int i = 0; i < c.size; ++i) {
            const CPubKey pk = MakeKey();
            registry.SetStake(pk, 1000);
            registry.SetBls(pk, std::vector<unsigned char>(BLS_PK_SIZE, 0x42));
        }
        // Members before the hardening height, seats from it.
        BOOST_CHECK_EQUAL(PosSlotQuorumAt(registry, 5), c.quorum);
        BOOST_CHECK_EQUAL(PosSlotQuorumAt(registry, 20), c.quorum);
        BOOST_CHECK_EQUAL(PosSlotQuorumAt(registry, 5), PosPublicQuorum(c.size));
        BOOST_CHECK_EQUAL(PosPublicCommitteeAt(registry, uint256S("01"), 5).size(), (size_t)c.size);
        BOOST_CHECK_EQUAL(PosPublicCommitteeAt(registry, uint256S("01"), 20).size(), (size_t)c.size);
    }

    registry.Clear();
    g_pos_hardening_height = saved_hardening;
    g_pos_committee_size = saved_size;
    g_pos_public_committee = saved_public;
}

// The quorum getposschedule reports for the two edge registries it must match
// validation on: one seat-holder under the public committee (still reported,
// quorum from PosSlotQuorumAt), and the legacy non-VRF public schedule with an
// undersized registry (PosQuorum of the elected committee, not the nominal).
BOOST_AUTO_TEST_CASE(pos_schedule_quorum_edge_registries)
{
    const int saved_hardening = g_pos_hardening_height;
    const int saved_size = g_pos_committee_size;
    const bool saved_public = g_pos_public_committee;
    StakeRegistry& registry = StakeRegistry::GetInstance();

    // a. A single staker under the public committee, before and after hardening.
    g_pos_public_committee = true;
    g_pos_hardening_height = 10;
    g_pos_committee_size = 7;
    registry.Clear();
    const CPubKey solo = MakeKey();
    registry.SetStake(solo, 1000);
    registry.SetBls(solo, std::vector<unsigned char>(BLS_PK_SIZE, 0x42));
    for (int height : {5, 20}) {
        const std::vector<CPubKey> members = PosPublicCommitteeAt(registry, uint256S("01"), height);
        BOOST_CHECK(!members.empty());
        BOOST_CHECK_EQUAL(PosSlotQuorumAt(registry, height), PosPublicQuorum(PosPublicSeatTotal(registry, height)));
        BOOST_CHECK_EQUAL(PosSlotQuorumAt(registry, height), PosPublicQuorum(1));
    }
    registry.Clear();
    BOOST_CHECK(PosPublicCommitteeAt(registry, uint256S("01"), 20).empty());

    // b. Legacy non-VRF, nominal 7, three eligible stakers: quorum 2, not 4.
    g_pos_public_committee = false;
    g_pos_committee_size = 7;
    for (int i = 0; i < 3; ++i) registry.SetStake(MakeKey(), 1000);
    const std::vector<CPubKey> elected = PosCommittee(registry, uint256S("01"));
    BOOST_CHECK_EQUAL(elected.size(), (size_t)3);
    BOOST_CHECK_EQUAL(PosQuorum(elected.size()), 2);
    BOOST_CHECK_EQUAL(PosSlotQuorumAt(registry, 20), 4);

    registry.Clear();
    g_pos_hardening_height = saved_hardening;
    g_pos_committee_size = saved_size;
    g_pos_public_committee = saved_public;
}

BOOST_AUTO_TEST_CASE(pos_committee_seats)
{
    const int saved_hardening = g_pos_hardening_height;
    const int saved_size = g_pos_committee_size;
    StakeRegistry& registry = StakeRegistry::GetInstance();
    const auto add = [&](uint64_t weight) {
        const CPubKey pk = MakeKey();
        registry.SetStake(pk, weight);
        registry.SetBls(pk, std::vector<unsigned char>(BLS_PK_SIZE, 0x42));
        return pk;
    };
    const auto seats_of = [](const PosCommitteeSeats& c, const CPubKey& pk) {
        for (size_t i = 0; i < c.members.size(); ++i) {
            if (c.members[i] == pk) return c.seats[i];
        }
        return 0;
    };
    g_pos_hardening_height = 10;

    // Equal stakes, as many seats as stakers: one seat each, as before.
    registry.Clear();
    g_pos_committee_size = 4;
    std::vector<CPubKey> four;
    for (int i = 0; i < 4; ++i) four.push_back(add(1000));
    {
        const PosCommitteeSeats c = PosPublicCommitteeSeats(registry, uint256S("01"), 20);
        BOOST_CHECK_EQUAL(c.total, 4);
        BOOST_CHECK_EQUAL(c.members.size(), 4U);
        for (const CPubKey& pk : four) BOOST_CHECK_EQUAL(seats_of(c, pk), 1);
        BOOST_CHECK_EQUAL(PosSlotQuorumAt(registry, 20), PosPublicQuorum(4));
    }

    // A large staker holds seats in proportion; everyone gets floor or ceil of
    // its quota; the total is always the committee size.
    registry.Clear();
    g_pos_committee_size = 250;
    const CPubKey whale = add(2000000);              // 20% of 10,000,000
    std::vector<CPubKey> small;
    for (int i = 0; i < 800; ++i) small.push_back(add(10000)); // 0.1% each
    for (int s = 0; s < 50; ++s) {
        const PosCommitteeSeats c = PosPublicCommitteeSeats(registry, ArithToUint256(arith_uint256(s + 1)), 20);
        BOOST_CHECK_EQUAL(c.total, 250);
        BOOST_CHECK_EQUAL(seats_of(c, whale), 50);   // quota exactly 50
        int sum = 0;
        for (const CPubKey& pk : small) {
            const int v = seats_of(c, pk);
            BOOST_CHECK(v == 0 || v == 1);           // quota 0.25: floor 0, ceil 1
            sum += v;
        }
        BOOST_CHECK_EQUAL(sum, 200);
    }

    // Splitting buys nothing: a third of the stake split into 1,000 small
    // identities, against honest stake in 10 large ones, averages a third of
    // the seats over many seeds (one seat per identity gave it every
    // non-large seat, i.e. the whole committee but 10).
    registry.Clear();
    g_pos_committee_size = 250;
    std::set<CPubKey> coalition;
    for (int i = 0; i < 1000; ++i) coalition.insert(add(1000));       // 1,000,000
    for (int i = 0; i < 10; ++i) add(200000);                          // 2,000,000
    long long coalition_seats = 0;
    const int draws = 200;
    for (int s = 0; s < draws; ++s) {
        const PosCommitteeSeats c = PosPublicCommitteeSeats(registry, ArithToUint256(arith_uint256(1000 + s)), 20);
        BOOST_CHECK_EQUAL(c.total, 250);
        int mine = 0;
        for (size_t i = 0; i < c.members.size(); ++i) {
            if (coalition.count(c.members[i])) mine += c.seats[i];
        }
        // Quota 83.33. The leftover seats are a fixed 90, so the coalition gets
        // whatever the 10 large stakers' fractional seats (one each at most)
        // leave: never more than 90 nor fewer than 80.
        BOOST_CHECK(mine >= 80 && mine <= 90);
        coalition_seats += mine;
    }
    BOOST_CHECK(coalition_seats >= 83LL * draws && coalition_seats <= 84LL * draws);
    BOOST_CHECK(PosSlotQuorumAt(registry, 20) == PosPublicQuorum(250));

    // Below the hardening height: the old one-place-per-staker committee.
    {
        const PosCommitteeSeats c = PosPublicCommitteeSeats(registry, uint256S("05"), 5);
        BOOST_CHECK_EQUAL(c.members.size(), 250U);
        for (int v : c.seats) BOOST_CHECK_EQUAL(v, 1);
    }
    // Deterministic for a seed.
    BOOST_CHECK(PosPublicCommitteeSeats(registry, uint256S("07"), 20).members ==
                PosPublicCommitteeSeats(registry, uint256S("07"), 20).members);

    registry.Clear();
    g_pos_committee_size = saved_size;
    g_pos_hardening_height = saved_hardening;
}

// The audit hardening's participant cap: a pot created from the hardening height
// is shared among the POS_SPLIT_MAX_PARTICIPANTS largest participants only, in
// proportion among themselves; a pot created before it keeps everyone.
BOOST_AUTO_TEST_CASE(pos_split_participant_cap)
{
    const int saved_hardening = g_pos_hardening_height;
    g_pos_hardening_height = 100;
    StakeRegistry& registry = StakeRegistry::GetInstance();
    registry.Clear();

    const CPubKey pool = MakeKey();
    registry.AddUtxoStake(pool, 1000000, {}, /*height=*/1);
    // 150 delegators of weight 1000..1149: the 100 largest are 1050..1149.
    std::vector<CPubKey> delegators;
    for (int i = 0; i < 150; ++i) {
        const CPubKey d = MakeKey();
        registry.AddUtxoStake(d, 1000 + i, {}, /*height=*/1);
        registry.AddUtxoDelegation(RecordOut(i), d, pool, /*height=*/2);
        delegators.push_back(d);
    }
    const CAsset asset(uint256S("23"));
    const int64_t value = 100000000;
    const int64_t distributable = value - value / POS_SPLIT_RESERVE_DENOM;

    // Before the hardening height: all 151 participants share.
    {
        const auto shares = PosComputePotShares(pool, {{asset, value, 50}});
        BOOST_CHECK_EQUAL(shares.owed.size(), 151U);
    }
    // From it: the pool (largest) and the 99 largest delegators.
    {
        const auto shares = PosComputePotShares(pool, {{asset, value, 150}});
        BOOST_CHECK_EQUAL(shares.owed.size(), POS_SPLIT_MAX_PARTICIPANTS);
        uint64_t total = 1000000;
        for (int i = 51; i < 150; ++i) total += 1000 + i;
        BOOST_CHECK(shares.owed.count(pool));
        BOOST_CHECK(!shares.owed.count(delegators[50]));   // 1050: the 101st largest
        BOOST_CHECK(shares.owed.count(delegators[51]));    // 1051: the 100th
        BOOST_CHECK_EQUAL(shares.owed.at(delegators[149]).at(asset),
                          (int64_t)(((unsigned __int128)distributable * 1149) / total));
    }
    registry.Clear();
    g_pos_hardening_height = saved_hardening;
}

// The audit hardening's payout seed: below the height it is the election seed;
// from it, a function of the anchor three blocks down and the height alone, so
// the parent's (and grandparent's) anchor choice cannot move the draw.
BOOST_AUTO_TEST_CASE(pos_payout_seed_from_three_below)
{
    const int saved_hardening = g_pos_hardening_height;
    std::vector<CBlockIndex> chain(10);
    for (int h = 0; h < 10; ++h) {
        chain[h].nHeight = h;
        chain[h].pprev = h ? &chain[h - 1] : nullptr;
        chain[h].m_anchor_hash = uint256S(strprintf("%x", 0x100 + h));
        chain[h].BuildSkip();
    }
    g_pos_hardening_height = 0;
    BOOST_CHECK(PosPayoutSeedForChild(&chain[8]) == PosSeedForChild(&chain[8]));

    g_pos_hardening_height = 5;
    const uint256 seed9 = PosPayoutSeedForChild(&chain[8]);    // the draw of block 9
    BOOST_CHECK(seed9 != PosSeedForChild(&chain[8]));
    // Changing the anchors of blocks 7 and 8 (parent and grandparent) leaves it.
    chain[8].m_anchor_hash = uint256S("dead");
    chain[7].m_anchor_hash = uint256S("beef");
    BOOST_CHECK(PosPayoutSeedForChild(&chain[8]) == seed9);
    // Changing the anchor of block 6 (three below) moves it.
    chain[6].m_anchor_hash = uint256S("f00d");
    BOOST_CHECK(PosPayoutSeedForChild(&chain[8]) != seed9);
    // Below the height, the election seed as before.
    BOOST_CHECK(PosPayoutSeedForChild(&chain[3]) == PosSeedForChild(&chain[3]));
    g_pos_hardening_height = saved_hardening;
}

// Two-step unbonding (consensus/params.h pos_unbond_height): stake leaves only
// through an unbonding output of the same key, and that output unlocks only
// after the checkpoint depth of parent-chain blocks.
BOOST_AUTO_TEST_CASE(pos_unbonding_two_step)
{
    // Fee outputs only exist in Elements mode (CTxOut::IsFee).
    const bool saved_elementsmode = g_con_elementsmode;
    g_con_elementsmode = true;
    CPubKey staker = MakeKey();
    CPubKey other = MakeKey();
    const CAmount STAKE = 100 * COIN;

    // Script round-trip, and it is neither a staking script nor weight.
    CScript unbond = BuildUnbondScript(staker);
    BOOST_REQUIRE(ParseUnbondScript(unbond).has_value());
    BOOST_CHECK(*ParseUnbondScript(unbond) == staker);
    BOOST_CHECK(!ParseStakeScript(unbond).has_value());
    BOOST_CHECK(!StakeFromTxOut(CTxOut(CConfidentialAsset(::policyAsset), CConfidentialValue(STAKE), unbond)).has_value());
    BOOST_CHECK(!ParseUnbondScript(BuildStakeScript(staker, 10)).has_value());
    CScript trailing = unbond;
    trailing << OP_DROP;
    BOOST_CHECK(!ParseUnbondScript(trailing).has_value());

    CCoinsView base;
    CCoinsViewCache view(&base);
    const COutPoint stake_op(InsecureRand256(), 0);
    view.AddCoin(stake_op, Coin(CTxOut(CConfidentialAsset(::policyAsset), CConfidentialValue(STAKE), BuildStakeScript(staker, 10)), 5, false), false);
    const COutPoint unbond_op(InsecureRand256(), 0);
    view.AddCoin(unbond_op, Coin(CTxOut(CConfidentialAsset(::policyAsset), CConfidentialValue(STAKE), unbond), 20, false), false);

    // Anchors: block h is anchored to parent-chain height 1000 + h.
    const auto anchor_at = [](int h) { return 1000 + h; };
    const int DEPTH = 2016;
    std::string reason;
    const CAmount fee = 1000;
    auto spend_stake_to = [&](const CScript& dest, CAmount value, CAmount tx_fee) {
        CMutableTransaction m;
        m.vin.emplace_back(stake_op);
        m.vout.emplace_back(CConfidentialAsset(::policyAsset), CConfidentialValue(value), dest);
        m.vout.emplace_back(CConfidentialAsset(::policyAsset), CConfidentialValue(tx_fee), CScript());
        return CTransaction(m);
    };

    // 1) Stake straight to an address: refused.
    CScript addr = GetScriptForDestination(PKHash(other));
    BOOST_CHECK(!CheckPosUnbondingTx(spend_stake_to(addr, STAKE - fee, fee), view, 5000, anchor_at, DEPTH, reason));
    BOOST_CHECK_EQUAL(reason, "bad-unbond-required");
    // ...to ANOTHER key's unbonding output: refused too.
    BOOST_CHECK(!CheckPosUnbondingTx(spend_stake_to(BuildUnbondScript(other), STAKE - fee, fee), view, 5000, anchor_at, DEPTH, reason));
    // 2) To its own unbonding output, minus the fee: allowed.
    BOOST_CHECK(CheckPosUnbondingTx(spend_stake_to(unbond, STAKE - fee, fee), view, 5000, anchor_at, DEPTH, reason));
    // ...back into stake (a re-stake): allowed.
    BOOST_CHECK(CheckPosUnbondingTx(spend_stake_to(BuildStakeScript(staker, 10), STAKE - fee, fee), view, 5000, anchor_at, DEPTH, reason));
    // 3) The fee is the only slack, and it is capped: a stake cannot leave
    //    through a large fee to a producer its owner controls.
    const CAmount big = STAKE / 1000 * POS_UNBOND_MAX_FEE_PERMILLE + 1; // just over 1% of the stake
    // ...while exactly 1% is still allowed.
    BOOST_CHECK(CheckPosUnbondingTx(spend_stake_to(unbond, STAKE - (big - 1), big - 1), view, 5000, anchor_at, DEPTH, reason));
    BOOST_CHECK(!CheckPosUnbondingTx(spend_stake_to(unbond, STAKE - big, big), view, 5000, anchor_at, DEPTH, reason));
    BOOST_CHECK_EQUAL(reason, "bad-unbond-required");
    // ...and a shortfall bigger than the fee actually paid is refused.
    BOOST_CHECK(!CheckPosUnbondingTx(spend_stake_to(unbond, STAKE - 2 * fee, fee), view, 5000, anchor_at, DEPTH, reason));

    // 4) Spending the unbonding output (created in block 20, anchor 1020):
    //    refused until the spending block's anchor reaches 1020 + DEPTH.
    CMutableTransaction claim;
    claim.vin.emplace_back(unbond_op);
    claim.vout.emplace_back(CConfidentialAsset(::policyAsset), CConfidentialValue(STAKE - fee), addr);
    claim.vout.emplace_back(CConfidentialAsset(::policyAsset), CConfidentialValue(fee), CScript());
    const CTransaction claim_tx(claim);
    BOOST_CHECK(!CheckPosUnbondingTx(claim_tx, view, 1020 + DEPTH - 1, anchor_at, DEPTH, reason));
    BOOST_CHECK_EQUAL(reason, "bad-unbond-premature");
    BOOST_CHECK(CheckPosUnbondingTx(claim_tx, view, 1020 + DEPTH, anchor_at, DEPTH, reason));
    // The count is in PARENT-CHAIN blocks: Sequentia blocks whose anchor has
    // not advanced do not unlock it.
    const auto stuck_anchor = [](int h) { return 1020; };
    BOOST_CHECK(!CheckPosUnbondingTx(claim_tx, view, 1020 + 5, stuck_anchor, DEPTH, reason));
    // An unknown creating block (an unconfirmed parent) never unlocks.
    const auto unknown = [](int h) { return -1; };
    BOOST_CHECK(!CheckPosUnbondingTx(claim_tx, view, 1000000, unknown, DEPTH, reason));
    g_con_elementsmode = saved_elementsmode;
}

BOOST_AUTO_TEST_CASE(pos_fork_choice_ignores_certificate_size)
{
    // Same-height blocks: certified first, then the lower VRF score, then the
    // lower hash -- never the countersignature count, which differs between
    // nodes holding different certificates of one block.
    const bool saved_pos = g_con_pos;
    g_con_pos = true;
    const node::CBlockIndexWorkComparator worse;
    uint256 ha = uint256S("01"), hb = uint256S("02");   // ha < hb in uint256 order
    CBlockIndex a, b;
    a.phashBlock = &ha;
    b.phashBlock = &hb;
    a.nChainWork = b.nChainWork = 7;
    a.m_pos_vrf_score = b.m_pos_vrf_score = 42;
    a.m_pos_certified = b.m_pos_certified = true;
    // Both certified, equal score: the lower hash wins whatever the counts.
    for (const auto& [ca, cb] : std::vector<std::pair<uint16_t, uint16_t>>{{3, 4}, {4, 3}, {3, 3}, {20, 11}}) {
        a.m_pos_countersigs = ca;
        b.m_pos_countersigs = cb;
        BOOST_CHECK(worse(&b, &a));
        BOOST_CHECK(!worse(&a, &b));
    }
    // The VRF score comes before the hash.
    a.m_pos_vrf_score = 43;
    BOOST_CHECK(worse(&a, &b));
    a.m_pos_vrf_score = 42;
    // A certified block beats an uncertified one whatever its hash, score or count.
    a.m_pos_certified = false;
    a.m_pos_vrf_score = 0;
    a.m_pos_countersigs = 30;
    b.m_pos_countersigs = 3;
    BOOST_CHECK(worse(&a, &b));
    BOOST_CHECK(!worse(&b, &a));
    // More work always wins.
    a.nChainWork = 8;
    BOOST_CHECK(worse(&b, &a));
    g_con_pos = saved_pos;
}

BOOST_AUTO_TEST_CASE(pos_unbonding_next_block)
{
    // The judgement every mempool path shares (admission, the activation
    // boundary, the end of a reorg, the block template): the rule as it binds
    // the block after `tip`, at the tip's anchor.
    const bool saved_elementsmode = g_con_elementsmode;
    const bool saved_pos = g_con_pos;
    const bool saved_anchor = g_con_bitcoin_anchor;
    g_con_elementsmode = true;
    g_con_pos = true;
    g_con_bitcoin_anchor = true;
    const CPubKey staker = MakeKey();
    const CAmount STAKE = 100 * COIN;
    const CAmount fee = 1000;

    // 30 blocks; block h is anchored to parent-chain height 1000 + h.
    std::vector<CBlockIndex> blocks(30);
    for (int h = 0; h < 30; ++h) {
        blocks[h].nHeight = h;
        blocks[h].m_anchor_height = 1000 + h;
        blocks[h].pprev = h ? &blocks[h - 1] : nullptr;
        blocks[h].BuildSkip();
    }
    Consensus::Params params;
    params.pos_unbond_height = 20;
    params.pos_unbond_anchor_depth = 6;

    CCoinsView base;
    CCoinsViewCache view(&base);
    const CScript unbond = BuildUnbondScript(staker);
    const COutPoint stake_op(InsecureRand256(), 0);
    view.AddCoin(stake_op, Coin(CTxOut(CConfidentialAsset(::policyAsset), CConfidentialValue(STAKE), BuildStakeScript(staker, 10)), 5, false), false);
    const COutPoint unbond_op(InsecureRand256(), 0);    // confirmed in block 21, anchor 1021
    view.AddCoin(unbond_op, Coin(CTxOut(CConfidentialAsset(::policyAsset), CConfidentialValue(STAKE), unbond), 21, false), false);
    const COutPoint pending_op(InsecureRand256(), 0);   // created by a mempool transaction
    view.AddCoin(pending_op, Coin(CTxOut(CConfidentialAsset(::policyAsset), CConfidentialValue(STAKE), unbond), MEMPOOL_HEIGHT, false), false);
    auto spend = [&](const COutPoint& op, const CScript& dest) {
        CMutableTransaction m;
        m.vin.emplace_back(op);
        m.vout.emplace_back(CConfidentialAsset(::policyAsset), CConfidentialValue(STAKE - fee), dest);
        m.vout.emplace_back(CConfidentialAsset(::policyAsset), CConfidentialValue(fee), CScript());
        return CTransaction(m);
    };
    const CScript addr = GetScriptForDestination(PKHash(MakeKey()));
    const CTransaction to_address = spend(stake_op, addr);
    std::string reason;

    // Below the height the rule does not bind the next block...
    BOOST_CHECK(!PosUnbondingFailsNextBlock(to_address, view, &blocks[18], params, reason));
    // ...and the block before the height judges the first block it binds.
    BOOST_CHECK(PosUnbondingFailsNextBlock(to_address, view, &blocks[19], params, reason));
    BOOST_CHECK_EQUAL(reason, "bad-unbond-required");
    BOOST_CHECK(!PosUnbondingFailsNextBlock(spend(stake_op, unbond), view, &blocks[19], params, reason));
    // A rule that is off never fails anything.
    Consensus::Params off = params;
    off.pos_unbond_height = 0;
    BOOST_CHECK(!PosUnbondingFailsNextBlock(to_address, view, &blocks[29], off, reason));

    // A claim waits for 1021 + 6 at the TIP's anchor, the lowest the next block can carry.
    BOOST_CHECK(PosUnbondingFailsNextBlock(spend(unbond_op, addr), view, &blocks[26], params, reason));
    BOOST_CHECK_EQUAL(reason, "bad-unbond-premature");
    BOOST_CHECK(!PosUnbondingFailsNextBlock(spend(unbond_op, addr), view, &blocks[27], params, reason));
    // A claim of an output created in the mempool is never valid in the next block.
    BOOST_CHECK(PosUnbondingFailsNextBlock(spend(pending_op, addr), view, &blocks[29], params, reason));
    BOOST_CHECK_EQUAL(reason, "bad-unbond-premature");
    // A tip below the creating block (a reorg that disconnected it) does not know it.
    BOOST_CHECK(PosUnbondingFailsNextBlock(spend(unbond_op, addr), view, &blocks[20], params, reason));

    // Without anchoring the wait is counted in Sequentia blocks: the next block's height.
    g_con_bitcoin_anchor = false;
    BOOST_CHECK(PosUnbondingFailsNextBlock(spend(unbond_op, addr), view, &blocks[25], params, reason));
    BOOST_CHECK(!PosUnbondingFailsNextBlock(spend(unbond_op, addr), view, &blocks[26], params, reason));

    // Not a PoS chain: nothing to judge.
    g_con_pos = false;
    BOOST_CHECK(!PosUnbondingFailsNextBlock(to_address, view, &blocks[29], params, reason));

    g_con_elementsmode = saved_elementsmode;
    g_con_pos = saved_pos;
    g_con_bitcoin_anchor = saved_anchor;
}

//! The high-S twin of a DER signature: S replaced by n - S, which ECDSA
//! accepts and the low-S rule refuses.
static std::vector<unsigned char> HighSTwin(const std::vector<unsigned char>& sig)
{
    static const unsigned char order[32] = {
        0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFE,
        0xBA, 0xAE, 0xDC, 0xE6, 0xAF, 0x48, 0xA0, 0x3B, 0xBF, 0xD2, 0x5E, 0x8C, 0xD0, 0x36, 0x41, 0x41};
    const size_t rlen = sig[3];
    const std::vector<unsigned char> r(sig.begin() + 4, sig.begin() + 4 + rlen);
    const size_t slen = sig[5 + rlen];
    unsigned char s[32] = {0};
    std::copy(sig.begin() + 6 + rlen, sig.begin() + 6 + rlen + slen, s + 32 - slen);
    unsigned char t[32];
    int borrow = 0;
    for (int i = 31; i >= 0; --i) {
        int d = (int)order[i] - (int)s[i] - borrow;
        borrow = d < 0;
        t[i] = (unsigned char)(d + (borrow ? 256 : 0));
    }
    std::vector<unsigned char> tb(t, t + 32);
    while (tb.size() > 1 && tb[0] == 0 && !(tb[1] & 0x80)) tb.erase(tb.begin());
    if (tb[0] & 0x80) tb.insert(tb.begin(), 0);
    std::vector<unsigned char> body{0x02, (unsigned char)r.size()};
    body.insert(body.end(), r.begin(), r.end());
    body.push_back(0x02);
    body.push_back((unsigned char)tb.size());
    body.insert(body.end(), tb.begin(), tb.end());
    std::vector<unsigned char> out{0x30, (unsigned char)body.size()};
    out.insert(out.end(), body.begin(), body.end());
    return out;
}

BOOST_AUTO_TEST_CASE(pos_record_spend_v2)
{
    // Audit M4: from pos_records_v2_height a stake record spend signs the
    // segwit-v0 hash, which commits to the amount, with a canonical scriptSig.
    CKey controller, signer;
    controller.MakeNewKey(true);
    signer.MakeNewKey(true);
    const CScript record = BuildDelegationScript(controller.GetPubKey(), signer.GetPubKey());
    BOOST_CHECK(IsSignedPosRecordScript(record));
    BOOST_CHECK(!IsSignedPosRecordScript(BuildPotScript(signer.GetPubKey())));

    const CAmount value = 1000000;
    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.vin.emplace_back(COutPoint(uint256::ONE, 0));
    tx.vout.emplace_back(CAsset(), value - 1000, CScript() << OP_TRUE);

    const auto sign = [&](SigVersion version, CAmount amount) {
        const uint256 hash = SignatureHash(record, tx, 0, SIGHASH_ALL, CConfidentialValue(amount), version, 0);
        std::vector<unsigned char> sig;
        BOOST_REQUIRE(controller.Sign(hash, sig));
        return sig;
    };
    const auto with_type = [](std::vector<unsigned char> sig) { sig.push_back(SIGHASH_ALL); return sig; };
    const auto verify = [&](const CScript& script_sig, unsigned int flags) {
        ScriptError err;
        const MutableTransactionSignatureChecker checker(&tx, 0, CConfidentialValue(value), MissingDataBehavior::FAIL);
        return VerifyScript(script_sig, record, nullptr, flags, checker, &err);
    };
    const unsigned int legacy = SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_DERSIG | SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY |
                                SCRIPT_VERIFY_CHECKSEQUENCEVERIFY | SCRIPT_VERIFY_WITNESS;
    const unsigned int v2 = legacy | SCRIPT_VERIFY_SEQ_RECORDS_V2 | SCRIPT_SEQ_RECORD_INPUT;

    const std::vector<unsigned char> old_sig = with_type(sign(SigVersion::BASE, value));
    const std::vector<unsigned char> raw_new = sign(SigVersion::WITNESS_V0, value);
    const std::vector<unsigned char> new_sig = with_type(raw_new);

    // Each regime takes its own signature only.
    BOOST_CHECK(verify(CScript() << old_sig, legacy));
    BOOST_CHECK(!verify(CScript() << old_sig, v2));
    BOOST_CHECK(verify(CScript() << new_sig, v2));
    BOOST_CHECK(!verify(CScript() << new_sig, legacy));

    // The signature commits to the amount spent.
    BOOST_CHECK(!verify(CScript() << with_type(sign(SigVersion::WITNESS_V0, value + 1)), v2));

    // No other encoding of the same spend: an extra push, a non-minimal push,
    // a non-push opcode, the high-S twin.
    BOOST_CHECK(!verify(CScript() << OP_0 << new_sig, v2));
    CScript non_minimal;
    non_minimal.push_back(OP_PUSHDATA1);
    non_minimal.push_back((unsigned char)new_sig.size());
    non_minimal.insert(non_minimal.end(), new_sig.begin(), new_sig.end());
    BOOST_CHECK(!verify(non_minimal, v2));
    BOOST_CHECK(!verify(CScript() << new_sig << OP_NOP, v2));
    const std::vector<unsigned char> twin = with_type(HighSTwin(raw_new));
    BOOST_CHECK(twin != new_sig);
    BOOST_CHECK(!verify(CScript() << twin, v2));
    // The twin is a valid ECDSA signature: without the low-S rule (as a
    // legacy-hash spend was) it would pass, which is what made the txid
    // malleable.
    BOOST_CHECK(verify(CScript() << with_type(HighSTwin(sign(SigVersion::BASE, value))), legacy));
}

// Split payouts, second generation (audit A11): a round pays one bucket per
// claim, and every way of bending that is refused.
BOOST_AUTO_TEST_CASE(pos_split_round_claims)
{
    const int saved_v2 = g_pos_records_v2_height;
    const int saved_epoch = g_pos_split_epoch;
    g_pos_records_v2_height = 100;
    g_pos_split_epoch = 20;
    StakeRegistry& registry = StakeRegistry::GetInstance();
    registry.Clear();

    CKey pool_key;
    pool_key.MakeNewKey(true);
    const CPubKey pool = pool_key.GetPubKey();
    registry.AddUtxoStake(pool, 1000, {}, /*height=*/10);
    std::vector<CPubKey> delegators;
    for (int i = 0; i < 40; ++i) {
        CKey k;
        k.MakeNewKey(true);
        delegators.push_back(k.GetPubKey());
        registry.AddUtxoStake(k.GetPubKey(), 1000, {}, /*height=*/10);
        registry.AddUtxoDelegation(RecordOut(i), k.GetPubKey(), pool, /*height=*/12);
    }
    const CAsset asset(uint256S("22"));
    const CScript pot_script = BuildPotScript(pool);
    // Two pots of epoch 10 (heights 200..219), created by coinbases.
    const COutPoint pot_a(uint256S("a1"), 0), pot_b(uint256S("b2"), 0);
    const std::vector<Coin> pot_coins{Coin(CTxOut(asset, 600000, pot_script), 200, true),
                                      Coin(CTxOut(asset, 400000, pot_script), 205, true)};

    // The round consensus makes from them.
    PosRound round;
    round.epoch = 10;
    round.weight = 41 * 1000;
    round.signer_weight = 1000;
    round.distributable = 1000000;
    round.buckets = (uint16_t)PosRoundBucketCount(41);
    BOOST_REQUIRE_EQUAL(round.buckets, 2);
    std::vector<COutPoint> sorted{pot_a, pot_b};
    std::sort(sorted.begin(), sorted.end());
    round.salt = PosRoundSalt(sorted);
    round.paid.assign(1, 0);

    const auto pay = [&](CMutableTransaction& tx, const std::map<CPubKey, int64_t>& owed) {
        int64_t paid = 0;
        for (const auto& [c, v] : owed) {
            tx.vout.emplace_back(asset, v, GetScriptForDestination(WitnessV0KeyHash(c.GetID())));
            paid += v;
        }
        return paid;
    };
    // A valid claim of `bucket` from `round_in` (value `in_value`), spending
    // `ins`: payments, the continued round (or a closing pot) and a fee of
    // exactly what the round may give up.
    const auto claim = [&](const PosRound& round_in, int64_t in_value, int bucket, const std::vector<COutPoint>& ins) {
        CMutableTransaction tx;
        tx.nVersion = 2;
        for (const COutPoint& o : ins) tx.vin.emplace_back(o);
        const int64_t paid = pay(tx, PosRoundBucketOwed(pool, round_in, bucket));
        const int64_t give = paid / POS_SPLIT_WITHHOLD_RATIO;
        PosRound next = round_in;
        next.SetPaid(bucket);
        const CScript keep_script = next.Unpaid() ? BuildRoundScript(pool, next) : pot_script;
        tx.vout.emplace_back(asset, in_value - paid - give, keep_script);
        tx.vout.emplace_back(asset, give, CScript()); // the fee
        return tx;
    };
    const auto check = [&](const CMutableTransaction& tx, const std::vector<Coin>& coins, const std::string& expect) {
        std::string reason;
        const bool ok = CheckPosPotClaim(CTransaction(tx), coins, /*spend_height=*/400, reason);
        if (expect.empty()) {
            BOOST_CHECK_MESSAGE(ok, reason);
        } else {
            BOOST_CHECK_MESSAGE(!ok && reason.find(expect) != std::string::npos, "expected '" + expect + "', got '" + reason + "'");
        }
    };

    const int b0 = PosRoundBucket(round.salt, delegators[0], round.buckets);
    const int b1 = 1 - b0;
    const CMutableTransaction good = claim(round, 1000000, b0, {pot_a, pot_b});
    check(good, pot_coins, "");

    // The round output must continue the round with exactly one more bucket.
    {
        CMutableTransaction tx = good;
        PosRound both = round;
        both.SetPaid(0);
        both.SetPaid(1);
        both.paid[0] |= 0; // two bits: also "fully paid", refused either way
        tx.vout[tx.vout.size() - 2].scriptPubKey = BuildRoundScript(pool, both);
        check(tx, pot_coins, "two buckets");
    }
    {
        CMutableTransaction tx = good;
        PosRound changed = round;
        changed.SetPaid(b0);
        changed.weight += 1;
        tx.vout[tx.vout.size() - 2].scriptPubKey = BuildRoundScript(pool, changed);
        check(tx, pot_coins, "terms");
    }
    {
        // No round output: two buckets were unpaid.
        CMutableTransaction tx = good;
        tx.vout[tx.vout.size() - 2].scriptPubKey = CScript() << OP_TRUE;
        check(tx, pot_coins, "drops a round");
    }
    {
        // The round keeps less than it must, the difference taken as margin.
        CMutableTransaction tx = good;
        tx.vout[tx.vout.size() - 2].nValue = tx.vout[tx.vout.size() - 2].nValue.GetAmount() - 1;
        tx.vout.emplace_back(asset, 1, CScript() << OP_TRUE);
        check(tx, pot_coins, "leaves a round");
    }
    {
        // A delegator short-changed by one atom, the atom left in the round.
        CMutableTransaction tx = good;
        tx.vout[0].nValue = tx.vout[0].nValue.GetAmount() - 1;
        tx.vout[tx.vout.size() - 2].nValue = tx.vout[tx.vout.size() - 2].nValue.GetAmount() + 1;
        check(tx, pot_coins, "pays a delegator");
    }
    {
        // First- and second-generation pots in one claim.
        CMutableTransaction tx = good;
        tx.vin.emplace_back(COutPoint(uint256S("c3"), 0));
        std::vector<Coin> coins = pot_coins;
        coins.emplace_back(CTxOut(asset, 1000, pot_script), 50, true);
        check(tx, coins, "mixes");
    }
    {
        // A pot still in the mempool has no epoch.
        std::vector<Coin> coins = pot_coins;
        coins[1].nHeight = 0x7FFFFFFF;
        check(good, coins, "unconfirmed");
    }

    // The round, once confirmed: the other bucket closes it into a pot.
    PosRound after = round;
    after.SetPaid(b0);
    const COutPoint round_out(CTransaction(good).GetHash(), (uint32_t)good.vout.size() - 2);
    const int64_t round_value = good.vout[good.vout.size() - 2].nValue.GetAmount();
    const std::vector<Coin> round_coins{Coin(CTxOut(asset, round_value, BuildRoundScript(pool, after)), 300, false)};
    const CMutableTransaction close = claim(after, round_value, b1, {round_out});
    check(close, round_coins, "");
    {
        // The closing pot keeps less than the round leaves.
        CMutableTransaction tx = close;
        tx.vout[tx.vout.size() - 2].nValue = tx.vout[tx.vout.size() - 2].nValue.GetAmount() - 1;
        tx.vout.emplace_back(asset, 1, CScript() << OP_TRUE);
        check(tx, round_coins, "re-pots");
    }
    {
        // Paying the bucket already paid: no new bit.
        CMutableTransaction tx;
        tx.nVersion = 2;
        tx.vin.emplace_back(round_out);
        tx.vout.emplace_back(asset, round_value - 1000, BuildRoundScript(pool, after));
        tx.vout.emplace_back(asset, 1000, CScript());
        check(tx, round_coins, "without paying a bucket");
    }
    {
        // Clearing a paid bit to be paid twice.
        CMutableTransaction tx = claim(round, round_value, b1, {round_out});
        check(tx, round_coins, "unpaid");
    }
    {
        // A fabricated round promising more than it holds.
        PosRound fake = after;
        fake.distributable = 100000000;
        const std::vector<Coin> coins{Coin(CTxOut(asset, round_value, BuildRoundScript(pool, fake)), 300, false)};
        check(claim(fake, round_value, b1, {round_out}), coins, "more than its round holds");
    }
    // Every delegator and the pool are owed exactly once across the two buckets.
    {
        std::map<CPubKey, int64_t> all = PosRoundBucketOwed(pool, round, b0);
        for (const auto& e : PosRoundBucketOwed(pool, round, b1)) BOOST_CHECK(all.emplace(e).second);
        BOOST_CHECK_EQUAL(all.size(), 41U);
        BOOST_CHECK_EQUAL(all.at(pool), (1000000 - 10000) * 1000 / 41000);
    }

    // The one weight that can grow after a round is made: a signer that lent
    // its own stake elsewhere when the epoch began and has taken it back. It is
    // capped at what the round recorded, or the shares would exceed the round.
    {
        CKey p2k, xk, dk;
        p2k.MakeNewKey(true);
        xk.MakeNewKey(true);
        dk.MakeNewKey(true);
        const CPubKey pool2 = p2k.GetPubKey(), other = xk.GetPubKey(), d = dk.GetPubKey();
        registry.AddUtxoStake(pool2, 1000, {}, 10);
        registry.AddUtxoDelegation(RecordOut(1), pool2, other, 12);
        registry.AddUtxoStake(d, 1000, {}, 10);
        registry.AddUtxoDelegation(RecordOut(2), d, pool2, 12);
        PosRound r2;
        r2.epoch = 10;
        const auto members = registry.ParticipantsBefore(pool2, 200);
        BOOST_CHECK_EQUAL(members.size(), 1U);
        r2.weight = 1000;
        r2.signer_weight = 0;
        r2.distributable = 100000;
        r2.buckets = 1;
        r2.paid.assign(1, 0);
        registry.SubUtxoDelegation(RecordOut(1), pool2); // takes its stake back
        BOOST_CHECK_EQUAL(registry.ParticipantsBefore(pool2, 200).size(), 2U);
        const auto owed = PosRoundBucketOwed(pool2, r2, 0);
        BOOST_CHECK(!owed.count(pool2));
        BOOST_CHECK_EQUAL(owed.at(d), 99000);
    }

    registry.Clear();
    g_pos_records_v2_height = saved_v2;
    g_pos_split_epoch = saved_epoch;
}

// The fee and margin claimpoolrewards takes (PosPlanClaimTake), on the claim
// that closes a round (#486): a closing round needs a pot output only for what
// CheckPosPotClaim makes it keep, so the take may use all of it, and a pot
// output it does leave stays above dust. Every plan is checked against the
// rule every validator runs.
BOOST_AUTO_TEST_CASE(pos_split_round_closing_take)
{
    // The planner alone. Continuing rounds may give up 1000; the pot holds 30.
    {
        // The pot may go whole (its rounds may give up all 30): it does.
        const auto t = PosPlanClaimTake(/*fee=*/100, /*cap=*/500, /*margin_dust=*/14, /*rounds_room=*/1000,
                                        /*pot=*/30, /*pot_room=*/30, /*pot_dust=*/24);
        BOOST_REQUIRE(t);
        BOOST_CHECK_EQUAL(t->fee, 100);
        BOOST_CHECK_EQUAL(t->margin, 400);
        BOOST_CHECK_EQUAL(t->from_pot, 30);
        BOOST_CHECK_EQUAL(t->from_rounds, 470);
    }
    {
        // One atom of it must stay: the pot keeps its dust threshold instead.
        const auto t = PosPlanClaimTake(100, 500, 14, 1000, 30, 29, 24);
        BOOST_REQUIRE(t);
        BOOST_CHECK_EQUAL(t->margin, 400);
        BOOST_CHECK_EQUAL(t->from_pot, 6);
        BOOST_CHECK_EQUAL(t->from_rounds, 494);
    }
    // Nothing reaches the fee.
    BOOST_CHECK(!PosPlanClaimTake(100, 500, 14, 50, 0, 0, 24));
    // A pot below dust that must keep an atom cannot be left, nor taken whole.
    BOOST_CHECK(!PosPlanClaimTake(5, 30, 14, 0, 20, 19, 24));
    // Amounts are never negative: a negative input, whichever, is refused.
    {
        const int64_t base[7] = {100, 500, 14, 1000, 30, 30, 24};
        BOOST_REQUIRE(PosPlanClaimTake(base[0], base[1], base[2], base[3], base[4], base[5], base[6]));
        for (int i = 0; i < 7; ++i) {
            for (const int64_t bad : {int64_t{-1}, std::numeric_limits<int64_t>::min()}) {
                int64_t a[7];
                for (int j = 0; j < 7; ++j) a[j] = base[j];
                a[i] = bad;
                BOOST_CHECK_MESSAGE(!PosPlanClaimTake(a[0], a[1], a[2], a[3], a[4], a[5], a[6]),
                                    strprintf("input %d set to %d was planned", i, bad));
            }
        }
    }
    // Amounts up to INT64_MAX are planned without overflow, the cap bounding
    // the take.
    {
        const int64_t top = std::numeric_limits<int64_t>::max();
        // Both ranges' tops pass INT64_MAX: the pot goes whole.
        auto t = PosPlanClaimTake(100, top, 14, top, top, top, 24);
        BOOST_REQUIRE(t);
        BOOST_CHECK_EQUAL(t->fee, 100);
        BOOST_CHECK_EQUAL(t->margin, top - 100);
        BOOST_CHECK_EQUAL(t->from_pot, top);
        BOOST_CHECK_EQUAL(t->from_rounds, 0);
        // A pot that must keep its dust threshold, beside rounds of INT64_MAX.
        t = PosPlanClaimTake(100, 1000, 14, top, top, top - 24, 24);
        BOOST_REQUIRE(t);
        BOOST_CHECK_EQUAL(t->fee, 100);
        BOOST_CHECK_EQUAL(t->margin, 900);
        BOOST_CHECK_EQUAL(t->from_pot, 1000);
        BOOST_CHECK_EQUAL(t->from_rounds, 0);
        // No pot: the rounds give it all.
        t = PosPlanClaimTake(100, 1000, 14, top, 0, 0, 24);
        BOOST_REQUIRE(t);
        BOOST_CHECK_EQUAL(t->margin, 900);
        BOOST_CHECK_EQUAL(t->from_pot, 0);
        BOOST_CHECK_EQUAL(t->from_rounds, 1000);
        // A fee of INT64_MAX leaves no room for a margin beside it.
        t = PosPlanClaimTake(top, top, 14, top, 0, 0, 24);
        BOOST_REQUIRE(t);
        BOOST_CHECK_EQUAL(t->fee, top);
        BOOST_CHECK_EQUAL(t->margin, 0);
        BOOST_CHECK_EQUAL(t->from_rounds, top);
        // A fee above the cap, however much there is to take.
        BOOST_CHECK(!PosPlanClaimTake(top, top - 1, 0, top, top, top, 0));
    }

    const int saved_v2 = g_pos_records_v2_height;
    const int saved_epoch = g_pos_split_epoch;
    g_pos_records_v2_height = 100;
    g_pos_split_epoch = 20;
    StakeRegistry& registry = StakeRegistry::GetInstance();
    registry.Clear();

    // A pool of two, weights 100 and 50: one bucket, so the claim that makes
    // the round also closes it.
    CKey pool_key, member_key, keeper_key;
    pool_key.MakeNewKey(true);
    member_key.MakeNewKey(true);
    keeper_key.MakeNewKey(true);
    const CPubKey pool = pool_key.GetPubKey(), member = member_key.GetPubKey();
    registry.AddUtxoStake(pool, 100, {}, /*height=*/10);
    registry.AddUtxoStake(member, 50, {}, /*height=*/10);
    registry.AddUtxoDelegation(RecordOut(1), member, pool, /*height=*/12);
    BOOST_REQUIRE_EQUAL(registry.ParticipantsBefore(pool, 200).size(), 2U);
    BOOST_REQUIRE_EQUAL(PosRoundBucketCount(2), 1);

    const CAsset asset(uint256S("22"));
    const CScript pot_script = BuildPotScript(pool);
    const CScript margin_script = GetScriptForDestination(WitnessV0KeyHash(keeper_key.GetPubKey().GetID()));
    const COutPoint pot_in(uint256S("a1"), 0);

    // The claim claimpoolrewards builds for one pot of `value` (epoch 10) and
    // a network fee of `fee`, as it builds it: payouts, the pot output if any
    // is left, the margin if any, the fee.
    struct Claim {
        std::optional<PosClaimTake> take;
        CMutableTransaction tx;
        std::vector<Coin> coins;
        int64_t unpaid{0};
        int64_t allowance{0};
        int64_t left{0};
    };
    const auto build = [&](int64_t value, int64_t fee, int64_t margin_dust, int64_t pot_dust) {
        Claim c;
        c.coins.emplace_back(CTxOut(asset, value, pot_script), 200, true);
        PosRound round;
        round.epoch = 10;
        round.weight = 150;
        round.signer_weight = 100;
        round.distributable = value;
        round.buckets = 1;
        round.salt = PosRoundSalt({pot_in});
        round.paid.assign(1, 0);
        c.tx.nVersion = 2;
        c.tx.vin.emplace_back(pot_in);
        int64_t paid = 0;
        for (const auto& [controller, cut] : PosRoundBucketOwed(pool, round, 0)) {
            c.tx.vout.emplace_back(asset, cut, GetScriptForDestination(WitnessV0KeyHash(controller.GetID())));
            paid += cut;
        }
        c.unpaid = value - paid;
        c.allowance = paid / POS_SPLIT_WITHHOLD_RATIO;
        c.take = PosPlanClaimTake(fee, c.allowance, margin_dust, 0, c.unpaid, c.allowance, pot_dust);
        if (!c.take) return c;
        c.left = c.unpaid - c.take->from_pot;
        if (c.left > 0) c.tx.vout.emplace_back(asset, c.left, pot_script);
        if (c.take->margin > 0) c.tx.vout.emplace_back(asset, c.take->margin, margin_script);
        c.tx.vout.emplace_back(asset, c.take->fee, CScript());
        return c;
    };
    const auto check = [&](const Claim& c, const std::string& expect) {
        std::string reason;
        const bool ok = CheckPosPotClaim(CTransaction(c.tx), c.coins, /*spend_height=*/400, reason);
        if (expect.empty()) {
            BOOST_CHECK_MESSAGE(ok, reason);
        } else {
            BOOST_CHECK_MESSAGE(!ok && reason.find(expect) != std::string::npos, "expected '" + expect + "', got '" + reason + "'");
        }
    };
    // The relay dust thresholds of the margin (P2WPKH) and pot outputs at the
    // default -dustrelayfee, and at 3,000 atoms/kvB.
    const std::vector<std::pair<int64_t, int64_t>> dusts{{14, 24}, {399, 708}};

    {
        // The shares divide the pot exactly: what the round leaves is its
        // allowance to the atom, and the take uses all of it. The pot output
        // goes; a take capped one atom short of it covered nothing.
        const Claim c = build(51403542, 300, 14, 24);
        BOOST_REQUIRE(c.take);
        BOOST_CHECK_EQUAL(c.unpaid, 514035);
        BOOST_CHECK_EQUAL(c.allowance, 514035);
        BOOST_CHECK_EQUAL(c.take->from_pot, c.unpaid);
        BOOST_CHECK_EQUAL(c.left, 0);
        BOOST_CHECK_EQUAL(c.take->fee, 300);
        BOOST_CHECK_EQUAL(c.take->margin, 514035 - 300);
        check(c, "");
    }
    {
        // Pots of the form 100q + 99 leave one atom less than the allowance:
        // the take stops at the pot, whatever the cap.
        const Claim c = build(65200099, 300, 14, 24);
        BOOST_REQUIRE(c.take);
        BOOST_CHECK_EQUAL(c.unpaid, 652000);
        BOOST_CHECK_EQUAL(c.allowance, 652001);
        BOOST_CHECK_EQUAL(c.left, 0);
        BOOST_CHECK_EQUAL(c.take->fee + c.take->margin, 652000);
        check(c, "");
    }
    {
        // A crumb: the division leaves one atom the round must re-pot, below
        // dust on its own. The pot keeps exactly its dust threshold, out of
        // the margin.
        const Claim c = build(65200001, 300, 14, 24);
        BOOST_REQUIRE(c.take);
        BOOST_CHECK_EQUAL(c.unpaid, 652001);
        BOOST_CHECK_EQUAL(c.allowance, 652000);
        BOOST_CHECK_EQUAL(c.left, 24);
        BOOST_CHECK_EQUAL(c.take->fee, 300);
        BOOST_CHECK_EQUAL(c.take->margin, 652001 - 24 - 300);
        check(c, "");
        // The crumb cannot go to the margin instead: the round must re-pot it
        // (and the margin would break the withhold cap too).
        Claim all = c;
        all.tx.vout.erase(all.tx.vout.end() - 3);
        all.tx.vout[all.tx.vout.size() - 2].nValue = c.take->margin + c.left;
        check(all, "re-pots");
        // A one-atom pot is valid; only relay refuses it as dust.
        Claim one = c;
        one.tx.vout[one.tx.vout.size() - 3].nValue = 1;
        one.tx.vout[one.tx.vout.size() - 2].nValue = c.take->margin + c.left - 1;
        check(one, "");
    }
    {
        // A fee leaving too little beyond it for a margin: the fee alone, the
        // rest left in the pot.
        const Claim c = build(65200001, 652000 - 23 - 10, 14, 24);
        BOOST_REQUIRE(c.take);
        BOOST_CHECK_EQUAL(c.take->margin, 0);
        BOOST_CHECK_EQUAL(c.take->fee, 652000 - 23 - 10);
        BOOST_CHECK_EQUAL(c.left, 34);
        check(c, "");
        // A fee that would leave the pot below dust, which must keep an atom:
        // no claim relays.
        BOOST_CHECK(!build(65200001, 652000 - 20, 14, 24).take);
    }
    {
        // A fee within dust of the whole pot, which may go: the pot goes and
        // the fee takes what is too little for a margin.
        const Claim c = build(51403542, 514035 - 10, 14, 24);
        BOOST_REQUIRE(c.take);
        BOOST_CHECK_EQUAL(c.take->margin, 0);
        BOOST_CHECK_EQUAL(c.take->fee, 514035);
        BOOST_CHECK_EQUAL(c.left, 0);
        check(c, "");
    }
    {
        // The smallest round there is: both shares at the minimum payout. At
        // the default dust its pot stays; at a high one nothing relays.
        const Claim c = build(3031, 5, 14, 24);
        BOOST_REQUIRE(c.take);
        BOOST_CHECK_EQUAL(c.unpaid, 31);
        BOOST_CHECK_EQUAL(c.take->fee, 5);
        BOOST_CHECK_EQUAL(c.take->margin, 0);
        BOOST_CHECK_EQUAL(c.left, 26);
        check(c, "");
        BOOST_CHECK(!build(3031, 5, 399, 708).take);
    }
    // Every pot value: a plan exists, passes the rule, and every output it
    // leaves relays.
    for (const auto& [margin_dust, pot_dust] : dusts) {
        for (int64_t value = 65200000; value < 65200300; ++value) {
            const int64_t fee = 300;
            const Claim c = build(value, fee, margin_dust, pot_dust);
            BOOST_REQUIRE(c.take);
            check(c, "");
            BOOST_CHECK(c.left == 0 || c.left >= pot_dust);
            BOOST_CHECK(c.take->margin == 0 || c.take->margin >= margin_dust);
            BOOST_CHECK(c.take->fee >= fee);
            BOOST_CHECK(c.take->margin > 0 || c.take->fee < fee + margin_dust);
            BOOST_CHECK(c.take->fee + c.take->margin <= c.allowance);
            BOOST_CHECK_EQUAL(c.take->from_rounds, 0);
        }
    }

    // Several rounds closing in one claim: one pot output in the asset holds
    // what they all leave, and the claim may take 1/99 of what each pays. Pots
    // of epochs 10, 11, ... make one round of one bucket each.
    const auto build_closing = [&](const std::vector<int64_t>& values, int64_t fee, int64_t margin_dust, int64_t pot_dust) {
        Claim c;
        c.tx.nVersion = 2;
        std::map<CPubKey, int64_t> payments;
        int64_t delivered = 0;
        for (size_t i = 0; i < values.size(); ++i) {
            const COutPoint in(uint256S(strprintf("d%u", i + 1)), 0);
            const int height = 200 + 20 * (int)i;
            c.coins.emplace_back(CTxOut(asset, values[i], pot_script), height, true);
            c.tx.vin.emplace_back(in);
            PosRound round;
            round.epoch = (uint32_t)(height / 20);
            round.weight = 150;
            round.signer_weight = 100;
            round.distributable = values[i];
            round.buckets = 1;
            round.salt = PosRoundSalt({in});
            round.paid.assign(1, 0);
            int64_t paid = 0;
            for (const auto& [controller, cut] : PosRoundBucketOwed(pool, round, 0)) {
                payments[controller] += cut;
                paid += cut;
            }
            c.unpaid += values[i] - paid;
            c.allowance += paid / POS_SPLIT_WITHHOLD_RATIO;
            delivered += paid;
        }
        for (const auto& [controller, amount] : payments) {
            c.tx.vout.emplace_back(asset, amount, GetScriptForDestination(WitnessV0KeyHash(controller.GetID())));
        }
        c.take = PosPlanClaimTake(fee, std::min(delivered / POS_SPLIT_WITHHOLD_RATIO, c.allowance), margin_dust,
                                  /*rounds_room=*/0, c.unpaid, c.allowance, pot_dust);
        if (!c.take) return c;
        c.left = c.unpaid - c.take->from_pot;
        if (c.left > 0) c.tx.vout.emplace_back(asset, c.left, pot_script);
        if (c.take->margin > 0) c.tx.vout.emplace_back(asset, c.take->margin, margin_script);
        c.tx.vout.emplace_back(asset, c.take->fee, CScript());
        return c;
    };
    {
        // A round divided exactly and one a pot one atom short of its cap:
        // between them the pot output may go whole, and does.
        const Claim c = build_closing({51403542, 65200099}, 300, 14, 24);
        BOOST_REQUIRE(c.take);
        BOOST_CHECK_EQUAL(c.unpaid, 514035 + 652000);
        BOOST_CHECK_EQUAL(c.allowance, 514035 + 652001);
        BOOST_CHECK_EQUAL(c.left, 0);
        BOOST_CHECK_EQUAL(c.take->fee, 300);
        BOOST_CHECK_EQUAL(c.take->margin, 514035 + 652000 - 300);
        check(c, "");
    }
    {
        // Two crumbs: the rounds must re-pot an atom each, and their one pot
        // output keeps the dust threshold.
        const Claim c = build_closing({65200001, 65200001}, 300, 14, 24);
        BOOST_REQUIRE(c.take);
        BOOST_CHECK_EQUAL(c.unpaid, 2 * 652001);
        BOOST_CHECK_EQUAL(c.allowance, 2 * 652000);
        BOOST_CHECK_EQUAL(c.left, 24);
        BOOST_CHECK_EQUAL(c.take->fee, 300);
        BOOST_CHECK_EQUAL(c.take->margin, 2 * 652001 - 24 - 300);
        check(c, "");
        // One atom re-potted covers one round's crumb, not both.
        Claim one = c;
        one.tx.vout[one.tx.vout.size() - 3].nValue = 1;
        one.tx.vout[one.tx.vout.size() - 2].nValue = c.take->margin + c.left - 1;
        check(one, "re-pots");
    }
    {
        // A round divided exactly beside a crumb: one pot output, at dust.
        const Claim c = build_closing({51403542, 65200001}, 300, 14, 24);
        BOOST_REQUIRE(c.take);
        BOOST_CHECK_EQUAL(c.unpaid, 514035 + 652001);
        BOOST_CHECK_EQUAL(c.allowance, 514035 + 652000);
        BOOST_CHECK_EQUAL(c.left, 24);
        BOOST_CHECK_EQUAL(c.take->margin, 514035 + 652001 - 24 - 300);
        check(c, "");
    }
    for (const auto& [margin_dust, pot_dust] : dusts) {
        for (int64_t value = 65200000; value < 65200100; ++value) {
            const Claim c = build_closing({value, 51403542 + value % 7}, 300, margin_dust, pot_dust);
            BOOST_REQUIRE(c.take);
            check(c, "");
            BOOST_CHECK(c.left == 0 || c.left >= pot_dust);
            BOOST_CHECK(c.take->margin == 0 || c.take->margin >= margin_dust);
            BOOST_CHECK(c.take->fee + c.take->margin <= c.allowance);
        }
    }

    // A round that continues beside one that closes, in one asset: the take
    // draws on the closing rounds' pot output and on the continuing round down
    // to its dust threshold. Spent rounds of two buckets, the pool in one and
    // its member in the other.
    {
        uint256 salt;
        bool split = false;
        for (int i = 1; i < 256 && !split; ++i) {
            salt = uint256S(strprintf("%x", i));
            split = PosRoundBucket(salt, pool, 2) != PosRoundBucket(salt, member, 2);
        }
        BOOST_REQUIRE(split);
        const int b_pool = PosRoundBucket(salt, pool, 2), b_member = 1 - b_pool;
        const auto make_round = [&](uint32_t epoch, int64_t distributable) {
            PosRound r;
            r.epoch = epoch;
            r.weight = 150;
            r.signer_weight = 100;
            r.distributable = distributable;
            r.buckets = 2;
            r.salt = salt;
            r.paid.assign(1, 0);
            return r;
        };
        struct Mixed {
            Claim c;
            int64_t round_out{0};  //!< the continuing round's output
            int64_t round_keep{0}; //!< what CheckPosPotClaim makes it keep
        };
        // Round `cont` (epoch 10, unpaid) pays the member's bucket and
        // continues; round `closing` (epoch 9) paid the pool's bucket in a
        // claim that took its 1/99, and closes paying the member's. The output
        // order is claimpoolrewards': payout, round, pot, margin, fee.
        const auto build_mixed = [&](int64_t cont_dist, int64_t closing_dist, int64_t fee, int64_t margin_dust,
                                     int64_t pot_dust, int64_t round_dust) {
            Mixed m;
            Claim& c = m.c;
            c.tx.nVersion = 2;
            const PosRound cont = make_round(10, cont_dist);
            PosRound closing = make_round(9, closing_dist);
            int64_t pool_cut = 0;
            for (const auto& e : PosRoundBucketOwed(pool, closing, b_pool)) pool_cut += e.second;
            closing.SetPaid(b_pool);
            const int64_t closing_value = closing_dist - pool_cut - pool_cut / POS_SPLIT_WITHHOLD_RATIO;
            c.coins.emplace_back(CTxOut(asset, cont_dist, BuildRoundScript(pool, cont)), 300, false);
            c.coins.emplace_back(CTxOut(asset, closing_value, BuildRoundScript(pool, closing)), 300, false);
            c.tx.vin.emplace_back(COutPoint(uint256S("e1"), 0));
            c.tx.vin.emplace_back(COutPoint(uint256S("e2"), 0));
            int64_t cont_paid = 0, closing_paid = 0;
            for (const auto& e : PosRoundBucketOwed(pool, cont, b_member)) cont_paid += e.second;
            for (const auto& e : PosRoundBucketOwed(pool, closing, b_member)) closing_paid += e.second;
            c.tx.vout.emplace_back(asset, cont_paid + closing_paid, GetScriptForDestination(WitnessV0KeyHash(member.GetID())));
            PosRound next = cont;
            next.SetPaid(b_member);
            const int64_t remainder = cont_dist - cont_paid;
            const int64_t rounds_room = std::max<int64_t>(0, std::min(cont_paid / POS_SPLIT_WITHHOLD_RATIO, remainder - round_dust));
            m.round_keep = remainder - cont_paid / POS_SPLIT_WITHHOLD_RATIO;
            c.unpaid = closing_value - closing_paid;
            const int64_t pot_room = closing_paid / POS_SPLIT_WITHHOLD_RATIO;
            c.allowance = cont_paid / POS_SPLIT_WITHHOLD_RATIO + pot_room;
            const int64_t cap = std::min((cont_paid + closing_paid) / POS_SPLIT_WITHHOLD_RATIO, c.allowance);
            c.take = PosPlanClaimTake(fee, cap, margin_dust, rounds_room, c.unpaid, pot_room, pot_dust);
            if (!c.take) return m;
            m.round_out = remainder - c.take->from_rounds;
            c.tx.vout.emplace_back(asset, m.round_out, BuildRoundScript(pool, next));
            c.left = c.unpaid - c.take->from_pot;
            if (c.left > 0) c.tx.vout.emplace_back(asset, c.left, pot_script);
            if (c.take->margin > 0) c.tx.vout.emplace_back(asset, c.take->margin, margin_script);
            c.tx.vout.emplace_back(asset, c.take->fee, CScript());
            return m;
        };
        {
            // The closing round leaves a crumb: its pot output keeps the dust
            // threshold, the continuing round gives up all it may, and the
            // margin has the rest of the cap.
            const Mixed m = build_mixed(1000000, 1000000, 300, 14, 24, 31);
            BOOST_REQUIRE(m.c.take);
            BOOST_REQUIRE_EQUAL(m.c.tx.vout.size(), 5U);
            BOOST_CHECK_EQUAL(m.c.unpaid, 3334);
            BOOST_CHECK_EQUAL(m.c.take->from_pot, 3310);
            BOOST_CHECK_EQUAL(m.c.left, 24);
            BOOST_CHECK_EQUAL(m.c.take->from_rounds, 3333);
            BOOST_CHECK_EQUAL(m.round_out, 666667);
            BOOST_CHECK_EQUAL(m.round_out, m.round_keep);
            BOOST_CHECK_EQUAL(m.c.take->fee, 300);
            BOOST_CHECK_EQUAL(m.c.take->margin, 6343);
            check(m.c, "");
            // An atom more from the continuing round is an atom too many.
            Claim over = m.c;
            over.tx.vout[1].nValue = m.round_out - 1;
            over.tx.vout[3].nValue = m.c.take->margin + 1;
            check(over, "leaves a round");
        }
        {
            // The closing round leaves exactly what it may give up: its pot
            // output goes whole.
            const Mixed m = build_mixed(1000000, 999900, 300, 14, 24, 31);
            BOOST_REQUIRE(m.c.take);
            BOOST_CHECK_EQUAL(m.c.unpaid, 3333);
            BOOST_CHECK_EQUAL(m.c.take->from_pot, 3333);
            BOOST_CHECK_EQUAL(m.c.left, 0);
            BOOST_CHECK_EQUAL(m.c.take->from_rounds, 3333);
            BOOST_CHECK_EQUAL(m.round_out, m.round_keep);
            BOOST_CHECK_EQUAL(m.c.take->margin, 6366);
            check(m.c, "");
        }
        // The relay dust thresholds of the margin, pot and round outputs at the
        // default -dustrelayfee and at 3,000 atoms/kvB.
        const int64_t levels[2][3] = {{14, 24, 31}, {399, 708, 903}};
        for (const auto& level : levels) {
            for (int64_t k = 0; k < 100; ++k) {
                const Mixed m = build_mixed(1000000 + 37 * k, 999900 + k, 300, level[0], level[1], level[2]);
                BOOST_REQUIRE(m.c.take);
                check(m.c, "");
                BOOST_CHECK(m.round_out >= m.round_keep);
                BOOST_CHECK(m.round_out >= level[2]);
                BOOST_CHECK(m.c.left == 0 || m.c.left >= level[1]);
                BOOST_CHECK(m.c.take->margin == 0 || m.c.take->margin >= level[0]);
            }
        }
    }

    // A first-generation claim (a pot below -posrecordsv2height): no rule keeps
    // any of the fee asset in a pot, so the take may use all of it under the
    // withhold cap. Output order as claimpoolrewards: payouts, margin, pot, fee.
    const auto build_v1 = [&](int64_t value, int64_t fee, int64_t margin_dust, int64_t pot_dust) {
        Claim c;
        c.coins.emplace_back(CTxOut(asset, value, pot_script), /*height=*/50, true);
        c.tx.nVersion = 2;
        c.tx.vin.emplace_back(COutPoint(uint256S("c1"), 0));
        const PosPotShares shares = PosComputePotShares(pool, {std::make_tuple(asset, value, 50)});
        int64_t paid = 0;
        for (const auto& [controller, by_asset] : shares.owed) {
            const int64_t cut = by_asset.at(asset);
            if (cut < POS_SPLIT_MIN_PAYOUT) continue;
            c.tx.vout.emplace_back(asset, cut, GetScriptForDestination(WitnessV0KeyHash(controller.GetID())));
            paid += cut;
        }
        c.unpaid = value - paid;
        c.allowance = paid / POS_SPLIT_WITHHOLD_RATIO;
        c.take = PosPlanClaimTake(fee, c.allowance, margin_dust, /*rounds_room=*/0, c.unpaid, c.allowance, pot_dust);
        if (!c.take) return c;
        c.left = c.unpaid - c.take->from_pot;
        if (c.take->margin > 0) c.tx.vout.emplace_back(asset, c.take->margin, margin_script);
        if (c.left > 0) c.tx.vout.emplace_back(asset, c.left, pot_script);
        c.tx.vout.emplace_back(asset, c.take->fee, CScript());
        return c;
    };
    {
        // The shares divide the pot exactly: the take uses all it leaves.
        const Claim c = build_v1(51403500, 300, 14, 24);
        BOOST_REQUIRE(c.take);
        BOOST_CHECK_EQUAL(c.unpaid, 514035);
        BOOST_CHECK_EQUAL(c.allowance, 514035);
        BOOST_CHECK_EQUAL(c.left, 0);
        BOOST_CHECK_EQUAL(c.take->fee, 300);
        BOOST_CHECK_EQUAL(c.take->margin, 514035 - 300);
        check(c, "");
    }
    {
        // A pot one atom short of its withhold cap: it goes whole.
        const Claim c = build_v1(65200099, 300, 14, 24);
        BOOST_REQUIRE(c.take);
        BOOST_CHECK_EQUAL(c.unpaid, 652000);
        BOOST_CHECK_EQUAL(c.allowance, 652001);
        BOOST_CHECK_EQUAL(c.left, 0);
        BOOST_CHECK_EQUAL(c.take->fee + c.take->margin, 652000);
        check(c, "");
    }
    {
        // A crumb over the cap: the pot output keeps its dust threshold, out
        // of the margin.
        const Claim c = build_v1(65200001, 300, 14, 24);
        BOOST_REQUIRE(c.take);
        BOOST_CHECK_EQUAL(c.unpaid, 652001);
        BOOST_CHECK_EQUAL(c.allowance, 652000);
        BOOST_CHECK_EQUAL(c.left, 24);
        BOOST_CHECK_EQUAL(c.take->margin, 652001 - 24 - 300);
        check(c, "");
        // Taking the pot output into the margin too breaks the withhold cap.
        Claim all = c;
        all.tx.vout.erase(all.tx.vout.end() - 2);
        all.tx.vout[all.tx.vout.size() - 2].nValue = c.take->margin + c.left;
        check(all, "withholds");
    }
    for (const auto& [margin_dust, pot_dust] : dusts) {
        for (int64_t value = 65200000; value < 65200300; ++value) {
            const Claim c = build_v1(value, 300, margin_dust, pot_dust);
            BOOST_REQUIRE(c.take);
            check(c, "");
            BOOST_CHECK(c.left == 0 || c.left >= pot_dust);
            BOOST_CHECK(c.take->margin == 0 || c.take->margin >= margin_dust);
            BOOST_CHECK(c.take->fee + c.take->margin <= c.allowance);
        }
    }

    registry.Clear();
    g_pos_records_v2_height = saved_v2;
    g_pos_split_epoch = saved_epoch;
}

// The size of the claims claimpoolrewards builds (#454): a claim is one
// transaction that every node has to relay, so it stays within
// MAX_STANDARD_TX_WEIGHT. A new round takes at most the oldest
// PosClaimMaxPots() pots, and the rounds are chosen within the weight together
// with the fee asset and the dust rule of #486 (PosSelectClaimRounds). Claims
// built that way are checked against the rule every validator runs.
BOOST_AUTO_TEST_CASE(pos_claim_weight_cap)
{
    // Transactions serialize as on the Sequentia chains (an output carries its
    // asset, value and nonce), and every global this test sets is restored
    // however it ends.
    struct Restore {
        const bool elementsmode{g_con_elementsmode};
        const int v2{g_pos_records_v2_height};
        const int epoch{g_pos_split_epoch};
        ~Restore()
        {
            StakeRegistry::GetInstance().Clear();
            g_con_elementsmode = elementsmode;
            g_pos_records_v2_height = v2;
            g_pos_split_epoch = epoch;
        }
    } restore;
    g_con_elementsmode = true;

    const CAsset asset(uint256S("22")), other(uint256S("33"));
    CKey pool_key, member_key;
    pool_key.MakeNewKey(true);
    member_key.MakeNewKey(true);
    const CPubKey pool = pool_key.GetPubKey(), member = member_key.GetPubKey();
    const CScript pot_script = BuildPotScript(pool);
    const CScript to_pool = GetScriptForDestination(WitnessV0KeyHash(pool.GetID()));
    const CScript to_member = GetScriptForDestination(WitnessV0KeyHash(member.GetID()));
    // The largest margin script there is (a taproot output).
    const CScript margin_script = CScript() << OP_1 << std::vector<unsigned char>(WITNESS_V1_TAPROOT_SIZE, 0x01);

    // Each part weighs, in a transaction, what the counts say.
    {
        CMutableTransaction tx;
        const int64_t empty = GetTransactionWeight(CTransaction(tx));
        tx.vin.emplace_back(COutPoint(uint256S("a1"), 7));
        const int64_t one_input = GetTransactionWeight(CTransaction(tx));
        BOOST_CHECK_EQUAL(one_input - empty, PosClaimInputWeight());
        BOOST_CHECK_EQUAL(PosClaimInputWeight(), 164);
        tx.vout.emplace_back(asset, 2100000000000000, to_member);
        BOOST_CHECK_EQUAL(GetTransactionWeight(CTransaction(tx)) - one_input, PosClaimOutputWeight(asset, to_member));
        BOOST_CHECK_EQUAL(PosClaimOutputWeight(asset, to_member), 264);
        // A round output weighs by its script, whatever its value.
        PosRound round;
        round.buckets = 2048;
        round.paid.assign(256, 0xff);
        const CScript round_script = BuildRoundScript(pool, round);
        const int64_t before = GetTransactionWeight(CTransaction(tx));
        tx.vout.emplace_back(other, 1, round_script);
        BOOST_CHECK_EQUAL(GetTransactionWeight(CTransaction(tx)) - before, PosClaimOutputWeight(other, round_script));
        // What every claim carries: the header, a fee and a margin output.
        CMutableTransaction fixed;
        fixed.vout.emplace_back(asset, 1, margin_script);
        fixed.vout.emplace_back(asset, 300, CScript());
        BOOST_CHECK(CTransaction(fixed).vout[1].IsFee());
        BOOST_CHECK_EQUAL(PosClaimFixedWeight(), GetTransactionWeight(CTransaction(fixed)) + 4 * WITNESS_SCALE_FACTOR);
    }

    // The pot cap: half the standard weight, at 164 a pot.
    BOOST_CHECK_EQUAL(MAX_STANDARD_TX_WEIGHT, 200000U);
    BOOST_CHECK_EQUAL(PosClaimMaxPots(MAX_STANDARD_TX_WEIGHT), 609U);
    BOOST_CHECK(609 * PosClaimInputWeight() <= MAX_STANDARD_TX_WEIGHT / 2);
    BOOST_CHECK(610 * PosClaimInputWeight() > MAX_STANDARD_TX_WEIGHT / 2);
    BOOST_CHECK_EQUAL(PosClaimMaxPots(0), 0U);
    BOOST_CHECK_EQUAL(PosClaimMaxPots(-1), 0U);

    // The oldest pots, by height and then outpoint: 700 pots, two per height,
    // in no order.
    {
        using Pots = std::vector<std::pair<COutPoint, PosPotRef>>;
        const auto key = [](const std::pair<COutPoint, PosPotRef>& p) { return std::make_tuple(p.second.height, p.first); };
        Pots all;
        for (int i = 0; i < 700; ++i) {
            PosPotRef ref;
            ref.asset = asset;
            ref.value = 1000 + i;
            ref.height = 1000 + (i * 7919) % 350;
            all.emplace_back(COutPoint(uint256S(strprintf("%x", (i * 31) % 700 + 1)), 0), ref);
        }
        Pots kept = all;
        PosKeepOldestPots(kept, 609);
        BOOST_REQUIRE_EQUAL(kept.size(), 609U);
        for (size_t i = 1; i < kept.size(); ++i) BOOST_CHECK(key(kept[i - 1]) < key(kept[i]));
        std::set<COutPoint> in_claim;
        for (const auto& p : kept) in_claim.insert(p.first);
        BOOST_CHECK_EQUAL(in_claim.size(), 609U);
        for (const auto& p : all) {
            if (!in_claim.count(p.first)) BOOST_CHECK(key(kept.back()) < key(p));
        }
        // Fewer than the cap: all of them, oldest first.
        Pots few(all.begin(), all.begin() + 5);
        PosKeepOldestPots(few, 609);
        BOOST_REQUIRE_EQUAL(few.size(), 5U);
        for (size_t i = 1; i < few.size(); ++i) BOOST_CHECK(key(few[i - 1]) < key(few[i]));
    }

    // The rounds one claim pays. `closing` rounds share their asset's pot
    // output; the others continue in a round output of their own.
    PosRound continuing;
    continuing.buckets = 2;
    continuing.paid.assign(1, 1);
    const CScript round_script = BuildRoundScript(pool, continuing);
    const auto claim_round = [&](const CAsset& a, int64_t paid, size_t inputs, bool closes, bool relays,
                           std::vector<CScript> payees) {
        PosClaimRound r;
        r.asset = a;
        r.paid = paid;
        r.relays = relays;
        r.inputs = inputs;
        for (const CScript& s : payees) r.shared.emplace_back(a, s);
        if (closes) r.shared.emplace_back(a, pot_script);
        else r.own.emplace_back(a, round_script);
        return r;
    };
    // The claim those rounds make, with the largest margin and a fee output:
    // its weight is at most the counted one, and at most 16 below it (the
    // input and output counts, counted at three bytes each).
    const auto weigh = [&](const std::vector<PosClaimRound>& rounds, const PosClaimSelection& sel) {
        CMutableTransaction tx;
        std::set<std::pair<CAsset, CScript>> shared;
        for (const size_t i : sel.taken) {
            for (size_t n = 0; n < rounds[i].inputs; ++n) tx.vin.emplace_back(COutPoint(uint256S(strprintf("%x", i + 1)), n));
            for (const auto& out : rounds[i].shared) {
                if (shared.insert(out).second) tx.vout.emplace_back(out.first, 1, out.second);
            }
            for (const auto& out : rounds[i].own) tx.vout.emplace_back(out.first, 1, out.second);
        }
        tx.vout.emplace_back(asset, 1, margin_script);
        tx.vout.emplace_back(asset, 1, CScript());
        const int64_t weight = GetTransactionWeight(CTransaction(tx));
        BOOST_CHECK(weight <= sel.weight);
        BOOST_CHECK(sel.weight - weight <= 4 * WITNESS_SCALE_FACTOR);
        BOOST_CHECK(sel.weight <= (int64_t)MAX_STANDARD_TX_WEIGHT);
        return weight;
    };
    const std::set<CAsset> both{asset, other};
    {
        // Two new rounds of 609 pots do not fit in one claim; the second waits,
        // and a small round after it still fits.
        const std::vector<PosClaimRound> rounds{claim_round(asset, 1000000, 609, true, true, {to_pool, to_member}),
                                                claim_round(asset, 1000000, 609, true, true, {to_pool, to_member}),
                                                claim_round(asset, 1000000, 1, false, true, {to_member})};
        const PosClaimSelection sel = PosSelectClaimRounds(rounds, both, MAX_STANDARD_TX_WEIGHT, 50);
        BOOST_CHECK(sel.taken == std::vector<size_t>({0, 2}));
        BOOST_CHECK_EQUAL(sel.left_out, 1U);
        BOOST_CHECK_EQUAL(sel.held_back, 0U);
        BOOST_CHECK(sel.fee_asset == asset);
        BOOST_CHECK_EQUAL(sel.delivered.at(asset), 2000000);
        BOOST_CHECK_EQUAL(sel.fee_room, 2000000 / POS_SPLIT_WITHHOLD_RATIO);
        weigh(rounds, sel);
        // Alone, either fits.
        BOOST_CHECK_EQUAL(PosSelectClaimRounds({rounds[1]}, both, MAX_STANDARD_TX_WEIGHT, 50).taken.size(), 1U);
    }
    {
        // A payment to one controller in one asset, and the pot output of one
        // asset, are one output however many rounds share them.
        const std::vector<PosClaimRound> rounds{claim_round(asset, 5000, 3, true, true, {to_member}),
                                                claim_round(asset, 5000, 2, true, true, {to_member}),
                                                claim_round(other, 5000, 1, true, true, {to_member})};
        const PosClaimSelection sel = PosSelectClaimRounds(rounds, both, MAX_STANDARD_TX_WEIGHT, 50);
        BOOST_CHECK_EQUAL(sel.taken.size(), 3U);
        BOOST_CHECK_EQUAL(sel.weight, PosClaimFixedWeight() + 6 * PosClaimInputWeight() +
                                          2 * PosClaimOutputWeight(asset, to_member) + 2 * PosClaimOutputWeight(asset, pot_script));
        weigh(rounds, sel);
        // Counted once, they fit a limit that would not hold them twice.
        const int64_t tight = sel.weight;
        BOOST_CHECK_EQUAL(PosSelectClaimRounds(rounds, both, tight, 50).taken.size(), 3U);
        BOOST_CHECK_EQUAL(PosSelectClaimRounds(rounds, both, tight - 1, 50).taken.size(), 2U);
    }
    {
        // At most `max_rounds` rounds; the rest wait.
        std::vector<PosClaimRound> rounds;
        for (int i = 0; i < 60; ++i) rounds.push_back(claim_round(asset, 100000, 1, false, true, {to_member}));
        const PosClaimSelection sel = PosSelectClaimRounds(rounds, both, MAX_STANDARD_TX_WEIGHT, 50);
        BOOST_CHECK_EQUAL(sel.taken.size(), 50U);
        BOOST_CHECK_EQUAL(sel.taken.back(), 49U);
        BOOST_CHECK_EQUAL(sel.left_out, 10U);
        weigh(rounds, sel);
    }
    {
        // A round larger than any claim, however many inputs it names, is
        // left out without overflow; nothing fits a limit below the fixed part.
        const std::vector<PosClaimRound> rounds{claim_round(asset, 1000, 2000, true, true, {to_member}),
                                                claim_round(asset, 1000, std::numeric_limits<size_t>::max(), true, true, {to_member})};
        PosClaimSelection sel = PosSelectClaimRounds(rounds, both, MAX_STANDARD_TX_WEIGHT, 50);
        BOOST_CHECK(sel.taken.empty());
        BOOST_CHECK_EQUAL(sel.left_out, 2U);
        BOOST_CHECK(!sel.fee_asset);
        sel = PosSelectClaimRounds({claim_round(asset, 1000, 0, true, true, {})}, both, PosClaimFixedWeight() - 1, 50);
        BOOST_CHECK(sel.taken.empty());
        BOOST_CHECK_EQUAL(sel.left_out, 1U);
        // No rounds, no claim.
        sel = PosSelectClaimRounds({}, both, MAX_STANDARD_TX_WEIGHT, 50);
        BOOST_CHECK(sel.taken.empty());
        BOOST_CHECK_EQUAL(sel.left_out + sel.held_back, 0U);
    }
    {
        // #486 beside the cap: a round that would continue in the fee asset
        // below its dust threshold is held back, and the room it took goes to
        // a round that was left out for it. Without that, neither is paid, by
        // this claim or by any retry.
        const std::vector<PosClaimRound> rounds{claim_round(asset, 1000000, 609, false, false, {to_pool, to_member}),
                                                claim_round(asset, 1000000, 609, true, true, {to_pool, to_member})};
        const PosClaimSelection sel = PosSelectClaimRounds(rounds, both, MAX_STANDARD_TX_WEIGHT, 50);
        BOOST_CHECK(sel.taken == std::vector<size_t>({1}));
        BOOST_CHECK_EQUAL(sel.held_back, 1U);
        BOOST_CHECK_EQUAL(sel.left_out, 0U);
        BOOST_CHECK(sel.fee_asset == asset);
        BOOST_CHECK_EQUAL(sel.delivered.size(), 1U);
        BOOST_CHECK_EQUAL(sel.delivered.at(asset), 1000000);
        weigh(rounds, sel);
        // Only a round that does not relay: nothing is paid, and it is held
        // back rather than left out for room.
        const PosClaimSelection alone = PosSelectClaimRounds({rounds[0]}, both, MAX_STANDARD_TX_WEIGHT, 50);
        BOOST_CHECK(alone.taken.empty());
        BOOST_CHECK_EQUAL(alone.held_back, 1U);
        BOOST_CHECK_EQUAL(alone.left_out, 0U);
    }
    {
        // The fee asset is chosen again without the round held back, which
        // stays held back.
        const std::vector<PosClaimRound> rounds{claim_round(asset, 1000000000, 1, false, false, {to_member}),
                                                claim_round(other, 1000000, 1, false, true, {to_member})};
        const PosClaimSelection sel = PosSelectClaimRounds(rounds, both, MAX_STANDARD_TX_WEIGHT, 50);
        BOOST_CHECK(sel.taken == std::vector<size_t>({1}));
        BOOST_CHECK(sel.fee_asset == other);
        BOOST_CHECK_EQUAL(sel.fee_room, 1000000 / POS_SPLIT_WITHHOLD_RATIO);
        BOOST_CHECK_EQUAL(sel.held_back, 1U);
        // Relay holds only the fee asset to dust: in another asset the round
        // is paid.
        const std::vector<PosClaimRound> mixed{claim_round(other, 1000000, 1, false, false, {to_member}),
                                               claim_round(asset, 1000000000, 1, false, true, {to_member})};
        const PosClaimSelection kept = PosSelectClaimRounds(mixed, both, MAX_STANDARD_TX_WEIGHT, 50);
        BOOST_CHECK(kept.taken == std::vector<size_t>({0, 1}));
        BOOST_CHECK(kept.fee_asset == asset);
        BOOST_CHECK_EQUAL(kept.held_back, 0U);
        // Only an accepted asset pays the fee.
        const std::vector<PosClaimRound> paying{claim_round(other, 1000000, 1, false, true, {to_member}),
                                                claim_round(asset, 1000000000, 1, false, true, {to_member})};
        BOOST_CHECK(PosSelectClaimRounds(paying, {other}, MAX_STANDARD_TX_WEIGHT, 50).fee_asset == other);
        const PosClaimSelection none = PosSelectClaimRounds(paying, {}, MAX_STANDARD_TX_WEIGHT, 50);
        BOOST_CHECK_EQUAL(none.taken.size(), 2U);
        BOOST_CHECK(!none.fee_asset);
        BOOST_CHECK_EQUAL(none.fee_room, -1);
        // A round held back in the only accepted asset leaves the claim
        // without a fee asset.
        const PosClaimSelection stuck = PosSelectClaimRounds(mixed, {other}, MAX_STANDARD_TX_WEIGHT, 50);
        BOOST_CHECK(stuck.taken == std::vector<size_t>({1}));
        BOOST_CHECK_EQUAL(stuck.held_back, 1U);
        BOOST_CHECK(!stuck.fee_asset);
    }
    {
        // The room is 1/99 of what the asset delivers, and at most that share
        // of each round's payment summed.
        const std::vector<PosClaimRound> rounds{claim_round(asset, 98, 1, true, true, {to_member}),
                                                claim_round(asset, 98, 1, true, true, {to_member})};
        const PosClaimSelection sel = PosSelectClaimRounds(rounds, both, MAX_STANDARD_TX_WEIGHT, 50);
        BOOST_CHECK(sel.fee_asset == asset);
        BOOST_CHECK_EQUAL(sel.fee_room, 0);
    }

    // Against the rule every validator runs: a pool of two (weights 100 and
    // 50), so every new round has one bucket and its claim closes it.
    StakeRegistry& registry = StakeRegistry::GetInstance();
    registry.Clear();
    registry.AddUtxoStake(pool, 100, {}, /*height=*/10);
    registry.AddUtxoStake(member, 50, {}, /*height=*/10);
    registry.AddUtxoDelegation(RecordOut(1), member, pool, /*height=*/12);
    const int64_t fee = 3000, margin_dust = 14, pot_dust = 24;
    struct Built {
        CMutableTransaction tx;
        std::vector<Coin> coins;
        PosClaimSelection sel;
    };

    // Second generation. The pool produced every block of an epoch of the
    // real chains' 1,440: one claim of all of its pots is valid but weighs
    // more than a node relays. Claims of the oldest PosClaimMaxPots() make a
    // round each, of the same epoch, and every one is valid and relays.
    {
        g_pos_records_v2_height = 100;
        g_pos_split_epoch = 1440;
        using Pot = std::pair<COutPoint, PosPotRef>;
        std::vector<Pot> pots;
        for (int i = 0; i < 1440; ++i) {
            PosPotRef ref;
            ref.asset = asset;
            ref.value = 100000000 + 7 * i;
            ref.height = 1440 + i;
            ref.coinbase = true;
            pots.emplace_back(COutPoint(uint256S(strprintf("%x", 0x10000 + i)), 0), ref);
        }
        // The claim of `taken`, a new round of epoch 1, as claimpoolrewards
        // builds it.
        const auto build = [&](const std::vector<Pot>& taken) {
            Built b;
            PosRound round;
            round.epoch = 1;
            round.weight = 150;
            round.signer_weight = 100;
            round.buckets = 1;
            round.paid.assign(1, 0);
            std::vector<COutPoint> outpoints;
            for (const auto& [outpoint, ref] : taken) {
                b.tx.vin.emplace_back(outpoint);
                b.coins.emplace_back(CTxOut(ref.asset, ref.value, pot_script), ref.height, ref.coinbase);
                round.distributable += ref.value;
                outpoints.push_back(outpoint);
            }
            std::sort(outpoints.begin(), outpoints.end());
            round.salt = PosRoundSalt(outpoints);
            const auto owed = PosRoundBucketOwed(pool, round, 0);
            PosClaimRound shape;
            shape.asset = asset;
            shape.inputs = taken.size();
            for (const auto& [controller, cut] : owed) {
                shape.paid += cut;
                const CScript script = GetScriptForDestination(WitnessV0KeyHash(controller.GetID()));
                shape.shared.emplace_back(asset, script);
                b.tx.vout.emplace_back(asset, cut, script);
            }
            shape.shared.emplace_back(asset, pot_script);
            b.sel = PosSelectClaimRounds({shape}, {asset}, std::numeric_limits<int64_t>::max(), 50);
            const int64_t unpaid = round.distributable - shape.paid;
            const auto take = PosPlanClaimTake(fee, b.sel.fee_room, margin_dust, 0, unpaid, shape.paid / POS_SPLIT_WITHHOLD_RATIO, pot_dust);
            BOOST_REQUIRE(take);
            const int64_t left = unpaid - take->from_pot;
            BOOST_CHECK(left == 0 || left >= pot_dust);
            BOOST_CHECK(take->margin == 0 || take->margin >= margin_dust);
            if (left > 0) b.tx.vout.emplace_back(asset, left, pot_script);
            if (take->margin > 0) b.tx.vout.emplace_back(asset, take->margin, margin_script);
            b.tx.vout.emplace_back(asset, take->fee, CScript());
            BOOST_CHECK(GetTransactionWeight(CTransaction(b.tx)) <= b.sel.weight);
            return b;
        };
        const auto valid = [&](const Built& b) {
            std::string reason;
            const bool ok = CheckPosPotClaim(CTransaction(b.tx), b.coins, /*spend_height=*/5000, reason);
            BOOST_CHECK_MESSAGE(ok, reason);
            return ok;
        };
        const Built whole = build(pots);
        BOOST_CHECK(valid(whole));
        BOOST_CHECK(GetTransactionWeight(CTransaction(whole.tx)) > (int64_t)MAX_STANDARD_TX_WEIGHT);

        std::vector<Pot> left = pots;
        std::set<COutPoint> claimed;
        std::set<uint256> salts;
        std::vector<size_t> sizes;
        while (!left.empty()) {
            std::vector<Pot> taken = left;
            PosKeepOldestPots(taken, PosClaimMaxPots(MAX_STANDARD_TX_WEIGHT));
            const Built b = build(taken);
            BOOST_CHECK(valid(b));
            BOOST_CHECK(b.sel.weight <= (int64_t)MAX_STANDARD_TX_WEIGHT);
            BOOST_CHECK(GetTransactionWeight(CTransaction(b.tx)) <= (int64_t)MAX_STANDARD_TX_WEIGHT);
            std::vector<COutPoint> outpoints;
            for (const auto& p : taken) {
                BOOST_CHECK(claimed.insert(p.first).second);
                outpoints.push_back(p.first);
            }
            std::sort(outpoints.begin(), outpoints.end());
            salts.insert(PosRoundSalt(outpoints));
            sizes.push_back(taken.size());
            std::vector<Pot> rest;
            for (const auto& p : left) {
                if (!claimed.count(p.first)) rest.push_back(p);
            }
            left = std::move(rest);
        }
        BOOST_CHECK(sizes == std::vector<size_t>({609, 609, 222}));
        BOOST_CHECK_EQUAL(claimed.size(), 1440U);
        BOOST_CHECK_EQUAL(salts.size(), 3U);
    }

    // First generation (no records-v2 height): 1,300 pots, more than one
    // claim relays. Claims of the oldest PosClaimMaxPots() are valid and relay.
    {
        g_pos_records_v2_height = 0;
        std::vector<std::tuple<CAsset, int64_t, int>> pots;
        for (int i = 0; i < 1300; ++i) pots.emplace_back(asset, 100000000 + 13 * i, 20 + i);
        const auto build_v1 = [&](size_t from, size_t count) {
            Built b;
            std::vector<std::tuple<CAsset, int64_t, int>> taken(pots.begin() + from, pots.begin() + from + count);
            for (size_t i = 0; i < taken.size(); ++i) {
                b.tx.vin.emplace_back(COutPoint(uint256S(strprintf("%x", 0x20000 + from + i)), 0));
                b.coins.emplace_back(CTxOut(asset, std::get<1>(taken[i]), pot_script), std::get<2>(taken[i]), false);
            }
            const PosPotShares shares = PosComputePotShares(pool, taken);
            int64_t paid = 0;
            for (const auto& [controller, by_asset] : shares.owed) {
                const int64_t cut = by_asset.at(asset);
                if (cut < POS_SPLIT_MIN_PAYOUT) continue;
                b.tx.vout.emplace_back(asset, cut, GetScriptForDestination(WitnessV0KeyHash(controller.GetID())));
                paid += cut;
            }
            const int64_t unpaid = shares.swept.at(asset) - paid;
            const int64_t room = paid / POS_SPLIT_WITHHOLD_RATIO;
            const auto take = PosPlanClaimTake(fee, room, margin_dust, 0, unpaid, room, pot_dust);
            BOOST_REQUIRE(take);
            const int64_t left = unpaid - take->from_pot;
            BOOST_CHECK(left == 0 || left >= pot_dust);
            if (take->margin > 0) b.tx.vout.emplace_back(asset, take->margin, margin_script);
            if (left > 0) b.tx.vout.emplace_back(asset, left, pot_script);
            b.tx.vout.emplace_back(asset, take->fee, CScript());
            std::string reason;
            BOOST_CHECK_MESSAGE(CheckPosPotClaim(CTransaction(b.tx), b.coins, /*spend_height=*/5000, reason), reason);
            return GetTransactionWeight(CTransaction(b.tx));
        };
        BOOST_CHECK(build_v1(0, 1300) > (int64_t)MAX_STANDARD_TX_WEIGHT);
        const size_t cap = PosClaimMaxPots(MAX_STANDARD_TX_WEIGHT);
        for (size_t from = 0; from < pots.size(); from += cap) {
            BOOST_CHECK(build_v1(from, std::min(cap, pots.size() - from)) <= (int64_t)MAX_STANDARD_TX_WEIGHT);
        }
    }
}

// Claims that make progress (#454): a first-generation claim counts the
// payments its pots make along with its inputs; a claim the oldest pots cannot
// pay for takes the pots worth the most instead; and a claim whose rounds in
// order leave out every round it could pay its fee in takes one of those first.
// Claims built that way are checked against the rule every validator runs.
BOOST_AUTO_TEST_CASE(pos_claim_progress)
{
    struct Restore {
        const bool elementsmode{g_con_elementsmode};
        const int v2{g_pos_records_v2_height};
        const int epoch{g_pos_split_epoch};
        const int hardening{g_pos_hardening_height};
        ~Restore()
        {
            StakeRegistry::GetInstance().Clear();
            g_con_elementsmode = elementsmode;
            g_pos_records_v2_height = v2;
            g_pos_split_epoch = epoch;
            g_pos_hardening_height = hardening;
        }
    } restore;
    g_con_elementsmode = true;
    g_pos_hardening_height = 0; // pots owe every delegator, however many
    g_pos_records_v2_height = 0;

    const CAsset asset(uint256S("22")), other(uint256S("33"));
    CKey pool_key, member_key;
    pool_key.MakeNewKey(true);
    member_key.MakeNewKey(true);
    const CPubKey pool = pool_key.GetPubKey(), member = member_key.GetPubKey();
    const CScript pot_script = BuildPotScript(pool);
    const CScript to_pool = GetScriptForDestination(WitnessV0KeyHash(pool.GetID()));
    const CScript to_member = GetScriptForDestination(WitnessV0KeyHash(member.GetID()));
    const CScript margin_script = CScript() << OP_1 << std::vector<unsigned char>(WITNESS_V1_TAPROOT_SIZE, 0x01);
    const int64_t fee = 3000, margin_dust = 14, pot_dust = 24;
    const int spend_height = 10000;
    const size_t max_pots = PosClaimMaxPots(MAX_STANDARD_TX_WEIGHT);
    BOOST_REQUIRE_EQUAL(max_pots, 609U);

    using Pot = std::pair<COutPoint, PosPotRef>;
    const auto make_pot = [&](uint32_t n, int64_t value, int height, bool coinbase) {
        PosPotRef ref;
        ref.asset = asset;
        ref.value = value;
        ref.height = height;
        ref.coinbase = coinbase;
        return Pot(COutPoint(uint256S(strprintf("%x", n)), 0), ref);
    };
    const auto outpoints = [](const std::vector<Pot>& pots) {
        std::vector<COutPoint> out;
        for (const auto& p : pots) out.push_back(p.first);
        return out;
    };
    const auto valid = [&](const CMutableTransaction& tx, const std::vector<Coin>& coins) {
        std::string reason;
        const bool ok = CheckPosPotClaim(CTransaction(tx), coins, spend_height, reason);
        BOOST_CHECK_MESSAGE(ok, reason);
        return ok;
    };
    // The first-generation claim of `taken`, as claimpoolrewards builds it, or
    // nullopt when those pots cannot pay for it: no share clears the minimum
    // payout, or the fee is more than 1/99 of what they pay.
    const auto claim_v1 = [&](const std::vector<Pot>& taken) -> std::optional<CMutableTransaction> {
        CMutableTransaction tx;
        std::vector<Coin> coins;
        std::vector<std::tuple<CAsset, int64_t, int>> inputs;
        for (const auto& [outpoint, ref] : taken) {
            tx.vin.emplace_back(outpoint);
            coins.emplace_back(CTxOut(ref.asset, ref.value, pot_script), ref.height, false);
            inputs.emplace_back(ref.asset, ref.value, ref.height);
        }
        const PosPotShares shares = PosComputePotShares(pool, inputs);
        int64_t paid = 0;
        for (const auto& [controller, by_asset] : shares.owed) {
            const int64_t cut = by_asset.at(asset);
            if (cut < POS_SPLIT_MIN_PAYOUT) continue;
            tx.vout.emplace_back(asset, cut, GetScriptForDestination(WitnessV0KeyHash(controller.GetID())));
            paid += cut;
        }
        if (paid == 0) return std::nullopt;
        const int64_t room = paid / POS_SPLIT_WITHHOLD_RATIO;
        const int64_t unpaid = shares.swept.at(asset) - paid;
        const auto take = PosPlanClaimTake(fee, room, margin_dust, 0, unpaid, room, pot_dust);
        if (!take) return std::nullopt;
        const int64_t left = unpaid - take->from_pot;
        if (take->margin > 0) tx.vout.emplace_back(asset, take->margin, margin_script);
        if (left > 0) tx.vout.emplace_back(asset, left, pot_script);
        tx.vout.emplace_back(asset, take->fee, CScript());
        BOOST_CHECK(valid(tx, coins));
        return tx;
    };

    StakeRegistry& registry = StakeRegistry::GetInstance();

    // 1) First generation: a pot from below the hardening height owes every
    //    delegator, so the payments, not the inputs, fill the claim. A pool of
    //    401 (itself and 400 delegators) pays 401 outputs from its first pot:
    //    the oldest 609 pots and those payments weigh more than a node relays,
    //    so the claim takes fewer pots. Another 400 delegators joined later: a
    //    pot made after that owes 801 delegators, more than any claim pays, and
    //    is left out without stopping the pots after it.
    {
        registry.Clear();
        registry.AddUtxoStake(pool, 100, {}, /*height=*/10);
        for (int i = 0; i < 800; ++i) {
            CKey key;
            key.MakeNewKey(true);
            registry.AddUtxoStake(key.GetPubKey(), 100, {}, /*height=*/10);
            registry.AddUtxoDelegation(RecordOut(i), key.GetPubKey(), pool, /*height=*/i < 400 ? 12 : 5000);
        }
        std::vector<Pot> pots;
        for (int i = 0; i < 650; ++i) pots.push_back(make_pot(0x10000 + i, 100000000, 20 + i, false));
        const Pot crowded = make_pot(0x20000, 500000000, 6000, false);
        BOOST_REQUIRE_EQUAL(PosComputePotShares(pool, {{asset, 100000000, 20}}).owed.size(), 401U);
        BOOST_REQUIRE_EQUAL(PosComputePotShares(pool, {{asset, 500000000, 6000}}).owed.size(), 801U);

        // What fits: the fixed part, one pot output, the 401 payments, and as
        // many inputs as the rest holds -- fewer than the pot cap.
        const size_t fit = (MAX_STANDARD_TX_WEIGHT - PosClaimFixedWeight() - PosClaimOutputWeight(asset, pot_script) -
                            401 * PosClaimOutputWeight(asset, to_member)) / PosClaimInputWeight();
        BOOST_CHECK(fit < max_pots);
        const PosClaimPots sel = PosSelectClaimPotsV1(pool, pots, MAX_STANDARD_TX_WEIGHT, max_pots);
        BOOST_REQUIRE_EQUAL(sel.taken.size(), fit);
        BOOST_CHECK(outpoints(sel.taken) == outpoints({pots.begin(), pots.begin() + fit}));
        BOOST_CHECK(sel.weight <= (int64_t)MAX_STANDARD_TX_WEIGHT);
        const auto claim = claim_v1(sel.taken);
        BOOST_REQUIRE(claim);
        BOOST_CHECK_EQUAL(claim->vin.size(), fit);
        BOOST_CHECK(GetTransactionWeight(CTransaction(*claim)) <= sel.weight);
        // The oldest 609 pots, with no regard for what they pay, made a claim
        // that is valid but that no node relays, every time it was tried.
        const auto capped = claim_v1({pots.begin(), pots.begin() + max_pots});
        BOOST_REQUIRE(capped);
        BOOST_CHECK(GetTransactionWeight(CTransaction(*capped)) > (int64_t)MAX_STANDARD_TX_WEIGHT);

        // A pot no claim can pay is left out, and the pots after it are taken.
        std::vector<Pot> crowded_first{crowded};
        crowded_first.insert(crowded_first.end(), pots.begin(), pots.end());
        const PosClaimPots skipped = PosSelectClaimPotsV1(pool, crowded_first, MAX_STANDARD_TX_WEIGHT, max_pots);
        BOOST_CHECK(outpoints(skipped.taken) == outpoints(sel.taken));
        BOOST_CHECK(PosSelectClaimPotsV1(pool, {crowded}, MAX_STANDARD_TX_WEIGHT, max_pots).taken.empty());
        // A limit below the fixed part takes nothing.
        BOOST_CHECK(PosSelectClaimPotsV1(pool, pots, PosClaimFixedWeight() - 1, max_pots).taken.empty());
    }

    // A pool of two (weights 100 and 50) from here on.
    registry.Clear();
    registry.AddUtxoStake(pool, 100, {}, /*height=*/10);
    registry.AddUtxoStake(member, 50, {}, /*height=*/10);
    registry.AddUtxoDelegation(RecordOut(1), member, pool, /*height=*/12);

    // The order a claim takes pots in: oldest first, or worth the most first
    // (then oldest first), and a claim always spends them oldest first.
    {
        std::vector<Pot> pots{make_pot(1, 500, 30, false), make_pot(2, 900, 40, false), make_pot(3, 500, 20, false),
                              make_pot(4, 100, 10, false), make_pot(5, 900, 50, false)};
        std::vector<Pot> by_age = pots;
        PosSortPotsOldestFirst(by_age);
        BOOST_CHECK(outpoints(by_age) == outpoints({pots[3], pots[2], pots[0], pots[1], pots[4]}));
        std::vector<Pot> by_worth = pots;
        PosSortPotsByWorth(by_worth, [](const PosPotRef& ref) { return ref.value; });
        BOOST_CHECK(outpoints(by_worth) == outpoints({pots[1], pots[4], pots[2], pots[0], pots[3]}));
        std::vector<Pot> largest = pots;
        PosKeepLargestPots(largest, 3);
        BOOST_CHECK(outpoints(largest) == outpoints({pots[2], pots[1], pots[4]}));
        std::vector<Pot> few = pots;
        PosKeepLargestPots(few, 9);
        BOOST_CHECK(outpoints(few) == outpoints(by_age));
    }

    // 2) Old dust before value. 700 pots of 100 atoms, then 20 of one coin:
    //    the oldest 609 pay the pool and its delegator, but 1/99 of that cannot
    //    pay the fee, and they stay the oldest at every retry. The pots worth
    //    the most make a claim that pays it.
    {
        std::vector<Pot> pots;
        for (int i = 0; i < 700; ++i) pots.push_back(make_pot(0x30000 + i, 100, 20 + i, false));
        for (int i = 0; i < 20; ++i) pots.push_back(make_pot(0x40000 + i, 100000000, 800 + i, false));
        const PosClaimPots oldest = PosSelectClaimPotsV1(pool, pots, MAX_STANDARD_TX_WEIGHT, max_pots);
        BOOST_CHECK(outpoints(oldest.taken) == outpoints({pots.begin(), pots.begin() + max_pots}));
        const PosPotShares dust = PosComputePotShares(pool, {{asset, 100, 20}});
        BOOST_CHECK(dust.owed.at(pool).at(asset) * (int64_t)max_pots >= POS_SPLIT_MIN_PAYOUT);
        BOOST_CHECK(!claim_v1(oldest.taken));

        std::vector<Pot> ranked = pots;
        PosSortPotsByWorth(ranked, [](const PosPotRef& ref) { return ref.value; });
        const PosClaimPots valuable = PosSelectClaimPotsV1(pool, ranked, MAX_STANDARD_TX_WEIGHT, max_pots);
        BOOST_REQUIRE_EQUAL(valuable.taken.size(), max_pots);
        std::set<COutPoint> in_claim;
        for (const auto& p : valuable.taken) in_claim.insert(p.first);
        for (int i = 700; i < 720; ++i) BOOST_CHECK(in_claim.count(pots[i].first));
        // The rest of the claim is the oldest dust, and the claim spends its
        // pots oldest first.
        for (int i = 0; i < 589; ++i) BOOST_CHECK(in_claim.count(pots[i].first));
        for (size_t i = 1; i < valuable.taken.size(); ++i) {
            BOOST_CHECK(std::tie(valuable.taken[i - 1].second.height, valuable.taken[i - 1].first) <
                        std::tie(valuable.taken[i].second.height, valuable.taken[i].first));
        }
        const auto claim = claim_v1(valuable.taken);
        BOOST_REQUIRE(claim);
        BOOST_CHECK(GetTransactionWeight(CTransaction(*claim)) <= valuable.weight);
        BOOST_CHECK(valuable.weight <= (int64_t)MAX_STANDARD_TX_WEIGHT);
    }

    //    Second generation: an epoch whose oldest 609 pots hold an atom each
    //    makes a round that pays nobody; its largest pots make one that pays.
    {
        g_pos_records_v2_height = 100;
        g_pos_split_epoch = 1440;
        // The claim of a new round of epoch 1 made of `taken`, or nullopt when
        // it pays nobody or cannot pay its fee.
        const auto claim_v2 = [&](const std::vector<Pot>& taken) -> std::optional<CMutableTransaction> {
            CMutableTransaction tx;
            std::vector<Coin> coins;
            PosRound round;
            round.epoch = 1;
            const auto members = registry.ParticipantsBefore(pool, g_pos_split_epoch);
            for (const auto& m : members) round.weight += m.second;
            round.signer_weight = members.at(pool);
            round.buckets = (uint16_t)PosRoundBucketCount(members.size());
            BOOST_REQUIRE_EQUAL(round.buckets, 1);
            round.paid.assign(1, 0);
            std::vector<COutPoint> sorted;
            for (const auto& [outpoint, ref] : taken) {
                tx.vin.emplace_back(outpoint);
                coins.emplace_back(CTxOut(ref.asset, ref.value, pot_script), ref.height, ref.coinbase);
                round.distributable += ref.value;
                sorted.push_back(outpoint);
            }
            std::sort(sorted.begin(), sorted.end());
            round.salt = PosRoundSalt(sorted);
            int64_t paid = 0;
            for (const auto& [controller, cut] : PosRoundBucketOwed(pool, round, 0)) {
                tx.vout.emplace_back(asset, cut, GetScriptForDestination(WitnessV0KeyHash(controller.GetID())));
                paid += cut;
            }
            if (paid == 0) return std::nullopt;
            const int64_t room = paid / POS_SPLIT_WITHHOLD_RATIO;
            const int64_t unpaid = round.distributable - paid;
            const auto take = PosPlanClaimTake(fee, room, margin_dust, 0, unpaid, room, pot_dust);
            if (!take) return std::nullopt;
            const int64_t left = unpaid - take->from_pot;
            if (left > 0) tx.vout.emplace_back(asset, left, pot_script);
            if (take->margin > 0) tx.vout.emplace_back(asset, take->margin, margin_script);
            tx.vout.emplace_back(asset, take->fee, CScript());
            BOOST_CHECK(valid(tx, coins));
            BOOST_CHECK(GetTransactionWeight(CTransaction(tx)) <= (int64_t)MAX_STANDARD_TX_WEIGHT);
            return tx;
        };
        std::vector<Pot> pots;
        for (int i = 0; i < 700; ++i) pots.push_back(make_pot(0x50000 + i, 1, 1440 + i, true));
        for (int i = 0; i < 20; ++i) pots.push_back(make_pot(0x60000 + i, 100000000, 2140 + i, true));
        std::vector<Pot> oldest = pots, largest = pots;
        PosKeepOldestPots(oldest, max_pots);
        BOOST_CHECK(!claim_v2(oldest));
        BOOST_CHECK(!claim_v2(oldest)); // every retry, the same
        PosKeepLargestPots(largest, max_pots);
        BOOST_REQUIRE_EQUAL(largest.size(), max_pots);
        BOOST_CHECK(outpoints({largest.end() - 20, largest.end()}) == outpoints({pots.end() - 20, pots.end()}));
        BOOST_CHECK(claim_v2(largest));
        g_pos_records_v2_height = 0;
    }

    // 3) The rounds of one claim. An earlier round in an asset this node does
    //    not accept for fees fills the claim, and leaves out a later round in
    //    one it does: the claim takes the fee-paying round first, and fits the
    //    others beside it.
    PosRound continuing;
    continuing.buckets = 2;
    continuing.paid.assign(1, 1);
    const CScript round_script = BuildRoundScript(pool, continuing);
    const auto claim_round = [&](const CAsset& a, int64_t paid, size_t inputs, bool closes, bool relays) {
        PosClaimRound r;
        r.asset = a;
        r.paid = paid;
        r.relays = relays;
        r.inputs = inputs;
        r.shared.emplace_back(a, to_pool);
        r.shared.emplace_back(a, to_member);
        if (closes) r.shared.emplace_back(a, pot_script);
        else r.own.emplace_back(a, round_script);
        return r;
    };
    // The claim those rounds make: at most the counted weight, which is at
    // most what a node relays.
    const auto weigh = [&](const std::vector<PosClaimRound>& rounds, const PosClaimSelection& sel) {
        CMutableTransaction tx;
        std::set<std::pair<CAsset, CScript>> shared;
        for (const size_t i : sel.taken) {
            for (size_t n = 0; n < rounds[i].inputs; ++n) tx.vin.emplace_back(COutPoint(uint256S(strprintf("%x", i + 1)), n));
            for (const auto& out : rounds[i].shared) {
                if (shared.insert(out).second) tx.vout.emplace_back(out.first, 1, out.second);
            }
            for (const auto& out : rounds[i].own) tx.vout.emplace_back(out.first, 1, out.second);
        }
        tx.vout.emplace_back(asset, 1, margin_script);
        tx.vout.emplace_back(asset, 1, CScript());
        BOOST_CHECK(GetTransactionWeight(CTransaction(tx)) <= sel.weight);
        BOOST_CHECK(sel.weight <= (int64_t)MAX_STANDARD_TX_WEIGHT);
    };
    const std::set<CAsset> fees{asset};
    {
        const std::vector<PosClaimRound> rounds{claim_round(other, 50000000, 609, true, true),
                                                claim_round(asset, 1000000, 609, true, true)};
        const PosClaimSelection sel = PosSelectClaimRounds(rounds, fees, MAX_STANDARD_TX_WEIGHT, 50);
        BOOST_CHECK(sel.taken == std::vector<size_t>({1}));
        BOOST_REQUIRE(sel.fee_asset);
        BOOST_CHECK(*sel.fee_asset == asset);
        BOOST_CHECK_EQUAL(sel.fee_room, 1000000 / POS_SPLIT_WITHHOLD_RATIO);
        BOOST_CHECK_EQUAL(sel.left_out, 1U);
        BOOST_CHECK_EQUAL(sel.held_back, 0U);
        BOOST_CHECK_EQUAL(sel.delivered.size(), 1U);
        weigh(rounds, sel);
        // Without the fee-paying round first, the claim had no fee asset; with
        // both accepted, the rounds are taken in order.
        BOOST_CHECK(PosSelectClaimRounds(rounds, {asset, other}, MAX_STANDARD_TX_WEIGHT, 50).taken == std::vector<size_t>({0}));

        // Rounds in other assets that fit beside it are paid too (relay holds
        // only the fee asset to dust), and the rounds are listed in their order.
        std::vector<PosClaimRound> more = rounds;
        more.push_back(claim_round(other, 5000, 1, false, false));
        more.push_back(claim_round(other, 3000, 1, true, true));
        const PosClaimSelection wide = PosSelectClaimRounds(more, fees, MAX_STANDARD_TX_WEIGHT, 50);
        BOOST_CHECK(wide.taken == std::vector<size_t>({1, 2, 3}));
        BOOST_REQUIRE(wide.fee_asset);
        BOOST_CHECK(*wide.fee_asset == asset);
        BOOST_CHECK_EQUAL(wide.left_out, 1U);
        BOOST_CHECK_EQUAL(wide.held_back, 0U);
        BOOST_CHECK_EQUAL(wide.delivered.at(other), 8000);
        weigh(more, wide);
    }
    {
        // The round taken first is the one with the most room that relays and
        // fits on its own: not one that would continue below dust, nor one too
        // large for any claim.
        const std::vector<PosClaimRound> rounds{claim_round(other, 50000000, 609, true, true),
                                                claim_round(asset, 900000000, 609, false, false),
                                                claim_round(asset, 800000000, 2000, true, true),
                                                claim_round(asset, 1000000, 609, true, true),
                                                claim_round(asset, 2000000, 609, true, true)};
        const PosClaimSelection sel = PosSelectClaimRounds(rounds, fees, MAX_STANDARD_TX_WEIGHT, 50);
        BOOST_CHECK(sel.taken == std::vector<size_t>({4}));
        BOOST_REQUIRE(sel.fee_asset);
        BOOST_CHECK(*sel.fee_asset == asset);
        BOOST_CHECK_EQUAL(sel.fee_room, 2000000 / POS_SPLIT_WITHHOLD_RATIO);
        weigh(rounds, sel);
        // None of them: no fee asset, as before.
        const PosClaimSelection none = PosSelectClaimRounds({rounds[0], rounds[1], rounds[2]}, fees, MAX_STANDARD_TX_WEIGHT, 50);
        BOOST_CHECK(none.taken == std::vector<size_t>({0}));
        BOOST_CHECK(!none.fee_asset);
        BOOST_CHECK(PosSelectClaimRounds(rounds, fees, MAX_STANDARD_TX_WEIGHT, 0).taken.empty());
    }
    {
        // With `fee_first`, the claim takes first the round with the most room
        // even when the rounds in order have a fee asset: a small round in it
        // came first, and the large one was left out for a round in another
        // asset.
        const std::vector<PosClaimRound> rounds{claim_round(asset, 5000, 1, true, true),
                                                claim_round(other, 50000000, 609, true, true),
                                                claim_round(asset, 1000000000, 609, true, true)};
        const PosClaimSelection in_order = PosSelectClaimRounds(rounds, fees, MAX_STANDARD_TX_WEIGHT, 50);
        BOOST_CHECK(in_order.taken == std::vector<size_t>({0, 1}));
        BOOST_CHECK_EQUAL(in_order.fee_room, 5000 / POS_SPLIT_WITHHOLD_RATIO);
        const PosClaimSelection first = PosSelectClaimRounds(rounds, fees, MAX_STANDARD_TX_WEIGHT, 50, /*fee_first=*/true);
        BOOST_CHECK(first.taken == std::vector<size_t>({0, 2}));
        BOOST_REQUIRE(first.fee_asset);
        BOOST_CHECK(*first.fee_asset == asset);
        BOOST_CHECK_EQUAL(first.fee_room, (5000 + 1000000000) / POS_SPLIT_WITHHOLD_RATIO);
        BOOST_CHECK_EQUAL(first.left_out, 1U);
        weigh(rounds, first);
        // A round held back for dust in the fee asset stays held back.
        const std::vector<PosClaimRound> dusty{claim_round(asset, 900000000, 1, false, false),
                                               claim_round(asset, 1000000, 1, true, true)};
        const PosClaimSelection held = PosSelectClaimRounds(dusty, fees, MAX_STANDARD_TX_WEIGHT, 50, /*fee_first=*/true);
        BOOST_CHECK(held.taken == std::vector<size_t>({1}));
        BOOST_CHECK_EQUAL(held.held_back, 1U);
    }
}

// Audit A12: block timestamps against the local clock (node policy).
BOOST_AUTO_TEST_CASE(pos_clock_policy)
{
    // A clock is trusted only when enough peers have reported and their median
    // is within a minute of it.
    BOOST_CHECK(!PosClockAgreesWithPeers(std::nullopt));
    BOOST_CHECK(PosClockAgreesWithPeers(0));
    BOOST_CHECK(PosClockAgreesWithPeers(60));
    BOOST_CHECK(PosClockAgreesWithPeers(-60));
    BOOST_CHECK(!PosClockAgreesWithPeers(61));
    BOOST_CHECK(!PosClockAgreesWithPeers(-2 * 3600));

    const int64_t now = 1'800'000'000;
    // Up to 150 s ahead of the clock is backed; beyond, not.
    BOOST_CHECK(!PosProposalTooFarAhead(now + 150, now - 100, now, true));
    BOOST_CHECK(PosProposalTooFarAhead(now + 151, now - 100, now, true));
    // A leader and a member that both agree with the peers can be two minutes
    // apart: such a proposal is still backed.
    BOOST_CHECK(!PosProposalTooFarAhead(now + 2 * POS_CLOCK_AGREEMENT_SECONDS, now - 100, now, true));
    // Never stricter than consensus: the earliest stamp it allows is backed
    // however far ahead it is, and nothing after it beyond the margin.
    BOOST_CHECK(!PosProposalTooFarAhead(now + 3600, now + 3600, now, true));
    BOOST_CHECK(PosProposalTooFarAhead(now + 3601, now + 3600, now, true));
    // With a doubtful clock nothing is refused.
    BOOST_CHECK(!PosProposalTooFarAhead(now + 7200, now - 100, now, false));

    const int64_t now_ms = now * 1000 + 250;
    // A parent stamped at or before the clock: propose at the earliest stamp,
    // exactly as before.
    BOOST_CHECK_EQUAL(PosProposalStartMs(now - 30, now + 30, now_ms - 30000, now_ms), (now + 30) * 1000);
    // Within the slack, ordinary skew: still by the stamp.
    BOOST_CHECK_EQUAL(PosProposalStartMs(now + 5, now + 65, now_ms, now_ms), (now + 65) * 1000);
    // A parent stamped an hour ahead: the same 60 s interval, counted from when
    // it arrived, not an hour and a minute of waiting.
    const int64_t seen_ms = now_ms - 10000;
    BOOST_CHECK_EQUAL(PosProposalStartMs(now + 3600, now + 3660, seen_ms, now_ms), seen_ms + 60000);
    // A larger slot gate keeps its length too.
    BOOST_CHECK_EQUAL(PosProposalStartMs(now + 3600, now + 3690, seen_ms, now_ms), seen_ms + 90000);

    // #286: the round schedule starts at round 0's stamp, which every member
    // shares, while that lies within 5 s of when the proposal arrived...
    const int64_t recv_ms = now_ms;
    BOOST_CHECK_EQUAL(PosRoundOriginMs(now - 2, recv_ms), (now - 2) * 1000);
    BOOST_CHECK_EQUAL(PosRoundOriginMs(now + 5, recv_ms), (now + 5) * 1000);
    // ...and no later than 5 s after arrival when the stamp is further ahead:
    // a leader's fast clock no longer holds the rounds back.
    BOOST_CHECK_EQUAL(PosRoundOriginMs(now + 6, recv_ms), recv_ms + 5000);
    BOOST_CHECK_EQUAL(PosRoundOriginMs(now + 149, recv_ms), recv_ms + 5000);
}

// The clock check behind the RPC chain_operational field.
BOOST_AUTO_TEST_CASE(pos_outbound_clock_trusted)
{
    using Offsets = std::vector<int64_t>;
    constexpr int64_t min_i64 = std::numeric_limits<int64_t>::min();
    constexpr int64_t max_i64 = std::numeric_limits<int64_t>::max();

    // A peer median decides alone, whatever the outbound peers say.
    for (const Offsets& outbound : {Offsets{}, Offsets{0, 0, 0, 0}, Offsets{7200, 7200, 7200, 7200}}) {
        for (const int64_t good : {0, 60, -60}) BOOST_CHECK(PosOutboundClockTrusted(good, outbound, 4));
        for (const int64_t bad : {61, -61, -7200}) BOOST_CHECK(!PosOutboundClockTrusted(bad, outbound, 4));
    }

    // Without one, enough outbound peers that agree with us suffice, even if
    // they share an address.
    for (const size_t required : {2, 4}) {
        BOOST_CHECK(PosOutboundClockTrusted(std::nullopt, {-1, 0, 0, 0, 0}, required));
        BOOST_CHECK(PosOutboundClockTrusted(std::nullopt, {0, 0, 0, 0}, required));
    }
    // Skewed peers do not.
    BOOST_CHECK(!PosOutboundClockTrusted(std::nullopt, {120, 125}, 2));
    BOOST_CHECK(!PosOutboundClockTrusted(std::nullopt, {120, 120, 120, 120}, 4));
    // Nor do too few, and there must always be one.
    BOOST_CHECK(!PosOutboundClockTrusted(std::nullopt, {0}, 2));
    BOOST_CHECK(!PosOutboundClockTrusted(std::nullopt, {0, 0, 0}, 4));
    BOOST_CHECK(!PosOutboundClockTrusted(std::nullopt, {}, 1));
    BOOST_CHECK(!PosOutboundClockTrusted(std::nullopt, {}, 0));

    // The bound is inclusive, on both sides.
    BOOST_CHECK(PosOutboundClockTrusted(std::nullopt, {-60, -60}, 2));
    BOOST_CHECK(PosOutboundClockTrusted(std::nullopt, {60, 60}, 2));
    BOOST_CHECK(!PosOutboundClockTrusted(std::nullopt, {-61, -61}, 2));
    BOOST_CHECK(!PosOutboundClockTrusted(std::nullopt, {61, 61}, 2));
    // An even number of samples averages the middle two, rounding toward zero.
    BOOST_CHECK(PosOutboundClockTrusted(std::nullopt, {-60, -61, -61}, 2));
    BOOST_CHECK(PosOutboundClockTrusted(std::nullopt, {60, 61, 61}, 2));
    BOOST_CHECK(!PosOutboundClockTrusted(std::nullopt, {-61, -61, -61}, 2));
    BOOST_CHECK(!PosOutboundClockTrusted(std::nullopt, {61, 61, 61}, 2));

    // Extreme offsets do not overflow.
    BOOST_CHECK(PosOutboundClockTrusted(std::nullopt, {min_i64, max_i64}, 2));
    BOOST_CHECK(!PosOutboundClockTrusted(std::nullopt, {min_i64}, 1));
    BOOST_CHECK(!PosOutboundClockTrusted(std::nullopt, {max_i64}, 1));
    BOOST_CHECK(!PosOutboundClockTrusted(std::nullopt, {min_i64, min_i64, min_i64}, 2));
    BOOST_CHECK(!PosOutboundClockTrusted(std::nullopt, {max_i64, max_i64, max_i64}, 2));
}

// A delegation record spent and re-created with the same content in one block,
// however it is encoded, and a record created and spent in one block: the
// running registry must equal a rebuild from the UTXO set, and reverting the
// block must restore it exactly.
BOOST_AUTO_TEST_CASE(pos_record_registry_per_transaction)
{
    StakeRegistry& reg = StakeRegistry::GetInstance();
    reg.Clear();
    CKey ak, pk, bk;
    ak.MakeNewKey(true);
    pk.MakeNewKey(true);
    bk.MakeNewKey(true);
    const CPubKey alice = ak.GetPubKey(), pool = pk.GetPubKey(), bob = bk.GetPubKey();
    reg.AddUtxoStake(alice, 1000, {}, 10);
    reg.AddUtxoStake(bob, 500, {}, 10);
    const CScript record = BuildDelegationScript(alice, pool);
    reg.AddUtxoDelegation(COutPoint(uint256S("01"), 0), alice, pool, 40);
    BOOST_REQUIRE(reg.SignerFor(alice) == pool);

    // The same record, re-encoded: the marker pushed with OP_PUSHDATA1.
    static const std::vector<unsigned char> marker{'S', 'E', 'Q', 'D', 'E', 'L'};
    CScript reencoded;
    reencoded.push_back(OP_PUSHDATA1);
    reencoded.push_back((unsigned char)marker.size());
    reencoded.insert(reencoded.end(), marker.begin(), marker.end());
    reencoded << OP_DROP << ToByteVector(pool) << OP_DROP << ToByteVector(alice) << OP_CHECKSIG;
    BOOST_REQUIRE(reencoded != record);
    const auto parsed = DelegationFromTxOut(CTxOut(CAsset(), 1000, reencoded));
    BOOST_REQUIRE(parsed && parsed->first == alice && parsed->second == pool);

    CBlock block;
    CMutableTransaction cb;
    cb.vin.emplace_back(COutPoint());
    cb.vout.emplace_back(CAsset(), 0, CScript() << OP_TRUE);
    block.vtx.push_back(MakeTransactionRef(cb));
    CBlockUndo undo;
    // tx1: spends alice's record and re-creates it, re-encoded.
    CMutableTransaction tx1;
    tx1.vin.emplace_back(COutPoint(uint256S("01"), 0));
    tx1.vout.emplace_back(CAsset(), 1000, reencoded);
    block.vtx.push_back(MakeTransactionRef(tx1));
    undo.vtxundo.emplace_back();
    undo.vtxundo.back().vprevout.emplace_back(CTxOut(CAsset(), 1000, record), 40, false);
    // tx2: bob delegates; tx3 spends that record in the same block.
    CMutableTransaction tx2;
    tx2.vin.emplace_back(COutPoint(uint256S("02"), 0));
    tx2.vout.emplace_back(CAsset(), 1000, BuildDelegationScript(bob, pool));
    block.vtx.push_back(MakeTransactionRef(tx2));
    undo.vtxundo.emplace_back();
    undo.vtxundo.back().vprevout.emplace_back(CTxOut(CAsset(), 5000, CScript() << OP_TRUE), 20, false);
    CMutableTransaction tx3;
    tx3.vin.emplace_back(COutPoint(block.vtx[2]->GetHash(), 0));
    tx3.vout.emplace_back(CAsset(), 900, CScript() << OP_TRUE);
    block.vtx.push_back(MakeTransactionRef(tx3));
    undo.vtxundo.emplace_back();
    undo.vtxundo.back().vprevout.emplace_back(CTxOut(CAsset(), 1000, BuildDelegationScript(bob, pool)), 100, false);

    PosApplyBlockStake(block, undo, 100);
    // The re-created record stands, as it does in the UTXO set; bob's, created
    // and spent in the block, does not.
    BOOST_CHECK(reg.SignerFor(alice) == pool);
    BOOST_CHECK(reg.SignerFor(bob) == bob);
    // Eligibility reads the record's height: the re-created one is new.
    BOOST_CHECK(reg.ParticipantsBefore(pool, 50).count(alice) == 0);
    BOOST_CHECK(reg.ParticipantsBefore(pool, 101).count(alice) == 1);

    PosRevertBlockStake(block, undo, 100);
    BOOST_CHECK(reg.SignerFor(alice) == pool);
    BOOST_CHECK(reg.SignerFor(bob) == bob);
    BOOST_CHECK(reg.ParticipantsBefore(pool, 50).count(alice) == 1);
    reg.Clear();
}

namespace {
//! Installs a registry as StakeRegistry::GetInstance() for one test.
struct ScratchRegistryGuard {
    StakeRegistry* previous{StakeRegistry::t_scratch};
    explicit ScratchRegistryGuard(StakeRegistry& reg) { StakeRegistry::t_scratch = &reg; }
    ~ScratchRegistryGuard() { StakeRegistry::t_scratch = previous; }
};

//! The same record with its marker pushed with OP_PUSHDATA1, which the record
//! parsers accept as well as the minimal push.
CScript ReencodeMarker(const CScript& script)
{
    CScript::const_iterator pc = script.begin();
    opcodetype opcode;
    std::vector<unsigned char> marker;
    BOOST_REQUIRE(script.GetOp(pc, opcode, marker));
    CScript out;
    out.push_back(OP_PUSHDATA1);
    out.push_back((unsigned char)marker.size());
    out.insert(out.end(), marker.begin(), marker.end());
    out.insert(out.end(), pc, script.end());
    return out;
}

//! Everything the registry answers about its stake records and weights.
std::string RecordSnapshot(const StakeRegistry& reg, const std::vector<CPubKey>& keys)
{
    std::string s;
    for (const auto& [k, w] : reg.Weights()) s += strprintf("W %s %d\n", HexStr(k), w);
    for (const auto& [c, sg] : reg.Delegations()) s += strprintf("D %s %s\n", HexStr(c), HexStr(sg));
    for (const auto& [c, records] : reg.DelegationRecords()) {
        for (const auto& [out, r] : records) s += strprintf("DR %s %s %s %d\n", HexStr(c), out.ToString(), HexStr(r.signer), r.height);
    }
    for (const auto& [k, m] : reg.Payouts()) {
        for (const auto& [h, p] : m) s += strprintf("P %s %d %d %d\n", HexStr(k), h, (int)p.mode, p.commission_bp);
    }
    for (const auto& [k, by_activation] : reg.PayoutRecords()) {
        for (const auto& [h, records] : by_activation) {
            for (const auto& [out, p] : records) s += strprintf("PR %s %d %s %d\n", HexStr(k), h, out.ToString(), p.commission_bp);
        }
    }
    for (const CPubKey& k : keys) {
        s += strprintf("K %s signer=%s deleg=%d", HexStr(k), HexStr(reg.SignerFor(k)), reg.HasDelegation(k));
        for (int h : {41, 101, 5000}) {
            s += strprintf(" before%d:", h);
            for (const auto& [c, w] : reg.ParticipantsBefore(k, h)) s += strprintf("%s=%d,", HexStr(c), w);
            const auto policy = reg.PayoutFor(k, h);
            s += strprintf(" payout%d=%d", h, policy ? (int)policy->commission_bp : -1);
        }
        s += "\n";
    }
    return s;
}
} // namespace

// A block whose earlier transaction creates a delegation record and a payout
// record, each with its marker pushed with OP_PUSHDATA1, and whose later
// transaction spends the older records naming the same keys (the consensus
// rules check spends block-wide, and the bytes differ, so the block is valid).
// Records are keyed by outpoint: the running registry equals a rebuild from
// the UTXO set the block leaves, in either transaction order, and reverting
// the block gives back exactly the registry it started from.
BOOST_AUTO_TEST_CASE(pos_record_registry_by_outpoint)
{
    const CPubKey controller = MakeKey(), signer = MakeKey();
    const std::vector<CPubKey> keys{controller, signer};
    PosPayoutPolicy policy;
    policy.mode = PosPayoutMode::LOTTERY;
    policy.activation = 5000;
    policy.commission_bp = 300;

    const CScript deleg_record = BuildDelegationScript(controller, signer);
    const CScript payout_record = BuildPayoutScript(signer, policy);
    const CScript deleg_reencoded = ReencodeMarker(deleg_record);
    const CScript payout_reencoded = ReencodeMarker(payout_record);
    BOOST_REQUIRE(deleg_reencoded != deleg_record);
    BOOST_REQUIRE(payout_reencoded != payout_record);
    const auto deleg_parsed = DelegationFromTxOut(CTxOut(CAsset(), 1000, deleg_reencoded));
    BOOST_REQUIRE(deleg_parsed && deleg_parsed->first == controller && deleg_parsed->second == signer);
    const auto payout_parsed = PayoutFromTxOut(CTxOut(CAsset(), 1000, payout_reencoded));
    BOOST_REQUIRE(payout_parsed && payout_parsed->first == signer && payout_parsed->second == policy);

    const CTxOut stake_c(CConfidentialAsset(::policyAsset), CConfidentialValue(3000), BuildStakeScript(controller, 65535));
    const CTxOut stake_s(CConfidentialAsset(::policyAsset), CConfidentialValue(1000), BuildStakeScript(signer, 65535));
    BOOST_REQUIRE(StakeFromTxOut(stake_c) && StakeFromTxOut(stake_s));
    const CTxOut old_deleg(CAsset(), 1000, deleg_record), old_payout(CAsset(), 1000, payout_record);
    const CTxOut funding(CAsset(), 50000, CScript() << OP_TRUE);
    const COutPoint stake_c_at(uint256S("0xb1"), 0), stake_s_at(uint256S("0xb2"), 0);
    const COutPoint old_deleg_at(uint256S("0xb3"), 0), old_payout_at(uint256S("0xb4"), 0);
    const COutPoint funding_at(uint256S("0xb5"), 0);

    // tx A creates the re-encoded records; tx B spends the old ones.
    CMutableTransaction cb;
    cb.vin.emplace_back(COutPoint());
    cb.vout.emplace_back(CAsset(), 0, CScript() << OP_TRUE);
    CMutableTransaction tx_a;
    tx_a.vin.emplace_back(funding_at);
    tx_a.vout.emplace_back(CAsset(), 1000, deleg_reencoded);
    tx_a.vout.emplace_back(CAsset(), 1000, payout_reencoded);
    tx_a.vout.emplace_back(CAsset(), 48000, CScript() << OP_TRUE);
    CMutableTransaction tx_b;
    tx_b.vin.emplace_back(old_deleg_at);
    tx_b.vin.emplace_back(old_payout_at);
    tx_b.vout.emplace_back(CAsset(), 2000, CScript() << OP_TRUE);
    const CTransactionRef a = MakeTransactionRef(tx_a), b = MakeTransactionRef(tx_b);
    std::map<COutPoint, Coin> spent{{funding_at, Coin(funding, 30, false)},
                                    {old_deleg_at, Coin(old_deleg, 40, false)},
                                    {old_payout_at, Coin(old_payout, 40, false)}};

    for (const bool create_first : {true, false}) {
        BOOST_TEST_MESSAGE(strprintf("records created %s the old ones are spent", create_first ? "before" : "after"));
        CCoinsViewDB db{"pos-record-outpoints", 1 << 20, /*fMemory=*/true, /*fWipe=*/true};
        {
            CCoinsViewCache view(&db);
            view.AddCoin(stake_c_at, Coin(stake_c, 10, false), false);
            view.AddCoin(stake_s_at, Coin(stake_s, 10, false), false);
            for (const auto& [out, coin] : spent) view.AddCoin(out, Coin(coin), false);
            view.SetBestBlock(uint256S("0xc1"));
            BOOST_REQUIRE(view.Flush());
        }
        StakeRegistry running;
        {
            ScratchRegistryGuard guard(running);
            BOOST_REQUIRE(RebuildUtxoStake(db));
        }
        BOOST_REQUIRE(running.SignerFor(controller) == signer);
        BOOST_REQUIRE(running.HasPayoutAt(signer, policy.activation));
        const std::string before = RecordSnapshot(running, keys);

        CBlock block;
        block.vtx.push_back(MakeTransactionRef(cb));
        CBlockUndo undo;
        for (const CTransactionRef& tx : create_first ? std::vector<CTransactionRef>{a, b} : std::vector<CTransactionRef>{b, a}) {
            block.vtx.push_back(tx);
            undo.vtxundo.emplace_back();
            for (const CTxIn& in : tx->vin) undo.vtxundo.back().vprevout.push_back(spent.at(in.prevout));
        }
        {
            ScratchRegistryGuard guard(running);
            PosApplyBlockStake(block, undo, 100);
        }
        {
            CCoinsViewCache view(&db);
            for (size_t t = 1; t < block.vtx.size(); ++t) {
                for (const CTxIn& in : block.vtx[t]->vin) BOOST_REQUIRE(view.SpendCoin(in.prevout));
                AddCoins(view, *block.vtx[t], 100);
            }
            view.SetBestBlock(uint256S("0xc2"));
            BOOST_REQUIRE(view.Flush());
        }
        StakeRegistry rebuilt;
        {
            ScratchRegistryGuard guard(rebuilt);
            BOOST_REQUIRE(RebuildUtxoStake(db));
        }
        // The re-created records stand, under their new outpoints and height.
        BOOST_CHECK(running.SignerFor(controller) == signer);
        BOOST_CHECK(running.HasPayoutAt(signer, policy.activation));
        const auto deleg_records = running.DelegationRecords();
        BOOST_REQUIRE(deleg_records.count(controller));
        BOOST_CHECK(deleg_records.at(controller).size() == 1);
        BOOST_CHECK(deleg_records.at(controller).count(COutPoint(a->GetHash(), 0)));
        BOOST_CHECK(deleg_records.at(controller).begin()->second == (PosDelegationRecord{signer, 100}));
        const auto payout_records = running.PayoutRecords();
        BOOST_REQUIRE(payout_records.count(signer) && payout_records.at(signer).count(policy.activation));
        BOOST_CHECK(payout_records.at(signer).at(policy.activation).size() == 1);
        BOOST_CHECK(payout_records.at(signer).at(policy.activation).count(COutPoint(a->GetHash(), 1)));
        // The controller's weight counts for the signer only from the new
        // record's height on.
        BOOST_CHECK(!running.ParticipantsBefore(signer, 41).count(controller));
        BOOST_CHECK(running.ParticipantsBefore(signer, 101).count(controller));
        BOOST_CHECK_EQUAL(RecordSnapshot(running, keys), RecordSnapshot(rebuilt, keys));

        {
            ScratchRegistryGuard guard(running);
            PosRevertBlockStake(block, undo, 100);
        }
        BOOST_CHECK_EQUAL(RecordSnapshot(running, keys), before);
        const auto restored = running.DelegationRecords();
        BOOST_REQUIRE(restored.count(controller));
        BOOST_CHECK(restored.at(controller).size() == 1);
        BOOST_CHECK(restored.at(controller).count(old_deleg_at));
        BOOST_CHECK(running.PayoutRecords().at(signer).at(policy.activation).count(old_payout_at));
    }
}

// Two records under one key at once (only ever between the transactions of a
// block that replaces one): the record at the greatest outpoint is in force,
// whatever order they came in, and removing either leaves the other.
BOOST_AUTO_TEST_CASE(pos_record_registry_greatest_outpoint_in_force)
{
    const CPubKey controller = MakeKey(), first = MakeKey(), second = MakeKey();
    const COutPoint low(uint256S("0x01"), 7), high(uint256S("0x02"), 0);
    PosPayoutPolicy p1, p2;
    p1.mode = p2.mode = PosPayoutMode::LOTTERY;
    p1.activation = p2.activation = 900;
    p1.commission_bp = 100;
    p2.commission_bp = 200;
    for (const bool low_first : {true, false}) {
        StakeRegistry reg;
        reg.AddUtxoStake(controller, 1000, {}, 10);
        if (low_first) {
            reg.AddUtxoDelegation(low, controller, first, 20);
            reg.AddUtxoDelegation(high, controller, second, 30);
            reg.AddUtxoPayout(low, first, p1);
            reg.AddUtxoPayout(high, first, p2);
        } else {
            reg.AddUtxoDelegation(high, controller, second, 30);
            reg.AddUtxoDelegation(low, controller, first, 20);
            reg.AddUtxoPayout(high, first, p2);
            reg.AddUtxoPayout(low, first, p1);
        }
        BOOST_CHECK(reg.SignerFor(controller) == second);
        BOOST_CHECK(reg.ParticipantsBefore(second, 31).count(controller));
        BOOST_CHECK(!reg.ParticipantsBefore(second, 30).count(controller));
        BOOST_REQUIRE(reg.PayoutFor(first, 900));
        BOOST_CHECK_EQUAL(reg.PayoutFor(first, 900)->commission_bp, 200U);

        StakeRegistry other;
        other.CopyStateFrom(reg);
        BOOST_CHECK_EQUAL(RecordSnapshot(other, {controller, first, second}),
                          RecordSnapshot(reg, {controller, first, second}));

        reg.SubUtxoDelegation(high, controller);
        reg.SubUtxoPayout(high, first, p2);
        BOOST_CHECK(reg.SignerFor(controller) == first);
        BOOST_CHECK(reg.ParticipantsBefore(first, 21).count(controller));
        BOOST_CHECK_EQUAL(reg.PayoutFor(first, 900)->commission_bp, 100U);
        reg.SubUtxoDelegation(low, controller);
        reg.SubUtxoPayout(low, first, p1);
        BOOST_CHECK(reg.SignerFor(controller) == controller);
        BOOST_CHECK(!reg.HasDelegation(controller));
        BOOST_CHECK(!reg.HasPayoutAt(first, 900));
        BOOST_CHECK(reg.DelegationRecords().empty());
        BOOST_CHECK(reg.PayoutRecords().empty());
        BOOST_CHECK(reg.Payouts().empty());
    }
}


namespace {
//! Restores the committee globals a test changes.
struct CommitteeGlobalsGuard {
    int size{g_pos_committee_size};
    bool pub{g_pos_public_committee};
    int hardening{g_pos_hardening_height};
    uint64_t min_stake{g_pos_min_stake};
    ~CommitteeGlobalsGuard()
    {
        g_pos_committee_size = size;
        g_pos_public_committee = pub;
        g_pos_hardening_height = hardening;
        g_pos_min_stake = min_stake;
    }
};

std::vector<unsigned char> FakeBls(int i)
{
    std::vector<unsigned char> b(BLS_PK_SIZE);
    for (size_t j = 0; j < b.size(); ++j) b[j] = (unsigned char)(i * 31 + j);
    return b;
}

bool SameSeats(const PosCommitteeSeats& a, const PosCommitteeSeats& b)
{
    return a.members == b.members && a.seats == b.seats && a.total == b.total;
}
} // namespace

// The cached weights are the uncached ones after every kind of change: stake
// added and spent, BLS registrations, delegations made, rotated and withdrawn,
// configured stakers. The election version changes with each of them.
BOOST_AUTO_TEST_CASE(stake_registry_weight_cache_matches_recompute)
{
    CommitteeGlobalsGuard guard;
    g_pos_public_committee = true;
    g_pos_committee_size = 5;
    g_pos_hardening_height = 1;
    g_pos_min_stake = 0;
    StakeRegistry reg;
    std::vector<CPubKey> keys;
    for (int i = 0; i < 12; ++i) {
        CKey k;
        k.MakeNewKey(true);
        keys.push_back(k.GetPubKey());
    }
    FastRandomContext rng(true);
    std::map<CPubKey, uint64_t> held; // what SubUtxoStake may take back
    const uint256 seed = uint256S("0x5eed");
    for (int step = 0; step < 2000; ++step) {
        const CPubKey& a = keys[rng.randrange(keys.size())];
        const CPubKey& b = keys[rng.randrange(keys.size())];
        const uint64_t before = reg.ElectionVersion();
        const int op = (int)rng.randrange(7);
        switch (op) {
        case 0: {
            const uint64_t amount = 1 + rng.randrange(1000);
            const bool bls = rng.randbool();
            reg.AddUtxoStake(a, amount, bls ? FakeBls(a[1]) : std::vector<unsigned char>{}, step);
            held[a] += amount;
            break;
        }
        case 1:
            if (held[a] > 0) {
                const uint64_t amount = 1 + rng.randrange(held[a]);
                reg.SubUtxoStake(a, amount, 0, rng.randbool());
                held[a] -= std::min(held[a], amount);
            } else {
                reg.SubUtxoStake(a, 1); // nothing to take: must leave weights as they are
            }
            break;
        case 2: reg.AddUtxoDelegation(RecordOut(rng.randrange(8)), a, b, step); break;
        case 3: reg.SubUtxoDelegation(RecordOut(rng.randrange(8)), a); break;
        case 4: reg.SetStake(a, rng.randrange(500)); break;
        case 5: reg.SetBls(a, FakeBls(a[2])); break;
        case 6: (void)reg.Weights(); break; // a read between changes
        }
        const std::map<CPubKey, uint64_t> uncached = reg.WeightsUncached();
        BOOST_CHECK(reg.Weights() == uncached);
        BOOST_CHECK_EQUAL(reg.Size(), uncached.size());
        for (const CPubKey& k : keys) {
            auto it = uncached.find(k);
            BOOST_CHECK_EQUAL(reg.GetWeight(k), it == uncached.end() ? 0 : it->second);
        }
        BOOST_CHECK(SameSeats(PosPublicCommitteeSeats(reg, seed, 10), PosPublicCommitteeSeatsUncached(reg, seed, 10)));
        BOOST_CHECK_EQUAL(PosPublicCommitteeSize(reg), PosPublicCommitteeSizeUncached(reg));
        if (op != 6) BOOST_CHECK(reg.ElectionVersion() != before);
        if (op == 6) BOOST_CHECK_EQUAL(reg.ElectionVersion(), before); // reading changes nothing
    }
}

// A cached committee never outlives the state it was computed from: not in the
// same registry after a change, and not across two registries that share an
// address and a history.
BOOST_AUTO_TEST_CASE(stake_registry_committee_cache_follows_state)
{
    CommitteeGlobalsGuard guard;
    g_pos_public_committee = true;
    g_pos_committee_size = 3;
    g_pos_hardening_height = 1;
    g_pos_min_stake = 0;
    std::vector<CPubKey> keys;
    for (int i = 0; i < 4; ++i) {
        CKey k;
        k.MakeNewKey(true);
        keys.push_back(k.GetPubKey());
    }
    const uint256 seed = uint256S("0xc0ffee");
    for (int round = 0; round < 2; ++round) {
        StakeRegistry reg; // the same stack slot each round
        for (int i = 0; i < 3; ++i) reg.AddUtxoStake(keys[i], 100, FakeBls(i));
        if (round == 1) reg.AddUtxoStake(keys[3], 100000, FakeBls(3));
        const PosCommitteeSeats seats = PosPublicCommitteeSeats(reg, seed, 10);
        BOOST_CHECK(SameSeats(seats, PosPublicCommitteeSeatsUncached(reg, seed, 10)));
        const bool has_big = std::find(seats.members.begin(), seats.members.end(), keys[3]) != seats.members.end();
        BOOST_CHECK_EQUAL(has_big, round == 1);
    }
    StakeRegistry reg;
    for (int i = 0; i < 3; ++i) reg.AddUtxoStake(keys[i], 100, FakeBls(i));
    BOOST_CHECK_EQUAL(PosPublicCommitteeSize(reg), 3);
    const PosCommitteeSeats before = PosPublicCommitteeSeats(reg, seed, 10);
    reg.AddUtxoStake(keys[3], 100000, FakeBls(3)); // a heavy staker joins
    const PosCommitteeSeats after = PosPublicCommitteeSeats(reg, seed, 10);
    BOOST_CHECK(!SameSeats(before, after));
    BOOST_CHECK(SameSeats(after, PosPublicCommitteeSeatsUncached(reg, seed, 10)));
    reg.SubUtxoStake(keys[3], 100000, 0, true);
    BOOST_CHECK(SameSeats(PosPublicCommitteeSeats(reg, seed, 10), before));
    // The globals are part of the key.
    g_pos_committee_size = 2;
    BOOST_CHECK_EQUAL(PosPublicCommitteeSize(reg), 2);
    BOOST_CHECK(SameSeats(PosPublicCommitteeSeats(reg, seed, 10), PosPublicCommitteeSeatsUncached(reg, seed, 10)));
}

// At the most stakers the supply allows (400M SEQ / 40,000 SEQ minimum stake =
// 10,000), reading one staker's weight and the committee stays cheap between
// changes. Uncached, the reads below took about 3.5 s and 2.4 s on the machine
// that measured them; the bounds leave a hundredfold margin either way.
BOOST_AUTO_TEST_CASE(stake_registry_reads_scale_to_max_stakers)
{
    CommitteeGlobalsGuard guard;
    g_pos_public_committee = true;
    g_pos_committee_size = 250;
    g_pos_hardening_height = 1;
    g_pos_min_stake = 0;
    const int n = 10000;
    std::vector<CPubKey> keys;
    keys.reserve(n);
    for (int i = 0; i < n; ++i) {
        CKey k;
        k.MakeNewKey(true);
        keys.push_back(k.GetPubKey());
    }
    std::map<CPubKey, uint64_t> utxo;
    std::map<CPubKey, std::vector<unsigned char>> bls;
    PosDelegationRecords deleg;
    for (int i = 0; i < n; ++i) {
        utxo[keys[i]] = 100000000ULL + (uint64_t)i * 1000;
        bls[keys[i]] = FakeBls(i);
        if (i % 10 == 1) deleg[keys[i]][RecordOut(i)] = PosDelegationRecord{keys[i - 1], 0};
    }
    StakeRegistry reg;
    reg.SetUtxoStake(std::move(utxo), std::move(bls), std::move(deleg));
    const uint256 seed = uint256S("0xabcdef");

    const auto t0 = std::chrono::steady_clock::now();
    uint64_t sum = 0;
    for (int r = 0; r < 1000; ++r) sum += reg.GetWeight(keys[(r * 37) % n]);
    const auto t1 = std::chrono::steady_clock::now();
    for (int r = 0; r < 200; ++r) (void)PosPublicCommitteeSeats(reg, seed, 100);
    for (int r = 0; r < 200; ++r) (void)PosSlotQuorumAt(reg, 100);
    const auto t2 = std::chrono::steady_clock::now();
    const double weights_s = std::chrono::duration<double>(t1 - t0).count();
    const double committee_s = std::chrono::duration<double>(t2 - t1).count();
    BOOST_TEST_MESSAGE(strprintf("10,000 stakers: 1000 GetWeight %.4f s, 200 committees + 200 quorums %.4f s",
                                 weights_s, committee_s));
    BOOST_CHECK(sum > 0);
    BOOST_CHECK(weights_s < 1.0);
    BOOST_CHECK(committee_s < 1.0);
    BOOST_CHECK(SameSeats(PosPublicCommitteeSeats(reg, seed, 100), PosPublicCommitteeSeatsUncached(reg, seed, 100)));
}

BOOST_AUTO_TEST_CASE(stake_registry_bls_uniqueness)
{
    CKey ka, kb, kc;
    ka.MakeNewKey(true);
    kb.MakeNewKey(true);
    kc.MakeNewKey(true);
    const CPubKey a = ka.GetPubKey();
    const CPubKey b = kb.GetPubKey();
    const CPubKey c = kc.GetPubKey();
    const std::vector<unsigned char> bls1 = FakeBls(1);
    const std::vector<unsigned char> bls2 = FakeBls(2);

    StakeRegistry reg;
    // Empty registry: no owner.
    BOOST_CHECK(!reg.FindBlsKeyOwner(bls1).IsValid());

    // Config-layer ownership: found for other stakers, ignored for `except`.
    reg.SetBls(a, bls1);
    BOOST_CHECK(reg.FindBlsKeyOwner(bls1, b) == a);
    BOOST_CHECK(!reg.FindBlsKeyOwner(bls1, a).IsValid());

    // UTXO-layer ownership, rotation keeping older UTXO unspent, and spend cleanup.
    reg.AddUtxoStake(b, 1000, bls2, 10);
    BOOST_CHECK(reg.FindBlsKeyOwner(bls2, c) == b);
    BOOST_CHECK(!reg.FindBlsKeyOwner(bls2, b).IsValid());

    // Rotating staker b to a new key at a greater height while height-10 UTXO remains
    // unspent MUST keep bls2 reserved to b so c cannot register bls2 and cause a
    // dual-owner restoration when b later spends its height-11 output.
    const std::vector<unsigned char> bls3 = FakeBls(3);
    reg.AddUtxoStake(b, 1000, bls3, 11);
    BOOST_CHECK(reg.FindBlsKeyOwner(bls2, c) == b);
    BOOST_CHECK(!reg.FindBlsKeyOwner(bls2, b).IsValid());
    BOOST_CHECK(reg.FindBlsKeyOwner(bls3, c) == b);

    // Startup reconstruction (SetUtxoStake) with both height-10 and height-11 unspent
    // preserves reservation of both bls2 and bls3 for b.
    {
        StakeRegistry rebuilt_reg;
        PosBlsByHeight b_hist;
        b_hist[10] = {bls2, 1};
        b_hist[11] = {bls3, 1};
        std::map<CPubKey, PosBlsByHeight> by_h{{b, b_hist}};
        std::map<CPubKey, uint64_t> w{{b, 2000}};
        rebuilt_reg.SetUtxoStake(std::move(w), {}, {}, {}, {}, {}, std::move(by_h));
        BOOST_CHECK(rebuilt_reg.GetBls(b) == bls3);
        BOOST_CHECK(rebuilt_reg.FindBlsKeyOwner(bls2, c) == b);
        BOOST_CHECK(rebuilt_reg.FindBlsKeyOwner(bls3, c) == b);
    }

    // Spending the older height-10 output while keeping height-11 unspent frees bls2 for c.
    reg.SubUtxoStake(b, 1000, 10, true);
    BOOST_CHECK(!reg.FindBlsKeyOwner(bls2, c).IsValid());
    BOOST_CHECK(reg.FindBlsKeyOwner(bls3, c) == b);

    // Re-adding height-10 (as on block disconnect/revert) reserves bls2 again; spending
    // height-11 restores bls2 as b's active key; spending height-10 frees bls2 completely.
    reg.AddUtxoStake(b, 1000, bls2, 10);
    BOOST_CHECK(reg.FindBlsKeyOwner(bls2, c) == b);
    reg.SubUtxoStake(b, 1000, 11, true);
    BOOST_CHECK(reg.FindBlsKeyOwner(bls2, c) == b);
    BOOST_CHECK(!reg.FindBlsKeyOwner(bls3, c).IsValid());
    reg.SubUtxoStake(b, 1000, 10, true);
    BOOST_CHECK(!reg.FindBlsKeyOwner(bls2, c).IsValid());
}

BOOST_AUTO_TEST_CASE(stake_bls_pop_staker_binding_and_reject_order)
{
    struct Guard {
        bool saved_pos{g_con_pos};
        bool saved_pub{g_pos_public_committee};
        uint32_t saved_csv{g_pos_unbonding_period};
        ~Guard()
        {
            StakeRegistry::GetInstance().Clear();
            g_con_pos = saved_pos;
            g_pos_public_committee = saved_pub;
            g_pos_unbonding_period = saved_csv;
        }
    } guard;

    g_con_pos = true;
    g_pos_public_committee = true;
    g_pos_unbonding_period = 10;
    StakeRegistry& reg = StakeRegistry::GetInstance();
    reg.Clear();

    Consensus::Params params = Params().GetConsensus();
    params.pos_stake_auth_height = 10;
    const CAsset asset = params.pegged_asset;

    CKey ka, kb;
    ka.MakeNewKey(true);
    kb.MakeNewKey(true);
    const CPubKey pub_a = ka.GetPubKey();
    const CPubKey pub_b = kb.GetPubKey();

    const std::vector<unsigned char> seed_a = PosBlsSeedFromKey(ka);
    const auto bls_a = BlsDerivePubKey(seed_a);
    const auto unbound_pop_a = BlsProvePossession(seed_a);
    BOOST_REQUIRE(bls_a.has_value() && unbound_pop_a.has_value());

    const auto make_reg_tx = [&](const CKey& signer, const CPubKey& staker_pk,
                                 const std::vector<unsigned char>& bls_pk,
                                 const std::vector<unsigned char>& pop,
                                 uint32_t vout_idx_seed, bool include_auth) {
        CMutableTransaction mtx;
        mtx.nVersion = 2;
        mtx.vin.emplace_back(COutPoint(uint256S("0xabc1"), vout_idx_seed));
        const CScript spk = BuildStakeScript(staker_pk, 10, bls_pk, pop);
        mtx.vout.emplace_back(asset, 1000, spk);
        if (include_auth) {
            std::vector<unsigned char> sig;
            BOOST_REQUIRE(PosSignStakeAuth(signer, params.hashGenesisBlock, spk, mtx.vin[0].prevout, 100, sig));
            mtx.vout.emplace_back(asset, 0, BuildStakeAuthScript(0, 100, sig));
        }
        return CTransaction(mtx);
    };

    // 1. Pre-activation (height 9 < 10): unbound PoP is accepted.
    {
        PosRecordState st;
        std::string reason, debug;
        const CTransaction tx_pre = make_reg_tx(ka, pub_a, *bls_a, *unbound_pop_a, 0, /*include_auth=*/false);
        BOOST_CHECK(PosCheckTxRecords(tx_pre, {Coin()}, /*height=*/9, params, st, reason, debug));
    }

    // 2. Post-activation (height 10 >= 10):
    // - Staker-bound PoP for pub_a succeeds for pub_a.
    // - Front-runner pub_b copying EITHER (bls_a, unbound_pop_a) OR (bls_a, bound_pop_for_a)
    //   under pub_b's own valid Schnorr SEQBLS statement MUST fail with "bad-stake-bls-pop"!
    const auto bound_pop_a = BlsProvePossessionForStaker(seed_a, pub_a);
    BOOST_REQUIRE(bound_pop_a.has_value());
    {
        PosRecordState st;
        std::string reason, debug;
        const CTransaction tx_valid = make_reg_tx(ka, pub_a, *bls_a, *bound_pop_a, 10, /*include_auth=*/true);
        BOOST_CHECK(PosCheckTxRecords(tx_valid, {Coin()}, /*height=*/10, params, st, reason, debug));
    }
    {
        PosRecordState st;
        std::string reason, debug;
        const CTransaction tx_frontrun_unbound = make_reg_tx(kb, pub_b, *bls_a, *unbound_pop_a, 1, /*include_auth=*/true);
        BOOST_CHECK(!PosCheckTxRecords(tx_frontrun_unbound, {Coin()}, /*height=*/10, params, st, reason, debug));
        BOOST_CHECK_EQUAL(reason, "bad-stake-bls-pop");

        const CTransaction tx_frontrun_stolen = make_reg_tx(kb, pub_b, *bls_a, *bound_pop_a, 11, /*include_auth=*/true);
        BOOST_CHECK(!PosCheckTxRecords(tx_frontrun_stolen, {Coin()}, /*height=*/10, params, st, reason, debug));
        BOOST_CHECK_EQUAL(reason, "bad-stake-bls-pop");
    }

    // 3. Reject-reason order parity: bad PoP -> "bad-stake-bls-conflict" -> "bad-stake-bls-duplicate".
    {
        const std::vector<unsigned char> seed_b = PosBlsSeedFromKey(kb);
        const std::vector<unsigned char> other_bls = *BlsDerivePubKey(seed_b);
        reg.SetBls(pub_a, other_bls); // triggers conflict on pub_a once PoP passes
        reg.SetBls(pub_b, *bls_a);    // triggers duplicate on bls_a once conflict passes
        PosRecordState st;
        std::string reason, debug;
        const std::vector<unsigned char> zero_pop(BLS_SIG_SIZE, 0);
        const CTransaction tx_bad_pop = make_reg_tx(ka, pub_a, *bls_a, zero_pop, 2, /*include_auth=*/true);
        BOOST_CHECK(!PosCheckTxRecords(tx_bad_pop, {Coin()}, /*height=*/10, params, st, reason, debug));
        BOOST_CHECK_EQUAL(reason, "bad-stake-bls-pop");

        // Valid staker-bound PoP hits "bad-stake-bls-conflict" next (before duplicate).
        const CTransaction tx_conflict = make_reg_tx(ka, pub_a, *bls_a, *bound_pop_a, 3, /*include_auth=*/true);
        BOOST_CHECK(!PosCheckTxRecords(tx_conflict, {Coin()}, /*height=*/10, params, st, reason, debug));
        BOOST_CHECK_EQUAL(reason, "bad-stake-bls-conflict");

        // Clear pub_a's config conflict while pub_a holds an unspent UTXO for bls_a rotated to other_bls;
        // pub_b (holding bls_a's secret key) trying to register bls_a hits "bad-stake-bls-duplicate"
        // until pub_a's older bls_a UTXO is actually spent.
        reg.Clear();
        reg.AddUtxoStake(pub_a, 1000, *bls_a, /*height=*/10);
        reg.AddUtxoStake(pub_a, 1000, other_bls, /*height=*/11);
        const auto bound_pop_a_for_b = BlsProvePossessionForStaker(seed_a, pub_b);
        BOOST_REQUIRE(bound_pop_a_for_b.has_value());
        const CTransaction tx_dup = make_reg_tx(kb, pub_b, *bls_a, *bound_pop_a_for_b, 4, /*include_auth=*/true);
        BOOST_CHECK(!PosCheckTxRecords(tx_dup, {Coin()}, /*height=*/12, params, st, reason, debug));
        BOOST_CHECK_EQUAL(reason, "bad-stake-bls-duplicate");

        // Once pub_a spends its older height-10 UTXO, pub_b may register bls_a.
        reg.SubUtxoStake(pub_a, 1000, /*height=*/10, /*carried_bls=*/true);
        BOOST_CHECK(PosCheckTxRecords(tx_dup, {Coin()}, /*height=*/13, params, st, reason, debug));
        reg.Clear();
    }
}

BOOST_FIXTURE_TEST_CASE(find_bls_key_owner_config_overlay_and_mixed_invalid_reject_precedence, TestingSetup)
{
    struct Guard {
        bool saved_pos{g_con_pos};
        bool saved_vrf{g_pos_vrf};
        bool saved_bls{g_pos_bls};
        bool saved_pub{g_pos_public_committee};
        int saved_comm{g_pos_committee_size};
        uint64_t saved_min{g_pos_min_stake};
        uint32_t saved_csv{g_pos_unbonding_period};
        int saved_hardening{g_pos_hardening_height};
        ~Guard()
        {
            StakeRegistry::GetInstance().Clear();
            g_con_pos = saved_pos;
            g_pos_vrf = saved_vrf;
            g_pos_bls = saved_bls;
            g_pos_public_committee = saved_pub;
            g_pos_committee_size = saved_comm;
            g_pos_min_stake = saved_min;
            g_pos_unbonding_period = saved_csv;
            g_pos_hardening_height = saved_hardening;
        }
    } guard;

    g_con_pos = true;
    g_pos_vrf = true;
    g_pos_bls = true;
    g_pos_public_committee = true;
    g_pos_committee_size = 5;
    g_pos_min_stake = 0;
    g_pos_unbonding_period = 10;
    g_pos_hardening_height = 1;

    StakeRegistry& reg = StakeRegistry::GetInstance();
    reg.Clear();

    // 1. FindBlsKeyOwner MUST still report a staker's older unspent UTXO BLS key even when
    // that staker ALSO has a different BLS key in the local config overlay (m_bls)!
    CKey ka, kb;
    ka.MakeNewKey(true);
    kb.MakeNewKey(true);
    const CPubKey pub_a = ka.GetPubKey();
    const CPubKey pub_b = kb.GetPubKey();

    const std::vector<unsigned char> seed_old = PosBlsSeedFromKey(ka);
    const std::vector<unsigned char> seed_cfg = PosBlsSeedFromKey(kb);
    const auto bls_old = BlsDerivePubKey(seed_old);
    const auto bls_cfg = BlsDerivePubKey(seed_cfg);
    BOOST_REQUIRE(bls_old.has_value() && bls_cfg.has_value() && *bls_old != *bls_cfg);

    reg.AddUtxoStake(pub_a, 1000, *bls_old, /*height=*/4);
    reg.SetBls(pub_a, *bls_cfg);
    BOOST_CHECK(reg.FindBlsKeyOwner(*bls_old, pub_b) == pub_a);
    BOOST_CHECK(!reg.FindBlsKeyOwner(*bls_old, pub_a).IsValid());

    Consensus::Params params = Params().GetConsensus();
    params.pos_stake_auth_height = 5;
    params.pos_hardening_height = 1;
    const auto bound_old_for_b = BlsProvePossessionForStaker(seed_old, pub_b);
    BOOST_REQUIRE(bound_old_for_b.has_value());
    {
        CMutableTransaction mtx;
        mtx.nVersion = 2;
        mtx.vin.emplace_back(COutPoint(uint256S("0xdd01"), 0));
        const CScript spk = BuildStakeScript(pub_b, 10, *bls_old, *bound_old_for_b);
        mtx.vout.emplace_back(params.pegged_asset, 1000, spk);
        std::vector<unsigned char> sig;
        BOOST_REQUIRE(PosSignStakeAuth(kb, params.hashGenesisBlock, spk, mtx.vin[0].prevout, 50, sig));
        mtx.vout.emplace_back(params.pegged_asset, 0, BuildStakeAuthScript(0, 50, sig));
        PosRecordState st;
        std::string reason, debug;
        BOOST_CHECK(!PosCheckTxRecords(CTransaction(mtx), {Coin()}, /*height=*/6, params, st, reason, debug));
        BOOST_CHECK_EQUAL(reason, "bad-stake-bls-duplicate");
    }

    // 2. Mixed-invalid output (uncompressed staking key + unauthorized/invalid BLS registration)
    // MUST produce identical reject reason ("bad-stake-uncompressed-key") in mempool and block checks!
    reg.Clear();
    reg.SetStake(pub_a, 5000);
    reg.SetBls(pub_a, *bls_old);

    CChainState& cs = m_node.chainman->ActiveChainstate();
    Consensus::Params& chain_cons = const_cast<Consensus::Params&>(cs.m_params.GetConsensus());
    const int saved_auth_h = chain_cons.pos_stake_auth_height;
    const int saved_hard_h = chain_cons.pos_hardening_height;
    const bool saved_no_retarget = chain_cons.fPowNoRetargeting;
    const CAsset saved_policy = ::policyAsset;
    chain_cons.pos_stake_auth_height = 1;
    chain_cons.pos_hardening_height = 1;
    chain_cons.fPowNoRetargeting = true;
    ::policyAsset = chain_cons.pegged_asset;

    COutPoint fund_op(InsecureRand256(), 0);
    {
        LOCK(cs_main);
        cs.CoinsTip().AddCoin(
            fund_op, Coin(CTxOut(chain_cons.pegged_asset, 10000, CScript() << OP_TRUE), /*nHeightIn=*/0, /*fCoinBaseIn=*/false), false);
    }
    struct RestoreChainCons {
        CChainState* chainstate;
        Consensus::Params* cons;
        int auth_h;
        int hard_h;
        bool no_retarget;
        CAsset pol;
        COutPoint op;
        ~RestoreChainCons()
        {
            {
                LOCK(cs_main);
                Coin spent;
                chainstate->CoinsTip().SpendCoin(op, &spent);
            }
            cons->pos_stake_auth_height = auth_h;
            cons->pos_hardening_height = hard_h;
            cons->fPowNoRetargeting = no_retarget;
            ::policyAsset = pol;
        }
    } restore_chain_cons{&cs, &chain_cons, saved_auth_h, saved_hard_h, saved_no_retarget, saved_policy, fund_op};

    CKey uncomp_key;
    uncomp_key.MakeNewKey(/*fCompressed=*/false);
    const CPubKey uncomp_pub = uncomp_key.GetPubKey();
    BOOST_REQUIRE(!uncomp_pub.IsCompressed());

    const std::vector<unsigned char> bogus_pop(BLS_SIG_SIZE, 0);
    const CScript mixed_bad_spk = BuildStakeScript(uncomp_pub, 10, *bls_cfg, bogus_pop);

    CMutableTransaction bad_mtx;
    bad_mtx.nVersion = 2;
    bad_mtx.vin.emplace_back(fund_op);
    bad_mtx.vout.emplace_back(chain_cons.pegged_asset, 9000, mixed_bad_spk);
    bad_mtx.vout.emplace_back(chain_cons.pegged_asset, 1000, CScript());
    const CTransactionRef bad_tx = MakeTransactionRef(std::move(bad_mtx));

    PosRecordState rec_st;
    std::string mempool_reason, mempool_debug;
    BOOST_CHECK(!PosCheckTxRecords(*bad_tx, {Coin(CTxOut(chain_cons.pegged_asset, 10000, CScript() << OP_TRUE), 0, false)},
                                   /*height=*/1, chain_cons, rec_st, mempool_reason, mempool_debug));
    BOOST_CHECK_EQUAL(mempool_reason, "bad-stake-uncompressed-key");

    CBlock blk;
    {
        LOCK(cs_main);
        CBlockIndex* tip = cs.m_chain.Tip();
        BOOST_REQUIRE(tip != nullptr);
        blk.nVersion = 0x20000000;
        blk.hashPrevBlock = tip->GetBlockHash();
        blk.nTime = tip->GetBlockTime() + 60;
        blk.nBits = tip->nBits;
        blk.proof.challenge = BuildPosBlsChallenge(pub_a);

        CMutableTransaction cb;
        cb.nVersion = 2;
        cb.vin.emplace_back(COutPoint(), CScript() << 1 << OP_0);
        cb.vout.emplace_back(chain_cons.pegged_asset, 1000, CScript() << OP_TRUE);
        blk.vtx.push_back(MakeTransactionRef(std::move(cb)));
        blk.vtx.push_back(bad_tx);

        BlockValidationState bstate;
        BOOST_CHECK(!TestBlockValidity(bstate, Params(), cs, blk, tip, /*fCheckPOW=*/false, /*fCheckMerkleRoot=*/false));
        BOOST_CHECK_EQUAL(bstate.GetRejectReason(), mempool_reason);
    }

    // 3. Two-output mixed-invalid transactions: BOTH output orderings MUST produce identical reject reasons
    // in mempool (PosCheckTxRecords) and block validation (CheckPosStakeRules / TestBlockValidity)!
    // Output A: compressed staking key + valid SEQBLS auth + bogus PoP -> "bad-stake-bls-pop".
    // Output B: uncompressed staking key (no BLS) -> "bad-stake-uncompressed-key".
    const CScript bad_pop_spk = BuildStakeScript(pub_b, 10, *bls_cfg, bogus_pop);
    const CScript uncomp_only_spk = BuildStakeScript(uncomp_pub, 10);

    auto check_two_output_parity = [&](bool pop_first, const std::string& expected_reason) {
        CMutableTransaction mtx;
        mtx.nVersion = 2;
        mtx.vin.emplace_back(fund_op);
        if (pop_first) {
            mtx.vout.emplace_back(chain_cons.pegged_asset, 4500, bad_pop_spk);
            mtx.vout.emplace_back(chain_cons.pegged_asset, 4500, uncomp_only_spk);
            std::vector<unsigned char> sig;
            BOOST_REQUIRE(PosSignStakeAuth(kb, chain_cons.hashGenesisBlock, bad_pop_spk, fund_op, 50, sig));
            mtx.vout.emplace_back(chain_cons.pegged_asset, 0, BuildStakeAuthScript(0, 50, sig));
        } else {
            mtx.vout.emplace_back(chain_cons.pegged_asset, 4500, uncomp_only_spk);
            mtx.vout.emplace_back(chain_cons.pegged_asset, 4500, bad_pop_spk);
            std::vector<unsigned char> sig;
            BOOST_REQUIRE(PosSignStakeAuth(kb, chain_cons.hashGenesisBlock, bad_pop_spk, fund_op, 50, sig));
            mtx.vout.emplace_back(chain_cons.pegged_asset, 0, BuildStakeAuthScript(1, 50, sig));
        }
        mtx.vout.emplace_back(chain_cons.pegged_asset, 1000, CScript());
        const CTransactionRef tx = MakeTransactionRef(std::move(mtx));

        PosRecordState st;
        std::string mp_reason, mp_debug;
        BOOST_CHECK(!PosCheckTxRecords(*tx, {Coin(CTxOut(chain_cons.pegged_asset, 10000, CScript() << OP_TRUE), 0, false)},
                                       /*height=*/1, chain_cons, st, mp_reason, mp_debug));
        BOOST_CHECK_EQUAL(mp_reason, expected_reason);

        CBlock b;
        LOCK(cs_main);
        CBlockIndex* tip = cs.m_chain.Tip();
        BOOST_REQUIRE(tip != nullptr);
        b.nVersion = 0x20000000;
        b.hashPrevBlock = tip->GetBlockHash();
        b.nTime = tip->GetBlockTime() + 60;
        b.nBits = tip->nBits;
        b.proof.challenge = BuildPosBlsChallenge(pub_a);

        CMutableTransaction cb;
        cb.nVersion = 2;
        cb.vin.emplace_back(COutPoint(), CScript() << 1 << OP_0);
        cb.vout.emplace_back(chain_cons.pegged_asset, 1000, CScript() << OP_TRUE);
        b.vtx.push_back(MakeTransactionRef(std::move(cb)));
        b.vtx.push_back(tx);

        BlockValidationState bst;
        BOOST_CHECK(!TestBlockValidity(bst, Params(), cs, b, tip, /*fCheckPOW=*/false, /*fCheckMerkleRoot=*/false));
        BOOST_CHECK_EQUAL(bst.GetRejectReason(), expected_reason);
        BOOST_CHECK_EQUAL(bst.GetRejectReason(), mp_reason);
    };

    check_two_output_parity(/*pop_first=*/true, "bad-stake-bls-pop");
    check_two_output_parity(/*pop_first=*/false, "bad-stake-uncompressed-key");
}

// Anyone can make a round output for a pool, stating terms of its own choosing
// for a few atoms. claimpoolrewards picks the bucket each round pays with
// PosPickRoundBucket, which never picks one that pays more than its round
// holds: such a round is left out, and the pool's real rounds are still taken
// and claimed. A claim that paid the forged round would be refused whole.
BOOST_AUTO_TEST_CASE(pos_claim_skips_a_round_that_cannot_pay)
{
    const int saved_v2 = g_pos_records_v2_height;
    const int saved_epoch = g_pos_split_epoch;
    g_pos_records_v2_height = 100;
    g_pos_split_epoch = 20;
    StakeRegistry& registry = StakeRegistry::GetInstance();
    registry.Clear();
    CKey pool_key, member_key;
    pool_key.MakeNewKey(true);
    member_key.MakeNewKey(true);
    const CPubKey pool = pool_key.GetPubKey(), member = member_key.GetPubKey();
    registry.AddUtxoStake(pool, 100, {}, /*height=*/10);
    registry.AddUtxoStake(member, 50, {}, /*height=*/10);
    registry.AddUtxoDelegation(RecordOut(1), member, pool, /*height=*/12);

    const CAsset asset(uint256S("24"));
    const auto make_round = [](int64_t distributable, const COutPoint& made_from) {
        PosRound r;
        r.epoch = 10;
        r.weight = 150;
        r.signer_weight = 100;
        r.distributable = distributable;
        r.buckets = 1;
        r.salt = PosRoundSalt({made_from});
        r.paid.assign(1, 0);
        return r;
    };
    const int64_t held = 10000000, forged_held = 1000;
    const PosRound real = make_round(held, COutPoint(uint256S("d1"), 0));
    const PosRound forged = make_round(MAX_MONEY, COutPoint(uint256S("d2"), 0));
    const COutPoint real_at(uint256S("c1"), 0), forged_at(uint256S("c2"), 0);
    const auto relays = [](int, int64_t) { return true; };

    // The real round: its one bucket pays both delegators, within what it holds.
    bool unpayable = true;
    const std::optional<PosRoundPick> real_pick = PosPickRoundBucket(pool, real, held, std::nullopt, relays, &unpayable);
    BOOST_REQUIRE(real_pick);
    BOOST_CHECK(!unpayable);
    BOOST_CHECK_EQUAL(real_pick->bucket, 0);
    BOOST_CHECK(real_pick->owed.count(pool) && real_pick->owed.count(member));
    BOOST_CHECK(real_pick->paid > 0 && real_pick->paid <= held);
    BOOST_CHECK(PosPickRoundBucket(pool, real, held, member, relays, &unpayable));
    BOOST_CHECK(!unpayable);

    // The forged round states MAX_MONEY and holds dust: left out, with or
    // without a target, and said to be.
    BOOST_CHECK(!PosPickRoundBucket(pool, forged, forged_held, std::nullopt, relays, &unpayable));
    BOOST_CHECK(unpayable);
    BOOST_CHECK(!PosPickRoundBucket(pool, forged, forged_held, member, relays, &unpayable));
    BOOST_CHECK(unpayable);
    // What it holds decides, not what it states: held in full, it pays.
    BOOST_CHECK(PosPickRoundBucket(pool, forged, MAX_MONEY, std::nullopt, relays, &unpayable));
    BOOST_CHECK(!unpayable);
    // A round whose stated weight is far below its delegators' (each share a
    // large multiple of what it states it distributes): left out too.
    PosRound wild = make_round(MAX_MONEY, COutPoint(uint256S("d3"), 0));
    wild.weight = 1;
    wild.signer_weight = 1;
    BOOST_CHECK(!PosPickRoundBucket(pool, wild, forged_held, std::nullopt, relays, &unpayable));
    BOOST_CHECK(unpayable);

    // What the claim is chosen from once the forged round is left out: the
    // real round, taken, with its asset paying the fee.
    std::vector<PosClaimRound> shapes;
    for (const auto& [round, in] : std::vector<std::pair<PosRound, int64_t>>{{forged, forged_held}, {real, held}}) {
        const auto pick = PosPickRoundBucket(pool, round, in, std::nullopt, relays);
        if (!pick) continue;
        PosClaimRound r;
        r.asset = asset;
        r.paid = pick->paid;
        r.inputs = 1;
        for (const auto& e : pick->owed) r.shared.emplace_back(asset, GetScriptForDestination(WitnessV0KeyHash(e.first.GetID())));
        r.shared.emplace_back(asset, BuildPotScript(pool)); // its only bucket paid: it closes
        shapes.push_back(std::move(r));
    }
    BOOST_REQUIRE_EQUAL(shapes.size(), 1U);
    const PosClaimSelection sel = PosSelectClaimRounds(shapes, {asset}, MAX_STANDARD_TX_WEIGHT, 50);
    BOOST_CHECK(sel.taken == std::vector<size_t>{0});
    BOOST_CHECK(sel.fee_asset && *sel.fee_asset == asset);

    // The claim of the real round is valid; the same claim also paying the
    // forged round is refused.
    const auto claim = [&](bool with_forged, std::string& reason) {
        CMutableTransaction tx;
        tx.nVersion = 2;
        std::vector<Coin> coins;
        tx.vin.emplace_back(real_at);
        coins.emplace_back(CTxOut(asset, held, BuildRoundScript(pool, real)), 150, false);
        std::map<CPubKey, int64_t> pay = real_pick->owed;
        if (with_forged) {
            tx.vin.emplace_back(forged_at);
            coins.emplace_back(CTxOut(asset, forged_held, BuildRoundScript(pool, forged)), 150, false);
            for (const auto& [controller, cut] : PosRoundBucketOwed(pool, forged, 0)) pay[controller] += cut;
        }
        for (const auto& [controller, cut] : pay) {
            tx.vout.emplace_back(asset, cut, GetScriptForDestination(WitnessV0KeyHash(controller.GetID())));
        }
        const int64_t fee = real_pick->paid / POS_SPLIT_WITHHOLD_RATIO;
        tx.vout.emplace_back(asset, held - real_pick->paid - fee, BuildPotScript(pool));
        tx.vout.emplace_back(asset, fee, CScript());
        return CheckPosPotClaim(CTransaction(tx), coins, /*spend_height=*/400, reason);
    };
    std::string reason;
    BOOST_CHECK_MESSAGE(claim(/*with_forged=*/false, reason), reason);
    reason.clear();
    BOOST_CHECK(!claim(/*with_forged=*/true, reason));
    BOOST_CHECK_MESSAGE(reason.find("more than its round holds") != std::string::npos, reason);

    registry.Clear();
    g_pos_records_v2_height = saved_v2;
    g_pos_split_epoch = saved_epoch;
}

BOOST_AUTO_TEST_SUITE_END()
