// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// SEQUENTIA: batching the anchor watcher's questions to the parent chain.
//
// Batching turns thousands of round trips into a handful, and it has exactly
// one way of being silently wrong: pairing an answer with the wrong question.
// A slow batch is a nuisance; a mismatched one judges an anchor by another
// anchor's verdict and then invalidates a block on the strength of it. So the
// matching is a pure function, and this file feeds it the orderings a daemon
// is ALLOWED to send -- which are not the ones it usually does.

#include <anchor.h>
#include <chainparamsbase.h>
#include <arith_uint256.h>
#include <mainchainrpc.h>
#include <tinyformat.h>
#include <util/system.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <limits>
#include <map>
#include <set>
#include <string>
#include <vector>

BOOST_FIXTURE_TEST_SUITE(anchor_batch_tests, BasicTestingSetup)

namespace {
//! A reply carrying nothing but its id, which is all the matcher looks at.
UniValue Reply(int id)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("result", NullUniValue);
    o.pushKV("error", NullUniValue);
    o.pushKV("id", id);
    return o;
}

//! What bitcoind returns for a block that IS on the best chain.
UniValue HeaderReply(int64_t height, int64_t confirmations)
{
    UniValue h(UniValue::VOBJ);
    h.pushKV("height", height);
    h.pushKV("confirmations", confirmations);
    UniValue o(UniValue::VOBJ);
    o.pushKV("result", h);
    o.pushKV("error", NullUniValue);
    return o;
}
}  // namespace

BOOST_AUTO_TEST_CASE(a_batch_reply_is_reordered_by_id)
{
    // In order: the easy case, and the one that would hide a position-based bug.
    {
        UniValue arr(UniValue::VARR);
        for (int i = 0; i < 4; ++i) arr.push_back(Reply(i));
        const auto out = MatchBatchReplies(arr, 4, "getblockheader");
        BOOST_REQUIRE_EQUAL(out.size(), 4U);
        for (int i = 0; i < 4; ++i) BOOST_CHECK_EQUAL(find_value(out[i], "id").get_int(), i);
    }

    // Backwards. A daemon may answer a batch in any order it likes, and this is
    // the case that separates matching from indexing.
    {
        UniValue arr(UniValue::VARR);
        for (int i = 3; i >= 0; --i) arr.push_back(Reply(i));
        const auto out = MatchBatchReplies(arr, 4, "getblockheader");
        BOOST_REQUIRE_EQUAL(out.size(), 4U);
        for (int i = 0; i < 4; ++i) BOOST_CHECK_EQUAL(find_value(out[i], "id").get_int(), i);
    }

    // Shuffled.
    {
        UniValue arr(UniValue::VARR);
        for (int i : {2, 0, 3, 1}) arr.push_back(Reply(i));
        const auto out = MatchBatchReplies(arr, 4, "getblockheader");
        for (int i = 0; i < 4; ++i) BOOST_CHECK_EQUAL(find_value(out[i], "id").get_int(), i);
    }
}

BOOST_AUTO_TEST_CASE(a_batch_reply_that_cannot_be_matched_is_refused)
{
    // Every one of these could otherwise leave a slot holding somebody else's
    // answer, or holding nothing while looking like an answer.
    UniValue dup(UniValue::VARR);
    dup.push_back(Reply(0));
    dup.push_back(Reply(0));
    BOOST_CHECK_THROW(MatchBatchReplies(dup, 2, "getblockheader"), std::runtime_error);

    UniValue oob(UniValue::VARR);
    oob.push_back(Reply(0));
    oob.push_back(Reply(9));
    BOOST_CHECK_THROW(MatchBatchReplies(oob, 2, "getblockheader"), std::runtime_error);

    UniValue negative(UniValue::VARR);
    negative.push_back(Reply(0));
    negative.push_back(Reply(-1));
    BOOST_CHECK_THROW(MatchBatchReplies(negative, 2, "getblockheader"), std::runtime_error);

    UniValue no_id(UniValue::VARR);
    no_id.push_back(Reply(0));
    UniValue bare(UniValue::VOBJ);
    bare.pushKV("result", NullUniValue);
    no_id.push_back(bare);
    BOOST_CHECK_THROW(MatchBatchReplies(no_id, 2, "getblockheader"), std::runtime_error);

    UniValue short_arr(UniValue::VARR);
    short_arr.push_back(Reply(0));
    BOOST_CHECK_THROW(MatchBatchReplies(short_arr, 2, "getblockheader"), std::runtime_error);

    UniValue not_an_array(UniValue::VOBJ);
    not_an_array.pushKV("result", NullUniValue);
    BOOST_CHECK_THROW(MatchBatchReplies(not_an_array, 1, "getblockheader"), std::runtime_error);

    UniValue not_objects(UniValue::VARR);
    not_objects.push_back("nope");
    BOOST_CHECK_THROW(MatchBatchReplies(not_objects, 1, "getblockheader"), std::runtime_error);
}

BOOST_AUTO_TEST_CASE(one_headers_reply_yields_one_verdict)
{
    // The batched and single-call paths share this, so it is the definition of
    // an anchor verdict rather than one path's opinion of it.
    BOOST_CHECK(InterpretAnchorHeaderReply(HeaderReply(800000, 6), 800000) == AnchorCheckResult::OK);

    // confirmations == -1 is bitcoind for "this block is not on the best
    // chain", which is precisely the reorganised-away anchor this whole
    // subsystem exists to catch.
    BOOST_CHECK(InterpretAnchorHeaderReply(HeaderReply(800000, -1), 800000) == AnchorCheckResult::STALE);
    BOOST_CHECK(InterpretAnchorHeaderReply(HeaderReply(800000, 0), 800000) == AnchorCheckResult::STALE);

    // On the best chain, but not where the anchor claimed it was.
    BOOST_CHECK(InterpretAnchorHeaderReply(HeaderReply(799999, 6), 800000) == AnchorCheckResult::HEIGHT_MISMATCH);

    // Off the active chain, or behind the daemon's tip, and not where the
    // anchor claimed it was: a block's height never changes, so the claim is
    // refused outright, never left to the reading of where the daemon stands
    // (STALE), whatever height it names.
    BOOST_CHECK(InterpretAnchorHeaderReply(HeaderReply(799999, -1), 800000) == AnchorCheckResult::HEIGHT_MISMATCH);
    BOOST_CHECK(InterpretAnchorHeaderReply(HeaderReply(799999, 0), 800000) == AnchorCheckResult::HEIGHT_MISMATCH);
    BOOST_CHECK(InterpretAnchorHeaderReply(HeaderReply(800000, -1), std::numeric_limits<uint32_t>::max()) ==
                AnchorCheckResult::HEIGHT_MISMATCH);
    // With no height in the reply: off the active chain is no verdict yet
    // (STALE here, which ClassifyOffActiveAnchor answers with NO_CONNECTION);
    // on it, the claim cannot be confirmed.
    for (const int64_t conf : {-1, 6}) {
        UniValue no_height(UniValue::VOBJ);
        UniValue hdr(UniValue::VOBJ);
        hdr.pushKV("confirmations", conf);
        no_height.pushKV("result", hdr);
        no_height.pushKV("error", NullUniValue);
        BOOST_CHECK(InterpretAnchorHeaderReply(no_height, 800000) ==
                    (conf < 1 ? AnchorCheckResult::STALE : AnchorCheckResult::HEIGHT_MISMATCH));
    }

    // The daemon has never heard of it.
    UniValue err(UniValue::VOBJ);
    UniValue e(UniValue::VOBJ);
    e.pushKV("code", -5);
    e.pushKV("message", "Block not found");
    err.pushKV("result", NullUniValue);
    err.pushKV("error", e);
    BOOST_CHECK(InterpretAnchorHeaderReply(err, 800000) == AnchorCheckResult::NOT_FOUND);

    // Any other error is the daemon failing to answer, not a verdict on the
    // block: RPC_IN_WARMUP while bitcoind restarts must never read as "this
    // anchor is off the chain", or the node turns on its own valid history.
    UniValue warmup(UniValue::VOBJ);
    UniValue w(UniValue::VOBJ);
    w.pushKV("code", -28);
    w.pushKV("message", "Loading block index...");
    warmup.pushKV("result", NullUniValue);
    warmup.pushKV("error", w);
    BOOST_CHECK(InterpretAnchorHeaderReply(warmup, 800000) == AnchorCheckResult::NO_CONNECTION);

    // A reply with no usable result is NOT quietly an OK, and not a verdict
    // either.
    UniValue empty(UniValue::VOBJ);
    empty.pushKV("result", NullUniValue);
    empty.pushKV("error", NullUniValue);
    BOOST_CHECK(InterpretAnchorHeaderReply(empty, 800000) == AnchorCheckResult::NO_CONNECTION);

    // Missing or non-numeric confirmations are malformed replies from the
    // daemon (indeterminate NO_CONNECTION), never a definitive STALE verdict
    // that tears down valid anchored history.
    UniValue no_conf(UniValue::VOBJ);
    UniValue h(UniValue::VOBJ);
    h.pushKV("height", (int64_t)800000);
    no_conf.pushKV("result", h);
    no_conf.pushKV("error", NullUniValue);
    BOOST_CHECK(InterpretAnchorHeaderReply(no_conf, 800000) == AnchorCheckResult::NO_CONNECTION);

    for (const UniValue& bad_conf : {UniValue("6"), UniValue(true), NullUniValue, UniValue(UniValue::VOBJ), UniValue(UniValue::VARR)}) {
        UniValue obj(UniValue::VOBJ);
        obj.pushKV("height", (int64_t)800000);
        obj.pushKV("confirmations", bad_conf);
        UniValue rep(UniValue::VOBJ);
        rep.pushKV("result", obj);
        rep.pushKV("error", NullUniValue);
        BOOST_CHECK(InterpretAnchorHeaderReply(rep, 800000) == AnchorCheckResult::NO_CONNECTION);
    }
}

BOOST_AUTO_TEST_CASE(an_answer_asked_before_a_parent_move_is_not_cached_after_it)
{
    // An OK the daemon gave just before Bitcoin reorganized, arriving after
    // the watcher dropped the caches for that reorganization, would otherwise
    // be kept as current until the next reorganization at or below it.
    const uint256 anchor = uint256S("aa");
    BOOST_CHECK(CacheAnchorOkForTesting(800000, anchor, [] {}));
    BOOST_CHECK(!CacheAnchorOkForTesting(800000, anchor, [] { DropAnchorCachesForTesting(799990); }));
    BOOST_CHECK(!CacheAnchorOkForTesting(800000, anchor, [] { DropAnchorCachesForTesting(-1); }));
    // Asked after the drop: kept.
    DropAnchorCachesForTesting(799990);
    BOOST_CHECK(CacheAnchorOkForTesting(800000, anchor, [] {}));
}

BOOST_AUTO_TEST_CASE(anchor_standing_reply_distinguishes_standing_stale_and_unknown)
{
    const uint256 hash = uint256S("000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f");
    const auto make_reply = [&](const std::string& h_str, int64_t height, const UniValue& conf) {
        UniValue obj(UniValue::VOBJ);
        obj.pushKV("hash", h_str);
        obj.pushKV("height", height);
        if (!conf.isNull()) obj.pushKV("confirmations", conf);
        UniValue rep(UniValue::VOBJ);
        rep.pushKV("result", obj);
        rep.pushKV("error", NullUniValue);
        return rep;
    };

    // Standing: matching hash and height, confirmations >= 1.
    BOOST_CHECK(InterpretAnchorStandingReply(make_reply(hash.GetHex(), 500, 1), 500, hash, 505) == AnchorStanding::Standing);
    BOOST_CHECK(InterpretAnchorStandingReply(make_reply(hash.GetHex(), 500, 6), 500, hash, -1) == AnchorStanding::Standing);

    // Stale: matching hash and height with confirmations < 1, or -5 on a synced daemon past height.
    BOOST_CHECK(InterpretAnchorStandingReply(make_reply(hash.GetHex(), 500, -1), 500, hash, 505) == AnchorStanding::Stale);
    BOOST_CHECK(InterpretAnchorStandingReply(make_reply(hash.GetHex(), 500, 0), 500, hash, 505) == AnchorStanding::Stale);

    UniValue not_found(UniValue::VOBJ);
    UniValue nf_err(UniValue::VOBJ);
    nf_err.pushKV("code", -5);
    nf_err.pushKV("message", "Block not found");
    not_found.pushKV("result", NullUniValue);
    not_found.pushKV("error", nf_err);
    BOOST_CHECK(InterpretAnchorStandingReply(not_found, 500, hash, 500) == AnchorStanding::Stale);
    BOOST_CHECK(InterpretAnchorStandingReply(not_found, 500, hash, 600) == AnchorStanding::Stale);
    // Lagging or syncing daemon cannot declare an unseen block above its tip stale.
    BOOST_CHECK(InterpretAnchorStandingReply(not_found, 500, hash, 499) == AnchorStanding::Unknown);
    BOOST_CHECK(InterpretAnchorStandingReply(not_found, 500, hash, -1) == AnchorStanding::Unknown);

    // Warmup, missing/non-numeric confirmations, and mismatched hash/height are all Unknown.
    UniValue warmup(UniValue::VOBJ);
    UniValue w_err(UniValue::VOBJ);
    w_err.pushKV("code", -28);
    w_err.pushKV("message", "Loading block index...");
    warmup.pushKV("result", NullUniValue);
    warmup.pushKV("error", w_err);
    BOOST_CHECK(InterpretAnchorStandingReply(warmup, 500, hash, 600) == AnchorStanding::Unknown);

    BOOST_CHECK(InterpretAnchorStandingReply(make_reply(hash.GetHex(), 500, NullUniValue), 500, hash, 600) == AnchorStanding::Unknown);
    BOOST_CHECK(InterpretAnchorStandingReply(make_reply(hash.GetHex(), 500, UniValue("1")), 500, hash, 600) == AnchorStanding::Unknown);
    BOOST_CHECK(InterpretAnchorStandingReply(make_reply(hash.GetHex(), 499, 3), 500, hash, 600) == AnchorStanding::Unknown);
    BOOST_CHECK(InterpretAnchorStandingReply(make_reply(uint256S("bb").GetHex(), 500, 3), 500, hash, 600) == AnchorStanding::Unknown);
}

// The reconciliation's two test-only options start a node only on regtest and
// custom chains: the release delay sleeps the anchor watcher, and a real chain
// must never run without it. This is the check init makes before reading them.
BOOST_AUTO_TEST_CASE(reconcile_test_options_refused_on_real_chains)
{
    for (const char* option : {"-posreconcilestepsperpoll", "-posreconcilereleasedelayms"}) {
        ArgsManager args;
        args.ForceSetArg(option, "1");
        for (const std::string& chain : {CBaseChainParams::TESTNET, CBaseChainParams::SEQUENTIA, CBaseChainParams::MAIN,
                                         CBaseChainParams::SIGNET, CBaseChainParams::LIQUID1, CBaseChainParams::LIQUID1TEST,
                                         CBaseChainParams::LIQUIDTESTNET}) {
            const auto refused = PosReconcileTestOptionsRefused(args, chain);
            BOOST_REQUIRE(refused);
            BOOST_CHECK(refused->find(option) != std::string::npos);
        }
        for (const std::string chain : {"regtest", "elementsregtest", "anyothercustomchain"}) {
            BOOST_CHECK(!PosReconcileTestOptionsRefused(args, chain));
        }
    }
    // Unset, every chain starts.
    ArgsManager none;
    BOOST_CHECK(!PosReconcileTestOptionsRefused(none, CBaseChainParams::TESTNET));
    BOOST_CHECK(!PosReconcileTestOptionsRefused(none, CBaseChainParams::SEQUENTIA));
}

namespace {
UniValue Tip(const std::string& hash, int height, int branchlen, const std::string& status)
{
    UniValue o(UniValue::VOBJ);
    o.pushKV("height", height);
    o.pushKV("hash", hash);
    o.pushKV("branchlen", branchlen);
    o.pushKV("status", status);
    return o;
}
const std::string H_A2 = std::string(63, '0') + "1"; // the active tip
const std::string H_B1 = std::string(63, '0') + "2"; // a branch forking at 99
const std::string H_B2 = std::string(63, '0') + "3"; // B1 extended by one block
const std::string H_C = std::string(63, '0') + "4";  // an old fork at 50
} // namespace

BOOST_AUTO_TEST_CASE(chain_tips_parse_only_whole_replies)
{
    UniValue arr(UniValue::VARR);
    arr.push_back(Tip(H_A2, 101, 0, "active"));
    arr.push_back(Tip(H_B1, 100, 1, "valid-fork"));
    MainchainChainTips tips;
    BOOST_CHECK(ParseMainchainChainTips(arr, tips));
    BOOST_CHECK_EQUAL(tips.size(), 2U);
    BOOST_CHECK_EQUAL(tips[uint256S(H_B1)].height - tips[uint256S(H_B1)].branchlen, 99);

    // One unreadable tip makes the whole reply unreadable: a branch that cannot
    // be judged must not be passed over as if it were not there.
    MainchainChainTips untouched;
    UniValue bad = arr;
    bad.push_back(Tip("zz", 100, 1, "valid-fork"));
    BOOST_CHECK(!ParseMainchainChainTips(bad, untouched));
    BOOST_CHECK(untouched.empty());
    UniValue too_long(UniValue::VARR);
    too_long.push_back(Tip(H_B1, 5, 6, "valid-fork"));
    BOOST_CHECK(!ParseMainchainChainTips(too_long, untouched));
    UniValue no_status(UniValue::VARR);
    UniValue o(UniValue::VOBJ);
    o.pushKV("height", 100);
    o.pushKV("hash", H_B1);
    o.pushKV("branchlen", 1);
    no_status.push_back(o);
    BOOST_CHECK(!ParseMainchainChainTips(no_status, untouched));
    BOOST_CHECK(!ParseMainchainChainTips(UniValue(UniValue::VOBJ), untouched));
    BOOST_CHECK(untouched.empty());
}

BOOST_AUTO_TEST_CASE(a_branch_the_daemon_may_have_stood_on_is_evidence_and_a_mere_fork_is_not)
{
    // The old tip has chainwork 100. Tips never connected are judged by theirs.
    const std::optional<arith_uint256> old_work = arith_uint256(100);
    std::map<uint256, arith_uint256> work;
    std::set<uint256> asked;
    const auto work_of = [&](const uint256& h) -> std::optional<arith_uint256> {
        asked.insert(h);
        const auto it = work.find(h);
        if (it == work.end()) return std::nullopt;
        return it->second;
    };

    MainchainChainTips before;
    before[uint256S(H_A2)] = {100, 0, "active"};
    before[uint256S(H_C)] = {60, 10, "valid-fork"};

    // Nothing new: the old fork at 50 was there already, and the active tip
    // moved on (that move is the tip comparison's to judge).
    MainchainChainTips same = before;
    same[uint256S(H_A2)] = {101, 0, "active"};
    ChangedBranches c = ClassifyChangedBranches(before, same, old_work, work_of);
    BOOST_CHECK(!c.recheck_above && !c.moved_below);

    // A branch the daemon stood on and left: re-check above its fork, and it
    // is evidence that Bitcoin moved off something.
    MainchainChainTips flipped = same;
    flipped[uint256S(H_B1)] = {100, 1, "valid-fork"};
    c = ClassifyChangedBranches(before, flipped, old_work, work_of);
    BOOST_CHECK_EQUAL(c.recheck_above.value_or(-2), 99);
    BOOST_CHECK_EQUAL(c.moved_below.value_or(-2), 99);

    // A tip already there whose status changed: an old branch revisited.
    MainchainChainTips revisited = same;
    revisited[uint256S(H_C)] = {60, 10, "invalid"};
    c = ClassifyChangedBranches(before, revisited, old_work, work_of);
    BOOST_CHECK_EQUAL(c.recheck_above.value_or(-2), 50);
    BOOST_CHECK_EQUAL(c.moved_below.value_or(-2), 50);

    // The same branch grown by a block never connected, with more work than
    // the old tip: evidence, whether its tip is new or was there already (the
    // daemon held its last block as a header before the branch went active).
    for (const char* status : {"valid-headers", "headers-only"}) {
        work[uint256S(H_B2)] = arith_uint256(150);
        MainchainChainTips grown = same;
        grown[uint256S(H_B2)] = {101, 2, status};
        c = ClassifyChangedBranches(before, grown, old_work, work_of);
        BOOST_CHECK_EQUAL(c.recheck_above.value_or(-2), 99);
        BOOST_CHECK_EQUAL(c.moved_below.value_or(-2), 99);
        MainchainChainTips held_before = before;
        held_before[uint256S(H_B2)] = {101, 2, status};
        c = ClassifyChangedBranches(held_before, grown, old_work, work_of);
        BOOST_CHECK_EQUAL(c.recheck_above.value_or(-2), 99);
        BOOST_CHECK_EQUAL(c.moved_below.value_or(-2), 99);
    }

    // A header-only fork with no more work than the old tip: nobody's best
    // chain was there. New, it is asked about again and is no evidence; seen
    // before, it is nothing at all.
    work[uint256S(H_B2)] = arith_uint256(100);
    MainchainChainTips light = same;
    light[uint256S(H_B2)] = {101, 2, "headers-only"};
    c = ClassifyChangedBranches(before, light, old_work, work_of);
    BOOST_CHECK_EQUAL(c.recheck_above.value_or(-2), 99);
    BOOST_CHECK(!c.moved_below);
    MainchainChainTips light_before = before;
    light_before[uint256S(H_B2)] = {101, 2, "headers-only"};
    c = ClassifyChangedBranches(light_before, light, old_work, work_of);
    BOOST_CHECK(!c.recheck_above && !c.moved_below);

    // An unknown chainwork, the tip's or the old tip's, counts as more.
    work.erase(uint256S(H_B2));
    c = ClassifyChangedBranches(light_before, light, old_work, work_of);
    BOOST_CHECK_EQUAL(c.moved_below.value_or(-2), 99);
    work[uint256S(H_B2)] = arith_uint256(1);
    c = ClassifyChangedBranches(light_before, light, std::nullopt, work_of);
    BOOST_CHECK_EQUAL(c.moved_below.value_or(-2), 99);

    // The lowest of several.
    MainchainChainTips both = flipped;
    both[uint256S(H_C)] = {60, 10, "invalid"};
    c = ClassifyChangedBranches(before, both, old_work, work_of);
    BOOST_CHECK_EQUAL(c.recheck_above.value_or(-2), 50);
    BOOST_CHECK_EQUAL(c.moved_below.value_or(-2), 50);

    // An invalid tip with no more work than the old tip proves no move: a
    // block with valid proof of work and a bad body is marked failed without
    // ever being connected. It is asked about again, and voids nothing; with
    // more work it is evidence.
    work[uint256S(H_C)] = arith_uint256(100);
    c = ClassifyChangedBranches(before, revisited, old_work, work_of);
    BOOST_CHECK_EQUAL(c.recheck_above.value_or(-2), 50);
    BOOST_CHECK(!c.moved_below);
    work[uint256S(H_C)] = arith_uint256(101);
    c = ClassifyChangedBranches(before, revisited, old_work, work_of);
    BOOST_CHECK_EQUAL(c.moved_below.value_or(-2), 50);

    // A tip alone above the fork (branchlen 1) that was never connected, or
    // that failed, leaves nothing of its branch that was ever the daemon's
    // tip: it is asked about again when new, and is never evidence, however
    // much work it carries; its chainwork is not even asked.
    const std::string H_S = std::string(63, '0') + "5";
    work[uint256S(H_S)] = arith_uint256(1000);
    for (const char* status : {"headers-only", "valid-headers", "invalid"}) {
        MainchainChainTips lone = same;
        lone[uint256S(H_S)] = {101, 1, status};
        asked.clear();
        c = ClassifyChangedBranches(before, lone, old_work, work_of);
        BOOST_CHECK_EQUAL(c.recheck_above.value_or(-2), 100);
        BOOST_CHECK(!c.moved_below);
        BOOST_CHECK(!asked.count(uint256S(H_S)));
        MainchainChainTips lone_before = before;
        lone_before[uint256S(H_S)] = {101, 1, status};
        c = ClassifyChangedBranches(lone_before, lone, old_work, work_of);
        BOOST_CHECK(!c.recheck_above && !c.moved_below);
    }
    asked.clear();
    c = ClassifyChangedBranches(before, revisited, old_work, work_of);

    // Chainwork is asked of tips never connected and of new invalid ones only,
    // and the active tip is never a branch, whatever it was before.
    BOOST_CHECK(!asked.count(uint256S(H_B1)) && asked.count(uint256S(H_C)));
    MainchainChainTips was_fork;
    was_fork[uint256S(H_C)] = {60, 10, "valid-fork"};
    MainchainChainTips returned;
    returned[uint256S(H_C)] = {60, 0, "active"};
    c = ClassifyChangedBranches(was_fork, returned, old_work, work_of);
    BOOST_CHECK(!c.recheck_above && !c.moved_below);
}

namespace {
//! A parent chain for ClassifyOffActiveAnchor: blocks by hash, each with its
//! height, its parent and its chainwork (one unit per block), as a daemon
//! holding all of their headers would describe them.
struct FakeParentChain {
    struct Block {
        int64_t height;
        uint256 prev;
    };
    std::map<uint256, Block> blocks;
    int parent_reads{0};

    uint256 Add(const std::string& name, int64_t height, const uint256& prev)
    {
        const uint256 hash = Hash(name);
        blocks[hash] = Block{height, prev};
        return hash;
    }
    //! The getblockheader result for `hash`, for a block off the active chain.
    UniValue Header(const uint256& hash, bool with_work = true) const
    {
        const Block& b = blocks.at(hash);
        UniValue h(UniValue::VOBJ);
        h.pushKV("height", b.height);
        h.pushKV("confirmations", -1);
        if (!b.prev.IsNull()) h.pushKV("previousblockhash", b.prev.GetHex());
        if (with_work) h.pushKV("chainwork", ArithToUint256(Work(hash)).GetHex());
        return h;
    }
    arith_uint256 Work(const uint256& hash) const { return arith_uint256((uint64_t)blocks.at(hash).height + 1); }
    std::function<std::optional<uint256>(const uint256&)> ParentOf()
    {
        return [this](const uint256& hash) -> std::optional<uint256> {
            ++parent_reads;
            auto it = blocks.find(hash);
            if (it == blocks.end()) return std::nullopt;
            return it->second.prev;
        };
    }
    static uint256 Hash(const std::string& name)
    {
        uint256 h;
        std::copy(name.begin(), name.end(), h.begin());
        return h;
    }
};
} // namespace

// A daemon whose headers run ahead of its blocks (its initial download,
// -reindex-chainstate, a block it is still fetching) puts every block above its
// active tip at confirmations -1. On the active tip's own branch that is no
// verdict: never STALE, and never cached. A branch the active chain left is
// STALE however low the daemon stands.
BOOST_AUTO_TEST_CASE(an_anchor_above_a_daemon_that_is_behind_is_not_stale)
{
    FakeParentChain chain;
    // The active chain a0..a7, with the daemon's blocks up to a7, and headers
    // a8..a10 on the same branch it has not connected yet.
    std::vector<uint256> a{chain.Add("a0", 0, uint256())};
    for (int h = 1; h <= 10; ++h) a.push_back(chain.Add(strprintf("a%d", h), h, a.back()));
    const int64_t active_height = 7;
    const uint256 active_tip = a[7];
    const arith_uint256 active_work = chain.Work(active_tip);
    // A branch leaving the active chain above a5: b6..b10.
    std::vector<uint256> b{a[5]};
    for (int h = 6; h <= 10; ++h) b.push_back(chain.Add(strprintf("b%d", h), h, b.back()));
    // b10 = b[5], b8 = b[3].

    const auto classify = [&](const uint256& anchor, bool with_work = true) {
        return ClassifyOffActiveAnchor(chain.Header(anchor, with_work), active_height, active_tip, active_work,
                                       chain.ParentOf());
    };

    // Behind on the same branch: no verdict, however many blocks behind
    // (within the walk), with or without chainwork in the reply.
    BOOST_CHECK(classify(a[8]) == AnchorCheckResult::NO_CONNECTION);
    BOOST_CHECK(classify(a[10]) == AnchorCheckResult::NO_CONNECTION);
    BOOST_CHECK(classify(a[10], /*with_work=*/false) == AnchorCheckResult::NO_CONNECTION);
    // One block ahead needs no read beyond the reply itself.
    chain.parent_reads = 0;
    BOOST_CHECK(classify(a[8]) == AnchorCheckResult::NO_CONNECTION);
    BOOST_CHECK_EQUAL(chain.parent_reads, 0);
    // A walk reads each ancestor down to the active height once.
    chain.parent_reads = 0;
    BOOST_CHECK(classify(a[10]) == AnchorCheckResult::NO_CONNECTION);
    BOOST_CHECK_EQUAL(chain.parent_reads, 2);

    // A branch the active chain left below its tip, above the daemon's
    // height and with more work than its tip: STALE, by the walk.
    BOOST_CHECK(chain.Work(b[5]) > active_work);
    BOOST_CHECK(classify(b[5]) == AnchorCheckResult::STALE);
    BOOST_CHECK(classify(b[5], /*with_work=*/false) == AnchorCheckResult::STALE);
    BOOST_CHECK(classify(b[3]) == AnchorCheckResult::STALE);

    // The daemon on a shorter chain with more work than the anchor's branch
    // (here a tip whose work outweighs b10): STALE straight from the
    // chainwork, with no walk.
    chain.parent_reads = 0;
    BOOST_CHECK(ClassifyOffActiveAnchor(chain.Header(b[5]), active_height, active_tip, arith_uint256{chain.Work(b[5]) + 1},
                                        chain.ParentOf()) == AnchorCheckResult::STALE);
    BOOST_CHECK_EQUAL(chain.parent_reads, 0);

    // At or below the daemon's active height, off its active chain: STALE.
    BOOST_CHECK(classify(b[1]) == AnchorCheckResult::STALE);                       // b6, above a5
    BOOST_CHECK(ClassifyOffActiveAnchor(chain.Header(b[2]), active_height, active_tip, active_work,
                                        chain.ParentOf()) == AnchorCheckResult::STALE); // b7, at the tip's height

    // No answer is no verdict: the daemon's active chain unknown, an ancestor
    // that cannot be read, or an anchor too far above the daemon to walk.
    BOOST_CHECK(ClassifyOffActiveAnchor(chain.Header(a[10]), -1, uint256(), std::nullopt, chain.ParentOf()) ==
                AnchorCheckResult::NO_CONNECTION);
    BOOST_CHECK(ClassifyOffActiveAnchor(chain.Header(b[5]), -1, uint256(), std::nullopt, chain.ParentOf()) ==
                AnchorCheckResult::NO_CONNECTION);
    const auto unknown = [](const uint256&) -> std::optional<uint256> { return std::nullopt; };
    BOOST_CHECK(ClassifyOffActiveAnchor(chain.Header(b[5]), active_height, active_tip, active_work, unknown) ==
                AnchorCheckResult::NO_CONNECTION);
    UniValue far_header = chain.Header(a[10]);
    far_header.pushKV("height", (int64_t)active_height + ANCHOR_BEHIND_WALK_MAX + 1);
    chain.parent_reads = 0;
    BOOST_CHECK(ClassifyOffActiveAnchor(far_header, active_height, active_tip, active_work, chain.ParentOf()) ==
                AnchorCheckResult::NO_CONNECTION);
    BOOST_CHECK_EQUAL(chain.parent_reads, 0);

    // Whatever the classifier says no verdict to is never cached as one; what
    // it calls STALE is.
    DropAnchorCachesForTesting(-1);
    BOOST_CHECK_EQUAL(CacheAnchorVerdictForTesting(10, a[10], classify(a[10])), 0U);
    BOOST_CHECK_EQUAL(CacheAnchorVerdictForTesting(10, b[5], classify(b[5])), 1U);
    DropAnchorCachesForTesting(-1);
}

// Peers choose the anchors a node records verdicts on, so the record of
// anchors off the parent chain's best chain has a ceiling: one entry more than
// it holds drops the oldest. Dropping the anchors above a height keeps the
// rest, in the order they came.
BOOST_AUTO_TEST_CASE(the_stale_anchor_cache_is_bounded)
{
    {
        BoundedAnchorSet set(3);
        const auto anchor = [](uint32_t h) { return std::make_pair(h, uint256S(strprintf("%x", h + 1))); };
        set.insert(anchor(50));
        set.insert(anchor(10));
        set.insert(anchor(30));
        BOOST_CHECK_EQUAL(set.size(), 3U);
        set.insert(anchor(10)); // already there: nothing changes, not even its age
        BOOST_CHECK_EQUAL(set.size(), 3U);
        set.insert(anchor(20)); // the oldest (50) goes
        BOOST_CHECK_EQUAL(set.size(), 3U);
        BOOST_CHECK(!set.count(anchor(50)));
        BOOST_CHECK(set.count(anchor(10)) && set.count(anchor(30)) && set.count(anchor(20)));
        // The anchors at or above height 25 go, whatever their age.
        set.EraseFrom({25, uint256()});
        BOOST_CHECK_EQUAL(set.size(), 2U);
        BOOST_CHECK(!set.count(anchor(30)));
        // What is left keeps its order: 10 then 20, so 10 goes next.
        set.insert(anchor(40));
        set.insert(anchor(60));
        BOOST_CHECK(!set.count(anchor(10)));
        BOOST_CHECK(set.count(anchor(20)) && set.count(anchor(40)) && set.count(anchor(60)));
        BOOST_CHECK(set.Anchors() == (std::set<BoundedAnchorSet::Anchor>{anchor(20), anchor(40), anchor(60)}));
        set.clear();
        BOOST_CHECK(set.empty());
        set.assign({anchor(1), anchor(2), anchor(3), anchor(4)});
        BOOST_CHECK_EQUAL(set.size(), 3U);
    }

    // The node's own cache, filled past its ceiling.
    DropAnchorCachesForTesting(-1);
    size_t size = 0;
    for (uint32_t i = 0; i < ANCHOR_STALE_CACHE_MAX + 100; ++i) {
        size = CacheAnchorVerdictForTesting(900000 + i, uint256S(strprintf("%x", i + 1)), AnchorCheckResult::STALE);
        BOOST_REQUIRE(size <= ANCHOR_STALE_CACHE_MAX);
    }
    BOOST_CHECK_EQUAL(size, ANCHOR_STALE_CACHE_MAX);
    // HEIGHT_MISMATCH is kept apart, under a ceiling of its own; NO_CONNECTION
    // and NOT_FOUND never.
    BOOST_CHECK_EQUAL(CacheAnchorVerdictForTesting(1, uint256S("ff01"), AnchorCheckResult::HEIGHT_MISMATCH), ANCHOR_STALE_CACHE_MAX + 1);
    for (uint32_t i = 0; i < ANCHOR_STALE_CACHE_MAX + 100; ++i) {
        size = CacheAnchorVerdictForTesting(800000 + i, uint256S(strprintf("%x", i + 1)), AnchorCheckResult::HEIGHT_MISMATCH);
        BOOST_REQUIRE(size <= 2 * ANCHOR_STALE_CACHE_MAX);
    }
    BOOST_CHECK_EQUAL(size, 2 * ANCHOR_STALE_CACHE_MAX);
    DropAnchorCachesForTesting(-1);
    BOOST_CHECK_EQUAL(CacheAnchorVerdictForTesting(1, uint256S("ff02"), AnchorCheckResult::NO_CONNECTION), 0U);
    BOOST_CHECK_EQUAL(CacheAnchorVerdictForTesting(1, uint256S("ff03"), AnchorCheckResult::NOT_FOUND), 0U);
    BOOST_CHECK_EQUAL(CacheAnchorVerdictForTesting(1, uint256S("ff04"), AnchorCheckResult::HEIGHT_MISMATCH), 1U);
    DropAnchorCachesForTesting(-1);
}

BOOST_AUTO_TEST_SUITE_END()
