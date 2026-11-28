// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pos_signing_record.h>

#include <pos.h>
#include <pos_producer.h>

#include <chain.h>
#include <fs.h>
#include <random.h>
#include <test/util/setup_common.h>
#include <validation.h>
#include <util/system.h>

#include <boost/test/unit_test.hpp>

#include <chrono>
#include <cstdio>
#include <map>
#include <set>

namespace {

PosSigningEntry Entry(PosSignKind kind, int height, unsigned char tag, size_t inputs)
{
    PosSigningEntry e;
    e.kind = (uint8_t)kind;
    e.block_hash = uint256(std::vector<unsigned char>(32, tag));
    e.height = height;
    e.anchor_height = 100 + height;
    e.time = 1;
    for (size_t i = 0; i < inputs; ++i) e.spends.emplace_back(COutPoint(uint256(std::vector<unsigned char>(32, tag + 1)), i), uint256());
    return e;
}

fs::path RecordFile() { return gArgs.GetDataDirNet() / "possigned.dat"; }

const uint256 GENESIS{std::vector<unsigned char>(32, 0xee)};

uint256 Hash32(unsigned char tag) { return uint256(std::vector<unsigned char>(32, tag)); }

//! A verified full certificate for block `tag` at `height`, anchored at `anchor_tag`.
void Certify(unsigned char tag, int height, unsigned char anchor_tag, uint32_t anchor_height, PosCertRoute route,
             const uint256& parent = uint256())
{
    PosSigningNoteCertificate(PosCertifiedBlock{Hash32(tag), height, parent, anchor_height, Hash32(anchor_tag)}, route);
}

size_t EntriesFor(const uint256& hash)
{
    size_t n = 0;
    for (const PosSigningEntry& e : PosSigningRecordEntries()) n += e.block_hash == hash;
    return n;
}

void AppendBytes(const std::vector<unsigned char>& bytes)
{
    FILE* f = fsbridge::fopen(RecordFile(), "ab");
    BOOST_REQUIRE(f);
    BOOST_REQUIRE_EQUAL(fwrite(bytes.data(), 1, bytes.size(), f), bytes.size());
    fclose(f);
}

void FlipByteFromEnd(long back)
{
    FILE* f = fsbridge::fopen(RecordFile(), "r+b");
    BOOST_REQUIRE(f);
    BOOST_REQUIRE_EQUAL(fseek(f, -back, SEEK_END), 0);
    const int c = fgetc(f);
    BOOST_REQUIRE_EQUAL(fseek(f, -back, SEEK_END), 0);
    fputc(c ^ 0x01, f);
    fclose(f);
}

//! A fresh, empty record for GENESIS.
void Fresh()
{
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
    std::string error;
    BOOST_REQUIRE(PosSigningRecordLoad(GENESIS, error));
}

//! Restart: forget memory, load the file again.
bool Reload(std::string& error)
{
    PosSigningRecordResetForTesting();
    return PosSigningRecordLoad(GENESIS, error);
}

std::string StateOf(const uint256& hash)
{
    for (const PosSigningHeld& h : PosSigningHeldBlocks()) {
        if (h.hash == hash) return h.state;
    }
    return "absent";
}

//! Anchors judged by the test: the anchor hash's first byte names the verdict.
std::map<uint256, PosAnchorStanding> g_verdicts;
//! The block index as the test sets it: a block not named stands as its
//! parent does, and a block whose parent is not named either is unknown.
std::map<uint256, PosIndexStanding> g_index;
//! The anchor the anchor watcher's mark names, for an ORPHANED block in g_index.
std::map<uint256, std::pair<uint32_t, uint256>> g_marks;
//! ORPHANED blocks with a failed run below them that the watcher did not make.
std::set<uint256> g_also_failed;
//! Failure marks cleared on the node (PosIndexState::revivals).
uint64_t g_revivals{0};

//! Bitcoin's block tree as the test sets it: (block, height) -> its ancestor
//! at that height. A pair not named is on another branch.
std::map<std::pair<uint256, uint32_t>, uint256> g_ancestors;
//! The daemon gives no answer on ancestry.
bool g_ancestor_silent{false};
//! Bitcoin blocks whose header the daemon never received: their own ancestry has no answer.
std::set<uint256> g_no_header;

//! How many times the anchor judge was asked, and every anchor it was asked
//! about, in order (one entry per anchor per call).
size_t g_judge_calls{0};
std::vector<std::pair<uint32_t, uint256>> g_asked;

//! An anchor judge as the node's: asked once per check about a list of
//! anchors, it answers one verdict each, here from `f`; nothing when `f`
//! answers nothing (a node that does not watch Bitcoin).
PosAnchorJudge PerAnchor(std::function<std::optional<PosAnchorStanding>(uint32_t, const uint256&)> f)
{
    return [f](const std::vector<std::pair<uint32_t, uint256>>& anchors) -> std::optional<std::vector<PosAnchorStanding>> {
        ++g_judge_calls;
        g_asked.insert(g_asked.end(), anchors.begin(), anchors.end());
        std::vector<PosAnchorStanding> out;
        for (const auto& [height, anchor] : anchors) {
            const std::optional<PosAnchorStanding> v = f(height, anchor);
            if (!v) return std::nullopt;
            out.push_back(*v);
        }
        return out;
    };
}

//! The anchor watcher dropped `tag` (from the disk or in this run alike) for
//! Bitcoin block `anchor_tag` at `anchor_height`, whose verdict now is `now`.
void Orphan(unsigned char tag, unsigned char anchor_tag, uint32_t anchor_height, PosAnchorStanding now);

struct AnchoredChain {
    const bool saved{g_con_bitcoin_anchor};
    AnchoredChain()
    {
        g_con_bitcoin_anchor = true;
        g_verdicts.clear();
        g_index.clear();
        g_marks.clear();
        g_also_failed.clear();
        g_revivals = 0;
        g_judge_calls = 0;
        g_asked.clear();
        g_ancestors.clear();
        g_ancestor_silent = false;
        g_no_header.clear();
        PosSigningSetAncestorReader([](uint32_t height, const uint256& hash, uint32_t ancestor_height) -> std::optional<uint256> {
            if (g_ancestor_silent || g_no_header.count(hash)) return std::nullopt;
            if (ancestor_height == height) return hash;
            const auto it = g_ancestors.find({hash, ancestor_height});
            return it != g_ancestors.end() ? it->second : Hash32(0xee);
        });
        PosSigningSetAnchorJudge(PerAnchor([](uint32_t, const uint256& anchor) -> std::optional<PosAnchorStanding> {
            auto it = g_verdicts.find(anchor);
            return it == g_verdicts.end() ? PosAnchorStanding::STANDS : it->second;
        }));
        PosSigningSetIndexJudge([](const uint256& hash, const uint256& parent) {
            const auto with_mark = [](const uint256& key, PosIndexStanding standing) {
                PosIndexState st(standing);
                auto m = g_marks.find(key);
                if (standing == PosIndexStanding::ORPHANED && m != g_marks.end()) st.orphan_anchors.push_back(m->second);
                st.failed_otherwise = standing == PosIndexStanding::ORPHANED && g_also_failed.count(key);
                return st;
            };
            PosIndexState st;
            if (auto it = g_index.find(hash); it != g_index.end()) {
                st = with_mark(hash, it->second);
            } else if (auto it = g_index.find(parent); it != g_index.end()) {
                st = with_mark(parent, it->second == PosIndexStanding::ACTIVE ? PosIndexStanding::OFF_ACTIVE : it->second);
            }
            st.revivals = g_revivals;
            return st;
        });
    }
    ~AnchoredChain()
    {
        PosSigningSetAnchorJudge(nullptr);
        PosSigningSetAncestorReader(nullptr);
        PosSigningSetIndexJudge(nullptr);
        g_con_bitcoin_anchor = saved;
    }
};

void Orphan(unsigned char tag, unsigned char anchor_tag, uint32_t anchor_height, PosAnchorStanding now)
{
    g_index[Hash32(tag)] = PosIndexStanding::ORPHANED;
    g_marks[Hash32(tag)] = {anchor_height, Hash32(anchor_tag)};
    g_verdicts[Hash32(anchor_tag)] = now;
}

PosSigningEntry Anchored(PosSignKind kind, int height, unsigned char tag, unsigned char anchor_tag, uint32_t anchor_height)
{
    PosSigningEntry e = Entry(kind, height, tag, 0);
    e.anchor_height = anchor_height;
    e.anchor_hash = Hash32(anchor_tag);
    return e;
}

} // namespace

BOOST_FIXTURE_TEST_SUITE(pos_signing_record_tests, BasicTestingSetup)

BOOST_AUTO_TEST_CASE(load_holds_every_signed_block_per_height)
{
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::PROPOSAL, 5, 0x10, 2)));
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 5, 0x20, 2)));
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 5, 0x21, 0)));
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::PROPOSAL, 6, 0x30, 0)));
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::CERTIFIED, 7, 0x40, 1)));
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::PARTIAL, 8, 0x41, 0)));
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::PARTIAL, -1, 0x42, 0)));
    std::string error;
    BOOST_REQUIRE(Reload(error));
    BOOST_CHECK_EQUAL(PosSigningRecordEntries().size(), 7U);
    BOOST_CHECK(PosSigningRecordChain() == GENESIS);
    // Both shares at 5 hold (not only the latest); a certified block and a
    // partial signature whose block is known hold; a proposal and a partial
    // signature over a bare hash do not.
    std::set<uint256> held;
    for (const PosSigningHeld& h : PosSigningHeldBlocks()) {
        held.insert(h.hash);
        BOOST_CHECK(h.from_disk);
    }
    BOOST_CHECK(held == (std::set<uint256>{Hash32(0x20), Hash32(0x21), Hash32(0x40), Hash32(0x41)}));
    // The spends survive the round trip.
    BOOST_CHECK_EQUAL(PosSigningRecordEntries()[1].spends.size(), 2U);
}

BOOST_AUTO_TEST_CASE(a_last_entry_cut_short_is_dropped)
{
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 9, 0x50, 3)));
    const uint64_t whole = fs::file_size(RecordFile());
    // A write killed part-way: a frame header and a few payload bytes.
    AppendBytes({0x53, 0x47, 0x52, 0x31, 0xff, 0x00, 0x00, 0x00, 0x01, 0x02});
    std::string error;
    BOOST_REQUIRE(Reload(error));
    BOOST_CHECK_EQUAL(PosSigningRecordEntries().size(), 1U);
    BOOST_CHECK(!PosSigningGetDamagedHold().active);
    // Rewritten without it, so the next entry follows a whole one.
    BOOST_CHECK_EQUAL(fs::file_size(RecordFile()), whole);
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 10, 0x60, 0)));
    BOOST_REQUIRE(Reload(error));
    BOOST_CHECK_EQUAL(PosSigningRecordEntries().size(), 2U);
}

BOOST_AUTO_TEST_CASE(damage_before_the_last_entry_stops_the_start)
{
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 11, 0x70, 1)));
    const uint64_t first = fs::file_size(RecordFile());
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 12, 0x80, 1)));
    // Flip one byte inside the first entry's payload.
    FlipByteFromEnd((long)(fs::file_size(RecordFile()) - first) + 20);
    std::string error;
    BOOST_CHECK(!PosSigningRecordLoad(GENESIS, error));
    BOOST_CHECK(error.find("damaged at byte") != std::string::npos);
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
}

BOOST_AUTO_TEST_CASE(a_removed_file_is_written_whole_again)
{
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 13, 0x90, 0)));
    fs::remove(RecordFile());
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 14, 0xa0, 0)));
    std::string error;
    BOOST_REQUIRE(Reload(error));
    BOOST_CHECK_EQUAL(PosSigningRecordEntries().size(), 2U);
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
}

BOOST_AUTO_TEST_CASE(a_record_of_another_chain_or_a_newer_format_stops_the_start)
{
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 3, 0x11, 0)));
    PosSigningRecordResetForTesting();
    std::string error;
    BOOST_CHECK(!PosSigningRecordLoad(Hash32(0xdd), error));
    BOOST_CHECK(error.find("belongs to another chain") != std::string::npos);
    // A later format's mark on the last entry: refused, not dropped as torn.
    // ("SGR2" is the round-bound entries' frame, which this version reads.)
    BOOST_REQUIRE(Reload(error));
    const long entry_at = (long)(fs::file_size(RecordFile()) - PosSigningRecordGetStats().live_bytes);
    FILE* f = fsbridge::fopen(RecordFile(), "r+b");
    BOOST_REQUIRE(f);
    BOOST_REQUIRE_EQUAL(fseek(f, entry_at + 3, SEEK_SET), 0);
    BOOST_REQUIRE_EQUAL(fgetc(f), '1');
    BOOST_REQUIRE_EQUAL(fseek(f, entry_at + 3, SEEK_SET), 0);
    fputc('3', f);
    fclose(f);
    BOOST_CHECK(!Reload(error));
    BOOST_CHECK(error.find("newer version") != std::string::npos);
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
}

BOOST_AUTO_TEST_CASE(a_whole_but_unreadable_last_entry_holds_the_next_height)
{
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 20, 0xb0, 0)));
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 21, 0xb1, 0)));
    FlipByteFromEnd(1); // the last entry's checksum
    std::string error;
    BOOST_REQUIRE(Reload(error));
    PosSigningDamagedHold hold = PosSigningGetDamagedHold();
    BOOST_REQUIRE(hold.active);
    BOOST_CHECK_EQUAL(hold.floor, 20);
    BOOST_CHECK(fs::exists(fs::PathFromString(hold.copy)));
    // Below the floor: free. At the first height asked from the floor: held.
    BOOST_CHECK(PosSigningCheckNow(Entry(PosSignKind::SHARE, 19, 0xc0, 0), 1000).ok);
    const PosSignCheck held = PosSigningCheckNow(Entry(PosSignKind::SHARE, 21, 0xc1, 0), 1000);
    BOOST_CHECK(!held.ok);
    BOOST_CHECK(held.why.find("unreadable entry") != std::string::npos);
    BOOST_CHECK(PosSigningSignedAt(21));
    // A bare hash cannot be placed: refused.
    BOOST_CHECK(!PosSigningCheckNow(Entry(PosSignKind::PARTIAL, -1, 0xc2, 0), 1000).ok);
    // A restart in the hold holds again.
    BOOST_REQUIRE(Reload(error));
    BOOST_CHECK(PosSigningGetDamagedHold().active);
    BOOST_CHECK(!PosSigningCheckNow(Entry(PosSignKind::SHARE, 21, 0xc1, 0), 1000).ok);
    // A certificate at the held height ends it, and the file forgets it. The
    // certified block then holds that height itself: it alone may be signed.
    Certify(0xc3, 21, 0x00, 0, PosCertRoute::CERTIFICATE);
    BOOST_CHECK(PosSigningCheckNow(Entry(PosSignKind::SHARE, 21, 0xc3, 0), 1000).ok);
    BOOST_CHECK(!PosSigningGetDamagedHold().active);
    BOOST_CHECK(!PosSigningCheckNow(Entry(PosSignKind::SHARE, 21, 0xc1, 0), 1000).ok);
    BOOST_REQUIRE(Reload(error));
    BOOST_CHECK(!PosSigningGetDamagedHold().active);
    fs::remove(fs::PathFromString(hold.copy));
}

BOOST_AUTO_TEST_CASE(the_unreadable_hold_ends_when_the_height_passes)
{
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 30, 0xd0, 0)));
    FlipByteFromEnd(1);
    std::string error;
    BOOST_REQUIRE(Reload(error));
    BOOST_CHECK(!PosSigningCheckNow(Entry(PosSignKind::SHARE, 31, 0xd1, 0), 1000).ok);
    BOOST_CHECK(PosSigningCheckNow(Entry(PosSignKind::SHARE, 32, 0xd2, 0), 1000).ok);
    BOOST_CHECK(!PosSigningGetDamagedHold().active);
    fs::remove(fs::PathFromString(PosSigningGetDamagedHold().copy));
}

BOOST_AUTO_TEST_CASE(the_check_escapes_after_one_round_and_binds_again_after_a_return)
{
    AnchoredChain anchored;
    Fresh();
    const int64_t round = PosSigningRoundMs();
    // X at 40, anchored at Bitcoin block A (height 500).
    BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::SHARE, 40, 0x01, 0xa1, 500)));
    const PosSigningEntry y = Anchored(PosSignKind::SHARE, 40, 0x02, 0xa2, 501);
    // The same block again is free; a rival waits one round, then goes.
    BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::SHARE, 40, 0x01, 0xa1, 500), 10000).ok);
    PosSignCheck c = PosSigningCheckNow(y, 10000);
    BOOST_CHECK(!c.ok);
    BOOST_CHECK(c.bound == Hash32(0x01));
    BOOST_CHECK_EQUAL(StateOf(Hash32(0x01)), "binds");
    BOOST_CHECK(!PosSigningCheckNow(y, 10000 + round - 1).ok);
    BOOST_CHECK(PosSigningCheckNow(y, 10000 + round).ok);
    BOOST_CHECK_EQUAL(StateOf(Hash32(0x01)), "escaped");
    // Bitcoin replaces A: X binds nothing; Y is signed at once.
    g_verdicts[Hash32(0xa1)] = PosAnchorStanding::GONE;
    PosSigningParentMoved(499);
    BOOST_CHECK(PosSigningCheckNow(y, 20000).ok);
    BOOST_CHECK_EQUAL(StateOf(Hash32(0x01)), "anchor gone");
    BOOST_CHECK(PosSigningRecordAppend(y));
    // Bitcoin returns to A (Y's anchor is gone now): X binds again, so Z waits
    // for a new query and a new round.
    g_verdicts[Hash32(0xa1)] = PosAnchorStanding::STANDS;
    g_verdicts[Hash32(0xa2)] = PosAnchorStanding::GONE;
    PosSigningParentMoved(499);
    // Z stands on A at 501: at least as high as Y's replaced anchor, on another branch.
    g_ancestors[{Hash32(0xa3), 500}] = Hash32(0xa1);
    const PosSigningEntry z = Anchored(PosSignKind::SHARE, 40, 0x03, 0xa3, 501);
    c = PosSigningCheckNow(z, 30000);
    BOOST_CHECK(!c.ok);
    BOOST_CHECK(c.bound == Hash32(0x01));
    BOOST_CHECK(PosSigningCheckNow(z, 30000 + round).ok);
    // A new block anchored on A itself is below Y's replaced anchor. Y was
    // signed off A's branch (its chain holds B at 500), so A is not Y's
    // ancestor: Y does not refuse it, and with X's round over it is free. Had
    // the daemon no header for Y's anchor, Y would refuse it.
    g_ancestors[{Hash32(0xa2), 500}] = Hash32(0xb2);
    BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::SHARE, 40, 0x0a, 0xa1, 500), 30000 + round).ok);
    g_no_header.insert(Hash32(0xa2));
    c = PosSigningCheckNow(Anchored(PosSignKind::SHARE, 40, 0x0b, 0xa1, 500), 30000 + round);
    BOOST_CHECK(!c.ok);
    BOOST_CHECK(c.bound == Hash32(0x02));
    g_no_header.clear();
    // X itself again is free throughout.
    BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::SHARE, 40, 0x01, 0xa1, 500), 30000).ok);
    // A restart forgets every escape: X binds again after it too.
    std::string error;
    BOOST_REQUIRE(Reload(error));
    BOOST_CHECK(!PosSigningCheckNow(z, 40000).ok);
    // A certificate for X: it holds the height for good.
    Certify(0x01, 40, 0xa1, 500, PosCertRoute::CERTIFICATE);
    c = PosSigningCheckNow(z, 40000 + 10 * round);
    BOOST_CHECK(!c.ok);
    BOOST_CHECK(c.why.find("holds a full certificate for it") != std::string::npos);
    BOOST_CHECK(!PosSigningCheckNow(z, 40000 + 20 * round).ok);
    // The operator invalidates X on this node: a recovery step, so the member
    // is released after one round, as for an uncertified block.
    g_index[Hash32(0x01)] = PosIndexStanding::FAILED;
    c = PosSigningCheckNow(z, 50000);
    BOOST_CHECK(!c.ok);
    BOOST_CHECK(c.why.find("signs no other block there") != std::string::npos);
    BOOST_CHECK(PosSigningCheckNow(z, 50000 + round).ok);
    // Revived (reconsiderblock): the certificate holds the height again.
    g_index[Hash32(0x01)] = PosIndexStanding::ACTIVE;
    BOOST_CHECK(!PosSigningCheckNow(z, 60000).ok);
    // Another held block's invalidation changes nothing for X.
    g_index[Hash32(0x09)] = PosIndexStanding::FAILED;
    BOOST_CHECK(!PosSigningCheckNow(z, 70000).ok);
    // Invalid again: a new round, counted from the first check that finds it so.
    g_index[Hash32(0x01)] = PosIndexStanding::FAILED;
    BOOST_CHECK(!PosSigningCheckNow(z, 80000).ok);
    BOOST_CHECK(!PosSigningCheckNow(z, 80000 + round - 1).ok);
    BOOST_CHECK(PosSigningCheckNow(z, 80000 + round).ok);
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
}

BOOST_AUTO_TEST_CASE(a_replaced_anchor_frees_only_a_block_on_another_branch)
{
    AnchoredChain anchored;
    Fresh();
    const int64_t round = PosSigningRoundMs();
    // X at 200 on Bitcoin block A (height 500), whose parent is F (499).
    const uint256 A = Hash32(0xa1), F = Hash32(0xaf), B = Hash32(0xb1), C = Hash32(0xc1), D = Hash32(0xd1);
    BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::SHARE, 200, 0x01, 0xa1, 500)));
    g_verdicts[A] = PosAnchorStanding::GONE;
    // B replaces A at 500; C (501) stands on B; D (501) stands on A itself.
    g_ancestors[{C, 500}] = B;
    g_ancestors[{D, 500}] = A;
    g_ancestors[{B, 499}] = F;
    g_ancestors[{A, 499}] = F;

    // On the fork block: below A, so it can be A's ancestor. Refused for good,
    // however long the member waits.
    const PosSigningEntry on_fork = Anchored(PosSignKind::SHARE, 200, 0x02, 0xaf, 499);
    PosSignCheck c = PosSigningCheckNow(on_fork, 1000);
    BOOST_CHECK(!c.ok);
    BOOST_CHECK(c.bound == Hash32(0x01));
    BOOST_CHECK(c.why.find("can share a Bitcoin history") != std::string::npos);
    BOOST_CHECK_EQUAL(StateOf(Hash32(0x01)), "anchor gone");
    BOOST_CHECK(!PosSigningCheckNow(on_fork, 1000 + 1000 * round).ok);

    // Above A on a chain that holds A: a descendant of A. Refused, no timer.
    const PosSigningEntry on_a = Anchored(PosSignKind::SHARE, 200, 0x03, 0xd1, 501);
    BOOST_CHECK(!PosSigningCheckNow(on_a, 2000).ok);
    BOOST_CHECK(!PosSigningCheckNow(on_a, 2000 + 1000 * round).ok);

    // On A itself: refused.
    BOOST_CHECK(!PosSigningCheckNow(Anchored(PosSignKind::SHARE, 200, 0x04, 0xa1, 500), 3000).ok);

    // The daemon gives no answer on ancestry: refused now, signed once it answers.
    const PosSigningEntry on_c = Anchored(PosSignKind::SHARE, 200, 0x05, 0xc1, 501);
    g_ancestor_silent = true;
    BOOST_CHECK(!PosSigningCheckNow(on_c, 4000).ok);
    g_ancestor_silent = false;

    // The replacing block, and a block above it: another branch. Free at once.
    BOOST_CHECK(PosSigningCheckNow(on_c, 4000).ok);
    BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::SHARE, 200, 0x06, 0xb1, 500), 4000).ok);

    // The same goes for a block this node holds a certificate for.
    Certify(0x07, 201, 0xa1, 500, PosCertRoute::CERTIFICATE);
    BOOST_CHECK(!PosSigningCheckNow(Anchored(PosSignKind::SHARE, 201, 0x08, 0xaf, 499), 5000).ok);
    BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::SHARE, 201, 0x09, 0xc1, 501), 5000).ok);

    // A proposal on the fork block is refused at a certified height; the check
    // made before the proposal is built names no block and is not.
    BOOST_CHECK(!PosSigningCheckNow(Anchored(PosSignKind::PROPOSAL, 201, 0x0a, 0xaf, 499), 6000).ok);
    PosSigningEntry probe;
    probe.kind = (uint8_t)PosSignKind::PROPOSAL;
    probe.height = 201;
    BOOST_CHECK(PosSigningCheckNow(probe, 6000).ok);

    // Bitcoin returns to A: X binds again, and its timer is what it was.
    g_verdicts[A] = PosAnchorStanding::STANDS;
    PosSigningParentMoved(499);
    BOOST_CHECK(!PosSigningCheckNow(on_c, 7000).ok);
    BOOST_CHECK(PosSigningCheckNow(on_c, 7000 + round).ok);
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
}

BOOST_AUTO_TEST_CASE(a_lower_anchor_off_the_replaced_anchors_chain_is_free)
{
    // Bitcoin moved to a shorter branch: X's anchor A (500, parent F at 499, F's
    // parent E at 498) was replaced by G (499) on E. A block anchored at G cannot
    // share a history with X: A's own chain holds F at 499. One anchored at F or
    // at E can: both are A's ancestors.
    AnchoredChain anchored;
    Fresh();
    const uint256 A = Hash32(0xa2), F = Hash32(0xa3), E = Hash32(0xa4), G = Hash32(0xa5);
    BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::SHARE, 220, 0x21, 0xa2, 500)));
    g_verdicts[A] = PosAnchorStanding::GONE;
    g_ancestors[{A, 499}] = F;
    g_ancestors[{A, 498}] = E;
    BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::SHARE, 220, 0x22, 0xa5, 499), 1000).ok);
    const PosSignCheck on_f = PosSigningCheckNow(Anchored(PosSignKind::SHARE, 220, 0x23, 0xa3, 499), 1000);
    BOOST_CHECK(!on_f.ok);
    BOOST_CHECK(on_f.why.find("can share a Bitcoin history") != std::string::npos);
    BOOST_CHECK(!PosSigningCheckNow(Anchored(PosSignKind::SHARE, 220, 0x24, 0xa4, 498), 1000).ok);
    // The daemon never received A's header: G cannot be told apart from an
    // ancestor of A, so it waits for Bitcoin to reach 500.
    g_no_header.insert(A);
    BOOST_CHECK(!PosSigningCheckNow(Anchored(PosSignKind::SHARE, 220, 0x25, 0xa5, 499), 2000).ok);
    (void)G;
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
}

BOOST_AUTO_TEST_CASE(the_next_height_frees_a_replaced_anchor_only_off_its_history)
{
    // The share-lock's second arm: X signed at 230 on A (500), now replaced. A
    // block at 231 above a rival of X is free if it cannot share a history
    // with A, and binds as before if it can.
    AnchoredChain anchored;
    Fresh();
    const uint256 A = Hash32(0xa6), F = Hash32(0xa7), B = Hash32(0xa8), C = Hash32(0xa9);
    BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::SHARE, 230, 0x31, 0xa6, 500)));
    g_verdicts[A] = PosAnchorStanding::GONE;
    g_ancestors[{A, 499}] = F;
    g_ancestors[{C, 500}] = B;
    const uint256 rival_parent = Hash32(0x32);
    // A child anchored on the new branch above A's height: free.
    BOOST_CHECK(!PosSigningBoundAt(230, rival_parent, Anchored(PosSignKind::SHARE, 231, 0x33, 0xa9, 501), 1000));
    // A child anchored on F, A's parent: it could stand where X stands. Bound.
    const std::optional<PosBoundBlock> bound = PosSigningBoundAt(230, rival_parent, Anchored(PosSignKind::SHARE, 231, 0x34, 0xa7, 499), 1000);
    BOOST_CHECK(bound && bound->hash == Hash32(0x31));
    BOOST_CHECK_EQUAL(StateOf(Hash32(0x31)), "anchor gone, binds a block on its history");
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
}

BOOST_AUTO_TEST_CASE(a_replaced_anchor_is_tested_without_its_header)
{
    // The replaced anchor is one this member's daemon never received: only the
    // new block's ancestry is read, so nothing asks for that header.
    AnchoredChain anchored;
    Fresh();
    const uint256 NEVER = Hash32(0x71), TIP = Hash32(0x72), AT = Hash32(0x73);
    BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::SHARE, 210, 0x10, 0x71, 600)));
    g_verdicts[NEVER] = PosAnchorStanding::GONE;
    g_no_header.insert(NEVER);
    g_ancestors[{TIP, 600}] = AT;
    // Bitcoin's tip has not reached the old height: refused.
    BOOST_CHECK(!PosSigningCheckNow(Anchored(PosSignKind::SHARE, 210, 0x11, 0x74, 599), 1000).ok);
    // It has: free, though the old header is unknown here.
    BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::SHARE, 210, 0x12, 0x72, 601), 1000).ok);
    for (const auto& [key, value] : g_ancestors) BOOST_CHECK(key.first != NEVER);
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
}

BOOST_AUTO_TEST_CASE(a_block_dropped_for_an_ancestors_anchor_is_tested_on_that_anchor)
{
    // X's own anchor still stands, but the anchor watcher dropped it because
    // Bitcoin replaced the anchor of the block below it. A block on Bitcoin's
    // chain holds X's own anchor, and still cannot share a history with X,
    // because X's parent needs the replaced block.
    AnchoredChain anchored;
    Fresh();
    const uint256 PARENT_ANCHOR = Hash32(0x80), OWN = Hash32(0x81), TIP = Hash32(0x82), OTHER = Hash32(0x83);
    BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::CERTIFIED, 220, 0x20, 0x81, 701)));
    Certify(0x20, 220, 0x81, 701, PosCertRoute::CONNECTED, Hash32(0x1f));
    Orphan(0x20, 0x80, 700, PosAnchorStanding::GONE);
    g_ancestors[{TIP, 701}] = OWN;
    g_ancestors[{TIP, 700}] = OTHER;
    BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::SHARE, 220, 0x21, 0x82, 702), 1000).ok);
    // A chain that holds the replaced block as well shares X's history.
    g_ancestors[{TIP, 700}] = PARENT_ANCHOR;
    BOOST_CHECK(!PosSigningCheckNow(Anchored(PosSignKind::SHARE, 220, 0x21, 0x82, 702), 1000).ok);
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
}

BOOST_AUTO_TEST_CASE(a_lost_anchor_at_a_height_is_reported_for_signed_and_certified_blocks)
{
    AnchoredChain anchored;
    Fresh();
    BOOST_CHECK(!PosSigningLostAnchorAt(230));
    BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::SHARE, 230, 0x30, 0x90, 800)));
    BOOST_CHECK(!PosSigningLostAnchorAt(230));
    g_verdicts[Hash32(0x90)] = PosAnchorStanding::GONE;
    BOOST_CHECK(PosSigningLostAnchorAt(230));
    BOOST_CHECK(!PosSigningLostAnchorAt(231));
    Certify(0x31, 231, 0x91, 801, PosCertRoute::CERTIFICATE);
    BOOST_CHECK(!PosSigningLostAnchorAt(231));
    g_verdicts[Hash32(0x91)] = PosAnchorStanding::GONE;
    BOOST_CHECK(PosSigningLostAnchorAt(231));
    // A proposal alone holds nothing there.
    BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::PROPOSAL, 232, 0x32, 0x90, 800)));
    BOOST_CHECK(!PosSigningLostAnchorAt(232));
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
}

BOOST_AUTO_TEST_CASE(no_verdict_signs_nothing_at_that_height_until_one_comes)
{
    AnchoredChain anchored;
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::CERTIFIED, 50, 0x05, 0xa5, 600)));
    g_verdicts[Hash32(0xa5)] = PosAnchorStanding::UNDECIDED;
    const PosSigningEntry rival = Anchored(PosSignKind::SHARE, 50, 0x06, 0xa6, 601);
    const int64_t round = PosSigningRoundMs();
    PosSignCheck c = PosSigningCheckNow(rival, 1000);
    BOOST_CHECK(!c.ok);
    BOOST_CHECK(c.why.find("has not judged") != std::string::npos);
    BOOST_CHECK(!PosSigningCheckNow(rival, 1000 + 100 * round).ok); // no time limit while no verdict
    BOOST_CHECK(PosSigningSignedAt(50));
    // The daemon answers: replaced, so free at once.
    g_verdicts[Hash32(0xa5)] = PosAnchorStanding::GONE;
    BOOST_CHECK(PosSigningCheckNow(rival, 1000 + 100 * round).ok);
    BOOST_CHECK(!PosSigningSignedAt(50));
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
}

BOOST_AUTO_TEST_CASE(a_bare_hash_is_refused_while_a_block_at_or_above_the_tip_binds)
{
    AnchoredChain anchored;
    Fresh();
    // The tip is 59; this member signed X at 60.
    BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::PARTIAL, 60, 0x07, 0xa7, 700)));
    PosSigningEntry bare = Entry(PosSignKind::PARTIAL, -1, 0x08, 0);
    PosSignCheck c = PosSigningCheckNow(bare, 1000, 59, Hash32(0x59));
    BOOST_CHECK(!c.ok);
    BOOST_CHECK(c.why.find("give the block") != std::string::npos);
    // X is the tip now, and certified: a hash this node does not know may be a
    // rival at the tip's height, so it is still refused.
    Certify(0x07, 60, 0xa7, 700, PosCertRoute::CONNECTED);
    c = PosSigningCheckNow(bare, 1000 + 100 * PosSigningRoundMs(), 60, Hash32(0x07));
    BOOST_CHECK(!c.ok);
    BOOST_CHECK(c.bound == Hash32(0x07));
    // The block itself, given whole, places the hash at 61: free.
    BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::PARTIAL, 61, 0x08, 0xa8, 701), 1000, 60, Hash32(0x07)).ok);
    // A certified tip whose anchor Bitcoin replaced still refuses a bare hash:
    // the block must be given, so that its anchor can be judged against it.
    g_verdicts[Hash32(0xa7)] = PosAnchorStanding::GONE;
    c = PosSigningCheckNow(bare, 2000, 60, Hash32(0x07));
    BOOST_CHECK(!c.ok);
    BOOST_CHECK(c.why.find("another Bitcoin branch") != std::string::npos);
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
}

BOOST_AUTO_TEST_CASE(a_node_that_does_not_watch_bitcoin_holds_only_this_runs_blocks)
{
    AnchoredChain anchored;
    PosSigningSetAnchorJudge(PerAnchor([](uint32_t, const uint256&) -> std::optional<PosAnchorStanding> { return std::nullopt; }));
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::SHARE, 70, 0x09, 0xa9, 800)));
    BOOST_CHECK(!PosSigningCheckNow(Anchored(PosSignKind::SHARE, 70, 0x0a, 0xaa, 800), 1000).ok);
    std::string error;
    BOOST_REQUIRE(Reload(error));
    BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::SHARE, 70, 0x0a, 0xaa, 800), 1000).ok);
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
}

BOOST_AUTO_TEST_CASE(compaction_never_weakens_the_check)
{
    AnchoredChain anchored;
    Fresh();
    const int64_t round = PosSigningRoundMs();
    const auto certifies = [](std::set<uint256> s) { return [s](const uint256& h) { return s.count(h) > 0; }; };
    // X certified at 80 (this member signed it), U signed at 81 and uncertified.
    BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::CERTIFIED, 80, 0x20, 0xb0, 900)));
    BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::SHARE, 81, 0x21, 0xb1, 900)));
    Certify(0x20, 80, 0xb0, 900, PosCertRoute::CONNECTED);
    const PosSigningEntry rival = Anchored(PosSignKind::SHARE, 80, 0x22, 0xb2, 901);
    // The index is written: it carries X with a verified certificate, so X's
    // entry goes; U is uncertified, so its entry stays, whatever the active chain holds.
    PosSigningRecordIndexWritten(81, 901, certifies({Hash32(0x20)}));
    BOOST_CHECK_EQUAL(EntriesFor(Hash32(0x20)), 0U);
    BOOST_CHECK_EQUAL(EntriesFor(Hash32(0x21)), 1U);
    // X still binds, for good, with no restart: the index answers for it.
    BOOST_CHECK(!PosSigningCheckNow(rival, 1000).ok);
    BOOST_CHECK(!PosSigningCheckNow(rival, 1000 + 50 * round).ok);
    // A restart: the record no longer names X; the block index scan does.
    std::string error;
    BOOST_REQUIRE(Reload(error));
    // Whatever the file still holds of X binds only by the escape (one round),
    // and a rewrite may have removed it: the record alone no longer keeps X ...
    if (EntriesFor(Hash32(0x20)) > 0) BOOST_CHECK(!PosSigningCheckNow(rival, 2000).ok);
    BOOST_CHECK(PosSigningCheckNow(rival, 2000 + round).ok);
    Certify(0x20, 80, 0xb0, 900, PosCertRoute::INDEX_AT_START);
    BOOST_CHECK(!PosSigningCheckNow(rival, 3000 + 50 * round).ok); // ... which is why the scan runs before any signing path
    // U's escape is unchanged by the compaction: one round.
    const PosSigningEntry u_rival = Anchored(PosSignKind::SHARE, 81, 0x23, 0xb1, 900);
    BOOST_CHECK(!PosSigningCheckNow(u_rival, 4000).ok);
    BOOST_CHECK(PosSigningCheckNow(u_rival, 4000 + round).ok);
    // Past the window, both go: X's certificate and U's entry.
    PosSigningRecordIndexWritten(500, 900 + POS_SIGNING_RECORD_WINDOW + 1, certifies({}));
    BOOST_CHECK_EQUAL(StateOf(Hash32(0x20)), "absent");
    BOOST_CHECK_EQUAL(EntriesFor(Hash32(0x21)), 0U);
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
}

BOOST_AUTO_TEST_CASE(a_signature_lost_to_a_certified_sibling_keeps_its_escape)
{
    AnchoredChain anchored;
    Fresh();
    const int64_t round = PosSigningRoundMs();
    // This member signed Y at 90; the certified sibling X' took the height on
    // the active chain. Writing the index drops nothing for Y.
    BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::SHARE, 90, 0x30, 0xc0, 950)));
    Certify(0x31, 90, 0xc1, 951, PosCertRoute::CONNECTED);
    PosSigningRecordIndexWritten(90, 951, [](const uint256& h) { return h == Hash32(0x31); });
    BOOST_CHECK_EQUAL(EntriesFor(Hash32(0x30)), 1U);
    // Bitcoin replaces X''s anchor, not Y's: Y binds by its escape again.
    g_verdicts[Hash32(0xc1)] = PosAnchorStanding::GONE;
    // Z is on another branch than the replaced anchor of X', and at least as high.
    const PosSigningEntry z = Anchored(PosSignKind::SHARE, 90, 0x32, 0xc2, 951);
    PosSignCheck c = PosSigningCheckNow(z, 1000);
    BOOST_CHECK(!c.ok);
    BOOST_CHECK(c.bound == Hash32(0x30));
    BOOST_CHECK(PosSigningCheckNow(z, 1000 + round).ok);
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
}

BOOST_AUTO_TEST_CASE(a_proposal_waits_for_a_certificate_and_the_unreadable_hold_only)
{
    AnchoredChain anchored;
    Fresh();
    // An uncertified block this member signed does not stop its proposal.
    BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::SHARE, 100, 0x40, 0xd0, 990)));
    const PosSigningEntry proposal = Anchored(PosSignKind::PROPOSAL, 100, 0x41, 0xd0, 990);
    BOOST_CHECK(PosSigningCheckNow(proposal, 1000).ok);
    // A certified block at that height does, for good, while its anchor stands.
    Certify(0x42, 100, 0xd2, 990, PosCertRoute::CERTIFICATE);
    PosSignCheck c = PosSigningCheckNow(proposal, 1000 + 50 * PosSigningRoundMs());
    BOOST_CHECK(!c.ok);
    BOOST_CHECK(c.bound == Hash32(0x42));
    g_verdicts[Hash32(0xd2)] = PosAnchorStanding::GONE;
    BOOST_CHECK(PosSigningCheckNow(proposal, 2000).ok);
    // A whole but unreadable last entry holds proposals too.
    BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::SHARE, 110, 0x43, 0xd3, 995)));
    FlipByteFromEnd(1);
    std::string error;
    BOOST_REQUIRE(Reload(error));
    c = PosSigningCheckNow(Anchored(PosSignKind::PROPOSAL, 111, 0x44, 0xd4, 996), 3000);
    BOOST_CHECK(!c.ok);
    BOOST_CHECK(c.why.find("unreadable entry") != std::string::npos);
    fs::remove(fs::PathFromString(PosSigningGetDamagedHold().copy));
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
}

BOOST_AUTO_TEST_CASE(a_node_that_does_not_watch_bitcoin_follows_its_active_chain)
{
    AnchoredChain anchored;
    PosSigningSetAnchorJudge(PerAnchor([](uint32_t, const uint256&) -> std::optional<PosAnchorStanding> { return std::nullopt; }));
    Fresh();
    const PosSigningEntry rival = Anchored(PosSignKind::SHARE, 120, 0x51, 0xe1, 1000);
    // A certificate whose body has not connected binds nothing: nothing this
    // node does would ever tell it that Bitcoin replaced that block's anchor.
    g_index[Hash32(0x4f)] = PosIndexStanding::ACTIVE; // the parent, the tip
    Certify(0x50, 120, 0xe0, 1000, PosCertRoute::CERTIFICATE, Hash32(0x4f));
    BOOST_CHECK(PosSigningCheckNow(rival, 1000).ok);
    // Once the block is on the active chain, it binds ...
    g_index[Hash32(0x50)] = PosIndexStanding::ACTIVE;
    BOOST_CHECK(!PosSigningCheckNow(rival, 1000 + 50 * PosSigningRoundMs()).ok);
    // ... and not once the node has left it (how it follows a Bitcoin reorganization).
    g_index[Hash32(0x50)] = PosIndexStanding::OFF_ACTIVE;
    BOOST_CHECK(PosSigningCheckNow(rival, 2000).ok);
    // Back on the active chain, it binds again.
    g_index[Hash32(0x50)] = PosIndexStanding::ACTIVE;
    BOOST_CHECK(!PosSigningCheckNow(rival, 2500).ok);
    // After a restart: a block the index holds on the active chain binds; one
    // off the active chain binds nothing (this node cannot judge its anchor).
    std::string error;
    BOOST_REQUIRE(Reload(error));
    Certify(0x50, 120, 0xe0, 1000, PosCertRoute::INDEX_AT_START);
    BOOST_CHECK(!PosSigningCheckNow(rival, 3000).ok);
    g_index[Hash32(0x50)] = PosIndexStanding::OFF_ACTIVE;
    BOOST_CHECK(PosSigningCheckNow(rival, 3000).ok);
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
}

BOOST_AUTO_TEST_CASE(a_node_that_does_not_watch_bitcoin_releases_an_invalid_block_after_one_round)
{
    AnchoredChain anchored;
    PosSigningSetAnchorJudge(PerAnchor([](uint32_t, const uint256&) -> std::optional<PosAnchorStanding> { return std::nullopt; }));
    Fresh();
    const int64_t round = PosSigningRoundMs();
    // Invalid here, on a node that does not watch Bitcoin: one query and one
    // round, whatever kind of entry holds the height, with the block and as
    // a bare hash. For each kind, X (with the block) and W (bare hash) are
    // held on the active chain, then the operator invalidates them.
    struct Kind {
        const char* what;
        int height;
        bool signed_here;
        bool certified;
        bool from_disk;
    };
    const Kind kinds[] = {
        {"certified only, this run", 160, false, true, false},
        {"certified only, from the index at the start", 162, false, true, true},
        {"signed here and certified, this run", 164, true, true, false},
        {"signed here and certified, from the disk", 166, true, true, true},
        {"signed here, not certified, this run", 168, true, false, false},
        {"signed here, not certified, from the disk", 170, true, false, true},
    };
    int64_t now = 1000;
    unsigned char tag = 0x10;
    for (const Kind& k : kinds) {
        BOOST_TEST_MESSAGE(k.what);
        const unsigned char x = tag, w = tag + 1;
        tag += 4;
        const int hx = k.height, hw = k.height + 1;
        if (k.signed_here) {
            BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::SHARE, hx, x, 0xe5, 1500)));
            BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::SHARE, hw, w, 0xe5, 1500)));
        }
        std::string error;
        if (k.from_disk) BOOST_REQUIRE(Reload(error));
        if (k.certified) {
            const PosCertRoute route = k.from_disk ? PosCertRoute::INDEX_AT_START : PosCertRoute::CONNECTED;
            Certify(x, hx, 0xe5, 1500, route);
            Certify(w, hw, 0xe5, 1500, route);
        }
        g_index[Hash32(x)] = PosIndexStanding::ACTIVE;
        g_index[Hash32(w)] = PosIndexStanding::ACTIVE;
        const PosSigningEntry rival = Anchored(PosSignKind::SHARE, hx, 0xf0, 0xe6, 1500);
        // On the active chain a certified block binds for good.
        if (k.certified) BOOST_CHECK(!PosSigningCheckNow(rival, now + 50 * round).ok);
        now += 100 * round;
        g_index[Hash32(x)] = PosIndexStanding::FAILED;
        g_index[Hash32(w)] = PosIndexStanding::FAILED;
        PosSignCheck c = PosSigningCheckNow(rival, now);
        BOOST_CHECK(!c.ok);
        BOOST_CHECK(c.bound == Hash32(x));
        BOOST_CHECK(c.why.find("invalid on this node") != std::string::npos);
        BOOST_CHECK(c.why.find("anchor stands") == std::string::npos);
        BOOST_CHECK_EQUAL(StateOf(Hash32(x)), "binds");
        BOOST_CHECK(!PosSigningCheckNow(rival, now + round - 1).ok);
        BOOST_CHECK(PosSigningCheckNow(rival, now + round).ok);
        // A bare hash, with W at the tip's height.
        const PosSigningEntry bare = Entry(PosSignKind::PARTIAL, -1, 0xf1, 0);
        c = PosSigningCheckNow(bare, now, hw, Hash32(0xf2));
        BOOST_CHECK(!c.ok);
        BOOST_CHECK(c.bound == Hash32(w));
        BOOST_CHECK(!PosSigningCheckNow(bare, now + round - 1, hw, Hash32(0xf2)).ok);
        BOOST_CHECK(PosSigningCheckNow(bare, now + round, hw, Hash32(0xf2)).ok);
        now += 100 * round;
        if (k.certified) {
            // Revived, it binds for good again; invalid again, a new round.
            g_index[Hash32(x)] = PosIndexStanding::ACTIVE;
            ++g_revivals;
            BOOST_CHECK(!PosSigningCheckNow(rival, now).ok);
            now += 100 * round;
            g_index[Hash32(x)] = PosIndexStanding::FAILED;
            BOOST_CHECK(!PosSigningCheckNow(rival, now).ok);
            BOOST_CHECK(PosSigningCheckNow(rival, now + round).ok);
            now += 100 * round;
            // Revived and invalidated again with no check between: a new
            // round all the same, with the block and as a bare hash.
            ++g_revivals;
            c = PosSigningCheckNow(rival, now);
            BOOST_CHECK(!c.ok);
            BOOST_CHECK(c.bound == Hash32(x));
            BOOST_CHECK(PosSigningCheckNow(rival, now + round).ok);
            ++g_revivals;
            BOOST_CHECK(!PosSigningCheckNow(bare, now, hw, Hash32(0xf2)).ok);
            BOOST_CHECK(PosSigningCheckNow(bare, now + round, hw, Hash32(0xf2)).ok);
            now += 100 * round;
        } else {
            // A block this member signed and never saw certified escapes for
            // as long as its anchor stands, as the share-lock always has.
            ++g_revivals;
            BOOST_CHECK(PosSigningCheckNow(rival, now).ok);
        }
    }
    // A watcher's mark from a run that watched Bitcoin: no verdict can come
    // here, so it is an invalid block like any other.
    Certify(0xda, 180, 0xe5, 1500, PosCertRoute::INDEX_AT_START);
    g_index[Hash32(0xda)] = PosIndexStanding::ORPHANED;
    const PosSigningEntry rival = Anchored(PosSignKind::SHARE, 180, 0xdb, 0xe6, 1500);
    BOOST_CHECK(!PosSigningCheckNow(rival, now).ok);
    BOOST_CHECK(PosSigningCheckNow(rival, now + round).ok);
    // A valid block off the active chain binds nothing here (unchanged).
    Certify(0xdc, 181, 0xe5, 1500, PosCertRoute::INDEX_AT_START);
    g_index[Hash32(0xdc)] = PosIndexStanding::OFF_ACTIVE;
    BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::SHARE, 181, 0xdd, 0xe6, 1500), now).ok);
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
}

BOOST_AUTO_TEST_CASE(an_invalidated_certified_block_releases_after_one_round_across_a_restart)
{
    AnchoredChain anchored;
    Fresh();
    const int64_t round = PosSigningRoundMs();
    // The start scan loads a certified block that failed after it connected.
    Certify(0x60, 130, 0xf0, 1100, PosCertRoute::INDEX_AT_START);
    g_index[Hash32(0x60)] = PosIndexStanding::FAILED;
    const PosSigningEntry rival = Anchored(PosSignKind::SHARE, 130, 0x61, 0xf1, 1100);
    BOOST_CHECK(!PosSigningCheckNow(rival, 1000).ok);
    BOOST_CHECK(PosSigningCheckNow(rival, 1000 + round).ok);
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
}

BOOST_AUTO_TEST_CASE(a_certified_block_the_anchor_watcher_dropped_binds_nothing)
{
    // X's own anchor stands, but Bitcoin replaced its parent's, and the anchor
    // watcher invalidated the parent and X with it.
    AnchoredChain anchored;
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::CERTIFIED, 140, 0x70, 0x90, 1200)));
    Certify(0x70, 140, 0x90, 1200, PosCertRoute::CONNECTED, Hash32(0x6f));
    g_index[Hash32(0x70)] = PosIndexStanding::ACTIVE;
    const PosSigningEntry y = Anchored(PosSignKind::SHARE, 140, 0x71, 0x91, 1201);
    BOOST_CHECK(!PosSigningCheckNow(y, 1000).ok);
    Orphan(0x70, 0x8f, 1199, PosAnchorStanding::GONE);
    // Signed at once: no escape round is owed to a block Bitcoin dropped.
    BOOST_CHECK(PosSigningCheckNow(y, 1000).ok);
    BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::PROPOSAL, 140, 0x72, 0x91, 1201), 1000).ok);
    BOOST_CHECK(!PosSigningSignedAt(140));
    BOOST_CHECK_EQUAL(StateOf(Hash32(0x70)), "anchor gone");
    // Bitcoin returns and the watcher revives them: X binds for good again.
    g_index[Hash32(0x70)] = PosIndexStanding::ACTIVE;
    const PosSignCheck c = PosSigningCheckNow(y, 1000 + 50 * PosSigningRoundMs());
    BOOST_CHECK(!c.ok);
    BOOST_CHECK(c.bound == Hash32(0x70));
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
}

BOOST_AUTO_TEST_CASE(an_anchor_watchers_mark_releases_at_once_only_on_a_current_verdict)
{
    // X certified at 145, dropped by the anchor watcher for its parent's
    // anchor B (a mark that persists on disk). Released at once only while
    // the parent chain says now that B is gone.
    AnchoredChain anchored;
    Fresh();
    const int64_t round = PosSigningRoundMs();
    const PosSigningEntry y = Anchored(PosSignKind::SHARE, 145, 0xa1, 0xb1, 1251);
    const auto check_x = [&](int64_t now) { return PosSigningCheckNow(y, now); };
    for (const bool restarted : {false, true}) {
        BOOST_TEST_MESSAGE((restarted ? "the mark and the certificate read from the disk" : "in this run"));
        std::string error;
        if (restarted) {
            BOOST_REQUIRE(Reload(error));
            Certify(0xa0, 145, 0xb0, 1250, PosCertRoute::INDEX_AT_START, Hash32(0x9f));
        } else {
            BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::CERTIFIED, 145, 0xa0, 0xb0, 1250)));
            Certify(0xa0, 145, 0xb0, 1250, PosCertRoute::CONNECTED, Hash32(0x9f));
        }
        const int64_t t = restarted ? 100000 : 1000;
        // The daemon does not answer: no current verdict, so X binds as a
        // block whose anchor is not judged yet does, round after round.
        Orphan(0xa0, 0xbf, 1249, PosAnchorStanding::UNDECIDED);
        PosSignCheck c = check_x(t);
        BOOST_CHECK(!c.ok);
        BOOST_CHECK(c.bound == Hash32(0xa0));
        BOOST_CHECK(c.why.find("has not judged the Bitcoin anchor that the anchor watcher dropped it for") != std::string::npos);
        BOOST_CHECK(c.why.find(Hash32(0xbf).GetHex()) != std::string::npos);
        BOOST_CHECK_EQUAL(StateOf(Hash32(0xa0)), "undecided");
        BOOST_CHECK(!check_x(t + 50 * round).ok);
        BOOST_CHECK(!PosSigningCheckNow(Entry(PosSignKind::PARTIAL, -1, 0xa2, 0), t + 50 * round, 144, Hash32(0x9f)).ok);
        BOOST_CHECK(!PosSigningCheckNow(Anchored(PosSignKind::PROPOSAL, 145, 0xa3, 0xb1, 1251), t + 50 * round).ok);
        // Bitcoin stands on B: the mark is stale, and X binds for good.
        g_verdicts[Hash32(0xbf)] = PosAnchorStanding::STANDS;
        c = check_x(t + 60 * round);
        BOOST_CHECK(!c.ok);
        BOOST_CHECK(c.why.find("holds a full certificate") != std::string::npos);
        BOOST_CHECK_EQUAL(StateOf(Hash32(0xa0)), "certified");
        BOOST_CHECK(!check_x(t + 120 * round).ok);
        // ... unless a block below it failed for another reason: then one round.
        g_also_failed.insert(Hash32(0xa0));
        BOOST_CHECK(!check_x(t + 200 * round).ok);
        BOOST_CHECK(check_x(t + 201 * round).ok);
        g_also_failed.clear();
        // Bitcoin replaced B, as the daemon says now: free at once.
        Orphan(0xa0, 0xbf, 1249, PosAnchorStanding::GONE);
        BOOST_CHECK(check_x(t + 300 * round).ok);
        BOOST_CHECK_EQUAL(StateOf(Hash32(0xa0)), "anchor gone");
        // A current verdict that X's own anchor is gone frees it too, while B
        // is undecided.
        g_verdicts[Hash32(0xbf)] = PosAnchorStanding::UNDECIDED;
        g_verdicts[Hash32(0xb0)] = PosAnchorStanding::GONE;
        BOOST_CHECK(check_x(t + 400 * round).ok);
        g_verdicts.erase(Hash32(0xb0));
    }
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
}

BOOST_AUTO_TEST_CASE(each_anchor_is_asked_once_per_check)
{
    // X certified at 146, dropped by the anchor watcher for its own anchor B,
    // and Z, signed here at the same height on the same anchor: one check
    // asks the parent chain once, about B once.
    AnchoredChain anchored;
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::CERTIFIED, 146, 0xc0, 0xc8, 1260)));
    Certify(0xc0, 146, 0xc8, 1260, PosCertRoute::CONNECTED, Hash32(0xbf));
    BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::SHARE, 146, 0xc1, 0xc8, 1260)));
    Orphan(0xc0, 0xc8, 1260, PosAnchorStanding::UNDECIDED);
    g_judge_calls = 0;
    g_asked.clear();
    const PosSignCheck c = PosSigningCheckNow(Anchored(PosSignKind::SHARE, 146, 0xc2, 0xc9, 1261), 1000);
    BOOST_CHECK(!c.ok);
    BOOST_CHECK_EQUAL(g_judge_calls, 1U);
    BOOST_REQUIRE_EQUAL(g_asked.size(), 1U);
    BOOST_CHECK(g_asked[0] == std::make_pair(uint32_t{1260}, Hash32(0xc8)));
    // getsigningrecord judges every held block with one question too.
    g_judge_calls = 0;
    g_asked.clear();
    BOOST_CHECK_EQUAL(PosSigningHeldBlocks().size(), 2U);
    BOOST_CHECK_EQUAL(g_judge_calls, 1U);
    BOOST_CHECK_EQUAL(g_asked.size(), 1U);
    // An answer of the wrong length is no verdict: undecided, X binds.
    PosSigningSetAnchorJudge([](const std::vector<std::pair<uint32_t, uint256>>&) -> std::optional<std::vector<PosAnchorStanding>> {
        return std::vector<PosAnchorStanding>{};
    });
    BOOST_CHECK(!PosSigningCheckNow(Anchored(PosSignKind::SHARE, 146, 0xc2, 0xc9, 1261), 1000).ok);
    BOOST_CHECK_EQUAL(StateOf(Hash32(0xc0)), "undecided");
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
}

BOOST_AUTO_TEST_CASE(a_certificate_after_an_invalidation_releases_after_one_round)
{
    AnchoredChain anchored;
    Fresh();
    const int64_t round = PosSigningRoundMs();
    const PosSigningEntry y = Anchored(PosSignKind::SHARE, 150, 0x81, 0x95, 1300);
    // The operator invalidated X (its header only was here); then X's
    // verified certificate arrives.
    g_index[Hash32(0x80)] = PosIndexStanding::FAILED;
    Certify(0x80, 150, 0x95, 1300, PosCertRoute::CERTIFICATE, Hash32(0x7f));
    PosSignCheck c = PosSigningCheckNow(y, 1000);
    BOOST_CHECK(!c.ok);
    BOOST_CHECK(c.why.find("invalid on this node") != std::string::npos);
    BOOST_CHECK(PosSigningCheckNow(y, 1000 + round).ok);
    // A certificate for a block the index does not hold, above a parent the
    // operator invalidated: the same.
    g_index[Hash32(0x83)] = PosIndexStanding::FAILED;
    Certify(0x84, 151, 0x96, 1301, PosCertRoute::CERTIFICATE, Hash32(0x83));
    const PosSigningEntry z = Anchored(PosSignKind::SHARE, 151, 0x85, 0x96, 1301);
    BOOST_CHECK(!PosSigningCheckNow(z, 2000).ok);
    BOOST_CHECK(PosSigningCheckNow(z, 2000 + round).ok);
    // ... and above a parent the anchor watcher dropped: free at once.
    Orphan(0x86, 0x9f, 1301, PosAnchorStanding::GONE);
    Certify(0x87, 152, 0x97, 1302, PosCertRoute::CERTIFICATE, Hash32(0x86));
    BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::SHARE, 152, 0x88, 0x97, 1302), 3000).ok);
    // Above a valid parent it binds for good.
    g_index[Hash32(0x89)] = PosIndexStanding::ACTIVE;
    Certify(0x8a, 153, 0x98, 1303, PosCertRoute::CERTIFICATE, Hash32(0x89));
    BOOST_CHECK(!PosSigningCheckNow(Anchored(PosSignKind::SHARE, 153, 0x8b, 0x98, 1303), 4000 + 50 * round).ok);
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
}

BOOST_AUTO_TEST_CASE(a_bare_hash_escapes_an_invalidated_certified_block_after_one_round)
{
    AnchoredChain anchored;
    Fresh();
    const int64_t round = PosSigningRoundMs();
    // X at 1, certified, invalidated: the tip is the genesis block.
    BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::PARTIAL, 1, 0xc0, 0x99, 1400)));
    Certify(0xc0, 1, 0x99, 1400, PosCertRoute::CONNECTED, Hash32(0xbf));
    g_index[Hash32(0xc0)] = PosIndexStanding::ACTIVE;
    const PosSigningEntry bare = Entry(PosSignKind::PARTIAL, -1, 0xc1, 0);
    // Standing, it refuses a bare hash for good.
    BOOST_CHECK(!PosSigningCheckNow(bare, 1000, 1, Hash32(0xc0)).ok);
    BOOST_CHECK(!PosSigningCheckNow(bare, 1000 + 50 * round, 1, Hash32(0xc0)).ok);
    g_index[Hash32(0xc0)] = PosIndexStanding::FAILED;
    PosSignCheck c = PosSigningCheckNow(bare, 10000, 0, Hash32(0xbf));
    BOOST_CHECK(!c.ok);
    BOOST_CHECK(c.bound == Hash32(0xc0));
    BOOST_CHECK(c.why.find("give the block") != std::string::npos);
    BOOST_CHECK(!PosSigningCheckNow(bare, 10000 + round - 1, 0, Hash32(0xbf)).ok);
    BOOST_CHECK(PosSigningCheckNow(bare, 10000 + round, 0, Hash32(0xbf)).ok);
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
}

BOOST_FIXTURE_TEST_CASE(the_start_scan_reads_only_the_window_of_a_testnet_sized_index, TestingSetup)
{
    // An index of the testnet's size (about 214,000 blocks), one Bitcoin
    // block per ten (60 s blocks), every block certified; and two certified
    // blocks off the active chain, one in the window and one below it.
    constexpr int N = 214000;
    const bool saved_pos = g_con_pos, saved_anchor = g_con_bitcoin_anchor;
    g_con_pos = true;
    g_con_bitcoin_anchor = true;
    PosSigningRecordResetForTesting();
    ChainstateManager& chainman = *m_node.chainman;
    std::vector<std::unique_ptr<CBlockIndex>> made;
    std::vector<uint256> hashes;
    LOCK(cs_main);
    CBlockIndex* const old_tip = chainman.ActiveChain().Tip();
    CBlockIndex* prev = nullptr;
    const auto add = [&](CBlockIndex* parent, int height, uint32_t anchor) {
        made.push_back(std::make_unique<CBlockIndex>());
        CBlockIndex* p = made.back().get();
        p->pprev = parent;
        p->nHeight = height;
        p->m_anchor_height = anchor;
        p->m_anchor_hash = GetRandHash();
        p->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA;
        p->m_pos_countersigs = 3;
        p->m_pos_certified = true;
        p->m_pos_cert_known = true;
        const auto it = chainman.m_blockman.m_block_index.emplace(GetRandHash(), p).first;
        p->phashBlock = &it->first;
        hashes.push_back(it->first);
        return p;
    };
    for (int h = 0; h < N; ++h) prev = add(prev, h, (uint32_t)(h / 10));
    for (CBlockIndex* p = prev; p; p = p->pprev) p->BuildSkip();
    chainman.ActiveChain().SetTip(prev);
    const uint32_t tip_anchor = prev->m_anchor_height;
    CBlockIndex* side_in = add(prev->GetAncestor(N - 100)->pprev, N - 100, tip_anchor - 10);
    CBlockIndex* side_out = add(prev->GetAncestor(N - 5000)->pprev, N - 5000, tip_anchor - 500);
    // A side block in the window that failed after it connected (an
    // operator's invalidateblock), and an unmarked child above it; and a side
    // block the anchor watcher dropped.
    CBlockIndex* side_failed = add(prev->GetAncestor(N - 50)->pprev, N - 50, tip_anchor - 5);
    side_failed->nStatus |= BLOCK_FAILED_VALID;
    CBlockIndex* side_child = add(side_failed, N - 49, tip_anchor - 5);
    CBlockIndex* side_orphaned = add(prev->GetAncestor(N - 40)->pprev, N - 40, tip_anchor - 4);
    side_orphaned->nStatus |= BLOCK_FAILED_VALID | BLOCK_FAILED_ANCHOR;
    const auto t0 = std::chrono::steady_clock::now();
    PosSigningNoteIndexAtStart(chainman);
    const double ms = std::chrono::duration<double, std::milli>(std::chrono::steady_clock::now() - t0).count();
    BOOST_TEST_MESSAGE("start scan over " << chainman.m_blockman.m_block_index.size() << " index entries: " << ms << " ms");
    size_t held = 0, side = 0;
    for (const PosSigningHeld& h : PosSigningHeldBlocks()) {
        ++held;
        BOOST_CHECK(h.certified && !h.signed_here);
        side += h.hash == side_in->GetBlockHash() || h.hash == side_failed->GetBlockHash() ||
                h.hash == side_child->GetBlockHash() || h.hash == side_orphaned->GetBlockHash();
        BOOST_CHECK(h.hash != side_out->GetBlockHash());
        BOOST_CHECK(tip_anchor <= h.anchor_height + POS_SIGNING_RECORD_WINDOW);
    }
    // The window: anchors from tip_anchor - 144, ten blocks each, plus the
    // tip's own partial anchor; and the four side blocks in it, the failed
    // ones included.
    BOOST_CHECK_EQUAL(held, (size_t)(POS_SIGNING_RECORD_WINDOW * 10 + (N - 1) % 10 + 1 + 4));
    BOOST_CHECK_EQUAL(side, 4U);
    // What the block index says of each, as the check reads it.
    const auto standing = [&](const CBlockIndex* p) { return PosSigningIndexStanding(chainman, p->GetBlockHash(), uint256()).standing; };
    BOOST_CHECK(standing(prev) == PosIndexStanding::ACTIVE);
    BOOST_CHECK(standing(side_in) == PosIndexStanding::OFF_ACTIVE);
    BOOST_CHECK(standing(side_failed) == PosIndexStanding::FAILED);
    BOOST_CHECK(standing(side_child) == PosIndexStanding::FAILED); // through its parent, with no mark of its own
    BOOST_CHECK(standing(side_orphaned) == PosIndexStanding::ORPHANED);
    // The watcher's mark names the anchor it dropped the block for, read at
    // the bottom of the failed run, for a child with no mark of its own too;
    // a run below it that failed for another reason is not hidden by it.
    CBlockIndex* orphan_child = add(side_orphaned, N - 39, tip_anchor - 3);
    orphan_child->nStatus |= BLOCK_FAILED_CHILD;
    for (const CBlockIndex* p : {(const CBlockIndex*)side_orphaned, (const CBlockIndex*)orphan_child}) {
        const PosIndexState st = PosSigningIndexStanding(chainman, p->GetBlockHash(), uint256());
        BOOST_REQUIRE_EQUAL(st.orphan_anchors.size(), 1U);
        BOOST_CHECK_EQUAL(st.orphan_anchors[0].first, side_orphaned->m_anchor_height);
        BOOST_CHECK(st.orphan_anchors[0].second == side_orphaned->m_anchor_hash);
        BOOST_CHECK(!st.failed_otherwise);
    }
    CBlockIndex* over_failed = add(side_child, N - 48, tip_anchor - 4);
    over_failed->nStatus |= BLOCK_FAILED_VALID | BLOCK_FAILED_ANCHOR;
    const PosIndexState mixed = PosSigningIndexStanding(chainman, over_failed->GetBlockHash(), uint256());
    BOOST_CHECK(mixed.standing == PosIndexStanding::ORPHANED);
    BOOST_CHECK_EQUAL(mixed.orphan_anchors.size(), 1U);
    BOOST_CHECK(mixed.failed_otherwise);
    // A block the index does not hold stands as its parent.
    BOOST_CHECK(PosSigningIndexStanding(chainman, GetRandHash(), prev->GetBlockHash()).standing == PosIndexStanding::OFF_ACTIVE);
    BOOST_CHECK(PosSigningIndexStanding(chainman, GetRandHash(), side_child->GetBlockHash()).standing == PosIndexStanding::FAILED);
    BOOST_CHECK(PosSigningIndexStanding(chainman, GetRandHash(), GetRandHash()).standing == PosIndexStanding::UNKNOWN);
    BOOST_CHECK(ms < 1000.0);
    // What a node that never signs pays: one note per connected block, and at
    // each block index write a pass over the blocks the window keeps.
    const auto t1 = std::chrono::steady_clock::now();
    for (int i = 0; i < 1000; ++i) {
        PosSigningNoteCertificate(PosCertifiedBlock{GetRandHash(), N + i, uint256(), tip_anchor, GetRandHash()}, PosCertRoute::CONNECTED);
    }
    const auto t2 = std::chrono::steady_clock::now();
    PosSigningRecordIndexWritten(N + 1000, tip_anchor, [](const uint256&) { return true; });
    const auto t3 = std::chrono::steady_clock::now();
    using us = std::chrono::duration<double, std::micro>;
    const double per_block = us(t2 - t1).count() / 1000, per_write = us(t3 - t2).count();
    const size_t kept = PosSigningHeldBlocks().size();
    BOOST_TEST_MESSAGE("per connected block: " << per_block << " us; one block index write with " << kept
                       << " certified blocks kept: " << per_write << " us");
    BOOST_CHECK(PosSigningRecordEntries().empty());
    // Leave the index as it was.
    chainman.ActiveChain().SetTip(old_tip);
    for (const uint256& h : hashes) chainman.m_blockman.m_block_index.erase(h);
    PosSigningRecordResetForTesting();
    g_con_pos = saved_pos;
    g_con_bitcoin_anchor = saved_anchor;
}

BOOST_FIXTURE_TEST_CASE(a_revival_counts_only_for_the_block_it_revives, TestingSetup)
{
    // Off the active chain (genesis): W fails (an operator's invalidateblock)
    // with X above it, failed through W, and Y above X; A fails on a branch of
    // its own; V is a valid side block. X's revival number moves only when
    // the marks of X or of an ancestor of X are cleared.
    // The entries go into this test's block index, which owns them and frees
    // them with the fixture.
    ChainstateManager& chainman = *m_node.chainman;
    LOCK(cs_main);
    CChainState& cs = chainman.ActiveChainstate();
    CBlockIndex* const genesis = chainman.ActiveChain().Tip();
    const auto add = [&](CBlockIndex* parent, uint32_t status) {
        CBlockIndex* p = new CBlockIndex();
        p->pprev = parent;
        p->nHeight = parent->nHeight + 1;
        p->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA | status;
        const auto it = chainman.m_blockman.m_block_index.emplace(GetRandHash(), p).first;
        p->phashBlock = &it->first;
        p->BuildSkip();
        return p;
    };
    CBlockIndex* w = add(genesis, BLOCK_FAILED_VALID);
    CBlockIndex* x = add(w, BLOCK_FAILED_CHILD);
    CBlockIndex* y = add(x, BLOCK_FAILED_CHILD);
    CBlockIndex* a = add(genesis, BLOCK_FAILED_VALID);
    CBlockIndex* v = add(genesis, 0);
    const auto revivals = [&](const CBlockIndex* p) {
        return PosSigningIndexStanding(chainman, p->GetBlockHash(), uint256()).revivals;
    };
    const auto fail_again = [&] {
        w->nStatus |= BLOCK_FAILED_VALID;
        x->nStatus |= BLOCK_FAILED_CHILD;
        y->nStatus |= BLOCK_FAILED_CHILD;
    };
    const uint64_t r0 = revivals(x);
    BOOST_CHECK_EQUAL(r0, 0U);
    // A no-op (a valid block) and another branch: unchanged.
    cs.ResetBlockFailureFlags(v);
    BOOST_CHECK_EQUAL(revivals(x), r0);
    cs.ResetBlockFailureFlags(a);
    BOOST_CHECK(!(a->nStatus & BLOCK_FAILED_MASK));
    BOOST_CHECK_EQUAL(revivals(x), r0);
    BOOST_CHECK(revivals(a) > r0);
    // The failed ancestry that made X fail: moved.
    cs.ResetBlockFailureFlags(w);
    const uint64_t r1 = revivals(x);
    BOOST_CHECK(r1 > r0);
    // X itself, and a descendant (which clears its failed ancestors): moved.
    fail_again();
    cs.ResetBlockFailureFlags(x);
    const uint64_t r2 = revivals(x);
    BOOST_CHECK(r2 > r1);
    fail_again();
    cs.ResetBlockFailureFlags(y);
    const uint64_t r3 = revivals(x);
    BOOST_CHECK(r3 > r2);
    // A certificate only, over X: revived as X is.
    BOOST_CHECK_EQUAL(PosSigningIndexStanding(chainman, GetRandHash(), x->GetBlockHash()).revivals, r3);
    // The anchor watcher's revival that marks the block failed again in the
    // same hold (its anchor is still off Bitcoin's best chain): nobody saw it
    // valid, so unchanged.
    fail_again();
    cs.ReconsiderAnchoredBlock(x, [&](const CBlockIndex* p) { return p != w; });
    BOOST_CHECK(w->nStatus & BLOCK_FAILED_MASK);
    BOOST_CHECK(x->nStatus & BLOCK_FAILED_MASK);
    BOOST_CHECK_EQUAL(revivals(x), r3);
    // ... and one that leaves it valid: moved.
    cs.ReconsiderAnchoredBlock(x, [](const CBlockIndex*) { return true; });
    BOOST_CHECK(!(x->nStatus & BLOCK_FAILED_MASK));
    const uint64_t r4 = revivals(x);
    BOOST_CHECK(r4 > r3);
    // X fails again; a later revival that clears nothing (of a valid block,
    // here V, by the watcher's path) does not take back the revival of X that
    // happened.
    fail_again();
    cs.ReconsiderAnchoredBlock(v, [](const CBlockIndex*) { return true; });
    BOOST_CHECK_EQUAL(revivals(x), r4);
    // A block that arrives above a revived one was revived with it.
    CBlockHeader above_y;
    above_y.hashPrevBlock = y->GetBlockHash();
    above_y.nTime = y->nTime + 1;
    const CBlockIndex* z = chainman.m_blockman.AddToBlockIndex(above_y);
    BOOST_CHECK(z->pprev == y);
    BOOST_CHECK_EQUAL(revivals(z), r4);
}

BOOST_FIXTURE_TEST_CASE(no_number_of_revivals_elsewhere_moves_a_block, TestingSetup)
{
    // X is failed through W (an operator's invalidateblock), off the active
    // chain; A is a block on another branch that fails and is revived again
    // and again, far more often than any bound on a history of revivals
    // (4,096 on the head this replaced). X's number never moves, and the
    // revival of X's own ancestry still moves it afterwards.
    ChainstateManager& chainman = *m_node.chainman;
    LOCK(cs_main);
    CChainState& cs = chainman.ActiveChainstate();
    CBlockIndex* const genesis = chainman.ActiveChain().Tip();
    const auto add = [&](CBlockIndex* parent, uint32_t status) {
        CBlockIndex* p = new CBlockIndex();
        p->pprev = parent;
        p->nHeight = parent->nHeight + 1;
        p->nStatus = BLOCK_VALID_SCRIPTS | BLOCK_HAVE_DATA | status;
        const auto it = chainman.m_blockman.m_block_index.emplace(GetRandHash(), p).first;
        p->phashBlock = &it->first;
        p->BuildSkip();
        return p;
    };
    const auto revivals = [&](const CBlockIndex* p) {
        return PosSigningIndexStanding(chainman, p->GetBlockHash(), uint256()).revivals;
    };
    CBlockIndex* w = add(genesis, 0);
    CBlockIndex* x = add(w, 0);
    CBlockIndex* a = add(genesis, 0);
    // X revived once, then failed again: its number is that revival's.
    w->nStatus |= BLOCK_FAILED_VALID;
    x->nStatus |= BLOCK_FAILED_CHILD;
    cs.ResetBlockFailureFlags(w);
    const uint64_t rx = revivals(x);
    BOOST_CHECK(rx > 0);
    w->nStatus |= BLOCK_FAILED_VALID;
    x->nStatus |= BLOCK_FAILED_CHILD;
    for (int i = 1; i <= 5000; ++i) {
        a->nStatus |= BLOCK_FAILED_VALID;
        cs.ResetBlockFailureFlags(a);
        if (revivals(x) != rx) {
            BOOST_ERROR("revival " << i << " of another branch moved X's number from " << rx << " to " << revivals(x));
            break;
        }
    }
    BOOST_CHECK(revivals(a) > rx);
    // A block never revived keeps 0 through all of it.
    BOOST_CHECK_EQUAL(revivals(add(genesis, 0)), 0U);
    cs.ResetBlockFailureFlags(w);
    BOOST_CHECK(revivals(x) > revivals(a));
}

namespace {
//! A round-bound entry for block `tag` at (height, parent `parent_tag`), anchored at `anchor_tag`.
PosSigningEntry RoundVote(PosSignKind kind, int height, unsigned char parent_tag, unsigned char tag, unsigned char anchor_tag,
                          uint32_t anchor_height, uint32_t round = 0)
{
    return PosSigningRoundEntryFor(kind, height, Hash32(parent_tag), round, Hash32(tag), anchor_height, Hash32(anchor_tag), CPubKey());
}
} // namespace

// §12 across parents at one height: a precommit, and an escape signature, hold
// their height as today's share does, for a vote on another parent: a query
// and one silent round free it. On the vote's own parent the lock decides
// (§7), so the check does not hold it there. A prevote binds nothing and only
// a certified block refuses it.
BOOST_AUTO_TEST_CASE(round_precommits_hold_their_height_across_parents)
{
    AnchoredChain anchored;
    Fresh();
    const int64_t round = PosSigningRoundMs();
    BOOST_CHECK(PosSigningRecordAppend(RoundVote(PosSignKind::PRECOMMIT, 60, 0x51, 0x61, 0xa1, 500, 1)));
    // Another parent at 60: a precommit and an escape signature wait one round.
    const PosSigningEntry y = RoundVote(PosSignKind::PRECOMMIT, 60, 0x52, 0x62, 0xa1, 500, 0);
    PosSignCheck c = PosSigningCheckNow(y, 10000);
    BOOST_CHECK(!c.ok);
    BOOST_CHECK(c.bound == Hash32(0x61));
    BOOST_CHECK(!PosSigningCheckNow(RoundVote(PosSignKind::ESCAPE_SIG, 60, 0x52, 0x62, 0xa1, 500), 10000 + round - 1).ok);
    BOOST_CHECK(PosSigningCheckNow(y, 10000 + round).ok);
    // The same parent: the lock's business, not the share-lock's.
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(RoundVote(PosSignKind::PRECOMMIT, 60, 0x51, 0x61, 0xa1, 500, 1)));
    BOOST_CHECK(PosSigningCheckNow(RoundVote(PosSignKind::PRECOMMIT, 60, 0x51, 0x63, 0xa1, 500, 2), 10000).ok);
    // A prevote on another parent: free.
    BOOST_CHECK(PosSigningCheckNow(RoundVote(PosSignKind::PREVOTE, 60, 0x52, 0x62, 0xa1, 500, 0), 10000).ok);
    // An escape signature binds like a precommit.
    BOOST_CHECK(PosSigningRecordAppend(RoundVote(PosSignKind::ESCAPE_SIG, 61, 0x61, 0x71, 0xa2, 503)));
    BOOST_CHECK(!PosSigningCheckNow(RoundVote(PosSignKind::PRECOMMIT, 61, 0x64, 0x72, 0xa2, 503, 0), 20000).ok);
    // A certified block at 62 binds the height for good, on its own parent too,
    // for a prevote as for a precommit.
    Certify(0x81, 62, 0xa2, 503, PosCertRoute::CONNECTED, Hash32(0x71));
    BOOST_CHECK(!PosSigningCheckNow(RoundVote(PosSignKind::PREVOTE, 62, 0x71, 0x82, 0xa2, 503, 3), 30000).ok);
    BOOST_CHECK(!PosSigningCheckNow(RoundVote(PosSignKind::PRECOMMIT, 62, 0x71, 0x82, 0xa2, 503, 3), 30000 + 10 * round).ok);
    BOOST_CHECK(PosSigningCheckNow(RoundVote(PosSignKind::PRECOMMIT, 62, 0x71, 0x81, 0xa2, 503, 3), 30000).ok); // the certified block itself
}

// §12, the second arm: what a member precommitted, escape-signed or (below
// the round height) shared at H binds it at H + 1 on a parent that is a rival
// of that block (PosSigningBoundAt), until it escapes; a block whose anchor
// Bitcoin replaced binds nothing for a parent that cannot share its history.
BOOST_AUTO_TEST_CASE(round_votes_bind_the_second_arm)
{
    AnchoredChain anchored;
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(RoundVote(PosSignKind::PRECOMMIT, 70, 0x51, 0x61, 0xa1, 500, 2)));
    // At 71 on parent P (0x62, a rival of 0x61 at 70): bound by 0x61.
    const PosSigningEntry on_p = RoundVote(PosSignKind::PRECOMMIT, 71, 0x62, 0x62, 0xa1, 500);
    std::optional<PosBoundBlock> b = PosSigningBoundAt(70, Hash32(0x62), on_p, 10000);
    BOOST_REQUIRE(b);
    BOOST_CHECK(b->hash == Hash32(0x61));
    // On the signed block itself as parent: nothing binds.
    BOOST_CHECK(!PosSigningBoundAt(70, Hash32(0x61), RoundVote(PosSignKind::PRECOMMIT, 71, 0x61, 0x61, 0xa1, 500), 10000));
    // A prevote binds no arm.
    BOOST_CHECK(PosSigningRecordAppend(RoundVote(PosSignKind::PREVOTE, 72, 0x51, 0x65, 0xa1, 500, 0)));
    BOOST_CHECK(!PosSigningBoundAt(72, Hash32(0x66), RoundVote(PosSignKind::PRECOMMIT, 73, 0x66, 0x66, 0xa1, 500), 10000));
    // Bitcoin replaces 0x61's anchor, and P's anchor is on another branch: free.
    g_verdicts[Hash32(0xa1)] = PosAnchorStanding::GONE;
    PosSigningParentMoved(499);
    g_ancestors[{Hash32(0xa3), 500}] = Hash32(0xa9);
    BOOST_CHECK(!PosSigningBoundAt(70, Hash32(0x62), RoundVote(PosSignKind::PRECOMMIT, 71, 0x62, 0x62, 0xa3, 501), 20000));
    // A legacy share at the height below the round height binds the arm there.
    Fresh();
    g_verdicts.clear();
    BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::SHARE, 79, 0x91, 0xa4, 510)));
    b = PosSigningBoundAt(79, Hash32(0x92), RoundVote(PosSignKind::PRECOMMIT, 80, 0x92, 0x92, 0xa4, 510), 30000);
    BOOST_REQUIRE(b);
    BOOST_CHECK(b->hash == Hash32(0x91));
}

// KR188 H2 / RV136 M1, §8: an escape signature on W binds as today's share:
// no prevote, precommit or escape signature at its height, on its own parent
// as on another, until W's certificate was asked for and one round passed
// with none. KR188 H3: a precommit on X releases an escape signature on its
// own parent only the same way (query, one silent round), not by round
// arithmetic alone.
BOOST_AUTO_TEST_CASE(round_escape_signature_binds_as_a_share)
{
    AnchoredChain anchored;
    Fresh();
    const int64_t round = PosSigningRoundMs();
    BOOST_CHECK(PosSigningRecordAppend(RoundVote(PosSignKind::ESCAPE_SIG, 90, 0x51, 0x61, 0xa1, 500)));
    // The condition withdrawn, rounds resume at (90, 0x51): Y is not voted at once.
    PosSignCheck c = PosSigningCheckNow(RoundVote(PosSignKind::PREVOTE, 90, 0x51, 0x62, 0xa1, 500, 6), 10000);
    BOOST_CHECK(!c.ok);
    BOOST_CHECK(c.bound == Hash32(0x61));
    BOOST_CHECK(!PosSigningCheckNow(RoundVote(PosSignKind::PRECOMMIT, 90, 0x51, 0x62, 0xa1, 500, 6), 10000).ok);
    BOOST_CHECK(!PosSigningCheckNow(RoundVote(PosSignKind::PREVOTE, 90, 0x52, 0x63, 0xa1, 500, 0), 10000).ok); // another parent
    // One silent round after the query: free.
    BOOST_CHECK(!PosSigningCheckNow(RoundVote(PosSignKind::PREVOTE, 90, 0x51, 0x62, 0xa1, 500, 6), 10000 + round - 1).ok);
    BOOST_CHECK(PosSigningCheckNow(RoundVote(PosSignKind::PREVOTE, 90, 0x51, 0x62, 0xa1, 500, 6), 10000 + round).ok);
    // H3: a precommit on X at (91, 0x61), then an escape signature on Y there:
    // only after the query and one silent round.
    BOOST_CHECK(PosSigningRecordAppend(RoundVote(PosSignKind::PRECOMMIT, 91, 0x61, 0x71, 0xa2, 503, 2)));
    c = PosSigningCheckNow(RoundVote(PosSignKind::ESCAPE_SIG, 91, 0x61, 0x72, 0xa2, 503), 20000);
    BOOST_CHECK(!c.ok);
    BOOST_CHECK(c.bound == Hash32(0x71));
    BOOST_CHECK(PosSigningCheckNow(RoundVote(PosSignKind::ESCAPE_SIG, 91, 0x61, 0x72, 0xa2, 503), 20000 + round).ok);
    // A precommit on its own parent stays the lock's business.
    BOOST_CHECK(PosSigningCheckNow(RoundVote(PosSignKind::PRECOMMIT, 91, 0x61, 0x73, 0xa2, 503, 4), 30000).ok);
}

// KR188 H1 (the lead's ruling): the share-lock's timed release at H frees the
// same-height check, never the round arm at H + 1, whose releases are keyed on
// the parent chain (§12). Today's arm (escape_frees) keeps its behaviour.
BOOST_AUTO_TEST_CASE(round_arm_is_not_freed_by_the_timed_release)
{
    AnchoredChain anchored;
    Fresh();
    const int64_t round = PosSigningRoundMs();
    BOOST_CHECK(PosSigningRecordAppend(RoundVote(PosSignKind::PRECOMMIT, 100, 0x51, 0x61, 0xa1, 500, 1)));
    // At 100 on another parent: refused, a query, then free after a silent round.
    const PosSigningEntry rival = RoundVote(PosSignKind::PRECOMMIT, 100, 0x52, 0x62, 0xa1, 500, 0);
    BOOST_CHECK(!PosSigningCheckNow(rival, 10000).ok);
    BOOST_CHECK(PosSigningCheckNow(rival, 10000 + round).ok);
    BOOST_CHECK_EQUAL(StateOf(Hash32(0x61)), "escaped");
    // At 101 on P (0x62, a rival of 0x61): the round arm still binds.
    const PosSigningEntry on_p = RoundVote(PosSignKind::PRECOMMIT, 101, 0x62, 0x62, 0xa1, 500);
    const std::optional<PosBoundBlock> b = PosSigningBoundAt(100, Hash32(0x62), on_p, 10000 + 2 * round, /*escape_frees=*/false);
    BOOST_REQUIRE(b);
    BOOST_CHECK(b->hash == Hash32(0x61));
    // Today's arm is freed by that escape.
    BOOST_CHECK(!PosSigningBoundAt(100, Hash32(0x62), on_p, 10000 + 2 * round));
}

// The lead's ruling on §8's first bullet: an escape signature on W whose
// Bitcoin anchor was replaced releases after its query and one silent round,
// even for a block that could share W's Bitcoin history; a precommit (or a
// share) on such a block keeps R1's hold with no timer.
BOOST_AUTO_TEST_CASE(round_escape_released_after_its_anchor_is_replaced)
{
    AnchoredChain anchored;
    Fresh();
    const int64_t round = PosSigningRoundMs();
    BOOST_CHECK(PosSigningRecordAppend(RoundVote(PosSignKind::ESCAPE_SIG, 110, 0x51, 0x61, 0xa1, 500)));
    BOOST_CHECK(PosSigningRecordAppend(RoundVote(PosSignKind::PRECOMMIT, 111, 0x52, 0x71, 0xa1, 500, 2)));
    // Bitcoin replaces A (500); the blocks to sign are anchored at 499, below
    // it on its own ancestry, so they can share A's history.
    g_verdicts[Hash32(0xa1)] = PosAnchorStanding::GONE;
    PosSigningParentMoved(498);
    g_ancestors[{Hash32(0xa1), 499}] = Hash32(0xa0);
    const PosSigningEntry y = RoundVote(PosSignKind::PREVOTE, 110, 0x51, 0x62, 0xa0, 499, 3);
    PosSignCheck c = PosSigningCheckNow(y, 10000);
    BOOST_CHECK(!c.ok);
    BOOST_CHECK(c.bound == Hash32(0x61));
    BOOST_CHECK(!PosSigningCheckNow(y, 10000 + round - 1).ok);
    BOOST_CHECK(PosSigningCheckNow(y, 10000 + round).ok); // the escape signer resumes
    BOOST_CHECK(PosSigningCheckNow(y, 10000 + 3 * round).ok);
    // The precommit signer is still held, however long, for a block on A's history.
    const PosSigningEntry z = RoundVote(PosSignKind::PRECOMMIT, 111, 0x53, 0x72, 0xa0, 499, 3);
    BOOST_CHECK(!PosSigningCheckNow(z, 10000).ok);
    BOOST_CHECK(!PosSigningCheckNow(z, 10000 + 10 * round).ok);
}

// RV138 M1: the timed release after a replaced anchor is for an escape
// signature alone. On W itself, an escape signature beside this member's own
// precommit on W, or beside a certificate it holds for W, keeps R1's hold.
BOOST_AUTO_TEST_CASE(round_escape_release_excludes_own_precommit_and_certificate)
{
    AnchoredChain anchored;
    Fresh();
    const int64_t round = PosSigningRoundMs();
    BOOST_CHECK(PosSigningRecordAppend(RoundVote(PosSignKind::PRECOMMIT, 120, 0x51, 0x61, 0xa1, 500, 2)));
    BOOST_CHECK(PosSigningRecordAppend(RoundVote(PosSignKind::ESCAPE_SIG, 120, 0x51, 0x61, 0xa1, 500)));
    BOOST_CHECK(PosSigningRecordAppend(RoundVote(PosSignKind::ESCAPE_SIG, 121, 0x52, 0x71, 0xa1, 500)));
    Certify(0x71, 121, 0xa1, 500, PosCertRoute::CONNECTED, Hash32(0x52));
    g_verdicts[Hash32(0xa1)] = PosAnchorStanding::GONE;
    PosSigningParentMoved(498);
    g_ancestors[{Hash32(0xa1), 499}] = Hash32(0xa0);
    for (const int64_t later : {round, 10 * round}) {
        BOOST_CHECK(!PosSigningCheckNow(RoundVote(PosSignKind::PREVOTE, 120, 0x51, 0x62, 0xa0, 499, 3), 10000).ok);
        BOOST_CHECK(!PosSigningCheckNow(RoundVote(PosSignKind::PREVOTE, 120, 0x51, 0x62, 0xa0, 499, 3), 10000 + later).ok);
        BOOST_CHECK(!PosSigningCheckNow(RoundVote(PosSignKind::PREVOTE, 121, 0x52, 0x72, 0xa0, 499, 3), 10000 + later).ok);
    }
}

// RV138 M2: the round arm's own lookup (the producer's RoundArmHolds calls
// exactly this) after a timed release at H still finds the signed block.
BOOST_AUTO_TEST_CASE(round_arm_lookup_after_a_timed_release)
{
    AnchoredChain anchored;
    Fresh();
    const int64_t round = PosSigningRoundMs();
    BOOST_CHECK(PosSigningRecordAppend(RoundVote(PosSignKind::PRECOMMIT, 130, 0x51, 0x61, 0xa1, 500, 1)));
    const PosSigningEntry rival = RoundVote(PosSignKind::PRECOMMIT, 130, 0x52, 0x62, 0xa1, 500, 0);
    BOOST_CHECK(!PosSigningCheckNow(rival, 10000).ok);
    BOOST_CHECK(PosSigningCheckNow(rival, 10000 + round).ok); // released at H
    const std::optional<PosBoundBlock> b = PosSigningRoundArmBound(130, Hash32(0x62), 500, Hash32(0xa1), 10000 + 2 * round);
    BOOST_REQUIRE(b);
    BOOST_CHECK(b->hash == Hash32(0x61));
}

// RV141 M1: the producer's arm (PosRoundArmRival, which RoundArmHolds calls)
// after a timed release at H still holds the member on the parent P.
BOOST_AUTO_TEST_CASE(round_arm_rival_after_a_timed_release)
{
    AnchoredChain anchored;
    Fresh();
    const int64_t round = PosSigningRoundMs();
    BOOST_CHECK(PosSigningRecordAppend(RoundVote(PosSignKind::PRECOMMIT, 130, 0x51, 0x61, 0xa1, 500, 1)));
    const PosSigningEntry rival = RoundVote(PosSignKind::PRECOMMIT, 130, 0x52, 0x62, 0xa1, 500, 0);
    BOOST_CHECK(!PosSigningCheckNow(rival, 10000).ok);
    BOOST_CHECK(PosSigningCheckNow(rival, 10000 + round).ok); // released at H
    const uint256 p_hash = Hash32(0x62);
    CBlockIndex p;
    p.phashBlock = &p_hash;
    p.nHeight = 130;
    p.m_anchor_height = 500;
    p.m_anchor_hash = Hash32(0xa1);
    const auto no = [] { return false; };
    const std::optional<PosBoundBlock> b = PosRoundArmRival(&p, 10000 + 2 * round, round, true, no, no);
    BOOST_REQUIRE(b);
    BOOST_CHECK(b->hash == Hash32(0x61));
    // Its releases: P final here, or P carrying the escaping-stall evidence.
    BOOST_CHECK(!PosRoundArmRival(&p, 10000 + 2 * round, round, true, [] { return true; }, no));
    BOOST_CHECK(!PosRoundArmRival(&p, 10000 + 2 * round, round, true, no, [] { return true; }));
}

// RV141 L1: a recorded vote that was never sent carries a withheld mark, which
// survives a restart, binds nothing of its own and leaves the vote binding.
BOOST_AUTO_TEST_CASE(round_withheld_mark)
{
    AnchoredChain anchored;
    Fresh();
    const PosSigningEntry esc = RoundVote(PosSignKind::ESCAPE_SIG, 140, 0x51, 0x61, 0xa1, 500);
    const PosSigningEntry pre = RoundVote(PosSignKind::PREVOTE, 140, 0x51, 0x63, 0xa1, 500, 2);
    BOOST_CHECK(PosSigningRecordAppend(esc));
    BOOST_CHECK(PosSigningRecordAppend(pre));
    BOOST_CHECK(!PosSigningRoundWithheld((uint8_t)PosSignKind::ESCAPE_SIG, CPubKey(), 140, Hash32(0x51), 0, Hash32(0x61)));
    BOOST_CHECK(PosSigningRecordWithheld(esc));
    BOOST_CHECK(!PosSigningRecordWithheld(PosSigningRoundEntryFor(PosSignKind::STORED_PROPOSAL, 140, Hash32(0x51), 0, Hash32(0x64), 500,
                                                                   Hash32(0xa1), CPubKey())));
    BOOST_CHECK(PosSigningRoundWithheld((uint8_t)PosSignKind::ESCAPE_SIG, CPubKey(), 140, Hash32(0x51), 0, Hash32(0x61)));
    BOOST_CHECK(!PosSigningRoundWithheld((uint8_t)PosSignKind::PREVOTE, CPubKey(), 140, Hash32(0x51), 2, Hash32(0x63)));
    std::string error;
    BOOST_REQUIRE(Reload(error));
    BOOST_CHECK(PosSigningRoundWithheld((uint8_t)PosSignKind::ESCAPE_SIG, CPubKey(), 140, Hash32(0x51), 0, Hash32(0x61)));
    BOOST_CHECK(!PosSigningRoundWithheld((uint8_t)PosSignKind::PREVOTE, CPubKey(), 140, Hash32(0x51), 2, Hash32(0x63)));
    // The escape signature, withheld, still binds its height as if sent: a
    // prevote on another block at 140 is refused.
    BOOST_CHECK(!PosSigningCheckNow(RoundVote(PosSignKind::PREVOTE, 140, 0x51, 0x65, 0xa1, 500, 3), 10000).ok);
    // The record lists the mark beside its vote.
    size_t marks = 0;
    for (const PosSigningEntry& e : PosSigningRecordEntries()) marks += e.kind == ((uint8_t)PosSignKind::ESCAPE_SIG | POS_SIGN_WITHHELD);
    BOOST_CHECK_EQUAL(marks, 1u);
}

// RV145 L2: the producer's record parts (PosRoundGateParts): the gate's check
// and append, and a recorded vote not sent gets the gate's withheld mark.
BOOST_AUTO_TEST_CASE(round_gate_parts_mark_a_withheld_vote)
{
    AnchoredChain anchored;
    Fresh();
    PosSigningGate gate(RoundVote(PosSignKind::PRECOMMIT, 150, 0x51, 0x61, 0xa1, 500, 1), 10000);
    PosRoundOwnVoteParts parts = PosRoundGateParts(gate, 150, 1, PosVoteKind::PRECOMMIT);
    BOOST_CHECK(parts.allowed());
    BOOST_CHECK(parts.record());
    BOOST_CHECK(PosSigningRoundRecorded((uint8_t)PosSignKind::PRECOMMIT, CPubKey(), 150, Hash32(0x51), 1));
    BOOST_CHECK(!PosSigningRoundWithheld((uint8_t)PosSignKind::PRECOMMIT, CPubKey(), 150, Hash32(0x51), 1, Hash32(0x61)));
    parts.withhold();
    BOOST_CHECK(PosSigningRoundWithheld((uint8_t)PosSignKind::PRECOMMIT, CPubKey(), 150, Hash32(0x51), 1, Hash32(0x61)));
}

BOOST_AUTO_TEST_SUITE_END()
