// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pos_signing_record.h>

#include <pos.h>
#include <pos_producer.h>

#include <chain.h>
#include <fs.h>
#include <hash.h>
#include <key.h>
#include <key_io.h>
#include <random.h>
#include <rpc/client.h>
#include <rpc/request.h>
#include <rpc/server.h>
#include <shutdown.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <util/strencodings.h>
#include <util/translation.h>
#include <validation.h>
#include <util/system.h>
#include <warnings.h>

#ifndef WIN32
#include <sys/stat.h>
#endif

#include <boost/test/unit_test.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <map>
#include <mutex>
#include <set>
#include <thread>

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
fs::path CertsFile() { return gArgs.GetDataDirNet() / "poscerts.dat"; }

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

fs::path MarkFile() { return gArgs.GetDataDirNet() / "possigned.mark"; }

std::vector<unsigned char> FileBytes(const fs::path& path)
{
    std::vector<unsigned char> b(fs::file_size(path));
    FILE* f = fsbridge::fopen(path, "rb");
    BOOST_REQUIRE(f);
    BOOST_REQUIRE_EQUAL(fread(b.data(), 1, b.size(), f), b.size());
    fclose(f);
    return b;
}

//! One slot of possigned.mark as the test reads it, by its own layout:
//! magic(4) "SGM1" | version(1) | genesis(32) | sequence(8) | high(4) | low(4)
//! | tail sector(8) | checksum(32, the double SHA-256 of the 61 bytes before
//! it), at 4096 x slot.
struct MarkSlotSeen {
    bool whole{false};
    uint64_t seq{0};
    int32_t high{-1};
    int32_t low{-1};
    uint64_t sector{0};
};

constexpr uint32_t MARK_MAGIC_SEEN = 0x314D4753; // "SGM1"

MarkSlotSeen SeeMarkSlot(const std::vector<unsigned char>& file, size_t slot)
{
    MarkSlotSeen out;
    const size_t at = slot * 4096;
    if (file.size() < at + 93) return out;
    uint32_t magic;
    std::memcpy(&magic, &file[at], 4);
    const uint256 sum = Hash(Span<const unsigned char>(&file[at], 61));
    if (magic != MARK_MAGIC_SEEN || file[at + 4] != 1 || std::memcmp(&file[at + 5], GENESIS.begin(), 32) != 0 ||
        std::memcmp(&file[at + 61], sum.begin(), 32) != 0) {
        return out;
    }
    out.whole = true;
    std::memcpy(&out.seq, &file[at + 37], 8);
    std::memcpy(&out.high, &file[at + 45], 4);
    std::memcpy(&out.low, &file[at + 49], 4);
    std::memcpy(&out.sector, &file[at + 53], 8);
    return out;
}

//! The newest whole slot of possigned.mark (the highest sequence).
MarkSlotSeen NewestMarkSlot()
{
    const std::vector<unsigned char> m = FileBytes(MarkFile());
    const MarkSlotSeen s0 = SeeMarkSlot(m, 0);
    const MarkSlotSeen s1 = SeeMarkSlot(m, 1);
    if (!s1.whole) return s0;
    if (!s0.whole) return s1;
    return s1.seq > s0.seq ? s1 : s0;
}

//! Write slot `slot` of possigned.mark whole, as a binary would: its version,
//! chain, sequence, high, low and tail sector, with its checksum made right.
void WriteMarkSlot(size_t slot, uint8_t version, const uint256& genesis, uint64_t seq, int32_t high, int32_t low,
                   uint64_t sector)
{
    std::vector<unsigned char> b(4096, 0);
    std::memcpy(&b[0], &MARK_MAGIC_SEEN, 4);
    b[4] = version;
    std::memcpy(&b[5], genesis.begin(), 32);
    std::memcpy(&b[37], &seq, 8);
    std::memcpy(&b[45], &high, 4);
    std::memcpy(&b[49], &low, 4);
    std::memcpy(&b[53], &sector, 8);
    const uint256 sum = Hash(Span<const unsigned char>(b.data(), 61));
    std::memcpy(&b[61], sum.begin(), 32);
    FILE* f = fsbridge::fopen(MarkFile(), "r+b");
    BOOST_REQUIRE(f);
    BOOST_REQUIRE_EQUAL(fseek(f, (long)(slot * 4096), SEEK_SET), 0);
    BOOST_REQUIRE_EQUAL(fwrite(b.data(), 1, b.size(), f), b.size());
    fclose(f);
}

//! Whether the hold for an unreadable end of the record holds `height` now.
bool HoldHolds(int height)
{
    const PosSigningDamagedHold h = PosSigningGetDamagedHold();
    return h.active && height >= h.floor && (h.top < 0 || height <= h.top) && !h.released.count(height);
}

//! A proposal at `height` checked at `now_ms`: refused only by a certified
//! block there and by the hold for an unreadable end of the record. Returns
//! whether the hold refused it.
bool HoldRefuses(int height, int64_t now_ms)
{
    const PosSignCheck c = PosSigningCheckNow(Entry(PosSignKind::PROPOSAL, height, 0xf0, 0), now_ms);
    return !c.ok && c.why.find("unreadable entry") != std::string::npos;
}

//! The stand-ins for an unreadable end of the record: (height, the tag byte
//! of the block hash: 1 one end of a bounded range, 2 every height from it up,
//! 0 an earlier version's).
std::vector<std::pair<int, unsigned char>> StandIns()
{
    std::vector<std::pair<int, unsigned char>> out;
    for (const PosSigningEntry& e : PosSigningRecordEntries()) {
        if (e.kind == (uint8_t)PosSignKind::UNREADABLE) out.emplace_back(e.height, *e.block_hash.begin());
    }
    return out;
}

//! Set the length field of the legacy frame that starts at byte `at` of the
//! record to `len`, as a torn sector might, its payload left as it was.
void SetFrameLength(uint64_t at, uint32_t len)
{
    FILE* f = fsbridge::fopen(RecordFile(), "r+b");
    BOOST_REQUIRE(f);
    BOOST_REQUIRE_EQUAL(fseek(f, (long)(at + 4), SEEK_SET), 0);
    BOOST_REQUIRE_EQUAL(fwrite(&len, 1, 4, f), 4U);
    fclose(f);
}

//! Damage slot `slot` of possigned.mark as a write cut by a power loss would:
//! one byte of its high flipped, its checksum left as it was.
void TearMarkSlot(size_t slot)
{
    FILE* f = fsbridge::fopen(MarkFile(), "r+b");
    BOOST_REQUIRE(f);
    const long at = (long)(slot * 4096 + 45);
    BOOST_REQUIRE_EQUAL(fseek(f, at, SEEK_SET), 0);
    const int c = fgetc(f);
    BOOST_REQUIRE_EQUAL(fseek(f, at, SEEK_SET), 0);
    fputc(c ^ 0x01, f);
    fclose(f);
}

void WriteFileBytes(const fs::path& path, const std::vector<unsigned char>& bytes)
{
    FILE* f = fsbridge::fopen(path, "wb");
    BOOST_REQUIRE(f);
    BOOST_REQUIRE_EQUAL(fwrite(bytes.data(), 1, bytes.size(), f), bytes.size());
    fclose(f);
}

//! A torn write of the record's last sector: every byte from `from` to the
//! end zeroed, the file's length kept.
void ZeroRecordFrom(uint64_t from)
{
    const uint64_t size = fs::file_size(RecordFile());
    BOOST_REQUIRE(from < size);
    FILE* f = fsbridge::fopen(RecordFile(), "r+b");
    BOOST_REQUIRE(f);
    BOOST_REQUIRE_EQUAL(fseek(f, (long)from, SEEK_SET), 0);
    const std::vector<unsigned char> zeros(size - from, 0);
    BOOST_REQUIRE_EQUAL(fwrite(zeros.data(), 1, zeros.size(), f), zeros.size());
    fclose(f);
}

size_t UnreadableCopies()
{
    size_t n = 0;
    for (const auto& entry : fs::directory_iterator(gArgs.GetDataDirNet())) {
        if (fs::PathToString(entry.path().filename()).rfind("possigned.dat.unreadable-", 0) == 0) ++n;
    }
    return n;
}

//! Remove the copies of the record that the hold for an unreadable entry keeps.
void RemoveUnreadableCopies()
{
    for (const auto& entry : fs::directory_iterator(gArgs.GetDataDirNet())) {
        if (fs::PathToString(entry.path().filename()).rfind("possigned.dat.unreadable-", 0) == 0) {
            std::error_code ec;
            fs::remove(entry.path(), ec);
        }
    }
}

//! A fresh, empty record for GENESIS.
void Fresh()
{
    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(MarkFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.mark.new");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(gArgs.GetDataDirNet() / "poscerts.dat.new");
    fs::remove(gArgs.GetDataDirNet() / "poscerts.dat.tmp");
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold.new");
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

struct PosSigningRecordTestingSetup : public BasicTestingSetup {
    ~PosSigningRecordTestingSetup()
    {
        PosSigningRecordResetForTesting();
    }
};

} // namespace

BOOST_FIXTURE_TEST_SUITE(pos_signing_record_tests, PosSigningRecordTestingSetup)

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

// A write killed before a frame's magic and length were whole: no synced
// entry can start there, so it is dropped as a write that never completed.
BOOST_AUTO_TEST_CASE(a_last_entry_cut_short_is_dropped)
{
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 9, 0x50, 3)));
    const uint64_t whole = fs::file_size(RecordFile());
    // A write killed part-way: a frame's magic and one byte of its length.
    AppendBytes({0x53, 0x47, 0x52, 0x31, 0xff});
    std::string error;
    BOOST_REQUIRE(Reload(error));
    BOOST_CHECK_EQUAL(PosSigningRecordEntries().size(), 1U);
    BOOST_CHECK(!PosSigningGetDamagedHold().active);
    BOOST_CHECK(PosSigningRecordDamage().empty());
    // Rewritten without it, so the next entry follows a whole one.
    BOOST_CHECK_EQUAL(fs::file_size(RecordFile()), whole);
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 10, 0x60, 0)));
    BOOST_REQUIRE(Reload(error));
    BOOST_CHECK_EQUAL(PosSigningRecordEntries().size(), 2U);
}

// A legacy frame (SGR1) whose length runs past the end of the file. No checksum
// covers that length: a write that never completed and a synced entry whose
// length field a torn sector damaged look the same, and the second may have
// been sent. Such an end of the record is held as unreadable, never dropped as
// torn; if a readable frame follows it, the file is damaged inside and the
// start is refused, as for any damage before the last entry. A round entry
// (SGR2), whose checked header carries its length, is still dropped when cut
// short (pos_round_tests round_record_torn_tail).
BOOST_AUTO_TEST_CASE(a_legacy_length_past_the_end_is_held_never_dropped)
{
    // Garbage after the last entry: a frame's magic, a length of 255, two
    // bytes. Held, not dropped.
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 9, 0x50, 3)));
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 10, 0x51, 0)));
    AppendBytes({0x53, 0x47, 0x52, 0x31, 0xff, 0x00, 0x00, 0x00, 0x01, 0x02});
    std::string error;
    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    PosSigningDamagedHold hold = PosSigningGetDamagedHold();
    BOOST_REQUIRE(hold.active);
    BOOST_CHECK_EQUAL(hold.floor, 9);
    BOOST_CHECK_EQUAL(hold.top, 10);
    BOOST_REQUIRE_EQUAL(PosSigningRecordDamage().size(), 1U);
    BOOST_CHECK(PosSigningRecordDamage()[0].last);
    BOOST_CHECK(HoldRefuses(10, 1000));
    BOOST_CHECK(!HoldRefuses(11, 1000));
    RemoveUnreadableCopies();

    // A synced entry (the last, at 121) whose length field is damaged to run
    // past the end: before, read as a write that never completed and dropped
    // with no hold, though its signature may have left. Now held.
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 120, 0x10, 0)));
    const uint64_t at = fs::file_size(RecordFile());
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 121, 0x11, 2)));
    const uint64_t end = fs::file_size(RecordFile());
    SetFrameLength(at, (uint32_t)(end - at) + 4096);
    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    hold = PosSigningGetDamagedHold();
    BOOST_REQUIRE(hold.active);
    BOOST_CHECK_EQUAL(hold.floor, 120);
    BOOST_CHECK_EQUAL(hold.top, 121);
    BOOST_CHECK_EQUAL(hold.bytes, end - at);
    BOOST_CHECK(fs::exists(fs::PathFromString(hold.copy)));
    BOOST_CHECK(HoldRefuses(121, 1000));
    BOOST_CHECK(PosSigningSignedAt(121));
    // The entry is gone from the record, the hold's stand-ins in its place.
    BOOST_CHECK_EQUAL(EntriesFor(Hash32(0x11)), 0U);
    BOOST_CHECK((StandIns() == std::vector<std::pair<int, unsigned char>>{{120, 1}, {121, 1}}));
    RemoveUnreadableCopies();

    // The same damage on an entry with a readable one after it: the file is
    // damaged inside, and the start is refused, the file left as it was.
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 130, 0x20, 0)));
    const uint64_t inside = fs::file_size(RecordFile());
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 131, 0x21, 0)));
    const uint64_t next = fs::file_size(RecordFile());
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 132, 0x22, 0)));
    SetFrameLength(inside, (uint32_t)(next - inside) + 4096);
    const std::vector<unsigned char> damaged = FileBytes(RecordFile());
    BOOST_CHECK(!Reload(error));
    BOOST_CHECK_MESSAGE(error.find("damaged at byte") != std::string::npos, error);
    BOOST_CHECK(FileBytes(RecordFile()) == damaged);
    BOOST_CHECK_EQUAL(UnreadableCopies(), 0U);
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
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

BOOST_AUTO_TEST_CASE(a_whole_but_unreadable_last_entry_holds_every_height_it_may_be_at)
{
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 20, 0xb0, 0)));
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 21, 0xb1, 0)));
    FlipByteFromEnd(1); // the last entry's checksum
    std::string error;
    BOOST_REQUIRE(Reload(error));
    PosSigningDamagedHold hold = PosSigningGetDamagedHold();
    BOOST_REQUIRE(hold.active);
    // The mark: no entry above 21, none below 20 in the sector the last append
    // started in.
    BOOST_CHECK_EQUAL(hold.floor, 20);
    BOOST_CHECK_EQUAL(hold.top, 21);
    BOOST_CHECK_EQUAL(hold.height, 20);
    BOOST_CHECK(fs::exists(fs::PathFromString(hold.copy)));
    // Below the floor: free. From the floor to the top: held.
    BOOST_CHECK(PosSigningCheckNow(Entry(PosSignKind::SHARE, 19, 0xc0, 0), 1000).ok);
    const PosSignCheck held = PosSigningCheckNow(Entry(PosSignKind::SHARE, 21, 0xc1, 0), 1000);
    BOOST_CHECK(!held.ok);
    BOOST_CHECK(held.why.find("unreadable entry") != std::string::npos);
    BOOST_CHECK(HoldRefuses(20, 1000));
    BOOST_CHECK(PosSigningSignedAt(20));
    BOOST_CHECK(PosSigningSignedAt(21));
    // A bare hash cannot be placed: refused.
    BOOST_CHECK(!PosSigningCheckNow(Entry(PosSignKind::PARTIAL, -1, 0xc2, 0), 1000).ok);
    // A restart in the hold holds again.
    BOOST_REQUIRE(Reload(error));
    BOOST_CHECK(PosSigningGetDamagedHold().active);
    BOOST_CHECK(!PosSigningCheckNow(Entry(PosSignKind::SHARE, 21, 0xc1, 0), 1000).ok);
    // A certificate at 21 decides 21 alone. The certified block then holds
    // that height itself: it alone may be signed. 20 stays held.
    Certify(0xc3, 21, 0x00, 0, PosCertRoute::CERTIFICATE);
    BOOST_CHECK(PosSigningCheckNow(Entry(PosSignKind::SHARE, 21, 0xc3, 0), 1000).ok);
    BOOST_CHECK(!PosSigningCheckNow(Entry(PosSignKind::SHARE, 21, 0xc1, 0), 1000).ok);
    BOOST_CHECK(PosSigningGetDamagedHold().active);
    BOOST_CHECK(HoldRefuses(20, 1000));
    const PosSignCheck bare = PosSigningCheckNow(Entry(PosSignKind::PARTIAL, -1, 0xc2, 0), 1000);
    BOOST_CHECK(!bare.ok);
    BOOST_CHECK(bare.why.find("unreadable entry") != std::string::npos);
    // A certificate at 20 decides the last height held: the hold ends, and the
    // file forgets it once that certificate is on disk.
    Certify(0xb0, 20, 0x00, 0, PosCertRoute::CERTIFICATE);
    BOOST_CHECK(!PosSigningGetDamagedHold().active);
    PosSigningFlushCertsForTesting();
    BOOST_CHECK(PosSigningIsCertPersistedForTesting(Hash32(0xb0)));
    BOOST_CHECK(StandIns().empty());
    BOOST_REQUIRE(Reload(error));
    BOOST_CHECK(!PosSigningGetDamagedHold().active);
    fs::remove(fs::PathFromString(hold.copy));
}

// Above the top nothing was ever signed: a signature asked there is free, and
// frees nothing below it. The hold ends only when every height it covers has
// been decided there.
BOOST_AUTO_TEST_CASE(a_signature_asked_above_the_hold_frees_nothing_below_it)
{
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 30, 0xd0, 0)));
    FlipByteFromEnd(1);
    std::string error;
    BOOST_REQUIRE(Reload(error));
    // No readable entry: the mark alone bounds it.
    BOOST_CHECK_EQUAL(PosSigningGetDamagedHold().floor, 30);
    BOOST_CHECK_EQUAL(PosSigningGetDamagedHold().top, 30);
    BOOST_CHECK(!PosSigningCheckNow(Entry(PosSignKind::SHARE, 30, 0xd1, 0), 1000).ok);
    BOOST_CHECK(PosSigningCheckNow(Entry(PosSignKind::SHARE, 31, 0xd2, 0), 1000).ok);
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 31, 0xd2, 0)));
    BOOST_CHECK(PosSigningGetDamagedHold().active);
    BOOST_CHECK(HoldRefuses(30, 1000));
    BOOST_CHECK(PosSigningSignedAt(30));
    // A restart: the stand-ins keep the range, though the mark is now 31.
    BOOST_REQUIRE(Reload(error));
    BOOST_CHECK_EQUAL(*PosSigningRecordHeightMark(), 31);
    BOOST_CHECK_EQUAL(PosSigningGetDamagedHold().floor, 30);
    BOOST_CHECK_EQUAL(PosSigningGetDamagedHold().top, 30);
    BOOST_CHECK(HoldRefuses(30, 1000));
    BOOST_CHECK(!HoldRefuses(31, 1000));
    Certify(0xd3, 30, 0x00, 0, PosCertRoute::CERTIFICATE);
    BOOST_CHECK(!PosSigningGetDamagedHold().active);
    RemoveUnreadableCopies();
}

// The hold ends here as soon as its last height is decided, but its stand-ins
// leave the record only once every certificate that decided one of its heights
// is on disk in poscerts.dat. A stop before the certificate got there finds the
// stand-ins at the next start, which holds the range again; a stop after it
// got there finds the certificate, and the stand-ins leave at once. Dropped
// first, a stop in between would leave neither, and the next start would hold
// nothing.
BOOST_AUTO_TEST_CASE(the_hold_leaves_the_record_only_once_its_certificates_are_on_disk)
{
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 50, 0xe0, 0)));
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 51, 0xe1, 0)));
    FlipByteFromEnd(1); // the last entry's checksum
    std::string error;
    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    PosSigningDamagedHold hold = PosSigningGetDamagedHold();
    BOOST_REQUIRE(hold.active);
    BOOST_CHECK_EQUAL(hold.floor, 50);
    BOOST_CHECK_EQUAL(hold.top, 51);
    const std::vector<std::pair<int, unsigned char>> stand_ins{{50, 1}, {51, 1}};
    BOOST_CHECK(StandIns() == stand_ins);
    // 51 is decided by a certificate that reaches the disk; 50 stays held.
    Certify(0xe5, 51, 0x00, 0, PosCertRoute::CERTIFICATE);
    PosSigningFlushCertsForTesting();
    BOOST_REQUIRE(PosSigningIsCertPersistedForTesting(Hash32(0xe5)));
    BOOST_CHECK(!HoldHolds(51));
    BOOST_CHECK(HoldHolds(50));
    BOOST_CHECK(StandIns() == stand_ins);
    const std::vector<unsigned char> record = FileBytes(RecordFile());
    const std::vector<unsigned char> certs = FileBytes(CertsFile());

    // 50 is decided by a certificate whose write to poscerts.dat is never
    // synced. The hold ends here, but the stand-ins stay, in memory and on
    // disk: the record is not touched.
    PosSigningSetCertSyncHookForTesting([](FILE*) { return false; });
    Certify(0xe4, 50, 0x00, 0, PosCertRoute::CERTIFICATE);
    PosSigningFlushCertsForTesting(); // returns after a write that failed
    BOOST_CHECK(PosSigningCertsWriteFailedForTesting());
    BOOST_CHECK(!PosSigningIsCertPersistedForTesting(Hash32(0xe4)));
    BOOST_CHECK(!PosSigningGetDamagedHold().active);
    BOOST_CHECK(!HoldHolds(50));
    BOOST_CHECK(StandIns() == stand_ins);
    BOOST_CHECK(FileBytes(RecordFile()) == record);

    // A stop now: the writer, stopped after a failed write, writes nothing
    // more, and the record is still as it was.
    PosSigningRecordResetForTesting();
    BOOST_CHECK(FileBytes(RecordFile()) == record);
    // The failed write's bytes reached the file, unsynced: poscerts.dat with
    // the certificate at 50 in it, as a stop after it reached the disk leaves
    // it, kept for the stop below.
    const std::vector<unsigned char> certs_with_50 = FileBytes(CertsFile());
    BOOST_REQUIRE_GT(certs_with_50.size(), certs.size());
    // A power loss loses them: the start finds the stand-ins, and holds 50
    // again; 51 leaves as its certificate is read.
    WriteFileBytes(CertsFile(), certs);
    fs::remove(gArgs.GetDataDirNet() / "poscerts.dat.new");
    fs::remove(gArgs.GetDataDirNet() / "poscerts.dat.tmp");
    BOOST_REQUIRE_MESSAGE(PosSigningRecordLoad(GENESIS, error), error);
    hold = PosSigningGetDamagedHold();
    BOOST_REQUIRE(hold.active);
    BOOST_CHECK_EQUAL(hold.floor, 50);
    BOOST_CHECK_EQUAL(hold.top, 51);
    BOOST_CHECK(HoldHolds(50));
    BOOST_CHECK(!HoldHolds(51));
    BOOST_CHECK(HoldRefuses(50, 1000));
    BOOST_CHECK(StandIns() == stand_ins);

    // The certificate again, now written: once it is on disk the stand-ins
    // leave the record, and a start holds nothing.
    Certify(0xe4, 50, 0x00, 0, PosCertRoute::CERTIFICATE);
    BOOST_CHECK(!PosSigningGetDamagedHold().active);
    PosSigningFlushCertsForTesting();
    BOOST_REQUIRE(PosSigningIsCertPersistedForTesting(Hash32(0xe4)));
    BOOST_CHECK(StandIns().empty());
    BOOST_CHECK(FileBytes(RecordFile()) != record);
    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    BOOST_CHECK(!PosSigningGetDamagedHold().active);
    BOOST_CHECK(StandIns().empty());

    // A stop after the certificate reached the disk and before the stand-ins
    // left the record: the start reads every certificate, the hold it finds
    // ends there, and the stand-ins leave at once.
    PosSigningRecordResetForTesting();
    WriteFileBytes(RecordFile(), record);
    WriteFileBytes(CertsFile(), certs_with_50);
    BOOST_REQUIRE_MESSAGE(PosSigningRecordLoad(GENESIS, error), error);
    BOOST_CHECK(!PosSigningGetDamagedHold().active);
    BOOST_CHECK(StandIns().empty());
    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    BOOST_CHECK(!PosSigningGetDamagedHold().active);
    RemoveUnreadableCopies();

    // A last height decided by its own bound, the certificate that decided the
    // other already on disk: the stand-ins leave the record at once, with no
    // write to wait for.
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 60, 0xe8, 0)));
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 61, 0xe9, 0)));
    FlipByteFromEnd(1);
    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    hold = PosSigningGetDamagedHold();
    BOOST_REQUIRE(hold.active);
    BOOST_CHECK_EQUAL(hold.floor, 60);
    BOOST_CHECK_EQUAL(hold.top, 61);
    Certify(0xea, 60, 0x00, 0, PosCertRoute::CERTIFICATE);
    PosSigningFlushCertsForTesting();
    BOOST_REQUIRE(PosSigningIsCertPersistedForTesting(Hash32(0xea)));
    BOOST_CHECK((StandIns() == std::vector<std::pair<int, unsigned char>>{{60, 1}, {61, 1}}));
    PosSigningSetNetwork([](const uint256&) {}, []() { return 1; });
    BOOST_CHECK(HoldRefuses(61, 5000));
    BOOST_CHECK(!HoldRefuses(61, 5000 + hold.bound_ms));
    PosSigningSetNetwork(nullptr, nullptr);
    BOOST_CHECK(!PosSigningGetDamagedHold().active);
    BOOST_CHECK(StandIns().empty());
    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    BOOST_CHECK(!PosSigningGetDamagedHold().active);
    RemoveUnreadableCopies();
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
    // ancestor of A, so it stays refused while the header is missing, however
    // far Bitcoin grows; a block anchored at 500 or above on the new branch is
    // signed by the first test.
    g_no_header.insert(A);
    BOOST_CHECK(!PosSigningCheckNow(Anchored(PosSignKind::SHARE, 220, 0x25, 0xa5, 499), 2000).ok);
    BOOST_CHECK(!PosSigningCheckNow(Anchored(PosSignKind::SHARE, 220, 0x25, 0xa5, 499), 60000).ok);
    // Bitcoin's new branch reaches 500 (another block there) and 501 (whose
    // ancestor at 500 is not A): free by the first test, header or none.
    BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::SHARE, 220, 0x26, 0xa6, 500), 60000).ok);
    BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::SHARE, 220, 0x27, 0xa7, 501), 60000).ok);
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
    PosSigningFlushCertsForTesting();
    const PosSigningEntry rival = Anchored(PosSignKind::SHARE, 80, 0x22, 0xb2, 901);
    // The index is written: it carries X with a verified certificate and
    // poscerts.dat has committed X, so X's possigned.dat entry goes; U is
    // uncertified, so its entry stays, whatever the active chain holds.
    PosSigningRecordIndexWritten(81, 901, certifies({Hash32(0x20)}));
    BOOST_CHECK_EQUAL(EntriesFor(Hash32(0x20)), 0U);
    BOOST_CHECK_EQUAL(EntriesFor(Hash32(0x21)), 1U);
    // X still binds, for good, with no restart: the index answers for it.
    BOOST_CHECK(!PosSigningCheckNow(rival, 1000).ok);
    BOOST_CHECK(!PosSigningCheckNow(rival, 1000 + 50 * round).ok);
    // A restart with poscerts.dat present: X already binds for good immediately on load.
    std::string error;
    BOOST_REQUIRE(Reload(error));
    BOOST_CHECK(!PosSigningCheckNow(rival, 1500 + 50 * round).ok);
    // First-upgrade compatibility (if poscerts.dat is absent): possigned.dat
    // alone no longer keeps X past one round, and the startup index scan restores it.
    PosSigningRecordResetForTesting();
    fs::remove(CertsFile());
    BOOST_REQUIRE(PosSigningRecordLoad(GENESIS, error));
    if (EntriesFor(Hash32(0x20)) > 0) BOOST_CHECK(!PosSigningCheckNow(rival, 2000).ok);
    BOOST_CHECK(PosSigningCheckNow(rival, 2000 + round).ok);
    Certify(0x20, 80, 0xb0, 900, PosCertRoute::INDEX_AT_START);
    PosSigningFlushCertsForTesting();
    BOOST_CHECK(!PosSigningCheckNow(rival, 3000 + 50 * round).ok); // ... which is why the scan runs before any signing path
    // U's escape is unchanged by the compaction: one round.
    const PosSigningEntry u_rival = Anchored(PosSignKind::SHARE, 81, 0x23, 0xb1, 900);
    BOOST_CHECK(!PosSigningCheckNow(u_rival, 4000).ok);
    BOOST_CHECK(PosSigningCheckNow(u_rival, 4000 + round).ok);
    // Past the window, both go: X's certificate and U's entry.
    PosSigningRecordIndexWritten(500, 900 + POS_SIGNING_RECORD_WINDOW + 1, certifies({}));
    PosSigningFlushCertsForTesting();
    BOOST_CHECK_EQUAL(StateOf(Hash32(0x20)), "absent");
    BOOST_CHECK_EQUAL(EntriesFor(Hash32(0x21)), 0U);
    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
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
    c = PosSigningCheckNow(Anchored(PosSignKind::PROPOSAL, 110, 0x44, 0xd4, 996), 3000);
    BOOST_CHECK(!c.ok);
    BOOST_CHECK(c.why.find("unreadable entry") != std::string::npos);
    // Above the height mark: free.
    BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::PROPOSAL, 111, 0x45, 0xd4, 996), 3000).ok);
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

BOOST_AUTO_TEST_CASE(share_lock_grace_uses_monotonic_steady_clock)
{
    AnchoredChain anchored;
    Fresh();
    const int64_t round = PosSigningRoundMs();
    int64_t steady_now = 5000;
    PosSigningSetSteadyClockForTesting([&] { return steady_now; });

    BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::SHARE, 240, 0x41, 0xd1, 1500)));
    const PosSigningEntry rival = Anchored(PosSignKind::SHARE, 240, 0x42, 0xd2, 1501);

    // Begin grace at steady_now = 5000.
    const int64_t wall_t0 = 1700000000000LL;
    SetMockTime(1700000000);
    BOOST_CHECK(!PosSigningCheckNow(rival).ok);

    // Advance wall clock forward by +10 rounds (and pass jumped wall_t0 + 10*round)
    // while monotonic steady clock advances by less than 1 round: grace MUST NOT expire.
    SetMockTime(1700000000 + 10 * round);
    steady_now = 5000 + round - 1;
    BOOST_CHECK(!PosSigningCheckNow(rival).ok);
    BOOST_CHECK(!PosSigningCheckNow(rival, wall_t0 + 10 * round).ok);

    // Verify PosSigningBoundAt also reports steady-clock grace_start_ms (5000).
    const auto bound = PosSigningBoundAt(240, Hash32(0x43), Anchored(PosSignKind::SHARE, 241, 0x44, 0xd2, 1501));
    BOOST_REQUIRE(bound.has_value());
    BOOST_CHECK_EQUAL(bound->grace_start_ms, 5000);

    // Even if wall clock steps backward, advancing the steady clock past 1 round expires grace.
    SetMockTime(1600000000);
    steady_now = 5000 + round;
    BOOST_CHECK(PosSigningCheckNow(rival).ok);

    SetMockTime(0);
    PosSigningSetSteadyClockForTesting(nullptr);
    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
}

BOOST_AUTO_TEST_CASE(prior_proposal_from_disk_tracks_anchor_standing)
{
    AnchoredChain anchored;
    Fresh();
    CKey key_a, key_b;
    key_a.MakeNewKey(true);
    key_b.MakeNewKey(true);
    const uint256 tip_hash = Hash32(0xef);

    PosSigningEntry prop = Anchored(PosSignKind::PROPOSAL, 250, 0x51, 0xe1, 1600);
    prop.parent_hash = tip_hash;
    prop.time = 1700001234;
    prop.signers = {key_a.GetPubKey()};
    BOOST_CHECK(PosSigningRecordAppend(prop));

    // In-memory entries from the current run are not reported as prior-run disk proposals.
    BOOST_CHECK(!PosSigningPriorProposalAt(250, tip_hash, {key_a.GetPubKey()}).has_value());

    std::string error;
    BOOST_REQUIRE(Reload(error));

    // After restart, matching height, parent_hash, and signer reports the prior proposal and its anchor standing.
    BOOST_CHECK(!PosSigningPriorProposalAt(250, Hash32(0xee), {key_a.GetPubKey()}).has_value());
    BOOST_CHECK(!PosSigningPriorProposalAt(250, tip_hash, {key_b.GetPubKey()}).has_value());

    auto standing = PosSigningPriorProposalAt(250, tip_hash, {key_a.GetPubKey()});
    BOOST_REQUIRE(standing.has_value());
    BOOST_CHECK(standing->block_hash == prop.block_hash);
    BOOST_CHECK_EQUAL(standing->time, 1700001234);
    BOOST_CHECK(standing->standing == PosAnchorStanding::STANDS);

    g_verdicts[Hash32(0xe1)] = PosAnchorStanding::UNDECIDED;
    standing = PosSigningPriorProposalAt(250, tip_hash, {key_a.GetPubKey()});
    BOOST_REQUIRE(standing.has_value());
    BOOST_CHECK(standing->standing == PosAnchorStanding::UNDECIDED);

    g_verdicts[Hash32(0xe1)] = PosAnchorStanding::GONE;
    standing = PosSigningPriorProposalAt(250, tip_hash, {key_a.GetPubKey()});
    BOOST_REQUIRE(standing.has_value());
    BOOST_CHECK(standing->standing == PosAnchorStanding::GONE);

    fs::remove(RecordFile());
    PosSigningRecordResetForTesting();
}

BOOST_AUTO_TEST_CASE(gate_record_detects_concurrent_rival_certificates_and_height_scoped_barrier)
{
    AnchoredChain anchored;
    Fresh();

    // 1. Height-known entry: rival PosSigningNoteCertificate arriving between
    // RunCheck and Record() returns RETRYABLE_CONFLICT, appends nothing to
    // possigned.dat, and completes the height-scoped poscerts.dat durability barrier.
    {
        PosSigningGate gate(Anchored(PosSignKind::SHARE, 300, 0x10, 0xa0, 2000), 1000);
        BOOST_REQUIRE(gate.Allowed());
        Certify(0x11, 300, 0xa1, 2000, PosCertRoute::CERTIFICATE);
        BOOST_CHECK(gate.Record() == PosSignRecordResult::RETRYABLE_CONFLICT);
        BOOST_CHECK_EQUAL(EntriesFor(Hash32(0x10)), 0U);
        BOOST_CHECK(PosSigningIsCertPersistedForTesting(Hash32(0x11)));
    }

    // 2. Self-certificate arriving via CERTIFICATE for the exact block being
    // signed is NOT a rival: Record() waits for poscerts.dat durability and succeeds.
    {
        PosSigningGate gate(Anchored(PosSignKind::SHARE, 301, 0x12, 0xa2, 2001), 1000);
        BOOST_REQUIRE(gate.Allowed());
        Certify(0x12, 301, 0xa2, 2001, PosCertRoute::CERTIFICATE);
        BOOST_CHECK(gate.Record() == PosSignRecordResult::OK);
        BOOST_CHECK_EQUAL(EntriesFor(Hash32(0x12)), 1U);
        BOOST_CHECK(PosSigningIsCertPersistedForTesting(Hash32(0x12)));
    }

    // 3. Height-scoped durability barrier: a slow/blocked poscerts.dat flush at
    // height 303 does NOT stall or conflict with Record() at height 302.
    {
        std::mutex hold_m;
        std::condition_variable hold_cv;
        bool in_sync = false;
        bool allow_sync = false;
        PosSigningSetCertSyncHookForTesting([&](FILE*) {
            std::unique_lock<std::mutex> lk(hold_m);
            in_sync = true;
            hold_cv.notify_all();
            hold_cv.wait(lk, [&] { return allow_sync; });
            return true;
        });

        Certify(0x13, 303, 0xa3, 2003, PosCertRoute::CERTIFICATE);
        {
            std::unique_lock<std::mutex> lk(hold_m);
            hold_cv.wait(lk, [&] { return in_sync; });
        }

        PosSigningGate gate(Anchored(PosSignKind::SHARE, 302, 0x14, 0xa4, 2002), 1000);
        BOOST_REQUIRE(gate.Allowed());
        BOOST_CHECK(gate.Record() == PosSignRecordResult::OK);
        BOOST_CHECK_EQUAL(EntriesFor(Hash32(0x14)), 1U);

        {
            std::lock_guard<std::mutex> lk(hold_m);
            allow_sync = true;
        }
        hold_cv.notify_all();
        PosSigningSetCertSyncHookForTesting(nullptr);
        PosSigningFlushCertsForTesting();
        BOOST_CHECK(PosSigningIsCertPersistedForTesting(Hash32(0x13)));
    }

    // 4. Bare-hash entry: rival certificate arriving < tip_height succeeds,
    // whereas rival certificate arriving >= tip_height returns RETRYABLE_CONFLICT.
    {
        const PosSigningEntry bare_ok = Entry(PosSignKind::PARTIAL, -1, 0x15, 0);
        PosSigningGate gate_below(bare_ok, 1000, /*tip_height=*/310, Hash32(0x50));
        BOOST_REQUIRE(gate_below.Allowed());
        Certify(0x16, 309, 0xa6, 2009, PosCertRoute::CERTIFICATE);
        BOOST_CHECK(gate_below.Record() == PosSignRecordResult::OK);
        BOOST_CHECK_EQUAL(EntriesFor(bare_ok.block_hash), 1U);

        const PosSigningEntry bare_conflict = Entry(PosSignKind::PARTIAL, -1, 0x17, 0);
        PosSigningGate gate_at_tip(bare_conflict, 1000, /*tip_height=*/310, Hash32(0x50));
        BOOST_REQUIRE(gate_at_tip.Allowed());
        Certify(0x18, 310, 0xa8, 2010, PosCertRoute::CERTIFICATE);
        BOOST_CHECK(gate_at_tip.Record() == PosSignRecordResult::RETRYABLE_CONFLICT);
        BOOST_CHECK_EQUAL(EntriesFor(bare_conflict.block_hash), 0U);
        BOOST_CHECK(PosSigningIsCertPersistedForTesting(Hash32(0x18)));
    }

    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
}

BOOST_FIXTURE_TEST_CASE(gate_record_detects_binding_epoch_on_revival_connect_and_invalidation, TestingSetup)
{
    const bool saved_pos = g_con_pos;
    g_con_pos = true;
    AnchoredChain anchored;
    Fresh();

    ChainstateManager& chainman = *m_node.chainman;
    CChainState& cs = chainman.ActiveChainstate();
    CBlockIndex* genesis = WITH_LOCK(cs_main, return chainman.ActiveChain().Tip());
    BOOST_REQUIRE(genesis != nullptr);

    std::vector<uint256> added_hashes;
    const auto add_side_index = [&](CBlockIndex* parent, uint32_t fail_flags) {
        LOCK(cs_main);
        CBlockIndex* p = new CBlockIndex();
        p->pprev = parent;
        p->nHeight = parent->nHeight + 1;
        p->nChainWork = (parent ? parent->nChainWork : arith_uint256{0}) + 1;
        p->nStatus = BLOCK_VALID_TREE | fail_flags;
        const auto it = chainman.m_blockman.m_block_index.emplace(GetRandHash(), p).first;
        p->phashBlock = &it->first;
        p->BuildSkip();
        if (fail_flags & BLOCK_FAILED_MASK) chainman.m_failed_blocks.insert(p);
        added_hashes.push_back(it->first);
        return p;
    };

    // 1a. Non-effective ResetBlockFailureFlags on an already-valid block does NOT
    // bump g_binding_epoch.
    CBlockIndex* valid_side = add_side_index(genesis, 0);
    {
        PosSigningGate gate(Anchored(PosSignKind::SHARE, 320, 0x21, 0xb1, 2100), 1000);
        BOOST_REQUIRE(gate.Allowed());
        WITH_LOCK(cs_main, cs.ResetBlockFailureFlags(valid_side));
        BOOST_CHECK(gate.Record() == PosSignRecordResult::OK);
        BOOST_CHECK_EQUAL(EntriesFor(Hash32(0x21)), 1U);
    }

    // 1b. Effective revival via ResetBlockFailureFlags (validation.cpp:7247) bumps
    // g_binding_epoch -> RETRYABLE_CONFLICT.
    CBlockIndex* failed_side = add_side_index(genesis, BLOCK_FAILED_VALID);
    {
        PosSigningGate gate(Anchored(PosSignKind::SHARE, 321, 0x22, 0xb2, 2101), 1000);
        BOOST_REQUIRE(gate.Allowed());
        WITH_LOCK(cs_main, cs.ResetBlockFailureFlags(failed_side));
        BOOST_CHECK(gate.Record() == PosSignRecordResult::RETRYABLE_CONFLICT);
        BOOST_CHECK_EQUAL(EntriesFor(Hash32(0x22)), 0U);
    }

    // 1c. Effective revival via ReconsiderAnchoredBlock (validation.cpp:7327) bumps
    // g_binding_epoch -> RETRYABLE_CONFLICT (whereas re-failing anchor_ok=false does not).
    CBlockIndex* anchor_failed = add_side_index(genesis, BLOCK_FAILED_VALID | BLOCK_FAILED_ANCHOR);
    {
        PosSigningGate gate_no_revive(Anchored(PosSignKind::SHARE, 322, 0x23, 0xb3, 2102), 1000);
        BOOST_REQUIRE(gate_no_revive.Allowed());
        WITH_LOCK(cs_main, cs.ReconsiderAnchoredBlock(anchor_failed, [](const CBlockIndex*) { return false; }));
        BOOST_CHECK(gate_no_revive.Record() == PosSignRecordResult::OK);

        PosSigningGate gate_revive(Anchored(PosSignKind::SHARE, 323, 0x24, 0xb4, 2103), 1000);
        BOOST_REQUIRE(gate_revive.Allowed());
        WITH_LOCK(cs_main, cs.ReconsiderAnchoredBlock(anchor_failed, [](const CBlockIndex*) { return true; }));
        BOOST_CHECK(gate_revive.Record() == PosSignRecordResult::RETRYABLE_CONFLICT);
        BOOST_CHECK_EQUAL(EntriesFor(Hash32(0x24)), 0U);
    }

    // 2. ConnectTip activation of an ALREADY-held certified hash (already in
    // checked_certified_hashes from CERTIFICATE while OFF_ACTIVE on a no-watcher node)
    // bumps g_binding_epoch -> RETRYABLE_CONFLICT.
    {
        PosSigningSetAnchorJudge(PerAnchor([](uint32_t, const uint256&) -> std::optional<PosAnchorStanding> { return std::nullopt; }));
        g_index[Hash32(0x30)] = PosIndexStanding::OFF_ACTIVE;
        Certify(0x30, 324, 0xb5, 2104, PosCertRoute::CERTIFICATE);
        PosSigningFlushCertsForTesting();

        PosSigningGate gate(Anchored(PosSignKind::SHARE, 324, 0x31, 0xb6, 2104), 1000);
        BOOST_REQUIRE(gate.Allowed());
        BOOST_CHECK(gate.Check().checked_certified_hashes.count(Hash32(0x30)) == 1U);

        // Activate Hash32(0x30) onto the tip between RunCheck and Record().
        g_index[Hash32(0x30)] = PosIndexStanding::ACTIVE;
        PosSigningNoteTipConnected(324, Hash32(0x30));
        BOOST_CHECK(gate.Record() == PosSignRecordResult::RETRYABLE_CONFLICT);
        BOOST_CHECK_EQUAL(EntriesFor(Hash32(0x31)), 0U);
    }

    // 3. InvalidateBlock invalidation of a held certified hash bumps g_binding_epoch -> RETRYABLE_CONFLICT.
    {
        PosSigningSetAnchorJudge(PerAnchor([](uint32_t, const uint256& anchor) -> std::optional<PosAnchorStanding> {
            auto it = g_verdicts.find(anchor);
            return it == g_verdicts.end() ? PosAnchorStanding::STANDS : it->second;
        }));
        CBlockIndex* cert_side = add_side_index(genesis, 0);
        PosSigningNoteCertificate(PosCertifiedBlock{cert_side->GetBlockHash(), 325, genesis->GetBlockHash(), 2105, Hash32(0xb7)},
                                  PosCertRoute::CERTIFICATE);
        PosSigningFlushCertsForTesting();

        PosSigningGate gate(Anchored(PosSignKind::SHARE, 326, 0x32, 0xb8, 2106), 1000);
        BOOST_REQUIRE(gate.Allowed());
        BlockValidationState inv_state;
        BOOST_REQUIRE(cs.InvalidateBlock(inv_state, cert_side));
        BOOST_CHECK(gate.Record() == PosSignRecordResult::RETRYABLE_CONFLICT);
        BOOST_CHECK_EQUAL(EntriesFor(Hash32(0x32)), 0U);
    }

    {
        LOCK(cs_main);
        for (const uint256& h : added_hashes) {
            auto it = chainman.m_blockman.m_block_index.find(h);
            if (it != chainman.m_blockman.m_block_index.end()) {
                chainman.m_failed_blocks.erase(it->second);
                cs.setBlockIndexCandidates.erase(it->second);
                delete it->second;
                chainman.m_blockman.m_block_index.erase(it);
            }
        }
    }
    g_con_pos = saved_pos;
    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
}

BOOST_AUTO_TEST_CASE(poscerts_routes_coalescing_drop_gate_corruption_recovery_and_window_pruning)
{
    AnchoredChain anchored;

    // 1. Missing poscerts.dat on first upgrade -> clean empty load, possigned.dat stays byte-compatible ("SGR1").
    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    std::string error;
    BOOST_REQUIRE(PosSigningRecordLoad(GENESIS, error));
    BOOST_CHECK(!fs::exists(CertsFile()));
    BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::SHARE, 400, 0x40, 0xc0, 3000)));
    {
        FILE* rf = fsbridge::fopen(RecordFile(), "rb");
        BOOST_REQUIRE(rf != nullptr);
        uint32_t magic = 0;
        BOOST_REQUIRE_EQUAL(fread(&magic, 1, 4, rf), 4U);
        fclose(rf);
        BOOST_CHECK_EQUAL(magic, uint32_t{0x31524753}); // "SGR1" untouched
    }

    // 2. All 4 routes (CONNECTED, CERTIFICATE, UPGRADE, INDEX_AT_START) persist
    // coalesced strictly 1 record per block_hash across restart.
    Certify(0x41, 401, 0xc1, 3001, PosCertRoute::CONNECTED);
    PosSigningFlushCertsForTesting();
    const uint64_t one_frame_bytes = fs::file_size(CertsFile());
    BOOST_REQUIRE_GT(one_frame_bytes, 0U);

    Certify(0x42, 402, 0xc2, 3002, PosCertRoute::CERTIFICATE);
    Certify(0x43, 403, 0xc3, 3003, PosCertRoute::UPGRADE);
    Certify(0x44, 404, 0xc4, 3004, PosCertRoute::INDEX_AT_START);
    // Re-noting duplicates across every route must NOT append duplicate frames.
    Certify(0x41, 401, 0xc1, 3001, PosCertRoute::UPGRADE);
    Certify(0x42, 402, 0xc2, 3002, PosCertRoute::CONNECTED);
    Certify(0x43, 403, 0xc3, 3003, PosCertRoute::INDEX_AT_START);
    Certify(0x44, 404, 0xc4, 3004, PosCertRoute::CERTIFICATE);
    PosSigningFlushCertsForTesting();
    BOOST_CHECK_EQUAL(fs::file_size(CertsFile()), 4 * one_frame_bytes);

    BOOST_REQUIRE(Reload(error));
    BOOST_CHECK(!PosSigningGetCertsDamagedHold().active);
    for (int i = 0; i < 4; ++i) {
        BOOST_CHECK(PosSigningIsCertPersistedForTesting(Hash32(0x41 + i)));
        BOOST_CHECK(!PosSigningCheckNow(Anchored(PosSignKind::SHARE, 401 + i, 0x50 + i, 0xd0 + i, 3010), 50000).ok);
    }

    // 3. PosSigningRecordIndexWritten drop gate: does NOT drop possigned.dat entry
    // before poscerts.dat commits it, and DOES drop it once committed while keeping
    // poscerts.dat intact (no index-based compaction of poscerts.dat).
    {
        std::mutex hold_m;
        std::condition_variable hold_cv;
        bool paused = false;
        bool resume = false;
        PosSigningSetCertSyncHookForTesting([&](FILE*) {
            std::unique_lock<std::mutex> lk(hold_m);
            paused = true;
            hold_cv.notify_all();
            hold_cv.wait(lk, [&] { return resume; });
            return true;
        });

        BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::CERTIFIED, 405, 0x45, 0xc5, 3005)));
        Certify(0x45, 405, 0xc5, 3005, PosCertRoute::CONNECTED);
        {
            std::unique_lock<std::mutex> lk(hold_m);
            hold_cv.wait(lk, [&] { return paused; });
        }
        BOOST_CHECK(!PosSigningIsCertPersistedForTesting(Hash32(0x45)));
        PosSigningRecordIndexWritten(405, 3005, [](const uint256& h) { return h == Hash32(0x45); });
        BOOST_CHECK_EQUAL(EntriesFor(Hash32(0x45)), 1U); // retained until poscerts.dat commits!

        {
            std::lock_guard<std::mutex> lk(hold_m);
            resume = true;
        }
        hold_cv.notify_all();
        PosSigningSetCertSyncHookForTesting(nullptr);
        PosSigningFlushCertsForTesting();
        BOOST_CHECK(PosSigningIsCertPersistedForTesting(Hash32(0x45)));

        PosSigningRecordIndexWritten(405, 3005, [](const uint256& h) { return h == Hash32(0x45); });
        BOOST_CHECK_EQUAL(EntriesFor(Hash32(0x45)), 0U); // now dropped from possigned.dat
        BOOST_CHECK(PosSigningIsCertPersistedForTesting(Hash32(0x45))); // retained in poscerts.dat
        BOOST_CHECK_EQUAL(fs::file_size(CertsFile()), 5 * one_frame_bytes);
    }

    // 4. Structurally truncated final frame at EOF: cleanly truncated back to valid prefix, no damaged hold.
    {
        PosSigningRecordResetForTesting();
        const uint64_t clean_len = fs::file_size(CertsFile());
        FILE* cf = fsbridge::fopen(CertsFile(), "ab");
        BOOST_REQUIRE(cf != nullptr);
        const unsigned char partial_frame[] = {0x43, 0x52, 0x54, 0x31, 0x60, 0x00, 0x00, 0x00, 0xaa, 0xbb, 0xcc};
        BOOST_REQUIRE_EQUAL(fwrite(partial_frame, 1, sizeof(partial_frame), cf), sizeof(partial_frame));
        fclose(cf);
        BOOST_REQUIRE_GT(fs::file_size(CertsFile()), clean_len);

        BOOST_REQUIRE(PosSigningRecordLoad(GENESIS, error));
        BOOST_CHECK(!PosSigningGetCertsDamagedHold().active);
        BOOST_CHECK_EQUAL(fs::file_size(CertsFile()), clean_len);
        for (int i = 0; i < 5; ++i) {
            BOOST_CHECK(PosSigningIsCertPersistedForTesting(Hash32(0x41 + i)));
        }
    }

    // 5. Complete final frame with bad checksum: preserves valid preceding frames,
    // does NOT fail startup (non-producers stay up), activates g_certs_damaged_hold.
    {
        PosSigningRecordResetForTesting();
        FILE* cf = fsbridge::fopen(CertsFile(), "r+b");
        BOOST_REQUIRE(cf != nullptr);
        BOOST_REQUIRE_EQUAL(fseek(cf, -1, SEEK_END), 0);
        const int last_byte = fgetc(cf);
        BOOST_REQUIRE_EQUAL(fseek(cf, -1, SEEK_END), 0);
        fputc(last_byte ^ 0x01, cf);
        fclose(cf);

        BOOST_REQUIRE(PosSigningRecordLoad(GENESIS, error));
        const PosSigningDamagedHold chold = PosSigningGetCertsDamagedHold();
        BOOST_REQUIRE(chold.active);
        BOOST_CHECK(!chold.copy.empty() && fs::exists(fs::PathFromString(chold.copy)));
        // Preceding 4 frames (0x41..0x44) preserved; corrupt 5th frame (0x45) dropped.
        for (int i = 0; i < 4; ++i) BOOST_CHECK(PosSigningIsCertPersistedForTesting(Hash32(0x41 + i)));
        BOOST_CHECK(!PosSigningIsCertPersistedForTesting(Hash32(0x45)));
        // Producer signing is conservatively held at the asked height and <= floor;
        // a higher height is allowed without dropping protection for <= floor until bound_ms elapses.
        PosSigningSetNetwork([](const uint256&) {}, []() { return 1; });
        const PosSignCheck held_chk = PosSigningCheckNow(Anchored(PosSignKind::SHARE, 410, 0x60, 0xd0, 3010), 1000);
        BOOST_CHECK(!held_chk.ok);
        BOOST_CHECK(held_chk.why.find("poscerts.dat") != std::string::npos);
        BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::SHARE, 411, 0x61, 0xd1, 3011), 1000).ok);
        BOOST_CHECK(PosSigningGetCertsDamagedHold().active);
        BOOST_CHECK(!PosSigningCheckNow(Anchored(PosSignKind::SHARE, 399, 0x60, 0xd0, 3004), 1000).ok);
        BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::SHARE, 399, 0x60, 0xd0, 3004), 1000 + chold.bound_ms).ok);
        PosSigningFlushCertsForTesting();
        BOOST_CHECK(!PosSigningGetCertsDamagedHold().active);
        PosSigningSetNetwork(nullptr, nullptr);
        if (!chold.copy.empty()) fs::remove(fs::PathFromString(chold.copy));
    }

    // 6. Interior corruption (bad byte in frame 1 of 4): preserves frame 0,
    // does NOT crash startup, activates g_certs_damaged_hold.
    {
        PosSigningRecordResetForTesting();
        FILE* cf = fsbridge::fopen(CertsFile(), "r+b");
        BOOST_REQUIRE(cf != nullptr);
        BOOST_REQUIRE_EQUAL(fseek(cf, (long)one_frame_bytes + 16, SEEK_SET), 0);
        const int mid_byte = fgetc(cf);
        BOOST_REQUIRE_EQUAL(fseek(cf, (long)one_frame_bytes + 16, SEEK_SET), 0);
        fputc(mid_byte ^ 0xff, cf);
        fclose(cf);

        BOOST_REQUIRE(PosSigningRecordLoad(GENESIS, error));
        const PosSigningDamagedHold chold = PosSigningGetCertsDamagedHold();
        BOOST_REQUIRE(chold.active);
        BOOST_CHECK(PosSigningIsCertPersistedForTesting(Hash32(0x41)));
        BOOST_CHECK(!PosSigningIsCertPersistedForTesting(Hash32(0x42)));
        PosSigningSetNetwork([](const uint256&) {}, []() { return 1; });
        BOOST_CHECK(!PosSigningCheckNow(Anchored(PosSignKind::PROPOSAL, 420, 0x62, 0xd2, 3020), 1000).ok);
        // Arriving verified certificate at the held height allows signing that block while
        // keeping <= floor protected until bound_ms elapses with a peer.
        Certify(0x63, 420, 0xd3, 3020, PosCertRoute::CERTIFICATE);
        PosSigningFlushCertsForTesting();
        BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::SHARE, 420, 0x63, 0xd3, 3020), 1000).ok);
        BOOST_CHECK(PosSigningGetCertsDamagedHold().active);
        BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::SHARE, 399, 0x64, 0xd4, 3000), 1000 + chold.bound_ms).ok);
        PosSigningFlushCertsForTesting();
        BOOST_CHECK(!PosSigningGetCertsDamagedHold().active);
        PosSigningSetNetwork(nullptr, nullptr);
        if (!chold.copy.empty()) fs::remove(fs::PathFromString(chold.copy));
    }

    // 7. Failed-write rollback to last_good_len + clean recovery.
    {
        Fresh();
        Certify(0x71, 430, 0xe1, 3100, PosCertRoute::CERTIFICATE);
        PosSigningFlushCertsForTesting();
        const uint64_t good_len = PosSigningCertsLastGoodLenForTesting();
        BOOST_CHECK_EQUAL(good_len, one_frame_bytes);
        BOOST_CHECK_EQUAL(fs::file_size(CertsFile()), good_len);

        // Fail sync AFTER bytes (plus garbage partial bytes) have been flushed to the OS fd.
        std::atomic<bool> fail_sync{true};
        PosSigningSetCertSyncHookForTesting([&](FILE* f) {
            if (!fail_sync.load()) return true;
            const unsigned char garbage[] = {0xde, 0xad, 0xbe, 0xef, 0x00};
            (void)fwrite(garbage, 1, sizeof(garbage), f);
            fflush(f);
            return false;
        });

        Certify(0x72, 431, 0xe2, 3101, PosCertRoute::CERTIFICATE);
        PosSigningFlushCertsForTesting();
        BOOST_CHECK(PosSigningCertsWriteFailedForTesting());
        BOOST_CHECK_EQUAL(PosSigningCertsLastGoodLenForTesting(), good_len);
        BOOST_CHECK_GT(fs::file_size(CertsFile()), good_len); // dirty bytes past good_len on disk
        BOOST_CHECK(!PosSigningIsCertPersistedForTesting(Hash32(0x72)));

        // Producer signing is blocked with POS_SIGNING_RECORD_WRITE_ERROR while failed.
        const PosSignCheck fail_chk = PosSigningCheckNow(Anchored(PosSignKind::SHARE, 432, 0x73, 0xe3, 3102), 1000);
        BOOST_CHECK(!fail_chk.ok);
        BOOST_CHECK_EQUAL(fail_chk.why, POS_SIGNING_RECORD_WRITE_ERROR);
        {
            PosSigningGate fail_gate(Anchored(PosSignKind::SHARE, 432, 0x73, 0xe3, 3102), 1000);
            BOOST_CHECK(!fail_gate.Allowed());
            BOOST_CHECK(fail_gate.Record() == PosSignRecordResult::WRITE_ERROR);
        }

        // Recover: retry truncates back to good_len before writing 0x72, leaving zero interior corruption.
        fail_sync.store(false);
        PosSigningSetCertSyncHookForTesting(nullptr);
        PosSigningFlushCertsForTesting();
        BOOST_CHECK(!PosSigningCertsWriteFailedForTesting());
        BOOST_CHECK(PosSigningIsCertPersistedForTesting(Hash32(0x72)));
        BOOST_CHECK_EQUAL(PosSigningCertsLastGoodLenForTesting(), 2 * one_frame_bytes);
        BOOST_CHECK_EQUAL(fs::file_size(CertsFile()), 2 * one_frame_bytes);
        BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::SHARE, 432, 0x73, 0xe3, 3102), 1000).ok);

        BOOST_REQUIRE(Reload(error));
        BOOST_CHECK(!PosSigningGetCertsDamagedHold().active);
        BOOST_CHECK(PosSigningIsCertPersistedForTesting(Hash32(0x71)));
        BOOST_CHECK(PosSigningIsCertPersistedForTesting(Hash32(0x72)));
    }

    // 8. Window-only pruning via PastWindow (both anchor-aware and non-anchored).
    {
        Fresh();
        // Anchor 4000 (out of window at ref = 4000 + 144 + 1 = 4145) and 4001 (at exact boundary: 4145 <= 4001 + 144, kept!).
        Certify(0x75, 440, 0xe5, 4000, PosCertRoute::CONNECTED);
        Certify(0x76, 441, 0xe6, 4001, PosCertRoute::CERTIFICATE);
        PosSigningFlushCertsForTesting();
        BOOST_CHECK_EQUAL(fs::file_size(CertsFile()), 2 * one_frame_bytes);

        PosSigningPruneCertsWindow(/*tip_height=*/900, /*tip_anchor_height=*/4000 + POS_SIGNING_RECORD_WINDOW + 1);
        PosSigningFlushCertsForTesting();
        BOOST_CHECK(!PosSigningIsCertPersistedForTesting(Hash32(0x75)));
        BOOST_CHECK(PosSigningIsCertPersistedForTesting(Hash32(0x76)));
        BOOST_CHECK_EQUAL(fs::file_size(CertsFile()), 1 * one_frame_bytes);

        BOOST_REQUIRE(Reload(error));
        BOOST_CHECK(!PosSigningIsCertPersistedForTesting(Hash32(0x75)));
        BOOST_CHECK(PosSigningIsCertPersistedForTesting(Hash32(0x76)));

        // Non-anchored chain: window measured in Sequentia block height.
        g_con_bitcoin_anchor = false;
        Fresh();
        Certify(0x77, 500, 0x00, 0, PosCertRoute::CERTIFICATE);
        Certify(0x78, 501, 0x00, 0, PosCertRoute::CERTIFICATE);
        PosSigningFlushCertsForTesting();
        PosSigningPruneCertsWindow(/*tip_height=*/500 + (int)POS_SIGNING_RECORD_WINDOW + 1, /*tip_anchor_height=*/0);
        PosSigningFlushCertsForTesting();
        BOOST_CHECK(!PosSigningIsCertPersistedForTesting(Hash32(0x77)));
        BOOST_CHECK(PosSigningIsCertPersistedForTesting(Hash32(0x78)));
        g_con_bitcoin_anchor = true;
    }

    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
}

BOOST_AUTO_TEST_CASE(cached_cert_pin_is_time_bounded_non_refreshing_and_drops_on_invalidation)
{
    AnchoredChain anchored;
    Fresh();
    int64_t steady_now = 10000;
    PosSigningSetSteadyClockForTesting([&] { return steady_now; });

    // First verified arrival at steady_now = 10000 arms POS_CERT_HOLD_MS pin.
    BOOST_CHECK(!PosSigningCachedCertPinAt(500));
    Certify(0x81, 500, 0xf1, 3500, PosCertRoute::CERTIFICATE);
    BOOST_CHECK(PosSigningCachedCertPinAt(500));
    steady_now = 10000 + POS_CERT_HOLD_MS - 1;
    BOOST_CHECK(PosSigningCachedCertPinAt(500));

    // Duplicate arrivals across routes must NEVER refresh certified_seen_ms.
    steady_now = 10000 + 20000;
    Certify(0x81, 500, 0xf1, 3500, PosCertRoute::CERTIFICATE);
    Certify(0x81, 500, 0xf1, 3500, PosCertRoute::UPGRADE);
    Certify(0x81, 500, 0xf1, 3500, PosCertRoute::CONNECTED);
    steady_now = 10000 + POS_CERT_HOLD_MS;
    BOOST_CHECK(!PosSigningCachedCertPinAt(500));

    // Invalidation drops the pin immediately (including any held descendant whose parent was invalidated),
    // and duplicate certificates after invalidation do not re-pin it.
    steady_now = 80000;
    Certify(0x82, 501, 0xf2, 3501, PosCertRoute::CERTIFICATE, Hash32(0x80));
    Certify(0x83, 502, 0xf3, 3502, PosCertRoute::CERTIFICATE, Hash32(0x82));
    BOOST_CHECK(PosSigningCachedCertPinAt(501));
    BOOST_CHECK(PosSigningCachedCertPinAt(502));

    PosSigningNoteInvalidated(Hash32(0x82));
    BOOST_CHECK(!PosSigningCachedCertPinAt(501));
    BOOST_CHECK(!PosSigningCachedCertPinAt(502));

    steady_now = 80100;
    Certify(0x82, 501, 0xf2, 3501, PosCertRoute::CERTIFICATE, Hash32(0x80));
    BOOST_CHECK(!PosSigningCachedCertPinAt(501));

    PosSigningSetSteadyClockForTesting(nullptr);
    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
}

BOOST_FIXTURE_TEST_CASE(bare_hash_record_aborts_on_tip_disconnect_uncovering_certified_height, TestChain100Setup)
{
    // 1. Bare-hash RunCheck snapshots tip_height = 1000 while a certified block
    // already sits at height 995; a tip disconnect bumping the binding epoch
    // before Record() causes Record() to abort with RETRYABLE_CONFLICT.
    {
        AnchoredChain anchored;
        Fresh();
        Certify(0x91, 995, 0xa1, 3000, PosCertRoute::CERTIFICATE);
        PosSigningFlushCertsForTesting();

        const PosSigningEntry bare = Entry(PosSignKind::PARTIAL, -1, 0x92, 0);
        PosSigningGate gate(bare, 1000, /*tip_height=*/1000, Hash32(0x50));
        BOOST_CHECK(gate.Allowed());
        PosSigningNoteBindingChange();
        BOOST_CHECK(gate.Record() == PosSignRecordResult::RETRYABLE_CONFLICT);
        BOOST_CHECK_EQUAL(EntriesFor(bare.block_hash), 0U);
    }

    // 2. End-to-end CChainState::DisconnectTip at active tip 100 uncovering an
    // already-held certified height 95 bumps g_binding_epoch and aborts Record().
    {
        Fresh();
        Certify(0x93, 95, 0xa3, 3000, PosCertRoute::CERTIFICATE);
        PosSigningFlushCertsForTesting();

        const int tip_h = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Height());
        BOOST_CHECK_EQUAL(tip_h, 100);
        const PosSigningEntry bare2 = Entry(PosSignKind::PARTIAL, -1, 0x94, 0);
        PosSigningGate gate2(bare2, 1000, tip_h, Hash32(0x51));
        BOOST_CHECK(gate2.Allowed());

        {
            LOCK2(cs_main, m_node.mempool->cs);
            BlockValidationState disc_state;
            BOOST_CHECK(m_node.chainman->ActiveChainstate().DisconnectTip(disc_state, nullptr));
        }

        BOOST_CHECK(gate2.Record() == PosSignRecordResult::RETRYABLE_CONFLICT);
        BOOST_CHECK_EQUAL(EntriesFor(bare2.block_hash), 0U);
    }

    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
}

BOOST_AUTO_TEST_CASE(parent_moved_bumps_binding_epoch_against_inflight_gone_verdict)
{
    AnchoredChain anchored;
    Fresh();

    Certify(0x95, 330, 0xb5, 2200, PosCertRoute::CERTIFICATE);
    PosSigningFlushCertsForTesting();

    // Certified block's anchor 0xb5 at 2200 is currently GONE, and rival 0x96 at
    // anchor 0xb6 (2205) sits on an incompatible Bitcoin branch (0xb7 at 2200).
    g_verdicts[Hash32(0xb5)] = PosAnchorStanding::GONE;
    g_ancestors[{Hash32(0xb6), 2200}] = Hash32(0xb7);
    const PosSigningEntry rival = Anchored(PosSignKind::SHARE, 330, 0x96, 0xb6, 2205);

    PosSigningGate gate(rival, 1000);
    BOOST_CHECK(gate.Allowed());

    // Bitcoin reorgs back to 0xb5 before Record() completes.
    g_verdicts[Hash32(0xb5)] = PosAnchorStanding::STANDS;
    PosSigningParentMoved(2199);

    BOOST_CHECK(gate.Record() == PosSignRecordResult::RETRYABLE_CONFLICT);
    BOOST_CHECK_EQUAL(EntriesFor(rival.block_hash), 0U);
    BOOST_CHECK(!PosSigningCheckNow(rival, 1000).ok);

    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
}

BOOST_AUTO_TEST_CASE(orphaned_poscerts_temp_file_recovers_intact_or_holds_when_corrupt)
{
    AnchoredChain anchored;
    const fs::path tmp_new = gArgs.GetDataDirNet() / "poscerts.dat.new";
    const fs::path tmp_alt = gArgs.GetDataDirNet() / "poscerts.dat.tmp";
    std::string error;

    // 1. Missing poscerts.dat with intact poscerts.dat.new recovers all frames
    // cleanly without activating g_certs_damaged_hold.
    {
        Fresh();
        Certify(0x41, 401, 0xc1, 3001, PosCertRoute::CERTIFICATE);
        Certify(0x42, 402, 0xc2, 3002, PosCertRoute::CONNECTED);
        PosSigningFlushCertsForTesting();
        PosSigningRecordResetForTesting();

        fs::remove(tmp_new);
        fs::remove(tmp_alt);
        BOOST_REQUIRE(RenameOver(CertsFile(), tmp_new));
        BOOST_REQUIRE(!fs::exists(CertsFile()));

        BOOST_REQUIRE(PosSigningRecordLoad(GENESIS, error));
        BOOST_CHECK(!PosSigningGetCertsDamagedHold().active);
        BOOST_CHECK(!PosSigningCertsWriteFailedForTesting());
        BOOST_CHECK(fs::exists(CertsFile()));
        BOOST_CHECK(!fs::exists(tmp_new));
        BOOST_CHECK(PosSigningIsCertPersistedForTesting(Hash32(0x41)));
        BOOST_CHECK(PosSigningIsCertPersistedForTesting(Hash32(0x42)));
    }

    // 2. Missing poscerts.dat with intact poscerts.dat.tmp also recovers cleanly.
    {
        Fresh();
        Certify(0x41, 401, 0xc1, 3001, PosCertRoute::CERTIFICATE);
        Certify(0x42, 402, 0xc2, 3002, PosCertRoute::CONNECTED);
        PosSigningFlushCertsForTesting();
        PosSigningRecordResetForTesting();
        fs::remove(tmp_new);
        fs::remove(tmp_alt);
        BOOST_REQUIRE(RenameOver(CertsFile(), tmp_alt));
        BOOST_REQUIRE(!fs::exists(CertsFile()));

        BOOST_REQUIRE(PosSigningRecordLoad(GENESIS, error));
        BOOST_CHECK(!PosSigningGetCertsDamagedHold().active);
        BOOST_CHECK(fs::exists(CertsFile()));
        BOOST_CHECK(!fs::exists(tmp_alt));
        BOOST_CHECK(PosSigningIsCertPersistedForTesting(Hash32(0x41)));
        BOOST_CHECK(PosSigningIsCertPersistedForTesting(Hash32(0x42)));
    }

    // 3. Existing clean poscerts.dat removes stale leftover temp files on load.
    {
        Fresh();
        Certify(0x41, 401, 0xc1, 3001, PosCertRoute::CERTIFICATE);
        PosSigningFlushCertsForTesting();
        PosSigningRecordResetForTesting();
        {
            FILE* f1 = fsbridge::fopen(tmp_new, "wb");
            BOOST_REQUIRE(f1 != nullptr);
            const unsigned char stale[] = {0x01, 0x02};
            BOOST_REQUIRE_EQUAL(fwrite(stale, 1, sizeof(stale), f1), sizeof(stale));
            fclose(f1);
            FILE* f2 = fsbridge::fopen(tmp_alt, "wb");
            BOOST_REQUIRE(f2 != nullptr);
            BOOST_REQUIRE_EQUAL(fwrite(stale, 1, sizeof(stale), f2), sizeof(stale));
            fclose(f2);
        }
        BOOST_REQUIRE(PosSigningRecordLoad(GENESIS, error));
        BOOST_CHECK(!PosSigningGetCertsDamagedHold().active);
        BOOST_CHECK(!fs::exists(tmp_new));
        BOOST_CHECK(!fs::exists(tmp_alt));
    }

    // 4. Missing poscerts.dat with corrupt/truncated temp file activates
    // g_certs_damaged_hold conservatively and backs up the damaged temp file.
    for (const fs::path& bad_tmp : {tmp_new, tmp_alt}) {
        PosSigningRecordResetForTesting();
        fs::remove(CertsFile());
        fs::remove(tmp_new);
        fs::remove(tmp_alt);
        {
            FILE* bf = fsbridge::fopen(bad_tmp, "wb");
            BOOST_REQUIRE(bf != nullptr);
            const unsigned char bad_bytes[] = {0x43, 0x52, 0x54, 0x31, 0x20, 0x00, 0x00, 0x00, 0xde, 0xad};
            BOOST_REQUIRE_EQUAL(fwrite(bad_bytes, 1, sizeof(bad_bytes), bf), sizeof(bad_bytes));
            fclose(bf);
        }
        BOOST_REQUIRE(PosSigningRecordLoad(GENESIS, error));
        const PosSigningDamagedHold chold = PosSigningGetCertsDamagedHold();
        BOOST_CHECK(chold.active);
        BOOST_CHECK(!chold.copy.empty() && fs::exists(fs::PathFromString(chold.copy)));
        BOOST_CHECK(!PosSigningCheckNow(Anchored(PosSignKind::SHARE, 405, 0x55, 0xd5, 3005), 1000).ok);
        if (!chold.copy.empty()) fs::remove(fs::PathFromString(chold.copy));
    }

    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(tmp_new);
    fs::remove(tmp_alt);
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
}

BOOST_AUTO_TEST_CASE(poscerts_startup_size_cap_and_window_capacity_fail_closed)
{
    AnchoredChain anchored;
    std::string error;

    // 1. Oversize poscerts.dat (> 8 MiB) on startup stops reading immediately,
    // backs up as .unreadable-, and latches g_certs_damaged_hold + g_certs_write_failed.
    {
        Fresh();
        Certify(0x41, 401, 0xc1, 3001, PosCertRoute::CERTIFICATE);
        PosSigningFlushCertsForTesting();
        PosSigningRecordResetForTesting();

        {
            FILE* cf = fsbridge::fopen(CertsFile(), "ab");
            BOOST_REQUIRE(cf != nullptr);
            std::vector<unsigned char> chunk(65536, 0x00);
            for (size_t i = 0; i < 129; ++i) {
                BOOST_REQUIRE_EQUAL(fwrite(chunk.data(), 1, chunk.size(), cf), chunk.size());
            }
            fclose(cf);
        }
        BOOST_REQUIRE_GT(fs::file_size(CertsFile()), uint64_t{8 * 1024 * 1024});

        BOOST_REQUIRE(PosSigningRecordLoad(GENESIS, error));
        const PosSigningDamagedHold chold = PosSigningGetCertsDamagedHold();
        BOOST_CHECK(chold.active);
        BOOST_CHECK(PosSigningCertsWriteFailedForTesting());
        BOOST_CHECK(!chold.copy.empty() && fs::exists(fs::PathFromString(chold.copy)));

        // Latched fail-closed: subsequent certificate arrival does not clear write failure.
        Certify(0x42, 402, 0xc2, 3002, PosCertRoute::CERTIFICATE);
        PosSigningFlushCertsForTesting();
        BOOST_CHECK(PosSigningCertsWriteFailedForTesting());
        const PosSignCheck chk = PosSigningCheckNow(Anchored(PosSignKind::SHARE, 403, 0x43, 0xc3, 3003), 1000);
        BOOST_CHECK(!chk.ok);
        BOOST_CHECK_EQUAL(chk.why, POS_SIGNING_RECORD_WRITE_ERROR);
        if (!chold.copy.empty()) fs::remove(fs::PathFromString(chold.copy));
    }

    // 2. MAX_PERSISTED_CERTS (4096): first prunes past-window entries when a
    // window reference is known; fails closed once 4096 in-window certs are held.
    {
        Fresh();
        const auto hash_for_idx = [](uint32_t idx) {
            uint256 h;
            h.begin()[0] = (unsigned char)(idx & 0xff);
            h.begin()[1] = (unsigned char)((idx >> 8) & 0xff);
            h.begin()[2] = (unsigned char)((idx >> 16) & 0xff);
            h.begin()[3] = 0xa5;
            return h;
        };

        // Record current window reference at anchor_height = 5000.
        PosSigningPruneCertsWindow(/*tip_height=*/500, /*tip_anchor_height=*/5000);

        // Insert 64 past-window certs (anchor 1000) + 4032 in-window certs (anchor 5000) = 4096 total.
        for (uint32_t i = 0; i < 64; ++i) {
            PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(i), 100, uint256(), 1000, Hash32(0xc1)},
                                      PosCertRoute::CERTIFICATE);
        }
        for (uint32_t i = 64; i < 4096; ++i) {
            PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(i), 500, uint256(), 5000, Hash32(0xc2)},
                                      PosCertRoute::CERTIFICATE);
        }
        BOOST_CHECK(!PosSigningCertsWriteFailedForTesting());

        // 4097th arrival triggers window pruning of the 64 past-window certs and succeeds!
        PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(4096), 500, uint256(), 5000, Hash32(0xc2)},
                                  PosCertRoute::CERTIFICATE);
        PosSigningFlushCertsForTesting();
        BOOST_CHECK(!PosSigningCertsWriteFailedForTesting());
        BOOST_CHECK(PosSigningIsCertPersistedForTesting(hash_for_idx(4096)));
        BOOST_CHECK(!PosSigningIsCertPersistedForTesting(hash_for_idx(0)));

        // Fill the remaining 63 slots with in-window certs so all 4096 slots are inside the window.
        for (uint32_t i = 4097; i < 4096 + 64; ++i) {
            PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(i), 500, uint256(), 5000, Hash32(0xc2)},
                                      PosCertRoute::CERTIFICATE);
        }
        PosSigningFlushCertsForTesting();
        BOOST_CHECK(!PosSigningCertsWriteFailedForTesting());

        // Next distinct in-window certificate exceeds 4096 and fails closed!
        PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(9999), 501, uint256(), 5000, Hash32(0xc2)},
                                  PosCertRoute::CERTIFICATE);
        PosSigningFlushCertsForTesting();
        BOOST_CHECK(PosSigningCertsWriteFailedForTesting());

        const PosSignCheck chk = PosSigningCheckNow(Anchored(PosSignKind::SHARE, 502, 0x44, 0xc4, 5000), 1000);
        BOOST_CHECK(!chk.ok);
        BOOST_CHECK_EQUAL(chk.why, POS_SIGNING_RECORD_WRITE_ERROR);
    }

    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
}

BOOST_AUTO_TEST_CASE(stopped_cert_flusher_retains_signed_entries_and_fails_record_barrier)
{
    AnchoredChain anchored;
    Fresh();

    BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::CERTIFIED, 460, 0x65, 0xd5, 3200)));

    // Pause pos-cert-io before it commits 0x65, then stop the flusher with 0x65 uncommitted.
    {
        std::mutex hold_m;
        std::condition_variable hold_cv;
        bool in_sync = false;
        PosSigningSetCertSyncHookForTesting([&](FILE*) {
            std::lock_guard<std::mutex> lk(hold_m);
            in_sync = true;
            hold_cv.notify_all();
            return false; // do not commit
        });
        Certify(0x65, 460, 0xd5, 3200, PosCertRoute::CONNECTED);
        {
            std::unique_lock<std::mutex> lk(hold_m);
            hold_cv.wait(lk, [&] { return in_sync; });
        }
        PosSigningRecordStop();
        PosSigningSetCertSyncHookForTesting(nullptr);
    }

    // Clear any transient write-fail flag scenario as well by testing a second
    // stopped-flusher case with zero sync failure (stopped right after Fresh()).
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Anchored(PosSignKind::CERTIFIED, 460, 0x65, 0xd5, 3200)));
    PosSigningRecordStop();
    Certify(0x65, 460, 0xd5, 3200, PosCertRoute::CONNECTED);
    BOOST_CHECK(!PosSigningIsCertPersistedForTesting(Hash32(0x65)));

    // 1. PosSigningRecordIndexWritten MUST NOT drop 0x65 from possigned.dat while
    // 0x65 is absent from g_persisted_cert_hashes, even though pos-cert-io is inactive.
    PosSigningRecordIndexWritten(460, 3200, [](const uint256& h) { return h == Hash32(0x65); });
    BOOST_CHECK_EQUAL(EntriesFor(Hash32(0x65)), 1U);

    // 2. PosSigningGate::Record() MUST NOT treat an inactive flusher as flushed
    // when target_seq > g_cert_committed_seq (both height-known and bare-hash).
    {
        PosSigningGate gate(Anchored(PosSignKind::SHARE, 460, 0x65, 0xd5, 3200), 1000);
        BOOST_CHECK(gate.Allowed());
        BOOST_CHECK(gate.Record() == PosSignRecordResult::WRITE_ERROR);
    }
    {
        const PosSigningEntry bare = Entry(PosSignKind::PARTIAL, -1, 0x66, 0);
        PosSigningGate bare_gate(bare, 1000, /*tip_height=*/500, Hash32(0x50));
        BOOST_CHECK(bare_gate.Allowed());
        BOOST_CHECK(bare_gate.Record() == PosSignRecordResult::WRITE_ERROR);
        BOOST_CHECK_EQUAL(EntriesFor(bare.block_hash), 0U);
    }

    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
}

BOOST_FIXTURE_TEST_CASE(certs_damaged_hold_raises_floor_to_tip_and_refuses_below_floor_without_latching, TestingSetup)
{
    const bool saved_pos = g_con_pos;
    g_con_pos = true;
    AnchoredChain anchored;
    std::string error;

    // Persist frame 0 at height 400 and frame 1 at height 1001, then corrupt frame 1.
    Fresh();
    Certify(0x41, 400, 0xc1, 3000, PosCertRoute::CERTIFICATE);
    Certify(0x42, 1001, 0xc2, 3100, PosCertRoute::CERTIFICATE);
    PosSigningFlushCertsForTesting();
    PosSigningRecordResetForTesting();

    {
        FILE* cf = fsbridge::fopen(CertsFile(), "r+b");
        BOOST_REQUIRE(cf != nullptr);
        BOOST_REQUIRE_EQUAL(fseek(cf, -1, SEEK_END), 0);
        const int last_byte = fgetc(cf);
        BOOST_REQUIRE_EQUAL(fseek(cf, -1, SEEK_END), 0);
        fputc(last_byte ^ 0x01, cf);
        fclose(cf);
    }

    BOOST_REQUIRE(PosSigningRecordLoad(GENESIS, error));
    PosSigningDamagedHold chold = PosSigningGetCertsDamagedHold();
    BOOST_CHECK(chold.active);
    BOOST_CHECK_EQUAL(chold.floor, 400);
    BOOST_CHECK_EQUAL(chold.height, -1);

    // Build a synthetic active chain up to startup tip height 1000 and run
    // PosSigningNoteIndexAtStart: floor must rise to 1000 while height stays -1.
    ChainstateManager& chainman = *m_node.chainman;
    std::vector<std::unique_ptr<CBlockIndex>> made;
    std::vector<uint256> hashes;
    CBlockIndex* old_tip = nullptr;
    {
        LOCK(cs_main);
        old_tip = chainman.ActiveChain().Tip();
        CBlockIndex* prev = old_tip;
        for (int h = prev->nHeight + 1; h <= 1000; ++h) {
            made.push_back(std::make_unique<CBlockIndex>());
            CBlockIndex* p = made.back().get();
            p->pprev = prev;
            p->nHeight = h;
            p->nChainWork = (prev ? prev->nChainWork : arith_uint256{0}) + 1;
            p->m_anchor_height = 3100;
            p->m_anchor_hash = Hash32(0xc0);
            p->nStatus = BLOCK_VALID_TREE;
            const auto it = chainman.m_blockman.m_block_index.emplace(GetRandHash(), p).first;
            p->phashBlock = &it->first;
            p->BuildSkip();
            hashes.push_back(it->first);
            prev = p;
        }
        chainman.ActiveChain().SetTip(prev);
        PosSigningNoteIndexAtStart(chainman);
    }

    chold = PosSigningGetCertsDamagedHold();
    BOOST_CHECK(chold.active);
    BOOST_CHECK_EQUAL(chold.floor, 1000);
    BOOST_CHECK_EQUAL(chold.height, -1);

    // Low-height query at height 5 (< floor 1000) MUST be refused conservatively
    // and MUST NOT latch g_certs_damaged_hold.height = 5!
    const PosSignCheck chk5 = PosSigningCheckNow(Anchored(PosSignKind::SHARE, 5, 0x70, 0xe0, 100), 1000);
    BOOST_CHECK(!chk5.ok);
    BOOST_CHECK_EQUAL(PosSigningGetCertsDamagedHold().height, -1);
    BOOST_CHECK(PosSigningGetCertsDamagedHold().active);

    // Subsequent producer query at height 1001 (>= floor 1000) MUST STILL be held,
    // latching g_certs_damaged_hold.height = 1001 rather than clearing the hold!
    const PosSignCheck chk1001 = PosSigningCheckNow(Anchored(PosSignKind::SHARE, 1001, 0x71, 0xe1, 3100), 1000);
    BOOST_CHECK(!chk1001.ok);
    BOOST_CHECK_EQUAL(PosSigningGetCertsDamagedHold().height, 1001);
    BOOST_CHECK(PosSigningGetCertsDamagedHold().active);

    // Querying height 1000 (< latched height 1001) while active is also refused.
    BOOST_CHECK(!PosSigningCheckNow(Anchored(PosSignKind::SHARE, 1000, 0x72, 0xe2, 3100), 1000).ok);

    // Runtime verified certificate at 1001 allows signing 0x73 at 1001 while keeping <= 1000
    // protected until bound_ms elapses with a peer.
    PosSigningSetNetwork([](const uint256&) {}, []() { return 1; });
    BOOST_CHECK(!PosSigningCheckNow(Anchored(PosSignKind::SHARE, 1000, 0x72, 0xe2, 3100), 1000).ok);
    Certify(0x73, 1001, 0xe3, 3100, PosCertRoute::CERTIFICATE);
    PosSigningFlushCertsForTesting();
    BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::SHARE, 1001, 0x73, 0xe3, 3100), 1000).ok);
    BOOST_CHECK(PosSigningGetCertsDamagedHold().active);
    BOOST_CHECK(!PosSigningCheckNow(Anchored(PosSignKind::SHARE, 1000, 0x72, 0xe2, 3100), 1000).ok);
    BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::SHARE, 1000, 0x72, 0xe2, 3100), 1000 + chold.bound_ms).ok);
    PosSigningFlushCertsForTesting();
    BOOST_CHECK(!PosSigningGetCertsDamagedHold().active);
    PosSigningSetNetwork(nullptr, nullptr);

    {
        LOCK(cs_main);
        chainman.ActiveChain().SetTip(old_tip);
        for (const uint256& h : hashes) chainman.m_blockman.m_block_index.erase(h);
    }
    if (!chold.copy.empty()) fs::remove(fs::PathFromString(chold.copy));
    g_con_pos = saved_pos;
    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
}

BOOST_FIXTURE_TEST_CASE(musigpartialsign_couples_tip_snapshot_to_binding_epoch_across_disconnect, TestChain100Setup)
{
    Fresh();
    // Certified block at old_tip - 1 (height 99 while active tip is 100).
    Certify(0x99, 99, 0xa9, 3000, PosCertRoute::CERTIFICATE);
    PosSigningFlushCertsForTesting();
    BOOST_REQUIRE_EQUAL(WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Height()), 100);

    if (RPCIsInWarmup(nullptr)) SetRPCWarmupFinished();
    CKey signer_key;
    signer_key.MakeNewKey(true);
    const std::string wif = EncodeSecret(signer_key);
    const std::string pub_hex = HexStr(signer_key.GetPubKey());
    const uint256 bare_msg = Hash32(0x9a);

    JSONRPCRequest nonce_req;
    nonce_req.context = &m_node;
    nonce_req.strMethod = "musignonce";
    nonce_req.params = RPCConvertValues("musignonce",
                                        {"slot-snap-1", wif, "[\"" + pub_hex + "\"]", bare_msg.GetHex()});
    const UniValue nonce_res = tableRPC.execute(nonce_req);
    const std::string pubnonce_hex = find_value(nonce_res, "pubnonce").get_str();

    // Hold g_gate_mutex so musigpartialsign samples tip_height = 100 under cs_main,
    // then pauses right before entering PosSigningGate's RunCheck.
    std::optional<PosSigningGate> blocker(std::in_place, Entry(PosSignKind::SHARE, 500, 0x01, 0), 1000);
    std::atomic<bool> rpc_entered{false};
    bool rpc_succeeded = false;
    std::string rpc_err;

    std::thread rpc_thread([&]() {
        JSONRPCRequest sign_req;
        sign_req.context = &m_node;
        sign_req.strMethod = "musigpartialsign";
        sign_req.params = RPCConvertValues(
            "musigpartialsign",
            {"slot-snap-1", wif, "[\"" + pub_hex + "\"]", "[\"" + pubnonce_hex + "\"]", bare_msg.GetHex()});
        rpc_entered.store(true);
        try {
            (void)tableRPC.execute(sign_req);
            rpc_succeeded = true;
        } catch (const UniValue& obj_err) {
            rpc_err = find_value(obj_err, "message").get_str();
        } catch (const std::exception& ex) {
            rpc_err = ex.what();
        }
    });

    while (!rpc_entered.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(30));

    // DisconnectTip lowers active tip 100 -> 99 (uncovering certified height 99)
    // and bumps g_binding_epoch BEFORE musigpartialsign enters RunCheck!
    {
        LOCK2(cs_main, m_node.mempool->cs);
        BlockValidationState disc_state;
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().DisconnectTip(disc_state, nullptr));
        BOOST_REQUIRE_EQUAL(m_node.chainman->ActiveChain().Height(), 99);
    }

    blocker.reset();
    rpc_thread.join();

    // Stale tip snapshot (100) paired with bumped g_binding_epoch MUST be rejected,
    // never bypassing certified height 99 and never recording bare_msg!
    BOOST_CHECK(!rpc_succeeded);
    BOOST_CHECK_EQUAL(EntriesFor(bare_msg), 0U);

    // Direct PosSigningSnapshotTipAndEpoch + PosSigningGate check across another DisconnectTip (99 -> 98):
    Certify(0x98, 98, 0xa8, 3000, PosCertRoute::CERTIFICATE);
    PosSigningFlushCertsForTesting();
    const PosTipBindingSnapshot snap99 = PosSigningSnapshotTipAndEpoch(*m_node.chainman);
    BOOST_CHECK_EQUAL(snap99.tip_height, 99);
    BOOST_CHECK(snap99.has_epoch);
    {
        LOCK2(cs_main, m_node.mempool->cs);
        BlockValidationState disc_state;
        BOOST_REQUIRE(m_node.chainman->ActiveChainstate().DisconnectTip(disc_state, nullptr));
        BOOST_REQUIRE_EQUAL(m_node.chainman->ActiveChain().Height(), 98);
    }
    {
        const PosSigningEntry bare2 = Entry(PosSignKind::PARTIAL, -1, 0x9b, 0);
        PosSigningGate stale_gate(bare2, 1000, snap99);
        BOOST_CHECK(!stale_gate.Allowed());
        BOOST_CHECK(stale_gate.Record() == PosSignRecordResult::RETRYABLE_CONFLICT);
        BOOST_CHECK_EQUAL(EntriesFor(bare2.block_hash), 0U);
    }

    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
}

BOOST_AUTO_TEST_CASE(live_cert_clearing_from_disk_bumps_binding_epoch_and_aborts_record)
{
    AnchoredChain anchored;
    // Simulate -validateanchor=0 (no anchor watcher): JudgeHeld ignores off-active
    // disk entries (signed_here && from_disk && certified) until seen live in this run.
    PosSigningSetAnchorJudge([](const auto&) { return std::nullopt; });
    std::string error;

    for (PosCertRoute live_route : {PosCertRoute::CERTIFICATE, PosCertRoute::UPGRADE}) {
        Fresh();
        g_index[Hash32(0x81)] = PosIndexStanding::OFF_ACTIVE;
        g_index[Hash32(0x82)] = PosIndexStanding::OFF_ACTIVE;

        BOOST_REQUIRE(PosSigningRecordAppend(Anchored(PosSignKind::SHARE, 410, 0x81, 0xc1, 3100)));
        Certify(0x81, 410, 0xc1, 3100, PosCertRoute::CERTIFICATE);
        PosSigningFlushCertsForTesting();

        // Reload so 0x81 is off-active with signed_here=true, certified=true, from_disk=true.
        BOOST_REQUIRE(Reload(error));

        const PosSigningEntry rival = Anchored(PosSignKind::SHARE, 410, 0x82, 0xc2, 3100);
        PosSigningGate gate(rival, 1000);
        BOOST_REQUIRE(gate.Allowed());

        // Live CERTIFICATE or UPGRADE arrives for 0x81 before Record() commits,
        // flipping from_disk true -> false (so 0x81 now binds for one round).
        PosSigningSetBeforeRecordHookForTesting([&](const PosSigningEntry&) {
            Certify(0x81, 410, 0xc1, 3100, live_route);
        });

        BOOST_CHECK(gate.Record() == PosSignRecordResult::RETRYABLE_CONFLICT);
        PosSigningSetBeforeRecordHookForTesting(nullptr);
        BOOST_CHECK_EQUAL(EntriesFor(rival.block_hash), 0U);
        BOOST_CHECK(!PosSigningCheckNow(rival, 1000).ok);
    }

    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
}

BOOST_AUTO_TEST_CASE(corrupt_poscerts_and_capacity_overflow_persist_holds_across_restarts)
{
    AnchoredChain anchored;
    std::string error;

    // 1. Corrupt poscerts.dat -> startup repairs valid prefix AND persists durable hold
    // -> a SECOND restart before the hold resolves STILL holds signing conservatively!
    {
        Fresh();
        Certify(0x41, 400, 0xc1, 3000, PosCertRoute::CERTIFICATE);
        Certify(0x42, 401, 0xc2, 3001, PosCertRoute::CERTIFICATE);
        PosSigningFlushCertsForTesting();
        PosSigningRecordResetForTesting();

        {
            FILE* cf = fsbridge::fopen(CertsFile(), "r+b");
            BOOST_REQUIRE(cf != nullptr);
            BOOST_REQUIRE_EQUAL(fseek(cf, -1, SEEK_END), 0);
            const int last_byte = fgetc(cf);
            BOOST_REQUIRE_EQUAL(fseek(cf, -1, SEEK_END), 0);
            fputc(last_byte ^ 0x01, cf);
            fclose(cf);
        }

        // First restart repairs poscerts.dat to frame 0 and activates damaged hold.
        BOOST_REQUIRE(PosSigningRecordLoad(GENESIS, error));
        const PosSigningDamagedHold hold1 = PosSigningGetCertsDamagedHold();
        BOOST_REQUIRE(hold1.active);
        BOOST_CHECK_EQUAL(hold1.floor, 400);

        // Second restart (before recovery completes) MUST still restore the damaged hold!
        BOOST_REQUIRE(Reload(error));
        const PosSigningDamagedHold hold2 = PosSigningGetCertsDamagedHold();
        BOOST_CHECK(hold2.active);
        BOOST_CHECK_EQUAL(hold2.floor, 400);
        BOOST_CHECK(!PosSigningCheckNow(Anchored(PosSignKind::SHARE, 400, 0x50, 0xd0, 3000), 1000).ok);
        BOOST_CHECK(!PosSigningCheckNow(Anchored(PosSignKind::SHARE, 401, 0x51, 0xd1, 3001), 1000).ok);
        if (!hold1.copy.empty()) fs::remove(fs::PathFromString(hold1.copy));
        fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
    }

    // 2. Runtime capacity overflow (4,097th in-window cert) persists durable capacity-loss
    // hold so restarting STILL blocks producer signing fail-closed!
    {
        Fresh();
        const auto hash_for_idx = [](uint32_t idx) {
            uint256 h;
            h.begin()[0] = (unsigned char)(idx & 0xff);
            h.begin()[1] = (unsigned char)((idx >> 8) & 0xff);
            h.begin()[2] = (unsigned char)((idx >> 16) & 0xff);
            h.begin()[3] = 0xb7;
            return h;
        };
        PosSigningPruneCertsWindow(/*tip_height=*/500, /*tip_anchor_height=*/5000);
        for (uint32_t i = 0; i < POS_MAX_PERSISTED_CERTS; ++i) {
            PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(i), 500, uint256(), 5000, Hash32(0xc2)},
                                      PosCertRoute::CERTIFICATE);
        }
        PosSigningFlushCertsForTesting();
        BOOST_REQUIRE(!PosSigningCertsWriteFailedForTesting());

        // 4,097th distinct in-window certificate overflows capacity.
        PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(9999), 501, uint256(), 5000, Hash32(0xc2)},
                                  PosCertRoute::CERTIFICATE);
        PosSigningFlushCertsForTesting();
        BOOST_REQUIRE(PosSigningCertsWriteFailedForTesting());

        // Restarting MUST keep signing blocked fail-closed!
        BOOST_REQUIRE(Reload(error));
        BOOST_CHECK(PosSigningCertsWriteFailedForTesting());
        const PosSignCheck chk = PosSigningCheckNow(Anchored(PosSignKind::SHARE, 501, 0x55, 0xd5, 5000), 1000);
        BOOST_CHECK(!chk.ok);
        BOOST_CHECK_EQUAL(chk.why, POS_SIGNING_RECORD_WRITE_ERROR);
        fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
    }

    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
}

BOOST_FIXTURE_TEST_CASE(reorg_lowers_window_ref_and_startup_prunes_before_index_at_start, TestChain100Setup)
{
    std::string error;
    const auto hash_for_idx = [](uint32_t idx, unsigned char tag) {
        uint256 h;
        h.begin()[0] = (unsigned char)(idx & 0xff);
        h.begin()[1] = (unsigned char)((idx >> 8) & 0xff);
        h.begin()[2] = (unsigned char)((idx >> 16) & 0xff);
        h.begin()[3] = tag;
        return h;
    };

    // 1. After DisconnectTip lowers active tip height 150 -> 149 (non-anchored regtest
    // window = 144 blocks), capacity pruning MUST use the new lower window ref (149),
    // never deleting an in-window cert at height 5 (149 <= 5 + 144)!
    {
        for (int i = 0; i < 50; ++i) {
            CreateAndProcessBlock({}, GetScriptForRawPubKey(coinbaseKey.GetPubKey()));
        }
        Fresh();
        CBlockIndex* tip150 = WITH_LOCK(cs_main, return m_node.chainman->ActiveChain().Tip());
        BOOST_REQUIRE(tip150 && tip150->pprev && tip150->nHeight == 150);

        const uint256 still_in_window = hash_for_idx(0, 0xd1);
        PosSigningNoteCertificate(PosCertifiedBlock{still_in_window, 5, uint256(), 0, uint256()},
                                  PosCertRoute::CERTIFICATE);
        // Connect at height 150 raises window ref to 150.
        PosSigningNoteCertificate(
            PosCertifiedBlock{tip150->GetBlockHash(), 150, tip150->pprev->GetBlockHash(), 0, uint256()},
            PosCertRoute::CONNECTED);

        // Roll back active tip 150 -> 149, where height 5 IS in window (149 <= 5 + 144)!
        {
            LOCK2(cs_main, m_node.mempool->cs);
            BlockValidationState disc_state;
            BOOST_REQUIRE(m_node.chainman->ActiveChainstate().DisconnectTip(disc_state, nullptr));
            BOOST_REQUIRE_EQUAL(m_node.chainman->ActiveChain().Height(), 149);
        }

        // Fill remaining slots up to 4,096 at height 149, then insert 4,097th at height 149.
        for (uint32_t i = 2; i < POS_MAX_PERSISTED_CERTS; ++i) {
            PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(i, 0xd1), 149, uint256(), 0, uint256()},
                                      PosCertRoute::CERTIFICATE);
        }
        PosSigningFlushCertsForTesting();
        BOOST_REQUIRE(PosSigningIsCertPersistedForTesting(still_in_window));

        PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(9999, 0xd1), 149, uint256(), 0, uint256()},
                                  PosCertRoute::CERTIFICATE);
        PosSigningFlushCertsForTesting();

        // still_in_window (height 5) MUST remain persisted and capacity MUST fail closed!
        BOOST_CHECK(PosSigningIsCertPersistedForTesting(still_in_window));
        BOOST_CHECK(PosSigningCertsWriteFailedForTesting());
        fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
    }

    // 2. Startup with a full 4,096-record poscerts.dat containing obsolete old-window
    // entries prunes them FIRST in PosSigningNoteIndexAtStart before admitting new
    // INDEX_AT_START certs without tripping a false fatal capacity error!
    {
        AnchoredChain anchored;
        const bool saved_pos = g_con_pos;
        g_con_pos = true;
        Fresh();
        for (uint32_t i = 0; i < 64; ++i) {
            PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(i, 0xd2), 10, uint256(), 1000, Hash32(0xc4)},
                                      PosCertRoute::CERTIFICATE);
        }
        for (uint32_t i = 64; i < POS_MAX_PERSISTED_CERTS; ++i) {
            PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(i, 0xd2), 99, uint256(), 5000, Hash32(0xc5)},
                                      PosCertRoute::CERTIFICATE);
        }
        PosSigningFlushCertsForTesting();

        // Reload so g_last_window_ref starts empty while 4,096 records sit in g_cert_records.
        BOOST_REQUIRE(Reload(error));
        BOOST_REQUIRE(!PosSigningCertsWriteFailedForTesting());

        CBlockIndex* tip = nullptr;
        uint32_t saved_anchor = 0;
        uint256 saved_ahash;
        uint16_t saved_sigs = 0;
        int saved_quorum = 0;
        bool saved_cert = false;
        bool saved_cert_known = false;
        {
            LOCK(cs_main);
            tip = m_node.chainman->ActiveChain().Tip();
            BOOST_REQUIRE(tip != nullptr);
            saved_anchor = tip->m_anchor_height;
            saved_ahash = tip->m_anchor_hash;
            saved_sigs = tip->m_pos_countersigs;
            saved_quorum = tip->pprev->m_pos_child_quorum;
            saved_cert = tip->m_pos_certified;
            saved_cert_known = tip->m_pos_cert_known;

            tip->m_anchor_height = 5000;
            tip->m_anchor_hash = Hash32(0xc5);
            tip->m_pos_countersigs = 4;
            tip->pprev->m_pos_child_quorum = 4;
            tip->m_pos_certified = true;
            tip->m_pos_cert_known = true;

            PosSigningNoteIndexAtStart(*m_node.chainman);
        }
        PosSigningFlushCertsForTesting();

        BOOST_CHECK(!PosSigningCertsWriteFailedForTesting());
        BOOST_CHECK(PosSigningIsCertPersistedForTesting(tip->GetBlockHash()));
        BOOST_CHECK(!PosSigningIsCertPersistedForTesting(hash_for_idx(0, 0xd2)));

        {
            LOCK(cs_main);
            tip->m_anchor_height = saved_anchor;
            tip->m_anchor_hash = saved_ahash;
            tip->m_pos_countersigs = saved_sigs;
            tip->pprev->m_pos_child_quorum = saved_quorum;
            tip->m_pos_certified = saved_cert;
            tip->m_pos_cert_known = saved_cert_known;
        }
        g_con_pos = saved_pos;
    }

    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
}

BOOST_AUTO_TEST_CASE(prolonged_write_failure_coalesces_pending_queue_within_cap)
{
    AnchoredChain anchored;
    Fresh();

    std::atomic<bool> fail_io{true};
    PosSigningSetCertSyncHookForTesting([&](FILE*) {
        return !fail_io.load();
    });

    const auto hash_for_idx = [](uint32_t idx) {
        uint256 h;
        h.begin()[0] = (unsigned char)(idx & 0xff);
        h.begin()[1] = (unsigned char)((idx >> 8) & 0xff);
        h.begin()[2] = (unsigned char)((idx >> 16) & 0xff);
        h.begin()[3] = 0xe9;
        return h;
    };

    // Enqueue 12,000 certificates across advancing windows while disk sync fails continuously.
    uint32_t next_id = 1;
    uint32_t last_anchor = 1000;
    int last_height = 100;
    for (int batch = 0; batch < 12; ++batch) {
        last_anchor = 1000 + (uint32_t)(batch * 200);
        last_height = 100 + batch * 1000;
        PosSigningPruneCertsWindow(last_height, last_anchor);
        for (int j = 0; j < 1000; ++j) {
            const int h = last_height + j;
            PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(next_id++), h, uint256(), last_anchor, Hash32(0xc9)},
                                      PosCertRoute::CERTIFICATE);
        }
        BOOST_CHECK_LE(PosSigningPendingCertQueueSizeForTesting(), POS_MAX_PERSISTED_CERTS);
        BOOST_CHECK_LE(PosSigningPendingHeightSeqSizeForTesting(), POS_MAX_PERSISTED_CERTS);
    }

    PosSigningFlushCertsForTesting();
    BOOST_CHECK(PosSigningCertsWriteFailedForTesting());
    BOOST_CHECK_LE(PosSigningPendingCertQueueSizeForTesting(), POS_MAX_PERSISTED_CERTS);
    BOOST_CHECK_LE(PosSigningPendingHeightSeqSizeForTesting(), POS_MAX_PERSISTED_CERTS);

    // Recover storage: rewrite commits the in-window set and durability barriers succeed accurately.
    fail_io.store(false);
    PosSigningSetCertSyncHookForTesting(nullptr);
    PosSigningFlushCertsForTesting();
    BOOST_CHECK(!PosSigningCertsWriteFailedForTesting());
    BOOST_CHECK_EQUAL(PosSigningPendingCertQueueSizeForTesting(), 0U);
    BOOST_CHECK_EQUAL(PosSigningPendingHeightSeqSizeForTesting(), 0U);
    BOOST_CHECK(PosSigningIsCertPersistedForTesting(hash_for_idx(next_id - 1)));
    BOOST_CHECK(!PosSigningIsCertPersistedForTesting(hash_for_idx(1)));

    // Rival at last_height + 999 is refused by the persisted certificate; signing at last_height + 1000 succeeds.
    {
        PosSigningGate gate(Anchored(PosSignKind::SHARE, last_height + 999, 0x77, 0xc9, last_anchor), 1000);
        BOOST_CHECK(!gate.Allowed());
    }
    {
        PosSigningGate ok_gate(Anchored(PosSignKind::SHARE, last_height + 1000, 0x78, 0xc9, last_anchor), 1000);
        BOOST_REQUIRE(ok_gate.Allowed());
        BOOST_CHECK(ok_gate.Record() == PosSignRecordResult::OK);
    }

    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
}

BOOST_AUTO_TEST_CASE(recoverable_startup_rewrite_failure_schedules_background_retry)
{
#ifndef WIN32
    if (geteuid() == 0) return;
    AnchoredChain anchored;
    std::string error;

    Fresh();
    Certify(0x41, 401, 0xc1, 3001, PosCertRoute::CERTIFICATE);
    PosSigningFlushCertsForTesting();
    PosSigningRecordResetForTesting();

    // Append an exact duplicate of poscerts.dat's frame so startup triggers compaction RewriteFileIo.
    {
        FILE* rf = fsbridge::fopen(CertsFile(), "rb");
        BOOST_REQUIRE(rf != nullptr);
        std::vector<unsigned char> frame_bytes(fs::file_size(CertsFile()));
        BOOST_REQUIRE_EQUAL(fread(frame_bytes.data(), 1, frame_bytes.size(), rf), frame_bytes.size());
        fclose(rf);

        FILE* af = fsbridge::fopen(CertsFile(), "ab");
        BOOST_REQUIRE(af != nullptr);
        BOOST_REQUIRE_EQUAL(fwrite(frame_bytes.data(), 1, frame_bytes.size(), af), frame_bytes.size());
        fclose(af);
    }

    // Make datadir temporarily read-only so startup compaction RewriteFileIo fails transiently.
    const fs::path datadir = gArgs.GetDataDirNet();
    BOOST_REQUIRE_EQUAL(::chmod(fs::PathToString(datadir).c_str(), 0500), 0);
    const bool loaded = PosSigningRecordLoad(GENESIS, error);
    BOOST_REQUIRE_EQUAL(::chmod(fs::PathToString(datadir).c_str(), 0700), 0);
    BOOST_REQUIRE(loaded);
    BOOST_REQUIRE(PosSigningCertsWriteFailedForTesting());

    // Once storage permissions recover, pos-cert-io MUST have g_cert_rewrite_needed scheduled,
    // complete the rewrite, and clear g_certs_write_failed!
    std::this_thread::sleep_for(std::chrono::milliseconds(80));
    PosSigningFlushCertsForTesting();
    BOOST_CHECK(!PosSigningCertsWriteFailedForTesting());
    BOOST_CHECK(PosSigningIsCertPersistedForTesting(Hash32(0x41)));
    BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::SHARE, 402, 0x42, 0xc2, 3002), 1000).ok);

    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
#endif
}

BOOST_FIXTURE_TEST_CASE(certs_damaged_hold_ignores_offchain_tall_index_and_keeps_below_floor_protection, TestingSetup)
{
    const bool saved_pos = g_con_pos;
    g_con_pos = true;
    AnchoredChain anchored;
    std::string error;

    int64_t steady_now = 1000;
    PosSigningSetSteadyClockForTesting([&]() { return steady_now; });
    PosSigningSetNetwork([](const uint256&) {}, []() { return 1; });

    // Persist frame 0 at height 100 and corrupt frame 1.
    Fresh();
    Certify(0x41, 100, 0xc1, 3000, PosCertRoute::CERTIFICATE);
    Certify(0x42, 101, 0xc2, 3001, PosCertRoute::CERTIFICATE);
    PosSigningFlushCertsForTesting();
    PosSigningRecordResetForTesting();

    {
        FILE* cf = fsbridge::fopen(CertsFile(), "r+b");
        BOOST_REQUIRE(cf != nullptr);
        BOOST_REQUIRE_EQUAL(fseek(cf, -1, SEEK_END), 0);
        const int last_byte = fgetc(cf);
        BOOST_REQUIRE_EQUAL(fseek(cf, -1, SEEK_END), 0);
        fputc(last_byte ^ 0x01, cf);
        fclose(cf);
    }

    BOOST_REQUIRE(PosSigningRecordLoad(GENESIS, error));
    const std::string hold_copy = PosSigningGetCertsDamagedHold().copy;

    // Build active chain up to height 200 AND an off-chain certified side branch up to height 250!
    ChainstateManager& chainman = *m_node.chainman;
    std::vector<std::unique_ptr<CBlockIndex>> made;
    std::vector<uint256> hashes;
    CBlockIndex* old_tip = nullptr;
    {
        LOCK(cs_main);
        old_tip = chainman.ActiveChain().Tip();
        CBlockIndex* prev = old_tip;
        for (int h = prev->nHeight + 1; h <= 200; ++h) {
            made.push_back(std::make_unique<CBlockIndex>());
            CBlockIndex* p = made.back().get();
            p->pprev = prev;
            p->nHeight = h;
            p->nChainWork = (prev ? prev->nChainWork : arith_uint256{0}) + 1;
            p->m_anchor_height = 3100;
            p->m_anchor_hash = Hash32(0xc0);
            p->nStatus = BLOCK_VALID_TREE;
            const auto it = chainman.m_blockman.m_block_index.emplace(GetRandHash(), p).first;
            p->phashBlock = &it->first;
            p->BuildSkip();
            hashes.push_back(it->first);
            prev = p;
        }
        chainman.ActiveChain().SetTip(prev);

        // Off-chain side branch taller than active tip (uncertified 200..249, certified leaf at height 250).
        CBlockIndex* side_prev = prev->pprev;
        for (int h = 200; h <= 250; ++h) {
            made.push_back(std::make_unique<CBlockIndex>());
            CBlockIndex* s = made.back().get();
            s->pprev = side_prev;
            s->nHeight = h;
            s->nChainWork = (side_prev ? side_prev->nChainWork : arith_uint256{0}) + 1;
            s->m_anchor_height = 3100;
            s->m_anchor_hash = Hash32(0xc0);
            s->nStatus = (h == 250) ? BLOCK_VALID_SCRIPTS : BLOCK_VALID_TREE;
            if (h == 250) {
                s->m_pos_countersigs = 4;
                if (side_prev) side_prev->m_pos_child_quorum = 4;
                s->m_pos_certified = true;
                s->m_pos_cert_known = true;
            }
            const auto it = chainman.m_blockman.m_block_index.emplace(GetRandHash(), s).first;
            s->phashBlock = &it->first;
            s->BuildSkip();
            hashes.push_back(it->first);
            side_prev = s;
        }

        PosSigningNoteIndexAtStart(chainman);
    }

    // 1. Off-chain INDEX_AT_START cert at height 250 MUST NOT raise floor above active tip 200,
    // and checking at active_tip + 1 (201) with a connected peer MUST start bound_start_ms!
    PosSigningDamagedHold chold = PosSigningGetCertsDamagedHold();
    BOOST_CHECK(chold.active);
    BOOST_CHECK_EQUAL(chold.floor, 200);

    BOOST_CHECK(!PosSigningCheckNow(Anchored(PosSignKind::SHARE, 201, 0x71, 0xe1, 3100), steady_now).ok);
    chold = PosSigningGetCertsDamagedHold();
    BOOST_CHECK(chold.active);
    BOOST_CHECK_EQUAL(chold.bound_start_ms, steady_now);

    // 2. Requesting at floor + 2 (202) MUST NOT clear the hold for lost suffix heights <= floor (<= 200)!
    BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::SHARE, 202, 0x72, 0xe2, 3100), steady_now).ok);
    BOOST_CHECK(PosSigningGetCertsDamagedHold().active);
    BOOST_CHECK(!PosSigningCheckNow(Anchored(PosSignKind::SHARE, 200, 0x73, 0xe3, 3100), steady_now).ok);
    BOOST_CHECK(!PosSigningCheckNow(Anchored(PosSignKind::SHARE, 150, 0x74, 0xe4, 3100), steady_now).ok);

    // Once bound_ms elapses with a peer, the hold expires cleanly and removes durable marker.
    steady_now += chold.bound_ms;
    BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::SHARE, 200, 0x73, 0xe3, 3100), steady_now).ok);
    BOOST_CHECK(!PosSigningGetCertsDamagedHold().active);

    {
        LOCK(cs_main);
        chainman.ActiveChain().SetTip(old_tip);
        for (const uint256& h : hashes) chainman.m_blockman.m_block_index.erase(h);
    }
    if (!hold_copy.empty()) fs::remove(fs::PathFromString(hold_copy));
    PosSigningSetSteadyClockForTesting(nullptr);
    PosSigningSetNetwork(nullptr, nullptr);
    g_con_pos = saved_pos;
    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
}

BOOST_AUTO_TEST_CASE(capacity_hold_retains_in_window_certs_through_recovery_and_restart)
{
    std::string error;
    const auto hash_for_idx = [](uint32_t idx, unsigned char tag) {
        uint256 h;
        h.begin()[0] = (unsigned char)(idx & 0xff);
        h.begin()[1] = (unsigned char)((idx >> 8) & 0xff);
        h.begin()[2] = (unsigned char)((idx >> 16) & 0xff);
        h.begin()[3] = tag;
        return h;
    };

    Fresh();
    PosSigningPruneCertsWindow(/*tip_height=*/1000, /*tip_anchor_height=*/0);

    // Fill 4,096 in-window records: 4,000 at height 900 and 96 at height 1,000.
    for (uint32_t i = 0; i < 4000; ++i) {
        PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(i, 0xa1), 900, uint256(), 0, uint256()},
                                  PosCertRoute::CERTIFICATE);
    }
    for (uint32_t i = 4000; i < POS_MAX_PERSISTED_CERTS; ++i) {
        PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(i, 0xa1), 1000, uint256(), 0, uint256()},
                                  PosCertRoute::CERTIFICATE);
    }
    PosSigningFlushCertsForTesting();
    BOOST_REQUIRE(!PosSigningCertsWriteFailedForTesting());

    // Cert C triggers capacity overflow at height 1,000.
    const uint256 cert_c = hash_for_idx(9001, 0xa1);
    PosSigningNoteCertificate(PosCertifiedBlock{cert_c, 1000, uint256(), 0, uint256()},
                              PosCertRoute::CERTIFICATE);
    PosSigningFlushPendingHold();
    BOOST_REQUIRE(PosSigningCertsWriteFailedForTesting());
    BOOST_REQUIRE(fs::exists(gArgs.GetDataDirNet() / "poscerts.hold"));

    // Advancing to height 1,050 prunes the 4,000 height-900 certs (1050 > 900 + 144),
    // reducing g_cert_records below 4,096 while height 1,000 is still in-window.
    PosSigningPruneCertsWindow(/*tip_height=*/1050, /*tip_anchor_height=*/0);
    BOOST_REQUIRE(PosSigningCertsWriteFailedForTesting());

    // Cert D arrives at height 1,100 while the capacity hold is still active.
    const uint256 cert_d = hash_for_idx(9002, 0xa2);
    PosSigningNoteCertificate(PosCertifiedBlock{cert_d, 1100, uint256(), 0, uint256()},
                              PosCertRoute::CERTIFICATE);
    BOOST_REQUIRE(PosSigningCertsWriteFailedForTesting());

    // Window advances past overflow height 1,000 (1,145 > 1,000 + 144) while cert D
    // at height 1,100 remains in-window (1,145 <= 1,100 + 144).
    PosSigningPruneCertsWindow(/*tip_height=*/1000 + (int)POS_SIGNING_RECORD_WINDOW + 1, /*tip_anchor_height=*/0);
    PosSigningFlushCertsForTesting();
    BOOST_CHECK(!PosSigningCertsWriteFailedForTesting());
    BOOST_CHECK(!fs::exists(gArgs.GetDataDirNet() / "poscerts.hold"));
    BOOST_CHECK(PosSigningIsCertPersistedForTesting(cert_d));

    // Restart from disk: cert D MUST still be loaded from poscerts.dat and block rivals at height 1,100.
    BOOST_REQUIRE(Reload(error));
    BOOST_CHECK(!PosSigningCertsWriteFailedForTesting());
    BOOST_CHECK(PosSigningIsCertPersistedForTesting(cert_d));
    const PosSignCheck rival_chk = PosSigningCheckNow(Entry(PosSignKind::SHARE, 1100, 0x55, 0), 1000);
    BOOST_CHECK(!rival_chk.ok);
    BOOST_CHECK_EQUAL(rival_chk.bound, cert_d);
    BOOST_CHECK(PosSigningCheckNow(Entry(PosSignKind::SHARE, 1101, 0x56, 0), 1000).ok);

    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
}

BOOST_AUTO_TEST_CASE(hold_marker_startup_merges_valid_new_and_discards_torn_first_new)
{
    AnchoredChain anchored;
    std::string error;
    const fs::path hold_path = gArgs.GetDataDirNet() / "poscerts.hold";
    const fs::path hold_tmp_path = gArgs.GetDataDirNet() / "poscerts.hold.new";

    const auto read_bytes = [](const fs::path& p) {
        std::vector<unsigned char> out;
        FILE* f = fsbridge::fopen(p, "rb");
        BOOST_REQUIRE(f != nullptr);
        unsigned char buf[1024];
        size_t n = 0;
        while ((n = fread(buf, 1, sizeof(buf), f)) > 0) out.insert(out.end(), buf, buf + n);
        fclose(f);
        return out;
    };
    const auto write_bytes = [](const fs::path& p, const std::vector<unsigned char>& bytes) {
        FILE* f = fsbridge::fopen(p, "wb");
        BOOST_REQUIRE(f != nullptr);
        if (!bytes.empty()) BOOST_REQUIRE_EQUAL(fwrite(bytes.data(), 1, bytes.size(), f), bytes.size());
        fclose(f);
    };

    // 1. Both poscerts.hold (DAMAGED) and valid poscerts.hold.new (DAMAGED | CAPACITY) exist:
    // startup MUST merge monotonically preserving CAPACITY and floor watermarks.
    {
        Fresh();
        Certify(0x41, 400, 0xc1, 3000, PosCertRoute::CERTIFICATE);
        Certify(0x42, 401, 0xc2, 3001, PosCertRoute::CERTIFICATE);
        PosSigningFlushCertsForTesting();
        PosSigningRecordResetForTesting();

        // Corrupt frame 1 to produce a valid DAMAGED-only poscerts.hold.
        {
            FILE* cf = fsbridge::fopen(CertsFile(), "r+b");
            BOOST_REQUIRE(cf != nullptr);
            BOOST_REQUIRE_EQUAL(fseek(cf, -1, SEEK_END), 0);
            const int last_byte = fgetc(cf);
            BOOST_REQUIRE_EQUAL(fseek(cf, -1, SEEK_END), 0);
            fputc(last_byte ^ 0x01, cf);
            fclose(cf);
        }
        BOOST_REQUIRE(PosSigningRecordLoad(GENESIS, error));
        const std::string backup_copy = PosSigningGetCertsDamagedHold().copy;
        BOOST_REQUIRE(PosSigningGetCertsDamagedHold().active);
        BOOST_REQUIRE(!PosSigningCertsWriteFailedForTesting());
        BOOST_REQUIRE(fs::exists(hold_path));
        const std::vector<unsigned char> damaged_only_hold = read_bytes(hold_path);

        // Now also trigger runtime capacity overflow within the same anchor window (3050 <= 3000 + 144)
        // so poscerts.hold carries DAMAGED | CAPACITY simultaneously.
        PosSigningPruneCertsWindow(/*tip_height=*/500, /*tip_anchor_height=*/3050);
        const auto hash_for_idx = [](uint32_t idx) {
            uint256 h;
            h.begin()[0] = (unsigned char)(idx & 0xff);
            h.begin()[1] = (unsigned char)((idx >> 8) & 0xff);
            h.begin()[2] = (unsigned char)((idx >> 16) & 0xff);
            h.begin()[3] = 0xb9;
            return h;
        };
        for (uint32_t i = 0; i < POS_MAX_PERSISTED_CERTS; ++i) {
            PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(i), 500, uint256(), 3050, Hash32(0xc2)},
                                      PosCertRoute::CERTIFICATE);
        }
        PosSigningFlushPendingHold();
        BOOST_REQUIRE(PosSigningGetCertsDamagedHold().active);
        BOOST_REQUIRE(PosSigningCertsWriteFailedForTesting());
        const std::vector<unsigned char> damaged_and_cap_hold = read_bytes(hold_path);

        // Simulate crash before RenameOver: poscerts.hold has DAMAGED, poscerts.hold.new has DAMAGED | CAPACITY.
        PosSigningRecordResetForTesting();
        write_bytes(hold_path, damaged_only_hold);
        write_bytes(hold_tmp_path, damaged_and_cap_hold);

        BOOST_REQUIRE(PosSigningRecordLoad(GENESIS, error));
        BOOST_CHECK(PosSigningGetCertsDamagedHold().active);
        BOOST_CHECK(PosSigningCertsWriteFailedForTesting());
        BOOST_CHECK(!fs::exists(hold_tmp_path));
        BOOST_CHECK(fs::exists(hold_path));
        const PosSignCheck chk = PosSigningCheckNow(Anchored(PosSignKind::SHARE, 502, 0x70, 0xd0, 3050), 1000);
        BOOST_CHECK(!chk.ok);
        BOOST_CHECK_EQUAL(chk.why, POS_SIGNING_RECORD_WRITE_ERROR);

        // Second restart confirms the merged DAMAGED | CAPACITY marker was durably persisted.
        BOOST_REQUIRE(Reload(error));
        BOOST_CHECK(PosSigningGetCertsDamagedHold().active);
        BOOST_CHECK(PosSigningCertsWriteFailedForTesting());
        if (!backup_copy.empty()) fs::remove(fs::PathFromString(backup_copy));
    }

    // 2. Missing poscerts.hold + torn/corrupt poscerts.hold.new:
    // startup MUST cleanly discard the uncommitted torn .new without latching a permanent halt.
    {
        Fresh();
        Certify(0x51, 410, 0xc3, 3010, PosCertRoute::CERTIFICATE);
        PosSigningFlushCertsForTesting();
        PosSigningRecordResetForTesting();

        fs::remove(hold_path);
        write_bytes(hold_tmp_path, {'H', 'L', 'D', '2', 0x40, 0x00, 0x00, 0x00, 0xde, 0xad});

        BOOST_REQUIRE(PosSigningRecordLoad(GENESIS, error));
        BOOST_CHECK(!fs::exists(hold_tmp_path));
        BOOST_CHECK(!fs::exists(hold_path));
        BOOST_CHECK(!PosSigningCertsWriteFailedForTesting());
        BOOST_CHECK(!PosSigningGetCertsDamagedHold().active);
        BOOST_CHECK(PosSigningIsCertPersistedForTesting(Hash32(0x51)));
        BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::SHARE, 411, 0x52, 0xc4, 3011), 1000).ok);
    }

    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(hold_path);
    fs::remove(hold_tmp_path);
}

BOOST_AUTO_TEST_CASE(runtime_capacity_overflow_flush_pending_hold_persists_before_return)
{
    AnchoredChain anchored;
    std::string error;
    const fs::path hold_path = gArgs.GetDataDirNet() / "poscerts.hold";
    const fs::path hold_tmp_path = gArgs.GetDataDirNet() / "poscerts.hold.new";

    const auto hash_for_idx = [](uint32_t idx) {
        uint256 h;
        h.begin()[0] = (unsigned char)(idx & 0xff);
        h.begin()[1] = (unsigned char)((idx >> 8) & 0xff);
        h.begin()[2] = (unsigned char)((idx >> 16) & 0xff);
        h.begin()[3] = 0xc7;
        return h;
    };

    Fresh();
    PosSigningPruneCertsWindow(/*tip_height=*/500, /*tip_anchor_height=*/5000);
    for (uint32_t i = 0; i < POS_MAX_PERSISTED_CERTS; ++i) {
        PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(i), 500, uint256(), 5000, Hash32(0xc2)},
                                  PosCertRoute::CERTIFICATE);
    }
    PosSigningFlushCertsForTesting();
    BOOST_REQUIRE(!fs::exists(hold_path));

    // Delay the hold sync so an un-flushed return would race ahead of disk commit.
    PosSigningSetCertSyncHookForTesting([](FILE*) {
        std::this_thread::sleep_for(std::chrono::milliseconds(40));
        return true;
    });

    PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(9999), 501, uint256(), 5000, Hash32(0xc2)},
                              PosCertRoute::CERTIFICATE);
    BOOST_CHECK(PosSigningFlushPendingHold());

    // poscerts.hold MUST already be durably present immediately upon return.
    BOOST_CHECK(fs::exists(hold_path));
    BOOST_CHECK(!fs::exists(hold_tmp_path));
    PosSigningSetCertSyncHookForTesting(nullptr);

    // Reloading immediately proves the committed hold survives a crash right after return.
    BOOST_REQUIRE(Reload(error));
    BOOST_CHECK(PosSigningCertsWriteFailedForTesting());

    // Write-failure path: PosSigningFlushPendingHold MUST return promptly without hanging.
    PosSigningSetCertSyncHookForTesting([](FILE*) { return false; });
    PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(10000), 502, uint256(), 5000, Hash32(0xc2)},
                              PosCertRoute::CERTIFICATE);
    const auto t0 = std::chrono::steady_clock::now();
    BOOST_CHECK(!PosSigningFlushPendingHold());
    const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0).count();
    BOOST_CHECK_LT(elapsed_ms, 2000);
    PosSigningSetCertSyncHookForTesting(nullptr);

    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(hold_path);
    fs::remove(hold_tmp_path);
}

BOOST_AUTO_TEST_CASE(startup_over_capacity_poscerts_holds_then_recovers_past_window)
{
    AnchoredChain anchored;
    std::string error;
    const fs::path hold_path = gArgs.GetDataDirNet() / "poscerts.hold";

    const auto hash_for_idx = [](uint32_t idx) {
        uint256 h;
        h.begin()[0] = (unsigned char)(idx & 0xff);
        h.begin()[1] = (unsigned char)((idx >> 8) & 0xff);
        h.begin()[2] = (unsigned char)((idx >> 16) & 0xff);
        h.begin()[3] = 0xd4;
        return h;
    };

    const auto read_file_bytes = [](const fs::path& p) {
        std::vector<unsigned char> out;
        FILE* f = fsbridge::fopen(p, "rb");
        BOOST_REQUIRE(f != nullptr);
        unsigned char buf[8192];
        size_t n = 0;
        while ((n = fread(buf, 1, sizeof(buf), f)) > 0) out.insert(out.end(), buf, buf + n);
        fclose(f);
        return out;
    };

    // Build 4,096 valid frames at anchor 3000 + 14 overflow frames at anchors 3001..3014.
    Fresh();
    for (uint32_t i = 0; i < POS_MAX_PERSISTED_CERTS; ++i) {
        PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(i), 500, uint256(), 3000, Hash32(0xc1)},
                                  PosCertRoute::CERTIFICATE);
    }
    PosSigningFlushCertsForTesting();
    const std::vector<unsigned char> first_4096 = read_file_bytes(CertsFile());

    Fresh();
    for (uint32_t i = 0; i < 14; ++i) {
        PosSigningNoteCertificate(
            PosCertifiedBlock{hash_for_idx(POS_MAX_PERSISTED_CERTS + i), 501 + (int)i, uint256(), 3001 + i, Hash32(0xc2)},
            PosCertRoute::CERTIFICATE);
    }
    PosSigningFlushCertsForTesting();
    const std::vector<unsigned char> extra_14 = read_file_bytes(CertsFile());

    // Combine into a single 4,110-record poscerts.dat on disk and reload.
    PosSigningRecordResetForTesting();
    fs::remove(hold_path);
    {
        FILE* cf = fsbridge::fopen(CertsFile(), "wb");
        BOOST_REQUIRE(cf != nullptr);
        BOOST_REQUIRE_EQUAL(fwrite(first_4096.data(), 1, first_4096.size(), cf), first_4096.size());
        BOOST_REQUIRE_EQUAL(fwrite(extra_14.data(), 1, extra_14.size(), cf), extra_14.size());
        fclose(cf);
    }

    BOOST_REQUIRE(PosSigningRecordLoad(GENESIS, error));
    // Startup MUST hold signing safely and persist poscerts.hold.
    BOOST_CHECK(PosSigningCertsWriteFailedForTesting());
    BOOST_CHECK(fs::exists(hold_path));
    BOOST_CHECK_EQUAL(fs::file_size(CertsFile()), first_4096.size());
    {
        const PosSignCheck chk = PosSigningCheckNow(Anchored(PosSignKind::SHARE, 520, 0x80, 0xe0, 3014), 1000);
        BOOST_CHECK(!chk.ok);
        BOOST_CHECK_EQUAL(chk.why, POS_SIGNING_RECORD_WRITE_ERROR);
    }

    // Advancing past record #4,097 (anchor 3001) but NOT past record #4,110 (anchor 3014)
    // MUST keep the capacity hold active!
    PosSigningPruneCertsWindow(/*tip_height=*/700, /*tip_anchor_height=*/3001 + POS_SIGNING_RECORD_WINDOW + 1);
    PosSigningFlushCertsForTesting();
    BOOST_CHECK(PosSigningCertsWriteFailedForTesting());

    // Advancing past the max skipped overflow record (anchor 3014 + window) MUST recover cleanly!
    PosSigningPruneCertsWindow(/*tip_height=*/800, /*tip_anchor_height=*/3014 + POS_SIGNING_RECORD_WINDOW + 1);
    PosSigningFlushCertsForTesting();
    BOOST_CHECK(!PosSigningCertsWriteFailedForTesting());
    BOOST_CHECK(!fs::exists(hold_path));
    BOOST_CHECK(PosSigningCheckNow(Anchored(PosSignKind::SHARE, 801, 0x81, 0xe1, 3014 + POS_SIGNING_RECORD_WINDOW + 1), 1000).ok);

    // Clean up any backup file created by startup capacity overflow.
    const std::string prefix = fs::PathToString(CertsFile()) + ".unreadable-";
    for (const auto& entry : fs::directory_iterator(gArgs.GetDataDirNet())) {
        if (fs::PathToString(entry.path()).rfind(prefix, 0) == 0) {
            std::error_code ec;
            fs::remove(entry.path(), ec);
        }
    }
    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(hold_path);
}

BOOST_AUTO_TEST_CASE(certs_damaged_hold_window_release_is_anchor_aware)
{
    AnchoredChain anchored;
    std::string error;
    const fs::path hold_path = gArgs.GetDataDirNet() / "poscerts.hold";

    // 1. Anchored chain with known floor_anchor_height = 3000:
    // advancing 145 Sequentia blocks on the SAME Bitcoin anchor MUST NOT clear the hold;
    // advancing 145 Bitcoin anchor blocks MUST clear it.
    {
        Fresh();
        Certify(0x41, 400, 0xc1, 3000, PosCertRoute::CERTIFICATE);
        Certify(0x42, 401, 0xc2, 3001, PosCertRoute::CERTIFICATE);
        PosSigningFlushCertsForTesting();
        PosSigningRecordResetForTesting();

        {
            FILE* cf = fsbridge::fopen(CertsFile(), "r+b");
            BOOST_REQUIRE(cf != nullptr);
            BOOST_REQUIRE_EQUAL(fseek(cf, -1, SEEK_END), 0);
            const int last_byte = fgetc(cf);
            BOOST_REQUIRE_EQUAL(fseek(cf, -1, SEEK_END), 0);
            fputc(last_byte ^ 0x01, cf);
            fclose(cf);
        }

        BOOST_REQUIRE(PosSigningRecordLoad(GENESIS, error));
        const PosSigningDamagedHold chold = PosSigningGetCertsDamagedHold();
        BOOST_REQUIRE(chold.active);
        BOOST_CHECK_EQUAL(chold.floor, 400);
        BOOST_CHECK_EQUAL(chold.floor_anchor_height, 3000);

        // Advance 145 Sequentia blocks with the SAME Bitcoin anchor (3000): MUST stay active!
        PosSigningNoteTipConnected(400 + (int)POS_SIGNING_RECORD_WINDOW + 1, Hash32(0xaa), /*anchor_height=*/3000);
        PosSigningPruneCertsWindow(400 + (int)POS_SIGNING_RECORD_WINDOW + 1, /*tip_anchor_height=*/3000);
        Certify(0xab, 400 + (int)POS_SIGNING_RECORD_WINDOW + 2, 0xc1, 3000, PosCertRoute::CONNECTED);
        BOOST_CHECK(PosSigningGetCertsDamagedHold().active);

        // Exact boundary (3000 + 144 = 3144): MUST stay active!
        PosSigningPruneCertsWindow(600, 3000 + POS_SIGNING_RECORD_WINDOW);
        BOOST_CHECK(PosSigningGetCertsDamagedHold().active);

        // Advance 145 Bitcoin anchor blocks (3000 + 145 = 3145): MUST clear!
        PosSigningPruneCertsWindow(601, 3000 + POS_SIGNING_RECORD_WINDOW + 1);
        PosSigningFlushCertsForTesting();
        BOOST_CHECK(!PosSigningGetCertsDamagedHold().active);
        BOOST_CHECK(!fs::exists(hold_path));
        if (!chold.copy.empty()) fs::remove(fs::PathFromString(chold.copy));
    }

    // 2. Anchored chain with unknown floor_anchor_height (-1):
    // neither Sequentia-height nor anchor-height advance may prematurely clear the hold.
    {
        Fresh();
        Certify(0x61, 100, 0xc1, 3000, PosCertRoute::CERTIFICATE);
        PosSigningFlushCertsForTesting();
        PosSigningRecordResetForTesting();

        // Corrupt frame 0 so valid_certs is empty and floor_anchor_height remains -1.
        {
            FILE* cf = fsbridge::fopen(CertsFile(), "r+b");
            BOOST_REQUIRE(cf != nullptr);
            BOOST_REQUIRE_EQUAL(fseek(cf, -1, SEEK_END), 0);
            const int last_byte = fgetc(cf);
            BOOST_REQUIRE_EQUAL(fseek(cf, -1, SEEK_END), 0);
            fputc(last_byte ^ 0x01, cf);
            fclose(cf);
        }

        BOOST_REQUIRE(PosSigningRecordLoad(GENESIS, error));
        const PosSigningDamagedHold chold = PosSigningGetCertsDamagedHold();
        BOOST_REQUIRE(chold.active);
        BOOST_CHECK_EQUAL(chold.floor_anchor_height, -1);

        PosSigningPruneCertsWindow(500, 5000);
        BOOST_CHECK(PosSigningGetCertsDamagedHold().active);
        if (!chold.copy.empty()) fs::remove(fs::PathFromString(chold.copy));
    }

    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(hold_path);
}

BOOST_AUTO_TEST_CASE(in_window_cert_persists_during_capacity_hold_before_recovery)
{
    std::string error;
    const auto hash_for_idx = [](uint32_t idx, unsigned char tag) {
        uint256 h;
        h.begin()[0] = (unsigned char)(idx & 0xff);
        h.begin()[1] = (unsigned char)((idx >> 8) & 0xff);
        h.begin()[2] = (unsigned char)((idx >> 16) & 0xff);
        h.begin()[3] = tag;
        return h;
    };

    Fresh();
    PosSigningPruneCertsWindow(/*tip_height=*/1000, /*tip_anchor_height=*/0);

    for (uint32_t i = 0; i < 4000; ++i) {
        PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(i, 0xe1), 900, uint256(), 0, uint256()},
                                  PosCertRoute::CERTIFICATE);
    }
    for (uint32_t i = 4000; i < POS_MAX_PERSISTED_CERTS; ++i) {
        PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(i, 0xe1), 1000, uint256(), 0, uint256()},
                                  PosCertRoute::CERTIFICATE);
    }
    PosSigningFlushCertsForTesting();
    BOOST_REQUIRE(!PosSigningCertsWriteFailedForTesting());

    // Cert C triggers capacity overflow at height 1,000.
    const uint256 cert_c = hash_for_idx(9001, 0xe1);
    PosSigningNoteCertificate(PosCertifiedBlock{cert_c, 1000, uint256(), 0, uint256()},
                              PosCertRoute::CERTIFICATE);
    PosSigningFlushPendingHold();
    BOOST_REQUIRE(PosSigningCertsWriteFailedForTesting());
    BOOST_REQUIRE(fs::exists(gArgs.GetDataDirNet() / "poscerts.hold"));

    // Prune height-900 certs so g_cert_records drops below 4,096 while capacity hold remains active.
    PosSigningPruneCertsWindow(/*tip_height=*/1050, /*tip_anchor_height=*/0);
    BOOST_REQUIRE(PosSigningCertsWriteFailedForTesting());

    // Admit cert D at height 1,100 while capacity hold is active and wait for persistence flush.
    const uint256 cert_d = hash_for_idx(9002, 0xe2);
    PosSigningNoteCertificate(PosCertifiedBlock{cert_d, 1100, uint256(), 0, uint256()},
                              PosCertRoute::CERTIFICATE);
    PosSigningFlushCertsForTesting();
    BOOST_CHECK(PosSigningCertsWriteFailedForTesting());
    BOOST_CHECK(PosSigningIsCertPersistedForTesting(cert_d));

    // Simulate crash/restart BEFORE the capacity hold clears.
    BOOST_REQUIRE(Reload(error));
    BOOST_CHECK(PosSigningCertsWriteFailedForTesting());
    BOOST_CHECK(PosSigningIsCertPersistedForTesting(cert_d));

    // Advance window past overflow height 1,000 while cert D at 1,100 stays in window.
    PosSigningPruneCertsWindow(/*tip_height=*/1000 + (int)POS_SIGNING_RECORD_WINDOW + 1, /*tip_anchor_height=*/0);
    PosSigningFlushCertsForTesting();
    BOOST_CHECK(!PosSigningCertsWriteFailedForTesting());
    BOOST_CHECK(!fs::exists(gArgs.GetDataDirNet() / "poscerts.hold"));
    BOOST_CHECK(PosSigningIsCertPersistedForTesting(cert_d));

    // Cert D loaded from disk MUST block rival signing at height 1,100.
    const PosSignCheck rival_chk = PosSigningCheckNow(Entry(PosSignKind::SHARE, 1100, 0x55, 0), 1000);
    BOOST_CHECK(!rival_chk.ok);
    BOOST_CHECK_EQUAL(rival_chk.bound, cert_d);

    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(gArgs.GetDataDirNet() / "poscerts.hold");
}

BOOST_AUTO_TEST_CASE(recovery_rewrite_never_deletes_hold_on_mid_rewrite_overflow)
{
    const fs::path hold_path = gArgs.GetDataDirNet() / "poscerts.hold";
    const auto hash_for_idx = [](uint32_t idx, unsigned char tag) {
        uint256 h;
        h.begin()[0] = (unsigned char)(idx & 0xff);
        h.begin()[1] = (unsigned char)((idx >> 8) & 0xff);
        h.begin()[2] = (unsigned char)((idx >> 16) & 0xff);
        h.begin()[3] = tag;
        return h;
    };

    // Subcase A: A new capacity overflow arrives mid-rewrite during capacity recovery.
    {
        Fresh();
        PosSigningPruneCertsWindow(/*tip_height=*/1000, /*tip_anchor_height=*/0);
        // 1 cert at height 900 + 4,095 certs at height 1,000 = 4,096 in-window records.
        PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(0, 0xf1), 900, uint256(), 0, uint256()},
                                  PosCertRoute::CERTIFICATE);
        for (uint32_t i = 1; i < POS_MAX_PERSISTED_CERTS; ++i) {
            PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(i, 0xf1), 1000, uint256(), 0, uint256()},
                                      PosCertRoute::CERTIFICATE);
        }
        PosSigningFlushCertsForTesting();
        BOOST_REQUIRE(!PosSigningCertsWriteFailedForTesting());

        // Overflow at height 950 activates capacity hold.
        PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(9001, 0xf1), 950, uint256(), 0, uint256()},
                                  PosCertRoute::CERTIFICATE);
        PosSigningFlushPendingHold();
        BOOST_REQUIRE(fs::exists(hold_path));
        BOOST_REQUIRE(PosSigningCertsWriteFailedForTesting());

        // Inject a new capacity overflow mid-rewrite, then fail any subsequent hold write
        // so any premature RemoveHoldFileIo leaves poscerts.hold visibly missing.
        std::atomic<int> hook_calls{0};
        PosSigningSetCertSyncHookForTesting([&](FILE*) {
            const int call = ++hook_calls;
            if (call == 1) {
                // Fills back to 4,096 and triggers a fresh overflow at height 1,050.
                PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(9002, 0xf2), 1050, uint256(), 0, uint256()},
                                          PosCertRoute::CERTIFICATE);
                PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(9003, 0xf2), 1050, uint256(), 0, uint256()},
                                          PosCertRoute::CERTIFICATE);
                return true;
            }
            return false;
        });

        // Advance past overflow height 950 (prunes height-900 cert and schedules recovery rewrite + hold removal).
        PosSigningPruneCertsWindow(/*tip_height=*/950 + (int)POS_SIGNING_RECORD_WINDOW + 1, /*tip_anchor_height=*/0);
        PosSigningFlushCertsForTesting();

        BOOST_CHECK_GE(hook_calls.load(), 1);
        BOOST_CHECK(fs::exists(hold_path));
        BOOST_CHECK(PosSigningCertsWriteFailedForTesting());
        PosSigningSetCertSyncHookForTesting(nullptr);
    }

    // Subcase B: A new in-window cert arrives mid-rewrite during capacity recovery.
    {
        Fresh();
        PosSigningPruneCertsWindow(/*tip_height=*/1000, /*tip_anchor_height=*/0);
        PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(0, 0xf3), 900, uint256(), 0, uint256()},
                                  PosCertRoute::CERTIFICATE);
        for (uint32_t i = 1; i < POS_MAX_PERSISTED_CERTS; ++i) {
            PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(i, 0xf3), 1000, uint256(), 0, uint256()},
                                      PosCertRoute::CERTIFICATE);
        }
        PosSigningFlushCertsForTesting();

        PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(9001, 0xf3), 950, uint256(), 0, uint256()},
                                  PosCertRoute::CERTIFICATE);
        PosSigningFlushPendingHold();
        BOOST_REQUIRE(fs::exists(hold_path));

        const uint256 cert_e = hash_for_idx(9004, 0xf4);
        std::atomic<int> hook_calls{0};
        PosSigningSetCertSyncHookForTesting([&](FILE*) {
            const int call = ++hook_calls;
            if (call == 1) {
                PosSigningNoteCertificate(PosCertifiedBlock{cert_e, 1050, uint256(), 0, uint256()},
                                          PosCertRoute::CERTIFICATE);
                return true;
            }
            return false;
        });

        PosSigningPruneCertsWindow(/*tip_height=*/950 + (int)POS_SIGNING_RECORD_WINDOW + 1, /*tip_anchor_height=*/0);
        PosSigningFlushCertsForTesting();

        // While cert_e is not yet persisted, poscerts.hold MUST NOT be deleted.
        BOOST_CHECK(fs::exists(hold_path));
        BOOST_CHECK(!PosSigningIsCertPersistedForTesting(cert_e));

        // Once disk writes succeed again, cert_e commits and THEN poscerts.hold is removed.
        PosSigningSetCertSyncHookForTesting(nullptr);
        PosSigningFlushCertsForTesting();
        BOOST_CHECK(PosSigningIsCertPersistedForTesting(cert_e));
        BOOST_CHECK(!fs::exists(hold_path));
        BOOST_CHECK(!PosSigningCertsWriteFailedForTesting());
    }

    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(hold_path);
}

BOOST_AUTO_TEST_CASE(flush_pending_hold_waits_for_target_seq_and_skips_redundant_writes)
{
    AnchoredChain anchored;
    const fs::path hold_path = gArgs.GetDataDirNet() / "poscerts.hold";
    const auto hash_for_idx = [](uint32_t idx) {
        uint256 h;
        h.begin()[0] = (unsigned char)(idx & 0xff);
        h.begin()[1] = (unsigned char)((idx >> 8) & 0xff);
        h.begin()[2] = (unsigned char)((idx >> 16) & 0xff);
        h.begin()[3] = 0xd8;
        return h;
    };

    Fresh();
    PosSigningPruneCertsWindow(/*tip_height=*/500, /*tip_anchor_height=*/5000);
    for (uint32_t i = 0; i < POS_MAX_PERSISTED_CERTS; ++i) {
        PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(i), 500, uint256(), 5000, Hash32(0xc2)},
                                  PosCertRoute::CERTIFICATE);
    }
    PosSigningFlushCertsForTesting();
    BOOST_REQUIRE(!fs::exists(hold_path));

    // Part A: Redundant overflows with identical or lower watermarks MUST NOT trigger hold writes.
    std::atomic<int> hold_syncs{0};
    PosSigningSetCertSyncHookForTesting([&](FILE*) {
        ++hold_syncs;
        return true;
    });

    PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(9001), 501, uint256(), 5000, Hash32(0xc2)},
                              PosCertRoute::CERTIFICATE);
    BOOST_CHECK(PosSigningFlushPendingHold());
    BOOST_CHECK_EQUAL(hold_syncs.load(), 1);

    PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(9002), 501, uint256(), 5000, Hash32(0xc2)},
                              PosCertRoute::CERTIFICATE);
    BOOST_CHECK(PosSigningFlushPendingHold());
    PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(9003), 500, uint256(), 5000, Hash32(0xc2)},
                              PosCertRoute::CERTIFICATE);
    BOOST_CHECK(PosSigningFlushPendingHold());
    BOOST_CHECK_EQUAL(hold_syncs.load(), 1);

    // A strictly higher watermark MUST trigger a new hold write.
    PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(9004), 502, uint256(), 5000, Hash32(0xc2)},
                              PosCertRoute::CERTIFICATE);
    BOOST_CHECK(PosSigningFlushPendingHold());
    BOOST_CHECK_EQUAL(hold_syncs.load(), 2);

    // Part B: An older failed attempt (failed_seq < target) MUST NOT wake a newer flush prematurely.
    std::mutex mu;
    std::condition_variable cv;
    bool attempt1_entered = false;
    bool release_attempt1 = false;
    std::atomic<int> attempt_num{0};
    std::atomic<bool> attempt2_done{false};

    PosSigningSetCertSyncHookForTesting([&](FILE*) {
        const int n = ++attempt_num;
        if (n == 1) {
            std::unique_lock<std::mutex> lk(mu);
            attempt1_entered = true;
            cv.notify_all();
            cv.wait(lk, [&] { return release_attempt1; });
            return false; // older attempt fails
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(60));
        attempt2_done.store(true);
        return true; // newer attempt succeeds
    });

    // Trigger attempt 1 (watermark height 503).
    PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(9005), 503, uint256(), 5000, Hash32(0xc2)},
                              PosCertRoute::CERTIFICATE);
    {
        std::unique_lock<std::mutex> lk(mu);
        BOOST_REQUIRE(cv.wait_for(lk, std::chrono::seconds(2), [&] { return attempt1_entered; }));
    }

    // While attempt 1 is in flight, advance the watermark to height 504 (seq = target > seq_1).
    PosSigningNoteCertificate(PosCertifiedBlock{hash_for_idx(9006), 504, uint256(), 5000, Hash32(0xc2)},
                              PosCertRoute::CERTIFICATE);

    std::atomic<bool> waiter_done{false};
    std::atomic<bool> waiter_ok{false};
    std::thread waiter([&] {
        waiter_ok.store(PosSigningFlushPendingHold());
        waiter_done.store(true);
    });
    std::this_thread::sleep_for(std::chrono::milliseconds(30));

    // Let attempt 1 fail now; waiter MUST remain blocked until attempt 2 finishes!
    {
        std::lock_guard<std::mutex> lk(mu);
        release_attempt1 = true;
    }
    cv.notify_all();

    waiter.join();
    BOOST_CHECK(waiter_done.load());
    BOOST_CHECK(waiter_ok.load());
    BOOST_CHECK(attempt2_done.load());
    PosSigningSetCertSyncHookForTesting(nullptr);

    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(hold_path);
}

BOOST_AUTO_TEST_CASE(certs_damaged_unknown_anchor_survives_startup_tip)
{
    AnchoredChain anchored;
    std::string error;
    const fs::path hold_path = gArgs.GetDataDirNet() / "poscerts.hold";

    // Subcase A: Completely unreadable poscerts.dat (unknown floor_anchor_height == -1)
    // MUST stay -1 across PosSigningNoteStartupTip and across reload with newly admitted certs.
    {
        Fresh();
        Certify(0x71, 100, 0xc1, 3000, PosCertRoute::CERTIFICATE);
        PosSigningFlushCertsForTesting();
        PosSigningRecordResetForTesting();

        {
            FILE* cf = fsbridge::fopen(CertsFile(), "r+b");
            BOOST_REQUIRE(cf != nullptr);
            BOOST_REQUIRE_EQUAL(fseek(cf, -1, SEEK_END), 0);
            const int last_byte = fgetc(cf);
            BOOST_REQUIRE_EQUAL(fseek(cf, -1, SEEK_END), 0);
            fputc(last_byte ^ 0x01, cf);
            fclose(cf);
        }

        BOOST_REQUIRE(PosSigningRecordLoad(GENESIS, error));
        const std::string backup_copy = PosSigningGetCertsDamagedHold().copy;
        BOOST_REQUIRE(PosSigningGetCertsDamagedHold().active);
        BOOST_REQUIRE_EQUAL(PosSigningGetCertsDamagedHold().floor_anchor_height, -1);

        PosSigningNoteStartupTip(/*tip_height=*/200, /*tip_anchor_height=*/3000);
        PosSigningFlushCertsForTesting();
        BOOST_CHECK_EQUAL(PosSigningGetCertsDamagedHold().floor, 200);
        BOOST_CHECK_EQUAL(PosSigningGetCertsDamagedHold().floor_anchor_height, -1);

        // Advancing window far beyond 3000 MUST NOT clear the hold when anchor floor is unknown.
        PosSigningPruneCertsWindow(500, 5000);
        BOOST_CHECK(PosSigningGetCertsDamagedHold().active);

        // Admitting a new cert and reloading MUST still preserve floor_anchor_height == -1.
        Certify(0x72, 205, 0xc2, 3010, PosCertRoute::CERTIFICATE);
        PosSigningFlushCertsForTesting();
        BOOST_REQUIRE(Reload(error));
        BOOST_CHECK(PosSigningGetCertsDamagedHold().active);
        BOOST_CHECK_EQUAL(PosSigningGetCertsDamagedHold().floor_anchor_height, -1);
        PosSigningNoteStartupTip(/*tip_height=*/210, /*tip_anchor_height=*/3010);
        BOOST_CHECK_EQUAL(PosSigningGetCertsDamagedHold().floor_anchor_height, -1);
        PosSigningPruneCertsWindow(500, 5000);
        BOOST_CHECK(PosSigningGetCertsDamagedHold().active);

        if (!backup_copy.empty()) fs::remove(fs::PathFromString(backup_copy));
    }

    // Subcase B: Damaged poscerts.dat WITH a valid prefix carrying known anchor 3000
    // raises floor_anchor_height on PosSigningNoteStartupTip and releases past window.
    {
        Fresh();
        Certify(0x81, 400, 0xc1, 3000, PosCertRoute::CERTIFICATE);
        Certify(0x82, 401, 0xc2, 3001, PosCertRoute::CERTIFICATE);
        PosSigningFlushCertsForTesting();
        PosSigningRecordResetForTesting();

        {
            FILE* cf = fsbridge::fopen(CertsFile(), "r+b");
            BOOST_REQUIRE(cf != nullptr);
            BOOST_REQUIRE_EQUAL(fseek(cf, -1, SEEK_END), 0);
            const int last_byte = fgetc(cf);
            BOOST_REQUIRE_EQUAL(fseek(cf, -1, SEEK_END), 0);
            fputc(last_byte ^ 0x01, cf);
            fclose(cf);
        }

        BOOST_REQUIRE(PosSigningRecordLoad(GENESIS, error));
        const std::string backup_copy = PosSigningGetCertsDamagedHold().copy;
        BOOST_REQUIRE(PosSigningGetCertsDamagedHold().active);
        BOOST_REQUIRE_EQUAL(PosSigningGetCertsDamagedHold().floor_anchor_height, 3000);

        PosSigningNoteStartupTip(/*tip_height=*/450, /*tip_anchor_height=*/3005);
        BOOST_CHECK_EQUAL(PosSigningGetCertsDamagedHold().floor_anchor_height, 3005);

        PosSigningPruneCertsWindow(600, 3005 + POS_SIGNING_RECORD_WINDOW);
        BOOST_CHECK(PosSigningGetCertsDamagedHold().active);
        PosSigningPruneCertsWindow(601, 3005 + POS_SIGNING_RECORD_WINDOW + 1);
        PosSigningFlushCertsForTesting();
        BOOST_CHECK(!PosSigningGetCertsDamagedHold().active);
        BOOST_CHECK(!fs::exists(hold_path));
        if (!backup_copy.empty()) fs::remove(fs::PathFromString(backup_copy));
    }

    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(hold_path);
}

BOOST_AUTO_TEST_CASE(cert_hold_file_uses_hld2_magic)
{
    AnchoredChain anchored;
    std::string error;
    const fs::path hold_path = gArgs.GetDataDirNet() / "poscerts.hold";

    Fresh();
    Certify(0x91, 400, 0xc1, 3000, PosCertRoute::CERTIFICATE);
    PosSigningFlushCertsForTesting();
    PosSigningRecordResetForTesting();

    {
        FILE* cf = fsbridge::fopen(CertsFile(), "r+b");
        BOOST_REQUIRE(cf != nullptr);
        BOOST_REQUIRE_EQUAL(fseek(cf, -1, SEEK_END), 0);
        const int last_byte = fgetc(cf);
        BOOST_REQUIRE_EQUAL(fseek(cf, -1, SEEK_END), 0);
        fputc(last_byte ^ 0x01, cf);
        fclose(cf);
    }

    BOOST_REQUIRE(PosSigningRecordLoad(GENESIS, error));
    const std::string backup_copy = PosSigningGetCertsDamagedHold().copy;
    BOOST_REQUIRE(fs::exists(hold_path));

    unsigned char magic[4] = {0, 0, 0, 0};
    {
        FILE* hf = fsbridge::fopen(hold_path, "rb");
        BOOST_REQUIRE(hf != nullptr);
        BOOST_REQUIRE_EQUAL(fread(magic, 1, 4, hf), 4U);
        fclose(hf);
    }
    BOOST_CHECK_EQUAL(magic[0], 'H');
    BOOST_CHECK_EQUAL(magic[1], 'L');
    BOOST_CHECK_EQUAL(magic[2], 'D');
    BOOST_CHECK_EQUAL(magic[3], '2');

    if (!backup_copy.empty()) fs::remove(fs::PathFromString(backup_copy));
    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(hold_path);
}

BOOST_AUTO_TEST_CASE(sticky_unknown_damaged_hold_anchor_ignores_possigned_anchor_when_zero_certs_parsed)
{
    AnchoredChain anchored;
    std::string error;
    const fs::path hold_path = gArgs.GetDataDirNet() / "poscerts.hold";

    Fresh();
    // Append an anchored entry to possigned.dat (anchor_height = 2500).
    BOOST_REQUIRE(PosSigningRecordAppend(Anchored(PosSignKind::SHARE, 150, 0x33, 0xb3, 2500)));
    // Persist 1 certificate to poscerts.dat (at higher anchor 4000) and corrupt it so 0 anchors parse.
    Certify(0x77, 160, 0xd7, 4000, PosCertRoute::CERTIFICATE);
    PosSigningFlushCertsForTesting();
    PosSigningRecordResetForTesting();

    {
        FILE* cf = fsbridge::fopen(CertsFile(), "r+b");
        BOOST_REQUIRE(cf != nullptr);
        BOOST_REQUIRE_EQUAL(fseek(cf, -1, SEEK_END), 0);
        const int last_byte = fgetc(cf);
        BOOST_REQUIRE_EQUAL(fseek(cf, -1, SEEK_END), 0);
        fputc(last_byte ^ 0x01, cf);
        fclose(cf);
    }

    BOOST_REQUIRE(PosSigningRecordLoad(GENESIS, error));
    const std::string backup_copy = PosSigningGetCertsDamagedHold().copy;
    BOOST_REQUIRE(PosSigningGetCertsDamagedHold().active);
    BOOST_CHECK_EQUAL(PosSigningGetCertsDamagedHold().floor, 150);
    // Must remain -1 (unknown), NOT 2500 from possigned.dat!
    BOOST_CHECK_EQUAL(PosSigningGetCertsDamagedHold().floor_anchor_height, -1);

    PosSigningNoteStartupTip(/*tip_height=*/180, /*tip_anchor_height=*/2600);
    PosSigningFlushCertsForTesting();
    BOOST_CHECK_EQUAL(PosSigningGetCertsDamagedHold().floor_anchor_height, -1);

    // Advancing far beyond 2500 + POS_SIGNING_RECORD_WINDOW (even past 6000) MUST NOT release the hold.
    PosSigningPruneCertsWindow(500, 6000);
    PosSigningNoteTipConnected(501, Hash32(0xfe), 6001);
    BOOST_CHECK_EQUAL(PosSigningGetCertsDamagedHold().floor_anchor_height, -1);
    BOOST_CHECK(PosSigningGetCertsDamagedHold().active);

    // Reloading from disk MUST keep floor_anchor_height == -1 and window release false.
    BOOST_REQUIRE(Reload(error));
    BOOST_CHECK(PosSigningGetCertsDamagedHold().active);
    BOOST_CHECK_EQUAL(PosSigningGetCertsDamagedHold().floor_anchor_height, -1);
    PosSigningPruneCertsWindow(600, 7000);
    BOOST_CHECK(PosSigningGetCertsDamagedHold().active);

    if (!backup_copy.empty()) fs::remove(fs::PathFromString(backup_copy));
    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(hold_path);
}

BOOST_AUTO_TEST_CASE(flush_pending_hold_wakes_within_100ms_slice_on_shutdown_without_notify)
{
    AnchoredChain anchored;
    const fs::path hold_path = gArgs.GetDataDirNet() / "poscerts.hold";
    (void)InitShutdownState();
    AbortShutdown();

    Fresh();

    std::mutex hook_m;
    std::condition_variable hook_cv;
    bool in_hook = false;
    bool release_hook = false;
    PosSigningSetCertSyncHookForTesting([&](FILE*) {
        std::unique_lock<std::mutex> lk(hook_m);
        in_hook = true;
        hook_cv.notify_all();
        hook_cv.wait(lk, [&] { return release_hook; });
        return true;
    });

    // Overflow runtime capacity (> POS_MAX_PERSISTED_CERTS) so a durable hold write is scheduled on pos-cert-io.
    for (size_t i = 0; i <= POS_MAX_PERSISTED_CERTS; ++i) {
        uint256 bh;
        bh.begin()[0] = (uint8_t)(i & 0xff);
        bh.begin()[1] = (uint8_t)((i >> 8) & 0xff);
        bh.begin()[2] = 0xa5;
        PosSigningNoteCertificate(
            PosCertifiedBlock{bh, 100 + (int)i, uint256(), 3000 + (uint32_t)i, Hash32(0xc1)},
            PosCertRoute::CERTIFICATE);
    }

    {
        std::unique_lock<std::mutex> lk(hook_m);
        BOOST_REQUIRE(hook_cv.wait_for(lk, std::chrono::seconds(5), [&] { return in_hook; }));
    }

    std::atomic<bool> waiter_started{false};
    std::atomic<bool> waiter_done{false};
    std::atomic<bool> flush_ret{true};
    std::thread waiter([&] {
        waiter_started.store(true);
        flush_ret.store(PosSigningFlushPendingHold());
        waiter_done.store(true);
    });

    while (!waiter_started.load()) {
        std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
    std::this_thread::sleep_for(std::chrono::milliseconds(20));
    BOOST_CHECK(!waiter_done.load());

    const auto t0 = std::chrono::steady_clock::now();
    // Request shutdown WITHOUT notifying g_cert_flush_cv: the 100 ms wait_for slice must wake waiter promptly.
    StartShutdown();
    waiter.join();
    const auto elapsed_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0).count();

    BOOST_CHECK(waiter_done.load());
    BOOST_CHECK(!flush_ret.load());
    BOOST_CHECK_LT(elapsed_ms, 500);

    AbortShutdown();
    {
        std::lock_guard<std::mutex> lk(hook_m);
        release_hook = true;
    }
    hook_cv.notify_all();
    PosSigningSetCertSyncHookForTesting(nullptr);
    PosSigningFlushCertsForTesting();

    PosSigningRecordResetForTesting();
    fs::remove(RecordFile());
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors");
    fs::remove(gArgs.GetDataDirNet() / "possigned.floors.new");
    fs::remove(CertsFile());
    fs::remove(hold_path);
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

BOOST_AUTO_TEST_CASE(round_entries_survive_certification_index_flush_compaction_and_high_round_prunes_past_window)
{
    AnchoredChain anchored;
    Fresh();
    std::string error;
    const int64_t round_ms = PosSigningRoundMs();

    // Append legacy SHARE entries at heights 100..107 that will become certified & droppable so
    // PosSigningRecordIndexWritten exceeds 2 * g_dropped_bytes > g_file_bytes and forces RewriteLocked compaction!
    for (int i = 0; i < 8; ++i) {
        BOOST_REQUIRE(PosSigningRecordAppend(Anchored(PosSignKind::SHARE, 100 + i, (uint8_t)(0x10 + i), 0xa0, 500)));
        Certify((uint8_t)(0x10 + i), 100 + i, 0xa0, 500, PosCertRoute::CONNECTED);
    }

    // Record round-bound votes + a withheld mark at height 160 on parent 0x51, block 0x61, anchor 510 (0xa1).
    const PosSigningEntry pv2 = RoundVote(PosSignKind::PREVOTE, 160, 0x51, 0x61, 0xa1, 510, 2);
    const PosSigningEntry pc4 = RoundVote(PosSignKind::PRECOMMIT, 160, 0x51, 0x61, 0xa1, 510, 4);
    const PosSigningEntry pv5_withheld = RoundVote(PosSignKind::PREVOTE, 160, 0x51, 0x61, 0xa1, 510, 5);
    BOOST_REQUIRE(PosSigningRecordAppend(pv2));
    BOOST_REQUIRE(PosSigningRecordAppend(pc4));
    BOOST_REQUIRE(PosSigningRecordAppend(pv5_withheld));
    BOOST_REQUIRE(PosSigningRecordWithheld(pv5_withheld));

    // Certify block 0x61, flush poscerts.dat, and run PosSigningRecordIndexWritten (triggering forced compaction!).
    Certify(0x61, 160, 0xa1, 510, PosCertRoute::CONNECTED, Hash32(0x51));
    PosSigningFlushCertsForTesting();
    BOOST_REQUIRE(PosSigningIsCertPersistedForTesting(Hash32(0x61)));
    PosSigningRecordIndexWritten(/*tip_height=*/160, /*tip_anchor_height=*/510, [](const uint256&) { return true; });

    // Confirm legacy height 100..107 SHARE entries were dropped and compacted out of possigned.dat,
    // while ALL height-160 round entries + withheld mark survived compaction!
    auto check_round_durability = [&]() {
        for (const PosSigningEntry& e : PosSigningRecordEntries()) {
            BOOST_CHECK(e.height >= 160);
        }
        BOOST_CHECK(PosSigningRoundRecorded((uint8_t)PosSignKind::PREVOTE, CPubKey(), 160, Hash32(0x51), 2));
        BOOST_CHECK(PosSigningRoundRecorded((uint8_t)PosSignKind::PRECOMMIT, CPubKey(), 160, Hash32(0x51), 4));
        BOOST_CHECK(PosSigningRoundRecorded((uint8_t)PosSignKind::PREVOTE, CPubKey(), 160, Hash32(0x51), 5));
        BOOST_CHECK(PosSigningRoundWithheld((uint8_t)PosSignKind::PREVOTE, CPubKey(), 160, Hash32(0x51), 5, Hash32(0x61)));

        const PosLockState lock_st = PosSigningRoundLockState(CPubKey(), 160, Hash32(0x51));
        BOOST_REQUIRE_EQUAL(lock_st.precommits.size(), 1u);
        BOOST_CHECK(lock_st.precommits[0].block == Hash32(0x61));
        BOOST_CHECK_EQUAL(lock_st.precommits[0].round, 4u);

        const std::optional<uint32_t> hr = PosSigningHighestRound(160, Hash32(0x51));
        BOOST_REQUIRE(hr.has_value());
        BOOST_CHECK_EQUAL(*hr, 5u);

        // Parent change at height 160 to sibling parent 0x62: second-arm lookup MUST still report signed block 0x61!
        const std::optional<PosBoundBlock> arm = PosSigningRoundArmBound(160, Hash32(0x62), 510, Hash32(0xa1), 10000 + 2 * round_ms);
        BOOST_REQUIRE(arm.has_value());
        BOOST_CHECK(arm->hash == Hash32(0x61));
    };

    check_round_durability();
    BOOST_REQUIRE(Reload(error));
    check_round_durability();

    // Now append a fresh round vote at height 310 (anchor 510 + POS_SIGNING_RECORD_WINDOW + 1) and advance
    // the window past height 160's anchor 510: obsolete g_high_round[(160, 0x51)] MUST be pruned while
    // in-window (310, 0x99) stays intact!
    const uint32_t far_anchor = 510 + POS_SIGNING_RECORD_WINDOW + 1;
    BOOST_REQUIRE(PosSigningRecordAppend(RoundVote(PosSignKind::PREVOTE, 310, 0x99, 0x9a, 0xa9, far_anchor, 7)));
    PosSigningRecordIndexWritten(/*tip_height=*/310, /*tip_anchor_height=*/far_anchor, [](const uint256&) { return false; });

    BOOST_CHECK(!PosSigningHighestRound(160, Hash32(0x51)).has_value());
    BOOST_CHECK(!PosSigningRoundRecorded((uint8_t)PosSignKind::PRECOMMIT, CPubKey(), 160, Hash32(0x51), 4));
    const std::optional<uint32_t> fresh_hr = PosSigningHighestRound(310, Hash32(0x99));
    BOOST_REQUIRE(fresh_hr.has_value());
    BOOST_CHECK_EQUAL(*fresh_hr, 7u);
}

BOOST_AUTO_TEST_CASE(damaged_v2_round_floor_survives_two_reloads_hold_release_compaction_and_anchored_rollback)
{
    AnchoredChain anchored;
    Fresh();
    std::string error;

    // Seed certified legacy entries at heights 100..107 so compaction (RewriteLocked) triggers on index flush.
    for (int i = 0; i < 8; ++i) {
        BOOST_REQUIRE(PosSigningRecordAppend(Anchored(PosSignKind::SHARE, 100 + i, (uint8_t)(0x20 + i), 0xa0, 500)));
    }

    // Record an undamaged round-2 prevote followed by a round-9 precommit at (height=150, parent=0x51, anchor=510),
    // then corrupt a byte inside the precommit's V2 body so its V2 header checksum remains trustworthy while its body fails!
    BOOST_REQUIRE(PosSigningRecordAppend(RoundVote(PosSignKind::PREVOTE, 150, 0x51, 0x61, 0xa1, 510, 2)));
    BOOST_REQUIRE(PosSigningRecordAppend(RoundVote(PosSignKind::PRECOMMIT, 150, 0x51, 0x62, 0xa1, 510, 9)));
    FlipByteFromEnd(12);

    // 1. First reload: discovers damaged V2 tail, extracts trusted (150, 0x51, round=9), activates damaged hold, rewrites file.
    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    BOOST_REQUIRE(PosSigningGetDamagedHold().active);
    BOOST_REQUIRE(PosSigningHighestRound(150, Hash32(0x51)).has_value());
    BOOST_CHECK_EQUAL(*PosSigningHighestRound(150, Hash32(0x51)), 9u);

    // 2. Second successive reload: trusted (150, 0x51, round=9) floor MUST survive durably across subsequent restarts!
    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    BOOST_REQUIRE(PosSigningGetDamagedHold().active);
    BOOST_REQUIRE(PosSigningHighestRound(150, Hash32(0x51)).has_value());
    BOOST_CHECK_EQUAL(*PosSigningHighestRound(150, Hash32(0x51)), 9u);

    // 3. Release the damaged-entry hold. It covers every height from the lowest in the record's last sector (100) to
    // the mark (150), each decided on its own: asking at 151 frees none of them; here each height's own bound runs out
    // with a peer connected, and the hold ends with the last (the file is rewritten without its stand-ins).
    BOOST_CHECK(!PosSigningCheckNow(RoundVote(PosSignKind::PRECOMMIT, 150, 0x51, 0x63, 0xa1, 510, 10), 10000).ok);
    const PosSigningDamagedHold damaged_hold = PosSigningGetDamagedHold();
    BOOST_CHECK_EQUAL(damaged_hold.floor, 100);
    BOOST_CHECK_EQUAL(damaged_hold.top, 150);
    BOOST_CHECK(PosSigningCheckNow(RoundVote(PosSignKind::PRECOMMIT, 151, 0x61, 0x71, 0xa2, 511, 0), 10000).ok);
    BOOST_CHECK(PosSigningGetDamagedHold().active);
    PosSigningSetNetwork([](const uint256&) {}, []() { return 1; });
    for (int h = damaged_hold.floor; h <= damaged_hold.top; ++h) BOOST_CHECK(HoldRefuses(h, 10000));
    BOOST_CHECK(PosSigningGetDamagedHold().active);
    BOOST_CHECK(!HoldRefuses(150, 10000 + damaged_hold.bound_ms));
    BOOST_CHECK(!PosSigningGetDamagedHold().active);
    PosSigningSetNetwork(nullptr, nullptr);
    BOOST_REQUIRE(PosSigningHighestRound(150, Hash32(0x51)).has_value());
    BOOST_CHECK_EQUAL(*PosSigningHighestRound(150, Hash32(0x51)), 9u);

    // Reload after hold release: hold stays inactive, while round floor 9 remains intact!
    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    BOOST_CHECK(!PosSigningGetDamagedHold().active);
    BOOST_REQUIRE(PosSigningHighestRound(150, Hash32(0x51)).has_value());
    BOOST_CHECK_EQUAL(*PosSigningHighestRound(150, Hash32(0x51)), 9u);

    // 4. Advance > 144 Sequentia blocks (height 150 -> 350, +200 Sequentia blocks) while < 144 Bitcoin blocks
    // (anchor 510 -> 560, +50 Bitcoin blocks) and force compaction via certified heights 100..107!
    for (int i = 0; i < 8; ++i) {
        Certify((uint8_t)(0x20 + i), 100 + i, 0xa0, 500, PosCertRoute::CONNECTED);
    }
    PosSigningFlushCertsForTesting();
    const uint64_t rewrites_before = PosSigningRecordGetStats().rewrites;
    PosSigningRecordIndexWritten(/*tip_height=*/350, /*tip_anchor_height=*/560, [](const uint256&) { return true; });
    BOOST_CHECK_GT(PosSigningRecordGetStats().rewrites, rewrites_before);

    BOOST_REQUIRE(PosSigningHighestRound(150, Hash32(0x51)).has_value());
    BOOST_CHECK_EQUAL(*PosSigningHighestRound(150, Hash32(0x51)), 9u);

    // 5. Rollback to height 149 (reopening height 150 on parent 0x51) + reload: floor 9 MUST still hold!
    PosSigningRecordIndexWritten(/*tip_height=*/149, /*tip_anchor_height=*/509, [](const uint256&) { return false; });
    BOOST_REQUIRE(PosSigningHighestRound(150, Hash32(0x51)).has_value());
    BOOST_CHECK_EQUAL(*PosSigningHighestRound(150, Hash32(0x51)), 9u);

    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    BOOST_REQUIRE(PosSigningHighestRound(150, Hash32(0x51)).has_value());
    BOOST_CHECK_EQUAL(*PosSigningHighestRound(150, Hash32(0x51)), 9u);

    // Cleanup unreadable backup copies created in datadir.
    for (const auto& entry : fs::directory_iterator(gArgs.GetDataDirNet())) {
        if (fs::PathToString(entry.path().filename()).rfind("possigned.dat.unreadable-", 0) == 0) {
            fs::remove(entry.path());
        }
    }
}

BOOST_AUTO_TEST_CASE(recovered_round_floors_shared_size_cap_enforced_on_write_and_read)
{
    AnchoredChain anchored;
    Fresh();
    std::string error;

    struct FloorRec {
        int32_t height;
        uint256 parent;
        uint32_t round;
        int32_t anchor_height;
    };

    const fs::path floors_path = gArgs.GetDataDirNet() / "possigned.floors";
    auto write_floors_file = [&](const std::vector<FloorRec>& recs) -> size_t {
        CDataStream payload(SER_DISK, CLIENT_VERSION);
        const uint8_t version = 1;
        payload << version << GENESIS;
        WriteCompactSize(payload, recs.size());
        for (const FloorRec& r : recs) {
            payload << r.height << r.parent << r.round << r.anchor_height;
        }
        const uint256 h = Hash(MakeByteSpan(payload));
        uint32_t checksum = 0;
        std::memcpy(&checksum, h.begin(), 4);
        const uint32_t magic = 0x31464753U; // "SGF1"
        CDataStream frame(SER_DISK, CLIENT_VERSION);
        frame << magic << (uint32_t)payload.size();
        frame.write(MakeByteSpan(payload));
        frame << checksum;
        FILE* f = fsbridge::fopen(floors_path, "wb");
        BOOST_REQUIRE(f != nullptr);
        BOOST_REQUIRE_EQUAL(fwrite(frame.data(), 1, frame.size(), f), frame.size());
        fclose(f);
        return payload.size();
    };

    // Ensure possigned.dat exists and is non-empty so PosSigningRecordLoad reads possigned.floors.
    BOOST_REQUIRE(PosSigningRecordAppend(Anchored(PosSignKind::SHARE, 100, 0x20, 0xa0, 500)));

    // 1. Payload > 64 KiB (1,600 entries ~70 KiB) and <= 256 KiB MUST load cleanly.
    std::vector<FloorRec> mid_recs;
    mid_recs.reserve(1600);
    for (int i = 0; i < 1600; ++i) {
        uint256 parent;
        std::memset(parent.begin(), 0, 32);
        std::memcpy(parent.begin(), &i, sizeof(i));
        mid_recs.push_back(FloorRec{200 + i, parent, 5u, -1});
    }
    const size_t mid_bytes = write_floors_file(mid_recs);
    BOOST_REQUIRE_GT(mid_bytes, 64U * 1024U);
    BOOST_REQUIRE_LE(mid_bytes, 256U * 1024U);
    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    BOOST_CHECK_EQUAL(PosSigningHighestRound(200, mid_recs[0].parent).value_or(0), 5u);
    BOOST_CHECK_EQUAL(PosSigningHighestRound(1799, mid_recs.back().parent).value_or(0), 5u);

    // 2. Near-cap valid file (5,957 entries = 262,144 bytes, exactly 256 KiB): loads cleanly, and adding one
    // more damaged V2 floor MUST fail the writer BEFORE overwriting/corrupting the existing valid file on disk!
    std::vector<FloorRec> cap_recs;
    cap_recs.reserve(5957);
    for (int i = 0; i < 5957; ++i) {
        uint256 parent;
        std::memset(parent.begin(), 0, 32);
        std::memcpy(parent.begin(), &i, sizeof(i));
        cap_recs.push_back(FloorRec{500 + i, parent, 3u, -1});
    }
    const size_t cap_bytes = write_floors_file(cap_recs);
    BOOST_REQUIRE_LE(cap_bytes, 256U * 1024U);
    BOOST_REQUIRE_GT(cap_bytes + 44U, 256U * 1024U);
    BOOST_REQUIRE_MESSAGE(Reload(error), error);

    const uintmax_t orig_record_size = fs::file_size(RecordFile());
    const uintmax_t orig_file_size = fs::file_size(floors_path);
    BOOST_REQUIRE(PosSigningRecordAppend(RoundVote(PosSignKind::PRECOMMIT, 9000, 0x77, 0x88, 0xa1, 510, 12)));
    FlipByteFromEnd(12);
    // Reload attempts to persist the 5,958th floor (> 256 KiB): MUST fail cleanly without overwriting possigned.floors!
    BOOST_CHECK(!Reload(error));
    BOOST_CHECK_EQUAL(fs::file_size(floors_path), orig_file_size);

    // Truncate back the damaged tail in possigned.dat and confirm the existing possigned.floors on disk is untouched!
    fs::resize_file(RecordFile(), orig_record_size);
    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    BOOST_CHECK_EQUAL(PosSigningHighestRound(500, cap_recs[0].parent).value_or(0), 3u);

    // 3. Oversized file (> 256 KiB) on disk MUST be rejected cleanly by the reader.
    cap_recs.push_back(FloorRec{9001, Hash32(0x99), 4u, -1});
    const size_t over_bytes = write_floors_file(cap_recs);
    BOOST_REQUIRE_GT(over_bytes, 256U * 1024U);
    BOOST_CHECK(!Reload(error));

    fs::remove(floors_path);
    for (const auto& entry : fs::directory_iterator(gArgs.GetDataDirNet())) {
        if (fs::PathToString(entry.path().filename()).rfind("possigned.dat.unreadable-", 0) == 0) {
            fs::remove(entry.path());
        }
    }
}

// The record's height mark bounds an unreadable end of the record (#421). A
// power loss tears the record's last sector, taking two entries already synced
// and sent (at 42 and 43), and the node restarts with its block index behind
// the record (written every few minutes, where the record is synced at every
// signature). Every height from the lowest the mark gives for that sector to
// its highest is held, each on its own: nothing asked or signed at one height
// frees another. A probe at the highest readable height leaves the heights
// above it held; a signature asked, and made, above the top leaves every
// height below it held, so that a reorganization back to one of them (Bitcoin
// replacing an anchor) finds it held still. A held height leaves only when a
// certificate at it reaches the node, or when its own bound runs out.
BOOST_AUTO_TEST_CASE(no_height_asked_or_signed_frees_another_held_height)
{
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 40, 0x10, 0)));
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 41, 0x11, 0)));
    const uint64_t torn_from = fs::file_size(RecordFile());
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 42, 0x12, 0)));
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 43, 0x13, 0)));
    BOOST_REQUIRE(PosSigningRecordHeightMark());
    BOOST_CHECK_EQUAL(*PosSigningRecordHeightMark(), 43);
    ZeroRecordFrom(torn_from);
    std::string error;
    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    PosSigningDamagedHold hold = PosSigningGetDamagedHold();
    BOOST_REQUIRE(hold.active);
    // The whole record lies in its first sector: the lowest height there is 40.
    BOOST_CHECK_EQUAL(hold.floor, 40);
    BOOST_CHECK_EQUAL(hold.top, 43);
    BOOST_CHECK_EQUAL(hold.height, 40);
    BOOST_CHECK(hold.released.empty());
    for (int h = 40; h <= 43; ++h) BOOST_CHECK(PosSigningSignedAt(h));
    BOOST_CHECK(!PosSigningSignedAt(39));
    BOOST_CHECK(!PosSigningSignedAt(44));
    // The producer's probe at the highest readable height: held, and the
    // heights above it stay held.
    BOOST_CHECK(HoldRefuses(41, 1000));
    for (int h = 42; h <= 43; ++h) {
        BOOST_CHECK(HoldRefuses(h, 1000));
        BOOST_CHECK(PosSigningSignedAt(h));
    }
    // A signature asked above the top is free, and made: nothing below it moves.
    BOOST_CHECK(PosSigningCheckNow(Entry(PosSignKind::SHARE, 44, 0x24, 0), 1000).ok);
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 44, 0x24, 0)));
    BOOST_CHECK_EQUAL(*PosSigningRecordHeightMark(), 44);
    hold = PosSigningGetDamagedHold();
    BOOST_REQUIRE(hold.active);
    BOOST_CHECK(hold.released.empty());
    // Bitcoin replaces the anchor below 41: the member is asked at 41 again,
    // and at the heights above it. Each is held still.
    for (int h = 40; h <= 43; ++h) BOOST_CHECK(HoldRefuses(h, 2000));
    // A restart holds the same range: its stand-ins keep it, though the mark
    // is now 44.
    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    hold = PosSigningGetDamagedHold();
    BOOST_REQUIRE(hold.active);
    BOOST_CHECK_EQUAL(hold.floor, 40);
    BOOST_CHECK_EQUAL(hold.top, 43);
    BOOST_CHECK_EQUAL(*PosSigningRecordHeightMark(), 44);
    BOOST_CHECK((StandIns() == std::vector<std::pair<int, unsigned char>>{{40, 1}, {43, 1}}));
    BOOST_CHECK(!HoldRefuses(44, 1000));
    // A certificate at 42 decides 42 alone.
    Certify(0x32, 42, 0x00, 0, PosCertRoute::CERTIFICATE);
    BOOST_CHECK(!HoldHolds(42));
    BOOST_CHECK(HoldHolds(40) && HoldHolds(41) && HoldHolds(43));
    BOOST_CHECK(HoldRefuses(41, 3000));
    BOOST_CHECK(HoldRefuses(43, 3000));
    // Each bound runs on its own, from the first check at its height with a
    // peer connected: 41's from t0, 43's from t1, 40's from t0 + bound.
    PosSigningSetNetwork([](const uint256&) {}, []() { return 1; });
    const int64_t bound = hold.bound_ms;
    BOOST_REQUIRE_GT(bound, 1);
    const int64_t t0 = 4000;
    const int64_t t1 = t0 + bound / 2;
    BOOST_CHECK(HoldRefuses(41, t0));
    BOOST_CHECK(HoldRefuses(43, t1));
    BOOST_CHECK(HoldRefuses(41, t0 + bound - 1));
    BOOST_CHECK(!HoldRefuses(41, t0 + bound));
    BOOST_CHECK(!HoldHolds(41));
    BOOST_CHECK(HoldRefuses(43, t0 + bound));
    BOOST_CHECK(HoldRefuses(40, t0 + bound));
    BOOST_CHECK(!HoldRefuses(43, t1 + bound));
    BOOST_CHECK(!HoldHolds(43));
    BOOST_CHECK(PosSigningGetDamagedHold().active);
    BOOST_CHECK_EQUAL(PosSigningGetDamagedHold().height, 40);
    BOOST_CHECK(HoldRefuses(40, t1 + bound));
    // The last height decided ends the hold, and the file forgets it once
    // every certificate that decided a height of it is on disk.
    Certify(0x30, 40, 0x00, 0, PosCertRoute::CERTIFICATE);
    BOOST_CHECK(!PosSigningGetDamagedHold().active);
    PosSigningFlushCertsForTesting();
    BOOST_CHECK(PosSigningIsCertPersistedForTesting(Hash32(0x30)));
    BOOST_CHECK(PosSigningIsCertPersistedForTesting(Hash32(0x32)));
    BOOST_CHECK(StandIns().empty());
    PosSigningSetNetwork(nullptr, nullptr);
    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    BOOST_CHECK(!PosSigningGetDamagedHold().active);
    RemoveUnreadableCopies();
}

// Appends are not in height order: after Bitcoin replaces an anchor, the
// member signs again below heights it has signed at. Here it signs at 100,
// then at 96, and a power loss tears the record's last sector, taking the
// entry at 96 while the one at 100 survives. The highest readable height
// (100) bounds nothing below it; the mark does: before the entry at 96 was
// written, the mark was written with the sector it starts in and 96 as the
// lowest height there. 96 is held, with every height up to 100. The filler at
// 50, in sectors before it, widens nothing.
BOOST_AUTO_TEST_CASE(the_unreadable_hold_reaches_below_the_highest_readable_height)
{
    Fresh();
    for (unsigned char t = 0x50; t < 0x53; ++t) BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 50, t, 24)));
    const uint64_t filler_end = fs::file_size(RecordFile());
    // At 100, an entry larger than a sector, so that the sector the next
    // append starts in holds nothing of the filler.
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 100, 0x64, 64)));
    const uint64_t at_96 = fs::file_size(RecordFile());
    const uint64_t sector = (at_96 - 1) / 4096;
    BOOST_REQUIRE_GE(sector * 4096, filler_end);
    MarkSlotSeen m = NewestMarkSlot();
    BOOST_CHECK(m.whole);
    BOOST_CHECK_EQUAL(m.high, 100);
    BOOST_CHECK_EQUAL(m.low, 50); // written before 100, for the sector the filler ends in
    // The reorganization: 96, below every height in the mark's sector... and
    // in another sector: the mark is written first, naming the sector the
    // entry starts in and 96 as its lowest.
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 96, 0x60, 0)));
    m = NewestMarkSlot();
    BOOST_CHECK_EQUAL(m.high, 100);
    BOOST_CHECK_EQUAL(m.low, 96);
    BOOST_CHECK_EQUAL(m.sector, sector);
    // The torn sector: the entry at 96 is lost, the one at 100 survives.
    ZeroRecordFrom(at_96);
    std::string error;
    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    const PosSigningDamagedHold hold = PosSigningGetDamagedHold();
    BOOST_REQUIRE(hold.active);
    BOOST_CHECK_EQUAL(hold.floor, 96);
    BOOST_CHECK_EQUAL(hold.top, 100);
    BOOST_CHECK(!HoldRefuses(50, 1000));
    BOOST_CHECK(!HoldRefuses(95, 1000));
    for (int h = 96; h <= 100; ++h) {
        BOOST_CHECK(HoldRefuses(h, 1000));
        BOOST_CHECK(PosSigningSignedAt(h));
    }
    BOOST_CHECK(!HoldRefuses(101, 1000));
    // The rival of the lost signature at 96, after the restart: held.
    const PosSignCheck rival = PosSigningCheckNow(Entry(PosSignKind::SHARE, 96, 0x61, 0), 1000);
    BOOST_CHECK(!rival.ok);
    BOOST_CHECK(rival.why.find("unreadable entry") != std::string::npos);
    RemoveUnreadableCopies();
}

// Before an entry is written, the newest mark names the sector the append
// starts in, a low at or below every entry with a byte in that sector or after
// it, and a high at or above every entry; it is written (and only then) when
// the one on disk does not already say so: a new sector, a height above its
// high, or one below its low.
BOOST_AUTO_TEST_CASE(the_height_mark_names_the_sector_each_append_starts_in)
{
    Fresh();
    struct Written {
        uint64_t end; //!< where the entry ends in the file
        int height;
    };
    std::vector<Written> written;
    const std::vector<std::pair<int, size_t>> appends{
        {10, 0}, {10, 20}, {11, 0}, {11, 30}, {9, 0}, {12, 10}, {12, 40}, {8, 0}, {12, 0}, {13, 50}, {13, 0}, {7, 2},
        {14, 70}, {14, 0}, {14, 0}, {11, 5}, {15, 0},
    };
    unsigned char tag = 0x20;
    for (const auto& [height, inputs] : appends) {
        const uint64_t before = fs::exists(RecordFile()) ? fs::file_size(RecordFile()) : 0;
        const std::vector<unsigned char> mark_before = fs::exists(MarkFile()) ? FileBytes(MarkFile()) : std::vector<unsigned char>{};
        const MarkSlotSeen old = mark_before.empty() ? MarkSlotSeen{} : NewestMarkSlot();
        BOOST_REQUIRE(PosSigningRecordAppend(Entry(PosSignKind::SHARE, height, tag++, inputs)));
        const uint64_t after = fs::file_size(RecordFile());
        written.push_back({after, height});
        const uint64_t sector = before == 0 ? 0 : (before - 1) / 4096;
        const MarkSlotSeen m = NewestMarkSlot();
        BOOST_REQUIRE(m.whole);
        int lowest = height;
        int highest = height;
        for (const Written& w : written) {
            highest = std::max(highest, w.height);
            if (w.end > sector * 4096) lowest = std::min(lowest, w.height);
        }
        BOOST_CHECK_EQUAL(m.sector, sector);
        BOOST_CHECK_LE(m.low, lowest);
        BOOST_CHECK_GE(m.high, highest);
        // Written only when the one on disk did not cover this append.
        const bool covered = old.whole && old.sector == sector && height >= old.low && height <= old.high;
        BOOST_CHECK_MESSAGE((FileBytes(MarkFile()) == mark_before) == covered,
                            strprintf("append at %d from byte %u: mark %s", height, (unsigned)before,
                                      covered ? "rewritten though it covered the append" : "not written though it did not cover it"));
    }
    BOOST_CHECK_GT(fs::file_size(RecordFile()), 3 * 4096U);
}

// The mark is written before an entry it does not cover, into the slot not
// holding the newest. A write cut short by a power loss damages only that
// slot; the other covers every entry written, and the next write goes into the
// damaged slot again.
BOOST_AUTO_TEST_CASE(the_height_mark_alternates_its_slots_and_survives_a_torn_one)
{
    Fresh();
    BOOST_CHECK(!PosSigningRecordHeightMark());
    BOOST_CHECK(!fs::exists(MarkFile()));
    // The first entry writes the whole file: the first slot holds the mark,
    // the second is not written yet.
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 60, 0x50, 0)));
    std::vector<unsigned char> m = FileBytes(MarkFile());
    BOOST_REQUIRE_EQUAL(m.size(), 8192U);
    MarkSlotSeen s0 = SeeMarkSlot(m, 0);
    MarkSlotSeen s1 = SeeMarkSlot(m, 1);
    BOOST_CHECK(s0.whole);
    BOOST_CHECK_EQUAL(s0.high, 60);
    BOOST_CHECK_EQUAL(s0.low, 60);
    BOOST_CHECK_EQUAL(s0.sector, 0U);
    BOOST_CHECK(!s1.whole);
    // Another entry at that height, or of unknown height, writes nothing.
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::PROPOSAL, 60, 0x51, 0)));
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::PARTIAL, -1, 0x53, 0)));
    BOOST_CHECK(FileBytes(MarkFile()) == m);
    // One below the mark's low goes into the other slot, its low lowered.
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 58, 0x52, 0)));
    m = FileBytes(MarkFile());
    s0 = SeeMarkSlot(m, 0);
    s1 = SeeMarkSlot(m, 1);
    BOOST_CHECK(s0.whole && s0.high == 60 && s0.low == 60);
    BOOST_CHECK(s1.whole && s1.high == 60 && s1.low == 58 && s1.seq == s0.seq + 1);
    // Each greater height goes into the slot not holding the newest.
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 61, 0x54, 0)));
    m = FileBytes(MarkFile());
    s0 = SeeMarkSlot(m, 0);
    s1 = SeeMarkSlot(m, 1);
    BOOST_CHECK(s0.whole && s0.high == 61 && s0.low == 58 && s0.seq == s1.seq + 1);
    BOOST_CHECK(s1.whole && s1.high == 60);
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 62, 0x55, 0)));
    m = FileBytes(MarkFile());
    s0 = SeeMarkSlot(m, 0);
    s1 = SeeMarkSlot(m, 1);
    BOOST_CHECK(s0.whole && s0.high == 61);
    BOOST_CHECK(s1.whole && s1.high == 62 && s1.seq == s0.seq + 1);
    BOOST_CHECK_EQUAL(*PosSigningRecordHeightMark(), 62);

    // A write for 63 cut short in the first slot, before anything at 63
    // reached the record: the second slot holds the mark.
    TearMarkSlot(0);
    std::string error;
    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    BOOST_CHECK(!PosSigningGetDamagedHold().active);
    BOOST_REQUIRE(PosSigningRecordHeightMark());
    BOOST_CHECK_EQUAL(*PosSigningRecordHeightMark(), 62);
    // The next write goes into the damaged slot, never over the newest.
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 63, 0x56, 0)));
    m = FileBytes(MarkFile());
    s0 = SeeMarkSlot(m, 0);
    s1 = SeeMarkSlot(m, 1);
    BOOST_CHECK(s0.whole && s0.high == 63 && s0.seq == s1.seq + 1);
    BOOST_CHECK(s1.whole && s1.high == 62);

    // A write for 64 cut short in the second slot, and the record's last
    // entry (at 63) unreadable: the first slot bounds the hold.
    TearMarkSlot(1);
    FlipByteFromEnd(1);
    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    BOOST_REQUIRE(PosSigningRecordHeightMark());
    BOOST_CHECK_EQUAL(*PosSigningRecordHeightMark(), 63);
    const PosSigningDamagedHold hold = PosSigningGetDamagedHold();
    BOOST_REQUIRE(hold.active);
    BOOST_CHECK_EQUAL(hold.floor, 58); // the lowest height in the record's one sector
    BOOST_CHECK_EQUAL(hold.top, 63);
    BOOST_CHECK(HoldRefuses(63, 1000));
    BOOST_CHECK(HoldRefuses(58, 1000));
    BOOST_CHECK(!HoldRefuses(64, 1000));
    BOOST_CHECK(PosSigningGetDamagedHold().active);
    // The next write again goes into the damaged slot.
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 64, 0x58, 0)));
    m = FileBytes(MarkFile());
    s0 = SeeMarkSlot(m, 0);
    s1 = SeeMarkSlot(m, 1);
    BOOST_CHECK(s0.whole && s0.high == 63);
    BOOST_CHECK(s1.whole && s1.high == 64 && s1.seq == s0.seq + 1);
    RemoveUnreadableCopies();
}

// A mark file with neither slot whole means the storage lost what it had
// synced: the start is refused, as for a record damaged before its last
// entry, and nothing is rewritten or copied. So is a file of another size, a
// mark of another chain, or one of a newer format. Moved aside, the node starts
// on the record alone, and its next entry writes a mark again.
BOOST_AUTO_TEST_CASE(a_height_mark_with_no_whole_slot_stops_the_start)
{
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 70, 0x60, 0)));
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 71, 0x61, 0)));
    const std::vector<unsigned char> record = FileBytes(RecordFile());
    const std::vector<unsigned char> mark = FileBytes(MarkFile());
    std::string error;
    TearMarkSlot(0);
    TearMarkSlot(1);
    BOOST_CHECK(!Reload(error));
    BOOST_CHECK_MESSAGE(error.find("height mark") != std::string::npos && error.find("damaged in both") != std::string::npos, error);
    BOOST_CHECK(FileBytes(RecordFile()) == record);
    // With an unreadable last entry as well: refused before any copy or rewrite.
    FlipByteFromEnd(1);
    const std::vector<unsigned char> damaged = FileBytes(RecordFile());
    BOOST_CHECK(!Reload(error));
    BOOST_CHECK_MESSAGE(error.find("damaged in both") != std::string::npos, error);
    BOOST_CHECK(FileBytes(RecordFile()) == damaged);
    BOOST_CHECK_EQUAL(UnreadableCopies(), 0U);
    FlipByteFromEnd(1);
    BOOST_CHECK(FileBytes(RecordFile()) == record);
    // A file of another size.
    WriteFileBytes(MarkFile(), std::vector<unsigned char>(mark.begin(), mark.begin() + 4096));
    BOOST_CHECK(!Reload(error));
    BOOST_CHECK_MESSAGE(error.find("damaged in both") != std::string::npos, error);
    // A whole slot of a newer format.
    WriteFileBytes(MarkFile(), mark);
    WriteMarkSlot(0, 2, GENESIS, 100, 71, 70, 0);
    BOOST_CHECK(!Reload(error));
    BOOST_CHECK_MESSAGE(error.find("newer version") != std::string::npos, error);
    // A whole slot of another chain.
    WriteFileBytes(MarkFile(), mark);
    WriteMarkSlot(1, 1, Hash32(0xdd), 100, 71, 70, 0);
    BOOST_CHECK(!Reload(error));
    BOOST_CHECK_MESSAGE(error.find("belongs to another chain") != std::string::npos, error);
    // The file as it was starts.
    WriteFileBytes(MarkFile(), mark);
    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    BOOST_CHECK_EQUAL(*PosSigningRecordHeightMark(), 71);
    // Moved aside: the record alone, no hold, and a new mark with the next entry.
    fs::remove(MarkFile());
    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    BOOST_CHECK(!PosSigningGetDamagedHold().active);
    BOOST_CHECK(!PosSigningRecordHeightMark());
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 72, 0x62, 0)));
    BOOST_REQUIRE(PosSigningRecordHeightMark());
    BOOST_CHECK_EQUAL(*PosSigningRecordHeightMark(), 72);
}

// A clean record written before the height mark existed starts with no hold,
// and its first entry writes a mark that covers every entry it holds, even
// when that entry is at a lower height. From then on the slots take turns, and
// the mark bounds the hold of an unreadable last entry.
BOOST_AUTO_TEST_CASE(a_record_from_before_the_height_mark_gets_one_with_its_next_entry)
{
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 80, 0x70, 0)));
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 81, 0x71, 0)));
    fs::remove(MarkFile()); // as an earlier version leaves the data directory
    std::string error;
    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    BOOST_CHECK(!PosSigningGetDamagedHold().active);
    BOOST_CHECK(!PosSigningRecordHeightMark());
    BOOST_CHECK(!fs::exists(MarkFile()));
    BOOST_CHECK(PosSigningCheckNow(Entry(PosSignKind::SHARE, 82, 0x72, 0), 1000).ok);
    BOOST_CHECK(!fs::exists(MarkFile())); // a check writes nothing
    // The first entry, below the record's highest height, writes the mark at
    // that height, with the lowest height in the record's last sector.
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 79, 0x73, 0)));
    BOOST_REQUIRE(PosSigningRecordHeightMark());
    BOOST_CHECK_EQUAL(*PosSigningRecordHeightMark(), 81);
    std::vector<unsigned char> m = FileBytes(MarkFile());
    BOOST_REQUIRE_EQUAL(m.size(), 8192U);
    BOOST_CHECK(SeeMarkSlot(m, 0).whole);
    BOOST_CHECK_EQUAL(SeeMarkSlot(m, 0).high, 81);
    BOOST_CHECK_EQUAL(SeeMarkSlot(m, 0).low, 79);
    BOOST_CHECK(!SeeMarkSlot(m, 1).whole);
    // Then the slots take turns.
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 82, 0x72, 0)));
    m = FileBytes(MarkFile());
    BOOST_CHECK(SeeMarkSlot(m, 0).whole && SeeMarkSlot(m, 0).high == 81);
    BOOST_CHECK(SeeMarkSlot(m, 1).whole && SeeMarkSlot(m, 1).high == 82);
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 83, 0x74, 0)));
    m = FileBytes(MarkFile());
    BOOST_CHECK(SeeMarkSlot(m, 0).whole && SeeMarkSlot(m, 0).high == 83);
    BOOST_CHECK(SeeMarkSlot(m, 1).whole && SeeMarkSlot(m, 1).high == 82);
    // A last entry then found unreadable is held from the lowest height in the
    // record's last sector up to the mark.
    FlipByteFromEnd(1);
    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    BOOST_REQUIRE(PosSigningGetDamagedHold().active);
    BOOST_CHECK_EQUAL(PosSigningGetDamagedHold().floor, 79);
    BOOST_CHECK_EQUAL(PosSigningGetDamagedHold().top, 83);
    RemoveUnreadableCopies();
}

// A record with no height mark that ends with an unreadable entry: nothing
// bounds the lost entries' heights, above or below (appends are not in height
// order). No finite range is invented: every height is held, each until a
// certificate at it reaches the node or its own bound runs out, whatever is
// asked or signed elsewhere. No mark is written while that hold lasts, so a
// later start holds as much; its stand-in says so, and a restart holds every
// height again. The same holds for a mark that does not describe the record
// (an entry above its high: written past it), which is removed, and for an
// earlier version's stand-in.
BOOST_AUTO_TEST_CASE(a_record_with_no_height_mark_holds_every_height_until_each_is_decided)
{
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 90, 0x80, 0)));
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 91, 0x81, 0)));
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 92, 0x82, 0)));
    FlipByteFromEnd(1);
    fs::remove(MarkFile());
    std::string error;
    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    PosSigningDamagedHold hold = PosSigningGetDamagedHold();
    BOOST_REQUIRE(hold.active);
    BOOST_CHECK_EQUAL(hold.floor, 0);
    BOOST_CHECK_EQUAL(hold.top, -1);
    BOOST_CHECK((StandIns() == std::vector<std::pair<int, unsigned char>>{{0, 2}}));
    for (const int h : {5, 89, 91, 92, 93, 1000, 100000}) {
        BOOST_CHECK(HoldRefuses(h, 1000));
        BOOST_CHECK(PosSigningSignedAt(h));
    }
    // A certificate at 1000 decides 1000 alone.
    Certify(0x83, 1000, 0x00, 0, PosCertRoute::CERTIFICATE);
    BOOST_CHECK(!HoldHolds(1000));
    BOOST_CHECK(HoldHolds(999) && HoldHolds(1001) && HoldHolds(92));
    // Entries go on being written, with no mark.
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 1000, 0x83, 0)));
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 88, 0x84, 0)));
    BOOST_CHECK(!fs::exists(MarkFile()));
    BOOST_CHECK(!PosSigningRecordHeightMark());
    // Its own bound frees a height alone.
    PosSigningSetNetwork([](const uint256&) {}, []() { return 1; });
    const int64_t bound = hold.bound_ms;
    BOOST_CHECK(HoldRefuses(93, 2000));
    BOOST_CHECK(!HoldRefuses(93, 2000 + bound));
    BOOST_CHECK(HoldRefuses(94, 2000 + bound));
    BOOST_CHECK(HoldRefuses(92, 2000 + bound));
    PosSigningSetNetwork(nullptr, nullptr);
    // A restart: still every height, still no mark.
    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    hold = PosSigningGetDamagedHold();
    BOOST_REQUIRE(hold.active);
    BOOST_CHECK_EQUAL(hold.floor, 0);
    BOOST_CHECK_EQUAL(hold.top, -1);
    BOOST_CHECK(!fs::exists(MarkFile()));
    for (const int h : {88, 92, 93, 2000}) BOOST_CHECK(HoldRefuses(h, 1000));
    RemoveUnreadableCopies();

    // A mark that does not describe the record (its slots name heights below
    // an entry the record holds) bounds nothing: the same hold, and the mark
    // is removed.
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 70, 0x60, 0)));
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 71, 0x61, 0)));
    WriteMarkSlot(0, 1, GENESIS, 50, 60, 60, 0);
    WriteMarkSlot(1, 1, GENESIS, 51, 60, 60, 0);
    FlipByteFromEnd(1);
    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    hold = PosSigningGetDamagedHold();
    BOOST_REQUIRE(hold.active);
    BOOST_CHECK_EQUAL(hold.floor, 0);
    BOOST_CHECK_EQUAL(hold.top, -1);
    BOOST_CHECK(!fs::exists(MarkFile()));
    BOOST_CHECK(HoldRefuses(71, 1000));
    BOOST_CHECK(HoldRefuses(65, 1000));
    RemoveUnreadableCopies();

    // A stand-in of an earlier version (no tag): it held from its height with
    // no bound above; the lost entries may be below it too. Every height.
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 75, 0x62, 0)));
    PosSigningEntry earlier;
    earlier.kind = (uint8_t)PosSignKind::UNREADABLE;
    earlier.height = 75;
    earlier.time = 1;
    BOOST_CHECK(PosSigningRecordAppend(earlier));
    BOOST_REQUIRE_MESSAGE(Reload(error), error);
    hold = PosSigningGetDamagedHold();
    BOOST_REQUIRE(hold.active);
    BOOST_CHECK_EQUAL(hold.floor, 0);
    BOOST_CHECK_EQUAL(hold.top, -1);
    BOOST_CHECK(!fs::exists(MarkFile()));
    BOOST_CHECK(HoldRefuses(74, 1000));
    BOOST_CHECK(HoldRefuses(76, 1000));
}

// Write before sign: when the mark cannot be written, nothing reaches the
// record, and the member signs nothing more. Whatever the test ends with, it
// leaves no shutdown request, misc warning or failed record behind.
BOOST_AUTO_TEST_CASE(no_entry_reaches_the_record_above_a_mark_that_cannot_be_raised)
{
    struct Cleanup {
        ~Cleanup()
        {
            std::error_code ec;
            fs::remove_all(MarkFile(), ec);
            AbortShutdown();
            SetMiscWarning(Untranslated(""));
            PosSigningRecordResetForTesting();
        }
    } cleanup;
    (void)InitShutdownState();
    AbortShutdown();
    Fresh();
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::SHARE, 110, 0xa0, 0)));
    const std::vector<unsigned char> record = FileBytes(RecordFile());
    fs::remove(MarkFile());
    BOOST_REQUIRE(fs::create_directory(MarkFile())); // the mark cannot be written in place
    // Covered by the mark already (the same sector, at its height): no write
    // is needed, and the entry is written.
    BOOST_CHECK(PosSigningRecordAppend(Entry(PosSignKind::PROPOSAL, 110, 0xa1, 0)));
    const std::vector<unsigned char> at_mark = FileBytes(RecordFile());
    BOOST_CHECK(at_mark.size() > record.size());
    // Above it: the write fails first, and the record is left as it was.
    BOOST_CHECK(!PosSigningRecordAppend(Entry(PosSignKind::SHARE, 111, 0xa2, 0)));
    BOOST_CHECK(FileBytes(RecordFile()) == at_mark);
    BOOST_CHECK(ShutdownRequested());
    BOOST_CHECK(!PosSigningCheckNow(Entry(PosSignKind::SHARE, 112, 0xa3, 0), 1000).ok);
}

BOOST_AUTO_TEST_SUITE_END()
