// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pos_signing_record.h>

#include <chainparams.h>
#include <clientversion.h>
#include <consensus/merkle.h>
#include <fs.h>
#include <hash.h>
#include <logging.h>
#include <mainchainrpc.h>
#include <pos.h>
#include <pos_finality_consensus.h>
#include <dbwrapper.h>
#include <primitives/block.h>
#include <shutdown.h>
#include <streams.h>
#include <util/system.h>
#include <util/thread.h>
#include <util/time.h>
#include <validation.h>

#include <algorithm>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstring>
#include <deque>
#include <limits>
#include <map>
#include <mutex>
#include <set>
#include <thread>

#ifndef WIN32
#include <fcntl.h>
#include <unistd.h>
#endif

const char* const POS_SIGNING_RECORD_WRITE_ERROR = "cannot write the signing record";

namespace {

//! Each entry on disk: magic, payload length, payload, the payload's checksum.
constexpr uint32_t FRAME_MAGIC = 0x31524753;      // "SGR1" (possigned.dat — untouched format)
constexpr uint32_t ROUND_FLOORS_MAGIC = 0x31464753; // "SGF1" (possigned.floors)
constexpr uint8_t ROUND_FLOORS_VERSION = 1;
constexpr uint32_t CERT_FRAME_MAGIC = 0x31545243; // "CRT1" (poscerts.dat)
constexpr uint32_t CERT_HOLD_MAGIC = 0x32444C48;  // "HLD2" (poscerts.hold)
constexpr uint32_t MAX_PAYLOAD = 32 * 1024 * 1024;
constexpr uint32_t MAX_HOLD_PAYLOAD = 64 * 1024;
constexpr uint32_t MAX_FLOORS_PAYLOAD = 256 * 1024;

//! The record's height mark (possigned.mark): two slots, each alone in its own
//! aligned 4 KB block, so that a write cut by a power loss damages at most the
//! one being written. Each slot:
//!   magic(4) "SGM1" | version(1) | genesis(32) | sequence(u64) | high(i32)
//!   | low(i32) | tail sector(u64)
//!   | checksum(32: the double SHA-256 of the 61 bytes before it) | zeros
//! high: at or above the height of every entry the record holds. tail sector:
//! the 4 KB sector of the record holding the byte before the end of the file
//! when the slot was written (0 for an empty file): every append since starts
//! in it or at the start of the next one. low: at or below the height of every
//! entry with a byte in that sector or after it (MARK_NO_LOW: none of a known
//! height). The sequence grows by one with each write; a write goes to the slot
//! that does not hold the newest mark, so the other always does.
constexpr uint32_t MARK_MAGIC = 0x314D4753; // "SGM1" (possigned.mark)
constexpr uint8_t MARK_VERSION = 1;
constexpr size_t MARK_SLOT_BYTES = 4096;
constexpr size_t MARK_SLOTS = 2;
constexpr size_t MARK_FILE_BYTES = MARK_SLOTS * MARK_SLOT_BYTES;
constexpr size_t MARK_BODY = 4 + 1 + 32 + 8 + 4 + 4 + 8; //!< magic, version, genesis, sequence, high, low, tail sector
constexpr size_t MARK_WRITTEN = MARK_BODY + 32;          //!< and the checksum
constexpr int32_t MARK_NO_LOW = std::numeric_limits<int32_t>::max();
//! What a power loss can tear in the record: an aligned 4 KB sector, the one
//! an append writes into and those after it.
constexpr uint64_t RECORD_SECTOR_BYTES = 4096;

//! A stand-in for an unreadable end of the record (PosSignKind::UNREADABLE)
//! names no block: its block hash says what its height is to the hold.
//!  - STAND_IN_RANGE: one end of a bounded hold, which covers every height
//!    from the lowest such stand-in to the highest;
//!  - STAND_IN_FROM: every height from this one up (nothing bounds the lost
//!    entries above: a record with no height mark);
//!  - null: written by an earlier version, which held from that height with
//!    no bound and lost entries may be below it as well: every height.
uint256 StandInTag(uint8_t tag)
{
    uint256 h;
    *h.begin() = tag;
    return h;
}
const uint256 STAND_IN_RANGE{StandInTag(1)};
const uint256 STAND_IN_FROM{StandInTag(2)};

enum class PosCertRecordKind : uint8_t {
    CERT = 1,
};

enum PosCertHoldFlags : uint8_t {
    POS_CERT_HOLD_DAMAGED = 1 << 0,
    POS_CERT_HOLD_CAPACITY = 1 << 1,
};

struct PosCertHoldRecord {
    uint8_t flags{0};
    int32_t floor_height{0};
    int32_t floor_anchor_height{-1};
    int32_t overflow_height{0};
    uint32_t overflow_anchor_height{0};
    uint64_t damaged_bytes{0};
    std::string copy;

    SERIALIZE_METHODS(PosCertHoldRecord, obj)
    {
        READWRITE(obj.flags, obj.floor_height, obj.floor_anchor_height, obj.overflow_height,
                  obj.overflow_anchor_height, obj.damaged_bytes, obj.copy);
    }
};

struct PosCertRecord {
    uint8_t kind{(uint8_t)PosCertRecordKind::CERT};
    uint8_t route{0};
    uint256 block_hash;
    int32_t height{-1};
    uint256 parent_hash;
    uint32_t anchor_height{0};
    uint256 anchor_hash;

    SERIALIZE_METHODS(PosCertRecord, obj)
    {
        READWRITE(obj.kind, obj.route, obj.block_hash, obj.height, obj.parent_hash, obj.anchor_height, obj.anchor_hash);
    }
};

//! The round-bound kinds' frame ("SGR2"), whose header has a checksum of its own
//! so that a damaged entry can still say what and where it was:
//!   magic(4) | header(46) | header checksum(4) | body | entry checksum(4)
//! header: version(1) kind(1) height(i32) parent(32) round(u32; ROUND_NONE for a
//!         kind without one, whether a kind has one is the kind's) body length(u32)
//! body:   block(32) anchor height(u32) anchor hash(32) time(i64) signers
//! The entry checksum covers everything after the magic. A binary that knows
//! only "SGR1" refuses a file holding one of these (a newer format), so a member
//! that recorded a vote cannot be started on a binary that would ignore it.
constexpr uint32_t FRAME_MAGIC_V2 = 0x32524753; // "SGR2"
constexpr uint8_t ROUND_ENTRY_VERSION = 1;
constexpr size_t V2_HEADER = 1 + 1 + 4 + 32 + 4 + 4;
constexpr size_t V2_FIXED = 4 + V2_HEADER + 4;       //!< magic, header, header checksum
constexpr uint32_t ROUND_NONE = 0xffffffff; //!< the round field of a kind without one (PosSigningKindHasRound)

struct Stored {
    PosSigningEntry entry;
    uint64_t bytes{0};
    bool dropped{false};
    bool from_disk{false};
};

//! A block that may bind its height in the signing check: one per block hash.
//! It binds for either of two reasons, kept apart because they bind
//! differently and come from different places:
//!  - signed_here: a live record entry that locks its height
//!    (PosSigningEntry::Locks). Source: possigned.dat at the start, then every
//!    PosSigningGate::Record. Binds by the escape (query, one grace round).
//!  - certified: this node holds a verified full certificate for it. Source:
//!    the block index, scanned at the start (PosSigningNoteIndexAtStart in
//!    validation.cpp) and, while the node runs, every route by which a
//!    verified certificate reaches it, all through PosSigningNoteCertificate.
//!    Binds for good while this node could still accept it (RunCheck).
//! The map holds only what the node learned. Whether a block binds is decided
//! at each check from the node's state then (the block index, the parent
//! chain), never from a flag an event set: a missed event, or events in an
//! unexpected order (a certificate after an invalidation, a certificate for a
//! body that never connects, a restart between the two), would otherwise leave
//! a height bound that the node's own state no longer supports.
//! A block leaves only when neither reason holds: the record drops an entry
//! only once the index on disk carries its block with a verified full
//! certificate (so the start scan restores the certified reason), and a
//! certified block leaves only past the window (POS_SIGNING_RECORD_WINDOW).
//! Compacting the record therefore never weakens the check.
struct Held {
    int height{0};
    uint256 parent;              //!< its parent, to judge it before its header is in the index
    uint32_t anchor_height{0};
    uint256 anchor_hash;
    bool signed_here{false};     //!< a live record entry locks the height with it
    bool from_disk{false};       //!< known from the disk at the start (record or index), not in this run
    int64_t grace_start_ms{0};   //!< when its escape's round began (0: not begun)
    bool queried{false};         //!< its certificate was asked for in this grace
    bool escaped{false};         //!< the round passed with no certificate while its anchor stood
    uint64_t escaped_revivals{0}; //!< PosIndexState::revivals when it escaped
    bool certified{false};       //!< this node holds a verified full certificate for it
    int64_t certified_seen_ms{0}; //!< monotonic steady ms on first live verified arrival (never refreshed)
    bool pin_invalidated{false}; //!< dropped from fast producer pin cache on InvalidateBlock
    bool escape_signed{false};   //!< this member's escape signature is on it (§8: it binds every vote at its height)
    bool precommitted{false};    //!< this member precommitted it
    std::string state{"not judged"};
};

Mutex g_mutex;
std::vector<Stored> g_entries GUARDED_BY(g_mutex);
std::map<int, std::map<uint256, Held>> g_held GUARDED_BY(g_mutex);
uint256 g_genesis GUARDED_BY(g_mutex);
PosSigningDamagedHold g_hold GUARDED_BY(g_mutex);
//! The certificates that decided a height of g_hold and are not yet in
//! poscerts.dat (g_persisted_cert_hashes), and whether g_hold has ended while
//! its stand-ins are still in the record. They leave it only once this set is
//! empty: a start decides those heights again from the certificates it reads
//! there, and holds them again from the stand-ins until then.
std::set<uint256> g_hold_release_certs GUARDED_BY(g_mutex);
bool g_hold_stand_ins_kept GUARDED_BY(g_mutex){false};
PosSigningDamagedHold g_certs_damaged_hold GUARDED_BY(g_mutex);
std::set<int> g_certified_heights GUARDED_BY(g_mutex);
std::set<int> g_runtime_certified_heights GUARDED_BY(g_mutex);
uint64_t g_cert_gen GUARDED_BY(g_mutex){0};
uint64_t g_binding_epoch GUARDED_BY(g_mutex){0};
PosAnchorJudge g_judge GUARDED_BY(g_mutex);
PosAnchorAncestorReader g_ancestor GUARDED_BY(g_mutex);
PosIndexJudge g_index GUARDED_BY(g_mutex);
std::function<void(const uint256&)> g_query GUARDED_BY(g_mutex);
std::function<int()> g_peers GUARDED_BY(g_mutex);
std::function<int64_t()> g_steady_clock GUARDED_BY(g_mutex);
uint64_t g_file_bytes GUARDED_BY(g_mutex){0};
uint64_t g_dropped_bytes GUARDED_BY(g_mutex){0};
bool g_failed GUARDED_BY(g_mutex){false};
PosSigningRecordStats g_stats GUARDED_BY(g_mutex);

//! The record's height mark (possigned.mark), as this run knows it.
struct HeightMark {
    bool on_disk{false}; //!< the mark file exists, and slot `slot` holds its newest whole copy
    //! At or above the height of every entry the record holds. While the file
    //! does not exist (a record written before the mark existed), what it will
    //! be written with: the highest height among the entries loaded.
    int32_t high{-1};
    int32_t low{MARK_NO_LOW};  //!< the newest slot's low (see MARK_MAGIC)
    uint64_t tail_sector{0};   //!< the newest slot's tail sector
    //! The newest slot's tail sector and low describe the record as it is now,
    //! so an append that starts in that sector at a height from `low` to
    //! `high` needs no write of the mark. False until checked after a start
    //! or a rewrite of the record, which moves its entries.
    bool tail_valid{false};
    uint64_t seq{0};     //!< the highest sequence number on disk
    size_t slot{0};      //!< the slot holding the newest mark; the next write goes to the other
};
HeightMark g_mark GUARDED_BY(g_mutex);
struct RecoveredRoundFloor {
    int32_t height{0};
    uint256 parent;
    uint32_t round{0};
    int32_t anchor_height{-1};

    SERIALIZE_METHODS(RecoveredRoundFloor, obj)
    {
        READWRITE(obj.height, obj.parent, obj.round, obj.anchor_height);
    }
};

std::vector<PosSigningDamage> g_damage GUARDED_BY(g_mutex);
std::vector<RecoveredRoundFloor> g_recovered_round_floors GUARDED_BY(g_mutex);
std::map<std::pair<int, uint256>, uint32_t> g_high_round GUARDED_BY(g_mutex);

void NoteRound(int height, const uint256& parent, uint32_t round) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    auto [it, fresh] = g_high_round.emplace(std::make_pair(height, parent), round);
    if (!fresh) it->second = std::max(it->second, round);
}

void RecordRecoveredRoundFloorLocked(int height, const uint256& parent, uint32_t round, int32_t anchor_height = -1)
    EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    NoteRound(height, parent, round);
    for (RecoveredRoundFloor& rf : g_recovered_round_floors) {
        if (rf.height == height && rf.parent == parent) {
            if (round > rf.round) {
                rf.round = round;
                rf.anchor_height = anchor_height;
            } else if (round == rf.round && anchor_height < 0) {
                rf.anchor_height = -1;
            }
            return;
        }
    }
    g_recovered_round_floors.push_back(RecoveredRoundFloor{height, parent, round, anchor_height});
}

//! SEAM (the recovery of a damaged record, a later phase): every damaged entry
//! the load finds is reported here, with what its header still tells. The
//! recovery that belongs here is that the member sits out: it sends no
//! prevote, precommit or nomination at any height the entry may cover, on any
//! parent, while that height is open or can reopen inside the record's window,
//! and votes again above those heights, with no operator. With a trustworthy
//! header the entry covers its own height; without one, every height in the
//! window. None of that is built in this phase: the load goes on with today's
//! behaviour after this call (a damaged entry before the last stops the
//! start, a damaged last entry holds every height up to the height mark).
//! The same package holds the entry for today's cross-height rules (§12): at
//! every covered height and parent it counts as a precommit and an escape
//! signature on an unknown block, in the signing check across parents
//! (RunCheck, beside the round votes' rules) and for the second arm at the height
//! above (PosSigningBoundAt), so the arm binds at the height above the mark.
void ReportDamaged(PosSigningDamage d) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    LogPrintf("Signing record: %s\n", d.Describe());
    if (d.header_trusted && d.round) {
        RecordRecoveredRoundFloorLocked(d.height, d.parent, *d.round, /*anchor_height=*/-1);
    }
    g_damage.push_back(std::move(d));
}

// Window-retained poscerts.dat state guarded by g_mutex; disk I/O runs strictly
// outside g_mutex under PosCertPersistence::m_io_mutex on pos-cert-io.
bool g_record_loaded GUARDED_BY(g_mutex){false};
bool g_cert_io_active GUARDED_BY(g_mutex){false};
bool g_cert_io_stop GUARDED_BY(g_mutex){false};
bool g_cert_io_poke GUARDED_BY(g_mutex){false};
uint64_t g_cert_enqueued_seq GUARDED_BY(g_mutex){0};
uint64_t g_cert_committed_seq GUARDED_BY(g_mutex){0};
uint64_t g_cert_io_attempts GUARDED_BY(g_mutex){0};
std::map<int, uint64_t> g_height_enqueued_seq GUARDED_BY(g_mutex);
std::condition_variable g_cert_io_cv;
std::condition_variable g_cert_flush_cv;
std::map<uint256, PosCertRecord> g_cert_records GUARDED_BY(g_mutex);
std::set<uint256> g_persisted_cert_hashes GUARDED_BY(g_mutex);
std::set<uint256> g_queued_cert_hashes GUARDED_BY(g_mutex);
std::deque<std::pair<uint64_t, PosCertRecord>> g_cert_write_queue GUARDED_BY(g_mutex);
bool g_cert_rewrite_needed GUARDED_BY(g_mutex){false};
uint64_t g_cert_prune_seq GUARDED_BY(g_mutex){0};
uint64_t g_certs_last_good_len GUARDED_BY(g_mutex){0};
bool g_certs_file_created GUARDED_BY(g_mutex){false};
bool g_certs_write_failed GUARDED_BY(g_mutex){false};
bool g_certs_last_io_failed GUARDED_BY(g_mutex){false};
bool g_certs_fatal_error GUARDED_BY(g_mutex){false};
bool g_certs_capacity_exceeded GUARDED_BY(g_mutex){false};
bool g_certs_unrecoverable_startup_error GUARDED_BY(g_mutex){false};
bool g_certs_hold_tip_noted GUARDED_BY(g_mutex){false};
PosCertHoldRecord g_cert_hold_record GUARDED_BY(g_mutex);
bool g_cert_hold_on_disk GUARDED_BY(g_mutex){false};
bool g_cert_hold_write_needed GUARDED_BY(g_mutex){false};
bool g_cert_hold_remove_needed GUARDED_BY(g_mutex){false};
uint64_t g_cert_hold_enqueued_seq GUARDED_BY(g_mutex){0};
uint64_t g_cert_hold_remove_seq GUARDED_BY(g_mutex){0};
uint64_t g_cert_hold_committed_seq GUARDED_BY(g_mutex){0};
uint64_t g_cert_hold_failed_seq GUARDED_BY(g_mutex){0};
std::optional<uint64_t> g_last_window_ref GUARDED_BY(g_mutex);
std::function<bool(FILE*)> g_cert_sync_hook GUARDED_BY(g_mutex);
std::function<void(const PosSigningEntry&)> g_before_record_hook GUARDED_BY(g_mutex);

fs::path RecordPath() { return gArgs.GetDataDirNet() / "possigned.dat"; }
fs::path RecordTmpPath() { return gArgs.GetDataDirNet() / "possigned.dat.new"; }
fs::path RecordFloorsPath() { return gArgs.GetDataDirNet() / "possigned.floors"; }
fs::path RecordFloorsTmpPath() { return gArgs.GetDataDirNet() / "possigned.floors.new"; }
fs::path RecordMarkPath() { return gArgs.GetDataDirNet() / "possigned.mark"; }
fs::path RecordMarkTmpPath() { return gArgs.GetDataDirNet() / "possigned.mark.new"; }
fs::path CertsPath() { return gArgs.GetDataDirNet() / "poscerts.dat"; }
fs::path CertsTmpPath() { return gArgs.GetDataDirNet() / "poscerts.dat.new"; }
fs::path CertsAltTmpPath() { return gArgs.GetDataDirNet() / "poscerts.dat.tmp"; }
fs::path CertsHoldPath() { return gArgs.GetDataDirNet() / "poscerts.hold"; }
fs::path CertsHoldTmpPath() { return gArgs.GetDataDirNet() / "poscerts.hold.new"; }
fs::path CertsHoldMergePath() { return gArgs.GetDataDirNet() / "poscerts.hold.merge"; }

bool PathExists(const fs::path& p, std::error_code& ec)
{
    return std::filesystem::exists(p, ec);
}

uint32_t Checksum(Span<const std::byte> payload)
{
    const uint256 h = Hash(payload);
    uint32_t c;
    std::memcpy(&c, h.begin(), 4);
    return c;
}

std::vector<std::byte> FrameV2(const PosSigningEntry& entry)
{
    CDataStream body(SER_DISK, CLIENT_VERSION);
    body << entry.block_hash << entry.anchor_height << entry.anchor_hash << entry.time << entry.signers;
    CDataStream head(SER_DISK, CLIENT_VERSION);
    head << ROUND_ENTRY_VERSION << entry.kind << entry.height << entry.parent_hash
         << (PosSigningKindHasRound(entry.kind) ? entry.round : ROUND_NONE) << (uint32_t)body.size();
    assert(head.size() == V2_HEADER);
    CDataStream out(SER_DISK, CLIENT_VERSION);
    out << FRAME_MAGIC_V2;
    out.write(MakeByteSpan(head));
    out << Checksum(MakeByteSpan(head));
    out.write(MakeByteSpan(body));
    const std::vector<std::byte> sofar(MakeByteSpan(out).begin() + 4, MakeByteSpan(out).end());
    out << Checksum(sofar);
    return std::vector<std::byte>(MakeByteSpan(out).begin(), MakeByteSpan(out).end());
}

std::vector<std::byte> Frame(const PosSigningEntry& entry)
{
    if (PosSigningRoundKind(entry.kind)) return FrameV2(entry);
    CDataStream payload(SER_DISK, CLIENT_VERSION);
    payload << entry;
    CDataStream out(SER_DISK, CLIENT_VERSION);
    out << FRAME_MAGIC << (uint32_t)payload.size();
    out.write(MakeByteSpan(payload));
    out << Checksum(MakeByteSpan(payload));
    return std::vector<std::byte>(MakeByteSpan(out).begin(), MakeByteSpan(out).end());
}

std::vector<std::byte> CertFrame(const PosCertRecord& rec)
{
    CDataStream payload(SER_DISK, CLIENT_VERSION);
    payload << rec;
    CDataStream out(SER_DISK, CLIENT_VERSION);
    out << CERT_FRAME_MAGIC << (uint32_t)payload.size();
    out.write(MakeByteSpan(payload));
    out << Checksum(MakeByteSpan(payload));
    return std::vector<std::byte>(MakeByteSpan(out).begin(), MakeByteSpan(out).end());
}

std::vector<std::byte> CertHoldFrame(const PosCertHoldRecord& rec)
{
    CDataStream payload(SER_DISK, CLIENT_VERSION);
    payload << rec;
    CDataStream out(SER_DISK, CLIENT_VERSION);
    out << CERT_HOLD_MAGIC << (uint32_t)payload.size();
    out.write(MakeByteSpan(payload));
    out << Checksum(MakeByteSpan(payload));
    return std::vector<std::byte>(MakeByteSpan(out).begin(), MakeByteSpan(out).end());
}

bool WriteAll(FILE* f, const std::vector<std::byte>& data)
{
    return data.empty() || fwrite(data.data(), 1, data.size(), f) == data.size();
}

PosSigningEntry ChainEntry(const uint256& genesis)
{
    PosSigningEntry e;
    e.kind = (uint8_t)PosSignKind::CHAIN;
    e.block_hash = genesis;
    e.time = GetTime();
    return e;
}

//! Sync a directory, so that a file created or renamed in it survives a power
//! loss. Every step is checked: a directory that cannot be synced means the
//! record may not be durable, and no signature may leave on its strength.
bool SyncDirectory(const fs::path& dir, std::string& why)
{
#ifndef WIN32
    const int fd = open(fs::PathToString(dir).c_str(), O_RDONLY | O_DIRECTORY);
    if (fd < 0) {
        why = strprintf("cannot open the directory %s (%s)", fs::PathToString(dir), std::strerror(errno));
        return false;
    }
    // EINVAL: the file system cannot sync a directory at all (as FileCommit).
    if (fsync(fd) != 0 && errno != EINVAL) {
        why = strprintf("cannot sync the directory %s (%s)", fs::PathToString(dir), std::strerror(errno));
        close(fd);
        return false;
    }
    if (close(fd) != 0) {
        why = strprintf("cannot close the directory %s (%s)", fs::PathToString(dir), std::strerror(errno));
        return false;
    }
#endif
    return true;
}

bool SaveRecoveredRoundFloorsLocked(std::string& why) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    const fs::path path = RecordFloorsPath();
    const fs::path tmp = RecordFloorsTmpPath();
    if (g_recovered_round_floors.empty()) {
        std::error_code ec;
        fs::remove(tmp, ec);
        const bool existed = PathExists(path, ec);
        if (ec) {
            why = "cannot stat " + fs::PathToString(path) + " (" + ec.message() + ")";
            return false;
        }
        if (!existed) return true;
        fs::remove(path, ec);
        if (ec) {
            why = "cannot remove " + fs::PathToString(path) + " (" + ec.message() + ")";
            return false;
        }
        return SyncDirectory(gArgs.GetDataDirNet(), why);
    }

    CDataStream payload(SER_DISK, CLIENT_VERSION);
    payload << ROUND_FLOORS_VERSION << g_genesis << g_recovered_round_floors;
    if (payload.size() > MAX_FLOORS_PAYLOAD) {
        why = strprintf("round floors payload (%u bytes) exceeds limit (%u bytes)",
                        (unsigned)payload.size(), (unsigned)MAX_FLOORS_PAYLOAD);
        return false;
    }
    CDataStream frame(SER_DISK, CLIENT_VERSION);
    frame << ROUND_FLOORS_MAGIC << (uint32_t)payload.size();
    frame.write(MakeByteSpan(payload));
    frame << Checksum(MakeByteSpan(payload));
    const std::vector<std::byte> bytes(MakeByteSpan(frame).begin(), MakeByteSpan(frame).end());

    FILE* f = fsbridge::fopen(tmp, "wb");
    if (!f) {
        why = "cannot open " + fs::PathToString(tmp);
        return false;
    }
    if (!WriteAll(f, bytes)) {
        fclose(f);
        why = "cannot write " + fs::PathToString(tmp);
        return false;
    }
    if (!FileCommit(f)) {
        fclose(f);
        why = "cannot sync " + fs::PathToString(tmp);
        return false;
    }
    if (fclose(f) != 0) {
        why = "cannot close " + fs::PathToString(tmp);
        return false;
    }
    if (!RenameOver(tmp, path)) {
        why = "cannot rename " + fs::PathToString(tmp);
        return false;
    }
    return SyncDirectory(gArgs.GetDataDirNet(), why);
}

bool LoadRecoveredRoundFloorsLocked(const uint256& genesis, std::string& error) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    const fs::path path = RecordFloorsPath();
    FILE* f = fsbridge::fopen(path, "rb");
    if (!f) {
        std::error_code exists_ec;
        if (PathExists(path, exists_ec) || exists_ec) {
            error = "cannot open the signing record round floors " + fs::PathToString(path);
            return false;
        }
        return true;
    }
    std::vector<std::byte> data;
    bool oversize = false;
    {
        std::byte buf[4096];
        size_t n;
        while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
            if (data.size() + n > (size_t)MAX_FLOORS_PAYLOAD + 12) {
                oversize = true;
                break;
            }
            data.insert(data.end(), buf, buf + n);
        }
        const bool bad = ferror(f);
        fclose(f);
        if (bad) {
            error = "cannot read the signing record round floors " + fs::PathToString(path);
            return false;
        }
        if (oversize) {
            error = "the signing record round floors file " + fs::PathToString(path) + " exceeds the size limit";
            return false;
        }
    }
    if (data.size() < 12) {
        error = "the signing record round floors file " + fs::PathToString(path) + " is truncated";
        return false;
    }
    uint32_t magic = 0, len = 0, sum = 0;
    std::memcpy(&magic, &data[0], 4);
    std::memcpy(&len, &data[4], 4);
    if (magic != ROUND_FLOORS_MAGIC || len > MAX_FLOORS_PAYLOAD || data.size() != 12 + (size_t)len) {
        error = "the signing record round floors file " + fs::PathToString(path) + " is damaged";
        return false;
    }
    std::memcpy(&sum, &data[8 + len], 4);
    const Span<const std::byte> payload(&data[8], len);
    if (Checksum(payload) != sum) {
        error = "the signing record round floors file " + fs::PathToString(path) + " failed checksum verification";
        return false;
    }
    uint8_t version = 0;
    uint256 file_genesis;
    std::vector<RecoveredRoundFloor> loaded;
    try {
        CDataStream st(payload, SER_DISK, CLIENT_VERSION);
        st >> version >> file_genesis >> loaded;
        if (!st.empty() || version != ROUND_FLOORS_VERSION) {
            error = "the signing record round floors file " + fs::PathToString(path) + " has an unsupported version";
            return false;
        }
    } catch (const std::exception&) {
        error = "the signing record round floors file " + fs::PathToString(path) + " cannot be decoded";
        return false;
    }
    if (file_genesis != genesis) {
        error = strprintf("the signing record round floors file %s belongs to another chain (genesis %s; this node's is %s)",
                          fs::PathToString(path), file_genesis.GetHex(), genesis.GetHex());
        return false;
    }
    for (const RecoveredRoundFloor& rf : loaded) {
        RecordRecoveredRoundFloorLocked(rf.height, rf.parent, rf.round, rf.anchor_height);
    }
    return true;
}

//! One slot of the height mark as written, for the chain `genesis`, padded
//! with zeros to its 4 KB block (see MARK_MAGIC).
std::vector<std::byte> MarkSlotBytes(const uint256& genesis, uint64_t seq, int32_t high, int32_t low, uint64_t tail_sector)
{
    CDataStream s(SER_DISK, CLIENT_VERSION);
    s << MARK_MAGIC << MARK_VERSION << genesis << seq << high << low << tail_sector;
    assert(s.size() == MARK_BODY);
    const uint256 sum = Hash(MakeByteSpan(s));
    s << sum;
    assert(s.size() == MARK_WRITTEN);
    std::vector<std::byte> out(MARK_SLOT_BYTES, std::byte{0});
    const Span<const std::byte> written = MakeByteSpan(s);
    std::copy(written.begin(), written.end(), out.begin());
    return out;
}

//! What one slot of the height mark holds. `whole`: its magic and checksum
//! are right (whatever its version and chain).
struct MarkSlot {
    bool whole{false};
    uint8_t version{0};
    uint256 genesis;
    uint64_t seq{0};
    int32_t high{-1};
    int32_t low{MARK_NO_LOW};
    uint64_t tail_sector{0};
};

MarkSlot ReadMarkSlot(Span<const std::byte> slot)
{
    MarkSlot out;
    if (slot.size() < MARK_WRITTEN) return out;
    uint32_t magic{0};
    uint256 sum;
    try {
        CDataStream s(slot.first(MARK_WRITTEN), SER_DISK, CLIENT_VERSION);
        s >> magic >> out.version >> out.genesis >> out.seq >> out.high >> out.low >> out.tail_sector >> sum;
    } catch (const std::exception&) {
        return MarkSlot{};
    }
    out.whole = magic == MARK_MAGIC && Hash(slot.first(MARK_BODY)) == sum;
    return out;
}

//! The sector of the record a mark written now names: the one holding the byte
//! before the end of a file of `size` bytes (0 for an empty file). The next
//! append starts in it, or at the start of the sector after it.
uint64_t TailSector(uint64_t size)
{
    return size == 0 ? 0 : (size - 1) / RECORD_SECTOR_BYTES;
}

//! The lowest height of an entry with a byte in sector `sector` of the record
//! or after it, as the record is on disk now (MARK_NO_LOW: none of a known
//! height). The entries dropped but not yet rewritten away count: they are
//! still in the file.
int32_t TailLowLocked(uint64_t sector) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    const uint64_t from = sector * RECORD_SECTOR_BYTES;
    int32_t low = MARK_NO_LOW;
    uint64_t end = g_file_bytes;
    for (auto it = g_entries.rbegin(); it != g_entries.rend() && end > from; ++it) {
        if (it->entry.height >= 0) low = std::min<int32_t>(low, it->entry.height);
        end = end > it->bytes ? end - it->bytes : 0;
    }
    return low;
}

//! Whether the newest mark on disk covers an append to the record as it is
//! now (its entries all at or below the mark's high): it names the sector the
//! append starts in, and every entry with a byte in that sector or after it is
//! at or above its low.
bool MarkDescribesTailLocked() EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    if (!g_mark.on_disk) return false;
    const uint64_t sector = TailSector(g_file_bytes);
    if (sector != g_mark.tail_sector) return false;
    const int32_t low = TailLowLocked(sector);
    return low == MARK_NO_LOW || low >= g_mark.low;
}

#ifndef WIN32
//! Write all of `data` at `offset` in the open file `fd`: a write cut short,
//! or interrupted by a signal, goes on from where it stopped.
bool WriteAllAt(int fd, Span<const std::byte> data, uint64_t offset)
{
    while (!data.empty()) {
        const ssize_t n = pwrite(fd, data.data(), data.size(), (off_t)offset);
        if (n < 0) {
            if (errno == EINTR) continue;
            return false;
        }
        if (n == 0) {
            errno = EIO;
            return false;
        }
        data = data.subspan((size_t)n);
        offset += (uint64_t)n;
    }
    return true;
}
#endif

//! Write `data` at `offset` in the file `path` (created, or emptied, first when
//! `create`), and sync it to the disk as every file of the record is
//! (FileCommit). Returns true only once it is durable.
bool WriteSyncedAt(const fs::path& path, bool create, uint64_t offset, Span<const std::byte> data, std::string& why)
{
    const std::string where = fs::PathToString(path);
#ifndef WIN32
    int fd;
    do {
        fd = open(path.c_str(), O_WRONLY | O_CLOEXEC | (create ? O_CREAT | O_TRUNC : 0), 0666);
    } while (fd < 0 && errno == EINTR);
    if (fd < 0) {
        why = strprintf("cannot open %s (%s)", where, std::strerror(errno));
        return false;
    }
    if (!WriteAllAt(fd, data, offset)) {
        why = strprintf("cannot write %s (%s)", where, std::strerror(errno));
        close(fd);
        return false;
    }
    // A stream on the same descriptor ("w" does not truncate it here), so
    // that the sync is FileCommit's on every platform.
    FILE* f = fdopen(fd, "wb");
    if (!f) {
        why = strprintf("cannot sync %s (%s)", where, std::strerror(errno));
        close(fd);
        return false;
    }
#else
    FILE* f = fsbridge::fopen(path, create ? "wb" : "r+b");
    if (!f) {
        why = "cannot open " + where;
        return false;
    }
    if (fseek(f, (long)offset, SEEK_SET) != 0 || !WriteAll(f, std::vector<std::byte>(data.begin(), data.end()))) {
        fclose(f);
        why = "cannot write " + where;
        return false;
    }
#endif
    if (!FileCommit(f)) {
        fclose(f);
        why = "cannot sync " + where;
        return false;
    }
    if (fclose(f) != 0) {
        why = "cannot close " + where;
        return false;
    }
    return true;
}

//! Move the synced file `from` over `to` and make the move itself durable: it
//! survives a power loss once this returns.
bool MoveDurably(const fs::path& from, const fs::path& to, std::string& why)
{
#ifdef WIN32
    // MOVEFILE_WRITE_THROUGH: returns only once the move is flushed to the disk.
    if (MoveFileExW(from.wstring().c_str(), to.wstring().c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) == 0) {
        why = strprintf("cannot rename %s to %s (error %u)", fs::PathToString(from), fs::PathToString(to),
                        (unsigned)GetLastError());
        return false;
    }
    return true;
#else
    if (std::rename(from.c_str(), to.c_str()) != 0) {
        why = strprintf("cannot rename %s to %s (%s)", fs::PathToString(from), fs::PathToString(to), std::strerror(errno));
        return false;
    }
    return SyncDirectory(gArgs.GetDataDirNet(), why);
#endif
}

//! Read the record's height mark (possigned.mark) for the chain `genesis`
//! into g_mark. No file: the record was written before the mark existed (or
//! by a run that wrote nothing), and gets a mark with its next entry. A file
//! is trusted through any whole slot of its two: a slot cut by a power loss
//! was being written, and nothing was written to the record under it. The
//! newest whole slot (the highest sequence) describes every append since it
//! was written: each started in the sector it names, at a height from its low
//! to its high, or a newer slot was written first (and, cut short, left no
//! append under it). So its sector and low bound an unreadable end of the
//! record from below; above, the highest `high` of the whole slots. With
//! neither slot whole, or a file of another size, the storage lost what it
//! had synced, and the start is refused, as for a record damaged before its
//! last entry.
bool LoadMarkLocked(const uint256& genesis, std::string& error) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    g_mark = HeightMark{};
    const fs::path path = RecordMarkPath();
    const std::string where = fs::PathToString(path);
    // A mark file whose creation never reached its name was never relied on.
    std::error_code rm_ec;
    fs::remove(RecordMarkTmpPath(), rm_ec);
    FILE* f = fsbridge::fopen(path, "rb");
    if (!f) {
        std::error_code exists_ec;
        if (PathExists(path, exists_ec) || exists_ec) {
            error = "cannot open the signing record's height mark " + where;
            return false;
        }
        return true;
    }
    std::vector<std::byte> data;
    {
        std::byte buf[4096];
        size_t n;
        while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
            data.insert(data.end(), buf, buf + n);
            if (data.size() > MARK_FILE_BYTES) break;
        }
        const bool bad = ferror(f);
        fclose(f);
        if (bad) {
            error = "cannot read the signing record's height mark " + where;
            return false;
        }
    }
    MarkSlot slots[MARK_SLOTS];
    if (data.size() == MARK_FILE_BYTES) {
        for (size_t i = 0; i < MARK_SLOTS; ++i) {
            slots[i] = ReadMarkSlot(Span<const std::byte>(data.data() + i * MARK_SLOT_BYTES, MARK_SLOT_BYTES));
        }
    }
    bool found = false;
    size_t usable = 0;
    for (size_t i = 0; i < MARK_SLOTS; ++i) {
        const MarkSlot& s = slots[i];
        if (!s.whole) continue;
        if (s.version > MARK_VERSION) {
            error = strprintf("the signing record's height mark %s was written by a newer version of this software "
                              "(version %u). Start that version again; or, once every height this member signed is "
                              "certified and buried, move it aside to start without it", where, (unsigned)s.version);
            return false;
        }
        if (s.version != MARK_VERSION) continue;
        if (s.genesis != genesis) {
            error = strprintf("the signing record's height mark %s belongs to another chain (genesis %s; this node's is %s). "
                              "It holds nothing here: move it aside, or start this node with that chain's data directory",
                              where, s.genesis.GetHex(), genesis.GetHex());
            return false;
        }
        if (!found || s.seq > slots[g_mark.slot].seq) {
            g_mark.slot = i;
            g_mark.low = s.low;
            g_mark.tail_sector = s.tail_sector;
        }
        g_mark.high = found ? std::max(g_mark.high, s.high) : s.high;
        g_mark.seq = std::max(g_mark.seq, s.seq);
        found = true;
        ++usable;
    }
    if (!found) {
        error = strprintf("the signing record's height mark %s is damaged in both of its copies (%u bytes). Once every "
                          "height this member signed is certified and buried, move it aside to start without it",
                          where, (unsigned)data.size());
        return false;
    }
    g_mark.on_disk = true;
    if (usable < MARK_SLOTS) {
        LogPrintf("Signing record: one slot of the height mark %s is unreadable (a write that never completed); the " /* Continued */
                  "other holds heights up to %d\n", where, g_mark.high);
    }
    return true;
}

//! Write the mark (`high`, `low`, `tail_sector`; see MARK_MAGIC) and sync it,
//! before the record is touched. It goes into the slot not holding the newest
//! mark, so that a write cut short leaves that one whole, and it covers every
//! entry already written. With no mark file (`exists` false: the first entry
//! since a start that found none, or a file removed under the node), the
//! whole file is written beside it, synced, and moved into place durably.
bool WriteMarkLocked(bool exists, int32_t high, int32_t low, uint64_t tail_sector, std::string& why)
    EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    const fs::path path = RecordMarkPath();
    const uint64_t seq = g_mark.seq + 1;
    const std::vector<std::byte> bytes = MarkSlotBytes(g_genesis, seq, high, low, tail_sector);
    size_t slot = 0;
    if (!exists) {
        std::vector<std::byte> file = bytes;
        file.resize(MARK_FILE_BYTES, std::byte{0}); // the second slot: not written yet
        const fs::path tmp = RecordMarkTmpPath();
        if (!WriteSyncedAt(tmp, /*create=*/true, 0, file, why)) return false;
        if (!MoveDurably(tmp, path, why)) return false;
    } else {
        slot = g_mark.slot == 0 ? 1 : 0;
        if (!WriteSyncedAt(path, /*create=*/false, slot * MARK_SLOT_BYTES, bytes, why)) return false;
    }
    g_mark.on_disk = true;
    g_mark.slot = slot;
    g_mark.seq = seq;
    g_mark.high = high;
    g_mark.low = low;
    g_mark.tail_sector = tail_sector;
    g_mark.tail_valid = true;
    return true;
}

//! Make the mark on disk cover an entry at `height` (-1: unknown) about to be
//! appended to the record, before the record is touched. An append can tear
//! the sector it starts in, and with it entries already synced and sent that
//! share it: the newest mark must name that sector, give a low at or below
//! every entry with a byte there or after it (the new one with them), and a
//! high at or above every entry. Written only when the newest mark does not
//! already; when it does, the append starts in the sector it names, at a
//! height from its low to its high, and changes nothing it says.
bool CoverAppendLocked(int height, std::string& why) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    // A hold with no top (a record with no height mark found unreadable) lives
    // in its stand-in alone; a mark written now would bound it at a later
    // start that lost the stand-in. None is written while it lasts, nor while
    // its stand-in is still in the record.
    if ((g_hold.active || g_hold_stand_ins_kept) && g_hold.top < 0) {
        g_mark.high = std::max<int32_t>(g_mark.high, height);
        return true;
    }
    const fs::path path = RecordMarkPath();
    std::error_code ec;
    const bool exists = g_mark.on_disk && PathExists(path, ec);
    if (ec) {
        why = strprintf("cannot stat %s (%s)", fs::PathToString(path), ec.message());
        return false;
    }
    const uint64_t sector = TailSector(g_file_bytes);
    if (exists && g_mark.tail_valid && g_mark.tail_sector == sector &&
        (height < 0 || (height >= g_mark.low && height <= g_mark.high))) {
        return true;
    }
    int32_t low = TailLowLocked(sector);
    if (height >= 0) low = std::min<int32_t>(low, height);
    return WriteMarkLocked(exists, std::max<int32_t>(g_mark.high, height), low, sector, why);
}

//! Write every live entry (and `extra`, if any) to a new file and rename it
//! over the record. g_mutex held.
bool RewriteLocked(const std::vector<std::byte>* extra, std::string& why) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    // The entries move: the mark names the sector of the old file until it is
    // checked against the new one below.
    g_mark.tail_valid = false;
    const fs::path tmp = RecordTmpPath();
    FILE* f = fsbridge::fopen(tmp, "wb");
    if (!f) {
        why = "cannot open " + fs::PathToString(tmp);
        return false;
    }
    const std::vector<std::byte> head = Frame(ChainEntry(g_genesis));
    uint64_t bytes = head.size();
    bool ok = WriteAll(f, head);
    for (const Stored& s : g_entries) {
        if (s.dropped) continue;
        const std::vector<std::byte> fr = Frame(s.entry);
        ok = ok && WriteAll(f, fr);
        bytes += fr.size();
    }
    if (extra) {
        ok = ok && WriteAll(f, *extra);
        bytes += extra->size();
    }
    if (!ok) {
        fclose(f);
        why = "cannot write " + fs::PathToString(tmp);
        return false;
    }
    if (!FileCommit(f)) {
        fclose(f);
        why = "cannot sync " + fs::PathToString(tmp);
        return false;
    }
    if (fclose(f) != 0) {
        why = "cannot close " + fs::PathToString(tmp);
        return false;
    }
    if (!RenameOver(tmp, RecordPath())) {
        why = "cannot rename " + fs::PathToString(tmp);
        return false;
    }
    if (!SyncDirectory(gArgs.GetDataDirNet(), why)) return false;
    std::vector<Stored> live;
    for (Stored& s : g_entries) {
        if (!s.dropped) live.push_back(std::move(s));
    }
    g_entries = std::move(live);
    g_file_bytes = bytes - (extra ? extra->size() : 0);
    g_dropped_bytes = 0;
    ++g_stats.rewrites;
    // `extra` is written with the entries but is not one of them yet (the
    // caller adds it): the mark is checked against the file without it, and
    // an extra entry, written whole with the rename, was covered beforehand.
    g_mark.tail_valid = !extra && MarkDescribesTailLocked();
    return true;
}

void Fail(const std::string& why) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    g_failed = true;
    LogPrintf("Signing record: %s; this member signs nothing more\n", why);
}

int64_t SteadyUs()
{
    return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
}

int64_t RawSteadyMs()
{
    return std::max<int64_t>(
        1,
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count());
}

int64_t EffectiveSteadyMs(int64_t steady_ms)
{
    std::function<int64_t()> test_clock;
    {
        LOCK(g_mutex);
        test_clock = g_steady_clock;
    }
    if (test_clock) return std::max<int64_t>(1, test_clock());
    return steady_ms >= 0 ? std::max<int64_t>(1, steady_ms) : RawSteadyMs();
}

//! The block `hash` at `height` in the check, created if new.
Held& HeldFor(const uint256& hash, int height, const uint256& parent, uint32_t anchor_height, const uint256& anchor_hash,
              bool from_disk, bool* cleared_from_disk_out = nullptr) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    if (cleared_from_disk_out) *cleared_from_disk_out = false;
    auto& at = g_held[height];
    auto it = at.find(hash);
    if (it == at.end()) {
        Held h;
        h.height = height;
        h.parent = parent;
        h.anchor_height = anchor_height;
        h.anchor_hash = anchor_hash;
        h.from_disk = from_disk;
        it = at.emplace(hash, h).first;
    } else if (!from_disk && it->second.from_disk) {
        it->second.from_disk = false; // known again in this run
        if (cleared_from_disk_out) *cleared_from_disk_out = true;
    }
    return it->second;
}

//! Hold `e`'s block in the signing check (it locks its height).
void HoldEntry(const PosSigningEntry& e, bool from_disk) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    if (!e.Locks()) return;
    // A legacy share for a block at a round-certificate height counts nowhere
    // (§14): the rounds alone certify there.
    if (e.kind == (uint8_t)PosSignKind::SHARE && PosRoundCertsApply(g_genesis, e.height)) return;
    bool cleared_from_disk = false;
    Held& h = HeldFor(e.block_hash, e.height, e.parent_hash, e.anchor_height, e.anchor_hash, from_disk, &cleared_from_disk);
    h.signed_here = true;
    if (e.kind == (uint8_t)PosSignKind::ESCAPE_SIG) h.escape_signed = true;
    if (e.kind == (uint8_t)PosSignKind::PRECOMMIT) h.precommitted = true;
    if (cleared_from_disk) ++g_binding_epoch;
}

struct WindowRef {
    int tip_height{-1};
    std::optional<uint32_t> tip_anchor_height;
};

//! Whether a block anchored at `anchor_height` at `height` is past the window
//! below the reference point `ref` (the tip's anchor, or with no anchoring,
//! the tip's height).
bool PastWindow(uint64_t ref, uint32_t anchor_height, int height)
{
    const uint64_t key = (g_con_bitcoin_anchor || height < 0) ? anchor_height : (uint64_t)height;
    return ref > key + POS_SIGNING_RECORD_WINDOW;
}

//! Anchor-aware PastWindow for holds whose floor anchor height may be unknown (-1).
bool PastWindow(const WindowRef& ref, int32_t anchor_height, int height)
{
    if (g_con_bitcoin_anchor) {
        if (!ref.tip_anchor_height.has_value() || anchor_height < 0) return false;
        return (uint64_t)*ref.tip_anchor_height > (uint64_t)anchor_height + POS_SIGNING_RECORD_WINDOW;
    }
    if (ref.tip_height < 0 || height < 0) return false;
    return (uint64_t)ref.tip_height > (uint64_t)height + POS_SIGNING_RECORD_WINDOW;
}

//! After the record dropped entries: a block keeps binding while a live entry
//! signs it or while it is certified (the index answers for it); a certified
//! block alone leaves only past the window below `ref`.
void PruneHeld(uint64_t ref) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    std::set<uint256> live;
    std::set<uint256> live_escape;
    std::set<uint256> live_precommit;
    for (const Stored& s : g_entries) {
        if (s.dropped || !s.entry.Locks()) continue;
        if (s.entry.kind == (uint8_t)PosSignKind::SHARE && PosRoundCertsApply(g_genesis, s.entry.height)) continue;
        live.insert(s.entry.block_hash);
        if (s.entry.kind == (uint8_t)PosSignKind::ESCAPE_SIG) live_escape.insert(s.entry.block_hash);
        if (s.entry.kind == (uint8_t)PosSignKind::PRECOMMIT) live_precommit.insert(s.entry.block_hash);
    }
    for (auto h = g_held.begin(); h != g_held.end();) {
        for (auto b = h->second.begin(); b != h->second.end();) {
            Held& held = b->second;
            held.signed_here = live.count(b->first) > 0;
            held.escape_signed = live_escape.count(b->first) > 0;
            held.precommitted = live_precommit.count(b->first) > 0;
            const bool keep = held.signed_here || (held.certified && !PastWindow(ref, held.anchor_height, held.height));
            b = keep ? std::next(b) : h->second.erase(b);
        }
        h = h->second.empty() ? g_held.erase(h) : std::next(h);
    }
}

void PruneHighRoundLocked(const WindowRef& window_ref, bool& floors_changed_out) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    floors_changed_out = false;
    g_high_round.clear();
    for (const Stored& s : g_entries) {
        if (s.dropped) continue;
        if (PosSigningKindHasRound(s.entry.kind)) {
            NoteRound(s.entry.height, s.entry.parent_hash, s.entry.round);
        }
    }
    for (auto it = g_recovered_round_floors.begin(); it != g_recovered_round_floors.end();) {
        if (g_hold.active || !PastWindow(window_ref, it->anchor_height, it->height)) {
            NoteRound(it->height, it->parent, it->round);
            ++it;
        } else {
            it = g_recovered_round_floors.erase(it);
            floors_changed_out = true;
        }
    }
    for (const PosSigningDamage& d : g_damage) {
        if (!d.header_trusted || !d.round) continue;
        if (g_hold.active || !PastWindow(window_ref, /*anchor_height=*/-1, d.height)) {
            NoteRound(d.height, d.parent, *d.round);
        }
    }
}

void CoalescePendingCertQueueLocked() EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    ++g_cert_prune_seq;
    g_cert_rewrite_needed = true;
    g_cert_write_queue.clear();
    g_queued_cert_hashes.clear();
    std::set<int> active_unpersisted_heights;
    for (const auto& [hash, rec] : g_cert_records) {
        if (!g_persisted_cert_hashes.count(hash)) {
            active_unpersisted_heights.insert(rec.height);
        }
    }
    for (auto it = g_height_enqueued_seq.begin(); it != g_height_enqueued_seq.end();) {
        if (it->second <= g_cert_committed_seq || !active_unpersisted_heights.count(it->first)) {
            it = g_height_enqueued_seq.erase(it);
        } else {
            ++it;
        }
    }
}

void ScheduleHoldPersistLocked() EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    if (!g_record_loaded) return;
    ++g_cert_hold_enqueued_seq;
    if (g_cert_hold_record.flags == 0) {
        g_cert_hold_write_needed = false;
        g_cert_hold_remove_needed = true;
        g_cert_hold_remove_seq = g_cert_hold_enqueued_seq;
    } else {
        g_cert_hold_write_needed = true;
        g_cert_hold_remove_needed = false;
    }
    if (g_cert_io_active) {
        g_cert_io_poke = true;
        g_cert_io_cv.notify_one();
    }
}

//! Window-only pruning of poscerts.dat records & g_persisted_cert_hashes via PastWindow.
void PruneCertsLocked(uint64_t ref) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    size_t pruned = 0;
    for (auto it = g_cert_records.begin(); it != g_cert_records.end();) {
        if (PastWindow(ref, it->second.anchor_height, it->second.height)) {
            g_persisted_cert_hashes.erase(it->first);
            // Past the window nothing is held for it, on disk or here: the
            // stand-ins no longer wait for it to be written.
            g_hold_release_certs.erase(it->first);
            it = g_cert_records.erase(it);
            ++pruned;
        } else {
            ++it;
        }
    }
    if (pruned > 0 && g_record_loaded) {
        CoalescePendingCertQueueLocked();
        if (g_cert_io_active) g_cert_io_cv.notify_one();
    }
    if (g_certs_capacity_exceeded && !g_certs_unrecoverable_startup_error &&
        g_cert_records.size() < POS_MAX_PERSISTED_CERTS &&
        PastWindow(ref, g_cert_hold_record.overflow_anchor_height, g_cert_hold_record.overflow_height)) {
        g_certs_capacity_exceeded = false;
        g_cert_hold_record.flags &= ~POS_CERT_HOLD_CAPACITY;
        g_cert_hold_record.overflow_height = 0;
        g_cert_hold_record.overflow_anchor_height = 0;
        g_certs_fatal_error = false;
        CoalescePendingCertQueueLocked();
        ScheduleHoldPersistLocked();
    }
}

void DropDamagedHoldStandInsLocked() EXCLUSIVE_LOCKS_REQUIRED(g_mutex);

struct PosCertPersistence {
    //! Strictly leaf I/O mutex: acquired ONLY outside cs_main, m_gossip_mutex, and g_mutex.
    std::mutex m_io_mutex;
    std::mutex m_lifecycle_mutex;
    std::thread m_thread;

    ~PosCertPersistence() { Stop(); }

    bool WriteHoldFileIo(const fs::path& hold_path, const fs::path& hold_tmp_path, const fs::path& datadir_path,
                         const PosCertHoldRecord& hold_rec, const std::function<bool(FILE*)>& sync_hook,
                         std::string& why)
    {
        FILE* f = fsbridge::fopen(hold_tmp_path, "wb");
        if (!f) {
            why = "cannot open " + fs::PathToString(hold_tmp_path);
            return false;
        }
        const std::vector<std::byte> fr = CertHoldFrame(hold_rec);
        const bool wrote = WriteAll(f, fr);
        const bool hooked = wrote && (!sync_hook || sync_hook(f));
        const bool committed = hooked && FileCommit(f);
        const bool closed = (fclose(f) == 0);
        if (!(committed && closed)) {
            std::error_code ec;
            fs::remove(hold_tmp_path, ec);
            why = !wrote ? "cannot write " + fs::PathToString(hold_tmp_path)
                  : !committed ? "cannot sync " + fs::PathToString(hold_tmp_path)
                               : "cannot close " + fs::PathToString(hold_tmp_path);
            return false;
        }
        if (!RenameOver(hold_tmp_path, hold_path)) {
            std::error_code ec;
            fs::remove(hold_tmp_path, ec);
            why = "cannot rename " + fs::PathToString(hold_tmp_path);
            return false;
        }
        return SyncDirectory(datadir_path, why);
    }

    bool RemoveHoldFileIo(const fs::path& hold_path, const fs::path& hold_tmp_path, const fs::path& hold_merge_path,
                          const fs::path& datadir_path, std::string& why)
    {
        std::error_code ec;
        fs::remove(hold_tmp_path, ec);
        if (ec) {
            why = strprintf("cannot remove %s (%s)", fs::PathToString(hold_tmp_path), ec.message());
            return false;
        }
        fs::remove(hold_merge_path, ec);
        if (ec) {
            why = strprintf("cannot remove %s (%s)", fs::PathToString(hold_merge_path), ec.message());
            return false;
        }
        const bool exists_before = PathExists(hold_path, ec);
        if (ec) {
            why = strprintf("cannot stat %s (%s)", fs::PathToString(hold_path), ec.message());
            return false;
        }
        if (exists_before) {
            fs::remove(hold_path, ec);
            if (ec) {
                why = strprintf("cannot remove %s (%s)", fs::PathToString(hold_path), ec.message());
                return false;
            }
            const bool exists_after = PathExists(hold_path, ec);
            if (ec || exists_after) {
                why = ec ? strprintf("cannot stat %s (%s)", fs::PathToString(hold_path), ec.message())
                         : "cannot remove " + fs::PathToString(hold_path);
                return false;
            }
            if (!SyncDirectory(datadir_path, why)) return false;
        }
        return true;
    }

    bool ReadHoldFileIo(const fs::path& src_path, PosCertHoldRecord& out_rec)
    {
        FILE* f = fsbridge::fopen(src_path, "rb");
        if (!f) return false;
        std::vector<std::byte> data;
        std::byte buf[4096];
        size_t n = 0;
        bool oversize = false;
        while ((n = fread(buf, 1, sizeof(buf), f)) > 0) {
            if (data.size() + n > MAX_HOLD_PAYLOAD + 12) {
                oversize = true;
                break;
            }
            data.insert(data.end(), buf, buf + n);
        }
        const bool read_bad = ferror(f);
        const bool closed = (fclose(f) == 0);
        if (read_bad || !closed || oversize || data.size() < 12) return false;
        uint32_t magic = 0, len = 0, sum = 0;
        std::memcpy(&magic, &data[0], 4);
        std::memcpy(&len, &data[4], 4);
        if (magic != CERT_HOLD_MAGIC || len > MAX_HOLD_PAYLOAD || data.size() != 12 + (size_t)len) return false;
        std::memcpy(&sum, &data[8 + len], 4);
        const Span<const std::byte> payload(&data[8], len);
        if (Checksum(payload) != sum) return false;
        try {
            CDataStream st(payload, SER_DISK, CLIENT_VERSION);
            st >> out_rec;
            return st.empty() && out_rec.flags != 0;
        } catch (const std::exception&) {
            return false;
        }
    }

    bool RewriteFileIo(const fs::path& certs_path, const fs::path& tmp_path, const fs::path& datadir_path,
                       const std::vector<PosCertRecord>& records, const std::function<bool(FILE*)>& sync_hook,
                       uint64_t& out_bytes, std::string& why)
    {
        FILE* f = fsbridge::fopen(tmp_path, "wb");
        if (!f) {
            why = "cannot open " + fs::PathToString(tmp_path);
            return false;
        }
        uint64_t bytes = 0;
        bool ok = true;
        for (const PosCertRecord& rec : records) {
            const std::vector<std::byte> fr = CertFrame(rec);
            ok = ok && WriteAll(f, fr);
            bytes += fr.size();
        }
        const bool hooked = ok && (!sync_hook || sync_hook(f));
        const bool committed = hooked && FileCommit(f);
        const bool closed = (fclose(f) == 0);
        if (!(committed && closed)) {
            std::error_code ec;
            fs::remove(tmp_path, ec);
            why = !ok ? "cannot write " + fs::PathToString(tmp_path)
                  : !committed ? "cannot sync " + fs::PathToString(tmp_path)
                               : "cannot close " + fs::PathToString(tmp_path);
            return false;
        }
        if (!RenameOver(tmp_path, certs_path)) {
            std::error_code ec;
            fs::remove(tmp_path, ec);
            why = "cannot rename " + fs::PathToString(tmp_path);
            return false;
        }
        if (!SyncDirectory(datadir_path, why)) return false;
        out_bytes = bytes;
        return true;
    }

    void ThreadLoop()
    {
        while (true) {
            std::vector<std::pair<uint64_t, PosCertRecord>> batch;
            std::vector<PosCertRecord> rewrite_snapshot;
            bool do_rewrite = false;
            bool has_cert_work = false;
            bool want_hold_write = false;
            bool defer_hold_write = false;
            bool want_hold_remove = false;
            PosCertHoldRecord hold_snapshot;
            uint64_t hold_seq_taken = 0;
            uint64_t max_seq_covered = 0;
            uint64_t snapshot_enqueued_seq = 0;
            uint64_t prune_seq_taken = 0;
            uint64_t last_good_len = 0;
            bool file_created = false;
            fs::path certs_path, tmp_path, alt_tmp_path, hold_path, hold_tmp_path, hold_merge_path, datadir_path;
            std::function<bool(FILE*)> sync_hook;
            {
                WAIT_LOCK(g_mutex, lock);
                const auto can_remove_hold = [&]() EXCLUSIVE_LOCKS_REQUIRED(g_mutex) {
                    return g_cert_hold_remove_needed && !g_cert_hold_write_needed &&
                           !g_cert_rewrite_needed && g_cert_write_queue.empty() &&
                           g_cert_hold_enqueued_seq == g_cert_hold_remove_seq;
                };
                const auto any_work = [&]() EXCLUSIVE_LOCKS_REQUIRED(g_mutex) {
                    const bool cert_w = !g_certs_unrecoverable_startup_error && (!g_cert_write_queue.empty() || g_cert_rewrite_needed);
                    const bool hold_w = g_cert_hold_write_needed || can_remove_hold();
                    return hold_w || cert_w;
                };
                if (g_certs_last_io_failed && any_work()) {
                    g_cert_io_cv.wait_for(lock, std::chrono::milliseconds(50), [&]() EXCLUSIVE_LOCKS_REQUIRED(g_mutex) {
                        return g_cert_io_stop || g_cert_io_poke;
                    });
                } else {
                    g_cert_io_cv.wait(lock, [&]() EXCLUSIVE_LOCKS_REQUIRED(g_mutex) {
                        return g_cert_io_stop || g_cert_io_poke || any_work();
                    });
                }
                const bool poked = g_cert_io_poke;
                g_cert_io_poke = false;
                has_cert_work = !g_certs_unrecoverable_startup_error && (!g_cert_write_queue.empty() || g_cert_rewrite_needed);
                defer_hold_write = g_cert_hold_write_needed && has_cert_work &&
                                   g_cert_hold_on_disk && !(g_cert_hold_record.flags & POS_CERT_HOLD_CAPACITY);
                want_hold_write = g_cert_hold_write_needed && !defer_hold_write;
                want_hold_remove = !want_hold_write && !has_cert_work && can_remove_hold();
                if (!want_hold_write && !want_hold_remove && !has_cert_work) {
                    if (poked || g_certs_unrecoverable_startup_error) {
                        ++g_cert_io_attempts;
                        g_cert_flush_cv.notify_all();
                    }
                    if (g_cert_io_stop) break;
                    continue;
                }
                if (g_cert_io_stop && !want_hold_write && !want_hold_remove && (g_certs_last_io_failed || ShutdownRequested())) {
                    break;
                }
                hold_snapshot = g_cert_hold_record;
                hold_seq_taken = g_cert_hold_enqueued_seq;
                prune_seq_taken = g_cert_prune_seq;
                snapshot_enqueued_seq = g_cert_enqueued_seq;
                last_good_len = g_certs_last_good_len;
                file_created = g_certs_file_created;
                certs_path = CertsPath();
                tmp_path = CertsTmpPath();
                alt_tmp_path = CertsAltTmpPath();
                hold_path = CertsHoldPath();
                hold_tmp_path = CertsHoldTmpPath();
                hold_merge_path = CertsHoldMergePath();
                datadir_path = gArgs.GetDataDirNet();
                sync_hook = g_cert_sync_hook;

                if (has_cert_work) {
                    do_rewrite = g_cert_rewrite_needed || !file_created;
                    if (do_rewrite) {
                        max_seq_covered = snapshot_enqueued_seq;
                    } else {
                        for (const auto& item : g_cert_write_queue) {
                            max_seq_covered = std::max(max_seq_covered, item.first);
                            if (g_cert_records.count(item.second.block_hash)) {
                                batch.push_back(item);
                            }
                        }
                    }
                    rewrite_snapshot.reserve(g_cert_records.size());
                    for (const auto& [_, rec] : g_cert_records) {
                        rewrite_snapshot.push_back(rec);
                    }
                }
            }

            bool hold_ok = true;
            bool cert_ok = true;
            bool used_rewrite = do_rewrite;
            bool created_on_disk = file_created;
            uint64_t new_good_len = last_good_len;
            std::string why;
            {
                std::lock_guard<std::mutex> io_lock(m_io_mutex);
                if (want_hold_write) {
                    hold_ok = WriteHoldFileIo(hold_path, hold_tmp_path, datadir_path, hold_snapshot, sync_hook, why);
                }
                if (hold_ok && has_cert_work) {
                    if (!used_rewrite) {
                        std::error_code ec;
                        const bool certs_exists = PathExists(certs_path, ec);
                        if (ec) {
                            cert_ok = false;
                            why = strprintf("cannot stat %s (%s)", fs::PathToString(certs_path), ec.message());
                        } else if (!certs_exists) {
                            used_rewrite = true;
                        }
                    }
                    if (cert_ok && !used_rewrite && batch.empty()) {
                        cert_ok = true;
                    } else if (cert_ok && !used_rewrite) {
                        FILE* f = fsbridge::fopen(certs_path, "r+b");
                        bool can_append = f != nullptr;
#ifndef WIN32
                        if (can_append && ftruncate(fileno(f), (off_t)last_good_len) != 0) {
                            can_append = false;
                        }
#endif
                        if (can_append && fseek(f, (long)last_good_len, SEEK_SET) != 0) {
                            can_append = false;
                        }
                        if (!can_append) {
                            if (f) fclose(f);
                            used_rewrite = true;
                        } else {
                            std::vector<std::byte> buf;
                            for (const auto& [_, rec] : batch) {
                                const std::vector<std::byte> fr = CertFrame(rec);
                                buf.insert(buf.end(), fr.begin(), fr.end());
                            }
                            const bool wrote = WriteAll(f, buf);
                            const bool hooked = wrote && (!sync_hook || sync_hook(f));
                            const bool committed = hooked && FileCommit(f);
                            const bool closed = (fclose(f) == 0);
                            if (!(committed && closed)) {
                                cert_ok = false;
                                why = !wrote ? "cannot write " + fs::PathToString(certs_path)
                                      : !committed ? "cannot sync " + fs::PathToString(certs_path)
                                                   : "cannot close " + fs::PathToString(certs_path);
                            } else {
                                new_good_len = last_good_len + buf.size();
                                created_on_disk = true;
                            }
                        }
                    }
                    if (cert_ok && used_rewrite) {
                        max_seq_covered = std::max(max_seq_covered, snapshot_enqueued_seq);
                        std::error_code ec;
                        const bool certs_exists = PathExists(certs_path, ec);
                        if (ec) {
                            cert_ok = false;
                            why = strprintf("cannot stat %s (%s)", fs::PathToString(certs_path), ec.message());
                        } else if (rewrite_snapshot.empty() && !certs_exists) {
                            cert_ok = true;
                            new_good_len = 0;
                            created_on_disk = false;
                        } else {
                            cert_ok = RewriteFileIo(certs_path, tmp_path, datadir_path, rewrite_snapshot, sync_hook, new_good_len, why);
                            if (cert_ok) {
                                created_on_disk = true;
                                std::error_code rem_ec;
                                fs::remove(alt_tmp_path, rem_ec);
                            }
                        }
                    }
                }
                if (want_hold_remove) {
                    hold_ok = RemoveHoldFileIo(hold_path, hold_tmp_path, hold_merge_path, datadir_path, why);
                }
            }

            {
                LOCK(g_mutex);
                ++g_cert_io_attempts;
                if (want_hold_write) {
                    if (hold_ok) {
                        g_cert_hold_on_disk = true;
                        g_cert_hold_committed_seq = std::max(g_cert_hold_committed_seq, hold_seq_taken);
                        if (g_cert_hold_enqueued_seq == hold_seq_taken) {
                            g_cert_hold_write_needed = false;
                        }
                    } else {
                        g_cert_hold_failed_seq = std::max(g_cert_hold_failed_seq, hold_seq_taken);
                    }
                } else if (defer_hold_write && !cert_ok) {
                    g_cert_hold_failed_seq = std::max(g_cert_hold_failed_seq, hold_seq_taken);
                }
                if (!hold_ok || !cert_ok) {
                    if (!g_certs_write_failed) {
                        LogPrintf("Signing record: failed to persist %s (%s); producer signing held until sync succeeds\n",
                                  fs::PathToString(certs_path), why);
                    }
                    g_certs_write_failed = true;
                    g_certs_last_io_failed = true;
                    g_cert_flush_cv.notify_all();
                    if (g_cert_io_stop) break;
                    continue;
                }
                g_certs_last_io_failed = false;
                if (want_hold_remove) {
                    g_cert_hold_on_disk = false;
                    g_cert_hold_committed_seq = std::max(g_cert_hold_committed_seq, hold_seq_taken);
                    if (g_cert_hold_enqueued_seq == hold_seq_taken) {
                        g_cert_hold_remove_needed = false;
                    }
                }
                if (has_cert_work) {
                    g_certs_last_good_len = new_good_len;
                    g_certs_file_created = created_on_disk;
                    if (used_rewrite) {
                        g_persisted_cert_hashes.clear();
                        for (const PosCertRecord& rec : rewrite_snapshot) {
                            if (g_cert_records.count(rec.block_hash)) {
                                g_persisted_cert_hashes.insert(rec.block_hash);
                            }
                        }
                        if (g_cert_prune_seq == prune_seq_taken) {
                            g_cert_rewrite_needed = false;
                        }
                    } else {
                        for (const auto& [_, rec] : batch) {
                            if (g_cert_records.count(rec.block_hash)) {
                                g_persisted_cert_hashes.insert(rec.block_hash);
                            }
                        }
                    }
                    while (!g_cert_write_queue.empty() && g_cert_write_queue.front().first <= max_seq_covered) {
                        g_queued_cert_hashes.erase(g_cert_write_queue.front().second.block_hash);
                        g_cert_write_queue.pop_front();
                    }
                    g_cert_committed_seq = std::max(g_cert_committed_seq, max_seq_covered);
                    for (auto it = g_height_enqueued_seq.begin(); it != g_height_enqueued_seq.end();) {
                        it = (it->second <= g_cert_committed_seq) ? g_height_enqueued_seq.erase(it) : std::next(it);
                    }
                    // An ended hold for an unreadable end of the record keeps
                    // its stand-ins until the certificates that decided it are
                    // on disk: these may be the last of them. g_mutex alone is
                    // held here, as by every other writer of the record.
                    DropDamagedHoldStandInsLocked();
                }
                if (g_certs_write_failed && !g_certs_fatal_error &&
                    !g_cert_hold_write_needed && !g_cert_hold_remove_needed &&
                    !g_cert_rewrite_needed && g_cert_write_queue.empty()) {
                    LogPrintf("Signing record: %s sync recovered; producer signing unblocked\n", fs::PathToString(certs_path));
                    g_certs_write_failed = false;
                }
                g_cert_flush_cv.notify_all();
                if (g_cert_io_stop && g_cert_write_queue.empty() && !g_cert_rewrite_needed &&
                    !g_cert_hold_write_needed && !g_cert_hold_remove_needed) {
                    break;
                }
            }
        }
    }

    void Start()
    {
        std::lock_guard<std::mutex> guard(m_lifecycle_mutex);
        if (m_thread.joinable()) return;
        {
            LOCK(g_mutex);
            g_cert_io_stop = false;
            g_cert_io_poke = false;
            g_cert_io_active = true;
        }
        m_thread = std::thread(&util::TraceThread, "pos-cert-io", [this] { ThreadLoop(); });
    }

    void Stop()
    {
        std::lock_guard<std::mutex> guard(m_lifecycle_mutex);
        {
            LOCK(g_mutex);
            g_cert_io_stop = true;
            g_cert_io_active = false;
            g_cert_io_cv.notify_all();
            g_cert_flush_cv.notify_all();
        }
        if (m_thread.joinable()) m_thread.join();
    }
};

PosCertPersistence g_cert_io;

//! What the check makes of a held block now, from the node's state.
struct Verdict {
    PosAnchorStanding anchor{PosAnchorStanding::STANDS};
    bool ignored{false};  //!< this node cannot judge it, and it binds nothing
    bool for_good{false}; //!< certified, and this node could still accept it: binds the height for good
    bool invalid{false};  //!< it or an ancestor is invalid here, for a reason other than Bitcoin
    bool anchor_judged{false}; //!< the parent chain gave a verdict on its own anchor
    uint64_t revivals{0};      //!< PosIndexState::revivals
    PosIndexStanding index{PosIndexStanding::UNKNOWN}; //!< what the block index said, before the marks were judged
    //! UNDECIDED: the anchor the daemon has not judged (the block's own, or the
    //! one an anchor watcher's mark names), and which of the two.
    uint32_t undecided_height{0};
    uint256 undecided_hash;
    bool undecided_mark{false};
    //! GONE: the anchors of this block's history the parent chain says now are
    //! replaced (its own, or one a watcher's mark names).
    std::vector<std::pair<uint32_t, uint256>> gone;
};

//! The parent chain's answer on one anchor in this check: nothing on a node
//! that does not watch Bitcoin.
using AnchorAnswer = std::function<std::optional<PosAnchorStanding>(uint32_t height, const uint256& hash)>;

//! Judge a held block from what the block index said of it and the parent
//! chain's answers in this check (JudgeAll).
Verdict JudgeHeld(const Held& h, const PosIndexState& state, const AnchorAnswer& answer)
{
    Verdict v;
    PosIndexStanding idx = state.standing;
    v.index = idx;
    v.revivals = state.revivals;
    const bool anchored = g_con_bitcoin_anchor && !h.anchor_hash.IsNull();
    // The parent chain's verdict on the block's own anchor (nothing on a node
    // that does not watch Bitcoin).
    const std::optional<PosAnchorStanding> own = anchored ? answer(h.anchor_height, h.anchor_hash) : std::nullopt;
    if (idx == PosIndexStanding::ORPHANED) {
        // The anchor watcher dropped it, or an ancestor, because Bitcoin
        // replaced an anchor. Its mark persists on disk and only the watcher
        // clears it, once it can judge that anchor again, so the mark alone
        // may be from an earlier run, and Bitcoin may have returned since.
        // Releasing at once, with no escape round, is right only on what the
        // parent chain says now (Bitcoin anchoring is supreme, and it is a
        // current verdict); so each anchor a mark names is judged again, by
        // the daemon's answer in this check: a remembered "replaced" (the
        // watcher's cache, kept until its next tick) is no current verdict
        // either, since Bitcoin may have returned since.
        // What remains is Bitcoin returning in the instant after the answer:
        // the member then signs a rival of a block whose anchor stands again.
        // That is the honest there-and-back case the design accepts (a
        // committee that follows Bitcoin both ways signs two blocks at one
        // height, which is why there is no slashing), and its window is one
        // round trip to the daemon, not a poll of the anchor watcher.
        bool gone = own == PosAnchorStanding::GONE, undecided = false, no_verdict = state.orphan_anchors.empty();
        for (const auto& [height, anchor] : state.orphan_anchors) {
            const std::optional<PosAnchorStanding> a =
                g_con_bitcoin_anchor && !anchor.IsNull() ? answer(height, anchor) : std::nullopt;
            if (!a) {
                no_verdict = true;
            } else if (*a == PosAnchorStanding::GONE) {
                gone = true;
                v.gone.emplace_back(height, anchor);
            } else if (*a == PosAnchorStanding::UNDECIDED && !undecided) {
                undecided = true;
                v.undecided_height = height;
                v.undecided_hash = anchor;
            }
        }
        if (gone) {
            // Bitcoin replaced that anchor, now: it binds nothing for a block
            // that cannot share a history with it.
            if (own == PosAnchorStanding::GONE) v.gone.emplace_back(h.anchor_height, h.anchor_hash);
            v.anchor = PosAnchorStanding::GONE;
            return v;
        }
        if (no_verdict) {
            // A node that does not watch Bitcoin (the mark is from a run that
            // did): no verdict will come, so the mark is an invalid block like
            // any other, released after one round.
            idx = PosIndexStanding::FAILED;
        } else if (undecided) {
            // The daemon does not answer, or has not synced that far: no
            // current verdict, so the block binds as a block whose anchor is
            // not yet judged does. (The judge asks the daemon itself, so at a
            // start a daemon that answers gives the verdict before the
            // watcher's first tick.) Released as gone on the mark alone, a
            // restarted member would sign a rival of a certified block that
            // Bitcoin had returned to while it was stopped.
            v.anchor = PosAnchorStanding::UNDECIDED;
            v.undecided_mark = true;
            return v;
        } else {
            // Bitcoin stands on every anchor the marks name: they are stale,
            // and the watcher revives the branch at its next tick. Judged as
            // the block is otherwise: valid, or failed for another reason.
            idx = state.failed_otherwise ? PosIndexStanding::FAILED : PosIndexStanding::OFF_ACTIVE;
        }
    }
    v.invalid = idx == PosIndexStanding::FAILED;
    if (!anchored) {
        v.for_good = h.certified && !v.invalid;
        return v;
    }
    if (!own) {
        // No watcher: this node cannot judge an anchor, but it follows a
        // Bitcoin reorganization through its own active chain.
        if (v.invalid) {
            // Invalid here: the ordinary escape, one query and one round, for
            // every kind of entry (certified only, signed in this run, known
            // from the disk) and on every path. An invalidation is the
            // operator's recovery step and the release it owes is one round,
            // whatever this node can say about Bitcoin; letting it go at once
            // would let a restarted member that signed and certified X sign
            // and certify a rival at the moment it invalidates X.
            return v;
        }
        // Valid: a certified block binds while it is on the active chain, and
        // not otherwise: a certificate whose body never connected here, or
        // one that left the active chain, binds nothing, since nothing this
        // node does would ever tell it that Bitcoin replaced that block's
        // anchor. A block signed in this run stands, as the share-lock always
        // held it. Anything else known only from the disk binds nothing: this
        // node cannot tell whether Bitcoin has since replaced its anchor.
        v.for_good = h.certified && idx == PosIndexStanding::ACTIVE;
        v.ignored = !v.for_good && !(h.signed_here && !h.from_disk);
        return v;
    }
    v.anchor = *own;
    v.anchor_judged = true;
    if (v.anchor == PosAnchorStanding::GONE) v.gone.emplace_back(h.anchor_height, h.anchor_hash);
    if (v.anchor == PosAnchorStanding::UNDECIDED) {
        v.undecided_height = h.anchor_height;
        v.undecided_hash = h.anchor_hash;
    }
    v.for_good = h.certified && !v.invalid && v.anchor == PosAnchorStanding::STANDS;
    return v;
}

//! Judge held blocks: what the block index says of each, then one question
//! to the parent chain about every anchor they need (each block's own, and
//! each anchor a watcher's mark names), each anchor named once, whatever the
//! number of blocks and marks naming it. g_mutex NOT held: the index judge
//! takes cs_main, and the anchor judge may wait for the daemon, at most
//! PosSigningDaemonBudgetMs() for the whole check.
std::vector<Verdict> JudgeAll(const PosAnchorJudge& judge, const PosIndexJudge& index,
                              const std::vector<std::pair<uint256, Held>>& held)
{
    std::vector<PosIndexState> states;
    states.reserve(held.size());
    std::vector<std::pair<uint32_t, uint256>> anchors;
    std::map<std::pair<uint32_t, uint256>, size_t> slot;
    const auto need = [&](uint32_t height, const uint256& hash) {
        if (hash.IsNull()) return;
        if (slot.emplace(std::make_pair(height, hash), anchors.size()).second) anchors.emplace_back(height, hash);
    };
    for (const auto& [hash, h] : held) {
        states.push_back(index ? index(hash, h.parent) : PosIndexState{});
        if (!g_con_bitcoin_anchor) continue;
        need(h.anchor_height, h.anchor_hash);
        if (states.back().standing == PosIndexStanding::ORPHANED) {
            for (const auto& [height, anchor] : states.back().orphan_anchors) need(height, anchor);
        }
    }
    std::optional<std::vector<PosAnchorStanding>> answers;
    if (judge && !anchors.empty()) {
        answers = judge(anchors);
        // One answer per anchor, or none: anything else is no verdict.
        if (answers && answers->size() != anchors.size()) {
            answers = std::vector<PosAnchorStanding>(anchors.size(), PosAnchorStanding::UNDECIDED);
        }
    }
    const AnchorAnswer answer = [&](uint32_t height, const uint256& hash) -> std::optional<PosAnchorStanding> {
        if (!answers) return std::nullopt;
        const auto it = slot.find({height, hash});
        if (it == slot.end()) return PosAnchorStanding::UNDECIDED;
        return (*answers)[it->second];
    };
    std::vector<Verdict> out;
    out.reserve(held.size());
    for (size_t i = 0; i < held.size(); ++i) out.push_back(JudgeHeld(held[i].second, states[i], answer));
    return out;
}

//! Whether `h`'s escape still holds. A certified block escapes only while it
//! is not accepted here (invalid, or off the active chain of a node that does
//! not watch Bitcoin); if failure marks were cleared since, it may have been
//! valid again in between, with no check to see it, and its next failure
//! owes a round of its own, as one that a check saw revived does.
bool EscapeHolds(const Held& h, const Verdict& v)
{
    return h.escaped && !(h.certified && v.revivals != h.escaped_revivals);
}

//! Whether the hold for an unreadable end of the record holds `height` now:
//! from its floor to its top (or up from its floor, with no top), and not yet
//! decided there.
bool DamagedHoldCovers(int height) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    return g_hold.active && height >= g_hold.floor && (g_hold.top < 0 || height <= g_hold.top) &&
           !g_hold.released.count(height);
}

//! Keep the hold's summary for getsigningrecord: the lowest height still held,
//! and when its bound began.
void RefreshDamagedHoldView() EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    int h = g_hold.floor;
    for (auto it = g_hold.released.lower_bound(h); it != g_hold.released.end() && *it == h; ++it) ++h;
    g_hold.height = (g_hold.top >= 0 && h > g_hold.top) ? -1 : h;
    const auto start = g_hold.bound_starts.find(g_hold.height);
    g_hold.bound_start_ms = start != g_hold.bound_starts.end() ? start->second : 0;
}

//! Drop the stand-ins of an ended damaged-entry hold, and rewrite the file
//! without them so that a later start does not hold again, once no
//! certificate that decided one of its heights is still to be written to
//! poscerts.dat. Until then a stop finds them at the next start, which holds
//! the range again and decides each certified height again as it reads its
//! certificate. Called when the hold ends, and by the certificate writer each
//! time it has synced poscerts.dat (g_mutex alone held, as by every other
//! writer of the record).
void DropDamagedHoldStandInsLocked() EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    for (auto it = g_hold_release_certs.begin(); it != g_hold_release_certs.end();) {
        it = g_persisted_cert_hashes.count(*it) ? g_hold_release_certs.erase(it) : std::next(it);
    }
    if (!g_hold_stand_ins_kept || !g_hold_release_certs.empty()) return;
    g_hold_stand_ins_kept = false;
    for (Stored& s : g_entries) {
        if (!s.dropped && s.entry.kind == (uint8_t)PosSignKind::UNREADABLE) {
            s.dropped = true;
            g_dropped_bytes += s.bytes;
        }
    }
    LogPrintf("Signing record: the stand-ins for the unreadable entry (heights %d to %d) leave the record: every " /* Continued */
              "certificate that decided one of them is on disk\n", g_hold.floor, g_hold.top);
    std::string why;
    if (!RewriteLocked(nullptr, why)) Fail(why);
}

//! End the damaged-entry hold: every height it covered was decided there, and
//! it refuses nothing from now on. Its stand-in entries leave the record
//! only once every certificate that decided one of those heights is on disk
//! (DropDamagedHoldStandInsLocked). Dropped first, a stop before such a
//! certificate reached poscerts.dat would leave neither it nor the stand-ins,
//! and the next start would hold nothing.
void EndDamagedHold(const std::string& how) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    if (!g_hold.active) return;
    LogPrintf("Signing record: the hold for an unreadable entry ends at height %d (it held heights %d to %d, each until " /* Continued */
              "it was decided there): %s\n", g_hold.height, g_hold.floor, g_hold.top, how);
    g_hold.active = false;
    g_hold.released.clear();
    g_hold.bound_starts.clear();
    g_hold_stand_ins_kept = true;
    DropDamagedHoldStandInsLocked();
    if (g_hold_stand_ins_kept) {
        LogPrintf("Signing record: the hold's stand-ins stay in the record until %u certificate(s) that decided its " /* Continued */
                  "heights are on disk\n", (unsigned)g_hold_release_certs.size());
    }
}

//! `height`, held, is decided there (`how`), by the certificates `by_certs`
//! if any: it leaves the hold, alone. Every other height stays as it was. Once
//! every height from the floor to the top has left, the hold ends.
void ReleaseDamagedHeight(int height, const std::string& how, const std::vector<uint256>& by_certs) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    if (!DamagedHoldCovers(height)) return;
    g_hold.released.insert(height);
    g_hold.bound_starts.erase(height);
    for (const uint256& hash : by_certs) {
        if (!g_persisted_cert_hashes.count(hash)) g_hold_release_certs.insert(hash);
    }
    if (g_hold.top >= 0 && (int64_t)g_hold.released.size() >= (int64_t)g_hold.top - g_hold.floor + 1) {
        g_hold.height = height; // the last one decided
        EndDamagedHold(how);
        return;
    }
    RefreshDamagedHoldView();
    LogPrint(BCLog::VALIDATION, "Signing record: height %d leaves the hold for an unreadable entry (%s); the lowest height " /* Continued */
             "still held is %d\n", height, how, g_hold.height);
}

//! Every held height decided since it was last looked at leaves the hold: a
//! certificate at it reached the node, or (with `now_ms`) its own bound ran
//! out. Nothing here looks at any other height.
void SweepDamagedHold(std::optional<int64_t> now_ms) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    if (!g_hold.active) return;
    struct Decided {
        int height;
        const char* how;
        bool certified;
    };
    std::vector<Decided> decided;
    for (auto it = g_certified_heights.lower_bound(g_hold.floor);
         it != g_certified_heights.end() && (g_hold.top < 0 || *it <= g_hold.top); ++it) {
        if (!g_hold.released.count(*it)) decided.push_back({*it, "a certificate at that height reached this node", true});
    }
    if (now_ms) {
        for (const auto& [height, start] : g_hold.bound_starts) {
            if (*now_ms - start >= g_hold.bound_ms && !g_certified_heights.count(height)) {
                decided.push_back({height, "one window and two rounds passed there with a peer and no certificate", false});
            }
        }
    }
    // The certificates kept for each height a certificate decided: the hold's
    // stand-ins wait for them to be on disk.
    std::map<int, std::vector<uint256>> certs_at;
    if (std::any_of(decided.begin(), decided.end(), [](const Decided& d) { return d.certified; })) {
        for (const auto& [hash, rec] : g_cert_records) {
            if (rec.height >= g_hold.floor && (g_hold.top < 0 || rec.height <= g_hold.top)) certs_at[rec.height].push_back(hash);
        }
    }
    for (const Decided& d : decided) {
        if (!g_hold.active) break;
        ReleaseDamagedHeight(d.height, d.how, d.certified ? certs_at[d.height] : std::vector<uint256>{});
    }
}

//! The damaged-entry hold's part of the check, for a signature at `height`
//! (-1: unknown). Returns a refusal, or nothing. Every height the hold covers
//! is held on its own: it leaves only when a certificate at it reaches the
//! node, or when its own bound (one window and two rounds since the node was
//! first asked to sign there with a peer connected) runs out with none. A
//! check at one height never frees another: neither a probe at the floor
//! (the heights above it stay held) nor a signature asked above the top (the
//! heights below it stay held, for a reorganization back to them).
std::optional<std::string> DamagedHoldRefuses(int height, int64_t now_ms) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    if (!g_hold.active) return std::nullopt;
    SweepDamagedHold(now_ms);
    if (!g_hold.active) return std::nullopt;
    if (height < 0) {
        return std::string("this member's signing record ended with an unreadable entry, whose height is unknown, so it "
                           "cannot tell where a block given by hash alone would stand: give the block");
    }
    if (!DamagedHoldCovers(height)) return std::nullopt;
    auto start = g_hold.bound_starts.find(height);
    if (start == g_hold.bound_starts.end() && g_peers && g_peers() > 0) {
        start = g_hold.bound_starts.emplace(height, now_ms).first;
        LogPrintf("Signing record: holding height %d for an unreadable entry: signing nothing there until it is certified, " /* Continued */
                  "or for %d ms from now with a peer\n", height, (int)g_hold.bound_ms);
    }
    if (start != g_hold.bound_starts.end() && now_ms - start->second >= g_hold.bound_ms) {
        ReleaseDamagedHeight(height, "one window and two rounds passed there with a peer and no certificate", {});
        return std::nullopt;
    }
    RefreshDamagedHoldView();
    const std::string range = g_hold.top >= 0 ? strprintf("any height from %d to %d", g_hold.floor, g_hold.top)
                                              : strprintf("any height from %d up (no height mark bounds it)", g_hold.floor);
    return strprintf("this member's signing record ended with an unreadable entry that may name a block it signed at %s; "
                     "it signs nothing at height %d until that height is certified, or for %d ms there with a peer",
                     range, height, (int)g_hold.bound_ms);
}

void EndCertsDamagedHold(const char* how) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    if (!g_certs_damaged_hold.active) return;
    LogPrintf("Signing record: the hold for a damaged certificate record ends (floor %d, held %d): %s\n",
              g_certs_damaged_hold.floor, g_certs_damaged_hold.height, how);
    g_certs_damaged_hold.active = false;
    g_certs_damaged_hold.floor_anchor_height = -1;
    g_cert_hold_record.flags &= ~POS_CERT_HOLD_DAMAGED;
    g_cert_hold_record.floor_height = 0;
    g_cert_hold_record.floor_anchor_height = -1;
    g_cert_hold_record.damaged_bytes = 0;
    g_cert_hold_record.copy.clear();
    ScheduleHoldPersistLocked();
}

void MaybeReleaseCertsDamagedHoldPastWindowLocked(const WindowRef& ref) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    if (!g_certs_damaged_hold.active) return;
    const int protected_top = std::max(g_certs_damaged_hold.floor, g_certs_damaged_hold.height);
    if (PastWindow(ref, g_certs_damaged_hold.floor_anchor_height, protected_top)) {
        EndCertsDamagedHold("the active chain advanced past the damaged-record window");
    }
}

std::optional<std::string> CertsDamagedHoldRefuses(int height, int64_t now_ms) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    if (!g_certs_damaged_hold.active) return std::nullopt;
    if (g_certs_damaged_hold.bound_start_ms == 0 && g_peers && g_peers() > 0) {
        g_certs_damaged_hold.bound_start_ms = now_ms;
    }
    if (g_certs_damaged_hold.bound_start_ms != 0 &&
        now_ms - g_certs_damaged_hold.bound_start_ms >= g_certs_damaged_hold.bound_ms) {
        EndCertsDamagedHold("one window and two rounds passed with a peer and no certificate");
        return std::nullopt;
    }
    if (height < 0) {
        return std::string("this member's certificate record (poscerts.dat) was damaged, whose height is unknown, so it "
                           "cannot tell where a block given by hash alone would stand: give the block");
    }
    if (height <= g_certs_damaged_hold.floor) {
        return strprintf("this member's certificate record (poscerts.dat) was damaged and may name a certified block at "
                         "or below height %d; it signs nothing at height %d while the hold is active",
                         g_certs_damaged_hold.floor, height);
    }
    if (g_certs_damaged_hold.height < 0) {
        g_certs_damaged_hold.height = g_certs_hold_tip_noted ? (g_certs_damaged_hold.floor + 1) : height;
        LogPrintf("Signing record: holding up to height %d (floor %d) for a damaged certificate record: signing nothing there until certified or %d ms with a peer pass\n",
                  g_certs_damaged_hold.height, g_certs_damaged_hold.floor, (int)g_certs_damaged_hold.bound_ms);
    }
    if (height > g_certs_damaged_hold.height) {
        return std::nullopt;
    }
    if (height < g_certs_damaged_hold.height) {
        return strprintf("this member's certificate record (poscerts.dat) was damaged and may name a certified block at "
                         "height %d; it signs nothing below held height %d while the hold is active",
                         height, g_certs_damaged_hold.height);
    }
    if (g_runtime_certified_heights.count(height)) {
        return std::nullopt;
    }
    return strprintf("this member's certificate record (poscerts.dat) was damaged and may name a certified block at "
                     "height %d; it signs nothing there until that height is certified or for %d ms with a peer",
                     height, (int)g_certs_damaged_hold.bound_ms);
}

//! Whether the block to sign cannot share a Bitcoin history with a held block,
//! one of whose anchors (`gone`: its own or an ancestor's) Bitcoin replaced. Two
//! anchors share a history only if one is an ancestor of the other, so this
//! holds when:
//!  - the block to sign is anchored at least as high as the replaced anchor and
//!    its chain holds a different block at that height. This reads only the
//!    ancestry of the block to sign, so it holds for a replaced anchor this
//!    node's daemon never received;
//!  - or it is anchored lower, and the replaced anchor's own chain holds a
//!    different block at that lower height (Bitcoin moved to a shorter branch).
//!    This reads the replaced anchor's ancestry, so it needs its header; a
//!    daemon that never received it gives no answer.
//! Then no chain contains both, whatever Bitcoin does next. No answer counts as
//! "it can".
bool CannotShareHistory(const PosSigningEntry& entry, const std::vector<std::pair<uint32_t, uint256>>& gone,
                        const PosAnchorAncestorReader& reader)
{
    if (!reader || entry.anchor_hash.IsNull()) return false;
    for (const auto& [height, anchor] : gone) {
        if (anchor.IsNull()) continue;
        if (entry.anchor_height >= height) {
            const std::optional<uint256> at = reader(entry.anchor_height, entry.anchor_hash, height);
            if (at && *at != anchor) return true;
        } else {
            const std::optional<uint256> at = reader(height, anchor, entry.anchor_height);
            if (at && *at != entry.anchor_hash) return true;
        }
    }
    return false;
}

PosSignCheck RunCheck(const PosSigningEntry& entry, int64_t now_ms, const PosTipBindingSnapshot& tip_snap, std::vector<uint256>& queries)
{
    const int tip_height = tip_snap.tip_height;
    PosSignCheck out;
    out.height = entry.height;
    // A proposal binds nothing (it certifies only with the shares of others,
    // who each run this check), and an uncertified block this member signed
    // does not stop it (every member proposes at every height). It is still
    // refused by the hold for an unreadable last entry, and by a block at its
    // height that this node holds a verified full certificate for: that
    // height is decided, and a proposal there is a leader's signature on a
    // rival of a certified block.
    const bool proposal = entry.kind == (uint8_t)PosSignKind::PROPOSAL;
    // A leader's stored proposal binds nothing either, and is refused only by a
    // certified block (§12).
    const bool certified_only = proposal || entry.kind == (uint8_t)PosSignKind::STORED_PROPOSAL;
    // The round votes (§8, §12), each held block judged as today's share-lock
    // judges a share, with its query and silent round:
    //  - an escape signature binds every later prevote, precommit and escape
    //    signature at its height, on any parent;
    //  - a precommit binds an escape signature on any parent, and a precommit
    //    on another parent (within its own parent the lock decides, §7);
    //  - a prevote is bound only by an escape signature or a certified block.
    const bool prevote = entry.kind == (uint8_t)PosSignKind::PREVOTE;
    const bool precommit = entry.kind == (uint8_t)PosSignKind::PRECOMMIT;
    const bool bare = entry.height < 0;
    // The check a producer runs before it has built its proposal names no
    // block: what it could conflict with is judged when the proposal is made.
    const bool no_block_yet = !bare && entry.block_hash.IsNull();
    // A block this member has already signed: its signature exists whatever
    // is decided here, so a replaced anchor of another block adds nothing
    // against signing it again.
    bool already_signed = false;

    PosAnchorJudge judge;
    PosAnchorAncestorReader ancestor;
    PosIndexJudge index;
    std::vector<std::pair<uint256, Held>> held;
    {
        LOCK(g_mutex);
        if (g_failed || g_certs_write_failed) {
            out.ok = false;
            out.why = POS_SIGNING_RECORD_WRITE_ERROR;
            return out;
        }
        if (tip_snap.has_epoch && g_binding_epoch != tip_snap.binding_epoch) {
            out.ok = false;
            out.why = "concurrent certificate or chain-state change; retry";
            return out;
        }
        if (auto refusal = DamagedHoldRefuses(entry.height, now_ms)) {
            out.ok = false;
            out.why = *refusal;
            return out;
        }
        if (auto cert_refusal = CertsDamagedHoldRefuses(entry.height, now_ms)) {
            out.ok = false;
            out.why = *cert_refusal;
            return out;
        }
        out.cert_gen = g_cert_gen;
        out.binding_epoch = g_binding_epoch;
        out.bare_tip_height = tip_height;
        judge = g_judge;
        ancestor = g_ancestor;
        index = g_index;
        if (!bare) {
            auto at = g_held.find(entry.height);
            if (at != g_held.end()) {
                const auto self = at->second.find(entry.block_hash);
                already_signed = self != at->second.end() && self->second.signed_here;
                for (const auto& [hash, h] : at->second) {
                    if (hash == entry.block_hash) continue;
                    if (certified_only && !h.certified) continue;
                    if (prevote && !h.certified && !h.escape_signed) continue;
                    if (precommit && !h.certified && !h.escape_signed && h.parent == entry.parent_hash) continue;
                    held.emplace_back(hash, h);
                    if (h.certified) out.checked_certified_hashes.insert(hash);
                }
            }
        } else {
            // A bare hash: the block's height is unknown, so it could be a
            // rival of any block at or above the active tip's height that
            // binds, the tip itself included: a hash this node does not know
            // cannot be told from a rival of a certified tip at its height.
            for (const auto& [height, at] : g_held) {
                if (height < tip_height) continue;
                for (const auto& [hash, h] : at) {
                    if (hash != entry.block_hash) {
                        held.emplace_back(hash, h);
                        if (h.certified) out.checked_certified_hashes.insert(hash);
                    }
                }
            }
        }
    }
    // Judged from the node's state now, with no record lock held.
    const std::vector<Verdict> verdicts = JudgeAll(judge, index, held);
    // For each block whose anchor Bitcoin replaced: whether the block to sign
    // is on a branch that cannot share a history with it. Asked here, with no
    // record lock held, since it may wait for the daemon.
    std::vector<bool> other_branch(held.size(), false);
    for (size_t i = 0; i < held.size(); ++i) {
        if (verdicts[i].ignored || verdicts[i].anchor != PosAnchorStanding::GONE) continue;
        other_branch[i] = no_block_yet || already_signed || CannotShareHistory(entry, verdicts[i].gone, ancestor);
    }
    const int64_t round_ms = PosSigningRoundMs();
    bool refused_for_good = false;
    LOCK(g_mutex);
    for (size_t i = 0; i < held.size(); ++i) {
        auto at = g_held.find(held[i].second.height);
        if (at == g_held.end()) continue;
        auto it = at->second.find(held[i].first);
        if (it == at->second.end()) continue;
        Held& h = it->second;
        const Verdict& v = verdicts[i];
        if (v.ignored) {
            h.state = "not judged";
            continue;
        }
        // Every block that binds is judged and has its grace started, so that
        // they all escape together; the refusal returned is the first, or the
        // first by a certified block, which binds for good.
        const auto refuse = [&](std::string why) {
            if (!out.ok && !(v.for_good && !refused_for_good)) return;
            refused_for_good = v.for_good;
            out.ok = false;
            out.bound = held[i].first;
            out.height = h.height;
            out.why = std::move(why);
        };
        if (v.anchor == PosAnchorStanding::GONE) {
            // §8, read as the lead ruled: an escape signature (never in a quorum
            // certificate, and its block losing to any quorum certificate at
            // its height) is released by its query and one silent round even
            // when its anchor was replaced and the block to sign could share
            // its Bitcoin history. A share, a precommit or a certified block
            // keeps R1's hold with no timer: revived, it could still gather a
            // quorum.
            const bool escape_only = h.escape_signed && !h.precommitted && !h.certified;
            const bool timed = !other_branch[i] && escape_only && !bare;
            if (h.state != "anchor gone" && h.state != "anchor gone, escape timed") {
                LogPrintf("Signing record: %s %s at height %d; Bitcoin replaced its anchor %s at %u, or one below it: it binds nothing for a block that cannot share a Bitcoin history with it\n",
                          h.signed_here ? "signed" : "certified", held[i].first.GetHex(), h.height, h.anchor_hash.GetHex(), h.anchor_height);
            }
            if (timed) {
                if (h.state != "anchor gone, escape timed") {
                    h.state = "anchor gone, escape timed";
                    h.escaped = false;
                    h.grace_start_ms = now_ms;
                    h.queried = false;
                }
                if (h.escaped) continue;
                if (!h.queried) {
                    h.queried = true;
                    if (!PosFinalityActiveAt(h.height)) queries.push_back(held[i].first);
                }
                if (now_ms - h.grace_start_ms >= round_ms) {
                    LogPrintf("Signing record: no certificate for %s at height %d within a round; its escape signature no longer holds the height\n",
                              held[i].first.GetHex(), h.height);
                    h.escaped = true;
                    continue;
                }
                refuse(strprintf("this member escape-signed %s at height %d, whose Bitcoin anchor %s at %u was replaced; it asked "
                                 "its peers for that block's certificate and signs no other block there for %d ms more",
                                 held[i].first.GetHex(), h.height, h.anchor_hash.GetHex(), h.anchor_height,
                                 (int)(h.grace_start_ms + round_ms - now_ms)));
                continue;
            }
            h.state = "anchor gone";
            h.escaped = false;
            h.grace_start_ms = 0;
            h.queried = false;
            if (!other_branch[i]) {
                // Bitcoin may return to that anchor, and this block could then
                // stand on one history with it. Neither Bitcoin's replacement
                // nor the timer frees the member for such a block.
                refuse(bare ? strprintf("msg is a block this node does not know, and %s %s at height %d lost its Bitcoin anchor: "
                                        "give the block (the block argument) so that the signing record can check it is on "
                                        "another Bitcoin branch", h.signed_here ? "this member signed" : "the certified block",
                                        held[i].first.GetHex(), h.height)
                           : strprintf("%s %s at height %d, whose Bitcoin anchor %s at %u was replaced; the block to sign, "
                                       "anchored at %u, can share a Bitcoin history with it, and is signed only on a chain "
                                       "holding another block at %u, or anchored below it off that anchor's ancestry",
                                       h.signed_here ? "this member signed" : "this node holds a full certificate for",
                                       held[i].first.GetHex(), h.height, h.anchor_hash.GetHex(), h.anchor_height,
                                       entry.anchor_height, h.anchor_height));
            }
            continue;
        }
        const auto bare_refusal = [&](const std::string& what) {
            return strprintf("msg is a block this node does not know, and %s %s at height %d binds that height%s: give "
                             "the block (the block argument) so that the signing record can check its height",
                             h.signed_here ? "this member signed" : "the certified block", held[i].first.GetHex(), h.height, what);
        };
        if (v.for_good) {
            // While it binds for good, no escape is under way: should it
            // become invalid here later, its release counts one round from the
            // first check that finds it so.
            h.escaped = false;
            h.grace_start_ms = 0;
            h.queried = false;
            h.state = "certified";
            refuse(bare ? bare_refusal("")
                   : h.signed_here
                       ? strprintf("this member signed %s at height %d, and this node holds a full certificate for it whose "
                                   "Bitcoin anchor stands", held[i].first.GetHex(), h.height)
                       : strprintf("this node holds a full certificate for %s at height %d, and its Bitcoin anchor stands",
                                   held[i].first.GetHex(), h.height));
            continue;
        }
        if (bare && !h.certified && !v.invalid) {
            // A block this member signed: the hash is refused until the block
            // is given, unless that block has escaped already. One invalid
            // here takes the escape below on this path too, as a certified
            // one does: an invalidation releases after one round on every
            // path.
            if (v.anchor == PosAnchorStanding::STANDS && EscapeHolds(h, v)) continue;
            refuse(bare_refusal(""));
            continue;
        }
        if (v.anchor == PosAnchorStanding::UNDECIDED) {
            const bool own_anchor = !v.undecided_mark;
            if (h.state != "undecided") {
                LogPrintf("Signing record: holding height %d: %s %s there; waiting for the parent chain to judge %s %s at %u\n",
                          h.height, h.signed_here ? "signed" : "certified", held[i].first.GetHex(),
                          own_anchor ? "its anchor" : "the anchor the anchor watcher dropped it for,",
                          v.undecided_hash.GetHex(), v.undecided_height);
            }
            h.state = "undecided";
            refuse(bare ? bare_refusal(" until the parent chain's daemon judges its Bitcoin anchor")
                        : strprintf("%s %s at height %d, and the parent chain's daemon has not judged %s %s at %u: "
                                    "it signs nothing else at that height until it does",
                                    h.signed_here ? "this member signed" : "this node holds a full certificate for",
                                    held[i].first.GetHex(), h.height,
                                    own_anchor ? "its Bitcoin anchor"
                                               : "the Bitcoin anchor that the anchor watcher dropped it for",
                                    v.undecided_hash.GetHex(), v.undecided_height));
            continue;
        }
        // The escape: an uncertified block this member signed, any block
        // invalid here (certified or not, signed in this run or known from
        // the disk, with or without the anchor watcher), or, on a node that
        // does not watch Bitcoin, a certified block this member signed in
        // this run that is off the active chain. By hash or with the block
        // alike.
        if (EscapeHolds(h, v)) {
            h.state = "escaped";
            continue;
        }
        if (h.escaped) {
            h.escaped = false;
            h.grace_start_ms = 0;
        }
        h.state = "binds";
        if (h.grace_start_ms == 0) {
            h.grace_start_ms = now_ms;
            h.queried = false;
        }
        if (!h.queried) {
            h.queried = true;
            if (!PosFinalityActiveAt(h.height)) queries.push_back(held[i].first);
        }
        if (now_ms - h.grace_start_ms >= round_ms) {
            LogPrintf("Signing record: no certificate for %s at height %d within a round; it no longer holds the height\n",
                      held[i].first.GetHex(), h.height);
            if (h.certified) {
                LogPrintf("Signing record: this member is about to sign a rival of %s at height %d, a block it holds a " /* Continued */
                          "full certificate for, because that block is invalid on this node; invalidating a "
                          "certified block is the operator's responsibility\n",
                          held[i].first.GetHex(), h.height);
            }
            h.escaped = true;
            h.escaped_revivals = v.revivals;
            h.state = "escaped";
            continue;
        }
        const int64_t left_ms = h.grace_start_ms + round_ms - now_ms;
        if (bare) {
            refuse(bare_refusal(strprintf(" for %d ms more (a block invalid on this node: it asked its peers for "
                                          "that block's certificate)", (int)left_ms)));
            continue;
        }
        refuse(strprintf("%s %s at height %d%s: it asked its peers for "
                         "that block's certificate and signs no other block there for %d ms more",
                         h.certified && v.invalid ? "this node holds a full certificate for" : "this member signed",
                         held[i].first.GetHex(), h.height,
                         v.invalid          ? ", a block invalid on this node"
                         : v.anchor_judged  ? ", and its Bitcoin anchor stands"
                                            : "",
                         (int)left_ms));
    }
    if (out.ok) {
        out.bound.SetNull();
        out.height = entry.height;
    }
    return out;
}

void SendQueries(const std::vector<uint256>& hashes)
{
    if (hashes.empty()) return;
    std::function<void(const uint256&)> query;
    {
        LOCK(g_mutex);
        query = g_query;
    }
    for (const uint256& h : hashes) {
        LogPrintf("PoS gossip: share-lock at %s — querying peers for a certificate\n", h.GetHex());
        if (query) query(h);
    }
}

std::mutex g_gate_mutex;
//! The finality journal's own lock, taken under cs_main. Not g_gate_mutex: a
//! gate takes cs_main while it holds that one.
Mutex g_journal_mutex;

} // namespace

bool PosSigningEntry::Locks() const
{
    if (height < 0) return false;
    // From the round-certificate height "signed" means precommitted,
    // escape-signed or shared (§12): a precommit and an escape signature hold
    // their height like a share, across parents and for the second arm.
    return kind == (uint8_t)PosSignKind::SHARE || kind == (uint8_t)PosSignKind::CERTIFIED ||
           kind == (uint8_t)PosSignKind::LEADER || kind == (uint8_t)PosSignKind::PARTIAL ||
           kind == (uint8_t)PosSignKind::RECERTIFY || kind == (uint8_t)PosSignKind::PRECOMMIT ||
           kind == (uint8_t)PosSignKind::ESCAPE_SIG;
}

bool PosSigningRoundKind(uint8_t kind)
{
    if (kind & POS_SIGN_WITHHELD) {
        const uint8_t vote = kind & ~POS_SIGN_WITHHELD;
        return vote == (uint8_t)PosSignKind::PREVOTE || vote == (uint8_t)PosSignKind::PRECOMMIT ||
               vote == (uint8_t)PosSignKind::ESCAPE_SIG;
    }
    return kind == (uint8_t)PosSignKind::PREVOTE || kind == (uint8_t)PosSignKind::PRECOMMIT ||
           kind == (uint8_t)PosSignKind::ESCAPE_SIG || kind == (uint8_t)PosSignKind::STORED_PROPOSAL;
}

bool PosSigningKindHasRound(uint8_t kind)
{
    if (kind & POS_SIGN_WITHHELD) {
        if (!PosSigningRoundKind(kind)) return false;
        kind &= ~POS_SIGN_WITHHELD;
    }
    return kind == (uint8_t)PosSignKind::PREVOTE || kind == (uint8_t)PosSignKind::PRECOMMIT;
}

bool PosSigningRecordWithheld(const PosSigningEntry& vote)
{
    if (!PosSigningRoundKind(vote.kind) || (vote.kind & POS_SIGN_WITHHELD) || vote.kind == (uint8_t)PosSignKind::STORED_PROPOSAL) return false;
    PosSigningEntry mark = vote;
    mark.kind = vote.kind | POS_SIGN_WITHHELD;
    return PosSigningRecordAppend(mark);
}

bool PosSigningRoundWithheld(uint8_t kind, const CPubKey& key, int height, const uint256& parent, uint32_t round,
                             const uint256& block)
{
    const uint8_t mark = kind | POS_SIGN_WITHHELD;
    const uint32_t r = PosSigningKindHasRound(kind) ? round : 0;
    LOCK(g_mutex);
    for (const Stored& s : g_entries) {
        const PosSigningEntry& e = s.entry;
        if (s.dropped || e.kind != mark || e.height != height || e.parent_hash != parent || e.round != r || e.block_hash != block) continue;
        if (std::find(e.signers.begin(), e.signers.end(), key) != e.signers.end()) return true;
    }
    return false;
}

PosSigningEntry PosSigningRoundEntryFor(PosSignKind kind, int height, const uint256& parent, uint32_t round,
                                        const uint256& block, uint32_t anchor_height, const uint256& anchor_hash,
                                        const CPubKey& key)
{
    assert(PosSigningRoundKind((uint8_t)kind));
    PosSigningEntry e;
    e.kind = (uint8_t)kind;
    e.block_hash = block;
    e.height = height;
    e.parent_hash = parent;
    e.round = PosSigningKindHasRound(e.kind) ? round : 0;
    e.anchor_height = anchor_height;
    e.anchor_hash = anchor_hash;
    e.time = GetTime();
    e.signers = {key};
    return e;
}

std::optional<uint32_t> PosSigningHighestRound(int height, const uint256& parent)
{
    LOCK(g_mutex);
    const auto it = g_high_round.find(std::make_pair(height, parent));
    if (it == g_high_round.end()) return std::nullopt;
    return it->second;
}

std::string PosSigningDamage::Describe() const
{
    if (!header_trusted) {
        return strprintf("an entry damaged at byte %u, header not trustworthy%s", (unsigned)offset, last ? " (the last entry)" : "");
    }
    return strprintf("an entry damaged at byte %u: kind %d at (height %d, parent %s, round %s)%s", (unsigned)offset, (int)kind,
                     height, parent.GetHex(), round ? strprintf("%u", *round) : std::string("none"), last ? " (the last entry)" : "");
}

std::vector<PosSigningDamage> PosSigningRecordDamage()
{
    LOCK(g_mutex);
    return g_damage;
}

PosAnchorRelation PosAnchorsRelate(const PosAnchorAncestorReader& reader, uint32_t a_height, const uint256& a,
                                   uint32_t b_height, const uint256& b)
{
    if (a_height == b_height) return a == b ? PosAnchorRelation::COMPARABLE : PosAnchorRelation::INCOMPARABLE;
    if (!reader) return PosAnchorRelation::UNKNOWN;
    const bool a_higher = a_height > b_height;
    const std::optional<uint256> at = a_higher ? reader(a_height, a, b_height) : reader(b_height, b, a_height);
    if (!at) return PosAnchorRelation::UNKNOWN;
    return *at == (a_higher ? b : a) ? PosAnchorRelation::COMPARABLE : PosAnchorRelation::INCOMPARABLE;
}

PosAnchorRelate PosSigningAnchorRelate()
{
    PosAnchorAncestorReader reader;
    {
        LOCK(g_mutex);
        reader = g_ancestor;
    }
    return [reader](uint32_t a_height, const uint256& a, uint32_t b_height, const uint256& b) {
        if (!reader) return a_height == b_height && a == b ? PosAnchorRelation::COMPARABLE : PosAnchorRelation::UNKNOWN;
        return PosAnchorsRelate(reader, a_height, a, b_height, b);
    };
}

PosLockState PosSigningRoundLockState(const CPubKey& key, int height, const uint256& parent)
{
    PosLockState st;
    std::vector<std::pair<uint256, std::pair<uint32_t, uint256>>> signed_blocks;
    PosAnchorJudge judge;
    {
        LOCK(g_mutex);
        judge = g_judge;
        for (const Stored& s : g_entries) {
            const PosSigningEntry& e = s.entry;
            if (s.dropped || e.height != height) continue;
            if (std::find(e.signers.begin(), e.signers.end(), key) == e.signers.end()) continue;
            if (e.kind == (uint8_t)PosSignKind::PRECOMMIT && e.parent_hash == parent) {
                st.precommits.push_back(PosRoundBlock{e.block_hash, e.anchor_height, e.anchor_hash, e.round});
            }
            if (e.kind == (uint8_t)PosSignKind::PRECOMMIT || e.kind == (uint8_t)PosSignKind::ESCAPE_SIG) {
                signed_blocks.push_back({e.block_hash, {e.anchor_height, e.anchor_hash}});
            }
        }
    }
    std::vector<std::pair<uint32_t, uint256>> anchors;
    for (const auto& [block, anchor] : signed_blocks) anchors.push_back(anchor);
    std::optional<std::vector<PosAnchorStanding>> standings;
    if (judge && !anchors.empty()) standings = judge(anchors);
    for (size_t i = 0; i < signed_blocks.size(); ++i) {
        // A judge that answers nothing: the node does not watch Bitcoin
        // (-validateanchor=0), and follows plain fork choice; its anchors are
        // not "undecided" (the daemon's own UNDECIDED answers are).
        const PosAnchorStanding standing = standings && i < standings->size() ? (*standings)[i] : PosAnchorStanding::STANDS;
        st.signed_at_height.emplace_back(signed_blocks[i].first, standing);
    }
    return st;
}

bool PosSigningRoundRecorded(uint8_t kind, const CPubKey& key, int height, const uint256& parent, uint32_t round)
{
    LOCK(g_mutex);
    for (const Stored& s : g_entries) {
        const PosSigningEntry& e = s.entry;
        if (s.dropped || e.kind != kind || e.height != height || e.parent_hash != parent || e.round != round) continue;
        if (std::find(e.signers.begin(), e.signers.end(), key) != e.signers.end()) return true;
    }
    return false;
}

PosLockAnswer PosRoundLockAllows(const PosLockState& st, const PosRoundBlock& v, uint32_t r, const PosAnchorRelate& relate)
{
    PosLockAnswer out;
    for (const auto& [block, standing] : st.signed_at_height) {
        if (standing == PosAnchorStanding::UNDECIDED) {
            out.verdict = PosLockVerdict::UNDECIDED_ANCHOR;
            out.binding = block;
            return out;
        }
    }
    const auto rel = [&](const PosRoundBlock& x, const PosRoundBlock& y) {
        return relate(x.anchor_height, x.anchor_hash, y.anchor_height, y.anchor_hash);
    };
    // ru: the last round each block was precommitted in.
    std::map<uint256, const PosRoundBlock*> last;
    for (const PosRoundBlock& p : st.precommits) {
        auto [it, fresh] = last.emplace(p.block, &p);
        if (!fresh && p.round > it->second->round) it->second = &p;
    }
    for (const auto& [block, u] : last) {
        if (block == v.block) continue;
        if (rel(*u, v) == PosAnchorRelation::INCOMPARABLE) continue; // (i)
        bool justified = false;                                      // (ii)
        for (const PosRoundBlock& w : st.polkas) {
            if (w.round < u->round || w.round >= r || w.block == u->block) continue;
            if (rel(w, *u) == PosAnchorRelation::COMPARABLE) {
                justified = true;
                break;
            }
        }
        if (!justified) {
            out.verdict = PosLockVerdict::LOCKED;
            out.binding = u->block;
            out.binding_round = u->round;
            return out;
        }
    }
    return out;
}

PosLockAnswer PosRoundMayPrecommit(const PosLockState& st, const PosRoundBlock& v, uint32_t r, const PosAnchorRelate& relate)
{
    bool polka = false;
    for (const PosRoundBlock& w : st.polkas) polka |= w.block == v.block && w.round == r;
    if (!polka) {
        PosLockAnswer out;
        out.verdict = PosLockVerdict::NO_POLKA;
        out.binding = v.block;
        out.binding_round = r;
        return out;
    }
    return PosRoundLockAllows(st, v, r, relate);
}

PosSigningEntry PosSigningEntryFor(PosSignKind kind, const CBlock& block, int height, std::vector<CPubKey> signers)
{
    PosSigningEntry e;
    e.kind = (uint8_t)kind;
    e.block_hash = block.GetHash();
    e.height = height;
    e.parent_hash = block.hashPrevBlock;
    e.anchor_height = block.m_anchor_height;
    e.anchor_hash = block.m_anchor_hash;
    e.time = GetTime();
    e.signers = std::move(signers);
    for (size_t i = 1; i < block.vtx.size(); ++i) {
        const uint256 txid = block.vtx[i]->GetHash();
        for (const CTxIn& in : block.vtx[i]->vin) e.spends.emplace_back(in.prevout, txid);
    }
    return e;
}

int64_t PosSigningRoundMs()
{
    const int64_t o = std::clamp<int64_t>(gArgs.GetIntArg("-posroundms", 0), 0, 60000);
    return o > 0 ? o : 700 + 35 * (int64_t)g_pos_committee_size;
}

int64_t PosSigningWindowMs()
{
    const int64_t o = std::clamp<int64_t>(gArgs.GetIntArg("-poswindowms", 0), 0, 60000);
    return o > 0 ? o : 500 + 25 * (int64_t)g_pos_committee_size;
}

int64_t PosRoundWindowMsFor(const std::string& network, int64_t option_ms, int committee_cap)
{
    const bool fixed = network == "test" || network == "sequentia";
    if (!fixed && option_ms > 0) return option_ms;
    return 500 + 25 * (int64_t)committee_cap;
}

int64_t PosRoundWindowMs()
{
    return PosRoundWindowMsFor(Params().NetworkIDString(), std::clamp<int64_t>(gArgs.GetIntArg("-poswindowms", 0), 0, 60000),
                               g_pos_committee_size);
}

int64_t PosSigningDaemonBudgetMs()
{
    const int64_t timeout_ms = 1000 * std::clamp<int64_t>(gArgs.GetIntArg("-mainchainrpctimeout", DEFAULT_MAINCHAIN_RPC_TIMEOUT),
                                                          1, MAX_MAINCHAIN_RPC_TIMEOUT);
    return std::min(timeout_ms, std::max<int64_t>(500, PosSigningRoundMs() / 2));
}

bool PosSigningRecordLoad(const uint256& genesis, std::string& error)
{
    g_cert_io.Stop();
    {
        LOCK(g_mutex);
        g_entries.clear();
        g_held.clear();
        g_certified_heights.clear();
        g_runtime_certified_heights.clear();
        g_hold = PosSigningDamagedHold{};
        g_hold_release_certs.clear();
        g_hold_stand_ins_kept = false;
        g_certs_damaged_hold = PosSigningDamagedHold{};
        g_damage.clear();
        g_recovered_round_floors.clear();
        g_high_round.clear();
        g_cert_gen = 0;
        g_binding_epoch = 0;
        g_genesis = genesis;
        g_file_bytes = 0;
        g_dropped_bytes = 0;
        g_cert_enqueued_seq = 0;
        g_cert_committed_seq = 0;
        g_cert_io_attempts = 0;
        g_height_enqueued_seq.clear();
        g_cert_records.clear();
        g_persisted_cert_hashes.clear();
        g_queued_cert_hashes.clear();
        g_cert_write_queue.clear();
        g_cert_rewrite_needed = false;
        g_cert_prune_seq = 0;
        g_certs_last_good_len = 0;
        g_certs_file_created = false;
        g_certs_write_failed = false;
        g_certs_last_io_failed = false;
        g_certs_fatal_error = false;
        g_certs_capacity_exceeded = false;
        g_certs_unrecoverable_startup_error = false;
        g_certs_hold_tip_noted = false;
        g_cert_hold_record = PosCertHoldRecord{};
        g_cert_hold_on_disk = false;
        g_cert_hold_write_needed = false;
        g_cert_hold_remove_needed = false;
        g_cert_hold_enqueued_seq = 0;
        g_cert_hold_remove_seq = 0;
        g_cert_hold_committed_seq = 0;
        g_cert_hold_failed_seq = 0;
        g_last_window_ref.reset();
        g_record_loaded = false;
        g_mark = HeightMark{};

        const fs::path path = RecordPath();
        FILE* f = fsbridge::fopen(path, "rb");
        if (!f) {
            std::error_code exists_ec;
            if (PathExists(path, exists_ec) || exists_ec) {
                error = "cannot open the signing record " + fs::PathToString(path);
                return false;
            }
            // No record: the files that describe one go with it, and the
            // first entry starts a new mark.
            std::error_code rm_ec;
            fs::remove(RecordFloorsPath(), rm_ec);
            fs::remove(RecordFloorsTmpPath(), rm_ec);
            fs::remove(RecordMarkPath(), rm_ec);
            fs::remove(RecordMarkTmpPath(), rm_ec);
        } else {
            std::vector<std::byte> data;
            {
                std::byte buf[65536];
                size_t n;
                while ((n = fread(buf, 1, sizeof(buf), f)) > 0) data.insert(data.end(), buf, buf + n);
                const bool bad = ferror(f);
                fclose(f);
                if (bad) {
                    error = "cannot read the signing record " + fs::PathToString(path);
                    return false;
                }
            }
            if (data.empty()) {
                std::error_code rm_ec;
                fs::remove(RecordFloorsPath(), rm_ec);
                fs::remove(RecordFloorsTmpPath(), rm_ec);
                fs::remove(RecordMarkPath(), rm_ec);
                fs::remove(RecordMarkTmpPath(), rm_ec);
            } else if (!LoadRecoveredRoundFloorsLocked(genesis, error)) {
                return false;
            }
            const size_t loaded_floors_count = g_recovered_round_floors.size();
            const std::string where = fs::PathToString(path);
            const auto magic_at = [&](size_t at) {
                uint32_t m;
                std::memcpy(&m, &data[at], 4);
                return m;
            };
            // A frame mark of a later format: "SGR" followed by a digit above 2.
            const auto newer = [](uint32_t m) {
                const uint8_t v = m >> 24;
                return (m & 0x00FFFFFF) == (FRAME_MAGIC & 0x00FFFFFF) && v > '2' && v <= '9';
            };
            const auto any_frame = [](uint32_t m) { return m == FRAME_MAGIC || m == FRAME_MAGIC_V2; };
            size_t pos = 0;
            bool torn = false;
            bool damaged = false;
            bool damaged_whole = false; //!< the unreadable last entry is whole in length
            uint64_t damaged_bytes = 0;
            bool chain_seen = false;
            size_t last_start = 0; //!< where the last readable entry (or the chain entry) starts
            while (pos < data.size()) {
                const size_t left = data.size() - pos;
                uint32_t magic = 0, len = 0, sum = 0;
                if (left >= 4) magic = magic_at(pos);
                if (left >= 4 && newer(magic)) {
                    error = strprintf("the signing record %s was written by a newer version of this software (entry format %c). "
                                      "Start that version again; or, once every height this member signed is certified and "
                                      "buried, move the file aside to start without it", where, (char)(magic >> 24));
                    return false;
                }
                if (left >= 4 && magic == FRAME_MAGIC_V2) {
                    // A round-bound entry (FrameV2). Cut short inside its fixed part,
                    // or before the end its trusted header gives: a write that never
                    // completed, as below.
                    if (left < V2_FIXED) {
                        torn = true;
                        LogPrintf("Signing record: dropping a last entry cut short (%u bytes): a write that never completed\n",
                                  (unsigned)left);
                        break;
                    }
                    const Span<const std::byte> head(&data[pos + 4], V2_HEADER);
                    uint32_t head_sum;
                    std::memcpy(&head_sum, &data[pos + 4 + V2_HEADER], 4);
                    PosSigningEntry e;
                    uint8_t version = 0;
                    uint32_t round = 0, body_len = 0;
                    bool head_ok = Checksum(head) == head_sum;
                    if (head_ok) {
                        CDataStream hs(head, SER_DISK, CLIENT_VERSION);
                        hs >> version >> e.kind >> e.height >> e.parent_hash >> round >> body_len;
                        // A trustworthy header that names a later entry version, or a
                        // kind this version does not know, was written by a newer
                        // version of this software: never read it as damage (that
                        // would cut out what may be a vote that left), and never
                        // rewrite the file. Refused whether the entry is whole or cut
                        // short: either way a newer binary wrote this record, and
                        // running an older one on it is the downgrade to refuse.
                        if (version > ROUND_ENTRY_VERSION || !PosSigningRoundKind(e.kind)) {
                            error = strprintf("the signing record %s was written by a newer version of this software (entry format 2, "
                                              "version %u, kind %u, at byte %u). Start that version again; or, once every height this "
                                              "member signed is certified and buried, move the file aside to start without it",
                                              where, (unsigned)version, (unsigned)e.kind, (unsigned)pos);
                            return false;
                        }
                        head_ok = body_len <= MAX_PAYLOAD;
                    }
                    if (head_ok && left < V2_FIXED + (size_t)body_len + 4) {
                        torn = true;
                        LogPrintf("Signing record: dropping a last entry cut short (%u bytes): a write that never completed\n",
                                  (unsigned)left);
                        break;
                    }
                    bool good = false;
                    if (head_ok && version == ROUND_ENTRY_VERSION && PosSigningRoundKind(e.kind) &&
                        // Whether an entry has a round is its kind's: every value of a
                        // prevote's or precommit's round is a round, 2^32 - 1 included.
                        (PosSigningKindHasRound(e.kind) || round == ROUND_NONE)) {
                        uint32_t v2_sum;
                        std::memcpy(&v2_sum, &data[pos + V2_FIXED + body_len], 4);
                        if (Checksum(Span<const std::byte>(&data[pos + 4], V2_HEADER + 4 + body_len)) == v2_sum) {
                            try {
                                CDataStream bs(Span<const std::byte>(&data[pos + V2_FIXED], body_len), SER_DISK, CLIENT_VERSION);
                                bs >> e.block_hash >> e.anchor_height >> e.anchor_hash >> e.time >> e.signers;
                                good = bs.empty();
                            } catch (const std::exception&) {
                                good = false;
                            }
                        }
                    }
                    if (!good) {
                        PosSigningDamage d;
                        d.header_trusted = head_ok;
                        d.offset = pos;
                        if (head_ok) {
                            d.kind = e.kind;
                            d.height = e.height;
                            d.parent = e.parent_hash;
                            if (PosSigningKindHasRound(e.kind)) d.round = round;
                            d.last = pos + V2_FIXED + (size_t)body_len + 4 == data.size();
                        } else {
                            d.last = true;
                            for (size_t at = pos + 1; at + 4 <= data.size(); ++at) {
                                if (any_frame(magic_at(at))) {
                                    d.last = false;
                                    break;
                                }
                            }
                        }
                        const bool last = d.last;
                        ReportDamaged(std::move(d));
                        // Today's behaviour, as for a legacy entry (below).
                        if (!last) {
                            error = strprintf("the signing record %s is damaged at byte %u. Once every height this member signed is "
                                              "certified and buried, move the file aside to start without it", where, (unsigned)pos);
                            return false;
                        }
                        damaged = true;
                        damaged_whole = head_ok;
                        damaged_bytes = left;
                        break;
                    }
                    if (!chain_seen) {
                        error = strprintf("the signing record %s names no chain. Move it aside if it is not this chain's; if it "
                                          "is, start without it only once every height this member signed is certified and buried", where);
                        return false;
                    }
                    e.round = PosSigningKindHasRound(e.kind) ? round : 0;
                    if (PosSigningKindHasRound(e.kind)) NoteRound(e.height, e.parent_hash, e.round);
                    Stored st;
                    st.entry = std::move(e);
                    st.bytes = V2_FIXED + (size_t)body_len + 4;
                    st.from_disk = true;
                    g_file_bytes += st.bytes;
                    g_entries.push_back(std::move(st));
                    last_start = pos;
                    pos += V2_FIXED + (size_t)body_len + 4;
                    continue;
                }
                // Cut short: fewer bytes than a frame's magic and length. No synced
                // entry starts there (each lies whole in the file, which a sync leaves
                // at least that long): a write that never completed, whose signature
                // never left the process (a signature leaves only after its entry is
                // synced), and nothing can follow it.
                if (left < 8) {
                    torn = true;
                    LogPrintf("Signing record: dropping a last entry cut short (%u bytes): a write that never completed\n",
                              (unsigned)left);
                    break;
                }
                std::memcpy(&len, &data[pos + 4], 4);
                // A legacy frame whose length runs past the end of the file is not
                // whole. No checksum covers that length, unlike a round entry's (whose
                // checked header carries it, above): a write that never completed and
                // a synced entry whose length a torn sector damaged look the same, and
                // the second may have been sent. So it is read as unreadable, below.
                bool whole = magic == FRAME_MAGIC && len <= MAX_PAYLOAD && left >= 12 + (size_t)len;
                bool good = false;
                PosSigningEntry e;
                if (whole) {
                    std::memcpy(&sum, &data[pos + 8 + len], 4);
                    const Span<const std::byte> payload(&data[pos + 8], len);
                    if (Checksum(payload) == sum) {
                        try {
                            CDataStream st(payload, SER_DISK, CLIENT_VERSION);
                            st >> e;
                            good = st.empty();
                        } catch (const std::exception&) {
                            good = false;
                        }
                    }
                }
                if (!good) {
                    // Unreadable: whole in length but failing its checksum, or not
                    // whole (a length past the end, or no frame at all). As the last
                    // entry it is either an append whose size reached the disk before
                    // its contents, or one cut short (its signature never left), or a
                    // synced entry that a torn sector or rot damaged (it may have): the
                    // node starts and holds (PosSigningDamagedHold). Anything readable
                    // after it means the file is damaged inside.
                    bool last;
                    if (whole) {
                        last = pos + 12 + (size_t)len == data.size();
                    } else {
                        last = true;
                        for (size_t at = pos + 1; at + 4 <= data.size(); ++at) {
                            if (any_frame(magic_at(at))) {
                                last = false;
                                break;
                            }
                        }
                    }
                    // A legacy frame has no header checksum: nothing in it can be trusted.
                    PosSigningDamage d;
                    d.offset = pos;
                    d.last = last;
                    ReportDamaged(std::move(d));
                    if (!last) {
                        error = strprintf("the signing record %s is damaged at byte %u. Once every height this member signed is "
                                          "certified and buried, move the file aside to start without it", where, (unsigned)pos);
                        return false;
                    }
                    damaged = true;
                    damaged_whole = whole;
                    damaged_bytes = left;
                    break;
                }
                if (!chain_seen) {
                    if (e.kind != (uint8_t)PosSignKind::CHAIN) {
                        error = strprintf("the signing record %s names no chain. Move it aside if it is not this chain's; if it "
                                          "is, start without it only once every height this member signed is certified and buried", where);
                        return false;
                    }
                    if (e.block_hash != genesis) {
                        error = strprintf("the signing record %s belongs to another chain (genesis %s; this node's is %s). It "
                                          "holds nothing here: move it aside, or start this node with that chain's data directory",
                                          where, e.block_hash.GetHex(), genesis.GetHex());
                        return false;
                    }
                    chain_seen = true;
                    g_file_bytes += 12 + len;
                    last_start = pos;
                    pos += 12 + (size_t)len;
                    continue;
                }
                if (e.kind == (uint8_t)PosSignKind::CHAIN) {
                    error = strprintf("the signing record %s is damaged at byte %u (a second chain entry). Once every height this "
                                      "member signed is certified and buried, move the file aside to start without it", where, (unsigned)pos);
                    return false;
                }
                Stored st;
                st.entry = std::move(e);
                st.bytes = 12 + len;
                st.from_disk = true;
                g_file_bytes += st.bytes;
                g_entries.push_back(std::move(st));
                last_start = pos;
                pos += 12 + (size_t)len;
            }
            if (!chain_seen && !g_entries.empty()) {
                error = "the signing record " + where + " names no chain";
                return false;
            }
            // The height mark, read once the record itself can be started on,
            // so that the record's own refusals come first.
            if (!data.empty() && !LoadMarkLocked(genesis, error)) return false;
            // The highest height of an entry read (stand-ins aside), and of any.
            int readable_top = -1;
            int record_top = -1;
            for (const Stored& st : g_entries) {
                record_top = std::max<int>(record_top, st.entry.height);
                if (st.entry.kind != (uint8_t)PosSignKind::UNREADABLE) readable_top = std::max<int>(readable_top, st.entry.height);
            }
            // The mark describes this record when it covers every height read and
            // no entry starts past the sector it names (every append since it was
            // written started there). Otherwise the record was written past it (by
            // a version that keeps no mark, or put in place by hand), and it
            // bounds nothing that was lost.
            const bool mark_describes = g_mark.on_disk && record_top <= g_mark.high &&
                                        (uint64_t)last_start <= (g_mark.tail_sector + 1) * RECORD_SECTOR_BYTES;
            if (g_mark.on_disk && !mark_describes) {
                LogPrintf("Signing record: the height mark does not describe the record (heights up to %d, sector %u; the " /* Continued */
                          "record holds an entry at height %d, and its last entry starts at byte %u): it is read as a record "
                          "with no mark\n", g_mark.high, (unsigned)g_mark.tail_sector, record_top, (unsigned)last_start);
            }
            // A hold found at an earlier start, from its stand-ins (STAND_IN_RANGE).
            bool held = false;
            bool unbounded = false;
            int hold_floor = std::numeric_limits<int>::max();
            int hold_top = -1;
            for (const Stored& st : g_entries) {
                if (st.entry.kind != (uint8_t)PosSignKind::UNREADABLE) continue;
                held = true;
                const int h = std::max<int>(0, st.entry.height);
                if (st.entry.block_hash == STAND_IN_RANGE) {
                    hold_floor = std::min(hold_floor, h);
                    hold_top = std::max(hold_top, h);
                } else if (st.entry.block_hash == STAND_IN_FROM) {
                    unbounded = true;
                    hold_floor = std::min(hold_floor, h);
                } else {
                    // An earlier version's stand-in: it held from its height with no
                    // bound above, and the lost entries may be below it as well.
                    unbounded = true;
                    hold_floor = 0;
                }
            }
            if (damaged) {
                // Keep the file as it was beside the record, for the operator.
                std::string copy = where + ".unreadable-" + strprintf("%d", GetTime());
                try {
                    fs::copy_file(path, fs::PathFromString(copy), fs::copy_options::overwrite_existing);
                } catch (const std::exception& ex) {
                    error = strprintf("cannot keep a copy of the signing record %s before rewriting it: %s", where, ex.what());
                    return false;
                }
                g_hold.copy = copy;
                g_hold.bytes = damaged_bytes;
                if (mark_describes) {
                    // Every lost entry is at or below the mark's high, and at or above
                    // the newest slot's low: the append the loss came from started in
                    // the sector that slot names (or at the start of the next), a torn
                    // write damages that sector and those after it, and every entry
                    // with a byte there or after it is at or above that low. Appends
                    // are not in height order, so the highest readable height bounds
                    // nothing on its own; the range is widened to it all the same.
                    const int top = std::max<int>(readable_top, g_mark.high);
                    int low = g_mark.low;
                    if (readable_top >= 0) low = std::min(low, readable_top);
                    if (low == MARK_NO_LOW) low = top; // nothing of a known height near the end
                    if (top >= 0) {
                        held = true;
                        hold_floor = std::min(hold_floor, std::max(0, low));
                        hold_top = std::max(hold_top, top);
                    } else {
                        LogPrintf("Signing record: the record never held an entry of a known height: its unreadable end " /* Continued */
                                  "holds no height\n");
                    }
                } else {
                    // No mark, or one that does not describe the record: nothing
                    // bounds the lost entries, above or below.
                    held = true;
                    unbounded = true;
                    hold_floor = 0;
                }
            }
            if (held) {
                g_hold.active = true;
                g_hold.floor = hold_floor;
                g_hold.top = unbounded ? -1 : hold_top;
                g_hold.bound_ms = PosSigningWindowMs() + 2 * PosSigningRoundMs();
                if (damaged) {
                    // The stand-ins say what is held: those of an earlier start are
                    // folded into the new ones, which the rewrite below makes durable.
                    for (Stored& st : g_entries) {
                        if (st.dropped || st.entry.kind != (uint8_t)PosSignKind::UNREADABLE) continue;
                        st.dropped = true;
                        g_dropped_bytes += st.bytes;
                    }
                    std::vector<std::pair<int, uint256>> stand_ins;
                    if (unbounded) {
                        stand_ins.emplace_back(g_hold.floor, STAND_IN_FROM);
                    } else {
                        stand_ins.emplace_back(g_hold.floor, STAND_IN_RANGE);
                        if (g_hold.top != g_hold.floor) stand_ins.emplace_back(g_hold.top, STAND_IN_RANGE);
                    }
                    for (const auto& [height, tag] : stand_ins) {
                        PosSigningEntry e;
                        e.kind = (uint8_t)PosSignKind::UNREADABLE;
                        e.block_hash = tag;
                        e.height = height;
                        e.time = GetTime();
                        Stored st;
                        st.entry = e;
                        st.bytes = Frame(e).size();
                        g_entries.push_back(std::move(st));
                    }
                }
                RefreshDamagedHoldView();
                const std::string heights =
                    g_hold.top >= 0
                        ? strprintf("at any height from %d to %d (the record's height mark)", g_hold.floor, g_hold.top)
                        : strprintf("at any height from %d up (the record has no height mark that describes it)", g_hold.floor);
                if (damaged) {
                    LogPrintf("Signing record: the last entry (%u bytes) is %s; a copy of the file is kept as %s. This member " /* Continued */
                              "signs nothing %s, each height until a certificate at it reaches this node, or for one window and "
                              "two rounds from its first check there with a peer\n", (unsigned)damaged_bytes,
                              damaged_whole ? "whole but unreadable" : "unreadable (its frame is damaged or runs past the end of the file)",
                              g_hold.copy, heights);
                } else {
                    LogPrintf("Signing record: an unreadable entry found at an earlier start still holds: this member signs " /* Continued */
                              "nothing %s, each height until a certificate at it reaches this node, or for %d ms from its first "
                              "check there with a peer\n", heights, (int)g_hold.bound_ms);
                }
            }
            for (const Stored& st : g_entries) HoldEntry(st.entry, /*from_disk=*/true);
            LogPrintf("Signing record: %u entries loaded, %u height(s) signed\n", (unsigned)g_entries.size(), (unsigned)g_held.size());
            if (g_recovered_round_floors.size() != loaded_floors_count || damaged) {
                std::string why;
                if (!SaveRecoveredRoundFloorsLocked(why)) {
                    error = "cannot persist signing record round floors: " + why;
                    return false;
                }
            }
            if (torn || damaged || (!chain_seen && !data.empty())) {
                // Rewrite now, so that no later entry is appended after the bad one.
                std::string why;
                if (!RewriteLocked(nullptr, why)) {
                    error = "cannot rewrite the signing record: " + why;
                    return false;
                }
            }
            // The mark covers every height the record holds an entry at, the
            // stand-ins with them.
            for (const Stored& st : g_entries) {
                if (!st.dropped) record_top = std::max<int>(record_top, st.entry.height);
            }
            g_mark.high = std::max<int32_t>(g_mark.high, record_top);
            if (g_hold.active && g_hold.top < 0) {
                // A hold with no top lives in its stand-in alone: a mark left on
                // disk would bound it at a later start that lost the stand-in. None
                // is kept, or written, until the hold ends.
                if (g_mark.on_disk) {
                    std::error_code rm_ec;
                    fs::remove(RecordMarkPath(), rm_ec);
                    std::string why;
                    if (rm_ec || !SyncDirectory(gArgs.GetDataDirNet(), why)) {
                        error = strprintf("cannot remove the signing record's height mark %s, which does not describe it: %s",
                                          fs::PathToString(RecordMarkPath()), rm_ec ? rm_ec.message() : why);
                        return false;
                    }
                    g_mark.on_disk = false;
                }
            } else if (g_mark.on_disk) {
                g_mark.tail_valid = mark_describes && MarkDescribesTailLocked();
                if (!mark_describes) {
                    // Written now to describe the record as it is.
                    std::string why;
                    const uint64_t sector = TailSector(g_file_bytes);
                    if (!WriteMarkLocked(/*exists=*/true, g_mark.high, TailLowLocked(sector), sector, why)) {
                        error = "cannot write the signing record's height mark: " + why;
                        return false;
                    }
                }
            }
        }
    }

    int initial_signed_floor = 0;
    int32_t initial_signed_anchor = -1;
    std::function<bool(FILE*)> startup_sync_hook;
    {
        LOCK(g_mutex);
        startup_sync_hook = g_cert_sync_hook;
        for (const Stored& st : g_entries) {
            if (st.entry.kind == (uint8_t)PosSignKind::CHAIN) continue;
            initial_signed_floor = std::max(initial_signed_floor, (int)st.entry.height);
            if (!st.entry.anchor_hash.IsNull() || st.entry.anchor_height > 0) {
                initial_signed_anchor = std::max<int32_t>(initial_signed_anchor, (int32_t)st.entry.anchor_height);
            }
        }
    }

    // Load companion window-retained poscerts.dat and durable hold marker poscerts.hold
    // under m_io_mutex (strictly outside g_mutex).
    std::vector<PosCertRecord> valid_certs;
    PosCertHoldRecord hold_record;
    bool certs_damaged = false;
    bool certs_damaged_from_hold = false;
    uint64_t certs_damaged_bytes = 0;
    std::string certs_copy;
    uint64_t certs_last_good_len = 0;
    bool certs_file_created = false;
    bool certs_write_failed = false;
    bool certs_fatal_error = false;
    bool certs_capacity_exceeded = false;
    bool certs_unrecoverable_startup_error = false;
    bool certs_rewrite_needed = false;
    bool cert_hold_write_needed = false;
    bool certs_hold_on_disk = false;
    {
        const fs::path certs_path = CertsPath();
        const fs::path certs_tmp_path = CertsTmpPath();
        const fs::path certs_alt_tmp_path = CertsAltTmpPath();
        const fs::path hold_path = CertsHoldPath();
        const fs::path hold_tmp_path = CertsHoldTmpPath();
        const fs::path hold_merge_path = CertsHoldMergePath();
        const fs::path datadir_path = gArgs.GetDataDirNet();
        const std::string certs_where = fs::PathToString(certs_path);
        std::lock_guard<std::mutex> io_lock(g_cert_io.m_io_mutex);

        // 1. Load any durable unresolved hold marker persisted by an earlier run.
        std::error_code hold_ec, hold_tmp_ec;
        const bool have_hold = PathExists(hold_path, hold_ec);
        const bool have_hold_tmp = PathExists(hold_tmp_path, hold_tmp_ec);
        {
            std::error_code merge_ec;
            fs::remove(hold_merge_path, merge_ec);
        }
        if (hold_ec || hold_tmp_ec) {
            LogPrintf("Signing record: ERROR: cannot stat durable hold marker (%s); halting producer signing fail-closed\n",
                      hold_ec ? hold_ec.message() : hold_tmp_ec.message());
            certs_damaged_from_hold = true;
            certs_capacity_exceeded = true;
            certs_unrecoverable_startup_error = true;
            certs_write_failed = true;
            certs_fatal_error = true;
            hold_record.flags = POS_CERT_HOLD_DAMAGED | POS_CERT_HOLD_CAPACITY;
        } else if (have_hold || have_hold_tmp) {
            PosCertHoldRecord loaded_hold, loaded_tmp;
            const bool hold_valid = have_hold && g_cert_io.ReadHoldFileIo(hold_path, loaded_hold);
            const bool tmp_valid = have_hold_tmp && g_cert_io.ReadHoldFileIo(hold_tmp_path, loaded_tmp);
            bool loaded_any = false;
            if (have_hold && !hold_valid) {
                LogPrintf("Signing record: ERROR: durable hold marker %s is unreadable; halting producer signing fail-closed\n",
                          fs::PathToString(hold_path));
                certs_damaged_from_hold = true;
                certs_capacity_exceeded = true;
                certs_unrecoverable_startup_error = true;
                certs_write_failed = true;
                certs_fatal_error = true;
                hold_record.flags = POS_CERT_HOLD_DAMAGED | POS_CERT_HOLD_CAPACITY;
                if (tmp_valid) {
                    hold_record.floor_height = loaded_tmp.floor_height;
                    hold_record.floor_anchor_height = loaded_tmp.floor_anchor_height;
                    hold_record.overflow_height = loaded_tmp.overflow_height;
                    hold_record.overflow_anchor_height = loaded_tmp.overflow_anchor_height;
                    hold_record.damaged_bytes = loaded_tmp.damaged_bytes;
                    hold_record.copy = loaded_tmp.copy;
                }
            } else if (have_hold && hold_valid && have_hold_tmp && tmp_valid) {
                hold_record.flags = loaded_hold.flags | loaded_tmp.flags;
                hold_record.floor_height = std::max(loaded_hold.floor_height, loaded_tmp.floor_height);
                const bool hold_has_dmg = (loaded_hold.flags & POS_CERT_HOLD_DAMAGED) != 0;
                const bool tmp_has_dmg = (loaded_tmp.flags & POS_CERT_HOLD_DAMAGED) != 0;
                if ((hold_has_dmg && loaded_hold.floor_anchor_height < 0) ||
                    (tmp_has_dmg && loaded_tmp.floor_anchor_height < 0)) {
                    hold_record.floor_anchor_height = -1;
                } else {
                    hold_record.floor_anchor_height = std::max(loaded_hold.floor_anchor_height, loaded_tmp.floor_anchor_height);
                }
                hold_record.overflow_height = std::max(loaded_hold.overflow_height, loaded_tmp.overflow_height);
                hold_record.overflow_anchor_height = std::max(loaded_hold.overflow_anchor_height, loaded_tmp.overflow_anchor_height);
                hold_record.damaged_bytes = std::max(loaded_hold.damaged_bytes, loaded_tmp.damaged_bytes);
                hold_record.copy = !loaded_tmp.copy.empty() ? loaded_tmp.copy : loaded_hold.copy;
                loaded_any = true;
                certs_hold_on_disk = true;
                std::string why;
                if (g_cert_io.WriteHoldFileIo(hold_path, hold_merge_path, datadir_path, hold_record, startup_sync_hook, why)) {
                    std::error_code rem_ec;
                    fs::remove(hold_tmp_path, rem_ec);
                    if (!rem_ec) (void)SyncDirectory(datadir_path, why);
                } else {
                    certs_write_failed = true;
                    cert_hold_write_needed = true;
                }
            } else if (have_hold && hold_valid) {
                hold_record = loaded_hold;
                loaded_any = true;
                certs_hold_on_disk = true;
                if (have_hold_tmp) {
                    LogPrintf("Signing record: WARNING: discarding unreadable temp hold marker %s while keeping valid %s\n",
                              fs::PathToString(hold_tmp_path), fs::PathToString(hold_path));
                    std::error_code rem_ec;
                    fs::remove(hold_tmp_path, rem_ec);
                }
            } else if (have_hold_tmp && tmp_valid) {
                hold_record = loaded_tmp;
                loaded_any = true;
                std::string why;
                bool promoted = false;
                if (FILE* sf = fsbridge::fopen(hold_tmp_path, "r+b")) {
                    const bool hooked = !startup_sync_hook || startup_sync_hook(sf);
                    const bool committed = hooked && FileCommit(sf);
                    const bool closed = (fclose(sf) == 0);
                    if (committed && closed && RenameOver(hold_tmp_path, hold_path) && SyncDirectory(datadir_path, why)) {
                        promoted = true;
                        certs_hold_on_disk = true;
                    }
                }
                if (!promoted) {
                    if (g_cert_io.WriteHoldFileIo(hold_path, hold_merge_path, datadir_path, hold_record, startup_sync_hook, why)) {
                        certs_hold_on_disk = true;
                        std::error_code rem_ec;
                        fs::remove(hold_tmp_path, rem_ec);
                    } else {
                        certs_write_failed = true;
                        cert_hold_write_needed = true;
                    }
                }
            } else {
                LogPrintf("Signing record: WARNING: discarding torn uncommitted hold marker %s\n",
                          fs::PathToString(hold_tmp_path));
                std::error_code rem_ec;
                fs::remove(hold_tmp_path, rem_ec);
            }

            if (loaded_any) {
                if (hold_record.flags & POS_CERT_HOLD_DAMAGED) {
                    certs_damaged_from_hold = true;
                    certs_damaged_bytes = hold_record.damaged_bytes;
                    certs_copy = hold_record.copy;
                }
                if (hold_record.flags & POS_CERT_HOLD_CAPACITY) {
                    certs_capacity_exceeded = true;
                    certs_write_failed = true;
                    certs_fatal_error = true;
                }
            }
        }

        const auto backup_unreadable = [&](const fs::path& src) {
            certs_copy = certs_where + ".unreadable-" + strprintf("%d", GetTime());
            try {
                fs::copy_file(src, fs::PathFromString(certs_copy), fs::copy_options::overwrite_existing);
            } catch (const std::exception& ex) {
                LogPrintf("Signing record: ERROR: cannot keep backup copy of %s: %s\n", fs::PathToString(src), ex.what());
            }
        };

        const auto remove_stale_temps = [&]() {
            std::error_code ec;
            fs::remove(certs_tmp_path, ec);
            fs::remove(certs_alt_tmp_path, ec);
        };

        const auto persist_startup_damaged_hold = [&](bool is_unrecoverable) {
            int computed_floor = std::max(initial_signed_floor, (int)hold_record.floor_height);
            int32_t parsed_certs_anchor = -1;
            for (const PosCertRecord& r : valid_certs) {
                computed_floor = std::max(computed_floor, (int)r.height);
                if (!r.anchor_hash.IsNull() || r.anchor_height > 0) {
                    parsed_certs_anchor = std::max<int32_t>(parsed_certs_anchor, (int32_t)r.anchor_height);
                }
            }
            const bool prior_anchor_unknown = certs_damaged_from_hold && hold_record.floor_anchor_height < 0;
            const bool first_load_anchor_unknown = !certs_damaged_from_hold && parsed_certs_anchor < 0;
            const int32_t computed_floor_anchor =
                (prior_anchor_unknown || first_load_anchor_unknown)
                    ? -1
                    : std::max({initial_signed_anchor, hold_record.floor_anchor_height, parsed_certs_anchor});
            hold_record.flags |= POS_CERT_HOLD_DAMAGED;
            hold_record.floor_height = computed_floor;
            hold_record.floor_anchor_height = computed_floor_anchor;
            hold_record.damaged_bytes = certs_damaged_bytes;
            if (!certs_copy.empty()) hold_record.copy = certs_copy;
            if (is_unrecoverable) {
                certs_unrecoverable_startup_error = true;
            }
            std::string why;
            if (!g_cert_io.WriteHoldFileIo(hold_path, hold_tmp_path, datadir_path, hold_record, startup_sync_hook, why)) {
                LogPrintf("Signing record: ERROR: cannot persist hold marker %s (%s)\n", fs::PathToString(hold_path), why);
                certs_write_failed = true;
                cert_hold_write_needed = true;
                return false;
            }
            certs_hold_on_disk = true;
            return true;
        };

        const auto load_certs_from = [&](const fs::path& src_path, bool is_temp_recovery) {
            const std::string src_where = fs::PathToString(src_path);
            FILE* cf = fsbridge::fopen(src_path, "rb");
            if (!cf) {
                LogPrintf("Signing record: ERROR: cannot open %s; holding producer signing conservatively\n", src_where);
                certs_damaged = true;
                certs_write_failed = true;
                certs_fatal_error = true;
                (void)persist_startup_damaged_hold(/*is_unrecoverable=*/true);
                return;
            }
            std::vector<std::byte> cdata;
            std::byte buf[65536];
            size_t n;
            bool oversize = false;
            while ((n = fread(buf, 1, sizeof(buf), cf)) > 0) {
                if (cdata.size() + n > POS_MAX_POSCERTS_FILE_BYTES) {
                    oversize = true;
                    break;
                }
                cdata.insert(cdata.end(), buf, buf + n);
            }
            const bool read_bad = ferror(cf);
            fclose(cf);
            if (read_bad) {
                LogPrintf("Signing record: ERROR: cannot read %s; holding producer signing conservatively\n", src_where);
                backup_unreadable(src_path);
                certs_damaged = true;
                certs_write_failed = true;
                certs_fatal_error = true;
                (void)persist_startup_damaged_hold(/*is_unrecoverable=*/true);
                return;
            }
            if (oversize) {
                LogPrintf("Signing record: ERROR: %s exceeds maximum startup size (%u bytes); backing up and halting producer signing\n",
                          src_where, (unsigned)POS_MAX_POSCERTS_FILE_BYTES);
                backup_unreadable(src_path);
                certs_damaged = true;
                certs_damaged_bytes = POS_MAX_POSCERTS_FILE_BYTES;
                certs_write_failed = true;
                certs_fatal_error = true;
                (void)persist_startup_damaged_hold(/*is_unrecoverable=*/true);
                return;
            }

            const auto magic_at = [&](size_t at) {
                uint32_t m;
                std::memcpy(&m, &cdata[at], 4);
                return m;
            };
            const auto newer = [](uint32_t m) {
                const uint8_t v = m >> 24;
                return (m & 0x00FFFFFF) == (CERT_FRAME_MAGIC & 0x00FFFFFF) && v > '1' && v <= '9';
            };
            std::map<uint256, size_t> slot_by_hash;
            size_t pos = 0;
            size_t valid_prefix_bytes = 0;
            bool certs_torn = false;
            bool had_duplicates = false;
            bool cap_exceeded = false;
            while (pos < cdata.size()) {
                const size_t left = cdata.size() - pos;
                uint32_t magic = 0, len = 0, sum = 0;
                if (left >= 4) magic = magic_at(pos);
                if (left >= 4 && newer(magic)) {
                    LogPrintf("Signing record: ERROR: %s uses newer format %c at byte %u; preserving %u valid certificate record(s) and holding producer signing\n",
                              src_where, (char)(magic >> 24), (unsigned)pos, (unsigned)valid_certs.size());
                    certs_damaged = true;
                    certs_damaged_bytes = left;
                    break;
                }
                if (left >= 8) std::memcpy(&len, &cdata[pos + 4], 4);
                if (left < 8 || (magic == CERT_FRAME_MAGIC && len <= MAX_PAYLOAD && left < 12 + (size_t)len)) {
                    certs_torn = true;
                    if (is_temp_recovery) {
                        LogPrintf("Signing record: ERROR: incomplete final frame (%u bytes) in orphaned temp file %s; holding producer signing\n",
                                  (unsigned)left, src_where);
                        certs_damaged = true;
                        certs_damaged_bytes = left;
                    } else {
                        LogPrintf("Signing record: WARNING: truncating incomplete final frame (%u bytes) in %s\n",
                                  (unsigned)left, src_where);
                    }
                    break;
                }
                const bool whole = magic == CERT_FRAME_MAGIC && len <= MAX_PAYLOAD;
                bool good = false;
                PosCertRecord rec;
                if (whole) {
                    std::memcpy(&sum, &cdata[pos + 8 + len], 4);
                    const Span<const std::byte> payload(&cdata[pos + 8], len);
                    if (Checksum(payload) == sum) {
                        try {
                            CDataStream st(payload, SER_DISK, CLIENT_VERSION);
                            st >> rec;
                            good = st.empty() && rec.kind == (uint8_t)PosCertRecordKind::CERT &&
                                   !rec.block_hash.IsNull() && rec.height >= 0;
                        } catch (const std::exception&) {
                            good = false;
                        }
                    }
                }
                if (!good) {
                    const bool is_last = whole && (pos + 12 + (size_t)len == cdata.size());
                    certs_damaged = true;
                    certs_damaged_bytes = left;
                    LogPrintf("Signing record: ERROR: %s has %s at byte %u (%u remaining bytes); preserving %u valid certificate record(s) and holding producer signing\n",
                              src_where, is_last ? "unreadable final frame" : "interior corruption",
                              (unsigned)pos, (unsigned)left, (unsigned)valid_certs.size());
                    break;
                }
                if (!slot_by_hash.count(rec.block_hash) && valid_certs.size() >= POS_MAX_PERSISTED_CERTS) {
                    if (!cap_exceeded) {
                        LogPrintf("Signing record: ERROR: %s exceeds maximum distinct persisted certificates (%u); backing up and halting producer signing until window advances\n",
                                  src_where, (unsigned)POS_MAX_PERSISTED_CERTS);
                        cap_exceeded = true;
                    }
                    hold_record.flags |= POS_CERT_HOLD_CAPACITY;
                    hold_record.overflow_height = std::max(hold_record.overflow_height, rec.height);
                    hold_record.overflow_anchor_height = std::max(hold_record.overflow_anchor_height, rec.anchor_height);
                    pos += 12 + (size_t)len;
                    continue;
                }
                auto [it, inserted] = slot_by_hash.emplace(rec.block_hash, valid_certs.size());
                if (inserted) {
                    valid_certs.push_back(rec);
                } else {
                    valid_certs[it->second] = rec;
                    had_duplicates = true;
                }
                pos += 12 + (size_t)len;
                valid_prefix_bytes = pos;
            }

            if (is_temp_recovery && cdata.empty() && !certs_damaged) {
                LogPrintf("Signing record: ERROR: orphaned empty temp file %s with missing %s; holding producer signing\n",
                          src_where, certs_where);
                certs_damaged = true;
                certs_damaged_bytes = 0;
            }

            if (cap_exceeded) {
                certs_capacity_exceeded = true;
                certs_write_failed = true;
                certs_fatal_error = true;
                hold_record.flags |= POS_CERT_HOLD_CAPACITY;
            }

            if (certs_damaged || cap_exceeded) {
                backup_unreadable(src_path);
                bool hold_persisted = false;
                if (certs_damaged) {
                    hold_persisted = persist_startup_damaged_hold(/*is_unrecoverable=*/false);
                } else {
                    std::string why;
                    hold_persisted = g_cert_io.WriteHoldFileIo(hold_path, hold_tmp_path, datadir_path, hold_record, startup_sync_hook, why);
                    if (hold_persisted) {
                        certs_hold_on_disk = true;
                    } else {
                        LogPrintf("Signing record: ERROR: cannot persist capacity hold marker %s (%s)\n", fs::PathToString(hold_path), why);
                        certs_write_failed = true;
                        cert_hold_write_needed = true;
                    }
                }
                // Persist the durable hold marker BEFORE rewriting poscerts.dat to the retained prefix,
                // so a crash or restart never loses the hold.
                if (hold_persisted) {
                    std::string why;
                    if (g_cert_io.RewriteFileIo(certs_path, certs_tmp_path, datadir_path, valid_certs, startup_sync_hook,
                                                certs_last_good_len, why)) {
                        certs_file_created = true;
                        remove_stale_temps();
                    } else {
                        LogPrintf("Signing record: ERROR: cannot rewrite %s (%s)\n", src_where, why);
                        certs_write_failed = true;
                        certs_rewrite_needed = true;
                    }
                } else {
                    certs_rewrite_needed = true;
                }
            } else if (is_temp_recovery) {
                bool recovered = false;
                std::string why;
                if (!had_duplicates) {
                    bool synced_tmp = false;
                    if (FILE* sf = fsbridge::fopen(src_path, "r+b")) {
                        const bool hooked = !startup_sync_hook || startup_sync_hook(sf);
                        const bool committed = hooked && FileCommit(sf);
                        const bool closed = (fclose(sf) == 0);
                        synced_tmp = committed && closed;
                    }
                    if (synced_tmp && RenameOver(src_path, certs_path) && SyncDirectory(datadir_path, why)) {
                        recovered = true;
                        certs_last_good_len = cdata.size();
                        certs_file_created = true;
                    }
                }
                if (!recovered) {
                    if (g_cert_io.RewriteFileIo(certs_path, certs_tmp_path, datadir_path, valid_certs, startup_sync_hook,
                                                certs_last_good_len, why)) {
                        recovered = true;
                        certs_file_created = true;
                    } else {
                        LogPrintf("Signing record: ERROR: cannot recover %s from %s (%s)\n", certs_where, src_where, why);
                        certs_write_failed = true;
                        certs_rewrite_needed = true;
                    }
                }
                if (recovered) {
                    remove_stale_temps();
                    LogPrintf("Signing record: recovered %u persisted certificate record(s) from %s\n",
                              (unsigned)valid_certs.size(), src_where);
                }
            } else if (certs_torn && !had_duplicates) {
                bool truncated = false;
#ifndef WIN32
                if (FILE* tf = fsbridge::fopen(certs_path, "r+b")) {
                    const bool trunc_ok = (ftruncate(fileno(tf), (off_t)valid_prefix_bytes) == 0);
                    const bool hooked = trunc_ok && (!startup_sync_hook || startup_sync_hook(tf));
                    const bool committed = hooked && FileCommit(tf);
                    const bool closed = (fclose(tf) == 0);
                    if (committed && closed) {
                        truncated = true;
                        certs_last_good_len = valid_prefix_bytes;
                        certs_file_created = true;
                    }
                }
#endif
                if (!truncated) {
                    std::string why;
                    if (g_cert_io.RewriteFileIo(certs_path, certs_tmp_path, datadir_path, valid_certs, startup_sync_hook,
                                                certs_last_good_len, why)) {
                        certs_file_created = true;
                    } else {
                        LogPrintf("Signing record: ERROR: cannot truncate %s (%s)\n", certs_where, why);
                        certs_write_failed = true;
                        certs_rewrite_needed = true;
                    }
                }
                if (!certs_write_failed) remove_stale_temps();
            } else if (had_duplicates) {
                std::string why;
                if (g_cert_io.RewriteFileIo(certs_path, certs_tmp_path, datadir_path, valid_certs, startup_sync_hook,
                                            certs_last_good_len, why)) {
                    certs_file_created = true;
                    remove_stale_temps();
                } else {
                    LogPrintf("Signing record: ERROR: cannot compact %s (%s)\n", certs_where, why);
                    certs_write_failed = true;
                    certs_rewrite_needed = true;
                }
            } else {
                certs_last_good_len = cdata.size();
                certs_file_created = true;
                remove_stale_temps();
            }
        };

        std::error_code certs_ec, tmp_ec, alt_ec;
        const bool have_certs = PathExists(certs_path, certs_ec);
        const bool have_certs_tmp = !have_certs && !certs_ec && PathExists(certs_tmp_path, tmp_ec);
        const bool have_certs_alt = !have_certs && !certs_ec && !have_certs_tmp && !tmp_ec && PathExists(certs_alt_tmp_path, alt_ec);
        if (certs_ec || tmp_ec || alt_ec) {
            LogPrintf("Signing record: ERROR: cannot stat %s (%s); holding producer signing conservatively\n",
                      certs_where, certs_ec ? certs_ec.message() : (tmp_ec ? tmp_ec.message() : alt_ec.message()));
            certs_damaged = true;
            certs_write_failed = true;
            certs_fatal_error = true;
            (void)persist_startup_damaged_hold(/*is_unrecoverable=*/true);
        } else if (have_certs) {
            load_certs_from(certs_path, /*is_temp_recovery=*/false);
        } else if (have_certs_tmp) {
            LogPrintf("Signing record: WARNING: %s missing while %s exists; recovering persisted certificates\n",
                      certs_where, fs::PathToString(certs_tmp_path));
            load_certs_from(certs_tmp_path, /*is_temp_recovery=*/true);
        } else if (have_certs_alt) {
            LogPrintf("Signing record: WARNING: %s missing while %s exists; recovering persisted certificates\n",
                      certs_where, fs::PathToString(certs_alt_tmp_path));
            load_certs_from(certs_alt_tmp_path, /*is_temp_recovery=*/true);
        }
    }

    {
        LOCK(g_mutex);
        g_record_loaded = true;
        int certs_floor = std::max(initial_signed_floor, (int)hold_record.floor_height);
        int32_t parsed_certs_anchor = -1;
        for (const PosCertRecord& rec : valid_certs) {
            certs_floor = std::max(certs_floor, (int)rec.height);
            if (!rec.anchor_hash.IsNull() || rec.anchor_height > 0) {
                parsed_certs_anchor = std::max<int32_t>(parsed_certs_anchor, (int32_t)rec.anchor_height);
            }
            g_cert_records[rec.block_hash] = rec;
            if (certs_file_created) {
                g_persisted_cert_hashes.insert(rec.block_hash);
            }
            g_certified_heights.insert(rec.height);
            while (g_certified_heights.size() > 1000) g_certified_heights.erase(g_certified_heights.begin());
            Held& h = HeldFor(rec.block_hash, rec.height, rec.parent_hash, rec.anchor_height, rec.anchor_hash,
                              /*from_disk=*/true);
            if (h.parent.IsNull()) h.parent = rec.parent_hash;
            h.certified = true;
        }
        // A height the hold for an unreadable end of the record covers is
        // decided where this node keeps a verified certificate for it.
        SweepDamagedHold(std::nullopt);
        const bool prior_anchor_unknown = certs_damaged_from_hold && hold_record.floor_anchor_height < 0;
        const bool first_load_anchor_unknown = certs_damaged && !certs_damaged_from_hold && parsed_certs_anchor < 0;
        const bool anchor_unknown = prior_anchor_unknown || first_load_anchor_unknown;
        const int32_t certs_floor_anchor =
            anchor_unknown ? -1 : std::max({initial_signed_anchor, hold_record.floor_anchor_height, parsed_certs_anchor});
        g_certs_last_good_len = certs_last_good_len;
        g_certs_file_created = certs_file_created;
        g_certs_write_failed = certs_write_failed;
        g_certs_fatal_error = certs_fatal_error;
        g_certs_capacity_exceeded = certs_capacity_exceeded;
        g_certs_unrecoverable_startup_error = certs_unrecoverable_startup_error;
        g_cert_hold_record = hold_record;
        g_cert_hold_on_disk = certs_hold_on_disk;
        g_cert_hold_write_needed = cert_hold_write_needed;
        if (certs_rewrite_needed || (certs_write_failed && !certs_fatal_error)) {
            g_cert_rewrite_needed = true;
        }
        if (certs_damaged || certs_damaged_from_hold) {
            g_certs_damaged_hold.active = true;
            g_certs_damaged_hold.floor = certs_floor;
            g_certs_damaged_hold.floor_anchor_height = certs_floor_anchor;
            g_certs_damaged_hold.height = -1;
            g_certs_damaged_hold.bound_start_ms = 0;
            g_certs_damaged_hold.bound_ms = PosSigningWindowMs() + 2 * PosSigningRoundMs();
            g_certs_damaged_hold.bytes = certs_damaged_bytes;
            g_certs_damaged_hold.copy = certs_copy;
            g_cert_hold_record.flags |= POS_CERT_HOLD_DAMAGED;
            if (certs_floor > g_cert_hold_record.floor_height) {
                g_cert_hold_record.floor_height = certs_floor;
                g_cert_hold_write_needed = true;
            }
            if (!anchor_unknown && certs_floor_anchor >= 0 && certs_floor_anchor > g_cert_hold_record.floor_anchor_height) {
                g_cert_hold_record.floor_anchor_height = certs_floor_anchor;
                g_cert_hold_write_needed = true;
            }
        }
        if (g_cert_hold_write_needed) {
            g_cert_hold_enqueued_seq = std::max<uint64_t>(g_cert_hold_enqueued_seq, 1);
        }
        if (!valid_certs.empty()) {
            LogPrintf("Signing record: %u persisted certificate record(s) loaded from poscerts.dat\n",
                      (unsigned)valid_certs.size());
        }
    }

    g_cert_io.Start();
    {
        LOCK(g_mutex);
        if (g_cert_rewrite_needed || g_cert_hold_write_needed || g_cert_hold_remove_needed || !g_cert_write_queue.empty()) {
            g_cert_io_poke = true;
            g_cert_io_cv.notify_one();
        }
    }
    return true;
}

void PosSigningRecordStop()
{
    g_cert_io.Stop();
}

namespace {

bool AppendEntryLocked(const PosSigningEntry& entry, bool& abort) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    if (g_failed) return false;
    const int64_t t0 = SteadyUs();
    const std::vector<std::byte> fr = Frame(entry);
    const fs::path path = RecordPath();
    std::string why;
    // The height mark first: nothing reaches the record that the mark on disk
    // does not cover, so every entry this write may tear (the one written now,
    // or one before it in the sector it starts in) is within the mark.
    if (!CoverAppendLocked(entry.height, why)) {
        Fail(why);
        abort = true;
        return false;
    }
    bool ok;
    bool rewritten = false;
    std::error_code exists_ec;
    const bool record_exists = PathExists(path, exists_ec);
    if (exists_ec) {
        ok = false;
        why = strprintf("cannot stat %s (%s)", fs::PathToString(path), exists_ec.message());
    } else if (!record_exists || g_file_bytes == 0) {
        // A new file (or one removed under the node): write the chain
        // entry and every entry kept in memory with this one.
        ok = RewriteLocked(&fr, why);
        rewritten = true;
    } else {
        FILE* f = fsbridge::fopen(path, "ab");
        if (!f) {
            ok = false;
            why = "cannot open " + fs::PathToString(path);
        } else {
            const bool wrote = WriteAll(f, fr);
            const bool committed = wrote && FileCommit(f);
            const bool closed = (fclose(f) == 0);
            ok = committed && closed;
            if (!ok) {
                why = !wrote ? "cannot write " + fs::PathToString(path)
                      : !committed ? "cannot sync " + fs::PathToString(path)
                                   : "cannot close " + fs::PathToString(path);
            }
        }
    }
    if (!ok) {
        Fail(why);
        abort = true;
        return false;
    }
    Stored s;
    s.entry = entry;
    s.bytes = fr.size();
    g_file_bytes += s.bytes;
    g_entries.push_back(std::move(s));
    // Written whole with a rename, the entries moved: whether the mark names
    // the new file's last sector is checked now that the entry is among them.
    if (rewritten) g_mark.tail_valid = MarkDescribesTailLocked();
    HoldEntry(entry, /*from_disk=*/false);
    if (PosSigningKindHasRound(entry.kind)) NoteRound(entry.height, entry.parent_hash, entry.round);
    const int64_t us = SteadyUs() - t0;
    ++g_stats.appends;
    g_stats.last_append_us = us;
    g_stats.max_append_us = std::max(g_stats.max_append_us, us);
    g_stats.total_append_us += us;
    LogPrint(BCLog::VALIDATION, "Signing record: kind %d, block %s at height %d, %u bytes, synced in %d us\n",
             (int)entry.kind, entry.block_hash.GetHex(), entry.height, (unsigned)fr.size(), (int)us);
    return true;
}

} // namespace

bool PosSigningRecordAppend(const PosSigningEntry& entry)
{
    bool abort = false;
    bool ok = false;
    {
        LOCK(g_mutex);
        ok = AppendEntryLocked(entry, abort);
    }
    if (abort) {
        AbortNode("Failed to write the signing record");
        return false;
    }
    return ok;
}

void PosSigningSetAnchorJudge(PosAnchorJudge judge)
{
    LOCK(g_mutex);
    g_judge = std::move(judge);
}

void PosSigningSetAncestorReader(PosAnchorAncestorReader reader)
{
    LOCK(g_mutex);
    g_ancestor = std::move(reader);
}

void PosSigningSetIndexJudge(PosIndexJudge judge)
{
    LOCK(g_mutex);
    g_index = std::move(judge);
}

void PosSigningSetNetwork(std::function<void(const uint256&)> query_certificate, std::function<int()> peer_count)
{
    LOCK(g_mutex);
    g_query = std::move(query_certificate);
    g_peers = std::move(peer_count);
}

void PosSigningParentMoved(int unchanged_height)
{
    LOCK(g_mutex);
    ++g_binding_epoch;
    for (auto& [height, at] : g_held) {
        for (auto& [hash, h] : at) {
            if (unchanged_height >= 0 && h.anchor_height <= (uint32_t)unchanged_height) continue;
            if (h.escaped || h.grace_start_ms != 0) {
                LogPrintf("Signing record: Bitcoin reorganized below the anchor of %s at height %d; any escape it had is void\n",
                          hash.GetHex(), height);
            }
            h.escaped = false;
            h.grace_start_ms = 0;
            h.queried = false;
            h.state = "not judged";
        }
    }
}

void PosSigningNoteCertificate(const PosCertifiedBlock& block, PosCertRoute route)
{
    if (block.height < 0 || block.hash.IsNull()) return;
    const int64_t seen_ms = EffectiveSteadyMs(-1);
    LOCK(g_mutex);
    if (route == PosCertRoute::CONNECTED) {
        const uint64_t conn_ref = g_con_bitcoin_anchor ? block.anchor_height : (uint64_t)block.height;
        g_last_window_ref = conn_ref;
        MaybeReleaseCertsDamagedHoldPastWindowLocked(WindowRef{block.height, block.anchor_height});
        if (g_certs_capacity_exceeded) {
            PruneCertsLocked(conn_ref);
            PruneHeld(conn_ref);
        }
    }

    if (g_record_loaded && !g_cert_records.count(block.hash)) {
        if (g_cert_records.size() >= POS_MAX_PERSISTED_CERTS && g_last_window_ref.has_value()) {
            PruneCertsLocked(*g_last_window_ref);
            PruneHeld(*g_last_window_ref);
        }
        if (g_cert_records.size() >= POS_MAX_PERSISTED_CERTS) {
            if (!g_certs_fatal_error) {
                LogPrintf("Signing record: ERROR: persisted certificate set reached capacity (%u records within window); refusing to drop binding certificate %s at height %d and halting producer signing\n",
                          (unsigned)POS_MAX_PERSISTED_CERTS, block.hash.GetHex(), block.height);
            }
            const uint8_t prev_flags = g_cert_hold_record.flags;
            const int32_t prev_overflow_height = g_cert_hold_record.overflow_height;
            const uint32_t prev_overflow_anchor = g_cert_hold_record.overflow_anchor_height;
            g_certs_capacity_exceeded = true;
            g_cert_hold_record.flags |= POS_CERT_HOLD_CAPACITY;
            g_cert_hold_record.overflow_height = std::max<int32_t>(g_cert_hold_record.overflow_height, block.height);
            g_cert_hold_record.overflow_anchor_height = std::max(g_cert_hold_record.overflow_anchor_height, block.anchor_height);
            g_certs_fatal_error = true;
            g_certs_write_failed = true;
            const bool hold_changed = (g_cert_hold_record.flags != prev_flags) ||
                                      (g_cert_hold_record.overflow_height != prev_overflow_height) ||
                                      (g_cert_hold_record.overflow_anchor_height != prev_overflow_anchor);
            if (hold_changed) {
                ScheduleHoldPersistLocked();
            }
            g_cert_flush_cv.notify_all();
            return;
        }
    }

    g_certified_heights.insert(block.height);
    while (g_certified_heights.size() > 1000) g_certified_heights.erase(g_certified_heights.begin());
    // A height the hold for an unreadable end of the record covers is decided
    // there; no other height is. The certificate is queued for poscerts.dat
    // below: if it decides the last height held, the hold's stand-ins stay in
    // the record until the certificate writer has it on disk.
    ReleaseDamagedHeight(block.height, "a certificate at that height reached this node", {block.hash});
    if (route != PosCertRoute::INDEX_AT_START) {
        g_runtime_certified_heights.insert(block.height);
        while (g_runtime_certified_heights.size() > 1000) g_runtime_certified_heights.erase(g_runtime_certified_heights.begin());
    }
    bool cleared_from_disk = false;
    Held& h = HeldFor(block.hash, block.height, block.parent, block.anchor_height, block.anchor_hash,
                      route == PosCertRoute::INDEX_AT_START, &cleared_from_disk);
    bool metadata_enriched = false;
    if (h.parent.IsNull() && !block.parent.IsNull()) {
        h.parent = block.parent;
        metadata_enriched = true;
    }
    if (h.anchor_hash.IsNull() && !block.anchor_hash.IsNull()) {
        h.anchor_height = block.anchor_height;
        h.anchor_hash = block.anchor_hash;
        metadata_enriched = true;
    }
    if (route != PosCertRoute::INDEX_AT_START && h.certified_seen_ms == 0) {
        h.certified_seen_ms = seen_ms;
    }
    const bool was_certified = h.certified;
    if (route == PosCertRoute::CONNECTED || cleared_from_disk || (was_certified && metadata_enriched)) {
        ++g_binding_epoch;
    }
    if (!was_certified) {
        ++g_cert_gen;
        LogPrint(BCLog::VALIDATION, "Signing record: holds a full certificate for %s at height %d (%s)\n",
                 block.hash.GetHex(), block.height, PosCertRouteName(route));
    }
    h.certified = true;

    if (g_record_loaded) {
        PosCertRecord rec;
        rec.kind = (uint8_t)PosCertRecordKind::CERT;
        rec.route = (uint8_t)route;
        rec.block_hash = block.hash;
        rec.height = block.height;
        rec.parent_hash = h.parent;
        rec.anchor_height = h.anchor_height;
        rec.anchor_hash = h.anchor_hash;
        auto it = g_cert_records.find(block.hash);
        if (it != g_cert_records.end()) {
            bool enriched = false;
            if (it->second.parent_hash.IsNull() && !rec.parent_hash.IsNull()) {
                it->second.parent_hash = rec.parent_hash;
                enriched = true;
            }
            if (it->second.anchor_hash.IsNull() && !rec.anchor_hash.IsNull()) {
                it->second.anchor_height = rec.anchor_height;
                it->second.anchor_hash = rec.anchor_hash;
                enriched = true;
            }
            if (enriched) {
                CoalescePendingCertQueueLocked();
                if (!g_certs_unrecoverable_startup_error && g_cert_io_active) g_cert_io_cv.notify_one();
            } else if (!g_certs_unrecoverable_startup_error && g_certs_last_io_failed && g_cert_io_active) {
                g_cert_io_poke = true;
                g_cert_io_cv.notify_one();
            }
        } else {
            const uint64_t seq = ++g_cert_enqueued_seq;
            g_cert_records[block.hash] = rec;
            g_height_enqueued_seq[block.height] = seq;
            if (g_certs_unrecoverable_startup_error || g_cert_rewrite_needed ||
                g_cert_write_queue.size() >= POS_MAX_PERSISTED_CERTS ||
                g_height_enqueued_seq.size() > POS_MAX_PERSISTED_CERTS) {
                CoalescePendingCertQueueLocked();
            } else {
                g_queued_cert_hashes.insert(block.hash);
                g_cert_write_queue.emplace_back(seq, rec);
            }
            if (!g_certs_unrecoverable_startup_error && g_cert_io_active) g_cert_io_cv.notify_one();
        }
    }
}

bool PosSigningFlushPendingHold() LOCKS_EXCLUDED(::cs_main)
{
    AssertLockNotHeld(::cs_main);
    AssertLockNotHeld(g_mutex);
    WAIT_LOCK(g_mutex, lock);
    if (!g_cert_hold_write_needed) return true;
    if (!g_cert_io_active) return false;
    const uint64_t target = g_cert_hold_enqueued_seq;
    if (g_cert_hold_committed_seq >= target) return true;
    g_cert_io_poke = true;
    g_cert_io_cv.notify_one();
    const auto done = [&]() EXCLUSIVE_LOCKS_REQUIRED(g_mutex) {
        return g_cert_hold_committed_seq >= target ||
               g_cert_hold_failed_seq >= target ||
               !g_cert_io_active ||
               ShutdownRequested();
    };
    while (!done()) {
        g_cert_flush_cv.wait_for(lock, std::chrono::milliseconds(100), done);
    }
    return g_cert_hold_committed_seq >= target;
}

void PosSigningNoteBindingChange()
{
    LOCK(g_mutex);
    ++g_binding_epoch;
}

void PosSigningNoteTipConnected(int height, const uint256& hash, std::optional<uint32_t> anchor_height)
{
    LOCK(g_mutex);
    if (anchor_height.has_value()) {
        g_last_window_ref = g_con_bitcoin_anchor ? (uint64_t)*anchor_height : (uint64_t)std::max(0, height);
    } else if (!g_con_bitcoin_anchor && height >= 0) {
        g_last_window_ref = (uint64_t)height;
    }
    MaybeReleaseCertsDamagedHoldPastWindowLocked(WindowRef{height, anchor_height});
    if (g_certs_capacity_exceeded && g_last_window_ref.has_value()) {
        PruneCertsLocked(*g_last_window_ref);
        PruneHeld(*g_last_window_ref);
    }
    const auto at = g_held.find(height);
    if (at == g_held.end()) return;
    const auto it = at->second.find(hash);
    if (it != at->second.end() && it->second.certified) {
        ++g_binding_epoch;
    }
}

void PosSigningNoteTipDisconnected(int new_tip_height, uint32_t new_tip_anchor_height)
{
    LOCK(g_mutex);
    ++g_binding_epoch;
    if (new_tip_height >= 0) {
        g_last_window_ref = g_con_bitcoin_anchor ? (uint64_t)new_tip_anchor_height : (uint64_t)new_tip_height;
    } else {
        g_last_window_ref.reset();
    }
}

void PosSigningNoteStartupTip(int tip_height, uint32_t tip_anchor_height)
{
    LOCK(g_mutex);
    g_certs_hold_tip_noted = true;
    if (tip_height > 0 && g_certs_damaged_hold.active) {
        bool hold_changed = false;
        if (tip_height > g_certs_damaged_hold.floor) {
            g_certs_damaged_hold.floor = tip_height;
            if (g_certs_damaged_hold.floor > g_cert_hold_record.floor_height) {
                g_cert_hold_record.floor_height = g_certs_damaged_hold.floor;
                hold_changed = true;
            }
        }
        if (g_con_bitcoin_anchor && g_certs_damaged_hold.floor_anchor_height >= 0) {
            const int32_t tip_anchor = (int32_t)tip_anchor_height;
            if (tip_anchor > g_certs_damaged_hold.floor_anchor_height) {
                g_certs_damaged_hold.floor_anchor_height = tip_anchor;
                if (g_certs_damaged_hold.floor_anchor_height > g_cert_hold_record.floor_anchor_height) {
                    g_cert_hold_record.floor_anchor_height = g_certs_damaged_hold.floor_anchor_height;
                    hold_changed = true;
                }
            }
        }
        if (hold_changed) {
            ScheduleHoldPersistLocked();
        }
    }
    const uint64_t ref = g_con_bitcoin_anchor ? tip_anchor_height : (uint64_t)std::max(0, tip_height);
    g_last_window_ref = ref;
    PruneCertsLocked(ref);
    PruneHeld(ref);
}

void PosSigningNoteInvalidated(const uint256& hash)
{
    if (hash.IsNull()) return;
    LOCK(g_mutex);
    std::set<uint256> bad{hash};
    bool certified_affected = false;
    for (auto& [height, at] : g_held) {
        (void)height;
        for (auto& [bhash, h] : at) {
            if (bad.count(bhash) || (!h.parent.IsNull() && bad.count(h.parent))) {
                bad.insert(bhash);
                h.pin_invalidated = true;
                if (h.certified) certified_affected = true;
            }
        }
    }
    if (certified_affected) ++g_binding_epoch;
}

bool PosSigningCachedCertPinAt(int height, int64_t now_ms)
{
    const int64_t effective_now = EffectiveSteadyMs(now_ms);
    LOCK(g_mutex);
    const auto at = g_held.find(height);
    if (at == g_held.end()) return false;
    for (const auto& [hash, h] : at->second) {
        (void)hash;
        if (h.certified && !h.pin_invalidated && h.certified_seen_ms > 0 &&
            effective_now - h.certified_seen_ms < POS_CERT_HOLD_MS) {
            return true;
        }
    }
    return false;
}

void PosSigningPruneCertsWindow(int tip_height, uint32_t tip_anchor_height)
{
    LOCK(g_mutex);
    MaybeReleaseCertsDamagedHoldPastWindowLocked(WindowRef{tip_height, tip_anchor_height});
    const uint64_t ref = g_con_bitcoin_anchor ? tip_anchor_height : (uint64_t)std::max(0, tip_height);
    g_last_window_ref = ref;
    PruneCertsLocked(ref);
}

const char* PosCertRouteName(PosCertRoute route)
{
    switch (route) {
    case PosCertRoute::CONNECTED: return "connected";
    case PosCertRoute::CERTIFICATE: return "certificate message";
    case PosCertRoute::UPGRADE: return "fuller certificate";
    case PosCertRoute::INDEX_AT_START: return "block index";
    }
    return "?";
}

int64_t PosSigningSteadyMs()
{
    return EffectiveSteadyMs(-1);
}

void PosSigningSetSteadyClockForTesting(std::function<int64_t()> clock)
{
    LOCK(g_mutex);
    g_steady_clock = std::move(clock);
}

PosTipBindingSnapshot PosSigningSnapshotTipAndEpoch(const ChainstateManager& chainman)
{
    PosTipBindingSnapshot snap;
    LOCK(::cs_main);
    if (const CBlockIndex* tip = chainman.ActiveChain().Tip()) {
        snap.tip_height = tip->nHeight;
        snap.tip_hash = tip->GetBlockHash();
    }
    {
        LOCK(g_mutex);
        snap.binding_epoch = g_binding_epoch;
    }
    snap.has_epoch = true;
    return snap;
}

void PosSigningSnapshotTipAndEpoch(const ChainstateManager& chainman, int& tip_height, uint256& tip_hash, uint64_t& binding_epoch)
{
    const PosTipBindingSnapshot snap = PosSigningSnapshotTipAndEpoch(chainman);
    tip_height = snap.tip_height;
    tip_hash = snap.tip_hash;
    binding_epoch = snap.binding_epoch;
}

PosSignCheck PosSigningCheckNow(const PosSigningEntry& entry, int64_t steady_ms, const PosTipBindingSnapshot& tip_snapshot)
{
    if (PosFinalityActiveAt(entry.height)) {
        PosSignCheck disabled;
        disabled.ok = false;
        // Activated production enters through PosFinalityJournal. Legacy
        // callers cannot bypass the live committee and peer checks.
        disabled.why = "finality signing requires synchronized proof state";
        return disabled;
    }
    const int64_t now_steady_ms = EffectiveSteadyMs(steady_ms);
    std::vector<uint256> queries;
    PosSignCheck out = RunCheck(entry, now_steady_ms, tip_snapshot, queries);
    SendQueries(queries);
    return out;
}

PosSignCheck PosSigningCheckNow(const PosSigningEntry& entry, int64_t steady_ms, int tip_height, const uint256& tip_hash)
{
    PosTipBindingSnapshot snap;
    snap.tip_height = tip_height;
    snap.tip_hash = tip_hash;
    snap.has_epoch = false;
    return PosSigningCheckNow(entry, steady_ms, snap);
}

PosSigningGate::PosSigningGate(PosSigningEntry entry, int64_t steady_ms, const PosTipBindingSnapshot& tip_snapshot)
    : m_entry(std::move(entry))
{
    g_gate_mutex.lock();
    m_locked = true;
    m_check = PosSigningCheckNow(m_entry, steady_ms, tip_snapshot);
    if (!m_check.ok) {
        LogPrint(BCLog::VALIDATION, "Signing record: not signing %s at height %d: %s\n", m_entry.block_hash.GetHex(),
                 m_entry.height, m_check.why);
    }
}

PosSigningGate::PosSigningGate(PosSigningEntry entry, int64_t steady_ms, int tip_height, const uint256& tip_hash)
    : m_entry(std::move(entry))
{
    g_gate_mutex.lock();
    m_locked = true;
    m_check = PosSigningCheckNow(m_entry, steady_ms, tip_height, tip_hash);
    if (!m_check.ok) {
        LogPrint(BCLog::VALIDATION, "Signing record: not signing %s at height %d: %s\n", m_entry.block_hash.GetHex(),
                 m_entry.height, m_check.why);
    }
}

PosSigningGate::~PosSigningGate()
{
    if (m_locked) g_gate_mutex.unlock();
}

PosSignRecordResult PosSigningGate::Record()
{
    struct GateUnlocker {
        PosSigningGate* self;
        ~GateUnlocker()
        {
            if (self->m_locked) {
                self->m_locked = false;
                g_gate_mutex.unlock();
            }
        }
    } unlocker{this};

    if (!m_check.ok) {
        return m_check.why == POS_SIGNING_RECORD_WRITE_ERROR
                   ? PosSignRecordResult::WRITE_ERROR
                   : PosSignRecordResult::RETRYABLE_CONFLICT;
    }

    std::function<void(const PosSigningEntry&)> before_hook;
    {
        LOCK(g_mutex);
        before_hook = g_before_record_hook;
    }
    if (before_hook) before_hook(m_entry);

    bool abort = false;
    PosSignRecordResult result = PosSignRecordResult::OK;
    {
        WAIT_LOCK(g_mutex, lock);
        const auto target_seq_now = [&]() EXCLUSIVE_LOCKS_REQUIRED(g_mutex) -> uint64_t {
            if (m_entry.height < 0) return g_cert_enqueued_seq;
            const auto it = g_height_enqueued_seq.find(m_entry.height);
            return it != g_height_enqueued_seq.end() ? it->second : 0;
        };
        while (g_cert_committed_seq < target_seq_now() && g_cert_io_active && !g_certs_write_failed && !ShutdownRequested()) {
            g_cert_flush_cv.wait_for(lock, std::chrono::milliseconds(50));
        }
        if (g_cert_committed_seq < target_seq_now() || g_failed || g_certs_write_failed || ShutdownRequested()) {
            return PosSignRecordResult::WRITE_ERROR;
        }
        if (g_binding_epoch != m_check.binding_epoch) {
            return PosSignRecordResult::RETRYABLE_CONFLICT;
        }
        if (g_cert_gen != m_check.cert_gen) {
            if (m_entry.height >= 0) {
                const auto at = g_held.find(m_entry.height);
                if (at != g_held.end()) {
                    for (const auto& [hash, h] : at->second) {
                        if (hash != m_entry.block_hash && h.certified &&
                            !m_check.checked_certified_hashes.count(hash)) {
                            return PosSignRecordResult::RETRYABLE_CONFLICT;
                        }
                    }
                }
            } else {
                for (const auto& [height, at] : g_held) {
                    if (height < m_check.bare_tip_height) continue;
                    for (const auto& [hash, h] : at) {
                        if (hash != m_entry.block_hash && h.certified &&
                            !m_check.checked_certified_hashes.count(hash)) {
                            return PosSignRecordResult::RETRYABLE_CONFLICT;
                        }
                    }
                }
            }
        }
        if (!AppendEntryLocked(m_entry, abort)) {
            result = PosSignRecordResult::WRITE_ERROR;
        }
    }
    if (abort) {
        AbortNode("Failed to write the signing record");
    }
    return result;
}

std::optional<PosBoundBlock> PosSigningBoundAt(int height, const uint256& except, const PosSigningEntry& to_sign, int64_t steady_ms,
                                               bool escape_frees)
{
    const int64_t now_ms = EffectiveSteadyMs(steady_ms);
    PosAnchorJudge judge;
    PosAnchorAncestorReader ancestor;
    PosIndexJudge index;
    std::vector<std::pair<uint256, Held>> held;
    {
        LOCK(g_mutex);
        judge = g_judge;
        ancestor = g_ancestor;
        index = g_index;
        auto at = g_held.find(height);
        if (at == g_held.end()) return std::nullopt;
        for (const auto& [hash, h] : at->second) {
            if (hash != except && h.signed_here) held.emplace_back(hash, h);
        }
    }
    const std::vector<Verdict> verdicts = JudgeAll(judge, index, held);
    // As at the block's own height (RunCheck): a block whose anchor Bitcoin
    // replaced frees the member only for a block to sign that cannot share a
    // Bitcoin history with it. Asked with no record lock held: it may wait for
    // the daemon.
    std::vector<bool> other_branch(held.size(), false);
    for (size_t i = 0; i < held.size(); ++i) {
        if (verdicts[i].ignored || verdicts[i].anchor != PosAnchorStanding::GONE) continue;
        other_branch[i] = CannotShareHistory(to_sign, verdicts[i].gone, ancestor);
    }
    std::optional<PosBoundBlock> out;
    std::vector<uint256> queries;
    {
        LOCK(g_mutex);
        for (size_t i = 0; i < held.size() && !out; ++i) {
            auto at = g_held.find(height);
            if (at == g_held.end()) break;
            auto it = at->second.find(held[i].first);
            if (it == at->second.end()) continue;
            Held& h = it->second;
            const Verdict& v = verdicts[i];
            if (v.ignored) continue;
            if (v.anchor == PosAnchorStanding::GONE && other_branch[i]) {
                h.state = "anchor gone";
                h.escaped = false;
                h.grace_start_ms = 0;
                h.queried = false;
                continue;
            }
            // Replaced, but the block to sign could stand on its history: it
            // binds that block as any held block does, and says so.
            if (v.anchor == PosAnchorStanding::GONE) h.state = "anchor gone, binds a block on its history";
            // The share-lock's timed release (a query and a silent round) frees
            // today's arm; the round arm is keyed on the parent chain alone
            // (§12), so for it the escape frees nothing.
            if (escape_frees && EscapeHolds(h, v) && v.anchor == PosAnchorStanding::STANDS) continue;
            if (h.escaped && !EscapeHolds(h, v)) {
                h.escaped = false;
                h.grace_start_ms = 0;
            }
            PosBoundBlock b;
            b.hash = held[i].first;
            b.undecided = v.anchor == PosAnchorStanding::UNDECIDED;
            b.certified = h.certified;
            if (h.grace_start_ms == 0) {
                h.grace_start_ms = now_ms;
                h.queried = false;
            }
            if (!h.queried) {
                h.queried = true;
                queries.push_back(b.hash);
            }
            b.grace_start_ms = h.grace_start_ms;
            out = b;
        }
    }
    SendQueries(queries);
    return out;
}

bool PosSigningSignedAt(int height)
{
    PosAnchorJudge judge;
    PosIndexJudge index;
    std::vector<std::pair<uint256, Held>> held;
    {
        LOCK(g_mutex);
        if (DamagedHoldCovers(height) && !g_certified_heights.count(height)) return true;
        if (g_certs_damaged_hold.active) {
            const int held_top = g_certs_damaged_hold.height >= 0
                                     ? g_certs_damaged_hold.height
                                     : (g_certs_hold_tip_noted ? g_certs_damaged_hold.floor + 1 : -1);
            if (height <= g_certs_damaged_hold.floor || held_top < 0 ||
                (height <= held_top && !(height == held_top && g_runtime_certified_heights.count(height)))) {
                return true;
            }
        }
        judge = g_judge;
        index = g_index;
        auto at = g_held.find(height);
        if (at == g_held.end()) return false;
        for (const auto& [hash, h] : at->second) {
            if (h.signed_here) held.emplace_back(hash, h);
        }
    }
    for (const Verdict& v : JudgeAll(judge, index, held)) {
        if (v.anchor != PosAnchorStanding::GONE && !v.ignored) return true;
    }
    return false;
}

bool PosSigningLostAnchorAt(int height)
{
    PosAnchorJudge judge;
    PosIndexJudge index;
    std::vector<std::pair<uint256, Held>> held;
    {
        LOCK(g_mutex);
        judge = g_judge;
        index = g_index;
        auto at = g_held.find(height);
        if (at == g_held.end()) return false;
        for (const auto& [hash, h] : at->second) {
            if (h.signed_here || h.certified) held.emplace_back(hash, h);
        }
    }
    for (const Verdict& v : JudgeAll(judge, index, held)) {
        if (!v.ignored && v.anchor == PosAnchorStanding::GONE) return true;
    }
    return false;
}

std::optional<PosPriorProposal> PosSigningPriorProposalAt(int height, const uint256& parent_hash,
                                                          const std::set<CPubKey>& signers)
{
    PosAnchorJudge judge;
    std::optional<PosSigningEntry> found;
    {
        LOCK(g_mutex);
        judge = g_judge;
        for (const Stored& s : g_entries) {
            if (s.dropped || !s.from_disk) continue;
            const PosSigningEntry& e = s.entry;
            if (e.kind != (uint8_t)PosSignKind::PROPOSAL || e.height != height || e.parent_hash != parent_hash) {
                continue;
            }
            if (!signers.empty()) {
                bool ours = false;
                for (const CPubKey& pk : e.signers) {
                    if (signers.count(pk)) {
                        ours = true;
                        break;
                    }
                }
                if (!ours) continue;
            }
            if (!found || e.time >= found->time) found = e;
        }
    }
    if (!found) return std::nullopt;
    PosPriorProposal out;
    out.block_hash = found->block_hash;
    out.time = found->time;
    out.standing = PosAnchorStanding::STANDS;
    if (g_con_bitcoin_anchor && !found->anchor_hash.IsNull() && judge) {
        const auto ans = judge({{found->anchor_height, found->anchor_hash}});
        out.standing = (ans && ans->size() == 1) ? (*ans)[0] : PosAnchorStanding::UNDECIDED;
    }
    return out;
}

std::vector<uint256> PosSigningRestartGrace(int height, int64_t steady_ms)
{
    const int64_t now_ms = EffectiveSteadyMs(steady_ms);
    std::vector<uint256> out;
    LOCK(g_mutex);
    auto at = g_held.find(height);
    if (at == g_held.end()) return out;
    for (auto& [hash, h] : at->second) {
        if (h.escaped || h.state == "anchor gone") continue;
        h.grace_start_ms = now_ms;
        // Asked about now only if judged to bind; one not judged since Bitcoin
        // last moved is asked about by the next check that finds it standing.
        h.queried = h.state == "binds" || h.state == "undecided";
        if (h.queried) out.push_back(hash);
    }
    return out;
}

void PosSigningSendQueries(const std::vector<uint256>& hashes) { SendQueries(hashes); }

PosSigningDamagedHold PosSigningGetDamagedHold()
{
    LOCK(g_mutex);
    return g_hold;
}

PosSigningDamagedHold PosSigningGetCertsDamagedHold()
{
    LOCK(g_mutex);
    return g_certs_damaged_hold;
}

void PosSigningRecordIndexWritten(int tip_height, uint32_t tip_anchor_height, const PosIndexHoldsCertificate& index_certifies)
{
    bool abort = false;
    {
        LOCK(g_mutex);
        if (g_failed) return;
        const uint64_t ref = g_con_bitcoin_anchor ? tip_anchor_height : (uint64_t)std::max(0, tip_height);
        const WindowRef window_ref{tip_height, tip_anchor_height};
        g_last_window_ref = ref;
        MaybeReleaseCertsDamagedHoldPastWindowLocked(window_ref);
        size_t dropped = 0;
        for (Stored& s : g_entries) {
            if (s.dropped) continue;
            const PosSigningEntry& e = s.entry;
            // The stand-in for an unreadable entry goes only when its hold ends.
            if (e.kind == (uint8_t)PosSignKind::UNREADABLE) continue;
            // Dropped only where something else answers for it: the index
            // just written carries its block with a verified full certificate
            // AND poscerts.dat has already durably committed it (for legacy
            // non-round entries whose queries do not depend on possigned.dat),
            // or it is past the window. Round-bound entries stay until past the
            // window so recorded-vote, lock-state, round-floor, and second-arm
            // queries survive certification, compaction, and restart.
            bool drop = false;
            if (!PosSigningRoundKind(e.kind) && e.height >= 0 && index_certifies(e.block_hash) &&
                g_persisted_cert_hashes.count(e.block_hash) > 0) {
                const auto at = g_held.find(e.height);
                if (at != g_held.end()) {
                    const auto it = at->second.find(e.block_hash);
                    drop = it != at->second.end() && it->second.certified;
                }
            }
            if (!drop && PastWindow(ref, e.anchor_height, e.height)) drop = true;
            if (!drop) continue;
            s.dropped = true;
            g_dropped_bytes += s.bytes;
            ++dropped;
        }
        bool floors_changed = false;
        PruneHeld(ref);
        PruneHighRoundLocked(window_ref, floors_changed);
        PruneCertsLocked(ref);
        if (floors_changed) {
            std::string why;
            if (!SaveRecoveredRoundFloorsLocked(why)) {
                Fail(why);
                abort = true;
            }
        }
        if (dropped > 0) {
            LogPrint(BCLog::VALIDATION, "Signing record: %u entr%s dropped after the block index write\n",
                     (unsigned)dropped, dropped == 1 ? "y" : "ies");
        }
        if (g_dropped_bytes > 0 && 2 * g_dropped_bytes > g_file_bytes) {
            std::string why;
            if (!RewriteLocked(nullptr, why)) {
                Fail(why);
                abort = true;
            }
        }
    }
    if (abort) AbortNode("Failed to write the signing record");
}

std::vector<PosSigningEntry> PosSigningRecordEntries()
{
    LOCK(g_mutex);
    std::vector<PosSigningEntry> out;
    for (const Stored& s : g_entries) {
        if (!s.dropped) out.push_back(s.entry);
    }
    return out;
}

uint256 PosSigningRecordChain()
{
    LOCK(g_mutex);
    return g_genesis;
}

std::optional<int> PosSigningRecordHeightMark()
{
    LOCK(g_mutex);
    if (!g_mark.on_disk) return std::nullopt;
    return g_mark.high;
}

std::vector<PosSigningHeld> PosSigningHeldBlocks()
{
    PosAnchorJudge judge;
    PosIndexJudge index;
    std::vector<std::pair<uint256, Held>> held;
    {
        LOCK(g_mutex);
        judge = g_judge;
        index = g_index;
        for (const auto& [height, at] : g_held) {
            for (const auto& [hash, h] : at) held.emplace_back(hash, h);
        }
    }
    // Judged now, as the check would (with no side effect).
    std::vector<PosSigningHeld> out;
    const std::vector<Verdict> verdicts = JudgeAll(judge, index, held);
    for (size_t i = 0; i < held.size(); ++i) {
        const auto& [hash, h] = held[i];
        const Verdict& v = verdicts[i];
        const PosIndexStanding idx = v.index;
        PosSigningHeld o;
        o.hash = hash;
        o.height = h.height;
        o.anchor_height = h.anchor_height;
        o.anchor_hash = h.anchor_hash;
        o.from_disk = h.from_disk;
        o.signed_here = h.signed_here;
        o.certified = h.certified;
        o.on_active = idx == PosIndexStanding::ACTIVE;
        o.invalidated = idx == PosIndexStanding::FAILED || idx == PosIndexStanding::ORPHANED;
        // A replaced anchor reads "anchor gone", or the arm's more precise word
        // for one that still binds a block on its history.
        o.state = v.for_good ? "certified"
                  : v.anchor == PosAnchorStanding::GONE ? (h.state.rfind("anchor gone", 0) == 0 ? h.state : "anchor gone")
                  : v.ignored ? "not judged" : h.state;
        out.push_back(o);
    }
    return out;
}

PosSigningRecordStats PosSigningRecordGetStats()
{
    LOCK(g_mutex);
    PosSigningRecordStats st = g_stats;
    for (const Stored& s : g_entries) {
        if (s.dropped) continue;
        ++st.entries;
        st.live_bytes += s.bytes;
    }
    st.file_bytes = g_file_bytes;
    return st;
}

void PosSigningRecordResetForTesting()
{
    g_cert_io.Stop();
    LOCK(g_mutex);
    g_entries.clear();
    g_held.clear();
    g_certified_heights.clear();
    g_runtime_certified_heights.clear();
    g_hold = PosSigningDamagedHold{};
    g_hold_release_certs.clear();
    g_hold_stand_ins_kept = false;
    g_certs_damaged_hold = PosSigningDamagedHold{};
    g_cert_gen = 0;
    g_binding_epoch = 0;
    g_file_bytes = 0;
    g_dropped_bytes = 0;
    g_failed = false;
    g_stats = PosSigningRecordStats{};
    g_mark = HeightMark{};
    g_steady_clock = nullptr;
    g_damage.clear();
    g_recovered_round_floors.clear();
    g_high_round.clear();
    g_cert_enqueued_seq = 0;
    g_cert_committed_seq = 0;
    g_cert_io_attempts = 0;
    g_height_enqueued_seq.clear();
    g_cert_records.clear();
    g_persisted_cert_hashes.clear();
    g_queued_cert_hashes.clear();
    g_cert_write_queue.clear();
    g_cert_rewrite_needed = false;
    g_cert_prune_seq = 0;
    g_certs_last_good_len = 0;
    g_certs_file_created = false;
    g_certs_write_failed = false;
    g_certs_last_io_failed = false;
    g_certs_fatal_error = false;
    g_certs_capacity_exceeded = false;
    g_certs_unrecoverable_startup_error = false;
    g_certs_hold_tip_noted = false;
    g_cert_hold_record = PosCertHoldRecord{};
    g_cert_hold_on_disk = false;
    g_cert_hold_write_needed = false;
    g_cert_hold_remove_needed = false;
    g_cert_hold_enqueued_seq = 0;
    g_cert_hold_remove_seq = 0;
    g_cert_hold_committed_seq = 0;
    g_cert_hold_failed_seq = 0;
    g_last_window_ref.reset();
    g_record_loaded = false;
    g_cert_sync_hook = nullptr;
    g_before_record_hook = nullptr;
}

void PosSigningFlushCertsForTesting()
{
    WAIT_LOCK(g_mutex, lock);
    if (!g_cert_io_active) return;
    const uint64_t start_attempt = g_cert_io_attempts;
    g_cert_io_poke = true;
    g_cert_io_cv.notify_one();
    g_cert_flush_cv.wait(lock, [&]() EXCLUSIVE_LOCKS_REQUIRED(g_mutex) {
        if (!g_cert_io_active) return true;
        if (g_certs_unrecoverable_startup_error && !g_cert_hold_write_needed && !g_cert_hold_remove_needed) {
            return true;
        }
        if (g_certs_last_io_failed) return g_cert_io_attempts > start_attempt;
        const bool certs_done = g_certs_unrecoverable_startup_error ||
                                (g_cert_committed_seq >= g_cert_enqueued_seq && !g_cert_rewrite_needed);
        return certs_done && !g_cert_hold_write_needed && !g_cert_hold_remove_needed;
    });
}

bool PosSigningIsCertPersistedForTesting(const uint256& hash)
{
    LOCK(g_mutex);
    return g_persisted_cert_hashes.count(hash) > 0;
}

bool PosSigningCertsWriteFailedForTesting()
{
    LOCK(g_mutex);
    return g_certs_write_failed;
}

uint64_t PosSigningCertsLastGoodLenForTesting()
{
    LOCK(g_mutex);
    return g_certs_last_good_len;
}

size_t PosSigningPendingCertQueueSizeForTesting()
{
    LOCK(g_mutex);
    return g_cert_write_queue.size();
}

size_t PosSigningPendingHeightSeqSizeForTesting()
{
    LOCK(g_mutex);
    return g_height_enqueued_seq.size();
}

void PosSigningSetCertSyncHookForTesting(std::function<bool(FILE*)> hook)
{
    LOCK(g_mutex);
    g_cert_sync_hook = std::move(hook);
}

void PosSigningSetBeforeRecordHookForTesting(std::function<void(const PosSigningEntry&)> hook)
{
    LOCK(g_mutex);
    g_before_record_hook = std::move(hook);
}

std::optional<PosBoundBlock> PosSigningRoundArmBound(int parent_height, const uint256& parent, uint32_t anchor_height,
                                                     const uint256& anchor_hash, int64_t steady_ms)
{
    // Judged by the parent's anchor, which every block built on it extends.
    const PosSigningEntry probe = PosSigningRoundEntryFor(PosSignKind::PRECOMMIT, parent_height + 1, parent, 0, parent,
                                                          anchor_height, anchor_hash, CPubKey());
    return PosSigningBoundAt(parent_height, parent, probe, steady_ms, /*escape_frees=*/false);
}

template <typename Fn>
void PosFinalityJournal::EachFinal(const CPubKey& id, Fn fn) const
{
    ++work.scans;
    const auto prefix = std::make_pair(uint8_t{'L'}, id);
    std::unique_ptr<CDBIterator> it(db.NewIterator());
    for (it->Seek(prefix); it->Valid(); it->Next()) {
        std::pair<uint8_t, CPubKey> key;
        if (!it->GetKey(key) || key != prefix) break;
        PosFinalityEntry e;
        if (!it->GetValue(e) || e.kind != PosSignKind::FINAL_SIG || e.staker != id ||
            e.bytes.size() != 170) throw dbwrapper_error("damaged finality obligation");
        ++work.rows;
        if (!fn(e)) break;
    }
}

template <typename Fn>
void PosFinalityJournal::EachVote(const CPubKey& id, Fn fn) const
{
    ++work.scans;
    const auto prefix = std::make_pair(uint8_t{'Z'}, id);
    std::unique_ptr<CDBIterator> it(db.NewIterator());
    for (it->Seek(prefix); it->Valid(); it->Next()) {
        std::pair<uint8_t, CPubKey> key;
        if (!it->GetKey(key) || key != prefix) break;
        std::pair<std::pair<uint8_t, CPubKey>, uint256> row;
        PosFinalityEntry e;
        if (!it->GetKey(row) || !it->GetValue(e)) throw dbwrapper_error("damaged finality vote");
        ++work.rows;
        fn(row.second, e);
    }
}

std::vector<PosFinalityEntry> PosFinalityJournal::Finals(const CPubKey& id) const
{
    std::vector<PosFinalityEntry> out;
    EachFinal(id, [&](PosFinalityEntry& e) {
        out.push_back(std::move(e));
        return true;
    });
    return out;
}

PosFinalityJournal::Index* PosFinalityJournal::Sync(const CPubKey& id)
{
    // A row written through another journal on this database advanced the
    // revision: what this one holds in memory is then no longer the record.
    const auto revision_key = std::make_pair(uint8_t{'V'}, id);
    uint64_t revision{0};
    if (!db.Read(revision_key, revision) && db.Exists(revision_key)) return nullptr;
    auto it = indexes.find(id);
    if (it == indexes.end() || it->second.revision != revision) {
        Index fresh;
        fresh.revision = revision;
        it = indexes.insert_or_assign(id, std::move(fresh)).first;
    }
    return &it->second;
}

void PosFinalityJournal::Extend(Index& index, const PosFinalityHeld& row, bool replace)
{
    if (replace) index.active.insert_or_assign(row.height, row);
    else index.active.emplace(row.height, row);
    // The lowest leaves memory only: it stays on disk, below a prefix that
    // still proves it by ancestry.
    if (index.active.size() > MAX_PREFIX) {
        index.active.erase(index.active.begin());
        index.deeper = true;
    }
}

void PosFinalityJournal::NoteVote(Index& index, uint32_t height, const uint256& slot)
{
    if (!index.votes_loaded || height < index.votes_floor) return;
    index.votes[height].insert(slot);
    while (index.votes.size() > MAX_VOTE_HEIGHTS) {
        index.votes_floor = index.votes.begin()->first + 1;
        index.votes.erase(index.votes.begin());
    }
}

std::vector<PosFinalityEntry> PosFinalityJournal::Votes(const CPubKey& id, uint32_t height)
{
    LOCK(g_journal_mutex);
    std::vector<PosFinalityEntry> out;
    auto* index = Sync(id);
    if (index && !index->votes_loaded) {
        index->votes.clear();
        index->votes_floor = 0;
        index->votes_loaded = true;
        try {
            EachVote(id, [&](const uint256& slot, const PosFinalityEntry& e) { NoteVote(*index, e.height, slot); });
        } catch (...) {
            index->votes_loaded = false;
            index->votes.clear();
            throw;
        }
    }
    if (!index || height < index->votes_floor) {
        // Below the indexed heights, or with no revision to trust an index
        // by: the record itself, in full.
        EachVote(id, [&](const uint256&, const PosFinalityEntry& e) {
            if (e.height == height) out.push_back(e);
        });
        return out;
    }
    const auto found = index->votes.find(height);
    if (found == index->votes.end()) return out;
    const auto prefix = std::make_pair(uint8_t{'Z'}, id);
    for (const auto& slot : found->second) {
        PosFinalityEntry e;
        if (!db.Read(std::make_pair(prefix, slot), e)) throw dbwrapper_error("missing finality vote");
        out.push_back(std::move(e));
    }
    return out;
}

PosFinalityJournal::Index* PosFinalityJournal::Settle(const CPubKey& id, const CBlockIndex* candidate,
    const CChain& active, const History& history, const Refuses& refuses)
{
    auto* synced = Sync(id);
    if (!synced) return nullptr;
    auto& index = *synced;
    auto precedes = [&](const CBlockIndex* held) {
        return active.Contains(held) && candidate->GetAncestor(held->nHeight) == held;
    };
    if (index.finals_loaded) {
        // The prefix is one line of ancestry, so its highest block proves the
        // rest: all active obligations through the last signed ancestor are
        // comparable by transitivity. After a reorganization, or for a
        // candidate on another branch, the final votes above the fork leave
        // the prefix and are judged below like every rival.
        while (!index.active.empty()) {
            const auto& [height, top] = *index.active.rbegin();
            const auto* last = active[height];
            if (last && last->GetBlockHash() == top.block && candidate->GetAncestor(height) == last) break;
            index.rivals.push_back(top);
            index.active.erase(std::prev(index.active.end()));
        }
        // Nothing left in memory proves the older part of the prefix.
        if (index.active.empty() && index.deeper) index.finals_loaded = false;
    }
    if (!index.finals_loaded) {
        index.active.clear();
        index.rivals.clear();
        index.deeper = false;
        bool sound = true;
        EachFinal(id, [&](const PosFinalityEntry& prior) {
            const auto* held = history(prior.block);
            if (!held || held->nHeight != int(prior.height) || held->finality_epoch != prior.epoch) return sound = false;
            const PosFinalityHeld row{prior.height, prior.epoch, prior.block};
            if (precedes(held)) Extend(index, row, false);
            else index.rivals.push_back(row);
            return true;
        });
        if (!sound) {
            index.active.clear();
            index.rivals.clear();
            index.deeper = false;
            return nullptr;
        }
        index.finals_loaded = true;
    }
    // A signature can precede activation of its block. Fold it into the
    // active prefix on the next call once it has become an ancestor.
    for (auto prior_it = index.rivals.begin(); prior_it != index.rivals.end();) {
        const PosFinalityHeld prior = *prior_it;
        const auto* held = history(prior.block);
        if (!held || held->nHeight != int(prior.height) || held->finality_epoch != prior.epoch) return nullptr;
        if (precedes(held)) {
            Extend(index, prior, false);
            prior_it = index.rivals.erase(prior_it);
            continue;
        }
        ++prior_it;
        if (refuses && refuses(prior, *held)) return nullptr;
    }
    return &index;
}

PosFinalityJournal::Index* PosFinalityJournal::Authorize(const CPubKey& id, const CBlockIndex* candidate,
    const CChain& active, const History& history, const Incomparable& incomparable)
{
    return Settle(id, candidate, active, history, [&](const PosFinalityHeld& prior, const CBlockIndex& block) {
        const auto* held = &block;
        if (candidate->GetAncestor(held->nHeight) == held || held->GetAncestor(candidate->nHeight) == candidate) return false;
        if (incomparable && held->m_anchor_hash != candidate->m_anchor_hash &&
            incomparable(*held, *candidate) == AnchorVerdict{Standing::REPLACED, PosAnchorRelation::INCOMPARABLE}) return false;
        if (Released(*held, *candidate)) return false;
        for (auto p = candidate->pprev; p && p->finality_epoch > prior.epoch; p = p->pprev) {
            if (IsEscapeBlock(p) && active.Contains(p) && held->nHeight >= p->nHeight &&
                held->GetAncestor(p->nHeight) != p && held->GetAncestor(p->nHeight - 1) == p->pprev) return false;
        }
        return true;
    });
}

std::optional<PosFinalityOutstanding> PosFinalityJournal::Outstanding(const CPubKey& id, const CBlockIndex& candidate,
    const CChain& active, const History& history)
{
    LOCK(g_journal_mutex);
    const auto* index = Settle(id, &candidate, active, history, {});
    if (!index) return {};
    PosFinalityOutstanding out;
    const auto hash = candidate.GetBlockHash();
    out.own = !index->active.empty() && index->active.rbegin()->second.block == hash;
    for (const auto& rival : index->rivals) out.own |= rival.block == hash;
    out.rivals = index->rivals;
    return out;
}

bool PosFinalityJournal::Allows(const CPubKey& id, const CBlockIndex& candidate, const CChain& active,
    const History& history, const Incomparable& incomparable)
{
    LOCK(g_journal_mutex);
    return Authorize(id, &candidate, active, history, incomparable) != nullptr;
}

std::optional<PosBytes> PosFinalityJournal::Record(PosFinalityEntry e, const CChain& active,
    const History& history, const Incomparable& incomparable, const Sign& sign)
{
    LOCK(g_journal_mutex);
    if (!PosFinalityActiveAt(e.height) || !e.staker.IsCompressed() || !e.staker.IsFullyValid() ||
        !e.bytes.empty() || e.block.IsNull()) return {};
    const auto* candidate = history(e.block);
    if (!candidate || !candidate->pprev || candidate->nHeight != int(e.height) ||
        candidate->pprev->GetBlockHash() != e.parent || PosScopeParent(candidate->pprev)->GetBlockHash() != e.scope ||
        candidate->finality_epoch != e.epoch || IsEscapeBlock(candidate)) return {};
    auto* authorized = Authorize(e.staker,candidate,active,history,incomparable);
    if (!authorized) return {};
    auto& index = *authorized;
    const auto revision_key = std::make_pair(uint8_t{'V'}, e.staker);
    const bool final = e.kind == PosSignKind::FINAL_SIG;
    const bool header = e.kind == PosSignKind::CERT_HDR_SIGN;
    const bool ordinary = e.kind == PosSignKind::GEN0_NOMINATE || e.kind == PosSignKind::PREVOTE || e.kind == PosSignKind::PRECOMMIT;
    const bool revote = e.kind == PosSignKind::REVOTE_NOMINATE || e.kind == PosSignKind::REVOTE_PREVOTE ||
                        e.kind == PosSignKind::REVOTE_PRECOMMIT;
    if (!(final || header || ordinary || revote) || (revote && !e.gen) || (ordinary && e.gen) ||
        (!e.gen && !e.root.IsNull()) || (final && (e.gen || e.round)) || (header && e.digest.IsNull())) return {};
    CHashWriter hw(SER_DISK, 0);
    hw << uint8_t(e.kind) << e.height;
    if (final) hw << e.epoch << e.block;
    else hw << (e.kind == PosSignKind::GEN0_NOMINATE ? e.parent : e.scope) << e.gen << e.round;
    const auto k = std::make_pair(std::make_pair(uint8_t(final ? 'L' : 'Z'), e.staker), hw.GetHash());
    // Every row advances the identity's revision in the batch that writes it,
    // so an index kept by another journal on this database is never trusted
    // past a row it has not seen. This one notes the row itself.
    auto put = [&](const uint256& slot, const PosFinalityEntry& row) {
        if (index.revision == UINT64_MAX) return false;
        CDBBatch batch(db);
        batch.Write(std::make_pair(k.first, slot), row);
        batch.Write(revision_key, index.revision + 1);
        if (final) {
            auto competition = std::make_pair(row.height, row.scope);
            batch.Write(std::make_pair(uint8_t{'S'}, std::make_pair(competition, std::make_pair(row.block, row.staker))), row.bytes);
        }
        if (!db.WriteBatch(batch, true)) return false;
        ++index.revision;
        if (!final) NoteVote(index, row.height, slot);
        return true;
    };
    // A nomination previously recorded by scope still binds its actual
    // parent. A different escape parent has an independent nomination slot.
    if (e.kind == PosSignKind::GEN0_NOMINATE && e.parent != e.scope && !db.Exists(k)) {
        CHashWriter legacy(SER_DISK, 0);
        legacy << uint8_t(e.kind) << e.height << e.scope << e.gen << e.round;
        const auto prior_key = std::make_pair(k.first, legacy.GetHash());
        if (db.Exists(prior_key)) {
            PosFinalityEntry prior;
            if (!db.Read(prior_key, prior)) return {};
            if (prior.parent == e.parent && !put(k.second, prior)) return {};
        }
    }
    if (db.Exists(k)) {
        PosFinalityEntry saved;
        if (!db.Read(k, saved) || saved.bytes.empty() || saved.block != e.block || saved.root != e.root ||
            saved.vr != e.vr || saved.digest != e.digest || saved.parent != e.parent) return {};
        return saved.bytes;
    }
    if (header && !put(k.second, e)) return {};
    e.bytes = sign();
    if (e.bytes.empty()) return {};
    try {
        if (header) {
            if (!IsStrictLowSEcdsaSignature(e.bytes) || !e.staker.Verify(e.digest, e.bytes)) return {};
        } else if (final) {
            const auto f = PosDecode<PosFinalSig>(e.bytes);
            if (f.height != e.height || f.epoch != e.epoch || f.block != e.block || f.parent != e.parent) return {};
        } else if (e.kind == PosSignKind::GEN0_NOMINATE) {
            const auto n = PosDecode<PosNominationStub>(e.bytes);
            if (n.height != e.height || n.block != e.block || n.parent != e.parent || n.round != e.round || n.vr != e.vr) return {};
        } else if (revote) {
            auto matches = [&](const PosRevote& v) {
                return v.height == e.height && v.scope == e.scope && v.block == e.block && v.gen == e.gen &&
                    v.round == e.round && v.root == e.root;
            };
            if (e.kind == PosSignKind::REVOTE_NOMINATE) {
                const auto n = PosDecode<PosRevoteNomination>(e.bytes);
                if (!matches(n) || n.vr != e.vr) return {};
            } else if (!matches(PosDecode<PosRevoteVote>(e.bytes))) return {};
        } else {
            auto v = PosDecode<PosVote>(e.bytes);
            if (v.height != e.height || v.parent != e.parent || v.round != e.round || v.block != e.block) return {};
        }
    } catch (const std::ios_base::failure&) {
        return {};
    }
    if (!put(k.second, e)) return {};
    if (final) {
        const PosFinalityHeld row{e.height, e.epoch, e.block};
        if (active.Contains(candidate)) Extend(index, row, true);
        else index.rivals.push_back(row);
    }
    return e.bytes;
}

namespace {
/** A stored block that still has its body, by height. The rows are ordered by
 *  height on disk, so Compact reads only those it is about to reduce. */
struct PosStoredBody {
    static constexpr uint8_t TAG{'h'};
    uint32_t height{0};
    uint8_t kind{0}; //!< 'b' a proposal, 'i' an escape
    CPubKey id;
    uint256 parent;
    uint32_t anchor_height{0};
    uint256 anchor_hash; //!< null in an escape stored without its anchor
    SERIALIZE_METHODS(PosStoredBody, obj)
    {
        READWRITE(Using<BigEndianFormatter<4>>(obj.height), obj.kind, obj.id, obj.parent, obj.anchor_height, obj.anchor_hash);
    }
    static PosStoredBody Of(uint8_t kind, const CPubKey& id, const CBlockHeader& b)
    {
        return {b.block_height, kind, id, b.hashPrevBlock, b.m_anchor_height, b.m_anchor_hash};
    }
};
//! Present once the blocks stored by earlier versions have their rows.
constexpr uint8_t BODIES_INDEXED{'k'};

template <typename K>
bool WriteStoredBlock(CDBWrapper& db, const K& key, const PosStoredBody& row, const CBlock& block)
{
    CDBBatch batch(db);
    batch.Write(key, block);
    batch.Write(std::make_pair(PosStoredBody::TAG, row), uint8_t{0});
    return db.WriteBatch(batch, true);
}

/** Read a key and require its exact bytes: GetKey ignores trailing ones and
 *  turns a bad public key into an empty one. */
template <typename K>
bool ReadExactKey(CDBIterator& it, K& key)
{
    return it.GetKey(key) && GetSerializeSize(key, CLIENT_VERSION) == it.GetKeySize();
}

template <typename K>
void DropBody(CDBWrapper& db, CDBBatch& batch, const K& key)
{
    CBlock saved;
    // An unreadable row keeps its slot taken as it is.
    try {
        if (!db.Read(key, saved) || saved.vtx.empty()) return;
    } catch (const dbwrapper_error&) {
        return;
    }
    saved.vtx.clear();
    batch.Write(key, saved);
}
} // namespace

void PosFinalityJournal::IndexBodies(size_t batch_bytes)
{
    LOCK(g_journal_mutex);
    if (db.Exists(BODIES_INDEXED)) return;
    CDBBatch batch(db);
    size_t indexed = 0, skipped = 0;
    std::unique_ptr<CDBIterator> it(db.NewIterator());
    for (const uint8_t kind : {uint8_t{'b'}, uint8_t{'i'}}) {
        for (it->Seek(kind); it->Valid(); it->Next()) {
            uint8_t tag;
            if (!it->GetKey(tag) || tag != kind) break;
            std::pair<uint8_t, std::pair<CPubKey, uint256>> slot;
            std::pair<uint8_t, std::pair<std::pair<CPubKey, uint256>, uint256>> proposal;
            std::pair<uint8_t, std::pair<std::pair<CPubKey, uint256>, std::pair<uint32_t, uint256>>> escape;
            const bool legacy = kind == 'i' && ReadExactKey(*it, slot);
            const bool exact = legacy || (kind == 'b' ? ReadExactKey(*it, proposal) : ReadExactKey(*it, escape));
            CBlockHeader header;
            // A damaged row stays as it is, whole: only its space is lost.
            if (!exact || !it->GetKey(slot) || !slot.second.first.IsValid() || !it->GetValue(header)) {
                ++skipped;
                continue;
            }
            auto row = PosStoredBody::Of(kind, slot.second.first, header);
            if (legacy) row.anchor_hash.SetNull();
            batch.Write(std::make_pair(PosStoredBody::TAG, row), uint8_t{0});
            ++indexed;
            if (batch.SizeEstimate() < batch_bytes) continue;
            // Interrupted before the marker, the next start writes them again.
            if (!db.WriteBatch(batch)) throw dbwrapper_error("cannot index stored blocks");
            batch.Clear();
        }
    }
    batch.Write(BODIES_INDEXED, uint8_t{0});
    if (!db.WriteBatch(batch, true)) throw dbwrapper_error("cannot index stored blocks");
    if (indexed || skipped) LogPrintf("PoS: indexed %u stored blocks by height, skipped %u unreadable\n", indexed, skipped);
}

void PosFinalityJournal::Compact(uint32_t final_height)
{
    LOCK(g_journal_mutex);
    CDBBatch batch(db);
    size_t reduced = 0;
    uint32_t highest = 0;
    std::unique_ptr<CDBIterator> it(db.NewIterator());
    for (it->Seek(PosStoredBody::TAG); it->Valid() && reduced < MAX_COMPACT; it->Next()) {
        uint8_t tag;
        if (!it->GetKey(tag) || tag != PosStoredBody::TAG) break;
        std::pair<uint8_t, PosStoredBody> key;
        const auto& row = key.second;
        // A damaged row must not hold back those after it. It could not be erased
        // by its key either, so it does not count as work done.
        if (!ReadExactKey(*it, key) || !row.id.IsValid() || (row.kind != 'b' && row.kind != 'i')) continue;
        if (uint64_t{row.height} + BODY_DEPTH >= final_height) break;
        const auto slot = std::make_pair(row.id, row.parent);
        if (row.kind == 'b') {
            DropBody(db, batch, std::make_pair(row.kind, std::make_pair(slot, row.anchor_hash)));
        } else if (row.anchor_hash.IsNull()) {
            DropBody(db, batch, std::make_pair(row.kind, slot));
        } else {
            DropBody(db, batch, std::make_pair(row.kind, std::make_pair(slot, std::make_pair(row.anchor_height, row.anchor_hash))));
        }
        batch.Erase(key);
        highest = row.height;
        ++reduced;
    }
    if (!reduced) return;
    if (!db.WriteBatch(batch, true)) throw dbwrapper_error("cannot compact stored blocks");
    LogPrint(BCLog::VALIDATION, "PoS: dropped the transactions of %u stored blocks, up to height %u\n", reduced, highest);
}

bool PosFinalityJournal::Proposal(const CPubKey& id, CBlock& block, const CChain& active,
    const History& history, const Incomparable& incomparable, const Sign& sign)
{
    LOCK(g_journal_mutex);
    auto* parent = active.Tip();
    if (!PosFinalityActiveAt(block.block_height) || !parent || parent->GetBlockHash() != block.hashPrevBlock ||
        parent->nHeight+1 != int(block.block_height)) return false;
    auto allowed = [&](const CBlock& body) {
        const auto hash = body.GetHash();
        if (auto indexed = history(hash)) return Authorize(id,indexed,active,history,incomparable) != nullptr;
        CBlockIndex candidate(body);
        candidate.phashBlock = &hash;
        candidate.pprev = parent;
        candidate.nHeight = body.block_height;
        candidate.finality_epoch = parent->finality_epoch;
        return Authorize(id,&candidate,active,history,incomparable) != nullptr;
    };
    const auto k = std::make_pair(uint8_t{'b'},std::make_pair(std::make_pair(id,block.hashPrevBlock),block.m_anchor_hash));
    if (db.Exists(k)) {
        CBlock saved;
        if (!db.Read(k,saved) || saved.hashPrevBlock != block.hashPrevBlock ||
            saved.m_anchor_hash != block.m_anchor_hash || saved.m_anchor_height != block.m_anchor_height ||
            saved.block_height != block.block_height) return false;
        // Compacted: the slot is taken, and its block can no longer be sent.
        if (saved.vtx.empty()) {
            LogPrint(BCLog::VALIDATION, "PoS: not proposing at height %u: block %s, signed on this parent and anchor, has lost its transactions\n",
                     block.block_height, saved.GetHash().ToString());
            return false;
        }
        CScript::const_iterator it = saved.proof.solution.begin();
        opcodetype op;
        PosBytes sig;
        if (!saved.proof.solution.GetOp(it,op,sig) || it != saved.proof.solution.end() ||
            !id.Verify(saved.GetHash(),sig) || !allowed(saved)) return false;
        block = std::move(saved);
        return true;
    }
    if (!allowed(block)) return false;
    auto sig = sign();
    if (!id.Verify(block.GetHash(),sig)) return false;
    block.proof.solution = CScript{} << sig;
    return WriteStoredBlock(db,k,PosStoredBody::Of('b',id,block),block);
}

bool PosFinalityJournal::ProposalReduced(const CPubKey& id, const CBlock& block) const
{
    LOCK(g_journal_mutex);
    CBlock saved;
    return db.Read(std::make_pair(uint8_t{'b'},std::make_pair(std::make_pair(id,block.hashPrevBlock),block.m_anchor_hash)),saved) &&
           saved.vtx.empty();
}

//! What is left to check of an escape without its transactions.
static bool PosReducedEscapeValid(const CPubKey& id, const CBlock& block)
{
    const auto cert = ParsePosRoundCertSolution(block.proof.solution, true);
    return cert && cert->form == PosRoundCertForm::ESCAPE && id.Verify(block.GetHash(), cert->leader_sig);
}

static bool PosEscapeRecordValid(const CPubKey& id, const CBlock& block)
{
    PosArchives archives;
    bool mutated = false;
    const auto cert = ParsePosRoundCertSolution(block.proof.solution, true);
    return PosFinalityActiveAt(block.block_height) &&
           PosReadArchives(block, archives) && archives.escape &&
           BlockMerkleRoot(block, &mutated) == block.hashMerkleRoot && !mutated &&
           cert && cert->form == PosRoundCertForm::ESCAPE &&
           id.Verify(block.GetHash(), cert->leader_sig);
}

std::optional<CBlock> PosFinalityJournal::LoadEscape(const CPubKey& id, const uint256& parent_hash, uint32_t height,
                                                     const std::pair<uint32_t, uint256>& anchor) const
{
    LOCK(g_journal_mutex);
    const auto parent = std::make_pair(id, parent_hash);
    const auto k = std::make_pair(uint8_t{'i'}, std::make_pair(parent, anchor));
    CBlock saved;
    bool found = false;
    if (db.Exists(k)) {
        if (!db.Read(k, saved) || saved.hashPrevBlock != parent_hash || saved.block_height != height ||
            std::make_pair(saved.m_anchor_height, saved.m_anchor_hash) != anchor) {
            throw dbwrapper_error("invalid saved escape");
        }
        found = true;
    } else {
        const auto legacy = std::make_pair(uint8_t{'i'}, parent);
        if (db.Exists(legacy)) {
            if (!db.Read(legacy, saved) || saved.hashPrevBlock != parent_hash || saved.block_height != height) {
                throw dbwrapper_error("invalid saved escape");
            }
            if (std::make_pair(saved.m_anchor_height, saved.m_anchor_hash) == anchor) {
                found = true;
            }
        }
    }
    if (!found) return std::nullopt;
    // Compacted, it still tells that the slot is taken.
    if (!(saved.vtx.empty() ? PosReducedEscapeValid(id, saved) : PosEscapeRecordValid(id, saved))) {
        throw dbwrapper_error("invalid saved escape");
    }
    return saved;
}

bool PosFinalityJournal::SaveEscape(const CPubKey& id, CBlock& block)
{
    LOCK(g_journal_mutex);
    const auto parent = std::make_pair(id,block.hashPrevBlock);
    const auto anchor = std::make_pair(block.m_anchor_height,block.m_anchor_hash);
    const auto k = std::make_pair(uint8_t{'i'},std::make_pair(parent,anchor));
    const bool retry = db.Exists(k);
    bool loaded_from_disk = false;
    if (retry) {
        CBlock saved;
        if (!db.Read(k,saved) || saved.hashPrevBlock != block.hashPrevBlock || saved.block_height != block.block_height ||
            std::make_pair(saved.m_anchor_height,saved.m_anchor_hash) != anchor)
            throw dbwrapper_error("invalid saved escape");
        if (saved.vtx.empty()) { // compacted, as in Proposal
            if (!PosReducedEscapeValid(id, saved)) throw dbwrapper_error("invalid saved escape");
            return false;
        }
        block = std::move(saved);
        loaded_from_disk = true;
    } else {
        const auto legacy = std::make_pair(uint8_t{'i'},parent);
        if (db.Exists(legacy)) {
            CBlock saved;
            if (!db.Read(legacy,saved) || saved.hashPrevBlock != block.hashPrevBlock || saved.block_height != block.block_height)
                throw dbwrapper_error("invalid saved escape");
            if (std::make_pair(saved.m_anchor_height,saved.m_anchor_hash) == anchor) {
                if (saved.vtx.empty()) {
                    if (!PosReducedEscapeValid(id, saved)) throw dbwrapper_error("invalid saved escape");
                    return false;
                }
                block = std::move(saved);
                loaded_from_disk = true;
            }
        }
    }
    if (!PosEscapeRecordValid(id, block)) {
        if (loaded_from_disk) throw dbwrapper_error("invalid saved escape");
        return false;
    }
    return retry || WriteStoredBlock(db,k,PosStoredBody::Of('i',id,block),block);
}
