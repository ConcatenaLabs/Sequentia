// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pos_signing_record.h>

#include <chainparams.h>
#include <clientversion.h>
#include <fs.h>
#include <hash.h>
#include <logging.h>
#include <mainchainrpc.h>
#include <pos.h>
#include <primitives/block.h>
#include <shutdown.h>
#include <streams.h>
#include <util/system.h>
#include <util/time.h>

#include <algorithm>
#include <cassert>
#include <cerrno>
#include <chrono>
#include <cstring>
#include <map>
#include <mutex>
#include <set>

#ifndef WIN32
#include <fcntl.h>
#include <unistd.h>
#endif

const char* const POS_SIGNING_RECORD_WRITE_ERROR = "cannot write the signing record";

namespace {

//! Each entry on disk: magic, payload length, payload, the payload's checksum.
constexpr uint32_t FRAME_MAGIC = 0x31524753; // "SGR1"
constexpr uint32_t MAX_PAYLOAD = 32 * 1024 * 1024;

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
    bool escape_signed{false};   //!< this member's escape signature is on it (§8: it binds every vote at its height)
    bool precommitted{false};    //!< this member precommitted it
    std::string state{"not judged"};
};

Mutex g_mutex;
std::vector<Stored> g_entries GUARDED_BY(g_mutex);
std::map<int, std::map<uint256, Held>> g_held GUARDED_BY(g_mutex);
uint256 g_genesis GUARDED_BY(g_mutex);
PosSigningDamagedHold g_hold GUARDED_BY(g_mutex);
std::set<int> g_certified_heights GUARDED_BY(g_mutex);
PosAnchorJudge g_judge GUARDED_BY(g_mutex);
PosAnchorAncestorReader g_ancestor GUARDED_BY(g_mutex);
PosIndexJudge g_index GUARDED_BY(g_mutex);
std::function<void(const uint256&)> g_query GUARDED_BY(g_mutex);
std::function<int()> g_peers GUARDED_BY(g_mutex);
uint64_t g_file_bytes GUARDED_BY(g_mutex){0};
uint64_t g_dropped_bytes GUARDED_BY(g_mutex){0};
bool g_failed GUARDED_BY(g_mutex){false};
PosSigningRecordStats g_stats GUARDED_BY(g_mutex);
std::vector<PosSigningDamage> g_damage GUARDED_BY(g_mutex);
std::map<std::pair<int, uint256>, uint32_t> g_high_round GUARDED_BY(g_mutex);

void NoteRound(int height, const uint256& parent, uint32_t round) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    auto [it, fresh] = g_high_round.emplace(std::make_pair(height, parent), round);
    if (!fresh) it->second = std::max(it->second, round);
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
//! start, a damaged last entry holds the next height).
//! The same package holds the entry for today's cross-height rules (§12): at
//! every covered height and parent it counts as a precommit and an escape
//! signature on an unknown block, in the signing check across parents
//! (RunCheck, beside the round votes' rules) and for the second arm at the height
//! above (PosSigningBoundAt), so the arm binds at the height above the mark.
void ReportDamaged(PosSigningDamage d) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    LogPrintf("Signing record: %s\n", d.Describe());
    if (d.header_trusted && d.round) NoteRound(d.height, d.parent, *d.round);
    g_damage.push_back(std::move(d));
}

fs::path RecordPath() { return gArgs.GetDataDirNet() / "possigned.dat"; }
fs::path RecordTmpPath() { return gArgs.GetDataDirNet() / "possigned.dat.new"; }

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

//! Write every live entry (and `extra`, if any) to a new file and rename it
//! over the record. g_mutex held.
bool RewriteLocked(const std::vector<std::byte>* extra, std::string& why) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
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

//! The block `hash` at `height` in the check, created if new.
Held& HeldFor(const uint256& hash, int height, const uint256& parent, uint32_t anchor_height, const uint256& anchor_hash,
              bool from_disk) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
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
    } else if (!from_disk) {
        it->second.from_disk = false; // known again in this run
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
    Held& h = HeldFor(e.block_hash, e.height, e.parent_hash, e.anchor_height, e.anchor_hash, from_disk);
    h.signed_here = true;
    if (e.kind == (uint8_t)PosSignKind::ESCAPE_SIG) h.escape_signed = true;
    if (e.kind == (uint8_t)PosSignKind::PRECOMMIT) h.precommitted = true;
}

//! Whether a block anchored at `anchor_height` at `height` is past the window
//! below the reference point `ref` (the tip's anchor, or with no anchoring,
//! the tip's height).
bool PastWindow(uint64_t ref, uint32_t anchor_height, int height)
{
    const uint64_t key = (g_con_bitcoin_anchor || height < 0) ? anchor_height : (uint64_t)height;
    return ref > key + POS_SIGNING_RECORD_WINDOW;
}

//! After the record dropped entries: a block keeps binding while a live entry
//! signs it or while it is certified (the index answers for it); a certified
//! block alone leaves only past the window below `ref`.
void PruneHeld(uint64_t ref) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    std::set<uint256> live;
    for (const Stored& s : g_entries) {
        if (!s.dropped && s.entry.Locks()) live.insert(s.entry.block_hash);
    }
    for (auto h = g_held.begin(); h != g_held.end();) {
        for (auto b = h->second.begin(); b != h->second.end();) {
            Held& held = b->second;
            held.signed_here = live.count(b->first) > 0;
            const bool keep = held.signed_here || (held.certified && !PastWindow(ref, held.anchor_height, held.height));
            b = keep ? std::next(b) : h->second.erase(b);
        }
        h = h->second.empty() ? g_held.erase(h) : std::next(h);
    }
}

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

//! End the damaged-entry hold: drop its stand-in entries and rewrite the file
//! without them, so that a later start does not hold again.
void EndDamagedHold(const char* how) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    if (!g_hold.active) return;
    LogPrintf("Signing record: the hold for an unreadable entry ends at height %d: %s\n", g_hold.height, how);
    g_hold.active = false;
    for (Stored& s : g_entries) {
        if (!s.dropped && s.entry.kind == (uint8_t)PosSignKind::UNREADABLE) {
            s.dropped = true;
            g_dropped_bytes += s.bytes;
        }
    }
    std::string why;
    if (!RewriteLocked(nullptr, why)) Fail(why);
}

//! The damaged-entry hold's part of the check, for a binding signature at
//! `height` (-1: unknown). Returns a refusal, or nothing.
std::optional<std::string> DamagedHoldRefuses(int height, int64_t now_ms) EXCLUSIVE_LOCKS_REQUIRED(g_mutex)
{
    if (!g_hold.active) return std::nullopt;
    if (height < 0) {
        return std::string("this member's signing record ended with an unreadable entry, whose height is unknown, so it "
                           "cannot tell where a block given by hash alone would stand: give the block");
    }
    if (height < g_hold.floor) return std::nullopt;
    if (g_hold.height < 0) {
        g_hold.height = height;
        LogPrintf("Signing record: holding height %d for an unreadable entry: signing nothing there until it is " /* Continued */
                  "certified, passed, or %d ms with a peer pass\n", height, (int)g_hold.bound_ms);
    }
    if (height > g_hold.height) {
        EndDamagedHold("a signature is asked at a greater height");
        return std::nullopt;
    }
    if (height < g_hold.height) return std::nullopt;
    if (g_certified_heights.count(height)) {
        EndDamagedHold("a certificate at that height reached this node");
        return std::nullopt;
    }
    if (g_hold.bound_start_ms == 0 && g_peers && g_peers() > 0) g_hold.bound_start_ms = now_ms;
    if (g_hold.bound_start_ms != 0 && now_ms - g_hold.bound_start_ms >= g_hold.bound_ms) {
        EndDamagedHold("one window and two rounds passed with a peer and no certificate");
        return std::nullopt;
    }
    return strprintf("this member's signing record ended with an unreadable entry that may name a block it signed at "
                     "height %d; it signs nothing there until that height is certified or passed, or for %d ms with a peer",
                     height, (int)g_hold.bound_ms);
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

PosSignCheck RunCheck(const PosSigningEntry& entry, int64_t now_ms, int tip_height, const uint256& tip_hash, std::vector<uint256>& queries)
{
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
        if (g_failed) {
            out.ok = false;
            out.why = POS_SIGNING_RECORD_WRITE_ERROR;
            return out;
        }
        if (auto refusal = DamagedHoldRefuses(entry.height, now_ms)) {
            out.ok = false;
            out.why = *refusal;
            return out;
        }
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
                    if (hash != entry.block_hash) held.emplace_back(hash, h);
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
                    queries.push_back(held[i].first);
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
            queries.push_back(held[i].first);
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
    LOCK(g_mutex);
    g_entries.clear();
    g_held.clear();
    g_certified_heights.clear();
    g_hold = PosSigningDamagedHold{};
    g_damage.clear();
    g_high_round.clear();
    g_genesis = genesis;
    g_file_bytes = 0;
    g_dropped_bytes = 0;
    const fs::path path = RecordPath();
    FILE* f = fsbridge::fopen(path, "rb");
    if (!f) {
        if (fs::exists(path)) {
            error = "cannot open the signing record " + fs::PathToString(path);
            return false;
        }
        return true;
    }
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
    uint64_t damaged_bytes = 0;
    bool chain_seen = false;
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
                uint32_t sum;
                std::memcpy(&sum, &data[pos + V2_FIXED + body_len], 4);
                if (Checksum(Span<const std::byte>(&data[pos + 4], V2_HEADER + 4 + body_len)) == sum) {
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
            g_file_bytes += st.bytes;
            g_entries.push_back(std::move(st));
            pos += V2_FIXED + (size_t)body_len + 4;
            continue;
        }
        if (left >= 8) std::memcpy(&len, &data[pos + 4], 4);
        // Cut short: fewer bytes than any whole entry, or a frame whose length
        // runs past the end of the file. A write that never completed: its
        // signature never left the process (a signature leaves only after its
        // entry is synced), and nothing can follow it.
        if (left < 8 || (magic == FRAME_MAGIC && len <= MAX_PAYLOAD && left < 12 + (size_t)len)) {
            torn = true;
            LogPrintf("Signing record: dropping a last entry cut short (%u bytes): a write that never completed\n",
                      (unsigned)left);
            break;
        }
        bool whole = magic == FRAME_MAGIC && len <= MAX_PAYLOAD;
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
            // Whole in length but unreadable. As the last entry it is either
            // an append whose size reached the disk before its contents (its
            // signature never left) or a synced entry that rotted (it may
            // have): the node starts and holds (PosSigningDamagedHold).
            // Anything readable after it means the file is damaged inside.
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
        g_file_bytes += st.bytes;
        g_entries.push_back(std::move(st));
        pos += 12 + (size_t)len;
    }
    if (!chain_seen && !g_entries.empty()) {
        error = "the signing record " + where + " names no chain";
        return false;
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
        int floor = 0;
        for (const Stored& st : g_entries) floor = std::max(floor, (int)st.entry.height);
        PosSigningEntry stand_in;
        stand_in.kind = (uint8_t)PosSignKind::UNREADABLE;
        stand_in.height = floor;
        stand_in.time = GetTime();
        Stored st;
        st.entry = stand_in;
        st.bytes = Frame(stand_in).size();
        g_entries.push_back(std::move(st));
        LogPrintf("Signing record: the last entry (%u bytes) is whole but unreadable; a copy of the file is kept as %s. " /* Continued */
                  "This member signs nothing at the first height from %d it is asked to sign at, until that height is "
                  "certified or passed, or for one window and two rounds with a peer\n", (unsigned)damaged_bytes, copy, floor);
        g_hold.copy = copy;
        g_hold.bytes = damaged_bytes;
    }
    // A hold for an unreadable entry, found now or at an earlier start.
    for (const Stored& st : g_entries) {
        if (st.entry.kind != (uint8_t)PosSignKind::UNREADABLE) continue;
        g_hold.active = true;
        g_hold.floor = std::max(g_hold.floor, (int)st.entry.height);
    }
    if (g_hold.active) {
        g_hold.bound_ms = PosSigningWindowMs() + 2 * PosSigningRoundMs();
        if (!damaged) {
            LogPrintf("Signing record: an unreadable entry found at an earlier start still holds: this member signs " /* Continued */
                      "nothing at the first height from %d it is asked to sign at, until that height is certified or "
                      "passed, or for %d ms with a peer\n", g_hold.floor, (int)g_hold.bound_ms);
        }
    }
    for (const Stored& st : g_entries) HoldEntry(st.entry, /*from_disk=*/true);
    LogPrintf("Signing record: %u entries loaded, %u height(s) signed\n", (unsigned)g_entries.size(), (unsigned)g_held.size());
    if (torn || damaged || (!chain_seen && !data.empty())) {
        // Rewrite now, so that no later entry is appended after the bad one.
        std::string why;
        if (!RewriteLocked(nullptr, why)) {
            error = "cannot rewrite the signing record: " + why;
            return false;
        }
    }
    return true;
}

bool PosSigningRecordAppend(const PosSigningEntry& entry)
{
    bool abort = false;
    {
        LOCK(g_mutex);
        if (g_failed) return false;
        const int64_t t0 = SteadyUs();
        const std::vector<std::byte> fr = Frame(entry);
        const fs::path path = RecordPath();
        std::string why;
        bool ok;
        if (!fs::exists(path) || g_file_bytes == 0) {
            // A new file (or one removed under the node): write the chain
            // entry and every entry kept in memory with this one.
            ok = RewriteLocked(&fr, why);
        } else {
            FILE* f = fsbridge::fopen(path, "ab");
            ok = f != nullptr;
            if (!ok) why = "cannot open " + fs::PathToString(path);
            if (ok && !WriteAll(f, fr)) {
                ok = false;
                why = "cannot write " + fs::PathToString(path);
            }
            if (ok && !FileCommit(f)) {
                ok = false;
                why = "cannot sync " + fs::PathToString(path);
            }
            if (f && fclose(f) != 0 && ok) {
                ok = false;
                why = "cannot close " + fs::PathToString(path);
            }
        }
        if (!ok) {
            Fail(why);
            abort = true;
        } else {
            Stored s;
            s.entry = entry;
            s.bytes = fr.size();
            g_file_bytes += s.bytes;
            g_entries.push_back(std::move(s));
            HoldEntry(entry, /*from_disk=*/false);
            if (PosSigningKindHasRound(entry.kind)) NoteRound(entry.height, entry.parent_hash, entry.round);
            const int64_t us = SteadyUs() - t0;
            ++g_stats.appends;
            g_stats.last_append_us = us;
            g_stats.max_append_us = std::max(g_stats.max_append_us, us);
            g_stats.total_append_us += us;
            LogPrint(BCLog::VALIDATION, "Signing record: kind %d, block %s at height %d, %u bytes, synced in %d us\n",
                     (int)entry.kind, entry.block_hash.GetHex(), entry.height, (unsigned)fr.size(), (int)us);
        }
    }
    if (abort) {
        AbortNode("Failed to write the signing record");
        return false;
    }
    return true;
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
    if (block.height < 0) return;
    LOCK(g_mutex);
    g_certified_heights.insert(block.height);
    while (g_certified_heights.size() > 1000) g_certified_heights.erase(g_certified_heights.begin());
    Held& h = HeldFor(block.hash, block.height, block.parent, block.anchor_height, block.anchor_hash,
                      route == PosCertRoute::INDEX_AT_START);
    if (h.parent.IsNull()) h.parent = block.parent;
    if (!h.certified) {
        LogPrint(BCLog::VALIDATION, "Signing record: holds a full certificate for %s at height %d (%s)\n",
                 block.hash.GetHex(), block.height, PosCertRouteName(route));
    }
    h.certified = true;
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

PosSignCheck PosSigningCheckNow(const PosSigningEntry& entry, int64_t now_ms, int tip_height, const uint256& tip_hash)
{
    std::vector<uint256> queries;
    PosSignCheck out = RunCheck(entry, now_ms, tip_height, tip_hash, queries);
    SendQueries(queries);
    return out;
}

PosSigningGate::PosSigningGate(PosSigningEntry entry, int64_t now_ms, int tip_height, const uint256& tip_hash)
    : m_entry(std::move(entry))
{
    g_gate_mutex.lock();
    m_locked = true;
    m_check = PosSigningCheckNow(m_entry, now_ms, tip_height, tip_hash);
    if (!m_check.ok) {
        LogPrint(BCLog::VALIDATION, "Signing record: not signing %s at height %d: %s\n", m_entry.block_hash.GetHex(),
                 m_entry.height, m_check.why);
    }
}

PosSigningGate::~PosSigningGate()
{
    if (m_locked) g_gate_mutex.unlock();
}

bool PosSigningGate::Record()
{
    const bool ok = m_check.ok && PosSigningRecordAppend(m_entry);
    if (m_locked) {
        m_locked = false;
        g_gate_mutex.unlock();
    }
    return ok;
}

std::optional<PosBoundBlock> PosSigningBoundAt(int height, const uint256& except, const PosSigningEntry& to_sign, int64_t now_ms,
                                               bool escape_frees)
{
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
        if (g_hold.active && height >= g_hold.floor && (g_hold.height < 0 || g_hold.height == height)) return true;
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

std::vector<uint256> PosSigningRestartGrace(int height, int64_t now_ms)
{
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

void PosSigningRecordIndexWritten(int tip_height, uint32_t tip_anchor_height, const PosIndexHoldsCertificate& index_certifies)
{
    bool abort = false;
    {
        LOCK(g_mutex);
        if (g_failed) return;
        const uint64_t ref = g_con_bitcoin_anchor ? tip_anchor_height : (uint64_t)std::max(0, tip_height);
        size_t dropped = 0;
        for (Stored& s : g_entries) {
            if (s.dropped) continue;
            const PosSigningEntry& e = s.entry;
            // The stand-in for an unreadable entry goes only when its hold ends.
            if (e.kind == (uint8_t)PosSignKind::UNREADABLE) continue;
            // Dropped only where something else answers for it: the index
            // just written carries its block with a verified full certificate
            // (the check holds that block as certified now, and the scan at
            // the next start finds it there again), or it is past the window.
            // An entry whose block is uncertified, or known only as a
            // proposal or a sibling, stays: nothing else would hold it.
            bool drop = false;
            if (e.height >= 0 && index_certifies(e.block_hash)) {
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
        PruneHeld(ref);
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
    LOCK(g_mutex);
    g_entries.clear();
    g_held.clear();
    g_certified_heights.clear();
    g_hold = PosSigningDamagedHold{};
    g_file_bytes = 0;
    g_dropped_bytes = 0;
    g_failed = false;
    g_stats = PosSigningRecordStats{};
    g_damage.clear();
    g_high_round.clear();
}

std::optional<PosBoundBlock> PosSigningRoundArmBound(int parent_height, const uint256& parent, uint32_t anchor_height,
                                                     const uint256& anchor_hash, int64_t now_ms)
{
    // Judged by the parent's anchor, which every block built on it extends.
    const PosSigningEntry probe = PosSigningRoundEntryFor(PosSignKind::PRECOMMIT, parent_height + 1, parent, 0, parent,
                                                          anchor_height, anchor_hash, CPubKey());
    return PosSigningBoundAt(parent_height, parent, probe, now_ms, /*escape_frees=*/false);
}
