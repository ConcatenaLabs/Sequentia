// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// SEQUENTIA: the signing record (possigned.dat) and the signing check.
//
// A committee member's knowledge of what it signed must survive any stop. The
// block index reaches the disk only at a chainstate flush or at the periodic
// write, and signing writes nothing, so a member killed, crashed or cut from
// power shortly after it signed could restart as if it never had: it would then
// sign a rival at a height it already signed, which is how one producer holding
// a quorum certifies two blocks at one height.
//
// So every path by which this node's keys sign a block goes through one gate
// (PosSigningGate): the gossip share, the gossip proposal, the leader-only
// producer, generateposblock, submitposblock, musigpartialsign and
// recertifyposblock. The gate first runs the signing check (the share-lock,
// below), then the signature is made, then it is written here as one entry and
// synced to the disk before it leaves the process: before the share is
// flooded, the proposal sent, the block submitted or the RPC answered. A write
// that fails means nothing leaves, and the node shuts down: a member that
// cannot record must not sign. The wallet's signblock does not sign
// proof-of-stake blocks.
//
// The signing check is the share-lock, kept per height and per signed block,
// for the record's entries loaded at the start and those made since alike.
// Before this node signs block B at height H, every other block it signed at H
// (a share, a certified or led block, or a MuSig2 partial signature whose
// block it knows) is judged against Bitcoin:
//  - its anchor is gone from Bitcoin's best chain, as the parent chain's
//    daemon answers in this check (never a remembered answer): any escape it
//    had is void, and it binds nothing for a block that cannot share a
//    Bitcoin history with it: one anchored at least as high, whose Bitcoin
//    chain holds a different block at the old anchor's height, or one
//    anchored lower at a block the old anchor's own chain does not hold (read
//    from the old anchor's header when the daemon has it). Bitcoin may
//    return to the old anchor, so a block that could stand on the same history
//    stays refused, with no timer and no Bitcoin release;
//  - the parent chain's daemon gives no verdict (no answer within the check's
//    bound, PosSigningDaemonBudgetMs): B is refused until it does;
//  - its anchor stands: it binds until its escape, which is the protocol's
//    own: the node asks its peers for that block's certificate and waits one
//    round; a certificate seen holds the height, silence frees it. The escape
//    counts only while the anchor stands unbroken: when Bitcoin replaces the
//    anchor and later returns to it, the block binds again and the next rival
//    waits for a new query and a new round.
// The same block again is always free, and blocks signed on two Bitcoin
// branches that share no history never refuse each other: that is following
// Bitcoin, not a fault.
// A block this node holds a verified full certificate for binds its height for
// good, whether or not this member signed it, for as long as this node could
// still accept it: its block index entry is not failed for any reason, and its
// anchor stands (on a node that does not watch Bitcoin: while it is on the
// active chain). A certified block invalid here for a reason other than
// Bitcoin (an operator's invalidateblock, an invalid ancestor) escapes as
// above, with or without the anchor watcher; one the anchor watcher dropped,
// through its own anchor or an ancestor's, binds nothing for a block that
// cannot share a Bitcoin history with it once the parent chain says now that
// the anchor is replaced (the watcher's mark alone,
// which can be from before a restart, is no verdict). What binds a height is decided in RunCheck, from
// one map of what this node learned (the record's entries: this member's
// signatures; and every verified certificate, which comes from the block index
// read at the start for the record's window, PosSigningNoteIndexAtStart, then
// from each connect and from the certificate message, all through
// PosSigningNoteCertificate) and from the node's state read at that moment
// (the block index, PosSigningSetIndexJudge, and the parent chain). The record
// drops an entry only once the index on disk carries its block with a verified
// certificate, so no compaction weakens the check.
// All of this is local signing policy, never a validity rule.
//
// The file names its chain (its first entry carries the genesis hash), is
// append-only, one framed entry per signing event, and is rewritten without
// the dropped entries once they are more than half of it.
//
// Beside it, possigned.mark keeps the record's height mark: a height at or
// above every height the record has written an entry at, and, for the 4 KB
// sector of the record that the next append writes into (with the sector
// before it when that append starts a fresh one), a height at or below every
// entry with a byte there. The appends are not in height order: after Bitcoin
// replaces an anchor, the member signs again below heights it has signed at,
// and a torn last sector can take such an entry while a higher one before it
// survives. The mark has two slots, each alone in an aligned 4 KB block,
// written in turn. Before an entry is written at a height outside what the
// mark says of the sector it goes into, or into a sector the mark does not
// name, the new mark goes into the slot not holding the last one and is
// synced; only then is the record touched. A write cut by a power loss can
// damage only the slot being written: the other still covers every entry
// already written, and nothing is written yet under the new one. So when the
// end of the record is found unreadable at a start (a torn write of its last
// sector can take entries already synced and sent with it), the heights their
// signatures may be at are bounded by the mark, whatever the block index,
// which lags the record, says.

#ifndef BITCOIN_POS_SIGNING_RECORD_H
#define BITCOIN_POS_SIGNING_RECORD_H

#include <primitives/transaction.h>
#include <pubkey.h>
#include <serialize.h>
#include <sync.h>
#include <uint256.h>

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

class CBlock;
class ChainstateManager;
extern RecursiveMutex cs_main;

/** What a signing record entry's signature was. */
enum class PosSignKind : uint8_t {
    SHARE = 1,      //!< a committee member's gossip share (BLS) on a proposal
    PROPOSAL = 2,   //!< a leader's signature on its own gossip proposal
    CERTIFIED = 3,  //!< a block this node signed whole and submitted (leader and committee keys)
    LEADER = 4,     //!< a leader's signature on a block whose committee signed elsewhere (submitposblock)
    PARTIAL = 5,    //!< a MuSig2 partial signature (musigpartialsign)
    RECERTIFY = 6,  //!< a new certificate for an existing block (recertifyposblock, test chains only)
    UNREADABLE = 7, //!< stands for an unreadable end of the record found at a start: its height and block hash say which heights its hold covers
    CHAIN = 8,      //!< the record's first entry: block_hash is the chain's genesis hash
    // From the round-certificate height (pos.h PosRoundCert): one entry per vote,
    // in their own frame (PosSigningRoundKind), with the round in a header that
    // has a checksum of its own.
    PREVOTE = 9,         //!< a prevote: height, parent, round, block (and the block's anchor, for retention)
    PRECOMMIT = 10,      //!< a precommit: height, parent, round, block, anchor
    ESCAPE_SIG = 11,     //!< an escape signature: height, parent, block, anchor
    FINAL_SIG = 13,
    GEN0_NOMINATE = 14,
    REVOTE_NOMINATE = 15,
    REVOTE_PREVOTE = 16,
    REVOTE_PRECOMMIT = 17,
    CERT_HDR_SIGN = 18,
    STORED_PROPOSAL = 12, //!< a leader's stored proposal on one anchor: height, parent, anchor, block
};

/** Or'd into a round vote's kind (PREVOTE, PRECOMMIT, ESCAPE_SIG), the mark
 *  that the vote of the entry before it was recorded and never sent: found no
 *  longer due after its record (RV141 L1). The vote's own entry still binds as
 *  if sent; the mark binds nothing. It says only that the vote never left, so
 *  that nothing re-sending recorded votes (after a restart) sends it after its
 *  edge or beside a polka. Written in the round frame, retained like its vote. */
constexpr uint8_t POS_SIGN_WITHHELD = 0x40;

/** Whether `kind` is one of the round-bound kinds, written in the second frame
 *  format (a withheld mark among them), and whether it names a round. */
bool PosSigningRoundKind(uint8_t kind);
bool PosSigningKindHasRound(uint8_t kind);

/** One signing event: what was signed, by which keys, and what the block spends. */
struct PosSigningEntry {
    uint8_t kind{0};
    uint256 block_hash;
    int32_t height{-1};          //!< -1: the block is not known to this node (a partial signature over a bare hash)
    uint256 parent_hash;
    uint32_t anchor_height{0};   //!< the block's Bitcoin anchor; for an unknown block, the parent chain height known when signing
    uint256 anchor_hash;         //!< null when the block or its anchor is unknown
    int64_t time{0};             //!< when it was signed (seconds)
    std::vector<CPubKey> signers;
    //! What the block spends: each non-coinbase input's outpoint and the spending transaction's id.
    std::vector<std::pair<COutPoint, uint256>> spends;
    //! The round of a prevote or a precommit. Round-bound kinds only: it is
    //! written in their frame's header, never by SERIALIZE_METHODS below, which
    //! is the legacy entries' format byte for byte.
    uint32_t round{0};

    SERIALIZE_METHODS(PosSigningEntry, obj)
    {
        READWRITE(obj.kind, obj.block_hash, obj.height, obj.parent_hash, obj.anchor_height, obj.anchor_hash,
                  obj.time, obj.signers, obj.spends);
    }

    //! Whether this entry holds its height like the share-lock: a share, a
    //! block this node certified, led or recertified, or a MuSig2 partial
    //! signature whose block it knows. A proposal does not (every member
    //! proposes at every height; a proposal certifies only with others'
    //! shares), nor does a partial signature over a bare hash, whose height
    //! is unknown.
    bool Locks() const;
};

/** Build an entry for `block` at `height` signed by `signers`. */
PosSigningEntry PosSigningEntryFor(PosSignKind kind, const CBlock& block, int height, std::vector<CPubKey> signers);

/** Build a round-bound entry (`kind` one of PREVOTE, PRECOMMIT, ESCAPE_SIG,
 *  STORED_PROPOSAL; `round` is kept for the first two only) by `key`. Like every
 *  entry it is appended and synced (PosSigningRecordAppend) after the signature
 *  is made and before the message leaves: sign, append, sync, send.
 *
 *  These entries are recorded, loaded and retained like the others. A
 *  precommit and an escape signature hold their height like a share (§12):
 *  across parents at that height (the signing check, with its query and its
 *  silent round) and for the second arm at the next height
 *  (PosSigningBoundAt). An escape signature binds as today's share (§8): no
 *  prevote, precommit or escape signature at its height, on any parent, until
 *  its block's certificate was asked for and one round passed with none, or its
 *  anchor is replaced. A precommit binds an escape signature the same way on
 *  any parent (§8, "today's release from X"); a precommit on its own parent is
 *  the lock's business (PosRoundLockAllows), not the check's. A prevote and a
 *  stored proposal bind nothing; a prevote is refused only by an escape
 *  signature or a certified block, a stored proposal only by a certified block. */
PosSigningEntry PosSigningRoundEntryFor(PosSignKind kind, int height, const uint256& parent, uint32_t round,
                                        const uint256& block, uint32_t anchor_height, const uint256& anchor_hash,
                                        const CPubKey& key);

/** The highest round of any entry recorded at (`height`, `parent`): its prevotes
 *  and precommits, and a damaged entry whose header was still trustworthy. A
 *  member must never act there in a lower round, whatever its clock says.
 *  nullopt when nothing with a round is recorded there. */
std::optional<uint32_t> PosSigningHighestRound(int height, const uint256& parent);

/** A damaged entry found by the last load: either its header (kind, height,
 *  parent, round) passed its own checksum though the entry did not, so it is
 *  known what and where it was; or not even the header can be trusted (any
 *  damaged legacy entry, whose frame has no header checksum). */
struct PosSigningDamage {
    bool header_trusted{false};
    uint8_t kind{0};
    int height{-1};
    uint256 parent;
    std::optional<uint32_t> round;
    uint64_t offset{0};   //!< where in the file the entry starts
    bool last{false};     //!< nothing readable follows it
    std::string Describe() const;
};
/** The damaged entries the last load found (today it stops at the first). */
std::vector<PosSigningDamage> PosSigningRecordDamage();

/** Load possigned.dat and poscerts.dat from the data directory for the chain
 *  whose genesis is `genesis`, and start the pos-cert-io persistence thread.
 *  Returns false, with `error` set to what to do, when possigned.dat
 *  cannot be read, belongs to another chain or names none, was written by a
 *  newer format, or is damaged before its last entry; and when its height mark
 *  (possigned.mark) cannot be read, has neither slot whole, names another
 *  chain or was written by a newer format. A last entry whose own frame shows
 *  it cut short (fewer bytes than a frame's magic and length, or a round
 *  entry, whose checked header carries its length, ending before that length)
 *  is a write that never completed, and is dropped. A last entry that cannot
 *  be read otherwise (whole in length but failing its checksum, or a legacy
 *  frame, whose length no checksum covers, running past the end of the file)
 *  cannot be told apart from a synced entry that was damaged: the node starts,
 *  keeps a copy of the file beside it, and holds every height the lost entries
 *  may be at (see PosSigningDamagedHold). A record with no height mark beside
 *  it (written before the mark existed) gets one with the next entry written,
 *  unless such a hold is unbounded. */
bool PosSigningRecordLoad(const uint256& genesis, std::string& error);

/** Stop and join the dedicated pos-cert-io persistence thread on shutdown. */
void PosSigningRecordStop();

/** Append `entry` and sync it to the disk. An entry the record's height mark
 *  does not cover where it is written (above the mark, below the lowest height
 *  the mark gives for the sector it goes into, or in a sector the mark does not
 *  name) first has the mark written to cover it, and synced, before the record
 *  is touched. Returns true only once both are durable; on failure (now
 *  or at any earlier write) returns false, and the node is shutting down
 *  (AbortNode, "Failed to write the signing record").
 *  The caller then releases nothing. Signing paths use PosSigningGate, which
 *  calls this. Takes the record's own lock; call it with no producer lock held
 *  (cs_main may be held). */
bool PosSigningRecordAppend(const PosSigningEntry& entry);

/** The error a signing RPC returns when the record cannot be written. */
extern const char* const POS_SIGNING_RECORD_WRITE_ERROR;

/** What the parent chain says of a signed block's Bitcoin anchor. */
enum class PosAnchorStanding {
    STANDS,     //!< on Bitcoin's best chain
    GONE,       //!< replaced: off Bitcoin's best chain (or unknown to a synced daemon)
    UNDECIDED,  //!< no verdict: the daemon does not answer, or has not synced that far
};

/** How the signing check judges anchors, and how it reaches the network.
 *  Set at the start (init) and cleared at shutdown. The judge is asked once
 *  per check about every anchor the check needs (each named once), and
 *  answers one standing per anchor, in order; or nothing at all (nullopt)
 *  while the node does not watch Bitcoin (-validateanchor=0). With no answer
 *  on an anchored chain, valid entries made in this run stand, and valid
 *  entries loaded from the disk bind nothing: such a node cannot tell a
 *  replaced anchor from a standing one. An entry invalid on the node escapes
 *  after one round either way.
 *  GONE releases a block at once for a block that cannot share a Bitcoin
 *  history with it, so it must be the daemon's answer in this
 *  check, never a remembered one (init: CheckMainchainAnchorsFresh); STANDS
 *  may come from what the node remembers, since it only ever holds more (a
 *  remembered STANDS lasts until the anchor watcher's next tick, so that is
 *  when a replacement of such an anchor releases the block). The
 *  judge waits for the daemon at most PosSigningDaemonBudgetMs(), and an
 *  anchor not answered by then is UNDECIDED. */
using PosAnchorJudge = std::function<std::optional<std::vector<PosAnchorStanding>>(
    const std::vector<std::pair<uint32_t, uint256>>& anchors)>;
void PosSigningSetAnchorJudge(PosAnchorJudge judge);

/** How the signing check reads Bitcoin's block tree: the hash of the block at
 *  `ancestor_height` on the chain ending at the block `hash` (at `height`), or
 *  nothing when the daemon gives no answer. It walks that block's own ancestry,
 *  so its answer does not depend on which chain is best when it is asked, and
 *  it never needs the header of a block the daemon may not have received. */
using PosAnchorAncestorReader = std::function<std::optional<uint256>(uint32_t height, const uint256& hash, uint32_t ancestor_height)>;
void PosSigningSetAncestorReader(PosAnchorAncestorReader reader);
void PosSigningSetNetwork(std::function<void(const uint256& block_hash)> query_certificate, std::function<int()> peer_count);

/** The parent chain moved (the anchor watcher): every anchor above
 *  `unchanged_height` may have changed side (a negative value: any anchor),
 *  so a block anchored there loses its escape. */
void PosSigningParentMoved(int unchanged_height);

/** A block this node holds a verified full certificate for. */
struct PosCertifiedBlock {
    uint256 hash;
    int height{-1};
    uint256 parent;
    uint32_t anchor_height{0};
    uint256 anchor_hash;
};

/** How a verified full certificate reached this node (for the log only: what
 *  the certificate binds is read from the node's state at each check). */
enum class PosCertRoute {
    CONNECTED,      //!< its block connected here (ConnectBlock checked the certificate): any block route, RPC or peer
    CERTIFICATE,    //!< a certificate message, verified (PosVerifyCertificate); the block may not be here yet
    UPGRADE,        //!< a fuller certificate adopted for a block that connected here
    INDEX_AT_START, //!< the block index at the start: connected here once (valid or failed since)
};
const char* PosCertRouteName(PosCertRoute route);

/** How long a node holds production at a height for which it knows a verified
 *  quorum certificate while awaiting the block body. */
static constexpr int64_t POS_CERT_HOLD_MS = 30000;

/** The one function by which every verified full certificate reaches the
 *  signing check, whatever its route. It records only that this node learned
 *  a verified certificate for this block; whether it binds is decided at each
 *  check from the node's state (see PosIndexStanding). A certificate that has
 *  not been verified (a header, a body not yet connected) is not passed here:
 *  binding on one would let any leader freeze a height with a fake aggregate.
 *  Takes the record's lock; cs_main may be held. */
void PosSigningNoteCertificate(const PosCertifiedBlock& block, PosCertRoute route);

/** Flush any pending durable `poscerts.hold` write (e.g. after runtime capacity
 *  overflow) via condition-variable barrier on `pos-cert-io`. Returns true if
 *  no hold write is pending or the target hold sequence committed durably, and
 *  false on write failure, inactive I/O thread, or shutdown. Call strictly
 *  outside `cs_main` and the record lock. */
bool PosSigningFlushPendingHold() LOCKS_EXCLUDED(::cs_main);

/** Note an effective chain-state binding change (block revival or active-chain
 *  certificate upgrade). Takes only the record's lock; cs_main may be held. */
void PosSigningNoteBindingChange();

/** Note that `hash` at `height` just connected to the active tip; updates the
 *  active window reference, clears a damaged-certificate hold once past window,
 *  and bumps the binding epoch if `hash` was already held as certified. Takes
 *  only the record's lock; cs_main may be held. */
void PosSigningNoteTipConnected(int height, const uint256& hash, std::optional<uint32_t> anchor_height = std::nullopt);

/** Note that the active tip just disconnected down to `(new_tip_height,
 *  new_tip_anchor_height)`; bumps the binding epoch and lowers the active
 *  window reference so post-reorg pruning never drops in-window certificates.
 *  Takes only the record's lock; cs_main may be held. */
void PosSigningNoteTipDisconnected(int new_tip_height, uint32_t new_tip_anchor_height);

/** Establish the startup active tip's window reference and damaged-hold floor,
 *  pruning past-window persisted certificates before INDEX_AT_START scan.
 *  Takes only the record's lock; cs_main may be held. */
void PosSigningNoteStartupTip(int tip_height, uint32_t tip_anchor_height);

/** Note that `hash` (and any held descendants) was invalidated via
 *  InvalidateBlock: drops its cached producer certificate pin immediately and
 *  bumps the binding epoch if any held certified block was affected. Takes
 *  only the record's lock; cs_main may be held. */
void PosSigningNoteInvalidated(const uint256& hash);

/** Lock-only producer certificate pin query (acquires ONLY the record's lock,
 *  zero cs_main, zero RPC): true iff `height` holds a verified certificate
 *  that has not been invalidated and arrived within POS_CERT_HOLD_MS on the
 *  monotonic steady clock (`now_ms < 0` reads `PosSigningSteadyMs()`). */
bool PosSigningCachedCertPinAt(int height, int64_t now_ms = -1);

/** Prune window-retained certificate records (`poscerts.dat`) past
 *  POS_SIGNING_RECORD_WINDOW below the active tip `(tip_height, tip_anchor_height)`. */
void PosSigningPruneCertsWindow(int tip_height, uint32_t tip_anchor_height);

/** What this node's block index says of a held block, read at each check.
 *  Read, never stored: a flag set by an event (a connect, a disconnect, an
 *  invalidation) is wrong as soon as an event is missed or comes in another
 *  order, which is how a certificate that arrived after an invalidation, or
 *  for a body that never connected, kept binding a height the node itself no
 *  longer supported. */
enum class PosIndexStanding {
    UNKNOWN,    //!< neither the block nor its parent is in the index
    ACTIVE,     //!< on the active chain
    OFF_ACTIVE, //!< off the active chain, and neither it nor an ancestor is failed (a side block, a header, a certificate only)
    FAILED,     //!< it or an ancestor is invalid here: invalidateblock, or a consensus failure
    ORPHANED,   //!< the anchor watcher invalidated it or an ancestor, because Bitcoin had replaced an anchor at or below it
};
/** A held block's standing, and for ORPHANED the anchors the watcher's marks
 *  name. The watcher's mark (BLOCK_FAILED_ANCHOR) persists on disk and is
 *  cleared only when the watcher revives the block, so it says that Bitcoin
 *  replaced an anchor at some time, possibly in an earlier run of the node.
 *  The check therefore asks the parent chain about those anchors now, and
 *  releases at once only on its current verdict. */
struct PosIndexState {
    PosIndexStanding standing{PosIndexStanding::UNKNOWN};
    //! ORPHANED: the anchor of the bottom block of each failed run the watcher
    //! made on the way down to the active chain (the block it invalidated).
    std::vector<std::pair<uint32_t, uint256>> orphan_anchors;
    //! ORPHANED: a failed run below the block that the watcher did not make
    //! (invalidateblock, a consensus failure).
    bool failed_otherwise{false};
    //! The last time in this run that failure marks were cleared on this
    //! block or on one of its ancestors (reconsiderblock, the anchor
    //! watcher's revival), as a number that only grows; 0 if never. An escape
    //! from a certified block counts only while this has not moved: once the
    //! block may have been valid again, a later failure owes its own round,
    //! even if no check ran while it was valid. A call that clears nothing
    //! (a valid block reconsidered), or clears another branch, leaves it as
    //! it was.
    uint64_t revivals{0};
    PosIndexState(PosIndexStanding s = PosIndexStanding::UNKNOWN) : standing(s) {}
};
//! The block `hash` (whose parent is `parent`, for a block the index does not
//! hold yet). Takes cs_main; called with no record lock held.
using PosIndexJudge = std::function<PosIndexState(const uint256& hash, const uint256& parent)>;
void PosSigningSetIndexJudge(PosIndexJudge judge);

/** How two Bitcoin anchors stand to each other: comparable when one is an
 *  ancestor of the other in Bitcoin's block tree (equal included), else
 *  incomparable; unknown while the parent chain gives no answer. */
enum class PosAnchorRelation { COMPARABLE, INCOMPARABLE, UNKNOWN };
using PosAnchorRelate = std::function<PosAnchorRelation(uint32_t a_height, const uint256& a, uint32_t b_height, const uint256& b)>;

/** R1's two tests, read through `reader` (the signing check's ancestor reader):
 *  the higher anchor's chain holds the lower one at its height, or not. Equal
 *  heights: comparable only when equal. UNKNOWN when the reader has no answer. */
PosAnchorRelation PosAnchorsRelate(const PosAnchorAncestorReader& reader, uint32_t a_height, const uint256& a,
                                   uint32_t b_height, const uint256& b);

/** A block at one (height, parent) with its anchor and a round: a precommit
 *  this member recorded, or a polka (prevotes of Q seats in one round for one
 *  block) it holds. */
struct PosRoundBlock {
    uint256 block;
    uint32_t anchor_height{0};
    uint256 anchor_hash;
    uint32_t round{0};
};

/** What the lock needs to know of one member at one (height, parent). */
struct PosLockState {
    std::vector<PosRoundBlock> precommits; //!< every precommit it recorded here (any number per block)
    std::vector<PosRoundBlock> polkas;     //!< every polka it holds here
    //! The blocks it signed at this height (precommitted or escape-signed),
    //! with what its daemon says of their anchors now.
    std::vector<std::pair<uint256, PosAnchorStanding>> signed_at_height;
};

enum class PosLockVerdict {
    ALLOWED,
    LOCKED,           //!< a block it precommitted binds it (`binding`, at `binding_round`)
    UNDECIDED_ANCHOR, //!< a block it signed at this height has an anchor its daemon cannot judge (`binding`)
    NO_POLKA,         //!< (precommit only) it holds no polka of this round for the block
};
struct PosLockAnswer {
    PosLockVerdict verdict{PosLockVerdict::ALLOWED};
    uint256 binding;
    uint32_t binding_round{0};
};

/** The lock, as a pure predicate: whether a member in state `st` may prevote
 *  `v` (its block and anchor) in round `r`. For every block u != v it
 *  precommitted, with ru its last precommit round for u, one of:
 *   (i)  u's and v's anchors are incomparable; or
 *   (ii) it holds a polka of a round in [ru, r) for a block w != u comparable
 *        with u;
 *  and no block it signed at this height has an anchor its daemon cannot
 *  judge. Nothing else releases it. An anchor relation the parent chain cannot
 *  answer satisfies neither (i) nor (ii). A member whose record holds a
 *  damaged entry does not vote at the heights it may cover at all (it sits
 *  out, see ReportDamaged in pos_signing_record.cpp), so the predicate is never
 *  asked there; that rule, and the round engine that calls this, are not built
 *  yet. */
PosLockAnswer PosRoundLockAllows(const PosLockState& st, const PosRoundBlock& v, uint32_t r, const PosAnchorRelate& relate);

/** For the round engine: the anchor relation as the signing check reads it
 *  (the installed ancestor reader; UNKNOWN without one). */
PosAnchorRelate PosSigningAnchorRelate();
/** For the round engine: what the record says of `key` at (`height`,
 *  `parent`): its precommits there (block, anchor, round), and the blocks it
 *  signed at `height` (precommitted or escape-signed, any parent) with what the
 *  daemon says of their anchors now. The caller adds the polkas it holds. Takes
 *  the record's lock, then asks the judge with no lock held. */
PosLockState PosSigningRoundLockState(const CPubKey& key, int height, const uint256& parent);
/** Whether `key` recorded a prevote (or a precommit) at (height, parent, round). */
bool PosSigningRoundRecorded(uint8_t kind, const CPubKey& key, int height, const uint256& parent, uint32_t round);

/** Whether a member may precommit `v` in round `r`: it holds a polka of round r
 *  for v (never an older one), and the lock allows v in round r as for a prevote
 *  (the lock is checked for the precommit as well). */
PosLockAnswer PosRoundMayPrecommit(const PosLockState& st, const PosRoundBlock& v, uint32_t r, const PosAnchorRelate& relate);

/** The answer of the signing check. */
struct PosSignCheck {
    bool ok{true};
    uint256 bound;     //!< the block that holds the height, when refused for one
    int height{-1};
    std::string why;   //!< the refusal, in words an RPC can return
    uint64_t cert_gen{0};
    uint64_t binding_epoch{0};
    int bare_tip_height{-1};
    std::set<uint256> checked_certified_hashes;
};

/** Outcome of PosSigningGate::Record(). */
enum class PosSignRecordResult {
    OK,
    RETRYABLE_CONFLICT, //!< concurrent rival certificate or binding-epoch change since RunCheck
    WRITE_ERROR,        //!< durability barrier or signing-record write failed (or shutdown)
};

/** Monotonic steady-clock milliseconds used for share-lock grace and damaged-entry
 *  hold timing, immune to wall-clock/NTP jumps. */
int64_t PosSigningSteadyMs();

/** Unit tests only: override `PosSigningSteadyMs()`. */
void PosSigningSetSteadyClockForTesting(std::function<int64_t()> clock);

/** Coupled snapshot of the active tip and binding epoch sampled atomically
 *  under cs_main -> record lock, ensuring bare-hash checks never pair a stale
 *  higher tip height with a post-disconnect binding epoch. */
struct PosTipBindingSnapshot {
    int tip_height{-1};
    uint256 tip_hash;
    uint64_t binding_epoch{0};
    bool has_epoch{false};
};
PosTipBindingSnapshot PosSigningSnapshotTipAndEpoch(const ChainstateManager& chainman);
void PosSigningSnapshotTipAndEpoch(const ChainstateManager& chainman, int& tip_height, uint256& tip_hash, uint64_t& binding_epoch);

/** The gate every signing path passes: it serialises check, signature and
 *  record across every path, so two callers cannot both pass the check for
 *  rivals. Construct it before making any signature; sign only if Allowed();
 *  then Record() before the signature leaves. For an entry whose block is not
 *  known (a bare hash, height -1), the caller passes the coupled active tip
 *  snapshot (PosSigningSnapshotTipAndEpoch). */
/** Append and sync the withheld mark of `vote`, a round vote's entry already
 *  recorded (POS_SIGN_WITHHELD). False: the record failed (nothing is sent
 *  either way). */
bool PosSigningRecordWithheld(const PosSigningEntry& vote);

/** Whether `key`'s round vote of `kind` at (height, parent, round) on `block`
 *  carries a withheld mark: recorded, and never sent. */
bool PosSigningRoundWithheld(uint8_t kind, const CPubKey& key, int height, const uint256& parent, uint32_t round,
                             const uint256& block);
class PosSigningGate
{
public:
    PosSigningGate(PosSigningEntry entry, int64_t steady_ms = -1, int tip_height = -1, const uint256& tip_hash = uint256());
    PosSigningGate(PosSigningEntry entry, int64_t steady_ms, const PosTipBindingSnapshot& tip_snapshot);
    ~PosSigningGate();
    PosSigningGate(const PosSigningGate&) = delete;
    PosSigningGate& operator=(const PosSigningGate&) = delete;
    bool Allowed() const { return m_check.ok; }
    const PosSignCheck& Check() const { return m_check; }
    PosSigningEntry& Entry() { return m_entry; }
    //! Wait for height-scoped certificate durability, re-verify generation and
    //! binding-epoch invariants, and append the entry to possigned.dat.
    //! Anything other than OK means the caller releases nothing.
    PosSignRecordResult Record();
    //! After Record: mark the entry withheld (PosSigningRecordWithheld).
    bool Withhold() { return PosSigningRecordWithheld(m_entry); }

private:
    PosSigningEntry m_entry;
    PosSignCheck m_check;
    bool m_locked{false};
};

/** The signing check alone, with its side effects (a grace started, a query
 *  sent), for a caller that wants to know before it does costly work. The gate
 *  runs it again. `steady_ms < 0` reads `PosSigningSteadyMs()`. */
PosSignCheck PosSigningCheckNow(const PosSigningEntry& entry, int64_t steady_ms = -1, int tip_height = -1, const uint256& tip_hash = uint256());
PosSignCheck PosSigningCheckNow(const PosSigningEntry& entry, int64_t steady_ms, const PosTipBindingSnapshot& tip_snapshot);

/** A block this node signed at `height`, other than `except`, that binds the
 *  signing of `to_sign` at the next height now: its anchor stands or is
 *  undecided and it has not escaped, or its anchor was replaced and `to_sign`
 *  can still stand on a Bitcoin history where it stands (the same test as at
 *  its own height). Starts its grace and its certificate query when they have
 *  not started. `grace_start_ms` is on the monotonic steady clock. For the
 *  producer's ancestry arm. `escape_frees`: whether the share-lock's timed
 *  release (a query and a silent round) frees it, as for today's arm below the
 *  round height; the round arm passes false, its releases being keyed on the
 *  parent chain alone (§12). */
struct PosBoundBlock {
    uint256 hash;
    int64_t grace_start_ms{0};
    bool undecided{false};
    bool certified{false};
};
std::optional<PosBoundBlock> PosSigningBoundAt(int height, const uint256& except, const PosSigningEntry& to_sign, int64_t steady_ms = -1,
                                               bool escape_frees = true);

/** §12, the round arm's lookup at the child of `parent` (at `parent_height`,
 *  anchored at `anchor_height`/`anchor_hash`): the block this member
 *  precommitted, escape-signed or shared at the parent's height, other than
 *  the parent, that still binds; the share-lock's timed release frees nothing
 *  here (the arm's releases are keyed on the parent chain). */
std::optional<PosBoundBlock> PosSigningRoundArmBound(int parent_height, const uint256& parent, uint32_t anchor_height,
                                                     const uint256& anchor_hash, int64_t steady_ms = -1);

/** Whether this node signed a block at `height` whose anchor has not been
 *  replaced (escaped or not): it then never produces alone there. */
bool PosSigningSignedAt(int height);

/** Whether this node signed, or holds a certificate for, a block at `height`
 *  whose Bitcoin anchor the parent chain's daemon says now is replaced. Such a
 *  member can sign there only a block on another Bitcoin branch, so a leader
 *  in that position anchors its rebuild at the best tip. */
bool PosSigningLostAnchorAt(int height);

/** A proposal recorded in `possigned.dat` before this run at `height` building
 *  on `parent_hash` by one of `signers`, together with its Bitcoin anchor's
 *  standing now. Used by a restarted producer so it does not build and flood a
 *  conflicting proposal into a still-active collection while its earlier
 *  proposal's anchor stands. */
struct PosPriorProposal {
    uint256 block_hash;
    int64_t time{0};
    PosAnchorStanding standing{PosAnchorStanding::STANDS};
};
std::optional<PosPriorProposal> PosSigningPriorProposalAt(int height, const uint256& parent_hash,
                                                          const std::set<CPubKey>& signers);

/** A gossip collection restarted at `height`: the grace of every block that
 *  binds there starts again now on the monotonic steady clock, so that every
 *  locked member's grace ends together inside the re-seeded round. Returns the
 *  blocks to query again (PosSigningSendQueries), since the caller holds its
 *  own lock. */
std::vector<uint256> PosSigningRestartGrace(int height, int64_t steady_ms = -1);

/** Ask the peers for these blocks' certificates (outside any producer lock). */
void PosSigningSendQueries(const std::vector<uint256>& hashes);

/** The round and window the escape and the damaged-entry hold are measured in
 *  (-posroundms, -poswindowms, or the per-member formula). */
int64_t PosSigningRoundMs();
int64_t PosSigningWindowMs();
/** Round 0's collection window at a round-certificate height: the chain's
 *  500 + 25 x the committee cap, the same on every node. On `test` and
 *  `sequentia` a local -poswindowms has no effect here; on a custom chain a
 *  non-zero value is that chain's configuration (every node must set it alike). */
int64_t PosRoundWindowMsFor(const std::string& network, int64_t option_ms, int committee_cap);
int64_t PosRoundWindowMs();

/** The longest one signing check waits for the parent chain's daemon: half a
 *  round, at least 500 ms, and never more than -mainchainrpctimeout. The check
 *  runs inside the gate every signing path takes, and a member that waits a
 *  whole round has missed it; half leaves the other half to sign and deliver.
 *  At the testnet's 9,450 ms round it is 4,725 ms. */
int64_t PosSigningDaemonBudgetMs();

/** The end of the record found unreadable at the start: the entries it held
 *  may name blocks whose signatures left before the node stopped, and no query
 *  can name them. Their heights are unknown, but the record's height mark
 *  bounds them: no greater than its highest height, and no lower than the
 *  lowest height it gives for the sector the last append wrote into (appends
 *  are not in height order: after Bitcoin replaces an anchor, the member signs
 *  again below heights it has signed at). The node signs nothing at any height
 *  from `floor` to `top`: from the lower of the highest readable height and
 *  the mark's lowest, to the higher of the highest readable height and the
 *  mark's highest.
 *  Each of those heights is held on its own, and leaves the hold only when it
 *  is decided there: a certificate at that height reaches the node, or one
 *  window and two rounds have passed since the node was first asked to sign
 *  there with a peer connected, and no certificate came. Nothing asked or
 *  signed at another height frees it: a probe at the floor by a node whose
 *  block index lags the record leaves the heights above it held, and a
 *  signature asked above `top` (where nothing was ever signed, and which the
 *  node gives) leaves every height below it held, so that a reorganization
 *  back to one of them finds it held still. The hold ends once every height
 *  from `floor` to `top` has left it, and survives a restart until then; a
 *  restart holds the whole range again, and the heights already certified
 *  leave it as the node learns their certificates again. Its UNREADABLE
 *  entries leave the record only once every certificate that decided one of
 *  its heights is in poscerts.dat: a stop before then finds them at the next
 *  start, which holds the range again and reads those certificates there.
 *  A record with no height mark beside it (written before the mark existed),
 *  or with one that does not describe it (an entry above its highest height,
 *  or one written past the sector it names), has nothing to bound the lost
 *  entries in either direction: `floor` is 0 and `top` is -1, every height is
 *  held, each until it is decided there, and no mark is written while that
 *  hold lasts, so that a later start holds as much. */
struct PosSigningDamagedHold {
    bool active{false};
    int floor{0};            //!< the lowest height held
    int32_t floor_anchor_height{-1}; //!< Bitcoin anchor height at floor (-1 if unknown)
    int top{-1};             //!< the highest height held; -1: no bound above (a record with no height mark)
    int height{-1};          //!< the lowest height still held (derived: the lowest from floor not in `released`)
    int64_t bound_start_ms{0}; //!< when the bound at `height` began (a peer connected at its first check there), 0 if not yet
    int64_t bound_ms{0};
    uint64_t bytes{0};       //!< the unreadable entry's size
    std::string copy;        //!< the copy of the file kept beside the record
    std::set<int> released;  //!< the heights from floor (to top) that left the hold, each decided there
    std::map<int, int64_t> bound_starts; //!< for each height still held whose bound has begun: when it began
};
PosSigningDamagedHold PosSigningGetDamagedHold();
PosSigningDamagedHold PosSigningGetCertsDamagedHold();

/** The block index has just been written (cs_main held): drop every non-round
 *  entry whose block the index carries with a verified full certificate
 *  already committed to poscerts.dat (the check holds it as certified, and the
 *  scan at the next start finds it in the index again), and every entry more
 *  than POS_SIGNING_RECORD_WINDOW Bitcoin blocks (or, with no anchoring,
 *  Sequentia blocks) below the tip. Round-bound entries stay until past that
 *  window so recorded-vote, lock-state, round-floor, and second-arm queries
 *  survive certification, compaction, and restart; recovered round floors from
 *  damaged round entries whose anchor height is unknown stay conservatively on
 *  anchored chains. Forget certified blocks past the same window, and rewrite
 *  the file once dropped entries are more than half of it. */
//! Whether the block index carries `hash` with a verified full certificate
//! (connected here at least once, carrying its parent's quorum).
using PosIndexHoldsCertificate = std::function<bool(const uint256& hash)>;
void PosSigningRecordIndexWritten(int tip_height, uint32_t tip_anchor_height, const PosIndexHoldsCertificate& index_certifies);

/** How far below the tip an entry is kept at most, in Bitcoin blocks (one day). */
static constexpr uint32_t POS_SIGNING_RECORD_WINDOW = 144;

/** Hard startup read cap for `poscerts.dat` (8 MiB) and maximum distinct
 *  persisted certificate records retained within `POS_SIGNING_RECORD_WINDOW`. */
static constexpr uint64_t POS_MAX_POSCERTS_FILE_BYTES = 8 * 1024 * 1024;
static constexpr size_t POS_MAX_PERSISTED_CERTS = 4096;

/** For getsigningrecord and the tests: the entries now in the record. */
std::vector<PosSigningEntry> PosSigningRecordEntries();

/** For getsigningrecord: the genesis hash the record names. */
uint256 PosSigningRecordChain();

/** For getsigningrecord and the tests: the height mark on disk
 *  (possigned.mark, its highest height), or nothing while there is no mark
 *  file (no entry written since a start that found none, or an unbounded hold
 *  for an unreadable end of the record). -1: only entries of unknown height. */
std::optional<int> PosSigningRecordHeightMark();

/** For getsigningrecord: each block the check holds, judged now ("certified"
 *  while it binds for good, "anchor gone", "not judged" on a node that cannot
 *  judge it) or, while it binds by the escape, as the last check left it
 *  ("binds", "escaped", "undecided", or "not judged" before the first check). */
struct PosSigningHeld {
    uint256 hash;
    int height{0};
    uint32_t anchor_height{0};
    uint256 anchor_hash;
    bool from_disk{false};
    bool signed_here{false};  //!< a record entry of this member's signature holds it
    bool certified{false};    //!< this node holds a verified full certificate for it
    bool on_active{false};    //!< on the active chain, read from the block index now
    bool invalidated{false};  //!< it or an ancestor is invalid here, for any reason, read now
    std::string state;
};
std::vector<PosSigningHeld> PosSigningHeldBlocks();

/** Statistics: entries, bytes on disk, and the cost of the last and the slowest append (microseconds). */
struct PosSigningRecordStats {
    size_t entries{0};
    uint64_t file_bytes{0};
    uint64_t live_bytes{0};
    uint64_t appends{0};
    int64_t last_append_us{0};
    int64_t max_append_us{0};
    int64_t total_append_us{0};
    uint64_t rewrites{0};
};
PosSigningRecordStats PosSigningRecordGetStats();

/** Unit tests: forget everything in memory (the file is untouched). */
void PosSigningRecordResetForTesting();
void PosSigningFlushCertsForTesting();
bool PosSigningIsCertPersistedForTesting(const uint256& hash);
bool PosSigningCertsWriteFailedForTesting();
uint64_t PosSigningCertsLastGoodLenForTesting();
size_t PosSigningPendingCertQueueSizeForTesting();
size_t PosSigningPendingHeightSeqSizeForTesting();
void PosSigningSetCertSyncHookForTesting(std::function<bool(FILE*)> hook);
void PosSigningSetBeforeRecordHookForTesting(std::function<void(const PosSigningEntry&)> hook);

class CDBWrapper;
class CBlockIndex;
class CChain;

/** The finality journal is independent of the expiring share locks. */
struct PosFinalityEntry {
    PosSignKind kind{PosSignKind::FINAL_SIG};
    CPubKey staker;
    uint32_t height{0}, epoch{0}, gen{0}, round{0};
    uint256 parent, scope, block, root, digest;
    int32_t vr{-1};
    std::vector<unsigned char> bytes;
    SERIALIZE_METHODS(PosFinalityEntry, obj) {
        uint8_t type = uint8_t(obj.kind);
        READWRITE(type);
        SER_READ(obj, obj.kind = PosSignKind(type));
        READWRITE(obj.staker, obj.height, obj.epoch, obj.gen, obj.round,
                  obj.parent, obj.scope, obj.block, obj.root, obj.digest, obj.vr, obj.bytes);
    }
};

/** A final vote as the journal's index keeps it: where its block is. */
struct PosFinalityHeld {
    uint32_t height{0}, epoch{0};
    uint256 block;
};

/** What a signature for a candidate block has to be judged against. */
struct PosFinalityOutstanding {
    //! A final vote for the candidate itself is on record.
    bool own{false};
    //! Every recorded final vote for a block the candidate does not extend on
    //! the active chain. A caller still tests each for shared ancestry.
    std::vector<PosFinalityHeld> rivals;
};

/** The finality journal: what one staking identity has signed, on disk.
 *
 * Retention. No row is ever erased, and none may be. A final vote binds
 * every later signature for a block that does not extend it, until Bitcoin
 * replaces its anchor or an escape releases it, and Bitcoin can return to an
 * anchor it replaced: an obligation released today can bind again. A vote
 * row holds its slot (kind, height, scope or parent, generation, round), and
 * a Bitcoin reorganization of any depth reopens that height with the same
 * scope. A stored proposal or escape holds its parent and anchor the same
 * way. So the record grows by a few rows per signed height and keeps them.
 *
 * What a stored proposal or escape does lose is its transactions, once its
 * height is more than BODY_DEPTH below the final height (Compact). The header
 * and the signature stay under the same key: the slot remains taken, and a
 * reorganization that reopens it finds no body to send again and is refused a
 * second block. The body only serves to send the same block again, and one
 * that reached the chain is in the block files as well.
 *
 * Cost. What the record grows by must not be paid again at each signature,
 * so the journal answers from an index in memory:
 *  - final votes on the active chain below the candidate form a prefix that
 *    needs no judgement, since the candidate extends every one. The highest
 *    of them proves the rest by ancestry, so one comparison covers it. The
 *    index keeps the newest MAX_PREFIX of them;
 *  - every other final vote is a rival, kept whole and judged at each call;
 *  - vote rows are found by height, for the newest MAX_VOTE_HEIGHTS heights.
 * The index only says where to look. Whatever it does not hold is read from
 * the record itself, in full: a reorganization that reaches below the
 * prefix, a height below the indexed votes, a first use after a start, and
 * a row written through another journal on the same database (every row
 * advances the identity's revision, and an index at another revision is
 * dropped). The answers are those of a scan of the whole record. */
class PosFinalityJournal {
public:
    //! Final votes of the active prefix kept in memory, per identity.
    static constexpr size_t MAX_PREFIX{4096};
    //! Heights whose vote rows are indexed in memory, per identity.
    static constexpr size_t MAX_VOTE_HEIGHTS{4096};
    //! Heights below the final one at which stored blocks keep their bodies.
    static constexpr uint32_t BODY_DEPTH{16};
    //! Stored blocks one Compact call reduces, so that a backlog left by an
    //! earlier version is spread over many calls.
    static constexpr size_t MAX_COMPACT{64};
    //! How much of the record was read, for a test to bound the cost.
    struct Work {
        uint64_t scans{0}; //!< passes over an identity's rows
        uint64_t rows{0};  //!< rows read from the database
    };
private:
    CDBWrapper& db;
    struct Index {
        uint64_t revision{0};
        //! Final votes: the active prefix (the newest MAX_PREFIX; `deeper`
        //! when older ones are on disk only) and every other one.
        bool finals_loaded{false};
        std::map<uint32_t, PosFinalityHeld> active;
        bool deeper{false};
        std::vector<PosFinalityHeld> rivals;
        //! Vote rows by height, complete from `votes_floor` up.
        bool votes_loaded{false};
        uint32_t votes_floor{0};
        std::map<uint32_t, std::set<uint256>> votes;
    };
    std::map<CPubKey, Index> indexes;
    mutable Work work;
    std::function<bool(const CBlockIndex&, const CBlockIndex&)> release;
    using Refuses = std::function<bool(const PosFinalityHeld&, const CBlockIndex&)>;
    template <typename Fn> void EachFinal(const CPubKey& id, Fn fn) const;
    template <typename Fn> void EachVote(const CPubKey& id, Fn fn) const;
    Index* Sync(const CPubKey& id);
    void Extend(Index& index, const PosFinalityHeld& row, bool replace);
    void NoteVote(Index& index, uint32_t height, const uint256& slot);
public:
    explicit PosFinalityJournal(CDBWrapper& d) : db(d) {}
    using History = std::function<const CBlockIndex*(const uint256&)>;
    // Only a confirmed replacement of the held anchor AND proof of strict
    // incomparability release a rival. Unknown headers remain undecided.
    enum class Standing { STANDING, REPLACED, UNDECIDED };
    using AnchorVerdict = std::pair<Standing, PosAnchorRelation>;
    using Incomparable = std::function<AnchorVerdict(const CBlockIndex&, const CBlockIndex&)>;
    using Sign = std::function<std::vector<unsigned char>()>;
    /** Whether a settled conflict between final blocks releases the final
     *  vote for the first block, for a signature on the second. */
    using Release = std::function<bool(const CBlockIndex&, const CBlockIndex&)>;
    void SetRelease(Release fn) { release = std::move(fn); }
    bool Released(const CBlockIndex& held, const CBlockIndex& candidate) const { return release && release(held, candidate); }
    /** Every final vote of `id`, read from the record in full. */
    std::vector<PosFinalityEntry> Finals(const CPubKey& id) const;
    /** Every vote row of `id` at `height`, in the record's order. */
    std::vector<PosFinalityEntry> Votes(const CPubKey& id, uint32_t height);
    /** The final votes a signature by `id` for `candidate` must be judged
     *  against. Nothing when the record cannot be read or names a block that
     *  `history` does not hold as recorded: the caller then signs nothing. */
    std::optional<PosFinalityOutstanding> Outstanding(const CPubKey& id, const CBlockIndex& candidate,
        const CChain& active, const History& history);
    /** Whether no final vote of `id` forbids a signature for `candidate`. */
    bool Allows(const CPubKey& id, const CBlockIndex& candidate, const CChain& active,
        const History& history, const Incomparable& incomparable);
    const Work& Cost() const { return work; }
private:
    Index* Settle(const CPubKey&, const CBlockIndex*, const CChain&, const History&, const Refuses&);
    Index* Authorize(const CPubKey&, const CBlockIndex*, const CChain&, const History&, const Incomparable&);
public:
    /** Give the blocks stored by earlier versions their rows by height, once.
     *  It reads every stored block, so it runs at start, before the network. */
    void IndexBodies(size_t batch_bytes = 1 << 20);
    bool Proposal(const CPubKey& id, CBlock& block, const CChain&, const History&, const Incomparable&, const Sign& sign);
    /** Whether the proposal `id` signed on this block's parent and anchor has
     *  lost its transactions: the slot is taken, and nothing can be sent. */
    bool ProposalReduced(const CPubKey& id, const CBlock& block) const;
    /** The escape `id` signed on this parent and anchor. Once compacted it comes
     *  back without transactions: the slot is taken, and nothing can be sent. */
    std::optional<CBlock> LoadEscape(const CPubKey& id, const uint256& parent, uint32_t height,
                                     const std::pair<uint32_t, uint256>& anchor) const;
    bool SaveEscape(const CPubKey& id, CBlock& block);
    /** Drop the transactions of proposals and escapes stored more than
     *  BODY_DEPTH below `final_height`, keeping the signed header in the slot. */
    void Compact(uint32_t final_height);
    /** Return persisted bytes only after sync. A crash after reservation
     * consumes that slot even if no signed bytes survive. */
    std::optional<std::vector<unsigned char>> Record(PosFinalityEntry entry, const CChain& active,
        const History& history, const Incomparable& incomparable, const Sign& sign);
};
#endif // BITCOIN_POS_SIGNING_RECORD_H
