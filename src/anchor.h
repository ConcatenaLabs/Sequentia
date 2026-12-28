// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// SEQUENTIA: Bitcoin (parent chain) anchoring.
//
// When g_con_bitcoin_anchor is set, every block header commits to a reference
// to a parent-chain block (height + hash), with referenced heights required to
// be monotonically non-decreasing along the chain. Validators connected to a
// parent chain daemon (via the -mainchainrpc* settings) additionally verify
// that the referenced block is on the parent chain's best chain, and
// reorganize this chain whenever the parent chain reorganizes away a
// referenced block. See doc/sequentia/03-bitcoin-anchoring.md.

#ifndef BITCOIN_ANCHOR_H
#define BITCOIN_ANCHOR_H

#include <arith_uint256.h>
#include <uint256.h>
#include <primitives/bitcoin/block.h>
#include <univalue.h>

#include <atomic>
#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <utility>
#include <vector>

class ArgsManager;
class CBlockIndex;
class ChainstateManager;

/** Default number of parent-chain confirmations a block needs before new
 *  blocks anchor to it. 1 anchors to the parent chain tip. */
static const int DEFAULT_ANCHOR_MIN_CONF = 1;
/** Default seconds between polls of the parent chain daemon for new blocks
 *  and reorganizations. */
static const int DEFAULT_ANCHOR_POLL_INTERVAL = 5;
/** The most parent-chain branch tips the anchor watcher reads in one tick
 *  (-anchortipsmax); a daemon listing more counts as one that gave no list. */
static const int64_t DEFAULT_ANCHOR_TIPS_MAX = 50000;
/** Seconds after the anchor watcher read the daemon's branch tips at a tip
 *  move before it compares them once more (-anchortipssettle): longer than
 *  any caching proxy between it and the daemon keeps a reply (the testnet's
 *  shared endpoint keeps one 10 s), so that the second reading was answered
 *  after the move. */
static const int64_t DEFAULT_ANCHOR_TIPS_SETTLE = 12;
/** Moves the anchor watcher keeps waiting for their second reading at once;
 *  past it, nothing is kept. */
static const size_t ANCHOR_TIPS_PENDING_MAX = 8;
/** Whether the block producer avoids anchoring a new block onto a parent-chain
 *  height that a competing branch is currently contesting (-anchoravoidcontested).
 *  Pure producer-side policy; see GetAnchorForNewBlock. */
static const bool DEFAULT_ANCHOR_AVOID_CONTESTED = true;
/** A competing parent-chain branch counts as a live contest for the anchor
 *  back-off only when its tip is within this many blocks of the active tip
 *  (-anchorcontestwindow). A branch that has fallen further behind is losing
 *  the race and is ignored, so old resolved forks never drag the anchor down. */
static const int DEFAULT_ANCHOR_CONTEST_WINDOW = 2;

/** Whether anchors are validated against the parent chain daemon
 *  (-validateanchor). When false, only the structural rules (presence and
 *  monotonicity) are enforced. */
extern bool g_validate_anchor;

/** SEQUENTIA: true when anchor validation is off because the user accepted the
 *  startup prompt (the Bitcoin daemon was unreachable and they chose to start
 *  anyway), as opposed to a deliberate -validateanchor=0 in the configuration.
 *  The two are the same to consensus but not to the user interface: this one
 *  was not planned, so the GUI keeps a reminder visible and offers to restart
 *  once Bitcoin is back. Assigned once during init, before the threads that
 *  read it start. */
extern std::atomic<bool> g_anchor_unvalidated_by_prompt;

/** SEQUENTIA: set by the retry watcher (started only when that prompt was
 *  accepted) once the Bitcoin daemon answers again. Anchor validation is NOT
 *  re-enabled in place — the blocks accepted meanwhile were never checked
 *  against Bitcoin and are not revalidated retroactively, so flipping the flag
 *  would claim a protection the node does not have. The GUI uses this to say
 *  that a restart now restores it. */
extern std::atomic<bool> g_anchor_parent_back_online;

/** SEQUENTIA: what this node has accepted on trust because it was not watching
 *  Bitcoin. A sub-quorum (escaping-stall) block is certified by as little as
 *  ONE committee member, and the only evidence that the committee really was
 *  stalled — the parent-chain time gap — lives on Bitcoin. With
 *  -validateanchor=0 that evidence cannot be checked, so the block is taken on
 *  the network's word. This is the one place where delegating to peers costs
 *  something concrete and specific, so the node counts it and says so. */
struct UnverifiedEscapingStalls {
    //! Sub-quorum blocks accepted without checking the parent-chain evidence.
    int count{0};
    //! Height of the most recent one (-1 = none).
    int last_height{-1};
    //! Unix time of the most recent one (0 = none).
    int64_t last_time{0};
};

/** Record a sub-quorum block accepted without the parent-chain time evidence. */
void NoteUnverifiedEscapingStall(int height);

/** SEQUENTIA: reconsider `pindex` (clear the failure marks of the block, its
 *  ancestors and its descendants) as far as Bitcoin's anchors allow, on a node
 *  that watches Bitcoin: every block that clearing would revive and whose
 *  anchor is off Bitcoin's best chain stays invalid, with the blocks above it,
 *  in the same cs_main hold, and joins the watcher's recovery set. Asks the
 *  parent daemon first, with no lock held. An anchor the daemon cannot judge
 *  keeps invalid only a block the watcher itself invalidated
 *  (BLOCK_FAILED_ANCHOR), which it revives once it can judge it; other marks
 *  are cleared as upstream's reconsiderblock clears them. Used by
 *  `reconsiderblock`; the watcher's own reconsideration does the same, and
 *  waits instead when the daemon is silent. */
void AnchorReconsiderBlock(ChainstateManager& chainman, CBlockIndex* pindex);

/** SEQUENTIA: does the parent chain daemon answer right now? One RPC, no
 *  retries, no locks — unlike MainchainRPCCheck it never waits out an RPC
 *  warmup, so it is safe to poll from a thread that must join promptly at
 *  shutdown. Used by the startup retry watcher. */
bool MainchainReachable();

/** Read the counter above. Lock-free; safe from any thread. */
UnverifiedEscapingStalls GetUnverifiedEscapingStalls();

/** Result of checking an anchor against the parent chain daemon. */
enum class AnchorCheckResult {
    OK,              //!< Block is on the parent chain's best chain at the claimed height
    NOT_FOUND,       //!< Parent chain daemon does not know the block
    STALE,           //!< Block known but no longer on the parent chain's best chain
    HEIGHT_MISMATCH, //!< Block on the best chain but at a different height than claimed
    NO_CONNECTION,   //!< Could not reach the parent chain daemon
};

/** Check that the parent-chain block (height, hash) is on the parent chain's
 *  best chain. Definitive verdicts (OK, and off-the-best-chain — never
 *  NO_CONNECTION) are cached, and a cached verdict is discarded at the anchor
 *  watcher's first tick after the parent chain did something that could have
 *  changed it: a reorganization forking below that height, seen either in the
 *  daemon's tip or in its branches (a branch the daemon moved onto and back
 *  from between two ticks). A parent-chain extension changes no verdict and
 *  discards none, which is what keeps the watcher's every-tick, no-depth-floor
 *  walk from costing one RPC per anchor per parent block. See AnchorWatchTask
 *  and MainchainUnchangedHeight in anchor.cpp. */
AnchorCheckResult CheckMainchainAnchor(uint32_t height, const uint256& hash);

/** Verdicts for a decision that releases on a replaced anchor (the signing
 *  check, pos_signing_record.h): every answer that says an anchor is replaced
 *  comes from the daemon in this call, never from a cache, because a cached
 *  "off the best chain" stays until the anchor watcher's next tick and Bitcoin
 *  may have returned since. An anchor in the canonical cache is answered OK
 *  from it: that answer only ever holds more, never releases. Every other
 *  anchor, each asked once however often it is named, goes to the daemon in
 *  one round trip together with getblockchaininfo, ended by `deadline_ms`; an
 *  anchor unknown to the daemon is NOT_FOUND only if that same reply shows it
 *  out of its initial download with its best chain at or past the anchor's
 *  height, and NO_CONNECTION otherwise. With no whole reply by the deadline,
 *  every anchor not answered from the cache is NO_CONNECTION, and so is every
 *  call for the next `deadline_ms`, so that checks queued behind one that
 *  waited do not each wait again. Replies in the order of `anchors`. */
/** The hash of the block at `ancestor_height` on the chain ending at the
 *  parent-chain block `hash` (at `height`): a fact of the block tree whichever
 *  chain is best. Reads `[chunk_low .. at]` in two batched round trips
 *  (`getblockhash`, then `getblockheader` with `verbose=false`), verifies each
 *  serialized header's double-SHA256 hash against the requested block hash, and
 *  extracts every `previousblockhash` link directly from the verified header
 *  bytes down to `ancestor_height`, caching only cryptographically verified
 *  headers; off the best chain, or if any batched link fails (as across a
 *  reorganization during the read), follows verified raw headers one parent at
 *  a time (including verifying the final header at `ancestor_height`) until the
 *  walk meets the best chain or reaches `ancestor_height`. Nothing when the
 *  daemon does not know a header on the way, returns a malformed/tampered
 *  header, or gives no answer within `deadline_ms` (what was verified is kept,
 *  so the next call goes on from there). */
std::optional<uint256> GetMainchainAncestorHash(uint32_t height, const uint256& hash, uint32_t ancestor_height, int64_t deadline_ms);

/** Standing of an anchor on the parent chain's best chain from a direct RPC. */
enum class AnchorStanding {
    Standing, //!< Confirmed on the parent chain's best chain at the claimed height
    Stale,    //!< Confirmed off the best chain (confirmations < 1 and not merely above the daemon's active tip on its own branch, or unknown to a daemon synced to height)
    Unknown,  //!< Daemon unreachable, timed out, warming up, behind height, or malformed/mismatched reply
};

/** Pure interpretation of one `getblockheader` reply for `CheckMainchainAnchorsStandingFresh`,
 *  given `synced_blocks` from the accompanying `getblockchaininfo` reply (-1 if syncing/unknown).
 *  Stale for a block off the daemon's active chain, which the caller then
 *  holds to ClassifyOffActiveAnchor. */
AnchorStanding InterpretAnchorStandingReply(const UniValue& reply, uint32_t height, const uint256& hash, int synced_blocks);

/** Ask the parent-chain daemon directly, within `deadline_ms` and without
 *  reading `g_anchor_ok_cache`, for the current standing of each `(height, hash)`
 *  in `anchors`. Wakes the anchor watcher if any anchor is confirmed `Stale`.
 *  Returns `AnchorStanding::Unknown` on timeout, connection failure, warmup,
 *  non-numeric confirmations, malformed replies, or an anchor off the daemon's
 *  active chain that ClassifyOffActiveAnchor does not call STALE (one above the
 *  active tip on the tip's own branch, for one). */
std::vector<AnchorStanding> CheckMainchainAnchorsStandingFresh(const std::vector<std::pair<uint32_t, uint256>>& anchors,
                                                               int64_t deadline_ms);

/** Unit tests only: override `CheckMainchainAnchorsStandingFresh`. */
void SetAnchorStandingJudgeForTesting(
    std::function<std::vector<AnchorStanding>(const std::vector<std::pair<uint32_t, uint256>>&)> judge);

std::vector<AnchorCheckResult> CheckMainchainAnchorsFresh(const std::vector<std::pair<uint32_t, uint256>>& anchors,
                                                          int64_t deadline_ms);

/** What the parent chain daemon last said about its sync, as CheckMainchainAnchor
 *  last read it: whether it answered, whether it was still in its initial
 *  download, and its block count (-1 when it did not answer or was syncing).
 *  For explaining an indeterminate verdict; never a verdict itself. */
struct MainchainSyncSnapshot {
    bool reachable{false};
    bool initial_download{false};
    int blocks{-1};
};
MainchainSyncSnapshot GetMainchainSyncSnapshot();

/** Called by the anchor watcher whenever it has evidence that the parent chain
 *  moved off a block: a tip move that is not an extension, or a branch the
 *  daemon may have stood on since the last tick where its tip moved
 *  (ClassifyChangedBranches), with the height below which nothing changed (the
 *  lowest fork point), or -1 when it could not tell how the tip moved. A plain
 *  extension calls nothing: it replaced no block, even one newer than the
 *  watcher's last poll. Nor does a branch merely observed, such as a
 *  header-only fork with less work than the tip: nobody's best chain can have
 *  been there. Set once at the start; the signing check
 *  (pos_signing_record.h) uses it to void the escape of a block whose anchor
 *  may have changed side. */
void SetMainchainMoveListener(std::function<void(int unchanged_height)> listener);

/** The parent chain's height as its daemon reports it once synced, asked again
 *  at most every few seconds; -1 while it is unreachable or still syncing. For
 *  ranking committee proposals by anchor freshness, never a verdict. */
int MainchainKnownHeight();
/** The parent chain's tip as the anchor watcher last saw it (null before its
 *  first poll): what a judgement made against Bitcoin's view is keyed by. */
uint256 MainchainLastTip();
/** The parent chain's current tip height and hash when the height was
 *  affirmatively observed for that exact current tip hash (zero RPCs).
 *  The optional generation changes on discontinuities or uncertain readings. */
std::optional<std::pair<int, uint256>> MainchainValidatedTip(uint64_t* generation = nullptr);
void SetMainchainValidatedTipForTesting(const uint256& best_tip, int validated_height, const uint256& validated_height_hash, bool continuous = false);
/** SEQUENTIA: when the anchor watcher sent the poll its parent daemon last
 *  answered (wall ms; 0: none since start-up). MainchainLastTip is that
 *  answer's tip. An answer counts as a reading made after a moment only if its
 *  query was sent after it: a poll in flight across an entry is no reading at
 *  that entry, nor is a tip cached from before it. */
struct MainchainAnswer {
    int64_t asked_ms{0};   //!< when the answered poll was sent (0: none since start-up)
    int64_t arrived_ms{0}; //!< when its answer was taken in
};
MainchainAnswer MainchainLastAnswer();

/** A block whose anchor the daemon could not yet vouch for (NOT_FOUND, STALE or
 *  NO_CONNECTION) is rejected without being remembered, so that it can be taken
 *  once the daemon's view catches up. Record that one was left aside: the
 *  anchor watcher then asks every peer for headers again as soon as the daemon
 *  moves or answers again and has reached the lowest anchor height left aside,
 *  instead of the block waiting for its next announcement. */
void NoteAnchorDeferredBlock(uint32_t anchor_height);

/** Unit tests only: the watcher's request to peers for the blocks left aside,
 *  at a tick that saw the daemon move to `daemon_tip` (the sync snapshot is
 *  renewed first, as the watcher renews it on a move). Returns whether every
 *  peer was asked again. */
bool RefetchDeferredBlocksForTesting(const uint256& daemon_tip);

/** What one `getblockheader` reply says about one anchor.
 *
 *  Shared by the single-call and batched paths, so the two cannot reach
 *  different conclusions about the same reply. Pure: no network, no caches.
 *
 *  STALE here means only that the block is off the daemon's ACTIVE chain
 *  (confirmations < 1). A daemon whose headers run ahead of its blocks (its
 *  initial download, -reindex-chainstate, a block it has the header of and is
 *  still fetching) says that of every block above its active tip, so no
 *  caller may take it as a verdict before ClassifyOffActiveAnchor. */
AnchorCheckResult InterpretAnchorHeaderReply(const UniValue& reply, uint32_t height);

/** The furthest an anchor may lie above the daemon's active tip for
 *  ClassifyOffActiveAnchor to walk down to it: one parent-chain day. */
static constexpr int ANCHOR_BEHIND_WALK_MAX = 144;

/** What an anchor off the daemon's active chain (InterpretAnchorHeaderReply:
 *  STALE) is, given `header`, the daemon's getblockheader result for it, and
 *  the daemon's active chain: `active_height`, `active_tip` and
 *  `active_work` (getblockchaininfo's blocks, bestblockhash and chainwork;
 *  -1, null and nullopt when unknown). `parent_of` gives a parent-chain
 *  block's parent hash, or nullopt when it cannot.
 *
 *  - The active chain reaches the anchor's height: STALE, since it holds
 *    another block there.
 *  - The anchor has no more work than the active tip: STALE, since a
 *    descendant of the tip has more.
 *  - Otherwise the anchor's ancestor at the active height decides, walked
 *    down from the anchor: the active tip itself means the daemon is only
 *    behind on the anchor's own branch, NO_CONNECTION (no verdict, cached by
 *    nobody); another block means a branch the active chain left, STALE.
 *  - With no answer (unknown active chain, an ancestor that cannot be read,
 *    or an anchor more than ANCHOR_BEHIND_WALK_MAX above the active tip):
 *    NO_CONNECTION.
 *
 *  Pure apart from what `parent_of` does. */
AnchorCheckResult ClassifyOffActiveAnchor(const UniValue& header, int64_t active_height, const uint256& active_tip,
                                          const std::optional<arith_uint256>& active_work,
                                          const std::function<std::optional<uint256>(const uint256&)>& parent_of);

/** A set of anchors {parent height, parent hash} with a ceiling on its size:
 *  storing one more than `max` entries drops the one stored longest ago
 *  (first in, first out), so a peer that makes the node record verdicts on
 *  anchors it invents can cost it at most `max` entries. Ordered by height
 *  first, like the set it replaces, so the anchors above a height are one
 *  range. Not thread-safe: the caller locks. */
class BoundedAnchorSet
{
public:
    using Anchor = std::pair<uint32_t, uint256>;
    explicit BoundedAnchorSet(size_t max) : m_max(max) {}
    bool count(const Anchor& anchor) const { return m_entries.count(anchor) > 0; }
    size_t size() const { return m_entries.size(); }
    bool empty() const { return m_entries.empty(); }
    //! Store `anchor` (already stored: nothing changes, not even its age).
    void insert(const Anchor& anchor);
    //! Drop every anchor at `first` or above it (in the set's order).
    void EraseFrom(const Anchor& first);
    void clear();
    //! Replace the contents; the order of `anchors` is the order of storing.
    void assign(const std::set<Anchor>& anchors);
    std::set<Anchor> Anchors() const;

private:
    size_t m_max;
    uint64_t m_next{0};
    std::map<Anchor, uint64_t> m_entries; //!< anchor -> when it was stored
    std::map<uint64_t, Anchor> m_order;   //!< when it was stored -> anchor
};

/** The ceiling on the cache of anchors found off the parent chain's best chain,
 *  and on the one of anchors found at another height than they claim. */
static constexpr size_t ANCHOR_STALE_CACHE_MAX = 4096;

/** Unit tests only: hand the anchor caches `res` for the anchor, as a check
 *  that asked the daemon does, and return how many definitive refusals
 *  (STALE, and HEIGHT_MISMATCH under a ceiling of its own) are then cached. */
size_t CacheAnchorVerdictForTesting(uint32_t height, const uint256& hash, AnchorCheckResult res);

/** One branch tip of the parent chain, as the daemon's `getchaintips` lists it. */
struct MainchainChainTip {
    int height{-1};
    int branchlen{0};     //!< blocks from the tip back to the daemon's active chain
    std::string status;   //!< "active", "valid-fork", "valid-headers", "headers-only", "invalid", ...
};
using MainchainChainTips = std::map<uint256, MainchainChainTip>;

/** Parse the result of a `getchaintips` call. False (and `out` untouched)
 *  unless every entry is well formed: a tip that cannot be read is a branch
 *  that cannot be judged. Pure. */
bool ParseMainchainChainTips(const UniValue& result, MainchainChainTips& out);

/** What the parent daemon's branch tips say happened between two readings of
 *  them, taken on two ticks where its tip moved, the older tip being `old_tip`
 *  (whose chainwork is `old_tip_work`, absent when unknown).
 *
 *  A branch the daemon stood on since the older reading shows in `current` in
 *  one of three ways. If the branch's last block was connected, its tip is new
 *  or its status changed, and the status says it was connected ("valid-fork").
 *  If the branch then failed, its tip is new or changed, "invalid", and has
 *  more chainwork than `old_tip`: the daemon switches only to more work, and a
 *  block with valid proof of work and a bad body is marked failed without ever
 *  being connected, so an invalid tip with no more work proves nothing. If its
 *  last block was never connected (the daemon holds it as a header,
 *  "headers-only", or holds its data without having connected it,
 *  "valid-headers"), the part that was active had to outwork the old tip, so
 *  the tip has more chainwork than `old_tip`, new or not. In the last two
 *  cases the branch has a block above the fork besides its tip (branchlen of
 *  at least 2): an unconnected or failed tip alone above the fork leaves
 *  nothing of its branch that was ever connected.
 *
 *  `recheck_above`: the lowest fork height (height - branchlen) of every tip of
 *  either kind, and of every other non-active tip that is new or changed: a
 *  branch merely observed is a reason to ask again about what lies above it.
 *  `moved_below`: the lowest fork height of the tips of the two kinds above
 *  only, the evidence that Bitcoin moved off something. A header-only fork with
 *  no more work than the old tip, which nobody's best chain can have been, is
 *  never in it. Each is nullopt when nothing qualifies.
 *
 *  `work_of` gives a tip's chainwork, or nullopt when it cannot be had; an
 *  unknown chainwork, here or for the old tip, counts as more. Called only for
 *  tips that are not connected and invalid ones that are new or changed,
 *  with a branchlen of at least 2. */
struct ChangedBranches {
    std::optional<int> recheck_above;
    std::optional<int> moved_below;
};
ChangedBranches ClassifyChangedBranches(const MainchainChainTips& previous, const MainchainChainTips& current,
                                        const std::optional<arith_uint256>& old_tip_work,
                                        const std::function<std::optional<arith_uint256>(const uint256&)>& work_of);

/** Fill the verdict caches for many anchors in a few round trips.
 *
 *  Changes nothing about WHAT is verified -- every anchor is still asked about,
 *  from ground truth, on every tick, to any depth. Only the number of
 *  connections it takes to ask changes. Best-effort: on any failure the caches
 *  are left untouched and the per-anchor path re-asks the old way. */
void PrefetchAnchorVerdicts(const std::vector<std::pair<uint32_t, uint256>>& refs);

/** Record every PoS checkpoint committed in one already-parsed parent block.
 *
 *  Exposed so it can be tested directly: the block now arrives raw and is taken
 *  apart here rather than by the parent daemon, and that is worth a test that
 *  puts a real block in and checks the outputs that come out. */
void ScanRawBlockForCheckpoints(const Sidechain::Bitcoin::CBlock& block, int btc_height,
                                const uint256& btc_hash);

/** Pure selection math for the anti-contested-anchor policy (Fix A), testable
 *  without a parent chain daemon. Given the active tip height, the contest
 *  window, and the competing branches (each a {tip height, branchlen} pair,
 *  with the active tip and daemon-rejected/invalid tips already filtered out),
 *  returns the highest uncontested parent-chain height: the lowest fork point
 *  (tip height - branchlen) among branches whose tip is within `window` of the
 *  active tip, or the active tip height when none qualify. A branch further
 *  than `window` behind the active tip is losing the race and ignored.
 *
 *  `committed_height` is the height of the parent block's anchor when that
 *  anchor is on the active branch (-1 when there is none to honor). A rival
 *  that forked below it is ignored too: the chain is already committed against
 *  that rival, so backing off for it protects nothing and only freezes the
 *  anchor. A rival forking at or above it still counts. */
int AnchorUncontestedHeight(int active_tip_height, int window,
                            const std::vector<std::pair<int, int>>& competing_branches,
                            int committed_height = -1);

/** Pick the anchor for a new block: the highest parent-chain block with at
 *  least -anchorminconf confirmations, but never below the previous block's
 *  anchor (monotonicity). With -anchoravoidcontested (default), the target is
 *  additionally backed down below any parent-chain height a live competing
 *  branch is contesting, so a new block anchors to Bitcoin ground every current
 *  contender agrees on and needs no Sequentia reorg when the parent fork
 *  resolves. Rivals that forked below the previous block's anchor are not
 *  backed off for, as long as that anchor is still on the parent chain's best
 *  chain: the chain is already committed to that branch, so the producer keeps
 *  following it. This back-off is purely a block-producer policy — it changes only
 *  which anchor THIS node picks for blocks it produces, never which blocks it
 *  accepts — and costs anchor freshness only while a parent fork is actually
 *  live. Falls back to the previous block's anchor in two cases, which the log
 *  keeps apart because only the first is a fault: the parent chain daemon is
 *  unreachable, or the daemon answered and the target is not above the previous
 *  anchor, which monotonicity forbids moving onto and which resolves itself
 *  once the contesting branches leave the window. Returns false if no valid
 *  (non-null) anchor can be determined. */
//! Set by a producer that refused to build on a parent whose anchor its daemon
//! shows replaced: the anchor watcher's next poll runs at once.
extern std::atomic<bool> g_anchor_watch_wake;

/** With `parent_anchor_replaced`, it is set, and false returned, when the
 *  daemon's best chain holds another block at the parent's anchor height: the
 *  parent is about to be disconnected by the anchor watcher, so no block may be
 *  built on it. Never set when the daemon cannot be asked or is behind (it has
 *  no block at that height). */
bool GetAnchorForNewBlock(uint32_t prev_anchor_height, const uint256& prev_anchor_hash,
                          uint32_t& anchor_height, uint256& anchor_hash,
                          bool* parent_anchor_replaced = nullptr);

/** While one of these is alive on this thread with `at_tip` true,
 *  GetAnchorForNewBlock anchors at the parent chain's best tip: neither
 *  -anchorminconf nor the contest back-off steps it down. A leader uses it for
 *  a rebuild at a height where it signed, or holds a certificate for, a block
 *  whose anchor Bitcoin replaced: the fork block below it could share a history
 *  with that block, and nobody bound by it can sign there. */
class AnchorAtBestTipScope
{
public:
    explicit AnchorAtBestTipScope(bool at_tip);
    ~AnchorAtBestTipScope();
    AnchorAtBestTipScope(const AnchorAtBestTipScope&) = delete;
    AnchorAtBestTipScope& operator=(const AnchorAtBestTipScope&) = delete;

private:
    bool m_previous;
};

/** Scheduler task: poll the parent chain for new tips. On a parent chain
 *  reorganization, invalidate blocks of this chain whose anchors were
 *  reorganized away (the chain then reorganizes onto the last validly
 *  anchored block), and reconsider blocks whose anchors became canonical
 *  again. Also scans new parent blocks for Sequentia checkpoints and
 *  updates the PoS finality point (see below). */
void AnchorWatchTask(ChainstateManager& chainman);

/** Seed the anchor-reorg recovery worklist from the block index at startup.
 *  The watcher's recovery set (blocks it invalidated when their parent-chain
 *  anchor was orphaned) is in-memory only, so a restart between the
 *  invalidation and the parent chain reorganizing back would otherwise strand
 *  those blocks BLOCK_FAILED forever (the BLOCK_FAILED flags persist, the
 *  worklist does not). LoadBlockIndex calls this with the persisted directly-
 *  invalidated blocks so the watcher reconsiders them once their anchor is
 *  canonical again (reorg-of-reorg). Reconsideration only ever clears a block
 *  whose anchor returns OK on a live parent-chain check, so a non-anchor
 *  failure that gets seeded is simply re-validated and re-failed once. */
void SeedAnchorInvalidated(const std::vector<uint256>& block_hashes);

/** SEQUENTIA committee-equivocation prevention (Change 4a): if a child of
 *  `tip_hash` at `child_height` lies on a watcher-invalidated branch that is
 *  not currently confirmed off the parent chain's best chain, and
 *  that branch carries a quorum certification at or above the child (the
 *  lowest orphaned block may itself be a sub-quorum escaping-stall block with
 *  a certified descendant), return that child's hash. Such a branch is either
 *  awaiting the watcher's verdict, or already un-failed and reconnecting;
 *  while this returns a value the block producer must not treat the height as
 *  vacant (propose or countersign a rival there), or it manufactures a
 *  same-height committee equivocation: two quorum-certified siblings that
 *  immediate finality then freezes on different nodes (the live 96/4 finality
 *  split), a tie anchoring cannot break. Returns nullopt when nothing is
 *  pending, when the branch's anchor is confirmed off the best chain (a
 *  genuine parent departure: the height is truly vacant, produce as usual),
 *  when the branch never reached quorum anywhere at/above the child (it never
 *  held finality; the countersignature comparator arbitrates), or when
 *  PoS/anchor validation is off. Takes cs_main and g_anchor_mutex internally;
 *  call with neither held. */
std::optional<uint256> AnchorCertifiedSiblingPending(ChainstateManager& chainman,
                                                     const uint256& tip_hash, int child_height);

/** The anchor watcher's recovery set: blocks it invalidated because their
 *  parent-chain anchor was orphaned, kept until each one's branch reconnects
 *  to the active chain (getanchorstatus reports it). Takes g_anchor_mutex. */
std::vector<uint256> GetAnchorRecoverySet();

/** Unit tests only: replace the recovery set and the off-best-chain anchor
 *  cache that AnchorCertifiedSiblingPending reads. */
void SetAnchorRecoveryStateForTesting(const std::set<uint256>& invalidated,
                                      const std::set<std::pair<uint32_t, uint256>>& stale);

/** Unit tests only: the anchor caches' guard against an answer that straddles
 *  a parent tip move. Reads the cache generation as a caller does before it
 *  asks the daemon, runs `meanwhile` (the daemon's answer in flight), then
 *  stores OK for the anchor as that answer. Returns whether the canonical
 *  cache took it, and leaves the cache without it. */
bool CacheAnchorOkForTesting(uint32_t height, const uint256& hash, const std::function<void()>& meanwhile);
/** Unit tests only: drop the anchor caches above `unchanged_height`, as the
 *  watcher does when the parent tip moves (-1: all of them). */
void DropAnchorCachesForTesting(int unchanged_height);

/** Record that the PoS finality gate rejected a rival branch
 *  (bad-fork-prior-to-pos-final in ContextualCheckBlockHeader). Rivals being
 *  re-offered and re-rejected every few peer retries while the tip stands
 *  still is the live signature of a contested parent-chain (Bitcoin) fork —
 *  the 2026-07-11 testnet4 incident. The GUI and getanchorstatus read this to
 *  tell the user to wait for Bitcoin instead of showing a generic sync state. */
void NotePosFinalForkRejection();

/** Unix time of the most recent NotePosFinalForkRejection (0 = none since
 *  startup). Lock-free; safe from any thread. */
int64_t GetLastPosFinalForkRejectionTime();

// --- Escaping-stall real-time evidence (incident 2026-07-17) ---
//
// The consensus escaping-stall relaxation (sub-quorum certification) requires
// the parent-chain anchor to have advanced POS_ESCAPING_STALL_ANCHOR_GAP
// heights past the parent block's anchor — sound while parent blocks take
// ~10 minutes, but during a testnet4 difficulty-1 block-storm heights advance
// in seconds, so the gap is met with the chain fully alive (block 25504 of the
// 2026-07-17 finality partition was minted leader-only 30 seconds after a
// quorum-certified parent). The parent chain carries a second, real-time
// clock: block timestamps, aggregated as median-time-past (MTP) — a pure
// function of the (immutable) block hash that every validator reads
// identically from its parent-chain daemon. Sub-quorum certification
// additionally requires the MTP of the block's anchor to be at least
// -posescapestallmtpgap seconds past the MTP of the parent's anchor: genuine
// stall evidence that a height race cannot fake without parent-chain hashrate.

/** Verdict of the escaping-stall MTP-gap check. UNKNOWN (parent daemon
 *  unreachable / header not yet known) must be treated as a soft, retriable
 *  rejection — never a permanent one — exactly like the R3 anchor check. */
enum class EscapeStallTimeVerdict { ALLOWED, TOO_SOON, UNKNOWN };

/** Whether a sub-quorum (escaping-stall) block satisfies the parent-chain
 *  real-time stall evidence: MTP(block anchor) - MTP(parent anchor) >=
 *  g_pos_escape_stall_mtp_gap. ALLOWED when the gap is disabled (0), anchor
 *  validation is off (-validateanchor=0 delegates to the network, mirroring
 *  the R3 skip), or the parent anchor is null (chain bring-up). MTPs are
 *  fetched from the parent daemon and cached forever (immutable per hash).
 *  Called with validation locks held is fine on cache hits; a cache miss does
 *  one parent-daemon RPC (only reached for actual sub-quorum blocks, which are
 *  rare by construction).
 *
 *  `height` is the height of the block being judged. It serves two purposes:
 *  it decides whether the rule applies at all (the activation gate,
 *  PosEscapeStallMtpHeightActive — the rule postdates some chains' history, so below
 *  the gate there is nothing to verify), and it is recorded when an unverified
 *  acceptance is swallowed.
 *
 *  The gate lives HERE rather than at the call sites on purpose: a call site
 *  that forgot it would re-apply the rule retroactively, which is the exact
 *  failure this gate exists to prevent (see Consensus::Params).
 *
 *  `record_unverified` separates "am I validating an incoming block" from
 *  "am I weighing my own options": the producer probes with false so its
 *  probing never reads as something the node swallowed. */
EscapeStallTimeVerdict CheckEscapingStallMtpGap(const uint256& parent_anchor_hash,
                                                const uint256& block_anchor_hash,
                                                int height,
                                                bool record_unverified = true);

/** Seconds of parent-chain MTP that must elapse between the parent block's
 *  anchor and a sub-quorum block's anchor (0 disables the check). One Bitcoin
 *  block interval by default. Set from -posescapestallmtpgap in init. */
extern int64_t g_pos_escape_stall_mtp_gap;
static const int64_t DEFAULT_POS_ESCAPE_STALL_MTP_GAP = 600;

/*  The activation height for the gap above lives in the COMMON layer
 *  (pos.h: g_pos_escape_stall_mtp_height / PosEscapeStallMtpHeightActive),
 *  because chainparams.cpp assigns it and sequentia-cli / sequentia-tx link
 *  libbitcoin_common without libbitcoin_server. Same reason the operator
 *  checkpoints live there. */

// --- PoS finality reconciliation (design doc Change 4b; incident 2026-07-17) ---
//
// Two rival branches can both end up quorum-certified with valid anchors (a
// committee re-certifies from below its old finality after a transient parent
// view flap, then the parent converges back so BOTH branches' anchors are
// canonical — the 2026-07-17 "finality partition"). Anchoring genuinely cannot
// break that tie, and each node's immediate-finality gate freezes it on the
// side it finalized first. The reconciliation rule is the node-local release:
// a node abandons its finalized point ONLY for a rival branch that
//   (1) carries a full-quorum-certified block, the evidence, at least
//       -posreconcilemindepth ABOVE the local finalized height (never a
//       same-height certificate comparison, which would reopen the
//       posterior-corruption channel), that block and every block from the
//       fork up to it having passed ConnectBlock here against the state its
//       own parent leaves (PosVerifyRivalBranches), never read from a
//       header's seat count, and the evidence out-ranking the local tip,
//   (2) is anchor-valid on the local parent best chain, with the evidence
//       anchored at/below the currently uncontested parent height (so a
//       release can never fire into a live parent-chain fork),
//   (3) forks no lower than the Bitcoin checkpoint floor as it stands at the
//       release (a branch stored before the floor rose included), and
//   (4) has provably superseded the local branch: no quorum-certified block
//       has extended the local chain for -posreconcilepatience seconds.
// (2) is asked of the daemon first, with no lock held, and can go stale
// before the release is set (the anchor watcher repairs that on its next
// pass); (1), (3), (4) and the identity of the finalized block are then
// evaluated together in the one cs_main hold that sets the release
// (PosTryReconcileRelease). The monitor withdraws the release on every exit
// from the call that set it.
// Forging that evidence therefore requires a committee quorum (a stake
// majority), which already controls the chain going forward. The
// majority side never releases (a minority branch cannot quorum-advance), so
// convergence is one-way. This is fork-choice/release behavior, not block
// validity: local clocks are fine and nodes may release at different moments.

/** Master switch (-posreconcile, default on). */
extern bool g_pos_reconcile;
/** Seconds without a quorum-certified extension of the local chain before the
 *  local finalized branch counts as abandoned (-posreconcilepatience). */
extern int64_t g_pos_reconcile_patience;
static const int64_t DEFAULT_POS_RECONCILE_PATIENCE = 600;
/** The rival's certified block must be at least this many heights above the
 *  local finalized height (-posreconcilemindepth). */
extern int g_pos_reconcile_min_depth;
/** Test only: the walk takes at most this many steps per poll (0: no limit). */
extern int g_pos_reconcile_steps_per_poll;
/** Test only: milliseconds to wait between the Bitcoin checks and the release.
 *  It sleeps the anchor watcher, so no anchor-driven invalidation runs meanwhile. */
extern int64_t g_pos_reconcile_release_delay_ms;
/** The two test-only reconciliation options are honoured on regtest and on
 *  custom chains only. Returns the start-up error when either is set on a
 *  named public chain (test, sequentia, main, signet, liquid*), else nothing. */
std::optional<std::string> PosReconcileTestOptionsRefused(const ArgsManager& args, const std::string& chain);
static const int DEFAULT_POS_RECONCILE_MIN_DEPTH = 3;

/** Snapshot of the reconciliation monitor for getanchorstatus. */
struct PosReconcileStatus {
    bool enabled{false};
    //! "inactive" (no rival), "tracking" (rival certified above local finality
    //! seen; patience running), "released" (finality released for the rival).
    std::string state{"inactive"};
    int rival_cert_height{-1};
    uint256 rival_cert_hash;
    int64_t patience_remaining{0};
};
PosReconcileStatus GetPosReconcileStatus();

// --- Bitcoin checkpoints against PoS long-range attacks (paper §11) ---
//
// Anyone may commit a Sequentia block reference into the parent chain as a
// tagged OP_RETURN ("SEQCKPT" || block hash (32) || height (4, LE)). A node
// treats a checkpointed block as *finalized* once (a) the block is in its own
// active chain and (b) the committing parent-chain transaction is buried at
// least -poscheckpointdepth confirmations deep. Checkpoints therefore never
// force a chain on a node — they only lock in history it already validated —
// so conflicting or bogus checkpoints are harmless. Together with the CSV
// stake-unbonding period (which must exceed the checkpoint cadence), this
// closes the posterior-corruption / long-range attack window: keys that
// unbonded after a checkpoint cannot rewrite the history below it.

/** Parent-chain confirmations a checkpoint commitment needs before it
 *  finalizes (0 disables checkpoint processing). The whitepaper (§3.11) sets
 *  this at 2016 Bitcoin blocks (~2 weeks): the checkpoint "consolidation"
 *  window, which the stake-unbonding period must exceed so keys cannot unbond
 *  and then rewrite history below a checkpoint. */
static const int DEFAULT_POS_CHECKPOINT_DEPTH = 2016;
/** How many parent-chain blocks to scan backwards for checkpoints on the
 *  first watcher pass. */
static const int DEFAULT_POS_CHECKPOINT_SCAN = 100;

/** SEQUENTIA: parent-chain outputs a wallet wants to hear about.
 *
 * A wallet balance on the parent chain costs a full scantxoutset, which is
 * seconds on testnet4 and minutes on a mainnet-sized UTXO set. Redoing it on a
 * timer is what made a balance expensive. But the node ALREADY walks every new
 * parent block for PoS checkpoints, output by output. Handing it the scripts
 * and outpoints a wallet cares about turns "has anything changed for me?" into
 * a set lookup on work already being done: no extra RPC, no index, no filters.
 *
 * Scripts and outpoints are raw bytes on purpose, so this header stays free of
 * script and transaction types.
 */
void SetWatchedParentOutputs(std::set<std::vector<unsigned char>> scripts,
                             std::set<std::pair<uint256, uint32_t>> outpoints);

/** How many times a walked parent block has paid, or spent, a watched output.
 *  Monotonic since startup: a caller remembers the value it last acted on and
 *  refreshes when it moves. */
uint64_t GetParentWatchTouches();

/** Note that something touched a watched output, without a block having said so.
 *  For a spend of our own: it is in a mempool, no block walk will see it, and the
 *  balance on screen is wrong until somebody looks again. */
void NoteParentWatchTouch();

/** Build the OP_RETURN payload committing to a Sequentia block:
 *  "SEQCKPT" || hash || LE32(height). Embed it in any parent-chain
 *  transaction (e.g. a `data` output). */
std::vector<unsigned char> BuildCheckpointPayload(const uint256& block_hash, uint32_t height);

/** Parse a checkpoint payload, or nullopt if malformed. */
std::optional<std::pair<uint256, uint32_t>> ParseCheckpointPayload(const std::vector<unsigned char>& payload);

/** The current finalized block (highest checkpointed-and-buried block on the
 *  active chain), if any. */
bool GetPosFinalizedCheckpoint(int& height, uint256& hash);

/** A checkpoint observed on the parent chain. */
struct PosCheckpoint {
    uint256 seq_hash;
    uint32_t seq_height;
    int btc_height;        //!< parent-chain height of the committing block
    uint256 btc_hash;      //!< parent-chain block that contains the commitment
};

/** All checkpoints observed so far (for RPC introspection). */
std::vector<PosCheckpoint> GetPosCheckpoints();

/** Buried, parent-canonical checkpoints committing blocks that are NOT on
 *  this node's active chain at heights it has already passed, and whose header
 *  it has checked — the alarm that this node may be on the losing side of a
 *  long-range fork. Surfaced via getcheckpointinfo. */
std::vector<PosCheckpoint> GetPosCheckpointConflicts();

/** The same, for blocks this node has no valid header of. They may be invented,
 *  or on a branch none of its peers follows: shown, but no alarm. */
std::vector<PosCheckpoint> GetPosCheckpointUnverified();

/** Forget commitments until at most `max_entries` are left: first those whose
 *  block is unknown, last the ones that hold the finality point or set it next.
 *  Does nothing while the parent chain daemon cannot be asked which of them are
 *  still on its best chain. */
void TrimPosCheckpoints(ChainstateManager& chainman, size_t max_entries, int btc_tip_height);

void UpdatePosFinalityForTesting(ChainstateManager& chainman, int btc_tip_height);
void ClearPosCheckpointsForTesting();

// Operator-configured static checkpoints (-poscheckpoint=height:hash) live in
// the common layer (pos.h / pos.cpp), not here: chainparams.cpp configures them
// and must link them into libbitcoin_common (and tools like sequentia-tx), which
// does not pull in this node-layer module.

#endif // BITCOIN_ANCHOR_H
