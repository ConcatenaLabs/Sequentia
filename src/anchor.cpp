// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <anchor.h>

#include <arith_uint256.h>
#include <chain.h>
#include <chainparams.h>
#include <chainparamsbase.h>
#include <clientversion.h>
#include <fs.h>
#include <hash.h>
#include <logging.h>
#include <mainchainrpc.h>
#include <pos.h>
#include <primitives/bitcoin/block.h>
#include <rpc/protocol.h>
#include <script/script.h>
#include <shutdown.h>
#include <streams.h>
#include <sync.h>
#include <tinyformat.h>
#include <util/strencodings.h>
#include <util/system.h>
#include <util/time.h>
#include <validation.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <deque>
#include <functional>
#include <iterator>
#include <map>
#include <mutex>
#include <optional>
#include <set>
#include <tuple>
#include <utility>

bool g_validate_anchor = true;
std::atomic<bool> g_anchor_unvalidated_by_prompt{false};
std::atomic<bool> g_anchor_parent_back_online{false};

//! Sub-quorum blocks accepted without the parent-chain time evidence
//! (NoteUnverifiedEscapingStall). Atomic rather than GUARDED_BY(g_anchor_mutex):
//! written from block validation with cs_main held, read by the GUI status
//! poller and getanchorstatus — neither may take locks for this. The three
//! fields are updated independently, so a concurrent reader can see a fresh
//! count with a stale height for an instant; harmless for a status display.
std::atomic<int> g_unverified_escape_stall_count{0};
std::atomic<int> g_unverified_escape_stall_height{-1};
std::atomic<int64_t> g_unverified_escape_stall_time{0};

void NoteUnverifiedEscapingStall(int height)
{
    g_unverified_escape_stall_height.store(height, std::memory_order_relaxed);
    g_unverified_escape_stall_time.store(GetTime(), std::memory_order_relaxed);
    g_unverified_escape_stall_count.fetch_add(1, std::memory_order_relaxed);
    LogPrintf("WARNING: accepted sub-quorum (escaping-stall) block at height %d without checking the parent-chain evidence: this node is not watching Bitcoin (-validateanchor=0), so it takes its peers' word that the committee really had stalled\n", height);
}

UnverifiedEscapingStalls GetUnverifiedEscapingStalls()
{
    UnverifiedEscapingStalls out;
    out.count = g_unverified_escape_stall_count.load(std::memory_order_relaxed);
    out.last_height = g_unverified_escape_stall_height.load(std::memory_order_relaxed);
    out.last_time = g_unverified_escape_stall_time.load(std::memory_order_relaxed);
    return out;
}

//! Wall-clock time of the last finality-gate rejection of a rival branch
//! (NotePosFinalForkRejection). Atomic, not GUARDED_BY(g_anchor_mutex):
//! written from block validation with cs_main held, read by the GUI status
//! poller and getanchorstatus — neither may take locks for this.
static std::atomic<int64_t> g_last_posfinal_fork_reject{0};

void NotePosFinalForkRejection()
{
    g_last_posfinal_fork_reject.store(GetTime(), std::memory_order_relaxed);
}

int64_t GetLastPosFinalForkRejectionTime()
{
    return g_last_posfinal_fork_reject.load(std::memory_order_relaxed);
}

namespace {

Mutex g_anchor_mutex;
//! The listener for parent tip moves (SetMainchainMoveListener).
std::function<void(int)> g_mainchain_move_listener GUARDED_BY(g_anchor_mutex);
//! Checkpoints observed on the parent chain, one entry per COMMITMENT: keyed by
//! the Sequentia block and height it names and the parent block carrying it.
//! Keeping only the earliest commitment per Sequentia block let anyone posting
//! the block's hash with a wrong height first, or a Bitcoin reorg orphaning the
//! first commitment, shut out every later honest one for good. Each is judged
//! on its own in UpdatePosFinality; the bogus and the orphaned simply never
//! qualify. Persisted (SavePosCheckpointState), so a restart keeps the floor.
using PosCheckpointKey = std::tuple<uint256, uint32_t, uint256>;
std::map<PosCheckpointKey, PosCheckpoint> g_pos_checkpoints GUARDED_BY(g_anchor_mutex);
//! Commitments recorded or dropped since the file was last written.
bool g_pos_checkpoints_unsaved GUARDED_BY(g_anchor_mutex) = false;
//! Bound on the commitments held: each one costs its poster a parent-chain
//! transaction, but nothing else stops the set from growing. Applied after
//! every parent block scanned (TrimPosCheckpoints).
constexpr size_t POS_CHECKPOINTS_MAX = 100000;
//! The current finality point (highest checkpointed-and-buried block on the
//! active chain). Height -1 = none.
int g_pos_finalized_height GUARDED_BY(g_anchor_mutex) = -1;
uint256 g_pos_finalized_hash GUARDED_BY(g_anchor_mutex);
//! Last parent-chain block already scanned for checkpoints.
uint256 g_last_checkpoint_scan_tip GUARDED_BY(g_anchor_mutex);
uint256 g_checkpoint_scan_retry_tip GUARDED_BY(g_anchor_mutex);
int64_t g_checkpoint_scan_next_retry_ms GUARDED_BY(g_anchor_mutex) = 0;
int g_checkpoint_scan_failures GUARDED_BY(g_anchor_mutex) = 0;
//! Last known parent-chain tip height (for finality updates on quiet ticks),
//! paired with the exact tip hash that height was observed for.
int g_last_btc_tip_height GUARDED_BY(g_anchor_mutex) = -1;
uint256 g_last_btc_tip_height_hash GUARDED_BY(g_anchor_mutex);
//! Buried, parent-canonical checkpoints whose block is NOT on our active
//! chain even though our chain has reached the claimed height, and whose header
//! this node has checked: another valid branch exists.
std::vector<PosCheckpoint> g_pos_checkpoint_conflicts GUARDED_BY(g_anchor_mutex);
//! The same, but for a block this node has no valid header of. Anyone can
//! commit an invented hash, so this is no alarm, only something to show.
std::vector<PosCheckpoint> g_pos_checkpoint_unverified GUARDED_BY(g_anchor_mutex);
// Operator-configured static checkpoints (-poscheckpoint=height:hash) live in
// the common layer (pos.cpp) so chainparams.cpp / sequentia-tx can link them.

const unsigned char POS_CKPT_TAG[7] = {'S', 'E', 'Q', 'C', 'K', 'P', 'T'};
//! Anchors confirmed to be on the parent chain's best chain, keyed
//! {parent height, parent hash} so the height orders the set (see
//! DropAnchorCachesAbove).
std::set<std::pair<uint32_t, uint256>> g_anchor_ok_cache GUARDED_BY(g_anchor_mutex);
//! Anchors confirmed DEFINITIVELY off the parent chain's best chain
//! (STALE; HEIGHT_MISMATCH has its own set below — never NO_CONNECTION, which is indeterminate, and
//! never NOT_FOUND: a daemon that does not know a block today may well know it
//! tomorrow, so that answer lives in g_anchor_unknown below). This lets the recovery loop run every tick without
//! re-hitting bitcoind for the same permanently-orphaned anchors, avoiding a
//! self-inflicted RPC storm.
//!
//! Both caches are invalidated by DropAnchorCachesAbove at each watcher tick
//! that finds the parent tip moved, as far down as the move or a parent branch
//! the daemon may have stood on since requires: only the part that the change
//! could have touched, never the whole set (see
//! MainchainUnchangedHeight and AnchorWatchTask for why that is sound, and for
//! what it costs when it is not).
//!
//! Bounded (ANCHOR_STALE_CACHE_MAX, oldest out first): a verdict on an anchor
//! any header names is stored here before that header is otherwise accepted,
//! so an unbounded set would grow for as long as peers name more. A verdict
//! that drops out is only asked again.
BoundedAnchorSet g_anchor_stale_cache GUARDED_BY(g_anchor_mutex){ANCHOR_STALE_CACHE_MAX};
//! Anchors whose height the daemon contradicted (HEIGHT_MISMATCH), kept apart
//! from the stale ones so that a cached verdict is served as the permanent
//! refusal it is: served as STALE, a header repeating another's false height
//! would only be left aside, and its peer kept. Anchors are cheap to invent
//! (any real parent block under a false height), so this is bounded like
//! g_anchor_stale_cache, and dropped with it.
BoundedAnchorSet g_anchor_mismatch_cache GUARDED_BY(g_anchor_mutex){ANCHOR_STALE_CACHE_MAX};
//! Parent links of parent-chain blocks (block hash -> its parent's hash), read
//! while walking an anchor down to the daemon's active tip
//! (ClassifyOffActiveAnchor). A pure function of the hash, never invalidated,
//! only size-capped like g_anchor_mtp_cache.
std::map<uint256, uint256> g_anchor_parent_cache GUARDED_BY(g_anchor_mutex);
constexpr size_t ANCHOR_PARENT_CACHE_MAX = 4096;
//! Anchors a fully synced daemon said it does not know, with when it said so.
//! Kept briefly, and dropped on any parent tip move, so a peer replaying one
//! unknown anchor costs one RPC per minute rather than one per header, while
//! a block the daemon merely had not seen yet is re-asked about soon.
std::map<std::pair<uint32_t, uint256>, int64_t> g_anchor_unknown GUARDED_BY(g_anchor_mutex);
//! How many times DropAnchorCachesAbove has run. A caller reads it before it
//! asks the daemon and writes the answer into the caches only if it has not
//! moved: an answer given before a parent reorganization and received after
//! the watcher dropped the caches for it would otherwise be stored as current
//! and outlive that reorganization until the next one at or below it.
uint64_t g_anchor_cache_generation GUARDED_BY(g_anchor_mutex){0};
// Finality tracks continuity separately from the in-flight legacy cache guard.
uint64_t g_finality_anchor_generation GUARDED_BY(g_anchor_mutex){0};
constexpr int64_t ANCHOR_UNKNOWN_TTL_SECONDS = 60;
constexpr size_t ANCHOR_UNKNOWN_MAX = 10000;
//! Ceiling on the OK cache. It is no longer emptied every parent tip change, so
//! it grows by roughly one entry per parent-chain block for the life of the
//! chain (~52k/year against Bitcoin, a few MB). The cap only exists so the
//! growth is bounded rather than unbounded; reaching it (two decades of Bitcoin
//! blocks) does not break anything — the cache stops accepting new entries and
//! the excess anchors go back to costing one RPC per walk, i.e. the behaviour
//! this cache exists to avoid. If a chain ever gets there, the fix is to stop
//! re-walking provably-unchanged history at all, not a bigger set.
constexpr size_t ANCHOR_OK_CACHE_MAX = 1u << 20;
//! Blocks invalidated by the anchor watcher, so they can be reconsidered if
//! the parent chain reorganizes back.
std::set<uint256> g_anchor_invalidated GUARDED_BY(g_anchor_mutex);
//! Last seen parent chain tip.
uint256 g_last_mainchain_tip GUARDED_BY(g_anchor_mutex);
int64_t g_last_mainchain_answer_ms GUARDED_BY(g_anchor_mutex){0};
int64_t g_last_mainchain_arrived_ms GUARDED_BY(g_anchor_mutex){0};
//! Median-time-past of parent-chain blocks, keyed by block hash. A block's MTP
//! is a pure function of the hash (its own and its ancestors' timestamps), so
//! entries are immutable and the cache is never invalidated — only size-capped.
std::map<uint256, int64_t> g_anchor_mtp_cache GUARDED_BY(g_anchor_mutex);
constexpr size_t ANCHOR_MTP_CACHE_MAX = 65536;
//! Reconciliation monitor snapshot for getanchorstatus (anchor.h).
PosReconcileStatus g_reconcile_status GUARDED_BY(g_anchor_mutex);

//! Query the parent chain daemon for its best block hash.
bool GetMainchainBestBlockHash(uint256& hash)
{
    try {
        UniValue reply = CallMainChainRPC("getbestblockhash", UniValue(UniValue::VARR));
        UniValue errval = find_value(reply, "error");
        if (!errval.isNull()) {
            LogPrintf("WARNING: error from mainchain getbestblockhash: %s\n", errval.write());
            return false;
        }
        UniValue result = find_value(reply, "result");
        if (!result.isStr()) return false;
        hash = uint256S(result.get_str());
        return true;
    } catch (const std::exception& e) {
        LogPrint(BCLog::NET, "Could not reach mainchain daemon for getbestblockhash: %s\n", e.what());
        return false;
    }
}

//! Query the parent chain daemon for the block hash at the given height on
//! its best chain.
bool GetMainchainBlockHashAt(int height, uint256& hash)
{
    try {
        UniValue params(UniValue::VARR);
        params.push_back(height);
        UniValue reply = CallMainChainRPC("getblockhash", params);
        UniValue errval = find_value(reply, "error");
        if (!errval.isNull()) return false;
        UniValue result = find_value(reply, "result");
        if (!result.isStr()) return false;
        hash = uint256S(result.get_str());
        return true;
    } catch (const std::exception& e) {
        return false;
    }
}

//! Query the parent chain daemon for its block count.
bool GetMainchainBlockCount(int& count)
{
    try {
        UniValue reply = CallMainChainRPC("getblockcount", UniValue(UniValue::VARR));
        UniValue errval = find_value(reply, "error");
        if (!errval.isNull()) return false;
        UniValue result = find_value(reply, "result");
        if (!result.isNum()) return false;
        count = result.get_int();
        return true;
    } catch (const std::exception& e) {
        return false;
    }
}

//! Set whenever the daemon failed to answer, cleared when peers are asked
//! again: an answer after a failure may make an anchor verifiable even though
//! the daemon's tip did not move.
static std::atomic<bool> g_mainchain_failed_since_refetch{false};

//! How recently MainchainSyncedTo asked, and what the daemon said.
int64_t g_mainchain_sync_checked GUARDED_BY(g_anchor_mutex){0};
int g_mainchain_sync_blocks GUARDED_BY(g_anchor_mutex){-1};
bool g_mainchain_sync_reachable GUARDED_BY(g_anchor_mutex){false};
bool g_mainchain_sync_ibd GUARDED_BY(g_anchor_mutex){false};
constexpr int64_t MAINCHAIN_SYNC_RECHECK_SECONDS = 10;

//! Whether the parent daemon has finished its initial sync and validated a
//! best chain reaching `height`. Only then does "I do not know this block" say
//! anything about the block: a daemon that is still syncing, or restarting,
//! answers the same for every block it has not reached yet, including the ones
//! our whole valid chain is anchored to. Answered from a short-lived snapshot,
//! since every anchor the watcher walks would otherwise ask again.
bool MainchainSyncedTo(uint32_t height) EXCLUSIVE_LOCKS_REQUIRED(!g_anchor_mutex)
{
    const int64_t now = GetTime();
    {
        LOCK(g_anchor_mutex);
        if (now - g_mainchain_sync_checked < MAINCHAIN_SYNC_RECHECK_SECONDS) {
            return g_mainchain_sync_blocks >= 0 && (int64_t)height <= g_mainchain_sync_blocks;
        }
    }
    int blocks = -1;
    bool reachable = false;
    bool in_ibd = false;
    try {
        const UniValue reply = CallMainChainRPC("getblockchaininfo", UniValue(UniValue::VARR));
        const UniValue result = find_value(reply, "result");
        if (find_value(reply, "error").isNull() && result.isObject()) {
            reachable = true;
            const UniValue ibd = find_value(result.get_obj(), "initialblockdownload");
            const UniValue count = find_value(result.get_obj(), "blocks");
            in_ibd = ibd.isBool() && ibd.get_bool();
            if (ibd.isBool() && !ibd.get_bool() && count.isNum()) blocks = count.get_int();
        }
    } catch (const std::exception&) {
        // Unreachable: nothing can be concluded, which is what -1 says.
    }
    if (!reachable) g_mainchain_failed_since_refetch = true;
    LOCK(g_anchor_mutex);
    g_mainchain_sync_checked = now;
    g_mainchain_sync_blocks = blocks;
    g_mainchain_sync_reachable = reachable;
    g_mainchain_sync_ibd = in_ibd;
    return blocks >= 0 && (int64_t)height <= blocks;
}

//! Record that the daemon could not be reached just now, so an explanation of
//! the verdict that failure caused does not quote an older, reachable snapshot.
//! The snapshot is marked for renewal: the next check asks the daemon again.
static void NoteMainchainUnreachable() EXCLUSIVE_LOCKS_REQUIRED(!g_anchor_mutex)
{
    g_mainchain_failed_since_refetch = true;
    LOCK(g_anchor_mutex);
    g_mainchain_sync_checked = 0;
    g_mainchain_sync_blocks = -1;
    g_mainchain_sync_reachable = false;
    g_mainchain_sync_ibd = false;
}

//! The lowest anchor height among the blocks left aside on an indeterminate
//! anchor verdict since the last request to peers, plus one; 0 when none was.
//! The lowest, not the highest: a header names any anchor height it likes, and
//! one no daemon will ever reach (UINT32_MAX) must not hold back the request
//! every other block left aside is waiting for.
static std::atomic<uint64_t> g_anchor_deferred_lowest{0};

//! Ask every peer for headers again when a block was left aside, the daemon has
//! changed since peers were last asked (its tip moved, or it answered again
//! after failing to), and it has reached the lowest anchor left aside. Run at
//! every watcher tick; the sync snapshot it reads is renewed at once when the
//! daemon moves or answers again. Not before the daemon reaches that height:
//! until then every reply would only bring back headers refused again, and a
//! daemon in its initial download moves at every poll. A block anchored higher
//! is refused again and left aside again, for a later daemon change. And at
//! most once per daemon state: a block whose anchor stays unverifiable on an
//! unchanged daemon (stale on its best chain, or unknown to it) is left aside
//! again and not asked for again until the daemon changes, so no peer can make
//! this a loop.
static bool RefetchDeferredBlocks(const uint256& daemon_tip) EXCLUSIVE_LOCKS_REQUIRED(!g_anchor_mutex)
{
    static uint256 s_tip_asked; // the anchor watcher thread is the only caller
    const uint64_t lowest = g_anchor_deferred_lowest.load();
    if (lowest == 0) return false;
    if (daemon_tip == s_tip_asked && !g_mainchain_failed_since_refetch.load()) return false;
    const uint32_t anchor_height = (uint32_t)(lowest - 1);
    if (!MainchainSyncedTo(anchor_height)) return false;
    // Cleared before peers are asked (the epoch below): a block left aside
    // from here on either is in the replies to this request or sets it again.
    g_anchor_deferred_lowest = 0;
    g_mainchain_failed_since_refetch = false;
    s_tip_asked = daemon_tip;
    ++g_anchor_refetch_epoch;
    LogPrintf("Anchor: the parent chain daemon is at height %d; asking peers again for the block(s) left aside while it could not vouch for their anchor (from height %u)\n",
              GetMainchainSyncSnapshot().blocks, anchor_height);
    return true;
}

//! Bounds the backwards walk that locates the fork point after a parent-chain
//! reorganization (MainchainUnchangedHeight). The walk costs one RPC per block
//! of reorg depth, so this is the depth past which finding the fork point stops
//! being cheaper than simply re-checking every anchor. Bitcoin reorganizations
//! are one or two blocks deep; anything past this bound falls back to
//! discarding both caches, which is always safe.
constexpr int ANCHOR_FORK_WALK_MAX = 2016;

//! One parent-chain header, read WITHOUT consulting the anchor caches.
struct MainchainHeaderInfo {
    int height{-1};
    bool on_best_chain{false};
    uint256 prev; //!< predecessor's hash; null at the genesis block
    std::optional<arith_uint256> chainwork; //!< absent when the reply has none
};

//! Fetch a parent-chain block header. Deliberately does NOT go through
//! CheckMainchainAnchor: its whole job is to decide whether the cached anchor
//! verdicts are still valid, and CheckMainchainAnchor would answer out of the
//! very cache under judgement — a cached OK for the old tip would then "prove"
//! that the old tip is still canonical no matter what the parent chain did.
//! Returns false when the daemon is unreachable or does not know the hash: both
//! are indeterminate, and neither may be read as "off the best chain".
bool GetMainchainHeaderInfo(const uint256& hash, MainchainHeaderInfo& out)
{
    try {
        UniValue params(UniValue::VARR);
        params.push_back(hash.GetHex());
        UniValue reply = CallMainChainRPC("getblockheader", params);
        if (!find_value(reply, "error").isNull()) return false;
        UniValue result = find_value(reply, "result");
        if (!result.isObject()) return false;
        UniValue height = find_value(result.get_obj(), "height");
        if (!height.isNum()) return false;
        UniValue confirmations = find_value(result.get_obj(), "confirmations");
        if (!confirmations.isNum()) return false;
        UniValue prev = find_value(result.get_obj(), "previousblockhash");
        out.height = height.get_int();
        out.on_best_chain = confirmations.get_int64() >= 1;
        out.prev = prev.isStr() ? uint256S(prev.get_str()) : uint256();
        const UniValue chainwork = find_value(result.get_obj(), "chainwork");
        out.chainwork.reset();
        if (chainwork.isStr() && IsHex(chainwork.get_str())) out.chainwork = UintToArith256(uint256S(chainwork.get_str()));
        return true;
    } catch (const std::exception& e) {
        LogPrint(BCLog::NET, "Could not reach mainchain daemon for header %s: %s\n", hash.ToString(), e.what());
        return false;
    }
}

//! The highest parent-chain height whose best-chain block is PROVABLY the same
//! after the parent tip moved away from `old_tip` as it was before. Returns -1
//! when that cannot be established, which the caller must read as "nothing is
//! provably unchanged".
//!
//! Why this is the right question. A cached anchor verdict for (h, hash) says
//! something about the parent chain's block at height h. It can only become
//! wrong if the parent's best chain at height h changed. So: find how far up
//! the parent chain is untouched, and keep exactly the verdicts below that.
//!
//! Why the answer is sound. Let Y be a block that was on the parent's best
//! chain at height f before the move and is still on it at height f after. A
//! block's ancestors are fixed by its own header chain, not by which chain it
//! sits in, so for every h <= f the best-chain block at height h is Y's
//! ancestor at height h both before and after — the same block. Hence every
//! verdict at height <= f survives the move, positive and negative alike:
//!   - an anchor cached OK at h <= f is still the best-chain block at h;
//!   - an anchor cached STALE/NOT_FOUND/HEIGHT_MISMATCH at h <= f still is,
//!     because the only thing that could rescue it is the best chain at h
//!     becoming that block, and the best chain at h did not change.
//! Nothing here weakens the walk in section 2: verdicts above f are dropped and
//! re-fetched from the parent daemon, and the walk still descends to height 1
//! every tick. This drops re-VERIFICATION of what cannot have changed; it never
//! introduces a depth below which anchors stop being checked.
//!
//! What this covers. The argument is about verdicts that were true of the
//! chain holding `old_tip`. A verdict taken while the daemon stood on some
//! other branch between two ticks is not one of them, and comparing two tips
//! cannot see that branch; AnchorWatchTask finds it in the daemon's chain tips
//! instead and drops above its fork point as well.
//!
//! Finding Y. If `old_tip` itself is still on the parent's best chain, the move
//! was a plain extension — the common case, one Bitcoin block every ~10 minutes
//! against a chain that produces a block every 30 seconds — and Y is the old
//! tip, for the cost of ONE header RPC no matter how many blocks were appended.
//! Otherwise the parent reorganized, and Y is the fork point: walk back from the
//! old tip until a block that is on the best chain again, one RPC per block of
//! reorg depth. `extension`, when given, is set to whether the move was a plain
//! extension; `old_tip_work`, when given, to the old tip's chainwork, read by
//! the same call (absent when the daemon did not say).
int MainchainUnchangedHeight(const uint256& old_tip, bool* extension, std::optional<arith_uint256>* old_tip_work)
{
    if (extension) *extension = false;
    if (old_tip_work) old_tip_work->reset();
    // First tick after startup (or after a failed classification): there is no
    // old tip to reason from. The caches are re-derived from the parent daemon,
    // which is exactly right — nothing about Bitcoin should be believed across
    // a restart on the strength of memory that did not survive it.
    if (old_tip.IsNull()) return -1;

    uint256 cursor = old_tip;
    for (int depth = 0; depth <= ANCHOR_FORK_WALK_MAX; ++depth) {
        // Up to one RPC per step: give way to shutdown, which joins this
        // thread. Dropping every cached verdict is always safe.
        if (ShutdownRequested()) return -1;
        MainchainHeaderInfo info;
        if (!GetMainchainHeaderInfo(cursor, info)) {
            // Unreachable daemon, or a hash it does not know (e.g. the node was
            // re-pointed at a different parent daemon). Indeterminate: keep
            // nothing.
            LogPrint(BCLog::NET, "Anchor: could not classify the parent chain tip move at %s; re-checking every anchor\n", cursor.ToString());
            return -1;
        }
        if (depth == 0 && old_tip_work) *old_tip_work = info.chainwork;
        if (info.on_best_chain) {
            if (extension) *extension = depth == 0;
            if (depth > 0) {
                LogPrintf("Anchor: parent chain reorganized %d block(s) deep, forking at height %d; anchor verdicts at or below that height are unaffected and are kept, everything above is re-checked\n",
                          depth, info.height);
            }
            return info.height;
        }
        if (info.prev.IsNull()) return -1; // walked off the bottom of the chain
        cursor = info.prev;
    }
    LogPrintf("Anchor: parent chain reorganized more than %d blocks deep; re-checking every anchor from scratch\n",
              ANCHOR_FORK_WALK_MAX);
    return -1;
}

//! Discard the anchor verdicts that the parent tip move could have changed:
//! those strictly above `unchanged_height`. A negative value discards both
//! caches entirely — the behaviour this file had for every tip change, now the
//! fallback for the moves that could not be classified.
void DropAnchorCachesAbove(int unchanged_height, bool continuous = false) EXCLUSIVE_LOCKS_REQUIRED(g_anchor_mutex)
{
    ++g_anchor_cache_generation;
    if (!continuous) ++g_finality_anchor_generation;
    // The daemon may have learned any block at all: forget every "unknown".
    g_anchor_unknown.clear();
    if (unchanged_height < 0) {
        g_anchor_ok_cache.clear();
        g_anchor_stale_cache.clear();
        g_anchor_mismatch_cache.clear();
        return;
    }
    // Both caches are sets of {parent height, parent hash}, ordered by height
    // first, so the affected suffix is one contiguous range at the end.
    const std::pair<uint32_t, uint256> first_affected{(uint32_t)unchanged_height + 1, uint256()};
    g_anchor_ok_cache.erase(g_anchor_ok_cache.lower_bound(first_affected), g_anchor_ok_cache.end());
    g_anchor_stale_cache.EraseFrom(first_affected);
    g_anchor_mismatch_cache.EraseFrom(first_affected);
}

//! Query (cache-first) the parent chain daemon for a block's median-time-past.
//! MTP is immutable per hash, so a cached entry is served without RPC forever.
//! Returns OK with mtp set, NOT_FOUND when the daemon does not know the hash,
//! or NO_CONNECTION when the daemon is unreachable.
AnchorCheckResult GetMainchainMedianTime(const uint256& hash, int64_t& mtp)
{
    {
        LOCK(g_anchor_mutex);
        auto it = g_anchor_mtp_cache.find(hash);
        if (it != g_anchor_mtp_cache.end()) {
            mtp = it->second;
            return AnchorCheckResult::OK;
        }
    }
    try {
        UniValue params(UniValue::VARR);
        params.push_back(hash.GetHex());
        UniValue reply = CallMainChainRPC("getblockheader", params);
        UniValue errval = find_value(reply, "error");
        if (!errval.isNull()) return AnchorCheckResult::NOT_FOUND;
        UniValue result = find_value(reply, "result");
        if (!result.isObject()) return AnchorCheckResult::NOT_FOUND;
        UniValue mediantime = find_value(result.get_obj(), "mediantime");
        if (!mediantime.isNum()) return AnchorCheckResult::NOT_FOUND;
        mtp = mediantime.get_int64();
        LOCK(g_anchor_mutex);
        if (g_anchor_mtp_cache.size() >= ANCHOR_MTP_CACHE_MAX) g_anchor_mtp_cache.clear();
        g_anchor_mtp_cache.emplace(hash, mtp);
        return AnchorCheckResult::OK;
    } catch (const std::exception& e) {
        LogPrint(BCLog::NET, "Could not reach mainchain daemon for mediantime of %s: %s\n", hash.ToString(), e.what());
        return AnchorCheckResult::NO_CONNECTION;
    }
}

//! Highest parent-chain height not contested by any live competing branch, via
//! getchaintips (block-producer anchor policy, Fix A). Parses the tips (skipping
//! our own active chain and daemon-rejected/invalid branches — neither is a
//! reorg threat; valid-fork/valid-headers/headers-only branches could still win)
//! and defers the selection math to AnchorUncontestedHeight. Returns false if
//! getchaintips is unavailable (caller then keeps the plain -anchorminconf
//! target). Never lowers below the previous anchor: that clamp is the caller's
//! (monotonicity). `committed_height` is passed through to
//! AnchorUncontestedHeight; the default (-1) counts every live rival.
bool GetMainchainUncontestedHeight(int active_tip_height, int& uncontested_height,
                                   int committed_height = -1)
{
    const int window = (int)gArgs.GetIntArg("-anchorcontestwindow", DEFAULT_ANCHOR_CONTEST_WINDOW);
    try {
        UniValue reply = CallMainChainRPC("getchaintips", UniValue(UniValue::VARR));
        UniValue errval = find_value(reply, "error");
        if (!errval.isNull()) return false;
        UniValue result = find_value(reply, "result");
        if (!result.isArray()) return false;

        std::vector<std::pair<int, int>> competing; // {tip height, branchlen}
        for (size_t i = 0; i < result.size(); ++i) {
            const UniValue& tip = result[i];
            const UniValue& status = find_value(tip, "status");
            if (status.isStr() && (status.get_str() == "active" || status.get_str() == "invalid")) continue;
            const UniValue& h = find_value(tip, "height");
            const UniValue& bl = find_value(tip, "branchlen");
            if (!h.isNum() || !bl.isNum()) continue;
            competing.emplace_back(h.get_int(), bl.get_int());
        }
        uncontested_height = AnchorUncontestedHeight(active_tip_height, window, competing, committed_height);
        return true;
    } catch (const std::exception& e) {
        LogPrint(BCLog::NET, "Could not reach mainchain daemon for getchaintips: %s\n", e.what());
        return false;
    }
}

//! Defined below: walk newly-arrived parent blocks for checkpoints.
void ScanNewMainchainBlocks(ChainstateManager& chainman, const uint256& new_tip);
//! Defined below: recompute the checkpoint finality point and conflicts.
void UpdatePosFinality(ChainstateManager& chainman, int btc_tip_height);

//! The checkpoint state that has to survive a restart: every commitment seen,
//! and how far the parent chain has been scanned for them. Held only in memory,
//! a restart dropped the finality floor, and the first pass afterwards scans
//! only -poscheckpointscan parent blocks, so checkpoints older than that window
//! never came back: the long-range defense silently stopped existing for any
//! node that had restarted. The floor itself is not stored; it is re-derived
//! from these, against the parent chain as it is now, by UpdatePosFinality.
static constexpr uint32_t POS_CHECKPOINT_FILE_VERSION = 1;

fs::path PosCheckpointFile() { return gArgs.GetDataDirNet() / "poscheckpoints.dat"; }

void SavePosCheckpointState() EXCLUSIVE_LOCKS_REQUIRED(!g_anchor_mutex)
{
    std::vector<PosCheckpoint> entries;
    uint256 cursor;
    {
        LOCK(g_anchor_mutex);
        entries.reserve(g_pos_checkpoints.size());
        for (const auto& e : g_pos_checkpoints) entries.push_back(e.second);
        cursor = g_last_checkpoint_scan_tip;
        g_pos_checkpoints_unsaved = false;
    }
    const fs::path path = PosCheckpointFile();
    const fs::path tmp = fs::PathFromString(fs::PathToString(path) + ".new");
    try {
        CAutoFile file(fsbridge::fopen(tmp, "wb"), SER_DISK, CLIENT_VERSION);
        if (file.IsNull()) throw std::runtime_error("cannot open for writing");
        file << POS_CHECKPOINT_FILE_VERSION << cursor << (uint64_t)entries.size();
        for (const PosCheckpoint& c : entries) {
            file << c.seq_hash << c.seq_height << c.btc_height << c.btc_hash;
        }
        if (!FileCommit(file.Get())) throw std::runtime_error("cannot flush");
        file.fclose();
        if (!RenameOver(tmp, path)) throw std::runtime_error("cannot rename");
    } catch (const std::exception& e) {
        LogPrintf("WARNING: could not save the PoS checkpoints to %s: %s\n", fs::PathToString(path), e.what());
        // Tried again after the next parent block.
        LOCK(g_anchor_mutex);
        g_pos_checkpoints_unsaved = true;
    }
}

void LoadPosCheckpointState() EXCLUSIVE_LOCKS_REQUIRED(!g_anchor_mutex)
{
    const fs::path path = PosCheckpointFile();
    CAutoFile file(fsbridge::fopen(path, "rb"), SER_DISK, CLIENT_VERSION);
    if (file.IsNull()) return; // first start, or none seen yet
    try {
        uint32_t version;
        uint256 cursor;
        uint64_t count;
        file >> version;
        if (version != POS_CHECKPOINT_FILE_VERSION) throw std::runtime_error("unknown version");
        file >> cursor >> count;
        std::map<PosCheckpointKey, PosCheckpoint> loaded;
        for (uint64_t i = 0; i < count; ++i) {
            PosCheckpoint c;
            file >> c.seq_hash >> c.seq_height >> c.btc_height >> c.btc_hash;
            loaded.emplace(PosCheckpointKey{c.seq_hash, c.seq_height, c.btc_hash}, c);
        }
        LOCK(g_anchor_mutex);
        for (auto& [key, c] : loaded) g_pos_checkpoints.emplace(key, c);
        if (g_last_checkpoint_scan_tip.IsNull()) g_last_checkpoint_scan_tip = cursor;
        LogPrintf("PoS: loaded %u parent-chain checkpoint commitments from %s\n",
                  (unsigned)loaded.size(), fs::PathToString(path));
    } catch (const std::exception& e) {
        // A damaged file costs what the old in-memory design cost on every
        // restart: the checkpoints are found again by scanning.
        LogPrintf("WARNING: ignoring unreadable %s: %s\n", fs::PathToString(path), e.what());
    }
}

} // namespace

uint256 MainchainLastTip()
{
    LOCK(g_anchor_mutex);
    return g_last_mainchain_tip;
}

MainchainAnswer MainchainLastAnswer()
{
    LOCK(g_anchor_mutex);
    return MainchainAnswer{g_last_mainchain_answer_ms, g_last_mainchain_arrived_ms};
}

std::optional<std::pair<int, uint256>> MainchainValidatedTip(uint64_t* generation)
{
    LOCK(g_anchor_mutex);
    if (generation) *generation = g_finality_anchor_generation;
    if (g_last_btc_tip_height < 0 || g_last_btc_tip_height_hash.IsNull() ||
        g_last_btc_tip_height_hash != g_last_mainchain_tip) {
        return std::nullopt;
    }
    return std::make_pair(g_last_btc_tip_height, g_last_btc_tip_height_hash);
}

void SetMainchainValidatedTipForTesting(const uint256& best_tip, int validated_height, const uint256& validated_height_hash, bool continuous)
{
    LOCK(g_anchor_mutex);
    if (!continuous && best_tip != g_last_mainchain_tip) ++g_finality_anchor_generation;
    g_last_mainchain_tip = best_tip;
    g_last_btc_tip_height = validated_height;
    g_last_btc_tip_height_hash = validated_height_hash;
    if (best_tip.IsNull()) {
        g_last_checkpoint_scan_tip.SetNull();
        g_checkpoint_scan_retry_tip.SetNull();
        g_checkpoint_scan_next_retry_ms = 0;
        g_checkpoint_scan_failures = 0;
    }
}

int MainchainKnownHeight()
{
    if (!MainchainSyncedTo(0)) return -1;
    LOCK(g_anchor_mutex);
    return g_mainchain_sync_blocks;
}

MainchainSyncSnapshot GetMainchainSyncSnapshot()
{
    LOCK(g_anchor_mutex);
    MainchainSyncSnapshot snap;
    snap.reachable = g_mainchain_sync_reachable;
    snap.initial_download = g_mainchain_sync_ibd;
    snap.blocks = g_mainchain_sync_blocks;
    return snap;
}

void NoteAnchorDeferredBlock(uint32_t anchor_height)
{
    const uint64_t mark = (uint64_t)anchor_height + 1;
    uint64_t seen = g_anchor_deferred_lowest.load();
    while ((seen == 0 || mark < seen) && !g_anchor_deferred_lowest.compare_exchange_weak(seen, mark)) {}
}

bool RefetchDeferredBlocksForTesting(const uint256& daemon_tip)
{
    WITH_LOCK(g_anchor_mutex, g_mainchain_sync_checked = 0);
    return RefetchDeferredBlocks(daemon_tip);
}

int64_t g_pos_escape_stall_mtp_gap = DEFAULT_POS_ESCAPE_STALL_MTP_GAP;
bool g_pos_reconcile = true;
int64_t g_pos_reconcile_patience = DEFAULT_POS_RECONCILE_PATIENCE;
int g_pos_reconcile_min_depth = DEFAULT_POS_RECONCILE_MIN_DEPTH;
int g_pos_reconcile_steps_per_poll = 0;
int64_t g_pos_reconcile_release_delay_ms = 0;

std::optional<std::string> PosReconcileTestOptionsRefused(const ArgsManager& args, const std::string& chain)
{
    static const std::set<std::string> named{CBaseChainParams::MAIN, CBaseChainParams::SEQUENTIA, CBaseChainParams::TESTNET,
                                             CBaseChainParams::SIGNET, CBaseChainParams::LIQUID1, CBaseChainParams::LIQUID1TEST,
                                             CBaseChainParams::LIQUIDTESTNET};
    if (!named.count(chain)) return std::nullopt;
    for (const char* option : {"-posreconcilestepsperpoll", "-posreconcilereleasedelayms"}) {
        if (args.IsArgSet(option)) return strprintf("%s is for tests on regtest and custom chains; it is not allowed on the %s chain", option, chain);
    }
    return std::nullopt;
}

EscapeStallTimeVerdict CheckEscapingStallMtpGap(const uint256& parent_anchor_hash,
                                                const uint256& block_anchor_hash,
                                                int height,
                                                bool record_unverified)
{
    if (g_pos_escape_stall_mtp_gap <= 0) return EscapeStallTimeVerdict::ALLOWED;
    // Activation gate. The rule postdates part of some chains' history, so
    // below the activation height there is nothing to verify and nothing is
    // being delegated — return before the -validateanchor branch, or a node
    // would count acceptances for a rule that does not apply yet. Enforced
    // here rather than at the call sites so a future caller cannot omit it
    // and silently re-apply the rule retroactively (anchor.h).
    if (!PosEscapeStallMtpHeightActive(height)) {
        return EscapeStallTimeVerdict::ALLOWED;
    }
    // -validateanchor=0 delegates anchor validation to the network (the R3
    // skip); the MTP evidence rides on the same daemon, so it is delegated too.
    // Record it: this is a block certified by as little as one committee
    // member, accepted purely on the network's word (see UnverifiedEscapingStalls).
    if (!g_validate_anchor) {
        if (record_unverified && height >= 0) NoteUnverifiedEscapingStall(height);
        return EscapeStallTimeVerdict::ALLOWED;
    }
    // Chain bring-up: no anchored parent to measure from.
    if (parent_anchor_hash.IsNull() || block_anchor_hash.IsNull()) return EscapeStallTimeVerdict::ALLOWED;
    int64_t mtp_parent = 0, mtp_block = 0;
    switch (GetMainchainMedianTime(parent_anchor_hash, mtp_parent)) {
    case AnchorCheckResult::OK: break;
    default: return EscapeStallTimeVerdict::UNKNOWN;
    }
    switch (GetMainchainMedianTime(block_anchor_hash, mtp_block)) {
    case AnchorCheckResult::OK: break;
    default: return EscapeStallTimeVerdict::UNKNOWN;
    }
    return (mtp_block - mtp_parent >= g_pos_escape_stall_mtp_gap)
        ? EscapeStallTimeVerdict::ALLOWED : EscapeStallTimeVerdict::TOO_SOON;
}

bool MainchainReachable()
{
    int count{0};
    return GetMainchainBlockCount(count);
}

PosReconcileStatus GetPosReconcileStatus()
{
    LOCK(g_anchor_mutex);
    return g_reconcile_status;
}

//! The cache generation to pass to CacheAnchorVerdict, read before asking.
static uint64_t AnchorCacheGeneration() EXCLUSIVE_LOCKS_REQUIRED(!g_anchor_mutex)
{
    LOCK(g_anchor_mutex);
    return g_anchor_cache_generation;
}

//! Record a verdict the daemon gave to a question asked at cache generation
//! `generation`, honouring the cache ceiling. Dropped if the caches were
//! dropped since (g_anchor_cache_generation).
static void CacheAnchorVerdict(uint32_t height, const uint256& hash, AnchorCheckResult res, uint64_t generation)
    EXCLUSIVE_LOCKS_REQUIRED(!g_anchor_mutex)
{
    LOCK(g_anchor_mutex);
    if (generation != g_anchor_cache_generation) return;
    if (res == AnchorCheckResult::OK) {
        if (g_anchor_ok_cache.size() < ANCHOR_OK_CACHE_MAX) {
            g_anchor_ok_cache.emplace(height, hash);
        } else {
            static bool warned = false;
            if (!warned) {
                warned = true;
                LogPrintf("WARNING: the canonical-anchor cache reached its %u-entry ceiling; anchors beyond it are re-checked against the parent chain daemon on every watcher tick, which is slow and noisy for that daemon (see ANCHOR_OK_CACHE_MAX in anchor.cpp)\n",
                          (unsigned)ANCHOR_OK_CACHE_MAX);
            }
        }
    } else if (res == AnchorCheckResult::STALE) {
        // A definitive off-best-chain verdict. NO_CONNECTION is not a verdict
        // and must never be memoized as one; NOT_FOUND is only ever kept
        // briefly (g_anchor_unknown), by the caller that checked it.
        g_anchor_stale_cache.insert({height, hash});
    } else if (res == AnchorCheckResult::HEIGHT_MISMATCH) {
        g_anchor_mismatch_cache.insert({height, hash});
    }
}

void BoundedAnchorSet::insert(const Anchor& anchor)
{
    if (m_max == 0 || m_entries.count(anchor)) return;
    while (m_entries.size() >= m_max && !m_order.empty()) {
        m_entries.erase(m_order.begin()->second);
        m_order.erase(m_order.begin());
    }
    const uint64_t when = m_next++;
    m_entries.emplace(anchor, when);
    m_order.emplace(when, anchor);
}

void BoundedAnchorSet::EraseFrom(const Anchor& first)
{
    for (auto it = m_entries.lower_bound(first); it != m_entries.end();) {
        m_order.erase(it->second);
        it = m_entries.erase(it);
    }
}

void BoundedAnchorSet::clear()
{
    m_entries.clear();
    m_order.clear();
}

void BoundedAnchorSet::assign(const std::set<Anchor>& anchors)
{
    clear();
    for (const Anchor& anchor : anchors) insert(anchor);
}

std::set<BoundedAnchorSet::Anchor> BoundedAnchorSet::Anchors() const
{
    std::set<Anchor> out;
    for (const auto& e : m_entries) out.insert(e.first);
    return out;
}

size_t CacheAnchorVerdictForTesting(uint32_t height, const uint256& hash, AnchorCheckResult res)
{
    CacheAnchorVerdict(height, hash, res, AnchorCacheGeneration());
    LOCK(g_anchor_mutex);
    return g_anchor_stale_cache.size() + g_anchor_mismatch_cache.size();
}

//! What one `getblockheader` reply says about one anchor.
//!
//! Shared by the single-call and batched paths so that the two can never come
//! to different conclusions about the same reply. Pure: it reads a reply and
//! returns a verdict, touching neither the network nor the caches.
AnchorCheckResult InterpretAnchorHeaderReply(const UniValue& reply, uint32_t height)
{
    const UniValue errval = find_value(reply, "error");
    if (!errval.isNull()) {
        // Only "block not found" says anything about the block. Every other
        // error -- RPC_IN_WARMUP while the daemon restarts, a full work
        // queue, a misconfigured call -- is the daemon failing to answer, and
        // must not be read (or remembered) as a verdict that the block is off
        // its chain: that turned a bitcoind restart into the node rejecting,
        // and the watcher tearing down, its own valid history.
        const UniValue code = errval.isObject() ? find_value(errval.get_obj(), "code") : UniValue();
        return code.isNum() && code.get_int() == RPC_INVALID_ADDRESS_OR_KEY ? AnchorCheckResult::NOT_FOUND
                                                                           : AnchorCheckResult::NO_CONNECTION;
    }
    const UniValue result = find_value(reply, "result");
    if (!result.isObject()) return AnchorCheckResult::NO_CONNECTION;
    const UniValue confirmations = find_value(result.get_obj(), "confirmations");
    if (!confirmations.isNum()) return AnchorCheckResult::NO_CONNECTION;
    // A block's height never changes, on the daemon's active chain or off it,
    // so a claimed height the daemon contradicts is a verdict whatever the
    // block's standing: read before "off the active chain", which is no
    // verdict yet and sends the caller to ask where the daemon stands.
    const UniValue blockheight = find_value(result.get_obj(), "height");
    if (blockheight.isNum() && blockheight.get_int64() != (int64_t)height) return AnchorCheckResult::HEIGHT_MISMATCH;
    // confirmations == -1 means the block is not on the daemon's active chain:
    // off its best chain, or above its active tip (ClassifyOffActiveAnchor).
    if (confirmations.get_int64() < 1) return AnchorCheckResult::STALE;
    if (!blockheight.isNum()) return AnchorCheckResult::HEIGHT_MISMATCH;
    return AnchorCheckResult::OK;
}

AnchorCheckResult ClassifyOffActiveAnchor(const UniValue& header, int64_t active_height, const uint256& active_tip,
                                          const std::optional<arith_uint256>& active_work,
                                          const std::function<std::optional<uint256>(const uint256&)>& parent_of)
{
    if (active_height < 0 || active_tip.IsNull() || !header.isObject()) return AnchorCheckResult::NO_CONNECTION;
    // The block's own height, from the daemon: the walk below counts real
    // heights. A claimed height that differs is HEIGHT_MISMATCH before this is
    // asked (InterpretAnchorHeaderReply).
    const UniValue& height = find_value(header.get_obj(), "height");
    if (!height.isNum()) return AnchorCheckResult::NO_CONNECTION;
    const int64_t anchor_height = height.get_int64();
    // The active chain holds another block at the anchor's height.
    if (anchor_height <= active_height) return AnchorCheckResult::STALE;
    // Every descendant of the active tip has more work than the tip, so an
    // anchor with no more cannot be one: its branch left the active chain
    // below the tip (a shorter chain with more work, for one), and the daemon
    // stands on the other side.
    const UniValue& work = find_value(header.get_obj(), "chainwork");
    if (active_work && work.isStr() && IsHex(work.get_str()) &&
        UintToArith256(uint256S(work.get_str())) <= *active_work) {
        return AnchorCheckResult::STALE;
    }
    // Above the active tip, with more work: the daemon is either still
    // fetching the anchor's own branch or has a more-work branch it has not
    // made active. The anchor's ancestor at the active height tells them apart.
    if (anchor_height - active_height > ANCHOR_BEHIND_WALK_MAX) return AnchorCheckResult::NO_CONNECTION;
    const UniValue& prev = find_value(header.get_obj(), "previousblockhash");
    if (!prev.isStr() || prev.get_str().size() != 64 || !IsHex(prev.get_str())) return AnchorCheckResult::NO_CONNECTION;
    uint256 cursor = uint256S(prev.get_str());
    for (int64_t h = anchor_height - 1; h > active_height; --h) {
        const std::optional<uint256> parent = parent_of(cursor);
        if (!parent || parent->IsNull()) return AnchorCheckResult::NO_CONNECTION;
        cursor = *parent;
    }
    return cursor == active_tip ? AnchorCheckResult::NO_CONNECTION : AnchorCheckResult::STALE;
}

bool ParseMainchainChainTips(const UniValue& result, MainchainChainTips& out)
{
    if (!result.isArray()) return false;
    MainchainChainTips tips;
    for (size_t i = 0; i < result.size(); ++i) {
        const UniValue& tip = result[i];
        if (!tip.isObject()) return false;
        const UniValue& hash = find_value(tip, "hash");
        const UniValue& height = find_value(tip, "height");
        const UniValue& branchlen = find_value(tip, "branchlen");
        const UniValue& status = find_value(tip, "status");
        if (!hash.isStr() || !IsHex(hash.get_str()) || hash.get_str().size() != 64) return false;
        if (!height.isNum() || !branchlen.isNum() || !status.isStr()) return false;
        if (height.get_int64() < 0 || branchlen.get_int64() < 0 || branchlen.get_int64() > height.get_int64()) return false;
        MainchainChainTip& entry = tips[uint256S(hash.get_str())];
        entry.height = height.get_int();
        entry.branchlen = branchlen.get_int();
        entry.status = status.get_str();
    }
    out = std::move(tips);
    return true;
}

ChangedBranches ClassifyChangedBranches(const MainchainChainTips& previous, const MainchainChainTips& current,
                                        const std::optional<arith_uint256>& old_tip_work,
                                        const std::function<std::optional<arith_uint256>(const uint256&)>& work_of)
{
    ChangedBranches out;
    const auto lower = [](std::optional<int>& to, int fork) { if (!to || fork < *to) to = fork; };
    for (const auto& [hash, tip] : current) {
        // The active tip is the watcher's own concern: its move from the last
        // tip is classified by MainchainUnchangedHeight.
        if (tip.status == "active") continue;
        const int fork = tip.height - tip.branchlen;
        const auto was = previous.find(hash);
        const bool changed = was == previous.end() || was->second.status != tip.status;
        if (tip.status == "headers-only" || tip.status == "valid-headers") {
            // Never connected. Its branch can have been the daemon's best
            // chain since the older reading only through a connected part
            // that outworked the old tip, so only a tip with more work than
            // the old tip is evidence, and it is evidence new or not.
            // With nothing above the fork but itself (branchlen 1), nothing of
            // the branch was ever connected: no evidence, whatever its work.
            const std::optional<arith_uint256> work = old_tip_work && tip.branchlen >= 2 ? work_of(hash) : std::nullopt;
            if (tip.branchlen >= 2 && (!old_tip_work || !work || *work > *old_tip_work)) {
                lower(out.recheck_above, fork);
                lower(out.moved_below, fork);
            } else if (changed) {
                lower(out.recheck_above, fork);
            }
        } else if (changed && tip.status == "invalid") {
            // Failed, perhaps without ever being connected: a block with
            // valid proof of work and a bad body is marked failed when it
            // arrives. If the daemon stood on the branch and it then failed,
            // the failed tip carries at least the old tip's work in its
            // connected part, plus its own: only more work than the old tip
            // is evidence.
            // A failed block alone above the fork was never connected either.
            lower(out.recheck_above, fork);
            if (tip.branchlen >= 2) {
                const std::optional<arith_uint256> work = old_tip_work ? work_of(hash) : std::nullopt;
                if (!old_tip_work || !work || *work > *old_tip_work) lower(out.moved_below, fork);
            }
        } else if (changed) {
            // "valid-fork": connected once. Any other status is read the
            // same way.
            lower(out.recheck_above, fork);
            lower(out.moved_below, fork);
        }
    }
    return out;
}

namespace {
//! How a reading of the daemon's branch tips ended.
enum class ChainTipsRead {
    OK,
    FAILED,   //!< no answer, or not a list of tips
    TOO_MANY, //!< more tips, or a longer reply, than the watcher reads
};

//! The most tips the watcher reads (-anchortipsmax): what one tick may cost,
//! whatever the daemon's index holds. A longer list is a failed reading.
int64_t AnchorTipsMax()
{
    return std::max<int64_t>(1, gArgs.GetIntArg("-anchortipsmax", DEFAULT_ANCHOR_TIPS_MAX));
}

//! The wait before a move's reading of the tips is compared once more
//! (-anchortipssettle), in milliseconds.
int64_t AnchorTipsSettleMs()
{
    return std::max<int64_t>(1, gArgs.GetIntArg("-anchortipssettle", DEFAULT_ANCHOR_TIPS_SETTLE)) * 1000;
}

//! The daemon's branch tips (getchaintips), read with the reply bounded by
//! AnchorTipsMax before it is parsed: about 135 bytes a tip, allowed 256.
ChainTipsRead GetMainchainChainTips(MainchainChainTips& out)
{
    const int64_t max_tips = AnchorTipsMax();
    try {
        const UniValue reply = CallMainChainRPC("getchaintips", UniValue(UniValue::VARR),
                                                (size_t)max_tips * 256 + 4096);
        if (!find_value(reply, "error").isNull()) return ChainTipsRead::FAILED;
        const UniValue& result = find_value(reply, "result");
        if (result.isArray() && (int64_t)result.size() > max_tips) return ChainTipsRead::TOO_MANY;
        return ParseMainchainChainTips(result, out) ? ChainTipsRead::OK : ChainTipsRead::FAILED;
    } catch (const MainchainReplyTooLarge&) {
        return ChainTipsRead::TOO_MANY;
    } catch (const std::exception& e) {
        LogPrint(BCLog::NET, "Could not reach mainchain daemon for getchaintips: %s\n", e.what());
        return ChainTipsRead::FAILED;
    }
}
} // namespace

//! A parent-chain block's parent: from g_anchor_parent_cache, or with
//! `ask_daemon` from the daemon (and then cached). Nullopt when neither has it.
static std::optional<uint256> MainchainParentOf(const uint256& hash, bool ask_daemon) EXCLUSIVE_LOCKS_REQUIRED(!g_anchor_mutex)
{
    {
        LOCK(g_anchor_mutex);
        auto it = g_anchor_parent_cache.find(hash);
        if (it != g_anchor_parent_cache.end()) return it->second;
    }
    if (!ask_daemon) return std::nullopt;
    MainchainHeaderInfo info;
    if (!GetMainchainHeaderInfo(hash, info) || info.prev.IsNull()) return std::nullopt;
    LOCK(g_anchor_mutex);
    if (g_anchor_parent_cache.size() >= ANCHOR_PARENT_CACHE_MAX) g_anchor_parent_cache.clear();
    g_anchor_parent_cache.emplace(hash, info.prev);
    return info.prev;
}

//! The daemon's active chain from a getblockchaininfo reply: its height, tip
//! and (when given) chainwork. False when the reply does not give them.
static bool ParseMainchainActiveTip(const UniValue& reply, int64_t& height, uint256& tip,
                                    std::optional<arith_uint256>& work)
{
    height = -1;
    tip.SetNull();
    work.reset();
    if (!find_value(reply, "error").isNull()) return false;
    const UniValue& result = find_value(reply, "result");
    if (!result.isObject()) return false;
    const UniValue& blocks = find_value(result.get_obj(), "blocks");
    const UniValue& best = find_value(result.get_obj(), "bestblockhash");
    if (!blocks.isNum() || !best.isStr() || best.get_str().size() != 64 || !IsHex(best.get_str())) return false;
    const UniValue& chainwork = find_value(result.get_obj(), "chainwork");
    if (chainwork.isStr() && IsHex(chainwork.get_str())) work = UintToArith256(uint256S(chainwork.get_str()));
    height = blocks.get_int64();
    tip = uint256S(best.get_str());
    return true;
}

void PrefetchAnchorVerdicts(const std::vector<std::pair<uint32_t, uint256>>& refs)
{
    // Ask the parent daemon about many anchors per round trip instead of one.
    //
    // Nothing about WHAT is verified changes here, which is the point: every
    // anchor is still asked about, from ground truth, on every tick, to any
    // depth. Only the number of TCP connections it takes to ask changes -- from
    // one per anchor to one per few hundred. On a cold cache over a long chain
    // that is the difference between minutes and seconds.
    //
    // Best-effort throughout. Anything that goes wrong here leaves the caches
    // exactly as they were and the per-anchor path below re-asks the daemon the
    // old way, so a batching failure costs speed and never correctness.
    constexpr size_t BATCH = 256;

    std::vector<std::pair<uint32_t, uint256>> want;
    {
        LOCK(g_anchor_mutex);
        for (const auto& r : refs) {
            if (g_anchor_ok_cache.count(r) || g_anchor_stale_cache.count(r) || g_anchor_mismatch_cache.count(r)) continue;
            want.push_back(r);
        }
    }
    if (want.size() < 2) return;   // one question does not need a batch
    const uint64_t generation = AnchorCacheGeneration();

    size_t done = 0;
    for (size_t i = 0; i < want.size(); i += BATCH) {
        if (ShutdownRequested()) return;
        const size_t n = std::min(BATCH, want.size() - i);
        std::vector<UniValue> params_list;
        params_list.reserve(n);
        for (size_t k = 0; k < n; ++k) {
            UniValue p(UniValue::VARR);
            p.push_back(want[i + k].second.GetHex());
            params_list.push_back(p);
        }
        try {
            const std::vector<UniValue> replies = CallMainChainRPCBatch("getblockheader", params_list);
            for (size_t k = 0; k < n; ++k) {
                const AnchorCheckResult res = InterpretAnchorHeaderReply(replies[k], want[i + k].first);
                // Off the daemon's active chain is no verdict until it is known
                // how far the daemon has got (ClassifyOffActiveAnchor), which
                // this batch does not ask: the per-anchor check does.
                if (res == AnchorCheckResult::STALE) continue;
                CacheAnchorVerdict(want[i + k].first, want[i + k].second, res, generation);
            }
            done += n;
        } catch (const std::exception& e) {
            LogPrintf("WARNING: batched anchor check failed after %u of %u (%s); falling back to one call per anchor\n",
                      (unsigned)done, (unsigned)want.size(), e.what());
            return;
        }
    }
    LogPrintf("Anchor watcher: fetched %u anchor verdicts in %u request(s)\n",
              (unsigned)done, (unsigned)((done + BATCH - 1) / BATCH));
}

void SetMainchainMoveListener(std::function<void(int)> listener)
{
    LOCK(g_anchor_mutex);
    g_mainchain_move_listener = std::move(listener);
}

AnchorCheckResult CheckMainchainAnchor(uint32_t height, const uint256& hash)
{
    uint64_t generation;
    {
        LOCK(g_anchor_mutex);
        generation = g_anchor_cache_generation;
        if (g_anchor_ok_cache.count({height, hash})) return AnchorCheckResult::OK;
        // Negative cache: a definitively-off-best-chain anchor stays off until a
        // parent reorganization forking below it puts it back on the best chain,
        // and the watcher's next tick after such a reorganization drops this
        // entry (DropAnchorCachesAbove), whether it saw the reorganization in
        // the daemon's tip or in its branches. So the entry is served without an
        // RPC, and is at most one tick behind the daemon.
        if (g_anchor_stale_cache.count({height, hash})) return AnchorCheckResult::STALE;
        // A height the daemon contradicted never becomes right.
        if (g_anchor_mismatch_cache.count({height, hash})) return AnchorCheckResult::HEIGHT_MISMATCH;
        auto unknown = g_anchor_unknown.find({height, hash});
        if (unknown != g_anchor_unknown.end()) {
            if (GetTime() - unknown->second < ANCHOR_UNKNOWN_TTL_SECONDS) return AnchorCheckResult::NOT_FOUND;
            g_anchor_unknown.erase(unknown);
        }
    }
    try {
        UniValue params(UniValue::VARR);
        params.push_back(hash.GetHex());
        const UniValue reply = CallMainChainRPC("getblockheader", params);
        AnchorCheckResult res = InterpretAnchorHeaderReply(reply, height);
        if (res == AnchorCheckResult::STALE) {
            // Off the daemon's active chain, which is also what a daemon says
            // of every block above its active tip while it fetches the blocks
            // its headers run ahead of. That is no verdict: read where the
            // daemon stands before calling the anchor replaced.
            //
            // Where it stands is read first and the header asked for again
            // after, so the header judged is never older than the active
            // chain it is judged against (as the batched checks ask, in one
            // request). A daemon catching up connects blocks between any two
            // calls: judged the other way round, an anchor it connected in
            // between was off an active chain that already reached its height,
            // STALE for a block the daemon holds, and the node would drop its
            // own valid chain.
            int64_t active_height;
            uint256 active_tip;
            std::optional<arith_uint256> active_work;
            if (!ParseMainchainActiveTip(CallMainChainRPC("getblockchaininfo", UniValue(UniValue::VARR)),
                                         active_height, active_tip, active_work)) {
                return AnchorCheckResult::NO_CONNECTION;
            }
            const UniValue fresh = CallMainChainRPC("getblockheader", params);
            res = InterpretAnchorHeaderReply(fresh, height);
            if (res == AnchorCheckResult::STALE) {
                res = ClassifyOffActiveAnchor(find_value(fresh, "result"), active_height, active_tip, active_work,
                                              [](const uint256& h) { return MainchainParentOf(h, /*ask_daemon=*/true); });
                if (res == AnchorCheckResult::NO_CONNECTION) {
                    LogPrint(BCLog::NET, "Anchor %s (height %u) is above the parent chain daemon's active tip (height %d) and not shown off its branch; no verdict yet\n",
                             hash.ToString(), height, active_height);
                    return res;
                }
            }
        }
        if (res == AnchorCheckResult::NOT_FOUND) {
            // A daemon that has not synced to this height yet does not know
            // the block because it has not got there: indeterminate, not a
            // verdict (the watcher would otherwise invalidate our valid chain
            // against a lagging or freshly started daemon).
            if (!MainchainSyncedTo(height)) return AnchorCheckResult::NO_CONNECTION;
            LOCK(g_anchor_mutex);
            if (generation != g_anchor_cache_generation) return res; // asked before a drop
            if (g_anchor_unknown.size() >= ANCHOR_UNKNOWN_MAX) g_anchor_unknown.clear();
            g_anchor_unknown[{height, hash}] = GetTime();
            return res;
        }
        if (res != AnchorCheckResult::OK) {
            // Memoize a DEFINITIVE off-best-chain verdict so the every-tick
            // recovery loop does not re-ask about the same orphaned anchor for
            // as long as the parent chain leaves it orphaned.
            CacheAnchorVerdict(height, hash, res, generation);
            return res;
        }
        CacheAnchorVerdict(height, hash, AnchorCheckResult::OK, generation);
        return AnchorCheckResult::OK;
    } catch (const CConnectionFailed&) {
        LogPrintf("WARNING: lost connection to mainchain daemon while checking anchor %s\n", hash.ToString());
        NoteMainchainUnreachable();
        return AnchorCheckResult::NO_CONNECTION;
    } catch (const std::exception& e) {
        LogPrintf("WARNING: error checking anchor %s against mainchain daemon: %s\n", hash.ToString(), e.what());
        NoteMainchainUnreachable();
        return AnchorCheckResult::NO_CONNECTION;
    }
}

//! Until when (GetTimeMillis) CheckMainchainAnchorsFresh answers nothing
//! without asking: the daemon gave no whole reply by its last deadline.
static std::atomic<int64_t> g_fresh_silent_until_ms{0};

std::vector<AnchorCheckResult> CheckMainchainAnchorsFresh(const std::vector<std::pair<uint32_t, uint256>>& anchors,
                                                          int64_t deadline_ms)
{
    std::vector<AnchorCheckResult> out(anchors.size(), AnchorCheckResult::NO_CONNECTION);
    // Each anchor asked once: the slot of its first mention.
    std::map<std::pair<uint32_t, uint256>, size_t> ask;
    uint64_t generation;
    {
        LOCK(g_anchor_mutex);
        generation = g_anchor_cache_generation;
        for (size_t i = 0; i < anchors.size(); ++i) {
            if (g_anchor_ok_cache.count(anchors[i])) {
                out[i] = AnchorCheckResult::OK;
            } else {
                ask.emplace(anchors[i], ask.size());
            }
        }
    }
    if (ask.empty()) return out;
    const int64_t start = GetTimeMillis();
    if (start < g_fresh_silent_until_ms.load()) return out;
    std::vector<std::pair<std::string, UniValue>> calls;
    calls.emplace_back("getblockchaininfo", UniValue(UniValue::VARR));
    calls.resize(1 + ask.size());
    for (const auto& [anchor, slot] : ask) {
        UniValue params(UniValue::VARR);
        params.push_back(anchor.second.GetHex());
        calls[1 + slot] = {"getblockheader", params};
    }
    std::vector<UniValue> replies;
    try {
        replies = CallMainChainRPCCalls(calls, deadline_ms);
    } catch (const std::exception& e) {
        g_fresh_silent_until_ms = GetTimeMillis() + deadline_ms;
        LogPrintf("WARNING: the parent chain daemon gave no verdict on %u anchor(s) within %d ms (%s); undecided\n",
                  (unsigned)ask.size(), (int)deadline_ms, e.what());
        return out;
    }
    // Where the daemon's active chain stands, read in the same reply: whether
    // "off the active chain" says anything (ClassifyOffActiveAnchor). The
    // walk it may need reads only parent links already cached: this call
    // asks the daemon nothing more, and an anchor it cannot place is
    // undecided, never released.
    int64_t active_height;
    uint256 active_tip;
    std::optional<arith_uint256> active_work;
    ParseMainchainActiveTip(replies[0], active_height, active_tip, active_work);
    // The daemon's sync, read in the same reply: whether "not found" says
    // anything (MainchainSyncedTo, from this answer rather than a snapshot).
    int synced_blocks = -1;
    {
        const UniValue result = find_value(replies[0], "result");
        if (find_value(replies[0], "error").isNull() && result.isObject()) {
            const UniValue ibd = find_value(result.get_obj(), "initialblockdownload");
            const UniValue count = find_value(result.get_obj(), "blocks");
            if (ibd.isBool() && !ibd.get_bool() && count.isNum()) synced_blocks = count.get_int();
        }
    }
    std::map<std::pair<uint32_t, uint256>, AnchorCheckResult> answer;
    for (const auto& [anchor, slot] : ask) {
        AnchorCheckResult res = InterpretAnchorHeaderReply(replies[1 + slot], anchor.first);
        if (res == AnchorCheckResult::STALE) {
            res = ClassifyOffActiveAnchor(find_value(replies[1 + slot], "result"), active_height, active_tip, active_work,
                                          [](const uint256& h) { return MainchainParentOf(h, /*ask_daemon=*/false); });
        }
        if (res == AnchorCheckResult::NOT_FOUND && (synced_blocks < 0 || (int64_t)anchor.first > synced_blocks)) {
            // Unknown to a daemon still syncing, or one whose best chain has
            // not reached that height: it may be a Bitcoin block the daemon
            // has not received yet, so no verdict.
            res = AnchorCheckResult::NO_CONNECTION;
        }
        if (res == AnchorCheckResult::OK || res == AnchorCheckResult::STALE || res == AnchorCheckResult::HEIGHT_MISMATCH) {
            CacheAnchorVerdict(anchor.first, anchor.second, res, generation);
        }
        answer[anchor] = res;
    }
    for (size_t i = 0; i < anchors.size(); ++i) {
        if (out[i] == AnchorCheckResult::OK) continue;
        out[i] = answer[anchors[i]];
    }
    return out;
}

static bool IsHexHash64(const UniValue& v)
{
    if (!v.isStr()) return false;
    const std::string& s = v.get_str();
    return s.size() == 64 && IsHex(s);
}

static int64_t SteadyAnchorMillis()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

static std::function<std::vector<AnchorStanding>(const std::vector<std::pair<uint32_t, uint256>>&)>
    g_anchor_standing_judge_for_testing GUARDED_BY(g_anchor_mutex);

void SetAnchorStandingJudgeForTesting(
    std::function<std::vector<AnchorStanding>(const std::vector<std::pair<uint32_t, uint256>>&)> judge)
{
    LOCK(g_anchor_mutex);
    g_anchor_standing_judge_for_testing = std::move(judge);
}

AnchorStanding InterpretAnchorStandingReply(const UniValue& reply, uint32_t height, const uint256& hash, int synced_blocks)
{
    const UniValue errval = find_value(reply, "error");
    if (!errval.isNull()) {
        const UniValue code = errval.isObject() ? find_value(errval.get_obj(), "code") : UniValue();
        if (code.isNum() && code.get_int() == RPC_INVALID_ADDRESS_OR_KEY) {
            return (synced_blocks >= 0 && (int64_t)height <= synced_blocks)
                       ? AnchorStanding::Stale
                       : AnchorStanding::Unknown;
        }
        return AnchorStanding::Unknown;
    }
    const UniValue result = find_value(reply, "result");
    if (!result.isObject()) return AnchorStanding::Unknown;
    const UniValue rh = find_value(result.get_obj(), "hash");
    const UniValue rheight = find_value(result.get_obj(), "height");
    const UniValue confirmations = find_value(result.get_obj(), "confirmations");
    if (!IsHexHash64(rh) || uint256S(rh.get_str()) != hash) return AnchorStanding::Unknown;
    if (!rheight.isNum() || rheight.get_int64() != (int64_t)height) return AnchorStanding::Unknown;
    if (!confirmations.isNum()) return AnchorStanding::Unknown;
    return confirmations.get_int64() < 1 ? AnchorStanding::Stale : AnchorStanding::Standing;
}

std::vector<AnchorStanding> CheckMainchainAnchorsStandingFresh(const std::vector<std::pair<uint32_t, uint256>>& anchors,
                                                               int64_t deadline_ms)
{
    std::function<std::vector<AnchorStanding>(const std::vector<std::pair<uint32_t, uint256>>&)> test_judge;
    {
        LOCK(g_anchor_mutex);
        test_judge = g_anchor_standing_judge_for_testing;
    }
    if (test_judge) return test_judge(anchors);

    std::vector<AnchorStanding> out(anchors.size(), AnchorStanding::Unknown);
    if (anchors.empty() || deadline_ms <= 0) return out;
    std::vector<std::pair<std::string, UniValue>> calls;
    calls.reserve(1 + anchors.size());
    calls.emplace_back("getblockchaininfo", UniValue(UniValue::VARR));
    for (const auto& [height, hash] : anchors) {
        UniValue params(UniValue::VARR);
        params.push_back(hash.GetHex());
        calls.emplace_back("getblockheader", std::move(params));
    }
    bool any_stale = false;
    try {
        const std::vector<UniValue> replies = CallMainChainRPCCalls(calls, deadline_ms);
        if (replies.size() != 1 + anchors.size()) return out;
        int synced_blocks = -1;
        {
            const UniValue info = find_value(replies[0], "result");
            if (find_value(replies[0], "error").isNull() && info.isObject()) {
                const UniValue ibd = find_value(info.get_obj(), "initialblockdownload");
                const UniValue count = find_value(info.get_obj(), "blocks");
                if (ibd.isBool() && !ibd.get_bool() && count.isNum()) synced_blocks = count.get_int();
            }
        }
        // Where the daemon's active chain stands, from the same reply: a block
        // off its active chain is replaced only if it is not merely above the
        // active tip on the tip's own branch (ClassifyOffActiveAnchor, on the
        // parent links already cached: this asks the daemon nothing more).
        int64_t active_height;
        uint256 active_tip;
        std::optional<arith_uint256> active_work;
        ParseMainchainActiveTip(replies[0], active_height, active_tip, active_work);
        for (size_t i = 0; i < anchors.size(); ++i) {
            out[i] = InterpretAnchorStandingReply(replies[1 + i], anchors[i].first, anchors[i].second, synced_blocks);
            if (out[i] == AnchorStanding::Stale && find_value(replies[1 + i], "error").isNull() &&
                ClassifyOffActiveAnchor(find_value(replies[1 + i], "result"), active_height, active_tip, active_work,
                                        [](const uint256& h) { return MainchainParentOf(h, /*ask_daemon=*/false); }) !=
                    AnchorCheckResult::STALE) {
                out[i] = AnchorStanding::Unknown;
            }
            if (out[i] == AnchorStanding::Stale) any_stale = true;
        }
    } catch (const std::exception&) {
        return out;
    }
    if (any_stale) g_anchor_watch_wake = true;
    return out;
}

static bool VerifyRawParentHeader(const UniValue& reply, const uint256& expected_hash,
                                  bool allow_elements_standin, uint256& prev_hash_out)
{
    if (!find_value(reply, "error").isNull()) return false;
    const UniValue res = find_value(reply, "result");
    if (!res.isStr()) return false;
    const std::string& hex = res.get_str();
    if (hex.size() == 160) {
        if (!IsHex(hex)) return false;
        const std::vector<unsigned char> raw = ParseHex(hex);
        if (raw.size() != 80 || Hash(raw) != expected_hash) return false;
        prev_hash_out = uint256(raw.data() + 4, 32);
        return true;
    }
    if (!allow_elements_standin || hex.size() < 156 || (hex.size() % 2) != 0 || !IsHex(hex)) {
        return false;
    }
    // Custom-chain functional tests stand in an Elements-mode daemon for
    // bitcoind (see g_parent_blocks_are_bitcoin below): verify its serialized
    // header's double-SHA256 preimage against `expected_hash` and extract
    // `hashPrevBlock` from bytes [4..36] of that verified preimage.
    const std::vector<unsigned char> raw = ParseHex(hex);
    if (raw.size() < 78) return false;
    // Unsigned Elements stand-in daemon (-con_signed_blocks=0 with block_height
    // in header: 76-byte prefix + 4-byte nBits + 4-byte nNonce = 84 bytes).
    if (raw.size() == 84 && Hash(raw) == expected_hash) {
        prev_hash_out = uint256(raw.data() + 4, 32);
        return true;
    }
    try {
        const bool is_dyna = (raw[3] & 0x80) != 0;
        CDataStream ss(Span<const uint8_t>(raw.data() + 76, raw.size() - 76), SER_NETWORK, PROTOCOL_VERSION);
        size_t hashed_len = 0;
        if (is_dyna) {
            DynaFedParams dyna;
            ss >> dyna;
            hashed_len = raw.size() - ss.size();
            std::vector<std::vector<unsigned char>> witness_stack;
            ss >> witness_stack;
        } else {
            CScript challenge, solution;
            ss >> *(CScriptBase*)(&challenge);
            hashed_len = raw.size() - ss.size();
            ss >> *(CScriptBase*)(&solution);
        }
        if (!ss.empty()) return false;
        if (Hash(Span<const unsigned char>(raw.data(), hashed_len)) != expected_hash) return false;
        prev_hash_out = uint256(raw.data() + 4, 32);
        return true;
    } catch (const std::exception&) {
        return false;
    }
}

std::optional<uint256> GetMainchainAncestorHash(uint32_t height, const uint256& hash, uint32_t ancestor_height, int64_t deadline_ms)
{
    if (hash.IsNull() || ancestor_height > height) return std::nullopt;
    if (ancestor_height == height) return hash;
    // What was walked, per starting block. Ancestry never changes, so nothing
    // cryptographically verified here can go stale; a long walk finishes over
    // several calls.
    static Mutex s_mutex;
    static std::map<uint256, std::map<uint32_t, uint256>> s_walks GUARDED_BY(s_mutex);
    uint32_t at = height;
    uint256 cursor = hash;
    {
        LOCK(s_mutex);
        const auto walk = s_walks.find(hash);
        if (walk != s_walks.end()) {
            const auto known = walk->second.lower_bound(ancestor_height);
            if (known != walk->second.end()) {
                if (known->first == ancestor_height) return known->second;
                at = known->first;
                cursor = known->second;
            }
        }
    }
    const bool allow_elements_standin =
        Params().NetworkIDString() != CBaseChainParams::SEQUENTIA &&
        Params().NetworkIDString() != CBaseChainParams::TESTNET;
    const int64_t deadline = SteadyAnchorMillis() + deadline_ms;
    const auto remember = [&](uint32_t h, const uint256& b) {
        LOCK(s_mutex);
        if (s_walks.size() > 16 && !s_walks.count(hash)) s_walks.clear();
        s_walks[hash][h] = b;
    };
    constexpr uint32_t BATCH = 256;
    bool try_best_chain = true;
    while (at > ancestor_height) {
        int64_t left = deadline - SteadyAnchorMillis();
        if (left <= 0) return std::nullopt;

        // Content-addressed batched read while `cursor` may lie on the daemon's
        // active chain: fetch `[chunk_low .. at]` via `getblockhash` and then
        // raw `getblockheader(..., false)`, walking backward from `cursor`
        // (`at`) down to `chunk_low`, hashing every 80-byte header with
        // double-SHA256, and extracting `previousblockhash` from bytes [4..36].
        // Nothing is accepted on tip coincidence or unhashed JSON fields, and
        // nothing from an incomplete or mismatched batch is ever cached.
        if (try_best_chain && at - ancestor_height > 1) {
            const uint32_t chunk_low = (at - ancestor_height > BATCH) ? (at - BATCH) : ancestor_height;
            const size_t count = static_cast<size_t>(at - chunk_low) + 1;
            std::vector<std::pair<std::string, UniValue>> hash_calls;
            hash_calls.reserve(count);
            for (size_t k = 0; k < count; ++k) {
                UniValue p(UniValue::VARR);
                p.push_back((int64_t)(chunk_low + static_cast<uint32_t>(k)));
                hash_calls.emplace_back("getblockhash", std::move(p));
            }
            bool batch_verified = false;
            std::vector<uint256> hashes(count);
            try {
                const std::vector<UniValue> hash_replies = CallMainChainRPCCalls(hash_calls, left);
                bool hashes_ok = (hash_replies.size() == count);
                for (size_t k = 0; hashes_ok && k < count; ++k) {
                    const UniValue res = find_value(hash_replies[k], "result");
                    if (!find_value(hash_replies[k], "error").isNull() || !IsHexHash64(res)) {
                        hashes_ok = false;
                        break;
                    }
                    hashes[k] = uint256S(res.get_str());
                }
                if (hashes_ok && hashes.back() == cursor) {
                    left = deadline - SteadyAnchorMillis();
                    if (left <= 0) return std::nullopt;
                    std::vector<std::pair<std::string, UniValue>> hdr_calls;
                    hdr_calls.reserve(count);
                    for (size_t k = 0; k < count; ++k) {
                        UniValue p(UniValue::VARR);
                        p.push_back(hashes[k].GetHex());
                        p.push_back(false);
                        hdr_calls.emplace_back("getblockheader", std::move(p));
                    }
                    const std::vector<UniValue> hdr_replies = CallMainChainRPCCalls(hdr_calls, left);
                    bool links_ok = (hdr_replies.size() == count);
                    for (size_t step = 0; links_ok && step < count; ++step) {
                        const size_t k = count - 1 - step;
                        uint256 prev_hash;
                        if (!VerifyRawParentHeader(hdr_replies[k], hashes[k], allow_elements_standin, prev_hash)) {
                            links_ok = false;
                            break;
                        }
                        if (k > 0 && prev_hash != hashes[k - 1]) {
                            links_ok = false;
                            break;
                        }
                        if (k == 0 && chunk_low == 0 && !prev_hash.IsNull()) {
                            links_ok = false;
                            break;
                        }
                    }
                    batch_verified = links_ok;
                }
            } catch (const std::exception&) {
                // Fall through to the single-header parent step if budget remains.
            }
            if (batch_verified) {
                {
                    LOCK(s_mutex);
                    if (s_walks.size() > 16 && !s_walks.count(hash)) s_walks.clear();
                    auto& w = s_walks[hash];
                    for (size_t k = 0; k < count; ++k) {
                        const uint32_t h = chunk_low + static_cast<uint32_t>(k);
                        if (h < height) w[h] = hashes[k];
                    }
                }
                at = chunk_low;
                cursor = hashes[0];
                continue;
            }
            try_best_chain = false;
            left = deadline - SteadyAnchorMillis();
            if (left <= 0) return std::nullopt;
        }

        // Single-header parent walk: verifies `cursor`'s raw serialized header
        // and follows bytes [4..36] (`previousblockhash`) one block at a time,
        // then also fetches and cryptographically verifies the final header at
        // `ancestor_height` before caching or returning it.
        UniValue header_params(UniValue::VARR);
        header_params.push_back(cursor.GetHex());
        header_params.push_back(false);
        uint256 previous;
        try {
            if (at - 1 > ancestor_height) {
                UniValue hash_params(UniValue::VARR);
                hash_params.push_back((int64_t)(at - 1));
                const std::vector<UniValue> replies = CallMainChainRPCCalls(
                    {{"getblockheader", std::move(header_params)}, {"getblockhash", std::move(hash_params)}},
                    left);
                if (replies.size() != 2 ||
                    !VerifyRawParentHeader(replies[0], cursor, allow_elements_standin, previous)) {
                    return std::nullopt;
                }
                if (at < height) remember(at, cursor);
                if (find_value(replies[1], "error").isNull()) {
                    const UniValue best_prev = find_value(replies[1], "result");
                    if (IsHexHash64(best_prev) && uint256S(best_prev.get_str()) == previous) {
                        try_best_chain = true;
                    }
                }
            } else {
                const std::vector<UniValue> replies = CallMainChainRPCCalls(
                    {{"getblockheader", std::move(header_params)}}, left);
                if (replies.size() != 1 ||
                    !VerifyRawParentHeader(replies[0], cursor, allow_elements_standin, previous)) {
                    return std::nullopt;
                }
                if (at < height) remember(at, cursor);
                left = deadline - SteadyAnchorMillis();
                if (left <= 0) return std::nullopt;
                UniValue final_params(UniValue::VARR);
                final_params.push_back(previous.GetHex());
                final_params.push_back(false);
                const std::vector<UniValue> final_replies = CallMainChainRPCCalls(
                    {{"getblockheader", std::move(final_params)}}, left);
                uint256 final_prev;
                if (final_replies.size() != 1 ||
                    !VerifyRawParentHeader(final_replies[0], previous, allow_elements_standin, final_prev)) {
                    return std::nullopt;
                }
                if (ancestor_height == 0 && !final_prev.IsNull()) return std::nullopt;
            }
        } catch (const std::exception&) {
            return std::nullopt;
        }
        --at;
        cursor = previous;
        if (at == ancestor_height) remember(at, cursor);
    }
    return cursor;
}

int AnchorUncontestedHeight(int active_tip_height, int window,
                            const std::vector<std::pair<int, int>>& competing_branches,
                            int committed_height)
{
    const int w = std::max(0, window);
    int uncontested = active_tip_height;
    for (const auto& [tip_height, branchlen] : competing_branches) {
        if (branchlen <= 0) continue;                    // shares the active chain: not a fork
        if (tip_height + w < active_tip_height) continue; // further than the window behind: losing the race
        const int fork_point = tip_height - branchlen;    // last block still shared with the active chain
        if (fork_point < committed_height) continue;      // already anchored past this fork: nothing left to avoid
        if (fork_point < uncontested) uncontested = fork_point;
    }
    return uncontested;
}

std::atomic<bool> g_anchor_watch_wake{false};

static thread_local bool g_anchor_at_best_tip{false};

AnchorAtBestTipScope::AnchorAtBestTipScope(bool at_tip) : m_previous(g_anchor_at_best_tip)
{
    g_anchor_at_best_tip = g_anchor_at_best_tip || at_tip;
}

AnchorAtBestTipScope::~AnchorAtBestTipScope() { g_anchor_at_best_tip = m_previous; }

bool GetAnchorForNewBlock(uint32_t prev_anchor_height, const uint256& prev_anchor_hash,
                          uint32_t& anchor_height, uint256& anchor_hash, bool* parent_anchor_replaced)
{
    if (parent_anchor_replaced) *parent_anchor_replaced = false;
    const bool at_best_tip = g_anchor_at_best_tip;
    const int min_conf = at_best_tip ? 1 : std::max<int64_t>(1, gArgs.GetIntArg("-anchorminconf", DEFAULT_ANCHOR_MIN_CONF));
    int count = 0;
    // Set when the daemon answered but the target it yielded is not above this
    // block's parent anchor, so monotonicity forbids moving onto it. The
    // fallback below reports that case separately from an unreachable daemon:
    // only the second is a fault, and calling the first one by its name is what
    // stops an operator hunting an RPC problem that is not there.
    bool target_held = false;
    int held_target = 0;
    if (GetMainchainBlockCount(count)) {
        // The daemon's block at the parent's anchor height, read once: whether
        // this chain is committed to the active branch (below), and whether the
        // parent's anchor was replaced. A daemon that is behind has no block
        // there, and an unreachable one gives no answer: neither counts.
        uint256 active_at_prev;
        const bool have_prev = !prev_anchor_hash.IsNull() && count >= 0 && (uint32_t)count >= prev_anchor_height &&
                               GetMainchainBlockHashAt(prev_anchor_height, active_at_prev);
        if (have_prev && active_at_prev != prev_anchor_hash && g_validate_anchor && parent_anchor_replaced &&
            gArgs.GetBoolArg("-anchorstaleparentcheck", true)) {
            LogPrintf("Anchor: the parent block's anchor %s (height %d) is no longer on the parent chain's best chain (%s is there now); not building on it, and waking the anchor watcher\n",
                      prev_anchor_hash.ToString(), prev_anchor_height, active_at_prev.ToString());
            *parent_anchor_replaced = true;
            g_anchor_watch_wake = true;
            return false;
        }
        int target = count - (min_conf - 1);
        // Fix A (producer-side anti-contested-anchor policy): do not advance the
        // anchor onto a parent-chain height a competing branch is currently
        // contesting. Back the target down to the last block common to all live
        // rival branches, so a new Sequentia block anchors to Bitcoin ground
        // every current contender agrees on and needs no Sequentia reorg when the
        // parent fork resolves. Only ever LOWERS the target (never past the
        // previous anchor, enforced below), so it cannot break anchor
        // monotonicity; with no live fork the uncontested height equals the tip
        // and the target is unchanged (full anchor freshness). If getchaintips is
        // unavailable we keep the plain -anchorminconf target.
        //
        // The back-off only helps while the parent block's anchor is still on
        // ground a rival shares. Once that anchor sits above a rival's fork
        // point, this chain is already committed to the active branch: if the
        // rival wins, the parent block is unwound anyway, so holding the new
        // block's anchor back avoids nothing. It only freezes the anchor, and
        // with it the escaping-stall relaxation, which needs the anchor to
        // advance. Such rivals are therefore ignored, and the producer follows
        // the branch it is committed to for as long as that branch is the
        // parent chain's best chain: the parent anchor must still be the
        // daemon's block at its height, otherwise every rival counts as before.
        if (!at_best_tip && gArgs.GetBoolArg("-anchoravoidcontested", DEFAULT_ANCHOR_AVOID_CONTESTED)) {
            int committed = -1;
            if (have_prev && active_at_prev == prev_anchor_hash) {
                committed = (int)prev_anchor_height;
            }
            int uncontested = -1;
            if (GetMainchainUncontestedHeight(count, uncontested, committed) && uncontested >= 0 && uncontested < target) {
                LogPrintf("Anchor: parent chain height %d is contested; backing the new block's anchor down to the last uncontested height %d\n",
                          target, uncontested);
                target = uncontested;
            }
        }
        if (target >= 0 && (uint32_t)target >= prev_anchor_height) {
            uint256 hash;
            if (GetMainchainBlockHashAt(target, hash)) {
                anchor_height = (uint32_t)target;
                anchor_hash = hash;
                return true;
            }
        } else {
            target_held = true;
            held_target = target;
        }
    }
    // No fresh anchor: fall back to the previous block's anchor, which is
    // monotone by construction and already validated. Two different conditions
    // arrive here. A held target is the anti-contested policy doing its job
    // while a parent fork is live, and it clears itself once the rival branches
    // leave the contest window; an unreachable daemon is a fault to act on.
    if (!prev_anchor_hash.IsNull()) {
        if (target_held) {
            LogPrintf("Anchor: keeping this block's parent anchor %s (height %d); the uncontested target %d is not above it, so the anchor holds until the parent chain settles\n",
                      prev_anchor_hash.ToString(), prev_anchor_height, held_target);
        } else {
            LogPrintf("WARNING: could not query mainchain daemon for a new anchor; reusing previous anchor %s (height %d)\n",
                      prev_anchor_hash.ToString(), prev_anchor_height);
        }
        anchor_height = prev_anchor_height;
        anchor_hash = prev_anchor_hash;
        return true;
    }
    return false;
}

void SeedAnchorInvalidated(const std::vector<uint256>& block_hashes)
{
    if (block_hashes.empty()) return;
    LOCK(g_anchor_mutex);
    for (const uint256& h : block_hashes) g_anchor_invalidated.insert(h);
    LogPrintf("Anchor: seeded %u previously-invalidated block(s) from the block index for reorg-of-reorg recovery\n",
              (unsigned)block_hashes.size());
}

std::vector<uint256> GetAnchorRecoverySet()
{
    LOCK(g_anchor_mutex);
    return {g_anchor_invalidated.begin(), g_anchor_invalidated.end()};
}

void SetAnchorRecoveryStateForTesting(const std::set<uint256>& invalidated,
                                      const std::set<std::pair<uint32_t, uint256>>& stale)
{
    LOCK(g_anchor_mutex);
    g_anchor_invalidated = invalidated;
    g_anchor_stale_cache.assign(stale);
}

bool CacheAnchorOkForTesting(uint32_t height, const uint256& hash, const std::function<void()>& meanwhile)
{
    const uint64_t generation = AnchorCacheGeneration();
    meanwhile();
    CacheAnchorVerdict(height, hash, AnchorCheckResult::OK, generation);
    LOCK(g_anchor_mutex);
    return g_anchor_ok_cache.erase({height, hash}) > 0;
}

void DropAnchorCachesForTesting(int unchanged_height)
{
    LOCK(g_anchor_mutex);
    DropAnchorCachesAbove(unchanged_height);
}

std::optional<uint256> AnchorCertifiedSiblingPending(ChainstateManager& chainman,
                                                     const uint256& tip_hash, int child_height)
{
    if (!g_con_pos || !g_con_bitcoin_anchor || !g_validate_anchor) return std::nullopt;
    AssertLockNotHeld(cs_main);
    AssertLockNotHeld(g_anchor_mutex);
    // Snapshot under g_anchor_mutex WITHOUT cs_main held (this file never nests
    // the two in that order; both sets are tiny). A stale snapshot is benign:
    // worst case one extra short hold, re-evaluated on the producer's next poll.
    std::set<uint256> invalidated;
    std::set<std::pair<uint32_t, uint256>> stale;
    {
        LOCK(g_anchor_mutex);
        if (g_anchor_invalidated.empty()) return std::nullopt;
        invalidated = g_anchor_invalidated;
        stale = g_anchor_stale_cache.Anchors();
    }
    LOCK(cs_main);
    // Roots: recovery-set entries that could still be restored at/below our
    // height. Skip manual/consensus invalidations (failed WITHOUT the
    // watcher's provenance marker: they stay invalid, a rival there is
    // legitimate) and anchors confirmed off the parent's best chain and still
    // off it (a genuine departure: the height is truly vacant and production
    // must proceed). An un-failed root (verdict OK, reconnect still pending)
    // stays a root: the set holds entries until their branch actually
    // reconnects, so the whole un-fail -> reconnect window stays guarded.
    std::vector<const CBlockIndex*> roots;
    for (const uint256& hash : invalidated) {
        const CBlockIndex* p = chainman.m_blockman.LookupBlockIndex(hash);
        if (!p || p->nHeight > child_height) continue;
        const bool failed = p->nStatus & BLOCK_FAILED_MASK;
        if (failed && !(p->nStatus & BLOCK_FAILED_ANCHOR)) continue;
        if (stale.count({p->m_anchor_height, p->m_anchor_hash})) continue;
        roots.push_back(p);
    }
    if (roots.empty()) return std::nullopt;
    // The branch block that would occupy our height: a child of the current
    // tip descending from a root. Matching through the root covers the whole
    // recovery window: while the root awaits its verdict the child IS the
    // root; once the watcher un-fails the branch and ActivateBestChain is
    // reconnecting it block by block, the next branch block is a clean
    // (un-failed) child of the advancing tip and must stay protected until
    // it connects.
    //
    // Whether such a child can exist is decided from the roots alone, at a
    // cost of the set's size rather than the block index's. A child of the tip
    // has the tip as its parent, so for a root below the child's height the
    // child descends from the root exactly when the tip does, and a root AT
    // the child's height can only be the child itself. Anything else has no
    // candidate, and the scan below would find none. That matters because a
    // root can outlive its recovery window: a branch the watcher un-failed
    // that then lost fork choice never reconnects, so it stays in the set
    // until the node restarts, and walking the block index for it would cost
    // every producer poll a full pass under cs_main to learn nothing (on a
    // 200,000-block index, tens of milliseconds while RPC, peers and
    // validation wait for the lock). The scans below therefore run only
    // inside a recovery window, never on the steady-state Step path.
    const CBlockIndex* tip = chainman.m_blockman.LookupBlockIndex(tip_hash);
    if (!tip || tip->nHeight + 1 != child_height) return std::nullopt;
    const bool candidate = std::any_of(roots.begin(), roots.end(), [&](const CBlockIndex* root) {
        return root->nHeight == child_height ? root->pprev == tip
                                             : tip->GetAncestor(root->nHeight) == root;
    });
    if (!candidate) return std::nullopt;
    const CBlockIndex* target = nullptr;
    for (const auto& [hash, p] : chainman.m_blockman.m_block_index) {
        if (p->nHeight != child_height || !p->pprev || p->pprev->GetBlockHash() != tip_hash) continue;
        for (const CBlockIndex* root : roots) {
            if (p->GetAncestor(root->nHeight) == root) { target = p; break; }
        }
        if (target) break;
    }
    if (!target) return std::nullopt;
    // The certification that matters is the strongest at/above the vacant
    // height on the branch: the lowest orphaned block may itself be a
    // sub-quorum escaping-stall block with a quorum-certified DESCENDANT, and
    // that descendant is what recovery must protect (it held finality and may
    // carry e.g. an atomic-swap leg). A branch that is sub-quorum throughout
    // is deliberately not guarded: it never held finality, and the
    // fork-choice comparator arbitrates rivals there. "Carries a quorum" is
    // the answer UpdateTip's immediate-finality pass uses (each block against
    // its own parent's quorum), so "guarded" == "could have been final".
    bool guarded = target->PosCarriesQuorum();
    if (!guarded) {
        for (const auto& [hash, p] : chainman.m_blockman.m_block_index) {
            if (p->nHeight <= child_height || !p->PosCarriesQuorum()) continue;
            if (p->GetAncestor(child_height) == target) { guarded = true; break; }
        }
    }
    if (!guarded) return std::nullopt;
    return target->GetBlockHash();
}

//! Section 3 of the watcher: the PoS finality reconciliation monitor
//! (anchor.h; design doc anchor-reorg-of-reorg-recovery-design.md Change 4b;
//! incident 2026-07-17). Detects the "finality partition" state — the local
//! finalized branch abandoned by the committee while a rival quorum-certified,
//! anchor-settled branch grows — and releases the local finalized point for
//! that rival branch, letting ordinary fork choice adopt it. Runs in the
//! watcher thread: RPC verdicts are gathered outside cs_main, and the local
//! blocks are never invalidated (they were valid; they merely lost — they
//! become valid-but-inactive history).
static void MaybeReconcileFinality(ChainstateManager& chainman)
{
    if (!g_con_pos || !g_pos_reconcile) return;

    auto set_status = [](const char* state, int cert_h, const uint256& cert_hash, int64_t patience_left) {
        LOCK(g_anchor_mutex);
        g_reconcile_status.enabled = true;
        g_reconcile_status.state = state;
        g_reconcile_status.rival_cert_height = cert_h;
        g_reconcile_status.rival_cert_hash = cert_hash;
        g_reconcile_status.patience_remaining = patience_left;
    };
    const auto steady_now = []() {
        return (int64_t)std::chrono::duration_cast<std::chrono::seconds>(
            std::chrono::steady_clock::now().time_since_epoch()).count();
    };

    // First pass after startup: arm the patience clock, so a restarted
    // (possibly already-pinned) node still waits the full patience.
    if (PosGetFinalAdvanceSteadyTime() == 0) {
        PosStampFinalAdvanceNow();
        set_status("inactive", -1, uint256(), 0);
        return;
    }

    int final_height = -1;
    uint256 final_hash;
    int cert_height = -1;
    uint256 cert_hash;
    uint32_t cert_anchor_height = 0;
    uint256 cert_anchor_hash;
    bool inactive = false;
    {
        LOCK(cs_main);
        if (!PosGetImmediateFinalPoint(final_height, final_hash)) {
            inactive = true; // no finality to release
        } else {
            const CBlockIndex* pf = chainman.m_blockman.LookupBlockIndex(final_hash);
            if (!pf || (pf->nStatus & BLOCK_FAILED_MASK) || !chainman.ActiveChain().Contains(pf)) {
                inactive = true; // the Bitcoin valve (sections 1-2) owns this case
            } else {
                // What the best header's branch claims, for the status only:
                // the seat count in a header proves nothing.
                const CBlockIndex* best = pindexBestHeader;
                if (best && best->nHeight > final_height && best->GetAncestor(final_height) != pf) {
                    for (const CBlockIndex* p = best; p && p->nHeight > final_height; p = p->pprev) {
                        if ((p->nStatus & BLOCK_FAILED_MASK) || !p->PosCarriesQuorum()) continue;
                        cert_height = p->nHeight;
                        cert_hash = p->GetBlockHash();
                        break;
                    }
                }
            }
        }
    }
    if (inactive) {
        set_status("inactive", -1, uint256(), 0);
        return;
    }
    const bool claimed = cert_height >= final_height + g_pos_reconcile_min_depth;
    // Condition 4: our branch is provably abandoned — no quorum-certified
    // block has extended it for the whole patience window.
    const int64_t elapsed = steady_now() - PosGetFinalAdvanceSteadyTime();
    if (elapsed < g_pos_reconcile_patience) {
        if (claimed) {
            set_status("tracking", cert_height, cert_hash, g_pos_reconcile_patience - elapsed);
        } else {
            set_status("inactive", -1, uint256(), 0);
        }
        return;
    }
    // Condition 1: a full-quorum certificate at the required depth, verified
    // here with the rules that accept blocks, against the stake state its own
    // parent leaves. The best header is not where to look: a forged branch can
    // be made the best header, or to extend our own block, for as long as a
    // peer likes.
    const PosRivalVerdict verdict = PosVerifyRivalBranches(chainman, final_height, final_hash,
                                                           final_height + g_pos_reconcile_min_depth, POS_RECONCILE_TICK_MS);
    if (!verdict.certified) {
        static std::string s_logged;
        if (!verdict.why.empty() && verdict.why != s_logged) {
            s_logged = verdict.why;
            LogPrintf("PoS finality reconciliation: no verified rival certificate yet: %s\n", verdict.why);
        }
        if (verdict.rival_seen || claimed) {
            set_status("tracking", cert_height, cert_hash, 0);
        } else {
            set_status("inactive", -1, uint256(), 0);
        }
        return;
    }
    {
        LOCK(cs_main);
        cert_height = verdict.certified->nHeight;
        cert_hash = verdict.certified->GetBlockHash();
        cert_anchor_height = verdict.certified->m_anchor_height;
        cert_anchor_hash = verdict.certified->m_anchor_hash;
    }
    // Condition 2, outside cs_main, about the evidence's own anchor (fixed by
    // its hash): anchored on OUR parent best chain, at/below the currently
    // uncontested parent height. Judged on the evidence, the block the release
    // rests on; blocks above it may anchor at contested heights and then answer
    // to ordinary fork choice and the anchor watcher. These answers are read
    // BEFORE the hold that sets the release, and Bitcoin can reorganize in
    // between. The node then leaves its finalized block for the evidence on a
    // stale answer and may end final on a rival block; the anchor watcher's
    // next pass, on this thread once this call returns, drops whatever lost
    // its anchor.
    if (CheckMainchainAnchor(cert_anchor_height, cert_anchor_hash) != AnchorCheckResult::OK) {
        set_status("tracking", cert_height, cert_hash, 0);
        return;
    }
    int btc_height = 0;
    if (!GetMainchainBlockCount(btc_height)) {
        set_status("tracking", cert_height, cert_hash, 0);
        return;
    }
    int uncontested = btc_height;
    if (!GetMainchainUncontestedHeight(btc_height, uncontested)) {
        set_status("tracking", cert_height, cert_hash, 0);
        return;
    }
    if ((int)cert_anchor_height > uncontested) {
        LogPrintf("PoS finality reconciliation: rival certified block %s (height %d) anchors at contested parent height %d (uncontested %d); waiting for the parent chain to settle\n",
                  cert_hash.ToString(), cert_height, cert_anchor_height, uncontested);
        set_status("tracking", cert_height, cert_hash, 0);
        return;
    }
    // Test only (-posreconcilereleasedelayms): widen the gap between the
    // answers above and the release, as a slow daemon would.
    if (g_pos_reconcile_release_delay_ms > 0) UninterruptibleSleep(std::chrono::milliseconds{g_pos_reconcile_release_delay_ms});
    // Every other condition, again, from current state, in the one cs_main hold
    // that sets the release (PosTryReconcileRelease).
    std::string refused;
    if (!WITH_LOCK(cs_main, return PosTryReconcileRelease(chainman, final_hash, verdict, refused))) {
        static std::string s_refused;
        if (refused != s_refused) {
            s_refused = refused;
            LogPrintf("PoS finality reconciliation: not releasing for %s (height %d): %s\n", cert_hash.ToString(), cert_height, refused);
        }
        set_status("tracking", cert_height, cert_hash, 0);
        return;
    }
    // The release must not outlive this call on any exit, an exception
    // included: withdraw it when the scope ends (a no-op once consumed or
    // withdrawn below).
    struct WithdrawOnExit {
        ChainstateManager& m_chainman;
        ~WithdrawOnExit() { WITH_LOCK(cs_main, PosReconcileReleaseUnfinished(m_chainman)); }
    } withdraw_on_exit{chainman};
    LogPrintf("PoS finality reconciliation: local finalized branch (height %d, %s) received no quorum-certified extension for %d s while a rival quorum-certified branch reached height %d (%s) with settled anchors; releasing local finality for the rival branch\n",
              final_height, final_hash.ToString(), (int)elapsed, cert_height, cert_hash.ToString());
    set_status("released", cert_height, cert_hash, 0);
    BlockValidationState state;
    if (!chainman.ActiveChainstate().ActivateBestChain(state)) {
        LogPrintf("WARNING: ActivateBestChain failed after finality reconciliation release: %s\n", state.ToString());
    }
    // The release outlives PosTryReconcileRelease, which set it, but not this
    // call. If the activation did not reach the evidence (a stall, a failure on
    // the way), withdraw it now and let fork choice settle again under the
    // restored gate (PosReconcileReleaseUnfinished says where that can leave
    // the node); the next poll decides afresh.
    if (WITH_LOCK(cs_main, return PosReconcileReleaseUnfinished(chainman))) {
        set_status("tracking", cert_height, cert_hash, 0);
        BlockValidationState back;
        if (!chainman.ActiveChainstate().ActivateBestChain(back)) {
            LogPrintf("WARNING: ActivateBestChain failed after withdrawing a finality reconciliation release: %s\n", back.ToString());
        }
    }
}

//! The verdicts a reconsideration of `pindex` needs: on the anchors of its
//! ancestors off the active chain, its own and its descendants'.
struct BranchVerdicts {
    std::set<std::pair<uint32_t, uint256>> ok;      //!< on Bitcoin's best chain
    std::set<std::pair<uint32_t, uint256>> judged;  //!< answered, OK or not
    bool complete{true};                            //!< false: the daemon stopped answering
};

//! Ask the parent daemon about them, with no lock held (like everywhere in
//! this file). Stops at the first NO_CONNECTION: the rest stay unjudged.
static BranchVerdicts JudgeBranchAnchors(ChainstateManager& chainman, const CBlockIndex* pindex)
{
    std::vector<std::pair<uint32_t, uint256>> refs;
    {
        LOCK(cs_main);
        const CChain& active = chainman.ActiveChain();
        for (const CBlockIndex* a = pindex; a != nullptr && !active.Contains(a); a = a->pprev) {
            if (!a->m_anchor_hash.IsNull()) refs.emplace_back(a->m_anchor_height, a->m_anchor_hash);
        }
        for (const auto& [_, entry] : chainman.m_blockman.m_block_index) {
            if (entry->nHeight > pindex->nHeight && entry->GetAncestor(pindex->nHeight) == pindex &&
                !entry->m_anchor_hash.IsNull()) {
                refs.emplace_back(entry->m_anchor_height, entry->m_anchor_hash);
            }
        }
    }
    std::sort(refs.begin(), refs.end());
    refs.erase(std::unique(refs.begin(), refs.end()), refs.end());
    PrefetchAnchorVerdicts(refs);
    BranchVerdicts v;
    for (const auto& ref : refs) {
        const AnchorCheckResult verdict = CheckMainchainAnchor(ref.first, ref.second);
        if (verdict == AnchorCheckResult::NO_CONNECTION) {
            v.complete = false;
            break;
        }
        v.judged.insert(ref);
        if (verdict == AnchorCheckResult::OK) v.ok.insert(ref);
    }
    return v;
}

//! ReconsiderAnchoredBlock, logging each block it keeps invalid. cs_main held.
static std::vector<uint256> ReconsiderLocked(ChainstateManager& chainman, CBlockIndex* pindex,
                                             const std::function<bool(const CBlockIndex*)>& anchor_ok)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    std::vector<uint256> refailed;
    for (const CBlockIndex* root : chainman.ActiveChainstate().ReconsiderAnchoredBlock(pindex, anchor_ok)) {
        LogPrintf("Anchor watcher: block %s (height %d) stays invalid: its anchor %s (height %d) is still off Bitcoin's best chain\n",
                  root->GetBlockHash().ToString(), root->nHeight, root->m_anchor_hash.ToString(), root->m_anchor_height);
        refailed.push_back(root->GetBlockHash());
    }
    return refailed;
}

//! The blocks kept invalid wait for their own anchors in the recovery set, as
//! any block the watcher invalidated does (the marker persists, so a restart
//! re-seeds them from the block index).
static void AddToRecoverySet(const std::vector<uint256>& hashes) EXCLUSIVE_LOCKS_REQUIRED(!g_anchor_mutex)
{
    if (hashes.empty()) return;
    LOCK(g_anchor_mutex);
    for (const uint256& h : hashes) g_anchor_invalidated.insert(h);
}

void AnchorReconsiderBlock(ChainstateManager& chainman, CBlockIndex* pindex)
{
    const BranchVerdicts v = JudgeBranchAnchors(chainman, pindex);
    std::vector<uint256> refailed;
    {
        LOCK(cs_main);
        // What the watcher itself took off for an anchor reason, among the
        // blocks this clears: with the daemon silent, its anchor may still be
        // orphaned, so it stays off until the watcher can judge it. Collected
        // in the same hold as the clearing.
        std::set<const CBlockIndex*> watcher_failed;
        for (const CBlockIndex* a = pindex; a != nullptr && !chainman.ActiveChain().Contains(a); a = a->pprev) {
            if (a->nStatus & BLOCK_FAILED_ANCHOR) watcher_failed.insert(a);
        }
        for (const auto& [_, entry] : chainman.m_blockman.m_block_index) {
            if ((entry->nStatus & BLOCK_FAILED_ANCHOR) && entry->nHeight > pindex->nHeight &&
                entry->GetAncestor(pindex->nHeight) == pindex) {
                watcher_failed.insert(entry);
            }
        }
        const auto anchor_ok = [&v, &watcher_failed](const CBlockIndex* b) {
            if (b->m_anchor_hash.IsNull()) return true;
            const std::pair<uint32_t, uint256> ref{b->m_anchor_height, b->m_anchor_hash};
            if (v.judged.count(ref)) return v.ok.count(ref) > 0;
            return watcher_failed.count(b) == 0;
        };
        refailed = ReconsiderLocked(chainman, pindex, anchor_ok);
    }
    AddToRecoverySet(refailed);
}

void AnchorWatchTask(ChainstateManager& chainman)
{
    if (!g_con_bitcoin_anchor || !g_validate_anchor) return;
    // Nothing worth starting on the way down; see the phase-2 verdict loop for
    // why abandoning a tick costs nothing.
    if (ShutdownRequested()) return;
    // The checkpoints and scan position saved by the previous run, before the
    // first tick derives a finality floor from them.
    static std::once_flag checkpoints_loaded;
    std::call_once(checkpoints_loaded, LoadPosCheckpointState);

    // Whether the previous tick failed to reach the daemon: an answer now may
    // make a block left aside meanwhile verifiable even with the tip unchanged.
    static bool s_daemon_was_unreachable{false};
    uint256 best;
    // When this poll's query is sent: its answer is a reading made after that
    // moment, never before it (§8's fresh answer, KR188 H6).
    const int64_t asked_ms = GetTimeMillis();
    if (!GetMainchainBestBlockHash(best)) {
        // Preserve the last observed hash for reorg detection, but withdraw
        // validation even if Bitcoin later returns at exactly that hash.
        LOCK(g_anchor_mutex);
        if (!s_daemon_was_unreachable) {
            g_last_btc_tip_height = -1;
            g_last_btc_tip_height_hash.SetNull();
            DropAnchorCachesAbove(-1);
        }
        s_daemon_was_unreachable = true;
        g_mainchain_failed_since_refetch = true;
        return;
    }
    const bool answered_again = std::exchange(s_daemon_was_unreachable, false);
    uint256 old_tip;
    bool tip_changed;
    {
        LOCK(g_anchor_mutex);
        old_tip = g_last_mainchain_tip;
        tip_changed = best != old_tip;
    }
    // Why the tip alone is not enough. A cached verdict says what the daemon's
    // best chain held at the moment it answered. Comparing the last tip with
    // this one tells what changed between those two readings, and nothing
    // about a branch the daemon moved onto and back from in between: a tip
    // that left and came back reads as a plain extension, and a verdict taken
    // while the daemon stood on the other branch (that a block anchored on the
    // returning tip is off the best chain, or that one anchored on the
    // replacing branch is on it) would survive the tick for good.
    //
    // The daemon keeps a record of every branch in its block index, and
    // getchaintips lists each branch tip with its height, its distance from
    // the active chain (branchlen) and the status of its last block. It is read
    // on the ticks where the tip moved, with no lock held (this file never
    // calls the parent daemon while holding g_anchor_mutex or cs_main), and
    // compared with the list read before. Under the consensus rules, a return
    // from a branch moves the tip: leaving the old tip took a branch with more
    // work, and leaving that branch takes more work again, which the old tip
    // does not have. A branch the daemon stood on between the two readings
    // then shows in one of three ways (ClassifyChangedBranches): a tip that is
    // new, or whose status changed, that says it was connected ("valid-fork");
    // one that says it failed ("invalid") and has more work than the old tip,
    // since the daemon switches only to more work and a block with valid
    // proof of work and a bad body is marked failed without ever being
    // connected; or, when the daemon holds the branch's last block only as a
    // header or has not connected it ("headers-only", "valid-headers"), a tip
    // with more work than the old tip, new or not, since the part of it that
    // was active had to outwork the old tip. A branch the daemon may have
    // stood on drops the verdicts above its fork point (height - branchlen)
    // and tells the move listener that Bitcoin moved off something. Any other
    // new tip, such as a header-only fork with less work than the old tip,
    // only drops the verdicts above its fork point, so that they are asked
    // again: nobody's best chain can have been there.
    //
    // A proxy that caches the daemon's replies can answer a move's reading
    // with a list from before a branch it hides. So each move is compared
    // once more, exactly as it was (its own list before, and the work of the
    // tip it moved from), with a reading begun more than -anchortipssettle
    // after the move's reading ended, longer than such a proxy keeps a reply:
    // one call more per Bitcoin block. A later move keeps its own record and
    // takes nothing from an earlier one's.
    //
    // The cost is bounded. A reading takes at most -anchortipsmax tips, the
    // reply bounded as it is read; a longer list counts as no list. Chainwork
    // is kept only for the tips listed. And it takes a valid header at about
    // the tip's difficulty to put a tip in the daemon's index: Bitcoin Core
    // stores a header fork only if its chain has nearly the tip's work (within
    // 144 blocks of it, GetAntiDoSWorkThreshold in its net_processing.cpp).
    // Each new tip costs this node one re-check of the anchors above its fork,
    // once, plus one header read for its chainwork when that is needed.
    //
    // What this cannot see: a round trip that leaves the tip where it was.
    // The daemon's operator can make one, with invalidateblock and
    // reconsiderblock, or preciousblock. Under the consensus rules there is one
    // such path, and it cannot be observed: on its way to a branch, the daemon
    // connects a block with no more work than the old tip, the next block
    // fails, and it returns to the old tip, all within one hold of its
    // cs_main, which every answer it gives also takes. And between two ticks
    // where the tip moves, a verdict taken on a branch the daemon then left is
    // used until the next such tick, which drops it.
    static MainchainChainTips s_chain_tips;
    static bool s_have_chain_tips{false};
    static bool s_chain_tips_refused{false};
    //! Chainwork of tips never connected: fixed per hash, so asked once each.
    static std::map<uint256, arith_uint256> s_tip_work;

    //! Verdicts above this height are dropped this tick; nullopt drops none.
    std::optional<int> keep_up_to;
    //! The lowest height above which Bitcoin is known to have replaced a block
    //! since the last such tick: a tip move that is not an extension, or a
    //! branch the daemon may have stood on. nullopt when there is no evidence.
    std::optional<int> moved_below;
    //! A move whose reading of the tips a caching proxy may have answered from
    //! before it: the list that move compared against, the chainwork of the
    //! tip it moved from (the old-tip work belonging to that list), and when a
    //! reading must be newer than any cached reply of the move's (the
    //! completion of the move's reading plus -anchortipssettle, on the steady
    //! clock). Oldest first. Each is compared once more, against a reading
    //! begun after that time, exactly as the move was: a later move adds its
    //! own and takes nothing from it. Only what the move's own reading did not
    //! show is compared again: the rest was judged then, against the same pair.
    struct PendingSettle {
        MainchainChainTips baseline;
        std::optional<arith_uint256> work;
        MainchainChainTips seen;
        int64_t due_ms;
    };
    static std::deque<PendingSettle> s_pending;
    static bool s_tips_too_many{false};
    const auto steady_ms = [] {
        return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
    };
    const int64_t tick_start_steady_ms = steady_ms();

    // One reading of the daemon's tips. False, with every verdict to be
    // dropped and nothing kept to compare with, when it gives none: a daemon
    // that cannot show its branches cannot show one it stood on since the last
    // reading, so nothing it said before this tick can be kept; every verdict
    // is asked again, at every tick where the tip moves, for as long as it
    // lasts, which is why it is said once, loudly. The next list it gives
    // starts afresh: what happened while it gave none is unknown.
    const auto read_tips = [&](MainchainChainTips& out, int64_t& started_ms) -> bool {
        started_ms = steady_ms();
        const ChainTipsRead read = GetMainchainChainTips(out);
        if (read != ChainTipsRead::OK) {
            if (read == ChainTipsRead::TOO_MANY) {
                if (!std::exchange(s_tips_too_many, true)) {
                    LogPrintf("WARNING: the parent chain daemon's branch tips exceed what this node reads in one tick (-anchortipsmax=%d: that many tips, and a reply of %d bytes); until they fit, every anchor verdict is asked again whenever its tip moves (one call per distinct anchor on the chain)\n",
                              (int)AnchorTipsMax(), (int)(AnchorTipsMax() * 256 + 4096));
                }
            } else if (!std::exchange(s_chain_tips_refused, true)) {
                LogPrintf("WARNING: the parent chain daemon does not answer getchaintips, so this node cannot see a Bitcoin branch it moved onto and back from between two anchor watcher ticks; until it does, every anchor verdict is asked again whenever its tip moves (one call per distinct anchor on the chain), which is heavy for that daemon\n");
            }
            keep_up_to = -1;
            s_have_chain_tips = false;
            s_pending.clear();
            return false;
        }
        if (std::exchange(s_chain_tips_refused, false) | std::exchange(s_tips_too_many, false)) {
            LogPrintf("Anchor: the parent chain daemon gives its branch tips again; anchor verdicts are kept across ticks again\n");
        }
        // Chainwork is kept only for tips still listed: bounded by the list.
        for (auto it = s_tip_work.begin(); it != s_tip_work.end();) {
            it = out.count(it->first) ? std::next(it) : s_tip_work.erase(it);
        }
        return true;
    };

    // Compare a reading with a list read before, `base_work` being the
    // chainwork of the tip the daemon moved from when that list was taken,
    // and record what it shows in keep_up_to and moved_below.
    const auto compare = [&](const MainchainChainTips& baseline, const MainchainChainTips& chain_tips,
                             const std::optional<arith_uint256>& base_work) {
        // The chainwork the comparison needs (tips never connected, and
        // invalid ones), in one round trip for those not asked before; a
        // daemon that refuses batches gets one call each, from work_of.
        std::vector<uint256> unknown;
        for (const auto& [hash, tip] : chain_tips) {
            if (s_tip_work.count(hash) || tip.branchlen < 2) continue;
            if (tip.status == "headers-only" || tip.status == "valid-headers" || tip.status == "invalid") {
                unknown.push_back(hash);
            }
        }
        if (base_work && unknown.size() >= 2) {
            std::vector<UniValue> params_list;
            for (const uint256& hash : unknown) {
                UniValue params(UniValue::VARR);
                params.push_back(hash.GetHex());
                params_list.push_back(params);
            }
            try {
                const std::vector<UniValue> replies = CallMainChainRPCBatch("getblockheader", params_list);
                for (size_t i = 0; i < unknown.size(); ++i) {
                    const UniValue& result = find_value(replies[i], "result");
                    if (!find_value(replies[i], "error").isNull() || !result.isObject()) continue;
                    const UniValue& work = find_value(result.get_obj(), "chainwork");
                    if (work.isStr() && IsHex(work.get_str())) s_tip_work.emplace(unknown[i], UintToArith256(uint256S(work.get_str())));
                }
            } catch (const std::exception&) {
                // Asked one at a time by work_of.
            }
        }
        const auto work_of = [](const uint256& hash) -> std::optional<arith_uint256> {
            const auto it = s_tip_work.find(hash);
            if (it != s_tip_work.end()) return it->second;
            MainchainHeaderInfo info;
            if (!GetMainchainHeaderInfo(hash, info) || !info.chainwork) return std::nullopt;
            s_tip_work.emplace(hash, *info.chainwork);
            return info.chainwork;
        };
        const ChangedBranches changed = ClassifyChangedBranches(baseline, chain_tips, base_work, work_of);
        if (changed.moved_below) {
            LogPrint(BCLog::VALIDATION, "Anchor: the parent chain daemon may have stood on a branch forking at height %d since its tips were read before; anchor verdicts above it are re-checked and the signing record is told\n",
                     *changed.moved_below);
            if (!moved_below || *changed.moved_below < *moved_below) moved_below = changed.moved_below;
        }
        if (changed.recheck_above && (!keep_up_to || *changed.recheck_above < *keep_up_to)) {
            if (!changed.moved_below || *changed.moved_below != *changed.recheck_above) {
                LogPrint(BCLog::VALIDATION, "Anchor: the parent chain daemon has a branch forking at height %d that is new since its tips were read before; anchor verdicts above it are re-checked\n",
                         *changed.recheck_above);
            }
            keep_up_to = changed.recheck_above;
        }
    };

    //! This tick's reading of the tips, if it made one, and when it began.
    MainchainChainTips reading;
    bool have_reading = false;
    int64_t reading_started_ms = 0;
    bool extension = false;

    if (tip_changed) {
        // The parent chain moved, so some anchor verdicts may be stale: anchors
        // confirmed canonical may have been reorganized away, and orphaned ones
        // may be canonical again. Which ones, though, depends entirely on HOW
        // the parent moved, and the two cases are not remotely alike:
        //
        //   - a plain extension (the parent appended blocks; the overwhelming
        //     majority of moves, since Bitcoin produces a block every ~10
        //     minutes and never reorganizes most of them) changes nothing about
        //     the chain below the old tip, so every verdict already held is
        //     still correct and NOTHING needs re-checking;
        //   - a reorganization invalidates only what sits above the fork point.
        //
        // Discarding both caches wholesale on every move treated the first case
        // as if it were the second, and made every distinct anchor on the chain
        // cost a fresh RPC on the next tick — a per-parent-block cost growing
        // linearly with the age of the chain, on a walk that deliberately has no
        // depth floor. MainchainUnchangedHeight tells the two apart for one RPC
        // and keeps the verdicts the move provably cannot have touched; see
        // there for why that is sound, and note it drops re-verification only —
        // section 2 below still descends to height 1 every tick.
        std::optional<arith_uint256> old_tip_work;
        keep_up_to = MainchainUnchangedHeight(old_tip, &extension, &old_tip_work);
        if (!extension) moved_below = keep_up_to;

        if (read_tips(reading, reading_started_ms)) {
            have_reading = true;
            if (!s_have_chain_tips) {
                // No list to compare with: the first one since start, or since
                // the daemon last failed to give one. Nothing is kept.
                keep_up_to = -1;
            } else {
                compare(s_chain_tips, reading, old_tip_work);
                // A caching proxy may have answered this reading from before
                // the move: compare once more, later, against the same pair.
                if (s_pending.size() >= ANCHOR_TIPS_PENDING_MAX) {
                    // Moves faster than the settle time for long: what they
                    // may hide cannot all be kept apart, so nothing is kept.
                    keep_up_to = -1;
                    s_pending.clear();
                } else {
                    s_pending.push_back({s_chain_tips, old_tip_work, reading, steady_ms() + AnchorTipsSettleMs()});
                }
            }
            s_chain_tips = reading;
            s_have_chain_tips = true;
        }
    }
    // The moves whose settle time has passed are compared once more, each
    // against its own list and old-tip work, with a reading begun after that
    // time: this tick's own, or one made for them.
    if (!s_pending.empty() && s_pending.front().due_ms < tick_start_steady_ms) {
        bool settle_only = false;
        if (!have_reading || reading_started_ms <= s_pending.front().due_ms) {
            if (read_tips(reading, reading_started_ms)) {
                have_reading = true;
                settle_only = !tip_changed;
            }
        }
        while (have_reading && !s_pending.empty() && s_pending.front().due_ms < reading_started_ms) {
            const PendingSettle& due = s_pending.front();
            MainchainChainTips unseen;
            for (const auto& [hash, tip] : reading) {
                const auto was = due.seen.find(hash);
                if (was == due.seen.end() || was->second.status != tip.status) unseen.emplace(hash, tip);
            }
            compare(due.baseline, unseen, due.work);
            s_pending.pop_front();
        }
        // A reading newer than every move's cache is the better list to
        // compare the next move with.
        if (settle_only && s_pending.empty()) s_chain_tips = reading;
    }
    if (keep_up_to) {
        std::function<void(int)> listener;
        {
            LOCK(g_anchor_mutex);
            // MainchainUnchangedHeight confirms the old tip is still on the
            // best chain. A new branch or an uncertain reading can invalidate
            // earlier verdicts even when that tip remains standing.
            const bool continuous = extension && !moved_below &&
                g_last_btc_tip_height >= 0 && *keep_up_to >= g_last_btc_tip_height;
            g_last_mainchain_tip = best;
            DropAnchorCachesAbove(*keep_up_to, continuous);
            listener = g_mainchain_move_listener;
        }
        // Only evidence that Bitcoin moved off something voids an escape: a
        // plain extension replaced nothing this watcher has seen, even an
        // anchor newer than its last poll, and a branch merely observed is a
        // reason to ask again and nothing more.
        if (listener && moved_below) listener(*moved_below);
    }
    if (tip_changed || answered_again) {
        // The daemon moved, or answers again: the next check of its sync must
        // ask it rather than trust a snapshot saying it is behind or unreachable.
        WITH_LOCK(g_anchor_mutex, g_mainchain_sync_checked = 0);
    }
    // The daemon answered a query sent at asked_ms, and g_last_mainchain_tip is
    // that answer's tip.
    {
        LOCK(g_anchor_mutex);
        g_last_mainchain_answer_ms = asked_ms;
        g_last_mainchain_arrived_ms = GetTimeMillis();
    }
    RefetchDeferredBlocks(best);

    int observed_tip_height = -1;
    if (have_reading) {
        const auto active_it = reading.find(best);
        if (active_it != reading.end() && active_it->second.height >= 0) {
            observed_tip_height = active_it->second.height;
            LOCK(g_anchor_mutex);
            g_last_btc_tip_height = observed_tip_height;
            g_last_btc_tip_height_hash = best;
        }
    }

    // PoS checkpoints (paper §11): scan new parent blocks for committed
    // Sequentia checkpoints when the parent moves (or retry an incomplete scan
    // on subsequent quiet ticks with bounded backoff, tracked independently of
    // g_last_btc_tip_height_hash), and re-evaluate finality/conflicts on *every*
    // tick — our own chain may have changed even when the parent has not.
    if (g_con_pos) {
        const int64_t now_ms = GetTime<std::chrono::milliseconds>().count();
        bool need_scan = false;
        int last_height = -1;
        {
            LOCK(g_anchor_mutex);
            if (g_last_btc_tip_height_hash == best) {
                last_height = g_last_btc_tip_height;
            }
            const bool scan_incomplete = (g_last_checkpoint_scan_tip != best) || (last_height < 0);
            if (tip_changed) {
                need_scan = true;
            } else if (scan_incomplete) {
                need_scan = (g_checkpoint_scan_retry_tip != best) ||
                            (g_checkpoint_scan_next_retry_ms <= 0) ||
                            (now_ms >= g_checkpoint_scan_next_retry_ms) ||
                            (now_ms + 1000 < g_checkpoint_scan_next_retry_ms - 60000);
            }
        }
        if (need_scan) {
            ScanNewMainchainBlocks(chainman, best);
        } else if (last_height >= 0) {
            UpdatePosFinality(chainman, last_height);
        }
    }
    if (observed_tip_height < 0) {
        LOCK(g_anchor_mutex);
        if (g_last_btc_tip_height_hash == best) {
            observed_tip_height = g_last_btc_tip_height;
        }
    }
    if (observed_tip_height >= 0) {
        BtcPayEarlyNoteMainchainTip(chainman, observed_tip_height, best, tip_changed ? old_tip : best, !tip_changed || extension);
    } else if (tip_changed) {
        BtcPayEarlyNoteUnclassifiedTipMove(old_tip, extension);
    }
    // 1) Reconsider blocks we invalidated earlier whose anchors are canonical
    //    again (the parent chain reorganized back — a reorg-of-reorg, common on
    //    testnet4). This runs whenever the recovery set is non-empty, NOT only on
    //    tip_changed: gating on tip_changed missed (a) a coalesced/missed parent
    //    flap where the parent went off then back within one poll so the tip
    //    looks unchanged, and (b) a restart, where the set is re-seeded from the
    //    persisted block index (SeedAnchorInvalidated, called by LoadBlockIndex)
    //    but the very first post-restart tick may or may not register as a tip
    //    change. The set holds only directly-invalidated blocks awaiting restore,
    //    so it is small and an empty set skips the work entirely. Reconsidering
    //    only ever CLEARS a block whose anchor returns OK on a live parent-chain
    //    check, so this never un-finalizes anything the canonical Bitcoin chain
    //    does not back; section 2 below re-derives bad-ness from ground truth
    //    every tick, so a block reconsidered just before its anchor re-orphans is
    //    re-invalidated on the next tick.
    {
        std::set<uint256> invalidated;
        {
            LOCK(g_anchor_mutex);
            invalidated = g_anchor_invalidated;
        }
        bool any_reconsidered = false;
        for (const uint256& hash : invalidated) {
            // Leaving early here is the same as the NO_CONNECTION break below:
            // the set is re-read from ground truth next tick, and anything not
            // reconsidered now is reconsidered then.
            if (ShutdownRequested()) break;
            CBlockIndex* pindex = nullptr;
            uint32_t anchor_height = 0;
            uint256 anchor_hash;
            bool connected = false;
            bool still_failed = false;
            {
                LOCK(cs_main);
                pindex = chainman.m_blockman.LookupBlockIndex(hash);
                if (pindex) {
                    anchor_height = pindex->m_anchor_height;
                    anchor_hash = pindex->m_anchor_hash;
                    connected = chainman.ActiveChain().Contains(pindex);
                    still_failed = pindex->nStatus & (BLOCK_FAILED_MASK | BLOCK_FAILED_ANCHOR);
                }
            }
            if (!pindex) {
                // The block index entry is gone; drop the stale hint. Done outside
                // cs_main so g_anchor_mutex and cs_main are never nested.
                LOCK(g_anchor_mutex);
                g_anchor_invalidated.erase(hash);
                continue;
            }
            if (connected) {
                // Fully recovered: the branch reconnected to the active chain.
                // Only NOW drop the hint — the certified-sibling guard (Change
                // 4a) keys on this set, so dropping it earlier (at reconsider
                // time) would unguard the still-vacant height for the window
                // between un-failing the branch and reconnecting its bodies.
                LOCK(g_anchor_mutex);
                g_anchor_invalidated.erase(hash);
                continue;
            }
            if (!still_failed) {
                // Already un-failed, awaiting reconnect (bodies may still be in
                // flight): nothing to re-check this tick. The entry deliberately
                // stays so the guard keeps holding until the branch connects.
                continue;
            }
            AnchorCheckResult res = CheckMainchainAnchor(anchor_height, anchor_hash);
            if (res == AnchorCheckResult::NO_CONNECTION) {
                // Parent daemon unreachable: cannot judge, retry next tick. Stop
                // rather than hammer a down/overloaded daemon (the documented
                // 'Work queue depth exceeded' stall vector).
                break;
            }
            if (res != AnchorCheckResult::OK) {
                // Still orphaned. The negative cache serves this without an RPC
                // for as long as it stays orphaned, so the every-tick scan stays
                // cheap; the reorganization that would rescue it is also the one
                // that drops the entry.
                continue;
            }
            // Revive only what Bitcoin's anchors allow. ResetBlockFailureFlags
            // clears the marks of every descendant of the block and of every
            // ancestor, whatever their own anchors say: a block above it whose
            // anchor is a later Bitcoin block that is still orphaned would be
            // connected by the activation below and only disconnected again by
            // section 2, after every reader of the chain had seen it there. So
            // judge the anchor of every block the reconsideration touches first
            // (outside cs_main, like every parent-chain call here), and revive
            // the branch only up to the first block whose anchor is not OK.
            const BranchVerdicts verdicts = JudgeBranchAnchors(chainman, pindex);
            // As for the block itself: what cannot be judged now is judged on
            // the next tick, and nothing is revived on a guess.
            if (!verdicts.complete) break;
            const auto anchor_ok = [&verdicts](const CBlockIndex* b) {
                return b->m_anchor_hash.IsNull() || verdicts.ok.count({b->m_anchor_height, b->m_anchor_hash}) > 0;
            };
            std::vector<uint256> refailed;
            {
                LOCK(cs_main);
                // ResetBlockFailureFlags also clears every ancestor's failure
                // marks, as reconsiderblock does. Those are not ours to clear
                // when the failure is not the watcher's: an ancestor an operator
                // invalidated (invalidateblock) or that failed validation stays
                // failed, and so does this branch above it.
                bool foreign_failure = false;
                for (const CBlockIndex* a = pindex->pprev; a != nullptr && !foreign_failure; a = a->pprev) {
                    foreign_failure = (a->nStatus & BLOCK_FAILED_VALID) && !(a->nStatus & BLOCK_FAILED_ANCHOR);
                }
                if (foreign_failure) {
                    LogPrint(BCLog::VALIDATION, "Anchor watcher: not reconsidering %s: an ancestor was invalidated for another reason\n",
                             hash.ToString());
                    continue;
                }
                // An ancestor off the active chain whose anchor is still
                // orphaned: the branch cannot come back yet. It does when that
                // ancestor's anchor does, through the ancestor's own entry.
                const CBlockIndex* stale_below = nullptr;
                for (const CBlockIndex* a = pindex->pprev; a != nullptr && !chainman.ActiveChain().Contains(a); a = a->pprev) {
                    if (!anchor_ok(a)) stale_below = a;
                }
                if (stale_below) {
                    LogPrint(BCLog::VALIDATION, "Anchor watcher: not reconsidering %s yet: the anchor of its ancestor %s is still off Bitcoin's best chain\n",
                             hash.ToString(), stale_below->GetBlockHash().ToString());
                    continue;
                }
                LogPrintf("Anchor %s (height %d) of block %s is canonical again; reconsidering\n",
                          anchor_hash.ToString(), anchor_height, hash.ToString());
                // ReconsiderAnchoredBlock clears the BLOCK_FAILED_ANCHOR marker
                // too, and in the same hold marks failed again the descendants
                // whose own anchor is still orphaned, so no activation, on this
                // thread or any other, ever connects one.
                refailed = ReconsiderLocked(chainman, pindex, anchor_ok);
            }
            AddToRecoverySet(refailed);
            // The hint is NOT erased here: it lives until the branch is seen
            // connected (above), so the certified-sibling guard covers the
            // whole un-fail -> reconnect window.
            any_reconsidered = true;
        }
        if (any_reconsidered) {
            BlockValidationState state;
            if (!chainman.ActiveChainstate().ActivateBestChain(state)) {
                LogPrintf("WARNING: ActivateBestChain failed after anchor reconsideration: %s\n", state.ToString());
            }
            // Raise pindexBestHeader onto the recovered branch (once per batch) so
            // a branch known only as headers re-requests its bodies and reconnects,
            // re-finalizing the original blocks rather than minting fresh on top.
            LOCK(cs_main);
            chainman.ActiveChainstate().RecalculateBestHeader();
        }
    }

    // 2) Walk the active chain down from the tip looking for blocks whose
    //    anchors were reorganized away, and invalidate the LOWEST such block.
    //
    //    Anchor *heights* are monotone along the chain, but anchor *canonicality*
    //    is NOT: a low block can anchor to a Bitcoin block that is later orphaned
    //    while a higher block anchors to a still-canonical Bitcoin block on a
    //    different/newer parent branch (heights stay monotone, e.g. 140803 then
    //    140838). So a canonical tip does NOT imply the blocks below it are
    //    anchored canonically — we must NOT stop the walk at the first OK block.
    //    Doing so left the chain permanently wedged on a stale base: SEQ 1..4
    //    anchored to an orphaned parent block with canonical SEQ 5+ built on top,
    //    where the down-walk saw the canonical tip, broke, and never reached the
    //    stale low blocks. We instead descend to height 1 and track the lowest
    //    block whose anchor is off Bitcoin's best chain, then invalidate it:
    //    InvalidateBlock + ActivateBestChain disconnects it AND every block above
    //    it (including the canonical-anchor blocks built on the stale base), and
    //    the chain rebuilds on the parent's best chain.
    //
    //    This runs on EVERY tick, not only when the parent tip just changed: a
    //    block is invalid iff its anchor is off Bitcoin's best chain (doc 03
    //    §intro, §3), and the active tip could be stale on a tick where the
    //    parent tip did not change since the previous tick (e.g. the parent
    //    reorg was missed/coalesced, the node restarted onto an already-reorged
    //    parent, or a transiently-canonical anchor was cached OK and then went
    //    stale). Gating the walk on tip_changed left such a tip stuck forever.
    //
    //    Cost. Per the invariant the walk must reach ANY depth (doc 03 §intro/§3,
    //    doc 04 §6): there is deliberately NO depth floor and no reorg horizon,
    //    so it examines the whole active chain on every tick and always will.
    //    What it must NOT do is pay the parent chain daemon for that. Two things
    //    keep the price flat as the chain grows:
    //
    //      - runs of blocks sharing one anchor collapse below (~20 blocks per
    //        anchor at a 30-second block against a 10-minute parent), so the
    //        number of verdicts needed per tick is the number of DISTINCT
    //        anchors, not the number of blocks;
    //      - each distinct anchor's verdict is served from g_anchor_ok_cache,
    //        and that cache now survives a parent-chain extension instead of
    //        being emptied by it (see AnchorWatchTask's tip-change handling and
    //        MainchainUnchangedHeight). Only verdicts a parent reorganization
    //        could actually have changed are dropped and re-fetched.
    //
    //    So a steady-state tick costs no parent-chain RPC at all beyond its
    //    getbestblockhash, and a tick on which the parent appended a block
    //    costs one more, besides the tick's getchaintips. What it used to cost
    //    was one RPC per distinct anchor on the whole chain, every time the parent
    //    moved — thousands, growing linearly with the age of the chain, all of
    //    them re-asking about Bitcoin history that had not changed.
    //
    //    Two costs remain linear in chain length and are in-memory only: the
    //    index walk in phase 1 and the set lookups in phase 2. Should a chain
    //    ever grow long enough for those to matter, the way out is a watermark
    //    of "verified below here against a parent prefix that is still intact",
    //    invalidated exactly like the caches — again re-verification skipped,
    //    never verification. A depth floor remains forbidden.
    uint256 lowest_bad;
    while (true) {
        // Top of the loop only. Never between the InvalidateBlock and the
        // ActivateBestChain below: those two are one step, and a shutdown
        // wedged between them would leave a block invalidated with the chain
        // never reactivated onto its replacement.
        if (ShutdownRequested()) return;
        lowest_bad.SetNull();
        // Phase 1: snapshot the (immutable) anchor of each candidate block under
        // cs_main, top-down, down to height 1 — there is NO finality floor on
        // this walk. A block is valid iff its anchor is on Bitcoin's best chain,
        // to ANY depth (doc 03 §intro/§3, doc 04 §6); a checkpoint-finalized
        // block whose anchor was reorged away is just as invalid as any other,
        // and finality is always modulo a Bitcoin reorg. (The checkpoint floor
        // is a defense against SEQ-INTERNAL long-range forks, enforced at
        // accept time in ContextualCheckBlockHeader — it must never keep a block
        // whose Bitcoin anchor is off the best chain.) We do NOT call bitcoind
        // here: the RPC must not run under cs_main, or a slow/hung parent daemon
        // would stall the whole node (block processing, RPC, net) for the RPC
        // timeout.
        struct AnchorRef { uint256 block_hash; uint32_t anchor_height; uint256 anchor_hash; };
        std::vector<AnchorRef> to_check;
        {
            LOCK(cs_main);
            const CBlockIndex* pindex = chainman.ActiveChain().Tip();
            for (; pindex && pindex->nHeight > 0; pindex = pindex->pprev) {
                if (pindex->m_anchor_hash.IsNull()) break; // pre-anchor blocks
                // Collapse each run of blocks sharing one anchor down to the
                // LOWEST block of the run. Anchor heights are monotone along the
                // chain, so blocks with the same anchor are contiguous, and
                // descending means the last one seen in a run is its lowest.
                // Nothing is lost: the verdict is a property of the anchor, not
                // of the block, and the block this walk wants when an anchor is
                // bad is exactly the lowest one carrying it — invalidating that
                // one disconnects it and every block above. This is what keeps
                // the phase-2 verdict loop proportional to the number of
                // distinct anchors (~1 per parent block) rather than to the
                // number of Sequentia blocks (~20 per parent block).
                if (!to_check.empty() &&
                    to_check.back().anchor_height == pindex->m_anchor_height &&
                    to_check.back().anchor_hash == pindex->m_anchor_hash) {
                    to_check.back().block_hash = pindex->GetBlockHash();
                    continue;
                }
                to_check.push_back({pindex->GetBlockHash(), pindex->m_anchor_height, pindex->m_anchor_hash});
            }
        }
        // Phase 2: query bitcoind OUTSIDE cs_main. anchor_height/anchor_hash are
        // fixed per block, so the snapshot stays valid even if the SEQ tip moves
        // meanwhile; InvalidateBlock below re-looks-up by hash and the loop
        // re-evaluates, so the (pre-existing) snapshot→act gap is harmless.
        //
        // to_check is top-down (tip first, height 1 last), one entry per run of
        // blocks sharing an anchor. Descend the WHOLE chain — do NOT break on OK
        // (canonicality is not monotone, see above) — and remember the lowest
        // (deepest) block whose anchor is definitively off Bitcoin's best chain
        // (STALE/NOT_FOUND/HEIGHT_MISMATCH); since we overwrite lowest_bad as we
        // descend, the last bad we record is the lowest one.
        //
        // g_anchor_ok_cache can only ever mark an anchor OK, never bad, so the
        // question is whether it can hide a now-orphaned anchor from this walk.
        // It cannot. For an anchor at parent height h to stop being canonical,
        // the parent's best chain AT height h must change, which is a parent
        // reorganization forking strictly BELOW h — so the height the tick
        // keeps (the tip move's fork point, or the fork point of a daemon
        // branch new since the last tick, whichever is lower) is < h and
        // DropAnchorCachesAbove removes that entry, leaving the walk to re-ask
        // the daemon. When the change cannot be classified at all the whole
        // cache goes. In every case a stale low block reaches this loop as a
        // live RPC.
        //
        // NO_CONNECTION partway is indeterminate, not a verdict, so we stop
        // descending (cannot judge the NO_CONNECTION block or anything below it).
        // Any stale block already recorded sits ABOVE the NO_CONNECTION block
        // (the walk is top-down, so it was found earlier/higher), and invalidating
        // a definitively off-best-chain block is always correct: InvalidateBlock
        // disconnects that block and everything ABOVE it, while the NO_CONNECTION
        // block (below it) stays connected and is simply re-judged next tick. If no
        // stale block was found before the NO_CONNECTION, there is nothing to act
        // on — bail and retry next tick.
        // One round trip per few hundred anchors instead of one per anchor.
        // Purely a transport change: the loop below still asks about every
        // entry, it simply finds most of the answers already in hand.
        {
            std::vector<std::pair<uint32_t, uint256>> refs;
            refs.reserve(to_check.size());
            for (const AnchorRef& ref : to_check) refs.emplace_back(ref.anchor_height, ref.anchor_hash);
            PrefetchAnchorVerdicts(refs);
        }

        for (const AnchorRef& ref : to_check) {
            // Abandon the tick if the node is going down. This loop is the one
            // place the watcher runs for minutes at a time: every verdict it
            // cannot serve from g_anchor_ok_cache is a round trip to the parent
            // daemon, and that cache lives in memory only -- so the FIRST tick
            // after any start asks about every distinct anchor on the whole
            // chain, thousands of them once the chain has any age.
            //
            // Shutdown joins this thread, so with no check here `sequentiad
            // stop` sat holding the datadir lock until the walk finished:
            // five minutes, measured, on a freshly synced 100k-block chain,
            // during which the GUI cannot open the datadir it just closed.
            //
            // Abandoning is safe, and is not even a new behaviour. The tick
            // re-derives every verdict from ground truth each time and carries
            // nothing across the point where it stops -- which is exactly why
            // the next line already abandons the walk on NO_CONNECTION. All that
            // is lost is work the next tick, or the next start, does again.
            if (ShutdownRequested()) return;
            AnchorCheckResult res = CheckMainchainAnchor(ref.anchor_height, ref.anchor_hash);
            if (res == AnchorCheckResult::NO_CONNECTION) break; // cannot judge deeper
            if (res != AnchorCheckResult::OK) lowest_bad = ref.block_hash;
        }
        if (lowest_bad.IsNull()) break; // quiet tick: fall through to section 3

        LogPrintf("Parent chain reorganization detected: invalidating block %s (and descendants) whose anchor is no longer canonical\n",
                  lowest_bad.ToString());
        CBlockIndex* pindex_bad;
        {
            LOCK(cs_main);
            pindex_bad = chainman.m_blockman.LookupBlockIndex(lowest_bad);
            if (!pindex_bad) return;
            // Until the provenance marker below is set, peers still building on
            // the blocks being disconnected are not misbehaving either
            // (ChainstateManager::IsAnchorOrphaned).
            chainman.m_anchor_invalidating = pindex_bad;
        }
        BlockValidationState state;
        if (!chainman.ActiveChainstate().InvalidateBlock(state, pindex_bad)) {
            LogPrintf("WARNING: failed to invalidate block %s after parent chain reorganization: %s\n",
                      lowest_bad.ToString(), state.ToString());
            WITH_LOCK(cs_main, chainman.m_anchor_invalidating = nullptr);
            return;
        }
        {
            // InvalidateBlock stops between blocks when shutdown is requested
            // and still reports success. Then the target is still connected
            // and some of its descendants are failed with no provenance marker,
            // which no restart or later tick would ever reconsider: the node
            // would sit below the network for good. Undo the partial work
            // instead; the next start re-derives the verdict from scratch.
            LOCK(cs_main);
            if (chainman.ActiveChain().Contains(pindex_bad)) {
                LogPrintf("Anchor watcher: invalidation of %s was interrupted; undoing it so the next start can redo it\n",
                          lowest_bad.ToString());
                chainman.ActiveChainstate().ResetBlockFailureFlags(pindex_bad);
                chainman.m_anchor_invalidating = nullptr;
                return;
            }
        }
        {
            LOCK(g_anchor_mutex);
            g_anchor_invalidated.insert(lowest_bad);
        }
        // Persist the provenance: tag this block as ANCHOR-invalidated (distinct
        // from `invalidateblock` / consensus failures) so the recovery worklist
        // can be re-seeded from the block index after a restart and ONLY anchor-
        // orphaned blocks are reconsidered. pindex_bad is stable across the lock gap.
        {
            LOCK(cs_main);
            chainman.ActiveChainstate().MarkAnchorInvalid(pindex_bad);
            chainman.m_anchor_invalidating = nullptr;
        }
        BlockValidationState abc_state;
        if (!chainman.ActiveChainstate().ActivateBestChain(abc_state)) {
            LogPrintf("WARNING: ActivateBestChain failed after anchor invalidation: %s\n", abc_state.ToString());
            return;
        }
        // Loop: the new tip may itself have a stale anchor (e.g. a competing
        // branch that anchored to the same reorganized-away parent block).
    }

    // 3) Finality reconciliation monitor (anchor.h, Change 4b): detect a local
    //    finalized branch abandoned by the committee and release it for the
    //    network's certified branch. Reached on quiet ticks (sections 1-2 found
    //    nothing to invalidate), which is exactly the partition's signature.
    MaybeReconcileFinality(chainman);

    // 4) Retry driver for parent-chain stalls (incident 2026-07-26). When
    //    ConnectTip cannot verify a block against the parent chain (bitcoind
    //    unreachable: pos-escape-stall-unverifiable), it deliberately makes no
    //    progress and sets fStall instead of failing the block — the block stays a
    //    clean, unmarked candidate so it can simply be retried once bitcoind
    //    answers again (validation.cpp). But that stall needs something to RE-DRIVE
    //    ActivateBestChain afterwards, and sections 1-3 above only call it when
    //    they themselves changed something. Without this, recovery would wait for
    //    the next block/header to arrive from a peer — which on a quiet or
    //    temporarily isolated node may be a long time, and is exactly the state a
    //    stalled staker is in (it is producing nothing and its peers are ahead).
    //    Calling it here, every tick, bounds recovery latency to
    //    -anchorpollinterval (default 5s) instead of leaving it to gossip timing.
    //    Cheap when there is nothing to do: ActivateBestChain returns immediately
    //    once pindexMostWork == m_chain.Tip(). Also safe against a hot loop: a
    //    still-unverifiable block re-stalls (fStall breaks both activation loops)
    //    rather than spinning, so the RPC load on a down/slow parent daemon is one
    //    attempt per tick, not one per CPU cycle.
    {
        BlockValidationState state;
        if (!chainman.ActiveChainstate().ActivateBestChain(state)) {
            LogPrintf("WARNING: ActivateBestChain failed on anchor watcher retry tick: %s\n", state.ToString());
        }
    }
}

// --- Bitcoin checkpoints against PoS long-range attacks (paper §11) ---

std::vector<unsigned char> BuildCheckpointPayload(const uint256& block_hash, uint32_t height)
{
    std::vector<unsigned char> payload(POS_CKPT_TAG, POS_CKPT_TAG + sizeof(POS_CKPT_TAG));
    payload.insert(payload.end(), block_hash.begin(), block_hash.end());
    payload.push_back((unsigned char)(height & 0xff));
    payload.push_back((unsigned char)((height >> 8) & 0xff));
    payload.push_back((unsigned char)((height >> 16) & 0xff));
    payload.push_back((unsigned char)((height >> 24) & 0xff));
    return payload;
}

std::optional<std::pair<uint256, uint32_t>> ParseCheckpointPayload(const std::vector<unsigned char>& payload)
{
    if (payload.size() != sizeof(POS_CKPT_TAG) + 32 + 4) return std::nullopt;
    if (!std::equal(POS_CKPT_TAG, POS_CKPT_TAG + sizeof(POS_CKPT_TAG), payload.begin())) return std::nullopt;
    uint256 hash;
    std::copy(payload.begin() + sizeof(POS_CKPT_TAG), payload.begin() + sizeof(POS_CKPT_TAG) + 32, hash.begin());
    const unsigned char* h = payload.data() + sizeof(POS_CKPT_TAG) + 32;
    uint32_t height = (uint32_t)h[0] | ((uint32_t)h[1] << 8) | ((uint32_t)h[2] << 16) | ((uint32_t)h[3] << 24);
    return std::make_pair(hash, height);
}

bool GetPosFinalizedCheckpoint(int& height, uint256& hash)
{
    LOCK(g_anchor_mutex);
    if (g_pos_finalized_height < 0) return false;
    height = g_pos_finalized_height;
    hash = g_pos_finalized_hash;
    return true;
}

std::vector<PosCheckpoint> GetPosCheckpoints()
{
    LOCK(g_anchor_mutex);
    std::vector<PosCheckpoint> out;
    out.reserve(g_pos_checkpoints.size());
    for (const auto& e : g_pos_checkpoints) out.push_back(e.second);
    return out;
}

std::vector<PosCheckpoint> GetPosCheckpointConflicts()
{
    LOCK(g_anchor_mutex);
    return g_pos_checkpoint_conflicts;
}

std::vector<PosCheckpoint> GetPosCheckpointUnverified()
{
    LOCK(g_anchor_mutex);
    return g_pos_checkpoint_unverified;
}

// ClearConfiguredPosCheckpoints / AddConfiguredPosCheckpoint /
// GetConfiguredPosCheckpoints now live in pos.cpp (common layer).

namespace {
//! SEQUENTIA: what a wallet asked to hear about on the parent chain, and how often
//! it has been touched. Guarded rather than atomic-per-container because the sets
//! are replaced wholesale after each successful scan, while the walk reads them for
//! every output of every new block.
Mutex g_parent_watch_mutex;
std::set<std::vector<unsigned char>> g_watched_scripts GUARDED_BY(g_parent_watch_mutex);
std::set<std::pair<uint256, uint32_t>> g_watched_outpoints GUARDED_BY(g_parent_watch_mutex);
std::atomic<uint64_t> g_parent_watch_touches{0};

bool IsWatchedScript(const CScript& script)
{
    const std::vector<unsigned char> raw(script.begin(), script.end());
    LOCK(g_parent_watch_mutex);
    return g_watched_scripts.count(raw) > 0;
}

bool IsWatchedOutpoint(const uint256& txid, uint32_t vout)
{
    LOCK(g_parent_watch_mutex);
    return g_watched_outpoints.count(std::make_pair(txid, vout)) > 0;
}
} // namespace

void SetWatchedParentOutputs(std::set<std::vector<unsigned char>> scripts,
                             std::set<std::pair<uint256, uint32_t>> outpoints)
{
    LOCK(g_parent_watch_mutex);
    g_watched_scripts = std::move(scripts);
    g_watched_outpoints = std::move(outpoints);
}

uint64_t GetParentWatchTouches() { return g_parent_watch_touches.load(); }

void NoteParentWatchTouch() { g_parent_watch_touches.fetch_add(1); }

//! Record the checkpoint in one output script, if it holds one.
//!
//! The single place that decides what a checkpoint is, so that the raw and JSON
//! paths cannot come to different answers about the same output.
void RecordCheckpointIfPresent(const CScript& script, int btc_height, const uint256& btc_hash)
{
    // SEQUENTIA: a wallet balance on the parent chain rides on this same walk. The
    // node reads every new parent block already; asking whether an output pays a
    // watched script is a set lookup on work being done anyway, and it belongs
    // HERE, at the one place both the raw and the JSON path agree on -- put in
    // either path alone it would answer differently depending on which daemon is
    // on the other end. Before the OP_RETURN test, because a payment to us is an
    // ordinary output and that test would discard it.
    if (IsWatchedScript(script)) g_parent_watch_touches.fetch_add(1);

    CScript::const_iterator pc = script.begin();
    opcodetype opcode;
    std::vector<unsigned char> data;
    if (!script.GetOp(pc, opcode, data) || opcode != OP_RETURN) return;
    if (!script.GetOp(pc, opcode, data)) return;
    auto parsed = ParseCheckpointPayload(data);
    if (!parsed) return;

    {
        LOCK(g_anchor_mutex);
        const PosCheckpointKey key{parsed->first, parsed->second, btc_hash};
        if (g_pos_checkpoints.count(key)) return;
        g_pos_checkpoints.emplace(key, PosCheckpoint{parsed->first, parsed->second, btc_height, btc_hash});
        g_pos_checkpoints_unsaved = true;
        LogPrintf("PoS: observed checkpoint for block %s (height %u) committed in parent block %s (height %d)\n",
                  parsed->first.ToString(), parsed->second, btc_hash.ToString(), btc_height);
    }
}

//! Record every tagged checkpoint OP_RETURN in one already-parsed parent block.
//!
//! At namespace scope, and declared in the header, because the parsing that
//! feeds it moved out of the parent daemon and into this file -- which is worth
//! a test that can hand it a real block directly.
void ScanRawBlockForCheckpoints(const Sidechain::Bitcoin::CBlock& block, int btc_height,
                                const uint256& btc_hash)
{
    // Unchanged from the day it was written: walk every output, take the ones
    // that are OP_RETURN followed by a push, and keep whatever parses as a
    // checkpoint. Only the route the script took to get here is new.
    for (const auto& tx : block.vtx) {
        if (!tx) continue;
        // SEQUENTIA: spending a watched coin moves a wallet balance as much as
        // receiving one, and nothing else can see it happen -- the output simply
        // stops existing.
        for (const auto& in : tx->vin) {
            if (IsWatchedOutpoint(in.prevout.hash, in.prevout.n)) g_parent_watch_touches.fetch_add(1);
        }
        for (const auto& out : tx->vout) RecordCheckpointIfPresent(out.scriptPubKey, btc_height, btc_hash);
    }
}

void TrimPosCheckpoints(ChainstateManager& chainman, size_t max_entries, int btc_tip_height)
{
    if (WITH_LOCK(g_anchor_mutex, return g_pos_checkpoints.size()) <= max_entries) return;
    // Which commitments are on the parent chain's best chain, asked with no lock
    // held. One question per parent block, and the answers are remembered.
    using Commitment = std::pair<PosCheckpointKey, PosCheckpoint>;
    const auto entries = WITH_LOCK(g_anchor_mutex, return std::vector<Commitment>(g_pos_checkpoints.begin(), g_pos_checkpoints.end()));
    std::map<std::pair<int, uint256>, bool> standing;
    for (const auto& [key, c] : entries) {
        const auto [it, added] = standing.try_emplace({c.btc_height, c.btc_hash}, false);
        if (!added) continue;
        const AnchorCheckResult res = CheckMainchainAnchor((uint32_t)c.btc_height, c.btc_hash);
        // Nothing is dropped on a guess. The set grows only while the parent
        // daemon answers, and the next block scanned tries again.
        if (res == AnchorCheckResult::NO_CONNECTION || ShutdownRequested()) return;
        it->second = res == AnchorCheckResult::OK;
    }
    const int depth = (int)gArgs.GetIntArg("-poscheckpointdepth", DEFAULT_POS_CHECKPOINT_DEPTH);

    LOCK2(cs_main, g_anchor_mutex);
    // Of several commitments to the same block only the one buried first counts.
    std::map<std::pair<uint256, uint32_t>, std::pair<int, PosCheckpointKey>> first;
    for (const auto& [key, c] : entries) {
        if (!standing.at({c.btc_height, c.btc_hash})) continue;
        const auto [it, added] = first.try_emplace({c.seq_hash, c.seq_height}, c.btc_height, key);
        if (!added && c.btc_height < it->second.first) it->second = {c.btc_height, key};
    }
    // Never dropped: the commitment that holds the finality point, and the one
    // that sets it next. After a start none holds it until the scan has ended.
    std::set<PosCheckpointKey> kept;
    int floor = g_pos_finalized_height;
    if (floor >= 0) {
        const auto it = first.find({g_pos_finalized_hash, (uint32_t)floor});
        if (it != first.end()) kept.insert(it->second.second);
    }
    const auto known = [&](const uint256& hash, uint32_t height) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        const CBlockIndex* block = chainman.m_blockman.LookupBlockIndex(hash);
        return block && (uint32_t)block->nHeight == height ? block : nullptr;
    };
    int next_height = -1;
    PosCheckpointKey next;
    for (const auto& [block, commitment] : first) {
        const auto& [btc_height, key] = commitment;
        if (depth <= 0 || btc_tip_height - btc_height + 1 < depth || (int)block.second <= next_height) continue;
        const CBlockIndex* index = known(block.first, block.second);
        if (!index || !chainman.ActiveChain().Contains(index)) continue;
        next_height = index->nHeight;
        next = key;
    }
    if (next_height >= 0) kept.insert(next);
    floor = std::max(floor, next_height);

    // What is dropped first, by cost to its maker and by use to this node.
    enum Tier {
        UNKNOWN,   //!< a block this node knows nothing of, oldest commitment first
        REDUNDANT, //!< off the parent chain, or not the first one for its block
        FAILED,    //!< a block found invalid
        BELOW,     //!< on the active chain, no higher than the finality point
        ABOVE,     //!< on the active chain, can raise the finality point: lowest first
        RIVAL,     //!< a valid block of another branch, the alarm: newest first
        KEPT,
    };
    using Rank = std::tuple<int, int64_t, PosCheckpointKey>;
    std::vector<Rank> ranks;
    ranks.reserve(entries.size());
    for (const auto& [key, c] : entries) {
        const CBlockIndex* block = known(c.seq_hash, c.seq_height);
        const auto it = first.find({c.seq_hash, c.seq_height});
        if (kept.count(key)) {
            ranks.emplace_back(KEPT, 0, key);
        } else if (!block) {
            ranks.emplace_back(UNKNOWN, c.btc_height, key);
        } else if (it == first.end() || it->second.second != key) {
            ranks.emplace_back(REDUNDANT, -int64_t{c.btc_height}, key);
        } else if (block->nStatus & BLOCK_FAILED_MASK) {
            ranks.emplace_back(FAILED, c.btc_height, key);
        } else if (chainman.ActiveChain().Contains(block)) {
            ranks.emplace_back(block->nHeight <= floor ? BELOW : ABOVE, block->nHeight, key);
        } else {
            ranks.emplace_back(RIVAL, -int64_t{c.btc_height}, key);
        }
    }
    const size_t excess = ranks.size() - max_entries;
    std::partial_sort(ranks.begin(), ranks.begin() + excess, ranks.end());
    for (size_t i = 0; i < excess; ++i) g_pos_checkpoints.erase(std::get<2>(ranks[i]));
    g_pos_checkpoints_unsaved = true;
    LogPrintf("PoS: dropped %u parent-chain checkpoint commitments over the limit of %u\n",
              (unsigned)excess, (unsigned)max_entries);
}

namespace {

//! Does this parent daemon serve blocks THIS node can parse?
//!
//! Not every parent is bitcoind. The functional tests drive an Elements-mode
//! node as the parent, and its raw block serialization is not Bitcoin's, so
//! taking one apart here fails outright. One failed parse is enough to know
//! that for the rest of the run: it is a property of which daemon is on the
//! other end, and that does not change under us.
std::atomic<bool> g_parent_blocks_are_bitcoin{true};

//! The old path, and still the general one: ask the daemon to decode the block
//! and read the output scripts out of the JSON. Works against ANY
//! Bitcoin-RPC-compatible daemon whatever its serialization, which is exactly
//! why it is kept.
bool ScanBlockViaJson(const uint256& btc_hash, int btc_height, uint256& prev_hash_out)
{
    try {
        UniValue params(UniValue::VARR);
        params.push_back(btc_hash.GetHex());
        params.push_back(2);
        const UniValue reply = CallMainChainRPC("getblock", params);
        if (!find_value(reply, "error").isNull()) return false;
        const UniValue result = find_value(reply, "result");
        if (!result.isObject()) return false;
        const UniValue prev = find_value(result, "previousblockhash");
        prev_hash_out = prev.isStr() ? uint256S(prev.get_str()) : uint256();

        const UniValue& txs = find_value(result, "tx").get_array();
        for (size_t i = 0; i < txs.size(); ++i) {
            const UniValue& vouts = find_value(txs[i], "vout").get_array();
            for (size_t j = 0; j < vouts.size(); ++j) {
                const UniValue& spk = find_value(vouts[j], "scriptPubKey");
                if (!spk.isObject()) continue;
                const UniValue& hexval = find_value(spk, "hex");
                if (!hexval.isStr()) continue;
                const std::vector<unsigned char> raw = ParseHex(hexval.get_str());
                RecordCheckpointIfPresent(CScript(raw.begin(), raw.end()), btc_height, btc_hash);
            }
        }
        return true;
    } catch (const std::exception& e) {
        LogPrintf("WARNING: checkpoint scan of parent block %s failed: %s\n", btc_hash.ToString(), e.what());
        return false;
    }
}

//! The cheap path: fetch the block raw and take it apart here.
//!
//! Verbosity 2 makes the parent daemon decode a whole block -- every input,
//! every witness, every address -- so that this can look at the one thing it
//! cares about, the output scripts. Measured on testnet4 the JSON runs over
//! three times the size of the block itself, and the daemon does that work per
//! block, on a scan that pulls a hundred of them the first time it runs.
//!
//! The block's own hash is what makes this safe to prefer. A block that
//! deserializes AND hashes to the hash we asked for was parsed correctly; one
//! that does not, however plausibly it parsed, is thrown away and the JSON path
//! answers instead. A wrong parse cannot quietly become a wrong checkpoint,
//! because nothing is recorded until after that check.
//!
//! What the raw block does not carry is its height -- that is chain context,
//! not block data. The caller has it: the walk is contiguous ancestry, so one
//! header lookup at the tip fixes every height below it.
bool ScanBlockViaRaw(const uint256& btc_hash, int btc_height, uint256& prev_hash_out)
{
    if (!g_parent_blocks_are_bitcoin.load()) return false;
    UniValue result;
    try {
        UniValue params(UniValue::VARR);
        params.push_back(btc_hash.GetHex());
        params.push_back(0);
        const UniValue reply = CallMainChainRPC("getblock", params);
        if (!find_value(reply, "error").isNull()) return false;   // an RPC problem, not a format one
        result = find_value(reply, "result");
        if (!result.isStr() || !IsHex(result.get_str())) return false;
    } catch (const std::exception&) {
        return false;   // ditto: let the caller fall back, but keep trying raw
    }

    try {
        const std::vector<unsigned char> raw = ParseHex(result.get_str());
        CDataStream ss(raw, SER_NETWORK, PROTOCOL_VERSION);
        Sidechain::Bitcoin::CBlock block;
        ss >> block;
        if (block.GetHash() != btc_hash) throw std::runtime_error("hash mismatch");

        prev_hash_out = block.hashPrevBlock;
        ScanRawBlockForCheckpoints(block, btc_height, btc_hash);
        return true;
    } catch (const std::exception& e) {
        // A parse failure says what the parent daemon IS, so say it once and
        // stop asking. Everything from here uses the JSON path.
        if (g_parent_blocks_are_bitcoin.exchange(false)) {
            LogPrintf(/* Continued */ "The parent daemon does not serve Bitcoin-serialized blocks (%s); "
                      "reading parent blocks as JSON from now on\n", e.what());
        }
        return false;
    }
}

bool ScanMainchainBlockForCheckpoints(const uint256& btc_hash, int btc_height, uint256& prev_hash_out)
{
    if (ScanBlockViaRaw(btc_hash, btc_height, prev_hash_out)) return true;
    return ScanBlockViaJson(btc_hash, btc_height, prev_hash_out);
}

//! Recompute the finality point: the highest checkpointed block that is on
//! our active chain at the claimed height, whose commitment is still on the
//! parent chain's best chain and buried at least -poscheckpointdepth deep.
void UpdatePosFinality(ChainstateManager& chainman, int btc_tip_height)
{
    const int depth = (int)gArgs.GetIntArg("-poscheckpointdepth", DEFAULT_POS_CHECKPOINT_DEPTH);
    if (depth <= 0) return;

    // Snapshot the current finality point so a transient parent-RPC outage
    // (NO_CONNECTION) does not spuriously retreat it below: the floor must only
    // retreat when a commitment is DEFINITIVELY off Bitcoin's best chain
    // (STALE/NOT_FOUND/HEIGHT_MISMATCH), not when we merely cannot reach Bitcoin
    // to judge it right now.
    int prev_fin_height;
    uint256 prev_fin_hash;
    {
        LOCK(g_anchor_mutex);
        prev_fin_height = g_pos_finalized_height;
        prev_fin_hash = g_pos_finalized_hash;
    }

    std::vector<PosCheckpoint> candidates = GetPosCheckpoints();
    int best_height = -1;
    uint256 best_hash;
    bool finalized_indeterminate = false; // current floor's commitment unjudgeable now
    std::vector<PosCheckpoint> conflicts, unverified;
    for (const PosCheckpoint& ckpt : candidates) {
        if (btc_tip_height - ckpt.btc_height + 1 < depth) continue; // not buried enough
        // The commitment must still be on the parent chain's best chain.
        AnchorCheckResult commit_res = CheckMainchainAnchor((uint32_t)ckpt.btc_height, ckpt.btc_hash);
        if (commit_res != AnchorCheckResult::OK) {
            // If we cannot reach Bitcoin to judge the checkpoint that is
            // currently holding the floor, remember that so we hold (rather
            // than drop) the floor below; a definitive STALE/NOT_FOUND instead
            // correctly lets the floor retreat.
            if (commit_res == AnchorCheckResult::NO_CONNECTION &&
                prev_fin_height >= 0 && (int)ckpt.seq_height == prev_fin_height &&
                ckpt.seq_hash == prev_fin_hash) {
                finalized_indeterminate = true;
            }
            continue;
        }
        // The checkpointed block must be on *our* active chain at the claimed
        // height: checkpoints lock in validated history, never replace it.
        bool on_active_chain = false;
        bool chain_reached_height = false;
        bool known_elsewhere = false;
        bool checked = false;
        {
            LOCK(cs_main);
            const CBlockIndex* pindex = chainman.m_blockman.LookupBlockIndex(ckpt.seq_hash);
            // A commitment naming a block we know, at a height it is not at, is
            // bogus by construction (a block's height is fixed by its hash).
            known_elsewhere = pindex != nullptr && (uint32_t)pindex->nHeight != ckpt.seq_height;
            // A header enters the index only after its checks: from the finality
            // height on, those include its committee's certificate.
            checked = pindex != nullptr && !(pindex->nStatus & BLOCK_FAILED_MASK);
            on_active_chain = pindex != nullptr && (uint32_t)pindex->nHeight == ckpt.seq_height &&
                              chainman.ActiveChain().Contains(pindex);
            const CBlockIndex* tip = chainman.ActiveChain().Tip();
            chain_reached_height = tip != nullptr && (uint32_t)tip->nHeight >= ckpt.seq_height;
        }
        if (on_active_chain) {
            if ((int)ckpt.seq_height > best_height) {
                best_height = (int)ckpt.seq_height;
                best_hash = ckpt.seq_hash;
            }
        } else if (chain_reached_height && !known_elsewhere) {
            // A buried, parent-canonical checkpoint commits a block that our
            // chain, already past its height, does not have. If the header is
            // here and passed its checks, another valid branch exists and we
            // may be on the losing side of a long-range fork: raise the alarm
            // (getcheckpointinfo "conflicts"). If it is not, the hash may be
            // invented, which costs one Bitcoin transaction: only show it
            // ("unverified"). Do not hide it, since a node whose peers all
            // follow the wrong branch never gets the header. There is no need
            // to ask for the block: a peer on that branch sends its headers in
            // the ordinary sync.
            (checked ? conflicts : unverified).push_back(ckpt);
        }
    }
    std::vector<PosCheckpoint> new_conflicts, new_unverified;
    bool have_own_checkpoint;
    uint256 left_floor; // the finality point this pass moved away from, if any
    {
        LOCK(g_anchor_mutex);
        // Both lists are in the order of g_pos_checkpoints.
        const auto before = [](const PosCheckpoint& a, const PosCheckpoint& b) {
            return std::tie(a.seq_hash, a.seq_height, a.btc_hash) < std::tie(b.seq_hash, b.seq_height, b.btc_hash);
        };
        std::set_difference(conflicts.begin(), conflicts.end(), g_pos_checkpoint_conflicts.begin(),
                            g_pos_checkpoint_conflicts.end(), std::back_inserter(new_conflicts), before);
        std::set_difference(unverified.begin(), unverified.end(), g_pos_checkpoint_unverified.begin(),
                            g_pos_checkpoint_unverified.end(), std::back_inserter(new_unverified), before);
        g_pos_checkpoint_conflicts = std::move(conflicts);
        g_pos_checkpoint_unverified = std::move(unverified);
        // best_height/best_hash is the highest checkpoint that is STILL valid on
        // this pass: buried >= depth, its commitment still on Bitcoin's best
        // chain, and its block on our active chain. Track it exactly — the
        // finalized point may RISE (a new checkpoint buried) or RETREAT (a
        // previously-finalizing checkpoint whose own Bitcoin commitment was
        // reorged away, or whose block left our active chain because a Bitcoin
        // reorg invalidated its anchor). Finality is always modulo a Bitcoin
        // reorg (doc 04 §6): a checkpoint can never hold the floor once its
        // commitment is off Bitcoin's best chain, otherwise it would keep a
        // block whose anchor is orphaned, violating the core invariant.
        //
        // The one exception is a RETREAT that would be caused only by an
        // inability to reach Bitcoin (NO_CONNECTION) for the checkpoint that is
        // currently holding the floor: that is indeterminate, not a definitive
        // "off the best chain", so we hold the existing floor until we can judge
        // it (it self-corrects on the next reachable tick). A RISE is always
        // applied; a retreat caused by a definitive STALE/NOT_FOUND is applied.
        const bool would_retreat = best_height < g_pos_finalized_height;
        const bool hold_floor = would_retreat && finalized_indeterminate &&
                                g_pos_finalized_height == prev_fin_height &&
                                g_pos_finalized_hash == prev_fin_hash;
        if (!hold_floor && (best_height != g_pos_finalized_height || best_hash != g_pos_finalized_hash)) {
            if (best_height > g_pos_finalized_height) {
                LogPrintf("PoS: finalized block %s (height %d) via parent-chain checkpoint\n",
                          best_hash.ToString(), best_height);
            } else {
                LogPrintf("PoS: checkpoint finality retreated to height %d (was %d) — a checkpoint's parent-chain commitment is no longer canonical (Bitcoin reorg)\n",
                          best_height, g_pos_finalized_height);
            }
            left_floor = g_pos_finalized_hash;
            g_pos_finalized_height = best_height;
            g_pos_finalized_hash = best_hash;
        }
        have_own_checkpoint = best_height >= 0 || g_pos_finalized_height >= 0;
    }
    (void)have_own_checkpoint;
    if (!left_floor.IsNull()) {
        // Unless the finality point rose on the same branch, blocks refused
        // until now can be replayed again.
        LOCK(cs_main);
        const CBlockIndex* before = chainman.m_blockman.LookupBlockIndex(left_floor);
        const CBlockIndex* now = best_height < 0 ? nullptr : chainman.m_blockman.LookupBlockIndex(best_hash);
        if (!before || !now || now->GetAncestor(before->nHeight) != before) chainman.ActiveChainstate().PosReloadRivals();
    }
    for (const PosCheckpoint& c : new_conflicts) {
        LogPrintf("WARNING: PoS: parent-chain checkpoint commits block %s at height %u, a valid block which is NOT on this node's active chain — this node may be on the losing side of a long-range fork. Investigate before trusting recent history.\n",
                  c.seq_hash.ToString(), c.seq_height);
    }
    // One line however many there are: they cost next to nothing to make.
    if (!new_unverified.empty()) {
        LogPrintf("PoS: %u more parent-chain checkpoint(s) name a block this node has not verified, such as %s at height %u; see getcheckpointinfo\n",
                  (unsigned)new_unverified.size(), new_unverified[0].seq_hash.ToString(), new_unverified[0].seq_height);
    }
    // Automatic fresh-sync chain *selection* (reorganizing a longer
    // non-checkpointed active chain onto a checkpointed branch) is deferred:
    // a node on a longer fork generally has not downloaded the shorter
    // checkpointed branch's block bodies, so selection must first drive their
    // fetch+validation — a block-download change beyond this watcher. The
    // conflict alarm above is the safe, implemented behavior: the node never
    // silently follows a checkpoint it cannot validate, and surfaces the
    // ambiguity for operator action. See doc/sequentia/06 §11.
}

//! Walk newly-arrived parent blocks (back to the last scanned tip, bounded by
//! the scan window) and feed them to the checkpoint scanner.
//! How a pass over the checkpoint window ended.
//!
//! The distinction matters more than it looks: only a COMPLETE pass may move
//! the scan cursor. Moving it after a partial one records the window as read
//! when most of it was not, and since the next tick starts at the new tip and
//! stops at the cursor, whatever was missed is missed for good.
enum class WindowScan {
    Complete,      //!< every block from the tip down to the cursor was scanned
    Interrupted,   //!< stopped part way; leave the cursor alone and try again
};

//! One block at a time, following each block's hashPrevBlock down.
//!
//! Sequential because it must be: it cannot ask for a block until the previous
//! one has said which came before it. Fetching the window by HEIGHT instead
//! would make it batchable, and that was built and measured -- against a parent
//! on loopback, which is what every node running beside its own bitcoind has,
//! a hundred blocks takes 0.83s sequentially and 0.18s batched. Neither is
//! worth the code that proves a height-addressed window really is the ancestry
//! of the tip it claims to descend from.
//!
//! (Where this DOES take tens of seconds, the constraint is bandwidth and not
//! round trips: the window is a few megabytes of block data, and a node reading
//! its parent over a slow link pays for the megabytes however they are asked
//! for. Batching does not move that.)
WindowScan ScanWindowSequential(ChainstateManager& chainman, const uint256& new_tip, int tip_height, int window,
                                const uint256& last_scanned)
{
    uint256 cursor = new_tip;
    for (int i = 0; i < window && !cursor.IsNull() && cursor != last_scanned; ++i) {
        if (ShutdownRequested()) return WindowScan::Interrupted;
        uint256 prev;
        const bool scanned = ScanMainchainBlockForCheckpoints(cursor, tip_height - i, prev);
        // Once per block, not per commitment: one block can hold thousands.
        TrimPosCheckpoints(chainman, POS_CHECKPOINTS_MAX, tip_height);
        if (WITH_LOCK(g_anchor_mutex, return g_pos_checkpoints_unsaved)) SavePosCheckpointState();
        if (!scanned) return WindowScan::Interrupted;
        cursor = prev;
    }
    return WindowScan::Complete;
}

void ScanNewMainchainBlocks(ChainstateManager& chainman, const uint256& new_tip)
{
    uint256 last_scanned;
    {
        LOCK(g_anchor_mutex);
        last_scanned = g_last_checkpoint_scan_tip;
    }
    const int window = (int)gArgs.GetIntArg("-poscheckpointscan", DEFAULT_POS_CHECKPOINT_SCAN);

    // One header lookup fixes every height in the window. A raw block does not
    // carry its own height -- that is chain context, not block data -- and the
    // window descends contiguous ancestry, so subtracting is exact.
    int tip_height = -1;
    try {
        UniValue params(UniValue::VARR);
        params.push_back(new_tip.GetHex());
        const UniValue reply = CallMainChainRPC("getblockheader", params);
        if (find_value(reply, "error").isNull()) {
            const UniValue result = find_value(reply, "result");
            const UniValue h = result.isObject() ? find_value(result, "height") : NullUniValue;
            if (h.isNum()) tip_height = (int)h.get_int64();
        }
    } catch (const std::exception& e) {
        LogPrintf("WARNING: could not read the height of parent tip %s: %s\n", new_tip.ToString(), e.what());
    }
    auto note_scan_incomplete = [&]() EXCLUSIVE_LOCKS_REQUIRED(g_anchor_mutex) {
        const int64_t now_ms = GetTime<std::chrono::milliseconds>().count();
        if (g_checkpoint_scan_retry_tip != new_tip) {
            g_checkpoint_scan_retry_tip = new_tip;
            g_checkpoint_scan_failures = 0;
        }
        ++g_checkpoint_scan_failures;
        const int shift = std::min(g_checkpoint_scan_failures - 1, 6);
        const int64_t delay_ms = std::min<int64_t>(60000, 1000LL << shift);
        g_checkpoint_scan_next_retry_ms = now_ms + delay_ms;
    };

    if (tip_height < 0) {
        int known_height = -1;
        {
            LOCK(g_anchor_mutex);
            note_scan_incomplete();
            if (g_last_btc_tip_height_hash == new_tip) {
                known_height = g_last_btc_tip_height;
            }
        }
        if (known_height >= 0) UpdatePosFinality(chainman, known_height);
        return; // cannot place the window; retry after backoff
    }

    const WindowScan outcome = ScanWindowSequential(chainman, new_tip, tip_height, window, last_scanned);

    {
        LOCK(g_anchor_mutex);
        // ONLY a complete pass moves the cursor. A pass cut short -- by
        // shutdown, by a parent that stopped answering, by a window that could
        // not be proven to be one chain -- must leave it where it was, or the
        // blocks it never reached are recorded as read and their checkpoints
        // are lost: the next tick starts at the new tip and stops here. The
        // cost of being wrong in the other direction is merely rescanning.
        if (outcome == WindowScan::Complete) {
            g_last_checkpoint_scan_tip = new_tip;
            g_checkpoint_scan_retry_tip.SetNull();
            g_checkpoint_scan_next_retry_ms = 0;
            g_checkpoint_scan_failures = 0;
        } else {
            note_scan_incomplete();
        }
        g_last_btc_tip_height = tip_height;
        g_last_btc_tip_height_hash = new_tip;
    }
    if (outcome == WindowScan::Complete) SavePosCheckpointState();
    UpdatePosFinality(chainman, tip_height);
}

} // namespace

void UpdatePosFinalityForTesting(ChainstateManager& chainman, int btc_tip_height)
{
    UpdatePosFinality(chainman, btc_tip_height);
}

void ClearPosCheckpointsForTesting()
{
    LOCK(g_anchor_mutex);
    g_pos_checkpoints.clear();
    g_pos_checkpoint_conflicts.clear();
    g_pos_checkpoint_unverified.clear();
    g_pos_checkpoints_unsaved = false;
    g_pos_finalized_height = -1;
    g_pos_finalized_hash.SetNull();
}
