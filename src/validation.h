// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_VALIDATION_H
#define BITCOIN_VALIDATION_H

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <arith_uint256.h>
#include <attributes.h>
#include <chain.h>
#include <confidential_validation.h>
#include <consensus/amount.h>
#include <fs.h>
#include <node/blockstorage.h>
#include <policy/feerate.h>
#include <policy/packages.h>
#include <pubkey.h>
#include <script/script_error.h>
#include <sync.h>
#include <txdb.h>
#include <txmempool.h> // For CTxMemPool::cs
#include <uint256.h>
#include <util/check.h>
#include <util/hasher.h>
#include <util/translation.h>

#include <array>
#include <atomic>
#include <chrono>
#include <functional>
#include <map>
#include <memory>
#include <optional>
#include <set>
#include <stdint.h>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#include <primitives/pak.h> // CPAKList

class CChainState;
class CBlockTreeDB;
class CChainParams;
class CTxMemPool;
class ChainstateManager;
struct PosFinalityStores;
struct ChainTxData;
struct DisconnectedBlockTransactions;
struct PrecomputedTransactionData;
struct LockPoints;
struct AssumeutxoData;
namespace node {
class SnapshotMetadata;
} // namespace node

/** Default for -minrelaytxfee, minimum relay fee for transactions */
static const unsigned int DEFAULT_MIN_RELAY_TX_FEE = 100;
/** Default for -limitancestorcount, max number of in-mempool ancestors */
static const unsigned int DEFAULT_ANCESTOR_LIMIT = 25;
/** Default for -limitancestorsize, maximum kilobytes of tx + all in-mempool ancestors */
static const unsigned int DEFAULT_ANCESTOR_SIZE_LIMIT = 101;
/** Default for -limitdescendantcount, max number of in-mempool descendants */
static const unsigned int DEFAULT_DESCENDANT_LIMIT = 25;
/** Default for -limitdescendantsize, maximum kilobytes of in-mempool descendants */
static const unsigned int DEFAULT_DESCENDANT_SIZE_LIMIT = 101;

// If a package is submitted, it must be within the mempool's ancestor/descendant limits. Since a
// submitted package must be child-with-unconfirmed-parents (all of the transactions are an ancestor
// of the child), package limits are ultimately bounded by mempool package limits. Ensure that the
// defaults reflect this constraint.
static_assert(DEFAULT_DESCENDANT_LIMIT >= MAX_PACKAGE_COUNT);
static_assert(DEFAULT_ANCESTOR_LIMIT >= MAX_PACKAGE_COUNT);
static_assert(DEFAULT_ANCESTOR_SIZE_LIMIT >= MAX_PACKAGE_SIZE);
static_assert(DEFAULT_DESCENDANT_SIZE_LIMIT >= MAX_PACKAGE_SIZE);

/** Default for -mempoolexpiry, expiration time for mempool transactions in hours */
static const unsigned int DEFAULT_MEMPOOL_EXPIRY = 336;
/** Maximum number of dedicated script-checking threads allowed */
static const int MAX_SCRIPTCHECK_THREADS = 15;
/** -par default (number of script-checking threads, 0 = auto) */
static const int DEFAULT_SCRIPTCHECK_THREADS = 0;
static const int64_t DEFAULT_MAX_TIP_AGE = 24 * 60 * 60;
static const bool DEFAULT_CHECKPOINTS_ENABLED = true;
static const bool DEFAULT_TXINDEX = false;
static constexpr bool DEFAULT_COINSTATSINDEX{false};
static const char* const DEFAULT_BLOCKFILTERINDEX = "0";
/** Default for -persistmempool */
static const bool DEFAULT_PERSIST_MEMPOOL = true;
/** Default for -stopatheight */
static const int DEFAULT_STOPATHEIGHT = 0;
/** Block files containing a block-height within MIN_BLOCKS_TO_KEEP of ActiveChain().Tip() will not be pruned. */
static const unsigned int MIN_BLOCKS_TO_KEEP = 288;
static const signed int DEFAULT_CHECKBLOCKS = 6;
static constexpr int DEFAULT_CHECKLEVEL{3};
/** SEQUENTIA: how many blocks the validation-interface queue may hold
 *  (CMainSignals::BlockCallbacksPending) before connecting or disconnecting
 *  another block waits for its subscribers to take them. Serialized, 32 blocks
 *  are 128 MB at most (MAX_BLOCK_SERIALIZED_SIZE). */
static constexpr size_t MAX_BLOCKS_IN_VALIDATION_QUEUE{32};
// Require that user allocate at least 550 MiB for block & undo files (blk???.dat and rev???.dat)
// At 1MB per block, 288 blocks = 288MB.
// Add 15% for Undo data = 331MB
// Add 20% for Orphan block rate = 397MB
// We want the low water mark after pruning to be at least 397 MB and since we prune in
// full block file chunks, we need the high water mark which triggers the prune to be
// one 128MB block file + added 15% undo data = 147MB greater for a total of 545MB
// Setting the target to >= 550 MiB will make it likely we can respect the target.
static const uint64_t MIN_DISK_SPACE_FOR_BLOCK_FILES = 550 * 1024 * 1024;

// ELEMENTS constants:
/** The minimum version for the mainchain node.
 *  We need v0.16.3 to get the nTx field in getblockheader and inflation fix.
 *  Note that Elements-based parent chains may not have fixes based on this
 *  version check! */
static const int MIN_MAINCHAIN_NODE_VERSION = 160300; // 0.16.3

/** Current sync state passed to tip changed callbacks. */
enum class SynchronizationState {
    INIT_REINDEX,
    INIT_DOWNLOAD,
    POST_INIT
};

extern RecursiveMutex cs_main;
extern Mutex g_best_block_mutex;
extern std::condition_variable g_best_block_cv;
/** Used to notify getblocktemplate RPC of new tips. */
extern uint256 g_best_block;
/** Whether there are dedicated script-checking threads running.
 * False indicates all script checking is done on the main threadMessageHandler thread.
 */
extern bool g_parallel_script_checks;
extern bool fRequireStandard;
extern bool fCheckBlockIndex;
extern bool fCheckpointsEnabled;
/** A fee rate smaller than this is considered zero fee (for relaying, mining and transaction creation) */
extern CFeeRate minRelayTxFee;
/** If the tip is older than this (in seconds), the node is considered to be in initial block download. */
extern int64_t nMaxTipAge;

/** Block hash whose ancestors we will assume to have valid scripts without checking them. */
extern uint256 hashAssumeValid;

/** Minimum work we will assume exists on some valid chain. */
extern arith_uint256 nMinimumChainWork;

/** Best header we've seen so far (used for getheaders queries' starting points). */
extern CBlockIndex *pindexBestHeader;

/** SEQUENTIA two-step unbonding (Consensus::Params::pos_unbond_height): whether
 *  `tx` breaks the unbonding rule in a block built on `tip`, i.e. at height
 *  tip + 1. Judged at the tip's anchor, the lowest anchor such a block can
 *  carry, so a spend allowed here is allowed in that block whatever its anchor.
 *  Inputs created in the mempool count as created at no anchor yet. Returns
 *  false when the rule is not in force at tip + 1. This is the rule
 *  ConnectBlock enforces, applied wherever a transaction is judged for the next
 *  block: admission, the activation boundary, the end of a reorg and the block
 *  template. */
bool PosUnbondingFailsNextBlock(const CTransaction& tx, const CCoinsViewCache& view, const CBlockIndex* tip,
                                const Consensus::Params& params, std::string& reason,
                                int spend_anchor_override = -1);

/** SEQUENTIA PoS: what the transactions placed so far in a block under
 *  construction have done to the stake records (see PosCheckTxRecords). */
struct PosRecordState {
    std::set<CPubKey> spent_delegations;
    std::set<std::pair<CPubKey, int64_t>> spent_payouts;
    std::set<CPubKey> created_delegations;
    std::set<std::pair<CPubKey, int64_t>> created_payouts;
    std::map<CPubKey, std::vector<unsigned char>> bls_keys;
    std::map<std::vector<unsigned char>, CPubKey> bls_owners;
    std::set<CScript> spent_record_scripts;
    //! Records created so far in the block: ConnectBlock refuses a block that
    //! spends one of them, since its creation then matches a spend.
    std::set<CScript> created_record_scripts;
    std::set<std::pair<CAsset, int>> supervision_rotations;
};

/** SEQUENTIA PoS: the block-level rules ConnectBlock applies to stake records,
 *  delegation and payout records, BLS registrations and pot claims, judged for
 *  one transaction joining a block at `height` built on the tip, after the
 *  transactions already recorded in `st`. The stake registry must be the tip's.
 *  `spent` holds the coins `tx` spends, in input order.
 *
 *  Stricter than ConnectBlock in one way only: a record may replace an existing
 *  one only if this or an EARLIER transaction spends it, where a block may also
 *  spend it later. So whatever passes here also passes at connect. It exists so
 *  the mempool and the block assembler refuse what ConnectBlock would: a
 *  transaction that only fails there is mined by every producer and kills every
 *  block, and anyone can create these records for the cost of a dust output.
 *  On success `st` is updated to include `tx`. */
bool PosCheckTxRecords(const CTransaction& tx, const std::vector<Coin>& spent, int height,
                       const Consensus::Params& params, PosRecordState& st, std::string& reason,
                       std::string& debug);

/** SEQUENTIA second-generation stake records: whether `tx` spends a stake
 *  record with a signature the block after `tip` refuses. A record spend signed
 *  under one regime fails under the other, so one admitted for the block before
 *  the boundary, or carried across it by a reorg, would sit in every producer's
 *  template; validation evicts it there. */
bool PosRecordSpendFailsNextBlock(const CTransaction& tx, const CCoinsViewCache& view,
                                  const CBlockIndex* tip, const Consensus::Params& params)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main);
/** The input scripts of `tx` under the flags the mempool applies at the tip, for
 *  transactions that reach a block template without passing the mempool. */
bool CheckTemplateTxScripts(const CTransaction& tx, const CCoinsViewCache& view, const CBlockIndex* tip,
                            const Consensus::Params& params, TxValidationState& state, bool keep_cached = false)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main);

/** SEQUENTIA PoS: derive every block's certified answer
 *  (CBlockIndex::m_pos_certified) from its headers, from the answer persisted
 *  when it connected, or from the quorum of `registry_tip`, the block the
 *  stake registry was just rebuilt at, for that block's children; and rebuild
 *  the chain-selection candidate sets around the answers. The answers are not
 *  in the block index records, so this runs at startup once the registry has
 *  been rebuilt, before the tip is activated. */
void PosSetCertified(ChainstateManager& chainman, CBlockIndex* pindex, std::optional<bool> verdict) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
void PosRefreshCertifiedKeys(ChainstateManager& chainman, CBlockIndex* registry_tip) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

/** SEQUENTIA PoS: whether the block index holds a verified full certificate
 *  for `pindex`: it connected here at least once (ConnectBlock checked its
 *  certificate) and carries its parent's certification quorum. */
bool PosIndexCertifies(const CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

/** SEQUENTIA PoS: tell the signing check (PosSigningNoteCertificate) that the
 *  block index holds a verified full certificate for `pindex`, if it does. */
enum class PosCertRoute;
void PosNoteVerifiedCertificate(const CBlockIndex* pindex, PosCertRoute route) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

/** SEQUENTIA PoS: what the block index says now of a block the signing check
 *  holds (pos_signing_record.h, PosIndexStanding): on the active chain, off it,
 *  failed here, or dropped by the anchor watcher (it or an ancestor), with
 *  the anchors the watcher's marks name (PosIndexState), and the last call in
 *  this run that cleared the failure marks of it or of one of its ancestors.
 *  A block not in the index yet stands, and is revived, as its parent
 *  `parent` is. Takes cs_main. */
enum class PosIndexStanding;
struct PosIndexState;
PosIndexState PosSigningIndexStanding(ChainstateManager& chainman, const uint256& hash, const uint256& parent);

/** SEQUENTIA PoS: at the start, once the chain is loaded and before any
 *  signing path runs: every block in the signing record's window that
 *  connected here with a verified full certificate (failed since or not: the
 *  check reads its standing), given to the signing check. With the record, this is everything the node knows of the heights
 *  that bind; the index answers for every entry the record has dropped. */
void PosSigningNoteIndexAtStart(ChainstateManager& chainman) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

// --- SEQUENTIA immediate finality: reconciliation hooks (anchor.cpp monitor) ---

/** The current immediate-finality point (highest active-chain quorum-certified
 *  block, maintained by UpdateTip). Returns false when none. */
bool PosGetImmediateFinalPoint(int& height, uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

/** Finality observation window (-posfinalitydelayms). A quorum-certified block
 *  becomes the immediate-finality point only after it has been on the active
 *  chain this long. Until then a competing quorum-certified block at the same
 *  height — which can only exist if committee members signed both, i.e.
 *  provable equivocation — still wins or loses on the deterministic fork-choice
 *  comparator, so every node that sees both certificates within the window
 *  converges on the same block instead of each keeping the one it saw first.
 *  Node-local fork-choice timing, like the finality gate itself: no block is
 *  valid or invalid because of it. 0 restores finality at connection. */
static const int64_t DEFAULT_POS_FINALITY_DELAY_MS = 3000;
extern int64_t g_pos_finality_delay_ms;

/** Competing-certificate hold (-posfinalityholdms). The observation window
 *  only has to let a ~300-byte certificate travel; the competing BLOCK may be
 *  large, full of transactions nobody has seen, and slow to download and
 *  validate on a weak node -- and its content is chosen by the attacker. So
 *  when a node has verified a full-quorum certificate for a block at the same
 *  height as the block it is about to finalize, and has not yet received and
 *  judged that block, it keeps the height undecided until it has, or until
 *  this hold expires. */
static const int64_t DEFAULT_POS_FINALITY_HOLD_MS = 30000;
extern int64_t g_pos_finality_hold_ms;

/** Record a verified full-quorum certificate (block `hash` at `height`).
 *  Returns false if it was already known. */
bool PosNoteCompetingCertificate(const uint256& hash, int height);

/** The number of committee members (seats, under the public committee) a BLS
 *  certificate for a block at `height` names, as the fork-choice keys measure
 *  it; 0 for any other form. From the round-certificate height, the seat total
 *  of either round-bound form. */
int PosCertificateMembers(const CBlockHeader& header, int height);

/** Whether `header`'s certificate names more members than the one this node
 *  holds for the same block: true only for a block whose body is stored here,
 *  measured, not failed, and not already known to carry its parent's quorum
 *  (for such a block a larger count changes nothing). The caller still
 *  verifies the certificate. */
bool PosCertificateIsFuller(ChainstateManager& chainman, const CBlockHeader& header);

/** Adopt a verified certificate for a block this node already holds with a
 *  smaller one (#282). The certificate lies outside the block hash, so one
 *  block can reach two nodes with different certificates; under a stall
 *  escape the count decides whether the block is certified, and a count fixed
 *  at the first copy left two nodes ranking the same siblings differently for
 *  good. The count only grows: the stored count, the index entry's proof and
 *  the stored body take the larger certificate, the block is judged again
 *  against its parent's quorum, and when it now carries that quorum it is
 *  offered to fork choice again, or opens its observation window if it is
 *  already active. Returns true when the count grew; the caller then runs
 *  ActivateBestChain. A block already at or below the finalized point stays
 *  where it is: finality is never undone. */
bool PosUpgradeCertificate(ChainstateManager& chainman, const CBlockHeader& header);

/** SEQUENTIA: bumped by the anchor watcher (anchor.cpp, RefetchDeferredBlocks)
 *  each time peers are to be asked again for blocks left aside because the
 *  parent chain daemon could not yet vouch for their anchor. net_processing
 *  sends every peer one getheaders per bump. */
extern std::atomic<uint64_t> g_anchor_refetch_epoch;
/** SEQUENTIA, from the round-certificate height (A.38): an escape-form block
 *  stamped more than POS_PARENT_AHEAD_SLACK_SECONDS ahead of this node's clock
 *  is `time-too-new`, soft. Its stamp is noted, one value (the earliest), only
 *  once its escape certificate has verified; when the clock passes it minus
 *  5 s, every peer is asked for headers again (g_anchor_refetch_epoch). */
void PosNoteEscapeDeferred(int64_t stamp);
/** Whether a noted escape block has matured by `now` (and the note cleared). */
bool PosEscapeDeferredMatured(int64_t now);

/** Immediate-finality state, for getposfinality. */
struct PosFinalityInfo {
    int final_height{-1};
    uint256 final_hash;
    std::vector<std::pair<int, uint256>> held_by; //!< competing certificates whose blocks are still awaited
};
PosFinalityInfo PosGetFinalityInfo(ChainstateManager& chainman);

/** Whether `pindex` is at or below this node's immediately-finalized point on
 *  the active chain: a quorum block whose observation window has elapsed, or
 *  an ancestor of one. False when this node keeps no finalized point. */
bool PosIsImmediatelyFinal(ChainstateManager& chainman, const CBlockIndex* pindex);

/** Re-evaluate the immediate-finality point against the active tip, so a
 *  quorum block whose observation window has elapsed becomes final even when no
 *  new block arrives. Called periodically from the scheduler. */
void PosRefreshImmediateFinality(ChainstateManager& chainman);

/** At startup, once the chain tip is loaded: restore the finalized point
 *  exactly as it was written with the block index, rather than finalizing
 *  whatever the tip is. Every quorum block above it that was loaded from disk
 *  is observed from now, for one observation window; the finalized block and
 *  its ancestors stay final. With nothing on disk (a node that never finalized,
 *  or one upgraded from a release that did not write it) no block is final
 *  until that window has passed. */
void PosRestoreImmediateFinality(ChainstateManager& chainman);

/** Steady-clock seconds at the last ADVANCE of the immediate-finality point
 *  (0 = never advanced since startup). Lock-free; the reconciliation monitor
 *  reads this as "when did my branch last receive a quorum-certified block". */
int64_t PosGetFinalAdvanceSteadyTime();

/** Stamp the finality-advance clock to now. UpdateTip calls this when the
 *  finalized height rises; the reconciliation monitor also calls it once at
 *  its first pass after startup so a freshly restarted (possibly pinned) node
 *  still waits the full -posreconcilepatience before releasing. */
void PosStampFinalAdvanceNow();

/** Authorize the activation-time finality gate to cross the current finalized
 *  point for (and only for) chains containing the given quorum-certified rival
 *  block. Set by the reconciliation monitor once every release condition
 *  holds; cleared by UpdateTip when the active chain adopts the released
 *  branch (the finalized point then recomputes on the new chain). */

/** The most time one call of PosVerifyRivalBranches spends. */
static constexpr int64_t POS_RECONCILE_TICK_MS = 1000;

/** What PosVerifyRivalBranches has established so far. */
struct PosRivalVerdict {
    //! The lowest block at or above the required height, on a branch off the
    //! finalized block and above the checkpoint floor, that carries a full
    //! quorum and out-ranks the active tip, with every block from the fork up
    //! to it having passed ConnectBlock. nullptr until there is one. A
    //! candidate only: PosTryReconcileRelease decides.
    const CBlockIndex* certified{nullptr};
    //! The blocks validated, from `certified` down to the fork, each with the
    //! position of the body that was read.
    std::vector<std::pair<const CBlockIndex*, FlatFilePos>> path;
    //! A rival branch exists at the required height, verified or not.
    bool rival_seen{false};
    //! Why there is no answer yet, for the log.
    std::string why;
};

/** Look for the evidence a finality reconciliation may release on, by running
 *  the ordinary block validation over rival branches on scratch copies of the
 *  coins and of the stake and supervision registries. Each pass walks at most
 *  one branch per connected peer (the tip that peer currently announces as its
 *  own, plus at most one locally submitted branch); when a peer's branch fails,
 *  every stored non-active branch attributed solely to that peer is dropped
 *  without dropping shared honest prefixes, and that peer is skipped for the
 *  rest of the pass. Resumes where the last call stopped and starts no new step
 *  once `budget_ms` has passed. A refused body is dropped and its sender
 *  punished, as at connect; no block is marked invalid. */
PosRivalVerdict PosVerifyRivalBranches(ChainstateManager& chainman, int final_height, const uint256& final_hash,
                                       int required_height, int64_t budget_ms) LOCKS_EXCLUDED(::cs_main);

/** Reset the static reconciliation verifier state between unit tests. */
void PosResetRivalVerifierForTesting();

/** Tag blocks processed on the current thread with the delivering P2P peer's
 *  NodeId (non-P2P callers leave it at PosRivalPeerTracker::LOCAL_SOURCE) and
 *  whether the block body was explicitly requested via full-block download. */
class PosP2PBlockSenderScope
{
    int64_t m_prev;
    bool m_prev_requested;
public:
    explicit PosP2PBlockSenderScope(int64_t peer_id, bool explicitly_requested = false);
    ~PosP2PBlockSenderScope();
    PosP2PBlockSenderScope(const PosP2PBlockSenderScope&) = delete;
    PosP2PBlockSenderScope& operator=(const PosP2PBlockSenderScope&) = delete;
};
int64_t PosCurrentP2PBlockSender();
bool PosCurrentP2PBlockWasRequested();
/** The one place a finality reconciliation release is set. In this cs_main
 *  hold it evaluates every condition again from current state: the finalized
 *  point is still `judged_final`, active and not failed; the patience has run;
 *  the evidence is a rival at the required depth; every block from the fork to
 *  it is the body the walk validated, here and not failed; it is above the
 *  checkpoint floor as it is now; it out-ranks the tip. The Bitcoin conditions
 *  on the evidence's anchor are asked before, with no lock held, and can be
 *  stale by now: the node may then leave its finalized block for the evidence
 *  and end final on a rival block until the anchor watcher's next pass drops
 *  what lost its anchor. On success the release
 *  names (finalized block, evidence); false is never returned with a release
 *  set. The release outlives this function but not its caller's call
 *  (MaybeReconcileFinality withdraws it on every exit). A failed block on the
 *  path is refused here and by candidate selection, not by the gate. */
bool PosTryReconcileRelease(ChainstateManager& chainman, const uint256& judged_final, const PosRivalVerdict& verdict,
                            std::string& why) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
/** After the activation a release triggered: if it did not reach the evidence
 *  (a stall included), withdraw the release and return true, so the caller
 *  activates again under the restored gate. Fork choice then picks among what
 *  lies above the current finalized point. Once the reorganization has
 *  disconnected the released block that is no longer it, so the node may
 *  return to its own branch (which re-finalizes it and restarts the patience),
 *  stay on the part of the rival already connected, or take another valid
 *  branch that out-ranks both; a rival block that became final meanwhile holds
 *  like any finalized block. */
bool PosReconcileReleaseUnfinished(ChainstateManager& chainman) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

/** Documentation for argument 'checklevel'. */
extern const std::vector<std::string> CHECKLEVEL_DOC;

/** Unload database information */
void UnloadBlockIndex(CTxMemPool* mempool, ChainstateManager& chainman);
/** Run instances of script checking worker threads */
void StartScriptCheckWorkerThreads(int threads_num);
/** Stop all of the script checking worker threads */
void StopScriptCheckWorkerThreads();

CAmount GetBlockSubsidy(int nHeight, const Consensus::Params& consensusParams);

bool AbortNode(BlockValidationState& state, const std::string& strMessage, const bilingual_str& userMessage = bilingual_str{});

/** Guess verification progress (as a fraction between 0.0=genesis and 1.0=current tip). */
double GuessVerificationProgress(const CBlockIndex* pindex, int64_t blockInterval);

/** Prune block files up to a given height */
void PruneBlockFilesManual(CChainState& active_chainstate, int nManualPruneHeight);

/**
* Validation result for a single transaction mempool acceptance.
*/
struct MempoolAcceptResult {
    /** Used to indicate the results of mempool validation. */
    enum class ResultType {
        VALID, //!> Fully validated, valid.
        INVALID, //!> Invalid.
        MEMPOOL_ENTRY, //!> Valid, transaction was already in the mempool.
        DIFFERENT_WITNESS, //!> Not validated. A same-txid-different-witness tx (see m_other_wtxid) already exists in the mempool and was not replaced.
    };
    /** Result type. Present in all MempoolAcceptResults. */
    const ResultType m_result_type;

    /** Contains information about why the transaction failed. */
    const TxValidationState m_state;

    // The following fields are only present when m_result_type = ResultType::VALID or MEMPOOL_ENTRY
    /** Mempool transactions replaced by the tx per BIP 125 rules. */
    const std::optional<std::list<CTransactionRef>> m_replaced_transactions;
    /** Virtual size as used by the mempool, calculated using serialized size and sigops. */
    const std::optional<int64_t> m_vsize;
    /** Raw base fees in satoshis. */
    const std::optional<CAmount> m_base_fees;

    // The following field is only present when m_result_type = ResultType::DIFFERENT_WITNESS
    /** The wtxid of the transaction in the mempool which has the same txid but different witness. */
    const std::optional<uint256> m_other_wtxid;

    static MempoolAcceptResult Failure(TxValidationState state) {
        return MempoolAcceptResult(state);
    }

    static MempoolAcceptResult Success(std::list<CTransactionRef>&& replaced_txns, int64_t vsize, CAmount fees) {
        return MempoolAcceptResult(std::move(replaced_txns), vsize, fees);
    }

    static MempoolAcceptResult MempoolTx(int64_t vsize, CAmount fees) {
        return MempoolAcceptResult(vsize, fees);
    }

    static MempoolAcceptResult MempoolTxDifferentWitness(const uint256& other_wtxid) {
        return MempoolAcceptResult(other_wtxid);
    }

// Private constructors. Use static methods MempoolAcceptResult::Success, etc. to construct.
private:
    /** Constructor for failure case */
    explicit MempoolAcceptResult(TxValidationState state)
        : m_result_type(ResultType::INVALID), m_state(state) {
            Assume(!state.IsValid()); // Can be invalid or error
        }

    /** Constructor for success case */
    explicit MempoolAcceptResult(std::list<CTransactionRef>&& replaced_txns, int64_t vsize, CAmount fees)
        : m_result_type(ResultType::VALID),
        m_replaced_transactions(std::move(replaced_txns)), m_vsize{vsize}, m_base_fees(fees) {}

    /** Constructor for already-in-mempool case. It wouldn't replace any transactions. */
    explicit MempoolAcceptResult(int64_t vsize, CAmount fees)
        : m_result_type(ResultType::MEMPOOL_ENTRY), m_vsize{vsize}, m_base_fees(fees) {}

    /** Constructor for witness-swapped case. */
    explicit MempoolAcceptResult(const uint256& other_wtxid)
        : m_result_type(ResultType::DIFFERENT_WITNESS), m_other_wtxid(other_wtxid) {}
};

/**
* Validation result for package mempool acceptance.
*/
struct PackageMempoolAcceptResult
{
    const PackageValidationState m_state;
    /**
    * Map from wtxid to finished MempoolAcceptResults. The client is responsible
    * for keeping track of the transaction objects themselves. If a result is not
    * present, it means validation was unfinished for that transaction. If there
    * was a package-wide error (see result in m_state), m_tx_results will be empty.
    */
    std::map<const uint256, const MempoolAcceptResult> m_tx_results;

    explicit PackageMempoolAcceptResult(PackageValidationState state,
                                        std::map<const uint256, const MempoolAcceptResult>&& results)
        : m_state{state}, m_tx_results(std::move(results)) {}

    /** Constructor to create a PackageMempoolAcceptResult from a single MempoolAcceptResult */
    explicit PackageMempoolAcceptResult(const uint256& wtxid, const MempoolAcceptResult& result)
        : m_tx_results{ {wtxid, result} } {}
};

/**
 * Try to add a transaction to the mempool. This is an internal function and is exposed only for testing.
 * Client code should use ChainstateManager::ProcessTransaction()
 *
 * @param[in]  active_chainstate  Reference to the active chainstate.
 * @param[in]  tx                 The transaction to submit for mempool acceptance.
 * @param[in]  accept_time        The timestamp for adding the transaction to the mempool.
 *                                It is also used to determine when the entry expires.
 * @param[in]  bypass_limits      When true, don't enforce mempool fee and capacity limits.
 * @param[in]  test_accept        When true, run validation checks but don't submit to mempool.
 * @param[in]  allow_replacement  SEQUENTIA: when false, a transaction that spends a coin a pooled
 *                                transaction spends is refused ("bip125-replacement-disallowed")
 *                                and replaces nothing.
 *
 * @returns a MempoolAcceptResult indicating whether the transaction was accepted/rejected with reason.
 */
/** SEQUENTIA: one tick of bitcoin-payment proof re-attachment
 *  (doc/sequentia/bitcoin-payment-proof.md 6.3), on its own thread beside the
 *  anchor watcher and never on its path. Bounded by a time budget per tick. */
void BtcPaymentReattachTick(ChainstateManager& chainman);
/** SEQUENTIA: how the node announces to every peer what the re-attach thread
 *  puts back in the mempool, parents first (doc/sequentia/bitcoin-payment-proof.md 6.3). */
void SetBtcPayRelay(std::function<void(const std::vector<CTransactionRef>&)> relay);
/** SEQUENTIA: whether an input of `tx` carries a proof of a bitcoin payment. */
bool BtcPayCarriesProof(const CTransaction& tx);

/** SEQUENTIA: the early set (doc/sequentia/bitcoin-payment-proof.md 6.4):
 *  claims whose proofs end at a Bitcoin block above the tip's anchor, held
 *  beside the mempool (never in it) with the transactions spending them, for a
 *  block that records that Bitcoin block. */
enum class BtcPayEarlyOutcome {
    NOT_EARLY,        //!< not held: the caller treats the refusal as it would
    HELD,             //!< held, its Bitcoin block seen on this node's best chain: relay it
    HELD_UNVERIFIED,  //!< held, to be checked against Bitcoin first; relayed once it is
    FEE_TOO_HIGH,     //!< not held: its fee is above the caller's limit
    NO_ROOM,          //!< not held: unchecked, and no room for its source; it may be held when offered again
};
/** -btcpayearlynoholdcheck (tests only, refused on the named networks): the early
 *  set holds what it is offered without the mempool's checks. */
bool BtcPayEarlyNoHoldCheck();
/** The connections this node can have at once, as its settings allow
 *  (-maxconnections with the manual and feeler slots) when the early set's
 *  unchecked bound is fixed at start-up: four transactions and 25,000 bytes for
 *  each, and for this node's own submissions. */
static constexpr int64_t DEFAULT_BTCPAY_EARLY_SOURCES = 125 + 8 + 1 + 1;
void BtcPayEarlySetSources(int64_t connections);
/** A connection opened (connected) or closed: the unchecked entries of a closed
 *  one yield first, and what it was refused for room is forgotten. */
void BtcPayEarlyNoteSource(int64_t source, bool connected);
/** Whether `source` offered exactly this transaction (`wtxid`) and was refused
 *  only for room (in its own share, or a follower in its claim's source's share),
 *  and no share has shrunk since: such an offer is dropped before anything is
 *  checked. */
bool BtcPayEarlyRefusedForRoom(int64_t source, const uint256& wtxid);
/** Offer a transaction the mempool refused with btcpay-not-in-anchor-chain.
 *  `max_fee_value` (value terms, 0 for none) is the caller's fee limit;
 *  `source` is the connection it came from (its node id), -1 for this node. */
BtcPayEarlyOutcome BtcPayEarlyOffer(CChainState& cs, const CTransactionRef& tx, CAmount max_fee_value = 0, int64_t source = -1)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main);
/** Offer a transaction the mempool refused for missing inputs, in case they are
 *  outputs of a held claim or of a transaction held to follow it.
 *  `max_fee_value` as for BtcPayEarlyOffer; `offered_by`, the connection it came
 *  from, so that a refusal for room is remembered for it. */
BtcPayEarlyOutcome BtcPayEarlyOfferChild(CChainState& cs, const CTransactionRef& tx, CAmount max_fee_value = 0,
                                         std::optional<int64_t> offered_by = std::nullopt)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main);
/** A held transaction, by txid or wtxid, with the fee value it is announced at
 *  (its entry's rank) and its vsize: only a checked one (for relay) unless
 *  `unchecked_too` (for rebuilding a block). */
CTransactionRef BtcPayEarlyGet(const uint256& hash, CAmount* fee_value = nullptr, int64_t* vsize = nullptr,
                               bool unchecked_too = false);
/** Every held transaction with its wtxid, for compact block reconstruction. */
std::vector<std::pair<uint256, CTransactionRef>> BtcPayEarlyAll();
/** Whether a claim or dependent with this txid or wtxid is held. */
bool BtcPayEarlyHave(const uint256& hash);
/** A claim whose proofs end at a block's anchor, followed by its dependents,
 *  with the fee value and vsize of each. */
struct BtcPayEarlyCandidate {
    std::vector<CTransactionRef> txs;
    std::vector<CAmount> fees;
    std::vector<int64_t> sizes;
};
std::vector<BtcPayEarlyCandidate> BtcPayEarlyCandidates(uint32_t anchor_height, const uint256& anchor_hash);
/** Read this node's Bitcoin best chain above the tip's anchor (daemon calls; never
 *  under the chain lock), for the early set's checks. */
void BtcPayEarlyReadBitcoin(ChainstateManager& chainman) LOCKS_EXCLUDED(cs_main);
/** Record a parent-chain tip observed by the anchor watcher without making
 *  extra daemon RPCs, keeping the early-set Bitcoin view current while the
 *  early set is empty (and waking the attach thread when claims are waiting). */
void BtcPayEarlyNoteMainchainTip(ChainstateManager& chainman, int count, const uint256& top,
                                 const uint256& old_tip, bool extension) LOCKS_EXCLUDED(cs_main);
void BtcPayEarlyNoteUnclassifiedTipMove(const uint256& old_tip, bool extension);
std::optional<uint256> BtcPayEarlySnapshotHashAtForTesting(uint32_t height);
struct BtcPayEarlyInfo {
    uint256 txid, wtxid, target_hash;
    uint32_t target_height{0};
    bool verified{false};
    int64_t source{-1};   //!< the connection it came from (its node id), -1 for this node
    int64_t held_at{0};
    std::vector<uint256> deps;
    CAmount fee_value{0};
    int64_t vsize{0};
    double rank{0};
};
std::vector<BtcPayEarlyInfo> BtcPayEarlyEntries();
/** Held transactions (claims and dependents) and bytes, checked and unchecked,
 *  and the limits on each. */
struct BtcPayEarlyUse {
    size_t count{0}, unchecked_count{0}, max_count{0}, max_unchecked_count{0};
    int64_t bytes{0}, unchecked_bytes{0}, max_bytes{0}, max_unchecked_bytes{0};
    int bitcoin_view{-1};   //!< the Bitcoin height this node last read its daemon's best chain to (-1: not read)
};
BtcPayEarlyUse BtcPayEarlyUsage();
/** Set to wake the re-attach thread at once (a new tip, an unchecked claim). */
extern std::atomic<bool> g_btcpay_attach_wake;
/** The records of `tx` judged for a block on `prev` that records the anchor
 *  (anchor_height, anchor_hash): checks 5 to 8 of the specification, coins
 *  from `view`. For block assembly of early claims. */
bool BtcPayTxValidForNewBlock(const CTransaction& tx, const CCoinsViewCache& view, const CBlockIndex* prev,
                              uint32_t anchor_height, const uint256& anchor_hash, std::string& reason);

MempoolAcceptResult AcceptToMemoryPool(CChainState& active_chainstate, const CTransactionRef& tx,
                                       int64_t accept_time, bool bypass_limits, bool test_accept,
                                       bool allow_replacement = true)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main);

/**
* Validate (and maybe submit) a package to the mempool. See doc/policy/packages.md for full details
* on package validation rules.
* @param[in]    test_accept     When true, run validation checks but don't submit to mempool.
* @returns a PackageMempoolAcceptResult which includes a MempoolAcceptResult for each transaction.
* If a transaction fails, validation will exit early and some results may be missing. It is also
* possible for the package to be partially submitted.
*/
PackageMempoolAcceptResult ProcessNewPackage(CChainState& active_chainstate, CTxMemPool& pool,
                                                   const Package& txns, bool test_accept)
                                                   EXCLUSIVE_LOCKS_REQUIRED(cs_main);

/** Transaction validation functions */

/**
 * Check if transaction will be final in the next block to be created.
 *
 * Calls IsFinalTx() with current block height and appropriate block time.
 *
 * See consensus/consensus.h for flag definitions.
 */
bool CheckFinalTx(const CBlockIndex* active_chain_tip, const CTransaction &tx, int flags = -1) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

/**
 * Check if transaction will be BIP68 final in the next block to be created on top of tip.
 * @param[in]   tip             Chain tip to check tx sequence locks against. For example,
 *                              the tip of the current active chain.
 * @param[in]   coins_view      Any CCoinsView that provides access to the relevant coins for
 *                              checking sequence locks. For example, it can be a CCoinsViewCache
 *                              that isn't connected to anything but contains all the relevant
 *                              coins, or a CCoinsViewMemPool that is connected to the
 *                              mempool and chainstate UTXO set. In the latter case, the caller is
 *                              responsible for holding the appropriate locks to ensure that
 *                              calls to GetCoin() return correct coins.
 * Simulates calling SequenceLocks() with data from the tip passed in.
 * Optionally stores in LockPoints the resulting height and time calculated and the hash
 * of the block needed for calculation or skips the calculation and uses the LockPoints
 * passed in for evaluation.
 * The LockPoints should not be considered valid if CheckSequenceLocks returns false.
 *
 * See consensus/consensus.h for flag definitions.
 */
bool CheckSequenceLocks(CBlockIndex* tip,
                        const CCoinsView& coins_view,
                        const CTransaction& tx,
                        int flags,
                        LockPoints* lp = nullptr,
                        bool useExistingLockPoints = false);

/**
 * Closure representing one script verification
 * Note that this stores references to the spending transaction
 */
class CScriptCheck : public CCheck
{
private:
    CTxOut m_tx_out;
    const CTransaction *ptxTo;
    unsigned int nIn;
    unsigned int nFlags;
    bool cacheStore;
    PrecomputedTransactionData *txdata;

public:
    CScriptCheck(): ptxTo(nullptr), nIn(0), nFlags(0), cacheStore(false) {}
    CScriptCheck(const CTxOut& outIn, const CTransaction& txToIn, unsigned int nInIn, unsigned int nFlagsIn, bool cacheIn, PrecomputedTransactionData* txdataIn) :
        m_tx_out(outIn), ptxTo(&txToIn), nIn(nInIn), nFlags(nFlagsIn), cacheStore(cacheIn), txdata(txdataIn) { }

    bool operator()() override;
};

/** Initializes the script-execution cache */
void InitScriptExecutionCache();

/** Functions for validating blocks and updating the block tree */

/** Context-independent validity checks */
bool CheckBlock(const CBlock& block, BlockValidationState& state, const Consensus::Params& consensusParams, bool fCheckPOW = true, bool fCheckMerkleRoot = true);

class StakeRegistry;
class SupervisionRegistry;

/** Check a block is completely valid from start to finish (only works on top of our current best block) */
bool TestBlockValidity(BlockValidationState& state,
                       const CChainParams& chainparams,
                       CChainState& chainstate,
                       const CBlock& block,
                       CBlockIndex* pindexPrev,
                       bool fCheckPOW = true,
                       bool fCheckMerkleRoot = true) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

/** SEQUENTIA: check a block against an explicit parent block and matching coins
 *  view (with scratch StakeRegistry/SupervisionRegistry installed by the caller
 *  when `pindexPrev` is below the active tip). */
bool TestBlockValidityAtParent(BlockValidationState& state,
                               const CChainParams& chainparams,
                               CChainState& chainstate,
                               const CBlock& block,
                               const CBlockIndex* pindexPrev,
                               CCoinsViewCache& base_coins,
                               bool fCheckPOW = true,
                               bool fCheckMerkleRoot = true) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

/** SEQUENTIA: reconstruct the stake, supervision, and (when `base_coins` is
 *  non-null) UTXO state at an active-chain ancestor `parent` on scratch copies
 *  without mutating live chainstate. When `max_depth > 0`, fails if the suffix
 *  exceeds `max_depth` blocks. If `dropped_blocks` is non-null, fills it in
 *  chronological order (`parent+1 .. tip`). */
bool PosRewindParentState(CChainState& chainstate,
                          const CBlockIndex& parent,
                          const Consensus::Params& consensus,
                          CCoinsViewCache* base_coins,
                          StakeRegistry& scratch_stake,
                          SupervisionRegistry& scratch_supervision,
                          std::vector<CBlock>* dropped_blocks = nullptr,
                          size_t max_depth = 64) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

/** SEQUENTIA: validate a candidate escape block against `parent` (either the
 *  active tip or an active-chain ancestor whose certified suffix is dropped). */
bool TestEscapeBlockValidity(ChainstateManager& manager,
                             const CBlock& block,
                             const CBlockIndex& parent,
                             BlockValidationState& state) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

/** Update uncommitted block structures (currently: only the witness reserved value). This is safe for submitted blocks. */
void UpdateUncommittedBlockStructures(CBlock& block, const CBlockIndex* pindexPrev, const Consensus::Params& consensusParams);

/** Produce the necessary coinbase commitment for a block (modifies the hash, don't call for mined blocks). */
std::vector<unsigned char> GenerateCoinbaseCommitment(CBlock& block, const CBlockIndex* pindexPrev, const Consensus::Params& consensusParams);

// ELEMENTS

/** RAII wrapper for VerifyDB: Verify consistency of the block and coin databases */
class CVerifyDB {
public:
    CVerifyDB();
    ~CVerifyDB();
    bool VerifyDB(
        CChainState& chainstate,
        const Consensus::Params& consensus_params,
        CCoinsView& coinsview,
        int nCheckLevel,
        int nCheckDepth) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
};

/**
 * SEQUENTIA: the synthetic transaction a one-time UTXO recovery derives its
 * created outputs from. Never relayed, never in a block, never stored -- it
 * exists so those outputs sit at outpoints that are a pure function of the
 * recovery table in chainparams, and so anyone (including a test) can recompute
 * the txid rather than being told it. See validation.cpp for the full account.
 */
CTransactionRef BuildUtxoRecoveryTransaction(const Consensus::UtxoRecovery& recovery);

enum DisconnectResult
{
    DISCONNECT_OK,      // All good.
    DISCONNECT_UNCLEAN, // Rolled back, but UTXO set was inconsistent with block.
    DISCONNECT_FAILED   // Something else went wrong.
};

class ConnectTrace;

/** @see CChainState::FlushStateToDisk */
enum class FlushStateMode {
    NONE,
    IF_NEEDED,
    PERIODIC,
    ALWAYS
};

/**
 * A convenience class for constructing the CCoinsView* hierarchy used
 * to facilitate access to the UTXO set.
 *
 * This class consists of an arrangement of layered CCoinsView objects,
 * preferring to store and retrieve coins in memory via `m_cacheview` but
 * ultimately falling back on cache misses to the canonical store of UTXOs on
 * disk, `m_dbview`.
 */
class CoinsViews {

public:
    //! The lowest level of the CoinsViews cache hierarchy sits in a leveldb database on disk.
    //! All unspent coins reside in this store.
    CCoinsViewDB m_dbview GUARDED_BY(cs_main);

    //! This view wraps access to the leveldb instance and handles read errors gracefully.
    CCoinsViewErrorCatcher m_catcherview GUARDED_BY(cs_main);

    //! This is the top layer of the cache hierarchy - it keeps as many coins in memory as
    //! can fit per the dbcache setting.
    std::unique_ptr<CCoinsViewCache> m_cacheview GUARDED_BY(cs_main);

    //! This constructor initializes CCoinsViewDB and CCoinsViewErrorCatcher instances, but it
    //! *does not* create a CCoinsViewCache instance by default. This is done separately because the
    //! presence of the cache has implications on whether or not we're allowed to flush the cache's
    //! state to disk, which should not be done until the health of the database is verified.
    //!
    //! All arguments forwarded onto CCoinsViewDB.
    CoinsViews(std::string ldb_name, size_t cache_size_bytes, bool in_memory, bool should_wipe);

    //! Initialize the CCoinsViewCache member.
    void InitCache() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
};

enum class CoinsCacheSizeState
{
    //! The coins cache is in immediate need of a flush.
    CRITICAL = 2,
    //! The cache is at >= 90% capacity.
    LARGE = 1,
    OK = 0
};

/**
 * CChainState stores and provides an API to update our local knowledge of the
 * current best chain.
 *
 * Eventually, the API here is targeted at being exposed externally as a
 * consumable libconsensus library, so any functions added must only call
 * other class member functions, pure functions in other parts of the consensus
 * library, callbacks via the validation interface, or read/write-to-disk
 * functions (eventually this will also be via callbacks).
 *
 * Anything that is contingent on the current tip of the chain is stored here,
 * whereas block information and metadata independent of the current tip is
 * kept in `BlockManager`.
 */
class CChainState
{
protected:
    /**
     * Every received block is assigned a unique and increasing identifier, so we
     * know which one to give priority in case of a fork.
     */
    /** Blocks loaded from disk are assigned id 0, so start the counter at 1. */
    int32_t nBlockSequenceId GUARDED_BY(::cs_main) = 1;
    /** Decreasing counter (used by subsequent preciousblock calls). */
    int32_t nBlockReverseSequenceId = -1;
    /** chainwork for the last block that preciousblock has been applied to. */
    arith_uint256 nLastPreciousChainwork = 0;

    /**
     * The ChainState Mutex
     * A lock that must be held when modifying this ChainState - held in ActivateBestChain() and
     * InvalidateBlock()
     */
    Mutex m_chainstate_mutex;

    /**
     * Whether this chainstate is undergoing initial block download.
     *
     * Mutable because we need to be able to mark IsInitialBlockDownload()
     * const, which latches this for caching purposes.
     */
    mutable std::atomic<bool> m_cached_finished_ibd{false};

    //! Optional mempool that is kept in sync with the chain.
    //! Only the active chainstate has a mempool.
    CTxMemPool* m_mempool;

    //! Manages the UTXO set, which is a reflection of the contents of `m_chain`.
    std::unique_ptr<CoinsViews> m_coins_views;

public:
    //! Reference to a BlockManager instance which itself is shared across all
    //! CChainState instances.
    node::BlockManager& m_blockman;

    /** Chain parameters for this chainstate */
    const CChainParams& m_params;

    //! The chainstate manager that owns this chainstate. The reference is
    //! necessary so that this instance can check whether it is the active
    //! chainstate within deeply nested method calls.
    ChainstateManager& m_chainman;

    explicit CChainState(
        CTxMemPool* mempool,
        node::BlockManager& blockman,
        ChainstateManager& chainman,
        std::optional<uint256> from_snapshot_blockhash = std::nullopt);

    /**
     * Initialize the CoinsViews UTXO set database management data structures. The in-memory
     * cache is initialized separately.
     *
     * All parameters forwarded to CoinsViews.
     */
    void InitCoinsDB(
        size_t cache_size_bytes,
        bool in_memory,
        bool should_wipe,
        std::string leveldb_name = "chainstate");

    //! Initialize the in-memory coins cache (to be done after the health of the on-disk database
    //! is verified).
    void InitCoinsCache(size_t cache_size_bytes) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! @returns whether or not the CoinsViews object has been fully initialized and we can
    //!          safely flush this object to disk.
    bool CanFlushToDisk() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        return m_coins_views && m_coins_views->m_cacheview;
    }

    //! The current chain of blockheaders we consult and build on.
    //! @see CChain, CBlockIndex.
    CChain m_chain;

    /**
     * The blockhash which is the base of the snapshot this chainstate was created from.
     *
     * std::nullopt if this chainstate was not created from a snapshot.
     */
    const std::optional<uint256> m_from_snapshot_blockhash;

    //! Return true if this chainstate relies on blocks that are assumed-valid. In
    //! practice this means it was created based on a UTXO snapshot.
    bool reliesOnAssumedValid() { return m_from_snapshot_blockhash.has_value(); }

    /**
     * The set of all CBlockIndex entries with either BLOCK_VALID_TRANSACTIONS (for
     * itself and all ancestors) *or* BLOCK_ASSUMED_VALID (if using background
     * chainstates) and as good as our current tip or better. Entries may be failed,
     * though, and pruning nodes may be missing the data for the block.
     */
    std::set<CBlockIndex*, node::CBlockIndexWorkComparator> setBlockIndexCandidates;

    /**
     * SEQUENTIA (#450): raised, under cs_main, by every change that can make a
     * block outside setBlockIndexCandidates one the set must hold once the tip
     * is lower: a block becoming connectable (ReceivedBlockTransactions), its
     * failure marks cleared (ClearBlockFailureFlags), or a block put elsewhere
     * in CBlockIndexWorkComparator's order, or taken out of the set while still
     * connectable (PreciousBlock, PosSetCertified, PosRefreshCertifiedKeys).
     * InvalidateBlock lowers the tip one disconnection at a time and releases
     * cs_main in between; it maps the blocks that may become candidates once
     * before the walk, and again at each disconnection by which this has
     * moved. Never lowered.
     */
    uint64_t m_candidate_eligibility_epoch GUARDED_BY(::cs_main){0};

    //! @returns A reference to the in-memory cache of the UTXO set.
    CCoinsViewCache& CoinsTip() EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        assert(m_coins_views);
        assert(m_coins_views->m_cacheview);
        return *m_coins_views->m_cacheview.get();
    }

    //! @returns A reference to the on-disk UTXO set database.
    CCoinsViewDB& CoinsDB() EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        return m_coins_views->m_dbview;
    }

    //! @returns A pointer to the mempool.
    CTxMemPool* GetMempool()
    {
        return m_mempool;
    }

    //! @returns A reference to a wrapped view of the in-memory UTXO set that
    //!     handles disk read errors gracefully.
    CCoinsViewErrorCatcher& CoinsErrorCatcher() EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        return m_coins_views->m_catcherview;
    }

    //! Destructs all objects related to accessing the UTXO set.
    void ResetCoinsViews() EXCLUSIVE_LOCKS_REQUIRED(cs_main)
    {
        m_rival_walks = {};
        m_coins_views.reset();
    }

    //! The cache size of the on-disk coins view.
    size_t m_coinsdb_cache_size_bytes{0};

    //! The cache size of the in-memory coins view.
    size_t m_coinstip_cache_size_bytes{0};

    //! Resize the CoinsViews caches dynamically and flush state to disk.
    //! @returns true unless an error occurred during the flush.
    bool ResizeCoinsCaches(size_t coinstip_size, size_t coinsdb_size)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Import blocks from an external file */
    void LoadExternalBlockFile(FILE* fileIn, FlatFilePos* dbp = nullptr)
        EXCLUSIVE_LOCKS_REQUIRED(!m_chainstate_mutex);

    /**
     * Update the on-disk chain state.
     * The caches and indexes are flushed depending on the mode we're called with
     * if they're too large, if it's been a while since the last write,
     * or always and in all cases if we're in prune mode and are deleting files.
     *
     * If FlushStateMode::NONE is used, then FlushStateToDisk(...) won't do anything
     * besides checking if we need to prune.
     *
     * @returns true unless a system error occurred
     */
    bool FlushStateToDisk(
        BlockValidationState& state,
        FlushStateMode mode,
        int nManualPruneHeight = 0);

    //! Unconditionally flush all changes to disk.
    void ForceFlushStateToDisk();

    //! Prune blockfiles from the disk if necessary and then flush chainstate changes
    //! if we pruned.
    void PruneAndFlush();

    /**
     * Find the best known block, and make it the tip of the block chain. The
     * result is either failure or an activated best chain. pblock is either
     * nullptr or a pointer to a block that is already loaded (to avoid loading
     * it again from disk).
     *
     * ActivateBestChain is split into steps (see ActivateBestChainStep) so that
     * we avoid holding cs_main for an extended period of time; the length of this
     * call may be quite long during reindexing or a substantial reorg.
     *
     * May not be called with cs_main held. May not be called in a
     * validationinterface callback.
     *
     * @returns true unless a system error occurred
     */
    bool ActivateBestChain(
        BlockValidationState& state,
        std::shared_ptr<const CBlock> pblock = nullptr)
        EXCLUSIVE_LOCKS_REQUIRED(!m_chainstate_mutex)
        LOCKS_EXCLUDED(::cs_main);

    bool AcceptBlock(const std::shared_ptr<const CBlock>& pblock, BlockValidationState& state, CBlockIndex** ppindex, bool fRequested, const FlatFilePos* dbp, bool* fNewBlock) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    // Block (dis)connection on a given view:
    DisconnectResult DisconnectBlock(const CBlock& block, const CBlockIndex* pindex, CCoinsViewCache& view)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    //! scratch_undo: judge the block as a real connect does, certificate
    //! included, on a view and registries that are not the node's. Writes no
    //! undo data, index entry or chain state; like TestBlockValidity it fills
    //! the shared script and signature caches. The undo is handed back here.
    //! check_pos_rules: enforce the SEQUENTIA PoS stake-registry rules; false
    //! only for VerifyDB's reconnect pass, where the registry is still at the
    //! tip rather than the reconnected block's parent.
    bool ConnectBlock(const CBlock& block, BlockValidationState& state, CBlockIndex* pindex,
                      CCoinsViewCache& view, std::set<std::pair<uint256, COutPoint>>* setPeginsSpent, bool fJustCheck = false, bool check_pos_rules = true,
                      CBlockUndo* scratch_undo = nullptr) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    // Apply the effects of a block disconnection on the UTXO set.
    bool DisconnectTip(BlockValidationState& state, DisconnectedBlockTransactions* disconnectpool) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_mempool->cs);

    // Manual block validity manipulation:
    /** Mark a block as precious and reorganize.
     *
     * May not be called in a validationinterface callback.
     */
    bool PreciousBlock(BlockValidationState& state, CBlockIndex* pindex)
        EXCLUSIVE_LOCKS_REQUIRED(!m_chainstate_mutex)
        LOCKS_EXCLUDED(::cs_main);

    /** Mark a block as invalid. */
    bool InvalidateBlock(BlockValidationState& state, CBlockIndex* pindex)
        EXCLUSIVE_LOCKS_REQUIRED(!m_chainstate_mutex)
        LOCKS_EXCLUDED(::cs_main);

    /** Remove invalidity status from a block and its descendants. */
    void ResetBlockFailureFlags(CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** The clearing of ResetBlockFailureFlags, with the blocks whose failure
     *  it cleared appended to `cleared`, and without the signing check's
     *  record of the revival (that waits until the caller is done with them;
     *  see PosStampRevived). */
    void ClearBlockFailureFlags(CBlockIndex* pindex, std::vector<CBlockIndex*>& cleared)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** SEQUENTIA, on a node that watches Bitcoin: ResetBlockFailureFlags(pindex),
     *  then, in the same cs_main hold, mark failed again every block that
     *  clearing revived (pindex, its ancestors off the active chain and its
     *  descendants) whose anchor anchor_ok rejects (BLOCK_FAILED_VALID and
     *  BLOCK_FAILED_ANCHOR), together with the blocks above it
     *  (BLOCK_FAILED_CHILD), so that no activation can connect a block whose
     *  own anchor is still off Bitcoin's best chain. Returns the blocks marked
     *  BLOCK_FAILED_ANCHOR, lowest first. */
    std::vector<CBlockIndex*> ReconsiderAnchoredBlock(CBlockIndex* pindex,
                                                      const std::function<bool(const CBlockIndex*)>& anchor_ok)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** Recompute pindexBestHeader as the highest-work block still valid up to
     *  BLOCK_VALID_TREE (which excludes any BLOCK_FAILED block). Used after
     *  clearing failure flags during anchor reorg-of-reorg recovery so
     *  best-header is raised onto the recovered branch and its bodies are
     *  re-requested; mirrors the startup recompute in LoadBlockIndex. */
    void RecalculateBestHeader() EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** Tag a block as invalidated by the Bitcoin-anchor watcher (sets the
     *  node-local BLOCK_FAILED_ANCHOR provenance marker and persists it). Called
     *  by AnchorWatchTask right after it InvalidateBlock()s an anchor-orphaned
     *  block, so the marker (NOT generic BLOCK_FAILED_VALID, which `invalidateblock`
     *  and consensus failures also set) can re-seed the recovery worklist on
     *  restart. The matching clear happens in ResetBlockFailureFlags. */
    void MarkAnchorInvalid(CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** SEQUENTIA finality reconciliation: re-scan the whole block index and
     *  (re-)insert every connectable block into setBlockIndexCandidates. The
     *  activation-time finality gate erases rival-branch candidates it skips
     *  (mirroring the missing-data path), so when the reconciliation monitor
     *  releases the finalized point the approved branch must be made a
     *  candidate again before ActivateBestChain can adopt it. ActivateBestChain
     *  also calls it before it releases cs_main with the tip below where the
     *  activation started (a stall after a reorganization's disconnections),
     *  or after a reorganization took the immediately-final block off the
     *  active chain (#450). One O(index) scan per such event. */
    void ReaddBlockIndexCandidates() EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** Replay blocks that aren't fully applied to the database. */
    bool ReplayBlocks();

    /** Whether the chain state needs to be redownloaded due to lack of witness data */
    [[nodiscard]] bool NeedsRedownload() const EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** Ensures we have a genesis block in the block tree, possibly writing one to disk. */
    bool LoadGenesisBlock();

    void PruneBlockIndexCandidates();

    void UnloadBlockIndex() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    /** Check whether we are doing an initial block download (synchronizing from disk or network) */
    bool IsInitialBlockDownload() const;

    /** Find the last common block of this chain and a locator. */
    CBlockIndex* FindForkInGlobalIndex(const CBlockLocator& locator) const EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Make various assertions about the state of the block index.
     *
     * By default this only executes fully when using the Regtest chain; see: fCheckBlockIndex.
     */
    void CheckBlockIndex();

    /** Load the persisted mempool from disk */
    void LoadMempool(const ArgsManager& args);

    /** Update the chain tip based on database information, i.e. CoinsTip()'s best block. */
    bool LoadChainTip() EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    //! Dictates whether we need to flush the cache to disk or not.
    //!
    //! @return the state of the size of the coins cache.
    CoinsCacheSizeState GetCoinsCacheSizeState() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    CoinsCacheSizeState GetCoinsCacheSizeState(
        size_t max_coins_cache_size_bytes,
        size_t max_mempool_size_bytes) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    std::string ToString() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

private:
bool ActivateBestChainStep(BlockValidationState& state, CBlockIndex* pindexMostWork, const std::shared_ptr<const CBlock>& pblock, bool& fInvalidFound, ConnectTrace& connectTrace, bool& fStall) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_mempool->cs);
    bool ConnectTip(BlockValidationState& state, CBlockIndex* pindexNew, const std::shared_ptr<const CBlock>& pblock, ConnectTrace& connectTrace, DisconnectedBlockTransactions& disconnectpool, bool& fStall, bool reorg_pending) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_mempool->cs);

    void InvalidBlockFound(CBlockIndex* pindex, const BlockValidationState& state) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    //! Forget stored block bodies that turned out not to match their hashes (a
    //! bad PoS certificate) or came solely from a peer whose rival branch failed,
    //! so any valid hash can still be fetched again instead of marked failed.
    void DiscardBlockData(CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    void DiscardBlocksData(const std::vector<CBlockIndex*>& blocks) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    friend class PosRivalVerifier;
    friend struct PosFinalityTestAccess;
    struct FinalityWalk;
    struct FinalityBudget {
        int remaining{32};
        bool paused{false}; //!< the walk stopped because the budget was used up
        std::chrono::steady_clock::time_point deadline{std::chrono::steady_clock::now()+std::chrono::milliseconds{100}};
        bool Available() const { return remaining > 0 && std::chrono::steady_clock::now() < deadline; }
    };
    std::shared_ptr<FinalityWalk> m_finality_walk;
    std::set<const CBlockIndex*> m_verified_branches;
    const CBlockIndex* m_pruned_floor{nullptr};
    void ResetFinalityBranches() EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    //! With `rival`, the walk is kept there instead, also once it reaches the
    //! tip, so that the next block of the same branch continues it.
    bool CheckFinalityBranch(CBlockIndex* tip, FinalityBudget& budget, std::shared_ptr<FinalityWalk>* rival = nullptr) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** Blocks of branches that leave out this node's last final block. Their
     *  final proofs need the committees of the branch, known only once it has
     *  been replayed. The replay works on scratch state, in slices, and yields
     *  most of the time to everything else. A block leaves this list once
     *  replayed, and the finality store remembers that. */
    struct Rival {
        uint64_t order;              //!< of arrival
        bool escape;
        int64_t retry{0}, delay{0};  //!< after a replay that could not judge it
    };
    std::map<CBlockIndex*,Rival> m_rivals;
    uint64_t m_rival_order{0};
    bool m_rivals_loaded{false};
    //! One walk for the blocks of a quorum and one for escape blocks, so that
    //! neither makes the other start over. Together they fit in the coins cache.
    std::array<std::shared_ptr<FinalityWalk>,2> m_rival_walks;
    //! When a quorum's block and an escape block may be replayed next, and when
    //! to look for one again.
    int64_t m_rival_next{0}, m_rival_escape_next{0}, m_rival_check{0};
    //! Height of this node's last final block, -1 if there is none.
    int LastFinalHeight() EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    bool RivalBranch(const CBlockIndex& block, int last_final) const EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    bool PosReplayed(const CBlockIndex& block) const EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    void AddRival(CBlockIndex& block, bool escape) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    bool RivalEscape(const CBlockIndex& block) const EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    bool RivalTooDeep(const CBlockIndex& block) const EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    bool RivalWalkLeadsTo(const FinalityWalk* walk, const CBlockIndex& block, const CBlockIndex& fork) const EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    //! Free the walk for escape blocks, then the other one, if they are too large.
    void LimitRivalWalks() EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    //! Keep the walks' views as they are while `changes` go to the active one.
    void PreserveRivalWalks(const CCoinsViewCache& changes) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    CBlockIndex* NextRival(int64_t now_ms) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    bool ReplayRivals() EXCLUSIVE_LOCKS_REQUIRED(cs_main);
public:
    /** Look again at every stored rival branch: one dropped before may count now. */
    void PosReloadRivals() EXCLUSIVE_LOCKS_REQUIRED(cs_main) { m_rivals_loaded = false; m_rival_check = 0; }
    /** Whether a slice of the replay of rival branches is due. */
    bool PosRivalReplayDue(int64_t now_ms) const EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** Whether the block is on a branch that leaves out this node's last final
     *  block and parts at a height where the conflict rule applies. Any other
     *  branch is downloaded and followed as usual. */
    bool PosRivalBranch(const CBlockIndex& block) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** Whether the block's branch keeps this node's last final block, if any. */
    bool PosKeepsFinal(const CBlockIndex& block) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** Whether to ask a peer for the body of this block of a rival branch. */
    bool PosRivalWanted(const CBlockIndex& block) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
private:
    CBlockIndex* FinalityCandidate() EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    CBlockIndex* FindMostWorkChain() EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /** SEQUENTIA: does the immediate-finality gate refuse to ACTIVATE this
     *  candidate — i.e. does it fork at or below the immediately-finalized
     *  block, with no reconciliation release covering it?
     *
     *  Asked in two places, which is why it is a function: FindMostWorkChain
     *  skips (and erases) such candidates, and CheckBlockIndex has to know that
     *  their absence from setBlockIndexCandidates is deliberate rather than
     *  corruption. The two must never drift apart. */
    bool PosFinalityGateRefuses(const CBlockIndex* pindex) const EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    friend void PosSetCertified(ChainstateManager& chainman, CBlockIndex* pindex, std::optional<bool> verdict);
    void ReceivedBlockTransactions(const CBlock& block, CBlockIndex* pindexNew, const FlatFilePos& pos) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    bool RollforwardBlock(const CBlockIndex* pindex, CCoinsViewCache& inputs) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    void CheckForkWarningConditions() EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    void InvalidChainFound(CBlockIndex* pindexNew) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    //! Indirection necessary to make lock annotations work with an optional mempool.
    RecursiveMutex* MempoolMutex() const LOCK_RETURNED(m_mempool->cs)
    {
        return m_mempool ? &m_mempool->cs : nullptr;
    }

    /**
     * Make mempool consistent after a reorg, by re-adding or recursively erasing
     * disconnected block transactions from the mempool, and also removing any
     * other transactions from the mempool that are no longer valid given the new
     * tip/height.
     *
     * Note: we assume that disconnectpool only contains transactions that are NOT
     * confirmed in the current chain nor already in the mempool (otherwise,
     * in-mempool descendants of such transactions would be removed).
     *
     * Passing fAddToMempool=false will skip trying to add the transactions back,
     * and instead just erase from the mempool as needed.
     *
     * SEQUENTIA: `final_tip` is where a reorganization that disconnects block by
     * block will end. A claim whose payment proof links to an anchor above that
     * tip's anchor can never be valid there, so it is held for re-attachment at
     * once instead of being admitted while the tip still records that anchor and
     * evicted again when the last block goes.
     */
    void MaybeUpdateMempoolForReorg(
        DisconnectedBlockTransactions& disconnectpool,
        bool fAddToMempool, const CBlockIndex* final_tip = nullptr) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_mempool->cs);

    /** Check warning conditions and do some notifications on new chain tip set. */
    void UpdateTip(const CBlockIndex* pindexNew)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    friend ChainstateManager;
};

/**
 * Provides an interface for creating and interacting with one or two
 * chainstates: an IBD chainstate generated by downloading blocks, and
 * an optional snapshot chainstate loaded from a UTXO snapshot. Managed
 * chainstates can be maintained at different heights simultaneously.
 *
 * This class provides abstractions that allow the retrieval of the current
 * most-work chainstate ("Active") as well as chainstates which may be in
 * background use to validate UTXO snapshots.
 *
 * Definitions:
 *
 * *IBD chainstate*: a chainstate whose current state has been "fully"
 *   validated by the initial block download process.
 *
 * *Snapshot chainstate*: a chainstate populated by loading in an
 *    assumeutxo UTXO snapshot.
 *
 * *Active chainstate*: the chainstate containing the current most-work
 *    chain. Consulted by most parts of the system (net_processing,
 *    wallet) as a reflection of the current chain and UTXO set.
 *    This may either be an IBD chainstate or a snapshot chainstate.
 *
 * *Background IBD chainstate*: an IBD chainstate for which the
 *    IBD process is happening in the background while use of the
 *    active (snapshot) chainstate allows the rest of the system to function.
 */
class ChainstateManager
{
private:
    //! The chainstate used under normal operation (i.e. "regular" IBD) or, if
    //! a snapshot is in use, for background validation.
    //!
    //! Its contents (including on-disk data) will be deleted *upon shutdown*
    //! after background validation of the snapshot has completed. We do not
    //! free the chainstate contents immediately after it finishes validation
    //! to cautiously avoid a case where some other part of the system is still
    //! using this pointer (e.g. net_processing).
    //!
    //! Once this pointer is set to a corresponding chainstate, it will not
    //! be reset until init.cpp:Shutdown().
    //!
    //! This is especially important when, e.g., calling ActivateBestChain()
    //! on all chainstates because we are not able to hold ::cs_main going into
    //! that call.
    std::unique_ptr<CChainState> m_ibd_chainstate GUARDED_BY(::cs_main);

    //! A chainstate initialized on the basis of a UTXO snapshot. If this is
    //! non-null, it is always our active chainstate.
    //!
    //! Once this pointer is set to a corresponding chainstate, it will not
    //! be reset until init.cpp:Shutdown().
    //!
    //! This is especially important when, e.g., calling ActivateBestChain()
    //! on all chainstates because we are not able to hold ::cs_main going into
    //! that call.
    std::unique_ptr<CChainState> m_snapshot_chainstate GUARDED_BY(::cs_main);

    //! Points to either the ibd or snapshot chainstate; indicates our
    //! most-work chain.
    //!
    //! Once this pointer is set to a corresponding chainstate, it will not
    //! be reset until init.cpp:Shutdown().
    //!
    //! This is especially important when, e.g., calling ActivateBestChain()
    //! on all chainstates because we are not able to hold ::cs_main going into
    //! that call.
    CChainState* m_active_chainstate GUARDED_BY(::cs_main) {nullptr};

    //! If true, the assumed-valid chainstate has been fully validated
    //! by the background validation chainstate.
    bool m_snapshot_validated{false};

    CBlockIndex* m_best_invalid;
    friend bool node::BlockManager::LoadBlockIndex(const Consensus::Params&, ChainstateManager&);

    //! Internal helper for ActivateSnapshot().
    [[nodiscard]] bool PopulateAndValidateSnapshot(
        CChainState& snapshot_chainstate,
        CAutoFile& coins_file,
        const node::SnapshotMetadata& metadata);

    /**
     * If a block header hasn't already been seen, call CheckBlockHeader on it, ensure
     * that it doesn't descend from an invalid block, and then add it to m_block_index.
     */
    bool AcceptBlockHeader(
        const CBlockHeader& block,
        BlockValidationState& state,
        const CChainParams& chainparams,
        CBlockIndex** ppindex,
        bool* duplicate = nullptr, bool have_body = false) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    friend CChainState;

public:
    std::thread m_load_block;
    //! A single BlockManager instance is shared across each constructed
    //! chainstate to avoid duplicating block metadata.
    node::BlockManager m_blockman;
    std::shared_ptr<PosFinalityStores> m_pos_stores GUARDED_BY(cs_main);
    PosFinalityStores& FinalityStores() EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * In order to efficiently track invalidity of headers, we keep the set of
     * blocks which we tried to connect and found to be invalid here (ie which
     * were set to BLOCK_FAILED_VALID since the last restart). We can then
     * walk this set and check if a new header is a descendant of something in
     * this set, preventing us from having to walk m_block_index when we try
     * to connect a bad block and fail.
     *
     * While this is more complicated than marking everything which descends
     * from an invalid block as invalid at the time we discover it to be
     * invalid, doing so would require walking all of m_block_index to find all
     * descendants. Since this case should be very rare, keeping track of all
     * BLOCK_FAILED_VALID blocks in a set should be just fine and work just as
     * well.
     *
     * Because we already walk m_block_index in height-order at startup, we go
     * ahead and mark descendants of invalid blocks as FAILED_CHILD at that time,
     * instead of putting things in this set.
     */
    std::set<CBlockIndex*> m_failed_blocks;

    //! SEQUENTIA: the block the Bitcoin-anchor watcher is invalidating right
    //! now. Set from just before its InvalidateBlock until the block carries
    //! BLOCK_FAILED_ANCHOR, so IsAnchorOrphaned also covers that window. On a
    //! deep parent reorg the window lasts seconds: InvalidateBlock disconnects
    //! one block per cs_main hold.
    const CBlockIndex* m_anchor_invalidating GUARDED_BY(::cs_main){nullptr};

    /** SEQUENTIA: per-peer announced tip and bounded stored-rival-block
     *  attribution for finality reconciliation. */
    struct PosRivalPeerTracker {
        static constexpr int64_t LOCAL_SOURCE = -1;
        static constexpr int64_t DISCONNECTED_SOURCE = -2;
        static constexpr int64_t PRODUCER_GOSSIP_SOURCE = -3;
        static constexpr size_t MAX_BLOCKS_PER_PEER = 16384;
        static constexpr size_t MAX_BLOCKS_TOTAL = 131072;
        static constexpr size_t DEFAULT_OUTBOUND_RESERVED = MAX_BLOCKS_TOTAL / 4;

        size_t m_max_blocks_per_peer{MAX_BLOCKS_PER_PEER};
        size_t m_max_blocks_total{MAX_BLOCKS_TOTAL};
        size_t m_outbound_reserved{DEFAULT_OUTBOUND_RESERVED};

        struct PeerBlockQueue {
            std::vector<CBlockIndex*> order;
            size_t head{0};
            std::set<CBlockIndex*> set;
        };

        std::map<int64_t, CBlockIndex*> m_peer_tip;
        std::set<int64_t> m_outbound_peers;
        std::map<const CBlockIndex*, int64_t> m_body_supplier;
        std::map<const CBlockIndex*, std::set<int64_t>> m_block_peers;
        std::map<int64_t, PeerBlockQueue> m_peer_blocks;
        std::set<CBlockIndex*> m_local_blocks;
        std::vector<CBlockIndex*> m_local_order;

        void Clear()
        {
            m_peer_tip.clear();
            m_outbound_peers.clear();
            m_body_supplier.clear();
            m_block_peers.clear();
            m_peer_blocks.clear();
            m_local_blocks.clear();
            m_local_order.clear();
        }
    };
    PosRivalPeerTracker m_pos_rival_peers GUARDED_BY(::cs_main);

    void PosNotePeerAnnouncement(int64_t peer_id, CBlockIndex* pindex, bool from_requested_block) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    void PosNotePeerBlockDelivered(int64_t peer_id, CBlockIndex* pindex, bool was_requested, bool stored_by_peer = false) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    bool PosAdmitPeerBlockForStorage(CBlockIndex* pindex, int64_t source_id, bool allow_cap_bypass, bool& newly_attributed) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    void PosNoteBlockStored(CBlockIndex* pindex, int64_t source_id) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    void PosNoteLocalAnnouncement(CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    void PosNoteBlockConnected(CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    void PosNoteBlockDiscarded(CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    void PosForgetPeer(int64_t peer_id, const std::function<void(const uint256&)>& on_block_forgotten = {}) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    bool PosIsPeerTracked(int64_t peer_id) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return m_pos_rival_peers.m_peer_tip.count(peer_id) > 0;
    }
    int64_t PosGetBlockBodySupplier(const CBlockIndex* pindex) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    CBlockIndex* PosGetLocalRivalTip() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    std::vector<CBlockIndex*> PosDropFailedSourcesBlocks(
        CChainState& chainstate,
        CBlockIndex* failed_block,
        const std::vector<int64_t>& culpable_sources,
        const std::set<int64_t>& failed_in_pass,
        const std::set<const CBlockIndex*>& validated_in_pass) EXCLUSIVE_LOCKS_REQUIRED(::cs_main);
    void PosNotePeerOutbound(int64_t peer_id, bool is_outbound) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        if (peer_id < 0) return;
        if (is_outbound) {
            m_pos_rival_peers.m_outbound_peers.insert(peer_id);
        } else {
            m_pos_rival_peers.m_outbound_peers.erase(peer_id);
        }
    }
    void PosSetRivalTrackingCapsForTesting(size_t max_per_peer, size_t max_total, size_t outbound_reserved = 0) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        m_pos_rival_peers.m_max_blocks_per_peer = max_per_peer;
        m_pos_rival_peers.m_max_blocks_total = max_total;
        m_pos_rival_peers.m_outbound_reserved = std::min(outbound_reserved, max_total);
    }
    size_t PosTrackedRivalBlocksForTesting() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main) { return m_pos_rival_peers.m_block_peers.size(); }
    size_t PosPeerTrackedBlockCountForTesting(int64_t peer_id) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        auto it = m_pos_rival_peers.m_peer_blocks.find(peer_id);
        return it != m_pos_rival_peers.m_peer_blocks.end() ? it->second.set.size() : 0;
    }
    size_t PosTrackedPeerCountForTesting() const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        return m_pos_rival_peers.m_peer_tip.size() + m_pos_rival_peers.m_peer_blocks.size();
    }

    /** SEQUENTIA: whether failed block pindex is failed only because the anchor
     *  watcher orphaned it, or an ancestor, after a parent-chain reorganization
     *  (rather than for a consensus failure or an operator's invalidateblock).
     *  See the definition for why peers relaying on such blocks are not
     *  misbehaving. */
    bool IsAnchorOrphaned(const CBlockIndex* pindex) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! The total number of bytes available for us to use across all in-memory
    //! coins caches. This will be split somehow across chainstates.
    int64_t m_total_coinstip_cache{0};
    //
    //! The total number of bytes available for us to use across all leveldb
    //! coins databases. This will be split somehow across chainstates.
    int64_t m_total_coinsdb_cache{0};

    //! Instantiate a new chainstate and assign it based upon whether it is
    //! from a snapshot.
    //!
    //! @param[in] mempool              The mempool to pass to the chainstate
    //                                  constructor
    //! @param[in] snapshot_blockhash   If given, signify that this chainstate
    //!                                 is based on a snapshot.
    CChainState& InitializeChainstate(
        CTxMemPool* mempool,
        const std::optional<uint256>& snapshot_blockhash = std::nullopt)
        LIFETIMEBOUND EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Get all chainstates currently being used.
    std::vector<CChainState*> GetAll();

    //! Construct and activate a Chainstate on the basis of UTXO snapshot data.
    //!
    //! Steps:
    //!
    //! - Initialize an unused CChainState.
    //! - Load its `CoinsViews` contents from `coins_file`.
    //! - Verify that the hash of the resulting coinsdb matches the expected hash
    //!   per assumeutxo chain parameters.
    //! - Wait for our headers chain to include the base block of the snapshot.
    //! - "Fast forward" the tip of the new chainstate to the base of the snapshot,
    //!   faking nTx* block index data along the way.
    //! - Move the new chainstate to `m_snapshot_chainstate` and make it our
    //!   ChainstateActive().
    [[nodiscard]] bool ActivateSnapshot(
        CAutoFile& coins_file, const node::SnapshotMetadata& metadata, bool in_memory);

    //! The most-work chain.
    CChainState& ActiveChainstate() const;
    CChain& ActiveChain() const { return ActiveChainstate().m_chain; }
    int ActiveHeight() const { return ActiveChain().Height(); }
    CBlockIndex* ActiveTip() const { return ActiveChain().Tip(); }

    node::BlockMap& BlockIndex() EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        AssertLockHeld(::cs_main);
        return m_blockman.m_block_index;
    }

    //! @returns true if a snapshot-based chainstate is in use. Also implies
    //!          that a background validation chainstate is also in use.
    bool IsSnapshotActive() const;

    std::optional<uint256> SnapshotBlockhash() const;

    //! Is there a snapshot in use and has it been fully validated?
    bool IsSnapshotValidated() const { return m_snapshot_validated; }

    /**
     * Process an incoming block. This only returns after the best known valid
     * block is made active. Note that it does not, however, guarantee that the
     * specific block passed to it has been checked for validity!
     *
     * If you want to *possibly* get feedback on whether block is valid, you must
     * install a CValidationInterface (see validationinterface.h) - this will have
     * its BlockChecked method called whenever *any* block completes validation.
     *
     * Note that we guarantee that either the proof-of-work is valid on block, or
     * (and possibly also) BlockChecked will have been called.
     *
     * May not be called in a validationinterface callback.
     *
     * @param[in]   block The block we want to process.
     * @param[in]   force_processing Process this block even if unrequested; used for non-network block sources.
     * @param[out]  new_block A boolean which is set to indicate if the block was first received via this call
     * @returns     If the block was processed, independently of block validity
     */
    bool ProcessNewBlock(const CChainParams& chainparams, const std::shared_ptr<const CBlock>& block, bool force_processing, bool* new_block) LOCKS_EXCLUDED(cs_main);

    /**
     * SEQUENTIA: whether a block body a peer delivers, or a compact block it
     * could be rebuilt from, may be worked on at all: from the finality height
     * the certificate in its header meets the check a header announcement
     * meets, before the body itself is looked at.
     *
     * Reads only. It adds no block-index entry, writes nothing and marks
     * nothing invalid. A header with no known parent, one marked failed or on
     * a failed parent, and one whose body is already held are let through to
     * the checks that have the verdict on them.
     *
     * @param[in]  header    The header the peer delivered, with its certificate.
     * @param[in]  requested Whether this node asked that peer for the body.
     * @param[out] state     The reason, when the answer is no.
     */
    bool PosPrecheckPeerBlock(const CBlockHeader& header, bool requested, BlockValidationState& state) const EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Process incoming block headers.
     *
     * May not be called in a
     * validationinterface callback.
     *
     * @param[in]  block The block headers themselves
     * @param[out] state This may be set to an Error state if any error occurred processing them
     * @param[in]  chainparams The params for the chain we want to connect to
     * @param[out] ppindex If set, the pointer will be set to point to the last new block index object for the given headers
     */
    bool ProcessNewBlockHeaders(const std::vector<CBlockHeader>& block, BlockValidationState& state, const CChainParams& chainparams, const CBlockIndex** ppindex = nullptr, bool* all_duplicate = nullptr) LOCKS_EXCLUDED(cs_main);

    /**
     * Try to add a transaction to the memory pool.
     *
     * @param[in]  tx              The transaction to submit for mempool acceptance.
     * @param[in]  test_accept     When true, run validation checks but don't submit to mempool.
     */
    [[nodiscard]] MempoolAcceptResult ProcessTransaction(const CTransactionRef& tx, bool test_accept=false)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    //! Load the block tree and coins database from disk, initializing state if we're running with -reindex
    bool LoadBlockIndex() EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    //! Unload block index and chain data before shutdown.
    void Unload() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    //! Clear (deconstruct) chainstate data.
    void Reset();

    //! Check to see if caches are out of balance and if so, call
    //! ResizeCoinsCaches() as needed.
    void MaybeRebalanceCaches() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

    ~ChainstateManager() {
        LOCK(::cs_main);
        UnloadBlockIndex(/* mempool */ nullptr, *this);
        Reset();
    }
};

using FopenFn = std::function<FILE*(const fs::path&, const char*)>;

/** Dump the mempool to disk. */
bool DumpMempool(const CTxMemPool& pool, FopenFn mockable_fopen_function = fsbridge::fopen, bool skip_file_commit = false);

/** Load the mempool from disk. */
bool LoadMempool(CTxMemPool& pool, CChainState& active_chainstate, FopenFn mockable_fopen_function = fsbridge::fopen);

/**
 * Return the expected assumeutxo value for a given height, if one exists.
 *
 * @param[in] height Get the assumeutxo value for this height.
 *
 * @returns empty if no assumeutxo configuration exists for the given height.
 */
const AssumeutxoData* ExpectedAssumeutxo(const int height, const CChainParams& params);

void ForceUntrimHeader(const CBlockIndex *pindex_);
#endif // BITCOIN_VALIDATION_H
