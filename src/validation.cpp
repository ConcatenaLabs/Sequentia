// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <validation.h>

#include <anchor.h>
#include <script/btcpayment.h>
#include <arith_uint256.h>
#include <asset.h>
#include <chain.h>
#include <chainparams.h>
#include <checkqueue.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/tx_check.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <cuckoocache.h>
#include <deploymentstatus.h>
#include <exchangerates.h>
#include <flatfile.h>
#include <hash.h>
#include <index/blockfilterindex.h>
#include <logging.h>
#include <logging/timer.h>
#include <mainchainrpc.h>
#include <node/blockstorage.h>
#include <node/coinstats.h>
#include <node/ui_interface.h>
#include <pegins.h>
#include <node/utxo_snapshot.h>
#include <policy/btcpaywait.h>
#include <policy/policy.h>
#include <policy/rbf.h>
#include <policy/settings.h>
#include <bls.h>
#include <musig.h>
#include <pos.h>
#include <pos_finality_consensus.h>
#include <pos_finality_store.h>
#include <pos_auto_checkpoint.h>
#include <pos_finality_forkchoice.h>
#include <chainparamsbase.h>
#include <pos_cert_service.h>
#include <pos_signing_record.h>
#include <vrf.h>
#include <policy/value.h>
#include <primitives/block.h>
#include <primitives/transaction.h>
#include <script/pegins.h>
#include <random.h>
#include <reverse_iterator.h>
#include <script/script.h>
#include <script/sigcache.h>
#include <shutdown.h>
#include <supervision.h>
#include <supervision_submit.h>
#include <signet.h>
#include <timedata.h>
#include <tinyformat.h>
#include <txdb.h>
#include <txmempool.h>
#include <uint256.h>
#include <undo.h>
#include <util/check.h> // For NDEBUG compile time check
#include <util/hasher.h>
#include <util/moneystr.h>
#include <util/overflow.h>
#include <util/rbf.h>
#include <util/strencodings.h>
#include <util/system.h>
#include <util/trace.h>
#include <util/translation.h>
#include <validationinterface.h>
#include <warnings.h>

// ELEMENTS
#include <block_proof.h> // CheckChallenge, CheckProof
#include <dynafed.h>

#include <algorithm>
#include <deque>
#include <functional>
#include <limits>
#include <unordered_map>
#include <atomic>
#include <chrono>
#include <numeric>
#include <optional>
#include <string>
#include <tuple>

#include <boost/algorithm/string/replace.hpp>

using node::BLOCKFILE_CHUNK_SIZE;
using node::BlockManager;
using node::BlockMap;
using node::CBlockIndexWorkComparator;
using node::CCoinsStats;
using node::CoinStatsHashType;
using node::GetUTXOStats;
using node::OpenBlockFile;
using node::ReadBlockFromDisk;
using node::SnapshotMetadata;
using node::UNDOFILE_CHUNK_SIZE;
using node::UndoReadFromDisk;
using node::UnlinkPrunedFiles;
using node::fHavePruned;
using node::fImporting;
using node::fPruneMode;
using node::fReindex;
using node::nPruneTarget;

#define MICRO 0.000001
#define MILLI 0.001

/**
 * An extra transaction can be added to a package, as long as it only has one
 * ancestor and is no larger than this. Not really any reason to make this
 * configurable as it doesn't materially change DoS parameters.
 */
static const unsigned int EXTRA_DESCENDANT_TX_SIZE_LIMIT = 10000;
/** Maximum kilobytes for transactions to store for processing during reorg */
static const unsigned int MAX_DISCONNECTED_TX_POOL_SIZE = 20000;
/** Time to wait between writing blocks/block index to disk. */
static constexpr std::chrono::minutes DATABASE_WRITE_INTERVAL{5};
/** Time to wait between flushing chainstate to disk. */
static constexpr std::chrono::hours DATABASE_FLUSH_INTERVAL{24};
/** Maximum age of our tip for us to be considered current for fee estimation */
static constexpr std::chrono::hours MAX_FEE_ESTIMATION_TIP_AGE{3};
const std::vector<std::string> CHECKLEVEL_DOC {
    "level 0 reads the blocks from disk",
    "level 1 verifies block validity",
    "level 2 verifies undo data",
    "level 3 checks disconnection of tip blocks",
    "level 4 tries to reconnect the blocks",
    "each level includes the checks of the previous levels",
};

bool CBlockIndexWorkComparator::operator()(const CBlockIndex *pa, const CBlockIndex *pb) const {
    // First sort by most total work, ...
    if (pa->nChainWork > pb->nChainWork) return false;
    if (pa->nChainWork < pb->nChainWork) return true;

    // SEQUENTIA PoS (whitepaper §3.8): among equal-work (same-height) blocks,
    // prefer a certified block (a full committee quorum) to an uncertified one
    // (an escaping-stall or leader-only block), then the LOWER leader VRF
    // score, then the LOWER block hash, before falling back to first-seen.
    //
    // Never the raw countersignature count. In the BLS forms the certificate
    // is outside the block hash and any node holding a quorum of shares can
    // assemble one, so one block reaches different nodes with certificates of
    // different sizes, and each node keeps the count of the first it saw. Two
    // nodes holding the same two certified siblings could then rank them
    // oppositely, finalize opposite blocks once the observation window closed,
    // and stay split. Certified means the certificate carries the quorum of
    // the stake state the block's PARENT leaves, never of the observing node's
    // tip, so it is the same on every node holding the block, its parent and
    // the certificate: every valid certificate of a block that cannot escape a
    // stall carries that quorum, and only a block that may escape one has its
    // count judged, against that same parent quorum (CBlockIndex::
    // m_pos_certified). Siblings share the parent and so the quorum; measured
    // against each node's own tip, a sibling that changes the committee would
    // be certified on one node and not on another. A certified
    // block is final against every sibling once its window has passed,
    // however many members a sibling's certificate names (the immediate-
    // finality gate, ContextualCheckBlockHeader); the window exists so that
    // every node holding both certificates picks the same one first.
    if (g_con_pos) {
        if (!pa->m_pos_certified && pb->m_pos_certified) return true;
        if (pa->m_pos_certified && !pb->m_pos_certified) return false;
        // On equal certification, the LOWER leader VRF score wins (whitepaper
        // §3.8). The VRF result is the ultimate truth here: there is deliberately
        // NO anchor-freshness key in the fork choice. In an immediate-finality
        // system a fork-choice rule keyed on the Bitcoin anchor could let a fresh
        // Bitcoin block reorder — even overwrite — already-certified blocks, which
        // must never happen (a quorum-certified block is final; see the
        // immediate-finality gate in ContextualCheckBlockHeader). Cross-chain-swap
        // freshness is instead delivered *inside* the committee round: members
        // preferentially sign the freshest-anchored proposal so it reaches the
        // quorum first and is the block that gets
        // finalized — never by reorging one that already did (doc 10 §7).
        if (pa->m_pos_vrf_score > pb->m_pos_vrf_score) return true;  // higher beta is worse
        if (pa->m_pos_vrf_score < pb->m_pos_vrf_score) return false;
        // On an equal VRF score, converge on the LOWER block hash. Unlike
        // nSequenceId below (node-local first-seen order, which two honest nodes
        // can observe differently), the block hash is globally deterministic, so
        // every honest node breaks the tie identically and two equally-certified
        // same-height blocks cannot persist as a network split (the rare
        // asymmetric-liveness stall). This deliberately does NOT add any
        // reconciliation rule that reorders certified blocks by height or arrival
        // frequency: such a rule would let an attacker outrun the honest chain
        // from the last checkpoint by spamming certified blocks at a higher
        // frequency to reach a greater height, a safety break far worse than the
        // rare liveness stall it would paper over. The stall reduces liveness
        // only (never safety), self-resolves in the common case, and is otherwise
        // trivially operator-recoverable; this deterministic hash tie-break just
        // gives every node the same single answer without opening that hole.
        // uint256 (base_blob) defines operator< but not operator>, so express the
        // comparison with < only. hash_b < hash_a means pa has the higher hash and
        // is the worse (later-ordered) candidate; the LOWER block hash wins.
        const uint256 hash_a = pa->GetBlockHash();
        const uint256 hash_b = pb->GetBlockHash();
        if (hash_b < hash_a) return true;   // pa has the higher hash -> worse; lower hash wins
        if (hash_a < hash_b) return false;
    }

    // ... then by earliest time received, ...
    if (pa->nSequenceId < pb->nSequenceId) return false;
    if (pa->nSequenceId > pb->nSequenceId) return true;

    // Use pointer address as tie breaker (should only happen with blocks
    // loaded from disk, as those all have id 0).
    if (pa < pb) return false;
    if (pa > pb) return true;

    // Identical blocks.
    return false;
}

/**
 * Mutex to guard access to validation specific variables, such as reading
 * or changing the chainstate.
 *
 * This may also need to be locked when updating the transaction pool, e.g. on
 * AcceptToMemoryPool. See CTxMemPool::cs comment for details.
 *
 * The transaction pool has a separate lock to allow reading from it and the
 * chainstate at the same time.
 */
RecursiveMutex cs_main;

CBlockIndex *pindexBestHeader = nullptr;
Mutex g_best_block_mutex;
std::condition_variable g_best_block_cv;
uint256 g_best_block;
bool g_parallel_script_checks{false};
bool fRequireStandard = true;
bool fCheckBlockIndex = false;
bool fCheckpointsEnabled = DEFAULT_CHECKPOINTS_ENABLED;
int64_t nMaxTipAge = DEFAULT_MAX_TIP_AGE;

uint256 hashAssumeValid;
arith_uint256 nMinimumChainWork;

CFeeRate minRelayTxFee = CFeeRate(DEFAULT_MIN_RELAY_TX_FEE);

CBlockIndex* CChainState::FindForkInGlobalIndex(const CBlockLocator& locator) const
{
    AssertLockHeld(cs_main);

    // Find the latest block common to locator and chain - we expect that
    // locator.vHave is sorted descending by height.
    for (const uint256& hash : locator.vHave) {
        CBlockIndex* pindex{m_blockman.LookupBlockIndex(hash)};
        if (pindex) {
            if (m_chain.Contains(pindex)) {
                return pindex;
            }
            if (pindex->GetAncestor(m_chain.Height()) == m_chain.Tip()) {
                return m_chain.Tip();
            }
        }
    }
    return m_chain.Genesis();
}

bool CheckInputScripts(const CTransaction& tx, TxValidationState& state,
                       const CCoinsViewCache& inputs, unsigned int flags, bool cacheSigStore,
                       bool cacheFullScriptStore, PrecomputedTransactionData& txdata,
                       std::vector<CCheck*>* pvChecks = nullptr)
                       EXCLUSIVE_LOCKS_REQUIRED(cs_main);

bool CheckFinalTx(const CBlockIndex* active_chain_tip, const CTransaction &tx, int flags)
{
    AssertLockHeld(cs_main);
    assert(active_chain_tip); // TODO: Make active_chain_tip a reference

    // By convention a negative value for flags indicates that the
    // current network-enforced consensus rules should be used. In
    // a future soft-fork scenario that would mean checking which
    // rules would be enforced for the next block and setting the
    // appropriate flags. At the present time no soft-forks are
    // scheduled, so no flags are set.
    flags = std::max(flags, 0);

    // CheckFinalTx() uses active_chain_tip.Height()+1 to evaluate
    // nLockTime because when IsFinalTx() is called within
    // AcceptBlock(), the height of the block *being*
    // evaluated is what is used. Thus if we want to know if a
    // transaction can be part of the *next* block, we need to call
    // IsFinalTx() with one more than active_chain_tip.Height().
    const int nBlockHeight = active_chain_tip->nHeight + 1;

    // BIP113 requires that time-locked transactions have nLockTime set to
    // less than the median time of the previous block they're contained in.
    // When the next block is created its previous block will be the current
    // chain tip, so we use that to calculate the median time passed to
    // IsFinalTx() if LOCKTIME_MEDIAN_TIME_PAST is set.
    const int64_t nBlockTime = (flags & LOCKTIME_MEDIAN_TIME_PAST)
                             ? active_chain_tip->GetMedianTimePast()
                             : GetAdjustedTime();

    return IsFinalTx(tx, nBlockHeight, nBlockTime);
}

bool CheckSequenceLocks(CBlockIndex* tip,
                        const CCoinsView& coins_view,
                        const CTransaction& tx,
                        int flags,
                        LockPoints* lp,
                        bool useExistingLockPoints)
{
    assert(tip != nullptr);

    CBlockIndex index;
    index.pprev = tip;
    // CheckSequenceLocks() uses active_chainstate.m_chain.Height()+1 to evaluate
    // height based locks because when SequenceLocks() is called within
    // ConnectBlock(), the height of the block *being*
    // evaluated is what is used.
    // Thus if we want to know if a transaction can be part of the
    // *next* block, we need to use one more than active_chainstate.m_chain.Height()
    index.nHeight = tip->nHeight + 1;

    std::pair<int, int64_t> lockPair;
    if (useExistingLockPoints) {
        assert(lp);
        lockPair.first = lp->height;
        lockPair.second = lp->time;
    }
    else {
        std::vector<int> prevheights;
        prevheights.resize(tx.vin.size());
        for (size_t txinIndex = 0; txinIndex < tx.vin.size(); txinIndex++) {
            const CTxIn& txin = tx.vin[txinIndex];
            // pegins should not restrict validity of sequence locks
            if (txin.m_is_pegin) {
                prevheights[txinIndex] = -1;
                continue;
            }

            Coin coin;
            if (!coins_view.GetCoin(txin.prevout, coin)) {
                return error("%s: Missing input", __func__);
            }
            if (coin.nHeight == MEMPOOL_HEIGHT) {
                // Assume all mempool transaction confirm in the next block
                prevheights[txinIndex] = tip->nHeight + 1;
            } else {
                prevheights[txinIndex] = coin.nHeight;
            }
        }
        lockPair = CalculateSequenceLocks(tx, flags, prevheights, index);
        if (lp) {
            lp->height = lockPair.first;
            lp->time = lockPair.second;
            // Also store the hash of the block with the highest height of
            // all the blocks which have sequence locked prevouts.
            // This hash needs to still be on the chain
            // for these LockPoint calculations to be valid
            // Note: It is impossible to correctly calculate a maxInputBlock
            // if any of the sequence locked inputs depend on unconfirmed txs,
            // except in the special case where the relative lock time/height
            // is 0, which is equivalent to no sequence lock. Since we assume
            // input height of tip+1 for mempool txs and test the resulting
            // lockPair from CalculateSequenceLocks against tip+1.  We know
            // EvaluateSequenceLocks will fail if there was a non-zero sequence
            // lock on a mempool input, so we can use the return value of
            // CheckSequenceLocks to indicate the LockPoints validity
            int maxInputHeight = 0;
            for (const int height : prevheights) {
                // Can ignore mempool inputs since we'll fail if they had non-zero locks
                if (height != tip->nHeight+1) {
                    maxInputHeight = std::max(maxInputHeight, height);
                }
            }
            lp->maxInputBlock = tip->GetAncestor(maxInputHeight);
        }
    }
    return EvaluateSequenceLocks(index, lockPair);
}

// Returns the script flags which should be checked for a given block
static unsigned int GetBlockScriptFlags(const CBlockIndex* pindex, const Consensus::Params& chainparams);
static unsigned int WithRecordsV2For(unsigned int flags, int height, const Consensus::Params& params);

// SEQUENTIA: the records of non-peg-in inputs' witness slots, against the chain
// (doc/sequentia/bitcoin-payment-proof.md, section 4). `index` is the block being
// connected (in_block) or the chain tip (mempool); coins are looked up in `view`.
// The verdict is a pure function of the chain (no Bitcoin daemon is asked).
enum class BtcPayVerdict { OK, INVALID };

//! SEQUENTIA: whether Bitcoin block `hash` at height `a` is an anchor recorded by
//! `index` or one of its ancestors. Anchor heights never decrease along a chain
//! and an unchanged height carries an unchanged hash (rule R2), so the first
//! ancestor anchored at or above `a` decides. That block must also be the first
//! to record `hash`: a block repeating its parent's anchor hash at a larger
//! height is valid where R2's converse is not consensus (before
//! pos_hardening_height), and would otherwise lend that hash a false height.
//! A pure function of this branch.
static bool AnchorRecordedOnBranch(const CBlockIndex* index, uint32_t a, const uint256& hash)
{
    if (index == nullptr || index->m_anchor_height < a) return false;
    int lo = 0, hi = index->nHeight;
    while (lo < hi) {
        const int mid = lo + (hi - lo) / 2;
        if (index->GetAncestor(mid)->m_anchor_height >= a) hi = mid; else lo = mid + 1;
    }
    const CBlockIndex* first = index->GetAncestor(lo);
    return first->m_anchor_height == a && first->m_anchor_hash == hash &&
           (first->pprev == nullptr || first->pprev->m_anchor_hash != hash);
}

//! SEQUENTIA: the claims waiting to have a proof re-attached (doc 6.3). Each
//! holds the one transaction it was held with: the one the mempool evicted, the
//! one a disconnected block returned, or the pooled one a block displaced. No
//! other variant of a transaction id is kept: when the payment that transaction
//! proves has left Bitcoin's chain, the search by paid script looks, in the
//! recent window, for another payment to the script of an output its witness
//! names. What that misses is the claimant's to resubmit (doc 6.2).
//! Claims waiting for re-attachment (doc 6.3). The set holds every claim the
//! blocks disconnected by a Bitcoin reorganization BTCPAY_COVERED_BTC_DEPTH
//! blocks deep can carry. A claim of an attacker's own rides in those blocks and
//! the reorganization refunds its fee, so fees price nothing here: only the
//! block space such claims take bounds them. Within the limits, claims are held
//! by fee per virtual byte (the lowest dropped for a newcomer paying more), each
//! for one search window of Bitcoin blocks, and forgotten at once when a coin
//! they spend with a record is spent on the active chain.
static constexpr int64_t BTCPAY_COVERED_BTC_DEPTH = 10;
static constexpr int64_t BTCPAY_BTC_BLOCK_SECONDS = 600;
//! The smallest claim a block can hold: one input whose leaf only reads a proof
//! (a 3-byte script and a 33-byte control block), the fee output alone, and a
//! record (178 bytes) over a 60-byte payment, branches of depth 1 and no link:
//! 96 bytes outside the witness and about 305 in it, 172 virtual bytes. A
//! smaller figure only makes the set larger.
static constexpr int64_t BTCPAY_MIN_CLAIM_VSIZE = 160;
//! What a held entry costs in memory besides its transaction: its node in two
//! maps, its key and its lock outpoints.
static constexpr int64_t BTCPAY_PENDING_ENTRY_BYTES = 256;
static constexpr int BTCPAY_PENDING_WINDOW = 144;
//! A lighter proof replaces a pooled one of the same transaction id only when
//! it is lighter by at least this fraction of the pooled weight (6.2).
static constexpr int64_t BTCPAY_LIGHTER_NUM = 1;
static constexpr int64_t BTCPAY_LIGHTER_DEN = 4;
//! What the pool carries on one spend that read only an anchor floor: the
//! spend and everything pooled that descends from it, in virtual bytes. A
//! spend that reads a payment proof takes that coin whatever either pays
//! (6.2), so this is the weight one such replacement can evict that nothing
//! pays the relay of.
static constexpr int64_t BTCPAY_FLOOR_PACKAGE_VSIZE = 10000;
static int64_t BtcPayFloorPackageLimit()
{
    static const int64_t limit = std::max<int64_t>(1, gArgs.GetIntArg("-btcpayfloorpackage", BTCPAY_FLOOR_PACKAGE_VSIZE));
    return limit;
}
//! What one floor-only spend may carry once a transaction of `vsize` virtual
//! bytes with `ancestors` unconfirmed ancestors joins it: the bound, and one
//! further child with no other unconfirmed parent, as the descendant limits let
//! one through, so that what one party to a shared spend adds cannot keep the
//! other party's child out.
static int64_t BtcPayFloorPackageBound(size_t ancestors, int64_t vsize)
{
    const int64_t extra{EXTRA_DESCENDANT_TX_SIZE_LIMIT};
    return BtcPayFloorPackageLimit() + (ancestors == 1 && vsize <= extra ? extra : 0);
}
static Mutex g_btcpay_pending_mutex;
//! The waiting set's memory: each entry's own cost and its transaction's bytes.
static int64_t g_btcpay_pending_bytes GUARDED_BY(g_btcpay_pending_mutex) = 0;
//! A claim waiting for re-attachment.
struct BtcPayPending {
    CTransactionRef tx;            //!< the transaction it was held with
    int first_seen{-1};            //!< the Bitcoin height when first held (-1 until the worker sees it)
    double rate{0};                //!< its fee per virtual byte, valued as BtcPayFeeValue values it
    uint64_t order{0};
    std::vector<COutPoint> locks;  //!< the coins it spends on inputs that carry records
    //! Displaced from the mempool by a block that spends its lock coin (a
    //! refund, say). Kept, not forgotten, while that coin is spent, so that it
    //! returns if the block leaves the chain; tried only when every coin it
    //! spends is unspent. It keeps the displaced rank for as long as it waits.
    bool displaced_by_block{false};
    //! The transactions that spent its outputs when it was held (from the
    //! disconnected blocks and the mempool), parents before children: put back
    //! through the mempool's checks once the claim is re-attached (6.3).
    std::vector<CTransactionRef> dependents;
    int64_t dependents_vsize{0};
};
static std::map<uint256, BtcPayPending> g_btcpay_pending GUARDED_BY(g_btcpay_pending_mutex);
//! (rank, order) -> txid: the lowest is dropped first.
static std::map<std::pair<double, uint64_t>, uint256> g_btcpay_pending_by_rate GUARDED_BY(g_btcpay_pending_mutex);
//! The rank a displaced claim holds, for as long as it waits: below every other
//! claim (whose rank is its fee per virtual byte, never negative). It pays
//! nothing until a try puts it back in the mempool, so its own fee says nothing
//! about its place: whether it can be mined is known only by trying it, and a
//! try that succeeds takes it out of the waiting set. Among displaced claims
//! the one displaced longest ago goes first.
static constexpr double BTCPAY_DISPLACED_RANK = -1.0;
static std::pair<double, uint64_t> BtcPayRankOf(const BtcPayPending& p)
{
    return {p.displaced_by_block ? BTCPAY_DISPLACED_RANK : p.rate, p.order};
}
static uint64_t g_btcpay_pending_next GUARDED_BY(g_btcpay_pending_mutex) = 0;
//! Every dependent held, and the waiting claim it depends on.
static std::map<uint256, uint256> g_btcpay_dependent_of GUARDED_BY(g_btcpay_pending_mutex);

static int64_t BtcPayTxBytes(const CTransactionRef& tx) { return ::GetSerializeSize(*tx, PROTOCOL_VERSION); }
static int64_t BtcPayTxVsize(const CTransaction& tx) { return GetVirtualTransactionSize(tx); }

//! The fee `tx` pays, valued as the mempool values it (its one fee asset at
//! this node's rate; 0 when this node does not value it). It is in the
//! transaction's own outputs, so every variant of a transaction id pays the same.
static CAmount BtcPayFeeValue(const CTransaction& tx)
{
    const CAmountMap fees = GetFeeMap(tx);
    if (!g_con_any_asset_fees) {
        const auto it = fees.find(::policyAsset);
        return it == fees.end() ? 0 : std::max<CAmount>(0, it->second);
    }
    if (fees.size() != 1 || fees.begin()->second <= 0) return 0;
    const CAmount value = ExchangeRateMap::GetInstance().ConvertAmountToValue(fees.begin()->second, fees.begin()->first).GetValue();
    return std::clamp<CAmount>(value, 0, MAX_MONEY);
}

//! The waiting set's limits, from this chain's block size and spacing: the
//! claims (count) and the bytes (every serialized byte weighs at least one
//! weight unit) that the Sequentia blocks of BTCPAY_COVERED_BTC_DEPTH Bitcoin
//! blocks can carry. 62,500 claims and about 56 MB on a chain of 400,000-weight
//! blocks every 60 seconds, and on one of 4,000,000-weight blocks every 600.
struct BtcPayPendingLimits {
    size_t count;
    int64_t bytes;
};
static const BtcPayPendingLimits& BtcPayPendingCaps()
{
    static const BtcPayPendingLimits caps = [] {
        const Consensus::Params& p = Params().GetConsensus();
        const int64_t weight = p.nMaxBlockWeight ? p.nMaxBlockWeight : MAX_BLOCK_WEIGHT;
        const int64_t spacing = std::max<int64_t>(1, p.pos_block_spacing > 0 ? p.pos_block_spacing : p.nPowTargetSpacing);
        const int64_t blocks = BTCPAY_COVERED_BTC_DEPTH * std::max<int64_t>(1, (BTCPAY_BTC_BLOCK_SECONDS + spacing - 1) / spacing);
        BtcPayPendingLimits c;
        c.count = (size_t)(blocks * (weight / WITNESS_SCALE_FACTOR) / BTCPAY_MIN_CLAIM_VSIZE);
        c.bytes = blocks * weight + (int64_t)c.count * BTCPAY_PENDING_ENTRY_BYTES;
        return c;
    }();
    return caps;
}

static size_t BtcPayMaxWaiting()
{
    static const size_t limit = (size_t)std::max<int64_t>(1, gArgs.GetIntArg("-btcpaymaxwaiting", (int64_t)BtcPayPendingCaps().count));
    return limit;
}

static void BtcPaymentForget(const uint256& txid) EXCLUSIVE_LOCKS_REQUIRED(g_btcpay_pending_mutex);

//! Over either limit, the lowest-ranked waiting claim goes first, with its
//! dependents: the displaced ones (BTCPAY_DISPLACED_RANK, printed as -1), then the
//! one paying the least per virtual byte.
static void BtcPayEnforcePendingCaps() EXCLUSIVE_LOCKS_REQUIRED(g_btcpay_pending_mutex)
{
    while (!g_btcpay_pending_by_rate.empty() &&
           (g_btcpay_pending_by_rate.size() + g_btcpay_dependent_of.size() > BtcPayMaxWaiting() ||
            g_btcpay_pending_bytes > BtcPayPendingCaps().bytes)) {
        const auto lowest = g_btcpay_pending_by_rate.begin();
        LogPrint(BCLog::MEMPOOL, "BtcPayment: %s dropped from the waiting set (%.3f per vB): %u claims, %d bytes wait\n",
                 lowest->second.ToString(), lowest->first.first, (unsigned)g_btcpay_pending_by_rate.size(), g_btcpay_pending_bytes);
        BtcPaymentForget(uint256(lowest->second));
    }
}

//! No longer waiting: the entry, its transaction and its dependents go.
static void BtcPaymentNotWaiting(const uint256& txid) EXCLUSIVE_LOCKS_REQUIRED(g_btcpay_pending_mutex)
{
    auto it = g_btcpay_pending.find(txid);
    if (it == g_btcpay_pending.end()) return;
    g_btcpay_pending_by_rate.erase(BtcPayRankOf(it->second));
    for (const CTransactionRef& d : it->second.dependents) {
        g_btcpay_dependent_of.erase(d->GetHash());
        g_btcpay_pending_bytes -= BtcPayTxBytes(d) + BTCPAY_PENDING_ENTRY_BYTES;
    }
    g_btcpay_pending_bytes -= BTCPAY_PENDING_ENTRY_BYTES + (it->second.tx ? BtcPayTxBytes(it->second.tx) : 0);
    g_btcpay_pending.erase(it);
}

//! Dropped from the waiting set.
static void BtcPaymentForget(const uint256& txid) EXCLUSIVE_LOCKS_REQUIRED(g_btcpay_pending_mutex)
{
    BtcPaymentNotWaiting(txid);
}

//! Mark a held claim displaced by a block and move it to its place in the
//! eviction order (a newly displaced one is the last of the displaced to go).
//! Nothing marks it otherwise: it is displaced until it leaves the set.
static void BtcPaySetDisplaced(BtcPayPending& p, const uint256& txid) EXCLUSIVE_LOCKS_REQUIRED(g_btcpay_pending_mutex)
{
    if (p.displaced_by_block) return;
    g_btcpay_pending_by_rate.erase(BtcPayRankOf(p));
    p.displaced_by_block = true;
    p.order = g_btcpay_pending_next++;
    g_btcpay_pending_by_rate.emplace(BtcPayRankOf(p), txid);
}

//! Hold a claim evicted after a reorganization for re-attachment, or one a block
//! displaced (`displaced`). When the set is full, the lowest-ranked claim is
//! dropped for a newcomer that outranks it: a claim that can be tried ranks by
//! its fee per virtual byte, and a displaced one below every claim that can be
//! tried (BTCPAY_DISPLACED_RANK). So a displaced claim never keeps out a claim
//! that can be tried, a claim paying no more than every held one is not held,
//! and a newly displaced claim takes the place of the one displaced longest
//! ago. The limits are what the disconnected blocks of a reorganization
//! BTCPAY_COVERED_BTC_DEPTH Bitcoin blocks deep can carry (6.3).
static void BtcPaymentNotePending(const CTransactionRef& tx, bool displaced = false)
{
    const uint256 txid = tx->GetHash();
    const int64_t vsize = std::max<int64_t>(1, BtcPayTxVsize(*tx));
    const double rate = (double)BtcPayFeeValue(*tx) / (double)vsize;
    std::vector<COutPoint> locks;
    for (size_t i = 0; i < tx->vin.size() && i < tx->witness.vtxinwit.size(); ++i) {
        if (!tx->vin[i].m_is_pegin && !tx->witness.vtxinwit[i].m_pegin_witness.stack.empty()) locks.push_back(tx->vin[i].prevout);
    }
    {
        LOCK(g_btcpay_pending_mutex);
        if (auto held = g_btcpay_pending.find(txid); held != g_btcpay_pending.end()) {
            if (displaced) BtcPaySetDisplaced(held->second, txid);
            // The newest transaction it is held with is the one to try.
            g_btcpay_pending_bytes += BtcPayTxBytes(tx) - (held->second.tx ? BtcPayTxBytes(held->second.tx) : 0);
            held->second.tx = tx;
        } else {
            if (g_btcpay_pending.size() >= BtcPayMaxWaiting()) {
                const auto lowest = g_btcpay_pending_by_rate.begin();
                const bool lowest_displaced = lowest != g_btcpay_pending_by_rate.end() &&
                                              lowest->first.first == BTCPAY_DISPLACED_RANK;
                if (lowest == g_btcpay_pending_by_rate.end() || (displaced ? !lowest_displaced : (!lowest_displaced && rate <= lowest->first.first))) {
                    if (displaced) {
                        LogPrint(BCLog::MEMPOOL, "BtcPayment: %s not held for re-attachment: %u claims wait, none of them displaced by a block\n",
                                 txid.ToString(), (unsigned)g_btcpay_pending.size());
                    } else {
                        LogPrint(BCLog::MEMPOOL, "BtcPayment: %s not held for re-attachment: %u claims wait, none paying less than its %.3f per vB\n",
                                 txid.ToString(), (unsigned)g_btcpay_pending.size(), rate);
                    }
                    return;
                }
                if (lowest_displaced) {
                    LogPrint(BCLog::MEMPOOL, "BtcPayment: %s dropped from the waiting set (displaced by a block) for %s\n",
                             lowest->second.ToString(), txid.ToString());
                } else {
                    LogPrint(BCLog::MEMPOOL, "BtcPayment: %s dropped from the waiting set (%.3f per vB) for %s (%.3f per vB)\n",
                             lowest->second.ToString(), lowest->first.first, txid.ToString(), rate);
                }
                BtcPaymentForget(uint256(lowest->second));
            }
            BtcPayPending p;
            p.rate = rate;
            p.order = g_btcpay_pending_next++;
            p.locks = std::move(locks);
            p.displaced_by_block = displaced;
            g_btcpay_pending_by_rate.emplace(BtcPayRankOf(p), txid);
            p.tx = tx;
            g_btcpay_pending_bytes += BTCPAY_PENDING_ENTRY_BYTES + BtcPayTxBytes(tx);
            g_btcpay_pending.emplace(txid, std::move(p));
        }
        BtcPayEnforcePendingCaps();
    }
}

//! A claim the mempool dropped because the block just connected spends its lock
//! coin: held, so that it returns if that block is disconnected (specification
//! 9.8). Without this only the buyer's side could bring it back.
static void BtcPaymentNoteDisplaced(const CTransactionRef& tx)
{
    BtcPaymentNotePending(tx, /*displaced=*/true);
}

//! Whether `txid` waits for re-attachment.
static bool BtcPaymentIsWaiting(const uint256& txid)
{
    LOCK(g_btcpay_pending_mutex);
    return g_btcpay_pending.count(txid) > 0;
}

//! Keep `tx`, which spends an output of the waiting claim `root` (or of one of
//! its dependents), to be put back once `root` is re-attached. Within the
//! mempool's own descendant limits, which the put-back applies again, and
//! counted against the waiting set's limits: these transactions ride in the
//! same disconnected blocks as the claim, whose block space sizes the set.
//! Returns whether it is kept.
static bool BtcPaymentNoteDependent(const uint256& root, const CTransactionRef& tx)
{
    const int64_t max_count = gArgs.GetIntArg("-limitdescendantcount", DEFAULT_DESCENDANT_LIMIT) - 1;
    const int64_t max_vsize = gArgs.GetIntArg("-limitdescendantsize", DEFAULT_DESCENDANT_SIZE_LIMIT) * 1000;
    const int64_t vsize = BtcPayTxVsize(*tx);
    LOCK(g_btcpay_pending_mutex);
    auto it = g_btcpay_pending.find(root);
    if (it == g_btcpay_pending.end() || g_btcpay_dependent_of.count(tx->GetHash())) return false;
    BtcPayPending& p = it->second;
    if ((int64_t)p.dependents.size() >= max_count || p.dependents_vsize + vsize > max_vsize) {
        LogPrint(BCLog::MEMPOOL, "BtcPayment: %s not kept to follow %s: past the descendant limits (%u, %d vB)\n",
                 tx->GetHash().ToString(), root.ToString(), (unsigned)p.dependents.size(), p.dependents_vsize);
        return false;
    }
    p.dependents.push_back(tx);
    p.dependents_vsize += vsize;
    g_btcpay_dependent_of.emplace(tx->GetHash(), root);
    g_btcpay_pending_bytes += BtcPayTxBytes(tx) + BTCPAY_PENDING_ENTRY_BYTES;
    LogPrint(BCLog::MEMPOOL, "BtcPayment: %s kept to follow %s back (%u dependent(s))\n", tx->GetHash().ToString(),
             root.ToString(), (unsigned)p.dependents.size());
    BtcPayEnforcePendingCaps();
    return true;
}

//! The waiting claim a held dependent follows, if `txid` is one.
static std::optional<uint256> BtcPaymentDependentRoot(const uint256& txid)
{
    LOCK(g_btcpay_pending_mutex);
    const auto it = g_btcpay_dependent_of.find(txid);
    if (it == g_btcpay_dependent_of.end()) return std::nullopt;
    return it->second;
}

//! SEQUENTIA: how what the bitcoin-payment machinery puts in the mempool by
//! itself is announced to peers (doc 6.3). Nothing else would announce it: a
//! peer learns of a transaction only when someone announces it.
static Mutex g_btcpay_relay_mutex;
static std::function<void(const std::vector<CTransactionRef>&)> g_btcpay_relay GUARDED_BY(g_btcpay_relay_mutex);

void SetBtcPayRelay(std::function<void(const std::vector<CTransactionRef>&)> relay)
{
    LOCK(g_btcpay_relay_mutex);
    g_btcpay_relay = std::move(relay);
}

static void BtcPayRelay(const std::vector<CTransactionRef>& txs)
{
    if (txs.empty()) return;
    std::function<void(const std::vector<CTransactionRef>&)> relay;
    {
        LOCK(g_btcpay_relay_mutex);
        relay = g_btcpay_relay;
    }
    if (relay) relay(txs);
}

static bool HasBtcPaymentRecords(const CTransaction& tx);

//! Once `txid` is back in the mempool: put its dependents back after it, through
//! the mempool's checks and limits, parents before children, as a same-txid
//! replacement does (AcceptToMemoryPool). One whose inputs the new branch spent
//! is refused there.
//! Returns the dependents it put back, parents first.
static std::vector<CTransactionRef> BtcPaymentRestoreDependents(CChainState& cs, const uint256& txid) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    std::list<CTransactionRef> rest;
    std::vector<CTransactionRef> back_in;
    int first_seen{-1};
    {
        LOCK(g_btcpay_pending_mutex);
        auto it = g_btcpay_pending.find(txid);
        if (it == g_btcpay_pending.end() || it->second.dependents.empty()) return back_in;
        first_seen = it->second.first_seen;
        for (const CTransactionRef& d : it->second.dependents) {
            g_btcpay_dependent_of.erase(d->GetHash());
            g_btcpay_pending_bytes -= BtcPayTxBytes(d) + BTCPAY_PENDING_ENTRY_BYTES;
            rest.push_back(d);
        }
        it->second.dependents.clear();
        it->second.dependents_vsize = 0;
    }
    const size_t total = rest.size();
    for (bool progress = true; progress && !rest.empty();) {
        progress = false;
        for (auto d = rest.begin(); d != rest.end();) {
            const MempoolAcceptResult back = AcceptToMemoryPool(cs, *d, GetTime(), /*bypass_limits=*/false, /*test_accept=*/false);
            if (back.m_result_type == MempoolAcceptResult::ResultType::VALID) {
                back_in.push_back(*d);
                d = rest.erase(d);
                progress = true;
            } else {
                ++d;
            }
        }
    }
    // A dependent can itself carry a stale proof, or spend an unconfirmed
    // proof coin. Preserve it under the same caps instead of losing it when
    // the restored root leaves the waiting set. Plain followers stay with it.
    for (const auto& tx : rest) {
        if (HasBtcPaymentRecords(*tx)) {
            BtcPaymentNotePending(tx);
            LOCK(g_btcpay_pending_mutex);
            const auto held = g_btcpay_pending.find(tx->GetHash());
            if (held != g_btcpay_pending.end() && first_seen >= 0 &&
                (held->second.first_seen < 0 || held->second.first_seen > first_seen)) {
                held->second.first_seen = first_seen;
            }
        } else {
            for (const auto& in : tx->vin) {
                if (in.m_is_pegin || in.prevout.hash == txid) continue;
                const auto root = BtcPaymentIsWaiting(in.prevout.hash)
                    ? std::optional<uint256>{in.prevout.hash} : BtcPaymentDependentRoot(in.prevout.hash);
                if (root && BtcPaymentNoteDependent(*root, tx)) break;
            }
        }
    }
    LogPrint(BCLog::MEMPOOL, "BtcPayment: %u of %u dependent(s) of %s put back after it\n", (unsigned)(total - rest.size()),
             (unsigned)total, txid.ToString());
    return back_in;
}

bool BtcPayCarriesProof(const CTransaction& tx)
{
    for (size_t i = 0; i < tx.vin.size() && i < tx.witness.vtxinwit.size(); ++i) {
        if (tx.vin[i].m_is_pegin) continue;
        for (const auto& item : tx.witness.vtxinwit[i].m_pegin_witness.stack) {
            if (!item.empty() && item[0] == BtcPayment::RECORD_PAYMENT) return true;
        }
    }
    return false;
}

static bool HasBtcPaymentRecords(const CTransaction& tx)
{
    for (size_t i = 0; i < tx.vin.size() && i < tx.witness.vtxinwit.size(); ++i) {
        if (!tx.vin[i].m_is_pegin && !tx.witness.vtxinwit[i].m_pegin_witness.stack.empty()) return true;
    }
    return false;
}

//! SEQUENTIA: what a transaction's scripts read of the bitcoin-payment records.
//! Relay refuses a record no executed opcode read (SCRIPT_VERIFY_BTCPAYMENT_RECORDS_READ),
//! so for a relayed transaction the records it carries are the ones it read.
enum class BtcPayClass { NONE, FLOOR_ONLY, PROOF };
static BtcPayClass BtcPayClassOf(const CTransaction& tx)
{
    bool floor = false;
    for (size_t i = 0; i < tx.vin.size() && i < tx.witness.vtxinwit.size(); ++i) {
        if (tx.vin[i].m_is_pegin) continue;
        for (const auto& item : tx.witness.vtxinwit[i].m_pegin_witness.stack) {
            if (item.empty()) continue;
            if (item[0] == BtcPayment::RECORD_PAYMENT) return BtcPayClass::PROOF;
            if (item[0] == BtcPayment::RECORD_FLOOR) floor = true;
        }
    }
    return floor ? BtcPayClass::FLOOR_ONLY : BtcPayClass::NONE;
}

//! What the input of `tx` that spends `prevout` read: the class of one input,
//! not of the transaction. The preference of a proof over a floor (6.2) is
//! about the contested coin: a spend whose input on that coin reads only a
//! floor is a refund whatever its other inputs prove, and must not take the
//! claim's place by adding a proof of anything on a coin of its own.
static BtcPayClass BtcPayClassOfSpend(const CTransaction& tx, const COutPoint& prevout)
{
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        if (tx.vin[i].prevout != prevout || tx.vin[i].m_is_pegin) continue;
        if (i >= tx.witness.vtxinwit.size()) return BtcPayClass::NONE;
        bool floor = false;
        for (const auto& item : tx.witness.vtxinwit[i].m_pegin_witness.stack) {
            if (item.empty()) continue;
            if (item[0] == BtcPayment::RECORD_PAYMENT) return BtcPayClass::PROOF;
            if (item[0] == BtcPayment::RECORD_FLOOR) floor = true;
        }
        return floor ? BtcPayClass::FLOOR_ONLY : BtcPayClass::NONE;
    }
    return BtcPayClass::NONE;
}

//! Whether an input of `tx` read only an anchor floor: such a spend gives its
//! coin up to one that reads a payment proof, whatever either pays (6.2).
//! Judged input by input, as BtcPayClassOfSpend judges the contested one.
static bool BtcPayHasFloorOnlyInput(const CTransaction& tx)
{
    for (size_t i = 0; i < tx.vin.size() && i < tx.witness.vtxinwit.size(); ++i) {
        if (tx.vin[i].m_is_pegin) continue;
        bool floor = false, proof = false;
        for (const auto& item : tx.witness.vtxinwit[i].m_pegin_witness.stack) {
            if (item.empty()) continue;
            if (item[0] == BtcPayment::RECORD_PAYMENT) proof = true;
            if (item[0] == BtcPayment::RECORD_FLOOR) floor = true;
        }
        if (floor && !proof) return true;
    }
    return false;
}

//! Relay policy: the one encoding of the records, known types only, in order.
static bool IsStandardBtcPaymentSlot(const std::vector<std::vector<unsigned char>>& slot)
{
    int last = 0;
    for (const auto& item : slot) {
        if (item.empty()) return false;
        const int type = item[0];
        if (type != BtcPayment::RECORD_PAYMENT && type != BtcPayment::RECORD_FLOOR) return false;
        if (type <= last) return false;
        last = type;
    }
    return true;
}

//! The records of input `i` of `tx`, judged for the block `index` (in_block)
//! or for the block after it (the mempool). Checks 5 to 8 of the specification;
//! the opcodes check 1 to 4.
//! `next_anchor`, given only for the block after `index` (not in_block), is the
//! anchor that block is to record when it records a new one: a proof whose last
//! link is exactly that anchor then passes check 5, as it will in that block
//! (the early set, doc 6.4). Never given for a real mempool submission.
static BtcPayVerdict CheckInputBtcPaymentRecords(const CTransaction& tx, size_t i, const CCoinsViewCache& view,
                                                 const CBlockIndex* index, bool in_block, uint32_t anchor_height,
                                                 std::set<uint256>* proven_blocks, std::string& reason,
                                                 const std::pair<uint32_t, uint256>* next_anchor = nullptr)
{
    if (tx.vin[i].m_is_pegin || tx.witness.vtxinwit.size() <= i) return BtcPayVerdict::OK;
    const auto& slot = tx.witness.vtxinwit[i].m_pegin_witness.stack;
    if (slot.empty()) return BtcPayVerdict::OK;
    BtcPayment::Records records;
    if (!BtcPayment::ParseRecords(slot, records, reason)) return BtcPayVerdict::INVALID;
    if (records.floor) {
        // Check 8: the floor is judged against the anchor of the block
        // FLOOR_DEPTH below the one the spend is in (for the mempool, the
        // next block), never the block's own: a block whose anchor jumps
        // to the floor leaves the next FLOOR_DEPTH - 1 blocks to a claim
        // the jump has just made provable. The mempool reads exactly the
        // ancestor consensus will read for the next block.
        const int judged = in_block ? index->nHeight : index->nHeight + 1;
        const CBlockIndex* below = judged >= BtcPayment::FLOOR_DEPTH ? index->GetAncestor(judged - BtcPayment::FLOOR_DEPTH)
                                                                     : nullptr;
        if (below == nullptr || *records.floor > below->m_anchor_height) {
            reason = in_block ? "bad-anchorlock-not-reached" : "anchorlock-not-reached";
            return BtcPayVerdict::INVALID;
        }
    }
    if (!records.proof) return BtcPayVerdict::OK;
    const BtcPayment::Proof& proof = *records.proof;
    // Check 6: the coin anchor is true.
    const Coin& coin = view.AccessCoin(tx.vin[i].prevout);
    if (coin.IsSpent()) { reason = "bad-btcpay-coin-missing"; return BtcPayVerdict::INVALID; }
    int64_t coin_anchor;
    if (in_block && (int)coin.nHeight == index->nHeight) {
        coin_anchor = anchor_height;
    } else if ((int)coin.nHeight <= index->nHeight && coin.nHeight != MEMPOOL_HEIGHT) {
        coin_anchor = index->GetAncestor(coin.nHeight)->m_anchor_height;
    } else {
        reason = "btcpay-coin-unconfirmed";
        return BtcPayVerdict::INVALID;
    }
    if ((int64_t)proof.coin_anchor != coin_anchor) { reason = "bad-btcpay-coin-anchor"; return BtcPayVerdict::INVALID; }
    // Check 5: the proven block is an ancestor of an anchor this branch
    // recorded, `links` headers below it, at the declared height. A pure
    // function of the chain: no Bitcoin daemon is asked.
    const uint64_t link_height = (uint64_t)proof.height + proof.links;
    const bool recorded = link_height <= std::numeric_limits<uint32_t>::max() &&
        (AnchorRecordedOnBranch(index, (uint32_t)link_height, proof.link_end) ||
         (!in_block && next_anchor != nullptr && next_anchor->first > index->m_anchor_height &&
          link_height == next_anchor->first && proof.link_end == next_anchor->second));
    if (!recorded) {
        reason = in_block ? "bad-btcpay-not-in-anchor-chain" : "btcpay-not-in-anchor-chain";
        return BtcPayVerdict::INVALID;
    }
    if (proven_blocks) proven_blocks->insert(proof.block_hash);
    return BtcPayVerdict::OK;
}

static BtcPayVerdict CheckTxBtcPaymentRecords(const CTransaction& tx, const CCoinsViewCache& view,
                                              const CBlockIndex* index, bool in_block,
                                              uint32_t anchor_height, const uint256& anchor_hash,
                                              std::set<uint256>* proven_blocks, std::string& reason,
                                              const std::pair<uint32_t, uint256>* next_anchor = nullptr)
{
    for (size_t i = 0; i < tx.vin.size(); ++i) {
        const BtcPayVerdict v = CheckInputBtcPaymentRecords(tx, i, view, index, in_block, anchor_height, proven_blocks, reason,
                                                            next_anchor);
        if (v != BtcPayVerdict::OK) return v;
    }
    return BtcPayVerdict::OK;
}

static void LimitMempoolSize(CTxMemPool& pool, CCoinsViewCache& coins_cache, size_t limit, std::chrono::seconds age)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main, pool.cs)
{
    AssertLockHeld(::cs_main);
    AssertLockHeld(pool.cs);
    int expired = pool.Expire(GetTime<std::chrono::seconds>() - age);
    if (expired != 0) {
        LogPrint(BCLog::MEMPOOL, "Expired %i transactions from the memory pool\n", expired);
    }

    std::vector<COutPoint> vNoSpendsRemaining;
    pool.TrimToSize(limit, &vNoSpendsRemaining);
    for (const COutPoint& removed : vNoSpendsRemaining)
        coins_cache.Uncache(removed);
}

static bool IsCurrentForFeeEstimation(CChainState& active_chainstate) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    AssertLockHeld(cs_main);
    if (active_chainstate.IsInitialBlockDownload())
        return false;
    if (active_chainstate.m_chain.Tip()->GetBlockTime() < count_seconds(GetTime<std::chrono::seconds>() - MAX_FEE_ESTIMATION_TIP_AGE))
        return false;
    if (active_chainstate.m_chain.Height() < pindexBestHeader->nHeight - 1)
        return false;
    return true;
}

//! SEQUENTIA: whether a block at `height` of this chain carries a round-bound
//! certificate (pos.h PosRoundCertsActiveAt) rather than the bitfield one.
static bool PosRoundCertsAt(int height)
{
    return PosRoundCertsActiveAt(Params().GetConsensus().hashGenesisBlock, height);
}

//! SEQUENTIA PoS: bumped whenever the PosCarriesQuorum() answer of a block on
//! an active chain changes, so the finality pass never trusts a floor laid down
//! under another answer. A block is judged before it joins the active chain, so
//! in practice only startup and a re-downloaded pruned block can bump it.
static uint64_t g_pos_cert_epoch GUARDED_BY(::cs_main) = 0;

//! SEQUENTIA PoS: the certification quorum of the stake state `pindex` leaves,
//! the quorum its children's certificates are measured against, or -1 when this
//! node does not know it. Outside the public committee it is fixed by
//! configuration and PosSlotQuorum does not read the registry.
static int PosQuorumAfter(const CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    if (pindex == nullptr) return -1;
    if (!g_pos_public_committee) return PosSlotQuorum(StakeRegistry::GetInstance());
    return pindex->m_pos_child_quorum;
}

//! SEQUENTIA PoS: whether `pindex`'s certificate carries the certification
//! quorum of its parent's stake state, given that quorum (-1 when unknown).
//! nullopt when the answer needs the parent's quorum and it is unknown;
//! `by_parent` is set when the answer depended on that quorum rather than on
//! the headers. Never reads the observing node's own stake state.
static std::optional<bool> PosJudgeCertified(const CBlockIndex* pindex, int parent_quorum, bool* by_parent = nullptr)
{
    if (by_parent) *by_parent = false;
    if (PosFinalityActiveAt(pindex->nHeight)) return false;
    // A block whose keys were never measured (header only) names nobody.
    if (pindex->pprev == nullptr || pindex->m_pos_countersigs == 0) return false;
    if (g_pos_public_committee && PosRoundCertsAt(pindex->nHeight)) {
        // Round-bound forms: the FORM answers, not the count. A valid quorum
        // form carries its parent's quorum by consensus, and an escape form
        // never certifies, however many seats signed it. The form was read
        // from the certificate when the block was measured or a fuller one
        // adopted (PosNoteRoundCertForm), and kept in the status bits, which
        // a restart reads back.
        if (pindex->nStatus & BLOCK_POS_CERT_DECIDED) return (pindex->nStatus & BLOCK_POS_CERTIFIED) != 0;
        return std::nullopt;
    }
    if (!g_pos_public_committee) return (int)pindex->m_pos_countersigs >= parent_quorum;
    // Under the BLS committee a block that cannot escape a stall is valid only
    // with its parent's quorum on its certificate (CheckPosStakeRules:
    // bad-posbls-agg-quorum), so for it the headers give the answer.
    const bool may_escape_stall = g_con_bitcoin_anchor &&
        PosEscapingStallAllowed(pindex->pprev->m_anchor_height, pindex->m_anchor_height);
    if (g_pos_vrf && g_pos_bls && g_pos_committee_size > 1 && !may_escape_stall) return true;
    if (by_parent) *by_parent = true;
    if (parent_quorum < 0) return std::nullopt;
    return (int)pindex->m_pos_countersigs >= parent_quorum;
}

//! SEQUENTIA PoS: record a block's certified answer. The comparator reads
//! m_pos_certified, so a block whose answer changes is taken out of every
//! candidate set first and put back afterwards, and every chainstate's
//! m_candidate_eligibility_epoch is raised (#450). An unknown answer is held
//! as certified (see CBlockIndex::m_pos_cert_known).
void PosSetCertified(ChainstateManager& chainman, CBlockIndex* pindex, std::optional<bool> verdict)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    AssertLockHeld(::cs_main);
    const bool certified = verdict.value_or(true);
    const bool carried = pindex->PosCarriesQuorum();
    if (certified == pindex->m_pos_certified) {
        pindex->m_pos_cert_known = verdict.has_value();
    } else {
        std::vector<CChainState*> holders;
        for (CChainState* chainstate : chainman.GetAll()) {
            if (chainstate->setBlockIndexCandidates.erase(pindex)) holders.push_back(chainstate);
            ++chainstate->m_candidate_eligibility_epoch;
        }
        pindex->m_pos_certified = certified;
        pindex->m_pos_cert_known = verdict.has_value();
        for (CChainState* chainstate : holders) chainstate->setBlockIndexCandidates.insert(pindex);
        // Only this block's comparator key changed. If it is the tip, however,
        // every legacy block must be compared against the new eligibility floor.
        for (CChainState* chainstate : chainman.GetAll()) {
            const auto refresh = [&](CBlockIndex* candidate) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
                if (g_con_pos && PosFinalityActiveAt(candidate->nHeight)) return;
                auto& candidates = chainstate->setBlockIndexCandidates;
                const CBlockIndex* tip = chainstate->m_chain.Tip();
                if (tip && candidates.value_comp()(candidate, tip)) {
                    candidates.erase(candidate);
                    return;
                }
                if (!candidate->IsValid(BLOCK_VALID_TRANSACTIONS) || !candidate->HaveTxsDownloaded()) return;
                // Same rule as ReceivedBlockTransactions: FindMostWorkChain drops a candidate
                // whose branch lacks data or has failed.
                if (!chainstate->PosFinalityGateRefuses(candidate)) candidates.insert(candidate);
            };
            if (pindex == chainstate->m_chain.Tip()) {
                for (const auto& entry : chainman.m_blockman.m_block_index) refresh(entry.second);
            } else {
                refresh(pindex);
            }
        }
    }
    if (pindex->PosCarriesQuorum() != carried) {
        for (CChainState* chainstate : chainman.GetAll()) {
            if (chainstate->m_chain.Contains(pindex)) ++g_pos_cert_epoch;
        }
    }
}

//! SEQUENTIA PoS: from the round-certificate height, record in `pindex`'s
//! status bits whether the certificate it now holds (`header`'s) is the quorum
//! form or the escape form: what PosJudgeCertified answers for such a block.
//! Returns true when the bits changed. Below that height it does nothing.
[[nodiscard]] static bool PosNoteRoundCertForm(CBlockIndex* pindex, const CBlockHeader& header)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    if (!g_pos_public_committee || !PosRoundCertsAt(pindex->nHeight)) return false;
    const std::optional<PosRoundCert> cert = ParsePosRoundCertSolution(header.proof.solution);
    uint32_t bits = 0;
    if (cert) bits = BLOCK_POS_CERT_DECIDED | (cert->form == PosRoundCertForm::QUORUM ? BLOCK_POS_CERTIFIED : 0);
    if ((pindex->nStatus & (BLOCK_POS_CERT_DECIDED | BLOCK_POS_CERTIFIED)) == bits) return false;
    pindex->nStatus = (pindex->nStatus & ~(uint32_t)(BLOCK_POS_CERT_DECIDED | BLOCK_POS_CERTIFIED)) | bits;
    return true;
}

//! SEQUENTIA PoS: judge `pindex` against `parent_quorum` and record the answer.
//! An answer that needed the parent's stake state is also kept in the block's
//! status bits, so a restart, which knows that state for no block but the tip,
//! does not lose it. Returns true when the status bits changed, so the caller
//! marks the block index entry dirty.
[[nodiscard]] static bool PosRecordCertified(ChainstateManager& chainman, CBlockIndex* pindex, int parent_quorum)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    bool by_parent = false;
    const std::optional<bool> verdict = PosJudgeCertified(pindex, parent_quorum, &by_parent);
    PosSetCertified(chainman, pindex, verdict);
    if (!by_parent || !verdict) return false;
    const uint32_t bits = BLOCK_POS_CERT_DECIDED | (*verdict ? BLOCK_POS_CERTIFIED : 0);
    if ((pindex->nStatus & (BLOCK_POS_CERT_DECIDED | BLOCK_POS_CERTIFIED)) == bits) return false;
    pindex->nStatus = (pindex->nStatus & ~(uint32_t)(BLOCK_POS_CERT_DECIDED | BLOCK_POS_CERTIFIED)) | bits;
    return true;
}

void PosRefreshCertifiedKeys(ChainstateManager& chainman, CBlockIndex* registry_tip)
{
    AssertLockHeld(::cs_main);
    if (!g_con_pos) return;
    // The registry was just rebuilt from the UTXO set at `registry_tip`, so the
    // quorum its children must reach is known; no other block's is.
    if (registry_tip) registry_tip->m_pos_child_quorum = PosSlotQuorumAt(StakeRegistry::GetInstance(), registry_tip->nHeight + 1);
    // The comparator reads m_pos_certified, so no block may change it while it
    // sits in a candidate set: empty the sets, re-measure, insert again. The
    // order changes, so the epochs are raised too (#450).
    std::vector<std::pair<CChainState*, std::vector<CBlockIndex*>>> candidates;
    for (CChainState* chainstate : chainman.GetAll()) {
        candidates.emplace_back(chainstate, std::vector<CBlockIndex*>(chainstate->setBlockIndexCandidates.begin(),
                                                                      chainstate->setBlockIndexCandidates.end()));
        chainstate->setBlockIndexCandidates.clear();
        ++chainstate->m_candidate_eligibility_epoch;
    }
    for (const auto& [hash, pindex] : chainman.m_blockman.m_block_index) {
        bool by_parent = false;
        std::optional<bool> verdict = PosJudgeCertified(pindex, PosQuorumAfter(pindex->pprev), &by_parent);
        // Decided when the block connected, against its parent's stake state.
        if (by_parent && (pindex->nStatus & BLOCK_POS_CERT_DECIDED)) {
            verdict = (pindex->nStatus & BLOCK_POS_CERTIFIED) != 0;
        }
        pindex->m_pos_certified = verdict.value_or(true);
        pindex->m_pos_cert_known = verdict.has_value();
    }
    ++g_pos_cert_epoch;
    for (auto& [chainstate, blocks] : candidates) {
        chainstate->setBlockIndexCandidates.insert(blocks.begin(), blocks.end());
    }
}

bool PosIndexCertifies(const CBlockIndex* pindex)
{
    // Connected here at least once: ConnectBlock verified the certificate the
    // block carries (a fuller one adopted later was verified on arrival).
    // A body that has only been measured is not enough: the block hash leaves
    // the certificate out, so a fake aggregate on a real leader's block would
    // otherwise count.
    return pindex->IsValid(BLOCK_VALID_SCRIPTS) && pindex->PosCarriesQuorum();
}

//! Connected here at least once with its parent's quorum, whether or not it
//! has failed since (an operator's invalidateblock, the anchor watcher): the
//! signing check reads its standing at each check (PosSigningIndexStanding).
static bool PosIndexCertifiedOnce(const CBlockIndex* pindex)
{
    return (pindex->nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_SCRIPTS && pindex->PosCarriesQuorum();
}

static void NoteCertified(const CBlockIndex* pindex, PosCertRoute route)
{
    PosCertifiedBlock b;
    b.hash = pindex->GetBlockHash();
    b.height = pindex->nHeight;
    b.parent = pindex->pprev ? pindex->pprev->GetBlockHash() : uint256();
    b.anchor_height = pindex->m_anchor_height;
    b.anchor_hash = pindex->m_anchor_hash;
    PosSigningNoteCertificate(b, route);
}

void PosNoteVerifiedCertificate(const CBlockIndex* pindex, PosCertRoute route)
{
    if (!g_con_pos || !PosIndexCertifies(pindex)) return;
    NoteCertified(pindex, route);
}

//! For the signing check (PosIndexState::revivals): the number of the last
//! ResetBlockFailureFlags call that revived something. Each such call stamps
//! its number on every block index entry at or above a block whose failure it
//! cleared (CBlockIndex::m_pos_revived), so a held block's number is that of
//! the last call that cleared its own failure or that of a block below it:
//! clearing either is what can make it valid again, and a revival on another
//! branch cannot. The stamp lives on the entry, never in a history, so no
//! length of revival history can make another block's revival move it, and
//! its memory is bounded by the index.
static uint64_t g_pos_revival_calls GUARDED_BY(::cs_main){0};

//! The number of the last call that revived `p` or one of its ancestors (0:
//! none in this run).
static uint64_t PosRevivalOf(const CBlockIndex* p) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    return p ? p->m_pos_revived : 0;
}

//! A ResetBlockFailureFlags call cleared the failure marks of `cleared`. A
//! block failed again before cs_main was let go (ReconsiderAnchoredBlock marks
//! again the blocks whose anchor is still off Bitcoin's best chain) was not
//! revived: nobody saw it valid. If any other remains, the call takes a new
//! number and stamps it on every entry at or above one of them. One pass over
//! the index, as the clearing itself makes; each entry above the lowest
//! revived block is walked once (the answers are remembered on the way down).
static bool PosStampRevived(BlockMap& index, const std::vector<CBlockIndex*>& cleared,
                            std::vector<uint256>* revived_hashes_out = nullptr)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    std::unordered_map<const CBlockIndex*, bool> above; // at or above a revived block
    int lowest = std::numeric_limits<int>::max();
    for (const CBlockIndex* c : cleared) {
        if (c->nStatus & BLOCK_FAILED_MASK) continue; // failed again in the same hold
        above[c] = true;
        lowest = std::min(lowest, c->nHeight);
    }
    if (above.empty()) return false;
    const uint64_t call = ++g_pos_revival_calls;
    std::vector<const CBlockIndex*> path;
    for (auto& [bhash, entry] : index) {
        if (entry->nHeight < lowest) continue;
        bool revived = false;
        path.clear();
        for (const CBlockIndex* q = entry; q && q->nHeight >= lowest; q = q->pprev) {
            const auto it = above.find(q);
            if (it != above.end()) {
                revived = it->second;
                break;
            }
            path.push_back(q);
        }
        for (const CBlockIndex* q : path) above.emplace(q, revived);
        if (revived) {
            entry->m_pos_revived = call;
            if (revived_hashes_out && !(entry->nStatus & BLOCK_FAILED_MASK)) {
                revived_hashes_out->push_back(bhash);
            }
        }
    }
    return true;
}

PosIndexState PosSigningIndexStanding(ChainstateManager& chainman, const uint256& hash, const uint256& parent)
{
    LOCK(::cs_main);
    const CChain& active = chainman.ActiveChain();
    const CBlockIndex* p = chainman.m_blockman.LookupBlockIndex(hash);
    // A block the index does not hold yet (a certificate only) stands as
    // its parent does, and is revived as its parent is.
    if (!p && !parent.IsNull()) p = chainman.m_blockman.LookupBlockIndex(parent);
    const auto with_revivals = [p](PosIndexState st) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        st.revivals = PosRevivalOf(p);
        return st;
    };
    if (p && p->GetBlockHash() == hash && active.Contains(p)) return with_revivals(PosIndexStanding::ACTIVE);
    if (!p) return with_revivals(PosIndexStanding::UNKNOWN);
    // Down to the active chain: InvalidateBlock marks only the blocks it
    // disconnects, so a side block above a failed one may carry no mark of its
    // own. The walk is as long as the block's branch, inside the window. It
    // goes all the way down and names what each failed run failed for, read
    // at the run's bottom block (the one invalidated): the anchor watcher's
    // mark is evidence only once the parent chain confirms it now, and a run
    // below that failed for another reason must not be hidden by it.
    PosIndexState out{PosIndexStanding::OFF_ACTIVE};
    const CBlockIndex* const invalidating = chainman.m_anchor_invalidating;
    for (const CBlockIndex* q = p; q && !active.Contains(q); q = q->pprev) {
        if (!(q->nStatus & BLOCK_FAILED_MASK)) continue;
        if (q->pprev && (q->pprev->nStatus & BLOCK_FAILED_MASK)) continue; // not the run's bottom
        if (q->nStatus & BLOCK_FAILED_ANCHOR) {
            out.orphan_anchors.emplace_back(q->m_anchor_height, q->m_anchor_hash);
        } else if (invalidating && q->GetAncestor(invalidating->nHeight) == invalidating) {
            // The watcher is invalidating this branch now (IsAnchorOrphaned).
            out.orphan_anchors.emplace_back(invalidating->m_anchor_height, invalidating->m_anchor_hash);
        } else {
            out.failed_otherwise = true;
        }
    }
    if (!out.orphan_anchors.empty()) {
        out.standing = PosIndexStanding::ORPHANED;
    } else if (out.failed_otherwise) {
        out.standing = PosIndexStanding::FAILED;
    }
    return with_revivals(std::move(out));
}

void PosSigningNoteIndexAtStart(ChainstateManager& chainman)
{
    AssertLockHeld(::cs_main);
    if (!g_con_pos) return;
    const CChain& active = chainman.ActiveChain();
    const CBlockIndex* tip = active.Tip();
    if (!tip) return;
    // Establish the startup active tip's window reference and damaged-hold floor,
    // pruning any obsolete persisted certificate records before scanning INDEX_AT_START.
    PosSigningNoteStartupTip(tip->nHeight, tip->m_anchor_height);
    // The window the check keeps (POS_SIGNING_RECORD_WINDOW): below it a
    // block binds nothing, so nothing older is loaded.
    const uint64_t ref = g_con_bitcoin_anchor ? tip->m_anchor_height : (uint64_t)tip->nHeight;
    const auto in_window = [&](const CBlockIndex* p) {
        const uint64_t key = g_con_bitcoin_anchor ? p->m_anchor_height : (uint64_t)p->nHeight;
        return ref <= key + POS_SIGNING_RECORD_WINDOW;
    };
    const int64_t t0 = GetTimeMicros();
    size_t noted = 0;
    // The active chain from the tip down to the window's edge.
    int lowest = tip->nHeight + 1;
    for (const CBlockIndex* p = tip; p && in_window(p); p = p->pprev) {
        lowest = p->nHeight;
        if (!PosIndexCertifies(p)) continue;
        NoteCertified(p, PosCertRoute::INDEX_AT_START);
        ++noted;
    }
    // Blocks off the active chain: only at heights the window reaches. The
    // index has no height order, so this is one pass over its entries that
    // reads two integers for each block below the window. A block that failed
    // after it connected is loaded too: the check reads its standing, and
    // releases a member from it after one round, as in the run before.
    for (const auto& [hash, pindex] : chainman.m_blockman.m_block_index) {
        if (pindex->nHeight < lowest || active.Contains(pindex) || !in_window(pindex) || !PosIndexCertifiedOnce(pindex)) continue;
        NoteCertified(pindex, PosCertRoute::INDEX_AT_START);
        ++noted;
    }
    PosSigningPruneCertsWindow(tip->nHeight, tip->m_anchor_height);
    LogPrintf("Signing record: %u block(s) with a verified full certificate in the window, read from the block index " /* Continued */
              "of %u entries in %.1f ms\n", (unsigned)noted, (unsigned)chainman.m_blockman.m_block_index.size(),
              (GetTimeMicros() - t0) / 1000.0);
}

bool PosUnbondingFailsNextBlock(const CTransaction& tx, const CCoinsViewCache& view, const CBlockIndex* tip,
                                const Consensus::Params& params, std::string& reason,
                                int spend_anchor_override)
{
    if (!g_con_pos || tip == nullptr || !params.PosUnbondingActiveAt(tip->nHeight + 1)) return false;
    const bool by_anchor = g_con_bitcoin_anchor;
    const int spend_anchor = by_anchor
        ? (spend_anchor_override >= 0 ? spend_anchor_override : (int)tip->m_anchor_height)
        : tip->nHeight + 1;
    const auto anchor_at = [tip, by_anchor](int h) -> int {
        if (h < 0 || h > tip->nHeight) return -1; // created in the mempool
        const CBlockIndex* a = tip->GetAncestor(h);
        if (!a) return -1;
        return by_anchor ? (int)a->m_anchor_height : h;
    };
    return !CheckPosUnbondingTx(tx, view, spend_anchor, anchor_at, params.pos_unbond_anchor_depth, reason);
}

//! SEQUENTIA: whether a transaction carries a payment proof whose links end at
//! an anchor above `anchor_height`. No block at or below a tip anchored at that
//! height recorded such an anchor (anchor heights never fall along a branch), so
//! the proof cannot be valid there.
static bool BtcPayProofAbove(const CTransaction& tx, uint32_t anchor_height)
{
    for (size_t i = 0; i < tx.vin.size() && i < tx.witness.vtxinwit.size(); ++i) {
        if (tx.vin[i].m_is_pegin) continue;
        const auto& slot = tx.witness.vtxinwit[i].m_pegin_witness.stack;
        if (slot.empty()) continue;
        BtcPayment::Records records;
        std::string why;
        if (!BtcPayment::ParseRecords(slot, records, why) || !records.proof) continue;
        if ((uint64_t)records.proof->height + records.proof->links > anchor_height) return true;
    }
    return false;
}

static bool PosStakeRegistrationPopFailsNextBlock(const CTransaction& tx, int next_height,
                                                  const Consensus::Params& params);
static bool PosStakeRegistrationDuplicates(const CTransaction& tx, int height,
                                           const Consensus::Params& params);

//! SEQUENTIA (#464): the reorganization retry (CTxMemPool::KeepForReorgRetry)
//! keeps at most -maxreorgretrytx transactions, in no more memory than the
//! transactions a reorganization may hold while it disconnects blocks.
static size_t ReorgRetryMaxCount()
{
    return (size_t)std::max<int64_t>(0, gArgs.GetIntArg("-maxreorgretrytx", DEFAULT_MAX_REORG_RETRY_TX));
}
static constexpr size_t REORG_RETRY_MAX_USAGE{size_t{MAX_DISCONNECTED_TX_POOL_SIZE} * 1000};
//! The connected blocks a kept transaction has to fit again, counted from when
//! it was first kept (ReorgRetryTx::age): an hour of 60-second blocks. What
//! spends a transaction the reorganization put back fits again once a block
//! mines it; when blocks are full, a deep reorganization's returned
//! transactions take about as many blocks to mine as it disconnected.
static constexpr uint64_t REORG_RETRY_BLOCKS{60};

//! SEQUENTIA (#464): submit again, at a tip that connected blocks made, what a
//! reorganization took out of the mempool for the ancestor or descendant
//! limits (CTxMemPool::KeepForReorgRetry): a block that mines what the
//! reorganization put back lowers the count of what spends it. Each goes
//! through the mempool's checks and limits as a transaction a peer relays does
//! (AcceptToMemoryPool, fees and size limit included), parents before
//! children, and is let back only if it replaces nothing. One refused again
//! for the limits alone waits for the next tip, and so does what spends it,
//! untried, until REORG_RETRY_BLOCKS blocks have connected since it was kept;
//! one refused for anything else is dropped. What spends a dropped transaction
//! is still tried: a block may have mined the dropped one, and then it is
//! valid; if not, the mempool refuses it for its missing inputs. A transaction
//! that spends a coin a pooled transaction spends is dropped untried, and so is
//! one that a transaction kept after it conflicts with: what entered the
//! mempool since is never replaced. Each one let back is announced to peers
//! once validation's locks are released (CTxMemPool::TakeReorgRetryBack). No
//! consensus rule is involved.
static void ReorgRetrySubmit(CChainState& chainstate, CTxMemPool& pool)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main, pool.cs)
{
    AssertLockHeld(::cs_main);
    AssertLockHeld(pool.cs);
    assert(chainstate.GetMempool() == &pool);
    std::vector<ReorgRetryTx> kept = pool.TakeReorgRetry();
    if (kept.empty()) return;
    const size_t n = kept.size();

    // A transaction kept after another that spends one of its coins entered
    // the mempool once the other had left it: the later one stands. A peg-in's
    // coin counts as any other, as the mempool counts it (mapNextTx).
    std::map<COutPoint, size_t> latest_spender;
    for (size_t i = 0; i < n; ++i) {
        for (const CTxIn& in : kept[i].tx->vin) {
            latest_spender[in.prevout] = i; // `kept` is in the order kept
        }
    }
    // Parents before children: a later removal can keep a transaction's parent
    // after it. Kahn's order over the kept set, ties in the order kept. A
    // peg-in spends a Bitcoin coin, which no kept transaction made.
    std::map<uint256, size_t> position;
    for (size_t i = 0; i < n; ++i) position.emplace(kept[i].tx->GetHash(), i);
    std::vector<std::vector<size_t>> children(n);
    std::vector<size_t> parents_left(n, 0);
    std::set<size_t> ready;
    for (size_t i = 0; i < n; ++i) {
        for (const CTxIn& in : kept[i].tx->vin) {
            if (in.m_is_pegin) continue;
            const auto p = position.find(in.prevout.hash);
            if (p == position.end() || p->second == i) continue;
            children[p->second].push_back(i);
            ++parents_left[i];
        }
        if (parents_left[i] == 0) ready.insert(i);
    }

    // Whether a kept transaction it spends waits.
    std::vector<bool> parent_waits(n, false);
    std::vector<CTransactionRef> back;
    std::vector<ReorgRetryTx> wait;
    size_t dropped{0}, already{0};
    while (!ready.empty()) {
        const size_t i = *ready.begin();
        ready.erase(ready.begin());
        ReorgRetryTx& t = kept[i];
        const uint256 txid = t.tx->GetHash();
        // Whether it is in the mempool once tried, and whether it waits.
        bool pooled = false;
        bool waits = false;
        std::string drop;
        bool superseded = false;
        bool conflicts = false;
        // Every coin it spends, as MemPoolAccept looks for conflicts.
        for (const CTxIn& in : t.tx->vin) {
            if (latest_spender[in.prevout] != i) superseded = true;
            const auto spender = pool.mapNextTx.find(in.prevout);
            if (spender != pool.mapNextTx.end() && spender->second->GetHash() != txid) conflicts = true;
        }
        if (superseded) {
            drop = "a transaction kept after it spends a coin it spends";
        } else if (parent_waits[i]) {
            waits = true;
        } else if (pool.exists(GenTxid::Txid(txid))) {
            pooled = true; // submitted again by another way meanwhile
            ++already;
        } else if (conflicts) {
            drop = "a pooled transaction spends a coin it spends";
        } else {
            // A conflict found here refuses it rather than replacing anything
            // ("bip125-replacement-disallowed"); none is left after the check
            // above, made under the same locks.
            const MempoolAcceptResult r = AcceptToMemoryPool(chainstate, t.tx, GetTime(), /*bypass_limits=*/false,
                                                             /*test_accept=*/false, /*allow_replacement=*/false);
            if (r.m_result_type == MempoolAcceptResult::ResultType::VALID) {
                pooled = true;
                back.push_back(t.tx);
            } else if (r.m_state.GetRejectReason() == "too-long-mempool-chain" ||
                       r.m_state.GetRejectReason() == "btcpay-floor-package-too-large") {
                // The bound on what a floor-only spend carries is a limit as
                // these are: it lifts once a block mines that spend.
                waits = true;
            } else {
                drop = r.m_state.ToString();
            }
        }
        if (waits && t.age >= REORG_RETRY_BLOCKS) {
            waits = false;
            drop = strprintf("still over the limits %u blocks after it was kept", t.age);
        }
        for (const size_t c : children[i]) {
            if (waits) parent_waits[c] = true;
            if (--parents_left[c] == 0) ready.insert(c);
        }
        if (waits) {
            wait.push_back(std::move(t));
        } else if (!pooled) {
            ++dropped;
            LogPrint(BCLog::MEMPOOL, "Reorg retry: %s dropped: %s\n", txid.ToString(), drop);
        }
    }
    const size_t waiting = wait.size();
    if (!wait.empty()) pool.KeepForReorgRetry(std::move(wait), ReorgRetryMaxCount(), REORG_RETRY_MAX_USAGE);
    if (!back.empty()) pool.NoteReorgRetryBack(back);
    LogPrint(BCLog::MEMPOOL, "Reorg retry: at height %d, %u of %u kept transaction(s) back in the mempool, %u there already, %u wait, %u dropped\n",
             chainstate.m_chain.Height(), back.size(), n, already, waiting, dropped);
}

void CChainState::MaybeUpdateMempoolForReorg(
    DisconnectedBlockTransactions& disconnectpool,
    bool fAddToMempool, const CBlockIndex* final_tip)
{
    if (!m_mempool) return;

    AssertLockHeld(cs_main);
    AssertLockHeld(m_mempool->cs);
    std::vector<uint256> vHashUpdate;
    // disconnectpool's insertion_order index sorts the entries from
    // oldest to newest, but the oldest entry will be the last tx from the
    // latest mined block that was disconnected.
    // Iterate disconnectpool in reverse, so that we add transactions
    // back to the mempool starting with the earliest transaction that had
    // been previously seen in a block.
    // SEQUENTIA: a claim that cannot be valid where this reorganization ends
    // waits for re-attachment at once, without the mempool's checks (6.3).
    const bool divert = fAddToMempool && final_tip && m_params.GetConsensus().BtcPaymentActiveAt(final_tip->nHeight + 1);
    // Claims are held only where the rule binds the next block: before its
    // height a slot's bytes are ignored by consensus and mean nothing.
    const CBlockIndex* judged_tip = final_tip ? final_tip : m_chain.Tip();
    const bool btcpay_hold = fAddToMempool && judged_tip &&
                             m_params.GetConsensus().BtcPaymentActiveAt(judged_tip->nHeight + 1);
    unsigned diverted = 0;
    // The pooled descendants that removeRecursive takes with `tx`, which is
    // not in the mempool, parents first.
    const auto pooled_descendants = [&](const CTransaction& tx) EXCLUSIVE_LOCKS_REQUIRED(m_mempool->cs) {
        CTxMemPool::setEntries children, all;
        for (uint32_t n = 0; n < tx.vout.size(); ++n) {
            const auto next = m_mempool->mapNextTx.find(COutPoint(tx.GetHash(), n));
            if (next == m_mempool->mapNextTx.end()) continue;
            if (const auto e = m_mempool->GetIter(next->second->GetHash())) children.insert(*e);
        }
        for (CTxMemPool::txiter c : children) m_mempool->CalculateDescendants(c, all);
        std::vector<CTxMemPool::txiter> ordered(all.begin(), all.end());
        std::sort(ordered.begin(), ordered.end(), [](CTxMemPool::txiter x, CTxMemPool::txiter y) {
            return x->GetCountWithAncestors() < y->GetCountWithAncestors();
        });
        return ordered;
    };
    // A held claim's descendants follow it back (6.3): each transaction of the
    // disconnected blocks refused only because a held claim (or a transaction
    // kept to follow one) made its inputs, and the pooled descendants that
    // removeRecursive takes with either. `root_of` maps each to its claim.
    std::map<uint256, uint256> root_of;
    unsigned followers = 0;
    const auto keep_pooled_descendants = [&](const CTransaction& tx, const uint256& root) EXCLUSIVE_LOCKS_REQUIRED(m_mempool->cs) {
        for (CTxMemPool::txiter e : pooled_descendants(tx)) {
            if (BtcPaymentNoteDependent(root, e->GetSharedTx())) {
                root_of.emplace(e->GetTx().GetHash(), root);
                ++followers;
            }
        }
    };
    const auto hold_claim = [&](const CTransactionRef& tx) EXCLUSIVE_LOCKS_REQUIRED(m_mempool->cs) {
        BtcPaymentNotePending(tx);
        if (!BtcPaymentIsWaiting(tx->GetHash())) return;
        root_of[tx->GetHash()] = tx->GetHash();
        keep_pooled_descendants(*tx, tx->GetHash());
    };
    // SEQUENTIA (#464): a reorganization re-orders transactions, never drops
    // them, and the ancestor and descendant limits would drop those that only
    // the order of their return puts over them. Kept to be submitted again as
    // blocks connect (ReorgRetrySubmit): a transaction of the disconnected
    // blocks refused for the limits alone, one refused because it spends what
    // such a one made, the pooled descendants the removal takes with either,
    // and what UpdateTransactionsFromBlock removes for the limits below.
    const bool retry_on = fAddToMempool && ReorgRetryMaxCount() > 0;
    std::vector<ReorgRetryTx> retry;
    std::set<uint256> retry_made;
    const auto keep_for_retry = [&](const CTransactionRef& tx) EXCLUSIVE_LOCKS_REQUIRED(m_mempool->cs) {
        const int64_t vsize = std::max<int64_t>(1, GetVirtualTransactionSize(*tx));
        retry.push_back(ReorgRetryTx{tx, (double)BtcPayFeeValue(*tx) / (double)vsize});
        retry_made.insert(tx->GetHash());
        for (CTxMemPool::txiter e : pooled_descendants(*tx)) retry.push_back(ReorgRetryFromEntry(*e));
    };
    const auto spends_kept = [&](const CTransaction& tx) {
        for (const CTxIn& in : tx.vin) {
            if (!in.m_is_pegin && retry_made.count(in.prevout.hash)) return true;
        }
        return false;
    };
    auto it = disconnectpool.queuedTx.get<insertion_order>().rbegin();
    while (it != disconnectpool.queuedTx.get<insertion_order>().rend()) {
        if (divert && HasBtcPaymentRecords(**it) && BtcPayProofAbove(**it, final_tip->m_anchor_height)) {
            hold_claim(*it);
            m_mempool->removeRecursive(**it, MemPoolRemovalReason::REORG);
            ++diverted;
            ++it;
            continue;
        }
        // ignore validation errors in resurrected transactions
        bool accepted = false;
        bool over_limits = false;
        if (fAddToMempool && !(*it)->IsCoinBase()) {
            const MempoolAcceptResult back = AcceptToMemoryPool(*this, *it, GetTime(),
                /*bypass_limits=*/true, /*test_accept=*/false);
            accepted = back.m_result_type == MempoolAcceptResult::ResultType::VALID;
            over_limits = !accepted && back.m_state.GetRejectReason() == "too-long-mempool-chain";
        }
        if (!accepted) {
            // If the transaction doesn't make it in to the mempool, remove any
            // transactions that depend on it (which would now be orphans).
            // SEQUENTIA: a bitcoin-payment claim is kept for re-attachment (6.3),
            // and a transaction spending what a held claim made follows it.
            bool btcpay_kept = false;
            if (btcpay_hold && HasBtcPaymentRecords(**it)) {
                hold_claim(*it);
                btcpay_kept = true;
            } else if (btcpay_hold && !(*it)->IsCoinBase()) {
                std::optional<uint256> root;
                for (const CTxIn& in : (*it)->vin) {
                    if (in.m_is_pegin) continue;
                    if (const auto r = root_of.find(in.prevout.hash); r != root_of.end()) {
                        root = r->second;
                        break;
                    }
                }
                if (root && BtcPaymentNoteDependent(*root, *it)) {
                    root_of.emplace((*it)->GetHash(), *root);
                    ++followers;
                    keep_pooled_descendants(**it, *root);
                    btcpay_kept = true;
                }
            }
            if (retry_on && !btcpay_kept && !(*it)->IsCoinBase() && (over_limits || spends_kept(**it))) {
                keep_for_retry(*it);
            }
            m_mempool->removeRecursive(**it, MemPoolRemovalReason::REORG);
        } else if (m_mempool->exists(GenTxid::Txid((*it)->GetHash()))) {
            vHashUpdate.push_back((*it)->GetHash());
        }
        ++it;
    }
    if (diverted) {
        LogPrint(BCLog::MEMPOOL, "BtcPayment: %u claim(s) of a disconnected block held for re-attachment: their proofs link to anchors above %u, where this reorganization ends\n",
                 diverted, final_tip->m_anchor_height);
    }
    if (followers) {
        LogPrint(BCLog::MEMPOOL, "BtcPayment: %u transaction(s) spending what held claims made kept to follow them back\n",
                 followers);
    }
    disconnectpool.queuedTx.clear();
    // AcceptToMemoryPool/addUnchecked all assume that new mempool entries have
    // no in-mempool children, which is generally not true when adding
    // previously-confirmed transactions back to the mempool.
    // UpdateTransactionsFromBlock finds descendants of any transactions in
    // the disconnectpool that were added back and cleans up the mempool state.
    const uint64_t ancestor_count_limit = gArgs.GetIntArg("-limitancestorcount", DEFAULT_ANCESTOR_LIMIT);
    const uint64_t ancestor_size_limit = gArgs.GetIntArg("-limitancestorsize", DEFAULT_ANCESTOR_SIZE_LIMIT) * 1000;
    m_mempool->UpdateTransactionsFromBlock(vHashUpdate, ancestor_size_limit, ancestor_count_limit,
                                           retry_on ? &retry : nullptr);
    // SEQUENTIA: what the pool carries on a spend that read only a floor is
    // bounded where it joins (BTCPAY_FLOOR_PACKAGE_VSIZE), as is the number of
    // its descendants, so that a spend that reads a payment proof can always
    // replace it (6.2). A reorganization returns such a spend without either
    // limit, beneath what was pooled on its outputs while it was mined. Where
    // that is more than admission lets one such spend carry (the bound and one
    // further child, the descendant count and one further child), what was
    // pooled on it leaves the pool, kept to be submitted again through
    // admission as blocks connect (ReorgRetrySubmit): it rejoins as far as the
    // bound allows, and whole once the spend is mined again. What the
    // disconnected blocks carried on it stays: a producer took it.
    if (fAddToMempool && !vHashUpdate.empty() && m_chain.Tip() &&
        m_params.GetConsensus().BtcPaymentActiveAt(m_chain.Height() + 1)) {
        const int64_t most_vsize = BtcPayFloorPackageLimit() + int64_t{EXTRA_DESCENDANT_TX_SIZE_LIMIT};
        const uint64_t most_count = uint64_t(std::max<int64_t>(1, gArgs.GetIntArg("-limitdescendantcount", DEFAULT_DESCENDANT_LIMIT))) + 1;
        const std::set<uint256> returned(vHashUpdate.begin(), vHashUpdate.end());
        CTxMemPool::setEntries over;
        for (const uint256& hash : vHashUpdate) {
            const std::optional<CTxMemPool::txiter> spend = m_mempool->GetIter(hash);
            if (!spend) continue;
            if (int64_t((*spend)->GetSizeWithDescendants()) <= most_vsize &&
                (*spend)->GetCountWithDescendants() <= most_count) continue;
            if (!BtcPayHasFloorOnlyInput((*spend)->GetTx())) continue;
            CTxMemPool::setEntries descendants;
            m_mempool->CalculateDescendants(*spend, descendants);
            // No transaction a block carried spends one only the pool held, so
            // `over` holds every descendant of each one it holds (RemoveStaged).
            for (CTxMemPool::txiter d : descendants) {
                if (!returned.count(d->GetTx().GetHash())) over.insert(d);
            }
        }
        if (!over.empty()) {
            if (retry_on) {
                std::vector<CTxMemPool::txiter> ordered(over.begin(), over.end());
                std::sort(ordered.begin(), ordered.end(), [](CTxMemPool::txiter x, CTxMemPool::txiter y) {
                    return x->GetCountWithAncestors() < y->GetCountWithAncestors();
                });
                for (CTxMemPool::txiter d : ordered) retry.push_back(ReorgRetryFromEntry(*d));
            }
            LogPrint(BCLog::MEMPOOL, "BtcPayment: %u pooled transaction(s) on floor-only spends a reorganization returned over the bound leave the mempool%s\n",
                     over.size(), retry_on ? ", to be submitted again as blocks connect" : "");
            m_mempool->RemoveStaged(over, false, MemPoolRemovalReason::SIZELIMIT);
        }
    }
    if (!retry.empty()) {
        const size_t found = retry.size();
        m_mempool->KeepForReorgRetry(std::move(retry), ReorgRetryMaxCount(), REORG_RETRY_MAX_USAGE);
        LogPrint(BCLog::MEMPOOL, "Reorg retry: %u transaction(s) the ancestor or descendant limits keep out of the mempool, to be submitted again as blocks connect; %u kept\n",
                 found, m_mempool->ReorgRetryCount());
    }

    // Predicate to use for filtering transactions in removeForReorg.
    // Checks whether the transaction is still final and, if it spends a coinbase output, mature.
    // Also updates valid entries' cached LockPoints if needed.
    // If false, the tx is still valid and its lockpoints are updated.
    // If true, the tx would be invalid in the next block; remove this entry and all of its descendants.
    const auto filter_final_and_mature = [this, flags=STANDARD_LOCKTIME_VERIFY_FLAGS](CTxMemPool::txiter it)
        EXCLUSIVE_LOCKS_REQUIRED(m_mempool->cs, ::cs_main) {
        AssertLockHeld(m_mempool->cs);
        AssertLockHeld(::cs_main);
        const CTransaction& tx = it->GetTx();

        // The transaction must be final.
        if (!CheckFinalTx(m_chain.Tip(), tx, flags)) return true;
        LockPoints lp = it->GetLockPoints();
        const bool validLP{TestLockPointValidity(m_chain, lp)};
        CCoinsViewMemPool view_mempool(&CoinsTip(), *m_mempool);
        // CheckSequenceLocks checks if the transaction will be final in the next block to be
        // created on top of the new chain. We use useExistingLockPoints=false so that, instead of
        // using the information in lp (which might now refer to a block that no longer exists in
        // the chain), it will update lp to contain LockPoints relevant to the new chain.
        if (!CheckSequenceLocks(m_chain.Tip(), view_mempool, tx, flags, &lp, validLP)) {
            // If CheckSequenceLocks fails, remove the tx and don't depend on the LockPoints.
            return true;
        } else if (!validLP) {
            // If CheckSequenceLocks succeeded, it also updated the LockPoints.
            // Now update the mempool entry lockpoints as well.
            m_mempool->mapTx.modify(it, [&lp](CTxMemPoolEntry& e) { e.UpdateLockPoints(lp); });
        }

        // If the transaction spends any coinbase outputs, it must be mature.
        if (it->GetSpendsCoinbase()) {
            for (const CTxIn& txin : tx.vin) {
                auto it2 = m_mempool->mapTx.find(txin.prevout.hash);
                if (it2 != m_mempool->mapTx.end())
                    continue;
                const Coin& coin{CoinsTip().AccessCoin(txin.prevout)};
                assert(!coin.IsSpent());
                const auto mempool_spend_height{m_chain.Tip()->nHeight + 1};
                // SEQUENTIA: the maturity consensus applies at that height
                // (CheckTxInputs), not the inherited constant. A reorg that
                // lowers the tip by one block makes a spend admitted at exactly
                // the chain's maturity premature again; reading 100 here kept
                // it, and every block template then failed on it.
                if (coin.IsCoinBase() && mempool_spend_height - coin.nHeight < CoinbaseMaturityAt(mempool_spend_height)) {
                    return true;
                }
            }
        }
        // SEQUENTIA: bitcoin-payment records, judged again for the next block.
        // A claim whose lock left the chain, whose coin anchor moved, or whose
        // proof is stale is evicted and kept for re-attachment (6.3).
        if (m_params.GetConsensus().BtcPaymentActiveAt(m_chain.Height() + 1) && HasBtcPaymentRecords(tx)) {
            CCoinsViewCache view(&view_mempool);
            std::string reason;
            if (CheckTxBtcPaymentRecords(tx, view, m_chain.Tip(), /*in_block=*/false, m_chain.Tip()->m_anchor_height,
                                         m_chain.Tip()->m_anchor_hash, nullptr, reason) != BtcPayVerdict::OK) {
                LogPrintf("Evicting %s from the mempool after a reorg: %s\n", tx.GetHash().ToString(), reason);
                BtcPaymentNotePending(it->GetSharedTx());
                // Its pooled descendants, which the eviction takes with it,
                // wait with it and come back after it (6.3), parents first.
                if (BtcPaymentIsWaiting(tx.GetHash())) {
                    CTxMemPool::setEntries all;
                    m_mempool->CalculateDescendants(it, all);
                    all.erase(it);
                    std::vector<CTxMemPool::txiter> ordered(all.begin(), all.end());
                    std::sort(ordered.begin(), ordered.end(), [](CTxMemPool::txiter x, CTxMemPool::txiter y) {
                        return x->GetCountWithAncestors() < y->GetCountWithAncestors();
                    });
                    for (CTxMemPool::txiter d : ordered) BtcPaymentNoteDependent(tx.GetHash(), d->GetSharedTx());
                }
                return true;
            }
        }
        // SEQUENTIA two-step unbonding: judged again at the tip the reorg ended
        // on. A reorg can disconnect the unbonding transaction a waiting claim
        // spends (an anchor-driven reorg puts it back in the mempool, and a
        // claim of a mempool output is premature), lower the anchor a claim was
        // admitted against, or carry the chain across the activation height.
        // Left in place, any of these makes every block template fail.
        if (g_con_pos) {
            CCoinsViewCache view(&view_mempool);
            std::string reason;
            if (PosUnbondingFailsNextBlock(tx, view, m_chain.Tip(), m_params.GetConsensus(), reason)) {
                LogPrintf("Evicting %s from the mempool after a reorg: %s at height %d\n",
                          tx.GetHash().ToString(), reason, m_chain.Height() + 1);
                return true;
            }
            if (PosRecordSpendFailsNextBlock(tx, view, m_chain.Tip(), m_params.GetConsensus())) {
                LogPrintf("Evicting %s from the mempool after a reorg: a stake record spend signed for the other side of the records-v2 height, at height %d\n",
                          tx.GetHash().ToString(), m_chain.Height() + 1);
                return true;
            }
            if (PosStakeRegistrationDuplicates(tx, m_chain.Height() + 1, m_params.GetConsensus())) {
                LogPrint(BCLog::MEMPOOL, "Evicting %s from the mempool after a reorg: bad-stake-bls-duplicate\n", tx.GetHash().ToString());
                return true;
            }
            if (PosStakeRegistrationPopFailsNextBlock(tx, m_chain.Height() + 1, m_params.GetConsensus())) {
                LogPrintf("Evicting %s from the mempool after a reorg: a stake BLS proof of possession signed for the other side of the stake-auth height, at height %d\n",
                          tx.GetHash().ToString(), m_chain.Height() + 1);
                return true;
            }
        }
        // Transaction is still valid and cached LockPoints are updated.
        return false;
    };

    // We also need to remove any now-immature transactions
    m_mempool->removeForReorg(m_chain, filter_final_and_mature);
    // Re-limit mempool size, in case we added any transactions
    LimitMempoolSize(
        *m_mempool,
        this->CoinsTip(),
        gArgs.GetIntArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE) * 1000000,
        std::chrono::hours{gArgs.GetIntArg("-mempoolexpiry", DEFAULT_MEMPOOL_EXPIRY)});
}

/**
* Checks to avoid mempool polluting consensus critical paths since cached
* signature and script validity results will be reused if we validate this
* transaction again during block validation.
* */
static bool CheckInputsFromMempoolAndCache(const CTransaction& tx, TxValidationState& state,
                const CCoinsViewCache& view, const CTxMemPool& pool,
                unsigned int flags, PrecomputedTransactionData& txdata, CCoinsViewCache& coins_tip)
                EXCLUSIVE_LOCKS_REQUIRED(cs_main, pool.cs)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(pool.cs);

    assert(!tx.IsCoinBase());
    for (const CTxIn& txin : tx.vin) {
        if (txin.m_is_pegin) {
            continue;
        }

        const Coin& coin = view.AccessCoin(txin.prevout);

        // This coin was checked in PreChecks and MemPoolAccept
        // has been holding cs_main since then.
        Assume(!coin.IsSpent());
        if (coin.IsSpent()) return false;

        // If the Coin is available, there are 2 possibilities:
        // it is available in our current ChainstateActive UTXO set,
        // or it's a UTXO provided by a transaction in our mempool.
        // Ensure the scriptPubKeys in Coins from CoinsView are correct.
        const CTransactionRef& txFrom = pool.get(txin.prevout.hash);
        if (txFrom) {
            assert(txFrom->GetHash() == txin.prevout.hash);
            assert(txFrom->vout.size() > txin.prevout.n);
            assert(txFrom->vout[txin.prevout.n] == coin.out);
        } else {
            const Coin& coinFromUTXOSet = coins_tip.AccessCoin(txin.prevout);
            assert(!coinFromUTXOSet.IsSpent());
            assert(coinFromUTXOSet.out == coin.out);
        }
    }

    // Call CheckInputScripts() to cache signature and script validity against current tip consensus rules.
    return CheckInputScripts(tx, state, view, flags, /* cacheSigStore= */ true, /* cacheFullScriptStore= */ true, txdata);
}

namespace {

class MemPoolAccept
{
public:
    explicit MemPoolAccept(CTxMemPool& mempool, CChainState& active_chainstate) : m_pool(mempool), m_view(&m_dummy), m_viewmempool(&active_chainstate.CoinsTip(), m_pool), m_active_chainstate(active_chainstate),
        m_limit_ancestors(gArgs.GetIntArg("-limitancestorcount", DEFAULT_ANCESTOR_LIMIT)),
        m_limit_ancestor_size(gArgs.GetIntArg("-limitancestorsize", DEFAULT_ANCESTOR_SIZE_LIMIT)*1000),
        m_limit_descendants(gArgs.GetIntArg("-limitdescendantcount", DEFAULT_DESCENDANT_LIMIT)),
        m_limit_descendant_size(gArgs.GetIntArg("-limitdescendantsize", DEFAULT_DESCENDANT_SIZE_LIMIT)*1000) {
    }

    // We put the arguments we're handed into a struct, so we can pass them
    // around easier.
    struct ATMPArgs {
        const CChainParams& m_chainparams;
        const int64_t m_accept_time;
        const bool m_bypass_limits;
        /*
         * Return any outpoints which were not previously present in the coins
         * cache, but were added as a result of validating the tx for mempool
         * acceptance. This allows the caller to optionally remove the cache
         * additions if the associated transaction ends up being rejected by
         * the mempool.
         */
        std::vector<COutPoint>& m_coins_to_uncache;
        const bool m_test_accept;
        /** Whether we allow transactions to replace mempool transactions by BIP125 rules. If false,
         * any transaction spending the same inputs as a transaction in the mempool is considered
         * a conflict. */
        const bool m_allow_bip125_replacement;
        /** When true, the mempool will not be trimmed when individual transactions are submitted in
         * Finalize(). Instead, limits should be enforced at the end to ensure the package is not
         * partially submitted.
         */
        const bool m_package_submission;
        /** SEQUENTIA: judge a payment proof's last link as for a next block that
         * records this anchor (the early set, doc 6.4). Test runs only. */
        const std::pair<uint32_t, uint256>* m_btcpay_next_anchor{nullptr};

        /** Parameters for single transaction mempool validation. */
        static ATMPArgs SingleAccept(const CChainParams& chainparams, int64_t accept_time,
                                     bool bypass_limits, std::vector<COutPoint>& coins_to_uncache,
                                     bool test_accept, bool allow_bip125_replacement) {
            return ATMPArgs{/* m_chainparams */ chainparams,
                            /* m_accept_time */ accept_time,
                            /* m_bypass_limits */ bypass_limits,
                            /* m_coins_to_uncache */ coins_to_uncache,
                            /* m_test_accept */ test_accept,
                            /* m_allow_bip125_replacement */ allow_bip125_replacement,
                            /* m_package_submission */ false,
            };
        }

        /** Parameters for test package mempool validation through testmempoolaccept. */
        static ATMPArgs PackageTestAccept(const CChainParams& chainparams, int64_t accept_time,
                                          std::vector<COutPoint>& coins_to_uncache) {
            return ATMPArgs{/* m_chainparams */ chainparams,
                            /* m_accept_time */ accept_time,
                            /* m_bypass_limits */ false,
                            /* m_coins_to_uncache */ coins_to_uncache,
                            /* m_test_accept */ true,
                            /* m_allow_bip125_replacement */ false,
                            /* m_package_submission */ false, // not submitting to mempool
            };
        }

        /** Parameters for child-with-unconfirmed-parents package validation. */
        static ATMPArgs PackageChildWithParents(const CChainParams& chainparams, int64_t accept_time,
                                                std::vector<COutPoint>& coins_to_uncache) {
            return ATMPArgs{/* m_chainparams */ chainparams,
                            /* m_accept_time */ accept_time,
                            /* m_bypass_limits */ false,
                            /* m_coins_to_uncache */ coins_to_uncache,
                            /* m_test_accept */ false,
                            /* m_allow_bip125_replacement */ false,
                            /* m_package_submission */ true,
            };
        }
        // No default ctor to avoid exposing details to clients and allowing the possibility of
        // mixing up the order of the arguments. Use static functions above instead.
        ATMPArgs() = delete;
    };

    // Single transaction acceptance
    MempoolAcceptResult AcceptSingleTransaction(const CTransactionRef& ptx, ATMPArgs& args) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
    * Multiple transaction acceptance. Transactions may or may not be interdependent, but must not
    * conflict with each other, and the transactions cannot already be in the mempool. Parents must
    * come before children if any dependencies exist.
    */
    PackageMempoolAcceptResult AcceptMultipleTransactions(const std::vector<CTransactionRef>& txns, ATMPArgs& args) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    /**
     * Package (more specific than just multiple transactions) acceptance. Package must be a child
     * with all of its unconfirmed parents, and topologically sorted.
     */
    PackageMempoolAcceptResult AcceptPackage(const Package& package, ATMPArgs& args) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

private:
    // All the intermediate state that gets passed between the various levels
    // of checking a given transaction.
    struct Workspace {
        // explicit Workspace(const CTransactionRef& ptx) : m_ptx(ptx), m_hash(ptx->GetHash()) {} // ELEMENTS: unused since we need the genesis block hash
        explicit Workspace(const CTransactionRef& ptx, const uint256& hash_genesis_block) : m_ptx(ptx), m_hash(ptx->GetHash()), m_precomputed_txdata(hash_genesis_block) {} // ELEMENTS
        /** Txids of mempool transactions that this transaction directly conflicts with. */
        std::set<uint256> m_conflicts;
        std::set<std::pair<uint256, COutPoint> > m_set_pegins_spent;
        /** SEQUENTIA: replacing a pooled transaction of the same txid by a lighter or
         *  fresher bitcoin-payment proof (doc/sequentia/bitcoin-payment-proof.md 6.2). */
        bool m_btcpay_witness_replace{false};
        //! SEQUENTIA: a spend that read a payment proof, whose every direct
        //! conflict read only a floor: it replaces them whatever their fees.
        bool m_btcpay_proof_over_floor{false};
        //! SEQUENTIA: whether the bound on what the pool carries on a spend
        //! that read only a floor applies to it (PreChecks).
        bool m_btcpay_floor_bound{false};
        /** Iterators to mempool entries that this transaction directly conflicts with. */
        CTxMemPool::setEntries m_iters_conflicting;
        /** Iterators to all mempool entries that would be replaced by this transaction, including
         * those it directly conflicts with and their descendants. */
        CTxMemPool::setEntries m_all_conflicting;
        /** All mempool ancestors of this transaction. */
        CTxMemPool::setEntries m_ancestors;
        /** Mempool entry constructed for this transaction. Constructed in PreChecks() but not
         * inserted into the mempool until Finalize(). */
        std::unique_ptr<CTxMemPoolEntry> m_entry;
        /** Pointers to the transactions that have been removed from the mempool and replaced by
         * this transaction, used to return to the MemPoolAccept caller. Only populated if
         * validation is successful and the original transactions are removed. */
        std::list<CTransactionRef> m_replaced_transactions;

        /** Virtual size of the transaction as used by the mempool, calculated using serialized size
         * of the transaction and sigops. */
        int64_t m_vsize;
        /** Fees paid by this transaction: total input amounts subtracted by total output amounts. */
        CAmount m_base_fees;
        /** Base fees + any fee delta set by the user with prioritisetransaction. */
        CAmount m_modified_fees;
        /** Total modified fees of all transactions being replaced. */
        CAmount m_conflicting_fees{0};
        /** Total virtual size of all transactions being replaced. */
        size_t m_conflicting_size{0};

        const CTransactionRef& m_ptx;
        /** Txid. */
        const uint256& m_hash;
        TxValidationState m_state;
        /** A temporary cache containing serialized transaction data for signature verification.
         * Reused across PolicyScriptChecks and ConsensusScriptChecks. */
        PrecomputedTransactionData m_precomputed_txdata;
    };

    // Run the policy checks on a given transaction, excluding any script checks.
    // Looks up inputs, calculates feerate, considers replacement, evaluates
    // package limits, etc. As this function can be invoked for "free" by a peer,
    // only tests that are fast should be done here (to avoid CPU DoS).
    bool PreChecks(ATMPArgs& args, Workspace& ws) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // Run checks for mempool replace-by-fee.
    bool ReplacementChecks(Workspace& ws) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // Enforce package mempool ancestor/descendant limits (distinct from individual
    // ancestor/descendant limits done in PreChecks).
    bool PackageMempoolChecks(const std::vector<CTransactionRef>& txns,
                              PackageValidationState& package_state) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // SEQUENTIA: the bound on what the pool carries on a spend that read only a
    // floor (BTCPAY_FLOOR_PACKAGE_VSIZE), on each such pooled ancestor, once what
    // the transaction replaces is known (ReplacementChecks).
    bool BtcPayFloorChecks(Workspace& ws) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // SEQUENTIA: the same bound over a package, each transaction counted with
    // what the package's earlier transactions add, as if they were pooled.
    bool PackageBtcPayFloorChecks(std::vector<Workspace>& workspaces,
                                  std::map<const uint256, const MempoolAcceptResult>& results,
                                  PackageValidationState& package_state) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // Run the script checks using our policy flags. As this can be slow, we should
    // only invoke this on transactions that have otherwise passed policy checks.
    bool PolicyScriptChecks(const ATMPArgs& args, Workspace& ws) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // Re-run the script checks, using consensus flags, and try to cache the
    // result in the scriptcache. This should be done after
    // PolicyScriptChecks(). This requires that all inputs either be in our
    // utxo set or in the mempool.
    bool ConsensusScriptChecks(const ATMPArgs& args, Workspace& ws) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // Try to add the transaction to the mempool, removing any conflicts first.
    // Returns true if the transaction is in the mempool after any size
    // limiting is performed, false otherwise.
    bool Finalize(const ATMPArgs& args, Workspace& ws) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // Submit all transactions to the mempool and call ConsensusScriptChecks to add to the script
    // cache - should only be called after successful validation of all transactions in the package.
    // The package may end up partially-submitted after size limiting; returns true if all
    // transactions are successfully added to the mempool, false otherwise.
    bool SubmitPackage(const ATMPArgs& args, std::vector<Workspace>& workspaces, PackageValidationState& package_state,
                       std::map<const uint256, const MempoolAcceptResult>& results)
         EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_pool.cs);

    // Compare a package's feerate against minimum allowed.
    bool CheckFeeRate(size_t package_size, CAmount package_fee, TxValidationState& state) EXCLUSIVE_LOCKS_REQUIRED(::cs_main, m_pool.cs)
    {
        AssertLockHeld(::cs_main);
        AssertLockHeld(m_pool.cs);
        CAmount mempoolRejectFee = m_pool.GetMinFee(gArgs.GetIntArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE) * 1000000).GetFee(package_size);
        if (mempoolRejectFee > 0 && package_fee < mempoolRejectFee) {
            return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "mempool min fee not met", strprintf("%d < %d", package_fee, mempoolRejectFee));
        }

        if (package_fee < ::minRelayTxFee.GetFee(package_size)) {
            return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "min relay fee not met", strprintf("%d < %d", package_fee, ::minRelayTxFee.GetFee(package_size)));
        }
        return true;
    }

private:
    CTxMemPool& m_pool;
    CCoinsViewCache m_view;
    CCoinsViewMemPool m_viewmempool;
    CCoinsView m_dummy;

    CChainState& m_active_chainstate;

    // The package limits in effect at the time of invocation.
    const size_t m_limit_ancestors;
    const size_t m_limit_ancestor_size;
    // These may be modified while evaluating a transaction (eg to account for
    // in-mempool conflicts; see below).
    size_t m_limit_descendants;
    size_t m_limit_descendant_size;

    /** Whether the transaction(s) would replace any mempool transactions. If so, RBF rules apply. */
    bool m_rbf{false};
};

//! SEQUENTIA: whether `tx` declares a supervised asset, well formed or not.
static bool CarriesSupervisionDeclaration(const CTransaction& tx)
{
    bool malformed = false;
    return SupervisionFromTx(tx, malformed).has_value() || malformed;
}

//! SEQUENTIA: whether `tx` has an output or a reissuance whose asset or amount
//! cannot be read. A transaction moving or reissuing a supervised asset may have
//! neither (src/supervision.h).
static bool HasNonExplicitOutputOrReissuance(const CTransaction& tx)
{
    for (const CTxOut& out : tx.vout) {
        if (!out.nAsset.IsExplicit() || !out.nValue.IsExplicit()) return true;
    }
    for (const CTxIn& in : tx.vin) {
        if (in.assetIssuance.IsNull() || in.assetIssuance.assetBlindingNonce.IsNull()) continue;
        if (!in.assetIssuance.nAmount.IsExplicit()) return true;
    }
    return false;
}

//! SEQUENTIA: whether any of these mempool entries declares a supervised asset.
static bool AnySupervisionDeclaration(const CTxMemPool::setEntries& entries)
{
    return std::any_of(entries.begin(), entries.end(), [](const CTxMemPool::txiter& entry) {
        return CarriesSupervisionDeclaration(entry->GetTx());
    });
}

bool MemPoolAccept::PreChecks(ATMPArgs& args, Workspace& ws)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);
    const CTransactionRef& ptx = ws.m_ptx;
    const CTransaction& tx = *ws.m_ptx;
    const uint256& hash = ws.m_hash;

    // Copy/alias what we need out of args
    const int64_t nAcceptTime = args.m_accept_time;
    const bool bypass_limits = args.m_bypass_limits;
    std::vector<COutPoint>& coins_to_uncache = args.m_coins_to_uncache;
    const CChainParams& chainparams = args.m_chainparams;

    // Alias what we need out of ws
    TxValidationState& state = ws.m_state;
    std::unique_ptr<CTxMemPoolEntry>& entry = ws.m_entry;
    std::set<std::pair<uint256, COutPoint>>& setPeginsSpent = ws.m_set_pegins_spent;

    if (!CheckTransaction(tx, state)) {
        return false; // state filled in by CheckTransaction
    }

    // Coinbase is only valid in a block, not as a loose transaction
    if (tx.IsCoinBase())
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "coinbase");

    // Rather not work on nonstandard transactions (unless -testnet/-regtest)
    std::string reason;
    if (fRequireStandard && !IsStandardTx(tx, reason))
        return state.Invalid(TxValidationResult::TX_NOT_STANDARD, reason);

    // SEQUENTIA: keep a supervision declaration out of the mempool until the
    // chain has reached the height that gives it meaning (src/supervision.h).
    //
    // Policy, not consensus, and the distinction is the point. Below the
    // activation height such a transaction is perfectly valid -- consensus
    // treats the declaration as inert and derives a plain asset id -- so
    // rejecting it in CheckTxInputs would make history unvalidatable on resync.
    // But it is valid only until the chain crosses the height, after which the
    // same transaction derives a different asset and fails. An entry that turns
    // invalid with none of its inputs spent is the failure that stops block
    // production: every template that selects it fails TestBlockValidity, so
    // every producer skips its slot. Simplest to never admit it.
    {
        bool malformed = false;
        const int next_height = m_active_chainstate.m_chain.Height() + 1;
        if (SupervisionFromTx(tx, malformed) || malformed) {
            if (!SupervisionActive(next_height)) {
                return state.Invalid(TxValidationResult::TX_NOT_STANDARD, "supervision-not-active",
                    strprintf("supervised assets activate at height %d", g_supervision_height));
            }
        }
    }

    // And now do PAK checks. Filtered by next blocks' enforced list
    if (chainparams.GetEnforcePak()) {
        if (!IsPAKValidTx(tx, GetActivePAKList(m_active_chainstate.m_chain.Tip(), chainparams.GetConsensus()), chainparams.ParentGenesisBlockHash(), chainparams.GetConsensus().pegged_asset)) {
            return state.Invalid(TxValidationResult::TX_NOT_STANDARD, "invalid-pegout-proof");
        }
    }

    // Check unblinded issuance is in MoneyRange if configured
    if (!chainparams.GetAcceptUnlimitedIssuances() && !IsIssuanceInMoneyRange(tx)) {
        return state.Invalid(TxValidationResult::TX_NOT_STANDARD, "issuance-out-of-range", "Issuance exceeds the money cap and acceptunlimitedissuances is not enabled.");
    }

    // Do not work on transactions that are too small.
    // A transaction with 1 segwit input and 1 P2WPHK output has non-witness size of 82 bytes.
    // Transactions smaller than this are not relayed to mitigate CVE-2017-12842 by not relaying
    // 64-byte transactions.
    if (::GetSerializeSize(tx, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS) < MIN_STANDARD_TX_NONWITNESS_SIZE)
        return state.Invalid(TxValidationResult::TX_NOT_STANDARD, "tx-size-small");

    // Only accept nLockTime-using transactions that can be mined in the next
    // block; we don't want our mempool filled up with transactions that can't
    // be mined yet.
    if (!CheckFinalTx(m_active_chainstate.m_chain.Tip(), tx, STANDARD_LOCKTIME_VERIFY_FLAGS))
        return state.Invalid(TxValidationResult::TX_PREMATURE_SPEND, "non-final");

    if (m_pool.exists(GenTxid::Wtxid(tx.GetWitnessHash()))) {
        // Exact transaction already exists in the mempool.
        return state.Invalid(TxValidationResult::TX_CONFLICT, "txn-already-in-mempool");
    } else if (m_pool.exists(GenTxid::Txid(tx.GetHash()))) {
        // Transaction with the same non-witness data but different witness (same txid, different
        // wtxid) already exists in the mempool.
        // SEQUENTIA: except when the pooled one carries bitcoin-payment records
        // and its proof is stale, or the newcomer is lighter (with other records,
        // or none: the original of a spend someone else added records to). The
        // newcomer's scripts and records are still checked in full below before
        // the pooled one is removed.
        const CBlockIndex* tip = m_active_chainstate.m_chain.Tip();
        const auto pooled = m_pool.get(tx.GetHash());
        if (tip && pooled && args.m_chainparams.GetConsensus().BtcPaymentActiveAt(tip->nHeight + 1) &&
            HasBtcPaymentRecords(*pooled)) {
            CCoinsViewCache pview(&m_active_chainstate.CoinsTip());
            std::string why;
            const bool pooled_stale = CheckTxBtcPaymentRecords(*pooled, pview, tip, /*in_block=*/false,
                                                               tip->m_anchor_height, tip->m_anchor_hash,
                                                               nullptr, why) != BtcPayVerdict::OK;
            // Lighter, by enough that its fee rate rises by at least the
            // incremental relay rate, and, when it carries records itself, by
            // at least a quarter of the pooled weight. Both pay the same fee
            // (the same transaction id has the same outputs), so a step costs
            // nothing in fee; the quarter bounds the steps instead: from the
            // standardness ceiling down to the smallest claim, about 20
            // replacements per claim in all, each evicting and re-adding the
            // claim's descendants. A newcomer without records (the original of
            // a spend someone added records to) ends the chain: a pooled spend
            // without records is never replaced by the same id.
            const CAmount fee = BtcPayFeeValue(tx);
            const CFeeRate new_rate(fee, BtcPayTxVsize(tx));
            const CFeeRate old_rate(fee, BtcPayTxVsize(*pooled));
            const bool by_a_quarter = !HasBtcPaymentRecords(tx) ||
                                      GetTransactionWeight(tx) * BTCPAY_LIGHTER_DEN <=
                                          GetTransactionWeight(*pooled) * (BTCPAY_LIGHTER_DEN - BTCPAY_LIGHTER_NUM);
            const bool lighter = GetTransactionWeight(tx) < GetTransactionWeight(*pooled) && by_a_quarter &&
                                 new_rate.GetFeePerK() >= old_rate.GetFeePerK() + ::incrementalRelayFee.GetFeePerK();
            if (pooled_stale || lighter) {
                ws.m_btcpay_witness_replace = true;
            }
        }
        // Not better than the pooled one: refused at once, without the script
        // checks. No other variant is kept; if the pooled proof's payment leaves
        // Bitcoin's chain, the search by paid script stands in for one within
        // the limits doc 6.2 states, and the claimant resubmits beyond them.
        if (!ws.m_btcpay_witness_replace) {
            return state.Invalid(TxValidationResult::TX_CONFLICT, "txn-same-nonwitness-data-in-mempool");
        }
    }

    // Check for conflicts with in-memory transactions
    // SEQUENTIA: among conflicting spends of one coin, the one whose script read
    // a payment proof is preferred over one whose script read only an anchor
    // floor (doc/sequentia/bitcoin-payment-proof.md 6.2): a floor-only spend
    // never replaces it, and it replaces floor-only spends whatever their fees or
    // signalling. Every other pair follows the fee rules below, so no spend can
    // pin a coin against a key spend that pays more.
    const bool btcpay_rules = m_active_chainstate.m_chain.Tip() &&
        args.m_chainparams.GetConsensus().BtcPaymentActiveAt(m_active_chainstate.m_chain.Height() + 1);
    // Each rule compares the two inputs that spend the contested coin, never
    // the transactions: what another input of either one proves says nothing
    // about who may take this coin.
    bool btcpay_all_floor_only = true, btcpay_any_conflict = false;
    for (const CTxIn &txin : tx.vin)
    {
        const CTransaction* ptxConflicting = m_pool.GetConflictTx(txin.prevout);
        if (ptxConflicting) {
            if (!args.m_allow_bip125_replacement) {
                // Transaction conflicts with a mempool tx, but we're not allowing replacements.
                return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "bip125-replacement-disallowed");
            }
            const BtcPayClass ours = btcpay_rules ? BtcPayClassOfSpend(tx, txin.prevout) : BtcPayClass::NONE;
            const BtcPayClass theirs = btcpay_rules ? BtcPayClassOfSpend(*ptxConflicting, txin.prevout) : BtcPayClass::NONE;
            const bool proof_over_floor = ours == BtcPayClass::PROOF && theirs == BtcPayClass::FLOOR_ONLY;
            if (ptxConflicting->GetHash() != tx.GetHash()) {
                if (theirs == BtcPayClass::PROOF && ours == BtcPayClass::FLOOR_ONLY) {
                    return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "btcpay-floor-replaces-proof");
                }
                btcpay_any_conflict = true;
                if (!proof_over_floor) btcpay_all_floor_only = false;
            }
            if (ws.m_btcpay_witness_replace && ptxConflicting->GetHash() == tx.GetHash()) {
                ws.m_conflicts.insert(ptxConflicting->GetHash());
            } else if (proof_over_floor) {
                ws.m_conflicts.insert(ptxConflicting->GetHash());
            } else if (!ws.m_conflicts.count(ptxConflicting->GetHash()))
            {
                // Transactions that don't explicitly signal replaceability are
                // *not* replaceable with the current logic, even if one of their
                // unconfirmed ancestors signals replaceability. This diverges
                // from BIP125's inherited signaling description (see CVE-2021-31876).
                // Applications relying on first-seen mempool behavior should
                // check all unconfirmed ancestors; otherwise an opt-in ancestor
                // might be replaced, causing removal of this descendant.
                // SEQUENTIA: a spend whose script read a payment proof is
                // replaceable by fees whatever it signals: its spender chooses
                // nSequence on a keyless leaf, and nothing may pin a coin that a
                // key can also spend (doc/sequentia/bitcoin-payment-proof.md 6.2).
                if (!SignalsOptInRBF(*ptxConflicting) && theirs != BtcPayClass::PROOF) {
                    return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "txn-mempool-conflict");
                }

                ws.m_conflicts.insert(ptxConflicting->GetHash());
            }
        }
    }
    ws.m_btcpay_proof_over_floor = btcpay_any_conflict && btcpay_all_floor_only;

    LockPoints lp;
    m_view.SetBackend(m_viewmempool);

    // Quickly check for peg-in witness data on non-peg-in inputs
    // SEQUENTIA: once the bitcoin-payment records are active, the slot of a
    // non-peg-in input may hold them in their one relay-standard form.
    const bool btcpay_active = m_active_chainstate.m_chain.Tip() &&
        args.m_chainparams.GetConsensus().BtcPaymentActiveAt(m_active_chainstate.m_chain.Height() + 1);
    for (size_t input_index = 0; input_index < tx.vin.size(); ++input_index) {
        if (btcpay_active && !tx.vin[input_index].m_is_pegin && !tx.witness.vtxinwit.empty() &&
            !tx.witness.vtxinwit[input_index].m_pegin_witness.IsNull()) {
            if (!IsStandardBtcPaymentSlot(tx.witness.vtxinwit[input_index].m_pegin_witness.stack)) {
                return state.Invalid(TxValidationResult::TX_WITNESS_MUTATED, "extra-pegin-witness");
            }
            continue;
        }
        if (!tx.vin[input_index].m_is_pegin) {
            // Check that the corresponding pegin witness is empty
            // Note that the witness vector must be size 0 or len(vin)
            if (!tx.witness.vtxinwit.empty() &&
                    !tx.witness.vtxinwit[input_index].m_pegin_witness.IsNull()) {
                return state.Invalid(TxValidationResult::TX_WITNESS_MUTATED, "extra-pegin-witness");
            }
        }
    }

    // Used when checking peg-ins
    std::vector<std::pair<CScript, CScript>> fedpegscripts = GetValidFedpegScripts(m_active_chainstate.m_chain.Tip(), chainparams.GetConsensus(), true /* nextblock_validation */);

    const CCoinsViewCache& coins_cache = m_active_chainstate.CoinsTip();
    // do all inputs exist?
    for (unsigned int i = 0; i < tx.vin.size(); i++) {
        const CTxIn& txin = tx.vin[i];

        // ELEMENTS:
        // For pegin inputs check whether the pegins have already been claimed before.
        // This only checks the UTXO set for already claimed pegins. For mempool conflicts,
        // we rely on the GetConflictTx check done above.
        if (txin.m_is_pegin) {
            // Peg-in witness is required, check here without validating existence in parent chain
            std::string err_msg = "no peg-in witness attached";
            if (tx.witness.vtxinwit.size() != tx.vin.size() ||
                    !IsValidPeginWitness(tx.witness.vtxinwit[i].m_pegin_witness, fedpegscripts, tx.vin[i].prevout, err_msg, false)) {
                return state.Invalid(TxValidationResult::TX_WITNESS_MUTATED, "pegin-no-witness", err_msg);
            }

            std::pair<uint256, COutPoint> pegin = std::make_pair(uint256(tx.witness.vtxinwit[i].m_pegin_witness.stack[2]), tx.vin[i].prevout);
            // This assumes non-null prevout and genesis block hash
            if (m_view.IsPeginSpent(pegin)) {
                return state.Invalid(TxValidationResult::TX_CONSENSUS, "pegin-already-claimed");
            }
            continue;
        }

        if (!coins_cache.HaveCoinInCache(txin.prevout)) {
            coins_to_uncache.push_back(txin.prevout);
        }

        // Note: this call may add txin.prevout to the coins cache
        // (coins_cache.cacheCoins) by way of FetchCoin(). It should be removed
        // later (via coins_to_uncache) if this tx turns out to be invalid.
        if (!m_view.HaveCoin(txin.prevout)) {
            // Are inputs missing because we already have the tx?
            for (size_t out = 0; out < tx.vout.size(); out++) {
                // Optimistically just do efficient check of cache for outputs
                if (coins_cache.HaveCoinInCache(COutPoint(hash, out))) {
                    return state.Invalid(TxValidationResult::TX_CONFLICT, "txn-already-known");
                }
            }
            // Otherwise assume this might be an orphan tx for which we just haven't seen parents yet
            return state.Invalid(TxValidationResult::TX_MISSING_INPUTS, "bad-txns-inputs-missingorspent");
        }
    }

    // This is const, but calls into the back end CoinsViews. The CCoinsViewDB at the bottom of the
    // hierarchy brings the best block into scope. See CCoinsViewDB::GetBestBlock().
    m_view.GetBestBlock();

    // we have all inputs cached now, so switch back to dummy (to protect
    // against bugs where we pull more inputs from disk that miss being added
    // to coins_to_uncache)
    m_view.SetBackend(m_dummy);

    assert(m_active_chainstate.m_blockman.LookupBlockIndex(m_view.GetBestBlock()) == m_active_chainstate.m_chain.Tip());

    // Only accept BIP68 sequence locked transactions that can be mined in the next
    // block; we don't want our mempool filled up with transactions that can't
    // be mined yet.
    // Pass in m_view which has all of the relevant inputs cached. Note that, since m_view's
    // backend was removed, it no longer pulls coins from the mempool.
    if (!CheckSequenceLocks(m_active_chainstate.m_chain.Tip(), m_view, tx, STANDARD_LOCKTIME_VERIFY_FLAGS, &lp))
        return state.Invalid(TxValidationResult::TX_PREMATURE_SPEND, "non-BIP68-final");

    // The mempool holds txs for the next block, so pass height+1 to CheckTxInputs
    CAmountMap fee_map;
    if (!Consensus::CheckTxInputs(tx, state, m_view, m_active_chainstate.m_chain.Height() + 1, fee_map, setPeginsSpent, NULL, true, true, fedpegscripts)) {
        return false; // state filled in by CheckTxInputs
    }

    // SEQUENTIA: bitcoin-payment records, judged for the next block
    // (doc/sequentia/bitcoin-payment-proof.md 6.1).
    if (btcpay_active && HasBtcPaymentRecords(tx)) {
        const CBlockIndex* tip = m_active_chainstate.m_chain.Tip();
        std::string reason;
        assert(args.m_btcpay_next_anchor == nullptr || args.m_test_accept);
        const BtcPayVerdict v = CheckTxBtcPaymentRecords(tx, m_view, tip, /*in_block=*/false,
                                                         tip->m_anchor_height, tip->m_anchor_hash, nullptr, reason,
                                                         args.m_btcpay_next_anchor);
        if (v != BtcPayVerdict::OK) {
            return state.Invalid(reason.rfind("bad-", 0) == 0 ? TxValidationResult::TX_CONSENSUS
                                                              : TxValidationResult::TX_PREMATURE_SPEND, reason);
        }
    }

    // SEQUENTIA two-step unbonding (params.h). Judged for the next block, whose
    // anchor is at least the tip's: a spend the tip's anchor already allows is
    // allowed in the next block too, and one it does not is retried later.
    {
        std::string reason;
        if (PosUnbondingFailsNextBlock(tx, m_view, m_active_chainstate.m_chain.Tip(),
                                       args.m_chainparams.GetConsensus(), reason)) {
            return state.Invalid(reason == "bad-unbond-premature" ? TxValidationResult::TX_PREMATURE_SPEND
                                                                  : TxValidationResult::TX_CONSENSUS, reason);
        }
    }

    // ELEMENTS: extra policy check for consistency between issuances and their rangeproof
    if (fRequireStandard) {
        for (unsigned i = 0; i < std::min(tx.witness.vtxinwit.size(), tx.vin.size()); i++) {
            if (!tx.vin[i].assetIssuance.nAmount.IsCommitment() && !tx.witness.vtxinwit[i].vchIssuanceAmountRangeproof.empty()) {
                return state.Invalid(TxValidationResult::TX_INPUTS_NOT_STANDARD, "bad-txin-extra-issuance-rangeproof");
            }
            if (!tx.vin[i].assetIssuance.nInflationKeys.IsCommitment() && !tx.witness.vtxinwit[i].vchInflationKeysRangeproof.empty()) {
                return state.Invalid(TxValidationResult::TX_INPUTS_NOT_STANDARD, "bad-txin-extra-inflation-rangeproof");
            }
        }
    }

    // SEQUENTIA PoS: the block-level stake-record rules (pot claims, delegation
    // and payout records, BLS registrations), judged as for the next block.
    // Every one of them only fails at ConnectBlock, and creating a record costs
    // anyone a dust output: without this gate such a transaction would relay,
    // be mined by every producer, and kill every block. Records the mempool
    // holds against each other, and records that go stale while waiting, are
    // the block assembler's to sort out (it re-judges every package).
    if (g_con_pos) {
        std::vector<Coin> spent_coins;
        spent_coins.reserve(tx.vin.size());
        bool all_found = true;
        for (const CTxIn& in : tx.vin) {
            // A peg-in spends no coin; its undo entry is empty (UpdateCoins).
            if (in.m_is_pegin) { spent_coins.emplace_back(); continue; }
            const Coin& c = m_view.AccessCoin(in.prevout);
            if (c.IsSpent()) { all_found = false; break; }
            spent_coins.push_back(c);
        }
        PosRecordState records;
        std::string record_reason, record_debug;
        if (all_found && !PosCheckTxRecords(tx, spent_coins, m_active_chainstate.m_chain.Height() + 1,
                                            m_active_chainstate.m_params.GetConsensus(), records,
                                            record_reason, record_debug)) {
            // Pot claims have been refused here since the split payout mode
            // shipped, so a peer relaying a bad one is misbehaving. The other
            // rules are new to admission: older nodes still accept and relay
            // such records, and must not be punished for it.
            const TxValidationResult result = record_reason == "bad-pot-claim" ? TxValidationResult::TX_CONSENSUS
                                                                                : TxValidationResult::TX_NOT_STANDARD;
            return state.Invalid(result, record_reason, record_debug);
        }
    }

    // Check for non-standard pay-to-script-hash in inputs

    if (fRequireStandard && !AreInputsStandard(tx, m_view)) {
        return state.Invalid(TxValidationResult::TX_INPUTS_NOT_STANDARD, "bad-txns-nonstandard-inputs");
    }

    // Check for non-standard witnesses.
    if (tx.HasWitness() && fRequireStandard && !IsWitnessStandard(tx, m_view))
        return state.Invalid(TxValidationResult::TX_WITNESS_MUTATED, "bad-witness-nonstandard");

    int64_t nSigOpsCost = GetTransactionSigOpCost(tx, m_view, STANDARD_SCRIPT_VERIFY_FLAGS);

    // ConstructTransaction() ensures the wallet's own txs have a single fee
    // output, but attacker-built RAW txs are not so constrained. The fee
    // valuation/relay logic below keys on ONE asset; with multiple fee assets it
    // would value only the lowest-id one (CAsset ordering, attacker-chosen),
    // inconsistently across nodes — and `fee_map.begin()` on an empty map is UB.
    // So require exactly one fee asset at mempool acceptance (audit M5). This is
    // a standardness/policy check (not consensus), so it cannot split consensus;
    // ConnectBlock still accounts for every asset, so block validity is
    // unaffected. The wallet builder always produces a single fee output.
    CAsset feeAsset = ::policyAsset;
    if (g_con_any_asset_fees) {
        if (fee_map.size() != 1) {
            return state.Invalid(TxValidationResult::TX_NOT_STANDARD,
                fee_map.empty() ? "bad-txns-no-fee" : "bad-txns-multiple-fee-assets");
        }
        feeAsset = fee_map.begin()->first;
    }
    ws.m_base_fees = fee_map[feeAsset];

    // ws.m_modified_fees includes any fee deltas from PrioritiseTransaction
    ws.m_modified_fees = g_con_any_asset_fees ? 
        ExchangeRateMap::GetInstance().ConvertAmountToValue(ws.m_base_fees, feeAsset).GetValue() : 
        ws.m_base_fees;
    m_pool.ApplyDelta(hash, ws.m_modified_fees);

    // Keep track of transactions that spend a coinbase, which we re-scan
    // during reorgs to ensure COINBASE_MATURITY is still met.
    bool fSpendsCoinbase = false;
    for (const CTxIn &txin : tx.vin) {
        // ELEMENTS:
        if (txin.m_is_pegin) {
            continue;
        }
        const Coin &coin = m_view.AccessCoin(txin.prevout);
        if (coin.IsCoinBase()) {
            fSpendsCoinbase = true;
            break;
        }
    }

    CValue currentFeeValue = ExchangeRateMap::GetInstance().ConvertAmountToValue(ws.m_base_fees, feeAsset);
    // ELEMENTS: the conversion saturates at the int64 ceiling, which a rate set
    // high enough reaches with a handful of atoms. Saturated fees all tie at the
    // top of every ordering, whatever they are really worth, and since nothing
    // can pay more than the ceiling, no replacement can ever outbid one. No
    // honest fee is worth anywhere near MAX_MONEY reference units; refuse it.
    if (g_con_any_asset_fees && currentFeeValue.GetValue() > MAX_MONEY) {
        return state.Invalid(TxValidationResult::TX_NOT_STANDARD, "fee-value-out-of-range",
                             "the fee is worth more than the reference unit can express at the configured rate");
    }
    entry.reset(new CTxMemPoolEntry(ptx, ws.m_base_fees, feeAsset, currentFeeValue, nAcceptTime, m_active_chainstate.m_chain.Height(),
            fSpendsCoinbase, nSigOpsCost, lp, setPeginsSpent));
    ws.m_vsize = entry->GetTxSize();

    if (nSigOpsCost > MAX_STANDARD_TX_SIGOPS_COST)
        return state.Invalid(TxValidationResult::TX_NOT_STANDARD, "bad-txns-too-many-sigops",
                strprintf("%d", nSigOpsCost));

    // No transactions are allowed below minRelayTxFee except from disconnected
    // blocks
    // ELEMENTS: accept discounted fees for Confidential Transactions only, if enabled.
    int64_t package_size = Params().GetAcceptDiscountCT() ? GetDiscountVirtualTransactionSize(tx) : ws.m_vsize;
    if (!bypass_limits && !CheckFeeRate(package_size, ws.m_modified_fees, state)) return false;

    ws.m_iters_conflicting = m_pool.GetIterSet(ws.m_conflicts);
    // Calculate in-mempool ancestors, up to a limit.
    if (ws.m_conflicts.size() == 1) {
        // In general, when we receive an RBF transaction with mempool conflicts, we want to know whether we
        // would meet the chain limits after the conflicts have been removed. However, there isn't a practical
        // way to do this short of calculating the ancestor and descendant sets with an overlay cache of
        // changed mempool entries. Due to both implementation and runtime complexity concerns, this isn't
        // very realistic, thus we only ensure a limited set of transactions are RBF'able despite mempool
        // conflicts here. Importantly, we need to ensure that some transactions which were accepted using
        // the below carve-out are able to be RBF'ed, without impacting the security the carve-out provides
        // for off-chain contract systems (see link in the comment below).
        //
        // Specifically, the subset of RBF transactions which we allow despite chain limits are those which
        // conflict directly with exactly one other transaction (but may evict children of said transaction),
        // and which are not adding any new mempool dependencies. Note that the "no new mempool dependencies"
        // check is accomplished later, so we don't bother doing anything about it here, but if BIP 125 is
        // amended, we may need to move that check to here instead of removing it wholesale.
        //
        // Such transactions are clearly not merging any existing packages, so we are only concerned with
        // ensuring that (a) no package is growing past the package size (not count) limits and (b) we are
        // not allowing something to effectively use the (below) carve-out spot when it shouldn't be allowed
        // to.
        //
        // To check these we first check if we meet the RBF criteria, above, and increment the descendant
        // limits by the direct conflict and its descendants (as these are recalculated in
        // CalculateMempoolAncestors by assuming the new transaction being added is a new descendant, with no
        // removals, of each parent's existing dependent set). The ancestor count limits are unmodified (as
        // the ancestor limits should be the same for both our new transaction and any conflicts).
        // We don't bother incrementing m_limit_descendants by the full removal count as that limit never comes
        // into force here (as we're only adding a single transaction).
        assert(ws.m_iters_conflicting.size() == 1);
        CTxMemPool::txiter conflict = *ws.m_iters_conflicting.begin();

        m_limit_descendants += 1;
        m_limit_descendant_size += conflict->GetSizeWithDescendants();
    }

    std::string errString;
    if (!m_pool.CalculateMemPoolAncestors(*entry, ws.m_ancestors, m_limit_ancestors, m_limit_ancestor_size, m_limit_descendants, m_limit_descendant_size, errString)) {
        ws.m_ancestors.clear();
        // If CalculateMemPoolAncestors fails second time, we want the original error string.
        std::string dummy_err_string;
        // Contracting/payment channels CPFP carve-out:
        // If the new transaction is relatively small (up to 40k weight)
        // and has at most one ancestor (ie ancestor limit of 2, including
        // the new transaction), allow it if its parent has exactly the
        // descendant limit descendants.
        //
        // This allows protocols which rely on distrusting counterparties
        // being able to broadcast descendants of an unconfirmed transaction
        // to be secure by simply only having two immediately-spendable
        // outputs - one for each counterparty. For more info on the uses for
        // this, see https://lists.linuxfoundation.org/pipermail/bitcoin-dev/2018-November/016518.html
        if (ws.m_vsize > EXTRA_DESCENDANT_TX_SIZE_LIMIT ||
                !m_pool.CalculateMemPoolAncestors(*entry, ws.m_ancestors, 2, m_limit_ancestor_size, m_limit_descendants + 1, m_limit_descendant_size + EXTRA_DESCENDANT_TX_SIZE_LIMIT, dummy_err_string)) {
            return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "too-long-mempool-chain", errString);
        }
    }

    // SEQUENTIA: a spend that read only an anchor floor gives way to one that
    // reads a payment proof whatever either pays (above), so nothing pays for
    // the relay of what leaves the pool with it. The pool therefore carries a
    // bounded weight on such a spend: itself and all that descends from it.
    // The bound is applied to what joins the pool, never to what a
    // proof-reading spend evicts: were a claim charged for that, the refund's
    // owner could keep it out by hanging transactions on the refund. The spend
    // itself is bounded here; what a transaction adds to the floor-only spends
    // it descends from is bounded once what it replaces is known
    // (BtcPayFloorChecks), and in a package with what the package's earlier
    // transactions add (PackageBtcPayFloorChecks).
    if (btcpay_rules && !bypass_limits) {
        ws.m_btcpay_floor_bound = true;
        const int64_t limit = BtcPayFloorPackageLimit();
        if (ws.m_vsize > limit && BtcPayHasFloorOnlyInput(tx)) {
            return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "btcpay-floor-package-too-large",
                                 strprintf("%d virtual bytes on a spend that read only a floor, limit %d", ws.m_vsize, limit));
        }
    }

    // A transaction that spends outputs that would be replaced by it is invalid. Now
    // that we have the set of all ancestors we can detect this
    // pathological case by making sure ws.m_conflicts and ws.m_ancestors don't
    // intersect.
    if (const auto err_string{EntriesAndTxidsDisjoint(ws.m_ancestors, ws.m_conflicts, hash)}) {
        // We classify this as a consensus error because a transaction depending on something it
        // conflicts with would be inconsistent.
        return state.Invalid(TxValidationResult::TX_CONSENSUS, "bad-txns-spends-conflicting-tx", *err_string);
    }

    // SEQUENTIA: an asset becomes supervised when its declaration confirms, and
    // from then on a transaction moving or reissuing it must be explicit
    // throughout. A descendant of a pending declaration that is not would turn
    // invalid at that moment with none of its inputs spent, so it waits for the
    // confirmation. An explicit descendant stays valid and is accepted.
    if (SupervisionActive(m_active_chainstate.m_chain.Height() + 1) &&
        HasNonExplicitOutputOrReissuance(tx) && AnySupervisionDeclaration(ws.m_ancestors)) {
        return state.Invalid(TxValidationResult::TX_NOT_STANDARD, "supervision-unconfirmed-declaration");
    }

    m_rbf = !ws.m_conflicts.empty();
    return true;
}

bool MemPoolAccept::ReplacementChecks(Workspace& ws)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);

    const CTransaction& tx = *ws.m_ptx;
    const uint256& hash = ws.m_hash;
    TxValidationState& state = ws.m_state;

    if (ws.m_btcpay_witness_replace) {
        // SEQUENTIA: the same transaction with a better proof; its only conflict
        // is itself (and the pooled one's descendants), and its fee is the same.
        if (ws.m_iters_conflicting.size() != 1 || (*ws.m_iters_conflicting.begin())->GetTx().GetHash() != hash) {
            return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "btcpay-replacement-conflicts");
        }
        if (const auto err_string{GetEntriesForConflicts(tx, m_pool, ws.m_iters_conflicting, ws.m_all_conflicting)}) {
            return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "too many potential replacements", *err_string);
        }
        return true;
    }

    if (ws.m_btcpay_proof_over_floor) {
        // SEQUENTIA: a proof-reading spend over floor-only ones (PreChecks):
        // the fee rules do not apply; the limits on what it evicts do. What a
        // floor-only spend carries was bounded when it joined the pool
        // (BTCPAY_FLOOR_PACKAGE_VSIZE), so no fee is asked for it here.
        if (const auto err_string{GetEntriesForConflicts(tx, m_pool, ws.m_iters_conflicting, ws.m_all_conflicting)}) {
            return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "too many potential replacements", *err_string);
        }
        if (const auto err_string{HasNoNewUnconfirmed(tx, m_pool, ws.m_iters_conflicting)}) {
            return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "replacement-adds-unconfirmed", *err_string);
        }
        for (CTxMemPool::txiter it : ws.m_all_conflicting) {
            ws.m_conflicting_fees = SaturatingAdd(ws.m_conflicting_fees, it->GetModifiedFee());
            ws.m_conflicting_size += it->GetTxSize();
        }
        return true;
    }

    CFeeRate newFeeRate(ws.m_modified_fees, ws.m_vsize);
    // The replacement transaction must have a higher feerate than its direct conflicts.
    // - The motivation for this check is to ensure that the replacement transaction is preferable for
    //   block-inclusion, compared to what would be removed from the mempool.
    // - This logic predates ancestor feerate-based transaction selection, which is why it doesn't
    //   consider feerates of descendants.
    // - Note: Ancestor feerate-based transaction selection has made this comparison insufficient to
    //   guarantee that this is incentive-compatible for miners, because it is possible for a
    //   descendant transaction of a direct conflict to pay a higher feerate than the transaction that
    //   might replace them, under these rules.
    if (const auto err_string{PaysMoreThanConflicts(ws.m_iters_conflicting, newFeeRate, hash)}) {
        return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "insufficient fee", *err_string);
    }

    // Calculate all conflicting entries and enforce BIP125 Rule #5.
    if (const auto err_string{GetEntriesForConflicts(tx, m_pool, ws.m_iters_conflicting, ws.m_all_conflicting)}) {
        return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY,
                             "too many potential replacements", *err_string);
    }
    // Enforce BIP125 Rule #2.
    if (const auto err_string{HasNoNewUnconfirmed(tx, m_pool, ws.m_iters_conflicting)}) {
        return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY,
                             "replacement-adds-unconfirmed", *err_string);
    }
    // Check if it's economically rational to mine this transaction rather than the ones it
    // replaces and pays for its own relay fees. Enforce BIP125 Rules #3 and #4.
    // Each modified fee carries any prioritisation, which may be anything a
    // CAmount holds: the sum is held at its bounds rather than overflowing.
    for (CTxMemPool::txiter it : ws.m_all_conflicting) {
        ws.m_conflicting_fees = SaturatingAdd(ws.m_conflicting_fees, it->GetModifiedFee());
        ws.m_conflicting_size += it->GetTxSize();
    }
    if (const auto err_string{PaysForRBF(ws.m_conflicting_fees, ws.m_modified_fees, ws.m_vsize,
                                         ::incrementalRelayFee, hash)}) {
        return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "insufficient fee", *err_string);
    }
    return true;
}

bool MemPoolAccept::PackageMempoolChecks(const std::vector<CTransactionRef>& txns,
                                         PackageValidationState& package_state)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);

    // CheckPackageLimits expects the package transactions to not already be in the mempool.
    assert(std::all_of(txns.cbegin(), txns.cend(), [this](const auto& tx)
                       { return !m_pool.exists(GenTxid::Txid(tx->GetHash()));}));

    std::string err_string;
    if (!m_pool.CheckPackageLimits(txns, m_limit_ancestors, m_limit_ancestor_size, m_limit_descendants,
                                   m_limit_descendant_size, err_string)) {
        // This is a package-wide error, separate from an individual transaction error.
        return package_state.Invalid(PackageValidationResult::PCKG_POLICY, "package-mempool-limits", err_string);
    }
   return true;
}

bool MemPoolAccept::BtcPayFloorChecks(Workspace& ws)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);
    if (!ws.m_btcpay_floor_bound) return true;
    const int64_t bound = BtcPayFloorPackageBound(ws.m_ancestors.size(), ws.m_vsize);
    for (CTxMemPool::txiter ancestor : ws.m_ancestors) {
        int64_t package = int64_t(ancestor->GetSizeWithDescendants()) + ws.m_vsize;
        if (package <= bound || !BtcPayHasFloorOnlyInput(ancestor->GetTx())) continue;
        // What the transaction replaces leaves the pool as it joins: a fee bump
        // is counted in place of what it bumps, never beside it, and a claim is
        // not charged for the refund it evicts.
        if (!ws.m_all_conflicting.empty()) {
            CTxMemPool::setEntries descendants;
            m_pool.CalculateDescendants(ancestor, descendants);
            for (CTxMemPool::txiter gone : ws.m_all_conflicting) {
                if (descendants.count(gone)) package -= int64_t(gone->GetTxSize());
            }
        }
        if (package > bound) {
            return ws.m_state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "btcpay-floor-package-too-large",
                                      strprintf("%d virtual bytes on %s, which read only a floor, limit %d",
                                                package, ancestor->GetTx().GetHash().ToString(), bound));
        }
    }
    return true;
}

bool MemPoolAccept::PackageBtcPayFloorChecks(std::vector<Workspace>& workspaces,
                                             std::map<const uint256, const MempoolAcceptResult>& results,
                                             PackageValidationState& package_state)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);
    if (workspaces.empty() || !workspaces.front().m_btcpay_floor_bound) return true;
    // PreChecks saw only the pooled ancestors: a package's own transactions are
    // not pooled yet, nor is anything found through them. Each transaction is
    // held to the bound as if the package's earlier ones were pooled, in the
    // package's order (parents first, CheckPackage): a package leaves in the
    // pool only what its transactions could have joined one at a time.
    const size_t n = workspaces.size();
    std::map<uint256, size_t> position;
    // Each transaction's ancestors in the package (by position) and in the pool.
    std::vector<std::set<size_t>> local(n);
    std::vector<CTxMemPool::setEntries> pooled(n);
    // What the package adds to each pooled ancestor, and what each of its own
    // floor-only transactions carries, itself included.
    std::map<CTxMemPool::txiter, int64_t, CompareIteratorByHash> added;
    std::vector<int64_t> carried(n, 0);
    std::vector<bool> floor_only(n, false);
    for (size_t i = 0; i < n; ++i) {
        Workspace& ws = workspaces[i];
        pooled[i] = ws.m_ancestors;
        for (const CTxIn& in : ws.m_ptx->vin) {
            if (in.m_is_pegin) continue;
            const auto parent = position.find(in.prevout.hash);
            if (parent == position.end()) continue;
            const size_t p = parent->second;
            local[i].insert(p);
            local[i].insert(local[p].begin(), local[p].end());
            pooled[i].insert(pooled[p].begin(), pooled[p].end());
        }
        position.emplace(ws.m_hash, i);
        const int64_t vsize = ws.m_vsize;
        const int64_t bound = BtcPayFloorPackageBound(pooled[i].size() + local[i].size(), vsize);
        const auto refuse = [&](int64_t package, const uint256& on) {
            ws.m_state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "btcpay-floor-package-too-large",
                               strprintf("%d virtual bytes on %s, which read only a floor, limit %d",
                                         package, on.ToString(), bound));
            package_state.Invalid(PackageValidationResult::PCKG_TX, "transaction failed");
            results.emplace(ws.m_ptx->GetWitnessHash(), MempoolAcceptResult::Failure(ws.m_state));
            return false;
        };
        for (CTxMemPool::txiter ancestor : pooled[i]) {
            int64_t& on_it = added[ancestor];
            const int64_t package = int64_t(ancestor->GetSizeWithDescendants()) + on_it + vsize;
            if (package > bound && BtcPayHasFloorOnlyInput(ancestor->GetTx())) {
                return refuse(package, ancestor->GetTx().GetHash());
            }
            on_it += vsize;
        }
        for (const size_t j : local[i]) {
            if (floor_only[j] && carried[j] + vsize > bound) return refuse(carried[j] + vsize, workspaces[j].m_hash);
        }
        for (const size_t j : local[i]) carried[j] += vsize;
        floor_only[i] = BtcPayHasFloorOnlyInput(*ws.m_ptx);
        carried[i] = vsize;
    }
    return true;
}

bool MemPoolAccept::PolicyScriptChecks(const ATMPArgs& args, Workspace& ws)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);
    const CTransaction& tx = *ws.m_ptx;
    TxValidationState& state = ws.m_state;

    unsigned int scriptVerifyFlags = STANDARD_SCRIPT_VERIFY_FLAGS;

    // Temporarily add additional script flags based on the activation of
    // Dynamic Federations. This can be included in the
    // STANDARD_LOCKTIME_VERIFY_FLAGS in a release post-activation.
    if (DeploymentActiveAfter(m_active_chainstate.m_chain.Tip(), args.m_chainparams.GetConsensus(), Consensus::DEPLOYMENT_DYNA_FED)) {
        scriptVerifyFlags |= SCRIPT_SIGHASH_RANGEPROOF;
    }

    // SEQUENTIA: the wider Simplicity budget, on the same terms consensus applies
    // it. This one is a RELAXATION, so it cannot live in STANDARD_SCRIPT_VERIFY_FLAGS
    // unconditionally the way a restriction can: before the flag day that would make
    // policy more permissive than consensus, and the mempool would fill with spends
    // no block will accept. Reading it off the tip keeps policy at least as strict as
    // consensus at every height -- for the one block after activation it is stricter,
    // which costs a relay round and nothing else.
    if (m_active_chainstate.m_chain.Tip() != nullptr &&
        args.m_chainparams.GetConsensus().SimplicityBudget4ActiveAt(m_active_chainstate.m_chain.Tip()->nHeight)) {
        scriptVerifyFlags |= SCRIPT_VERIFY_SIMPLICITY_BUDGET4;
    }

    if (m_active_chainstate.m_chain.Tip() != nullptr) {
        scriptVerifyFlags = WithRecordsV2For(scriptVerifyFlags, m_active_chainstate.m_chain.Height() + 1,
                                             args.m_chainparams.GetConsensus());
        if (args.m_chainparams.GetConsensus().BtcPaymentActiveAt(m_active_chainstate.m_chain.Height() + 1)) {
            scriptVerifyFlags |= SCRIPT_VERIFY_BTCPAYMENT;
        }
    }

    // Check input scripts and signatures.
    // This is done last to help prevent CPU exhaustion denial-of-service attacks.
    if (!CheckInputScripts(tx, state, m_view, scriptVerifyFlags, true, false, ws.m_precomputed_txdata)) {
        // Detect a failure due to a missing witness so that p2p code can handle rejection caching appropriately.
        if (!tx.HasWitness() && SpendsNonAnchorWitnessProg(tx, m_view)) {
            state.Invalid(TxValidationResult::TX_WITNESS_STRIPPED,
                    state.GetRejectReason(), state.GetDebugMessage());
        }
        return false; // state filled in by CheckInputScripts
    }

    return true;
}

bool MemPoolAccept::ConsensusScriptChecks(const ATMPArgs& args, Workspace& ws)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);
    const CTransaction& tx = *ws.m_ptx;
    const uint256& hash = ws.m_hash;
    TxValidationState& state = ws.m_state;
    const CChainParams& chainparams = args.m_chainparams;

    // Check again against the current block tip's script verification
    // flags to cache our script execution flags. This is, of course,
    // useless if the next block has different script flags from the
    // previous one, but because the cache tracks script flags for us it
    // will auto-invalidate and we'll just have a few blocks of extra
    // misses on soft-fork activation.
    //
    // This is also useful in case of bugs in the standard flags that cause
    // transactions to pass as valid when they're actually invalid. For
    // instance the STRICTENC flag was incorrectly allowing certain
    // CHECKSIG NOT scripts to pass, even though they were invalid.
    //
    // There is a similar check in CreateNewBlock() to prevent creating
    // invalid blocks (using TestBlockValidity), however allowing such
    // transactions into the mempool can be exploited as a DoS attack.
    unsigned int currentBlockScriptVerifyFlags = GetBlockScriptFlags(m_active_chainstate.m_chain.Tip(), chainparams.GetConsensus());
    currentBlockScriptVerifyFlags = WithRecordsV2For(currentBlockScriptVerifyFlags,
                                                     m_active_chainstate.m_chain.Height() + 1, chainparams.GetConsensus());
    if (!CheckInputsFromMempoolAndCache(tx, state, m_view, m_pool, currentBlockScriptVerifyFlags,
                                        ws.m_precomputed_txdata, m_active_chainstate.CoinsTip())) {
        LogPrintf("BUG! PLEASE REPORT THIS! CheckInputScripts failed against latest-block but not STANDARD flags %s, %s\n", hash.ToString(), state.ToString());
        return Assume(false);
    }

    return true;
}

bool MemPoolAccept::Finalize(const ATMPArgs& args, Workspace& ws)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);
    const CTransaction& tx = *ws.m_ptx;
    const uint256& hash = ws.m_hash;
    TxValidationState& state = ws.m_state;
    const bool bypass_limits = args.m_bypass_limits;

    std::unique_ptr<CTxMemPoolEntry>& entry = ws.m_entry;

    // Remove conflicting transactions from the mempool
    for (CTxMemPool::txiter it : ws.m_all_conflicting)
    {
        LogPrint(BCLog::MEMPOOL, "replacing tx %s with %s for %s additional fees, %d delta bytes\n",
                it->GetTx().GetHash().ToString(),
                hash.ToString(),
                FormatMoney(ClampFeeTotal((__int128)ws.m_modified_fees - ws.m_conflicting_fees)),
                (int)entry->GetTxSize() - (int)ws.m_conflicting_size);
        ws.m_replaced_transactions.push_back(it->GetSharedTx());
    }
    m_pool.RemoveStaged(ws.m_all_conflicting, false, MemPoolRemovalReason::REPLACED);

    // This transaction should only count for fee estimation if:
    // - it's not being re-added during a reorg which bypasses typical mempool fee limits
    // - the node is not behind
    // - the transaction is not dependent on any other transactions in the mempool
    // - it's not part of a package. Since package relay is not currently supported, this
    // transaction has not necessarily been accepted to miners' mempools.
    bool validForFeeEstimation = !bypass_limits && !args.m_package_submission && IsCurrentForFeeEstimation(m_active_chainstate) && m_pool.HasNoInputsOf(tx);

    // Store transaction in memory
    m_pool.addUnchecked(*entry, ws.m_ancestors, validForFeeEstimation);

    // trim mempool and check if tx was trimmed
    // If we are validating a package, don't trim here because we could evict a previous transaction
    // in the package. LimitMempoolSize() should be called at the very end to make sure the mempool
    // is still within limits and package submission happens atomically.
    if (!args.m_package_submission && !bypass_limits) {
        LimitMempoolSize(m_pool, m_active_chainstate.CoinsTip(), gArgs.GetIntArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE) * 1000000, std::chrono::hours{gArgs.GetIntArg("-mempoolexpiry", DEFAULT_MEMPOOL_EXPIRY)});
        if (!m_pool.exists(GenTxid::Txid(hash)))
            return state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "mempool full");
    }
    return true;
}

bool MemPoolAccept::SubmitPackage(const ATMPArgs& args, std::vector<Workspace>& workspaces,
                                  PackageValidationState& package_state,
                                  std::map<const uint256, const MempoolAcceptResult>& results)
{
    AssertLockHeld(cs_main);
    AssertLockHeld(m_pool.cs);
    // Sanity check: none of the transactions should be in the mempool, and none of the transactions
    // should have a same-txid-different-witness equivalent in the mempool.
    assert(std::all_of(workspaces.cbegin(), workspaces.cend(), [this](const auto& ws){
        return !m_pool.exists(GenTxid::Txid(ws.m_ptx->GetHash())); }));

    bool all_submitted = true;
    // ConsensusScriptChecks adds to the script cache and is therefore consensus-critical;
    // CheckInputsFromMempoolAndCache asserts that transactions only spend coins available from the
    // mempool or UTXO set. Submit each transaction to the mempool immediately after calling
    // ConsensusScriptChecks to make the outputs available for subsequent transactions.
    for (Workspace& ws : workspaces) {
        if (!ConsensusScriptChecks(args, ws)) {
            results.emplace(ws.m_ptx->GetWitnessHash(), MempoolAcceptResult::Failure(ws.m_state));
            // Since PolicyScriptChecks() passed, this should never fail.
            all_submitted = false;
            package_state.Invalid(PackageValidationResult::PCKG_MEMPOOL_ERROR,
                                  strprintf("BUG! PolicyScriptChecks succeeded but ConsensusScriptChecks failed: %s",
                                            ws.m_ptx->GetHash().ToString()));
        }

        // Re-calculate mempool ancestors to call addUnchecked(). They may have changed since the
        // last calculation done in PreChecks, since package ancestors have already been submitted.
        std::string unused_err_string;
        if(!m_pool.CalculateMemPoolAncestors(*ws.m_entry, ws.m_ancestors, m_limit_ancestors,
                                             m_limit_ancestor_size, m_limit_descendants,
                                             m_limit_descendant_size, unused_err_string)) {
            results.emplace(ws.m_ptx->GetWitnessHash(), MempoolAcceptResult::Failure(ws.m_state));
            // Since PreChecks() and PackageMempoolChecks() both enforce limits, this should never fail.
            all_submitted = false;
            package_state.Invalid(PackageValidationResult::PCKG_MEMPOOL_ERROR,
                                  strprintf("BUG! Mempool ancestors or descendants were underestimated: %s",
                                            ws.m_ptx->GetHash().ToString()));
        }
        // If we call LimitMempoolSize() for each individual Finalize(), the mempool will not take
        // the transaction's descendant feerate into account because it hasn't seen them yet. Also,
        // we risk evicting a transaction that a subsequent package transaction depends on. Instead,
        // allow the mempool to temporarily bypass limits, the maximum package size) while
        // submitting transactions individually and then trim at the very end.
        if (!Finalize(args, ws)) {
            results.emplace(ws.m_ptx->GetWitnessHash(), MempoolAcceptResult::Failure(ws.m_state));
            // Since LimitMempoolSize() won't be called, this should never fail.
            all_submitted = false;
            package_state.Invalid(PackageValidationResult::PCKG_MEMPOOL_ERROR,
                                  strprintf("BUG! Adding to mempool failed: %s", ws.m_ptx->GetHash().ToString()));
        }
    }

    // It may or may not be the case that all the transactions made it into the mempool. Regardless,
    // make sure we haven't exceeded max mempool size.
    LimitMempoolSize(m_pool, m_active_chainstate.CoinsTip(),
                     gArgs.GetIntArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE) * 1000000,
                     std::chrono::hours{gArgs.GetIntArg("-mempoolexpiry", DEFAULT_MEMPOOL_EXPIRY)});

    // Find the wtxids of the transactions that made it into the mempool. Allow partial submission,
    // but don't report success unless they all made it into the mempool.
    for (Workspace& ws : workspaces) {
        if (m_pool.exists(GenTxid::Wtxid(ws.m_ptx->GetWitnessHash()))) {
            results.emplace(ws.m_ptx->GetWitnessHash(),
                MempoolAcceptResult::Success(std::move(ws.m_replaced_transactions), ws.m_vsize, ws.m_base_fees));
            GetMainSignals().TransactionAddedToMempool(ws.m_ptx, m_pool.GetAndIncrementSequence());
        } else {
            all_submitted = false;
            ws.m_state.Invalid(TxValidationResult::TX_MEMPOOL_POLICY, "mempool full");
            results.emplace(ws.m_ptx->GetWitnessHash(), MempoolAcceptResult::Failure(ws.m_state));
        }
    }
    return all_submitted;
}

MempoolAcceptResult MemPoolAccept::AcceptSingleTransaction(const CTransactionRef& ptx, ATMPArgs& args)
{
    AssertLockHeld(cs_main);
    LOCK(m_pool.cs); // mempool "read lock" (held through GetMainSignals().TransactionAddedToMempool())

    Workspace ws(ptx, args.m_chainparams.HashGenesisBlock());

    if (!PreChecks(args, ws)) return MempoolAcceptResult::Failure(ws.m_state);

    if (m_rbf && !ReplacementChecks(ws)) return MempoolAcceptResult::Failure(ws.m_state);

    if (!BtcPayFloorChecks(ws)) return MempoolAcceptResult::Failure(ws.m_state);

    // Perform the inexpensive checks first and avoid hashing and signature verification unless
    // those checks pass, to mitigate CPU exhaustion denial-of-service attacks.
    if (!PolicyScriptChecks(args, ws)) return MempoolAcceptResult::Failure(ws.m_state);

    if (!ConsensusScriptChecks(args, ws)) return MempoolAcceptResult::Failure(ws.m_state);

    // Tx was accepted, but not added
    if (args.m_test_accept) {
        return MempoolAcceptResult::Success(std::move(ws.m_replaced_transactions), ws.m_vsize, ws.m_base_fees);
    }

    if (!Finalize(args, ws)) return MempoolAcceptResult::Failure(ws.m_state);

    GetMainSignals().TransactionAddedToMempool(ptx, m_pool.GetAndIncrementSequence());

    return MempoolAcceptResult::Success(std::move(ws.m_replaced_transactions), ws.m_vsize, ws.m_base_fees);
}

PackageMempoolAcceptResult MemPoolAccept::AcceptMultipleTransactions(const std::vector<CTransactionRef>& txns, ATMPArgs& args)
{
    AssertLockHeld(cs_main);

    // These context-free package limits can be done before taking the mempool lock.
    PackageValidationState package_state;
    if (!CheckPackage(txns, package_state)) return PackageMempoolAcceptResult(package_state, {});

    std::vector<Workspace> workspaces{};
    workspaces.reserve(txns.size());
    std::transform(txns.cbegin(), txns.cend(), std::back_inserter(workspaces),
                   [&](const auto& tx) { return Workspace(tx, args.m_chainparams.HashGenesisBlock()); });
    std::map<const uint256, const MempoolAcceptResult> results;

    LOCK(m_pool.cs);

    // Do all PreChecks first and fail fast to avoid running expensive script checks when unnecessary.
    // SEQUENTIA: PreChecks sees only the ancestors already in the mempool. These
    // are the package's transactions that are a pending supervision declaration
    // or descend from one, in the package or in the mempool; what spends them is
    // held to the same rule as in PreChecks.
    const bool supervision_active = SupervisionActive(m_active_chainstate.m_chain.Height() + 1);
    std::set<uint256> declaration_lineage;
    for (Workspace& ws : workspaces) {
        bool accepted = PreChecks(args, ws);
        if (accepted && supervision_active) {
            const CTransaction& tx = *ws.m_ptx;
            const bool descends = AnySupervisionDeclaration(ws.m_ancestors) ||
                std::any_of(tx.vin.begin(), tx.vin.end(), [&](const CTxIn& in) {
                    return !in.m_is_pegin && declaration_lineage.count(in.prevout.hash) > 0;
                });
            if (descends && HasNonExplicitOutputOrReissuance(tx)) {
                accepted = ws.m_state.Invalid(TxValidationResult::TX_NOT_STANDARD, "supervision-unconfirmed-declaration");
            } else if (descends || CarriesSupervisionDeclaration(tx)) {
                declaration_lineage.insert(ws.m_hash);
            }
        }
        if (!accepted) {
            package_state.Invalid(PackageValidationResult::PCKG_TX, "transaction failed");
            // Exit early to avoid doing pointless work. Update the failed tx result; the rest are unfinished.
            results.emplace(ws.m_ptx->GetWitnessHash(), MempoolAcceptResult::Failure(ws.m_state));
            return PackageMempoolAcceptResult(package_state, std::move(results));
        }
        // Make the coins created by this transaction available for subsequent transactions in the
        // package to spend. Since we already checked conflicts in the package and we don't allow
        // replacements, we don't need to track the coins spent. Note that this logic will need to be
        // updated if package replace-by-fee is allowed in the future.
        assert(!args.m_allow_bip125_replacement);
        m_viewmempool.PackageAddTransaction(ws.m_ptx);
    }

    // SEQUENTIA: the bound on what a floor-only spend carries, over the whole
    // package, a single transaction included (it replaces nothing here).
    if (!PackageBtcPayFloorChecks(workspaces, results, package_state)) {
        return PackageMempoolAcceptResult(package_state, std::move(results));
    }

    // Apply package mempool ancestor/descendant limits. Skip if there is only one transaction,
    // because it's unnecessary. Also, CPFP carve out can increase the limit for individual
    // transactions, but this exemption is not extended to packages in CheckPackageLimits().
    std::string err_string;
    if (txns.size() > 1 && !PackageMempoolChecks(txns, package_state)) {
        return PackageMempoolAcceptResult(package_state, std::move(results));
    }

    for (Workspace& ws : workspaces) {
        if (!PolicyScriptChecks(args, ws)) {
            // Exit early to avoid doing pointless work. Update the failed tx result; the rest are unfinished.
            package_state.Invalid(PackageValidationResult::PCKG_TX, "transaction failed");
            results.emplace(ws.m_ptx->GetWitnessHash(), MempoolAcceptResult::Failure(ws.m_state));
            return PackageMempoolAcceptResult(package_state, std::move(results));
        }
        if (args.m_test_accept) {
            // When test_accept=true, transactions that pass PolicyScriptChecks are valid because there are
            // no further mempool checks (passing PolicyScriptChecks implies passing ConsensusScriptChecks).
            results.emplace(ws.m_ptx->GetWitnessHash(),
                            MempoolAcceptResult::Success(std::move(ws.m_replaced_transactions),
                                                         ws.m_vsize, ws.m_base_fees));
        }
    }

    if (args.m_test_accept) return PackageMempoolAcceptResult(package_state, std::move(results));

    if (!SubmitPackage(args, workspaces, package_state, results)) {
        // PackageValidationState filled in by SubmitPackage().
        return PackageMempoolAcceptResult(package_state, std::move(results));
    }

    return PackageMempoolAcceptResult(package_state, std::move(results));
}

PackageMempoolAcceptResult MemPoolAccept::AcceptPackage(const Package& package, ATMPArgs& args)
{
    AssertLockHeld(cs_main);
    PackageValidationState package_state;

    // Check that the package is well-formed. If it isn't, we won't try to validate any of the
    // transactions and thus won't return any MempoolAcceptResults, just a package-wide error.

    // Context-free package checks.
    if (!CheckPackage(package, package_state)) return PackageMempoolAcceptResult(package_state, {});

    // All transactions in the package must be a parent of the last transaction. This is just an
    // opportunity for us to fail fast on a context-free check without taking the mempool lock.
    if (!IsChildWithParents(package)) {
        package_state.Invalid(PackageValidationResult::PCKG_POLICY, "package-not-child-with-parents");
        return PackageMempoolAcceptResult(package_state, {});
    }

    // IsChildWithParents() guarantees the package is > 1 transactions.
    assert(package.size() > 1);
    // The package must be 1 child with all of its unconfirmed parents. The package is expected to
    // be sorted, so the last transaction is the child.
    const auto& child = package.back();
    std::unordered_set<uint256, SaltedTxidHasher> unconfirmed_parent_txids;
    std::transform(package.cbegin(), package.cend() - 1,
                   std::inserter(unconfirmed_parent_txids, unconfirmed_parent_txids.end()),
                   [](const auto& tx) { return tx->GetHash(); });

    // All child inputs must refer to a preceding package transaction or a confirmed UTXO. The only
    // way to verify this is to look up the child's inputs in our current coins view (not including
    // mempool), and enforce that all parents not present in the package be available at chain tip.
    // Since this check can bring new coins into the coins cache, keep track of these coins and
    // uncache them if we don't end up submitting this package to the mempool.
    const CCoinsViewCache& coins_tip_cache = m_active_chainstate.CoinsTip();
    for (const auto& input : child->vin) {
        if (!coins_tip_cache.HaveCoinInCache(input.prevout)) {
            args.m_coins_to_uncache.push_back(input.prevout);
        }
    }
    // Using the MemPoolAccept m_view cache allows us to look up these same coins faster later.
    // This should be connecting directly to CoinsTip, not to m_viewmempool, because we specifically
    // require inputs to be confirmed if they aren't in the package.
    m_view.SetBackend(m_active_chainstate.CoinsTip());
    const auto package_or_confirmed = [this, &unconfirmed_parent_txids](const auto& input) {
         return unconfirmed_parent_txids.count(input.prevout.hash) > 0 || m_view.HaveCoin(input.prevout);
    };
    if (!std::all_of(child->vin.cbegin(), child->vin.cend(), package_or_confirmed)) {
        package_state.Invalid(PackageValidationResult::PCKG_POLICY, "package-not-child-with-unconfirmed-parents");
        return PackageMempoolAcceptResult(package_state, {});
    }
    // Protect against bugs where we pull more inputs from disk that miss being added to
    // coins_to_uncache. The backend will be connected again when needed in PreChecks.
    m_view.SetBackend(m_dummy);

    LOCK(m_pool.cs);
    std::map<const uint256, const MempoolAcceptResult> results;
    // Node operators are free to set their mempool policies however they please, nodes may receive
    // transactions in different orders, and malicious counterparties may try to take advantage of
    // policy differences to pin or delay propagation of transactions. As such, it's possible for
    // some package transaction(s) to already be in the mempool, and we don't want to reject the
    // entire package in that case (as that could be a censorship vector). De-duplicate the
    // transactions that are already in the mempool, and only call AcceptMultipleTransactions() with
    // the new transactions. This ensures we don't double-count transaction counts and sizes when
    // checking ancestor/descendant limits, or double-count transaction fees for fee-related policy.
    std::vector<CTransactionRef> txns_new;
    for (const auto& tx : package) {
        const auto& wtxid = tx->GetWitnessHash();
        const auto& txid = tx->GetHash();
        // There are 3 possibilities: already in mempool, same-txid-diff-wtxid already in mempool,
        // or not in mempool. An already confirmed tx is treated as one not in mempool, because all
        // we know is that the inputs aren't available.
        if (m_pool.exists(GenTxid::Wtxid(wtxid))) {
            // Exact transaction already exists in the mempool.
            auto iter = m_pool.GetIter(txid);
            assert(iter != std::nullopt);
            results.emplace(wtxid, MempoolAcceptResult::MempoolTx(iter.value()->GetTxSize(), iter.value()->GetFee()));
        } else if (m_pool.exists(GenTxid::Txid(txid))) {
            // Transaction with the same non-witness data but different witness (same txid,
            // different wtxid) already exists in the mempool.
            //
            // We don't allow replacement transactions right now, so just swap the package
            // transaction for the mempool one. Note that we are ignoring the validity of the
            // package transaction passed in.
            // TODO: allow witness replacement in packages.
            auto iter = m_pool.GetIter(txid);
            assert(iter != std::nullopt);
            // Provide the wtxid of the mempool tx so that the caller can look it up in the mempool.
            results.emplace(wtxid, MempoolAcceptResult::MempoolTxDifferentWitness(iter.value()->GetTx().GetWitnessHash()));
        } else {
            // Transaction does not already exist in the mempool.
            txns_new.push_back(tx);
        }
    }

    // Nothing to do if the entire package has already been submitted.
    if (txns_new.empty()) return PackageMempoolAcceptResult(package_state, std::move(results));
    // Validate the (deduplicated) transactions as a package.
    auto submission_result = AcceptMultipleTransactions(txns_new, args);
    // Include already-in-mempool transaction results in the final result.
    for (const auto& [wtxid, mempoolaccept_res] : results) {
        submission_result.m_tx_results.emplace(wtxid, mempoolaccept_res);
    }
    return submission_result;
}

} // anon namespace

MempoolAcceptResult AcceptToMemoryPool(CChainState& active_chainstate, const CTransactionRef& tx,
                                       int64_t accept_time, bool bypass_limits, bool test_accept,
                                       bool allow_replacement)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    AssertLockHeld(::cs_main);
    const CChainParams& chainparams{active_chainstate.m_params};
    assert(active_chainstate.GetMempool() != nullptr);
    CTxMemPool& pool{*active_chainstate.GetMempool()};

    std::vector<COutPoint> coins_to_uncache;
    auto args = MemPoolAccept::ATMPArgs::SingleAccept(chainparams, accept_time, bypass_limits, coins_to_uncache, test_accept,
                                                      allow_replacement);
    const MempoolAcceptResult result = MemPoolAccept(pool, active_chainstate).AcceptSingleTransaction(tx, args);
    // SEQUENTIA: a same-txid replacement by another payment proof (6.2) evicts
    // the pooled transaction's descendants with it, though they still spend
    // valid outputs: the txid and the outputs are unchanged. Put them back, so
    // nobody's better proof costs a buyer its onward spend or the child paying
    // for its claim's inclusion.
    if (result.m_result_type == MempoolAcceptResult::ResultType::VALID && !test_accept &&
        result.m_replaced_transactions) {
        const auto& replaced = *result.m_replaced_transactions;
        const bool same_txid = std::any_of(replaced.begin(), replaced.end(),
                                           [&](const CTransactionRef& r) { return r->GetHash() == tx->GetHash(); });
        if (same_txid) {
            std::list<CTransactionRef> rest;
            for (const auto& r : replaced) {
                if (r->GetHash() != tx->GetHash()) rest.push_back(r);
            }
            for (bool progress = true; progress && !rest.empty();) {
                progress = false;
                for (auto it = rest.begin(); it != rest.end();) {
                    const MempoolAcceptResult back = AcceptToMemoryPool(active_chainstate, *it, accept_time, bypass_limits,
                                                                        /*test_accept=*/false);
                    if (back.m_result_type == MempoolAcceptResult::ResultType::VALID) {
                        it = rest.erase(it);
                        progress = true;
                    } else {
                        ++it;
                    }
                }
            }
            if (!rest.empty()) {
                LogPrint(BCLog::MEMPOOL, "BtcPayment: %u descendant(s) of %s not restored after its proof was replaced\n",
                         (unsigned)rest.size(), tx->GetHash().ToString());
            }
        }
    }
    if (result.m_result_type != MempoolAcceptResult::ResultType::VALID) {
        // Remove coins that were not present in the coins cache before calling
        // AcceptSingleTransaction(); this is to prevent memory DoS in case we receive a large
        // number of invalid transactions that attempt to overrun the in-memory coins cache
        // (`CCoinsViewCache::cacheCoins`).

        for (const COutPoint& hashTx : coins_to_uncache)
            active_chainstate.CoinsTip().Uncache(hashTx);
    }
    // After we've (potentially) uncached entries, ensure our coins cache is still within its size limits
    BlockValidationState state_dummy;
    active_chainstate.FlushStateToDisk(state_dummy, FlushStateMode::PERIODIC);
    return result;
}

PackageMempoolAcceptResult ProcessNewPackage(CChainState& active_chainstate, CTxMemPool& pool,
                                                   const Package& package, bool test_accept)
{
    AssertLockHeld(cs_main);
    assert(!package.empty());
    assert(std::all_of(package.cbegin(), package.cend(), [](const auto& tx){return tx != nullptr;}));

    std::vector<COutPoint> coins_to_uncache;
    const CChainParams& chainparams = Params();
    const auto result = [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        AssertLockHeld(cs_main);
        if (test_accept) {
            auto args = MemPoolAccept::ATMPArgs::PackageTestAccept(chainparams, GetTime(), coins_to_uncache);
            return MemPoolAccept(pool, active_chainstate).AcceptMultipleTransactions(package, args);
        } else {
            auto args = MemPoolAccept::ATMPArgs::PackageChildWithParents(chainparams, GetTime(), coins_to_uncache);
            return MemPoolAccept(pool, active_chainstate).AcceptPackage(package, args);
        }
    }();

    // Uncache coins pertaining to transactions that were not submitted to the mempool.
    if (test_accept || result.m_state.IsInvalid()) {
        for (const COutPoint& hashTx : coins_to_uncache) {
            active_chainstate.CoinsTip().Uncache(hashTx);
        }
    }
    // Ensure the coins cache is still within limits.
    BlockValidationState state_dummy;
    active_chainstate.FlushStateToDisk(state_dummy, FlushStateMode::PERIODIC);
    return result;
}

// SEQUENTIA: the early set (doc/sequentia/bitcoin-payment-proof.md 6.4). A claim
// whose proof ends at a Bitcoin block above the tip's anchor is valid in a block
// that records that Bitcoin block, and in no mempool: the mempool judges the next
// block by the tip and cannot know which anchor its producer will choose. Such a
// claim waits here, beside the mempool and never in it, with the transactions
// spending its outputs. It is relayed, a producer whose block records its target
// offers it to block assembly, where it competes by fee rate, and it leaves when
// the tip's anchor reaches its target (it then goes through the mempool in the
// ordinary way, or to the re-attacher when the anchor skipped its target), when
// its Bitcoin block leaves this node's Bitcoin best chain, when a coin it spends
// is spent or gone on the active chain, or on expiry. Only a node that watches
// Bitcoin (the re-attach thread runs) holds anything.

namespace {
struct BtcPayEarly {
    CTransactionRef tx;                     //!< the claim
    std::pair<uint32_t, uint256> target;    //!< the anchor its proofs end at
    int64_t held_at{0};
    uint64_t seq{0};                        //!< the order entries were first held in
    //! Target seen on this node's Bitcoin best chain. An unchecked entry lives in
    //! a bound of its own and never displaces or counts against a checked one.
    bool verified{false};
    //! Where the claim came from: the connection (its node id), or -1 for this
    //! node's own submissions. Unchecked entries are shared out by source.
    int64_t source{-1};
    std::vector<CTransactionRef> deps;      //!< spends of its outputs, parents first
    std::vector<CAmount> fees;              //!< fee value of the claim, then of each dep
    std::vector<int64_t> sizes;             //!< vsize of the claim, then of each dep
    int64_t bytes{0};                       //!< claim and deps, serialized, plus the entry costs
    CAmount FeeValue() const { return std::accumulate(fees.begin(), fees.end(), CAmount{0}); }
    int64_t Vsize() const { return std::accumulate(sizes.begin(), sizes.end(), int64_t{0}); }
    double Rate() const { return (double)FeeValue() / (double)std::max<int64_t>(1, Vsize()); }
    //! The best fee rate of the claim with any first k of its dependents: a
    //! dependent never lowers the claim's standing, since the claim alone counts.
    double Rank() const
    {
        double best = 0;
        CAmount f = 0;
        int64_t v = 0;
        for (size_t i = 0; i < fees.size(); ++i) {
            f += fees[i];
            v += sizes[i];
            best = std::max(best, (double)f / (double)std::max<int64_t>(1, v));
        }
        return best;
    }
};
} // namespace

static Mutex g_btcpay_early_mutex;
static std::map<uint256, BtcPayEarly> g_btcpay_early GUARDED_BY(g_btcpay_early_mutex);
//! txid and wtxid of every claim and dependent held -> the claim's txid.
static std::map<uint256, uint256> g_btcpay_early_by_hash GUARDED_BY(g_btcpay_early_mutex);
//! Every coin a held claim spends -> the claim's txid: one claim per coin.
static std::map<COutPoint, uint256> g_btcpay_early_spends GUARDED_BY(g_btcpay_early_mutex);
//! Checked entries' transactions and bytes; unchecked entries' apart.
static int64_t g_btcpay_early_bytes GUARDED_BY(g_btcpay_early_mutex) = 0;
static size_t g_btcpay_early_count GUARDED_BY(g_btcpay_early_mutex) = 0;
static uint64_t g_btcpay_early_seq GUARDED_BY(g_btcpay_early_mutex) = 0;
static int64_t g_btcpay_early_unchecked_bytes GUARDED_BY(g_btcpay_early_mutex) = 0;
static size_t g_btcpay_early_unchecked_count GUARDED_BY(g_btcpay_early_mutex) = 0;
//! This node's Bitcoin best chain at the heights above the tip's anchor, as the
//! re-attach thread (or a local submission) last read it: height -> hash.
static std::map<uint32_t, uint256> g_btcpay_btc_snapshot GUARDED_BY(g_btcpay_early_mutex);
static int g_btcpay_btc_snapshot_count GUARDED_BY(g_btcpay_early_mutex) = -1;
static uint256 g_btcpay_btc_snapshot_tip GUARDED_BY(g_btcpay_early_mutex);
static uint32_t g_btcpay_btc_snapshot_floor GUARDED_BY(g_btcpay_early_mutex) = 0; //!< the tip's anchor when read
static bool g_btcpay_btc_snapshot_complete GUARDED_BY(g_btcpay_early_mutex) = false; //!< true when [from..count] is filled
static uint64_t g_btcpay_btc_snapshot_gen GUARDED_BY(g_btcpay_early_mutex) = 0; //!< monotonic snapshot publication generation
static int g_btcpay_last_watcher_count GUARDED_BY(g_btcpay_early_mutex) = -1;
static uint256 g_btcpay_last_watcher_tip GUARDED_BY(g_btcpay_early_mutex);
std::atomic<bool> g_btcpay_attach_wake{false};
static std::atomic<bool> g_btcpay_early_enabled{false};
static std::atomic<size_t> g_btcpay_early_size{0};
//! How many Bitcoin blocks, down from the daemon's tip, the snapshot covers.
static constexpr int BTCPAY_EARLY_BTC_DEPTH = 6;
//! How long an entry whose Bitcoin block the snapshot did not reach yet waits
//! for the daemon to show it.
static constexpr int64_t BTCPAY_EARLY_UNVERIFIED_SECONDS = 30;
//! Each source's share of the unchecked entries, in transactions and in
//! serialized bytes with the entry costs.
static constexpr int64_t BTCPAY_EARLY_UNCHECKED_SHARE = 4;
static constexpr int64_t BTCPAY_EARLY_UNCHECKED_SHARE_BYTES = 25000;
//! How many sources can hold unchecked entries at once: every connection this
//! node can have (set at start-up from -maxconnections and the manual and feeler
//! slots), and this node's own submissions. The unchecked bound is a share for
//! each of them, so it is never full while every holder is connected: a source
//! is refused only for its own share, whatever the number of identities, since
//! each needs one of those slots. Entries of a source that has disconnected yield
//! first. What an attacker holding every inbound slot keeps out is an inbound
//! eclipse; outbound connections, which this node chooses, keep their share.
static std::atomic<int64_t> g_btcpay_early_sources{DEFAULT_BTCPAY_EARLY_SOURCES};
//! The sources connected now (the node ids), with -1, this node, always among them.
static std::set<int64_t> g_btcpay_early_live GUARDED_BY(g_btcpay_early_mutex){-1};
//! Per source, the wtxids it offered that were refused only for room in its own
//! share, so that the same transaction offered again is dropped before anything
//! is checked; the oldest goes first past BTCPAY_EARLY_NO_ROOM_PER_SOURCE.
//! Forgotten for every source whenever any share shrinks (an entry leaves, is
//! trimmed or rewritten), when the Bitcoin view moves, and, for one source, when
//! it disconnects.
struct BtcPayEarlyNoRoom {
    std::deque<uint256> order;
    std::set<uint256> wtxids;
};
static std::map<int64_t, BtcPayEarlyNoRoom> g_btcpay_early_no_room GUARDED_BY(g_btcpay_early_mutex);
static constexpr size_t BTCPAY_EARLY_NO_ROOM_PER_SOURCE = 64;

static std::pair<size_t, int64_t> BtcPayEarlyUncheckedCaps()
{
    const int64_t sources = std::max<int64_t>(1, g_btcpay_early_sources.load());
    return {(size_t)(BTCPAY_EARLY_UNCHECKED_SHARE * sources), BTCPAY_EARLY_UNCHECKED_SHARE_BYTES * sources};
}

void BtcPayEarlySetSources(int64_t connections)
{
    g_btcpay_early_sources = std::max<int64_t>(0, connections) + 1;
}

void BtcPayEarlyNoteSource(int64_t source, bool connected)
{
    LOCK(g_btcpay_early_mutex);
    if (connected) {
        g_btcpay_early_live.insert(source);
    } else if (source != -1) {
        g_btcpay_early_live.erase(source);
        g_btcpay_early_no_room.erase(source);
    }
}

bool BtcPayEarlyRefusedForRoom(int64_t source, const uint256& wtxid)
{
    if (g_btcpay_early_size.load() == 0) return false;
    LOCK(g_btcpay_early_mutex);
    const auto it = g_btcpay_early_no_room.find(source);
    return it != g_btcpay_early_no_room.end() && it->second.wtxids.count(wtxid);
}

static void BtcPayEarlyRememberNoRoom(int64_t source, const uint256& wtxid) EXCLUSIVE_LOCKS_REQUIRED(g_btcpay_early_mutex)
{
    BtcPayEarlyNoRoom& seen = g_btcpay_early_no_room[source];
    if (!seen.wtxids.insert(wtxid).second) return;
    seen.order.push_back(wtxid);
    while (seen.order.size() > BTCPAY_EARLY_NO_ROOM_PER_SOURCE) {
        seen.wtxids.erase(seen.order.front());
        seen.order.pop_front();
    }
}

//! The Bitcoin daemon's best chain: its block count, and its block at a height.
static bool BtcPayDaemonCall(const char* method, const UniValue& params, UniValue& result)
{
    try {
        const UniValue reply = CallMainChainRPC(method, params);
        if (!find_value(reply, "error").isNull()) return false;
        result = find_value(reply, "result");
        return true;
    } catch (const std::exception&) {
        return false;
    }
}
static bool GetMainchainBlockCount(int& count)
{
    UniValue r;
    if (!BtcPayDaemonCall("getblockcount", UniValue(UniValue::VARR), r) || !r.isNum()) return false;
    count = r.get_int();
    return true;
}
static bool GetMainchainBlockHashAt(int height, uint256& hash)
{
    UniValue params(UniValue::VARR);
    params.push_back(height);
    UniValue r;
    if (!BtcPayDaemonCall("getblockhash", params, r) || !r.isStr()) return false;
    hash = uint256S(r.get_str());
    return true;
}

//! The checked entries' limits: twice what one block can carry, in claims of the
//! smallest size (BTCPAY_MIN_CLAIM_VSIZE) and in bytes (a serialized byte weighs
//! at least one weight unit), plus each entry's own cost.
static std::pair<size_t, int64_t> BtcPayEarlyCaps()
{
    static const std::pair<size_t, int64_t> caps = [] {
        const Consensus::Params& p = Params().GetConsensus();
        const int64_t weight = p.nMaxBlockWeight ? p.nMaxBlockWeight : MAX_BLOCK_WEIGHT;
        const size_t count = (size_t)std::max<int64_t>(1, gArgs.GetIntArg("-btcpayearlymaxcount",
                                                       2 * (weight / WITNESS_SCALE_FACTOR) / BTCPAY_MIN_CLAIM_VSIZE));
        return std::make_pair(count, std::max<int64_t>(1, gArgs.GetIntArg("-btcpayearlymaxbytes",
                                      2 * weight + (int64_t)count * BTCPAY_PENDING_ENTRY_BYTES)));
    }();
    return caps;
}

//! Ten block spacings: the anchor normally reaches a held claim's target within one.
static int64_t BtcPayEarlyExpiry()
{
    const Consensus::Params& p = Params().GetConsensus();
    const int64_t spacing = std::max<int64_t>(1, p.pos_block_spacing > 0 ? p.pos_block_spacing : p.nPowTargetSpacing);
    return std::max<int64_t>(1, gArgs.GetIntArg("-btcpayearlyexpiry", 10 * spacing));
}

//! Add (sign 1) or take away (sign -1) an entry's transactions and bytes, in the
//! bound it belongs to.
static void BtcPayEarlyAccount(const BtcPayEarly& e, int sign) EXCLUSIVE_LOCKS_REQUIRED(g_btcpay_early_mutex)
{
    // Every change that can shrink a share (an entry leaving, trimmed, or
    // rewritten with other followers) takes the entry out first: what any source
    // was refused for room is forgotten, since it may fit now. A follower's
    // refusal is remembered under the peer that sent it while the share it hit is
    // its claim's source's, so the whole memory goes; it costs one plan again.
    if (sign < 0) g_btcpay_early_no_room.clear();
    const int64_t n = sign * (int64_t)(1 + e.deps.size());
    if (e.verified) {
        g_btcpay_early_count += n;
        g_btcpay_early_bytes += sign * e.bytes;
    } else {
        g_btcpay_early_unchecked_count += n;
        g_btcpay_early_unchecked_bytes += sign * e.bytes;
    }
}

static void BtcPayEarlyIndex(const uint256& txid, const BtcPayEarly& e) EXCLUSIVE_LOCKS_REQUIRED(g_btcpay_early_mutex)
{
    for (const CTxIn& in : e.tx->vin) g_btcpay_early_spends[in.prevout] = txid;
    g_btcpay_early_by_hash[txid] = txid;
    g_btcpay_early_by_hash[e.tx->GetWitnessHash()] = txid;
    for (const CTransactionRef& d : e.deps) {
        g_btcpay_early_by_hash[d->GetHash()] = txid;
        g_btcpay_early_by_hash[d->GetWitnessHash()] = txid;
    }
}

static void BtcPayEarlyRemove(const uint256& txid, const char* why) EXCLUSIVE_LOCKS_REQUIRED(g_btcpay_early_mutex)
{
    auto it = g_btcpay_early.find(txid);
    if (it == g_btcpay_early.end()) return;
    const BtcPayEarly& e = it->second;
    g_btcpay_early_by_hash.erase(e.tx->GetHash());
    g_btcpay_early_by_hash.erase(e.tx->GetWitnessHash());
    for (const CTxIn& in : e.tx->vin) {
        auto s = g_btcpay_early_spends.find(in.prevout);
        if (s != g_btcpay_early_spends.end() && s->second == txid) g_btcpay_early_spends.erase(s);
    }
    for (const CTransactionRef& d : e.deps) {
        g_btcpay_early_by_hash.erase(d->GetHash());
        g_btcpay_early_by_hash.erase(d->GetWitnessHash());
    }
    BtcPayEarlyAccount(e, -1);
    if (why) LogPrint(BCLog::MEMPOOL, "BtcPayment: early claim %s (%u dependent(s)) leaves the early set: %s\n",
                      txid.ToString(), (unsigned)e.deps.size(), why);
    g_btcpay_early.erase(it);
    g_btcpay_early_size = g_btcpay_early.size();
}

//! Drop dependents from index `from` on (and nothing else) from entry `txid`.
static void BtcPayEarlyTruncate(const uint256& txid, size_t from, const char* why) EXCLUSIVE_LOCKS_REQUIRED(g_btcpay_early_mutex)
{
    auto it = g_btcpay_early.find(txid);
    if (it == g_btcpay_early.end() || from >= it->second.deps.size()) return;
    BtcPayEarly& e = it->second;
    BtcPayEarlyAccount(e, -1);
    for (size_t i = from; i < e.deps.size(); ++i) {
        g_btcpay_early_by_hash.erase(e.deps[i]->GetHash());
        g_btcpay_early_by_hash.erase(e.deps[i]->GetWitnessHash());
        e.bytes -= BtcPayTxBytes(e.deps[i]) + BTCPAY_PENDING_ENTRY_BYTES;
    }
    LogPrint(BCLog::MEMPOOL, "BtcPayment: %u dependent(s) of early claim %s dropped: %s\n",
             (unsigned)(e.deps.size() - from), txid.ToString(), why);
    e.deps.resize(from);
    e.fees.resize(from + 1);
    e.sizes.resize(from + 1);
    BtcPayEarlyAccount(e, 1);
}

//! A change to the set, planned before it is made: entry `key` (new, or
//! rewritten with a follower) joins the bound of `checked` with `rank`, `count`
//! transactions and `bytes`, from `source`, and the entries in `leaving` go.
struct BtcPayEarlyJoin {
    uint256 key;
    bool checked{false};
    double rank{0};
    int64_t count{0};
    int64_t bytes{0};
    int64_t source{-1};
    std::set<uint256> leaving;
};

//! Which entries of the newcomer's bound must go for the change to fit, in the
//! order they go; nullopt when it does not fit and nothing may change. Checked
//! entries go lowest rank first, and the newcomer goes when it ranks lowest
//! (ties included). Unchecked entries are a share per source: no source holds
//! more than BTCPAY_EARLY_UNCHECKED_SHARE transactions or
//! BTCPAY_EARLY_UNCHECKED_SHARE_BYTES bytes, and the bound covers every source
//! the node can have at once, so it fills only with entries of sources that have
//! disconnected; those go first, oldest first. Changes nothing.
static std::optional<std::vector<uint256>> BtcPayEarlyPlan(const BtcPayEarlyJoin& j)
    EXCLUSIVE_LOCKS_REQUIRED(g_btcpay_early_mutex)
{
    const auto caps = j.checked ? BtcPayEarlyCaps() : BtcPayEarlyUncheckedCaps();
    const auto max_count = caps.first;
    const auto max_bytes = caps.second;
    struct Other {
        uint256 key;
        double rank;
        int64_t count;
        int64_t bytes;
        int64_t source;
        uint64_t seq;
    };
    std::vector<Other> others;
    int64_t count = j.count;
    int64_t bytes = j.bytes;
    for (const auto& [txid, e] : g_btcpay_early) {
        if (e.verified != j.checked || txid == j.key || j.leaving.count(txid)) continue;
        others.push_back({txid, e.Rank(), (int64_t)(1 + e.deps.size()), e.bytes, e.source, e.seq});
        count += 1 + (int64_t)e.deps.size();
        bytes += e.bytes;
    }
    const auto over = [&] { return count > (int64_t)max_count || bytes > max_bytes; };
    std::sort(others.begin(), others.end(), [](const Other& a, const Other& b) { return a.rank < b.rank; });
    std::vector<uint256> evict;
    if (j.checked) {
        for (const Other& o : others) {
            if (!over()) break;
            if (j.rank <= o.rank) return std::nullopt; // the newcomer ranks lowest
            evict.push_back(o.key);
            count -= o.count;
            bytes -= o.bytes;
        }
        if (over()) return std::nullopt;
        return evict;
    }
    int64_t mine_count = j.count;
    int64_t mine_bytes = j.bytes;
    for (const Other& o : others) {
        if (o.source != j.source) continue;
        mine_count += o.count;
        mine_bytes += o.bytes;
    }
    if (mine_count > BTCPAY_EARLY_UNCHECKED_SHARE || mine_bytes > BTCPAY_EARLY_UNCHECKED_SHARE_BYTES) return std::nullopt;
    // Full only with entries of sources no longer connected: they go, oldest first.
    std::vector<const Other*> yielding;
    for (const Other& o : others) {
        if (o.source != j.source && !g_btcpay_early_live.count(o.source)) yielding.push_back(&o);
    }
    std::sort(yielding.begin(), yielding.end(), [](const Other* a, const Other* b) { return a->seq < b->seq; });
    for (const Other* o : yielding) {
        if (!over()) break;
        evict.push_back(o->key);
        count -= o->count;
        bytes -= o->bytes;
    }
    if (over()) return std::nullopt;
    return evict;
}

static void BtcPayEarlyEvict(const std::vector<uint256>& evict, bool checked) EXCLUSIVE_LOCKS_REQUIRED(g_btcpay_early_mutex)
{
    for (const uint256& k : evict) {
        BtcPayEarlyRemove(k, checked ? "dropped for a claim ranking higher"
                                     : "dropped for an unchecked claim: its source has disconnected");
    }
}

//! The anchor the proofs of `tx` end at, when that anchor is above the tip's:
//! every proof either ends at an anchor the tip's branch recorded, or at one and
//! the same Bitcoin block above the tip's anchor. Nothing otherwise.
static std::optional<std::pair<uint32_t, uint256>> BtcPayEarlyTarget(const CTransaction& tx, const CBlockIndex* tip)
{
    std::optional<std::pair<uint32_t, uint256>> target;
    for (size_t i = 0; i < tx.vin.size() && i < tx.witness.vtxinwit.size(); ++i) {
        if (tx.vin[i].m_is_pegin || tx.witness.vtxinwit[i].m_pegin_witness.stack.empty()) continue;
        BtcPayment::Records records;
        std::string reason;
        if (!BtcPayment::ParseRecords(tx.witness.vtxinwit[i].m_pegin_witness.stack, records, reason)) return std::nullopt;
        if (!records.proof) continue;
        const uint64_t end = (uint64_t)records.proof->height + records.proof->links;
        if (end > std::numeric_limits<uint32_t>::max()) return std::nullopt;
        if (AnchorRecordedOnBranch(tip, (uint32_t)end, records.proof->link_end)) continue;
        if (end <= tip->m_anchor_height) return std::nullopt;
        const std::pair<uint32_t, uint256> t{(uint32_t)end, records.proof->link_end};
        if (target && *target != t) return std::nullopt;
        target = t;
    }
    return target;
}

bool BtcPayEarlyNoHoldCheck()
{
    static const bool no_hold_check = gArgs.GetBoolArg("-btcpayearlynoholdcheck", false);
    return no_hold_check;
}

static unsigned int NextBlockPolicyScriptFlags(const CBlockIndex* tip, const Consensus::Params& params);

//! The mempool's checks on `txs` (parents first), judged for a next block that
//! records `target`, adding nothing to the mempool.
static bool BtcPayEarlyTest(CChainState& cs, const std::vector<CTransactionRef>& txs,
                            const std::pair<uint32_t, uint256>& target, std::string& reason) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    AssertLockHeld(cs_main);
    // -btcpayearlynoholdcheck (tests only, refused on the named networks): hold
    // without the mempool's checks, to show that block assembly and its validity
    // test stand behind an entry that should never have been held.
    if (BtcPayEarlyNoHoldCheck()) return true;
    CTxMemPool& pool = *cs.GetMempool();
    std::vector<COutPoint> coins_to_uncache;
    bool ok;
    if (txs.size() == 1) {
        auto args = MemPoolAccept::ATMPArgs::SingleAccept(cs.m_params, GetTime(), /*bypass_limits=*/false, coins_to_uncache,
                                                          /*test_accept=*/true, /*allow_bip125_replacement=*/true);
        args.m_btcpay_next_anchor = &target;
        const MempoolAcceptResult r = MemPoolAccept(pool, cs).AcceptSingleTransaction(txs[0], args);
        ok = r.m_result_type == MempoolAcceptResult::ResultType::VALID;
        if (!ok) reason = r.m_state.ToString();
    } else {
        auto args = MemPoolAccept::ATMPArgs::PackageTestAccept(cs.m_params, GetTime(), coins_to_uncache);
        args.m_btcpay_next_anchor = &target;
        const PackageMempoolAcceptResult r = MemPoolAccept(pool, cs).AcceptMultipleTransactions(txs, args);
        ok = r.m_state.IsValid();
        if (ok) {
            for (const CTransactionRef& t : txs) {
                const auto it = r.m_tx_results.find(t->GetWitnessHash());
                if (it == r.m_tx_results.end() || it->second.m_result_type != MempoolAcceptResult::ResultType::VALID) {
                    ok = false;
                    if (it != r.m_tx_results.end()) reason = it->second.m_state.ToString();
                    break;
                }
            }
        } else {
            reason = r.m_state.ToString();
            for (const auto& [wtxid, res] : r.m_tx_results) {
                if (res.m_state.IsInvalid()) reason += "; " + res.m_state.ToString();
            }
        }
    }
    // The scripts checked once more under the flags block assembly checks them
    // with: the next block's policy flags (TryEarlyPackage) and its consensus
    // flags (TestBlockValidity), the results stored in the script cache as a real
    // accept stores them, so a template checks no held script again. A script's
    // result depends on nothing but the transaction and the outputs it spends
    // (records are parsed from its own witness, and their judgement against the
    // anchor and the Bitcoin view, CheckTxBtcPaymentRecords, runs outside the
    // scripts, per block), so a cached result never decides a claim's validity.
    // A script that passes the policy flags cannot fail the consensus ones; the
    // check refuses all the same.
    if (ok) {
        const CBlockIndex* tip = cs.m_chain.Tip();
        CBlockIndex next;
        next.pprev = const_cast<CBlockIndex*>(tip);
        next.nHeight = tip->nHeight + 1;
        const unsigned int consensus_flags = GetBlockScriptFlags(&next, cs.m_params.GetConsensus());
        const unsigned int policy_flags = NextBlockPolicyScriptFlags(tip, cs.m_params.GetConsensus());
        LOCK(pool.cs);
        CCoinsViewMemPool mempool_view(&cs.CoinsTip(), pool);
        CCoinsViewCache view(&mempool_view);
        for (const CTransactionRef& t : txs) {
            for (const CTxIn& in : t->vin) {
                if (!in.m_is_pegin && !cs.CoinsTip().HaveCoinInCache(in.prevout)) coins_to_uncache.push_back(in.prevout);
            }
            TxValidationState state;
            PrecomputedTransactionData txdata(cs.m_params.HashGenesisBlock());
            if (!CheckInputScripts(*t, state, view, consensus_flags, /*cacheSigStore=*/true, /*cacheFullScriptStore=*/true, txdata) ||
                !CheckInputScripts(*t, state, view, policy_flags, /*cacheSigStore=*/true, /*cacheFullScriptStore=*/true, txdata)) {
                ok = false;
                reason = "its scripts fail the next block's flags: " + state.ToString();
                break;
            }
            AddCoins(view, *t, next.nHeight);
        }
    }
    for (const COutPoint& o : coins_to_uncache) cs.CoinsTip().Uncache(o);
    return ok;
}

void BtcPayEarlyReadBitcoin(ChainstateManager& chainman)
{
    uint32_t tip_anchor;
    {
        LOCK(cs_main);
        const CBlockIndex* tip = chainman.ActiveChain().Tip();
        if (!tip || !chainman.ActiveChainstate().m_params.GetConsensus().BtcPaymentActiveAt(tip->nHeight + 1)) return;
        tip_anchor = tip->m_anchor_height;
    }
    uint64_t read_gen = 0;
    {
        LOCK(g_btcpay_early_mutex);
        read_gen = g_btcpay_btc_snapshot_gen;
    }
    int count = -1;
    uint256 top;
    if (!GetMainchainBlockCount(count) || count < 0 || !GetMainchainBlockHashAt(count, top)) return;
    {
        LOCK(g_btcpay_early_mutex);
        if (count == g_btcpay_btc_snapshot_count && top == g_btcpay_btc_snapshot_tip &&
            tip_anchor == g_btcpay_btc_snapshot_floor && g_btcpay_btc_snapshot_complete &&
            g_btcpay_btc_snapshot_gen == read_gen) return;
    }
    std::map<uint32_t, uint256> snap;
    const int from = std::max<int>((int)tip_anchor + 1, count - BTCPAY_EARLY_BTC_DEPTH + 1);
    for (int h = from; h <= count; ++h) {
        uint256 hash;
        if (h == count) {
            hash = top;
        } else if (!GetMainchainBlockHashAt(h, hash)) {
            return;
        }
        snap.emplace((uint32_t)h, hash);
    }
    // Confirm the parent daemon's tip height and top hash did not move during
    // the read (including single-height reads) so the published window never
    // reflects a stale or mixed branch.
    if (from <= count) {
        int end_count = -1;
        uint256 end_top;
        if (!GetMainchainBlockCount(end_count) || end_count != count ||
            !GetMainchainBlockHashAt(count, end_top) || end_top != top) {
            return;
        }
    }
    uint32_t cur_tip_anchor = tip_anchor;
    {
        LOCK(cs_main);
        const CBlockIndex* tip = chainman.ActiveChain().Tip();
        if (!tip || !chainman.ActiveChainstate().m_params.GetConsensus().BtcPaymentActiveAt(tip->nHeight + 1)) return;
        cur_tip_anchor = tip->m_anchor_height;
    }
    LOCK(g_btcpay_early_mutex);
    if (g_btcpay_btc_snapshot_gen != read_gen) {
        if (!g_btcpay_early.empty()) g_btcpay_attach_wake = true;
        return;
    }
    const int cur_from = std::max<int>((int)cur_tip_anchor + 1, count - BTCPAY_EARLY_BTC_DEPTH + 1);
    for (auto it = snap.begin(); it != snap.end();) {
        if ((int)it->first < cur_from || (int)it->first > count) {
            it = snap.erase(it);
        } else {
            ++it;
        }
    }
    bool complete = true;
    for (int h = cur_from; h <= count; ++h) {
        if (!snap.count((uint32_t)h)) {
            complete = false;
            break;
        }
    }
    g_btcpay_early_no_room.clear(); // what was refused for room may be checked now
    g_btcpay_btc_snapshot = std::move(snap);
    g_btcpay_btc_snapshot_count = count;
    g_btcpay_btc_snapshot_tip = top;
    g_btcpay_btc_snapshot_floor = cur_tip_anchor;
    g_btcpay_btc_snapshot_complete = complete;
    ++g_btcpay_btc_snapshot_gen;
}

void BtcPayEarlyNoteMainchainTip(ChainstateManager& chainman, int count, const uint256& top,
                                 const uint256& old_tip, bool extension)
{
    if (count < 0 || top.IsNull()) return;
    const auto invalidate_snapshot_on_held_tip_move = [&]() EXCLUSIVE_LOCKS_REQUIRED(g_btcpay_early_mutex) {
        if (g_btcpay_btc_snapshot_count >= 0 &&
            (g_btcpay_btc_snapshot_count != count || g_btcpay_btc_snapshot_tip != top)) {
            if (extension && !old_tip.IsNull() &&
                old_tip == g_btcpay_btc_snapshot_tip &&
                count >= g_btcpay_btc_snapshot_count) {
                g_btcpay_btc_snapshot_complete = false;
            } else {
                g_btcpay_btc_snapshot.clear();
                g_btcpay_btc_snapshot_count = -1;
                g_btcpay_btc_snapshot_tip.SetNull();
                g_btcpay_btc_snapshot_complete = false;
            }
            g_btcpay_early_no_room.clear();
        }
    };
    if (g_btcpay_early_size.load() > 0) {
        // Claims are waiting: leave the authoritative snapshot refresh to
        // BtcPayEarlyReadBitcoin on btcpayattach so we never overwrite or mask
        // a reorg that happened between anchor-watcher polls, while still
        // invalidating stale snapshot entries and advancing the generation on
        // genuine watcher tip changes.
        LOCK(g_btcpay_early_mutex);
        if (count != g_btcpay_last_watcher_count || top != g_btcpay_last_watcher_tip) {
            g_btcpay_last_watcher_count = count;
            g_btcpay_last_watcher_tip = top;
            invalidate_snapshot_on_held_tip_move();
            ++g_btcpay_btc_snapshot_gen;
        }
        g_btcpay_attach_wake = true;
        return;
    }
    uint32_t tip_anchor;
    {
        LOCK(cs_main);
        const CBlockIndex* tip = chainman.ActiveChain().Tip();
        if (!tip || !chainman.ActiveChainstate().m_params.GetConsensus().BtcPaymentActiveAt(tip->nHeight + 1)) return;
        tip_anchor = tip->m_anchor_height;
    }
    LOCK(g_btcpay_early_mutex);
    const bool watcher_moved = (count != g_btcpay_last_watcher_count || top != g_btcpay_last_watcher_tip);
    g_btcpay_last_watcher_count = count;
    g_btcpay_last_watcher_tip = top;
    if (!g_btcpay_early.empty()) {
        if (watcher_moved) {
            invalidate_snapshot_on_held_tip_move();
            ++g_btcpay_btc_snapshot_gen;
        }
        g_btcpay_attach_wake = true;
        return;
    }
    if (count == g_btcpay_btc_snapshot_count && top == g_btcpay_btc_snapshot_tip &&
        tip_anchor == g_btcpay_btc_snapshot_floor) return;
    // Prior snapshot entries are provably canonical under `top` only when
    // `top` extends the exact tip those entries were recorded for.
    const bool extends_snapshot = extension && !old_tip.IsNull() &&
                                  old_tip == g_btcpay_btc_snapshot_tip &&
                                  g_btcpay_btc_snapshot_count >= 0 &&
                                  count >= g_btcpay_btc_snapshot_count;
    if (!extends_snapshot) {
        g_btcpay_btc_snapshot.clear();
    }
    const int from = std::max<int>((int)tip_anchor + 1, count - BTCPAY_EARLY_BTC_DEPTH + 1);
    for (auto it = g_btcpay_btc_snapshot.begin(); it != g_btcpay_btc_snapshot.end();) {
        if ((int)it->first < from || (int)it->first > count) {
            it = g_btcpay_btc_snapshot.erase(it);
        } else {
            ++it;
        }
    }
    if (count >= from) g_btcpay_btc_snapshot[(uint32_t)count] = top;
    bool complete = true;
    for (int h = from; h <= count; ++h) {
        if (!g_btcpay_btc_snapshot.count((uint32_t)h)) {
            complete = false;
            break;
        }
    }
    g_btcpay_early_no_room.clear();
    g_btcpay_btc_snapshot_count = count;
    g_btcpay_btc_snapshot_tip = top;
    g_btcpay_btc_snapshot_floor = tip_anchor;
    g_btcpay_btc_snapshot_complete = complete;
    ++g_btcpay_btc_snapshot_gen;
}

void BtcPayEarlyNoteUnclassifiedTipMove(const uint256& old_tip, bool extension)
{
    LOCK(g_btcpay_early_mutex);
    g_btcpay_last_watcher_count = -1;
    g_btcpay_last_watcher_tip.SetNull();
    if (g_btcpay_btc_snapshot_count >= 0) {
        if (extension && !old_tip.IsNull() && old_tip == g_btcpay_btc_snapshot_tip) {
            g_btcpay_btc_snapshot_complete = false;
        } else {
            g_btcpay_btc_snapshot.clear();
            g_btcpay_btc_snapshot_count = -1;
            g_btcpay_btc_snapshot_tip.SetNull();
            g_btcpay_btc_snapshot_complete = false;
        }
        g_btcpay_early_no_room.clear();
    }
    ++g_btcpay_btc_snapshot_gen;
    if (!g_btcpay_early.empty()) {
        g_btcpay_attach_wake = true;
    }
}

std::optional<uint256> BtcPayEarlySnapshotHashAtForTesting(uint32_t height)
{
    LOCK(g_btcpay_early_mutex);
    const auto it = g_btcpay_btc_snapshot.find(height);
    if (it == g_btcpay_btc_snapshot.end()) return std::nullopt;
    return it->second;
}

//! What admitting `ptx` (a claim whose proofs end at `target`, `verified` when
//! that block is on this node's Bitcoin best chain) would change, computed from
//! the set as it is now and from what the transaction says of itself (its fee
//! output, its size, its source), without any check of its inputs or scripts:
//! the outcome if it is refused, or the entry to hold and what leaves for it.
//! Called before the mempool's test, so that a refusal costs no test, and again
//! under the same lock as the change, after the test, so that the change rests
//! on the set as it then is.
namespace {
struct BtcPayEarlyAdmission {
    std::optional<BtcPayEarlyOutcome> refused;
    BtcPayEarly entry;
    std::set<uint256> conflicts;
    bool replaces_variant{false};
    bool variant_was_verified{false};
    std::vector<uint256> evict;
};
} // namespace

static BtcPayEarlyAdmission BtcPayEarlyPrepare(const CTransactionRef& ptx, const std::pair<uint32_t, uint256>& target,
                                               bool verified, int64_t source) EXCLUSIVE_LOCKS_REQUIRED(g_btcpay_early_mutex)
{
    BtcPayEarlyAdmission a;
    const uint256 txid = ptx->GetHash();
    const auto held = g_btcpay_early.find(txid);
    if (held != g_btcpay_early.end()) {
        if (held->second.tx->GetWitnessHash() == ptx->GetWitnessHash()) {
            a.refused = held->second.verified ? BtcPayEarlyOutcome::HELD : BtcPayEarlyOutcome::HELD_UNVERIFIED;
            return a;
        }
        // Another proof of the same transaction. A checked one always replaces
        // an unchecked one (an unchecked target costs nothing to make up) and an
        // unchecked one never replaces a checked one; otherwise only a lighter
        // one by a quarter replaces it (6.2), so a chain of replacements ends.
        const bool checked_over_unchecked = verified && !held->second.verified;
        if ((held->second.verified && !verified) ||
            (!checked_over_unchecked && GetTransactionWeight(*ptx) * BTCPAY_LIGHTER_DEN >
             GetTransactionWeight(*held->second.tx) * (BTCPAY_LIGHTER_DEN - BTCPAY_LIGHTER_NUM))) {
            LogPrint(BCLog::MEMPOOL, "BtcPayment: %s not held early: the variant held is not replaced by it\n", txid.ToString());
            a.refused = BtcPayEarlyOutcome::NOT_EARLY;
            return a;
        }
        a.replaces_variant = true;
        a.variant_was_verified = held->second.verified;
    }
    const CAmount fee_value = BtcPayFeeValue(*ptx);
    const int64_t vsize = std::max<int64_t>(1, BtcPayTxVsize(*ptx));
    const double rate = (double)fee_value / (double)vsize;
    // Held claims spending one of its coins: replaced only as the mempool
    // replaces (BIP125 rules 3 and 4): a fee rate higher by the incremental
    // relay rate than each, and a fee covering everything removed plus the
    // incremental relay fee for itself. An unchecked newcomer never replaces a
    // checked entry.
    const double increment = (double)::incrementalRelayFee.GetFeePerK() / 1000.0;
    for (const CTxIn& in : ptx->vin) {
        const auto sp = g_btcpay_early_spends.find(in.prevout);
        if (sp != g_btcpay_early_spends.end() && sp->second != txid) a.conflicts.insert(sp->second);
    }
    CAmount removed_fees = 0;
    for (const uint256& c : a.conflicts) {
        const auto it = g_btcpay_early.find(c);
        if (it == g_btcpay_early.end()) continue;
        if (it->second.verified && !verified) {
            LogPrint(BCLog::MEMPOOL, "BtcPayment: %s not held early: unchecked, it would replace %s, which is checked\n",
                     txid.ToString(), c.ToString());
            a.refused = BtcPayEarlyOutcome::NOT_EARLY;
            return a;
        }
        if (rate < it->second.Rank() + increment) {
            LogPrint(BCLog::MEMPOOL, "BtcPayment: %s not held early: %s spends the same coin at %.3f per vB\n",
                     txid.ToString(), c.ToString(), it->second.Rank());
            a.refused = BtcPayEarlyOutcome::NOT_EARLY;
            return a;
        }
        removed_fees += it->second.FeeValue();
    }
    if (!a.conflicts.empty() && fee_value < removed_fees + ::incrementalRelayFee.GetFee(vsize)) {
        LogPrint(BCLog::MEMPOOL, "BtcPayment: %s not held early: its fee %d does not cover the %d of the claims it would replace\n",
                 txid.ToString(), fee_value, removed_fees);
        a.refused = BtcPayEarlyOutcome::NOT_EARLY;
        return a;
    }
    // The entry as it would be held: a same-txid variant keeps the held one's
    // dependents.
    BtcPayEarly& e = a.entry;
    if (held != g_btcpay_early.end()) {
        e = held->second;
        e.bytes -= BtcPayTxBytes(e.tx) + BTCPAY_PENDING_ENTRY_BYTES;
    } else {
        e.fees.assign(1, 0);
        e.sizes.assign(1, 0);
    }
    e.tx = ptx;
    e.target = target;
    e.held_at = GetTime();
    e.verified = verified;
    e.source = source;
    e.fees[0] = fee_value;
    e.sizes[0] = vsize;
    e.bytes += BtcPayTxBytes(ptx) + BTCPAY_PENDING_ENTRY_BYTES;
    // Planned before anything changes: if it would not stay, nothing it would
    // replace goes either.
    BtcPayEarlyJoin join{txid, verified, e.Rank(), (int64_t)(1 + e.deps.size()), e.bytes, source, a.conflicts};
    if (held != g_btcpay_early.end()) join.leaving.insert(txid);
    std::optional<std::vector<uint256>> evict = BtcPayEarlyPlan(join);
    if (!evict) {
        LogPrint(BCLog::MEMPOOL, "BtcPayment: %s not held early: %s\n", txid.ToString(), verified ?
                 "the set is full of claims ranking higher" : "no room for it in the unchecked share of its source");
        a.refused = verified ? BtcPayEarlyOutcome::NOT_EARLY : BtcPayEarlyOutcome::NO_ROOM;
        return a;
    }
    a.evict = std::move(*evict);
    return a;
}

BtcPayEarlyOutcome BtcPayEarlyOffer(CChainState& cs, const CTransactionRef& ptx, CAmount max_fee_value, int64_t source)
{
    AssertLockHeld(cs_main);
    if (!g_btcpay_early_enabled || !cs.GetMempool()) return BtcPayEarlyOutcome::NOT_EARLY;
    const CBlockIndex* tip = cs.m_chain.Tip();
    if (!tip || !cs.m_params.GetConsensus().BtcPaymentActiveAt(tip->nHeight + 1)) return BtcPayEarlyOutcome::NOT_EARLY;
    const std::optional<std::pair<uint32_t, uint256>> target = BtcPayEarlyTarget(*ptx, tip);
    if (!target) return BtcPayEarlyOutcome::NOT_EARLY;
    const uint256 txid = ptx->GetHash();
    if (max_fee_value > 0 && BtcPayFeeValue(*ptx) > max_fee_value) return BtcPayEarlyOutcome::FEE_TOO_HIGH;
    uint64_t watcher_seed_gen = WITH_LOCK(g_btcpay_early_mutex, return g_btcpay_btc_snapshot_gen);
    std::optional<std::pair<int, uint256>> validated_watcher_tip = MainchainValidatedTip();
    const auto sync_snapshot_for_tip = [&]() EXCLUSIVE_LOCKS_REQUIRED(g_btcpay_early_mutex) {
        // Seed at zero RPC cost from the anchor watcher's validated (height, hash)
        // when crossing activation or starting with a stationary Bitcoin tip,
        // provided no tip-move or snapshot update interleaved since sampling.
        if (g_btcpay_btc_snapshot_count < 0 &&
            g_btcpay_btc_snapshot_gen == watcher_seed_gen &&
            validated_watcher_tip &&
            validated_watcher_tip->first >= 0 && !validated_watcher_tip->second.IsNull()) {
            const int vcount = validated_watcher_tip->first;
            const uint256& vtop = validated_watcher_tip->second;
            const int from = std::max<int>((int)tip->m_anchor_height + 1, vcount - BTCPAY_EARLY_BTC_DEPTH + 1);
            g_btcpay_btc_snapshot.clear();
            if (vcount >= from) g_btcpay_btc_snapshot[(uint32_t)vcount] = vtop;
            bool complete = true;
            for (int h = from; h <= vcount; ++h) {
                if (!g_btcpay_btc_snapshot.count((uint32_t)h)) {
                    complete = false;
                    break;
                }
            }
            g_btcpay_early_no_room.clear();
            g_btcpay_btc_snapshot_count = vcount;
            g_btcpay_btc_snapshot_tip = vtop;
            g_btcpay_btc_snapshot_floor = tip->m_anchor_height;
            g_btcpay_btc_snapshot_complete = complete;
            ++g_btcpay_btc_snapshot_gen;
            return;
        }
        // Reconcile the cached floor if Sequentia connected or rolled back to a
        // different anchor height while Bitcoin's tip remained stationary.
        if (g_btcpay_btc_snapshot_count >= 0 && tip->m_anchor_height != g_btcpay_btc_snapshot_floor) {
            const int from = std::max<int>((int)tip->m_anchor_height + 1,
                                           g_btcpay_btc_snapshot_count - BTCPAY_EARLY_BTC_DEPTH + 1);
            for (auto it = g_btcpay_btc_snapshot.begin(); it != g_btcpay_btc_snapshot.end();) {
                if ((int)it->first < from || (int)it->first > g_btcpay_btc_snapshot_count) {
                    it = g_btcpay_btc_snapshot.erase(it);
                } else {
                    ++it;
                }
            }
            bool complete = true;
            for (int h = from; h <= g_btcpay_btc_snapshot_count; ++h) {
                if (!g_btcpay_btc_snapshot.count((uint32_t)h)) {
                    complete = false;
                    break;
                }
            }
            g_btcpay_btc_snapshot_floor = tip->m_anchor_height;
            g_btcpay_btc_snapshot_complete = complete;
            ++g_btcpay_btc_snapshot_gen;
        }
    };
    // Whether its Bitcoin block is checked, and what admitting it would change:
    // decided again under the lock after the test (the tick may have checked a
    // held variant, or the room may have moved, in between).
    const auto checked_now = [&](bool& verified) EXCLUSIVE_LOCKS_REQUIRED(g_btcpay_early_mutex) {
        sync_snapshot_for_tip();
        const auto s = g_btcpay_btc_snapshot.find(target->first);
        if (s != g_btcpay_btc_snapshot.end() && s->second != target->second) {
            LogPrint(BCLog::MEMPOOL, "BtcPayment: %s not held early: its proof ends at %s, not this node's Bitcoin block at height %u\n",
                     txid.ToString(), target->second.ToString(), target->first);
            return false;
        }
        verified = s != g_btcpay_btc_snapshot.end();
        // Not in the snapshot: held, unchecked, only when it is the block just
        // after the daemon's tip as last read (the daemon has moved since), an
        // unfilled height inside the snapshot window (or within the window
        // before any Bitcoin tip reading has completed), in the unchecked share
        // of its source and for BTCPAY_EARLY_UNVERIFIED_SECONDS at most.
        const bool missing_in_window = !g_btcpay_btc_snapshot_complete && g_btcpay_btc_snapshot_count >= 0 &&
                                       target->first <= (uint32_t)g_btcpay_btc_snapshot_count &&
                                       (int)target->first >= std::max<int>((int)tip->m_anchor_height + 1,
                                                                           g_btcpay_btc_snapshot_count - BTCPAY_EARLY_BTC_DEPTH + 1);
        const bool unseeded_in_window =
            g_btcpay_btc_snapshot_count < 0 &&
            (uint64_t)target->first <= (uint64_t)tip->m_anchor_height + (uint64_t)BTCPAY_EARLY_BTC_DEPTH;
        if (!verified && !missing_in_window && !unseeded_in_window &&
            (g_btcpay_btc_snapshot_count < 0 || target->first != (uint32_t)g_btcpay_btc_snapshot_count + 1)) {
            LogPrint(BCLog::MEMPOOL, "BtcPayment: %s not held early: its proof ends at height %u, which this node's Bitcoin view (to %d) cannot check\n",
                     txid.ToString(), target->first, g_btcpay_btc_snapshot_count);
            return false;
        }
        return true;
    };
    {
        LOCK(g_btcpay_early_mutex);
        bool verified = false;
        if (!checked_now(verified)) return BtcPayEarlyOutcome::NOT_EARLY;
        // Planned before the test: a refusal for room or rank costs no test, and
        // one for room is remembered for this source and this exact transaction.
        BtcPayEarlyAdmission a = BtcPayEarlyPrepare(ptx, *target, verified, source);
        if (a.refused) {
            if (*a.refused == BtcPayEarlyOutcome::NO_ROOM) {
                BtcPayEarlyRememberNoRoom(source, ptx->GetWitnessHash());
                g_btcpay_attach_wake = true; // the daemon may show its block by now
            }
            return *a.refused;
        }
    }
    std::string reason;
    if (!BtcPayEarlyTest(cs, {ptx}, *target, reason)) {
        LogPrint(BCLog::MEMPOOL, "BtcPayment: %s not held early: %s\n", txid.ToString(), reason);
        return BtcPayEarlyOutcome::NOT_EARLY;
    }
    watcher_seed_gen = WITH_LOCK(g_btcpay_early_mutex, return g_btcpay_btc_snapshot_gen);
    validated_watcher_tip = MainchainValidatedTip();
    bool verified = false;
    {
        LOCK(g_btcpay_early_mutex);
        if (!checked_now(verified)) return BtcPayEarlyOutcome::NOT_EARLY;
        BtcPayEarlyAdmission a = BtcPayEarlyPrepare(ptx, *target, verified, source);
        if (a.refused) {
            if (*a.refused == BtcPayEarlyOutcome::NO_ROOM) {
                BtcPayEarlyRememberNoRoom(source, ptx->GetWitnessHash());
                g_btcpay_attach_wake = true; // the daemon may show its block by now
            }
            return *a.refused;
        }
        for (const uint256& c : a.conflicts) BtcPayEarlyRemove(c, "replaced by a claim on the same coin paying more");
        if (a.replaces_variant) {
            BtcPayEarlyRemove(txid, verified && !a.variant_was_verified ? "replaced by a checked proof of the same transaction"
                                                                        : "replaced by a lighter proof of the same transaction");
        }
        BtcPayEarlyEvict(a.evict, verified);
        const double rate = a.entry.Rank();
        a.entry.seq = ++g_btcpay_early_seq;
        BtcPayEarlyIndex(txid, a.entry);
        BtcPayEarlyAccount(a.entry, 1);
        g_btcpay_early.emplace(txid, std::move(a.entry));
        g_btcpay_early_size = g_btcpay_early.size();
        LogPrint(BCLog::MEMPOOL, "BtcPayment: %s held early for Bitcoin block %s at height %u (%s, %.3f per vB; %u held)\n",
                 txid.ToString(), target->second.ToString(), target->first, verified ? "on this node's Bitcoin best chain" :
                 "unchecked, to be checked against this node's Bitcoin daemon", rate, (unsigned)g_btcpay_early.size());
    }
    if (!verified) g_btcpay_attach_wake = true;
    return verified ? BtcPayEarlyOutcome::HELD : BtcPayEarlyOutcome::HELD_UNVERIFIED;
}

//! What following held claim `root` (entry `e`) with `ptx` would change, from
//! the set as it is now and from what `ptx` says of itself, without any check of
//! its inputs or scripts. Called before the test and again, under the same lock
//! as the change, after it.
namespace {
struct BtcPayEarlyFollow {
    std::optional<BtcPayEarlyOutcome> refused;
    std::vector<size_t> kept;      //!< indexes of the held dependents that stay
    BtcPayEarly next;              //!< the entry as it would be held
    std::vector<uint256> evict;
};
} // namespace

static BtcPayEarlyFollow BtcPayEarlyPrepareFollower(const uint256& root, const BtcPayEarly& e, const CTransactionRef& ptx)
    EXCLUSIVE_LOCKS_REQUIRED(g_btcpay_early_mutex)
{
    BtcPayEarlyFollow f;
    const CAmount fee_value = BtcPayFeeValue(*ptx);
    const int64_t vsize = std::max<int64_t>(1, BtcPayTxVsize(*ptx));
    // A held dependent spending one of its coins, or a same-txid variant of
    // it, is replaced with everything depending on it, as the mempool replaces
    // (BIP125 rules 3, 4 and 6): the newcomer pays at least everything removed
    // plus the incremental relay fee for its own size, and at a higher fee rate
    // than each transaction it replaces.
    std::set<COutPoint> spends;
    for (const CTxIn& in : ptx->vin) spends.insert(in.prevout);
    std::set<uint256> gone;
    CAmount removed_fees = 0;
    double removed_best_rate = 0;
    for (size_t i = 0; i < e.deps.size(); ++i) {
        const CTransaction& d = *e.deps[i];
        bool out = d.GetHash() == ptx->GetHash();
        for (const CTxIn& in : d.vin) {
            if (spends.count(in.prevout) || gone.count(in.prevout.hash)) out = true;
        }
        if (out) {
            gone.insert(d.GetHash());
            removed_fees += e.fees[i + 1];
            removed_best_rate = std::max(removed_best_rate, (double)e.fees[i + 1] / (double)std::max<int64_t>(1, e.sizes[i + 1]));
        } else {
            f.kept.push_back(i);
        }
    }
    const int64_t max_count = gArgs.GetIntArg("-limitdescendantcount", DEFAULT_DESCENDANT_LIMIT) - 1;
    const int64_t max_vsize = gArgs.GetIntArg("-limitdescendantsize", DEFAULT_DESCENDANT_SIZE_LIMIT) * 1000;
    int64_t kept_vsize = 0;
    for (size_t i : f.kept) kept_vsize += e.sizes[i + 1];
    if ((int64_t)f.kept.size() >= max_count || kept_vsize + vsize > max_vsize) {
        LogPrint(BCLog::MEMPOOL, "BtcPayment: %s not held to follow early claim %s: past the descendant limits\n",
                 ptx->GetHash().ToString(), root.ToString());
        f.refused = BtcPayEarlyOutcome::NOT_EARLY;
        return f;
    }
    if (!gone.empty() && fee_value < removed_fees + ::incrementalRelayFee.GetFee(vsize)) {
        LogPrint(BCLog::MEMPOOL, "BtcPayment: %s not held to follow early claim %s: its fee does not cover the %d of the dependents it would replace\n",
                 ptx->GetHash().ToString(), root.ToString(), removed_fees);
        f.refused = BtcPayEarlyOutcome::NOT_EARLY;
        return f;
    }
    if (!gone.empty() && (double)fee_value / (double)vsize <= removed_best_rate) {
        LogPrint(BCLog::MEMPOOL, "BtcPayment: %s not held to follow early claim %s: its fee rate is not above that of each dependent it would replace\n",
                 ptx->GetHash().ToString(), root.ToString());
        f.refused = BtcPayEarlyOutcome::NOT_EARLY;
        return f;
    }
    BtcPayEarly& next = f.next;
    next = e;
    next.deps.clear();
    next.fees.assign(1, e.fees[0]);
    next.sizes.assign(1, e.sizes[0]);
    next.bytes = BtcPayTxBytes(e.tx) + BTCPAY_PENDING_ENTRY_BYTES;
    for (size_t i : f.kept) {
        next.deps.push_back(e.deps[i]);
        next.fees.push_back(e.fees[i + 1]);
        next.sizes.push_back(e.sizes[i + 1]);
        next.bytes += BtcPayTxBytes(e.deps[i]) + BTCPAY_PENDING_ENTRY_BYTES;
    }
    next.deps.push_back(ptx);
    next.fees.push_back(fee_value);
    next.sizes.push_back(vsize);
    next.bytes += BtcPayTxBytes(ptx) + BTCPAY_PENDING_ENTRY_BYTES;
    // And the package's rank never falls, so no template that took the claim
    // with its followers collects less: in an empty template the fee rules
    // above, in a full one the rank, decide. A new follower that replaces
    // nothing cannot lower the rank (the claim alone counts).
    if (!gone.empty() && next.Rank() < e.Rank()) {
        LogPrint(BCLog::MEMPOOL, "BtcPayment: %s not held to follow early claim %s: the package would rank %.3f per vB, below its %.3f\n",
                 ptx->GetHash().ToString(), root.ToString(), next.Rank(), e.Rank());
        f.refused = BtcPayEarlyOutcome::NOT_EARLY;
        return f;
    }
    const BtcPayEarlyJoin join{root, e.verified, next.Rank(), (int64_t)(1 + next.deps.size()), next.bytes, e.source, {}};
    std::optional<std::vector<uint256>> evict = BtcPayEarlyPlan(join);
    if (!evict) {
        // The follower goes, not its claim: the entry stays as it is.
        LogPrint(BCLog::MEMPOOL, "BtcPayment: %s not held to follow early claim %s: %s\n", ptx->GetHash().ToString(),
                 root.ToString(), e.verified ? "the set is full of claims ranking higher" :
                 "no room for it in the unchecked share of its claim's source");
        f.refused = e.verified ? BtcPayEarlyOutcome::NOT_EARLY : BtcPayEarlyOutcome::NO_ROOM;
        return f;
    }
    f.evict = std::move(*evict);
    return f;
}

BtcPayEarlyOutcome BtcPayEarlyOfferChild(CChainState& cs, const CTransactionRef& ptx, CAmount max_fee_value,
                                         std::optional<int64_t> offered_by)
{
    AssertLockHeld(cs_main);
    if (!g_btcpay_early_enabled || !cs.GetMempool() || HasBtcPaymentRecords(*ptx)) return BtcPayEarlyOutcome::NOT_EARLY;
    if (max_fee_value > 0 && BtcPayFeeValue(*ptx) > max_fee_value) return BtcPayEarlyOutcome::FEE_TOO_HIGH;
    std::vector<CTransactionRef> package;
    std::vector<CTransactionRef> deps_seen;  // the entry's dependents as checked
    std::pair<uint32_t, uint256> target;
    uint256 root;
    const auto refuse = [&](BtcPayEarlyOutcome o) EXCLUSIVE_LOCKS_REQUIRED(g_btcpay_early_mutex) {
        if (o == BtcPayEarlyOutcome::NO_ROOM) {
            if (offered_by) BtcPayEarlyRememberNoRoom(*offered_by, ptx->GetWitnessHash());
            g_btcpay_attach_wake = true;
        }
        return o;
    };
    {
        LOCK(g_btcpay_early_mutex);
        if (const auto held = g_btcpay_early_by_hash.find(ptx->GetWitnessHash()); held != g_btcpay_early_by_hash.end()) {
            const auto e = g_btcpay_early.find(held->second);
            if (e == g_btcpay_early.end()) return BtcPayEarlyOutcome::NOT_EARLY;
            return e->second.verified ? BtcPayEarlyOutcome::HELD : BtcPayEarlyOutcome::HELD_UNVERIFIED;
        }
        std::optional<uint256> r;
        for (const CTxIn& in : ptx->vin) {
            const auto p = g_btcpay_early_by_hash.find(in.prevout.hash);
            if (p == g_btcpay_early_by_hash.end()) continue;
            if (r && *r != p->second) return BtcPayEarlyOutcome::NOT_EARLY; // spends two held claims
            r = p->second;
        }
        if (!r) return BtcPayEarlyOutcome::NOT_EARLY;
        root = *r;
        const BtcPayEarly& e = g_btcpay_early.at(root);
        // Planned before the test: a refusal costs no test.
        const BtcPayEarlyFollow f = BtcPayEarlyPrepareFollower(root, e, ptx);
        if (f.refused) return refuse(*f.refused);
        package.push_back(e.tx);
        for (size_t i : f.kept) package.push_back(e.deps[i]);
        target = e.target;
        deps_seen = e.deps;
    }
    package.push_back(ptx);
    std::string reason;
    if (!BtcPayEarlyTest(cs, package, target, reason)) {
        LogPrint(BCLog::MEMPOOL, "BtcPayment: %s not held to follow early claim %s: %s\n", ptx->GetHash().ToString(),
                 root.ToString(), reason);
        return BtcPayEarlyOutcome::NOT_EARLY;
    }
    bool verified;
    {
        LOCK(g_btcpay_early_mutex);
        auto it = g_btcpay_early.find(root);
        // The entry must be as the checks above saw it.
        if (it == g_btcpay_early.end() || it->second.tx != package.front() || it->second.deps != deps_seen) {
            return BtcPayEarlyOutcome::NOT_EARLY;
        }
        BtcPayEarlyFollow f = BtcPayEarlyPrepareFollower(root, it->second, ptx);
        if (f.refused) return refuse(*f.refused);
        BtcPayEarlyEvict(f.evict, it->second.verified);
        it = g_btcpay_early.find(root); // eviction never takes the entry itself, but erases others
        BtcPayEarlyAccount(it->second, -1);
        const std::set<size_t> keep_set(f.kept.begin(), f.kept.end());
        for (size_t i = 0; i < it->second.deps.size(); ++i) {
            if (keep_set.count(i)) continue;
            g_btcpay_early_by_hash.erase(it->second.deps[i]->GetHash());
            g_btcpay_early_by_hash.erase(it->second.deps[i]->GetWitnessHash());
            LogPrint(BCLog::MEMPOOL, "BtcPayment: dependent %s of early claim %s replaced by %s\n",
                     it->second.deps[i]->GetHash().ToString(), root.ToString(), ptx->GetHash().ToString());
        }
        it->second = std::move(f.next);
        BtcPayEarlyAccount(it->second, 1);
        g_btcpay_early_by_hash[ptx->GetHash()] = root;
        g_btcpay_early_by_hash[ptx->GetWitnessHash()] = root;
        verified = it->second.verified;
        const BtcPayEarly& e2 = it->second;
        LogPrint(BCLog::MEMPOOL, "BtcPayment: %s held early to follow %s (%u dependent(s), %.3f per vB at best)\n",
                 ptx->GetHash().ToString(), root.ToString(), (unsigned)e2.deps.size(), e2.Rank());
    }
    return verified ? BtcPayEarlyOutcome::HELD : BtcPayEarlyOutcome::HELD_UNVERIFIED;
}

CTransactionRef BtcPayEarlyGet(const uint256& hash, CAmount* fee_value, int64_t* vsize, bool unchecked_too)
{
    if (g_btcpay_early_size.load() == 0) return nullptr;
    LOCK(g_btcpay_early_mutex);
    const auto held = g_btcpay_early_by_hash.find(hash);
    if (held == g_btcpay_early_by_hash.end()) return nullptr;
    const auto e = g_btcpay_early.find(held->second);
    if (e == g_btcpay_early.end() || (!e->second.verified && !unchecked_too)) return nullptr;
    CTransactionRef found;
    if (e->second.tx->GetHash() == hash || e->second.tx->GetWitnessHash() == hash) {
        found = e->second.tx;
    } else {
        for (const CTransactionRef& d : e->second.deps) {
            if (d->GetHash() == hash || d->GetWitnessHash() == hash) found = d;
        }
    }
    if (!found) return nullptr;
    // Announced by its entry's rank: a child pays for its claim.
    if (fee_value) *fee_value = (CAmount)(e->second.Rank() * (double)std::max<int64_t>(1, BtcPayTxVsize(*found)));
    if (vsize) *vsize = BtcPayTxVsize(*found);
    return found;
}

std::vector<std::pair<uint256, CTransactionRef>> BtcPayEarlyAll()
{
    std::vector<std::pair<uint256, CTransactionRef>> out;
    if (g_btcpay_early_size.load() == 0) return out;
    LOCK(g_btcpay_early_mutex);
    for (const auto& [txid, e] : g_btcpay_early) {
        out.emplace_back(e.tx->GetWitnessHash(), e.tx);
        for (const CTransactionRef& d : e.deps) out.emplace_back(d->GetWitnessHash(), d);
    }
    return out;
}

bool BtcPayEarlyHave(const uint256& hash)
{
    if (g_btcpay_early_size.load() == 0) return false;
    LOCK(g_btcpay_early_mutex);
    return g_btcpay_early_by_hash.count(hash) > 0;
}

std::vector<BtcPayEarlyCandidate> BtcPayEarlyCandidates(uint32_t anchor_height, const uint256& anchor_hash)
{
    std::vector<BtcPayEarlyCandidate> out;
    if (g_btcpay_early_size.load() == 0) return out;
    LOCK(g_btcpay_early_mutex);
    for (const auto& [txid, e] : g_btcpay_early) {
        if (e.target.first != anchor_height || e.target.second != anchor_hash) continue;
        BtcPayEarlyCandidate c;
        c.txs.push_back(e.tx);
        c.txs.insert(c.txs.end(), e.deps.begin(), e.deps.end());
        c.fees = e.fees;
        c.sizes = e.sizes;
        out.push_back(std::move(c));
    }
    return out;
}

std::vector<BtcPayEarlyInfo> BtcPayEarlyEntries()
{
    std::vector<BtcPayEarlyInfo> out;
    LOCK(g_btcpay_early_mutex);
    for (const auto& [txid, e] : g_btcpay_early) {
        BtcPayEarlyInfo i;
        i.txid = txid;
        i.wtxid = e.tx->GetWitnessHash();
        i.target_height = e.target.first;
        i.target_hash = e.target.second;
        i.verified = e.verified;
        i.source = e.source;
        i.held_at = e.held_at;
        for (const CTransactionRef& d : e.deps) i.deps.push_back(d->GetHash());
        i.fee_value = e.FeeValue();
        i.vsize = e.Vsize();
        i.rank = e.Rank();
        out.push_back(std::move(i));
    }
    return out;
}

BtcPayEarlyUse BtcPayEarlyUsage()
{
    LOCK(g_btcpay_early_mutex);
    BtcPayEarlyUse u;
    u.count = g_btcpay_early_count;
    u.bytes = g_btcpay_early_bytes;
    u.unchecked_count = g_btcpay_early_unchecked_count;
    u.unchecked_bytes = g_btcpay_early_unchecked_bytes;
    const auto [c, b] = BtcPayEarlyCaps();
    u.max_count = c;
    u.max_bytes = b;
    const auto [uc, ub] = BtcPayEarlyUncheckedCaps();
    u.max_unchecked_count = uc;
    u.max_unchecked_bytes = ub;
    u.bitcoin_view = g_btcpay_btc_snapshot_count;
    return u;
}

//! One pass over the early set, on the re-attach thread: the Bitcoin snapshot
//! read again, then each entry verified, trimmed, dropped, or (once the tip's
//! anchor reaches its target) put through the mempool.
static void BtcPayEarlyTick(ChainstateManager& chainman)
{
    g_btcpay_early_enabled = true;
    CChainState& cs = chainman.ActiveChainstate();
    if (!cs.GetMempool()) return;
    {
        LOCK(cs_main);
        const CBlockIndex* tip = cs.m_chain.Tip();
        if (!tip || !cs.m_params.GetConsensus().BtcPaymentActiveAt(tip->nHeight + 1)) {
            // Nothing waits while the rule does not bind the next block.
            LOCK(g_btcpay_early_mutex);
            while (!g_btcpay_early.empty()) BtcPayEarlyRemove(g_btcpay_early.begin()->first, "the rule is not active");
            g_btcpay_btc_snapshot.clear();
            g_btcpay_btc_snapshot_count = -1;
            g_btcpay_btc_snapshot_tip.SetNull();
            g_btcpay_btc_snapshot_complete = false;
            g_btcpay_last_watcher_count = -1;
            g_btcpay_last_watcher_tip.SetNull();
            ++g_btcpay_btc_snapshot_gen;
            return;
        }
    }
    // Skip Bitcoin RPC polling while no early claims are waiting; the anchor
    // watcher keeps the tip snapshot current on tip moves at zero extra RPC cost.
    if (g_btcpay_early_size.load() == 0) return;
    // The Bitcoin snapshot, read again when the daemon's tip moved. Never under
    // the chain lock.
    BtcPayEarlyReadBitcoin(chainman);
    struct Item {
        uint256 txid;
        std::pair<uint32_t, uint256> target;
        int64_t held_at;
        CTransactionRef tx;
        std::vector<CTransactionRef> deps;
    };
    std::vector<Item> items;
    {
        LOCK(g_btcpay_early_mutex);
        for (const auto& [txid, e] : g_btcpay_early) items.push_back({txid, e.target, e.held_at, e.tx, e.deps});
    }
    const int64_t now = GetTime();
    std::vector<CTransactionRef> relay;
    for (const Item& it : items) {
        std::vector<CTransactionRef> accepted;
        const char* drop = nullptr;
        std::optional<size_t> cut;       // the first dependent whose coins are gone
        bool to_reattacher = false;
        {
            LOCK(cs_main);
            const CBlockIndex* tip = cs.m_chain.Tip();
            CCoinsViewCache& coins = cs.CoinsTip();
            bool gone = false;
            for (const CTxIn& in : it.tx->vin) {
                if (!in.m_is_pegin && !coins.HaveCoin(in.prevout)) gone = true;
            }
            // Each dependent spends confirmed coins or the outputs of the claim
            // and the dependents before it; the first that does not is cut,
            // with all after it.
            std::set<uint256> made{it.txid};
            for (size_t i = 0; i < it.deps.size() && !gone && !cut; ++i) {
                for (const CTxIn& in : it.deps[i]->vin) {
                    if (in.m_is_pegin || (!made.count(in.prevout.hash) && !coins.HaveCoin(in.prevout))) cut = i;
                }
                made.insert(it.deps[i]->GetHash());
            }
            if (gone) {
                drop = "a coin it spends is spent or missing on the active chain";
            } else if (it.target.first <= tip->m_anchor_height) {
                // The tip's anchor reached its target: through the mempool in the
                // ordinary way, then its dependents, parents first.
                const MempoolAcceptResult r = AcceptToMemoryPool(cs, it.tx, GetTime(), /*bypass_limits=*/false, /*test_accept=*/false);
                const size_t ndeps = cut ? *cut : it.deps.size();
                if (r.m_result_type == MempoolAcceptResult::ResultType::VALID) {
                    accepted.push_back(it.tx);
                    for (size_t i = 0; i < ndeps; ++i) {
                        const MempoolAcceptResult rd = AcceptToMemoryPool(cs, it.deps[i], GetTime(), false, false);
                        if (rd.m_result_type == MempoolAcceptResult::ResultType::VALID) accepted.push_back(it.deps[i]);
                    }
                    LogPrintf("BtcPayment: early claim %s entered the mempool with %u of %u dependent(s): the tip's anchor reached its target\n",
                              it.txid.ToString(), (unsigned)accepted.size() - 1, (unsigned)it.deps.size());
                    drop = "it is in the mempool";
                } else if (r.m_state.GetRejectReason() == "btcpay-not-in-anchor-chain") {
                    // The chain anchored past its target without recording it:
                    // the re-attacher links a fresh proof to an anchor the chain
                    // did record (6.3), with its dependents to follow.
                    LogPrint(BCLog::MEMPOOL, "BtcPayment: early claim %s: the chain's anchor passed height %u without recording its target; handed to the re-attacher\n",
                             it.txid.ToString(), it.target.first);
                    to_reattacher = true;
                    BtcPaymentNotePending(it.tx);
                    if (BtcPaymentIsWaiting(it.txid)) {
                        for (size_t i = 0; i < ndeps; ++i) BtcPaymentNoteDependent(it.txid, it.deps[i]);
                    }
                    drop = "the chain's anchor passed its target; handed to the re-attacher";
                } else {
                    LogPrint(BCLog::MEMPOOL, "BtcPayment: early claim %s refused by the mempool once the tip's anchor reached height %u: %s\n",
                             it.txid.ToString(), it.target.first, r.m_state.ToString());
                    drop = "the mempool refused it once the tip's anchor reached its target";
                }
            } else if (now - it.held_at > BtcPayEarlyExpiry()) {
                drop = "expired";
            }
        }
        if (to_reattacher) g_btcpay_attach_wake = true;
        LOCK(g_btcpay_early_mutex);
        auto e = g_btcpay_early.find(it.txid);
        if (e == g_btcpay_early.end() || e->second.tx != it.tx) continue;
        bool newly_verified = false;
        if (!drop) {
            const auto s = g_btcpay_btc_snapshot.find(it.target.first);
            if (s != g_btcpay_btc_snapshot.end() && s->second != it.target.second) {
                drop = "its Bitcoin block left this node's Bitcoin best chain";
            } else if (s == g_btcpay_btc_snapshot.end() && !e->second.verified &&
                       now - it.held_at > BTCPAY_EARLY_UNVERIFIED_SECONDS) {
                drop = "its Bitcoin block was not found on this node's Bitcoin best chain in time";
            } else if (s != g_btcpay_btc_snapshot.end() && !e->second.verified) {
                // Checked: it moves into the checked entries' bound, where it
                // competes by its rank, as planned before anything changes.
                const BtcPayEarlyJoin join{it.txid, true, e->second.Rank(), (int64_t)(1 + e->second.deps.size()),
                                           e->second.bytes, e->second.source, {}};
                const std::optional<std::vector<uint256>> evict = BtcPayEarlyPlan(join);
                if (!evict) {
                    drop = "checked, and the set is full of claims ranking higher";
                } else {
                    BtcPayEarlyEvict(*evict, true);
                    e = g_btcpay_early.find(it.txid); // eviction erases other entries, never this one
                    BtcPayEarlyAccount(e->second, -1);
                    e->second.verified = true;
                    BtcPayEarlyAccount(e->second, 1);
                    LogPrint(BCLog::MEMPOOL, "BtcPayment: early claim %s checked against this node's Bitcoin best chain\n",
                             it.txid.ToString());
                    newly_verified = true;
                }
            }
        }
        if (drop) {
            BtcPayEarlyRemove(it.txid, drop);
        } else if (cut) {
            // Looked up again: nothing above may have kept `e` valid.
            e = g_btcpay_early.find(it.txid);
            if (e != g_btcpay_early.end() && e->second.deps.size() > *cut && e->second.deps[*cut] == it.deps[*cut]) {
                BtcPayEarlyTruncate(it.txid, *cut, "a coin it spends is spent or missing on the active chain");
            }
        }
        relay.insert(relay.end(), accepted.begin(), accepted.end());
        if (newly_verified) {
            e = g_btcpay_early.find(it.txid);
            if (e != g_btcpay_early.end()) {
                relay.push_back(e->second.tx);
                relay.insert(relay.end(), e->second.deps.begin(), e->second.deps.end());
            }
        }
    }
    BtcPayRelay(relay);
}

bool BtcPayTxValidForNewBlock(const CTransaction& tx, const CCoinsViewCache& view, const CBlockIndex* prev,
                              uint32_t anchor_height, const uint256& anchor_hash, std::string& reason)
{
    if (prev == nullptr || anchor_height < prev->m_anchor_height ||
        (anchor_height == prev->m_anchor_height && anchor_hash != prev->m_anchor_hash)) {
        reason = "bad-btcpay-not-in-anchor-chain";
        return false;
    }
    CBlockIndex next;
    next.pprev = const_cast<CBlockIndex*>(prev);
    next.nHeight = prev->nHeight + 1;
    next.m_anchor_height = anchor_height;
    next.m_anchor_hash = anchor_hash;
    next.BuildSkip();
    return CheckTxBtcPaymentRecords(tx, view, &next, /*in_block=*/true, anchor_height, anchor_hash,
                                    nullptr, reason) == BtcPayVerdict::OK;
}

CAmount GetBlockSubsidy(int nHeight, const Consensus::Params& consensusParams)
{
    int halvings = nHeight / consensusParams.nSubsidyHalvingInterval;
    // Force block reward to zero when right shift is undefined.
    if (halvings >= 64)
        return 0;

    CAmount nSubsidy = consensusParams.genesis_subsidy;
    // Subsidy is cut in half every 210,000 blocks which will occur approximately every 4 years.
    nSubsidy >>= halvings;
    return nSubsidy;
}

CoinsViews::CoinsViews(
    std::string ldb_name,
    size_t cache_size_bytes,
    bool in_memory,
    bool should_wipe) : m_dbview(
                            gArgs.GetDataDirNet() / ldb_name, cache_size_bytes, in_memory, should_wipe),
                        m_catcherview(&m_dbview) {}

void CoinsViews::InitCache()
{
    AssertLockHeld(::cs_main);
    m_cacheview = std::make_unique<CCoinsViewCache>(&m_catcherview);
}

CChainState::CChainState(
    CTxMemPool* mempool,
    BlockManager& blockman,
    ChainstateManager& chainman,
    std::optional<uint256> from_snapshot_blockhash)
    : m_mempool(mempool),
      m_blockman(blockman),
      m_params(::Params()),
      m_chainman(chainman),
      m_from_snapshot_blockhash(from_snapshot_blockhash) {}

void CChainState::InitCoinsDB(
    size_t cache_size_bytes,
    bool in_memory,
    bool should_wipe,
    std::string leveldb_name)
{
    if (m_from_snapshot_blockhash) {
        leveldb_name += "_" + m_from_snapshot_blockhash->ToString();
    }

    m_coins_views = std::make_unique<CoinsViews>(
        leveldb_name, cache_size_bytes, in_memory, should_wipe);
}

void CChainState::InitCoinsCache(size_t cache_size_bytes)
{
    AssertLockHeld(::cs_main);
    assert(m_coins_views != nullptr);
    m_coinstip_cache_size_bytes = cache_size_bytes;
    m_coins_views->InitCache();
}

// Note that though this is marked const, we may end up modifying `m_cached_finished_ibd`, which
// is a performance-related implementation detail. This function must be marked
// `const` so that `CValidationInterface` clients (which are given a `const CChainState*`)
// can call it.
//
bool CChainState::IsInitialBlockDownload() const
{
    // Optimization: pre-test latch before taking the lock.
    if (m_cached_finished_ibd.load(std::memory_order_relaxed))
        return false;

    LOCK(cs_main);
    if (m_cached_finished_ibd.load(std::memory_order_relaxed))
        return false;
    if (fImporting || fReindex)
        return true;
    if (m_chain.Tip() == nullptr)
        return true;
    if (m_chain.Tip()->nChainWork < nMinimumChainWork)
        return true;
    if (m_chain.Tip()->GetBlockTime() < (GetTime() - nMaxTipAge))
        return true;
    LogPrintf("Leaving InitialBlockDownload (latching to false)\n");
    m_cached_finished_ibd.store(true, std::memory_order_relaxed);
    return false;
}

static void AlertNotify(const std::string& strMessage)
{
    uiInterface.NotifyAlertChanged();
#if HAVE_SYSTEM
    std::string strCmd = gArgs.GetArg("-alertnotify", "");
    if (strCmd.empty()) return;

    // Alert text should be plain ascii coming from a trusted source, but to
    // be safe we first strip anything not in safeChars, then add single quotes around
    // the whole string before passing it to the shell:
    std::string singleQuote("'");
    std::string safeStatus = SanitizeString(strMessage);
    safeStatus = singleQuote+safeStatus+singleQuote;
    boost::replace_all(strCmd, "%s", safeStatus);

    std::thread t(runCommand, strCmd);
    t.detach(); // thread runs free
#endif
}

void CChainState::CheckForkWarningConditions()
{
    AssertLockHeld(cs_main);

    // Before we get past initial download, we cannot reliably alert about forks
    // (we assume we don't get stuck on a fork before finishing our initial sync)
    if (IsInitialBlockDownload()) {
        return;
    }

    if (m_chainman.m_best_invalid && m_chainman.m_best_invalid->nChainWork > m_chain.Tip()->nChainWork + (GetBlockProof(*m_chain.Tip()) * 6)) {
        LogPrintf("%s: Warning: Found invalid chain at least ~6 blocks longer than our best chain.\nChain state database corruption likely.\n", __func__);
        SetfLargeWorkInvalidChainFound(true);
    } else {
        SetfLargeWorkInvalidChainFound(false);
    }
}

// Called both upon regular invalid block discovery *and* InvalidateBlock
void CChainState::InvalidChainFound(CBlockIndex* pindexNew)
{
    AssertLockHeld(cs_main);
    if (!m_chainman.m_best_invalid || pindexNew->nChainWork > m_chainman.m_best_invalid->nChainWork) {
        m_chainman.m_best_invalid = pindexNew;
    }
    if (pindexBestHeader != nullptr && pindexBestHeader->GetAncestor(pindexNew->nHeight) == pindexNew) {
        pindexBestHeader = m_chain.Tip();
    }

    LogPrintf("%s: invalid block=%s  height=%d  date=%s\n", __func__,
      pindexNew->GetBlockHash().ToString(), pindexNew->nHeight,
      FormatISO8601DateTime(pindexNew->GetBlockTime()));
    CBlockIndex *tip = m_chain.Tip();
    assert (tip);
    LogPrintf("%s:  current best=%s  height=%d  date=%s\n", __func__,
      tip->GetBlockHash().ToString(), m_chain.Height(),
      FormatISO8601DateTime(tip->GetBlockTime()));
    CheckForkWarningConditions();
}

// Same as InvalidChainFound, above, except not called directly from InvalidateBlock,
// which does its own setBlockIndexCandidates management.
void CChainState::InvalidBlockFound(CBlockIndex* pindex, const BlockValidationState& state)
{
    AssertLockHeld(cs_main);
    // NOTE (SEQUENTIA): do NOT add a "soft"/retriable exclusion here. Marking the
    // block failed is also what guarantees TERMINATION of the ActivateBestChain
    // retry loop: FindMostWorkChain only drops candidates carrying
    // BLOCK_FAILED_MASK (or missing data), so an unmarked candidate is returned
    // again on the very next iteration and ConnectTip is retried immediately, in a
    // hot loop. Transient, parent-chain-dependent rejections are therefore handled
    // in ConnectTip via the fStall mechanism (which breaks out of both activation
    // loops) BEFORE this function is ever reached.
    if (state.GetResult() != BlockValidationResult::BLOCK_MUTATED) {
        ResetFinalityBranches();
        pindex->nStatus |= BLOCK_FAILED_VALID;
        m_chainman.m_failed_blocks.insert(pindex);
        m_blockman.m_dirty_blockindex.insert(pindex);
        setBlockIndexCandidates.erase(pindex);
        InvalidChainFound(pindex);
    }
}

void CChainState::DiscardBlockData(CBlockIndex* pindex)
{
    AssertLockHeld(cs_main);
    DiscardBlocksData({pindex});
}

void CChainState::DiscardBlocksData(const std::vector<CBlockIndex*>& blocks)
{
    AssertLockHeld(cs_main);
    if (blocks.empty()) return;
    ResetFinalityBranches();

    std::set<const CBlockIndex*> discarded;
    int min_height = std::numeric_limits<int>::max();
    for (CBlockIndex* pindex : blocks) {
        if (!pindex || !(pindex->nStatus & BLOCK_HAVE_DATA)) continue;
        assert(pindex->pprev && !m_chain.Contains(pindex));
        if (!discarded.insert(pindex).second) continue;
        min_height = std::min(min_height, pindex->nHeight);

        // Return the block to the state of a header whose body never arrived, so
        // every invariant CheckBlockIndex holds for such a header holds again. The
        // bytes stay in the block file, unreferenced, as after a reorg.
        setBlockIndexCandidates.erase(pindex);
        auto range = m_blockman.m_blocks_unlinked.equal_range(pindex->pprev);
        for (auto it = range.first; it != range.second;) {
            it = it->second == pindex ? m_blockman.m_blocks_unlinked.erase(it) : std::next(it);
        }
        pindex->nStatus &= ~(BLOCK_HAVE_DATA | BLOCK_HAVE_UNDO | BLOCK_OPT_WITNESS |
                             BLOCK_POS_CERT_DECIDED | BLOCK_POS_CERTIFIED | BLOCK_POS_ADOPTED);
        pindex->nStatus = (pindex->nStatus & ~BLOCK_VALID_MASK) | BLOCK_VALID_TREE;
        pindex->nTx = 0;
        pindex->nChainTx = 0;
        if (pindex->nSequenceId > 0) pindex->nSequenceId = 0;
        pindex->nFile = 0;
        pindex->nDataPos = 0;
        pindex->nUndoPos = 0;
        // The fork-choice keys were measured on the discarded certificate; the
        // next body measures them again (SetPosForkChoiceKeys). Until then the
        // block names nobody, like any header.
        pindex->m_pos_countersigs = 0;
        pindex->m_pos_vrf_score = std::numeric_limits<uint64_t>::max();
        PosSetCertified(m_chainman, pindex, false);
        m_blockman.m_dirty_blockindex.insert(pindex);
        m_chainman.PosNoteBlockDiscarded(pindex);
        GetMainSignals().PosBlockDataDiscarded(pindex->GetBlockHash());
    }
    if (discarded.empty()) return;

    // Descendants we still hold bodies for wait for the missing ancestor in one
    // single pass over the block index, out of the candidate sets and unlinked.
    for (const auto& [hash, entry] : m_blockman.m_block_index) {
        if (entry->nHeight <= min_height || discarded.count(entry)) continue;
        bool descends_from_discarded = false;
        for (const CBlockIndex* anc = entry->pprev; anc && anc->nHeight >= min_height && !m_chain.Contains(anc); anc = anc->pprev) {
            if (discarded.count(anc)) {
                descends_from_discarded = true;
                break;
            }
        }
        if (!descends_from_discarded) continue;
        setBlockIndexCandidates.erase(entry);
        entry->nChainTx = 0;
        if (entry->nSequenceId > 0) entry->nSequenceId = 0;
        if (!(entry->nStatus & BLOCK_HAVE_DATA)) continue;
        bool linked = false;
        auto siblings = m_blockman.m_blocks_unlinked.equal_range(entry->pprev);
        for (auto it = siblings.first; it != siblings.second; ++it) linked |= it->second == entry;
        if (!linked) m_blockman.m_blocks_unlinked.emplace(entry->pprev, entry);
    }
}

void UpdateCoins(const CTransaction& tx, CCoinsViewCache& inputs, CTxUndo &txundo, int nHeight)
{
    // mark inputs spent
    if (!tx.IsCoinBase()) {
        txundo.vprevout.reserve(tx.vin.size());
        for (size_t i = 0; i < tx.vin.size(); i++) {
            const CTxIn& txin = tx.vin[i];
            if (txin.m_is_pegin) {
                const CTxInWitness& txinwit = tx.witness.vtxinwit[i];
                std::pair<uint256, COutPoint> outpoint = std::make_pair(uint256(txinwit.m_pegin_witness.stack[2]), txin.prevout);
                inputs.SetPeginSpent(outpoint, true);
                // Dummy undo
                txundo.vprevout.emplace_back();
            } else {
                txundo.vprevout.emplace_back();
                bool is_spent = inputs.SpendCoin(txin.prevout, &txundo.vprevout.back());
                assert(is_spent);
            }
        }
    }
    // add outputs
    AddCoins(inputs, tx, nHeight);
}

bool CScriptCheck::operator()() {
    const CScript &scriptSig = ptxTo->vin[nIn].scriptSig;
    const CScriptWitness *witness = ptxTo->witness.vtxinwit.size() > nIn ? &ptxTo->witness.vtxinwit[nIn].scriptWitness : NULL;
    return VerifyScript(scriptSig, m_tx_out.scriptPubKey, witness, nFlags, CachingTransactionSignatureChecker(ptxTo, nIn, m_tx_out.nValue, cacheStore, *txdata), &error);
}

static CuckooCache::cache<uint256, SignatureCacheHasher> g_scriptExecutionCache;
static CSHA256 g_scriptExecutionCacheHasher;

void InitScriptExecutionCache() {
    // Setup the salted hasher
    uint256 nonce = GetRandHash();
    // We want the nonce to be 64 bytes long to force the hasher to process
    // this chunk, which makes later hash computations more efficient. We
    // just write our 32-byte entropy twice to fill the 64 bytes.
    g_scriptExecutionCacheHasher.Write(nonce.begin(), 32);
    g_scriptExecutionCacheHasher.Write(nonce.begin(), 32);
    // nMaxCacheSize is unsigned. If -maxsigcachesize is set to zero,
    // setup_bytes creates the minimum possible cache (2 elements).
    size_t nMaxCacheSize = std::min(std::max((int64_t)0, gArgs.GetIntArg("-maxsigcachesize", DEFAULT_MAX_SIG_CACHE_SIZE) / 4), MAX_MAX_SIG_CACHE_SIZE) * ((size_t) 1 << 20);
    size_t nElems = g_scriptExecutionCache.setup_bytes(nMaxCacheSize);
    LogPrintf("Using %zu MiB out of %zu/4 requested for script execution cache, able to store %zu elements\n",
            (nElems*sizeof(uint256)) >>20, (nMaxCacheSize*2)>>20, nElems);
}

/**
 * Check whether all of this transaction's input scripts succeed.
 *
 * This involves ECDSA signature checks so can be computationally intensive. This function should
 * only be called after the cheap sanity checks in CheckTxInputs passed.
 *
 * If pvChecks is not nullptr, script checks are pushed onto it instead of being performed inline. Any
 * script checks which are not necessary (eg due to script execution cache hits) are, obviously,
 * not pushed onto pvChecks/run.
 *
 * Setting cacheSigStore/cacheFullScriptStore to false will remove elements from the corresponding cache
 * which are matched. This is useful for checking blocks where we will likely never need the cache
 * entry again.
 *
 * Note that we may set state.reason to NOT_STANDARD for extra soft-fork flags in flags, block-checking
 * callers should probably reset it to CONSENSUS in such cases.
 *
 * Non-static (and re-declared) in src/test/txvalidationcache_tests.cpp
 */
bool CheckInputScripts(const CTransaction& tx, TxValidationState& state,
                       const CCoinsViewCache& inputs, unsigned int flags, bool cacheSigStore,
                       bool cacheFullScriptStore, PrecomputedTransactionData& txdata,
                       std::vector<CCheck*>* pvChecks)
{
    if (tx.IsCoinBase()) return true;

    if (pvChecks) {
        pvChecks->reserve(tx.vin.size());
    }

    // First check if script executions have been cached with the same
    // flags. Note that this assumes that the inputs provided are
    // correct (ie that the transaction hash which is in tx's prevouts
    // properly commits to the scriptPubKey in the inputs view of that
    // transaction).
    uint256 hashCacheEntry;
    CSHA256 hasher = g_scriptExecutionCacheHasher;
    hasher.Write(tx.GetWitnessHash().begin(), 32).Write((unsigned char*)&flags, sizeof(flags)).Finalize(hashCacheEntry.begin());
    AssertLockHeld(cs_main); //TODO: Remove this requirement by making CuckooCache not require external locks
    if (g_scriptExecutionCache.contains(hashCacheEntry, !cacheFullScriptStore)) {
        return true;
    }

    if (!txdata.m_spent_outputs_ready) {
        std::vector<CTxOut> spent_outputs;
        spent_outputs.reserve(tx.vin.size());

        for (unsigned int i = 0; i < tx.vin.size(); i++) {
            const COutPoint& prevout = tx.vin[i].prevout;
            // ELEMENTS:
            // If input is peg-in, create "coin" to evaluate against
            Coin pegin_coin;
            if (tx.vin[i].m_is_pegin) {
                // Height of "output" in script evaluation will be 0
                pegin_coin = Coin(GetPeginOutputFromWitness(tx.witness.vtxinwit[i].m_pegin_witness), 0, false);
            }
            const Coin& coin = tx.vin[i].m_is_pegin ? pegin_coin : inputs.AccessCoin(prevout);
            // end ELEMENTS
            assert(!coin.IsSpent());
            spent_outputs.emplace_back(coin.out);
        }
        txdata.Init(tx, std::move(spent_outputs));
    }
    assert(txdata.m_spent_outputs.size() == tx.vin.size());

    for (unsigned int i = 0; i < tx.vin.size(); i++) {
        // We very carefully only pass in things to CScriptCheck which
        // are clearly committed to by tx' witness hash. This provides
        // a sanity check that our caching is not introducing consensus
        // failures through additional data in, eg, the coins being
        // spent being checked as a part of CScriptCheck.

        // SEQUENTIA: a stake record is spent under its own rules from the
        // second generation (SCRIPT_SEQ_RECORD_INPUT).
        unsigned int input_flags = flags;
        if ((flags & SCRIPT_VERIFY_SEQ_RECORDS_V2) && g_con_pos &&
            IsSignedPosRecordScript(txdata.m_spent_outputs[i].scriptPubKey)) {
            input_flags |= SCRIPT_SEQ_RECORD_INPUT;
        }

        // Verify signature
        CCheck* check = new CScriptCheck(txdata.m_spent_outputs[i], tx, i, input_flags, cacheSigStore, &txdata);
        ScriptError serror = QueueCheck(pvChecks, check);
        if (serror != SCRIPT_ERR_OK) {
            // Tx failures never trigger disconnections/bans.
            // This is so that network splits aren't triggered
            // either due to non-consensus relay policies (such as
            // non-standard DER encodings or non-null dummy
            // arguments) or due to new consensus rules introduced in
            // soft forks.
            //
            // SEQUENTIA: the label says which rules failed. The mempool's
            // flags carry policy-only flags, so its refusal is policy; a
            // block's flags carry none (BLOCK_SCRIPT_VERIFY_FLAGS_ALL), so its
            // refusal is consensus.
            if (flags & STANDARD_NOT_MANDATORY_VERIFY_FLAGS) {
                return state.Invalid(TxValidationResult::TX_NOT_STANDARD, strprintf("mempool-script-verify-flag-failed (%s)", ScriptErrorString(serror)));
            } else {
            // MANDATORY flag failures correspond to
            // TxValidationResult::TX_CONSENSUS. Because CONSENSUS
            // failures are the most serious case of validation
            // failures, we may need to consider using
            // RECENT_CONSENSUS_CHANGE for any script failure that
            // could be due to non-upgraded nodes which we may want to
            // support, to avoid splitting the network (but this
            // depends on the details of how net_processing handles
            // such errors).
                return state.Invalid(TxValidationResult::TX_CONSENSUS, strprintf("mandatory-script-verify-flag-failed (%s)", ScriptErrorString(serror)));
            }
        }
    }

    if (cacheFullScriptStore && !pvChecks) {
        // We executed all of the provided scripts, and were told to
        // cache the result. Do so now.
        g_scriptExecutionCache.insert(hashCacheEntry);
    }

    return true;
}

bool AbortNode(BlockValidationState& state, const std::string& strMessage, const bilingual_str& userMessage)
{
    AbortNode(strMessage, userMessage);
    return state.Error(strMessage);
}

// SEQUENTIA: the one-time UTXO-set rewrite (Consensus::UtxoRecovery). Read the
// comment on that struct in consensus/params.h, and the one on
// CTestNetParams::consensus.utxo_recovery in chainparams.cpp, before touching
// any of this. The short version: a watchdog destroyed the keys to two testnet
// treasury outputs, so at one agreed height every node removes those two
// outpoints from its UTXO set and adds two replacements. It is not a mechanism
// to reuse.
//
// The three functions below are the whole implementation, and they are written
// so that connect and disconnect are exact inverses:
//
//  - BuildUtxoRecoveryTransaction() turns the table into a synthetic
//    transaction. Nothing ever relays or stores it; it exists so the created
//    coins have outpoints that are a pure function of the table (its txid is its
//    own hash), auditable by anyone who can read chainparams.cpp, and beyond
//    anybody's power to collide with a real transaction.
//  - ApplyUtxoRecovery() runs from ConnectBlock, after that block's
//    transactions, and records the coins it removed into an extra CTxUndo
//    appended to the block's undo data. Recording rather than hardcoding matters:
//    one of the retired outputs is CONFIDENTIAL, so its exact bytes are not
//    knowable from the source, and only the undo record can restore it verbatim.
//  - UndoUtxoRecovery() runs from DisconnectBlock, before that block's
//    transactions are undone, reversing the order in which the two were applied.
//
// Exactly-once follows from where it sits rather than from any flag: it is part
// of connecting one block, inside the same CCoinsViewCache the block's
// transactions use, so it commits or rolls back with that block. A reorg that
// disconnects the block undoes it; a reconnect re-applies it; a reindex from
// genesis replays it at the same height and reaches the same UTXO set.
//
// It is ALL-OR-NOTHING and never fails a block. If a retired outpoint is absent
// the rewrite does not happen at all and the block still connects, which is what
// keeps a node that somehow disagrees from stalling or splitting the network.
// An empty undo record is exactly the marker that says "did not apply".

CTransactionRef BuildUtxoRecoveryTransaction(const Consensus::UtxoRecovery& recovery)
{
    CMutableTransaction tx;
    tx.nVersion = 2;
    tx.nLockTime = 0;
    for (const auto& [txid, n] : recovery.retire) {
        // Empty scriptSig and the default final nSequence: nothing signs this and
        // nothing relays it, and both fields are part of the txid, so they are
        // pinned to their defaults rather than left to a caller's choice.
        tx.vin.emplace_back(COutPoint(txid, n));
    }
    for (const Consensus::UtxoRecoveryOutput& out : recovery.create) {
        tx.vout.emplace_back(CConfidentialAsset(out.asset), CConfidentialValue(out.amount), out.scriptPubKey);
    }
    return MakeTransactionRef(std::move(tx));
}

/** Apply the rewrite to `view`, recording what it removed in `undo`. */
static void ApplyUtxoRecovery(const Consensus::UtxoRecovery& recovery, CCoinsViewCache& view, int nHeight, CTxUndo& undo)
{
    // All-or-nothing. Check every retired outpoint before removing any, so a
    // missing one leaves the UTXO set exactly as it was.
    for (const auto& [txid, n] : recovery.retire) {
        if (!view.HaveCoin(COutPoint(txid, n))) {
            LogPrintf("UTXO recovery at height %d SKIPPED: %s:%u is not an unspent output\n",
                      nHeight, txid.GetHex(), n);
            return;
        }
    }

    undo.vprevout.reserve(recovery.retire.size());
    for (const auto& [txid, n] : recovery.retire) {
        undo.vprevout.emplace_back();
        const bool is_spent = view.SpendCoin(COutPoint(txid, n), &undo.vprevout.back());
        assert(is_spent); // HaveCoin() said so, one loop ago, on the same view
        LogPrintf("UTXO recovery at height %d: retired %s:%u\n", nHeight, txid.GetHex(), n);
    }

    const CTransactionRef tx = BuildUtxoRecoveryTransaction(recovery);
    AddCoins(view, *tx, nHeight);
    for (size_t o = 0; o < tx->vout.size(); ++o) {
        LogPrintf("UTXO recovery at height %d: created %s:%u = %d of asset %s to %s\n",
                  nHeight, tx->GetHash().GetHex(), (unsigned)o,
                  recovery.create[o].amount, recovery.create[o].asset.GetHex(),
                  HexStr(recovery.create[o].scriptPubKey));
    }
}

/** Reverse ApplyUtxoRecovery(), using the undo record it wrote. */
static DisconnectResult UndoUtxoRecovery(const Consensus::UtxoRecovery& recovery, CCoinsViewCache& view, CTxUndo& undo)
{
    // An empty record means the rewrite did not apply, so there is nothing to
    // reverse -- not that the undo data is damaged.
    if (undo.vprevout.empty()) return DISCONNECT_OK;
    if (undo.vprevout.size() != recovery.retire.size()) {
        error("%s: UTXO recovery undo record has %u coins, expected %u", __func__,
              (unsigned)undo.vprevout.size(), (unsigned)recovery.retire.size());
        return DISCONNECT_FAILED;
    }

    bool fClean = true;

    // Remove the created coins. Mirrors DisconnectBlock's treatment of a
    // transaction's outputs, including skipping provably unspendable ones, which
    // AddCoins never added in the first place.
    const CTransactionRef tx = BuildUtxoRecoveryTransaction(recovery);
    const uint256 tx_hash = tx->GetHash();
    for (size_t o = 0; o < tx->vout.size(); ++o) {
        if (tx->vout[o].scriptPubKey.IsUnspendable()) continue;
        Coin coin;
        if (!view.SpendCoin(COutPoint(tx_hash, o), &coin)) {
            fClean = false; // already spent, or never created
        }
    }

    // Restore the retired coins, in reverse order for symmetry with the removal.
    for (size_t j = undo.vprevout.size(); j > 0;) {
        --j;
        const COutPoint out(recovery.retire[j].first, recovery.retire[j].second);
        if (undo.vprevout[j].IsSpent()) {
            fClean = false;
            continue;
        }
        // As in ApplyTxInUndo: an unspent coin already sitting at this outpoint
        // is an overwrite, and AddCoin has to be told so explicitly. Judge that
        // per coin, not from the running fClean, which may already be false for
        // an unrelated reason above.
        const bool overwrite = view.HaveCoin(out);
        if (overwrite) fClean = false;
        view.AddCoin(out, std::move(undo.vprevout[j]), overwrite);
    }

    return fClean ? DISCONNECT_OK : DISCONNECT_UNCLEAN;
}

/**
 * Restore the UTXO in a Coin at a given COutPoint
 * @param undo The Coin to be restored.
 * @param view The coins view to which to apply the changes.
 * @param out The out point that corresponds to the tx input.
 * @return A DisconnectResult as an int
 */
int ApplyTxInUndo(Coin&& undo, CCoinsViewCache& view, const COutPoint& out, const CTxIn& txin, const CScriptWitness& pegin_witness, const std::vector<std::pair<CScript, CScript>>& fedpegscripts)
{
    bool fClean = true;

    if (!txin.m_is_pegin) {
        if (view.HaveCoin(out)) fClean = false; // overwriting transaction output

        if (undo.nHeight == 0) {
            // Missing undo metadata (height and coinbase). Older versions included this
            // information only in undo records for the last spend of a transactions'
            // outputs. This implies that it must be present for some other output of the same tx.
            const Coin& alternate = AccessByTxid(view, out.hash);
            if (!alternate.IsSpent()) {
                undo.nHeight = alternate.nHeight;
                undo.fCoinBase = alternate.fCoinBase;
            } else {
                // ELEMENTS:
                // If we're connecting genesis outputs, it's probably actually just
                // a genesis output, let it through. N.B. The case where it's a corrupted
                // txundo from per-tx db will not be caught!
                if (!Params().GetConsensus().connect_genesis_outputs) {
                    return DISCONNECT_FAILED; // adding output for transaction without known metadata
                }
            }
        }
        // If the coin already exists as an unspent coin in the cache, then the
        // possible_overwrite parameter to AddCoin must be set to true. We have
        // already checked whether an unspent coin exists above using HaveCoin, so
        // we don't need to guess. When fClean is false, an unspent coin already
        // existed and it is an overwrite.
        view.AddCoin(out, std::move(undo), !fClean);
    } else {
        std::string err;
        if (!IsValidPeginWitness(pegin_witness, fedpegscripts, txin.prevout, err, false)) {
            fClean = fClean && error("%s: peg-in occurred without proof", __func__);
        } else {
            std::pair<uint256, COutPoint> outpoint = std::make_pair(uint256(pegin_witness.stack[2]), txin.prevout);
            bool fSpent = view.IsPeginSpent(outpoint);
            if (!fSpent) {
                fClean = fClean && error("%s: peg-in bitcoin txid not marked spent", __func__);
            } else {
                view.SetPeginSpent(outpoint, false);
            }
        }
    }

    return fClean ? DISCONNECT_OK : DISCONNECT_UNCLEAN;
}

// We don't want to compare things that are not stored in utxo db, specifically
// the nonce commitment which has no consensus meaning for spending conditions
static bool TxOutDBEntryIsSame(const CTxOut& block_txout, const CTxOut& txdb_txout)
{
    return txdb_txout.nValue == block_txout.nValue &&
        txdb_txout.nAsset == block_txout.nAsset &&
        txdb_txout.scriptPubKey == block_txout.scriptPubKey;
}

/** Undo the effects of this block (with given index) on the UTXO set represented by coins.
 *  When FAILED is returned, view is left in an indeterminate state. */
DisconnectResult CChainState::DisconnectBlock(const CBlock& block, const CBlockIndex* pindex, CCoinsViewCache& view)
{
    AssertLockHeld(::cs_main);
    bool fClean = true;

    CBlockUndo blockUndo;
    if (!UndoReadFromDisk(blockUndo, pindex)) {
        error("DisconnectBlock(): failure reading undo data");
        return DISCONNECT_FAILED;
    }

    // SEQUENTIA: the one-time UTXO rewrite, if this is the block that carries it.
    // ConnectBlock appended one extra CTxUndo past the per-transaction ones, so
    // the expected undo size differs by one at exactly this height, and the same
    // predicate decides it on both sides. Undone FIRST, because it was applied
    // LAST -- and popped afterwards so the per-transaction loop below keeps
    // indexing vtxundo exactly as it always has.
    const Consensus::Params& consensus = m_params.GetConsensus();
    const bool utxo_recovery_here = consensus.UtxoRecoveryAppliesAt(pindex->nHeight);

    if (blockUndo.vtxundo.size() + 1 != block.vtx.size() + (utxo_recovery_here ? 1 : 0)) {
        error("DisconnectBlock(): block and undo data inconsistent");
        return DISCONNECT_FAILED;
    }

    if (utxo_recovery_here) {
        const DisconnectResult res = UndoUtxoRecovery(consensus.utxo_recovery, view, blockUndo.vtxundo.back());
        if (res == DISCONNECT_FAILED) return DISCONNECT_FAILED;
        fClean = fClean && res != DISCONNECT_UNCLEAN;
        blockUndo.vtxundo.pop_back();
    }

    // undo transactions in reverse order
    for (int i = block.vtx.size() - 1; i >= 0; i--) {
        const CTransaction &tx = *(block.vtx[i]);
        uint256 hash = tx.GetHash();
        bool is_coinbase = tx.IsCoinBase();

        // Check that all outputs are available and match the outputs in the block itself
        // exactly.
        for (size_t o = 0; o < tx.vout.size(); o++) {
            if (!tx.vout[o].scriptPubKey.IsUnspendable()) {
                COutPoint out(hash, o);
                Coin coin;
                bool is_spent = view.SpendCoin(out, &coin);
                if (!is_spent || !TxOutDBEntryIsSame(tx.vout[o], coin.out) || pindex->nHeight != coin.nHeight || is_coinbase != coin.fCoinBase) {
                    fClean = false; // transaction output mismatch
                }
            }
        }

        // restore inputs
        const auto& fedpegscripts = GetValidFedpegScripts(pindex, Params().GetConsensus(), false /* nextblock_validation */);
        if (i > 0) { // not coinbases
            CTxUndo &txundo = blockUndo.vtxundo[i-1];
            if (txundo.vprevout.size() != tx.vin.size()) {
                error("DisconnectBlock(): transaction and undo data inconsistent");
                return DISCONNECT_FAILED;
            }
            for (unsigned int j = tx.vin.size(); j > 0;) {
                --j;
                const COutPoint& out = tx.vin[j].prevout;
                const CScriptWitness& pegin_wit = tx.witness.vtxinwit.size() > j ? tx.witness.vtxinwit[j].m_pegin_witness : CScriptWitness();
                int res = ApplyTxInUndo(std::move(txundo.vprevout[j]), view, out, tx.vin[j], pegin_wit, fedpegscripts);
                if (res == DISCONNECT_FAILED) return DISCONNECT_FAILED;
                fClean = fClean && res != DISCONNECT_UNCLEAN;
            }
            // At this point, all of txundo.vprevout should have been moved out.
        }
    }

    // move best block pointer to prevout block
    view.SetBestBlock(pindex->pprev->GetBlockHash());

    return fClean ? DISCONNECT_OK : DISCONNECT_UNCLEAN;
}

static CCheckQueue<CCheck> scriptcheckqueue(128);

void StartScriptCheckWorkerThreads(int threads_num)
{
    scriptcheckqueue.StartWorkerThreads(threads_num);
}

void StopScriptCheckWorkerThreads()
{
    scriptcheckqueue.StopWorkerThreads();
}

/**
 * Threshold condition checker that triggers when unknown versionbits are seen on the network.
 */
class WarningBitsConditionChecker : public AbstractThresholdConditionChecker
{
private:
    int bit;

public:
    explicit WarningBitsConditionChecker(int bitIn) : bit(bitIn) {}

    int64_t BeginTime(const Consensus::Params& params) const override { return 0; }
    int64_t EndTime(const Consensus::Params& params) const override { return std::numeric_limits<int64_t>::max(); }
    int Period(const Consensus::Params& params) const override { return params.nMinerConfirmationWindow; }
    int Threshold(const Consensus::Params& params) const override { return params.nRuleChangeActivationThreshold; }

    bool Condition(const CBlockIndex* pindex, const Consensus::Params& params) const override
    {
        return pindex->nHeight >= params.MinBIP9WarningHeight &&
               ((pindex->nVersion & VERSIONBITS_TOP_MASK) == VERSIONBITS_TOP_BITS) &&
               ((pindex->nVersion >> bit) & 1) != 0 &&
               ((g_versionbitscache.ComputeBlockVersion(pindex->pprev, params) >> bit) & 1) == 0;
    }
};

static ThresholdConditionCache warningcache[VERSIONBITS_NUM_BITS] GUARDED_BY(cs_main);

//! SEQUENTIA: every flag GetBlockScriptFlags can set. None of them is a standard
//! flag outside MANDATORY_SCRIPT_VERIFY_FLAGS, which is what makes
//! CheckInputScripts label a script failure in a block as the consensus failure
//! it is. A new block flag that is also a standard flag belongs in
//! MANDATORY_SCRIPT_VERIFY_FLAGS too.
static constexpr unsigned int BLOCK_SCRIPT_VERIFY_FLAGS_ALL =
    SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS | SCRIPT_VERIFY_DERSIG |
    SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY | SCRIPT_VERIFY_CHECKSEQUENCEVERIFY |
    SCRIPT_VERIFY_TAPROOT | SCRIPT_VERIFY_NULLDUMMY | SCRIPT_SIGHASH_RANGEPROOF |
    SCRIPT_VERIFY_SIMPLICITY | SCRIPT_VERIFY_SIMPLICITY_BUDGET4 | SCRIPT_VERIFY_SEQ_RECORDS_V2 |
    SCRIPT_VERIFY_BTCPAYMENT;
static_assert((BLOCK_SCRIPT_VERIFY_FLAGS_ALL & STANDARD_NOT_MANDATORY_VERIFY_FLAGS) == 0,
              "a block script flag that is a standard flag must be in MANDATORY_SCRIPT_VERIFY_FLAGS");

static unsigned int GetBlockScriptFlags(const CBlockIndex* pindex, const Consensus::Params& consensusparams)
{
    unsigned int flags = SCRIPT_VERIFY_NONE;

    // BIP16 didn't become active until Apr 1 2012 (on mainnet, and
    // retroactively applied to testnet)
    // However, only one historical block violated the P2SH rules (on both
    // mainnet and testnet), so for simplicity, always leave P2SH
    // on except for the one violating block.
    if (consensusparams.BIP16Exception.IsNull() || // no bip16 exception on this chain
        pindex->phashBlock == nullptr || // this is a new candidate block, eg from TestBlockValidity()
        *pindex->phashBlock != consensusparams.BIP16Exception) // this block isn't the historical exception
    {
        // Enforce WITNESS rules whenever P2SH is in effect
        flags |= SCRIPT_VERIFY_P2SH | SCRIPT_VERIFY_WITNESS;
    }

    // Enforce the DERSIG (BIP66) rule
    if (DeploymentActiveAt(*pindex, consensusparams, Consensus::DEPLOYMENT_DERSIG)) {
        flags |= SCRIPT_VERIFY_DERSIG;
    }

    // Enforce CHECKLOCKTIMEVERIFY (BIP65)
    if (DeploymentActiveAt(*pindex, consensusparams, Consensus::DEPLOYMENT_CLTV)) {
        flags |= SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY;
    }

    // Enforce CHECKSEQUENCEVERIFY (BIP112)
    if (DeploymentActiveAt(*pindex, consensusparams, Consensus::DEPLOYMENT_CSV)) {
        flags |= SCRIPT_VERIFY_CHECKSEQUENCEVERIFY;
    }

    // Enforce Taproot (BIP340-BIP342)
    if (DeploymentActiveAt(*pindex, consensusparams, Consensus::DEPLOYMENT_TAPROOT)) {
        flags |= SCRIPT_VERIFY_TAPROOT;
    }

    // Enforce BIP147 NULLDUMMY (activated simultaneously with segwit)
    if (DeploymentActiveAt(*pindex, consensusparams, Consensus::DEPLOYMENT_SEGWIT)) {
        flags |= SCRIPT_VERIFY_NULLDUMMY;
    }

    if (DeploymentActiveAfter(pindex->pprev, consensusparams, Consensus::DEPLOYMENT_DYNA_FED)) {
        flags |= SCRIPT_SIGHASH_RANGEPROOF;
    }

    if (DeploymentActiveAfter(pindex->pprev, consensusparams, Consensus::DEPLOYMENT_SIMPLICITY)) {
        flags |= SCRIPT_VERIFY_SIMPLICITY;
    }

    // SEQUENTIA: the wider Simplicity execution budget, gated by height on the
    // already-running testnet and in force from genesis everywhere else. The
    // rule only ever accepts more, so the gate is a flag day rather than a
    // correctness requirement -- see Consensus::Params for why it exists.
    if (consensusparams.SimplicityBudget4ActiveAt(pindex->nHeight)) {
        flags |= SCRIPT_VERIFY_SIMPLICITY_BUDGET4;
    }

    // SEQUENTIA: second-generation stake records (audit M4).
    if (consensusparams.PosRecordsV2ActiveAt(pindex->nHeight)) {
        flags |= SCRIPT_VERIFY_SEQ_RECORDS_V2;
    }

    // SEQUENTIA: the proof of a bitcoin payment (a tightening; gated).
    if (consensusparams.BtcPaymentActiveAt(pindex->nHeight)) {
        flags |= SCRIPT_VERIFY_BTCPAYMENT;
    }

    Assume((flags & ~BLOCK_SCRIPT_VERIFY_FLAGS_ALL) == 0);
    return flags;
}

//! SEQUENTIA: the second-generation record flag set to what the block at
//! `height` uses. The mempool judges a transaction for the next block, and for
//! this rule the tip's own flags are wrong on both sides of the boundary: a
//! signature made for one regime fails under the other.
static unsigned int WithRecordsV2For(unsigned int flags, int height, const Consensus::Params& params)
{
    if (params.PosRecordsV2ActiveAt(height)) return flags | SCRIPT_VERIFY_SEQ_RECORDS_V2;
    return flags & ~(unsigned int)SCRIPT_VERIFY_SEQ_RECORDS_V2;
}



//! SEQUENTIA: say when this node's clock disagrees with its peers', or the
//! newest block is stamped well after this node's clock. A wrong clock makes
//! the node judge block times wrongly (and, on the committee, turns its
//! timestamp check off); both are fixed by setting the system time right.
//! Minutes, not seconds, so the message does not change with every block.
static void UpdatePosClockWarning(const CBlockIndex* tip)
{
    static std::string last;
    std::string msg;
    const std::optional<int64_t> offset = GetPeerClockOffset();
    if (offset && !PosClockAgreesWithPeers(offset)) {
        const int64_t minutes = (std::abs(*offset) + 59) / 60;
        msg = strprintf("This computer's clock is about %d minute(s) %s its peers'. Set the system date, time and "
                        "time zone right: with a wrong clock this node judges block times wrongly.",
                        minutes, *offset > 0 ? "behind" : "ahead of");
    }
    // The committee lets the chain run up to POS_PROPOSAL_AHEAD_SECONDS ahead
    // of a clock that agrees with the peers' (to within
    // POS_CLOCK_AGREEMENT_SECONDS), and the next blocks bring it back: that
    // much is no sign of a wrong clock here, so it raises no warning (#286).
    const int64_t ahead = (int64_t)tip->nTime - GetTime<std::chrono::seconds>().count();
    if (ahead > POS_PROPOSAL_AHEAD_SECONDS + POS_CLOCK_AGREEMENT_SECONDS) {
        if (!msg.empty()) msg += " ";
        msg += strprintf("The newest block is stamped about %d minute(s) after this computer's clock: either this "
                         "clock is behind, or the block's producer has a clock running fast.", (ahead + 59) / 60);
    }
    if (msg == last) return;
    if (msg.empty()) {
        LogPrintf("Clock warning cleared\n");
    } else {
        LogPrintf("WARNING: %s\n", msg);
    }
    SetClockWarning(Untranslated(msg));
    last = msg;
}

static int64_t nTimeCheck = 0;
static int64_t nTimeForks = 0;
static int64_t nTimeVerify = 0;
static int64_t nTimeConnect = 0;
static int64_t nTimeIndex = 0;
static int64_t nTimeTotal = 0;
static int64_t nBlocksTotal = 0;

bool CheckPeginRipeness(const CBlock& block, const std::vector<std::pair<CScript, CScript>>& fedpegscripts) {
    for (unsigned int i = 0; i < block.vtx.size(); i++) {
        const CTransaction &tx = *(block.vtx[i]);

        if (!tx.IsCoinBase()) {
            for (unsigned int i = 0; i < tx.vin.size(); ++i) {
                if (tx.vin[i].m_is_pegin) {
                    std::string err;
                    bool depth_failed = false;
                    if ((tx.witness.vtxinwit.size() <= i) || !IsValidPeginWitness(tx.witness.vtxinwit[i].m_pegin_witness, fedpegscripts, tx.vin[i].prevout, err, true, &depth_failed)) {
                        if (depth_failed) {
                            return false;  // Pegins not ripe.
                        } else {
                            return true;  // Some other failure; details later.
                        }
                    }
                }
            }
        }
    }
    return true;
}

// Declared in pos.h; defined here in the node library (not pos.cpp in
// libbitcoin_common) so lightweight tools linking pos.o do not pull in the BLS
// aggregate verification's blst dependency. See the note at its declaration.
int PosVerifyBitfieldCertificate(const CBlockHeader& header, const CBlockIndex* pindexPrev,
                                 const StakeRegistry& registry, std::string& reason)
{
    std::optional<PosBlsBitfieldCert> cert = ParsePosBlsBitfieldSolution(header.proof.solution);
    if (!cert) { reason = "bad-posbls-bitfield-malformed"; return -1; }
    const uint256 seed = PosSeedForChild(pindexPrev);
    const int height = pindexPrev->nHeight + 1;
    // From the hardening height a member holds seats in proportion to stake and
    // the certificate is weighed in seats (PosPublicCommitteeSeats); below it
    // every member holds one.
    const PosCommitteeSeats committee = PosPublicCommitteeSeats(registry, seed, height);
    const bool seats_active = PosSeatsActiveAt(height);
    if (seats_active != (cert->seats >= 0)) { reason = "bad-posbls-seats-form"; return -1; }
    std::vector<std::vector<unsigned char>> bls_pubkeys;
    int signed_seats = 0;
    for (size_t i = 0; i < committee.members.size(); ++i) {
        if (!PosBitfieldTest(cert->bitfield, i)) continue;
        std::vector<unsigned char> bls = registry.GetBls(committee.members[i], PosFinalityActiveAt(height));
        if (bls.size() != BLS_PK_SIZE) { reason = "bad-posbls-member-unregistered"; return -1; }
        bls_pubkeys.push_back(std::move(bls));
        signed_seats += committee.seats[i];
    }
    // Every set bit must map to a committee seat: a bit beyond the committee is a
    // phantom signer inflating the count, so reject if the popcount exceeds the
    // resolved signers.
    if (PosBitfieldPopcount(cert->bitfield) != (int)bls_pubkeys.size()) {
        reason = "bad-posbls-bitfield-range"; return -1;
    }
    if (bls_pubkeys.empty()) { reason = "bad-posbls-bitfield-empty"; return -1; }
    const uint256 hash = header.GetHash();
    if (!BlsFastAggregateVerify(bls_pubkeys, Span<const unsigned char>(hash.begin(), 32), cert->agg_sig)) {
        reason = "bad-posbls-agg-invalid"; return -1;
    }
    // The seat total a header carries is what fork choice and finality read
    // before the block connects; it must be the true one.
    if (seats_active && cert->seats != signed_seats) { reason = "bad-posbls-seats-mismatch"; return -1; }
    return signed_seats;
}

// Declared in pos.h; defined here beside PosVerifyBitfieldCertificate, for the
// same reason (blst stays out of pos.o).
int PosCheckRoundCertificate(const PosRoundCert& cert, const PosRoundCommittee& committee,
                             const PosRoundCertContext& ctx, std::string& reason)
{
    if (cert.form == PosRoundCertForm::REVOTE_QUORUM) { reason = "bad-posround-context"; return -1; }
    if (committee.bls.size() != committee.seats.size()) { reason = "bad-posround-committee"; return -1; }
    // One encoding per certificate. The block hash leaves the certificate out,
    // so every second encoding of a valid one would be another content id that
    // costs each node a pairing and a relay. Checked before any pairing.
    // The leader signature: strict DER with a low S (the legacy form takes any
    // that CPubKey::Verify accepts, and keeps doing so).
    if (!CheckSignatureEncoding(cert.leader_sig, SCRIPT_VERIFY_DERSIG | SCRIPT_VERIFY_LOW_S | SCRIPT_NO_SIGHASH_BYTE, nullptr)) {
        reason = "bad-posround-leader-sig-noncanonical"; return -1;
    }
    // The bitfield: exactly one bit per member, rounded up to whole bytes.
    if (cert.bitfield.size() != (committee.bls.size() + 7) / 8) { reason = "bad-posround-bitfield-length"; return -1; }
    std::vector<std::vector<unsigned char>> keys;
    std::set<std::vector<unsigned char>> named;
    // Each BLS key's canonical holder: of the members registered with it, the
    // one holding the most seats, ties by the lowest index. A vote belongs to
    // its key, and counts its canonical holder's seats; a certificate may name
    // only that holder, so tally and certificate always count the same seats.
    std::map<std::vector<unsigned char>, size_t> holder;
    for (size_t i = 0; i < committee.bls.size(); ++i) {
        const auto [it, fresh] = holder.emplace(committee.bls[i], i);
        if (!fresh && committee.seats[i] > committee.seats[it->second]) it->second = i;
    }
    int seats = 0;
    for (size_t i = 0; i < committee.bls.size(); ++i) {
        if (!PosBitfieldTest(cert.bitfield, i)) continue;
        const std::vector<unsigned char>& bls = committee.bls[i];
        if (bls.size() != BLS_PK_SIZE) { reason = "bad-posround-member-unregistered"; return -1; }
        // One key, one signature, however many seats it holds: a key named by
        // two bits would count its seats twice for one signature, and a bit for
        // a holder that is not the key's canonical one is the same duplicate.
        if (holder.at(bls) != i || !named.insert(bls).second) { reason = "bad-posround-bitfield-duplicate"; return -1; }
        keys.push_back(bls);
        seats += committee.seats[i];
    }
    // A set bit beyond the committee is a phantom signer.
    if (PosBitfieldPopcount(cert.bitfield) != (int)keys.size()) { reason = "bad-posround-bitfield-range"; return -1; }
    if (keys.empty()) { reason = "bad-posround-bitfield-empty"; return -1; }
    // The seat total a header carries is what fork choice reads before the
    // block connects; it must be the true one.
    if (cert.seats != seats) { reason = "bad-posround-seats-mismatch"; return -1; }
    if (cert.form == PosRoundCertForm::QUORUM) {
        if (seats < ctx.quorum) { reason = "bad-posround-quorum"; return -1; }
        const uint256 digest = PosPrecommitDigest(ctx.genesis, ctx.height, ctx.parent, cert.round, ctx.block);
        if (!BlsFastAggregateVerifyIn(BlsDomain::PRECOMMIT, keys, Span<const unsigned char>(digest.begin(), 32), cert.agg_sig)) {
            reason = "bad-posround-agg-invalid"; return -1;
        }
    } else {
        if (!ctx.valve_eligible) { reason = "bad-posround-escape-not-eligible"; return -1; }
        const uint256 digest = PosValveDigest(ctx.genesis, ctx.block);
        if (!BlsFastAggregateVerifyIn(BlsDomain::VALVE, keys, Span<const unsigned char>(digest.begin(), 32), cert.agg_sig)) {
            reason = "bad-posround-agg-invalid"; return -1;
        }
    }
    return seats;
}

PosFinalityStores& ChainstateManager::FinalityStores()
{
    AssertLockHeld(cs_main);
    if (!m_pos_stores) {
        auto genesis = Params().GetConsensus().hashGenesisBlock;
        auto stores = std::make_shared<PosFinalityStores>(
            gArgs.GetDataDirNet() / fs::PathFromString("posfinality-" + genesis.GetHex()), genesis);
        if (!PosUseCommitteeHistory(stores)) throw dbwrapper_error("committee history unavailable");
        m_pos_stores = std::move(stores);
    }
    return *m_pos_stores;
}

int PosVerifyRoundCertificate(const CBlockHeader& header, const CBlockIndex* pindexPrev,
                              const StakeRegistry& registry, std::string& reason, PosRoundCertForm* form,
                              PosRoundCommitteeRecord* committee_out)
{
    const int height = pindexPrev->nHeight + 1;
    const bool active = PosFinalityActiveAt(height);
    auto cert = ParsePosRoundCertSolution(header.proof.solution, active);
    if (!cert) { reason = "bad-posround-malformed"; return -1; }
    if (form) *form = cert->form;
    // Escape blocks cannot change stake, so the parent registry is the scope registry.
    const auto seed = active ? ComputePosSeed(PosScopeParent(pindexPrev)->m_anchor_hash, height) : PosSeedForChild(pindexPrev);
    const PosCommitteeSeats committee = PosPublicCommitteeSeats(registry, seed, height);
    PosRoundCommitteeRecord local;
    if (active && !committee_out) committee_out = &local;
    PosRoundCommittee rc;
    rc.seats = committee.seats;
    rc.bls.reserve(committee.members.size());
    for (const CPubKey& member : committee.members) rc.bls.push_back(registry.GetBls(member, active));
    PosRoundCertContext ctx;
    ctx.genesis = Params().GetConsensus().hashGenesisBlock;
    ctx.height = (uint32_t)height;
    ctx.parent = pindexPrev->GetBlockHash();
    ctx.block = header.GetHash();
    ctx.quorum = PosSlotQuorumAt(registry, height);
    // The anchor-height half of valve eligibility; the caller adds the
    // parent-chain time half (CheckEscapingStallMtpGap) for the escape form.
    ctx.valve_eligible = g_con_bitcoin_anchor &&
        PosEscapingStallAllowed(pindexPrev->m_anchor_height, header.m_anchor_height);
    if (committee_out) {
        if (active) committee_out->identities = committee.members;
        committee_out->height = height;
        committee_out->parent = ctx.parent;
        committee_out->quorum = ctx.quorum;
        committee_out->bls = rc.bls;
        committee_out->seats = rc.seats;
        committee_out->leader_weights.clear();
        for (const auto& [pk, w] : registry.Weights()) {
            if (w > 0) committee_out->leader_weights.emplace(pk, w);
        }
        committee_out->has_leader_weights = true;
        committee_out->election_config_fingerprint = PosElectionConfigFingerprint();
        committee_out->has_election_config_fingerprint = true;
    }
    if (active) {
        if (!PosVerifyFinalCertificate(header, pindexPrev, *cert, *committee_out, ctx.genesis, ctx.valve_eligible)) {
            reason = "bad-pos-finality-cert";
            return -1;
        }
        return cert->seats;
    }
    return PosCheckRoundCertificate(*cert, rc, ctx, reason);
}

uint256 PosElectionConfigFingerprint()
{
    const Consensus::Params& consensus = Params().GetConsensus();
    CHashWriter hw(SER_GETHASH, 0);
    const uint8_t flags = (g_con_pos ? 1u : 0u) |
                          (g_pos_vrf ? 2u : 0u) |
                          (g_pos_bls ? 4u : 0u) |
                          (g_pos_public_committee ? 8u : 0u);
    hw << consensus.hashGenesisBlock
       << flags
       << (int32_t)g_pos_committee_size
       << (uint64_t)g_pos_min_stake
       << (int32_t)g_pos_hardening_height
       << (int32_t)consensus.pos_round_certs_height
       << (int32_t)g_pos_round_certs_height;
    // Preserve unscheduled committee records across restart.
    if (consensus.pos_finality_height || g_pos_finality_height) {
        hw << int32_t(consensus.pos_finality_height) << int32_t(g_pos_finality_height);
    }
    hw << (uint32_t)consensus.max_block_signature_size
       << StakeRegistry::GetCanonicalInstance().ConfigFingerprint();
    return hw.GetHash();
}

// --- The committee an escape-form block was connected with ---------------------
//
// A quorum certificate adopted for a block that connected with the escape form is
// checked against the committee of that block's PARENT state, which is the only
// state its precommits were made under; the registry the node holds by then is
// its tip's, which differs as soon as a block on the way changed the stake. So
// the committee is recorded when such a block is checked (CheckPosStakeRules,
// where the registry is the parent's), keyed by the block's hash, and persisted
// in posroundcommittees.dat so a restart keeps it. Only escape-form blocks at
// round-certificate heights are recorded; an entry leaves when its block adopts
// a quorum certificate (nothing replaces that), or when its height falls more
// than POS_ROUND_COMMITTEE_KEEP below a newer entry's.
namespace {
constexpr int POS_ROUND_COMMITTEE_KEEP = 1440;
constexpr uint32_t POS_ROUND_COMMITTEES_EXT_MAGIC = 0x32435250U; // "PRC2"
constexpr uint8_t POS_ROUND_COMMITTEES_EXT_VERSION_V1 = 1;
constexpr uint8_t POS_ROUND_COMMITTEES_EXT_VERSION = 3;
Mutex g_round_committees_mutex;
std::optional<std::map<uint256, PosRoundCommitteeRecord>> g_round_committees GUARDED_BY(g_round_committees_mutex); //!< by parent hash
bool g_round_committees_dirty GUARDED_BY(g_round_committees_mutex){false};
std::weak_ptr<PosFinalityStores> g_committee_history GUARDED_BY(g_round_committees_mutex);
std::set<std::pair<int, uint256>> g_committees_by_height GUARDED_BY(g_round_committees_mutex);

void BoundCommittees() EXCLUSIVE_LOCKS_REQUIRED(g_round_committees_mutex)
{
    while (g_committees_by_height.size() > POS_ROUND_COMMITTEE_KEEP) {
        g_round_committees->erase(g_committees_by_height.begin()->second);
        g_committees_by_height.erase(g_committees_by_height.begin());
        g_round_committees_dirty = true;
    }
}

fs::path RoundCommitteesPath() { return gArgs.GetDataDirNet() / "posroundcommittees.dat"; }

void LoadRoundCommittees() EXCLUSIVE_LOCKS_REQUIRED(g_round_committees_mutex)
{
    if (g_round_committees) return;
    g_round_committees.emplace();
    FILE* f = fsbridge::fopen(RoundCommitteesPath(), "rb");
    if (!f) return;
    CAutoFile file(f, SER_DISK, CLIENT_VERSION);
    try {
        file >> *g_round_committees;
        const int peek = std::fgetc(file.Get());
        if (peek != EOF) {
            std::ungetc(peek, file.Get());
            uint32_t ext_magic = 0;
            uint8_t ext_version = 0;
            file >> ext_magic >> ext_version;
            if (ext_magic != POS_ROUND_COMMITTEES_EXT_MAGIC ||
                (ext_version != POS_ROUND_COMMITTEES_EXT_VERSION_V1 && ext_version != 2 &&
                 ext_version != POS_ROUND_COMMITTEES_EXT_VERSION)) {
                throw std::ios_base::failure("unknown round committee extension header");
            }
            std::map<uint256, std::map<CPubKey, uint64_t>> weights_by_parent;
            file >> weights_by_parent;
            for (auto& [parent, weights] : weights_by_parent) {
                auto it = g_round_committees->find(parent);
                if (it != g_round_committees->end()) {
                    it->second.leader_weights = std::move(weights);
                    it->second.has_leader_weights = true;
                }
            }
            if (ext_version == POS_ROUND_COMMITTEES_EXT_VERSION) {
                std::map<uint256, std::vector<CPubKey>> identities;
                file >> identities;
                for (auto& [parent, keys] : identities) g_round_committees->at(parent).identities = std::move(keys);
            }
            if (ext_version >= 2) {
                std::map<uint256, uint256> fingerprints_by_parent;
                file >> fingerprints_by_parent;
                for (const auto& [parent, fp] : fingerprints_by_parent) {
                    auto it = g_round_committees->find(parent);
                    if (it != g_round_committees->end()) {
                        it->second.election_config_fingerprint = fp;
                        it->second.has_election_config_fingerprint = true;
                    }
                }
            }
        }
    } catch (const std::exception& e) {
        LogPrintf("PoS: %s is unreadable (%s); adoptions of quorum certificates for escape blocks connected before now are ignored\n",
                  fs::PathToString(RoundCommitteesPath()), e.what());
        g_round_committees->clear();
    }
    const auto history = g_committee_history.lock();
    for (const auto& [parent, c] : *g_round_committees) {
        if (history && PosFinalityActiveAt(c.height) && (parent != c.parent || !history->PutCommittee(c))) {
            throw dbwrapper_error("failed to migrate historical committee");
        }
        g_committees_by_height.emplace(c.height, parent);
    }
    BoundCommittees();
}

//! Written whole under a temporary name, synced, renamed into place and the
//! directory synced, as durable as the block index it is saved with.
[[nodiscard]] bool SaveRoundCommittees() EXCLUSIVE_LOCKS_REQUIRED(g_round_committees_mutex)
{
    const fs::path path = RoundCommitteesPath();
    const fs::path tmp = path + ".new";
    FILE* f = fsbridge::fopen(tmp, "wb");
    if (!f) {
        LogPrintf("PoS: cannot write %s\n", fs::PathToString(tmp));
        return false;
    }
    CAutoFile file(f, SER_DISK, CLIENT_VERSION);
    try {
        file << *g_round_committees;
        std::map<uint256, std::map<CPubKey, uint64_t>> weights_by_parent;
        std::map<uint256, uint256> fingerprints_by_parent;
        for (const auto& [parent, rec] : *g_round_committees) {
            if (rec.has_leader_weights) {
                weights_by_parent.emplace(parent, rec.leader_weights);
            }
            if (rec.has_election_config_fingerprint) {
                fingerprints_by_parent.emplace(parent, rec.election_config_fingerprint);
            }
        }
        std::map<uint256, std::vector<CPubKey>> identities;
        for (const auto& [parent, rec] : *g_round_committees) {
            if (!rec.identities.empty()) identities.emplace(parent, rec.identities);
        }
        file << POS_ROUND_COMMITTEES_EXT_MAGIC << uint8_t(identities.empty() ? 2 : POS_ROUND_COMMITTEES_EXT_VERSION)
             << weights_by_parent;
        if (!identities.empty()) file << identities;
        file << fingerprints_by_parent;
    } catch (const std::exception& e) {
        LogPrintf("PoS: cannot write %s (%s)\n", fs::PathToString(tmp), e.what());
        return false;
    }
    if (!FileCommit(file.Get())) {
        LogPrintf("PoS: cannot sync %s\n", fs::PathToString(tmp));
        return false;
    }
    file.fclose();
    if (!RenameOver(tmp, path)) {
        LogPrintf("PoS: cannot rename %s\n", fs::PathToString(tmp));
        return false;
    }
    DirectoryCommit(path.parent_path());
    return true;
}
} // namespace

namespace {
std::atomic<int64_t> g_pos_escape_deferred{0}; //!< the earliest deferred escape stamp, 0: none
} // namespace

void PosNoteEscapeDeferred(int64_t stamp)
{
    int64_t cur = g_pos_escape_deferred.load();
    while ((cur == 0 || stamp < cur) && !g_pos_escape_deferred.compare_exchange_weak(cur, stamp)) {}
}

bool PosEscapeDeferredMatured(int64_t now)
{
    const int64_t note = g_pos_escape_deferred.load();
    if (note == 0 || now < note - POS_PARENT_AHEAD_SLACK_SECONDS) return false;
    int64_t expected = note;
    return g_pos_escape_deferred.compare_exchange_strong(expected, 0);
}

bool PosUseCommitteeHistory(const std::shared_ptr<PosFinalityStores>& stores)
try {
    LOCK(g_round_committees_mutex);
    if (stores && g_round_committees) {
        for (const auto& [parent,c] : *g_round_committees) {
            if (PosFinalityActiveAt(c.height) && (parent != c.parent || !stores->PutCommittee(c)))
                throw dbwrapper_error("failed to migrate historical committee");
        }
    }
    g_committee_history = stores;
    return true;
} catch (const dbwrapper_error& e) {
    LogPrintf("PoS: committee migration deferred: %s\n",e.what());
    return false;
}

void PosRecordRoundCommittee(const PosRoundCommitteeRecord& record)
{
    LOCK(g_round_committees_mutex);
    LoadRoundCommittees();
    PosRoundCommitteeRecord stamped = record;
    if (!stamped.has_election_config_fingerprint) {
        stamped.election_config_fingerprint = PosElectionConfigFingerprint();
        stamped.has_election_config_fingerprint = true;
    }
    auto& m = *g_round_committees;
    // One entry per parent: siblings share the parent's state and committee.
    auto it = m.find(stamped.parent);
    if (it != m.end()) {
        const bool stale_fp = !it->second.has_election_config_fingerprint ||
                              it->second.election_config_fingerprint != stamped.election_config_fingerprint;
        if (stale_fp || (it->second.identities.empty() && !stamped.identities.empty())) {
            it->second = std::move(stamped);
            g_round_committees_dirty = true;
        } else if (!it->second.has_leader_weights && stamped.has_leader_weights) {
            it->second.leader_weights = std::move(stamped.leader_weights);
            it->second.has_leader_weights = true;
            g_round_committees_dirty = true;
        }
        return;
    }
    g_committees_by_height.emplace(stamped.height, stamped.parent);
    m.emplace(stamped.parent, std::move(stamped));
    BoundCommittees();
    g_round_committees_dirty = true;
}

std::optional<PosRoundCommitteeRecord> PosRoundCommitteeOf(const uint256& parent)
{
    LOCK(g_round_committees_mutex);
    LoadRoundCommittees();
    const auto it = g_round_committees->find(parent);
    if (it == g_round_committees->end()) {
        if (auto stores = g_committee_history.lock()) {
            auto c = stores->Committee(parent);
            if (c && c->has_election_config_fingerprint && c->election_config_fingerprint == PosElectionConfigFingerprint()) return c;
        }
        return std::nullopt;
    }
    if (it->second.has_election_config_fingerprint &&
        it->second.election_config_fingerprint != PosElectionConfigFingerprint()) {
        return std::nullopt;
    }
    return it->second;
}

bool PosRoundCommitteesFlush(int final_height, const std::function<bool(int)>& escape_held_at)
{
    LOCK(g_round_committees_mutex);
    if (!g_round_committees) return true;
    auto& m = *g_round_committees;
    int top = 0;
    for (const auto& [parent, r] : m) top = std::max(top, r.height);
    for (auto it = m.begin(); it != m.end();) {
        const int h = it->second.height;
        // Gone once its children's height is final here and the active chain's
        // block there is not held with the escape form (whose quorum form may
        // still come); always once 1,440 heights below the newest.
        const bool final_done = final_height >= 0 && h <= final_height && !(escape_held_at && escape_held_at(h));
        if (final_done || int64_t(h) + POS_ROUND_COMMITTEE_KEEP <= top) {
            g_committees_by_height.erase({h, it->first});
            it = m.erase(it);
            g_round_committees_dirty = true;
        } else {
            ++it;
        }
    }
    if (g_round_committees_dirty) {
        if (!SaveRoundCommittees()) return false; // still dirty: the next flush writes it again
        g_round_committees_dirty = false;
    }
    return true;
}

size_t PosRoundCommitteesCount()
{
    LOCK(g_round_committees_mutex);
    LoadRoundCommittees();
    return g_round_committees->size();
}

void PosRoundCommitteesResetForTesting()
{
    LOCK(g_round_committees_mutex);
    g_round_committees.reset();
    g_committees_by_height.clear();
    g_round_committees_dirty = false;
}

int PosVerifyAdoptedRoundCertificate(const CBlockHeader& header, const PosRoundCommitteeRecord& record, std::string& reason)
{
    if (record.has_leader_weights) {
        const std::optional<PosChallengeParts> parts = ParsePosBlockChallenge(header.proof.challenge);
        if (!parts || !record.IsEligibleLeader(parts->leader)) {
            reason = "bad-posvrf-leader-ineligible";
            return -1;
        }
    }
    std::optional<PosRoundCert> cert = ParsePosRoundCertSolution(header.proof.solution);
    if (!cert) { reason = "bad-posround-malformed"; return -1; }
    if (cert->form != PosRoundCertForm::QUORUM) { reason = "bad-posround-not-quorum"; return -1; }
    PosRoundCommittee rc;
    rc.bls = record.bls;
    rc.seats = record.seats;
    PosRoundCertContext ctx;
    ctx.genesis = Params().GetConsensus().hashGenesisBlock;
    ctx.height = (uint32_t)record.height;
    ctx.parent = record.parent;
    ctx.block = header.GetHash();
    ctx.quorum = record.quorum;
    ctx.valve_eligible = false; // a quorum form needs none
    return PosCheckRoundCertificate(*cert, rc, ctx, reason);
}

bool PosCheckTxRecords(const CTransaction& tx, const std::vector<Coin>& spent, int height,
                       const Consensus::Params& params, PosRecordState& st, std::string& reason,
                       std::string& debug)
{
    if (!g_con_pos) return true;
    const StakeRegistry& registry = StakeRegistry::GetInstance();
    // Work on a copy, so a transaction that fails leaves no trace in `st`.
    PosRecordState next = st;

    const bool hardening = params.PosHardeningActiveAt(height);
    std::optional<PosAuthMap> stake_auths;
    bool stake_auths_read{false};
    // From pos_stake_auth_height a record needs its key's own statement, and
    // must stay spendable by that key: see the same rule in ConnectBlock.
    const bool record_auth = params.PosStakeAuthActiveAt(height);
    std::optional<PosAuthMap> record_auths;
    bool record_auths_read{false};
    const auto record_refusal = [&](const CTxOut& out, const CPubKey& key) -> const char* {
        if (!record_auth) return nullptr;
        if (!out.nValue.IsExplicit() || !out.nAsset.IsExplicit()) return "bad-record-blinded";
        if (!record_auths_read) {
            record_auths = PosRecordAuths(tx);
            record_auths_read = true;
        }
        if (!record_auths) return "bad-record-auth";
        switch (PosVerifyRecordAuth(tx, *record_auths, (uint32_t)(&out - tx.vout.data()), key, params.hashGenesisBlock, height)) {
        case PosAuthCheck::VALID: return nullptr;
        case PosAuthCheck::EXPIRED: return "bad-record-auth-expired";
        case PosAuthCheck::INVALID: break;
        }
        return "bad-record-auth";
    };

    // Records this transaction spends free their slot for a replacement, exactly
    // as a spend anywhere in the block does at connect.
    for (const Coin& coin : spent) {
        // ConnectBlock, from pos_hardening_height, compares every record the
        // block creates with every record it spends, in any order: a record
        // created earlier in the block and spent here fails it as a re-creation.
        // Refused here too, or a pair of transactions (one creating a record,
        // the next spending it unconfirmed) would sit in every template.
        if (hardening && (DelegationFromTxOut(coin.out) || PayoutFromTxOut(coin.out)) &&
            next.created_record_scripts.count(coin.out.scriptPubKey)) {
            reason = "bad-record-recreated";
            return false;
        }
        if (auto deleg = DelegationFromTxOut(coin.out)) {
            next.spent_delegations.insert(deleg->first);
            next.spent_record_scripts.insert(coin.out.scriptPubKey);
        }
        if (auto p = PayoutFromTxOut(coin.out)) {
            // ConnectBlock, from pos_hardening_height: the policy in force stays.
            if (hardening && PosPayoutInForce(registry, p->first, p->second, height)) {
                reason = "bad-payout-in-force";
                return false;
            }
            next.spent_payouts.emplace(p->first, p->second.activation);
            next.spent_record_scripts.insert(coin.out.scriptPubKey);
        }
    }

    for (const CTxOut& out : tx.vout) {
        // ConnectBlock, from pos_hardening_height: no weight for a key that can
        // never prove a VRF output.
        if (hardening && PosOutputWeightsUncompressedKey(out)) {
            reason = "bad-stake-uncompressed-key";
            return false;
        }
        // ConnectBlock: at most one unspent delegation record per controller.
        if (auto deleg = DelegationFromTxOut(out)) {
            // ConnectBlock, from pos_hardening_height: controller authorisation,
            // no self-delegation, no identical re-creation.
            if (hardening && next.spent_record_scripts.count(out.scriptPubKey)) {
                reason = "bad-record-recreated";
                return false;
            }
            if (hardening && deleg->first == deleg->second) {
                reason = "bad-delegation-self";
                return false;
            }
            if (hardening && !PosTxSpendsKey(deleg->first, spent)) {
                reason = "bad-delegation-unauthorized";
                return false;
            }
            if (const char* refusal = record_refusal(out, deleg->first)) {
                reason = refusal;
                return false;
            }
            if (!next.created_delegations.insert(deleg->first).second) {
                reason = "bad-delegation-conflict";
                return false;
            }
            if (registry.HasDelegation(deleg->first) && !next.spent_delegations.count(deleg->first)) {
                reason = "bad-delegation-exists";
                return false;
            }
            next.created_record_scripts.insert(out.scriptPubKey);
        }
        // ConnectBlock: payout notice, and one record per (signer, activation).
        if (auto p = PayoutFromTxOut(out)) {
            if (p->second.mode == PosPayoutMode::SPLIT && !params.SplitPayoutActiveAt(height)) continue;
            if (hardening && next.spent_record_scripts.count(out.scriptPubKey)) {
                reason = "bad-record-recreated";
                return false;
            }
            if (hardening && !PosTxSpendsKey(p->first, spent)) {
                reason = "bad-payout-unauthorized";
                return false;
            }
            if (const char* refusal = record_refusal(out, p->first)) {
                reason = refusal;
                return false;
            }
            if (p->second.activation < height + (int64_t)g_pos_payout_notice) {
                reason = "bad-payout-notice";
                return false;
            }
            const auto key = std::make_pair(p->first, p->second.activation);
            if (!next.created_payouts.insert(key).second) {
                reason = "bad-payout-conflict";
                return false;
            }
            if (registry.HasPayoutAt(p->first, p->second.activation) && !next.spent_payouts.count(key)) {
                reason = "bad-payout-exists";
                return false;
            }
            next.created_record_scripts.insert(out.scriptPubKey);
        }
        // CheckPosStakeRules: a BLS registration must prove possession and,
        // from pos_stake_auth_height, carry its staking key's authorization. A
        // staker has one key within a block; below that height, also against
        // its registered key.
        if (g_pos_public_committee && StakeFromTxOut(out)) {
            auto full = ParseStakeScriptFull(out.scriptPubKey);
            if (!full || full->bls_pubkey.empty()) continue;
            const bool auth_rule = params.PosStakeAuthActiveAt(height);
            if (auth_rule) {
                if (!stake_auths_read) {
                    stake_auths = PosStakeAuths(tx);
                    stake_auths_read = true;
                }
                const PosAuthCheck auth = stake_auths ? PosVerifyStakeAuth(tx, *stake_auths, (uint32_t)(&out - tx.vout.data()), *full, params.hashGenesisBlock, height)
                                                      : PosAuthCheck::INVALID;
                if (auth != PosAuthCheck::VALID) {
                    reason = auth == PosAuthCheck::EXPIRED ? "bad-stake-bls-auth-expired" : "bad-stake-bls-auth";
                    return false;
                }
            }
            // Verify proof-of-possession (staker-bound once pos_stake_auth_height is active),
            // then per-staker conflict, then cross-staker uniqueness — matching CheckPosStakeRules.
            const bool pop_ok = auth_rule
                                    ? BlsVerifyPossessionForStaker(full->bls_pubkey, full->pubkey, full->bls_pop)
                                    : BlsVerifyPossession(full->bls_pubkey, full->bls_pop);
            if (!pop_ok) {
                reason = "bad-stake-bls-pop";
                return false;
            }
            const std::vector<unsigned char> existing = auth_rule
                                                            ? registry.GetConfigBls(full->pubkey)
                                                            : registry.GetBls(full->pubkey, /*canonical=*/false);
            if (!existing.empty() && existing != full->bls_pubkey) {
                reason = "bad-stake-bls-conflict";
                return false;
            }
            auto seen = next.bls_keys.find(full->pubkey);
            if (seen != next.bls_keys.end() && seen->second != full->bls_pubkey) {
                reason = "bad-stake-bls-conflict";
                return false;
            }
            if (auth_rule || PosFinalityActiveAt(height)) {
                if (registry.FindBlsKeyOwner(full->bls_pubkey, full->pubkey).IsValid()) {
                    reason = "bad-stake-bls-duplicate";
                    return false;
                }
                auto owner_it = next.bls_owners.find(full->bls_pubkey);
                if (owner_it != next.bls_owners.end() && owner_it->second != full->pubkey) {
                    reason = "bad-stake-bls-duplicate";
                    return false;
                }
                next.bls_owners[full->bls_pubkey] = full->pubkey;
            }
            next.bls_keys[full->pubkey] = full->bls_pubkey;
        }
    }

    // ConnectBlock, from pos_hardening_height: no issuance on an input spending
    // a supervision record, and one key rotation per asset and role per block.
    if (hardening) {
        for (size_t i = 0; i < tx.vin.size() && i < spent.size(); ++i) {
            if (!tx.vin[i].assetIssuance.IsNull() && ParseSupervisionRecordScript(spent[i].out.scriptPubKey)) {
                reason = "bad-issuance-on-supervision-record";
                return false;
            }
        }
        for (const CTxOut& out : tx.vout) {
            const auto record = ParseSupervisionRecordScript(out.scriptPubKey);
            if (record && record->IsRotation() &&
                !next.supervision_rotations.emplace(record->asset, (int)record->kind).second) {
                reason = "bad-supervision-rotation-conflict";
                return false;
            }
        }
    }

    // ConnectBlock: a pot spend must be a valid claim, from the flag day. The
    // shares follow the live registry, so a claim valid when it was admitted can
    // go stale while it waits; the template re-judges it every time.
    if (params.SplitPayoutActiveAt(height) && !CheckPosPotClaim(tx, spent, height, debug)) {
        reason = "bad-pot-claim";
        return false;
    }

    st = std::move(next);
    return true;
}

//! The mempool's script flags for the block after `tip`
//! (MemPoolAccept::PolicyScriptChecks): at least as strict as any block's, so a
//! transaction they accept cannot fail a block for its scripts.
static unsigned int NextBlockPolicyScriptFlags(const CBlockIndex* tip, const Consensus::Params& params)
{
    unsigned int flags = STANDARD_SCRIPT_VERIFY_FLAGS;
    if (DeploymentActiveAfter(tip, params, Consensus::DEPLOYMENT_DYNA_FED)) {
        flags |= SCRIPT_SIGHASH_RANGEPROOF;
    }
    if (tip != nullptr && params.SimplicityBudget4ActiveAt(tip->nHeight)) {
        flags |= SCRIPT_VERIFY_SIMPLICITY_BUDGET4;
    }
    flags = WithRecordsV2For(flags, tip ? tip->nHeight + 1 : 0, params);
    if (params.BtcPaymentActiveAt(tip ? tip->nHeight + 1 : 0)) flags |= SCRIPT_VERIFY_BTCPAYMENT;
    return flags;
}

bool CheckTemplateTxScripts(const CTransaction& tx, const CCoinsViewCache& view, const CBlockIndex* tip,
                            const Consensus::Params& params, TxValidationState& state, bool keep_cached)
{
    AssertLockHeld(cs_main);
    const unsigned int flags = NextBlockPolicyScriptFlags(tip, params);
    // ELEMENTS: a taproot signature hash commits to the genesis block, so the
    // precomputed data needs it, as the mempool's own (MemPoolAccept::Workspace).
    PrecomputedTransactionData txdata(Params().HashGenesisBlock());
    // With keep_cached a result found in the script cache stays there (and one
    // computed is stored), for transactions checked at every template.
    return CheckInputScripts(tx, state, view, flags, /*cacheSigStore=*/false, /*cacheFullScriptStore=*/keep_cached, txdata);
}

bool PosRecordSpendFailsNextBlock(const CTransaction& tx, const CCoinsViewCache& view,
                                  const CBlockIndex* tip, const Consensus::Params& params)
{
    AssertLockHeld(cs_main);
    if (!g_con_pos || params.pos_records_v2_height <= 0 || tx.IsCoinBase()) return false;
    bool spends_record = false;
    for (const CTxIn& in : tx.vin) {
        if (in.m_is_pegin) continue;
        const Coin& coin = view.AccessCoin(in.prevout);
        if (coin.IsSpent()) return false; // judged elsewhere
        if (IsSignedPosRecordScript(coin.out.scriptPubKey)) spends_record = true;
    }
    if (!spends_record) return false;
    TxValidationState state;
    return !CheckTemplateTxScripts(tx, view, tip, params, state);
}

static bool PosStakeRegistrationPopFailsNextBlock(const CTransaction& tx, int next_height,
                                                  const Consensus::Params& params)
{
    if (!g_con_pos || !g_pos_public_committee || params.pos_stake_auth_height <= 0 || tx.IsCoinBase()) {
        return false;
    }
    const bool auth_rule = params.PosStakeAuthActiveAt(next_height);
    for (const CTxOut& out : tx.vout) {
        if (!StakeFromTxOut(out)) continue;
        const auto full = ParseStakeScriptFull(out.scriptPubKey);
        if (!full || full->bls_pubkey.empty()) continue;
        const bool pop_ok = auth_rule
                                ? BlsVerifyPossessionForStaker(full->bls_pubkey, full->pubkey, full->bls_pop)
                                : BlsVerifyPossession(full->bls_pubkey, full->bls_pop);
        if (!pop_ok) return true;
    }
    return false;
}

// Recheck queued registrations against the updated registry and the rules of
// the next block. A transaction may also contain two claims to the same key.
static bool PosStakeRegistrationDuplicates(const CTransaction& tx, int height,
                                           const Consensus::Params& params)
{
    if (!g_con_pos || !g_pos_public_committee || tx.IsCoinBase() ||
        !(params.PosStakeAuthActiveAt(height) || PosFinalityActiveAt(height))) return false;
    const auto& registry = StakeRegistry::GetInstance();
    std::map<std::vector<unsigned char>, CPubKey> owners;
    for (const auto& out : tx.vout) {
        if (!StakeFromTxOut(out)) continue;
        const auto full = ParseStakeScriptFull(out.scriptPubKey);
        if (!full || full->bls_pubkey.empty()) continue;
        if (registry.FindBlsKeyOwner(full->bls_pubkey, full->pubkey).IsValid()) return true;
        if (owners.emplace(full->bls_pubkey, full->pubkey).first->second != full->pubkey) return true;
    }
    return false;
}

/** SEQUENTIA PoS: stake-registry-dependent block rules — leader election /
 *  sortition eligibility, slot time-gating, and committee membership. These
 *  belong at connect time, NOT in ContextualCheckBlock(Header): the stake
 *  registry mirrors the UTXO set of the *active tip*, and both headers
 *  (headers-first sync) and block data (parallel block download) can be
 *  accepted far ahead of — or on a different branch than — the active chain,
 *  where the registry would be the wrong stake state. ConnectBlock runs
 *  exactly in chain order, with the registry equal to the block's parent
 *  state (ConnectTip/DisconnectTip update it in lockstep). */
static bool CheckPosStakeRules(const CBlock& block, BlockValidationState& state, const CBlockIndex* pindexPrev,
                               bool fJustCheck, PosRoundCommitteeRecord* verified = nullptr)
{
    if (!g_con_pos || pindexPrev == nullptr) return true;
    std::optional<PosChallengeParts> parts = ParsePosBlockChallenge(block.proof.challenge);
    if (!parts) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-pos-challenge", "block challenge is not a PoS leader challenge");
    }
    const StakeRegistry& registry = StakeRegistry::GetInstance();
    const uint256 seed = PosSeedForChild(pindexPrev);

    // Committee BLS registrations carried by NEW staking outputs (impl spec
    // Option A phase 2, runtime registration). Verify the proof-of-possession
    // ONCE here at connect, so PosApplyBlockStake / RebuildUtxoStake (which do
    // no crypto) can trust every stored key; and enforce ONE key per staker
    // (against the staker's parent-state registration and within this block).
    // A bad PoP or a conflicting key invalidates the block, so the UTXO set
    // never holds an unverified or ambiguous committee key.
    //
    // From pos_stake_auth_height a registration also needs its staking key's
    // authorization (PosStakeAuthHash), and may replace the key of an older
    // output: the newest registering output is the one in force. That is how a
    // staker replaces any key an older output carries, and how it rotates a key
    // with no moment without one. Only one key per staker within a block, so
    // "newest" has one answer.
    const Consensus::Params& consensus = Params().GetConsensus();
    const bool hardening = consensus.PosHardeningActiveAt(pindexPrev->nHeight + 1);
    const bool finality = PosFinalityActiveAt(pindexPrev->nHeight + 1);
    if (finality && !parts->is_bls) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-pos-finality-registry");
    }
    if (hardening || g_pos_public_committee) {
        const bool auth_rule = g_pos_public_committee && consensus.PosStakeAuthActiveAt(pindexPrev->nHeight + 1);
        std::map<CPubKey, std::vector<unsigned char>> block_keys;
        std::map<std::vector<unsigned char>, CPubKey> block_bls_owners;
        for (const CTransactionRef& tx : block.vtx) {
            std::optional<PosAuthMap> auths;
            bool auths_read{false};
            for (size_t n = 0; n < tx->vout.size(); ++n) {
                const CTxOut& out = tx->vout[n];
                if (hardening && PosOutputWeightsUncompressedKey(out)) {
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-stake-uncompressed-key",
                                         "stake weight bound to an uncompressed key, which can never prove a VRF output");
                }
                if (!g_pos_public_committee || !StakeFromTxOut(out)) continue;
                auto full = ParseStakeScriptFull(out.scriptPubKey);
                if (!full || full->bls_pubkey.empty()) continue;
                if (auth_rule) {
                    if (!auths_read) {
                        auths = PosStakeAuths(*tx);
                        auths_read = true;
                    }
                    const PosAuthCheck auth = auths ? PosVerifyStakeAuth(*tx, *auths, (uint32_t)n, *full, consensus.hashGenesisBlock, pindexPrev->nHeight + 1)
                                                    : PosAuthCheck::INVALID;
                    if (auth == PosAuthCheck::EXPIRED) {
                        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-stake-bls-auth-expired", "staking output BLS authorization is past its expiry height");
                    }
                    if (auth != PosAuthCheck::VALID) {
                        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-stake-bls-auth", "staking output BLS registration is not authorized by its staking key");
                    }
                }
                const bool pop_ok = auth_rule
                                        ? BlsVerifyPossessionForStaker(full->bls_pubkey, full->pubkey, full->bls_pop)
                                        : BlsVerifyPossession(full->bls_pubkey, full->bls_pop);
                if (!pop_ok) {
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-stake-bls-pop", "staking output BLS proof-of-possession does not verify");
                }
                const std::vector<unsigned char> existing = auth_rule ? registry.GetConfigBls(full->pubkey)
                                                                      : registry.GetBls(full->pubkey, /*canonical=*/false);
                if (!existing.empty() && existing != full->bls_pubkey) {
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-stake-bls-conflict", "staking output BLS key conflicts with the staker's registered key");
                }
                auto seen = block_keys.find(full->pubkey);
                if (seen != block_keys.end() && seen->second != full->bls_pubkey) {
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-stake-bls-conflict", "two staking outputs register different BLS keys for one staker");
                }
                if (auth_rule || finality) {
                    if (registry.FindBlsKeyOwner(full->bls_pubkey, full->pubkey).IsValid()) {
                        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-stake-bls-duplicate", "staking output BLS key is already registered to another staker");
                    }
                    auto owner_it = block_bls_owners.find(full->bls_pubkey);
                    if (owner_it != block_bls_owners.end() && owner_it->second != full->pubkey) {
                        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-stake-bls-duplicate", "two stakers register the same BLS key in one block");
                    }
                    block_bls_owners[full->bls_pubkey] = full->pubkey;
                }
                block_keys[full->pubkey] = full->bls_pubkey;
            }
        }
    }

    if (!g_pos_vrf) {
        // Public-schedule mode: the leader must be the stake-weighted ranked
        // leader for this slot (rank-r may produce only r slot intervals after
        // the parent), and the committee must be exactly the elected one.
        std::optional<size_t> rank = PosRank(registry, seed, parts->leader);
        if (!rank) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-pos-leader-not-staker", "block leader is not a registered staker for this slot");
        }
        if ((int64_t)block.GetBlockTime() < (int64_t)pindexPrev->nTime + (int64_t)(*rank) * g_pos_slot_interval) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-pos-early", "block produced before the leader's slot opened");
        }
        std::vector<CPubKey> expected_committee = PosCommittee(registry, seed);
        if (expected_committee.size() <= 1) {
            if (!parts->committee.empty()) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-pos-committee", "committee certification is not enabled for this chain");
            }
        } else {
            if (parts->committee != expected_committee) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-pos-committee", "challenge committee is not the elected committee for this slot");
            }
            if (parts->quorum != PosQuorum(expected_committee.size())) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-pos-quorum", "challenge quorum is not a strict majority of the committee");
            }
        }
        return true;
    }

    // VRF sortition mode (doc/sequentia/04-proof-of-stake.md §4): the coinbase must
    // commit to the leader's VRF proof over this slot's seed; the proof's
    // output determines the leader's time-gated slot. The proof is covered by
    // the merkle root, hence by the leader's block signature, so it cannot be
    // altered without invalidating the block.
    std::optional<std::vector<unsigned char>> proof = ExtractPosVrfProof(block);
    if (!proof) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-posvrf-missing", "missing VRF sortition proof in coinbase");
    }
    const uint64_t total_weight = PosTotalWeight(registry);
    uint64_t weight = registry.GetWeight(parts->leader);
    // Cheap registration / min-stake check before the expensive VRF verify.
    if (weight == 0) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-posvrf-leader-not-staker", "block leader has no registered stake");
    }
    if (!PosIsEligibleStake(weight)) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-posvrf-leader-below-min", "block leader's stake is below the minimum to be a blocksigner");
    }
    uint256 beta;
    if (!VrfVerify(parts->leader, seed, *proof, beta)) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-posvrf-invalid", "invalid VRF sortition proof");
    }
    // Leader time-gate. From pos_exprace_height the slot comes from the
    // exponential-race sortition (split-neutral, exactly proportional); below it,
    // the legacy raw-beta slot. Both nodes on either side of the fork compute the
    // same predicate off the block's height, so they never disagree on validity.
    uint64_t slot = PosExpRaceActive(Params().GetConsensus(), pindexPrev->nHeight + 1)
                        ? PosVrfSlotExp(beta, weight, total_weight)
                        : PosVrfSlot(beta, weight, total_weight);
    if ((int64_t)block.GetBlockTime() <
        (int64_t)pindexPrev->nTime + PosSlotGateSeconds(Params().GetConsensus(), pindexPrev->nHeight + 1, slot)) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-posvrf-early", "block produced before its VRF sortition slot opened");
    }
    // Aggregate committee certification (doc 07 §6): the signer set is
    // *named by* the coinbase SEQCMT commitments (the challenge carries
    // only its 32-byte MuSig2 aggregate). Every named member must prove
    // sortition eligibility for this slot, at least a certification
    // quorum of the expected committee size must be named, and the
    // challenge's aggregate key must equal the MuSig2 aggregate of
    // exactly the named set — so the single BIP340 signature verified in
    // CheckProof is by precisely these members.
    if (!parts->agg_key.empty()) {
        std::map<CPubKey, std::vector<unsigned char>> named;
        for (const PosVrfMember& member : ExtractPosVrfMembers(block)) {
            if (!named.emplace(member.pubkey, member.proof).second) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-posvrf-member-duplicate", "duplicate committee member eligibility commitment");
            }
        }
        // Normally a strict-majority quorum must countersign. The escaping-stall
        // rule (whitepaper §3.8) relaxes this to a single member when the chain
        // has stalled — i.e. the parent chain advanced >= the escaping-stall gap
        // past the parent block's anchor — so a stuck committee cannot freeze
        // the chain. This is self-limiting: a +gap anchor requires the parent
        // chain to genuinely have produced that many blocks, which a healthy
        // (fast) SEQ chain never lets happen, and the next sub-threshold block
        // needs another gap of parent-chain progress.
        const int quorum = PosQuorum((size_t)g_pos_committee_size);
        const bool escaping_stall = g_con_bitcoin_anchor &&
            PosEscapingStallAllowed(pindexPrev->m_anchor_height, block.m_anchor_height);
        const int min_members = escaping_stall ? 1 : quorum;
        if ((int)named.size() < min_members) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-posvrf-agg-quorum", "fewer named committee members than the certification quorum");
        }
        // Escaping-stall real-time evidence (anchor.h, incident 2026-07-17): a
        // sub-quorum block must also show a parent-chain MTP gap — an anchor
        // HEIGHT gap alone is met within seconds during a difficulty-1
        // block-storm, with the chain fully alive. Only evaluated when the
        // relaxation is actually exercised (named set below quorum), so
        // certified blocks never pay the (cached) parent-daemon lookup.
        if (escaping_stall && (int)named.size() < quorum) {
            switch (CheckEscapingStallMtpGap(pindexPrev->m_anchor_hash, block.m_anchor_hash, pindexPrev->nHeight + 1)) {
            case EscapeStallTimeVerdict::ALLOWED: break;
            case EscapeStallTimeVerdict::TOO_SOON:
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-pos-escape-stall-too-soon", "sub-quorum block without the escaping-stall parent-chain time gap");
            case EscapeStallTimeVerdict::UNKNOWN:
                return state.Invalid(BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE, "pos-escape-stall-unverifiable", "cannot verify the escaping-stall parent-chain time gap");
            }
        }
        // Cap the named set before any VRF verification: a leader must not be
        // able to stuff the coinbase with bogus commitments that amplify into
        // unbounded EC work on every validator.
        if ((int)named.size() > MAX_POS_AGG_COMMITTEE_SIZE) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-posvrf-member-count", "more named committee members than the aggregate committee cap");
        }
        std::vector<CPubKey> members;
        members.reserve(named.size());
        for (const auto& [member, member_proof] : named) {
            // Cheap registration check before the expensive VRF verification
            // (an unregistered member can never pass the sortition threshold).
            if (registry.GetWeight(member) == 0) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-posvrf-member-not-selected", "named committee member was not selected by sortition for this slot");
            }
            uint256 member_beta;
            if (!VrfVerify(member, seed, member_proof, member_beta)) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-posvrf-member-invalid", "invalid committee member VRF eligibility proof");
            }
            if (!PosVrfIsCommitteeMember(member_beta, registry.GetWeight(member), total_weight)) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-posvrf-member-not-selected", "named committee member was not selected by sortition for this slot");
            }
            members.push_back(member);
        }
        std::optional<std::vector<unsigned char>> agg = MuSigAggregatePubkey(members);
        if (!agg || *agg != parts->agg_key) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-posvrf-agg-key", "challenge aggregate key does not match the named committee member set");
        }
    }
    // BLS aggregate-committee certification (doc proposals/autonomous-committee
    // §7): the committee certificate is in the proof solution (so the signed
    // block hash is member-independent). CheckProof already verified the leader
    // signature, every member's BLS proof-of-possession, and the aggregate
    // signature against the member keys. Here we add the registry-dependent
    // checks: every member must be sortition-eligible for this slot, the set is
    // deduplicated and capped, and a quorum (or, when stalled, one) must sign.
    if (parts->is_bls && g_pos_public_committee) {
        // Bitfield certificate (impl spec Option A phase 2): the members' BLS
        // keys are in the registry (a parent-tip stake-state quantity), so the
        // aggregate is verified HERE, at connect time, not in CheckProof (where
        // the registry may mirror a different branch during header sync).
        // Unsigned templates carry an empty solution and are skipped; so is any
        // block seen under fJustCheck. TestBlockValidity (the miner's
        // CreateNewBlock, and — crucially — a committee member validating a
        // leader's PROPOSAL before it will countersign) runs before the
        // certificate is assembled. A proposal carries only the leader's staging
        // signature (a single push), which is not a full bitfield certificate;
        // verifying it here would reject every proposal as malformed, so no member
        // would countersign and the committee could never advance. The real
        // certificate is verified when the assembled block actually connects
        // (fJustCheck == false); no block joins the chain via a fJustCheck pass.
        //
        // Every failure below is a failure of the CERTIFICATE, which the block
        // hash does not commit to: anyone relaying the block can swap it for a
        // garbage aggregate, a malformed bitfield, or a valid aggregate of too
        // few gossiped shares, while the same hash with its real certificate is
        // valid. So these are BLOCK_MUTATED, like a merkle mutation, and never
        // mark the hash failed: AcceptBlock leaves an unstored block unmarked,
        // and ConnectTip drops a stored body (DiscardBlockData) so the block is
        // fetched again. The relaying peer is still punished.
        if (!fJustCheck && !block.proof.solution.empty() && PosRoundCertsAt(pindexPrev->nHeight + 1)) {
            // From the round-certificate height: a quorum of precommits of
            // one round, or escape signatures on a valve-eligible block. The
            // bitfield certificate below stays the rule beneath that height.
            std::string reason;
            PosRoundCertForm form{PosRoundCertForm::QUORUM};
            PosRoundCommitteeRecord committee;
            if (PosVerifyRoundCertificate(block, pindexPrev, registry, reason, &form, &committee) < 0) {
                return state.Invalid(BlockValidationResult::BLOCK_MUTATED, reason, "invalid round-bound BLS certificate");
            }
            // The escape form is valve-eligible only with the parent-chain
            // time gap as well (anchor.h, incident 2026-07-17), whatever its
            // seats: it is never a quorum certificate.
            // The committee it was checked against, its parent's: every
            // certificate for a child of this parent, held or not, is judged by
            // it later (one entry per parent; saved with the block index).
            PosRecordRoundCommittee(committee);
            if (verified && finality) *verified = std::move(committee);
            if (form == PosRoundCertForm::ESCAPE) {
                switch (CheckEscapingStallMtpGap(pindexPrev->m_anchor_hash, block.m_anchor_hash, pindexPrev->nHeight + 1)) {
                case EscapeStallTimeVerdict::ALLOWED: break;
                case EscapeStallTimeVerdict::TOO_SOON:
                    return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-pos-escape-stall-too-soon", "escape certificate without the escaping-stall parent-chain time gap");
                case EscapeStallTimeVerdict::UNKNOWN:
                    return state.Invalid(BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE, "pos-escape-stall-unverifiable", "cannot verify the escaping-stall parent-chain time gap");
                }
            }
        } else if (!fJustCheck && !block.proof.solution.empty()) {
            std::string reason;
            const int signers = PosVerifyBitfieldCertificate(block, pindexPrev, registry, reason);
            if (signers < 0) {
                return state.Invalid(BlockValidationResult::BLOCK_MUTATED, reason, "invalid bitfield BLS certificate");
            }
            const int quorum = PosSlotQuorumAt(registry, pindexPrev->nHeight + 1);
            const bool escaping_stall = g_con_bitcoin_anchor &&
                PosEscapingStallAllowed(pindexPrev->m_anchor_height, block.m_anchor_height);
            const int min_members = escaping_stall ? 1 : quorum;
            if (signers < min_members) {
                return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-posbls-agg-quorum", "fewer BLS committee members than the certification quorum");
            }
            // Escaping-stall real-time evidence (anchor.h, incident 2026-07-17):
            // see the aggregate-MuSig2 path above for the rationale. A full
            // quorum on the same hash needs no gap, so this too judges the
            // certificate.
            if (escaping_stall && signers < quorum) {
                switch (CheckEscapingStallMtpGap(pindexPrev->m_anchor_hash, block.m_anchor_hash, pindexPrev->nHeight + 1)) {
                case EscapeStallTimeVerdict::ALLOWED: break;
                case EscapeStallTimeVerdict::TOO_SOON:
                    return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-pos-escape-stall-too-soon", "sub-quorum block without the escaping-stall parent-chain time gap");
                case EscapeStallTimeVerdict::UNKNOWN:
                    return state.Invalid(BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE, "pos-escape-stall-unverifiable", "cannot verify the escaping-stall parent-chain time gap");
                }
            }
        }
    } else if (parts->is_bls) {
        // The committee certificate lives in the proof solution. An unsigned
        // template (CreateNewBlock/TestBlockValidity) carries no certificate yet;
        // a real block's certificate (leader sig, member set, aggregate) is gated
        // by CheckProof in CheckBlockHeader before connect. So validate the
        // members' sortition eligibility only when the certificate is present.
        // The member list is part of the certificate, outside the block hash,
        // so its failures are BLOCK_MUTATED (see the bitfield form above).
        std::optional<PosBlsCertificate> cert = ParsePosBlsSolution(block.proof.solution);
        if (cert && !cert->members.empty()) {
            std::map<CPubKey, PosBlsMember> named;
            for (const PosBlsMember& member : cert->members) {
                if (!named.emplace(member.pubkey, member).second) {
                    return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-posbls-member-duplicate", "duplicate BLS committee member");
                }
            }
            // This form only exists under private threshold sortition: under the
            // public committee every BLS certificate takes the bitfield branch
            // above. So the quorum here is PosSlotQuorum, a count of members,
            // and comparing it with named.size() is the right unit; committee
            // seats (A13) never apply to this form.
            const int quorum = PosSlotQuorumAt(registry, pindexPrev->nHeight + 1);
            const bool escaping_stall = g_con_bitcoin_anchor &&
                PosEscapingStallAllowed(pindexPrev->m_anchor_height, block.m_anchor_height);
            const int min_members = escaping_stall ? 1 : quorum;
            if ((int)named.size() < min_members) {
                return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-posbls-agg-quorum", "fewer BLS committee members than the certification quorum");
            }
            // Escaping-stall real-time evidence (anchor.h, incident 2026-07-17):
            // see the aggregate-MuSig2 path above for the rationale.
            if (escaping_stall && (int)named.size() < quorum) {
                switch (CheckEscapingStallMtpGap(pindexPrev->m_anchor_hash, block.m_anchor_hash, pindexPrev->nHeight + 1)) {
                case EscapeStallTimeVerdict::ALLOWED: break;
                case EscapeStallTimeVerdict::TOO_SOON:
                    return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-pos-escape-stall-too-soon", "sub-quorum block without the escaping-stall parent-chain time gap");
                case EscapeStallTimeVerdict::UNKNOWN:
                    return state.Invalid(BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE, "pos-escape-stall-unverifiable", "cannot verify the escaping-stall parent-chain time gap");
                }
            }
            if ((int)named.size() > PosMaxCommitteeMembers()) {
                return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-posbls-member-count", "more BLS committee members than the aggregate committee cap");
            }
            // Private threshold sortition: each named member proves its own VRF
            // eligibility over the slot seed (the public-committee bitfield form
            // is handled above).
            for (const auto& [member, entry] : named) {
                if (registry.GetWeight(member) == 0) {
                    return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-posbls-member-not-selected", "BLS committee member was not selected by sortition for this slot");
                }
                uint256 member_beta;
                if (!VrfVerify(member, seed, entry.proof, member_beta)) {
                    return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-posbls-member-invalid", "invalid BLS committee member VRF eligibility proof");
                }
                if (!PosVrfIsCommitteeMember(member_beta, registry.GetWeight(member), total_weight)) {
                    return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-posbls-member-not-selected", "BLS committee member was not selected by sortition for this slot");
                }
            }
        }
    }
    // Committee certification under private sortition: every committee
    // member the challenge claims must carry a coinbase eligibility
    // commitment whose VRF proof verifies over the slot seed and whose
    // output passes the sortition membership threshold. The committee
    // signatures themselves are enforced by the challenge script
    // (CheckProof). See doc/sequentia/04-proof-of-stake.md.
    if (!parts->committee.empty()) {
        std::map<CPubKey, std::vector<unsigned char>> claimed;
        for (const PosVrfMember& member : ExtractPosVrfMembers(block)) {
            claimed.emplace(member.pubkey, member.proof);
        }
        for (const CPubKey& member : parts->committee) {
            auto it = claimed.find(member);
            if (it == claimed.end()) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-posvrf-member-missing", "committee member lacks a coinbase eligibility commitment");
            }
            uint256 member_beta;
            if (!VrfVerify(member, seed, it->second, member_beta)) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-posvrf-member-invalid", "invalid committee member VRF eligibility proof");
            }
            if (!PosVrfIsCommitteeMember(member_beta, registry.GetWeight(member), total_weight)) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-posvrf-member-not-selected", "claimed committee member was not selected by sortition for this slot");
            }
        }
    }
    return true;
}

//! SEQUENTIA: authoritatively validate a freshly-accepted PoS block against the
//! stake registry as of its parent, at accept time, for a block that builds on
//! the active tip OR is a SIBLING of it (parent == tip->pprev). The global
//! registry tracks the tip; for a sibling we temporarily revert the tip's stake
//! — an exact inverse (see PosApply/RevertBlockStake) — to recreate the parent
//! state, run CheckPosStakeRules, then restore. This closes the forged-sibling
//! vector: a bogus-leader / fake-committee sibling is rejected (peer punished)
//! before it is written to disk or given a fork-choice key, instead of being
//! stored and silently driving reorg churn. A sibling that fails for its (fixed)
//! parent is objectively invalid regardless of later reorgs, so a permanent
//! BLOCK_FAILED mark by the caller is correct. Deeper forks (parent is neither
//! the tip nor its parent), or any disk-read failure, cannot be cheaply
//! reconstructed here and are deferred to connect time as before — they carry
//! less work (lower height) and their fork-choice keys are clamped, so they
//! cannot churn the tip. Returns true if validated OK (or deferred); on a real
//! violation sets `state` and returns false.
static bool CheckPosStakeRulesAtAccept(const CBlock& block, BlockValidationState& state,
                                       const CBlockIndex* pindexParent, const CBlockIndex* tip,
                                       const Consensus::Params& /*params*/)
{
    AssertLockHeld(cs_main);
    if (!g_con_pos || tip == nullptr || pindexParent == nullptr) return true;
    // Only validate at accept time when the block builds directly on the active
    // tip: that is the one case where the global stake registry provably equals
    // this block's parent state, so the verdict is authoritative and identical
    // on every node. Everything else (siblings, deeper forks) is deferred to
    // connect time, where the registry is again synced to the block's parent.
    //
    // NOTE: an earlier version also validated tip-SIBLINGS here by temporarily
    // reverting the tip's stake to recreate the parent registry. That produced a
    // verdict that could differ from the direct tip-child path (a node seeing a
    // block as a sibling rejected it while a node seeing it as a tip-child
    // accepted it), causing consensus divergence and wrongful peer bans
    // (`feature_pos_stake`). The DoS it targeted (forged equal-work siblings) is
    // bounded — resource-only, pruning-reclaimed — and is mitigated by the
    // clamped/deduped fork-choice keys (SetPosForkChoiceKeys); fully closing it
    // needs a determinism-safe sibling check (doc 11 §1) and is deferred.
    if (pindexParent == tip) {
        // Accept-time check of a fully-formed block: enforce the certificate
        // (fJustCheck=false). Proposals never reach here — they are validated via
        // TestBlockValidity, not AcceptBlock.
        return CheckPosStakeRules(block, state, pindexParent, /*fJustCheck=*/false); // registry == parent
    }
    return true; // defer to connect time
}

int PosCertificateMembers(const CBlockHeader& header, int height)
{
    std::optional<PosChallengeParts> parts = ParsePosBlockChallenge(header.proof.challenge);
    if (!parts || !parts->is_bls) return 0;
    if (g_pos_public_committee && PosRoundCertsAt(height)) {
        // Round-bound forms: the seats either form carries. Whether they
        // certify is the form's, not the count's (PosRoundCertFormAt).
        if (auto cert = ParsePosRoundCertSolution(header.proof.solution)) return cert->seats;
        return 0;
    }
    if (g_pos_public_committee) {
        // Bitfield certificate: the seats it carries, else the signer count.
        if (auto cert = ParsePosBlsBitfieldSolution(header.proof.solution)) {
            return cert->seats >= 0 ? cert->seats : PosBitfieldPopcount(cert->bitfield);
        }
        return 0;
    }
    std::set<CPubKey> distinct;
    if (auto cert = ParsePosBlsSolution(header.proof.solution)) {
        for (const PosBlsMember& m : cert->members) distinct.insert(m.pubkey);
    }
    return (int)distinct.size();
}

//! SEQUENTIA: compute and store the PoS fork-choice keys (whitepaper §3.8) on a
//! freshly accepted block: the countersignature count of the certificate it
//! arrived with (raised later only by a fuller certificate for the same block,
//! PosUpgradeCertificate), whether that certificate carries its parent's certification
//! quorum (CBlockIndex::m_pos_certified), and the leader's VRF score over the
//! slot seed. Called before the block enters setBlockIndexCandidates; the
//! certified answer may later be settled when the block connects, and is
//! re-derived for every block at startup (PosRefreshCertifiedKeys), each time
//! with the candidate sets kept consistent. No-op for non-PoS chains /
//! unrecognized challenges.
static void SetPosForkChoiceKeys(ChainstateManager& chainman, CBlockIndex* pindex, const CBlock& block)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    if (!g_con_pos || pindex == nullptr || pindex->pprev == nullptr || PosFinalityActiveAt(pindex->nHeight)) return;
    std::optional<PosChallengeParts> parts = ParsePosBlockChallenge(block.proof.challenge);
    if (!parts) return;
    // Countersigners: the named committee (agg form: the SEQCMT set; multisig
    // form: the listed members). Leader-only blocks have none. More is better.
    //
    // SECURITY: this key drives same-height fork choice but is computed from the
    // block body *before* committee certification is verified (the authoritative
    // CheckPosStakeRules runs at connect time, and at accept time only for
    // tip-children / tip-siblings). A forged sibling could otherwise claim an
    // arbitrary member count to outrank the honest tip and force reorg churn. So
    // we (a) count only DISTINCT members and (b) clamp to the protocol maximum
    // MAX_POS_AGG_COMMITTEE_SIZE — an attacker can never claim more "weight"
    // than a real full committee. (The multisig form's member set is already
    // deduped and capped by ParsePosBlockChallenge.) Full mitigation of forged
    // siblings is the accept-time fork validation in AcceptBlock.
    size_t count;
    if (!parts->agg_key.empty()) {
        const std::vector<PosVrfMember> members = ExtractPosVrfMembers(block);
        std::set<CPubKey> distinct;
        for (const PosVrfMember& m : members) distinct.insert(m.pubkey);
        count = distinct.size();
    } else if (parts->is_bls) {
        count = (size_t)PosCertificateMembers(block, pindex->nHeight);
    } else {
        count = parts->committee.size();
    }
    pindex->m_pos_countersigs = (uint16_t)std::min<size_t>(count, (size_t)PosMaxCommitteeMembers());
    // From the round-certificate height the form decides (PosJudgeCertified);
    // the index entry is written with the block data, as below. The index
    // proof becomes the body's: the block hash does not cover the certificate,
    // so the header that created the entry may carry another form (an escape
    // form, or a garbage one relayed first), and the index must not serve, in
    // getblockheader and in every headers message, a certificate other than
    // the one its status judges the block by.
    // What a reader can assume: the proof is the measured body's, as unverified
    // as that body until it connects. A body that then fails at connect leaves
    // its proof here (DiscardBlockData does not put the earlier one back): the
    // entry is marked failed, so it is neither on the active chain nor served or
    // announced (headers walk the active chain), and only getblockheader on that
    // failed hash shows it, until another body is measured.
    if (g_pos_public_committee && PosRoundCertsAt(pindex->nHeight) &&
        pindex->get_proof().solution != block.proof.solution) {
        (void)pindex->SetProofSolution(block.proof.solution);
    }
    (void)PosNoteRoundCertForm(pindex, block);
    // Certified against the quorum of the parent's stake state, never this
    // node's tip: provisional when that quorum is not known yet. The index
    // entry is written with the block data (ReceivedBlockTransactions).
    (void)PosRecordCertified(chainman, pindex, PosQuorumAfter(pindex->pprev));
    // Leader VRF score (the top 64 bits of beta; lower is better). Registry-
    // independent: it only needs the leader key and the slot seed.
    if (g_pos_vrf) {
        if (auto proof = ExtractPosVrfProof(block)) {
            uint256 seed = PosSeedForChild(pindex->pprev);
            uint256 beta;
            if (VrfVerify(parts->leader, seed, *proof, beta)) {
                pindex->m_pos_vrf_score = beta.GetUint64(3);
            }
        }
    }
}

/** Apply the effects of this block (with given index) on the UTXO set represented by coins.
 *  Validity checks that depend on the UTXO set are also done; ConnectBlock()
 *  can fail if those validity checks fail (among other reasons). */
bool CChainState::ConnectBlock(const CBlock& block, BlockValidationState& state, CBlockIndex* pindex,
                  CCoinsViewCache& view, std::set<std::pair<uint256, COutPoint>>* setPeginsSpent, bool fJustCheck, bool check_pos_rules,
                  CBlockUndo* scratch_undo)
{
    AssertLockHeld(cs_main);
    assert(pindex);

    uint256 block_hash{block.GetHash()};
    assert(*pindex->phashBlock == block_hash);

    int64_t nTimeStart = GetTimeMicros();

    // verify that the view's current state corresponds to the previous block
    uint256 hashPrevBlock = pindex->pprev == nullptr ? uint256() : pindex->pprev->GetBlockHash();
    assert(hashPrevBlock == view.GetBestBlock());

    const Consensus::Params& consensusParams = m_params.GetConsensus();
    // Add genesis outputs but don't validate.
    if (block_hash == consensusParams.hashGenesisBlock) {
        if (!fJustCheck) {
            if (consensusParams.connect_genesis_outputs) {
                for (const auto& tx : block.vtx) {
                    // Directly add new coins to DB
                    AddCoins(view, *tx, 0);
                }
            }
            view.SetBestBlock(pindex->GetBlockHash());
        }
        nBlocksTotal++;
        return true;
    }

    // Check it again in case a previous version let a bad block in
    // NOTE: We don't currently (re-)invoke ContextualCheckBlock() or
    // ContextualCheckBlockHeader() here. This means that if we add a new
    // consensus rule that is enforced in one of those two functions, then we
    // may have let in a block that violates the rule prior to updating the
    // software, and we would NOT be enforcing the rule here. Fully solving
    // upgrade from one software version to the next after a consensus rule
    // change is potentially tricky and issue-specific (see NeedsRedownload()
    // for one approach that was used for BIP 141 deployment).
    // Also, currently the rule against blocks more than 2 hours in the future
    // is enforced in ContextualCheckBlockHeader(); we wouldn't want to
    // re-enforce that rule here (at least until we make it impossible for
    // GetAdjustedTime() to go backward).
    if (!CheckBlock(block, state, m_params.GetConsensus(), !fJustCheck, !fJustCheck)) {
        if (state.GetResult() == BlockValidationResult::BLOCK_MUTATED && !scratch_undo) {
            // We don't write down blocks to disk if they may have been
            // corrupted, so this should be impossible unless we're having hardware
            // problems.
            return AbortNode(state, "Corrupt block found indicating potential hardware failure; shutting down");
        }
        return error("%s: Consensus::CheckBlock: %s", __func__, state.ToString());
    }

    nBlocksTotal++;

    // SEQUENTIA PoS: leader election / sortition eligibility against the
    // stake registry, which here — and only here — matches the block's parent
    // state (see CheckPosStakeRules). Skipped by VerifyDB's reconnect pass,
    // which runs with the registry still at the tip.
    PosRoundCommitteeRecord current;
    if (check_pos_rules && !CheckPosStakeRules(block, state, pindex->pprev, fJustCheck, &current)) {
        return error("%s: CheckPosStakeRules: %s", __func__, state.ToString());
    }

    // Check that all non-zero policyAsset coinbase outputs pay to the required destination
    const CScript& mandatory_coinbase_destination = m_params.GetConsensus().mandatory_coinbase_destination;
    if (mandatory_coinbase_destination != CScript()) {
        for (auto& txout : block.vtx[0]->vout) {
            bool mustPay = !txout.nValue.IsExplicit() || txout.nValue.GetAmount() != 0;
            if (mustPay && txout.nAsset.GetAsset() == policyAsset && txout.scriptPubKey != mandatory_coinbase_destination) {
                LogPrintf("ERROR: ConnectBlock(): Coinbase outputs didn't match required scriptPubKey\n");
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-coinbase-txos");
            }
        }
    }

    // SEQUENTIA PoS: the elected leader is the block producer and, since there is
    // no block subsidy (genesis_subsidy = 0), is paid only in the transaction
    // fees of the block it leads (01-architecture.md, 06-tokenomics-and-launch.md).
    // Bind every fee-bearing coinbase output — in any asset, the open fee market
    // accumulates one output per fee asset — to the leader's own key, so fees can
    // never be diverted to a third party or to an anyone-can-spend script that any
    // wallet would claim. The leader is taken from the block's own proof challenge
    // (already proven sortition-eligible by CheckPosStakeRules above). Gated by
    // pos_coinbase_leader_height to grandfather pre-rule blocks an already-running
    // chain produced before this rule activated. Zero-value commitment/OP_RETURN
    // outputs (SEQCMT/SEQBLS/VRF, witness commitment) carry no value and are exempt.
    //
    // The payee comes from the stake registry (payout policies, delegators), so
    // like the other registry rules it is skipped by VerifyDB's reconnect pass
    // (check_pos_rules false), whose registry is the tip's: judged against it,
    // a historical block whose producer has since announced a policy failed,
    // and -checklevel=4 reported a healthy chain as corrupt.
    if (g_con_pos && check_pos_rules && pindex->nHeight >= m_params.GetConsensus().pos_coinbase_leader_height) {
        if (std::optional<PosChallengeParts> parts = ParsePosBlockChallenge(block.proof.challenge); parts && parts->leader.IsValid()) {
            // The leader is paid unless it has committed a payout policy, which
            // may redirect the reward (DIRECT) or hand it to one of its
            // delegators drawn by stake weight (LOTTERY). The producer builds the
            // coinbase from this same function, so the two cannot disagree.
            const uint256 payout_seed = PosPayoutSeedForChild(pindex->pprev);
            const CScript required_script = PosRequiredCoinbaseScript(parts->leader, pindex->nHeight, payout_seed);
            for (const auto& txout : block.vtx[0]->vout) {
                const bool mustPay = !txout.nValue.IsExplicit() || txout.nValue.GetAmount() != 0;
                if (mustPay && txout.scriptPubKey != required_script) {
                    LogPrintf("ERROR: ConnectBlock(): coinbase fee output does not pay the required payee\n");
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-coinbase-not-leader");
                }
            }
        }
    }

    bool fScriptChecks = true;
    if (!hashAssumeValid.IsNull()) {
        // We've been configured with the hash of a block which has been externally verified to have a valid history.
        // A suitable default value is included with the software and updated from time to time.  Because validity
        //  relative to a piece of software is an objective fact these defaults can be easily reviewed.
        // This setting doesn't force the selection of any particular chain but makes validating some faster by
        //  effectively caching the result of part of the verification.
        BlockMap::const_iterator  it = m_blockman.m_block_index.find(hashAssumeValid);
        if (it != m_blockman.m_block_index.end()) {
            if (it->second->GetAncestor(pindex->nHeight) == pindex &&
                pindexBestHeader->GetAncestor(pindex->nHeight) == pindex &&
                pindexBestHeader->nChainWork >= nMinimumChainWork) {
                // This block is a member of the assumed verified chain and an ancestor of the best header.
                // Script verification is skipped when connecting blocks under the
                // assumevalid block. Assuming the assumevalid block is valid this
                // is safe because block merkle hashes are still computed and checked,
                // Of course, if an assumed valid block is invalid due to false scriptSigs
                // this optimization would allow an invalid chain to be accepted.
                // The equivalent time check discourages hash power from extorting the network via DOS attack
                //  into accepting an invalid block through telling users they must manually set assumevalid.
                //  Requiring a software change or burying the invalid block, regardless of the setting, makes
                //  it hard to hide the implication of the demand.  This also avoids having release candidates
                //  that are hardly doing any signature verification at all in testing without having to
                //  artificially set the default assumed verified block further back.
                // The test against nMinimumChainWork prevents the skipping when denied access to any chain at
                //  least as good as the expected chain.
                fScriptChecks = (GetBlockProofEquivalentTime(*pindexBestHeader, *pindex, *pindexBestHeader, m_params.GetConsensus()) <= 60 * 60 * 24 * 7 * 2);
            }
        }
    }

    int64_t nTime1 = GetTimeMicros(); nTimeCheck += nTime1 - nTimeStart;
    assert(nBlocksTotal > 0);
    LogPrint(BCLog::BENCH, "    - Sanity checks: %.2fms [%.2fs (%.2fms/blk)]\n", MILLI * (nTime1 - nTimeStart), nTimeCheck * MICRO, nTimeCheck * MILLI / nBlocksTotal);

    // Do not allow blocks that contain transactions which 'overwrite' older transactions,
    // unless those are already completely spent.
    // If such overwrites are allowed, coinbases and transactions depending upon those
    // can be duplicated to remove the ability to spend the first instance -- even after
    // being sent to another address.
    // See BIP30, CVE-2012-1909, and http://r6.ca/blog/20120206T005236Z.html for more information.
    // This rule was originally applied to all blocks with a timestamp after March 15, 2012, 0:00 UTC.
    // Now that the whole chain is irreversibly beyond that time it is applied to all blocks except the
    // two in the chain that violate it. This prevents exploiting the issue against nodes during their
    // initial block download.
    bool fEnforceBIP30 = !((pindex->nHeight==91842 && pindex->GetBlockHash() == uint256S("0x00000000000a4d0a398161ffc163c503763b1f4360639393e0e4c8e300e0caec")) ||
                           (pindex->nHeight==91880 && pindex->GetBlockHash() == uint256S("0x00000000000743f190a18c5577a3c2d2a1f610ae9601ac046a38084ccb7cd721")));

    // Once BIP34 activated it was not possible to create new duplicate coinbases and thus other than starting
    // with the 2 existing duplicate coinbase pairs, not possible to create overwriting txs.  But by the
    // time BIP34 activated, in each of the existing pairs the duplicate coinbase had overwritten the first
    // before the first had been spent.  Since those coinbases are sufficiently buried it's no longer possible to create further
    // duplicate transactions descending from the known pairs either.
    // If we're on the known chain at height greater than where BIP34 activated, we can save the db accesses needed for the BIP30 check.

    // BIP34 requires that a block at height X (block X) has its coinbase
    // scriptSig start with a CScriptNum of X (indicated height X).  The above
    // logic of no longer requiring BIP30 once BIP34 activates is flawed in the
    // case that there is a block X before the BIP34 height of 227,931 which has
    // an indicated height Y where Y is greater than X.  The coinbase for block
    // X would also be a valid coinbase for block Y, which could be a BIP30
    // violation.  An exhaustive search of all mainnet coinbases before the
    // BIP34 height which have an indicated height greater than the block height
    // reveals many occurrences. The 3 lowest indicated heights found are
    // 209,921, 490,897, and 1,983,702 and thus coinbases for blocks at these 3
    // heights would be the first opportunity for BIP30 to be violated.

    // The search reveals a great many blocks which have an indicated height
    // greater than 1,983,702, so we simply remove the optimization to skip
    // BIP30 checking for blocks at height 1,983,702 or higher.  Before we reach
    // that block in another 25 years or so, we should take advantage of a
    // future consensus change to do a new and improved version of BIP34 that
    // will actually prevent ever creating any duplicate coinbases in the
    // future.
    static constexpr int BIP34_IMPLIES_BIP30_LIMIT = 1983702;

    // There is no potential to create a duplicate coinbase at block 209,921
    // because this is still before the BIP34 height and so explicit BIP30
    // checking is still active.

    // The final case is block 176,684 which has an indicated height of
    // 490,897. Unfortunately, this issue was not discovered until about 2 weeks
    // before block 490,897 so there was not much opportunity to address this
    // case other than to carefully analyze it and determine it would not be a
    // problem. Block 490,897 was, in fact, mined with a different coinbase than
    // block 176,684, but it is important to note that even if it hadn't been or
    // is remined on an alternate fork with a duplicate coinbase, we would still
    // not run into a BIP30 violation.  This is because the coinbase for 176,684
    // is spent in block 185,956 in transaction
    // d4f7fbbf92f4a3014a230b2dc70b8058d02eb36ac06b4a0736d9d60eaa9e8781.  This
    // spending transaction can't be duplicated because it also spends coinbase
    // 0328dd85c331237f18e781d692c92de57649529bd5edf1d01036daea32ffde29.  This
    // coinbase has an indicated height of over 4.2 billion, and wouldn't be
    // duplicatable until that height, and it's currently impossible to create a
    // chain that long. Nevertheless we may wish to consider a future soft fork
    // which retroactively prevents block 490,897 from creating a duplicate
    // coinbase. The two historical BIP30 violations often provide a confusing
    // edge case when manipulating the UTXO and it would be simpler not to have
    // another edge case to deal with.

    // testnet3 has no blocks before the BIP34 height with indicated heights
    // post BIP34 before approximately height 486,000,000. After block
    // 1,983,702 testnet3 starts doing unnecessary BIP30 checking again.
    assert(pindex->pprev);
    CBlockIndex* pindexBIP34height = pindex->pprev->GetAncestor(m_params.GetConsensus().BIP34Height);
    //Only continue to enforce if we're below BIP34 activation height or the block hash at that height doesn't correspond.
    fEnforceBIP30 = fEnforceBIP30 && (!pindexBIP34height || !(pindexBIP34height->GetBlockHash() == m_params.GetConsensus().BIP34Hash));

    // TODO: Remove BIP30 checking from block height 1,983,702 on, once we have a
    // consensus change that ensures coinbases at those heights cannot
    // duplicate earlier coinbases.
    if (fEnforceBIP30 || pindex->nHeight >= BIP34_IMPLIES_BIP30_LIMIT) {
        for (const auto& tx : block.vtx) {
            for (size_t o = 0; o < tx->vout.size(); o++) {
                if (view.HaveCoin(COutPoint(tx->GetHash(), o))) {
                    LogPrintf("ERROR: ConnectBlock(): tried to overwrite transaction\n");
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-txns-BIP30");
                }
            }
        }
    }

    // Enforce BIP68 (sequence locks)
    int nLockTimeFlags = 0;
    if (DeploymentActiveAt(*pindex, m_params.GetConsensus(), Consensus::DEPLOYMENT_CSV)) {
        nLockTimeFlags |= LOCKTIME_VERIFY_SEQUENCE;
    }

    // Get the script flags for this block
    unsigned int flags = GetBlockScriptFlags(pindex, m_params.GetConsensus());

    int64_t nTime2 = GetTimeMicros(); nTimeForks += nTime2 - nTime1;
    LogPrint(BCLog::BENCH, "    - Fork checks: %.2fms [%.2fs (%.2fms/blk)]\n", MILLI * (nTime2 - nTime1), nTimeForks * MICRO, nTimeForks * MILLI / nBlocksTotal);

    CBlockUndo blockundo;

    // Precomputed transaction data pointers must not be invalidated
    // until after `control` has run the script checks (potentially
    // in multiple threads). Preallocate the vector size so a new allocation
    // doesn't invalidate pointers into the vector, and keep txsdata in scope
    // for as long as `control`.
    //
    // Because `control` is declared before `txsdata`, its destructor (which
    // waits on the queue) would run after `txsdata` is destroyed on any
    // early return, leaving queued script checks with dangling txdata
    // pointers. Between the first control.Add() and control.Wait() below,
    // validation failures must therefore set `state` and break out of the
    // loop instead of returning early, so that control.Wait() always runs
    // while `txsdata` is still alive.
    CCheckQueueControl<CCheck> control(fScriptChecks && g_parallel_script_checks ? &scriptcheckqueue : nullptr);
    std::vector<PrecomputedTransactionData> txsdata;
    for (unsigned int i = 0; i< block.vtx.size(); i++ ){
        txsdata.push_back(PrecomputedTransactionData(m_params.HashGenesisBlock()));
    }

    std::vector<int> prevheights;
    std::set<uint256> btcpay_blocks; // SEQUENTIA: distinct Bitcoin blocks proven in this block
    int64_t btcpay_micros = 0;
    CAmountMap fee_map;
    int nInputs = 0;
    int64_t nSigOpsCost = 0;
    blockundo.vtxundo.reserve(block.vtx.size() - 1);

    // ELEMENTS:

    // Enforce PAK post-dynafed
    if (m_params.GetEnforcePak() && !block.m_dynafed_params.IsNull()) {
        // GetActivePAKList computes for the following block, so use previous index
        CPAKList paklist = GetActivePAKList(pindex->pprev, m_params.GetConsensus());
        for (const auto& tx : block.vtx) {
            if (!IsPAKValidTx(*tx, paklist, m_params.ParentGenesisBlockHash(), m_params.GetConsensus().pegged_asset)) {
                LogPrintf("ERROR: ConnectBlock(): Bad PAK transaction\n");
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-pak-tx");
            }
        }
    }

    // Used when ConnectBlock() results are unneeded for mempool ejection
    std::set<std::pair<uint256, COutPoint>> setPeginsSpentDummy;

    // Used when checking peg-ins
    const auto& fedpegscripts = GetValidFedpegScripts(pindex, m_params.GetConsensus(), false /* nextblock_validation */);

    for (unsigned int i = 0; i < block.vtx.size(); i++)
    {
        if (!state.IsValid()) break;
        const CTransaction &tx = *(block.vtx[i]);

        nInputs += tx.vin.size();

        if (!tx.IsCoinBase())
        {
            std::vector<CCheck*> vChecks;
            bool fCacheResults = fJustCheck || scratch_undo; /* Don't cache results if we're actually connecting blocks (still consult the cache, though) */
            TxValidationState tx_state;
            if (!Consensus::CheckTxInputs(tx, tx_state, view, pindex->nHeight, fee_map,
                        setPeginsSpent == NULL ? setPeginsSpentDummy : *setPeginsSpent,
                        g_parallel_script_checks ? &vChecks : NULL, fCacheResults, fScriptChecks, fedpegscripts)) {
                // Any transaction validation failure in ConnectBlock is a block consensus failure
                state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                        tx_state.GetRejectReason(), tx_state.GetDebugMessage());
                LogPrintf("ERROR: %s: Consensus::CheckTxInputs: %s, %s\n", __func__, tx.GetHash().ToString(), state.ToString());
                break;
            }
            control.Add(vChecks);

            // SEQUENTIA two-step unbonding (params.h): stake leaves only through
            // an unbonding output, which unlocks only after the checkpoint depth
            // of parent-chain blocks has passed since the block that created it.
            if (g_con_pos && m_params.GetConsensus().PosUnbondingActiveAt(pindex->nHeight)) {
                const bool by_anchor = g_con_bitcoin_anchor;
                const int spend_anchor = by_anchor ? (int)pindex->m_anchor_height : pindex->nHeight;
                const auto anchor_at = [pindex, by_anchor](int h) -> int {
                    const CBlockIndex* a = (h >= 0 && h <= pindex->nHeight) ? pindex->GetAncestor(h) : nullptr;
                    if (!a) return -1;
                    return by_anchor ? (int)a->m_anchor_height : h;
                };
                std::string reason;
                if (!CheckPosUnbondingTx(tx, view, spend_anchor, anchor_at,
                                         m_params.GetConsensus().pos_unbond_anchor_depth, reason)) {
                    LogPrintf("ERROR: %s: %s in tx %s\n", __func__, reason, tx.GetHash().ToString());
                    state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, reason);
                    break;
                }
            }

            if (!MoneyRange(fee_map)) {
                LogPrintf("ERROR: %s: accumulated fee in the block out of range.\n", __func__);
                state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-txns-accumulated-fee-outofrange");
                break;
            }

            // Check that transaction is BIP68 final
            // BIP68 lock checks (as opposed to nLockTime checks) must
            // be in ConnectBlock because they require the UTXO set
            prevheights.resize(tx.vin.size());
            for (size_t j = 0; j < tx.vin.size(); j++) {
                if (tx.vin[j].m_is_pegin) {
                    prevheights[j] = -1;
                } else {
                    prevheights[j] = view.AccessCoin(tx.vin[j].prevout).nHeight;
                }
            }

            if (!SequenceLocks(tx, nLockTimeFlags, prevheights, *pindex)) {
                LogPrintf("ERROR: %s: contains a non-BIP68-final transaction\n", __func__);
                state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-txns-nonfinal");
                break;
            }

            // SEQUENTIA: the proof of a bitcoin payment and the anchor floor.
            if (m_params.GetConsensus().BtcPaymentActiveAt(pindex->nHeight)) {
                std::string reason;
                const int64_t t_btcpay = GetTimeMicros();
                const BtcPayVerdict v = CheckTxBtcPaymentRecords(tx, view, pindex, /*in_block=*/true,
                                                                 pindex->m_anchor_height, pindex->m_anchor_hash,
                                                                 &btcpay_blocks, reason);
                btcpay_micros += GetTimeMicros() - t_btcpay;
                if (v != BtcPayVerdict::OK) {
                    LogPrintf("ERROR: %s: %s in tx %s\n", __func__, reason, tx.GetHash().ToString());
                    state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, reason);
                    break;
                }
            }
        }

        // GetTransactionSigOpCost counts 3 types of sigops:
        // * legacy (always)
        // * p2sh (when P2SH enabled in flags and excludes coinbase)
        // * witness (when witness enabled in flags and excludes coinbase)
        nSigOpsCost += GetTransactionSigOpCost(tx, view, flags);
        if (nSigOpsCost > MAX_BLOCK_SIGOPS_COST) {
            LogPrintf("ERROR: ConnectBlock(): too many sigops\n");
            state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-blk-sigops");
            break;
        }

        if (!tx.IsCoinBase())
        {
            std::vector<CCheck*> vChecks;
            bool fCacheResults = fJustCheck || scratch_undo; /* Don't cache results if we're actually connecting blocks (still consult the cache, though) */
            TxValidationState tx_state;
            if (fScriptChecks && !CheckInputScripts(tx, tx_state, view, flags, fCacheResults, fCacheResults, txsdata[i], g_parallel_script_checks ? &vChecks : nullptr)) {
                // Any transaction validation failure in ConnectBlock is a block consensus failure
                state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                              tx_state.GetRejectReason(), tx_state.GetDebugMessage());
                LogPrintf("ERROR: ConnectBlock(): CheckInputScripts on %s failed with %s\n",
                    tx.GetHash().ToString(), state.ToString());
                break;
            }
            control.Add(vChecks);
        }

        CTxUndo undoDummy;
        if (i > 0) {
            blockundo.vtxundo.push_back(CTxUndo());
        }
        UpdateCoins(tx, view, i == 0 ? undoDummy : blockundo.vtxundo.back(), pindex->nHeight);

    }
    if (!btcpay_blocks.empty()) {
        LogPrint(BCLog::BENCH, "    - BtcPayment: %u distinct proven Bitcoin blocks checked in %.2fms\n",
                 (unsigned)btcpay_blocks.size(), 0.001 * btcpay_micros);
    }
    int64_t nTime3 = GetTimeMicros(); nTimeConnect += nTime3 - nTime2;
    LogPrint(BCLog::BENCH, "      - Connect %u transactions: %.2fms (%.3fms/tx, %.3fms/txin) [%.2fs (%.2fms/blk)]\n", (unsigned)block.vtx.size(), MILLI * (nTime3 - nTime2), MILLI * (nTime3 - nTime2) / block.vtx.size(), nInputs <= 1 ? 0 : MILLI * (nTime3 - nTime2) / (nInputs-1), nTimeConnect * MICRO, nTimeConnect * MILLI / nBlocksTotal);

    // SEQUENTIA delegation: at most ONE unspent delegation record per controller.
    // The registry resolves a controller's signer by a plain UTXO-set lookup, so
    // two live records for one controller would make the block-signing rights --
    // and thus the leader election -- ambiguous and node-dependent. A rotation is
    // legal: it spends the old record and creates the new one. The record's
    // script already restricts spending to the controller, so only the stake's
    // owner can re-point or reclaim it.
    //
    // Enforced for TestBlockValidity too (fJustCheck): there the registry is
    // the tip's, which is the template's or proposal's parent state, and a
    // producer or countersigner that skipped these rules would build or certify
    // a block that then dies at connect. Not for VerifyDB's reconnect pass
    // (check_pos_rules false), whose registry is the tip's rather than the
    // historical block's parent state.
    if (g_con_pos && check_pos_rules && state.IsValid()) {
        std::set<CPubKey> spent_records;
        for (const CTxUndo& txundo : blockundo.vtxundo) {
            for (const Coin& coin : txundo.vprevout) {
                if (auto deleg = DelegationFromTxOut(coin.out)) spent_records.insert(deleg->first);
            }
        }
        const StakeRegistry& registry = StakeRegistry::GetInstance();
        std::set<CPubKey> created_records;
        for (const CTransactionRef& tx : block.vtx) {
            if (!state.IsValid()) break;
            for (const CTxOut& out : tx->vout) {
                auto deleg = DelegationFromTxOut(out);
                if (!deleg) continue;
                if (!created_records.insert(deleg->first).second) {
                    state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-delegation-conflict",
                                  "two delegation records for one controller in a block");
                    break;
                }
                if (registry.HasDelegation(deleg->first) && !spent_records.count(deleg->first)) {
                    state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-delegation-exists",
                                  "delegation record for a controller that already has one unspent");
                    break;
                }
            }
        }

        // SEQUENTIA payout policies: a newly announced policy must not bind for
        // at least g_pos_payout_notice blocks. A delegator can leave a pool
        // unilaterally and instantly, so this notice is what makes auditing a
        // pool before delegating to it meaningful: an operator cannot redirect
        // the rewards to itself and collect before its delegators can react.
        // Two unspent records sharing a (signer, activation) would make the
        // policy in force at that height ambiguous.
        std::set<std::pair<CPubKey, int64_t>> spent_payouts;
        for (const CTxUndo& txundo : blockundo.vtxundo) {
            for (const Coin& coin : txundo.vprevout) {
                if (auto p = PayoutFromTxOut(coin.out)) spent_payouts.emplace(p->first, p->second.activation);
            }
        }
        std::set<std::pair<CPubKey, int64_t>> created_payouts;
        for (const CTransactionRef& tx : block.vtx) {
            if (!state.IsValid()) break;
            for (const CTxOut& out : tx->vout) {
                auto p = PayoutFromTxOut(out);
                if (!p) continue;
                // A split record below its flag day is inert on every node that
                // lacks the mode, which accepts any block containing one.
                // Enforcing these rules on it here would reject that block and
                // fork off the very chain the flag day exists to keep us on.
                if (p->second.mode == PosPayoutMode::SPLIT &&
                    !m_params.GetConsensus().SplitPayoutActiveAt(pindex->nHeight)) {
                    continue;
                }
                if (p->second.activation < pindex->nHeight + (int64_t)g_pos_payout_notice) {
                    state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-payout-notice",
                                  "payout policy would bind before its notice period elapses");
                    break;
                }
                const auto key = std::make_pair(p->first, p->second.activation);
                if (!created_payouts.insert(key).second) {
                    state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-payout-conflict",
                                  "two payout records for one signer at one activation height");
                    break;
                }
                if (registry.HasPayoutAt(p->first, p->second.activation) && !spent_payouts.count(key)) {
                    state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-payout-exists",
                                  "payout record duplicates an unspent record's activation height");
                    break;
                }
            }
        }

        // SEQUENTIA audit hardening (Consensus::Params::pos_hardening_height).
        //
        // Who may create a record. A delegation record re-points a controller's
        // whole stake weight and a payout record redirects what a signer's
        // blocks earn, yet both took effect merely by existing, so anyone could
        // create one naming any key for a dust output: take over a victim's
        // weight, or have its coinbase pay a script of the attacker's choosing.
        // A record now needs a transaction spending a coin only its key can
        // spend (PosTxSpendsKey); a rotation, which spends the old record,
        // always does. A delegation to the controller itself is refused too: it
        // delegates nothing and only blocks the controller's own records.
        //
        // No identical re-creation. The registry applies a block by adding
        // what it creates and subtracting what it spends, keyed on the record's
        // content, so a record spent and re-created byte for byte in one block
        // vanished from a running node's registry while the UTXO set, and so a
        // restarted node's rebuild, still held it: two nodes, two committees.
        //
        // No weight for an uncompressed key. The VRF proves only with a
        // compressed key, so stake or a delegation bound to a 65-byte key could
        // never produce a block and only diluted everyone else's slots.
        //
        // No removal without notice. A new policy waits g_pos_payout_notice
        // blocks before it binds, but spending the record in force removed it
        // on the spot, and with no policy the coinbase pays the signer: the
        // very flip the notice exists to prevent, one block after a draw the
        // operator could already see. The record in force can no longer be
        // spent. To change or end a policy the operator announces the next one;
        // once that binds, the old record is superseded and spendable. A record
        // still inside its notice binds nobody yet and may be withdrawn.
        if (state.IsValid() && m_params.GetConsensus().PosHardeningActiveAt(pindex->nHeight)) {
            std::set<CScript> spent_record_scripts;
            for (const CTxUndo& txundo : blockundo.vtxundo) {
                for (const Coin& coin : txundo.vprevout) {
                    const auto payout = PayoutFromTxOut(coin.out);
                    if (payout && PosPayoutInForce(registry, payout->first, payout->second, pindex->nHeight)) {
                        state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-payout-in-force",
                                      "spends the payout record in force, ending its policy without notice");
                        break;
                    }
                    if (DelegationFromTxOut(coin.out) || payout) {
                        spent_record_scripts.insert(coin.out.scriptPubKey);
                    }
                }
                if (!state.IsValid()) break;
            }
            static const std::vector<Coin> no_coins;
            for (size_t t = 0; t < block.vtx.size() && state.IsValid(); ++t) {
                const std::vector<Coin>& spent = t == 0 ? no_coins : blockundo.vtxundo[t - 1].vprevout;
                for (const CTxOut& out : block.vtx[t]->vout) {
                    if (PosOutputWeightsUncompressedKey(out)) {
                        state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-stake-uncompressed-key",
                                      "stake weight bound to an uncompressed key, which can never prove a VRF output");
                        break;
                    }
                    const auto deleg = DelegationFromTxOut(out);
                    const auto payout = deleg ? std::nullopt : PayoutFromTxOut(out);
                    if (!deleg && !payout) continue;
                    if (payout && payout->second.mode == PosPayoutMode::SPLIT &&
                        !m_params.GetConsensus().SplitPayoutActiveAt(pindex->nHeight)) {
                        continue; // inert below its flag day, as above
                    }
                    if (spent_record_scripts.count(out.scriptPubKey)) {
                        state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-record-recreated",
                                      "a stake record spent and re-created identically in one block");
                        break;
                    }
                    if (deleg && deleg->first == deleg->second) {
                        state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-delegation-self",
                                      "delegation record naming its controller as signer");
                        break;
                    }
                    const CPubKey& owner = deleg ? deleg->first : payout->first;
                    if (!PosTxSpendsKey(owner, spent)) {
                        state.Invalid(BlockValidationResult::BLOCK_CONSENSUS,
                                      deleg ? "bad-delegation-unauthorized" : "bad-payout-unauthorized",
                                      "stake record created without spending a coin of the key it binds");
                        break;
                    }
                }
            }
        }

        // From pos_stake_auth_height a record needs its key's own statement,
        // a statement about the record itself, separate from any signature on
        // the transaction. It names the record's whole script and an outpoint
        // the transaction spends, so it serves one record, once.
        //
        // And the record must be explicit: its key leaves by spending it, and
        // an explicit output is one its key can always spend.
        if (state.IsValid() && m_params.GetConsensus().PosStakeAuthActiveAt(pindex->nHeight)) {
            const uint256& genesis = m_params.GetConsensus().hashGenesisBlock;
            for (const CTransactionRef& tx : block.vtx) {
                if (!state.IsValid()) break;
                std::optional<PosAuthMap> auths;
                bool auths_read{false};
                for (uint32_t n = 0; n < tx->vout.size(); ++n) {
                    const CTxOut& out = tx->vout[n];
                    const auto deleg = DelegationFromTxOut(out);
                    const auto payout = deleg ? std::nullopt : PayoutFromTxOut(out);
                    if (!deleg && !payout) continue;
                    if (payout && payout->second.mode == PosPayoutMode::SPLIT &&
                        !m_params.GetConsensus().SplitPayoutActiveAt(pindex->nHeight)) {
                        continue; // inert below its flag day, as above
                    }
                    if (!out.nValue.IsExplicit() || !out.nAsset.IsExplicit()) {
                        state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-record-blinded",
                                      "a delegation or payout record in a blinded output, which its key could not spend");
                        break;
                    }
                    if (!auths_read) {
                        auths = PosRecordAuths(*tx);
                        auths_read = true;
                    }
                    const PosAuthCheck auth = auths ? PosVerifyRecordAuth(*tx, *auths, n, deleg ? deleg->first : payout->first, genesis, pindex->nHeight)
                                                    : PosAuthCheck::INVALID;
                    if (auth == PosAuthCheck::EXPIRED) {
                        state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-record-auth-expired",
                                      "delegation or payout record's authorization is past its expiry height");
                        break;
                    }
                    if (auth != PosAuthCheck::VALID) {
                        state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-record-auth",
                                      "delegation or payout record without its key's authorization");
                        break;
                    }
                }
            }
        }
    }

    // SEQUENTIA audit hardening: at most one supervision key rotation per
    // (asset, role) per block. Each rotation is admitted against the registry
    // as the PARENT left it, so two of them both named the same current key and
    // both passed; applying the block kept the first and silently dropped the
    // second, which then sat in the UTXO set as a rotation that chains to
    // nothing. Rebuilding the registry from the UTXO set (every restart, every
    // fresh sync) failed on it, and the node would not start again.
    //
    // And no issuance may ride on an input that spends a supervision record.
    // Those zero-value inputs are carved out of the amount check
    // (VerifyAmounts), so an issuance on one skipped every issuance check
    // there while CheckSupervisedIssuance still registered the asset: a
    // supervised asset with no supply and no reissuance token, for good.
    if (state.IsValid() && m_params.GetConsensus().PosHardeningActiveAt(pindex->nHeight)) {
        for (size_t t = 1; t < block.vtx.size() && t - 1 < blockundo.vtxundo.size() && state.IsValid(); ++t) {
            const CTransaction& tx = *block.vtx[t];
            const std::vector<Coin>& spent = blockundo.vtxundo[t - 1].vprevout;
            for (size_t i = 0; i < tx.vin.size() && i < spent.size(); ++i) {
                if (!tx.vin[i].assetIssuance.IsNull() && ParseSupervisionRecordScript(spent[i].out.scriptPubKey)) {
                    state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-issuance-on-supervision-record",
                                  "an issuance on an input spending a supervision record");
                    break;
                }
            }
        }
    }
    // And no supervision declaration or record in a coinbase. A coinbase skips
    // the input checks that vet them (CheckTxInputs), yet applying the block
    // registers every such output, and a declaration overwrites the asset's
    // keys: a forged coinbase record took freeze authority over an asset with no
    // signature at all (audit A8). The bundled chains masked it only by accident
    // (the coinbase must pay its leader), not on a custom chain.
    if (state.IsValid() && m_params.GetConsensus().PosHardeningActiveAt(pindex->nHeight)) {
        for (const CTxOut& out : block.vtx[0]->vout) {
            if (ParseSupervisionScript(out.scriptPubKey) || ParseSupervisionRecordScript(out.scriptPubKey)) {
                state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cb-supervision",
                              "a supervision declaration or record in a coinbase");
                break;
            }
        }
    }
    if (state.IsValid() && m_params.GetConsensus().PosHardeningActiveAt(pindex->nHeight)) {
        std::set<std::pair<CAsset, int>> rotations;
        for (const CTransactionRef& tx : block.vtx) {
            if (!state.IsValid()) break;
            for (const CTxOut& out : tx->vout) {
                const auto record = ParseSupervisionRecordScript(out.scriptPubKey);
                if (!record || !record->IsRotation()) continue;
                if (!rotations.emplace(record->asset, (int)record->kind).second) {
                    state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-supervision-rotation-conflict",
                                  "two key rotations for one asset and role in a block");
                    break;
                }
            }
        }
    }

    // SEQUENTIA split payouts: any transaction spending a pot output must be a
    // valid claim -- it must pay every eligible delegator its exact share, and
    // may withhold at most 1/99 of what it delivers. The pot's script is
    // anyone-can-spend on purpose (claiming must not depend on the operator
    // staying interested), so this overlay is the entire spend condition.
    // Enforced from the flag day; below it a pot-shaped output is the ordinary
    // anyone-can-spend script it is to every node without the mode.
    if (g_con_pos && check_pos_rules && state.IsValid() && m_params.GetConsensus().SplitPayoutActiveAt(pindex->nHeight)) {
        for (size_t t = 1; t < block.vtx.size() && t - 1 < blockundo.vtxundo.size(); ++t) {
            std::string claim_reason;
            if (!CheckPosPotClaim(*block.vtx[t], blockundo.vtxundo[t - 1].vprevout, pindex->nHeight, claim_reason)) {
                LogPrintf("ERROR: ConnectBlock(): invalid pot claim in %s: %s\n",
                          block.vtx[t]->GetHash().ToString(), claim_reason);
                state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-pot-claim", claim_reason);
                break;
            }
        }
    }

    // SEQUENTIA: the one-time treasury UTXO rewrite, applied by connecting this
    // one block on this one chain. See ApplyUtxoRecovery() above and the comment
    // on CTestNetParams::consensus.utxo_recovery in chainparams.cpp.
    //
    // Placed here, after every transaction in the block has been applied to the
    // view and after the PoS registry scans above have read blockundo: the
    // created coins therefore do not exist while this block's transactions are
    // validated, and are first spendable in the NEXT block. That is deliberate --
    // it means the rewrite cannot change whether any transaction in this block is
    // valid, so a node's verdict on the block is identical with or without it.
    // Which is also why fJustCheck skips it: block validity does not depend on
    // it, and TestBlockValidity's throwaway view has no business carrying a UTXO
    // rewrite. Standing after the delegation and payout scans likewise keeps the
    // extra undo entry out of vectors those scans walk.
    //
    // The extra CTxUndo goes at the END of vtxundo, past the per-transaction
    // ones, so it changes nothing about how they are indexed on the way back out.
    if (!fJustCheck && state.IsValid() && consensusParams.UtxoRecoveryAppliesAt(pindex->nHeight)) {
        blockundo.vtxundo.emplace_back();
        ApplyUtxoRecovery(consensusParams.utxo_recovery, view, pindex->nHeight, blockundo.vtxundo.back());
    }

    CAmountMap block_reward = fee_map;
    block_reward[consensusParams.subsidy_asset] += GetBlockSubsidy(pindex->nHeight, consensusParams);
    if (state.IsValid() && !MoneyRange(block_reward)) {
        LogPrintf("ERROR: ConnectBlock(): total block reward overflowed\n");
        state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-blockreward-outofrange");
    }
    if (state.IsValid() && !VerifyCoinbaseAmount(*(block.vtx[0]), block_reward)) {
        LogPrintf("ERROR: ConnectBlock(): coinbase pays too much\n");
        state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cb-amount");
    }

    // Wait for the queued script checks to finish while `txsdata` is still
    // in scope; failures above only flagged `state` without returning early.
    if (!control.Wait() && state.IsValid()) {
        LogPrintf("ERROR: %s: CheckQueue failed\n", __func__);
        state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "block-validation-failed");
    }
    if (!state.IsValid()) {
        return false;
    }
    int64_t nTime4 = GetTimeMicros(); nTimeVerify += nTime4 - nTime2;
    LogPrint(BCLog::BENCH, "    - Verify %u txins: %.2fms (%.3fms/txin) [%.2fs (%.2fms/blk)]\n", nInputs - 1, MILLI * (nTime4 - nTime2), nInputs <= 1 ? 0 : MILLI * (nTime4 - nTime2) / (nInputs-1), nTimeVerify * MICRO, nTimeVerify * MILLI / nBlocksTotal);

    if (g_con_pos && check_pos_rules && PosFinalityActiveAt(pindex->nHeight)) try {
        PosArchives archives;
        // A template can archive votes for its own height before any child
        // of the tip has supplied a certificate or populated the cache.
        if (fJustCheck) {
            const auto& registry = StakeRegistry::GetInstance();
            const auto seed = ComputePosSeed(PosScopeParent(pindex->pprev)->m_anchor_hash, pindex->nHeight);
            auto seats = PosPublicCommitteeSeats(registry, seed, pindex->nHeight);
            current.parent = block.hashPrevBlock;
            current.height = pindex->nHeight;
            current.identities = std::move(seats.members);
            for (const auto& member : current.identities) current.bls.push_back(registry.GetBls(member));
        }
        if (!PosValidateArchives(block, blockundo, pindex->pprev, consensusParams.hashGenesisBlock,
                                 archives, state, fJustCheck, &current)) return false;
        if (fJustCheck) return true;
        // These fields depend only on committed data and the validated ancestry.
        // Rival descendants need them even when undo and UTXOs are temporary.
        auto& stores = m_chainman.FinalityStores();
        const auto epoch = pindex->finality_epoch;
        const bool escape = IsEscapeBlock(pindex);
        PosSetArchiveMetadata(*pindex, archives);
        if (epoch != pindex->finality_epoch || escape != archives.escape) PosInvalidateForkBlock(stores,pindex->GetBlockHash());
        auto failure = [&](const char* reason) {
            return scratch_undo ? state.Error(reason) : AbortNode(state,reason);
        };
        if (current.parent != block.hashPrevBlock || !stores.PutCommittee(current))
            return failure("Failed to store historical committee");
        if (archives.proof && !stores.final.Put(*archives.proof)) return failure("Failed to store final proof");
        PosFinalityEngine engine(stores,consensusParams.hashGenesisBlock,
            [&](const uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(cs_main) { return m_blockman.LookupBlockIndex(hash); },m_chain);
        for (const auto& e : archives.records) {
            if (!scratch_undo) {
                if (!stores.evidence.Put(e,true,{},0,{},block_hash)) return AbortNode(state,"Failed to pin archived evidence");
            } else if (!stores.evidence.Excluded(e.Identity()) && !stores.evidence.Put(e)) {
                return state.Error("Cannot retain side branch evidence");
            }
            try {
                engine.Recount(e.height);
            } catch (const dbwrapper_error& err) {
                if (scratch_undo) throw;
                LogPrintf("PoS: live evidence recount deferred: %s\n",err.what());
            } catch (const PosFinalityUnavailable& err) {
                if (scratch_undo) return state.Error("finality dependencies unavailable");
                LogPrint(BCLog::NET,"PoS: live evidence recount unavailable: %s\n",err.what());
            }
        }
        if (!archives.escape) {
            auto cert = ParsePosRoundCertSolution(block.proof.solution,true);
            PosRoundCertMsg msg{block.block_height,block.hashPrevBlock,block_hash,*cert,block.proof.pos_witness};
            if (!stores.db.Write(std::make_pair(uint8_t{'O'},block_hash),PosEncode(msg),true))
                return failure("Failed to store initial certificate");
            // Cold validity does not imply P3 or sufficient seats outside carry.
            try {
                engine.Certificate(engine.Scope(*pindex->pprev),msg);
            } catch (const dbwrapper_error& err) {
                if (scratch_undo) throw;
                LogPrintf("PoS: live certification deferred: %s\n",err.what());
            } catch (const PosFinalityUnavailable& err) {
                if (scratch_undo) return state.Error("finality dependencies unavailable");
                LogPrint(BCLog::NET,"PoS: live certification unavailable: %s\n",err.what());
            }
        }
        m_blockman.m_dirty_blockindex.insert(pindex);
    } catch (const dbwrapper_error& e) {
        LogPrintf("PoS: finality storage unavailable: %s\n",e.what());
        return state.Error("finality storage unavailable");
    }
    if (fJustCheck) return true;
    if (scratch_undo) {
        *scratch_undo = std::move(blockundo);
        view.SetBestBlock(pindex->GetBlockHash());
        return true;
    }

    if (!m_blockman.WriteUndoDataForBlock(blockundo, state, pindex, m_params)) {
        return false;
    }

    if (!pindex->IsValid(BLOCK_VALID_SCRIPTS)) {
        pindex->RaiseValidity(BLOCK_VALID_SCRIPTS);
        m_blockman.m_dirty_blockindex.insert(pindex);
    }

    assert(pindex->phashBlock);
    // add this block to the view's block chain
    view.SetBestBlock(pindex->GetBlockHash());

    int64_t nTime5 = GetTimeMicros(); nTimeIndex += nTime5 - nTime4;
    LogPrint(BCLog::BENCH, "    - Index writing: %.2fms [%.2fs (%.2fms/blk)]\n", MILLI * (nTime5 - nTime4), nTimeIndex * MICRO, nTimeIndex * MILLI / nBlocksTotal);

    TRACE6(validation, block_connected,
        block_hash.data(),
        pindex->nHeight,
        block.vtx.size(),
        nInputs,
        nSigOpsCost,
        nTime5 - nTimeStart // in microseconds (µs)
    );

    return true;
}

CoinsCacheSizeState CChainState::GetCoinsCacheSizeState()
{
    AssertLockHeld(::cs_main);
    return this->GetCoinsCacheSizeState(
        m_coinstip_cache_size_bytes,
        gArgs.GetIntArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE) * 1000000);
}

CoinsCacheSizeState CChainState::GetCoinsCacheSizeState(
    size_t max_coins_cache_size_bytes,
    size_t max_mempool_size_bytes)
{
    AssertLockHeld(::cs_main);
    const int64_t nMempoolUsage = m_mempool ? m_mempool->DynamicMemoryUsage() : 0;
    int64_t cacheSize = CoinsTip().DynamicMemoryUsage();
    int64_t nTotalSpace =
        max_coins_cache_size_bytes + std::max<int64_t>(int64_t(max_mempool_size_bytes) - nMempoolUsage, 0);

    //! No need to periodic flush if at least this much space still available.
    static constexpr int64_t MAX_BLOCK_COINSDB_USAGE_BYTES = 10 * 1024 * 1024;  // 10MB
    int64_t large_threshold =
        std::max((9 * nTotalSpace) / 10, nTotalSpace - MAX_BLOCK_COINSDB_USAGE_BYTES);

    if (cacheSize > nTotalSpace) {
        LogPrintf("Cache size (%s) exceeds total space (%s)\n", cacheSize, nTotalSpace);
        return CoinsCacheSizeState::CRITICAL;
    } else if (cacheSize > large_threshold) {
        return CoinsCacheSizeState::LARGE;
    }
    return CoinsCacheSizeState::OK;
}

//! SEQUENTIA: the immediate-finality point as it goes to disk (null: none).
static uint256 PosFinalizedHashForDisk() EXCLUSIVE_LOCKS_REQUIRED(::cs_main);

bool CChainState::FlushStateToDisk(
    BlockValidationState &state,
    FlushStateMode mode,
    int nManualPruneHeight)
{
    LOCK(cs_main);
    assert(this->CanFlushToDisk());
    static std::chrono::microseconds nLastWrite{0};
    static std::chrono::microseconds nLastFlush{0};
    std::set<int> setFilesToPrune;
    bool full_flush_completed = false;

    const size_t coins_count = CoinsTip().GetCacheSize();
    const size_t coins_mem_usage = CoinsTip().DynamicMemoryUsage();

    try {
    {
        bool fFlushForPrune = false;
        bool fDoFullFlush = false;

        CoinsCacheSizeState cache_state = GetCoinsCacheSizeState();
        LOCK(m_blockman.cs_LastBlockFile);
        if (fPruneMode && (m_blockman.m_check_for_pruning || nManualPruneHeight > 0) && !fReindex) {
            // make sure we don't prune above the blockfilterindexes bestblocks
            // pruning is height-based
            int last_prune = m_chain.Height(); // last height we can prune
            ForEachBlockFilterIndex([&](BlockFilterIndex& index) {
               last_prune = std::max(1, std::min(last_prune, index.GetSummary().best_block_height));
            });

            if (nManualPruneHeight > 0) {
                LOG_TIME_MILLIS_WITH_CATEGORY("find files to prune (manual)", BCLog::BENCH);

                m_blockman.FindFilesToPruneManual(setFilesToPrune, std::min(last_prune, nManualPruneHeight), m_chain.Height());
            } else {
                LOG_TIME_MILLIS_WITH_CATEGORY("find files to prune", BCLog::BENCH);

                m_blockman.FindFilesToPrune(setFilesToPrune, m_params.PruneAfterHeight(), m_chain.Height(), last_prune, IsInitialBlockDownload());
                m_blockman.m_check_for_pruning = false;
            }
            if (!setFilesToPrune.empty()) {
                fFlushForPrune = true;
                if (!fHavePruned) {
                    m_blockman.m_block_tree_db->WriteFlag("prunedblockfiles", true);
                    fHavePruned = true;
                }
            }
        }
        const auto nNow = GetTime<std::chrono::microseconds>();
        // Avoid writing/flushing immediately after startup.
        if (nLastWrite.count() == 0) {
            nLastWrite = nNow;
        }
        if (nLastFlush.count() == 0) {
            nLastFlush = nNow;
        }
        // The cache is large and we're within 10% and 10 MiB of the limit, but we have time now (not in the middle of a block processing).
        bool fCacheLarge = mode == FlushStateMode::PERIODIC && cache_state >= CoinsCacheSizeState::LARGE;
        // The cache is over the limit, we have to write now.
        bool fCacheCritical = mode == FlushStateMode::IF_NEEDED && cache_state >= CoinsCacheSizeState::CRITICAL;
        // It's been a while since we wrote the block index to disk. Do this frequently, so we don't need to redownload after a crash.
        bool fPeriodicWrite = mode == FlushStateMode::PERIODIC && nNow > nLastWrite + DATABASE_WRITE_INTERVAL;
        // It's been very long since we flushed the cache. Do this infrequently, to optimize cache usage.
        bool fPeriodicFlush = mode == FlushStateMode::PERIODIC && nNow > nLastFlush + DATABASE_FLUSH_INTERVAL;
        // Combine all conditions that result in a full cache flush.
        fDoFullFlush = (mode == FlushStateMode::ALWAYS) || fCacheLarge || fCacheCritical || fPeriodicFlush || fFlushForPrune;
        // Write blocks and block index to disk.
        if (fDoFullFlush || fPeriodicWrite) {
            // Ensure we can write block index
            if (!CheckDiskSpace(gArgs.GetBlocksDirPath())) {
                return AbortNode(state, "Disk space is too low!", _("Disk space is too low!"));
            }
            {
                LOG_TIME_MILLIS_WITH_CATEGORY("write block and undo data to disk", BCLog::BENCH);

                // First make sure all block and undo data is flushed to disk.
                m_blockman.FlushBlockFile();
            }

            std::set<CBlockIndex*> setTrimmableBlockIndex(m_blockman.m_dirty_blockindex);
            // Then update all block file information (which may refer to block and undo files).
            {
                LOG_TIME_MILLIS_WITH_CATEGORY("write block index to disk", BCLog::BENCH);

                if (node::fTrimHeaders) {
                    for (std::set<CBlockIndex*>::iterator it = setTrimmableBlockIndex.begin(); it != setTrimmableBlockIndex.end(); it++) {
                        (*it)->untrim();
                    }
                }
                if (!m_blockman.WriteBlockIndexDB()) {
                    return AbortNode(state, "Failed to write to block index database");
                }
                // SEQUENTIA: the round committees by parent, with the index
                // (a connect after a crash records again).
                if (g_con_pos && this == &m_chainman.ActiveChainstate()) {
                    int final_height = -1;
                    const uint256 final_hash = PosFinalizedHashForDisk();
                    if (!final_hash.IsNull()) {
                        if (const CBlockIndex* f = m_blockman.LookupBlockIndex(final_hash)) final_height = f->nHeight;
                    }
                    if (!PosRoundCommitteesFlush(final_height, [&](int h) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
                            const CBlockIndex* c = m_chain[h];
                            return c && (c->nStatus & BLOCK_POS_CERT_DECIDED) && !(c->nStatus & BLOCK_POS_CERTIFIED);
                        })) {
                        return AbortNode(state, "Failed to write the round committees (posroundcommittees.dat)");
                    }
                }
                // SEQUENTIA: the finalized point goes to disk after the block
                // index entry it names, so a restart restores exactly it.
                if (g_con_pos && this == &m_chainman.ActiveChainstate() &&
                    !m_blockman.m_block_tree_db->WritePosFinalized(PosFinalizedHashForDisk())) {
                    return AbortNode(state, "Failed to write the finalized point to the block index database");
                }
                // SEQUENTIA: the index on disk now carries every block it
                // holds in memory; the signing record drops what it knows.
                if (g_con_pos && this == &m_chainman.ActiveChainstate() && m_chain.Tip()) {
                    PosSigningRecordIndexWritten(m_chain.Height(), m_chain.Tip()->m_anchor_height,
                        [this](const uint256& hash) {
                            const CBlockIndex* pindex = m_blockman.LookupBlockIndex(hash);
                            return pindex && PosIndexCertifies(pindex);
                        });
                }

                // This should be done inside WriteBatchSync, but CBlockIndex is const there
                for (std::set<CBlockIndex*>::iterator it = setTrimmableBlockIndex.begin(); it != setTrimmableBlockIndex.end(); it++) {
                    (*it)->set_stored();
                }

                int trim_height = 0;
                if (pindexBestHeader && (uint64_t)pindexBestHeader->nHeight > node::nMustKeepFullHeaders) { // check first, to prevent underflow
                    trim_height = pindexBestHeader->nHeight - node::nMustKeepFullHeaders;
                }
                if (node::fTrimHeaders && trim_height > 0 && !ShutdownRequested()) {
                    static int nMinTrimHeight{0};
                    LogPrintf("Flushing block index, trimming headers, setTrimmableBlockIndex.size(): %d\n", setTrimmableBlockIndex.size());
                    for (std::set<CBlockIndex*>::iterator it = setTrimmableBlockIndex.begin(); it != setTrimmableBlockIndex.end(); it++) {
                        (*it)->assert_untrimmed();
                        if ((*it)->nHeight < trim_height) {
                            (*it)->trim();
                        }
                    }
                    CBlockIndex* min_index = pindexBestHeader->GetAncestor(trim_height-1);
                    // Handle any remaining untrimmed blocks that were too recent for trimming last time we flushed.
                    if (min_index) {
                        int nMaxTrimHeightRound = std::max(nMinTrimHeight, min_index->nHeight + 1);
                        while (min_index && min_index->nHeight >= nMinTrimHeight) {
                            if (!min_index->trimmed()) {
                                // there may be gaps due to untrimmed blocks, we need to check them all
                                if (!min_index->trim()) {
                                    // Header could not be trimmed, we'll need to try again next round
                                    nMaxTrimHeightRound = min_index->nHeight;
                                }
                            }
                            min_index = min_index->pprev;
                        }
                        nMinTrimHeight = nMaxTrimHeightRound;
                    }
                }
            }
            // Finally remove any pruned files
            if (fFlushForPrune) {
                LOG_TIME_MILLIS_WITH_CATEGORY("unlink pruned files", BCLog::BENCH);

                UnlinkPrunedFiles(setFilesToPrune);
            }
            nLastWrite = nNow;
        }
        // Flush best chain related state. This can only be done if the blocks / block index write was also done.
        if (fDoFullFlush && !CoinsTip().GetBestBlock().IsNull()) {
            LOG_TIME_MILLIS_WITH_CATEGORY(strprintf("write coins cache to disk (%d coins, %.2fkB)",
                coins_count, coins_mem_usage / 1000), BCLog::BENCH);

            // Typical Coin structures on disk are around 48 bytes in size.
            // Pushing a new one to the database can cause it to be written
            // twice (once in the log, and once in the tables). This is already
            // an overestimation, as most will delete an existing entry or
            // overwrite one. Still, use a conservative safety factor of 2.
            if (!CheckDiskSpace(gArgs.GetDataDirNet(), 48 * 2 * 2 * CoinsTip().GetCacheSize())) {
                return AbortNode(state, "Disk space is too low!", _("Disk space is too low!"));
            }
            // Flush the chainstate (which may refer to block index entries).
            if (!CoinsTip().Flush())
                return AbortNode(state, "Failed to write to coin database");
            nLastFlush = nNow;
            full_flush_completed = true;
            TRACE5(utxocache, flush,
                   (int64_t)(GetTimeMicros() - nNow.count()), // in microseconds (µs)
                   (u_int32_t)mode,
                   (u_int64_t)coins_count,
                   (u_int64_t)coins_mem_usage,
                   (bool)fFlushForPrune);
        }
    }
    if (full_flush_completed) {
        // Update best block in wallet (so we can detect restored wallets).
        GetMainSignals().ChainStateFlushed(m_chain.GetLocator());
    }
    } catch (const std::runtime_error& e) {
        return AbortNode(state, std::string("System error while flushing: ") + e.what());
    }
    return true;
}

void CChainState::ForceFlushStateToDisk()
{
    BlockValidationState state;
    if (!this->FlushStateToDisk(state, FlushStateMode::ALWAYS)) {
        LogPrintf("%s: failed to flush state (%s)\n", __func__, state.ToString());
    }
}

void CChainState::PruneAndFlush()
{
    BlockValidationState state;
    m_blockman.m_check_for_pruning = true;
    if (!this->FlushStateToDisk(state, FlushStateMode::NONE)) {
        LogPrintf("%s: failed to flush state (%s)\n", __func__, state.ToString());
    }
}

static void DoWarning(const bilingual_str& warning)
{
    static bool fWarned = false;
    SetMiscWarning(warning);
    if (!fWarned) {
        AlertNotify(warning.original);
        fWarned = true;
    }
}

/** Private helper function that concatenates warning messages. */
static void AppendWarning(bilingual_str& res, const bilingual_str& warn)
{
    if (!res.empty()) res += Untranslated(", ");
    res += warn;
}

static void UpdateTipLog(
    const CCoinsViewCache& coins_tip,
    const CBlockIndex* tip,
    const CChainParams& params,
    const std::string& func_name,
    const std::string& prefix,
    const std::string& warning_messages) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{

    AssertLockHeld(::cs_main);
    LogPrint(BCLog::UNCONDITIONAL_ALWAYS,"%s%s: new best=%s height=%d version=0x%08x log2_work=%f tx=%lu date='%s' progress=%f cache=%.1fMiB(%utxo)%s\n",
        prefix, func_name,
        tip->GetBlockHash().ToString(), tip->nHeight, tip->nVersion,
        log(tip->nChainWork.getdouble()) / log(2.0), (unsigned long)tip->nChainTx,
        FormatISO8601DateTime(tip->GetBlockTime()),
        GuessVerificationProgress(tip, params.GetConsensus().nPowTargetSpacing),
        coins_tip.DynamicMemoryUsage() * (1.0 / (1 << 20)),
        coins_tip.GetCacheSize(),
        !warning_messages.empty() ? strprintf(" warning='%s'", warning_messages) : "");
}

void ForceUntrimHeader(const CBlockIndex *pindex_) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    AssertLockHeld(cs_main);

    assert(pindex_);
    if (!pindex_->trimmed()) {
        return;
    }
    CBlockIndex *pindex=const_cast<CBlockIndex*>(pindex_);
    pindex->untrim();
}

// SEQUENTIA immediate finality (see UpdateTip / ContextualCheckBlockHeader and
// doc 10 §7): the highest active-chain quorum-certified block and its hash, or
// height -1 when none. Maintained under cs_main.
static int g_pos_immediate_final_height GUARDED_BY(::cs_main) = -1;
static uint256 g_pos_immediate_final_hash GUARDED_BY(::cs_main);
// SEQUENTIA finality reconciliation (anchor.h "Change 4b"): the release token.
// It names the finalized block it releases and the evidence it was released
// for. While it holds (PosReconcileReleaseHolds), the activation-time finality
// gate lets through chains that contain the evidence. -1 = no release.
static int g_pos_reconcile_release_height GUARDED_BY(::cs_main) = -1;
// SEQUENTIA: the last candidate the activation-time finality gate refused, so
// the refusal is reported once per candidate instead of on every pass of the
// activation loop. A refusal must never be silent — an operator has to be able
// to see WHY a fork was not adopted — but it must not flood the log either.
static uint256 g_pos_final_gate_logged GUARDED_BY(::cs_main);
static uint256 g_pos_reconcile_release_hash GUARDED_BY(::cs_main);
// The finalized block the release was granted against.
static uint256 g_pos_reconcile_release_final_hash GUARDED_BY(::cs_main);
// Steady-clock seconds at the last advance of the finality point (0 = never).
static std::atomic<int64_t> g_pos_final_advance_steady{0};

bool PosGetImmediateFinalPoint(int& height, uint256& hash)
{
    AssertLockHeld(::cs_main);
    if (g_pos_immediate_final_height < 0) return false;
    height = g_pos_immediate_final_height;
    hash = g_pos_immediate_final_hash;
    return true;
}

int64_t PosGetFinalAdvanceSteadyTime()
{
    return g_pos_final_advance_steady.load(std::memory_order_relaxed);
}

void PosStampFinalAdvanceNow()
{
    const int64_t now = std::chrono::duration_cast<std::chrono::seconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    g_pos_final_advance_steady.store(now, std::memory_order_relaxed);
}

//! Withdraw the reconciliation release, if any.
static void PosRevokeReconcileRelease(const char* why) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    if (g_pos_reconcile_release_height < 0) return;
    LogPrintf("PoS finality reconciliation: withdrawing the release for %s (height %d): %s\n",
              g_pos_reconcile_release_hash.ToString(), g_pos_reconcile_release_height, why);
    g_pos_reconcile_release_height = -1;
    g_pos_reconcile_release_hash.SetNull();
    g_pos_reconcile_release_final_hash.SetNull();
}

//! Whether `p` lies above the Bitcoin checkpoint floor as it stands now, with
//! the accept-time exception: a floor whose own block has failed does not hold.
static bool PosAboveCheckpointFloor(const BlockManager& blockman, const CBlockIndex* p) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    int height = -1;
    uint256 hash;
    if (!GetPosFinalizedCheckpoint(height, hash)) return true;
    const CBlockIndex* const floor = blockman.LookupBlockIndex(hash);
    if (floor && (floor->nStatus & BLOCK_FAILED_MASK)) return true;
    const CBlockIndex* const at = p->GetAncestor(height);
    return at && at->GetBlockHash() == hash;
}

//! Whether the standing release still holds: finality has only fallen along the
//! released block's own history (as the reorganization disconnects it), never
//! moved anywhere else, and the evidence is above the checkpoint floor as it is now.
static bool PosReconcileReleaseHolds(const BlockManager& blockman) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    if (g_pos_reconcile_release_height < 0) return false;
    const CBlockIndex* const released = blockman.LookupBlockIndex(g_pos_reconcile_release_final_hash);
    const CBlockIndex* const evidence = blockman.LookupBlockIndex(g_pos_reconcile_release_hash);
    if (!released || !evidence) return false;
    if (g_pos_immediate_final_height >= 0) {
        const CBlockIndex* const at = released->GetAncestor(g_pos_immediate_final_height);
        if (!at || at->GetBlockHash() != g_pos_immediate_final_hash) return false;
    }
    return PosAboveCheckpointFloor(blockman, evidence);
}

bool PosTryReconcileRelease(ChainstateManager& chainman, const uint256& judged_final, const PosRivalVerdict& verdict, std::string& why)
{
    AssertLockHeld(::cs_main);
    CChainState& chainstate = chainman.ActiveChainstate();
    const CBlockIndex* const tip = chainstate.m_chain.Tip();
    const CBlockIndex* const final_block = chainman.m_blockman.LookupBlockIndex(judged_final);
    const CBlockIndex* const evidence = verdict.certified;
    const auto refuse = [&why](const char* reason) {
        why = reason;
        return false;
    };
    // (1) The finalized point is still the block judged, active and not failed.
    if (g_pos_immediate_final_height < 0 || g_pos_immediate_final_hash != judged_final || !final_block ||
        (final_block->nStatus & BLOCK_FAILED_MASK) || !chainstate.m_chain.Contains(final_block)) {
        return refuse("the finalized point is no longer the block judged");
    }
    // (2) No finality advance for the whole patience.
    const int64_t now = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
    if (PosGetFinalAdvanceSteadyTime() == 0 || now - PosGetFinalAdvanceSteadyTime() < g_pos_reconcile_patience) {
        return refuse("finality advanced within the patience");
    }
    // (3) A rival at the required depth.
    if (!evidence || chainstate.m_chain.Contains(evidence) || evidence->GetAncestor(final_block->nHeight) == final_block ||
        evidence->nHeight < final_block->nHeight + g_pos_reconcile_min_depth) {
        return refuse("the evidence is not a rival at the required depth");
    }
    // (4) Every block from the fork to the evidence is the one the walk
    // validated: same body (by its position on disk), its data here, not failed.
    size_t i = 0;
    for (const CBlockIndex* p = evidence; !chainstate.m_chain.Contains(p); p = p->pprev, ++i) {
        if (i >= verdict.path.size() || verdict.path[i].first != p) return refuse("the evidence's branch is not the one validated");
        if (!(p->nStatus & BLOCK_HAVE_DATA) || (p->nStatus & BLOCK_FAILED_MASK)) {
            return refuse("a block of the evidence's branch has failed or lost its data");
        }
        if (!(p->GetBlockPos() == verdict.path[i].second)) return refuse("a block of the evidence's branch has another body than the one validated");
    }
    if (i != verdict.path.size()) return refuse("the evidence's branch is not the one validated");
    // (5) Above the checkpoint floor as it is now.
    if (!PosAboveCheckpointFloor(chainman.m_blockman, evidence)) return refuse("the evidence lies below the checkpoint floor");
    // (6) It out-ranks the tip, so the release moves the node now.
    if (!CBlockIndexWorkComparator()(tip, evidence)) return refuse("the evidence does not out-rank the tip");
    g_pos_reconcile_release_height = evidence->nHeight;
    g_pos_reconcile_release_hash = evidence->GetBlockHash();
    g_pos_reconcile_release_final_hash = judged_final;
    chainstate.ReaddBlockIndexCandidates();
    return true;
}

bool PosReconcileReleaseUnfinished(ChainstateManager& chainman)
{
    AssertLockHeld(::cs_main);
    if (g_pos_reconcile_release_height < 0) return false;
    PosRevokeReconcileRelease("the activation did not reach the evidence");
    chainman.ActiveChainstate().ReaddBlockIndexCandidates();
    return true;
}

int64_t g_pos_finality_delay_ms = DEFAULT_POS_FINALITY_DELAY_MS;
int64_t g_pos_finality_hold_ms = DEFAULT_POS_FINALITY_HOLD_MS;
// Verified full-quorum certificates seen by this node: height -> (hash -> when
// first seen, steady ms). Consulted when a block at that height is about to
// become final (competing-certificate hold, validation.h).
static std::map<int, std::map<uint256, int64_t>> g_pos_competing_certs GUARDED_BY(::cs_main);

static int64_t PosSteadyMs()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
}

std::atomic<uint64_t> g_anchor_refetch_epoch{0};

bool PosNoteCompetingCertificate(const uint256& hash, int height)
{
    LOCK(::cs_main);
    auto& at = g_pos_competing_certs[height];
    const bool fresh = at.emplace(hash, PosSteadyMs()).second;
    while (g_pos_competing_certs.size() > 200) g_pos_competing_certs.erase(g_pos_competing_certs.begin());
    return fresh;
}

//! Competing certificates at `f`'s height that still hold its finality: their
//! block has not yet been received and judged (fully downloaded, or failed),
//! and the hold has not expired.
static std::vector<uint256> PosHeldBy(const CBlockIndex* f, int64_t now,
                                      const std::function<const CBlockIndex*(const uint256&)>& lookup)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    std::vector<uint256> held;
    auto it = g_pos_competing_certs.find(f->nHeight);
    if (it == g_pos_competing_certs.end()) return held;
    for (const auto& [hash, seen] : it->second) {
        if (hash == f->GetBlockHash()) continue;
        if (now - seen >= g_pos_finality_hold_ms) continue; // gave up waiting
        const CBlockIndex* c = lookup(hash);
        const bool judged = c && ((c->nStatus & BLOCK_FAILED_MASK) || c->HaveTxsDownloaded());
        if (!judged) held.push_back(hash);
    }
    return held;
}
// When each quorum-certified block connected in this process was first
// connected to the active chain (height, steady ms), for the finality
// observation window. A block with no entry was connected during the initial
// block download (historical, settled by the network long ago), is at or below
// the finalized point, where entries are pruned, or was loaded from disk at
// startup. The first two have been observed for as long as any window lasts.
// The last has been observed only since the node started (g_pos_load_ms): the
// finalized point is restored from disk exactly (PosRestoreImmediateFinality),
// and a quorum block above it that was still in its window at shutdown may
// have a better-ranked sibling the node has not seen yet, so its window runs
// again from load time. No window is ever re-opened for a block at or below
// the finalized point.
static std::map<uint256, std::pair<int, int64_t>> g_pos_quorum_first_active GUARDED_BY(::cs_main);
// Steady ms at which the finalized point was restored at startup (0: never,
// e.g. after -reindex, whose blocks all connect during the download).
static int64_t g_pos_load_ms GUARDED_BY(::cs_main) = 0;
// Where the last pass stopped looking: a block such that no block from it down
// to the finalized block it found (g_pos_final_floor_final_*, height -1 if
// none: down to genesis) carried a quorum while the certified answers stood at
// g_pos_final_floor_epoch. A pass that reaches it has its answer, so a pass
// examines only the blocks connected since the last one and those still in
// their window, never a whole stall stretch or, with nothing to finalize, the
// whole chain. Height -1 = none.
static int g_pos_final_floor_height GUARDED_BY(::cs_main) = -1;
static uint256 g_pos_final_floor_hash GUARDED_BY(::cs_main);
static uint64_t g_pos_final_floor_epoch GUARDED_BY(::cs_main) = 0;
static int g_pos_final_floor_final_height GUARDED_BY(::cs_main) = -1;
static uint256 g_pos_final_floor_final_hash GUARDED_BY(::cs_main);

//! Record that `pindex`, a block just connected to the active chain, opens
//! its observation window now, if it is a quorum block.
static void PosNoteActiveQuorumBlock(const CBlockIndex* pindex) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    if (!g_con_pos || g_pos_finality_delay_ms <= 0 || pindex == nullptr) return;
    if (!pindex->PosCarriesQuorum()) return;
    const int64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    g_pos_quorum_first_active.emplace(pindex->GetBlockHash(), std::make_pair(pindex->nHeight, now));
}

//! Whether `pindex` may escape a stall (its anchor at least three parent-chain
//! blocks past its parent's): the one case where whether it is certified is not
//! in its headers but in the count of the certificate a node holds.
static bool PosMayEscapeStall(const CBlockIndex* pindex)
{
    return g_con_bitcoin_anchor && pindex->pprev &&
        PosEscapingStallAllowed(pindex->pprev->m_anchor_height, pindex->m_anchor_height);
}

//! The stored block a fuller certificate can replace: its body is here, its
//! keys were measured, neither it nor any off-chain ancestor has failed, and it
//! is not known to carry its parent's quorum. Fork choice and finality never
//! read the count beyond that answer, so for a block already certified a larger
//! count changes nothing, and adopting it would only cost a relay and a disk
//! write each time two members assemble different certificates for one block,
//! which honest members do. That also leaves out every block whose headers
//! certify it. nullptr otherwise.
static CBlockIndex* PosUpgradableBlock(ChainstateManager& chainman, const uint256& hash)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    CBlockIndex* pindex = chainman.m_blockman.LookupBlockIndex(hash);
    if (!pindex || !pindex->pprev) return nullptr;
    if (!(pindex->nStatus & BLOCK_HAVE_DATA) || (pindex->nStatus & BLOCK_FAILED_MASK)) return nullptr;
    if (pindex->m_pos_countersigs == 0) return nullptr;
    if (pindex->PosCarriesQuorum()) return nullptr;
    const CChain& active = chainman.ActiveChain();
    const CBlockIndex* const fork = active.FindFork(pindex->pprev);
    if (fork && (fork->nStatus & BLOCK_FAILED_MASK)) return nullptr;
    for (const CBlockIndex* cur = pindex->pprev; cur && cur != fork; cur = cur->pprev) {
        if (cur->nStatus & BLOCK_FAILED_MASK) return nullptr;
    }
    return pindex;
}

//! Whether `header`'s certificate should replace the one `pindex` holds (an
//! upgradable block, PosUpgradableBlock). Below the round-certificate height:
//! it names more members. From it: it is the quorum form (the block holds the
//! escape form, or PosUpgradableBlock would have refused it), or both are the
//! escape form and it carries more seats. A quorum form is never replaced by an
//! escape form: the count only grows.
static bool PosOutranksHeldCertificate(const CBlockIndex* pindex, const CBlockHeader& header)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    if (PosFinalityActiveAt(pindex->nHeight)) return false;
    const int members = std::min(PosCertificateMembers(header, pindex->nHeight), PosMaxCommitteeMembers());
    if (g_pos_public_committee && PosRoundCertsAt(pindex->nHeight)) {
        const std::optional<PosRoundCert> cert = ParsePosRoundCertSolution(header.proof.solution);
        if (!cert) return false;
        if (cert->form == PosRoundCertForm::QUORUM) return true;
        const bool held_quorum = (pindex->nStatus & BLOCK_POS_CERT_DECIDED) && (pindex->nStatus & BLOCK_POS_CERTIFIED);
        return !held_quorum && members > (int)pindex->m_pos_countersigs;
    }
    return members > (int)pindex->m_pos_countersigs;
}

bool PosCertificateIsFuller(ChainstateManager& chainman, const CBlockHeader& header)
{
    if (!g_con_pos) return false;
    LOCK(::cs_main);
    const CBlockIndex* pindex = PosUpgradableBlock(chainman, header.GetHash());
    if (!pindex) return false;
    return PosOutranksHeldCertificate(pindex, header);
}

bool PosAdmitVerifiedUpgrade(ChainstateManager& chainman, const CBlockHeader& header,
                             const PosRevoteCertSideIndex::Weight& non_excluded,
                             const std::function<PosConflictProof(const PosRoundCertMsg&)>& witness,
                             const std::set<CPubKey>& carry, const PosActiveCompetition& active)
{
    LOCK(cs_main);
    const auto* index = chainman.m_blockman.LookupBlockIndex(header.GetHash());
    if (!index || !index->pprev || !PosFinalityActiveAt(index->nHeight) ||
        !index->IsValid(BLOCK_VALID_SCRIPTS) || !(index->nStatus & BLOCK_POS_ARCHIVES) || IsEscapeBlock(index)) return false;
    const auto cert = ParsePosRoundCertSolution(header.proof.solution, true);
    const auto c = PosRoundCommitteeOf(header.hashPrevBlock);
    if (!c || !cert || cert->form == PosRoundCertForm::ESCAPE ||
        !PosVerifyFinalCertificate(header, index->pprev, *cert, *c, Params().GetConsensus().hashGenesisBlock, false)) return false;
    const auto scope = PosScopeParent(index->pprev)->GetBlockHash();
    PosRoundCertMsg msg{header.block_height, header.hashPrevBlock, header.GetHash(), *cert, header.proof.pos_witness};
    return chainman.FinalityStores().certs.Admit(scope, msg, *c, non_excluded, witness, carry, active);
}

bool PosUpgradeCertificate(ChainstateManager& chainman, const CBlockHeader& header)
{
    if (!g_con_pos) return false;
    LOCK(::cs_main);
    CBlockIndex* pindex = PosUpgradableBlock(chainman, header.GetHash());
    if (!pindex || PosFinalityActiveAt(pindex->nHeight)) return false;
    const int members = std::min(PosCertificateMembers(header, pindex->nHeight), PosMaxCommitteeMembers());
    const int before = pindex->m_pos_countersigs;
    if (!PosOutranksHeldCertificate(pindex, header)) return false;

    const bool carried = pindex->PosCarriesQuorum();
    pindex->m_pos_countersigs = (uint16_t)members;
    if (pindex->trimmed() && chainman.m_blockman.m_block_tree_db) {
        pindex->untrim();
    }
    (void)pindex->SetProofSolution(header.proof.solution);
    (void)PosNoteRoundCertForm(pindex, header); // marked dirty below
    // A connected block keeps its first body (below): note that its index proof,
    // now this verified quorum form, is the one it is served by.
    if (g_pos_public_committee && PosRoundCertsAt(pindex->nHeight) && (pindex->nStatus & BLOCK_HAVE_UNDO) &&
        (pindex->nStatus & BLOCK_POS_CERTIFIED)) {
        pindex->nStatus |= BLOCK_POS_ADOPTED;
    }
    // Judged again against the quorum of the parent's stake state, exactly as
    // on arrival; PosSetCertified keeps the candidate sets ordered.
    (void)PosRecordCertified(chainman, pindex, PosQuorumAfter(pindex->pprev));
    chainman.m_blockman.MarkBlockIndexDirty(pindex);
    // A block that connected here has had a certificate verified; the fuller
    // one was verified on arrival (PosVerifyCertificate). A block that never
    // connected is noted by the certificate message's route, not here.
    if (pindex->IsValid(BLOCK_VALID_SCRIPTS)) {
        PosNoteVerifiedCertificate(pindex, PosCertRoute::UPGRADE);
        if (chainman.ActiveChain().Contains(pindex)) {
            PosSigningNoteBindingChange();
        }
    }

    // Serve the fuller certificate with the body from now on. Only a block
    // that has never been connected here is moved: its undo data, once
    // written, is addressed by the block file the body sits in. A connected
    // block keeps its first body; its count, verdict and index entry still
    // carry the upgrade, and the certificate itself was relayed on gossip.
    if (!(pindex->nStatus & BLOCK_HAVE_UNDO)) {
        CBlock block;
        if (ReadBlockFromDisk(block, pindex, Params().GetConsensus())) {
            block.proof.solution = header.proof.solution;
            const FlatFilePos pos{chainman.m_blockman.SaveBlockToDisk(block, pindex->nHeight, chainman.ActiveChain(), Params(), nullptr)};
            if (!pos.IsNull()) {
                pindex->nFile = pos.nFile;
                pindex->nDataPos = pos.nPos;
            }
        }
    }

    const bool carries = pindex->PosCarriesQuorum();
    if (carries && !carried) {
        for (CChainState* chainstate : chainman.GetAll()) {
            if (chainstate->m_chain.Contains(pindex)) {
                // Already active: its observation window opens now, the moment
                // this node learned it is a quorum block.
                if (!chainstate->IsInitialBlockDownload()) PosNoteActiveQuorumBlock(pindex);
            } else if (pindex->IsValid(BLOCK_VALID_TRANSACTIONS) && pindex->HaveTxsDownloaded() &&
                       (chainstate->m_chain.Tip() == nullptr || (g_con_pos && PosFinalityActiveAt(pindex->nHeight)) ||
                        chainstate->setBlockIndexCandidates.value_comp()(chainstate->m_chain.Tip(), pindex))) {
                // A sibling that lost to the tip only because it was not
                // certified was pruned from the candidates; it may now win.
                // FindMostWorkChain still refuses it below the finalized point.
                chainstate->setBlockIndexCandidates.insert(pindex);
            }
        }
    }
    LogPrintf("PoS: certificate of %s (height %d) upgraded from %d to %d member(s)%s\n",
              pindex->GetBlockHash().ToString(), pindex->nHeight, before, members,
              carries && !carried ? ", now certified" : "");
    if (carries) GetMainSignals().PosCertificateToRelay(header);
    return true;
}

//! A node that receives a block that may escape a stall with a certificate
//! carrying its parent's quorum gossips that certificate (#282): another node
//! may hold the same block with fewer signatures and, without it, would rank
//! the block as uncertified for good. A block that cannot escape a stall needs
//! nothing: its headers already say it is certified.
static void PosAnnounceStallEscapeCertificate(const CChainState& chainstate, const CBlockIndex* pindex, const CBlockHeader& header)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    AssertLockHeld(::cs_main);
    if (!g_con_pos || !g_pos_bls || g_pos_committee_size <= 1) return;
    if (chainstate.IsInitialBlockDownload()) return;
    if (!PosMayEscapeStall(pindex) || !pindex->PosCarriesQuorum()) return;
    GetMainSignals().PosCertificateToRelay(header);
}

namespace {
thread_local int64_t g_pos_p2p_block_sender{ChainstateManager::PosRivalPeerTracker::LOCAL_SOURCE};
thread_local bool g_pos_p2p_block_requested{false};
} // namespace

PosP2PBlockSenderScope::PosP2PBlockSenderScope(int64_t peer_id, bool explicitly_requested)
    : m_prev(g_pos_p2p_block_sender),
      m_prev_requested(g_pos_p2p_block_requested)
{
    g_pos_p2p_block_sender = peer_id;
    g_pos_p2p_block_requested = explicitly_requested;
}

PosP2PBlockSenderScope::~PosP2PBlockSenderScope()
{
    g_pos_p2p_block_sender = m_prev;
    g_pos_p2p_block_requested = m_prev_requested;
}

int64_t PosCurrentP2PBlockSender()
{
    return g_pos_p2p_block_sender;
}

bool PosCurrentP2PBlockWasRequested()
{
    return g_pos_p2p_block_requested;
}

namespace {
bool IsOnBranch(const CBlockIndex* tip, const CBlockIndex* block)
{
    return tip && block && tip->nHeight >= block->nHeight && tip->GetAncestor(block->nHeight) == block;
}

bool AddPeerRivalAttribution(ChainstateManager::PosRivalPeerTracker& tracker, int64_t peer_id, CBlockIndex* pindex,
                             CChainState* active_cs, std::vector<CBlockIndex*>& evicted_to_discard)
{
    if (peer_id < 0 || !pindex || !pindex->pprev) return false;
    auto existing_pq = tracker.m_peer_blocks.find(peer_id);
    if (existing_pq != tracker.m_peer_blocks.end() && existing_pq->second.set.count(pindex)) return false;

    const size_t max_per_peer = tracker.m_max_blocks_per_peer;
    const size_t max_total = tracker.m_max_blocks_total;
    if (max_per_peer == 0 || max_total == 0) return false;

    const auto peer_tip_it = tracker.m_peer_tip.find(peer_id);
    const CBlockIndex* const peer_tip = peer_tip_it != tracker.m_peer_tip.end() ? peer_tip_it->second : nullptr;

    auto compact_queue = [](ChainstateManager::PosRivalPeerTracker::PeerBlockQueue& q) {
        while (q.head < q.order.size() && !q.set.count(q.order[q.head])) {
            ++q.head;
        }
        if (q.head > 1024 && q.head * 2 >= q.order.size()) {
            q.order.erase(q.order.begin(), q.order.begin() + q.head);
            q.head = 0;
        } else if (q.order.size() > 1024 && q.order.size() > q.set.size() * 4) {
            std::vector<CBlockIndex*> compacted;
            compacted.reserve(q.set.size());
            for (size_t i = q.head; i < q.order.size(); ++i) {
                if (q.set.count(q.order[i])) compacted.push_back(q.order[i]);
            }
            q.order = std::move(compacted);
            q.head = 0;
        }
    };

    auto is_on_any_tip = [&](const CBlockIndex* q) {
        for (const auto& [pid, tip] : tracker.m_peer_tip) {
            if (IsOnBranch(tip, q)) return true;
        }
        return false;
    };

    const bool is_outbound = tracker.m_outbound_peers.count(peer_id) > 0;
    const bool is_certified = PosCertificateService::GetInstance().HasVerifiedCertificate(pindex->GetBlockHash());
    const size_t reserved = std::min(tracker.m_outbound_reserved, max_total);
    const size_t effective_total = (is_outbound || is_certified) ? max_total : (max_total - reserved);

    const bool is_new_unique = tracker.m_block_peers.find(pindex) == tracker.m_block_peers.end();
    if (is_new_unique && effective_total == 0) return false;

    const size_t need_unique =
        (is_new_unique && tracker.m_block_peers.size() >= effective_total)
            ? (tracker.m_block_peers.size() - effective_total + 1)
            : 0;
    if (need_unique > 0 && existing_pq == tracker.m_peer_blocks.end()) return false;

    // Phase 1: plan all required evictions without mutating tracker state or evicted_to_discard.
    std::vector<CBlockIndex*> planned_evictions;
    if (existing_pq != tracker.m_peer_blocks.end()) {
        const auto& q = existing_pq->second;
        std::set<CBlockIndex*> planned_set;
        if (need_unique > 0) {
            for (size_t i = q.head; i < q.order.size() && planned_evictions.size() < need_unique; ++i) {
                CBlockIndex* old_q = q.order[i];
                if (!q.set.count(old_q) || planned_set.count(old_q)) continue;
                if (IsOnBranch(peer_tip, old_q)) continue;
                auto bp = tracker.m_block_peers.find(old_q);
                if (bp == tracker.m_block_peers.end() || bp->second.size() != 1) continue;
                planned_set.insert(old_q);
                planned_evictions.push_back(old_q);
            }
            if (planned_evictions.size() < need_unique) return false;
        }
        const size_t remaining_peer_blocks = q.set.size() - planned_evictions.size();
        if (remaining_peer_blocks >= max_per_peer) {
            const size_t need_more = remaining_peer_blocks - max_per_peer + 1;
            size_t found_more = 0;
            for (size_t i = q.head; i < q.order.size() && found_more < need_more; ++i) {
                CBlockIndex* old_q = q.order[i];
                if (!q.set.count(old_q) || planned_set.count(old_q)) continue;
                if (IsOnBranch(peer_tip, old_q)) continue;
                planned_set.insert(old_q);
                planned_evictions.push_back(old_q);
                ++found_more;
            }
            if (found_more < need_more) return false;
        }
    }

    // Phase 2: commit planned evictions and record the new attribution.
    if (!planned_evictions.empty()) {
        auto& q = existing_pq->second;
        for (CBlockIndex* old_q : planned_evictions) {
            q.set.erase(old_q);
            auto bp = tracker.m_block_peers.find(old_q);
            if (bp != tracker.m_block_peers.end()) {
                bp->second.erase(peer_id);
                if (bp->second.empty()) {
                    tracker.m_block_peers.erase(bp);
                    auto sup = tracker.m_body_supplier.find(old_q);
                    if (sup != tracker.m_body_supplier.end() && sup->second == peer_id) {
                        tracker.m_body_supplier.erase(sup);
                    }
                    if (active_cs && !active_cs->m_chain.Contains(old_q) &&
                        !(old_q->nStatus & BLOCK_HAVE_UNDO) && (old_q->nStatus & BLOCK_HAVE_DATA) &&
                        !tracker.m_local_blocks.count(old_q) && !is_on_any_tip(old_q)) {
                        evicted_to_discard.push_back(old_q);
                    }
                }
            }
        }
        compact_queue(q);
    }

    tracker.m_block_peers[pindex].insert(peer_id);
    auto& pq = tracker.m_peer_blocks[peer_id];
    pq.set.insert(pindex);
    pq.order.push_back(pindex);
    return true;
}
} // namespace

void ChainstateManager::PosNotePeerAnnouncement(int64_t peer_id, CBlockIndex* pindex, bool from_requested_block)
{
    AssertLockHeld(::cs_main);
    if (peer_id < 0 || !pindex || (pindex->nStatus & BLOCK_FAILED_MASK)) return;

    CBlockIndex*& cur = m_pos_rival_peers.m_peer_tip[peer_id];
    if (!cur || (cur->nStatus & BLOCK_FAILED_MASK) || pindex->nChainWork >= cur->nChainWork) {
        cur = pindex;
    } else if (!from_requested_block && cur->GetAncestor(pindex->nHeight) != pindex) {
        cur = pindex;
    } else if (!cur->HaveTxsDownloaded() && pindex->HaveTxsDownloaded() && cur->GetAncestor(pindex->nHeight) != pindex) {
        cur = pindex;
    }

    if (!m_active_chainstate) return;
    CChainState& cs = ActiveChainstate();
    std::vector<CBlockIndex*> evicted_to_discard;
    size_t walked = 0;
    for (CBlockIndex* w = pindex;
         w && w->pprev && !cs.m_chain.Contains(w) && walked < m_pos_rival_peers.m_max_blocks_per_peer;
         w = w->pprev, ++walked) {
        if (w->nStatus & BLOCK_HAVE_DATA) {
            if (!AddPeerRivalAttribution(m_pos_rival_peers, peer_id, w, &cs, evicted_to_discard)) break;
        }
    }
    if (!evicted_to_discard.empty()) cs.DiscardBlocksData(evicted_to_discard);
}

void ChainstateManager::PosNotePeerBlockDelivered(int64_t peer_id, CBlockIndex* pindex, bool was_requested, bool stored_by_peer)
{
    AssertLockHeld(::cs_main);
    if (peer_id < 0 || !pindex || !pindex->pprev || (pindex->nStatus & BLOCK_FAILED_MASK)) return;
    PosNotePeerAnnouncement(peer_id, pindex, was_requested);
    if (stored_by_peer) {
        auto pq = m_pos_rival_peers.m_peer_blocks.find(peer_id);
        if (pq != m_pos_rival_peers.m_peer_blocks.end() && pq->second.set.count(pindex)) {
            m_pos_rival_peers.m_body_supplier.emplace(pindex, peer_id);
        }
    }
}

void ChainstateManager::PosNoteLocalAnnouncement(CBlockIndex* pindex)
{
    AssertLockHeld(::cs_main);
    if (!pindex || !pindex->pprev || (pindex->nStatus & BLOCK_FAILED_MASK)) return;
    if (m_active_chainstate && ActiveChain().Contains(pindex)) return;
    m_pos_rival_peers.m_local_blocks.insert(pindex);
    m_pos_rival_peers.m_local_order.push_back(pindex);
    if (m_pos_rival_peers.m_local_order.size() > PosRivalPeerTracker::MAX_BLOCKS_PER_PEER * 2) {
        std::vector<CBlockIndex*> compact;
        std::set<CBlockIndex*> seen;
        for (auto it = m_pos_rival_peers.m_local_order.rbegin();
             it != m_pos_rival_peers.m_local_order.rend() && compact.size() < PosRivalPeerTracker::MAX_BLOCKS_PER_PEER;
             ++it) {
            if (m_pos_rival_peers.m_local_blocks.count(*it) && seen.insert(*it).second) {
                compact.push_back(*it);
            }
        }
        std::reverse(compact.begin(), compact.end());
        m_pos_rival_peers.m_local_order = std::move(compact);
        m_pos_rival_peers.m_local_blocks = std::move(seen);
    }
}

bool ChainstateManager::PosAdmitPeerBlockForStorage(CBlockIndex* pindex, int64_t source_id, bool allow_cap_bypass, bool& newly_attributed)
{
    AssertLockHeld(::cs_main);
    newly_attributed = false;
    if (!pindex || !pindex->pprev || source_id < 0) return true;
    if (m_active_chainstate && ActiveChain().Contains(pindex)) return true;

    CChainState* cs = m_active_chainstate ? &ActiveChainstate() : nullptr;
    if (allow_cap_bypass) {
        const bool already_attributed =
            m_pos_rival_peers.m_block_peers.count(pindex) > 0 ||
            m_pos_rival_peers.m_local_blocks.count(pindex) > 0;
        std::vector<CBlockIndex*> evicted_to_discard;
        const bool added = AddPeerRivalAttribution(m_pos_rival_peers, source_id, pindex, cs, evicted_to_discard);
        if (cs && !evicted_to_discard.empty()) cs->DiscardBlocksData(evicted_to_discard);
        newly_attributed = added && !already_attributed;
        return true;
    }

    if (m_pos_rival_peers.m_block_peers.count(pindex) || m_pos_rival_peers.m_local_blocks.count(pindex)) {
        return true;
    }

    std::vector<CBlockIndex*> evicted_to_discard;
    const bool added = AddPeerRivalAttribution(m_pos_rival_peers, source_id, pindex, cs, evicted_to_discard);
    if (cs && !evicted_to_discard.empty()) cs->DiscardBlocksData(evicted_to_discard);
    if (!added) return false;
    newly_attributed = true;
    return true;
}

void ChainstateManager::PosNoteBlockStored(CBlockIndex* pindex, int64_t source_id)
{
    AssertLockHeld(::cs_main);
    if (!pindex || !pindex->pprev) return;
    if (m_active_chainstate && ActiveChain().Contains(pindex)) return;

    if (source_id >= 0) {
        auto pq = m_pos_rival_peers.m_peer_blocks.find(source_id);
        if (pq != m_pos_rival_peers.m_peer_blocks.end() && pq->second.set.count(pindex)) {
            m_pos_rival_peers.m_body_supplier[pindex] = source_id;
        }
    } else if (source_id == PosRivalPeerTracker::LOCAL_SOURCE) {
        m_pos_rival_peers.m_body_supplier[pindex] = source_id;
        PosNoteLocalAnnouncement(pindex);
    }
}

void ChainstateManager::PosNoteBlockConnected(CBlockIndex* pindex)
{
    AssertLockHeld(::cs_main);
    PosNoteBlockDiscarded(pindex);
}

void ChainstateManager::PosNoteBlockDiscarded(CBlockIndex* pindex)
{
    AssertLockHeld(::cs_main);
    if (!pindex) return;
    m_pos_rival_peers.m_body_supplier.erase(pindex);
    auto bp = m_pos_rival_peers.m_block_peers.find(pindex);
    if (bp != m_pos_rival_peers.m_block_peers.end()) {
        for (int64_t peer_id : bp->second) {
            auto pq = m_pos_rival_peers.m_peer_blocks.find(peer_id);
            if (pq != m_pos_rival_peers.m_peer_blocks.end()) {
                pq->second.set.erase(pindex);
                if (pq->second.set.empty()) m_pos_rival_peers.m_peer_blocks.erase(pq);
            }
        }
        m_pos_rival_peers.m_block_peers.erase(bp);
    }
    m_pos_rival_peers.m_local_blocks.erase(pindex);
}

void ChainstateManager::PosForgetPeer(int64_t peer_id, const std::function<void(const uint256&)>& on_block_forgotten)
{
    AssertLockHeld(::cs_main);
    m_pos_rival_peers.m_peer_tip.erase(peer_id);
    m_pos_rival_peers.m_outbound_peers.erase(peer_id);
    auto it = m_pos_rival_peers.m_peer_blocks.find(peer_id);
    if (it != m_pos_rival_peers.m_peer_blocks.end()) {
        for (CBlockIndex* q : it->second.set) {
            if (on_block_forgotten) on_block_forgotten(q->GetBlockHash());
            auto bp = m_pos_rival_peers.m_block_peers.find(q);
            if (bp != m_pos_rival_peers.m_block_peers.end()) {
                bp->second.erase(peer_id);
                if (bp->second.empty()) m_pos_rival_peers.m_block_peers.erase(bp);
            }
            auto sup = m_pos_rival_peers.m_body_supplier.find(q);
            if (sup != m_pos_rival_peers.m_body_supplier.end() && sup->second == peer_id) {
                m_pos_rival_peers.m_body_supplier.erase(sup);
            }
        }
        m_pos_rival_peers.m_peer_blocks.erase(it);
    }
}

int64_t ChainstateManager::PosGetBlockBodySupplier(const CBlockIndex* pindex) const
{
    AssertLockHeld(::cs_main);
    auto it = m_pos_rival_peers.m_body_supplier.find(pindex);
    return it != m_pos_rival_peers.m_body_supplier.end() ? it->second : PosRivalPeerTracker::DISCONNECTED_SOURCE;
}

CBlockIndex* ChainstateManager::PosGetLocalRivalTip()
{
    AssertLockHeld(::cs_main);
    if (!m_active_chainstate || m_pos_rival_peers.m_local_blocks.empty()) return nullptr;
    const CChain& active = ActiveChain();
    for (auto it = m_pos_rival_peers.m_local_order.begin(); it != m_pos_rival_peers.m_local_order.end();) {
        CBlockIndex* p = *it;
        if (!m_pos_rival_peers.m_local_blocks.count(p) || active.Contains(p) || !(p->nStatus & BLOCK_HAVE_DATA)) {
            m_pos_rival_peers.m_local_blocks.erase(p);
            it = m_pos_rival_peers.m_local_order.erase(it);
        } else {
            ++it;
        }
    }
    CBlockIndex* chosen = nullptr;
    for (auto it = m_pos_rival_peers.m_local_order.rbegin(); it != m_pos_rival_peers.m_local_order.rend(); ++it) {
        CBlockIndex* p = *it;
        if ((p->nStatus & BLOCK_FAILED_MASK) || !p->HaveTxsDownloaded()) continue;
        chosen = p;
        break;
    }
    if (!chosen) return nullptr;
    // If an ancestor was re-submitted after a descendant, prefer the highest
    // valid downloaded descendant in the local set along that same branch.
    for (CBlockIndex* p : m_pos_rival_peers.m_local_blocks) {
        if ((p->nStatus & BLOCK_FAILED_MASK) || !p->HaveTxsDownloaded()) continue;
        if (p->nHeight > chosen->nHeight && p->GetAncestor(chosen->nHeight) == chosen) {
            chosen = p;
        }
    }
    return chosen;
}

std::vector<CBlockIndex*> ChainstateManager::PosDropFailedSourcesBlocks(
    CChainState& chainstate,
    CBlockIndex* failed_block,
    const std::vector<int64_t>& culpable_sources,
    const std::set<int64_t>& failed_in_pass,
    const std::set<const CBlockIndex*>& validated_in_pass)
{
    AssertLockHeld(::cs_main);
    std::set<CBlockIndex*> candidates;
    for (int64_t src : culpable_sources) {
        if (src >= 0) {
            auto it = m_pos_rival_peers.m_peer_blocks.find(src);
            if (it != m_pos_rival_peers.m_peer_blocks.end()) {
                for (CBlockIndex* q : it->second.set) {
                    candidates.insert(q);
                    auto bp = m_pos_rival_peers.m_block_peers.find(q);
                    if (bp != m_pos_rival_peers.m_block_peers.end()) {
                        bp->second.erase(src);
                        if (bp->second.empty()) m_pos_rival_peers.m_block_peers.erase(bp);
                    }
                    auto sup = m_pos_rival_peers.m_body_supplier.find(q);
                    if (sup != m_pos_rival_peers.m_body_supplier.end() && sup->second == src) {
                        m_pos_rival_peers.m_body_supplier.erase(sup);
                    }
                }
                m_pos_rival_peers.m_peer_blocks.erase(it);
            }
        } else if (src == PosRivalPeerTracker::LOCAL_SOURCE) {
            for (CBlockIndex* q : m_pos_rival_peers.m_local_blocks) {
                candidates.insert(q);
                auto sup = m_pos_rival_peers.m_body_supplier.find(q);
                if (sup != m_pos_rival_peers.m_body_supplier.end() && sup->second == PosRivalPeerTracker::LOCAL_SOURCE) {
                    m_pos_rival_peers.m_body_supplier.erase(sup);
                }
            }
            m_pos_rival_peers.m_local_blocks.clear();
            m_pos_rival_peers.m_local_order.clear();
        }
    }

    std::vector<const CBlockIndex*> surviving_tips;
    for (const auto& [peer_id, ptip] : m_pos_rival_peers.m_peer_tip) {
        if (ptip && !failed_in_pass.count(peer_id)) surviving_tips.push_back(ptip);
    }
    if (!failed_in_pass.count(PosRivalPeerTracker::LOCAL_SOURCE)) {
        if (CBlockIndex* ltip = PosGetLocalRivalTip()) surviving_tips.push_back(ltip);
    }

    std::vector<CBlockIndex*> to_discard;
    if (failed_block && failed_block->pprev && !chainstate.m_chain.Contains(failed_block) &&
        (failed_block->nStatus & BLOCK_HAVE_DATA)) {
        to_discard.push_back(failed_block);
    }

    for (CBlockIndex* q : candidates) {
        if (q == failed_block) continue;
        if (!q || !q->pprev || !(q->nStatus & BLOCK_HAVE_DATA)) continue;
        if (chainstate.m_chain.Contains(q) || (q->nStatus & BLOCK_HAVE_UNDO)) continue;
        if (validated_in_pass.count(q)) continue;
        auto bp = m_pos_rival_peers.m_block_peers.find(q);
        if (bp != m_pos_rival_peers.m_block_peers.end() && !bp->second.empty()) continue;
        bool on_surviving_branch = false;
        for (const CBlockIndex* stip : surviving_tips) {
            if (stip->nHeight >= q->nHeight && stip->GetAncestor(q->nHeight) == q) {
                on_surviving_branch = true;
                break;
            }
        }
        if (on_surviving_branch) continue;
        to_discard.push_back(q);
    }
    return to_discard;
}

//! SEQUENTIA PoS: finds the evidence a finality reconciliation may release on
//! (anchor.h). A certificate is judged against the stake state its parent
//! leaves, and that state is what the blocks below it make it, so the whole
//! branch from the fork up to the counted block goes through ConnectBlock, on
//! scratch coins and scratch registries: there is no second copy of any rule.
//!
//! An honest node relays only branches whose certificates it has verified, so a
//! forged branch comes from the peer that forged it. Each pass therefore walks
//! by peer rather than by stored branch: at most one branch per connected peer
//! (the branch of the tip that peer currently announces as its own, plus at most
//! one locally submitted branch), outbound and local branches ahead of inbound
//! branches and highest fork first within each priority group (re-seeding the
//! scratch base from the active tip when transitioning upward from a deeper
//! priority fork to a shallower inbound fork). If a peer's branch fails, every stored non-active
//! branch attributed solely to that peer is dropped without dropping shared
//! honest prefixes, the peer is punished as at connect and skipped for the rest
//! of the pass, and the walk moves on to the next peer; the next pass starts
//! again from each connected peer's current tip. cs_main is held for one step at
//! a time. Runs in the watcher thread. It only proposes evidence; the release is
//! decided in PosTryReconcileRelease.
namespace {
std::atomic<uint64_t> g_pos_rival_unload_gen{0};
} // namespace

//! Keep the walk's coins out of the node's own coins cache: a scratch view
//! reads through it, and every coin read would otherwise stay cached there.
//! Uncache drops only clean entries, never one the node has modified. Peg-in
//! spentness entries are not dropped: they cannot arise on test or sequentia
//! (no parent chain), and on a custom chain with one they cost an entry per
//! peg-in the walk reads.
static void UncacheBlockCoins(CCoinsViewCache& tip, const CBlock& block)
{
    for (const CTransactionRef& tx : block.vtx) {
        for (const CTxIn& in : tx->vin) {
            if (!in.m_is_pegin) tip.Uncache(in.prevout);
        }
        for (size_t n = 0; n < tx->vout.size(); ++n) tip.Uncache(COutPoint(tx->GetHash(), n));
    }
}

class PosRivalVerifier
{
    static constexpr int64_t RESCAN_SECONDS{5};
    static constexpr int64_t OVER_MEMORY_BACKOFF_SECONDS{300};
    static constexpr size_t MAX_OVER_MEMORY_BACKOFFS{256};

    struct ScratchScope {
        ScratchScope(StakeRegistry& stake, SupervisionRegistry& supervision)
        {
            StakeRegistry::t_scratch = &stake;
            SupervisionRegistry::t_scratch = &supervision;
        }
        ~ScratchScope()
        {
            StakeRegistry::t_scratch = nullptr;
            SupervisionRegistry::t_scratch = nullptr;
        }
    };
    struct Branch {
        CBlockIndex* tip;
        const CBlockIndex* fork;
        std::vector<int64_t> announcers;
    };

    // The pass.
    const ChainstateManager* m_chainman{nullptr};
    const CBlockIndex* m_active_tip{nullptr};
    uint256 m_final_hash;
    std::deque<Branch> m_queue;
    std::set<int64_t> m_failed_sources;
    std::set<const CBlockIndex*> m_validated_in_pass;
    std::unique_ptr<CCoinsViewCache> m_base;  //!< the coins m_base_at leaves
    const CBlockIndex* m_base_at{nullptr};
    StakeRegistry m_base_stake;
    SupervisionRegistry m_base_supervision;
    // The branch being walked, on top of the base.
    std::unique_ptr<CCoinsViewCache> m_view;
    std::unique_ptr<StakeRegistry> m_stake;
    std::unique_ptr<SupervisionRegistry> m_supervision;
    int m_next_height{0};
    // What outlives a pass.
    const CBlockIndex* m_verified{nullptr};
    std::vector<std::pair<const CBlockIndex*, FlatFilePos>> m_verified_path;
    int64_t m_next_scan{0};
    int m_unreadable_active_height{-1};
    int64_t m_unreadable_backoff_until{0};
    std::string m_unreadable_why;
    std::map<uint256, int64_t> m_over_memory_backoff_until;
    bool m_rival_seen{false};
    std::string m_why;
    uint64_t m_unload_gen{0};

    static int64_t SteadySeconds()
    {
        return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
    }
    static uint256 BranchRootHash(const CBlockIndex* walk_tip, const CBlockIndex* fork)
    {
        if (!walk_tip || !fork || walk_tip->nHeight <= fork->nHeight) return uint256();
        const CBlockIndex* const root = walk_tip->GetAncestor(fork->nHeight + 1);
        return root ? root->GetBlockHash() : uint256();
    }
    void RecordBranchOverMemoryBackoff(const CBlockIndex* walk_tip, const CBlockIndex* fork, int64_t until_s)
    {
        const uint256 root_hash = BranchRootHash(walk_tip, fork);
        if (root_hash.IsNull()) return;
        if (m_over_memory_backoff_until.size() >= MAX_OVER_MEMORY_BACKOFFS &&
            !m_over_memory_backoff_until.count(root_hash)) {
            auto oldest = std::min_element(
                m_over_memory_backoff_until.begin(), m_over_memory_backoff_until.end(),
                [](const auto& a, const auto& b) { return a.second < b.second; });
            m_over_memory_backoff_until.erase(oldest);
        }
        m_over_memory_backoff_until[root_hash] = until_s;
    }
    bool IsOverScratchMemoryCap(const CChainState& chainstate) const EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        const size_t base_mem = m_base ? m_base->DynamicMemoryUsage() : 0;
        const size_t view_mem = m_view ? m_view->DynamicMemoryUsage() : 0;
        return base_mem + view_mem > chainstate.m_coinstip_cache_size_bytes;
    }
    bool IsolateOverMemoryBranch(const CChainState& chainstate) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        m_why = "the walk needs more memory than the coins cache (-dbcache) allows";
        const int64_t backoff_until = SteadySeconds() + OVER_MEMORY_BACKOFF_SECONDS;
        if (!m_queue.empty()) {
            RecordBranchOverMemoryBackoff(m_queue.front().tip, m_queue.front().fork, backoff_until);
        }
        const size_t base_mem = m_base ? m_base->DynamicMemoryUsage() : 0;
        if (!m_view && m_base_at) {
            const int over_h = m_base_at->nHeight;
            DropWalk();
            m_base.reset();
            m_base_at = nullptr;
            m_queue.erase(
                std::remove_if(m_queue.begin(), m_queue.end(), [&](const Branch& br) {
                    if (!br.fork || br.fork->nHeight <= over_h) {
                        RecordBranchOverMemoryBackoff(br.tip, br.fork, backoff_until);
                        return true;
                    }
                    return false;
                }),
                m_queue.end());
            return !m_queue.empty();
        }
        NextBranch();
        if (base_mem > chainstate.m_coinstip_cache_size_bytes) {
            m_base.reset();
            m_base_at = nullptr;
        }
        return !m_queue.empty();
    }
    void DropWalk()
    {
        m_view.reset();
        m_stake.reset();
        m_supervision.reset();
    }
    void NextBranch()
    {
        m_queue.pop_front();
        DropWalk();
    }
    void DropPass()
    {
        m_queue.clear();
        m_failed_sources.clear();
        m_validated_in_pass.clear();
        DropWalk();
        m_base.reset();
        m_base_at = nullptr;
    }

    void Scan(ChainstateManager& chainman, CChainState& chainstate, int final_height, const uint256& final_hash, int required_height)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        const CBlockIndex* const finalized = chainman.m_blockman.LookupBlockIndex(final_hash);
        m_failed_sources.clear();
        m_validated_in_pass.clear();
        m_rival_seen = false;

        std::vector<std::pair<int64_t, CBlockIndex*>> announced;
        announced.reserve(chainman.m_pos_rival_peers.m_peer_tip.size() + 1);
        for (const auto& [peer_id, ptip] : chainman.m_pos_rival_peers.m_peer_tip) {
            if (ptip) announced.emplace_back(peer_id, ptip);
        }
        if (CBlockIndex* local_tip = chainman.PosGetLocalRivalTip()) {
            announced.emplace_back(ChainstateManager::PosRivalPeerTracker::LOCAL_SOURCE, local_tip);
        }

        const int64_t now_s = SteadySeconds();
        for (auto bit = m_over_memory_backoff_until.begin(); bit != m_over_memory_backoff_until.end();) {
            if (now_s >= bit->second) bit = m_over_memory_backoff_until.erase(bit);
            else ++bit;
        }

        std::map<CBlockIndex*, size_t> by_tip;
        for (const auto& [source_id, raw_tip] : announced) {
            if (!raw_tip || raw_tip->nHeight < required_height) continue;
            CBlockIndex* const at_req = raw_tip->GetAncestor(required_height);
            if (!at_req || (at_req->nStatus & BLOCK_FAILED_MASK)) continue;
            if (chainstate.m_chain.Contains(at_req) || (finalized && at_req->GetAncestor(final_height) == finalized)) continue;
            if (!PosAboveCheckpointFloor(chainman.m_blockman, at_req)) continue;
            m_rival_seen = true;
            if (!at_req->HaveTxsDownloaded()) continue;

            CBlockIndex* walk_tip = nullptr;
            if (raw_tip->HaveTxsDownloaded() && !(raw_tip->nStatus & BLOCK_FAILED_MASK)) {
                walk_tip = raw_tip;
            } else {
                int lo = required_height;
                int hi = raw_tip->nHeight - 1;
                while (lo < hi) {
                    const int mid = lo + (hi - lo + 1) / 2;
                    CBlockIndex* const anc = raw_tip->GetAncestor(mid);
                    if (anc && anc->HaveTxsDownloaded() && !(anc->nStatus & BLOCK_FAILED_MASK)) {
                        lo = mid;
                    } else {
                        hi = mid - 1;
                    }
                }
                walk_tip = raw_tip->GetAncestor(lo);
            }
            if (!walk_tip) continue;
            const CBlockIndex* const fork = chainstate.m_chain.FindFork(walk_tip);
            if (!fork) continue;
            if (m_unreadable_active_height >= 0 && now_s < m_unreadable_backoff_until &&
                fork->nHeight < m_unreadable_active_height) {
                if (m_why.empty()) m_why = m_unreadable_why;
                continue;
            }
            const uint256 root_hash = BranchRootHash(walk_tip, fork);
            if (!root_hash.IsNull()) {
                const auto bit = m_over_memory_backoff_until.find(root_hash);
                if (bit != m_over_memory_backoff_until.end() && now_s < bit->second) {
                    if (m_why.empty()) m_why = "the walk needs more memory than the coins cache (-dbcache) allows";
                    continue;
                }
            }

            auto [it, inserted] = by_tip.emplace(walk_tip, m_queue.size());
            if (inserted) {
                m_queue.push_back({walk_tip, fork, {source_id}});
            } else {
                auto& anns = m_queue[it->second].announcers;
                if (std::find(anns.begin(), anns.end(), source_id) == anns.end()) {
                    anns.push_back(source_id);
                }
            }
        }

        auto has_priority_source = [&](const Branch& br) {
            for (int64_t src : br.announcers) {
                if (src == ChainstateManager::PosRivalPeerTracker::LOCAL_SOURCE ||
                    chainman.m_pos_rival_peers.m_outbound_peers.count(src) > 0) {
                    return true;
                }
            }
            return false;
        };
        std::sort(m_queue.begin(), m_queue.end(), [&](const Branch& a, const Branch& b) {
            const bool a_prio = has_priority_source(a);
            const bool b_prio = has_priority_source(b);
            if (a_prio != b_prio) return a_prio;
            if (a.fork->nHeight != b.fork->nHeight) return a.fork->nHeight > b.fork->nHeight;
            return a.announcers.front() < b.announcers.front();
        });
        if (!m_queue.empty()) {
            InitBaseFromTip(chainstate);
        }
    }

    void InitBaseFromTip(CChainState& chainstate) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        m_base = std::make_unique<CCoinsViewCache>(&chainstate.CoinsTip());
        m_base_at = chainstate.m_chain.Tip();
        m_base_stake.CopyStateFrom(StakeRegistry::GetInstance());
        m_base_supervision.CopyStateFrom(SupervisionRegistry::GetInstance());
    }

    //! One active block off the base. False if the pass cannot go on.
    bool LowerBase(CChainState& chainstate, const Consensus::Params& consensus) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        const CBlockIndex* const target_fork = m_queue.empty() ? nullptr : m_queue.front().fork;
        if (!m_base || !m_base_at || !m_base_at->pprev || m_base_at->nHeight <= 0 ||
            !target_fork || m_base_at->nHeight <= target_fork->nHeight) {
            m_why = "rival walk base cannot be lowered below target fork or genesis";
            return false;
        }
        CBlock block;
        CBlockUndo undo;
        if (!ReadBlockFromDisk(block, m_base_at, consensus) || !UndoReadFromDisk(undo, m_base_at)) {
            m_why = strprintf("active block %s cannot be read back", m_base_at->GetBlockHash().ToString());
            return false;
        }
        ScratchScope scope(m_base_stake, m_base_supervision);
        if (chainstate.DisconnectBlock(block, m_base_at, *m_base) != DISCONNECT_OK) {
            m_why = strprintf("active block %s cannot be undone", m_base_at->GetBlockHash().ToString());
            return false;
        }
        PosRevertBlockStake(block, undo, m_base_at->nHeight);
        if (SupervisionActive(m_base_at->nHeight)) SupervisionRevertBlock(block, undo);
        UncacheBlockCoins(chainstate.CoinsTip(), block);
        m_base_at = m_base_at->pprev;
        return true;
    }

    //! Connect the walked branch's next block. Returns the block if it is the
    //! evidence: at the required height or above, with a full quorum.
    CBlockIndex* ConnectNext(CChainState& chainstate, const Consensus::Params& consensus, int required_height)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        CBlockIndex* const tip = m_queue.front().tip;
        CBlockIndex* const p = tip->GetAncestor(m_next_height);
        const uint256 hash = p->GetBlockHash();
        if (p->nStatus & BLOCK_FAILED_MASK) {
            m_why = strprintf("block %s is marked invalid here", hash.ToString());
            NextBranch();
            return nullptr;
        }
        CBlock block;
        if (!(p->nStatus & BLOCK_HAVE_DATA) || !ReadBlockFromDisk(block, p, consensus)) {
            m_why = strprintf("the body of block %s is not here", hash.ToString());
            NextBranch();
            return nullptr;
        }
        // The quorum of the stake state this block's parent leaves.
        const int quorum = PosSlotQuorumAt(*m_stake, p->nHeight);
        BlockValidationState state;
        CBlockUndo undo;
        bool connected{false};
        // CheckPosStakeRules verifies every BLS registration in a block before
        // it looks at the leader, so a block from a key with no stake could
        // still buy hundreds of pairings under cs_main. Refuse that one first.
        // A peg-in the parent chain has not buried deep enough yet stalls a real
        // connection without failing it (ConnectTip): not evidence yet either.
        if (!CheckPeginRipeness(block, GetValidFedpegScripts(p, consensus, false))) {
            m_why = strprintf("block %s at height %d has a peg-in that is not ripe yet", hash.ToString(), p->nHeight);
            NextBranch();
            return nullptr;
        }
        const std::optional<PosChallengeParts> parts = ParsePosBlockChallenge(block.proof.challenge);
        if (parts && m_stake->GetWeight(parts->leader) == 0) {
            state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-pos-leader-not-staker", "block leader has no registered stake");
        } else {
            ScratchScope scope(*m_stake, *m_supervision);
            connected = chainstate.ConnectBlock(block, state, p, *m_view, nullptr, /*fJustCheck=*/false, /*check_pos_rules=*/true, &undo);
            if (connected) {
                PosApplyBlockStake(block, undo, p->nHeight);
                if (SupervisionActive(p->nHeight)) SupervisionApplyBlock(block, undo);
                RawElectionInputs raw;
                m_stake->CaptureRawElectionInputs(raw, PosFinalityActiveAt(p->nHeight + 1));
                PosCertificateService::GetInstance().NotifyRivalSnapshot(
                    p->GetBlockHash(), p->nHeight, p->m_anchor_hash, PosSeedForChild(p), std::move(raw));
            }
        }
        UncacheBlockCoins(chainstate.CoinsTip(), block);
        if (!connected) {
            m_why = strprintf("block %s at height %d: %s", hash.ToString(), p->nHeight, state.ToString());
            // Refused: punish the sender as at connect, drop the failing body
            // and every stored non-active branch attributed solely to the
            // culpable source(s) without dropping any shared honest prefix, and
            // skip those source(s) for the rest of this pass. No block hash is
            // marked failed.
            if (state.IsInvalid() && state.GetResult() != BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE) {
                GetMainSignals().BlockChecked(block, state);

                const int64_t supplier = chainstate.m_chainman.PosGetBlockBodySupplier(p);
                const std::vector<int64_t> announcers = m_queue.front().announcers;
                std::vector<int64_t> culpable;
                auto add_culpable = [&](int64_t src) {
                    if (src == ChainstateManager::PosRivalPeerTracker::DISCONNECTED_SOURCE) return;
                    if (std::find(culpable.begin(), culpable.end(), src) == culpable.end()) culpable.push_back(src);
                };
                add_culpable(supplier);
                for (int64_t ann : announcers) {
                    if (state.GetResult() != BlockValidationResult::BLOCK_MUTATED || ann == supplier) {
                        add_culpable(ann);
                    }
                }
                for (int64_t src : culpable) m_failed_sources.insert(src);

                const std::vector<CBlockIndex*> to_discard =
                    chainstate.m_chainman.PosDropFailedSourcesBlocks(chainstate, p, culpable, m_failed_sources, m_validated_in_pass);
                chainstate.DiscardBlocksData(to_discard);

                NextBranch();
                for (auto it = m_queue.begin(); it != m_queue.end();) {
                    auto& anns = it->announcers;
                    anns.erase(std::remove_if(anns.begin(), anns.end(),
                                              [&](int64_t s) { return m_failed_sources.count(s) > 0; }),
                               anns.end());
                    if (anns.empty() || !it->tip->HaveTxsDownloaded()) {
                        it = m_queue.erase(it);
                    } else {
                        ++it;
                    }
                }
                return nullptr;
            }
            NextBranch();
            return nullptr;
        }
        m_validated_in_pass.insert(p);
        if (IsOverScratchMemoryCap(chainstate)) {
            (void)IsolateOverMemoryBranch(chainstate);
            return nullptr;
        }
        // Out-ranking the tip as well, by fork choice's own comparator: the
        // release then moves the node at once.
        const int signers = PosCertificateMembers(block, p->nHeight);
        bool carries = (signers > 0 ? signers : (int)p->m_pos_countersigs) >= quorum;
        if (PosFinalityActiveAt(p->nHeight)) {
            carries = false;
        } else if (g_pos_public_committee && PosRoundCertsAt(p->nHeight)) {
            // From the round-certificate height only the quorum form carries
            // the quorum, whatever an escape form's seats: the body's, just
            // verified, or a quorum form adopted for the block since.
            const std::optional<PosRoundCert> cert = ParsePosRoundCertSolution(block.proof.solution);
            carries = (cert && cert->form == PosRoundCertForm::QUORUM) ||
                      ((p->nStatus & BLOCK_POS_CERT_DECIDED) && (p->nStatus & BLOCK_POS_CERTIFIED));
        }
        if (p->nHeight >= required_height && carries &&
            CBlockIndexWorkComparator()(chainstate.m_chain.Tip(), p)) {
            return p;
        }
        if (++m_next_height > tip->nHeight) NextBranch();
        return nullptr;
    }

    //! One block's work. False when this call has nothing more to do.
    bool Step(ChainstateManager& chainman, int final_height, const uint256& final_hash, int required_height, PosRivalVerdict& out)
        EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
    {
        const uint64_t unload_gen = g_pos_rival_unload_gen.load(std::memory_order_acquire);
        if (m_unload_gen != unload_gen) {
            Reset();
            m_unload_gen = unload_gen;
        }
        if (m_chainman != &chainman) {
            Reset();
            m_chainman = &chainman;
        }
        CChainState& chainstate = chainman.ActiveChainstate();
        const Consensus::Params& consensus = Params().GetConsensus();
        if (m_final_hash != final_hash) {
            DropPass();
            m_final_hash = final_hash;
            m_verified = nullptr;
            m_verified_path.clear();
            m_next_scan = 0;
            m_unreadable_active_height = -1;
            m_unreadable_backoff_until = 0;
            m_unreadable_why.clear();
            m_over_memory_backoff_until.clear();
        }
        if (m_verified) {
            // Still the evidence only while every block under it still stands.
            const CBlockIndex* v = m_verified;
            while (v && !chainstate.m_chain.Contains(v) && (v->nStatus & BLOCK_HAVE_DATA) && !(v->nStatus & BLOCK_FAILED_MASK)) v = v->pprev;
            const CBlockIndex* const first = m_verified_path.empty() ? nullptr : m_verified_path.back().first;
            if (v && first && v == first->pprev && CBlockIndexWorkComparator()(chainstate.m_chain.Tip(), m_verified) &&
                PosAboveCheckpointFloor(chainman.m_blockman, m_verified)) {
                out.certified = m_verified;
                out.path = m_verified_path;
                return false;
            }
            m_verified = nullptr;
            m_verified_path.clear();
        }
        if (m_active_tip != chainstate.m_chain.Tip()) {
            DropPass();
            m_active_tip = chainstate.m_chain.Tip();
            m_unreadable_active_height = -1;
            m_unreadable_backoff_until = 0;
            m_unreadable_why.clear();
        }
        while (!m_queue.empty()) {
            auto& anns = m_queue.front().announcers;
            const bool had_p2p = std::any_of(anns.begin(), anns.end(), [](int64_t s) { return s >= 0; });
            anns.erase(std::remove_if(anns.begin(), anns.end(), [&](int64_t s) {
                return s >= 0 && !chainman.PosIsPeerTracked(s);
            }), anns.end());
            if (had_p2p && anns.empty()) {
                NextBranch();
                continue;
            }
            break;
        }
        if (m_queue.empty()) {
            m_base.reset();
            m_base_at = nullptr;
            const int64_t now = SteadySeconds();
            if (now < m_next_scan) return false;
            m_next_scan = now + RESCAN_SECONDS;
            Scan(chainman, chainstate, final_height, final_hash, required_height);
            return !m_queue.empty();
        }
        if (IsOverScratchMemoryCap(chainstate)) {
            return IsolateOverMemoryBranch(chainstate);
        }
        if (!m_view) {
            const CBlockIndex* const target_fork = m_queue.front().fork;
            if (!target_fork || !chainstate.m_chain.Contains(target_fork)) {
                if (m_active_tip != chainstate.m_chain.Tip()) {
                    DropPass();
                    return false;
                }
                NextBranch();
                return !m_queue.empty();
            }
            if (!m_base || !m_base_at || m_base_at->nHeight < target_fork->nHeight ||
                m_base_at->GetAncestor(target_fork->nHeight) != target_fork) {
                InitBaseFromTip(chainstate);
                if (IsOverScratchMemoryCap(chainstate)) {
                    return IsolateOverMemoryBranch(chainstate);
                }
            }
            if (m_base_at != target_fork) {
                if (LowerBase(chainstate, consensus)) return true;
                const int failed_active_h = m_base_at ? m_base_at->nHeight : 0;
                if (failed_active_h > 0) {
                    const int64_t now_s = SteadySeconds();
                    m_unreadable_active_height = (now_s < m_unreadable_backoff_until)
                                                     ? std::max(m_unreadable_active_height, failed_active_h)
                                                     : failed_active_h;
                    m_unreadable_backoff_until = now_s + RESCAN_SECONDS;
                    m_unreadable_why = m_why;
                }
                DropWalk();
                m_base.reset();
                m_base_at = nullptr;
                m_queue.erase(
                    std::remove_if(m_queue.begin(), m_queue.end(), [&](const Branch& br) {
                        return !br.fork || br.fork->nHeight < failed_active_h;
                    }),
                    m_queue.end());
                return !m_queue.empty();
            }
            m_view = std::make_unique<CCoinsViewCache>(m_base.get());
            m_stake = std::make_unique<StakeRegistry>();
            m_stake->CopyStateFrom(m_base_stake);
            m_supervision = std::make_unique<SupervisionRegistry>();
            m_supervision->CopyStateFrom(m_base_supervision);
            m_next_height = target_fork->nHeight + 1;
            return true;
        }
        if (CBlockIndex* const evidence = ConnectNext(chainstate, consensus, required_height)) {
            m_verified = evidence;
            m_verified_path.clear();
            for (const CBlockIndex* q = evidence; !chainstate.m_chain.Contains(q); q = q->pprev) {
                m_verified_path.emplace_back(q, q->GetBlockPos());
            }
            LogPrintf("PoS finality reconciliation: rival block %s (height %d) validated from the fork at height %d\n",
                      evidence->GetBlockHash().ToString(), evidence->nHeight, evidence->nHeight - (int)m_verified_path.size());
            DropPass();
            out.certified = evidence;
            out.path = m_verified_path;
            return false;
        }
        return !m_queue.empty();
    }

public:
    void Reset()
    {
        DropPass();
        m_chainman = nullptr;
        m_active_tip = nullptr;
        m_final_hash.SetNull();
        m_verified = nullptr;
        m_verified_path.clear();
        m_next_scan = 0;
        m_unreadable_active_height = -1;
        m_unreadable_backoff_until = 0;
        m_unreadable_why.clear();
        m_over_memory_backoff_until.clear();
        m_rival_seen = false;
        m_why.clear();
        m_unload_gen = g_pos_rival_unload_gen.load(std::memory_order_acquire);
    }

    PosRivalVerdict Run(ChainstateManager& chainman, int final_height, const uint256& final_hash, int required_height, int64_t budget_ms)
        LOCKS_EXCLUDED(::cs_main)
    {
        const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds{budget_ms};
        PosRivalVerdict out;
        int steps{0};
        int64_t longest_hold_us{0};
        while (!ShutdownRequested()) {
            bool more;
            {
                LOCK(::cs_main);
                const int64_t start{GetTimeMicros()};
                more = Step(chainman, final_height, final_hash, required_height, out);
                longest_hold_us = std::max(longest_hold_us, GetTimeMicros() - start);
            }
            ++steps;
            if (!more || std::chrono::steady_clock::now() >= deadline) break;
            if (g_pos_reconcile_steps_per_poll > 0 && steps >= g_pos_reconcile_steps_per_poll) break;
            // Let whoever waits for cs_main have it.
            UninterruptibleSleep(std::chrono::milliseconds{1});
        }
        LogPrint(BCLog::VALIDATION, "PoS reconciliation walk: %d steps, longest cs_main hold %d us, %u branches queued\n",
                 steps, longest_hold_us, (unsigned)m_queue.size());
        out.rival_seen = out.certified != nullptr || m_rival_seen;
        if (!out.certified) out.why = m_why;
        return out;
    }
};

namespace {
Mutex g_pos_rival_verifier_mutex;
PosRivalVerifier g_pos_rival_verifier GUARDED_BY(g_pos_rival_verifier_mutex);
} // namespace

PosRivalVerdict PosVerifyRivalBranches(ChainstateManager& chainman, int final_height, const uint256& final_hash,
                                       int required_height, int64_t budget_ms)
{
    LOCK(g_pos_rival_verifier_mutex);
    return g_pos_rival_verifier.Run(chainman, final_height, final_hash, required_height, budget_ms);
}

void PosResetRivalVerifierForTesting()
{
    LOCK(g_pos_rival_verifier_mutex);
    g_pos_rival_verifier.Reset();
}

// Recompute the immediate-finality point from `tip`: the highest active-chain
// block carrying a full quorum whose observation window has elapsed.
//
// Why the window (paper §6.2): majority quorums overlap in only two members, so
// two members who sign BOTH of two same-height proposals can complete two
// certificates when the honest members happen to split between them — a split
// an attacker can provoke by timing a late proposal, without any network
// partition. Finalizing on connection would let each half keep the block it
// saw first, forever. Both certificates are ~300-byte gossip objects that every
// node relays at once, so within a few seconds every node holds both, and the
// fork-choice comparator (certified first, then lower VRF, then lower hash;
// never the countersignature count, which differs between nodes) gives every
// node the same winner. Keeping the newest quorum block
// reorganizable for that long turns a permanent split into a short contested
// height; keeping a split alive would require hiding one certificate from half
// the network for the whole window, i.e. a real partition.
static void RecomputePosImmediateFinality(const CBlockIndex* tip,
                                          const std::function<const CBlockIndex*(const uint256&)>& lookup)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    const int old_final_height = g_pos_immediate_final_height;
    const int64_t now = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now().time_since_epoch()).count();
    // A competing certificate whose block we have not judged yet keeps its
    // height undecided (bounded by the hold) -- and with it every block above,
    // or finalizing a later block would finalize the contested one with it.
    int held_floor = std::numeric_limits<int>::max();
    if (g_pos_finality_delay_ms > 0) {
        int scanned = 0;
        for (const CBlockIndex* f = tip; f && f->nHeight > 0 && f->nHeight > old_final_height && scanned < 200;
             f = f->pprev, ++scanned) {
            if (!PosHeldBy(f, now, lookup).empty()) held_floor = f->nHeight;
        }
    }
    // The finalized point never moves back into its window: the block already
    // final, and every ancestor of it, stays final without being observed
    // again, and the walk can stop at the first quorum block among them. If
    // a reorg has taken the final block off the active chain (only Bitcoin
    // does that: the anchor watcher invalidating it), its ancestors that
    // remain are still final, and the blocks of the new branch above them
    // pass through their own windows.
    const CBlockIndex* old_final = old_final_height >= 0 ? lookup(g_pos_immediate_final_hash) : nullptr;
    // Blocks loaded from disk above the restored point are observed from load time.
    const bool load_window_open = g_pos_load_ms > 0 && now - g_pos_load_ms < g_pos_finality_delay_ms;
    if (g_pos_cert_epoch != g_pos_final_floor_epoch) g_pos_final_floor_height = -1; // an answer below it may have changed
    g_pos_immediate_final_height = -1;
    const CBlockIndex* lowest_pending = nullptr; // lowest quorum block passed over (in its window, or held)
    bool settled = false;
    int examined = 0;
    for (const CBlockIndex* f = tip; f && f->nHeight > 0; f = f->pprev, ++examined) {
        if (f->nHeight == g_pos_final_floor_height && f->GetBlockHash() == g_pos_final_floor_hash) {
            // Nothing below here up to the floor's finalized block is a quorum block.
            if (g_pos_final_floor_final_height >= 0) {
                if (const CBlockIndex* b = lookup(g_pos_final_floor_final_hash)) {
                    g_pos_immediate_final_height = b->nHeight;
                    g_pos_immediate_final_hash = b->GetBlockHash();
                }
            }
            break;
        }
        if (!settled && old_final && f->nHeight <= old_final->nHeight && old_final->GetAncestor(f->nHeight) == f) {
            settled = true;
        }
        // The finalized block itself stays final whatever its answer says now.
        if (!f->PosCarriesQuorum() && f != old_final) continue;
        if (!settled && g_pos_finality_delay_ms > 0) {
            auto it = g_pos_quorum_first_active.find(f->GetBlockHash());
            const bool loaded = it == g_pos_quorum_first_active.end();
            const bool in_window = loaded ? load_window_open : now - it->second.second < g_pos_finality_delay_ms;
            if (in_window || f->nHeight >= held_floor) {  // still observed, or contested at or below it
                lowest_pending = f;
                // With nothing restored, every lower block is in its window
                // too: it was loaded at the same time, or connected since.
                if (in_window && loaded && !old_final) break;
                continue;
            }
        }
        g_pos_immediate_final_height = f->nHeight;
        g_pos_immediate_final_hash = f->GetBlockHash();
        break;
    }
    // The next pass need look no lower than the lowest block this one passed
    // over that may still become final (or the tip, if none).
    if (const CBlockIndex* floor = lowest_pending ? lowest_pending->pprev : tip) {
        g_pos_final_floor_height = floor->nHeight;
        g_pos_final_floor_hash = floor->GetBlockHash();
        g_pos_final_floor_epoch = g_pos_cert_epoch;
        g_pos_final_floor_final_height = g_pos_immediate_final_height;
        g_pos_final_floor_final_hash = g_pos_immediate_final_hash;
    }
    if (examined > 100) {
        LogPrint(BCLog::BENCH, "PoS finality: a pass examined %d blocks below the tip (finalized height %d)\n",
                 examined, g_pos_immediate_final_height);
    }
    // A window is never needed at or below the finalized point.
    for (auto it = g_pos_quorum_first_active.begin(); it != g_pos_quorum_first_active.end();) {
        if (it->second.first <= g_pos_immediate_final_height) it = g_pos_quorum_first_active.erase(it);
        else ++it;
    }
    // Reconciliation (anchor.h): a RISING finalized point means a
    // quorum-certified block extended this chain — our branch is alive, so
    // restart the abandonment patience clock.
    if (g_pos_immediate_final_height > old_final_height) {
        PosStampFinalAdvanceNow();
    }
}

static uint256 PosFinalizedHashForDisk()
{
    AssertLockHeld(::cs_main);
    return g_pos_immediate_final_height >= 0 ? g_pos_immediate_final_hash : uint256();
}

void PosRestoreImmediateFinality(ChainstateManager& chainman)
{
    if (!g_con_pos) return;
    LOCK(::cs_main);
    uint256 hash;
    const CBlockIndex* restored = nullptr;
    if (chainman.m_blockman.m_block_tree_db->ReadPosFinalized(hash) && !hash.IsNull()) {
        restored = chainman.m_blockman.LookupBlockIndex(hash);
    }
    g_pos_immediate_final_height = restored ? restored->nHeight : -1;
    g_pos_immediate_final_hash = restored ? restored->GetBlockHash() : uint256();
    g_pos_final_floor_height = -1;
    g_pos_load_ms = PosSteadyMs();
    const CBlockIndex* tip = chainman.ActiveChain().Tip();
    if (tip) RecomputePosImmediateFinality(tip, [&chainman](const uint256& h) { return chainman.m_blockman.LookupBlockIndex(h); });
    LogPrintf("PoS finality: restored finalized point %s (height %d); finalized now %s (height %d)\n",
              restored ? hash.ToString() : "none", restored ? restored->nHeight : -1,
              g_pos_immediate_final_height >= 0 ? g_pos_immediate_final_hash.ToString() : "none",
              g_pos_immediate_final_height);
}

void PosRefreshImmediateFinality(ChainstateManager& chainman)
{
    if (!g_con_pos) return;
    LOCK(::cs_main);
    const CBlockIndex* tip = chainman.ActiveChain().Tip();
    if (tip) RecomputePosImmediateFinality(tip, [&chainman](const uint256& h) { return chainman.m_blockman.LookupBlockIndex(h); });
    for (auto it = g_pos_competing_certs.begin(); it != g_pos_competing_certs.end() && tip;) {
        if (it->first + 100 < tip->nHeight) it = g_pos_competing_certs.erase(it);
        else ++it;
    }
}

bool PosIsImmediatelyFinal(ChainstateManager& chainman, const CBlockIndex* pindex)
{
    if (pindex == nullptr) return false;
    LOCK(::cs_main);
    if (g_pos_immediate_final_height < 0 || pindex->nHeight > g_pos_immediate_final_height) return false;
    const CBlockIndex* final_block = chainman.m_blockman.LookupBlockIndex(g_pos_immediate_final_hash);
    return final_block && chainman.ActiveChain().Contains(final_block) &&
           final_block->GetAncestor(pindex->nHeight) == pindex;
}

PosFinalityInfo PosGetFinalityInfo(ChainstateManager& chainman)
{
    LOCK(::cs_main);
    PosFinalityInfo info;
    info.final_height = g_pos_immediate_final_height;
    info.final_hash = g_pos_immediate_final_hash;
    const int64_t now = PosSteadyMs();
    const auto lookup = [&chainman](const uint256& h) { return chainman.m_blockman.LookupBlockIndex(h); };
    for (const CBlockIndex* f = chainman.ActiveChain().Tip(); f && f->nHeight > info.final_height; f = f->pprev) {
        for (const uint256& h : PosHeldBy(f, now, lookup)) info.held_by.emplace_back(f->nHeight, h);
    }
    return info;
}

void CChainState::UpdateTip(const CBlockIndex* pindexNew)
{
    // SEQUENTIA: the early set is judged again at every new tip (doc 6.4).
    if (g_btcpay_early_size.load() > 0) g_btcpay_attach_wake = true;
    AssertLockHeld(::cs_main);
    const auto& coins_tip = this->CoinsTip();

    // The remainder of the function isn't relevant if we are not acting on
    // the active chainstate, so return if need be.
    if (this != &m_chainman.ActiveChainstate()) {
        // Only log every so often so that we don't bury log messages at the tip.
        constexpr int BACKGROUND_LOG_INTERVAL = 2000;
        if (pindexNew->nHeight % BACKGROUND_LOG_INTERVAL == 0) {
            UpdateTipLog(coins_tip, pindexNew, m_params, __func__, "[background validation] ", "");
        }
        return;
    }

    // SEQUENTIA immediate finality: recompute the highest active-chain block that
    // carries its parent's certification quorum (CBlockIndex::PosCarriesQuorum).
    // Such a block is "final" —
    // no SEQ-internal competitor may reorg it (enforced at accept time, below).
    // Recomputing from the *active* chain on every tip change means a Bitcoin
    // reorg (the anchor watcher invalidating a finalized block) or a manual
    // invalidate/reconsider naturally lowers the finalized point — Bitcoin stays
    // the security root. Escaping-stall / leader-only (sub-quorum) tips simply
    // leave no immediate-final point until a quorum block is connected. The
    // newest quorum block becomes final only after its observation window
    // (-posfinalitydelayms, see RecomputePosImmediateFinality).
    if (g_con_pos) {
        UpdatePosClockWarning(pindexNew);
        RecomputePosImmediateFinality(pindexNew, [this](const uint256& h) { return m_blockman.LookupBlockIndex(h); });
        // Only stakers with a registered BLS key sit on the public committee.
        // When fewer than two do, one key certifies and finalizes on its own
        // whatever the stake behind the rest, and with none no certificate can
        // verify and the chain stops. Neither showed anywhere; say so loudly.
        if (g_pos_public_committee && g_pos_committee_size > 1) {
            static int warned_size = -1;
            const int size = PosPublicCommitteeSize(StakeRegistry::GetInstance(), PosFinalityActiveAt(pindexNew->nHeight + 1));
            if (size <= 1 && size != warned_size) {
                const std::string msg = size == 0
                    ? "No staker has a registered committee BLS key: no block can be certified and the chain cannot advance until one registers."
                    : "Only one staker has a registered committee BLS key: that single key certifies and finalizes every block, whatever the stake of the others.";
                LogPrintf("WARNING: %s\n", msg);
                SetMiscWarning(Untranslated(msg));
                warned_size = size;
            } else if (size > 1 && warned_size >= 0) {
                LogPrintf("The committee has %d BLS-registered members again\n", size);
                SetMiscWarning(bilingual_str());
                warned_size = -1;
            }
        }
        // Release token consumed: once the active chain contains the released
        // rival block the reorg has happened and the recomputed finalized point
        // protects the adopted branch. Clear so the gate is airtight again.
        if (g_pos_reconcile_release_height >= 0 && pindexNew->nHeight >= g_pos_reconcile_release_height) {
            const CBlockIndex* anc = pindexNew->GetAncestor(g_pos_reconcile_release_height);
            if (anc && anc->GetBlockHash() == g_pos_reconcile_release_hash) {
                g_pos_reconcile_release_height = -1;
                g_pos_reconcile_release_hash.SetNull();
                g_pos_reconcile_release_final_hash.SetNull();
            }
        }
        // Not consumed, and finality moved off the released block's history or
        // the checkpoint floor rose above the evidence's fork: finality protects
        // this node's branch again.
        if (g_pos_reconcile_release_height >= 0 && !PosReconcileReleaseHolds(m_blockman)) {
            PosRevokeReconcileRelease("the finalized point or the checkpoint floor moved");
        }
    }

    // New best block
    if (m_mempool) {
        m_mempool->AddTransactionsUpdated(1);
    }

    {
        LOCK(g_best_block_mutex);
        g_best_block = pindexNew->GetBlockHash();
        g_best_block_cv.notify_all();
    }

    bilingual_str warning_messages;
    if (!this->IsInitialBlockDownload()) {
        const CBlockIndex* pindex = pindexNew;
        for (int bit = 0; bit < VERSIONBITS_NUM_BITS; bit++) {
            WarningBitsConditionChecker checker(bit);
            ThresholdState state = checker.GetStateFor(pindex, m_params.GetConsensus(), warningcache[bit]);
            if (state == ThresholdState::ACTIVE || state == ThresholdState::LOCKED_IN) {
                const bilingual_str warning = strprintf(_("Unknown new rules activated (versionbit %i)"), bit);
                if (state == ThresholdState::ACTIVE) {
                    DoWarning(warning);
                } else {
                    AppendWarning(warning_messages, warning);
                }
            }
        }
    }
    UpdateTipLog(coins_tip, pindexNew, m_params, __func__, "", warning_messages.original);

    ForceUntrimHeader(pindexNew);
    // Do some logging if dynafed parameters changed.
    if (pindexNew->pprev && !pindexNew->dynafed_params().IsNull()) {
        int height = pindexNew->nHeight;
        uint256 hash = pindexNew->GetBlockHash();
        uint256 root = pindexNew->dynafed_params().m_current.CalculateRoot();
        ForceUntrimHeader(pindexNew->pprev);
        if (pindexNew->pprev->dynafed_params().IsNull()) {
            LogPrintf("Dynafed activated in block %d:%s: %s\n", height, hash.GetHex(), root.GetHex());
        } else if (root != pindexNew->pprev->dynafed_params().m_current.CalculateRoot()) {
            LogPrintf("New dynafed parameters activated in block %d:%s: %s\n", height, hash.GetHex(), root.GetHex());
        }
    }
}

/** Disconnect m_chain's tip.
  * After calling, the mempool will be in an inconsistent state, with
  * transactions from disconnected blocks being added to disconnectpool.  You
  * should make the mempool consistent again by calling MaybeUpdateMempoolForReorg.
  * with cs_main held.
  *
  * If disconnectpool is nullptr, then no disconnected transactions are added to
  * disconnectpool (note that the caller is responsible for mempool consistency
  * in any case).
  */
bool CChainState::DisconnectTip(BlockValidationState& state, DisconnectedBlockTransactions* disconnectpool)
{
    AssertLockHeld(cs_main);
    if (m_mempool) AssertLockHeld(m_mempool->cs);

    CBlockIndex *pindexDelete = m_chain.Tip();
    assert(pindexDelete);
    // Blocks forgotten because they were on this chain can now be rivals.
    m_rivals_loaded = false;
    // Read block from disk.
    std::shared_ptr<CBlock> pblock = std::make_shared<CBlock>();
    CBlock& block = *pblock;
    if (!ReadBlockFromDisk(block, pindexDelete, m_params.GetConsensus())) {
        return error("DisconnectTip(): Failed to read block");
    }
    // Apply the block atomically to the chain state.
    int64_t nStart = GetTimeMicros();
    {
        CCoinsViewCache view(&CoinsTip());
        assert(view.GetBestBlock() == pindexDelete->GetBlockHash());
        if (DisconnectBlock(block, pindexDelete, view) != DISCONNECT_OK)
            return error("DisconnectTip(): DisconnectBlock %s failed", pindexDelete->GetBlockHash().ToString());
        PreserveRivalWalks(view);
        bool flushed = view.Flush();
        assert(flushed);
    }
    LogPrint(BCLog::BENCH, "- Disconnect block: %.2fms\n", (GetTimeMicros() - nStart) * MILLI);
    // Write the chain state to disk, if necessary.
    if (!FlushStateToDisk(state, FlushStateMode::IF_NEEDED)) {
        return false;
    }

    if (disconnectpool && m_mempool) {
        // Save transactions to re-add to mempool at end of reorg
        for (auto it = block.vtx.rbegin(); it != block.vtx.rend(); ++it) {
            disconnectpool->addTransaction(*it);
        }
        while (disconnectpool->DynamicMemoryUsage() > MAX_DISCONNECTED_TX_POOL_SIZE * 1000) {
            // Drop the earliest entry, and remove its children from the mempool.
            auto it = disconnectpool->queuedTx.get<insertion_order>().begin();
            m_mempool->removeRecursive(**it, MemPoolRemovalReason::REORG);
            disconnectpool->removeEntry(it);
        }
    }

    if (g_con_pos && PosFinalityActiveAt(pindexDelete->nHeight)) {
        for (const auto& pair : pindexDelete->pos_archived_pairs) {
            if (!m_chainman.FinalityStores().evidence.Unpin(pair)) return AbortNode(state, "Failed to unpin evidence");
        }
    }
    m_chain.SetTip(pindexDelete->pprev);
    if (this == &m_chainman.ActiveChainstate()) {
        const CBlockIndex* new_tip = pindexDelete->pprev;
        PosSigningNoteTipDisconnected(new_tip ? new_tip->nHeight : -1,
                                      new_tip ? new_tip->m_anchor_height : 0);
    }

    UpdateTip(pindexDelete->pprev);

    // SEQUENTIA PoS: exact inverse of the ConnectTip stake mirroring. A
    // missed update would silently desync the consensus-feeding registry
    // from peers (different weights ⇒ different sortition results), so a
    // failure here is fatal, like any other undo-data failure on disconnect.
    if (g_con_pos && pindexDelete->nHeight > 0) {
        CBlockUndo block_undo;
        if (UndoReadFromDisk(block_undo, pindexDelete)) {
            PosRevertBlockStake(block, block_undo, pindexDelete->nHeight);
            pindexDelete->pprev->m_pos_child_quorum = PosSlotQuorumAt(StakeRegistry::GetInstance(), pindexDelete->nHeight);
        } else {
            return AbortNode(state, "Failed to read undo data for stake tracking; the stake registry would desync from consensus");
        }
    }

    // SEQUENTIA: the same discipline for the supervision registry, which feeds
    // consensus just as directly -- it decides which spends are frozen and
    // which key may freeze. Gated on the height because below it a declaration
    // is inert data that never supervised anything.
    if (SupervisionActive(pindexDelete->nHeight)) {
        CBlockUndo block_undo;
        if (UndoReadFromDisk(block_undo, pindexDelete)) {
            SupervisionRevertBlock(block, block_undo);
        } else {
            return AbortNode(state, "Failed to read undo data for supervision tracking; the supervision registry would desync from consensus");
        }
    }

    if (g_con_pos && this == &m_chainman.ActiveChainstate() && pindexDelete->pprev != nullptr &&
        (!IsInitialBlockDownload() || (pindexDelete->pprev->nHeight == 0 && !fImporting && !fReindex))) {
        const CBlockIndex* new_tip = pindexDelete->pprev;
        RawElectionInputs raw;
        StakeRegistry::GetCanonicalInstance().CaptureRawElectionInputs(raw, PosFinalityActiveAt(new_tip->nHeight + 1));
        PosCertificateService::GetInstance().NotifyActiveTipSnapshot(
            new_tip->GetBlockHash(), new_tip->nHeight, new_tip->m_anchor_hash, PosSeedForChild(new_tip), std::move(raw));
    }

    // Let wallets know transactions went from 1-confirmed to
    // 0-confirmed or conflicted:
    GetMainSignals().BlockDisconnected(pblock, pindexDelete);
    return true;
}

static int64_t nTimeReadFromDisk = 0;
static int64_t nTimeConnectTotal = 0;
static int64_t nTimeFlush = 0;
static int64_t nTimeChainState = 0;
static int64_t nTimePostConnect = 0;

struct PerBlockConnectTrace {
    CBlockIndex* pindex = nullptr;
    std::shared_ptr<const CBlock> pblock;
    PerBlockConnectTrace() {}
};
/**
 * Used to track blocks whose transactions were applied to the UTXO state as a
 * part of a single ActivateBestChainStep call.
 *
 * This class is single-use, once you call GetBlocksConnected() you have to throw
 * it away and make a new one.
 */
class ConnectTrace {
private:
    std::vector<PerBlockConnectTrace> blocksConnected;

public:
    explicit ConnectTrace() : blocksConnected(1) {}

    void BlockConnected(CBlockIndex* pindex, std::shared_ptr<const CBlock> pblock) {
        assert(!blocksConnected.back().pindex);
        assert(pindex);
        assert(pblock);
        blocksConnected.back().pindex = pindex;
        blocksConnected.back().pblock = std::move(pblock);
        blocksConnected.emplace_back();
    }

    std::vector<PerBlockConnectTrace>& GetBlocksConnected() {
        // We always keep one extra block at the end of our list because
        // blocks are added after all the conflicted transactions have
        // been filled in. Thus, the last entry should always be an empty
        // one waiting for the transactions from the next block. We pop
        // the last entry here to make sure the list we return is sane.
        assert(!blocksConnected.back().pindex);
        blocksConnected.pop_back();
        return blocksConnected;
    }
};

/**
 * Connect a new block to m_chain. pblock is either nullptr or a pointer to a CBlock
 * corresponding to pindexNew, to bypass loading it again from disk.
 *
 * The block is added to connectTrace if connection succeeds.
 */
bool CChainState::ConnectTip(BlockValidationState& state, CBlockIndex* pindexNew, const std::shared_ptr<const CBlock>& pblock, ConnectTrace& connectTrace, DisconnectedBlockTransactions& disconnectpool, bool& fStall, bool reorg_pending)
{
    AssertLockHeld(cs_main);
    if (m_mempool) AssertLockHeld(m_mempool->cs);

    assert(pindexNew->pprev == m_chain.Tip());
    // Read block from disk.
    int64_t nTime1 = GetTimeMicros();
    std::shared_ptr<const CBlock> pthisBlock;
    if (!pblock) {
        std::shared_ptr<CBlock> pblockNew = std::make_shared<CBlock>();
        if (!ReadBlockFromDisk(*pblockNew, pindexNew, m_params.GetConsensus())) {
            return AbortNode(state, "Failed to read block");
        }
        pthisBlock = pblockNew;
    } else {
        pthisBlock = pblock;
    }
    const CBlock& blockConnecting = *pthisBlock;

    const auto& fedpegscripts = GetValidFedpegScripts(pindexNew, m_params.GetConsensus(), false /* nextblock_validation */);
    if (!CheckPeginRipeness(blockConnecting, fedpegscripts)) {
        LogPrintf("STALLING further progress in ConnectTip while waiting for parent chain daemon to catch up! Chain will not grow until this is remedied!\n");
        fStall = true;
        return true;
    }

    // Apply the block atomically to the chain state.
    int64_t nTime2 = GetTimeMicros(); nTimeReadFromDisk += nTime2 - nTime1;
    int64_t nTime3;
    LogPrint(BCLog::BENCH, "  - Load block from disk: %.2fms [%.2fs]\n", (nTime2 - nTime1) * MILLI, nTimeReadFromDisk * MICRO);

    // ELEMENTS:
    // For mempool removal with pegin conflicts
    std::set<std::pair<uint256, COutPoint>> setPeginsSpent;

    {
        CCoinsViewCache view(&CoinsTip());
        bool rv = ConnectBlock(blockConnecting, state, pindexNew, view, &setPeginsSpent);
        GetMainSignals().BlockChecked(blockConnecting, state);
        if (!rv) {
            // SEQUENTIA (incident 2026-07-26): BLOCK_RECENT_CONSENSUS_CHANGE means
            // the rejection reflects this node's transient view of the parent chain
            // daemon (unreachable / lagging / mid-reorg), NOT a deterministic
            // consensus violation. CheckPosStakeRules returns it as
            // "pos-escape-stall-unverifiable" when bitcoind cannot be reached to
            // evaluate the escaping-stall MTP gap — the block is unverifiable *now*,
            // and "unverifiable" is not "invalid".
            //
            // Falling through to InvalidBlockFound would set BLOCK_FAILED_VALID and
            // persist it, caching that transient verdict FOREVER: the block is never
            // retried once bitcoind recovers, and no existing recovery path picks it
            // up (the anchor watcher only reconsiders blocks IT invalidated via
            // MarkAnchorInvalid). Observed live: a bitcoind not yet answering RPC at
            // sequentiad startup wedged the node ~2300 blocks behind until an operator
            // ran reconsiderblock by hand.
            //
            // Simply *not marking* it would be worse: FindMostWorkChain only drops
            // candidates carrying BLOCK_FAILED_MASK, so an unmarked candidate is
            // returned again immediately and ActivateBestChain spins in a hot loop,
            // re-running full block validation (and hammering the already-struggling
            // parent daemon with RPCs) under cs_main.
            //
            // So use the mechanism Elements already has for exactly this situation —
            // the CheckPeginRipeness stall above: make no progress, mark nothing,
            // and set fStall, which breaks out of BOTH activation loops
            // (ActivateBestChainStep and ActivateBestChain). The block stays a clean
            // candidate and is retried on the next activation trigger — a new
            // block/header, or the anchor watcher's tick (-anchorpollinterval,
            // default 5s), which bounds recovery latency without any hot loop. The
            // partially-modified `view` is discarded unflushed exactly as on the
            // error path below, so no chainstate change leaks out.
            if (state.GetResult() == BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE) {
                LogPrintf("STALLING further progress in ConnectTip: block %s (height %d) cannot be verified against the parent chain right now (%s). " /* Continued */
                          "Chain will not grow until the parent chain daemon is reachable again; the block will be retried, NOT marked invalid.\n",
                          pindexNew->GetBlockHash().ToString(), pindexNew->nHeight, state.GetRejectReason());
                state = BlockValidationState();
                fStall = true;
                return true;
            }
            // SEQUENTIA PoS: BLOCK_MUTATED here means the body on disk carries a
            // bad committee certificate, which the block hash does not commit to
            // (CheckPosStakeRules). The hash may be perfectly valid with its real
            // certificate, so it must not be marked failed; but leaving the bad
            // body in place would retry it forever (see InvalidBlockFound). Drop
            // the body instead, so the block leaves the candidate sets and is
            // downloaded again like any block we lack.
            if (state.GetResult() == BlockValidationResult::BLOCK_MUTATED) {
                LogPrintf("%s: discarding stored body of %s (height %d): %s; the block will be fetched again\n",
                          __func__, pindexNew->GetBlockHash().ToString(), pindexNew->nHeight, state.GetRejectReason());
                DiscardBlockData(pindexNew);
            }
            if (state.IsInvalid()) {
                InvalidBlockFound(pindexNew, state);
            }
            return error("%s: ConnectBlock %s failed, %s", __func__, pindexNew->GetBlockHash().ToString(), state.ToString());
        }
        nTime3 = GetTimeMicros(); nTimeConnectTotal += nTime3 - nTime2;
        assert(nBlocksTotal > 0);
        LogPrint(BCLog::BENCH, "  - Connect total: %.2fms [%.2fs (%.2fms/blk)]\n", (nTime3 - nTime2) * MILLI, nTimeConnectTotal * MICRO, nTimeConnectTotal * MILLI / nBlocksTotal);
        PreserveRivalWalks(view);
        bool flushed = view.Flush();
        assert(flushed);
    }
    // SEQUENTIA PoS: the stake registry still holds the parent's state, whose
    // quorum ConnectBlock just verified the certificate against. Record it, and
    // settle this block's certified answer with it, whatever was provisional
    // when the block was accepted.
    if (g_con_pos && pindexNew->pprev) {
        const int parent_quorum = PosSlotQuorumAt(StakeRegistry::GetInstance(), pindexNew->nHeight);
        pindexNew->pprev->m_pos_child_quorum = parent_quorum;
        if (PosRecordCertified(m_chainman, pindexNew, parent_quorum)) m_blockman.m_dirty_blockindex.insert(pindexNew);
    }
    int64_t nTime4 = GetTimeMicros(); nTimeFlush += nTime4 - nTime3;
    LogPrint(BCLog::BENCH, "  - Flush: %.2fms [%.2fs (%.2fms/blk)]\n", (nTime4 - nTime3) * MILLI, nTimeFlush * MICRO, nTimeFlush * MILLI / nBlocksTotal);
    // Write the chain state to disk, if necessary.
    if (!FlushStateToDisk(state, FlushStateMode::IF_NEEDED)) {
        return false;
    }
    int64_t nTime5 = GetTimeMicros(); nTimeChainState += nTime5 - nTime4;
    LogPrint(BCLog::BENCH, "  - Writing chainstate: %.2fms [%.2fs (%.2fms/blk)]\n", (nTime5 - nTime4) * MILLI, nTimeChainState * MICRO, nTimeChainState * MILLI / nBlocksTotal);
    // Remove conflicting transactions from the mempool.;
    if (m_mempool) {
        // ELEMENTS: We also eject peg-outs with now-invalid PAK proofs
        // as well as peg-in inputs during transitional periods.
        // SEQUENTIA: the proof-reading spends this block displaces by spending
        // one of their lock coins, the coins they spend with a record (a claim
        // whose lock the block's refund spends), are held for re-attachment:
        // they return if the block leaves the chain. A spend that lost only a
        // coin it spends without a record is not held: its lock coins stay
        // unspent, so they would not show when the block that displaced it
        // leaves the chain, and it can never be mined while that block stands.
        std::vector<CTransactionRef> btcpay_displaced;
        std::vector<CTransactionRef> btcpay_lost_other;
        std::set<uint256> btcpay_seen_lock, btcpay_seen_other;
        if (m_params.GetConsensus().BtcPaymentActiveAt(pindexNew->nHeight)) {
            for (const auto& btx : blockConnecting.vtx) {
                for (const CTxIn& in : btx->vin) {
                    if (in.m_is_pegin) continue;
                    const auto it = m_mempool->mapNextTx.find(in.prevout);
                    if (it == m_mempool->mapNextTx.end() || it->second->GetHash() == btx->GetHash()) continue;
                    const CTransaction& pooled = *it->second;
                    if (BtcPayClassOf(pooled) != BtcPayClass::PROOF) continue;
                    bool lock = false;
                    for (size_t j = 0; j < pooled.vin.size() && j < pooled.witness.vtxinwit.size(); ++j) {
                        if (pooled.vin[j].prevout == in.prevout && !pooled.vin[j].m_is_pegin &&
                            !pooled.witness.vtxinwit[j].m_pegin_witness.stack.empty()) {
                            lock = true;
                            break;
                        }
                    }
                    if (!(lock ? btcpay_seen_lock : btcpay_seen_other).insert(pooled.GetHash()).second) continue;
                    if (auto ref = m_mempool->get(pooled.GetHash())) (lock ? btcpay_displaced : btcpay_lost_other).push_back(ref);
                }
            }
        }
        // Their pooled descendants follow them back (6.3), parents first.
        std::map<uint256, std::vector<CTransactionRef>> btcpay_followers;
        if (!btcpay_displaced.empty()) {
            LOCK(m_mempool->cs);
            for (const CTransactionRef& tx : btcpay_displaced) {
                const auto e = m_mempool->GetIter(tx->GetHash());
                if (!e) continue;
                CTxMemPool::setEntries all;
                m_mempool->CalculateDescendants(*e, all);
                std::vector<CTxMemPool::txiter> ordered;
                for (CTxMemPool::txiter d : all) {
                    if (d != *e) ordered.push_back(d);
                }
                std::sort(ordered.begin(), ordered.end(), [](CTxMemPool::txiter x, CTxMemPool::txiter y) {
                    return x->GetCountWithAncestors() < y->GetCountWithAncestors();
                });
                for (CTxMemPool::txiter d : ordered) btcpay_followers[tx->GetHash()].push_back(d->GetSharedTx());
            }
        }
        m_mempool->removeForBlock(blockConnecting.vtx, pindexNew->nHeight, pindexNew);
        disconnectpool.removeForBlock(blockConnecting.vtx);
        for (const CTransactionRef& tx : btcpay_displaced) {
            if (m_mempool->exists(GenTxid::Txid(tx->GetHash()))) continue;
            LogPrint(BCLog::MEMPOOL, "BtcPayment: %s displaced by block %s, held for re-attachment\n",
                     tx->GetHash().ToString(), pindexNew->GetBlockHash().ToString());
            BtcPaymentNoteDisplaced(tx);
            for (const CTransactionRef& d : btcpay_followers[tx->GetHash()]) {
                if (!m_mempool->exists(GenTxid::Txid(d->GetHash()))) BtcPaymentNoteDependent(tx->GetHash(), d);
            }
        }
        for (const CTransactionRef& tx : btcpay_lost_other) {
            if (btcpay_seen_lock.count(tx->GetHash()) || m_mempool->exists(GenTxid::Txid(tx->GetHash()))) continue;
            LogPrint(BCLog::MEMPOOL, "BtcPayment: %s lost a coin it spends without a record to block %s; not held, its lock coins being unspent\n",
                     tx->GetHash().ToString(), pindexNew->GetBlockHash().ToString());
        }
        // SEQUENTIA: where the coinbase maturity rises at a height (the
        // testnet's 100 -> 1,000, CoinbaseMaturityAt), a resident spend that
        // was mature for this block is premature for the next one, with none
        // of its inputs spent and no reorg to trigger the maturity pass in
        // MaybeUpdateMempoolForReorg. Left in place, every block template
        // re-selects it and fails validation. Only the boundary block pays
        // for the scan: elsewhere a block adds one to every depth and the
        // maturity stays put, so nothing resident can become premature.
        //
        // Not while a reorg is under way (reorg_pending: this activation step
        // has disconnected blocks). A block connected in the middle of a reorg
        // is not the tip the mempool will be judged against; judged at it, an
        // entry can look premature that is mature at the tip the reorg ends
        // on, and an evicted entry is not put back. MaybeUpdateMempoolForReorg
        // runs once the step ends and applies the maturity in force at the
        // tip it ended on, which covers a boundary crossed on the way.
        const int next_height = pindexNew->nHeight + 1;
        if (!reorg_pending && CoinbaseMaturityAt(next_height) > CoinbaseMaturityAt(pindexNew->nHeight)) {
            m_mempool->removeImmatureCoinbaseSpends(CoinsTip(), next_height);
        }
        // SEQUENTIA two-step unbonding, the same boundary: a staking output
        // spent straight to an address was valid in this block and is invalid
        // in the next, the first the rule binds. Admission judges the next
        // block, so such a spend admitted one block before this one is still
        // resident, and nothing else removes it; every producer's template
        // would carry it into the first block under the rule and fail. Judged
        // at this block's anchor, the lowest the next block can carry. Skipped
        // during a reorg for the reason above: MaybeUpdateMempoolForReorg
        // judges the rule at the tip the reorg ends on.
        const Consensus::Params& consensus = m_params.GetConsensus();
        if (g_con_pos && !reorg_pending && !consensus.PosUnbondingActiveAt(pindexNew->nHeight) &&
            consensus.PosUnbondingActiveAt(next_height)) {
            CCoinsViewMemPool view_mempool(&CoinsTip(), *m_mempool);
            CCoinsViewCache view(&view_mempool);
            m_mempool->removeFailing([&](const CTransaction& tx) {
                std::string reason;
                if (!PosUnbondingFailsNextBlock(tx, view, pindexNew, consensus, reason)) return false;
                LogPrintf("Evicting %s from the mempool: %s from height %d, where two-step unbonding begins\n",
                          tx.GetHash().ToString(), reason, next_height);
                return true;
            });
        }
        // Second-generation stake records, the same boundary: a record spend
        // signed with the legacy hash is valid in this block and not in the
        // next. The wallet signs again for the new rules.
        if (g_con_pos && !reorg_pending && !consensus.PosRecordsV2ActiveAt(pindexNew->nHeight) &&
            consensus.PosRecordsV2ActiveAt(next_height)) {
            CCoinsViewMemPool view_mempool(&CoinsTip(), *m_mempool);
            CCoinsViewCache view(&view_mempool);
            m_mempool->removeFailing([&](const CTransaction& tx) {
                if (!PosRecordSpendFailsNextBlock(tx, view, pindexNew, consensus)) return false;
                LogPrintf("Evicting %s from the mempool: a stake record spend with a legacy signature, refused from height %d (second-generation records)\n",
                          tx.GetHash().ToString(), next_height);
                return true;
            });
        }
        // Staker-bound BLS proof of possession, the same boundary: a registering
        // output carrying a plain proof of possession was valid in this block and
        // is refused in the next, where staker-bound proofs take effect.
        if (g_con_pos && g_pos_public_committee && !reorg_pending &&
            !consensus.PosStakeAuthActiveAt(pindexNew->nHeight) &&
            consensus.PosStakeAuthActiveAt(next_height)) {
            std::vector<uint256> clear_prio;
            m_mempool->removeFailing([&](const CTransaction& tx) {
                if (!PosStakeRegistrationPopFailsNextBlock(tx, next_height, consensus)) return false;
                clear_prio.push_back(tx.GetHash());
                LogPrintf("Evicting %s from the mempool: a stake BLS proof of possession signed for the pre-activation domain, refused from height %d\n",
                          tx.GetHash().ToString(), next_height);
                return true;
            });
            for (const uint256& txid : clear_prio) m_mempool->ClearPrioritisation(txid);
        }
    }
    // Update m_chain & related variables.
    m_chain.SetTip(pindexNew);
    m_rivals.erase(pindexNew);
    if (g_con_pos && pindexNew->nHeight == g_pos_finality_height && g_pos_finality_height > 0 &&
        m_chainman.m_active_chainstate == this) {
        const auto btc = MainchainValidatedTip();
        PosNoteActivation(m_chainman.FinalityStores(),m_chain,btc ? btc->first : -1,std::chrono::steady_clock::now());
    }
    if (m_chainman.m_active_chainstate == this) m_chainman.PosNoteBlockConnected(pindexNew);
    // SEQUENTIA: ConnectBlock has just verified this block's certificate, so
    // the signing check holds it as certified if it carries its parent's
    // quorum. Every block route (a peer, submitblock, submitposblock,
    // generateposblock, the gossip assembly, a reindex) connects here.
    if (g_con_pos && this == &m_chainman.ActiveChainstate()) {
        if (!pindexNew->PosCarriesQuorum()) {
            const int min_signers =
                (g_pos_public_committee && PosRoundCertsAt(pindexNew->nHeight)) ? 0 : pindexNew->m_pos_countersigs;
            if (std::optional<CBlockHeader> fuller_hdr =
                    PosCertificateService::GetInstance().GetFullerVerifiedHeader(pindexNew->GetBlockHash(), min_signers)) {
                (void)PosUpgradeCertificate(m_chainman, *fuller_hdr);
            }
        }
        if (PosIndexCertifies(pindexNew)) {
            PosNoteVerifiedCertificate(pindexNew, PosCertRoute::CONNECTED);
            if (!IsInitialBlockDownload()) {
                CBlockHeader cert_hdr = blockConnecting.GetBlockHeader();
                if (!pindexNew->trimmed() && !pindexNew->get_proof().solution.empty()) {
                    cert_hdr.proof.solution = pindexNew->get_proof().solution;
                } else if (pindexNew->trimmed() && m_chainman.m_blockman.m_block_tree_db) {
                    CBlockIndex tmp;
                    const CBlockIndex* full = m_chainman.m_blockman.m_block_tree_db->RegenerateFullIndex(pindexNew, &tmp);
                    if (full && !full->trimmed() && !full->get_proof().solution.empty()) {
                        cert_hdr.proof.solution = full->get_proof().solution;
                    }
                }
                PosCertificateService::GetInstance().NoteLocalCertificate(
                    cert_hdr, pindexNew->nHeight, pindexNew->m_pos_countersigs, pindexNew->nHeight);
            }
        } else {
            PosSigningNoteTipConnected(pindexNew->nHeight, pindexNew->GetBlockHash(), pindexNew->m_anchor_height);
        }
        if (pindexNew->nHeight > 0 && (pindexNew->nHeight % 128) == 0) {
            PosSigningPruneCertsWindow(pindexNew->nHeight, pindexNew->m_anchor_height);
        }
    }
    // SEQUENTIA immediate finality: a quorum block's observation window opens
    // when it joins the active chain. Not during the initial block download,
    // whose blocks the network settled long ago: they become final as soon as
    // they are the highest quorum block, as a block loaded at startup does.
    if (g_con_pos && !IsInitialBlockDownload()) PosNoteActiveQuorumBlock(pindexNew);
    UpdateTip(pindexNew);

    // SEQUENTIA PoS: mirror this block's staking-output creations/spends into
    // the UTXO stake layer, exactly once per tip transition (DisconnectTip
    // performs the exact inverse, so the registry is reorg-safe and always a
    // function of the active chain). A missed update would silently desync
    // the consensus-feeding registry from peers, so a failure here is fatal.
    if (g_con_pos && pindexNew->nHeight > 0) {
        CBlockUndo block_undo;
        if (UndoReadFromDisk(block_undo, pindexNew)) {
            PosApplyBlockStake(blockConnecting, block_undo, pindexNew->nHeight);
            pindexNew->m_pos_child_quorum = PosSlotQuorumAt(StakeRegistry::GetInstance(), pindexNew->nHeight + 1);
            // Registrations in this block can invalidate waiting claims even
            // when their inputs remain unspent. At activation, pre-activation
            // claims must also be judged against the newly binding rule.
            const int next_height = pindexNew->nHeight + 1;
            const auto& consensus = m_params.GetConsensus();
            const bool unique = consensus.PosStakeAuthActiveAt(next_height) || PosFinalityActiveAt(next_height);
            const bool boundary = !consensus.PosStakeAuthActiveAt(pindexNew->nHeight) &&
                                  !PosFinalityActiveAt(pindexNew->nHeight);
            if (m_mempool && g_pos_public_committee && !reorg_pending && unique) {
                bool registered = false;
                for (const auto& tx : blockConnecting.vtx) {
                    for (const auto& out : tx->vout) {
                        if (!StakeFromTxOut(out)) continue;
                        const auto full = ParseStakeScriptFull(out.scriptPubKey);
                        if (full && !full->bls_pubkey.empty()) { registered = true; break; }
                    }
                    if (registered) break;
                }
                if (boundary || registered) {
                    LOCK(m_mempool->cs);
                    m_mempool->removeFailing([&](const CTransaction& tx) {
                        if (!PosStakeRegistrationDuplicates(tx, next_height, consensus)) return false;
                        LogPrint(BCLog::MEMPOOL, "Evicting %s from the mempool: bad-stake-bls-duplicate at height %d\n",
                                 tx.GetHash().ToString(), next_height);
                        return true;
                    });
                }
            }

        } else {
            return AbortNode(state, "Failed to read undo data for stake tracking; the stake registry would desync from consensus");
        }
    }

    // SEQUENTIA: mirror this block's supervision declarations and records into
    // the registry, once per tip transition, DisconnectTip inverting it exactly.
    //
    // After the block has validated, deliberately: CheckTxInputs consulted the
    // registry as applied through the previous block, so a freeze confirmed in
    // this block binds spends from the NEXT one (Alberto's point 5). That
    // removes the same-block record-plus-spend case, whose outcome would
    // otherwise depend on update ordering inside ConnectBlock -- exactly where
    // mempool acceptance and block validation can diverge.
    if (SupervisionActive(pindexNew->nHeight)) {
        CBlockUndo block_undo;
        if (UndoReadFromDisk(block_undo, pindexNew)) {
            SupervisionApplyBlock(blockConnecting, block_undo);
        } else {
            return AbortNode(state, "Failed to read undo data for supervision tracking; the supervision registry would desync from consensus");
        }

        // ...and then evict whatever the block's records just invalidated. This
        // is not housekeeping. A freeze record conflicts with no transaction, so
        // removeForBlock above leaves a now-frozen spend sitting in the mempool,
        // where every block template re-selects it and every template then fails
        // TestBlockValidity -- so every producer skips its slot and the chain
        // stops making blocks. It runs after the registry update, because that
        // is when the answer it needs becomes true, and only when the block
        // carried a declaration or record, so an ordinary block pays nothing for it.
        // Drop what this block confirmed from the private submission queue, and
        // expire anything that has waited too long (src/supervision_submit.h).
        SupervisionSubmissionQueue::GetInstance().Update(blockConnecting, pindexNew->nHeight);

        if (m_mempool) {
            // Spending a freeze only widens policy; declarations and records
            // can invalidate transactions without spending their inputs.
            if (BlockHasSupervisionUpdates(blockConnecting)) {
                LOCK(m_mempool->cs);
                CCoinsViewMemPool mempool_view(&CoinsTip(), *m_mempool);
                m_mempool->removeStaleSupervision(mempool_view);
            }
        }
    }
    if (g_con_pos && this == &m_chainman.ActiveChainstate() && !IsInitialBlockDownload()) {
        RawElectionInputs raw;
        StakeRegistry::GetCanonicalInstance().CaptureRawElectionInputs(raw, PosFinalityActiveAt(pindexNew->nHeight + 1));
        PosCertificateService::GetInstance().NotifyActiveTipSnapshot(
            pindexNew->GetBlockHash(), pindexNew->nHeight, pindexNew->m_anchor_hash, PosSeedForChild(pindexNew), std::move(raw));
    }
    // A stake statement names the last height it is valid in, so a transaction
    // waiting past it cannot be mined unless the chain reorganizes back below
    // that height: drop it, or it is reconsidered and skipped by every template
    // until it ages out. Its wallet frees its coins and resends it if a
    // reorganization makes it valid again.
    if (g_con_pos && m_mempool) {
        LOCK(m_mempool->cs);
        m_mempool->removeExpiredStakeAuth(pindexNew->nHeight + 1, m_params.GetConsensus());
    }

    int64_t nTime6 = GetTimeMicros(); nTimePostConnect += nTime6 - nTime5; nTimeTotal += nTime6 - nTime1;
    LogPrint(BCLog::BENCH, "  - Connect postprocess: %.2fms [%.2fs (%.2fms/blk)]\n", (nTime6 - nTime5) * MILLI, nTimePostConnect * MICRO, nTimePostConnect * MILLI / nBlocksTotal);
    LogPrint(BCLog::BENCH, "- Connect block: %.2fms [%.2fs (%.2fms/blk)]\n", (nTime6 - nTime1) * MILLI, nTimeTotal * MICRO, nTimeTotal * MILLI / nBlocksTotal);

    connectTrace.BlockConnected(pindexNew, std::move(pthisBlock));
    return true;
}

bool CChainState::PosFinalityGateRefuses(const CBlockIndex* pindex) const
{
    AssertLockHeld(::cs_main);
    if (!g_con_pos) return false;
    // The legacy gate delegates to most work without anchor validation.
    // Activated selection preserves the active tip until anchor validation
    // is enabled and a validated Bitcoin tip is available.
    if (g_con_bitcoin_anchor && !g_validate_anchor) return false;
    // Blocks already on the active chain are never gated.
    if (m_chain.Contains(pindex)) return false;
    if (PosAutoCheckpointRefuses(m_chainman, *pindex)) return true;
    if (g_pos_immediate_final_height < 0) return false;
    // Anchoring supremacy: if the finalized block has itself been invalidated
    // because its Bitcoin anchor was orphaned, finality no longer protects it.
    const CBlockIndex* pf = m_blockman.LookupBlockIndex(g_pos_immediate_final_hash);
    if (pf == nullptr || (pf->nStatus & BLOCK_FAILED_MASK)) return false;
    const CBlockIndex* anc = pindex->GetAncestor(g_pos_immediate_final_height);
    const bool descends_from_final = pindex->nHeight > g_pos_immediate_final_height &&
        anc && anc->GetBlockHash() == g_pos_immediate_final_hash;
    if (descends_from_final) return false;
    // Finality reconciliation may have released the point for this branch.
    // The gate does not look at the path's failure flags: candidate selection
    // (FindMostWorkChain) refuses a failed or data-less block on it, and the
    // release was refused if one was failed when it was set.
    if (g_pos_reconcile_release_height >= 0 && pindex->nHeight >= g_pos_reconcile_release_height) {
        const CBlockIndex* rel = pindex->GetAncestor(g_pos_reconcile_release_height);
        if (rel && rel->GetBlockHash() == g_pos_reconcile_release_hash && PosReconcileReleaseHolds(m_blockman)) return false;
    }
    return true;
}

//! Finality store key of a block replayed on scratch state.
static constexpr uint8_t REPLAYED{'r'};

// A scratch view is resumable only against the exact active UTXO base.
struct CChainState::FinalityWalk {
    CBlockIndex *tip, *base, *at;
    const CBlockIndex* fork;
    int64_t used{0};
    CCoinsViewCache coins;
    StakeRegistry stake;
    SupervisionRegistry supervision;
    FinalityWalk(CBlockIndex* target, CBlockIndex* active, const CBlockIndex* common, CCoinsViewCache& view)
        : tip(target), base(active), at(active), fork(common), coins(&view)
    {
        stake.CopyStateFrom(StakeRegistry::GetInstance());
        supervision.CopyStateFrom(SupervisionRegistry::GetInstance());
        coins.GetBestBlock(); // read it now, before the active chain moves on
    }
};

void CChainState::LimitRivalWalks()
{
    auto& [quorum,escape] = m_rival_walks;
    const size_t usage = quorum ? quorum->coins.DynamicMemoryUsage() : 0;
    if (escape && usage+escape->coins.DynamicMemoryUsage() > m_coinstip_cache_size_bytes) escape.reset();
    if (usage > m_coinstip_cache_size_bytes) quorum.reset();
}

void CChainState::PreserveRivalWalks(const CCoinsViewCache& changes)
{
    for (auto& walk : m_rival_walks) if (walk) walk->coins.Preserve(changes);
    LimitRivalWalks();
}

void CChainState::ResetFinalityBranches()
{
    m_finality_walk.reset();
    m_verified_branches.clear();
    if (m_chainman.m_pos_stores) PosInvalidateFork(*m_chainman.m_pos_stores);
}

bool CChainState::CheckFinalityBranch(CBlockIndex* tip, FinalityBudget& budget, std::shared_ptr<FinalityWalk>* rival)
{
    AssertLockHeld(cs_main);
    if (!tip->IsValid(BLOCK_VALID_TRANSACTIONS)) return false;
    if (m_chain.Contains(tip) || (!rival && m_verified_branches.count(tip))) return true;
    auto* fork = m_chain.FindFork(tip);
    if (!fork || fork->nHeight < g_pos_finality_height-1) return false;
    if (fork == m_chain.Tip()) return tip->pprev == fork;
    if (!rival && tip->IsValid(BLOCK_VALID_SCRIPTS)) return true;
    auto& slot = rival ? *rival : m_finality_walk;
    auto walk = std::move(slot);
    // A resumed walk gets one step even if preparation used the time slice.
    bool resume = walk && walk->tip == tip && walk->base == m_chain.Tip();
    // A rival's walk goes on from the last block it replayed, also after the
    // active chain has changed (PreserveRivalWalks).
    if (rival) resume = RivalWalkLeadsTo(walk.get(),*tip,*fork);
    if (rival && resume) {
        walk->tip = tip;
        walk->fork = fork;
    }
    if (!resume)
        walk = std::make_shared<FinalityWalk>(tip,m_chain.Tip(),fork,CoinsTip());
    struct Restore {
        StakeRegistry* previous{StakeRegistry::t_scratch};
        SupervisionRegistry* previous_supervision{SupervisionRegistry::t_scratch};
        ~Restore()
        {
            StakeRegistry::t_scratch = previous;
            SupervisionRegistry::t_scratch = previous_supervision;
        }
    } restore;
    StakeRegistry::t_scratch = &walk->stake;
    SupervisionRegistry::t_scratch = &walk->supervision;
    auto& coins = walk->coins;
    const auto& consensus = m_params.GetConsensus();
    while (walk->at != tip) {
        size_t usage = coins.DynamicMemoryUsage();
        // This walk is out of its slot. The one for escape blocks gives way.
        if (rival && rival != &m_rival_walks[1] && m_rival_walks[1] &&
            usage+m_rival_walks[1]->coins.DynamicMemoryUsage() > m_coinstip_cache_size_bytes) m_rival_walks[1].reset();
        if (rival) for (const auto& other : m_rival_walks) if (other) usage += other->coins.DynamicMemoryUsage();
        if (usage > m_coinstip_cache_size_bytes) return false;
        if (budget.remaining <= 0 || (!resume && !budget.Available())) {
            budget.paused = true;
            slot = std::move(walk);
            return false;
        }
        resume = false;
        --budget.remaining;
        CBlock block;
        CBlockUndo undo;
        if (walk->at != fork && m_chain.Contains(walk->at)) {
            auto p = walk->at;
            if (!ReadBlockFromDisk(block,p,consensus) || !UndoReadFromDisk(undo,p) ||
                DisconnectBlock(block,p,coins) != DISCONNECT_OK) return false;
            PosRevertBlockStake(block,undo,p->nHeight);
            if (SupervisionActive(p->nHeight)) SupervisionRevertBlock(block,undo);
            UncacheBlockCoins(CoinsTip(),block);
            walk->at = p->pprev;
            continue;
        }
        const int h = walk->at->nHeight+1;
        auto p = tip->GetAncestor(h);
        BlockValidationState state;
        if (!p->IsValid(BLOCK_VALID_TRANSACTIONS) || !(p->nStatus & BLOCK_HAVE_DATA) ||
            !ReadBlockFromDisk(block,p,consensus) || !CheckPeginRipeness(block,GetValidFedpegScripts(p,consensus,false))) return false;
        if (p->trimmed()) p->untrim();
        // A block that fails leaves the walk at its parent.
        CCoinsViewCache view(&coins);
        const bool ok = ConnectBlock(block,state,p,view,nullptr,false,true,&undo) && view.Flush();
        UncacheBlockCoins(CoinsTip(),block);
        if (!ok) {
            auto* verified = walk->at;
            if (state.GetResult() == BlockValidationResult::BLOCK_CONSENSUS) {
                InvalidBlockFound(p,state);
                for (auto child = tip; child != p; child = child->pprev) {
                    child->nStatus |= BLOCK_FAILED_CHILD;
                    m_blockman.m_dirty_blockindex.insert(child);
                    setBlockIndexCandidates.erase(child);
                }
            } else if (state.GetResult() == BlockValidationResult::BLOCK_MUTATED) {
                DiscardBlockData(p);
            } else {
                if (rival) slot = std::move(walk);
                return false;
            }
            // Invalidation clears the cache. The successfully replayed prefix
            // is still valid against this base and may now be a leaf.
            for (; verified != fork; verified = verified->pprev) m_verified_branches.insert(verified);
            if (rival) slot = std::move(walk);
            return false;
        }
        PosApplyBlockStake(block,undo,h);
        if (SupervisionActive(h)) SupervisionApplyBlock(block,undo);
        // Scratch undo is never a disk undo record.
        m_verified_branches.insert(p);
        walk->at = p;
        // With this block's committee a header on top of it can be judged
        // before its body is asked for.
        if (g_con_pos && !PosRoundCommitteeOf(p->GetBlockHash())) {
            const auto next = PosNextCommittee(*p);
            if (!m_chainman.FinalityStores().PutCommittee(next)) return false;
            PosRecordRoundCommittee(next);
        }
        if (g_con_pos) {
            // The block stays listed if this cannot be stored.
            m_chainman.FinalityStores().db.Write(std::make_pair(REPLAYED,p->GetBlockHash()),uint8_t{1});
            m_rivals.erase(p);
        }
    }
    if (rival) slot = std::move(walk);
    return true;
}

// An escape block needs a single member's signature. A branch that starts with
// one is replayed only this many blocks back.
static constexpr int POS_RIVAL_ESCAPE_DEPTH{1440};
// Escape blocks waiting for their replay before no more are asked for.
static constexpr int POS_RIVAL_ESCAPES{16};
// A walk is freed after this long without a block to replay: several times the
// interval between blocks, so that a live branch does not start over each time.
static constexpr int64_t POS_RIVAL_IDLE_MS{600000};
static constexpr int64_t POS_RIVAL_MAX_RETRY_MS{3600000};

static bool PosEscapeForm(const CBlockIndex& block)
{
    if (block.trimmed()) return IsEscapeBlock(&block);
    const auto cert = ParsePosRoundCertSolution(block.get_proof().solution,true);
    return cert && cert->form == PosRoundCertForm::ESCAPE;
}

int CChainState::LastFinalHeight()
{
    AssertLockHeld(cs_main);
    if (!g_con_pos || !m_chainman.m_pos_stores || !PosFinalityActiveAt(m_chain.Height())) return -1;
    try {
        const auto* last = PosCurrentFork(m_chainman,{},nullptr,true).HighestProof(m_chain);
        return last ? last->nHeight : -1;
    } catch (const dbwrapper_error& e) {
        LogPrintf("PoS: last final block unavailable: %s\n",e.what());
    } catch (const std::runtime_error& e) {
        LogPrint(BCLog::VALIDATION,"PoS: last final block unavailable: %s\n",e.what());
    }
    return -1;
}

bool CChainState::RivalBranch(const CBlockIndex& block, int last_final) const
{
    const auto* fork = m_chain.FindFork(&block);
    return fork && fork != &block && last_final > fork->nHeight &&
        PosFinalityActiveAt(fork->nHeight+1) && PosConflictRuleAt(fork->nHeight+1);
}

bool CChainState::PosRivalBranch(const CBlockIndex& block)
{
    AssertLockHeld(cs_main);
    const auto* fork = m_chain.FindFork(&block);
    // Most blocks extend the active chain: no need to look for the final one.
    return fork && fork != &block && fork != m_chain.Tip() && RivalBranch(block,LastFinalHeight());
}

bool CChainState::PosKeepsFinal(const CBlockIndex& block)
{
    AssertLockHeld(cs_main);
    const auto* fork = m_chain.FindFork(&block);
    return fork && LastFinalHeight() <= fork->nHeight;
}

bool CChainState::PosReplayed(const CBlockIndex& block) const
{
    // A block connected once can still lack the committee after it, if the tip
    // moved on at once.
    return PosRoundCommitteeOf(block.GetBlockHash()) && (block.IsValid(BLOCK_VALID_SCRIPTS) ||
        m_chainman.m_pos_stores->db.Exists(std::make_pair(REPLAYED,block.GetBlockHash())));
}

bool CChainState::RivalEscape(const CBlockIndex& block) const
{
    const auto it = m_rivals.find(const_cast<CBlockIndex*>(&block));
    if (it != m_rivals.end()) return it->second.escape;
    return IsEscapeBlock(&block) || PosEscapeForm(block);
}

bool CChainState::RivalTooDeep(const CBlockIndex& block) const
{
    const auto* fork = m_chain.FindFork(&block);
    return m_chain.Height()-fork->nHeight > POS_RIVAL_ESCAPE_DEPTH && RivalEscape(*block.GetAncestor(fork->nHeight+1));
}

bool CChainState::PosRivalWanted(const CBlockIndex& block)
{
    if (!PosRivalBranch(block) || RivalTooDeep(block) || PosCheckpointRefuses(m_chainman,block)) return false;
    if (!RivalEscape(block)) return true;
    // The list also holds blocks of branches that are not rivals yet. They wait
    // for no replay.
    const int last = LastFinalHeight();
    return std::count_if(m_rivals.begin(),m_rivals.end(),[&](const auto& r) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        return r.second.escape && RivalBranch(*r.first,last);
    }) < POS_RIVAL_ESCAPES;
}

bool CChainState::PosRivalReplayDue(int64_t now_ms) const
{
    return (!m_rivals_loaded || !m_rivals.empty() || m_rival_walks[0] || m_rival_walks[1]) && now_ms >= m_rival_check;
}

void CChainState::AddRival(CBlockIndex& block, bool escape)
{
    if (!m_chainman.m_pos_stores || PosReplayed(block)) return;
    m_rivals.try_emplace(&block,Rival{m_rival_order++,escape});
    m_rival_check = 0;
}

bool CChainState::RivalWalkLeadsTo(const FinalityWalk* walk, const CBlockIndex& block, const CBlockIndex& fork) const
{
    // Not from the block itself: a walk that stands on it has not recorded what
    // follows it, or the block would not need a replay.
    return walk && walk->at != &block && (m_chain.Contains(walk->at) ? walk->at->nHeight >= fork.nHeight :
        block.GetAncestor(walk->at->nHeight) == walk->at);
}

CBlockIndex* CChainState::NextRival(int64_t now_ms)
{
    if (!m_rivals_loaded) {
        for (const auto& [hash,p] : m_blockman.m_block_index) {
            if (PosFinalityActiveAt(p->nHeight) && !m_chain.Contains(p) && p->HaveTxsDownloaded()) AddRival(*p,RivalEscape(*p));
        }
    }
    m_rivals_loaded = true;
    const int last = LastFinalHeight();
    for (auto it = m_rivals.begin(); it != m_rivals.end();) {
        const auto* p = it->first;
        const bool drop = m_chain.Contains(p) || !p->IsValid(BLOCK_VALID_TRANSACTIONS) || !p->HaveTxsDownloaded() ||
            !PosConflictRuleAt(m_chain.FindFork(p)->nHeight+1) || (RivalBranch(*p,last) && RivalTooDeep(*p)) ||
            PosCheckpointRefuses(m_chainman,*p);
        it = drop ? m_rivals.erase(it) : std::next(it);
    }
    // Blocks of a quorum come before escape blocks, and the ones a walk leads to
    // before those that need a new one. Otherwise the first to arrive.
    using Rank = std::tuple<bool,bool,uint64_t>;
    std::optional<Rank> best;
    CBlockIndex* next = nullptr;
    for (const auto& [p,rival] : m_rivals) {
        const auto* fork = m_chain.FindFork(p);
        if (!RivalBranch(*p,last) || m_rivals.count(p->pprev) || now_ms < rival.retry ||
            now_ms < (rival.escape ? m_rival_escape_next : m_rival_next)) continue;
        const Rank rank{rival.escape,!RivalWalkLeadsTo(m_rival_walks[rival.escape].get(),*p,*fork) &&
            (rival.escape || !RivalWalkLeadsTo(m_rival_walks[1].get(),*p,*fork)),rival.order};
        if (best && !(rank < *best)) continue;
        best = rank;
        next = p;
    }
    return next;
}

bool CChainState::ReplayRivals()
{
    AssertLockHeld(cs_main);
    const int64_t start = PosSigningSteadyMs();
    if (!PosRivalReplayDue(start)) return false;
    m_rival_check = start+1000;
    if (!g_con_pos || !PosFinalityActiveAt(m_chain.Height()) || !m_chainman.m_pos_stores || !g_con_bitcoin_anchor ||
        !g_validate_anchor || this != &m_chainman.ActiveChainstate() || fImporting || fReindex) return false;
    for (auto& walk : m_rival_walks) if (walk && start-walk->used >= POS_RIVAL_IDLE_MS) walk.reset();
    CBlockIndex* p;
    try {
        p = NextRival(start);
    } catch (const dbwrapper_error& e) {
        m_rival_check = start+1000;
        LogPrintf("PoS: rival blocks unavailable: %s\n",e.what());
        return false;
    }
    if (!p) {
        for (const auto next : {m_rival_next,m_rival_escape_next}) if (next > start) m_rival_check = std::min(m_rival_check,next);
        return false;
    }
    const bool escape = m_rivals.at(p).escape;
    // A quorum can build on an escape block. That branch goes on in the walk
    // which has replayed the escape block, if it is the nearest to this block.
    auto& walks = m_rival_walks;
    const auto* fork = m_chain.FindFork(p);
    const auto replayed = [&](const auto& walk) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        return RivalWalkLeadsTo(walk.get(),*p,*fork) && !m_chain.Contains(walk->at) ? walk->at->nHeight : -1;
    };
    if (!escape && replayed(walks[1]) > replayed(walks[0])) std::swap(walks[0],walks[1]);
    const auto revision = m_chainman.m_pos_stores->final.revision;
    FinalityBudget budget;
    budget.remaining = 1000;
    bool done = false;
    try {
        done = CheckFinalityBranch(p,budget,&walks[escape]);
    } catch (const dbwrapper_error& e) {
        LogPrintf("PoS: replay of rival block %s failed: %s\n",p->GetBlockHash().ToString(),e.what());
    } catch (const PosFinalityUnavailable& e) {
        PosLogUnavailable(m_chainman,e);
    }
    const int64_t end = PosSigningSteadyMs();
    if (walks[escape]) walks[escape]->used = end;
    LimitRivalWalks();
    // A quarter of the time at most, and a twentieth for escape blocks.
    if (escape) m_rival_escape_next = end+(end-start)*19;
    else m_rival_next = end+(end-start)*3;
    m_rival_check = end+1000;
    for (const auto next : {m_rival_next,m_rival_escape_next}) if (next >= end) m_rival_check = std::min(m_rival_check,next);
    const auto it = m_rivals.find(p);
    if (!done && !budget.paused && it != m_rivals.end() && p->IsValid(BLOCK_VALID_TRANSACTIONS) && p->HaveTxsDownloaded()) {
        // It does not fit in the cache, needs a pruned block, or cannot be
        // judged yet. The active chain could not switch to it either.
        auto& rival = it->second;
        rival.delay = std::clamp<int64_t>(rival.delay*2,1000,POS_RIVAL_MAX_RETRY_MS);
        rival.retry = end+rival.delay;
        LogPrint(BCLog::VALIDATION,"PoS: rival block %s cannot be replayed now, next try in %d s\n",
                 p->GetBlockHash().ToString(),rival.delay/1000);
    }
    return m_chainman.m_pos_stores->final.revision != revision;
}

CBlockIndex* CChainState::FinalityCandidate()
try {
    AssertLockHeld(cs_main);
    auto* tip = m_chain.Tip();
    auto* checkpoint = m_chain[g_pos_finality_height-1];
    auto pending = std::move(m_finality_walk);
    if (!checkpoint || !g_con_bitcoin_anchor || !g_validate_anchor || !MainchainValidatedTip()) return tip;
    auto& stores = m_chainman.FinalityStores();
    auto lookup = [&](const uint256& hash) EXCLUSIVE_LOCKS_REQUIRED(cs_main) { return m_blockman.LookupBlockIndex(hash); };
    PosFinalityEngine engine(stores,m_params.GetConsensus().hashGenesisBlock,lookup,m_chain,PosRoundCommitteeOf,{},
        [&](const CBlockIndex& b) EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
            return PosCachedAnchor(m_chainman,{b.m_anchor_height,b.m_anchor_hash}) == AnchorStanding::Stale;
        });
    auto& initial = PosCurrentFork(m_chainman);
    if (initial.Path(*tip).status == AnchorStanding::Unknown) return tip;
    auto* floor = initial.best ? const_cast<CBlockIndex*>(initial.best) : checkpoint;
    if (floor->GetAncestor(checkpoint->nHeight) != checkpoint) return tip;
    if (m_pruned_floor && floor->GetAncestor(m_pruned_floor->nHeight) != m_pruned_floor) {
        ReaddBlockIndexCandidates();
        m_pruned_floor = nullptr;
    }
    std::vector<CBlockIndex*> frontier;
    std::set<CBlockIndex*> parents;
    for (auto p : setBlockIndexCandidates) {
        if (p == floor || !p->IsValid(BLOCK_VALID_TRANSACTIONS) ||
            p->GetAncestor(floor->nHeight) != floor || m_chain.Contains(p) ||
            PosAutoCheckpointRefuses(m_chainman,*p)) continue;
        frontier.push_back(p);
        parents.insert(p->pprev);
    }
    frontier.erase(std::remove_if(frontier.begin(),frontier.end(),[&](auto p){return parents.count(p);}),frontier.end());
    if (pending && (pending->base != tip || m_chain.Contains(pending->tip) ||
                    m_verified_branches.count(pending->tip) || pending->tip->IsValid(BLOCK_VALID_SCRIPTS))) pending.reset();
    if (pending) {
        auto it = std::find(frontier.begin(),frontier.end(),pending->tip);
        if (it != frontier.end()) std::iter_swap(it,frontier.begin());
        else if (pending->tip != floor) pending.reset();
    }
    FinalityBudget budget;
    // A proof may survive pruning. It cannot be reinserted on every
    // FindMostWorkChain retry if any required body is missing or invalid.
    for (auto p = floor; !m_chain.Contains(p); p = p->pprev) {
        if (!p->HaveTxsDownloaded() || !p->IsValid(BLOCK_VALID_TRANSACTIONS) || !(p->nStatus & BLOCK_HAVE_DATA))
            return tip;
    }
    if (floor != tip && floor->GetAncestor(tip->nHeight) == tip) {
        // A restored proof can be several direct connections ahead.
        // ConnectTip checks each intervening body against the live base.
        return floor->GetAncestor(tip->nHeight+1);
    }
    if (pending && pending->tip == floor) m_finality_walk = std::move(pending);
    if (!CheckFinalityBranch(floor,budget)) return tip;
    std::vector<CBlockIndex*> candidates{floor};
    std::set<CBlockIndex*> included{floor};
    auto append = [&](CBlockIndex* p) {
        while (p != floor && included.insert(p).second) {
            candidates.push_back(p);
            p = p->pprev;
        }
    };
    if (m_chain.Contains(floor)) append(tip);
    std::set<CBlockIndex*> extensions;
    for (auto leaf : frontier) {
        if (leaf->GetAncestor(tip->nHeight) == tip) {
            // Only the next body can use the active registries. ConnectTip
            // supplies its archive metadata and initial live certificate.
            auto child = leaf->GetAncestor(tip->nHeight+1);
            if (child->nHeight < floor->nHeight) continue;
            if (!child->IsValid(BLOCK_VALID_SCRIPTS) && !m_verified_branches.count(child)) {
                extensions.insert(child);
                continue;
            }
            leaf = child;
        }
        if (pending && pending->tip == leaf) m_finality_walk = std::move(pending);
        if (CheckFinalityBranch(leaf,budget)) {
            append(leaf);
        } else if (m_finality_walk) {
            return tip;
        } else if (!leaf->IsValid(BLOCK_VALID_TRANSACTIONS) || !leaf->HaveTxsDownloaded()) {
            auto* parent = leaf->pprev;
            while (parent != floor && !m_verified_branches.count(parent) &&
                   !parent->IsValid(BLOCK_VALID_SCRIPTS) && !m_chain.Contains(parent)) parent = parent->pprev;
            append(parent);
        }
    }
    candidates.insert(candidates.end(),extensions.begin(),extensions.end());
    // Replay can itself supply a proof. Never select against the old floor.
    auto& view = PosCurrentFork(m_chainman,candidates);
    if (view.Path(*tip).status == AnchorStanding::Unknown) return tip;
    if ((view.best ? view.best : checkpoint) != floor) {
        floor = view.best ? const_cast<CBlockIndex*>(view.best) : checkpoint;
        if (!included.count(floor)) return tip;
        candidates.erase(std::remove_if(candidates.begin(),candidates.end(),[&](auto p) {
            return p->GetAncestor(floor->nHeight) != floor;
        }),candidates.end());
    }
    if (view.best) setBlockIndexCandidates.insert(floor);
    // An unknown dependency cannot justify switching away from the tip.
    for (auto b : candidates) if (view.Path(*b).status == AnchorStanding::Unknown) return tip;
    std::map<const CBlockIndex*,bool> blocked{{floor,false}};
    std::map<const CBlockIndex*,PosDecision> decisions;
    {
        for (auto p : candidates) {
            if (p == floor || IsEscapeBlock(p) || extensions.count(p)) continue;
            PosBytes raw;
            if (stores.db.Read(std::make_pair(uint8_t{'O'},p->GetBlockHash()),raw)) {
                const auto msg = PosDecode<PosRoundCertMsg>(raw);
                if (!stores.certs.Best(msg.block,msg.cert.gen,msg.cert.round) &&
                    stores.certs.Conflict({msg.height,PosScopeParent(p->pprev)->GetBlockHash()}) < msg.cert.gen) {
                    if (p->trimmed()) p->untrim();
                    engine.Certificate(engine.Scope(*p->pprev),msg);
                }
            }
        }
        candidates.erase(std::remove_if(candidates.begin(),candidates.end(),[&](auto p) {
            if (extensions.count(p)) return true;
            std::vector<CBlockIndex*> suffix;
            auto a = p;
            for (; !blocked.count(a); a = a->pprev) suffix.push_back(a);
            bool invalid = blocked.at(a);
            for (auto it = suffix.rbegin(); it != suffix.rend(); ++it) {
                auto b = *it;
                if (!invalid && IsEscapeBlock(b)) {
                    if (b->trimmed()) b->untrim();
                    const auto cert = ParsePosRoundCertSolution(b->get_proof().solution,true);
                    invalid = !cert || engine.Scope(*b->pprev).Live(cert->bitfield) < 1;
                }
                blocked.emplace(b,invalid);
            }
            return invalid;
        }),candidates.end());
        auto selected = view.Select(checkpoint,candidates,[&](const CBlockIndex& parent) {
            auto it = decisions.find(&parent);
            if (it == decisions.end()) it = decisions.emplace(&parent,engine.Decision(engine.Scope(parent))).first;
            return it->second;
        });
        if (selected == tip) {
            CBlockIndex* next = nullptr;
            for (auto child : extensions) {
                if (!view.ChainAnchorsStand(*child) || !(child->nStatus & BLOCK_HAVE_DATA)) continue;
                if (child->trimmed()) child->untrim();
                auto cert = ParsePosRoundCertSolution(child->get_proof().solution,true);
                if (!cert) continue;
                if (cert->form == PosRoundCertForm::ESCAPE) {
                    if (!PosRoundCommitteeOf(tip->GetBlockHash())) {
                        PosRoundCommitteeRecord committee;
                        std::string reason;
                        if (PosVerifyRoundCertificate(child->GetBlockHeader(),tip,StakeRegistry::GetInstance(),
                                                      reason,nullptr,&committee) < 0) continue;
                        PosRecordRoundCommittee(committee);
                    }
                    if (engine.Scope(*tip).Live(cert->bitfield) < 1) continue;
                }
                if (!next || child->GetBlockHash() < next->GetBlockHash()) next = child;
            }
            if (next) return next;
        }
        return selected;
    }
} catch (const dbwrapper_error& e) {
    m_finality_walk.reset();
    LogPrintf("PoS: live fork decision unavailable: %s\n",e.what());
    return m_chain.Tip();
} catch (const PosFinalityUnavailable& e) {
    m_finality_walk.reset();
    PosLogUnavailable(m_chainman,e);
    return m_chain.Tip();
}

/**
 * Return the tip of the chain with the most work in it, that isn't
 * known to be invalid (it's however far from certain to be valid).
 */
CBlockIndex* CChainState::FindMostWorkChain()
{
    AssertLockHeld(::cs_main);
    do {
        CBlockIndex *pindexNew = nullptr;

        // Find the best candidate header.
        {
            std::set<CBlockIndex*, CBlockIndexWorkComparator>::reverse_iterator it = setBlockIndexCandidates.rbegin();
            if (it == setBlockIndexCandidates.rend())
                return nullptr;
            pindexNew = *it;
            if (g_con_pos && m_chain.Height() >= g_pos_finality_height-1 &&
                (PosFinalityActiveAt(pindexNew->nHeight) || PosFinalityActiveAt(m_chain.Height()))) {
                pindexNew = FinalityCandidate();
                if (!pindexNew) return m_chain.Tip();
                // A conflict can roll back exactly to the activation checkpoint.
                // Its work may have been pruned from the candidate set.
                if (m_chain.Contains(pindexNew)) setBlockIndexCandidates.insert(pindexNew);
            }
        }

        // SEQUENTIA immediate finality, enforced at ACTIVATION (doc 04 §6 and
        // anchor.h "finality reconciliation"): never activate a candidate that
        // forks at/below the finalized point. The accept-time gate
        // (ContextualCheckBlockHeader) already rejects such headers when
        // reconciliation is off; this activation-time twin (a) closes the
        // window where a rival was indexed BEFORE local finalization and could
        // win purely on the comparator, and (b) is the enforcement point when
        // reconciliation is on, where rival branches ARE stored so their
        // quorum certificates can be examined — stored, but inactivatable
        // until the reconciliation monitor issues a release for them. Skipped
        // candidates are erased from the set (mirroring the missing-data
        // path); newly arriving rival blocks re-add themselves, and a release
        // re-adds the branch via ReaddBlockIndexCandidates.
        if (PosFinalityGateRefuses(pindexNew)) {
            // This is the SAME refusal ContextualCheckBlockHeader reports as
            // "bad-fork-prior-to-pos-final", taken at activation time instead
            // of accept time. There is no BlockValidationState to carry a
            // reject reason here, so the reason is logged under that same
            // canonical name — otherwise the node silently declines to reorg
            // and an operator has nothing to go on. One line per candidate.
            if (g_pos_final_gate_logged != pindexNew->GetBlockHash()) {
                g_pos_final_gate_logged = pindexNew->GetBlockHash();
                LogPrintf("ERROR: %s: bad-fork-prior-to-pos-final: not activating candidate %s (height %d); it forks at/below the immediately-finalized block %s (height %d)\n",
                          __func__, pindexNew->GetBlockHash().ToString(), pindexNew->nHeight,
                          g_pos_immediate_final_hash.ToString(), g_pos_immediate_final_height);
                NotePosFinalForkRejection();
            }
            CBlockIndex* pindexGated = pindexNew;
            while (pindexGated && !m_chain.Contains(pindexGated)) {
                setBlockIndexCandidates.erase(pindexGated);
                pindexGated = pindexGated->pprev;
            }
            continue;
        }

        // Check whether all blocks on the path between the currently active chain and the candidate are valid.
        // Just going until the active chain is an optimization, as we know all blocks in it are valid already.
        CBlockIndex *pindexTest = pindexNew;
        bool fInvalidAncestor = false;
        while (pindexTest && !m_chain.Contains(pindexTest)) {
            assert(pindexTest->HaveTxsDownloaded() || pindexTest->nHeight == 0);

            // Pruned nodes may have entries in setBlockIndexCandidates for
            // which block files have been deleted.  Remove those as candidates
            // for the most work chain if we come across them; we can't switch
            // to a chain unless we have all the non-active-chain parent blocks.
            bool fFailedChain = pindexTest->nStatus & BLOCK_FAILED_MASK;
            bool fMissingData = !(pindexTest->nStatus & BLOCK_HAVE_DATA);
            if (fFailedChain || fMissingData) {
                // Candidate chain is not usable (either invalid or missing data)
                if (fFailedChain && (m_chainman.m_best_invalid == nullptr || pindexNew->nChainWork > m_chainman.m_best_invalid->nChainWork)) {
                    m_chainman.m_best_invalid = pindexNew;
                }
                CBlockIndex *pindexFailed = pindexNew;
                // Remove the entire chain from the set.
                while (pindexTest != pindexFailed) {
                    if (fFailedChain) {
                        pindexFailed->nStatus |= BLOCK_FAILED_CHILD;
                    } else if (fMissingData) {
                        // If we're missing data, then add back to m_blocks_unlinked,
                        // so that if the block arrives in the future we can try adding
                        // to setBlockIndexCandidates again.
                        m_blockman.m_blocks_unlinked.insert(
                            std::make_pair(pindexFailed->pprev, pindexFailed));
                    }
                    setBlockIndexCandidates.erase(pindexFailed);
                    pindexFailed = pindexFailed->pprev;
                }
                setBlockIndexCandidates.erase(pindexTest);
                fInvalidAncestor = true;
                break;
            }
            pindexTest = pindexTest->pprev;
        }
        if (!fInvalidAncestor)
            return pindexNew;
        if (g_con_pos && PosFinalityActiveAt(pindexNew->nHeight)) {
            ResetFinalityBranches();
            return m_chain.Tip();
        }
    } while(true);
}

// Activated branch selection visits the active suffix directly. Every
// connectable side branch above the last pruning floor must stay reachable,
// regardless of work, since later proofs and escapes can change its rank.
static bool RequiredFinalityCandidate(const CBlockIndex* block, const CChain& chain, const CBlockIndex* floor)
{
    return block == chain.Tip() || block == floor ||
        (!chain.Contains(block) && (!floor || block->GetAncestor(floor->nHeight) == floor));
}

/** Retain candidates required by the applicable fork choice. */
void CChainState::PruneBlockIndexCandidates() {
    if (auto* tip = m_chain.Tip(); tip && tip->IsValid(BLOCK_VALID_TRANSACTIONS)) {
        setBlockIndexCandidates.insert(tip);
    }
    // Note that we can't delete the current block itself, as we may need to return to it later in case a
    // reorganization to a better block fails.
    const CBlockIndex* floor = nullptr;
    if (g_con_pos && PosFinalityActiveAt(m_chain.Height())) {
        // Without the last final block every candidate is kept. An error must
        // not leave here: the tip has moved and nobody has been told yet.
        try {
            floor = PosCurrentFork(m_chainman).best;
        } catch (const dbwrapper_error& e) {
            LogPrintf("PoS: last final block unavailable: %s\n",e.what());
        } catch (const PosFinalityUnavailable& e) {
            PosLogUnavailable(m_chainman,e);
        }
        if (floor && !m_chain.Contains(floor) && !m_verified_branches.count(floor) &&
            !floor->IsValid(BLOCK_VALID_SCRIPTS)) floor = nullptr;
        if (m_pruned_floor && (!floor || floor->GetAncestor(m_pruned_floor->nHeight) != m_pruned_floor)) {
            ReaddBlockIndexCandidates();
            m_pruned_floor = nullptr;
        }
        if (floor) {
            setBlockIndexCandidates.insert(const_cast<CBlockIndex*>(floor));
            m_pruned_floor = floor;
        }
    }
    for (auto it = setBlockIndexCandidates.begin(); it != setBlockIndexCandidates.end();) {
        auto* p = *it;
        if (g_con_pos && PosFinalityActiveAt(p->nHeight)) {
            if (!RequiredFinalityCandidate(p,m_chain,floor)) it = setBlockIndexCandidates.erase(it);
            else ++it;
        } else if (setBlockIndexCandidates.value_comp()(p,m_chain.Tip())) {
            it = setBlockIndexCandidates.erase(it);
        } else if (g_con_pos && PosFinalityActiveAt(m_chain.Height())) {
            ++it;
        } else break;
    }
    // Either the current tip or a successor of it we're working towards is left in setBlockIndexCandidates.
    assert(!setBlockIndexCandidates.empty());
}

/**
 * Try to make some progress towards making pindexMostWork the active block.
 * pblock is either nullptr or a pointer to a CBlock corresponding to pindexMostWork.
 *
 * @returns true unless a system error occurred
 */
bool CChainState::ActivateBestChainStep(BlockValidationState& state, CBlockIndex* pindexMostWork, const std::shared_ptr<const CBlock>& pblock, bool& fInvalidFound, ConnectTrace& connectTrace, bool& fStall)
{
    AssertLockHeld(cs_main);
    if (m_mempool) AssertLockHeld(m_mempool->cs);

    const CBlockIndex* pindexOldTip = m_chain.Tip();
    const CBlockIndex* pindexFork = m_chain.FindFork(pindexMostWork);

    // Disconnect active blocks which are no longer in the best chain.
    bool fBlocksDisconnected = false;
    DisconnectedBlockTransactions disconnectpool;
    while (m_chain.Tip() && m_chain.Tip() != pindexFork) {
        if (!DisconnectTip(state, &disconnectpool)) {
            // This is likely a fatal error, but keep the mempool consistent,
            // just in case. Only remove from the mempool in this case.
            MaybeUpdateMempoolForReorg(disconnectpool, false);

            // If we're unable to disconnect a block during normal operation,
            // then that is a failure of our local system -- we should abort
            // rather than stay on a less work chain.
            AbortNode(state, "Failed to disconnect block; see debug.log for details");
            return false;
        }
        // Pruning may have removed this active ancestor. Restore it as
        // soon as it becomes the tip, even on a pure rollback with no
        // subsequent ConnectTip. It may itself become a side candidate.
        if (g_con_pos && PosFinalityActiveAt(m_chain.Height()+1))
            setBlockIndexCandidates.insert(m_chain.Tip());
        fBlocksDisconnected = true;
    }

    // Build list of new blocks to connect (in descending height order).
    std::vector<CBlockIndex*> vpindexToConnect;
    bool fContinue = true;
    int nHeight = pindexFork ? pindexFork->nHeight : -1;
    while (fContinue && nHeight != pindexMostWork->nHeight) {
        // Don't iterate the entire list of potential improvements toward the best tip, as we likely only need
        // a few blocks along the way.
        int nTargetHeight = std::min(nHeight + 32, pindexMostWork->nHeight);
        vpindexToConnect.clear();
        vpindexToConnect.reserve(nTargetHeight - nHeight);
        CBlockIndex* pindexIter = pindexMostWork->GetAncestor(nTargetHeight);
        while (pindexIter && pindexIter->nHeight != nHeight) {
            vpindexToConnect.push_back(pindexIter);
            pindexIter = pindexIter->pprev;
        }
        nHeight = nTargetHeight;

        // Connect new blocks.
        for (CBlockIndex* pindexConnect : reverse_iterate(vpindexToConnect)) {
            if (!ConnectTip(state, pindexConnect, pindexConnect == pindexMostWork ? pblock : std::shared_ptr<const CBlock>(), connectTrace, disconnectpool, fStall, fBlocksDisconnected)) {
                if (state.IsInvalid()) {
                    // SEQUENTIA: a block on the way to the released evidence does
                    // not connect. The monitor validated that path on scratch
                    // state, so its body or its context changed since; finality
                    // protects our branch again, and the monitor waits out its
                    // full patience before it may release anything else.
                    const CBlockIndex* const released = g_pos_reconcile_release_height >= 0
                        ? m_blockman.LookupBlockIndex(g_pos_reconcile_release_hash) : nullptr;
                    if (released && released->GetAncestor(pindexConnect->nHeight) == pindexConnect) {
                        PosRevokeReconcileRelease("a block of the released branch failed to connect");
                        PosStampFinalAdvanceNow();
                    }
                    // The block violates a consensus rule.
                    if (state.GetResult() != BlockValidationResult::BLOCK_MUTATED) {
                        InvalidChainFound(vpindexToConnect.front());
                    }
                    state = BlockValidationState();
                    fInvalidFound = true;
                    fContinue = false;
                    break;
                } else {
                    // A system error occurred (disk space, database error, ...).
                    // Make the mempool consistent with the current tip, just in case
                    // any observers try to use it before shutdown.
                    MaybeUpdateMempoolForReorg(disconnectpool, false);
                    return false;
                }
            } else {
                if (fStall) {
                    // We didn't make progress because the parent chain is not
                    // synced enough to check pegins. Try again later.
                    fContinue = false;
                    break;
                }
                PruneBlockIndexCandidates();
                if (!pindexOldTip || m_chain.Tip()->nChainWork > pindexOldTip->nChainWork) {
                    // We're in a better position than we were. Return temporarily to release the lock.
                    fContinue = false;
                    break;
                }
            }
        }
    }

    if (fBlocksDisconnected) {
        // If any blocks were disconnected, disconnectpool may be non empty.  Add
        // any disconnected transactions back to the mempool.
        MaybeUpdateMempoolForReorg(disconnectpool, true);
    }
    // SEQUENTIA (#464): blocks connected, with the mempool consistent with the
    // new tip again; what a reorganization kept out of the mempool for the
    // ancestor or descendant limits may fit now. Each block connected here
    // aged the kept transactions by one as it connected (removeForBlock),
    // however many this step connected.
    if (m_mempool && m_chain.Tip() != pindexFork) ReorgRetrySubmit(*this, *m_mempool);
    if (m_mempool) m_mempool->check(this->m_chain.Tip(), this->CoinsTip(), this->m_chain.Height() + 1);

    CheckForkWarningConditions();

    return true;
}

static SynchronizationState GetSynchronizationState(bool init)
{
    if (!init) return SynchronizationState::POST_INIT;
    if (::fReindex) return SynchronizationState::INIT_REINDEX;
    return SynchronizationState::INIT_DOWNLOAD;
}

static bool NotifyHeaderTip(CChainState& chainstate) LOCKS_EXCLUDED(cs_main) {
    bool fNotify = false;
    bool fInitialBlockDownload = false;
    static CBlockIndex* pindexHeaderOld = nullptr;
    CBlockIndex* pindexHeader = nullptr;
    {
        LOCK(cs_main);
        pindexHeader = pindexBestHeader;

        if (pindexHeader != pindexHeaderOld) {
            fNotify = true;
            fInitialBlockDownload = chainstate.IsInitialBlockDownload();
            pindexHeaderOld = pindexHeader;
        }
    }
    // Send block tip changed notifications without cs_main
    if (fNotify) {
        uiInterface.NotifyHeaderTip(GetSynchronizationState(fInitialBlockDownload), pindexHeader);
    }
    return fNotify;
}

static void LimitValidationInterfaceQueue() LOCKS_EXCLUDED(cs_main) {
    AssertLockNotHeld(cs_main);

    // SEQUENTIA: what this wait bounds is memory. A queued BlockConnected or
    // BlockDisconnected holds a whole block until every subscriber has taken
    // it, and a reindex or a deep invalidation reads blocks faster than a slow
    // subscriber takes them. So the bound counts blocks. Upstream counted
    // callbacks of every kind, more than 10: one reorganization that put a
    // dozen transactions back in the mempool was enough for the next
    // disconnection or connection to wait until every subscriber had taken
    // every callback. A transaction callback holds a single transaction, taken
    // from the mempool or from a block, and the transactions the node accepts
    // from its peers and its wallets are queued with no bound at all.
    //
    // The anchor watcher follows a Bitcoin reorganization through
    // InvalidateBlock and ActivateBestChain, both of which wait here. A wallet
    // takes its lock in each callback, and its own RPCs hold that lock: one
    // coin selection over a large wallet holds it for seconds, so its callbacks
    // ran one per call, and a one-block drop waited minutes for the mempool
    // callbacks of the transactions it had just put back (#479). The wallet's
    // spending and balance RPCs first wait for the queue, without the lock,
    // whenever it holds a block the wallet has not taken
    // (BlockUntilSyncedToCurrentChain): once blocks are queued, those calls let
    // the wallet catch up.
    if (GetMainSignals().BlockCallbacksPending() > MAX_BLOCKS_IN_VALIDATION_QUEUE) {
        SyncWithValidationInterfaceQueue();
    }
}

bool CChainState::ActivateBestChain(BlockValidationState& state, std::shared_ptr<const CBlock> pblock)
{
    AssertLockNotHeld(m_chainstate_mutex);

    // Note that while we're often called here from ProcessNewBlock, this is
    // far from a guarantee. Things in the P2P/RPC will often end up calling
    // us in the middle of ProcessNewBlock - do not assume pblock is set
    // sanely for performance or correctness!
    AssertLockNotHeld(::cs_main);

    // ABC maintains a fair degree of expensive-to-calculate internal state
    // because this function periodically releases cs_main so that it does not lock up other threads for too long
    // during large connects - and to allow for e.g. the callback queue to drain
    // we use m_chainstate_mutex to enforce mutual exclusion so that only one caller may execute this function at a time
    LOCK(m_chainstate_mutex);

    CBlockIndex *pindexMostWork = nullptr;
    CBlockIndex *pindexNewTip = nullptr;
    int nStopAtHeight = gArgs.GetIntArg("-stopatheight", DEFAULT_STOPATHEIGHT);
    bool fStall = false;

    do {
        // Block until the validation queue drains. This should largely
        // never happen in normal operation, however may happen during
        // reindex, causing memory blowup if we run too far ahead.
        // Note that if a validationinterface callback ends up calling
        // ActivateBestChain this may lead to a deadlock! We should
        // probably have a DEBUG_LOCKORDER test for this in the future.
        LimitValidationInterfaceQueue();

        {
            LOCK(cs_main);
            // Lock transaction pool for at least as long as it takes for connectTrace to be consumed
            LOCK(MempoolMutex());
            CBlockIndex* starting_tip = m_chain.Tip();
            // SEQUENTIA (#450): the immediately-final block this activation
            // starts from, while it is on the active chain (see below).
            const CBlockIndex* starting_final = g_pos_immediate_final_height >= 0
                ? m_blockman.LookupBlockIndex(g_pos_immediate_final_hash) : nullptr;
            if (starting_final && !m_chain.Contains(starting_final)) starting_final = nullptr;
            bool blocks_connected = false;
            do {
                // We absolutely may not unlock cs_main until we've made forward progress
                // (with the exception of shutdown due to hardware issues, low disk space, etc).
                ConnectTrace connectTrace; // Destructed before cs_main is unlocked

                if (pindexMostWork == nullptr) {
                    pindexMostWork = FindMostWorkChain();
                }

                // Whether we have anything to do at all.
                if (pindexMostWork == nullptr || pindexMostWork == m_chain.Tip()) {
                    break;
                }

                bool fInvalidFound = false;
                std::shared_ptr<const CBlock> nullBlockPtr;
                if (!ActivateBestChainStep(state, pindexMostWork, pblock && pblock->GetHash() == pindexMostWork->GetBlockHash() ? pblock : nullBlockPtr, fInvalidFound, connectTrace, fStall)) {
                    // A system error occurred
                    return false;
                }
                blocks_connected = true;

                if (fInvalidFound || (g_con_pos && PosFinalityActiveAt(pindexMostWork->nHeight))) {
                    // Wipe cache, we may need another branch now.
                    pindexMostWork = nullptr;
                }
                pindexNewTip = m_chain.Tip();

                for (const PerBlockConnectTrace& trace : connectTrace.GetBlocksConnected()) {
                    assert(trace.pblock && trace.pindex);
                    GetMainSignals().BlockConnected(trace.pblock, trace.pindex);
                }

                if (fStall) {
                    // Stuck waiting for parent chain daemon, twiddle our thumbs for awhile.
                    break;
                }
            } while (!m_chain.Tip() || (starting_tip && CBlockIndexWorkComparator()(m_chain.Tip(), starting_tip)));
            // SEQUENTIA (#450): leave setBlockIndexCandidates complete for the
            // tip that cs_main is about to be released with. Two exits leave
            // blocks that sort above the tip outside it, and CheckBlockIndex
            // below, or any other thread's, would abort on them.
            //
            // - A stall (fStall) after a reorganization has disconnected
            //   blocks. The loop otherwise keeps cs_main until the tip is back
            //   at or above where it started, but a stall ends it at once, with
            //   the tip below the blocks just disconnected and below side
            //   branches pruned while the old tip stood. None of them is a
            //   candidate, and neither is the lowered tip itself.
            // - A reorganization that took the immediately-final block off the
            //   active chain (only a finality reconciliation release lets one
            //   through the gate). It lowers the finalized point, so rivals the
            //   gate refused under the old point, and FindMostWorkChain erased,
            //   may be activatable now.
            //
            // Not under the activated fork choice, which rolls back on purpose
            // and keeps its own candidates (RequiredFinalityCandidate), and only
            // on the active chainstate, whose set CheckBlockIndex holds to this.
            if (this == &m_chainman.ActiveChainstate() && m_chain.Tip() &&
                !(g_con_pos && PosFinalityActiveAt(m_chain.Height() + 1)) &&
                ((starting_tip && CBlockIndexWorkComparator()(m_chain.Tip(), starting_tip)) ||
                 (starting_final && !m_chain.Contains(starting_final)))) {
                if (m_chain.Tip()->IsValid(BLOCK_VALID_TRANSACTIONS)) setBlockIndexCandidates.insert(m_chain.Tip());
                ReaddBlockIndexCandidates();
            }
            if (!blocks_connected) {
                if (ShutdownRequested()) return true;
                // A proof found on a rival branch can change the preferred one.
                if (!m_finality_walk && !ReplayRivals()) return true;
                pindexMostWork = nullptr;
                pindexNewTip = m_chain.Tip();
                continue;
            }

            const CBlockIndex* pindexFork = m_chain.FindFork(starting_tip);
            bool fInitialDownload = IsInitialBlockDownload();

            // Notify external listeners about the new tip.
            // Enqueue while holding cs_main to ensure that UpdatedBlockTip is called in the order in which blocks are connected
            if (pindexFork != pindexNewTip) {
                // Notify ValidationInterface subscribers
                GetMainSignals().UpdatedBlockTip(pindexNewTip, pindexFork, fInitialDownload);

                // Always notify the UI if a new block tip was connected
                uiInterface.NotifyBlockTip(GetSynchronizationState(fInitialDownload), pindexNewTip);
            }
        }
        // When we reach this point, we switched to a new tip (stored in pindexNewTip).

        if (fStall) {
            // Stuck waiting for parent chain daemon, twiddle our thumbs for awhile.
            break;
        }

        if (nStopAtHeight && pindexNewTip && pindexNewTip->nHeight >= nStopAtHeight) StartShutdown();

        // We check shutdown only after giving ActivateBestChainStep a chance to run once so that we
        // never shutdown before connecting the genesis block during LoadChainTip(). Previously this
        // caused an assert() failure during shutdown in such cases as the UTXO DB flushing checks
        // that the best block hash is non-null.
        if (ShutdownRequested()) break;
    } while (pindexNewTip != pindexMostWork);
    CheckBlockIndex();

    // Write changes periodically to disk, after relay.
    if (!FlushStateToDisk(state, FlushStateMode::PERIODIC)) {
        return false;
    }

    return true;
}

bool CChainState::PreciousBlock(BlockValidationState& state, CBlockIndex* pindex)
{
    AssertLockNotHeld(m_chainstate_mutex);
    AssertLockNotHeld(::cs_main);
    {
        LOCK(cs_main);
        if (pindex->nChainWork < m_chain.Tip()->nChainWork) {
            // Nothing to do, this block is not at the tip.
            return true;
        }
        if (m_chain.Tip()->nChainWork > nLastPreciousChainwork) {
            // The chain has been extended since the last call, reset the counter.
            nBlockReverseSequenceId = -1;
        }
        nLastPreciousChainwork = m_chain.Tip()->nChainWork;
        // SEQUENTIA (#450): the block takes a new place in the comparator's
        // order, and the pruning below can take out of the set a block that
        // must be back in it once the tip is lower.
        ++m_candidate_eligibility_epoch;
        setBlockIndexCandidates.erase(pindex);
        pindex->nSequenceId = nBlockReverseSequenceId;
        if (nBlockReverseSequenceId > std::numeric_limits<int32_t>::min()) {
            // We can't keep reducing the counter if somebody really wants to
            // call preciousblock 2**31-1 times on the same set of tips...
            nBlockReverseSequenceId--;
        }
        if (pindex->IsValid(BLOCK_VALID_TRANSACTIONS) && pindex->HaveTxsDownloaded()) {
            setBlockIndexCandidates.insert(pindex);
            PruneBlockIndexCandidates();
        }
    }

    return ActivateBestChain(state, std::shared_ptr<const CBlock>());
}

bool CChainState::InvalidateBlock(BlockValidationState& state, CBlockIndex* pindex)
{
    AssertLockNotHeld(m_chainstate_mutex);
    AssertLockNotHeld(::cs_main);

    // Genesis block can't be invalidated
    assert(pindex);
    if (pindex->nHeight == 0) return false;

    CBlockIndex* to_mark_failed = pindex;
    bool pindex_was_in_chain = false;
    int disconnected = 0;

    // We do not allow ActivateBestChain() to run while InvalidateBlock() is
    // running, as that could cause the tip to change while we disconnect
    // blocks.
    LOCK(m_chainstate_mutex);

    // We'll be acquiring and releasing cs_main below, to allow the validation
    // callbacks to run. However, we should keep the block index in a
    // consistent state as we disconnect blocks -- in particular we need to
    // add equal-work blocks to setBlockIndexCandidates as we disconnect.
    // To avoid walking the block index repeatedly in search of candidates,
    // build a map once so that we can look up candidate blocks by chain
    // work as we go.
    std::multimap<const arith_uint256, CBlockIndex *> candidate_blocks_by_work;
    // We don't need to put anything in our active chain into the multimap,
    // because those candidates will be found and considered as we disconnect.
    // Instead, consider only non-active-chain blocks that have at least as
    // much work as where we expect the new tip to end up.
    const auto may_become_candidate = [&](const CBlockIndex* candidate) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        return !m_chain.Contains(candidate) &&
               ((g_con_pos && PosFinalityActiveAt(candidate->nHeight)) ||
                !CBlockIndexWorkComparator()(candidate, pindex->pprev)) &&
               candidate->IsValid(BLOCK_VALID_TRANSACTIONS) &&
               candidate->HaveTxsDownloaded();
    };
    // SEQUENTIA (#450): the map is a snapshot, and cs_main is released between
    // two disconnections. A block that becomes connectable in such a gap
    // (ReceivedBlockTransactions) is put in setBlockIndexCandidates only if it
    // sorts above the tip then, and a map built before does not hold it; once
    // the walk takes the tip below it, it sorts above the tip outside the set,
    // and CheckBlockIndex, which every block or header arriving in a later gap
    // runs, aborts on it. This is the ordinary case when the anchor watcher
    // drops blocks whose Bitcoin anchor was replaced: peers that already
    // followed the replacement relay their new branch, which forks below the
    // dropped blocks, during the walk. A block whose failure marks are
    // cleared in a gap (ClearBlockFailureFlags) is left out the same way, and
    // a block can move in the comparator's order, or leave the set while
    // still connectable (PreciousBlock, PosSetCertified). Each such change
    // raises m_candidate_eligibility_epoch, and at each disconnection by which
    // it has moved, the walk maps again, from the whole index, the blocks that
    // may become candidates.
    uint64_t candidates_mapped_at_epoch{0};
    const auto map_future_candidates = [&]() EXCLUSIVE_LOCKS_REQUIRED(::cs_main) {
        candidate_blocks_by_work.clear();
        for (const auto& entry : m_blockman.m_block_index) {
            CBlockIndex* candidate = entry.second;
            if (may_become_candidate(candidate)) {
                candidate_blocks_by_work.insert(std::make_pair(candidate->nChainWork, candidate));
            }
        }
        candidates_mapped_at_epoch = m_candidate_eligibility_epoch;
    };

    {
        LOCK(cs_main);
        ResetFinalityBranches();
        map_future_candidates();
    }

    // Disconnect (descendants of) pindex, and mark them invalid.
    while (true) {
        if (ShutdownRequested()) break;

        // SEQUENTIA: once pindex has left the chain there is nothing left to
        // disconnect, so nothing to wait for. Upstream waited first and found
        // that out afterwards: the last pass of every invalidation could wait
        // for the subscribers for nothing (#479). Once the node is running,
        // only ActivateBestChain and this function move the chain, both under
        // m_chainstate_mutex, which this thread holds; the check under cs_main
        // below still decides.
        if (!WITH_LOCK(cs_main, return m_chain.Contains(pindex))) break;

        // Make sure the queue of validation callbacks doesn't grow unboundedly.
        LimitValidationInterfaceQueue();

        LOCK(cs_main);
        // Lock for as long as disconnectpool is in scope to make sure MaybeUpdateMempoolForReorg is
        // called after DisconnectTip without unlocking in between
        LOCK(MempoolMutex());
        if (!m_chain.Contains(pindex)) break;
        pindex_was_in_chain = true;
        CBlockIndex *invalid_walk_tip = m_chain.Tip();

        // ActivateBestChain considers blocks already in m_chain
        // unconditionally valid already, so force disconnect away from it.
        DisconnectedBlockTransactions disconnectpool;
        bool ret = DisconnectTip(state, &disconnectpool);
        // DisconnectTip will add transactions to disconnectpool.
        // Adjust the mempool to be consistent with the new tip, adding
        // transactions back to the mempool if disconnecting was successful,
        // and we're not doing a very deep invalidation (in which case
        // keeping the mempool up to date is probably futile anyway).
        // SEQUENTIA: the chain follows Bitcoin reorgs to ANY depth (real-time
        // anchoring is the whole point — see doc/sequentia/03-bitcoin-anchoring.md),
        // and a reorg must RE-ORDER transactions, never DROP them. Otherwise the
        // txs in orphaned blocks (and the funds they move) are silently lost
        // instead of being re-mined on the new chain — observed as a wallet's
        // balance vanishing after a deep parent-chain reorg. So on a
        // Bitcoin-anchored chain, re-add every disconnected block's transactions
        // to the mempool regardless of reorg depth; each iteration uses a fresh
        // per-block disconnectpool, so memory is bounded by the mempool's own
        // size limit. Upstream's 10-block cap is kept only for non-anchored
        // chains, where deep invalidation is a rare manual op.
        const bool add_to_mempool = (g_con_bitcoin_anchor || (++disconnected <= 10)) && ret;
        MaybeUpdateMempoolForReorg(disconnectpool, /* fAddToMempool = */ add_to_mempool, pindex->pprev);
        if (!ret) return false;
        assert(invalid_walk_tip->pprev == m_chain.Tip());

        // We immediately mark the disconnected blocks as invalid.
        // This prevents a case where pruned nodes may fail to invalidateblock
        // and be left unable to start as they have no tip candidates (as there
        // are no blocks that meet the "have data and are not invalid per
        // nStatus" criteria for inclusion in setBlockIndexCandidates).
        invalid_walk_tip->nStatus |= BLOCK_FAILED_VALID;
        m_blockman.m_dirty_blockindex.insert(invalid_walk_tip);
        if (g_con_pos && this == &m_chainman.ActiveChainstate()) {
            PosSigningNoteInvalidated(invalid_walk_tip->GetBlockHash());
        }
        setBlockIndexCandidates.erase(invalid_walk_tip);
        setBlockIndexCandidates.insert(invalid_walk_tip->pprev);
        if (invalid_walk_tip->pprev == to_mark_failed && (to_mark_failed->nStatus & BLOCK_FAILED_VALID)) {
            // We only want to mark the last disconnected block as BLOCK_FAILED_VALID; its children
            // need to be BLOCK_FAILED_CHILD instead.
            to_mark_failed->nStatus = (to_mark_failed->nStatus ^ BLOCK_FAILED_VALID) | BLOCK_FAILED_CHILD;
            m_blockman.m_dirty_blockindex.insert(to_mark_failed);
        }

        // SEQUENTIA (#450): map again if, since the map was built, a change
        // in a gap may have made a block outside it one that must be a
        // candidate once the tip is lower (see map_future_candidates). One
        // pass over the block index per such disconnection, so a walk during
        // which nothing changes costs what it did.
        if (m_candidate_eligibility_epoch != candidates_mapped_at_epoch) map_future_candidates();

        // Add any equal or more work headers to setBlockIndexCandidates
        auto candidate_it = g_con_pos && g_pos_finality_height > 0 ? candidate_blocks_by_work.begin() :
            candidate_blocks_by_work.lower_bound(invalid_walk_tip->pprev->nChainWork);
        while (candidate_it != candidate_blocks_by_work.end()) {
            // SEQUENTIA (#450): a mapped block can lose its body or fail while
            // cs_main is released (DiscardBlocksData drops a rival's body when
            // the per-peer storage cap evicts it, or when the peer that sent it
            // sent blocks that failed). It is no candidate then, and putting it
            // in the set would break the invariant from the other side: a block
            // without data never sits in setBlockIndexCandidates. If its body
            // comes back, ReceivedBlockTransactions raises
            // m_candidate_eligibility_epoch and the walk maps it again.
            if (!candidate_it->second->IsValid(BLOCK_VALID_TRANSACTIONS) || !candidate_it->second->HaveTxsDownloaded()) {
                candidate_it = candidate_blocks_by_work.erase(candidate_it);
            } else if ((g_con_pos && PosFinalityActiveAt(candidate_it->second->nHeight)) ||
                !CBlockIndexWorkComparator()(candidate_it->second, invalid_walk_tip->pprev)) {
                setBlockIndexCandidates.insert(candidate_it->second);
                candidate_it = candidate_blocks_by_work.erase(candidate_it);
            } else {
                ++candidate_it;
            }
        }

        // Track the last disconnected block, so we can correct its BLOCK_FAILED_CHILD status in future
        // iterations, or, if it's the last one, call InvalidChainFound on it.
        to_mark_failed = invalid_walk_tip;
    }

    {
        LOCK(cs_main);
        if (m_chain.Contains(to_mark_failed)) {
            // If the to-be-marked invalid block is in the active chain, something is interfering and we can't proceed.
            return false;
        }

        // Mark pindex (or the last disconnected block) as invalid, even when it never was in the main chain
        to_mark_failed->nStatus |= BLOCK_FAILED_VALID;
        m_blockman.m_dirty_blockindex.insert(to_mark_failed);
        setBlockIndexCandidates.erase(to_mark_failed);
        m_chainman.m_failed_blocks.insert(to_mark_failed);

        // If any new blocks somehow arrived while we were disconnecting
        // (above), then the pre-calculation of what should go into
        // setBlockIndexCandidates may have missed entries. This would
        // technically be an inconsistency in the block index, but if we clean
        // it up here, this should be an essentially unobservable error.
        // Loop back over all block index entries and add any missing entries
        // to setBlockIndexCandidates.
        BlockMap::iterator it = m_blockman.m_block_index.begin();
        while (it != m_blockman.m_block_index.end()) {
            if (it->second->IsValid(BLOCK_VALID_TRANSACTIONS) && it->second->HaveTxsDownloaded() &&
                ((g_con_pos && PosFinalityActiveAt(it->second->nHeight)) || !setBlockIndexCandidates.value_comp()(it->second, m_chain.Tip()))) {
                setBlockIndexCandidates.insert(it->second);
            }
            it++;
        }

        if (g_con_pos && this == &m_chainman.ActiveChainstate()) {
            PosSigningNoteInvalidated(to_mark_failed->GetBlockHash());
            PosCertificateService::GetInstance().NotifyBlockInvalidated(to_mark_failed->GetBlockHash());
            for (const auto& [bhash, entry] : m_blockman.m_block_index) {
                if (entry->nHeight > pindex->nHeight && entry->GetAncestor(pindex->nHeight) == pindex) {
                    PosSigningNoteInvalidated(bhash);
                    PosCertificateService::GetInstance().NotifyBlockInvalidated(bhash);
                }
            }
        }
        InvalidChainFound(to_mark_failed);
    }

    // SEQUENTIA (#450): check the index once the clean-up above has run, not
    // before it, or the check itself observes the error that clean-up exists
    // to keep unobservable.
    CheckBlockIndex();

    // Only notify about a new block tip if the active chain was modified.
    if (pindex_was_in_chain) {
        uiInterface.NotifyBlockTip(GetSynchronizationState(IsInitialBlockDownload()), to_mark_failed->pprev);
    }
    return true;
}

void CChainState::ResetBlockFailureFlags(CBlockIndex *pindex) {
    AssertLockHeld(cs_main);
    std::vector<CBlockIndex*> cleared;
    ClearBlockFailureFlags(pindex, cleared);
    std::vector<uint256> revived_hashes;
    if (PosStampRevived(m_blockman.m_block_index, cleared, &revived_hashes)) {
        PosSigningNoteBindingChange();
        PosCertificateService::GetInstance().NotifyBlocksRevived(std::move(revived_hashes));
    }
}

void CChainState::ClearBlockFailureFlags(CBlockIndex* pindex, std::vector<CBlockIndex*>& cleared)
{
    AssertLockHeld(cs_main);

    ResetFinalityBranches();
    // SEQUENTIA (#450): a block cleared here that sorts below the tip is left
    // out of setBlockIndexCandidates, and must be put in once the tip is lower.
    ++m_candidate_eligibility_epoch;
    int nHeight = pindex->nHeight;

    // Remove the invalidity flag from this block and all its descendants.
    BlockMap::iterator it = m_blockman.m_block_index.begin();
    while (it != m_blockman.m_block_index.end()) {
        if (!it->second->IsValid() && it->second->GetAncestor(nHeight) == pindex) {
            if (it->second->nStatus & BLOCK_FAILED_MASK) cleared.push_back(it->second);
            it->second->nStatus &= ~(BLOCK_FAILED_MASK | BLOCK_FAILED_ANCHOR);
            m_blockman.m_dirty_blockindex.insert(it->second);
            if (it->second->IsValid(BLOCK_VALID_TRANSACTIONS) && it->second->HaveTxsDownloaded() &&
                ((g_con_pos && PosFinalityActiveAt(it->second->nHeight)) || setBlockIndexCandidates.value_comp()(m_chain.Tip(), it->second))) {
                setBlockIndexCandidates.insert(it->second);
            }
            if (it->second == m_chainman.m_best_invalid) {
                // Reset invalid block marker if it was pointing to one of those.
                m_chainman.m_best_invalid = nullptr;
            }
            m_chainman.m_failed_blocks.erase(it->second);
        }
        // A revived descendant may never have carried its own failure flag.
        else if (g_con_pos && PosFinalityActiveAt(it->second->nHeight) && it->second->HaveTxsDownloaded() &&
                 it->second->IsValid(BLOCK_VALID_TRANSACTIONS) && it->second->GetAncestor(nHeight) == pindex) {
            setBlockIndexCandidates.insert(it->second);
        }
        it++;
    }

    // Remove the invalidity flag from all ancestors too.
    while (pindex != nullptr) {
        if (pindex->nStatus & (BLOCK_FAILED_MASK | BLOCK_FAILED_ANCHOR)) {
            if (pindex->nStatus & BLOCK_FAILED_MASK) cleared.push_back(pindex);
            pindex->nStatus &= ~(BLOCK_FAILED_MASK | BLOCK_FAILED_ANCHOR);
            if (g_con_pos && PosFinalityActiveAt(pindex->nHeight) &&
                pindex->HaveTxsDownloaded() && pindex->IsValid(BLOCK_VALID_TRANSACTIONS)) setBlockIndexCandidates.insert(pindex);
            m_blockman.m_dirty_blockindex.insert(pindex);
            m_chainman.m_failed_blocks.erase(pindex);
        }
        pindex = pindex->pprev;
    }
}

std::vector<CBlockIndex*> CChainState::ReconsiderAnchoredBlock(CBlockIndex* pindex,
                                                              const std::function<bool(const CBlockIndex*)>& anchor_ok)
{
    AssertLockHeld(cs_main);
    // Every block ResetBlockFailureFlags can revive into a candidate: the
    // ancestors off the active chain, the block itself and its descendants,
    // lowest first, so that a block is judged after its parent.
    std::vector<CBlockIndex*> branch;
    for (CBlockIndex* a = pindex; a != nullptr && !m_chain.Contains(a); a = a->pprev) branch.push_back(a);
    for (const auto& [_, entry] : m_blockman.m_block_index) {
        if (entry->nHeight > pindex->nHeight && entry->GetAncestor(pindex->nHeight) == pindex) {
            branch.push_back(entry);
        }
    }
    std::sort(branch.begin(), branch.end(),
              [](const CBlockIndex* a, const CBlockIndex* b) { return a->nHeight < b->nHeight; });

    std::vector<CBlockIndex*> cleared;
    ClearBlockFailureFlags(pindex, cleared);

    // Mark again, before any activation can see them, the blocks whose anchor
    // is still orphaned and everything above them: the same marks
    // InvalidateBlock leaves.
    std::set<const CBlockIndex*> failed;
    std::vector<CBlockIndex*> roots;
    for (CBlockIndex* entry : branch) {
        if (failed.count(entry->pprev)) {
            entry->nStatus |= BLOCK_FAILED_CHILD;
        } else if (!anchor_ok(entry)) {
            entry->nStatus |= BLOCK_FAILED_VALID | BLOCK_FAILED_ANCHOR;
            m_chainman.m_failed_blocks.insert(entry);
            roots.push_back(entry);
        } else {
            continue;
        }
        failed.insert(entry);
        m_blockman.m_dirty_blockindex.insert(entry);
        setBlockIndexCandidates.erase(entry);
    }
    // Only now, once the blocks still off Bitcoin are failed again.
    std::vector<uint256> revived_hashes;
    if (PosStampRevived(m_blockman.m_block_index, cleared, &revived_hashes)) {
        PosSigningNoteBindingChange();
        PosCertificateService::GetInstance().NotifyBlocksRevived(std::move(revived_hashes));
    }
    return roots;
}

void CChainState::RecalculateBestHeader()
{
    AssertLockHeld(cs_main);
    pindexBestHeader = m_chain.Tip();
    for (const std::pair<const uint256, CBlockIndex*>& item : m_blockman.m_block_index) {
        CBlockIndex* pindex = item.second;
        if (pindex->IsValid(BLOCK_VALID_TREE) && (pindexBestHeader == nullptr || CBlockIndexWorkComparator()(pindexBestHeader, pindex))) {
            pindexBestHeader = pindex;
        }
    }
}

void CChainState::MarkAnchorInvalid(CBlockIndex* pindex)
{
    AssertLockHeld(cs_main);
    pindex->nStatus |= BLOCK_FAILED_ANCHOR;
    m_blockman.m_dirty_blockindex.insert(pindex);
}

void CChainState::ReaddBlockIndexCandidates()
{
    AssertLockHeld(cs_main);
    for (const std::pair<const uint256, CBlockIndex*>& item : m_blockman.m_block_index) {
        CBlockIndex* pindex = item.second;
        if (pindex->IsValid(BLOCK_VALID_TRANSACTIONS) && pindex->HaveTxsDownloaded() &&
            (m_chain.Tip() == nullptr || (g_con_pos && PosFinalityActiveAt(pindex->nHeight)) ||
             setBlockIndexCandidates.value_comp()(m_chain.Tip(), pindex))) {
            setBlockIndexCandidates.insert(pindex);
        }
    }
}

//! SEQUENTIA: refuse a header that forks below the block a checkpoint in Bitcoin
//! has made final. The soft result, as for the automatic checkpoint: a peer that
//! has followed the wrong branch is not lying, and it learns of this one, and
//! raises its alarm, only from a peer that stays connected and sends it the
//! headers.
static bool RefusedByBitcoinCheckpoint(const BlockManager& blockman, const uint256& hash, const CBlockIndex& parent,
                                       BlockValidationState& state) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    if (!PosBitcoinCheckpointRefuses(blockman, hash, parent)) return false;
    int height = -1;
    uint256 final_hash;
    GetPosFinalizedCheckpoint(height, final_hash);
    // Once per checkpoint in the plain log: a peer can repeat it at no cost.
    static uint256 logged GUARDED_BY(::cs_main);
    if (logged != final_hash || LogAcceptCategory(BCLog::VALIDATION)) {
        LogPrintf("ERROR: %s: rejecting block %s (height %d), which forks below the checkpoint-finalized block %s (height %d)\n",
                  __func__, hash.ToString(), parent.nHeight + 1, final_hash.ToString(), height);
        logged = final_hash;
    }
    state.Invalid(BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE, "bad-fork-prior-to-pos-checkpoint");
    return true;
}

//! SEQUENTIA: the same for either checkpoint, for a header without an index
//! entry. Neither refusal punishes the peer, so it can repeat the message for
//! ever: this comes before the signature of the header and the body are checked.
static bool RefusedByCheckpoint(ChainstateManager& manager, const uint256& hash, const uint256& prev_hash,
                                BlockValidationState& state) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    if (!g_con_pos) return false;
    const CBlockIndex* parent = manager.m_blockman.LookupBlockIndex(prev_hash);
    // A child of a failed block has its own verdict.
    if (!parent || (parent->nStatus & BLOCK_FAILED_MASK)) return false;
    if (RefusedByBitcoinCheckpoint(manager.m_blockman, hash, *parent, state)) return true;
    // The node's own checkpoint (pos_auto_checkpoint.h). The result is the
    // soft one: a peer on the other side of a long split is not lying, and
    // a Bitcoin reorganization can lower the limit.
    if (!PosAutoCheckpointRefuses(manager, hash, *parent)) return false;
    // Once per limit in the plain log.
    bool& logged = PosAutoCheckpoint(manager.FinalityStores()).logged;
    if (!logged || LogAcceptCategory(BCLog::VALIDATION)) {
        LogPrintf("ERROR: %s: rejecting block %s (height %d), which forks below the automatic checkpoint; see getcheckpointinfo\n",
                  __func__, hash.ToString(), parent->nHeight + 1);
        logged = true;
    }
    state.Invalid(BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE, "bad-fork-prior-to-auto-checkpoint");
    return true;
}

/** Mark a block as having its data received and checked (up to BLOCK_VALID_TRANSACTIONS). */
void CChainState::ReceivedBlockTransactions(const CBlock& block, CBlockIndex* pindexNew, const FlatFilePos& pos)
{
    AssertLockHeld(cs_main);
    pindexNew->nTx = block.vtx.size();
    pindexNew->nChainTx = 0;
    pindexNew->nFile = pos.nFile;
    pindexNew->nDataPos = pos.nPos;
    pindexNew->nUndoPos = 0;
    pindexNew->nStatus |= BLOCK_HAVE_DATA;
    if (DeploymentActiveAt(*pindexNew, m_params.GetConsensus(), Consensus::DEPLOYMENT_SEGWIT)) {
        pindexNew->nStatus |= BLOCK_OPT_WITNESS;
    }
    pindexNew->RaiseValidity(BLOCK_VALID_TRANSACTIONS);
    if (g_con_pos && PosFinalityActiveAt(pindexNew->nHeight) && m_chainman.m_pos_stores)
        PosInvalidateForkBlock(*m_chainman.m_pos_stores,pindexNew->GetBlockHash());
    m_blockman.m_dirty_blockindex.insert(pindexNew);

    if (pindexNew->pprev == nullptr || pindexNew->pprev->HaveTxsDownloaded()) {
        // If pindexNew is the genesis block or all parents are BLOCK_VALID_TRANSACTIONS.
        // SEQUENTIA (#450): each block linked below becomes connectable, and one
        // that sorts below the tip is left out of setBlockIndexCandidates, and
        // must be put in once the tip is lower.
        ++m_candidate_eligibility_epoch;
        std::deque<CBlockIndex*> queue;
        queue.push_back(pindexNew);

        // Recursively process any descendant blocks that now may be eligible to be connected.
        while (!queue.empty()) {
            CBlockIndex *pindex = queue.front();
            queue.pop_front();
            pindex->nChainTx = (pindex->pprev ? pindex->pprev->nChainTx : 0) + pindex->nTx;
            pindex->nSequenceId = nBlockSequenceId++;
            if (m_chain.Tip() == nullptr || (g_con_pos && PosFinalityActiveAt(pindex->nHeight)) ||
                !setBlockIndexCandidates.value_comp()(pindex, m_chain.Tip())) {
                setBlockIndexCandidates.insert(pindex);
            }
            if (g_con_pos && PosFinalityActiveAt(pindex->nHeight)) {
                // Also a child of the tip: another one can connect instead.
                // AcceptBlock has checked that the archives and the certificate
                // agree on whether it is an escape block.
                PosArchives archives;
                if (fImporting || fReindex) m_rivals_loaded = false;
                else AddRival(*pindex,PosEscapeForm(*pindex) || (pindex == pindexNew && PosReadArchives(block,archives) && archives.escape));
            }
            std::pair<std::multimap<CBlockIndex*, CBlockIndex*>::iterator, std::multimap<CBlockIndex*, CBlockIndex*>::iterator> range = m_blockman.m_blocks_unlinked.equal_range(pindex);
            while (range.first != range.second) {
                std::multimap<CBlockIndex*, CBlockIndex*>::iterator it = range.first;
                queue.push_back(it->second);
                range.first++;
                m_blockman.m_blocks_unlinked.erase(it);
            }
        }
    } else {
        if (pindexNew->pprev && pindexNew->pprev->IsValid(BLOCK_VALID_TREE)) {
            m_blockman.m_blocks_unlinked.insert(std::make_pair(pindexNew->pprev, pindexNew));
        }
    }
}

static bool CheckBlockHeader(const CBlockHeader& block, BlockValidationState& state, const Consensus::Params& consensusParams, bool fCheckPOW = true)
{
    // SEQUENTIA: a round-bound certificate's leader signature with a second
    // encoding (high S, lax DER) is refused here with its own reason, before
    // CheckProof refuses it too, so such a header never enters the index.
    if (fCheckPOW && block.GetHash() != consensusParams.hashGenesisBlock && PosRoundLeaderSigRefused(block, consensusParams)) {
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, "bad-posround-leader-sig-noncanonical",
                             "a round-bound certificate whose leader signature is not strict DER with a low S");
    }
    // Check proof of work matches claimed amount
    if (fCheckPOW && block.GetHash() != consensusParams.hashGenesisBlock
            && !CheckProof(block, consensusParams)) {
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, g_signed_blocks ? "block-proof-invalid" : "high-hash", "proof of work failed");
    }
    return true;
}

bool CheckBlock(const CBlock& block, BlockValidationState& state, const Consensus::Params& consensusParams, bool fCheckPOW, bool fCheckMerkleRoot)
{
    // These are checks that are independent of context.

    if (block.fChecked)
        return true;

    // Check that the header is valid (particularly PoW).  This is mostly
    // redundant with the call in AcceptBlockHeader.
    if (!CheckBlockHeader(block, state, consensusParams, fCheckPOW))
        return false;

    // Signet only: check block solution
    if (consensusParams.signet_blocks && fCheckPOW && !CheckSignetBlockSolution(block, consensusParams)) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-signet-blksig", "signet block signature validation failure");
    }

    // Check the merkle root.
    if (fCheckMerkleRoot) {
        bool mutated;
        uint256 hashMerkleRoot2 = BlockMerkleRoot(block, &mutated);
        if (block.hashMerkleRoot != hashMerkleRoot2)
            return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-txnmrklroot", "hashMerkleRoot mismatch");

        // Check for merkle tree malleability (CVE-2012-2459): repeating sequences
        // of transactions in a block without affecting the merkle root of a block,
        // while still invalidating it.
        if (mutated)
            return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-txns-duplicate", "duplicate transaction");
    }

    // All potential-corruption validation must be done before we do any
    // transaction validation, as otherwise we may mark the header as invalid
    // because we receive the wrong transactions for it.
    // Note that witness malleability is checked in ContextualCheckBlock, so no
    // checks that use witness data may be performed here.

    // Size limits
    const uint32_t max_block_weight = consensusParams.nMaxBlockWeight ? consensusParams.nMaxBlockWeight : MAX_BLOCK_WEIGHT;
    if (block.vtx.empty() || block.vtx.size() * WITNESS_SCALE_FACTOR > max_block_weight || ::GetSerializeSize(block, PROTOCOL_VERSION | SERIALIZE_TRANSACTION_NO_WITNESS) * WITNESS_SCALE_FACTOR > max_block_weight)
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-blk-length", "size limits failed");

    // First transaction must be coinbase, the rest must not be
    if (block.vtx.empty() || !block.vtx[0]->IsCoinBase())
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cb-missing", "first tx is not coinbase");
    for (unsigned int i = 1; i < block.vtx.size(); i++)
        if (block.vtx[i]->IsCoinBase())
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cb-multiple", "more than one coinbase");

    // Check transactions
    // Must check for duplicate inputs (see CVE-2018-17144)
    for (const auto& tx : block.vtx) {
        TxValidationState tx_state;
        if (!CheckTransaction(*tx, tx_state)) {
            // CheckBlock() does context-free validation checks. The only
            // possible failures are consensus failures.
            assert(tx_state.GetResult() == TxValidationResult::TX_CONSENSUS);
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, tx_state.GetRejectReason(),
                                 strprintf("Transaction check failed (tx hash %s) %s", tx->GetHash().ToString(), tx_state.GetDebugMessage()));
        }
    }
    unsigned int nSigOps = 0;
    for (const auto& tx : block.vtx)
    {
        nSigOps += GetLegacySigOpCount(*tx);
    }
    if (nSigOps * WITNESS_SCALE_FACTOR > MAX_BLOCK_SIGOPS_COST)
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-blk-sigops", "out-of-bounds SigOpCount");

    if (fCheckPOW && fCheckMerkleRoot)
        block.fChecked = true;

    return true;
}

void UpdateUncommittedBlockStructures(CBlock& block, const CBlockIndex* pindexPrev, const Consensus::Params& consensusParams)
{
    int commitpos = GetWitnessCommitmentIndex(block);
    static const std::vector<unsigned char> nonce(32, 0x00);
    if (commitpos != NO_WITNESS_COMMITMENT && DeploymentActiveAfter(pindexPrev, consensusParams, Consensus::DEPLOYMENT_SEGWIT) && !block.vtx[0]->HasWitness()) {
        CMutableTransaction tx(*block.vtx[0]);
        tx.witness.vtxinwit.resize(1);
        tx.witness.vtxinwit[0].scriptWitness.stack.resize(1);
        tx.witness.vtxinwit[0].scriptWitness.stack[0] = nonce;
        block.vtx[0] = MakeTransactionRef(std::move(tx));
    }
}

std::vector<unsigned char> GenerateCoinbaseCommitment(CBlock& block, const CBlockIndex* pindexPrev, const Consensus::Params& consensusParams)
{
    std::vector<unsigned char> commitment;
    int commitpos = GetWitnessCommitmentIndex(block);
    std::vector<unsigned char> ret(32, 0x00);
    if (commitpos == NO_WITNESS_COMMITMENT) {
        // ELEMENTS: Shim in blank coinbase output for witness output hash
        // Previous iterations of CA could have allowed witness data
        // in coinbase transactions, and this witness data must be committed
        // to here.
        //
        // Is No-op in Bitcoin
        CMutableTransaction tx0(*block.vtx[0]);
        tx0.vout.push_back(CTxOut());
        block.vtx[0] = MakeTransactionRef(std::move(tx0));
        // END
        uint256 witnessroot = BlockWitnessMerkleRoot(block, nullptr);
        CHash256().Write(witnessroot).Write(ret).Finalize(witnessroot);
        CTxOut out;
        out.nValue = 0;
        out.nAsset = policyAsset;
        out.scriptPubKey.resize(MINIMUM_WITNESS_COMMITMENT);
        out.scriptPubKey[0] = OP_RETURN;
        out.scriptPubKey[1] = 0x24;
        out.scriptPubKey[2] = 0xaa;
        out.scriptPubKey[3] = 0x21;
        out.scriptPubKey[4] = 0xa9;
        out.scriptPubKey[5] = 0xed;
        memcpy(&out.scriptPubKey[6], witnessroot.begin(), 32);
        commitment = std::vector<unsigned char>(out.scriptPubKey.begin(), out.scriptPubKey.end());
        CMutableTransaction tx(*block.vtx[0]);
        // Elements: replace shimmed output with real coinbase rather than push
        tx.vout.back() = out;
        // END
        block.vtx[0] = MakeTransactionRef(std::move(tx));
    }
    UpdateUncommittedBlockStructures(block, pindexPrev, consensusParams);
    return commitment;
}

// ELEMENTS


static bool ContextualCheckDynaFedHeader(const CBlockHeader& block, BlockValidationState& state, const CChainParams& params, const CBlockIndex* pindexPrev)
{
    // When not active, it's a NOP
    if (!DeploymentActiveAfter(pindexPrev, params.GetConsensus(), Consensus::DEPLOYMENT_DYNA_FED)) {
        return true;
    }

    const DynaFedParams& dynafed_params = block.m_dynafed_params;

    // Dynamic blocks must at least publish current signblockscript in full
    if (dynafed_params.m_current.IsNull()) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "invalid-dyna-fed", "dynamic block headers must have non-empty current signblockscript field");
    }

    // Make sure extension bits aren't active, reserved for future HF
    uint32_t reserved_mask = (1<<23) | (1<<24) | (1<<25) | (1<<26);
    if ((block.nVersion & reserved_mask) != 0) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "invalid-dyna-fed", "dynamic block header has unknown HF extension bits set");
    }

    const DynaFedParamEntry expected_current_params = ComputeNextBlockCurrentParameters(pindexPrev, params.GetConsensus());

    if (expected_current_params != dynafed_params.m_current) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "invalid-dyna-fed", "dynamic block header's current parameters do not match expected");
    }

    // Lastly, enforce rules on proposals if they make changes.
    if (!dynafed_params.m_proposed.IsNull()) {
        // Compare the new proposed parameters with the current full parameters.
        const DynaFedParamEntry current = ComputeNextBlockFullCurrentParameters(pindexPrev, params.GetConsensus());
        const DynaFedParamEntry& proposed = dynafed_params.m_proposed;

        if (proposed.m_signblockscript != current.m_signblockscript) {
            // signblockscript proposals *must* be segwit versions
            int block_version = 0;
            std::vector<unsigned char> block_program;
            if (!proposed.m_signblockscript.IsWitnessProgram(block_version, block_program)) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "invalid-dyna-fed", "proposed signblockscript must be native segwit scriptPubkey");
            }
        }

        if (proposed.m_fedpeg_program != current.m_fedpeg_program || proposed.m_fedpegscript != current.m_fedpegscript) {
            int fedpeg_version = 0;
            std::vector<unsigned char> fedpeg_program;
            if (!proposed.m_fedpeg_program.IsWitnessProgram(fedpeg_version, fedpeg_program)) {
                return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "invalid-dyna-fed", "proposed fedpeg program must be native segwit scriptPubkey");
            }

            // for v0, fedpegscript's scriptPubKey must match. v1+ is unencumbered.
            if (fedpeg_version == 0) {
                uint256 fedpeg_program;
                CSHA256().Write(proposed.m_fedpegscript.data(), proposed.m_fedpegscript.size()).Finalize(fedpeg_program.begin());
                CScript computed_program = CScript() << OP_0 << ToByteVector(fedpeg_program);
                if (computed_program != proposed.m_fedpeg_program) {
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "invalid-dyna-fed", "proposed v0 segwit fedpegscript must match proposed fedpeg witness program");
                }

                // fedpegscript proposals *must not* start with OP_DEPTH
                // This forbids the first Liquid watchman script which is a hack.
                // Use miniscript, which doesn't even have OP_DEPTH.
                // We don't encumber future segwit versions as opcodes may change.
                if (!proposed.m_fedpegscript.empty() && proposed.m_fedpegscript.front() == OP_DEPTH) {
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "invalid-dyna-fed", "Proposed fedpegscript starts with OP_DEPTH, which is illegal");
                }
            }
        }

        if (proposed.m_extension_space != current.m_extension_space) {
            // When enforcing PAK, extension_space must give non-empty PAK list when
            // the vector itself is non-empty. Otherwise this means there were "junk"
            // entries
            if (params.GetEnforcePak()) {
                if (!proposed.m_extension_space.empty() &&
                        CreatePAKListFromExtensionSpace(proposed.m_extension_space).IsReject()) {
                    return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "invalid-dyna-fed", "Extension space is not list of valid PAK entries");
                }
            }
        }
    }
    return true;
}


//! SEQUENTIA rule R3: a header's anchor must be on the parent chain's best
//! chain, as the parent chain daemon (-validateanchor) answers it. The one part
//! of the header checks that asks the daemon, so the one a caller may run last
//! (AcceptBlockHeader runs it after the block's PoS certificate from the
//! finality height): a header nobody has certified never costs a round trip to
//! the daemon under cs_main.
static bool CheckHeaderAnchorOnParentChain(const CBlockHeader& block, BlockValidationState& state,
                                           const CBlockIndex* pindexPrev, const Consensus::Params& consensusParams)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    AssertLockHeld(::cs_main);
    if (!g_con_bitcoin_anchor) return true;
    const int nHeight = pindexPrev->nHeight + 1;
    // R3: the anchor must be on the parent chain's best chain (requires a
    // parent chain daemon connection; skipped with -validateanchor=0).
    // The check is skipped when the anchor is unchanged from the parent
    // block's already-validated anchor.
    //
    // NOT_FOUND, STALE and NO_CONNECTION depend on our local parent chain
    // daemon's view, which can transiently differ between honest nodes
    // (daemon lagging the network, or mid-reorganization). They are
    // therefore rejected with BLOCK_RECENT_CONSENSUS_CHANGE: the header is
    // neither cached as invalid nor does the relaying peer get punished,
    // and the block can be accepted on a later re-announcement once the
    // local view catches up. Only HEIGHT_MISMATCH is a permanent
    // structural violation (a block hash's height never changes).
    //
    // From pos_hardening_height the skip needs the HEIGHT unchanged too.
    // Keyed on the hash alone it let a block repeat its parent's anchor hash
    // under any larger height: R2 only asks heights not to decrease, R3
    // never looked, and the claimed height drives the unbonding clock, the
    // escaping-stall gap and checkpoint burial (an unbonding claimable a
    // block after it started). A repeated hash at a new height now reaches
    // the parent chain, which answers HEIGHT_MISMATCH.
    const bool anchor_unchanged = block.m_anchor_hash == pindexPrev->m_anchor_hash &&
        (!consensusParams.PosHardeningActiveAt(nHeight) || block.m_anchor_height == pindexPrev->m_anchor_height);
    if (g_validate_anchor && !anchor_unchanged) {
        switch (CheckMainchainAnchor(block.m_anchor_height, block.m_anchor_hash)) {
        case AnchorCheckResult::OK:
            break;
        case AnchorCheckResult::NOT_FOUND:
            LogPrintf("WARNING: %s: anchor %s not (yet) known to the parent chain daemon; rejecting block for now\n",
                      __func__, block.m_anchor_hash.ToString());
            NoteAnchorDeferredBlock(block.m_anchor_height);
            return state.Invalid(BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE, "anchor-unknown");
        case AnchorCheckResult::STALE:
            LogPrintf("WARNING: %s: anchor %s is not on the parent chain's best chain; rejecting block for now\n",
                      __func__, block.m_anchor_hash.ToString());
            NoteAnchorDeferredBlock(block.m_anchor_height);
            return state.Invalid(BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE, "anchor-stale");
        case AnchorCheckResult::HEIGHT_MISMATCH:
            LogPrintf("ERROR: %s: anchor %s is not at claimed parent chain height %d\n", __func__,
                      block.m_anchor_hash.ToString(), block.m_anchor_height);
            return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, "bad-anchor-height-mismatch");
        case AnchorCheckResult::NO_CONNECTION: {
            // The same verdict for a daemon that answered but has not
            // reached the anchor yet, one still in its initial download,
            // and one that did not answer: say which, since only the last
            // is something for the operator to fix.
            const MainchainSyncSnapshot sync = GetMainchainSyncSnapshot();
            if (sync.reachable && sync.initial_download) {
                LogPrintf("WARNING: %s: cannot validate anchor %s yet: the parent chain daemon is still in its initial block download (anchor at height %u); the block is asked for again once it has synced\n",
                          __func__, block.m_anchor_hash.ToString(), block.m_anchor_height);
            } else if (sync.reachable && sync.blocks >= 0 && sync.blocks < (int64_t)block.m_anchor_height) {
                LogPrintf("WARNING: %s: cannot validate anchor %s yet: the parent chain daemon is behind (at height %d, anchor at %u); the block is asked for again once it catches up\n",
                          __func__, block.m_anchor_hash.ToString(), sync.blocks, block.m_anchor_height);
            } else {
                LogPrintf("WARNING: %s: cannot validate anchor %s: parent chain daemon unreachable; the block is asked for again once it answers\n", __func__,
                          block.m_anchor_hash.ToString());
            }
            NoteAnchorDeferredBlock(block.m_anchor_height);
            return state.Invalid(BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE, "anchor-unverifiable");
        }
        }
    }
    return true;
}

 /*  By "context", we mean only the previous block headers, but not the UTXO
 *  set; UTXO-related validity checks are done in ConnectBlock().
 *  NOTE: This function is not currently invoked by ConnectBlock(), so we
 *  should consider upgrade issues if we change which consensus rules are
 *  enforced in this function (eg by adding a new consensus rule). See comment
 *  in ConnectBlock().
 *  Note that -reindex-chainstate skips the validation that happens here!
 */
static bool ContextualCheckBlockHeader(const CBlockHeader& block, BlockValidationState& state, BlockManager& blockman, const CChainParams& params, const CBlockIndex* pindexPrev, int64_t nAdjustedTime, bool ask_parent_daemon = true) EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    AssertLockHeld(::cs_main);
    assert(pindexPrev != nullptr);
    const int nHeight = pindexPrev->nHeight + 1;

    // Check proof of work target or non-dynamic signblockscript if necessary
    const Consensus::Params& consensusParams = params.GetConsensus();
    if (!DeploymentActiveAfter(pindexPrev, consensusParams, Consensus::DEPLOYMENT_DYNA_FED) && !CheckChallenge(block, *pindexPrev, consensusParams))
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, "bad-diffbits", "incorrect proof of work");

    // SEQUENTIA PoS: reject forks at or below the checkpoint-finalized block
    // (a Sequentia block committed into the parent chain and buried
    // -poscheckpointdepth deep; see doc/sequentia/04-proof-of-stake.md §11).
    // This is the long-range-attack defense: history below the finality point
    // cannot be replaced, even by validly-signed competing branches.
    if (g_con_pos) {
        if (RefusedByBitcoinCheckpoint(blockman, block.GetHash(), *pindexPrev, state)) return false;

        // Operator-configured static checkpoints: a fresh-sync long-range
        // backstop known before any block is downloaded. A block at a
        // configured height must carry the configured hash, and any block whose
        // branch already spans a configured height must agree with it. See
        // doc/sequentia/04-proof-of-stake.md §11.
        const std::map<int, uint256> config_cps = GetConfiguredPosCheckpoints();
        if (!config_cps.empty()) {
            auto exact = config_cps.find(nHeight);
            if (exact != config_cps.end() && block.GetHash() != exact->second) {
                LogPrintf("ERROR: %s: block at height %d does not match the configured checkpoint %s\n", __func__, nHeight, exact->second.ToString());
                return state.Invalid(BlockValidationResult::BLOCK_CHECKPOINT, "bad-pos-checkpoint");
            }
            // Highest configured checkpoint at or below this block's parent.
            auto hi = config_cps.upper_bound(nHeight - 1);
            if (hi != config_cps.begin()) {
                --hi;
                const CBlockIndex* anc = pindexPrev->GetAncestor(hi->first);
                if (anc != nullptr && anc->GetBlockHash() != hi->second) {
                    LogPrintf("ERROR: %s: block forks below the configured checkpoint %s (height %d)\n", __func__, hi->second.ToString(), hi->first);
                    return state.Invalid(BlockValidationResult::BLOCK_CHECKPOINT, "bad-fork-prior-to-pos-checkpoint");
                }
            }
        }

        // Immediate finality (whitepaper §3.8, doc 10 §7): a quorum-certified
        // block is final. Reject any block that would fork at or below the
        // highest active-chain finalized block — including a competing
        // same-height block that carries MORE signatures (committee
        // equivocation). The result is the *soft*, non-banning
        // BLOCK_RECENT_CONSENSUS_CHANGE so the one legitimate exception — a
        // Bitcoin reorg of a finalized block's anchor, which the anchor watcher
        // invalidates, lowering the finalized point via UpdateTip — is retried
        // rather than punished. The watcher and manual invalidate/reconsider use
        // their own paths (not this accept-time gate); Bitcoin stays the root.
        //
        // The gate is enforced only where its release valve exists. On a
        // Bitcoin-anchored chain that valve is the anchor watcher, so this node
        // must be running it (-validateanchor): a node that does not watch
        // Bitcoin has no way to lower the finalized point when Bitcoin reorgs a
        // finalized block's anchor, and would reject the canonical recovery
        // chain forever (it forks below the node's frozen tip) — a permanent
        // stall (observed on a validateanchor=0 follower). Such a follower
        // delegates anchor validation to the network and must use plain
        // most-work fork choice, which follows the Bitcoin reorg transitively.
        // "Finality modulo Bitcoin" requires watching Bitcoin; without the
        // watcher there is no sound finality floor to impose. A non-anchored PoS
        // chain has no Bitcoin to be modulo of, so the gate is absolute there.
        // See doc/sequentia/04-proof-of-stake.md §6.
        const bool anchor_can_release_finality = (!g_con_bitcoin_anchor || g_validate_anchor);
        // With finality reconciliation on (-posreconcile, anchor.h), the gate
        // moves to ACTIVATION time (FindMostWorkChain): rival headers are
        // accepted into the index — otherwise their quorum certificates could
        // never be examined and a finality partition (two rival certified
        // branches with valid anchors, incident 2026-07-17) would pin this
        // node forever — but remain inactivatable until the reconciliation
        // monitor releases the finalized point for them. With reconciliation
        // off the historical accept-time rejection stands.
        if (anchor_can_release_finality && !g_pos_reconcile && g_pos_immediate_final_height >= 0) {
            // SEQUENTIA anchoring supremacy (paper §5 Anchoring theorem, §6 immediate
            // finality "unless a change in the status of the Bitcoin blockchain enforces a
            // chain reorganisation", §11 "the Anchoring theorem has priority over
            // checkpoints"): immediate finality is finality MODULO BITCOIN. If the
            // finalized block has itself been invalidated because its Bitcoin anchor was
            // orphaned by a parent-chain reorg (the anchor watcher sets BLOCK_FAILED via
            // InvalidateBlock), finality no longer protects it — Bitcoin wins. A stale
            // finalized point must never pin the chain to an orphaned block, or the node
            // deadlocks forever rejecting the anchor-canonical recovery chain (observed
            // live: a testnet4 reorg froze the explorer/gateway and a committee minority at
            // the orphaned finalized height while the rest of the committee reorged with
            // Bitcoin). Release the gate when the finalized block is gone/failed; UpdateTip
            // recomputes a fresh finalized point from the recovered active chain.
            const CBlockIndex* pf = blockman.LookupBlockIndex(g_pos_immediate_final_hash);
            const bool final_anchor_orphaned = (pf == nullptr) || (pf->nStatus & BLOCK_FAILED_MASK);
            if (!final_anchor_orphaned) {
                const CBlockIndex* anc_final = pindexPrev->GetAncestor(g_pos_immediate_final_height);
                if (nHeight <= g_pos_immediate_final_height ||
                    anc_final == nullptr || anc_final->GetBlockHash() != g_pos_immediate_final_hash) {
                    LogPrintf("ERROR: %s: rejecting block (height %d) that forks at/below the immediately-finalized block %s (height %d)\n",
                              __func__, nHeight, g_pos_immediate_final_hash.ToString(), g_pos_immediate_final_height);
                    // Repeated rejections here while the tip stands still mark
                    // a contested parent-chain fork; the GUI/RPC surface it as
                    // "waiting for Bitcoin" (incident 2026-07-11 §8.3).
                    NotePosFinalForkRejection();
                    return state.Invalid(BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE, "bad-fork-prior-to-pos-final");
                }
            }
        }
    }

    // Check against checkpoints
    if (fCheckpointsEnabled) {
        // Don't accept any forks from the main chain prior to last checkpoint.
        // GetLastCheckpoint finds the last checkpoint in MapCheckpoints that's in our
        // BlockIndex().
        CBlockIndex* pcheckpoint = blockman.GetLastCheckpoint(params.Checkpoints());
        if (pcheckpoint && nHeight < pcheckpoint->nHeight) {
            LogPrintf("ERROR: %s: forked chain older than last checkpoint (height %d)\n", __func__, nHeight);
            return state.Invalid(BlockValidationResult::BLOCK_CHECKPOINT, "bad-fork-prior-to-checkpoint");
        }
    }

    // Check timestamp against prev
    if (block.GetBlockTime() <= pindexPrev->GetMedianTimePast())
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, "time-too-old", "block's timestamp is too early");

    // SEQUENTIA: the chain's cadence, as a consensus rule rather than a habit
    // of the producer software. See Consensus::Params::pos_block_spacing for
    // why it exists; the short version is that PosProducer::Step's cadence
    // floor is producer-side and unverified, so a modified producer ignores it
    // and every node accepts the result.
    //
    // Note what this compares: two timestamps WRITTEN IN BLOCKS. The validating
    // node's own clock is deliberately absent, so the verdict is identical on
    // every node regardless of when either block arrived, or of how far any
    // local clock has drifted. A rule that consulted the local clock could not
    // be a consensus rule at all. The only clock-dependent timestamp rule is
    // time-too-new below, which is inherited, and which stays soft (a node
    // retries once its clock catches up) precisely because it is clock-dependent.
    //
    // MedianTimePast above is not a substitute: the median of eleven blocks
    // lags by ~5 of them, so on its own it permits several blocks per second.
    // This binds against the parent directly, which is also the basis the slot
    // gate uses, so the two compose as a plain maximum.
    if (consensusParams.PosBlockSpacingActiveAt(nHeight) &&
        block.GetBlockTime() < pindexPrev->nTime + consensusParams.pos_block_spacing) {
        LogPrintf("ERROR: %s: bad-pos-spacing: block at height %d is stamped %d s after its parent, minimum is %d s\n",
                  __func__, nHeight, (int64_t)block.GetBlockTime() - (int64_t)pindexPrev->nTime,
                  consensusParams.pos_block_spacing);
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, "bad-pos-spacing",
                             "block is closer to its parent than the minimum block spacing");
    }

    // Check height in header against prev
    if (g_con_blockheightinheader && (uint32_t)nHeight != block.block_height) {
        LogPrintf("ERROR: %s: block height in header is incorrect (got %d, expected %d)\n", __func__, block.block_height, nHeight);
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, "bad-header-height");
    }

    // SEQUENTIA: check the parent-chain (Bitcoin) anchor
    if (g_con_bitcoin_anchor) {
        // R1: every non-genesis block must carry an anchor.
        if (block.m_anchor_hash.IsNull()) {
            LogPrintf("ERROR: %s: block at height %d carries no parent chain anchor\n", __func__, nHeight);
            return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, "bad-anchor-missing");
        }
        // R2: anchor heights must be monotonically non-decreasing along the
        // chain, and a block anchored at the same height as its parent must
        // reference the same parent chain block.
        if (block.m_anchor_height < pindexPrev->m_anchor_height) {
            LogPrintf("ERROR: %s: anchor height decreased (got %d, prev %d)\n", __func__,
                      block.m_anchor_height, pindexPrev->m_anchor_height);
            return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, "bad-anchor-not-monotonic");
        }
        if (block.m_anchor_height == pindexPrev->m_anchor_height &&
            !pindexPrev->m_anchor_hash.IsNull() &&
            block.m_anchor_hash != pindexPrev->m_anchor_hash) {
            LogPrintf("ERROR: %s: anchor hash changed at unchanged anchor height %d\n", __func__, block.m_anchor_height);
            return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, "bad-anchor-conflict");
        }
        // ...and, from pos_hardening_height, the converse: a parent-chain block
        // has one height, so the parent's anchor hash at another height is a
        // false claim, whatever any daemon says (see R3 below for why it
        // mattered).
        if (consensusParams.PosHardeningActiveAt(nHeight) &&
            !pindexPrev->m_anchor_hash.IsNull() &&
            block.m_anchor_hash == pindexPrev->m_anchor_hash &&
            block.m_anchor_height != pindexPrev->m_anchor_height) {
            LogPrintf("ERROR: %s: anchor height changed at unchanged anchor hash %s\n", __func__, block.m_anchor_hash.ToString());
            return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, "bad-anchor-height-conflict");
        }
        // R3 (CheckHeaderAnchorOnParentChain), unless the caller asks the
        // parent chain daemon itself once its own checks have passed.
        if (ask_parent_daemon && !CheckHeaderAnchorOnParentChain(block, state, pindexPrev, consensusParams)) {
            return false;
        }
    }

    // Check timestamp
    if (block.GetBlockTime() > nAdjustedTime + MAX_FUTURE_BLOCK_TIME)
        return state.Invalid(BlockValidationResult::BLOCK_TIME_FUTURE, "time-too-new", "block timestamp too far in the future");

    // Reject blocks with outdated version
    if ((block.nVersion < 2 && DeploymentActiveAfter(pindexPrev, consensusParams, Consensus::DEPLOYMENT_HEIGHTINCB)) ||
        (block.nVersion < 3 && DeploymentActiveAfter(pindexPrev, consensusParams, Consensus::DEPLOYMENT_DERSIG)) ||
        (block.nVersion < 4 && DeploymentActiveAfter(pindexPrev, consensusParams, Consensus::DEPLOYMENT_CLTV))) {
            return state.Invalid(BlockValidationResult::BLOCK_INVALID_HEADER, strprintf("bad-version(0x%08x)", block.nVersion),
                                 strprintf("rejected nVersion=0x%08x block", block.nVersion));
    }

    if (!ContextualCheckDynaFedHeader(block, state, params, pindexPrev)) {
        return false;
    }

    return true;
}

/** NOTE: This function is not currently invoked by ConnectBlock(), so we
 *  should consider upgrade issues if we change which consensus rules are
 *  enforced in this function (eg by adding a new consensus rule). See comment
 *  in ConnectBlock().
 *  Note that -reindex-chainstate skips the validation that happens here!
 */
static bool ContextualCheckBlock(const CBlock& block, BlockValidationState& state, const Consensus::Params& consensusParams, const CBlockIndex* pindexPrev)
{
    const int nHeight = pindexPrev == nullptr ? 0 : pindexPrev->nHeight + 1;

    // SEQUENTIA PoS: leader election, VRF sortition eligibility, and committee
    // membership are enforced in ConnectBlock (CheckPosStakeRules), not here:
    // this function runs at block-acceptance time, when the stake registry
    // (which mirrors the *active tip's* UTXO set) need not match this block's
    // parent state.

    // Enforce BIP113 (Median Time Past).
    int nLockTimeFlags = 0;
    if (DeploymentActiveAfter(pindexPrev, consensusParams, Consensus::DEPLOYMENT_CSV)) {
        assert(pindexPrev != nullptr);
        nLockTimeFlags |= LOCKTIME_MEDIAN_TIME_PAST;
    }

    int64_t nLockTimeCutoff = (nLockTimeFlags & LOCKTIME_MEDIAN_TIME_PAST)
                              ? pindexPrev->GetMedianTimePast()
                              : block.GetBlockTime();

    // Check that all transactions are finalized
    for (const auto& tx : block.vtx) {
        if (!IsFinalTx(*tx, nHeight, nLockTimeCutoff)) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-txns-nonfinal", "non-final transaction");
        }
    }

    // Enforce rule that the coinbase starts with serialized block height
    if (DeploymentActiveAfter(pindexPrev, consensusParams, Consensus::DEPLOYMENT_HEIGHTINCB))
    {
        CScript expect = CScript() << nHeight;
        if (block.vtx[0]->vin[0].scriptSig.size() < expect.size() ||
            !std::equal(expect.begin(), expect.end(), block.vtx[0]->vin[0].scriptSig.begin())) {
            return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-cb-height", "block height mismatch in coinbase");
        }
    }

    // Coinbase transaction can not have input witness data which is not covered
    // (or committed to) by the witness or regular merkle tree
    for (const auto& inwit : block.vtx[0]->witness.vtxinwit) {
        if (!inwit.vchIssuanceAmountRangeproof.empty() ||
                !inwit.vchInflationKeysRangeproof.empty() ||
                !inwit.m_pegin_witness.IsNull()) {
            return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-cb-witness", "Coinbase has invalid input witness data.");
        }
    }

    // Validation for witness commitments.
    // * We compute the witness hash (which is the hash including witnesses) of all the block's transactions, except the
    //   coinbase (where 0x0000....0000 is used instead).
    // * The coinbase scriptWitness is a stack of a single 32-byte vector, containing a witness reserved value (unconstrained).
    // * We build a merkle tree with all those witness hashes as leaves (similar to the hashMerkleRoot in the block header).
    // * There must be at least one output whose scriptPubKey is a single 36-byte push, the first 4 bytes of which are
    //   {0xaa, 0x21, 0xa9, 0xed}, and the following 32 bytes are SHA256^2(witness root, witness reserved value). In case there are
    //   multiple, the last one is used.
    bool fHaveWitness = false;
    if (DeploymentActiveAfter(pindexPrev, consensusParams, Consensus::DEPLOYMENT_SEGWIT)) {
        int commitpos = GetWitnessCommitmentIndex(block);
        if (commitpos != NO_WITNESS_COMMITMENT) {
            bool malleated = false;
            uint256 hashWitness = BlockWitnessMerkleRoot(block, &malleated);
            // The malleation check is ignored; as the transaction tree itself
            // already does not permit it, it is impossible to trigger in the
            // witness tree.
            if ((block.vtx[0]->witness.vtxinwit.empty()) ||
                (block.vtx[0]->witness.vtxinwit[0].scriptWitness.stack.size() != 1) ||
                (block.vtx[0]->witness.vtxinwit[0].scriptWitness.stack[0].size() != 32)) {
                return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-witness-nonce-size", strprintf("%s : invalid witness reserved value size", __func__));
            }
            CHash256().Write(hashWitness).Write(block.vtx[0]->witness.vtxinwit[0].scriptWitness.stack[0]).Finalize(hashWitness);
            uint256 committedWitness(std::vector<unsigned char>(&block.vtx[0]->vout[commitpos].scriptPubKey[6], &block.vtx[0]->vout[commitpos].scriptPubKey[6+32]));
            if (memcmp(hashWitness.begin(), &block.vtx[0]->vout[commitpos].scriptPubKey[6], 32)) {
                return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-witness-merkle-match", strprintf("%s : witness merkle commitment mismatch", __func__));
            }
            fHaveWitness = true;
        }
    }

    // No witness data is allowed in blocks that don't commit to witness data, as this would otherwise leave room for spam
    if (!fHaveWitness) {
      for (const auto& tx : block.vtx) {
            if (tx->HasWitness()) {
                return state.Invalid(BlockValidationResult::BLOCK_MUTATED, "unexpected-witness", strprintf("%s : unexpected witness data found", __func__));
            }
        }
    }

    // After the coinbase witness reserved value and commitment are verified,
    // we can check if the block weight passes (before we've checked the
    // coinbase witness, it would be possible for the weight to be too
    // large by filling up the coinbase witness, which doesn't change
    // the block hash, so we couldn't mark the block as permanently
    // failed).
    if (GetBlockWeight(block) > (consensusParams.nMaxBlockWeight ? consensusParams.nMaxBlockWeight : MAX_BLOCK_WEIGHT)) {
        return state.Invalid(BlockValidationResult::BLOCK_CONSENSUS, "bad-blk-weight", strprintf("%s : weight limit failed", __func__));
    }

    return true;
}

// Anchor invalidation follows OUR parent-chain daemon and OUR watcher's poll
// phase. An honest peer whose watcher has not ticked yet keeps building on the
// orphaned tip for up to -anchorpollinterval, and relays what it builds. The
// block stays invalid for us either way; the question is only what the header
// says about the peer. Scoring it as BLOCK_INVALID_PREV (100) dropped the
// connection right when the network has to re-converge: a producer that loses
// its only peer never proposes again. AcceptBlockHeader therefore reports such
// headers as BLOCK_RECENT_CONSENSUS_CHANGE, the verdict an anchor-stale header
// already gets in ContextualCheckBlockHeader: rejected, not stored, not punished.
//
// Provenance is read from the bottom of the failed run, the block the watcher
// called InvalidateBlock on. Only that block carries BLOCK_FAILED_ANCHOR; the
// blocks disconnected above it carry plain failure bits with no provenance of
// their own.
bool ChainstateManager::IsAnchorOrphaned(const CBlockIndex* pindex) const
{
    AssertLockHeld(cs_main);
    if (m_anchor_invalidating != nullptr &&
        pindex->GetAncestor(m_anchor_invalidating->nHeight) == m_anchor_invalidating) {
        return true;
    }
    const CBlockIndex* root = pindex;
    while (root->pprev != nullptr && (root->pprev->nStatus & BLOCK_FAILED_MASK)) {
        root = root->pprev;
    }
    return root->nStatus & BLOCK_FAILED_ANCHOR;
}

//! SEQUENTIA: whether the block being accepted on this thread is a full block
//! a peer delivered (PosP2PBlockSenderScope), as opposed to one this node
//! produced, was handed over RPC, or reads back from its own block files.
static bool PosPeerDeliversBlock()
{
    return PosCurrentP2PBlockSender() >= 0;
}

//! SEQUENTIA: admission of a full block a peer delivered at a height with
//! explicit finality, before it gains a block-index entry, a place in the
//! block files or any validation work.
//!
//! A header announcement is admitted only once its certificate has verified
//! against the committee of its parent (PosCheckFinalHeader). A body carries
//! the same header, so it is held to the same check, with the same verdicts
//! and the same consequences for the peer; what a peer may not do with a
//! `headers` message it may not do with a `block` message either.
//!
//! The committee is the one recorded for the parent. For a child of the
//! active tip that nothing has recorded yet, it is read from the stake
//! registry, which is the tip's state: the same committee, from the same
//! source, the block is judged by when it connects.
//!
//! Where neither gives a committee the certificate cannot be judged yet, and
//! PosAdmitPeerBlock lets through only a body this node asked that peer for.
//!
//! Network admission only: nothing here decides whether a block is valid.
static bool PosCheckPeerBody(const CBlockHeader& header, const CBlockIndex& parent, const CBlockIndex* tip,
                             const uint256& genesis, bool requested, bool indexed, BlockValidationState& state)
    EXCLUSIVE_LOCKS_REQUIRED(::cs_main)
{
    AssertLockHeld(::cs_main);
    BlockValidationState check;
    const std::optional<PosRoundCommitteeRecord> committee = PosRoundCommitteeOf(parent.GetBlockHash());
    if (!committee && &parent == tip) {
        PosRoundCommitteeRecord live;
        PosRoundCertForm form{PosRoundCertForm::QUORUM};
        std::string reason;
        if (PosVerifyRoundCertificate(header, &parent, StakeRegistry::GetInstance(), reason, &form, &live) < 0) {
            check.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-pos-finality-cert");
        } else if (form == PosRoundCertForm::ESCAPE) {
            // The escape form also needs the parent chain's time gap, which the
            // header check adds to the signatures verified above.
            (void)PosCheckFinalHeader(header, parent, live, genesis, check);
        }
    } else {
        (void)PosCheckFinalHeader(header, parent, committee, genesis, check);
    }
    return PosAdmitPeerBlock(check, requested, indexed, state);
}

bool ChainstateManager::PosPrecheckPeerBlock(const CBlockHeader& header, bool requested, BlockValidationState& state) const
{
    AssertLockHeld(::cs_main);
    if (!g_con_pos) return true;
    const CBlockIndex* held = m_blockman.LookupBlockIndex(header.GetHash());
    const CBlockIndex* parent = held ? held->pprev : m_blockman.LookupBlockIndex(header.hashPrevBlock);
    if (!parent || !PosFinalityActiveAt(parent->nHeight + 1)) return true;
    if (parent->nStatus & BLOCK_FAILED_MASK) return true;
    if (held && (held->nStatus & (BLOCK_FAILED_MASK | BLOCK_HAVE_DATA))) return true;
    return PosCheckPeerBody(header, *parent, ActiveChain().Tip(), Params().GetConsensus().hashGenesisBlock,
                            requested, /*indexed=*/held != nullptr, state);
}

bool ChainstateManager::AcceptBlockHeader(const CBlockHeader& block, BlockValidationState& state, const CChainParams& chainparams, CBlockIndex** ppindex, bool* duplicate, bool have_body)
{
    AssertLockHeld(cs_main);
    // SEQUENTIA: building on a block only a parent-chain reorg made invalid is
    // not misbehaviour (see IsAnchorOrphaned).
    const auto invalid_prev = [&](const CBlockIndex* prev) {
        if (IsAnchorOrphaned(prev)) {
            return state.Invalid(BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE, "bad-prevblk-anchor-orphaned");
        }
        return state.Invalid(BlockValidationResult::BLOCK_INVALID_PREV, "bad-prevblk");
    };
    // Check for duplicate
    uint256 hash = block.GetHash();
    BlockMap::iterator miSelf{m_blockman.m_block_index.find(hash)};
    if (duplicate) {
        *duplicate = false;
    }
    if (hash != chainparams.GetConsensus().hashGenesisBlock) {
        if (miSelf != m_blockman.m_block_index.end()) {
            // Block header is already known.
            CBlockIndex* pindex = miSelf->second;
            if (duplicate) {
                *duplicate = true;
            }
            if (ppindex)
                *ppindex = pindex;
            if (pindex->nStatus & BLOCK_FAILED_MASK) {
                LogPrint(BCLog::VALIDATION, "%s: block %s is marked invalid\n", __func__, hash.ToString());
                // SEQUENTIA: a peer re-sending a block that only our anchor
                // watcher has dropped so far (see IsAnchorOrphaned).
                if (IsAnchorOrphaned(pindex)) {
                    return state.Invalid(BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE, "duplicate-anchor-orphaned");
                }
                return state.Invalid(BlockValidationResult::BLOCK_CACHED_INVALID, "duplicate");
            }
            return true;
        }

        if (RefusedByCheckpoint(*this, hash, block.hashPrevBlock, state)) return false;

        if (!CheckBlockHeader(block, state, chainparams.GetConsensus())) {
            LogPrint(BCLog::VALIDATION, "%s: Consensus::CheckBlockHeader: %s, %s\n", __func__, hash.ToString(), state.ToString());
            return false;
        }

        // Get prev block index
        CBlockIndex* pindexPrev = nullptr;
        BlockMap::iterator mi{m_blockman.m_block_index.find(block.hashPrevBlock)};
        if (mi == m_blockman.m_block_index.end()) {
            LogPrint(BCLog::VALIDATION, "%s: %s prev block not found\n", __func__, hash.ToString());
            return state.Invalid(BlockValidationResult::BLOCK_MISSING_PREV, "prev-blk-not-found");
        }
        pindexPrev = (*mi).second;
        if (pindexPrev->nStatus & BLOCK_FAILED_MASK) {
            LogPrint(BCLog::VALIDATION, "%s: %s prev block invalid\n", __func__, hash.ToString());
            return invalid_prev(pindexPrev);
        }
        // From the finality height a header carries its committee's
        // certificate, and the certificate is checked BEFORE the parent chain
        // daemon is asked about the anchor (rule R3): that round trip runs
        // under cs_main, and a header nobody certified must not be able to
        // cause it. Every other header check keeps its place. Below the
        // finality height nothing changes.
        const bool certified_height = g_con_pos && PosFinalityActiveAt(pindexPrev->nHeight + 1);
        if (!ContextualCheckBlockHeader(block, state, m_blockman, chainparams, pindexPrev, GetAdjustedTime(),
                                        /*ask_parent_daemon=*/!certified_height)) {
            LogPrint(BCLog::VALIDATION, "%s: Consensus::ContextualCheckBlockHeader: %s, %s\n", __func__, hash.ToString(), state.ToString());
            return false;
        }

        if (certified_height) {
            if (!have_body) {
                if (!PosCheckFinalHeader(block, *pindexPrev, PosRoundCommitteeOf(block.hashPrevBlock),
                                         chainparams.GetConsensus().hashGenesisBlock, state)) return false;
            } else if (PosPeerDeliversBlock()) {
                // A body from a peer announces its header too. No index entry
                // for it before it has passed what an announcement must pass.
                if (!PosCheckPeerBody(block, *pindexPrev, ActiveChain().Tip(),
                                      chainparams.GetConsensus().hashGenesisBlock, PosCurrentP2PBlockWasRequested(),
                                      /*indexed=*/false, state)) {
                    LogPrint(BCLog::VALIDATION, "%s: block %s from a peer not admitted: %s\n", __func__, hash.ToString(), state.ToString());
                    return false;
                }
            }
            if (!CheckHeaderAnchorOnParentChain(block, state, pindexPrev, chainparams.GetConsensus())) {
                LogPrint(BCLog::VALIDATION, "%s: Consensus::ContextualCheckBlockHeader: %s, %s\n", __func__, hash.ToString(), state.ToString());
                return false;
            }
        }

        /* Determine if this block descends from any block which has been found
         * invalid (m_failed_blocks), then mark pindexPrev and any blocks between
         * them as failed. For example:
         *
         *                D3
         *              /
         *      B2 - C2
         *    /         \
         *  A             D2 - E2 - F2
         *    \
         *      B1 - C1 - D1 - E1
         *
         * In the case that we attempted to reorg from E1 to F2, only to find
         * C2 to be invalid, we would mark D2, E2, and F2 as BLOCK_FAILED_CHILD
         * but NOT D3 (it was not in any of our candidate sets at the time).
         *
         * In any case D3 will also be marked as BLOCK_FAILED_CHILD at restart
         * in LoadBlockIndex.
         */
        if (!pindexPrev->IsValid(BLOCK_VALID_SCRIPTS)) {
            // The above does not mean "invalid": it checks if the previous block
            // hasn't been validated up to BLOCK_VALID_SCRIPTS. This is a performance
            // optimization, in the common case of adding a new block to the tip,
            // we don't need to iterate over the failed blocks list.
            for (const CBlockIndex* failedit : m_failed_blocks) {
                if (pindexPrev->GetAncestor(failedit->nHeight) == failedit) {
                    assert(failedit->nStatus & BLOCK_FAILED_VALID);
                    CBlockIndex* invalid_walk = pindexPrev;
                    while (invalid_walk != failedit) {
                        invalid_walk->nStatus |= BLOCK_FAILED_CHILD;
                        m_blockman.m_dirty_blockindex.insert(invalid_walk);
                        invalid_walk = invalid_walk->pprev;
                    }
                    LogPrint(BCLog::VALIDATION, "%s: %s prev block invalid\n", __func__, hash.ToString());
                    return invalid_prev(pindexPrev);
                }
            }
        }
    }
    CBlockIndex* pindex{m_blockman.AddToBlockIndex(block)};
    if (g_con_pos && pindex && PosFinalityActiveAt(pindex->nHeight)) pindex->nStatus |= BLOCK_POS_ARCHIVES;
    if (g_con_pos && pindex) {
        PosCertificateService::GetInstance().NotifyBlockIndexed(pindex->GetBlockHash());
    }

    if (ppindex)
        *ppindex = pindex;

    return true;
}

// Exposed wrapper for AcceptBlockHeader
bool ChainstateManager::ProcessNewBlockHeaders(const std::vector<CBlockHeader>& headers, BlockValidationState& state, const CChainParams& chainparams, const CBlockIndex** ppindex, bool* all_duplicate)
{
    AssertLockNotHeld(cs_main);
    {
        LOCK(cs_main);
        if (all_duplicate) {
            *all_duplicate = true;
        }
        bool duplicate = false;
        for (const CBlockHeader& header : headers) {
            CBlockIndex *pindex = nullptr; // Use a temp pindex instead of ppindex to avoid a const_cast
            bool accepted{AcceptBlockHeader(header, state, chainparams, &pindex, &duplicate)};
            ActiveChainstate().CheckBlockIndex();

            if (all_duplicate) {
                (*all_duplicate) &= duplicate;  // False if any are false
            }
            if (!accepted) {
                return false;
            }
            if (ppindex) {
                *ppindex = pindex;
            }
        }
    }
    if (NotifyHeaderTip(ActiveChainstate())) {
        if (ActiveChainstate().IsInitialBlockDownload() && ppindex && *ppindex) {
            const CBlockIndex& last_accepted{**ppindex};
            const int64_t blocks_left{(GetTime() - last_accepted.GetBlockTime()) / chainparams.GetConsensus().nPowTargetSpacing};
            const double progress{100.0 * last_accepted.nHeight / (last_accepted.nHeight + blocks_left)};
            LogPrintf("Synchronizing blockheaders, height: %d (~%.2f%%)\n", last_accepted.nHeight, progress);
        }
    }
    return true;
}

/** Store block on disk. If dbp is non-nullptr, the file is known to already reside on disk */
bool CChainState::AcceptBlock(const std::shared_ptr<const CBlock>& pblock, BlockValidationState& state, CBlockIndex** ppindex, bool fRequested, const FlatFilePos* dbp, bool* fNewBlock)
{
    const CBlock& block = *pblock;

    if (fNewBlock) *fNewBlock = false;
    AssertLockHeld(cs_main);

    CBlockIndex *pindexDummy = nullptr;
    CBlockIndex *&pindex = ppindex ? *ppindex : pindexDummy;

    bool header_held{false};
    bool accepted_header{m_chainman.AcceptBlockHeader(block, state, m_params, &pindex, &header_held, true)};
    CheckBlockIndex();

    if (!accepted_header)
        return false;

    // Try to process all requested blocks that we don't have, but only
    // process an unrequested block if it's new and has enough work to
    // advance our tip, and isn't too many blocks ahead.
    bool fAlreadyHave = pindex->nStatus & BLOCK_HAVE_DATA;
    bool fHasMoreOrSameWork = (g_con_pos && PosFinalityActiveAt(pindex->nHeight)) || (m_chain.Tip() ? pindex->nChainWork >= m_chain.Tip()->nChainWork : true);
    // Blocks that are too out-of-order needlessly limit the effectiveness of
    // pruning, because pruning will not delete block files that contain any
    // blocks which are too close in height to the tip.  Apply this test
    // regardless of whether pruning is enabled; it should generally be safe to
    // not process unrequested blocks.
    bool fTooFarAhead{pindex->nHeight > m_chain.Height() + int(MIN_BLOCKS_TO_KEEP)};

    // TODO: Decouple this function from the block download logic by removing fRequested
    // This requires some new chain data structure to efficiently look up if a
    // block is in a chain leading to a candidate for best tip, despite not
    // being such a candidate itself.
    // Note that this would break the getblockfrompeer RPC

    // TODO: deal better with return value and error conditions for duplicate
    // and unrequested blocks.
    if (fAlreadyHave) {
        if (dbp == nullptr && !fImporting && !fReindex && m_chainman.m_active_chainstate == this &&
            PosCurrentP2PBlockSender() == ChainstateManager::PosRivalPeerTracker::LOCAL_SOURCE && !m_chain.Contains(pindex)) {
            m_chainman.PosNoteLocalAnnouncement(pindex);
        }
        return true;
    }
    if (!fRequested) {  // If we didn't ask for it:
        if (pindex->nTx != 0) return true;    // This is a previously-processed block that was pruned
        if (!fHasMoreOrSameWork) return true; // Don't process less-work chains
        if (fTooFarAhead) return true;        // Block height is too high

        // Protect against DoS attacks from low-work chains.
        // If our tip is behind, a peer could try to send us
        // low-work blocks on a fake chain that we would never
        // request; don't process these.
        if (pindex->nChainWork < nMinimumChainWork) return true;
    }

    // SEQUENTIA: a header this node already holds was admitted with a
    // certificate, but the block hash does not cover the certificate, so the
    // body a peer delivers for it can carry another one. That one is judged
    // here, before the body is checked, written or weighed, as it was for a
    // header not held yet (AcceptBlockHeader). A refusal is the certificate's,
    // not the block's: nothing is marked failed and the body is fetched again.
    if (header_held && g_con_pos && pindex->pprev != nullptr && PosFinalityActiveAt(pindex->nHeight) &&
        dbp == nullptr && PosPeerDeliversBlock()) {
        if (!PosCheckPeerBody(block, *pindex->pprev, m_chainman.ActiveChain().Tip(),
                              m_params.GetConsensus().hashGenesisBlock, PosCurrentP2PBlockWasRequested(),
                              /*indexed=*/true, state)) {
            return error("%s: %s", __func__, state.ToString());
        }
    }

    // The archives say whether it is an escape block, and so does the form of the
    // certificate. ConnectBlock refuses a block where they differ. A block that is
    // not connected yet is refused here, so that nothing has to tell which is
    // right. The hash does not cover the certificate: nothing is marked failed.
    if (g_con_pos && pindex->pprev != nullptr && PosFinalityActiveAt(pindex->nHeight) && dbp == nullptr) {
        PosArchives archives;
        const auto cert = ParsePosRoundCertSolution(block.proof.solution,true);
        if (cert && PosReadArchives(block,archives) && archives.escape != (cert->form == PosRoundCertForm::ESCAPE)) {
            state.Invalid(BlockValidationResult::BLOCK_MUTATED, "bad-pos-archive-form");
            return error("%s: %s", __func__, state.ToString());
        }
    }

    if (m_params.GetConsensus().hashGenesisBlock != block.GetHash() &&
        (!CheckBlock(block, state, m_params.GetConsensus()) ||
         !ContextualCheckBlock(block, state, m_params.GetConsensus(), pindex->pprev))) {
        if (state.IsInvalid() && state.GetResult() != BlockValidationResult::BLOCK_MUTATED) {
            pindex->nStatus |= BLOCK_FAILED_VALID;
            m_blockman.m_dirty_blockindex.insert(pindex);
        }
        return error("%s: %s", __func__, state.ToString());
    }

    // SEQUENTIA PoS: the authoritative stake-rule check is at connect time
    // (CheckPosStakeRules in ConnectBlock), where the registry matches the
    // block's parent state. But on a signed/PoS chain header "work" is just
    // height, so — unlike stock Liquid, where only the fixed federation can
    // sign a header — an attacker can forge header chains with their own keys.
    // To keep a bogus-leader / fake-committee block from being written to disk
    // (and from receiving a fork-choice key able to displace the honest tip),
    // also check it here for the two cases whose parent registry we can recreate
    // authoritatively: a block building on the tip, and a SIBLING of the tip
    // (whose parent state is the tip's, minus the tip's own stake — recreated by
    // a temporary, exact-inverse revert). A block invalid for its fixed parent
    // is invalid regardless of later reorgs, so the permanent BLOCK_FAILED mark
    // is correct for a deterministic (BLOCK_CONSENSUS) rejection. Deeper/off-chain
    // forks are deferred to connect time (they carry less work and have clamped
    // keys, so they cannot churn the tip).
    //
    // BLOCK_RECENT_CONSENSUS_CHANGE is the one exception to "permanent mark is
    // correct": CheckPosStakeRules can return it (pos-escape-stall-unverifiable)
    // when the parent chain daemon cannot be reached to evaluate the
    // escaping-stall MTP gap — a transient, local-view failure, not a fixed
    // property of the parent state. Caching that as permanently failed wedges the
    // node forever once the daemon recovers (incident 2026-07-26), so leave it
    // unmarked and let the block be re-offered later.
    //
    // Unlike the connect-time path (which must use ConnectTip's fStall to avoid a
    // hot retry loop), leaving it unmarked here cannot spin: this early return
    // precedes both SaveBlockToDisk and ReceivedBlockTransactions, so the block
    // never enters setBlockIndexCandidates and FindMostWorkChain cannot pick it up.
    // The retry is driven by ordinary block download (net_processing re-requests a
    // body we do not have), which is rate-limited by the in-flight/timeout logic.
    // BLOCK_RECENT_CONSENSUS_CHANGE also carries no peer punishment
    // (MaybePunishNodeForBlock treats it as a no-op), so re-offering is not
    // self-harming.
    if (g_con_pos && pindex->pprev != nullptr) {
        if (!CheckPosStakeRulesAtAccept(block, state, pindex->pprev, m_chain.Tip(), m_params.GetConsensus())) {
            if (state.IsInvalid() && state.GetResult() != BlockValidationResult::BLOCK_MUTATED &&
                state.GetResult() != BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE) {
                pindex->nStatus |= BLOCK_FAILED_VALID;
                m_blockman.m_dirty_blockindex.insert(pindex);
            }
            return error("%s: %s", __func__, state.ToString());
        }
    }

    // SEQUENTIA, from the round-certificate height (A.38): an escape-form block
    // stamped more than 5 s ahead of this node's clock is deferred, not
    // followed. Its certificate has verified above (the parent is the tip), so
    // only now is its stamp noted; it is asked for again when it matures. Soft:
    // not marked failed, the peer not punished.
    if (g_con_pos && g_pos_public_committee && pindex->pprev == m_chain.Tip() && PosRoundCertsAt(pindex->nHeight)) {
        const std::optional<PosRoundCert> cert = ParsePosRoundCertSolution(block.proof.solution);
        const int64_t now = GetTime<std::chrono::seconds>().count();
        if (cert && cert->form == PosRoundCertForm::ESCAPE && block.GetBlockTime() > now + POS_PARENT_AHEAD_SLACK_SECONDS) {
            PosNoteEscapeDeferred(block.GetBlockTime());
            return state.Invalid(BlockValidationResult::BLOCK_TIME_FUTURE, "time-too-new",
                                 "an escape block stamped ahead of this node's clock, deferred until it matures");
        }
    }

    // SEQUENTIA PoS: admit peer-delivered off-chain blocks into the rival
    // attribution cap BEFORE relay, fork-choice keys, or SaveBlockToDisk so
    // overflow bodies append zero bytes to blk*.dat and trigger no full-index
    // discard scan. Only direct tip + 1 extensions and explicitly requested
    // active-chain extensions within the download window bypass a saturated cap.
    bool pre_admitted{false};
    const bool track_rival_storage =
        dbp == nullptr && !fImporting && !fReindex && m_chainman.m_active_chainstate == this && !m_chain.Contains(pindex);
    const int64_t source_id = PosCurrentP2PBlockSender();
    if (track_rival_storage && source_id >= 0) {
        const CBlockIndex* active_tip = m_chain.Tip();
        const bool is_direct_tip_ext = active_tip && pindex->pprev == active_tip;
        static constexpr int POS_REQUESTED_ACTIVE_EXT_WINDOW = 1024;
        const bool is_requested_active_ext = active_tip && fRequested && PosCurrentP2PBlockWasRequested() &&
            pindex->nHeight > active_tip->nHeight &&
            pindex->nHeight <= active_tip->nHeight + POS_REQUESTED_ACTIVE_EXT_WINDOW &&
            pindex->GetAncestor(active_tip->nHeight) == active_tip;
        if (!m_chainman.PosAdmitPeerBlockForStorage(
                pindex, source_id, /*allow_cap_bypass=*/is_direct_tip_ext || is_requested_active_ext, pre_admitted)) {
            state.Invalid(BlockValidationResult::BLOCK_RECENT_CONSENSUS_CHANGE, "pos-rival-cap-full");
            return error("%s: %s", __func__, state.ToString());
        }
    }

    // Header is valid/has work, merkle tree and segwit merkle tree are good...RELAY NOW
    // (but if it does not build on our best tip, let the SendMessages loop relay it)
    if (!IsInitialBlockDownload() && m_chain.Tip() == pindex->pprev)
        GetMainSignals().NewPoWValidBlock(pindex, pblock);

    // SEQUENTIA: fix the PoS fork-choice keys before the block becomes a
    // chain-selection candidate (ReceivedBlockTransactions inserts it into
    // setBlockIndexCandidates); they must never change afterward.
    if (g_con_pos && PosFinalityActiveAt(pindex->nHeight) && !(pindex->nStatus & BLOCK_HAVE_DATA)) {
        // A staged header can have a different solution from the first stored body.
        if (pindex->trimmed()) pindex->untrim();
        pindex->SetInitialProof(block.proof);
        pindex->nStatus |= BLOCK_POS_ARCHIVES;
    }
    SetPosForkChoiceKeys(m_chainman, pindex, block);

    // Write block to history file
    if (fNewBlock) *fNewBlock = true;
    try {
        FlatFilePos blockPos{m_blockman.SaveBlockToDisk(block, pindex->nHeight, m_chain, m_params, dbp)};
        if (blockPos.IsNull()) {
            if (pre_admitted) m_chainman.PosNoteBlockDiscarded(pindex);
            state.Error(strprintf("%s: Failed to find position to write new block to disk", __func__));
            return false;
        }
        ReceivedBlockTransactions(block, pindex, blockPos);
        if (track_rival_storage) {
            m_chainman.PosNoteBlockStored(pindex, source_id);
        }
    } catch (const std::runtime_error& e) {
        if (pre_admitted) m_chainman.PosNoteBlockDiscarded(pindex);
        return AbortNode(state, std::string("System error: ") + e.what());
    }
    if (g_con_pos) {
        bool upgraded = false;
        if (!pindex->PosCarriesQuorum()) {
            const int min_signers =
                (g_pos_public_committee && PosRoundCertsAt(pindex->nHeight)) ? 0 : pindex->m_pos_countersigs;
            const std::optional<CBlockHeader> fuller_hdr =
                PosCertificateService::GetInstance().GetFullerVerifiedHeader(pindex->GetBlockHash(), min_signers);
            upgraded = fuller_hdr && PosUpgradeCertificate(m_chainman, *fuller_hdr);
        }
        if (!upgraded) {
            PosAnnounceStallEscapeCertificate(*this, pindex, block.GetBlockHeader());
        }
    }

    FlushStateToDisk(state, FlushStateMode::NONE);

    CheckBlockIndex();

    return true;
}

bool ChainstateManager::ProcessNewBlock(const CChainParams& chainparams, const std::shared_ptr<const CBlock>& block, bool force_processing, bool* new_block)
{
    AssertLockNotHeld(cs_main);

    {
        CBlockIndex *pindex = nullptr;
        if (new_block) *new_block = false;
        BlockValidationState state;

        // CheckBlock() does not support multi-threaded block validation because CBlock::fChecked can cause data race.
        // Therefore, the following critical section must include the CheckBlock() call as well.
        LOCK(cs_main);

        // Skipping AcceptBlock() for CheckBlock() failures means that we will never mark a block as invalid if
        // CheckBlock() fails.  This is protective against consensus failure if there are any unknown forms of block
        // malleability that cause CheckBlock() to fail; see e.g. CVE-2012-2459 and
        // https://lists.linuxfoundation.org/pipermail/bitcoin-dev/2019-February/016697.html.  Because CheckBlock() is
        // not very expensive, the anti-DoS benefits of caching failure (of a definitely-invalid block) are not substantial.
        //
        // SEQUENTIA: a peer's body is worked on only once the certificate in its header has passed the admission
        // check. A refusal there leaves no more behind than a CheckBlock() failure does.
        bool ret = true;
        if (PosPeerDeliversBlock()) {
            // A block whose header is in the index was accepted before the
            // checkpoint: its body is stored, or it would be asked for again.
            const uint256 hash = block->GetHash();
            ret = (m_blockman.LookupBlockIndex(hash) || !RefusedByCheckpoint(*this, hash, block->hashPrevBlock, state)) &&
                PosPrecheckPeerBlock(*block, PosCurrentP2PBlockWasRequested(), state);
        }
        if (ret) ret = CheckBlock(*block, state, chainparams.GetConsensus());
        if (ret) {
            // Store to disk
            ret = ActiveChainstate().AcceptBlock(block, state, &pindex, force_processing, nullptr, new_block);
        }
        if (!ret) {
            GetMainSignals().BlockChecked(*block, state);
            return error("%s: AcceptBlock FAILED (%s)", __func__, state.ToString());
        }
    }

    NotifyHeaderTip(ActiveChainstate());

    BlockValidationState state; // Only used to report errors, not invalidity - ignore it
    if (!ActiveChainstate().ActivateBestChain(state, block)) {
        return error("%s: ActivateBestChain failed (%s)", __func__, state.ToString());
    }

    return true;
}

MempoolAcceptResult ChainstateManager::ProcessTransaction(const CTransactionRef& tx, bool test_accept)
{
    AssertLockHeld(cs_main);
    CChainState& active_chainstate = ActiveChainstate();
    if (!active_chainstate.GetMempool()) {
        TxValidationState state;
        state.Invalid(TxValidationResult::TX_NO_MEMPOOL, "no-mempool");
        return MempoolAcceptResult::Failure(state);
    }
    auto result = AcceptToMemoryPool(active_chainstate, tx, GetTime(), /*bypass_limits=*/ false, test_accept);
    active_chainstate.m_mempool->check(active_chainstate.m_chain.Tip(), active_chainstate.CoinsTip(), active_chainstate.m_chain.Height() + 1);
    return result;
}

bool TestBlockValidityAtParent(BlockValidationState& state,
                               const CChainParams& chainparams,
                               CChainState& chainstate,
                               const CBlock& block,
                               const CBlockIndex* pindexPrev,
                               CCoinsViewCache& base_coins,
                               bool fCheckPOW,
                               bool fCheckMerkleRoot)
{
    AssertLockHeld(cs_main);
    assert(pindexPrev != nullptr);
    CCoinsViewCache viewNew(&base_coins);
    uint256 block_hash(block.GetHash());
    CBlockIndex indexDummy(block);
    indexDummy.pprev = const_cast<CBlockIndex*>(pindexPrev);
    indexDummy.nHeight = pindexPrev->nHeight + 1;
    indexDummy.phashBlock = &block_hash;

    // NOTE: CheckBlockHeader is called by CheckBlock
    if (!ContextualCheckBlockHeader(block, state, chainstate.m_blockman, chainparams, pindexPrev, GetAdjustedTime()))
        return error("%s: Consensus::ContextualCheckBlockHeader: %s", __func__, state.ToString());
    if (!CheckBlock(block, state, chainparams.GetConsensus(), fCheckPOW, fCheckMerkleRoot))
        return error("%s: Consensus::CheckBlock: %s", __func__, state.ToString());
    if (!ContextualCheckBlock(block, state, chainparams.GetConsensus(), pindexPrev))
        return error("%s: Consensus::ContextualCheckBlock: %s", __func__, state.ToString());
    if (!chainstate.ConnectBlock(block, state, &indexDummy, viewNew, NULL, true)) {
        return false;
    }
    assert(state.IsValid());

    return true;
}

bool TestBlockValidity(BlockValidationState& state,
                       const CChainParams& chainparams,
                       CChainState& chainstate,
                       const CBlock& block,
                       CBlockIndex* pindexPrev,
                       bool fCheckPOW,
                       bool fCheckMerkleRoot)
{
    AssertLockHeld(cs_main);
    assert(pindexPrev && pindexPrev == chainstate.m_chain.Tip());
    return TestBlockValidityAtParent(state, chainparams, chainstate, block, pindexPrev,
                                     chainstate.CoinsTip(), fCheckPOW, fCheckMerkleRoot);
}

bool PosRewindParentState(CChainState& chainstate,
                          const CBlockIndex& parent,
                          const Consensus::Params& consensus,
                          CCoinsViewCache* base_coins,
                          StakeRegistry& scratch_stake,
                          SupervisionRegistry& scratch_supervision,
                          std::vector<CBlock>* dropped_blocks,
                          size_t max_depth)
{
    AssertLockHeld(cs_main);
    const CBlockIndex* active_tip = chainstate.m_chain.Tip();
    if (!active_tip || !chainstate.m_chain.Contains(&parent)) return false;

    scratch_stake.CopyStateFrom(StakeRegistry::GetInstance());
    scratch_supervision.CopyStateFrom(SupervisionRegistry::GetInstance());
    struct Restore {
        StakeRegistry* prev_stake{StakeRegistry::t_scratch};
        SupervisionRegistry* prev_sup{SupervisionRegistry::t_scratch};
        ~Restore()
        {
            StakeRegistry::t_scratch = prev_stake;
            SupervisionRegistry::t_scratch = prev_sup;
        }
    } restore;
    StakeRegistry::t_scratch = &scratch_stake;
    SupervisionRegistry::t_scratch = &scratch_supervision;

    if (dropped_blocks) dropped_blocks->clear();
    size_t depth = 0;
    for (const CBlockIndex* cur = active_tip; cur && cur != &parent; cur = cur->pprev) {
        ++depth;
        if (max_depth > 0 && depth > max_depth) {
            return false;
        }
        if (base_coins && base_coins->DynamicMemoryUsage() > chainstate.m_coinstip_cache_size_bytes) {
            return false;
        }
        CBlock block;
        CBlockUndo undo;
        if (!ReadBlockFromDisk(block, cur, consensus) || !UndoReadFromDisk(undo, cur)) {
            return false;
        }
        if (base_coins) {
            if (chainstate.DisconnectBlock(block, cur, *base_coins) != DISCONNECT_OK) {
                return false;
            }
            UncacheBlockCoins(chainstate.CoinsTip(), block);
        }
        PosRevertBlockStake(block, undo, cur->nHeight);
        if (SupervisionActive(cur->nHeight)) SupervisionRevertBlock(block, undo);
        if (dropped_blocks) dropped_blocks->push_back(std::move(block));
    }
    if (base_coins && base_coins->GetBestBlock() != parent.GetBlockHash()) return false;
    if (dropped_blocks) std::reverse(dropped_blocks->begin(), dropped_blocks->end());
    return true;
}

bool TestEscapeBlockValidity(ChainstateManager& manager,
                             const CBlock& block,
                             const CBlockIndex& parent,
                             BlockValidationState& state)
{
    AssertLockHeld(cs_main);
    CChainState& chainstate = manager.ActiveChainstate();
    const CChainParams& chainparams = Params();
    if (&parent == chainstate.m_chain.Tip()) {
        return TestBlockValidity(state, chainparams, chainstate, block, chainstate.m_chain.Tip(),
                                 /*fCheckPOW=*/false, /*fCheckMerkleRoot=*/true);
    }
    if (!chainstate.m_chain.Contains(&parent)) {
        return state.Error("escape-parent-not-active");
    }
    // Check block structure, merkle root, and contextual witness commitment
    // before attempting any parent-state rewind so corrupted bodies always
    // fail with their consensus error rather than escape-parent-rewind-failed.
    if (!CheckBlock(block, state, chainparams.GetConsensus(), /*fCheckPOW=*/false, /*fCheckMerkleRoot=*/true) ||
        !ContextualCheckBlock(block, state, chainparams.GetConsensus(), &parent)) {
        return false;
    }
    StakeRegistry scratch_stake;
    SupervisionRegistry scratch_supervision;
    // Coinbase-only escape blocks spend no UTXOs; streaming stake/supervision
    // rewind avoids UTXO cache growth and depth caps so deep certified suffixes
    // can never block the coinbase-only escape fallback.
    const bool coinbase_only = block.vtx.size() == 1;
    CCoinsView empty_base;
    CCoinsViewCache base_coins(coinbase_only ? static_cast<CCoinsView*>(&empty_base)
                                             : static_cast<CCoinsView*>(&chainstate.CoinsTip()));
    if (coinbase_only) {
        if (!PosRewindParentState(chainstate, parent, chainparams.GetConsensus(),
                                  /*base_coins=*/nullptr, scratch_stake, scratch_supervision,
                                  /*dropped_blocks=*/nullptr, /*max_depth=*/0)) {
            return state.Error("escape-parent-rewind-failed");
        }
        base_coins.SetBestBlock(parent.GetBlockHash());
    } else if (!PosRewindParentState(chainstate, parent, chainparams.GetConsensus(),
                                     &base_coins, scratch_stake, scratch_supervision,
                                     /*dropped_blocks=*/nullptr, /*max_depth=*/0)) {
        return state.Error("escape-parent-rewind-failed");
    }
    struct Restore {
        StakeRegistry* prev_stake{StakeRegistry::t_scratch};
        SupervisionRegistry* prev_sup{SupervisionRegistry::t_scratch};
        ~Restore()
        {
            StakeRegistry::t_scratch = prev_stake;
            SupervisionRegistry::t_scratch = prev_sup;
        }
    } restore;
    StakeRegistry::t_scratch = &scratch_stake;
    SupervisionRegistry::t_scratch = &scratch_supervision;
    return TestBlockValidityAtParent(state, chainparams, chainstate, block, &parent, base_coins,
                                     /*fCheckPOW=*/false, /*fCheckMerkleRoot=*/true);
}

/* This function is called from the RPC code for pruneblockchain */
void PruneBlockFilesManual(CChainState& active_chainstate, int nManualPruneHeight)
{
    BlockValidationState state;
    if (!active_chainstate.FlushStateToDisk(
            state, FlushStateMode::NONE, nManualPruneHeight)) {
        LogPrintf("%s: failed to flush state (%s)\n", __func__, state.ToString());
    }
}

void CChainState::LoadMempool(const ArgsManager& args)
{
    if (!m_mempool) return;
    if (args.GetBoolArg("-persistmempool", DEFAULT_PERSIST_MEMPOOL)) {
        ::LoadMempool(*m_mempool, *this);

        // SEQUENTIA: acceptance filtering above is only as strong as the
        // supervision registry at that moment, and the registry rebuild in
        // init races this thread. A sweep HERE cannot repair that: losing the
        // race is exactly the case where the registry is still empty and a
        // sweep finds nothing to remove (it shipped that way in 24.3.0 and
        // held or failed on scheduler luck). The sweep that actually closes
        // the invariant runs on the init thread, after the rebuild and
        // before RPC warmup ends -- see AppInitMain (init.cpp).
    }
    m_mempool->SetIsLoaded(!ShutdownRequested());
}

bool CChainState::LoadChainTip()
{
    AssertLockHeld(cs_main);
    const CCoinsViewCache& coins_cache = CoinsTip();
    assert(!coins_cache.GetBestBlock().IsNull()); // Never called when the coins view is empty
    const CBlockIndex* tip = m_chain.Tip();

    if (tip && tip->GetBlockHash() == coins_cache.GetBestBlock()) {
        return true;
    }

    // Load pointer to end of best chain
    CBlockIndex* pindex = m_blockman.LookupBlockIndex(coins_cache.GetBestBlock());
    if (!pindex) {
        return false;
    }
    if (g_con_pos && (g_pos_finality_height || m_params.NetworkIDString() == CBaseChainParams::SEQUENTIA ||
                      m_params.NetworkIDString() == CBaseChainParams::TESTNET)) {
        for (const auto& [height, expected] : GetConfiguredPosCheckpoints()) {
            if (height <= pindex->nHeight && pindex->GetAncestor(height)->GetBlockHash() != expected)
                return error("Configured PoS checkpoint conflicts with chainstate at height %d", height);
        }
    }
    m_chain.SetTip(pindex);
    if (g_con_pos && PosFinalityActiveAt(pindex->nHeight)) {
        const auto btc = MainchainValidatedTip();
        PosNoteActivation(m_chainman.FinalityStores(),m_chain,btc ? btc->first : -1,std::chrono::steady_clock::now());
    }
    if (g_con_pos && g_pos_finality_height > 0 && !m_chainman.FinalityStores().evidence.ReconcilePins(m_chain))
        return error("Failed to reconcile finality archive pins with the loaded tip, reindex required");
    PruneBlockIndexCandidates();

    tip = m_chain.Tip();
    LogPrintf("Loaded best chain: hashBestChain=%s height=%d date=%s progress=%f\n",
        tip->GetBlockHash().ToString(),
        m_chain.Height(),
        FormatISO8601DateTime(tip->GetBlockTime()),
        GuessVerificationProgress(tip, m_params.GetConsensus().nPowTargetSpacing));
    return true;
}

CVerifyDB::CVerifyDB()
{
    uiInterface.ShowProgress(_("Verifying blocks…").translated, 0, false);
}

CVerifyDB::~CVerifyDB()
{
    uiInterface.ShowProgress("", 100, false);
}

bool CVerifyDB::VerifyDB(
    CChainState& chainstate,
    const Consensus::Params& consensus_params,
    CCoinsView& coinsview,
    int nCheckLevel, int nCheckDepth)
{
    AssertLockHeld(cs_main);

    if (chainstate.m_chain.Tip() == nullptr || chainstate.m_chain.Tip()->pprev == nullptr) {
        return true;
    }

    // Verify blocks in the best chain
    if (nCheckDepth <= 0 || nCheckDepth > chainstate.m_chain.Height()) {
        nCheckDepth = chainstate.m_chain.Height();
    }
    nCheckLevel = std::max(0, std::min(4, nCheckLevel));
    LogPrintf("Verifying last %i blocks at level %i\n", nCheckDepth, nCheckLevel);
    CCoinsViewCache coins(&coinsview);
    CBlockIndex* pindex;
    CBlockIndex* pindexFailure = nullptr;
    int nGoodTransactions = 0;
    BlockValidationState state;
    int reportDone = 0;
    LogPrintf("[0%%]..."); /* Continued */

    const bool is_snapshot_cs{!chainstate.m_from_snapshot_blockhash};

    for (pindex = chainstate.m_chain.Tip(); pindex && pindex->pprev; pindex = pindex->pprev) {
        const int percentageDone = std::max(1, std::min(99, (int)(((double)(chainstate.m_chain.Height() - pindex->nHeight)) / (double)nCheckDepth * (nCheckLevel >= 4 ? 50 : 100))));
        if (reportDone < percentageDone / 10) {
            // report every 10% step
            LogPrintf("[%d%%]...", percentageDone); /* Continued */
            reportDone = percentageDone / 10;
        }
        uiInterface.ShowProgress(_("Verifying blocks…").translated, percentageDone, false);
        if (pindex->nHeight <= chainstate.m_chain.Height() - nCheckDepth) {
            break;
        }
        if ((fPruneMode || is_snapshot_cs) && !(pindex->nStatus & BLOCK_HAVE_DATA)) {
            // If pruning or running under an assumeutxo snapshot, only go
            // back as far as we have data.
            LogPrintf("VerifyDB(): block verification stopping at height %d (pruning, no data)\n", pindex->nHeight);
            break;
        }
        CBlock block;
        // check level 0: read from disk
        if (!ReadBlockFromDisk(block, pindex, consensus_params)) {
            return error("VerifyDB(): *** ReadBlockFromDisk failed at %d, hash=%s", pindex->nHeight, pindex->GetBlockHash().ToString());
        }
        // check level 1: verify block validity
        if (nCheckLevel >= 1 && !CheckBlock(block, state, consensus_params)) {
            return error("%s: *** found bad block at %d, hash=%s (%s)\n", __func__,
                         pindex->nHeight, pindex->GetBlockHash().ToString(), state.ToString());
        }
        // check level 2: verify undo validity
        if (nCheckLevel >= 2 && pindex) {
            CBlockUndo undo;
            if (!pindex->GetUndoPos().IsNull()) {
                if (!UndoReadFromDisk(undo, pindex)) {
                    return error("VerifyDB(): *** found bad undo data at %d, hash=%s\n", pindex->nHeight, pindex->GetBlockHash().ToString());
                }
            }
        }
        // check level 3: check for inconsistencies during memory-only disconnect of tip blocks
        size_t curr_coins_usage = coins.DynamicMemoryUsage() + chainstate.CoinsTip().DynamicMemoryUsage();

        if (nCheckLevel >= 3 && curr_coins_usage <= chainstate.m_coinstip_cache_size_bytes) {
            assert(coins.GetBestBlock() == pindex->GetBlockHash());
            DisconnectResult res = chainstate.DisconnectBlock(block, pindex, coins);
            if (res == DISCONNECT_FAILED) {
                return error("VerifyDB(): *** irrecoverable inconsistency in block data at %d, hash=%s", pindex->nHeight, pindex->GetBlockHash().ToString());
            }
            if (res == DISCONNECT_UNCLEAN) {
                nGoodTransactions = 0;
                pindexFailure = pindex;
            } else {
                nGoodTransactions += block.vtx.size();
            }
        }
        if (ShutdownRequested()) return true;
    }
    if (pindexFailure) {
        return error("VerifyDB(): *** coin database inconsistencies found (last %i blocks, %i good transactions before that)\n", chainstate.m_chain.Height() - pindexFailure->nHeight + 1, nGoodTransactions);
    }

    // store block count as we move pindex at check level >= 4
    int block_count = chainstate.m_chain.Height() - pindex->nHeight;

    // check level 4: try reconnecting blocks
    if (nCheckLevel >= 4) {
        while (pindex != chainstate.m_chain.Tip()) {
            const int percentageDone = std::max(1, std::min(99, 100 - (int)(((double)(chainstate.m_chain.Height() - pindex->nHeight)) / (double)nCheckDepth * 50)));
            if (reportDone < percentageDone / 10) {
                // report every 10% step
                LogPrintf("[%d%%]...", percentageDone); /* Continued */
                reportDone = percentageDone / 10;
            }
            uiInterface.ShowProgress(_("Verifying blocks…").translated, percentageDone, false);
            pindex = chainstate.m_chain.Next(pindex);
            CBlock block;
            if (!ReadBlockFromDisk(block, pindex, consensus_params)) {
                return error("VerifyDB(): *** ReadBlockFromDisk failed at %d, hash=%s", pindex->nHeight, pindex->GetBlockHash().ToString());
            }
            if (!chainstate.ConnectBlock(block, state, pindex, coins, nullptr, /*fJustCheck=*/false, /*check_pos_rules=*/false)) {
                return error("VerifyDB(): *** found unconnectable block at %d, hash=%s (%s)", pindex->nHeight, pindex->GetBlockHash().ToString(), state.ToString());
            }
            if (ShutdownRequested()) return true;
        }
    }

    LogPrintf("[DONE].\n");
    LogPrintf("No coin database inconsistencies in last %i blocks (%i transactions)\n", block_count, nGoodTransactions);

    return true;
}

/** Apply the effects of a block on the utxo cache, ignoring that it may already have been applied. */
bool CChainState::RollforwardBlock(const CBlockIndex* pindex, CCoinsViewCache& inputs)
{
    AssertLockHeld(cs_main);
    // TODO: merge with ConnectBlock
    CBlock block;
    if (!ReadBlockFromDisk(block, pindex, m_params.GetConsensus())) {
        return error("ReplayBlock(): ReadBlockFromDisk failed at %d, hash=%s", pindex->nHeight, pindex->GetBlockHash().ToString());
    }

    for (const CTransactionRef& tx : block.vtx) {
        if (!tx->IsCoinBase()) {
            for (const CTxIn &txin : tx->vin) {
                inputs.SpendCoin(txin.prevout);
            }
        }
        // Pass check = true as every addition may be an overwrite.
        AddCoins(inputs, *tx, pindex->nHeight, true);
    }
    return true;
}

bool CChainState::ReplayBlocks()
{
    LOCK(cs_main);

    CCoinsView& db = this->CoinsDB();
    CCoinsViewCache cache(&db);

    std::vector<uint256> hashHeads = db.GetHeadBlocks();
    if (hashHeads.empty()) return true; // We're already in a consistent state.
    if (hashHeads.size() != 2) return error("ReplayBlocks(): unknown inconsistent state");

    uiInterface.ShowProgress(_("Replaying blocks…").translated, 0, false);
    LogPrintf("Replaying blocks\n");

    const CBlockIndex* pindexOld = nullptr;  // Old tip during the interrupted flush.
    const CBlockIndex* pindexNew;            // New tip during the interrupted flush.
    const CBlockIndex* pindexFork = nullptr; // Latest block common to both the old and the new tip.

    if (m_blockman.m_block_index.count(hashHeads[0]) == 0) {
        return error("ReplayBlocks(): reorganization to unknown block requested");
    }
    pindexNew = m_blockman.m_block_index[hashHeads[0]];

    if (!hashHeads[1].IsNull()) { // The old tip is allowed to be 0, indicating it's the first flush.
        if (m_blockman.m_block_index.count(hashHeads[1]) == 0) {
            return error("ReplayBlocks(): reorganization from unknown block requested");
        }
        pindexOld = m_blockman.m_block_index[hashHeads[1]];
        pindexFork = LastCommonAncestor(pindexOld, pindexNew);
        assert(pindexFork != nullptr);
    }

    // Rollback along the old branch.
    while (pindexOld != pindexFork) {
        if (pindexOld->nHeight > 0) { // Never disconnect the genesis block.
            CBlock block;
            if (!ReadBlockFromDisk(block, pindexOld, m_params.GetConsensus())) {
                return error("RollbackBlock(): ReadBlockFromDisk() failed at %d, hash=%s", pindexOld->nHeight, pindexOld->GetBlockHash().ToString());
            }
            LogPrintf("Rolling back %s (%i)\n", pindexOld->GetBlockHash().ToString(), pindexOld->nHeight);
            DisconnectResult res = DisconnectBlock(block, pindexOld, cache);
            if (res == DISCONNECT_FAILED) {
                return error("RollbackBlock(): DisconnectBlock failed at %d, hash=%s", pindexOld->nHeight, pindexOld->GetBlockHash().ToString());
            }
            // If DISCONNECT_UNCLEAN is returned, it means a non-existing UTXO was deleted, or an existing UTXO was
            // overwritten. It corresponds to cases where the block-to-be-disconnect never had all its operations
            // applied to the UTXO set. However, as both writing a UTXO and deleting a UTXO are idempotent operations,
            // the result is still a version of the UTXO set with the effects of that block undone.
        }
        pindexOld = pindexOld->pprev;
    }

    // Roll forward from the forking point to the new tip.
    int nForkHeight = pindexFork ? pindexFork->nHeight : 0;
    for (int nHeight = nForkHeight + 1; nHeight <= pindexNew->nHeight; ++nHeight) {
        const CBlockIndex* pindex = pindexNew->GetAncestor(nHeight);
        LogPrintf("Rolling forward %s (%i)\n", pindex->GetBlockHash().ToString(), nHeight);
        uiInterface.ShowProgress(_("Replaying blocks…").translated, (int) ((nHeight - nForkHeight) * 100.0 / (pindexNew->nHeight - nForkHeight)) , false);
        if (!RollforwardBlock(pindex, cache)) return false;
    }

    cache.SetBestBlock(pindexNew->GetBlockHash());
    cache.Flush();
    uiInterface.ShowProgress("", 100, false);
    return true;
}

bool CChainState::NeedsRedownload() const
{
    AssertLockHeld(cs_main);

    // At and above m_params.SegwitHeight, segwit consensus rules must be validated
    CBlockIndex* block{m_chain.Tip()};

    while (block != nullptr && DeploymentActiveAt(*block, m_params.GetConsensus(), Consensus::DEPLOYMENT_SEGWIT)) {
        if (!(block->nStatus & BLOCK_OPT_WITNESS)) {
            // block is insufficiently validated for a segwit client
            return true;
        }
        block = block->pprev;
    }

    return false;
}

void CChainState::UnloadBlockIndex()
{
    AssertLockHeld(::cs_main);
    nBlockSequenceId = 1;
    ResetFinalityBranches();
    m_rivals.clear();
    m_rival_walks = {};
    m_rivals_loaded = false;
    m_rival_next = m_rival_escape_next = m_rival_check = 0;
    m_pruned_floor = nullptr;
    if (m_chainman.m_pos_stores) {
        m_chainman.m_pos_stores->fork_cache.reset();
        m_chainman.m_pos_stores->final.ResetCache();
    }
    setBlockIndexCandidates.clear();
}

// May NOT be used after any connections are up as much
// of the peer-processing logic assumes a consistent
// block index state
void UnloadBlockIndex(CTxMemPool* mempool, ChainstateManager& chainman)
{
    LOCK(cs_main);
    chainman.Unload();
    pindexBestHeader = nullptr;
    if (mempool) mempool->clear();
    g_versionbitscache.Clear();
    for (int b = 0; b < VERSIONBITS_NUM_BITS; b++) {
        warningcache[b].clear();
    }
    fHavePruned = false;
}

bool ChainstateManager::LoadBlockIndex()
{
    AssertLockHeld(cs_main);
    // Load block index from databases
    bool needs_init = fReindex;
    if (!fReindex) {
        bool ret = m_blockman.LoadBlockIndexDB(*this);
        if (!ret) return false;
        needs_init = m_blockman.m_block_index.empty();
    }

    if (needs_init) {
        // Everything here is for *new* reindex/DBs. Thus, though
        // LoadBlockIndexDB may have set fReindex if we shut down
        // mid-reindex previously, we don't check fReindex and
        // instead only check it prior to LoadBlockIndexDB to set
        // needs_init.

        LogPrintf("Initializing databases...\n");
    }
    return true;
}

bool CChainState::LoadGenesisBlock()
{
    LOCK(cs_main);

    // Check whether we're already initialized by checking for genesis in
    // m_blockman.m_block_index. Note that we can't use m_chain here, since it is
    // set based on the coins db, not the block index db, which is the only
    // thing loaded at this point.
    if (m_blockman.m_block_index.count(m_params.GenesisBlock().GetHash()))
        return true;

    try {
        const CBlock& block = m_params.GenesisBlock();
        FlatFilePos blockPos{m_blockman.SaveBlockToDisk(block, 0, m_chain, m_params, nullptr)};
        if (blockPos.IsNull()) {
            return error("%s: writing genesis block to disk failed", __func__);
        }
        CBlockIndex *pindex = m_blockman.AddToBlockIndex(block);
        ReceivedBlockTransactions(block, pindex, blockPos);
    } catch (const std::runtime_error& e) {
        return error("%s: failed to write genesis block: %s", __func__, e.what());
    }

    return true;
}

void CChainState::LoadExternalBlockFile(FILE* fileIn, FlatFilePos* dbp)
{
    AssertLockNotHeld(m_chainstate_mutex);
    // Map of disk positions for blocks with unknown parent (only used for reindex)
    static std::multimap<uint256, FlatFilePos> mapBlocksUnknownParent;
    int64_t nStart = GetTimeMillis();

    int nLoaded = 0;
    try {
        // This takes over fileIn and calls fclose() on it in the CBufferedFile destructor
        CBufferedFile blkdat(fileIn, 2*MAX_BLOCK_SERIALIZED_SIZE, MAX_BLOCK_SERIALIZED_SIZE+8, SER_DISK, CLIENT_VERSION);
        uint64_t nRewind = blkdat.GetPos();
        while (!blkdat.eof()) {
            if (ShutdownRequested()) return;

            blkdat.SetPos(nRewind);
            nRewind++; // start one byte further next time, in case of failure
            blkdat.SetLimit(); // remove former limit
            unsigned int nSize = 0;
            try {
                // locate a header
                unsigned char buf[CMessageHeader::MESSAGE_START_SIZE];
                blkdat.FindByte(m_params.MessageStart()[0]);
                nRewind = blkdat.GetPos() + 1;
                blkdat >> buf;
                if (memcmp(buf, m_params.MessageStart(), CMessageHeader::MESSAGE_START_SIZE)) {
                    continue;
                }
                // read size
                blkdat >> nSize;
                if (nSize < 80 || nSize > MAX_BLOCK_SERIALIZED_SIZE)
                    continue;
            } catch (const std::exception&) {
                // no valid block header found; don't complain
                break;
            }
            try {
                // read block
                uint64_t nBlockPos = blkdat.GetPos();
                if (dbp)
                    dbp->nPos = nBlockPos;
                blkdat.SetLimit(nBlockPos + nSize);
                std::shared_ptr<CBlock> pblock = std::make_shared<CBlock>();
                CBlock& block = *pblock;
                blkdat >> block;
                nRewind = blkdat.GetPos();

                uint256 hash = block.GetHash();
                {
                    LOCK(cs_main);
                    // detect out of order blocks, and store them for later
                    if (hash != m_params.GetConsensus().hashGenesisBlock && !m_blockman.LookupBlockIndex(block.hashPrevBlock)) {
                        LogPrint(BCLog::REINDEX, "%s: Out of order block %s, parent %s not known\n", __func__, hash.ToString(),
                                block.hashPrevBlock.ToString());
                        if (dbp)
                            mapBlocksUnknownParent.insert(std::make_pair(block.hashPrevBlock, *dbp));
                        continue;
                    }

                    // process in case the block isn't known yet
                    CBlockIndex* pindex = m_blockman.LookupBlockIndex(hash);
                    if (!pindex || (pindex->nStatus & BLOCK_HAVE_DATA) == 0) {
                      BlockValidationState state;
                      if (AcceptBlock(pblock, state, nullptr, true, dbp, nullptr)) {
                          nLoaded++;
                      }
                      if (state.IsError()) {
                          break;
                      }
                    } else if (hash != m_params.GetConsensus().hashGenesisBlock && pindex->nHeight % 1000 == 0) {
                        LogPrint(BCLog::REINDEX, "Block Import: already had block %s at height %d\n", hash.ToString(), pindex->nHeight);
                    }
                }

                // Activate the genesis block so normal node progress can continue
                if (hash == m_params.GetConsensus().hashGenesisBlock) {
                    BlockValidationState state;
                    if (!ActivateBestChain(state, nullptr)) {
                        break;
                    }
                }

                NotifyHeaderTip(*this);

                // Recursively process earlier encountered successors of this block
                std::deque<uint256> queue;
                queue.push_back(hash);
                while (!queue.empty()) {
                    uint256 head = queue.front();
                    queue.pop_front();
                    std::pair<std::multimap<uint256, FlatFilePos>::iterator, std::multimap<uint256, FlatFilePos>::iterator> range = mapBlocksUnknownParent.equal_range(head);
                    while (range.first != range.second) {
                        std::multimap<uint256, FlatFilePos>::iterator it = range.first;
                        std::shared_ptr<CBlock> pblockrecursive = std::make_shared<CBlock>();
                        if (ReadBlockFromDisk(*pblockrecursive, it->second, m_params.GetConsensus())) {
                            LogPrint(BCLog::REINDEX, "%s: Processing out of order child %s of %s\n", __func__, pblockrecursive->GetHash().ToString(),
                                    head.ToString());
                            LOCK(cs_main);
                            BlockValidationState dummy;
                            if (AcceptBlock(pblockrecursive, dummy, nullptr, true, &it->second, nullptr)) {
                                nLoaded++;
                                queue.push_back(pblockrecursive->GetHash());
                            }
                        }
                        range.first++;
                        mapBlocksUnknownParent.erase(it);
                        NotifyHeaderTip(*this);
                    }
                }
            } catch (const std::exception& e) {
                LogPrintf("%s: Deserialize or I/O error - %s\n", __func__, e.what());
            }
        }
    } catch (const std::runtime_error& e) {
        AbortNode(std::string("System error: ") + e.what());
    }
    LogPrintf("Loaded %i blocks from external file in %dms\n", nLoaded, GetTimeMillis() - nStart);
}

void CChainState::CheckBlockIndex()
{
    if (!fCheckBlockIndex) {
        return;
    }

    LOCK(cs_main);

    // During a reindex, we read the genesis block and call CheckBlockIndex before ActivateBestChain,
    // so we have the genesis block in m_blockman.m_block_index but no active chain. (A few of the
    // tests when iterating the block tree require that m_chain has been initialized.)
    if (m_chain.Height() < 0) {
        assert(m_blockman.m_block_index.size() <= 1);
        return;
    }

    // Build forward-pointing map of the entire block tree.
    std::multimap<CBlockIndex*,CBlockIndex*> forward;
    for (const std::pair<const uint256, CBlockIndex*>& entry : m_blockman.m_block_index) {
        forward.insert(std::make_pair(entry.second->pprev, entry.second));
    }

    assert(forward.size() == m_blockman.m_block_index.size());

    std::pair<std::multimap<CBlockIndex*,CBlockIndex*>::iterator,std::multimap<CBlockIndex*,CBlockIndex*>::iterator> rangeGenesis = forward.equal_range(nullptr);
    CBlockIndex *pindex = rangeGenesis.first->second;
    rangeGenesis.first++;
    assert(rangeGenesis.first == rangeGenesis.second); // There is only one index entry with parent nullptr.

    // Iterate over the entire block tree, using depth-first search.
    // Along the way, remember whether there are blocks on the path from genesis
    // block being explored which are the first to have certain properties.
    size_t nNodes = 0;
    int nHeight = 0;
    CBlockIndex* pindexFirstInvalid = nullptr; // Oldest ancestor of pindex which is invalid.
    CBlockIndex* pindexFirstMissing = nullptr; // Oldest ancestor of pindex which does not have BLOCK_HAVE_DATA.
    CBlockIndex* pindexFirstNeverProcessed = nullptr; // Oldest ancestor of pindex for which nTx == 0.
    CBlockIndex* pindexFirstNotTreeValid = nullptr; // Oldest ancestor of pindex which does not have BLOCK_VALID_TREE (regardless of being valid or not).
    CBlockIndex* pindexFirstNotTransactionsValid = nullptr; // Oldest ancestor of pindex which does not have BLOCK_VALID_TRANSACTIONS (regardless of being valid or not).
    CBlockIndex* pindexFirstNotChainValid = nullptr; // Oldest ancestor of pindex which does not have BLOCK_VALID_CHAIN (regardless of being valid or not).
    CBlockIndex* pindexFirstNotScriptsValid = nullptr; // Oldest ancestor of pindex which does not have BLOCK_VALID_SCRIPTS (regardless of being valid or not).
    while (pindex != nullptr) {
        nNodes++;
        if (pindexFirstInvalid == nullptr && pindex->nStatus & BLOCK_FAILED_VALID) pindexFirstInvalid = pindex;
        // Assumed-valid index entries will not have data since we haven't downloaded the
        // full block yet.
        if (pindexFirstMissing == nullptr && !(pindex->nStatus & BLOCK_HAVE_DATA) && !pindex->IsAssumedValid()) {
            pindexFirstMissing = pindex;
        }
        if (pindexFirstNeverProcessed == nullptr && pindex->nTx == 0) pindexFirstNeverProcessed = pindex;
        if (pindex->pprev != nullptr && pindexFirstNotTreeValid == nullptr && (pindex->nStatus & BLOCK_VALID_MASK) < BLOCK_VALID_TREE) pindexFirstNotTreeValid = pindex;

        if (pindex->pprev != nullptr && !pindex->IsAssumedValid()) {
            // Skip validity flag checks for BLOCK_ASSUMED_VALID index entries, since these
            // *_VALID_MASK flags will not be present for index entries we are temporarily assuming
            // valid.
            if (pindexFirstNotTransactionsValid == nullptr &&
                    (pindex->nStatus & BLOCK_VALID_MASK) < BLOCK_VALID_TRANSACTIONS) {
                pindexFirstNotTransactionsValid = pindex;
            }

            if (pindexFirstNotChainValid == nullptr &&
                    (pindex->nStatus & BLOCK_VALID_MASK) < BLOCK_VALID_CHAIN) {
                pindexFirstNotChainValid = pindex;
            }

            if (pindexFirstNotScriptsValid == nullptr &&
                    (pindex->nStatus & BLOCK_VALID_MASK) < BLOCK_VALID_SCRIPTS) {
                pindexFirstNotScriptsValid = pindex;
            }
        }

        // Begin: actual consistency checks.
        if (pindex->pprev == nullptr) {
            // Genesis block checks.
            assert(pindex->GetBlockHash() == m_params.GetConsensus().hashGenesisBlock); // Genesis block's hash must match.
            assert(pindex == m_chain.Genesis()); // The current active chain's genesis block must be this block.
        }
        if (!pindex->HaveTxsDownloaded()) assert(pindex->nSequenceId <= 0); // nSequenceId can't be set positive for blocks that aren't linked (negative is used for preciousblock)
        // VALID_TRANSACTIONS is equivalent to nTx > 0 for all nodes (whether or not pruning has occurred).
        // HAVE_DATA is only equivalent to nTx > 0 (or VALID_TRANSACTIONS) if no pruning has occurred.
        // Unless these indexes are assumed valid and pending block download on a
        // background chainstate.
        if (!fHavePruned && !pindex->IsAssumedValid()) {
            // If we've never pruned, then HAVE_DATA should be equivalent to nTx > 0
            assert(!(pindex->nStatus & BLOCK_HAVE_DATA) == (pindex->nTx == 0));
            assert(pindexFirstMissing == pindexFirstNeverProcessed);
        } else {
            // If we have pruned, then we can only say that HAVE_DATA implies nTx > 0
            if (pindex->nStatus & BLOCK_HAVE_DATA) assert(pindex->nTx > 0);
        }
        if (pindex->nStatus & BLOCK_HAVE_UNDO) assert(pindex->nStatus & BLOCK_HAVE_DATA);
        if (pindex->IsAssumedValid()) {
            // Assumed-valid blocks should have some nTx value.
            assert(pindex->nTx > 0);
            // Assumed-valid blocks should connect to the main chain.
            assert((pindex->nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_TREE);
        } else {
            // Otherwise there should only be an nTx value if we have
            // actually seen a block's transactions.
            assert(((pindex->nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_TRANSACTIONS) == (pindex->nTx > 0)); // This is pruning-independent.
        }
        // All parents having had data (at some point) is equivalent to all parents being VALID_TRANSACTIONS, which is equivalent to HaveTxsDownloaded().
        assert((pindexFirstNeverProcessed == nullptr) == pindex->HaveTxsDownloaded());
        assert((pindexFirstNotTransactionsValid == nullptr) == pindex->HaveTxsDownloaded());
        assert(pindex->nHeight == nHeight); // nHeight must be consistent.
        assert(pindex->pprev == nullptr || pindex->nChainWork >= pindex->pprev->nChainWork); // For every block except the genesis block, the chainwork must be larger than the parent's.
        assert(nHeight < 2 || (pindex->pskip && (pindex->pskip->nHeight < nHeight))); // The pskip pointer must point back for all but the first 2 blocks.
        assert(pindexFirstNotTreeValid == nullptr); // All m_blockman.m_block_index entries must at least be TREE valid
        if ((pindex->nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_TREE) assert(pindexFirstNotTreeValid == nullptr); // TREE valid implies all parents are TREE valid
        if ((pindex->nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_CHAIN) assert(pindexFirstNotChainValid == nullptr); // CHAIN valid implies all parents are CHAIN valid
        if ((pindex->nStatus & BLOCK_VALID_MASK) >= BLOCK_VALID_SCRIPTS) assert(pindexFirstNotScriptsValid == nullptr); // SCRIPTS valid implies all parents are SCRIPTS valid
        if (pindexFirstInvalid == nullptr) {
            // Checks for not-invalid blocks.
            assert((pindex->nStatus & BLOCK_FAILED_MASK) == 0); // The failed mask cannot be set for blocks without invalid parents.
        }
        const bool activated = g_con_pos && PosFinalityActiveAt(pindex->nHeight);
        const bool required = activated ? RequiredFinalityCandidate(pindex,m_chain,m_pruned_floor)
                                        : !CBlockIndexWorkComparator()(pindex,m_chain.Tip());
        if (required && pindexFirstNeverProcessed == nullptr) {
            if (pindexFirstInvalid == nullptr) {
                const bool is_active = this == &m_chainman.ActiveChainstate();

                // Require every eligible block with a complete data path,
                // and the current tip even when some data has been pruned.
                //
                // Don't perform this check for the background chainstate since
                // its setBlockIndexCandidates shouldn't have some entries (i.e. those past the
                // snapshot block) which do exist in the block index for the active chainstate.
                //
                // SEQUENTIA: unless the immediate-finality gate refuses it.
                // FindMostWorkChain deliberately ERASES a candidate that forks
                // at/below the finalized block, along with its ancestors back
                // to the fork point — otherwise it would be re-picked as the
                // best candidate on every pass and the loop would never
                // terminate. Such a block is valid, has all its data and sorts
                // above the tip (that is exactly why it had to be refused), so
                // without this exception the invariant fires and the node
                // aborts here: `sequentiad: validation.cpp: CheckBlockIndex():
                // Assertion setBlockIndexCandidates.count(pindex) failed`. It
                // needs no operator action to reach: a certified sibling of a
                // finalized block arriving from a peer is enough, because with
                // finality reconciliation on (-posreconcile, the default) such
                // rivals are accepted into the index by design. Any chain
                // running -checkblockindex is exposed, which is the regtest and
                // elementsregtest default (fDefaultConsistencyChecks), so the
                // functional suite hits it while production nodes do not.
                if (is_active && (pindexFirstMissing == nullptr || pindex == m_chain.Tip())) {
                    assert(setBlockIndexCandidates.count(pindex) || PosFinalityGateRefuses(pindex));
                }
                // If some parent is missing, then it could be that this block was in
                // setBlockIndexCandidates but had to be removed because of the missing data.
                // In this case it must be in m_blocks_unlinked -- see test below.
            }
        } else {
            // Optional activated entries can remain until the next pruning pass.
            if (!activated || pindexFirstNeverProcessed)
                assert(setBlockIndexCandidates.count(pindex) == 0);
        }
        // Check whether this block is in m_blocks_unlinked.
        std::pair<std::multimap<CBlockIndex*,CBlockIndex*>::iterator,std::multimap<CBlockIndex*,CBlockIndex*>::iterator> rangeUnlinked = m_blockman.m_blocks_unlinked.equal_range(pindex->pprev);
        bool foundInUnlinked = false;
        while (rangeUnlinked.first != rangeUnlinked.second) {
            assert(rangeUnlinked.first->first == pindex->pprev);
            if (rangeUnlinked.first->second == pindex) {
                foundInUnlinked = true;
                break;
            }
            rangeUnlinked.first++;
        }
        if (pindex->pprev && (pindex->nStatus & BLOCK_HAVE_DATA) && pindexFirstNeverProcessed != nullptr && pindexFirstInvalid == nullptr) {
            // If this block has block data available, some parent was never received, and has no invalid parents, it must be in m_blocks_unlinked.
            assert(foundInUnlinked);
        }
        if (!(pindex->nStatus & BLOCK_HAVE_DATA)) assert(!foundInUnlinked); // Can't be in m_blocks_unlinked if we don't HAVE_DATA
        if (pindexFirstMissing == nullptr) assert(!foundInUnlinked); // We aren't missing data for any parent -- cannot be in m_blocks_unlinked.
        if (pindex->pprev && (pindex->nStatus & BLOCK_HAVE_DATA) && pindexFirstNeverProcessed == nullptr && pindexFirstMissing != nullptr) {
            // We HAVE_DATA for this block, have received data for all parents at some point, but we're currently missing data for some parent.
            assert(fHavePruned); // We must have pruned.
            // This block may have entered m_blocks_unlinked if:
            //  - it has a descendant that at some point had more work than the
            //    tip, and
            //  - we tried switching to that descendant but were missing
            //    data for some intermediate block between m_chain and the
            //    tip.
            // So if this block is itself better than m_chain.Tip() and it wasn't in
            // setBlockIndexCandidates, then it must be in m_blocks_unlinked.
            if (required && !CBlockIndexWorkComparator()(pindex, m_chain.Tip()) && setBlockIndexCandidates.count(pindex) == 0) {
                if (pindexFirstInvalid == nullptr) {
                    assert(foundInUnlinked);
                }
            }
        }
        // assert(pindex->GetBlockHash() == pindex->GetBlockHeader().GetHash()); // Perhaps too slow
        // End: actual consistency checks.

        // Try descending into the first subnode.
        std::pair<std::multimap<CBlockIndex*,CBlockIndex*>::iterator,std::multimap<CBlockIndex*,CBlockIndex*>::iterator> range = forward.equal_range(pindex);
        if (range.first != range.second) {
            // A subnode was found.
            pindex = range.first->second;
            nHeight++;
            continue;
        }
        // This is a leaf node.
        // Move upwards until we reach a node of which we have not yet visited the last child.
        while (pindex) {
            // We are going to either move to a parent or a sibling of pindex.
            // If pindex was the first with a certain property, unset the corresponding variable.
            if (pindex == pindexFirstInvalid) pindexFirstInvalid = nullptr;
            if (pindex == pindexFirstMissing) pindexFirstMissing = nullptr;
            if (pindex == pindexFirstNeverProcessed) pindexFirstNeverProcessed = nullptr;
            if (pindex == pindexFirstNotTreeValid) pindexFirstNotTreeValid = nullptr;
            if (pindex == pindexFirstNotTransactionsValid) pindexFirstNotTransactionsValid = nullptr;
            if (pindex == pindexFirstNotChainValid) pindexFirstNotChainValid = nullptr;
            if (pindex == pindexFirstNotScriptsValid) pindexFirstNotScriptsValid = nullptr;
            // Find our parent.
            CBlockIndex* pindexPar = pindex->pprev;
            // Find which child we just visited.
            std::pair<std::multimap<CBlockIndex*,CBlockIndex*>::iterator,std::multimap<CBlockIndex*,CBlockIndex*>::iterator> rangePar = forward.equal_range(pindexPar);
            while (rangePar.first->second != pindex) {
                assert(rangePar.first != rangePar.second); // Our parent must have at least the node we're coming from as child.
                rangePar.first++;
            }
            // Proceed to the next one.
            rangePar.first++;
            if (rangePar.first != rangePar.second) {
                // Move to the sibling.
                pindex = rangePar.first->second;
                break;
            } else {
                // Move up further.
                pindex = pindexPar;
                nHeight--;
                continue;
            }
        }
    }

    // Check that we actually traversed the entire map.
    assert(nNodes == forward.size());
}

std::string CChainState::ToString()
{
    AssertLockHeld(::cs_main);
    CBlockIndex* tip = m_chain.Tip();
    return strprintf("Chainstate [%s] @ height %d (%s)",
                     m_from_snapshot_blockhash ? "snapshot" : "ibd",
                     tip ? tip->nHeight : -1, tip ? tip->GetBlockHash().ToString() : "null");
}

bool CChainState::ResizeCoinsCaches(size_t coinstip_size, size_t coinsdb_size)
{
    AssertLockHeld(::cs_main);
    if (coinstip_size == m_coinstip_cache_size_bytes &&
            coinsdb_size == m_coinsdb_cache_size_bytes) {
        // Cache sizes are unchanged, no need to continue.
        return true;
    }
    size_t old_coinstip_size = m_coinstip_cache_size_bytes;
    m_coinstip_cache_size_bytes = coinstip_size;
    m_coinsdb_cache_size_bytes = coinsdb_size;
    CoinsDB().ResizeCache(coinsdb_size);

    LogPrintf("[%s] resized coinsdb cache to %.1f MiB\n",
        this->ToString(), coinsdb_size * (1.0 / 1024 / 1024));
    LogPrintf("[%s] resized coinstip cache to %.1f MiB\n",
        this->ToString(), coinstip_size * (1.0 / 1024 / 1024));

    BlockValidationState state;
    bool ret;

    if (coinstip_size > old_coinstip_size) {
        // Likely no need to flush if cache sizes have grown.
        ret = FlushStateToDisk(state, FlushStateMode::IF_NEEDED);
    } else {
        // Otherwise, flush state to disk and deallocate the in-memory coins map.
        ret = FlushStateToDisk(state, FlushStateMode::ALWAYS);
        CoinsTip().ReallocateCache();
    }
    return ret;
}

static const uint64_t MEMPOOL_DUMP_VERSION = 1;

bool LoadMempool(CTxMemPool& pool, CChainState& active_chainstate, FopenFn mockable_fopen_function)
{
    int64_t nExpiryTimeout = gArgs.GetIntArg("-mempoolexpiry", DEFAULT_MEMPOOL_EXPIRY) * 60 * 60;
    FILE* filestr{mockable_fopen_function(gArgs.GetDataDirNet() / "mempool.dat", "rb")};
    CAutoFile file(filestr, SER_DISK, CLIENT_VERSION);
    if (file.IsNull()) {
        LogPrintf("Failed to open mempool file from disk. Continuing anyway.\n");
        return false;
    }

    int64_t count = 0;
    int64_t expired = 0;
    int64_t failed = 0;
    int64_t already_there = 0;
    int64_t unbroadcast = 0;
    int64_t nNow = GetTime();

    try {
        uint64_t version;
        file >> version;
        if (version != MEMPOOL_DUMP_VERSION) {
            return false;
        }
        uint64_t num;
        file >> num;
        while (num) {
            --num;
            CTransactionRef tx;
            int64_t nTime;
            int64_t nFeeDelta;
            file >> tx;
            file >> nTime;
            file >> nFeeDelta;

            CAmount amountdelta = nFeeDelta;
            if (amountdelta) {
                pool.PrioritiseTransaction(tx->GetHash(), amountdelta);
            }
            if (nTime > nNow - nExpiryTimeout) {
                LOCK(cs_main);
                const auto& accepted = AcceptToMemoryPool(active_chainstate, tx, nTime, /*bypass_limits=*/false, /*test_accept=*/false);
                if (accepted.m_result_type == MempoolAcceptResult::ResultType::VALID) {
                    ++count;
                } else {
                    // mempool may contain the transaction already, e.g. from
                    // wallet(s) having loaded it while we were processing
                    // mempool transactions; consider these as valid, instead of
                    // failed, but mark them as 'already there'
                    if (pool.exists(GenTxid::Txid(tx->GetHash()))) {
                        ++already_there;
                    } else {
                        ++failed;
                    }
                }
            } else {
                ++expired;
            }
            if (ShutdownRequested())
                return false;
        }
        std::map<uint256, CAmount> mapDeltas;
        file >> mapDeltas;

        for (const auto& i : mapDeltas) {
            pool.PrioritiseTransaction(i.first, i.second);
        }

        std::set<uint256> unbroadcast_txids;
        file >> unbroadcast_txids;
        unbroadcast = unbroadcast_txids.size();
        for (const auto& txid : unbroadcast_txids) {
            // Ensure transactions were accepted to mempool then add to
            // unbroadcast set.
            if (pool.get(txid) != nullptr) pool.AddUnbroadcastTx(txid);
        }
    } catch (const std::exception& e) {
        LogPrintf("Failed to deserialize mempool data on disk: %s. Continuing anyway.\n", e.what());
        return false;
    }

    LogPrintf("Imported mempool transactions from disk: %i succeeded, %i failed, %i expired, %i already there, %i waiting for initial broadcast\n", count, failed, expired, already_there, unbroadcast);
    return true;
}

bool DumpMempool(const CTxMemPool& pool, FopenFn mockable_fopen_function, bool skip_file_commit)
{
    int64_t start = GetTimeMicros();

    std::map<uint256, CAmount> mapDeltas;
    std::vector<TxMempoolInfo> vinfo;
    std::set<uint256> unbroadcast_txids;

    static Mutex dump_mutex;
    LOCK(dump_mutex);

    {
        LOCK(pool.cs);
        for (const auto &i : pool.mapDeltas) {
            mapDeltas[i.first] = i.second;
        }
        vinfo = pool.infoAll();
        unbroadcast_txids = pool.GetUnbroadcastTxs();
    }

    int64_t mid = GetTimeMicros();

    try {
        FILE* filestr{mockable_fopen_function(gArgs.GetDataDirNet() / "mempool.dat.new", "wb")};
        if (!filestr) {
            return false;
        }

        CAutoFile file(filestr, SER_DISK, CLIENT_VERSION);

        uint64_t version = MEMPOOL_DUMP_VERSION;
        file << version;

        file << (uint64_t)vinfo.size();
        for (const auto& i : vinfo) {
            file << *(i.tx);
            file << int64_t{count_seconds(i.m_time)};
            file << int64_t{i.nFeeDelta};
            mapDeltas.erase(i.tx->GetHash());
        }

        file << mapDeltas;

        LogPrintf("Writing %d unbroadcast transactions to disk.\n", unbroadcast_txids.size());
        file << unbroadcast_txids;

        if (!skip_file_commit && !FileCommit(file.Get()))
            throw std::runtime_error("FileCommit failed");
        file.fclose();
        if (!RenameOver(gArgs.GetDataDirNet() / "mempool.dat.new", gArgs.GetDataDirNet() / "mempool.dat")) {
            throw std::runtime_error("Rename failed");
        }
        int64_t last = GetTimeMicros();
        LogPrintf("Dumped mempool: %gs to copy, %gs to dump\n", (mid-start)*MICRO, (last-mid)*MICRO);
    } catch (const std::exception& e) {
        LogPrintf("Failed to dump mempool: %s. Continuing anyway.\n", e.what());
        return false;
    }
    return true;
}

//! Guess how far we are in the verification process at the given block index.
//! Since we have signed fixed-interval blocks, estimating progress is a very easy.
//! We can extrapolate the last block time to the current time to estimate how many more blocks
//! we expect.
double GuessVerificationProgress(const CBlockIndex* pindex, int64_t blockInterval) {
    if (pindex == NULL || pindex->nHeight < 1) {
        return 0.0;
    }

    int64_t nNow = GetTime();
    int64_t moreBlocksExpected = (nNow - pindex->GetBlockTime()) / blockInterval;
    double progress = (pindex->nHeight + 0.0) / (pindex->nHeight + moreBlocksExpected);
    // Round to 3 digits to avoid 0.999999 when finished.
    progress = ceil(progress * 1000.0) / 1000.0;
    // Avoid higher than one if last block is newer than current time.
    return std::min(1.0, progress);
}

std::optional<uint256> ChainstateManager::SnapshotBlockhash() const
{
    LOCK(::cs_main);
    if (m_active_chainstate && m_active_chainstate->m_from_snapshot_blockhash) {
        // If a snapshot chainstate exists, it will always be our active.
        return m_active_chainstate->m_from_snapshot_blockhash;
    }
    return std::nullopt;
}

std::vector<CChainState*> ChainstateManager::GetAll()
{
    LOCK(::cs_main);
    std::vector<CChainState*> out;

    if (!IsSnapshotValidated() && m_ibd_chainstate) {
        out.push_back(m_ibd_chainstate.get());
    }

    if (m_snapshot_chainstate) {
        out.push_back(m_snapshot_chainstate.get());
    }

    return out;
}

CChainState& ChainstateManager::InitializeChainstate(
    CTxMemPool* mempool, const std::optional<uint256>& snapshot_blockhash)
{
    AssertLockHeld(::cs_main);
    bool is_snapshot = snapshot_blockhash.has_value();
    std::unique_ptr<CChainState>& to_modify =
        is_snapshot ? m_snapshot_chainstate : m_ibd_chainstate;

    if (to_modify) {
        throw std::logic_error("should not be overwriting a chainstate");
    }
    to_modify.reset(new CChainState(mempool, m_blockman, *this, snapshot_blockhash));

    // Snapshot chainstates and initial IBD chaintates always become active.
    if (is_snapshot || (!is_snapshot && !m_active_chainstate)) {
        LogPrintf("Switching active chainstate to %s\n", to_modify->ToString());
        m_active_chainstate = to_modify.get();
    } else {
        throw std::logic_error("unexpected chainstate activation");
    }

    return *to_modify;
}

const AssumeutxoData* ExpectedAssumeutxo(
    const int height, const CChainParams& chainparams)
{
    const MapAssumeutxo& valid_assumeutxos_map = chainparams.Assumeutxo();
    const auto assumeutxo_found = valid_assumeutxos_map.find(height);

    if (assumeutxo_found != valid_assumeutxos_map.end()) {
        return &assumeutxo_found->second;
    }
    return nullptr;
}

bool ChainstateManager::ActivateSnapshot(
        CAutoFile& coins_file,
        const SnapshotMetadata& metadata,
        bool in_memory)
{
    uint256 base_blockhash = metadata.m_base_blockhash;

    if (this->SnapshotBlockhash()) {
        LogPrintf("[snapshot] can't activate a snapshot-based chainstate more than once\n");
        return false;
    }

    int64_t current_coinsdb_cache_size{0};
    int64_t current_coinstip_cache_size{0};

    // Cache percentages to allocate to each chainstate.
    //
    // These particular percentages don't matter so much since they will only be
    // relevant during snapshot activation; caches are rebalanced at the conclusion of
    // this function. We want to give (essentially) all available cache capacity to the
    // snapshot to aid the bulk load later in this function.
    static constexpr double IBD_CACHE_PERC = 0.01;
    static constexpr double SNAPSHOT_CACHE_PERC = 0.99;

    {
        LOCK(::cs_main);
        // Resize the coins caches to ensure we're not exceeding memory limits.
        //
        // Allocate the majority of the cache to the incoming snapshot chainstate, since
        // (optimistically) getting to its tip will be the top priority. We'll need to call
        // `MaybeRebalanceCaches()` once we're done with this function to ensure
        // the right allocation (including the possibility that no snapshot was activated
        // and that we should restore the active chainstate caches to their original size).
        //
        current_coinsdb_cache_size = this->ActiveChainstate().m_coinsdb_cache_size_bytes;
        current_coinstip_cache_size = this->ActiveChainstate().m_coinstip_cache_size_bytes;

        // Temporarily resize the active coins cache to make room for the newly-created
        // snapshot chain.
        this->ActiveChainstate().ResizeCoinsCaches(
            static_cast<size_t>(current_coinstip_cache_size * IBD_CACHE_PERC),
            static_cast<size_t>(current_coinsdb_cache_size * IBD_CACHE_PERC));
    }

    auto snapshot_chainstate = WITH_LOCK(::cs_main,
        return std::make_unique<CChainState>(
            /* mempool */ nullptr, m_blockman, *this, base_blockhash));

    {
        LOCK(::cs_main);
        snapshot_chainstate->InitCoinsDB(
            static_cast<size_t>(current_coinsdb_cache_size * SNAPSHOT_CACHE_PERC),
            in_memory, false, "chainstate");
        snapshot_chainstate->InitCoinsCache(
            static_cast<size_t>(current_coinstip_cache_size * SNAPSHOT_CACHE_PERC));
    }

    const bool snapshot_ok = this->PopulateAndValidateSnapshot(
        *snapshot_chainstate, coins_file, metadata);

    if (!snapshot_ok) {
        WITH_LOCK(::cs_main, this->MaybeRebalanceCaches());
        return false;
    }

    {
        LOCK(::cs_main);
        assert(!m_snapshot_chainstate);
        m_snapshot_chainstate.swap(snapshot_chainstate);
        const bool chaintip_loaded = m_snapshot_chainstate->LoadChainTip();
        assert(chaintip_loaded);

        m_active_chainstate = m_snapshot_chainstate.get();

        LogPrintf("[snapshot] successfully activated snapshot %s\n", base_blockhash.ToString());
        LogPrintf("[snapshot] (%.2f MB)\n",
            m_snapshot_chainstate->CoinsTip().DynamicMemoryUsage() / (1000 * 1000));

        this->MaybeRebalanceCaches();
    }
    return true;
}

static void FlushSnapshotToDisk(CCoinsViewCache& coins_cache, bool snapshot_loaded)
{
    LOG_TIME_MILLIS_WITH_CATEGORY_MSG_ONCE(
        strprintf("%s (%.2f MB)",
                  snapshot_loaded ? "saving snapshot chainstate" : "flushing coins cache",
                  coins_cache.DynamicMemoryUsage() / (1000 * 1000)),
        BCLog::LogFlags::ALL);

    coins_cache.Flush();
}

bool ChainstateManager::PopulateAndValidateSnapshot(
    CChainState& snapshot_chainstate,
    CAutoFile& coins_file,
    const SnapshotMetadata& metadata)
{
    // It's okay to release cs_main before we're done using `coins_cache` because we know
    // that nothing else will be referencing the newly created snapshot_chainstate yet.
    CCoinsViewCache& coins_cache = *WITH_LOCK(::cs_main, return &snapshot_chainstate.CoinsTip());

    uint256 base_blockhash = metadata.m_base_blockhash;

    CBlockIndex* snapshot_start_block = WITH_LOCK(::cs_main, return m_blockman.LookupBlockIndex(base_blockhash));

    if (!snapshot_start_block) {
        // Needed for GetUTXOStats and ExpectedAssumeutxo to determine the height and to avoid a crash when base_blockhash.IsNull()
        LogPrintf("[snapshot] Did not find snapshot start blockheader %s\n",
                  base_blockhash.ToString());
        return false;
    }

    int base_height = snapshot_start_block->nHeight;
    auto maybe_au_data = ExpectedAssumeutxo(base_height, ::Params());

    if (!maybe_au_data) {
        LogPrintf("[snapshot] assumeutxo height in snapshot metadata not recognized " /* Continued */
                  "(%d) - refusing to load snapshot\n", base_height);
        return false;
    }

    const AssumeutxoData& au_data = *maybe_au_data;

    COutPoint outpoint;
    Coin coin;
    const uint64_t coins_count = metadata.m_coins_count;
    uint64_t coins_left = metadata.m_coins_count;

    LogPrintf("[snapshot] loading coins from snapshot %s\n", base_blockhash.ToString());
    int64_t coins_processed{0};

    while (coins_left > 0) {
        try {
            coins_file >> outpoint;
            coins_file >> coin;
        } catch (const std::ios_base::failure&) {
            LogPrintf("[snapshot] bad snapshot format or truncated snapshot after deserializing %d coins\n",
                      coins_count - coins_left);
            return false;
        }
        if (coin.nHeight > base_height ||
            outpoint.n >= std::numeric_limits<decltype(outpoint.n)>::max() // Avoid integer wrap-around in coinstats.cpp:ApplyHash
        ) {
            LogPrintf("[snapshot] bad snapshot data after deserializing %d coins\n",
                      coins_count - coins_left);
            return false;
        }

        coins_cache.EmplaceCoinInternalDANGER(std::move(outpoint), std::move(coin));

        --coins_left;
        ++coins_processed;

        if (coins_processed % 1000000 == 0) {
            LogPrintf("[snapshot] %d coins loaded (%.2f%%, %.2f MB)\n",
                coins_processed,
                static_cast<float>(coins_processed) * 100 / static_cast<float>(coins_count),
                coins_cache.DynamicMemoryUsage() / (1000 * 1000));
        }

        // Batch write and flush (if we need to) every so often.
        //
        // If our average Coin size is roughly 41 bytes, checking every 120,000 coins
        // means <5MB of memory imprecision.
        if (coins_processed % 120000 == 0) {
            if (ShutdownRequested()) {
                return false;
            }

            const auto snapshot_cache_state = WITH_LOCK(::cs_main,
                return snapshot_chainstate.GetCoinsCacheSizeState());

            if (snapshot_cache_state >= CoinsCacheSizeState::CRITICAL) {
                // This is a hack - we don't know what the actual best block is, but that
                // doesn't matter for the purposes of flushing the cache here. We'll set this
                // to its correct value (`base_blockhash`) below after the coins are loaded.
                coins_cache.SetBestBlock(GetRandHash());

                // No need to acquire cs_main since this chainstate isn't being used yet.
                FlushSnapshotToDisk(coins_cache, /*snapshot_loaded=*/false);
            }
        }
    }

    // Important that we set this. This and the coins_cache accesses above are
    // sort of a layer violation, but either we reach into the innards of
    // CCoinsViewCache here or we have to invert some of the CChainState to
    // embed them in a snapshot-activation-specific CCoinsViewCache bulk load
    // method.
    coins_cache.SetBestBlock(base_blockhash);

    bool out_of_coins{false};
    try {
        coins_file >> outpoint;
    } catch (const std::ios_base::failure&) {
        // We expect an exception since we should be out of coins.
        out_of_coins = true;
    }
    if (!out_of_coins) {
        LogPrintf("[snapshot] bad snapshot - coins left over after deserializing %d coins\n",
            coins_count);
        return false;
    }

    LogPrintf("[snapshot] loaded %d (%.2f MB) coins from snapshot %s\n",
        coins_count,
        coins_cache.DynamicMemoryUsage() / (1000 * 1000),
        base_blockhash.ToString());

    // No need to acquire cs_main since this chainstate isn't being used yet.
    FlushSnapshotToDisk(coins_cache, /*snapshot_loaded=*/true);

    assert(coins_cache.GetBestBlock() == base_blockhash);

    CCoinsStats stats{CoinStatsHashType::HASH_SERIALIZED};
    auto breakpoint_fnc = [] { /* TODO insert breakpoint here? */ };

    // As above, okay to immediately release cs_main here since no other context knows
    // about the snapshot_chainstate.
    CCoinsViewDB* snapshot_coinsdb = WITH_LOCK(::cs_main, return &snapshot_chainstate.CoinsDB());

    if (!GetUTXOStats(snapshot_coinsdb, m_blockman, stats, breakpoint_fnc)) {
        LogPrintf("[snapshot] failed to generate coins stats\n");
        return false;
    }

    // Assert that the deserialized chainstate contents match the expected assumeutxo value.
    if (AssumeutxoHash{stats.hashSerialized} != au_data.hash_serialized) {
        LogPrintf("[snapshot] bad snapshot content hash: expected %s, got %s\n",
            au_data.hash_serialized.ToString(), stats.hashSerialized.ToString());
        return false;
    }

    snapshot_chainstate.m_chain.SetTip(snapshot_start_block);

    // The remainder of this function requires modifying data protected by cs_main.
    LOCK(::cs_main);

    // Fake various pieces of CBlockIndex state:
    CBlockIndex* index = nullptr;

    // Don't make any modifications to the genesis block.
    // This is especially important because we don't want to erroneously
    // apply BLOCK_ASSUMED_VALID to genesis, which would happen if we didn't skip
    // it here (since it apparently isn't BLOCK_VALID_SCRIPTS).
    constexpr int AFTER_GENESIS_START{1};

    for (int i = AFTER_GENESIS_START; i <= snapshot_chainstate.m_chain.Height(); ++i) {
        index = snapshot_chainstate.m_chain[i];

        // Fake nTx so that LoadBlockIndex() loads assumed-valid CBlockIndex
        // entries (among other things)
        if (!index->nTx) {
            index->nTx = 1;
        }
        // Fake nChainTx so that GuessVerificationProgress reports accurately
        index->nChainTx = index->pprev->nChainTx + index->nTx;

        // Mark unvalidated block index entries beneath the snapshot base block as assumed-valid.
        if (!index->IsValid(BLOCK_VALID_SCRIPTS)) {
            // This flag will be removed once the block is fully validated by a
            // background chainstate.
            index->nStatus |= BLOCK_ASSUMED_VALID;
        }

        // Fake BLOCK_OPT_WITNESS so that CChainState::NeedsRedownload()
        // won't ask to rewind the entire assumed-valid chain on startup.
        if (DeploymentActiveAt(*index, ::Params().GetConsensus(), Consensus::DEPLOYMENT_SEGWIT)) {
            index->nStatus |= BLOCK_OPT_WITNESS;
        }

        m_blockman.m_dirty_blockindex.insert(index);
        // Changes to the block index will be flushed to disk after this call
        // returns in `ActivateSnapshot()`, when `MaybeRebalanceCaches()` is
        // called, since we've added a snapshot chainstate and therefore will
        // have to downsize the IBD chainstate, which will result in a call to
        // `FlushStateToDisk(ALWAYS)`.
    }

    assert(index);
    index->nChainTx = au_data.nChainTx;
    snapshot_chainstate.setBlockIndexCandidates.insert(snapshot_start_block);

    LogPrintf("[snapshot] validated snapshot (%.2f MB)\n",
        coins_cache.DynamicMemoryUsage() / (1000 * 1000));
    return true;
}

CChainState& ChainstateManager::ActiveChainstate() const
{
    LOCK(::cs_main);
    assert(m_active_chainstate);
    return *m_active_chainstate;
}

bool ChainstateManager::IsSnapshotActive() const
{
    LOCK(::cs_main);
    return m_snapshot_chainstate && m_active_chainstate == m_snapshot_chainstate.get();
}

void ChainstateManager::Unload()
{
    AssertLockHeld(::cs_main);
    for (CChainState* chainstate : this->GetAll()) {
        chainstate->m_chain.SetTip(nullptr);
        chainstate->UnloadBlockIndex();
    }

    m_pos_rival_peers.Clear();
    g_pos_rival_unload_gen.fetch_add(1, std::memory_order_release);
    m_failed_blocks.clear();
    m_blockman.Unload();
    m_best_invalid = nullptr;
}

void ChainstateManager::Reset()
{
    LOCK(::cs_main);
    m_ibd_chainstate.reset();
    m_snapshot_chainstate.reset();
    m_active_chainstate = nullptr;
    m_snapshot_validated = false;
}

void ChainstateManager::MaybeRebalanceCaches()
{
    AssertLockHeld(::cs_main);
    if (m_ibd_chainstate && !m_snapshot_chainstate) {
        LogPrintf("[snapshot] allocating all cache to the IBD chainstate\n");
        // Allocate everything to the IBD chainstate.
        m_ibd_chainstate->ResizeCoinsCaches(m_total_coinstip_cache, m_total_coinsdb_cache);
    }
    else if (m_snapshot_chainstate && !m_ibd_chainstate) {
        LogPrintf("[snapshot] allocating all cache to the snapshot chainstate\n");
        // Allocate everything to the snapshot chainstate.
        m_snapshot_chainstate->ResizeCoinsCaches(m_total_coinstip_cache, m_total_coinsdb_cache);
    }
    else if (m_ibd_chainstate && m_snapshot_chainstate) {
        // If both chainstates exist, determine who needs more cache based on IBD status.
        //
        // Note: shrink caches first so that we don't inadvertently overwhelm available memory.
        if (m_snapshot_chainstate->IsInitialBlockDownload()) {
            m_ibd_chainstate->ResizeCoinsCaches(
                m_total_coinstip_cache * 0.05, m_total_coinsdb_cache * 0.05);
            m_snapshot_chainstate->ResizeCoinsCaches(
                m_total_coinstip_cache * 0.95, m_total_coinsdb_cache * 0.95);
        } else {
            m_snapshot_chainstate->ResizeCoinsCaches(
                m_total_coinstip_cache * 0.05, m_total_coinsdb_cache * 0.05);
            m_ibd_chainstate->ResizeCoinsCaches(
                m_total_coinstip_cache * 0.95, m_total_coinsdb_cache * 0.95);
        }
    }
}


// SEQUENTIA: re-attachment of bitcoin-payment proofs on a node that watches
// Bitcoin (doc/sequentia/bitcoin-payment-proof.md 6.3). It runs on its own
// thread, never on the anchor watcher's path, so nothing it does can delay an
// anchor-driven reorganization. Each tick has a time budget; payments are
// looked up once per Bitcoin tip; a claim is tried again only when either tip
// has moved since its last try; and each claim's held transaction is tried as
// it is before any fresh proof is built.
namespace {
UniValue BtcRpc(const std::string& method, const UniValue& params)
{
    const UniValue reply = CallMainChainRPC(method, params);
    if (!find_value(reply, "error").isNull()) throw std::runtime_error(method + " failed");
    return find_value(reply, "result");
}

//! Blocks within this many of Bitcoin's tip are searched for a payment whose
//! every output is already spent (gettxout cannot see it).
constexpr int BTCPAY_RECENT_BLOCKS = 144;
//! Wall time one tick may spend; the rest waits for the next tick.
constexpr int64_t BTCPAY_TICK_BUDGET_MS = 500;

//! A transaction the search found paying a waiting script, and where: a block
//! of Bitcoin's best chain inside the window when it was read.
struct BtcPayFound {
    Sidechain::Bitcoin::CTransactionRef tx;
    int height;
    uint256 block;
};

//! How far one claim's tries went at a pair of tips: the held transaction as it
//! is first, then with a fresh proof. A tick stopped by its budget goes on from here.
struct BtcPayClaimProgress {
    std::pair<uint256, uint256> state;
    size_t step{0};
};

//! Thrown when a tick's budget is spent; what was read is kept.
struct BtcPayBudgetSpent : std::runtime_error {
    BtcPayBudgetSpent() : std::runtime_error("the tick's budget is spent; going on next tick") {}
};

//! State of the re-attachment worker. Only the worker thread touches it.
struct BtcPayAttacher {
    uint256 btc_tip;                     //!< Bitcoin tip the lookups below are for
    int btc_height{-1};
    //! Payment txid -> (height, block hash) on Bitcoin's best chain, or nullopt
    //! when not there. Valid for btc_tip only.
    std::map<uint256, std::optional<std::pair<int, uint256>>> where;
    //! Txids of the recent blocks, by txid -> (height, block hash); built at most
    //! once per Bitcoin tip, from block contents cached by hash.
    std::optional<std::map<uint256, std::pair<int, uint256>>> recent;
    std::map<uint256, std::pair<int, std::vector<uint256>>> block_txids; //!< block hash -> (height, txids)
    //! Block hash -> its header and the hash of its stripped coinbase, from the
    //! blocks the search read whole: a candidate's proof needs no daemon call.
    std::map<uint256, std::pair<Sidechain::Bitcoin::CBlockHeader, uint256>> block_meta;
    //! Payment txid -> the next of its outputs to ask gettxout about. Valid for btc_tip only.
    std::map<uint256, size_t> lookup_next;
    //! Pending txid -> how far its tries went.
    std::map<uint256, BtcPayClaimProgress> progress;
    //! Pending txid -> (Bitcoin tip, Sequentia tip) at its last try.
    std::map<uint256, std::pair<uint256, uint256>> tried;
    //! Headers of Bitcoin's best chain by height, read for links. Valid for btc_tip only.
    std::map<int, Sidechain::Bitcoin::CBlockHeader> headers;
    //! When the current tick's budget is spent.
    int64_t deadline{0};
    //! Claims displaced by a block that are not tried at this tip: a coin they
    //! spend (a lock coin or another) is spent on the active chain.
    std::set<uint256> untried;
    //! The search by paid script: Bitcoin block hash -> the script hashes it was
    //! read for, and script hash -> the transactions found paying that script.
    //! A block is read again only for scripts it was not read for.
    std::map<uint256, std::set<uint256>> scanned;
    std::map<uint256, std::vector<BtcPayFound>> found;
};
BtcPayAttacher g_btcpay_attacher;

//! The budget is checked inside one claim's work too, between daemon calls.
//! What was read is cached, so the next tick goes on from there.
void CheckBtcPayBudget(const BtcPayAttacher& a)
{
    if (GetTimeMillis() > a.deadline) throw BtcPayBudgetSpent();
}

void PruneBtcBlockCache(BtcPayAttacher& a);

const std::vector<uint256>& BlockTxids(BtcPayAttacher& a, const uint256& hash, int height)
{
    auto it = a.block_txids.find(hash);
    if (it != a.block_txids.end()) return it->second.second;
    UniValue bp(UniValue::VARR); bp.push_back(hash.GetHex()); bp.push_back(1);
    const UniValue txs = find_value(BtcRpc("getblock", bp), "tx");
    std::vector<uint256> ids;
    ids.reserve(txs.size());
    for (size_t i = 0; i < txs.size(); ++i) ids.push_back(uint256S(txs[i].get_str()));
    // Keep only blocks that can still be within the recent window.
    PruneBtcBlockCache(a);
    return a.block_txids.emplace(hash, std::make_pair(height, std::move(ids))).first->second.second;
}

//! The transactions of the last BTCPAY_RECENT_BLOCKS blocks of Bitcoin's best
//! chain, by txid: read once per Bitcoin tip, the blocks' contents cached by hash.
const std::map<uint256, std::pair<int, uint256>>& RecentTxids(BtcPayAttacher& a)
{
    if (!a.recent) {
        std::map<uint256, std::pair<int, uint256>> recent;
        const int low = std::max(0, a.btc_height - BTCPAY_RECENT_BLOCKS + 1);
        std::vector<UniValue> params;
        for (int h = a.btc_height; h >= low; --h) {
            UniValue hp(UniValue::VARR); hp.push_back(h);
            params.push_back(hp);
        }
        const std::vector<UniValue> replies = CallMainChainRPCBatch("getblockhash", params);
        for (size_t k = 0; k < replies.size(); ++k) {
            const UniValue& r = find_value(replies[k], "result");
            if (!r.isStr()) throw std::runtime_error("getblockhash failed");
            const int h = a.btc_height - (int)k;
            const uint256 hash = uint256S(r.get_str());
            if (!a.block_txids.count(hash)) CheckBtcPayBudget(a);
            for (const uint256& id : BlockTxids(a, hash, h)) recent.emplace(id, std::make_pair(h, hash));
        }
        a.recent = std::move(recent);
        LogPrint(BCLog::MEMPOOL, "BtcPayment: read the %u most recent Bitcoin blocks at height %d (%u blocks known)\n",
                 (unsigned)replies.size(), a.btc_height, (unsigned)a.block_txids.size());
    }
    return *a.recent;
}

//! Where the payment is on Bitcoin's best chain now, or nullopt.
std::optional<std::pair<int, uint256>> FindBtcPayment(BtcPayAttacher& a, const Sidechain::Bitcoin::CTransaction& payment)
{
    const uint256 txid = payment.GetHash();
    if (auto it = a.where.find(txid); it != a.where.end()) return it->second;
    std::optional<std::pair<int, uint256>> found;
    bool any_unspent_seen = false;
    // Its outputs in batches, the budget checked between them; a payment with
    // many outputs goes on next tick from the next batch.
    constexpr size_t OUT_BATCH = 64;
    size_t& next = a.lookup_next[txid];
    while (next < payment.vout.size() && !found && !any_unspent_seen) {
        CheckBtcPayBudget(a);
        const size_t n = std::min(OUT_BATCH, payment.vout.size() - next);
        std::vector<UniValue> params;
        for (size_t k = 0; k < n; ++k) {
            UniValue p(UniValue::VARR);
            p.push_back(txid.GetHex()); p.push_back((int)(next + k)); p.push_back(false);
            params.push_back(p);
        }
        const std::vector<UniValue> replies = CallMainChainRPCBatch("gettxout", params);
        if (replies.size() != n) throw std::runtime_error("gettxout failed");
        for (size_t k = 0; k < n; ++k) {
            if (!find_value(replies[k], "error").isNull()) throw std::runtime_error("gettxout failed");
            const UniValue& out = find_value(replies[k], "result");
            if (out.isNull()) continue;
            any_unspent_seen = true;
            const int conf = find_value(out, "confirmations").get_int();
            if (conf <= 0) break;
            const int height = a.btc_height - conf + 1;
            UniValue hp(UniValue::VARR); hp.push_back(height);
            found = std::make_pair(height, uint256S(BtcRpc("getblockhash", hp).get_str()));
            break;
        }
        next += n;
    }
    if (!found && !any_unspent_seen) {
        // Every output already spent: the payment can only be found in the
        // blocks it is still searched in, the recent ones, read once per tip.
        RecentTxids(a);
        if (auto r = a.recent->find(txid); r != a.recent->end()) found = r->second;
    }
    a.lookup_next.erase(txid);
    a.where.emplace(txid, found);
    return found;
}

//! A fresh payment record for `payment` in block `hash` at `height`.
std::optional<std::vector<unsigned char>> BuildFreshProof(BtcPayAttacher& a, const Sidechain::Bitcoin::CTransaction& payment,
                                                          int height, const uint256& hash, uint32_t coin_anchor,
                                                          int anchor_height, const uint256& anchor_hash)
{
    std::vector<uint256> leaves = BlockTxids(a, hash, height);
    uint32_t index = 0;
    for (size_t i = 0; i < leaves.size(); ++i) {
        if (leaves[i] == payment.GetHash()) index = i;
    }
    if (index == 0 || leaves.size() < 2) return std::nullopt;
    Sidechain::Bitcoin::CBlockHeader header;
    uint256 coinbase_sha;
    if (auto m = a.block_meta.find(hash); m != a.block_meta.end()) {
        header = m->second.first;
        coinbase_sha = m->second.second;
    } else {
        UniValue hp(UniValue::VARR); hp.push_back(hash.GetHex()); hp.push_back(false);
        const std::vector<unsigned char> header_bytes = ParseHex(BtcRpc("getblockheader", hp).get_str());
        CDataStream hs(header_bytes, SER_NETWORK, PROTOCOL_VERSION);
        hs >> header;
        UniValue cp(UniValue::VARR); cp.push_back(leaves[0].GetHex()); cp.push_back(false); cp.push_back(hash.GetHex());
        CDataStream cs(ParseHex(BtcRpc("getrawtransaction", cp).get_str()), SER_NETWORK, PROTOCOL_VERSION);
        Sidechain::Bitcoin::CMutableTransaction coinbase(deserialize, cs);
        CDataStream cstrip(SER_NETWORK, PROTOCOL_VERSION | Sidechain::Bitcoin::SERIALIZE_TRANSACTION_NO_WITNESS);
        cstrip << coinbase;
        CSHA256().Write(reinterpret_cast<const unsigned char*>(cstrip.data()), cstrip.size()).Finalize(coinbase_sha.begin());
    }
    // The headers from the payment's block up to the recorded anchor, along
    // Bitcoin's best chain; it must end at exactly that anchor. Read in
    // batches, kept per Bitcoin tip, the budget checked between batches.
    constexpr int LINK_BATCH = 256;
    std::vector<int> missing;
    for (int h = height + 1; h <= anchor_height; ++h) {
        if (!a.headers.count(h)) missing.push_back(h);
    }
    for (size_t at = 0; at < missing.size(); at += LINK_BATCH) {
        CheckBtcPayBudget(a);
        const size_t n = std::min<size_t>(LINK_BATCH, missing.size() - at);
        std::vector<UniValue> hp;
        for (size_t k = 0; k < n; ++k) {
            UniValue p(UniValue::VARR); p.push_back(missing[at + k]);
            hp.push_back(p);
        }
        const std::vector<UniValue> hashes = CallMainChainRPCBatch("getblockhash", hp);
        std::vector<UniValue> lp;
        for (const UniValue& r : hashes) {
            const UniValue& v = find_value(r, "result");
            if (!v.isStr()) throw std::runtime_error("getblockhash failed");
            UniValue p(UniValue::VARR); p.push_back(v.get_str()); p.push_back(false);
            lp.push_back(p);
        }
        const std::vector<UniValue> headers = CallMainChainRPCBatch("getblockheader", lp);
        for (size_t k = 0; k < n; ++k) {
            const UniValue& v = find_value(headers[k], "result");
            if (!v.isStr()) throw std::runtime_error("getblockheader failed");
            CDataStream ls(ParseHex(v.get_str()), SER_NETWORK, PROTOCOL_VERSION);
            Sidechain::Bitcoin::CBlockHeader link;
            ls >> link;
            a.headers.emplace(missing[at + k], link);
        }
    }
    std::vector<Sidechain::Bitcoin::CBlockHeader> links;
    for (int h = height + 1; h <= anchor_height; ++h) links.push_back(a.headers.at(h));
    const uint256 end = links.empty() ? header.GetHash() : links.back().GetHash();
    if (end != anchor_hash) return std::nullopt;
    CDataStream pstrip(SER_NETWORK, PROTOCOL_VERSION | Sidechain::Bitcoin::SERIALIZE_TRANSACTION_NO_WITNESS);
    pstrip << payment;
    const auto* pp = reinterpret_cast<const unsigned char*>(pstrip.data());
    return BtcPayment::BuildPaymentRecord(height, coin_anchor, header, coinbase_sha, index,
                                          BtcPayment::MerkleBranch(leaves, index), BtcPayment::MerkleBranch(leaves, 0),
                                          links, std::vector<unsigned char>(pp, pp + pstrip.size()));
}

//! A fresh payment record proving `payment` for the coin `prevout`, linked to
//! the lowest anchor the active chain recorded at or above the payment's
//! block, or nullopt when that cannot be built now.
std::optional<std::vector<unsigned char>> FreshRecordAt(BtcPayAttacher& a, CChainState& cs, const COutPoint& prevout,
                                                        const Sidechain::Bitcoin::CTransaction& payment,
                                                        const std::pair<int, uint256>* where)
{
    uint32_t coin_anchor;
    int anchor_height;
    uint256 anchor_hash;
    {
        LOCK(cs_main);
        const Coin& coin = cs.CoinsTip().AccessCoin(prevout);
        if (coin.IsSpent() || (int)coin.nHeight > cs.m_chain.Height()) return std::nullopt;
        coin_anchor = cs.m_chain[coin.nHeight]->m_anchor_height;
        const CBlockIndex* tip = cs.m_chain.Tip();
        if ((int)tip->m_anchor_height < where->first) return std::nullopt;
        int lo = 0, hi = tip->nHeight;
        while (lo < hi) {
            const int mid = lo + (hi - lo) / 2;
            if ((int)tip->GetAncestor(mid)->m_anchor_height >= where->first) hi = mid; else lo = mid + 1;
        }
        anchor_height = tip->GetAncestor(lo)->m_anchor_height;
        anchor_hash = tip->GetAncestor(lo)->m_anchor_hash;
        if (anchor_height - where->first > (int)BtcPayment::MAX_LINKS) return std::nullopt;
    }
    return BuildFreshProof(a, payment, where->first, where->second, coin_anchor, anchor_height, anchor_hash);
}

std::optional<std::vector<unsigned char>> FreshRecordFor(BtcPayAttacher& a, CChainState& cs, const COutPoint& prevout,
                                                         const Sidechain::Bitcoin::CTransaction& payment)
{
    const auto where = FindBtcPayment(a, payment);
    if (!where) return std::nullopt;
    return FreshRecordAt(a, cs, prevout, payment, &*where);
}

//! `variant` with a fresh proof on every input that carries one, or nullopt
//! when some payment is not on Bitcoin's best chain at or below a recorded anchor.
std::optional<CTransactionRef> FreshVariant(BtcPayAttacher& a, CChainState& cs, const CTransactionRef& variant)
{
    CMutableTransaction mtx(*variant);
    for (size_t i = 0; i < mtx.vin.size() && i < mtx.witness.vtxinwit.size(); ++i) {
        auto& slot = mtx.witness.vtxinwit[i].m_pegin_witness.stack;
        if (mtx.vin[i].m_is_pegin || slot.empty()) continue;
        for (auto& item : slot) {
            if (item.empty() || item[0] != BtcPayment::RECORD_PAYMENT) continue;
            BtcPayment::Proof old;
            std::string why;
            if (!BtcPayment::ParsePaymentRecord(item, old, why)) return std::nullopt;
            const auto fresh = FreshRecordFor(a, cs, mtx.vin[i].prevout, *old.tx);
            if (!fresh) return std::nullopt;
            item = *fresh;
        }
    }
    return MakeTransactionRef(std::move(mtx));
}

//! One output a stored proof names: an output of its payment whose index the
//! input's witness carries (the leaf reads it with OP_INSPECTBTCTX). Any
//! other transaction paying that script may complete the claim as well; the
//! mempool runs the script to decide.
struct BtcPayWant {
    CTransactionRef variant;
    size_t input;
    CScript spk;
    uint256 spk_hash;
    CAmount value;
    std::vector<unsigned char> index_item; //!< the witness item naming the output
    uint256 proven_tx;
    uint256 proven_block;
};

std::vector<BtcPayWant> WantsOf(const CTransactionRef& v)
{
    std::vector<BtcPayWant> wants;
    for (size_t i = 0; i < v->vin.size() && i < v->witness.vtxinwit.size(); ++i) {
        if (v->vin[i].m_is_pegin) continue;
        BtcPayment::Records records;
        std::string why;
        if (!BtcPayment::ParseRecords(v->witness.vtxinwit[i].m_pegin_witness.stack, records, why) || !records.proof) continue;
        const BtcPayment::Proof& p = *records.proof;
        const auto& stack = v->witness.vtxinwit[i].scriptWitness.stack;
        size_t nargs = stack.size() >= 2 ? stack.size() - 2 : 0;           // the script and the control block
        if (stack.size() >= 2 && !stack.back().empty() && stack.back()[0] == ANNEX_TAG && nargs > 0) --nargs;
        std::set<int64_t> seen;
        for (size_t k = 0; k < nargs; ++k) {
            if (stack[k].size() > 4) continue;
            int64_t n;
            try {
                n = CScriptNum(stack[k], /*fRequireMinimal=*/true).getint();
            } catch (const scriptnum_error&) {
                continue;
            }
            if (n < 0 || (uint64_t)n >= p.tx->vout.size() || !seen.insert(n).second) continue;
            wants.push_back({v, i, p.tx->vout[n].scriptPubKey, p.spk_hashes[n], p.tx->vout[n].nValue, stack[k],
                             p.tx->GetHash(), p.block_hash});
        }
    }
    return wants;
}

//! Blocks within this many of Bitcoin's tip are searched by paid script for
//! every waiting claim at once: the shared window. A claim carrying a floor
//! below it is searched further down, to that floor, on its own and after the
//! shared window has been served; never more than BtcPayment::MAX_LINKS blocks
//! below the tip, since a proof links at most that many headers to a recorded
//! anchor.
constexpr int BTCPAY_SEARCH_BLOCKS = 144;

//! Headers of Bitcoin's best chain at `heights` into the header cache, read in
//! batches, the budget checked between them.
void ReadBtcHeaders(BtcPayAttacher& a, const std::vector<int>& heights)
{
    constexpr size_t BATCH = 256;
    std::vector<int> missing;
    for (int h : heights) {
        if (!a.headers.count(h)) missing.push_back(h);
    }
    for (size_t at = 0; at < missing.size(); at += BATCH) {
        CheckBtcPayBudget(a);
        const size_t n = std::min(BATCH, missing.size() - at);
        std::vector<UniValue> hp;
        for (size_t k = 0; k < n; ++k) {
            UniValue p(UniValue::VARR); p.push_back(missing[at + k]);
            hp.push_back(p);
        }
        const std::vector<UniValue> hashes = CallMainChainRPCBatch("getblockhash", hp);
        std::vector<UniValue> lp;
        for (const UniValue& r : hashes) {
            const UniValue& v = find_value(r, "result");
            if (!v.isStr()) throw std::runtime_error("getblockhash failed");
            UniValue p(UniValue::VARR); p.push_back(v.get_str()); p.push_back(false);
            lp.push_back(p);
        }
        const std::vector<UniValue> headers = CallMainChainRPCBatch("getblockheader", lp);
        for (size_t k = 0; k < n; ++k) {
            const UniValue& v = find_value(headers[k], "result");
            if (!v.isStr()) throw std::runtime_error("getblockheader failed");
            CDataStream ls(ParseHex(v.get_str()), SER_NETWORK, PROTOCOL_VERSION);
            Sidechain::Bitcoin::CBlockHeader hdr;
            ls >> hdr;
            a.headers.emplace(missing[at + k], hdr);
        }
    }
}

//! Drop the per-block cache (transaction ids, header and coinbase hash) of
//! every block below the recent window: what a scan read for a candidate's
//! proof is not kept past it.
void PruneBtcBlockCache(BtcPayAttacher& a)
{
    for (auto b = a.block_txids.begin(); b != a.block_txids.end();) {
        if (b->second.first <= a.btc_height - BTCPAY_RECENT_BLOCKS - 6) {
            a.block_meta.erase(b->first);
            b = a.block_txids.erase(b);
        } else {
            ++b;
        }
    }
    for (auto m = a.block_meta.begin(); m != a.block_meta.end();) {
        if (!a.block_txids.count(m->first)) m = a.block_meta.erase(m); else ++m;
    }
}

//! A raw block of Bitcoin's best chain, read whole; nullopt when the daemon no
//! longer holds it.
std::optional<Sidechain::Bitcoin::CBlock> ReadBtcBlock(const uint256& bh)
{
    UniValue bp(UniValue::VARR); bp.push_back(bh.GetHex()); bp.push_back(0);
    const UniValue reply = CallMainChainRPC("getblock", bp);
    const UniValue& raw = find_value(reply, "result");
    if (!raw.isStr()) return std::nullopt;
    CDataStream bs(ParseHex(raw.get_str()), SER_NETWORK, PROTOCOL_VERSION);
    Sidechain::Bitcoin::CBlock block;
    bs >> block;
    if (block.vtx.empty() || block.GetHash() != bh) throw std::runtime_error("getblock returned another block");
    return block;
}

//! What a candidate's proof needs from a block it is in, so building it asks
//! the daemon nothing: its txids, its header and its coinbase's hash.
void CacheBtcBlock(BtcPayAttacher& a, const Sidechain::Bitcoin::CBlock& block, const uint256& bh, int height)
{
    if (!a.block_txids.count(bh)) {
        std::vector<uint256> ids;
        ids.reserve(block.vtx.size());
        for (const auto& tx : block.vtx) ids.push_back(tx->GetHash());
        a.block_txids.emplace(bh, std::make_pair(height, std::move(ids)));
    }
    if (!a.block_meta.count(bh)) {
        CDataStream cstrip(SER_NETWORK, PROTOCOL_VERSION | Sidechain::Bitcoin::SERIALIZE_TRANSACTION_NO_WITNESS);
        cstrip << *block.vtx[0];
        uint256 coinbase_sha;
        CSHA256().Write(reinterpret_cast<const unsigned char*>(cstrip.data()), cstrip.size()).Finalize(coinbase_sha.begin());
        a.block_meta.emplace(bh, std::make_pair(block.GetBlockHeader(), coinbase_sha));
    }
}

//! The transactions of `block` (not its coinbase) with an output paying one of
//! `look`, by script hash: one hit for each wanted script a transaction pays.
void MatchBtcBlock(const Sidechain::Bitcoin::CBlock& block, const std::set<uint256>& look,
                   const std::function<void(const uint256&, const Sidechain::Bitcoin::CTransactionRef&)>& hit)
{
    for (size_t t = 1; t < block.vtx.size(); ++t) {
        const auto& tx = block.vtx[t];
        // Every wanted script the transaction pays, once each: one payment can
        // complete several inputs of a claim, each through its own output.
        std::set<uint256> seen;
        for (const auto& out : tx->vout) {
            uint256 h;
            CSHA256().Write(out.scriptPubKey.data(), out.scriptPubKey.size()).Finalize(h.begin());
            if (!look.count(h) || !seen.insert(h).second) continue;
            hit(h, tx);
        }
    }
}

//! A waiting claim whose held transaction failed both ways: the tips it was last
//! searched at, and the candidates tried there. Only the worker thread touches it.
struct BtcPayWaiting {
    std::pair<uint256, uint256> searched;
    //! The candidates tried at `tried_at`, so a search stopped by the budget
    //! goes on with the next one.
    std::set<std::pair<uint256, size_t>> tried;
    std::pair<uint256, uint256> tried_at;
    //! The search below the shared window, for a claim carrying a floor: the
    //! last block read (height, hash; height -1 before the first), whether it
    //! reached the floor, and the candidates tried there. Kept while the block
    //! last read stays on Bitcoin's best chain.
    std::pair<int, uint256> deep_last{-1, uint256()};
    bool deep_complete{false};
    std::set<std::pair<uint256, size_t>> deep_tried;
    //! Input -> the witness found for it: one that passes the input's own
    //! script and records at the active tip. A claim proving payments on
    //! several inputs is submitted once every such input has one, so one
    //! input's fresh proof is carried into the attempts for the next. Each is
    //! checked again at every new pair of tips and dropped once it fails.
    std::map<size_t, CTxInWitness> chosen;
    std::pair<uint256, uint256> chosen_at;
    //! The tips at which the claim's own proofs were tried input by input:
    //! each as it stands, then each with a fresh proof of its own payment.
    std::pair<uint256, uint256> own_at;
};
std::map<uint256, BtcPayWaiting> g_btcpay_waiting;

//! One scan for every waiting claim: each block of the window on Bitcoin's best
//! chain is read once for the scripts it was not read for yet, the budget checked
//! between blocks. A payment mined again after a reorganization is in the window;
//! an orphaned block is never read, so what it held is never a candidate.
void SearchPaidScripts(BtcPayAttacher& a, const std::vector<BtcPayWant>& wants)
{
    std::set<uint256> want_hashes;
    for (const auto& w : wants) want_hashes.insert(w.spk_hash);
    // Forget what no waiting claim asks for.
    for (auto f = a.found.begin(); f != a.found.end();) {
        if (!want_hashes.count(f->first)) f = a.found.erase(f); else ++f;
    }
    // The shared window, never widened by any claim's floor.
    const int low = std::max(1, a.btc_height - BTCPAY_SEARCH_BLOCKS + 1);
    std::vector<int> heights;
    for (int h = low; h <= a.btc_height; ++h) heights.push_back(h);
    ReadBtcHeaders(a, heights);
    std::vector<std::pair<int, uint256>> blocks;
    for (int h = a.btc_height; h >= low; --h) blocks.emplace_back(h, a.headers.at(h).GetHash());
    std::set<uint256> in_window;
    for (const auto& [h, bh] : blocks) in_window.insert(bh);
    // Keep what was read and found only for blocks still in the window on the best chain.
    for (auto sc = a.scanned.begin(); sc != a.scanned.end();) {
        if (!in_window.count(sc->first)) sc = a.scanned.erase(sc); else ++sc;
    }
    for (auto& [spk, list] : a.found) {
        list.erase(std::remove_if(list.begin(), list.end(), [&](const BtcPayFound& f) { return !in_window.count(f.block); }),
                   list.end());
    }
    unsigned read = 0;
    for (const auto& [height, bh] : blocks) {
        std::set<uint256>& done = a.scanned[bh];
        std::set<uint256> look;
        std::set_difference(want_hashes.begin(), want_hashes.end(), done.begin(), done.end(),
                            std::inserter(look, look.end()));
        if (look.empty()) continue;
        CheckBtcPayBudget(a);
        const auto block = ReadBtcBlock(bh);
        if (!block) {
            // A block the daemon no longer holds (an orphan it pruned): nothing to find there.
            done.insert(look.begin(), look.end());
            continue;
        }
        ++read;
        CacheBtcBlock(a, *block, bh, height);
        MatchBtcBlock(*block, look, [&, height = height, bh = bh](const uint256& h, const Sidechain::Bitcoin::CTransactionRef& tx) {
            auto& list = a.found[h];
            const bool known = std::any_of(list.begin(), list.end(),
                                           [&](const BtcPayFound& x) { return x.tx->GetHash() == tx->GetHash(); });
            if (!known) list.push_back({tx, height, bh});
        });
        done.insert(look.begin(), look.end());
    }
    PruneBtcBlockCache(a);
    if (read) {
        LogPrint(BCLog::MEMPOOL, "BtcPayment: searched %u Bitcoin block(s) for %u paid script(s); %u block(s) cached\n", read,
                 (unsigned)want_hashes.size(), (unsigned)a.block_txids.size());
    }
}

bool TrySubmit(CChainState& cs, const CTransactionRef& tx, const uint256& txid, const char* what)
{
    std::vector<CTransactionRef> announce;
    {
        LOCK(cs_main);
        const MempoolAcceptResult res = AcceptToMemoryPool(cs, tx, GetTime(), /*bypass_limits=*/false, /*test_accept=*/false);
        if (res.m_result_type != MempoolAcceptResult::ResultType::VALID) {
            LogPrint(BCLog::MEMPOOL, "BtcPayment: re-attach of %s (%s proof) refused: %s\n", txid.ToString(), what,
                     res.m_state.GetRejectReason());
            return false;
        }
        LogPrintf("BtcPayment: re-attached %s proof to %s\n", what, txid.ToString());
        announce.push_back(tx);
        for (CTransactionRef& d : BtcPaymentRestoreDependents(cs, txid)) announce.push_back(std::move(d));
    }
    // Announced to every peer as new: a peer that refused the stale version, or
    // never had the claim, learns of it only this way (doc 6.3).
    BtcPayRelay(announce);
    LogPrint(BCLog::MEMPOOL, "BtcPayment: %s announced to peers with %u dependent(s)\n", txid.ToString(),
             (unsigned)announce.size() - 1);
    return true;
}

//! Whether input `i` of `tx` passes on its own for the block after the active
//! tip: its records against the chain (checks 5 to 8) and its script under the
//! mempool's flags. An input's verdict never depends on another input's
//! witness: no signature hash covers a witness, and no opcode reads another
//! input's records. So the inputs of a claim can be completed one at a time.
bool BtcPayInputPasses(CChainState& cs, const CTransaction& tx, size_t i)
{
    LOCK(cs_main);
    if (!cs.GetMempool()) return false;
    LOCK(cs.GetMempool()->cs);
    const CBlockIndex* tip = cs.m_chain.Tip();
    CCoinsViewMemPool vmp(&cs.CoinsTip(), *cs.GetMempool());
    CCoinsViewCache view(&vmp);
    std::string reason;
    if (CheckInputBtcPaymentRecords(tx, i, view, tip, /*in_block=*/false, tip->m_anchor_height, nullptr, reason) !=
        BtcPayVerdict::OK) {
        return false;
    }
    std::vector<CTxOut> spent;
    spent.reserve(tx.vin.size());
    for (size_t k = 0; k < tx.vin.size(); ++k) {
        if (tx.vin[k].m_is_pegin) {
            if (tx.witness.vtxinwit.size() <= k) return false;
            spent.push_back(GetPeginOutputFromWitness(tx.witness.vtxinwit[k].m_pegin_witness));
            continue;
        }
        const Coin& coin = view.AccessCoin(tx.vin[k].prevout);
        if (coin.IsSpent()) return false;
        spent.push_back(coin.out);
    }
    PrecomputedTransactionData txdata(Params().HashGenesisBlock());
    txdata.Init(tx, std::vector<CTxOut>(spent));
    const unsigned int flags = NextBlockPolicyScriptFlags(tip, Params().GetConsensus());
    const CScriptWitness* witness = tx.witness.vtxinwit.size() > i ? &tx.witness.vtxinwit[i].scriptWitness : nullptr;
    ScriptError err;
    return VerifyScript(tx.vin[i].scriptSig, spent[i].scriptPubKey, witness, flags,
                        TransactionSignatureChecker(&tx, i, spent[i].nValue, txdata, MissingDataBehavior::FAIL), &err);
}

//! The inputs of `tx` that carry a payment proof.
std::set<size_t> BtcPayProofInputs(const CTransaction& tx)
{
    std::set<size_t> inputs;
    for (size_t i = 0; i < tx.vin.size() && i < tx.witness.vtxinwit.size(); ++i) {
        if (tx.vin[i].m_is_pegin) continue;
        for (const auto& item : tx.witness.vtxinwit[i].m_pegin_witness.stack) {
            if (!item.empty() && item[0] == BtcPayment::RECORD_PAYMENT) inputs.insert(i);
        }
    }
    return inputs;
}

//! Keep the witness `mtx` has on input `i` when that input passes on its own.
bool BtcPayChoose(CChainState& cs, BtcPayWaiting& waiting, const CMutableTransaction& mtx, size_t i)
{
    const CTransaction tx(mtx);
    if (!BtcPayInputPasses(cs, tx, i)) return false;
    waiting.chosen[i] = mtx.witness.vtxinwit[i];
    return true;
}

//! Once every proof-carrying input of the claim has a witness that passes, the
//! claim with all of them, submitted. A refusal drops the input just chosen, so
//! the search goes on with that input's next candidate.
bool BtcPaySubmitChosen(CChainState& cs, const uint256& txid, BtcPayWaiting& waiting, const CTransactionRef& base,
                        size_t last, const char* what)
{
    CMutableTransaction mtx(*base);
    for (size_t i : BtcPayProofInputs(*base)) {
        const auto c = waiting.chosen.find(i);
        if (c == waiting.chosen.end()) return false;
        mtx.witness.vtxinwit[i] = c->second;
    }
    if (TrySubmit(cs, MakeTransactionRef(std::move(mtx)), txid, what)) return true;
    waiting.chosen.erase(last);
    return false;
}

//! Input `w.input` of the claim `w` names, completed by output `j` of `cand` (in
//! block `block` at `height` of Bitcoin's best chain): a fresh proof of it, the
//! witness item that named the old output now naming this one. Kept when that
//! input then passes, and the claim submitted once every proof-carrying input
//! has a witness that passes. The block's contents must be in the per-block cache.
bool TryCandidate(BtcPayAttacher& a, CChainState& cs, const uint256& txid, BtcPayWaiting& waiting, const BtcPayWant& w,
                  const Sidechain::Bitcoin::CTransactionRef& cand, int height, const uint256& block, size_t j)
{
    CMutableTransaction mtx(*w.variant);
    const std::pair<int, uint256> where{height, block};
    const auto record = FreshRecordAt(a, cs, mtx.vin[w.input].prevout, *cand, &where);
    if (!record) return false;
    for (auto& item : mtx.witness.vtxinwit[w.input].m_pegin_witness.stack) {
        if (!item.empty() && item[0] == BtcPayment::RECORD_PAYMENT) item = *record;
    }
    auto& stack = mtx.witness.vtxinwit[w.input].scriptWitness.stack;
    const std::vector<unsigned char> named = CScriptNum((int64_t)j).getvch();
    size_t nargs = stack.size() >= 2 ? stack.size() - 2 : 0;
    if (stack.size() >= 2 && !stack.back().empty() && stack.back()[0] == ANNEX_TAG && nargs > 0) --nargs;
    for (size_t k = 0; k < nargs; ++k) {
        if (stack[k] == w.index_item) stack[k] = named;
    }
    if (!BtcPayChoose(cs, waiting, mtx, w.input)) {
        LogPrint(BCLog::MEMPOOL, "BtcPayment: re-attach of %s: output %u of %s does not open input %u\n", txid.ToString(),
                 (unsigned)j, cand->GetHash().ToString(), (unsigned)w.input);
        return false;
    }
    return BtcPaySubmitChosen(cs, txid, waiting, w.variant, w.input, "a searched");
}

//! The claim's own proofs, input by input: each as the held transaction carries it, then
//! each with a fresh proof of its own payment. What passes is kept for the
//! search of the other inputs. Once per pair of tips.
bool BtcPayTryOwn(BtcPayAttacher& a, CChainState& cs, const uint256& txid, BtcPayWaiting& waiting,
                  const std::vector<CTransactionRef>& variants)
{
    if (variants.empty()) return false;
    const std::set<size_t> inputs = BtcPayProofInputs(*variants[0]);
    if (inputs.size() < 2) return false;   // one input: the held and the fresh proof above already tried it
    for (const bool fresh : {false, true}) {
        for (const CTransactionRef& v : variants) {
            for (size_t i : inputs) {
                if (waiting.chosen.count(i) || i >= v->witness.vtxinwit.size()) continue;
                CheckBtcPayBudget(a);
                CMutableTransaction mtx(*v);
                if (fresh) {
                    bool rebuilt = false;
                    for (auto& item : mtx.witness.vtxinwit[i].m_pegin_witness.stack) {
                        if (item.empty() || item[0] != BtcPayment::RECORD_PAYMENT) continue;
                        BtcPayment::Proof old;
                        std::string why;
                        if (!BtcPayment::ParsePaymentRecord(item, old, why)) break;
                        const auto rec = FreshRecordFor(a, cs, mtx.vin[i].prevout, *old.tx);
                        if (!rec) break;
                        item = *rec;
                        rebuilt = true;
                    }
                    if (!rebuilt) continue;
                }
                if (BtcPayChoose(cs, waiting, mtx, i) &&
                    BtcPaySubmitChosen(cs, txid, waiting, v, i, fresh ? "a fresh own" : "an own")) {
                    return true;
                }
            }
        }
    }
    return false;
}
//! What a held claim names, read once from its held transaction: the payments its
//! proofs prove (with the height each proof declares), the outputs the search
//! looks for, and the lowest floor it carries, to which its own search reaches
//! below the shared window (INT_MAX when it carries none).
struct BtcPayClaimInfo {
    std::vector<std::pair<uint256, uint32_t>> payments;
    std::vector<BtcPayWant> wants;
    int low{std::numeric_limits<int>::max()};
};
std::map<uint256, BtcPayClaimInfo> g_btcpay_info;

BtcPayClaimInfo ClaimInfoOf(const std::vector<CTransactionRef>& variants)
{
    BtcPayClaimInfo info;
    for (const auto& v : variants) {
        for (auto& want : WantsOf(v)) info.wants.push_back(std::move(want));
        for (size_t i = 0; i < v->vin.size() && i < v->witness.vtxinwit.size(); ++i) {
            BtcPayment::Records records;
            std::string why;
            if (v->vin[i].m_is_pegin ||
                !BtcPayment::ParseRecords(v->witness.vtxinwit[i].m_pegin_witness.stack, records, why)) continue;
            if (records.floor) info.low = std::min<int>(info.low, (int)*records.floor);   // a claim carrying a floor: down to it
            if (records.proof) info.payments.emplace_back(records.proof->tx->GetHash(), records.proof->height);
        }
    }
    return info;
}

//! Whether a held claim may still complete at the current tips: a payment its
//! proofs prove may still be on Bitcoin's best chain (it is in the recent
//! blocks, or older than them and so not known to be gone), or the search found
//! a candidate in the window paying a script it names. Read from what this
//! tick's lookups already hold; asks the daemon nothing.
bool ClaimMayComplete(const BtcPayAttacher& a, const BtcPayClaimInfo& info)
{
    for (const auto& [payment, height] : info.payments) {
        if ((int)height <= a.btc_height - BTCPAY_RECENT_BLOCKS) return true;
        if (a.recent && a.recent->count(payment)) return true;
    }
    for (const BtcPayWant& w : info.wants) {
        const auto f = a.found.find(w.spk_hash);
        if (f == a.found.end()) continue;
        for (const auto& cand : f->second) {
            if (cand.tx->GetHash() == w.proven_tx) continue;
            const auto hdr = a.headers.find(cand.height);
            if (hdr != a.headers.end() && hdr->second.GetHash() == cand.block) return true;
        }
    }
    return false;
}

//! The search below the shared window for one claim carrying a floor: its own
//! scripts only, newest block first, each block's candidates tried as soon as it
//! is read, the budget checked before every block and every candidate. The
//! blocks read are not kept: each one's cache entry goes once its candidates
//! are tried. Returns whether the claim was re-attached.
bool SearchBelowWindow(BtcPayAttacher& a, CChainState& cs, const uint256& txid, const BtcPayClaimInfo& info,
                       BtcPayWaiting& waiting, unsigned& candidates)
{
    const int top = a.btc_height - BTCPAY_SEARCH_BLOCKS;   // the highest block below the shared window
    const int bottom = std::max({info.low, 1, a.btc_height - (int)BtcPayment::MAX_LINKS + 1});
    if (bottom > top || info.wants.empty()) return false;
    // Go on from the last block read while it is still on Bitcoin's best chain.
    if (waiting.deep_last.first >= 0) {
        ReadBtcHeaders(a, {waiting.deep_last.first});
        if (a.headers.at(waiting.deep_last.first).GetHash() != waiting.deep_last.second) {
            waiting.deep_last = {-1, uint256()};
            waiting.deep_complete = false;
            waiting.deep_tried.clear();
        }
    }
    if (waiting.deep_complete) return false;
    std::set<uint256> look;
    for (const BtcPayWant& w : info.wants) look.insert(w.spk_hash);
    int next = waiting.deep_last.first >= 0 ? std::min(waiting.deep_last.first - 1, top) : top;
    unsigned read = 0;
    bool done = false;
    const auto log_read = [&] {
        if (read) {
            LogPrint(BCLog::MEMPOOL, "BtcPayment: searched %u Bitcoin block(s) below the shared window for %s, down to %d; %u block(s) cached\n",
                     read, txid.ToString(), next + 1, (unsigned)a.block_txids.size());
        }
    };
    try {
        for (; next >= bottom && !done; --next) {
            std::vector<int> batch;
            for (int h = next; h >= std::max(bottom, next - 255); --h) batch.push_back(h);
            ReadBtcHeaders(a, batch);
            CheckBtcPayBudget(a);
            const uint256 bh = a.headers.at(next).GetHash();
            const auto block = ReadBtcBlock(bh);
            ++read;
            if (block) {
                std::vector<std::pair<Sidechain::Bitcoin::CTransactionRef, uint256>> hits;
                MatchBtcBlock(*block, look, [&](const uint256& h, const Sidechain::Bitcoin::CTransactionRef& tx) {
                    hits.emplace_back(tx, h);
                });
                if (!hits.empty()) {
                    CacheBtcBlock(a, *block, bh, next);
                    for (const BtcPayWant& w : info.wants) {
                        for (const auto& [tx, h] : hits) {
                            if (done || h != w.spk_hash || tx->GetHash() == w.proven_tx || waiting.chosen.count(w.input)) continue;
                            for (size_t j = 0; j < tx->vout.size() && !done && !waiting.chosen.count(w.input); ++j) {
                                if (tx->vout[j].scriptPubKey != w.spk) continue;
                                if (!waiting.deep_tried.emplace(tx->GetHash(), w.input * 65536 + j).second) continue;
                                CheckBtcPayBudget(a);
                                ++candidates;
                                done = TryCandidate(a, cs, txid, waiting, w, tx, next, bh, j);
                            }
                        }
                    }
                    a.block_txids.erase(bh);
                    a.block_meta.erase(bh);
                }
            }
            waiting.deep_last = {next, bh};
        }
    } catch (...) {
        log_read();
        throw;
    }
    if (next < bottom) waiting.deep_complete = true;
    log_read();
    return done;
}
} // namespace

void BtcPaymentReattachTick(ChainstateManager& chainman)
{
    BtcPayEarlyTick(chainman);
    CChainState& cs = chainman.ActiveChainstate();
    if (!cs.GetMempool()) return;
    CTxMemPool& pool = *cs.GetMempool();
    uint256 seq_tip;
    uint64_t pool_sequence;
    {
        LOCK2(cs_main, pool.cs);
        const CBlockIndex* tip = cs.m_chain.Tip();
        if (!tip || !Params().GetConsensus().BtcPaymentActiveAt(tip->nHeight + 1)) return;
        seq_tip = tip->GetBlockHash();
        pool_sequence = pool.GetSequence();
    }
    BtcPayAttacher& a = g_btcpay_attacher;
    // A waiting claim whose lock coin is spent on the active chain can never be
    // mined on it: forgotten on the next sweep. In chunks,
    // the chain lock released between them. A lock coin that another waiting
    // claim creates is not spent but not made yet, so a chain of claims a
    // reorganization evicted waits together; the child of a displaced claim
    // does not, since that claim cannot be mined while the block that displaced
    // it stands. A displaced claim is kept while its
    // lock coin is spent, and is not tried while any coin it spends (a lock
    // coin or another: a branch that replaced the displacing block may have
    // spent one) is spent on the active chain. Once every one is unspent, or
    // made by a pooled transaction, it is tried; a pooled transaction spending
    // one is left to the mempool's replacement rules at the try (a refund the
    // undo returned to the mempool, which the claim replaces). The sweep never
    // gives it back its fee's rank: it keeps the displaced rank until a try
    // puts it in the mempool, so a claim that cannot be mined never ranks above
    // one that can, whatever spends its coins.
    std::map<uint256, CTransactionRef> may_return;
    std::set<COutPoint> available;
    {
        // Rebuild on every tick: eviction and expiry can remove an ancestor
        // without either chain tip changing.
        std::vector<std::pair<uint256, std::vector<COutPoint>>> held;
        //! Displaced claims -> the coins they spend without a record.
        std::map<uint256, std::vector<COutPoint>> displaced;
        //! Waiting claims that are not displaced: what a chained claim waits on.
        {
            LOCK(g_btcpay_pending_mutex);
            held.reserve(g_btcpay_pending.size());
            for (const auto& [txid, p] : g_btcpay_pending) {
                held.emplace_back(txid, p.locks);
                if (!p.displaced_by_block) {
                    // So do the transactions kept to follow it back: a claim
                    // whose lock a plain transaction in the middle of a chain
                    // makes waits with the claim that transaction follows.
                    if (p.tx) may_return.emplace(txid, p.tx);
                    for (const CTransactionRef& d : p.dependents) may_return.emplace(d->GetHash(), d);
                    continue;
                }
                std::vector<COutPoint>& others = displaced[txid];
                const CTransactionRef& tx = p.tx;
                if (!tx) continue;
                for (const CTxIn& in : tx->vin) {
                    if (in.m_is_pegin || std::find(p.locks.begin(), p.locks.end(), in.prevout) != p.locks.end()) continue;
                    others.push_back(in.prevout);
                }
            }
        }
        int64_t longest_us = 0;
        const int64_t sweep_start = GetTimeMicros();
        // Snapshot actual outpoints, including output bounds in the mempool
        // view. Mempool conflicts remain subject to normal replacement policy.
        std::set<COutPoint> needed;
        for (const auto& [id, tx] : may_return) {
            for (const auto& in : tx->vin) if (!in.m_is_pegin) needed.insert(in.prevout);
        }
        for (const auto& [id, locks] : held) needed.insert(locks.begin(), locks.end());
        for (const auto& [id, others] : displaced) needed.insert(others.begin(), others.end());
        constexpr size_t SWEEP_CHUNK = 500;
        auto coin = needed.begin();
        while (coin != needed.end()) {
            LOCK2(cs_main, pool.cs);
            if (cs.m_chain.Tip()->GetBlockHash() != seq_tip) return;
            const int64_t held_from = GetTimeMicros();
            CCoinsViewMemPool view(&cs.CoinsTip(), pool);
            for (size_t n = 0; n < SWEEP_CHUNK && coin != needed.end(); ++n, ++coin) {
                Coin found;
                if (view.GetCoin(*coin, found) && !found.IsSpent() && !found.out.scriptPubKey.IsUnspendable()) {
                    available.insert(*coin);
                }
            }
            longest_us = std::max(longest_us, GetTimeMicros() - held_from);
        }
        const auto live_order = BtcPayment::LiveWaitingOrder(may_return, available, {});
        const std::set<uint256> live(live_order.begin(), live_order.end());
        for (auto it = may_return.begin(); it != may_return.end();) {
            if (!live.count(it->first)) it = may_return.erase(it); else ++it;
        }
        a.untried.clear();
        size_t forgotten = 0;
        for (size_t at = 0; at < held.size(); at += SWEEP_CHUNK) {
            std::vector<std::pair<uint256, COutPoint>> spent;
            std::vector<uint256> freed;
            std::vector<std::pair<uint256, COutPoint>> other_spent;
            {
                LOCK2(cs_main, pool.cs);
                const int64_t held_from = GetTimeMicros();
                if (cs.m_chain.Tip()->GetBlockHash() != seq_tip) return;
                // A moving mempool must not cause a false prune or prevent
                // retries indefinitely. Defer pruning until a stable snapshot.
                if (pool.GetSequence() != pool_sequence) break;
                const auto gone = [&](const COutPoint& o) { return !available.count(o); };
                for (size_t k = at; k < std::min(held.size(), at + SWEEP_CHUNK); ++k) {
                    bool any_spent = false;
                    if (!displaced.count(held[k].first) && !live.count(held[k].first)) {
                        spent.emplace_back(held[k].first, held[k].second.empty() ? COutPoint() : held[k].second.front());
                        continue;
                    }
                    if (!displaced.count(held[k].first)) continue;
                    for (const COutPoint& lock : held[k].second) {
                        if (gone(lock)) {
                            spent.emplace_back(held[k].first, lock);
                            any_spent = true;
                            break;
                        }
                    }
                    const auto d = displaced.find(held[k].first);
                    if (any_spent || d == displaced.end()) continue;
                    const auto other = std::find_if(d->second.begin(), d->second.end(), gone);
                    if (other == d->second.end()) {
                        freed.push_back(held[k].first);
                    } else {
                        other_spent.emplace_back(held[k].first, *other);
                    }
                }
                longest_us = std::max(longest_us, GetTimeMicros() - held_from);
            }
            LOCK2(cs_main, pool.cs);
            if (cs.m_chain.Tip()->GetBlockHash() != seq_tip) return;
            if (pool.GetSequence() != pool_sequence) break;
            LOCK(g_btcpay_pending_mutex);
            for (const uint256& txid : freed) {
                if (auto p = g_btcpay_pending.find(txid); p != g_btcpay_pending.end()) {
                    LogPrint(BCLog::MEMPOOL, "BtcPayment: %s to be tried: the coins it spends are unspent on the active chain; it keeps the displaced rank until it is back in the mempool\n",
                             txid.ToString());
                }
            }
            for (const auto& [txid, other] : other_spent) {
                LogPrint(BCLog::MEMPOOL, "BtcPayment: %s stays displaced: its lock coins are unspent on the active chain, but %s, which it spends without a record, is spent there\n",
                         txid.ToString(), other.ToString());
                a.untried.insert(txid);
            }
            for (const auto& [txid, lock] : spent) {
                if (displaced.count(txid)) {
                    // Held while the block that displaced it stands; not tried.
                    a.untried.insert(txid);
                    continue;
                }
                ++forgotten;
                LogPrint(BCLog::MEMPOOL, "BtcPayment: %s no longer waits: its lock coin %s or another input has no live source on the active chain, in the mempool or among waiting parents\n",
                         txid.ToString(), lock.ToString());
                BtcPaymentForget(txid);
            }
        }
        if (!held.empty()) {
            LogPrint(BCLog::BENCH, "BtcPayment: lock-coin sweep of %u waiting claim(s) in %u chunk(s): %.2f ms, the chain lock held at most %.2f ms at a time; %u forgotten\n",
                     (unsigned)held.size(),
                     (unsigned)((held.size() + SWEEP_CHUNK - 1) / SWEEP_CHUNK), (GetTimeMicros() - sweep_start) * 0.001,
                     longest_us * 0.001, (unsigned)forgotten);
        }
    }
    // Highest fee per virtual byte first, displaced claims among the others by
    // their fee: the try order. The fee orders the tries only; the eviction
    // order is the rank, where a displaced claim stays below every other.
    std::vector<uint256> order;
    std::set<uint256> pending;
    {
        LOCK(g_btcpay_pending_mutex);
        std::vector<std::tuple<double, uint64_t, uint256>> by_fee;
        by_fee.reserve(g_btcpay_pending.size());
        for (const auto& [txid, p] : g_btcpay_pending) by_fee.emplace_back(p.rate, p.order, txid);
        std::sort(by_fee.begin(), by_fee.end(), [](const auto& x, const auto& y) {
            return std::tie(std::get<0>(x), std::get<1>(x)) > std::tie(std::get<0>(y), std::get<1>(y));
        });
        order.reserve(by_fee.size());
        for (const auto& e : by_fee) order.push_back(std::get<2>(e));
        pending.insert(order.begin(), order.end());
    }
    {
        const auto parents_first = BtcPayment::LiveWaitingOrder(may_return, available, order);
        std::vector<uint256> live_pending;
        for (const auto& id : parents_first) if (pending.count(id)) live_pending.push_back(id);
        auto next = live_pending.begin();
        std::vector<uint256> sorted;
        sorted.reserve(order.size());
        for (const auto& id : order) {
            if (!may_return.count(id)) sorted.push_back(id);
            else if (next != live_pending.end()) sorted.push_back(*next++);
        }
        order = std::move(sorted);
    }
    for (auto t = a.tried.begin(); t != a.tried.end();) {
        if (!pending.count(t->first)) t = a.tried.erase(t); else ++t;
    }
    for (auto t = a.progress.begin(); t != a.progress.end();) {
        if (!pending.count(t->first)) t = a.progress.erase(t); else ++t;
    }
    for (auto t = g_btcpay_info.begin(); t != g_btcpay_info.end();) {
        if (!pending.count(t->first)) t = g_btcpay_info.erase(t); else ++t;
    }
    for (auto w = g_btcpay_waiting.begin(); w != g_btcpay_waiting.end();) {
        if (!pending.count(w->first)) w = g_btcpay_waiting.erase(w); else ++w;
    }
    if (pending.empty()) return;
    const int64_t started = GetTimeMillis();
    const int64_t deadline = started + BTCPAY_TICK_BUDGET_MS;
    a.deadline = deadline;
    unsigned worked = 0;
    unsigned candidates = 0;
    // One line per tick that did work: how long it took, and whether it stopped
    // at its budget (it goes on next tick from what it cached).
    const auto report = [&](const char* how) {
        if (worked || candidates) {
            LogPrint(BCLog::MEMPOOL, "BtcPayment: re-attach tick %d ms, %u claim(s) tried, %u candidate(s)%s\n",
                     GetTimeMillis() - started, worked, candidates, how);
        }
    };
    try {
        const uint256 best = uint256S(BtcRpc("getbestblockhash", UniValue(UniValue::VARR)).get_str());
        if (best != a.btc_tip) {
            // A new Bitcoin tip: every lookup is made again, once.
            a.btc_tip = best;
            a.btc_height = BtcRpc("getblockcount", UniValue(UniValue::VARR)).get_int();
            a.where.clear();
            a.lookup_next.clear();
            a.recent.reset();
            a.headers.clear();
        }
    } catch (const std::exception&) {
        return;
    }
    // One search window: a claim waits while the search covers the blocks a
    // payment for it can be in, from a window below the height it was first
    // held at to a window above it; then it is forgotten.
    {
        LOCK(g_btcpay_pending_mutex);
        std::vector<uint256> expired;
        for (auto& [txid, p] : g_btcpay_pending) {
            if (p.first_seen < 0) p.first_seen = a.btc_height;
            else if (a.btc_height - p.first_seen >= BTCPAY_PENDING_WINDOW) expired.push_back(txid);
        }
        for (const uint256& txid : expired) {
            LogPrint(BCLog::MEMPOOL, "BtcPayment: %s no longer waits: not re-attached in %d Bitcoin blocks\n",
                     txid.ToString(), BTCPAY_PENDING_WINDOW);
            BtcPaymentForget(txid);
            pending.erase(txid);
        }
    }
    const auto variants_of = [&](const uint256& txid) {
        std::vector<CTransactionRef> variants;
        LOCK(g_btcpay_pending_mutex);
        if (auto p = g_btcpay_pending.find(txid); p != g_btcpay_pending.end() && p->second.tx) {
            variants.push_back(p->second.tx);
        }
        return variants;
    };
    // What each claim names, the recent blocks, and the scan for every script a
    // held claim names: all kept across ticks, the budget checked throughout.
    try {
        for (const uint256& txid : order) {
            if (!pending.count(txid) || g_btcpay_info.count(txid)) continue;
            CheckBtcPayBudget(a);
            g_btcpay_info.emplace(txid, ClaimInfoOf(variants_of(txid)));
        }
        RecentTxids(a);
        std::vector<BtcPayWant> wants;
        for (const auto& [txid, info] : g_btcpay_info) {
            wants.insert(wants.end(), info.wants.begin(), info.wants.end());
        }
        if (!wants.empty()) SearchPaidScripts(a, wants);
    } catch (const std::exception& e) {
        LogPrint(BCLog::MEMPOOL, "BtcPayment: re-attach lookups: %s\n", e.what());
        return report(", the lookups go on next tick");
    }
    // A claim that may still complete is tried before every claim that cannot:
    // claims nobody can satisfy never use up a tick ahead of one that can.
    std::vector<uint256> may, cannot;
    for (const uint256& txid : order) {
        if (!pending.count(txid) || a.untried.count(txid)) continue;
        (ClaimMayComplete(a, g_btcpay_info.at(txid)) ? may : cannot).push_back(txid);
    }
    const auto ready = [&](const uint256& txid) {
        const auto variants = variants_of(txid);
        if (variants.empty()) return false;
        LOCK2(cs_main, pool.cs);
        if (pool.exists(GenTxid::Txid(txid))) return true;
        CCoinsViewMemPool view(&cs.CoinsTip(), pool);
        const CTransaction& tx = *variants.front();
        const auto proofs = BtcPayProofInputs(tx);
        for (size_t i = 0; i < tx.vin.size(); ++i) {
            if (tx.vin[i].m_is_pegin) continue;
            Coin coin;
            if (!view.GetCoin(tx.vin[i].prevout, coin) || coin.IsSpent()) return false;
            // Existing relay policy requires a confirmed proof-bearing coin.
            if (proofs.count(i) && coin.nHeight == MEMPOOL_HEIGHT) return false;
        }
        return true;
    };
    const auto state = std::make_pair(a.btc_tip, seq_tip);
    for (const std::vector<uint256>* group : {&may, &cannot}) {
        for (const uint256& txid : *group) {
            if (ShutdownRequested() || GetTimeMillis() > deadline) return report(", stopped at its budget");
            if (!ready(txid)) continue;
            if (auto t = a.tried.find(txid); t != a.tried.end() && t->second == state) continue;
            ++worked;
            if (WITH_LOCK(pool.cs, return pool.exists(GenTxid::Txid(txid)))) {
                // Someone else submitted it: its dependents follow it as well,
                // and are announced (whoever submitted the claim announced it).
                BtcPayRelay(WITH_LOCK(cs_main, return BtcPaymentRestoreDependents(cs, txid)));
                LOCK(g_btcpay_pending_mutex);
                BtcPaymentNotWaiting(txid);
                pending.erase(txid);
                continue;
            }
            const std::vector<CTransactionRef> variants = variants_of(txid);
            bool done = false;
            // The held transaction first, as it is: no Bitcoin daemon is asked.
            // Then with a fresh proof of the payments it names. The budget is
            // checked before every step, and a tick it stops goes on from that step.
            BtcPayClaimProgress& prog = a.progress[txid];
            if (prog.state != state) {
                prog.state = state;
                prog.step = 0;
            }
            const size_t nvar = variants.size();
            try {
                for (; prog.step < 2 * nvar && !done; ++prog.step) {
                    CheckBtcPayBudget(a);
                    const CTransactionRef& v = variants[prog.step % nvar];
                    if (prog.step < nvar) {
                        done = TrySubmit(cs, v, txid, "a stored");
                    } else {
                        const auto fresh = FreshVariant(a, cs, v);
                        if (fresh && (*fresh)->GetWitnessHash() != v->GetWitnessHash()) done = TrySubmit(cs, *fresh, txid, "a fresh");
                    }
                }
            } catch (const std::exception& e) {
                // The budget or the daemon, not the claim: it goes on next tick.
                LogPrint(BCLog::MEMPOOL, "BtcPayment: re-attach of %s: %s\n", txid.ToString(), e.what());
                return report(", stopped at its budget");
            }
            a.tried[txid] = state;
            a.progress.erase(txid);
            if (done) {
                LOCK(g_btcpay_pending_mutex);
                BtcPaymentNotWaiting(txid);
                pending.erase(txid);
            } else {
                // Kept for the search by paid script, which runs once every claim
                // of its group has been tried at these tips.
                g_btcpay_waiting[txid];
            }
        }
        // The held proof failed both ways: try every transaction the scan found
        // paying a script that proof names at an output its witness names. The
        // node cannot tell the buyer's payment from the seller's (same script,
        // same amount), so which proof was pooled must not decide; within the
        // window this finds the buyer's payment whatever was pooled. A witness
        // naming no output gives the search nothing to look for (doc 6.2).
        for (const uint256& txid : *group) {
            if (!pending.count(txid)) continue;
            const auto wit = g_btcpay_waiting.find(txid);
            if (wit == g_btcpay_waiting.end()) continue;
            BtcPayWaiting& waiting = wit->second;
            if (ShutdownRequested() || GetTimeMillis() > deadline) return report(", stopped at its budget");
            if (waiting.searched == state || !ready(txid)) continue;
            if (waiting.tried_at != state) {
                waiting.tried.clear();
                waiting.tried_at = state;
            }
            bool done = false;
            // A claim proving payments on several inputs: what was found for
            // each input is kept while it still passes, and the claim's own
            // proofs are tried input by input, so the search below only has to
            // complete the inputs still missing.
            const std::vector<CTransactionRef> held = variants_of(txid);
            try {
                if (waiting.chosen_at != state) {
                    waiting.chosen_at = state;
                    for (auto c = waiting.chosen.begin(); c != waiting.chosen.end();) {
                        CMutableTransaction mtx(held.empty() ? CMutableTransaction() : CMutableTransaction(*held[0]));
                        bool keep = !held.empty() && c->first < mtx.witness.vtxinwit.size();
                        if (keep) {
                            mtx.witness.vtxinwit[c->first] = c->second;
                            keep = BtcPayInputPasses(cs, CTransaction(mtx), c->first);
                        }
                        c = keep ? std::next(c) : waiting.chosen.erase(c);
                    }
                }
                if (waiting.own_at != state) {
                    CheckBtcPayBudget(a);
                    done = BtcPayTryOwn(a, cs, txid, waiting, held);
                    waiting.own_at = state;
                }
            } catch (const std::exception& e) {
                LogPrint(BCLog::MEMPOOL, "BtcPayment: re-attach of %s: %s\n", txid.ToString(), e.what());
                return report(", the search goes on next tick");   // the budget or the daemon
            }
            for (const BtcPayWant& w : g_btcpay_info.at(txid).wants) {
                if (done) break;
                if (waiting.chosen.count(w.input)) continue;   // this input already has a witness that passes
                const auto f = a.found.find(w.spk_hash);
                if (f == a.found.end()) continue;
                // Every output paying the script is a candidate, largest first. Not
                // only those paying at least the stored proof's value: the node does
                // not know the price the script asks, and a seller paying itself a
                // little more would otherwise hide the buyer's exact payment. Only
                // transactions of the window's blocks on Bitcoin's best chain:
                // where each is was recorded by the scan, so no daemon call locates it.
                std::vector<std::tuple<CAmount, BtcPayFound, size_t>> cands;
                for (const auto& cand : f->second) {
                    if (cand.tx->GetHash() == w.proven_tx) continue; // tried above, with a fresh proof
                    const auto hdr = a.headers.find(cand.height);
                    if (hdr == a.headers.end() || hdr->second.GetHash() != cand.block) continue;
                    for (size_t j = 0; j < cand.tx->vout.size(); ++j) {
                        if (cand.tx->vout[j].scriptPubKey == w.spk) cands.emplace_back(cand.tx->vout[j].nValue, cand, j);
                    }
                }
                std::stable_sort(cands.begin(), cands.end(), [](const auto& l, const auto& r) { return std::get<0>(l) > std::get<0>(r); });
                for (const auto& [value, cand, j] : cands) {
                    if (done || waiting.chosen.count(w.input)) break;
                    if (waiting.tried.count({cand.tx->GetHash(), w.input * 65536 + j})) continue;
                    try {
                        CheckBtcPayBudget(a);   // per candidate; the next tick goes on with the next one
                        waiting.tried.emplace(cand.tx->GetHash(), w.input * 65536 + j);
                        ++candidates;
                        done = TryCandidate(a, cs, txid, waiting, w, cand.tx, cand.height, cand.block, j);
                    } catch (const std::exception& e) {
                        LogPrint(BCLog::MEMPOOL, "BtcPayment: re-attach of %s: %s\n", txid.ToString(), e.what());
                        return report(", the search goes on next tick");   // the budget or the daemon
                    }
                }
                if (done) break;
            }
            waiting.searched = state;
            if (done) {
                LOCK(g_btcpay_pending_mutex);
                BtcPaymentNotWaiting(txid);
                pending.erase(txid);
            }
        }
    }
    // Below the shared window: each claim carrying a floor under it, its own
    // scripts only, once every claim has been served the shared window at these
    // tips. One claim's floor never widens the search for any other.
    for (const std::vector<uint256>* group : {&may, &cannot}) {
        for (const uint256& txid : *group) {
            if (!pending.count(txid)) continue;
            const auto wit = g_btcpay_waiting.find(txid);
            if (wit == g_btcpay_waiting.end() || wit->second.searched != state) continue;
            const BtcPayClaimInfo& info = g_btcpay_info.at(txid);
            if (info.low > a.btc_height - BTCPAY_SEARCH_BLOCKS) continue;
            if (ShutdownRequested() || GetTimeMillis() > deadline) return report(", stopped at its budget");
            if (!ready(txid)) continue;
            bool done = false;
            try {
                done = SearchBelowWindow(a, cs, txid, info, wit->second, candidates);
            } catch (const std::exception& e) {
                LogPrint(BCLog::MEMPOOL, "BtcPayment: re-attach of %s: %s\n", txid.ToString(), e.what());
                return report(", the search below the window goes on next tick");
            }
            if (done) {
                LOCK(g_btcpay_pending_mutex);
                BtcPaymentNotWaiting(txid);
                pending.erase(txid);
            }
        }
    }
    report("");
}
