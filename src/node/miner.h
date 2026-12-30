// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_MINER_H
#define BITCOIN_NODE_MINER_H

#include <primitives/block.h>
#include <pubkey.h>
#include <txmempool.h>

#include <functional>
#include <memory>
#include <optional>
#include <tuple>
#include <set>
#include <stdint.h>

#include <boost/multi_index/ordered_index.hpp>
#include <boost/multi_index_container.hpp>

class ChainstateManager;
class CBlockIndex;
class CKey;
struct PosRecordState;
class CChainParams;
class CScript;

namespace Consensus { struct Params; };

namespace node {
class FeeDripTracker;
struct FeeDripCandidate;

static const bool DEFAULT_PRINTPRIORITY = false;

/** Weight BlockAssembler holds back for the coinbase before it selects anything.
 *  Named because anyone projecting what fits in the next block has to start from
 *  the same figure; starting from zero promises a whole coinbase more room than
 *  the block will have. */
static constexpr size_t COINBASE_RESERVED_WEIGHT = 4000;

struct CBlockTemplate
{
    CBlock block;
    std::vector<CAmount> vTxFees;
    std::vector<int64_t> vTxSigOpsCost;
    std::vector<unsigned char> vchCoinbaseCommitment;
};

// Container for tracking updates to ancestor feerate as we include (parent)
// transactions in a block
struct CTxMemPoolModifiedEntry {
    explicit CTxMemPoolModifiedEntry(CTxMemPool::txiter entry)
    {
        iter = entry;
        nSizeWithAncestors = entry->GetSizeWithAncestors();
        discountSizeWithAncestors = entry->GetDiscountSizeWithAncestors();
        nModFeesWithAncestors = entry->GetModFeesWithAncestorsWide();
        nSigOpCostWithAncestors = entry->GetSigOpCostWithAncestors();
    }

    CAmount GetModifiedFee() const { return iter->GetModifiedFee(); }
    uint64_t GetSizeWithAncestors() const { return nSizeWithAncestors; }
    uint64_t GetDiscountSizeWithAncestors() const { return discountSizeWithAncestors; }
    //! Held at the bounds of a CAmount, as the mempool entry's own getter.
    CValue GetModFeesWithAncestors() const { return CValue(ClampFeeTotal(nModFeesWithAncestors)); }
    size_t GetTxSize() const { return iter->GetTxSize(); }
    size_t GetDiscountTxSize() const { return iter->GetDiscountTxSize(); }
    const CTransaction& GetTx() const { return iter->GetTx(); }

    CTxMemPool::txiter iter;
    uint64_t nSizeWithAncestors;
    uint64_t discountSizeWithAncestors;
    //! Exact, as the mempool entry keeps it: what an ancestor taken into the
    //! block takes off is what it put in.
    __int128 nModFeesWithAncestors;
    int64_t nSigOpCostWithAncestors;
};

/** Comparator for CTxMemPool::txiter objects.
 *  It simply compares the internal memory address of the CTxMemPoolEntry object
 *  pointed to. This means it has no meaning, and is only useful for using them
 *  as key in other indexes.
 */
struct CompareCTxMemPoolIter {
    bool operator()(const CTxMemPool::txiter& a, const CTxMemPool::txiter& b) const
    {
        return &(*a) < &(*b);
    }
};

struct modifiedentry_iter {
    typedef CTxMemPool::txiter result_type;
    result_type operator() (const CTxMemPoolModifiedEntry &entry) const
    {
        return entry.iter;
    }
};

// A comparator that sorts transactions based on number of ancestors.
// This is sufficient to sort an ancestor package in an order that is valid
// to appear in a block.
struct CompareTxIterByAncestorCount {
    bool operator()(const CTxMemPool::txiter& a, const CTxMemPool::txiter& b) const
    {
        if (a->GetCountWithAncestors() != b->GetCountWithAncestors()) {
            return a->GetCountWithAncestors() < b->GetCountWithAncestors();
        }
        return CompareIteratorByHash()(a, b);
    }
};

typedef boost::multi_index_container<
    CTxMemPoolModifiedEntry,
    boost::multi_index::indexed_by<
        boost::multi_index::ordered_unique<
            modifiedentry_iter,
            CompareCTxMemPoolIter
        >,
        // sorted by modified ancestor fee rate
        boost::multi_index::ordered_non_unique<
            // Reuse same tag from CTxMemPool's similar index
            boost::multi_index::tag<ancestor_score>,
            boost::multi_index::identity<CTxMemPoolModifiedEntry>,
            CompareTxMemPoolEntryByAncestorFee
        >,
        // ELEMENTS
        boost::multi_index::ordered_non_unique<
            boost::multi_index::tag<confidential_score>,
            boost::multi_index::identity<CTxMemPoolModifiedEntry>,
            CompareTxMemPoolEntryByConfidentialFee
        >
    >
> indexed_modified_transaction_set;

typedef indexed_modified_transaction_set::nth_index<0>::type::iterator modtxiter;
typedef indexed_modified_transaction_set::index<ancestor_score>::type::iterator modtxscoreiter;
typedef indexed_modified_transaction_set::index<confidential_score>::type::iterator modconftxscoreiter; // ELEMENTS

struct update_for_parent_inclusion
{
    explicit update_for_parent_inclusion(CTxMemPool::txiter it) : iter(it) {}

    void operator() (CTxMemPoolModifiedEntry &e)
    {
        // The ancestor's modified fee, as it entered the total: its fee value
        // alone left any prioritisation it carries in the package.
        e.nModFeesWithAncestors -= iter->GetModifiedFeeWide();
        e.nSizeWithAncestors -= iter->GetTxSize();
        e.discountSizeWithAncestors -= iter->GetDiscountTxSize();
        e.nSigOpCostWithAncestors -= iter->GetSigOpCost();
    }

    CTxMemPool::txiter iter;
};

/** Generate a new block, without valid proof-of-work */
class BlockAssembler
{
private:
    // The constructed block template
    std::unique_ptr<CBlockTemplate> pblocktemplate;

    // Configuration parameters for the block size
    bool fIncludeWitness;
    unsigned int nBlockMaxWeight;
    CFeeRate blockMinFeeRate;

    // Information on the current status of the block
    uint64_t nBlockWeight;
    uint64_t nBlockTx;
    uint64_t nBlockSigOpsCost;
    CAmountMap feeMap;
    uint64_t m_fee_output_weight{0};
    int64_t m_fee_output_sigops{0};
    uint64_t AdditionalFeeWeight(const CAmountMap& fees) const;
    int64_t AdditionalFeeSigOps(const CAmountMap& fees) const;

    CTxMemPool::setEntries inBlock;
    //! SEQUENTIA PoS: the stake records the block's transactions create and
    //! spend so far (PosCheckTxRecords).
    std::shared_ptr<PosRecordState> m_pos_records;
    //! Outpoints the privately submitted supervision records spend, which no
    //! mempool transaction in the same block may spend again.
    std::set<COutPoint> m_submission_spent;
    //! SEQUENTIA: the anchor this block carries, chosen before its transactions
    //! so bitcoin-payment claims and anchor floors are taken only when it meets them.
    uint32_t m_anchor_height{0};
    uint256 m_anchor_hash;
    bool m_btcpay_active{false};
    //! SEQUENTIA: the anchor height of the block BtcPayment::FLOOR_DEPTH below
    //! this one, which an anchor floor is judged against; -1 when there is none.
    int64_t m_floor_anchor_height{-1};
    //! Build a coinbase-only block: the fallback when a full template fails
    //! TestBlockValidity (CreateNewBlock).
    bool m_coinbase_only{false};
    //! Exclude stake-mutating and pot-claim transactions (and their descendants)
    //! when assembling an escape block.
    bool m_escape_only{false};
    //! SEQUENTIA: claims of the early set whose proofs end at this block's anchor
    //! (doc/sequentia/bitcoin-payment-proof.md 6.4), each followed by the
    //! transactions spending it. Each is placed among the mempool's packages by
    //! the best fee per vB of its next transactions (the claim alone counts, so
    //! a dependent never lowers it); `start` is how many are already placed.
    struct EarlyPackage {
        std::vector<CTransactionRef> txs;
        std::vector<CAmount> fees;     //!< value terms, at this node's rates now
        std::vector<int64_t> sizes;
        size_t start{0};
        //! The best prefix from `start`: its length, fee value and vsize.
        std::tuple<size_t, CAmount, int64_t> Best() const;
        //! Best(), kept: computed when the package is made and again only when
        //! `start` moves, since block assembly asks for it at every package.
        std::tuple<size_t, CAmount, int64_t> best{0, 0, 1};
    };
    std::vector<EarlyPackage> m_early;
    size_t m_early_added{0};
    //! The coins as early transactions placed so far leave them, over the chain's.
    std::unique_ptr<CCoinsViewCache> m_early_view;
    //! Build the template without early claims: the first fallback when a
    //! template that took some fails TestBlockValidity.
    bool m_no_early{false};
    //! Every coin the block's transactions spend so far.
    std::set<COutPoint> m_block_spent;
    //! SEQUENTIA: staker fee drips this template added (node/fee_drip.h).
    size_t m_fee_drips_added{0};
    //! Build the template without staker fee drips: the first fallback when a
    //! template that took some fails TestBlockValidity.
    bool m_no_fee_drips{false};
    //! Whether this template takes drips of this node's own: set by
    //! CreateNewBlock, never for SelectForOffer.
    bool m_fee_drips_on{false};
    //! Relayed drips this node tried to replace with a larger one of its own.
    size_t m_fee_drip_replacements_tried{0};
    //! Release the pots of assets without an exchange rate too.
    bool m_drip_unpriced;
    std::function<void(CBlock&)> m_alter_block_for_testing;

    // Chain context for the block
    int nHeight;
    int64_t m_lock_time_cutoff;

    const CChainParams& chainparams;
    const CTxMemPool& m_mempool;
    CChainState& m_chainstate;

public:
    struct Options {
        Options();
        size_t nBlockMaxWeight;
        CFeeRate blockMinFeeRate;
        bool drip_unpriced;
        //! For unit tests: applied to each block just before it is validated.
        std::function<void(CBlock&)> alter_block_for_testing;
    };

    explicit BlockAssembler(CChainState& chainstate, const CTxMemPool& mempool, const CChainParams& params);
    explicit BlockAssembler(CChainState& chainstate, const CTxMemPool& mempool, const CChainParams& params, const Options& options);

    /** Construct a new block template with coinbase to scriptPubKeyIn.
     *  SEQUENTIA: when the chain uses Proof-of-Stake (g_con_pos), pos_proposer
     *  is the staker public key that will sign the block; the block's challenge
     *  is set to require that key and the block time is advanced to the start of
     *  that staker's slot. */
    std::unique_ptr<CBlockTemplate> CreateNewBlock(const CScript& scriptPubKeyIn, std::chrono::seconds min_tx_age = std::chrono::seconds(0), DynaFedParamEntry* = nullptr, const std::vector<CScript>* commit_scripts = nullptr, const CPubKey* pos_proposer = nullptr, const std::vector<unsigned char>* pos_vrf_proof = nullptr, const std::vector<CPubKey>* pos_vrf_committee = nullptr);

    /** SEQUENTIA: the transactions this assembler would select for a block on
     *  the active tip, in template order, as CreateNewBlock selects them, at the
     *  tip's own anchor: no Bitcoin daemon, coinbase, signing or block validity
     *  test. For the per-tip offer of bitcoin-payment claims (net_processing). */
    std::vector<CTransactionRef> SelectForOffer();

    /** SEQUENTIA: assemble and validate a filled escape block on `parent`
     *  (either the active tip or a final ancestor whose certified suffix is
     *  being replaced). Returns nullptr on any failure so the caller can fall
     *  back cleanly to a coinbase-only escape. */
    std::shared_ptr<CBlock> CreateEscapeBlock(const CBlockIndex& parent, const CKey& key,
                                              const std::vector<unsigned char>& vrf_proof,
                                              const std::pair<int, uint256>& btc_tip)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    inline static std::optional<int64_t> m_last_block_num_txs{};
    inline static std::optional<int64_t> m_last_block_weight{};

private:
    // utility functions
    /** Clear the block's state and prepare for assembling a new block */
    void resetBlock();
    /** SEQUENTIA: the selection's state and the reserved weight; see miner.cpp. */
    bool PrepareSelection(const CBlockIndex* pindexPrev, CBlock& block, DynaFedParamEntry* proposed_entry)
        EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** Add a tx to the block */
    void AddToBlock(CTxMemPool::txiter iter);

    // Methods for how to add transactions to a block.
    /** Add transactions based on feerate including unconfirmed ancestors
      * Increments nPackagesSelected / nDescendantsUpdated with corresponding
      * statistics from the package selection (for logging statistics). */
    /** SEQUENTIA: add privately submitted supervision records
     *  (src/supervision_submit.h). Before the mempool, so a freeze cannot lose
     *  its place to fee pressure and hand its target another block to escape in. */
    void addSupervisionSubmissions() EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    void addPackageTxs(int& nPackagesSelected, int& nDescendantsUpdated, std::chrono::seconds required_wait = std::chrono::seconds(0)) EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_mempool.cs);
    /** SEQUENTIA: populate m_early with early-set claims whose proofs end at
     *  this block's anchor when it differs from `parent`'s anchor, computing
     *  sigop-adjusted virtual sizes against `base_coins`. */
    void loadEarlyCandidates(const CBlockIndex& parent, const CCoinsView& base_coins) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** SEQUENTIA: place the early packages whose fee per vB beats `fees` over
     *  `size` (every remaining one above the block's minimum when `size` is 0). */
    void addEarlyAbove(CAmount fees, uint64_t size) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** SEQUENTIA: check an early package for this block and add it; false, and
     *  nothing added, when any of its transactions fails. */
    bool TryEarlyPackage(const EarlyPackage& p, size_t len) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** SEQUENTIA: the staker fee drips worth trying now, the best first. */
    std::vector<FeeDripCandidate> FeeDripCandidates(FeeDripTracker& tracker) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** SEQUENTIA: whether this template may take drips of this node's own. */
    bool FeeDripsWanted() const EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** SEQUENTIA: when `relayed` is a staker fee drip about to enter the block
     *  that releases less than its own coins allow, add this node's drip of
     *  those coins in its place. It weighs no more. False, and nothing added,
     *  when there is nothing to gain or the replacement is refused: the caller
     *  then takes the relayed one, so a drip is never lost to one that did not
     *  get in. */
    bool TryReplaceFeeDrip(const CTransaction& relayed, CAmount fee) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    /** SEQUENTIA: release what the staker fee-drip script still allows this
     *  block, at most one transaction per asset, in the room the selection left
     *  and from the coins it did not spend (node/fee_drip.h). A pot that fails
     *  any check is left out, and the next one gets its place. */
    void addFeeDrips() EXCLUSIVE_LOCKS_REQUIRED(cs_main);
    bool TryFeeDrip(const CTransactionRef& tx, const CAsset& asset) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

    // helper functions for addPackageTxs()
    /** Remove confirmed (inBlock) entries from given set */
    void onlyUnconfirmed(CTxMemPool::setEntries& testSet);
    /** Test if a new package would "fit" in the block */
    bool TestPackage(uint64_t packageSize, int64_t packageSigOpsCost) const;
    /** Perform checks on each transaction in a package:
      * locktime, premature-witness, serialized size (if necessary)
      * These checks should always succeed, and they're here
      * only as an extra check in case of suboptimal node configuration */
    bool TestPackageTransactions(const CTxMemPool::setEntries& package) const EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs);
    /** SEQUENTIA: the block-level rules ConnectBlock applies across
      * transactions, for a package in block order: the PoS stake-record rules
      * and the per-asset total-fee range. On success `records` holds the
      * block's record state with the package added. */
    bool TestPackageBlockRules(const std::vector<CTxMemPool::txiter>& sorted, PosRecordState& records) const
        EXCLUSIVE_LOCKS_REQUIRED(cs_main, m_mempool.cs);
    /** Return true if given transaction from mapTx has already been evaluated,
      * or if the transaction's cached data in mapTx is incorrect. */
    bool SkipMapTxEntry(CTxMemPool::txiter it, indexed_modified_transaction_set& mapModifiedTx, CTxMemPool::setEntries& failedTx) EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs);
    /** Sort the package in an order that is valid to appear in a block */
    void SortForBlock(const CTxMemPool::setEntries& package, std::vector<CTxMemPool::txiter>& sortedEntries);
    /** Add descendants of given transactions to mapModifiedTx with ancestor
      * state updated assuming given transactions are inBlock. Returns number
      * of updated descendants. */
    int UpdatePackagesForAdded(const CTxMemPool::setEntries& alreadyAdded, indexed_modified_transaction_set& mapModifiedTx) EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs);
};

/** Modify the extranonce in a block */
void IncrementExtraNonce(CBlock* pblock, const CBlockIndex* pindexPrev, unsigned int& nExtraNonce);
int64_t UpdateTime(CBlockHeader* pblock, const Consensus::Params& consensusParams, const CBlockIndex* pindexPrev);

/** SEQUENTIA: the earliest timestamp a child of `pindexPrev` may carry under
 *  the minimum-spacing rule (Consensus::Params::pos_block_spacing), or 0 when
 *  this chain sets no spacing. The single definition, shared by the block
 *  assembler and the autonomous producer so the two can never disagree about
 *  how early a block may be stamped. Depends on the spacing VALUE and not on
 *  its activation height, so a producer stops emitting too-close blocks in the
 *  release BEFORE the consensus rule starts rejecting them. */
int64_t PosEarliestBlockTime(const Consensus::Params& consensusParams, const CBlockIndex* pindexPrev);

/** Update an old GenerateCoinbaseCommitment from CreateNewBlock after the block txs have changed */
void RegenerateCommitments(CBlock& block, ChainstateManager& chainman);

/** SEQUENTIA: whether a template's fees (or its coinbase's claim) stay in the
 *  range a valid block needs: every asset's total in MoneyRange
 *  (bad-block-total-fee-outofrange), and their sum across assets too, since
 *  the coinbase carries one output per asset and CheckTransaction holds the
 *  sum of a transaction's explicit outputs, whatever their assets, to
 *  MAX_MONEY (bad-txns-txouttotal-toolarge). */
bool TemplateFeesInRange(const CAmountMap& fees);
} // namespace node

#endif // BITCOIN_NODE_MINER_H
