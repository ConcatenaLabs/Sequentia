// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <txmempool.h>


#include <chainparams.h> // removeForBlock paklist transition
#include <chain.h>
#include <coins.h>
#include <consensus/consensus.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <exchangerates.h>
#include <pegins.h>
#include <policy/discount.h>
#include <policy/fees.h>
#include <policy/policy.h>
#include <policy/settings.h>
#include <policy/value.h>
#include <reverse_iterator.h>
#include <pos.h>
#include <supervision.h>
#include <util/check.h>
#include <util/moneystr.h>
#include <util/overflow.h>
#include <util/system.h>
#include <util/time.h>
#include <validationinterface.h>

#include <algorithm>
#include <cmath>
#include <optional>

// Helpers for modifying CTxMemPool::mapTx, which is a boost multi_index.
struct update_descendant_state
{
    update_descendant_state(int64_t _modifySize, __int128 _modifyFee, int64_t _modifyCount) :
        modifySize(_modifySize), modifyFee(_modifyFee), modifyCount(_modifyCount)
    {}

    void operator() (CTxMemPoolEntry &e)
        { e.UpdateDescendantState(modifySize, modifyFee, modifyCount); }

    private:
        int64_t modifySize;
        __int128 modifyFee;
        int64_t modifyCount;
};

struct update_ancestor_state
{
    update_ancestor_state(int64_t _modifySize, __int128 _modifyFee, int64_t _modifyCount, int64_t _modifySigOpsCost, int64_t _discountSize) :
        modifySize(_modifySize), modifyFee(_modifyFee), modifyCount(_modifyCount), modifySigOpsCost(_modifySigOpsCost),
        discountSize(_discountSize)
    {}

    void operator() (CTxMemPoolEntry &e)
        { e.UpdateAncestorState(modifySize, modifyFee, modifyCount, modifySigOpsCost, discountSize); }

    private:
        int64_t modifySize;
        __int128 modifyFee;
        int64_t modifyCount;
        int64_t modifySigOpsCost;
        int64_t discountSize;
};

struct update_fee_value
{
    explicit update_fee_value(CValue _feeValue) : feeValue(_feeValue) { }

    void operator() (CTxMemPoolEntry &e) { e.UpdateFeeValue(feeValue); }

private:
    CValue feeValue;
};

bool TestLockPointValidity(CChain& active_chain, const LockPoints& lp)
{
    AssertLockHeld(cs_main);
    // If there are relative lock times then the maxInputBlock will be set
    // If there are no relative lock times, the LockPoints don't depend on the chain
    if (lp.maxInputBlock) {
        // Check whether active_chain is an extension of the block at which the LockPoints
        // calculation was valid.  If not LockPoints are no longer valid
        if (!active_chain.Contains(lp.maxInputBlock)) {
            return false;
        }
    }

    // LockPoints still valid
    return true;
}

CTxMemPoolEntry::CTxMemPoolEntry(const CTransactionRef& tx, CAmount fee, CAsset feeAsset, CValue feeValue,
                                 int64_t time, unsigned int entry_height,
                                 bool spends_coinbase, int64_t sigops_cost, LockPoints lp,
                                 const std::set<std::pair<uint256, COutPoint>>& _setPeginsSpent)
    : tx{tx},
      nFee{fee},
      nFeeAsset{feeAsset},
      nFeeValue{feeValue},
      nTxWeight(GetTransactionWeight(*tx)),
      nUsageSize{RecursiveDynamicUsage(tx)},
      nTime{time},
      entryHeight{entry_height},
      spendsCoinbase{spends_coinbase},
      sigOpCost{sigops_cost},
      m_modified_fee{feeValue.GetValue()},
      lockPoints{lp},
      nSizeWithDescendants{GetTxSize()},
      nModFeesWithDescendants{feeValue.GetValue()},
      nSizeWithAncestors{GetTxSize()},
      nModFeesWithAncestors{feeValue.GetValue()},
      nSigOpCostWithAncestors{sigOpCost},
      discountSizeWithAncestors{GetDiscountTxSize()},
      setPeginsSpent(_setPeginsSpent) {}

void CTxMemPoolEntry::UpdateModifiedFee(__int128 fee_diff)
{
    nModFeesWithDescendants += fee_diff;
    nModFeesWithAncestors += fee_diff;
    m_modified_fee += fee_diff;
}

void CTxMemPoolEntry::UpdateFeeValue(CValue newFeeValue)
{
    UpdateModifiedFee((__int128)newFeeValue.GetValue() - nFeeValue.GetValue());
    nFeeValue = newFeeValue;
}

void CTxMemPoolEntry::UpdateLockPoints(const LockPoints& lp)
{
    lockPoints = lp;
}

size_t CTxMemPoolEntry::GetTxSize() const
{
    return GetVirtualTransactionSize(nTxWeight, sigOpCost);
}

size_t CTxMemPoolEntry::GetDiscountTxSize() const
{
    // discountvsize only differs from vsize if we accept discounted CTs
    if (Params().GetAcceptDiscountCT()) {
        return GetDiscountVirtualTransactionSize(*tx, sigOpCost, ::nBytesPerSigOp);
    } else {
        return GetVirtualTransactionSize(nTxWeight, sigOpCost);
    }
}

void CTxMemPool::UpdateForDescendants(txiter updateIt, cacheMap& cachedDescendants,
                                      const std::set<uint256>& setExclude, std::set<uint256>& descendants_to_remove,
                                      uint64_t ancestor_size_limit, uint64_t ancestor_count_limit)
{
    CTxMemPoolEntry::Children stageEntries, descendants;
    stageEntries = updateIt->GetMemPoolChildrenConst();

    while (!stageEntries.empty()) {
        const CTxMemPoolEntry& descendant = *stageEntries.begin();
        descendants.insert(descendant);
        stageEntries.erase(descendant);
        const CTxMemPoolEntry::Children& children = descendant.GetMemPoolChildrenConst();
        for (const CTxMemPoolEntry& childEntry : children) {
            cacheMap::iterator cacheIt = cachedDescendants.find(mapTx.iterator_to(childEntry));
            if (cacheIt != cachedDescendants.end()) {
                // We've already calculated this one, just add the entries for this set
                // but don't traverse again.
                for (txiter cacheEntry : cacheIt->second) {
                    descendants.insert(*cacheEntry);
                }
            } else if (!descendants.count(childEntry)) {
                // Schedule for later processing
                stageEntries.insert(childEntry);
            }
        }
    }
    // descendants now contains all in-mempool descendants of updateIt.
    // Update and add to cached descendant map
    int64_t modifySize = 0;
    __int128 modifyFee = 0;
    int64_t modifyCount = 0;
    for (const CTxMemPoolEntry& descendant : descendants) {
        if (!setExclude.count(descendant.GetTx().GetHash())) {
            modifySize += descendant.GetTxSize();
            modifyFee += descendant.GetModifiedFeeWide();
            modifyCount++;
            cachedDescendants[updateIt].insert(mapTx.iterator_to(descendant));
            // Update ancestor state for each descendant
            mapTx.modify(mapTx.iterator_to(descendant), update_ancestor_state(updateIt->GetTxSize(), updateIt->GetModifiedFeeWide(), 1, updateIt->GetSigOpCost(), updateIt->GetDiscountTxSize()));
            // Don't directly remove the transaction here -- doing so would
            // invalidate iterators in cachedDescendants. Mark it for removal
            // by inserting into descendants_to_remove.
            if (descendant.GetCountWithAncestors() > ancestor_count_limit || descendant.GetSizeWithAncestors() > ancestor_size_limit) {
                descendants_to_remove.insert(descendant.GetTx().GetHash());
            }
        }
    }
    mapTx.modify(updateIt, update_descendant_state(modifySize, modifyFee, modifyCount));
}

void CTxMemPool::UpdateTransactionsFromBlock(const std::vector<uint256> &vHashesToUpdate, uint64_t ancestor_size_limit, uint64_t ancestor_count_limit,
                                             std::vector<ReorgRetryTx>* removed)
{
    AssertLockHeld(cs);
    // For each entry in vHashesToUpdate, store the set of in-mempool, but not
    // in-vHashesToUpdate transactions, so that we don't have to recalculate
    // descendants when we come across a previously seen entry.
    cacheMap mapMemPoolDescendantsToUpdate;

    // Use a set for lookups into vHashesToUpdate (these entries are already
    // accounted for in the state of their ancestors)
    std::set<uint256> setAlreadyIncluded(vHashesToUpdate.begin(), vHashesToUpdate.end());

    std::set<uint256> descendants_to_remove;

    // Iterate in reverse, so that whenever we are looking at a transaction
    // we are sure that all in-mempool descendants have already been processed.
    // This maximizes the benefit of the descendant cache and guarantees that
    // CTxMemPool::m_children will be updated, an assumption made in
    // UpdateForDescendants.
    for (const uint256 &hash : reverse_iterate(vHashesToUpdate)) {
        // calculate children from mapNextTx
        txiter it = mapTx.find(hash);
        if (it == mapTx.end()) {
            continue;
        }
        auto iter = mapNextTx.lower_bound(COutPoint(hash, 0));
        // First calculate the children, and update CTxMemPool::m_children to
        // include them, and update their CTxMemPoolEntry::m_parents to include this tx.
        // we cache the in-mempool children to avoid duplicate updates
        {
            WITH_FRESH_EPOCH(m_epoch);
            for (; iter != mapNextTx.end() && iter->first->hash == hash; ++iter) {
                const uint256 &childHash = iter->second->GetHash();
                txiter childIter = mapTx.find(childHash);
                assert(childIter != mapTx.end());
                // We can skip updating entries we've encountered before or that
                // are in the block (which are already accounted for).
                if (!visited(childIter) && !setAlreadyIncluded.count(childHash)) {
                    UpdateChild(it, childIter, true);
                    UpdateParent(childIter, it, true);
                }
            }
        } // release epoch guard for UpdateForDescendants
        UpdateForDescendants(it, mapMemPoolDescendantsToUpdate, setAlreadyIncluded, descendants_to_remove, ancestor_size_limit, ancestor_count_limit);
    }

    // SEQUENTIA (#464): each entry over the limits goes with its descendants,
    // as removeRecursive takes them, all in one removal, so that `removed` can
    // receive what goes while it is still in the mempool, parents first.
    setEntries to_remove;
    for (const auto& txid : descendants_to_remove) {
        if (const std::optional<txiter> txiter = GetIter(txid)) {
            CalculateDescendants(*txiter, to_remove);
        }
    }
    if (removed) {
        std::vector<txiter> ordered(to_remove.begin(), to_remove.end());
        std::sort(ordered.begin(), ordered.end(), [](txiter x, txiter y) {
            return x->GetCountWithAncestors() < y->GetCountWithAncestors();
        });
        for (txiter it : ordered) removed->push_back(ReorgRetryFromEntry(*it));
    }
    RemoveStaged(to_remove, false, MemPoolRemovalReason::SIZELIMIT);
}

ReorgRetryTx ReorgRetryFromEntry(const CTxMemPoolEntry& entry)
{
    double fee, size;
    CompareTxMemPoolEntryByDescendantScore().GetModFeeAndSize(entry, fee, size);
    return ReorgRetryTx{entry.GetSharedTx(), size > 0 ? fee / size : 0};
}

size_t ReorgRetryTxUsage(const CTransactionRef& tx)
{
    if (!tx) return 0;
    // RecursiveDynamicUsage(tx) is what CTxMemPoolEntry counts: the shared
    // pointer, the inputs and outputs and their scripts, without the witness.
    size_t usage = RecursiveDynamicUsage(tx) + RecursiveDynamicUsage(tx->witness);
    for (const CTxIn& in : tx->vin) {
        usage += memusage::DynamicUsage(in.assetIssuance.nAmount.vchCommitment) +
                 memusage::DynamicUsage(in.assetIssuance.nInflationKeys.vchCommitment);
    }
    for (const CTxOut& out : tx->vout) {
        usage += memusage::DynamicUsage(out.nAsset.vchCommitment) +
                 memusage::DynamicUsage(out.nValue.vchCommitment) +
                 memusage::DynamicUsage(out.nNonce.vchCommitment);
    }
    return usage;
}

//! SEQUENTIA (#464): what a kept transaction costs besides the transaction
//! itself: its nodes in the two maps that hold it.
static constexpr size_t REORG_RETRY_ENTRY_BYTES{256};

void CTxMemPool::KeepForReorgRetry(std::vector<ReorgRetryTx>&& txs, size_t max_count, size_t max_usage)
{
    AssertLockHeld(cs);
    size_t dropped{0};
    for (ReorgRetryTx& t : txs) {
        if (!t.tx) continue;
        const uint256 txid = t.tx->GetHash();
        if (m_reorg_retry.count(txid)) continue;
        const uint64_t order = m_reorg_retry_next++;
        const size_t usage = ReorgRetryTxUsage(t.tx) + REORG_RETRY_ENTRY_BYTES;
        m_reorg_retry_drop_order.emplace(std::make_pair(t.score, ~order), txid);
        m_reorg_retry_usage += usage;
        m_reorg_retry.emplace(txid, ReorgRetryKept{std::move(t), order, usage, m_reorg_retry_blocks});
        // A newcomer that ranks lowest is dropped at once.
        while (!m_reorg_retry_drop_order.empty() &&
               (m_reorg_retry.size() > max_count || m_reorg_retry_usage > max_usage)) {
            const auto lowest = m_reorg_retry_drop_order.begin();
            const auto it = m_reorg_retry.find(lowest->second);
            m_reorg_retry_usage -= it->second.usage;
            m_reorg_retry.erase(it);
            m_reorg_retry_drop_order.erase(lowest);
            ++dropped;
        }
    }
    if (dropped) {
        LogPrint(BCLog::MEMPOOL, "Reorg retry: %u transaction(s) dropped to keep at most %u, in %u bytes; %u kept, in %u bytes\n",
                 dropped, max_count, max_usage, m_reorg_retry.size(), m_reorg_retry_usage);
    }
}

std::vector<ReorgRetryTx> CTxMemPool::TakeReorgRetry()
{
    AssertLockHeld(cs);
    std::vector<std::pair<uint64_t, ReorgRetryTx>> by_order;
    by_order.reserve(m_reorg_retry.size());
    for (auto& kept : m_reorg_retry) {
        // The blocks connected since it was kept, on top of the age it had.
        kept.second.entry.age += m_reorg_retry_blocks - kept.second.kept_at;
        by_order.emplace_back(kept.second.order, std::move(kept.second.entry));
    }
    m_reorg_retry.clear();
    m_reorg_retry_drop_order.clear();
    m_reorg_retry_usage = 0;
    std::sort(by_order.begin(), by_order.end(), [](const auto& x, const auto& y) { return x.first < y.first; });
    std::vector<ReorgRetryTx> txs;
    txs.reserve(by_order.size());
    for (auto& t : by_order) txs.push_back(std::move(t.second));
    return txs;
}

void CTxMemPool::NoteReorgRetryBack(const std::vector<CTransactionRef>& txs)
{
    AssertLockHeld(cs);
    // Bounded by the mempool: what has left it since it was noted is not
    // announced any more.
    std::vector<CTransactionRef> pooled;
    pooled.reserve(m_reorg_retry_back.size() + txs.size());
    for (CTransactionRef& tx : m_reorg_retry_back) {
        if (mapTx.count(tx->GetHash())) pooled.push_back(std::move(tx));
    }
    pooled.insert(pooled.end(), txs.begin(), txs.end());
    m_reorg_retry_back = std::move(pooled);
}

std::vector<CTransactionRef> CTxMemPool::TakeReorgRetryBack()
{
    LOCK(cs);
    return std::exchange(m_reorg_retry_back, {});
}

bool CTxMemPool::CalculateAncestorsAndCheckLimits(size_t entry_size,
                                                  size_t entry_count,
                                                  setEntries& setAncestors,
                                                  CTxMemPoolEntry::Parents& staged_ancestors,
                                                  uint64_t limitAncestorCount,
                                                  uint64_t limitAncestorSize,
                                                  uint64_t limitDescendantCount,
                                                  uint64_t limitDescendantSize,
                                                  std::string &errString) const
{
    size_t totalSizeWithAncestors = entry_size;

    while (!staged_ancestors.empty()) {
        const CTxMemPoolEntry& stage = staged_ancestors.begin()->get();
        txiter stageit = mapTx.iterator_to(stage);

        setAncestors.insert(stageit);
        staged_ancestors.erase(stage);
        totalSizeWithAncestors += stageit->GetTxSize();

        if (stageit->GetSizeWithDescendants() + entry_size > limitDescendantSize) {
            errString = strprintf("exceeds descendant size limit for tx %s [limit: %u]", stageit->GetTx().GetHash().ToString(), limitDescendantSize);
            return false;
        } else if (stageit->GetCountWithDescendants() + entry_count > limitDescendantCount) {
            errString = strprintf("too many descendants for tx %s [limit: %u]", stageit->GetTx().GetHash().ToString(), limitDescendantCount);
            return false;
        } else if (totalSizeWithAncestors > limitAncestorSize) {
            errString = strprintf("exceeds ancestor size limit [limit: %u]", limitAncestorSize);
            return false;
        }

        const CTxMemPoolEntry::Parents& parents = stageit->GetMemPoolParentsConst();
        for (const CTxMemPoolEntry& parent : parents) {
            txiter parent_it = mapTx.iterator_to(parent);

            // If this is a new ancestor, add it.
            if (setAncestors.count(parent_it) == 0) {
                staged_ancestors.insert(parent);
            }
            if (staged_ancestors.size() + setAncestors.size() + entry_count > limitAncestorCount) {
                errString = strprintf("too many unconfirmed ancestors [limit: %u]", limitAncestorCount);
                return false;
            }
        }
    }

    return true;
}

bool CTxMemPool::CheckPackageLimits(const Package& package,
                                    uint64_t limitAncestorCount,
                                    uint64_t limitAncestorSize,
                                    uint64_t limitDescendantCount,
                                    uint64_t limitDescendantSize,
                                    std::string &errString) const
{
    CTxMemPoolEntry::Parents staged_ancestors;
    size_t total_size = 0;
    for (const auto& tx : package) {
        total_size += GetVirtualTransactionSize(*tx);
        for (const auto& input : tx->vin) {
            std::optional<txiter> piter = GetIter(input.prevout.hash);
            if (piter) {
                staged_ancestors.insert(**piter);
                if (staged_ancestors.size() + package.size() > limitAncestorCount) {
                    errString = strprintf("too many unconfirmed parents [limit: %u]", limitAncestorCount);
                    return false;
                }
            }
        }
    }
    // When multiple transactions are passed in, the ancestors and descendants of all transactions
    // considered together must be within limits even if they are not interdependent. This may be
    // stricter than the limits for each individual transaction.
    setEntries setAncestors;
    const auto ret = CalculateAncestorsAndCheckLimits(total_size, package.size(),
                                                      setAncestors, staged_ancestors,
                                                      limitAncestorCount, limitAncestorSize,
                                                      limitDescendantCount, limitDescendantSize, errString);
    // It's possible to overestimate the ancestor/descendant totals.
    if (!ret) errString.insert(0, "possibly ");
    return ret;
}

bool CTxMemPool::CalculateMemPoolAncestors(const CTxMemPoolEntry &entry,
                                           setEntries &setAncestors,
                                           uint64_t limitAncestorCount,
                                           uint64_t limitAncestorSize,
                                           uint64_t limitDescendantCount,
                                           uint64_t limitDescendantSize,
                                           std::string &errString,
                                           bool fSearchForParents /* = true */) const
{
    CTxMemPoolEntry::Parents staged_ancestors;
    const CTransaction &tx = entry.GetTx();

    if (fSearchForParents) {
        // Get parents of this transaction that are in the mempool
        // GetMemPoolParents() is only valid for entries in the mempool, so we
        // iterate mapTx to find parents.
        for (unsigned int i = 0; i < tx.vin.size(); i++) {
            std::optional<txiter> piter = GetIter(tx.vin[i].prevout.hash);
            if (piter) {
                staged_ancestors.insert(**piter);
                if (staged_ancestors.size() + 1 > limitAncestorCount) {
                    errString = strprintf("too many unconfirmed parents [limit: %u]", limitAncestorCount);
                    return false;
                }
            }
        }
    } else {
        // If we're not searching for parents, we require this to already be an
        // entry in the mempool and use the entry's cached parents.
        txiter it = mapTx.iterator_to(entry);
        staged_ancestors = it->GetMemPoolParentsConst();
    }

    return CalculateAncestorsAndCheckLimits(entry.GetTxSize(), /* entry_count */ 1,
                                            setAncestors, staged_ancestors,
                                            limitAncestorCount, limitAncestorSize,
                                            limitDescendantCount, limitDescendantSize, errString);
}

void CTxMemPool::UpdateAncestorsOf(bool add, txiter it, setEntries &setAncestors)
{
    const CTxMemPoolEntry::Parents& parents = it->GetMemPoolParentsConst();
    // add or remove this tx as a child of each parent
    for (const CTxMemPoolEntry& parent : parents) {
        UpdateChild(mapTx.iterator_to(parent), it, add);
    }
    const int64_t updateCount = (add ? 1 : -1);
    const int64_t updateSize = updateCount * it->GetTxSize();
    const __int128 updateFee = updateCount * it->GetModifiedFeeWide();
    for (txiter ancestorIt : setAncestors) {
        mapTx.modify(ancestorIt, update_descendant_state(updateSize, updateFee, updateCount));
    }
}

void CTxMemPool::UpdateEntryForAncestors(txiter it, const setEntries &setAncestors)
{
    int64_t updateCount = setAncestors.size();
    int64_t updateSize = 0;
    __int128 updateFee = 0;
    int64_t updateSigOpsCost = 0;
    int64_t discountSize = 0;
    for (txiter ancestorIt : setAncestors) {
        updateSize += ancestorIt->GetTxSize();
        updateFee += ancestorIt->GetModifiedFeeWide();
        updateSigOpsCost += ancestorIt->GetSigOpCost();
        discountSize += ancestorIt->GetDiscountTxSize();
    }
    mapTx.modify(it, update_ancestor_state(updateSize, updateFee, updateCount, updateSigOpsCost, discountSize));
}

void CTxMemPool::UpdateChildrenForRemoval(txiter it)
{
    const CTxMemPoolEntry::Children& children = it->GetMemPoolChildrenConst();
    for (const CTxMemPoolEntry& updateIt : children) {
        UpdateParent(mapTx.iterator_to(updateIt), it, false);
    }
}

void CTxMemPool::UpdateForRemoveFromMempool(const setEntries &entriesToRemove, bool updateDescendants)
{
    // For each entry, walk back all ancestors and decrement size associated with this
    // transaction
    const uint64_t nNoLimit = std::numeric_limits<uint64_t>::max();
    if (updateDescendants) {
        // updateDescendants should be true whenever we're not recursively
        // removing a tx and all its descendants, eg when a transaction is
        // confirmed in a block.
        // Here we only update statistics and not data in CTxMemPool::Parents
        // and CTxMemPoolEntry::Children (which we need to preserve until we're
        // finished with all operations that need to traverse the mempool).
        for (txiter removeIt : entriesToRemove) {
            setEntries setDescendants;
            CalculateDescendants(removeIt, setDescendants);
            setDescendants.erase(removeIt); // don't update state for self
            int64_t modifySize = -((int64_t)removeIt->GetTxSize());
            const __int128 modifyFee = -removeIt->GetModifiedFeeWide();
            int modifySigOps = -removeIt->GetSigOpCost();
            int64_t discountSize = -((int64_t)removeIt->GetDiscountTxSize());
            for (txiter dit : setDescendants) {
                mapTx.modify(dit, update_ancestor_state(modifySize, modifyFee, -1, modifySigOps, discountSize));
            }
        }
    }
    for (txiter removeIt : entriesToRemove) {
        setEntries setAncestors;
        const CTxMemPoolEntry &entry = *removeIt;
        std::string dummy;
        // Since this is a tx that is already in the mempool, we can call CMPA
        // with fSearchForParents = false.  If the mempool is in a consistent
        // state, then using true or false should both be correct, though false
        // should be a bit faster.
        // However, if we happen to be in the middle of processing a reorg, then
        // the mempool can be in an inconsistent state.  In this case, the set
        // of ancestors reachable via GetMemPoolParents()/GetMemPoolChildren()
        // will be the same as the set of ancestors whose packages include this
        // transaction, because when we add a new transaction to the mempool in
        // addUnchecked(), we assume it has no children, and in the case of a
        // reorg where that assumption is false, the in-mempool children aren't
        // linked to the in-block tx's until UpdateTransactionsFromBlock() is
        // called.
        // So if we're being called during a reorg, ie before
        // UpdateTransactionsFromBlock() has been called, then
        // GetMemPoolParents()/GetMemPoolChildren() will differ from the set of
        // mempool parents we'd calculate by searching, and it's important that
        // we use the cached notion of ancestor transactions as the set of
        // things to update for removal.
        CalculateMemPoolAncestors(entry, setAncestors, nNoLimit, nNoLimit, nNoLimit, nNoLimit, dummy, false);
        // Note that UpdateAncestorsOf severs the child links that point to
        // removeIt in the entries for the parents of removeIt.
        UpdateAncestorsOf(false, removeIt, setAncestors);
    }
    // After updating all the ancestor sizes, we can now sever the link between each
    // transaction being removed and any mempool children (ie, update CTxMemPoolEntry::m_parents
    // for each direct child of a transaction being removed).
    for (txiter removeIt : entriesToRemove) {
        UpdateChildrenForRemoval(removeIt);
    }
}

void CTxMemPoolEntry::UpdateDescendantState(int64_t modifySize, __int128 modifyFee, int64_t modifyCount)
{
    nSizeWithDescendants += modifySize;
    assert(int64_t(nSizeWithDescendants) > 0);
    nModFeesWithDescendants += modifyFee;
    nCountWithDescendants += modifyCount;
    assert(int64_t(nCountWithDescendants) > 0);
}

void CTxMemPoolEntry::UpdateAncestorState(int64_t modifySize, __int128 modifyFee, int64_t modifyCount, int64_t modifySigOps, int64_t discountSize)
{
    nSizeWithAncestors += modifySize;
    assert(int64_t(nSizeWithAncestors) > 0);
    nModFeesWithAncestors += modifyFee;
    nCountWithAncestors += modifyCount;
    assert(int64_t(nCountWithAncestors) > 0);
    nSigOpCostWithAncestors += modifySigOps;
    assert(int(nSigOpCostWithAncestors) >= 0);
    discountSizeWithAncestors += discountSize;
    assert(int64_t(discountSizeWithAncestors) > 0);
}

CTxMemPool::CTxMemPool(CBlockPolicyEstimator* estimator, int check_ratio)
    : m_check_ratio(check_ratio), minerPolicyEstimator(estimator)
{
    _clear(); //lock free clear
}

bool CTxMemPool::isSpent(const COutPoint& outpoint) const
{
    LOCK(cs);
    return mapNextTx.count(outpoint);
}

unsigned int CTxMemPool::GetTransactionsUpdated() const
{
    return nTransactionsUpdated;
}

void CTxMemPool::AddTransactionsUpdated(unsigned int n)
{
    nTransactionsUpdated += n;
}

void CTxMemPool::addUnchecked(const CTxMemPoolEntry &entry, setEntries &setAncestors, bool validFeeEstimate)
{
    // Add to memory pool without checking anything.
    // Used by AcceptToMemoryPool(), which DOES do
    // all the appropriate checks.
    indexed_transaction_set::iterator newit = mapTx.insert(entry).first;

    // Update transaction for any feeDelta created by PrioritiseTransaction
    // TODO: refactor so that the fee delta is calculated before inserting
    // into mapTx.
    CAmount delta{0};
    ApplyDelta(entry.GetTx().GetHash(), delta);
    // The following call to UpdateModifiedFee assumes no previous fee modifications
    Assume(entry.GetFeeValue().GetValue() == entry.GetModifiedFeeWide());
    if (delta) {
        mapTx.modify(newit, [&delta](CTxMemPoolEntry& e) { e.UpdateModifiedFee(delta); });
    }

    // Update cachedInnerUsage to include contained transaction's usage.
    // (When we update the entry for in-mempool parents, memory usage will be
    // further updated.)
    cachedInnerUsage += entry.DynamicMemoryUsage();

    const CTransaction& tx = newit->GetTx();
    std::set<uint256> setParentTransactions;
    for (unsigned int i = 0; i < tx.vin.size(); i++) {
        mapNextTx.insert(std::make_pair(&tx.vin[i].prevout, &tx));
        setParentTransactions.insert(tx.vin[i].prevout.hash);
    }
    // Don't bother worrying about child transactions of this one.
    // Normal case of a new transaction arriving is that there can't be any
    // children, because such children would be orphans.
    // An exception to that is if a transaction enters that used to be in a block.
    // In that case, our disconnect block logic will call UpdateTransactionsFromBlock
    // to clean up the mess we're leaving here.

    // Update ancestors with information about this tx
    for (const auto& pit : GetIterSet(setParentTransactions)) {
            UpdateParent(newit, pit, true);
    }
    UpdateAncestorsOf(true, newit, setAncestors);
    UpdateEntryForAncestors(newit, setAncestors);

    nTransactionsUpdated++;
    totalTxSize += entry.GetTxSize();
    m_total_fee += entry.GetFeeValue().GetValue();
    if (minerPolicyEstimator) {
        minerPolicyEstimator->processTransaction(entry, validFeeEstimate);
    }

    vTxHashes.emplace_back(tx.GetWitnessHash(), newit);
    newit->vTxHashesIdx = vTxHashes.size() - 1;
}

void CTxMemPool::removeUnchecked(txiter it, MemPoolRemovalReason reason)
{
    // We increment mempool sequence value no matter removal reason
    // even if not directly reported below.
    uint64_t mempool_sequence = GetAndIncrementSequence();

    if (reason != MemPoolRemovalReason::BLOCK) {
        // Notify clients that a transaction has been removed from the mempool
        // for any reason except being included in a block. Clients interested
        // in transactions included in blocks can subscribe to the BlockConnected
        // notification.
        GetMainSignals().TransactionRemovedFromMempool(it->GetSharedTx(), reason, mempool_sequence);
    }

    const uint256 hash = it->GetTx().GetHash();
    for (const CTxIn& txin : it->GetTx().vin)
        mapNextTx.erase(txin.prevout);

    RemoveUnbroadcastTx(hash, true /* add logging because unchecked */ );

    if (vTxHashes.size() > 1) {
        vTxHashes[it->vTxHashesIdx] = std::move(vTxHashes.back());
        vTxHashes[it->vTxHashesIdx].second->vTxHashesIdx = it->vTxHashesIdx;
        vTxHashes.pop_back();
        if (vTxHashes.size() * 2 < vTxHashes.capacity())
            vTxHashes.shrink_to_fit();
    } else
        vTxHashes.clear();

    totalTxSize -= it->GetTxSize();
    m_total_fee -= it->GetFeeValue().GetValue();
    cachedInnerUsage -= it->DynamicMemoryUsage();
    cachedInnerUsage -= memusage::DynamicUsage(it->GetMemPoolParentsConst()) + memusage::DynamicUsage(it->GetMemPoolChildrenConst());
    mapTx.erase(it);
    nTransactionsUpdated++;
    if (minerPolicyEstimator) {minerPolicyEstimator->removeTx(hash, false);}
}

// Calculates descendants of entry that are not already in setDescendants, and adds to
// setDescendants. Assumes entryit is already a tx in the mempool and CTxMemPoolEntry::m_children
// is correct for tx and all descendants.
// Also assumes that if an entry is in setDescendants already, then all
// in-mempool descendants of it are already in setDescendants as well, so that we
// can save time by not iterating over those entries.
void CTxMemPool::CalculateDescendants(txiter entryit, setEntries& setDescendants) const
{
    setEntries stage;
    if (setDescendants.count(entryit) == 0) {
        stage.insert(entryit);
    }
    // Traverse down the children of entry, only adding children that are not
    // accounted for in setDescendants already (because those children have either
    // already been walked, or will be walked in this iteration).
    while (!stage.empty()) {
        txiter it = *stage.begin();
        setDescendants.insert(it);
        stage.erase(it);

        const CTxMemPoolEntry::Children& children = it->GetMemPoolChildrenConst();
        for (const CTxMemPoolEntry& child : children) {
            txiter childiter = mapTx.iterator_to(child);
            if (!setDescendants.count(childiter)) {
                stage.insert(childiter);
            }
        }
    }
}

void CTxMemPool::removeRecursive(const CTransaction &origTx, MemPoolRemovalReason reason)
{
    // Remove transaction from memory pool
    AssertLockHeld(cs);
        setEntries txToRemove;
        txiter origit = mapTx.find(origTx.GetHash());
        if (origit != mapTx.end()) {
            txToRemove.insert(origit);
        } else {
            // When recursively removing but origTx isn't in the mempool
            // be sure to remove any children that are in the pool. This can
            // happen during chain re-orgs if origTx isn't re-accepted into
            // the mempool for any reason.
            for (unsigned int i = 0; i < origTx.vout.size(); i++) {
                auto it = mapNextTx.find(COutPoint(origTx.GetHash(), i));
                if (it == mapNextTx.end())
                    continue;
                txiter nextit = mapTx.find(it->second->GetHash());
                assert(nextit != mapTx.end());
                txToRemove.insert(nextit);
            }
        }
        setEntries setAllRemoves;
        for (txiter it : txToRemove) {
            CalculateDescendants(it, setAllRemoves);
        }

        RemoveStaged(setAllRemoves, false, reason);
}

void CTxMemPool::removeForReorg(CChain& chain, std::function<bool(txiter)> check_final_and_mature)
{
    // Remove transactions spending a coinbase which are now immature and no-longer-final transactions
    AssertLockHeld(cs);
    AssertLockHeld(::cs_main);

    setEntries txToRemove;
    for (indexed_transaction_set::const_iterator it = mapTx.begin(); it != mapTx.end(); it++) {
        if (check_final_and_mature(it)) txToRemove.insert(it);

        // On re-org, remove *all* peg-in and PAK-based peg-outs due to possible
        // invalidity from dynafed transitions
        // TODO: Only boot out now-invalid transactions. Re-orgs are very rare in
        // federated systems but can occasionally happen due to consensus algorithm.

        // Little hack to quickly check if any outputs are PAK ones
        // by sending in empty(reject) list.
        const CTransaction& tx = it->GetTx();
        if (!IsPAKValidTx(tx, CPAKList(), Params().ParentGenesisBlockHash(), Params().GetConsensus().pegged_asset)) {
            txToRemove.insert(it);
            continue;
        }

        // SEQUENTIA: and, on the same reasoning, every supervision declaration
        // (src/supervision.h). A reorg can move a transaction to a height on the
        // other side of the supervision activation, and the asset id it derives
        // differs across that boundary, so an entry admitted on one side is
        // invalid on the other with none of its inputs spent -- the state that
        // stalls block production. Declarations are rare enough that dropping
        // them all and letting them be resubmitted costs nothing.
        bool malformed = false;
        if (SupervisionFromTx(tx, malformed) || malformed) {
            txToRemove.insert(it);
            continue;
        }
        for (const auto& input : tx.vin) {
            if (input.m_is_pegin) {
                txToRemove.insert(it);
                break;
            }
        }
    }
    setEntries setAllRemoves;
    for (txiter it : txToRemove) {
        CalculateDescendants(it, setAllRemoves);
    }
    RemoveStaged(setAllRemoves, false, MemPoolRemovalReason::REORG);
    for (indexed_transaction_set::const_iterator it = mapTx.begin(); it != mapTx.end(); it++) {
        assert(TestLockPointValidity(chain, it->GetLockPoints()));
    }
}

void CTxMemPool::removeConflicts(const CTransaction &tx)
{
    // Remove transactions which depend on inputs of tx, recursively
    AssertLockHeld(cs);
    for (const CTxIn &txin : tx.vin) {
        auto it = mapNextTx.find(txin.prevout);
        if (it != mapNextTx.end()) {
            const CTransaction &txConflict = *it->second;
            if (txConflict != tx)
            {
                ClearPrioritisation(txConflict.GetHash());
                removeRecursive(txConflict, MemPoolRemovalReason::CONFLICT);
            }
        }
    }
}

/**
 * Called when a block is connected. Removes from mempool and updates the miner fee estimator.
 */
void CTxMemPool::removeStaleSupervision(CCoinsView& view)
{
    AssertLockHeld(cs);
    const SupervisionRegistry& supervision = SupervisionRegistry::GetInstance();
    if (supervision.Empty()) return;

    std::vector<CTransactionRef> to_remove;
    for (const auto& entry : mapTx) {
        if (SupervisionInvalidates(entry.GetTx(), view, supervision)) {
            to_remove.push_back(entry.GetSharedTx());
        }
    }
    // With descendants: a child of an evicted transaction cannot be mined
    // either, and leaving it behind reproduces the stall one level down.
    for (const auto& tx : to_remove) {
        const uint256 txid = tx->GetHash();
        LogPrintf("Supervision: evicting %s from the mempool, a record invalidated it\n",
                  txid.ToString());
        removeRecursive(*tx, MemPoolRemovalReason::CONFLICT);
        ClearPrioritisation(txid);
    }
}

void CTxMemPool::removeExpiredStakeAuth(int next_height, const Consensus::Params& params)
{
    AssertLockHeld(cs);
    if (!params.PosStakeAuthActiveAt(next_height)) return;
    std::vector<CTransactionRef> to_remove;
    for (const auto& entry : mapTx) {
        if (PosTxAuthExpired(entry.GetTx(), next_height, params)) to_remove.push_back(entry.GetSharedTx());
    }
    for (const auto& tx : to_remove) {
        const uint256 txid = tx->GetHash();
        LogPrint(BCLog::MEMPOOL, "evicting %s: its stake statement expired before height %d\n", txid.ToString(), next_height);
        removeRecursive(*tx, MemPoolRemovalReason::EXPIRY);
        ClearPrioritisation(txid);
    }
}

bool CTxMemPool::SpendsImmatureCoinbase(const CTxMemPoolEntry& entry, const CCoinsViewCache& coins_tip, int spend_height) const
{
    AssertLockHeld(cs);
    if (!entry.GetSpendsCoinbase()) return false;
    for (const CTxIn& txin : entry.GetTx().vin) {
        // A peg-in spends a parent-chain output, and an in-mempool parent is
        // never a coinbase: neither is subject to coinbase maturity here.
        if (txin.m_is_pegin || mapTx.count(txin.prevout.hash)) continue;
        const Coin& coin = coins_tip.AccessCoin(txin.prevout);
        if (!coin.IsSpent() && coin.IsCoinBase() &&
            spend_height - (int)coin.nHeight < CoinbaseMaturityAt(spend_height)) {
            return true;
        }
    }
    return false;
}

void CTxMemPool::removeImmatureCoinbaseSpends(const CCoinsViewCache& coins_tip, int spend_height)
{
    AssertLockHeld(cs);
    setEntries premature;
    for (txiter it = mapTx.begin(); it != mapTx.end(); ++it) {
        if (SpendsImmatureCoinbase(*it, coins_tip, spend_height)) premature.insert(it);
    }
    if (premature.empty()) return;
    setEntries to_remove;
    for (txiter it : premature) {
        LogPrintf("Evicting %s from the mempool: its coinbase input is premature at height %d (maturity %d)\n",
                  it->GetTx().GetHash().ToString(), spend_height, CoinbaseMaturityAt(spend_height));
        CalculateDescendants(it, to_remove);
    }
    RemoveStaged(to_remove, false, MemPoolRemovalReason::REORG);
}

void CTxMemPool::removeFailing(const std::function<bool(const CTransaction&)>& fails)
{
    AssertLockHeld(cs);
    setEntries failing;
    for (txiter it = mapTx.begin(); it != mapTx.end(); ++it) {
        if (fails(it->GetTx())) failing.insert(it);
    }
    if (failing.empty()) return;
    setEntries to_remove;
    for (txiter it : failing) CalculateDescendants(it, to_remove);
    RemoveStaged(to_remove, false, MemPoolRemovalReason::REORG);
}

void CTxMemPool::removeForBlock(const std::vector<CTransactionRef>& vtx, unsigned int nBlockHeight, const CBlockIndex* p_block_index_new)
{
    AssertLockHeld(cs);
    // SEQUENTIA (#464): one more block connected; every kept transaction is a
    // block older (ReorgRetryTx::age).
    ++m_reorg_retry_blocks;
    std::vector<const CTxMemPoolEntry*> entries;
    for (const auto& tx : vtx)
    {
        uint256 hash = tx->GetHash();

        indexed_transaction_set::iterator i = mapTx.find(hash);
        if (i != mapTx.end())
            entries.push_back(&*i);
    }
    // Before the txs in the new block have been removed from the mempool, update policy estimates
    if (minerPolicyEstimator) {minerPolicyEstimator->processBlock(nBlockHeight, entries);}
    for (const auto& tx : vtx)
    {
        txiter it = mapTx.find(tx->GetHash());
        if (it != mapTx.end()) {
            setEntries stage;
            stage.insert(it);
            RemoveStaged(stage, true, MemPoolRemovalReason::BLOCK);
        }
        removeConflicts(*tx);
        ClearPrioritisation(tx->GetHash());
    }

    // Eject transactions that are invalid for *following* block due to transition
    // We check every epoch_length blocks due to peg-ins expiring an epoch after
    // being changed
    if (p_block_index_new) {
        const CChainParams& chainparams = Params();
        uint32_t epoch_length = chainparams.GetConsensus().dynamic_epoch_length;
        if ((p_block_index_new->nHeight+1) % epoch_length == 0) {
            CPAKList enforced_paklist = GetActivePAKList(p_block_index_new, chainparams.GetConsensus());
            std::vector<CTransactionRef> tx_to_remove;
            for (const auto& entry : mapTx) {
                const CTransaction& tx = entry.GetTx();
                if (chainparams.GetEnforcePak() && !IsPAKValidTx(tx, enforced_paklist, chainparams.ParentGenesisBlockHash(), chainparams.GetConsensus().pegged_asset)) {
                    tx_to_remove.push_back(MakeTransactionRef(tx));
                    continue;
                }

                const auto& fedpegscripts = GetValidFedpegScripts(p_block_index_new, chainparams.GetConsensus(), true /* nextblock_validation */);
                for (size_t nIn = 0; nIn < tx.vin.size(); nIn++) {
                    const CTxIn& in = tx.vin[nIn];
                    std::string err;
                    if (in.m_is_pegin && (!tx.HasWitness() || !IsValidPeginWitness(tx.witness.vtxinwit[nIn].m_pegin_witness, fedpegscripts, in.prevout, err, true /* check_depth */))) {
                        tx_to_remove.push_back(MakeTransactionRef(tx));
                        break;
                    }
                }
            }
            for (auto& tx : tx_to_remove) {
                const uint256 tx_id = tx->GetHash();
                removeRecursive(*tx, MemPoolRemovalReason::BLOCK);
                ClearPrioritisation(tx_id);
            }
        }
    }

    lastRollingFeeUpdate = GetTime();
    blockSinceLastRollingFeeBump = true;
}

void CTxMemPool::_clear()
{
    mapTx.clear();
    mapNextTx.clear();
    totalTxSize = 0;
    m_total_fee = 0;
    cachedInnerUsage = 0;
    lastRollingFeeUpdate = GetTime();
    blockSinceLastRollingFeeBump = false;
    rollingMinimumFeeRate = 0;
    m_reorg_retry.clear();
    m_reorg_retry_drop_order.clear();
    m_reorg_retry_usage = 0;
    m_reorg_retry_back.clear();
    ++nTransactionsUpdated;
}

void CTxMemPool::clear()
{
    LOCK(cs);
    _clear();
}

void CTxMemPool::check(const CBlockIndex* active_chain_tip, const CCoinsViewCache& active_coins_tip, int64_t spendheight) const
{
    if (m_check_ratio == 0) return;

    if (GetRand(m_check_ratio) >= 1) return;

    AssertLockHeld(::cs_main);
    LOCK(cs);
    LogPrint(BCLog::MEMPOOL, "Checking mempool with %u transactions and %u inputs\n", (unsigned int)mapTx.size(), (unsigned int)mapNextTx.size());

    uint64_t checkTotal = 0;
    __int128 check_total_fee{0};
    uint64_t innerUsage = 0;
    uint64_t prev_ancestor_count{0};

    CCoinsViewCache mempoolDuplicate(const_cast<CCoinsViewCache*>(&active_coins_tip));

    // ELEMENTS:
    std::set<std::pair<uint256, COutPoint>> setGlobalPeginsSpent;

    for (const auto& it : GetSortedDepthAndScore()) {
        checkTotal += it->GetTxSize();
        check_total_fee += it->GetFeeValue().GetValue();
        innerUsage += it->DynamicMemoryUsage();
        const CTransaction& tx = it->GetTx();
        innerUsage += memusage::DynamicUsage(it->GetMemPoolParentsConst()) + memusage::DynamicUsage(it->GetMemPoolChildrenConst());
        CTxMemPoolEntry::Parents setParentCheck;
        for (const CTxIn &txin : tx.vin) {
            // Check that every mempool transaction's inputs refer to available coins, or other mempool tx's.
            indexed_transaction_set::const_iterator it2 = mapTx.find(txin.prevout.hash);
            if (it2 != mapTx.end()) {
                const CTransaction& tx2 = it2->GetTx();
                assert(tx2.vout.size() > txin.prevout.n && !tx2.vout[txin.prevout.n].IsNull());
                setParentCheck.insert(*it2);
            }
            // We are iterating through the mempool entries sorted in order by ancestor count.
            // All parents must have been checked before their children and their coins added to
            // the mempoolDuplicate coins cache.
            // ELEMENTS: peg-in inputs are not sanity-checked to be valid
            assert(mempoolDuplicate.HaveCoin(txin.prevout) || txin.m_is_pegin);
            // Check whether its inputs are marked in mapNextTx.
            auto it3 = mapNextTx.find(txin.prevout);
            assert(it3 != mapNextTx.end());
            assert(it3->first == &txin.prevout);
            assert(it3->second == &tx);
        }
        auto comp = [](const CTxMemPoolEntry& a, const CTxMemPoolEntry& b) -> bool {
            return a.GetTx().GetHash() == b.GetTx().GetHash();
        };
        assert(setParentCheck.size() == it->GetMemPoolParentsConst().size());
        assert(std::equal(setParentCheck.begin(), setParentCheck.end(), it->GetMemPoolParentsConst().begin(), comp));
        // Verify ancestor state is correct.
        setEntries setAncestors;
        uint64_t nNoLimit = std::numeric_limits<uint64_t>::max();
        std::string dummy;
        CalculateMemPoolAncestors(*it, setAncestors, nNoLimit, nNoLimit, nNoLimit, nNoLimit, dummy);
        uint64_t nCountCheck = setAncestors.size() + 1;
        uint64_t nSizeCheck = it->GetTxSize();
        __int128 nFeesCheck = it->GetModifiedFeeWide();
        int64_t nSigOpCheck = it->GetSigOpCost();

        for (txiter ancestorIt : setAncestors) {
            nSizeCheck += ancestorIt->GetTxSize();
            nFeesCheck += ancestorIt->GetModifiedFeeWide();
            nSigOpCheck += ancestorIt->GetSigOpCost();
        }

        assert(it->GetCountWithAncestors() == nCountCheck);
        assert(it->GetSizeWithAncestors() == nSizeCheck);
        assert(it->GetSigOpCostWithAncestors() == nSigOpCheck);
        assert(it->GetModFeesWithAncestorsWide() == nFeesCheck);
        // The modified fee is the fee value and the prioritisation, exactly.
        {
            CAmount delta{0};
            ApplyDelta(it->GetTx().GetHash(), delta);
            assert(it->GetModifiedFeeWide() == (__int128)it->GetFeeValue().GetValue() + delta);
        }
        // Sanity check: we are walking in ascending ancestor count order.
        assert(prev_ancestor_count <= it->GetCountWithAncestors());
        prev_ancestor_count = it->GetCountWithAncestors();

        // Check children against mapNextTx
        CTxMemPoolEntry::Children setChildrenCheck;
        auto iter = mapNextTx.lower_bound(COutPoint(it->GetTx().GetHash(), 0));
        uint64_t child_sizes = 0;
        for (; iter != mapNextTx.end() && iter->first->hash == it->GetTx().GetHash(); ++iter) {
            txiter childit = mapTx.find(iter->second->GetHash());
            assert(childit != mapTx.end()); // mapNextTx points to in-mempool transactions
            if (setChildrenCheck.insert(*childit).second) {
                child_sizes += childit->GetTxSize();
            }
        }
        assert(setChildrenCheck.size() == it->GetMemPoolChildrenConst().size());
        assert(std::equal(setChildrenCheck.begin(), setChildrenCheck.end(), it->GetMemPoolChildrenConst().begin(), comp));
        // Also check to make sure size is greater than sum with immediate children.
        // just a sanity check, not definitive that this calc is correct...
        assert(it->GetSizeWithDescendants() >= child_sizes + it->GetTxSize());

        TxValidationState dummy_state; // Not used. CheckTxInputs() should always pass
        assert(!tx.IsCoinBase());

        // ELEMENTS
        CAmountMap fee_map;
        std::set<std::pair<uint256, COutPoint>> setPeginsSpent;
        const auto& fedpegscripts = GetValidFedpegScripts(active_chain_tip, Params().GetConsensus(), true /* nextblock_validation */);
        bool cacheStore = true;
        bool fScriptChecks = true;
        // SEQUENTIA: supervision is the one thing that can invalidate a resident
        // entry with none of its inputs spent and no ancestor changed, so it is
        // the one failure this assert must not treat as an internal
        // inconsistency. ConnectTip evicts such entries (removeStaleSupervision)
        // and this should therefore never fire; asserting on it anyway would
        // turn any issuer's freeze into a remote crash of every node running
        // -checkmempool. Log it and carry on, so the invariant keeps its value
        // for everything else.
        if (!Consensus::CheckTxInputs(tx, dummy_state, mempoolDuplicate, spendheight, fee_map, setPeginsSpent, nullptr, cacheStore, fScriptChecks, fedpegscripts)) {
            if (!IsSupervisionRejection(dummy_state.GetRejectReason())) {
                assert(false);
            }
            LogPrintf("Supervision: mempool entry %s is no longer valid (%s); it should have been evicted\n",
                      tx.GetHash().ToString(), dummy_state.GetRejectReason());
        }
        for (const auto& input: tx.vin) mempoolDuplicate.SpendCoin(input.prevout);
        AddCoins(mempoolDuplicate, tx, std::numeric_limits<int>::max());
    }
    for (auto it = mapNextTx.cbegin(); it != mapNextTx.cend(); it++) {
        uint256 hash = it->second->GetHash();
        indexed_transaction_set::const_iterator it2 = mapTx.find(hash);
        const CTransaction& tx = it2->GetTx();
        assert(it2 != mapTx.end());
        assert(&tx == it->second);
    }

    //
    // ELEMENTS:
    for (std::set<std::pair<uint256, COutPoint> >::const_iterator it = setGlobalPeginsSpent.begin(); it != setGlobalPeginsSpent.end(); it++) {
        assert(!active_coins_tip.IsPeginSpent(*it));
    }
    // END ELEMENTS
    //

    assert(totalTxSize == checkTotal);
    assert(m_total_fee == check_total_fee);
    assert(innerUsage == cachedInnerUsage);
}

bool CTxMemPool::CompareDepthAndScore(const uint256& hasha, const uint256& hashb, bool wtxid)
{
    /* Return `true` if hasha should be considered sooner than hashb. Namely when:
     *   a is not in the mempool, but b is
     *   both are in the mempool and a has fewer ancestors than b
     *   both are in the mempool and a has a higher score than b
     */
    LOCK(cs);
    indexed_transaction_set::const_iterator j = wtxid ? get_iter_from_wtxid(hashb) : mapTx.find(hashb);
    if (j == mapTx.end()) return false;
    indexed_transaction_set::const_iterator i = wtxid ? get_iter_from_wtxid(hasha) : mapTx.find(hasha);
    if (i == mapTx.end()) return true;
    uint64_t counta = i->GetCountWithAncestors();
    uint64_t countb = j->GetCountWithAncestors();
    if (counta == countb) {
        return CompareTxMemPoolEntryByScore()(*i, *j);
    }
    return counta < countb;
}

namespace {
class DepthAndScoreComparator
{
public:
    bool operator()(const CTxMemPool::indexed_transaction_set::const_iterator& a, const CTxMemPool::indexed_transaction_set::const_iterator& b)
    {
        uint64_t counta = a->GetCountWithAncestors();
        uint64_t countb = b->GetCountWithAncestors();
        if (counta == countb) {
            return CompareTxMemPoolEntryByScore()(*a, *b);
        }
        return counta < countb;
    }
};
} // namespace

std::vector<CTxMemPool::indexed_transaction_set::const_iterator> CTxMemPool::GetSortedDepthAndScore() const
{
    std::vector<indexed_transaction_set::const_iterator> iters;
    AssertLockHeld(cs);

    iters.reserve(mapTx.size());

    for (indexed_transaction_set::iterator mi = mapTx.begin(); mi != mapTx.end(); ++mi) {
        iters.push_back(mi);
    }
    std::sort(iters.begin(), iters.end(), DepthAndScoreComparator());
    return iters;
}

void CTxMemPool::queryHashes(std::vector<uint256>& vtxid) const
{
    LOCK(cs);
    auto iters = GetSortedDepthAndScore();

    vtxid.clear();
    vtxid.reserve(mapTx.size());

    for (auto it : iters) {
        vtxid.push_back(it->GetTx().GetHash());
    }
}

static TxMempoolInfo GetInfo(CTxMemPool::indexed_transaction_set::const_iterator it) {
    // The fee delta is the modified fee less the fee VALUE it was taken from
    // (both in reference fee atoms), exactly the transaction's prioritisation:
    // never less the fee in its own asset's atoms, which mempool.dat would
    // carry over a restart as a prioritisation nobody made.
    return TxMempoolInfo{it->GetSharedTx(), it->GetTime(), it->GetFee(), it->GetTxSize(),
                         ClampFeeTotal(it->GetModifiedFeeWide() - it->GetFeeValue().GetValue()),
                         it->GetDiscountTxSize(), it->GetFeeValue().GetValue()};
}

std::vector<TxMempoolInfo> CTxMemPool::infoAll() const
{
    LOCK(cs);
    auto iters = GetSortedDepthAndScore();

    std::vector<TxMempoolInfo> ret;
    ret.reserve(mapTx.size());
    for (auto it : iters) {
        ret.push_back(GetInfo(it));
    }

    return ret;
}

CTransactionRef CTxMemPool::get(const uint256& hash) const
{
    LOCK(cs);
    indexed_transaction_set::const_iterator i = mapTx.find(hash);
    if (i == mapTx.end())
        return nullptr;
    return i->GetSharedTx();
}

TxMempoolInfo CTxMemPool::info(const GenTxid& gtxid) const
{
    LOCK(cs);
    indexed_transaction_set::const_iterator i = (gtxid.IsWtxid() ? get_iter_from_wtxid(gtxid.GetHash()) : mapTx.find(gtxid.GetHash()));
    if (i == mapTx.end())
        return TxMempoolInfo();
    return GetInfo(i);
}

void CTxMemPool::PrioritiseTransaction(const uint256& hash, const CAmount& nFeeDelta)
{
    {
        LOCK(cs);
        CAmount &delta = mapDeltas[hash];
        const CAmount prev = delta;
        delta = SaturatingAdd(delta, nFeeDelta);
        // What the delta moved by, which is nFeeDelta unless the sum was held
        // at a bound: the entry and its relatives move by exactly that, so a
        // modified fee stays its fee value plus mapDeltas[hash] (check()).
        const __int128 applied = (__int128)delta - prev;
        txiter it = mapTx.find(hash);
        if (it != mapTx.end()) {
            mapTx.modify(it, [applied](CTxMemPoolEntry& e) { e.UpdateModifiedFee(applied); });
            // Now update all ancestors' modified fees with descendants
            setEntries setAncestors;
            uint64_t nNoLimit = std::numeric_limits<uint64_t>::max();
            std::string dummy;
            CalculateMemPoolAncestors(*it, setAncestors, nNoLimit, nNoLimit, nNoLimit, nNoLimit, dummy, false);
            for (txiter ancestorIt : setAncestors) {
                mapTx.modify(ancestorIt, update_descendant_state(0, applied, 0));
            }
            // Now update all descendants' modified fees with ancestors
            setEntries setDescendants;
            CalculateDescendants(it, setDescendants);
            setDescendants.erase(it);
            for (txiter descendantIt : setDescendants) {
                mapTx.modify(descendantIt, update_ancestor_state(0, applied, 0, 0, 0));
            }
            ++nTransactionsUpdated;
        }
    }
    LogPrintf("PrioritiseTransaction: %s fee += %s\n", hash.ToString(), FormatMoney(nFeeDelta));
}

void CTxMemPool::ApplyDelta(const uint256& hash, CAmount &nFeeDelta) const
{
    AssertLockHeld(cs);
    std::map<uint256, CAmount>::const_iterator pos = mapDeltas.find(hash);
    if (pos == mapDeltas.end())
        return;
    const CAmount &delta = pos->second;
    nFeeDelta = SaturatingAdd(nFeeDelta, delta);
}

void CTxMemPool::ClearPrioritisation(const uint256& hash)
{
    AssertLockHeld(cs);
    mapDeltas.erase(hash);
}

void CTxMemPool::RecomputeFees()
{
    {
        LOCK(cs);
        ExchangeRateMap& exchangeRateMap = ExchangeRateMap::GetInstance();
        // SEQUENTIA open fee market: a transaction admitted while its fee asset was
        // priced becomes unrelayable and unincludable on this node once the operator
        // stops accepting that asset (setfeeexchangerates rate -> 0), since its
        // reference fee value drops to 0 (below the relay minimum that gated entry).
        // Leaving it in the mempool is both wrong (this node could never mine it) and
        // hazardous: a node that is also a block producer would then carry a tx whose
        // fee asset it does not price into block assembly. Collect such txs and evict
        // them after the recompute pass (removeRecursive mutates mapTx, so it must run
        // outside the iteration). The wallet keeps its own copy, so the owner can
        // still RBF/replace it with an accepted fee asset.
        std::vector<CTransactionRef> to_evict;
        // SEQUENTIA: do NOT iterate mapTx (a boost::multi_index) while mutating
        // it. The body calls mapTx.modify(...) on the current entry, its
        // ancestors and its descendants; mutating a multi_index mid-iteration is
        // undefined behaviour and was crashing producer nodes. Snapshot the
        // txids first, then re-find and operate on the *live* entry each pass.
        // Operating on a by-value CTxMemPoolEntry copy was doubly wrong: a copy
        // is not in mapTx, so CalculateMemPoolAncestors(copy, ..., /*search*/false)
        // walked parent links that point at the live container from an object
        // that is not part of it.
        std::vector<uint256> hashes;
        hashes.reserve(mapTx.size());
        for (const CTxMemPoolEntry& e : mapTx) {
            hashes.push_back(e.GetTx().GetHash());
        }
        for (const uint256& hash : hashes) {
            txiter it = mapTx.find(hash);
            if (it == mapTx.end()) continue; // already evicted as someone's descendant
            // The conversion saturates at the int64 ceiling. Admission refuses
            // a fee worth more than MAX_MONEY reference atoms
            // (fee-value-out-of-range); a rate raised since can put an admitted
            // fee past that, and every fee total kept here is a sum of these
            // values. Each is held at the bound admission keeps, so no total
            // of them can overflow.
            const CValue newFeeValue{std::clamp<int64_t>(
                exchangeRateMap.ConvertAmountToValue(it->GetFee(), it->GetFeeAsset()).GetValue(), 0, MAX_MONEY)};
            // SEQUENTIA (no privileged coin): evict any tx whose fee asset was de-priced to a
            // non-positive reference value, INCLUDING the policy asset. Exempting ::policyAsset here
            // gave tSEQ a retention privilege — a producer that legitimately refuses SEQ (sets its
            // rate to 0, or drops it from the whitelist, both of which the open fee market permits)
            // would keep worthless SEQ-fee txs while evicting every other de-priced asset's. A
            // producer that prices SEQ, which the bootstrap seed does out of the box, keeps
            // newFeeValue > 0 and never reaches this branch; it bites only the deliberate-refusal
            // case, where evicting is exactly equal treatment.
            if (it->GetFee() > 0 && newFeeValue.GetValue() <= 0) {
                to_evict.push_back(it->GetSharedTx());
                continue;
            }
            // Both values lie in [0, MAX_MONEY], so their difference fits.
            const CAmount feeValueDelta{newFeeValue.GetValue() - it->GetFeeValue().GetValue()};
            if (feeValueDelta != 0) {
                mapTx.modify(it, update_fee_value(newFeeValue));
                // SEQUENTIA: keep the mempool-wide fee total in sync with this entry's
                // fee-value change. m_total_fee is otherwise only adjusted on add/remove,
                // so without this a fee-asset rate update leaves it stale and the next
                // CheckMempool() aborts the node on `m_total_fee == sum(GetFeeValue())`
                // (txmempool.cpp:941) — crashing producers/explorer nodes whenever a
                // fee-asset transaction sits in the mempool across a rate refresh.
                m_total_fee += feeValueDelta;

                // Now update all ancestors' modified fees with descendants
                setEntries setAncestors;
                uint64_t nNoLimit = std::numeric_limits<uint64_t>::max();
                std::string dummy;
                CalculateMemPoolAncestors(*it, setAncestors, nNoLimit, nNoLimit, nNoLimit, nNoLimit, dummy, false);
                for (txiter ancestorIt : setAncestors) {
                    mapTx.modify(ancestorIt, update_descendant_state(0, feeValueDelta, 0));
                }
                // Now update all descendants' modified fees with ancestors
                setEntries setDescendants;
                CalculateDescendants(it, setDescendants);
                setDescendants.erase(it);
                for (txiter descendantIt : setDescendants) {
                    mapTx.modify(descendantIt, update_ancestor_state(0, feeValueDelta, 0, 0, 0));
                }
                ++nTransactionsUpdated;
            }
        }
        for (const CTransactionRef& evicted : to_evict) {
            if (mapTx.find(evicted->GetHash()) != mapTx.end()) {
                removeRecursive(*evicted, MemPoolRemovalReason::EXPIRY);
            }
        }
    }
}

const CTransaction* CTxMemPool::GetConflictTx(const COutPoint& prevout) const
{
    const auto it = mapNextTx.find(prevout);
    return it == mapNextTx.end() ? nullptr : it->second;
}

std::optional<CTxMemPool::txiter> CTxMemPool::GetIter(const uint256& txid) const
{
    auto it = mapTx.find(txid);
    if (it != mapTx.end()) return it;
    return std::nullopt;
}

CTxMemPool::setEntries CTxMemPool::GetIterSet(const std::set<uint256>& hashes) const
{
    CTxMemPool::setEntries ret;
    for (const auto& h : hashes) {
        const auto mi = GetIter(h);
        if (mi) ret.insert(*mi);
    }
    return ret;
}

bool CTxMemPool::HasNoInputsOf(const CTransaction &tx) const
{
    for (unsigned int i = 0; i < tx.vin.size(); i++)
        if (exists(GenTxid::Txid(tx.vin[i].prevout.hash)))
            return false;
    return true;
}

CCoinsViewMemPool::CCoinsViewMemPool(CCoinsView* baseIn, const CTxMemPool& mempoolIn) : CCoinsViewBacked(baseIn), mempool(mempoolIn) { }

bool CCoinsViewMemPool::GetCoin(const COutPoint &outpoint, Coin &coin) const {
    // Check to see if the inputs are made available by another tx in the package.
    // These Coins would not be available in the underlying CoinsView.
    if (auto it = m_temp_added.find(outpoint); it != m_temp_added.end()) {
        coin = it->second;
        return true;
    }

    // If an entry in the mempool exists, always return that one, as it's guaranteed to never
    // conflict with the underlying cache, and it cannot have pruned entries (as it contains full)
    // transactions. First checking the underlying cache risks returning a pruned entry instead.
    CTransactionRef ptx = mempool.get(outpoint.hash);
    if (ptx) {
        if (outpoint.n < ptx->vout.size()) {
            coin = Coin(ptx->vout[outpoint.n], MEMPOOL_HEIGHT, false);
            return true;
        } else {
            return false;
        }
    }
    return base->GetCoin(outpoint, coin);
}

void CCoinsViewMemPool::PackageAddTransaction(const CTransactionRef& tx)
{
    for (unsigned int n = 0; n < tx->vout.size(); ++n) {
        m_temp_added.emplace(COutPoint(tx->GetHash(), n), Coin(tx->vout[n], MEMPOOL_HEIGHT, false));
    }
}

// ELEMENTS:
bool CCoinsViewMemPool::IsPeginSpent(const std::pair<uint256, COutPoint> &outpoint) const {
    return base->IsPeginSpent(outpoint);
}

size_t CTxMemPool::DynamicMemoryUsage() const {
    LOCK(cs);
    // Estimate the overhead of mapTx to be 15 pointers + an allocation, as no exact formula for boost::multi_index_contained is implemented.
    return memusage::MallocUsage(sizeof(CTxMemPoolEntry) + 15 * sizeof(void*)) * mapTx.size() + memusage::DynamicUsage(mapNextTx) + memusage::DynamicUsage(mapDeltas) + memusage::DynamicUsage(vTxHashes) + cachedInnerUsage;
}

void CTxMemPool::RemoveUnbroadcastTx(const uint256& txid, const bool unchecked) {
    LOCK(cs);

    if (m_unbroadcast_txids.erase(txid))
    {
        LogPrint(BCLog::MEMPOOL, "Removed %i from set of unbroadcast txns%s\n", txid.GetHex(), (unchecked ? " before confirmation that txn was sent out" : ""));
    }
}

void CTxMemPool::RemoveStaged(setEntries &stage, bool updateDescendants, MemPoolRemovalReason reason) {
    AssertLockHeld(cs);
    UpdateForRemoveFromMempool(stage, updateDescendants);
    for (txiter it : stage) {
        removeUnchecked(it, reason);
    }
}

int CTxMemPool::Expire(std::chrono::seconds time)
{
    AssertLockHeld(cs);
    indexed_transaction_set::index<entry_time>::type::iterator it = mapTx.get<entry_time>().begin();
    setEntries toremove;
    while (it != mapTx.get<entry_time>().end() && it->GetTime() < time) {
        toremove.insert(mapTx.project<0>(it));
        it++;
    }
    setEntries stage;
    for (txiter removeit : toremove) {
        CalculateDescendants(removeit, stage);
    }
    RemoveStaged(stage, false, MemPoolRemovalReason::EXPIRY);
    return stage.size();
}

void CTxMemPool::addUnchecked(const CTxMemPoolEntry &entry, bool validFeeEstimate)
{
    setEntries setAncestors;
    uint64_t nNoLimit = std::numeric_limits<uint64_t>::max();
    std::string dummy;
    CalculateMemPoolAncestors(entry, setAncestors, nNoLimit, nNoLimit, nNoLimit, nNoLimit, dummy);
    return addUnchecked(entry, setAncestors, validFeeEstimate);
}

void CTxMemPool::UpdateChild(txiter entry, txiter child, bool add)
{
    AssertLockHeld(cs);
    CTxMemPoolEntry::Children s;
    if (add && entry->GetMemPoolChildren().insert(*child).second) {
        cachedInnerUsage += memusage::IncrementalDynamicUsage(s);
    } else if (!add && entry->GetMemPoolChildren().erase(*child)) {
        cachedInnerUsage -= memusage::IncrementalDynamicUsage(s);
    }
}

void CTxMemPool::UpdateParent(txiter entry, txiter parent, bool add)
{
    AssertLockHeld(cs);
    CTxMemPoolEntry::Parents s;
    if (add && entry->GetMemPoolParents().insert(*parent).second) {
        cachedInnerUsage += memusage::IncrementalDynamicUsage(s);
    } else if (!add && entry->GetMemPoolParents().erase(*parent)) {
        cachedInnerUsage -= memusage::IncrementalDynamicUsage(s);
    }
}

CFeeRate CTxMemPool::GetMinFee(size_t sizelimit) const {
    LOCK(cs);
    if (!blockSinceLastRollingFeeBump || rollingMinimumFeeRate == 0)
        return CFeeRate(llround(rollingMinimumFeeRate));

    int64_t time = GetTime();
    if (time > lastRollingFeeUpdate + 10) {
        double halflife = ROLLING_FEE_HALFLIFE;
        if (DynamicMemoryUsage() < sizelimit / 4)
            halflife /= 4;
        else if (DynamicMemoryUsage() < sizelimit / 2)
            halflife /= 2;

        rollingMinimumFeeRate = rollingMinimumFeeRate / pow(2.0, (time - lastRollingFeeUpdate) / halflife);
        lastRollingFeeUpdate = time;

        if (rollingMinimumFeeRate < (double)incrementalRelayFee.GetFeePerK() / 2) {
            rollingMinimumFeeRate = 0;
            return CFeeRate(0);
        }
    }
    return std::max(CFeeRate(llround(rollingMinimumFeeRate)), incrementalRelayFee);
}

void CTxMemPool::trackPackageRemoved(const CFeeRate& rate) {
    AssertLockHeld(cs);
    if (rate.GetFeePerK() > rollingMinimumFeeRate) {
        rollingMinimumFeeRate = rate.GetFeePerK();
        blockSinceLastRollingFeeBump = false;
    }
}

void CTxMemPool::TrimToSize(size_t sizelimit, std::vector<COutPoint>* pvNoSpendsRemaining) {
    AssertLockHeld(cs);

    unsigned nTxnRemoved = 0;
    CFeeRate maxFeeRateRemoved(0);
    while (!mapTx.empty() && DynamicMemoryUsage() > sizelimit) {
        indexed_transaction_set::index<descendant_score>::type::iterator it = mapTx.get<descendant_score>().begin();

        // We set the new mempool min fee to the feerate of the removed set, plus the
        // "minimum reasonable fee rate" (ie some value under which we consider txn
        // to have 0 fee). This way, we don't allow txn to enter mempool with feerate
        // equal to txn which were removed with no block in between.
        CFeeRate removed(it->GetModFeesWithDescendants().GetValue(), it->GetSizeWithDescendants());
        removed += incrementalRelayFee;
        trackPackageRemoved(removed);
        maxFeeRateRemoved = std::max(maxFeeRateRemoved, removed);

        setEntries stage;
        CalculateDescendants(mapTx.project<0>(it), stage);
        nTxnRemoved += stage.size();

        std::vector<CTransaction> txn;
        if (pvNoSpendsRemaining) {
            txn.reserve(stage.size());
            for (txiter iter : stage)
                txn.push_back(iter->GetTx());
        }
        RemoveStaged(stage, false, MemPoolRemovalReason::SIZELIMIT);
        if (pvNoSpendsRemaining) {
            for (const CTransaction& tx : txn) {
                for (const CTxIn& txin : tx.vin) {
                    if (exists(GenTxid::Txid(txin.prevout.hash))) continue;
                    pvNoSpendsRemaining->push_back(txin.prevout);
                }
            }
        }
    }

    if (maxFeeRateRemoved > CFeeRate(0)) {
        LogPrint(BCLog::MEMPOOL, "Removed %u txn, rolling minimum fee bumped to %s\n", nTxnRemoved, maxFeeRateRemoved.ToString());
    }
}

uint64_t CTxMemPool::CalculateDescendantMaximum(txiter entry) const {
    // find parent with highest descendant count
    std::vector<txiter> candidates;
    setEntries counted;
    candidates.push_back(entry);
    uint64_t maximum = 0;
    while (candidates.size()) {
        txiter candidate = candidates.back();
        candidates.pop_back();
        if (!counted.insert(candidate).second) continue;
        const CTxMemPoolEntry::Parents& parents = candidate->GetMemPoolParentsConst();
        if (parents.size() == 0) {
            maximum = std::max(maximum, candidate->GetCountWithDescendants());
        } else {
            for (const CTxMemPoolEntry& i : parents) {
                candidates.push_back(mapTx.iterator_to(i));
            }
        }
    }
    return maximum;
}

void CTxMemPool::GetTransactionAncestry(const uint256& txid, size_t& ancestors, size_t& descendants, size_t* const ancestorsize, CAmount* const ancestorfees) const {
    LOCK(cs);
    auto it = mapTx.find(txid);
    ancestors = descendants = 0;
    if (it != mapTx.end()) {
        ancestors = it->GetCountWithAncestors();
        if (ancestorsize) *ancestorsize = it->GetSizeWithAncestors();
        if (ancestorfees) *ancestorfees = it->GetModFeesWithAncestors().GetValue();
        descendants = CalculateDescendantMaximum(it);
    }
}

bool CTxMemPool::IsLoaded() const
{
    LOCK(cs);
    return m_is_loaded;
}

void CTxMemPool::SetIsLoaded(bool loaded)
{
    LOCK(cs);
    m_is_loaded = loaded;
}
