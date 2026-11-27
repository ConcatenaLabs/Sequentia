// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <consensus/validation.h>
#include <exchangerates.h>
#include <index/txindex.h>
#include <net.h>
#include <net_processing.h>
#include <node/blockstorage.h>
#include <node/context.h>
#include <txmempool.h>
#include <validation.h>
#include <validationinterface.h>
#include <node/transaction.h>

#include <future>

namespace node {
static TransactionError HandleATMPError(const TxValidationState& state, std::string& err_string_out)
{
    err_string_out = state.ToString();
    if (state.IsInvalid()) {
        if (state.GetResult() == TxValidationResult::TX_MISSING_INPUTS) {
            return TransactionError::MISSING_INPUTS;
        }
        return TransactionError::MEMPOOL_REJECTED;
    } else {
        return TransactionError::MEMPOOL_ERROR;
    }
}

TransactionError BroadcastTransaction(NodeContext& node, const CTransactionRef tx, std::string& err_string, const CAmount& max_tx_fee, bool relay, bool wait_callback)
{
    // BroadcastTransaction can be called by either sendrawtransaction RPC or the wallet.
    // chainman, mempool and peerman are initialized before the RPC server and wallet are started
    // and reset after the RPC sever and wallet are stopped.
    assert(node.chainman);
    assert(node.mempool);
    assert(node.peerman);

    std::promise<void> promise;
    uint256 txid = tx->GetHash();
    uint256 wtxid = tx->GetWitnessHash();
    bool callback_set = false;
    // SEQUENTIA: a claim held in the early set beside the mempool, or a spend of
    // one (doc/sequentia/bitcoin-payment-proof.md 6.4), is relayed and answered
    // with HELD_EARLY: it is not in the mempool, and the caller must not count
    // it there. This node's Bitcoin view is read first, outside the chain lock,
    // so a claim on the block just mined is checked at once.
    bool held_early = false;
    if (BtcPayCarriesProof(*tx)) BtcPayEarlyReadBitcoin(*node.chainman);

    {
        LOCK(cs_main);

        // If the transaction is already confirmed in the chain, don't do anything
        // and return early.
        CCoinsViewCache &view = node.chainman->ActiveChainstate().CoinsTip();
        for (size_t o = 0; o < tx->vout.size(); o++) {
            const Coin& existingCoin = view.AccessCoin(COutPoint(txid, o));
            // IsSpent doesn't mean the coin is spent, it means the output doesn't exist.
            // So if the output does exist, then this transaction exists in the chain.
            if (!existingCoin.IsSpent()) return TransactionError::ALREADY_IN_CHAIN;
        }

        // SEQUENTIA: another witness for a pooled transaction that carries
        // bitcoin-payment records is submitted (the mempool may replace the
        // pooled one, section 6.2 of doc/sequentia/bitcoin-payment-proof.md).
        auto has_records = [](const CTransaction& t) {
            for (size_t i = 0; i < t.vin.size() && i < t.witness.vtxinwit.size(); ++i) {
                if (!t.vin[i].m_is_pegin && !t.witness.vtxinwit[i].m_pegin_witness.stack.empty()) return true;
            }
            return false;
        };
        auto pooled = node.mempool->get(txid);
        // Its fee is the pooled one's (same inputs and outputs), already within
        // the limit, so the test run for the fee is skipped: the mempool may keep
        // the newcomer as a variant even when it does not replace (section 6.3).
        bool same_txid_variant = false;
        if (pooled && pooled->GetWitnessHash() != tx->GetWitnessHash() && has_records(*pooled)) {
            pooled = nullptr;
            same_txid_variant = true;
        }
        if (auto mempool_tx = pooled; mempool_tx) {
            // There's already a transaction in the mempool with this txid. Don't
            // try to submit this transaction to the mempool (since it'll be
            // rejected as a TX_CONFLICT), but do attempt to reannounce the mempool
            // transaction if relay=true.
            //
            // The mempool transaction may have the same or different witness (and
            // wtxid) as this transaction. Use the mempool's wtxid for reannouncement.
            wtxid = mempool_tx->GetWitnessHash();
        } else {
            // SEQUENTIA: a claim whose proof ends at a Bitcoin block above the
            // tip's anchor, or a spend of one, may be held in the early set
            // beside the mempool (doc/sequentia/bitcoin-payment-proof.md 6.4).
            const auto early = [&](const TxValidationState& st) EXCLUSIVE_LOCKS_REQUIRED(::cs_main) -> std::optional<TransactionError> {
                CChainState& cs = node.chainman->ActiveChainstate();
                BtcPayEarlyOutcome o = BtcPayEarlyOutcome::NOT_EARLY;
                if (st.GetResult() == TxValidationResult::TX_MISSING_INPUTS) {
                    o = BtcPayEarlyOfferChild(cs, tx, max_tx_fee);
                } else if (st.GetRejectReason() == "btcpay-not-in-anchor-chain" || BtcPayEarlyNoHoldCheck()) {
                    // (With -btcpayearlynoholdcheck, tests only, a transaction the
                    // mempool refused for any reason is offered too.)
                    o = BtcPayEarlyOffer(cs, tx, max_tx_fee);
                }
                if (o == BtcPayEarlyOutcome::FEE_TOO_HIGH) return TransactionError::MAX_FEE_EXCEEDED;
                if (o == BtcPayEarlyOutcome::NOT_EARLY || o == BtcPayEarlyOutcome::NO_ROOM) return std::nullopt;
                held_early = true;
                return TransactionError::HELD_EARLY;
            };
            // Transaction is not already in the mempool.
            if (max_tx_fee > 0 && !same_txid_variant) {
                // First, call ATMP with test_accept and check the fee. If ATMP
                // fails here, return error immediately.
                const MempoolAcceptResult result = node.chainman->ProcessTransaction(tx, /*test_accept=*/ true);
                if (result.m_result_type != MempoolAcceptResult::ResultType::VALID) {
                    const std::optional<TransactionError> e = early(result.m_state);
                    if (!e) return HandleATMPError(result.m_state, err_string);
                    if (*e != TransactionError::HELD_EARLY) return *e;
                } else if (g_con_any_asset_fees) {
                    CValue mBaseFeesValue = ExchangeRateMap::GetInstance().ConvertAmountToValue(result.m_base_fees.value(), tx->GetFeeAsset(::policyAsset));
                    if (mBaseFeesValue.GetValue() > max_tx_fee) {
                        return TransactionError::MAX_FEE_EXCEEDED;
                    }
                } else if (result.m_base_fees.value() > max_tx_fee) {
                    return TransactionError::MAX_FEE_EXCEEDED;
                }
            }
            // Try to submit the transaction to the mempool.
            if (!held_early) {
                const MempoolAcceptResult result = node.chainman->ProcessTransaction(tx, /*test_accept=*/ false);
                if (result.m_result_type != MempoolAcceptResult::ResultType::VALID) {
                    const std::optional<TransactionError> e = early(result.m_state);
                    if (!e) return HandleATMPError(result.m_state, err_string);
                    if (*e != TransactionError::HELD_EARLY) return *e;
                }
            }

            // Transaction was accepted to the mempool (or held early).

            if (relay && !held_early) {
                // the mempool tracks locally submitted transactions to make a
                // best-effort of initial broadcast
                node.mempool->AddUnbroadcastTx(txid);
            }

            if (wait_callback && !held_early) {
                // For transactions broadcast from outside the wallet, make sure
                // that the wallet has been notified of the transaction before
                // continuing.
                //
                // This prevents a race where a user might call sendrawtransaction
                // with a transaction to/from their wallet, immediately call some
                // wallet RPC, and get a stale result because callbacks have not
                // yet been processed.
                CallFunctionInValidationInterfaceQueue([&promise] {
                    promise.set_value();
                });
                callback_set = true;
            }
        }
    } // cs_main

    if (callback_set) {
        // Wait until Validation Interface clients have been notified of the
        // transaction entering the mempool.
        promise.get_future().wait();
    }

    if (relay) {
        // A local broadcast, first or repeated: offer it to every peer, even
        // one believed to have it already (see CNode::PushTxInventory).
        node.peerman->RelayTransaction(txid, wtxid, /*reannounce=*/true);
    }

    return held_early ? TransactionError::HELD_EARLY : TransactionError::OK;
}

CTransactionRef GetTransaction(const CBlockIndex* const block_index, const CTxMemPool* const mempool, const uint256& hash, const Consensus::Params& consensusParams, uint256& hashBlock)
{
    if (mempool && !block_index) {
        CTransactionRef ptx = mempool->get(hash);
        if (ptx) return ptx;
    }
    if (g_txindex) {
        CTransactionRef tx;
        uint256 block_hash;
        if (g_txindex->FindTx(hash, block_hash, tx)) {
            if (!block_index || block_index->GetBlockHash() == block_hash) {
                // Don't return the transaction if the provided block hash doesn't match.
                // The case where a transaction appears in multiple blocks (e.g. reorgs or
                // BIP30) is handled by the block lookup below.
                hashBlock = block_hash;
                return tx;
            }
        }
    }
    if (block_index) {
        CBlock block;
        if (ReadBlockFromDisk(block, block_index, consensusParams)) {
            for (const auto& tx : block.vtx) {
                if (tx->GetHash() == hash) {
                    hashBlock = block_index->GetBlockHash();
                    return tx;
                }
            }
        }
    }
    return nullptr;
}
} // namespace node
