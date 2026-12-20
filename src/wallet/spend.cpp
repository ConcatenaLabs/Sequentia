// Copyright (c) 2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <blind.h> // ELEMENTS: for RangeproofSize
#include <supervision.h>
#include <consensus/amount.h>
#include <consensus/validation.h>
#include <exchangerates.h>
#include <interfaces/chain.h>
#include <issuance.h> // ELEMENTS: for GenerateAssetEntropy and others
#include <policy/policy.h>
#include <rpc/util.h>  // for GetDestinationBlindingKey and IsBlindDestination
#include <script/signingprovider.h>
#include <util/check.h>
#include <util/fees.h>
#include <util/moneystr.h>
#include <util/rbf.h>
#include <util/translation.h>
#include <wallet/coincontrol.h>
#include <wallet/fees.h>
#include <wallet/receive.h>
#include <wallet/spend.h>

#include <thread>
#include <wallet/transaction.h>
#include <wallet/wallet.h>

using interfaces::FoundBlock;

namespace wallet {
static constexpr size_t OUTPUT_GROUP_MAX_ENTRIES{100};

int GetTxSpendSize(const CWallet& wallet, const CWalletTx& wtx, unsigned int out, bool use_max_sig)
{
    return CalculateMaximumSignedInputSize(wtx.tx->vout[out], &wallet, use_max_sig);
}

std::string COutput::ToString(const CWallet& wallet) const
{
    return strprintf("COutput(%s, %d, %d) [%s] [%s]", tx->GetHash().ToString(), i, nDepth, FormatMoney(tx->GetOutputValueOut(wallet, i)), tx->GetOutputAsset(wallet, i).GetHex());
}

// Helper for producing a max-sized low-S low-R signature (eg 71 bytes)
// or a max-sized low-S signature (e.g. 72 bytes) if use_max_sig is true
bool DummySignInput(const SigningProvider& provider, CMutableTransaction& tx, const size_t nIn, const CTxOut& txout, bool use_max_sig)
{
    // Fill in dummy signatures for fee calculation.
    const CScript& scriptPubKey = txout.scriptPubKey;
    SignatureData sigdata;

    if (!ProduceSignature(provider, use_max_sig ? DUMMY_MAXIMUM_SIGNATURE_CREATOR : DUMMY_SIGNATURE_CREATOR, scriptPubKey, sigdata)) {
        return false;
    }
    UpdateTransaction(tx, nIn, sigdata);
    return true;
}

// Helper for producing a bunch of max-sized low-S low-R signatures (eg 71 bytes)
bool CWallet::DummySignTx(CMutableTransaction &txNew, const std::vector<CTxOut> &txouts, const CCoinControl* coin_control) const
{
    // Fill in dummy signatures for fee calculation.
    int nIn = 0;
    for (const auto& txout : txouts)
    {
        CTxIn& txin = txNew.vin[nIn];
        // If weight was provided, fill the input to that weight
        if (coin_control && coin_control->HasInputWeight(txin.prevout)) {
            if (!FillInputToWeight(txNew, nIn, coin_control->GetInputWeight(txin.prevout))) {
                return false;
            }
            nIn++;
            continue;
        }
        // Use max sig if watch only inputs were used or if this particular input is an external input
        // to ensure a sufficient fee is attained for the requested feerate.
        const bool use_max_sig = coin_control && (coin_control->fAllowWatchOnly || coin_control->IsExternalSelected(txin.prevout));
        const std::unique_ptr<SigningProvider> provider = GetSolvingProvider(txout.scriptPubKey);
        if (!provider || !DummySignInput(*provider, txNew, nIn, txout, use_max_sig)) {
            if (!coin_control || !DummySignInput(coin_control->m_external_provider, txNew, nIn, txout, use_max_sig)) {
                return false;
            }
        }

        nIn++;
    }
    return true;
}

bool FillInputToWeight(CMutableTransaction& mtx, size_t nIn, int64_t target_weight)
{
    assert(mtx.vin[nIn].scriptSig.empty());
    assert(mtx.witness.vtxinwit[nIn].scriptWitness.IsNull());

    int64_t txin_weight = GetTransactionInputWeight(CTransaction(mtx), nIn);

    // Do nothing if the weight that should be added is less than the weight that already exists
    if (target_weight < txin_weight) {
        return false;
    }
    if (target_weight == txin_weight) {
        return true;
    }

    // Subtract current txin weight, which should include empty witness stack
    int64_t add_weight = target_weight - txin_weight;
    assert(add_weight > 0);

    // We will want to subtract the size of the Compact Size UInt that will also be serialized.
    // However doing so when the size is near a boundary can result in a problem where it is not
    // possible to have a stack element size and combination to exactly equal a target.
    // To avoid this possibility, if the weight to add is less than 10 bytes greater than
    // a boundary, the size will be split so that 2/3rds will be in one stack element, and
    // the remaining 1/3rd in another. Using 3rds allows us to avoid additional boundaries.
    // 10 bytes is used because that accounts for the maximum size. This does not need to be super precise.
    if ((add_weight >= 253 && add_weight < 263)
        || (add_weight > std::numeric_limits<uint16_t>::max() && add_weight <= std::numeric_limits<uint16_t>::max() + 10)
        || (add_weight > std::numeric_limits<uint32_t>::max() && add_weight <= std::numeric_limits<uint32_t>::max() + 10)) {
        int64_t first_weight = add_weight / 3;
        add_weight -= first_weight;

        first_weight -= GetSizeOfCompactSize(first_weight);
        mtx.witness.vtxinwit[nIn].scriptWitness.stack.emplace(mtx.witness.vtxinwit[nIn].scriptWitness.stack.end(), first_weight, 0);
    }

    add_weight -= GetSizeOfCompactSize(add_weight);
    mtx.witness.vtxinwit[nIn].scriptWitness.stack.emplace(mtx.witness.vtxinwit[nIn].scriptWitness.stack.end(), add_weight, 0);
    assert(GetTransactionInputWeight(CTransaction(mtx), nIn) == target_weight);

    return true;
}

int CalculateMaximumSignedInputSize(const CTxOut& txout, const SigningProvider* provider, bool use_max_sig) {
    CMutableTransaction txn;
    txn.vin.push_back(CTxIn(COutPoint()));
    if (!provider || !DummySignInput(*provider, txn, 0, txout, use_max_sig)) {
        return -1;
    }
    return GetVirtualTransactionInputSize(CTransaction(txn));
}

int CalculateMaximumSignedInputSize(const CTxOut& txout, const CWallet* wallet, bool use_max_sig)
{
    const std::unique_ptr<SigningProvider> provider = wallet->GetSolvingProvider(txout.scriptPubKey);
    return CalculateMaximumSignedInputSize(txout, provider.get(), use_max_sig);
}

// Returns pair of vsize and weight
TxSize CalculateMaximumSignedTxSize(const CTransaction &tx, const CWallet *wallet, const CCoinControl* coin_control) EXCLUSIVE_LOCKS_REQUIRED(wallet->cs_wallet)
{
    std::vector<CTxOut> txouts;
    // Look up the inputs. The inputs are either in the wallet, or in coin_control.
    for (const CTxIn& input : tx.vin) {
        const auto mi = wallet->mapWallet.find(input.prevout.hash);
        if (mi != wallet->mapWallet.end()) {
            assert(input.prevout.n < mi->second.tx->vout.size());
            txouts.emplace_back(mi->second.tx->vout[input.prevout.n]);
        } else if (CTxOut txout; coin_control && coin_control->GetExternalOutput(input.prevout, txout)) {
            txouts.emplace_back(txout);
        } else if (const auto held = wallet->m_held_transactions.find(input.prevout.hash);
                   held != wallet->m_held_transactions.end() && input.prevout.n < held->second.tx->vout.size() &&
                   wallet->m_building_step != 0 && held->second.step == wallet->m_building_step &&
                   wallet->m_building_thread == std::this_thread::get_id()) {
            // SEQUENTIA: an output of a transaction built earlier in the same
            // build, held unsent (buildonly): only that build, on its thread.
            txouts.emplace_back(held->second.tx->vout[input.prevout.n]);
        } else {
            return TxSize{-1, -1};
        }
    }
    return CalculateMaximumSignedTxSize(tx, wallet, txouts, coin_control);
}

// txouts needs to be in the order of tx.vin
TxSize CalculateMaximumSignedTxSize(const CTransaction &tx, const CWallet *wallet, const std::vector<CTxOut>& txouts, const CCoinControl* coin_control)
{
    CMutableTransaction txNew(tx);
    if (!wallet->DummySignTx(txNew, txouts, coin_control)) {
        return TxSize{-1, -1};
    }
    CTransaction ctx(txNew);
    int64_t vsize = GetVirtualTransactionSize(ctx);
    int64_t weight = GetTransactionWeight(ctx);
    // ELEMENTS: use discounted vsize for CTs if enabled
    if (Params().GetCreateDiscountCT()) {
        vsize = GetDiscountVirtualTransactionSize(ctx);
    }

    return TxSize{vsize, weight};
}

void AvailableCoins(const CWallet& wallet, std::vector<COutput> &vCoins, const CCoinControl *coinControl, const CAmount &nMinimumAmount, const CAmount &nMaximumAmount, const CAmount &nMinimumSumAmount, const uint64_t nMaximumCount, const CAsset* asset_filter) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);

    vCoins.clear();
    CAmount nTotal = 0;
    // Either the WALLET_FLAG_AVOID_REUSE flag is not set (in which case we always allow), or we default to avoiding, and only in the case where
    // a coin control object is provided, and has the avoid address reuse flag set to false, do we allow already used addresses
    bool allow_used_addresses = !wallet.IsWalletFlagSet(WALLET_FLAG_AVOID_REUSE) || (coinControl && !coinControl->m_avoid_address_reuse);
    const int min_depth = {coinControl ? coinControl->m_min_depth : DEFAULT_MIN_DEPTH};
    const int max_depth = {coinControl ? coinControl->m_max_depth : DEFAULT_MAX_DEPTH};
    const bool only_safe = {coinControl ? !coinControl->m_include_unsafe_inputs : true};

    // The coins of one transaction; true once enough are found.
    const auto outputs = [&](const uint256& txid, const CWalletTx& wtx, int nDepth, bool safeTx) -> bool {
        for (unsigned int i = 0; i < wtx.tx->vout.size(); i++) {
            // Only consider selected coins if add_inputs is false
            if (coinControl && !coinControl->m_add_inputs && !coinControl->IsSelected(COutPoint(txid, i))) {
                continue;
            }

            // SEQUENTIA: see CCoinControl::m_only_explicit_inputs. The wallet can
            // unblind its own outputs, so the amount below is known here -- but it
            // is not known to a transaction that carries no blinding, which is why
            // the test is on the output as it stands on chain rather than on what
            // the wallet can work out about it.
            if (coinControl && coinControl->m_only_explicit_inputs &&
                !(wtx.tx->vout[i].nValue.IsExplicit() && wtx.tx->vout[i].nAsset.IsExplicit())) {
                continue;
            }

            CAmount outValue = wtx.GetOutputValueOut(wallet, i);
            CAsset asset = wtx.GetOutputAsset(wallet, i);
            if (asset_filter && asset != *asset_filter) {
                continue;
            }
            if (outValue < nMinimumAmount || (asset == Params().GetConsensus().pegged_asset && outValue > nMaximumAmount)) {
                continue;
            }

            if (coinControl && coinControl->HasSelected() && !coinControl->fAllowOtherInputs && !coinControl->IsSelected(COutPoint(txid, i)))
                continue;

            if (wallet.IsLockedCoin(txid, i))
                continue;

            if (wallet.IsSpent(txid, i))
                continue;

            isminetype mine = wallet.IsMine(wtx.tx->vout[i]);

            if (mine == ISMINE_NO) {
                continue;
            }

            if (!allow_used_addresses && wallet.IsSpentKey(txid, i)) {
                continue;
            }

            std::unique_ptr<SigningProvider> provider = wallet.GetSolvingProvider(wtx.tx->vout[i].scriptPubKey);

            bool solvable = provider ? IsSolvable(*provider, wtx.tx->vout[i].scriptPubKey) : false;
            bool spendable = ((mine & ISMINE_SPENDABLE) != ISMINE_NO) || (((mine & ISMINE_WATCH_ONLY) != ISMINE_NO) && (coinControl && coinControl->fAllowWatchOnly && solvable));

            vCoins.push_back(COutput(wallet, wtx, i, nDepth, spendable, solvable, safeTx, (coinControl && coinControl->fAllowWatchOnly)));

            // Checks the sum amount of all UTXO's.
            if (nMinimumSumAmount != MAX_MONEY) {
                nTotal += outValue;

                if (nTotal >= nMinimumSumAmount) {
                    return true;
                }
            }

            // Checks the maximum number of UTXO's.
            if (nMaximumCount > 0 && vCoins.size() >= nMaximumCount) {
                return true;
            }
        }
        return false;
    };

    std::set<uint256> trusted_parents;
    for (const auto& entry : wallet.mapWallet)
    {
        const uint256& wtxid = entry.first;
        const CWalletTx& wtx = entry.second;

        if (wallet.IsTxImmatureCoinBase(wtx))
            continue;

        int nDepth = wallet.GetTxDepthInMainChain(wtx);
        if (nDepth < 0)
            continue;

        // We should not consider coins which aren't at least in our mempool
        // It's possible for these to be conflicted via ancestors which we may never be able to detect
        if (nDepth == 0 && !wtx.InMempool())
            continue;

        bool safeTx = CachedTxIsTrusted(wallet, wtx, trusted_parents);

        // We should not consider coins from transactions that are replacing
        // other transactions.
        //
        // Example: There is a transaction A which is replaced by bumpfee
        // transaction B. In this case, we want to prevent creation of
        // a transaction B' which spends an output of B.
        //
        // Reason: If transaction A were initially confirmed, transactions B
        // and B' would no longer be valid, so the user would have to create
        // a new transaction C to replace B'. However, in the case of a
        // one-block reorg, transactions B' and C might BOTH be accepted,
        // when the user only wanted one of them. Specifically, there could
        // be a 1-block reorg away from the chain where transactions A and C
        // were accepted to another chain where B, B', and C were all
        // accepted.
        if (nDepth == 0 && wtx.mapValue.count("replaces_txid")) {
            safeTx = false;
        }

        // Similarly, we should not consider coins from transactions that
        // have been replaced. In the example above, we would want to prevent
        // creation of a transaction A' spending an output of A, because if
        // transaction B were initially confirmed, conflicting with A and
        // A', we wouldn't want to the user to create a transaction D
        // intending to replace A', but potentially resulting in a scenario
        // where A, A', and D could all be accepted (instead of just B and
        // D, or just A and A' like the user would want).
        if (nDepth == 0 && wtx.mapValue.count("replaced_by_txid")) {
            safeTx = false;
        }

        if (only_safe && !safeTx) {
            continue;
        }

        if (nDepth < min_depth || nDepth > max_depth) {
            continue;
        }

        if (outputs(wtxid, wtx, nDepth, safeTx)) return;
    }

    // SEQUENTIA: while a command builds without sending (buildonly), what it
    // built before is held rather than in the wallet. Its outputs to this wallet
    // are offered as the wallet offers those of a transaction of its own that
    // it has sent: unconfirmed, and safe to spend.
    if (wallet.m_building_step != 0 && wallet.m_building_thread == std::this_thread::get_id() && min_depth <= 0) {
        for (const auto& [txid, held] : wallet.m_held_transactions) {
            if (held.step != wallet.m_building_step || !held.wtx) continue;
            if (outputs(txid, *held.wtx, 0, /*safeTx=*/true)) return;
        }
    }
}

CAmountMap GetAvailableBalance(const CWallet& wallet, const CCoinControl* coinControl)
{
    LOCK(wallet.cs_wallet);

    CAmountMap balance;
    std::vector<COutput> vCoins;
    AvailableCoins(wallet, vCoins, coinControl);
    for (const COutput& out : vCoins) {
        if (out.fSpendable) {
            CAmount amt = out.tx->GetOutputValueOut(wallet, out.i);
            if (amt < 0) {
                continue;
            }
            balance[out.tx->GetOutputAsset(wallet, out.i)] += amt;
        }
    }
    return balance;
}

const CTxOut& FindNonChangeParentOutput(const CWallet& wallet, const CTransaction& tx, int output) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    const CTransaction* ptx = &tx;
    int n = output;
    while (OutputIsChange(wallet, ptx->vout[n]) && ptx->vin.size() > 0) {
        const COutPoint& prevout = ptx->vin[0].prevout;
        auto it = wallet.mapWallet.find(prevout.hash);
        if (it == wallet.mapWallet.end() || it->second.tx->vout.size() <= prevout.n ||
            !wallet.IsMine(it->second.tx->vout[prevout.n])) {
            break;
        }
        ptx = it->second.tx.get();
        n = prevout.n;
    }
    return ptx->vout[n];
}

std::map<CTxDestination, std::vector<COutput>> ListCoins(const CWallet& wallet) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);

    std::map<CTxDestination, std::vector<COutput>> result;
    std::vector<COutput> availableCoins;

    AvailableCoins(wallet, availableCoins);

    for (const COutput& coin : availableCoins) {
        CTxDestination address;
        if ((coin.fSpendable || (wallet.IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS) && coin.fSolvable)) &&
            ExtractDestination(FindNonChangeParentOutput(wallet, *coin.tx->tx, coin.i).scriptPubKey, address)) {
            result[address].emplace_back(std::move(coin));
        }
    }

    std::vector<COutPoint> lockedCoins;
    wallet.ListLockedCoins(lockedCoins);
    // Include watch-only for LegacyScriptPubKeyMan wallets without private keys
    const bool include_watch_only = wallet.GetLegacyScriptPubKeyMan() && wallet.IsWalletFlagSet(WALLET_FLAG_DISABLE_PRIVATE_KEYS);
    const isminetype is_mine_filter = include_watch_only ? ISMINE_WATCH_ONLY : ISMINE_SPENDABLE;
    for (const COutPoint& output : lockedCoins) {
        auto it = wallet.mapWallet.find(output.hash);
        if (it != wallet.mapWallet.end()) {
            int depth = wallet.GetTxDepthInMainChain(it->second);
            if (depth >= 0 && output.n < it->second.tx->vout.size() &&
                wallet.IsMine(it->second.tx->vout[output.n]) == is_mine_filter
            ) {
                CTxDestination address;
                if (ExtractDestination(FindNonChangeParentOutput(wallet, *it->second.tx, output.n).scriptPubKey, address)) {
                    result[address].emplace_back(
                        wallet, it->second, output.n, depth, true /* spendable */, true /* solvable */, false /* safe */);
                }
            }
        }
    }

    return result;
}

std::vector<OutputGroup> GroupOutputs(const CWallet& wallet, const std::vector<COutput>& outputs, const CoinSelectionParams& coin_sel_params, const CoinEligibilityFilter& filter, bool positive_only)
{
    std::vector<OutputGroup> groups_out;

    if (!coin_sel_params.m_avoid_partial_spends) {
        // Allowing partial spends  means no grouping. Each COutput gets its own OutputGroup.
        for (const COutput& output : outputs) {
            // Skip outputs we cannot spend
            if (!output.fSpendable) continue;

            size_t ancestors, descendants;
            wallet.chain().getTransactionAncestry(output.tx->GetHash(), ancestors, descendants);
            CInputCoin input_coin = output.GetInputCoin(wallet);

            // Make an OutputGroup containing just this output
            OutputGroup group{coin_sel_params};
            group.Insert(input_coin, output.nDepth, CachedTxIsFromMe(wallet, *output.tx, ISMINE_ALL), ancestors, descendants, positive_only);

            // Check the OutputGroup's eligibility. Only add the eligible ones.
            if (positive_only && group.GetSelectionAmount() <= 0) continue;
            if (group.m_outputs.size() > 0 && group.EligibleForSpending(filter)) groups_out.push_back(group);
        }
        return groups_out;
    }

    // We want to combine COutputs that have the same scriptPubKey into single OutputGroups
    // except when there are more than OUTPUT_GROUP_MAX_ENTRIES COutputs grouped in an OutputGroup.
    // To do this, we maintain a map where the key is the scriptPubKey and the value is a vector of OutputGroups.
    // For each COutput, we check if the scriptPubKey is in the map, and if it is, the COutput's CInputCoin is added
    // to the last OutputGroup in the vector for the scriptPubKey. When the last OutputGroup has
    // OUTPUT_GROUP_MAX_ENTRIES CInputCoins, a new OutputGroup is added to the end of the vector.
    std::map<CScript, std::vector<OutputGroup>> spk_to_groups_map;
    for (const auto& output : outputs) {
        // Skip outputs we cannot spend
        if (!output.fSpendable) continue;

        size_t ancestors, descendants;
        wallet.chain().getTransactionAncestry(output.tx->GetHash(), ancestors, descendants);
        CInputCoin input_coin = output.GetInputCoin(wallet);
        CScript spk = input_coin.txout.scriptPubKey;

        std::vector<OutputGroup>& groups = spk_to_groups_map[spk];

        if (groups.size() == 0) {
            // No OutputGroups for this scriptPubKey yet, add one
            groups.emplace_back(coin_sel_params);
        }

        // Get the last OutputGroup in the vector so that we can add the CInputCoin to it
        // A pointer is used here so that group can be reassigned later if it is full.
        OutputGroup* group = &groups.back();

        // Check if this OutputGroup is full. We limit to OUTPUT_GROUP_MAX_ENTRIES when using -avoidpartialspends
        // to avoid surprising users with very high fees.
        if (group->m_outputs.size() >= OUTPUT_GROUP_MAX_ENTRIES) {
            // The last output group is full, add a new group to the vector and use that group for the insertion
            groups.emplace_back(coin_sel_params);
            group = &groups.back();
        }

        // Add the input_coin to group
        group->Insert(input_coin, output.nDepth, CachedTxIsFromMe(wallet, *output.tx, ISMINE_ALL), ancestors, descendants, positive_only);
    }

    // Now we go through the entire map and pull out the OutputGroups
    for (const auto& spk_and_groups_pair: spk_to_groups_map) {
        const std::vector<OutputGroup>& groups_per_spk= spk_and_groups_pair.second;

        // Go through the vector backwards. This allows for the first item we deal with being the partial group.
        for (auto group_it = groups_per_spk.rbegin(); group_it != groups_per_spk.rend(); group_it++) {
            const OutputGroup& group = *group_it;

            // Don't include partial groups if there are full groups too and we don't want partial groups
            if (group_it == groups_per_spk.rbegin() && groups_per_spk.size() > 1 && !filter.m_include_partial_groups) {
                continue;
            }

            // Check the OutputGroup's eligibility. Only add the eligible ones.
            if (positive_only && group.GetSelectionAmount() <= 0) continue;
            if (group.m_outputs.size() > 0 && group.EligibleForSpending(filter)) groups_out.push_back(group);
        }
    }

    return groups_out;
}

std::optional<SelectionResult> AttemptSelection(const CWallet& wallet, const CAmountMap& mapTargetValue, const CoinEligibilityFilter& eligibility_filter, std::vector<COutput> coins,
                               const CoinSelectionParams& coin_selection_params)
{
    // Vector of results. We will choose the best one based on waste.
    // std::vector<std::tuple<CAmount, std::set<CInputCoin>, CAmountMap>> results;
    std::vector<SelectionResult> results;

    // ELEMENTS: BnB only for policy asset?
    if (mapTargetValue.size() == 1) {
        // Note that unlike KnapsackSolver, we do not include the fee for creating a change output as BnB will not create a change output.
        std::vector<OutputGroup> positive_groups = GroupOutputs(wallet, coins, coin_selection_params, eligibility_filter, true /* positive_only */);

        // ELEMENTS:
        CAsset asset = mapTargetValue.begin()->first;
        CAmount nTargetValue = mapTargetValue.begin()->second;
        // Get output groups that only contain this asset.
        std::vector<OutputGroup> asset_groups;
        for (OutputGroup g : positive_groups) {
            bool add = true;
            for (CInputCoin c : g.m_outputs) {
                if (c.asset != asset) {
                    add = false;
                    break;
                }
            }

            if (add) {
                asset_groups.push_back(g);
            }
        }
        // END ELEMENTS

        if (auto bnb_result{SelectCoinsBnB(positive_groups, nTargetValue, coin_selection_params.m_cost_of_change)}) {
            bnb_result->ComputeAndSetWaste(CAmount(0));
            results.push_back(*bnb_result);
        }

        // We include the minimum final change for SRD as we do want to avoid making really small change.
        // KnapsackSolver does not need this because it includes MIN_CHANGE internally.
        const CAmount srd_target = nTargetValue + coin_selection_params.m_change_fee + MIN_FINAL_CHANGE;
        if (auto srd_result{SelectCoinsSRD(positive_groups, srd_target)}) {
            srd_result->ComputeAndSetWaste(coin_selection_params.m_cost_of_change);
            results.push_back(*srd_result);
        }
    }

    // The knapsack solver has some legacy behavior where it will spend dust outputs. We retain this behavior, so don't filter for positive only here.
    std::vector<OutputGroup> all_groups = GroupOutputs(wallet, coins, coin_selection_params, eligibility_filter, false /* positive_only */);
    // While mapTargetValue includes the transaction fees for non-input things, it does not include the fee for creating a change output.
    // So we need to include that for KnapsackSolver as well, as we are expecting to create a change output.
    CAmountMap mapTargetValue_copy = mapTargetValue;
    if (!coin_selection_params.m_subtract_fee_outputs) {
        mapTargetValue_copy[coin_selection_params.m_fee_asset] += coin_selection_params.m_change_fee;
    }

    if (auto knapsack_result{KnapsackSolver(all_groups, mapTargetValue_copy, coin_selection_params.m_fee_asset)}) {
         knapsack_result->ComputeAndSetWaste(coin_selection_params.m_cost_of_change);
         results.push_back(*knapsack_result);
    }

    if (results.size() == 0) {
        // No solution found
        return std::nullopt;
    }

    // Choose the result with the least waste
    // If the waste is the same, choose the one which spends more inputs.
    auto& best_result = *std::min_element(results.begin(), results.end());
    return best_result;
}

std::optional<SelectionResult> SelectCoins(const CWallet& wallet, const std::vector<COutput>& vAvailableCoins, const CAmountMap& mapTargetValue, const CCoinControl& coin_control, const CoinSelectionParams& coin_selection_params) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    AssertLockHeld(wallet.cs_wallet);
    std::vector<COutput> vCoins(vAvailableCoins);
    CAmountMap value_to_select = mapTargetValue;

    OutputGroup preset_inputs(coin_selection_params);

    // coin control -> return all selected outputs (we want all selected to go into the transaction for sure)
    if (coin_control.HasSelected() && !coin_control.fAllowOtherInputs)
    {
        for (const COutput& out : vCoins)
        {
            if (!out.fSpendable) continue;

            CAmount amt = out.tx->GetOutputValueOut(wallet, out.i);
            if (amt < 0) {
                continue;
            }
            /* Set depth, from_me, ancestors, and descendants to 0 or false as these don't matter for preset inputs as no actual selection is being done.
             * positive_only is set to false because we want to include all preset inputs, even if they are dust.
             */
            preset_inputs.Insert(out.GetInputCoin(wallet), 0, false, 0, 0, false);
        }
        SelectionResult result(mapTargetValue);
        result.AddInput(preset_inputs);
        if (result.GetSelectedValue() < mapTargetValue) return std::nullopt;
        return result;
    }

    // calculate value from preset inputs and store them
    std::set<CInputCoin> setPresetCoins;

    std::vector<COutPoint> vPresetInputs;
    coin_control.ListSelected(vPresetInputs);
    for (const COutPoint& outpoint : vPresetInputs) {
        int input_bytes = -1;
        CTxOut txout;
        std::map<uint256, CWalletTx>::const_iterator it = wallet.mapWallet.find(outpoint.hash);
        CInputCoin coin(outpoint, txout, 0); // dummy initialization
        if (it != wallet.mapWallet.end()) {
            const CWalletTx& wtx = it->second;
            // Clearly invalid input, fail
            if (wtx.tx->vout.size() <= outpoint.n) {
                return std::nullopt;
            }
            // Just to calculate the marginal byte size
            if (GetTxSpendSize(wallet, wtx, outpoint.n, outpoint.n) < 0) {
                // SEQUENTIA: nothing in this wallet signs for that script, so its
                // size cannot be derived from it. A supervision freeze record is
                // the case in hand: it is spent under a consensus rule rather than
                // by a key, and its transaction is in the wallet because the wallet
                // CREATED the freeze.
                //
                // Dropping it here does not drop it from the transaction. The
                // caller preselected it, so it survives into the funded result
                // either way; all that is lost is its weight, and the fee then
                // comes out short by exactly the bytes nobody counted. An
                // input_weights entry is the caller stating that weight, and is
                // documented as overriding the calculated size, so it is honoured
                // before giving up rather than after.
                if (!coin_control.HasInputWeight(outpoint)) continue;
                txout = wtx.tx->vout.at(outpoint.n);
            } else {
                input_bytes = GetTxSpendSize(wallet, wtx, outpoint.n, false);
                txout = wtx.tx->vout.at(outpoint.n);
                coin = CInputCoin(wallet, &wtx, outpoint.n, input_bytes);
            }
        } else {
            // The input is external. We did not find the tx in mapWallet.
            if (!coin_control.GetExternalOutput(outpoint, txout)) {
                return std::nullopt;
            }
            input_bytes = CalculateMaximumSignedInputSize(txout, &coin_control.m_external_provider, /* use_max_sig */ true);
            // ELEMENTS: one more try to get a signed input size: for pegins,
            //  the outpoint is provided as external data but the information
            //  needed to spend is in the wallet (not the external provider,
            //  as the user is expecting the wallet to remember this information
            //  after they called getpeginaddress). So try estimating size with
            //  the wallet rather than the external provider.
            if (input_bytes == -1) {
                input_bytes = CalculateMaximumSignedInputSize(txout, &wallet, /* use_max_sig */ true);
            }
            if (!txout.nValue.IsExplicit() || !txout.nAsset.IsExplicit()) {
                return std::nullopt; // We can't get its value, so abort
            }
            coin = CInputCoin(outpoint, txout, input_bytes);
        }
        // If available, override calculated size with coin control specified size
        if (coin_control.HasInputWeight(outpoint)) {
            input_bytes = GetVirtualTransactionSize(coin_control.GetInputWeight(outpoint), 0, 0);
            coin = CInputCoin(outpoint, txout, input_bytes);
        }

        if (coin.m_input_bytes == -1) {
            // error = _("Missing solving data for estimating transaction size"); // ELEMENTS
            return std::nullopt; // Not solvable, can't estimate size for fee
        }
        // SEQUENTIA: what a preset input contributes and what it costs are in two
        // different assets, and only coincidentally the same one. It contributes
        // `value` of ITS asset; it costs the fee for its own bytes, and a fee is
        // denominated in the FEE asset -- which is what GetFee is told below.
        // Folding the second into the first, as one effective_value, is right only
        // while those two assets agree, and charges the input's weight to the wrong
        // asset's target when they do not: preselect a GOLD input on a transaction
        // paying its fee in SEQ and the wallet goes looking for more GOLD to cover a
        // fee that will never be paid in GOLD.
        //
        // Where the preset input IS in the fee asset -- every transaction this
        // wallet built before supervision records arrived -- the two lines below
        // collapse back into the single one they replace, so nothing else moves.
        const CAmount input_fee = coin_selection_params.m_effective_feerate.GetFee(coin.m_input_bytes, coin_selection_params.m_fee_asset);
        coin.effective_value = coin.value - input_fee;
        value_to_select[coin.asset] -= coin.value;
        if (!coin_selection_params.m_subtract_fee_outputs) {
            value_to_select[coin_selection_params.m_fee_asset] += input_fee;
        }
        setPresetCoins.insert(coin);
        /* Set depth, from_me, ancestors, and descendants to 0 or false as don't matter for preset inputs as no actual selection is being done.
         * positive_only is set to false because we want to include all preset inputs, even if they are dust.
         */
        preset_inputs.Insert(coin, 0, false, 0, 0, false);
    }

    // remove preset inputs from vCoins so that Coin Selection doesn't pick them.
    for (std::vector<COutput>::iterator it = vCoins.begin(); it != vCoins.end() && coin_control.HasSelected();)
    {
        if (setPresetCoins.count(it->GetInputCoin(wallet)))
            it = vCoins.erase(it);
        else
            ++it;
    }

    unsigned int limit_ancestor_count = 0;
    unsigned int limit_descendant_count = 0;
    wallet.chain().getPackageLimits(limit_ancestor_count, limit_descendant_count);
    const size_t max_ancestors = (size_t)std::max<int64_t>(1, limit_ancestor_count);
    const size_t max_descendants = (size_t)std::max<int64_t>(1, limit_descendant_count);
    const bool fRejectLongChains = gArgs.GetBoolArg("-walletrejectlongchains", DEFAULT_WALLET_REJECT_LONG_CHAINS);

    // ELEMENTS: filter coins for assets we are interested in; always keep asset for fees
    for (std::vector<COutput>::iterator it = vCoins.begin(); it != vCoins.end() && coin_control.HasSelected();) {
        CAsset asset = it->GetInputCoin(wallet).asset;
        if (asset != coin_selection_params.m_fee_asset && mapTargetValue.find(asset) == mapTargetValue.end()) {
            it = vCoins.erase(it);
        } else {
            ++it;
        }
    }

    // form groups from remaining coins; note that preset coins will not
    // automatically have their associated (same address) coins included
    if (coin_control.m_avoid_partial_spends && vCoins.size() > OUTPUT_GROUP_MAX_ENTRIES) {
        // Cases where we have 101+ outputs all pointing to the same destination may result in
        // privacy leaks as they will potentially be deterministically sorted. We solve that by
        // explicitly shuffling the outputs before processing
        Shuffle(vCoins.begin(), vCoins.end(), FastRandomContext());
    }

    // We will have to do coin selection on the difference between the target and the provided values.
    // If value_to_select <= 0 for all asset types, we are done; but unlike in Bitcoin, this may be
    // true for some assets while being false for others. So clear all the "completed" assets out
    // of value_to_select before calling AttemptSelection.
    for (CAmountMap::const_iterator it = value_to_select.begin(); it != value_to_select.end();) {
        if (it->second <= 0) {
            it = value_to_select.erase(it);
        } else {
            ++it;
        }
    }

    // Coin Selection attempts to select inputs from a pool of eligible UTXOs to fund the
    // transaction at a target feerate. If an attempt fails, more attempts may be made using a more
    // permissive CoinEligibilityFilter.
    std::optional<SelectionResult> res = [&] {
        // Pre-selected inputs already cover the target amount.
        if (value_to_select <= CAmountMap{}) return std::make_optional(SelectionResult(mapTargetValue));

        // If possible, fund the transaction with confirmed UTXOs only. Prefer at least six
        // confirmations on outputs received from other wallets and only spend confirmed change.
        if (auto r1{AttemptSelection(wallet, value_to_select, CoinEligibilityFilter(1, 6, 0), vCoins, coin_selection_params)}) return r1;
        if (auto r2{AttemptSelection(wallet, value_to_select, CoinEligibilityFilter(1, 1, 0), vCoins, coin_selection_params)}) return r2;

        // Fall back to using zero confirmation change (but with as few ancestors in the mempool as
        // possible) if we cannot fund the transaction otherwise.
        if (wallet.m_spend_zero_conf_change) {
            if (auto r3{AttemptSelection(wallet, value_to_select, CoinEligibilityFilter(0, 1, 2), vCoins, coin_selection_params)}) return r3;
            if (auto r4{AttemptSelection(wallet, value_to_select, CoinEligibilityFilter(0, 1, std::min((size_t)4, max_ancestors/3), std::min((size_t)4, max_descendants/3)),
                                   vCoins, coin_selection_params)}) {
                return r4;
            }
            if (auto r5{AttemptSelection(wallet, value_to_select, CoinEligibilityFilter(0, 1, max_ancestors/2, max_descendants/2),
                                   vCoins, coin_selection_params)}) {
                return r5;
            }
            // If partial groups are allowed, relax the requirement of spending OutputGroups (groups
            // of UTXOs sent to the same address, which are obviously controlled by a single wallet)
            // in their entirety.
            if (auto r6{AttemptSelection(wallet, value_to_select, CoinEligibilityFilter(0, 1, max_ancestors-1, max_descendants-1, true /* include_partial_groups */),
                                   vCoins, coin_selection_params)}) {
                return r6;
            }
            // Try with unsafe inputs if they are allowed. This may spend unconfirmed outputs
            // received from other wallets.
            if (coin_control.m_include_unsafe_inputs) {
                if (auto r7{AttemptSelection(wallet, value_to_select,
                    CoinEligibilityFilter(0 /* conf_mine */, 0 /* conf_theirs */, max_ancestors-1, max_descendants-1, true /* include_partial_groups */),
                    vCoins, coin_selection_params)}) {
                    return r7;
                }
            }
            // Try with unlimited ancestors/descendants. The transaction will still need to meet
            // mempool ancestor/descendant policy to be accepted to mempool and broadcasted, but
            // OutputGroups use heuristics that may overestimate ancestor/descendant counts.
            if (!fRejectLongChains) {
                if (auto r8{AttemptSelection(wallet, value_to_select,
                                      CoinEligibilityFilter(0, 1, std::numeric_limits<uint64_t>::max(), std::numeric_limits<uint64_t>::max(), true /* include_partial_groups */),
                                      vCoins, coin_selection_params)}) {
                    return r8;
                }
            }
        }
        // Coin Selection failed.
        return std::optional<SelectionResult>();
    }();

    if (!res) return std::nullopt;

    // add preset inputs to the total value selected
    // Add preset inputs to result
    res->AddInput(preset_inputs);

    return res;
}

static bool IsCurrentForAntiFeeSniping(interfaces::Chain& chain, const uint256& block_hash)
{
    if (chain.isInitialBlockDownload()) {
        return false;
    }
    constexpr int64_t MAX_ANTI_FEE_SNIPING_TIP_AGE = 8 * 60 * 60; // in seconds
    int64_t block_time;
    CHECK_NONFATAL(chain.findBlock(block_hash, FoundBlock().time(block_time)));
    if (block_time < (GetTime() - MAX_ANTI_FEE_SNIPING_TIP_AGE)) {
        return false;
    }
    return true;
}

/**
 * Return a height-based locktime for new transactions (uses the height of the
 * current chain tip unless we are not synced with the current chain
 */
static uint32_t GetLocktimeForNewTransaction(interfaces::Chain& chain, const uint256& block_hash, int block_height)
{
    // SEQUENTIA: no anti-fee-sniping lock time. Fee sniping needs a block
    // producer able to reorg the chain to take a block's fees; here a
    // certified block is final against every internal rival, and the only
    // reorgs come from the Bitcoin anchor, which no producer controls. The lock
    // time would protect nothing, and it does harm: an anchor reorg that loses
    // height leaves every recent payment's lock time in the future, so every
    // node drops it as non-final until the chain grows back. A caller that
    // sets a lock time still gets it. Bitcoin-mode chains keep Bitcoin Core's
    // behaviour.
    if (g_con_elementsmode) return 0;

    uint32_t locktime;
    // Discourage fee sniping.
    //
    // For a large miner the value of the transactions in the best block and
    // the mempool can exceed the cost of deliberately attempting to mine two
    // blocks to orphan the current best block. By setting nLockTime such that
    // only the next block can include the transaction, we discourage this
    // practice as the height restricted and limited blocksize gives miners
    // considering fee sniping fewer options for pulling off this attack.
    //
    // A simple way to think about this is from the wallet's point of view we
    // always want the blockchain to move forward. By setting nLockTime this
    // way we're basically making the statement that we only want this
    // transaction to appear in the next block; we don't want to potentially
    // encourage reorgs by allowing transactions to appear at lower heights
    // than the next block in forks of the best chain.
    //
    // Of course, the subsidy is high enough, and transaction volume low
    // enough, that fee sniping isn't a problem yet, but by implementing a fix
    // now we ensure code won't be written that makes assumptions about
    // nLockTime that preclude a fix later.
    if (IsCurrentForAntiFeeSniping(chain, block_hash)) {
        locktime = block_height;

        // Secondly occasionally randomly pick a nLockTime even further back, so
        // that transactions that are delayed after signing for whatever reason,
        // e.g. high-latency mix networks and some CoinJoin implementations, have
        // better privacy.
        if (GetRandInt(10) == 0)
            locktime = std::max(0, (int)locktime - GetRandInt(100));
    } else {
        // If our chain is lagging behind, we can't discourage fee sniping nor help
        // the privacy of high-latency transactions. To avoid leaking a potentially
        // unique "nLockTime fingerprint", set nLockTime to a constant.
        locktime = 0;
    }
    assert(locktime < LOCKTIME_THRESHOLD);
    return locktime;
}

// Reset all non-global blinding details.
static void resetBlindDetails(BlindDetails* det, bool preserve_output_data = false) {
    det->i_amount_blinds.clear();
    det->i_asset_blinds.clear();
    det->i_assets.clear();
    det->i_amounts.clear();

    det->o_amounts.clear();
    if (!preserve_output_data) {
        det->o_pubkeys.clear();
    }
    det->o_amount_blinds.clear();
    det->o_assets.clear();
    det->o_asset_blinds.clear();

    if (!preserve_output_data) {
        det->num_to_blind = 0;
        det->change_to_blind = 0;
        det->only_recipient_blind_index = -1;
        det->only_change_pos = -1;
        // SEQUENTIA: both are re-derived from the outputs of the attempt being started.
        det->blind_change_requested = false;
        det->change_blinding_dummy_pos = -1;
        det->warnings.clear();
    }
}

// ELEMENTS: Append a zero-value blinded OP_RETURN output whose only purpose is to give
// `BlindTransaction` another output to blind.
//
// `BlindTransaction` refuses to blind a lone output when no input is blinded (blind.cpp),
// and it is right to: with a single output to blind the final blinding factor is forced to
// -vr, which opens the commitment to anyone. That is a constraint on the *number* of
// blinded outputs, not on what the caller wanted, so it is escapable -- give it a second
// blindable output and the configuration is legal again. The asset must be one the
// transaction can build a surjection proof for, i.e. one that appears among the inputs.
//
// SEQUENTIA: the dummy goes in before a trailing fee output rather than after
// it. Consensus does not care where the fee output is, but the raw issuance
// flow does: rawissueasset requires the fee to be the last output, so a funded
// transaction whose dummy came after the fee could not take an issuance (as
// with fundrawtransaction and a confidential changeAddress). Every change
// output sits before the fee, so their indices are unaffected.
//
// Returns the index of the inserted output.
static size_t AppendBlindingDummyOutput(BlindDetails* det, CWallet* wallet, CMutableTransaction& txNew, const CAsset& asset)
{
    CTxOut newTxOut(asset, 0, CScript() << OP_RETURN);
    //TODO Have blinding do some extremely minimal rangeproof
    const CPubKey blind_pub = wallet->GetBlindingPubKey(newTxOut.scriptPubKey); // irrelevant, just needs to be non-null
    newTxOut.nNonce.vchCommitment = std::vector<unsigned char>(blind_pub.begin(), blind_pub.end());
    // The per-output arrays are positional. They always match the outputs here;
    // should they ever not, append as before rather than misplace an entry.
    const size_t n = txNew.vout.size();
    const bool aligned = det->o_pubkeys.size() == n && det->o_amount_blinds.size() == n &&
                         det->o_asset_blinds.size() == n && det->o_amounts.size() == n && det->o_assets.size() == n;
    if (!aligned || n == 0 || !txNew.vout.back().IsFee()) {
        txNew.vout.push_back(newTxOut);
        det->o_pubkeys.push_back(blind_pub);
        det->o_amount_blinds.push_back(uint256());
        det->o_asset_blinds.push_back(uint256());
        det->o_amounts.push_back(0);
        det->o_assets.push_back(asset);
        det->num_to_blind++;
        return txNew.vout.size() - 1;
    }
    const size_t at = n - 1;
    txNew.vout.insert(txNew.vout.begin() + at, newTxOut);
    det->o_pubkeys.insert(det->o_pubkeys.begin() + at, blind_pub);
    det->o_amount_blinds.insert(det->o_amount_blinds.begin() + at, uint256());
    det->o_asset_blinds.insert(det->o_asset_blinds.begin() + at, uint256());
    det->o_amounts.insert(det->o_amounts.begin() + at, 0);
    det->o_assets.insert(det->o_assets.begin() + at, asset);
    det->num_to_blind++;
    return at;
}

// SEQUENTIA: whether the issuance a transaction carries has a blinded amount.
// For an initial issuance that is the caller's choice (blind_issuance). For a
// reissuance it is not a choice at all: the token id commits to it, so a token
// derived as confidential requires a blinded reissuance amount and one derived
// explicit requires an explicit amount (confidential_validation.cpp). Reading
// blind_issuance for a reissuance would read a default nobody set.
static bool IssuanceIsBlinded(const IssuanceDetails& issuance)
{
    if (issuance.reissuance_token.IsNull()) return issuance.blind_issuance;
    CAsset confidential_token;
    CalculateReissuanceToken(confidential_token, issuance.entropy, /*fConfidential=*/true);
    return confidential_token == issuance.reissuance_token;
}

static bool fillBlindDetails(BlindDetails* det, CWallet* wallet, CMutableTransaction& txNew, std::vector<CInputCoin>& selected_coins, bilingual_str& error) {
    int num_inputs_blinded = 0;

    // Fill in input blinding details
    for (const CInputCoin& coin : selected_coins) {
        det->i_amount_blinds.push_back(coin.bf_value);
        det->i_asset_blinds.push_back(coin.bf_asset);
        det->i_assets.push_back(coin.asset);
        det->i_amounts.push_back(coin.value);
        if (coin.txout.nValue.IsCommitment() || coin.txout.nAsset.IsCommitment()) {
            num_inputs_blinded++;
        }
    }
    // Fill in output blinding details
    for (size_t nOut = 0; nOut < txNew.vout.size(); nOut++) {
        //TODO(CA) consider removing all blind setting before BlindTransaction as they get cleared anyway
        det->o_amount_blinds.push_back(uint256());
        det->o_asset_blinds.push_back(uint256());
        det->o_assets.push_back(txNew.vout[nOut].nAsset.GetAsset());
        det->o_amounts.push_back(txNew.vout[nOut].nValue.GetAmount());
    }

    // There are a few edge-cases of blinding we need to take care of
    //
    // First, if there are blinded inputs but not outputs to blind
    // We need this to go through, even though no privacy is gained.
    if (num_inputs_blinded > 0 &&  det->num_to_blind == 0) {
        // We need to make sure to dupe an asset that is in input set
        AppendBlindingDummyOutput(det, wallet, txNew, det->o_assets.back());
        wallet->WalletLogPrintf("Adding OP_RETURN output to complete blinding since there are %d blinded inputs and no blinded outputs\n", num_inputs_blinded);

        // No blinded inputs, but 1 blinded output
    } else if (num_inputs_blinded == 0 && det->num_to_blind == 1) {
        if (det->change_to_blind == 1) {
            // SEQUENTIA: only 1 blinded change and nothing else to blind.
            //
            // The mirror of this case, twelve lines up, is not solved by giving up: it is
            // solved by manufacturing a second blindable output. Do the same here when the
            // caller actually asked for confidential change, instead of silently handing
            // back an explicit change output -- which, once it re-enters the wallet as an
            // explicit UTXO, keeps the next spend in exactly this position and demotes its
            // change too.
            //
            // Not done unconditionally: on Sequentia confidentiality is opt-in, and
            // Elements attaches a blinding pubkey to every change output whether or not
            // anyone asked. Blinding regardless would make every transparent send pay for
            // a rangeproof and a dummy output it never wanted. See
            // BlindDetails::blind_change_requested.
            if (det->blind_change_requested) {
                det->change_blinding_dummy_pos = AppendBlindingDummyOutput(det, wallet, txNew, det->o_assets[det->only_change_pos]);
                wallet->WalletLogPrintf("Adding OP_RETURN output so the requested blinded change at index %d can be blinded despite there being no blinded inputs.\n", det->only_change_pos);
            } else if (det->ignore_blind_failure) {
                det->num_to_blind--;
                det->change_to_blind--;
                txNew.vout[det->only_change_pos].nNonce.SetNull();
                det->o_pubkeys[det->only_change_pos] = CPubKey();
                det->o_amount_blinds[det->only_change_pos] = uint256();
                det->o_asset_blinds[det->only_change_pos] = uint256();
                wallet->WalletLogPrintf("Unblinding change at index %d due to lack of inputs and other outputs being blinded.\n", det->only_change_pos);
                det->warnings.push_back(strprintf(_("The change output at index %d was left unblinded: there are no blinded inputs and no other blinded output, and a lone blinded output cannot be blinded. Spend a confidential input, or send to a confidential address, to get confidential change."), det->only_change_pos));
            } else {
                error = _("Change output could not be blinded as there are no blinded inputs and no other blinded outputs.");
                return false;
            }
        } else if (det->only_recipient_blind_index == -1) {
            // SEQUENTIA: the one thing to blind is an issuance or reissuance
            // amount, not an output. It cannot be unblinded the way a lone
            // recipient is below: the caller asked for a blinded issuance, and
            // a reissuance of a token derived as confidential must be blinded
            // or consensus refuses it. So give BlindTransaction an output to
            // balance it with, as for requested blinded change above. The
            // dummy's asset must appear among the inputs for its surjection
            // proof, and the first selected coin's always does.
            //
            // This used to be an assertion, reachable from issueasset on a
            // transparent wallet: a wallet call must never be able to abort
            // the node.
            if (det->i_assets.empty()) {
                error = _("A blinded issuance needs an input to balance its blinding against.");
                return false;
            }
            AppendBlindingDummyOutput(det, wallet, txNew, det->i_assets[0]);
            wallet->WalletLogPrintf("Adding OP_RETURN output so the blinded issuance can be balanced despite there being no blinded inputs and no blinded outputs.\n");
        } else if (!det->balance_lone_recipient) {
            // 1 blinded destination, blinded later (a PSBT) or in an issuance
            // asked to stay explicit: see BlindDetails::balance_lone_recipient.
            if (det->ignore_blind_failure) {
                det->num_to_blind--;
                txNew.vout[det->only_recipient_blind_index].nNonce.SetNull();
                det->o_pubkeys[det->only_recipient_blind_index] = CPubKey();
                det->o_amount_blinds[det->only_recipient_blind_index] = uint256();
                det->o_asset_blinds[det->only_recipient_blind_index] = uint256();
                wallet->WalletLogPrintf("Unblinding single blinded output at index %d due to lack of inputs and other outputs being blinded.\n", det->only_recipient_blind_index);
                det->warnings.push_back(strprintf(_("The output at index %d was sent to a confidential address but was left unblinded: there are no blinded inputs and no other blinded output, and a lone blinded output cannot be blinded."), det->only_recipient_blind_index));
            } else {
                error = _("Transaction output could not be blinded as there are no blinded inputs and no other blinded outputs.");
                return false;
            }
        } else {
            // SEQUENTIA: 1 blinded destination, and nothing else to blind it
            // against: no blinded input, no change (a whole-balance send with
            // the fee subtracted, or change that went to the fee). Sending to
            // a confidential address is the holder's choice for this transfer,
            // so it is honoured, never dropped: give BlindTransaction a zero-
            // value blinded OP_RETURN to balance against, as for requested
            // blinded change and a blinded issuance above, and as upstream
            // intends for this case (the FIXME where change is dropped in
            // CreateTransactionInternal), whatever ignoreblindfail says. The
            // fee is measured on the blinded transaction, dummy included. The
            // recipient's asset is among the inputs, which funded it.
            const int idx = det->only_recipient_blind_index;
            det->change_blinding_dummy_pos = -1;
            AppendBlindingDummyOutput(det, wallet, txNew, det->o_assets[idx]);
            wallet->WalletLogPrintf("Adding OP_RETURN output so the confidential recipient at index %d can be blinded despite there being no blinded inputs and no other blinded outputs.\n", idx);
        }
    }
    // All other combinations should work.
    return true;
}

static bool CreateTransactionInternal(
        CWallet& wallet,
        const std::vector<CRecipient>& vecSend,
        CTransactionRef& tx,
        CAmount& nFeeRet,
        int& nChangePosInOut,
        bilingual_str& error,
        const CCoinControl& coin_control,
        FeeCalculation& fee_calc_out,
        bool sign,
        BlindDetails* blind_details,
        const IssuanceDetails* issuance_details,
        CAmount fee_target_floor = 0,
        CAmount* fee_target_floor_out = nullptr) EXCLUSIVE_LOCKS_REQUIRED(wallet.cs_wallet)
{
    if (blind_details || issuance_details) {
        assert(g_con_elementsmode);
    }

    if (blind_details) {
        // Clear out previous blinding/data info as needed
        resetBlindDetails(blind_details);
        blind_details->balance_lone_recipient = (sign || coin_control.m_balance_lone_recipient) &&
                                                !(issuance_details && !IssuanceIsBlinded(*issuance_details));
    }

    AssertLockHeld(wallet.cs_wallet);

    CMutableTransaction txNew; // The resulting transaction that we make
    txNew.nLockTime = GetLocktimeForNewTransaction(wallet.chain(), wallet.GetLastBlockHash(), wallet.GetLastBlockHeight());

    CoinSelectionParams coin_selection_params; // Parameters for coin selection, init with dummy
    coin_selection_params.m_avoid_partial_spends = coin_control.m_avoid_partial_spends;
    // SEQUENTIA: internal plumbing for callers that build a CCoinControl directly
    // (the GUI, feebumper) and may legitimately leave the fee asset unset. It is
    // NOT the RPC default: every RPC that builds a transaction settles the fee
    // asset itself and refuses to proceed when the caller named none (see
    // ResolveFeeAsset in wallet/rpc/util.h). Reaching this value_or from an RPC
    // path would mean that refusal was bypassed.
    coin_selection_params.m_fee_asset = coin_control.m_fee_asset.value_or(::policyAsset);

    // SEQUENTIA: a fee must be payable in an asset that has a (positive)
    // exchange rate, or its value is 0 rfa — the node would reject the tx as
    // paying no fee, and the wallet would otherwise compute a 0 fee requirement
    // (ConvertValueToAmount returns 0 for an unpriced asset) and build an
    // unbroadcastable transaction. Refuse up front with a clear error. This
    // applies to the policy asset too: SEQ is not privileged for fees, so a
    // producer that refuses it (rate 0, or simply omits it from the whitelist)
    // must also refuse fees paid in it. ConvertAmountToValue has no special case
    // for the policy asset; it reports whatever rate the whitelist holds.
    if (g_con_any_asset_fees) {
        // An empty whitelist is a different mistake from a wrong choice of
        // asset, and "choose a different fee asset" would send the user round
        // every asset in turn. Say what is actually missing.
        if (!ExchangeRateMap::GetInstance().HasAcceptedAsset()) {
            const FeeListSource source = GetFeeListSource();
            if (source.connected) {
                // Waiting for the price server is not the operator's mistake,
                // and telling them to write the list would end the connection.
                error = strprintf(_("This node is connected to the price server at %s, which has not sent a fee whitelist yet (%s), so nothing can be sent until it does. Receiving is not affected."),
                                  source.url, source.last_error.empty() ? "no answer yet" : source.last_error);
                return false;
            }
            error = _("This node accepts no asset for transaction fees yet, so nothing can be sent. Write the fee whitelist first: list assets and prices in exchangerates.json or with setfeeexchangerates, or connect to a price server (setfeepriceserver). Receiving is not affected.");
            return false;
        }
        CAmount probe = ExchangeRateMap::GetInstance().ConvertAmountToValue(exchange_rate_scale, coin_selection_params.m_fee_asset).GetValue();
        if (probe <= 0) {
            error = _("The chosen fee asset is not accepted (no exchange rate on this node); choose a different fee asset");
            return false;
        }
    }

    CScript dummy_script = CScript() << 0x00;
    CAmountMap map_recipients_sum;
    // Always assume that we are at least sending fee asset.
    map_recipients_sum[coin_selection_params.m_fee_asset] = 0;
    std::vector<std::unique_ptr<ReserveDestination>> reservedest;
    // Set the long term feerate estimate to the wallet's consolidate feerate
    coin_selection_params.m_long_term_feerate = wallet.m_consolidate_feerate;
    const OutputType change_type = wallet.TransactionChangeType(coin_control.m_change_type ? *coin_control.m_change_type : wallet.m_default_change_type, vecSend);
    reservedest.emplace_back(new ReserveDestination(&wallet, change_type)); // policy asset

    std::set<CAsset> assets_seen;
    unsigned int outputs_to_subtract_fee_from = 0; // The number of outputs which we are subtracting the fee from
    for (const auto& recipient : vecSend)
    {
        // Pad change keys to cover total possible number of assets
        // One already exists(for policyAsset), so one for each destination
        if (assets_seen.insert(recipient.asset).second) {
            reservedest.emplace_back(new ReserveDestination(&wallet, change_type));
        }

        // Skip over issuance outputs, no need to select those coins
        if (recipient.asset == CAsset(uint256S("1")) || recipient.asset == CAsset(uint256S("2"))) {
            continue;
        }

        map_recipients_sum[recipient.asset] += recipient.nAmount;

        if (recipient.fSubtractFeeFromAmount) {
            // SEQUENTIA: the fee comes OUT of this output, so it can only be paid
            // in this output's asset. The RPC layer settles that constraint for
            // its callers (ResolveFeeAsset in wallet/rpc/util.cpp), so reaching
            // here means a caller built the CCoinControl itself -- the GUI, or
            // feebumper -- and asked for a genuinely impossible combination, or
            // asked to subtract from outputs of two different assets. This is the
            // backstop for those. Without it the code runs on to
            // map_change_and_fee.at(fee asset) and surfaces a bare "map::at": an
            // internal error where the caller needs to be told what is wrong.
            // Applied to every asset alike; there is no policy-asset exemption.
            if (recipient.asset != coin_selection_params.m_fee_asset) {
                error = strprintf(_("Cannot subtract the fee from an output of asset %s while paying the fee in %s: the fee is taken out of that output, so it is necessarily paid in that output's asset."),
                                  recipient.asset.GetHex(), coin_selection_params.m_fee_asset.GetHex());
                return false;
            }
            outputs_to_subtract_fee_from++;
            coin_selection_params.m_subtract_fee_outputs = true;
        }
    }

    // Pad for the preselected inputs too. Change is per asset, and an asset can
    // arrive on an input the recipients never mention: the loop below hands out
    // a change script for each of those as well, from this same vector, but only
    // the recipients were ever counted when sizing it. It went unnoticed while
    // every caller with preselected inputs also paid someone in the same asset --
    // and it says "Keypool ran out" when it does bite, because running off the
    // end of this vector shares a branch with the keypool being empty, so the one
    // caller that hits it is told to refill a keypool that is full.
    //
    // Lifting a supervision freeze is that caller: it spends the freeze record and
    // pays nobody, so the record's asset is named by no recipient at all.
    {
        std::vector<COutPoint> preset_inputs;
        coin_control.ListSelected(preset_inputs);
        for (const COutPoint& preset : preset_inputs) {
            CAsset asset;
            const auto it = wallet.mapWallet.find(preset.hash);
            CTxOut txout;
            if (it != wallet.mapWallet.end()) {
                asset = it->second.GetOutputAsset(wallet, preset.n);
            } else if (coin_control.GetExternalOutput(preset, txout)) {
                asset = txout.nAsset.GetAsset();
            } else {
                continue;  // Unresolvable here; the loop below fails on it gracefully.
            }
            if (assets_seen.insert(asset).second) {
                reservedest.emplace_back(new ReserveDestination(&wallet, change_type));
            }
        }
    }

    // Create change script that will be used if we need change
    // ELEMENTS: A map that keeps track of the change script for each asset and also
    // the index of the reservedest used for that script (-1 if none).
    std::map<CAsset, std::pair<int, CScript>> mapScriptChange;
    // For manually set change, we need to use the blinding pubkey associated
    // with the manually-set address rather than generating one from the wallet
    std::map<CAsset, std::optional<CPubKey>> mapBlindingKeyChange;

    // coin control: send change to custom address
    if (coin_control.destChange.size() > 0) {
        for (const auto& dest : coin_control.destChange) {
            // No need to test we cover all assets.  We produce error for that later.
            mapScriptChange[dest.first] = std::pair<int, CScript>(-1, GetScriptForDestination(dest.second));
            if (IsBlindDestination(dest.second)) {
                mapBlindingKeyChange[dest.first] = GetDestinationBlindingKey(dest.second);
            } else {
                mapBlindingKeyChange[dest.first] = std::nullopt;
            }
        }
    } else { // no coin control: send change to newly generated address
        // Note: We use a new key here to keep it from being obvious which side is the change.
        //  The drawback is that by not reusing a previous key, the change may be lost if a
        //  backup is restored, if the backup doesn't have the new private key for the change.
        //  If we reused the old key, it would be possible to add code to look for and
        //  rediscover unknown transactions that were written with keys of ours to recover
        //  post-backup change.

        // One change script per output asset.
        size_t index = 0;
        for (const auto& value : map_recipients_sum) {
            // Reserve a new key pair from key pool. If it fails, provide a dummy
            // destination in case we don't need change.
            CTxDestination dest;
            bilingual_str dest_err;
            if (index >= reservedest.size() || !reservedest[index]->GetReservedDestination(dest, true, dest_err)) {
                if (dest_err.empty()) {
                    dest_err = _("Please call keypoolrefill first");
                }
                error = _("Transaction needs a change address, but we can't generate it.") + Untranslated(" ") + dest_err;
                // ELEMENTS: We need to put a dummy destination here. Core uses an empty script
                //  but we can't because empty scripts indicate fees (which trigger assertion
                //  failures in `BlindTransaction`). We also set the index to -1, indicating
                //  that this destination is not actually used, and therefore should not be
                //  returned by the `ReturnDestination` loop below.
                mapScriptChange[value.first] = std::pair<int, CScript>(-1, dummy_script);
            } else {
                mapScriptChange[value.first] = std::pair<int, CScript>(index, GetScriptForDestination(dest));
                ++index;
            }
        }

        // Also make sure we have change scripts for the pre-selected inputs.
        std::vector<COutPoint> vPresetInputs;
        coin_control.ListSelected(vPresetInputs);
        for (const COutPoint& presetInput : vPresetInputs) {
            CAsset asset;
            std::map<uint256, CWalletTx>::const_iterator it = wallet.mapWallet.find(presetInput.hash);
            CTxOut txout;
            if (it != wallet.mapWallet.end()) {
                 asset = it->second.GetOutputAsset(wallet, presetInput.n);
            } else if (coin_control.GetExternalOutput(presetInput, txout)) {
                asset = txout.nAsset.GetAsset();
            } else {
                // Ignore this here, will fail more gracefully later.
                continue;
            }

            if (mapScriptChange.find(asset) != mapScriptChange.end()) {
                // This asset already has a change script.
                continue;
            }

            CTxDestination dest;
            bilingual_str dest_err;
            if (index >= reservedest.size() || !reservedest[index]->GetReservedDestination(dest, true, dest_err)) {
                if (dest_err.empty()) {
                    dest_err = _("Keypool ran out, please call keypoolrefill first");
                }
                error = _("Transaction needs a change address, but we can't generate it.") + Untranslated(" ") + dest_err;
                return false;
            }

            CScript scriptChange = GetScriptForDestination(dest);
            // A valid destination implies a change script (and
            // vice-versa). An empty change script will abort later, if the
            // change keypool ran out, but change is required.
            CHECK_NONFATAL(IsValidDestination(dest) != (scriptChange == dummy_script));
            mapScriptChange[asset] = std::pair<int, CScript>(index, scriptChange);
            ++index;
        }
    }
    assert(mapScriptChange.size() > 0);
    CTxOut change_prototype_txout(mapScriptChange.begin()->first, 0, mapScriptChange.begin()->second.second);
    // TODO CA: Set this for each change output
    coin_selection_params.change_output_size = GetSerializeSize(change_prototype_txout);

    // Get available coins
    std::vector<COutput> vAvailableCoins;
    AvailableCoins(wallet, vAvailableCoins, &coin_control, 1, MAX_MONEY, MAX_MONEY, 0);

    // SEQUENTIA: a rangeproof's size depends on how many bits the amount it
    // proves needs (blind.h, RangeproofSize). A change output holds at most what
    // the wallet can spend of its asset, so the largest such total bounds every
    // change rangeproof this transaction can carry. Pricing each one at the
    // 64-bit maximum instead made every blinded item look about 240 vbytes
    // larger than it is built.
    CAmount largest_spendable = 0;
    CAmountMap spendable;
    {
        for (const COutput& out : vAvailableCoins) {
            const CAmount value = out.tx->GetOutputValueOut(wallet, out.i);
            if (value > 0) spendable[out.tx->GetOutputAsset(wallet, out.i)] += value;
        }
        for (const auto& [asset, total] : spendable) largest_spendable = std::max(largest_spendable, total);
        // Inputs from outside the wallet add value it cannot see here.
        std::vector<COutPoint> preset;
        coin_control.ListSelected(preset);
        for (const COutPoint& outpoint : preset) {
            if (coin_control.IsExternalSelected(outpoint)) largest_spendable = MAX_MONEY;
        }
    }
    const size_t change_rangeproof_size = RangeproofSize(largest_spendable);
    // SEQUENTIA: assets other than the fee asset that this send may leave change
    // in: each one sent of which the wallet can spend more than it sends. One
    // the send uses up entirely, such as a reissuance token returned in full,
    // leaves none.
    size_t other_change_outputs = 0;
    if (g_con_elementsmode && !coin_selection_params.m_subtract_fee_outputs) {
        for (const auto& [asset, amount] : map_recipients_sum) {
            if (asset == coin_selection_params.m_fee_asset) continue;
            const auto held = spendable.find(asset);
            if (held != spendable.end() && held->second > amount) ++other_change_outputs;
        }
    }
    // The witness of a blinded output: its surjection proof and its rangeproof,
    // each with its length prefix, in vbytes.
    const auto blinded_output_witness = [](size_t rangeproof_size) -> size_t {
        const size_t weight = GetSizeOfCompactSize(DEFAULT_SURJECTIONPROOF_SIZE) + DEFAULT_SURJECTIONPROOF_SIZE +
                              GetSizeOfCompactSize(rangeproof_size) + rangeproof_size;
        return (weight + WITNESS_SCALE_FACTOR - 1) / WITNESS_SCALE_FACTOR;
    };

    // SEQUENTIA: price the change as it will be built. Change is blinded only
    // when the transaction is confidential anyway (see tx_confidential_anyway
    // below), and on a transparent wallet that is decided by things mostly
    // known before selection: the wallet blinds by default, a recipient is
    // confidential, the issuance is blinded, or a confidential change address
    // was named. Pricing every elements-mode change as blinded (commitments,
    // a rangeproof and a surjection proof: about 1,400 vbytes against about 66
    // for explicit change) set the threshold below which change goes to the
    // fee some twenty times too high, so a transparent send could give away a
    // leftover many times its own fee. The one thing selection itself decides
    // is whether a blinded coin is spent; if it is, selection runs again at
    // the blinded size (below).
    const bool wallet_blinds_by_default = gArgs.GetBoolArg("-blindedaddresses", g_con_elementsmode && Params().DefaultBlindedAddresses());
    size_t explicit_change_output_size = coin_selection_params.change_output_size;
    size_t blinded_change_output_size = coin_selection_params.change_output_size;
    bool change_priced_blinded = false;
    if (g_con_elementsmode) {
        CTxOut explicit_change = change_prototype_txout;
        explicit_change.nAsset.vchCommitment.resize(33);
        explicit_change.nValue.vchCommitment.resize(9);
        explicit_change.nNonce.vchCommitment.resize(1);
        explicit_change_output_size = GetSerializeSize(explicit_change);
        if (blind_details) {
            change_prototype_txout.nAsset.vchCommitment.resize(33);
            change_prototype_txout.nValue.vchCommitment.resize(33);
            change_prototype_txout.nNonce.vchCommitment.resize(33);
            blinded_change_output_size = GetSerializeSize(change_prototype_txout);
            blinded_change_output_size += blinded_output_witness(change_rangeproof_size);

            // A wallet that blinds by default attaches a blinding key to every
            // change output, but a lone blinded output with no blinded input
            // cannot be blinded, so a single change output is built explicit
            // (BlindDetails): such a wallet blinds its change only when there
            // are two, one in the fee asset and one in another asset.
            change_priced_blinded = (wallet_blinds_by_default && other_change_outputs > 0) ||
                                    (issuance_details && IssuanceIsBlinded(*issuance_details));
            for (const auto& recipient : vecSend) {
                if (recipient.confidentiality_key.IsFullyValid()) change_priced_blinded = true;
            }
            for (const auto& named : mapBlindingKeyChange) {
                if (named.second) change_priced_blinded = true;
            }
        } else {
            change_prototype_txout = explicit_change;
        }
        coin_selection_params.change_output_size = change_priced_blinded ? blinded_change_output_size : explicit_change_output_size;
    }

    // Get size of spending the change output
    int change_spend_size = CalculateMaximumSignedInputSize(change_prototype_txout, &wallet);
    // If the wallet doesn't know how to sign change output, assume p2sh-p2wpkh
    // as lower-bound to allow BnB to do it's thing
    if (change_spend_size == -1) {
        coin_selection_params.change_spend_size = DUMMY_NESTED_P2WPKH_INPUT_SIZE;
    } else {
        coin_selection_params.change_spend_size = (size_t)change_spend_size;
    }

    // Set discard feerate
    coin_selection_params.m_discard_feerate = GetDiscardRate(wallet);

    // Get the fee rate to use effective values in coin selection
    FeeCalculation feeCalc;
    coin_selection_params.m_effective_feerate = GetMinimumFeeRate(wallet, coin_control, &feeCalc);
    // Do not, ever, assume that it's fine to change the fee rate if the user has explicitly
    // provided one
    if (coin_control.m_feerate && coin_selection_params.m_effective_feerate > *coin_control.m_feerate) {
        error = strprintf(_("Fee rate (%s) is lower than the minimum fee rate setting (%s)"), coin_control.m_feerate->ToString(FeeEstimateMode::SAT_VB), coin_selection_params.m_effective_feerate.ToString(FeeEstimateMode::SAT_VB));
        return false;
    }
    if (feeCalc.reason == FeeReason::FALLBACK && !wallet.m_allow_fallback_fee) {
        // eventually allow a fallback fee
        error = _("Fee estimation failed. Fallbackfee is disabled. Wait a few blocks or enable -fallbackfee.");
        return false;
    }

    // Calculate the cost of change
    // Cost of change is the cost of creating the change output + cost of spending the change output in the future.
    // For creating the change output now, we use the effective feerate.
    // For spending the change output in the future, we use the discard feerate for now.
    // So cost of change = (change output size * effective feerate) + (size of spending change output * discard feerate)
    const auto price_change = [&coin_selection_params]() {
        coin_selection_params.m_change_fee = coin_selection_params.m_effective_feerate.GetFee(coin_selection_params.change_output_size, coin_selection_params.m_fee_asset);
        coin_selection_params.m_cost_of_change = coin_selection_params.m_discard_feerate.GetFee(coin_selection_params.change_spend_size, coin_selection_params.m_fee_asset) + coin_selection_params.m_change_fee;
    };
    price_change();

    // vouts to the payees
    if (!coin_selection_params.m_subtract_fee_outputs) {
        coin_selection_params.tx_noinputs_size = 11; // Static vsize overhead + outputs vsize. 4 nVersion, 4 nLocktime, 1 input count, 1 output count, 1 witness overhead (dummy, flag, stack size)
        if (g_con_elementsmode) {
            coin_selection_params.tx_noinputs_size += 46; // fee output: 9 bytes value, 1 byte scriptPubKey, 33 bytes asset, 1 byte nonce, 1 byte each for null rangeproof/surjectionproof
        }
    }
    // ELEMENTS: If we have blinded inputs but no blinded outputs (which, since the wallet
    //  makes an effort to not produce change, is a common case) then we need to add a
    //  dummy output.
    // SEQUENTIA: a transaction that moves a supervised asset must be FULLY
    // EXPLICIT, in every output and not merely the supervised ones, because
    // which asset a blinded output carries is exactly what consensus cannot
    // determine (src/supervision.h). Without this the wallet would build a
    // perfectly ordinary send -- asset out, asset change, fee-asset change --
    // and the node would reject it, which reads as an unrelated wallet bug.
    //
    // Detected from the recipients and the fee asset, which between them cover
    // every way a supervised asset leaves this wallet: a supervised input can
    // only become a supervised output or a supervised fee.
    bool supervised_tx = issuance_details && issuance_details->supervision.has_value();
    if (blind_details && !supervised_tx && SupervisionActive(wallet.GetLastBlockHeight() + 1)) {
        const SupervisionRegistry& supervision = SupervisionRegistry::GetInstance();
        if (!supervision.Empty()) {
            for (const auto& recipient : vecSend) {
                if (supervision.IsSupervised(recipient.asset)) { supervised_tx = true; break; }
            }
            if (!supervised_tx && supervision.IsSupervised(coin_selection_params.m_fee_asset)) {
                supervised_tx = true;
            }
        }
    }
    if (supervised_tx) {
        for (const auto& recipient : vecSend) {
            if (recipient.confidentiality_key.IsFullyValid()) {
                // Refused rather than silently downgraded: the caller asked for
                // a confidential payment and would otherwise get a transparent
                // one without being told.
                error = _("Cannot send a supervised asset to a confidential address: consensus must be able to read the output to freeze it, so supervised assets are always explicit.");
                return false;
            }
        }
        // Nothing is blinded, but blind_details is KEPT rather than dropped.
        // The issuance path hands the same structure on to CommitTransaction,
        // which asserts its arrays match the transaction's outputs one for one,
        // so nulling it here would leave the caller holding a stale one. What
        // suppresses the blinding is that no output gets a blinding pubkey:
        // recipients were refused above if confidential, and the change block
        // below skips its own for the same reason.
    }

    // Never for a supervised transaction: the dummy is a BLINDED output, which is
    // exactly what such a transaction may not contain.
    bool may_need_blinded_dummy = blind_details && !supervised_tx;
    for (const auto& recipient : vecSend)
    {
        CTxOut txout(recipient.asset, recipient.nAmount, recipient.scriptPubKey);
        txout.nNonce.vchCommitment = std::vector<unsigned char>(recipient.confidentiality_key.begin(), recipient.confidentiality_key.end());

        // Include the fee cost for outputs.
        if (!coin_selection_params.m_subtract_fee_outputs) {
            coin_selection_params.tx_noinputs_size += ::GetSerializeSize(txout, PROTOCOL_VERSION);
        }

        if (recipient.asset == coin_selection_params.m_fee_asset && IsDust(txout, wallet.chain().relayDustFee()))
        {
            error = _("Transaction amount too small");
            return false;
        }
        txNew.vout.push_back(txout);

        // ELEMENTS
        if (blind_details) {
            blind_details->o_pubkeys.push_back(recipient.confidentiality_key);
            if (blind_details->o_pubkeys.back().IsFullyValid()) {
                may_need_blinded_dummy = false;
                blind_details->num_to_blind++;
                blind_details->only_recipient_blind_index = txNew.vout.size()-1;
                if (!coin_selection_params.m_subtract_fee_outputs) {
                    // SEQUENTIA: its value is built as a 33-byte commitment, not
                    // the 9-byte explicit amount serialized above.
                    coin_selection_params.tx_noinputs_size += 33 - 9;
                    coin_selection_params.tx_noinputs_size += blinded_output_witness(RangeproofSize(recipient.nAmount));
                }
            }
        }
    }
    // dummy output: 33 bytes value, 2 byte scriptPubKey, 33 bytes asset, 1 byte nonce, 66 bytes dummy rangeproof, 1 byte null surjectionproof
    // FIXME actually, we currently just hand off to BlindTransaction which will put
    //  a full rangeproof and surjectionproof. We should fix this when we overhaul
    //  the blinding logic.
    const size_t blinded_dummy_size = 70 + 66 + blinded_output_witness(RangeproofSize(0));
    // SEQUENTIA: the dummy is only ever needed to balance blinded inputs, so it
    // is reserved on the same terms as the change is priced blinded: up front
    // when the transaction is confidential before selection, otherwise only if
    // selection turns out to spend a blinded coin (the re-selection below).
    // Reserving its ~1,400 vbytes for every transparent send is what turned a
    // send with a leftover below ~1,400 vbytes' worth of fee into
    // "Insufficient funds".
    const bool reserve_blinded_dummy = may_need_blinded_dummy && !coin_selection_params.m_subtract_fee_outputs;
    // SEQUENTIA: a blinded issuance with no confidential output beside it is
    // balanced by its blinded change, which therefore always exists: the change
    // is kept, or kept as a zero-value blinded OP_RETURN when it is dust, and
    // never removed (see change_slot_stays below). So the change slot is part of
    // the transaction rather than an option, and is priced with the outputs. The
    // blinding dummy is never built in such a transaction, since the change
    // balances the issuance. Reserving the dummy and pricing the change as
    // optional on top made selection ask for two blinded outputs where one is
    // built, and refuse coins that cover the issuance.
    const size_t change_size_before_slot = coin_selection_params.change_output_size;
    const bool change_slot_mandatory = reserve_blinded_dummy && change_priced_blinded &&
                                       issuance_details && IssuanceIsBlinded(*issuance_details);
    if (change_slot_mandatory) {
        coin_selection_params.tx_noinputs_size += coin_selection_params.change_output_size;
        coin_selection_params.change_output_size = 0;
        price_change();
    } else if (reserve_blinded_dummy && change_priced_blinded) {
        coin_selection_params.tx_noinputs_size += blinded_dummy_size;
    }
    // SEQUENTIA: selection prices one change output (m_change_fee) where the
    // transaction carries one for every asset it leaves change in. With change
    // in two other assets the smallest transaction that can be built, the fee
    // asset's change given to the fee, still has two, so a fee coin that paid
    // for one passed selection and then failed with the wallet's internal
    // "Could not cover fee" instead of "Insufficient funds". So every other
    // asset's change output beyond the one already priced is priced with the
    // outputs; where the fee asset's change slot is itself priced with the
    // outputs (change_slot_mandatory), none is already priced.
    const size_t extra_change_outputs = change_slot_mandatory ? other_change_outputs
                                        : (other_change_outputs > 0 ? other_change_outputs - 1 : 0);
    coin_selection_params.tx_noinputs_size += extra_change_outputs * change_size_before_slot;
    // If we are going to issue an asset, add the issuance data to the noinputs_size so that
    // we allocate enough coins for them.
    if (issuance_details) {
        size_t issue_count = 0;
        for (unsigned int i = 0; i < txNew.vout.size(); i++) {
            if (txNew.vout[i].nAsset.IsExplicit() && txNew.vout[i].nAsset.GetAsset() == CAsset(uint256S("1"))) {
                issue_count++;
            } else if (txNew.vout[i].nAsset.IsExplicit() && txNew.vout[i].nAsset.GetAsset() == CAsset(uint256S("2"))) {
                issue_count++;
            }
        }
        if (issue_count > 0) {
            // Allocate space for blinding nonce, entropy, and whichever of nAmount/nInflationKeys is null
            coin_selection_params.tx_noinputs_size += 2 * 32 + 2 * (2 - issue_count);
        }
        // Allocate non-null nAmount/nInflationKeys and rangeproofs
        if (IssuanceIsBlinded(*issuance_details)) {
            for (const CTxOut& out : txNew.vout) {
                if (out.nAsset.IsExplicit() && (out.nAsset.GetAsset() == CAsset(uint256S("1")) || out.nAsset.GetAsset() == CAsset(uint256S("2")))) {
                    const size_t rangeproof_size = RangeproofSize(out.nValue.GetAmount());
                    coin_selection_params.tx_noinputs_size += (33 * WITNESS_SCALE_FACTOR + GetSizeOfCompactSize(rangeproof_size) + rangeproof_size + WITNESS_SCALE_FACTOR - 1) / WITNESS_SCALE_FACTOR;
                }
            }
        } else {
            coin_selection_params.tx_noinputs_size += issue_count * 9;
        }
    }

    // Include the fees for things that aren't inputs, excluding the change output
    const CAmount not_input_fees = coin_selection_params.m_effective_feerate.GetFee(coin_selection_params.tx_noinputs_size, coin_selection_params.m_fee_asset);
    CAmountMap map_selection_target = map_recipients_sum;
    map_selection_target[coin_selection_params.m_fee_asset] += not_input_fees;
    // SEQUENTIA: what an earlier attempt's coins turned out to need, once built
    // (see fee_target_floor_out below). Never asking for less keeps selection
    // from landing on coins already shown to be short.
    map_selection_target[coin_selection_params.m_fee_asset] =
        std::max(map_selection_target[coin_selection_params.m_fee_asset], fee_target_floor);

    // SEQUENTIA: a transaction that moves a supervised asset must be fully
    // explicit, and a BLINDED INPUT makes that impossible. The blinding factors
    // have to cancel, so spending one forces a blinded output somewhere: the
    // wallet would append its blinded dummy output and the node would reject the
    // whole transaction for creating a blinded-asset output.
    //
    // So blinded coins are not candidates here. Filtering rather than failing
    // late matters: a wallet holding both kinds otherwise builds a transaction
    // that looks fine, gets rejected, and reads as a node bug.
    if (supervised_tx) {
        const size_t before = vAvailableCoins.size();
        vAvailableCoins.erase(
            std::remove_if(vAvailableCoins.begin(), vAvailableCoins.end(),
                           [](const COutput& c) {
                               const CTxOut& o = c.tx->tx->vout[c.i];
                               return !o.nValue.IsExplicit() || !o.nAsset.IsExplicit();
                           }),
            vAvailableCoins.end());
        if (vAvailableCoins.empty() && before > 0) {
            error = _("This wallet holds only confidential coins, and a supervised asset must be "
                      "moved in a fully explicit transaction. Send some funds to an unconfidential "
                      "address of this wallet first, then retry.");
            return false;
        }
    }

    // Choose coins to use
    // SEQUENTIA: a blinded coin makes the transaction confidential, and with it
    // the change (tx_confidential_anyway below). If selection picked one while
    // the change was priced explicit, price it blinded, reserve the blinding
    // dummy, and select again, so the change and the fee are sized for what is
    // actually built. The second selection is priced exactly as every
    // selection was before transparent sends were priced explicit.
    const auto spends_blinded_coin = [](const SelectionResult& selection) {
        for (const auto& coin : selection.GetInputSet()) {
            if (!coin.txout.nValue.IsExplicit() || !coin.txout.nAsset.IsExplicit()) return true;
        }
        return false;
    };
    std::optional<SelectionResult> result = [&]() -> std::optional<SelectionResult> {
        std::optional<SelectionResult> first = SelectCoins(wallet, vAvailableCoins, /* nTargetValue */ map_selection_target, coin_control, coin_selection_params);
        // SEQUENTIA: with its change slot priced in, the estimate of a blinded
        // issuance still runs a little high: the change's surjection proof is
        // priced for the most inputs it can name, and each blinded part's
        // witness is rounded up on its own. Coins in that margin cover the
        // issuance, so before refusing them select once more without it.
        // Whether they cover it is then decided on the transaction as built
        // (see change_slot_mandatory below), not on an estimate.
        if (!first && change_slot_mandatory) {
            const size_t estimate_margin = (DEFAULT_SURJECTIONPROOF_SIZE + WITNESS_SCALE_FACTOR - 1) / WITNESS_SCALE_FACTOR + 4;
            CAmountMap without_margin = map_selection_target;
            without_margin[coin_selection_params.m_fee_asset] = std::max(fee_target_floor,
                map_selection_target[coin_selection_params.m_fee_asset] -
                coin_selection_params.m_effective_feerate.GetFee(estimate_margin, coin_selection_params.m_fee_asset));
            return SelectCoins(wallet, vAvailableCoins, without_margin, coin_control, coin_selection_params);
        }
        if (!first || !blind_details || change_priced_blinded || !spends_blinded_coin(*first)) return first;
        change_priced_blinded = true;
        const size_t growth = blinded_change_output_size - coin_selection_params.change_output_size;
        coin_selection_params.change_output_size = blinded_change_output_size;
        price_change();
        // The other assets' change outputs are blinded with it.
        coin_selection_params.tx_noinputs_size += extra_change_outputs * growth;
        map_selection_target[coin_selection_params.m_fee_asset] +=
            coin_selection_params.m_effective_feerate.GetFee(extra_change_outputs * growth, coin_selection_params.m_fee_asset);
        if (reserve_blinded_dummy) {
            coin_selection_params.tx_noinputs_size += blinded_dummy_size;
            map_selection_target[coin_selection_params.m_fee_asset] +=
                coin_selection_params.m_effective_feerate.GetFee(blinded_dummy_size, coin_selection_params.m_fee_asset);
        }
        return SelectCoins(wallet, vAvailableCoins, /* nTargetValue */ map_selection_target, coin_control, coin_selection_params);
    }();
    if (!result) {
        error = _("Insufficient funds");
        return false;
    }

    // SEQUENTIA: is this transaction confidential whatever its change does? It
    // is when a recipient is a confidential address, a selected coin is
    // blinded, or the issuance is blinded. On a wallet that does not hand out
    // confidential addresses by default (-blindedaddresses=0, the Sequentia
    // chains' default), change the caller did not ask to blind is blinded only
    // then: a transparent send stays transparent however many change outputs
    // it has. Without this, a send in one asset paying its fee in another has
    // two change outputs, which is a blindable shape, and both were blinded --
    // about ten times the size of the explicit transaction, unasked.
    bool tx_confidential_anyway = false;
    if (blind_details) {
        for (const CPubKey& pk : blind_details->o_pubkeys) {
            if (pk.IsFullyValid()) { tx_confidential_anyway = true; break; }
        }
        for (const auto& coin : result->GetInputSet()) {
            if (!coin.txout.nValue.IsExplicit() || !coin.txout.nAsset.IsExplicit()) {
                tx_confidential_anyway = true;
                break;
            }
        }
        if (issuance_details && IssuanceIsBlinded(*issuance_details)) tx_confidential_anyway = true;
    }

    // Always make a change output
    // We will reduce the fee from this change output later, and remove the output if it is too small.
    // ELEMENTS: wrap this all in a loop, set nChangePosInOut specifically for policy asset
    CAmountMap map_change_and_fee = result->GetSelectedValue() - map_recipients_sum;
    // Zero out any non-policy assets which have zero change value
    for (auto it = map_change_and_fee.begin(); it != map_change_and_fee.end(); ) {
        if (it->first != coin_selection_params.m_fee_asset && it->second == 0) {
            it = map_change_and_fee.erase(it);
        } else {
            ++it;
        }
    }

    // Uniformly randomly place change outputs for all assets, except that the policy-asset
    // change may have a fixed position.
    std::vector<std::optional<CAsset>> change_pos{txNew.vout.size() + map_change_and_fee.size()};
    if (nChangePosInOut == -1) {
       // randomly set policyasset change position
    } else if ((unsigned int)nChangePosInOut >= change_pos.size()) {
        error = _("Transaction change output index out of range");
        return false;
    } else {
        change_pos[nChangePosInOut] = coin_selection_params.m_fee_asset;
    }

    for (const auto& asset_change_and_fee : map_change_and_fee) {
        // No need to randomly set the policyAsset change if has been set manually
        if (nChangePosInOut >= 0 && asset_change_and_fee.first == coin_selection_params.m_fee_asset) {
            continue;
        }

        int index;
        do {
            index = GetRandInt(change_pos.size());
        } while (change_pos[index]);

        change_pos[index] = asset_change_and_fee.first;
        if (asset_change_and_fee.first == coin_selection_params.m_fee_asset) {
            nChangePosInOut = index;
        }
    }

    // Create all the change outputs in their respective places, inserting them
    // in increasing order so that none of them affect each others' indices
    for (unsigned int i = 0; i < change_pos.size(); i++) {
        if (!change_pos[i]) {
            continue;
        }

        const CAsset& asset = *change_pos[i];
        const CAmount& change_and_fee = map_change_and_fee.at(asset);

        assert(change_and_fee >= 0);

        const std::map<CAsset, std::pair<int, CScript>>::const_iterator itScript = mapScriptChange.find(asset);
        if (itScript == mapScriptChange.end()) {
            error = Untranslated(strprintf("No change destination provided for asset %s", asset.GetHex()));
            return false;
        }
        CTxOut newTxOut(asset, change_and_fee, itScript->second.second);

        if (blind_details) {
            std::optional<CPubKey> blind_pub = std::nullopt;
            // We cannot blind zero-valued outputs, and anyway they will be dropped
            // later in this function during the dust check
            if (change_and_fee > 0) {
                const auto itBlindingKey = mapBlindingKeyChange.find(asset);
                if (itBlindingKey != mapBlindingKeyChange.end()) {
                    // If the change output was specified, use the blinding key that
                    // came with the specified address (if any)
                    blind_pub = itBlindingKey->second;
                    // SEQUENTIA: the caller named a confidential change address. That is an
                    // explicit request for confidential change, and it is to be honoured
                    // rather than quietly downgraded (see fillBlindDetails).
                    if (blind_pub) blind_details->blind_change_requested = true;
                } else if (supervised_tx) {
                    // SEQUENTIA: a transaction moving a supervised asset is
                    // fully explicit, change included. Attaching a pubkey here
                    // is what would otherwise blind the change and have the
                    // node reject the wallet's own transaction.
                    blind_pub = std::nullopt;
                } else if (!wallet_blinds_by_default && !tx_confidential_anyway) {
                    // SEQUENTIA: a transparent wallet sending a transparent
                    // transaction, and nobody asked for confidential change:
                    // every change output stays explicit (see
                    // tx_confidential_anyway above).
                    blind_pub = std::nullopt;
                } else {
                    // Otherwise, we generated it from our own wallet, so get the
                    // blinding key from our own wallet.
                    blind_pub = wallet.GetBlindingPubKey(itScript->second.second);
                    // SEQUENTIA: no address was named, so nobody asked for anything. A
                    // blinding pubkey is attached anyway on a wallet that blinds by
                    // default, or when the transaction is confidential regardless (a
                    // confidential recipient or a blinded input), where blinding the
                    // change keeps its amount from being derived. It is only the
                    // going-out-of-our-way in fillBlindDetails that is withheld.
                    //
                    // Deliberately NOT treating -blindedaddresses=1 as a request here. It
                    // is tempting (it is the lever getnewaddress and issuance use) but it
                    // would make a fully explicit send impossible from such a wallet and
                    // cost every one of its transactions ~1160 vbytes for the extra
                    // blinded output, which is a default worth deciding on purpose.
                }
            } else {
                assert(asset == coin_selection_params.m_fee_asset);
            }

            if (blind_pub) {
                blind_details->o_pubkeys.insert(blind_details->o_pubkeys.begin() + i, *blind_pub);
                assert(blind_pub->IsFullyValid());

                blind_details->num_to_blind++;
                blind_details->change_to_blind++;
                blind_details->only_change_pos = i;
                // Place the blinding pubkey here in case of fundraw calls
                newTxOut.nNonce.vchCommitment = std::vector<unsigned char>(blind_pub->begin(), blind_pub->end());
            } else {
                blind_details->o_pubkeys.insert(blind_details->o_pubkeys.begin() + i, CPubKey());
            }
        }
        // Insert change output
        txNew.vout.insert(txNew.vout.begin() + i, newTxOut);
        // SEQUENTIA: the lone confidential recipient's index was recorded
        // before the change went in; a change output placed in front of it
        // moves it. Left stale, the blinding step acted on the change instead.
        if (blind_details && blind_details->only_recipient_blind_index >= (int)i) {
            blind_details->only_recipient_blind_index++;
        }
    }

    // Add fee output.
    if (g_con_elementsmode) {
        // only create fee output if non-zero fee
        if (coin_selection_params.m_effective_feerate > CFeeRate()) {
            // SEQUENTIA: the fee output is denominated in the selected fee asset
            CTxOut fee(coin_selection_params.m_fee_asset, 0, CScript());
            assert(fee.IsFee());
            txNew.vout.push_back(fee);
            if (blind_details) {
                blind_details->o_pubkeys.push_back(CPubKey());
            }
        }
    }
    assert(nChangePosInOut != -1);
    auto change_position = txNew.vout.begin() + nChangePosInOut;
    // end ELEMENTS

    // Set token input if reissuing
    int reissuance_index = -1;
    uint256 token_blinding;

    // Elements: Shuffle here to preserve random ordering for surjection proofs
    // selected_coins = std::vector<CInputCoin>(setCoins.begin(), setCoins.end());
    // Shuffle(selected_coins.begin(), selected_coins.end(), FastRandomContext());
    // Shuffle selected coins and fill in final vin
    std::vector<CInputCoin> selected_coins = result->GetShuffledInputVector();

    // Note how the sequence number is set to non-maxint so that
    // the nLockTime set above actually works.
    //
    // BIP125 defines opt-in RBF as any nSequence < maxint-1, so
    // we use the highest possible value in that range (maxint-2)
    // to avoid conflicting with other possible uses of nSequence,
    // and in the spirit of "smallest possible change from prior
    // behavior."
    const uint32_t nSequence{coin_control.m_signal_bip125_rbf.value_or(wallet.m_signal_rbf) ? MAX_BIP125_RBF_SEQUENCE : CTxIn::MAX_SEQUENCE_NONFINAL};
    for (const auto& coin : selected_coins) {
        txNew.vin.push_back(CTxIn(coin.outpoint, CScript(), nSequence));

        if (issuance_details && coin.asset == issuance_details->reissuance_token) {
            reissuance_index = txNew.vin.size() - 1;
            token_blinding = coin.bf_asset;
        }
    }

    // ELEMENTS add issuance details and blinding details
    std::vector<CKey> issuance_asset_keys;
    std::vector<CKey> issuance_token_keys;
    if (issuance_details) {
        // Fill in issuances now that inputs are set
        assert(txNew.vin.size() > 0);
        int asset_index = -1;
        int token_index = -1;
        for (unsigned int i = 0; i < txNew.vout.size(); i++) {
            if (txNew.vout[i].nAsset.IsExplicit() && txNew.vout[i].nAsset.GetAsset() == CAsset(uint256S("1"))) {
                asset_index = i;
            } else if (txNew.vout[i].nAsset.IsExplicit() && txNew.vout[i].nAsset.GetAsset() == CAsset(uint256S("2"))) {
                token_index = i;
            }
        }
        // Initial issuance request
        if (issuance_details->reissuance_asset.IsNull() && issuance_details->reissuance_token.IsNull() && (asset_index != -1 || token_index != -1)) {
            uint256 entropy;
            CAsset asset;
            CAsset token;
            // Initial issuance always uses vin[0]
            if (issuance_details->supervision) {
                // SEQUENTIA: a supervised issuance derives over its descriptor
                // as well, so the freeze terms are part of the asset's identity
                // rather than a claim about it (src/supervision.h).
                GenerateSupervisedAssetEntropy(entropy, txNew.vin[0].prevout,
                                               issuance_details->contract_hash,
                                               *issuance_details->supervision);
            } else {
                GenerateAssetEntropy(entropy, txNew.vin[0].prevout, issuance_details->contract_hash);
            }
            CalculateAsset(asset, entropy);
            CalculateReissuanceToken(token, entropy, issuance_details->blind_issuance);
            CScript blindingScript(CScript() << OP_RETURN << std::vector<unsigned char>(txNew.vin[0].prevout.hash.begin(), txNew.vin[0].prevout.hash.end()) << txNew.vin[0].prevout.n);
            txNew.vin[0].assetIssuance.assetEntropy = issuance_details->contract_hash;
            // We're making asset outputs, fill out asset type and issuance input
            if (asset_index != -1) {
                txNew.vin[0].assetIssuance.nAmount = txNew.vout[asset_index].nValue;

                txNew.vout[asset_index].nAsset = asset;
                if (issuance_details->blind_issuance && blind_details) {
                    issuance_asset_keys.push_back(wallet.GetBlindingKey(&blindingScript));
                    blind_details->num_to_blind++;
                }
            }
            // We're making reissuance token outputs
            if (token_index != -1) {
                txNew.vin[0].assetIssuance.nInflationKeys = txNew.vout[token_index].nValue;
                txNew.vout[token_index].nAsset = token;
                if (issuance_details->blind_issuance && blind_details) {
                    issuance_token_keys.push_back(wallet.GetBlindingKey(&blindingScript));
                    blind_details->num_to_blind++;

                    // If we're blinding a token issuance and no assets, we must make
                    // the asset issuance a blinded commitment to 0
                    if (asset_index == -1) {
                        txNew.vin[0].assetIssuance.nAmount = 0;
                        issuance_asset_keys.push_back(wallet.GetBlindingKey(&blindingScript));
                        blind_details->num_to_blind++;
                    }
                }
            }
            // SEQUENTIA: Add denomination in the asset issuance
            txNew.vin[0].assetIssuance.nDenomination = issuance_details->denomination;
            // ...and the declaration output, which is what lets a node read the
            // supervised-asset set out of the UTXO set. Zero of the asset it
            // declares, and never spendable.
            if (issuance_details->supervision) {
                // BEFORE the fee output, which consensus requires to be last,
                // and never at the front: nChangePosInOut and the parallel
                // blinding arrays are positional, so inserting ahead of them
                // silently re-points the change output at somebody else's.
                size_t at = txNew.vout.size();
                while (at > 0 && txNew.vout[at - 1].IsFee()) --at;
                txNew.vout.insert(txNew.vout.begin() + at,
                    CTxOut(asset, 0, BuildSupervisionScript(asset, *issuance_details->supervision)));
                if (blind_details) {
                    blind_details->o_pubkeys.insert(blind_details->o_pubkeys.begin() + at, CPubKey());
                }
                // The insert invalidated every iterator into vout, and
                // change_position is live from well above here to well below.
                // The INDEX is unaffected (the declaration goes in after the
                // change output, before the fee), so re-derive rather than
                // adjust.
                change_position = txNew.vout.begin() + nChangePosInOut;
            }
        // Asset being reissued with explicitly named asset/token
        } else if (asset_index != -1) {
            assert(reissuance_index != -1);
            // Fill in output with issuance
            txNew.vout[asset_index].nAsset = issuance_details->reissuance_asset;

            // Fill in issuance
            // Blinding revealing underlying asset
            //
            // SEQUENTIA: the nonce normally carries the spent token's asset blinding
            // factor, which both reveals the underlying asset and -- by being
            // non-null -- flags this input as a reissuance rather than a brand new
            // issuance. A token held on an UNBLINDED output has a zero blinding
            // factor, so that scheme would leave the nonce null and consensus would
            // read a new issuance: the wallet used to emit a transaction that could
            // never confirm while still marking the token spent (a phantom).
            // Sequentia is transparent-by-default, so this is the common case, not an
            // exotic one. Use the explicit sentinel instead; consensus ignores the
            // nonce's value when the spent token's asset is explicit.
            txNew.vin[reissuance_index].assetIssuance.assetBlindingNonce =
                token_blinding.IsNull() ? ReissuanceExplicitTokenNonce() : token_blinding;
            txNew.vin[reissuance_index].assetIssuance.assetEntropy = issuance_details->entropy;
            txNew.vin[reissuance_index].assetIssuance.nAmount = txNew.vout[asset_index].nValue;

            // If blinded token derivation, blind the issuance
            CAsset temp_token;
            CalculateReissuanceToken(temp_token, issuance_details->entropy, true);
            if (temp_token == issuance_details->reissuance_token && blind_details) {
            CScript blindingScript(CScript() << OP_RETURN << std::vector<unsigned char>(txNew.vin[reissuance_index].prevout.hash.begin(), txNew.vin[reissuance_index].prevout.hash.end()) << txNew.vin[reissuance_index].prevout.n);
                issuance_asset_keys.resize(reissuance_index);
                issuance_asset_keys.push_back(wallet.GetBlindingKey(&blindingScript));
                blind_details->num_to_blind++;
            }
        }
    }

    // Do "initial blinding" for fee estimation purposes
    TxSize tx_sizes;
    CMutableTransaction tx_blinded = txNew;
    if (blind_details) {
        if (!fillBlindDetails(blind_details, &wallet, tx_blinded, selected_coins, error)) {
            return false;
        }
        txNew = tx_blinded; // sigh, `fillBlindDetails` may have modified txNew
        // Update the change position to the new tx
        change_position = txNew.vout.begin() + nChangePosInOut;
        int ret = BlindTransaction(blind_details->i_amount_blinds, blind_details->i_asset_blinds, blind_details->i_assets, blind_details->i_amounts, blind_details->o_amount_blinds, blind_details->o_asset_blinds, blind_details->o_pubkeys, issuance_asset_keys, issuance_token_keys, tx_blinded);
        assert(ret != -1);
        if (ret != blind_details->num_to_blind) {
            error = _("Unable to blind the transaction properly. This should not happen.");
            return false;
        }

        tx_sizes = CalculateMaximumSignedTxSize(CTransaction(tx_blinded), &wallet, &coin_control);
    } else {
        tx_sizes = CalculateMaximumSignedTxSize(CTransaction(txNew), &wallet, &coin_control);
    }
    // end ELEMENTS

    // Calculate the transaction fee
    int nBytes = tx_sizes.vsize;
    if (nBytes == -1) {
        error = _("Missing solving data for estimating transaction size");
        return false;
    }
    nFeeRet = coin_selection_params.m_effective_feerate.GetFee(nBytes, coin_selection_params.m_fee_asset);

    // Subtract fee from the change output if not subtracting it from recipient outputs
    CAmount fee_needed = nFeeRet;
    if (!coin_selection_params.m_subtract_fee_outputs) {
        change_position->nValue = change_position->nValue.GetAmount() - fee_needed;
    }

    // We want to drop the change to fees if:
    // 1. The change output would be dust
    // 2. The change is within the (almost) exact match window, i.e. it is less than or equal to the cost of the change output (cost_of_change)
    CAmount change_amount = change_position->nValue.GetAmount();
    const bool change_is_dust = IsDust(*change_position, coin_selection_params.m_discard_feerate);
    const bool was_blinded = blind_details && blind_details->o_pubkeys[nChangePosInOut].IsValid();
    // If the change was blinded, and was the only blinded output, we cannot drop it
    // without causing the transaction to fail to balance.
    //
    // SEQUENTIA: counted in OUTPUTS, not in num_to_blind. A blinded issuance
    // amount also counts towards num_to_blind but is not an output: when it
    // and the change were the two things to blind, dropping the change left
    // the issuance with nothing to balance against, and the second pass of
    // fillBlindDetails below then hit an assertion and aborted the node
    // (issueasset blind=true on a transparent wallet with a small leftover).
    int blinded_outputs = 0;
    if (blind_details) {
        for (const CPubKey& pk : blind_details->o_pubkeys) {
            if (pk.IsValid()) ++blinded_outputs;
        }
    }
    // SEQUENTIA: nor when dropping it would leave a single output to blind
    // and no blinded input: a lone confidential recipient would then need a
    // zero-value blinded OP_RETURN, as large as the change it replaces, and
    // the transaction as measured here has no room for it. Keep the change,
    // which also hides the recipient's amount better than a dummy would. Not
    // when the change itself came with such a dummy: then both go together.
    bool any_input_blinded = false;
    for (const CInputCoin& coin : selected_coins) {
        if (coin.txout.nValue.IsCommitment() || coin.txout.nAsset.IsCommitment()) any_input_blinded = true;
    }
    const bool change_balances_recipient = was_blinded && blind_details->balance_lone_recipient && !any_input_blinded &&
                                           blind_details->change_blinding_dummy_pos == -1 &&
                                           blinded_outputs == 2 && blind_details->num_to_blind - 1 < 2;
    const bool change_slot_stays = was_blinded && (blinded_outputs == 1 || change_balances_recipient);
    // SEQUENTIA: a mandatory change slot was priced as kept, so coins that
    // leave it negative do not cover the transaction as priced. Say so here,
    // where the transaction is exact, rather than zero the slot and run into
    // the internal-error branch below.
    if (change_slot_mandatory && change_slot_stays && change_amount < 0) {
        // What these coins would have to be worth, in the terms selection
        // compares against its target: their effective value plus the gap.
        if (fee_target_floor_out) {
            CAmount effective = 0;
            for (const CInputCoin& coin : selected_coins) effective += coin.effective_value;
            *fee_target_floor_out = effective - change_amount;
        }
        error = _("Insufficient funds");
        return false;
    }
    // SEQUENTIA: change worth less than it costs goes to the fee, on the
    // assumption that dropping it saves the output. A change slot that has to
    // stay saves nothing but its script: it becomes a zero-value blinded
    // OP_RETURN, rangeproof and all. Giving its value to the fee then overpaid
    // by up to the whole cost of a blinded output, so such change keeps its
    // value and goes to the fee only when it is dust.
    if (change_is_dust || (change_amount <= coin_selection_params.m_cost_of_change && !change_slot_stays))
    {
        if (change_slot_stays) {
            // Keep the slot, and merely zero it out.
            change_position->scriptPubKey = CScript() << OP_RETURN;
            change_position->nValue = 0;
        } else {
            // SEQUENTIA: if a dummy output was appended for no reason other than to make
            // this change output blindable, and the change is now going to fees, the dummy
            // has nothing left to pair with -- and leaving it behind as the only blinded
            // output with no blinded inputs is precisely the configuration BlindTransaction
            // refuses. Retire it along with the change. It sits after the change output, so
            // removing it first leaves the change index alone.
            if (blind_details && blind_details->change_blinding_dummy_pos != -1) {
                const size_t dummy_pos = blind_details->change_blinding_dummy_pos;
                assert(dummy_pos > (size_t) nChangePosInOut);
                assert(dummy_pos < txNew.vout.size());
                txNew.vout.erase(txNew.vout.begin() + dummy_pos);
                if (tx_blinded.vout.size() > dummy_pos) {
                    tx_blinded.vout.erase(tx_blinded.vout.begin() + dummy_pos);
                }
                if (tx_blinded.witness.vtxoutwit.size() > dummy_pos) {
                    tx_blinded.witness.vtxoutwit.erase(tx_blinded.witness.vtxoutwit.begin() + dummy_pos);
                }
                blind_details->o_amounts.erase(blind_details->o_amounts.begin() + dummy_pos);
                blind_details->o_assets.erase(blind_details->o_assets.begin() + dummy_pos);
                blind_details->o_pubkeys.erase(blind_details->o_pubkeys.begin() + dummy_pos);
                blind_details->num_to_blind--;
                blind_details->change_blinding_dummy_pos = -1;
                // The erase invalidated the change iterator.
                change_position = txNew.vout.begin() + nChangePosInOut;
                wallet.WalletLogPrintf("Dropping the blinding dummy output at index %d along with the change it was added for.\n", (int) dummy_pos);
            }

            txNew.vout.erase(change_position);
            // SEQUENTIA: and an output after the change moves back one.
            if (blind_details && blind_details->only_recipient_blind_index > nChangePosInOut) {
                blind_details->only_recipient_blind_index--;
            }

            change_pos[nChangePosInOut] = std::nullopt;
            tx_blinded.vout.erase(tx_blinded.vout.begin() + nChangePosInOut);
            if (tx_blinded.witness.vtxoutwit.size() > (unsigned) nChangePosInOut) {
                tx_blinded.witness.vtxoutwit.erase(tx_blinded.witness.vtxoutwit.begin() + nChangePosInOut);
            }
            if (blind_details) {

                blind_details->o_amounts.erase(blind_details->o_amounts.begin() + nChangePosInOut);
                blind_details->o_assets.erase(blind_details->o_assets.begin() + nChangePosInOut);
                blind_details->o_pubkeys.erase(blind_details->o_pubkeys.begin() + nChangePosInOut);
                // If change_amount == 0, we did not increment num_to_blind initially
                // and therefore do not need to decrement it here.
                if (was_blinded) {
                    blind_details->num_to_blind--;
                    blind_details->change_to_blind--;

                    // FIXME: If we drop the change *and* this means we have only one
                    //  blinded output *and* we have no blinded inputs, then this puts
                    //  us in a situation where BlindTransaction will fail. This is
                    //  prevented in fillBlindDetails, which adds an OP_RETURN output
                    //  to handle this case. So do this ludicrous hack to accomplish
                    //  this. This whole lump of un-followable-logic needs to be replaced
                    //  by a complete rewriting of the wallet blinding logic.
                    if (blind_details->num_to_blind < 2) {
                        resetBlindDetails(blind_details, true /* don't wipe output data */);
                        if (!fillBlindDetails(blind_details, &wallet, txNew, selected_coins, error)) {
                            return false;
                        }
                    }
                }
            }
        }
        change_amount = 0;
        nChangePosInOut = -1;

        // Because we have dropped this change, the tx size and required fee will be different, so let's recalculate those
        tx_sizes = CalculateMaximumSignedTxSize(CTransaction(tx_blinded), &wallet, &coin_control);
        nBytes = tx_sizes.vsize;
        // SEQUENTIA: denominate the recomputed fee in the selected fee asset
        // (as the other GetFee calls in this path do). The bare GetFee(nBytes)
        // returns a policy-asset amount, which is wrong when the fee asset is
        // a non-policy asset at a non-1:1 rate — it is compared against, and
        // assigned into, fee-asset-denominated values below.
        fee_needed = coin_selection_params.m_effective_feerate.GetFee(nBytes, coin_selection_params.m_fee_asset);
    }

    // The only time that fee_needed should be less than the amount available for fees (in change_and_fee - change_amount) is when
    // we are subtracting the fee from the outputs. If this occurs at any other time, it is a bug.
    if (!coin_selection_params.m_subtract_fee_outputs && fee_needed > map_change_and_fee.at(coin_selection_params.m_fee_asset) - change_amount) {
        // SEQUENTIA: or when selection's estimate of the transaction came in
        // under the transaction as built, which a vbyte of rounding is enough
        // for: then these coins do not cover it, and that is "Insufficient
        // funds" unless others do. Report what these would have to be worth,
        // so CreateTransaction selects again asking for at least that.
        if (fee_target_floor_out) {
            CAmount effective = 0;
            for (const CInputCoin& coin : selected_coins) effective += coin.effective_value;
            *fee_target_floor_out = effective + fee_needed - (map_change_and_fee.at(coin_selection_params.m_fee_asset) - change_amount);
            error = _("Insufficient funds");
            return false;
        }
        wallet.WalletLogPrintf("ERROR: not enough coins to cover for fee (needed: %d, total: %d, change: %d)\n",
            fee_needed, map_change_and_fee.at(coin_selection_params.m_fee_asset), change_amount);
        error = _("Could not cover fee");
        return false;
    }

    // Update nFeeRet in case fee_needed changed due to dropping the change output
    if (fee_needed <= map_change_and_fee.at(coin_selection_params.m_fee_asset) - change_amount) {
        nFeeRet = map_change_and_fee.at(coin_selection_params.m_fee_asset) - change_amount;
    }

    // Reduce output values for subtractFeeFromAmount
    if (coin_selection_params.m_subtract_fee_outputs) {
        CAmount to_reduce = fee_needed + change_amount - map_change_and_fee.at(coin_selection_params.m_fee_asset);
        int i = 0;
        bool fFirst = true;
        for (const auto& recipient : vecSend)
        {
            if (i == nChangePosInOut) {
                ++i;
            }
            CTxOut& txout = txNew.vout[i];

            if (recipient.fSubtractFeeFromAmount)
            {
                CAmount value = txout.nValue.GetAmount();
                if (recipient.asset != coin_selection_params.m_fee_asset) {
                    error = Untranslated(strprintf("Wallet does not support more than one type of fee at a time, therefore can not subtract fee from address amount, which is of a different asset id. fee asset: %s recipient asset: %s", coin_selection_params.m_fee_asset.GetHex(), recipient.asset.GetHex()));
                    return false;
                }

                value -= to_reduce / outputs_to_subtract_fee_from; // Subtract fee equally from each selected recipient

                if (fFirst) // first receiver pays the remainder not divisible by output count
                {
                    fFirst = false;
                    value -= to_reduce % outputs_to_subtract_fee_from;
                }

                // Error if this output is reduced to be below dust. SEQUENTIA:
                // judged on the reduced value, so the output carries it first.
                // Judged on the amount before the fee came out of it, a fee
                // larger than the amount went through as a negative output:
                // a transaction no node accepts, and in a blinded one an
                // output no rangeproof can be made for, which aborted the node.
                txout.nValue = value;
                if (IsDust(txout, wallet.chain().relayDustFee())) {
                    if (value < 0) {
                        error = _("The transaction amount is too small to pay the fee");
                    } else {
                        error = _("The transaction amount is too small to send after the fee has been deducted");
                    }
                    return false;
                }
            }
            ++i;
        }
        nFeeRet = fee_needed;
    }

    // ELEMENTS: Give up if change keypool ran out and change is required
    for (const auto& maybe_change_asset : change_pos) {
        if (maybe_change_asset) {
            auto used = mapScriptChange.extract(*maybe_change_asset);
            if (used.mapped().second == dummy_script) {
                return false;
            }
        }
    }

    // ELEMENTS update fee output
    if (g_con_elementsmode) {
        for (auto& txout : txNew.vout) {
            if (txout.IsFee()) {
                txout.nValue = nFeeRet;
                break;
            }
        }
    }

    // ELEMENTS do actual blinding
    if (blind_details) {
        // Print blinded transaction info before we possibly blow it away when !sign.
        std::string summary = "CreateTransaction created blinded transaction:\nIN: ";
        for (unsigned int i = 0; i < selected_coins.size(); ++i) {
            if (i > 0) {
                summary += "    ";
            }
            summary += strprintf("#%d: %s [%s] (%s [%s])\n", i,
                selected_coins[i].value,
                selected_coins[i].txout.nValue.IsExplicit() ? "explicit" : "blinded",
                selected_coins[i].asset.GetHex(),
                selected_coins[i].txout.nAsset.IsExplicit() ? "explicit" : "blinded"
            );
        }
        summary += "OUT: ";
        for (unsigned int i = 0; i < txNew.vout.size(); ++i) {
            if (i > 0) {
                summary += "     ";
            }
            const CTxOut& unblinded = txNew.vout[i];
            summary += strprintf("#%d: %s%s [%s] (%s [%s])\n", i,
                txNew.vout[i].IsFee() ? "[fee] " : "",
                unblinded.nValue.GetAmount(),
                blind_details->o_pubkeys[i].IsValid() ? "blinded" : "explicit",
                unblinded.nAsset.GetAsset().GetHex(),
                blind_details->o_pubkeys[i].IsValid() ? "blinded" : "explicit"
            );
        }
        wallet.WalletLogPrintf(summary+"\n");

        // Wipe output blinding factors and start over
        blind_details->o_amount_blinds.clear();
        blind_details->o_asset_blinds.clear();
        for (unsigned int i = 0; i < txNew.vout.size(); i++) {
            blind_details->o_amounts[i] = txNew.vout[i].nValue.GetAmount();
            assert(blind_details->o_assets[i] == txNew.vout[i].nAsset.GetAsset());
        }

        if (sign) {
            int ret = BlindTransaction(blind_details->i_amount_blinds, blind_details->i_asset_blinds, blind_details->i_assets, blind_details->i_amounts, blind_details->o_amount_blinds, blind_details->o_asset_blinds,  blind_details->o_pubkeys, issuance_asset_keys, issuance_token_keys, txNew);
            assert(ret != -1);
            if (ret != blind_details->num_to_blind) {
                wallet.WalletLogPrintf("ERROR: tried to blind %d outputs but only blinded %d\n", (int) blind_details->num_to_blind, (int) ret);
                error = _("Unable to blind the transaction properly. This should not happen.");
                return false;
            }
        }
    }

    // SEQUENTIA: never emit a phantom reissuance.
    //
    // The reissuance token id commits to whether the issuance amount is blinded
    // (CalculateReissuanceToken's fConfidential argument), so consensus re-derives
    // the token id from the FINAL issuance amount and requires it to match the
    // token actually being spent. If blinding did not end up matching the token
    // variant we hold, the transaction is unrelayable -- but the wallet would still
    // record the token input as spent, stranding the reissuance authority. That
    // silent failure is exactly what made reissuance-from-an-unblinded-token look
    // like data loss. Check it here and fail loudly instead.
    if (sign && issuance_details && reissuance_index != -1 && !issuance_details->reissuance_token.IsNull()) {
        CAsset expected_token;
        CalculateReissuanceToken(expected_token, issuance_details->entropy,
                                 txNew.vin[reissuance_index].assetIssuance.nAmount.IsCommitment());
        if (expected_token != issuance_details->reissuance_token) {
            wallet.WalletLogPrintf("ERROR: reissuance would derive token %s but the token being spent is %s\n",
                                   expected_token.GetHex(), issuance_details->reissuance_token.GetHex());
            error = _("Cannot build this reissuance: the issuance amount's blinding does not match the reissuance token that was issued. A token issued blinded requires a blinded reissuance amount, and one issued explicitly requires an explicit amount.");
            return false;
        }
    }

    // Release any change keys that we didn't use.
    for (const auto& it : mapScriptChange) {
        int index = it.second.first;
        if (index < 0) {
            continue;
        }

        reservedest[index]->ReturnDestination();
    }


    // SEQUENTIA: the fee whitelist can change while the transaction is built
    // (a connected node reads its price server's list every minute). Checked
    // again here, before anything is signed: a fee asset that stopped being
    // accepted, or a fee its rate now values at nothing, is refused rather
    // than signed into a transaction no node relays.
    if (g_con_any_asset_fees) {
        ExchangeRateMap& rates = ExchangeRateMap::GetInstance();
        if (rates.ConvertAmountToValue(exchange_rate_scale, coin_selection_params.m_fee_asset).GetValue() <= 0) {
            error = _("The fee asset stopped being accepted by this node while the transaction was being built (its fee whitelist changed). Nothing was signed; try again, or choose another fee asset.");
            return false;
        }
        if (nFeeRet <= 0 || rates.ConvertAmountToValue(nFeeRet, coin_selection_params.m_fee_asset).GetValue() <= 0) {
            if (coin_selection_params.m_effective_feerate.GetFeePerK() > 0) {
                error = _("The fee came to nothing at the fee asset's current rate (its fee whitelist changed while the transaction was being built). Nothing was signed; try again.");
                return false;
            }
        }
    }

    if (sign) {
        if (!wallet.SignTransaction(txNew)) {
            error = _("Signing transaction failed");
            return false;
        }
    }

    // Normalize the witness in case it is not serialized before mempool
    if (!txNew.HasWitness()) {
        txNew.witness.SetNull();
    }

    // Return the constructed transaction data.
    tx = MakeTransactionRef(std::move(txNew));

    // Limit size
    if ((sign && GetTransactionWeight(*tx) > MAX_STANDARD_TX_WEIGHT) ||
        (!sign && tx_sizes.weight > MAX_STANDARD_TX_WEIGHT))
    {
        error = _("Transaction too large");
        return false;
    }

    if (g_con_any_asset_fees) {
        CAmount nFeeRetValue = ExchangeRateMap::GetInstance().ConvertAmountToValue(nFeeRet, coin_selection_params.m_fee_asset).GetValue();
        // A fee asset with no (or non-positive) exchange rate converts to 0,
        // which would silently bypass the maxtxfee ceiling. Refuse rather than
        // wave through an unbounded fee in an unpriced asset.
        if (nFeeRet > 0 && nFeeRetValue == 0) {
            error = _("Fee asset has no exchange rate on this node; cannot enforce the maximum-fee limit");
            return false;
        }
        if (nFeeRetValue > wallet.m_default_max_tx_fee) {
            error = TransactionErrorString(TransactionError::MAX_FEE_EXCEEDED);
            return false;
        }
    } else if (nFeeRet > wallet.m_default_max_tx_fee) {
        error = TransactionErrorString(TransactionError::MAX_FEE_EXCEEDED);
        return false;
    }

    if (gArgs.GetBoolArg("-walletrejectlongchains", DEFAULT_WALLET_REJECT_LONG_CHAINS)) {
        // Lastly, ensure this tx will pass the mempool's chain limits
        if (!wallet.chain().checkChainLimits(tx)) {
            error = _("Transaction has too long of a mempool chain");
            return false;
        }
    }

    // Before we return success, we assume any change key will be used to prevent
    // accidental re-use.
    for (auto& reservedest_ : reservedest) {
        reservedest_->KeepDestination();
    }
    fee_calc_out = feeCalc;

    wallet.WalletLogPrintf("Fee Calculation: Fee:%d Bytes:%u Tgt:%d (requested %d) Reason:\"%s\" Decay %.5f: Estimation: (%g - %g) %.2f%% %.1f/(%.1f %d mem %.1f out) Fail: (%g - %g) %.2f%% %.1f/(%.1f %d mem %.1f out)\n",
              nFeeRet, nBytes, feeCalc.returnedTarget, feeCalc.desiredTarget, StringForFeeReason(feeCalc.reason), feeCalc.est.decay,
              feeCalc.est.pass.start, feeCalc.est.pass.end,
              (feeCalc.est.pass.totalConfirmed + feeCalc.est.pass.inMempool + feeCalc.est.pass.leftMempool) > 0.0 ? 100 * feeCalc.est.pass.withinTarget / (feeCalc.est.pass.totalConfirmed + feeCalc.est.pass.inMempool + feeCalc.est.pass.leftMempool) : 0.0,
              feeCalc.est.pass.withinTarget, feeCalc.est.pass.totalConfirmed, feeCalc.est.pass.inMempool, feeCalc.est.pass.leftMempool,
              feeCalc.est.fail.start, feeCalc.est.fail.end,
              (feeCalc.est.fail.totalConfirmed + feeCalc.est.fail.inMempool + feeCalc.est.fail.leftMempool) > 0.0 ? 100 * feeCalc.est.fail.withinTarget / (feeCalc.est.fail.totalConfirmed + feeCalc.est.fail.inMempool + feeCalc.est.fail.leftMempool) : 0.0,
              feeCalc.est.fail.withinTarget, feeCalc.est.fail.totalConfirmed, feeCalc.est.fail.inMempool, feeCalc.est.fail.leftMempool);
    return true;
}

bool CreateTransaction(
        CWallet& wallet,
        const std::vector<CRecipient>& vecSend,
        CTransactionRef& tx,
        CAmount& nFeeRet,
        int& nChangePosInOut,
        bilingual_str& error,
        const CCoinControl& coin_control,
        FeeCalculation& fee_calc_out,
        bool sign,
        BlindDetails* blind_details,
        const IssuanceDetails* issuance_details)
{
    // A transaction with nobody to pay is usually a caller that forgot to say
    // where the money goes, and refusing it is right. It is not the only shape,
    // though: one that already names the inputs it must spend is asking to spend
    // THEM, and the change and fee that funding appends are the only outputs it
    // needs. Lifting a supervision freeze -- a pause included, which is a freeze
    // on every address -- is exactly that transaction: it spends the freeze
    // record, pays a fee, and has nothing else to say.
    //
    // The same relaxation was already made to the fundrawtransaction guard that
    // runs before this one; this is the second gate on the same path, and while
    // it stood an unfreeze could not be funded at all.
    if (vecSend.empty() && !coin_control.HasSelected()) {
        error = _("Transaction must have at least one recipient");
        return false;
    }

    if (std::any_of(vecSend.cbegin(), vecSend.cend(), [](const auto& recipient){ return recipient.nAmount < 0; })) {
        error = _("Transaction amounts must not be negative");
        return false;
    }

    // ELEMENTS
    if (g_con_elementsmode) {
        if (std::any_of(vecSend.cbegin(), vecSend.cend(), [](const auto& recipient){ return recipient.asset.IsNull(); })) {
            error = _("No asset provided for recipient");
            return false;
        }
    }

    LOCK(wallet.cs_wallet);

    int nChangePosIn = nChangePosInOut;
    Assert(!tx); // tx is an out-param. TODO change the return type from bool to tx (or nullptr)
    // SEQUENTIA: an attempt whose coins turn out short once the transaction is
    // built (selection works from an estimate, which can come in a few vbytes
    // under the transaction) reports what they would have had to be worth;
    // select again asking for at least that, so the answer is decided by the
    // wallet's coins rather than by the first set selection tried. A few rounds
    // settle it: each one rules out every set no better than the one the last
    // showed to be short.
    CAmount fee_target_floor = 0;
    bool res = false;
    for (int attempt = 0; attempt < 4; ++attempt) {
        CAmount needed = 0;
        nChangePosInOut = nChangePosIn;
        res = CreateTransactionInternal(wallet, vecSend, tx, nFeeRet, nChangePosInOut, error, coin_control, fee_calc_out, sign, blind_details, issuance_details, fee_target_floor, &needed);
        if (res || needed <= fee_target_floor) break;
        fee_target_floor = needed;
    }
    // try with avoidpartialspends unless it's enabled already
    if (res && nFeeRet > 0 /* 0 means non-functional fee rate estimation */ && wallet.m_max_aps_fee > -1 && !coin_control.m_avoid_partial_spends) {
        CCoinControl tmp_cc = coin_control;
        tmp_cc.m_avoid_partial_spends = true;
        CAmount nFeeRet2;
        CTransactionRef tx2;
        int nChangePosInOut2 = nChangePosIn;
        bilingual_str error2; // fired and forgotten; if an error occurs, we discard the results
        // SEQUENTIA: carry the caller's blinding policy (notably ignore_blind_failure) into
        // the grouped attempt. The per-transaction fields are wiped by resetBlindDetails at
        // the top of CreateTransactionInternal; a default-constructed copy here would have
        // silently run the retry under the opposite policy.
        BlindDetails blind_details2 = blind_details ? *blind_details : BlindDetails();
        BlindDetails *blind_details2_ptr = blind_details ? &blind_details2 : nullptr;
        if (CreateTransactionInternal(wallet, vecSend, tx2, nFeeRet2, nChangePosInOut2, error2, tmp_cc, fee_calc_out, sign, blind_details2_ptr, issuance_details, fee_target_floor)) {
            // if fee of this alternative one is within the range of the max fee, we use this one
            const bool use_aps = nFeeRet2 <= nFeeRet + wallet.m_max_aps_fee;
            wallet.WalletLogPrintf("Fee non-grouped = %lld, grouped = %lld, using %s\n", nFeeRet, nFeeRet2, use_aps ? "grouped" : "non-grouped");
            if (use_aps) {
                tx = tx2;
                nFeeRet = nFeeRet2;
                nChangePosInOut = nChangePosInOut2;
                if (blind_details) {
                    *blind_details = blind_details2;
                }
            }
        }
    }
    return res;
}

bool FundTransaction(CWallet& wallet, CMutableTransaction& tx, CAmount& nFeeRet, int& nChangePosInOut, bilingual_str& error, bool lockUnspents, const std::set<int>& setSubtractFeeFromOutputs, CCoinControl coinControl, bool ignore_blind_fail, std::vector<bilingual_str>* warnings)
{
    std::vector<CRecipient> vecSend;

    // Turn the txout set into a CRecipient vector.
    for (size_t idx = 0; idx < tx.vout.size(); idx++) {
        const CTxOut& txOut = tx.vout[idx];

        // ELEMENTS:
        if (!txOut.nValue.IsExplicit() || !txOut.nAsset.IsExplicit()) {
            error = _("Pre-funded amounts must be non-blinded");
            return false;
        }

        // Fee outputs should not be added to avoid overpayment of fees
        if (txOut.IsFee()) {
            continue;
        }

        CRecipient recipient = {txOut.scriptPubKey, txOut.nValue.GetAmount(), txOut.nAsset.GetAsset(), CPubKey(txOut.nNonce.vchCommitment), setSubtractFeeFromOutputs.count(idx) == 1};
        vecSend.push_back(recipient);
    }

    coinControl.fAllowOtherInputs = true;

    for (const CTxIn& txin : tx.vin) {
        coinControl.Select(txin.prevout);
    }

    // Acquire the locks to prevent races to the new locked unspents between the
    // CreateTransaction call and LockCoin calls (when lockUnspents is true).
    LOCK(wallet.cs_wallet);

    CTransactionRef tx_new;
    FeeCalculation fee_calc_out;
    auto blind_details = g_con_elementsmode ? std::make_unique<BlindDetails>() : nullptr;
    if (blind_details) blind_details->ignore_blind_failure = ignore_blind_fail;
    if (!CreateTransaction(wallet, vecSend, tx_new, nFeeRet, nChangePosInOut, error, coinControl, fee_calc_out, false, blind_details.get())) {
        return false;
    }
    if (warnings && blind_details) {
        warnings->insert(warnings->end(), blind_details->warnings.begin(), blind_details->warnings.end());
    }

    // Wipe outputs and output witness and re-add one by one
    tx.vout.clear();
    tx.witness.vtxoutwit.clear();
    for (unsigned int i = 0; i < tx_new->vout.size(); i++) {
        const CTxOut& out = tx_new->vout[i];
        tx.vout.push_back(out);
        if (tx_new->witness.vtxoutwit.size() > i) {
            // We want to re-add previously existing outwitnesses
            // even though we don't create any new ones
            const CTxOutWitness& outwit = tx_new->witness.vtxoutwit[i];
            tx.witness.vtxoutwit.push_back(outwit);
        }
    }

    // Add new txins while keeping original txin scriptSig/order.
    for (const CTxIn& txin : tx_new->vin) {
        if (!coinControl.IsSelected(txin.prevout)) {
            tx.vin.push_back(txin);

        }
        if (lockUnspents) {
            wallet.LockCoin(txin.prevout);
        }

    }

    return true;
}
std::optional<std::string> FeeRefusalUnderList(const CWallet& wallet, const CTransactionRef& tx)
{
    AssertLockHeld(g_fee_decision_mutex);
    if (!g_con_any_asset_fees || !wallet.GetBroadcastTransactions()) return std::nullopt;
    const std::optional<interfaces::MempoolRefusal> refusal = wallet.chain().checkMempoolAccept(tx);
    const CAsset fee_asset = tx->GetFeeAsset(::policyAsset);
    if (!refusal) {
        // The node takes the transaction. The wallet's own ceiling (-maxtxfee)
        // is judged at the rate in force too, as the relay judges it a moment
        // later under this same lock: a fee asset whose rate rose makes the
        // same fee worth more, and a transaction the ceiling stopped would be
        // kept by the wallet, unsent, with its txid returned to the caller.
        CAmount fee{0};
        for (const CTxOut& out : tx->vout) {
            if (out.IsFee() && out.nAsset.IsExplicit() && out.nValue.IsExplicit() && out.nAsset.GetAsset() == fee_asset) {
                fee += out.nValue.GetAmount();
            }
        }
        if (wallet.m_default_max_tx_fee > 0 &&
            ExchangeRateMap::GetInstance().ConvertAmountToValue(fee, fee_asset).GetValue() > wallet.m_default_max_tx_fee) {
            return strprintf("The fee this transaction pays is now worth more than this wallet's limit (-maxtxfee): the "
                             "fee asset's rate in this node's fee whitelist changed while the transaction was being "
                             "built or reviewed. Nothing was sent; review the new fee and send again.");
        }
        return std::nullopt;
    }
    if (refusal->reason != "min relay fee not met" && refusal->reason != "insufficient fee" &&
        refusal->reason != "mempool min fee not met") {
        return std::nullopt;
    }
    if (ExchangeRateMap::GetInstance().ConvertAmountToValue(exchange_rate_scale, fee_asset).GetValue() <= 0) {
        return strprintf("This node no longer accepts %s for fees: its fee whitelist changed while the transaction "
                         "was being built or reviewed. Nothing was sent; send again and choose another fee asset.",
                         fee_asset.GetHex());
    }
    return strprintf("The fee this transaction pays is now below what this node requires (%s): the fee asset's "
                     "rate in its fee whitelist changed while the transaction was being built or reviewed. Nothing "
                     "was sent; review the new fee and send again.", refusal->reason);
}

} // namespace wallet
