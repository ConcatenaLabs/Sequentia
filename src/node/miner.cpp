// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <node/miner.h>
#include <script/btcpayment.h>

#include <anchor.h>
#include <chain.h>
#include <musig.h>
#include <pos.h>
#include <pos_finality_consensus.h>
#include <pos_finality_net.h>
#include <vrf.h>
#include <chainparams.h>
#include <coins.h>
#include <consensus/amount.h>
#include <consensus/consensus.h>
#include <consensus/merkle.h>
#include <consensus/tx_check.h>
#include <consensus/tx_verify.h>
#include <consensus/validation.h>
#include <deploymentstatus.h>
#include <node/fee_drip.h>
#include <policy/feerate.h>
#include <pegins.h>
#include <policy/policy.h>
#include <policy/settings.h>
#include <supervision.h>
#include <supervision_submit.h>
#include <pow.h>
#include <primitives/transaction.h>
#include <timedata.h>
#include <util/moneystr.h>
#include <util/system.h>
#include <validation.h>

#include <dynafed.h>
#include <exchangerates.h>
#include <confidential_validation.h>

#include <algorithm>
#include <limits>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace node {
namespace {
bool PosEscapeOutputExcluded(const CTxOut& out)
{
    return PosMutatesStake(out) ||
           PotFromTxOut(out).has_value() ||
           RoundFromTxOut(out).has_value() ||
           ParsePotScript(out.scriptPubKey).has_value() ||
           ParseRoundScript(out.scriptPubKey).has_value();
}

bool PosEscapeTxExcluded(const CTransaction& tx, const CCoinsView& view)
{
    for (const CTxOut& out : tx.vout) {
        if (PosEscapeOutputExcluded(out)) return true;
    }
    for (const CTxIn& in : tx.vin) {
        if (in.m_is_pegin) continue;
        Coin coin;
        if (!view.GetCoin(in.prevout, coin) || coin.IsSpent()) return true;
        if (PosEscapeOutputExcluded(coin.out)) return true;
    }
    return false;
}
} // namespace

void ResetChallenge(CBlockHeader& block, const CBlockIndex& indexLast, const Consensus::Params& params)
{
    block.proof.challenge = indexLast.get_proof().challenge;
}

void ResetProof(CBlockHeader& block)
{
    block.proof.solution.clear();
}

int64_t PosEarliestBlockTime(const Consensus::Params& consensusParams, const CBlockIndex* pindexPrev)
{
    // SEQUENTIA: the earliest timestamp the minimum-spacing rule permits for a
    // child of `pindexPrev` (see Consensus::Params::pos_block_spacing).
    //
    // Read the spacing VALUE, deliberately not PosBlockSpacingActiveAt(): the
    // producer must stop emitting too-close blocks BEFORE the consensus rule
    // starts rejecting them, so on a running chain this clamp is live from the
    // release that introduces it while the rule itself waits for its height.
    // Clamping early is free — it only ever moves a stamp forward to the
    // cadence the producer was already waiting for.
    //
    // This is what fixes the 29-second blocks. The producer waits correctly
    // (PosProducer::Step), but the assembler then stamps GetAdjustedTime(), so
    // a node whose clock trails the previous producer's by a second writes
    // parent+29 having genuinely waited parent+30. Harmless while nothing
    // checks; fatal once something does.
    if (consensusParams.pos_block_spacing <= 0 || pindexPrev == nullptr) return 0;
    return (int64_t)pindexPrev->nTime + consensusParams.pos_block_spacing;
}

int64_t UpdateTime(CBlockHeader* pblock, const Consensus::Params& consensusParams, const CBlockIndex* pindexPrev)
{
    int64_t nOldTime = pblock->nTime;
    int64_t nNewTime = std::max({pindexPrev->GetMedianTimePast() + 1, GetAdjustedTime(),
                                 PosEarliestBlockTime(consensusParams, pindexPrev)});

    if (nOldTime < nNewTime) {
        pblock->nTime = nNewTime;
    }

    // Updating time can change work required on testnet:
    if (consensusParams.fPowAllowMinDifficultyBlocks) {
        pblock->nBits = GetNextWorkRequired(pindexPrev, pblock, consensusParams);
    }

    return nNewTime - nOldTime;
}

void RegenerateCommitments(CBlock& block, ChainstateManager& chainman)
{
    CMutableTransaction tx{*block.vtx.at(0)};
    tx.vout.erase(tx.vout.begin() + GetWitnessCommitmentIndex(block));
    tx.witness.vtxoutwit.erase(tx.witness.vtxoutwit.begin() + GetWitnessCommitmentIndex(block));
    block.vtx.at(0) = MakeTransactionRef(tx);

    CBlockIndex* prev_block = WITH_LOCK(::cs_main, return chainman.m_blockman.LookupBlockIndex(block.hashPrevBlock));
    GenerateCoinbaseCommitment(block, prev_block, Params().GetConsensus());

    block.hashMerkleRoot = BlockMerkleRoot(block);
}

BlockAssembler::Options::Options()
{
    blockMinFeeRate = CFeeRate(DEFAULT_BLOCK_MIN_TX_FEE);
    nBlockMaxWeight = DEFAULT_BLOCK_MAX_WEIGHT;
    drip_unpriced = DEFAULT_DRIP_UNPRICED_STAKER_FEES;
}

BlockAssembler::BlockAssembler(CChainState& chainstate, const CTxMemPool& mempool, const CChainParams& params, const Options& options)
    : chainparams(params),
      m_mempool(mempool),
      m_chainstate(chainstate)
{
    blockMinFeeRate = options.blockMinFeeRate;
    m_drip_unpriced = options.drip_unpriced;
    m_alter_block_for_testing = options.alter_block_for_testing;
    // Limit weight to between 4K and (per-chain) MAX_BLOCK_WEIGHT-4K for sanity:
    const uint32_t chain_max_weight = params.GetConsensus().nMaxBlockWeight ? params.GetConsensus().nMaxBlockWeight : MAX_BLOCK_WEIGHT;
    nBlockMaxWeight = std::max<size_t>(4000, std::min<size_t>(chain_max_weight - 4000, options.nBlockMaxWeight));
}

static BlockAssembler::Options DefaultOptions()
{
    // Block resource limits
    // If -blockmaxweight is not given, limit to DEFAULT_BLOCK_MAX_WEIGHT
    BlockAssembler::Options options;
    options.nBlockMaxWeight = gArgs.GetIntArg("-blockmaxweight", DEFAULT_BLOCK_MAX_WEIGHT);
    if (gArgs.IsArgSet("-blockmintxfee")) {
        std::optional<CAmount> parsed = ParseMoney(gArgs.GetArg("-blockmintxfee", ""));
        options.blockMinFeeRate = CFeeRate{parsed.value_or(DEFAULT_BLOCK_MIN_TX_FEE)};
    } else {
        options.blockMinFeeRate = CFeeRate{DEFAULT_BLOCK_MIN_TX_FEE};
    }
    options.drip_unpriced = gArgs.GetBoolArg("-dripunpricedstakerfees", DEFAULT_DRIP_UNPRICED_STAKER_FEES);
    return options;
}

BlockAssembler::BlockAssembler(CChainState& chainstate, const CTxMemPool& mempool, const CChainParams& params)
    : BlockAssembler(chainstate, mempool, params, DefaultOptions()) {}

void BlockAssembler::resetBlock()
{
    inBlock.clear();

    // Reserve space for coinbase tx
    nBlockWeight = COINBASE_RESERVED_WEIGHT;
    nBlockSigOpsCost = 400;
    fIncludeWitness = false;

    // These counters do not include coinbase tx
    nBlockTx = 0;
    feeMap = CAmountMap();
    // Offers do not yet have a payout script; reserve a Taproot output.
    m_fee_output_weight = WITNESS_SCALE_FACTOR * ::GetSerializeSize(
        CTxOut(policyAsset, 1, CScript() << OP_1 << std::vector<unsigned char>(32, 0)), PROTOCOL_VERSION) + 2;
    m_fee_output_sigops = 0;
    m_pos_records = std::make_shared<PosRecordState>();
    m_submission_spent.clear();
    m_block_spent.clear();
    m_early.clear();
    m_early_added = 0;
    m_early_view.reset();
    m_fee_drips_added = 0;
    m_fee_drips_on = false;
    m_fee_drip_replacements_tried = 0;
}

//! The state package selection reads, and the weight reserved for what is not
//! a mempool transaction: set alike for a block template (CreateNewBlock) and
//! for the selection alone (SelectForOffer). Returns whether dynamic federation
//! parameters were reserved; otherwise, on a signed-blocks chain, the proof is
//! reset and its upper bound reserved, and the caller sets the challenge.
bool BlockAssembler::PrepareSelection(const CBlockIndex* pindexPrev, CBlock& block, DynaFedParamEntry* proposed_entry)
{
    CBlock* const pblock = &block;
    m_lock_time_cutoff = pindexPrev->GetMedianTimePast();
    // SEQUENTIA: read when transactions are chosen (TestPackageTransactions).
    m_btcpay_active = chainparams.GetConsensus().BtcPaymentActiveAt(nHeight);
    m_floor_anchor_height = nHeight >= BtcPayment::FLOOR_DEPTH
        ? (int64_t)pindexPrev->GetAncestor(nHeight - BtcPayment::FLOOR_DEPTH)->m_anchor_height : -1;

    // Decide whether to include witness transactions
    // This is only needed in case the witness softfork activation is reverted
    // (which would require a very deep reorganization).
    // Note that the mempool would accept transactions with witness data before
    // the deployment is active, but we would only ever mine blocks after activation
    // unless there is a massive block reorganization with the witness softfork
    // not activated.
    // TODO: replace this with a call to main to assess validity of a mempool
    // transaction (which in most cases can be a no-op).
    fIncludeWitness = DeploymentActiveAfter(pindexPrev, chainparams.GetConsensus(), Consensus::DEPLOYMENT_SEGWIT);

    if (DeploymentActiveAfter(pindexPrev, chainparams.GetConsensus(), Consensus::DEPLOYMENT_DYNA_FED)) {
        const DynaFedParamEntry current_params = ComputeNextBlockCurrentParameters(pindexPrev, chainparams.GetConsensus());
        const DynaFedParams block_params(current_params, proposed_entry ? *proposed_entry : DynaFedParamEntry());
        pblock->m_dynafed_params = block_params;
        nBlockWeight += ::GetSerializeSize(block_params, PROTOCOL_VERSION)*WITNESS_SCALE_FACTOR;
        nBlockWeight += current_params.m_signblock_witness_limit; // Note witness discount
        assert(pblock->proof.IsNull());
        return true;
    } else if (g_signed_blocks) {
        // Old style signed blocks
        // Pad block weight by block proof fields (including upper-bound of signature)
        nBlockWeight += chainparams.GetConsensus().signblockscript.size() * WITNESS_SCALE_FACTOR;
        // SEQUENTIA: under PoS the solution (block signature / committee
        // certificate) is witness-discounted (CProof::Serialize), so reserve it at
        // x1, not the x4 of base data — otherwise a large certificate's reservation
        // would needlessly crowd out transactions. Other signed chains keep x4.
        nBlockWeight += chainparams.GetConsensus().max_block_signature_size * (g_con_pos ? 1 : WITNESS_SCALE_FACTOR);
        ResetProof(*pblock);
    }
    return false;
}

std::vector<CTransactionRef> BlockAssembler::SelectForOffer()
{
    resetBlock();
    pblocktemplate.reset(new CBlockTemplate());
    CBlock* const pblock = &pblocktemplate->block;
    // The coinbase's place, as CreateNewBlock reserves it.
    pblock->vtx.emplace_back();
    pblocktemplate->vTxFees.push_back(-1);
    pblocktemplate->vTxSigOpsCost.push_back(-1);
    LOCK2(cs_main, m_mempool.cs);
    CBlockIndex* pindexPrev = m_chainstate.m_chain.Tip();
    assert(pindexPrev != nullptr);
    nHeight = pindexPrev->nHeight + 1;
    PrepareSelection(pindexPrev, *pblock, nullptr);
    // The tip's own anchor: what the mempool holds is valid at it, and the next
    // block's anchor is never lower. No Bitcoin daemon is asked.
    m_anchor_height = pindexPrev->m_anchor_height;
    m_anchor_hash = pindexPrev->m_anchor_hash;
    int nPackagesSelected = 0;
    int nDescendantsUpdated = 0;
    if (SupervisionActive(nHeight)) {
        addSupervisionSubmissions();
    }
    addPackageTxs(nPackagesSelected, nDescendantsUpdated);
    return std::vector<CTransactionRef>(pblock->vtx.begin() + 1, pblock->vtx.end());
}

std::unique_ptr<CBlockTemplate> BlockAssembler::CreateNewBlock(const CScript& scriptPubKeyIn, std::chrono::seconds min_tx_age, DynaFedParamEntry* proposed_entry, const std::vector<CScript>* commit_scripts, const CPubKey* pos_proposer, const std::vector<unsigned char>* pos_vrf_proof, const std::vector<CPubKey>* pos_vrf_committee)
{
    assert(min_tx_age >= std::chrono::seconds(0));
    int64_t nTimeStart = GetTimeMicros();

    resetBlock();
    // Include empty output witnesses and conservatively reserve the possible
    // growth of the coinbase output-count CompactSize for each extra asset.
    m_fee_output_weight = WITNESS_SCALE_FACTOR *
        ::GetSerializeSize(CTxOut(policyAsset, 1, scriptPubKeyIn), PROTOCOL_VERSION) + 2;

    pblocktemplate.reset(new CBlockTemplate());

    if (!pblocktemplate.get()) {
        return nullptr;
    }
    CBlock* const pblock = &pblocktemplate->block; // pointer for convenience


    // Add dummy coinbase tx as first transaction
    pblock->vtx.emplace_back();
    pblocktemplate->vTxFees.push_back(-1); // updated at end
    pblocktemplate->vTxSigOpsCost.push_back(-1); // updated at end

    const CBlockIndex* anchor_parent{nullptr};
    bool anchor_ready{false}, replaced{false};
    if (g_con_pos && g_pos_finality_height && g_con_bitcoin_anchor) {
        {
            LOCK(cs_main);
            const auto* tip = m_chainstate.m_chain.Tip();
            if (tip && PosFinalityActiveAt(tip->nHeight+1)) anchor_parent = tip;
        }
        if (anchor_parent) anchor_ready = GetAnchorForNewBlock(anchor_parent->m_anchor_height,anchor_parent->m_anchor_hash,
                                                               m_anchor_height,m_anchor_hash,&replaced);
    }
    LOCK2(cs_main, m_mempool.cs);
    CBlockIndex* pindexPrev = m_chainstate.m_chain.Tip();
    assert(pindexPrev != nullptr);
    nHeight = pindexPrev->nHeight + 1;
    if (g_con_pos && g_con_bitcoin_anchor && PosFinalityActiveAt(nHeight) && pindexPrev != anchor_parent) return nullptr;

    pblock->nVersion = g_versionbitscache.ComputeBlockVersion(pindexPrev, chainparams.GetConsensus());
    // -regtest only: allow overriding block.nVersion with
    // -blockversion=N to test forking scenarios
    if (chainparams.MineBlocksOnDemand()) {
        pblock->nVersion = gArgs.GetIntArg("-blockversion", pblock->nVersion);
    }

    // SEQUENTIA: never stamp a block closer to its parent than the minimum
    // spacing, whatever this node's clock says. Writing a timestamp slightly
    // ahead of the local clock is legal (MAX_FUTURE_BLOCK_TIME allows two
    // hours of it) and it is the only way a producer whose clock trails the
    // network by a second can stay inside the rule. See PosEarliestBlockTime.
    pblock->nTime = std::max(GetAdjustedTime(),
                             PosEarliestBlockTime(chainparams.GetConsensus(), pindexPrev));
    const bool dynafed = PrepareSelection(pindexPrev, *pblock, proposed_entry);
    if (!dynafed && g_signed_blocks) {
        if (g_con_pos && pos_proposer != nullptr) {
            // SEQUENTIA PoS: the challenge requires the elected leader's key
            // and, with committee certification enabled, a majority of the
            // slot's committee as countersigners. Under VRF sortition the
            // committee is the caller-supplied list of *claimed* members
            // (each proven eligible via a coinbase commitment); otherwise it
            // is the public schedule prefix.
            std::vector<CPubKey> committee;
            int quorum_override = 0;
            if (g_pos_vrf) {
                if (pos_vrf_committee != nullptr) committee = *pos_vrf_committee;
                // The quorum is fixed by chain config (a majority of the
                // expected committee size), not by the claimed member count.
                quorum_override = PosQuorum((size_t)g_pos_committee_size);
            } else {
                committee = PosCommittee(StakeRegistry::GetInstance(), PosSeedForChild(pindexPrev));
            }
            if (g_pos_bls && g_pos_committee_size > 1) {
                // BLS aggregate-committee certification (doc proposals/
                // autonomous-committee §7): the challenge is just the leader. The
                // committee certificate (member set + aggregate signature) is
                // assembled into the proof solution by the producer once members
                // have signed — excluded from the block hash, so that hash is
                // member-independent. Takes precedence over MuSig2.
                pblock->proof.challenge = BuildPosBlsChallenge(*pos_proposer);
            } else if (g_pos_agg_committee && g_pos_committee_size > 1) {
                // Aggregate-committee certification (doc 07 §6): the challenge
                // commits to one MuSig2 aggregate of the member set instead of
                // listing members; ContextualCheckBlock matches it against the
                // coinbase SEQCMT-named set.
                std::optional<std::vector<unsigned char>> agg = MuSigAggregatePubkey(committee);
                if (!agg) {
                    return nullptr; // no usable committee (caller enforces quorum)
                }
                pblock->proof.challenge = BuildPosAggChallenge(*pos_proposer, *agg);
            } else {
                pblock->proof.challenge = BuildPosBlockChallenge(*pos_proposer, committee, quorum_override);
            }
        } else {
            ResetChallenge(*pblock, *pindexPrev, chainparams.GetConsensus());
        }
    }

    // SEQUENTIA: choose the anchor before the transactions: a bitcoin-payment
    // claim is taken only when this block's anchor meets it, and an anchor floor
    // only when the anchor of the block FLOOR_DEPTH below this one meets it
    // (doc/sequentia/bitcoin-payment-proof.md 4.4, 6.1). Nothing above reads it.
    // (m_btcpay_active and m_floor_anchor_height are set by PrepareSelection.)
    // SEQUENTIA: anchor the new block to the parent chain (Bitcoin) tip,
    // respecting -anchorminconf and never decreasing the anchor height.
    if (g_con_bitcoin_anchor) {
        bool parent_anchor_replaced = replaced;
        if (anchor_parent ? !anchor_ready : !GetAnchorForNewBlock(pindexPrev->m_anchor_height, pindexPrev->m_anchor_hash,
                                  m_anchor_height, m_anchor_hash, &parent_anchor_replaced)) {
            // SEQUENTIA: never build on a parent whose anchor the daemon shows
            // replaced: the anchor watcher is about to disconnect it, and every
            // node watching Bitcoin already refuses it. The watcher was woken.
            if (parent_anchor_replaced) {
                throw std::runtime_error(strprintf("%s: the parent block's anchor %s is no longer on the parent chain's best chain; waiting for the anchor watcher to disconnect it", __func__, pindexPrev->m_anchor_hash.ToString()));
            }
            // Two causes, and the second is not about connectivity at all: the
            // daemon cannot be asked, or no parent-chain block can follow the
            // parent's anchor (the block at that height was replaced; see
            // debug.log for the anchor messages just before this).
            throw std::runtime_error(strprintf("%s: unable to determine a parent chain anchor: either the mainchain daemon is unreachable (see -mainchainrpc* options) or no parent-chain block can follow the parent block's anchor (see debug.log)", __func__));
        }
    }

    // SEQUENTIA: privately submitted supervision records go in FIRST
    // (src/supervision_submit.h). Before the mempool, deliberately: a freeze
    // that loses its place to fee pressure is a freeze the target has another
    // block to escape, which is the whole failure this channel exists to close.
    // They are few, tiny, and only ever supervision records.
    int nPackagesSelected = 0;
    int nDescendantsUpdated = 0;
    // SEQUENTIA: claims of the early set whose proofs end at exactly this
    // block's anchor, when this block is the first to record it
    // (doc/sequentia/bitcoin-payment-proof.md 6.4). They compete for the block's
    // space by fee per vB, in value terms, like any mempool package.
    // Only for a template built from this node's own mempool: generateblock
    // builds one from an empty mempool and adds exactly the transactions given.
    loadEarlyCandidates(*pindexPrev, m_chainstate.CoinsTip());
    CMutableTransaction archives;
    if (g_con_pos && PosFinalityActiveAt(nHeight)) {
        PosAddArchives(m_chainstate.m_chainman,*pindexPrev,archives);
        nBlockWeight += PosArchiveWeight(archives);
    }
    if (!m_coinbase_only) {
        if (SupervisionActive(nHeight)) {
            addSupervisionSubmissions();
        }
        m_fee_drips_on = FeeDripsWanted();
        addPackageTxs(nPackagesSelected, nDescendantsUpdated, min_tx_age);
        addEarlyAbove(0, 0);
        addFeeDrips();
    }

    int64_t nTime1 = GetTimeMicros();

    m_last_block_num_txs = nBlockTx;
    m_last_block_weight = nBlockWeight;

    // Create coinbase transaction.
    CMutableTransaction coinbaseTx;
    coinbaseTx.vin.resize(1);
    coinbaseTx.vin[0].prevout.SetNull();
    coinbaseTx.vin[0].scriptSig = CScript() << nHeight << OP_0;
    if (feeMap.size() == 0) {
        feeMap[::policyAsset] = 0;
    }
    pblocktemplate->vTxFees[0] = 0;
    for (auto& fee : feeMap) {
        auto& feeAsset = fee.first;
        auto& feeAmount = fee.second;
        if (!g_con_any_asset_fees && feeAsset != ::policyAsset) {
            continue;
        }
        CTxOut newTxOut;
        newTxOut.scriptPubKey = scriptPubKeyIn;
        newTxOut.nAsset = feeAsset;
        newTxOut.nValue = feeAmount;
        if (feeAsset == chainparams.GetConsensus().subsidy_asset) {
            newTxOut.nValue = feeAmount + GetBlockSubsidy(nHeight, chainparams.GetConsensus());
        }
        if (g_con_elementsmode) {
            if (chainparams.GetConsensus().subsidy_asset != policyAsset) {
                // Only claim the subsidy if it's the same as the policy asset.
                newTxOut.nValue = feeAmount;
            }
            // 0-value outputs must be unspendable
            if (newTxOut.nValue.GetAmount() == 0) {
                newTxOut.scriptPubKey = CScript() << OP_RETURN;
            }
        }
        coinbaseTx.vout.push_back(newTxOut);
        pblocktemplate->vTxFees[0] -= feeAmount;
    }
    for (auto& output : archives.vout) coinbaseTx.vout.push_back(std::move(output));
    // Non-consensus commitment output before finishing coinbase transaction
    if (commit_scripts && !commit_scripts->empty()) {
        for (auto commit_script: *commit_scripts) {
            coinbaseTx.vout.insert(std::prev(coinbaseTx.vout.end()), CTxOut(policyAsset, 0, commit_script));
        }
    }
    pblock->vtx[0] = MakeTransactionRef(std::move(coinbaseTx));
    pblocktemplate->vchCoinbaseCommitment = GenerateCoinbaseCommitment(*pblock, pindexPrev, chainparams.GetConsensus());
    LogPrintf("CreateNewBlock(): block weight: %u txs: %u fees: %s sigops %d\n", GetBlockWeight(*pblock), nBlockTx, feeMap, nBlockSigOpsCost);

    // Fill in header
    pblock->hashPrevBlock  = pindexPrev->GetBlockHash();
    UpdateTime(pblock, chainparams.GetConsensus(), pindexPrev);
    // SEQUENTIA PoS: advance the block time to the start of the proposer's slot
    // so the rank-gating consensus rule (CheckChallenge) is satisfied. The
    // rank-r leader's slot opens r intervals after the parent block.
    if (g_con_pos && pos_proposer != nullptr) {
        const StakeRegistry& registry = StakeRegistry::GetInstance();
        uint256 seed = PosSeedForChild(pindexPrev);
        int64_t slot_open;
        if (g_pos_vrf) {
            // VRF sortition: the slot comes from the proposer's own VRF output
            // over the seed (the proof itself rides in commit_scripts).
            if (pos_vrf_proof == nullptr) {
                throw std::runtime_error(strprintf("%s: VRF sortition requires the proposer's VRF proof", __func__));
            }
            std::optional<uint256> beta = VrfProofToHash(*pos_vrf_proof);
            if (!beta) {
                throw std::runtime_error(strprintf("%s: malformed VRF proof", __func__));
            }
            uint64_t slot = PosExpRaceActive(Params().GetConsensus(), pindexPrev->nHeight + 1)
                                ? PosVrfSlotExp(*beta, registry.GetWeight(*pos_proposer), PosTotalWeight(registry))
                                : PosVrfSlot(*beta, registry.GetWeight(*pos_proposer), PosTotalWeight(registry));
            slot_open = (int64_t)pindexPrev->nTime +
                        PosSlotGateSeconds(chainparams.GetConsensus(), pindexPrev->nHeight + 1, slot);
        } else {
            std::optional<size_t> rank = PosRank(registry, seed, *pos_proposer);
            if (!rank) {
                throw std::runtime_error(strprintf("%s: proposer is not a registered staker for this slot", __func__));
            }
            slot_open = (int64_t)pindexPrev->nTime + (int64_t)(*rank) * g_pos_slot_interval;
        }
        if ((int64_t)pblock->nTime < slot_open) {
            pblock->nTime = (uint32_t)slot_open;
        }
    }
    pblock->nBits          = g_signed_blocks ? 0 : GetNextWorkRequired(pindexPrev, pblock, chainparams.GetConsensus());
    if (g_con_blockheightinheader) {
        pblock->block_height = nHeight;
    }
    // SEQUENTIA: the anchor was chosen before the transactions (see above).
    if (g_con_bitcoin_anchor) {
        pblock->m_anchor_height = m_anchor_height;
        pblock->m_anchor_hash = m_anchor_hash;
    }
    pblock->nNonce         = 0;
    pblocktemplate->vTxSigOpsCost[0] = WITNESS_SCALE_FACTOR * GetLegacySigOpCount(*pblock->vtx[0]);

    if (m_alter_block_for_testing) m_alter_block_for_testing(*pblock);
    BlockValidationState state;
    if (!TestBlockValidity(state, chainparams, m_chainstate, *pblock, pindexPrev, false, false)) {
        // SEQUENTIA: a transaction the selection above should have refused got
        // in. Throwing here costs this producer its slot, and since every
        // producer selects from the same mempool, every producer every slot:
        // one bad transaction stalls the chain until it is found and removed.
        // On a PoS chain, produce a block without transactions instead, which
        // keeps the chain moving and the failure loud. (A PoW miner calling
        // this gets the error, as upstream, and decides for itself.)
        // SEQUENTIA: first without the staker fee drips it added itself.
        if (m_fee_drips_added > 0 && !m_no_fee_drips) {
            LogPrintf("CreateNewBlock: the template with %u staker fee drip(s) failed validation (%s); building it again without them\n",
                      (unsigned)m_fee_drips_added, state.ToString());
            m_no_fee_drips = true;
            std::unique_ptr<CBlockTemplate> again;
            try {
                again = CreateNewBlock(scriptPubKeyIn, min_tx_age, proposed_entry, commit_scripts,
                                       pos_proposer, pos_vrf_proof, pos_vrf_committee);
            } catch (...) {
                m_no_fee_drips = false;
                throw;
            }
            m_no_fee_drips = false;
            return again;
        }
        // SEQUENTIA: then without the early claims it took, whatever the chain:
        // a claim checked outside the mempool never costs the block the
        // mempool's transactions.
        if (m_early_added > 0 && !m_no_early) {
            LogPrintf("CreateNewBlock: the template with %u early claim package(s) failed validation (%s); building it again without them\n",
                      (unsigned)m_early_added, state.ToString());
            m_no_early = true;
            std::unique_ptr<CBlockTemplate> again;
            try {
                again = CreateNewBlock(scriptPubKeyIn, min_tx_age, proposed_entry, commit_scripts,
                                       pos_proposer, pos_vrf_proof, pos_vrf_committee);
            } catch (...) {
                m_no_early = false;
                throw;
            }
            m_no_early = false;
            return again;
        }
        if (g_con_pos && !m_coinbase_only && nBlockTx > 0) {
            LogPrintf("CreateNewBlock: the template with %u transactions failed validation (%s); producing a block without transactions instead\n", nBlockTx, state.ToString());
            m_coinbase_only = true;
            std::unique_ptr<CBlockTemplate> fallback;
            try {
                fallback = CreateNewBlock(scriptPubKeyIn, min_tx_age, proposed_entry, commit_scripts,
                                          pos_proposer, pos_vrf_proof, pos_vrf_committee);
            } catch (...) {
                m_coinbase_only = false;
                throw;
            }
            m_coinbase_only = false;
            return fallback;
        }
        throw std::runtime_error(strprintf("%s: TestBlockValidity failed: %s", __func__, state.ToString()));
    }
    int64_t nTime2 = GetTimeMicros();

    LogPrint(BCLog::BENCH, "CreateNewBlock() packages: %.2fms (%d packages, %d updated descendants), validity: %.2fms (total %.2fms)\n", 0.001 * (nTime1 - nTimeStart), nPackagesSelected, nDescendantsUpdated, 0.001 * (nTime2 - nTime1), 0.001 * (nTime2 - nTimeStart));

    return std::move(pblocktemplate);
}

void BlockAssembler::onlyUnconfirmed(CTxMemPool::setEntries& testSet)
{
    for (CTxMemPool::setEntries::iterator iit = testSet.begin(); iit != testSet.end(); ) {
        // Only test txs not already in the block
        if (inBlock.count(*iit)) {
            testSet.erase(iit++);
        } else {
            iit++;
        }
    }
}

uint64_t BlockAssembler::AdditionalFeeWeight(const CAmountMap& fees) const
{
    const size_t before = std::max<size_t>(1, feeMap.size());
    const size_t after = std::max<size_t>(1, fees.size());
    return (after - before) * (m_fee_output_weight + 8 * WITNESS_SCALE_FACTOR);
}

int64_t BlockAssembler::AdditionalFeeSigOps(const CAmountMap& fees) const
{
    const size_t before = std::max<size_t>(1, feeMap.size());
    const size_t after = std::max<size_t>(1, fees.size());
    return static_cast<int64_t>(after - before) * m_fee_output_sigops;
}

bool TemplateFeesInRange(const CAmountMap& fees)
{
    // Each amount in range first, so the sum below can neither go negative
    // nor overflow before it is compared.
    if (!MoneyRange(fees)) return false;
    CAmount total = 0;
    for (const auto& fee : fees) {
        total += fee.second;
        if (!MoneyRange(total)) return false;
    }
    return true;
}

bool BlockAssembler::TestPackage(uint64_t packageSize, int64_t packageSigOpsCost) const
{
    // TODO: switch to weight-based accounting for packages instead of vsize-based accounting.
    if (nBlockWeight + WITNESS_SCALE_FACTOR * packageSize >= nBlockMaxWeight) {
        return false;
    }
    if (nBlockSigOpsCost + packageSigOpsCost >= MAX_BLOCK_SIGOPS_COST) {
        return false;
    }
    return true;
}

// Perform transaction-level checks before adding to block:
// - transaction finality (locktime)
// - premature witness (in case segwit transactions are added to mempool before
//   segwit activation)
// - premature coinbase spends, under the chain's maturity at this height
bool BlockAssembler::TestPackageTransactions(const CTxMemPool::setEntries& package) const
{
    for (CTxMemPool::txiter it : package) {
        if (!IsFinalTx(it->GetTx(), nHeight, m_lock_time_cutoff)) {
            return false;
        }
        if (!fIncludeWitness && it->GetTx().HasWitness()) {
            return false;
        }
        // SEQUENTIA: a bitcoin-payment proof above this block's anchor, or an
        // anchor floor the block FLOOR_DEPTH below this one has not reached,
        // waits for a later block.
        if (m_btcpay_active) {
            const CTransaction& tx = it->GetTx();
            for (size_t i = 0; i < tx.vin.size() && i < tx.witness.vtxinwit.size(); ++i) {
                if (tx.vin[i].m_is_pegin || tx.witness.vtxinwit[i].m_pegin_witness.stack.empty()) continue;
                BtcPayment::Records records;
                std::string reason;
                if (!BtcPayment::ParseRecords(tx.witness.vtxinwit[i].m_pegin_witness.stack, records, reason)) return false;
                if (records.proof && records.proof->height > m_anchor_height) return false;
                if (records.floor && (m_floor_anchor_height < 0 || *records.floor > m_floor_anchor_height)) return false;
            }
        }
        // SEQUENTIA: a privately submitted supervision record already spends
        // this input in the block.
        for (const CTxIn& in : it->GetTx().vin) {
            if (!in.m_is_pegin && m_submission_spent.count(in.prevout)) return false;
        }
        // SEQUENTIA: escape blocks may not mutate stake, delegation, payout, or
        // pot-claim state (PosValidateArchives: bad-escape-stake, bad-escape-spend).
        // Excluding an ancestor here leaves it out of inBlock, so every mempool
        // descendant carries it in `package` and is excluded as well.
        if (m_escape_only) {
            CCoinsViewMemPool view(&m_chainstate.CoinsTip(), m_mempool);
            if (PosEscapeTxExcluded(it->GetTx(), view)) {
                return false;
            }
        }
        // SEQUENTIA: a coinbase spend must be mature at THIS block's height
        // under the chain's maturity there (CoinbaseMaturityAt). The mempool
        // evicts what a reorg or a maturity boundary makes premature, so this
        // is the second line; the first being wrong otherwise fails every
        // template TestBlockValidity and stops every producer.
        if (m_mempool.SpendsImmatureCoinbase(*it, m_chainstate.CoinsTip(), nHeight)) {
            return false;
        }
        // SEQUENTIA: a spend a freeze has caught, or a record a rotation has
        // stranded, must never reach the template. ConnectTip already evicts
        // these (CTxMemPool::removeStaleSupervision), so this is the second
        // line rather than the first -- but the cost of the first line being
        // wrong is that every producer's template fails validation and the
        // chain stops making blocks, which is worth a cheap re-check that
        // degrades to skipping one transaction instead.
        if (SupervisionActive(nHeight) && !SupervisionRegistry::GetInstance().Empty()) {
            CCoinsViewMemPool view(&m_chainstate.CoinsTip(), m_mempool);
            if (SupervisionInvalidates(it->GetTx(), view, SupervisionRegistry::GetInstance())) {
                return false;
            }
        }
        // SEQUENTIA: likewise a spend the two-step unbonding rule refuses in
        // this block. ConnectTip evicts what the activation height makes
        // invalid and MaybeUpdateMempoolForReorg what a reorg does; this is
        // the second line, judged at the parent's anchor (the template's
        // anchor is chosen after selection and is never lower).
        if (g_con_pos && chainparams.GetConsensus().PosUnbondingActiveAt(nHeight)) {
            CCoinsViewMemPool view_mempool(&m_chainstate.CoinsTip(), m_mempool);
            CCoinsViewCache view(&view_mempool);
            std::string reason;
            if (PosUnbondingFailsNextBlock(it->GetTx(), view, m_chainstate.m_chain.Tip(), chainparams.GetConsensus(), reason,
                                           m_escape_only ? static_cast<int>(m_anchor_height) : -1)) {
                LogPrint(BCLog::MEMPOOL, "CreateNewBlock: skipping %s: %s\n", it->GetTx().GetHash().ToString(), reason);
                return false;
            }
        }
    }
    return true;
}

bool BlockAssembler::TestPackageBlockRules(const std::vector<CTxMemPool::txiter>& sorted, PosRecordState& records) const
{
    records = *m_pos_records;
    // ConnectBlock: the fees of each asset summed over the block must stay in
    // range (CheckTxInputs, bad-block-total-fee-outofrange), and so must the
    // coinbase's claim, fees plus subsidy. Each transaction's own fee is in
    // range, which says nothing about the sum: two large fees in one asset
    // fail every block that carries both.
    CAmountMap fees = feeMap;
    for (CTxMemPool::txiter it : sorted) fees[it->GetFeeAsset()] += it->GetFee();
    CAmountMap reward = fees;
    reward[chainparams.GetConsensus().subsidy_asset] += GetBlockSubsidy(nHeight, chainparams.GetConsensus());
    if (!TemplateFeesInRange(fees) || !TemplateFeesInRange(reward)) {
        LogPrint(BCLog::MEMPOOL, "CreateNewBlock: skipping a package that would put the block's fees out of range\n");
        return false;
    }
    uint64_t package_weight = 0;
    int64_t package_sigops = 0;
    for (const auto it : sorted) {
        package_weight += it->GetTxWeight();
        package_sigops += it->GetSigOpCost();
    }
    if (nBlockWeight + package_weight + AdditionalFeeWeight(fees) >= nBlockMaxWeight) return false;
    if (nBlockSigOpsCost + package_sigops + AdditionalFeeSigOps(fees) >= MAX_BLOCK_SIGOPS_COST) return false;
    if (!g_con_pos) return true;
    CCoinsViewMemPool view(&m_chainstate.CoinsTip(), m_mempool);
    for (CTxMemPool::txiter it : sorted) {
        const CTransaction& tx = it->GetTx();
        std::vector<Coin> spent;
        spent.reserve(tx.vin.size());
        for (const CTxIn& in : tx.vin) {
            Coin coin;
            if (!in.m_is_pegin) view.GetCoin(in.prevout, coin);
            spent.push_back(std::move(coin));
        }
        std::string reason, debug;
        if (!PosCheckTxRecords(tx, spent, nHeight, chainparams.GetConsensus(), records, reason, debug)) {
            LogPrint(BCLog::MEMPOOL, "CreateNewBlock: skipping %s: %s %s\n", tx.GetHash().ToString(), reason, debug);
            return false;
        }
    }
    return true;
}

void BlockAssembler::AddToBlock(CTxMemPool::txiter iter)
{
    pblocktemplate->block.vtx.emplace_back(iter->GetSharedTx());
    pblocktemplate->vTxFees.push_back(iter->GetFee());
    pblocktemplate->vTxSigOpsCost.push_back(iter->GetSigOpCost());
    nBlockWeight += iter->GetTxWeight();
    ++nBlockTx;
    nBlockSigOpsCost += iter->GetSigOpCost();
    CAmountMap fees = feeMap;
    fees[iter->GetFeeAsset()] += iter->GetFee();
    nBlockWeight += AdditionalFeeWeight(fees);
    nBlockSigOpsCost += AdditionalFeeSigOps(fees);
    feeMap = std::move(fees);
    inBlock.insert(iter);
    for (const CTxIn& in : iter->GetTx().vin) {
        if (!in.m_is_pegin) m_block_spent.insert(in.prevout);
    }

    bool fPrintPriority = gArgs.GetBoolArg("-printpriority", DEFAULT_PRINTPRIORITY);
    if (fPrintPriority) {
        LogPrintf("fee rate %s txid %s\n",
                  CFeeRate(iter->GetModifiedFee(), iter->GetTxSize()).ToString(),
                  iter->GetTx().GetHash().ToString());
    }
}

int BlockAssembler::UpdatePackagesForAdded(const CTxMemPool::setEntries& alreadyAdded,
        indexed_modified_transaction_set &mapModifiedTx)
{
    AssertLockHeld(m_mempool.cs);

    int nDescendantsUpdated = 0;
    for (CTxMemPool::txiter it : alreadyAdded) {
        CTxMemPool::setEntries descendants;
        m_mempool.CalculateDescendants(it, descendants);
        // Insert all descendants (not yet in block) into the modified set
        for (CTxMemPool::txiter desc : descendants) {
            if (alreadyAdded.count(desc)) {
                continue;
            }
            ++nDescendantsUpdated;
            modtxiter mit = mapModifiedTx.find(desc);
            if (mit == mapModifiedTx.end()) {
                CTxMemPoolModifiedEntry modEntry(desc);
                modEntry.nSizeWithAncestors -= it->GetTxSize();
                modEntry.discountSizeWithAncestors -= it->GetDiscountTxSize();
                modEntry.nModFeesWithAncestors -= it->GetModifiedFeeWide();
                modEntry.nSigOpCostWithAncestors -= it->GetSigOpCost();
                mapModifiedTx.insert(modEntry);
            } else {
                mapModifiedTx.modify(mit, update_for_parent_inclusion(it));
            }
        }
    }
    return nDescendantsUpdated;
}

// Skip entries in mapTx that are already in a block or are present
// in mapModifiedTx (which implies that the mapTx ancestor state is
// stale due to ancestor inclusion in the block)
// Also skip transactions that we've already failed to add. This can happen if
// we consider a transaction in mapModifiedTx and it fails: we can then
// potentially consider it again while walking mapTx.  It's currently
// guaranteed to fail again, but as a belt-and-suspenders check we put it in
// failedTx and avoid re-evaluation, since the re-evaluation would be using
// cached size/sigops/fee values that are not actually correct.
bool BlockAssembler::SkipMapTxEntry(CTxMemPool::txiter it, indexed_modified_transaction_set& mapModifiedTx, CTxMemPool::setEntries& failedTx)
{
    AssertLockHeld(m_mempool.cs);

    assert(it != m_mempool.mapTx.end());
    return mapModifiedTx.count(it) || inBlock.count(it) || failedTx.count(it);
}

void BlockAssembler::SortForBlock(const CTxMemPool::setEntries& package, std::vector<CTxMemPool::txiter>& sortedEntries)
{
    // Sort package by ancestor count
    // If a transaction A depends on transaction B, then A's ancestor count
    // must be greater than B's.  So this is sufficient to validly order the
    // transactions for block inclusion.
    sortedEntries.clear();
    sortedEntries.insert(sortedEntries.begin(), package.begin(), package.end());
    std::sort(sortedEntries.begin(), sortedEntries.end(), CompareTxIterByAncestorCount());
}

// This transaction selection algorithm orders the mempool based
// on feerate of a transaction including all unconfirmed ancestors.
// Since we don't remove transactions from the mempool as we select them
// for block inclusion, we need an alternate method of updating the feerate
// of a transaction with its not-yet-selected ancestors as we go.
// This is accomplished by walking the in-mempool descendants of selected
// transactions and storing a temporary modified state in mapModifiedTxs.
// Each time through the loop, we compare the best transaction in
// mapModifiedTxs with the next transaction in the mempool to decide what
// transaction package to work on next.
void BlockAssembler::addSupervisionSubmissions()
{
    const auto submissions = SupervisionSubmissionQueue::GetInstance().Entries();
    if (submissions.empty()) return;

    CCoinsViewCache view(&m_chainstate.CoinsTip());
    for (const CTransactionRef& tx : submissions) {
        // Re-validated here, not trusted from submission time: the tip has
        // moved since, and a submission that has become invalid would fail
        // TestBlockValidity and cost this producer its slot -- every slot, for
        // as long as it sat in the queue.
        if (!view.HaveInputs(*tx)) continue;
        if (m_escape_only && PosEscapeTxExcluded(*tx, view)) continue;
        const auto accepted = AcceptToMemoryPool(m_chainstate, tx, GetTime(),
                                                  /*bypass_limits=*/false, /*test_accept=*/true);
        if (accepted.m_result_type != MempoolAcceptResult::ResultType::VALID) continue;
        if (!IsFinalTx(*tx, nHeight, m_lock_time_cutoff)) continue;
        if (!CheckSequenceLocks(m_chainstate.m_chain.Tip(), view, *tx, STANDARD_LOCKTIME_VERIFY_FLAGS)) continue;
        std::string payment_reason;
        if (!BtcPayTxValidForNewBlock(*tx, view, m_chainstate.m_chain.Tip(),
                                    m_anchor_height, m_anchor_hash, payment_reason)) continue;
        TxValidationState state;
        CAmountMap fee_map;
        std::set<std::pair<uint256, COutPoint>> pegins_spent;
        const auto& fedpegscripts = GetValidFedpegScripts(m_chainstate.m_chain.Tip(),
                                                          chainparams.GetConsensus(), true);
        if (!Consensus::CheckTxInputs(*tx, state, view, nHeight, fee_map, pegins_spent,
                                      nullptr, false, true, fedpegscripts)) {
            LogPrintf("Supervision: private submission %s is no longer valid (%s); skipping\n",
                      tx->GetHash().ToString(), state.ToString());
            continue;
        }
        // Check scripts against this block's flags as well as mempool policy.
        if (!CheckTemplateTxScripts(*tx, view, m_chainstate.m_chain.Tip(), chainparams.GetConsensus(), state)) {
            LogPrintf("Supervision: private submission %s fails its scripts (%s); skipping\n",
                      tx->GetHash().ToString(), state.ToString());
            continue;
        }
        if (fee_map.size() != 1 || !TemplateFeesInRange(feeMap + fee_map)) continue;
        CAmountMap reward = feeMap + fee_map;
        reward[chainparams.GetConsensus().subsidy_asset] += GetBlockSubsidy(nHeight, chainparams.GetConsensus());
        if (!TemplateFeesInRange(reward)) continue;
        const CAmount fee_value = g_con_any_asset_fees ?
            ExchangeRateMap::GetInstance().ConvertAmountToValue(fee_map.begin()->second, fee_map.begin()->first).GetValue() :
            fee_map.begin()->second;
        if (fee_value < blockMinFeeRate.GetFee(GetVirtualTransactionSize(*tx))) continue;
        std::vector<Coin> spent;
        for (const CTxIn& in : tx->vin) {
            spent.push_back(in.m_is_pegin ? Coin() : view.AccessCoin(in.prevout));
        }
        PosRecordState records = *m_pos_records;
        std::string reason, debug;
        if (!PosCheckTxRecords(*tx, spent, nHeight, chainparams.GetConsensus(), records, reason, debug)) {
            LogPrintf("Supervision: private submission %s is refused at this height (%s %s); skipping\n",
                      tx->GetHash().ToString(), reason, debug);
            continue;
        }
        const size_t weight = GetTransactionWeight(*tx) + AdditionalFeeWeight(feeMap + fee_map);
        const int64_t sigops = GetTransactionSigOpCost(*tx, view, STANDARD_SCRIPT_VERIFY_FLAGS) + AdditionalFeeSigOps(feeMap + fee_map);
        if (nBlockWeight + weight >= nBlockMaxWeight || nBlockSigOpsCost + sigops >= MAX_BLOCK_SIGOPS_COST) continue;
        *m_pos_records = std::move(records);

        pblocktemplate->block.vtx.emplace_back(tx);
        pblocktemplate->vTxFees.push_back(fee_map.begin()->second);
        pblocktemplate->vTxSigOpsCost.push_back(sigops);
        nBlockSigOpsCost += sigops;
        nBlockWeight += weight;
        ++nBlockTx;
        feeMap += fee_map;
        // Keep the working view in step, so a second submission spending the
        // first one's outputs still validates.
        for (const CTxIn& in : tx->vin) {
            if (!in.m_is_pegin) {
                view.SpendCoin(in.prevout);
                m_submission_spent.insert(in.prevout);
            }
        }
        AddCoins(view, *tx, nHeight);
    }
}

void BlockAssembler::addPackageTxs(int& nPackagesSelected, int& nDescendantsUpdated, std::chrono::seconds min_tx_age)
{
    AssertLockHeld(m_mempool.cs);

    // mapModifiedTx will store sorted packages after they are modified
    // because some of their txs are already in the block
    indexed_modified_transaction_set mapModifiedTx;
    // Keep track of entries that failed inclusion, to avoid duplicate work
    CTxMemPool::setEntries failedTx;

    // Start by adding all descendants of previously added txs to mapModifiedTx
    // and modifying them for their already included ancestors
    UpdatePackagesForAdded(inBlock, mapModifiedTx);

    // ELEMENTS: we use confidential_score instead of ancestor_score
    CTxMemPool::indexed_transaction_set::index<confidential_score>::type::iterator mi = m_mempool.mapTx.get<confidential_score>().begin();
    CTxMemPool::txiter iter;

    // Limit the number of attempts to add transactions to the block when it is
    // close to full; this is just a simple heuristic to finish quickly if the
    // mempool has a lot of entries.
    const int64_t MAX_CONSECUTIVE_FAILURES = 1000;
    constexpr int32_t BLOCK_FULL_ENOUGH_WEIGHT_DELTA = 4000;
    int64_t nConsecutiveFailed = 0;

    while (mi != m_mempool.mapTx.get<confidential_score>().end() || !mapModifiedTx.empty()) {
        // First try to find a new transaction in mapTx to evaluate.
        if (mi != m_mempool.mapTx.get<confidential_score>().end() &&
            SkipMapTxEntry(m_mempool.mapTx.project<0>(mi), mapModifiedTx, failedTx)) {
            ++mi;
            continue;
        }

        // Now that mi is not stale, determine which transaction to evaluate:
        // the next entry from mapTx, or the best from mapModifiedTx?
        bool fUsingModified = false;

        modconftxscoreiter modit = mapModifiedTx.get<confidential_score>().begin();
        if (mi == m_mempool.mapTx.get<confidential_score>().end()) {
            // We're out of entries in mapTx; use the entry from mapModifiedTx
            iter = modit->iter;
            fUsingModified = true;
        } else {
            // Try to compare the mapTx entry to the mapModifiedTx entry
            iter = m_mempool.mapTx.project<0>(mi);
            if (modit != mapModifiedTx.get<confidential_score>().end() &&
                    CompareTxMemPoolEntryByConfidentialFee()(*modit, CTxMemPoolModifiedEntry(iter))) {
                // The best entry in mapModifiedTx has higher score
                // than the one from mapTx.
                // Switch which transaction (package) to consider
                iter = modit->iter;
                fUsingModified = true;
            } else {
                // Either no entry in mapModifiedTx, or it's worse than mapTx.
                // Increment mi for the next loop iteration.
                ++mi;
            }
        }

        // Skip transactions that are under X seconds in mempool
        // min_tx_age value of 0 is considered "inactive", in case of mocktime
        if (min_tx_age > std::chrono::seconds(0) && iter->GetTime() > GetTime<std::chrono::seconds>() - min_tx_age) {
            continue;
        }

        // We skip mapTx entries that are inBlock, and mapModifiedTx shouldn't
        // contain anything that is inBlock.
        assert(!inBlock.count(iter));

        uint64_t packageSize = iter->GetSizeWithAncestors();
        CValue packageFees = iter->GetModFeesWithAncestors();
        int64_t packageSigOpsCost = iter->GetSigOpCostWithAncestors();
        uint64_t discountSize = iter->GetDiscountSizeWithAncestors();
        if (fUsingModified) {
            packageSize = modit->nSizeWithAncestors;
            packageFees = modit->GetModFeesWithAncestors();
            packageSigOpsCost = modit->nSigOpCostWithAncestors;
            discountSize = modit->discountSizeWithAncestors;
        }

        // SEQUENTIA: early claims paying more per vB than this package go first.
        addEarlyAbove(packageFees.GetValue(), packageSize);

        if (packageFees.GetValue() < blockMinFeeRate.GetFee(packageSize)) {
            if (Params().GetAcceptDiscountCT()) {
                if (packageFees.GetValue() < blockMinFeeRate.GetFee(discountSize)) {
                    return;
                }
            } else {
                // Everything else we might consider has a lower fee rate
                return;
            }
        }

        if (!TestPackage(packageSize, packageSigOpsCost)) {
            if (fUsingModified) {
                // Since we always look at the best entry in mapModifiedTx,
                // we must erase failed entries so that we can consider the
                // next best entry on the next loop iteration
                mapModifiedTx.get<confidential_score>().erase(modit);
                failedTx.insert(iter);
            }

            ++nConsecutiveFailed;

            if (nConsecutiveFailed > MAX_CONSECUTIVE_FAILURES && nBlockWeight +
                    BLOCK_FULL_ENOUGH_WEIGHT_DELTA > nBlockMaxWeight) {
                // Give up if we're close to full and haven't succeeded in a while
                break;
            }
            continue;
        }

        CTxMemPool::setEntries ancestors;
        uint64_t nNoLimit = std::numeric_limits<uint64_t>::max();
        std::string dummy;
        m_mempool.CalculateMemPoolAncestors(*iter, ancestors, nNoLimit, nNoLimit, nNoLimit, nNoLimit, dummy, false);

        onlyUnconfirmed(ancestors);
        ancestors.insert(iter);

        // Test if all tx's are Final
        if (!TestPackageTransactions(ancestors)) {
            if (fUsingModified) {
                mapModifiedTx.get<confidential_score>().erase(modit);
                failedTx.insert(iter);
            }
            continue;
        }

        // Package can be added. Sort the entries in a valid order.
        std::vector<CTxMemPool::txiter> sortedEntries;
        SortForBlock(ancestors, sortedEntries);

        // SEQUENTIA: the rules that judge a transaction against the rest of the
        // block, which the mempool cannot check once and for all.
        PosRecordState records;
        if (!TestPackageBlockRules(sortedEntries, records)) {
            if (fUsingModified) {
                mapModifiedTx.get<confidential_score>().erase(modit);
            }
            failedTx.insert(iter);
            continue;
        }
        // SEQUENTIA: a relayed staker fee drip that could release more gives its
        // place to this node's own drip of the same coins, if that one gets in.
        if (sortedEntries.size() == 1 && TryReplaceFeeDrip(iter->GetTx(), iter->GetFee())) {
            if (fUsingModified) {
                mapModifiedTx.get<confidential_score>().erase(modit);
            }
            failedTx.insert(iter);
            continue;
        }
        *m_pos_records = std::move(records);

        // This transaction will make it in; reset the failed counter.
        nConsecutiveFailed = 0;

        for (size_t i = 0; i < sortedEntries.size(); ++i) {
            AddToBlock(sortedEntries[i]);
            // Erase from the modified set, if present
            mapModifiedTx.erase(sortedEntries[i]);
        }

        ++nPackagesSelected;

        // Update transactions that depend on each of these
        nDescendantsUpdated += UpdatePackagesForAdded(ancestors, mapModifiedTx);
    }
}

std::tuple<size_t, CAmount, int64_t> BlockAssembler::EarlyPackage::Best() const
{
    std::tuple<size_t, CAmount, int64_t> best{0, 0, 1};
    CAmount f = 0;
    int64_t v = 0;
    for (size_t i = start; i < txs.size(); ++i) {
        f += fees[i];
        v += sizes[i];
        const auto& [len, bf, bv] = best;
        if (len == 0 || (__int128)f * bv > (__int128)bf * v) best = {i - start + 1, f, v};
    }
    return best;
}

void BlockAssembler::loadEarlyCandidates(const CBlockIndex& parent, const CCoinsView& base_coins)
{
    AssertLockHeld(cs_main);
    if (m_coinbase_only || m_no_early || !m_btcpay_active || !g_con_bitcoin_anchor ||
        &m_mempool != m_chainstate.GetMempool() || m_anchor_hash == parent.m_anchor_hash) {
        return;
    }
    CCoinsView& mutable_base = const_cast<CCoinsView&>(base_coins);
    for (BtcPayEarlyCandidate& c : BtcPayEarlyCandidates(m_anchor_height, m_anchor_hash)) {
        if (c.txs.empty() || std::any_of(c.txs.begin(), c.txs.end(), [](const auto& t) { return !t; })) {
            continue;
        }
        CCoinsViewCache pkg_coins(&mutable_base);
        EarlyPackage e;
        for (const CTransactionRef& tx : c.txs) {
            int64_t vsize = GetVirtualTransactionSize(*tx);
            if (!tx->IsCoinBase()) {
                bool have_inputs = true;
                for (const CTxIn& in : tx->vin) {
                    if (!in.m_is_pegin && !pkg_coins.HaveCoin(in.prevout)) {
                        have_inputs = false;
                        break;
                    }
                }
                if (have_inputs) {
                    const int64_t cost = GetTransactionSigOpCost(*tx, pkg_coins, STANDARD_SCRIPT_VERIFY_FLAGS);
                    vsize = GetVirtualTransactionSize(*tx, cost);
                }
                for (const CTxIn& in : tx->vin) {
                    if (!in.m_is_pegin) pkg_coins.SpendCoin(in.prevout);
                }
                AddCoins(pkg_coins, *tx, nHeight);
            }
            e.sizes.push_back(std::max<int64_t>(1, vsize));
            CAmount value = 0;
            const CAmountMap fees = GetFeeMap(*tx);
            if (!g_con_any_asset_fees) {
                const auto it = fees.find(::policyAsset);
                if (it != fees.end()) value = std::max<CAmount>(0, it->second);
            } else if (fees.size() == 1 && fees.begin()->second > 0) {
                value = std::clamp<CAmount>(ExchangeRateMap::GetInstance().ConvertAmountToValue(
                    fees.begin()->second, fees.begin()->first).GetValue(), 0, MAX_MONEY);
            }
            e.fees.push_back(value);
        }
        e.txs = std::move(c.txs);
        e.best = e.Best();
        m_early.push_back(std::move(e));
    }
}

void BlockAssembler::addEarlyAbove(CAmount fees, uint64_t size)
{
    while (!m_early.empty()) {
        // The early package whose best next transactions pay the most per vB.
        size_t pick = 0;
        for (size_t k = 1; k < m_early.size(); ++k) {
            const auto& [la, fa, va] = m_early[k].best;
            const auto& [lb, fb, vb] = m_early[pick].best;
            if ((__int128)fa * vb > (__int128)fb * va) pick = k;
        }
        EarlyPackage& e = m_early[pick];
        const auto [len, bf, bv] = e.best;
        if (len == 0) {
            m_early.erase(m_early.begin() + pick);
            continue;
        }
        if (size > 0 && !((__int128)bf * (__int128)size > (__int128)fees * (__int128)bv)) return;
        if (bf < blockMinFeeRate.GetFee(bv)) {
            m_early.erase(m_early.begin() + pick);
            continue;
        }
        if (TryEarlyPackage(e, len)) {
            e.start += len;
            if (e.start >= e.txs.size()) {
                m_early.erase(m_early.begin() + pick);
            } else {
                e.best = e.Best();
            }
            continue;
        }
        // The chosen prefix failed: drop the unplaceable tail and recompute
        // e.best so any shorter prefix re-competes on its own true fee rate
        // rather than inheriting a rejected follower's CPFP boost.
        if (len <= 1) {
            m_early.erase(m_early.begin() + pick);
        } else {
            const size_t new_end = e.start + len - 1;
            e.txs.resize(new_end);
            e.fees.resize(new_end);
            e.sizes.resize(new_end);
            e.best = e.Best();
        }
    }
}

bool BlockAssembler::TryEarlyPackage(const EarlyPackage& pkg, size_t len)
{
    AssertLockHeld(cs_main);
    const bool nocheck = gArgs.GetBoolArg("-btcpayearlynocheck", false);
    const Consensus::Params& consensus = chainparams.GetConsensus();
    CBlockIndex* tip = m_chainstate.m_chain.Tip();
    const std::vector<CTransactionRef> txs(pkg.txs.begin() + pkg.start, pkg.txs.begin() + pkg.start + len);
    const uint256 txid = pkg.txs.front()->GetHash();
    const char* what = pkg.start == 0 ? (len == 1 ? "early claim" : "early claim with dependents") : "dependents of early claim";
    const auto skip = [&](const std::string& why) {
        LogPrint(BCLog::MEMPOOL, "CreateNewBlock: %s %s not taken: %s\n", what, txid.ToString(), why);
        return false;
    };
    int64_t vsize = 0;
    for (size_t i = pkg.start; i < pkg.start + len; ++i) vsize += pkg.sizes[i];
    // Measured as TestPackage measures a mempool package.
    if (nBlockWeight + WITNESS_SCALE_FACTOR * (uint64_t)vsize >= nBlockMaxWeight) return skip("no room left in the block");
    if (!m_early_view) m_early_view = std::make_unique<CCoinsViewCache>(&m_chainstate.CoinsTip());
    CCoinsViewCache view(m_early_view.get());
    PosRecordState records = *m_pos_records;
    const auto fedpegscripts = GetValidFedpegScripts(tip, consensus, true);
    std::vector<CAmountMap> fee_maps;
    std::vector<int64_t> sigops;
    CAmountMap package_fees;
    int64_t package_sigops = 0;
    int64_t adjusted_vsize = 0;
    for (const CTransactionRef& tx : txs) {
        if (m_escape_only) {
            TxValidationState tx_state;
            if (tx->IsCoinBase() || !CheckTransaction(*tx, tx_state)) return skip(tx_state.ToString());
        }
        for (const CTxIn& in : tx->vin) {
            if (in.m_is_pegin) return skip("a peg-in input");
            if (!view.HaveCoin(in.prevout)) return skip("a coin it spends is missing or spent");
            if ((!nocheck || m_escape_only) && (m_block_spent.count(in.prevout) || m_submission_spent.count(in.prevout))) {
                return skip("the block already spends " + in.prevout.ToString());
            }
        }
        if (m_escape_only && PosEscapeTxExcluded(*tx, view)) {
            return skip("excluded from escape block");
        }
        CAmountMap fee_map = GetFeeMap(*tx);
        if (!nocheck) {
            TxValidationState state;
            std::set<std::pair<uint256, COutPoint>> pegins_spent;
            fee_map.clear();
            // Checked like the mempool: once on entry; here only what can change. Amounts
            // also hang on the height (supervision); TestBlockValidity checks them again.
            if (!Consensus::CheckTxInputs(*tx, state, view, nHeight, fee_map, pegins_spent, nullptr, false,
                                          /*fScriptChecks=*/false, fedpegscripts)) {
                return skip(state.ToString());
            }
            if (!IsFinalTx(*tx, nHeight, m_lock_time_cutoff)) return skip("non-final");
            if (!CheckSequenceLocks(tip, view, *tx, STANDARD_LOCKTIME_VERIFY_FLAGS)) return skip("non-BIP68-final");
            // Found in the script cache, where the hold stored it; kept there.
            if (!CheckTemplateTxScripts(*tx, view, tip, consensus, state, /*keep_cached=*/true)) return skip(state.ToString());
            std::string reason;
            if (!BtcPayTxValidForNewBlock(*tx, view, tip, m_anchor_height, m_anchor_hash, reason)) return skip(reason);
            if (SupervisionActive(nHeight) && !SupervisionRegistry::GetInstance().Empty() &&
                SupervisionInvalidates(*tx, view, SupervisionRegistry::GetInstance())) {
                return skip("caught by supervision");
            }
            if (g_con_pos && consensus.PosUnbondingActiveAt(nHeight) &&
                PosUnbondingFailsNextBlock(*tx, view, tip, consensus, reason,
                                           m_escape_only ? static_cast<int>(m_anchor_height) : -1)) {
                return skip(reason);
            }
            if (g_con_pos) {
                std::vector<Coin> spent;
                for (const CTxIn& in : tx->vin) spent.push_back(view.AccessCoin(in.prevout));
                std::string debug;
                if (!PosCheckTxRecords(*tx, spent, nHeight, consensus, records, reason, debug)) return skip(reason + " " + debug);
            }
        }
        const int64_t cost = GetTransactionSigOpCost(*tx, view, STANDARD_SCRIPT_VERIFY_FLAGS);
        sigops.push_back(cost);
        package_sigops += cost;
        adjusted_vsize += GetVirtualTransactionSize(*tx, cost);
        package_fees += fee_map;
        fee_maps.push_back(fee_map);
        for (const CTxIn& in : tx->vin) view.SpendCoin(in.prevout);
        AddCoins(view, *tx, nHeight);
    }
    CAmount fee_value = 0;
    for (size_t i = pkg.start; i < pkg.start + len; ++i) fee_value += pkg.fees[i];
    if (fee_value < blockMinFeeRate.GetFee(adjusted_vsize)) {
        return skip("below minimum block fee rate");
    }
    const CAmountMap fees_after = feeMap + package_fees;
    CAmountMap reward = fees_after;
    reward[consensus.subsidy_asset] += GetBlockSubsidy(nHeight, consensus);
    if (!TemplateFeesInRange(fees_after) || !TemplateFeesInRange(reward)) return skip("the block's fees would leave the valid range");
    const int64_t fee_sigops = AdditionalFeeSigOps(fees_after);
    if (nBlockSigOpsCost + package_sigops + fee_sigops >= MAX_BLOCK_SIGOPS_COST) return skip("too many signature operations");
    uint64_t package_weight = 0;
    for (const auto& tx : txs) package_weight += GetTransactionWeight(*tx);
    const uint64_t fee_weight = AdditionalFeeWeight(fees_after);
    if (nBlockWeight + package_weight + fee_weight >= nBlockMaxWeight) return skip("no room for coinbase fee outputs");
    nBlockWeight += fee_weight;
    nBlockSigOpsCost += fee_sigops;
    view.Flush();
    for (size_t i = 0; i < txs.size(); ++i) {
        const CTransactionRef& tx = txs[i];
        CAmount fee = 0;
        for (const auto& [asset, amount] : fee_maps[i]) fee += amount;
        pblocktemplate->block.vtx.emplace_back(tx);
        pblocktemplate->vTxFees.push_back(fee);
        pblocktemplate->vTxSigOpsCost.push_back(sigops[i]);
        nBlockWeight += GetTransactionWeight(*tx);
        ++nBlockTx;
        nBlockSigOpsCost += sigops[i];
        feeMap += fee_maps[i];
        for (const CTxIn& in : tx->vin) {
            m_submission_spent.insert(in.prevout);
            m_block_spent.insert(in.prevout);
        }
    }
    *m_pos_records = std::move(records);
    ++m_early_added;
    LogPrintf("CreateNewBlock: %s %s taken: %u transaction(s) at %.3f per vB, for anchor %u %s\n", what, txid.ToString(),
              (unsigned)len, (double)fee_value / (double)std::max<int64_t>(1, adjusted_vsize), m_anchor_height,
              m_anchor_hash.ToString());
    return true;
}

bool BlockAssembler::FeeDripsWanted() const
{
    AssertLockHeld(cs_main);
    // As for early claims, only for a template built from this node's own
    // mempool: generateblock adds exactly the transactions given.
    return g_fee_drip_tracker && !m_no_fee_drips && fIncludeWitness && &m_mempool == m_chainstate.GetMempool() &&
           FeeDripActiveAfter(m_chainstate.m_chain.Tip(), chainparams);
}

std::vector<FeeDripCandidate> BlockAssembler::FeeDripCandidates(FeeDripTracker& tracker)
{
    AssertLockHeld(cs_main);
    if (!tracker.Sync(m_chainstate)) {
        LogPrintf("CreateNewBlock: cannot read the staker fee-drip coins; adding none\n");
        return {};
    }
    // Every drip is held to the weight of a coinbase output of its own, though
    // another fee in its asset may already have paid for it, so that what is
    // worth including does not depend on what else is in the block.
    const FeeDripPolicy policy{blockMinFeeRate, m_fee_output_weight + 8 * WITNESS_SCALE_FACTOR, m_drip_unpriced};
    return tracker.Candidates(m_chainstate.m_chain.Tip()->GetBlockHash(), m_chainstate.CoinsTip(), nHeight, policy,
        [this](const COutPoint& outpoint) { return m_block_spent.count(outpoint) || m_submission_spent.count(outpoint); });
}

bool BlockAssembler::TryReplaceFeeDrip(const CTransaction& relayed, CAmount fee)
{
    AssertLockHeld(cs_main);
    // Each try runs scripts, so there is a limit; past it they go in as they are.
    if (!m_fee_drips_on || relayed.vin.size() > FEE_DRIP_MAX_INPUTS || m_fee_drip_replacements_tried == FEE_DRIP_MAX_ATTEMPTS) return false;
    const auto tracker = g_fee_drip_tracker;
    if (!tracker) return false;
    // The program wants every input at its own script and in one asset, and its
    // relative lock wants them confirmed.
    std::vector<FeeDripCoin> coins;
    CAsset asset;
    for (const CTxIn& in : relayed.vin) {
        if (in.m_is_pegin) return false;
        const Coin& coin = m_chainstate.CoinsTip().AccessCoin(in.prevout);
        if (coin.IsSpent()) return false;
        const std::optional<CAmount> amount = FeeDripCoinAmount(coin.out, tracker->Script());
        if (!amount) return false;
        if (coins.empty()) asset = coin.out.nAsset.GetAsset();
        if (coin.out.nAsset.GetAsset() != asset) return false;
        coins.push_back({in.prevout, *amount, static_cast<int>(coin.nHeight), coin.IsCoinBase()});
    }
    const std::optional<FeeDripPlan> plan = PlanFeeDrip(coins, nHeight, tracker->Denom());
    if (!plan || plan->Release() <= fee) return false;
    ++m_fee_drip_replacements_tried;
    if (!TryFeeDrip(MakeTransactionRef(BuildFeeDripTx(*plan, asset, tracker->Contract())), asset)) return false;
    LogPrint(BCLog::MEMPOOL, "CreateNewBlock: passed over %s, which releases %d atom(s) of %s where this node's own staker fee drip releases %d\n",
             relayed.GetHash().ToString(), fee, asset.GetHex(), plan->Release());
    // Nothing that contains the relayed one may follow; what the plan left out may.
    for (const FeeDripCoin& coin : plan->coins) m_submission_spent.insert(coin.outpoint);
    return true;
}

void BlockAssembler::addFeeDrips()
{
    AssertLockHeld(cs_main);
    if (!m_fee_drips_on) return;
    const auto tracker = g_fee_drip_tracker;
    if (!tracker) return;
    // Without the coins the selection spent. No more than FEE_DRIP_MAX_ATTEMPTS
    // come back, and only those tried become transactions. Replacements made
    // during the selection do not count here: relaying small drips must not cost
    // the other pots their place.
    size_t added = 0;
    for (const FeeDripCandidate& candidate : FeeDripCandidates(*tracker)) {
        if (added == FEE_DRIP_MAX_POTS_PER_BLOCK) break;
        if (TryFeeDrip(MakeTransactionRef(BuildFeeDripTx(candidate.plan, candidate.asset, tracker->Contract())), candidate.asset)) ++added;
    }
}

bool BlockAssembler::TryFeeDrip(const CTransactionRef& tx, const CAsset& asset)
{
    AssertLockHeld(cs_main);
    const Consensus::Params& consensus = chainparams.GetConsensus();
    CBlockIndex* tip = m_chainstate.m_chain.Tip();
    const auto skip = [&](const std::string& why) {
        LogPrint(BCLog::MEMPOOL, "CreateNewBlock: staker fee drip of %s not added: %s\n", asset.GetHex(), why);
        return false;
    };
    // What it costs the block, before any script runs. It carries one fee
    // output, in `asset`, always the last.
    const CAmount fee = tx->vout.back().nValue.GetAmount();
    CAmountMap fees_after = feeMap;
    fees_after[asset] += fee;
    CAmountMap reward = fees_after;
    reward[consensus.subsidy_asset] += GetBlockSubsidy(nHeight, consensus);
    if (!TemplateFeesInRange(fees_after) || !TemplateFeesInRange(reward)) return skip("the block's fees would leave the valid range");
    const uint64_t weight = GetTransactionWeight(*tx) + AdditionalFeeWeight(fees_after);
    if (nBlockWeight + weight >= nBlockMaxWeight) return skip("no room left in the block");

    TxValidationState state;
    if (!CheckTransaction(*tx, state)) return skip(state.ToString());
    CCoinsViewCache view(&m_chainstate.CoinsTip());
    if (!view.HaveInputs(*tx)) return skip("a coin it spends is missing or spent");
    const int64_t sigops = GetTransactionSigOpCost(*tx, view, STANDARD_SCRIPT_VERIFY_FLAGS);
    const int64_t fee_sigops = AdditionalFeeSigOps(fees_after);
    if (nBlockSigOpsCost + sigops + fee_sigops >= MAX_BLOCK_SIGOPS_COST) return skip("too many signature operations");
    if (!IsFinalTx(*tx, nHeight, m_lock_time_cutoff)) return skip("non-final");
    if (!CheckSequenceLocks(tip, view, *tx, STANDARD_LOCKTIME_VERIFY_FLAGS)) return skip("non-BIP68-final");
    CAmountMap fee_map;
    std::set<std::pair<uint256, COutPoint>> pegins_spent;
    if (!Consensus::CheckTxInputs(*tx, state, view, nHeight, fee_map, pegins_spent, nullptr, false,
                                  /*fScriptChecks=*/true, GetValidFedpegScripts(tip, consensus, true))) {
        return skip(state.ToString());
    }
    if (fee_map != CAmountMap{{asset, fee}}) return skip("unexpected fee");
    if (SupervisionActive(nHeight) && !SupervisionRegistry::GetInstance().Empty() &&
        SupervisionInvalidates(*tx, view, SupervisionRegistry::GetInstance())) {
        return skip("caught by supervision");
    }
    PosRecordState records = *m_pos_records;
    if (g_con_pos) {
        std::vector<Coin> spent;
        for (const CTxIn& in : tx->vin) spent.push_back(view.AccessCoin(in.prevout));
        std::string reason, debug;
        if (!PosCheckTxRecords(*tx, spent, nHeight, consensus, records, reason, debug)) return skip(reason + " " + debug);
    }
    if (!CheckTemplateTxScripts(*tx, view, tip, consensus, state)) return skip(state.ToString());

    *m_pos_records = std::move(records);
    pblocktemplate->block.vtx.push_back(tx);
    pblocktemplate->vTxFees.push_back(fee);
    pblocktemplate->vTxSigOpsCost.push_back(sigops);
    nBlockWeight += weight;
    nBlockSigOpsCost += sigops + fee_sigops;
    ++nBlockTx;
    ++m_fee_drips_added;
    feeMap = std::move(fees_after);
    for (const CTxIn& in : tx->vin) m_block_spent.insert(in.prevout);
    LogPrint(BCLog::MEMPOOL, "CreateNewBlock: staker fee drip %s releases %d atom(s) of %s from %u coin(s)\n",
             tx->GetHash().ToString(), fee, asset.GetHex(), (unsigned)tx->vin.size());
    return true;
}

void IncrementExtraNonce(CBlock* pblock, const CBlockIndex* pindexPrev, unsigned int& nExtraNonce)
{
    // Update nExtraNonce
    static uint256 hashPrevBlock;
    if (hashPrevBlock != pblock->hashPrevBlock) {
        nExtraNonce = 0;
        hashPrevBlock = pblock->hashPrevBlock;
    }
    ++nExtraNonce;
    unsigned int nHeight = pindexPrev->nHeight + 1; // Height first in coinbase required for block.version=2
    CMutableTransaction txCoinbase(*pblock->vtx[0]);
    txCoinbase.vin[0].scriptSig = (CScript() << nHeight << CScriptNum(nExtraNonce));
    assert(txCoinbase.vin[0].scriptSig.size() <= 100);

    pblock->vtx[0] = MakeTransactionRef(std::move(txCoinbase));
    pblock->hashMerkleRoot = BlockMerkleRoot(*pblock);
}

namespace {
bool PosEscapePayoutScriptAllowed(const CScript& script)
{
    const CTxOut probe(::policyAsset, 1, script);
    return !PosMutatesStake(probe) &&
           !ParseSupervisionScript(script) &&
           !ParseSupervisionRecordScript(script);
}

std::optional<int64_t> PosComputeEscapeTime(const CBlockIndex& parent, const Consensus::Params& consensus,
                                            const CPubKey& leader, const std::vector<unsigned char>& vrf_proof,
                                            bool use_live_registry)
{
    // Compute the mandatory consensus floor independently of GetAdjustedTime()
    // so a positive peer clock offset > 5s never suppresses escape production.
    int64_t floor_time = std::max(parent.GetMedianTimePast() + 1, PosEarliestBlockTime(consensus, &parent));
    if (g_con_pos && g_pos_vrf) {
        if (const auto beta = VrfProofToHash(vrf_proof)) {
            uint64_t weight = 0;
            uint64_t total_weight = 0;
            if (use_live_registry) {
                const StakeRegistry& registry = StakeRegistry::GetInstance();
                weight = registry.GetWeight(leader);
                total_weight = PosTotalWeight(registry);
            } else if (const auto c = PosRoundCommitteeOf(parent.GetBlockHash()); c && c->has_leader_weights) {
                weight = c->GetLeaderWeight(leader);
                for (const auto& [pk, w] : c->leader_weights) {
                    if (PosIsEligibleStake(w)) total_weight += w;
                }
            }
            if (weight > 0 && total_weight > 0) {
                const int h = parent.nHeight + 1;
                const uint64_t slot = PosExpRaceActive(consensus, h)
                                          ? PosVrfSlotExp(*beta, weight, total_weight)
                                          : PosVrfSlot(*beta, weight, total_weight);
                floor_time = std::max(floor_time, (int64_t)parent.nTime + PosSlotGateSeconds(consensus, h, slot));
            }
        }
    }
    const int64_t max_stamp = GetTime<std::chrono::seconds>().count() + POS_PARENT_AHEAD_SLACK_SECONDS;
    if (floor_time > max_stamp) return std::nullopt;
    const int64_t preferred = std::min(GetAdjustedTime(), max_stamp);
    return std::max(floor_time, preferred);
}

std::shared_ptr<CBlock> BuildCoinbaseOnlyEscapeTemplate(ChainstateManager& manager, const CBlockIndex& parent,
                                                        const CKey& key, const std::vector<unsigned char>& proof,
                                                        const std::pair<int, uint256>& tip)
    EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    const auto& consensus = Params().GetConsensus();
    const auto escape_time = PosComputeEscapeTime(parent, consensus, key.GetPubKey(), proof,
                                                  &parent == manager.ActiveChain().Tip());
    if (!escape_time) return {};
    auto b = std::make_shared<CBlock>();
    const auto h = parent.nHeight + 1;
    b->nVersion = g_versionbitscache.ComputeBlockVersion(&parent, consensus);
    b->hashPrevBlock = parent.GetBlockHash();
    b->block_height = h;
    b->nTime = static_cast<uint32_t>(*escape_time);
    b->nBits = g_signed_blocks ? 0 : GetNextWorkRequired(&parent, b.get(), consensus);
    b->nNonce = 0;
    b->proof.challenge = BuildPosBlsChallenge(key.GetPubKey());
    b->m_anchor_height = tip.first;
    b->m_anchor_hash = tip.second;
    CMutableTransaction tx;
    tx.vin.resize(1);
    tx.vin[0].prevout.SetNull();
    tx.vin[0].scriptSig = CScript{} << h << OP_0;
    tx.vout.emplace_back(policyAsset, 0, BuildPosVrfCommitment(proof));
    tx.vout.emplace_back(policyAsset, 0, CScript{} << OP_RETURN << PosBytes{'S', 'E', 'Q', 'E', 'S', 'C'});
    PosAddArchives(manager, parent, tx);
    b->vtx.push_back(MakeTransactionRef(std::move(tx)));
    GenerateCoinbaseCommitment(*b, &parent, consensus);
    b->hashMerkleRoot = BlockMerkleRoot(*b);
    BlockValidationState state;
    if (!TestEscapeBlockValidity(manager, *b, parent, state)) {
        LogPrintf("PoS: coinbase-only escape template failed validation (%s)\n", state.ToString());
        return {};
    }
    return b;
}
} // namespace

std::shared_ptr<CBlock> BlockAssembler::CreateEscapeBlock(const CBlockIndex& parent, const CKey& key,
                                                          const std::vector<unsigned char>& vrf_proof,
                                                          const std::pair<int, uint256>& btc_tip)
{
    AssertLockHeld(cs_main);

    const Consensus::Params& consensus = chainparams.GetConsensus();
    CBlockIndex* active_tip = m_chainstate.m_chain.Tip();
    if (!active_tip || !m_chainstate.m_chain.Contains(&parent)) return nullptr;
    const bool on_tip = (active_tip == &parent);

    // Quick bound before disk I/O: never assemble a block whose mandatory
    // consensus timestamp floor exceeds the escape deferral window.
    const int64_t floor_min = std::max(parent.GetMedianTimePast() + 1, PosEarliestBlockTime(consensus, &parent));
    const int64_t max_stamp = GetTime<std::chrono::seconds>().count() + POS_PARENT_AHEAD_SLACK_SECONDS;
    if (floor_min > max_stamp) return nullptr;

    // When replacing a certified-but-unfinalized suffix below the active tip,
    // reconstruct parent's UTXO, stake, and supervision state on scratch copies
    // without mutating live chainstate (and without holding m_mempool.cs during
    // disk reads), then replay valid non-stake transactions from both the
    // dropped suffix blocks and the active mempool.
    std::unique_ptr<CCoinsViewCache> parent_coins;
    StakeRegistry scratch_stake;
    SupervisionRegistry scratch_supervision;
    std::vector<CBlock> dropped_blocks;
    struct ScratchGuard {
        StakeRegistry* prev_stake{StakeRegistry::t_scratch};
        SupervisionRegistry* prev_sup{SupervisionRegistry::t_scratch};
        bool active{false};
        void Install(StakeRegistry& s, SupervisionRegistry& sup)
        {
            StakeRegistry::t_scratch = &s;
            SupervisionRegistry::t_scratch = &sup;
            active = true;
        }
        ~ScratchGuard()
        {
            if (active) {
                StakeRegistry::t_scratch = prev_stake;
                SupervisionRegistry::t_scratch = prev_sup;
            }
        }
    } scratch_guard;
    if (!on_tip) {
        parent_coins = std::make_unique<CCoinsViewCache>(&m_chainstate.CoinsTip());
        if (!PosRewindParentState(m_chainstate, parent, consensus, parent_coins.get(),
                                  scratch_stake, scratch_supervision, &dropped_blocks)) {
            LogPrintf("PoS: cannot rewind parent state for filled escape below tip; falling back to coinbase-only escape\n");
            return nullptr;
        }
        scratch_guard.Install(scratch_stake, scratch_supervision);
    }

    const auto escape_time = PosComputeEscapeTime(parent, consensus, key.GetPubKey(), vrf_proof, /*use_live_registry=*/true);
    if (!escape_time) return nullptr;

    const int h = parent.nHeight + 1;
    const CScript required_script = g_con_pos
                                        ? PosRequiredCoinbaseScript(key.GetPubKey(), h, PosPayoutSeedForChild(&parent))
                                        : (CScript() << OP_TRUE);
    if (!PosEscapePayoutScriptAllowed(required_script)) {
        LogPrintf("PoS: escape payout script is incompatible with escape rules; falling back to coinbase-only escape\n");
        return nullptr;
    }

    m_escape_only = true;
    struct RestoreFlags {
        bool& escape_flag;
        bool& no_early_flag;
        bool prev_no_early;
        ~RestoreFlags()
        {
            escape_flag = false;
            no_early_flag = prev_no_early;
        }
    } restore_flags{m_escape_only, m_no_early, m_no_early};

    const CScript challenge = BuildPosBlsChallenge(key.GetPubKey());
    const CTxOut vrf_out(policyAsset, 0, BuildPosVrfCommitment(vrf_proof));
    const CTxOut esc_out(policyAsset, 0, CScript{} << OP_RETURN << PosBytes{'S', 'E', 'Q', 'E', 'S', 'C'});

    for (bool skip_early : {false, true}) {
        m_no_early = skip_early;
        resetBlock();
        m_fee_output_weight = WITNESS_SCALE_FACTOR *
            ::GetSerializeSize(CTxOut(policyAsset, 1, required_script), PROTOCOL_VERSION) + 2;
        m_fee_output_sigops = WITNESS_SCALE_FACTOR * static_cast<int64_t>(required_script.GetSigOpCount(false));

        pblocktemplate.reset(new CBlockTemplate());
        CBlock* const pblock = &pblocktemplate->block;
        pblock->vtx.emplace_back();
        pblocktemplate->vTxFees.push_back(-1);
        pblocktemplate->vTxSigOpsCost.push_back(-1);

        nHeight = h;
        PrepareSelection(&parent, *pblock, nullptr);
        m_anchor_height = btc_tip.first;
        m_anchor_hash = btc_tip.second;

        if (challenge.size() > consensus.signblockscript.size()) {
            nBlockWeight += (challenge.size() - consensus.signblockscript.size()) * WITNESS_SCALE_FACTOR;
        }
        CMutableTransaction archives;
        PosAddArchives(m_chainstate.m_chainman, parent, archives);
        nBlockWeight += PosArchiveWeight(archives);
        nBlockWeight += (::GetSerializeSize(vrf_out, PROTOCOL_VERSION) +
                         ::GetSerializeSize(esc_out, PROTOCOL_VERSION)) * WITNESS_SCALE_FACTOR;
        nBlockWeight += m_fee_output_weight;
        nBlockSigOpsCost += m_fee_output_sigops;

        if (on_tip) {
            loadEarlyCandidates(parent, m_chainstate.CoinsTip());
            LOCK(m_mempool.cs);
            int nPackagesSelected = 0;
            int nDescendantsUpdated = 0;
            if (SupervisionActive(nHeight)) {
                addSupervisionSubmissions();
            }
            addPackageTxs(nPackagesSelected, nDescendantsUpdated);
            addEarlyAbove(0, 0);
        } else {
            CCoinsViewCache view(parent_coins.get());
            std::set<uint256> seen_txids;
            std::set<std::pair<uint256, COutPoint>> block_pegins_spent;
            const auto fedpegscripts = GetValidFedpegScripts(&parent, consensus, true);

            enum class EscapePkgResult { ADDED, LOW_FEERATE, REJECTED };

            auto try_add_package = [&](const std::vector<CTransactionRef>& txs, bool enforce_min_feerate,
                                       std::optional<std::tuple<CAmount, uint64_t, uint64_t>> mempool_feerate = std::nullopt,
                                       uint256* failed_txid = nullptr) -> EscapePkgResult {
                auto reject = [&](const uint256& offending = uint256{}) {
                    if (failed_txid && !offending.IsNull()) *failed_txid = offending;
                    return EscapePkgResult::REJECTED;
                };
                if (txs.empty()) return reject();
                if (enforce_min_feerate && mempool_feerate) {
                    const auto [pkg_fee_value, pkg_vsize, pkg_discount_vsize] = *mempool_feerate;
                    if (pkg_fee_value < blockMinFeeRate.GetFee(pkg_vsize)) {
                        if (!Params().GetAcceptDiscountCT() || pkg_fee_value < blockMinFeeRate.GetFee(pkg_discount_vsize)) {
                            return EscapePkgResult::LOW_FEERATE;
                        }
                    }
                }

                // Fast non-cryptographic pre-pass: reject structural, missing-input,
                // stake-mutating, and locktime failures, and check exact sigop-adjusted
                // package feerate (aggregating explicit fees by asset first) before any
                // expensive script or confidential-amount verification.
                {
                    CCoinsViewCache pre_view(&view);
                    std::unordered_set<uint256, SaltedTxidHasher> pre_txids;
                    CAmountMap pre_fees;
                    uint64_t pre_weight = 0;
                    int64_t pre_vsize = 0;
                    int64_t pre_discount_vsize = 0;
                    for (const CTransactionRef& tx : txs) {
                        if (!tx || tx->IsCoinBase()) return reject();
                        const uint256 txid = tx->GetHash();
                        TxValidationState pre_state;
                        if (!CheckTransaction(*tx, pre_state)) return reject(txid);
                        if (seen_txids.count(txid) || !pre_txids.insert(txid).second) return reject(txid);
                        if (!fIncludeWitness && tx->HasWitness()) return reject(txid);
                        const uint64_t w = GetTransactionWeight(*tx);
                        pre_weight += w;
                        if (nBlockWeight + pre_weight >= nBlockMaxWeight) return reject();
                        for (const CTxIn& in : tx->vin) {
                            if (in.m_is_pegin) continue;
                            if (!pre_view.HaveCoin(in.prevout)) return reject(txid);
                        }
                        if (PosEscapeTxExcluded(*tx, pre_view)) return reject(txid);
                        if (!IsFinalTx(*tx, nHeight, m_lock_time_cutoff)) return reject(txid);
                        if (enforce_min_feerate && !mempool_feerate && g_con_elementsmode) {
                            const CAmountMap explicit_fees = GetFeeMap(*tx);
                            if (!TemplateFeesInRange(explicit_fees)) return reject(txid);
                            pre_fees += explicit_fees;
                            if (!TemplateFeesInRange(pre_fees)) return reject();
                            const int64_t cost = GetTransactionSigOpCost(*tx, pre_view, STANDARD_SCRIPT_VERIFY_FLAGS);
                            const int64_t tx_vsize = GetVirtualTransactionSize(static_cast<int64_t>(w), cost);
                            pre_vsize += tx_vsize;
                            pre_discount_vsize += Params().GetAcceptDiscountCT()
                                                      ? GetDiscountVirtualTransactionSize(*tx, cost, ::nBytesPerSigOp)
                                                      : tx_vsize;
                        }
                        for (const CTxIn& in : tx->vin) {
                            if (!in.m_is_pegin) pre_view.SpendCoin(in.prevout);
                        }
                        AddCoins(pre_view, *tx, nHeight);
                    }
                    if (enforce_min_feerate && !mempool_feerate && g_con_elementsmode) {
                        __int128 pre_fee_value = 0;
                        for (const auto& [asset, amt] : pre_fees) {
                            if (!g_con_any_asset_fees && asset != ::policyAsset) continue;
                            const CAmount v = g_con_any_asset_fees
                                                  ? ExchangeRateMap::GetInstance().ConvertAmountToValue(amt, asset).GetValue()
                                                  : amt;
                            if (v > 0) pre_fee_value += v;
                        }
                        if (pre_fee_value < blockMinFeeRate.GetFee(pre_vsize)) {
                            if (!Params().GetAcceptDiscountCT() || pre_fee_value < blockMinFeeRate.GetFee(pre_discount_vsize)) {
                                return EscapePkgResult::LOW_FEERATE;
                            }
                        }
                    }
                }

                CCoinsViewCache pkg_view(&view);
                PosRecordState pkg_records = *m_pos_records;
                auto pkg_pegins = block_pegins_spent;
                std::unordered_set<uint256, SaltedTxidHasher> pkg_txids;
                CAmountMap pkg_fees;
                uint64_t pkg_weight = 0;
                int64_t pkg_sigops = 0;
                int64_t pkg_vsize = 0;
                int64_t pkg_discount_vsize = 0;
                std::vector<CAmount> tx_fees;
                std::vector<int64_t> tx_sigops;
                tx_fees.reserve(txs.size());
                tx_sigops.reserve(txs.size());

                for (const CTransactionRef& tx : txs) {
                    if (!tx || tx->IsCoinBase()) return reject();
                    const uint256 txid = tx->GetHash();
                    TxValidationState tx_state;
                    if (!CheckTransaction(*tx, tx_state)) return reject(txid);
                    if (seen_txids.count(txid) || !pkg_txids.insert(txid).second) return reject(txid);
                    if (!fIncludeWitness && tx->HasWitness()) return reject(txid);
                    for (size_t i = 0; i < tx->vin.size(); ++i) {
                        const CTxIn& in = tx->vin[i];
                        if (in.m_is_pegin) {
                            std::string err;
                            bool depth_failed = false;
                            if (tx->witness.vtxinwit.size() <= i ||
                                !IsValidPeginWitness(tx->witness.vtxinwit[i].m_pegin_witness, fedpegscripts, in.prevout, err, true, &depth_failed)) {
                                return reject(txid);
                            }
                            continue;
                        }
                        if (!pkg_view.HaveCoin(in.prevout)) return reject(txid);
                    }
                    if (PosEscapeTxExcluded(*tx, pkg_view)) return reject(txid);
                    if (!IsFinalTx(*tx, nHeight, m_lock_time_cutoff)) return reject(txid);
                    if (!CheckSequenceLocks(const_cast<CBlockIndex*>(&parent), pkg_view, *tx, STANDARD_LOCKTIME_VERIFY_FLAGS)) return reject(txid);

                    CAmountMap tx_fee_map;
                    if (!Consensus::CheckTxInputs(*tx, tx_state, pkg_view, nHeight, tx_fee_map, pkg_pegins,
                                                  nullptr, /*cacheStore=*/true, /*fScriptChecks=*/true, fedpegscripts)) {
                        return reject(txid);
                    }
                    if (!TemplateFeesInRange(tx_fee_map)) return reject(txid);
                    if (!CheckTemplateTxScripts(*tx, pkg_view, &parent, consensus, tx_state, /*keep_cached=*/true)) return reject(txid);
                    if (m_btcpay_active) {
                        std::string reason;
                        if (!BtcPayTxValidForNewBlock(*tx, pkg_view, &parent, m_anchor_height, m_anchor_hash, reason)) return reject(txid);
                    }
                    if (SupervisionActive(nHeight) && !SupervisionRegistry::GetInstance().Empty() &&
                        SupervisionInvalidates(*tx, pkg_view, SupervisionRegistry::GetInstance())) {
                        return reject(txid);
                    }
                    if (g_con_pos && consensus.PosUnbondingActiveAt(nHeight)) {
                        std::string reason;
                        if (PosUnbondingFailsNextBlock(*tx, pkg_view, &parent, consensus, reason,
                                                       static_cast<int>(m_anchor_height))) return reject(txid);
                    }
                    if (g_con_pos) {
                        std::vector<Coin> spent;
                        spent.reserve(tx->vin.size());
                        for (const CTxIn& in : tx->vin) {
                            spent.push_back(in.m_is_pegin ? Coin() : pkg_view.AccessCoin(in.prevout));
                        }
                        std::string reason, debug;
                        if (!PosCheckTxRecords(*tx, spent, nHeight, consensus, pkg_records, reason, debug)) return reject(txid);
                    }

                    const int64_t cost = GetTransactionSigOpCost(*tx, pkg_view, STANDARD_SCRIPT_VERIFY_FLAGS);
                    const uint64_t w = GetTransactionWeight(*tx);
                    const int64_t tx_vsize = GetVirtualTransactionSize(static_cast<int64_t>(w), cost);
                    pkg_sigops += cost;
                    pkg_weight += w;
                    pkg_vsize += tx_vsize;
                    pkg_discount_vsize += Params().GetAcceptDiscountCT()
                                              ? GetDiscountVirtualTransactionSize(*tx, cost, ::nBytesPerSigOp)
                                              : tx_vsize;
                    pkg_fees += tx_fee_map;
                    CAmount fee_sum = 0;
                    for (const auto& [asset, amt] : tx_fee_map) {
                        if (g_con_any_asset_fees || asset == ::policyAsset) fee_sum += amt;
                    }
                    tx_fees.push_back(fee_sum);
                    tx_sigops.push_back(cost);

                    for (const CTxIn& in : tx->vin) {
                        if (!in.m_is_pegin) pkg_view.SpendCoin(in.prevout);
                    }
                    AddCoins(pkg_view, *tx, nHeight);
                }

                if (enforce_min_feerate && !mempool_feerate) {
                    __int128 fee_value = 0;
                    for (const auto& [asset, amt] : pkg_fees) {
                        if (!g_con_any_asset_fees && asset != ::policyAsset) continue;
                        const CAmount v = g_con_any_asset_fees
                                              ? ExchangeRateMap::GetInstance().ConvertAmountToValue(amt, asset).GetValue()
                                              : amt;
                        if (v > 0) fee_value += v;
                    }
                    if (fee_value < blockMinFeeRate.GetFee(pkg_vsize)) {
                        if (!Params().GetAcceptDiscountCT() || fee_value < blockMinFeeRate.GetFee(pkg_discount_vsize)) {
                            return EscapePkgResult::LOW_FEERATE;
                        }
                    }
                }
                const CAmountMap fees_after = feeMap + pkg_fees;
                CAmountMap reward = fees_after;
                reward[consensus.subsidy_asset] += GetBlockSubsidy(nHeight, consensus);
                if (!TemplateFeesInRange(fees_after) || !TemplateFeesInRange(reward)) return EscapePkgResult::REJECTED;
                const int64_t fee_sigops = AdditionalFeeSigOps(fees_after);
                if (nBlockSigOpsCost + pkg_sigops + fee_sigops >= MAX_BLOCK_SIGOPS_COST) return EscapePkgResult::REJECTED;
                const uint64_t fee_weight = AdditionalFeeWeight(fees_after);
                if (nBlockWeight + pkg_weight + fee_weight >= nBlockMaxWeight) return EscapePkgResult::REJECTED;

                pkg_view.Flush();
                *m_pos_records = std::move(pkg_records);
                block_pegins_spent = std::move(pkg_pegins);
                nBlockWeight += pkg_weight + fee_weight;
                nBlockSigOpsCost += pkg_sigops + fee_sigops;
                feeMap = fees_after;
                for (size_t i = 0; i < txs.size(); ++i) {
                    pblock->vtx.push_back(txs[i]);
                    pblocktemplate->vTxFees.push_back(tx_fees[i]);
                    pblocktemplate->vTxSigOpsCost.push_back(tx_sigops[i]);
                    ++nBlockTx;
                    seen_txids.insert(txs[i]->GetHash());
                }
                return EscapePkgResult::ADDED;
            };

            // 1) Privately submitted supervision records go in first (matching
            //    CreateNewBlock's anti-frontrunning priority).
            if (SupervisionActive(nHeight)) {
                for (const CTransactionRef& tx : SupervisionSubmissionQueue::GetInstance().Entries()) {
                    try_add_package({tx}, /*enforce_min_feerate=*/true);
                }
            }

            // 2) Replay valid non-stake transactions from the dropped certified suffix
            //    in original block order so parent outputs exist before dependents,
            //    grouping bounded un-added low-feerate in-suffix ancestors for CPFP
            //    package feerates under this producer's local fee policy.
            constexpr uint64_t BLOCK_FULL_ENOUGH_WEIGHT_DELTA = 4000;
            constexpr int64_t MAX_SUFFIX_CONSECUTIVE_FAILURES = 64;
            constexpr size_t MAX_SUFFIX_PACKAGE_ANCESTORS = DEFAULT_ANCESTOR_LIMIT;
            int64_t suffix_consecutive_failed = 0;
            bool suffix_full = false;
            std::unordered_map<uint256, CTransactionRef, SaltedTxidHasher> pending_suffix;
            std::unordered_set<uint256, SaltedTxidHasher> rejected_suffix;
            auto collect_suffix_pkg = [&](const CTransactionRef& root) -> std::optional<std::vector<CTransactionRef>> {
                std::vector<CTransactionRef> pkg;
                std::unordered_set<uint256, SaltedTxidHasher> visited;
                std::unordered_set<uint256, SaltedTxidHasher> emitted;
                std::vector<std::pair<CTransactionRef, bool>> stack;
                stack.emplace_back(root, false);
                while (!stack.empty()) {
                    auto [cur, post] = std::move(stack.back());
                    stack.pop_back();
                    if (!cur) continue;
                    const uint256 id = cur->GetHash();
                    if (seen_txids.count(id)) continue;
                    if (post) {
                        if (emitted.insert(id).second) pkg.push_back(std::move(cur));
                        continue;
                    }
                    if (!visited.insert(id).second) continue;
                    if (visited.size() > MAX_SUFFIX_PACKAGE_ANCESTORS) return std::nullopt;
                    stack.emplace_back(cur, true);
                    for (auto it = cur->vin.rbegin(); it != cur->vin.rend(); ++it) {
                        if (it->m_is_pegin) continue;
                        if (rejected_suffix.count(it->prevout.hash)) return std::nullopt;
                        auto pit = pending_suffix.find(it->prevout.hash);
                        if (pit != pending_suffix.end() && !visited.count(pit->first)) {
                            stack.emplace_back(pit->second, false);
                        }
                    }
                }
                return pkg;
            };
            for (const CBlock& dropped : dropped_blocks) {
                for (size_t t = 1; t < dropped.vtx.size(); ++t) {
                    const CTransactionRef& tx = dropped.vtx[t];
                    if (!tx || tx->IsCoinBase()) continue;
                    const uint256 txid = tx->GetHash();
                    if (seen_txids.count(txid) || rejected_suffix.count(txid)) continue;
                    bool spends_rejected = false;
                    for (const CTxIn& in : tx->vin) {
                        if (!in.m_is_pegin && rejected_suffix.count(in.prevout.hash)) {
                            spends_rejected = true;
                            break;
                        }
                    }
                    if (spends_rejected) {
                        rejected_suffix.insert(txid);
                        continue;
                    }
                    const auto pkg_opt = collect_suffix_pkg(tx);
                    if (!pkg_opt) {
                        rejected_suffix.insert(txid);
                        ++suffix_consecutive_failed;
                    } else {
                        uint256 failed_txid;
                        const EscapePkgResult res = try_add_package(*pkg_opt, /*enforce_min_feerate=*/true,
                                                                    std::nullopt, &failed_txid);
                        if (res == EscapePkgResult::ADDED) {
                            for (const auto& included : *pkg_opt) pending_suffix.erase(included->GetHash());
                            suffix_consecutive_failed = 0;
                        } else if (res == EscapePkgResult::LOW_FEERATE) {
                            pending_suffix.emplace(txid, tx);
                            ++suffix_consecutive_failed;
                        } else {
                            if (!failed_txid.IsNull()) {
                                pending_suffix.erase(failed_txid);
                                rejected_suffix.insert(failed_txid);
                            }
                            rejected_suffix.insert(txid);
                            ++suffix_consecutive_failed;
                        }
                    }
                    if (suffix_consecutive_failed > MAX_SUFFIX_CONSECUTIVE_FAILURES &&
                        nBlockWeight + BLOCK_FULL_ENOUGH_WEIGHT_DELTA >= nBlockMaxWeight) {
                        suffix_full = true;
                        break;
                    }
                }
                if (suffix_full) break;
            }

            // 2b) Retry any privately submitted supervision records that depended on
            //     a replayed dropped-suffix transaction.
            if (SupervisionActive(nHeight)) {
                for (const CTransactionRef& tx : SupervisionSubmissionQueue::GetInstance().Entries()) {
                    if (tx && !seen_txids.count(tx->GetHash())) {
                        try_add_package({tx}, /*enforce_min_feerate=*/true);
                    }
                }
            }

            // 3) Include valid non-stake transactions from the early claim set and
            //    the active mempool in fee-per-vB order (including mempool spends of
            //    dropped-suffix txs that were replayed above).
            loadEarlyCandidates(parent, view);
            {
            LOCK(m_mempool.cs);
            indexed_modified_transaction_set mapModifiedTx;
            CTxMemPool::setEntries failedTx;
            for (const uint256& txid : seen_txids) {
                auto it = m_mempool.mapTx.find(txid);
                if (it != m_mempool.mapTx.end()) {
                    inBlock.insert(it);
                }
            }
            UpdatePackagesForAdded(inBlock, mapModifiedTx);

            auto add_early_above = [&](CAmount fees, uint64_t size) EXCLUSIVE_LOCKS_REQUIRED(m_mempool.cs) {
                while (!m_early.empty()) {
                    size_t pick = 0;
                    for (size_t k = 1; k < m_early.size(); ++k) {
                        const auto& [la, fa, va] = m_early[k].best;
                        const auto& [lb, fb, vb] = m_early[pick].best;
                        if ((__int128)fa * vb > (__int128)fb * va) pick = k;
                    }
                    EarlyPackage& e = m_early[pick];
                    const auto [len, bf, bv] = e.best;
                    if (len == 0) {
                        m_early.erase(m_early.begin() + pick);
                        continue;
                    }
                    if (size > 0 && !((__int128)bf * (__int128)size > (__int128)fees * (__int128)bv)) return;
                    if (bf < blockMinFeeRate.GetFee(bv)) {
                        m_early.erase(m_early.begin() + pick);
                        continue;
                    }
                    const std::vector<CTransactionRef> slice(e.txs.begin() + e.start, e.txs.begin() + e.start + len);
                    if (try_add_package(slice, /*enforce_min_feerate=*/true) == EscapePkgResult::ADDED) {
                        CTxMemPool::setEntries added_mempool;
                        for (const CTransactionRef& added_tx : slice) {
                            auto mit = m_mempool.mapTx.find(added_tx->GetHash());
                            if (mit != m_mempool.mapTx.end()) {
                                inBlock.insert(mit);
                                mapModifiedTx.erase(mit);
                                added_mempool.insert(mit);
                            }
                        }
                        if (!added_mempool.empty()) {
                            UpdatePackagesForAdded(added_mempool, mapModifiedTx);
                        }
                        e.start += len;
                        ++m_early_added;
                        if (e.start >= e.txs.size()) {
                            m_early.erase(m_early.begin() + pick);
                        } else {
                            e.best = e.Best();
                        }
                        continue;
                    }
                    if (len <= 1) {
                        m_early.erase(m_early.begin() + pick);
                    } else {
                        const size_t new_end = e.start + len - 1;
                        e.txs.resize(new_end);
                        e.fees.resize(new_end);
                        e.sizes.resize(new_end);
                        e.best = e.Best();
                    }
                }
            };

            auto mi = m_mempool.mapTx.get<confidential_score>().begin();
            const int64_t MAX_CONSECUTIVE_FAILURES = 1000;
            int64_t nConsecutiveFailed = 0;

            while (mi != m_mempool.mapTx.get<confidential_score>().end() || !mapModifiedTx.empty()) {
                if (mi != m_mempool.mapTx.get<confidential_score>().end() &&
                    SkipMapTxEntry(m_mempool.mapTx.project<0>(mi), mapModifiedTx, failedTx)) {
                    ++mi;
                    continue;
                }
                bool fUsingModified = false;
                CTxMemPool::txiter iter;
                modconftxscoreiter modit = mapModifiedTx.get<confidential_score>().begin();
                if (mi == m_mempool.mapTx.get<confidential_score>().end()) {
                    iter = modit->iter;
                    fUsingModified = true;
                } else {
                    iter = m_mempool.mapTx.project<0>(mi);
                    if (modit != mapModifiedTx.get<confidential_score>().end() &&
                        CompareTxMemPoolEntryByConfidentialFee()(*modit, CTxMemPoolModifiedEntry(iter))) {
                        iter = modit->iter;
                        fUsingModified = true;
                    } else {
                        ++mi;
                    }
                }

                uint64_t packageSize = iter->GetSizeWithAncestors();
                CValue packageFees = iter->GetModFeesWithAncestors();
                int64_t packageSigOpsCost = iter->GetSigOpCostWithAncestors();
                uint64_t discountSize = iter->GetDiscountSizeWithAncestors();
                if (fUsingModified) {
                    packageSize = modit->nSizeWithAncestors;
                    packageFees = modit->GetModFeesWithAncestors();
                    packageSigOpsCost = modit->nSigOpCostWithAncestors;
                    discountSize = modit->discountSizeWithAncestors;
                }
                add_early_above(packageFees.GetValue(), packageSize);
                if (inBlock.count(iter)) {
                    continue;
                }
                if (auto updated = mapModifiedTx.find(iter); updated != mapModifiedTx.end()) {
                    fUsingModified = true;
                    packageSize = updated->nSizeWithAncestors;
                    packageFees = updated->GetModFeesWithAncestors();
                    packageSigOpsCost = updated->nSigOpCostWithAncestors;
                    discountSize = updated->discountSizeWithAncestors;
                }
                if (packageFees.GetValue() < blockMinFeeRate.GetFee(packageSize)) {
                    if (!Params().GetAcceptDiscountCT() || packageFees.GetValue() < blockMinFeeRate.GetFee(discountSize)) {
                        break;
                    }
                }
                if (!TestPackage(packageSize, packageSigOpsCost)) {
                    if (fUsingModified) {
                        mapModifiedTx.erase(iter);
                        failedTx.insert(iter);
                    }
                    ++nConsecutiveFailed;
                    if (nConsecutiveFailed > MAX_CONSECUTIVE_FAILURES &&
                        nBlockWeight + BLOCK_FULL_ENOUGH_WEIGHT_DELTA > nBlockMaxWeight) {
                        break;
                    }
                    continue;
                }

                CTxMemPool::setEntries ancestors;
                uint64_t nNoLimit = std::numeric_limits<uint64_t>::max();
                std::string dummy;
                m_mempool.CalculateMemPoolAncestors(*iter, ancestors, nNoLimit, nNoLimit, nNoLimit, nNoLimit, dummy, false);
                onlyUnconfirmed(ancestors);
                for (auto ait = ancestors.begin(); ait != ancestors.end();) {
                    if (seen_txids.count((*ait)->GetTx().GetHash())) ait = ancestors.erase(ait);
                    else ++ait;
                }
                if (!seen_txids.count(iter->GetTx().GetHash())) ancestors.insert(iter);
                if (ancestors.empty()) {
                    if (fUsingModified) mapModifiedTx.erase(iter);
                    inBlock.insert(iter);
                    continue;
                }

                std::vector<CTxMemPool::txiter> sortedEntries;
                SortForBlock(ancestors, sortedEntries);
                std::vector<CTransactionRef> pkg_txs;
                pkg_txs.reserve(sortedEntries.size());
                for (CTxMemPool::txiter e : sortedEntries) pkg_txs.push_back(e->GetSharedTx());

                if (try_add_package(pkg_txs, /*enforce_min_feerate=*/true,
                                    std::make_tuple(packageFees.GetValue(), packageSize, discountSize)) != EscapePkgResult::ADDED) {
                    if (fUsingModified) mapModifiedTx.erase(iter);
                    failedTx.insert(iter);
                    continue;
                }
                nConsecutiveFailed = 0;
                for (CTxMemPool::txiter e : sortedEntries) {
                    inBlock.insert(e);
                    mapModifiedTx.erase(e);
                }
                UpdatePackagesForAdded(ancestors, mapModifiedTx);
            }
            add_early_above(0, 0);
            }
        }

        // Build final coinbase after transaction selection is complete:
        // VRF + SEQESC + archives + compliant per-asset fee outputs -> witness commitment -> merkle root.
        CMutableTransaction coinbaseTx;
        coinbaseTx.vin.resize(1);
        coinbaseTx.vin[0].prevout.SetNull();
        coinbaseTx.vin[0].scriptSig = CScript{} << nHeight << OP_0;
        coinbaseTx.vout.push_back(vrf_out);
        coinbaseTx.vout.push_back(esc_out);
        for (auto& output : archives.vout) coinbaseTx.vout.push_back(std::move(output));
        for (const auto& [feeAsset, feeAmount] : feeMap) {
            if (!g_con_any_asset_fees && feeAsset != ::policyAsset) continue;
            if (feeAmount <= 0) continue;
            coinbaseTx.vout.emplace_back(feeAsset, feeAmount, required_script);
        }
        pblock->vtx[0] = MakeTransactionRef(std::move(coinbaseTx));

        pblock->nVersion = g_versionbitscache.ComputeBlockVersion(&parent, consensus);
        pblock->hashPrevBlock = parent.GetBlockHash();
        pblock->block_height = nHeight;
        pblock->nBits = g_signed_blocks ? 0 : GetNextWorkRequired(&parent, pblock, consensus);
        pblock->nNonce = 0;
        pblock->nTime = static_cast<uint32_t>(*escape_time);
        pblock->proof.challenge = challenge;
        pblock->m_anchor_height = btc_tip.first;
        pblock->m_anchor_hash = btc_tip.second;

        GenerateCoinbaseCommitment(*pblock, &parent, consensus);
        pblock->hashMerkleRoot = BlockMerkleRoot(*pblock);

        PosArchives parsed;
        if (!PosReadArchives(*pblock, parsed) || !parsed.escape) {
            LogPrintf("PoS: filled escape template failed archive check; falling back to coinbase-only escape\n");
            return nullptr;
        }

        BlockValidationState state;
        const bool valid = on_tip
                               ? TestBlockValidity(state, chainparams, m_chainstate, *pblock, active_tip,
                                                   /*fCheckPOW=*/false, /*fCheckMerkleRoot=*/true)
                               : TestBlockValidityAtParent(state, chainparams, m_chainstate, *pblock, &parent, *parent_coins,
                                                           /*fCheckPOW=*/false, /*fCheckMerkleRoot=*/true);
        if (!valid) {
            if (!skip_early && m_early_added > 0) {
                LogPrintf("PoS: filled escape template with %u early claim package(s) failed validation (%s); rebuilding without early claims\n",
                          (unsigned)m_early_added, state.ToString());
                continue;
            }
            LogPrintf("PoS: filled escape template with %u transaction(s) failed validation (%s); falling back to coinbase-only escape\n",
                      (unsigned)nBlockTx, state.ToString());
            return nullptr;
        }

        auto result = std::make_shared<CBlock>(std::move(*pblock));
        LogPrintf("PosEscapeTemplate(): block weight: %u txs: %u fees: %s sigops %d\n",
                  GetBlockWeight(*result), nBlockTx, feeMap, nBlockSigOpsCost);
        return result;
    }
    return nullptr;
}
} // namespace node

/** Build an escape block on `parent`, filling it with stake-neutral transactions
 *  (from the mempool on the active tip, or from both the dropped certified suffix
 *  and the mempool against parent's rewound state) and falling back to a
 *  coinbase-only escape on any assembly or validation failure. */
std::shared_ptr<CBlock> PosEscapeTemplate(ChainstateManager& manager, const CBlockIndex& parent, const CKey& key,
                                          const std::pair<int, uint256>& tip, bool allow_txs)
{
    AssertLockHeld(cs_main);
    if (tip.first < 0 || !PosEscapingStallAllowed(parent.m_anchor_height, tip.first)) return {};
    const auto seed = PosSeedForChild(&parent);
    auto proof = VrfProve(key, seed);
    if (!proof) return {};
    if (allow_txs) {
        CChainState& chainstate = manager.ActiveChainstate();
        if (CTxMemPool* mempool = chainstate.GetMempool(); mempool && chainstate.m_chain.Contains(&parent)) {
            node::BlockAssembler assembler(chainstate, *mempool, Params());
            if (auto filled = assembler.CreateEscapeBlock(parent, key, *proof, tip)) {
                return filled;
            }
        }
    }
    return node::BuildCoinbaseOnlyEscapeTemplate(manager, parent, key, *proof, tip);
}
