// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pos_producer.h>

#include <anchor.h>
#include <block_proof.h>
#include <bls.h>
#include <chainparams.h>
#include <crypto/sha256.h>
#include <hash.h>
#include <logging.h>
#include <consensus/merkle.h>
#include <deploymentstatus.h>
#include <musig.h>
#include <net.h>
#include <netmessagemaker.h>
#include <node/miner.h>
#include <pos.h>
#include <pos_cert_service.h>
#include <pos_finality_net.h>
#include <pos_round_engine.h>
#include <pos_round_nominate.h>
#include <pos_round_voter.h>
#include <pos_signing_record.h>
#include <primitives/block.h>
#include <protocol.h>
#include <random.h>
#include <script/generic.hpp>
#include <script/sign.h>
#include <timedata.h>
#include <txmempool.h>
#include <util/thread.h>
#include <util/time.h>
#include <util/strencodings.h>
#include <util/system.h>
#include <validation.h>
#include <vrf.h>

#include <atomic>

#include <algorithm>
#include <functional>
#include <limits>
#include <chrono>
#include <map>
#include <memory>

using node::BlockAssembler;
using node::CBlockTemplate;
using node::IncrementExtraNonce;

//! Derive a staker's BLS secret seed deterministically from its secp256k1
//! staking key (domain-separated by a tag), so a staker needs no separate BLS
//! key to manage. Declared in pos.h (global) so the config layer and the
//! getblsregistration RPC can derive a staker's committee registration; the
//! registered BLS public key MUST equal BlsDerivePubKey of this seed.
std::vector<unsigned char> PosBlsSeedFromKey(const CKey& key)
{
    static const std::string tag = "sequentia/pos-bls/v1";
    unsigned char out[32];
    CSHA256().Write(reinterpret_cast<const unsigned char*>(tag.data()), tag.size())
             .Write(key.begin(), key.size())
             .Finalize(out);
    return std::vector<unsigned char>(out, out + 32);
}

namespace {
//! Build the signer bitfield for a bitfield BLS certificate (impl spec Option A
//! phase 2): bit i is set iff the i-th member of the ordered public committee
//! is in `signers`. Producer and validator derive the committee identically, so
//! the certificate needs no member keys — the validator reads them from the
//! registry by committee position.
std::vector<unsigned char> BuildSignerBitfield(const std::vector<CPubKey>& committee,
                                               const std::set<CPubKey>& signers)
{
    std::vector<unsigned char> bf;
    for (size_t i = 0; i < committee.size(); ++i) {
        if (signers.count(committee[i])) PosBitfieldSet(bf, i);
    }
    return bf;
}

//! The seats `members` hold together in the public committee of the block at
//! `height` built on the slot `seed`: one per member below the hardening
//! height, their stake-apportioned seats from it (PosPublicCommitteeSeats).
int PublicSeatsOf(const StakeRegistry& reg, const uint256& seed, int height, const std::set<CPubKey>& members)
{
    const PosCommitteeSeats committee = PosPublicCommitteeSeats(reg, seed, height);
    int seats = 0;
    for (size_t i = 0; i < committee.members.size(); ++i) {
        if (members.count(committee.members[i])) seats += committee.seats[i];
    }
    return seats;
}

//! The bitfield certificate solution signed by `signers` for the block at
//! `height`: the bitfield over the ordered public committee and, from the
//! hardening height, the seats the signers hold (validated at connect).
CScript BuildPublicCertificate(const std::vector<unsigned char>& leader_sig, const std::vector<unsigned char>& agg_sig,
                               const StakeRegistry& reg, const uint256& seed, int height,
                               const std::set<CPubKey>& signers)
{
    const PosCommitteeSeats committee = PosPublicCommitteeSeats(reg, seed, height);
    int seats = 0;
    for (size_t i = 0; i < committee.members.size(); ++i) {
        if (signers.count(committee.members[i])) seats += committee.seats[i];
    }
    return BuildPosBlsBitfieldSolution(leader_sig, agg_sig, BuildSignerBitfield(committee.members, signers),
                                       PosSeatsActiveAt(height) ? seats : -1);
}

} // namespace

int PosRecertifyBlock(ChainstateManager& chainman, CBlock& block, const CKey& leader_key,
                      const std::vector<CKey>& member_keys, std::string& error)
{
    if (!g_pos_bls || !g_pos_public_committee || g_pos_committee_size <= 1) {
        error = "Only the public BLS committee carries a bitfield certificate";
        return -1;
    }
    std::optional<PosChallengeParts> parts = ParsePosBlockChallenge(block.proof.challenge);
    if (!parts || !parts->is_bls) {
        error = "Not a BLS committee block";
        return -1;
    }
    if (!leader_key.IsValid() || leader_key.GetPubKey() != parts->leader) {
        error = "The leader key does not match the block's leader";
        return -1;
    }
    const CBlockIndex* tip;
    {
        LOCK(cs_main);
        tip = chainman.ActiveChain().Tip();
    }
    // The committee and its seats come from the registry, which mirrors the
    // active tip: the block must be its child.
    if (!tip || block.hashPrevBlock != tip->GetBlockHash()) {
        error = "The block's parent must be the active tip";
        return -1;
    }
    const int height = tip->nHeight + 1;
    const uint256 seed = PosSeedForChild(tip);
    const StakeRegistry& reg = StakeRegistry::GetInstance();
    const std::set<CPubKey> committee = PosPublicCommitteeSetAt(reg, seed, height);
    const uint256 hash = block.GetHash();
    // The signing gate (pos_signing_record.h): checked before any key signs.
    PosSigningGate gate(PosSigningEntryFor(PosSignKind::RECERTIFY, block, height, {leader_key.GetPubKey()}), PosSigningSteadyMs());
    if (!gate.Allowed()) {
        error = gate.Check().why;
        return -1;
    }
    std::set<CPubKey> signers;
    std::vector<std::vector<unsigned char>> shares;
    for (const CKey& key : member_keys) {
        if (!key.IsValid()) {
            error = "Invalid member key";
            return -1;
        }
        if (!committee.count(key.GetPubKey()) || !signers.insert(key.GetPubKey()).second) continue;
        auto share = BlsSign(PosBlsSeedFromKey(key), Span<const unsigned char>(hash.begin(), 32));
        if (!share) {
            error = "Failed to produce a BLS share";
            return -1;
        }
        shares.push_back(std::move(*share));
    }
    if (shares.empty()) {
        error = "None of the keys is a committee member for this block";
        return -1;
    }
    auto agg = BlsAggregate(shares);
    std::vector<unsigned char> leader_sig;
    if (!agg || !leader_key.Sign(hash, leader_sig)) {
        error = "Failed to sign the certificate";
        return -1;
    }
    block.proof.solution = BuildPublicCertificate(leader_sig, *agg, reg, seed, height, signers);
    gate.Entry().signers.insert(gate.Entry().signers.end(), signers.begin(), signers.end());
    const PosSignRecordResult rec = gate.Record();
    if (rec != PosSignRecordResult::OK) {
        error = rec == PosSignRecordResult::RETRYABLE_CONFLICT
                    ? "Concurrent certificate or chain-state change while signing; retry"
                    : POS_SIGNING_RECORD_WRITE_ERROR;
        return -1;
    }
    return PublicSeatsOf(reg, seed, height, signers);
}

namespace {

//! A block this node could not assemble is a missed slot, and when it keeps
//! failing the chain can stop; the reason must reach the default log. Once per
//! height and reason, since a producer retries every poll.
static void LogAssemblyFailure(const char* who, int height, const std::string& what)
{
    static Mutex s_mutex;
    static int s_height GUARDED_BY(s_mutex){-1};
    static std::string s_what GUARDED_BY(s_mutex);
    LOCK(s_mutex);
    if (height == s_height && what == s_what) {
        LogPrint(BCLog::VALIDATION, "%s: no block at height %d, block assembly failed: %s\n", who, height, what);
        return;
    }
    s_height = height;
    s_what = what;
    LogPrintf("%s: no block at height %d, block assembly failed: %s\n", who, height, what);
}

//! Build the leader's unsigned BLS committee block extending the active tip:
//! the OP_2 <leader> challenge, the leader's VRF commitment in the coinbase, an
//! empty solution (the certificate is assembled once members sign). Returns the
//! block and its height, or nullptr.
std::shared_ptr<CBlock> BuildUnsignedBlsBlock(ChainstateManager& chainman, CTxMemPool& mempool,
                                              const CChainParams& chainparams, const CKey& leader_key,
                                              int& out_height)
{
    const CPubKey pubkey = leader_key.GetPubKey();
    CBlockIndex* tip;
    {
        LOCK(cs_main);
        tip = chainman.ActiveChain().Tip();
    }
    if (!tip) return nullptr;
    const uint256 seed = PosSeedForChild(tip);
    auto proof = VrfProve(leader_key, Span<const unsigned char>(seed.begin(), 32));
    if (!proof) return nullptr;
    std::vector<CScript> vrf_commitments;
    vrf_commitments.push_back(BuildPosVrfCommitment(*proof));
    CScript feeDest = chainparams.GetConsensus().mandatory_coinbase_destination;
    // SEQUENTIA PoS: pay the block's fees to the elected leader's own key (the
    // producer is paid only in fees; there is no subsidy). Consensus binds this
    // from pos_coinbase_leader_height onward, so a leader that pays elsewhere is
    // rejected. Fall back to the legacy anyone-can-spend only for non-PoS chains.
    // The payee is the leader unless it has committed a payout policy (DIRECT
    // redirect, or a LOTTERY draw among its delegators). ConnectBlock enforces
    // exactly this function, so a producer that pays elsewhere is rejected.
    if (feeDest == CScript()) feeDest = g_con_pos ? PosRequiredCoinbaseScript(pubkey, tip->nHeight + 1, PosPayoutSeedForChild(tip)) : (CScript() << OP_TRUE);
    std::unique_ptr<CBlockTemplate> tmpl;
    try {
        tmpl = BlockAssembler(chainman.ActiveChainstate(), mempool, chainparams)
            .CreateNewBlock(feeDest, std::chrono::seconds(0), nullptr, &vrf_commitments, &pubkey, &*proof, nullptr);
    } catch (const std::exception& e) {
        // CreateNewBlock throws if its final TestBlockValidity fails — e.g. the tip
        // advanced between computing our VRF proof (against the old parent) and
        // assembly, so the proof no longer matches. That is a transient race, not a
        // fault: skip this slot and the next poll re-proposes on the current tip.
        // A staker must never abort the daemon over one unbuildable slot.
        LogAssemblyFailure("PoS gossip: skipping proposal", tip->nHeight + 1, e.what());
        return nullptr;
    }
    if (!tmpl) return nullptr;
    auto block = std::make_shared<CBlock>(tmpl->block);
    // The proposal's timestamp is the origin of the committee's round schedule
    // (DriveRound), so it must be the second the proposal is actually made.
    // GetAdjustedTime() rests on time(), which on Linux reads a coarse clock that
    // still shows the previous second for a few milliseconds after it ends —
    // exactly when Step wakes a producer, on the whole second its slot opens.
    // Stamped a second early, the proposal opens every node's collection window
    // up to a second before it exists, and arrives with the window shut. Raise
    // the stamp to the precise clock; raising it is always valid (the slot gate
    // and the spacing floor are lower bounds, and it moves by one second at most).
    block->nTime = std::max<int64_t>(block->nTime, GetTime<std::chrono::seconds>().count() + GetTimeOffset());
    {
        LOCK(cs_main);
        unsigned int extra_nonce = 0;
        IncrementExtraNonce(block.get(), chainman.ActiveChain().Tip(), extra_nonce);
    }
    out_height = tip->nHeight + 1;
    return block;
}
} // namespace

//! The running producer, for net_processing to deliver gossip to. A reference,
//! not a raw pointer: a message handler that took it before the producer was
//! stopped keeps it alive until its call returns, instead of using a producer
//! that shutdown has already destroyed.
static Mutex g_active_producer_mutex;
static std::shared_ptr<PosProducer> g_active_producer GUARDED_BY(g_active_producer_mutex);
std::shared_ptr<PosProducer> GetActivePosProducer()
{
    LOCK(g_active_producer_mutex);
    return g_active_producer;
}

void SetActivePosProducerForTesting(std::shared_ptr<PosProducer> producer)
{
    LOCK(g_active_producer_mutex);
    g_active_producer = std::move(producer);
}

PosCompactProposal MakePosCompactProposal(const CBlock& block)
{
    PosCompactProposal c;
    c.header = block; // slice CBlock -> CBlockHeader (header incl. the proof)
    if (!block.vtx.empty()) c.coinbase = block.vtx[0];
    for (size_t i = 1; i < block.vtx.size(); ++i) c.txids.push_back(block.vtx[i]->GetHash());
    return c;
}

std::shared_ptr<CBlock> ReconstructPosProposal(const PosCompactProposal& compact, CTxMemPool& mempool, bool segwit_active)
{
    if (!compact.coinbase) return nullptr;
    auto block = std::make_shared<CBlock>();
    *static_cast<CBlockHeader*>(block.get()) = compact.header;
    block->vtx.push_back(compact.coinbase);
    {
        LOCK(mempool.cs);
        for (const uint256& txid : compact.txids) {
            CTransactionRef tx = mempool.get(txid);
            // SEQUENTIA: or a claim held in the early set, with the transactions
            // following it (doc/sequentia/bitcoin-payment-proof.md 6.4): the block
            // that records its target carries it. The lookup is by txid, so it may
            // return this node's own variant; the witness check below catches that.
            if (!tx) tx = BtcPayEarlyGet(txid, nullptr, nullptr, /*unchecked_too=*/true);
            if (!tx) return nullptr; // a referenced transaction is not in our mempool
            block->vtx.push_back(std::move(tx));
        }
    }
    // The header's merkle root verifies the reconstruction: if it matches, the
    // looked-up transactions are exactly the ones the proposer committed to.
    // SEQUENTIA: but only their txids. A transaction with the same txid and
    // another witness (any witness item a script leaves unconstrained can be
    // changed by anyone who relays it) passes that root, and a block rebuilt
    // with it fails `bad-witness-merkle-match`, which would make this member
    // exclude an honest leader. So the whole body is checked against the header
    // (PosProposalBodyFault), and on a mismatch the caller fetches the full
    // proposal instead.
    if (PosProposalBodyFault(*block, segwit_active)) return nullptr;
    return block;
}

static CScript PosLargestCertificatePlaceholder(const Consensus::Params& params)
{
    // One push, as large as a solution of at most max_block_signature_size
    // bytes can hold (the push's own opcode and length count).
    size_t n = params.max_block_signature_size;
    CScript placeholder;
    while (true) {
        placeholder = CScript() << std::vector<unsigned char>(n, 0);
        if (placeholder.size() <= params.max_block_signature_size || n == 0) break;
        --n;
    }
    return placeholder;
}

std::optional<std::string> PosProposalBodyFault(const CBlock& block, bool segwit_active)
{
    if (block.vtx.empty() || !block.vtx[0]->IsCoinBase()) return std::string{"bad-cb-missing"};
    // The transactions' non-witness data: bound by the header's merkle root.
    bool mutated = false;
    if (BlockMerkleRoot(block, &mutated) != block.hashMerkleRoot) return std::string{"bad-txnmrklroot"};
    if (mutated) return std::string{"bad-txns-duplicate"};
    // The coinbase input's witness is outside both trees, so the rules leave it
    // nothing a relay could add (ContextualCheckBlock's bad-cb-witness).
    for (const auto& inwit : block.vtx[0]->witness.vtxinwit) {
        if (!inwit.vchIssuanceAmountRangeproof.empty() || !inwit.vchInflationKeysRangeproof.empty() ||
            !inwit.m_pegin_witness.IsNull()) {
            return std::string{"bad-cb-witness"};
        }
    }
    // Every other witness: bound by the coinbase's witness commitment.
    if (!PosProposalWitnessesMatch(block, segwit_active)) return std::string{"bad-witness-merkle-match"};
    return std::nullopt;
}

bool PosProposalWitnessesMatch(const CBlock& block, bool segwit_active)
{
    if (block.vtx.empty()) return false;
    // Before segwit is active a block may carry a commitment without its nonce,
    // and no witness at all: ContextualCheckBlock checks only the latter then.
    const int commitpos = segwit_active ? GetWitnessCommitmentIndex(block) : NO_WITNESS_COMMITMENT;
    if (commitpos == NO_WITNESS_COMMITMENT) {
        // A block without a commitment carries no witness at all.
        for (const CTransactionRef& tx : block.vtx) {
            if (tx->HasWitness()) return false;
        }
        return true;
    }
    const CTransaction& coinbase = *block.vtx[0];
    if (coinbase.witness.vtxinwit.empty() || coinbase.witness.vtxinwit[0].scriptWitness.stack.size() != 1 ||
        coinbase.witness.vtxinwit[0].scriptWitness.stack[0].size() != 32) {
        return false;
    }
    uint256 root = BlockWitnessMerkleRoot(block);
    CHash256().Write(root).Write(coinbase.witness.vtxinwit[0].scriptWitness.stack[0]).Finalize(root);
    return memcmp(root.begin(), &coinbase.vout[commitpos].scriptPubKey[6], 32) == 0;
}

bool ProducePosBlock(ChainstateManager& chainman, CTxMemPool& mempool,
                     const CChainParams& chainparams, const CKey& leader_key,
                     const std::vector<CKey>& committee_keys,
                     PosProduceResult& result, std::string& error,
                     PosProduceError& err_kind)
{
    err_kind = PosProduceError::NONE;
    if (!leader_key.IsValid()) {
        error = "Invalid leader key";
        err_kind = PosProduceError::INVALID_KEY;
        return false;
    }
    const CPubKey pubkey = leader_key.GetPubKey();

    CBlockIndex* tip;
    {
        LOCK(cs_main);
        tip = chainman.ActiveChain().Tip();
    }
    if (!tip) {
        error = "No active chain tip";
        err_kind = PosProduceError::INTERNAL;
        return false;
    }

    const uint256 seed = PosSeedForChild(tip);
    std::optional<size_t> rank = PosRank(StakeRegistry::GetInstance(), seed, pubkey);
    if (!rank) {
        error = "This key is not a registered staker for the current slot";
        err_kind = PosProduceError::NOT_STAKER;
        return false;
    }

    CScript feeDestinationScript = chainparams.GetConsensus().mandatory_coinbase_destination;
    // SEQUENTIA PoS: fees are paid to the elected leader's own key (see
    // PosLeaderFeeScript); consensus enforces it from pos_coinbase_leader_height.
    if (feeDestinationScript == CScript()) feeDestinationScript = g_con_pos ? PosRequiredCoinbaseScript(pubkey, tip->nHeight + 1, PosPayoutSeedForChild(tip)) : (CScript() << OP_TRUE);

    // VRF sortition mode: compute this staker's sortition proof over the slot
    // seed and commit it in the coinbase. With committee certification, also
    // compute each provided committee key's eligibility proof; only
    // sortition-selected members may countersign (mirrors generateposblock).
    std::vector<unsigned char> vrf_proof;
    std::vector<CScript> vrf_commitments;
    std::vector<CPubKey> vrf_committee;
    std::map<CPubKey, CKey> candidates; // committee key candidates (leader + provided)
    std::vector<PosBlsMember> bls_members;                    // BLS committee (for the solution)
    std::vector<std::vector<unsigned char>> bls_member_seeds; // their BLS signing seeds (parallel)
    uint64_t vrf_slot = 0;
    uint256 vrf_output;
    if (g_pos_vrf) {
        auto proof = VrfProve(leader_key, Span<const unsigned char>(seed.begin(), 32));
        if (!proof) {
            error = "Failed to compute VRF sortition proof";
            err_kind = PosProduceError::MISC;
            return false;
        }
        vrf_proof = *proof;
        if (!VrfVerify(pubkey, Span<const unsigned char>(seed.begin(), 32), vrf_proof, vrf_output)) {
            error = "Produced VRF proof did not verify";
            err_kind = PosProduceError::INTERNAL;
            return false;
        }
        const StakeRegistry& registry = StakeRegistry::GetInstance();
        const uint64_t total_weight = PosTotalWeight(registry);
        vrf_slot = PosExpRaceActive(chainparams.GetConsensus(), tip->nHeight + 1)
                       ? PosVrfSlotExp(vrf_output, registry.GetWeight(pubkey), total_weight)
                       : PosVrfSlot(vrf_output, registry.GetWeight(pubkey), total_weight);
        vrf_commitments.push_back(BuildPosVrfCommitment(vrf_proof));

        if (g_pos_committee_size > 1) {
            candidates.emplace(pubkey, leader_key);
            const int member_cap = g_pos_public_committee ? PosMaxCommitteeMembers() :
                (g_pos_agg_committee || g_pos_bls) ? MAX_POS_AGG_COMMITTEE_SIZE : MAX_POS_COMMITTEE_SIZE;
            const int key_cap = g_pos_public_committee
                ? std::max(member_cap, MAX_POS_PUBLIC_COMMITTEE_SIZE)
                : MAX_POS_AGG_COMMITTEE_SIZE;
            if ((int)committee_keys.size() > key_cap) {
                error = strprintf("At most %d committee keys may be supplied", key_cap);
                err_kind = PosProduceError::BAD_PARAM;
                return false;
            }
            for (const CKey& ckey : committee_keys) {
                if (!ckey.IsValid()) {
                    error = "Invalid committee private key";
                    err_kind = PosProduceError::INVALID_KEY;
                    return false;
                }
                candidates.emplace(ckey.GetPubKey(), ckey);
            }
            // Under the public fixed-size committee, membership is the
            // deterministic schedule prefix; the VRF proof is still produced
            // (the certificate format carries it) but no longer decides
            // membership and is not verified by validators in this mode.
            std::set<CPubKey> public_committee;
            if (g_pos_public_committee) public_committee = PosPublicCommitteeSetAt(registry, seed, tip->nHeight + 1);
            int eligible = 0;
            for (const auto& [member_pub, member_key] : candidates) {
                if ((int)vrf_committee.size() >= member_cap) break;
                if (!PosIsEligibleStake(registry.GetWeight(member_pub))) continue;
                if (g_pos_public_committee && !public_committee.count(member_pub)) continue;
                auto member_proof = VrfProve(member_key, Span<const unsigned char>(seed.begin(), 32));
                if (!member_proof) continue;
                uint256 member_beta;
                if (!VrfVerify(member_pub, Span<const unsigned char>(seed.begin(), 32), *member_proof, member_beta)) continue;
                if (!g_pos_public_committee && !PosVrfIsCommitteeMember(member_beta, registry.GetWeight(member_pub), total_weight)) continue;
                vrf_committee.push_back(member_pub);
                if (g_pos_bls) {
                    // Each member derives its BLS key from its staking key; the
                    // member (key, VRF proof, BLS key, proof-of-possession) goes
                    // into the certificate carried in the proof solution, not the
                    // coinbase — so the signed block hash is member-independent.
                    std::vector<unsigned char> bls_seed = PosBlsSeedFromKey(member_key);
                    auto bls_pub = BlsDerivePubKey(bls_seed);
                    auto bls_pop = BlsProvePossession(bls_seed);
                    if (!bls_pub || !bls_pop) {
                        error = "Failed to derive committee member BLS key";
                        err_kind = PosProduceError::INTERNAL;
                        return false;
                    }
                    PosBlsMember m;
                    m.pubkey = member_pub;
                    m.proof = *member_proof;
                    m.bls_pubkey = *bls_pub;
                    m.bls_pop = *bls_pop;
                    bls_members.push_back(std::move(m));
                    bls_member_seeds.push_back(std::move(bls_seed));
                } else {
                    vrf_commitments.push_back(BuildPosVrfMemberCommitment(member_pub, *member_proof));
                }
                eligible++;
            }
            const int quorum = PosSlotQuorumAt(registry, tip->nHeight + 1);
            // Under the public committee the quorum is in seats (one per member
            // below the hardening height).
            if (g_pos_public_committee) {
                eligible = PublicSeatsOf(registry, seed, tip->nHeight + 1,
                                         std::set<CPubKey>(vrf_committee.begin(), vrf_committee.end()));
            }
            if (eligible < quorum) {
                // Aggregate committees (MuSig2 or BLS) may certify below quorum
                // under the escaping-stall rule; script multisig always needs
                // the quorum.
                if (!g_pos_agg_committee && !g_pos_bls) {
                    error = strprintf("Only %d of the provided keys are sortition-selected committee members for this slot; quorum is %d of an expected committee of %d", eligible, quorum, g_pos_committee_size);
                    err_kind = PosProduceError::MISC;
                    return false;
                }
                if (eligible < 1) {
                    error = "No sortition-selected committee members available for this slot";
                    err_kind = PosProduceError::MISC;
                    return false;
                }
            }
        }
    }

    std::unique_ptr<CBlockTemplate> pblocktemplate;
    // A rebuild where this node signed or certified a block whose anchor Bitcoin
    // replaced anchors at the best tip: only a block on another Bitcoin branch
    // can pass the signing gate below.
    const AnchorAtBestTipScope at_best_tip(PosSigningLostAnchorAt(tip->nHeight + 1));
    try {
        pblocktemplate = BlockAssembler(chainman.ActiveChainstate(), mempool, chainparams)
            .CreateNewBlock(feeDestinationScript, std::chrono::seconds(0), nullptr,
                            g_pos_vrf ? &vrf_commitments : nullptr, &pubkey,
                            g_pos_vrf ? &vrf_proof : nullptr,
                            (g_pos_vrf && !vrf_committee.empty()) ? &vrf_committee : nullptr);
    } catch (const std::exception& e) {
        // CreateNewBlock throws if its final TestBlockValidity fails (e.g. the tip
        // advanced between computing our VRF proof and assembly, leaving the proof
        // bound to a stale parent). Treat it as a transient, recoverable skip — a
        // staker must not abort the daemon over one unbuildable slot.
        error = strprintf("Block assembly failed: %s", e.what());
        err_kind = PosProduceError::MISC;  // recoverable: a stale-tip race or, via RPC, too few committee keys
        LogAssemblyFailure("PoS producer", tip->nHeight + 1, e.what());
        return false;
    }
    if (!pblocktemplate.get()) {
        error = "Could not create block template";
        err_kind = PosProduceError::INTERNAL;
        return false;
    }
    CBlock& block = pblocktemplate->block;

    {
        LOCK(cs_main);
        unsigned int extra_nonce = 0;
        IncrementExtraNonce(&block, chainman.ActiveChain().Tip(), extra_nonce);
    }

    // Collect all available signing keys (leader + any committee keys).
    FillableSigningProvider keystore;
    keystore.AddKey(leader_key);
    for (const CKey& ckey : committee_keys) {
        if (!ckey.IsValid()) {
            error = "Invalid committee private key";
            err_kind = PosProduceError::INVALID_KEY;
            return false;
        }
        keystore.AddKey(ckey);
    }

    // The signing gate (pos_signing_record.h): the signing check before any
    // key signs, and the record durable before the block leaves this function,
    // or nothing leaves.
    std::vector<CPubKey> signed_by{pubkey};
    signed_by.insert(signed_by.end(), vrf_committee.begin(), vrf_committee.end());
    PosSigningGate gate(PosSigningEntryFor(PosSignKind::CERTIFIED, block, tip->nHeight + 1, std::move(signed_by)), PosSigningSteadyMs());
    if (!gate.Allowed()) {
        error = gate.Check().why;
        err_kind = PosProduceError::MISC;
        return false;
    }

    // Sign the block: the same three challenge forms generateposblock handles —
    // aggregate-committee (leader ECDSA + one MuSig2 aggregate), leader-only
    // (generic P2PK), or script-multisig committee.
    SimpleSignatureCreator signature_creator(block.GetHash(), 0);
    std::optional<PosChallengeParts> parts = ParsePosBlockChallenge(block.proof.challenge);
    if (!parts) {
        error = "Generated block challenge is not a recognized PoS challenge";
        err_kind = PosProduceError::INTERNAL;
        return false;
    }
    int countersigs = 0;
    if (parts->is_bls) {
        // BLS aggregate-committee form: the leader's ECDSA signature, the
        // aggregate of the members' shares, and the member set — all assembled
        // into the proof solution (excluded from the block hash, so the members
        // could sign it non-interactively; here one host holds all the keys).
        // Each member signs with the BLS key derived from its staking key.
        std::vector<unsigned char> leader_sig;
        if (!leader_key.Sign(block.GetHash(), leader_sig)) {
            error = "Failed to sign block as leader";
            err_kind = PosProduceError::MISC;
            return false;
        }
        const uint256 hash = block.GetHash();
        std::vector<std::vector<unsigned char>> shares;
        shares.reserve(bls_member_seeds.size());
        for (const std::vector<unsigned char>& member_seed : bls_member_seeds) {
            auto share = BlsSign(member_seed, Span<const unsigned char>(hash.begin(), 32));
            if (!share) {
                error = "Failed to produce a committee BLS signature share";
                err_kind = PosProduceError::MISC;
                return false;
            }
            shares.push_back(std::move(*share));
        }
        auto agg_sig = BlsAggregate(shares);
        if (!agg_sig) {
            error = "Failed to aggregate the committee BLS signatures";
            err_kind = PosProduceError::MISC;
            return false;
        }
        if (g_pos_public_committee) {
            // Bitfield certificate (impl spec Option A phase 2): name the
            // signers by a bitfield over the ordered public committee instead
            // of carrying each member's key and proof.
            const StakeRegistry& reg = StakeRegistry::GetInstance();
            std::set<CPubKey> signers;
            for (const PosBlsMember& m : bls_members) signers.insert(m.pubkey);
            block.proof.solution = BuildPublicCertificate(leader_sig, *agg_sig, reg, seed, tip->nHeight + 1, signers);
            countersigs = PublicSeatsOf(reg, seed, tip->nHeight + 1, signers);
        } else {
            block.proof.solution = BuildPosBlsSolution(leader_sig, *agg_sig, bls_members);
            countersigs = (int)bls_members.size();
        }
    } else if (!parts->agg_key.empty()) {
        std::vector<unsigned char> leader_sig;
        if (!leader_key.Sign(block.GetHash(), leader_sig)) {
            error = "Failed to sign block as leader";
            err_kind = PosProduceError::MISC;
            return false;
        }
        std::vector<CKey> member_keys;
        member_keys.reserve(vrf_committee.size());
        for (const CPubKey& member : vrf_committee) member_keys.push_back(candidates.at(member));
        const uint256 hash = block.GetHash();
        std::optional<std::vector<unsigned char>> agg_sig =
            MuSigSign(member_keys, vrf_committee, Span<const unsigned char>(hash.begin(), 32));
        if (!agg_sig) {
            error = "Failed to produce the committee's MuSig2 aggregate signature";
            err_kind = PosProduceError::MISC;
            return false;
        }
        CScript solution;
        solution << leader_sig << *agg_sig;
        block.proof.solution = solution;
        countersigs = (int)vrf_committee.size();
    } else if (parts->committee.empty()) {
        SignatureData sig_data;
        if (!ProduceSignature(keystore, signature_creator, block.proof.challenge, sig_data, SCRIPT_NO_SIGHASH_BYTE)) {
            error = "Failed to sign block as staker";
            err_kind = PosProduceError::MISC;
            return false;
        }
        block.proof.solution = sig_data.scriptSig;
    } else {
        std::vector<unsigned char> leader_sig;
        if (!signature_creator.CreateSig(keystore, leader_sig, parts->leader.GetID(), block.proof.challenge, SigVersion::BASE, 0)) {
            error = "Failed to sign block as leader";
            err_kind = PosProduceError::MISC;
            return false;
        }
        std::vector<std::vector<unsigned char>> committee_sigs;
        for (const CPubKey& member : parts->committee) {
            if ((int)committee_sigs.size() >= parts->quorum) break;
            std::vector<unsigned char> sig;
            if (signature_creator.CreateSig(keystore, sig, member.GetID(), block.proof.challenge, SigVersion::BASE, 0)) {
                committee_sigs.push_back(sig);
            }
        }
        if ((int)committee_sigs.size() < parts->quorum) {
            error = strprintf("Insufficient committee keys: %d countersignature(s) available, quorum is %d of %d", (int)committee_sigs.size(), parts->quorum, (int)parts->committee.size());
            err_kind = PosProduceError::MISC;
            return false;
        }
        CScript solution;
        solution << OP_0; // CHECKMULTISIG dummy
        for (const auto& sig : committee_sigs) solution << sig;
        solution << leader_sig;
        block.proof.solution = solution;
        countersigs = (int)committee_sigs.size();
    }

    if (!CheckProof(block, chainparams.GetConsensus())) {
        error = "Block signature(s) did not satisfy the leader/committee challenge";
        err_kind = PosProduceError::MISC;
        return false;
    }

    const PosSignRecordResult rec = gate.Record();
    if (rec != PosSignRecordResult::OK) {
        if (rec == PosSignRecordResult::RETRYABLE_CONFLICT) {
            error = "Concurrent certificate or chain-state change while signing; retry";
            err_kind = PosProduceError::MISC;
            LogPrintf("PoS producer: concurrent certificate or chain-state change while signing %s at height %d; retrying\n",
                      block.GetHash().GetHex(), tip->nHeight + 1);
        } else {
            error = POS_SIGNING_RECORD_WRITE_ERROR;
            err_kind = PosProduceError::INTERNAL;
        }
        return false;
    }

    std::shared_ptr<const CBlock> shared_pblock = std::make_shared<const CBlock>(block);
    if (!chainman.ProcessNewBlock(chainparams, shared_pblock, /*force_processing=*/true, nullptr)) {
        error = "ProcessNewBlock, block not accepted";
        err_kind = PosProduceError::INTERNAL;
        return false;
    }
    // ProcessNewBlock reports only whether the block was stored: a block that
    // then fails to connect comes back as success, and the caller would be told
    // it produced a block while the chain stood still. A certificate failure
    // (BLOCK_MUTATED) leaves no failed flag on the index, so also require the
    // block to be on the active chain.
    // Its certificate reached the signing check when it connected
    // (PosNoteVerifiedCertificate, ConnectTip).
    {
        LOCK(cs_main);
        const CBlockIndex* pindex = chainman.m_blockman.LookupBlockIndex(block.GetHash());
        if (!pindex || (pindex->nStatus & BLOCK_FAILED_MASK) || !chainman.ActiveChain().Contains(pindex)) {
            error = "the block was rejected when it was connected; see debug.log for the reason";
            err_kind = PosProduceError::INTERNAL;
            return false;
        }
    }

    result.hash = block.GetHash();
    result.height = tip->nHeight + 1;
    result.rank = *rank;
    result.countersignatures = countersigs;
    result.vrf = g_pos_vrf;
    result.vrf_output = vrf_output;
    result.vrf_slot = vrf_slot;
    return true;
}

// --- The autonomous producer thread ---------------------------------------

//! Default re-evaluation cadence when there is nothing to do right now.
static constexpr int64_t POS_PRODUCER_POLL_MS = 1000;

static int64_t SteadyProducerMillis()
{
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now().time_since_epoch())
        .count();
}

//! The node, as the round engine sees it (pos_round_engine.h).
static int64_t GossipStampFloor(const Consensus::Params& cparams, const CBlockIndex* tip,
                                int64_t median_time_past, int height, uint64_t slot);

class ProducerRoundEnv final : public PosRoundEnv
{
public:
    using BodySourceFn = std::function<void(const uint256&, const uint256&, int64_t)>;
    ProducerRoundEnv(ChainstateManager& chainman, const CChainParams& params, CConnman* connman, BodySourceFn body_source)
        : m_chainman(chainman), m_params(params), m_connman(connman), m_body_source(std::move(body_source)) {}

    void BodySource(const uint256& block, const uint256& parent, int64_t peer) override
    {
        if (m_body_source) m_body_source(block, parent, peer);
    }

    uint256 Genesis() const override { return m_params.GetConsensus().hashGenesisBlock; }
    int64_t NowMs() const override { return GetTimeMillis(); }
    int64_t SteadyMs() const override
    {
        return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now().time_since_epoch()).count();
    }

    std::optional<Work> ActiveWork() const override
    {
        // The tip and the registry together: the registry mirrors the tip, and
        // both change under cs_main (ConnectTip / DisconnectTip), so a
        // committee read here belongs to the parent read with it.
        LOCK(cs_main);
        const CBlockIndex* tip = m_chainman.ActiveChain().Tip();
        if (!tip) return std::nullopt;
        // The engine works only where the round-bound forms are the rule.
        if (!PosRoundCertsApply(Genesis(), tip->nHeight + 1)) return std::nullopt;
        Work w;
        w.parent.hash = tip->GetBlockHash();
        w.parent.height = (uint32_t)tip->nHeight;
        w.parent.time = tip->GetBlockTime();
        w.parent.mtp = tip->GetMedianTimePast();
        w.parent.anchor_height = tip->m_anchor_height;
        w.parent.anchor_hash = tip->m_anchor_hash;
        // E: the earliest stamp consensus allows a slot-0 leader on this
        // parent, the same for every member; round 0 opens with today's window.
        w.parent.origin_ms = 1000 * GossipStampFloor(m_params.GetConsensus(), tip, w.parent.mtp, tip->nHeight + 1, 0);
        w.parent.window_ms = PosRoundWindowMs();
        const StakeRegistry& reg = StakeRegistry::GetInstance();
        const auto draw = PosFinalityActiveAt(tip->nHeight+1)
            ? ComputePosSeed(PosScopeParent(tip)->m_anchor_hash,tip->nHeight+1) : PosSeedForChild(tip);
        const PosCommitteeSeats seats = PosPublicCommitteeSeats(reg, draw, tip->nHeight + 1);
        PosRoundCommitteeView view;
        view.seats = seats.seats;
        view.members = seats.members;
        for (const CPubKey& m : seats.members) view.bls.push_back(reg.GetBls(m, PosFinalityActiveAt(tip->nHeight + 1)));
        w.committee = std::move(view);
        // Round proposers: every eligible stake at the parent's state, and the
        // slot seed of its child.
        w.seed = draw;
        // W as the leader election counts it (PosTotalWeight), and each key's w
        // as eligible stake: one function, so the two elections never differ.
        for (const auto& [key, weight] : reg.Weights()) {
            if (PosIsEligibleStake(weight)) w.stake.emplace(key, weight);
        }
        w.total_stake = PosTotalWeight(reg);
        return w;
    }

    std::vector<int64_t> Peers() const override
    {
        std::vector<int64_t> out;
        if (!m_connman) return out;
        m_connman->ForEachNode([&](CNode* pnode) {
            if (pnode->fSuccessfullyConnected && !pnode->fDisconnect) out.push_back(pnode->GetId());
        });
        std::sort(out.begin(), out.end());
        return out;
    }

    void Broadcast(const PosVote& vote, int64_t except) override
    {
        if (!m_connman) return;
        const char* type = TypeOf(vote);
        m_connman->ForEachNode([&](CNode* pnode) {
            if (pnode->GetId() == except) return;
            m_connman->PushMessage(pnode, CNetMsgMaker(pnode->GetCommonVersion()).Make(type, vote));
        });
    }

    void SendVote(int64_t peer, const PosVote& vote) override
    {
        if (!m_connman) return;
        m_connman->ForNode(peer, [&](CNode* pnode) {
            m_connman->PushMessage(pnode, CNetMsgMaker(pnode->GetCommonVersion()).Make(TypeOf(vote), vote));
            return true;
        });
    }

    void AskRound(int64_t peer, const PosRoundQuery& query) override
    {
        if (!m_connman) return;
        m_connman->ForNode(peer, [&](CNode* pnode) {
            m_connman->PushMessage(pnode, CNetMsgMaker(pnode->GetCommonVersion()).Make(NetMsgType::GETPOSROUND, query));
            return true;
        });
    }

    std::optional<uint32_t> RecordedRound(uint32_t height, const uint256& parent) const override
    {
        return PosSigningHighestRound((int)height, parent);
    }

    void BroadcastNomination(const PosNomination& nom, int64_t except) override
    {
        if (!m_connman) return;
        m_connman->ForEachNode([&](CNode* pnode) {
            if (pnode->GetId() == except) return;
            m_connman->PushMessage(pnode, CNetMsgMaker(pnode->GetCommonVersion()).Make(NetMsgType::POSNOMINATE, nom));
        });
    }

    void SendNomination(int64_t peer, const PosNomination& nom) override
    {
        if (!m_connman) return;
        m_connman->ForNode(peer, [&](CNode* pnode) {
            m_connman->PushMessage(pnode, CNetMsgMaker(pnode->GetCommonVersion()).Make(NetMsgType::POSNOMINATE, nom));
            return true;
        });
    }

    void Fetch(int64_t peer, const std::vector<uint256>& hashes) override
    {
        if (!m_connman) return;
        m_connman->ForNode(peer, [&](CNode* pnode) {
            m_connman->PushMessage(pnode, CNetMsgMaker(pnode->GetCommonVersion()).Make(NetMsgType::GETPOSMSGS, hashes));
            return true;
        });
    }

private:
    static const char* TypeOf(const PosVote& vote)
    {
        return vote.kind == PosVoteKind::PREVOTE ? NetMsgType::POSPREVOTE
             : vote.kind == PosVoteKind::PRECOMMIT ? NetMsgType::POSPRECOMMIT
                                                   : NetMsgType::POSVALVESIG;
    }

    ChainstateManager& m_chainman;
    const CChainParams& m_params;
    CConnman* m_connman;
    BodySourceFn m_body_source;
};

PosProducer::PosProducer(ChainstateManager& chainman, CTxMemPool& mempool,
                         const CChainParams& chainparams, CConnman* connman, std::vector<CKey> keys)
    : m_chainman(chainman), m_mempool(mempool), m_chainparams(chainparams),
      m_connman(connman), m_keys(std::move(keys))
{
    // Defense-in-depth: never read test-only fault-injection switches on the
    // named Sequentia networks (`sequentia` and `test`), whatever loaded them.
    const bool allow_fault_switches =
        m_chainparams.NetworkIDString() != CBaseChainParams::SEQUENTIA &&
        m_chainparams.NetworkIDString() != CBaseChainParams::TESTNET;
    if (allow_fault_switches) {
        m_byzantine_equivocate = gArgs.GetBoolArg("-posbyzantineequivocate", false);
        m_byzantine_invalid = gArgs.GetBoolArg("-posbyzantineinvalid", false);
        m_byzantine_fake_anchor = std::clamp<int>(gArgs.GetIntArg("-posbyzantinefakeanchor", 0), 0, 1000000);
        m_byzantine_backdate_s = std::clamp<int64_t>(gArgs.GetIntArg("-posbyzantinebackdate", 0), 0, 1000000000);
        m_byzantine_stamp_floor_set = gArgs.IsArgSet("-posbyzantinestampfloor");
        m_byzantine_stamp_floor = std::clamp<int64_t>(gArgs.GetIntArg("-posbyzantinestampfloor", 0), -100000, 100000);
        m_debug_round_skew_ms = gArgs.GetIntArg("-posdebugroundskewms", 0);
        m_debug_share_delay_ms = std::clamp<int64_t>(gArgs.GetIntArg("-posdebugsharedelayms", 0), 0, 10000);
        m_debug_sign_delay_ms = std::clamp<int64_t>(gArgs.GetIntArg("-posdebugsigndelayms", 0), 0, 10000);
        m_gossip_no_body_check = gArgs.GetBoolArg("-posgossipnobodycheck", false);
        m_gossip_stale_once = gArgs.GetBoolArg("-posgossipstaleonce", false);
        m_test_late_prevote_ms = std::clamp<int64_t>(gArgs.GetIntArg("-posroundtestlateprevotems", 0), 0, 600000);
        m_test_split_nomination = gArgs.GetBoolArg("-posroundtestsplitnomination", false);
        m_test_future_flood = (int)std::clamp<int64_t>(gArgs.GetIntArg("-posroundtestfutureflood", 0), 0, 100);
        m_test_relabel = gArgs.GetBoolArg("-posroundtestrelabel", false);
    }
    {
        const std::string net = chainparams.NetworkIDString();
        if ((net == "test" || net == "sequentia") && gArgs.GetIntArg("-poswindowms", 0) > 0) {
            LogPrintf("PoS: -poswindowms has no effect at round-certificate heights on %s: round 0's window is the chain's (%d ms)\n",
                      net, (int)PosRoundWindowMsFor(net, 0, g_pos_committee_size));
        }
    }
    m_recovery_wait_ms = std::clamp<int64_t>(gArgs.GetIntArg("-posanchorrecoverywait", 30), 0, 3600) * 1000;
    // Local liveness timings, NOT consensus rules (every node derives the
    // round index from the same global anchor, so nodes with different
    // values still agree on the round): an operator on weak hardware or a
    // slow link can lengthen them without asking anyone. 0 = the per-member
    // formula default (500+25/member window, 700+35/member rounds).
    m_window_override_ms = std::clamp<int64_t>(gArgs.GetIntArg("-poswindowms", 0), 0, 60000);
    m_round_override_ms = std::clamp<int64_t>(gArgs.GetIntArg("-posroundms", 0), 0, 60000);
    m_round_env = std::make_unique<ProducerRoundEnv>(chainman, chainparams, connman,
                                                     [this](const uint256& block, const uint256& parent, int64_t peer) {
                                                         NoteRoundBodySource(block, parent, peer);
                                                     });
    m_round = std::make_unique<PosRoundEngine>(*m_round_env);
}

PosProducer::~PosProducer() { Stop(); }

bool PosProducer::Start()
{
    if (m_running) return true;
    // Shared, so a validation callback in flight when Stop() unregisters us
    // also keeps the producer alive until it returns (the validation interface
    // holds the reference while it calls).
    const std::shared_ptr<PosProducer> self = shared_from_this();
    {
        LOCK(g_active_producer_mutex);
        if (g_active_producer) {
            LogPrintf("PoS producer: not starting a second producer while one is running\n");
            return false;
        }
        g_active_producer = self;
    }
    {
        // The rounds start at today's tip: a proposal for it that arrives
        // before the first step is not taken for one of an older tip.
        const uint256 tip_hash = WITH_LOCK(cs_main, const CBlockIndex* tip = m_chainman.ActiveChain().Tip(); return tip ? tip->GetBlockHash() : uint256());
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        m_last_tip = tip_hash;
    }
    m_running = true;
    RegisterSharedValidationInterface(self);
    m_thread = std::thread(&util::TraceThread, "posproducer", [this] { ThreadLoop(); });
    LogPrintf("PoS producer: started with %d staking key(s)\n", (int)Keys().size());
    return true;
}

void PosProducer::Stop()
{
    if (!m_running) return;
    WITH_LOCK(g_active_producer_mutex, g_active_producer.reset());
    UnregisterValidationInterface(this);
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_stop = true;
    }
    m_cv.notify_all();
    if (m_thread.joinable()) m_thread.join();
    m_running = false;
}

std::vector<CKey> PosProducer::Keys() const
{
    std::lock_guard<std::mutex> lock(m_keys_mutex);
    return m_keys;
}

size_t PosProducer::AddKeys(const std::vector<CKey>& keys)
{
    size_t added = 0;
    {
        std::lock_guard<std::mutex> lock(m_keys_mutex);
        std::set<CPubKey> have;
        for (const CKey& k : m_keys) have.insert(k.GetPubKey());
        for (const CKey& k : keys) {
            if (!k.IsValid() || !have.insert(k.GetPubKey()).second) continue;
            m_keys.push_back(k);
            ++added;
        }
    }
    if (added > 0) {
        LogPrintf("PoS producer: %d staking key(s) added at runtime, %d loaded\n", (int)added, (int)Keys().size());
        Wake();
    }
    return added;
}

void PosProducer::UpdatedBlockTip(const CBlockIndex*, const CBlockIndex*, bool)
{
    // The tip-change signal drives the round engine's parent, not the votes
    // that arrive (a vote for another parent costs no tip read).
    if (m_round) m_round->FollowTip();
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_wake = true;
    }
    m_cv.notify_all();
}

void PosProducer::BlockDisconnected(const std::shared_ptr<const CBlock>&, const CBlockIndex*)
{
    if (m_round) m_round->FollowTip();
    Wake();
}

void PosProducer::ThreadLoop()
{
    while (true) {
        int64_t sleep_ms = POS_PRODUCER_POLL_MS;
        try {
            sleep_ms = Step();
        } catch (const std::runtime_error& e) {
            if (!g_pos_finality_height || !WITH_LOCK(cs_main, return PosFinalityActiveAt(m_chainman.ActiveHeight()+1))) throw;
            LogPrintf("PoS: suspending production: %s\n", e.what());
        }
        // SEQUENTIA: the wait is cut into slices, so that a body request whose
        // answer is late moves on to the next announcer within a slice; Step
        // still runs only when its own wait is over or the producer is woken.
        const int64_t until = GetTimeMillis() + sleep_ms;
        bool stop = false;
        while (true) {
            RetryProposalFetches();
            const int64_t left = until - GetTimeMillis();
            if (left <= 0) break;
            std::unique_lock<std::mutex> lock(m_mutex);
            if (m_stop) { stop = true; break; }
            m_cv.wait_for(lock, std::chrono::milliseconds(std::min<int64_t>(left, AnswerMs() / 4)),
                          [this] { return m_stop || m_wake; });
            if (m_stop) { stop = true; break; }
            if (m_wake) { m_wake = false; break; }
        }
        if (stop) break;
    }
}

void PosProducer::TakeEarlyProposals()
{
    std::vector<std::shared_ptr<const CBlock>> early;
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        early.swap(m_early_proposals);
    }
    // Judged as if they arrived now; one the tip has left meanwhile is ignored.
    for (const auto& block : early) {
        if (OnProposal(block) == PosGossipAction::Relay) FloodCompactProposal(*block);
    }
}

int64_t PosProducer::Step()
{
    // Note: we deliberately do NOT gate on IsInitialBlockDownload(). A fresh
    // genesis-only chain is always "in IBD" until a recent block exists, so
    // gating here would prevent the producer from ever creating that first
    // block (the bootstrap this feature exists for). The producer always builds
    // on the best validated tip; a peer-aware "don't produce if a better chain
    // is being announced" guard is a later, gossip-aware refinement (Phase 2+).

    CBlockIndex* tip;
    {
        LOCK(cs_main);
        tip = m_chainman.ActiveChain().Tip();
    }
    if (!tip) return POS_PRODUCER_POLL_MS;

    // Say so when something holds this node's signatures, and when it ends.
    if (std::string hold = PosSigningHold(m_chainman); hold != m_signing_hold) {
        if (hold.empty()) LogPrintf("PoS producer: signing resumed\n");
        else LogPrintf("PoS producer: signing nothing: %s\n", hold);
        m_signing_hold = std::move(hold);
    }

    // A parent-chain (Bitcoin) reorganization can roll our anchored tip BACKWARD
    // (validation.cpp invalidates every block whose anchor left the parent's best
    // chain, rolling back to the last anchor-canonical height) or replace the
    // block at the current height. Our per-height round high-water marks
    // (m_round_height, m_proposed_height) are monotonic, so after a backward move
    // they sit ABOVE the now-current height: no leader would propose again at
    // that height (Step()'s `m_proposed_height < height` gate) and receivers
    // would reject any lower-height proposal (OnProposal's `height < m_round_height`
    // gate) — a permanent stall, even though a block extending the rolled-back
    // tip with a fresh anchor is fully consensus-valid. Detect a non-forward tip
    // change and reset the round state so the committee resumes on the new tip. A
    // pure forward advance leaves the marks below next_height and needs no reset.
    {
        const uint256 tip_hash = tip->GetBlockHash();
        const int next_height = tip->nHeight + 1;
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        if (tip_hash != m_last_tip) {
            if (m_round_height >= next_height || m_proposed_height >= next_height) {
                LogPrintf("PoS producer: tip moved to %s (height %d) at/below tracked round height " /* Continued */
                          "%d/%d; resetting round state (parent-chain reorg recovery)\n",
                          tip_hash.ToString(), tip->nHeight, m_round_height, m_proposed_height);
                for (auto it = m_stale_proposals.begin(); it != m_stale_proposals.end();) {
                    it = it->first.first >= next_height ? m_stale_proposals.erase(it) : std::next(it);
                }
                if (m_disk_proposal_checked_height >= next_height) m_disk_proposal_checked_height = 0;
                if (m_disk_proposal_logged_height >= next_height) m_disk_proposal_logged_height = 0;
                ResetRound();
            }
            m_last_tip = tip_hash;
        }
    }
    // Before anything below can hold this node back: it relays them all the same.
    TakeEarlyProposals();

    if (PosFinalityActiveAt(tip->nHeight + 1) && !PosDriveFinality(m_chainman, m_connman, Keys()))
        return POS_PRODUCER_POLL_MS;

    // The round engine follows the tip (also from UpdatedBlockTip; here it
    // retries a committee it could not compute) and does its periodic work.
    m_round->FollowTip();
    m_round->Tick();

    // Committee-equivocation prevention (Change 4a). After an anchor rollback
    // this producer would otherwise treat the rolled-back height as vacant
    // IMMEDIATELY (the reset above cleared the round marks and the slot
    // deadlines are long past), while restoring the original quorum-certified
    // block takes the anchor watcher at least one poll tick plus a live parent
    // check. Losing that race mints a rival that part of the committee then
    // certifies: two quorum-certified siblings at one height, both anchored to
    // the returned parent chain — a committee equivocation immediate finality
    // freezes on different nodes (the live 96/4 split) and anchoring cannot
    // arbitrate. So while the watcher holds a quorum-certified child of our tip
    // that is not confirmed off the parent's best chain, neither propose nor
    // drive rounds (no rival backed or signed) at this height. The hold
    // resolves by verdict — the block is restored (tip advances past it) or its
    // anchor is confirmed stale (a genuine parent departure; produce as usual,
    // which is why a normal forward reorg never holds: the invalidation walk
    // caches the stale verdict before the producer ever sees the rollback) —
    // and is bounded by -posanchorrecoverywait so an unreachable parent daemon
    // can only ever delay production, never deadlock it. Rival proposals and
    // shares arriving meanwhile are still recorded and relayed (OnProposal is
    // deliberately untouched): the hold withholds only OUR proposal and OUR
    // signature; relaying keeps the node a good gossip citizen and the
    // recorded candidates stay usable if the hold expires.
    if (m_recovery_wait_ms > 0) {
        const uint256 tip_hash = tip->GetBlockHash();
        const std::optional<uint256> pending =
            AnchorCertifiedSiblingPending(m_chainman, tip_hash, tip->nHeight + 1);
        if (pending) {
            // Steady clock: an NTP step must not stretch or shrink the
            // bounded patience.
            const int64_t now_hold_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                std::chrono::steady_clock::now().time_since_epoch()).count();
            if (m_recovery_hold_tip != tip_hash) {
                m_recovery_hold_tip = tip_hash;
                m_recovery_hold_since_ms = now_hold_ms;
                m_recovery_hold_expired_logged = false;
                LogPrintf("PoS producer: holding production at height %d: quorum-certified block %s awaits anchor recovery\n",
                          tip->nHeight + 1, pending->ToString());
            }
            if (now_hold_ms - m_recovery_hold_since_ms < m_recovery_wait_ms) {
                return 500; // re-evaluate shortly; recovery normally lands within one watcher tick
            }
            if (!m_recovery_hold_expired_logged) {
                m_recovery_hold_expired_logged = true;
                LogPrintf("PoS producer: anchor-recovery hold at height %d expired after %ds; resuming production\n",
                          tip->nHeight + 1, (int)(m_recovery_wait_ms / 1000));
            }
        } else if (!m_recovery_hold_tip.IsNull()) {
            m_recovery_hold_tip.SetNull();
        }
    }

    // Certificate pin (honest-splits fix 3A, Tier 1): a verified quorum
    // certificate for the next height means that height is TAKEN — proposing,
    // backing or signing a rival there (including via the escaping-stall
    // valve) is exactly the asymmetric-finality split. Try to complete the
    // certified block from a held proposal body; otherwise hold production at
    // this height while the body is fetched. The hold is time-bounded so a
    // deliberately withheld body degrades into a bounded pause, not a
    // deadlock (the share-lock is where the stronger guarantee lands).
    {
        const CBlockIndex* current_tip = WITH_LOCK(cs_main, return m_chainman.ActiveChain().Tip());
        if (!current_tip) return POS_PRODUCER_POLL_MS;
        const int current_tip_height = current_tip->nHeight;
        bool has_certified = false;
        {
            std::lock_guard<std::mutex> lock(m_gossip_mutex);
            // Prune certificates strictly below current_tip_height - 1 (preserving tip
            // and tip - 1 across concurrent 1-block disconnects). Keep their content IDs
            // in m_seen_certs so stale below-tip replays are ignored instead of causing
            // repeated verification and relay loops.
            while (!m_certified_heights.empty() && m_certified_heights.begin()->first < current_tip_height - 1) {
                for (const uint256& h : m_certified_heights.begin()->second) {
                    const auto cert_it = m_certified.find(h);
                    if (cert_it != m_certified.end()) {
                        const uint256 cid = PosGossipContentId(cert_it->second);
                        m_connect_attempted_certs.erase(cid);
                        m_certified.erase(cert_it);
                    }
                    m_certified_height_of.erase(h);
                }
                m_certified_heights.erase(m_certified_heights.begin());
            }
            for (auto it = m_certified_heights.upper_bound(current_tip_height); it != m_certified_heights.end(); ++it) {
                if (!it->second.empty()) {
                    has_certified = true;
                    break;
                }
            }
        }
        if (has_certified && TryConnectCertified()) return 100; // connected; re-evaluate at the new tip
        const int64_t pin_now_ms = PosSigningSteadyMs();
        if (PosSigningCachedCertPinAt(current_tip_height + 1, pin_now_ms) ||
            PosCertificateService::GetInstance().HasProvisionalPinAt(current_tip_height + 1, pin_now_ms)) {
            std::lock_guard<std::mutex> lock(m_gossip_mutex);
            if (m_cert_hold_height != current_tip_height + 1) {
                m_cert_hold_height = current_tip_height + 1;
                m_cert_hold_logged = false;
            }
            if (!m_cert_hold_logged) {
                m_cert_hold_logged = true;
                LogPrintf("PoS producer: holding production at height %d: a quorum certificate is known; awaiting the block body\n",
                          current_tip_height + 1);
            }
            return 500;
        }
        if (current_tip != tip) return 50; // tip moved since Step() began; re-evaluate freshly
    }

    const uint256 seed = PosSeedForChild(tip);
    const StakeRegistry& registry = StakeRegistry::GetInstance();
    const uint64_t total_weight = PosTotalWeight(registry);

    // Elect the best-ranked (lowest-slot) of our keys to lead this round. Under
    // VRF sortition the slot is private (computed from our own key); we cannot
    // see other stakers' slots, so we simply race at our slot time — a lower
    // slot elsewhere produces first and wakes us for the next height.
    // Under the public fixed-size committee, MEMBERSHIP is the deterministic
    // schedule prefix (leader election stays private-VRF).
    std::set<CPubKey> public_committee;
    if (g_pos_public_committee) public_committee = PosPublicCommitteeSetAt(registry, seed, tip->nHeight + 1);
    std::set<CPubKey> local_members; // our keys on the public committee
    // One snapshot per pass: a key added at runtime (AddKeys) joins the next pass
    // rather than shifting indices under this one.
    const std::vector<CKey> keys = Keys();
    // Building a block again for a slot already taken can only be refused again:
    // the next of our keys leads instead (PosTakenSlots).
    const auto taken = [&](const CPubKey& id) {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        return m_taken_slots.Has(tip->GetBlockHash(), MainchainLastTip(), id, PosSigningSteadyMs());
    };
    int best_idx = -1;
    uint64_t best_slot = 0;
    int local_committee_eligible = 0; // how many of our keys are committee members this slot
    for (size_t i = 0; i < keys.size(); ++i) {
        const CPubKey pub = keys[i].GetPubKey();
        if (!PosIsEligibleStake(registry.GetWeight(pub))) continue;
        uint64_t slot;
        if (g_pos_vrf) {
            auto proof = VrfProve(keys[i], Span<const unsigned char>(seed.begin(), 32));
            if (!proof) continue;
            uint256 beta;
            if (!VrfVerify(pub, Span<const unsigned char>(seed.begin(), 32), *proof, beta)) continue;
            slot = PosExpRaceActive(m_chainparams.GetConsensus(), tip->nHeight + 1)
                       ? PosVrfSlotExp(beta, registry.GetWeight(pub), total_weight)
                       : PosVrfSlot(beta, registry.GetWeight(pub), total_weight);
            if (g_pos_public_committee ? public_committee.count(pub) > 0
                                       : PosVrfIsCommitteeMember(beta, registry.GetWeight(pub), total_weight)) {
                local_committee_eligible++;
                if (g_pos_public_committee) local_members.insert(pub);
            }
        } else {
            std::optional<size_t> rank = PosRank(registry, seed, pub);
            if (!rank) continue;
            slot = (uint64_t)*rank;
        }
        if (!taken(pub) && (best_idx < 0 || slot < best_slot)) {
            best_idx = (int)i;
            best_slot = slot;
        }
    }
    if (best_idx < 0) {
        // None of our keys is an eligible staker, or can lead here. From the round-certificate
        // height any node assembles (A.19): the round step still runs, and with
        // no seat of its own it only assembles certificates from what it holds.
        if (PosRoundCertsApply(m_chainparams.GetConsensus().hashGenesisBlock, tip->nHeight + 1)) {
            return std::min<int64_t>(DriveRoundEngine(tip), POS_PRODUCER_POLL_MS);
        }
        return POS_PRODUCER_POLL_MS;
    }

    const int quorum = PosSlotQuorumAt(registry, tip->nHeight + 1);
    // The quorum is in seats under the public committee: weigh our own keys so.
    if (g_pos_public_committee) local_committee_eligible = PublicSeatsOf(registry, seed, tip->nHeight + 1, local_members);

    // Slot timing: the leader's slot opens slot*interval after the parent, and
    // we never produce faster than one interval since the parent — the paper's
    // soft lower-bound cadence floor (Principle 10; consensus only enforces the
    // slot gate). We propose as soon as that opens and do NOT add a sub-second
    // per-slot leader stagger: the gossip collection window plus lowest-VRF
    // convergence already resolve multiple simultaneous proposers, whereas a
    // stagger wider than the window would let an early (low-slot) proposer sign
    // before higher-slot proposals arrive — splitting shares and stalling the
    // round at larger committee sizes. Anchoring to the current second keeps the
    // round starts of all nodes aligned during catch-up (past slot times).
    const int64_t slot_open = (int64_t)tip->nTime +
        PosSlotGateSeconds(m_chainparams.GetConsensus(), tip->nHeight + 1, (uint64_t)best_slot);
    // SEQUENTIA: the cadence floor is the consensus minimum spacing where the
    // chain sets one (node::PosEarliestBlockTime), falling back to the historic
    // producer-side interval otherwise. Taking it from consensus rather than
    // from g_pos_slot_interval is the point: the interval is a global set from
    // -posslotinterval, so two operators who configured it differently would
    // wait for different moments -- and, once the spacing rule is active, one
    // of them would be building blocks the other rejects as bad-pos-spacing.
    const int64_t consensus_floor = node::PosEarliestBlockTime(m_chainparams.GetConsensus(), tip);
    const int64_t cadence_floor = consensus_floor > 0 ? consensus_floor
                                                      : (int64_t)tip->nTime + g_pos_slot_interval;
    const int64_t earliest_sec = std::max(slot_open, cadence_floor);
    const int64_t now_ms = GetTimeMillis();
    // A parent stamped ahead of this node's clock (a producer with a clock
    // running fast) must not hold this node back until its own clock reaches
    // that stamp: count the interval from when the parent arrived instead.
    if (tip->GetBlockHash() != m_tip_seen_hash) {
        m_tip_seen_hash = tip->GetBlockHash();
        m_tip_seen_ms = now_ms;
    }
    const int64_t start_ms = PosProposalStartMs((int64_t)tip->nTime, earliest_sec, m_tip_seen_ms, now_ms);
    const int64_t target_ms = std::max(start_ms, (now_ms / 1000) * 1000);

    // A host holding a quorum of the committee by itself may certify alone only
    // when no other host could lead the round. Once some other host commands an
    // eligible stake, this host must take part in the gossip round like any
    // member: its seats are part of every quorum, so certifying its own block
    // at its own slot while never countersigning anyone else's would leave
    // every other staker's proposal short of a quorum for good. The chain would
    // run, but on one producer, whatever the election said; with stake-weighted
    // seats a single large staker is exactly such a host.
    const bool connected = m_connman && m_connman->GetNodeCount(ConnectionDirection::Both) > 0;
    bool others_can_lead = false;
    if (local_committee_eligible >= quorum && connected) {
        std::set<CPubKey> ours;
        for (const CKey& k : keys) ours.insert(k.GetPubKey());
        for (const auto& [pub, weight] : registry.Weights()) {
            if (PosIsEligibleStake(weight) && ours.count(pub) == 0) {
                others_can_lead = true;
                break;
            }
        }
    }

    // BLS distributed committee (we lack a local quorum, e.g. one key per host,
    // or other hosts can lead): drive the gossip round every poll — sign the
    // lowest-VRF proposal once the collection window closes, and assemble once
    // the backed proposal (ours or another leader's) has a quorum of shares —
    // and propose when our slot is due if no round has started yet.
    // From the round-certificate height the rounds are the only way to certify
    // (both engines in one binary, §14): never today's collection, nor a host
    // certifying alone with its own keys; leaders still propose at round 0.
    // Where the round forms are the rule (PosRoundCertsApply) the rounds run, and
    // a host holding a quorum of the seats by itself certifies alone through them.
    const bool round_height = PosRoundCertsApply(m_chainparams.GetConsensus().hashGenesisBlock, tip->nHeight + 1);
    if (round_height || (g_pos_bls && g_pos_committee_size > 1 && (local_committee_eligible < quorum || others_can_lead))) {
        const int height = tip->nHeight + 1;
        int64_t round_poll = round_height ? DriveRoundEngine(tip) : DriveRound();
        // The round schedule is anchored to the round-0 block's timestamp, which
        // is whole seconds. A proposal sent at a fractional second carries the
        // second already begun, so every node's collection window opened before
        // the proposal existed: sent 700 ms into the second, it arrives with the
        // window already shut, and each node signs whatever it happens to hold —
        // often only its own block — splitting the committee. On time (we woke at
        // the slot, as in steady state) nothing changes. Late by more than half
        // the window (start-up, catch-up), we propose at the next whole second
        // instead, so the timestamp is the moment of proposal and the window is
        // whole; the instant is fixed once, as a "next second" recomputed on
        // every poll would recede forever. After a collection restart,
        // RestartCollection has fixed it from the exhausted schedule: that is
        // the same on every node, so the re-proposals share one timestamp too.
        int64_t propose_ms = ((start_ms + 999) / 1000) * 1000;
        bool proposed;
        {
            std::lock_guard<std::mutex> lock(m_gossip_mutex);
            proposed = m_proposed_height >= height;
            if (m_propose_at_height != height && !proposed && (connected || round_height) &&
                now_ms > propose_ms + WindowMs() / 2) {
                const std::optional<int64_t> active_origin =
                    (m_round_height == height) ? ScheduleOriginMs() : std::nullopt;
                m_propose_at_height = height;
                // When a peer has just seeded a fresh collection at `height`
                // (as after an anchor-stale reset) and more than half its
                // collection window is still open, propose into that open
                // window rather than sleeping to the next whole second past it.
                m_propose_at_ms = (active_origin && now_ms <= *active_origin + WindowMs() / 2)
                                      ? now_ms
                                      : ((now_ms + 999) / 1000) * 1000;
            }
            if (m_propose_at_height == height) propose_ms = std::max(propose_ms, m_propose_at_ms);
        }
        const int64_t propose_now_ms = GetTimeMillis();
        // From the round-certificate height a host with no peer proposes too: it
        // may hold a quorum of the seats itself (a fresh chain on one node).
        if (propose_now_ms >= propose_ms && (connected || round_height)) {
            bool start;
            bool check_disk_proposal = false;
            int proposed_before;
            uint256 round_tip_before;
            {
                std::lock_guard<std::mutex> lock(m_gossip_mutex);
                // Every eligible member proposes once per height (regardless of
                // having seen others' proposals), so the candidate set — and thus
                // the round-robin leader order — is complete and common to all.
                proposed_before = m_proposed_height;
                round_tip_before = m_round_proposed_tip;
                start = (m_proposed_height < height);
                // From the round-certificate height a leader proposes again,
                // anchored at its daemon's new tip, whenever that tip moves (§6).
                if (!start && round_height && !MainchainLastTip().IsNull() && MainchainLastTip() != m_round_proposed_tip) start = true;
                check_disk_proposal = start && !round_height && (m_disk_proposal_checked_height < height);
            }
            if (check_disk_proposal) {
                std::set<CPubKey> own_pubs;
                for (const CKey& k : keys) own_pubs.insert(k.GetPubKey());
                const std::optional<PosPriorProposal> prior =
                    PosSigningPriorProposalAt(height, tip->GetBlockHash(), own_pubs);
                const int64_t sched_now_ms = GetTimeMillis() + m_debug_round_skew_ms;
                std::lock_guard<std::mutex> lock(m_gossip_mutex);
                if (m_disk_proposal_checked_height < height) {
                    const int64_t prior_origin_ms = prior ? (prior->time + 1) * 1000 : 0;
                    const int64_t prior_exhausted_ms =
                        prior_origin_ms + WindowMs() + (int64_t)RoundsPerCollection() * RoundMs();
                    if (!prior || prior->standing == PosAnchorStanding::GONE || sched_now_ms >= prior_exhausted_ms) {
                        m_disk_proposal_checked_height = height;
                        m_holding_disk_proposal = false;
                    } else if (prior->standing == PosAnchorStanding::UNDECIDED) {
                        start = false;
                        if (m_proposal_refused_height != height) {
                            m_proposal_refused_height = height;
                            LogPrintf("PoS gossip: not proposing at height %d: waiting for parent chain verdict on prior proposal %s\n",
                                      height, prior->block_hash.GetHex());
                        }
                    } else {
                        m_disk_proposal_checked_height = height;
                        m_proposed_height = height;
                        m_holding_disk_proposal = true;
                        if (m_round_height < height) {
                            ++m_collection_seq;
                            m_round_height = height;
                            m_empty_origin_ms = prior_origin_ms;
                        }
                        start = false;
                        if (m_disk_proposal_logged_height != height) {
                            m_disk_proposal_logged_height = height;
                            LogPrintf("PoS gossip: keeping prior proposal %s from signing record at height %d until collection ends\n",
                                      prior->block_hash.GetHex(), height);
                        }
                    }
                }
            }
            if (start && PosFinalityActiveAt(height)) {
                start = PosCanPropose(m_chainman,*tip);
            } else if (start) {
                // The signing check, before the block is built: a proposal waits
                // out the hold for an unreadable record entry, and is never made
                // at a height a certified block holds (pos_signing_record.h).
                // Refused, it is tried again at the next poll, so the member
                // proposes as soon as the check lets it.
                PosSigningEntry probe;
                probe.kind = (uint8_t)PosSignKind::PROPOSAL;
                probe.height = height;
                const int64_t steady_now = PosSigningSteadyMs();
                const PosSignCheck check = PosSigningCheckNow(probe, steady_now);
                // §12, the second arm: no lead at a round height either.
                if (check.ok && round_height && RoundArmHolds(tip, steady_now)) start = false;
                if (!check.ok) {
                    start = false;
                    if (m_proposal_refused_height != height) {
                        m_proposal_refused_height = height;
                        LogPrintf("PoS gossip: not proposing at height %d: %s\n", height, check.why);
                    }
                }
            }
            if (start) {
                std::lock_guard<std::mutex> lock(m_gossip_mutex);
                const bool reproposal = round_height && m_proposed_height >= height && MainchainLastTip() != m_round_proposed_tip;
                start = (m_proposed_height < height) || reproposal;
                if (start) {
                    m_proposed_height = height;
                    if (round_height) m_round_proposed_tip = MainchainLastTip();
                }
            }
            if (start) {
                if (!ProposeGossip(keys[best_idx])) {
                    // Refused by the signing check after all: try again.
                    std::lock_guard<std::mutex> lock(m_gossip_mutex);
                    if (m_proposed_height == height) m_proposed_height = proposed_before;
                    // The next of our keys may still propose at this tip. After any
                    // other refusal the same key would only be refused again.
                    if (m_taken_slots.Has(tip->GetBlockHash(), MainchainLastTip(), keys[best_idx].GetPubKey(), PosSigningSteadyMs())) {
                        m_round_proposed_tip = round_tip_before;
                    }
                }
                round_poll = 150;
            }
        }
        int64_t wait = std::min<int64_t>(round_poll, POS_PRODUCER_POLL_MS);
        // Not yet due to propose: wake right at the proposal instant (it is a
        // whole-second boundary every node aims at, so we must not overshoot it
        // with a full poll interval).
        if (!proposed && propose_now_ms < propose_ms) {
            wait = std::clamp<int64_t>(propose_ms - propose_now_ms, 1, wait);
        }
        return wait;
    }

    if (now_ms < target_ms) {
        return std::clamp<int64_t>(target_ms - now_ms, 1, POS_PRODUCER_POLL_MS * 5);
    }

    // A host that took part in this height's gossip round and share-signed a
    // block there (and has since lost its peers), in this run or before its
    // restart (the signing record), must not now certify a different block of
    // its own at the same height: its seats would have signed two blocks at one
    // height. A block whose Bitcoin anchor was replaced is left to the signing
    // gate below, which frees it only for a block on another Bitcoin branch.
    if (PosSigningSignedAt(tip->nHeight + 1)) return POS_PRODUCER_POLL_MS;

    // Due now: assemble, sign, submit. The remaining keys serve as committee
    // signers for the single-host committee case (none for committee = 1).
    std::vector<CKey> committee_keys;
    for (size_t i = 0; i < keys.size(); ++i) {
        if ((int)i != best_idx) committee_keys.push_back(keys[i]);
    }
    PosProduceResult res;
    std::string err;
    PosProduceError kind = PosProduceError::NONE;
    if (ProducePosBlock(m_chainman, m_mempool, m_chainparams, keys[best_idx], committee_keys, res, err, kind)) {
        LogPrintf("PoS producer: created block %s at height %d (rank %d, %d countersignature(s))\n",
                  res.hash.GetHex(), res.height, (int)res.rank, res.countersignatures);
    } else {
        LogPrint(BCLog::VALIDATION, "PoS producer: no block this round: %s\n", err);
    }
    return POS_PRODUCER_POLL_MS;
}

// --- Gossip committee --------------------------------------------------------

void PosProducer::FloodProposal(const CBlock& block)
{
    if (!m_connman) return;
    m_connman->ForEachNode([&](CNode* pnode) {
        m_connman->PushMessage(pnode, CNetMsgMaker(pnode->GetCommonVersion()).Make(NetMsgType::POSPROPOSAL, block));
    });
}

void PosProducer::FloodCompactProposal(const CBlock& block)
{
    if (!m_connman) return;
    PosCompactProposal compact = MakePosCompactProposal(block);
    m_connman->ForEachNode([&](CNode* pnode) {
        m_connman->PushMessage(pnode, CNetMsgMaker(pnode->GetCommonVersion()).Make(NetMsgType::POSCMPCTPROPOSAL, compact));
    });
}

std::shared_ptr<const CBlock> PosProducer::GetProposalBlock(const uint256& hash)
{
    std::lock_guard<std::mutex> lock(m_gossip_mutex);
    for (const auto& [leader, cand] : m_candidates) {
        if (cand.block->GetHash() == hash) return cand.block;
    }
    if (auto it = m_round_candidates.find(hash); it != m_round_candidates.end()) return it->second.second.block;
    return nullptr;
}

void PosProducer::FloodProposalSplit(const CBlock& a, const CBlock& b)
{
    if (!m_connman) return;
    int i = 0;
    m_connman->ForEachNode([&](CNode* pnode) {
        const CBlock& which = (i++ % 2 == 0) ? a : b;
        m_connman->PushMessage(pnode, CNetMsgMaker(pnode->GetCommonVersion()).Make(NetMsgType::POSPROPOSAL, which));
    });
}

void PosProducer::Wake()
{
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        m_wake = true;
    }
    m_cv.notify_all();
}

void PosProducer::FloodShare(const PosShare& share)
{
    if (!m_connman) return;
    m_connman->ForEachNode([&](CNode* pnode) {
        m_connman->PushMessage(pnode, CNetMsgMaker(pnode->GetCommonVersion()).Make(NetMsgType::POSSHARE, share));
    });
}

std::vector<PosShare> PosProducer::MakeLocalShares(const CBlock& block)
{
    std::vector<PosShare> out;
    CBlockIndex* prev;
    {
        LOCK(cs_main);
        prev = m_chainman.m_blockman.LookupBlockIndex(block.hashPrevBlock);
    }
    if (!prev) return out;
    const uint256 seed = PosSeedForChild(prev);
    const StakeRegistry& reg = StakeRegistry::GetInstance();
    const uint64_t total = PosTotalWeight(reg);
    const uint256 hash = block.GetHash();
    // Under the public fixed-size committee, membership is the deterministic
    // schedule prefix; the VRF proof still rides in the share (certificate
    // format) but no longer decides membership.
    std::set<CPubKey> public_committee;
    if (g_pos_public_committee) public_committee = PosPublicCommitteeSetAt(reg, seed, prev->nHeight + 1);
    for (const CKey& k : Keys()) {
        const CPubKey pub = k.GetPubKey();
        if (!PosIsEligibleStake(reg.GetWeight(pub))) continue;
        if (g_pos_public_committee && !public_committee.count(pub)) continue;
        auto proof = VrfProve(k, Span<const unsigned char>(seed.begin(), 32));
        if (!proof) continue;
        uint256 beta;
        if (!VrfVerify(pub, Span<const unsigned char>(seed.begin(), 32), *proof, beta)) continue;
        if (!g_pos_public_committee && !PosVrfIsCommitteeMember(beta, reg.GetWeight(pub), total)) continue;
        const std::vector<unsigned char> bls_seed = PosBlsSeedFromKey(k);
        auto bls_pub = BlsDerivePubKey(bls_seed);
        auto bls_pop = BlsProvePossession(bls_seed);
        auto share_sig = BlsSign(bls_seed, Span<const unsigned char>(hash.begin(), 32));
        if (!bls_pub || !bls_pop || !share_sig) continue;
        PosShare sh;
        sh.block_hash = hash;
        sh.pubkey = pub;
        sh.vrf_proof = *proof;
        sh.bls_pubkey = *bls_pub;
        sh.bls_pop = *bls_pop;
        sh.bls_share = *share_sig;
        out.push_back(std::move(sh));
    }
    return out;
}

void PosProducer::RecordCandidate(const std::shared_ptr<const CBlock>& block, const CPubKey& leader, const uint256& leader_beta, int height)
{
    // m_gossip_mutex held. One round set per height.
    if (height < m_round_height) return; // stale
    if (height > m_round_height) {
        ++m_collection_seq;
        m_round_height = height;
        // SEQUENTIA: the fetch book's entries for proposals that no longer build
        // on the tip go (their collection is over), with the marks pointing at them.
        for (auto it = m_fetches.begin(); it != m_fetches.end();) {
            it = it->second.parent != block->hashPrevBlock ? m_fetches.erase(it) : std::next(it);
        }
        for (auto it = m_source_marks.begin(); it != m_source_marks.end();) {
            std::deque<uint256>& marks = it->second;
            marks.erase(std::remove_if(marks.begin(), marks.end(), [&](const uint256& h) { return !m_fetches.count(h); }),
                        marks.end());
            it = marks.empty() ? m_source_marks.erase(it) : std::next(it);
        }
        m_candidates.clear();
        m_empty_origin_ms.reset();
        m_round_candidates.clear();
        m_round_store.PruneBelow((uint32_t)height);
        m_excluded.clear();
        m_invalid_blocks.clear();
        for (auto it = m_stale_proposals.begin(); it != m_stale_proposals.end();) {
            it = it->first.first < height ? m_stale_proposals.erase(it) : std::next(it);
        }
        m_anchor_deferred.clear();
        m_collected.clear();
        m_backed_hash.SetNull();
        m_backed_block.reset();
        m_signed_round = -1;
    }
    // A leader excluded for equivocation (proposing two blocks this height) is
    // never recorded — the committee backs neither of its blocks.
    if (m_excluded.count(leader)) return;
    const size_t max_members = (size_t)PosMaxCommitteeMembers();
    if (PosRoundCertsApply(m_chainparams.GetConsensus().hashGenesisBlock, height)) {
        // One proposal per (leader, anchor) (§6); the store has judged it.
        if (m_round_candidates.size() >= 8 * max_members) return;
        m_round_candidates.emplace(block->GetHash(), std::make_pair(leader, RoundCandidate{block, leader_beta,
                                                                 PosRoundOriginMs(block->GetBlockTime(), GetTimeMillis() + m_debug_round_skew_ms)}));
        return;
    }
    auto it = m_candidates.find(leader);
    if (it != m_candidates.end()) return;                       // already have this leader's block
    if (m_candidates.size() >= max_members) return;
    ++m_collection_seq;
    m_candidates.emplace(leader, RoundCandidate{block, leader_beta,
                                                PosRoundOriginMs(block->GetBlockTime(), GetTimeMillis() + m_debug_round_skew_ms)});
    m_empty_origin_ms.reset();
}

void PosProducer::DropCandidate(const CPubKey& leader)
{
    // m_gossip_mutex held.
    auto it = m_candidates.find(leader);
    if (it == m_candidates.end()) return;
    const int64_t origin_ms = it->second.origin_ms;
    m_candidates.erase(it);
    if (m_candidates.empty()) m_empty_origin_ms = origin_ms;
}

std::shared_ptr<const CBlock> PosProducer::BackedForRound(int r) const
{
    // m_gossip_mutex held. Candidates are ordered by (1) freshest Bitcoin anchor,
    // then (2) the leader's election key; the round-r leader is the (r+1)-th in
    // that order. The anchor-freshness preference (paper Principle 7, rule III)
    // keeps the tip tracking Bitcoin's tip: a proposal referencing a more recent
    // Bitcoin block is backed over a staler one, so producers are incentivised to
    // anchor fresh. In the common case all proposals carry the same (freshest)
    // anchor, so it reduces to a pure election among equally-fresh proposals.
    //
    // The election key is the fork-gated sortition: from pos_exprace_height the
    // exponential-race score (split-neutral, exactly stake-proportional); below
    // it, the legacy raw leader VRF (beta). Every node gates on the same height
    // (m_round_height, the block's own height) so all honest nodes converge on
    // the identical leader — a divergence here would split the committee.
    //
    // A collection can run more rounds than it has candidates (see
    // RoundsExhaustedAtMs); the order then starts over, giving each candidate
    // another round rather than leaving the extra rounds idle.
    //
    // Anchor freshness counts only up to the parent-chain height this node
    // knows (#286). A claimed anchor above it is either one this node has not
    // seen yet or one that does not exist; either way it ranks like an anchor
    // at that height, so claiming a higher one buys nothing, and the claim is
    // judged when the block is validated. A proposal whose anchor could not
    // be validated yet (m_anchor_deferred) is left out until this node's view
    // of the parent chain moves.
    if (r < 0) return nullptr;
    const std::vector<const RoundCandidate*> ordered = RankedCandidates(/*include_deferred=*/false);
    if (ordered.empty()) return nullptr;
    return ordered[r % (int)ordered.size()]->block;
}

std::vector<const PosProducer::RoundCandidate*> PosProducer::RankedCandidates(bool include_deferred) const
{
    // m_gossip_mutex held. The election order BackedForRound describes.
    std::vector<const RoundCandidate*> out;
    if (m_candidates.empty() && m_round_candidates.empty()) return out;

    const bool exprace = PosExpRaceActive(m_chainparams.GetConsensus(), m_round_height);
    const StakeRegistry& registry = StakeRegistry::GetInstance();
    const uint64_t total_weight = exprace ? PosTotalWeight(registry) : 0;
    const int parent_tip = m_parent_tip_seen;
    auto ranked_anchor = [parent_tip](const RoundCandidate* c) -> int64_t {
        const int64_t claimed = c->block->m_anchor_height;
        return parent_tip >= 0 ? std::min<int64_t>(claimed, parent_tip) : claimed;
    };

    struct Entry { const RoundCandidate* cand; arith_uint256 score; };
    std::vector<Entry> ordered;
    ordered.reserve(m_candidates.size());
    for (const auto& [leader, cand] : m_candidates) {
        if (!include_deferred && (m_anchor_deferred.count(leader) || (cand.block && m_invalid_blocks.count(cand.block->GetHash())))) continue;
        arith_uint256 score;
        if (exprace) score = PosVrfScoreExp(cand.beta, registry.GetWeight(leader), total_weight);
        ordered.push_back({&cand, score});
    }
    for (const auto& [hash, lc] : m_round_candidates) {
        if (!include_deferred && (m_anchor_deferred.count(lc.first) || m_invalid_blocks.count(hash))) continue;
        if (m_excluded.count(lc.first)) continue;
        arith_uint256 score;
        if (exprace) score = PosVrfScoreExp(lc.second.beta, registry.GetWeight(lc.first), total_weight);
        ordered.push_back({&lc.second, score});
    }
    std::sort(ordered.begin(), ordered.end(),
              [exprace, include_deferred, &ranked_anchor](const Entry& a, const Entry& b) {
                  if (!include_deferred) {
                      const int64_t anchor_a = ranked_anchor(a.cand), anchor_b = ranked_anchor(b.cand);
                      if (anchor_a != anchor_b) return anchor_a > anchor_b; // fresher anchor first when picking what to back
                  }
                  if (exprace) {
                      if (a.score != b.score) return a.score < b.score;   // exp-race: lowest weighted score
                  } else if (a.cand->beta != b.cand->beta) {
                      return a.cand->beta < b.cand->beta;                 // legacy: lowest raw VRF
                  }
                  if (include_deferred && a.cand->origin_ms != b.cand->origin_ms) {
                      return a.cand->origin_ms < b.cand->origin_ms;       // earliest stamp first so later proposals cannot move schedule
                  }
                  return a.cand->block->GetHash() < b.cand->block->GetHash();
              });
    out.reserve(ordered.size());
    for (const Entry& e : ordered) out.push_back(e.cand);
    return out;
}

int64_t PosProducer::WindowMs() const
{
    return m_window_override_ms > 0 ? m_window_override_ms : 500 + 25 * (int64_t)g_pos_committee_size;
}

int64_t PosProducer::AnswerMs() const
{
    // A quarter of the collection window, so that a silent first announcer
    // leaves time to ask the next one, and at least three more, before the
    // window closes; never under 150 ms (a round trip across the network) nor
    // over 1,000 ms.
    return std::clamp<int64_t>(WindowMs() / 4, POS_PROPOSAL_FETCH_ANSWER_MIN_MS, POS_PROPOSAL_FETCH_ANSWER_MAX_MS);
}

int64_t PosProducer::RoundMs() const
{
    return m_round_override_ms > 0 ? m_round_override_ms : 700 + 35 * (int64_t)g_pos_committee_size;
}

int PosProducer::RoundsPerCollection() const
{
    // m_gossip_mutex held. A fixed count, the committee size, rather than the
    // number of candidates this node happens to hold: candidate sets can differ
    // between nodes (a proposal lost or late, a block one node found invalid,
    // an equivocator not yet exposed everywhere), and an end that moved with
    // them would let one node restart and re-propose while its peers were still
    // a round or more inside the old collection — where a second block from
    // the same leader is equivocation. More candidates than members (possible
    // under private sortition) each still get their round.
    return std::max<int>(g_pos_committee_size, (int)m_candidates.size());
}

std::optional<int64_t> PosProducer::RoundsExhaustedAtMs(int height) const
{
    // m_gossip_mutex held.
    if (m_round_height != height) return std::nullopt;
    const std::optional<int64_t> origin = ScheduleOriginMs();
    if (!origin) return std::nullopt; // no candidate at all: nothing is scheduled yet
    return *origin + WindowMs() + (int64_t)RoundsPerCollection() * RoundMs();
}

std::optional<int64_t> PosProducer::ScheduleOriginMs() const
{
    // m_gossip_mutex held. The schedule starts at the stamp of the first
    // candidate in the election order, counting the candidates this node has
    // left aside because it cannot verify their anchor on its view of Bitcoin.
    //
    // Leaving a proposal aside is a judgement of this node's view of the
    // parent chain, and members' views differ for a while around a Bitcoin
    // reorganization: one member still backs round 0's candidate while
    // another has left it aside. If the schedule followed only what this node
    // can back, the two would time the collection from different stamps; the
    // later one would then take the earlier one's timely re-proposal, which
    // arrives before its own collection has run out, for a second block from
    // the same leader and exclude an honest member. So leaving a proposal
    // aside decides only what this node signs, never when its rounds run: a
    // member keeps timing the collection from round 0's candidate after it
    // leaves that candidate aside, and a collection whose every candidate is
    // left aside still runs out on time and restarts, so the members propose
    // again on Bitcoin's chain as it then is.
    //
    // An equivocating leader's proposal is dropped from the candidates and the
    // schedule moves to the next one: equivocation evidence is relayed to every
    // member, whereas keeping an equivocator's stamp would let it split the
    // schedule by the gap between its two blocks' stamps. A proposal rejected
    // as invalid (m_invalid_blocks) stays in m_candidates/m_round_candidates
    // for the schedule just like a deferred proposal, and RankedCandidates(true)
    // orders strictly by view-independent election score (ignoring local
    // m_parent_tip_seen), so members with different Bitcoin-anchor views share
    // the exact schedule origin (#419).
    const std::vector<const RoundCandidate*> ordered = RankedCandidates(/*include_deferred=*/true);
    if (!ordered.empty()) return ordered.front()->origin_ms;
    return m_empty_origin_ms; // collection whose last candidate was dropped still runs out and restarts
}

std::vector<uint256> PosProducer::RestartCollection(int height, int64_t now)
{
    // m_gossip_mutex held. Every node reaches this at the same instant (the
    // exhausted schedule is derived from shared data), so all of them re-propose
    // together, at the next whole second after it — the same second everywhere,
    // which keeps the re-proposals' timestamps, and so the new schedule, common.
    const std::optional<int64_t> exhausted = RoundsExhaustedAtMs(height);
    LogPrintf("PoS gossip: no certificate at height %d after %d round(s) — restarting collection\n",
              height, RoundsPerCollection());
    ++m_collection_seq;
    m_propose_at_height = height;
    m_propose_at_ms = ((exhausted.value_or(now) + 999) / 1000) * 1000;
    m_round_height = 0;
    m_candidates.clear();
    m_empty_origin_ms.reset();
    for (auto it = m_stale_proposals.begin(); it != m_stale_proposals.end();) {
        it = it->first.first <= height ? m_stale_proposals.erase(it) : std::next(it);
    }
    m_anchor_deferred.clear();
    m_invalid_blocks.clear();
    m_collected.clear();
    m_backed_hash.SetNull();
    m_backed_block.reset();
    m_signed_round = -1;
    // Re-arm our own proposal: restarting collection only helps if producers
    // actually re-seed, and Step()'s once-per-height gate (m_proposed_height)
    // would otherwise keep every node mute at this height forever — no round
    // ever forms again and the escaping-stall valve, being only a quorum
    // relaxation on an existing proposal, has nothing to fire on: a permanent
    // liveness deadlock. The re-proposal is safe: the share-lock arms still
    // gate what we SIGN, and RecordCandidate re-clears the per-height
    // exclusions when the re-seeded round arrives.
    m_proposed_height = 0;
    m_holding_disk_proposal = false;
    m_disk_proposal_logged_height = 0;
    // The share-lock outlives the restart: a block we share-signed here may
    // still certify, and every re-proposal is a rival of it. Start its grace
    // now rather than at our first wish to sign in the re-seeded round. Left
    // to that wish, the grace would run from a different instant on each node
    // — whoever signed last in the abandoned rounds waits longest — so locked
    // members would sign the re-seeded round's blocks one round apart and
    // split again, round after round. Started here, every locked member's
    // grace ends together, inside the re-seeded round 0.
    return PosSigningRestartGrace(height, PosSigningSteadyMs());
}

//! The earliest stamp consensus allows a proposal of a leader whose election
//! slot is `slot`: its slot gate after the parent, the median time past + 1,
//! and the minimum spacing where it is active.
static int64_t GossipStampFloor(const Consensus::Params& cparams, const CBlockIndex* tip,
                                int64_t median_time_past, int height, uint64_t slot)
{
    int64_t floor = std::max<int64_t>((int64_t)tip->nTime + PosSlotGateSeconds(cparams, height, slot),
                                      median_time_past + 1);
    if (cparams.PosBlockSpacingActiveAt(height)) {
        floor = std::max<int64_t>(floor, (int64_t)tip->nTime + cparams.pos_block_spacing);
    }
    return floor;
}

bool PosProducer::ProposeGossip(const CKey& leader_key)
{
    int height = 0;
    const int next_height = WITH_LOCK(cs_main, return m_chainman.ActiveChain().Height()) + 1;
    // A member that signed or certified a block here whose anchor Bitcoin
    // replaced can sign only a block on another Bitcoin branch, so its own
    // rebuild anchors at the best tip, past any contest back-off.
    const uint256 daemon_tip = MainchainLastTip(); // read before the block is anchored
    const AnchorAtBestTipScope at_best_tip(PosSigningLostAnchorAt(next_height));
    auto block = BuildUnsignedBlsBlock(m_chainman, m_mempool, m_chainparams, leader_key, height);
    if (!block) {
        LogPrint(BCLog::VALIDATION, "PoS gossip: failed to build a proposal\n");
        return true;
    }
    // The leader's own election slot at this height, for the log (a test reads
    // it to tell which member ranked first) and for -posbyzantinestampfloor.
    CBlockIndex* parent_idx;
    {
        LOCK(cs_main);
        parent_idx = m_chainman.m_blockman.LookupBlockIndex(block->hashPrevBlock);
    }
    uint64_t own_slot = 0;
    if (parent_idx) {
        const StakeRegistry& reg = StakeRegistry::GetInstance();
        const uint256 seed = PosSeedForChild(parent_idx);
        auto proof = ExtractPosVrfProof(*block);
        uint256 lbeta;
        const uint64_t weight = reg.GetWeight(leader_key.GetPubKey());
        if (proof && weight > 0 && VrfVerify(leader_key.GetPubKey(), Span<const unsigned char>(seed.begin(), 32), *proof, lbeta)) {
            const Consensus::Params& cparams = m_chainparams.GetConsensus();
            const uint64_t total_weight = PosTotalWeight(reg);
            own_slot = PosExpRaceActive(cparams, height) ? PosVrfSlotExp(lbeta, weight, total_weight)
                                                          : PosVrfSlot(lbeta, weight, total_weight);
        }
    }
    if (m_byzantine_stamp_floor_set && parent_idx) {
        // Fault injection: a stamp exactly `m_byzantine_stamp_floor` seconds from
        // the earliest time consensus allows this proposal (-1 is one second
        // below it, 0 is at it).
        const int64_t mtp = WITH_LOCK(cs_main, return parent_idx->GetMedianTimePast());
        const int64_t floor = GossipStampFloor(m_chainparams.GetConsensus(), parent_idx, mtp, height, own_slot);
        block->nTime = (uint32_t)(floor + m_byzantine_stamp_floor);
        LogPrintf("PoS gossip: BYZANTINE stamping proposal at height %d with time %d, %d s from the consensus floor %d (election slot %d)\n",
                  height, (int64_t)block->nTime, m_byzantine_stamp_floor, floor, own_slot);
    }
    if (m_byzantine_backdate_s > 0) {
        // Fault injection: a stamp earlier than consensus allows. Cheap checks
        // pass (the VRF proof does not cover the stamp), so only the stamp
        // floor in OnProposal keeps it out of the round schedule.
        CBlockIndex* parent;
        {
            LOCK(cs_main);
            parent = m_chainman.m_blockman.LookupBlockIndex(block->hashPrevBlock);
        }
        if (parent) {
            // A second earlier on every proposal, so a re-proposal is never a
            // copy that peers drop as already seen.
            block->nTime = (uint32_t)std::max<int64_t>(1, (int64_t)parent->nTime - m_byzantine_backdate_s - (m_byzantine_backdates++ % 3600));
            LogPrintf("PoS gossip: BYZANTINE stamping proposal at height %d with time %d, %d s before its parent (election slot %d)\n",
                      height, (int64_t)block->nTime, m_byzantine_backdate_s, own_slot);
        }
    }
    // The leader authorises its block by signing the (member-independent) hash,
    // and ships that signature inside the proposal — staged in the otherwise-empty
    // proof solution, which is excluded from the hash — so any node that later
    // gathers a quorum of shares can assemble the certificate without us.
    // From the round-certificate height (§6) a leader keeps one proposal per
    // (height, parent, anchor): back on an anchor it already proposed on, its
    // daemon having returned there, it sends the stored one again.
    const bool round_height = PosRoundCertsApply(m_chainparams.GetConsensus().hashGenesisBlock, height);
    if (round_height && !PosFinalityActiveAt(height)) {
        std::shared_ptr<const CBlock> stored;
        {
            std::lock_guard<std::mutex> lock(m_gossip_mutex);
            if (auto it = m_own_round_proposals.find({height, block->hashPrevBlock, block->m_anchor_hash}); it != m_own_round_proposals.end()) stored = it->second;
        }
        if (stored) {
            LogPrintf("PoS gossip: proposing again stored block %s at height %d (anchor %s)\n", stored->GetHash().GetHex(), height,
                      block->m_anchor_hash.GetHex().substr(0, 16));
            FloodProposal(*stored);
            FloodCompactProposal(*stored);
            return true;
        }
    }
    const bool activated = PosFinalityActiveAt(height);
    if (activated) {
        bool taken = false;
        if (!PosSaveProposal(m_chainman,*block,leader_key,taken)) {
            if (taken) {
                std::lock_guard<std::mutex> lock(m_gossip_mutex);
                m_taken_slots.Add(block->hashPrevBlock, daemon_tip, block->m_anchor_hash, leader_key.GetPubKey(), PosSigningSteadyMs());
            }
            return false;
        }
    } else {
        std::vector<unsigned char> leader_sig;
        if (!leader_key.Sign(block->GetHash(), leader_sig)) {
            LogPrint(BCLog::VALIDATION, "PoS gossip: failed to sign proposal\n");
            return true;
        }
        block->proof.solution = CScript() << leader_sig;
    }
    const uint256 hash = block->GetHash();
    // The signing record (pos_signing_record.h): the proposal is recorded
    // before it can leave, whether flooded or assembled into a certificate.
    const auto record = [&](const CBlock& b) {
        if (activated) return false;
        // At a round height the entry is the stored proposal on its anchor (kind 12).
        PosSigningGate gate(round_height ? PosSigningRoundEntryFor(PosSignKind::STORED_PROPOSAL, height, b.hashPrevBlock, 0, b.GetHash(),
                                                                   b.m_anchor_height, b.m_anchor_hash, leader_key.GetPubKey())
                                         : PosSigningEntryFor(PosSignKind::PROPOSAL, b, height, {leader_key.GetPubKey()}),
                            PosSigningSteadyMs());
        if (!gate.Allowed()) {
            LogPrintf("PoS gossip: not proposing at height %d: %s\n", height, gate.Check().why);
            return false;
        }
        const PosSignRecordResult rec = gate.Record();
        if (rec == PosSignRecordResult::OK) return true;
        if (rec == PosSignRecordResult::RETRYABLE_CONFLICT) {
            LogPrintf("PoS gossip: not proposing at height %d: concurrent certificate or chain-state change; retrying\n", height);
        } else {
            LogPrintf("PoS gossip: not proposing at height %d: %s\n", height, POS_SIGNING_RECORD_WRITE_ERROR);
        }
        return false;
    };
    if (!activated && !record(*block)) return false;
    uint256 own_beta;
    {
        CBlockIndex* prev;
        {
            LOCK(cs_main);
            prev = m_chainman.m_blockman.LookupBlockIndex(block->hashPrevBlock);
        }
        if (prev) {
            const uint256 seed = PosSeedForChild(prev);
            auto pr = VrfProve(leader_key, Span<const unsigned char>(seed.begin(), 32));
            if (pr) VrfVerify(leader_key.GetPubKey(), Span<const unsigned char>(seed.begin(), 32), *pr, own_beta);
        }
    }
    const auto remember_own_proposal = [&](const CBlockHeader& hdr) {
        const uint256 cid = PosGossipContentId(hdr);
        m_seen_proposals.insert(cid);
        if (m_seen_proposals.size() > 20000) {
            m_seen_proposals.clear();
            m_seen_proposals.insert(cid);
        }
    };
    const auto rollback_own_proposal = [&]() {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        m_seen_proposals.erase(PosGossipContentId(*block));
        DropCandidate(leader_key.GetPubKey());
    };
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        remember_own_proposal(*block);
        RecordCandidate(block, leader_key.GetPubKey(), own_beta, height);
        if (round_height) {
            for (auto it = m_own_round_proposals.begin(); it != m_own_round_proposals.end();) {
                it = std::get<0>(it->first) < height ? m_own_round_proposals.erase(it) : std::next(it);
            }
            m_own_round_proposals[{height, block->hashPrevBlock, block->m_anchor_hash}] = block;
        }
    }

    if (m_byzantine_equivocate) {
        // Fault injection: build a second, different valid block (later nTime →
        // different hash, same leader/VRF), re-sign it, and send the two blocks to
        // disjoint halves of the committee to split it. We also contribute no
        // shares (below), so neither half can reach a quorum — exactly the
        // present-but-failing leader the round-robin must route around.
        auto block_b = std::make_shared<CBlock>(*block);
        block_b->nTime += 1;
        block_b->proof.solution = CScript();
        std::vector<unsigned char> sig_b;
        if (leader_key.Sign(block_b->GetHash(), sig_b)) {
            block_b->proof.solution = CScript() << sig_b;
            if (!record(*block_b)) {
                rollback_own_proposal();
                return false;
            }
            {
                std::lock_guard<std::mutex> lock(m_gossip_mutex);
                remember_own_proposal(*block_b);
            }
            LogPrintf("PoS gossip: BYZANTINE equivocating %s / %s at height %d\n",
                      hash.GetHex(), block_b->GetHash().GetHex(), height);
            FloodProposalSplit(*block, *block_b);
            return true;
        }
    }

    if (m_byzantine_fake_anchor > 0) {
        // Fault injection (#286): claim an anchor far above the real one, at a
        // hash the parent chain does not have. Cheap checks pass, so it is
        // recorded as a candidate everywhere; the ranking must not prefer it.
        auto fake = std::make_shared<CBlock>(*block);
        fake->m_anchor_height += m_byzantine_fake_anchor;
        fake->m_anchor_hash = GetRandHash();
        fake->proof.solution = CScript();
        std::vector<unsigned char> sig_fake;
        if (leader_key.Sign(fake->GetHash(), sig_fake)) {
            fake->proof.solution = CScript() << sig_fake;
            if (!record(*fake)) {
                rollback_own_proposal();
                return false;
            }
            {
                std::lock_guard<std::mutex> lock(m_gossip_mutex);
                remember_own_proposal(*fake);
            }
            LogPrintf("PoS gossip: BYZANTINE proposing block %s at height %d with fake anchor %s at height %u\n",
                      fake->GetHash().GetHex(), height, fake->m_anchor_hash.GetHex(), fake->m_anchor_height);
            FloodCompactProposal(*fake);
            return true;
        }
    }

    if (m_byzantine_invalid) {
        // Fault injection: propose a consensus-invalid block (a second coinbase →
        // bad-cb-multiple). Cheap checks (VRF, leader signature) pass, so it is
        // recorded as a candidate; lazy validation must reject it at sign time and
        // exclude the leader.
        // The second coinbase differs from the first and the commitments are
        // made again, so the body matches its header: the block is invalid in
        // its content (bad-cb-multiple), the leader's fault, not a body its
        // header does not bind. It replaces the genuine one among this node's
        // candidates, so the node serves it to members that ask for its body.
        auto bad = std::make_shared<CBlock>(*block);
        CMutableTransaction second{*bad->vtx[0]};
        second.vin[0].scriptSig << OP_TRUE;
        bad->vtx.push_back(MakeTransactionRef(std::move(second)));
        if (GetWitnessCommitmentIndex(*bad) != NO_WITNESS_COMMITMENT) {
            node::RegenerateCommitments(*bad, m_chainman);
        } else {
            bad->hashMerkleRoot = BlockMerkleRoot(*bad);
        }
        bad->proof.solution = CScript();
        std::vector<unsigned char> sig_bad;
        if (leader_key.Sign(bad->GetHash(), sig_bad)) {
            bad->proof.solution = CScript() << sig_bad;
            if (!record(*bad)) {
                rollback_own_proposal();
                return false;
            }
            {
                std::lock_guard<std::mutex> lock(m_gossip_mutex);
                remember_own_proposal(*bad);
                m_candidates.erase(leader_key.GetPubKey());
                RecordCandidate(bad, leader_key.GetPubKey(), own_beta, height);
            }
            LogPrintf("PoS gossip: BYZANTINE proposing invalid block %s at height %d\n", bad->GetHash().GetHex(), height);
            FloodCompactProposal(*bad);
            return true;
        }
    }

    LogPrintf("PoS gossip: proposing block %s at height %d (election slot %d)\n", hash.GetHex(), height, own_slot);
    FloodCompactProposal(*block);
    return true;
}

//! The seats (or, off the public committee, the members) holding a share in
//! the collection. m_gossip_mutex held.
int PosProducer::CollectedSeats(const CBlockIndex* tip, int height) const
{
    if (!g_pos_public_committee) return (int)m_collected.size();
    std::set<CPubKey> signers;
    for (const auto& [pub, sh] : m_collected) signers.insert(pub);
    return PublicSeatsOf(StakeRegistry::GetInstance(), PosSeedForChild(tip), height, signers);
}

//! The block `backed` with a certificate from the shares collected for it, or
//! nullptr. On success the collection is emptied, so it is not assembled
//! twice. m_gossip_mutex held.
std::shared_ptr<CBlock> PosProducer::AssembleCollected(const CBlock& backed, const CBlockIndex* tip, int height, size_t& members_n)
{
    CScript::const_iterator pc = backed.proof.solution.begin();
    opcodetype op;
    std::vector<unsigned char> leader_sig;
    if (!backed.proof.solution.GetOp(pc, op, leader_sig) || leader_sig.empty()) return nullptr;
    std::vector<PosBlsMember> members;
    std::vector<std::vector<unsigned char>> shares;
    for (const auto& [pub, sh] : m_collected) {
        PosBlsMember m;
        m.pubkey = pub;
        m.proof = sh.vrf_proof;
        m.bls_pubkey = sh.bls_pubkey;
        m.bls_pop = sh.bls_pop;
        members.push_back(std::move(m));
        shares.push_back(sh.bls_share);
    }
    auto agg = BlsAggregate(shares);
    if (!agg) return nullptr;
    auto final_block = std::make_shared<CBlock>(backed);
    if (g_pos_public_committee) {
        // Bitfield certificate (impl spec Option A phase 2).
        const StakeRegistry& reg = StakeRegistry::GetInstance();
        std::set<CPubKey> signers;
        for (const PosBlsMember& m : members) signers.insert(m.pubkey);
        final_block->proof.solution = BuildPublicCertificate(leader_sig, *agg, reg, PosSeedForChild(tip), height, signers);
    } else {
        final_block->proof.solution = BuildPosBlsSolution(leader_sig, *agg, members);
    }
    members_n = members.size();
    m_collected.clear();   // assembled; do not re-assemble until the tip advances
    m_backed_hash.SetNull();
    m_backed_block.reset();
    return final_block;
}

//! The round state of the height being collected, as after a parent-chain
//! rollback: this member proposes again and the next proposals seed a new
//! collection. Nothing of the signing record (the share-lock and what each
//! signed block still binds) is touched, so the record still decides every
//! signature. m_gossip_mutex held.
void PosProducer::ResetRound()
{
    ++m_collection_seq;
    m_round_height = 0;
    m_proposed_height = 0;
    m_holding_disk_proposal = false;
    m_disk_proposal_logged_height = 0;
    m_propose_at_height = 0;
    m_candidates.clear();
    m_round_candidates.clear();
    m_empty_origin_ms.reset();
    m_collected.clear();
    m_excluded.clear();
    m_invalid_blocks.clear();
    m_anchor_deferred.clear();
    m_backed_hash.SetNull();
    m_backed_block.reset();
    m_signed_round = -1;
    m_refusal_logged_round = -1;
}

//! Submit an assembled block and, when it satisfies full quorum, flood its certificate. Whether it was accepted.
bool PosProducer::SubmitAssembled(const std::shared_ptr<CBlock>& final_block,
                                  int height,
                                  int round_index,
                                  size_t members_n,
                                  int signer_units,
                                  bool carries_quorum)
{
    const uint256 final_hash = final_block->GetHash();
    if (m_chainman.ProcessNewBlock(m_chainparams, final_block, /*force_processing=*/true, nullptr)) {
        LogPrintf("PoS gossip: certified block %s at height %d (round %d, %d committee member(s))\n",
                  final_hash.GetHex(), height, round_index, (int)members_n);
        int active_tip_height = -1;
        bool verified_quorum = false;
        const CBlockHeader submitted_hdr = final_block->GetBlockHeader();
        int actual_signers = 0;
        if (carries_quorum) {
            bool header_ok = false;
            if (g_pos_bls && g_pos_committee_size > 1) {
                header_ok = ParsePosCertHeader(submitted_hdr, m_chainparams.GetConsensus(), actual_signers);
            } else {
                actual_signers = PosCertificateMembers(submitted_hdr, height);
                if (actual_signers <= 0) actual_signers = (int)members_n;
                header_ok = !submitted_hdr.proof.solution.empty() && actual_signers > 0;
            }
            if (header_ok) {
                LOCK(cs_main);
                active_tip_height = m_chainman.ActiveChain().Height();
                if (const CBlockIndex* pindex = m_chainman.m_blockman.LookupBlockIndex(final_hash)) {
                    int req_quorum = -1;
                    if (pindex->pprev) {
                        req_quorum = pindex->pprev->m_pos_child_quorum;
                        if (req_quorum <= 0) {
                            if (!g_pos_public_committee) {
                                req_quorum = PosSlotQuorum(StakeRegistry::GetInstance());
                            } else if (m_chainman.ActiveChain().Tip() == pindex->pprev) {
                                req_quorum = PosSlotQuorumAt(StakeRegistry::GetInstance(), height);
                            } else if (PosRoundCertsActiveAt(m_chainparams.GetConsensus().hashGenesisBlock, height)) {
                                if (const auto rec = PosRoundCommitteeOf(pindex->pprev->GetBlockHash())) {
                                    req_quorum = rec->quorum;
                                }
                            }
                        }
                    }
                    if (req_quorum > 0) {
                        verified_quorum = actual_signers >= req_quorum;
                    } else if (pindex->pprev && pindex->m_pos_cert_known &&
                               (int)pindex->m_pos_countersigs == actual_signers) {
                        verified_quorum = pindex->m_pos_certified;
                    }
                }
            }
        }
        // Only record and broadcast as a quorum POSCERT when the actual submitted header
        // satisfies full quorum (never let an upgraded block index promote a sub-quorum header).
        if (verified_quorum) {
            if (PosUpgradeCertificate(m_chainman, submitted_hdr)) {
                BlockValidationState state;
                if (!m_chainman.ActiveChainstate().ActivateBestChain(state)) {
                    LogPrintf("PoS: fork choice after assembled certificate upgrade failed: %s\n", state.ToString());
                }
            }
            {
                std::lock_guard<std::mutex> lock(m_gossip_mutex);
                RecordCertifiedLocked(final_hash, height, submitted_hdr, active_tip_height);
            }
            PosCertificateService::GetInstance().NoteLocalCertificate(
                submitted_hdr, height, actual_signers, active_tip_height);
            BroadcastCertificate(submitted_hdr);
        }
        return true;
    }
    LogPrint(BCLog::VALIDATION, "PoS gossip: assembled block %s was not accepted\n", final_hash.GetHex());
    return false;
}

bool PosProducer::AssembleAtQuorum(const CBlock& backed, const CBlockIndex* tip, int height, int round_index)
{
    std::shared_ptr<CBlock> final_block;
    size_t members_n = 0;
    int signer_units = 0;
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        const int quorum = PosSlotQuorumAt(StakeRegistry::GetInstance(), height);
        const int seats = CollectedSeats(tip, height);
        if (m_round_height == height && m_backed_hash == backed.GetHash() && seats >= quorum) {
            signer_units = seats;
            final_block = AssembleCollected(backed, tip, height, members_n);
        }
    }
    if (!final_block) return false;
    return SubmitAssembled(final_block, height, round_index, members_n, signer_units, /*carries_quorum=*/true);
}

bool PosProducer::AssembleEndedRound(const std::shared_ptr<const CBlock>& block, const CBlockIndex* tip, int height, int round_index)
{
    // Escaping stall (paper §i.5): when the chain has stalled — the parent
    // anchor advanced >= POS_ESCAPING_STALL_ANCHOR_GAP since the block's parent
    // — consensus accepts a sub-quorum (down to 1-member) block (validation.cpp).
    // The producer uses that relaxation only for a block that had its round and
    // did not reach a quorum: a block assembled from the first share would go
    // out on one signature with the whole committee online, which is what a
    // rebuild anchored at the tip after a deep Bitcoin reorganization would
    // otherwise do. This also lets a lone genesis founder bring up the chain
    // from a single staking output, one round later than a quorum would.
    if (!g_con_bitcoin_anchor || !PosEscapingStallAllowed(tip->m_anchor_height, block->m_anchor_height)) return false;
    // Consensus also requires the parent-chain median-time gap (anchor.h,
    // incident 2026-07-17), or the block is rejected network-wide. Below the
    // activation height CheckEscapingStallMtpGap returns ALLOWED itself.
    if (CheckEscapingStallMtpGap(tip->m_anchor_hash, block->m_anchor_hash, height,
                                 /*record_unverified=*/false) != EscapeStallTimeVerdict::ALLOWED) {
        return false;
    }
    std::shared_ptr<CBlock> final_block;
    size_t members_n = 0;
    int signer_units = 0;
    bool carries_quorum = false;
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        if (m_round_height != height || m_backed_hash != block->GetHash() || m_collected.empty()) return false;
        signer_units = CollectedSeats(tip, height);
        carries_quorum = (signer_units >= PosSlotQuorumAt(StakeRegistry::GetInstance(), height));
        final_block = AssembleCollected(*block, tip, height, members_n);
    }
    if (!final_block) return false;
    if (SubmitAssembled(final_block, height, round_index, members_n, signer_units, carries_quorum)) return true;
    // Refused. Why, on this node's view of Bitcoin now: the same validation,
    // asked again for its reason (ProcessNewBlock gives only the refusal).
    std::string reason;
    {
        LOCK(cs_main);
        CBlockIndex* now_tip = m_chainman.ActiveChain().Tip();
        if (now_tip && now_tip->GetBlockHash() == final_block->hashPrevBlock) {
            BlockValidationState state;
            if (!TestBlockValidity(state, m_chainparams, m_chainman.ActiveChainstate(), *final_block, now_tip,
                                   /*fCheckPOW=*/false, /*fCheckMerkleRoot=*/true)) {
                reason = state.GetRejectReason();
            }
        }
    }
    // Its anchor is confirmed off Bitcoin's best chain (`anchor-stale`):
    // Bitcoin replaced it during the round. (A local daemon outage or lagging
    // view, `anchor-unverifiable` / `anchor-unknown`, is not a confirmed
    // replacement and leaves the collection intact.) The block cannot go out,
    // and every other block of this collection was proposed before Bitcoin
    // moved, so waiting for the collection to run out (up to its whole
    // length) gains nothing. Start the height again now, as after a parent-
    // chain rollback: this member proposes again, at Bitcoin's best tip (it
    // signed a block whose anchor is lost here), and the signing record still
    // frees it only for a block that cannot share a Bitcoin history with the
    // one it signed. Any other refusal changes nothing: the next round's
    // block is backed as before.
    if (reason == "anchor-stale") {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        if (m_round_height == height) {
            LogPrintf("PoS gossip: block %s assembled below quorum at height %d was refused (%s); starting the height again\n",
                      final_block->GetHash().GetHex(), height, reason);
            ResetRound();
        }
    }
    return false;
}

bool PosProducer::RoundBlockValid(const CBlock& block)
{
    LOCK(cs_main);
    CBlockIndex* tip = m_chainman.ActiveChain().Tip();
    if (!tip || block.hashPrevBlock != tip->GetBlockHash()) return false;
    // A verdict holds only under the Bitcoin view it was reached under: the
    // key carries the parent chain's tip as the anchor watcher last saw it.
    const auto key = std::make_tuple(tip->GetBlockHash(), block.GetHash(), MainchainLastTip());
    if (auto it = m_round_valid.find(key); it != m_round_valid.end()) return it->second;
    BlockValidationState state;
    const bool valid = TestBlockValidity(state, m_chainparams, m_chainman.ActiveChainstate(), block, tip,
                                         /*fCheckPOW=*/false, /*fCheckMerkleRoot=*/true);
    // A refusal that is only provisional (an anchor this node cannot verify
    // yet) is never kept: the block is judged again once the view catches up.
    if (!valid && PosAnchorRejectIsProvisional(state.GetRejectReason())) return false;
    if (m_round_valid.size() > 1000) m_round_valid.clear();
    m_round_valid[key] = valid;
    return valid;
}

std::optional<PosBoundBlock> PosRoundArmRival(const CBlockIndex* tip, int64_t now_ms, int64_t round_ms, bool anchoring,
                                              const std::function<bool()>& parent_final, const std::function<bool()>& evidence)
{
    // The block this member signed (precommitted, escape-signed or, below the
    // round height, shared) at the parent's height, other than the parent, that
    // still binds: its anchor stands or is undecided, and it has not escaped. A
    // block whose anchor Bitcoin replaced frees the member for a parent that
    // cannot share a Bitcoin history with it (R1's tests), judged by the
    // parent's anchor, which every block built on it extends.
    // A damaged record entry is to count here too, as a precommit on an unknown
    // block at each height it covers: the recovery package's, through
    // PosSigningBoundAt (pos_signing_record.cpp, ReportDamaged). The
    // share-lock's escape (a query and a silent round) frees nothing here: §12
    // names the arm's releases in full, all keyed on the parent chain.
    const std::optional<PosBoundBlock> rival = PosSigningRoundArmBound(tip->nHeight, tip->GetBlockHash(), tip->m_anchor_height,
                                                                       tip->m_anchor_hash, now_ms);
    if (!rival) return std::nullopt;
    // The releases (PosRoundArmHolds): the parent final here; its escaping-stall
    // evidence (its anchor three Bitcoin blocks and 600 s of median time past
    // its own parent's); without anchoring, today's grace of two rounds.
    const bool final_here = !rival->undecided && parent_final();
    const bool stall = !rival->undecided && !final_here && anchoring && evidence();
    const bool grace = now_ms - rival->grace_start_ms >= 2 * round_ms;
    if (!PosRoundArmHolds(true, rival->undecided, final_here, anchoring, stall, grace)) return std::nullopt;
    return rival;
}

PosRoundOwnVoteParts PosRoundGateParts(PosSigningGate& gate, int height, uint32_t round, PosVoteKind kind)
{
    PosRoundOwnVoteParts parts;
    parts.allowed = [&gate] { return gate.Allowed(); };
    parts.record = [&gate, height] {
        const PosSignRecordResult rec = gate.Record();
        if (rec == PosSignRecordResult::OK) return true;
        if (rec == PosSignRecordResult::WRITE_ERROR) {
            LogPrintf("PoS rounds: not voting at height %d: %s\n", height, POS_SIGNING_RECORD_WRITE_ERROR);
        } else {
            LogPrintf("PoS rounds: not voting at height %d: signing state changed before durability barrier completed\n", height);
        }
        return false;
    };
    parts.withhold = [&gate, height, round, kind] {
        LogPrint(BCLog::VALIDATION, "PoS rounds: %s at height %d round %u recorded and withheld (not sent)\n",
                 kind == PosVoteKind::PREVOTE ? "prevote" : kind == PosVoteKind::PRECOMMIT ? "precommit" : "escape signature", height, round);
        if (!gate.Withhold()) LogPrintf("PoS rounds: the withheld mark at height %d: %s\n", height, POS_SIGNING_RECORD_WRITE_ERROR);
    };
    return parts;
}

bool PosProducer::RoundArmHolds(const CBlockIndex* tip, int64_t now_ms)
{
    const std::optional<PosBoundBlock> rival = PosRoundArmRival(
        tip, now_ms, RoundMs(), g_con_bitcoin_anchor, [&] { return PosIsImmediatelyFinal(m_chainman, tip); },
        [&] {
            return tip->pprev && PosEscapingStallAllowed(tip->pprev->m_anchor_height, tip->m_anchor_height) &&
                   CheckEscapingStallMtpGap(tip->pprev->m_anchor_hash, tip->m_anchor_hash, tip->nHeight,
                                            /*record_unverified=*/false) == EscapeStallTimeVerdict::ALLOWED;
        });
    if (!rival) return false;
    const auto once = std::make_pair(tip->nHeight + 1, tip->GetBlockHash());
    if (m_arm_logged != once) {
        m_arm_logged = once;
        LogPrintf("PoS rounds: height %d: this member signed %s, a rival of its parent %s; it neither votes nor leads here until that parent is final or carries the escape evidence%s\n",
                  tip->nHeight + 1, rival->hash.GetHex(), tip->GetBlockHash().GetHex(), rival->undecided ? " (the signed block's anchor is undecided)" : "");
    }
    return true;
}

int64_t PosProducer::DriveRoundEngine(const CBlockIndex* tip)
{
    PosRoundEngine& e = *m_round;
    const int height = tip->nHeight + 1;
    const uint256 parent = tip->GetBlockHash();
    const auto working = e.Working();
    if (!working || working->second != parent) return 100;
    const std::optional<PosRoundSchedule> sched = e.Schedule();
    const std::optional<PosRoundSchedule::Position> pos = e.ActingPosition();
    if (!sched || !pos) return 100; // before the origin, or the clock behind a round already acted in
    const int64_t now = GetTimeMillis();
    const uint256 genesis = m_chainparams.GetConsensus().hashGenesisBlock;
    const uint32_t r = pos->round;
    // Test only: own prevotes held back by -posroundtestlateprevotems go out now.
    for (auto it = m_late_votes.begin(); it != m_late_votes.end();) {
        if (it->first > now) {
            ++it;
            continue;
        }
        e.OnOwnVote(it->second);
        it = m_late_votes.erase(it);
    }

    // The committee of the child, and this node's members in it.
    const bool activated = PosFinalityActiveAt(height);
    const uint256 seed = activated ? ComputePosSeed(PosScopeParent(tip)->m_anchor_hash,height) : PosSeedForChild(tip);
    // The committee as the engine snapshotted it with its parent (under cs_main).
    const std::optional<PosRoundCommitteeView> view = e.CommitteeView();
    if (!view) return 100;
    PosCommitteeSeats committee;
    committee.members = view->members;
    committee.seats = view->seats;
    for (const int s : view->seats) committee.total += s;
    const int quorum = PosPublicQuorum(committee.total);
    struct Mine {
        CKey key;
        uint16_t index;
        std::vector<unsigned char> bls_seed;
    };
    std::vector<Mine> mine;
    for (const CKey& k : Keys()) {
        const CPubKey pub = k.GetPubKey();
        for (size_t i = 0; i < committee.members.size(); ++i) {
            if (committee.members[i] == pub) mine.push_back(Mine{k, (uint16_t)i, PosBlsSeedFromKey(k)});
        }
    }
    // The candidates this node holds, in today's election order.
    std::vector<std::shared_ptr<const CBlock>> ranked;
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        if (m_round_height == height) {
            for (const RoundCandidate* c : RankedCandidates(false)) ranked.push_back(c->block);
        }
    }
    auto body_of = [&](const uint256& hash) -> std::shared_ptr<const CBlock> {
        for (const auto& b : ranked) {
            if (b->GetHash() == hash) return b;
        }
        return nullptr;
    };
    auto as_round_block = [](const CBlock& b, uint32_t round) {
        return PosRoundBlock{b.GetHash(), b.m_anchor_height, b.m_anchor_hash, round};
    };
    const PosAnchorRelate relate = PosSigningAnchorRelate();
    auto sign_vote = [&](const Mine& m, PosVoteKind kind, const CBlock& block) -> bool {
        PosVote v;
        v.kind = kind;
        v.height = (uint32_t)height;
        v.parent = parent;
        v.round = kind == PosVoteKind::VALVE ? 0 : r; // an escape signature has no round
        v.block = block.GetHash();
        v.member = m.index;
        // Sign, append, sync, send (§4): the entry is durable before the vote leaves.
        const PosSignKind sk = kind == PosVoteKind::PREVOTE ? PosSignKind::PREVOTE
                             : kind == PosVoteKind::PRECOMMIT ? PosSignKind::PRECOMMIT
                                                              : PosSignKind::ESCAPE_SIG;
        if (activated) {
            if (kind == PosVoteKind::VALVE || !RoundBlockValid(block)) return false;
            PosFinalityEntry entry;
            entry.kind = sk;
            entry.staker = m.key.GetPubKey();
            entry.round = r;
            auto saved = PosOrdinarySign(m_chainman,block,entry,[&]() -> PosBytes {
                auto sig = BlsSignIn(v.Domain(),m.bls_seed,v.Digest(genesis));
                if (!sig) return {};
                v.sig = *sig;
                return PosEncode(v);
            });
            if (!saved) return false;
            auto vote = PosDecode<PosVote>(*saved);
            vote.kind = kind;
            return e.OnOwnVote(vote);
        }
        PosSigningGate gate(PosSigningRoundEntryFor(sk, height, parent, r, v.block, block.m_anchor_height, block.m_anchor_hash,
                                                    m.key.GetPubKey()),
                            PosSigningSteadyMs());
        const uint256 digest = v.Digest(genesis);
        // The sink, built from the engine's tallies and the schedule (RV141 M1).
        PosRoundOwnVoteParts parts = PosRoundGateParts(gate, height, r, kind);
        parts.sign = [&] { return BlsSignIn(v.Domain(), m.bls_seed, Span<const unsigned char>(digest.begin(), 32)); };
        parts.clock = [] { return GetTimeMillis(); };
        if (kind == PosVoteKind::PREVOTE && m_test_late_prevote_ms > 0) {
            parts.divert = [&](const PosVote& vote) {
                m_late_votes.emplace_back(GetTimeMillis() + m_test_late_prevote_ms, vote); // test only: shown late
                return true;
            };
        }
        const PosRoundVoteSink sink = PosRoundOwnVoteSink(e, *sched, v, r, quorum, std::move(parts));
        if (!PosRoundSignRecordSend(sink)) return false;
        LogPrint(BCLog::VALIDATION, "PoS rounds: %s %s at height %d round %u\n",
                 kind == PosVoteKind::PREVOTE ? "prevote" : kind == PosVoteKind::PRECOMMIT ? "precommit" : "escape signature",
                 v.block.GetHex(), height, r);
        return true;
    };

    // The escape (§8, A.47). The Bitcoin condition on this member's view: its
    // daemon's tip 3 blocks and 600 s of median time past the parent's anchor,
    // read only from an answer its daemon gave after the member entered the
    // height (the engine attached the parent: a new tip, a restart, a return
    // to p); a tip cached from before is no reading. The stop is the later of
    // the boundary after the member first sees the condition and the end of
    // the second round it joins, counted from that first answer
    // (PosRoundEscapeStopFrom). From it the member sends no prevote, precommit
    // or nomination at (h, p) and gives its escape signature; until the answer
    // it votes as usual and gives none. While the condition does not hold,
    // rounds resume at the next boundary.
    const auto hp = std::make_pair(height, parent);
    for (auto it = m_escape_seen.begin(); it != m_escape_seen.end();) it = it->first.first < height ? m_escape_seen.erase(it) : std::next(it);
    for (auto it = m_escape_resume.begin(); it != m_escape_resume.end();) it = it->first.first < height ? m_escape_resume.erase(it) : std::next(it);
    for (auto it = m_escape_answer.begin(); it != m_escape_answer.end();) it = it->first.first < height ? m_escape_answer.erase(it) : std::next(it);
    for (auto it = m_escape_entry.begin(); it != m_escape_entry.end();) it = it->first.first < height ? m_escape_entry.erase(it) : std::next(it);
    for (auto it = m_escape_logged.begin(); it != m_escape_logged.end();) it = it->first.first < height ? m_escape_logged.erase(it) : std::next(it);
    for (auto it = m_escape_assembled.begin(); it != m_escape_assembled.end();) it = it->second.first < height ? m_escape_assembled.erase(it) : std::next(it);
    const std::optional<int64_t> entered = e.EnteredMs();
    if (!m_escape_entry.count(hp) || m_escape_entry.at(hp) != entered.value_or(0)) {
        // An entry counts afresh; what was signed before binds through the record.
        m_escape_entry[hp] = entered.value_or(0);
        m_escape_seen.erase(hp);
        m_escape_resume.erase(hp);
        m_escape_answer.erase(hp);
    }
    const MainchainAnswer answer = MainchainLastAnswer();
    if (entered && !m_escape_answer.count(hp) && answer.asked_ms > *entered) {
        m_escape_answer[hp] = PosDaemonAnswer{answer.asked_ms, answer.arrived_ms};
        LogPrint(BCLog::VALIDATION, "PoS rounds: height %d: the Bitcoin daemon's first answer since entry, to a query sent %d ms after it, arrived %d ms after it\n",
                 height, answer.asked_ms - *entered, answer.arrived_ms - *entered);
    }
    const bool fresh = m_escape_answer.count(hp) > 0;
    bool condition = false;
    if (g_con_bitcoin_anchor && fresh) {
        const int daemon_height = MainchainKnownHeight();
        const uint256 daemon_tip = MainchainLastTip();
        if (daemon_height >= 0 && !daemon_tip.IsNull() && PosEscapingStallAllowed(tip->m_anchor_height, (uint32_t)daemon_height)) {
            condition = CheckEscapingStallMtpGap(tip->m_anchor_hash, daemon_tip, height, /*record_unverified=*/false) ==
                        EscapeStallTimeVerdict::ALLOWED;
        }
    }
    if (condition) {
        m_escape_resume.erase(hp);
        if (!m_escape_seen.count(hp)) m_escape_seen[hp] = r;
    } else if (auto it = m_escape_seen.find(hp); it != m_escape_seen.end()) {
        m_escape_resume[hp] = PosRoundAfter(r, 1); // withdrawn: rounds resume at the next boundary
        m_escape_seen.erase(it);
        LogPrint(BCLog::VALIDATION, "PoS rounds: height %d: the Bitcoin condition withdrawn in round %u; rounds resume at the next boundary\n", height, r);
    }
    std::optional<uint32_t> seen_in;
    if (auto it = m_escape_seen.find(hp); it != m_escape_seen.end()) seen_in = it->second;
    const std::optional<uint64_t> stop_from = entered ? PosRoundEscapeStopFrom(*sched, *entered, fresh ? std::optional<PosDaemonAnswer>{m_escape_answer.at(hp)} : std::nullopt, seen_in)
                                                      : std::nullopt;
    if (stop_from && !m_escape_logged.count({hp, *stop_from})) {
        m_escape_logged.insert({hp, *stop_from});
        LogPrint(BCLog::VALIDATION, "PoS rounds: height %d: the Bitcoin condition holds, seen in round %u; no vote from round %u\n",
                 height, *seen_in, (unsigned long long)*stop_from);
    }
    // §12, the second arm: a member that precommitted, escape-signed or shared
    // a rival of this parent at its height neither votes, nor escape-signs, nor
    // leads here until the parent is released (RoundArmHolds).
    const bool arm = activated ? !PosCanPropose(m_chainman,*tip) : RoundArmHolds(tip, PosSigningSteadyMs());
    const bool escaping = !activated && !arm && stop_from && r >= *stop_from;
    const bool stopped = arm || escaping || (m_escape_resume.count(hp) && r < m_escape_resume.at(hp));
    // The step's decisions (§5 to §8) are PosRoundStepDecide's, whole; here
    // everything it reads is gathered, and what it decides is carried out.
    PosRoundStepIn in;
    in.round = r;
    in.step = pos->step;
    in.now_ms = now;
    in.quorum = quorum;
    in.rival_free = PosRivalFreeSeats(committee.total, quorum);
    in.stopped = stopped;
    in.escaping = escaping;
    in.nominate_due = r >= 1 && pos->step == PosRoundSchedule::Step::PROPOSE && now >= sched->NominateAtMs(r) &&
                      !m_round_nominated.count({(uint32_t)height, parent, r});
    in.relate = relate;
    // Validity on this view is asked only by a step that decides on it (each
    // verdict is cached per Bitcoin view); the escape's anchor test only at the stop.
    const bool judge = escaping || in.nominate_due || pos->step == PosRoundSchedule::Step::PREVOTE ||
                       pos->step == PosRoundSchedule::Step::PRECOMMIT;
    for (const auto& b : ranked) {
        PosRoundStepCandidate c;
        c.block = as_round_block(*b, 0);
        c.stamp_s = b->GetBlockTime();
        c.valid = judge && RoundBlockValid(*b);
        c.valve_eligible = escaping && PosEscapingStallAllowed(tip->m_anchor_height, b->m_anchor_height) &&
                           CheckEscapingStallMtpGap(tip->m_anchor_hash, b->m_anchor_hash, height, false) == EscapeStallTimeVerdict::ALLOWED;
        in.ranked.push_back(c);
    }
    for (uint64_t pr64 = 0; pr64 <= r; ++pr64) { // wider: no wrap at the top round
        const uint32_t pr = (uint32_t)pr64;
        auto tally = [&](PosVoteKind kind, auto& counts) {
            for (const PosVote& v : e.Votes(pr, kind)) {
                auto [it, inserted] = counts.try_emplace({pr, v.block});
                if (inserted) it->second = e.Seats(pr, kind, v.block);
            }
        };
        tally(PosVoteKind::PREVOTE, in.prevote_seats);
        tally(PosVoteKind::PRECOMMIT, in.precommit_seats);
    }
    for (const PosVote& v : e.Votes(0, PosVoteKind::VALVE)) in.escape_blocks.insert(v.block);
    if (r >= 1) {
        if (const std::optional<PosNomination> best = e.BestNomination(r)) in.nomination = std::make_pair(best->block, best->vr);
    }
    for (const Mine& m : mine) {
        const CPubKey pub = m.key.GetPubKey();
        PosRoundStepMember sm;
        if (activated) {
            sm.lock = PosOrdinaryLocks(m_chainman,pub,*tip,r,sm.prevoted,sm.precommitted);
        } else {
            sm.lock = PosSigningRoundLockState(pub, height, parent);
            sm.prevoted = PosSigningRoundRecorded((uint8_t)PosSignKind::PREVOTE, pub, height, parent, r);
            sm.precommitted = PosSigningRoundRecorded((uint8_t)PosSignKind::PRECOMMIT, pub, height, parent, r);
            sm.escape_signed = PosSigningRoundRecorded((uint8_t)PosSignKind::ESCAPE_SIG, pub, height, parent, 0);
        }
        for (const PosRoundBlock& pc : sm.lock.precommits) {
            if (!sm.last_precommit || pc.round > *sm.last_precommit) sm.last_precommit = pc.round;
        }
        in.members.push_back(std::move(sm));
    }
    const PosRoundStepOut out = PosRoundStepDecide(in);

    // Once per (height, round): what this node held when its prevote step came,
    // and the best tally when its precommit step came.
    if (out.prevote_step && m_round_logged != std::make_tuple(height, r, 1)) {
        m_round_logged = std::make_tuple(height, r, 1);
        std::string why;
        if (out.prevote_choice) why = "prevoting " + out.prevote_choice->GetHex();
        else if (r == 0) why = ranked.empty() ? "no proposal held" : "no held proposal valid and in time";
        else why = in.nomination ? "nominee's body missing or invalid" : "no nomination received in time";
        LogPrint(BCLog::VALIDATION, "PoS rounds: height %d round %u prevote step (+%d ms from E): %u candidate(s); %s\n",
                 height, r, (int)(now - sched->origin_ms), (unsigned)ranked.size(), why);
    }
    if (!stopped && pos->step == PosRoundSchedule::Step::PRECOMMIT && m_round_logged != std::make_tuple(height, r, 2)) {
        m_round_logged = std::make_tuple(height, r, 2);
        int best = 0;
        for (const auto& [rb, seats] : in.prevote_seats) {
            if (rb.first == r) best = std::max(best, seats);
        }
        LogPrint(BCLog::VALIDATION, "PoS rounds: height %d round %u precommit step: best prevoted block holds %d of %d seats (Q %d)\n",
                 height, r, best, committee.total, quorum);
    }

    auto leader_sig_of = [](const CBlock& body, std::vector<unsigned char>& sig) {
        CScript::const_iterator pc = body.proof.solution.begin();
        opcodetype op;
        return body.proof.solution.GetOp(pc, op, sig) && !sig.empty();
    };
    auto assemble_escape = [&](const uint256& b) {
        // The escape form, fuller as more signatures arrive.
        const std::shared_ptr<const CBlock> body = body_of(b);
        std::vector<unsigned char> leader_sig;
        if (!body || !leader_sig_of(*body, leader_sig)) return;
        const std::optional<PosRoundCert> cert = PosRoundAssembleEscape(*view, e.Votes(0, PosVoteKind::VALVE), b, leader_sig);
        if (!cert) return;
        auto it = m_escape_assembled.find(b);
        if (it != m_escape_assembled.end() && it->second.first == height && it->second.second >= cert->seats) return;
        if (auto t = m_round_assembly_tried.find(b); t != m_round_assembly_tried.end() && now - t->second < 2000) return;
        auto final_block = std::make_shared<CBlock>(*body);
        final_block->proof.solution = BuildPosRoundCertSolution(*cert, committee.members.size());
        const bool held = WITH_LOCK(cs_main, const CBlockIndex* pi = m_chainman.m_blockman.LookupBlockIndex(b); return pi && (pi->nStatus & BLOCK_HAVE_DATA));
        const bool ok = held ? PosUpgradeCertificate(m_chainman, final_block->GetBlockHeader())
                             : SubmitAssembled(final_block, height, -1, (size_t)PosBitfieldPopcount(cert->bitfield),
                                               cert->seats, /*carries_quorum=*/false);
        if (ok) {
            if (m_escape_assembled.size() > 1000 && !m_escape_assembled.count(b)) m_escape_assembled.clear();
            m_escape_assembled[b] = {height, cert->seats};
            LogPrint(BCLog::VALIDATION, "PoS rounds: escape certificate of %s at height %d, %d seat(s)\n", b.GetHex(), height, cert->seats);
        } else {
            if (m_round_assembly_tried.size() > 1000) m_round_assembly_tried.clear();
            m_round_assembly_tried[b] = now;
        }
    };
    auto assemble = [&](uint32_t cr, const uint256& b) {
        // Q seats' precommits of round cr for b: any node assembles.
        if (m_round_assembled.count(b)) return;
        // A refused assembly is tried again, but not at every tick.
        if (auto t = m_round_assembly_tried.find(b); t != m_round_assembly_tried.end() && now - t->second < 2000) return;
        const std::shared_ptr<const CBlock> body = body_of(b);
        // The leader's signature rides in the proposal's staging solution.
        std::vector<unsigned char> leader_sig;
        if (!body || !leader_sig_of(*body, leader_sig)) return;
        // Every precommit held at this height, any round: the assembler takes this round's.
        std::vector<PosVote> held;
        for (uint64_t any = 0; any <= r; ++any) {
            for (const PosVote& v : e.Votes(any, PosVoteKind::PRECOMMIT)) held.push_back(v);
        }
        if (activated) {
            if (!RoundBlockValid(*body)) return;
            auto msg = PosOrdinaryAssemble(m_chainman,*body,cr,held,Keys());
            if (!msg) return;
            auto block = std::make_shared<CBlock>(*body);
            block->proof.solution = EncodePosRoundCertSolution(msg->cert);
            block->proof.pos_witness = msg->witness;
            if (m_chainman.ProcessNewBlock(m_chainparams,block,true,nullptr)) {
                m_round_assembled.insert(b);
                if (m_connman && WITH_LOCK(cs_main, return !m_chainman.ActiveChain().Contains(
                        m_chainman.m_blockman.LookupBlockIndex(b))))
                    PosRelayOrdinaryCertificate(*m_connman,*msg);
            }
            return;
        }
        const std::optional<PosRoundCert> assembled = PosRoundAssemble(*view, held, cr, b, leader_sig, quorum);
        if (!assembled) return;
        const size_t signers = PosBitfieldPopcount(assembled->bitfield);
        auto final_block = std::make_shared<CBlock>(*body);
        final_block->proof.solution = BuildPosRoundCertSolution(*assembled, committee.members.size());
        // Marked only once accepted: one refused during a tip change is built again.
        if (SubmitAssembled(final_block, height, (int)cr, signers, assembled->seats, /*carries_quorum=*/true)) {
            if (m_round_assembled.size() > 1000) m_round_assembled.clear();
            m_round_assembled.insert(b);
        } else {
            if (m_round_assembly_tried.size() > 1000) m_round_assembly_tried.clear();
            m_round_assembly_tried[b] = now;
        }
    };
    auto nominate = [&](const uint256& block, int32_t vr) {
        // Sent by this node's first key elected a round proposer, with stake as
        // snapshotted with the parent, the state the members check against.
        const auto stake = e.StakeView();
        if (!stake) return;
        const auto once = std::make_tuple(height, r, parent);
        const bool log_miss = m_nominate_logged != once;
        m_nominate_logged = once;
        const uint64_t total = stake->second;
        for (const CKey& k : Keys()) {
            const CPubKey pub = k.GetPubKey();
            const auto wi = stake->first.find(pub);
            const uint64_t w = wi == stake->first.end() ? 0 : wi->second;
            if (!PosIsEligibleStake(w)) continue;
            const auto proof = VrfProve(k, PosRoundVrfAlpha(seed, r));
            if (!proof) continue;
            const std::optional<uint256> beta = VrfProofToHash(*proof);
            if (!beta || !PosRoundProposerEligible(PosRoundProposerScore(*beta, w, total))) continue;
            PosNomination n;
            n.height = (uint32_t)height;
            n.parent = parent;
            n.round = r;
            n.block = block;
            n.vr = vr;
            if (n.vr >= 0) {
                const auto pp = e.PolkaProof((uint32_t)n.vr, n.block);
                if (!pp) return;
                n.polka_agg = pp->first;
                n.polka_bitfield = pp->second;
            }
            n.staker = pub;
            n.vrf_proof = *proof;
            if (activated) {
                auto body = body_of(block);
                if (!body || !RoundBlockValid(*body)) return;
                PosFinalityEntry entry;
                entry.kind = PosSignKind::GEN0_NOMINATE;
                entry.staker = pub;
                entry.round = r;
                entry.vr = vr;
                auto saved = PosOrdinarySign(m_chainman,*body,entry,[&]() -> PosBytes {
                    if (!k.Sign(n.Digest(genesis),n.sig)) return {};
                    return PosEncode(PosNominationStub{n.height,n.parent,r,block,vr,n.vrf_proof,n.sig});
                });
                if (!saved) return;
                n.sig = PosDecode<PosNominationStub>(*saved).sig;
            } else if (!k.Sign(n.Digest(genesis), n.sig)) return;
            m_round_nominated.insert({(uint32_t)height, parent, r});
            if (!activated && m_test_split_nomination) {
                // Test only: a second nomination on another valid block, and
                // each half of the peers gets one of the two.
                std::shared_ptr<const CBlock> other;
                for (const auto& b : ranked) {
                    if (b->GetHash() != n.block && RoundBlockValid(*b)) {
                        other = b;
                        break;
                    }
                }
                if (other) {
                    PosNomination n2 = n;
                    n2.block = other->GetHash();
                    n2.vr = -1;
                    n2.polka_agg.clear();
                    n2.polka_bitfield.clear();
                    n2.body.clear();
                    n2.sig.clear();
                    if (k.Sign(n2.Digest(genesis), n2.sig)) {
                        const std::vector<int64_t> peers = m_round_env->Peers();
                        for (size_t i = 0; i < peers.size(); ++i) m_round_env->SendNomination(peers[i], i % 2 ? n2 : n);
                        LogPrintf("PoS rounds: test split nomination at height %d round %u: %s to half the peers, %s to the other\n",
                                  height, r, n.block.GetHex(), n2.block.GetHex());
                        return;
                    }
                }
            }
            e.OnNomination(n, -1, true);
            LogPrint(BCLog::VALIDATION, "PoS rounds: nominated %s (vr %d) at height %d round %u\n", n.block.GetHex(), n.vr, height, r);
            return; // one nomination per node per round
        }
        if (log_miss) LogPrint(BCLog::VALIDATION, "PoS rounds: height %d round %u: no key of this node is a round proposer\n", height, r);
    };
    if (!stopped && in.nominate_due && pos->step == PosRoundSchedule::Step::PROPOSE && m_nominate_logged != std::make_tuple(height, r, parent)) {
        bool any = false;
        for (const PosRoundStepAction& a : out.actions) any |= a.kind == PosRoundStepAction::Kind::NOMINATE;
        if (!any) {
            m_nominate_logged = std::make_tuple(height, r, parent);
            LogPrint(BCLog::VALIDATION, "PoS rounds: height %d round %u: no nominee (no polka block and no valid proposal held)\n", height, r);
        }
    }
    for (const PosRoundStepAction& a : out.actions) {
        using K = PosRoundStepAction::Kind;
        // Deciding can take time (validity checks, the daemon): an action whose
        // step has ended meanwhile is dropped, so nothing is signed after the
        // edge it was due before, a stop's included (KR188 H5).
        if (!PosRoundActionDue(*sched, a, r, GetTimeMillis())) {
            LogPrint(BCLog::VALIDATION, "PoS rounds: height %d round %u: an action decided in the step was due before an edge now passed; dropped\n", height, r);
            continue;
        }
        switch (a.kind) {
        case K::ESCAPE_SIG:
            if (const auto body = body_of(a.block); body && sign_vote(mine[a.who], PosVoteKind::VALVE, *body)) {
                LogPrint(BCLog::VALIDATION, "PoS rounds: escape signature on %s at height %d (round %u)\n", a.block.GetHex(), height, r);
            }
            break;
        case K::ASSEMBLE_ESCAPE: if (!activated) assemble_escape(a.block); break;
        case K::ASSEMBLE: assemble(a.round, a.block); break;
        case K::NOMINATE: nominate(a.block, a.vr); break;
        case K::PREVOTE:
            if (m_test_relabel) break; // test only: the copier sends no votes of its own
            if (const auto body = body_of(a.block)) sign_vote(mine[a.who], PosVoteKind::PREVOTE, *body);
            break;
        case K::PRECOMMIT:
            if (m_test_relabel) break;
            if (const auto body = body_of(a.block)) sign_vote(mine[a.who], PosVoteKind::PRECOMMIT, *body);
            break;
        }
    }
    // Test only (-posroundtestfutureflood): prevotes for the next rounds,
    // signed and sent unrecorded, once a round.
    if (!activated && m_test_future_flood > 0 && !ranked.empty() && m_flooded.insert({height, parent, r}).second) {
        for (const Mine& m : mine) {
            for (int k = 2; k <= 1 + m_test_future_flood; ++k) {
                PosVote fv;
                fv.kind = PosVoteKind::PREVOTE;
                fv.height = (uint32_t)height;
                fv.parent = parent;
                fv.round = (uint32_t)std::min<uint64_t>((uint64_t)r + k, std::numeric_limits<uint32_t>::max());
                fv.block = ranked.front()->GetHash();
                fv.member = m.index;
                const uint256 digest = fv.Digest(genesis);
                const auto sig = BlsSignIn(fv.Domain(), m.bls_seed, Span<const unsigned char>(digest.begin(), 32));
                if (!sig) continue;
                fv.sig = *sig;
                m_round_env->Broadcast(fv, -1);
            }
        }
    }
    // Test only (-posroundtestrelabel): the votes of another member registered
    // with this member's BLS key, re-sent under this member's index.
    if (m_test_relabel) {
        for (const Mine& m : mine) {
            for (const PosVoteKind kind : {PosVoteKind::PREVOTE, PosVoteKind::PRECOMMIT, PosVoteKind::VALVE}) {
                for (const PosVote& v : e.Votes(kind == PosVoteKind::VALVE ? 0 : r, kind)) {
                    if (v.member == m.index || v.member >= view->bls.size() || m.index >= view->bls.size()) continue;
                    if (view->bls[v.member] != view->bls[m.index]) continue;
                    PosVote copy = v;
                    copy.member = m.index;
                    if (!m_relabelled.insert(copy.Id()).second) continue;
                    m_round_env->Broadcast(copy, -1);
                }
            }
        }
    }
    // Wake at the next step edge, or soon.
    const int64_t next = std::max<int64_t>(pos->step_end_ms - now, 20);
    return std::min<int64_t>(next, 250);
}

int64_t PosProducer::DriveRound()
{
    // Proposals are collected for WINDOW_MS, then we sign round 0's backed leader
    // (the lowest-VRF candidate). Each subsequent ROUND_MS advances the round
    // index: the backed leader becomes the next-lowest-VRF candidate, so a leader
    // whose round failed to certify (it withheld, equivocated into a sub-quorum
    // split, or too few of its backers were online) is deterministically excluded
    // and the committee converges on the next leader in lockstep — the paper's
    // round-robin re-vote (P6 §9). A collection runs RoundsPerCollection()
    // rounds, cycling through its candidates; if none certifies, it is
    // abandoned and every member proposes afresh (RestartCollection).
    //
    // The round index MUST be derived from a network-global reference, not each
    // node's local round-start: anchoring to a local arrival time lets gossip
    // latency put two honest nodes in different rounds at the same instant, so
    // they sign different leaders' blocks at the same height — two sub-quorum
    // halves, or, worse, two competing quorums and a fork. We anchor instead to
    // the round-0 leader's own block timestamp: the leader stamps it at ~real
    // production time, and every node reads the identical value off the same
    // gossiped block, so all honest nodes compute the same round_index together.
    // (Requires only loose clock agreement, well within one slot — the same
    // assumption the slot schedule already makes.)
    // A stamp ahead of real time would hold every round back until the clock
    // reached it, up to the POS_PROPOSAL_AHEAD_SECONDS a member accepts (#286).
    // So the origin is the stamp only while it lies within
    // POS_PARENT_AHEAD_SLACK_SECONDS of when this node received the proposal;
    // past that, the receipt plus the slack (PosRoundOriginMs). Honest clocks
    // never reach the slack and keep the shared origin; a leader's fast clock
    // costs at most the slack, and members then differ only by gossip latency,
    // far inside a round.
    // Scale the collection window and round length with committee size: at large
    // N, every node's proposal (to agree on the lowest-VRF leader) and a quorum of
    // BLS shares must propagate across a multi-hop gossip mesh and be verified
    // within the window/round, which the small-committee 500/700 ms values are far
    // too tight for (a 100-member committee stalls — nodes never converge on one
    // leader with a quorum). These are local liveness timings, identical on every
    // node, not consensus rules, so enlarging them is safe. ~25 ms/member of
    // window and ~35 ms/member of round keeps small committees near the old values
    // while giving a 100-member committee ~3 s to collect.
    const int64_t WINDOW_MS = WindowMs();
    const int64_t ROUND_MS = RoundMs();
    CBlockIndex* tip;
    {
        LOCK(cs_main);
        tip = m_chainman.ActiveChain().Tip();
    }
    if (!tip) return POS_PRODUCER_POLL_MS;
    const int height = tip->nHeight + 1;
    // m_debug_round_skew_ms is a DEBUG-ONLY injection of inter-node clock skew
    // (-posdebugroundskewms), used to measure how much synchrony loss the
    // global-clock round anchor tolerates before rounds desync. Always 0 in
    // production.
    const int64_t now = GetTimeMillis() + m_debug_round_skew_ms;
    const int64_t steady_now = PosSigningSteadyMs();

    // Certificate pin (3A Tier 1): once a quorum certificate for this height
    // is known, the round is OVER — sign nothing more here (this is also the
    // 3B round-advance re-vote cut short: a certificate that arrives near a
    // round boundary stops the re-vote instead of racing it). Complete the
    // block from a held proposal body if we can.
    {
        bool has_certified = false;
        {
            std::lock_guard<std::mutex> lock(m_gossip_mutex);
            has_certified = m_certified_heights.count(height) > 0;
        }
        if (has_certified && TryConnectCertified()) {
            return 150;
        }
        if (PosSigningCachedCertPinAt(height, steady_now) ||
            PosCertificateService::GetInstance().HasProvisionalPinAt(height, steady_now)) {
            return 150; // poll while the body is fetched / the tip advances
        }
    }

    // This node's view of the parent chain, for ranking anchors (#286). When it
    // moves, proposals left aside for an anchor not yet verifiable are tried
    // again.
    const int parent_tip = (g_con_bitcoin_anchor && g_validate_anchor) ? MainchainKnownHeight() : -1;
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        if (parent_tip != m_parent_tip_seen) {
            m_parent_tip_seen = parent_tip;
            if (m_holding_disk_proposal && m_proposed_height == height) {
                m_holding_disk_proposal = false;
                m_disk_proposal_checked_height = 0;
                m_proposed_height = 0;
            }
            if (!m_anchor_deferred.empty()) {
                LogPrint(BCLog::VALIDATION, "PoS gossip: parent chain now at %d; retrying %u proposal(s) with an anchor not yet verifiable\n",
                         parent_tip, (unsigned)m_anchor_deferred.size());
                m_anchor_deferred.clear();
            }
        }
    }

    // Determine the current round index and the proposal it backs.
    int round_index;
    int64_t round_offset_ms{0};
    std::shared_ptr<const CBlock> backed;
    std::shared_ptr<const CBlock> ended_round;
    std::vector<uint256> restart_lock;
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        if (m_round_height != height) return POS_PRODUCER_POLL_MS; // no active round yet
        const std::optional<int64_t> anchor_ms = ScheduleOriginMs(); // network-global schedule origin
        if (!anchor_ms) return 150;                                  // no candidates yet, still collecting
        const int64_t elapsed = now - *anchor_ms;
        if (elapsed < WINDOW_MS) return 150;                        // still collecting proposals
        round_index = (int)((elapsed - WINDOW_MS) / ROUND_MS);
        round_offset_ms = (elapsed - WINDOW_MS) % ROUND_MS;
        // The round this member last signed in has ended: before it signs the
        // next one or the collection restarts (either drops the shares), see
        // whether that block may go out below a quorum.
        if (!m_backed_hash.IsNull() && m_signed_round >= 0 && round_index > m_signed_round) {
            ended_round = m_backed_block;
        }
        if (!ended_round) {
            if (round_index >= RoundsPerCollection()) {
                // The collection ran all its rounds without certifying. Restart
                // it so producers re-seed candidates.
                restart_lock = RestartCollection(height, now);
            } else {
                backed = BackedForRound(round_index);
            }
        }
    }
    if (ended_round) {
        // Below quorum only a full round after this member's own signature, and
        // never before: a member that signed late in its round (a slow signing
        // check, a proposal that reached it late) would otherwise send the
        // block out on the few shares that had arrived by the round's end, with
        // the whole committee online. Until then the shares keep coming in and
        // a quorum is still assembled at once.
        if (g_con_bitcoin_anchor && PosEscapingStallAllowed(tip->m_anchor_height, ended_round->m_anchor_height)) {
            int64_t signed_ms;
            {
                std::lock_guard<std::mutex> lock(m_gossip_mutex);
                signed_ms = m_signed_ms;
            }
            if (SteadyProducerMillis() < signed_ms + ROUND_MS) {
                AssembleAtQuorum(*ended_round, tip, height, round_index);
                return 150;
            }
        }
        if (AssembleEndedRound(ended_round, tip, height, round_index)) return 150;
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        if (m_round_height != height) return POS_PRODUCER_POLL_MS;
        if (round_index >= RoundsPerCollection()) {
            restart_lock = RestartCollection(height, now);
        } else {
            backed = BackedForRound(round_index);
        }
    }
    if (!backed) {
        PosSigningSendQueries(restart_lock);
        return 150;
    }

    // Share-lock, ancestry arm (3A residual): our current parent is a
    // same-height RIVAL of a block we share-signed. Signing on top of it
    // would help certify a chain that orphans a block that may have quietly
    // certified elsewhere, before fork choice has settled the height. Hold
    // until it has:
    //
    //  - the parent is final on this node (#369): a quorum block whose
    //    observation window has passed. Two certificates at one height
    //    exist only if members signed both, and within the window every
    //    node resolves them with the same comparator (certified first,
    //    then VRF, then hash; whitepaper §8.4); after it, the finality gate
    //    refuses the rival here whatever this member signs. The hold then
    //    protects nothing and only costs blocks: when several members are
    //    locked on a rival of the block that certified, fewer than a quorum
    //    can sign at the next height, and the escaping-stall valve below
    //    opened only after about three Bitcoin blocks, or never while
    //    Bitcoin did not move. A certified parent is treated like any other
    //    certified block: the escaping-stall condition only makes a
    //    sub-quorum block valid, it does not delay building on a quorum one;
    //  - the escaping-stall anchor gap passes, for a parent that is not
    //    final, as a sub-quorum stall escape is not (a partition hiding X's
    //    certificate can outlast any number of rounds, so this release is
    //    keyed on parent-chain progress, not the clock). For a parent that
    //    itself escaped a stall the gap from the grandparent has already
    //    passed (anchors never decrease), so it holds nothing there;
    //  - when anchoring is off, a bounded grace of two rounds.
    {
        // The block this member signed at the parent's height, other than the
        // parent, that still binds (the signing check, pos_signing_record.h):
        // its anchor stands or is not judged yet, and it has not escaped.
        const std::optional<PosBoundBlock> rival = PosSigningBoundAt(tip->nHeight, tip->GetBlockHash(),
                                                                     PosSigningEntryFor(PosSignKind::SHARE, *backed, height, {}), steady_now);
        // Read before the gossip lock is taken: finality takes cs_main.
        const bool parent_final = rival && !rival->undecided && PosIsImmediatelyFinal(m_chainman, tip);
        bool ancestry_hold = false;
        if (rival) {
            // The release is keyed on the same evidence consensus accepts
            // for escaping a stall: parent-chain height gap AND real-time
            // MTP gap (anchor.h, incident 2026-07-17) — a height race
            // during a parent block-storm must not unlock the hold.
            // Below the activation height consensus does not check the MTP
            // gap, so neither does this: CheckEscapingStallMtpGap applies
            // the gate itself and returns ALLOWED there, which is why no
            // separate height test is needed here. record_unverified=false:
            // this is the producer weighing its own options, not a block
            // being accepted. While the parent chain gives no verdict on the
            // signed block's anchor, nothing releases the hold.
            const bool gap_passed = !rival->undecided && g_con_bitcoin_anchor && tip->pprev &&
                PosEscapingStallAllowed(tip->pprev->m_anchor_height, backed->m_anchor_height) &&
                CheckEscapingStallMtpGap(tip->pprev->m_anchor_hash, backed->m_anchor_hash,
                                         tip->nHeight + 1,
                                         /*record_unverified=*/false) == EscapeStallTimeVerdict::ALLOWED;
            const bool grace_passed = !rival->undecided && !g_con_bitcoin_anchor &&
                (steady_now - rival->grace_start_ms >= 2 * ROUND_MS);
            ancestry_hold = !(parent_final || gap_passed || grace_passed);
        }
        if (ancestry_hold) {
            return 150; // keep polling: a certificate for the signed block releases via the pin, the parent's finality, the gap or the grace via time
        }
    }

    // Decide whether this is a new proposal to sign — the round advanced, or the
    // backed leader changed (the one we were backing was excluded). Don't commit
    // until we've validated it.
    bool want_sign = false;
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        if (m_round_height == height && (m_signed_round < round_index || m_backed_hash != backed->GetHash())) {
            want_sign = true;
        }
    }
    // Share-lock, same-height arm (3B): we already share-signed a DIFFERENT
    // block at this height, in this run or before a restart (the signing
    // record). The round schedule says re-vote, but our shares for the first
    // block are still live and assemblable: signing the rival now is exactly
    // the protocol-induced double-sign that lets two blocks certify at one
    // height. The signing check (pos_signing_record.h) asks the network for a
    // certificate on the first block (a certificate anywhere is one ~300-byte
    // round-trip away) and waits ONE grace round; only silence releases the
    // re-vote. With every signer of X held this way, a rival cannot reach
    // quorum while X can still certify. A block whose anchor Bitcoin replaced
    // holds only a block that could stand on a Bitcoin history with it; one
    // whose anchor returned holds again, with a new query and a new round.
    if (want_sign) {
        const PosSignCheck check = PosSigningCheckNow(
            PosSigningEntryFor(PosSignKind::SHARE, *backed, height, {}), steady_now);
        if (!check.ok) {
            want_sign = false;
            // Refused before the block is even validated: say so, once per
            // height and round, or a member held by its signing record looks
            // the same in its log as one that never saw the proposal.
            if (m_refusal_logged_height != height || m_refusal_logged_round != round_index) {
                m_refusal_logged_height = height;
                m_refusal_logged_round = round_index;
                LogPrintf("PoS gossip: not signing proposal %s at height %d (round %d): %s\n",
                          backed->GetHash().GetHex(), height, round_index, check.why);
            }
        }
    }
    // -posdebugsigndelayms (tests only): sign no earlier than this far into the
    // round, as a member with a slow signing check would; the producer keeps
    // polling meanwhile, so nothing else of the round is held up.
    if (want_sign && m_debug_sign_delay_ms > 0 && round_offset_ms < m_debug_sign_delay_ms) return 50;
    if (want_sign && !m_byzantine_equivocate) {
        // Lazy validation (paper P6 step 10): validate the backed block only now,
        // when we are about to sign it — not every proposal on the message thread.
        // An invalid block excludes its leader; next pass we back the next-lowest
        // valid candidate.
        bool valid = false;
        bool mutated = false;
        std::string reject_reason;
        // -posgossipstaleonce (tests only, disabled on sequentia/test): the
        // first proposal this node is about to sign is judged as though the tip
        // had just moved to another block, the race in which its parent is no
        // longer the tip by the time it is signed (a certified sibling, a
        // reorganization at the same height).
        bool stale = false;
        {
            LOCK(cs_main);
            CBlockIndex* tip2 = m_chainman.ActiveChain().Tip();
            if (m_gossip_stale_once) {
                m_gossip_stale_once = false;
                stale = true;
            } else if (!tip2 || backed->hashPrevBlock != tip2->GetBlockHash()) {
                stale = true;
            } else {
                // SEQUENTIA: judged with the staging solution replaced by a
                // placeholder of the largest certificate the chain allows, the
                // room the block builder reserves for it (node/miner.cpp). The
                // solution is not content the leader signed (it is outside the
                // block hash, and the final block carries the certificate
                // instead), so the bytes a relay delivered there never decide
                // the verdict: bad-blk-weight then means the leader's own content
                // is too heavy.
                CBlock judged = *backed;
                judged.proof.solution = PosLargestCertificatePlaceholder(m_chainparams.GetConsensus());
                BlockValidationState state;
                valid = TestBlockValidity(state, m_chainparams, m_chainman.ActiveChainstate(), judged, tip2,
                                          /*fCheckPOW=*/false, /*fCheckMerkleRoot=*/true);
                if (!valid) {
                    reject_reason = state.GetRejectReason();
                    mutated = state.GetResult() == BlockValidationResult::BLOCK_MUTATED;
                }
            }
        }
        if (stale) {
            // SEQUENTIA: its parent is not the tip any more, so nothing was
            // judged: the proposal is dropped as stale, its leader is not
            // excluded, and the pass picks again (on the new tip, the leader
            // may propose again and be signed).
            std::lock_guard<std::mutex> lock(m_gossip_mutex);
            LogPrintf("PoS gossip: proposal %s at height %d no longer builds on the tip; dropped as stale\n",
                      backed->GetHash().GetHex(), height);
            if (auto parts = ParsePosBlockChallenge(backed->proof.challenge)) DropCandidate(parts->leader);
            return 150;
        }
        if (!valid && mutated) {
            // SEQUENTIA: the body does not match the header the leader signed
            // (merkle root, witness commitment, coinbase witness): whoever sent
            // it altered it, and the leader is not at fault. OnProposal refuses
            // such a body before it gets here; should one get here all the same,
            // it is dropped and the body fetched again, and nobody is excluded.
            const uint256 bhash = backed->GetHash();
            {
                std::lock_guard<std::mutex> lock(m_gossip_mutex);
                LogPrintf("PoS gossip: proposal %s at height %d has a body its header does not bind (%s); dropped, to be fetched again\n",
                          bhash.GetHex(), height, reject_reason);
                if (auto parts = ParsePosBlockChallenge(backed->proof.challenge)) DropCandidate(parts->leader);
                m_seen_proposals.erase(PosGossipContentId(*backed));
                if (auto f = m_fetches.find(bhash); f != m_fetches.end()) {
                    f->second.wanted = true;
                    f->second.done = false;
                    f->second.pending.reset();
                    f->second.asked.clear();
                }
            }
            FetchProposal(bhash);
            return 150;
        }
        if (!valid) {
            std::lock_guard<std::mutex> lock(m_gossip_mutex);
            if (m_round_height == height) {
                if (auto parts = ParsePosBlockChallenge(backed->proof.challenge)) {
                    const uint256 bhash = backed->GetHash();
                    const auto it = m_candidates.find(parts->leader);
                    const bool still_current =
                        !m_excluded.count(parts->leader) &&
                        ((it != m_candidates.end() && it->second.block && it->second.block->GetHash() == bhash) ||
                         m_round_candidates.count(bhash) > 0);
                    if (still_current) {
                        if (PosAnchorRejectIsProvisional(reject_reason)) {
                            // Not invalid, only not verifiable on this node's view of
                            // the parent chain yet: an honest leader that saw a new
                            // Bitcoin block first lands here too. Leave the proposal
                            // aside, sign the next one, and try it again once this
                            // node's view moves (#286).
                            LogPrintf("PoS gossip: leaving aside proposal %s at height %d for now (%s)\n",
                                      bhash.GetHex(), height, reject_reason);
                            m_anchor_deferred[parts->leader] = m_parent_tip_seen;
                        } else {
                            // A leader is excluded from backing on a verdict about
                            // content it signed, reached by validating it on the
                            // parent it was built on. Keep this proposal in
                            // m_candidates/m_round_candidates and record its block
                            // hash in m_invalid_blocks so nodes that saw the anchor
                            // share the schedule of nodes that deferred it (#419);
                            // equivocation still drops it everywhere.
                            LogPrintf("PoS gossip: proposal %s at height %d is invalid (%s); excluding proposal from backing\n",
                                      bhash.GetHex(), height, reject_reason);
                            m_invalid_blocks.insert(bhash);
                        }
                    }
                }
            }
            return 150; // re-pick the next-lowest valid leader promptly
        }
        // Valid: commit, collect our own shares (we are a potential aggregator)
        // and flood them (so every node is too).
        // The signing gate (pos_signing_record.h): the check again, then the
        // shares, recorded and synced before they can leave, by flood or by an
        // assembled certificate. A failed write releases nothing; the node is
        // stopping.
        PosSigningGate gate(PosSigningEntryFor(PosSignKind::SHARE, *backed, height, {}), steady_now);
        if (!gate.Allowed()) return 150;
        std::vector<PosShare> shares = MakeLocalShares(*backed);
        if (!shares.empty()) {
            for (const PosShare& sh : shares) gate.Entry().signers.push_back(sh.pubkey);
            const PosSignRecordResult rec = gate.Record();
            if (rec == PosSignRecordResult::RETRYABLE_CONFLICT) {
                LogPrintf("PoS gossip: concurrent certificate or chain-state change while signing %s at height %d; retrying\n",
                          backed->GetHash().GetHex(), height);
                return 150;
            }
            if (rec != PosSignRecordResult::OK) {
                LogPrintf("PoS gossip: not signing %s at height %d: %s\n", backed->GetHash().GetHex(), height,
                          POS_SIGNING_RECORD_WRITE_ERROR);
                return POS_PRODUCER_POLL_MS;
            }
        }
        bool still_backed = true;
        {
            std::lock_guard<std::mutex> lock(m_gossip_mutex);
            // The backed block was picked before validation, without the lock;
            // gossip may have changed the round meanwhile. Above all, the
            // evidence that its leader equivocated may have landed — the second
            // block typically arrives a few milliseconds after the first — and
            // signing an excluded leader's block both wastes the round and
            // share-locks us away from the leader the rest of the committee
            // now backs. Release the shares only if the block is still the
            // round's choice; otherwise re-evaluate on the next poll.
            if (m_round_height != height || BackedForRound(round_index) != backed) {
                still_backed = false;
            } else {
                m_signed_round = round_index;
                m_signed_ms = SteadyProducerMillis();
                if (m_backed_hash != backed->GetHash()) {
                    m_backed_hash = backed->GetHash();
                    m_collected.clear(); // shares were for the previous backed leader
                }
                m_backed_block = backed;
                // The share-lock now holds what we signed here (the record's
                // entry, appended above): signing anything ELSE at this height
                // (or on a rival parent) is gated on the certificate query and
                // the grace.
                for (PosShare& sh : shares) {
                    if (m_collected.size() < (size_t)PosMaxCommitteeMembers()) m_collected[sh.pubkey] = sh;
                }
            }
        }
        if (!still_backed) return 150;
        LogPrint(BCLog::VALIDATION, "PoS gossip: signed %s at height %d (round %d, %u key(s))\n",
                 backed->GetHash().GetHex(), height, round_index, (unsigned)shares.size());
        for (const PosShare& sh : shares) FloodShare(sh);
    }

    // Any node holding a quorum of shares for the backed proposal assembles the
    // certificate and submits — the leader's authorising signature is in the
    // proposal, so no single aggregator can stall the round. Competing assemblies
    // share the same block hash, so duplicates are dropped by ProcessNewBlock.
    // Below a quorum nothing is assembled here, whatever the anchor gap: that
    // is AssembleEndedRound, once the round has ended without one.
    AssembleAtQuorum(*backed, tip, height, round_index);

    // Poll fast while a round for the current height is still in progress.
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        if (m_round_height == height) return 150;
    }
    return POS_PRODUCER_POLL_MS;
}

bool PosProducer::ProposalSeen(const CBlockHeader& header)
{
    std::lock_guard<std::mutex> lock(m_gossip_mutex);
    return m_seen_proposals.count(PosGossipContentId(header)) > 0;
}

//! How many proposals one peer may be a source for at once. A height can honestly
//! have one proposal per committee member in a collection, and a second collection
//! (a restart, or proposals again after a replaced anchor) as many more: twice the
//! committee size for a height, and the book holds the current height and the next.
static size_t PosFetchMarksPerPeer()
{
    return std::max<size_t>(16, 4 * (size_t)std::max(1, g_pos_committee_size));
}

bool PosProducer::DropProposalMark(int64_t peer, const uint256& hash)
{
    // m_gossip_mutex held.
    auto it = m_fetches.find(hash);
    if (it == m_fetches.end()) return false;
    ProposalFetch& f = it->second;
    f.sources.erase(std::remove(f.sources.begin(), f.sources.end(), peer), f.sources.end());
    f.asked.erase(peer);
    const bool was_pending = f.pending == peer && !f.done;
    if (f.pending == peer) f.pending.reset();
    if (f.sources.empty()) {
        m_fetches.erase(it);
        return false;
    }
    return was_pending;
}

void PosProducer::NoteProposalSource(const uint256& hash, const uint256& parent, int64_t peer)
{
    // Called before anything about the message is checked, so a peer can only
    // ever add marks of its own and push out its own oldest ones: one that floods
    // announcements removes nothing another peer announced.
    // A request pending on a mark the peer pushes out moves on to the next
    // announcer, as when the peer disconnects (ForgetProposalPeer).
    std::vector<uint256> moved;
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        auto [it, inserted] = m_fetches.try_emplace(hash);
        ProposalFetch& f = it->second;
        if (inserted) f.parent = parent;
        if (std::find(f.sources.begin(), f.sources.end(), peer) != f.sources.end()) return;
        f.sources.push_back(peer);
        std::deque<uint256>& marks = m_source_marks[peer];
        marks.push_back(hash);
        while (marks.size() > PosFetchMarksPerPeer()) {
            const uint256 oldest = marks.front();
            marks.pop_front();
            if (DropProposalMark(peer, oldest)) moved.push_back(oldest);
        }
    }
    for (const uint256& h : moved) FetchProposal(h);
}

void PosProducer::ForgetProposalPeer(int64_t peer)
{
    std::vector<uint256> moved;
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        auto marks = m_source_marks.find(peer);
        if (marks == m_source_marks.end()) return;
        for (const uint256& hash : marks->second) {
            if (DropProposalMark(peer, hash)) moved.push_back(hash);
        }
        m_source_marks.erase(marks);
    }
    for (const uint256& hash : moved) FetchProposal(hash);
}

void PosProducer::NoteRoundBodySource(const uint256& block, const uint256& parent, int64_t peer)
{
    // A round message names a block: its sender announced it, the same as a
    // compact proposal or a certificate does, so it goes in the one fetch book
    // and the body is asked of the first announcer that may be asked.
    if (GetProposalBlock(block)) return;
    {
        LOCK(cs_main);
        const CBlockIndex* pindex = m_chainman.m_blockman.LookupBlockIndex(block);
        if (pindex && (pindex->nStatus & BLOCK_HAVE_DATA)) return;
    }
    NoteProposalSource(block, parent, peer);
    FetchProposal(block);
}

void PosProducer::FetchProposal(const uint256& hash, int64_t now_ms_override)
{
    std::optional<int64_t> ask;
    {
        const int64_t now_ms = now_ms_override >= 0 ? now_ms_override : GetTimeMillis();
        const int64_t now = now_ms / 1000;
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        auto it = m_fetches.find(hash);
        if (it == m_fetches.end()) return;
        ProposalFetch& f = it->second;
        if (f.done) return;
        f.wanted = true;
        if (f.pending && now_ms - f.pending_ms < AnswerMs()) return;
        f.pending.reset();
        for (const int64_t s : f.sources) {
            const auto a = f.asked.find(s);
            if (a != f.asked.end() && now - a->second < POS_PROPOSAL_FETCH_RETRY_SECONDS) continue;
            f.asked[s] = now;
            f.pending = s;
            f.pending_ms = now_ms;
            ask = s;
            break;
        }
        LogPrint(BCLog::NET, "PoS gossip: body of %s: %u announcer(s), %u asked; asking %s\n", hash.GetHex(),
                 (unsigned)f.sources.size(), (unsigned)f.asked.size(), ask ? strprintf("peer=%d", *ask) : "nobody");
    }
    if (!ask || !m_connman) return;
    m_connman->ForNode(*ask, [&](CNode* pnode) {
        m_connman->PushMessage(pnode, CNetMsgMaker(pnode->GetCommonVersion()).Make(NetMsgType::GETPOSPROPOSAL, hash));
        return true;
    });
}

void PosProducer::ProposalFetchFailed(const uint256& hash, int64_t peer)
{
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        auto it = m_fetches.find(hash);
        if (it == m_fetches.end()) return;
        if (it->second.pending == peer) it->second.pending.reset();
    }
    FetchProposal(hash);
}

void PosProducer::RearmProposalFetch(const uint256& hash)
{
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        auto it = m_fetches.find(hash);
        if (it == m_fetches.end()) return;
        it->second.wanted = true;
        it->second.done = false;
        it->second.pending.reset();
        it->second.asked.clear();
    }
    FetchProposal(hash);
}

void PosProducer::RetryProposalFetches(int64_t now_ms_override)
{
    std::vector<uint256> late;
    const int64_t now_ms = now_ms_override >= 0 ? now_ms_override : GetTimeMillis();
    const int64_t now_s = now_ms / 1000;
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        for (const auto& [hash, f] : m_fetches) {
            if (f.done || !f.wanted) continue;
            if (f.pending) {
                if (now_ms - f.pending_ms >= AnswerMs()) late.push_back(hash);
                continue;
            }
            if (f.sources.empty()) continue;
            for (const int64_t s : f.sources) {
                const auto a = f.asked.find(s);
                if (a == f.asked.end() || now_s - a->second >= POS_PROPOSAL_FETCH_RETRY_SECONDS) {
                    late.push_back(hash);
                    break;
                }
            }
        }
    }
    for (const uint256& hash : late) FetchProposal(hash, now_ms);
}

PosGossipAction PosProducer::OnProposal(const std::shared_ptr<const CBlock>& block)
{
    // SEQUENTIA: the order of what follows. A body for a certified hash is
    // checked against its header and connected. Otherwise: a proposal already
    // seen is ignored; one that does not build on the tip is ignored; then every
    // check of what a sender can alter (the body against the header, the
    // staging solution's form, the challenge's form, the staker, the VRF, the
    // leader's signature), each failure the sender's fault (Invalid); then the
    // leader's own content (equivocation, timestamp). Only a proposal that passed
    // every check a sender can fail is marked seen and its fetch done, so nothing
    // unchecked ever blocks the genuine body, and only then is it kept as a
    // candidate and relayed.
    const uint256 hash = block->GetHash();
    // A body arriving for a block we hold a quorum certificate for (3A): it
    // is not a round candidate — attach the certificate and connect it. The
    // block hash excludes the proof solution, so the fetched body's hash
    // matches the certified header's; ProcessNewBlock still fully validates
    // (a body whose transactions do not match the merkle root is rejected).
    // Checked before the dedup so a re-fetched body always completes.
    {
        CBlockHeader cert_header;
        bool have_cert = false;
        {
            std::lock_guard<std::mutex> lock(m_gossip_mutex);
            auto it = m_certified.find(hash);
            if (it != m_certified.end()) {
                cert_header = it->second;
                have_cert = true;
            }
        }
        if (have_cert) {
            const auto mark_cert_fetch_done = [&]() {
                std::lock_guard<std::mutex> lock(m_gossip_mutex);
                if (auto f = m_fetches.find(hash); f != m_fetches.end()) {
                    f->second.done = true;
                    f->second.wanted = false;
                    f->second.pending.reset();
                }
            };
            // Once the body is stored, further copies are worth nothing: each
            // used to cost a full ProcessNewBlock, for free.
            bool already_have_data = false;
            {
                LOCK(cs_main);
                const CBlockIndex* pindex = m_chainman.m_blockman.LookupBlockIndex(hash);
                already_have_data = pindex && (pindex->nStatus & BLOCK_HAVE_DATA);
            }
            if (already_have_data) {
                mark_cert_fetch_done();
                return PosGossipAction::Ignore;
            }
            // The same check as for a proposal: a body its header does not bind is
            // its sender's fault, and costs no block-acceptance attempt.
            bool segwit_active;
            {
                LOCK(cs_main);
                const CBlockIndex* parent = m_chainman.m_blockman.LookupBlockIndex(block->hashPrevBlock);
                segwit_active = DeploymentActiveAfter(parent ? parent : m_chainman.ActiveChain().Tip(),
                                                      m_chainparams.GetConsensus(), Consensus::DEPLOYMENT_SEGWIT);
            }
            if (const std::optional<std::string> fault = PosProposalBodyFault(*block, segwit_active)) {
                LogPrintf("PoS gossip: body for certified block %s refused: it does not match its header (%s); the sender is at fault\n",
                          hash.GetHex(), *fault);
                return PosGossipAction::Invalid;
            }
            auto full = std::make_shared<CBlock>(*block);
            full->proof.solution = cert_header.proof.solution;
            {
                PosP2PBlockSenderScope sender_scope(ChainstateManager::PosRivalPeerTracker::PRODUCER_GOSSIP_SOURCE);
                if (m_chainman.ProcessNewBlock(m_chainparams, full, /*force_processing=*/true, nullptr)) {
                    LogPrintf("PoS gossip: adopted certified block %s at height %d (body fetched after certificate)\n",
                              hash.GetHex(), (int)full->block_height);
                }
            }
            bool stored_have_data = false;
            {
                LOCK(cs_main);
                const CBlockIndex* pindex = m_chainman.m_blockman.LookupBlockIndex(hash);
                stored_have_data = pindex && (pindex->nStatus & BLOCK_HAVE_DATA);
            }
            if (stored_have_data) {
                mark_cert_fetch_done();
            }
            return PosGossipAction::Ignore;
        }
    }
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        if (m_seen_proposals.count(PosGossipContentId(*block))) return PosGossipAction::Ignore; // already seen
    }
    CBlockIndex* tip;
    {
        LOCK(cs_main);
        tip = m_chainman.ActiveChain().Tip();
    }
    if (!tip) return PosGossipAction::Ignore;
    if (block->hashPrevBlock != tip->GetBlockHash()) return PosGossipAction::Ignore; // not on our tip (benign race)
    bool wait_for_producer = false;
    // SEQUENTIA: a body that does not match its own signed header is its
    // sender's fault, never the leader's: the leader signed the header, which
    // binds the body through the merkle root and, through the coinbase, the
    // witness commitment. Its parent is the tip, so the activation state is the
    // one the block is judged under.
    {
        const bool segwit_active = WITH_LOCK(cs_main, return DeploymentActiveAfter(tip, m_chainparams.GetConsensus(),
                                                                                Consensus::DEPLOYMENT_SEGWIT));
        // -posgossipnobodycheck (tests only, disabled on sequentia/test) skips
        // this check, so that the second lock on the same door, in DriveRound,
        // can be shown to hold alone.
        if (const std::optional<std::string> fault = m_gossip_no_body_check ? std::nullopt : PosProposalBodyFault(*block, segwit_active)) {
            LogPrintf("PoS gossip: proposal %s refused: its body does not match its header (%s); the sender is at fault, not the leader\n",
                      hash.GetHex(), *fault);
            return PosGossipAction::Invalid;
        }
    }
    // A posproposal that is not even the BLS committee form is malformed: no
    // honest node would originate or relay it.
    auto parts = ParsePosBlockChallenge(block->proof.challenge);
    if (!parts || !parts->is_bls) return PosGossipAction::Invalid;
    const int height = tip->nHeight + 1;
    // The leader must be a registered staker and its VRF proof must verify
    // (objective: an honest relayer checked this, so a failure means the sender
    // sent garbage). Reject a non-staker leader with the cheap registry lookup
    // before the VRF verify, so forged proposals cost an attacker as little of
    // our CPU as possible.
    //
    // These are exactly the leader checks CONSENSUS makes (CheckPosStakeRules:
    // registered stake, min-stake floor, VRF proof, time-gate). Deliberately
    // absent: a committee-membership test on the leader. A relay filter must
    // never be STRICTER than the consensus rule it pre-filters for, and consensus
    // does not require the leader to be a sortitioned committee member.
    //
    // It used to call PosVrfIsCommitteeMember here, which broke the pos_exprace
    // hard fork: that helper is hardcoded to the LEGACY PosVrfSlot (it takes no
    // height, so it cannot be fork-gated). Winning the exp-race needs -ln(U)
    // small, i.e. beta near its MAXIMUM -- which the legacy formula reads as a
    // slot of ~total_weight/weight. So every leader holding less than
    // 1/committee_size of the stake won its election legitimately and then had
    // that very block dropped here, with the relaying peer marked misbehaving --
    // annulling the split-neutral proportionality the fork exists to provide.
    // Invisible on a testnet of equal-weight stakers (ratio 20 vs a 250 cap),
    // fatal on any unevenly-staked network. It also cost nothing as a DoS filter:
    // the expensive VrfVerify above already ran by the time it was reached.
    const StakeRegistry& reg = StakeRegistry::GetInstance();
    const uint64_t weight = reg.GetWeight(parts->leader);
    if (weight == 0) return PosGossipAction::Invalid;
    const uint256 seed = PosSeedForChild(tip);
    auto leader_proof = ExtractPosVrfProof(*block);
    uint256 lbeta;
    if (!leader_proof || !VrfVerify(parts->leader, Span<const unsigned char>(seed.begin(), 32), *leader_proof, lbeta)) return PosGossipAction::Invalid;
    // The leader's authorising signature rides in the proposal's staging solution
    // (a single push). It must verify against the block hash so any node can later
    // assemble using it.
    {
        CScript::const_iterator pc = block->proof.solution.begin();
        opcodetype op;
        std::vector<unsigned char> leader_sig;
        // SEQUENTIA: exactly that one push, nothing after it, holding the
        // signature in the one encoding the leader's key produces. The solution
        // is outside the block hash but inside its weight, and Verify parses
        // DER laxly, so bytes a relay appended, or the leader's own signature
        // re-encoded with padding, could otherwise push the leader's block past
        // the weight limit. Checked before Verify and before anything is marked.
        // (-posgossipnobodycheck, tests only, skips the encoding check too, so
        // that DriveRound's judgement can be shown to hold alone.)
        if (!block->proof.solution.GetOp(pc, op, leader_sig) || leader_sig.empty() ||
            pc != block->proof.solution.end()) {
            return PosGossipAction::Invalid;
        }
        if (!m_gossip_no_body_check && !IsStrictLowSEcdsaSignature(leader_sig)) {
            LogPrintf("PoS gossip: proposal %s refused: its leader signature is not in its one encoding (%u bytes); the sender is at fault, not the leader\n",
                      hash.GetHex(), (unsigned)leader_sig.size());
            return PosGossipAction::Invalid;
        }
        if (!parts->leader.Verify(hash, leader_sig)) return PosGossipAction::Invalid;
    }
    // The tip can change a moment before the producer thread sees it. The round
    // state is then still the old tip's: a proposal recorded into it would be
    // dropped, if the chain moved back, or cleared when the producer catches
    // up, and never taken again, being marked as seen and its body as fetched.
    // So it waits, unmarked, until the producer has followed the tip
    // (TakeEarlyProposals), which also relays it.
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        if (!m_last_tip.IsNull() && m_last_tip != block->hashPrevBlock) {
            auto& early = m_early_proposals;
            early.erase(std::remove_if(early.begin(), early.end(), [&](const auto& b) { return b->hashPrevBlock != block->hashPrevBlock; }), early.end());
            const bool held = std::any_of(early.begin(), early.end(), [&](const auto& b) { return b->GetHash() == hash; });
            if (!held && early.size() < 8 * (size_t)PosMaxCommitteeMembers()) early.push_back(block);
            wait_for_producer = true;
        }
    }
    if (wait_for_producer) {
        Wake();
        return PosGossipAction::Ignore;
    }
    // Every check a sender can fail is behind it: the proposal is the leader's,
    // as the leader signed it. Check collection exhaustion, stale-anchor reset,
    // and equivocation BEFORE marking `m_seen_proposals`, so a peer's legitimate
    // re-proposal on Bitcoin's active branch resets a stale collection cleanly
    // and is recorded rather than dropped as already seen.
    const uint256 content_id = PosGossipContentId(*block);
    const auto mark_seen_and_fetched = [&]() {
        // m_gossip_mutex held.
        const bool inserted = m_seen_proposals.insert(content_id).second;
        if (m_seen_proposals.size() > 20000) {
            m_seen_proposals.clear();
            m_seen_proposals.insert(content_id);
        }
        if (auto f = m_fetches.find(hash); f != m_fetches.end()) {
            f->second.done = true;
            f->second.wanted = false;
            f->second.pending.reset();
        }
        return inserted;
    };

    // Equivocation handling BEFORE the costly full validation (the leader's
    // signature already proves authorship of this hash).
    //
    // Two honest cases also produce a second block from the same leader at one
    // height:
    //   1. Collection exhaustion: when all rounds of a collection ran without
    //      certifying, every member builds and proposes a fresh block. Within
    //      half a round of exhaustion (for clock skew), a second block starts
    //      the next collection instead of convicting its leader.
    //   2. Replaced Bitcoin anchor (`anchor-stale`): when a below-quorum block
    //      is refused because Bitcoin replaced its anchor, or a rolled-back tip
    //      resets the round on one member before a staggered peer has finished
    //      its own wait, the resetting leader re-proposes on Bitcoin's active
    //      branch while the peer still holds the pre-reorg candidate. Asking the
    //      parent daemon directly (without `g_anchor_ok_cache`) distinguishes
    //      that confirmed stale candidate from equivocation and resets the
    //      peer's stale collection into the fresh one. Conversely, an out-of-order
    //      pre-reorg proposal whose own anchor is already confirmed stale is
    //      ignored without convicting its leader.
    bool equivocation_evidence = false;
    bool check_stale_anchors = false;
    uint64_t seq_before = 0;
    uint32_t existing_anchor_height = 0;
    uint256 existing_anchor_hash;
    uint256 existing_block_hash;
    std::vector<uint256> restart_lock;
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        if (m_seen_proposals.count(content_id)) return PosGossipAction::Ignore;
        const bool round_height = PosRoundCertsApply(m_chainparams.GetConsensus().hashGenesisBlock, height);
        if (!round_height && m_round_height == height &&
            (m_excluded.count(parts->leader) || m_candidates.count(parts->leader))) {
            const int64_t now = GetTimeMillis() + m_debug_round_skew_ms;
            const std::optional<int64_t> exhausted = RoundsExhaustedAtMs(height);
            if (exhausted && now + RoundMs() / 2 >= *exhausted) {
                restart_lock = RestartCollection(height, now);
            }
        }
        if (round_height) {
            // From the round-certificate height (§6): a leader proposes again on
            // each new anchor, so a second block is equivocation only on one
            // (leader, height, parent, anchor); the store keeps at most 8 anchors
            // per leader and always the one on this node's daemon's current tip.
            if (m_round_height < height) {
                m_round_height = height;
                m_candidates.clear();
                m_empty_origin_ms.reset();
                m_round_candidates.clear();
                m_excluded.clear();
                m_invalid_blocks.clear();
                m_anchor_deferred.clear();
                m_round_store.PruneBelow((uint32_t)height);
            }
            if (m_excluded.count(parts->leader)) {
                mark_seen_and_fetched();
                return PosGossipAction::Ignore;
            }
            const int known = MainchainKnownHeight();
            switch (m_round_store.Add(parts->leader, (uint32_t)height, block->hashPrevBlock, block->m_anchor_height, block->m_anchor_hash,
                                      hash, known >= 0 ? (uint32_t)known : 0, MainchainLastTip())) {
            case PosProposalStore::Verdict::KEPT:
                break;
            case PosProposalStore::Verdict::DUPLICATE:
                mark_seen_and_fetched();
                return PosGossipAction::Ignore;
            case PosProposalStore::Verdict::IGNORED:
                return PosGossipAction::Ignore; // ignored, not punished
            case PosProposalStore::Verdict::EQUIVOCATION:
                mark_seen_and_fetched();
                m_excluded.insert(parts->leader);
                {
                    std::optional<int64_t> dropped_origin;
                    for (auto it = m_round_candidates.begin(); it != m_round_candidates.end();) {
                        if (it->second.first == parts->leader) {
                            if (!dropped_origin || it->second.second.origin_ms < *dropped_origin) {
                                dropped_origin = it->second.second.origin_ms;
                            }
                            m_invalid_blocks.erase(it->first);
                            it = m_round_candidates.erase(it);
                        } else {
                            it = std::next(it);
                        }
                    }
                    if (m_candidates.empty() && m_round_candidates.empty() && dropped_origin) {
                        m_empty_origin_ms = *dropped_origin;
                    }
                }
                equivocation_evidence = true;
                break;
            }
        } else if (m_round_height == height) {
            if (m_excluded.count(parts->leader)) {
                mark_seen_and_fetched();
                return PosGossipAction::Ignore;
            }
            auto it = m_candidates.find(parts->leader);
            if (it != m_candidates.end()) {
                if (it->second.block->GetHash() == hash) {
                    mark_seen_and_fetched();
                    return PosGossipAction::Ignore; // same block, duplicate
                }
                // Two distinct proposals from the same leader on the exact same
                // (height, parent, anchor) are unconditional equivocation even
                // before this node sees that Bitcoin anchor (and cannot be
                // masked by an earlier stale-anchor proposal).
                const bool same_anchor =
                    it->second.block->m_anchor_height == block->m_anchor_height &&
                    it->second.block->m_anchor_hash == block->m_anchor_hash;
                if (same_anchor || !(g_con_bitcoin_anchor && g_validate_anchor)) {
                    mark_seen_and_fetched();
                    m_excluded.insert(parts->leader); // exclude the equivocator
                    m_invalid_blocks.erase(it->second.block->GetHash());
                    DropCandidate(parts->leader);     // drop the block we had backed too
                    equivocation_evidence = true;
                } else {
                    if (const auto st = m_stale_proposals.find({height, parts->leader});
                        st != m_stale_proposals.end() && st->second >= 1) {
                        mark_seen_and_fetched();
                        return PosGossipAction::Ignore;
                    }
                    check_stale_anchors = true;
                    seq_before = m_collection_seq;
                    existing_block_hash = it->second.block->GetHash();
                    existing_anchor_height = it->second.block->m_anchor_height;
                    existing_anchor_hash = it->second.block->m_anchor_hash;
                }
            }
        }
    }
    PosSigningSendQueries(restart_lock);

    if (check_stale_anchors) {
        const std::vector<AnchorStanding> standing = CheckMainchainAnchorsStandingFresh(
            {{existing_anchor_height, existing_anchor_hash},
             {block->m_anchor_height, block->m_anchor_hash}},
            PosSigningDaemonBudgetMs());
        const AnchorStanding existing = standing.size() == 2 ? standing[0] : AnchorStanding::Unknown;
        const AnchorStanding incoming = standing.size() == 2 ? standing[1] : AnchorStanding::Unknown;
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        if (m_seen_proposals.count(content_id)) return PosGossipAction::Ignore;
        // Re-check unconditional same-anchor equivocation against the current
        // candidate before Unknown/Stale early returns in case a concurrent
        // proposal replaced it while CheckMainchainAnchorsStandingFresh ran.
        if (m_round_height == height && !m_excluded.count(parts->leader)) {
            auto it = m_candidates.find(parts->leader);
            if (it != m_candidates.end() && it->second.block->GetHash() != hash &&
                it->second.block->m_anchor_height == block->m_anchor_height &&
                it->second.block->m_anchor_hash == block->m_anchor_hash) {
                mark_seen_and_fetched();
                m_excluded.insert(parts->leader);
                m_invalid_blocks.erase(it->second.block->GetHash());
                DropCandidate(parts->leader);
                equivocation_evidence = true;
            }
        }
        if (!equivocation_evidence) {
            if (existing == AnchorStanding::Unknown || incoming == AnchorStanding::Unknown) {
                return PosGossipAction::Ignore;
            }
            if (existing == AnchorStanding::Stale) {
                if (m_round_height == height) {
                    auto it = m_candidates.find(parts->leader);
                    if (it != m_candidates.end() && it->second.block->GetHash() == existing_block_hash) {
                        if (m_collection_seq == seq_before && incoming == AnchorStanding::Standing) {
                            LogPrintf("PoS gossip: candidate %s at height %d lost its Bitcoin anchor; starting the height again\n",
                                      existing_block_hash.GetHex(), height);
                            ResetRound();
                        } else {
                            LogPrintf("PoS gossip: dropping stale-anchor candidate %s at height %d without wiping concurrent proposals\n",
                                      existing_block_hash.GetHex(), height);
                            DropCandidate(parts->leader);
                            m_anchor_deferred.erase(parts->leader);
                            m_invalid_blocks.erase(existing_block_hash);
                            if (m_backed_hash == existing_block_hash) {
                                m_collected.clear();
                                m_backed_hash.SetNull();
                                m_backed_block.reset();
                                m_signed_round = -1;
                            }
                        }
                    }
                }
            }
            if (incoming == AnchorStanding::Stale) {
                if (m_stale_proposals.size() >= 4 * (size_t)PosMaxCommitteeMembers() &&
                    !m_stale_proposals.count({height, parts->leader})) {
                    m_stale_proposals.clear();
                }
                ++m_stale_proposals[{height, parts->leader}];
                mark_seen_and_fetched();
                return PosGossipAction::Ignore;
            }
            if (m_round_height == height) {
                if (m_excluded.count(parts->leader)) {
                    mark_seen_and_fetched();
                    return PosGossipAction::Ignore;
                }
                auto it = m_candidates.find(parts->leader);
                if (it != m_candidates.end()) {
                    if (it->second.block->GetHash() == hash) {
                        mark_seen_and_fetched();
                        return PosGossipAction::Ignore;
                    }
                    if (existing == AnchorStanding::Standing && incoming == AnchorStanding::Standing &&
                        it->second.block->GetHash() == existing_block_hash) {
                        mark_seen_and_fetched();
                        m_excluded.insert(parts->leader);
                        m_invalid_blocks.erase(it->second.block->GetHash());
                        DropCandidate(parts->leader);
                        equivocation_evidence = true;
                    } else {
                        return PosGossipAction::Ignore;
                    }
                }
            }
        }
    }

    if (equivocation_evidence) {
        LogPrintf("PoS gossip: leader %s equivocated at height %d — excluding it\n",
                  HexStr(parts->leader).substr(0, 16), height);
        Wake();                              // re-pick the backed leader promptly
        return PosGossipAction::Relay;       // propagate the evidence so all nodes exclude it
    }

    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        if (!mark_seen_and_fetched()) return PosGossipAction::Ignore; // a copy, meanwhile
    }
    // Timestamp sanity (node policy, not consensus): with a clock that agrees
    // with its peers', this member does not back a proposal stamped more than
    // POS_PROPOSAL_AHEAD_SECONDS beyond both its clock and the earliest stamp
    // consensus allows, so certified blocks keep times close to real time.
    // With a doubtful clock it backs proposals as before (the node warns).
    {
        const Consensus::Params& cparams = m_chainparams.GetConsensus();
        const uint64_t total_weight = PosTotalWeight(reg);
        const uint64_t slot = PosExpRaceActive(cparams, height)
                                  ? PosVrfSlotExp(lbeta, weight, total_weight)
                                  : PosVrfSlot(lbeta, weight, total_weight);
        int64_t consensus_min = (int64_t)tip->nTime + PosSlotGateSeconds(cparams, height, slot);
        consensus_min = std::max<int64_t>(consensus_min, node::PosEarliestBlockTime(cparams, tip));
        int64_t median_time_past;
        {
            LOCK(cs_main);
            median_time_past = tip->GetMedianTimePast();
        }
        consensus_min = std::max<int64_t>(consensus_min, median_time_past + 1);
        // The other way, consensus alone bounds the stamp: no valid block is
        // stamped before its slot opens, the median time past, or the minimum
        // spacing after its parent. The round schedule starts at round 0's
        // stamp, counting a proposal this member has left aside for its anchor
        // and so never validates, so an earlier stamp would let such a
        // proposal start the schedule in the past and run the collection out
        // at once, at every collection it ranks first in. Below the floor,
        // the proposal is invalid wherever it is judged: not backed, not
        // relayed. This is exactly the consensus floor, never stricter.
        const int64_t stamp_floor = GossipStampFloor(cparams, tip, median_time_past, height, slot);
        if (block->GetBlockTime() < stamp_floor) {
            LogPrintf("PoS gossip: not backing proposal %s at height %d: stamped %d s before the earliest time consensus allows\n",
                      hash.GetHex(), height, stamp_floor - block->GetBlockTime());
            return PosGossipAction::Ignore;
        }
        const int64_t now = GetTime<std::chrono::seconds>().count();
        if (PosProposalTooFarAhead(block->GetBlockTime(), consensus_min, now,
                                   PosClockAgreesWithPeers(GetPeerClockOffset()))) {
            LogPrintf("PoS gossip: not backing proposal %s at height %d: stamped %d s after this node's clock\n",
                      hash.GetHex(), height, block->GetBlockTime() - now);
            return PosGossipAction::Ignore;
        }
    }
    // Record the proposal as a candidate after only the cheap, objective checks
    // (sortition eligibility, leader signature, equivocation). Full block
    // validation (TestBlockValidity) is deferred to the moment we are about to
    // *sign* the backed proposal — paper Principle 6 step 10, "verify only after
    // the first vote, to reduce the effort of verifying more than one block." So
    // we validate ~one block per round instead of every proposal on the message
    // thread; an invalid backed block is caught at sign time and its leader is
    // excluded (the committee routes to the next valid leader).
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        RecordCandidate(block, parts->leader, lbeta, height);
    }
    Wake(); // let the worker drive this round promptly
    return PosGossipAction::Relay;
}

PosGossipAction PosProducer::OnShare(const PosShare& share)
{
    if (m_debug_share_delay_ms > 0) UninterruptibleSleep(std::chrono::milliseconds{m_debug_share_delay_ms});
    // From the round-certificate height a legacy share counts nowhere (A.30).
    {
        LOCK(cs_main);
        const CBlockIndex* tip = m_chainman.ActiveChain().Tip();
        if (tip && PosRoundCertsApply(m_chainparams.GetConsensus().hashGenesisBlock, tip->nHeight + 1)) {
            return PosGossipAction::Ignore;
        }
    }
    // Deduplicate on the share's whole content, never on (block, member) alone:
    // anyone can sign a share for a block under a key of their own and name a
    // committee member as its author, and keying on the pair let that forgery
    // shadow the member's real share at every node it reached first. Identical
    // bytes always earn the identical verdict, so skipping them stays safe.
    const uint256 share_id = SerializeHash(share);
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        if (m_invalid_blocks.count(share.block_hash)) return PosGossipAction::Ignore;
        if (!m_seen_shares.insert(share_id).second) return PosGossipAction::Ignore;
        if (m_seen_shares.size() > 200000) m_seen_shares.clear();
    }
    // Crypto validation (registry-independent, objective): malformed sizes, a bad
    // proof-of-possession, or a signature that does not verify is provable garbage.
    if (share.bls_pubkey.size() != BLS_PK_SIZE || share.bls_pop.size() != BLS_SIG_SIZE ||
        share.bls_share.size() != BLS_SIG_SIZE || share.vrf_proof.size() != VRF_PROOF_SIZE || !share.pubkey.IsValid()) {
        return PosGossipAction::Invalid;
    }
    // Under the public committee a certificate is verified against the BLS key
    // the member's staking output registered, so a share under any other key can
    // never be part of one. Drop it before the pairings and without relaying it:
    // a forgery naming a member then costs no crypto and reaches nobody. Ignored
    // rather than punished, since peers running older code relay such shares.
    // The registered key's proof of possession was verified when it connected.
    bool pop_known = false;
    if (g_pos_public_committee) {
        const std::vector<unsigned char> registered = StakeRegistry::GetInstance().GetBls(share.pubkey, /*canonical=*/false);
        if (registered.empty() || registered != share.bls_pubkey) return PosGossipAction::Ignore;
        pop_known = true;
    }
    // Test only (-posroundtestrelabel): the share of another staker registered
    // with one of this producer's BLS keys, re-sent under this producer's key.
    if (m_test_relabel && g_pos_public_committee) {
        const CBlockIndex* tip = WITH_LOCK(cs_main, return m_chainman.ActiveChain().Tip());
        for (const CKey& k : Keys()) {
            const CPubKey pub = k.GetPubKey();
            if (pub == share.pubkey || StakeRegistry::GetInstance().GetBls(pub, /*canonical=*/false) != share.bls_pubkey || !tip) continue;
            PosShare copy = share;
            copy.pubkey = pub;
            const uint256 seed = PosSeedForChild(tip);
            const auto proof = VrfProve(k, Span<const unsigned char>(seed.begin(), 32));
            if (!proof) continue;
            copy.vrf_proof = *proof;
            if (m_relabelled.insert(SerializeHash(copy)).second) FloodShare(copy);
        }
    }
    // Classify the share BEFORE any pairing: for the proposal we are backing
    // this round, for some other known candidate (a different round's leader —
    // relay so its aggregators get it), or for nothing we know (junk — drop, do
    // not amplify). A share for nothing we know was dropped anyway, after paying
    // for its verification.
    bool is_backed = false, is_candidate = false;
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        if (m_invalid_blocks.count(share.block_hash)) return PosGossipAction::Ignore;
        is_backed = (!m_backed_hash.IsNull() && share.block_hash == m_backed_hash);
        if (!is_backed) {
            for (const auto& [leader, cand] : m_candidates) {
                (void)leader;
                if (cand.block->GetHash() == share.block_hash) { is_candidate = true; break; }
            }
        }
    }
    if (!is_backed && !is_candidate) return PosGossipAction::Ignore;
    // A member's proof-of-possession is the same bytes every block, so its
    // (costly) pairing check is cached after the first success — measured to
    // halve the per-share cost at large committees. The signature share is
    // per-block and always verified.
    uint256 pop_key;
    {
        CSHA256 hasher;
        hasher.Write(share.bls_pubkey.data(), share.bls_pubkey.size());
        hasher.Write(share.bls_pop.data(), share.bls_pop.size());
        hasher.Finalize(pop_key.begin());
    }
    bool pop_cached = pop_known;
    if (!pop_cached) {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        pop_cached = m_pop_verified.count(pop_key) > 0;
    }
    if (!pop_cached) {
        if (!BlsVerifyPossession(share.bls_pubkey, share.bls_pop)) return PosGossipAction::Invalid;
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        if (m_pop_verified.size() > 4096) m_pop_verified.clear();
        m_pop_verified.insert(pop_key);
    }
    if (!BlsVerify(share.bls_pubkey, Span<const unsigned char>(share.block_hash.begin(), 32), share.bls_share)) return PosGossipAction::Invalid;
    if (!is_backed) return PosGossipAction::Relay; // a known candidate (classified above)
    // For the backed proposal we can (and must) check the signer's sortition. The
    // proposal extends the active tip, so the slot seed is that of the tip.
    CBlockIndex* tip;
    {
        LOCK(cs_main);
        tip = m_chainman.ActiveChain().Tip();
    }
    if (!tip) return PosGossipAction::Relay;
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        if (m_round_height != tip->nHeight + 1 || m_backed_hash != share.block_hash) return PosGossipAction::Relay; // round moved on
    }
    const uint256 seed = PosSeedForChild(tip);
    const StakeRegistry& reg = StakeRegistry::GetInstance();
    const uint64_t weight = reg.GetWeight(share.pubkey);
    if (weight == 0) return PosGossipAction::Invalid;
    if (g_pos_public_committee) {
        // Membership is the deterministic schedule prefix; the share's VRF
        // proof is vestigial in this mode and not verified. The share must be
        // signed with the member's REGISTERED BLS key, since the certificate's
        // aggregate is verified against registry keys — a share under any other
        // key would only assemble into a certificate that fails validation.
        if (!PosPublicCommitteeSetAt(reg, seed, tip->nHeight + 1).count(share.pubkey)) return PosGossipAction::Invalid;
        if (reg.GetBls(share.pubkey, PosFinalityActiveAt(tip->nHeight + 1)) != share.bls_pubkey) return PosGossipAction::Invalid;
    } else {
    uint256 beta;
    if (!VrfVerify(share.pubkey, Span<const unsigned char>(seed.begin(), 32), share.vrf_proof, beta)) return PosGossipAction::Invalid;
    if (!PosVrfIsCommitteeMember(beta, weight, PosTotalWeight(reg))) return PosGossipAction::Invalid;
    }
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        if (m_backed_hash == share.block_hash && m_collected.size() < (size_t)PosMaxCommitteeMembers()) {
            m_collected[share.pubkey] = share;
        }
    }
    Wake(); // a new share may complete the quorum
    return PosGossipAction::Relay;
}

void PosProducer::BroadcastCertificate(const CBlockHeader& header)
{
    if (PosFinalityActiveAt(header.block_height)) return;
    if (!m_connman) return;
    m_connman->ForEachNode([&](CNode* pnode) {
        m_connman->PushMessage(pnode, CNetMsgMaker(pnode->GetCommonVersion()).Make(NetMsgType::POSCERT, header));
    });
}

std::optional<CBlockHeader> PosProducer::GetCertificate(const uint256& hash)
{
    std::lock_guard<std::mutex> lock(m_gossip_mutex);
    auto it = m_recent_certs.find(hash);
    if (it != m_recent_certs.end()) return it->second;
    auto cit = m_certified.find(hash);
    if (cit != m_certified.end()) return cit->second;
    return std::nullopt;
}

bool PosProducer::TryConnectCertified()
{
    // A committee member that share-signed the proposal (or collected it as a
    // round candidate) already validated and holds the FULL block body; the
    // certificate was the only missing piece. Attach it and connect.
    uint256 tip_before;
    int active_tip_height = -1;
    {
        LOCK(cs_main);
        if (const CBlockIndex* tip = m_chainman.ActiveChain().Tip()) {
            tip_before = tip->GetBlockHash();
            active_tip_height = tip->nHeight;
        } else {
            return false;
        }
    }

    struct ReadyCertifiedCandidate {
        uint256 hash;
        uint256 content_id;
        CBlockHeader header;
        std::shared_ptr<const CBlock> body;
        bool previously_attempted{false};
    };

    const int64_t now_steady_ms = PosSigningSteadyMs();
    std::vector<ReadyCertifiedCandidate> ready;
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        for (auto hit = m_certified_heights.upper_bound(active_tip_height); hit != m_certified_heights.end(); ++hit) {
            for (const uint256& h : hit->second) {
                const auto cit = m_certified.find(h);
                if (cit == m_certified.end()) continue;
                const CBlockHeader& hdr = cit->second;
                const uint256 cid = PosGossipContentId(hdr);
                const auto ait = m_connect_attempted_certs.find(cid);
                if (ait != m_connect_attempted_certs.end() &&
                    now_steady_ms - ait->second < POS_CERT_CONNECT_RETRY_MS) {
                    continue;
                }
                std::shared_ptr<const CBlock> body;
                for (const auto& [leader, cand] : m_candidates) {
                    (void)leader;
                    if (cand.block && cand.block->GetHash() == h) {
                        body = cand.block;
                        break;
                    }
                }
                if (!body && m_backed_block && m_backed_block->GetHash() == h) {
                    body = m_backed_block;
                }
                if (!body) continue;
                ready.push_back(ReadyCertifiedCandidate{h, cid, hdr, std::move(body), ait != m_connect_attempted_certs.end()});
            }
        }
    }
    if (ready.empty()) return false;

    // Try fresh unattempted certified candidates before cooldown-expired retries.
    std::stable_sort(ready.begin(), ready.end(), [](const ReadyCertifiedCandidate& a, const ReadyCertifiedCandidate& b) {
        return !a.previously_attempted && b.previously_attempted;
    });

    for (const ReadyCertifiedCandidate& item : ready) {
        {
            std::lock_guard<std::mutex> lock(m_gossip_mutex);
            if (m_connect_attempted_certs.size() >= 2 * POS_MAX_CACHED_CERTS &&
                !m_connect_attempted_certs.count(item.content_id)) {
                m_connect_attempted_certs.clear();
            }
            m_connect_attempted_certs[item.content_id] = PosSigningSteadyMs();
        }
        auto full = std::make_shared<CBlock>(*item.body);
        full->proof.solution = item.header.proof.solution;
        bool accepted = false;
        {
            PosP2PBlockSenderScope sender_scope(ChainstateManager::PosRivalPeerTracker::PRODUCER_GOSSIP_SOURCE);
            accepted = m_chainman.ProcessNewBlock(m_chainparams, full, /*force_processing=*/true, nullptr);
        }
        bool stored_have_data = false;
        bool tip_advanced = false;
        {
            LOCK(cs_main);
            const CBlockIndex* pindex = m_chainman.m_blockman.LookupBlockIndex(item.hash);
            stored_have_data = pindex && (pindex->nStatus & BLOCK_HAVE_DATA);
            const CBlockIndex* tip_now = m_chainman.ActiveChain().Tip();
            tip_advanced = tip_now && tip_now->GetBlockHash() != tip_before;
        }
        if (accepted && stored_have_data) {
            std::lock_guard<std::mutex> lock(m_gossip_mutex);
            if (auto f = m_fetches.find(item.hash); f != m_fetches.end()) {
                f->second.done = true;
                f->second.wanted = false;
                f->second.pending.reset();
            }
        }
        if (tip_advanced) {
            LogPrintf("PoS gossip: adopted certified block %s at height %d from certificate gossip\n",
                      item.hash.GetHex(), (int)full->block_height);
            return true;
        }
    }
    return false;
}

//! How many committee members a certificate names (for logging only).
static int PopulatedSignerCount(const CBlockHeader& header)
{
    if (auto cert = ParsePosRoundCertSolution(header.proof.solution)) return cert->seats;
    if (auto cert = ParsePosBlsBitfieldSolution(header.proof.solution)) {
        return cert->seats >= 0 ? cert->seats : (int)PosBitfieldPopcount(cert->bitfield);
    }
    if (auto cert = ParsePosBlsSolution(header.proof.solution)) return (int)cert->members.size();
    return 0;
}

static bool InsertBoundedSeenCert(std::unordered_set<uint256, SaltedTxidHasher>& set,
                                  std::deque<uint256>& order,
                                  const uint256& cid,
                                  size_t max_entries)
{
    if (!set.insert(cid).second) return false;
    order.push_back(cid);
    while (order.size() > max_entries) {
        set.erase(order.front());
        order.pop_front();
    }
    return true;
}

bool PosCertificateSeenBefore(const CBlockHeader& header)
{
    static Mutex mutex;
    static std::unordered_set<uint256, SaltedTxidHasher> seen GUARDED_BY(mutex);
    static std::deque<uint256> order GUARDED_BY(mutex);
    const uint256 id = PosGossipContentId(header);
    LOCK(mutex);
    return !InsertBoundedSeenCert(seen, order, id, PosProducer::POS_MAX_SEEN_CERTS);
}

PosCertJudge PosCertificateJudge(bool parent_is_tip, bool held, bool record_present)
{
    // Whether the block is held does not enter: a held child of the tip is
    // transient (between a disconnect and the next ActivateBestChain, which
    // connects it), and the parent's state is the same either way.
    (void)held;
    if (parent_is_tip) return PosCertJudge::REGISTRY;
    return record_present ? PosCertJudge::RECORD : PosCertJudge::SKIP;
}

PosGossipAction PosVerifyCertificate(const CBlockHeader& header, ChainstateManager& chainman,
                                     const Consensus::Params& consensus, int& height_out)
{
    const uint256 hash = header.GetHash();
    // Certificates exist only under the BLS committee (the certificate is the
    // header's proof solution, member-independent block hash).
    if (!g_pos_bls || g_pos_committee_size <= 1) return PosGossipAction::Ignore;
    // Structural: it must be the BLS challenge form.
    std::optional<PosChallengeParts> parts = ParsePosBlockChallenge(header.proof.challenge);
    if (!parts || !parts->is_bls) return PosGossipAction::Invalid;
    // Parent lookup: gives the height and the slot seed / registry context. A
    // certificate on an unknown branch cannot be verified — neither pin nor relay.
    const CBlockIndex* parent;
    bool parent_is_tip = false;
    bool already_have = false;
    bool self_connected_validated = false;
    {
        LOCK(cs_main);
        parent = chainman.m_blockman.LookupBlockIndex(header.hashPrevBlock);
        parent_is_tip = parent && parent == chainman.ActiveChain().Tip();
        const CBlockIndex* self = chainman.m_blockman.LookupBlockIndex(hash);
        already_have = self && (self->nStatus & BLOCK_HAVE_DATA);
        self_connected_validated =
            already_have && !(self->nStatus & BLOCK_FAILED_MASK) && self->IsValid(BLOCK_VALID_SCRIPTS) &&
            self->pprev && self->pprev == parent;
    }
    if (!parent) return PosGossipAction::Ignore;
    const int height = parent->nHeight + 1;
    const StakeRegistry& reg = StakeRegistry::GetInstance();
    // The leader signature (and structural size) is self-contained and objective,
    // so provable garbage is penalised. Under the bitfield form this is all
    // CheckProof verifies; the aggregate is registry-dependent (below).
    if (!CheckProof(header, consensus)) return PosGossipAction::Invalid;
    // Only a FULL-quorum certificate pins anyone: a sub-quorum escaping-stall
    // block is deliberately second-class (never immediately final, loses
    // fork-choice to quorum siblings) and must not suppress production.
    int signer_count = 0;
    if (g_pos_public_committee && PosRoundCertsActiveAt(consensus.hashGenesisBlock, height)) {
        // Round-bound forms, verified by the same helper as ConnectBlock, and
        // judged as the bitfield form below: only a structure that does not
        // decode is objective; the rest is the registry's, so it is the peer's
        // fault only for a child of our tip. Only the quorum form pins anyone:
        // an escape certificate is uncertified, like a below-quorum one.
        std::string reason;
        PosRoundCertForm form{PosRoundCertForm::QUORUM};
        int seats;
        std::optional<PosRoundCommitteeRecord> record;
        if (!parent_is_tip) {
            record = PosRoundCommitteeOf(header.hashPrevBlock);
            if (record && !(record->has_leader_weights && record->has_election_config_fingerprint) && !self_connected_validated) {
                record.reset();
            }
        }
        const PosCertJudge judge = PosCertificateJudge(parent_is_tip, already_have, record.has_value());
        if (judge == PosCertJudge::SKIP) return PosGossipAction::Ignore;
        if (judge == PosCertJudge::RECORD) {
            // A parent that is not the tip: judged by the committee its state
            // leaves, from the record written when a child of it was checked
            // (a sibling of the tip is the competing certificate the hold
            // exists for).
            seats = PosVerifyAdoptedRoundCertificate(header, *record, reason);
            if (seats < 0) return reason == "bad-posround-malformed" ? PosGossipAction::Invalid : PosGossipAction::Ignore;
            height_out = height;
            if (already_have) return PosGossipAction::Relay;
            signer_count = seats;
        } else {
        // The parent is the tip, so the registry is that parent's state, for a
        // block held (stored, not connected) or not: verify against it, and
        // record that parent's committee then.
        PosRoundCommitteeRecord committee;
        seats = PosVerifyRoundCertificate(header, parent, reg, reason, &form, &committee);
        if (seats < 0) {
            if (reason == "bad-posround-malformed") return PosGossipAction::Invalid;
            {
                LOCK(cs_main);
                if (parent == chainman.ActiveChain().Tip()) return PosGossipAction::Invalid;
            }
            return PosGossipAction::Ignore;
        }
        PosRecordRoundCommittee(committee);
        if (already_have) {
            if (form != PosRoundCertForm::QUORUM) return PosGossipAction::Ignore;
            height_out = height;
            return PosGossipAction::Relay;
        }
        if (form != PosRoundCertForm::QUORUM) return PosGossipAction::Ignore;
        signer_count = seats;
        }
    } else if (g_pos_public_committee) {
        // Bitfield certificate: aggregate + membership verified against the
        // registry via the SAME helper as ConnectBlock (so gossip-accept and
        // block-validation cannot diverge). Registry-dependent failures are
        // subjective (Ignore, our tip may not be the cert's branch); only a
        // malformed structure is objective (Invalid) — and so is every failure
        // of a certificate for a child of our tip, where the registry IS the
        // parent's state. Since certificates are deduplicated by content, a
        // peer could otherwise feed endless garbage variants of one live
        // certificate, each costing a pairing, for free.
        std::string reason;
        const int signers = PosVerifyBitfieldCertificate(header, parent, reg, reason);
        if (signers < 0) {
            if (reason == "bad-posbls-bitfield-malformed") return PosGossipAction::Invalid;
            // The registry was read without cs_main: only blame the peer if
            // the tip did not move under us while verifying.
            if (parent_is_tip) {
                LOCK(cs_main);
                if (parent == chainman.ActiveChain().Tip()) return PosGossipAction::Invalid;
            }
            return PosGossipAction::Ignore;
        }
        if (signers < PosSlotQuorumAt(reg, height)) return PosGossipAction::Ignore;
        signer_count = signers;
    } else {
        // Full-member certificate: members carry their own keys and VRF proofs;
        // membership and quorum mirror ConnectBlock, registry-dependent so
        // failures are ignored (not penalised).
        std::optional<PosBlsCertificate> cert = ParsePosBlsSolution(header.proof.solution);
        if (!cert || cert->members.empty()) return PosGossipAction::Invalid; // an unsigned header is not a certificate
        std::set<CPubKey> named;
        for (const PosBlsMember& m : cert->members) {
            if (!named.insert(m.pubkey).second) return PosGossipAction::Invalid; // duplicate member
        }
        if ((int)named.size() < PosSlotQuorum(reg)) return PosGossipAction::Ignore;
        if ((int)named.size() > PosMaxCommitteeMembers()) return PosGossipAction::Ignore;
        const uint256 seed = PosSeedForChild(parent);
        const uint64_t total = PosTotalWeight(reg);
        for (const PosBlsMember& m : cert->members) {
            if (reg.GetWeight(m.pubkey) == 0) return PosGossipAction::Ignore;
            uint256 beta;
            if (!VrfVerify(m.pubkey, Span<const unsigned char>(seed.begin(), 32), m.proof, beta)) return PosGossipAction::Invalid;
            if (!PosVrfIsCommitteeMember(beta, reg.GetWeight(m.pubkey), total)) return PosGossipAction::Ignore;
        }
        signer_count = (int)named.size();
    }
    height_out = height;
    (void)signer_count;
    return PosGossipAction::Relay;
}

namespace {

void InsertBoundedCertCache(std::map<uint256, CBlockHeader>& certs,
                            std::map<int, std::set<uint256>>& heights,
                            std::map<uint256, int>& height_of,
                            const uint256& hash, int height, const CBlockHeader& header,
                            int active_tip_height,
                            const std::function<void(const CBlockHeader&, bool)>& on_evict = nullptr)
{
    const auto existing = height_of.find(hash);
    if (existing != height_of.end()) {
        if (existing->second != height) {
            const auto target_it = heights.find(height);
            if (target_it != heights.end() && target_it->second.size() >= PosProducer::POS_MAX_CERTS_PER_HEIGHT) {
                return;
            }
            const auto old_it = heights.find(existing->second);
            if (old_it != heights.end()) {
                old_it->second.erase(hash);
                if (old_it->second.empty()) heights.erase(old_it);
            }
            existing->second = height;
            heights[height].insert(hash);
        }
        const auto cit = certs.find(hash);
        if (on_evict && cit != certs.end() && PosGossipContentId(cit->second) != PosGossipContentId(header)) {
            on_evict(cit->second, /*allow_replay=*/false);
        }
        certs[hash] = header;
        return;
    }

    // 1. Per-height cap preserving earliest verified certificates at this height.
    const auto hit = heights.find(height);
    if (hit != heights.end() && hit->second.size() >= PosProducer::POS_MAX_CERTS_PER_HEIGHT) {
        return;
    }

    // 2. Total capacity eviction across heights:
    //    First evict heights strictly < active_tip_height (lowest height first).
    while (certs.size() >= PosProducer::POS_MAX_CACHED_CERTS && !heights.empty() &&
           heights.begin()->first < active_tip_height) {
        if (height < heights.begin()->first) {
            return;
        }
        auto lowest = heights.begin();
        for (const uint256& h : lowest->second) {
            const auto cit = certs.find(h);
            if (cit != certs.end()) {
                if (on_evict) on_evict(cit->second, /*allow_replay=*/false);
                certs.erase(cit);
            }
            height_of.erase(h);
        }
        heights.erase(lowest);
    }

    //    Second, if all remaining heights are >= active_tip_height and the cache
    //    is still at capacity, evict from the furthest future height
    //    (std::prev(heights.end())), never evicting tip+1.
    if (certs.size() >= PosProducer::POS_MAX_CACHED_CERTS && !heights.empty()) {
        auto highest = std::prev(heights.end());
        if (height >= highest->first) {
            return;
        }
        while (certs.size() >= PosProducer::POS_MAX_CACHED_CERTS && !heights.empty()) {
            highest = std::prev(heights.end());
            if (height >= highest->first) {
                return;
            }
            auto victim_it = std::prev(highest->second.end());
            const auto cit = certs.find(*victim_it);
            if (cit != certs.end()) {
                if (on_evict) on_evict(cit->second, /*allow_replay=*/true);
                certs.erase(cit);
            }
            height_of.erase(*victim_it);
            highest->second.erase(victim_it);
            if (highest->second.empty()) {
                heights.erase(highest);
            }
        }
    }

    certs[hash] = header;
    heights[height].insert(hash);
    height_of.emplace(hash, height);
}

bool CheckCertMapsConsistent(const std::map<uint256, CBlockHeader>& certs,
                             const std::map<int, std::set<uint256>>& heights,
                             const std::map<uint256, int>& height_of)
{
    if (certs.size() != height_of.size() || certs.size() > PosProducer::POS_MAX_CACHED_CERTS) return false;
    size_t total = 0;
    for (const auto& [h, set] : heights) {
        if (set.empty() || set.size() > PosProducer::POS_MAX_CERTS_PER_HEIGHT) return false;
        total += set.size();
        for (const uint256& hash : set) {
            if (!certs.count(hash)) return false;
            const auto it = height_of.find(hash);
            if (it == height_of.end() || it->second != h) return false;
        }
    }
    return total == certs.size();
}

} // namespace

void PosProducer::RecordCertifiedForTesting(const CBlockHeader& header, int height, int active_tip_height)
{
    if (active_tip_height < 0) {
        active_tip_height = WITH_LOCK(cs_main, return m_chainman.ActiveChain().Height());
    }
    std::lock_guard<std::mutex> lock(m_gossip_mutex);
    RecordCertifiedLocked(header.GetHash(), height, header, active_tip_height);
}

void PosProducer::RememberRecentCertForTesting(const CBlockHeader& header, int height, int active_tip_height)
{
    if (active_tip_height < 0) {
        active_tip_height = WITH_LOCK(cs_main, return m_chainman.ActiveChain().Height());
    }
    std::lock_guard<std::mutex> lock(m_gossip_mutex);
    RememberRecentCertLocked(header.GetHash(), height, header, active_tip_height);
}

bool PosProducer::SubmitAssembledForTesting(const std::shared_ptr<CBlock>& final_block,
                                            int height,
                                            int round_index,
                                            size_t members_n,
                                            int signer_units,
                                            bool carries_quorum)
{
    return SubmitAssembled(final_block, height, round_index, members_n, signer_units, carries_quorum);
}

bool PosProducer::CheckCertCacheConsistencyForTesting()
{
    std::lock_guard<std::mutex> lock(m_gossip_mutex);
    return CheckCertMapsConsistent(m_certified, m_certified_heights, m_certified_height_of) &&
           CheckCertMapsConsistent(m_recent_certs, m_recent_cert_heights, m_recent_cert_height_of);
}

void PosProducer::RememberRecentCertLocked(const uint256& hash, int height, const CBlockHeader& header, int active_tip_height)
{
    const int incoming_signers = PosCertificateMembers(header, height);
    if (const auto existing_recent = m_recent_certs.find(hash); existing_recent != m_recent_certs.end()) {
        if (incoming_signers < PosCertificateMembers(existing_recent->second, height)) {
            return;
        }
    }
    if (const auto existing_cert = m_certified.find(hash); existing_cert != m_certified.end()) {
        if (incoming_signers < PosCertificateMembers(existing_cert->second, height)) {
            return;
        }
    }
    InsertBoundedCertCache(m_recent_certs, m_recent_cert_heights, m_recent_cert_height_of,
                           hash, height, header, active_tip_height);
}

void PosProducer::RecordCertifiedLocked(const uint256& hash, int height, const CBlockHeader& header, int active_tip_height)
{
    auto existing = m_certified.find(hash);
    if (existing != m_certified.end()) {
        const int existing_signers = PosCertificateMembers(existing->second, height);
        const int incoming_signers = PosCertificateMembers(header, height);
        if (incoming_signers < existing_signers) {
            RememberRecentCertLocked(hash, height, header, active_tip_height);
            return;
        }
    }
    InsertBoundedCertCache(m_certified, m_certified_heights, m_certified_height_of,
                           hash, height, header, active_tip_height,
                           [this](const CBlockHeader& evicted, bool allow_replay) {
                               const uint256 cid = PosGossipContentId(evicted);
                               if (allow_replay && m_seen_certs.erase(cid) > 0) {
                                   const auto it = std::find(m_seen_certs_order.begin(), m_seen_certs_order.end(), cid);
                                   if (it != m_seen_certs_order.end()) m_seen_certs_order.erase(it);
                               }
                               m_connect_attempted_certs.erase(cid);
                           });
    RememberRecentCertLocked(hash, height, header, active_tip_height);
}

PosGossipAction PosProducer::OnCertificate(const CBlockHeader& header)
{
    const uint256 hash = header.GetHash();
    const uint256 cid = PosGossipContentId(header);
    // Deduplicate on the certificate, not just the block hash it certifies: the
    // hash excludes the proof solution, so a malleated certificate shares it with
    // the genuine one, and keying on the hash let whichever arrived first shut
    // the other out. A garbage copy then suppressed the real certificate (and
    // the finality signal it carries) at every producer it reached first.
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        if (m_seen_certs.count(cid) > 0 || m_seen_invalid_certs.count(cid) > 0) {
            return PosGossipAction::Ignore;
        }
    }
    int height = 0;
    const PosGossipAction verdict = PosVerifyCertificate(header, m_chainman, m_chainparams.GetConsensus(), height);
    if (verdict == PosGossipAction::Invalid) {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        InsertBoundedSeenCert(m_seen_invalid_certs, m_seen_invalid_certs_order, cid, POS_MAX_SEEN_INVALID_CERTS);
        return PosGossipAction::Invalid;
    }
    if (verdict != PosGossipAction::Relay) return verdict;
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        if (!InsertBoundedSeenCert(m_seen_certs, m_seen_certs_order, cid, POS_MAX_SEEN_CERTS)) {
            return PosGossipAction::Ignore;
        }
    }
    // A competing certificate holds this node's finality at that height until
    // its block has been received and judged (validation.h).
    PosNoteCompetingCertificate(hash, height);
    // The signing check: a verified certificate decides its height.
    PosSigningNoteCertificate(PosCertifiedBlock{hash, height, header.hashPrevBlock, header.m_anchor_height, header.m_anchor_hash},
                              PosCertRoute::CERTIFICATE);
    if (!PosSigningFlushPendingHold()) {
        LogPrintf("PoS gossip: failed to flush durable certificate hold marker for %s at height %d\n",
                  hash.GetHex(), height);
    }
    const int signer_count = PopulatedSignerCount(header);
    // A verified quorum certificate: pin this height. No rival will be
    // proposed, backed or signed here (Step/DriveRound), and the block is
    // completed on the spot if we hold its validated proposal body.
    const int active_tip_height = WITH_LOCK(cs_main, return m_chainman.ActiveChain().Height());
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        RecordCertifiedLocked(hash, height, header, std::max(0, active_tip_height - 1));
    }
    LogPrintf("PoS gossip: certificate received for block %s at height %d (%d members)\n",
              hash.GetHex(), height, signer_count);
    TryConnectCertified();
    Wake(); // re-evaluate holds and rounds immediately
    return PosGossipAction::Relay;
}

void PosProducer::OnVerifiedCertificate(const CBlockHeader& header, int height, int signer_count)
{
    const uint256 hash = header.GetHash();
    const uint256 cid = PosGossipContentId(header);
    const int active_tip_height = WITH_LOCK(cs_main, return m_chainman.ActiveChain().Height());
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        (void)InsertBoundedSeenCert(m_seen_certs, m_seen_certs_order, cid, POS_MAX_SEEN_CERTS);
        RecordCertifiedLocked(hash, height, header, std::max(0, active_tip_height - 1));
    }
    LogPrintf("PoS gossip: certificate received for block %s at height %d (%d members)\n",
              hash.GetHex(), height, signer_count);
    TryConnectCertified();
    Wake();
}
