// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// SEQUENTIA: autonomous Proof-of-Stake block producer.
//
// The committee-certification cryptography and the produce-one-block logic are
// driven today by the generateposblock / getposblocktemplate+submitposblock
// RPCs (an external coordinator calls them each slot). This module adds the
// missing piece for a coordinator-free node: a background thread that, when the
// operator supplies one or more staking keys (-posproducerkey), detects its own
// eligibility each round, waits out the slot clock, and assembles, signs, and
// submits a block on its own. The same thread runs the peer-to-peer
// gossip-and-sign committee with BLS aggregation
// (doc/sequentia/proposals/autonomous-committee.md §12); ProducePosBlock covers
// the leader-only and single-host cases.
//
// ProducePosBlock() is the shared produce-one-block core, factored out of
// generateposblock so the RPC and the thread run identical signing logic.

#ifndef BITCOIN_POS_PRODUCER_H
#define BITCOIN_POS_PRODUCER_H

#include <key.h>
#include <primitives/block.h>
#include <pos_round_engine.h>
#include <pos_round_nominate.h>
#include <pos_round_voter.h>
#include <primitives/transaction.h>
#include <pubkey.h>
#include <serialize.h>
#include <uint256.h>
#include <util/hasher.h>
#include <validationinterface.h>

#include <condition_variable>
#include <deque>
#include <functional>
#include <limits>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
#include <tuple>
#include <string>
#include <thread>
#include <unordered_set>
#include <utility>
#include <vector>

class CBlock;
class CBlockIndex;
class CChainParams;
class ChainstateManager;
namespace Consensus { struct Params; }
class CConnman;
class CTxMemPool;
class ChainstateManager;

/** What a peer should do with a gossip message after the local producer has
 *  examined it (the producer is the only component with the round/registry
 *  context to judge a committee message). */
enum class PosGossipAction {
    Ignore,   //!< duplicate, off-tip, stale, or an equivocating duplicate — drop, no relay, no penalty
    Relay,    //!< new and valid — relay to our other peers
    Invalid,  //!< malformed, forged eligibility, or bad signature — drop and penalise the sender
};

/** SEQUENTIA: one committee member's contribution to a proposed block, gossiped
 *  as a `posshare`: its BLS signature share over the proposal's (member-
 *  independent) block hash, plus everything the leader needs to put the member
 *  into the certificate — its staking key, sortition-eligibility VRF proof, BLS
 *  public key, and BLS proof-of-possession. */
struct PosShare {
    uint256 block_hash;
    CPubKey pubkey;
    std::vector<unsigned char> vrf_proof;
    std::vector<unsigned char> bls_pubkey;
    std::vector<unsigned char> bls_pop;
    std::vector<unsigned char> bls_share;

    SERIALIZE_METHODS(PosShare, obj)
    {
        READWRITE(obj.block_hash, obj.pubkey, obj.vrf_proof, obj.bls_pubkey, obj.bls_pop, obj.bls_share);
    }
};

/** SEQUENTIA: the bandwidth-efficient form of a `posproposal` (BIP152-style). It
 *  carries the block header (which includes the proof, so the leader's staging
 *  signature rides along) and the coinbase in full — both unique to the proposer —
 *  plus the *ids* of the remaining transactions, which the receiver looks up in
 *  its mempool to rebuild the block. The header's merkle root verifies the
 *  reconstruction; a miss is repaired by fetching the full block (getposproposal).*/
struct PosCompactProposal {
    CBlockHeader header;
    CTransactionRef coinbase;
    std::vector<uint256> txids; //!< non-coinbase transaction ids, in block order

    SERIALIZE_METHODS(PosCompactProposal, obj)
    {
        READWRITE(obj.header, obj.coinbase, obj.txids);
    }
};

/** Build the compact form of an assembled/unsigned proposal block. */
PosCompactProposal MakePosCompactProposal(const CBlock& block);

/** Rebuild the full block from a compact proposal using `mempool`. Returns the
 *  block only if every referenced transaction is present AND the reconstructed
 *  merkle root matches the header; otherwise nullptr (the caller fetches the full
 *  block). */
std::shared_ptr<CBlock> ReconstructPosProposal(const PosCompactProposal& compact, CTxMemPool& mempool,
                                               bool segwit_active = true);
//! SEQUENTIA: whether the block's witnesses match its coinbase's witness
//! commitment (no witness at all when it has none, or before segwit is
//! active), as ContextualCheckBlock checks them. A rebuilt proposal must pass
//! it: the txid merkle root does not bind witnesses.
bool PosProposalWitnessesMatch(const CBlock& block, bool segwit_active);
//! SEQUENTIA: what in a proposal's body does not match its own signed header,
//! or nothing: the txid merkle root (with duplicates), the coinbase input's
//! unbound witness, the witness commitment. Such a body is its sender's fault,
//! never the leader's, who signed only the header.
std::optional<std::string> PosProposalBodyFault(const CBlock& block, bool segwit_active);

/** The outcome of producing one PoS block, for RPC result formatting. */
struct PosProduceResult {
    uint256 hash;
    int height{0};
    size_t rank{0};
    int countersignatures{0};
    bool vrf{false};
    uint256 vrf_output;
    uint64_t vrf_slot{0};
};

/** Failure category for ProducePosBlock, so an RPC caller can map it to the
 *  matching JSON-RPC error code while the node-layer helper stays free of any
 *  RPC dependency. */
enum class PosProduceError {
    NONE,        //!< success
    NOT_STAKER,  //!< the key is not a registered staker for this slot
    INVALID_KEY, //!< a supplied key is invalid
    BAD_PARAM,   //!< a caller parameter is out of range (e.g. too many keys)
    MISC,        //!< a recoverable failure (signing, sub-quorum committee, ...)
    INTERNAL,    //!< an internal error (template assembly, block not accepted)
};

/** Assemble, sign, and submit one PoS block extending the active tip, with
 *  `leader_key` as the elected proposer and `committee_keys` as any additional
 *  committee signing keys held locally (empty for leader-only / committee=1).
 *
 *  This is the shared core of generateposblock and the autonomous producer: it
 *  computes the slot seed, the leader's election rank/VRF sortition, the
 *  committee eligibility proofs, the block template, the leader (and committee)
 *  signatures, verifies the proof, and calls ProcessNewBlock. It does NOT wait
 *  for a slot to open — the caller is responsible for slot timing — but the
 *  block's own nTime is advanced to the proposer's slot so it is consensus-valid.
 *
 *  Returns true with `result` filled on success; false with a human-readable
 *  `error` and an `err_kind` category otherwise. */
bool ProducePosBlock(ChainstateManager& chainman, CTxMemPool& mempool,
                     const CChainParams& chainparams, const CKey& leader_key,
                     const std::vector<CKey>& committee_keys,
                     PosProduceResult& result, std::string& error,
                     PosProduceError& err_kind);

/** TEST ONLY (recertifyposblock): give `block`, a child of the active tip on
 *  the public BLS committee, a new certificate signed by `leader_key` and the
 *  committee members among `member_keys`. The block hash is unchanged (the
 *  certificate lies outside it), so one block can be handed to different nodes
 *  with different certificates, as a member signing twice can. Returns the
 *  seats the new certificate carries, or -1 with `error` set. */
int PosRecertifyBlock(ChainstateManager& chainman, CBlock& block, const CKey& leader_key,
                      const std::vector<CKey>& member_keys, std::string& error);

/** Background thread that produces PoS blocks autonomously from a set of staking
 *  keys, with no external coordinator. Reacts to new tips via the validation
 *  interface and runs the local slot clock; on each round it elects the
 *  best-ranked of its keys as leader and produces a block once that leader's
 *  slot opens (never faster than one slot interval since the parent — the
 *  paper's soft lower-bound cadence floor). */
class PosRoundEngine;
class ProducerRoundEnv;

/** §12's second arm at the child of `tip` (RV141 M1: the lookup and the
 *  releases in one function a case can drive): the block this member signed at
 *  the parent's height, other than the parent, that still binds, when none of
 *  the arm's releases holds; nullopt when the member may vote and lead.
 *  `parent_final`: the parent is immediately final here; `evidence`: it
 *  carries the escaping-stall evidence (both asked only when they decide). */
/** The record parts of an own vote's sink from its signing gate (RV145 L2:
 *  one function a case can drive): the check is the gate's, the record its
 *  append, and a vote recorded but not sent gets the gate's withheld mark. */
PosRoundOwnVoteParts PosRoundGateParts(PosSigningGate& gate, int height, uint32_t round, PosVoteKind kind);

std::optional<PosBoundBlock> PosRoundArmRival(const CBlockIndex* tip, int64_t now_ms, int64_t round_ms, bool anchoring,
                                              const std::function<bool()>& parent_final, const std::function<bool()>& evidence);

/** Our keys refused on `parent` because the slot of the anchor they were given is
 *  taken by a block that can no longer be sent. They do not lead there until the
 *  daemon's tip moves. A block may be anchored below that tip (a contested tip, a
 *  daemon that did not answer): the slot of the tip itself may then be free, so
 *  the key is tried again after RETRY_MS. */
class PosTakenSlots
{
public:
    static constexpr int64_t RETRY_MS{30000};
    void Add(const uint256& parent, const uint256& daemon_tip, const uint256& anchor, const CPubKey& id, int64_t now_ms)
    {
        if (daemon_tip.IsNull()) return;
        if (m_parent != parent || m_daemon_tip != daemon_tip) m_until.clear();
        m_parent = parent;
        m_daemon_tip = daemon_tip;
        m_until[id] = anchor == daemon_tip ? std::numeric_limits<int64_t>::max() : now_ms + RETRY_MS;
    }
    bool Has(const uint256& parent, const uint256& daemon_tip, const CPubKey& id, int64_t now_ms) const
    {
        const auto it = m_until.find(id);
        return it != m_until.end() && m_parent == parent && m_daemon_tip == daemon_tip && now_ms < it->second;
    }

private:
    uint256 m_parent, m_daemon_tip;
    std::map<CPubKey, int64_t> m_until;
};

class PosProducer final : public CValidationInterface, public std::enable_shared_from_this<PosProducer>
{
public:
    /** The round engine (pos_round_engine.h): it works only at heights where
     *  the round-bound certificates are the rule, and holds nothing elsewhere. */
    PosRoundEngine& RoundEngine() { return *m_round; }

    PosProducer(ChainstateManager& chainman, CTxMemPool& mempool,
                const CChainParams& chainparams, CConnman* connman, std::vector<CKey> keys);
    ~PosProducer();

    /** Register for tip notifications and gossip, and start the worker thread.
     *  The producer must be owned by a std::shared_ptr: each gossip message and
     *  each validation callback holds a reference while it runs, so a thread
     *  still inside one when the producer is stopped keeps it alive until it
     *  returns. Returns false, and starts nothing, while another producer is
     *  active: a second one would never be stopped, since shutdown stops only
     *  the node's own. */
    bool Start();
    /** Unregister from tip notifications and gossip, stop the worker thread,
     *  and join it. Idempotent. A callback already running may still finish
     *  after this returns; the object is destroyed when its last reference
     *  goes. */
    void Stop();

    /** A snapshot of the producer's signing keys. */
    std::vector<CKey> Keys() const;
    /** Add staking keys to a RUNNING producer, so enabling another stake at
     *  runtime takes effect at once rather than at the next restart. Keys the
     *  producer already holds are skipped; returns how many were new. The
     *  worker thread and the message thread each work from a snapshot taken
     *  under the key lock, so no in-flight round observes a half-updated set. */
    size_t AddKeys(const std::vector<CKey>& keys);

    // --- Gossip committee (called from net_processing on the message thread) ---
    //
    //! Ingest a peer's `posproposal` (an elected leader's unsigned block). Records
    //! it into the current round if new and valid. Returns the relay/penalty action.
    PosGossipAction OnProposal(const std::shared_ptr<const CBlock>& block);
    //! Ingest a peer's `posshare`. Collects it if it matches a block we proposed
    //! and the signer is sortition-eligible. Returns the relay/penalty action.
    PosGossipAction OnShare(const PosShare& share);
    //! Return the full proposal block we hold for `hash` (a round candidate), to
    //! answer a peer's getposproposal, or nullptr.
    std::shared_ptr<const CBlock> GetProposalBlock(const uint256& hash);
    //! Ingest a peer's `poscert` (the header of a quorum-certified block; the
    //! completed certificate is in its proof solution). A valid certificate is
    //! the partition-crossing finality signal (honest-splits fix 3A): it pins
    //! this node to the certified block at that height — no rival is proposed,
    //! backed or signed there — and if we already hold the validated proposal
    //! body (we share-signed it, or collected it as a round candidate) the
    //! block is completed and connected on the spot. Returns the relay/penalty
    //! action; the caller fetches the body via getposproposal when we lack it.
    PosGossipAction OnCertificate(const CBlockHeader& header);
    //! Record an already-verified full-quorum certificate delivered by
    //! PosCertificateService, attempt immediate completion from any held
    //! proposal body, and wake the producer loop.
    void OnVerifiedCertificate(const CBlockHeader& header, int height, int signer_count);
    //! Reset proposal-fetch completion state for `hash` after its stored block
    //! body was discarded or revived lacking data, and trigger a fresh fetch.
    void RearmProposalFetch(const uint256& hash);
    //! Wake the producer thread when external certificate or pin state changes.
    void WakeFromCertService() { Wake(); }
    //! The certificate (certified header) we hold for `hash`, to answer a
    //! peer's getposcert, or nullopt. Served from the recent-certificate
    //! cache, which keeps certificates we verified OR assembled ourselves.
    std::optional<CBlockHeader> GetCertificate(const uint256& hash);
    //! Whether this exact proposal (hash and staging solution) was already
    //! processed, so a compact copy need not be reconstructed again.
    bool ProposalSeen(const CBlockHeader& header);
    //! SEQUENTIA: a peer announced proposal `hash` (a compact proposal, a full
    //! one, or a certificate): it is one the body may be fetched from.
    void NoteProposalSource(const uint256& hash, const uint256& parent, int64_t peer);
    //! Ask for the body of `hash` from the first announcer that may be asked
    //! (each at most once per POS_PROPOSAL_FETCH_RETRY_SECONDS), unless the body
    //! is in or a request made less than AnswerMs() ago is
    //! still unanswered.
    void FetchProposal(const uint256& hash, int64_t now_ms_override = -1);
    //! The body `peer` sent for `hash` was refused: ask the next announcer now.
    void ProposalFetchFailed(const uint256& hash, int64_t peer);
    //! `peer` disconnected: it is no source any more, and a request pending on it
    //! moves on to the next announcer.
    void ForgetProposalPeer(int64_t peer);
    //! A round vote or nomination from `peer` named `block`: it is a source of
    //! the body, which is fetched through the same book if this node lacks it.
    void NoteRoundBodySource(const uint256& block, const uint256& parent, int64_t peer);

protected:
    void UpdatedBlockTip(const CBlockIndex* pindexNew, const CBlockIndex* pindexFork,
                         bool fInitialDownload) override;
    //! A block left the active chain: also where no UpdatedBlockTip follows
    //! (invalidateblock, and the anchor watcher's invalidation of blocks whose
    //! Bitcoin anchor was reorganized away), the round engine follows the tip.
    void BlockDisconnected(const std::shared_ptr<const CBlock>& block, const CBlockIndex* pindex) override;

private:
    void ThreadLoop();
    //! Evaluate eligibility for the current tip and, if a slot is due, produce a
    //! block. Returns how long to sleep (ms) before the next evaluation.
    int64_t Step();

    //! Leader path for a distributed BLS committee: build the unsigned block,
    //! sign it, and flood it as a proposal. Every eligible member proposes, so
    //! the candidate set (and thus the round-robin leader order) is complete and
    //! common to all nodes.
    //! Returns false when the signing check refused the proposal (the caller tries again).
    bool ProposeGossip(const CKey& leader_key);
    //! Drive the active gossip round on the worker thread: sign the round's
    //! backed proposal (the round-robin leader), collect/flood shares, and — on a
    //! quorum — assemble and submit. The round index advances with time so a
    //! failed (equivocating/withholding) leader is deterministically excluded and
    //! the committee converges on the next-lowest-VRF leader (paper P6 §9).
    //! Returns the poll interval (short while a round is in progress).
    int64_t DriveRound();
    //! SEQUENTIA, from the round-certificate height: this node's part in the
    //! rounds (pos_round_engine.h): prevote, precommit, nominate, assemble.
    //! Returns how long to sleep (ms).
    int64_t DriveRoundEngine(const CBlockIndex* tip);
    //! Whether `block` (a candidate at the tip's child) is valid on this
    //! node's view; cached per (tip, block). m_gossip_mutex not held.
    bool RoundBlockValid(const CBlock& block);
    std::map<std::tuple<uint256, uint256, uint256>, bool> m_round_valid; //!< (tip, block, Bitcoin tip seen) -> valid
    std::set<uint256> m_round_assembled;                      //!< blocks this node assembled a certificate for
    std::map<uint256, int64_t> m_round_assembly_tried;        //!< block -> when an assembly of it was last refused
    std::map<std::pair<int, uint256>, uint32_t> m_escape_seen;   //!< (h, p) -> the round the condition was first seen in
    std::map<std::pair<int, uint256>, int64_t> m_escape_entry;   //!< (h, p) -> the entry (wall ms) the state below belongs to
    std::map<std::pair<int, uint256>, PosDaemonAnswer> m_escape_answer; //!< (h, p) -> the daemon's first answer to a query sent after that entry
    std::set<std::pair<std::pair<int, uint256>, uint64_t>> m_escape_logged; //!< stops already logged
    std::tuple<int, uint32_t, uint256> m_nominate_logged;        //!< the round whose nomination was last logged
    std::pair<int, uint256> m_arm_logged;                          //!< the (height, parent) the second arm was last logged at
    //! §12, the second arm at a round height: whether this member must not
    //! vote, escape-sign or lead at the tip's child.
    bool RoundArmHolds(const CBlockIndex* tip, int64_t now_ms);
    std::map<std::pair<int, uint256>, uint64_t> m_escape_resume; //!< (h, p) -> round the rounds resume at, once withdrawn (past the top: never)
    std::map<uint256, std::pair<int, int>> m_escape_assembled;   //!< block -> {height, seats} of the escape certificate assembled here
    std::set<std::tuple<uint32_t, uint256, uint32_t>> m_round_nominated; //!< (height, parent, round) nominated here
    std::tuple<int, uint32_t, int> m_round_logged{-1, 0, 0}; //!< the last (height, round, step) logged
    //! Record a proposal as a round candidate (resetting on a new height). The
    //! first block seen from a given leader wins, so an equivocating leader's
    //! later blocks are dropped. m_gossip_mutex held.
    void RecordCandidate(const std::shared_ptr<const CBlock>& block, const CPubKey& leader, const uint256& leader_beta, int height);
    //! Remove `leader` from m_candidates, keeping its schedule origin in
    //! m_empty_origin_ms if the collection now has no candidates left so the
    //! collection still runs out and restarts. m_gossip_mutex held.
    void DropCandidate(const CPubKey& leader);

public:
    //! Make `block` a round candidate without the checks OnProposal applies, so
    //! unit tests can exercise share handling for a block the node knows.
    void AddCandidateForTesting(const std::shared_ptr<const CBlock>& block, const CPubKey& leader)
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        RecordCandidate(block, leader, uint256(), 1);
    }
    int64_t StepForTesting() { return Step(); }
    int64_t DriveRoundForTesting() { return DriveRound(); }
    bool ProposeGossipForTesting(const CKey& leader_key) { return ProposeGossip(leader_key); }
    void SetByzantineForTesting(bool equivocate, int fake_anchor, bool invalid)
    {
        m_byzantine_equivocate = equivocate;
        m_byzantine_fake_anchor = fake_anchor;
        m_byzantine_invalid = invalid;
    }
    int ProposedHeightForTesting()
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        return m_proposed_height;
    }
    void RetryProposalFetchesForTesting(int64_t now_ms_override = -1) { RetryProposalFetches(now_ms_override); }
    bool IsProposalFetchDoneForTesting(const uint256& hash)
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        const auto it = m_fetches.find(hash);
        return it != m_fetches.end() && it->second.done;
    }
    bool IsProposalFetchPendingForTesting(const uint256& hash)
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        const auto it = m_fetches.find(hash);
        return it != m_fetches.end() && it->second.pending.has_value();
    }
    static constexpr size_t POS_MAX_CACHED_CERTS = 100;
    static constexpr size_t POS_MAX_CERTS_PER_HEIGHT = 16;
    static constexpr size_t POS_MAX_SEEN_CERTS = 20000;
    static constexpr size_t POS_MAX_SEEN_INVALID_CERTS = 4096;
    static constexpr int64_t POS_CERT_CONNECT_RETRY_MS = 5000;

    void RecordCertifiedForTesting(const CBlockHeader& header, int height, int active_tip_height = -1);
    void RememberRecentCertForTesting(const CBlockHeader& header, int height, int active_tip_height = -1);
    bool SubmitAssembledForTesting(const std::shared_ptr<CBlock>& final_block,
                                   int height,
                                   int round_index,
                                   size_t members_n,
                                   int signer_units,
                                   bool carries_quorum);
    bool CheckCertCacheConsistencyForTesting();
    bool HasCertifiedForTesting(const uint256& hash)
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        return m_certified.count(hash) > 0;
    }
    bool HasRecentCertForTesting(const uint256& hash)
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        return m_recent_certs.count(hash) > 0;
    }
    std::set<uint256> CertifiedAtHeightForTesting(int height)
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        const auto it = m_certified_heights.find(height);
        return it != m_certified_heights.end() ? it->second : std::set<uint256>{};
    }
    std::optional<int64_t> ScheduleOriginMsForTesting()
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        return ScheduleOriginMs();
    }
    std::optional<int64_t> RoundsExhaustedAtMsForTesting(int height)
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        return RoundsExhaustedAtMs(height);
    }
    std::shared_ptr<const CBlock> BackedForRoundForTesting(int r)
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        return BackedForRound(r);
    }
    bool IsInvalidBlockForTesting(const uint256& block_hash)
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        return m_invalid_blocks.count(block_hash) > 0;
    }
    bool IsAnchorDeferredForTesting(const CPubKey& leader)
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        return m_anchor_deferred.count(leader) > 0;
    }
    bool IsEquivocationExcludedForTesting(const CPubKey& leader)
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        return m_excluded.count(leader) > 0;
    }
    void SetParentTipSeenForTesting(int parent_tip)
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        m_parent_tip_seen = parent_tip;
    }
    int RoundHeightForTesting()
    {
        std::lock_guard<std::mutex> lock(m_gossip_mutex);
        return m_round_height;
    }

private:
    //! The proposal backed in round `r`: the (r+1)-th lowest-leader-VRF candidate,
    //! starting over from the first once every candidate has had a round;
    //! nullptr if no candidate is known. m_gossip_mutex held.
    std::shared_ptr<const CBlock> BackedForRound(int r) const;
    //! Where the round schedule starts (ms): the origin_ms of the first
    //! candidate in the election order, counting candidates left aside for
    //! their anchor, so members whose views of Bitcoin differ keep one
    //! schedule; nullopt with no candidates. m_gossip_mutex held.
    std::optional<int64_t> ScheduleOriginMs() const;
    //! Proposal collection window and round length (ms): local liveness timings
    //! scaled with the committee size, or the -poswindowms/-posroundms overrides.
    int64_t WindowMs() const;
    //! How long a body request waits for its answer (ms): a quarter of the
    //! collection window, at least 150 ms and at most 1,000 ms.
    int64_t AnswerMs() const;
    int64_t RoundMs() const;
    //! How many rounds a collection runs before it is abandoned. m_gossip_mutex held.
    int RoundsPerCollection() const;
    //! When the current collection runs out of rounds without certifying, so
    //! DriveRound restarts it and every producer re-proposes. Derived from the
    //! round-0 block's timestamp and RoundsPerCollection(), so it is the same
    //! instant on every node. nullopt if no round is active at `height`.
    //! m_gossip_mutex held.
    std::optional<int64_t> RoundsExhaustedAtMs(int height) const;
    //! Abandon the exhausted collection at the current height and re-arm our own
    //! proposal (see DriveRound). Returns the block we share-signed at this
    //! height, if any: the caller must query peers for its certificate, since
    //! the re-seeded round's grace is counted from this restart. m_gossip_mutex
    //! held.
    std::vector<uint256> RestartCollection(int height, int64_t now);
    //! Produce shares for every locally-held key that is sortition-eligible for
    //! `block`'s slot.
    std::vector<PosShare> MakeLocalShares(const CBlock& block);
    void FloodProposal(const CBlock& block);
    //! Flood the compact form of a proposal (the normal path; the full block goes
    //! only point-to-point as a getposproposal reply).
    void FloodCompactProposal(const CBlock& block);
    //! Send `a` to half our peers and `b` to the other half — used only by the
    //! regtest equivocation fault-injection to split the committee.
    void FloodProposalSplit(const CBlock& a, const CBlock& b);
    void FloodShare(const PosShare& share);
    //! The seats (off the public committee: members) holding a collected share.
    int CollectedSeats(const CBlockIndex* tip, int height) const;
    //! `backed` with a certificate from the collected shares, or nullptr.
    std::shared_ptr<CBlock> AssembleCollected(const CBlock& backed, const CBlockIndex* tip, int height, size_t& members_n);
    //! Submit an assembled block and, when it satisfies full quorum, flood its
    //! certificate. Whether the block was accepted.
    bool SubmitAssembled(const std::shared_ptr<CBlock>& final_block,
                         int height,
                         int round_index,
                         size_t members_n,
                         int signer_units,
                         bool carries_quorum);
    //! Judge the proposals that arrived before Step() saw the tip they build on.
    void TakeEarlyProposals();
    //! Clear the round state of the height being collected, as after a parent-
    //! chain rollback; the signing record is untouched. m_gossip_mutex held.
    void ResetRound();
    //! The round in which this member signed `block` has ended without a
    //! quorum: assemble it below quorum if the stall release allows it. Returns
    //! true if the block was accepted. Refused because its anchor is confirmed
    //! off Bitcoin's best chain (`anchor-stale`), the height's round is reset
    //! so that this member proposes again on Bitcoin's chain as it now is.
    //! Takes m_gossip_mutex internally.
    bool AssembleEndedRound(const std::shared_ptr<const CBlock>& block, const CBlockIndex* tip, int height, int round_index);
    //! `backed` assembled at quorum from the collected shares and submitted, if
    //! they reach one. Whether a block was submitted. Takes m_gossip_mutex.
    bool AssembleAtQuorum(const CBlock& backed, const CBlockIndex* tip, int height, int round_index);
    //! Flood a certified block's header (the certificate) to all peers.
    void BroadcastCertificate(const CBlockHeader& header);
    //! If we hold both a certificate and the proposal body for the same block,
    //! attach the certificate and submit the completed block. Returns true if
    //! a block was submitted. Takes m_gossip_mutex internally.
    bool TryConnectCertified();
    //! Wake the worker thread (e.g. when a gossip message advances a round).
    void Wake();

    ChainstateManager& m_chainman;
    CTxMemPool& m_mempool;
    const CChainParams& m_chainparams;
    CConnman* const m_connman;
    //! Guarded by m_keys_mutex: AddKeys() writes it from the RPC thread while
    //! Step() (worker) and MakeLocalShares() (message thread) read it.
    mutable std::mutex m_keys_mutex;
    std::vector<CKey> m_keys;

    std::thread m_thread;
    std::mutex m_mutex;
    std::condition_variable m_cv;
    bool m_stop{false};
    bool m_wake{false};
    bool m_running{false};
    //! Regtest fault injection (-posbyzantineequivocate): when leading, propose
    //! two different blocks to disjoint halves of the committee and contribute no
    //! shares, to test that the round-robin routes around a Byzantine leader.
    bool m_byzantine_equivocate{false};
    //! Regtest fault injection (-posbyzantineinvalid): when leading, propose a
    //! consensus-invalid block (two coinbases), to test that lazy validation
    //! excludes the leader and the committee routes to the next valid one.
    bool m_byzantine_invalid{false};
    //! SEQUENTIA TEST ONLY (-posbyzantinefakeanchor): when elected, flood a
    //! proposal whose anchor claims this many parent-chain blocks above the
    //! real one, at a hash the parent chain does not have. 0 = off.
    int m_byzantine_fake_anchor{0};
    //! SEQUENTIA TEST ONLY (-posbyzantinebackdate): when elected, stamp the
    //! proposal this many seconds before its parent's stamp, earlier than
    //! consensus allows. 0 = off.
    int64_t m_byzantine_backdate_s{0};
    bool m_byzantine_stamp_floor_set{false};
    int64_t m_byzantine_stamp_floor{0};
    int64_t m_byzantine_backdates{0};
    //! Regtest only (-posdebugroundskewms): offset added to this node's round
    //! scheduler clock, to study how inter-node clock skew affects round
    //! agreement. Always 0 on a real node.
    int64_t m_debug_round_skew_ms{0};
    //! Regtest only (-posdebugsharedelayms): how long OnShare holds a received
    //! share before handling it, to stop a node with its message handler inside
    //! the producer. Always 0 on a real node.
    int64_t m_debug_share_delay_ms{0};
    //! Regtest only (-posdebugsigndelayms): how far into a round DriveRound
    //! signs at the earliest, as a slow signing check would. Always 0 on a
    //! real node.
    int64_t m_debug_sign_delay_ms{0};
    //! Test-only gossip switches (-posgossipnobodycheck / -posgossipstaleonce);
    //! always false on the named Sequentia networks.
    bool m_gossip_no_body_check{false};
    bool m_gossip_stale_once{false};
    // Test-only round faults (refused on the named networks): each makes this
    // producer misbehave only as a dishonest member could.
    int64_t m_test_late_prevote_ms{0};                   //!< -posroundtestlateprevotems
    bool m_test_split_nomination{false};                 //!< -posroundtestsplitnomination
    int m_test_future_flood{0};                          //!< -posroundtestfutureflood
    bool m_test_relabel{false};                          //!< -posroundtestrelabel
    std::vector<std::pair<int64_t, PosVote>> m_late_votes; //!< own prevotes held back: (send at, vote)
    std::set<std::tuple<int, uint256, uint32_t>> m_flooded; //!< rounds the future flood was sent in
    std::set<uint256> m_relabelled;                      //!< votes and shares already re-sent

    //! One round candidate: a validated proposal and its leader's VRF.
    struct RoundCandidate {
        std::shared_ptr<const CBlock> block;
        uint256 beta;
        //! Where the round schedule starts if this is round 0's proposal: its
        //! stamp, or shortly after this node received it when the stamp is
        //! further ahead (PosRoundOriginMs).
        int64_t origin_ms{0};
    };
    //! The candidates in election order (freshest anchor, then the leader's
    //! election key), leaving out those left aside for their anchor unless
    //! `include_deferred`. m_gossip_mutex held.
    std::vector<const RoundCandidate*> RankedCandidates(bool include_deferred) const;

    // Gossip round state (one round per height). Every eligible member proposes,
    // so all nodes share the candidate set; the round-robin leader for round r is
    // the r-th lowest VRF, advanced by a time-derived index so all nodes exclude
    // the same failed leaders in lockstep. The leader ships its block signature
    // in the proposal, so any node that gathers a quorum assembles.
    std::mutex m_gossip_mutex;
    uint64_t m_collection_seq{0};                      //!< monotonic counter across collection resets/restarts
    int m_round_height{0};                             //!< height we are running rounds for
    std::map<CPubKey, RoundCandidate> m_candidates;    //!< leader -> its validated proposal this round
    std::optional<int64_t> m_empty_origin_ms;          //!< collection origin kept when its last candidate is dropped
    //! From the round-certificate height (§6): proposals per (leader, anchor),
    //! by block hash, with their leader; the store bounds them per leader.
    std::map<uint256, std::pair<CPubKey, RoundCandidate>> m_round_candidates;
    PosProposalStore m_round_store;
    //! This node's own round proposals by (height, parent, anchor): re-sent
    //! when its daemon returns to an anchor it already proposed on.
    std::map<std::tuple<int, uint256, uint256>, std::shared_ptr<const CBlock>> m_own_round_proposals;
    PosTakenSlots m_taken_slots;
    uint256 m_round_proposed_tip; //!< the daemon's tip when this node last proposed at a round height
    std::set<CPubKey> m_excluded;                      //!< leaders excluded this height for equivocation (dropped from schedule)
    //! Proposal block hashes rejected as invalid at m_round_height. Keyed by
    //! block hash so a rejected block stays in m_candidates/m_round_candidates
    //! for view-independent ScheduleOriginMs() parity with anchor-blind peers
    //! (#419) without suppressing later permitted §6 proposals on other anchors
    //! or polluting a restarted collection via an unlocked validation race.
    std::set<uint256> m_invalid_blocks;
    std::map<std::pair<int, CPubKey>, size_t> m_stale_proposals; //!< per-(height, leader) stale-anchor proposals ignored, capping parent RPCs
    //! Leaders whose proposal this height could not be validated YET because
    //! its anchor is not (yet) on this node's view of the parent chain
    //! (anchor-unknown, -stale, -unverifiable), mapped to the parent-chain
    //! height this node knew then. Left out of the ranking, not excluded:
    //! they come back as soon as that view moves (#286).
    std::map<CPubKey, int> m_anchor_deferred;
    //! The parent-chain height this node knows (-1: unknown, or anchors not
    //! validated here). Caps the anchor height a candidate ranks by, so a
    //! proposal claiming an anchor nobody has seen gains nothing (#286).
    int m_parent_tip_seen{-1};
    std::map<CPubKey, PosShare> m_collected;           //!< shares for the currently-backed proposal
    uint256 m_backed_hash;                             //!< hash of the proposal we are signing/collecting for
    std::shared_ptr<const CBlock> m_backed_block;      //!< body of m_backed_hash, kept even if m_candidates changes
    int m_signed_round{-1};                            //!< highest round index we have signed for
    int64_t m_signed_ms{0};                            //!< when we signed in m_signed_round (steady clock, ms)
    int m_refusal_logged_height{0};                    //!< the last refusal by the signing check logged in
    int m_refusal_logged_round{-1};                    //!< DriveRound: at most one line per height and round
    std::string m_signing_hold;                        //!< the hold on signing last logged (PosSigningHold), empty when none
    int m_proposed_height{0};                          //!< height we have already proposed our own block at
    int m_disk_proposal_checked_height{0};             //!< highest height whose prior recorded proposal from disk was settled
    int m_disk_proposal_logged_height{0};              //!< height whose kept prior disk proposal was logged
    bool m_holding_disk_proposal{false};               //!< true while m_proposed_height is held by a prior recorded proposal
    int m_proposal_refused_height{-1};                 //!< height whose proposal refusal by the signing check was logged
    int m_propose_at_height{0};                        //!< height m_propose_at_ms is for
    //! The tip this producer last scheduled from, and when it first saw it
    //! (PosProposalStartMs). Producer thread only.
    uint256 m_tip_seen_hash;
    int64_t m_tip_seen_ms{0};
    int64_t m_propose_at_ms{0};                        //!< whole-second instant to propose at once the slot is open (see Step)
    uint256 m_last_tip;                                //!< active tip last seen by Step(); detects parent-reorg rollbacks
    //! Proposals on a tip Step() has not seen yet, checked but not judged; they
    //! all build on one tip and are bounded like the round candidates.
    std::vector<std::shared_ptr<const CBlock>> m_early_proposals;
    std::set<uint256> m_seen_proposals;                //!< proposal dedup, by hash and staging solution
    //! SEQUENTIA: per proposal, who announced it and whom its body was asked of.
    struct ProposalFetch {
        std::vector<int64_t> sources;                  //!< announcers, in the order they announced
        std::map<int64_t, int64_t> asked;              //!< announcer -> when asked (seconds)
        std::optional<int64_t> pending;                //!< the announcer asked last, while unanswered
        int64_t pending_ms{0};
        bool wanted{false};                            //!< FetchProposal requested the full body
        bool done{false};                              //!< a body that passed the header check is in
        uint256 parent;                                //!< the block the proposal builds on
    };
    std::map<uint256, ProposalFetch> m_fetches;
    //! Per peer, the proposals it is a source for, oldest first: a peer can only
    //! ever remove its own marks (at most PosFetchMarksPerPeer()).
    std::map<int64_t, std::deque<uint256>> m_source_marks;
    //! Remove `peer` as a source of `hash`; the entry goes when no source is left.
    //! Whether a request pending on `peer` for `hash` was dropped with the mark,
    //! so that the caller asks the next announcer. m_gossip_mutex held.
    bool DropProposalMark(int64_t peer, const uint256& hash);
    //! Ask the due announcers again whose answers are late or out of cooldown (the thread loop).
    void RetryProposalFetches(int64_t now_ms_override = -1);
    void RecordCertifiedLocked(const uint256& hash, int height, const CBlockHeader& header, int active_tip_height);
    void RememberRecentCertLocked(const uint256& hash, int height, const CBlockHeader& header, int active_tip_height);
    std::set<uint256> m_seen_shares;                   //!< share dedup, by hash of the whole share

    // Certificate gossip (honest-splits fix 3A, Tier 1). A verified quorum
    // certificate for a height pins this node: it will not propose, back or
    // sign a rival there (this includes the escaping-stall valve — a node
    // that KNOWS a certificate never mints a sub-quorum rival at that
    // height), it tries to complete the block from a held proposal body, and
    // the hold is TIME-BOUNDED (POS_CERT_HOLD_MS) so a certificate whose
    // body is deliberately withheld degrades into a bounded pause, never a
    // deadlock: the share-lock (Tier 2) is where the stronger guarantee
    // lands. State under m_gossip_mutex.
    std::unordered_set<uint256, SaltedTxidHasher> m_seen_certs;         //!< verified certificate dedup, by block hash AND certificate
    std::deque<uint256> m_seen_certs_order;                             //!< FIFO eviction order for m_seen_certs
    std::unordered_set<uint256, SaltedTxidHasher> m_seen_invalid_certs; //!< invalid certificate dedup (isolated from m_seen_certs)
    std::deque<uint256> m_seen_invalid_certs_order;                     //!< FIFO eviction order for m_seen_invalid_certs
    std::map<uint256, int64_t> m_connect_attempted_certs;   //!< content id -> steady ms of last TryConnectCertified attempt
    std::map<uint256, CBlockHeader> m_certified;            //!< block hash -> certified header (the certificate)
    std::map<int, std::set<uint256>> m_certified_heights;   //!< height -> certified block hashes
    std::map<uint256, int> m_certified_height_of;           //!< hash -> height in m_certified_heights
    int m_cert_hold_height{0};                              //!< height the current hold was logged for
    int64_t m_cert_hold_since_ms{0};                        //!< when the hold started
    bool m_cert_hold_logged{false};
    std::map<uint256, CBlockHeader> m_recent_certs;         //!< certificates verified or assembled (serves getposcert; per-height capped, stale heights evicted first)
    std::map<int, std::set<uint256>> m_recent_cert_heights; //!< height -> hashes in m_recent_certs
    std::map<uint256, int> m_recent_cert_height_of;         //!< hash -> height in m_recent_cert_heights
    std::set<uint256> m_pop_verified;                  //!< H(bls_pubkey||pop) pairs that verified: a member's PoP is identical every block, so cache the pairing (registry-held BLS keys retire this entirely)

    // Share-lock (honest-splits fix 3B + the 3A residual). Having share-signed
    // block X at height H, this node does not sign a same-height rival until
    // (a) the round advanced (implicit in the re-vote trigger), (b) it ASKED
    // its peers for a certificate on X (getposcert) and (c) one grace round
    // passed with no certificate arriving; and it does not sign or lead at
    // H+1 on a parent that is a same-height rival of X until the
    // escaping-stall anchor gap has passed (or a bounded grace without
    // anchoring). If X's certificate exists anywhere, it arrives within the
    // grace (a ~few-hundred-byte poscert, one round-trip) and the certificate
    // pin takes over; the quorum arithmetic then makes a second certificate
    // impossible (X's >= quorum signers are all locked, fewer than a quorum
    // remain free). The state lives with the signing record (the signing
    // check, pos_signing_record.h), per height and per signed block, shared
    // with every other signing path and rebuilt at a restart.

    // Committee-equivocation prevention (Change 4a), worker thread only. While
    // the anchor watcher holds a quorum-certified child of the current tip that
    // is not confirmed off the parent chain's best chain
    // (AnchorCertifiedSiblingPending), Step() neither proposes nor drives
    // rounds — no rival is backed or signed at that height — until the block is
    // restored, its anchor is confirmed stale, or the bounded patience
    // (-posanchorrecoverywait; 0 disables) expires so production can never
    // deadlock on an unreachable parent daemon.
    //! Local liveness overrides for the gossip collection window and round
    //! length (-poswindowms / -posroundms; 0 = per-member formula). Not
    //! consensus rules: no block is valid or invalid because of them. A node
    //! tuned differently from its peers lags or leads the round schedule and
    //! simply contributes late (its shares may miss their round) — a
    //! liveness cost for that node only; the share-lock keeps any timing
    //! disagreement from ever becoming a double-sign.
    int64_t m_window_override_ms{0};
    int64_t m_round_override_ms{0};

    //! The node as the round engine sees it, and the engine (declared in this
    //! order, so the engine goes first).
    std::unique_ptr<ProducerRoundEnv> m_round_env;
    std::unique_ptr<PosRoundEngine> m_round;

    int64_t m_recovery_wait_ms{30000};
    uint256 m_recovery_hold_tip;                       //!< tip the current hold started under
    int64_t m_recovery_hold_since_ms{0};
    bool m_recovery_hold_expired_logged{false};
};

/** Verify a gossiped certificate (the header of a quorum-certified block,
 *  the certificate in its proof solution) against the local view: parent
 *  known, leader signature, and a full quorum of committee signatures.
 *  Relay = a valid full-quorum certificate (height in `height_out`); Ignore =
 *  unverifiable here or already held as a block; Invalid = provable garbage.
 *  Shared by the producer and by nodes that run no producer, so every node can
 *  hold its finality for a competing certificate (validation.h). */
/** Seconds before a proposal body asked for and not received is asked for again. */
static constexpr int64_t POS_PROPOSAL_FETCH_RETRY_SECONDS = 10;
//! SEQUENTIA: how long a body request waits for its answer before the next
//! announcer is asked: a quarter of the collection window, within these bounds
//! (PosProducer::AnswerMs).
static constexpr int64_t POS_PROPOSAL_FETCH_ANSWER_MIN_MS = 150;
static constexpr int64_t POS_PROPOSAL_FETCH_ANSWER_MAX_MS = 1000;

/** For a node without a producer: whether this exact certificate (block hash
 *  and certificate) was already judged, so it is not verified again. */
bool PosCertificateSeenBefore(const CBlockHeader& header);

/** SEQUENTIA: which committee judges a round certificate (§12). A parent that
 *  is the tip: the registry, which is that parent's state, whether the block is
 *  held or not. Another parent: its committee record, written when a child of
 *  it was checked; none, and nothing judges it (ignored). A held child of the
 *  tip exists only between a disconnect and the next ActivateBestChain, so the
 *  choice must not turn on whether the block happens to be held. */
enum class PosCertJudge { REGISTRY, RECORD, SKIP };
PosCertJudge PosCertificateJudge(bool parent_is_tip, bool held, bool record_present);

PosGossipAction PosVerifyCertificate(const CBlockHeader& header, ChainstateManager& chainman,
                                     const Consensus::Params& consensus, int& height_out);

/** The running producer (for net_processing to deliver gossip to), or nullptr.
 *  The caller holds a reference for as long as it uses the producer. */
std::shared_ptr<PosProducer> GetActivePosProducer();
void SetActivePosProducerForTesting(std::shared_ptr<PosProducer> producer);

#endif // BITCOIN_POS_PRODUCER_H
