// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// SEQUENTIA: the round engine, the producer's second engine.
//
// At a height where the round-bound certificate forms are the rule
// (validation.cpp PosRoundCertsAt), a committee member signs in numbered
// rounds instead of today's collections and shares (pos_round.h). The engine
// reaches the node only through PosRoundEnv, so the same code runs in the
// producer and, against an in-memory network, in the unit tests.
//
// It holds the votes of one parent per height: the node's active best parent,
// the only one whose committee it can compute (a committee needs the stake
// registry at its parent's state, which the node holds for its active tip
// only). When the active parent at a height changes, the votes for the old
// one are dropped and the engine asks its peers at once for what they hold for
// the new one, at the current round and the one before, every kind.

#ifndef BITCOIN_POS_ROUND_ENGINE_H
#define BITCOIN_POS_ROUND_ENGINE_H

#include <pos_round.h>

#include <cstdint>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <vector>

/** What a round message is, as getposround / posround name it. */
enum class PosRoundMsgKind : uint8_t {
    PREVOTE = 1,
    PRECOMMIT = 2,
    VALVE = 3,
    NOMINATE = 4,
};

/** getposround: what a node holds for one (height, parent, round, kind). */
struct PosRoundQuery {
    uint32_t height{0};
    uint256 parent;
    uint32_t round{0};
    uint8_t kind{0};
    SERIALIZE_METHODS(PosRoundQuery, obj) { READWRITE(obj.height, obj.parent, obj.round, obj.kind); }
};

/** posround: the answer, the hashes of the messages held (at most 512). */
struct PosRoundInventory {
    PosRoundQuery query;
    std::vector<uint256> hashes;
    SERIALIZE_METHODS(PosRoundInventory, obj) { READWRITE(obj.query, obj.hashes); }
};

/** The node, as the engine sees it. */
class PosRoundEnv
{
public:
    virtual ~PosRoundEnv() = default;
    virtual uint256 Genesis() const = 0;
    virtual int64_t NowMs() const = 0;

    //! The parent of the next height: the active tip.
    struct Parent {
        uint256 hash;
        uint32_t height{0}; //!< the parent's own height; the engine works at height + 1
        int64_t time{0};    //!< its stamp
        int64_t mtp{0};     //!< its median time past
        uint32_t anchor_height{0};
        uint256 anchor_hash;
    };
    virtual std::optional<Parent> ActiveTip() const = 0;
    //! The committee of the child of `parent` (the registry mirrors the active tip).
    virtual std::optional<PosRoundCommitteeView> Committee(const Parent& parent) const = 0;

    //! Send a vote to every peer but `except` (-1: all).
    virtual void Broadcast(const PosVote& vote, int64_t except) = 0;
    //! Ask every peer what it holds for (height, parent, round, kind).
    virtual void AskRound(const PosRoundQuery& query) = 0;
};

/** The round engine. Thread-safe: every public method takes its lock. */
class PosRoundEngine
{
public:
    explicit PosRoundEngine(PosRoundEnv& env);

    /** Follow the active tip: on a new parent, set the committee of its child,
     *  drop what was held for the height on another parent, and ask peers for
     *  what they hold on this one. Call before handling messages, and on every
     *  tip change. */
    void FollowTip();

    /** A vote from `peer` (-1: this node's own). `known`: a known committee
     *  address. A vote this node asked `peer` for by getposmsgs is a fetched one:
     *  its round may be older than the window, and it is not relayed on arrival.
     *  Any other is relayed when it is new (FILED) or the first evidence of its
     *  slot (the pair, once). */
    PosRoundBook::Verdict OnVote(const PosVote& vote, int64_t peer, bool known);

    /** The answer to getposround, or nullopt when `peer` asks too often. */
    std::optional<PosRoundInventory> AnswerQuery(const PosRoundQuery& query, int64_t peer);
    /** Which of `inventory`'s hashes to fetch from `peer` (those not held), at
     *  most 512; each is recorded as asked of `peer`. */
    std::vector<uint256> Missing(const PosRoundInventory& inventory, int64_t peer);
    /** The messages `peer` may be sent now for `hashes` (getposmsgs), within the
     *  caps; the rest are kept and come back from DrainDeferred. Hashes not held
     *  are skipped. */
    std::vector<PosVote> Serve(const std::vector<uint256>& hashes, int64_t peer);
    /** Deferred fetches that the caps now allow, per peer. */
    std::vector<std::pair<int64_t, PosVote>> DrainDeferred();
    void ForgetPeer(int64_t peer);

    /** The height and parent the engine works on, if any. */
    std::optional<std::pair<uint32_t, uint256>> Working() const;
    /** The current round at (height, parent): 0 until the clock runs. */
    uint32_t CurrentRound(uint32_t height, const uint256& parent) const;
    /** Tallies and votes, for the voting logic, RPC and tests. */
    int Seats(uint32_t round, PosVoteKind kind, const uint256& block) const;
    std::vector<PosVote> Votes(uint32_t round, PosVoteKind kind) const;
    size_t FailedLastSecond();

private:
    uint32_t CurrentRoundLocked(uint32_t height, const uint256& parent) const;

    PosRoundEnv& m_env;
    mutable std::mutex m_mutex;
    std::optional<PosRoundEnv::Parent> m_parent;   //!< the active tip, whose child the engine works on
    std::optional<PosRoundCommitteeView> m_committee;
    std::unique_ptr<PosRoundBook> m_book;
    PosRoundServeBudget m_serve;
    std::map<uint256, std::pair<int64_t, int64_t>> m_asked; //!< hash -> (peer, when) of getposmsgs requests
};

#endif // BITCOIN_POS_ROUND_ENGINE_H
