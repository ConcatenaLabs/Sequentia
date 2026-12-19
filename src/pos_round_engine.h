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
// only). On every newly observed working parent (a new height, a switch at the
// same height, a restart, a parent connected late) the votes held for another
// parent go, and the engine asks its peers what they hold for the new one:
// one query per peer at a time and per peer's 10-second window, the queries
// in order of worth and dealt across peers, retried until each is answered or
// the height passes. Where no height is scheduled it holds, asks and answers
// nothing.
//
// Catch-up (getposround, posround, getposmsgs): a posround counts only as the
// answer to this node's own outstanding getposround to that peer for that
// query. Each hash it lacks is fetched from that peer, within hard caps per
// peer and in all (FETCHES_PER_PEER, FETCHES_TOTAL). A fetch unanswered
// after FETCH_TIMEOUT_MS, or whose peer disconnects, is given up and its query
// opened again, to be asked of another peer, which lists the hash anew (a
// vote is listed under one query only, so no other answer names it). A vote is
// "fetched" only when it answers this node's own outstanding fetch to that
// peer; a fetched vote of a round older than the direct window is filed but
// not relayed, and one inside the window is relayed as any other.

#ifndef BITCOIN_POS_ROUND_ENGINE_H
#define BITCOIN_POS_ROUND_ENGINE_H

#include <pos_round.h>
#include <pos_round_nominate.h>
#include <pos_round_voter.h>

#include <cstdint>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <set>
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
    bool operator==(const PosRoundQuery& o) const
    {
        return height == o.height && parent == o.parent && round == o.round && kind == o.kind;
    }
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
    //! The wall clock (ms): what the rounds' schedule is read against.
    virtual int64_t NowMs() const = 0;
    //! A steady clock (ms): every budget, window and request timeout.
    virtual int64_t SteadyMs() const = 0;

    //! The parent of the next height: the active tip.
    struct Parent {
        uint256 hash;
        uint32_t height{0}; //!< the parent's own height; the engine works at height + 1
        int64_t time{0};    //!< its stamp
        int64_t mtp{0};     //!< its median time past
        uint32_t anchor_height{0};
        uint256 anchor_hash;
        //! E: the earliest stamp consensus allows a slot-0 leader on this
        //! parent, the origin of its child's rounds (wall ms).
        int64_t origin_ms{0};
        //! Round 0's collection window (ms).
        int64_t window_ms{0};
    };
    //! The active tip and the committee of its child, read together (one
    //! snapshot of the tip and the stake registry, which mirrors it); the
    //! committee is absent when it cannot be computed.
    struct Work {
        Parent parent;
        std::optional<PosRoundCommitteeView> committee;
        //! For round proposers: the slot seed of the parent's child, and every
        //! registered staker's weight at the parent's state.
        uint256 seed;
        std::map<CPubKey, uint64_t> stake;
        uint64_t total_stake{0};
    };
    //! nullopt where the round-bound forms are not the rule at the tip's child.
    virtual std::optional<Work> ActiveWork() const = 0;

    //! The peers that may be asked (connected, past the handshake).
    virtual std::vector<int64_t> Peers() const = 0;
    //! Send a vote to every peer but `except` (-1: all).
    virtual void Broadcast(const PosVote& vote, int64_t except) = 0;
    //! Send a vote to one peer (a fetch's answer).
    virtual void SendVote(int64_t peer, const PosVote& vote) = 0;
    //! getposround to one peer.
    virtual void AskRound(int64_t peer, const PosRoundQuery& query) = 0;
    //! getposmsgs to one peer.
    virtual void Fetch(int64_t peer, const std::vector<uint256>& hashes) = 0;
    //! A nomination to every peer but `except`, or to one peer.
    virtual void BroadcastNomination(const PosNomination& nom, int64_t except) = 0;
    virtual void SendNomination(int64_t peer, const PosNomination& nom) = 0;
    //! The highest round this node's record holds a vote in at (height,
    //! parent): rounds never go back, across a restart too.
    virtual std::optional<uint32_t> RecordedRound(uint32_t height, const uint256& parent) const = 0;
    //! `peer` sent a vote or a nomination for `block` (on `parent`) that was
    //! filed, at once or after waiting for the budget: it announced the block,
    //! so it is one the body may be fetched from (the proposal fetch book).
    virtual void BodySource(const uint256& block, const uint256& parent, int64_t peer) = 0;
};

/** The round engine. Thread-safe: every public method takes its lock, and
 *  calls the environment's sending methods only outside it. */
class PosRoundEngine
{
public:
    explicit PosRoundEngine(PosRoundEnv& env);

    /** Follow the active tip (call on every tip change): on a newly observed
     *  working parent, set the committee of its child, drop what was held for
     *  another parent and every lower height, and queue the catch-up queries.
     *  Where nothing is scheduled any more, everything goes. */
    void FollowTip();

    /** A vote from `peer` (-1: this node's own). `known`: a known committee
     *  address. FILED and the first EVIDENCE are relayed, unless the vote was
     *  fetched and its round is older than the direct window. QUEUED votes are
     *  admitted later by Tick, their verdicts kept for TakeOutcomes. */
    PosRoundBook::Verdict OnVote(const PosVote& vote, int64_t peer, bool known, int64_t addr = -1);
    /** This node's own escape signature, filed and relayed only if no polka of
     *  `round` is held (§8), the check and the filing under one lock. False:
     *  a polka was there, and nothing was filed or sent. */
    bool OnOwnEscape(const PosVote& vote, uint32_t round, int quorum);
    /** This node's own prevote or precommit, verified and filed at once, never
     *  queued (KR197 H1). True only when it is filed (and relayed) or was
     *  already held; false: nothing left. */
    bool OnOwnVote(const PosVote& vote);
    //! Whether some block holds `quorum` prevote seats in `round` at (height, parent) (a polka).
    bool PolkaHeld(uint32_t height, const uint256& parent, uint32_t round, int quorum) const;
    //! The highest round this node has acted in at the working parent (§4).
    std::optional<uint32_t> HighestActed() const;

    /** A nomination from `peer` (§6, §13): only for the working parent's
     *  current round; checked in order (a staker, by lookup; round VRF and
     *  eligibility; polka proof; leader signature), a refusal that took a
     *  verification spending the same budget and share as a bad vote; one per
     *  proposer per round is filed and relayed, a second different one voids
     *  the proposer and is relayed once with the first as evidence. While the
     *  budget is spent a known peer's nomination waits (QUEUED), at most
     *  NOMS_WAITING_PER_ROUND per (height, parent, round) and
     *  NOMS_WAITING_BYTES in all, each at its full size; it leaves the queue
     *  unverified once its round's propose step is over. */
    PosRoundBook::Verdict OnNomination(const PosNomination& nom, int64_t peer, bool known, int64_t addr = -1);
    /** The nomination a member takes in `round`: the best-ranked, not void,
     *  received before the round's propose step ended. */
    std::optional<PosNomination> BestNomination(uint32_t round) const;
    /** The proof of a polka this node holds: the aggregate of the filed
     *  prevotes of (round, block) and their canonical holders' bitfield, when
     *  they hold Q seats. */
    std::optional<std::pair<std::vector<unsigned char>, std::vector<unsigned char>>> PolkaProof(uint32_t round, const uint256& block) const;

    /** The answer to getposround: nullopt when no height is scheduled, when the
     *  query is not for the working (height, parent), or when `peer` asks too
     *  often. */
    std::optional<PosRoundInventory> AnswerQuery(const PosRoundQuery& query, int64_t peer);
    /** A posround from `peer`: taken only as the answer to this node's
     *  outstanding getposround to it for exactly that query; the hashes not
     *  held are fetched (through the environment). Returns whether it counted. */
    bool OnInventory(const PosRoundInventory& inventory, int64_t peer);
    /** The messages `peer` may be sent now for `hashes` (getposmsgs), within the
     *  caps; the rest are kept and sent by Tick. Hashes not held are skipped.
     *  Nothing where no height is scheduled. */
    std::vector<PosVote> Serve(const std::vector<uint256>& hashes, int64_t peer);

    /** The periodic work, at most once per TICK_MS: expire every window and
     *  request, give up timed-out fetches (their queries open again), deal the catch-up
     *  queries, verify waiting votes as the budget frees, serve deferred
     *  fetches. */
    void Tick();
    /** The verdicts of `peer`'s queued votes admitted since (to apply). */
    std::vector<PosRoundBook::Verdict> TakeOutcomes(int64_t peer);
    /** A peer is gone: every state kept for it goes, and the queries of its
     *  fetches open again. */
    void ForgetPeer(int64_t peer);

    /** The stake of the working parent's state, as snapshotted with it: each
     *  eligible key's weight and the total (PosTotalWeight). */
    std::optional<std::pair<std::map<CPubKey, uint64_t>, uint64_t>> StakeView() const;
    /** The committee of the working height, as snapshotted with its parent. */
    std::optional<PosRoundCommitteeView> CommitteeView() const;
    /** The height and parent the engine works on, if any. */
    std::optional<std::pair<uint32_t, uint256>> Working() const;
    /** The current round at (height, parent): the clock's round at the
     *  working (height, parent), 0 for any other. */
    uint32_t CurrentRound(uint32_t height, const uint256& parent) const;
    /** Where the clock is in the rounds of the working height, if any. */
    std::optional<PosRoundSchedule::Position> Position() const;
    /** The round the member may act in now: the clock's, unless that is below
     *  the highest round it acted in at this (height, parent) in this run
     *  (rounds never go back: it then waits, and nullopt says so). */
    std::optional<PosRoundSchedule::Position> ActingPosition() const;
    /** Note that the member acted (prevoted or precommitted) in `round`. */
    void NoteActed(uint32_t round);
    void NoteActed(uint32_t height, const uint256& parent, uint32_t round);
    /** When the engine attached the working parent (wall ms): the member's entry
     *  into the height (a new tip, a restart). */
    std::optional<int64_t> EnteredMs() const;
    /** The schedule of the working height. */
    std::optional<PosRoundSchedule> Schedule() const;
    /** Tallies and votes, for the voting logic, RPC and tests. */
    int Seats(uint32_t round, PosVoteKind kind, const uint256& block) const;
    std::vector<PosVote> Votes(uint32_t round, PosVoteKind kind) const;
    size_t FailedLastSecond();

    /** What the engine keeps, for tests and RPC. */
    struct Stats {
        size_t fetches{0};         //!< hashes being fetched
        size_t queries_pending{0}; //!< catch-up queries not answered yet
        size_t queries_out{0};     //!< getposround outstanding
        size_t waiting{0};         //!< votes waiting for the verification budget
        size_t failed_peers{0};    //!< peers with failure times kept
        size_t served_peers{0};    //!< peers with serving state kept
        size_t tracked_peers{0};   //!< peers in any other per-peer map
    };
    Stats GetStats() const;

    static constexpr int64_t TICK_MS = 100;
    static constexpr int64_t QUERY_TIMEOUT_MS = 5000;
    static constexpr int64_t FETCH_TIMEOUT_MS = 5000;
    //! The hashes being fetched: per peer, two answers' worth; in all, sixteen.
    static constexpr size_t FETCHES_PER_PEER = 2 * POS_ROUND_MAX_HASHES;
    static constexpr size_t FETCHES_TOTAL = 16 * POS_ROUND_MAX_HASHES;
    static constexpr int64_t RECENT_MS = 10 * 60 * 1000;
    //! A peer with a valid committee message this recently is verified without
    //! waiting for the budget (G6), at the cost of its standing on a failure.
    static constexpr int64_t BYPASS_MS = 60 * 1000;
    //! E = 4 proposers are expected a round, with a tail (P(N > 12) < 1e-4 at
    //! E = 4), and each may come with an evidence twin: 16.
    static constexpr size_t NOMS_WAITING_PER_ROUND = 16;
    static constexpr size_t NOMS_WAITING_BYTES = 4 * POS_NOMINATION_MAX_BODY;

private:
    //! A hash being fetched: from whom, until when, for which query.
    struct FetchState {
        int64_t peer{-1};
        int64_t deadline{0};
        PosRoundQuery query; //!< the query whose answer listed it
    };
    //! A catch-up query of the working parent.
    struct Pending {
        PosRoundQuery query;
        bool answered{false};
        std::set<int64_t> tried; //!< peers asked for it (another is preferred)
    };
    //! A getposround outstanding.
    struct Asked {
        PosRoundQuery query;
        int64_t sent{0};
    };

    uint32_t CurrentRoundLocked(uint32_t height, const uint256& parent) const;
    bool WorkingLocked() const { return m_parent.has_value() && m_committee.has_value(); }
    //! Whether a vote's round is inside the direct window (current - 1 to + 1).
    bool DirectLocked(const PosVote& vote) const;
    void BuildQueriesLocked();
    void ClearRequestsLocked();
    void EraseFetchLocked(std::map<uint256, FetchState>::iterator it);
    //! A fetch lost its last peer: its query is asked again, of another peer.
    void ReopenLocked(const PosRoundQuery& query);

    PosRoundEnv& m_env;
    mutable std::mutex m_mutex;
    std::optional<PosRoundEnv::Parent> m_parent; //!< the active tip, whose child the engine works on
    std::optional<PosRoundCommitteeView> m_committee;
    std::optional<PosRoundSchedule> m_schedule;
    std::optional<uint32_t> m_highest_acted; //!< at the working (height, parent), in this run
    std::optional<int64_t> m_entered_ms;     //!< when the working parent was attached
    bool PolkaHeldLocked(uint32_t height, const uint256& parent, uint32_t round, int quorum) const;
    PosRoundBook::Verdict OnVoteLocked(const PosVote& vote, int64_t peer, bool known, int64_t addr,
                                       std::vector<std::pair<PosVote, int64_t>>& relay, bool& source, bool own = false);
    bool OwnLocked(const PosVote& vote, std::vector<std::pair<PosVote, int64_t>>& relay);
    std::unique_ptr<PosRoundBook> m_book;
    PosNominationBook m_noms;
    //! Nominations waiting for the verification budget.
    struct NomWaiting {
        PosNomination nom;
        int64_t peer{-1};
        bool known{false};
        int64_t addr{-1};
        int64_t received_ms{0}; //!< wall clock, for the propose step's edge
        size_t bytes{0};
    };
    std::deque<NomWaiting> m_nom_waiting;
    size_t m_nom_waiting_bytes{0};
    //! One nomination's admission, with the lock held; `relay` gets what to send.
    PosRoundBook::Verdict AdmitNominationLocked(const PosNomination& nom, int64_t peer, bool known, int64_t addr,
                                                int64_t received_ms, bool may_queue,
                                                std::vector<std::pair<PosNomination, int64_t>>& relay);
    std::optional<PosRoundEnv::Work> m_work; //!< seed and stake of the working parent
    PosRoundServeBudget m_serve;
    int64_t m_last_tick{-1};

    std::vector<Pending> m_pending;          //!< in order of worth
    std::map<int64_t, Asked> m_queries;      //!< at most one outstanding per peer
    std::map<int64_t, int64_t> m_last_asked; //!< peer -> when this node last asked it (its window)
    //! What each peer was asked within its window: never the same query twice
    //! in it, whatever flips the active parent.
    std::map<int64_t, std::deque<std::pair<int64_t, PosRoundQuery>>> m_recent_asks;

    std::map<uint256, FetchState> m_fetches;
    std::map<int64_t, std::set<uint256>> m_fetches_by_peer;
    std::deque<std::pair<int64_t, uint256>> m_fetch_expiry; //!< (deadline, hash), in order

    std::map<int64_t, int64_t> m_last_valid; //!< peer -> its last valid committee message
    std::map<int64_t, std::vector<PosRoundBook::Verdict>> m_outcomes;
};


/** The parts of one of this node's own votes that are not the engine's: the
 *  signing check, the signature, the record, the withheld mark, and the clock
 *  the schedule runs on. `divert` (test only) may take the vote instead of the
 *  engine, true when it did. */
struct PosRoundOwnVoteParts {
    std::function<bool()> allowed;
    std::function<std::optional<std::vector<unsigned char>>()> sign;
    std::function<bool()> record;
    std::function<void()> withhold;
    std::function<int64_t()> clock;
    std::function<bool(const PosVote&)> divert;
};

/** The sink of this node's own `vote` in `round` (RV141 M1): every check it
 *  makes is built here from the engine's tallies and the schedule, so a case
 *  can drive it. The kind is the vote's; still_due reads the edge from
 *  `schedule` at `parts.clock()`, and for an escape signature a polka of
 *  `round` from the engine; an escape signature is filed through
 *  OnOwnEscape (KR193 H1), any other vote through OnVote; only a vote whose
 *  kind has a round raises the floor (§4). `vote` is kept by reference and
 *  takes its signature at the send. */
PosRoundVoteSink PosRoundOwnVoteSink(PosRoundEngine& engine, const PosRoundSchedule& schedule, PosVote& vote, uint32_t round,
                                     int quorum, PosRoundOwnVoteParts parts);

#endif // BITCOIN_POS_ROUND_ENGINE_H
