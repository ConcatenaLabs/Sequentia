// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// SEQUENTIA: the round engine's messages and their admission.
//
// From the round-certificate height (pos.h PosRoundCertsActiveAt) a committee
// signs one height and parent in numbered rounds: a prevote, then a precommit
// on a quorum of prevotes of that round (a polka), and a certificate is a
// quorum of one round's precommits. A member that cannot reach a quorum before
// the Bitcoin condition gives an escape signature (posvalvesig) instead. This
// file holds those votes as they travel, and the book every producer keeps of
// them: what it admits, in which order it checks, and how it counts.
//
// The order of checks for a vote, each before the next:
//  1. structure and size (fixed encoding);
//  2. the parent is one this node holds a committee for at that height;
//  3. the round window: no round above the current one plus one; on direct
//     arrival, none below the current one minus one either (older rounds come
//     only through getposround / getposmsgs);
//  4. the member index names a member of the parent's committee with a BLS key;
//     the vote is then attributed to that BLS KEY, never to the index, which is
//     not signed: it is filed once per (BLS key, height, parent, round, kind)
//     and counts the seats of the key's canonical holder (the member registered
//     with that key holding the most seats, ties by the lowest index);
//  5. a vote already filed in that slot: the same signed content is a
//     duplicate (whatever index it carries); different content is verified, and
//     if valid kept and relayed once as equivocation evidence, never counted;
//  6. otherwise the signature is verified: valid, it is filed (it takes the
//     slot), counted and relayed; invalid, it is dropped.
// Nothing is filed before its signature verifies, so a forged vote cannot take
// an honest member's slot.
//
// Failed verifications share one budget: 200 a second for the node, 10 per 10 s
// for one peer, counted per connection and per address alike (a reconnect does
// not refill a share). A peer whose share is spent is disconnected; a bad
// signature (at step 5 or 6) disconnects at once a peer that is not a known
// committee address (one that relayed a valid committee message in the last
// 24 hours, or that its operator configured), and costs a known one 10
// misbehaviour points and its standing: the address is known no more, and is
// not noted again for 24 hours (a manual connection stays known).
// While the node's budget is spent, a vote that needs a verification waits: a
// known peer's is queued (per peer, bounded), and the queues are served round-
// robin once the budget frees, peers that sent a valid committee message in the
// last 10 minutes first; an unknown peer is disconnected. Every time here is a
// steady clock's: a step of the wall clock moves no window.

#ifndef BITCOIN_POS_ROUND_H
#define BITCOIN_POS_ROUND_H

#include <bls.h>
#include <netaddress.h>
#include <pubkey.h>
#include <serialize.h>
#include <uint256.h>

#include <cstdint>
#include <deque>
#include <string>
#include <functional>
#include <ios>
#include <map>
#include <optional>
#include <set>
#include <tuple>
#include <vector>

/** What a vote is. The network message type carries it (posprevote,
 *  posprecommit, posvalvesig); it is never on the wire inside the message. */
enum class PosVoteKind : uint8_t {
    PREVOTE = 1,
    PRECOMMIT = 2,
    VALVE = 3, //!< an escape signature: no round
};

/** At most this many message hashes in one posround answer or getposmsgs
 *  request: 512 hashes are 16 KB. */
static constexpr size_t POS_ROUND_MAX_HASHES = 512;

/** One vote as it travels (§2): height, parent, round (not for an escape
 *  signature), block hash, member index, and the 96-byte BLS signature, each
 *  integer little-endian at a fixed width. */
struct PosVote {
    PosVoteKind kind{PosVoteKind::PREVOTE};
    uint32_t height{0};
    uint256 parent;
    uint32_t round{0};
    uint256 block;
    uint16_t member{0};
    std::vector<unsigned char> sig;

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        if (sig.size() != BLS_SIG_SIZE) throw std::ios_base::failure("PosVote: signature of the wrong size");
        s << height << parent;
        if (kind != PosVoteKind::VALVE) s << round;
        s << block << member;
        s.write(MakeByteSpan(sig));
    }
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> height >> parent;
        if (kind != PosVoteKind::VALVE) {
            s >> round;
        } else {
            round = 0;
        }
        s >> block >> member;
        sig.resize(BLS_SIG_SIZE);
        s.read(MakeWritableByteSpan(sig));
    }

    /** The digest the signature is over (pos.h PosPrevoteDigest and siblings). */
    uint256 Digest(const uint256& genesis) const;
    /** The BLS domain the signature is in. */
    BlsDomain Domain() const;
    /** The vote's hash, as inventories (posround) and fetches (getposmsgs) name
     *  it: SHA256d of the kind byte (PosVoteKind) followed by the message's wire
     *  bytes as above. The kind is in it because a prevote and a precommit with
     *  the same fields have the same wire bytes. */
    uint256 Id() const;
    /** Whether `other` signs the same content (kind, height, parent, round,
     *  block, signature), whatever member index each carries: one message. */
    bool SameSigned(const PosVote& other) const;
};

/** The committee of one height and parent, as the book counts it: each
 *  member's registered BLS key (empty when it has none) and seats, in member
 *  (bitfield) order. */
struct PosRoundCommitteeView {
    std::vector<std::vector<unsigned char>> bls;
    std::vector<int> seats;
    std::vector<CPubKey> members; //!< the members' staking keys, in the same order (where the node knows them)
    /** The index of `key`'s canonical holder: the member registered with that
     *  BLS key holding the most seats, ties by the lowest index; nullopt when no
     *  member has it. */
    std::optional<size_t> CanonicalHolder(const std::vector<unsigned char>& key) const;
};

/** The book of votes one node holds. Thread-compatible: the caller locks. */
class PosRoundBook
{
public:
    enum class Verdict {
        DROP,       //!< not for us (unknown parent, outside the window): no relay, no penalty
        DUPLICATE,  //!< already filed: no relay
        FILED,      //!< new, verified, filed and counted: relay it
        EVIDENCE,   //!< a second valid vote in a filed slot: relay the pair once, never counted
        PENALIZE,   //!< provably malformed: 10 points
        BAD_SIGNATURE, //!< a bad signature from a known committee address: 10 points, and the address demoted
        DISCONNECT, //!< a bad signature from an unknown peer, or a peer past its failed-verification share
        QUEUED,     //!< the node's budget is spent: kept to be verified when it frees (DrainWaiting)
    };

    //! A vote waiting for the budget, with what its admission needs.
    struct Waiting {
        PosVote vote;
        int64_t peer{-1};
        bool known{false};
        bool fetched{false};
        int64_t addr{-1};
        //! For a vote that answered this node's own fetch: the query whose
        //! answer listed it (height, parent, round, kind), opened again if the
        //! vote is discarded unverified.
        std::optional<std::tuple<uint32_t, uint256, uint32_t, uint8_t>> origin;
        int64_t at{0}; //!< when it was queued
    };

    struct View {
        uint256 genesis;
        //! The committee of (height, parent) when this node holds it, else nullptr.
        std::function<const PosRoundCommitteeView*(uint32_t height, const uint256& parent)> committee;
        //! The node's current round at (height, parent) (0 before its clock starts).
        std::function<uint32_t(uint32_t height, const uint256& parent)> current_round;
    };

    explicit PosRoundBook(View view) : m_view(std::move(view)) {}

    /** Admit a vote from `peer` (any id; -1 for one this node made itself).
     *  `known` says the peer is a known committee address; `fetched` that the
     *  vote came through getposmsgs, which lifts the lower edge of the window.
     *  `now_ms` is a steady clock's. `addr` names the peer's address (-1:
     *  none), whose failures count against one share across its connections. */
    Verdict Admit(const PosVote& vote, int64_t peer, bool known, bool fetched, int64_t now_ms, int64_t addr = -1,
                  std::optional<std::tuple<uint32_t, uint256, uint32_t, uint8_t>> origin = std::nullopt, bool recent = false,
                  bool own = false);
    /** The waiting votes discarded unverified since the last call (evicted for
     *  another's place, or gone with their peer), for their fetch's query. */
    std::vector<Waiting> TakeDiscarded();
    /** Verify waiting votes while the budget allows: one per peer per pass,
     *  peers for which `recent` holds first. Each is admitted again from step 1
     *  (its parent or round may have gone meanwhile); returns each with its
     *  verdict, never QUEUED. */
    std::vector<std::pair<Waiting, Verdict>> DrainWaiting(int64_t now_ms, const std::function<bool(int64_t)>& recent);
    size_t WaitingCount() const { return m_waiting_total; }

    /** The same failed-verification budget, for a message the book does not
     *  file (a nomination): whether a verification may be spent for `peer`. */
    enum class Budget { OK, CUT, SPENT };
    Budget Charge(int64_t peer, int64_t addr, bool known, int64_t now_ms);
    /** A verification `Charge` allowed has failed. */
    void Failed(int64_t peer, int64_t addr, bool known, int64_t now_ms) { NoteFailure(peer, addr, known, now_ms); }

    /** The seats behind `block` among the filed votes of (height, parent, round,
     *  kind), each BLS key counting its canonical holder's seats once. */
    int Seats(uint32_t height, const uint256& parent, uint32_t round, PosVoteKind kind, const uint256& block) const;
    /** The filed votes of (height, parent, round, kind), one per BLS key. */
    std::vector<PosVote> Votes(uint32_t height, const uint256& parent, uint32_t round, PosVoteKind kind) const;
    /** The ids of the filed votes of (height, parent, round, kind), at most
     *  POS_ROUND_MAX_HASHES (a posround answer). */
    std::vector<uint256> Inventory(uint32_t height, const uint256& parent, uint32_t round, PosVoteKind kind) const;
    /** A filed vote or evidence by its id. */
    std::optional<PosVote> ById(const uint256& id) const;
    /** The vote filed in `vote`'s slot, if any (evidence's first half). */
    std::optional<PosVote> FiledInSlotOf(const PosVote& vote) const;
    /** The evidence pairs kept (the filed vote, then the second one). */
    std::vector<std::pair<PosVote, PosVote>> Evidence() const;
    /** Forget every height below `height`. */
    void PruneBelow(uint32_t height);
    /** Forget the votes and evidence of (height, parent): another parent became
     *  the active one. The failed-verification budget is kept. */
    void DropParent(uint32_t height, const uint256& parent);
    /** Forget every vote and evidence (no height is scheduled any more). */
    void Clear();
    /** A peer is gone: its failure times and its waiting votes go. */
    void ForgetPeer(int64_t peer);
    /** Trim every peer's failure window (the peers that never return too). */
    void Expire(int64_t now_ms);
    /** How many peers have failure times kept (for tests). */
    size_t FailedPeers() const { return m_failed_peer.size(); }

    /** Failed verifications counted in the last second (for tests and RPC). */
    size_t FailedLastSecond(int64_t now_ms);

    static constexpr size_t FAILED_PER_SECOND = 200;
    //! Of the node's 200 a second, what strangers' failures may take: the other
    //! half is spent only by known peers' failures, so no number of strangers
    //! makes a known peer's vote wait.
    static constexpr size_t FAILED_STRANGERS_PER_SECOND = FAILED_PER_SECOND / 2;
    static constexpr size_t FAILED_PER_PEER = 10;
    static constexpr int64_t FAILED_PEER_WINDOW_MS = 10000;
    static constexpr size_t WAITING_PER_PEER = 256;
    static constexpr size_t WAITING_TOTAL = 4096;

private:
    using Slot = std::tuple<std::vector<unsigned char>, uint32_t, uint256, uint32_t, uint8_t>;
    struct Filed {
        PosVote vote;
        uint256 id;
    };
    //! Whether a verification may be spent for `peer` now; sets `cut` when the
    //! peer must be disconnected rather than served.
    //! `recent`: the peer sent a valid message in the last minute; its vote is
    //! verified without waiting for either half of the node's budget (a failure
    //! costs it that and its address's standing).
    bool MayVerify(int64_t peer, int64_t addr, bool known, int64_t now_ms, bool& cut, bool& spent, bool recent = false);
    void NoteFailure(int64_t peer, int64_t addr, bool known, int64_t now_ms);
    //! The queue's key for a waiting vote: its address, or its connection when it has none.
    static int64_t QueueKey(int64_t peer, int64_t addr) { return addr >= 0 ? addr : -(peer + 2); }
    bool GlobalSpent(int64_t now_ms);
    //! Steps 1 to 6; `spent` reports that the node's budget stopped it.
    //! `own`: this node's own vote (KR197 H1), verified at once and never
    //! queued: the verification budget is for what others send.
    Verdict AdmitInner(const PosVote& vote, int64_t peer, bool known, bool fetched, int64_t now_ms, int64_t addr, bool& spent, bool recent = false,
                       bool own = false);

    View m_view;
    std::map<Slot, Filed> m_filed;
    std::map<Slot, Filed> m_evidence;
    std::map<uint256, Slot> m_by_id;
    std::map<uint256, Slot> m_evidence_by_id;
    std::deque<int64_t> m_failed;                          //!< failure times, the last second
    std::deque<int64_t> m_failed_strangers;                //!< of them, strangers' failures
    std::map<int64_t, std::deque<int64_t>> m_failed_peer;  //!< failure times per peer, the last 10 s
    std::map<int64_t, std::deque<int64_t>> m_failed_addr;  //!< failure times per address, the last 10 s
    std::map<int64_t, std::deque<Waiting>> m_waiting;      //!< votes waiting for the budget, per peer
    std::map<int64_t, size_t> m_waiting_by_key;            //!< how many wait, per address (QueueKey)
    size_t m_waiting_total{0};
    std::vector<Waiting> m_discarded;
    void PopWaiting(std::map<int64_t, std::deque<Waiting>>::iterator it, bool front);
};

/** The address a peer is known, shared and demoted by across its connections:
 *  its IPv4 address, or its IPv6 /64 (one machine holds a whole /64). nullopt
 *  for a local or non-routable address (every inbound onion peer arrives as
 *  127.0.0.1): such a peer is keyed by its connection alone, with no address
 *  share, no demotion and no standing by address. Peers behind one NAT still
 *  share a key; that is a limit, not a fix. */
std::optional<std::string> PosRoundAddressKey(const CNetAddr& addr);

/** The addresses known as committee addresses: each relayed a valid committee
 *  message within the last 24 hours (steady seconds). At most CAP are kept;
 *  a new one past it first drops the expired, then the oldest. */
class PosCommitteeAddressBook
{
public:
    static constexpr int64_t WINDOW_S = 24 * 60 * 60;
    static constexpr size_t CAP = 4096;
    bool Known(const std::string& addr, int64_t now_s) const;
    /** A peer is known when its operator connected it by hand, or when its
     *  address is in the book. */
    static bool KnownPeer(bool manual, const PosCommitteeAddressBook& book, const std::string& addr, int64_t now_s)
    {
        return manual || book.Known(addr, now_s);
    }
    void Note(const std::string& addr, int64_t now_s);
    /** A bad signature from `addr`: known no more, and not noted again for
     *  WINDOW_S. */
    void Demote(const std::string& addr, int64_t now_s);
    size_t Size() const { return m_seen.size(); }

private:
    std::map<std::string, int64_t> m_seen;
    std::map<std::string, int64_t> m_barred; //!< demoted, and when
};

/** Standing for connections with no address key (local, onion, unroutable),
 *  kept per connection for its life (G7). A valid committee message makes a
 *  connection known; a bad signature makes it demoted, and a demoted
 *  connection earns nothing again until it disconnects (KR188 H8). Known
 *  connections are capped (past the cap a connection earns no standing:
 *  closed, not open); demotions are not, being bounded by the live
 *  connections, so no demotion is ever lost (KR190 M3). */
class PosConnectionStanding
{
public:
    static constexpr size_t KNOWN_CAP = 4096;
    bool Known(int64_t id) const { return m_known.count(id) > 0; }
    void Note(int64_t id)
    {
        if (m_demoted.count(id) || m_known.size() >= KNOWN_CAP) return;
        m_known.insert(id);
    }
    void Demote(int64_t id)
    {
        m_known.erase(id);
        m_demoted.insert(id);
    }
    void Forget(int64_t id)
    {
        m_known.erase(id);
        m_demoted.erase(id);
    }
    size_t DemotedCount() const { return m_demoted.size(); }

private:
    std::set<int64_t> m_known;
    std::set<int64_t> m_demoted;
};

/** The rounds of one height and parent (§5), the same for every member: they
 *  are a function of the clock and of the origin E, which every member computes
 *  from the parent alone (the earliest stamp consensus allows a slot-0 leader on
 *  it). Round 0 runs a collection window from E, then a prevote step and a
 *  precommit step of s(0) each; round r >= 1 runs a propose step of 2·s(r)
 *  (round proposers send at its midpoint), then a prevote step and a precommit
 *  step of s(r); s(r) = min(s(0)·1.25^r, 30 s). Messages never move a round.
 *  Integer microseconds throughout, so every member computes the same edges. */
struct PosRoundSchedule {
    int64_t origin_ms{0};       //!< E
    int64_t window_us{0};       //!< round 0's collection window
    int64_t step0_us{2360000};  //!< s(0)

    static constexpr int64_t STEP_CAP_US = 30000000; //!< 30 s: a local timing, not consensus

    enum class Step { BEFORE, PROPOSE, PREVOTE, PRECOMMIT };
    struct Position {
        uint32_t round{0};
        Step step{Step::BEFORE};
        int64_t step_start_ms{0};
        int64_t step_end_ms{0};
    };

    /** s(r): min(s(0)·5^r / 4^r, 30 s), exact. */
    int64_t StepUs(uint32_t r) const;
    /** How long round r lasts: the window plus two steps for round 0, four steps after. */
    int64_t LengthUs(uint32_t r) const;
    /** Where round r starts, from E. */
    int64_t StartUs(uint32_t r) const;
    /** The round and step the clock shows at `now_ms` (BEFORE until E). */
    Position At(int64_t now_ms) const;
    /** When round r's prevote step and precommit step start, and when it ends (ms). */
    int64_t PrevoteStartMs(uint32_t r) const;
    int64_t PrecommitStartMs(uint32_t r) const;
    int64_t EndMs(uint32_t r) const;
    /** When a round proposer sends its nomination for round r >= 1: the
     *  midpoint of the propose step. */
    int64_t NominateAtMs(uint32_t r) const;

    // The step edges (§5), each read against this member's clock. After a step
    // ends a member still relays that step's messages; it no longer acts on them.
    /** A nomination for round r counts if it arrived before r's propose step ended. */
    bool NominationCounts(uint32_t r, int64_t received_ms) const;
    /** A member sends its own prevote of round r within r's prevote step. */
    bool MayPrevote(uint32_t r, int64_t now_ms) const;
    /** Prevotes of round r count towards a polka until r's precommit step ends
     *  (they may arrive after the prevote step). */
    bool PrevotesCount(uint32_t r, int64_t now_ms) const;
    /** A member precommits on a polka of round r held before r's precommit step ends. */
    bool MayPrecommit(uint32_t r, int64_t now_ms) const;
    /** A precommit already decided for round r is still in time: r's prevote
     *  step (the early precommit, at PosRivalFreeSeats) or its precommit step. */
    bool PrecommitDue(uint32_t r, int64_t now_ms) const;
};

/** Seats on one block at which no rival block can reach a quorum of the same
 *  vote and round: the quorum plus half of the K - Q seats beyond it, rounded
 *  up (188 of 250). With at most (K - Q) / 2 dishonest seats, a, the seats left
 *  over plus the dishonest ones that vote twice stay below Q, and the a
 *  dishonest seats can all be excluded without taking the block below Q. */
int PosRivalFreeSeats(int total, int quorum);

/** The stamp bound (§5): a member prevotes, and an honest proposer nominates,
 *  no block stamped more than POS_PARENT_AHEAD_SLACK_SECONDS ahead of its own
 *  clock, whatever its trust in that clock. */
bool PosRoundStampInBound(int64_t stamp_s, int64_t now_ms);

/** What a node serves of round messages, and how fast (§13): a posround
 *  inventory at most once per peer per 10 s and 20 a second overall; fetched
 *  messages (getposmsgs) at most 500 and 1 MB per peer per 10 s, 2,000 and
 *  0.5 MB a second overall, a nomination counted at its full size. A request
 *  beyond the caps is kept and answered later, oldest first. Thread-compatible. */
class PosRoundServeBudget
{
public:
    /** Whether an inventory may be answered to `peer` now (and counts it). */
    bool TakeInventory(int64_t peer, int64_t now_ms);
    /** Whether one message of `bytes` may be sent to `peer` now (and counts it). */
    bool TakeMessage(int64_t peer, size_t bytes, int64_t now_ms);
    /** Keep hashes `peer` asked for that could not be served now. */
    void Defer(int64_t peer, const std::vector<uint256>& hashes);
    /** The oldest deferred request of every peer, in order, while the caps allow
     *  (each one taken counts against them); `size_of` gives a message's size,
     *  or nullopt when it is no longer held (dropped, no answer). */
    std::vector<std::pair<int64_t, uint256>> DrainDeferred(int64_t now_ms, const std::function<std::optional<size_t>(const uint256&)>& size_of);
    void ForgetPeer(int64_t peer);
    /** Drop the state of peers with nothing left in any window. */
    void Expire(int64_t now_ms);
    size_t Peers() const { return m_peer.size(); }
    size_t Deferred(int64_t peer) const
    {
        const auto it = m_peer.find(peer);
        return it == m_peer.end() ? 0 : it->second.deferred.size();
    }

    static constexpr int64_t PEER_WINDOW_MS = 10000;
    static constexpr size_t INV_PER_SECOND = 20;
    static constexpr size_t MSGS_PER_PEER = 500;
    static constexpr size_t MSGS_PER_SECOND = 2000;
    static constexpr size_t BYTES_PER_PEER = 1000000;
    static constexpr size_t BYTES_PER_SECOND = 500000;
    static constexpr size_t DEFERRED_PER_PEER = 4 * POS_ROUND_MAX_HASHES;

private:
    struct Use {
        std::deque<std::pair<int64_t, size_t>> msgs; //!< (time, bytes) within the window
        size_t bytes{0};
        int64_t last_inventory_ms{-1};
        std::deque<uint256> deferred;
    };
    static void Trim(std::deque<std::pair<int64_t, size_t>>& q, size_t& bytes, int64_t since);
    std::map<int64_t, Use> m_peer;
    std::deque<std::pair<int64_t, size_t>> m_all;
    size_t m_all_bytes{0};
    std::deque<int64_t> m_inventories;
};

#endif // BITCOIN_POS_ROUND_H
