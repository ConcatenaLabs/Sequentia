// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// SEQUENTIA: the member's decisions in a round, as pure functions the
// producer's round step (PosProducer::DriveRoundEngine) calls, so that each
// rule a member's safety rests on can be driven and pinned alone:
//  - a prevote is cast only if the lock allows it and no vote of this round is
//    recorded (a recorded precommit closes the prevote step too);
//  - a precommit only on a polka of this round: Q seats' prevotes for one block;
//  - every vote is signed, recorded durably, and only then sent;
//  - a certificate is assembled from precommits of one round for one block.

#ifndef BITCOIN_POS_ROUND_VOTER_H
#define BITCOIN_POS_ROUND_VOTER_H

#include <pos.h>
#include <pos_round.h>
#include <pos_signing_record.h>

#include <functional>
#include <map>
#include <optional>
#include <set>
#include <vector>

/** Whether a member may cast its prevote for `v` in round `r`. */
bool PosRoundMayCastPrevote(const PosLockState& st, const PosRoundBlock& v, uint32_t r, const PosAnchorRelate& relate,
                            bool prevote_recorded, bool precommit_recorded);

/** A block's prevote seats in one round. */
struct PosRoundTally {
    PosRoundBlock block;
    int seats{0};
};
/** The block a member precommits in round `r`, if any: one holding Q seats'
 *  prevotes of round r (a polka), valid on its view, and allowed by the lock. */
std::optional<PosRoundBlock> PosRoundPrecommitChoice(const std::vector<PosRoundTally>& prevotes, uint32_t r, int quorum,
                                                     const PosLockState& st, const PosAnchorRelate& relate,
                                                     const std::function<bool(const uint256&)>& valid, bool precommit_recorded);

/** One vote's way out: sign, record durably, then send. Nothing leaves if
 *  the gate refuses, the signature fails, or the record cannot be written. */
struct PosRoundVoteSink {
    PosVoteKind kind{PosVoteKind::PREVOTE};
    std::function<bool()> allowed;
    std::function<std::optional<std::vector<unsigned char>>()> sign;
    std::function<bool()> record;
    //! Asked twice (KR188 H5, KR190 H1-H2, RV141 L1): after the signing check,
    //! which may have waited on the daemon, so a vote no longer due is dropped
    //! before it binds; and after the record, just before the send, as votes
    //! may have been filed meanwhile. A vote recorded and then found no longer
    //! due is not sent, which is safe (a recorded vote binds as if sent), and
    //! is marked withheld.
    std::function<bool()> still_due;
    //! False: refused at the last moment (an escape signature beside a polka,
    //! checked and filed as one operation: KR193 H1); nothing left.
    std::function<bool(const std::vector<unsigned char>& sig)> send;
    //! A recorded vote that was not sent: mark it so (POS_SIGN_WITHHELD).
    std::function<void()> withhold;
    //! Immediately after durably recording a vote whose kind has a round, before send or withhold (§4: rounds never go back).
    std::function<void()> acted;
};
bool PosRoundSignRecordSend(const PosRoundVoteSink& sink);

/** Whether an own vote of `kind`, decided in round `r`, may still leave at
 *  `now_ms`: within its step (a prevote's, a precommit's; an escape signature
 *  within round r), and an escape signature only while no polka of round r is
 *  held (§8: a certifying round comes first). */
bool PosRoundVoteStillDue(const PosRoundSchedule& schedule, PosVoteKind kind, uint32_t r, int64_t now_ms, bool polka_of_round);

/** The quorum certificate of `round` for `block` from the precommits held:
 *  only that round's and that block's, each BLS key's canonical holder's bit
 *  once; nullopt below `quorum` seats. */
std::optional<PosRoundCert> PosRoundAssemble(const PosRoundCommitteeView& view, const std::vector<PosVote>& precommits,
                                             uint32_t round, const uint256& block, const std::vector<unsigned char>& leader_sig,
                                             int quorum);

/** The escape certificate of `block` from the escape signatures held: every
 *  one for that block, each BLS key's canonical holder's bit once; nullopt
 *  with none. One seat suffices: it is valid only for a valve-eligible block,
 *  which consensus checks. */
std::optional<PosRoundCert> PosRoundAssembleEscape(const PosRoundCommitteeView& view, const std::vector<PosVote>& valves,
                                                   const uint256& block, const std::vector<unsigned char>& leader_sig);

/** The round from which a member sends no vote at (h, p) and gives its escape
 *  signature (§8, A.47), or nullopt: it votes as usual and gives none. The stop
 *  is the LATER of (a) the first round boundary strictly after the round
 *  `round_seen` in which it first saw the Bitcoin condition, and (b) the end
 *  of the second round it JOINS, joining counted from the later of its entry
 *  (`entered_ms`: the parent became its tip, or it started there) and the
 *  arrival of its Bitcoin daemon's first answer to a query sent after that
 *  entry (`answer`). It joins
 *  the round in progress if that moment is before the round's proposal edge
 *  (round 0: the window's end; round r >= 1: the propose midpoint), else the
 *  next. Without an answer after the entry (a tip cached from before it is no
 *  reading) there is no stop: a member whose daemon never answers never
 *  escape-signs. */
struct PosDaemonAnswer {
    int64_t asked_ms{0};   //!< when the query was sent: it is fresh at an entry only if sent after it
    int64_t arrived_ms{0}; //!< when the answer came: the joined rounds count from it (§8)
};
std::optional<uint64_t> PosRoundEscapeStopFrom(const PosRoundSchedule& schedule, int64_t entered_ms,
                                               std::optional<PosDaemonAnswer> answer, std::optional<uint32_t> round_seen);

/** One of this node's members at (h, p), as its signing record has it (§4). */
struct PosRoundStepMember {
    PosLockState lock;                      //!< the record's lock state; the step adds the polkas held
    bool prevoted{false};                   //!< a prevote recorded in this round
    bool precommitted{false};               //!< a precommit recorded in this round
    bool escape_signed{false};              //!< an escape signature recorded at (h, p)
    std::optional<uint32_t> last_precommit; //!< the highest round a precommit is recorded in
};
/** A proposal this node holds at (h, p), body and all, in the election order. */
struct PosRoundStepCandidate {
    PosRoundBlock block;        //!< its hash and anchor (round 0)
    int64_t stamp_s{0};
    bool valid{false};          //!< valid on this node's view
    bool valve_eligible{false}; //!< its anchor meets the Bitcoin condition against the parent's (§8)
};
/** Everything one step of the member's rounds reads, gathered up front. */
struct PosRoundStepIn {
    uint32_t round{0};
    PosRoundSchedule::Step step{PosRoundSchedule::Step::BEFORE};
    int64_t now_ms{0};
    int quorum{0};
    int rival_free{0};      //!< PosRivalFreeSeats: enough to precommit before the precommit step; 0: never early
    bool stopped{false};      //!< §8: no prevote, precommit or nomination
    bool escaping{false};     //!< §8: the escape signature is due
    bool nominate_due{false}; //!< the propose midpoint has passed and this node has not nominated in the round
    std::vector<PosRoundStepCandidate> ranked;
    std::map<std::pair<uint32_t, uint256>, int> prevote_seats;   //!< (round, block) -> seats, every round so far
    std::map<std::pair<uint32_t, uint256>, int> precommit_seats; //!< likewise
    std::set<uint256> escape_blocks;                             //!< blocks with escape signatures held
    std::optional<std::pair<uint256, int32_t>> nomination;       //!< this round's best nomination: (block, vr)
    std::vector<PosRoundStepMember> members;                     //!< this node's members, in its own order
    PosAnchorRelate relate;
};
/** What the step does, in this order: escape signatures, escape assembly,
 *  quorum assembly, the nomination, prevotes, precommits. `who` indexes
 *  PosRoundStepIn::members. */
struct PosRoundStepAction {
    enum class Kind { ESCAPE_SIG, ASSEMBLE_ESCAPE, ASSEMBLE, NOMINATE, PREVOTE, PRECOMMIT };
    Kind kind{Kind::PREVOTE};
    size_t who{0};
    uint256 block;
    uint32_t round{0}; //!< ASSEMBLE: the precommits' round
    int32_t vr{-1};    //!< NOMINATE: the polka round it carries, or -1
};
struct PosRoundStepOut {
    std::vector<PosRoundStepAction> actions;
    bool prevote_step{false};              //!< the prevote step ran
    std::optional<uint256> prevote_choice; //!< and what it chose
};
/** The round `n` after `r`, in a wider type: past the top round it is a
 *  round no clock reaches, so a stop or a resumption there never comes,
 *  rather than wrapping or landing in round r itself (KR190 L4). */
uint64_t PosRoundAfter(uint32_t r, uint32_t n);

/** Whether a vote of this kind sets the round a member may never go below
 *  (§4: prevotes and precommits; an escape signature has no round). */
bool PosRoundVoteKindHasRound(PosVoteKind kind);

/** §12, the second arm, once the record has said what binds: `bound`, a block
 *  this member precommitted, escape-signed or shared at the parent's height,
 *  other than the parent, still binds (PosSigningBoundAt); `undecided`, Bitcoin
 *  gives no verdict on its anchor. The member then neither votes, nor
 *  escape-signs, nor leads at the parent's child until the parent is
 *  quorum-certified and final here, or carries the escaping-stall evidence;
 *  on a chain without anchoring, until today's grace of two rounds has passed.
 *  While the anchor is undecided nothing releases it. */
bool PosRoundArmHolds(bool bound, bool undecided, bool parent_final, bool anchored, bool escape_evidence, bool grace_passed);

/** The member's round step (§5 to §8), whole: the lock with the polkas held and
 *  a nomination's attached polka, the prevote, the precommit, the nomination's
 *  choice, the escape signature and its binding, and which certificates are due
 *  for assembly. Pure: the producer gathers its input and carries out the actions. */
PosRoundStepOut PosRoundStepDecide(const PosRoundStepIn& in);

/** Whether an action the step decided in round `r` is still due at `now_ms`
 *  (KR188 H5): a prevote within r's prevote step, a precommit within its
 *  prevote or precommit step, an escape signature and a nomination within round r (a
 *  nomination counts only before r's propose step ends); an assembly always.
 *  An action whose step ended while the step was deciding is dropped. */
bool PosRoundActionDue(const PosRoundSchedule& schedule, const PosRoundStepAction& action, uint32_t r, int64_t now_ms);


#endif // BITCOIN_POS_ROUND_VOTER_H
