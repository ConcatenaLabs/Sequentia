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
#include <optional>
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
    std::function<bool()> allowed;
    std::function<std::optional<std::vector<unsigned char>>()> sign;
    std::function<bool()> record;
    std::function<void(const std::vector<unsigned char>& sig)> send;
};
bool PosRoundSignRecordSend(const PosRoundVoteSink& sink);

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

/** The round from which a member sends no vote at (h, p) (§8). A member that
 *  saw the Bitcoin condition arrive while it was at the height stops from the
 *  first round boundary strictly after: the round after `round_seen`. A member
 *  that ENTERED the height (the parent became its tip, or it started there)
 *  with the condition already holding counts from the end of the second round
 *  it JOINS: the round in progress at `entered_ms` if it entered before that
 *  round's proposal edge (round 0: the window's end; round r >= 1: the propose
 *  midpoint), else the next one. */
uint32_t PosRoundEscapeStopFrom(const PosRoundSchedule& schedule, int64_t entered_ms, bool held_at_entry, uint32_t round_seen);

#endif // BITCOIN_POS_ROUND_VOTER_H
