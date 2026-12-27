// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pos_round_voter.h>

#include <pos_round_nominate.h>

#include <algorithm>
#include <limits>

#include <bls.h>

bool PosRoundMayCastPrevote(const PosLockState& st, const PosRoundBlock& v, uint32_t r, const PosAnchorRelate& relate,
                            bool prevote_recorded, bool precommit_recorded)
{
    if (prevote_recorded || precommit_recorded) return false;
    return PosRoundLockAllows(st, v, r, relate).verdict == PosLockVerdict::ALLOWED;
}

std::optional<PosRoundBlock> PosRoundPrecommitChoice(const std::vector<PosRoundTally>& prevotes, uint32_t r, int quorum,
                                                     const PosLockState& st, const PosAnchorRelate& relate,
                                                     const std::function<bool(const uint256&)>& valid, bool precommit_recorded)
{
    if (precommit_recorded) return std::nullopt;
    for (const PosRoundTally& t : prevotes) {
        if (t.block.round != r || t.seats < quorum) continue; // a polka of this round, nothing less
        if (valid && !valid(t.block.block)) continue;
        PosLockState with = st;
        with.polkas.push_back(t.block);
        if (PosRoundMayPrecommit(with, t.block, r, relate).verdict != PosLockVerdict::ALLOWED) continue;
        return t.block;
    }
    return std::nullopt;
}

bool PosRoundSignRecordSend(const PosRoundVoteSink& sink)
{
    if (!sink.allowed()) return false;
    const std::optional<std::vector<unsigned char>> sig = sink.sign();
    if (!sig) return false;
    if (sink.still_due && !sink.still_due()) return false; // not due after the check: dropped before it binds
    if (!sink.record()) return false; // durable first: a vote never leaves unrecorded
    if (sink.acted && PosRoundVoteKindHasRound(sink.kind)) sink.acted();
    if ((sink.still_due && !sink.still_due()) || !sink.send(*sig)) {
        if (sink.withhold) sink.withhold(); // recorded, not sent: safe, and marked so
        return false;
    }
    return true;
}

std::optional<PosRoundCert> PosRoundAssemble(const PosRoundCommitteeView& view, const std::vector<PosVote>& precommits,
                                             uint32_t round, const uint256& block, const std::vector<unsigned char>& leader_sig,
                                             int quorum)
{
    PosRoundCert cert;
    cert.form = PosRoundCertForm::QUORUM;
    cert.round = round;
    cert.leader_sig = leader_sig;
    cert.bitfield = PosRoundBitfield(view.bls.size());
    std::vector<std::vector<unsigned char>> sigs;
    for (const PosVote& v : precommits) {
        if (v.kind != PosVoteKind::PRECOMMIT || v.round != round || v.block != block || v.member >= view.bls.size()) continue;
        // The canonical holder's bit, never the index the vote came with.
        const std::optional<size_t> holder = view.CanonicalHolder(view.bls[v.member]);
        if (!holder || PosBitfieldTest(cert.bitfield, *holder)) continue;
        PosBitfieldSet(cert.bitfield, *holder);
        cert.seats += view.seats[*holder];
        sigs.push_back(v.sig);
    }
    if (cert.seats < quorum || sigs.empty()) return std::nullopt;
    const std::optional<std::vector<unsigned char>> agg = BlsAggregate(sigs);
    if (!agg) return std::nullopt;
    cert.agg_sig = *agg;
    return cert;
}

std::optional<PosRoundCert> PosRoundAssembleEscape(const PosRoundCommitteeView& view, const std::vector<PosVote>& valves,
                                                   const uint256& block, const std::vector<unsigned char>& leader_sig)
{
    PosRoundCert cert;
    cert.form = PosRoundCertForm::ESCAPE;
    cert.leader_sig = leader_sig;
    cert.bitfield = PosRoundBitfield(view.bls.size());
    std::vector<std::vector<unsigned char>> sigs;
    for (const PosVote& v : valves) {
        if (v.kind != PosVoteKind::VALVE || v.block != block || v.member >= view.bls.size()) continue;
        const std::optional<size_t> holder = view.CanonicalHolder(view.bls[v.member]);
        if (!holder || PosBitfieldTest(cert.bitfield, *holder)) continue;
        PosBitfieldSet(cert.bitfield, *holder);
        cert.seats += view.seats[*holder];
        sigs.push_back(v.sig);
    }
    if (sigs.empty()) return std::nullopt;
    const std::optional<std::vector<unsigned char>> agg = BlsAggregate(sigs);
    if (!agg) return std::nullopt;
    cert.agg_sig = *agg;
    return cert;
}

std::optional<uint64_t> PosRoundEscapeStopFrom(const PosRoundSchedule& schedule, int64_t entered_ms,
                                               std::optional<PosDaemonAnswer> answer, std::optional<uint32_t> round_seen)
{
    if (!answer || answer->asked_ms <= entered_ms || !round_seen) return std::nullopt;
    const int64_t from = std::max(entered_ms, answer->arrived_ms);
    uint64_t joined_stop = 2;        // before the origin: rounds 0 and 1
    const PosRoundSchedule::Position at = schedule.At(from);
    if (at.step != PosRoundSchedule::Step::BEFORE) {
        const uint32_t r = at.round;
        const int64_t edge = r == 0 ? schedule.PrevoteStartMs(0) : schedule.NominateAtMs(r);
        joined_stop = (uint64_t)r + (from < edge ? 2 : 3); // the end of the second round joined
    }
    return std::max(PosRoundAfter(*round_seen, 1), joined_stop);
}

PosRoundStepOut PosRoundStepDecide(const PosRoundStepIn& in)
{
    using A = PosRoundStepAction;
    using St = PosRoundSchedule::Step;
    PosRoundStepOut out;
    const uint32_t r = in.round;
    auto held = [&](const uint256& hash) -> const PosRoundStepCandidate* {
        for (const PosRoundStepCandidate& c : in.ranked) {
            if (c.block.block == hash) return &c;
        }
        return nullptr;
    };
    auto at_round = [](const PosRoundStepCandidate& c, uint32_t round) {
        PosRoundBlock b = c.block;
        b.round = round;
        return b;
    };
    // The polkas held at (h, p), every round so far, for blocks whose bodies are held.
    std::vector<PosRoundBlock> polkas;
    for (const auto& [rb, seats] : in.prevote_seats) {
        if (rb.first > r || seats < in.quorum) continue;
        if (const PosRoundStepCandidate* c = held(rb.second)) polkas.push_back(at_round(*c, rb.first));
    }
    // §6: a nomination's attached polka justifies, for this round's prevote and
    // precommit alike (one lock state).
    std::optional<PosRoundBlock> nominated_polka;
    if (r >= 1 && in.nomination && in.nomination->second >= 0) {
        if (const PosRoundStepCandidate* c = held(in.nomination->first)) nominated_polka = at_round(*c, (uint32_t)in.nomination->second);
    }
    auto lock_of = [&](const PosRoundStepMember& m) {
        PosLockState st = m.lock;
        st.polkas = polkas;
        if (nominated_polka) st.polkas.push_back(*nominated_polka);
        return st;
    };

    // The escape signature (§8): at the stop, on the best-ranked valve-eligible
    // proposal held, valid here and stamped at most 5 s ahead, by each member
    // that has given none and is not bound by a precommit of the last round.
    std::set<uint256> escape_blocks = in.escape_blocks;
    // §8: a round that is certifying comes first. No escape signature while
    // this member holds a polka of the current round, nor from a member that
    // has prevoted in it, until that round has ended.
    bool polka_now = false;
    for (const auto& [rb, seats] : in.prevote_seats) polka_now |= rb.first == r && seats >= in.quorum;
    if (in.escaping && !polka_now) {
        const PosRoundStepCandidate* valve = nullptr;
        for (const PosRoundStepCandidate& c : in.ranked) {
            if (c.valve_eligible && c.valid && PosRoundStampInBound(c.stamp_s, in.now_ms)) {
                valve = &c;
                break;
            }
        }
        if (valve) {
            for (size_t i = 0; i < in.members.size(); ++i) {
                const PosRoundStepMember& m = in.members[i];
                if (m.escape_signed || m.prevoted) continue;
                // Bound until one silent round has passed after its last
                // precommit (by difference: no round arithmetic that can wrap).
                if (m.last_precommit && (r < *m.last_precommit || r - *m.last_precommit < 2)) continue;
                out.actions.push_back(A{A::Kind::ESCAPE_SIG, i, valve->block.block, 0, -1});
                escape_blocks.insert(valve->block.block);
            }
        }
    }
    // Escape assembly, by any node holding escape signatures and the body.
    for (const uint256& b : escape_blocks) {
        if (held(b)) out.actions.push_back(A{A::Kind::ASSEMBLE_ESCAPE, 0, b, 0, -1});
    }
    // Quorum assembly: Q seats' precommits of one round for one block held.
    for (const auto& [rb, seats] : in.precommit_seats) {
        if (rb.first > r || seats < in.quorum || !held(rb.second)) continue;
        out.actions.push_back(A{A::Kind::ASSEMBLE, 0, rb.second, rb.first, -1});
    }
    // The nomination (r >= 1, from the propose midpoint): the polka blocks
    // valid here, then the best valid block held, as §6 chooses among them.
    if (!in.stopped && r >= 1 && in.step == St::PROPOSE && in.nominate_due) {
        std::vector<PosNomineeCandidate> polka_blocks;
        for (const PosRoundBlock& pb : polkas) {
            const PosRoundStepCandidate* c = held(pb.block);
            PosNomineeCandidate n;
            n.block = pb;
            n.from_polka = true;
            n.valid_on_view = c->valid;
            n.stamp_s = c->stamp_s;
            polka_blocks.push_back(n);
        }
        std::optional<PosNomineeCandidate> own;
        for (const PosRoundStepCandidate& c : in.ranked) {
            if (!c.valid) continue;
            PosNomineeCandidate n;
            n.block = at_round(c, 0);
            n.valid_on_view = true;
            n.stamp_s = c.stamp_s;
            own = n;
            break;
        }
        if (const auto chosen = PosChooseNominee(PosNomineeCandidates(polka_blocks, own, in.now_ms), polkas, in.relate)) {
            out.actions.push_back(A{A::Kind::NOMINATE, 0, chosen->block.block, r, chosen->from_polka ? (int32_t)chosen->block.round : -1});
        }
    }
    // The prevote: round 0, the first held proposal valid and in time; round
    // r >= 1, the best nomination's block if valid and in time. Each member
    // casts it if the lock allows and no vote of the round is recorded.
    if (!in.stopped && in.step == St::PREVOTE) {
        out.prevote_step = true;
        const PosRoundStepCandidate* choice = nullptr;
        if (r == 0) {
            for (const PosRoundStepCandidate& c : in.ranked) {
                if (PosRoundStampInBound(c.stamp_s, in.now_ms) && c.valid) {
                    choice = &c;
                    break;
                }
            }
        } else if (in.nomination) {
            const PosRoundStepCandidate* c = held(in.nomination->first);
            if (c && PosRoundStampInBound(c->stamp_s, in.now_ms) && c->valid) choice = c;
        }
        if (choice) {
            out.prevote_choice = choice->block.block;
            for (size_t i = 0; i < in.members.size(); ++i) {
                const PosRoundStepMember& m = in.members[i];
                if (!PosRoundMayCastPrevote(lock_of(m), at_round(*choice, r), r, in.relate, m.prevoted, m.precommitted)) continue;
                out.actions.push_back(A{A::Kind::PREVOTE, i, choice->block.block, r, -1});
            }
        }
    }
    // The precommit: on a polka of this round for a block valid here and
    // allowed by the lock. Before the precommit step begins, only on
    // PosRivalFreeSeats prevotes: on a bare quorum two rival polkas can exist,
    // and members that each took the first one they saw could split, where at
    // the step's start those that hold both choose alike. In a tick that also
    // prevotes, the prevote above is carried out first.
    const bool early = in.step == St::PREVOTE && in.rival_free > 0;
    if (!in.stopped && (early || in.step == St::PRECOMMIT)) {
        const int needed = early ? std::max(in.rival_free, in.quorum) : in.quorum;
        std::vector<PosRoundTally> tallies;
        for (const auto& [rb, seats] : in.prevote_seats) {
            if (rb.first != r) continue;
            if (const PosRoundStepCandidate* c = held(rb.second)) tallies.push_back(PosRoundTally{at_round(*c, r), seats});
        }
        const auto valid = [&](const uint256& h) {
            const PosRoundStepCandidate* c = held(h);
            return c && c->valid;
        };
        for (size_t i = 0; i < in.members.size(); ++i) {
            const PosRoundStepMember& m = in.members[i];
            const std::optional<PosRoundBlock> pick = PosRoundPrecommitChoice(tallies, r, needed, lock_of(m), in.relate, valid, m.precommitted);
            if (pick) out.actions.push_back(A{A::Kind::PRECOMMIT, i, pick->block, r, -1});
        }
    }
    return out;
}

bool PosRoundArmHolds(bool bound, bool undecided, bool parent_final, bool anchored, bool escape_evidence, bool grace_passed)
{
    if (!bound) return false;
    if (undecided) return true;
    if (parent_final) return false;
    return anchored ? !escape_evidence : !grace_passed;
}

uint64_t PosRoundAfter(uint32_t r, uint32_t n)
{
    return (uint64_t)r + n;
}

bool PosRoundVoteStillDue(const PosRoundSchedule& schedule, PosVoteKind kind, uint32_t r, int64_t now_ms, bool polka_of_round)
{
    switch (kind) {
    case PosVoteKind::PREVOTE: return schedule.MayPrevote(r, now_ms);
    case PosVoteKind::PRECOMMIT: return schedule.PrecommitDue(r, now_ms);
    case PosVoteKind::VALVE: {
        if (polka_of_round) return false;
        const PosRoundSchedule::Position at = schedule.At(now_ms);
        return at.step != PosRoundSchedule::Step::BEFORE && at.round == r;
    }
    }
    return false;
}

bool PosRoundVoteKindHasRound(PosVoteKind kind)
{
    return kind == PosVoteKind::PREVOTE || kind == PosVoteKind::PRECOMMIT;
}

bool PosRoundActionDue(const PosRoundSchedule& schedule, const PosRoundStepAction& action, uint32_t r, int64_t now_ms)
{
    using K = PosRoundStepAction::Kind;
    switch (action.kind) {
    case K::PREVOTE: return schedule.MayPrevote(r, now_ms);
    case K::PRECOMMIT: return schedule.PrecommitDue(r, now_ms);
    case K::NOMINATE: return schedule.NominationCounts(r, now_ms);
    case K::ESCAPE_SIG: {
        const PosRoundSchedule::Position at = schedule.At(now_ms);
        return at.step != PosRoundSchedule::Step::BEFORE && at.round == r;
    }
    case K::ASSEMBLE:
    case K::ASSEMBLE_ESCAPE: return true;
    }
    return false;
}
