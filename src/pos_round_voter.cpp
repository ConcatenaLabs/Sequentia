// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pos_round_voter.h>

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
    if (!sink.record()) return false; // durable first: a vote never leaves unrecorded
    sink.send(*sig);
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

bool PosRoundStopped(std::optional<uint32_t> seen_in, uint32_t round)
{
    // Strictly after: seen in round s, the stop starts at round s + 1, so round
    // 0 runs even for a member that sees the condition on entering the height.
    return seen_in.has_value() && round > *seen_in;
}
