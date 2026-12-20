// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pos_round_nominate.h>

#include <block_proof.h>
#include <hash.h>
#include <pos.h>
#include <streams.h>
#include <version.h>
#include <vrf.h>

#include <algorithm>
#include <cstring>

std::vector<unsigned char> PosRoundVrfAlpha(const uint256& seed, uint32_t round)
{
    static const char TAG[] = "SEQ/ROUND/1";
    std::vector<unsigned char> alpha(TAG, TAG + std::strlen(TAG));
    alpha.insert(alpha.end(), seed.begin(), seed.end());
    for (int i = 0; i < 4; ++i) alpha.push_back((unsigned char)(round >> (8 * i)));
    return alpha;
}

arith_uint256 PosRoundProposerScore(const uint256& beta, uint64_t weight, uint64_t total_weight)
{
    return PosVrfScoreExp(beta, weight, total_weight);
}

bool PosRoundProposerEligible(const arith_uint256& score)
{
    return score < (arith_uint256(POS_ROUND_PROPOSERS_E) << 32);
}

bool PosRoundRanksBefore(const arith_uint256& score_a, const CPubKey& a, const arith_uint256& score_b, const CPubKey& b)
{
    if (score_a != score_b) return score_a < score_b;
    return std::lexicographical_compare(a.begin(), a.end(), b.begin(), b.end());
}

uint256 PosNomination::Digest(const uint256& genesis) const
{
    return PosNominateDigest(genesis, height, parent, round, block, vr);
}

uint256 PosNomination::Id() const
{
    CHashWriter hw(SER_NETWORK, PROTOCOL_VERSION);
    hw << (uint8_t)4 << *this;
    return hw.GetHash();
}

int PosRoundBitfieldSeats(const std::vector<unsigned char>& bitfield, const PosRoundCommitteeView& committee,
                          std::vector<std::vector<unsigned char>>& keys, std::string& reason)
{
    keys.clear();
    if (bitfield.size() != (committee.bls.size() + 7) / 8) { reason = "bitfield-length"; return -1; }
    std::set<std::vector<unsigned char>> named;
    int seats = 0;
    size_t set_bits = 0;
    for (size_t byte = 0; byte < bitfield.size(); ++byte) {
        for (int bit = 0; bit < 8; ++bit) {
            if (!(bitfield[byte] >> bit & 1)) continue;
            ++set_bits;
            const size_t i = byte * 8 + bit;
            if (i >= committee.bls.size()) { reason = "bitfield-range"; return -1; }
            const std::vector<unsigned char>& key = committee.bls[i];
            if (key.size() != BLS_PK_SIZE) { reason = "member-unregistered"; return -1; }
            // A key counts once, under its canonical holder (A.42).
            const std::optional<size_t> holder = committee.CanonicalHolder(key);
            if (!holder || *holder != i || !named.insert(key).second) { reason = "bitfield-duplicate"; return -1; }
            keys.push_back(key);
            seats += committee.seats[i];
        }
    }
    if (set_bits == 0) { reason = "bitfield-empty"; return -1; }
    return seats;
}

std::optional<std::string> PosNominationPrecheck(const PosNomination& nom, const PosNominationContext& ctx)
{
    auto why = [](const char* r) { return std::string("bad-posnominate-") + r; };
    // 1. Shape.
    if (nom.round == 0) return why("round-zero"); // round 0 is the leaders'
    if (nom.vr < -1 || (nom.vr >= 0 && (uint32_t)nom.vr >= nom.round)) return why("vr");
    if (nom.vr >= 0 && (nom.polka_agg.size() != BLS_SIG_SIZE || !nom.body.empty())) return why("polka-shape");
    if (nom.vr < 0 && (!nom.polka_agg.empty() || !nom.polka_bitfield.empty())) return why("polka-shape");
    if (!nom.staker.IsFullyValid() || !nom.staker.IsCompressed()) return why("staker");
    if (nom.vrf_proof.size() != PosNomination::VRF_PROOF_BYTES) return why("vrf-shape");
    if (!PosRoundLeaderSigCanonical(nom.sig)) return why("sig-noncanonical");
    if (nom.vr >= 0) {
        // The polka's bitfield and its seats are read from the committee alone.
        if (!ctx.committee) return why("no-committee");
        std::vector<std::vector<unsigned char>> keys;
        std::string bad;
        const int seats = PosRoundBitfieldSeats(nom.polka_bitfield, *ctx.committee, keys, bad);
        if (seats < 0) return "bad-posnominate-polka-" + bad;
        if (seats < ctx.quorum) return why("polka-quorum");
    }
    // 2. A staker at the parent's state: a lookup, before any cryptography.
    const uint64_t w = ctx.weight ? ctx.weight(nom.staker) : 0;
    if (w == 0 || ctx.total_weight == 0) return why("not-staker");
    return std::nullopt;
}

PosNominationCheck PosCheckNomination(const PosNomination& nom, const PosNominationContext& ctx)
{
    PosNominationCheck out;
    auto fail = [&](const char* why) {
        out.reason = std::string("bad-posnominate-") + why;
        return out;
    };
    if (const std::optional<std::string> pre = PosNominationPrecheck(nom, ctx)) {
        out.reason = *pre;
        return out;
    }
    const uint64_t w = ctx.weight(nom.staker);
    // 3. The round VRF, and eligibility (the first verification).
    const std::vector<unsigned char> alpha = PosRoundVrfAlpha(ctx.seed, nom.round);
    uint256 beta;
    out.verified = true; // every refusal from here on took a verification
    if (!VrfVerify(nom.staker, alpha, nom.vrf_proof, beta)) return fail("vrf");
    out.score = PosRoundProposerScore(beta, w, ctx.total_weight);
    if (!PosRoundProposerEligible(out.score)) return fail("not-eligible");
    // 4. The polka proof: Q seats' prevotes of (vr, block).
    if (nom.vr >= 0) {
        std::vector<std::vector<unsigned char>> keys;
        std::string why;
        (void)PosRoundBitfieldSeats(nom.polka_bitfield, *ctx.committee, keys, why); // checked in the precheck
        const uint256 digest = PosPrevoteDigest(ctx.genesis, nom.height, nom.parent, (uint32_t)nom.vr, nom.block);
        if (!BlsFastAggregateVerifyIn(BlsDomain::PREVOTE, keys, Span<const unsigned char>(digest.begin(), 32), nom.polka_agg)) {
            return fail("polka");
        }
    }
    // 5. The leader signature.
    if (!nom.staker.Verify(nom.Digest(ctx.genesis), nom.sig)) return fail("sig");
    out.ok = true;
    return out;
}

PosNominationBook::Verdict PosNominationBook::Admit(const PosNomination& nom, const arith_uint256& score, int64_t received_ms)
{
    const Key key{nom.height, nom.parent, nom.round, std::vector<unsigned char>(nom.staker.begin(), nom.staker.end())};
    const uint256 id = nom.Id();
    const auto first = m_first.find(key);
    if (first == m_first.end()) {
        m_first.emplace(key, Held{nom, id, score, received_ms});
        m_by_id.emplace(id, key);
        return Verdict::FILED;
    }
    if (first->second.nom.SameSigned(nom) || m_second.count(key)) return Verdict::DUPLICATE;
    // Two different nominations from one proposer for one round: void, the pair relayed once.
    m_second.emplace(key, Held{nom, id, score, received_ms});
    m_by_id.emplace(id, key);
    return Verdict::EVIDENCE;
}

std::optional<PosNomination> PosNominationBook::Best(uint32_t height, const uint256& parent, uint32_t round,
                                                     const std::function<bool(int64_t)>& counts) const
{
    const Held* best = nullptr;
    for (const auto& [key, held] : m_first) {
        if (std::get<0>(key) != height || std::get<1>(key) != parent || std::get<2>(key) != round) continue;
        if (m_second.count(key)) continue; // void
        if (counts && !counts(held.received_ms)) continue;
        if (!best || PosRoundRanksBefore(held.score, held.nom.staker, best->score, best->nom.staker)) best = &held;
    }
    if (!best) return std::nullopt;
    return best->nom;
}

bool PosNominationBook::IsVoid(uint32_t height, const uint256& parent, uint32_t round, const CPubKey& staker) const
{
    return m_second.count(Key{height, parent, round, std::vector<unsigned char>(staker.begin(), staker.end())}) > 0;
}

std::optional<PosNomination> PosNominationBook::FirstOf(const PosNomination& second) const
{
    const auto it = m_first.find(Key{second.height, second.parent, second.round,
                                     std::vector<unsigned char>(second.staker.begin(), second.staker.end())});
    if (it == m_first.end()) return std::nullopt;
    return it->second.nom;
}

std::optional<PosNomination> PosNominationBook::ById(const uint256& id) const
{
    const auto k = m_by_id.find(id);
    if (k == m_by_id.end()) return std::nullopt;
    for (const auto* m : {&m_first, &m_second}) {
        if (auto it = m->find(k->second); it != m->end() && it->second.id == id) return it->second.nom;
    }
    return std::nullopt;
}

std::vector<uint256> PosNominationBook::Inventory(uint32_t height, const uint256& parent, uint32_t round) const
{
    std::vector<uint256> out;
    for (const auto* m : {&m_first, &m_second}) {
        for (const auto& [key, held] : *m) {
            if (out.size() >= POS_ROUND_MAX_HASHES) return out;
            if (std::get<0>(key) == height && std::get<1>(key) == parent && std::get<2>(key) == round) out.push_back(held.id);
        }
    }
    return out;
}

void PosNominationBook::EraseIf(const std::function<bool(const Key&)>& pred)
{
    for (auto* m : {&m_first, &m_second}) {
        for (auto it = m->begin(); it != m->end();) {
            if (pred(it->first)) {
                m_by_id.erase(it->second.id);
                it = m->erase(it);
            } else {
                ++it;
            }
        }
    }
}

void PosNominationBook::PruneBelow(uint32_t height)
{
    EraseIf([&](const Key& k) { return std::get<0>(k) < height; });
}

void PosNominationBook::DropParent(uint32_t height, const uint256& parent)
{
    EraseIf([&](const Key& k) { return std::get<0>(k) == height && std::get<1>(k) == parent; });
}

void PosNominationBook::Clear()
{
    m_first.clear();
    m_second.clear();
    m_by_id.clear();
}

std::vector<PosNomineeCandidate> PosNomineeCandidates(const std::vector<PosNomineeCandidate>& polka_blocks,
                                                      const std::optional<PosNomineeCandidate>& own, int64_t now_ms)
{
    std::vector<PosNomineeCandidate> out;
    for (const PosNomineeCandidate& c : polka_blocks) {
        if (c.valid_on_view && PosRoundStampInBound(c.stamp_s, now_ms)) out.push_back(c);
    }
    std::sort(out.begin(), out.end(), [](const PosNomineeCandidate& a, const PosNomineeCandidate& b) {
        if (a.block.round != b.block.round) return a.block.round > b.block.round;
        return UintToArith256(a.block.block) < UintToArith256(b.block.block);
    });
    if (own && own->valid_on_view && PosRoundStampInBound(own->stamp_s, now_ms)) out.push_back(*own);
    return out;
}

bool PosNomineeAcceptable(const PosRoundBlock& c, const std::vector<PosRoundBlock>& polkas, const PosAnchorRelate& relate)
{
    for (const PosRoundBlock& u : polkas) {
        if (u.block == c.block) continue;
        // Comparable, or unknown: a justification is owed.
        if (relate(u.anchor_height, u.anchor_hash, c.anchor_height, c.anchor_hash) == PosAnchorRelation::INCOMPARABLE) continue;
        bool justified = false;
        for (const PosRoundBlock& w : polkas) {
            if (w.block == u.block || w.round < u.round) continue;
            if (relate(w.anchor_height, w.anchor_hash, u.anchor_height, u.anchor_hash) == PosAnchorRelation::COMPARABLE) {
                justified = true;
                break;
            }
        }
        if (!justified) return false;
    }
    return true;
}

std::optional<PosNomineeCandidate> PosChooseNominee(const std::vector<PosNomineeCandidate>& ordered,
                                                    const std::vector<PosRoundBlock>& polkas, const PosAnchorRelate& relate)
{
    for (const PosNomineeCandidate& c : ordered) {
        if (PosNomineeAcceptable(c.block, polkas, relate)) return c;
    }
    return std::nullopt;
}

PosProposalStore::Verdict PosProposalStore::Add(const CPubKey& leader, uint32_t height, const uint256& parent,
                                                uint32_t anchor_height, const uint256& anchor_hash, const uint256& block,
                                                uint32_t current_height, const uint256& current_hash)
{
    std::vector<Entry>& held = m_held[Who{std::vector<unsigned char>(leader.begin(), leader.end()), height, parent}];
    for (const Entry& e : held) {
        if (e.anchor_hash != anchor_hash) continue;
        return e.block == block ? Verdict::DUPLICATE : Verdict::EQUIVOCATION;
    }
    held.push_back(Entry{anchor_height, anchor_hash, block});
    // The KEEP highest anchors, and the member's current one besides.
    std::sort(held.begin(), held.end(), [](const Entry& a, const Entry& b) {
        if (a.anchor_height != b.anchor_height) return a.anchor_height > b.anchor_height;
        return UintToArith256(a.anchor_hash) < UintToArith256(b.anchor_hash);
    });
    std::vector<Entry> kept;
    for (size_t i = 0; i < held.size(); ++i) {
        if (i < KEEP || (held[i].anchor_hash == current_hash && held[i].anchor_height == current_height)) kept.push_back(held[i]);
    }
    held.swap(kept);
    for (const Entry& e : held) {
        if (e.anchor_hash == anchor_hash && e.block == block) return Verdict::KEPT;
    }
    return Verdict::IGNORED;
}

std::optional<uint256> PosProposalStore::Get(const CPubKey& leader, uint32_t height, const uint256& parent, const uint256& anchor_hash) const
{
    const auto it = m_held.find(Who{std::vector<unsigned char>(leader.begin(), leader.end()), height, parent});
    if (it == m_held.end()) return std::nullopt;
    for (const Entry& e : it->second) {
        if (e.anchor_hash == anchor_hash) return e.block;
    }
    return std::nullopt;
}

size_t PosProposalStore::Count(const CPubKey& leader, uint32_t height, const uint256& parent) const
{
    const auto it = m_held.find(Who{std::vector<unsigned char>(leader.begin(), leader.end()), height, parent});
    return it == m_held.end() ? 0 : it->second.size();
}

void PosProposalStore::PruneBelow(uint32_t height)
{
    for (auto it = m_held.begin(); it != m_held.end();) {
        it = std::get<1>(it->first) < height ? m_held.erase(it) : std::next(it);
    }
}
