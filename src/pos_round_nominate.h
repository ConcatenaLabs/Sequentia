// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// SEQUENTIA: round proposers, nominations and the nominee (§6).
//
// From round 1 a staker registered at the parent's stake state is a round-r
// proposer when the score of its VRF output over "SEQ/ROUND/1" || slot seed ||
// r, PosVrfScoreExp(beta, w, W), is below E * 2^32 (E = 4): integer
// arithmetic, so every platform agrees at the border. Members rank
// nominations by that score, lowest first, equal scores by the lower staking
// public key (byte order). At the midpoint of the propose step a proposer
// sends one posnominate: the block it nominates, the polka round vr that
// justifies it (-1: none) with the polka's proof, its key, its round VRF proof
// and a leader signature over "SEQ/NOMINATE/1" || genesis || height || parent
// || round || block || vr. It nominates the first of its candidates that is
// acceptable against every polka it holds: for every polka (u, ru) with u != c
// and u comparable with c, it holds a polka of a round >= ru for a block
// w != u comparable with u. Two different nominations from one proposer for
// one round void that proposer for the round; the pair is relayed once, as
// evidence, and never counted.
//
// Leaders store one proposal per (height, parent, anchor); members keep at
// most 8 per leader per (height, parent), the 8 highest anchors, and besides
// them always the leader's proposal on the member's daemon's current anchor.

#ifndef BITCOIN_POS_ROUND_NOMINATE_H
#define BITCOIN_POS_ROUND_NOMINATE_H

#include <arith_uint256.h>
#include <bls.h>
#include <pos_round.h>
#include <pos_signing_record.h>
#include <pubkey.h>
#include <serialize.h>
#include <uint256.h>

#include <cstdint>
#include <functional>
#include <map>
#include <optional>
#include <set>
#include <string>
#include <tuple>
#include <vector>

/** E: the expected number of round proposers per round. */
static constexpr uint64_t POS_ROUND_PROPOSERS_E = 4;
/** The largest compact block a nomination may carry (today's proposal bound). */
static constexpr size_t POS_NOMINATION_MAX_BODY = 1000000;

/** The round VRF's input: "SEQ/ROUND/1" || slot seed || round (u32 LE). */
std::vector<unsigned char> PosRoundVrfAlpha(const uint256& seed, uint32_t round);
/** A staker's round-proposer score (today's Q32 exponential race). */
arith_uint256 PosRoundProposerScore(const uint256& beta, uint64_t weight, uint64_t total_weight);
/** Whether a score makes its staker a round proposer: below E * 2^32. */
bool PosRoundProposerEligible(const arith_uint256& score);
/** The ranking: lower score first, equal scores by the lower staking key. */
bool PosRoundRanksBefore(const arith_uint256& score_a, const CPubKey& a, const arith_uint256& score_b, const CPubKey& b);

/** A byte vector read with its length refused above `max` before anything is
 *  allocated. */
template <typename Stream>
void PosReadBoundedBytes(Stream& s, std::vector<unsigned char>& out, size_t max)
{
    const uint64_t n = ReadCompactSize(s, false);
    if (n > max) throw std::ios_base::failure("PosNomination: field too long");
    out.resize(n);
    if (n > 0) s.read(MakeWritableByteSpan(out));
}

/** One posnominate as it travels (§2). */
struct PosNomination {
    uint32_t height{0};
    uint256 parent;
    uint32_t round{0};
    uint256 block;
    int32_t vr{-1};
    std::vector<unsigned char> polka_agg;      //!< vr >= 0: the prevotes' aggregate (96 bytes)
    std::vector<unsigned char> polka_bitfield; //!< vr >= 0: the prevoters' seat bitfield
    std::vector<unsigned char> body;           //!< vr == -1: the proposer's fresh block, compact, or empty
    CPubKey staker;
    std::vector<unsigned char> vrf_proof;
    std::vector<unsigned char> sig; //!< the leader signature, strict DER with low S

    template <typename Stream>
    void Serialize(Stream& s) const
    {
        s << height << parent << round << block << vr;
        if (vr >= 0) {
            if (polka_agg.size() != BLS_SIG_SIZE) throw std::ios_base::failure("PosNomination: polka aggregate of the wrong size");
            s.write(MakeByteSpan(polka_agg));
            s << polka_bitfield;
        } else {
            s << body;
        }
        if (staker.size() != CPubKey::COMPRESSED_SIZE) throw std::ios_base::failure("PosNomination: staking key not compressed");
        s.write(MakeByteSpan(Span<const unsigned char>(staker.data(), staker.size())));
        if (vrf_proof.size() != VRF_PROOF_BYTES) throw std::ios_base::failure("PosNomination: VRF proof of the wrong size");
        s.write(MakeByteSpan(vrf_proof));
        s << sig;
    }
    template <typename Stream>
    void Unserialize(Stream& s)
    {
        s >> height >> parent >> round >> block >> vr;
        polka_agg.clear();
        polka_bitfield.clear();
        body.clear();
        if (vr >= 0) {
            polka_agg.resize(BLS_SIG_SIZE);
            s.read(MakeWritableByteSpan(polka_agg));
            PosReadBoundedBytes(s, polka_bitfield, 4096);
        } else {
            PosReadBoundedBytes(s, body, POS_NOMINATION_MAX_BODY);
        }
        std::vector<unsigned char> key(CPubKey::COMPRESSED_SIZE);
        s.read(MakeWritableByteSpan(key));
        staker.Set(key.begin(), key.end());
        vrf_proof.resize(VRF_PROOF_BYTES);
        s.read(MakeWritableByteSpan(vrf_proof));
        PosReadBoundedBytes(s, sig, 73);
    }

    static constexpr size_t VRF_PROOF_BYTES = 33 + 16 + 32;

    uint256 Digest(const uint256& genesis) const;
    /** Its hash as inventories name it: SHA256d of the kind byte (4) and the wire bytes. */
    uint256 Id() const;
    /** The same signed content (block and vr at one height, parent and round): one nomination. */
    bool SameSigned(const PosNomination& o) const
    {
        return height == o.height && parent == o.parent && round == o.round && block == o.block && vr == o.vr && staker == o.staker;
    }
};

/** What checking a nomination needs, at its parent's stake state. */
struct PosNominationContext {
    uint256 genesis;
    uint256 seed;           //!< the slot seed of the parent's child (PosSeedForChild)
    uint64_t total_weight{0};
    std::function<uint64_t(const CPubKey&)> weight; //!< a staker's registered weight, 0 if none
    const PosRoundCommitteeView* committee{nullptr};
    int quorum{0};
};

/** A nomination's check, in order: its shape; its key a staker at the
 *  parent's state (a lookup); the round VRF and eligibility; the polka proof
 *  (Q seats of canonical holders, the aggregate over the prevote digest of
 *  (vr, block)); the leader signature. `score` is set when the VRF verifies.
 *  `verified` says the refusal took a cryptographic check (a failed
 *  verification, on the budget) rather than the shape or the lookup. */
struct PosNominationCheck {
    bool ok{false};
    bool verified{false};
    std::string reason;
    arith_uint256 score;
};
PosNominationCheck PosCheckNomination(const PosNomination& nom, const PosNominationContext& ctx);
/** The checks that take no cryptography (the shape, the staker lookup): the
 *  refusal's reason, or nullopt. PosCheckNomination runs it first. */
std::optional<std::string> PosNominationPrecheck(const PosNomination& nom, const PosNominationContext& ctx);

/** The seats a polka proof's bitfield names, each BLS key counting its canonical
 *  holder once (Appendix A.42); -1 with a reason when the bitfield is not one a
 *  certificate could carry. `keys` receives the named BLS keys. */
int PosRoundBitfieldSeats(const std::vector<unsigned char>& bitfield, const PosRoundCommitteeView& committee,
                          std::vector<std::vector<unsigned char>>& keys, std::string& reason);

/** The nominations a member holds for its working parent: one per proposer per
 *  round, a proposer with two different ones void for that round. Thread-
 *  compatible: the caller locks. */
class PosNominationBook
{
public:
    enum class Verdict {
        DUPLICATE, //!< already held: not relayed
        FILED,     //!< new: relay it
        EVIDENCE,  //!< a second, different one: the proposer is void; relay the pair once
    };
    /** File a nomination that passed PosCheckNomination, received at `received_ms`. */
    Verdict Admit(const PosNomination& nom, const arith_uint256& score, int64_t received_ms);
    /** The best nomination of (height, parent, round) among those received
     *  while `counts(received_ms)` holds (before the propose step ended): the
     *  lowest-ranked proposer that is not void. */
    std::optional<PosNomination> Best(uint32_t height, const uint256& parent, uint32_t round,
                                      const std::function<bool(int64_t)>& counts) const;
    bool IsVoid(uint32_t height, const uint256& parent, uint32_t round, const CPubKey& staker) const;
    /** The first nomination filed for the proposer whose `second` made it void. */
    std::optional<PosNomination> FirstOf(const PosNomination& second) const;
    std::optional<PosNomination> ById(const uint256& id) const;
    std::vector<uint256> Inventory(uint32_t height, const uint256& parent, uint32_t round) const;
    void PruneBelow(uint32_t height);
    void DropParent(uint32_t height, const uint256& parent);
    void Clear();

private:
    using Key = std::tuple<uint32_t, uint256, uint32_t, std::vector<unsigned char>>; // height, parent, round, staker
    struct Held {
        PosNomination nom;
        uint256 id;
        arith_uint256 score;
        int64_t received_ms{0};
    };
    std::map<Key, Held> m_first;
    std::map<Key, Held> m_second; //!< the evidence: present means void
    std::map<uint256, Key> m_by_id;
    void EraseIf(const std::function<bool(const Key&)>& pred);
};

/** A candidate for nomination, in the proposer's order (CandidateOrder). */
struct PosNomineeCandidate {
    PosRoundBlock block;     //!< its hash and anchor; `round` the polka round, if it came from one
    bool from_polka{false};
    bool valid_on_view{false};
    int64_t stamp_s{0};
};
/** The proposer's order: blocks of polkas it holds that are valid on its view,
 *  highest polka round first (equal rounds by lower block hash), then `own`
 *  (its fresh block, or the best valid block it holds by today's order). A
 *  block stamped more than 5 s ahead of `now_ms` is no candidate. */
std::vector<PosNomineeCandidate> PosNomineeCandidates(const std::vector<PosNomineeCandidate>& polka_blocks,
                                                      const std::optional<PosNomineeCandidate>& own, int64_t now_ms);
/** Whether `c` is acceptable against every polka held. An anchor relation the
 *  parent chain cannot answer counts as comparable where it would demand a
 *  justification, and as no justification where it would give one. */
bool PosNomineeAcceptable(const PosRoundBlock& c, const std::vector<PosRoundBlock>& polkas, const PosAnchorRelate& relate);
/** The first acceptable candidate, if any. */
std::optional<PosNomineeCandidate> PosChooseNominee(const std::vector<PosNomineeCandidate>& ordered,
                                                    const std::vector<PosRoundBlock>& polkas, const PosAnchorRelate& relate);

/** The proposals a member keeps of one leader at one (height, parent): at most
 *  KEEP, the highest anchors, and besides them always the one on its daemon's
 *  current anchor. Two different blocks from one leader on one anchor are
 *  equivocation. Thread-compatible. */
class PosProposalStore
{
public:
    static constexpr size_t KEEP = 8;
    enum class Verdict { KEPT, DUPLICATE, EQUIVOCATION, IGNORED };
    /** A proposal from `leader` at (height, parent) on (anchor_height,
     *  anchor_hash); `current` is the member's daemon's best anchor. */
    Verdict Add(const CPubKey& leader, uint32_t height, const uint256& parent, uint32_t anchor_height,
                const uint256& anchor_hash, const uint256& block, uint32_t current_height, const uint256& current_hash);
    std::optional<uint256> Get(const CPubKey& leader, uint32_t height, const uint256& parent, const uint256& anchor_hash) const;
    size_t Count(const CPubKey& leader, uint32_t height, const uint256& parent) const;
    void PruneBelow(uint32_t height);

private:
    using Who = std::tuple<std::vector<unsigned char>, uint32_t, uint256>;
    struct Entry {
        uint32_t anchor_height;
        uint256 anchor_hash;
        uint256 block;
    };
    std::map<Who, std::vector<Entry>> m_held;
};

#endif // BITCOIN_POS_ROUND_NOMINATE_H
