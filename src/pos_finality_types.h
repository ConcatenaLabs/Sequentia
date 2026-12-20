// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_POS_FINALITY_TYPES_H
#define BITCOIN_POS_FINALITY_TYPES_H

#include <pos.h>
#include <pos_round.h>

using PosBytes = std::vector<unsigned char>;

struct PosMemberBits {
    uint16_t count{0};
    PosBytes bits;
};
struct PosHeaderRef {
    uint256 ancestor;
    uint16_t distance{0};
    std::vector<uint256> locator;
};
struct PosFinalTarget {
    uint32_t height{0}, epoch{0};
    uint256 block, parent;
};
struct PosFinalSig : PosFinalTarget {
    uint16_t member{0};
    PosBytes sig;
};
struct PosFinalProof : PosFinalTarget {
    PosBytes sig;
    PosMemberBits signers;
    PosHeaderRef chain;
};
struct PosRevote {
    uint32_t height{0};
    uint256 scope;
    uint32_t gen{0}, round{0};
    uint256 block, root;
};
struct PosRevoteNomination : PosRevote {
    int32_t vr{-1};
    uint16_t member{0};
    PosBytes sig;
};
struct PosRevoteVote : PosRevote {
    // The enclosing command or evidence tag selects the phase.
    uint16_t member{0};
    PosBytes sig;
};
struct PosRevotePolka : PosRevote {
    PosBytes sig;
    PosMemberBits signers;
};
struct PosNominationStub {
    uint32_t height{0};
    uint256 parent;
    uint32_t round{0};
    uint256 block;
    int32_t vr{-1};
    PosBytes vrf, sig;
};
struct PosHeaderStub {
    uint256 digest;
    PosBytes sig;
};
struct PosHeaderTail {
    uint256 parent, block, root;
    PosBytes bits, sig;
};
struct PosHeaderPair {
    uint256 ev_id;
    uint32_t gen{0}, round{0};
    PosBytes vrf;
    PosHeaderTail first, second;
};
struct PosEvidenceRecord {
    uint8_t type{0};
    uint32_t height{0};
    CPubKey staker;
    PosBytes first, second;
    uint256 Id() const;
    auto Key() const { return std::make_pair(height, Id()); }
    auto Identity() const { return std::make_pair(staker, height); }
};
struct PosCitation {
    uint256 parent, block;
    PosRoundCert cert;
    PosBytes witness;
    auto Key() const { return std::make_tuple(parent, block, cert.round); }
};
struct PosColdConflict {
    static constexpr uint8_t VOID_PROOF = 1, DUAL = 2;
    uint8_t type{0};
    uint32_t gen{0};
    std::vector<PosCitation> citations;
    uint256 Root(const uint256& genesis, uint32_t height, const uint256& scope) const;
};
struct PosConflictProof : PosColdConflict {
    uint32_t height{0};
    uint256 scope;
    std::vector<uint256> refs;
    std::vector<PosEvidenceRecord> records;
    auto Key(const uint256& genesis) const { return std::make_pair(gen, Root(genesis, height, scope)); }
};
struct PosRoundCertMsg {
    uint32_t height{0};
    uint256 parent, block;
    PosRoundCert cert;
    PosBytes witness;
};
struct GetPosHdrsMsg {
    uint32_t version{0};
    std::vector<uint256> locator;
    uint256 stop;
};
struct GetPosEvMsg {
    uint32_t from{0}, to{0}, cursor_height{0};
    uint256 cursor_id;
    std::vector<uint256> known;
};
struct GetPosConfMsg {
    uint32_t height{0};
    uint256 scope;
    uint32_t min_gen{0};
    uint256 target;
    uint32_t cursor_gen{0};
    uint256 cursor_root;
    std::vector<uint256> known;
};
struct GetPosFSigsMsg {
    uint32_t height{0};
    uint256 scope, filter, cursor_block;
    uint16_t start_member{0};
    std::vector<uint256> known;
};
template<typename T, typename Key, size_t Limit>
struct PosPage {
    static constexpr size_t LIMIT = Limit;
    std::vector<T> rows;
    uint8_t more_available{0};
    Key next{};
};
using PosEvSync = PosPage<PosEvidenceRecord, std::pair<uint32_t, uint256>, 64>;
using PosConfSync = PosPage<PosConflictProof, std::pair<uint32_t, uint256>, 8>;
using PosFSigSync = PosPage<PosFinalSig, std::pair<uint256, uint16_t>, 250>;
struct PosArchiveEvidence {
    std::vector<PosEvidenceRecord> rows;
};
struct PosArchiveFinal {
    PosFinalProof proof;
};

/** One exact payload. Invalid fields throw ios_base::failure in either direction.
 * Conflict pages require the chain genesis to verify the ordering of roots. */
template<typename T> PosBytes PosEncode(const T& value, const uint256& genesis);
template<typename T> T PosDecode(Span<const unsigned char> bytes, const uint256& genesis);
template<typename T, std::enable_if_t<!std::is_same_v<T, PosConfSync>, int> = 0>
PosBytes PosEncode(const T& value) { return PosEncode(value, {}); }
template<typename T, std::enable_if_t<!std::is_same_v<T, PosConfSync>, int> = 0>
T PosDecode(Span<const unsigned char> bytes) { return PosDecode<T>(bytes, {}); }
PosBytes PosCitationBytes(const PosColdConflict& proof);
bool PosCheckColdStructure(const PosRoundCert& cert, PosColdConflict* out = nullptr);

#endif // BITCOIN_POS_FINALITY_TYPES_H
