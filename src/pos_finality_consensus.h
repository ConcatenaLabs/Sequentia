// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_POS_FINALITY_CONSENSUS_H
#define BITCOIN_POS_FINALITY_CONSENSUS_H

#include <pos_finality_types.h>
#include <deque>

extern int g_pos_exclusion_heights;

/** Count the CompactSize prefix and the empty transaction vector of each header. */
class PosHeaderBudget {
    size_t count{0}, bytes{0};
    bool activated{false};
public:
    bool Append(bool active, size_t size)
    {
        activated |= active;
        if (activated && (count >= 144 || bytes + size + 1 > 100 * 1024)) return false;
        ++count;
        bytes += size;
        return true;
    }
};

/** Serialized by the message processor. Never evict a live failure window. */
class PosHeaderFailures {
    using Window = std::deque<int64_t>;
    std::map<std::string, Window> windows;
public:
    bool Allow(const std::string& address, const std::string& subnet, int64_t now);
    void Failed(const std::string& address, const std::string& subnet, int64_t now);
};

bool PosHeaderParentReady(const CBlockIndex& parent);
inline bool PosUsePlainHeaders(int64_t height, bool unknown = true)
{
    return g_con_pos && unknown && PosFinalityActiveAt(height);
}

// Network admission requests a distinct outcome only for a failed
// cryptographic operation. Consensus callers retain boolean validation.
struct PosBadSignature : std::runtime_error {
    PosBadSignature() : std::runtime_error("invalid finality signature") {}
};
struct PosSignatureCheck {
    bool report{false};
    bool operator()(bool valid) const
    {
        if (!valid && report) throw PosBadSignature{};
        return valid;
    }
};
class BlockValidationState;
bool PosCheckFinalHeader(const CBlockHeader& header, const CBlockIndex& parent,
                         const std::optional<PosRoundCommitteeRecord>& committee, const uint256& genesis,
                         BlockValidationState& state);

class CBlockUndo;
struct PosArchives {
    bool escape{false};
    std::optional<PosFinalProof> proof;
    std::vector<PosEvidenceRecord> records;
};

inline bool PosFinalityPreflight(int activation, const StakeRegistry& registry, int tip = INT_MAX)
{
    return activation <= 0 || int64_t{tip} + 1 < activation || registry.UniqueBlsOwners();
}

bool IsEscapeBlock(const CBlockIndex* p);
const CBlockIndex* PosAnchorParent(const CBlockIndex* p);
inline const CBlockIndex* PosScopeParent(const CBlockIndex* p) { return PosAnchorParent(p); }

bool PosReadArchives(const CBlock& block, PosArchives& result);
void PosSetArchiveMetadata(CBlockIndex& index, const PosArchives& archives);
bool ValidateSeqEvRecord(const PosEvidenceRecord& rec, int height, const CBlockIndex* parent,
                         const PosRoundCommitteeRecord& committee, const uint256& genesis);
bool PosVerifyFinalProof(const PosFinalProof& proof, const CBlockIndex* target,
                         const PosRoundCommitteeRecord& committee, const uint256& genesis, PosSignatureCheck = {});
bool PosValidateArchives(const CBlock& block, const CBlockUndo& undo, const CBlockIndex* parent,
                         const uint256& genesis, PosArchives& result, BlockValidationState& state,
                         bool just_check = false, const PosRoundCommitteeRecord* current = nullptr);
bool PosVerifyFinalCertificate(const CBlockHeader& header, const CBlockIndex* parent,
                               const PosRoundCert& cert, const PosRoundCommitteeRecord& committee,
                               const uint256& genesis, bool valve, PosSignatureCheck = {});
#endif
