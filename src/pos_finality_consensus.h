// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_POS_FINALITY_CONSENSUS_H
#define BITCOIN_POS_FINALITY_CONSENSUS_H

#include <pos_finality_types.h>

class CBlockUndo;
class BlockValidationState;
struct PosArchives {
    bool escape{false};
    std::optional<PosFinalProof> proof;
    std::vector<PosEvidenceRecord> records;
};

inline bool PosFinalityPreflight(int activation, const StakeRegistry& registry)
{
    return activation <= 0 || registry.UniqueBlsOwners();
}

bool IsEscapeBlock(const CBlockIndex* p);
const CBlockIndex* PosAnchorParent(const CBlockIndex* p);
inline const CBlockIndex* PosScopeParent(const CBlockIndex* p) { return PosAnchorParent(p); }

bool PosReadArchives(const CBlock& block, PosArchives& result);
void PosSetArchiveMetadata(CBlockIndex& index, const PosArchives& archives);
bool ValidateSeqEvRecord(const PosEvidenceRecord& rec, int height, const CBlockIndex* parent,
                         const PosRoundCommitteeRecord& committee, const uint256& genesis);
bool PosVerifyFinalProof(const PosFinalProof& proof, const CBlockIndex* target,
                         const PosRoundCommitteeRecord& committee, const uint256& genesis);
bool PosValidateArchives(const CBlock& block, const CBlockUndo& undo, const CBlockIndex* parent,
                         const uint256& genesis, PosArchives& result, BlockValidationState& state,
                         bool just_check = false, const PosRoundCommitteeRecord* current = nullptr);
bool PosVerifyFinalCertificate(const CBlockHeader& header, const CBlockIndex* parent,
                               const PosRoundCert& cert, const PosRoundCommitteeRecord& committee,
                               const uint256& genesis, bool valve);
#endif
