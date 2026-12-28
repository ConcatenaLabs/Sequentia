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
/** The committee of the block after `tip`. The stake registry in use must hold
 *  the state after `tip`. */
PosRoundCommitteeRecord PosNextCommittee(const CBlockIndex& tip);
/** Cut a locator to the 16 entries a GETPOSHDRS may carry. The first ones, the
 *  widely spaced ones and genesis stay. */
void PosShortenLocator(std::vector<uint256>& locator);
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

/** Whether a full block a peer delivered may take a block-index entry, a place
 *  in the block files and validation work. `header_check` is the verdict of
 *  the check a header announcement passes (PosCheckFinalHeader), run on the
 *  header the body carries: a body is held to what an announcement is held to.
 *
 *  A certificate that cannot be judged yet (the parent's committee is not
 *  known here) is let through only for a body this node asked that peer for,
 *  the answer to an announcement that needed its body. `requested` says so.
 *
 *  `indexed`: the header is already held, so it passed this check when it was
 *  admitted. Its body is refused only for the certificate it carries, which
 *  the block hash does not cover; an answer this node cannot give yet (the
 *  parent chain's time gap for the escape form) is left to the checks a held
 *  block meets next.
 *
 *  Network admission only. A refusal marks nothing invalid and leaves no
 *  trace: the same block is judged afresh whenever it is offered again. */
bool PosAdmitPeerBlock(const BlockValidationState& header_check, bool requested, bool indexed,
                       BlockValidationState& state);

class CBlockUndo;
struct PosArchives {
    bool escape{false};
    std::optional<PosFinalProof> proof;
    std::vector<PosEvidenceRecord> records;
};

bool IsEscapeBlock(const CBlockIndex* p);
const CBlockIndex* PosAnchorParent(const CBlockIndex* p);
inline const CBlockIndex* PosScopeParent(const CBlockIndex* p) { return PosAnchorParent(p); }
bool PosMutatesStake(const CTxOut& out);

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
#endif // BITCOIN_POS_FINALITY_CONSENSUS_H
