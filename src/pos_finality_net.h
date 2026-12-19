// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_POS_FINALITY_NET_H
#define BITCOIN_POS_FINALITY_NET_H

#include <net.h>
#include <pos_finality_forkchoice.h>
#include <key.h>
#include <deque>

class ChainstateManager;
enum class PosNetworkResult { DROP, VERIFIED, BAD_SIGNATURE };
size_t PosSyncTarget(bool custom,const std::vector<std::string>& connections,const std::vector<std::string>& added);
bool PosSyncQuorum(size_t target,const std::vector<CNetAddr>& completed);
constexpr int64_t POS_SYNC_PAGE_TIMEOUT_MS{5000};

class PosEvidenceSnapshotPacing
{
    std::deque<int64_t> starts;
public:
    static constexpr size_t MAX_STARTS{2};
    static constexpr int64_t WINDOW_MS{10000};

    bool Start(int64_t now)
    {
        // Allow for the response deadline as well as the server's window.
        while (!starts.empty() && now-starts.front() >= WINDOW_MS+POS_SYNC_PAGE_TIMEOUT_MS)
            starts.pop_front();
        if (starts.size() >= MAX_STARTS) return false;
        starts.push_back(now);
        return true;
    }
};

uint64_t PosArchiveWeight(const CMutableTransaction& archives);
inline bool PosAcceptIndividualRound(uint32_t round,uint64_t current)
{
    return uint64_t(round)+1 >= current && round <= current+8;
}
bool PosFinalityCommand(const std::string& command);
PosNetworkResult PosReceiveFinality(ChainstateManager&, CConnman&, CNode&, const std::string&,
                                    Span<const unsigned char>, bool known);
void PosForgetFinality(ChainstateManager&, NodeId);
bool PosRestoreFinality(ChainstateManager&);
PosNetworkResult PosSyncFinality(ChainstateManager&, CConnman&, CNode&, bool known);

std::shared_ptr<CBlock> PosEscapeTemplate(ChainstateManager&, const CBlockIndex&, const CKey&);
void PosAddArchives(ChainstateManager&, const CBlockIndex&, CMutableTransaction&);
bool PosDriveFinality(ChainstateManager&, CConnman*, const std::vector<CKey>&);
bool PosCanPropose(ChainstateManager&, const CBlockIndex&);
bool PosSaveProposal(ChainstateManager&, CBlock&, const CKey&);
PosLockState PosOrdinaryLocks(ChainstateManager&, const CPubKey&, const CBlockIndex&, uint32_t,
                              bool& prevoted, bool& precommitted);
std::optional<PosBytes> PosOrdinarySign(ChainstateManager&, const CBlock&, PosFinalityEntry,
                                        const PosFinalityJournal::Sign&);
std::optional<PosRoundCertMsg> PosOrdinaryAssemble(ChainstateManager&, const CBlock&, uint32_t,
    const std::vector<PosVote>&, const std::vector<CKey>&);
void PosRelayOrdinaryCertificate(CConnman&,const PosRoundCertMsg&);
void PosRelayConnectedCertificate(ChainstateManager&, CConnman&, const CBlock&);
#endif
