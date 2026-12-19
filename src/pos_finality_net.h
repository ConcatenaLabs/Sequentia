// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_POS_FINALITY_NET_H
#define BITCOIN_POS_FINALITY_NET_H

#include <net.h>
#include <pos_finality_forkchoice.h>
#include <key.h>

class ChainstateManager;
enum class PosNetworkResult { DROP, VERIFIED, BAD_SIGNATURE };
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
