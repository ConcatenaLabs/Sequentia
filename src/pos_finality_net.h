// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_POS_FINALITY_NET_H
#define BITCOIN_POS_FINALITY_NET_H

#include <net.h>

class ChainstateManager;
enum class PosNetworkResult { DROP, VERIFIED, BAD_SIGNATURE };
bool PosFinalityCommand(const std::string& command);
PosNetworkResult PosReceiveFinality(ChainstateManager&, CConnman&, CNode&, const std::string&,
                                    Span<const unsigned char>, bool known);
void PosForgetFinality(ChainstateManager&, NodeId);
bool PosRestoreFinality(ChainstateManager&);
void PosSyncFinality(ChainstateManager&, CConnman&, CNode&);
#endif
