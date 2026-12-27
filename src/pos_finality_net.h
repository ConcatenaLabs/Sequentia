// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_POS_FINALITY_NET_H
#define BITCOIN_POS_FINALITY_NET_H

#include <net.h>
#include <pos_finality_forkchoice.h>
#include <key.h>
#include <deque>
#include <variant>

class ChainstateManager;
/** Address and group keys for the failure budgets. Proxy endpoints have no remote
 * identity and are isolated by connection, Tor, I2P and CJDNS peers by address. */
std::pair<std::string,std::string> PosFailureKeys(const CNetAddr&, NodeId);
enum class PosNetworkResult { DROP, VERIFIED, BAD_SIGNATURE };
size_t PosSyncTarget(bool custom,const std::vector<std::string>& connections,const std::vector<std::string>& added);
bool PosSyncQuorum(size_t target,const std::vector<CNetAddr>& completed);
constexpr int64_t POS_SYNC_PAGE_TIMEOUT_MS{15000};

class PosEvidenceSnapshotPacing
{
    std::deque<int64_t> starts;
    size_t max_starts;
public:
    static constexpr size_t MAX_STARTS{2};
    static constexpr int64_t WINDOW_MS{10000};

    explicit PosEvidenceSnapshotPacing(size_t maximum = MAX_STARTS) : max_starts(maximum) {}

    bool Start(int64_t now)
    {
        // Allow for the response deadline as well as the server's window.
        while (!starts.empty() && now-starts.front() >= WINDOW_MS+POS_SYNC_PAGE_TIMEOUT_MS)
            starts.pop_front();
        if (starts.size() >= max_starts) return false;
        starts.push_back(now);
        return true;
    }
};

enum class PosSnapshotWalk { EVIDENCE, CONFLICT, TARGET, SIGNATURE };
class PosSnapshotStartBudget
{
    using Key = std::pair<PosSnapshotWalk,std::string>;
    std::map<Key,std::deque<int64_t>> windows;
public:
    bool Start(PosSnapshotWalk walk,const std::string& address,const std::string& subnet,int64_t now, bool shared_address = false);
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
/** PosFinalityJournal::IndexBodies, before the network starts. It can read every
 *  block an earlier version stored, so it does not hold cs_main meanwhile. */
bool PosIndexFinalityJournal(ChainstateManager&) LOCKS_EXCLUDED(cs_main);
PosNetworkResult PosSyncFinality(ChainstateManager&, CConnman&, CNode&, bool known);

/** Access to bounded network state for unit fixtures, under cs_main. */
struct PosFinalityNetworkTestAccess {
    using Request = std::variant<GetPosEvMsg,GetPosConfMsg,GetPosFSigsMsg>;
    struct State {
        size_t deferred, rounds, evidence, shares;
        bool restore_pending, signed_blocks, healthy;
        uint32_t pruned;
    };
    static PosFinalityEngine& Engine(ChainstateManager&);
    static void Stage(ChainstateManager&,NodeId,const Request&,int64_t);
    static State Inspect(ChainstateManager&,NodeId);
    static void PrimeSignatureIndex(ChainstateManager&);
    static void FillDeferred(ChainstateManager&);
    static void FillRounds(ChainstateManager&,const PosRevote&);
    static PosRevoteClock& Clock(ChainstateManager&,const PosLiveScope&,int64_t);
    static bool Revote(ChainstateManager&,const std::string&,const PosBytes&,int64_t);
    static void ResyncComplete(ChainstateManager&,int64_t);
};

std::shared_ptr<CBlock> PosEscapeTemplate(ChainstateManager&, const CBlockIndex&, const CKey&, const std::pair<int,uint256>&, bool allow_txs = true);
void PosAddArchives(ChainstateManager&, const CBlockIndex&, CMutableTransaction&);
bool PosDriveFinality(ChainstateManager&, CConnman*, const std::vector<CKey>&);
bool PosCanPropose(ChainstateManager&, const CBlockIndex&);
/** Why a staker on this node signs nothing for the block after the tip, in words
 *  for an operator; empty when nothing holds its signatures. Always empty while
 *  the next block is below the finality height. */
std::string PosSigningHold(ChainstateManager&);
/** `taken`: refused because the key's block on this parent and anchor has lost
 *  its transactions. Only another anchor gives the key a new slot. */
bool PosSaveProposal(ChainstateManager&, CBlock&, const CKey&, bool& taken);
PosLockState PosOrdinaryLocks(ChainstateManager&, const CPubKey&, const CBlockIndex&, uint32_t,
                              bool& prevoted, bool& precommitted);
std::optional<PosBytes> PosOrdinarySign(ChainstateManager&, const CBlock&, PosFinalityEntry,
                                        const PosFinalityJournal::Sign&);
std::optional<PosRoundCertMsg> PosOrdinaryAssemble(ChainstateManager&, const CBlock&, uint32_t,
    const std::vector<PosVote>&, const std::vector<CKey>&);
void PosRelayOrdinaryCertificate(CConnman&,const PosRoundCertMsg&);
void PosRelayConnectedCertificate(ChainstateManager&, CConnman&, const CBlock&);
#endif // BITCOIN_POS_FINALITY_NET_H
