// Distributed under the MIT software license, see COPYING.
#ifndef BITCOIN_POS_AUTO_CHECKPOINT_H
#define BITCOIN_POS_AUTO_CHECKPOINT_H

#include <serialize.h>
#include <sync.h>
#include <uint256.h>

#include <map>
#include <optional>

class CBlockHeader;
class CBlockIndex;
class ChainstateManager;
struct PosFinalityStores;
namespace node {
class BlockManager;
} // namespace node

extern RecursiveMutex cs_main;

/** The node's own checkpoint.
 *
 * A node never follows a branch that leaves its chain below a block that has
 * been final for it for this many Bitcoin blocks. It is the period a departing
 * staker's coins stay locked (Consensus::Params::pos_unbond_anchor_depth).
 *
 * The count starts when the node, following the live chain, sees the block
 * final, not at the block's anchor. A node that has just synced has seen
 * nothing yet and can still correct a wrong first history. The checkpoint is
 * local policy, not block validity: a refused block is not marked invalid.
 *
 * Only Bitcoin moves it back. When the anchor of the checkpoint block, or of
 * an ancestor, is replaced, the limit falls to the highest ancestor that
 * stands. An operator does the same with invalidateblock. */
static constexpr int DEFAULT_POS_AUTO_CHECKPOINT_DEPTH{2016};
/** 0 turns the rule off. Fixed on the public networks. */
extern int g_pos_auto_checkpoint_depth;
/** The active tip's anchor may be at most this many Bitcoin blocks behind for
 *  the node to count as following the live chain. */
static constexpr int POS_AUTO_CHECKPOINT_MAX_LAG{6};

/** A final block and the Bitcoin height at which this node first saw it so. */
struct PosAutoCheckpointMark {
    int32_t height{-1};
    uint256 hash;
    int32_t bitcoin{-1};
    SERIALIZE_METHODS(PosAutoCheckpointMark, obj) { READWRITE(obj.height, obj.hash, obj.bitcoin); }
};

struct PosAutoCheckpointState {
    std::optional<PosAutoCheckpointMark> checkpoint;
    //! Final blocks not yet old enough, by Bitcoin height: at most one each.
    std::map<int32_t, PosAutoCheckpointMark> pending;
    //! The limit in force at the last update, to notice when it falls.
    uint256 limit;
    //! A refusal under this limit is already in the log.
    bool logged{false};
};

/** The saved state, read from the finality database on first use. */
PosAutoCheckpointState& PosAutoCheckpoint(PosFinalityStores& stores) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
/** Record what is final now and advance or lower the checkpoint. */
void PosUpdateAutoCheckpoint(ChainstateManager& manager) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
/** The highest block no accepted branch may leave out, or null when there is
 *  none or its header is not known yet (during a reindex). */
const CBlockIndex* PosAutoCheckpointLimit(ChainstateManager& manager) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
/** Whether this block is on a branch that leaves the chain below the limit. */
bool PosAutoCheckpointRefuses(ChainstateManager& manager, const CBlockIndex& block) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
/** The same for a header that has no index entry yet. */
bool PosAutoCheckpointRefuses(ChainstateManager& manager, const uint256& hash, const CBlockIndex& parent) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

/** Whether a header leaves the chain below the block that a checkpoint in
 *  Bitcoin has made final (GetPosFinalizedCheckpoint). */
bool PosBitcoinCheckpointRefuses(const node::BlockManager& blockman, const uint256& hash, const CBlockIndex& parent) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
/** Whether either checkpoint, in Bitcoin or automatic, refuses the branch of
 *  this block: its headers are not accepted, so nothing on it is worth asking
 *  a peer for or replaying. */
bool PosCheckpointRefuses(ChainstateManager& manager, const CBlockIndex& block) EXCLUSIVE_LOCKS_REQUIRED(cs_main);
bool PosCheckpointRefuses(ChainstateManager& manager, const uint256& hash, const CBlockIndex& parent) EXCLUSIVE_LOCKS_REQUIRED(cs_main);

#endif // BITCOIN_POS_AUTO_CHECKPOINT_H
