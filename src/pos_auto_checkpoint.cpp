// Distributed under the MIT software license, see COPYING.
#include <pos_auto_checkpoint.h>

#include <anchor.h>
#include <chain.h>
#include <consensus/consensus.h>
#include <logging.h>
#include <pos.h>
#include <pos_finality_forkchoice.h>
#include <pos_finality_store.h>
#include <validation.h>

int g_pos_auto_checkpoint_depth = DEFAULT_POS_AUTO_CHECKPOINT_DEPTH;

namespace {
constexpr uint8_t CHECKPOINT{'M'};
constexpr uint8_t PENDING{'m'};

// Without Bitcoin nothing could ever lower the limit again.
bool Enabled()
{
    return g_con_pos && g_pos_finality_height > 0 && g_pos_auto_checkpoint_depth > 0 &&
        g_con_bitcoin_anchor && g_validate_anchor;
}

void Commit(PosFinalityStores& stores, CDBBatch& batch)
{
    if (!stores.db.WriteBatch(batch, true)) throw dbwrapper_error("cannot save the automatic checkpoint");
}

template<typename HashAt>
bool Refuses(ChainstateManager& manager, int height, const HashAt& hash_at) EXCLUSIVE_LOCKS_REQUIRED(cs_main)
{
    AssertLockHeld(cs_main);
    if (!Enabled()) return false;
    const auto& saved = PosAutoCheckpoint(manager.FinalityStores()).checkpoint;
    if (!saved) return false;
    const CBlockIndex* limit = PosAutoCheckpointLimit(manager);
    // A reindex reads the headers again from the genesis block. Until it gets
    // to the checkpoint only the block at that height can be told apart.
    if (!limit) return height >= saved->height && hash_at(saved->height) != saved->hash;
    const int common = std::min(height, limit->nHeight);
    return hash_at(common) != limit->GetAncestor(common)->GetBlockHash();
}
} // namespace

PosAutoCheckpointState& PosAutoCheckpoint(PosFinalityStores& stores)
{
    AssertLockHeld(cs_main);
    if (stores.auto_checkpoint) return *stores.auto_checkpoint;
    auto state = std::make_shared<PosAutoCheckpointState>();
    PosAutoCheckpointMark mark;
    if (stores.db.Read(CHECKPOINT, mark)) {
        state->checkpoint = mark;
    } else if (stores.db.Exists(CHECKPOINT)) {
        throw dbwrapper_error("damaged automatic checkpoint");
    }
    std::unique_ptr<CDBIterator> it(stores.db.NewIterator());
    for (it->Seek(PENDING); it->Valid(); it->Next()) {
        std::pair<uint8_t, int32_t> key;
        if (!it->GetKey(key) || key.first != PENDING) break;
        if (!it->GetValue(mark)) throw dbwrapper_error("damaged automatic checkpoint mark");
        state->pending.emplace(key.second, mark);
    }
    stores.auto_checkpoint = std::move(state);
    return *stores.auto_checkpoint;
}

const CBlockIndex* PosAutoCheckpointLimit(ChainstateManager& manager)
{
    AssertLockHeld(cs_main);
    if (!Enabled()) return nullptr;
    const auto& saved = PosAutoCheckpoint(manager.FinalityStores()).checkpoint;
    const CBlockIndex* block = saved ? manager.m_blockman.LookupBlockIndex(saved->hash) : nullptr;
    // Bitcoin wins: a block whose anchor was replaced protects nothing, and
    // its ancestors that still stand are at least as old.
    while (block && (block->nStatus & BLOCK_FAILED_MASK)) block = block->pprev;
    return block;
}

bool PosAutoCheckpointRefuses(ChainstateManager& manager, const CBlockIndex& block)
{
    return Refuses(manager, block.nHeight, [&](int h) { return block.GetAncestor(h)->GetBlockHash(); });
}

bool PosAutoCheckpointRefuses(ChainstateManager& manager, const uint256& hash, const CBlockIndex& parent)
{
    return Refuses(manager, parent.nHeight + 1, [&](int h) {
        return h > parent.nHeight ? hash : parent.GetAncestor(h)->GetBlockHash();
    });
}

void PosUpdateAutoCheckpoint(ChainstateManager& manager)
{
    AssertLockHeld(cs_main);
    const CChain& active = manager.ActiveChain();
    const CBlockIndex* tip = active.Tip();
    if (!Enabled() || !tip) return;
    auto& stores = manager.FinalityStores();
    auto& state = PosAutoCheckpoint(stores);
    auto& saved = state.checkpoint;

    // A lower limit makes branches eligible that were refused before.
    const auto refresh = [&]() EXCLUSIVE_LOCKS_REQUIRED(cs_main) {
        const CBlockIndex* limit = PosAutoCheckpointLimit(manager);
        const uint256 hash = limit ? limit->GetBlockHash() : uint256{};
        if (hash == state.limit) return;
        const CBlockIndex* before = state.limit.IsNull() ? nullptr : manager.m_blockman.LookupBlockIndex(state.limit);
        state.limit = hash;
        state.logged = false;
        PosInvalidateFork(stores);
        if (before && (!limit || limit->GetAncestor(before->nHeight) != before)) {
            LogPrintf("PoS: automatic checkpoint lowered from height %d to %d\n", before->nHeight, limit ? limit->nHeight : -1);
            manager.ActiveChainstate().ReaddBlockIndexCandidates();
            manager.ActiveChainstate().PosReloadRivals();
        }
    };
    refresh();

    if (saved) {
        const CBlockIndex* block = manager.m_blockman.LookupBlockIndex(saved->hash);
        if (!block) return; // a reindex has not reached it
        if (!active.Contains(block)) {
            // On its way back up, or waiting for Bitcoin.
            if (block->GetAncestor(tip->nHeight) == tip || !(block->nStatus & BLOCK_FAILED_MASK)) return;
            // The checkpoint block failed and the chain now follows another
            // branch. The old one must not bind again, even if its failure is
            // taken back.
            const CBlockIndex* common = LastCommonAncestor(block, tip);
            const PosAutoCheckpointMark lowered{common->nHeight, common->GetBlockHash(), saved->bitcoin};
            CDBBatch batch(stores.db);
            batch.Write(CHECKPOINT, lowered);
            Commit(stores, batch);
            saved = lowered;
            refresh();
        }
    }

    const auto bitcoin = MainchainValidatedTip();
    if (!bitcoin || !PosFinalityActiveAt(tip->nHeight)) return;
    // Only a node that follows the live chain can say what is final now.
    const int64_t lag = int64_t{bitcoin->first} - tip->m_anchor_height;
    if (lag < 0 || lag > POS_AUTO_CHECKPOINT_MAX_LAG) return;
    auto& view = PosCurrentFork(manager, {}, nullptr, /*cached_only=*/true);
    if (view.incomplete || view.HasUnknownPaths()) return;
    const CBlockIndex* proof = view.HighestProof(active);
    if (!proof) return;

    const auto stands = [&](const PosAutoCheckpointMark& mark) {
        const CBlockIndex* at = active[mark.height];
        return mark.height <= proof->nHeight && at && at->GetBlockHash() == mark.hash;
    };
    const auto matured = [&](int32_t seen) {
        return int64_t{seen} + g_pos_auto_checkpoint_depth <= bitcoin->first;
    };
    // One mark per Bitcoin block is enough: the later final blocks of the same
    // interval get theirs with the next one.
    const auto wanted = [&](const auto& marks, const auto& checkpoint) {
        if (marks.empty()) return !checkpoint || proof->nHeight > checkpoint->height;
        return proof->nHeight > marks.rbegin()->second.height && bitcoin->first > marks.rbegin()->first;
    };
    if (state.pending.empty() ? !wanted(state.pending, saved) :
        stands(state.pending.rbegin()->second) && !matured(state.pending.begin()->first) && !wanted(state.pending, saved)) return;

    CDBBatch batch(stores.db);
    // A block that is no longer final starts again if it returns. Heights
    // grow with the Bitcoin height, so the stale marks are the last ones.
    auto pending = state.pending;
    while (!pending.empty() && !stands(pending.rbegin()->second)) {
        batch.Erase(std::make_pair(PENDING, pending.rbegin()->first));
        pending.erase(std::prev(pending.end()));
    }
    auto next = saved;
    while (!pending.empty() && matured(pending.begin()->first)) {
        const auto [seen, mark] = *pending.begin();
        if (!next || mark.height > next->height) next = mark;
        batch.Erase(std::make_pair(PENDING, seen));
        pending.erase(pending.begin());
    }
    if (wanted(pending, next)) {
        const PosAutoCheckpointMark mark{proof->nHeight, proof->GetBlockHash(), bitcoin->first};
        batch.Write(std::make_pair(PENDING, int32_t{bitcoin->first}), mark);
        pending.emplace(bitcoin->first, mark);
    }
    const bool advanced = next && (!saved || next->hash != saved->hash);
    if (advanced) batch.Write(CHECKPOINT, *next);
    Commit(stores, batch);
    state.pending = std::move(pending);
    if (!advanced) return;
    saved = next;
    LogPrint(BCLog::VALIDATION, "PoS: automatic checkpoint at height %d (%s), final since Bitcoin height %d\n",
             saved->height, saved->hash.ToString(), saved->bitcoin);
    refresh();
}
