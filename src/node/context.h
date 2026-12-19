// Copyright (c) 2019-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_NODE_CONTEXT_H
#define BITCOIN_NODE_CONTEXT_H

#include <cassert>
#include <functional>
#include <memory>
#include <thread>
#include <vector>

class ArgsManager;
class BanMan;
class AddrMan;
class CBlockPolicyEstimator;
class CConnman;
class CScheduler;
class CTxMemPool;
class ChainstateManager;
class PeerManager;
class PosProducer;
namespace interfaces {
class Chain;
class ChainClient;
class Init;
class WalletLoader;
} // namespace interfaces

namespace node {
//! NodeContext struct containing references to chain state and connection
//! state.
//!
//! This is used by init, rpc, and test code to pass object references around
//! without needing to declare the same variables and parameters repeatedly, or
//! to use globals. More variables could be added to this struct (particularly
//! references to validation objects) to eliminate use of globals
//! and make code more modular and testable. The struct isn't intended to have
//! any member functions. It should just be a collection of references that can
//! be used without pulling in unwanted dependencies or functionality.
struct NodeContext {
    //! Init interface for initializing current process and connecting to other processes.
    interfaces::Init* init{nullptr};
    std::unique_ptr<AddrMan> addrman;
    std::unique_ptr<CConnman> connman;
    std::unique_ptr<CTxMemPool> mempool;
    std::unique_ptr<CBlockPolicyEstimator> fee_estimator;
    std::unique_ptr<PeerManager> peerman;
    std::unique_ptr<ChainstateManager> chainman;
    std::unique_ptr<BanMan> banman;
    ArgsManager* args{nullptr}; // Currently a raw pointer because the memory is not managed by this struct
    std::unique_ptr<interfaces::Chain> chain;
    //! List of all chain clients (wallet processes or other client) connected to node.
    std::vector<std::unique_ptr<interfaces::ChainClient>> chain_clients;
    //! Reference to chain client that should used to load or create wallets
    //! opened by the gui.
    interfaces::WalletLoader* wallet_loader{nullptr};
    std::unique_ptr<CScheduler> scheduler;
    std::unique_ptr<CScheduler> reverification_scheduler;
    //! SEQUENTIA: the node's public feeds (the asset registry, the reference
    //! prices, the price server it is connected to) on a thread of their own,
    //! so a slow server never holds the scheduler that block connection waits
    //! on (through the validation-interface queue it drains).
    std::unique_ptr<CScheduler> feeds_scheduler;
    std::unique_ptr<CScheduler> finality_anchor_scheduler;
    //! SEQUENTIA: dedicated thread running the Bitcoin-anchor reorg watcher
    //! (AnchorWatchTask). It must NOT run on the main scheduler: the watcher
    //! calls InvalidateBlock -> SyncWithValidationInterfaceQueue(), which blocks
    //! until the validation-interface queue (serviced by node.scheduler) drains.
    //! Running it on the scheduler would make that thread wait on itself
    //! (self-deadlock under load). Joined during shutdown before chainman is
    //! reset.
    std::thread anchor_watch_thread;
    //! SEQUENTIA: re-attaches bitcoin-payment proofs (BtcPaymentReattachTick),
    //! on its own thread so that nothing it does can delay the anchor watcher.
    //! Joined during shutdown with the anchor watcher.
    std::thread btcpay_attach_thread;
    //! SEQUENTIA: started only when the user chose to start without a reachable
    //! Bitcoin daemon. Polls until Bitcoin answers again, then stops; the GUI
    //! turns that into "restart to get the checks back". Holds no references
    //! into the node, so it may be joined at any point in shutdown.
    std::thread anchor_retry_thread;
    //! SEQUENTIA: autonomous Proof-of-Stake block producer (-posproducer).
    //! Shared: net_processing and the validation interface hold references
    //! while a gossip message or a callback is being handled.
    std::shared_ptr<PosProducer> pos_producer;
    std::function<void()> rpc_interruption_point = [] {};

    //! Declare default constructor and destructor that are not inline, so code
    //! instantiating the NodeContext struct doesn't need to #include class
    //! definitions for all the unique_ptr members.
    NodeContext();
    ~NodeContext();
};
} // namespace node

#endif // BITCOIN_NODE_CONTEXT_H
