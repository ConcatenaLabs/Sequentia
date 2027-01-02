// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <init.h>

#include <addrman.h>
#include <banman.h>
#include <anchor.h>
#include <pos.h>
#include <pos_auto_checkpoint.h>
#include <pos_finality_engine.h>
#include <pos_finality_net.h>
#include <supervision.h>
#include <pos_cert_service.h>
#include <pos_producer.h>
#include <pos_signing_record.h>
#include <key_io.h>
#include <blockfilter.h>
#include <chain.h>
#include <chainparams.h>
#include <compat/sanity.h>
#include <consensus/amount.h>
#include <deploymentstatus.h>
#include <exchangerates.h>
#include <fs.h>
#include <hash.h>
#include <httprpc.h>
#include <httpserver.h>
#include <index/blockfilterindex.h>
#include <index/coinstatsindex.h>
#include <index/txindex.h>
#include <init/common.h>
#include <interfaces/chain.h>
#include <interfaces/init.h>
#include <interfaces/node.h>
#include <mainchainrpc.h>
#include <mapport.h>
#include <net.h>
#include <netmessagemaker.h>
#include <net_permissions.h>
#include <net_processing.h>
#include <netbase.h>
#include <node/blockstorage.h>
#include <node/caches.h>
#include <node/chainstate.h>
#include <node/context.h>
#include <node/fee_drip.h>
#include <node/miner.h>
#include <node/ui_interface.h>
#include <policy/feerate.h>
#include <policy/fees.h>
#include <policy/policy.h>
#include <policy/settings.h>
#include <protocol.h>
#include <rpc/blockchain.h>
#include <rpc/register.h>
#include <rpc/server.h>
#include <rpc/util.h>
#include <scheduler.h>
#include <script/sigcache.h>
#include <script/standard.h>
#include <shutdown.h>
#include <sync.h>
#include <timedata.h>
#include <torcontrol.h>
#include <txdb.h>
#include <txmempool.h>
#include <txorphanage.h>
#include <util/asmap.h>
#include <util/check.h>
#include <util/moneystr.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/syscall_sandbox.h>
#include <util/system.h>
#include <util/thread.h>
#include <util/threadnames.h>
#include <util/translation.h>
#include <validation.h>
#include <validationinterface.h>
#include <walletinitinterface.h>

#include <condition_variable>
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <functional>
#include <iostream>
#include <set>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#ifndef WIN32
#include <attributes.h>
#include <cerrno>
#include <signal.h>
#include <sys/stat.h>
#endif

#include <boost/algorithm/string/replace.hpp>
#include <boost/signals2/signal.hpp>

#include <assetsdir.h> // InitGlobalAssetDir
#include <assetregistry.h> // StartAssetRegistry
#include <referenceprices.h> // StartReferencePrices
#include <feepriceserver.h> // InitFeeList, StartFeePriceServer
#include <pegins.h>

#if ENABLE_ZMQ
#include <zmq/zmqabstractnotifier.h>
#include <zmq/zmqnotificationinterface.h>
#include <zmq/zmqrpc.h>
#endif

using node::CacheSizes;
using node::CalculateCacheSizes;
using node::ChainstateLoadVerifyError;
using node::ChainstateLoadingError;
using node::CleanupBlockRevFiles;
using node::DEFAULT_PRINTPRIORITY;
using node::DEFAULT_STOPAFTERBLOCKIMPORT;
using node::LoadChainstate;
using node::NodeContext;
using node::ThreadImport;
using node::VerifyLoadedChainstate;
using node::fHavePruned;
using node::fPruneMode;
using node::fReindex;
using node::nPruneTarget;

static const bool DEFAULT_PROXYRANDOMIZE = true;
static const bool DEFAULT_REST_ENABLE = false;

#ifdef WIN32
// Win32 LevelDB doesn't use filedescriptors, and the ones used for
// accessing block files don't count towards the fd_set size limit
// anyway.
#define MIN_CORE_FILEDESCRIPTORS 0
#else
#define MIN_CORE_FILEDESCRIPTORS 150
#endif

static const char* DEFAULT_ASMAP_FILENAME="ip_asn.map";
static constexpr int MAX_32BIT_MEMPOOL_MB{500};

/**
 * The PID file facilities.
 */
#ifdef LIQUID
const char * const BITCOIN_PID_FILENAME = "liquid.pid";
#else
const char * const BITCOIN_PID_FILENAME = "sequentiad.pid";
#endif

static fs::path GetPidFile(const ArgsManager& args)
{
    return AbsPathForConfigVal(fs::PathFromString(args.GetArg("-pid", BITCOIN_PID_FILENAME)));
}

[[nodiscard]] static bool CreatePidFile(const ArgsManager& args)
{
    std::ofstream file{GetPidFile(args)};
    if (file) {
#ifdef WIN32
        tfm::format(file, "%d\n", GetCurrentProcessId());
#else
        tfm::format(file, "%d\n", getpid());
#endif
        return true;
    } else {
        return InitError(strprintf(_("Unable to create the PID file '%s': %s"), fs::PathToString(GetPidFile(args)), std::strerror(errno)));
    }
}

//////////////////////////////////////////////////////////////////////////////
//
// Shutdown
//

//
// Thread management and startup/shutdown:
//
// The network-processing threads are all part of a thread group
// created by AppInit() or the Qt main() function.
//
// A clean exit happens when StartShutdown() or the SIGTERM
// signal handler sets ShutdownRequested(), which makes main thread's
// WaitForShutdown() interrupts the thread group.
// And then, WaitForShutdown() makes all other on-going threads
// in the thread group join the main thread.
// Shutdown() is then called to clean up database connections, and stop other
// threads that should only be stopped after the main network-processing
// threads have exited.
//
// Shutdown for Qt is very similar, only it uses a QTimer to detect
// ShutdownRequested() getting set, and then does the normal Qt
// shutdown thing.
//

void Interrupt(NodeContext& node)
{
    InterruptHTTPServer();
    InterruptHTTPRPC();
    InterruptRPC();
    InterruptREST();
    InterruptTorControl();
    InterruptMapPort();
    if (node.connman)
        node.connman->Interrupt();
    if (g_txindex) {
        g_txindex->Interrupt();
    }
    ForEachBlockFilterIndex([](BlockFilterIndex& index) { index.Interrupt(); });
    if (g_coin_stats_index) {
        g_coin_stats_index->Interrupt();
    }
}

void Shutdown(NodeContext& node)
{
    static Mutex g_shutdown_mutex;
    TRY_LOCK(g_shutdown_mutex, lock_shutdown);
    if (!lock_shutdown) return;
    LogPrintf("%s: In progress...\n", __func__);
    Assert(node.args);

    /// Note: Shutdown() must be able to handle cases in which initialization failed part of the way,
    /// for example if the data directory was found to be locked.
    /// Be sure that anything that writes files or flushes caches only does this if the respective
    /// module was initialized.
    util::ThreadRename("shutoff");
    if (node.mempool) node.mempool->AddTransactionsUpdated(1);

    StopHTTPRPC();
    StopREST();
    StopRPC();
    StopHTTPServer();
    for (const auto& client : node.chain_clients) {
        client->flush();
    }
    StopMapPort();

    // SEQUENTIA: stop the autonomous PoS producer (unregisters its validation
    // interface and its gossip, and joins its worker thread) before tearing
    // down chain state. A message handler or validation callback still inside
    // the producer holds its own reference, so the producer is destroyed when
    // the last of them returns, never under it.
    if (node.pos_producer) {
        node.pos_producer->Stop();
        node.pos_producer.reset();
    }
    PosCertificateService::GetInstance().Stop();
    // The signing check's links to the network and the parent chain go before
    // the connection manager does.
    PosSigningSetNetwork(nullptr, nullptr);
    PosSigningSetAnchorJudge(nullptr);
    PosSigningSetAncestorReader(nullptr);
    PosSigningSetIndexJudge(nullptr);
    SetMainchainMoveListener(nullptr);

    // Because these depend on each-other, we make sure that neither can be
    // using the other before destroying them.
    if (node.peerman) UnregisterValidationInterface(node.peerman.get());
    if (node.connman) node.connman->Stop();

    StopTorControl();

    // After everything has been shut down, but before things get flushed, stop the
    // CScheduler/checkqueue, scheduler and load block thread.
    // Join the anchor watcher first: it captures node.chainman, so it must finish
    // before chainman is torn down below. ShutdownRequested() is already set by the
    // time we reach Shutdown(), so the watcher's poll loop exits promptly.
    if (node.anchor_watch_thread.joinable()) node.anchor_watch_thread.join();
    if (node.btcpay_attach_thread.joinable()) node.btcpay_attach_thread.join();
    if (node.anchor_retry_thread.joinable()) node.anchor_retry_thread.join();
    if (node.chainman && node.chainman->m_load_block.joinable()) node.chainman->m_load_block.join();
    // SEQUENTIA: the feeds' thread: a request in flight ends at once, since
    // shutdown has been requested (plainhttp.h).
    if (node.finality_anchor_scheduler) node.finality_anchor_scheduler->stop();
    if (node.feeds_scheduler) node.feeds_scheduler->stop();
    StopFeePriceServer();
    if (node.scheduler) node.scheduler->stop();
    if (node.reverification_scheduler) node.reverification_scheduler->stop();
    StopScriptCheckWorkerThreads();

    // After the threads that potentially access these pointers have been stopped,
    // destruct and reset all to nullptr.
    SetBtcPayRelay(nullptr);
    node.peerman.reset();
    node.connman.reset();
    node.banman.reset();
    node.addrman.reset();

    if (node.mempool && node.mempool->IsLoaded() && node.args->GetBoolArg("-persistmempool", DEFAULT_PERSIST_MEMPOOL)) {
        DumpMempool(*node.mempool);
    }

    // Drop transactions we were still watching, and record fee estimations.
    if (node.fee_estimator) node.fee_estimator->Flush();

    // FlushStateToDisk generates a ChainStateFlushed callback, which we should avoid missing
    if (node.chainman) {
        LOCK(cs_main);
        for (CChainState* chainstate : node.chainman->GetAll()) {
            if (chainstate->CanFlushToDisk()) {
                chainstate->ForceFlushStateToDisk();
            }
        }
    }

    // After there are no more peers/RPC left to give us new data which may generate
    // CValidationInterface callbacks, flush them...
    GetMainSignals().FlushBackgroundCallbacks();

    // Taken away under cs_main, which block assembly holds while it uses it.
    if (const auto tracker = WITH_LOCK(cs_main, return std::exchange(node::g_fee_drip_tracker, nullptr))) {
        UnregisterSharedValidationInterface(tracker);
    }

    // Stop and delete all indexes only after flushing background callbacks.
    if (g_txindex) {
        g_txindex->Stop();
        g_txindex.reset();
    }
    if (g_coin_stats_index) {
        g_coin_stats_index->Stop();
        g_coin_stats_index.reset();
    }
    ForEachBlockFilterIndex([](BlockFilterIndex& index) { index.Stop(); });
    DestroyAllBlockFilterIndexes();

    // Any future callbacks will be dropped. This should absolutely be safe - if
    // missing a callback results in an unrecoverable situation, unclean shutdown
    // would too. The only reason to do the above flushes is to let the wallet catch
    // up with our current chain to avoid any strange pruning edge cases and make
    // next startup faster by avoiding rescan.

    if (node.chainman) {
        LOCK(cs_main);
        for (CChainState* chainstate : node.chainman->GetAll()) {
            if (chainstate->CanFlushToDisk()) {
                chainstate->ForceFlushStateToDisk();
                chainstate->ResetCoinsViews();
            }
        }
    }
    PosSigningRecordStop();
    for (const auto& client : node.chain_clients) {
        client->stop();
    }

#if ENABLE_ZMQ
    if (g_zmq_notification_interface) {
        UnregisterValidationInterface(g_zmq_notification_interface);
        delete g_zmq_notification_interface;
        g_zmq_notification_interface = nullptr;
    }
#endif

    node.chain_clients.clear();
    UnregisterAllValidationInterfaces();
    GetMainSignals().UnregisterBackgroundSignalScheduler();
    init::UnsetGlobals();
    node.mempool.reset();
    node.fee_estimator.reset();
    node.chainman.reset();
    node.scheduler.reset();
    node.reverification_scheduler.reset();
    node.feeds_scheduler.reset();
    node.finality_anchor_scheduler.reset();

    try {
        if (!fs::remove(GetPidFile(*node.args))) {
            LogPrintf("%s: Unable to remove PID file: File does not exist\n", __func__);
        }
    } catch (const fs::filesystem_error& e) {
        LogPrintf("%s: Unable to remove PID file: %s\n", __func__, fsbridge::get_filesystem_error_message(e));
    }

    node.args = nullptr;
    LogPrintf("%s: done\n", __func__);
}

/**
 * Signal handlers are very limited in what they are allowed to do.
 * The execution context the handler is invoked in is not guaranteed,
 * so we restrict handler operations to just touching variables:
 */
#ifndef WIN32
static void HandleSIGTERM(int)
{
    StartShutdown();
}

static void HandleSIGHUP(int)
{
    LogInstance().m_reopen_file = true;
}
#else
static BOOL WINAPI consoleCtrlHandler(DWORD dwCtrlType)
{
    StartShutdown();
    Sleep(INFINITE);
    return true;
}
#endif

#ifndef WIN32
static void registerSignalHandler(int signal, void(*handler)(int))
{
    struct sigaction sa;
    sa.sa_handler = handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0;
    sigaction(signal, &sa, nullptr);
}
#endif

static boost::signals2::connection rpc_notify_block_change_connection;
static void OnRPCStarted()
{
    rpc_notify_block_change_connection = uiInterface.NotifyBlockTip_connect(std::bind(RPCNotifyBlockChange, std::placeholders::_2));
}

static void OnRPCStopped()
{
    rpc_notify_block_change_connection.disconnect();
    RPCNotifyBlockChange(nullptr);
    g_best_block_cv.notify_all();
    LogPrint(BCLog::RPC, "RPC stopped.\n");
}

void SetupServerArgs(ArgsManager& argsman)
{
    SetupHelpOptions(argsman);
    argsman.AddArg("-help-debug", "Print help message with debugging options and exit", ArgsManager::ALLOW_ANY, OptionsCategory::DEBUG_TEST); // server-only for now

    init::AddLoggingArgs(argsman);

    const auto defaultBaseParams = CreateBaseChainParams(CBaseChainParams::DEFAULT);
    const auto mainnetBaseParams = CreateBaseChainParams(CBaseChainParams::MAIN);
    const auto testnetBaseParams = CreateBaseChainParams(CBaseChainParams::TESTNET);
    const auto signetBaseParams = CreateBaseChainParams(CBaseChainParams::SIGNET);
    const auto regtestBaseParams = CreateBaseChainParams(CBaseChainParams::REGTEST);
    const auto defaultChainParams = CreateChainParams(argsman, CBaseChainParams::DEFAULT);
    const auto mainnetChainParams = CreateChainParams(argsman, CBaseChainParams::MAIN);
    const auto testnetChainParams = CreateChainParams(argsman, CBaseChainParams::TESTNET);
    const auto signetChainParams = CreateChainParams(argsman, CBaseChainParams::SIGNET);
    const auto regtestChainParams = CreateChainParams(argsman, CBaseChainParams::REGTEST);

    // Hidden Options
    std::vector<std::string> hidden_args = {
        "-dbcrashratio", "-forcecompactdb",
        // GUI args. These will be overwritten by SetupUIArgs for the GUI
        "-choosedatadir", "-lang=<lang>", "-min", "-resetguisettings", "-splash", "-uiplatform",
        // SEQUENTIA: settings.json's records of the fee whitelist's last
        // choice: the configuration file's -feepriceserver when it was made,
        // and the list last written by hand (feepriceserver.cpp).
        "-feepriceserverconf", "-feelisthand"};

    argsman.AddArg("-version", "Print version and exit", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
#if HAVE_SYSTEM
    argsman.AddArg("-alertnotify=<cmd>", "Execute command when an alert is raised (%s in cmd is replaced by message)", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
#endif
    argsman.AddArg("-assumevalid=<hex>", strprintf("If this block is in the chain assume that it and its ancestors are valid and potentially skip their script verification (0 to verify all, default: %s, testnet: %s, signet: %s)", defaultChainParams->GetConsensus().defaultAssumeValid.GetHex(), testnetChainParams->GetConsensus().defaultAssumeValid.GetHex(), signetChainParams->GetConsensus().defaultAssumeValid.GetHex()), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-blocksdir=<dir>", "Specify directory to hold blocks subdirectory for *.dat files (default: <datadir>)", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-fastprune", "Use smaller block files and lower minimum prune height for testing purposes", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
#if HAVE_SYSTEM
    argsman.AddArg("-blocknotify=<cmd>", "Execute command when the best block changes (%s in cmd is replaced by block hash)", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
#endif
    argsman.AddArg("-blockreconstructionextratxn=<n>", strprintf("Extra transactions to keep in memory for compact block reconstructions (default: %u)", DEFAULT_BLOCK_RECONSTRUCTION_EXTRA_TXN), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-blocksonly", strprintf("Whether to reject transactions from network peers. Automatic broadcast and rebroadcast of any transactions from inbound peers is disabled, unless the peer has the 'forcerelay' permission. RPC transactions are not affected. (default: %u)", DEFAULT_BLOCKSONLY), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-coinstatsindex", strprintf("Maintain coinstats index used by the gettxoutsetinfo RPC (default: %u)", DEFAULT_COINSTATSINDEX), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-conf=<file>", strprintf("Specify path to read-only configuration file. Relative paths will be prefixed by datadir location. (default: %s)", BITCOIN_CONF_FILENAME), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-datadir=<dir>", "Specify data directory", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-dbbatchsize", strprintf("Maximum database write batch size in bytes (default: %u)", nDefaultDbBatchSize), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::OPTIONS);
    argsman.AddArg("-dbcache=<n>", strprintf("Maximum database cache size <n> MiB (%d to %d, default: %d). In addition, unused mempool memory is shared for this cache (see -maxmempool).", nMinDbCache, nMaxDbCache, nDefaultDbCache), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-includeconf=<file>", "Specify additional configuration file, relative to the -datadir path (only useable from configuration file, not command line)", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-loadblock=<file>", "Imports blocks from external file on startup", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-btcpayearlymaxcount=<n>", "Hold at most <n> transactions in the early set of bitcoin-payment claims (default: twice the smallest claims a block can carry)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-btcpayearlymaxbytes=<n>", "Hold at most <n> accounted bytes of checked claims in the early set of bitcoin-payment claims (default: twice the block weight, plus 256 a transaction)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-btcpayearlyexpiry=<n>", "Drop a claim from the early set <n> seconds after it was held (default: ten block spacings)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-btcpayearlynoholdcheck", "Hold bitcoin-payment claims in the early set without the mempool's checks (tests that block assembly stands behind them)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-btcpayearlynocheck", "Block assembly takes early claims without checking them first (tests the template's own recovery)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-btcpayfloorpackage=<n>", "Pool at most <n> virtual bytes on one spend that read only an anchor floor, itself and its descendants together; a spend reading a bitcoin-payment proof evicts them without paying for them (default: 10000)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-btcpaymaxwaiting=<n>", "Hold at most <n> bitcoin-payment claims for re-attachment (default: what the blocks disconnected by a 10-block Bitcoin reorganization can carry)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-maxmempool=<n>", strprintf("Keep the transaction memory pool below <n> megabytes (default: %u)", DEFAULT_MAX_MEMPOOL_SIZE), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-maxorphantx=<n>", strprintf("Keep at most <n> unconnectable transactions in memory (default: %u)", DEFAULT_MAX_ORPHAN_TRANSACTIONS), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-maxreorgretrytx=<n>", strprintf("Keep at most <n> transactions that a chain reorganization takes out of the mempool for the ancestor or descendant limits, and submit them again as blocks connect (0 to keep none, default: %u)", DEFAULT_MAX_REORG_RETRY_TX), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-mempoolexpiry=<n>", strprintf("Do not keep transactions in the mempool longer than <n> hours (default: %u)", DEFAULT_MEMPOOL_EXPIRY), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-minimumchainwork=<hex>", strprintf("Minimum work assumed to exist on a valid chain in hex (default: %s, testnet: %s, signet: %s)", defaultChainParams->GetConsensus().nMinimumChainWork.GetHex(), testnetChainParams->GetConsensus().nMinimumChainWork.GetHex(), signetChainParams->GetConsensus().nMinimumChainWork.GetHex()), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::OPTIONS);
    argsman.AddArg("-par=<n>", strprintf("Set the number of script verification threads (%u to %d, 0 = auto, <0 = leave that many cores free, default: %d)",
        -GetNumCores(), MAX_SCRIPTCHECK_THREADS, DEFAULT_SCRIPTCHECK_THREADS), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-persistmempool", strprintf("Whether to save the mempool on shutdown and load on restart (default: %u)", DEFAULT_PERSIST_MEMPOOL), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-pid=<file>", strprintf("Specify pid file. Relative paths will be prefixed by a net-specific datadir location. (default: %s)", BITCOIN_PID_FILENAME), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-prune=<n>", strprintf("Reduce storage requirements by enabling pruning (deleting) of old blocks. This allows the pruneblockchain RPC to be called to delete specific blocks, and enables automatic pruning of old blocks if a target size in MiB is provided. This mode is incompatible with -txindex and -coinstatsindex. "
            "Warning: Reverting this setting requires re-downloading the entire blockchain. "
            "(default: 0 = disable pruning blocks, 1 = allow manual pruning via RPC, >=%u = automatically prune block files to stay under the specified target size in MiB)", MIN_DISK_SPACE_FOR_BLOCK_FILES / 1024 / 1024), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-reindex", "Rebuild chain state and block index from the blk*.dat files on disk", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-reindex-chainstate", "Rebuild chain state from the currently indexed blocks. When in pruning mode or if blocks on disk might be corrupted, use full -reindex instead.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-settings=<file>", strprintf("Specify path to dynamic settings data file. Can be disabled with -nosettings. File is written at runtime and not meant to be edited by users (use %s instead for custom settings). Relative paths will be prefixed by datadir location. (default: %s)", BITCOIN_CONF_FILENAME, BITCOIN_SETTINGS_FILENAME), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
#if HAVE_SYSTEM
    argsman.AddArg("-startupnotify=<cmd>", "Execute command on startup.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
#endif
#ifndef WIN32
    argsman.AddArg("-sysperms", "Create new files with system default permissions, instead of umask 077 (only effective with disabled wallet functionality)", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
#else
    hidden_args.emplace_back("-sysperms");
#endif
    argsman.AddArg("-txindex", strprintf("Maintain a full transaction index, used by the getrawtransaction rpc call (default: %u)", DEFAULT_TXINDEX), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-trim_headers", strprintf("Trim old headers in memory (by default older than 2 epochs), removing blocksigning and dynafed-related fields. Saves memory, but blocks us from serving blocks or headers to peers, and removes trimmed fields from some JSON RPC outputs. (default: 0)"), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-blockfilterindex=<type>",
                 strprintf("Maintain an index of compact filters by block (default: %s, values: %s).", DEFAULT_BLOCKFILTERINDEX, ListBlockFilterTypes()) +
                 " If <type> is not supplied or if <type> = 1, indexes for all known types are enabled.",
                 ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);

    argsman.AddArg("-addnode=<ip>", strprintf("Add a node to connect to and attempt to keep the connection open (see the addnode RPC help for more info). This option can be specified multiple times to add multiple nodes; connections are limited to %u at a time and are counted separately from the -maxconnections limit.", MAX_ADDNODE_CONNECTIONS), ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-asmap=<file>", strprintf("Specify asn mapping used for bucketing of the peers (default: %s). Relative paths will be prefixed by the net-specific datadir location.", DEFAULT_ASMAP_FILENAME), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-bantime=<n>", strprintf("Default duration (in seconds) of manually configured bans (default: %u)", DEFAULT_MISBEHAVING_BANTIME), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-bind=<addr>[:<port>][=onion]", strprintf("Bind to given address and always listen on it (default: 0.0.0.0). Use [host]:port notation for IPv6. Append =onion to tag any incoming connections to that address and port as incoming Tor connections (default: 127.0.0.1:%u=onion, testnet: 127.0.0.1:%u=onion, signet: 127.0.0.1:%u=onion, regtest: 127.0.0.1:%u=onion)", defaultBaseParams->OnionServiceTargetPort(), testnetBaseParams->OnionServiceTargetPort(), signetBaseParams->OnionServiceTargetPort(), regtestBaseParams->OnionServiceTargetPort()), ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-cjdnsreachable", "If set, then this host is configured for CJDNS (connecting to fc00::/8 addresses would lead us to the CJDNS network, see doc/cjdns.md) (default: 0)", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-connect=<ip>", "Connect only to the specified node; -noconnect disables automatic connections (the rules for this peer are the same as for -addnode). This option can be specified multiple times to connect to multiple nodes.", ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-discover", "Discover own IP addresses (default: 1 when listening and no -externalip or -proxy)", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-dns", strprintf("Allow DNS lookups for -addnode, -seednode and -connect (default: %u)", DEFAULT_NAME_LOOKUP), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-dnsseed", strprintf("Query for peer addresses via DNS lookup, if low on addresses (default: %u unless -connect used)", DEFAULT_DNSSEED), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-externalip=<ip>", "Specify your own public address", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-fixedseeds", strprintf("Allow fixed seeds if DNS seeds don't provide peers (default: %u)", DEFAULT_FIXEDSEEDS), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-forcednsseed", strprintf("Always query for peer addresses via DNS lookup (default: %u)", DEFAULT_FORCEDNSSEED), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-listen", "Accept connections from outside (default: 1 if no -proxy or -connect)", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-listenonion", strprintf("Automatically create Tor onion service (default: %d)", DEFAULT_LISTEN_ONION), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-maxconnections=<n>", strprintf("Maintain at most <n> connections to peers (default: %u). This limit does not apply to connections manually added via -addnode or the addnode RPC, which have a separate limit of %u.", DEFAULT_MAX_PEER_CONNECTIONS, MAX_ADDNODE_CONNECTIONS), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-maxreceivebuffer=<n>", strprintf("Maximum per-connection receive buffer, <n>*1000 bytes (default: %u)", DEFAULT_MAXRECEIVEBUFFER), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-maxsendbuffer=<n>", strprintf("Maximum per-connection send buffer, <n>*1000 bytes (default: %u)", DEFAULT_MAXSENDBUFFER), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-maxtimeadjustment", strprintf("Maximum allowed median peer time offset adjustment. Local perspective of time may be influenced by outbound peers forward or backward by this amount (default: %u seconds).", DEFAULT_MAX_TIME_ADJUSTMENT), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-maxuploadtarget=<n>", strprintf("Tries to keep outbound traffic under the given target per 24h. Limit does not apply to peers with 'download' permission or blocks created within past week. 0 = no limit (default: %s). Optional suffix units [k|K|m|M|g|G|t|T] (default: M). Lowercase is 1000 base while uppercase is 1024 base", DEFAULT_MAX_UPLOAD_TARGET), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-onion=<ip:port>", "Use separate SOCKS5 proxy to reach peers via Tor onion services, set -noonion to disable (default: -proxy)", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-i2psam=<ip:port>", "I2P SAM proxy to reach I2P peers and accept I2P connections (default: none)", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-i2pacceptincoming", "If set and -i2psam is also set then incoming I2P connections are accepted via the SAM proxy. If this is not set but -i2psam is set then only outgoing connections will be made to the I2P network. Ignored if -i2psam is not set. Listening for incoming I2P connections is done through the SAM proxy, not by binding to a local address and port (default: 1)", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-onlynet=<net>", "Make automatic outbound connections only to network <net> (" + Join(GetNetworkNames(), ", ") + "). Inbound and manual connections are not affected by this option. It can be specified multiple times to allow multiple networks.", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-peerbloomfilters", strprintf("Support filtering of blocks and transaction with bloom filters (default: %u)", DEFAULT_PEERBLOOMFILTERS), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-peerblockfilters", strprintf("Serve compact block filters to peers per BIP 157 (default: %u)", DEFAULT_PEERBLOCKFILTERS), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-permitbaremultisig", strprintf("Relay non-P2SH multisig (default: %u)", DEFAULT_PERMIT_BAREMULTISIG), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    // TODO: remove the sentence "Nodes not using ... incoming connections." once the changes from
    // https://github.com/bitcoin/bitcoin/pull/23542 have become widespread.
    argsman.AddArg("-port=<port>", strprintf("Listen for connections on <port>. Nodes not using the default ports (default: %u, testnet: %u, signet: %u, regtest: %u) are unlikely to get incoming connections. Not relevant for I2P (see doc/i2p.md).", defaultChainParams->GetDefaultPort(), testnetChainParams->GetDefaultPort(), signetChainParams->GetDefaultPort(), regtestChainParams->GetDefaultPort()), ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-proxy=<ip:port>", "Connect through SOCKS5 proxy, set -noproxy to disable (default: disabled)", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-proxyrandomize", strprintf("Randomize credentials for every proxy connection. This enables Tor stream isolation (default: %u)", DEFAULT_PROXYRANDOMIZE), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-seednode=<ip>", "Connect to a node to retrieve peer addresses, and disconnect. This option can be specified multiple times to connect to multiple nodes.", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-networkactive", "Enable all P2P network activity (default: 1). Can be changed by the setnetworkactive RPC command", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-timeout=<n>", strprintf("Specify socket connection timeout in milliseconds. If an initial attempt to connect is unsuccessful after this amount of time, drop it (minimum: 1, default: %d)", DEFAULT_CONNECT_TIMEOUT), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-peertimeout=<n>", strprintf("Specify a p2p connection timeout delay in seconds. After connecting to a peer, wait this amount of time before considering disconnection based on inactivity (minimum: 1, default: %d)", DEFAULT_PEER_CONNECT_TIMEOUT), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CONNECTION);
    argsman.AddArg("-torcontrol=<ip>:<port>", strprintf("Tor control port to use if onion listening enabled (default: %s)", DEFAULT_TOR_CONTROL), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
    argsman.AddArg("-torpassword=<pass>", "Tor control port password (default: empty)", ArgsManager::ALLOW_ANY | ArgsManager::SENSITIVE, OptionsCategory::CONNECTION);
#ifdef USE_UPNP
#if USE_UPNP
    argsman.AddArg("-upnp", "Use UPnP to map the listening port (default: 1 when listening and no -proxy)", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
#else
    argsman.AddArg("-upnp", strprintf("Use UPnP to map the listening port (default: %u)", 0), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
#endif
#else
    hidden_args.emplace_back("-upnp");
#endif
#ifdef USE_NATPMP
    argsman.AddArg("-natpmp", strprintf("Use NAT-PMP to map the listening port (default: %s)", DEFAULT_NATPMP ? "1 when listening and no -proxy" : "0"), ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);
#else
    hidden_args.emplace_back("-natpmp");
#endif // USE_NATPMP
    argsman.AddArg("-whitebind=<[permissions@]addr>", "Bind to the given address and add permission flags to the peers connecting to it. "
        "Use [host]:port notation for IPv6. Allowed permissions: " + Join(NET_PERMISSIONS_DOC, ", ") + ". "
        "Specify multiple permissions separated by commas (default: download,noban,mempool,relay). Can be specified multiple times.", ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);

    argsman.AddArg("-whitelist=<[permissions@]IP address or network>", "Add permission flags to the peers connecting from the given IP address (e.g. 1.2.3.4) or "
        "CIDR-notated network (e.g. 1.2.3.0/24). Uses the same permissions as "
        "-whitebind. Can be specified multiple times." , ArgsManager::ALLOW_ANY, OptionsCategory::CONNECTION);

    g_wallet_init_interface.AddWalletOptions(argsman);

#if ENABLE_ZMQ
    argsman.AddArg("-zmqpubhashblock=<address>", "Enable publish hash block in <address>", ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubhashtx=<address>", "Enable publish hash transaction in <address>", ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubrawblock=<address>", "Enable publish raw block in <address>", ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubrawtx=<address>", "Enable publish raw transaction in <address>", ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubsequence=<address>", "Enable publish hash block and tx sequence in <address>", ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubhashblockhwm=<n>", strprintf("Set publish hash block outbound message high water mark (default: %d)", CZMQAbstractNotifier::DEFAULT_ZMQ_SNDHWM), ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubhashtxhwm=<n>", strprintf("Set publish hash transaction outbound message high water mark (default: %d)", CZMQAbstractNotifier::DEFAULT_ZMQ_SNDHWM), ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubrawblockhwm=<n>", strprintf("Set publish raw block outbound message high water mark (default: %d)", CZMQAbstractNotifier::DEFAULT_ZMQ_SNDHWM), ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubrawtxhwm=<n>", strprintf("Set publish raw transaction outbound message high water mark (default: %d)", CZMQAbstractNotifier::DEFAULT_ZMQ_SNDHWM), ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
    argsman.AddArg("-zmqpubsequencehwm=<n>", strprintf("Set publish hash sequence message high water mark (default: %d)", CZMQAbstractNotifier::DEFAULT_ZMQ_SNDHWM), ArgsManager::ALLOW_ANY, OptionsCategory::ZMQ);
#else
    hidden_args.emplace_back("-zmqpubhashblock=<address>");
    hidden_args.emplace_back("-zmqpubhashtx=<address>");
    hidden_args.emplace_back("-zmqpubrawblock=<address>");
    hidden_args.emplace_back("-zmqpubrawtx=<address>");
    hidden_args.emplace_back("-zmqpubsequence=<n>");
    hidden_args.emplace_back("-zmqpubhashblockhwm=<n>");
    hidden_args.emplace_back("-zmqpubhashtxhwm=<n>");
    hidden_args.emplace_back("-zmqpubrawblockhwm=<n>");
    hidden_args.emplace_back("-zmqpubrawtxhwm=<n>");
    hidden_args.emplace_back("-zmqpubsequencehwm=<n>");
#endif

    argsman.AddArg("-checkblocks=<n>", strprintf("How many blocks to check at startup (default: %u, 0 = all)", DEFAULT_CHECKBLOCKS), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-checklevel=<n>", strprintf("How thorough the block verification of -checkblocks is: %s (0-4, default: %u)", Join(CHECKLEVEL_DOC, ", "), DEFAULT_CHECKLEVEL), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-checkblockindex", strprintf("Do a consistency check for the block tree, chainstate, and other validation data structures occasionally. (default: %u, regtest: %u)", defaultChainParams->DefaultConsistencyChecks(), regtestChainParams->DefaultConsistencyChecks()), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-checkaddrman=<n>", strprintf("Run addrman consistency checks every <n> operations. Use 0 to disable. (default: %u)", DEFAULT_ADDRMAN_CONSISTENCY_CHECKS), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-checkmempool=<n>", strprintf("Run mempool consistency checks every <n> transactions. Use 0 to disable. (default: %u, regtest: %u)", defaultChainParams->DefaultConsistencyChecks(), regtestChainParams->DefaultConsistencyChecks()), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-checkpoints", strprintf("Enable rejection of any forks from the known historical chain until block %s (default: %u)", defaultChainParams->Checkpoints().GetHeight(), DEFAULT_CHECKPOINTS_ENABLED), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-deprecatedrpc=<method>", "Allows deprecated RPC method(s) to be used", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-stopafterblockimport", strprintf("Stop running after importing blocks from disk (default: %u)", DEFAULT_STOPAFTERBLOCKIMPORT), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-stopatheight", strprintf("Stop running after reaching the given height in the main chain (default: %u)", DEFAULT_STOPATHEIGHT), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-limitancestorcount=<n>", strprintf("Do not accept transactions if number of in-mempool ancestors is <n> or more (default: %u)", DEFAULT_ANCESTOR_LIMIT), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-limitancestorsize=<n>", strprintf("Do not accept transactions whose size with all in-mempool ancestors exceeds <n> kilobytes (default: %u)", DEFAULT_ANCESTOR_SIZE_LIMIT), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-limitdescendantcount=<n>", strprintf("Do not accept transactions if any ancestor would have <n> or more in-mempool descendants (default: %u)", DEFAULT_DESCENDANT_LIMIT), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-limitdescendantsize=<n>", strprintf("Do not accept transactions if any ancestor would have more than <n> kilobytes of in-mempool descendants (default: %u).", DEFAULT_DESCENDANT_SIZE_LIMIT), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-addrmantest", "Allows to test address relay on localhost", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-capturemessages", "Capture all P2P messages to disk", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-mocktime=<n>", "Replace actual time with " + UNIX_EPOCH_TIME + " (default: 0)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-maxsigcachesize=<n>", strprintf("Limit sum of signature cache and script execution cache sizes to <n> MiB (default: %u)", DEFAULT_MAX_SIG_CACHE_SIZE), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-maxtipage=<n>", strprintf("Maximum tip age in seconds to consider node in initial block download (default: %u)", DEFAULT_MAX_TIP_AGE), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-printpriority", strprintf("Log transaction fee rate in " + CURRENCY_UNIT + "/kvB when mining blocks (default: %u)", DEFAULT_PRINTPRIORITY), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-uacomment=<cmt>", "Append comment to the user agent string", ArgsManager::ALLOW_ANY, OptionsCategory::DEBUG_TEST);

    SetupChainParamsBaseOptions(argsman);

    argsman.AddArg("-acceptnonstdtxn", strprintf("Relay and mine \"non-standard\" transactions (%sdefault: %u)", "testnet/regtest only; ", !testnetChainParams->RequireStandard()), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-incrementalrelayfee=<amt>", strprintf("Fee rate (in %s/kvB) used to define cost of relay, used for mempool limiting and BIP 125 replacement. (default: %s)", CURRENCY_UNIT, FormatMoney(DEFAULT_INCREMENTAL_RELAY_FEE)), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-dustrelayfee=<amt>", strprintf("Fee rate (in %s/kvB) used to define dust, the value of an output such that it will cost more than its value in fees at this fee rate to spend it. (default: %s)", CURRENCY_UNIT, FormatMoney(DUST_RELAY_TX_FEE)), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-bytespersigop", strprintf("Equivalent bytes per sigop in transactions for relay and mining (default: %u)", DEFAULT_BYTES_PER_SIGOP), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-datacarrier", strprintf("Relay and mine data carrier transactions (default: %u)", DEFAULT_ACCEPT_DATACARRIER), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-datacarriersize", strprintf("Maximum size of data in data carrier transactions we relay and mine (default: %u)", MAX_OP_RETURN_RELAY), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-minrelaytxfee=<amt>", strprintf("Fees (in %s/kvB) smaller than this are considered zero fee for relaying, mining and transaction creation (default: %s)",
        CURRENCY_UNIT, FormatMoney(DEFAULT_MIN_RELAY_TX_FEE)), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-whitelistforcerelay", strprintf("Add 'forcerelay' permission to whitelisted inbound peers with default permissions. This will relay transactions even if the transactions were already in the mempool. (default: %d)", DEFAULT_WHITELISTFORCERELAY), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-whitelistrelay", strprintf("Add 'relay' permission to whitelisted inbound peers with default permissions. This will accept relayed transactions even when not relaying transactions (default: %d)", DEFAULT_WHITELISTRELAY), ArgsManager::ALLOW_ANY, OptionsCategory::NODE_RELAY);
    argsman.AddArg("-anyonecanspendaremine", strprintf("Treat OP_TRUE outputs as funds for the wallet. Default true for custom chains."), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);


    argsman.AddArg("-blockmaxweight=<n>", strprintf("Set maximum BIP141 block weight (default: %d)", DEFAULT_BLOCK_MAX_WEIGHT), ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-blockmintxfee=<amt>", strprintf("Set lowest fee rate (in %s/kvB) for transactions to be included in block creation. (default: %s)", CURRENCY_UNIT, FormatMoney(DEFAULT_BLOCK_MIN_TX_FEE)), ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-dripstakerfees", "SEQUENTIA: add to each block this node produces the releases the staker fee-drip script allows, collecting them as fees, where they are worth -blockmintxfee (default: 1 on Sequentia chains, 0 otherwise)", ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-feedripdenom=<n>", strprintf("Select the staker fee-drip script by its release denominator and sweep ceiling in atoms (%u to %u, default: %u)", node::MIN_FEE_DRIP_DENOM, node::MAX_FEE_DRIP_DENOM, node::DEFAULT_FEE_DRIP_DENOM), ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-dripunpricedstakerfees", strprintf("SEQUENTIA: with -dripstakerfees, also collect the releases in assets this node has no exchange rate for. Anyone can issue such an asset, and these pay nothing this node values for the block space they take (default: %u)", node::DEFAULT_DRIP_UNPRICED_STAKER_FEES), ArgsManager::ALLOW_ANY, OptionsCategory::BLOCK_CREATION);
    argsman.AddArg("-blockversion=<n>", "Override block version to test forking scenarios", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::BLOCK_CREATION);

    argsman.AddArg("-rest", strprintf("Accept public REST requests (default: %u)", DEFAULT_REST_ENABLE), ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
    argsman.AddArg("-rpcallowip=<ip>", "Allow JSON-RPC connections from specified source. Valid for <ip> are a single IP (e.g. 1.2.3.4), a network/netmask (e.g. 1.2.3.4/255.255.255.0) or a network/CIDR (e.g. 1.2.3.4/24). This option can be specified multiple times", ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
    argsman.AddArg("-rpcauth=<userpw>", "Username and HMAC-SHA-256 hashed password for JSON-RPC connections. The field <userpw> comes in the format: <USERNAME>:<SALT>$<HASH>. A canonical python script is included in share/rpcauth. The client then connects normally using the rpcuser=<USERNAME>/rpcpassword=<PASSWORD> pair of arguments. This option can be specified multiple times", ArgsManager::ALLOW_ANY | ArgsManager::SENSITIVE, OptionsCategory::RPC);
    argsman.AddArg("-rpcbind=<addr>[:port]", "Bind to given address to listen for JSON-RPC connections. Do not expose the RPC server to untrusted networks such as the public internet! This option is ignored unless -rpcallowip is also passed. Port is optional and overrides -rpcport. Use [host]:port notation for IPv6. This option can be specified multiple times (default: 127.0.0.1 and ::1 i.e., localhost)", ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY | ArgsManager::SENSITIVE, OptionsCategory::RPC);
    argsman.AddArg("-rpccookiefile=<loc>", "Location of the auth cookie. Relative paths will be prefixed by a net-specific datadir location. (default: data dir)", ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
    argsman.AddArg("-rpcpassword=<pw>", "Password for JSON-RPC connections", ArgsManager::ALLOW_ANY | ArgsManager::SENSITIVE, OptionsCategory::RPC);
    argsman.AddArg("-rpcport=<port>", strprintf("Listen for JSON-RPC connections on <port> (default: %u, testnet: %u, signet: %u, regtest: %u)", defaultBaseParams->RPCPort(), testnetBaseParams->RPCPort(), signetBaseParams->RPCPort(), regtestBaseParams->RPCPort()), ArgsManager::ALLOW_ANY | ArgsManager::NETWORK_ONLY, OptionsCategory::RPC);
    argsman.AddArg("-rpcserialversion", strprintf("Sets the serialization of raw transaction or block hex returned in non-verbose mode, non-segwit(0) or segwit(1) (default: %d)", DEFAULT_RPC_SERIALIZE_VERSION), ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
    argsman.AddArg("-rpcservertimeout=<n>", strprintf("Timeout during HTTP requests (default: %d)", DEFAULT_HTTP_SERVER_TIMEOUT), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::RPC);
    argsman.AddArg("-rpcthreads=<n>", strprintf("Set the number of threads to service RPC calls (default: %d)", DEFAULT_HTTP_THREADS), ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
    argsman.AddArg("-rpcuser=<user>", "Username for JSON-RPC connections", ArgsManager::ALLOW_ANY | ArgsManager::SENSITIVE, OptionsCategory::RPC);
    argsman.AddArg("-rpcwhitelist=<whitelist>", "Set a whitelist to filter incoming RPC calls for a specific user. The field <whitelist> comes in the format: <USERNAME>:<rpc 1>,<rpc 2>,...,<rpc n>. If multiple whitelists are set for a given user, they are set-intersected. See -rpcwhitelistdefault documentation for information on default whitelist behavior.", ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
    argsman.AddArg("-rpcwhitelistdefault", "Sets default behavior for rpc whitelisting. Unless rpcwhitelistdefault is set to 0, if any -rpcwhitelist is set, the rpc server acts as if all rpc users are subject to empty-unless-otherwise-specified whitelists. If rpcwhitelistdefault is set to 1 and no -rpcwhitelist is set, rpc server acts as if all rpc users are subject to empty whitelists.", ArgsManager::ALLOW_ANY, OptionsCategory::RPC);
    argsman.AddArg("-rpcworkqueue=<n>", strprintf("Set the depth of the work queue to service RPC calls (default: %d)", DEFAULT_HTTP_WORKQUEUE), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::RPC);
    argsman.AddArg("-server", "Accept command line and JSON-RPC commands", ArgsManager::ALLOW_ANY, OptionsCategory::RPC);

    // chain params
    argsman.AddArg("-allowplaceholdergenesis", "SEQUENTIA: allow starting -chain=sequentia on the published PLACEHOLDER genesis (its founder key is public; controls all SEQ). For dry runs only; a real launch must regenerate the genesis with a secret key. (default: 0)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-pubkeyprefix", strprintf("The byte prefix, in decimal, of the chain's base58 pubkey address. (default: %d)", defaultChainParams->Base58Prefix(CChainParams::PUBKEY_ADDRESS)[0]), ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-scriptprefix", strprintf("The byte prefix, in decimal, of the chain's base58 script address. (default: %d)", defaultChainParams->Base58Prefix(CChainParams::SCRIPT_ADDRESS)[0]), ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-secretprefix", strprintf("The byte prefix, in decimal, of the chain's base58 secret key encoding. (default: %d)", defaultChainParams->Base58Prefix(CChainParams::SECRET_KEY)[0]), ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-extpubkeyprefix", strprintf("The 4-byte prefix, in hex, of the chain's base58 extended public key encoding. (default: %s)", HexStr(defaultChainParams->Base58Prefix(CChainParams::EXT_PUBLIC_KEY))), ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-extprvkeyprefix", strprintf("The 4-byte prefix, in hex, of the chain's base58 extended private key encoding. (default: %s)", HexStr(defaultChainParams->Base58Prefix(CChainParams::EXT_SECRET_KEY))), ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-bech32_hrp", strprintf("The human-readable part of the chain's bech32 encoding. (default: %s)", defaultChainParams->Bech32HRP()), ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-blech32_hrp", strprintf("The human-readable part of the chain's blech32 encoding. Used in confidential addresses.(default: %s)", defaultChainParams->Blech32HRP()), ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-assetdir", "Entries of pet names of assets, in this format:asset=<hex>:<label>. There can be any number of entries.", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-assetregistryurl=<url>", "Sequentia Asset Registry index URL (http only). When set, the node periodically fetches asset labels and merges the registry-verified ones into the asset directory (used by RPC output and the GUI). These labels are ADVISORY only: the index is fetched over plain HTTP with no TLS and no signature, so they are not cryptographically authenticated to the node and must not be trusted for value decisions. Operator -assetdir entries always take precedence.", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-assetregistrypoll=<n>", "Seconds between Asset Registry refreshes (0 disables periodic refresh; only the initial fetch runs). (default: 300)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-assetregistrytimeout=<n>", "Timeout in seconds for an Asset Registry fetch. (default: 15)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-feepriceserver=<url>", "Connect to the price server whose published fee list is at this address (http only: a price server's /feewhitelist, or the file it writes with --publish-file), its operator's own or another operator's, making the fee whitelist dynamic: the node reads that list at startup and every -feepriceserverpoll seconds. A price server never writes to a node. A hand write (setfeeexchangerates) makes the whitelist static and ends the connection; setfeepriceserver connects again. At every start the command line decides first, then the choice recorded in settings.json by setfeepriceserver or a hand write (unless the configuration file's setting changed since), then the configuration file, then the network's default, which yields to a list written by hand. -nofeepriceserver keeps the whitelist static. Only a price server's list is taken, never a price feed API's answer. (default: the network's price server on the testnet, none on other chains)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-feepriceserverpoll=<n>", "Seconds between requests to the connected price server. (default: 60)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-feepriceservertimeout=<n>", "Timeout in seconds for a whole request to the connected price server, name resolution included; the one made at startup holds startup at most 5. (default: 15)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-referencepricesurl=<url>", "Sequentia reference-price feed URL (http only). When set, the node periodically fetches per-asset USD prices used by the GUI to value displayed amounts in a user-chosen reference currency (display only; never affects consensus or fees).", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-referencepricespoll=<n>", "Seconds between reference-price refreshes (0 disables periodic refresh; only the initial fetch runs). (default: 120)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-referencepricestimeout=<n>", "Timeout in seconds for a reference-price fetch. (default: 15)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-defaultpeggedassetname", "Default name of the pegged asset. (default: SEQ on the Sequentia network, tSEQ on its testnet, bitcoin on the chains inherited from Elements)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-blindedaddresses", "Give blind addresses by default via getnewaddress and getrawchangeaddress. (default: chain-dependent: 1 on Liquid/Elements chains, 0 on Sequentia chains where confidential transactions are opt-in; always 0 outside elements mode)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-blindedprefix", "The byte prefix, in decimal, of blinded addresses. (default: 4)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);

#if HAVE_DECL_FORK
    argsman.AddArg("-daemon", strprintf("Run in the background as a daemon and accept commands (default: %d)", DEFAULT_DAEMON), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
    argsman.AddArg("-daemonwait", strprintf("Wait for initialization to be finished before exiting. This implies -daemon (default: %d)", DEFAULT_DAEMONWAIT), ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
#else
    hidden_args.emplace_back("-daemon");
    hidden_args.emplace_back("-daemonwait");
#endif

    //
    // Elements-specific arguments.
    //

    std::vector<std::string> elements_hidden_args = {"-con_fpowallowmindifficultyblocks", "-con_fpownoretargeting", "-con_nsubsidyhalvinginterval", "-con_bip16exception", "-con_bip34height", "-con_bip65height", "-con_bip66height", "-con_npowtargettimespan", "-con_npowtargetspacing", "-con_nrulechangeactivationthreshold", "-con_nminerconfirmationwindow", "-con_powlimit", "-con_bip34hash", "-con_nminimumchainwork", "-con_defaultassumevalid", "-npruneafterheight", "-fdefaultconsistencychecks", "-fmineblocksondemand", "-fallback_fee_enabled", "-pchmessagestart", "-con_splitpayoutheight", "-con_coinbase_maturity", "-con_coinbase_maturity_height", "-con_utxo_recovery_height", "-con_utxo_recovery_retire", "-con_utxo_recovery_create", "-con_pos_round_certs_height", "-con_pos_finality_height", "-con_pos_conflict_height"};

    argsman.AddArg("-initialfreecoins", strprintf("The amount of OP_TRUE coins created in the genesis block. Primarily for testing. (default: %d)", 0), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-validatepegin", "Validate peg-in claims. An RPC connection will be attempted to the trusted mainchain daemon using the `mainchain*` settings below. All functionaries must run this enabled. (default: 1 if chain has federated peg)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-mainchainrpchost=<host>", "The address which the daemon will try to connect to the trusted mainchain daemon to validate peg-ins, if enabled. (default: 127.0.0.1)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-mainchainrpcport=<n>", strprintf("The port which the daemon will try to connect to the trusted mainchain daemon to validate peg-ins, if enabled. (default: %u)", defaultBaseParams->MainchainRPCPort()), ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-mainchainrpcuser=<user>", "The rpc username that the daemon will use to connect to the trusted mainchain daemon to validate peg-ins, if enabled. (default: cookie auth)", ArgsManager::ALLOW_ANY | ArgsManager::SENSITIVE, OptionsCategory::ELEMENTS);
    argsman.AddArg("-mainchainrpcpassword=<pwd>", "The rpc password which the daemon will use to connect to the trusted mainchain daemon to validate peg-ins, if enabled. (default: cookie auth)", ArgsManager::ALLOW_ANY | ArgsManager::SENSITIVE, OptionsCategory::ELEMENTS);
    argsman.AddArg("-mainchainrpccookiefile=<file>", "The bitcoind cookie auth path which the daemon will use to connect to the trusted mainchain daemon to validate peg-ins. (default: `<datadir>/regtest/.cookie`)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-mainchainrpctimeout=<n>", strprintf("Timeout in seconds during mainchain RPC requests, from 1 to %d. Anchor checks wait for it while holding the chain state lock. (default: %d)", MAX_MAINCHAIN_RPC_TIMEOUT, DEFAULT_MAINCHAIN_RPC_TIMEOUT), ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-seqoburl=<url>", "SEQUENTIA: the SeqDEX order-book relay this wallet reads the market from when converting staking rewards "
                   "(see setrewardautoconvert). A plain http:// URL, because the node links no TLS library; what crosses the wire is a signed public "
                   "order book, and nothing here is trusted with funds. Unset by default, and never contacted unless a wallet has conversion switched on.", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-seqobtimeout=<n>", "SEQUENTIA: timeout in seconds for SeqDEX relay requests (default: 30)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-peginconfirmationdepth=<n>", strprintf("Pegin claims must be this deep to be considered valid. (default: %d)", DEFAULT_PEGIN_CONFIRMATION_DEPTH), ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-parentpubkeyprefix", strprintf("The byte prefix, in decimal, of the parent chain's base58 pubkey address. (default: %d)", 111), ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-parentscriptprefix", strprintf("The byte prefix, in decimal, of the parent chain's base58 script address. (default: %d)", 196), ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-parent_bech32_hrp", strprintf("The human-readable part of the parent chain's bech32 encoding. (default: %s)", "bc"), ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-parent_blech32_hrp", strprintf("The human-readable part of the parent chain's blech32 encoding. (default: %s)", "bc"), ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-con_parent_pegged_asset=<hex>", "Asset ID (hex) for pegged asset for when parent chain has CA. (default: 0x00)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-feeasset=<hex>", strprintf("Asset ID (hex) for mempool/relay fees (default: %s)", defaultChainParams->GetConsensus().pegged_asset.GetHex()), ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-subsidyasset=<hex>", strprintf("Asset ID (hex) for the block subsidy (default: %s)", defaultChainParams->GetConsensus().pegged_asset.GetHex()), ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-initialreissuancetokens=<n>", "The amount of reissuance tokens created in the genesis block. (default: 0)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-ct_bits", strprintf("The default number of hiding bits in a rangeproof. Will be exceeded to cover amounts exceeding the maximum hiding value. (default: %d)", 52), ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-ct_exponent", strprintf("The hiding exponent. (default: %s)", 0), ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-con_any_asset_fees", "Enable transaction fees to be paid with any asset (default: on for chains running in elements mode, which are the chains that have more than one asset; off otherwise)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-initialexchangeratesjsonfile=<file>", strprintf("Specify path to read-only configuration file with asset valuations. Only used when con_any_asset_fees is enabled. Relative paths will be prefixed by datadir location. (default: %s)", "exchangerates.json"), ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-con_bitcoin_anchor", "Require every block header to anchor to a Bitcoin (parent chain) block at a monotonically non-decreasing height. Requires a mainchain daemon connection (see -mainchainrpc* options) for full validation and block production. (default: false)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-validateanchor", "SEQUENTIA: watch the mainchain daemon and enforce every Bitcoin-dependent rule. This is a MASTER SWITCH, not a single check: setting it to 0 turns off FOUR things at once - (1) anchor validation of incoming blocks (rule R3), (2) the reorg-following watcher, so this node can no longer notice that Bitcoin orphaned an anchor and will NOT roll its own chain back, (3) the escaping-stall parent-chain time gap, and (4) the PoS finality reconciliation monitor. A node with 0 delegates all of this to its peers and cannot detect on its own that it is building on, or serving, an orphaned-anchor chain - so it keeps relaying that chain to everyone who syncs from it. Set 0 only for a follower with no Bitcoin node available, or to validate an already-anchored chain offline; never on a node that produces blocks or that others sync from. Note that block production is NOT disabled by 0: a producer with a reachable Bitcoin node keeps choosing anchors normally while silently ignoring every reorg. Only used when con_bitcoin_anchor is enabled. (default: true)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-anchorminconf=<n>", strprintf("Number of mainchain confirmations a Bitcoin block needs before new blocks anchor to it. 1 anchors to the mainchain tip. Only used when con_bitcoin_anchor is enabled. (default: %d)", DEFAULT_ANCHOR_MIN_CONF), ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-anchorstaleparentcheck", "SEQUENTIA: refuse to produce a block on a parent whose anchor the parent chain daemon shows replaced, and wake the anchor watcher (default: true). Off only to let tests build the state a producer without the check leaves.", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-anchoravoidcontested", strprintf("SEQUENTIA: when producing a block, do not advance its Bitcoin anchor onto a parent-chain height a competing branch is currently contesting; anchor to the last uncontested (commonly-agreed) block instead, so the new block needs no reorg when the parent fork resolves. Producer-side policy only; never affects which blocks are accepted, and only backs the anchor off while a parent fork is actually live. Only used when con_bitcoin_anchor is enabled. (default: %s)", DEFAULT_ANCHOR_AVOID_CONTESTED ? "true" : "false"), ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-anchorcontestwindow=<n>", strprintf("SEQUENTIA: with -anchoravoidcontested, treat a competing parent-chain branch as a live contest only when its tip is within <n> blocks of the active tip (branches further behind are losing the race and ignored, so old resolved forks never lower the anchor). Only used when con_bitcoin_anchor is enabled. (default: %d)", DEFAULT_ANCHOR_CONTEST_WINDOW), ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-poscheckpointdepth=<n>", strprintf("SEQUENTIA: parent-chain confirmations a SEQCKPT checkpoint commitment needs before the checkpointed block (if on this node's active chain) is treated as finalized, rejecting forks below it. 0 disables checkpoint processing. Only used with con_pos + con_bitcoin_anchor. (default: %d)", DEFAULT_POS_CHECKPOINT_DEPTH), ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-poscheckpointscan=<n>", strprintf("SEQUENTIA: how many parent-chain blocks to scan backwards for checkpoints on the first pass. (default: %d)", DEFAULT_POS_CHECKPOINT_SCAN), ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-poscheckpoint=<height:blockhash>", "SEQUENTIA: an operator-configured static checkpoint pinning the block at <height> to <blockhash> (a long-range-attack backstop for fresh sync: a block presented at this height must carry this hash, else it and any branch on it are rejected). May be specified multiple times. Applies on Sequentia mainnet, testnet and custom PoS chains.", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posproducer", "SEQUENTIA: run the autonomous Proof-of-Stake block producer, electing this node's staking keys each round and producing blocks with no external coordinator. Requires at least one -posproducerkey. Only used when con_pos is set. (default: 0)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posgossipnobodycheck", "Take a full PoS proposal without first checking its body against its header (tests the round's own handling of an altered body)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-posgossipstaleonce", "Judge the first PoS proposal this node is about to sign as though its parent had just stopped being the tip (tests the round's handling of a stale proposal)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-posproducerkey=<wif>", "SEQUENTIA: a staking private key (WIF) the autonomous producer (-posproducer) signs blocks with. May be specified multiple times (a leader plus, for a single-host committee, its committee keys). Keep this value secret.", ArgsManager::ALLOW_ANY | ArgsManager::SENSITIVE, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posbyzantineequivocate", "SEQUENTIA TEST ONLY: make the autonomous producer act as a Byzantine leader — when elected it equivocates (proposes two different blocks to disjoint halves of the committee) and contributes no signature shares. Used to test that the committee's round-robin routes around a faulty leader. Never set this on a real node.", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posbyzantinefakeanchor=<n>", "SEQUENTIA TEST ONLY: make the autonomous producer, when elected, propose a block whose anchor claims n parent-chain blocks above the real one, at a hash the parent chain does not have, to test that such a claim gains no rank. Never set this on a real node.", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posbyzantinebackdate=<n>", "SEQUENTIA TEST ONLY: make the autonomous producer, when elected, stamp its proposal n seconds before its parent's stamp, earlier than consensus allows, to test that such a stamp cannot move the round schedule. Never set this on a real node.", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posroundtestlateprevotems=<n>", "SEQUENTIA TEST ONLY: from the round-certificate height, send this producer's own prevotes n ms after recording them, to test a key that shows its prevotes late. Never set this on a real node.", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posroundtestsplitnomination", "SEQUENTIA TEST ONLY: from the round-certificate height, when this producer nominates, send two different nominations, one to each half of its peers, to test a split by a round proposer. Never set this on a real node.", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posroundtestfutureflood=<n>", "SEQUENTIA TEST ONLY: from the round-certificate height, sign and send, unrecorded, prevotes for the next n rounds every round, to test that later rounds' messages move no member. Never set this on a real node.", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posroundtestrelabel", "SEQUENTIA TEST ONLY: re-send, under this producer's own member, the votes (and, below the round height, the shares) of another member registered with the same BLS key, and send no votes of its own, to test that a vote counts its BLS key's holder once. Never set this on a real node.", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posbyzantinestampfloor=<n>", "SEQUENTIA TEST ONLY: make the autonomous producer, when elected, stamp its proposal n seconds from the earliest time consensus allows it (-1: one second below, 0: at it), to test the edge of the stamp floor. Never set this on a real node.", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posbyzantineinvalid", "SEQUENTIA TEST ONLY: make the autonomous producer propose a consensus-invalid block when elected, to test that lazy validation excludes the leader and the committee routes to the next valid one. Never set this on a real node.", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posdebugsharedelayms", "SEQUENTIA TEST ONLY: hold every received proof-of-stake share this many milliseconds before handling it, so a test can stop the node while its message handler is inside the producer. Never set this on a real node.", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posdebugsigndelayms", "SEQUENTIA TEST ONLY: make the autonomous producer sign no earlier than this many milliseconds into each gossip round, as a slow signing check would, so a test can make a member sign late in its round. Never set this on a real node.", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posdebugroundskewms", "SEQUENTIA TEST ONLY: add this many milliseconds of clock skew to the autonomous producer's gossip round scheduler, to measure how much inter-node synchrony loss the round anchor tolerates before rounds desync. Never set this on a real node.", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posanchorrecoverywait=<n>", "SEQUENTIA: seconds the autonomous producer refuses to treat a height as vacant while a quorum-certified block at that height awaits anchor-reorg recovery (committee-equivocation prevention: it neither proposes nor countersigns a rival there). The hold ends early when the block is restored or its anchor is confirmed off the parent chain's best chain; 0 disables the guard. (default: 30)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posescapestallmtpgap=<n>", strprintf("SEQUENTIA: seconds of parent-chain (Bitcoin) median-time-past that must separate a sub-quorum (escaping-stall) block's anchor from its parent's anchor, in addition to the consensus anchor-height gap. Real-time stall evidence: during a parent-chain block-storm heights advance in seconds, so the height gap alone can be met with the chain fully alive (the 2026-07-17 finality partition). 0 disables. Skipped with -validateanchor=0. (default: %d)", (int)DEFAULT_POS_ESCAPE_STALL_MTP_GAP), ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-possettlewait=<n>", "Seconds a node follows a branch before it settles a conflict between final branches in its favor (default 600)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posfinalitywait=<n>", "Seconds of continuous finality eligibility before signing (default 15)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posrevotewait=<n>", "Seconds to settle a conflict before revoting (default 30)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posexclusionheights=<n>", "Height window for archived evidence and carry-over (default 100)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posautocheckpointdepth=<n>", strprintf("Bitcoin blocks a Sequentia block must have been final on this node before the node refuses every branch that leaves it out. Test chains only: the public networks fix it. 0 turns the rule off (default %d)", DEFAULT_POS_AUTO_CHECKPOINT_DEPTH), ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posfinalitydelayms=<n>", strprintf("SEQUENTIA: finality observation window in milliseconds. A quorum-certified block becomes immediately final only after it has been on the active chain this long without a competing quorum-certified block at the same height; if one appears (provable equivocation by committee members), every node converges on the same block via the deterministic fork-choice comparator. Local fork-choice timing, not a consensus rule. 0 = final on connection. (default: %d)", DEFAULT_POS_FINALITY_DELAY_MS), ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posfinalityholdms=<n>", strprintf("SEQUENTIA: longest this node keeps a height undecided after verifying a competing quorum certificate for it whose block it has not yet received and judged. Local fork-choice timing, not a consensus rule. (default: %d)", DEFAULT_POS_FINALITY_HOLD_MS), ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posreconcile", "SEQUENTIA: enable the finality reconciliation monitor. When this node's finalized branch has received no quorum-certified block for -posreconcilepatience seconds while a rival branch carries quorum certificates strictly above the local finalized height with anchors settled on the parent best chain, release the local finalized point and adopt the network's branch (heals a finality partition; the local blocks are not invalidated, they become inactive history). Requires -validateanchor. (default: true)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posreconcilepatience=<n>", strprintf("SEQUENTIA: seconds without a quorum-certified extension of the local chain before the local finalized branch counts as abandoned by the committee (the reconciliation monitor's patience; local steady-clock, not consensus). (default: %d)", (int)DEFAULT_POS_RECONCILE_PATIENCE), ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posreconcilemindepth=<n>", strprintf("SEQUENTIA: the rival branch's quorum-certified block must be at least this many heights above the local finalized height before reconciliation may release it. (default: %d)", DEFAULT_POS_RECONCILE_MIN_DEPTH), ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posreconcilestepsperpoll=<n>", "Test only, regtest and custom chains: the reconciliation walk takes at most n steps per watcher poll (0: no limit)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-posreconcilereleasedelayms=<n>", "Test only, regtest and custom chains: wait n ms between the reconciliation's Bitcoin checks and its release (the anchor watcher sleeps meanwhile)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-poswindowms=<n>", "SEQUENTIA: gossip proposal-collection window in milliseconds, overriding the per-member formula (500 + 25/member). Below the round-certificate height a LOCAL liveness timing: a node tuned differently from its peers only risks contributing its own shares late. From that height it is round 0's window, which places every later step edge, so it must be the same on every node: on test and sequentia it has no effect there (the chain's 500 + 25 x the committee cap applies); on a custom chain it is that chain's configuration, and every node of the chain must set the same value. 0 = formula. (default: 0)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-posroundms=<n>", "SEQUENTIA: gossip round length in milliseconds (how long one leader gets to be certified before the committee moves to the next), overriding the per-member formula (700 + 35/member). A LOCAL liveness timing, like -poswindowms. 0 = formula. (default: 0)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-anchorpollinterval=<n>", strprintf("Seconds between polls of the mainchain daemon for new blocks and reorganizations. Only used when con_bitcoin_anchor is enabled. (default: %d)", DEFAULT_ANCHOR_POLL_INTERVAL), ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-anchortipssettle=<n>", strprintf("Seconds after the anchor watcher read the mainchain daemon's branch tips at a tip move before it compares them once more; must be longer than any caching proxy between this node and the daemon keeps a reply (default: %d)", DEFAULT_ANCHOR_TIPS_SETTLE), ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-anchortipsmax=<n>", strprintf("The most branch tips of the mainchain daemon the anchor watcher reads in one tick; a daemon listing more is treated as one that gave no list, and every anchor is checked again at each of its moves (default: %d)", DEFAULT_ANCHOR_TIPS_MAX), ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-acceptdiscountct", "Accept discounted fees for Confidential Transactions (default: 1 in liquidtestnet and liquidv1, 0 otherwise)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-creatediscountct", "Create Confidential Transactions with discounted fees (default: 0). Setting this to 1 will also set 'acceptdiscountct' to 1.", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);

#if defined(USE_SYSCALL_SANDBOX)
    argsman.AddArg("-sandbox=<mode>", "Use the experimental syscall sandbox in the specified mode (-sandbox=log-and-abort or -sandbox=abort). Allow only expected syscalls to be used by bitcoind. Note that this is an experimental new feature that may cause bitcoind to exit or crash unexpectedly: use with caution. In the \"log-and-abort\" mode the invocation of an unexpected syscall results in a debug handler being invoked which will log the incident and terminate the program (without executing the unexpected syscall). In the \"abort\" mode the invocation of an unexpected syscall results in the entire process being killed immediately by the kernel without executing the unexpected syscall.", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
#endif // USE_SYSCALL_SANDBOX

    // Add the hidden options
    argsman.AddHiddenArgs(hidden_args);
    argsman.AddHiddenArgs(elements_hidden_args);
}

static bool fHaveGenesis = false;
static Mutex g_genesis_wait_mutex;
static std::condition_variable g_genesis_wait_cv;

static void BlockNotifyGenesisWait(const CBlockIndex* pBlockIndex)
{
    if (pBlockIndex != nullptr) {
        {
            LOCK(g_genesis_wait_mutex);
            fHaveGenesis = true;
        }
        g_genesis_wait_cv.notify_all();
    }
}

#if HAVE_SYSTEM
static void StartupNotify(const ArgsManager& args)
{
    std::string cmd = args.GetArg("-startupnotify", "");
    if (!cmd.empty()) {
        std::thread t(runCommand, cmd);
        t.detach(); // thread runs free
    }
}
#endif

static bool AppInitServers(NodeContext& node)
{
    const ArgsManager& args = *Assert(node.args);
    RPCServer::OnStarted(&OnRPCStarted);
    RPCServer::OnStopped(&OnRPCStopped);
    if (!InitHTTPServer())
        return false;
    StartRPC();
    node.rpc_interruption_point = RpcInterruptionPoint;
    if (!StartHTTPRPC(&node))
        return false;
    if (args.GetBoolArg("-rest", DEFAULT_REST_ENABLE)) StartREST(&node);
    StartHTTPServer();
    return true;
}

// Parameter interaction based on rules
void InitParameterInteraction(ArgsManager& args)
{
    // when specifying an explicit binding address, you want to listen on it
    // even when -connect or -proxy is specified
    if (args.IsArgSet("-bind")) {
        if (args.SoftSetBoolArg("-listen", true))
            LogPrintf("%s: parameter interaction: -bind set -> setting -listen=1\n", __func__);
    }
    if (args.IsArgSet("-whitebind")) {
        if (args.SoftSetBoolArg("-listen", true))
            LogPrintf("%s: parameter interaction: -whitebind set -> setting -listen=1\n", __func__);
    }

    if (args.IsArgSet("-connect")) {
        // when only connecting to trusted nodes, do not seed via DNS, or listen by default
        if (args.SoftSetBoolArg("-dnsseed", false))
            LogPrintf("%s: parameter interaction: -connect set -> setting -dnsseed=0\n", __func__);
        if (args.SoftSetBoolArg("-listen", false))
            LogPrintf("%s: parameter interaction: -connect set -> setting -listen=0\n", __func__);
    }

    if (args.IsArgSet("-proxy")) {
        // to protect privacy, do not listen by default if a default proxy server is specified
        if (args.SoftSetBoolArg("-listen", false))
            LogPrintf("%s: parameter interaction: -proxy set -> setting -listen=0\n", __func__);
        // to protect privacy, do not map ports when a proxy is set. The user may still specify -listen=1
        // to listen locally, so don't rely on this happening through -listen below.
        if (args.SoftSetBoolArg("-upnp", false))
            LogPrintf("%s: parameter interaction: -proxy set -> setting -upnp=0\n", __func__);
        if (args.SoftSetBoolArg("-natpmp", false)) {
            LogPrintf("%s: parameter interaction: -proxy set -> setting -natpmp=0\n", __func__);
        }
        // to protect privacy, do not discover addresses by default
        if (args.SoftSetBoolArg("-discover", false))
            LogPrintf("%s: parameter interaction: -proxy set -> setting -discover=0\n", __func__);
    }

    if (!args.GetBoolArg("-listen", DEFAULT_LISTEN)) {
        // do not map ports or try to retrieve public IP when not listening (pointless)
        if (args.SoftSetBoolArg("-upnp", false))
            LogPrintf("%s: parameter interaction: -listen=0 -> setting -upnp=0\n", __func__);
        if (args.SoftSetBoolArg("-natpmp", false)) {
            LogPrintf("%s: parameter interaction: -listen=0 -> setting -natpmp=0\n", __func__);
        }
        if (args.SoftSetBoolArg("-discover", false))
            LogPrintf("%s: parameter interaction: -listen=0 -> setting -discover=0\n", __func__);
        if (args.SoftSetBoolArg("-listenonion", false))
            LogPrintf("%s: parameter interaction: -listen=0 -> setting -listenonion=0\n", __func__);
        if (args.SoftSetBoolArg("-i2pacceptincoming", false)) {
            LogPrintf("%s: parameter interaction: -listen=0 -> setting -i2pacceptincoming=0\n", __func__);
        }
    }

    if (args.IsArgSet("-externalip")) {
        // if an explicit public IP is specified, do not try to find others
        if (args.SoftSetBoolArg("-discover", false))
            LogPrintf("%s: parameter interaction: -externalip set -> setting -discover=0\n", __func__);
    }

    // disable whitelistrelay in blocksonly mode
    if (args.GetBoolArg("-blocksonly", DEFAULT_BLOCKSONLY)) {
        if (args.SoftSetBoolArg("-whitelistrelay", false))
            LogPrintf("%s: parameter interaction: -blocksonly=1 -> setting -whitelistrelay=0\n", __func__);
    }

    // Forcing relay from whitelisted hosts implies we will accept relays from them in the first place.
    if (args.GetBoolArg("-whitelistforcerelay", DEFAULT_WHITELISTFORCERELAY)) {
        if (args.SoftSetBoolArg("-whitelistrelay", true))
            LogPrintf("%s: parameter interaction: -whitelistforcerelay=1 -> setting -whitelistrelay=1\n", __func__);
    }

    // SEQUENTIA: on the public test network (-chain=test) default the parent
    // (Bitcoin) anchor RPC connection to the shared testnet gateway so a fresh
    // GUI/node validates anchors with zero elements.conf. GetChainName() reads the
    // -chain arg directly (no dependency on SelectParams), and SoftSet only fills
    // UNSET args, so an explicit user value is never overridden; the network guard
    // leaves main/liquid*/signet/regtest untouched. con_bitcoin_anchor is already
    // forced on for this chain in CTestNetParams.
    if (args.GetChainName() == CBaseChainParams::TESTNET) {
        const auto& parent = Params().ParentChain();
        const bool use_testnet4_gateway = parent && parent->network == ParentChainNetwork::TESTNET4;
        if (use_testnet4_gateway) {
            if (args.SoftSetArg("-mainchainrpchost", "159.195.15.140"))
                LogPrintf("%s: chain=test -> setting -mainchainrpchost=159.195.15.140\n", __func__);
            if (args.SoftSetArg("-mainchainrpcport", "48400"))
                LogPrintf("%s: chain=test -> setting -mainchainrpcport=48400\n", __func__);
            if (args.SoftSetArg("-mainchainrpcuser", "x"))
                LogPrintf("%s: chain=test -> setting -mainchainrpcuser=x\n", __func__);
            if (args.SoftSetArg("-mainchainrpcpassword", "x"))
                LogPrintf("%s: chain=test -> setting -mainchainrpcpassword (value hidden)\n", __func__);
        }
        if (args.SoftSetBoolArg("-validateanchor", true))
            LogPrintf("%s: chain=test -> setting -validateanchor=1\n", __func__);
        if (args.SoftSetArg("-anchorminconf", "1"))
            LogPrintf("%s: chain=test -> setting -anchorminconf=1\n", __func__);
        if (args.SoftSetArg("-anchorpollinterval", "15"))
            LogPrintf("%s: chain=test -> setting -anchorpollinterval=15\n", __func__);
        // Peering with the shared seed nodes is handled in AppInitMain (they
        // are appended to connOptions.m_added_nodes alongside any user
        // -addnode entries), not via a SoftSet default here: a SoftSet default
        // vanishes as soon as the user configures a single -addnode of their
        // own, and it can only carry one value.
        // Fetch verified asset labels from the shared Sequentia Asset Registry, so
        // a fresh testnet node/GUI shows USDX/GOLD/etc. with no -assetdir config.
        // Use the domain, not the raw IP: the box 301-redirects raw-IP http to
        // https, and the minimal fetcher (assetregistry.cpp) follows neither
        // redirects nor TLS, so the raw-IP default silently stopped working.
        if (args.SoftSetArg("-assetregistryurl", "http://sequentiatestnet.com/registry/index.minimal.json"))
            LogPrintf("%s: chain=test -> setting -assetregistryurl=http://sequentiatestnet.com/registry/index.minimal.json\n", __func__);
        // Fetch per-asset USD prices from the shared feed, so the GUI can value
        // amounts in a user-chosen reference currency with no extra config.
        // Same plain-HTTP fetcher (referenceprices.cpp), same raw-IP redirect
        // breakage, same fix.
        if (args.SoftSetArg("-referencepricesurl", "http://sequentiatestnet.com/prices"))
            LogPrintf("%s: chain=test -> setting -referencepricesurl=http://sequentiatestnet.com/prices\n", __func__);
        // And the SeqDEX order-book relay, so a staker who switches reward
        // conversion on has somewhere to sell into without first being told to
        // go and configure a URL. Same plain-HTTP reason as the two above: the
        // node links no TLS and follows no redirects, so this route is served
        // over http deliberately while the rest of the site redirects to https.
        //
        // Nothing is contacted because of this line. The relay is read only
        // once a wallet actually has conversion switched on, which is off by
        // default; what the default removes is a dead end that looked like a
        // missing feature.
        if (args.SoftSetArg("-seqoburl", "http://sequentiatestnet.com/seqob"))
            LogPrintf("%s: chain=test -> setting -seqoburl=http://sequentiatestnet.com/seqob\n", __func__);
    }
}

/**
 * Initialize global loggers.
 *
 * Note that this is called very early in the process lifetime, so you should be
 * careful about what global state you rely on here.
 */
void InitLogging(const ArgsManager& args)
{
    init::SetLoggingOptions(args);
    init::LogPackageVersion();
}

namespace { // Variables internal to initialization process only

int nMaxConnections;
int nUserMaxConnections;
int nFD;
ServiceFlags nLocalServices = ServiceFlags(NODE_NETWORK | NODE_NETWORK_LIMITED | NODE_WITNESS);
int64_t peer_connect_timeout;
//! -feedripdenom, once validated.
uint64_t fee_drip_denom{node::DEFAULT_FEE_DRIP_DENOM};
std::set<BlockFilterType> g_enabled_filter_types;

} // namespace

[[noreturn]] static void new_handler_terminate()
{
    // Rather than throwing std::bad-alloc if allocation fails, terminate
    // immediately to (try to) avoid chain corruption.
    // Since LogPrintf may itself allocate memory, set the handler directly
    // to terminate first.
    std::set_new_handler(std::terminate);
    LogPrintf("Error: Out of memory. Terminating.\n");

    // The log was successful, terminate now.
    std::terminate();
};

bool AppInitBasicSetup(const ArgsManager& args)
{
    // ********************************************************* Step 1: setup
#ifdef _MSC_VER
    // Turn off Microsoft heap dump noise
    _CrtSetReportMode(_CRT_WARN, _CRTDBG_MODE_FILE);
    _CrtSetReportFile(_CRT_WARN, CreateFileA("NUL", GENERIC_WRITE, 0, nullptr, OPEN_EXISTING, 0, 0));
    // Disable confusing "helpful" text message on abort, Ctrl-C
    _set_abort_behavior(0, _WRITE_ABORT_MSG | _CALL_REPORTFAULT);
#endif
#ifdef WIN32
    // Enable heap terminate-on-corruption
    HeapSetInformation(nullptr, HeapEnableTerminationOnCorruption, nullptr, 0);
#endif
    if (!InitShutdownState()) {
        return InitError(Untranslated("Initializing wait-for-shutdown state failed."));
    }

    if (!SetupNetworking()) {
        return InitError(Untranslated("Initializing networking failed."));
    }

#ifndef WIN32
    if (!args.GetBoolArg("-sysperms", false)) {
        umask(077);
    }

    // Clean shutdown on SIGTERM
    registerSignalHandler(SIGTERM, HandleSIGTERM);
    registerSignalHandler(SIGINT, HandleSIGTERM);

    // Reopen debug.log on SIGHUP
    registerSignalHandler(SIGHUP, HandleSIGHUP);

    // Ignore SIGPIPE, otherwise it will bring the daemon down if the client closes unexpectedly
    signal(SIGPIPE, SIG_IGN);
#else
    SetConsoleCtrlHandler(consoleCtrlHandler, true);
#endif

    std::set_new_handler(new_handler_terminate);

    return true;
}

bool AppInitParameterInteraction(const ArgsManager& args)
{
    const CChainParams& chainparams = Params();
    // ********************************************************* Step 2: parameter interactions
    const auto drip_denom = ToIntegral<uint64_t>(args.GetArg("-feedripdenom", ToString(node::DEFAULT_FEE_DRIP_DENOM)));
    if (!drip_denom || !node::FeeDripDenomValid(*drip_denom)) {
        return InitError(strprintf(_("-feedripdenom must be an integer between %u and %u"), node::MIN_FEE_DRIP_DENOM, node::MAX_FEE_DRIP_DENOM));
    }
    fee_drip_denom = *drip_denom;

    // SelectParams() runs before InitSettings(), so re-verify test-only PoS
    // fault switches and -parentchain compatibility here once settings.json
    // has been loaded into `args`.
    {
        std::string fault_error;
        if (!CheckPosFaultSwitches(args, chainparams.NetworkIDString(), fault_error)) {
            return InitError(Untranslated(fault_error));
        }
        std::string parent_error;
        if (!CheckParentChainParameters(args, chainparams, parent_error)) {
            return InitError(Untranslated(parent_error));
        }
    }

    // SEQUENTIA: refuse to run real mainnet on the PLACEHOLDER genesis. The
    // -chain=sequentia genesis assigns the entire 400M SEQ supply to a founder
    // key whose private key is published (doc 13) for pre-launch testing. A real
    // launch must regenerate the genesis with a fresh, secret founder key — which
    // changes the genesis hash, automatically lifting this guard. Until then, a
    // node started on -chain=sequentia with the known placeholder genesis aborts,
    // unless the operator explicitly accepts the risk (e.g. for a dry run).
    if (args.GetChainName() == CBaseChainParams::SEQUENTIA &&
        chainparams.GetConsensus().hashGenesisBlock ==
            uint256S("0x35775fa374dd84b07bea09f89fc2fd930097957aa30f0e9358680aabdf19af5e") &&
        !args.GetBoolArg("-allowplaceholdergenesis", false)) {
        return InitError(Untranslated(
            "Refusing to start the Sequentia network (-chain=sequentia) on the "
            "PLACEHOLDER genesis block: its founder private key is published "
            "(doc/sequentia/13) and controls the entire SEQ supply. A real launch "
            "must regenerate the genesis with a secret founder key. Use -chain=test "
            "for the public playground, or -allowplaceholdergenesis for a dry run."));
    }

    // also see: InitParameterInteraction()

    // Error if network-specific options (-addnode, -connect, etc) are
    // specified in default section of config file, but not overridden
    // on the command line or in this network's section of the config file.
    std::string network = args.GetChainName();
    if (network == CBaseChainParams::SIGNET) {
        LogPrintf("Signet derived magic (message start): %s\n", HexStr(chainparams.MessageStart()));
    }
    bilingual_str errors;
    for (const auto& arg : args.GetUnsuitableSectionOnlyArgs()) {
        errors += strprintf(_("Config setting for %s only applied on %s network when in [%s] section.") + Untranslated("\n"), arg, network, network);
    }

    if (!errors.empty()) {
        return InitError(errors);
    }

    if (!fs::is_directory(gArgs.GetBlocksDirPath())) {
        return InitError(strprintf(_("Specified blocks directory \"%s\" does not exist."), args.GetArg("-blocksdir", "")));
    }

    // parse and validate enabled filter types
    std::string blockfilterindex_value = args.GetArg("-blockfilterindex", DEFAULT_BLOCKFILTERINDEX);
    if (blockfilterindex_value == "" || blockfilterindex_value == "1") {
        g_enabled_filter_types = AllBlockFilterTypes();
    } else if (blockfilterindex_value != "0") {
        const std::vector<std::string> names = args.GetArgs("-blockfilterindex");
        for (const auto& name : names) {
            BlockFilterType filter_type;
            if (!BlockFilterTypeByName(name, filter_type)) {
                return InitError(strprintf(_("Unknown -blockfilterindex value %s."), name));
            }
            g_enabled_filter_types.insert(filter_type);
        }
    }

    // Signal NODE_COMPACT_FILTERS if peerblockfilters and basic filters index are both enabled.
    if (args.GetBoolArg("-peerblockfilters", DEFAULT_PEERBLOCKFILTERS)) {
        if (g_enabled_filter_types.count(BlockFilterType::BASIC) != 1) {
            return InitError(_("Cannot set -peerblockfilters without -blockfilterindex."));
        }

        nLocalServices = ServiceFlags(nLocalServices | NODE_COMPACT_FILTERS);
    }

    // if using block pruning, then disallow txindex and coinstatsindex
    if (args.GetIntArg("-prune", 0)) {
        if (args.GetBoolArg("-txindex", DEFAULT_TXINDEX))
            return InitError(_("Prune mode is incompatible with -txindex."));
        if (args.GetBoolArg("-coinstatsindex", DEFAULT_COINSTATSINDEX))
            return InitError(_("Prune mode is incompatible with -coinstatsindex."));
    }

    // If -forcednsseed is set to true, ensure -dnsseed has not been set to false
    if (args.GetBoolArg("-forcednsseed", DEFAULT_FORCEDNSSEED) && !args.GetBoolArg("-dnsseed", DEFAULT_DNSSEED)){
        return InitError(_("Cannot set -forcednsseed to true when setting -dnsseed to false."));
    }

    // -bind and -whitebind can't be set when not listening
    size_t nUserBind = args.GetArgs("-bind").size() + args.GetArgs("-whitebind").size();
    if (nUserBind != 0 && !args.GetBoolArg("-listen", DEFAULT_LISTEN)) {
        return InitError(Untranslated("Cannot set -bind or -whitebind together with -listen=0"));
    }

    // if listen=0, then disallow listenonion=1
    if (!args.GetBoolArg("-listen", DEFAULT_LISTEN) && args.GetBoolArg("-listenonion", DEFAULT_LISTEN_ONION)) {
        return InitError(Untranslated("Cannot set -listen=0 together with -listenonion=1"));
    }

    // Make sure enough file descriptors are available
    int nBind = std::max(nUserBind, size_t(1));
    nUserMaxConnections = args.GetIntArg("-maxconnections", DEFAULT_MAX_PEER_CONNECTIONS);
    nMaxConnections = std::max(nUserMaxConnections, 0);

    nFD = RaiseFileDescriptorLimit(nMaxConnections + MIN_CORE_FILEDESCRIPTORS + MAX_ADDNODE_CONNECTIONS + nBind + NUM_FDS_MESSAGE_CAPTURE);

#ifdef USE_POLL
    int fd_max = nFD;
#else
    int fd_max = FD_SETSIZE;
#endif
    // Trim requested connection counts, to fit into system limitations
    // <int> in std::min<int>(...) to work around FreeBSD compilation issue described in #2695
    nMaxConnections = std::max(std::min<int>(nMaxConnections, fd_max - nBind - MIN_CORE_FILEDESCRIPTORS - MAX_ADDNODE_CONNECTIONS - NUM_FDS_MESSAGE_CAPTURE), 0);
    if (nFD < MIN_CORE_FILEDESCRIPTORS)
        return InitError(_("Not enough file descriptors available."));
    nMaxConnections = std::min(nFD - MIN_CORE_FILEDESCRIPTORS - MAX_ADDNODE_CONNECTIONS - NUM_FDS_MESSAGE_CAPTURE, nMaxConnections);

    if (nMaxConnections < nUserMaxConnections)
        InitWarning(strprintf(_("Reducing -maxconnections from %d to %d, because of system limitations."), nUserMaxConnections, nMaxConnections));
    // SEQUENTIA: the early set's unchecked bound covers a share for every
    // connection this node can have at once (doc/sequentia/bitcoin-payment-proof.md 6.4).
    BtcPayEarlySetSources((int64_t)nMaxConnections + MAX_ADDNODE_CONNECTIONS + MAX_FEELER_CONNECTIONS);

    // ********************************************************* Step 3: parameter-to-internal-flags
    init::SetLoggingCategories(args);

    fCheckBlockIndex = args.GetBoolArg("-checkblockindex", chainparams.DefaultConsistencyChecks());
    fCheckpointsEnabled = args.GetBoolArg("-checkpoints", DEFAULT_CHECKPOINTS_ENABLED);

    hashAssumeValid = uint256S(args.GetArg("-assumevalid", chainparams.GetConsensus().defaultAssumeValid.GetHex()));
    if (!hashAssumeValid.IsNull())
        LogPrintf("Assuming ancestors of block %s have valid signatures.\n", hashAssumeValid.GetHex());
    else
        LogPrintf("Validating signatures for all blocks.\n");

    if (args.IsArgSet("-minimumchainwork")) {
        const std::string minChainWorkStr = args.GetArg("-minimumchainwork", "");
        if (!IsHexNumber(minChainWorkStr)) {
            return InitError(strprintf(Untranslated("Invalid non-hex (%s) minimum chain work value specified"), minChainWorkStr));
        }
        nMinimumChainWork = UintToArith256(uint256S(minChainWorkStr));
    } else {
        nMinimumChainWork = UintToArith256(chainparams.GetConsensus().nMinimumChainWork);
    }
    LogPrintf("Setting nMinimumChainWork=%s\n", nMinimumChainWork.GetHex());
    if (nMinimumChainWork < UintToArith256(chainparams.GetConsensus().nMinimumChainWork)) {
        LogPrintf("Warning: nMinimumChainWork set below default value of %s\n", chainparams.GetConsensus().nMinimumChainWork.GetHex());
    }

    // mempool limits
    int64_t nMempoolSizeMax = args.GetIntArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE) * 1000000;
    int64_t nMempoolSizeMin = args.GetIntArg("-limitdescendantsize", DEFAULT_DESCENDANT_SIZE_LIMIT) * 1000 * 40;
    if (nMempoolSizeMax < 0 || nMempoolSizeMax < nMempoolSizeMin)
        return InitError(strprintf(_("-maxmempool must be at least %d MB"), std::ceil(nMempoolSizeMin / 1000000.0)));
    constexpr bool is_32bit{sizeof(void*) == 4};
    if (is_32bit && nMempoolSizeMax > MAX_32BIT_MEMPOOL_MB * 1000000) {
        return InitError(strprintf(_("-maxmempool is set to %i but can't be over %i MB on 32-bit systems"), std::ceil(nMempoolSizeMax / 1000000.0), MAX_32BIT_MEMPOOL_MB));
    }
    // incremental relay fee sets the minimum feerate increase necessary for BIP 125 replacement in the mempool
    // and the amount the mempool min fee increases above the feerate of txs evicted due to mempool limiting.
    if (args.IsArgSet("-incrementalrelayfee")) {
        if (std::optional<CAmount> inc_relay_fee = ParseMoney(args.GetArg("-incrementalrelayfee", ""))) {
            ::incrementalRelayFee = CFeeRate{inc_relay_fee.value()};
        } else {
            return InitError(AmountErrMsg("incrementalrelayfee", args.GetArg("-incrementalrelayfee", "")));
        }
    }

    // block pruning; get the amount of disk space (in MiB) to allot for block & undo files
    int64_t nPruneArg = args.GetIntArg("-prune", 0);
    if (nPruneArg < 0) {
        return InitError(_("Prune cannot be configured with a negative value."));
    }
    nPruneTarget = (uint64_t) nPruneArg * 1024 * 1024;
    if (nPruneArg == 1) {  // manual pruning: -prune=1
        LogPrintf("Block pruning enabled.  Use RPC call pruneblockchain(height) to manually prune block and undo files.\n");
        nPruneTarget = std::numeric_limits<uint64_t>::max();
        fPruneMode = true;
    } else if (nPruneTarget) {
        if (nPruneTarget < MIN_DISK_SPACE_FOR_BLOCK_FILES) {
            return InitError(strprintf(_("Prune configured below the minimum of %d MiB.  Please use a higher number."), MIN_DISK_SPACE_FOR_BLOCK_FILES / 1024 / 1024));
        }
        LogPrintf("Prune configured to target %u MiB on disk for block and undo files.\n", nPruneTarget / 1024 / 1024);
        fPruneMode = true;
    }

    uint32_t epoch_length = chainparams.GetConsensus().dynamic_epoch_length;
    if (epoch_length == std::numeric_limits<uint32_t>::max()) {
        // That's the default value, for non-dynafed chains and some tests. Pick a more sensible default here.
        epoch_length = 20160;
    }

    if (args.GetBoolArg("-trim_headers", false)) {
        LogPrintf("Configured for header-trimming mode. This will reduce memory usage substantially, but will increase IO usage when the headers need to be temporarily untrimmed.\n");
        node::fTrimHeaders = true;
        // This calculation is driven by GetValidFedpegScripts in pegins.cpp, which walks the chain
        //   back to current epoch start, and then an additional total_valid_epochs on top of that.
        //   We add one epoch here for the current partial epoch, and then another one for good luck.

        node::nMustKeepFullHeaders = chainparams.GetConsensus().total_valid_epochs * epoch_length;
        // This is the number of headers we can have in flight downloading at a time, beyond the
        //   set of blocks we've already validated. Capping this is necessary to keep memory usage
        //   bounded during IBD.
    }
    node::nHeaderDownloadBuffer = epoch_length * 2;

    nConnectTimeout = args.GetIntArg("-timeout", DEFAULT_CONNECT_TIMEOUT);
    if (nConnectTimeout <= 0) {
        nConnectTimeout = DEFAULT_CONNECT_TIMEOUT;
    }

    peer_connect_timeout = args.GetIntArg("-peertimeout", DEFAULT_PEER_CONNECT_TIMEOUT);
    if (peer_connect_timeout <= 0) {
        return InitError(Untranslated("peertimeout cannot be configured with a negative value."));
    }

    if (args.IsArgSet("-minrelaytxfee")) {
        if (std::optional<CAmount> min_relay_fee = ParseMoney(args.GetArg("-minrelaytxfee", ""))) {
            // High fee check is done afterward in CWallet::Create()
            ::minRelayTxFee = CFeeRate{min_relay_fee.value()};
        } else {
            return InitError(AmountErrMsg("minrelaytxfee", args.GetArg("-minrelaytxfee", "")));
        }
    } else if (incrementalRelayFee > ::minRelayTxFee) {
        // Allow only setting incrementalRelayFee to control both
        ::minRelayTxFee = incrementalRelayFee;
        LogPrintf("Increasing minrelaytxfee to %s to match incrementalrelayfee\n",::minRelayTxFee.ToString());
    }

    // Sanity check argument for min fee for including tx in block
    // TODO: Harmonize which arguments need sanity checking and where that happens
    if (args.IsArgSet("-blockmintxfee")) {
        if (!ParseMoney(args.GetArg("-blockmintxfee", ""))) {
            return InitError(AmountErrMsg("blockmintxfee", args.GetArg("-blockmintxfee", "")));
        }
    }

    // Feerate used to define dust.  Shouldn't be changed lightly as old
    // implementations may inadvertently create non-standard transactions
    if (args.IsArgSet("-dustrelayfee")) {
        if (std::optional<CAmount> parsed = ParseMoney(args.GetArg("-dustrelayfee", ""))) {
            dustRelayFee = CFeeRate{parsed.value()};
        } else {
            return InitError(AmountErrMsg("dustrelayfee", args.GetArg("-dustrelayfee", "")));
        }
    }

    fRequireStandard = !args.GetBoolArg("-acceptnonstdtxn", !chainparams.RequireStandard());
    if (!chainparams.IsTestChain() && !fRequireStandard) {
        return InitError(strprintf(Untranslated("acceptnonstdtxn is not currently supported for %s chain"), chainparams.NetworkIDString()));
    }
    nBytesPerSigOp = args.GetIntArg("-bytespersigop", nBytesPerSigOp);

    if (!g_wallet_init_interface.ParameterInteraction()) return false;

    fIsBareMultisigStd = args.GetBoolArg("-permitbaremultisig", DEFAULT_PERMIT_BAREMULTISIG);
    fAcceptDatacarrier = args.GetBoolArg("-datacarrier", DEFAULT_ACCEPT_DATACARRIER);
    nMaxDatacarrierBytes = args.GetIntArg("-datacarriersize", nMaxDatacarrierBytes);

    // Option to startup with mocktime set (used for regression testing):
    SetMockTime(args.GetIntArg("-mocktime", 0)); // SetMockTime(0) is a no-op

    if (args.GetBoolArg("-peerbloomfilters", DEFAULT_PEERBLOOMFILTERS))
        nLocalServices = ServiceFlags(nLocalServices | NODE_BLOOM);

    if (args.GetIntArg("-rpcserialversion", DEFAULT_RPC_SERIALIZE_VERSION) < 0)
        return InitError(Untranslated("rpcserialversion must be non-negative."));

    if (args.GetIntArg("-rpcserialversion", DEFAULT_RPC_SERIALIZE_VERSION) > 1)
        return InitError(Untranslated("Unknown rpcserialversion requested."));

    nMaxTipAge = args.GetIntArg("-maxtipage", DEFAULT_MAX_TIP_AGE);

    if (args.IsArgSet("-proxy") && args.GetArg("-proxy", "").empty()) {
        return InitError(_("No proxy server specified. Use -proxy=<ip> or -proxy=<ip:port>."));
    }

    try {
        // SEQUENTIA: the native asset of a Sequentia chain is SEQ, and naming it
        // "bitcoin" (the Elements default) makes every RPC, config file and window
        // that prints a label claim the chain's own coin is parent-chain bitcoin.
        // The chains inherited from Elements keep the inherited name.
        const std::string chain_name = gArgs.GetChainName();
        const std::string default_asset_name = gArgs.GetArg("-defaultpeggedassetname",
            chain_name == CBaseChainParams::SEQUENTIA ? "SEQ" :
            chain_name == CBaseChainParams::TESTNET   ? "tSEQ" : "bitcoin");
        InitGlobalAssetDir(gArgs.GetArgs("-assetdir"), default_asset_name);
    } catch (const std::exception& e) {
        return InitError(Untranslated(strprintf("Error in -assetdir: %s\n", e.what())));
    }

#if defined(USE_SYSCALL_SANDBOX)
    if (args.IsArgSet("-sandbox") && !args.IsArgNegated("-sandbox")) {
        const std::string sandbox_arg{args.GetArg("-sandbox", "")};
        bool log_syscall_violation_before_terminating{false};
        if (sandbox_arg == "log-and-abort") {
            log_syscall_violation_before_terminating = true;
        } else if (sandbox_arg == "abort") {
            // log_syscall_violation_before_terminating is false by default.
        } else {
            return InitError(Untranslated("Unknown syscall sandbox mode (-sandbox=<mode>). Available modes are \"log-and-abort\" and \"abort\"."));
        }
        // execve(...) is not allowed by the syscall sandbox.
        const std::vector<std::string> features_using_execve{
            "-alertnotify",
            "-blocknotify",
            "-signer",
            "-startupnotify",
            "-walletnotify",
        };
        for (const std::string& feature_using_execve : features_using_execve) {
            if (!args.GetArg(feature_using_execve, "").empty()) {
                return InitError(Untranslated(strprintf("The experimental syscall sandbox feature (-sandbox=<mode>) is incompatible with %s (which uses execve).", feature_using_execve)));
            }
        }
        if (!SetupSyscallSandbox(log_syscall_violation_before_terminating)) {
            return InitError(Untranslated("Installation of the syscall sandbox failed."));
        }
        LogPrintf("Experimental syscall sandbox enabled (-sandbox=%s): bitcoind will terminate if an unexpected (not allowlisted) syscall is invoked.\n", sandbox_arg);
    }
#endif // USE_SYSCALL_SANDBOX

    return true;
}

static bool LockDataDirectory(bool probeOnly)
{
    // Make sure only a single Bitcoin process is using the data directory.
    fs::path datadir = gArgs.GetDataDirNet();
    if (!DirIsWritable(datadir)) {
        return InitError(strprintf(_("Cannot write to data directory '%s'; check permissions."), fs::PathToString(datadir)));
    }
    if (!LockDirectory(datadir, ".lock", probeOnly)) {
        return InitError(strprintf(_("Cannot obtain a lock on data directory %s. %s is probably already running."), fs::PathToString(datadir), PACKAGE_NAME));
    }
    return true;
}

bool AppInitSanityChecks()
{
    // ********************************************************* Step 4: sanity checks

    init::SetGlobals();

    if (!init::SanityChecks()) {
        return InitError(strprintf(_("Initialization sanity check failed. %s is shutting down."), PACKAGE_NAME));
    }

    // Probe the data directory lock to give an early error message, if possible
    // We cannot hold the data directory lock here, as the forking for daemon() hasn't yet happened,
    // and a fork will cause weird behavior to it.
    return LockDataDirectory(true);
}

bool AppInitLockDataDirectory()
{
    // After daemonization get the data directory lock again and hold on to it until exit
    // This creates a slight window for a race condition to happen, however this condition is harmless: it
    // will at most make us exit without printing a message to console.
    if (!LockDataDirectory(false)) {
        // Detailed error printed inside LockDataDirectory
        return false;
    }
    return true;
}

/* This function checks that the RPC connection to the parent chain node
 * can be attained, and is returning back reasonable answers.
 */
bool MainchainRPCCheck()
{
    // Check for working and valid rpc
    // Retry until a non-RPC_IN_WARMUP result
    while (true) {
        try {
            // The first thing we have to check is the version of the node.
            UniValue params(UniValue::VARR);
            UniValue reply = CallMainChainRPC("getnetworkinfo", params);
            UniValue error = reply["error"];
            if (!error.isNull()) {
                // On the first call, it's possible to node is still in
                // warmup; in that case, just wait and retry.
                if (error["code"].get_int() == RPC_IN_WARMUP) {
                    UninterruptibleSleep(std::chrono::milliseconds{1000});
                    continue;
                }
                else {
                    LogPrintf("ERROR: Mainchain daemon RPC check returned 'error' response.\n");
                    return false;
                }
            }
            UniValue result = reply["result"];
            if (!result.isObject() || !result.get_obj()["version"].isNum() ||
                    result.get_obj()["version"].get_int() < MIN_MAINCHAIN_NODE_VERSION) {
                LogPrintf("ERROR: Parent chain daemon too old; need Bitcoin Core version 0.16.3 or newer.\n");
                return false;
            }

            // Then check the genesis block to correspond to parent chain.
            // SEQUENTIA: skipped when no parent genesis hash is configured
            // (e.g. anchoring-only chains without a federated peg).
            if (!Params().ParentGenesisBlockHash().IsNull()) {
                params.push_back(UniValue(0));
                reply = CallMainChainRPC("getblockhash", params);
                error = reply["error"];
                if (!error.isNull()) {
                    LogPrintf("ERROR: Mainchain daemon RPC check returned 'error' response.\n");
                    return false;
                }
                result = reply["result"];
                if (!result.isStr() || result.get_str() != Params().ParentGenesisBlockHash().GetHex()) {
                    LogPrintf("ERROR: Invalid parent genesis block hash response via RPC. Contacting wrong parent daemon?\n");
                    return false;
                }
            }
        } catch (const std::runtime_error& re) {
            LogPrintf("ERROR: Failure connecting to mainchain daemon RPC: %s\n", std::string(re.what()));
            return false;
        }

        // Success
        return true;
    }
}

bool AppInitInterfaces(NodeContext& node)
{
    node.chain = node.init->makeChain();
    return true;
}

bool AppInitMain(NodeContext& node, interfaces::BlockAndHeaderTipInfo* tip_info)
{
    const ArgsManager& args = *Assert(node.args);
    const CChainParams& chainparams = Params();
    {
        std::string fault_error;
        if (!CheckPosFaultSwitches(args, chainparams.NetworkIDString(), fault_error)) {
            return InitError(Untranslated(fault_error));
        }
    }

    CBlockIndex::SetNodeContext(&node);
    auto opt_max_upload = ParseByteUnits(args.GetArg("-maxuploadtarget", DEFAULT_MAX_UPLOAD_TARGET), ByteUnit::M);
    if (!opt_max_upload) {
        return InitError(strprintf(_("Unable to parse -maxuploadtarget: '%s'"), args.GetArg("-maxuploadtarget", "")));
    }

    // ********************************************************* Step 4a: application initialization
    if (!CreatePidFile(args)) {
        // Detailed error printed inside CreatePidFile().
        return false;
    }
    if (!init::StartLogging(args)) {
        // Detailed error printed inside StartLogging().
        return false;
    }

    LogPrintf("Using at most %i automatic connections (%i file descriptors available)\n", nMaxConnections, nFD);

    // Warn about relative -datadir path.
    if (args.IsArgSet("-datadir") && !args.GetPathArg("-datadir").is_absolute()) {
        LogPrintf("Warning: relative datadir option '%s' specified, which will be interpreted relative to the " /* Continued */
                  "current working directory '%s'. This is fragile, because if bitcoin is started in the future "
                  "from a different location, it will be unable to locate the current data files. There could "
                  "also be data loss if bitcoin is started while in a temporary directory.\n",
                  args.GetArg("-datadir", ""), fs::PathToString(fs::current_path()));
    }

    InitSignatureCache();
    InitScriptExecutionCache();
    InitRangeproofCache();
    InitSurjectionproofCache();


    int script_threads = args.GetIntArg("-par", DEFAULT_SCRIPTCHECK_THREADS);
    if (script_threads <= 0) {
        // -par=0 means autodetect (number of cores - 1 script threads)
        // -par=-n means "leave n cores free" (number of cores - n - 1 script threads)
        script_threads += GetNumCores();
    }

    // Subtract 1 because the main thread counts towards the par threads
    script_threads = std::max(script_threads - 1, 0);

    // Number of script-checking threads <= MAX_SCRIPTCHECK_THREADS
    script_threads = std::min(script_threads, MAX_SCRIPTCHECK_THREADS);

    LogPrintf("Script verification uses %d additional threads\n", script_threads);
    if (script_threads >= 1) {
        g_parallel_script_checks = true;
        StartScriptCheckWorkerThreads(script_threads);
    }

    assert(!node.scheduler);
    node.scheduler = std::make_unique<CScheduler>();
    assert(!node.reverification_scheduler);
    node.reverification_scheduler = std::make_unique<CScheduler>();

    // Start the lightweight task scheduler thread
    node.scheduler->m_service_thread = std::thread(util::TraceThread, "scheduler", [&] { node.scheduler->serviceQueue(); });
    // SEQUENTIA: and the feeds' own (node/context.h).
    assert(!node.feeds_scheduler);
    node.feeds_scheduler = std::make_unique<CScheduler>();
    node.feeds_scheduler->m_service_thread = std::thread(util::TraceThread, "feeds", [&] { node.feeds_scheduler->serviceQueue(); });

    // Gather some entropy once per minute.
    node.scheduler->scheduleEvery([]{
        RandAddPeriodic();
    }, std::chrono::minutes{1});

    GetMainSignals().RegisterBackgroundSignalScheduler(*node.scheduler);

    // SEQUENTIA: fetch verified asset labels from the Asset Registry (if
    // -assetregistryurl is set) and refresh them periodically.
    StartAssetRegistry(*node.feeds_scheduler);

    // SEQUENTIA: fetch per-asset USD prices for the GUI's reference-currency
    // valuation (if -referencepricesurl is set) and refresh them periodically.
    StartReferencePrices(*node.feeds_scheduler);

    // Create client interfaces for wallets that are supposed to be loaded
    // according to -wallet and -disablewallet options. This only constructs
    // the interfaces, it doesn't load wallet data. Wallets actually get loaded
    // when load() and start() interface methods are called below.
    g_wallet_init_interface.Construct(node);
    uiInterface.InitWallet();

    /* Register RPC commands regardless of -server setting so they will be
     * available in the GUI RPC console even if external calls are disabled.
     */
    RegisterAllCoreRPCCommands(tableRPC);
    for (const auto& client : node.chain_clients) {
        client->registerRpcs();
    }
#if ENABLE_ZMQ
    RegisterZMQRPCCommands(tableRPC);
#endif

    // ELEMENTS:
    policyAsset = CAsset(uint256S(gArgs.GetArg("-feeasset", chainparams.GetConsensus().pegged_asset.GetHex())));

    // SEQUENTIA: default to what SelectParams() settled for the selected chain --
    // the open fee market follows elements mode, so it is on wherever there is
    // more than one asset to pay a fee in. A hard-coded default here would
    // clobber that unless every operator also passed -con_any_asset_fees=1,
    // silently disabling the open fee market on the real network.
    g_con_any_asset_fees = gArgs.GetBoolArg("-con_any_asset_fees", g_con_any_asset_fees);
    if (g_con_any_asset_fees) {
        // If fees can be paid in any asset, node operators need to be able to specify asset exchange
        // rates using either the static config file and/or the exchange rates RPCs.
        ExchangeRateMap& exchangeRateMap = ExchangeRateMap::GetInstance();
        // SEQUENTIA: who writes the whitelist, and the list itself: the price
        // server's when the node is connected to one (asked for here, before
        // the wallet can send), the operator's file when not.
        std::string fee_list_error;
        if (!InitFeeList(fee_list_error)) return InitError(Untranslated(fee_list_error));
        // SEQUENTIA: the node keeps a SINGLE fee whitelist. It is static when
        // written by hand and dynamic when the node is connected to a price
        // server and reads its published list (feepriceserver.h). The node
        // keeps no layers and no staleness of its own.
        if (!exchangeRateMap.HasAcceptedAsset()) {
            // Said at startup rather than left to be discovered from a refused
            // send. Not an InitWarning: the GUI asks the same thing with a
            // button that leads to the answer, and one prompt is enough.
            const FeeListSource source = GetFeeListSource();
            const std::string notice = source.connected
                ? strprintf("This node is connected to the price server at %s, which has not sent a fee "
                            "whitelist yet (%s), so until it does the node accepts no asset for transaction "
                            "fees and will not send or relay transactions. It still validates the chain, and "
                            "its wallet can still receive.",
                            source.url, source.last_error.empty() ? "no answer yet" : source.last_error)
                : strprintf(
                "This node accepts no asset for transaction fees, so it will not send or relay "
                "transactions. It still validates the chain, and its wallet can still receive. "
                "To change that, write the fee whitelist by hand, in %s or with setfeeexchangerates, "
                "or connect the node to a price server (-feepriceserver or setfeepriceserver) to keep it current.",
                exchange_rates_config_file);
            LogPrintf("Warning: %s\n", notice);
            tfm::format(std::cerr, "Warning: %s\n", notice);
        }
    }

    /* Start the RPC server already.  It will be started in "warmup" mode
     * and not really process calls already (but it will signify connections
     * that the server is there and will be ready later).  Warmup mode will
     * be disabled when initialisation is finished.
     */
    if (args.GetBoolArg("-server", false)) {
        uiInterface.InitMessage_connect(SetRPCWarmupStatus);
        if (!AppInitServers(node))
            return InitError(_("Unable to start HTTP server. See debug log for details."));
    }

    // ********************************************************* Step 5: verify wallet database integrity
    for (const auto& client : node.chain_clients) {
        if (!client->verify()) {
            return false;
        }
    }

    // ********************************************************* Step 6: network initialization
    // Note that we absolutely cannot open any actual connections
    // until the very end ("start node") as the UTXO/block state
    // is not yet setup and may end up being set up twice if we
    // need to reindex later.

    fListen = args.GetBoolArg("-listen", DEFAULT_LISTEN);
    fDiscover = args.GetBoolArg("-discover", true);
    const bool ignores_incoming_txs{args.GetBoolArg("-blocksonly", DEFAULT_BLOCKSONLY)};

    {
        // Initialize addrman
        assert(!node.addrman);

        // Read asmap file if configured
        std::vector<bool> asmap;
        if (args.IsArgSet("-asmap")) {
            fs::path asmap_path = fs::PathFromString(args.GetArg("-asmap", ""));
            if (asmap_path.empty()) {
                asmap_path = fs::PathFromString(DEFAULT_ASMAP_FILENAME);
            }
            if (!asmap_path.is_absolute()) {
                asmap_path = gArgs.GetDataDirNet() / asmap_path;
            }
            if (!fs::exists(asmap_path)) {
                InitError(strprintf(_("Could not find asmap file %s"), fs::quoted(fs::PathToString(asmap_path))));
                return false;
            }
            asmap = DecodeAsmap(asmap_path);
            if (asmap.size() == 0) {
                InitError(strprintf(_("Could not parse asmap file %s"), fs::quoted(fs::PathToString(asmap_path))));
                return false;
            }
            const uint256 asmap_version = SerializeHash(asmap);
            LogPrintf("Using asmap version %s for IP bucketing\n", asmap_version.ToString());
        } else {
            LogPrintf("Using /16 prefix for IP bucketing\n");
        }

        uiInterface.InitMessage(_("Loading P2P addresses…").translated);
        if (const auto error{LoadAddrman(asmap, args, node.addrman)}) {
            return InitError(*error);
        }
    }

    assert(!node.banman);
    node.banman = std::make_unique<BanMan>(gArgs.GetDataDirNet() / "banlist", &uiInterface, args.GetIntArg("-bantime", DEFAULT_MISBEHAVING_BANTIME));
    assert(!node.connman);
    node.connman = std::make_unique<CConnman>(GetRand(std::numeric_limits<uint64_t>::max()), GetRand(std::numeric_limits<uint64_t>::max()), *node.addrman, args.GetBoolArg("-networkactive", true));

    assert(!node.fee_estimator);
    // Don't initialize fee estimation with old data if we don't relay transactions,
    // as they would never get updated.
    if (!ignores_incoming_txs) node.fee_estimator = std::make_unique<CBlockPolicyEstimator>();

    assert(!node.mempool);
    int check_ratio = std::min<int>(std::max<int>(args.GetIntArg("-checkmempool", chainparams.DefaultConsistencyChecks() ? 1 : 0), 0), 1000000);
    node.mempool = std::make_unique<CTxMemPool>(node.fee_estimator.get(), check_ratio);
    // SEQUENTIA: keep asking the connected price server, now there is a mempool
    // whose fees must be valued again when its list changes.
    if (g_con_any_asset_fees) StartFeePriceServer(*node.feeds_scheduler, node.mempool.get());

    assert(!node.chainman);
    node.chainman = std::make_unique<ChainstateManager>();
    ChainstateManager& chainman = *node.chainman;

    assert(!node.peerman);
    node.peerman = PeerManager::make(chainparams, *node.connman, *node.addrman, node.banman.get(),
                                     chainman, *node.mempool, ignores_incoming_txs);
    RegisterValidationInterface(node.peerman.get());
    // SEQUENTIA: what the bitcoin-payment re-attach thread puts back in the
    // mempool, and what the early set checks or moves into it, is announced to
    // every peer (doc/sequentia/bitcoin-payment-proof.md 6.3, 6.4).
    SetBtcPayRelay([peerman = node.peerman.get()](const std::vector<CTransactionRef>& txs) {
        for (const CTransactionRef& tx : txs) peerman->RelayTransaction(tx->GetHash(), tx->GetWitnessHash(), /*reannounce=*/true);
    });

    // sanitize comments per BIP-0014, format user agent and check total size
    std::vector<std::string> uacomments;
    for (const std::string& cmt : args.GetArgs("-uacomment")) {
        if (cmt != SanitizeString(cmt, SAFE_CHARS_UA_COMMENT))
            return InitError(strprintf(_("User Agent comment (%s) contains unsafe characters."), cmt));
        uacomments.push_back(cmt);
    }
    strSubVersion = FormatSubVersion(CLIENT_NAME, CLIENT_VERSION, uacomments);
    if (strSubVersion.size() > MAX_SUBVERSION_LENGTH) {
        return InitError(strprintf(_("Total length of network version string (%i) exceeds maximum length (%i). Reduce the number or size of uacomments."),
            strSubVersion.size(), MAX_SUBVERSION_LENGTH));
    }

    if (args.IsArgSet("-onlynet")) {
        std::set<enum Network> nets;
        for (const std::string& snet : args.GetArgs("-onlynet")) {
            enum Network net = ParseNetwork(snet);
            if (net == NET_UNROUTABLE)
                return InitError(strprintf(_("Unknown network specified in -onlynet: '%s'"), snet));
            nets.insert(net);
        }
        for (int n = 0; n < NET_MAX; n++) {
            enum Network net = (enum Network)n;
            if (!nets.count(net))
                SetReachable(net, false);
        }
    }

    if (!args.IsArgSet("-cjdnsreachable")) {
        SetReachable(NET_CJDNS, false);
    }
    // Now IsReachable(NET_CJDNS) is true if:
    // 1. -cjdnsreachable is given and
    // 2.1. -onlynet is not given or
    // 2.2. -onlynet=cjdns is given

    // Check for host lookup allowed before parsing any network related parameters
    fNameLookup = args.GetBoolArg("-dns", DEFAULT_NAME_LOOKUP);

    Proxy onion_proxy;

    bool proxyRandomize = args.GetBoolArg("-proxyrandomize", DEFAULT_PROXYRANDOMIZE);
    // -proxy sets a proxy for all outgoing network traffic
    // -noproxy (or -proxy=0) as well as the empty string can be used to not set a proxy, this is the default
    std::string proxyArg = args.GetArg("-proxy", "");
    if (proxyArg != "" && proxyArg != "0") {
        CService proxyAddr;
        if (!Lookup(proxyArg, proxyAddr, 9050, fNameLookup)) {
            return InitError(strprintf(_("Invalid -proxy address or hostname: '%s'"), proxyArg));
        }

        Proxy addrProxy = Proxy(proxyAddr, proxyRandomize);
        if (!addrProxy.IsValid())
            return InitError(strprintf(_("Invalid -proxy address or hostname: '%s'"), proxyArg));

        SetProxy(NET_IPV4, addrProxy);
        SetProxy(NET_IPV6, addrProxy);
        SetProxy(NET_CJDNS, addrProxy);
        SetNameProxy(addrProxy);
        onion_proxy = addrProxy;
    }

    // -onion can be used to set only a proxy for .onion, or override normal proxy for .onion addresses
    // -noonion (or -onion=0) disables connecting to .onion entirely
    // An empty string is used to not override the onion proxy (in which case it defaults to -proxy set above, or none)
    std::string onionArg = args.GetArg("-onion", "");
    if (onionArg != "") {
        if (onionArg == "0") { // Handle -noonion/-onion=0
            onion_proxy = Proxy{};
        } else {
            CService addr;
            if (!Lookup(onionArg, addr, 9050, fNameLookup) || !addr.IsValid()) {
                return InitError(strprintf(_("Invalid -onion address or hostname: '%s'"), onionArg));
            }
            onion_proxy = Proxy{addr, proxyRandomize};
        }
    }

    if (onion_proxy.IsValid()) {
        SetProxy(NET_ONION, onion_proxy);
    } else {
        if (args.IsArgSet("-onlynet") && IsReachable(NET_ONION)) {
            return InitError(
                _("Outbound connections restricted to Tor (-onlynet=onion) but the proxy for "
                  "reaching the Tor network is not provided (no -proxy= and no -onion= given) or "
                  "it is explicitly forbidden (-onion=0)"));
        }
        SetReachable(NET_ONION, false);
    }

    for (const std::string& strAddr : args.GetArgs("-externalip")) {
        CService addrLocal;
        if (Lookup(strAddr, addrLocal, GetListenPort(), fNameLookup) && addrLocal.IsValid())
            AddLocal(addrLocal, LOCAL_MANUAL);
        else
            return InitError(ResolveErrMsg("externalip", strAddr));
    }

#if ENABLE_ZMQ
    g_zmq_notification_interface = CZMQNotificationInterface::Create();

    if (g_zmq_notification_interface) {
        RegisterValidationInterface(g_zmq_notification_interface);
    }
#endif

    // SEQUENTIA: the settings that decide whether a block is accepted, resolved
    // before anything connects one. The chainstate is verified below (at
    // -checklevel=4 by connecting blocks again), and the loadblk thread then
    // connects every stored block a -reindex, -reindex-chainstate or
    // -loadblock brings back, or that start-up activation finds unconnected.
    // Each of those blocks is judged by these settings, so a node configured
    // away from a default (-posescapestallmtpgap, -validateanchor) must have
    // them in place first, or it judges its own stored blocks by rules it is
    // not configured with and discards their bodies. The producer, the anchor
    // watcher and the reconciliation monitor read them from their own threads
    // as well, so assigning them here, before any worker thread starts, also
    // keeps every read ordered after the write.
    g_validate_anchor = gArgs.GetBoolArg("-validateanchor", true);
    // Escaping-stall real-time evidence and finality reconciliation (anchor.h).
    g_pos_escape_stall_mtp_gap = std::clamp<int64_t>(
        gArgs.GetIntArg("-posescapestallmtpgap", DEFAULT_POS_ESCAPE_STALL_MTP_GAP), 0, 7200);
    g_pos_reconcile = gArgs.GetBoolArg("-posreconcile", true);
    g_pos_finality_wait = gArgs.GetIntArg("-posfinalitywait",15);
    g_pos_revote_wait = gArgs.GetIntArg("-posrevotewait", DEFAULT_POS_REVOTE_WAIT);
    g_pos_settle_wait = gArgs.GetIntArg("-possettlewait", DEFAULT_POS_SETTLE_WAIT);
    g_pos_exclusion_heights = gArgs.GetIntArg("-posexclusionheights",100);
    g_pos_auto_checkpoint_depth = gArgs.GetIntArg("-posautocheckpointdepth", DEFAULT_POS_AUTO_CHECKPOINT_DEPTH);
    g_pos_finality_hold_ms = std::clamp<int64_t>(
        gArgs.GetIntArg("-posfinalityholdms", DEFAULT_POS_FINALITY_HOLD_MS), 0, 600000);
    g_pos_finality_delay_ms = std::clamp<int64_t>(
        gArgs.GetIntArg("-posfinalitydelayms", DEFAULT_POS_FINALITY_DELAY_MS), 0, 60000);
    g_pos_reconcile_patience = std::clamp<int64_t>(
        gArgs.GetIntArg("-posreconcilepatience", DEFAULT_POS_RECONCILE_PATIENCE), 60, 86400);
    g_pos_reconcile_min_depth = (int)std::clamp<int64_t>(
        gArgs.GetIntArg("-posreconcilemindepth", DEFAULT_POS_RECONCILE_MIN_DEPTH), 1, 1000);
    if (const auto refused = PosReconcileTestOptionsRefused(args, chainparams.NetworkIDString())) {
        return InitError(Untranslated(*refused));
    }
    g_pos_reconcile_steps_per_poll = (int)std::clamp<int64_t>(args.GetIntArg("-posreconcilestepsperpoll", 0), 0, 1000000);
    g_pos_reconcile_release_delay_ms = std::clamp<int64_t>(args.GetIntArg("-posreconcilereleasedelayms", 0), 0, 600000);

    // SEQUENTIA: the signing record (pos_signing_record.h), read before any
    // signing path can run: the share-lock it rebuilds holds from the first
    // round, and every signature appends to it.
    {
        std::string record_error;
        if (!PosSigningRecordLoad(chainparams.GetConsensus().hashGenesisBlock, record_error)) {
            return InitError(Untranslated(record_error));
        }
        // The signing check judges each signed block's Bitcoin anchor, on a
        // node that watches Bitcoin (g_validate_anchor can be turned off later
        // in the start, so it is read at each judgement). A replaced anchor
        // releases at once, for a block on another Bitcoin branch, so it is
        // believed only from the daemon's answer in this check
        // (CheckMainchainAnchorsFresh), within the check's bound.
        PosSigningSetAnchorJudge([](const std::vector<std::pair<uint32_t, uint256>>& anchors)
                                     -> std::optional<std::vector<PosAnchorStanding>> {
            if (!g_validate_anchor) return std::nullopt;
            std::vector<PosAnchorStanding> out;
            for (const AnchorCheckResult r : CheckMainchainAnchorsFresh(anchors, PosSigningDaemonBudgetMs())) {
                switch (r) {
                case AnchorCheckResult::OK: out.push_back(PosAnchorStanding::STANDS); break;
                // Off the daemon's best chain, or unknown to a daemon whose
                // best chain is past that height: replaced.
                case AnchorCheckResult::STALE:
                case AnchorCheckResult::HEIGHT_MISMATCH:
                case AnchorCheckResult::NOT_FOUND: out.push_back(PosAnchorStanding::GONE); break;
                case AnchorCheckResult::NO_CONNECTION: out.push_back(PosAnchorStanding::UNDECIDED); break;
                }
            }
            return out;
        });
        PosSigningSetAncestorReader([](uint32_t height, const uint256& hash, uint32_t ancestor_height) {
            return GetMainchainAncestorHash(height, hash, ancestor_height, PosSigningDaemonBudgetMs());
        });
        SetMainchainMoveListener(PosSigningParentMoved);
        // The certificate query lives with the check, so that every signing
        // path reaches it, with or without the producer.
        CConnman* const connman = node.connman.get();
        PosSigningSetNetwork(
            [connman](const uint256& hash) {
                connman->ForEachNode([&](CNode* pnode) {
                    connman->PushMessage(pnode, CNetMsgMaker(pnode->GetCommonVersion()).Make(NetMsgType::GETPOSCERT, hash));
                });
            },
            [connman] { return (int)connman->GetNodeCount(ConnectionDirection::Both); });
    }

    // ********************************************************* Step 7: load block chain

    fReindex = args.GetBoolArg("-reindex", false);
    bool fReindexChainState = args.GetBoolArg("-reindex-chainstate", false);

    // cache size calculations
    CacheSizes cache_sizes = CalculateCacheSizes(args, g_enabled_filter_types.size());

    int64_t nMempoolSizeMax = args.GetIntArg("-maxmempool", DEFAULT_MAX_MEMPOOL_SIZE) * 1000000;
    LogPrintf("Cache configuration:\n");
    LogPrintf("* Using %.1f MiB for block index database\n", cache_sizes.block_tree_db * (1.0 / 1024 / 1024));
    if (args.GetBoolArg("-txindex", DEFAULT_TXINDEX)) {
        LogPrintf("* Using %.1f MiB for transaction index database\n", cache_sizes.tx_index * (1.0 / 1024 / 1024));
    }
    for (BlockFilterType filter_type : g_enabled_filter_types) {
        LogPrintf("* Using %.1f MiB for %s block filter index database\n",
                  cache_sizes.filter_index * (1.0 / 1024 / 1024), BlockFilterTypeName(filter_type));
    }
    LogPrintf("* Using %.1f MiB for chain state database\n", cache_sizes.coins_db * (1.0 / 1024 / 1024));
    LogPrintf("* Using %.1f MiB for in-memory UTXO set (plus up to %.1f MiB of unused mempool space)\n", cache_sizes.coins * (1.0 / 1024 / 1024), nMempoolSizeMax * (1.0 / 1024 / 1024));
    LogPrintf("ELIP 203 is%s active\n", (chainparams.GetAcceptUnlimitedIssuances())?"":" not");

    // SEQUENTIA PoS: seed the genesis staker into the registry BEFORE the chain is
    // loaded/activated below. Chainstate (re)activation during load validates PoS
    // blocks, and the first block's leader is the genesis staker; without this it
    // is checked against an empty registry, rejected "leader-not-staker", and the
    // whole chain is marked invalid (a node restarted with blocks on disk, or run
    // with -reindex/-reindex-chainstate, would be stranded at genesis). The full
    // UTXO scan (RebuildUtxoStake) refreshes the registry again after init.
    if (g_con_pos) {
        SeedGenesisStake(chainparams.GenesisBlock());
    }

    bool fLoaded = false;
    while (!fLoaded && !ShutdownRequested()) {
        const bool fReset = fReindex;
        bilingual_str strLoadError;

        uiInterface.InitMessage(_("Loading block index…").translated);
        const int64_t load_block_index_start_time = GetTimeMillis();
        std::optional<ChainstateLoadingError> maybe_load_error;
        try {
            maybe_load_error = LoadChainstate(fReset,
                                              chainman,
                                              Assert(node.mempool.get()),
                                              fPruneMode,
                                              chainparams.GetConsensus(),
                                              fReindexChainState,
                                              cache_sizes.block_tree_db,
                                              cache_sizes.coins_db,
                                              cache_sizes.coins,
                                              /*block_tree_db_in_memory=*/false,
                                              /*coins_db_in_memory=*/false,
                                              /*shutdown_requested=*/ShutdownRequested,
                                              /*coins_error_cb=*/[]() {
                                                  uiInterface.ThreadSafeMessageBox(
                                                                                   _("Error reading from database, shutting down."),
                                                                                   "", CClientUIInterface::MSG_ERROR);
                                              });
        } catch (const std::exception& e) {
            LogPrintf("%s\n", e.what());
            maybe_load_error = ChainstateLoadingError::ERROR_GENERIC_BLOCKDB_OPEN_FAILED;
        }
        if (maybe_load_error.has_value()) {
            switch (maybe_load_error.value()) {
            case ChainstateLoadingError::ERROR_LOADING_BLOCK_DB:
                strLoadError = _("Error loading block database");
                break;
            case ChainstateLoadingError::ERROR_BAD_GENESIS_BLOCK:
                // If the loaded chain has a wrong genesis, bail out immediately
                // (we're likely using a testnet datadir, or the other way around).
                return InitError(_("Incorrect or no genesis block found. Wrong datadir for network?"));
            case ChainstateLoadingError::ERROR_PRUNED_NEEDS_REINDEX:
                strLoadError = _("You need to rebuild the database using -reindex to go back to unpruned mode.  This will redownload the entire blockchain");
                break;
            case ChainstateLoadingError::ERROR_LOAD_GENESIS_BLOCK_FAILED:
                strLoadError = _("Error initializing block database");
                break;
            case ChainstateLoadingError::ERROR_CHAINSTATE_UPGRADE_FAILED:
                strLoadError = _("Error upgrading chainstate database");
                break;
            case ChainstateLoadingError::ERROR_REPLAYBLOCKS_FAILED:
                strLoadError = _("Unable to replay blocks. You will need to rebuild the database using -reindex-chainstate.");
                break;
            case ChainstateLoadingError::ERROR_LOADCHAINTIP_FAILED:
                strLoadError = _("Error initializing block database");
                break;
            case ChainstateLoadingError::ERROR_GENERIC_BLOCKDB_OPEN_FAILED:
                strLoadError = _("Error opening block database");
                break;
            case ChainstateLoadingError::ERROR_BLOCKS_WITNESS_INSUFFICIENTLY_VALIDATED:
                strLoadError = strprintf(_("Witness data for blocks after height %d requires validation. Please restart with -reindex."),
                                         chainparams.GetConsensus().SegwitHeight);
                break;
            case ChainstateLoadingError::SHUTDOWN_PROBED:
                break;
            }
        } else {
            std::optional<ChainstateLoadVerifyError> maybe_verify_error;
            try {
                uiInterface.InitMessage(_("Verifying blocks…").translated);
                auto check_blocks = args.GetIntArg("-checkblocks", DEFAULT_CHECKBLOCKS);
                if (fHavePruned && check_blocks > MIN_BLOCKS_TO_KEEP) {
                    LogPrintf("Prune: pruned datadir may not have more than %d blocks; only checking available blocks\n",
                              MIN_BLOCKS_TO_KEEP);
                }
                maybe_verify_error = VerifyLoadedChainstate(chainman,
                                                            fReset,
                                                            fReindexChainState,
                                                            chainparams.GetConsensus(),
                                                            check_blocks,
                                                            args.GetIntArg("-checklevel", DEFAULT_CHECKLEVEL),
                                                            /*get_unix_time_seconds=*/static_cast<int64_t(*)()>(GetTime));
            } catch (const std::exception& e) {
                LogPrintf("%s\n", e.what());
                maybe_verify_error = ChainstateLoadVerifyError::ERROR_GENERIC_FAILURE;
            }
            if (maybe_verify_error.has_value()) {
                switch (maybe_verify_error.value()) {
                case ChainstateLoadVerifyError::ERROR_BLOCK_FROM_FUTURE:
                    strLoadError = _("The block database contains a block which appears to be from the future. "
                                     "This may be due to your computer's date and time being set incorrectly. "
                                     "Only rebuild the block database if you are sure that your computer's date and time are correct");
                    break;
                case ChainstateLoadVerifyError::ERROR_CORRUPTED_BLOCK_DB:
                    strLoadError = _("Corrupted block database detected");
                    break;
                case ChainstateLoadVerifyError::ERROR_GENERIC_FAILURE:
                    strLoadError = _("Error opening block database");
                    break;
                }
            } else {
                fLoaded = true;
                LogPrintf(" block index %15dms\n", GetTimeMillis() - load_block_index_start_time);
            }
        }

        if (!fLoaded && !ShutdownRequested()) {
            // first suggest a reindex
            if (!fReset) {
                bool fRet = uiInterface.ThreadSafeQuestion(
                    strLoadError + Untranslated(".\n\n") + _("Do you want to rebuild the block database now?"),
                    strLoadError.original + ".\nPlease restart with -reindex or -reindex-chainstate to recover.",
                    "", CClientUIInterface::MSG_ERROR | CClientUIInterface::BTN_ABORT);
                if (fRet) {
                    fReindex = true;
                    AbortShutdown();
                } else {
                    LogPrintf("Aborted block database rebuild. Exiting.\n");
                    return false;
                }
            } else {
                return InitError(strLoadError);
            }
        }
    }

    // As LoadBlockIndex can take several minutes, it's possible the user
    // requested to kill the GUI during the last operation. If so, exit.
    // As the program has not fully started yet, Shutdown() is possibly overkill.
    if (ShutdownRequested()) {
        LogPrintf("Shutdown requested. Exiting.\n");
        return false;
    }

    // SEQUENTIA: with the chain loaded, the signing check learns every block
    // in its window that the block index holds a verified full certificate
    // for (pos_signing_record.h), before RPC, peers or the producer can ask
    // it to sign. From here on, every certificate is noted as it arrives.
    {
        LOCK(cs_main);
        PosSigningNoteIndexAtStart(chainman);
    }
    // What a held block binds is read from the block index at each check
    // (PosIndexStanding): whether it is on the active chain, or failed here
    // for any reason, including through an ancestor.
    PosSigningSetIndexJudge([cm = &chainman](const uint256& hash, const uint256& parent) {
        return PosSigningIndexStanding(*cm, hash, parent);
    });

    // ********************************************************* Step 8: start indexers
    if (args.GetBoolArg("-txindex", DEFAULT_TXINDEX)) {
        if (const auto error{CheckLegacyTxindex(*Assert(chainman.m_blockman.m_block_tree_db))}) {
            return InitError(*error);
        }

        g_txindex = std::make_unique<TxIndex>(cache_sizes.tx_index, false, fReindex);
        if (!g_txindex->Start(chainman.ActiveChainstate())) {
            return false;
        }
    }

    for (const auto& filter_type : g_enabled_filter_types) {
        InitBlockFilterIndex(filter_type, cache_sizes.filter_index, false, fReindex);
        if (!GetBlockFilterIndex(filter_type)->Start(chainman.ActiveChainstate())) {
            return false;
        }
    }

    if (args.GetBoolArg("-coinstatsindex", DEFAULT_COINSTATSINDEX)) {
        g_coin_stats_index = std::make_unique<CoinStatsIndex>(/* cache size */ 0, false, fReindex);
        if (!g_coin_stats_index->Start(chainman.ActiveChainstate())) {
            return false;
        }
    }

    // ********************************************************* Step 9: load wallet
    for (const auto& client : node.chain_clients) {
        if (!client->load()) {
            return false;
        }
    }

    // ********************************************************* Step 10: data directory maintenance

    // if pruning, unset the service bit and perform the initial blockstore prune
    // after any wallet rescanning has taken place.
    if (fPruneMode) {
        LogPrintf("Unsetting NODE_NETWORK on prune mode\n");
        nLocalServices = ServiceFlags(nLocalServices & ~NODE_NETWORK);
        if (!fReindex) {
            LOCK(cs_main);
            for (CChainState* chainstate : chainman.GetAll()) {
                uiInterface.InitMessage(_("Pruning blockstore…").translated);
                chainstate->PruneAndFlush();
            }
        }
    }

    // ********************************************************* Step 11: import blocks

    if (!CheckDiskSpace(gArgs.GetDataDirNet())) {
        InitError(strprintf(_("Error: Disk space is low for %s"), fs::quoted(fs::PathToString(gArgs.GetDataDirNet()))));
        return false;
    }
    if (!CheckDiskSpace(gArgs.GetBlocksDirPath())) {
        InitError(strprintf(_("Error: Disk space is low for %s"), fs::quoted(fs::PathToString(gArgs.GetBlocksDirPath()))));
        return false;
    }

    // Either install a handler to notify us when genesis activates, or set fHaveGenesis directly.
    // No locking, as this happens before any background thread is started.
    boost::signals2::connection block_notify_genesis_wait_connection;
    if (chainman.ActiveChain().Tip() == nullptr) {
        block_notify_genesis_wait_connection = uiInterface.NotifyBlockTip_connect(std::bind(BlockNotifyGenesisWait, std::placeholders::_2));
    } else {
        fHaveGenesis = true;
    }

#if HAVE_SYSTEM
    const std::string block_notify = args.GetArg("-blocknotify", "");
    if (!block_notify.empty()) {
        uiInterface.NotifyBlockTip_connect([block_notify](SynchronizationState sync_state, const CBlockIndex* pBlockIndex) {
            if (sync_state != SynchronizationState::POST_INIT || !pBlockIndex) return;
            std::string command = block_notify;
            boost::replace_all(command, "%s", pBlockIndex->GetBlockHash().GetHex());
            std::thread t(runCommand, command);
            t.detach(); // thread runs free
        });
    }
#endif

    std::vector<fs::path> vImportFiles;
    for (const std::string& strFile : args.GetArgs("-loadblock")) {
        vImportFiles.push_back(fs::PathFromString(strFile));
    }

    chainman.m_load_block = std::thread(&util::TraceThread, "loadblk", [=, &chainman, &args] {
        ThreadImport(chainman, vImportFiles, args);
    });

    // Wait for genesis block to be processed
    {
        WAIT_LOCK(g_genesis_wait_mutex, lock);
        // We previously could hang here if StartShutdown() is called prior to
        // ThreadImport getting started, so instead we just wait on a timer to
        // check ShutdownRequested() regularly.
        while (!fHaveGenesis && !ShutdownRequested()) {
            g_genesis_wait_cv.wait_for(lock, std::chrono::milliseconds(500));
        }
        block_notify_genesis_wait_connection.disconnect();
    }

    if (ShutdownRequested()) {
        return false;
    }

    // ********************************************************* Step 12: start node

    int chain_active_height;

    //// debug print
    {
        LOCK(cs_main);
        LogPrintf("block tree size = %u\n", chainman.BlockIndex().size());
        chain_active_height = chainman.ActiveChain().Height();
        if (tip_info) {
            tip_info->block_height = chain_active_height;
            tip_info->block_time = chainman.ActiveChain().Tip() ? chainman.ActiveChain().Tip()->GetBlockTime() : Params().GenesisBlock().GetBlockTime();
            tip_info->verification_progress = GuessVerificationProgress(chainman.ActiveChain().Tip(), Params().GetConsensus().nPowTargetSpacing);

        }
        if (tip_info && ::pindexBestHeader) {
            tip_info->header_height = ::pindexBestHeader->nHeight;
            tip_info->header_time = ::pindexBestHeader->GetBlockTime();
        }
    }
    LogPrintf("nBestHeight = %d\n", chain_active_height);
    if (node.peerman) node.peerman->SetBestHeight(chain_active_height);

    // Map ports with UPnP or NAT-PMP.
    StartMapPort(args.GetBoolArg("-upnp", DEFAULT_UPNP), gArgs.GetBoolArg("-natpmp", DEFAULT_NATPMP));

    CConnman::Options connOptions;
    connOptions.nLocalServices = nLocalServices;
    connOptions.nMaxConnections = nMaxConnections;
    connOptions.m_max_outbound_full_relay = std::min(MAX_OUTBOUND_FULL_RELAY_CONNECTIONS, connOptions.nMaxConnections);
    connOptions.m_max_outbound_block_relay = std::min(MAX_BLOCK_RELAY_ONLY_CONNECTIONS, connOptions.nMaxConnections-connOptions.m_max_outbound_full_relay);
    connOptions.nMaxAddnode = MAX_ADDNODE_CONNECTIONS;
    connOptions.nMaxFeeler = MAX_FEELER_CONNECTIONS;
    connOptions.uiInterface = &uiInterface;
    connOptions.m_banman = node.banman.get();
    connOptions.m_msgproc = node.peerman.get();
    connOptions.nSendBufferMaxSize = 1000 * args.GetIntArg("-maxsendbuffer", DEFAULT_MAXSENDBUFFER);
    connOptions.nReceiveFloodSize = 1000 * args.GetIntArg("-maxreceivebuffer", DEFAULT_MAXRECEIVEBUFFER);
    connOptions.m_added_nodes = args.GetArgs("-addnode");
    // SEQUENTIA: on the public test network, always peer with the known seed
    // nodes in addition to any user-configured -addnode entries, so a fresh
    // node syncs even when one of them is down. Done here rather than via
    // vSeeds: vSeeds entries are DNS names resolved without a port
    // (LookupHost), and the seeds' P2P port (18444) differs from this chain's
    // nDefaultPort, so a vSeeds entry can't reach them. -addnode entries only
    // supplement automatic connections (MAX_ADDNODE_CONNECTIONS slots), and
    // -connect still overrides peer selection entirely.
    if (Params().NetworkIDString() == CBaseChainParams::TESTNET) {
        for (const std::string seed : {"159.195.15.140:18444",   // shared testnet gateway
                                       "13.140.162.77:18444"}) { // community seed (Contabo)
            if (std::find(connOptions.m_added_nodes.begin(), connOptions.m_added_nodes.end(), seed) == connOptions.m_added_nodes.end()) {
                connOptions.m_added_nodes.push_back(seed);
                LogPrintf("AppInitMain: chain=test -> adding seed peer %s\n", seed);
            }
        }
    }
    connOptions.nMaxOutboundLimit = *opt_max_upload;
    connOptions.m_peer_connect_timeout = peer_connect_timeout;

    // Port to bind to if `-bind=addr` is provided without a `:port` suffix.
    const uint16_t default_bind_port =
        static_cast<uint16_t>(args.GetIntArg("-port", Params().GetDefaultPort()));

    const auto BadPortWarning = [](const char* prefix, uint16_t port) {
        return strprintf(_("%s request to listen on port %u. This port is considered \"bad\" and "
                           "thus it is unlikely that any Bitcoin Core peers connect to it. See "
                           "doc/p2p-bad-ports.md for details and a full list."),
                         prefix,
                         port);
    };

    for (const std::string& bind_arg : args.GetArgs("-bind")) {
        CService bind_addr;
        const size_t index = bind_arg.rfind('=');
        if (index == std::string::npos) {
            if (Lookup(bind_arg, bind_addr, default_bind_port, /*fAllowLookup=*/false)) {
                connOptions.vBinds.push_back(bind_addr);
                if (IsBadPort(bind_addr.GetPort())) {
                    InitWarning(BadPortWarning("-bind", bind_addr.GetPort()));
                }
                continue;
            }
        } else {
            const std::string network_type = bind_arg.substr(index + 1);
            if (network_type == "onion") {
                const std::string truncated_bind_arg = bind_arg.substr(0, index);
                if (Lookup(truncated_bind_arg, bind_addr, BaseParams().OnionServiceTargetPort(), false)) {
                    connOptions.onion_binds.push_back(bind_addr);
                    continue;
                }
            }
        }
        return InitError(ResolveErrMsg("bind", bind_arg));
    }

    for (const std::string& strBind : args.GetArgs("-whitebind")) {
        NetWhitebindPermissions whitebind;
        bilingual_str error;
        if (!NetWhitebindPermissions::TryParse(strBind, whitebind, error)) return InitError(error);
        connOptions.vWhiteBinds.push_back(whitebind);
    }

    // If the user did not specify -bind= or -whitebind= then we bind
    // on any address - 0.0.0.0 (IPv4) and :: (IPv6).
    connOptions.bind_on_any = args.GetArgs("-bind").empty() && args.GetArgs("-whitebind").empty();

    // Emit a warning if a bad port is given to -port= but only if -bind and -whitebind are not
    // given, because if they are, then -port= is ignored.
    if (connOptions.bind_on_any && args.IsArgSet("-port")) {
        const uint16_t port_arg = args.GetIntArg("-port", 0);
        if (IsBadPort(port_arg)) {
            InitWarning(BadPortWarning("-port", port_arg));
        }
    }

    CService onion_service_target;
    if (!connOptions.onion_binds.empty()) {
        onion_service_target = connOptions.onion_binds.front();
    } else {
        onion_service_target = DefaultOnionServiceTarget();
        connOptions.onion_binds.push_back(onion_service_target);
    }

    if (args.GetBoolArg("-listenonion", DEFAULT_LISTEN_ONION)) {
        if (connOptions.onion_binds.size() > 1) {
            InitWarning(strprintf(_("More than one onion bind address is provided. Using %s "
                                    "for the automatically created Tor onion service."),
                                  onion_service_target.ToStringIPPort()));
        }
        StartTorControl(onion_service_target);
    }

    if (connOptions.bind_on_any) {
        // Only add all IP addresses of the machine if we would be listening on
        // any address - 0.0.0.0 (IPv4) and :: (IPv6).
        Discover();
    }

    for (const auto& net : args.GetArgs("-whitelist")) {
        NetWhitelistPermissions subnet;
        bilingual_str error;
        if (!NetWhitelistPermissions::TryParse(net, subnet, error)) return InitError(error);
        connOptions.vWhitelistedRange.push_back(subnet);
    }

    connOptions.vSeedNodes = args.GetArgs("-seednode");

    // Initiate outbound connections unless connect=0
    connOptions.m_use_addrman_outgoing = !args.IsArgSet("-connect");
    if (!connOptions.m_use_addrman_outgoing) {
        const auto connect = args.GetArgs("-connect");
        if (connect.size() != 1 || connect[0] != "0") {
            connOptions.m_specified_outgoing = connect;
        }
    }

    const std::string& i2psam_arg = args.GetArg("-i2psam", "");
    if (!i2psam_arg.empty()) {
        CService addr;
        if (!Lookup(i2psam_arg, addr, 7656, fNameLookup) || !addr.IsValid()) {
            return InitError(strprintf(_("Invalid -i2psam address or hostname: '%s'"), i2psam_arg));
        }
        SetProxy(NET_I2P, Proxy{addr});
    } else {
        SetReachable(NET_I2P, false);
    }

    connOptions.m_i2p_accept_incoming = args.GetBoolArg("-i2pacceptincoming", true);

    if (g_con_pos && chainparams.GetConsensus().pos_finality_height && !PosIndexFinalityJournal(chainman)) {
        return InitError(_("Cannot read the local finality signing records"));
    }

    if (!node.connman->Start(*node.scheduler, connOptions)) {
        return false;
    }

    // ********************************************************* Step 13: Check PAK
    if (chainparams.GetEnforcePak()) {
        if (!chainparams.GetConsensus().first_extension_space.empty() &&
                CreatePAKListFromExtensionSpace(chainparams.GetConsensus().first_extension_space).IsReject()) {
            return InitError(Untranslated("PAK is being enforced but initial extension space has invalid entries."));
        }
    }

    // SEQUENTIA: follow the staker fee-drip coins, for the blocks this node
    // assembles (node/fee_drip.h). Registered before the scan, so that no block
    // falls between the two, and before RPC opens or the producer starts, so that
    // no template is built without it.
    if (args.GetBoolArg("-dripstakerfees", node::DefaultDripStakerFees(chainparams)) &&
        chainparams.GetConsensus().vDeployments[Consensus::DEPLOYMENT_SIMPLICITY].nStartTime != Consensus::BIP9Deployment::NEVER_ACTIVE) {
        const auto tracker = std::make_shared<node::FeeDripTracker>(chainparams, fee_drip_denom);
        RegisterSharedValidationInterface(tracker);
        LOCK(cs_main);
        node::g_fee_drip_tracker = tracker;
        CChainState& drip_chainstate = chainman.ActiveChainstate();
        // Without a tip yet (a reindex), the first template scans instead.
        if (drip_chainstate.m_chain.Tip() && !tracker->Sync(drip_chainstate)) {
            return InitError(_("Failed to read the staker fee-drip coins from the UTXO set"));
        }
    }

    // SEQUENTIA: derive the supervision registry from the chainstate. It is a
    // pure function of the UTXO set (src/supervision.h), so a scan here plus
    // the incremental mirroring on every tip transition is the whole of its
    // persistence. Not behind g_con_pos: supervision and proof-of-stake are
    // independent, and a chain could run either without the other. It runs
    // BEFORE SetRPCWarmupFinished on purpose: the sweep below is what makes
    // the no-frozen-spends invariant hold, and RPC opening first would let a
    // client observe -- and build on -- a pool the sweep has not cured yet.
    if (g_supervision_height > 0) {
        LOCK(cs_main);
        CChainState& sup_chainstate = chainman.ActiveChainstate();
        sup_chainstate.ForceFlushStateToDisk();
        if (!RebuildSupervisionRegistry(sup_chainstate.CoinsDB())) {
            return InitError(_("Failed to rebuild the supervision registry from the UTXO set"));
        }
        LogPrintf("Supervision: registry loaded: %u supervised asset(s)\n",
                  (unsigned)SupervisionRegistry::GetInstance().Assets().size());

        // Sweep the mempool now that the registry exists. The mempool.dat
        // import runs on the loadblk thread, which started before this line,
        // and its acceptance filtering is only as strong as the registry at
        // that moment: entries admitted while the registry was still empty
        // include spends a confirmed pause forbids, and the file may in any
        // case have been written by a binary that never enforced freezes.
        // Such an entry has no later cure -- the steady-state ConnectTip
        // eviction runs only when a connecting block carries a declaration or
        // record, which is deliberate. A sweep on the loadblk thread itself
        // (24.3.0 through 24.5.1) could not close this: losing the race is
        // exactly when it saw an empty registry and did nothing. Sweeping
        // here instead is ordered after every unfiltered admission whatever
        // the load's progress: acceptance holds cs_main, so an entry it
        // admitted against the empty registry is resident before this
        // thread takes the lock above, and one it processes after the
        // rebuild is refused outright. P2P admissions in the pre-rebuild
        // window are swept on the same terms.
        if (node.mempool) {
            LOCK(node.mempool->cs);
            CCoinsViewMemPool mempool_view(&sup_chainstate.CoinsTip(), *node.mempool);
            node.mempool->removeStaleSupervision(mempool_view);
        }
    }

    // ********************************************************* Step 14: finished

    // At this point, the RPC is "started", but still in warmup, which means it
    // cannot yet be called. Before we make it callable, we need to make sure
    // that the RPC's view of the best block is valid and consistent with
    // ChainstateManager's ActiveTip.
    //
    // If we do not do this, RPC's view of the best block will be height=0 and
    // hash=0x0. This will lead to erroroneous responses for things like
    // waitforblockheight.
    RPCNotifyBlockChange(chainman.ActiveTip());
    SetRPCWarmupFinished();

    // ELEMENTS:
    if (gArgs.GetBoolArg("-validatepegin", Params().GetConsensus().has_parent_chain)) {
        // "Awaiting mainchain RPC warmup" named an internal mechanism, in three
        // terms a user has no reason to know. Say what is happening.
        uiInterface.InitMessage(_("Connecting to Bitcoin Core...").translated);
        if (!MainchainRPCCheck()) {
            const std::string err_msg =
                "Sequentia could not reach the Bitcoin node it uses to verify peg-ins.\n\n"
                "Things to try, in order:\n"
                "1. Open Bitcoin Core and wait until it has finished starting up, then restart Sequentia.\n"
                "2. If Bitcoin Core is already running, make sure its RPC server is enabled (server=1 in bitcoin.conf).\n"
                "3. Check the mainchainrpc* connection settings in your Sequentia configuration.\n\n"
                "To run without a Bitcoin node, set validatepegin=0 in your configuration. Technical details are in debug.log.";
            // We fail immediately if this node has RPC server enabled
            if (gArgs.GetBoolArg("-server", false)) {
                InitError(Untranslated(err_msg));
                return false;
            } else {
                // Or gently warn the user, and continue
                InitError(Untranslated(err_msg));
                gArgs.SoftSetArg("-validatepegin", "0");
            }
        }
    }

    // SEQUENTIA PoS: derive the UTXO stake layer from the chainstate. The
    // registry is a pure function of the UTXO set (plus the -staker config
    // layer); after this scan it is mirrored incrementally on every tip
    // connect/disconnect.
    if (g_con_pos) {
        LOCK(cs_main);
        CChainState& stake_chainstate = chainman.ActiveChainstate();
        stake_chainstate.ForceFlushStateToDisk();
        if (!RebuildUtxoStake(stake_chainstate.CoinsDB())) {
            return InitError(_("Failed to rebuild the stake registry from the UTXO set"));
        }
        const StakeRegistry& reg = StakeRegistry::GetInstance();
        const int activation = chainparams.GetConsensus().pos_finality_height;
        if (activation && !PosRestoreFinality(chainman)) {
            return InitError(_("Cannot restore the local finality signing records"));
        }
        LogPrintf("PoS: stake registry loaded: %u staker(s), total weight %llu\n",
                  (unsigned)reg.Size(), (unsigned long long)PosTotalWeight(reg));
    }
    if (g_con_pos) {
        PosCertificateService::GetInstance().Start(chainman, chainparams, node.connman.get(), node.peerman.get());
        PosCertificateService::GetInstance().SeedStartupTip();
    }

    // SEQUENTIA PoS: start the autonomous block producer if configured. With
    // one or more staking keys it elects the best-ranked key each round, waits
    // out the slot clock, and produces blocks with no external coordinator
    // (doc/sequentia/proposals/autonomous-committee.md §12).
    if (g_con_pos && args.GetBoolArg("-posproducer", false)) {
        std::vector<CKey> producer_keys;
        // Each key once: startposproducer and startstaking save the whole key
        // list to settings.json, so a key given in the config file as well comes
        // back twice, and a producer holding a key twice counts it twice.
        std::set<CPubKey> seen_producer_keys;
        for (const std::string& wif : args.GetArgs("-posproducerkey")) {
            CKey key = DecodeSecret(wif);
            if (!key.IsValid()) {
                return InitError(_("Invalid -posproducerkey (expected a WIF private key)"));
            }
            if (seen_producer_keys.insert(key.GetPubKey()).second) producer_keys.push_back(key);
        }
        if (producer_keys.empty()) {
            return InitError(_("-posproducer requires at least one -posproducerkey"));
        }
        node.pos_producer = std::make_shared<PosProducer>(chainman, *node.mempool, chainparams, node.connman.get(), std::move(producer_keys));
        if (!node.pos_producer->Start()) return InitError(Untranslated("The proof-of-stake producer could not be started"));
    }

    // SEQUENTIA: Bitcoin anchoring. Verify the connection to the parent chain
    // daemon and start the watcher that follows parent chain reorganizations.
    // (g_validate_anchor was resolved before the chainstate was loaded.)
    if (g_con_bitcoin_anchor && g_validate_anchor) {
        // This wait can last minutes before the check gives up, and until it
        // does the only feedback is this line - so it also has to say that a
        // choice is coming, or the splash reads as a freeze.
        // Kept short: the splash is narrow and elides anything longer, which is
        // how the first attempt at this ended up reading "ting to Bitcoin Core...
        // (if it is not running, you will be asked how to p".
        uiInterface.InitMessage(_("Connecting to Bitcoin Core...").translated);
        if (!MainchainRPCCheck()) {
            // Ask, instead of deciding for the user. Running without the
            // Bitcoin connection is a legitimate choice for a wallet on a
            // personal computer and a bad one for a node others rely on, and
            // only the person in front of the screen knows which this is.
            //
            // What the node gives up is one thing described two ways: it stops
            // following Bitcoin itself and takes that part from its peers. Say
            // exactly what rides on it rather than listing internal switches —
            // the full account is in the linked document.
            const bilingual_str ask = _(
                "Sequentia could not reach Bitcoin Core.\n"
                "\n"
                "Sequentia can start anyway, but it will not be following the Bitcoin chain itself. "
                "It will take that part on trust from the other Sequentia nodes it connects to, in particular:\n"
                "\n"
                "  \xe2\x80\xa2  whether Bitcoin has reorganised, and so whether the chain this node holds is still the right one;\n"
                "  \xe2\x80\xa2  whether blocks produced without a full committee were entitled to be, since the evidence for that lives on Bitcoin.\n"
                "\n"
                "For a wallet on your own computer that is a reasonable trade. Do not do it on a node that produces blocks, "
                "or that other people connect to: it would serve them a chain it can no longer tell is wrong.\n"
                "\n"
                "Sequentia will keep saying so in the status bar, and will warn you if it ever accepts a block it could not "
                "check. The checks come back when you restart with Bitcoin Core running.\n"
                "\n"
                "https://github.com/ConcatenaLabs/Sequentia/blob/master/doc/sequentia/03-bitcoin-anchoring.md");
            // Logged by every frontend, and all an operator of a headless node
            // ever sees, so it carries the troubleshooting. Deliberately states
            // no verdict: the GUI logs this too, moments before the user may
            // well choose to continue. The outcome is the LogPrintf below.
            const std::string no_ask =
                "Sequentia could not reach the Bitcoin node it anchors its blocks to.\n\n"
                "Things to try, in order:\n"
                "1. Open Bitcoin Core and wait until it has finished starting up, then restart Sequentia.\n"
                "2. If Bitcoin Core is already running, make sure its RPC server is enabled (server=1 in bitcoin.conf).\n"
                "3. Check the mainchainrpc* connection settings in your Sequentia configuration.\n\n"
                "A node can run without the Bitcoin connection by setting validateanchor=0, which delegates to its peers "
                "everything that depends on watching Bitcoin: whether a Bitcoin reorganisation has invalidated this chain, "
                "and whether sub-quorum blocks were entitled to be produced. Never set it on a node that produces blocks, "
                "or that others sync from. Technical details are in debug.log.";
            // ThreadSafeQuestion returns false on every non-interactive
            // frontend, so "yes" can only ever come from a human clicking it.
            // That, not -server, is the right test for "is there someone to
            // ask": sequentiad soft-sets -server=1, but so does a GUI user who
            // enabled the RPC server, and refusing to start was never the
            // useful answer for them.
            const bool start_anyway = uiInterface.ThreadSafeQuestion(
                ask, no_ask, "Bitcoin Core unreachable",
                CClientUIInterface::ICON_WARNING | CClientUIInterface::MODAL |
                CClientUIInterface::SEQ_ANCHOR_PROMPT);
            if (!start_anyway) {
                LogPrintf("Startup aborted: the Bitcoin node is unreachable and anchor validation was not waived.\n");
                return false;
            }
            LogPrintf("WARNING: starting without the Bitcoin connection at the user's request; anchor validation is off for this session\n");
            gArgs.SoftSetArg("-validateanchor", "0");
            g_validate_anchor = false;
            g_anchor_unvalidated_by_prompt = true;

            // Watch for Bitcoin coming back. Validation is NOT re-enabled in
            // place when it does: blocks accepted meanwhile were never checked
            // against Bitcoin and are not revalidated retroactively, so a node
            // that flipped the flag would claim a protection it does not have
            // for its own history — and the anchor watcher would start from a
            // tip it never verified. A restart revalidates nothing either, but
            // it does hand the node a live Bitcoin view from that point on,
            // which is the honest thing to offer. So: notice, and tell the user.
            node.anchor_retry_thread = std::thread(&util::TraceThread, "anchorretry", [] {
                constexpr int64_t RETRY_SECS = 30;
                while (!ShutdownRequested()) {
                    // Sleep first: the check that just failed was moments ago.
                    for (int64_t i = 0; i < RETRY_SECS * 10 && !ShutdownRequested(); ++i) {
                        UninterruptibleSleep(std::chrono::milliseconds{100});
                    }
                    if (ShutdownRequested()) break;
                    if (MainchainReachable()) {
                        LogPrintf("Bitcoin is reachable again. Anchor validation stays off until Sequentia is restarted.\n");
                        g_anchor_parent_back_online = true;
                        break;
                    }
                }
            });
        } else {
            ChainstateManager* anchor_chainman = node.chainman.get();
            const int64_t anchor_poll = std::max<int64_t>(1, gArgs.GetIntArg("-anchorpollinterval", DEFAULT_ANCHOR_POLL_INTERVAL));
            // Run the anchor watcher on its OWN thread, not the main scheduler.
            // When a parent reorg orphans an anchor, AnchorWatchTask calls
            // InvalidateBlock -> SyncWithValidationInterfaceQueue(), which blocks
            // until the validation-interface queue drains. That queue is serviced
            // by node.scheduler, so running the watcher on the scheduler would make
            // that thread wait on itself -> self-deadlock (and cs_main is held the
            // whole time, freezing every other thread). On a dedicated thread the
            // free scheduler drains the queue and the watcher makes progress.
            node.anchor_watch_thread = std::thread(&util::TraceThread, "anchorwatch", [anchor_chainman, anchor_poll] {
                while (!ShutdownRequested()) {
                    // A parent-chain RPC reply that doesn't parse (e.g. a field a given Bitcoin Core
                    // version returns as null instead of an integer) must never escape this thread:
                    // TraceThread re-throws, which would std::terminate the whole process (the GUI
                    // surfaces it as a "Runaway exception" crash). Treat any such failure as a
                    // transient skipped tick and retry next interval.
                    try {
                        AnchorWatchTask(*anchor_chainman);
                    } catch (const std::exception& e) {
                        LogPrintf("WARNING: anchor watcher tick failed, retrying next interval: %s\n", e.what());
                    } catch (...) {
                        LogPrintf("WARNING: anchor watcher tick failed (non-standard exception), retrying next interval\n");
                    }
                    // Interruptible poll sleep: wake promptly on shutdown rather
                    // than sleeping the full interval.
                    // A producer that refused a stale parent wakes it at once.
                    for (int64_t i = 0; i < anchor_poll * 10 && !ShutdownRequested() && !g_anchor_watch_wake.exchange(false); ++i) {
                        UninterruptibleSleep(std::chrono::milliseconds{100});
                    }
                }
            });
            // Bitcoin-payment proof re-attachment, beside the watcher and never
            // on its path: an anchor-driven reorganization never waits for it.
            node.btcpay_attach_thread = std::thread(&util::TraceThread, "btcpayattach", [anchor_chainman, anchor_poll] {
                while (!ShutdownRequested()) {
                    try {
                        BtcPaymentReattachTick(*anchor_chainman);
                    } catch (const std::exception& e) {
                        LogPrintf("WARNING: bitcoin-payment re-attachment tick failed, retrying next interval: %s\n", e.what());
                    } catch (...) {
                        LogPrintf("WARNING: bitcoin-payment re-attachment tick failed, retrying next interval\n");
                    }
                    // A new tip, or a claim held early whose Bitcoin block the
                    // last read of the daemon did not reach, wakes it at once.
                    for (int64_t i = 0; i < anchor_poll * 10 && !ShutdownRequested() && !g_btcpay_attach_wake.exchange(false); ++i) {
                        UninterruptibleSleep(std::chrono::milliseconds{100});
                    }
                }
            });
        }
    }

    // Call ActivateBestChain every 30 seconds. This is almost always a
    // harmless no-op. It is necessary in the unusual case where:
    // (1) Our connection to bitcoind is lost, and
    // (2) we build up a queue of blocks to validate in the meantime, and then
    // (3) our connection to bitcoind is restored, but
    // (4) nothing after that causes ActivateBestChain to be called, including
    //     no further blocks arriving for us to validate.
    // Unfortunately, this unusual case happens in the functional test suite.
    ChainstateManager *pchainman = node.chainman.get();
    if (g_con_pos && g_pos_finality_height) {
        node.finality_anchor_scheduler = std::make_unique<CScheduler>();
        node.finality_anchor_scheduler->m_service_thread = std::thread(util::TraceThread, "finality-anchor", [&] {
            node.finality_anchor_scheduler->serviceQueue();
        });
        node.finality_anchor_scheduler->scheduleEvery([pchainman]{
            PosRefreshAnchors(*pchainman);
            try {
                LOCK(cs_main);
                PosUpdateAutoCheckpoint(*pchainman);
            } catch (const std::runtime_error& e) {
                LogPrintf("PoS: automatic checkpoint not updated: %s\n", e.what());
            }
        }, std::chrono::milliseconds{200});
    }
    node.reverification_scheduler->scheduleEvery([pchainman]{
        BlockValidationState state;
        if (!pchainman->ActiveChainstate().ActivateBestChain(state)) {
            LogPrintf("Failed to periodically activate best chain (%s)\n", state.ToString());
        }
    }, std::chrono::seconds{30});

    uiInterface.InitMessage(_("Done loading").translated);

    for (const auto& client : node.chain_clients) {
        client->start(*node.scheduler);
    }

    // SEQUENTIA: let a quorum block whose finality observation window has
    // elapsed become final even when no new block arrives (validation.h).
    if (g_con_pos && g_pos_finality_delay_ms > 0) {
        node.scheduler->scheduleEvery([pchainman]{
            PosRefreshImmediateFinality(*pchainman);
        }, std::chrono::milliseconds{250});
    }

    BanMan* banman = node.banman.get();
    node.scheduler->scheduleEvery([banman]{
        banman->DumpBanlist();
    }, DUMP_BANS_INTERVAL);

    if (node.peerman) node.peerman->StartScheduledTasks(*node.scheduler);

#if HAVE_SYSTEM
    StartupNotify(args);
#endif

    return true;
}
