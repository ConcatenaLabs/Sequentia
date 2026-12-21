// Copyright (c) 2015-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/wallettests.h>
#include <qt/test/util.h>

#include <interfaces/chain.h>
#include <interfaces/handler.h>
#include <interfaces/node.h>
#include <interfaces/wallet.h>
#include <qt/bitcoinamountfield.h>
#include <qt/clientmodel.h>
#include <qt/optionsmodel.h>
#include <qt/platformstyle.h>
#include <qt/qvalidatedlineedit.h>
#include <qt/sendcoinsdialog.h>
#include <qt/sendcoinsentry.h>
#include <qt/transactiontablemodel.h>
#include <qt/transactionview.h>
#include <qt/walletmodel.h>
#include <qt/walletcontroller.h>
#include <key_io.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <psbt.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <validation.h>
#include <wallet/wallet.h>
#include <qt/overviewpage.h>
#include <qt/receivecoinsdialog.h>
#include <qt/recentrequeststablemodel.h>
#include <qt/receiverequestdialog.h>
#include <qt/childpaysdialog.h>
#include <qt/replacetxdialog.h>
#include <qt/feeselectionwidget.h>
#include <qt/guiutil.h>
#include <qt/walletframe.h>
#include <qt/walletview.h>
#include <qt/parentchaintxmodel.h>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <type_traits>
#include <vector>

#include <QAbstractButton>
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QConcatenateTablesProxyModel>
#include <QDialog>
#include <QFile>
#include <QFileDialog>
#include <QLineEdit>
#include <QMessageBox>
#include <QPointer>
#include <QPushButton>
#include <QRadioButton>
#include <QScopeGuard>
#include <QScrollArea>
#include <QScrollBar>
#include <QSignalSpy>
#include <QSpinBox>
#include <QTemporaryDir>
#include <QTimer>
#include <QVBoxLayout>
#include <QTextEdit>
#include <QListView>
#include <QTableWidget>
#include <QDialogButtonBox>

using wallet::AddWallet;
using wallet::CWallet;
using wallet::CreateMockWalletDatabase;
using wallet::RemoveWallet;
using wallet::WALLET_FLAG_DESCRIPTORS;
using wallet::WalletContext;
using wallet::WalletDescriptor;
using wallet::WalletRescanReserver;

namespace
{
//! Delegating interfaces::Node wrapper that lets tests intercept executeRpc()
//! while forwarding all other operations to the underlying test node.
class RpcInterceptingNode final : public interfaces::Node
{
public:
    using RpcHook = std::function<UniValue(const std::string&, const UniValue&, const std::string&)>;

    RpcInterceptingNode(interfaces::Node& inner, RpcHook hook) : m_inner(inner), m_hook(std::move(hook)) {}

    void initLogging() override { m_inner.initLogging(); }
    void initParameterInteraction() override { m_inner.initParameterInteraction(); }
    bilingual_str getWarnings() override { return m_inner.getWarnings(); }
    uint32_t getLogCategories() override { return m_inner.getLogCategories(); }
    bool baseInitialize() override { return m_inner.baseInitialize(); }
    bool appInitMain(interfaces::BlockAndHeaderTipInfo* tip_info) override { return m_inner.appInitMain(tip_info); }
    void appShutdown() override { m_inner.appShutdown(); }
    void startShutdown() override { m_inner.startShutdown(); }
    bool shutdownRequested() override { return m_inner.shutdownRequested(); }
    void mapPort(bool use_upnp, bool use_natpmp) override { m_inner.mapPort(use_upnp, use_natpmp); }
    bool getProxy(Network net, Proxy& proxy_info) override { return m_inner.getProxy(net, proxy_info); }
    size_t getNodeCount(ConnectionDirection flags) override { return m_inner.getNodeCount(flags); }
    bool getNodesStats(NodesStats& stats) override { return m_inner.getNodesStats(stats); }
    bool getBanned(banmap_t& banmap) override { return m_inner.getBanned(banmap); }
    bool ban(const CNetAddr& net_addr, int64_t ban_time_offset) override { return m_inner.ban(net_addr, ban_time_offset); }
    bool unban(const CSubNet& ip) override { return m_inner.unban(ip); }
    bool disconnectByAddress(const CNetAddr& net_addr) override { return m_inner.disconnectByAddress(net_addr); }
    bool disconnectById(NodeId id) override { return m_inner.disconnectById(id); }
    std::vector<std::unique_ptr<interfaces::ExternalSigner>> listExternalSigners() override { return m_inner.listExternalSigners(); }
    int64_t getTotalBytesRecv() override { return m_inner.getTotalBytesRecv(); }
    int64_t getTotalBytesSent() override { return m_inner.getTotalBytesSent(); }
    size_t getMempoolSize() override { return m_inner.getMempoolSize(); }
    size_t getMempoolDynamicUsage() override { return m_inner.getMempoolDynamicUsage(); }
    bool getHeaderTip(int& height, int64_t& block_time) override { return m_inner.getHeaderTip(height, block_time); }
    int getNumBlocks() override { return m_inner.getNumBlocks(); }
    uint256 getBestBlockHash() override { return m_inner.getBestBlockHash(); }
    int64_t getLastBlockTime() override { return m_inner.getLastBlockTime(); }
    double getVerificationProgress() override { return m_inner.getVerificationProgress(); }
    bool isInitialBlockDownload() override { return m_inner.isInitialBlockDownload(); }
    bool getReindex() override { return m_inner.getReindex(); }
    bool getImporting() override { return m_inner.getImporting(); }
    void setNetworkActive(bool active) override { m_inner.setNetworkActive(active); }
    bool getNetworkActive() override { return m_inner.getNetworkActive(); }
    CFeeRate getDustRelayFee() override { return m_inner.getDustRelayFee(); }
    interfaces::AnchorTipState getAnchorTipState() override { return m_inner.getAnchorTipState(); }
    bool getAnchorNotWatchingBitcoin() override { return m_inner.getAnchorNotWatchingBitcoin(); }
    FeeAssetInfo getFeeAssetInfo(const CAsset& asset) override { return m_inner.getFeeAssetInfo(asset); }
    std::vector<FeeAssetInfo> listFeeAssetInfo() override { return m_inner.listFeeAssetInfo(); }
    MempoolCongestion getMempoolCongestion() override { return m_inner.getMempoolCongestion(); }
    interfaces::PosFinality getPosFinality() override { return m_inner.getPosFinality(); }
    UniValue executeRpc(const std::string& command, const UniValue& params, const std::string& uri) override
    {
        if (m_hook) return m_hook(command, params, uri);
        return m_inner.executeRpc(command, params, uri);
    }
    std::vector<std::string> listRpcCommands() override { return m_inner.listRpcCommands(); }
    void rpcSetTimerInterfaceIfUnset(RPCTimerInterface* iface) override { m_inner.rpcSetTimerInterfaceIfUnset(iface); }
    void rpcUnsetTimerInterface(RPCTimerInterface* iface) override { m_inner.rpcUnsetTimerInterface(iface); }
    bool getUnspentOutput(const COutPoint& output, Coin& coin) override { return m_inner.getUnspentOutput(output, coin); }
    TransactionError broadcastTransaction(CTransactionRef tx, CAmount max_tx_fee, std::string& err_string) override
    {
        return m_inner.broadcastTransaction(std::move(tx), max_tx_fee, err_string);
    }
    interfaces::WalletLoader& walletLoader() override { return m_inner.walletLoader(); }
    std::unique_ptr<interfaces::Handler> handleInitMessage(InitMessageFn fn) override { return m_inner.handleInitMessage(std::move(fn)); }
    std::unique_ptr<interfaces::Handler> handleMessageBox(MessageBoxFn fn) override { return m_inner.handleMessageBox(std::move(fn)); }
    std::unique_ptr<interfaces::Handler> handleQuestion(QuestionFn fn) override { return m_inner.handleQuestion(std::move(fn)); }
    std::unique_ptr<interfaces::Handler> handleShowProgress(ShowProgressFn fn) override { return m_inner.handleShowProgress(std::move(fn)); }
    std::unique_ptr<interfaces::Handler> handleInitWallet(InitWalletFn fn) override { return m_inner.handleInitWallet(std::move(fn)); }
    std::unique_ptr<interfaces::Handler> handleNotifyNumConnectionsChanged(NotifyNumConnectionsChangedFn fn) override { return m_inner.handleNotifyNumConnectionsChanged(std::move(fn)); }
    std::unique_ptr<interfaces::Handler> handleNotifyNetworkActiveChanged(NotifyNetworkActiveChangedFn fn) override { return m_inner.handleNotifyNetworkActiveChanged(std::move(fn)); }
    std::unique_ptr<interfaces::Handler> handleNotifyAlertChanged(NotifyAlertChangedFn fn) override { return m_inner.handleNotifyAlertChanged(std::move(fn)); }
    std::unique_ptr<interfaces::Handler> handleBannedListChanged(BannedListChangedFn fn) override { return m_inner.handleBannedListChanged(std::move(fn)); }
    std::unique_ptr<interfaces::Handler> handleNotifyBlockTip(NotifyBlockTipFn fn) override { return m_inner.handleNotifyBlockTip(std::move(fn)); }
    std::unique_ptr<interfaces::Handler> handleNotifyHeaderTip(NotifyHeaderTipFn fn) override { return m_inner.handleNotifyHeaderTip(std::move(fn)); }
    node::NodeContext* context() override { return m_inner.context(); }
    void setContext(node::NodeContext* context) override { m_inner.setContext(context); }

private:
    interfaces::Node& m_inner;
    RpcHook m_hook;
};

//! Press "Yes" or "Cancel" buttons in modal send confirmation dialog.
void ConfirmSend(QString* text = nullptr, bool cancel = false)
{
    QTimer::singleShot(0, [text, cancel]() {
        for (QWidget* widget : QApplication::topLevelWidgets()) {
            if (widget->inherits("SendConfirmationDialog")) {
                SendConfirmationDialog* dialog = qobject_cast<SendConfirmationDialog*>(widget);
                if (text) *text = dialog->text();
                QAbstractButton* button = dialog->button(cancel ? QMessageBox::Cancel : QMessageBox::Yes);
                button->setEnabled(true);
                button->click();
            }
        }
    });
}

//! Send coins to address and return txid.
uint256 SendCoins(CWallet& wallet, SendCoinsDialog& sendCoinsDialog, const CTxDestination& address, CAmount amount, bool rbf)
{
    QVBoxLayout* entries = sendCoinsDialog.findChild<QVBoxLayout*>("entries");
    SendCoinsEntry* entry = qobject_cast<SendCoinsEntry*>(entries->itemAt(0)->widget());
    entry->findChild<QValidatedLineEdit*>("payTo")->setText(QString::fromStdString(EncodeDestination(address)));
    entry->findChild<BitcoinAmountField*>("payAmount")->setValue(amount);
    sendCoinsDialog.findChild<QFrame*>("frameFee")
        ->findChild<QFrame*>("frameFeeSelection")
        ->findChild<QCheckBox*>("optInRBF")
        ->setCheckState(rbf ? Qt::Checked : Qt::Unchecked);
    uint256 txid;
    boost::signals2::scoped_connection c(wallet.NotifyTransactionChanged.connect([&txid](const uint256& hash, ChangeType status) {
        if (status == CT_NEW) txid = hash;
    }));
    ConfirmSend();
    bool invoked = QMetaObject::invokeMethod(&sendCoinsDialog, "sendButtonClicked", Q_ARG(bool, false));
    assert(invoked);
    return txid;
}

//! Find index of txid in transaction list.
QModelIndex FindTx(const QAbstractItemModel& model, const uint256& txid)
{
    QString hash = QString::fromStdString(txid.ToString());
    int rows = model.rowCount({});
    for (int row = 0; row < rows; ++row) {
        QModelIndex index = model.index(row, 0, {});
        if (model.data(index, TransactionTableModel::TxHashRole) == hash) {
            return index;
        }
    }
    return {};
}

//! Answer the window "Increase transaction fee" opens: read its verdict, then,
//! when it offers OK, press it and answer the confirmation that follows (`cancel`
//! picks Cancel there); when it does not, press Cancel. The wallet's refusal of a
//! bump ("not BIP 125 replaceable", "already bumped") is the window's verdict,
//! with OK disabled, not a message box. The window is modal, so this runs from
//! the event loop its exec() starts; a helper that only knew the confirmation
//! dialog clicked nothing, and the window waited forever.
void AnswerBumpWindow(QString* verdict, bool* offered_ok, QString* confirm_text, bool cancel)
{
    QTimer::singleShot(0, [verdict, offered_ok, confirm_text, cancel]() {
        for (QWidget* widget : QApplication::topLevelWidgets()) {
            auto* dialog = qobject_cast<ReplaceTxDialog*>(widget);
            if (!dialog) continue;
            if (QLabel* label = dialog->findChild<QLabel*>("verdict")) *verdict = label->text();
            QDialogButtonBox* buttons = dialog->findChild<QDialogButtonBox*>();
            QPushButton* ok = buttons ? buttons->button(QDialogButtonBox::Ok) : nullptr;
            *offered_ok = ok && ok->isEnabled();
            if (*offered_ok) {
                ConfirmSend(confirm_text, cancel);
                ok->click();
            } else {
                dialog->reject();
            }
        }
    });
}

//! Invoke bumpfee on txid and check results.
void BumpFee(TransactionView& view, const uint256& txid, bool expectDisabled, std::string expectError, bool cancel)
{
    // A tree since the list groups a payment's rows; any item view will do here.
    QAbstractItemView* table = view.findChild<QAbstractItemView*>("transactionView");
    QVERIFY2(table, "no transaction list in the view");
    QModelIndex index = FindTx(*table->selectionModel()->model(), txid);
    QVERIFY2(index.isValid(), "Could not find BumpFee txid");

    // Select row in table, invoke context menu, and make sure bumpfee action is
    // enabled or disabled as expected.
    QAction* action = view.findChild<QAction*>("bumpFeeAction");
    table->selectionModel()->select(index, QItemSelectionModel::ClearAndSelect | QItemSelectionModel::Rows);
    action->setEnabled(expectDisabled);
    table->customContextMenuRequested({});
    QCOMPARE(action->isEnabled(), !expectDisabled);

    action->setEnabled(true);
    QString verdict, text;
    bool offered_ok = false;
    AnswerBumpWindow(&verdict, &offered_ok, &text, cancel);
    action->trigger();
    if (expectError.empty()) {
        QVERIFY2(offered_ok, qPrintable("the bump window refused: " + verdict));
    } else {
        QVERIFY2(!offered_ok, "the bump window offered OK for a transaction it cannot bump");
        QVERIFY2(verdict.indexOf(QString::fromStdString(expectError)) != -1, qPrintable("verdict: " + verdict));
    }
}

//! Simple qt wallet tests.
//
// Test widgets can be debugged interactively calling show() on them and
// manually running the event loop, e.g.:
//
//     sendCoinsDialog.show();
//     QEventLoop().exec();
//
// This also requires overriding the default minimal Qt platform:
//
//     QT_QPA_PLATFORM=xcb     src/qt/test/test_bitcoin-qt  # Linux
//     QT_QPA_PLATFORM=windows src/qt/test/test_bitcoin-qt  # Windows
//     QT_QPA_PLATFORM=cocoa   src/qt/test/test_bitcoin-qt  # macOS
//! A wallet unload (unloadwallet) reaches the controller as a queued removal.
//! Close All Wallets can take the model out of the list, and delete it, before
//! that removal arrives (here B's unload arrives just after Close All removed
//! A, and Close All deletes B next). The late removal must then do nothing: no
//! erase of a model that is not in the list, no second delete. A wallet loaded
//! from elsewhere inside Close All's run stays loaded, with one model.
void TestUnloadOvertakenByCloseAll(interfaces::Node& node, ClientModel& clientModel, const PlatformStyle* platformStyle)
{
    auto controller = std::make_unique<WalletController>(clientModel, platformStyle, nullptr);
    const auto create = [&node](const std::string& name) {
        bilingual_str error;
        std::vector<bilingual_str> warnings;
        return node.walletLoader().createWallet(name, {}, wallet::WALLET_FLAG_BLANK_WALLET, error, warnings);
    };
    std::vector<WalletModel*> models;
    std::vector<std::string> added_names, removed_names; // read while each model lives
    QObject::connect(controller.get(), &WalletController::walletAdded, [&](WalletModel* model) {
        models.push_back(model);
        added_names.push_back(model->wallet().getWalletName());
    });
    std::unique_ptr<interfaces::Wallet> wallet_a = create("close_a");
    std::unique_ptr<interfaces::Wallet> wallet_b = create("close_b");
    QVERIFY(wallet_a && wallet_b);
    QTRY_COMPARE(models.size(), size_t{2});
    WalletModel* model_b = models[1];
    QCOMPARE(model_b->wallet().getWalletName(), std::string{"close_b"});
    int removed{0};
    QObject::connect(controller.get(), &WalletController::walletRemoved, [&](WalletModel* model) {
        ++removed;
        removed_names.push_back(model->wallet().getWalletName());
    });
    bool overtaken{false};
    std::thread rpc_loader;
    const auto join_rpc_loader = qScopeGuard([&] { if (rpc_loader.joinable()) rpc_loader.join(); });
    std::atomic<bool> c_created{false};
    QObject::connect(controller.get(), &WalletController::walletRemoved, [&](WalletModel* removed_model) {
        if (overtaken || removed_model == model_b) return;
        // Close All has just removed A (opened first); B is still in its list.
        // B's unload (an unloadwallet RPC) arrives now, queued.
        Q_EMIT model_b->unload();
        overtaken = true;
        // And a load from elsewhere (an RPC createwallet), after Close All took
        // its list: Close All does not close it, and it is tracked, with one
        // model.
        rpc_loader = std::thread([&] { c_created = create("close_c") != nullptr; });
    });
    QObject answer;
    QTimer::singleShot(0, &answer, [] {
        auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget());
        if (box) box->button(QMessageBox::Yes)->click();
    });
    controller->closeAllWallets(nullptr);
    if (rpc_loader.joinable()) rpc_loader.join();
    QVERIFY(overtaken);
    QVERIFY(c_created);
    QTRY_COMPARE(std::count(added_names.begin(), added_names.end(), std::string{"close_c"}), 1L);
    QCOMPARE(std::count(removed_names.begin(), removed_names.end(), std::string{"close_c"}), 0L);
    bool c_loaded{false};
    for (auto& w : node.walletLoader().getWallets()) c_loaded |= w->getWalletName() == "close_c";
    QVERIFY(c_loaded);
    QCOMPARE(removed, 2);
    QTest::qWait(200); // the queued removal of B, if it is still due, runs here
    QCOMPARE(removed, 2);
    controller.reset();
    for (auto& w : node.walletLoader().getWallets()) {
        if (w->getWalletName() == "close_c") w->remove();
    }
}

//! Direct calls to WalletController::removeAndDeleteWallet with an unknown
//! model or a model already being removed must be no-ops: no walletRemoved
//! signal, no erase of end(), and no double delete.
void TestRemoveAndDeleteWalletUnknownAndDuplicate(interfaces::Node& node, ClientModel& clientModel, const PlatformStyle* platformStyle, WalletContext& context, const std::shared_ptr<CWallet>& wallet)
{
    WalletController controller(clientModel, platformStyle, nullptr);
    const auto create = [&node](const std::string& name) {
        bilingual_str error;
        std::vector<bilingual_str> warnings;
        return node.walletLoader().createWallet(name, {}, wallet::WALLET_FLAG_BLANK_WALLET, error, warnings);
    };
    WalletModel* tracked_model{nullptr};
    QObject::connect(&controller, &WalletController::walletAdded, [&](WalletModel* model) {
        if (model->wallet().getWalletName() == "rem_tracked") tracked_model = model;
    });
    std::unique_ptr<interfaces::Wallet> w_tracked = create("rem_tracked");
    QVERIFY(w_tracked);
    QTRY_VERIFY(tracked_model != nullptr);
    const QPointer<WalletModel> tracked_alive(tracked_model);

    int removed{0};
    bool reentered{false};
    QObject::connect(&controller, &WalletController::walletRemoved, [&](WalletModel* model) {
        ++removed;
        // Re-enter removeAndDeleteWallet for the same model after it has been
        // erased from m_wallets and before delete runs: must be a no-op.
        if (!reentered && model == tracked_model) {
            reentered = true;
            QVERIFY(QMetaObject::invokeMethod(&controller, "removeAndDeleteWallet", Qt::DirectConnection, Q_ARG(WalletModel*, model)));
        }
    });

    // Unknown model (never added to controller): must not emit walletRemoved or delete it.
    auto* unknown_model = new WalletModel(interfaces::MakeWallet(context, wallet), clientModel, platformStyle);
    const QPointer<WalletModel> unknown_alive(unknown_model);
    QVERIFY(QMetaObject::invokeMethod(&controller, "removeAndDeleteWallet", Qt::DirectConnection, Q_ARG(WalletModel*, unknown_model)));
    QCOMPARE(removed, 0);
    QVERIFY(unknown_alive);
    delete unknown_model;

    // Duplicate removal of tracked_model (re-entered inside walletRemoved): emitted once and deleted once.
    tracked_model->wallet().remove();
    QVERIFY(QMetaObject::invokeMethod(&controller, "removeAndDeleteWallet", Qt::DirectConnection, Q_ARG(WalletModel*, tracked_model)));
    QVERIFY(reentered);
    QCOMPARE(removed, 1);
    QVERIFY(!tracked_alive);
}

//! The GUI thread takes the node's wallets lock: the wallet RPCs of the Assets
//! and Staking pages do, while a wallet's view is built and on every refresh.
//! Here the GUI thread, handling the first wallet's walletAdded, starts loading
//! a second wallet and takes the wallets lock while that one's announcement is
//! under way. The announcement must neither hold that lock nor wait for the GUI
//! thread, or neither ever goes on (QTEST_FUNCTION_TIMEOUT ends it).
void TestLoadWhileGuiTakesWalletsLock(interfaces::Node& node, ClientModel& clientModel, const PlatformStyle* platformStyle)
{
    std::atomic<bool> second_announced{false};
    // Registered before the controller's own hook, so it runs first in each
    // announcement, before the controller's hook is reached.
    auto marker = node.walletLoader().handleLoadWallet([&](std::unique_ptr<interfaces::Wallet> wallet) {
        if (wallet->getWalletName() == "load_b") second_announced = true;
    });
    auto controller = std::make_unique<WalletController>(clientModel, platformStyle, nullptr);
    const auto create = [&node](const std::string& name) {
        bilingual_str error;
        std::vector<bilingual_str> warnings;
        return node.walletLoader().createWallet(name, {}, wallet::WALLET_FLAG_BLANK_WALLET, error, warnings) != nullptr;
    };
    std::thread first_loader, second_loader;
    // Joined on every way out, a failed check's early return included.
    const auto join_loaders = qScopeGuard([&] {
        if (first_loader.joinable()) first_loader.join();
        if (second_loader.joinable()) second_loader.join();
    });
    std::atomic<bool> first_created{false}, second_created{false};
    int added{0};
    bool took_lock{false};
    QObject gui; // runs the slot on the GUI thread, whichever thread emits
    QObject::connect(controller.get(), &WalletController::walletAdded, &gui, [&](WalletModel* model) {
        ++added;
        if (model->wallet().getWalletName() != "load_a") return;
        second_loader = std::thread([&] { second_created = create("load_b"); });
        const auto until = std::chrono::steady_clock::now() + std::chrono::seconds{10};
        while (!second_announced && std::chrono::steady_clock::now() < until) {
            std::this_thread::sleep_for(std::chrono::milliseconds{1});
        }
        node.walletLoader().getWallets(); // takes the wallets lock
        took_lock = true;
    });
    first_loader = std::thread([&] { first_created = create("load_a"); });
    QTRY_VERIFY_WITH_TIMEOUT(added >= 2, 30000);
    first_loader.join();
    second_loader.join();
    QVERIFY(first_created);
    QVERIFY(second_created);
    QVERIFY(second_announced);
    QVERIFY(took_lock);

    controller.reset();
    marker.reset();
    for (auto& wallet : node.walletLoader().getWallets()) {
        const std::string name = wallet->getWalletName();
        if (name == "load_a" || name == "load_b") wallet->remove();
    }
}

//! Deleting ReceiveCoinsDialog while its modal failure QMessageBox runs
//! (KEY_GENERATION_FAILURE or WALLET_UNLOCK_FAILURE) must not double-free
//! the dialog box or call clear() on the freed dialog.
void TestReceiveFailureDialogDeletion(interfaces::Node& node, ClientModel& clientModel, const PlatformStyle* platformStyle, WalletContext& context)
{
    // KEY_GENERATION_FAILURE: unlocked blank wallet cannot generate an address.
    {
        const std::shared_ptr<CWallet> blank_wallet = std::make_shared<CWallet>(node.context()->chain.get(), "blank_recv_keygen", gArgs, CreateMockWalletDatabase());
        blank_wallet->LoadWallet();
        blank_wallet->SetWalletFlag(wallet::WALLET_FLAG_BLANK_WALLET);
        WalletModel blank_model(interfaces::MakeWallet(context, blank_wallet), clientModel, platformStyle);
        auto* doomed_receive = new ReceiveCoinsDialog(platformStyle);
        const QPointer<ReceiveCoinsDialog> recv_alive(doomed_receive);
        doomed_receive->setModel(&blank_model);
        bool box_seen{false};
        QObject timers;
        QTimer::singleShot(0, &timers, [&] {
            if (auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
                box_seen = true;
                delete doomed_receive;
            }
        });
        QVERIFY(QMetaObject::invokeMethod(doomed_receive, "on_receiveButton_clicked", Qt::DirectConnection));
        QVERIFY(box_seen);
        QVERIFY(!recv_alive);
    }

    // WALLET_UNLOCK_FAILURE: locked blank wallet fails getNewDestination and
    // requestUnlock() returns invalid when nothing unlocks it.
    {
        const std::shared_ptr<CWallet> locked_blank = std::make_shared<CWallet>(node.context()->chain.get(), "blank_recv_unlock", gArgs, CreateMockWalletDatabase());
        locked_blank->LoadWallet();
        locked_blank->SetWalletFlag(wallet::WALLET_FLAG_BLANK_WALLET);
        QVERIFY(locked_blank->EncryptWallet("passphrase"));
        WalletModel locked_model(interfaces::MakeWallet(context, locked_blank), clientModel, platformStyle);
        auto* doomed_receive = new ReceiveCoinsDialog(platformStyle);
        const QPointer<ReceiveCoinsDialog> recv_alive(doomed_receive);
        doomed_receive->setModel(&locked_model);
        bool box_seen{false};
        QObject timers;
        QTimer::singleShot(0, &timers, [&] {
            if (auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
                box_seen = true;
                delete doomed_receive;
            }
        });
        QVERIFY(QMetaObject::invokeMethod(doomed_receive, "on_receiveButton_clicked", Qt::DirectConnection));
        QVERIFY(box_seen);
        QVERIFY(!recv_alive);
    }
}

//! Deleting the parent widget and/or WalletModel while WalletController::closeWallet
//! runs its confirmation QMessageBox must not double-free the box or dereference
//! the gone WalletModel.
void TestCloseWalletModalDeletion(interfaces::Node& node, ClientModel& clientModel, const PlatformStyle* platformStyle)
{
    static_assert(std::is_same_v<decltype(std::declval<WalletController&>().getOrCreateWallet(nullptr)), QPointer<WalletModel>>,
                  "getOrCreateWallet must return a QPointer<WalletModel> armed under m_mutex");
    WalletController controller(clientModel, platformStyle, nullptr);
    const auto create = [&node](const std::string& name) {
        bilingual_str error;
        std::vector<bilingual_str> warnings;
        return node.walletLoader().createWallet(name, {}, wallet::WALLET_FLAG_BLANK_WALLET, error, warnings);
    };

    // Case 1: both WalletModel and parent widget deleted while box->exec() runs.
    {
        WalletModel* wm{nullptr};
        auto conn = QObject::connect(&controller, &WalletController::walletAdded, [&](WalletModel* m) {
            if (m->wallet().getWalletName() == "close_modal_a") wm = m;
        });
        std::unique_ptr<interfaces::Wallet> w = create("close_modal_a");
        QVERIFY(w);
        QTRY_VERIFY(wm != nullptr);
        QObject::disconnect(conn);

        const QPointer<WalletModel> wm_alive(wm);
        auto* parent_widget = new QWidget();
        const QPointer<QWidget> parent_alive(parent_widget);
        bool box_seen{false};
        QObject timers;
        QTimer::singleShot(0, &timers, [&] {
            if (auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
                box_seen = true;
                wm->wallet().remove();
                QVERIFY(QMetaObject::invokeMethod(&controller, "removeAndDeleteWallet", Qt::DirectConnection, Q_ARG(WalletModel*, wm)));
                delete parent_widget;
            }
        });
        controller.closeWallet(wm, parent_widget);
        QVERIFY(box_seen);
        QVERIFY(!parent_alive);
        QVERIFY(!wm_alive);
    }

    // Case 2: WalletModel deleted while box->exec() runs and user clicks Yes.
    {
        WalletModel* wm{nullptr};
        auto conn = QObject::connect(&controller, &WalletController::walletAdded, [&](WalletModel* m) {
            if (m->wallet().getWalletName() == "close_modal_b") wm = m;
        });
        std::unique_ptr<interfaces::Wallet> w = create("close_modal_b");
        QVERIFY(w);
        QTRY_VERIFY(wm != nullptr);
        QObject::disconnect(conn);

        const QPointer<WalletModel> wm_alive(wm);
        QWidget parent_widget;
        bool box_seen{false};
        QObject timers;
        QTimer::singleShot(0, &timers, [&] {
            if (auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
                box_seen = true;
                wm->wallet().remove();
                QVERIFY(QMetaObject::invokeMethod(&controller, "removeAndDeleteWallet", Qt::DirectConnection, Q_ARG(WalletModel*, wm)));
                box->button(QMessageBox::Yes)->click();
            }
        });
        controller.closeWallet(wm, &parent_widget);
        QVERIFY(box_seen);
        QVERIFY(!wm_alive);
    }
}

//! Deleting WalletModel while WalletFrame::gotoLoadPSBT runs its file dialog
//! must not open PSBTOperationsDialog with a dangling WalletModel*.
void TestGotoLoadPsbtModelDeletion(ClientModel& clientModel, const PlatformStyle* platformStyle, WalletContext& context, const std::shared_ptr<CWallet>& wallet)
{
    QTemporaryDir tmp_dir;
    QVERIFY(tmp_dir.isValid());
    CMutableTransaction mtx;
    PartiallySignedTransaction psbtx(mtx);
    CDataStream ssTx(SER_NETWORK, PROTOCOL_VERSION);
    ssTx << psbtx;
    const std::string psbt_bytes = ssTx.str();
    const QString psbt_path = tmp_dir.filePath("test.psbt");
    {
        QFile f(psbt_path);
        QVERIFY(f.open(QIODevice::WriteOnly));
        QCOMPARE(f.write(psbt_bytes.data(), psbt_bytes.size()), static_cast<qint64>(psbt_bytes.size()));
    }

    const bool prev_non_native = QApplication::testAttribute(Qt::AA_DontUseNativeDialogs);
    QApplication::setAttribute(Qt::AA_DontUseNativeDialogs, true);
    const auto restore_attr = qScopeGuard([&] {
        QApplication::setAttribute(Qt::AA_DontUseNativeDialogs, prev_non_native);
    });

    WalletFrame frame(platformStyle, nullptr);
    frame.setClientModel(&clientModel);
    auto* late_model = new WalletModel(interfaces::MakeWallet(context, wallet), clientModel, platformStyle);
    const QPointer<WalletModel> model_alive(late_model);
    auto* view = new WalletView(late_model, platformStyle, &frame);
    QVERIFY(frame.addView(view));
    frame.setCurrentWallet(late_model);

    bool fd_seen{false};
    QObject timers;
    QTimer::singleShot(0, &timers, [&] {
        QFileDialog* fd = qobject_cast<QFileDialog*>(QApplication::activeModalWidget());
        if (!fd) {
            for (QWidget* w : QApplication::topLevelWidgets()) {
                if ((fd = qobject_cast<QFileDialog*>(w))) break;
            }
        }
        if (fd) {
            fd_seen = true;
            fd->setDirectory(tmp_dir.path());
            if (QLineEdit* edit = fd->findChild<QLineEdit*>("fileNameEdit")) {
                edit->setText(psbt_path);
            }
            fd->selectFile(psbt_path);
            delete late_model;
            QVERIFY(QMetaObject::invokeMethod(fd, "accept", Qt::DirectConnection));
        }
    });

    frame.gotoLoadPSBT(/*from_clipboard=*/false);
    QVERIFY(fd_seen);
    QVERIFY(!model_alive);
    for (QWidget* w : QApplication::topLevelWidgets()) {
        QVERIFY2(!w->inherits("PSBTOperationsDialog"), "PSBTOperationsDialog opened after WalletModel deletion");
    }
}

//! Deleting SendCoinsDialog (and/or WalletModel) while PrepareSendText runs
//! model->requestUnlock() must return early without touching freed this/model.
void TestSendDialogDeletionAcrossUnlock(interfaces::Node& node, ClientModel& clientModel, const PlatformStyle* platformStyle, WalletContext& context)
{
    // Case 1: wallet unlocks during requireUnlock(), and SendCoinsDialog is deleted.
    {
        const std::shared_ptr<CWallet> locked_wallet = std::make_shared<CWallet>(node.context()->chain.get(), "locked_send_a", gArgs, CreateMockWalletDatabase());
        locked_wallet->LoadWallet();
        locked_wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        {
            LOCK(locked_wallet->cs_wallet);
            locked_wallet->SetupDescriptorScriptPubKeyMans();
        }
        QVERIFY(locked_wallet->EncryptWallet("passphrase"));
        auto* locked_model = new WalletModel(interfaces::MakeWallet(context, locked_wallet), clientModel, platformStyle);
        auto* doomed_send = new SendCoinsDialog(platformStyle);
        const QPointer<SendCoinsDialog> send_alive(doomed_send);
        doomed_send->setModel(locked_model);
        QVBoxLayout* entries = doomed_send->findChild<QVBoxLayout*>("entries");
        SendCoinsEntry* entry = qobject_cast<SendCoinsEntry*>(entries->itemAt(0)->widget());
        entry->findChild<QValidatedLineEdit*>("payTo")->setText(QString::fromStdString(EncodeDestination(PKHash())));
        entry->findChild<BitcoinAmountField*>("payAmount")->setValue(1 * COIN);

        bool unlock_called{false};
        QObject::connect(locked_model, &WalletModel::requireUnlock, [&] {
            unlock_called = true;
            QVERIFY(locked_wallet->Unlock("passphrase"));
            delete doomed_send;
        });
        QVERIFY(QMetaObject::invokeMethod(doomed_send, "sendButtonClicked", Qt::DirectConnection, Q_ARG(bool, false)));
        QVERIFY(unlock_called);
        QVERIFY(!send_alive);
        delete locked_model;
    }

    // Case 2: both SendCoinsDialog and WalletModel are deleted during requireUnlock().
    {
        const std::shared_ptr<CWallet> locked_wallet = std::make_shared<CWallet>(node.context()->chain.get(), "locked_send_b", gArgs, CreateMockWalletDatabase());
        locked_wallet->LoadWallet();
        locked_wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        {
            LOCK(locked_wallet->cs_wallet);
            locked_wallet->SetupDescriptorScriptPubKeyMans();
        }
        QVERIFY(locked_wallet->EncryptWallet("passphrase"));
        auto* locked_model = new WalletModel(interfaces::MakeWallet(context, locked_wallet), clientModel, platformStyle);
        const QPointer<WalletModel> model_alive(locked_model);
        auto* doomed_send = new SendCoinsDialog(platformStyle);
        const QPointer<SendCoinsDialog> send_alive(doomed_send);
        doomed_send->setModel(locked_model);
        QVBoxLayout* entries = doomed_send->findChild<QVBoxLayout*>("entries");
        SendCoinsEntry* entry = qobject_cast<SendCoinsEntry*>(entries->itemAt(0)->widget());
        entry->findChild<QValidatedLineEdit*>("payTo")->setText(QString::fromStdString(EncodeDestination(PKHash())));
        entry->findChild<BitcoinAmountField*>("payAmount")->setValue(1 * COIN);

        bool unlock_called{false};
        QObject::connect(locked_model, &WalletModel::requireUnlock, [&] {
            unlock_called = true;
            delete doomed_send;
            delete locked_model;
        });
        QVERIFY(QMetaObject::invokeMethod(doomed_send, "sendButtonClicked", Qt::DirectConnection, Q_ARG(bool, false)));
        QVERIFY(unlock_called);
        QVERIFY(!send_alive);
        QVERIFY(!model_alive);
    }
}

//! Arm a bounded fallback timer that rejects/closes any active modal widget so
//! a modal-loop regression fails its assertions instead of hanging the suite.
void ArmModalSafetyTimeout(QObject& owner, bool& timed_out, int ms = 5000)
{
    QTimer::singleShot(ms, &owner, [&timed_out] {
        timed_out = true;
        const QPointer<QWidget> modal(QApplication::activeModalWidget());
        if (!modal) return;
        if (auto* dlg = qobject_cast<QDialog*>(modal.data())) {
            dlg->reject();
        } else {
            modal->close();
        }
    });
}

//! Deleting WalletModel (or confirmationDialog itself) while
//! WalletModel::bumpFee runs confirmationDialog->exec() must return false
//! without calling requestUnlock() on a freed WalletModel or double-freeing
//! the dialog.
void TestBumpFeeModelDeletion(const std::shared_ptr<CWallet>& wallet, SendCoinsDialog& sendCoinsDialog, ClientModel& clientModel, const PlatformStyle* platformStyle, WalletContext& context)
{
    const uint256 rbf_txid = SendCoins(*wallet.get(), sendCoinsDialog, PKHash(), 2 * COIN, /*rbf=*/true);
    QVERIFY(!rbf_txid.IsNull());

    // Case 1: WalletModel deleted while confirmationDialog->exec() runs, then user clicks Yes.
    {
        auto* doomed_model = new WalletModel(interfaces::MakeWallet(context, wallet), clientModel, platformStyle);
        const QPointer<WalletModel> model_alive(doomed_model);
        bool dialog_seen{false};
        bool timed_out{false};
        QObject timers;
        ArmModalSafetyTimeout(timers, timed_out);
        QTimer::singleShot(0, &timers, [&] {
            for (QWidget* w : QApplication::topLevelWidgets()) {
                if (w->inherits("SendConfirmationDialog")) {
                    auto* dlg = qobject_cast<SendConfirmationDialog*>(w);
                    if (dlg && dlg->isVisible()) {
                        dialog_seen = true;
                        delete doomed_model;
                        QAbstractButton* yes = dlg->button(QMessageBox::Yes);
                        QVERIFY(yes);
                        yes->setEnabled(true);
                        yes->click();
                        break;
                    }
                }
            }
        });
        uint256 new_hash;
        const bool bumped = doomed_model->bumpFee(rbf_txid, {::policyAsset, 50000}, new_hash);
        QVERIFY(!timed_out);
        QVERIFY(dialog_seen);
        QVERIFY(!model_alive);
        QVERIFY(!bumped);
        QVERIFY(new_hash.IsNull());
    }

    // Case 2: confirmationDialog itself deleted while confirmationDialog->exec() runs.
    {
        WalletModel live_model(interfaces::MakeWallet(context, wallet), clientModel, platformStyle);
        bool dialog_seen{false};
        bool timed_out{false};
        QPointer<SendConfirmationDialog> dlg_alive;
        QObject timers;
        ArmModalSafetyTimeout(timers, timed_out);
        QTimer::singleShot(0, &timers, [&] {
            for (QWidget* w : QApplication::topLevelWidgets()) {
                if (w->inherits("SendConfirmationDialog")) {
                    auto* dlg = qobject_cast<SendConfirmationDialog*>(w);
                    if (dlg && dlg->isVisible()) {
                        dialog_seen = true;
                        dlg_alive = dlg;
                        delete dlg;
                        break;
                    }
                }
            }
        });
        uint256 new_hash;
        const bool bumped = live_model.bumpFee(rbf_txid, {::policyAsset, 50000}, new_hash);
        QVERIFY(!timed_out);
        QVERIFY(dialog_seen);
        QVERIFY(!dlg_alive);
        QVERIFY(!bumped);
        QVERIFY(new_hash.IsNull());
    }

    // Case 3: WalletModel deleted while ReplaceTxDialog::exec() runs.
    {
        auto* doomed_model = new WalletModel(interfaces::MakeWallet(context, wallet), clientModel, platformStyle);
        const QPointer<WalletModel> model_alive(doomed_model);
        ReplaceTxDialog dlg(doomed_model, rbf_txid, ReplaceTxDialog::Mode::Replace);
        bool dialog_seen{false};
        bool timed_out{false};
        QObject timers;
        ArmModalSafetyTimeout(timers, timed_out);
        QTimer::singleShot(0, &timers, [&] {
            if (QApplication::activeModalWidget() == &dlg) {
                dialog_seen = true;
                QVERIFY(QMetaObject::invokeMethod(&dlg, "onRecipientEdited", Qt::DirectConnection));
                delete doomed_model;
            }
        });
        const int ret = dlg.exec();
        QVERIFY(!timed_out);
        QVERIFY(dialog_seen);
        QVERIFY(!model_alive);
        QCOMPARE(ret, static_cast<int>(QDialog::Rejected));
        // Slots and accessors called after WalletModel deletion must not UAF.
        for (QLineEdit* edit : dlg.findChildren<QLineEdit*>()) {
            Q_EMIT edit->textEdited(QStringLiteral("1"));
        }
        QVERIFY(QMetaObject::invokeMethod(&dlg, "onRecipientEdited", Qt::DirectConnection));
        QVERIFY(QMetaObject::invokeMethod(&dlg, "onFeeAssetChanged", Qt::DirectConnection));
        QVERIFY(QMetaObject::invokeMethod(&dlg, "onFeeCellEdited", Qt::DirectConnection));
        QVERIFY(QMetaObject::invokeMethod(&dlg, "recompute", Qt::DirectConnection));
        QCOMPARE(dlg.amount(), CAmount{0});
        QTest::qWait(300);
    }

    // Case 4: WalletModel deleted while ChildPaysDialog::exec() runs.
    {
        auto* doomed_model = new WalletModel(interfaces::MakeWallet(context, wallet), clientModel, platformStyle);
        const QPointer<WalletModel> model_alive(doomed_model);
        ChildPaysDialog dlg(doomed_model, rbf_txid);
        bool dialog_seen{false};
        bool timed_out{false};
        QObject timers;
        ArmModalSafetyTimeout(timers, timed_out);
        QTimer::singleShot(0, &timers, [&] {
            if (QApplication::activeModalWidget() == &dlg) {
                dialog_seen = true;
                QVERIFY(QMetaObject::invokeMethod(&dlg, "onRecipientEdited", Qt::DirectConnection));
                delete doomed_model;
            }
        });
        const int ret = dlg.exec();
        QVERIFY(!timed_out);
        QVERIFY(dialog_seen);
        QVERIFY(!model_alive);
        QCOMPARE(ret, static_cast<int>(QDialog::Rejected));
        // Slots and accessors called after WalletModel deletion must not UAF.
        for (QLineEdit* edit : dlg.findChildren<QLineEdit*>()) {
            Q_EMIT edit->textEdited(QStringLiteral("1"));
        }
        QVERIFY(QMetaObject::invokeMethod(&dlg, "onOutputChanged", Qt::DirectConnection));
        QVERIFY(QMetaObject::invokeMethod(&dlg, "onRecipientEdited", Qt::DirectConnection));
        QVERIFY(QMetaObject::invokeMethod(&dlg, "onFeeAssetChanged", Qt::DirectConnection));
        QVERIFY(QMetaObject::invokeMethod(&dlg, "onFeeCellEdited", Qt::DirectConnection));
        QVERIFY(QMetaObject::invokeMethod(&dlg, "recompute", Qt::DirectConnection));
        QCOMPARE(dlg.amount(), CAmount{0});
        QTest::qWait(300);
    }
}

//! Deleting the parent widget or WalletController while
//! WalletController::closeAllWallets runs its confirmation QMessageBox must
//! not double-free the box or dereference the freed controller.
void TestCloseAllWalletsModalDeletion(interfaces::Node& node, ClientModel& clientModel, const PlatformStyle* platformStyle)
{
    const auto create = [&node](const std::string& name) {
        bilingual_str error;
        std::vector<bilingual_str> warnings;
        return node.walletLoader().createWallet(name, {}, wallet::WALLET_FLAG_BLANK_WALLET, error, warnings);
    };
    const auto cleanup_wallets = [&node] {
        for (auto& w : node.walletLoader().getWallets()) {
            const std::string name = w->getWalletName();
            if (name == "close_all_modal_a" || name == "close_all_modal_b") w->remove();
        }
    };
    const auto cleanup_guard = qScopeGuard(cleanup_wallets);

    // Case 1: parent widget deleted while closeAllWallets's confirmation box runs.
    {
        WalletController controller(clientModel, platformStyle, nullptr);
        WalletModel* wm{nullptr};
        auto conn = QObject::connect(&controller, &WalletController::walletAdded, [&](WalletModel* m) {
            if (m->wallet().getWalletName() == "close_all_modal_a") wm = m;
        });
        std::unique_ptr<interfaces::Wallet> w = create("close_all_modal_a");
        QVERIFY(w);
        QTRY_VERIFY(wm != nullptr);
        QObject::disconnect(conn);

        const QPointer<WalletModel> wm_alive(wm);
        auto* parent_widget = new QWidget();
        const QPointer<QWidget> parent_alive(parent_widget);
        bool box_seen{false};
        bool timed_out{false};
        QObject timers;
        ArmModalSafetyTimeout(timers, timed_out);
        QTimer::singleShot(0, &timers, [&] {
            if (auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
                box_seen = true;
                delete parent_widget;
            }
        });
        controller.closeAllWallets(parent_widget);
        QVERIFY(!timed_out);
        QVERIFY(box_seen);
        QVERIFY(!parent_alive);
        QVERIFY(wm_alive);
    }

    // Case 2: WalletController deleted while confirmation box runs and user clicks Yes.
    {
        auto* doomed_controller = new WalletController(clientModel, platformStyle, nullptr);
        const QPointer<WalletController> ctrl_alive(doomed_controller);
        WalletModel* wm{nullptr};
        auto conn = QObject::connect(doomed_controller, &WalletController::walletAdded, [&](WalletModel* m) {
            if (m->wallet().getWalletName() == "close_all_modal_b") wm = m;
        });
        std::unique_ptr<interfaces::Wallet> w = create("close_all_modal_b");
        QVERIFY(w);
        QTRY_VERIFY(wm != nullptr);
        QObject::disconnect(conn);

        QWidget parent_widget;
        bool box_seen{false};
        bool timed_out{false};
        QObject timers;
        ArmModalSafetyTimeout(timers, timed_out);
        QTimer::singleShot(0, &timers, [&] {
            if (auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
                box_seen = true;
                delete doomed_controller;
                box->button(QMessageBox::Yes)->click();
            }
        });
        doomed_controller->closeAllWallets(&parent_widget);
        QVERIFY(!timed_out);
        QVERIFY(box_seen);
        QVERIFY(!ctrl_alive);
        // Deleting WalletController during confirmation must abort closeAllWallets
        // without removing the loaded wallets from the node.
        bool wallet_a_loaded{false};
        bool wallet_b_loaded{false};
        for (const auto& loaded : node.walletLoader().getWallets()) {
            const std::string name = loaded->getWalletName();
            if (name == "close_all_modal_a") wallet_a_loaded = true;
            if (name == "close_all_modal_b") wallet_b_loaded = true;
        }
        QVERIFY(wallet_a_loaded);
        QVERIFY(wallet_b_loaded);
    }
}

//! Deleting SendCoinsDialog (or a generic parent widget) while a parented
//! modal QMessageBox runs must not double-free the box or dereference the
//! freed dialog after exec() returns.
void TestSendCoinsModalDeletion(WalletModel& walletModel, const PlatformStyle* platformStyle)
{
    // Direct GUIUtil::ShowMessageBox checks: button click, explicit vs automatic
    // default button, Escape / close / reject handling, and parent deletion.
    {
        QWidget parent_widget;
        bool box_seen{false};
        bool timed_out{false};
        QMessageBox::StandardButton seen_default{QMessageBox::NoButton};
        QObject timers;
        ArmModalSafetyTimeout(timers, timed_out);
        QTimer::singleShot(0, &timers, [&] {
            if (auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
                box_seen = true;
                seen_default = box->standardButton(box->defaultButton());
                box->button(QMessageBox::Yes)->click();
            }
        });
        const QMessageBox::StandardButton ans = GUIUtil::ShowMessageBox(
            &parent_widget, QMessageBox::Question, QStringLiteral("Confirm"), QStringLiteral("Proceed?"),
            QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel);
        QVERIFY(!timed_out);
        QVERIFY(box_seen);
        QCOMPARE(seen_default, QMessageBox::Cancel);
        QCOMPARE(ans, QMessageBox::Yes);
    }
    // NoButton default picks first AcceptRole button (Ok); window close returns escape button (Cancel).
    {
        QWidget parent_widget;
        bool box_seen{false};
        bool timed_out{false};
        QMessageBox::StandardButton seen_default{QMessageBox::NoButton};
        QObject timers;
        ArmModalSafetyTimeout(timers, timed_out);
        QTimer::singleShot(0, &timers, [&] {
            if (auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
                box_seen = true;
                seen_default = box->standardButton(box->defaultButton());
                box->close();
            }
        });
        const QMessageBox::StandardButton ans = GUIUtil::ShowMessageBox(
            &parent_widget, QMessageBox::Warning, QStringLiteral("Confirm"), QStringLiteral("Continue?"),
            QMessageBox::Ok | QMessageBox::Cancel, QMessageBox::NoButton);
        QVERIFY(!timed_out);
        QVERIFY(box_seen);
        QCOMPARE(seen_default, QMessageBox::Ok);
        QCOMPARE(ans, QMessageBox::Cancel);
    }
    // NoButton default with Yes|No picks YesRole (Yes); Escape key returns escape button (No).
    {
        QWidget parent_widget;
        bool box_seen{false};
        bool timed_out{false};
        QMessageBox::StandardButton seen_default{QMessageBox::NoButton};
        QObject timers;
        ArmModalSafetyTimeout(timers, timed_out);
        QTimer::singleShot(0, &timers, [&] {
            if (auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
                box_seen = true;
                seen_default = box->standardButton(box->defaultButton());
                QTest::keyClick(box, Qt::Key_Escape);
            }
        });
        const QMessageBox::StandardButton ans = GUIUtil::ShowMessageBox(
            &parent_widget, QMessageBox::Question, QStringLiteral("Confirm"), QStringLiteral("Proceed?"),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::NoButton);
        QVERIFY(!timed_out);
        QVERIFY(box_seen);
        QCOMPARE(seen_default, QMessageBox::Yes);
        QCOMPARE(ans, QMessageBox::No);
    }
    // Explicit default No is preserved; direct reject() returns NoButton cleanly.
    {
        QWidget parent_widget;
        bool box_seen{false};
        bool timed_out{false};
        QMessageBox::StandardButton seen_default{QMessageBox::NoButton};
        QObject timers;
        ArmModalSafetyTimeout(timers, timed_out);
        QTimer::singleShot(0, &timers, [&] {
            if (auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
                box_seen = true;
                seen_default = box->standardButton(box->defaultButton());
                box->reject();
            }
        });
        const QMessageBox::StandardButton ans = GUIUtil::ShowMessageBox(
            &parent_widget, QMessageBox::Question, QStringLiteral("Confirm"), QStringLiteral("Proceed?"),
            QMessageBox::Yes | QMessageBox::No, QMessageBox::No);
        QVERIFY(!timed_out);
        QVERIFY(box_seen);
        QCOMPARE(seen_default, QMessageBox::No);
        QCOMPARE(ans, QMessageBox::NoButton);
    }
    {
        auto* doomed_parent = new QWidget();
        const QPointer<QWidget> parent_alive(doomed_parent);
        bool box_seen{false};
        bool timed_out{false};
        QObject timers;
        ArmModalSafetyTimeout(timers, timed_out);
        QTimer::singleShot(0, &timers, [&] {
            if (auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
                box_seen = true;
                delete doomed_parent;
            }
        });
        const QMessageBox::StandardButton ans = GUIUtil::ShowMessageBox(
            doomed_parent, QMessageBox::Warning, QStringLiteral("Warning"), QStringLiteral("Parent closes."),
            QMessageBox::Ok, QMessageBox::Ok);
        QVERIFY(!timed_out);
        QVERIFY(box_seen);
        QVERIFY(!parent_alive);
        QCOMPARE(ans, QMessageBox::NoButton);
    }

    // Case 1: SendCoinsDialog deleted while custom change confirmation runs.
    {
        auto* doomed_send = new SendCoinsDialog(platformStyle);
        const QPointer<SendCoinsDialog> send_alive(doomed_send);
        doomed_send->setModel(&walletModel);
        const QString external_addr = QString::fromStdString(EncodeDestination(WitnessV0KeyHash(PKHash())));
        bool box_seen{false};
        bool timed_out{false};
        QObject timers;
        ArmModalSafetyTimeout(timers, timed_out);
        QTimer::singleShot(0, &timers, [&] {
            if (auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
                box_seen = true;
                delete doomed_send;
            }
        });
        QVERIFY(QMetaObject::invokeMethod(doomed_send, "coinControlChangeEdited", Qt::DirectConnection,
                                          Q_ARG(QString, external_addr)));
        QVERIFY(!timed_out);
        QVERIFY(box_seen);
        QVERIFY(!send_alive);
    }

    // Case 2: SendCoinsDialog deleted while trySendParentBtc mixed-chain warning runs.
    {
        const CAsset saved_policy = ::policyAsset;
        ::policyAsset = CAsset(uint256::ONE);
        const auto restore_policy = qScopeGuard([&] { ::policyAsset = saved_policy; });

        auto* doomed_send = new SendCoinsDialog(platformStyle);
        const QPointer<SendCoinsDialog> send_alive(doomed_send);
        doomed_send->setModel(&walletModel);

        QVBoxLayout* entries = doomed_send->findChild<QVBoxLayout*>("entries");
        QVERIFY(entries && entries->count() >= 1);
        SendCoinsEntry* first_entry = qobject_cast<SendCoinsEntry*>(entries->itemAt(0)->widget());
        QVERIFY(first_entry);
        first_entry->findChild<QValidatedLineEdit*>("payTo")->setText(QString::fromStdString(EncodeDestination(WitnessV0KeyHash(PKHash()))));
        auto* first_amount = first_entry->findChild<BitcoinAmountField*>("payAmount");
        first_amount->setAllowedAssets({::policyAsset, GUIUtil::parentBtcAsset()});
        first_amount->setFullValue(GUIUtil::parentBtcAsset(), 1 * COIN);

        const CAsset other_asset(uint256S("02"));
        SendCoinsEntry* second_entry = doomed_send->addEntry();
        QVERIFY(second_entry);
        second_entry->findChild<QValidatedLineEdit*>("payTo")->setText(QString::fromStdString(EncodeDestination(PKHash())));
        auto* second_amount = second_entry->findChild<BitcoinAmountField*>("payAmount");
        second_amount->setAllowedAssets({::policyAsset, other_asset, GUIUtil::parentBtcAsset()});
        second_amount->setFullValue(other_asset, 1 * COIN);

        bool box_seen{false};
        bool timed_out{false};
        QObject timers;
        ArmModalSafetyTimeout(timers, timed_out);
        QTimer::singleShot(0, &timers, [&] {
            if (auto* box = qobject_cast<QMessageBox*>(QApplication::activeModalWidget())) {
                box_seen = true;
                delete doomed_send;
            }
        });
        QVERIFY(QMetaObject::invokeMethod(doomed_send, "sendButtonClicked", Qt::DirectConnection, Q_ARG(bool, false)));
        QVERIFY(!timed_out);
        QVERIFY(box_seen);
        QVERIFY(!send_alive);
    }
}

void TestGUI(interfaces::Node& node)
{
    // Set up wallet and chain with 105 blocks (5 mature blocks for spending).
    TestChain100Setup test;
    for (int i = 0; i < 5; ++i) {
        test.CreateAndProcessBlock({}, GetScriptForRawPubKey(test.coinbaseKey.GetPubKey()));
    }
    auto wallet_loader = interfaces::MakeWalletLoader(*test.m_node.chain, *Assert(test.m_node.args));
    test.m_node.wallet_loader = wallet_loader.get();
    node.setContext(&test.m_node);
    const std::shared_ptr<CWallet> wallet = std::make_shared<CWallet>(node.context()->chain.get(), "", gArgs, CreateMockWalletDatabase());
    wallet->LoadWallet();
    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    {
        LOCK(wallet->cs_wallet);
        wallet->SetupDescriptorScriptPubKeyMans();

        // Add the coinbase key
        FlatSigningProvider provider;
        std::string error;
        std::unique_ptr<Descriptor> desc = Parse("combo(" + EncodeSecret(test.coinbaseKey) + ")", provider, error, /* require_checksum=*/ false);
        assert(desc);
        WalletDescriptor w_desc(std::move(desc), 0, 0, 1, 1);
        if (!wallet->AddWalletDescriptor(w_desc, provider, "", false)) assert(false);
        CTxDestination dest = GetDestinationForKey(test.coinbaseKey.GetPubKey(), wallet->m_default_address_type);
        wallet->SetAddressBook(dest, "", "receive");
        wallet->SetLastBlockProcessed(105, node.context()->chainman->ActiveChain().Tip()->GetBlockHash());
    }
    {
        WalletRescanReserver reserver(*wallet);
        reserver.reserve();
        CWallet::ScanResult result = wallet->ScanForWalletTransactions(Params().GetConsensus().hashGenesisBlock, 0 /* block height */, {} /* max height */, reserver, true /* fUpdate */);
        QCOMPARE(result.status, CWallet::ScanResult::SUCCESS);
        QCOMPARE(result.last_scanned_block, node.context()->chainman->ActiveChain().Tip()->GetBlockHash());
        QVERIFY(result.last_failed_block.IsNull());
    }
    wallet->SetBroadcastTransactions(true);

    // Create widgets for sending coins and listing transactions.
    std::unique_ptr<const PlatformStyle> platformStyle(PlatformStyle::instantiate("other"));
    SendCoinsDialog sendCoinsDialog(platformStyle.get());
    TransactionView transactionView(platformStyle.get());
    OptionsModel optionsModel;
    ClientModel clientModel(node, &optionsModel);
    WalletContext& context = *node.walletLoader().context();
    AddWallet(context, wallet);
    WalletModel walletModel(interfaces::MakeWallet(context, wallet), clientModel, platformStyle.get());
    RemoveWallet(context, wallet, /* load_on_start= */ std::nullopt);
    sendCoinsDialog.setModel(&walletModel);
    transactionView.setModel(&walletModel);

    {
        // Check balance in send dialog
        QLabel* balanceLabel = sendCoinsDialog.findChild<QLabel*>("labelBalance");
        QString balanceText = balanceLabel->text();
        int unit = walletModel.getOptionsModel()->getDisplayUnit();
        CAmount balance = valueFor(walletModel.wallet().getBalance(), ::policyAsset);
        QString balanceComparison = BitcoinUnits::formatWithUnit(unit, balance, false, BitcoinUnits::SeparatorStyle::ALWAYS);
        QCOMPARE(balanceText, balanceComparison);
    }

    // Send two transactions, and verify they are added to transaction list.
    TransactionTableModel* transactionTableModel = walletModel.getTransactionTableModel();
    QCOMPARE(transactionTableModel->rowCount({}), 105);
    uint256 txid1 = SendCoins(*wallet.get(), sendCoinsDialog, PKHash(), 5 * COIN, false /* rbf */);
    uint256 txid2 = SendCoins(*wallet.get(), sendCoinsDialog, PKHash(), 10 * COIN, true /* rbf */);
    // The list learns of a new transaction from the event loop.
    QTRY_COMPARE(transactionTableModel->rowCount({}), 107);
    QVERIFY(FindTx(*transactionTableModel, txid1).isValid());
    QVERIFY(FindTx(*transactionTableModel, txid2).isValid());

    // Call bumpfee. Test disabled, canceled, enabled, then failing cases.
    BumpFee(transactionView, txid1, true /* expect disabled */, "not BIP 125 replaceable" /* expected error */, false /* cancel */);
    BumpFee(transactionView, txid2, false /* expect disabled */, {} /* expected error */, true /* cancel */);
    BumpFee(transactionView, txid2, false /* expect disabled */, {} /* expected error */, false /* cancel */);
    BumpFee(transactionView, txid2, true /* expect disabled */, "already bumped" /* expected error */, false /* cancel */);

    // A fee bump processes events before it focuses the new transaction, and a
    // shutdown or a wallet unload handled there can delete the wallet's model under
    // a view that outlives it: the focus then reads nothing of that model.
    {
        auto* late_model = new WalletModel(interfaces::MakeWallet(context, wallet), clientModel, platformStyle.get());
        TransactionView late_view(platformStyle.get());
        late_view.setModel(late_model);
        delete late_model;
        Q_EMIT late_view.bumpedFee(txid2);
    }

    // A wallet unload handled in the events a fee bump processes deletes the
    // wallet's view, and this list with it: the bump then touches nothing of
    // either. Here the list goes when the new transaction reaches it, which is
    // inside those events.
    {
        const uint256 txid3 = SendCoins(*wallet.get(), sendCoinsDialog, PKHash(), 3 * COIN, true /* rbf */);
        auto* late_model = new WalletModel(interfaces::MakeWallet(context, wallet), clientModel, platformStyle.get());
        ParentChainTxModel parent_chain_model;
        parent_chain_model.setWalletModel(late_model);
        auto* doomed_view = new TransactionView(platformStyle.get());
        const QPointer<TransactionView> view_alive(doomed_view);
        bool deleted{false};
        QObject::connect(late_model->getTransactionTableModel(), &QAbstractItemModel::rowsInserted, &parent_chain_model, [&] {
            if (view_alive && !deleted) {
                deleted = true;
                delete doomed_view;
            }
        });
        doomed_view->setParentChainModel(&parent_chain_model);
        doomed_view->setModel(late_model);
        BumpFee(*doomed_view, txid3, false /* expect disabled */, {} /* expected error */, false /* cancel */);
        QVERIFY(deleted);
        QVERIFY(!view_alive);
        delete late_model;
    }

    // The search and the minimum amount filter the list after a typing delay,
    // which a shutdown can outlast: the filter then reads nothing of the deleted
    // wallet model, nor of the history joined with its table.
    for (const QString& field : {QStringLiteral("search"), QStringLiteral("amount")}) {
        auto* late_model = new WalletModel(interfaces::MakeWallet(context, wallet), clientModel, platformStyle.get());
        ParentChainTxModel parent_chain_model;
        parent_chain_model.setWalletModel(late_model);
        TransactionView late_view(platformStyle.get());
        late_view.setParentChainModel(&parent_chain_model);
        late_view.setModel(late_model);
        QLineEdit* edit{nullptr};
        for (QLineEdit* candidate : late_view.findChildren<QLineEdit*>()) {
            const bool is_amount = candidate->placeholderText() == QObject::tr("Min amount");
            const bool is_search = candidate->placeholderText().contains(QObject::tr("search"));
            if ((field == "amount" && is_amount) || (field == "search" && is_search)) edit = candidate;
        }
        QVERIFY2(edit, qPrintable("no " + field + " field"));
        edit->setText(field == "amount" ? "1" : "tb1");
        delete late_model;
        QTest::qWait(500);
    }

    // Adding a recipient row scrolls to it from the event loop, and processes no
    // events itself: a model, or the Send tab, deleted by the next events is
    // never read by the code that added the row.
    {
        QObject timers;
        auto* late_model = new WalletModel(interfaces::MakeWallet(context, wallet), clientModel, platformStyle.get());
        SendCoinsDialog late_send(platformStyle.get());
        late_send.setModel(late_model);
        QTimer::singleShot(0, &timers, [&] { delete late_model; });
        late_send.addEntry();
        QTest::qWait(600);

        auto* doomed_send = new SendCoinsDialog(platformStyle.get());
        const QPointer<SendCoinsDialog> send_alive(doomed_send);
        doomed_send->setModel(&walletModel);
        QTimer::singleShot(0, &timers, [&] { delete doomed_send; });
        doomed_send->addEntry();
        QTest::qWait(100);
        QVERIFY(!send_alive);
    }

    // The Send tab sizes the transaction a person is typing 400 ms after the
    // last change, through the wallet's model. A stop inside that delay deletes
    // the model; the sizing must then read nothing of it. This fails only by
    // faulting, so it means something only with freed memory overwritten
    // (MALLOC_PERTURB_) or a sanitizer; the check below makes sure the sizing
    // is due when the model goes.
    {
        auto* late_model = new WalletModel(interfaces::MakeWallet(context, wallet), clientModel, platformStyle.get());
        SendCoinsDialog sizing_send(platformStyle.get());
        sizing_send.setModel(late_model);
        QVBoxLayout* entries = sizing_send.findChild<QVBoxLayout*>("entries");
        SendCoinsEntry* entry = qobject_cast<SendCoinsEntry*>(entries->itemAt(0)->widget());
        entry->findChild<QValidatedLineEdit*>("payTo")->setText(QString::fromStdString(EncodeDestination(PKHash())));
        entry->findChild<BitcoinAmountField*>("payAmount")->setValue(1 * COIN);
        auto* size_timer = sizing_send.findChild<QTimer*>("sizeTimer");
        QVERIFY(size_timer && size_timer->isActive());
        delete late_model;
        QTest::qWait(800);
    }

    // Three more of the Send tab's handlers can run while the tab outlives the
    // wallet's model: a display-unit change (the options model outlives the
    // wallet's), "use available balance" and a typed fee rate. Each must then
    // read nothing of the model. Like the sizing case, this fails only by
    // faulting, so it means something only with freed memory overwritten
    // (MALLOC_PERTURB_) or a sanitizer.
    {
        auto* late_model = new WalletModel(interfaces::MakeWallet(context, wallet), clientModel, platformStyle.get());
        SendCoinsDialog handlers_send(platformStyle.get());
        handlers_send.setModel(late_model);
        ReceiveCoinsDialog handlers_receive(platformStyle.get());
        handlers_receive.setModel(late_model);
        QVBoxLayout* entries = handlers_send.findChild<QVBoxLayout*>("entries");
        SendCoinsEntry* entry = qobject_cast<SendCoinsEntry*>(entries->itemAt(0)->widget());
        auto* fee_widget = handlers_send.findChild<FeeSelectionWidget*>();
        QVERIFY(fee_widget);
        delete late_model;
        Q_EMIT optionsModel.displayUnitChanged(optionsModel.getDisplayUnit());
        QVERIFY(QMetaObject::invokeMethod(&handlers_send, "updateDisplayUnit", Qt::DirectConnection));
        Q_EMIT entry->useAvailableBalance(entry);
        Q_EMIT fee_widget->feeRateEdited(1000);
    }

    // Closing/rejecting presentPSBT's dialog (as happens on window hide or quit)
    // must return cleanly instead of hitting assert(false), and deleting the
    // model while its modal dialog runs must not dereference the gone model.
    {
        CMutableTransaction mtx;
        PartiallySignedTransaction psbtx(mtx);

        SendCoinsDialog psbt_send(platformStyle.get());
        psbt_send.setModel(&walletModel);
        bool psbt_box_rejected{false};
        QObject timers;
        QTimer::singleShot(0, &timers, [&]() {
            for (QWidget* w : QApplication::topLevelWidgets()) {
                auto* box = qobject_cast<QMessageBox*>(w);
                if (box && box->text() == QStringLiteral("Unsigned Transaction")) {
                    psbt_box_rejected = true;
                    box->done(QDialog::Rejected);
                }
            }
        });
        QVERIFY(QMetaObject::invokeMethod(&psbt_send, "presentPSBT", Qt::DirectConnection,
                                          QGenericArgument("PartiallySignedTransaction&", &psbtx)));
        QVERIFY(psbt_box_rejected);

        auto* late_model = new WalletModel(interfaces::MakeWallet(context, wallet), clientModel, platformStyle.get());
        SendCoinsDialog late_psbt_send(platformStyle.get());
        late_psbt_send.setModel(late_model);
        bool save_clicked_after_delete{false};
        QTimer::singleShot(0, &timers, [&]() {
            for (QWidget* w : QApplication::topLevelWidgets()) {
                auto* box = qobject_cast<QMessageBox*>(w);
                if (box && box->text() == QStringLiteral("Unsigned Transaction")) {
                    delete late_model;
                    save_clicked_after_delete = true;
                    box->button(QMessageBox::Save)->click();
                }
            }
        });
        QVERIFY(QMetaObject::invokeMethod(&late_psbt_send, "presentPSBT", Qt::DirectConnection,
                                          QGenericArgument("PartiallySignedTransaction&", &psbtx)));
        QVERIFY(save_clicked_after_delete);
    }

    // For a person, the new row is scrolled into view, as it was.
    {
        SendCoinsDialog scroll_send(platformStyle.get());
        scroll_send.setModel(&walletModel);
        scroll_send.resize(900, 500);
        scroll_send.show();
        QTest::qWait(100);
        // One row at a time, with the event loop running between them, as a
        // person's clicks on Add Recipient arrive.
        SendCoinsEntry* last{nullptr};
        for (int i = 0; i < 6; ++i) {
            last = scroll_send.addEntry();
            QTest::qWait(50);
        }
        QScrollArea* area = scroll_send.findChild<QScrollArea*>("scrollArea");
        QVERIFY(area);
        QScrollBar* bar = area->verticalScrollBar();
        QVERIFY2(bar->maximum() > 0, "six rows fit without scrolling: the check would prove nothing");
        QCOMPARE(bar->value(), bar->maximum());
        const QPoint bottom = last->mapTo(area->viewport(), QPoint(0, last->height() - 1));
        QVERIFY2(area->viewport()->rect().contains(bottom), "the new row is not in view");
    }

    // A locked wallet asks for its passphrase in a dialog that is a child of the
    // wallet's view. Should the view be deleted while the dialog runs, the
    // dialog goes with it and must not be deleted a second time. (No path does
    // that today: an unload waits until no modal dialog is open, and the view is
    // deleted with the window only after the application's loop has returned.)
    {
        const std::shared_ptr<CWallet> locked_wallet = std::make_shared<CWallet>(node.context()->chain.get(), "locked", gArgs, CreateMockWalletDatabase());
        locked_wallet->LoadWallet();
        locked_wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        {
            LOCK(locked_wallet->cs_wallet);
            locked_wallet->SetupDescriptorScriptPubKeyMans();
        }
        QVERIFY(locked_wallet->EncryptWallet("passphrase"));
        WalletModel locked_model(interfaces::MakeWallet(context, locked_wallet), clientModel, platformStyle.get());
        QCOMPARE(locked_model.getEncryptionStatus(), WalletModel::Locked);
        auto* doomed_wallet_view = new WalletView(&locked_model, platformStyle.get(), nullptr);
        const QPointer<WalletView> wallet_view_alive(doomed_wallet_view);
        QObject timers;
        bool dialog_was_open{false};
        QTimer::singleShot(0, &timers, [&] {
            dialog_was_open = QApplication::activeModalWidget() != nullptr;
            delete doomed_wallet_view;
        });
        doomed_wallet_view->unlockWallet();
        QVERIFY(dialog_was_open);
        QVERIFY(!wallet_view_alive);
    }

    // Unloading a wallet while its unlock dialog has a child modal on top (such
    // as a bad-passphrase error box) must close the child modal first and only
    // then reject the unlock dialog beneath it.
    {
        const std::shared_ptr<CWallet> locked_wallet = std::make_shared<CWallet>(node.context()->chain.get(), "locked_nested", gArgs, CreateMockWalletDatabase());
        locked_wallet->LoadWallet();
        locked_wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
        {
            LOCK(locked_wallet->cs_wallet);
            locked_wallet->SetupDescriptorScriptPubKeyMans();
        }
        QVERIFY(locked_wallet->EncryptWallet("passphrase"));
        WalletModel locked_model(interfaces::MakeWallet(context, locked_wallet), clientModel, platformStyle.get());
        WalletView locked_view(&locked_model, platformStyle.get(), nullptr);
        QStringList order;
        QObject timers;
        QTimer::singleShot(0, &timers, [&] {
            QWidget* unlock_dlg = QApplication::activeModalWidget();
            QVERIFY(unlock_dlg != nullptr);
            QMessageBox child_box(QMessageBox::Critical, "Unlock failed", "Incorrect passphrase.",
                                  QMessageBox::Ok, unlock_dlg);
            QTimer::singleShot(0, &child_box, [&] {
                QCOMPARE(QApplication::activeModalWidget(), static_cast<QWidget*>(&child_box));
                Q_EMIT locked_model.unload();
            });
            child_box.exec();
            order << "child closed";
            order << (unlock_dlg->isVisible() ? "unlock still open" : "unlock closed first");
        });
        locked_view.unlockWallet();
        order << "unlock returned";
        QCOMPARE(order, (QStringList{"child closed", "unlock still open", "unlock returned"}));

        // Plain unload with no nested modal rejects the unlock dialog directly.
        QTimer::singleShot(0, &timers, [&] {
            QVERIFY(QApplication::activeModalWidget() != nullptr);
            Q_EMIT locked_model.unload();
        });
        locked_view.unlockWallet();
    }

    // Rebinding setModel on SendCoinsDialog and TransactionView disconnects the
    // previous model's destroyed signal, stops timers on setModel(nullptr), and
    // does not leak duplicate timers on repeated setModel calls.
    {
        auto* model_a = new WalletModel(interfaces::MakeWallet(context, wallet), clientModel, platformStyle.get());
        auto* model_b = new WalletModel(interfaces::MakeWallet(context, wallet), clientModel, platformStyle.get());
        {
            SendCoinsDialog rebind_send(platformStyle.get());
            rebind_send.setModel(model_a);
            QTimer* size_timer = rebind_send.findChild<QTimer*>("sizeTimer");
            QVERIFY(size_timer);
            size_timer->start(60000);
            QVERIFY(size_timer->isActive());

            rebind_send.setModel(nullptr);
            QVERIFY(!size_timer->isActive());

            rebind_send.setModel(model_a);
            rebind_send.setModel(model_b);
            size_timer->start(60000);
            QVERIFY(size_timer->isActive());

            // Destroying the previous model must not stop the timer bound to model_b.
            delete model_a;
            model_a = nullptr;
            QVERIFY(size_timer->isActive());

            rebind_send.setModel(nullptr);
            QVERIFY(!size_timer->isActive());
        }

        model_a = new WalletModel(interfaces::MakeWallet(context, wallet), clientModel, platformStyle.get());
        {
            TransactionView rebind_tx(platformStyle.get());
            rebind_tx.setModel(model_a);
            QTimer* asset_refresh = rebind_tx.findChild<QTimer*>("assetRefreshTimer");
            QTimer* asset_name_refresh = rebind_tx.findChild<QTimer*>("assetNameRefreshTimer");
            QVERIFY(asset_refresh && asset_name_refresh);
            QVERIFY(asset_name_refresh->isActive());
            const int timers_after_first = rebind_tx.findChildren<QTimer*>().size();

            rebind_tx.setModel(model_b);
            QCOMPARE(rebind_tx.findChildren<QTimer*>().size(), timers_after_first);
            QVERIFY(asset_name_refresh->isActive());

            // Destroying the previous model must not stop timers bound to model_b.
            delete model_a;
            model_a = nullptr;
            QVERIFY(asset_name_refresh->isActive());

            rebind_tx.setModel(nullptr);
            QVERIFY(!asset_refresh->isActive());
            QVERIFY(!asset_name_refresh->isActive());
        }
        delete model_b;
    }

    // Check current balance on OverviewPage: one row per asset, and the chain's own
    // coin shows the wallet's balance in its Available column. (labelBalance is still
    // in the form but nothing writes it since the page became a table.)
    OverviewPage overviewPage(platformStyle.get());
    overviewPage.setWalletModel(&walletModel);
    QTableWidget* assets = overviewPage.findChild<QTableWidget*>("assetBalances");
    QVERIFY2(assets, "no asset table on the overview");
    int available_col = -1;
    for (int col = 0; col < assets->columnCount(); ++col) {
        if (assets->horizontalHeaderItem(col) && assets->horizontalHeaderItem(col)->text() == QObject::tr("Available")) available_col = col;
    }
    QVERIFY2(available_col >= 0, "no Available column on the overview");
    int unit = walletModel.getOptionsModel()->getDisplayUnit();
    CAmount balance = valueFor(walletModel.wallet().getBalance(), ::policyAsset);
    const QString balanceComparison = GUIUtil::formatAssetAmount(::policyAsset, balance, unit, BitcoinUnits::SeparatorStyle::ALWAYS, false);
    QStringList shown;
    for (int row = 0; row < assets->rowCount(); ++row) {
        if (QTableWidgetItem* cell = assets->item(row, available_col)) shown << cell->text().trimmed();
    }
    QVERIFY2(shown.contains(balanceComparison), qPrintable("no row shows " + balanceComparison + "; rows show: " + shown.join(", ")));

    // A successful Bitcoin scan that lands after shutdown has deleted the wallet's
    // model (the page outlives it, and its result is queued to it) reads nothing of
    // that model, although its amount differs from the one shown.
    {
        auto* late_model = new WalletModel(interfaces::MakeWallet(context, wallet), clientModel, platformStyle.get());
        OverviewPage late_page(platformStyle.get());
        late_page.setWalletModel(late_model);
        delete late_model;
        const bool delivered = QMetaObject::invokeMethod(&late_page, "onBtcScanResult", Qt::DirectConnection,
            Q_ARG(bool, true), Q_ARG(QString, QString()), Q_ARG(CAmount, 12345), Q_ARG(int, 1), Q_ARG(int, 100),
            Q_ARG(QList<GUIUtil::ParentChainUtxo>, QList<GUIUtil::ParentChainUtxo>()));
        QVERIFY(delivered);
    }

    // A scan that lands while the model lives sends the Bitcoin history to read
    // the wallet's recorded sends on a thread of its own; when that answer is
    // applied, shutdown may have deleted the model, and with it the wallet's
    // transaction table, which the history is joined with on the page. Applying
    // it then must read nothing of either.
    {
        auto* late_model = new WalletModel(interfaces::MakeWallet(context, wallet), clientModel, platformStyle.get());
        OverviewPage late_page(platformStyle.get());
        late_page.setWalletModel(late_model);
        auto* history = late_page.findChild<ParentChainTxModel*>();
        QVERIFY(history);
        QSignalSpy applied(history, &ParentChainTxModel::sendsApplied);
        GUIUtil::ParentChainUtxo utxo;
        utxo.txid = QString(64, '1');
        utxo.amount = "0.00012345";
        utxo.confirmations = 1;
        utxo.time = 1700000000;
        utxo.address = "tb1qexample";
        const bool delivered = QMetaObject::invokeMethod(&late_page, "onBtcScanResult", Qt::DirectConnection,
            Q_ARG(bool, true), Q_ARG(QString, QString()), Q_ARG(CAmount, 12345), Q_ARG(int, 1), Q_ARG(int, 100),
            Q_ARG(QList<GUIUtil::ParentChainUtxo>, QList<GUIUtil::ParentChainUtxo>{utxo}));
        QVERIFY(delivered);
        delete late_model;
        // However long the read takes, its answer is applied before this goes on.
        QVERIFY(applied.wait(60000));
    }

    // The Overview's recent activity joins the wallet's history with the Bitcoin
    // rows. Shutdown deletes the wallet's model, and with it that history, while
    // the page lives on: the history leaves the join first, and the join then
    // counts the Bitcoin rows alone, reading nothing of a table that is gone.
    {
        auto* late_model = new WalletModel(interfaces::MakeWallet(context, wallet), clientModel, platformStyle.get());
        OverviewPage late_page(platformStyle.get());
        late_page.setWalletModel(late_model);
        auto* joined = late_page.findChild<QConcatenateTablesProxyModel*>();
        QVERIFY(joined);
        ParentChainTxModel* bitcoin_rows = late_page.parentChainTxModel();
        QVERIFY(bitcoin_rows);
        const int wallet_rows = late_model->getTransactionTableModel()->rowCount({});
        QVERIFY(wallet_rows > 0);
        QCOMPARE(joined->rowCount(), wallet_rows + bitcoin_rows->rowCount());
        delete late_model;
        QCOMPARE(joined->rowCount(), bitcoin_rows->rowCount());
    }

    // Rebinding the Overview lets go of the model bound before. Unbound, the page
    // runs no status timer, keeps no join and lists nothing. Bound to model_b after
    // model_a, it keeps one join, of model_b's history, and deleting model_a then
    // neither stops the timer nor reaches that join.
    {
        auto* model_a = new WalletModel(interfaces::MakeWallet(context, wallet), clientModel, platformStyle.get());
        auto* model_b = new WalletModel(interfaces::MakeWallet(context, wallet), clientModel, platformStyle.get());
        OverviewPage rebind_page(platformStyle.get());
        QTimer* status_timer = rebind_page.findChild<QTimer*>("seqStatusTimer");
        QVERIFY(status_timer);
        auto* recent_list = rebind_page.findChild<QListView*>("listTransactions");
        QVERIFY(recent_list);
        ParentChainTxModel* bitcoin_rows = rebind_page.parentChainTxModel();
        QVERIFY(bitcoin_rows);

        rebind_page.setWalletModel(model_a);
        QVERIFY(status_timer->isActive());
        QCOMPARE(rebind_page.findChildren<QConcatenateTablesProxyModel*>().size(), 1);
        QVERIFY(recent_list->model());

        rebind_page.setWalletModel(nullptr);
        QVERIFY(!status_timer->isActive());
        QVERIFY(rebind_page.findChildren<QConcatenateTablesProxyModel*>().isEmpty());
        QVERIFY(!recent_list->model());

        rebind_page.setWalletModel(model_a);
        rebind_page.setWalletModel(model_b);
        QVERIFY(status_timer->isActive());
        const QList<QConcatenateTablesProxyModel*> joins = rebind_page.findChildren<QConcatenateTablesProxyModel*>();
        QCOMPARE(joins.size(), 1);
        QConcatenateTablesProxyModel* joined = joins.first();
        const int wallet_rows = model_b->getTransactionTableModel()->rowCount({});
        QVERIFY(wallet_rows > 0);
        QCOMPARE(joined->rowCount(), wallet_rows + bitcoin_rows->rowCount());

        delete model_a;
        model_a = nullptr;
        QVERIFY(status_timer->isActive());
        QCOMPARE(joined->rowCount(), wallet_rows + bitcoin_rows->rowCount());
        QVERIFY(recent_list->model());

        rebind_page.setWalletModel(nullptr);
        QVERIFY(!status_timer->isActive());
        QVERIFY(rebind_page.findChildren<QConcatenateTablesProxyModel*>().isEmpty());
        delete model_b;
    }

    // The Bitcoin fee panel's estimate arrives after the question was asked. It
    // raises the rate only while Recommended is selected and the spin still
    // holds what it held when asked; a Custom rate (even at 1 sat/vB), a lower
    // estimate, a stale generation after setModel, or a reply after model
    // destruction must not change the spin. Also exercise refreshBtcFeeHint()
    // and joinBtcFeeHint() teardown paths.
    {
        SendCoinsDialog fee_send(platformStyle.get());
        fee_send.setModel(&walletModel);
        auto* recommended = fee_send.findChild<QRadioButton*>("btcFeeRecommended");
        auto* custom = fee_send.findChild<QRadioButton*>("btcFeeCustom");
        auto* spin = fee_send.findChild<QSpinBox*>("btcFeeRate");
        QVERIFY(recommended && custom && spin);

        // User edited spin while request was in flight (edit_gen was 0, now 1): stay at 5.
        recommended->setChecked(true);
        spin->setValue(5);
        QVERIFY(QMetaObject::invokeMethod(&fee_send, "applyBtcFeeHint", Qt::DirectConnection,
                                          Q_ARG(int, 40), Q_ARG(bool, true), Q_ARG(quint64, 0), Q_ARG(quint64, 1)));
        QCOMPARE(spin->value(), 5);

        // Unchanged spin (matching edit_gen=1) under Recommended with higher estimate: raise to 40
        // without bumping edit_gen (QSignalBlocker).
        QVERIFY(QMetaObject::invokeMethod(&fee_send, "applyBtcFeeHint", Qt::DirectConnection,
                                          Q_ARG(int, 40), Q_ARG(bool, true), Q_ARG(quint64, 1), Q_ARG(quint64, 1)));
        QCOMPARE(spin->value(), 40);

        // Lower estimate than current spin: never lower.
        QVERIFY(QMetaObject::invokeMethod(&fee_send, "applyBtcFeeHint", Qt::DirectConnection,
                                          Q_ARG(int, 10), Q_ARG(bool, true), Q_ARG(quint64, 1), Q_ARG(quint64, 1)));
        QCOMPARE(spin->value(), 40);

        // Custom checked at 1 sat/vB (matching edit_gen=2): higher estimate must NOT overwrite it.
        custom->setChecked(true);
        spin->setValue(1);
        QVERIFY(QMetaObject::invokeMethod(&fee_send, "applyBtcFeeHint", Qt::DirectConnection,
                                          Q_ARG(int, 40), Q_ARG(bool, true), Q_ARG(quint64, 2), Q_ARG(quint64, 1)));
        QCOMPARE(spin->value(), 1);

        // Model replacement bumps generation: stale gen=1 reply ignored, current gen=2 applied.
        auto* second_model = new WalletModel(interfaces::MakeWallet(context, wallet), clientModel, platformStyle.get());
        fee_send.setModel(second_model);
        recommended->setChecked(true);
        spin->setValue(2);
        QVERIFY(QMetaObject::invokeMethod(&fee_send, "applyBtcFeeHint", Qt::DirectConnection,
                                          Q_ARG(int, 50), Q_ARG(bool, true), Q_ARG(quint64, 3), Q_ARG(quint64, 1)));
        QCOMPARE(spin->value(), 2);
        QVERIFY(QMetaObject::invokeMethod(&fee_send, "applyBtcFeeHint", Qt::DirectConnection,
                                          Q_ARG(int, 50), Q_ARG(bool, true), Q_ARG(quint64, 3), Q_ARG(quint64, 2)));
        QCOMPARE(spin->value(), 50);

        // Failed reply (rate == 0) resets the Recommended label.
        QVERIFY(QMetaObject::invokeMethod(&fee_send, "applyBtcFeeHint", Qt::DirectConnection,
                                          Q_ARG(int, 0), Q_ARG(bool, false), Q_ARG(quint64, 3), Q_ARG(quint64, 2)));
        QCOMPARE(recommended->text(), QObject::tr("Recommended"));

        // Reply after model is destroyed: ignored.
        spin->setValue(3);
        delete second_model;
        QVERIFY(QMetaObject::invokeMethod(&fee_send, "applyBtcFeeHint", Qt::DirectConnection,
                                          Q_ARG(int, 60), Q_ARG(bool, true), Q_ARG(quint64, 4), Q_ARG(quint64, 2)));
        QCOMPARE(spin->value(), 3);

        // Exercise real refreshBtcFeeHint() worker thread + teardown via
        // ~SendCoinsDialog, WalletModel::destroyed, and setModel replacement.
        {
            SendCoinsDialog dtor_send(platformStyle.get());
            dtor_send.setModel(&walletModel);
            QVERIFY(QMetaObject::invokeMethod(&dtor_send, "refreshBtcFeeHint", Qt::DirectConnection));
        }
        {
            auto* transient_model = new WalletModel(interfaces::MakeWallet(context, wallet), clientModel, platformStyle.get());
            SendCoinsDialog model_dtor_send(platformStyle.get());
            model_dtor_send.setModel(transient_model);
            QVERIFY(QMetaObject::invokeMethod(&model_dtor_send, "refreshBtcFeeHint", Qt::DirectConnection));
            delete transient_model;
            QTest::qWait(50);
        }
        {
            SendCoinsDialog replace_send(platformStyle.get());
            replace_send.setModel(&walletModel);
            QVERIFY(QMetaObject::invokeMethod(&replace_send, "refreshBtcFeeHint", Qt::DirectConnection));
            replace_send.setModel(nullptr);
            QTest::qWait(50);
        }

        // End-to-end Bitcoin fee hint + trySendParentBtc checks via intercepted executeRpc:
        // 1) trySendParentBtc passes the confirmed Custom rate (and confirmed Recommended rate)
        //    to the broadcast sendbtctoaddress RPC (never null), and labels custom rate honestly.
        // 2) User editing m_btc_fee_spin 1 -> 5 -> 1 while a hint is in flight bumps
        //    m_btc_fee_edit_gen and stops the stale hint from overwriting 1.
        // 3) Failed reply (rate == 0) resets m_btc_fee_recommended back to "Recommended".
        // 4) Real in-flight refreshBtcFeeHint() worker stalled inside executeRpc lets a GUI
        //    QTimer fire while the worker is still blocked, and tears down cleanly when joined.
        {
            struct RecordedRpc {
                std::string command;
                UniValue params;
            };
            std::mutex rpc_mu;
            std::condition_variable rpc_cv;
            std::vector<RecordedRpc> calls;
            bool block_hint{false};
            bool hint_entered{false};
            bool release_hint{false};
            bool fail_hint{false};
            int mock_hint_rate{40};
            std::atomic<bool> worker_finished{false};

            RpcInterceptingNode intercept_node(node, [&](const std::string& command, const UniValue& params, const std::string& uri) -> UniValue {
                if (command == "sendbtctoaddress") {
                    {
                        std::lock_guard<std::mutex> lock(rpc_mu);
                        calls.push_back({command, params});
                    }
                    const bool estimate_only = params.size() > 4 && params[4].isBool() && params[4].get_bool();
                    UniValue out(UniValue::VOBJ);
                    const int64_t used_rate = (params.size() > 2 && params[2].isNum()) ? params[2].get_int64() : 17;
                    out.pushKV("fee", 0.0001);
                    out.pushKV("inputs", 1);
                    out.pushKV("fee_rate", used_rate);
                    if (!estimate_only) {
                        out.pushKV("txid", std::string(64, 'a'));
                    }
                    return out;
                }
                if (command == "getbtcfeerate") {
                    std::unique_lock<std::mutex> lock(rpc_mu);
                    if (block_hint) {
                        hint_entered = true;
                        rpc_cv.notify_all();
                        rpc_cv.wait(lock, [&] { return release_hint; });
                    }
                    const bool should_fail = fail_hint;
                    const int rate_to_return = mock_hint_rate;
                    lock.unlock();
                    worker_finished.store(true);
                    if (should_fail) throw std::runtime_error("mock parent unreachable");
                    UniValue out(UniValue::VOBJ);
                    out.pushKV("sat_vb", rate_to_return);
                    out.pushKV("estimated", true);
                    return out;
                }
                return node.executeRpc(command, params, uri);
            });
            ClientModel intercept_client(intercept_node, &optionsModel);
            WalletModel intercept_wallet(interfaces::MakeWallet(context, wallet), intercept_client, platformStyle.get());

            // (1) trySendParentBtc: Custom rate (42 sat/vB) and Recommended rate (17 sat/vB).
            // TestGUI runs in Bitcoin-mode regtest where ::policyAsset is null; give it a
            // non-null policy asset for this scope so GUIUtil::isParentBtc() engages.
            {
                const CAsset saved_policy = ::policyAsset;
                ::policyAsset = CAsset(uint256::ONE);
                const auto restore_policy = qScopeGuard([&] { ::policyAsset = saved_policy; });

                SendCoinsDialog btc_send(platformStyle.get());
                btc_send.setModel(&intercept_wallet);
                auto* rec_btn = btc_send.findChild<QRadioButton*>("btcFeeRecommended");
                auto* cust_btn = btc_send.findChild<QRadioButton*>("btcFeeCustom");
                auto* rate_spin = btc_send.findChild<QSpinBox*>("btcFeeRate");
                QVERIFY(rec_btn && cust_btn && rate_spin);

                auto run_btc_send = [&](bool use_custom, int custom_val, QString& confirm_text_out) {
                    {
                        std::lock_guard<std::mutex> lock(rpc_mu);
                        calls.clear();
                    }
                    QVBoxLayout* entries = btc_send.findChild<QVBoxLayout*>("entries");
                    SendCoinsEntry* entry = qobject_cast<SendCoinsEntry*>(entries->itemAt(0)->widget());
                    entry->findChild<QValidatedLineEdit*>("payTo")->setText(QString::fromStdString(EncodeDestination(WitnessV0KeyHash(PKHash()))));
                    auto* amount_field = entry->findChild<BitcoinAmountField*>("payAmount");
                    amount_field->setAllowedAssets({::policyAsset, GUIUtil::parentBtcAsset()});
                    amount_field->setFullValue(GUIUtil::parentBtcAsset(), 1 * COIN);
                    if (use_custom) {
                        cust_btn->setChecked(true);
                        rate_spin->setValue(custom_val);
                    } else {
                        rec_btn->setChecked(true);
                    }

                    // Dismiss confirmation ("Send") and subsequent "Bitcoin sent" info box.
                    QObject timers;
                    QTimer* dismiss_timer = new QTimer(&timers);
                    dismiss_timer->setInterval(10);
                    QObject::connect(dismiss_timer, &QTimer::timeout, &timers, [&]() {
                        for (QWidget* w : QApplication::topLevelWidgets()) {
                            if (w->inherits("SendConfirmationDialog")) {
                                auto* dlg = qobject_cast<SendConfirmationDialog*>(w);
                                if (dlg && dlg->isVisible()) {
                                    confirm_text_out = dlg->text();
                                    QAbstractButton* yes = dlg->button(QMessageBox::Yes);
                                    yes->setEnabled(true);
                                    yes->click();
                                }
                            } else if (auto* box = qobject_cast<QMessageBox*>(w)) {
                                if (box->isVisible() && box->windowTitle() == QObject::tr("Bitcoin sent")) {
                                    box->accept();
                                }
                            }
                        }
                    });
                    dismiss_timer->start();
                    QVERIFY(QMetaObject::invokeMethod(&btc_send, "sendButtonClicked", Qt::DirectConnection, Q_ARG(bool, false)));
                    dismiss_timer->stop();
                };

                // Custom 42 sat/vB
                QString custom_confirm;
                run_btc_send(/*use_custom=*/true, 42, custom_confirm);
                QCOMPARE(calls.size(), size_t{2});
                QVERIFY2(custom_confirm.contains(QStringLiteral("42 sat/vB, your custom rate")),
                         qPrintable("unexpected custom confirm text: " + custom_confirm));
                QVERIFY(calls[0].params[2].isNum());
                QCOMPARE(calls[0].params[2].get_int64(), int64_t{42});
                QVERIFY2(calls[1].params[2].isNum(), "broadcast sendbtctoaddress passed null instead of confirmed custom fee_rate");
                QCOMPARE(calls[1].params[2].get_int64(), int64_t{42});

                // Recommended (estimate returns 17 sat/vB -> broadcast must pass 17, not null)
                QString rec_confirm;
                run_btc_send(/*use_custom=*/false, 0, rec_confirm);
                QCOMPARE(calls.size(), size_t{2});
                QVERIFY2(rec_confirm.contains(QStringLiteral("17 sat/vB, the parent chain's estimate")),
                         qPrintable("unexpected recommended confirm text: " + rec_confirm));
                QVERIFY(calls[0].params[2].isNull());
                QVERIFY2(calls[1].params[2].isNum(), "broadcast sendbtctoaddress passed null instead of confirmed estimated fee_rate");
                QCOMPARE(calls[1].params[2].get_int64(), int64_t{17});
            }

            // (2) In-flight hint stalled in executeRpc: GUI QTimer fires while worker is blocked,
            //     user editing spin 1 -> 5 -> 1 prevents stale hint (40) from overwriting 1,
            //     and teardown joins cleanly.
            {
                SendCoinsDialog stalled_send(platformStyle.get());
                stalled_send.setModel(&intercept_wallet);
                auto* rec_btn = stalled_send.findChild<QRadioButton*>("btcFeeRecommended");
                auto* rate_spin = stalled_send.findChild<QSpinBox*>("btcFeeRate");
                QVERIFY(rec_btn && rate_spin);
                rec_btn->setChecked(true);
                rate_spin->setValue(1);

                {
                    std::lock_guard<std::mutex> lock(rpc_mu);
                    block_hint = true;
                    hint_entered = false;
                    release_hint = false;
                    fail_hint = false;
                    mock_hint_rate = 40;
                    worker_finished.store(false);
                }
                const auto unblock_guard = qScopeGuard([&] {
                    std::lock_guard<std::mutex> lock(rpc_mu);
                    release_hint = true;
                    rpc_cv.notify_all();
                });

                QVERIFY(QMetaObject::invokeMethod(&stalled_send, "refreshBtcFeeHint", Qt::DirectConnection));
                {
                    std::unique_lock<std::mutex> lock(rpc_mu);
                    QVERIFY(rpc_cv.wait_for(lock, std::chrono::seconds{5}, [&] { return hint_entered; }));
                }

                // Prove GUI event loop stays responsive while worker is stalled in executeRpc.
                bool gui_timer_fired{false};
                QObject timer_owner;
                QTimer::singleShot(10, &timer_owner, [&] {
                    QVERIFY2(!worker_finished.load(), "worker finished before GUI timer ran");
                    gui_timer_fired = true;
                });
                QTRY_VERIFY_WITH_TIMEOUT(gui_timer_fired, 2000);
                QVERIFY(!worker_finished.load());

                // User edits spin 1 -> 5 -> 1 while the hint is in flight.
                rate_spin->setValue(5);
                rate_spin->setValue(1);

                // Release worker; wait for queued applyBtcFeeHint to update label.
                {
                    std::lock_guard<std::mutex> lock(rpc_mu);
                    release_hint = true;
                    rpc_cv.notify_all();
                }
                QTRY_VERIFY_WITH_TIMEOUT(rec_btn->text().contains(QStringLiteral("40 sat/vB")), 5000);
                QCOMPARE(rate_spin->value(), 1);

                // (3) Failed reply (rate == 0) must reset label back to "Recommended".
                {
                    std::lock_guard<std::mutex> lock(rpc_mu);
                    block_hint = false;
                    fail_hint = true;
                }
                QVERIFY(QMetaObject::invokeMethod(&stalled_send, "refreshBtcFeeHint", Qt::DirectConnection));
                QTRY_COMPARE_WITH_TIMEOUT(rec_btn->text(), QObject::tr("Recommended"), 5000);
            }

            // (4) Teardown while a real refreshBtcFeeHint() worker is still stalled inside executeRpc.
            {
                std::thread releaser;
                const auto join_releaser = qScopeGuard([&] {
                    if (releaser.joinable()) releaser.join();
                });
                {
                    SendCoinsDialog teardown_send(platformStyle.get());
                    teardown_send.setModel(&intercept_wallet);
                    {
                        std::lock_guard<std::mutex> lock(rpc_mu);
                        block_hint = true;
                        hint_entered = false;
                        release_hint = false;
                        fail_hint = false;
                        mock_hint_rate = 33;
                        worker_finished.store(false);
                    }
                    QVERIFY(QMetaObject::invokeMethod(&teardown_send, "refreshBtcFeeHint", Qt::DirectConnection));
                    {
                        std::unique_lock<std::mutex> lock(rpc_mu);
                        QVERIFY(rpc_cv.wait_for(lock, std::chrono::seconds{5}, [&] { return hint_entered; }));
                    }
                    // Release the stalled worker shortly after ~SendCoinsDialog() begins joining it.
                    releaser = std::thread([&] {
                        std::this_thread::sleep_for(std::chrono::milliseconds{30});
                        std::lock_guard<std::mutex> lock(rpc_mu);
                        release_hint = true;
                        rpc_cv.notify_all();
                    });
                }
                QVERIFY(worker_finished.load());
                QTest::qWait(50);
            }
        }
    }

    // Check Request Payment button
    ReceiveCoinsDialog receiveCoinsDialog(platformStyle.get());
    receiveCoinsDialog.setModel(&walletModel);
    RecentRequestsTableModel* requestTableModel = walletModel.getRecentRequestsTableModel();

    // Label input
    QLineEdit* labelInput = receiveCoinsDialog.findChild<QLineEdit*>("reqLabel");
    labelInput->setText("TEST_LABEL_1");

    // Amount input
    BitcoinAmountField* amountInput = receiveCoinsDialog.findChild<BitcoinAmountField*>("reqAmount");
    amountInput->setValue(1);

    // Message input
    QLineEdit* messageInput = receiveCoinsDialog.findChild<QLineEdit*>("reqMessage");
    messageInput->setText("TEST_MESSAGE_1");
    int initialRowCount = requestTableModel->rowCount({});
    QPushButton* requestPaymentButton = receiveCoinsDialog.findChild<QPushButton*>("receiveButton");
    requestPaymentButton->click();
    /* URI are disabled for Elements-QT
    QString address;
    for (QWidget* widget : QApplication::topLevelWidgets()) {
        if (widget->inherits("ReceiveRequestDialog")) {

            ReceiveRequestDialog* receiveRequestDialog = qobject_cast<ReceiveRequestDialog*>(widget);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("payment_header")->text(), QString("Payment information"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("uri_tag")->text(), QString("URI:"));
            QString uri = receiveRequestDialog->QObject::findChild<QLabel*>("uri_content")->text();
            QCOMPARE(uri.count("bitcoin:"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("address_tag")->text(), QString("Address:"));
            QVERIFY(address.isEmpty());
            address = receiveRequestDialog->QObject::findChild<QLabel*>("address_content")->text();
            QVERIFY(!address.isEmpty());

            QCOMPARE(uri.count("amount=0.00000001"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("amount_tag")->text(), QString("Amount:"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("amount_content")->text(), QString::fromStdString("0.00000001 " + CURRENCY_UNIT));

            QCOMPARE(uri.count("label=TEST_LABEL_1"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("label_tag")->text(), QString("Label:"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("label_content")->text(), QString("TEST_LABEL_1"));

            QCOMPARE(uri.count("message=TEST_MESSAGE_1"), 2);
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("message_tag")->text(), QString("Message:"));
            QCOMPARE(receiveRequestDialog->QObject::findChild<QLabel*>("message_content")->text(), QString("TEST_MESSAGE_1"));
        }
    }
    */

    // Clear button
    QPushButton* clearButton = receiveCoinsDialog.findChild<QPushButton*>("clearButton");
    clearButton->click();
    QCOMPARE(labelInput->text(), QString(""));
    QCOMPARE(amountInput->value(), CAmount(0));
    QCOMPARE(messageInput->text(), QString(""));

    // Check addition to history
    int currentRowCount = requestTableModel->rowCount({});
    QCOMPARE(currentRowCount, initialRowCount+1);

    // Check addition to wallet
    std::vector<std::string> requests = walletModel.wallet().getAddressReceiveRequests();
    QCOMPARE(requests.size(), size_t{1});
    RecentRequestEntry entry;
    CDataStream{MakeUCharSpan(requests[0]), SER_DISK, CLIENT_VERSION} >> entry;
    QCOMPARE(entry.nVersion, int{1});
    QCOMPARE(entry.id, int64_t{1});
    QVERIFY(entry.date.isValid());
    //QCOMPARE(entry.recipient.address, address); ELEMENTS: URI are disabled
    QCOMPARE(entry.recipient.label, QString{"TEST_LABEL_1"});
    QCOMPARE(entry.recipient.amount, CAmount{1});
    QCOMPARE(entry.recipient.message, QString{"TEST_MESSAGE_1"});
    QCOMPARE(entry.recipient.sPaymentRequest, std::string{});
    QCOMPARE(entry.recipient.authenticatedMerchant, QString{});

    // ReceiveCoinsDialog context menu must be a non-modal popup (no nested
    // exec() loop where an unload or stop can delete the dialog under exec()),
    // and its copy/edit slots must do nothing after the wallet model is gone.
    {
        auto* doomed_receive = new ReceiveCoinsDialog(platformStyle.get());
        const QPointer<ReceiveCoinsDialog> receive_alive(doomed_receive);
        doomed_receive->setModel(&walletModel);
        QTableView* doomed_table = doomed_receive->findChild<QTableView*>("recentRequestsView");
        QVERIFY(doomed_table && doomed_table->model()->rowCount({}) > 0);
        doomed_table->selectRow(0);
        bool timer_ran_inside_show_menu{false};
        QObject timers;
        QTimer::singleShot(0, &timers, [&] {
            timer_ran_inside_show_menu = true;
            delete doomed_receive;
        });
        QVERIFY(QMetaObject::invokeMethod(doomed_receive, "showMenu", Qt::DirectConnection, Q_ARG(QPoint, QPoint{})));
        QVERIFY2(!timer_ran_inside_show_menu, "ReceiveCoinsDialog::showMenu ran a nested event loop");
        QTest::qWait(50);
        QVERIFY(!receive_alive);

        auto* late_model = new WalletModel(interfaces::MakeWallet(context, wallet), clientModel, platformStyle.get());
        ReceiveCoinsDialog late_receive(platformStyle.get());
        late_receive.setModel(late_model);
        QTableView* late_table = late_receive.findChild<QTableView*>("recentRequestsView");
        QVERIFY(late_table && late_table->model()->rowCount({}) > 0);
        late_table->selectRow(0);
        delete late_model;
        QVERIFY(QMetaObject::invokeMethod(&late_receive, "copyAddress", Qt::DirectConnection));
        QVERIFY(QMetaObject::invokeMethod(&late_receive, "copyLabel", Qt::DirectConnection));
        QVERIFY(QMetaObject::invokeMethod(&late_receive, "copyMessage", Qt::DirectConnection));
        QVERIFY(QMetaObject::invokeMethod(&late_receive, "copyAmount", Qt::DirectConnection));
        QVERIFY(QMetaObject::invokeMethod(&late_receive, "editLabel", Qt::DirectConnection));
    }

    // Check Remove button
    QTableView* table = receiveCoinsDialog.findChild<QTableView*>("recentRequestsView");
    table->selectRow(currentRowCount-1);
    QPushButton* removeRequestButton = receiveCoinsDialog.findChild<QPushButton*>("removeRequestButton");
    removeRequestButton->click();
    QCOMPARE(requestTableModel->rowCount({}), currentRowCount-1);

    // Check removal from wallet
    QCOMPARE(walletModel.wallet().getAddressReceiveRequests().size(), size_t{0});

    TestLoadWhileGuiTakesWalletsLock(node, clientModel, platformStyle.get());
    TestUnloadOvertakenByCloseAll(node, clientModel, platformStyle.get());
    TestRemoveAndDeleteWalletUnknownAndDuplicate(node, clientModel, platformStyle.get(), context, wallet);
    TestReceiveFailureDialogDeletion(node, clientModel, platformStyle.get(), context);
    TestCloseWalletModalDeletion(node, clientModel, platformStyle.get());
    TestCloseAllWalletsModalDeletion(node, clientModel, platformStyle.get());
    TestBumpFeeModelDeletion(wallet, sendCoinsDialog, clientModel, platformStyle.get(), context);
    TestSendCoinsModalDeletion(walletModel, platformStyle.get());
    TestGotoLoadPsbtModelDeletion(clientModel, platformStyle.get(), context, wallet);
    TestSendDialogDeletionAcrossUnlock(node, clientModel, platformStyle.get(), context);
}

} // namespace

void WalletTests::walletTests()
{
#ifdef Q_OS_MAC
    if (QApplication::platformName() == "minimal") {
        // Disable for mac on "minimal" platform to avoid crashes inside the Qt
        // framework when it tries to look up unimplemented cocoa functions,
        // and fails to handle returned nulls
        // (https://bugreports.qt.io/browse/QTBUG-49686).
        QWARN("Skipping WalletTests on mac build with 'minimal' platform set due to Qt bugs. To run AppTests, invoke "
              "with 'QT_QPA_PLATFORM=cocoa test_bitcoin-qt' on mac, or else use a linux or windows build.");
        return;
    }
#endif
    TestGUI(m_node);
}
