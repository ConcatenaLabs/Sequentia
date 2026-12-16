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
#include <key_io.h>
#include <policy/feerate.h>
#include <policy/policy.h>
#include <test/util/setup_common.h>
#include <univalue.h>
#include <validation.h>
#include <wallet/wallet.h>
#include <qt/overviewpage.h>
#include <qt/receivecoinsdialog.h>
#include <qt/recentrequeststablemodel.h>
#include <qt/receiverequestdialog.h>
#include <qt/replacetxdialog.h>
#include <qt/guiutil.h>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <memory>
#include <mutex>
#include <thread>
#include <vector>

#include <QAbstractButton>
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QMessageBox>
#include <QPushButton>
#include <QRadioButton>
#include <QScopeGuard>
#include <QSpinBox>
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
    QCOMPARE(transactionTableModel->rowCount({}), 107);
    QVERIFY(FindTx(*transactionTableModel, txid1).isValid());
    QVERIFY(FindTx(*transactionTableModel, txid2).isValid());

    // Call bumpfee. Test disabled, canceled, enabled, then failing cases.
    BumpFee(transactionView, txid1, true /* expect disabled */, "not BIP 125 replaceable" /* expected error */, false /* cancel */);
    BumpFee(transactionView, txid2, false /* expect disabled */, {} /* expected error */, true /* cancel */);
    BumpFee(transactionView, txid2, false /* expect disabled */, {} /* expected error */, false /* cancel */);
    BumpFee(transactionView, txid2, true /* expect disabled */, "already bumped" /* expected error */, false /* cancel */);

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
        QTest::qWait(2000);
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

    // Check Remove button
    QTableView* table = receiveCoinsDialog.findChild<QTableView*>("recentRequestsView");
    table->selectRow(currentRowCount-1);
    QPushButton* removeRequestButton = receiveCoinsDialog.findChild<QPushButton*>("removeRequestButton");
    removeRequestButton->click();
    QCOMPARE(requestTableModel->rowCount({}), currentRowCount-1);

    // Check removal from wallet
    QCOMPARE(walletModel.wallet().getAddressReceiveRequests().size(), size_t{0});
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
