// Copyright (c) 2015-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/wallettests.h>
#include <qt/test/util.h>

#include <interfaces/chain.h>
#include <interfaces/node.h>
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
#include <interfaces/handler.h>
#include <key_io.h>
#include <policy/policy.h>
#include <psbt.h>
#include <test/util/setup_common.h>
#include <validation.h>
#include <wallet/wallet.h>
#include <qt/overviewpage.h>
#include <qt/receivecoinsdialog.h>
#include <qt/recentrequeststablemodel.h>
#include <qt/receiverequestdialog.h>
#include <qt/replacetxdialog.h>
#include <qt/feeselectionwidget.h>
#include <qt/guiutil.h>
#include <qt/walletframe.h>
#include <qt/walletview.h>
#include <qt/parentchaintxmodel.h>

#include <chrono>
#include <memory>
#include <thread>
#include <algorithm>
#include <atomic>
#include <type_traits>

#include <QAbstractButton>
#include <QAction>
#include <QApplication>
#include <QCheckBox>
#include <QFile>
#include <QFileDialog>
#include <QMessageBox>
#include <QPushButton>
#include <QPointer>
#include <QScrollArea>
#include <QScrollBar>
#include <QLineEdit>
#include <QScopeGuard>
#include <QSignalSpy>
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
//! The node announces a loaded wallet while it holds its wallets lock, and the
//! GUI thread takes that lock too: the Assets page's wallet RPCs do, while a
//! wallet's view is built. Here the GUI thread, handling the first wallet's
//! walletAdded, starts loading a second wallet and takes the lock while that
//! one's announcement is under way. Nothing in the announcement may wait for the
//! GUI thread then, or neither ever goes on (QTEST_FUNCTION_TIMEOUT ends it).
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

void TestLoadWhileGuiTakesWalletsLock(interfaces::Node& node, ClientModel& clientModel, const PlatformStyle* platformStyle)
{
    std::atomic<bool> second_announced{false};
    // Registered before the controller's own hook, so it runs first in each
    // announcement, with the lock already held.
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
