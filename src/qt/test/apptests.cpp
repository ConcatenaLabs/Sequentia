// Copyright (c) 2018-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/apptests.h>

#include <assetsdir.h>
#include <chainparams.h>
#include <key.h>
#include <qt/bitcoin.h>
#include <qt/bitcoingui.h>
#include <qt/guiconstants.h>
#include <qt/networkstyle.h>
#include <qt/rpcconsole.h>
#include <shutdown.h>
#include <test/util/setup_common.h>
#include <validation.h>

#if defined(HAVE_CONFIG_H)
#include <config/bitcoin-config.h>
#endif

#include <QAbstractButton>
#include <QAction>
#include <QEvent>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QRegularExpression>
#include <QScopedPointer>
#include <QSignalSpy>
#include <QString>
#include <QTest>
#include <QTextEdit>
#include <QTimer>
#include <QtGlobal>
#include <QtTest/QtTestWidgets>
#include <QtTest/QtTestGui>

namespace {
//! Regex find a string group inside of the console output
QString FindInConsole(const QString& output, const QString& pattern)
{
    const QRegularExpression re(pattern);
    return re.match(output).captured(1);
}

//! Call getblockchaininfo RPC and check first field of JSON output.
void TestRpcCommand(RPCConsole* console)
{
    QTextEdit* messagesWidget = console->findChild<QTextEdit*>("messagesWidget");
    QLineEdit* lineEdit = console->findChild<QLineEdit*>("lineEdit");
    QSignalSpy mw_spy(messagesWidget, &QTextEdit::textChanged);
    QVERIFY(mw_spy.isValid());
    QTest::keyClicks(lineEdit, "getblockchaininfo");
    QTest::keyClick(lineEdit, Qt::Key_Return);
    QVERIFY(mw_spy.wait(1000));
    QCOMPARE(mw_spy.count(), 4);
    const QString output = messagesWidget->toPlainText();
    const QString pattern = QStringLiteral("\"chain\": \"(\\w+)\"");
    QCOMPARE(FindInConsole(output, pattern), QString("regtest"));
}
} // namespace

//! Entry point for BitcoinApplication tests.
void AppTests::appTests()
{
#ifdef Q_OS_MAC
    if (QApplication::platformName() == "minimal") {
        // Disable for mac on "minimal" platform to avoid crashes inside the Qt
        // framework when it tries to look up unimplemented cocoa functions,
        // and fails to handle returned nulls
        // (https://bugreports.qt.io/browse/QTBUG-49686).
        QWARN("Skipping AppTests on mac build with 'minimal' platform set due to Qt bugs. To run AppTests, invoke "
              "with 'QT_QPA_PLATFORM=cocoa test_bitcoin-qt' on mac, or else use a linux or windows build.");
        return;
    }
#endif
    fs::create_directories([] {
        BasicTestingSetup test{CBaseChainParams::REGTEST}; // Create a temp data directory to backup the gui settings to
        return gArgs.GetDataDirNet() / "blocks";
    }());

    qRegisterMetaType<interfaces::BlockAndHeaderTipInfo>("interfaces::BlockAndHeaderTipInfo");
    m_app.parameterSetup();
    m_app.createOptionsModel(true /* reset settings */);
    QScopedPointer<const NetworkStyle> style(NetworkStyle::instantiate(Params().NetworkIDString()));
    m_app.setupPlatformStyle();
    m_app.createWindow(style.data());
    connect(&m_app, &BitcoinApplication::windowShown, this, &AppTests::guiTests);
    connect(&m_app, &BitcoinApplication::requestedShutdown, this, [this] { ++m_shutdowns; });
    expectCallback("guiTests");
    m_app.baseInitialize();
    m_app.requestInitialize();
    // The last of the tests (stopTests) stops the application as the platform's
    // Quit does, so this loop ends with the shutdown, not before it.
    QCOMPARE(m_app.exec(), 0);
    QCOMPARE(m_app.getReturnValue(), 0);
    QCOMPARE(m_shutdowns, 1);
    // A second request (the window's Quit after the platform's) does nothing.
    m_app.requestShutdown();
    QCOMPARE(m_shutdowns, 1);

    // Reset global state to avoid interfering with later tests.
    ClearGlobalAssetDir();
    LogInstance().DisconnectTestLogger();
    AbortShutdown();
}

//! Entry point for BitcoinGUI tests.
void AppTests::guiTests(BitcoinGUI* window)
{
    HandleCallback callback{"guiTests", *this};
    connect(window, &BitcoinGUI::consoleShown, this, &AppTests::consoleTests);
    expectCallback("consoleTests");
    QAction* action = window->findChild<QAction*>("openRPCConsoleAction");
    action->activate(QAction::Trigger);
    expectCallback("stopTests");
    QTimer::singleShot(0, this, [this] { stopTests(); });
}

//! The application's shutdown poll: it leaves a person's windows alone until a
//! stop is requested, and a stop requested inside a window's event loop (the
//! platform's Quit) answers that window as a close, then shuts down once.
void AppTests::stopTests()
{
    m_callbacks.erase(m_callbacks.find("stopTests"));
    bool quit_sent{false};
    // However this ends, the application stops, so that appTests' loop returns.
    struct StopAnyway {
        BitcoinApplication& app;
        bool& sent;
        ~StopAnyway() { if (!sent) app.node().startShutdown(); }
    } stop_anyway{m_app, quit_sent};

    // No stop requested: a menu and a box stay open across several polls.
    const auto wait = 5 * SHUTDOWN_POLLING_DELAY;
    QMenu menu;
    menu.addAction("Copy address");
    bool menu_stayed{false};
    QTimer::singleShot(wait, &menu, [&] {
        menu_stayed = menu.isVisible();
        menu.close();
    });
    menu.exec(QPoint(0, 0));
    QVERIFY(menu_stayed);

    QMessageBox box(QMessageBox::Question, "Confirm options reset", "Do you want to proceed?",
                    QMessageBox::Yes | QMessageBox::Cancel);
    bool box_stayed{false};
    QTimer::singleShot(wait, &box, [&] {
        box_stayed = box.isVisible();
        box.button(QMessageBox::Cancel)->click();
    });
    box.exec();
    QVERIFY(box_stayed);
    QCOMPARE(m_shutdowns, 0);

    // The platform's Quit, delivered inside a box's loop: the box is closed, as a
    // person closing it would (Cancel), and the shutdown starts only after it has
    // returned.
    QMessageBox quit_box(QMessageBox::Question, "Confirm options reset", "Do you want to proceed?",
                         QMessageBox::Yes | QMessageBox::Cancel);
    QTimer::singleShot(0, &quit_box, [&] {
        QEvent quit(QEvent::Quit);
        QCoreApplication::sendEvent(&m_app, &quit);
    });
    quit_sent = true;
    const int answer = quit_box.exec();
    QCOMPARE(answer, int(QMessageBox::Cancel));
    QCOMPARE(m_shutdowns, 0);
}

//! Entry point for RPCConsole tests.
void AppTests::consoleTests(RPCConsole* console)
{
    HandleCallback callback{"consoleTests", *this};
    TestRpcCommand(console);
}

//! Destructor to shut down after the last expected callback completes.
AppTests::HandleCallback::~HandleCallback()
{
    auto& callbacks = m_app_tests.m_callbacks;
    auto it = callbacks.find(m_callback);
    assert(it != callbacks.end());
    callbacks.erase(it);
    if (callbacks.empty()) {
        m_app_tests.m_app.quit();
    }
}
