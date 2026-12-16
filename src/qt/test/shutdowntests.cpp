// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/shutdowntests.h>

#include <qt/guiutil.h>

#include <QAbstractButton>
#include <QApplication>
#include <QDialog>
#include <QEventLoop>
#include <QFileDialog>
#include <QInputDialog>
#include <QMenu>
#include <QMessageBox>
#include <QProgressDialog>
#include <QTimer>

#include <functional>

namespace {

//! The shutdown poll, as the application runs it once a shutdown has been
//! requested: every 50 ms here, counting the calls that allowed shutdown.
class Poll
{
public:
    Poll()
    {
        QObject::connect(&m_timer, &QTimer::timeout, [this] {
            ++calls;
            if (GUIUtil::PrepareForShutdown()) ++ready;
        });
        m_timer.start(50);
    }
    int calls{0};
    int ready{0};

private:
    QTimer m_timer;
};

//! Runs `body` from inside an event loop, as the application's code runs from
//! inside the main one, so that a dialog's own loop is a nested one.
void InMainLoop(const std::function<void()>& body)
{
    QEventLoop main;
    QTimer::singleShot(0, &main, [&] {
        body();
        main.quit();
    });
    main.exec();
}

} // namespace

void ShutdownTests::messageBoxAnswersItsEscapeButton()
{
    // "Confirm options reset": closing it answers Cancel, as a person closing its
    // window would, never Yes and never a button nobody clicked.
    InMainLoop([] {
        Poll poll;
        const auto answer = QMessageBox::question(nullptr, "Confirm options reset", "Do you want to proceed?",
                                                  QMessageBox::Yes | QMessageBox::Cancel, QMessageBox::Cancel);
        QCOMPARE(answer, QMessageBox::Cancel);
        QCOMPARE(poll.ready, 0);
        const auto single = QMessageBox::critical(nullptr, "Could not unlock wallet", "Could not unlock wallet.");
        QCOMPARE(single, QMessageBox::Ok);
    });
}

void ShutdownTests::messageBoxWithoutEscapeStays()
{
    // "Unsigned Transaction" (Save, Discard): nothing a person could do but click a
    // button closes it, so it stays, and shutdown waits for the answer.
    InMainLoop([] {
        Poll poll;
        QMessageBox box;
        box.setText("Unsigned Transaction");
        box.setStandardButtons(QMessageBox::Save | QMessageBox::Discard);
        box.setDefaultButton(QMessageBox::Discard);
        bool still_open{false};
        QTimer::singleShot(600, &box, [&] {
            still_open = box.isVisible();
            box.button(QMessageBox::Discard)->click();
        });
        const int answer = box.exec();
        QVERIFY(still_open);
        QCOMPARE(answer, int(QMessageBox::Discard));
        QVERIFY(poll.calls >= 5);
        QCOMPARE(poll.ready, 0);
    });
}

void ShutdownTests::dialogIsRejected()
{
    InMainLoop([] {
        Poll poll;
        QDialog dialog;
        QCOMPARE(dialog.exec(), int(QDialog::Rejected));
        QCOMPARE(poll.ready, 0);
    });
}

void ShutdownTests::nestedDialogsCloseInnermostFirst()
{
    // A dialog that opens a box of its own (the PSBT dialog asking for the
    // passphrase): the box answers first, then the dialog, and shutdown may start
    // only after both have returned.
    InMainLoop([] {
        Poll poll;
        QDialog outer;
        QStringList order;
        QTimer::singleShot(0, &outer, [&] {
            const auto inner = QMessageBox::question(&outer, "Unlock wallet", "Unlock?",
                                                     QMessageBox::Ok | QMessageBox::Cancel);
            order << (inner == QMessageBox::Cancel ? "inner cancelled" : "inner answered");
            order << (outer.isVisible() ? "outer still open" : "outer closed first");
        });
        const int answer = outer.exec();
        order << (answer == QDialog::Rejected ? "outer rejected" : "outer accepted");
        QCOMPARE(order, (QStringList{"inner cancelled", "outer still open", "outer rejected"}));
        QCOMPARE(poll.ready, 0);
    });
}

void ShutdownTests::boxOpenedByAnAnswerIsClosedToo()
{
    // The Receive tab: a cancelled passphrase box makes it say "Could not unlock
    // wallet." in a box of its own, which a later poll closes in turn.
    InMainLoop([] {
        Poll poll;
        QDialog passphrase;
        QCOMPARE(passphrase.exec(), int(QDialog::Rejected));
        const auto said = QMessageBox::critical(nullptr, "Receive", "Could not unlock wallet.", QMessageBox::Ok, QMessageBox::Ok);
        QCOMPARE(said, QMessageBox::Ok);
        QCOMPARE(poll.ready, 0);
    });
}

void ShutdownTests::progressDialogStays()
{
    // "Opening Wallet…": the work behind it runs to its end, so shutdown waits
    // for the dialog to go rather than closing it.
    InMainLoop([] {
        Poll poll;
        QProgressDialog progress("Opening Wallet…", QString(), 0, 0);
        progress.setWindowModality(Qt::ApplicationModal);
        progress.setMinimumDuration(0);
        progress.show();
        QTest::qWait(500);
        QVERIFY(progress.isVisible());
        QVERIFY(!progress.wasCanceled());
        QVERIFY(poll.calls >= 5);
        QCOMPARE(poll.ready, 0);
        progress.hide();
        QTest::qWait(200);
        QVERIFY(poll.ready > 0);
    });
}

void ShutdownTests::popupMenuCloses()
{
    InMainLoop([] {
        Poll poll;
        QMenu menu;
        menu.addAction("Copy address");
        bool closed_by_poll{true};
        QTimer::singleShot(3000, &menu, [&] {
            if (menu.isVisible()) {
                closed_by_poll = false;
                menu.close();
            }
        });
        QCOMPARE(menu.exec(QPoint(0, 0)), static_cast<QAction*>(nullptr));
        QVERIFY(closed_by_poll);
        QCOMPARE(poll.ready, 0);
    });
}

void ShutdownTests::fileDialogCloses()
{
    InMainLoop([] {
        Poll poll;
        const QString name = QFileDialog::getOpenFileName(nullptr, "Load Transaction Data", QString(), "*.psbt", nullptr,
                                                          QFileDialog::DontUseNativeDialog);
        QVERIFY(name.isEmpty());
        QCOMPARE(poll.ready, 0);
    });
}

void ShutdownTests::inputDialogCloses()
{
    InMainLoop([] {
        Poll poll;
        bool ok{true};
        const QString url = QInputDialog::getText(nullptr, "Connect to a price server", "Address:", QLineEdit::Normal, QString(), &ok);
        QVERIFY(!ok);
        QVERIFY(url.isEmpty());
        QCOMPARE(poll.ready, 0);
    });
}

void ShutdownTests::otherLoopsAreWaitedFor()
{
    // Another loop than the main one, with no window open (a dialog closed but not
    // yet returned from, or code waiting on an event loop of its own): its caller
    // is still waiting, and shutdown may not start under it.
    InMainLoop([] {
        Poll poll;
        QEventLoop nested;
        QTimer::singleShot(500, &nested, &QEventLoop::quit);
        nested.exec();
        QVERIFY(poll.calls >= 5);
        QCOMPARE(poll.ready, 0);
        QTest::qWait(200);
        QVERIFY(poll.ready > 0);
    });
}
