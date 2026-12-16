// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_TEST_SHUTDOWNTESTS_H
#define BITCOIN_QT_TEST_SHUTDOWNTESTS_H

#include <QObject>
#include <QTest>

//! What a requested shutdown does to each kind of popup or modal window the
//! wallet can have open: GUIUtil::PrepareForShutdown, driven as the shutdown
//! poll drives it, and the answer each window gives the code waiting on it.
class ShutdownTests : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void messageBoxAnswersItsEscapeButton();
    void messageBoxWithoutEscapeStays();
    void dialogIsRejected();
    void nestedDialogsCloseInnermostFirst();
    void boxOpenedByAnAnswerIsClosedToo();
    void progressDialogStays();
    void popupMenuCloses();
    void fileDialogCloses();
    void inputDialogCloses();
    void otherLoopsAreWaitedFor();
};

#endif // BITCOIN_QT_TEST_SHUTDOWNTESTS_H
