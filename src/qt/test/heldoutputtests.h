// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_TEST_HELDOUTPUTTESTS_H
#define BITCOIN_QT_TEST_HELDOUTPUTTESTS_H

#include <QObject>
#include <QTest>

//! A transaction a wallet built and holds unsent (buildonly) lends its outputs
//! to its own build only: the wallet sizes and signs a spend of them only for
//! that build, on the thread that runs it.
class HeldOutputTests : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void heldOutputsServeTheirOwnBuildOnly();
    void holdRefusesLockedInputAndDuplicateTxid();
    void sendbuiltRefusalKindMatchesExpiredPrefix();
};

#endif // BITCOIN_QT_TEST_HELDOUTPUTTESTS_H
