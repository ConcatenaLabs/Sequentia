// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_TEST_STAKINGSTEPTESTS_H
#define BITCOIN_QT_TEST_STAKINGSTEPTESTS_H

#include <QObject>
#include <QTest>

//! The staking page's confirmations (qt/stakingstep.h): each is written from
//! the step the wallet built, and Yes sends exactly the bytes built.
class StakingStepTests : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void yesSendsTheBuiltBytes();
    void unreadableBuildShowsNothing();
    void stakeIsShownFromTheBuild();
    void signIsShownFromTheBuild();
    void withdrawIsShownFromTheBuild();
    void withdrawIntoUnbonding();
    void speedUpSaysWhatTheFeeComesOutOf();
    void claimShowsEveryOutputItSpends();
    void delegateShowsBothTransactions();
    void leaveShowsEveryMembership();
    void announceIsShownFromTheRecord();
    void aThirdWithTheStakeAdded();
    void refusalsHaveTheirOwnFollowUp();
    void halfSentSaysWhatWentOut();
    void contextIsLabelled();
};

#endif // BITCOIN_QT_TEST_STAKINGSTEPTESTS_H
