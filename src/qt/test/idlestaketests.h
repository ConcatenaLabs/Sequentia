// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_TEST_IDLESTAKETESTS_H
#define BITCOIN_QT_TEST_IDLESTAKETESTS_H

#include <QObject>
#include <QTest>

//! The rules of the staking page's idle-stake question (qt/idlestake.h): which
//! stakes are asked about, which pools are offered, where an answer is kept.
class IdleStakeTests : public QObject
{
    Q_OBJECT

private Q_SLOTS:
    void idleStakeIsFound();
    void delegatedStakeIsNotIdle();
    void signingStakeIsNotIdle();
    void stakeInFluxIsNotIdle();
    void watchedStakeIsNotIdle();
    void unreadableStateAsksNothing();
    void smallStakeCannotSignAlone();
    void twoIdleStakesAreTwoQuestions();
    void poolsOffered();
    void poolsWithChangingOrPoorTermsAreNotSuggested();
    void largePoolsAreNotSuggested();
    void answersAreKeptPerWalletAndStake();
    void notNowIsForTheSameStakeOnly();
    void answersAreKeptPerChain();
    void lockLengthReadsInBitcoinBlocks();
    void thirdCountsTheStakeBeingAdded();
    void durationsReadInDaysOrWeeks();
    void seatNobodySignsWithIsFound();
};

#endif // BITCOIN_QT_TEST_IDLESTAKETESTS_H
