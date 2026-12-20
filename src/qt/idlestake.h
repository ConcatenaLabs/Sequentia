// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_IDLESTAKE_H
#define BITCOIN_QT_IDLESTAKE_H

#include <univalue.h>

#include <QString>

#include <cstdint>
#include <set>
#include <string>
#include <vector>

/**
 * An idle stake: a stake this wallet can sign for, that counts as stake now,
 * while nothing produces blocks with it. On a public-committee chain that means
 * its key has no committee signing key in force and no delegation in force;
 * off it, that the node's producer does not hold the key and it is not
 * delegated. Such a stake earns nothing, and the staking page asks its owner
 * what to do with it.
 *
 * Everything here is a pure function of the node's own answers, so the rules
 * are tested without a window (src/qt/test/idlestaketests.cpp) and the page
 * only draws what they decide.
 */
namespace IdleStake {

//! One staker key's stake, as the question describes it. A key is the unit:
//! a delegation, a signing key and a withdrawal all act on a key, never on one
//! of its outputs.
struct Stake {
    std::string pubkey;          //!< the staker public key (hex)
    int64_t weight{0};           //!< atoms the stake registry credits to the key
    int64_t withdrawable{0};     //!< atoms that could be withdrawn right now
    int64_t locked{0};           //!< atoms still inside their lock
    int64_t unlock_height{-1};   //!< first block the soonest locked amount can be withdrawn in (-1: unknown)
    int64_t unlock_time{0};      //!< or, for a time lock, the earliest time (0: none)
    bool eligible{false};        //!< at or above the minimum stake: can sign blocks alone
    std::string outputs;         //!< this stake's outputs, sorted: what an answer is remembered for
};

//! What the page read. `ok` is false when any read failed or was not the shape
//! expected: then nothing is asked, because "could not read" is not "idle".
struct Reading {
    bool ok{false};
    std::vector<Stake> idle;
    //! This wallet's keys that are delegated or sign: a "Not now" given while
    //! one was idle no longer applies once it is.
    std::set<std::string> settled;
    //! On a public-committee chain: keys of this wallet with a signing key in
    //! force and enough stake to sign that this node does not produce with. A
    //! seat nobody signs with: "Start producing blocks" starts them.
    std::set<std::string> unstarted;
};

/**
 * The idle stakes among this wallet's stakes.
 * @param stake_utxos      liststakeutxos (wallet): this wallet's staking outputs
 * @param controllers      getstakerinfo verbose=true bycontroller=true (node)
 * @param delegations      listdelegations (wallet)
 * @param private_keys     getwalletinfo private_keys_enabled: a watch-only wallet signs nothing
 * @param public_committee the chain needs a committee signing key to certify a block
 * @param producing        keys the node's producer signs with
 * @param min_stake        the chain's minimum stake in atoms (0: none)
 */
Reading FindIdle(const UniValue& stake_utxos, const UniValue& controllers, const UniValue& delegations,
                 bool private_keys, bool public_committee, const std::set<std::string>& producing,
                 uint64_t min_stake);

//! A pool the question may suggest.
struct Pool {
    std::string signer;
    int64_t weight{0};
    double share{0.0};           //!< of the network's stake weight
    int64_t produced{0};         //!< blocks produced in the window
    double expected{0.0};        //!< blocks its weight was due in the window
    std::string mode;            //!< payout policy in force: "split" or "lottery"
    int64_t commission_bp{0};
};

struct Offer {
    std::vector<Pool> pools;     //!< the pools to suggest, smallest first
    int making_blocks{0};        //!< declared pools producing blocks, suggested or not
};

/**
 * The pools to suggest. A pool is suggested only when all of these hold:
 *  - its payout policy in force pays its members on the chain (split or lottery;
 *    a direct payout promises them nothing);
 *  - it has announced no change of that policy (a pool about to change its
 *    terms is not suggested on the terms it is leaving);
 *  - it keeps less than all of what it earns (commission below 100%);
 *  - it is producing blocks (at least one in the window) and is eligible;
 *  - it would hold less than a third of all stake with this stake added: the
 *    question never moves weight toward a share that lets one signer hold up
 *    the committee. `stake` is the stake being delegated; `stake_counted` says
 *    whether the network's total already counts it (an eligible stake that
 *    signs for itself is counted; one below the minimum is not), so that it is
 *    added to the total exactly once.
 * Smallest weight first, so the question does not steer weight onto the
 * largest signer; ties by key. At most `max`. `exclude` holds keys never to
 * suggest (this wallet's own).
 */
Offer PoolsToOffer(const UniValue& listpools, const std::set<std::string>& exclude, size_t max,
                   int64_t stake = 0, bool stake_counted = true);

//! The settings key under which an answer about one stake key of one wallet on
//! one chain is kept. `chain` is the chain's genesis hash, so two chains that
//! share an application name never share an answer.
QString MemoryKey(const QString& chain, const QString& wallet_name, const std::string& pubkey);

//! The answers. Only an answer that completed, or an explicit "Not now", is
//! kept: a cancelled or failed answer is not an answer.
enum class Answer { Delegated, Signing, Withdrawn, NotNow };
QString AnswerName(Answer answer);

//! Keep an answer about this stake, for these outputs of it.
void Remember(const QString& chain, const QString& wallet_name, const Stake& stake, Answer answer);
//! Whether the question about this idle stake is settled. Only "Not now" for
//! the very same outputs settles it: an answer that completed changed the
//! stake (delegated, set up to sign, withdrawn), so the same stake idle again
//! means that effect has ended, and a key staked again has other outputs.
bool Answered(const QString& chain, const QString& wallet_name, const Stake& stake);
//! Drop what is kept for a key that is delegated or signs now.
void Forget(const QString& chain, const QString& wallet_name, const std::string& pubkey);

//! The stakes to ask about now: idle, and not answered for these outputs.
//! Also forgets the answers kept for this wallet's keys that are settled.
std::vector<Stake> ToAsk(const Reading& reading, const QString& chain, const QString& wallet_name);

//! "about two weeks" for `count` blocks: Bitcoin blocks (ten minutes) when
//! `parent_blocks`, otherwise this chain's (one minute).
QString ApproxWait(int64_t count, bool parent_blocks);
//! The same words for a time in seconds: "about 15 days", "about two weeks".
QString ApproxDuration(int64_t seconds);
//! "2,016 Bitcoin blocks (about two weeks)": the lock a withdrawal waits out.
QString LockLength(int64_t count, bool parent_blocks);
//! A count with thousands separators, the way the question writes numbers.
QString Count(int64_t count);

} // namespace IdleStake

#endif // BITCOIN_QT_IDLESTAKE_H
