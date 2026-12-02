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
 * delegated. Such a stake earns nothing, and the staking page asks its owner,
 * once, what to do with it.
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
    std::string unlock_status;   //!< the node's words for when the first locked amount unlocks
    bool eligible{false};        //!< at or above the minimum stake: can sign blocks alone
};

//! What the page read. `ok` is false when any read failed or was not the shape
//! expected: then nothing is asked, because "could not read" is not "idle".
struct Reading {
    bool ok{false};
    std::vector<Stake> idle;
};

/**
 * The idle stakes among this wallet's stakes.
 * @param stake_utxos      liststakeutxos (wallet): this wallet's staking outputs
 * @param controllers      getstakerinfo verbose=true bycontroller=true (node)
 * @param delegations      listdelegations (wallet)
 * @param private_keys     getwalletinfo private_keys_enabled: a watch-only wallet signs nothing
 * @param public_committee the chain needs a committee signing key to certify a block
 * @param producing        keys the node's producer signs with (used off the public committee)
 * @param min_stake        the chain's minimum stake in atoms (0: none)
 */
Reading FindIdle(const UniValue& stake_utxos, const UniValue& controllers, const UniValue& delegations,
                 bool private_keys, bool public_committee, const std::set<std::string>& producing,
                 uint64_t min_stake);

//! A pool the question may offer.
struct Pool {
    std::string signer;
    int64_t weight{0};
    double share{0.0};           //!< of the network's stake weight
    int64_t produced{0};         //!< blocks produced in the window
    double expected{0.0};        //!< blocks its weight was due in the window
    std::string mode;            //!< payout policy in force: "split", "lottery" or "direct"
    int64_t commission_bp{0};
};

/**
 * The pools to offer: producing blocks (at least one in the window), able to
 * produce (eligible), and with a payout policy IN FORCE (a policy that is only
 * announced binds nothing yet) that shares with its delegators (split or
 * lottery; a direct payout promises them nothing). Smallest weight first, so the question does
 * not steer weight onto the largest signer; ties by key. At most `max`.
 * `exclude` holds keys never to offer (this wallet's own).
 */
std::vector<Pool> PoolsToOffer(const UniValue& listpools, const std::set<std::string>& exclude, size_t max);

//! The settings key under which an answer about one stake of one wallet is kept.
QString MemoryKey(const QString& wallet_name, const std::string& pubkey);

//! The answers that end the question for a stake. Only an answer that
//! completed, or an explicit "Not now", is kept: a cancelled or failed answer
//! is not an answer.
enum class Answer { Delegated, Signing, Withdrawn, NotNow };
QString AnswerName(Answer answer);

//! Whether this wallet's owner answered the question about this stake.
bool Answered(const QString& wallet_name, const std::string& pubkey);
//! Keep an answer that completed (or "Not now").
void Remember(const QString& wallet_name, const std::string& pubkey, Answer answer);

//! The stakes to ask about now: idle, and not answered before.
std::vector<Stake> ToAsk(const Reading& reading, const QString& wallet_name);

} // namespace IdleStake

#endif // BITCOIN_QT_IDLESTAKE_H
