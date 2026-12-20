// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_QT_STAKINGSTEP_H
#define BITCOIN_QT_STAKINGSTEP_H

#include <consensus/amount.h>
#include <univalue.h>

#include <QString>

#include <cstdint>
#include <string>
#include <vector>

/**
 * A step of the staking page, built once by the wallet (the buildonly RPC) and
 * described from what was built and from nothing else. Yes sends exactly the
 * transactions built (sendbuilt), byte for byte; Cancel lets them go
 * (dropbuilt). Nothing is read again, chosen again or created after Yes.
 *
 * Everything here is a pure function of the wallet's answer, so the Qt tests
 * check each confirmation against a built step without a window
 * (src/qt/test/idlestaketests.cpp).
 */
namespace StakingStep {

//! One output, as the wallet describes it: made by a transaction, or spent by one.
struct Output {
    int n{-1};
    CAmount amount{0};
    bool amount_known{false};
    std::string asset;
    std::string kind;            //!< fee, stake, unbonding, delegation, payout_record, statement, pool, address, other
    std::string pubkey;          //!< stake, unbonding
    int64_t lock_seconds{-1};    //!< stake, time lock
    int64_t lock_blocks{-1};     //!< stake, height lock
    bool signing_key{false};     //!< stake: carries a committee signing key
    std::string controller;      //!< delegation
    std::string signer;          //!< delegation, payout_record
    std::string mode;            //!< payout_record
    int64_t activation{0};       //!< payout_record
    int64_t commission_bp{-1};   //!< payout_record
    std::string payout_script;   //!< payout_record, direct
    std::string address;         //!< address
    bool mine{false};            //!< address: this wallet's
    bool change{false};          //!< address: this wallet's change
};

struct Input {
    std::string txid;
    int vout{-1};
    bool known{false};           //!< the wallet knows what it spends
    bool built_here{false};      //!< it spends a transaction of the same step
    Output spent;
};

struct Tx {
    std::string txid, wtxid, hex;
    int64_t vsize{0};
    CAmount fee{0};
    std::string fee_asset;
    std::vector<Input> inputs;
    std::vector<Output> outputs;
};

//! A built step: the command's own answer and its transactions, in order.
struct Built {
    bool ok{false};
    UniValue result;
    std::vector<Tx> txs;
};

//! Read buildonly's answer. `ok` is false when it is not the shape expected,
//! and then nothing may be shown or sent.
Built Parse(const UniValue& answer);
//! sendbuilt's argument: the built transactions, byte for byte, in order.
UniValue SendParams(const Built& built);
//! dropbuilt's argument.
UniValue DropParams(const Built& built);

//! What the page needs beside the build to word it: names, not facts about
//! what is sent.
struct Words {
    QString ticker;              //!< the policy asset's ticker
    std::string policy_asset;    //!< its id, so a fee in it reads in it
    QString wallet;              //!< "wallet alice", or empty
    bool parent_blocks{false};   //!< unbonding waits count Bitcoin blocks
};

//! An amount as the page writes it: thousands separators, no trailing zeros.
QString Amount(CAmount atoms);
//! A stake output's lock as it really is: "about 15 days" for a time lock,
//! "43,200 blocks (about 30 days)" for a height lock.
QString LockText(const Output& stake);
//! An amount with its asset: the ticker for the policy asset, the id otherwise.
QString AmountIn(CAmount atoms, const std::string& asset, const Words& w);
//! The fees of every transaction, together, and whether they are all in one asset.
CAmount TotalFee(const Built& built, std::string* asset);

//! The confirmations. Each is written from the build alone; what it cannot find
//! in the build, it does not say.
QString StakeText(const Built& built, const Words& w);
QString SignText(const Built& built, const Words& w);
QString WithdrawText(const Built& built, const Words& w);
QString SpeedUpText(const Built& built, const Words& w);
QString ClaimText(const Built& built, const Words& w);
//! `pool_terms` describes the pool's payout policy, from its own record; empty
//! when the page does not know the pool.
QString DelegateText(const Built& built, const Words& w, const QString& pool_terms);
QString LeaveText(const Built& built, const Words& w);
QString AnnounceText(const Built& built, const Words& w);

//! Why the wallet sent nothing of a step, as far as its refusal says.
enum class Refusal {
    EXPIRED,    //!< a statement in it has expired, or is too close to expiring
    COIN_GONE,  //!< a coin it spends was spent by another transaction, or is gone
    FEE_RULES,  //!< the node's fee rules no longer accept its fee
    OTHER,      //!< anything else: no cause is guessed
};
//! The kind sendbuilt gives a refusal, as a field of its own ("kind"), read
//! exactly: no sentence is searched. No field, or an unknown one, is OTHER.
Refusal KindOf(const UniValue& error);
//! The question offering to build the step again (`refusal` is sendbuilt's
//! "why"), with the cause of `kind`, and only that cause.
QString StartAgainText(const QString& refusal, Refusal kind);
//! Whether building again can help. A step that carries a statement it did not
//! sign itself (a fee bump carries its withdrawal's) cannot renew it, so an
//! expired statement is not worth a Start again there.
bool OffersStartAgain(Refusal kind, bool renews_statements);
//! What a fee bump says instead when its statement is too old to send.
QString NoStartAgainText(const QString& refusal);
//! A step of several transactions that ended part sent: what went out, what
//! did not and why, and the one next step (`again`, the action to take).
//! `sent` is how many of the step's transactions went out, in order.
QString PartialText(const Built& built, size_t sent, const QString& reason, const QString& again, const Words& w);

//! The one fact read again at Yes: whether a pool, holding `pool_weight` of a
//! network of `network` atoms, stays under a third of all stake with `stake`
//! added. `stake_counted` says the network total already counts the stake.
bool UnderAThird(int64_t pool_weight, int64_t network, int64_t stake, bool stake_counted);

} // namespace StakingStep

#endif // BITCOIN_QT_STAKINGSTEP_H
