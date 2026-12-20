// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/idlestake.h>

#include <rpc/util.h>

#include <QCoreApplication>
#include <QLocale>
#include <QSettings>
#include <QStringList>
#include <QUrl>

#include <algorithm>
#include <cmath>
#include <limits>
#include <map>

namespace IdleStake {

namespace {

bool FlagSet(const UniValue& o, const char* name)
{
    return o[name].isBool() && o[name].get_bool();
}

//! One key's outputs, summed.
struct KeyOutputs {
    int64_t withdrawable{0};
    int64_t locked{0};
    bool in_flux{false};          //!< an output still unconfirmed, or a withdrawal on its way
    int64_t soonest_height{std::numeric_limits<int64_t>::max()};
    int64_t soonest_time{std::numeric_limits<int64_t>::max()};
    std::vector<std::string> outpoints;
};

QString Tr(const char* text)
{
    return QCoreApplication::translate("IdleStake", text);
}

} // namespace

Reading FindIdle(const UniValue& stake_utxos, const UniValue& controllers, const UniValue& delegations,
                 bool private_keys, bool public_committee, const std::set<std::string>& producing,
                 uint64_t min_stake)
{
    Reading reading;
    if (!stake_utxos.isArray() || !controllers.isObject() || !delegations.isArray()) return reading;
    reading.ok = true;
    // A wallet that holds no private keys only watches: it can neither delegate
    // nor sign nor withdraw, so there is nothing to ask its owner.
    if (!private_keys) return reading;

    // This wallet's outputs per key. liststakeutxos already lists only stakes
    // whose key this wallet controls (WalletControlsStakerKey).
    std::map<std::string, KeyOutputs> keys;
    for (size_t i = 0; i < stake_utxos.size(); ++i) {
        const UniValue& o = stake_utxos[i];
        if (!o.isObject() || !o["pubkey"].isStr()) { reading.ok = false; reading.idle.clear(); return reading; }
        KeyOutputs& k = keys[o["pubkey"].get_str()];
        CAmount amount = 0;
        try { amount = AmountFromValue(o["amount"]); } catch (...) { reading.ok = false; reading.idle.clear(); return reading; }
        k.outpoints.push_back(o["txid"].getValStr() + ":" + o["vout"].getValStr());
        // A withdrawal on its way, or a stake not yet confirmed: the owner has
        // just acted, or the state is about to change. Not a time to ask.
        if (FlagSet(o, "withdrawing") || !FlagSet(o, "confirmed")) { k.in_flux = true; continue; }
        if (FlagSet(o, "withdrawable")) { k.withdrawable += amount; continue; }
        k.locked += amount;
        if (o["spendable_height"].isNum()) k.soonest_height = std::min(k.soonest_height, o["spendable_height"].get_int64());
        if (o["spendable_time"].isNum()) k.soonest_time = std::min(k.soonest_time, o["spendable_time"].get_int64());
    }

    // Delegations this wallet has made or is making: a record that exists, even
    // one still waiting to confirm, means the owner has chosen a pool.
    std::set<std::string> delegating;
    for (size_t i = 0; i < delegations.size(); ++i) {
        const UniValue& row = delegations[i];
        if (!row.isObject()) continue;
        if (FlagSet(row, "delegated") || row["record"].isObject()) delegating.insert(row["controller"].getValStr());
    }

    for (auto& [pubkey, k] : keys) {
        if (k.in_flux) continue;
        if (k.withdrawable + k.locked <= 0) continue;
        // Counts as stake now: the registry credits the key with weight.
        const UniValue& c = controllers[pubkey];
        if (!c.isObject() || !c["weight"].isNum()) continue;
        const int64_t weight = c["weight"].get_int64();
        if (weight <= 0) continue;
        // Delegated: a pool signs with it.
        if (FlagSet(c, "delegated") || delegating.count(pubkey)) { reading.settled.insert(pubkey); continue; }
        // Signing: a committee signing key in force (public committee), or the
        // producer holds the key (elsewhere).
        if (public_committee ? !c["blspubkey"].getValStr().empty() : producing.count(pubkey) > 0) {
            reading.settled.insert(pubkey);
            const bool eligible = min_stake == 0 || (uint64_t)weight >= min_stake;
            if (public_committee && eligible && !producing.count(pubkey)) reading.unstarted.insert(pubkey);
            continue;
        }
        Stake s;
        s.pubkey = pubkey;
        s.weight = weight;
        s.withdrawable = k.withdrawable;
        s.locked = k.locked;
        if (k.soonest_height != std::numeric_limits<int64_t>::max()) s.unlock_height = k.soonest_height;
        if (k.soonest_time != std::numeric_limits<int64_t>::max()) s.unlock_time = k.soonest_time;
        s.eligible = min_stake == 0 || (uint64_t)weight >= min_stake;
        std::sort(k.outpoints.begin(), k.outpoints.end());
        for (const std::string& op : k.outpoints) s.outputs += (s.outputs.empty() ? "" : ",") + op;
        reading.idle.push_back(s);
    }
    return reading;
}

Offer PoolsToOffer(const UniValue& listpools, const std::set<std::string>& exclude, size_t max,
                   int64_t stake, bool stake_counted)
{
    Offer offer;
    if (!listpools.isObject() || !listpools["pools"].isArray()) return offer;
    const UniValue& pools = listpools["pools"];
    // The network's whole stake, for the one-third line. listpools reports it;
    // without it the pools' own shares say the same thing.
    const int64_t network = listpools["network_weight"].isNum() ? listpools["network_weight"].get_int64() : 0;
    for (size_t i = 0; i < pools.size(); ++i) {
        const UniValue& p = pools[i];
        if (!p.isObject() || !p["signer"].isStr()) continue;
        const std::string signer = p["signer"].get_str();
        const int64_t produced = p["blocks_produced"].isNum() ? p["blocks_produced"].get_int64() : 0;
        if (!FlagSet(p, "eligible") || produced <= 0) continue;
        if (exclude.count(signer)) continue;
        ++offer.making_blocks;
        // Only a policy in force binds the pool's blocks, and only split and
        // lottery pay the pool's members on the chain.
        const UniValue& in_force = p["policy_in_force"];
        if (!in_force.isObject()) continue;
        const std::string mode = in_force["mode"].getValStr();
        if (mode != "split" && mode != "lottery") continue;
        // A pool that has announced a change is about to leave these terms.
        if (!p["policy_pending"].isArray() || !p["policy_pending"].empty()) continue;
        const int64_t commission = in_force["commission_bp"].isNum() ? in_force["commission_bp"].get_int64() : 0;
        if (commission < 0 || commission >= 10000) continue;
        const int64_t weight = p["weight"].isNum() ? p["weight"].get_int64() : 0;
        const double share = p["network_share"].isNum() ? p["network_share"].get_real() : 0.0;
        // A third or more of all stake once this stake is added: never suggest it.
        const int64_t added = std::max<int64_t>(stake, 0);
        const int64_t network_after = network + (stake_counted ? 0 : added);
        if (network > 0 ? 3 * (weight + added) >= network_after : share * 3.0 >= 1.0) continue;
        Pool pool;
        pool.signer = signer;
        pool.weight = weight;
        pool.share = share;
        pool.produced = produced;
        pool.expected = p["blocks_expected"].isNum() ? p["blocks_expected"].get_real() : 0.0;
        pool.mode = mode;
        pool.commission_bp = commission;
        offer.pools.push_back(pool);
    }
    std::sort(offer.pools.begin(), offer.pools.end(), [](const Pool& a, const Pool& b) {
        if (a.weight != b.weight) return a.weight < b.weight;
        return a.signer < b.signer;
    });
    if (offer.pools.size() > max) offer.pools.resize(max);
    return offer;
}

QString MemoryKey(const QString& chain, const QString& wallet_name, const std::string& pubkey)
{
    // A wallet name may hold '/', which QSettings reads as a group separator,
    // and '~' marks the unnamed wallet: encode both so two wallets can never
    // share a key.
    const QString wallet = wallet_name.isEmpty()
        ? QStringLiteral("~default")
        : QString::fromLatin1(QUrl::toPercentEncoding(wallet_name, QByteArray(), "~"));
    return QStringLiteral("staking/idleStakeAnswer/%1/%2/%3").arg(chain, wallet, QString::fromStdString(pubkey));
}

QString AnswerName(Answer answer)
{
    switch (answer) {
    case Answer::Delegated: return QStringLiteral("delegated");
    case Answer::Signing: return QStringLiteral("signing");
    case Answer::Withdrawn: return QStringLiteral("withdrawn");
    case Answer::NotNow: return QStringLiteral("not now");
    }
    return QString();
}

void Remember(const QString& chain, const QString& wallet_name, const Stake& stake, Answer answer)
{
    QSettings settings;
    settings.setValue(MemoryKey(chain, wallet_name, stake.pubkey),
                      QStringList{AnswerName(answer), QString::fromStdString(stake.outputs)});
    settings.sync();
}

bool Answered(const QString& chain, const QString& wallet_name, const Stake& stake)
{
    QSettings settings;
    const QStringList kept = settings.value(MemoryKey(chain, wallet_name, stake.pubkey)).toStringList();
    return kept.size() == 2 && kept.at(0) == AnswerName(Answer::NotNow) &&
           kept.at(1) == QString::fromStdString(stake.outputs);
}

void Forget(const QString& chain, const QString& wallet_name, const std::string& pubkey)
{
    QSettings settings;
    const QString key = MemoryKey(chain, wallet_name, pubkey);
    if (settings.contains(key)) {
        settings.remove(key);
        settings.sync();
    }
}

std::vector<Stake> ToAsk(const Reading& reading, const QString& chain, const QString& wallet_name)
{
    std::vector<Stake> out;
    if (!reading.ok) return out;
    for (const std::string& key : reading.settled) Forget(chain, wallet_name, key);
    for (const Stake& s : reading.idle) {
        if (!Answered(chain, wallet_name, s)) out.push_back(s);
    }
    return out;
}

QString Count(int64_t count)
{
    return QLocale(QLocale::English, QLocale::UnitedStates).toString((qlonglong)count);
}

QString ApproxWait(int64_t count, bool parent_blocks)
{
    // Bitcoin blocks come every ten minutes on average; this chain's every minute.
    return ApproxDuration(count * (parent_blocks ? 600 : 60));
}

QString ApproxDuration(int64_t seconds)
{
    const double days = (double)seconds / 86400.0;
    // Whole weeks read as weeks; anything else as days.
    if (days >= 6.5 && std::fabs(days - 7.0 * std::lround(days / 7.0)) <= 0.5) {
        const int weeks = std::max(1, (int)std::lround(days / 7.0));
        switch (weeks) {
        case 1: return Tr("about one week");
        case 2: return Tr("about two weeks");
        case 3: return Tr("about three weeks");
        case 4: return Tr("about four weeks");
        default: return Tr("about %1 weeks").arg(weeks);
        }
    }
    if (days >= 2.0) return Tr("about %1 days").arg(QString::number(days, 'f', 0));
    const double hours = days * 24.0;
    if (hours >= 2.0) return Tr("about %1 hours").arg(QString::number(hours, 'f', 0));
    return Tr("about %1 minutes").arg(QString::number(std::max(1.0, hours * 60.0), 'f', 0));
}

QString LockLength(int64_t count, bool parent_blocks)
{
    return Tr("%1 %2 (%3)").arg(Count(count), parent_blocks ? Tr("Bitcoin blocks") : Tr("blocks"),
                                 ApproxWait(count, parent_blocks));
}

} // namespace IdleStake
