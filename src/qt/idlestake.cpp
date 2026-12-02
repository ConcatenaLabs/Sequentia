// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/idlestake.h>

#include <rpc/util.h>

#include <QSettings>
#include <QUrl>

#include <algorithm>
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
    int64_t soonest{std::numeric_limits<int64_t>::max()};
    std::string soonest_status;
};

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
        // A withdrawal on its way, or a stake not yet confirmed: the owner has
        // just acted, or the state is about to change. Not a time to ask.
        if (FlagSet(o, "withdrawing") || !FlagSet(o, "confirmed")) { k.in_flux = true; continue; }
        if (FlagSet(o, "withdrawable")) { k.withdrawable += amount; continue; }
        k.locked += amount;
        const int64_t at = o["spendable_height"].isNum() ? o["spendable_height"].get_int64()
                         : o["spendable_time"].isNum() ? o["spendable_time"].get_int64()
                         : std::numeric_limits<int64_t>::max() - 1;
        if (at < k.soonest) { k.soonest = at; k.soonest_status = o["status"].getValStr(); }
    }

    // Delegations this wallet has made or is making: a record that exists, even
    // one still waiting to confirm, means the owner has chosen a pool.
    std::set<std::string> delegating;
    for (size_t i = 0; i < delegations.size(); ++i) {
        const UniValue& row = delegations[i];
        if (!row.isObject()) continue;
        if (FlagSet(row, "delegated") || row["record"].isObject()) delegating.insert(row["controller"].getValStr());
    }

    for (const auto& [pubkey, k] : keys) {
        if (k.in_flux) continue;
        if (k.withdrawable + k.locked <= 0) continue;
        // Counts as stake now: the registry credits the key with weight.
        const UniValue& c = controllers[pubkey];
        if (!c.isObject() || !c["weight"].isNum()) continue;
        const int64_t weight = c["weight"].get_int64();
        if (weight <= 0) continue;
        // Delegated: a pool signs with it.
        if (FlagSet(c, "delegated") || delegating.count(pubkey)) continue;
        // Signing: a committee signing key in force (public committee), or the
        // producer holds the key (elsewhere).
        if (public_committee ? !c["blspubkey"].getValStr().empty() : producing.count(pubkey) > 0) continue;
        Stake s;
        s.pubkey = pubkey;
        s.weight = weight;
        s.withdrawable = k.withdrawable;
        s.locked = k.locked;
        s.unlock_status = k.soonest_status;
        s.eligible = min_stake == 0 || (uint64_t)weight >= min_stake;
        reading.idle.push_back(s);
    }
    return reading;
}

std::vector<Pool> PoolsToOffer(const UniValue& listpools, const std::set<std::string>& exclude, size_t max)
{
    std::vector<Pool> out;
    if (!listpools.isObject() || !listpools["pools"].isArray()) return out;
    const UniValue& pools = listpools["pools"];
    for (size_t i = 0; i < pools.size(); ++i) {
        const UniValue& p = pools[i];
        if (!p.isObject() || !p["signer"].isStr()) continue;
        const std::string signer = p["signer"].get_str();
        if (exclude.count(signer)) continue;
        // Only a policy in force binds the pool's blocks. One that is merely
        // announced binds nothing until its height, and the pool keeps
        // everything until then.
        if (!p["policy_in_force"].isObject()) continue;
        // A pool that pays every block to an address of its own choosing has
        // promised its delegators nothing, so the question does not offer it:
        // the owner is being asked how to make the stake earn.
        if (p["policy_in_force"]["mode"].getValStr() == "direct") continue;
        if (!FlagSet(p, "eligible")) continue;
        const int64_t produced = p["blocks_produced"].isNum() ? p["blocks_produced"].get_int64() : 0;
        if (produced <= 0) continue;
        Pool pool;
        pool.signer = signer;
        pool.weight = p["weight"].isNum() ? p["weight"].get_int64() : 0;
        pool.share = p["network_share"].isNum() ? p["network_share"].get_real() : 0.0;
        pool.produced = produced;
        pool.expected = p["blocks_expected"].isNum() ? p["blocks_expected"].get_real() : 0.0;
        pool.mode = p["policy_in_force"]["mode"].getValStr();
        pool.commission_bp = p["policy_in_force"]["commission_bp"].isNum() ? p["policy_in_force"]["commission_bp"].get_int64() : 0;
        out.push_back(pool);
    }
    std::sort(out.begin(), out.end(), [](const Pool& a, const Pool& b) {
        if (a.weight != b.weight) return a.weight < b.weight;
        return a.signer < b.signer;
    });
    if (out.size() > max) out.resize(max);
    return out;
}

QString MemoryKey(const QString& wallet_name, const std::string& pubkey)
{
    // A wallet name may hold '/', which QSettings reads as a group separator:
    // encode it so two wallets can never share a key. The settings themselves
    // are per network (the application name carries the chain).
    const QString wallet = wallet_name.isEmpty()
        ? QStringLiteral("~default")
        : QString::fromLatin1(QUrl::toPercentEncoding(wallet_name));
    return QStringLiteral("staking/idleStakeAnswer/%1/%2").arg(wallet, QString::fromStdString(pubkey));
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

bool Answered(const QString& wallet_name, const std::string& pubkey)
{
    QSettings settings;
    return settings.contains(MemoryKey(wallet_name, pubkey));
}

void Remember(const QString& wallet_name, const std::string& pubkey, Answer answer)
{
    QSettings settings;
    settings.setValue(MemoryKey(wallet_name, pubkey), AnswerName(answer));
    settings.sync();
}

std::vector<Stake> ToAsk(const Reading& reading, const QString& wallet_name)
{
    std::vector<Stake> out;
    if (!reading.ok) return out;
    for (const Stake& s : reading.idle) {
        if (!Answered(wallet_name, s.pubkey)) out.push_back(s);
    }
    return out;
}

} // namespace IdleStake
