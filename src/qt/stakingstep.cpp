// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/stakingstep.h>

#include <qt/bitcoinunits.h>
#include <qt/idlestake.h>
#include <rpc/util.h>

#include <QCoreApplication>
#include <QStringList>

#include <algorithm>
#include <map>
#include <set>

namespace StakingStep {

namespace {

QString Tr(const char* text)
{
    return QCoreApplication::translate("StakingStep", text);
}

QString Q(const std::string& s)
{
    return QString::fromStdString(s);
}

bool ReadAmount(const UniValue& v, CAmount& out)
{
    if (v.isNull()) return false;
    try {
        out = AmountFromValue(v, /*check_range=*/false);
        return true;
    } catch (...) {
        return false;
    }
}

Output ReadOutput(const UniValue& o)
{
    Output out;
    out.n = o["n"].isNum() ? o["n"].get_int() : -1;
    out.amount_known = ReadAmount(o["amount"], out.amount);
    out.asset = o["asset"].getValStr();
    out.kind = o["kind"].getValStr();
    out.pubkey = o["pubkey"].getValStr();
    if (o["lock_seconds"].isNum()) out.lock_seconds = o["lock_seconds"].get_int64();
    if (o["lock_blocks"].isNum()) out.lock_blocks = o["lock_blocks"].get_int64();
    out.signing_key = o["blspubkey"].isStr();
    out.controller = o["controller"].getValStr();
    out.signer = o["signer"].getValStr();
    out.mode = o["mode"].getValStr();
    if (o["activation"].isNum()) out.activation = o["activation"].get_int64();
    if (o["commission_bp"].isNum()) out.commission_bp = o["commission_bp"].get_int64();
    out.payout_script = o["payout_script"].getValStr();
    out.address = o["address"].getValStr();
    out.mine = o["mine"].isBool() && o["mine"].get_bool();
    out.change = o["change"].isBool() && o["change"].get_bool();
    return out;
}

//! "a1b2…:0", short enough to read, with the output index.
QString Outpoint(const Input& in)
{
    return Q(in.txid.substr(0, 16)) + QStringLiteral("…:") + QString::number(in.vout);
}

QString Destination(const Output& out)
{
    return out.mine ? Tr("this wallet's address %1").arg(Q(out.address)) : Tr("address %1").arg(Q(out.address));
}

//! The outputs of every transaction of a kind, in order.
std::vector<Output> OutputsOf(const Built& b, const std::string& kind)
{
    std::vector<Output> found;
    for (const Tx& tx : b.txs) {
        for (const Output& o : tx.outputs) {
            if (o.kind == kind) found.push_back(o);
        }
    }
    return found;
}

std::vector<Input> InputsOf(const Built& b, const std::string& kind)
{
    std::vector<Input> found;
    for (const Tx& tx : b.txs) {
        for (const Input& in : tx.inputs) {
            if (in.known && in.spent.kind == kind) found.push_back(in);
        }
    }
    return found;
}

QString FeeSentence(const Built& b, const Words& w, const QString& paid_from)
{
    std::string asset;
    const CAmount fee = TotalFee(b, &asset);
    if (b.txs.size() > 1) {
        return Tr("The network fees of the %1 transactions come to %2, %3.")
            .arg(b.txs.size()).arg(AmountIn(fee, asset, w), paid_from);
    }
    return Tr("The network fee is %1, %2.").arg(AmountIn(fee, asset, w), paid_from);
}

//! Whether a transaction of the step spends this wallet's ordinary coins: then
//! the fee (and anything else it funds) comes from them.
bool SpendsWalletCoins(const Built& b)
{
    for (const Tx& tx : b.txs) {
        for (const Input& in : tx.inputs) {
            if (in.known && in.spent.kind == "address") return true;
        }
    }
    return false;
}

QString Percent(double share)
{
    return QString::number(share * 100.0, 'f', share * 100.0 >= 10 ? 1 : 2) + QLatin1Char('%');
}

} // namespace

Built Parse(const UniValue& answer)
{
    Built b;
    if (!answer.isObject() || !answer["transactions"].isArray() || answer["transactions"].empty()) return b;
    b.result = answer["result"];
    const UniValue& txs = answer["transactions"];
    for (size_t i = 0; i < txs.size(); ++i) {
        const UniValue& t = txs[i];
        if (!t.isObject() || !t["hex"].isStr() || !t["txid"].isStr() || !t["outputs"].isArray() || !t["inputs"].isArray()) {
            return Built{};
        }
        Tx tx;
        tx.txid = t["txid"].get_str();
        tx.wtxid = t["wtxid"].getValStr();
        tx.hex = t["hex"].get_str();
        tx.vsize = t["vsize"].isNum() ? t["vsize"].get_int64() : 0;
        if (!ReadAmount(t["fee"], tx.fee)) return Built{};
        tx.fee_asset = t["fee_asset"].getValStr();
        for (size_t k = 0; k < t["inputs"].size(); ++k) {
            const UniValue& o = t["inputs"][k];
            Input in;
            in.txid = o["txid"].getValStr();
            in.vout = o["vout"].isNum() ? o["vout"].get_int() : -1;
            in.known = o["kind"].isStr();
            in.built_here = o["built_here"].isBool() && o["built_here"].get_bool();
            if (in.known) in.spent = ReadOutput(o);
            tx.inputs.push_back(in);
        }
        for (size_t k = 0; k < t["outputs"].size(); ++k) tx.outputs.push_back(ReadOutput(t["outputs"][k]));
        b.txs.push_back(std::move(tx));
    }
    b.ok = true;
    return b;
}

UniValue SendParams(const Built& built)
{
    UniValue hexes(UniValue::VARR);
    for (const Tx& tx : built.txs) hexes.push_back(tx.hex);
    UniValue params(UniValue::VARR);
    params.push_back(hexes);
    return params;
}

UniValue DropParams(const Built& built)
{
    UniValue ids(UniValue::VARR);
    for (const Tx& tx : built.txs) ids.push_back(tx.txid);
    UniValue params(UniValue::VARR);
    params.push_back(ids);
    return params;
}

QString Amount(CAmount atoms)
{
    QString s = BitcoinUnits::format(BitcoinUnits::BTC, atoms, false, BitcoinUnits::SeparatorStyle::ALWAYS);
    if (s.contains('.')) {
        while (s.endsWith('0')) s.chop(1);
        if (s.endsWith('.')) s.chop(1);
    }
    return s;
}

QString AmountIn(CAmount atoms, const std::string& asset, const Words& w)
{
    if (asset.empty() || asset == w.policy_asset) return Amount(atoms) + QLatin1Char(' ') + w.ticker;
    return Amount(atoms) + QLatin1Char(' ') + Tr("of asset %1").arg(Q(asset));
}

QString LockText(const Output& stake)
{
    if (stake.lock_seconds >= 0) return IdleStake::ApproxDuration(stake.lock_seconds);
    if (stake.lock_blocks >= 0) return IdleStake::LockLength(stake.lock_blocks, /*parent_blocks=*/false);
    return Tr("an unknown time");
}

CAmount TotalFee(const Built& built, std::string* asset)
{
    CAmount total = 0;
    std::set<std::string> assets;
    for (const Tx& tx : built.txs) {
        total += tx.fee;
        if (!tx.fee_asset.empty()) assets.insert(tx.fee_asset);
    }
    if (asset) *asset = assets.size() == 1 ? *assets.begin() : std::string();
    return total;
}

QString StakeText(const Built& b, const Words& w)
{
    const std::vector<Output> stakes = OutputsOf(b, "stake");
    if (stakes.empty()) return QString();
    CAmount total = 0;
    for (const Output& s : stakes) total += s.amount;
    const Output& s = stakes.front();
    QString text = Tr("%1 moves into a staking output of this wallet, under key %2. It stays locked for %3 from when "
                      "the transaction confirms: until then it cannot be withdrawn. It counts as stake from the block "
                      "that confirms it.")
                       .arg(AmountIn(total, s.asset, w), Q(s.pubkey), LockText(s));
    if (s.signing_key) {
        text += QLatin1Char(' ') + Tr("It carries this computer's signing key, so the committee can sign the blocks "
                                      "it leads.");
    }
    text += QStringLiteral("\n\n") + FeeSentence(b, w, Tr("paid from this wallet"));
    return text + QStringLiteral("\n\n") + Tr("Stake now?");
}

QString SignText(const Built& b, const Words& w)
{
    const std::vector<Output> stakes = OutputsOf(b, "stake");
    if (stakes.empty()) return QString();
    const Output& s = stakes.front();
    QString text = Tr("This computer will sign blocks with your stake under key %1%2 and collect their fees, from "
                      "when the transaction confirms.")
                       .arg(Q(s.pubkey), w.wallet.isEmpty() ? QString() : Tr(" in %1").arg(w.wallet));
    text += QStringLiteral("\n\n") + Tr("Keep it on and connected. While it is off, your stake earns nothing and the "
                                        "network is a signer short.");
    text += QStringLiteral("\n\n") + Tr("To set this up, %1 is added to your stake in a new output that carries this "
                                        "computer's signing key. That output stays locked for %2 from when it "
                                        "confirms.")
                                         .arg(AmountIn(s.amount, s.asset, w), LockText(s));
    text += QLatin1Char(' ') + FeeSentence(b, w, Tr("paid from this wallet"));
    return text + QStringLiteral("\n\n") + Tr("Start producing blocks with it now?");
}

QString WithdrawText(const Built& b, const Words& w)
{
    const UniValue& r = b.result;
    CAmount unstaked = 0;
    if (!ReadAmount(r["unstaked"], unstaked)) return QString();
    QString text = w.wallet.isEmpty()
        ? Tr("You are about to withdraw %1 from your stake.").arg(AmountIn(unstaked, w.policy_asset, w))
        : Tr("%1 leaves your stake in %2 when the withdrawal confirms.").arg(AmountIn(unstaked, w.policy_asset, w), w.wallet);

    QStringList spent;
    for (const Input& in : InputsOf(b, "stake")) {
        spent << Tr("%1 (%2)").arg(Outpoint(in), AmountIn(in.spent.amount, in.spent.asset, w));
    }
    if (!spent.isEmpty()) text += QLatin1Char(' ') + Tr("It spends: %1.").arg(spent.join(QStringLiteral(", ")));

    const bool from_wallet = SpendsWalletCoins(b);
    text += QStringLiteral("\n\n");
    const std::vector<Output> unbonding = OutputsOf(b, "unbonding");
    if (!unbonding.empty()) {
        CAmount total = 0;
        for (const Output& o : unbonding) total += o.amount;
        const int64_t depth = r["unbond_depth"].isNum() ? r["unbond_depth"].get_int64() : 0;
        text += Tr("%1 does not come back right away: it moves into an unbonding output that only this wallet can "
                   "spend, and can be claimed into the wallet %2 after the withdrawal confirms, with Claim on the "
                   "Withdraw stake card.")
                    .arg(AmountIn(total, unbonding.front().asset, w), IdleStake::LockLength(depth, w.parent_blocks));
    } else {
        for (const Output& o : OutputsOf(b, "address")) {
            if (o.asset != w.policy_asset || o.n != 0) continue;   // the withdrawal pays its first output
            text += Tr("%1 goes to %2 as soon as the withdrawal confirms.").arg(AmountIn(o.amount, o.asset, w), Destination(o));
        }
    }
    text += QLatin1Char(' ') + FeeSentence(b, w, from_wallet ? Tr("paid from this wallet's other coins")
                                                              : Tr("paid out of the amount withdrawn"));

    for (const Output& s : OutputsOf(b, "stake")) {
        text += QStringLiteral("\n\n") + Tr("A staked coin is split to withdraw this exact amount: the other %1 is "
                                            "staked again under key %2, locked for %3 from when the withdrawal "
                                            "confirms.")
                                             .arg(AmountIn(s.amount, s.asset, w), Q(s.pubkey), LockText(s));
    }

    if (r["stake_before"].isNum() && r["stake_after"].isNum()) {
        const int64_t before = r["stake_before"].get_int64(), after = r["stake_after"].get_int64();
        text += QStringLiteral("\n\n") + Tr("When the withdrawal confirms, this wallet's registered stake drops from "
                                            "%1 to %2")
                                             .arg(Amount(before), AmountIn(after, w.policy_asset, w));
        if (r["share_before"].isNum()) {
            const double share_before = r["share_before"].get_real();
            const double share_after = r["share_after"].isNum() ? r["share_after"].get_real() : 0.0;
            text += after <= 0 || share_after <= 0
                ? Tr(", and its share of the network stake goes from %1 to nothing.").arg(Percent(share_before))
                : Tr(", and its share of the network stake goes from %1 to about %2.").arg(Percent(share_before), Percent(share_after));
        } else {
            text += QLatin1Char('.');
        }
    }
    QStringList pools;
    bool split = false;
    for (size_t i = 0; r["lent_to"].isArray() && i < r["lent_to"].size(); ++i) {
        const QString signer = Q(r["lent_to"][i]["signer"].getValStr());
        if (!pools.contains(signer)) pools << signer;
        split |= r["lent_to"][i]["mode"].getValStr() == "split";
    }
    if (!pools.isEmpty()) {
        text += QLatin1Char(' ') + Tr("This stake is lent to pool %1: the pool loses its weight, and you stop earning "
                                      "from the pool for it.").arg(pools.join(QStringLiteral(", ")));
    }
    if (split) {
        text += QStringLiteral("\n\n") + Tr("Collect your pool rewards first. The pool pays its members when someone "
                                            "collects, and whatever it owes you and has not paid when this "
                                            "withdrawal confirms is lost: use \"Collect my pool rewards\" on the pool "
                                            "card before withdrawing.");
    }
    return text + QStringLiteral("\n\n") + Tr("Withdraw now?");
}

QString SpeedUpText(const Built& b, const Words& w)
{
    const UniValue& r = b.result;
    CAmount old_fee = 0, fee = 0, amount = 0;
    if (!ReadAmount(r["old_fee"], old_fee) || !ReadAmount(r["fee"], fee) || !ReadAmount(r["amount"], amount)) return QString();
    const std::string fee_asset = r["fee_asset"].getValStr(), old_asset = r["old_fee_asset"].getValStr();
    QString text = Tr("The withdrawal waiting to confirm (transaction %1) is replaced by one that pays a network fee "
                      "of %2 instead of %3. A higher fee can help it confirm sooner. Only one of the two can ever "
                      "confirm.")
                       .arg(Q(r["replaced_txid"].getValStr()), AmountIn(fee, fee_asset, w), AmountIn(old_fee, old_asset, w));
    QStringList spent;
    for (const Input& in : InputsOf(b, "stake")) spent << Tr("%1 (%2)").arg(Outpoint(in), AmountIn(in.spent.amount, in.spent.asset, w));
    if (!spent.isEmpty()) text += QLatin1Char(' ') + Tr("It spends the same staking outputs: %1.").arg(spent.join(QStringLiteral(", ")));
    const QString dest = r["destination"].getValStr() == "unbonding" ? Tr("unbonding") : Q(r["destination"].getValStr());
    text += QStringLiteral("\n\n");
    text += SpendsWalletCoins(b)
        ? Tr("The fee is paid from this wallet's other coins, so the amount does not change: %1 goes to %2.")
              .arg(AmountIn(amount, w.policy_asset, w), dest)
        : Tr("The fee is paid out of the amount withdrawn, so it is smaller by the extra fee: %1 goes to %2.")
              .arg(AmountIn(amount, w.policy_asset, w), dest);
    return text + QStringLiteral("\n\n") + Tr("Re-send it with the higher fee?");
}

QString ClaimText(const Built& b, const Words& w)
{
    const std::vector<Input> claimed = InputsOf(b, "unbonding");
    if (claimed.empty()) return QString();
    QStringList list;
    for (const Input& in : claimed) list << Tr("%1 (%2)").arg(Outpoint(in), AmountIn(in.spent.amount, in.spent.asset, w));
    QString text = Tr("These unbonding outputs, whose wait is over, are claimed: %1.").arg(list.join(QStringLiteral(", ")));
    for (const Output& o : OutputsOf(b, "address")) {
        if (o.n != 0) continue;
        text += QStringLiteral("\n\n") + Tr("%1 goes to %2, as a normal incoming payment.").arg(AmountIn(o.amount, o.asset, w), Destination(o));
    }
    text += QLatin1Char(' ') + FeeSentence(b, w, SpendsWalletCoins(b) ? Tr("paid from this wallet's other coins")
                                                                       : Tr("paid out of the amount claimed"));
    return text + QStringLiteral("\n\n") + Tr("Claim now?");
}

QString DelegateText(const Built& b, const Words& w, const QString& pool_terms)
{
    const std::vector<Output> records = OutputsOf(b, "delegation");
    if (records.empty()) return QString();
    const Output& record = records.front();
    QString text = Tr("The block-signing rights of key %1 go to pool %2.").arg(Q(record.controller), Q(record.signer));
    if (b.result["delegated_weight"].isNum()) {
        text += QLatin1Char(' ') + Tr("The record lends the pool all the stake key %1 holds while the record lasts: "
                                      "%2 once this confirms.")
                                       .arg(Q(record.controller), AmountIn(b.result["delegated_weight"].get_int64(), w.policy_asset, w));
    }
    if (!pool_terms.isEmpty()) text += QStringLiteral("\n\n") + pool_terms;
    text += QStringLiteral("\n\n");
    text += b.txs.size() > 1 ? Tr("This sends %1 transactions:").arg(b.txs.size()) : Tr("This sends one transaction:");
    for (size_t i = 0; i < b.txs.size(); ++i) {
        const Tx& tx = b.txs[i];
        QStringList parts;
        for (const Output& o : tx.outputs) {
            bool spent_later = false;
            for (size_t k = i + 1; k < b.txs.size(); ++k) {
                for (const Input& in : b.txs[k].inputs) spent_later |= in.txid == tx.txid && in.vout == o.n;
            }
            if (o.kind == "stake") {
                parts << Tr("%1 moves into a new stake under key %2, locked for %3 from when it confirms")
                             .arg(AmountIn(o.amount, o.asset, w), Q(o.pubkey), LockText(o));
            } else if (o.kind == "delegation") {
                parts << Tr("%1 is set aside in the membership record, which comes back when you leave, less a "
                            "network fee").arg(AmountIn(o.amount, o.asset, w));
            } else if (o.kind == "address" && spent_later && o.pubkey == record.controller) {
                parts << Tr("%1 is paid to key %2 (%3), and the next transaction spends it: that is how the network "
                            "knows the membership is yours").arg(AmountIn(o.amount, o.asset, w), Q(o.pubkey), Q(o.address));
            }
        }
        for (const Input& in : tx.inputs) {
            if (in.known && in.spent.kind == "delegation") {
                parts << Tr("the membership record moves from pool %1, and pays its fee out of what it holds")
                             .arg(Q(in.spent.signer));
            }
        }
        parts << Tr("network fee %1").arg(AmountIn(tx.fee, tx.fee_asset, w));
        text += QLatin1Char('\n') + QString::number(i + 1) + QStringLiteral(". ") + parts.join(QStringLiteral("; ")) + QLatin1Char('.');
    }
    text += QStringLiteral("\n\n") +
            Tr("Your coins do NOT move to the pool, and it can never spend them: only this wallet can. Leaving the "
               "pool returns what the membership holds, less a network fee, and needs no one's permission.\n\n"
               "What you are trusting it for is the reward: check what it has committed to paying first. A pool "
               "that has committed to nothing keeps everything the blocks it produces earn.");
    return text + QStringLiteral("\n\n") + Tr("Delegate now?");
}

QString LeaveText(const Built& b, const Words& w)
{
    const std::vector<Input> records = InputsOf(b, "delegation");
    if (records.empty()) return QString();
    std::map<std::string, int64_t> weights;
    const UniValue& reclaimed = b.result["reclaimed"];
    for (size_t i = 0; reclaimed.isArray() && i < reclaimed.size(); ++i) {
        if (reclaimed[i]["weight"].isNum()) weights[reclaimed[i]["controller"].getValStr()] = reclaimed[i]["weight"].get_int64();
    }
    QString text = Tr("This leaves:");
    for (const Input& in : records) {
        const auto it = weights.find(in.spent.controller);
        text += QLatin1Char('\n') + Tr("%1 of your stake (key %2), lent to pool %3; its record holds %4")
                                        .arg(AmountIn(it == weights.end() ? 0 : it->second, w.policy_asset, w),
                                             Q(in.spent.controller), Q(in.spent.signer),
                                             AmountIn(in.spent.amount, in.spent.asset, w));
    }
    for (const Output& o : OutputsOf(b, "address")) {
        if (o.n != 0) continue;
        text += QStringLiteral("\n\n") + Tr("%1 comes back to %2: what the records hold, less the network fee.")
                                             .arg(AmountIn(o.amount, o.asset, w), Destination(o));
    }
    text += QLatin1Char(' ') + FeeSentence(b, w, Tr("paid out of the records"));
    text += QStringLiteral("\n\n") +
            Tr("Your stake's weight counts for you again from the confirmation, and the pool loses it.\n\n"
               "This does NOT withdraw your stake: your coins were never moved by delegating and are not moved now. "
               "To withdraw it, use \"Withdraw stake\" above.\n\nAfterwards this wallet must be online and producing "
               "to earn from the stake itself.");
    return text + QStringLiteral("\n\n") + Tr("Leave the pool?");
}

QString AnnounceText(const Built& b, const Words& w)
{
    const std::vector<Output> records = OutputsOf(b, "payout_record");
    if (records.empty()) return QString();
    const Output& p = records.front();
    const QString cut = QString::number(std::max<int64_t>(p.commission_bp, 0) / 100.0, 'f', 2);
    QString text;
    if (p.mode == "split") {
        text = Tr("From block %1 on, every block key %2 produces pays into your pool's pot, and anyone may trigger the "
                  "payout that sends every member its exact share. You keep %3% as commission. The chain enforces "
                  "all of it: a block of yours that pays anywhere else is invalid, and so is a payout that "
                  "shortchanges anyone.")
                   .arg(IdleStake::Count(p.activation), Q(p.signer), cut);
    } else if (p.mode == "lottery") {
        text = Tr("From block %1 on, every block key %2 produces must pay one of your members, drawn by stake weight, "
                  "and you keep %3% of blocks as commission. The chain enforces this: a block of yours that pays "
                  "anyone else is invalid.")
                   .arg(IdleStake::Count(p.activation), Q(p.signer), cut);
    } else {
        const std::string address = b.result["address"].getValStr();
        text = address.empty()
            ? Tr("From block %1 on, every block key %2 produces must pay the script %3, byte for byte. The chain "
                 "checks only that: if those bytes cannot be spent by anyone, every reward this key earns is burned.")
                  .arg(IdleStake::Count(p.activation), Q(p.signer), Q(p.payout_script))
            : Tr("From block %1 on, every block key %2 produces must pay %3. The chain enforces that, but it does not "
                 "check the address shares anything with your members, and they can see that.")
                  .arg(IdleStake::Count(p.activation), Q(p.signer), Q(address));
    }
    if (b.result["notice_blocks"].isNum()) {
        text += QStringLiteral("\n\n") + Tr("It cannot bind sooner: the chain requires a notice of %1 blocks, so your "
                                            "members can read it and leave first. Until then your current "
                                            "arrangement stands.")
                                             .arg(IdleStake::Count(b.result["notice_blocks"].get_int64()));
    }
    text += QStringLiteral("\n\n") + Tr("%1 is set aside in the announcement's record.").arg(AmountIn(p.amount, p.asset, w));
    if (b.txs.size() > 1) {
        text += QLatin1Char(' ') + Tr("A payment to your key goes first, which the announcement spends: that is how "
                                      "the network knows the policy is yours.");
    }
    text += QLatin1Char(' ') + FeeSentence(b, w, Tr("paid from this wallet"));
    return text + QStringLiteral("\n\n") + Tr("Announce it?");
}

bool UnderAThird(int64_t pool_weight, int64_t network, int64_t stake, bool stake_counted)
{
    const int64_t added = std::max<int64_t>(stake, 0);
    const int64_t after = network + (stake_counted ? 0 : added);
    return after > 0 && 3 * (std::max<int64_t>(pool_weight, 0) + added) < after;
}

} // namespace StakingStep
