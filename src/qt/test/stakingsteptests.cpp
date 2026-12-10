// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/stakingsteptests.h>

#include <qt/idlestake.h>
#include <qt/stakingstep.h>
#include <key_io.h>
#include <script/standard.h>
#include <util/strencodings.h>

#include <univalue.h>
#include <util/string.h>

#include <string>

namespace {

const std::string ASSET = std::string(64, 'a');
const std::string KEY_A = "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const std::string KEY_B = "03bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const std::string POOL_1 = "021111111111111111111111111111111111111111111111111111111111111111";
const std::string POOL_2 = "022222222222222222222222222222222222222222222222222222222222222222";
const std::string TX_1 = std::string(64, '1');
const std::string TX_2 = std::string(64, '2');
const std::string PREV_1 = std::string(64, '7');
const std::string PREV_2 = std::string(64, '8');
const std::string PREV_3 = std::string(64, '9');
const int64_t COIN_ = 100000000;

UniValue Json(const std::string& json)
{
    UniValue v;
    if (!v.read(json)) throw std::runtime_error("bad test JSON: " + json);
    return v;
}

std::string Out(int n, const std::string& amount, const std::string& kind, const std::string& extra = "")
{
    return "{\"n\":" + ToString(n) + ",\"amount\":" + amount + ",\"confidential\":false,\"asset\":\"" + ASSET +
           "\",\"kind\":\"" + kind + "\"" + extra + "}";
}

std::string In(const std::string& txid, int vout, const std::string& amount, const std::string& kind,
               const std::string& extra = "", bool built_here = false)
{
    return "{\"txid\":\"" + txid + "\",\"vout\":" + ToString(vout) + ",\"amount\":" + amount +
           ",\"confidential\":false,\"asset\":\"" + ASSET + "\",\"kind\":\"" + kind + "\"" + extra +
           ",\"built_here\":" + (built_here ? "true" : "false") + "}";
}

std::string Tx(const std::string& txid, const std::string& hex, const std::string& fee, const std::string& inputs,
               const std::string& outputs)
{
    return "{\"txid\":\"" + txid + "\",\"wtxid\":\"" + txid + "\",\"hex\":\"" + hex + "\",\"vsize\":300,\"inputs\":[" +
           inputs + "],\"outputs\":[" + outputs + "],\"fee\":" + fee + ",\"fee_asset\":\"" + ASSET + "\"}";
}

StakingStep::Built Build(const std::string& result, const std::string& txs)
{
    return StakingStep::Parse(Json("{\"result\":" + result + ",\"transactions\":[" + txs + "]}"));
}

StakingStep::Words W(bool wallet = false)
{
    StakingStep::Words w;
    w.ticker = QStringLiteral("SEQ");
    w.policy_asset = ASSET;
    w.wallet = wallet ? QStringLiteral("wallet \"alice\"") : QString();
    w.parent_blocks = true;
    return w;
}

QString A(int64_t atoms)
{
    return StakingStep::Amount(atoms) + QStringLiteral(" SEQ");
}

QString Q(const std::string& s)
{
    return QString::fromStdString(s);
}

std::string StakeOut(int n, const std::string& amount, const std::string& lock, bool bls = true)
{
    return Out(n, amount, "stake", ",\"pubkey\":\"" + KEY_A + "\"," + lock + (bls ? ",\"blspubkey\":\"" + std::string(96, 'c') + "\"" : ""));
}

} // namespace

void StakingStepTests::yesSendsTheBuiltBytes()
{
    const StakingStep::Built b = Build("{}", Tx(TX_1, "0200aa", "0.0001", "", Out(0, "1", "address", ",\"address\":\"x\",\"mine\":true")) + "," +
                                             Tx(TX_2, "0200bb", "0.0002", In(TX_1, 0, "1", "address", ",\"address\":\"x\",\"mine\":true", true), Out(0, "0.0002", "fee")));
    QVERIFY(b.ok);
    const UniValue send = StakingStep::SendParams(b);
    // One argument: the transactions, as built, in the order built.
    QCOMPARE((int)send.size(), 1);
    QCOMPARE((int)send[0].size(), 2);
    QCOMPARE(send[0][0].get_str(), std::string("0200aa"));
    QCOMPARE(send[0][1].get_str(), std::string("0200bb"));
    const UniValue drop = StakingStep::DropParams(b);
    QCOMPARE(drop[0][0].get_str(), TX_1);
    QCOMPARE(drop[0][1].get_str(), TX_2);
}

void StakingStepTests::unreadableBuildShowsNothing()
{
    QVERIFY(!StakingStep::Parse(Json("{\"result\":{}}")).ok);
    QVERIFY(!StakingStep::Parse(Json("{\"result\":{},\"transactions\":[]}")).ok);
    QVERIFY(!StakingStep::Parse(Json("{\"result\":{},\"transactions\":[{\"txid\":\"" + TX_1 + "\"}]}")).ok);
    // A build without the output a confirmation describes gives no confirmation,
    // and the page then sends nothing.
    const StakingStep::Built none = Build("{}", Tx(TX_1, "00", "0.0001", "", Out(0, "0.0001", "fee")));
    QVERIFY(none.ok);
    QVERIFY(StakingStep::StakeText(none, W()).isEmpty());
    QVERIFY(StakingStep::SignText(none, W()).isEmpty());
    QVERIFY(StakingStep::WithdrawText(none, W()).isEmpty());
    QVERIFY(StakingStep::SpeedUpText(none, W()).isEmpty());
    QVERIFY(StakingStep::ClaimText(none, W()).isEmpty());
    QVERIFY(StakingStep::DelegateText(none, W(), QString()).isEmpty());
    QVERIFY(StakingStep::LeaveText(none, W()).isEmpty());
    QVERIFY(StakingStep::AnnounceText(none, W()).isEmpty());
}

void StakingStepTests::stakeIsShownFromTheBuild()
{
    const auto text = [](const std::string& amount, const std::string& lock, const std::string& fee) {
        return StakingStep::StakeText(Build("{}", Tx(TX_1, "00", fee, "", StakeOut(0, amount, lock) + "," + Out(1, fee, "fee"))), W());
    };
    const QString t = text("41000", "\"lock_seconds\":1296000", "0.00000547");
    QVERIFY(t.contains(A(41000 * COIN_)));
    QVERIFY(t.contains(Q(KEY_A)));
    QVERIFY(t.contains(IdleStake::ApproxDuration(1296000)));
    QVERIFY(t.contains(A(547)));
    QVERIFY(t.contains(QStringLiteral("signing key")));
    // Every figure follows the build: another amount, lock or fee, another text.
    QVERIFY(text("41001", "\"lock_seconds\":1296000", "0.00000547").contains(A(41001 * COIN_)));
    QVERIFY(text("41000", "\"lock_seconds\":2048", "0.00000547").contains(IdleStake::ApproxDuration(2048)));
    QVERIFY(text("41000", "\"lock_seconds\":1296000", "0.00000999").contains(A(999)));
    // A height lock is shown as one: its blocks and how long they take.
    QVERIFY(text("41000", "\"lock_blocks\":43200", "0.00000547").contains(IdleStake::LockLength(43200, false)));
}

void StakingStepTests::signIsShownFromTheBuild()
{
    const QString t = StakingStep::SignText(Build("{}", Tx(TX_1, "00", "0.00000600", "",
                                                           StakeOut(0, "0.00000300", "\"lock_seconds\":1296448") + "," + Out(1, "0.00000600", "fee"))), W(true));
    QVERIFY(t.contains(A(300)));
    QVERIFY(t.contains(Q(KEY_A)));
    QVERIFY(t.contains(IdleStake::ApproxDuration(1296448)));
    QVERIFY(t.contains(QStringLiteral("wallet \"alice\"")));
    QVERIFY(t.contains(A(600)));
    QVERIFY(!t.contains(QStringLiteral("like the rest")));
}

void StakingStepTests::withdrawIsShownFromTheBuild()
{
    const std::string result = "{\"unstaked\":30000,\"amount\":29999.9999,\"stake_before\":" + ToString(80000 * COIN_) +
                               ",\"stake_after\":" + ToString(50000 * COIN_) +
                               ",\"share_before\":0.4,\"share_after\":0.25,\"lent_to\":[{\"controller\":\"" + KEY_A +
                               "\",\"signer\":\"" + POOL_1 + "\",\"mode\":\"split\"}]}";
    const std::string ins = In(PREV_1, 0, "40000", "stake", ",\"pubkey\":\"" + KEY_A + "\",\"lock_blocks\":10");
    const std::string outs = Out(0, "29999.9999", "address", ",\"address\":\"tb1qdest\",\"mine\":true") + "," +
                             StakeOut(1, "10000", "\"lock_seconds\":1296000", false) + "," + Out(2, "0.0001", "fee");
    const QString t = StakingStep::WithdrawText(Build(result, Tx(TX_1, "00", "0.0001", ins, outs)), W());
    QVERIFY(t.contains(A(30000 * COIN_)));
    QVERIFY(t.contains(Q(PREV_1.substr(0, 16))));                  // the output it spends
    QVERIFY(t.contains(A(40000 * COIN_)));
    QVERIFY(t.contains(QStringLiteral("tb1qdest")));
    QVERIFY(t.contains(A(10000 * COIN_)));                          // the remainder...
    QVERIFY(t.contains(IdleStake::ApproxDuration(1296000)));        // ...and its lock, as built
    QVERIFY(t.contains(QStringLiteral("paid out of the amount withdrawn")));
    QVERIFY(t.contains(QStringLiteral("Collect your pool rewards first")));
    QVERIFY(t.contains(Q(POOL_1)));
    // Everything withdrawn: the share goes to nothing, said so.
    const std::string all = "{\"unstaked\":40000,\"stake_before\":" + ToString(40000 * COIN_) +
                            ",\"stake_after\":0,\"share_before\":0.003,\"share_after\":0,\"lent_to\":[]}";
    const QString t2 = StakingStep::WithdrawText(Build(all, Tx(TX_1, "00", "0.0001", ins,
                                                                Out(0, "39999.9999", "address", ",\"address\":\"tb1qdest\",\"mine\":true") + "," + Out(1, "0.0001", "fee"))), W());
    QVERIFY(t2.contains(QStringLiteral("to nothing")));
    QVERIFY(!t2.contains(QStringLiteral("to about")));
    QVERIFY(!t2.contains(QStringLiteral("Collect your pool rewards")));
}

void StakingStepTests::withdrawIntoUnbonding()
{
    const std::string result = "{\"unstaked\":40000,\"unbonding\":true,\"unbond_depth\":2016,\"lent_to\":[]}";
    const std::string ins = In(PREV_1, 0, "40000", "stake", ",\"pubkey\":\"" + KEY_A + "\",\"lock_seconds\":1024");
    const std::string outs = Out(0, "39999.9999", "unbonding", ",\"pubkey\":\"" + KEY_A + "\"") + "," + Out(1, "0.0001", "fee");
    const QString t = StakingStep::WithdrawText(Build(result, Tx(TX_1, "00", "0.0001", ins, outs)), W(true));
    QVERIFY(t.contains(A(3999999990000)));
    QVERIFY(t.contains(IdleStake::LockLength(2016, true)));
    QVERIFY(t.contains(QStringLiteral("wallet \"alice\"")));
    QVERIFY(!t.contains(QStringLiteral("checkpoint"), Qt::CaseInsensitive));
}

void StakingStepTests::speedUpSaysWhatTheFeeComesOutOf()
{
    const std::string result = "{\"replaced_txid\":\"" + PREV_3 + "\",\"old_fee\":0.0001,\"old_fee_asset\":\"" + ASSET +
                               "\",\"fee\":0.0003,\"fee_asset\":\"" + ASSET + "\",\"amount\":39999.9997,\"destination\":\"tb1qdest\"}";
    const std::string stake_in = In(PREV_1, 0, "40000", "stake", ",\"pubkey\":\"" + KEY_A + "\"");
    const QString t = StakingStep::SpeedUpText(Build(result, Tx(TX_1, "00", "0.0003", stake_in, Out(0, "39999.9997", "address", ",\"address\":\"tb1qdest\",\"mine\":true") + "," + Out(1, "0.0003", "fee"))), W());
    QVERIFY(t.contains(QStringLiteral("can help")));
    QVERIFY(!t.contains(QStringLiteral("picked up sooner")));
    QVERIFY(t.contains(A(30000)));
    QVERIFY(t.contains(A(10000)));
    QVERIFY(t.contains(QStringLiteral("smaller by the extra fee")));
    // Paid from the wallet's other coins: the amount does not change, and it says so.
    const std::string coin_in = In(PREV_2, 1, "1", "address", ",\"address\":\"tb1qcoin\",\"mine\":true");
    const QString t2 = StakingStep::SpeedUpText(Build(result, Tx(TX_1, "00", "0.0003", stake_in + "," + coin_in, Out(0, "39999.9997", "address", ",\"address\":\"tb1qdest\",\"mine\":true") + "," + Out(1, "0.0003", "fee"))), W());
    QVERIFY(t2.contains(QStringLiteral("does not change")));
    QVERIFY(!t2.contains(QStringLiteral("smaller by the extra fee")));
}

void StakingStepTests::claimShowsEveryOutputItSpends()
{
    const std::string two = In(PREV_1, 0, "100", "unbonding", ",\"pubkey\":\"" + KEY_A + "\"") + "," +
                            In(PREV_2, 3, "200", "unbonding", ",\"pubkey\":\"" + KEY_A + "\"");
    const std::string outs = Out(0, "299.9999", "address", ",\"address\":\"tb1qhome\",\"mine\":true") + "," + Out(1, "0.0001", "fee");
    const QString t = StakingStep::ClaimText(Build("{}", Tx(TX_1, "00", "0.0001", two, outs)), W());
    QVERIFY(t.contains(Q(PREV_1.substr(0, 16)) + QStringLiteral("…:0")));
    QVERIFY(t.contains(Q(PREV_2.substr(0, 16)) + QStringLiteral("…:3")));
    QVERIFY(t.contains(A(29999990000)));
    QVERIFY(t.contains(QStringLiteral("tb1qhome")));
    // A third output in the build is a third output on screen: the set shown is
    // the set spent.
    const std::string three = two + "," + In(PREV_3, 1, "50", "unbonding", ",\"pubkey\":\"" + KEY_A + "\"");
    const QString t3 = StakingStep::ClaimText(Build("{}", Tx(TX_1, "00", "0.0001", three, outs)), W());
    QVERIFY(t3.contains(Q(PREV_3.substr(0, 16)) + QStringLiteral("…:1")));
    QVERIFY(t3.contains(A(50 * COIN_)));
}

void StakingStepTests::delegateShowsBothTransactions()
{
    const std::string pay = Tx(TX_1, "01", "0.00002", In(PREV_1, 0, "5", "address", ",\"address\":\"tb1qcoin\",\"mine\":true"),
                               Out(0, "0.00000600", "address", ",\"address\":\"tb1qkey\",\"mine\":true,\"pubkey\":\"" + KEY_A + "\"") + "," +
                               Out(1, "4.99997", "address", ",\"address\":\"tb1qchange\",\"mine\":true,\"change\":true") + "," + Out(2, "0.00002", "fee"));
    // The record's transaction spends the payment to the key and the payment's change.
    const std::string rec = Tx(TX_2, "02", "0.00005", In(TX_1, 0, "0.00000600", "address", ",\"address\":\"tb1qkey\",\"mine\":true", true) + "," +
                                                        In(TX_1, 1, "4.99997", "address", ",\"address\":\"tb1qchange\",\"mine\":true", true),
                               StakeOut(0, "150", "\"lock_seconds\":1296000", false) + "," +
                               Out(1, "0.0007", "delegation", ",\"controller\":\"" + KEY_A + "\",\"signer\":\"" + POOL_1 + "\"") + "," +
                               Out(2, "0", "statement") + "," + Out(3, "49.99", "address", ",\"address\":\"tb1qchange2\",\"mine\":true") + "," +
                               Out(4, "0.00005", "fee"));
    const std::string result = "{\"delegated_weight\":" + ToString(150 * COIN_) + ",\"staked\":150}";
    const QString t = StakingStep::DelegateText(Build(result, pay + "," + rec), W(), QStringLiteral("POOL TERMS"));
    QVERIFY(t.contains(Q(KEY_A)));
    QVERIFY(t.contains(Q(POOL_1)));
    QVERIFY(t.contains(A(150 * COIN_)));
    QVERIFY(t.contains(IdleStake::ApproxDuration(1296000)));
    QVERIFY(t.contains(A(70000)));                 // the record
    QVERIFY(t.contains(A(600)));                   // the payment the record spends
    QVERIFY(t.contains(QStringLiteral("tb1qkey")));
    QVERIFY(!t.contains(QStringLiteral("tb1qchange")));     // change is not the payment to the key
    QVERIFY(t.contains(QStringLiteral("2 transactions")));
    QVERIFY(t.contains(A(2000)) && t.contains(A(5000)));   // each fee
    QVERIFY(t.contains(QStringLiteral("POOL TERMS")));
    // Moving a membership: the record it spends names the pool it leaves.
    const std::string repoint = Tx(TX_1, "03", "0.00001", In(PREV_3, 0, "0.0007", "delegation", ",\"controller\":\"" + KEY_A + "\",\"signer\":\"" + POOL_2 + "\""),
                                   Out(0, "0.00069", "delegation", ",\"controller\":\"" + KEY_A + "\",\"signer\":\"" + POOL_1 + "\"") + "," + Out(1, "0.00001", "fee"));
    const QString t2 = StakingStep::DelegateText(Build("{\"delegated_weight\":1}", repoint), W(), QString());
    QVERIFY(t2.contains(Q(POOL_2)));
    QVERIFY(t2.contains(QStringLiteral("one transaction")));
}

void StakingStepTests::leaveShowsEveryMembership()
{
    const std::string ins = In(PREV_1, 0, "0.0007", "delegation", ",\"controller\":\"" + KEY_A + "\",\"signer\":\"" + POOL_1 + "\"") + "," +
                            In(PREV_2, 0, "0.0008", "delegation", ",\"controller\":\"" + KEY_B + "\",\"signer\":\"" + POOL_2 + "\"");
    const std::string result = "{\"reclaimed\":[{\"controller\":\"" + KEY_A + "\",\"signer\":\"" + POOL_1 + "\",\"weight\":" +
                               ToString(1000 * COIN_) + "},{\"controller\":\"" + KEY_B + "\",\"signer\":\"" + POOL_2 +
                               "\",\"weight\":" + ToString(2000 * COIN_) + "}]}";
    const QString t = StakingStep::LeaveText(Build(result, Tx(TX_1, "00", "0.00001", ins,
                                                              Out(0, "0.00149", "address", ",\"address\":\"tb1qhome\",\"mine\":true") + "," + Out(1, "0.00001", "fee"))), W());
    QVERIFY(t.contains(Q(POOL_1)) && t.contains(Q(POOL_2)));
    QVERIFY(t.contains(A(1000 * COIN_)) && t.contains(A(2000 * COIN_)));
    QVERIFY(t.contains(A(149000)));
    QVERIFY(t.contains(A(1000)));
    QVERIFY(t.contains(QStringLiteral("does NOT withdraw")));
}

void StakingStepTests::announceIsShownFromTheRecord()
{
    const std::string rec = Out(0, "0.0000066", "payout_record", ",\"signer\":\"" + KEY_A + "\",\"mode\":\"split\",\"activation\":1234,\"commission_bp\":250");
    const QString t = StakingStep::AnnounceText(Build("{\"notice_blocks\":100}", Tx(TX_1, "00", "0.00003", "", rec + "," + Out(1, "0.00003", "fee"))), W());
    QVERIFY(t.contains(QStringLiteral("2.50%")));
    QVERIFY(t.contains(QStringLiteral("1,234")));
    QVERIFY(t.contains(QStringLiteral("100 blocks")));
    QVERIFY(t.contains(A(660)));
    QVERIFY(t.contains(A(3000)));
    // Direct: the address is the record's own payout script, whatever the
    // command's answer says; a script that is no address is shown as bytes.
    const std::string script = "0014" + std::string(40, 'a');
    const std::vector<unsigned char> bytes = ParseHex(script);
    CTxDestination dest;
    QVERIFY(ExtractDestination(CScript(bytes.begin(), bytes.end()), dest));
    const QString address = QString::fromStdString(EncodeDestination(dest));
    const std::string direct = Out(0, "0.0000066", "payout_record", ",\"signer\":\"" + KEY_A + "\",\"mode\":\"direct\",\"activation\":99,\"payout_script\":\"" + script + "\"");
    const QString t2 = StakingStep::AnnounceText(Build("{\"address\":\"tb1qnotthis\"}", Tx(TX_1, "00", "0.00003", "", direct + "," + Out(1, "0.00003", "fee"))), W());
    QVERIFY(t2.contains(address));
    QVERIFY(!t2.contains(QStringLiteral("tb1qnotthis")));
    const std::string odd = Out(0, "0.0000066", "payout_record", ",\"signer\":\"" + KEY_A + "\",\"mode\":\"direct\",\"activation\":99,\"payout_script\":\"0014ab\"");
    const QString t3 = StakingStep::AnnounceText(Build("{\"address\":\"tb1qnotthis\"}", Tx(TX_1, "00", "0.00003", "", odd + "," + Out(1, "0.00003", "fee"))), W());
    QVERIFY(t3.contains(QStringLiteral("0014ab")) && !t3.contains(QStringLiteral("tb1qnotthis")));
}

void StakingStepTests::aThirdWithTheStakeAdded()
{
    // 29 + 4 = 33 of 104 after: 99 < 104, under a third.
    QVERIFY(StakingStep::UnderAThird(29, 100, 4, /*stake_counted=*/false));
    // 31 + 4 = 35 of 104: 105 >= 104, a third or more.
    QVERIFY(!StakingStep::UnderAThird(31, 100, 4, false));
    // Already counted, the total stays 100: 30 + 4 = 34, 102 >= 100.
    QVERIFY(!StakingStep::UnderAThird(30, 100, 4, true));
    // ...while uncounted it would be 34 of 104, 102 < 104: counting it twice is wrong both ways.
    QVERIFY(StakingStep::UnderAThird(30, 100, 4, false));
    QVERIFY(!StakingStep::UnderAThird(0, 0, 0, true));
}

void StakingStepTests::refusalsHaveTheirOwnFollowUp()
{
    using StakingStep::Refusal;
    // sendbuilt's refusal, as the page receives it: the kind is a field of its
    // own, and the message is never searched.
    const auto error = [](const std::string& why, const std::string& kind) {
        UniValue e(UniValue::VOBJ);
        e.pushKV("code", -26);
        e.pushKV("message", "nothing was sent: " + why);
        e.pushKV("sent", UniValue(UniValue::VARR));
        e.pushKV("why", why);
        if (!kind.empty()) e.pushKV("kind", kind);
        return e;
    };
    // An id carrying "fee" (and words that would once have been searched for)
    // decides nothing: only the field does.
    const std::string fee_id = "00fee000c0de0000000000000000000000000000000000000000000000feefee";
    const std::string loud = "the node refused transaction " + fee_id + " (too-long-mempool-chain): coin expired, fee";
    QCOMPARE(StakingStep::KindOf(error(loud, "")), Refusal::OTHER);
    QCOMPARE(StakingStep::KindOf(error("the statement in transaction " + fee_id + " has expired", "")), Refusal::OTHER);
    QCOMPARE(StakingStep::KindOf(error("anything", "statement-expired")), Refusal::EXPIRED);
    QCOMPARE(StakingStep::KindOf(error("anything", "coin-spent")), Refusal::COIN_GONE);
    QCOMPARE(StakingStep::KindOf(error("anything", "fee-rules")), Refusal::FEE_RULES);
    QCOMPARE(StakingStep::KindOf(error("anything", "something-new")), Refusal::OTHER);
    QCOMPARE(StakingStep::KindOf(UniValue(UniValue::VSTR)), Refusal::OTHER);
    // Each follow-up names its own cause, and only that one.
    const QString why = QString::fromStdString(loud);
    const QString expired = StakingStep::StartAgainText(why, Refusal::EXPIRED);
    QVERIFY(expired.contains(QStringLiteral("statement it carries")) && !expired.contains(QStringLiteral("coin it spends")));
    const QString coin = StakingStep::StartAgainText(why, Refusal::COIN_GONE);
    QVERIFY(coin.contains(QStringLiteral("A coin it spends was spent by another transaction")));
    QVERIFY(!coin.contains(QStringLiteral("statement it carries")) && !coin.contains(QStringLiteral("fee rules")));
    QVERIFY(StakingStep::StartAgainText(why, Refusal::FEE_RULES).contains(QStringLiteral("fee rules changed")));
    const QString t = StakingStep::StartAgainText(why, Refusal::OTHER);
    QVERIFY(!t.contains(QStringLiteral("coin it spends")) && !t.contains(QStringLiteral("statement it carries")) &&
            !t.contains(QStringLiteral("fee rules")));
    QVERIFY(t.contains(QStringLiteral("Start again?")));
    // A step that cannot renew its statement offers no Start again for an
    // expired one, which could only be refused again; it does for the rest.
    QVERIFY(!StakingStep::OffersStartAgain(Refusal::EXPIRED, /*renews_statements=*/false));
    for (Refusal k : {Refusal::COIN_GONE, Refusal::FEE_RULES, Refusal::OTHER}) {
        QVERIFY(StakingStep::OffersStartAgain(k, false));
    }
    for (Refusal k : {Refusal::EXPIRED, Refusal::COIN_GONE, Refusal::FEE_RULES, Refusal::OTHER}) {
        QVERIFY(StakingStep::OffersStartAgain(k, true));
    }
    const QString no = StakingStep::NoStartAgainText(QStringLiteral("the statement in transaction 11 has expired"));
    QVERIFY(no.contains(QStringLiteral("cannot renew")) && !no.contains(QStringLiteral("Start again?")));
}

void StakingStepTests::halfSentSaysWhatWentOut()
{
    const std::string pay = Tx(TX_1, "01", "0.00002", In(PREV_1, 0, "5", "address", ",\"address\":\"tb1qcoin\",\"mine\":true"),
                               Out(0, "0.00000028", "address", ",\"address\":\"tb1qkey\",\"mine\":true,\"pubkey\":\"" + KEY_A + "\"") + "," +
                               Out(1, "4.99997", "address", ",\"address\":\"tb1qchange\",\"mine\":true,\"change\":true") + "," + Out(2, "0.00002", "fee"));
    const std::string rec = Tx(TX_2, "02", "0.00005", In(TX_1, 0, "0.00000028", "address", ",\"address\":\"tb1qkey\",\"mine\":true", true),
                               StakeOut(0, "150", "\"lock_seconds\":1296000", false) + "," +
                               Out(1, "0.0007", "delegation", ",\"controller\":\"" + KEY_A + "\",\"signer\":\"" + POOL_1 + "\"") + "," +
                               Out(2, "0.00005", "fee"));
    const StakingStep::Built b = Build("{}", pay + "," + rec);
    const QString t = StakingStep::PartialText(b, 1, QStringLiteral("bad-record-auth-expired"), QStringLiteral("press it again."), W());
    QVERIFY(t.contains(QStringLiteral("Sent (1 of 2)")));
    QVERIFY(t.contains(A(28)) && t.contains(Q(KEY_A)) && t.contains(QStringLiteral("tb1qkey")));
    QVERIFY(!t.contains(QStringLiteral("tb1qchange")));
    QVERIFY(t.contains(QStringLiteral("Not sent (2 of 2)")));
    QVERIFY(t.contains(A(150 * COIN_)) && t.contains(QStringLiteral("membership record")) && t.contains(Q(POOL_1)));
    QVERIFY(t.contains(QStringLiteral("bad-record-auth-expired")));
    QVERIFY(t.endsWith(QStringLiteral("press it again.")));
    // Nothing sent, or everything: not a half-sent step.
    QVERIFY(StakingStep::PartialText(b, 0, QString(), QString(), W()).isEmpty());
    QVERIFY(StakingStep::PartialText(b, 2, QString(), QString(), W()).isEmpty());
}

void StakingStepTests::contextIsLabelled()
{
    const QString label = QStringLiteral("Read from the chain when this step was built, not part of what is sent:");
    const auto after = [&](const QString& t, const QString& figure) {
        const int l = t.indexOf(label), f = t.indexOf(figure);
        return l >= 0 && f > l;
    };
    // Withdraw: the shares and the pools lent to are context; the amounts are not.
    const std::string result = "{\"unstaked\":30000,\"stake_before\":" + ToString(80000 * COIN_) + ",\"stake_after\":" +
                               ToString(50000 * COIN_) + ",\"share_before\":0.4,\"share_after\":0.25,\"lent_to\":[{\"signer\":\"" +
                               POOL_1 + "\",\"mode\":\"lottery\"}]}";
    const std::string ins = In(PREV_1, 0, "40000", "stake", ",\"pubkey\":\"" + KEY_A + "\",\"lock_blocks\":10");
    const std::string outs = Out(0, "29999.9999", "address", ",\"address\":\"tb1qdest\",\"mine\":true") + "," +
                             StakeOut(1, "10000", "\"lock_seconds\":1296000", false) + "," + Out(2, "0.0001", "fee");
    const QString wd = StakingStep::WithdrawText(Build(result, Tx(TX_1, "00", "0.0001", ins, outs)), W());
    QVERIFY(after(wd, QStringLiteral("registered stake drops")));
    QVERIFY(after(wd, QStringLiteral("is lent to pool")));
    QVERIFY(!after(wd, A(30000 * COIN_)) && wd.contains(A(30000 * COIN_)));   // read from the transaction
    // Withdraw into unbonding: the wait before it can be claimed is a rule of the chain.
    const std::string ur = "{\"unstaked\":40000,\"unbonding\":true,\"unbond_depth\":2016,\"lent_to\":[]}";
    const std::string uouts = Out(0, "39999.9999", "unbonding", ",\"pubkey\":\"" + KEY_A + "\"") + "," + Out(1, "0.0001", "fee");
    const QString wu = StakingStep::WithdrawText(Build(ur, Tx(TX_1, "00", "0.0001", In(PREV_1, 0, "40000", "stake", ",\"pubkey\":\"" + KEY_A + "\""), uouts)), W(true));
    QVERIFY(after(wu, IdleStake::LockLength(2016, true)));
    QVERIFY(!after(wu, A(3999999990000)) && wu.contains(A(3999999990000)));
    // Speed up: the withdrawal replaced and its fee.
    const std::string sr = "{\"replaced_txid\":\"" + PREV_3 + "\",\"old_fee\":0.0001,\"old_fee_asset\":\"" + ASSET + "\"}";
    const QString su = StakingStep::SpeedUpText(Build(sr, Tx(TX_1, "00", "0.0003", In(PREV_1, 0, "40000", "stake", ",\"pubkey\":\"" + KEY_A + "\""),
                                                             Out(0, "39999.9997", "address", ",\"address\":\"tb1qdest\",\"mine\":true") + "," + Out(1, "0.0003", "fee"))), W());
    QVERIFY(after(su, A(10000)));
    QVERIFY(after(su, Q(PREV_3)));
    QVERIFY(!after(su, A(30000)) && su.contains(A(30000)));
    // Delegate: the key's stake and the pool's terms.
    const std::string rec = Tx(TX_2, "02", "0.00005", In(PREV_2, 0, "1", "address", ",\"address\":\"tb1qc\",\"mine\":true"),
                               Out(0, "0.0007", "delegation", ",\"controller\":\"" + KEY_A + "\",\"signer\":\"" + POOL_1 + "\"") + "," + Out(1, "0.00005", "fee"));
    const QString de = StakingStep::DelegateText(Build("{\"delegated_weight\":" + ToString(77 * COIN_) + "}", rec), W(), QStringLiteral("POOL TERMS"));
    QVERIFY(after(de, A(77 * COIN_)));
    QVERIFY(after(de, QStringLiteral("POOL TERMS")));
    // Leave: the weights.
    const std::string lr = "{\"reclaimed\":[{\"controller\":\"" + KEY_A + "\",\"weight\":" + ToString(55 * COIN_) + "}]}";
    const QString le = StakingStep::LeaveText(Build(lr, Tx(TX_1, "00", "0.00001", In(PREV_1, 0, "0.0007", "delegation", ",\"controller\":\"" + KEY_A + "\",\"signer\":\"" + POOL_1 + "\""),
                                                          Out(0, "0.00069", "address", ",\"address\":\"tb1qh\",\"mine\":true") + "," + Out(1, "0.00001", "fee"))), W());
    QVERIFY(after(le, A(55 * COIN_)));
    // Announce: the notice.
    const std::string pr = Out(0, "0.0000066", "payout_record", ",\"signer\":\"" + KEY_A + "\",\"mode\":\"split\",\"activation\":1234,\"commission_bp\":250");
    const QString an = StakingStep::AnnounceText(Build("{\"notice_blocks\":100}", Tx(TX_1, "00", "0.00003", "", pr + "," + Out(1, "0.00003", "fee"))), W());
    QVERIFY(after(an, QStringLiteral("100 blocks")));
    QVERIFY(!after(an, QStringLiteral("1,234")));
}
