// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/idlestaketests.h>

#include <qt/idlestake.h>

#include <univalue.h>

#include <QSettings>

#include <set>
#include <string>

namespace {

const std::string KEY_A = "02aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const std::string KEY_B = "03bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
const std::string POOL_1 = "021111111111111111111111111111111111111111111111111111111111111111";
const std::string POOL_2 = "022222222222222222222222222222222222222222222222222222222222222222";
const std::string POOL_3 = "023333333333333333333333333333333333333333333333333333333333333333";
const std::string BLS = std::string(96, 'c');
const uint64_t MIN_STAKE = 40000ULL * 100000000ULL;   // the testnet's 40,000 SEQ

UniValue Parse(const std::string& json)
{
    UniValue v;
    if (!v.read(json)) throw std::runtime_error("bad test JSON: " + json);
    return v;
}

//! One liststakeutxos row.
std::string Utxo(const std::string& key, const std::string& amount, bool withdrawable, bool confirmed = true,
                 bool withdrawing = false)
{
    return "{\"txid\":\"00\",\"vout\":0,\"amount\":" + amount + ",\"pubkey\":\"" + key + "\",\"confirmed\":" +
           (confirmed ? "true" : "false") + ",\"withdrawing\":" + (withdrawing ? "true" : "false") +
           ",\"withdrawable\":" + (withdrawable ? "true" : "false") +
           (withdrawable ? "" : ",\"spendable_height\":120") + ",\"status\":\"unlocks at height 120\"}";
}

//! One getstakerinfo(verbose, bycontroller) entry.
std::string Controller(const std::string& key, int64_t weight, const std::string& bls = "", bool delegated = false)
{
    return "\"" + key + "\":{\"weight\":" + std::to_string(weight) + ",\"blspubkey\":\"" + bls +
           "\",\"delegated\":" + (delegated ? "true,\"signer\":\"" + POOL_1 + "\"" : "false") + "}";
}

IdleStake::Reading Find(const std::string& utxos, const std::string& controllers, const std::string& delegations = "[]",
                        bool private_keys = true, bool public_committee = true,
                        const std::set<std::string>& producing = {})
{
    return IdleStake::FindIdle(Parse(utxos), Parse(controllers), Parse(delegations), private_keys, public_committee,
                               producing, MIN_STAKE);
}

const int64_t W50K = 50000LL * 100000000LL;

} // namespace

void IdleStakeTests::idleStakeIsFound()
{
    const auto r = Find("[" + Utxo(KEY_A, "50000", true) + "]", "{" + Controller(KEY_A, W50K) + "}");
    QVERIFY(r.ok);
    QCOMPARE((int)r.idle.size(), 1);
    QCOMPARE(QString::fromStdString(r.idle[0].pubkey), QString::fromStdString(KEY_A));
    QCOMPARE(r.idle[0].weight, W50K);
    QCOMPARE(r.idle[0].withdrawable, W50K);
    QCOMPARE(r.idle[0].locked, (int64_t)0);
    QVERIFY(r.idle[0].eligible);
    // A locked stake is idle too, and says when it unlocks.
    const auto l = Find("[" + Utxo(KEY_A, "50000", false) + "]", "{" + Controller(KEY_A, W50K) + "}");
    QCOMPARE((int)l.idle.size(), 1);
    QCOMPARE(l.idle[0].locked, W50K);
    QCOMPARE(QString::fromStdString(l.idle[0].unlock_status), QStringLiteral("unlocks at height 120"));
    // Not counting as stake (the registry credits nothing): not asked.
    QCOMPARE((int)Find("[" + Utxo(KEY_A, "50000", true) + "]", "{}").idle.size(), 0);
    QCOMPARE((int)Find("[" + Utxo(KEY_A, "50000", true) + "]", "{" + Controller(KEY_A, 0) + "}").idle.size(), 0);
}

void IdleStakeTests::delegatedStakeIsNotIdle()
{
    // Delegated in the registry.
    QCOMPARE((int)Find("[" + Utxo(KEY_A, "50000", true) + "]",
                       "{" + Controller(KEY_A, W50K, "", /*delegated=*/true) + "}").idle.size(), 0);
    // A delegation sent and not yet confirmed: the owner has chosen.
    const std::string pending = "[{\"controller\":\"" + KEY_A + "\",\"signer\":\"" + KEY_A +
                                "\",\"delegated\":false,\"weight\":1,\"record\":{\"txid\":\"00\",\"vout\":0,"
                                "\"amount\":0.0001,\"confirmed\":false,\"changing\":false}}]";
    QCOMPARE((int)Find("[" + Utxo(KEY_A, "50000", true) + "]", "{" + Controller(KEY_A, W50K) + "}", pending).idle.size(), 0);
    // A row that only says "not delegating" changes nothing.
    const std::string plain = "[{\"controller\":\"" + KEY_A + "\",\"signer\":\"" + KEY_A + "\",\"delegated\":false}]";
    QCOMPARE((int)Find("[" + Utxo(KEY_A, "50000", true) + "]", "{" + Controller(KEY_A, W50K) + "}", plain).idle.size(), 1);
}

void IdleStakeTests::signingStakeIsNotIdle()
{
    // A committee signing key in force.
    QCOMPARE((int)Find("[" + Utxo(KEY_A, "50000", true) + "]", "{" + Controller(KEY_A, W50K, BLS) + "}").idle.size(), 0);
    // Off the public committee the producer holding the key is what signs.
    QCOMPARE((int)Find("[" + Utxo(KEY_A, "50000", true) + "]", "{" + Controller(KEY_A, W50K) + "}", "[]", true,
                       /*public_committee=*/false, {KEY_A}).idle.size(), 0);
    QCOMPARE((int)Find("[" + Utxo(KEY_A, "50000", true) + "]", "{" + Controller(KEY_A, W50K) + "}", "[]", true,
                       /*public_committee=*/false, {}).idle.size(), 1);
    // On the public committee the producer alone is not enough: no signing key, no seat.
    QCOMPARE((int)Find("[" + Utxo(KEY_A, "50000", true) + "]", "{" + Controller(KEY_A, W50K) + "}", "[]", true,
                       /*public_committee=*/true, {KEY_A}).idle.size(), 1);
}

void IdleStakeTests::stakeInFluxIsNotIdle()
{
    // Being withdrawn (unbonding starts when it confirms).
    QCOMPARE((int)Find("[" + Utxo(KEY_A, "50000", true, true, /*withdrawing=*/true) + "]",
                       "{" + Controller(KEY_A, W50K) + "}").idle.size(), 0);
    // An output of the key still unconfirmed (a registration on its way).
    QCOMPARE((int)Find("[" + Utxo(KEY_A, "50000", true) + "," + Utxo(KEY_A, "0.00001", false, /*confirmed=*/false) + "]",
                       "{" + Controller(KEY_A, W50K) + "}").idle.size(), 0);
    // Withdrawn and unbonding: no staking output left, so nothing to ask.
    QCOMPARE((int)Find("[]", "{" + Controller(KEY_A, W50K) + "}").idle.size(), 0);
}

void IdleStakeTests::watchedStakeIsNotIdle()
{
    const auto r = Find("[" + Utxo(KEY_A, "50000", true) + "]", "{" + Controller(KEY_A, W50K) + "}", "[]",
                        /*private_keys=*/false);
    QVERIFY(r.ok);
    QCOMPARE((int)r.idle.size(), 0);
}

void IdleStakeTests::unreadableStateAsksNothing()
{
    const UniValue null;
    const auto a = IdleStake::FindIdle(null, Parse("{" + Controller(KEY_A, W50K) + "}"), Parse("[]"), true, true, {}, MIN_STAKE);
    QVERIFY(!a.ok);
    const auto b = IdleStake::FindIdle(Parse("[" + Utxo(KEY_A, "50000", true) + "]"), null, Parse("[]"), true, true, {}, MIN_STAKE);
    QVERIFY(!b.ok);
    const auto c = IdleStake::FindIdle(Parse("[" + Utxo(KEY_A, "50000", true) + "]"), Parse("{" + Controller(KEY_A, W50K) + "}"),
                                       null, true, true, {}, MIN_STAKE);
    QVERIFY(!c.ok);
    QCOMPARE((int)c.idle.size(), 0);
    // A row the page cannot read spoils the whole reading.
    const auto d = Find("[{\"amount\":1}]", "{" + Controller(KEY_A, W50K) + "}");
    QVERIFY(!d.ok);
    QCOMPARE((int)d.idle.size(), 0);
    // And nothing is asked from a reading that failed.
    QCOMPARE((int)IdleStake::ToAsk(c, QStringLiteral("w")).size(), 0);
}

void IdleStakeTests::smallStakeCannotSignAlone()
{
    const int64_t w = 1000LL * 100000000LL;
    const auto r = Find("[" + Utxo(KEY_A, "1000", true) + "]", "{" + Controller(KEY_A, w) + "}");
    QCOMPARE((int)r.idle.size(), 1);
    QVERIFY(!r.idle[0].eligible);
}

void IdleStakeTests::twoIdleStakesAreTwoQuestions()
{
    const auto r = Find("[" + Utxo(KEY_A, "50000", true) + "," + Utxo(KEY_B, "60000", false) + "]",
                        "{" + Controller(KEY_A, W50K) + "," + Controller(KEY_B, 60000LL * 100000000LL) + "}");
    QCOMPARE((int)r.idle.size(), 2);
    // Two outputs of one key are one stake.
    const auto one = Find("[" + Utxo(KEY_A, "25000", true) + "," + Utxo(KEY_A, "25000", false) + "]",
                          "{" + Controller(KEY_A, W50K) + "}");
    QCOMPARE((int)one.idle.size(), 1);
    QCOMPARE(one.idle[0].withdrawable, 25000LL * 100000000LL);
    QCOMPARE(one.idle[0].locked, 25000LL * 100000000LL);
}

void IdleStakeTests::poolsOffered()
{
    const auto pool = [](const std::string& signer, int64_t weight, const std::string& policy, int produced,
                         bool eligible = true) {
        return "{\"signer\":\"" + signer + "\",\"declared\":true,\"weight\":" + std::to_string(weight) +
               ",\"network_share\":0.1,\"eligible\":" + (eligible ? "true" : "false") + ",\"blocks_produced\":" +
               std::to_string(produced) + ",\"blocks_expected\":3.5" + policy + "}";
    };
    const std::string split = ",\"policy_in_force\":{\"activation\":10,\"mode\":\"split\",\"commission_bp\":500}";
    const std::string lottery = ",\"policy_in_force\":{\"activation\":10,\"mode\":\"lottery\",\"commission_bp\":100}";
    const std::string direct = ",\"policy_in_force\":{\"activation\":10,\"mode\":\"direct\",\"payout_script\":\"51\"}";
    const std::string pending = ",\"policy_pending\":[{\"activation\":900,\"blocks_away\":800,\"mode\":\"split\",\"commission_bp\":0}]";
    const UniValue board = Parse("{\"pools\":[" +
        pool(POOL_3, 900, split, 5) + "," +          // largest
        pool(POOL_2, 300, lottery, 2) + "," +        // middle
        pool(POOL_1, 600, split, 4) + "," +
        pool(KEY_A, 100, split, 9) + "," +           // this wallet's own key
        pool("024444444444444444444444444444444444444444444444444444444444444444", 50, pending, 7) + "," +   // only announced
        pool("025555555555555555555555555555555555555555555555555555555555555555", 60, split, 0) + "," +     // produced nothing
        pool("026666666666666666666666666666666666666666666666666666666666666666", 70, split, 3, false) + "," + // cannot produce
        pool("027777777777777777777777777777777777777777777777777777777777777777", 80, direct, 6) +          // promises nothing
        "]}");
    const auto offered = IdleStake::PoolsToOffer(board, {KEY_A}, 10);
    QCOMPARE((int)offered.size(), 3);
    // Smallest first.
    QCOMPARE(QString::fromStdString(offered[0].signer), QString::fromStdString(POOL_2));
    QCOMPARE(QString::fromStdString(offered[1].signer), QString::fromStdString(POOL_1));
    QCOMPARE(QString::fromStdString(offered[2].signer), QString::fromStdString(POOL_3));
    QCOMPARE(QString::fromStdString(offered[0].mode), QStringLiteral("lottery"));
    QCOMPARE(offered[1].commission_bp, (int64_t)500);
    QCOMPARE((int)IdleStake::PoolsToOffer(board, {KEY_A}, 2).size(), 2);
    QCOMPARE((int)IdleStake::PoolsToOffer(Parse("{}"), {}, 10).size(), 0);
}

void IdleStakeTests::answersAreKeptPerWalletAndStake()
{
    QSettings settings;
    settings.remove(QStringLiteral("staking/idleStakeAnswer"));
    const auto two = Find("[" + Utxo(KEY_A, "50000", true) + "," + Utxo(KEY_B, "60000", true) + "]",
                          "{" + Controller(KEY_A, W50K) + "," + Controller(KEY_B, 60000LL * 100000000LL) + "}");
    QCOMPARE((int)IdleStake::ToAsk(two, QStringLiteral("alpha")).size(), 2);
    IdleStake::Remember(QStringLiteral("alpha"), KEY_A, IdleStake::Answer::NotNow);
    // That stake of that wallet only.
    const auto left = IdleStake::ToAsk(two, QStringLiteral("alpha"));
    QCOMPARE((int)left.size(), 1);
    QCOMPARE(QString::fromStdString(left[0].pubkey), QString::fromStdString(KEY_B));
    QCOMPARE((int)IdleStake::ToAsk(two, QStringLiteral("beta")).size(), 2);
    // Names that QSettings would read as groups, and the unnamed wallet, stay apart.
    QVERIFY(IdleStake::MemoryKey(QStringLiteral("a/b"), KEY_A) != IdleStake::MemoryKey(QStringLiteral("a"), "b/" + KEY_A));
    QVERIFY(IdleStake::MemoryKey(QString(), KEY_A) != IdleStake::MemoryKey(QStringLiteral("alpha"), KEY_A));
    IdleStake::Remember(QStringLiteral("a/b"), KEY_B, IdleStake::Answer::Delegated);
    QVERIFY(IdleStake::Answered(QStringLiteral("a/b"), KEY_B));
    QVERIFY(!IdleStake::Answered(QStringLiteral("a"), KEY_B));
    QCOMPARE(settings.value(IdleStake::MemoryKey(QStringLiteral("a/b"), KEY_B)).toString(), QStringLiteral("delegated"));
    settings.remove(QStringLiteral("staking/idleStakeAnswer"));
    QCOMPARE((int)IdleStake::ToAsk(two, QStringLiteral("alpha")).size(), 2);
}
