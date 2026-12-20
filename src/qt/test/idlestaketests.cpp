// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/idlestaketests.h>

#include <qt/idlestake.h>

#include <univalue.h>
#include <util/string.h>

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
const QString CHAIN = QStringLiteral("0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206");
const QString OTHER_CHAIN = QStringLiteral("a771da8e52ee6ad581ed1e9a99825e5b3b7992225534eaa2ae23244fe26ab1c1");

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
    return "{\"txid\":\"" + key.substr(2, 8) + amount + "\",\"vout\":0,\"amount\":" + amount + ",\"pubkey\":\"" + key + "\",\"confirmed\":" +
           (confirmed ? "true" : "false") + ",\"withdrawing\":" + (withdrawing ? "true" : "false") +
           ",\"withdrawable\":" + (withdrawable ? "true" : "false") +
           (withdrawable ? "" : ",\"spendable_height\":120") + ",\"status\":\"unlocks at height 120\"}";
}

//! One getstakerinfo(verbose, bycontroller) entry.
std::string Controller(const std::string& key, int64_t weight, const std::string& bls = "", bool delegated = false)
{
    return "\"" + key + "\":{\"weight\":" + ToString(weight) + ",\"blspubkey\":\"" + bls +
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
    QCOMPARE(l.idle[0].unlock_height, (int64_t)120);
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
    QCOMPARE((int)IdleStake::ToAsk(c, CHAIN, QStringLiteral("w")).size(), 0);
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

namespace {
std::string PoolJson(const std::string& signer, int64_t weight, const std::string& policy, int produced,
                     bool eligible = true, const std::string& pending = "[]")
{
    return "{\"signer\":\"" + signer + "\",\"declared\":true,\"weight\":" + ToString(weight) +
           ",\"network_share\":0.1,\"eligible\":" + (eligible ? "true" : "false") + ",\"blocks_produced\":" +
           ToString(produced) + ",\"blocks_expected\":3.5,\"policy_pending\":" + pending + policy + "}";
}
const std::string SPLIT5 = ",\"policy_in_force\":{\"activation\":10,\"mode\":\"split\",\"commission_bp\":500}";
const std::string LOTTERY1 = ",\"policy_in_force\":{\"activation\":10,\"mode\":\"lottery\",\"commission_bp\":100}";
const std::string DIRECT = ",\"policy_in_force\":{\"activation\":10,\"mode\":\"direct\",\"payout_script\":\"51\"}";
const std::string SPLIT100 = ",\"policy_in_force\":{\"activation\":10,\"mode\":\"split\",\"commission_bp\":10000}";
const std::string CHANGE = "[{\"activation\":900,\"blocks_away\":800,\"mode\":\"direct\",\"payout_script\":\"51\"}]";
std::string Board(const std::string& pools, int64_t network = 100000)
{
    return "{\"network_weight\":" + ToString(network) + ",\"pools\":[" + pools + "]}";
}
const std::string P4 = "024444444444444444444444444444444444444444444444444444444444444444";
const std::string P5 = "025555555555555555555555555555555555555555555555555555555555555555";
const std::string P6 = "026666666666666666666666666666666666666666666666666666666666666666";
const std::string P7 = "027777777777777777777777777777777777777777777777777777777777777777";
} // namespace

void IdleStakeTests::poolsOffered()
{
    const UniValue board = Parse(Board(
        PoolJson(POOL_3, 900, SPLIT5, 5) + "," +          // largest
        PoolJson(POOL_2, 300, LOTTERY1, 2) + "," +        // middle
        PoolJson(POOL_1, 600, SPLIT5, 4) + "," +
        PoolJson(KEY_A, 100, SPLIT5, 9) + "," +           // this wallet's own key
        PoolJson(P4, 50, "", 7) + "," +                   // nothing in force (only announced)
        PoolJson(P5, 60, SPLIT5, 0) + "," +               // produced nothing
        PoolJson(P6, 70, SPLIT5, 3, false) + "," +        // cannot produce
        PoolJson(P7, 80, DIRECT, 6)));                    // promises its members nothing
    const auto offered = IdleStake::PoolsToOffer(board, {KEY_A}, 10);
    QCOMPARE((int)offered.pools.size(), 3);
    // Smallest first.
    QCOMPARE(QString::fromStdString(offered.pools[0].signer), QString::fromStdString(POOL_2));
    QCOMPARE(QString::fromStdString(offered.pools[1].signer), QString::fromStdString(POOL_1));
    QCOMPARE(QString::fromStdString(offered.pools[2].signer), QString::fromStdString(POOL_3));
    QCOMPARE(QString::fromStdString(offered.pools[0].mode), QStringLiteral("lottery"));
    QCOMPARE(offered.pools[1].commission_bp, (int64_t)500);
    // Pools making blocks: suggested or not, and never this wallet's own.
    QCOMPARE(offered.making_blocks, 5);
    QCOMPARE((int)IdleStake::PoolsToOffer(board, {KEY_A}, 2).pools.size(), 2);
    QCOMPARE((int)IdleStake::PoolsToOffer(Parse("{}"), {}, 10).pools.size(), 0);
    // Equal weight: by key.
    const auto tie = IdleStake::PoolsToOffer(Parse(Board(PoolJson(POOL_2, 300, SPLIT5, 1) + "," +
                                                         PoolJson(POOL_1, 300, SPLIT5, 1))), {}, 10);
    QCOMPARE(QString::fromStdString(tie.pools[0].signer), QString::fromStdString(POOL_1));
}

void IdleStakeTests::poolsWithChangingOrPoorTermsAreNotSuggested()
{
    // An announced change of terms, even to the same mode, takes a pool out.
    const auto changing = IdleStake::PoolsToOffer(Parse(Board(PoolJson(POOL_1, 100, SPLIT5, 4, true, CHANGE) + "," +
                                                              PoolJson(POOL_2, 200, SPLIT5, 4))), {}, 10);
    QCOMPARE((int)changing.pools.size(), 1);
    QCOMPARE(QString::fromStdString(changing.pools[0].signer), QString::fromStdString(POOL_2));
    QCOMPARE(changing.making_blocks, 2);
    // A pool that keeps everything is not suggested.
    const auto greedy = IdleStake::PoolsToOffer(Parse(Board(PoolJson(POOL_1, 100, SPLIT100, 4))), {}, 10);
    QCOMPARE((int)greedy.pools.size(), 0);
    QCOMPARE(greedy.making_blocks, 1);
    // A pool's listing without the pending list is not trusted to have none.
    const auto unknown = IdleStake::PoolsToOffer(Parse("{\"network_weight\":1000,\"pools\":[{\"signer\":\"" + POOL_1 +
        "\",\"weight\":100,\"eligible\":true,\"blocks_produced\":3" + SPLIT5 + "}]}"), {}, 10);
    QCOMPARE((int)unknown.pools.size(), 0);
}

void IdleStakeTests::largePoolsAreNotSuggested()
{
    // A third of all stake or more: never suggested. Just under: suggested.
    const auto at_third = IdleStake::PoolsToOffer(Parse(Board(PoolJson(POOL_1, 300, SPLIT5, 4) + "," +
                                                              PoolJson(POOL_2, 100, SPLIT5, 4), 900)), {}, 10);
    QCOMPARE((int)at_third.pools.size(), 1);
    QCOMPARE(QString::fromStdString(at_third.pools[0].signer), QString::fromStdString(POOL_2));
    const auto under = IdleStake::PoolsToOffer(Parse(Board(PoolJson(POOL_1, 299, SPLIT5, 4), 900)), {}, 10);
    QCOMPARE((int)under.pools.size(), 1);
}

void IdleStakeTests::answersAreKeptPerWalletAndStake()
{
    QSettings settings;
    settings.remove(QStringLiteral("staking/idleStakeAnswer"));
    const auto two = Find("[" + Utxo(KEY_A, "50000", true) + "," + Utxo(KEY_B, "60000", true) + "]",
                          "{" + Controller(KEY_A, W50K) + "," + Controller(KEY_B, 60000LL * 100000000LL) + "}");
    QCOMPARE((int)IdleStake::ToAsk(two, CHAIN, QStringLiteral("alpha")).size(), 2);
    IdleStake::Remember(CHAIN, QStringLiteral("alpha"), two.idle[0], IdleStake::Answer::NotNow);
    // That stake of that wallet only.
    const auto left = IdleStake::ToAsk(two, CHAIN, QStringLiteral("alpha"));
    QCOMPARE((int)left.size(), 1);
    QCOMPARE(QString::fromStdString(left[0].pubkey), QString::fromStdString(two.idle[1].pubkey));
    QCOMPARE((int)IdleStake::ToAsk(two, CHAIN, QStringLiteral("beta")).size(), 2);
    // Names that QSettings would read as groups, the unnamed wallet and a wallet
    // named like its stand-in all stay apart.
    QVERIFY(IdleStake::MemoryKey(CHAIN, QStringLiteral("a/b"), KEY_A) != IdleStake::MemoryKey(CHAIN, QStringLiteral("a"), "b/" + KEY_A));
    QVERIFY(IdleStake::MemoryKey(CHAIN, QString(), KEY_A) != IdleStake::MemoryKey(CHAIN, QStringLiteral("alpha"), KEY_A));
    QVERIFY(IdleStake::MemoryKey(CHAIN, QString(), KEY_A) != IdleStake::MemoryKey(CHAIN, QStringLiteral("~default"), KEY_A));
    IdleStake::Remember(CHAIN, QString(), two.idle[1], IdleStake::Answer::NotNow);
    QVERIFY(IdleStake::Answered(CHAIN, QString(), two.idle[1]));
    QVERIFY(!IdleStake::Answered(CHAIN, QStringLiteral("~default"), two.idle[1]));
    settings.remove(QStringLiteral("staking/idleStakeAnswer"));
    QCOMPARE((int)IdleStake::ToAsk(two, CHAIN, QStringLiteral("alpha")).size(), 2);
}

void IdleStakeTests::notNowIsForTheSameStakeOnly()
{
    QSettings settings;
    settings.remove(QStringLiteral("staking/idleStakeAnswer"));
    const QString w = QStringLiteral("alpha");
    const auto first = Find("[" + Utxo(KEY_A, "50000", true) + "]", "{" + Controller(KEY_A, W50K) + "}");
    IdleStake::Remember(CHAIN, w, first.idle[0], IdleStake::Answer::NotNow);
    QCOMPARE((int)IdleStake::ToAsk(first, CHAIN, w).size(), 0);
    // The same key staked again: other outputs, asked again.
    const auto restaked = Find("[" + Utxo(KEY_A, "50000", true) + "," + Utxo(KEY_A, "45000", true) + "]",
                               "{" + Controller(KEY_A, 95000LL * 100000000LL) + "}");
    QCOMPARE((int)IdleStake::ToAsk(restaked, CHAIN, w).size(), 1);
    // A completed answer does not keep the question away: the same stake idle
    // again means what it did has ended.
    IdleStake::Remember(CHAIN, w, first.idle[0], IdleStake::Answer::Delegated);
    QCOMPARE((int)IdleStake::ToAsk(first, CHAIN, w).size(), 1);
    // "Not now", then the stake is delegated: the delegation ends, it is asked again.
    IdleStake::Remember(CHAIN, w, first.idle[0], IdleStake::Answer::NotNow);
    const auto delegated = Find("[" + Utxo(KEY_A, "50000", true) + "]", "{" + Controller(KEY_A, W50K, "", true) + "}");
    QCOMPARE((int)delegated.settled.size(), 1);
    QCOMPARE((int)IdleStake::ToAsk(delegated, CHAIN, w).size(), 0);
    QCOMPARE((int)IdleStake::ToAsk(first, CHAIN, w).size(), 1);
    // A signing key in force settles it too.
    IdleStake::Remember(CHAIN, w, first.idle[0], IdleStake::Answer::NotNow);
    const auto signing = Find("[" + Utxo(KEY_A, "50000", true) + "]", "{" + Controller(KEY_A, W50K, BLS) + "}");
    IdleStake::ToAsk(signing, CHAIN, w);
    QCOMPARE((int)IdleStake::ToAsk(first, CHAIN, w).size(), 1);
    settings.remove(QStringLiteral("staking/idleStakeAnswer"));
}

void IdleStakeTests::answersAreKeptPerChain()
{
    QSettings settings;
    settings.remove(QStringLiteral("staking/idleStakeAnswer"));
    const auto r = Find("[" + Utxo(KEY_A, "50000", true) + "]", "{" + Controller(KEY_A, W50K) + "}");
    IdleStake::Remember(CHAIN, QStringLiteral("alpha"), r.idle[0], IdleStake::Answer::NotNow);
    QCOMPARE((int)IdleStake::ToAsk(r, CHAIN, QStringLiteral("alpha")).size(), 0);
    QCOMPARE((int)IdleStake::ToAsk(r, OTHER_CHAIN, QStringLiteral("alpha")).size(), 1);
    settings.remove(QStringLiteral("staking/idleStakeAnswer"));
}

void IdleStakeTests::lockLengthReadsInBitcoinBlocks()
{
    // The testnet's unbonding depth: 2,016 Bitcoin blocks.
    QCOMPARE(IdleStake::LockLength(2016, true), QStringLiteral("2,016 Bitcoin blocks (about two weeks)"));
    QCOMPARE(IdleStake::ApproxWait(2016, true), QStringLiteral("about two weeks"));
    // An unanchored chain counts its own one-minute blocks.
    QCOMPARE(IdleStake::LockLength(2016, false), QStringLiteral("2,016 blocks (about 34 hours)"));
    QCOMPARE(IdleStake::ApproxWait(1008, true), QStringLiteral("about one week"));
    QCOMPARE(IdleStake::ApproxWait(144, true), QStringLiteral("about 24 hours"));
    QCOMPARE(IdleStake::ApproxWait(5, false), QStringLiteral("about 5 minutes"));
}

void IdleStakeTests::thirdCountsTheStakeBeingAdded()
{
    // A pool at 300 of 1,000: under a third alone; with a stake of 60 already in
    // the network's total it would hold 360 of 1,000, over a third.
    const UniValue board = Parse(Board(PoolJson(POOL_1, 300, SPLIT5, 4), 1000));
    QCOMPARE((int)IdleStake::PoolsToOffer(board, {}, 10).pools.size(), 1);
    QCOMPARE((int)IdleStake::PoolsToOffer(board, {}, 10, 30, true).pools.size(), 1);     // 330 of 1,000
    QCOMPARE((int)IdleStake::PoolsToOffer(board, {}, 10, 34, true).pools.size(), 0);     // 334 of 1,000
    // A stake the total does not count yet (below the minimum) joins the total too:
    // 300 + 30 of 1,030 is under a third; 300 + 51 of 1,051 is over it.
    QCOMPARE((int)IdleStake::PoolsToOffer(board, {}, 10, 30, false).pools.size(), 1);
    QCOMPARE((int)IdleStake::PoolsToOffer(board, {}, 10, 51, false).pools.size(), 0);
    // 300 + 40 is a third of 1,020 or more only if the stake is left out of the
    // total; counted in once, 340 of 1,040 is under it.
    QCOMPARE((int)IdleStake::PoolsToOffer(board, {}, 10, 40, false).pools.size(), 1);
    QCOMPARE((int)IdleStake::PoolsToOffer(board, {}, 10, 40, true).pools.size(), 0);
    // And the stake changes nothing for a small pool.
    const UniValue small = Parse(Board(PoolJson(POOL_2, 100, SPLIT5, 4), 1000));
    QCOMPARE((int)IdleStake::PoolsToOffer(small, {}, 10, 200, true).pools.size(), 1);
}

void IdleStakeTests::durationsReadInDaysOrWeeks()
{
    // The testnet's minimum time lock: 2,532 units of 512 seconds.
    QCOMPARE(IdleStake::ApproxDuration(2532LL * 512), QStringLiteral("about 15 days"));
    // Its minimum height lock lasts 43,200 one-minute blocks.
    QCOMPARE(IdleStake::ApproxDuration(43200LL * 60), QStringLiteral("about 30 days"));
    QCOMPARE(IdleStake::ApproxDuration(14LL * 86400), QStringLiteral("about two weeks"));
    QCOMPARE(IdleStake::ApproxDuration(2LL * 3600), QStringLiteral("about 2 hours"));
}

void IdleStakeTests::seatNobodySignsWithIsFound()
{
    // A key with a signing key in force and enough stake, not among the
    // producer's keys: settled (not idle), and unstarted.
    const auto r = Find("[" + Utxo(KEY_A, "50000", true) + "]", "{" + Controller(KEY_A, W50K, BLS) + "}", "[]", true,
                        true, {});
    QCOMPARE((int)r.idle.size(), 0);
    QCOMPARE((int)r.unstarted.size(), 1);
    // Produced with: not unstarted.
    QCOMPARE((int)Find("[" + Utxo(KEY_A, "50000", true) + "]", "{" + Controller(KEY_A, W50K, BLS) + "}", "[]", true,
                       true, {KEY_A}).unstarted.size(), 0);
    // Below the minimum: it could not sign anyway.
    const int64_t small = 1000LL * 100000000LL;
    QCOMPARE((int)Find("[" + Utxo(KEY_A, "1000", true) + "]", "{" + Controller(KEY_A, small, BLS) + "}").unstarted.size(), 0);
    // Delegated: the pool signs.
    QCOMPARE((int)Find("[" + Utxo(KEY_A, "50000", true) + "]", "{" + Controller(KEY_A, W50K, BLS, true) + "}").unstarted.size(), 0);
    // Off the public committee there is no such seat.
    QCOMPARE((int)Find("[" + Utxo(KEY_A, "50000", true) + "]", "{" + Controller(KEY_A, W50K, BLS) + "}", "[]", true,
                       false, {}).unstarted.size(), 0);
}
