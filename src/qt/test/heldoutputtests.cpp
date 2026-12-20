// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <qt/test/heldoutputtests.h>

#include <chainparams.h>
#include <key_io.h>
#include <script/descriptor.h>
#include <test/util/setup_common.h>
#include <wallet/spend.h>
#include <wallet/wallet.h>
#include <wallet/walletutil.h>

#include <memory>
#include <thread>

using wallet::CreateMockWalletDatabase;
using wallet::CWallet;
using wallet::WalletDescriptor;
using wallet::WALLET_FLAG_DESCRIPTORS;

void HeldOutputTests::heldOutputsServeTheirOwnBuildOnly()
{
    TestingSetup test;
    const std::shared_ptr<CWallet> wallet = std::make_shared<CWallet>(test.m_node.chain.get(), "", gArgs, CreateMockWalletDatabase());
    wallet->LoadWallet();
    wallet->SetWalletFlag(WALLET_FLAG_DESCRIPTORS);
    CKey key;
    key.MakeNewKey(true);
    LOCK(wallet->cs_wallet);
    wallet->SetupDescriptorScriptPubKeyMans();
    {
        FlatSigningProvider provider;
        std::string error;
        std::unique_ptr<Descriptor> desc = Parse("combo(" + EncodeSecret(key) + ")", provider, error, /*require_checksum=*/false);
        QVERIFY(desc);
        WalletDescriptor w_desc(std::move(desc), 0, 0, 1, 1);
        QVERIFY(wallet->AddWalletDescriptor(w_desc, provider, "", false));
    }
    const CScript script = GetScriptForDestination(WitnessV0KeyHash(key.GetPubKey()));
    const CAsset& asset = Params().GetConsensus().pegged_asset;

    // A transaction of build 7, held unsent, paying the wallet's key...
    CMutableTransaction made;
    made.vin.emplace_back(COutPoint(uint256::ONE, 0));
    made.vout.emplace_back(CTxOut(asset, 100000, script));
    const CTransactionRef held = MakeTransactionRef(made);
    CWallet::HeldTransaction h;
    h.tx = held;
    h.step = 7;
    wallet->m_held_transactions[held->GetHash()] = h;
    // ...and a transaction spending that output.
    CMutableTransaction spend;
    spend.vin.emplace_back(COutPoint(held->GetHash(), 0));
    spend.vout.emplace_back(CTxOut(asset, 90000, script));

    const auto sized = [&] { return wallet::CalculateMaximumSignedTxSize(CTransaction(spend), wallet.get(), nullptr).vsize; };
    const auto signs = [&] { CMutableTransaction m = spend; return wallet->SignTransaction(m); };

    // No build running.
    wallet->m_building_step = 0;
    QCOMPARE(sized(), (int64_t)-1);
    QVERIFY(!signs());
    // Another build running, on this thread.
    wallet->m_building_step = 8;
    wallet->m_building_thread = std::this_thread::get_id();
    QCOMPARE(sized(), (int64_t)-1);
    QVERIFY(!signs());
    // Its own build running, on another thread.
    wallet->m_building_step = 7;
    wallet->m_building_thread = std::thread::id();
    QCOMPARE(sized(), (int64_t)-1);
    QVERIFY(!signs());
    // Its own build, on its own thread: sized and signed.
    wallet->m_building_thread = std::this_thread::get_id();
    QVERIFY(sized() > 0);
    QVERIFY(signs());
    wallet->m_building_step = 0;
    wallet->m_held_transactions.clear();
}

void HeldOutputTests::holdRefusesLockedInputAndDuplicateTxid()
{
    TestingSetup test;
    const std::shared_ptr<CWallet> wallet = std::make_shared<CWallet>(test.m_node.chain.get(), "", gArgs, CreateMockWalletDatabase());
    wallet->LoadWallet();
    LOCK(wallet->cs_wallet);

    const COutPoint op0(uint256::ONE, 0);
    const COutPoint op1(uint256::ONE, 1);
    const CAsset& asset = Params().GetConsensus().pegged_asset;

    CMutableTransaction mtx;
    mtx.vin.emplace_back(op0);
    mtx.vin.emplace_back(op1);
    mtx.vout.emplace_back(CTxOut(asset, 50000, CScript() << OP_TRUE));
    const CTransactionRef tx = MakeTransactionRef(mtx);

    // Pre-existing lock on op1: HoldTransactionInBuild must refuse cleanly,
    // unlock op0 that it tentatively locked, preserve op1's pre-existing lock,
    // and store nothing in m_held_transactions.
    wallet->LockCoin(op1);
    std::string error;
    QVERIFY(!wallet::HoldTransactionInBuild(*wallet, tx, /*step=*/1, /*position=*/0,
                                            CWallet::HeldTransaction::Send::BROADCAST, {}, nullptr, error));
    QVERIFY(!error.empty());
    QVERIFY(!wallet->IsLockedCoin(op0.hash, op0.n));
    QVERIFY(wallet->IsLockedCoin(op1.hash, op1.n));
    QCOMPARE(wallet->m_held_transactions.count(tx->GetHash()), size_t{0});

    // Once op1 is unlocked, holding succeeds and locks both inputs.
    wallet->UnlockCoin(op1);
    error.clear();
    QVERIFY(wallet::HoldTransactionInBuild(*wallet, tx, /*step=*/1, /*position=*/0,
                                           CWallet::HeldTransaction::Send::BROADCAST, {}, nullptr, error));
    QVERIFY(wallet->IsLockedCoin(op0.hash, op0.n));
    QVERIFY(wallet->IsLockedCoin(op1.hash, op1.n));
    QCOMPARE(wallet->m_held_transactions.count(tx->GetHash()), size_t{1});
    QCOMPARE(wallet->m_held_transactions.at(tx->GetHash()).step, uint64_t{1});
    QCOMPARE(wallet->m_held_transactions.at(tx->GetHash()).locked.size(), size_t{2});

    // Holding the same txid again must be refused without overwriting step 1's lock ownership.
    error.clear();
    QVERIFY(!wallet::HoldTransactionInBuild(*wallet, tx, /*step=*/2, /*position=*/0,
                                            CWallet::HeldTransaction::Send::BROADCAST, {}, nullptr, error));
    QVERIFY(!error.empty());
    QCOMPARE(wallet->m_held_transactions.at(tx->GetHash()).step, uint64_t{1});
    QCOMPARE(wallet->m_held_transactions.at(tx->GetHash()).locked.size(), size_t{2});
    QVERIFY(wallet->IsLockedCoin(op0.hash, op0.n));
    QVERIFY(wallet->IsLockedCoin(op1.hash, op1.n));

    for (const COutPoint& op : wallet->m_held_transactions.at(tx->GetHash()).locked) {
        wallet->UnlockCoin(op);
    }
    wallet->m_held_transactions.clear();
    QVERIFY(!wallet->IsLockedCoin(op0.hash, op0.n));
    QVERIFY(!wallet->IsLockedCoin(op1.hash, op1.n));
}

void HeldOutputTests::sendbuiltRefusalKindMatchesExpiredPrefix()
{
    QCOMPARE(wallet::SendbuiltRefusalKind("bad-record-auth-expired"), std::string("statement-expired"));
    QCOMPARE(wallet::SendbuiltRefusalKind(
                 "bad-record-auth-expired: its stake statement has expired, so it cannot be mined"),
             std::string("statement-expired"));
    QCOMPARE(wallet::SendbuiltRefusalKind("bad-stake-bls-auth-expired"), std::string("statement-expired"));
    QCOMPARE(wallet::SendbuiltRefusalKind(
                 "bad-stake-bls-auth-expired: its stake statement has expired, so it cannot be mined"),
             std::string("statement-expired"));
    QCOMPARE(wallet::SendbuiltRefusalKind("bad-txns-inputs-missingorspent"), std::string("coin-spent"));
    QCOMPARE(wallet::SendbuiltRefusalKind("min relay fee not met"), std::string("fee-rules"));
    QCOMPARE(wallet::SendbuiltRefusalKind("some-other-reason"), std::string());
}
