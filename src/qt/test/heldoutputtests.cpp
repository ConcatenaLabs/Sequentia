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
