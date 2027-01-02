// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <arith_uint256.h>
#include <chainparams.h>
#include <pegins.h>
#include <pos.h>
#include <chainparamsbase.h>
#include <consensus/params.h>
#include <rpc/request.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <util/system.h>
#include <validation.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

BOOST_FIXTURE_TEST_SUITE(sequentia_chainparams_tests, BasicTestingSetup)

//! Every Sequentia network must have Taproot buried-active from genesis.
//!
//! Two things ride on this. SCRIPT_VERIFY_TAPROOT is gated on the deployment
//! (GetBlockScriptFlags), so while Taproot is inactive a witness-v1 output is an
//! unencumbered anyone-can-spend; and tapscript gates the introspection opcodes
//! that every covenant we ship is built from.
//!
//! The mainnet chain used to carry Bitcoin's inherited BIP9 window
//! (nStartTime=1619222400, nTimeout=1628640000, min_activation_height=709632).
//! Under elements_mode those are read as block HEIGHTS, not times (GetBIP9Time),
//! so Taproot would have begun signalling at height ~1.6 billion: never.
static void CheckTaprootAlwaysActive(const std::string& chain)
{
    ArgsManager args;
    const auto params = CreateChainParams(args, chain);
    const auto& taproot = params->GetConsensus().vDeployments[Consensus::DEPLOYMENT_TAPROOT];

    BOOST_CHECK_EQUAL(taproot.nStartTime, Consensus::BIP9Deployment::ALWAYS_ACTIVE);
    BOOST_CHECK_EQUAL(taproot.nTimeout, Consensus::BIP9Deployment::NO_TIMEOUT);
    BOOST_CHECK_EQUAL(taproot.min_activation_height, 0);
}

//! The proof of a bitcoin payment (doc/sequentia/bitcoin-payment-proof.md 7) is
//! active from genesis on the chains this project starts, and never on a running
//! chain that is not ours: Bitcoin's main and signet, and the Liquid chains.
//! The public Sequentia testnet activates at its scheduled height.
BOOST_AUTO_TEST_CASE(btc_payment_proof_activation_is_pinned)
{
    ArgsManager empty;
    for (const std::string chain : {CBaseChainParams::SEQUENTIA, CBaseChainParams::REGTEST, std::string("elementsregtest")}) {
        const auto params = CreateChainParams(empty, chain);
        BOOST_CHECK_MESSAGE(params->GetConsensus().BtcPaymentActiveAt(0), chain);
    }
    for (const std::string chain : {CBaseChainParams::MAIN, CBaseChainParams::SIGNET, std::string("liquidv1"),
                                    std::string("liquidv1test"), std::string("liquidtestnet")}) {
        const auto params = CreateChainParams(empty, chain);
        BOOST_CHECK_MESSAGE(!params->GetConsensus().BtcPaymentActiveAt(1000000), chain);
    }
    const auto testnet = CreateChainParams(empty, CBaseChainParams::TESTNET);
    const auto& consensus = testnet->GetConsensus();
    BOOST_CHECK_EQUAL(consensus.btc_payment_height, 265500);
    BOOST_CHECK_EQUAL(consensus.pos_conflict_height, 275400);
    BOOST_CHECK(consensus.btc_payment_chain_genesis == consensus.hashGenesisBlock);
    BOOST_CHECK(!consensus.BtcPaymentActiveAt(265499));
    BOOST_CHECK(consensus.BtcPaymentActiveAt(265500));
    SelectParams(CBaseChainParams::REGTEST);
}

BOOST_AUTO_TEST_CASE(taproot_always_active_on_sequentia_networks)
{
    CheckTaprootAlwaysActive(CBaseChainParams::SEQUENTIA);
    CheckTaprootAlwaysActive(CBaseChainParams::TESTNET);
    CheckTaprootAlwaysActive(CBaseChainParams::REGTEST);

    // The chain-params constructors mutate process globals (MAX_MONEY,
    // g_pos_min_stake, g_pos_slot_interval). Restore the fixture's chain so we
    // do not leak Sequentia's caps into whichever test runs next.
    SelectParams(CBaseChainParams::REGTEST);
}

//! Simplicity must be reachable on every Sequentia network: ALWAYS_ACTIVE on
//! the fresh mainnet chain (no history to grandfather), and a live
//! height-based BIP9 signalling deployment on the running testnet. It sat at
//! NEVER_ACTIVE until 2026-08, while covenant designs elsewhere in the
//! ecosystem were already assuming the 0xbe tapleaf enforces Simplicity;
//! while the deployment is inactive that leaf is an anyone-can-spend path
//! instead. This pin keeps the activation from regressing silently.
BOOST_AUTO_TEST_CASE(simplicity_activation_is_pinned)
{
    ArgsManager empty;
    {
        const auto params = CreateChainParams(empty, CBaseChainParams::SEQUENTIA);
        const auto& dep = params->GetConsensus().vDeployments[Consensus::DEPLOYMENT_SIMPLICITY];
        BOOST_CHECK_EQUAL(dep.nStartTime, Consensus::BIP9Deployment::ALWAYS_ACTIVE);
        BOOST_CHECK_EQUAL(dep.bit, 21);
    }
    {
        const auto params = CreateChainParams(empty, CBaseChainParams::TESTNET);
        const auto& dep = params->GetConsensus().vDeployments[Consensus::DEPLOYMENT_SIMPLICITY];
        // Heights, not times, under elements_mode. Start 0 puts the state
        // machine in STARTED from the first period boundary (height 144);
        // lock-in needs 108 signalling blocks of a full 144-block window,
        // which only activation-aware producer binaries emit. bit and
        // min_activation_height are pinned too: changing the bit would
        // orphan the signal, and a nonzero min_activation_height would
        // silently defer activation past lock-in.
        BOOST_CHECK_EQUAL(dep.nStartTime, 0);
        BOOST_CHECK_EQUAL(dep.nTimeout, Consensus::BIP9Deployment::NO_TIMEOUT);
        BOOST_CHECK_EQUAL(dep.bit, 21);
        BOOST_CHECK_EQUAL(dep.min_activation_height, 0);
        BOOST_REQUIRE(dep.nPeriod.has_value());
        BOOST_CHECK_EQUAL(*dep.nPeriod, 144U);
        BOOST_REQUIRE(dep.nThreshold.has_value());
        BOOST_CHECK_EQUAL(*dep.nThreshold, 108U);
    }
    SelectParams(CBaseChainParams::REGTEST);
}

//! SEQUENTIA: the supervised-assets activation, pinned per chain.
//!
//! Not decoration. This height decides which asset id an issuance derives, so
//! two nodes disagreeing about it are on different chains. Pinning it means a
//! careless edit fails a test rather than splitting the network, and it records
//! the shape of the decision: fresh chains active from block one, the live
//! testnet on a coordinated height.
BOOST_AUTO_TEST_CASE(supervised_assets_activation_is_pinned)
{
    ArgsManager empty;
    {
        // Mainnet has no history to disagree about, so the rule is in force from
        // its first block and there is no flag day to remember later. 1 and not
        // 0, because 0 is this parameter's "rule off" sentinel.
        const auto params = CreateChainParams(empty, CBaseChainParams::SEQUENTIA);
        BOOST_CHECK_EQUAL(params->GetConsensus().supervised_assets_height, 1);
    }
    {
        // The live testnet: a coordinated cutover, agreed 2026-08-14 for roughly
        // 05:00 UTC on 2026-08-15. Changing this without cutting every node over
        // at the same time forks the chain.
        const auto params = CreateChainParams(empty, CBaseChainParams::TESTNET);
        BOOST_CHECK_EQUAL(params->GetConsensus().supervised_assets_height, 94600);
    }
    {
        // Custom and regtest chains default to active from block one, so the
        // functional suite exercises the rule rather than skipping past it.
        const auto params = CreateChainParams(empty, "elementsregtest");
        BOOST_CHECK_EQUAL(params->GetConsensus().supervised_assets_height, 1);
    }
    SelectParams(CBaseChainParams::REGTEST);
}

//! Explicit finality is in force from mainnet's first block, and the format it
//! needs is there with it. The height is a consensus rule: 0 turns finality
//! off, and any other value leaves the first blocks of the chain without it.
BOOST_AUTO_TEST_CASE(mainnet_finality_from_the_first_block)
{
    SelectParams(CBaseChainParams::SEQUENTIA);
    const Consensus::Params& consensus = Params().GetConsensus();
    BOOST_CHECK_EQUAL(consensus.pos_finality_height, 1);
    // SelectParams hands the height to the code that applies the rule.
    BOOST_CHECK(!PosFinalityActiveAt(0));
    BOOST_CHECK(PosFinalityActiveAt(1));
    BOOST_CHECK(PosRoundCertsActiveAt(consensus.hashGenesisBlock, 1));
    // What a custom chain must have to turn finality on (CCustomParams).
    BOOST_CHECK(g_con_pos);
    BOOST_CHECK(g_pos_bls);
    BOOST_CHECK(g_pos_public_committee);
    BOOST_CHECK(g_con_blockheightinheader);
    BOOST_CHECK(g_pos_committee_size > 1);
    // The rules finality relies on start with it.
    BOOST_CHECK(g_con_bitcoin_anchor);
    BOOST_CHECK_EQUAL(consensus.pos_stake_auth_height, 1);
    BOOST_CHECK_EQUAL(consensus.pos_hardening_height, 1);
    BOOST_CHECK_EQUAL(consensus.pos_unbond_height, 1);
    // It cannot be moved from the configuration.
    for (const char* value : {"0", "1", "100"}) {
        ArgsManager args;
        args.ForceSetArg("-con_pos_finality_height", value);
        BOOST_CHECK_THROW(CreateChainParams(args, CBaseChainParams::SEQUENTIA), std::runtime_error);
    }
    SelectParams(CBaseChainParams::REGTEST);
}

//! The Bitcoin soft forks Sequentia depends on are buried-active on the mainnet
//! chain. CSV in particular: without BIP112 the staking output's unbonding lock
//! is unenforceable (nothing-at-stake), and CLTV backs any absolute-timelock
//! vesting construction.
BOOST_AUTO_TEST_CASE(sequentia_soft_forks_buried_active)
{
    ArgsManager args;
    const auto params = CreateChainParams(args, CBaseChainParams::SEQUENTIA);
    const Consensus::Params& consensus = params->GetConsensus();

    BOOST_CHECK_EQUAL(consensus.BIP65Height, 1); // OP_CHECKLOCKTIMEVERIFY
    BOOST_CHECK_EQUAL(consensus.BIP66Height, 1);
    BOOST_CHECK_EQUAL(consensus.BIP34Height, 1);
    BOOST_CHECK_EQUAL(consensus.CSVHeight, 1);   // OP_CHECKSEQUENCEVERIFY / BIP68
    BOOST_CHECK_EQUAL(consensus.SegwitHeight, 0);

    SelectParams(CBaseChainParams::REGTEST);
}

//! The consensus rules of the Sequentia network are PINNED, not configurable.
//! A node that disagrees about the committee, the quorum, the unbonding delay or
//! the payout notice forks off silently, so these must not be arg-readable.
BOOST_AUTO_TEST_CASE(sequentia_pos_consensus_rules_are_pinned)
{
    ArgsManager args;
    const auto params = CreateChainParams(args, CBaseChainParams::SEQUENTIA);
    BOOST_CHECK(g_pos_bls);                       // BLS aggregate certification
    BOOST_CHECK(g_pos_public_committee);          // public fixed-size committee
    BOOST_CHECK_EQUAL(g_pos_committee_size, 250); // quorum 126 at the cap
    BOOST_CHECK_EQUAL(PosPublicQuorum(250), 126);
    BOOST_CHECK_EQUAL(g_pos_min_stake, 4000000000000ULL);
    BOOST_CHECK_EQUAL(g_pos_slot_interval, 30);
    // The cadence is pos_block_spacing (60 s), NOT the slot interval above,
    // which is the leader time-gate unit and stays at 30.
    BOOST_CHECK_EQUAL(params->GetConsensus().pos_block_spacing, 60);
    // Held equal to a saturated Bitcoin, per second: 400000/60 == 4000000/600.
    BOOST_CHECK_EQUAL(params->GetConsensus().nMaxBlockWeight, 400000U);

    // These two look alike and are not. The unbonding period is normalised to
    // SECONDS (PosRequiredUnbondingSeconds = period x slot interval), so the
    // cadence does not move it: 43200 x 30 = 1,296,000 s, the ~15 days of
    // §3.11. The payout notice is compared in BLOCKS against a height
    // (ConnectBlock, bad-payout-notice), so it had to be halved with the
    // cadence to stay ~1 day. Pinned to the literal rather than
    // DEFAULT_POS_PAYOUT_NOTICE precisely because it now differs from it.
    BOOST_CHECK_EQUAL(g_pos_unbonding_period, 43200U);
    BOOST_CHECK_EQUAL(PosRequiredUnbondingSeconds(), 1296000);   // ~15 days
    BOOST_CHECK_EQUAL(g_pos_payout_notice, 1440U);
    // The leader time-gate unit is its own number and must NOT track
    // g_pos_slot_interval: that global also scales PosRequiredUnbondingSeconds,
    // so folding them back together would cut the unbonding lock to a third.
    BOOST_CHECK_EQUAL(params->GetConsensus().pos_slot_gate_seconds, 10);
    BOOST_CHECK_EQUAL(g_pos_slot_interval, 30);
    // A draw of 3 costs 30 s under the new unit and would have cost 90 s under
    // the old one -- the difference the cadence now absorbs.
    BOOST_CHECK_EQUAL(PosSlotGateSeconds(params->GetConsensus(), 1, 3), 30);
    BOOST_CHECK_EQUAL(PosSlotGateSeconds(params->GetConsensus(), 1, 6), 60);
    BOOST_CHECK_EQUAL((int64_t)g_pos_payout_notice *
                      params->GetConsensus().pos_block_spacing, 86400);  // ~1 day

    // Any two quorums of the committee overlap in at least two members, so no
    // two blocks at a height can be certified without two signers on both.
    BOOST_CHECK(2 * PosPublicQuorum(250) - 250 >= 2);

    // Passing a consensus rule as a flag must be refused, not silently ignored.
    for (const char* flag : {"-poscommitteesize", "-pospubliccommittee", "-posbls",
                             "-posunbonding", "-posminstake", "-pospayoutnotice",
                             "-poscheckpointdepth"}) {
        ArgsManager bad;
        bad.ForceSetArg(flag, "1");
        BOOST_CHECK_THROW(CreateChainParams(bad, CBaseChainParams::SEQUENTIA), std::runtime_error);
    }
    SelectParams(CBaseChainParams::REGTEST);
}

//! chain=test is configurable (local operators bootstrap small committees), so
//! its PoS params are arg-READABLE rather than pinned. But the DEFAULTS must
//! match the live public testnet, or a node built from a bare config disagrees
//! about the committee model and forks off in silence: every network header
//! fails CheckProof with "block-proof-invalid", unlogged at the default level.
//! That was the root cause of issue #3. Before the fix the defaults were the
//! paper's pre-re-genesis values (public committee OFF, size 100), and the live
//! testnet only agreed because every node passed the right values explicitly.
BOOST_AUTO_TEST_CASE(testnet_pos_defaults_match_live_network)
{
    ArgsManager empty;
    const auto params = CreateChainParams(empty, CBaseChainParams::TESTNET);
    BOOST_CHECK_EQUAL(params->NetworkIDString(), CBaseChainParams::TESTNET);

    BOOST_CHECK(g_pos_bls);                       // BLS aggregate certification
    BOOST_CHECK(g_pos_public_committee);          // public fixed-size committee
    BOOST_CHECK_EQUAL(g_pos_committee_size, 250); // 126-of-250 quorum at the cap
    BOOST_CHECK_EQUAL(PosPublicQuorum(250), 126);

    SelectParams(CBaseChainParams::REGTEST);
}

//! chain=test is a SHARED PUBLIC network, so its PoS parameters are consensus
//! rules and a conflicting value must be refused rather than honoured: a node
//! computing a different quorum rejects the network's blocks and forks in
//! silence (issue #3). This used to assert the opposite — that the defaults were
//! freely overridable, so an operator could bootstrap a small local committee on
//! the same chain — which is exactly the footgun. Small local committees belong
//! on regtest or a custom chain, which stay configurable (see the case below).
BOOST_AUTO_TEST_CASE(testnet_pos_consensus_flags_are_refused_when_conflicting)
{
    ArgsManager args;
    args.ForceSetArg("-pospubliccommittee", "0");
    args.ForceSetArg("-poscommitteesize", "3");
    BOOST_CHECK_THROW(CreateChainParams(args, CBaseChainParams::TESTNET), std::runtime_error);

    SelectParams(CBaseChainParams::REGTEST);
}

BOOST_AUTO_TEST_CASE(regtest_public_committee_size)
{
    ArgsManager args;
    for (const auto flag : {"-con_pos","-posvrf","-posbls","-pospubliccommittee"}) args.ForceSetArg(flag,"1");
    for (int size : {250,MAX_POS_PUBLIC_COMMITTEE_SIZE}) {
        args.ForceSetArg("-poscommitteesize",ToString(size));
        BOOST_CHECK_NO_THROW(CreateChainParams(args,"elementsregtest"));
        BOOST_CHECK_EQUAL(g_pos_committee_size,size);
    }
    args.ForceSetArg("-poscommitteesize",ToString(MAX_POS_PUBLIC_COMMITTEE_SIZE+1));
    BOOST_CHECK_THROW(CreateChainParams(args,"elementsregtest"),std::runtime_error);
    SelectParams(CBaseChainParams::REGTEST);
}

//! A value EQUAL to the network's is still accepted. Existing testnet configs
//! legitimately pin these — they had to, before the defaults matched the live
//! network — and refusing those too would break every current node's config on
//! upgrade for no safety gain.
BOOST_AUTO_TEST_CASE(testnet_pos_matching_values_are_accepted)
{
    ArgsManager args;
    args.ForceSetArg("-pospubliccommittee", "1");
    args.ForceSetArg("-poscommitteesize", "250");
    const auto params = CreateChainParams(args, CBaseChainParams::TESTNET);
    BOOST_CHECK_EQUAL(params->NetworkIDString(), CBaseChainParams::TESTNET);

    BOOST_CHECK(g_pos_public_committee);
    BOOST_CHECK_EQUAL(g_pos_committee_size, 250);

    SelectParams(CBaseChainParams::REGTEST);
}

//! The one-time treasury UTXO recovery is pinned to ONE chain and ONE height.
//!
//! Everything about this rewrite is a constant in CTestNetParams, and a
//! transcription slip in any of them would give every node a different UTXO set
//! rather than an error. So the constants are asserted here against the values
//! the owner authorised, not merely against themselves.
BOOST_AUTO_TEST_CASE(testnet_treasury_utxo_recovery_is_pinned)
{
    ArgsManager empty;
    const auto params = CreateChainParams(empty, CBaseChainParams::TESTNET);
    const Consensus::Params& consensus = params->GetConsensus();
    const Consensus::UtxoRecovery& rec = consensus.utxo_recovery;

    BOOST_CHECK_EQUAL(rec.height, 89500);
    // Bound to THIS chain: the re-genesis testnet genesis, and no other.
    BOOST_CHECK_EQUAL(rec.chain_genesis.GetHex(),
                      "ddd11d54c87a2bd94400fd31ce05d8e1110bb4b78e7103f738342086fc4ea92e");
    BOOST_CHECK_EQUAL(rec.chain_genesis.GetHex(), consensus.hashGenesisBlock.GetHex());

    // Retired: the two outputs whose keys and blinding key were destroyed.
    BOOST_CHECK_EQUAL(rec.retire.size(), 2U);
    BOOST_CHECK_EQUAL(rec.retire[0].first.GetHex(),
                      "910fcd65f2096051ea2fd823b21838b73a538d54e3c42c4c0474e140fed11953");
    BOOST_CHECK_EQUAL(rec.retire[0].second, 0U);
    BOOST_CHECK_EQUAL(rec.retire[1].first.GetHex(),
                      "6d7b68f5ea109eba1a03c688698e4a92debe3e7208c43fdc34e5ef052977dc7d");
    BOOST_CHECK_EQUAL(rec.retire[1].second, 1U);

    // Created: both to the replacement treasury wallet's P2WPKH, both EXPLICIT.
    const std::string treasury2026 = "0014d2c45b413aac4cebfd80fd662199c0c143467665";
    BOOST_CHECK_EQUAL(rec.create.size(), 2U);
    BOOST_CHECK_EQUAL(rec.create[0].asset.GetHex(),
                      "c8eccacf0953e1931cd31e434d8319101cc36e6c38b0e2104d8687552fae3e40");
    BOOST_CHECK_EQUAL(rec.create[0].amount, 39800000000000000LL); // 398,000,000 tSEQ
    BOOST_CHECK_EQUAL(HexStr(rec.create[0].scriptPubKey), treasury2026);
    BOOST_CHECK_EQUAL(rec.create[1].asset.GetHex(),
                      "2afc53ebcd3f3179c60f97e4e7f23755ff2519b308914d3b51ee97fb1c8557e5");
    BOOST_CHECK_EQUAL(rec.create[1].amount, 100000000LL); // 1.0 USDX reissuance token
    BOOST_CHECK_EQUAL(HexStr(rec.create[1].scriptPubKey), treasury2026);

    // The policy-asset row really is this chain's policy asset, and the amount
    // recreated is under the chain's cap. (Also asserted at construction, so a
    // wrong byte order cannot even start a node -- pinned here so a reader can
    // see the claim being checked rather than take it on trust.)
    BOOST_CHECK(rec.create[0].asset == consensus.subsidy_asset);
    BOOST_CHECK(rec.create[0].amount <= MAX_MONEY);

    // The height gate is exact: the rewrite belongs to one block, not a range.
    BOOST_CHECK(consensus.UtxoRecoveryAppliesAt(89500));
    BOOST_CHECK(!consensus.UtxoRecoveryAppliesAt(89499));
    BOOST_CHECK(!consensus.UtxoRecoveryAppliesAt(89501));

    // The created coins' outpoints are a pure function of the table, so this
    // txid is recomputable by anyone and must not drift: a change here silently
    // moves the recovered funds to different outpoints. It is not a real
    // transaction and will never be found by getrawtransaction; the coins are
    // reachable via gettxout / scantxoutset.
    const CTransactionRef tx = BuildUtxoRecoveryTransaction(rec);
    BOOST_CHECK_EQUAL(tx->vin.size(), 2U);
    BOOST_CHECK_EQUAL(tx->vout.size(), 2U);
    BOOST_CHECK(tx->vout[0].nAsset.IsExplicit());
    BOOST_CHECK(tx->vout[0].nValue.IsExplicit());
    BOOST_CHECK_EQUAL(tx->vout[0].nValue.GetAmount(), 39800000000000000LL);
    BOOST_CHECK_EQUAL(tx->GetHash().GetHex(),
                      "618981449a50c460c1dcd7c0dae693674294a2c58e930e128d6ef56e82eecae7");

    SelectParams(CBaseChainParams::REGTEST);
}

//! A fresh chain must never carry someone else's accident. Mainnet, regtest and
//! Bitcoin main have no recovery table at all, and no height can make one fire.
BOOST_AUTO_TEST_CASE(fresh_chains_have_no_utxo_recovery)
{
    for (const std::string& chain : {std::string(CBaseChainParams::SEQUENTIA),
                                     std::string(CBaseChainParams::REGTEST),
                                     std::string(CBaseChainParams::MAIN)}) {
        ArgsManager empty;
        const auto params = CreateChainParams(empty, chain);
        const Consensus::Params& consensus = params->GetConsensus();
        BOOST_CHECK_MESSAGE(consensus.utxo_recovery.IsNull(), chain << " has a UTXO recovery table");
        BOOST_CHECK(!consensus.UtxoRecoveryAppliesAt(0));
        BOOST_CHECK(!consensus.UtxoRecoveryAppliesAt(89500));
    }
    SelectParams(CBaseChainParams::REGTEST);
}

static std::unique_ptr<const CChainParams> ParamsWith(const std::string& chain, const std::vector<std::string>& flags)
{
    ArgsManager args;
    SetupChainParamsBaseOptions(args);
    std::vector<const char*> argv{"sequentiad"};
    for (const std::string& f : flags) argv.push_back(f.c_str());
    std::string error;
    BOOST_REQUIRE_MESSAGE(args.ParseParameters(argv.size(), argv.data(), error), error);
    return CreateChainParams(args, chain);
}

//! The custom-chain flag that sets the payment gate (-con_btc_payment_height)
//! cannot turn the rule on where the chain fixes it: liquidtestnet is built on
//! the custom-chain class, so it refuses the flag rather than letting it
//! through. And a value that is not a height in [0, INT_MAX] is refused rather
//! than converted, since a wrapped or misread value would read as 0, "from
//! genesis".
BOOST_AUTO_TEST_CASE(activation_height_flag_is_checked)
{
    const int max = std::numeric_limits<int>::max();
    const std::string flag{"-con_btc_payment_height"};
    for (const std::string value : {"0", "1", "30", "2147483647"}) {
        BOOST_CHECK_EXCEPTION(ParamsWith("liquidtestnet", {flag + "=" + value}), std::runtime_error,
                              HasReason(flag + " is for custom chains only: liquidtestnet fixes its activation heights"));
    }
    // Without the flag, liquidtestnet never enforces the rule.
    BOOST_CHECK(!ParamsWith("liquidtestnet", {})->GetConsensus().BtcPaymentActiveAt(max - 1));

    for (const std::string value : {"4294967296", "4294967326", "2147483648", "-1", "-4294967296", "abc", "", "30x", "1e3"}) {
        BOOST_CHECK_EXCEPTION(ParamsWith("elementsregtest", {flag + "=" + value}), std::runtime_error,
                              HasReason(flag + "=" + value + " is not a block height"));
        BOOST_CHECK_EXCEPTION(ParamsWith("liquidtestnet", {flag + "=" + value}), std::runtime_error,
                              HasReason(" is not a block height"));
    }
    BOOST_CHECK_EXCEPTION(ParamsWith("elementsregtest", {"-no" + flag.substr(1)}), std::runtime_error,
                          HasReason(" is not a block height"));

    for (const auto& [value, height] : std::vector<std::pair<std::string, int>>{{"0", 0}, {"30", 30}, {"2147483647", max}}) {
        const auto custom = ParamsWith("elementsregtest", {flag + "=" + value});
        const auto& c = custom->GetConsensus();
        BOOST_CHECK_EQUAL(c.btc_payment_height, height);
        BOOST_CHECK_EQUAL(c.BtcPaymentActiveAt(0), height == 0);
        if (height > 0) {
            BOOST_CHECK(!c.BtcPaymentActiveAt(height - 1));
            BOOST_CHECK(c.BtcPaymentActiveAt(height));
        }
    }
    SelectParams(CBaseChainParams::REGTEST);
}

//! Neither the mainnet nor the testnet starts with an asset on its fee list.
//!
//! A node that came up already accepting the policy asset would make that asset
//! the network's fee currency by default, which is the one privilege the open
//! fee market withholds. On the mainnet the operator writes the whitelist, by
//! hand or through a price server, before the node will send or relay anything.
//! On the testnet the node is connected to the network's price server and takes the list
//! it publishes. Custom chains keep the seed unless -con_seed_fee_whitelist=0.
BOOST_AUTO_TEST_CASE(fee_whitelist_is_seeded_on_no_public_chain)
{
    for (const std::string& chain : {CBaseChainParams::SEQUENTIA, CBaseChainParams::TESTNET}) {
        ArgsManager args;
        const auto params = CreateChainParams(args, chain);
        BOOST_CHECK_MESSAGE(!params->SeedFeeWhitelist(), chain);
        // The pre-listing exists only on a custom chain, by that chain's own
        // setting: no argument reaches it on a real chain.
        ArgsManager asking;
        asking.ForceSetArg("-con_seed_fee_whitelist", "1");
        BOOST_CHECK_MESSAGE(!CreateChainParams(asking, chain)->SeedFeeWhitelist(), chain);
    }
    {
        ArgsManager args;
        const auto params = CreateChainParams(args, "elementsregtest");
        BOOST_CHECK(params->SeedFeeWhitelist());
    }
    SelectParams(CBaseChainParams::REGTEST);
}

//! The testnet's payout notice is 1440 blocks, and that is the value the
//! conflicting-flag check must compare against. It used to compare against the
//! custom-chain default of 2880, so the network's real value was refused and
//! the wrong one was accepted and then overridden by the pin.
BOOST_AUTO_TEST_CASE(testnet_payout_notice_check_uses_the_pinned_value)
{
    {
        ArgsManager args;
        args.ForceSetArg("-pospayoutnotice", "1440");
        const auto params = CreateChainParams(args, CBaseChainParams::TESTNET);
        BOOST_CHECK_EQUAL(params->NetworkIDString(), CBaseChainParams::TESTNET);
        BOOST_CHECK_EQUAL(g_pos_payout_notice, 1440U);
    }
    {
        ArgsManager args;
        args.ForceSetArg("-pospayoutnotice", "2880");
        BOOST_CHECK_THROW(CreateChainParams(args, CBaseChainParams::TESTNET), std::runtime_error);
    }
    SelectParams(CBaseChainParams::REGTEST);
}

//! Liquid v1 must initialize m_is_mockable_chain explicitly (false), rather than
//! leaving it uninitialized when IsMockableChain() is queried.
BOOST_AUTO_TEST_CASE(liquidv1_is_not_mockable)
{
    const std::string prev_chain = Params().NetworkIDString();
    struct RestoreChain {
        std::string chain;
        ~RestoreChain() { SelectParams(chain); }
    } restore{prev_chain};

    ArgsManager args;
    const auto params = CreateChainParams(args, CBaseChainParams::LIQUID1);
    BOOST_CHECK(!params->IsTestChain());
    BOOST_CHECK(!params->IsMockableChain());
}

//! Default parent-chain parameters across every existing network must remain
//! 100% unchanged when -parentchain is omitted.
BOOST_AUTO_TEST_CASE(parent_chain_defaults_unchanged_across_existing_networks)
{
    const std::string prev_chain = Params().NetworkIDString();
    struct RestoreChain {
        std::string chain;
        ~RestoreChain() { SelectParams(chain); }
    } restore{prev_chain};

    ArgsManager empty;

    // Base RPC port defaults remain untouched against their literal ports when -parentchain is not set.
    const std::vector<std::pair<std::string, int>> expected_mainchain_ports{
        {CBaseChainParams::MAIN, 18332},
        {CBaseChainParams::SEQUENTIA, 18332},
        {CBaseChainParams::TESTNET, 18332},
        {CBaseChainParams::SIGNET, 18332},
        {CBaseChainParams::REGTEST, 18332},
        {CBaseChainParams::LIQUID1, 8332},
        {CBaseChainParams::LIQUID1TEST, 18332},
        {CBaseChainParams::LIQUIDTESTNET, 18331},
        {"elementsregtest", 18332},
    };
    for (const auto& [chain, expected_port] : expected_mainchain_ports) {
        const auto legacy_base = CreateBaseChainParams(chain);
        const auto args_base = CreateBaseChainParams(empty, chain);
        BOOST_CHECK_EQUAL(legacy_base->MainchainRPCPort(), expected_port);
        BOOST_CHECK_EQUAL(args_base->MainchainRPCPort(), expected_port);
        BOOST_CHECK_EQUAL(args_base->RPCPort(), legacy_base->RPCPort());
        BOOST_CHECK_EQUAL(args_base->DataDir(), legacy_base->DataDir());
    }

    // Sequentia public testnet (Testnet 4 anchor profile, pinned genesis and policy asset).
    {
        const auto testnet = CreateChainParams(empty, CBaseChainParams::TESTNET);
        const auto& c = testnet->GetConsensus();
        BOOST_REQUIRE(testnet->ParentChain().has_value());
        const auto& p = *testnet->ParentChain();
        BOOST_CHECK_EQUAL(testnet->HashGenesisBlock().GetHex(),
                          "ddd11d54c87a2bd94400fd31ce05d8e1110bb4b78e7103f738342086fc4ea92e");
        BOOST_CHECK_EQUAL(c.subsidy_asset.GetHex(),
                          "c8eccacf0953e1931cd31e434d8319101cc36e6c38b0e2104d8687552fae3e40");
        BOOST_CHECK(!c.has_parent_chain);
        BOOST_CHECK(testnet->ParentGenesisBlockHash().IsNull());
        BOOST_CHECK(c.parentChainPowLimit.IsNull());
        BOOST_CHECK(p.network == ParentChainNetwork::TESTNET4);
        BOOST_CHECK_EQUAL(p.name, "testnet4");
        BOOST_CHECK_EQUAL(p.magic, 0x1c163f28U);
        BOOST_CHECK_EQUAL(p.p2p_port, 48333);
        BOOST_CHECK_EQUAL(p.rpc_port, 48332);
        BOOST_CHECK_EQUAL(p.pow_limit_bits, 0x1d00ffffU);
        BOOST_CHECK(p.allow_min_difficulty_blocks);
        BOOST_CHECK_EQUAL(p.bip54_height, 0);
        BOOST_CHECK(p.genesis_finalized);
        BOOST_CHECK_EQUAL(p.genesis_hash_hex,
                          "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043");
    }

    // Sequentia mainnet (Bitcoin main anchor profile, pinned genesis).
    {
        const auto seq = CreateChainParams(empty, CBaseChainParams::SEQUENTIA);
        const auto& c = seq->GetConsensus();
        BOOST_REQUIRE(seq->ParentChain().has_value());
        const auto& p = *seq->ParentChain();
        BOOST_CHECK_EQUAL(seq->HashGenesisBlock().GetHex(),
                          "35770fd00f7a4ce6cc550b3682ca9cd5b07e2cff4f0478ac0ecaf29de5638660");
        BOOST_CHECK(!c.has_parent_chain);
        BOOST_CHECK(seq->ParentGenesisBlockHash().IsNull());
        BOOST_CHECK(c.parentChainPowLimit.IsNull());
        BOOST_CHECK(p.network == ParentChainNetwork::MAIN);
        BOOST_CHECK_EQUAL(p.name, "main");
        BOOST_CHECK_EQUAL(p.magic, 0xf9beb4d9U);
        BOOST_CHECK_EQUAL(p.p2p_port, 8333);
        BOOST_CHECK_EQUAL(p.rpc_port, 8332);
        BOOST_CHECK(!p.allow_min_difficulty_blocks);
    }

    // Bitcoin main, signet, regtest, liquidtestnet (unparented), liquidv1, and elementsregtest defaults stay intact.
    {
        const auto main_params = CreateChainParams(empty, CBaseChainParams::MAIN);
        BOOST_CHECK(!main_params->ParentChain().has_value());
        BOOST_CHECK_EQUAL(main_params->HashGenesisBlock().GetHex(),
                          "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f");
        const auto signet_params = CreateChainParams(empty, CBaseChainParams::SIGNET);
        BOOST_CHECK(!signet_params->ParentChain().has_value());
        BOOST_CHECK_EQUAL(signet_params->HashGenesisBlock().GetHex(),
                          "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6");
        const auto regtest_params = CreateChainParams(empty, CBaseChainParams::REGTEST);
        BOOST_CHECK(!regtest_params->ParentChain().has_value());
        BOOST_CHECK_EQUAL(regtest_params->HashGenesisBlock().GetHex(),
                          "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206");
        const auto liquidtestnet_params = CreateChainParams(empty, CBaseChainParams::LIQUIDTESTNET);
        BOOST_CHECK(!liquidtestnet_params->ParentChain().has_value());
        const auto liquid_params = CreateChainParams(empty, CBaseChainParams::LIQUID1);
        BOOST_REQUIRE(liquid_params->ParentChain().has_value());
        BOOST_CHECK(liquid_params->ParentChain()->network == ParentChainNetwork::MAIN);
        BOOST_CHECK_EQUAL(liquid_params->ParentGenesisBlockHash().GetHex(),
                          "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f");
        BOOST_CHECK_EQUAL(liquid_params->GetConsensus().parentChainPowLimit.GetHex(),
                          "0000000000000000ffffffffffffffffffffffffffffffffffffffffffffffff");
        const auto custom_params = CreateChainParams(empty, "elementsregtest");
        BOOST_REQUIRE(custom_params->ParentChain().has_value());
        BOOST_CHECK(custom_params->ParentChain()->network == ParentChainNetwork::REGTEST);
        BOOST_CHECK_EQUAL(custom_params->ParentGenesisBlockHash().GetHex(),
                          "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206");
        BOOST_CHECK_EQUAL(custom_params->GetConsensus().parentChainPowLimit.GetHex(),
                          "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff");
    }
}

//! BIP 95 Bitcoin Testnet 5 parent-chain parameters are selectable via opt-in
//! -parentchain=testnet5 and enforce magic 0x46495645, P2P port 18353, RPC port
//! 18352, compact powLimit 0x1a0fffff, no 20-minute difficulty-1 exception, and
//! BIP 54 active from height 1.
BOOST_AUTO_TEST_CASE(bip95_testnet5_parent_chain_opt_in_parameters)
{
    const std::string prev_chain = Params().NetworkIDString();
    struct RestoreChain {
        std::string chain;
        ~RestoreChain() { SelectParams(chain); }
    } restore{prev_chain};

    const ParentChainDescriptor& desc = GetParentChainDescriptor(ParentChainNetwork::TESTNET5);
    BOOST_CHECK(desc.network == ParentChainNetwork::TESTNET5);
    BOOST_CHECK_EQUAL(desc.name, "testnet5");
    BOOST_CHECK_EQUAL(desc.datadir_subdir, "testnet5");
    BOOST_CHECK_EQUAL(desc.magic, 0x46495645U);
    BOOST_CHECK_EQUAL(desc.message_start[0], 0x46U); // 'F'
    BOOST_CHECK_EQUAL(desc.message_start[1], 0x49U); // 'I'
    BOOST_CHECK_EQUAL(desc.message_start[2], 0x56U); // 'V'
    BOOST_CHECK_EQUAL(desc.message_start[3], 0x45U); // 'E'
    BOOST_CHECK_EQUAL(desc.p2p_port, 18353);
    BOOST_CHECK_EQUAL(desc.rpc_port, 18352);
    BOOST_CHECK_EQUAL(desc.pow_limit_bits, 0x1a0fffffU);
    BOOST_CHECK(!desc.allow_min_difficulty_blocks);
    BOOST_CHECK(!desc.no_retargeting);
    BOOST_CHECK_EQUAL(desc.bip54_height, 1);
    BOOST_CHECK(!desc.genesis_finalized);
    BOOST_CHECK(desc.genesis_hash_hex.empty());

    // Compact 0x1a0fffff expands to 12 leading hex zeros followed by 0fffff
    // (minimum difficulty ~1,048,561), strictly tighter than Testnet 4's 0x1d00ffff.
    arith_uint256 compact_target;
    bool neg = false, over = false;
    compact_target.SetCompact(0x1a0fffffU, &neg, &over);
    BOOST_CHECK(!neg);
    BOOST_CHECK(!over);
    BOOST_CHECK_EQUAL(ArithToUint256(compact_target).GetHex(), desc.pow_limit_hex);
    BOOST_CHECK_EQUAL(desc.pow_limit_hex,
                      "0000000000000fffff0000000000000000000000000000000000000000000000");

    // Pure header-anchoring mode (-con_has_parent_chain=0, matching Sequentia PoS).
    ArgsManager args;
    SetupChainParamsBaseOptions(args);
    std::string err;
    const std::vector<const char*> argv{
        "sequentiad",
        "-parentchain=testnet5",
        "-con_has_parent_chain=0",
    };
    BOOST_REQUIRE_MESSAGE(args.ParseParameters(argv.size(), argv.data(), err), err);
    args.ForceSetArg("-con_bitcoin_anchor", "1");

    const auto base = CreateBaseChainParams(args, "seqtestnet5");
    BOOST_CHECK_EQUAL(base->MainchainRPCPort(), 18352);

    // Mainchain RPC cookie path resolves to testnet5/.cookie when -parentchain=testnet5,
    // while keeping regtest/.cookie by default when -parentchain is unset.
    BOOST_CHECK_EQUAL(GetMainchainAuthCookieFile(args),
                      fsbridge::AbsPathJoin(GetMainchainDefaultDataDir(), "testnet5/.cookie"));
    BOOST_CHECK_EQUAL(GetMainchainAuthCookieFile(ArgsManager{}),
                      fsbridge::AbsPathJoin(GetMainchainDefaultDataDir(), "regtest/.cookie"));

    const auto params = CreateChainParams(args, "seqtestnet5");
    const auto& c = params->GetConsensus();
    BOOST_REQUIRE(params->ParentChain().has_value());
    BOOST_CHECK(params->ParentChain()->network == ParentChainNetwork::TESTNET5);
    BOOST_CHECK_EQUAL(c.parent_chain_magic, 0x46495645U);
    BOOST_CHECK_EQUAL(c.parent_chain_p2p_port, 18353);
    BOOST_CHECK_EQUAL(c.parent_chain_pow_limit_bits, 0x1a0fffffU);
    BOOST_CHECK(!c.parent_chain_allow_min_difficulty_blocks);
    BOOST_CHECK_EQUAL(c.parent_chain_bip54_height, 1);
    BOOST_CHECK_EQUAL(c.parentChainPowLimit.GetHex(), desc.pow_limit_hex);
    BOOST_CHECK(params->ParentGenesisBlockHash().IsNull());
    BOOST_CHECK_EQUAL(params->ParentBech32HRP(), "tb");
    BOOST_CHECK_EQUAL(params->Base58Prefix(CChainParams::PARENT_PUBKEY_ADDRESS)[0], 111U);
    BOOST_CHECK_EQUAL(params->Base58Prefix(CChainParams::PARENT_SCRIPT_ADDRESS)[0], 196U);

    // CheckParentProofOfWork enforces the 0x1a0fffff target ceiling and rejects
    // difficulty-1 (0x1d00ffff) headers.
    const uint256 valid_hash = ArithToUint256(compact_target);
    const uint256 excessive_hash = ArithToUint256(compact_target + 1);
    BOOST_CHECK(CheckParentProofOfWork(valid_hash, 0x1a0fffffU, c));
    BOOST_CHECK(!CheckParentProofOfWork(excessive_hash, 0x1a0fffffU, c));
    BOOST_CHECK(!CheckParentProofOfWork(uint256{}, 0x1d00ffffU, c));
}

//! The testnet5 parent genesis hash is placeholder-guarded until finalized, and
//! fixed public networks refuse conflicting -parentchain overrides.
BOOST_AUTO_TEST_CASE(testnet5_parent_genesis_placeholder_and_network_guards)
{
    const std::string prev_chain = Params().NetworkIDString();
    struct RestoreChain {
        std::string chain;
        ~RestoreChain() { SelectParams(chain); }
    } restore{prev_chain};

    // With -con_has_parent_chain=1 (default on custom chains), omitting
    // -parentgenesisblockhash on testnet5 is refused rather than fabricating a
    // genesis hash or falling back to regtest's genesis.
    BOOST_CHECK_EXCEPTION(
        ParamsWith("seqtestnet5", {"-parentchain=testnet5"}),
        std::runtime_error,
        HasReason("-parentchain=testnet5 has no finalized parent genesis hash pinned yet"));
    BOOST_CHECK_EXCEPTION(
        ParamsWith("liquidv1test", {"-parentchain=testnet5"}),
        std::runtime_error,
        HasReason("-parentchain=testnet5 has no finalized parent genesis hash pinned yet"));

    // Explicit valid 64-hex -parentgenesisblockhash succeeds when -con_has_parent_chain=1.
    const std::string explicit_genesis =
        "000000000000011122223333444455556666777788889999aaaabbbbccccdddd";
    const auto with_explicit = ParamsWith("seqtestnet5", {
        "-parentchain=testnet5",
        "-con_has_parent_chain=1",
        "-parentgenesisblockhash=" + explicit_genesis,
    });
    BOOST_CHECK_EQUAL(with_explicit->ParentGenesisBlockHash().GetHex(), explicit_genesis);
    BOOST_CHECK_EQUAL(with_explicit->GetConsensus().parentChainPowLimit.GetHex(),
                      "0000000000000fffff0000000000000000000000000000000000000000000000");

    // Malformed or zero -parentgenesisblockhash is refused.
    for (const std::string bad_gen : {
             std::string(""),
             std::string("not-a-hex-hash"),
             std::string(64, '0'),
         }) {
        BOOST_CHECK_THROW(
            ParamsWith("seqtestnet5", {
                "-parentchain=testnet5",
                "-con_has_parent_chain=1",
                "-parentgenesisblockhash=" + bad_gen,
            }),
            std::runtime_error);
    }

    // Non-zero or malformed -parentgenesisblockhash with -con_has_parent_chain=0 is refused,
    // while intentional empty / zero values succeed.
    BOOST_CHECK_EXCEPTION(
        ParamsWith("seqtestnet5", {
            "-parentchain=testnet5",
            "-con_has_parent_chain=0",
            "-parentgenesisblockhash=" + explicit_genesis,
        }),
        std::runtime_error,
        HasReason("-parentgenesisblockhash cannot be non-zero when -con_has_parent_chain=0"));
    BOOST_CHECK_EXCEPTION(
        ParamsWith("seqtestnet5", {
            "-parentchain=testnet5",
            "-con_has_parent_chain=0",
            "-parentgenesisblockhash=not-a-hex-hash",
        }),
        std::runtime_error,
        HasReason("Invalid -parentgenesisblockhash"));
    BOOST_CHECK_NO_THROW(ParamsWith("seqtestnet5", {
        "-parentchain=testnet5",
        "-con_has_parent_chain=0",
        "-parentgenesisblockhash=" + std::string(64, '0'),
    }));

    // Explicit -con_parentpowlimit on a named parent profile rejects malformed or
    // all-zero targets when -con_has_parent_chain=1 and keeps parent_chain_pow_limit_bits
    // consistent when overridden with a valid target.
    for (const std::string bad_pow : {std::string("not-hex"), std::string("1234"), std::string(64, '0')}) {
        BOOST_CHECK_THROW(
            ParamsWith("seqtestnet5", {
                "-parentchain=testnet5",
                "-con_has_parent_chain=1",
                "-parentgenesisblockhash=" + explicit_genesis,
                "-con_parentpowlimit=" + bad_pow,
            }),
            std::runtime_error);
    }
    const auto overridden_pow = ParamsWith("seqtestnet5", {
        "-parentchain=testnet5",
        "-con_has_parent_chain=1",
        "-parentgenesisblockhash=" + explicit_genesis,
        "-con_parentpowlimit=00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
    });
    BOOST_CHECK_EQUAL(overridden_pow->GetConsensus().parent_chain_pow_limit_bits, 0x1d00ffffU);

    // Running public networks accept their own matching parent chain and refuse
    // conflicting overrides in both CreateBaseChainParams and CreateChainParams.
    {
        ArgsManager t5_args;
        SetupChainParamsBaseOptions(t5_args);
        const std::vector<const char*> t5_argv{"sequentiad", "-parentchain=testnet5"};
        std::string t5_err;
        BOOST_REQUIRE_MESSAGE(t5_args.ParseParameters(t5_argv.size(), t5_argv.data(), t5_err), t5_err);
        for (const std::string& rejected : {CBaseChainParams::TESTNET, CBaseChainParams::SEQUENTIA,
                                            CBaseChainParams::LIQUID1, CBaseChainParams::MAIN,
                                            CBaseChainParams::SIGNET, CBaseChainParams::REGTEST,
                                            CBaseChainParams::LIQUIDTESTNET}) {
            BOOST_CHECK_THROW(CreateBaseChainParams(t5_args, rejected), std::runtime_error);
        }
    }
    BOOST_CHECK_NO_THROW(ParamsWith(CBaseChainParams::TESTNET, {"-parentchain=testnet4"}));
    BOOST_CHECK_EXCEPTION(
        ParamsWith(CBaseChainParams::TESTNET, {"-parentchain=testnet5"}),
        std::runtime_error,
        HasReason("-parentchain=testnet5 conflicts with the running Sequentia testnet"));
    BOOST_CHECK_NO_THROW(ParamsWith(CBaseChainParams::SEQUENTIA, {"-parentchain=main"}));
    BOOST_CHECK_EXCEPTION(
        ParamsWith(CBaseChainParams::SEQUENTIA, {"-parentchain=testnet5"}),
        std::runtime_error,
        HasReason("-parentchain=testnet5 conflicts with the Sequentia network"));
    BOOST_CHECK_NO_THROW(ParamsWith(CBaseChainParams::LIQUID1, {"-parentchain=main"}));
    BOOST_CHECK_THROW(ParamsWith(CBaseChainParams::LIQUID1, {"-parentchain=testnet5"}), std::runtime_error);

    for (const std::string& non_anchored : {CBaseChainParams::MAIN, CBaseChainParams::SIGNET,
                                            CBaseChainParams::REGTEST, CBaseChainParams::LIQUIDTESTNET}) {
        BOOST_CHECK_THROW(ParamsWith(non_anchored, {"-parentchain=testnet5"}), std::runtime_error);
    }

    // SelectBaseParams restores gArgs's previous config network if CreateBaseChainParams throws.
    {
        SelectParams(CBaseChainParams::REGTEST);
        BOOST_CHECK_EQUAL(gArgs.GetConfigNetwork(), CBaseChainParams::REGTEST);
        struct RestoreParentArg {
            ~RestoreParentArg()
            {
                const char* argv[] = {"dummy"};
                std::string err;
                (void)gArgs.ParseParameters(1, argv, err);
            }
        } guard;
        const char* argv_t5[] = {"dummy", "-parentchain=testnet5"};
        std::string parse_err;
        BOOST_REQUIRE_MESSAGE(gArgs.ParseParameters(2, argv_t5, parse_err), parse_err);
        BOOST_CHECK_THROW(SelectBaseParams(CBaseChainParams::TESTNET), std::runtime_error);
        BOOST_CHECK_EQUAL(gArgs.GetConfigNetwork(), CBaseChainParams::REGTEST);
    }

    // Post-InitSettings check (CheckParentChainParameters, called from AppInitParameterInteraction)
    // refuses settings.json-loaded parentchain="testnet5" on -chain=test while allowing testnet4.
    {
        ArgsManager empty_cli;
        const auto test_params = CreateChainParams(empty_cli, CBaseChainParams::TESTNET);
        std::string check_err;
        BOOST_CHECK(CheckParentChainParameters(empty_cli, *test_params, check_err));

        ArgsManager settings_t4;
        settings_t4.ForceSetArg("-parentchain", "testnet4");
        BOOST_CHECK(CheckParentChainParameters(settings_t4, *test_params, check_err));

        ArgsManager settings_t5;
        settings_t5.ForceSetArg("-parentchain", "testnet5");
        BOOST_CHECK(!CheckParentChainParameters(settings_t5, *test_params, check_err));
        BOOST_CHECK(check_err.find("-parentchain=testnet5 conflicts with the running Sequentia testnet") != std::string::npos);

        const auto custom_default = CreateChainParams(empty_cli, "seqtestnet5");
        BOOST_CHECK(!CheckParentChainParameters(settings_t5, *custom_default, check_err));
        BOOST_CHECK(check_err.find("settings.json") != std::string::npos);
    }

    // Unknown or negated -parentchain values are rejected.
    BOOST_CHECK_EXCEPTION(
        ParamsWith("seqtestnet5", {"-parentchain=testnet99", "-con_has_parent_chain=0"}),
        std::runtime_error,
        HasReason("Invalid -parentchain 'testnet99'"));
    {
        ArgsManager neg_args;
        SetupChainParamsBaseOptions(neg_args);
        const std::vector<const char*> neg_argv{"sequentiad", "-noparentchain"};
        std::string neg_err;
        BOOST_CHECK(!neg_args.ParseParameters(neg_argv.size(), neg_argv.data(), neg_err));
        BOOST_CHECK(neg_err.find("-parentchain") != std::string::npos);
    }
}

BOOST_AUTO_TEST_SUITE_END()
