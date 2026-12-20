// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparams.h>
#include <chainparamsbase.h>
#include <test/util/setup_common.h>
#include <util/system.h>

#include <boost/test/unit_test.hpp>

#include <fstream>
#include <stdexcept>
#include <string>

BOOST_FIXTURE_TEST_SUITE(pos_fault_switch_tests, BasicTestingSetup)

//! Every switch that makes a producer misbehave on purpose or weakens its own
//! checks, for tests only.
static const char* const FAULT_SWITCHES[] = {
    "-posbyzantineequivocate", "-posbyzantineinvalid", "-posbyzantinefakeanchor",
    "-posbyzantinebackdate", "-posbyzantinestampfloor", "-posdebugroundskewms",
    "-posdebugsharedelayms", "-posdebugsigndelayms", "-posgossipnobodycheck", "-posgossipstaleonce",
    "-posreconcilestepsperpoll", "-posreconcilereleasedelayms",
    "-btcpayearlynocheck", "-btcpayearlynoholdcheck",
    "-posroundtestlateprevotems", "-posroundtestsplitnomination", "-posroundtestfutureflood",
    "-posroundtestrelabel",
};

BOOST_AUTO_TEST_CASE(fault_switches_are_refused_on_the_named_networks)
{
    for (const std::string& chain : {CBaseChainParams::TESTNET, CBaseChainParams::SEQUENTIA}) {
        for (const char* sw : FAULT_SWITCHES) {
            ArgsManager args;
            args.ForceSetArg(sw, "1");
            bool refused = false;
            try {
                CreateChainParams(args, chain);
            } catch (const std::runtime_error& e) {
                refused = std::string(e.what()).find("is a test-only fault injection and is refused") != std::string::npos;
            }
            BOOST_CHECK_MESSAGE(refused, std::string(sw) + " must be refused on the " + chain + " chain");
        }
    }
    // A custom chain, the kind the functional tests run on, takes every one.
    for (const char* sw : FAULT_SWITCHES) {
        ArgsManager args;
        args.ForceSetArg(sw, "1");
        BOOST_CHECK_NO_THROW(CreateChainParams(args, "elementsregtest"));
    }
    // Building chain parameters sets process-wide state; put back the fixture's.
    SelectParams(Params().NetworkIDString());
}

BOOST_AUTO_TEST_CASE(fault_switches_in_settings_json_are_refused_after_init_settings)
{
    const std::string orig_chain = Params().NetworkIDString();
    for (const std::string& chain : {CBaseChainParams::TESTNET, CBaseChainParams::SEQUENTIA}) {
        SelectBaseParams(chain);
        for (const char* sw : FAULT_SWITCHES) {
            const std::string key = std::string(sw).substr(1); // strip leading '-'
            const fs::path dd = m_path_root / ("settings_" + chain + "_" + key);
            fs::create_directories(dd);
            ArgsManager args;
            args.AddArg("-datadir=<dir>", "", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
            args.AddArg("-settings=<file>", "", ArgsManager::ALLOW_ANY, OptionsCategory::OPTIONS);
            args.AddArg("-chain=<chain>", "", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
            for (const char* reg_sw : FAULT_SWITCHES) {
                args.AddArg(reg_sw, "", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
            }
            args.ForceSetArg("-datadir", fs::PathToString(dd));
            args.ForceSetArg("-chain", chain);
            // Reproduce bitcoind.cpp order: CreateChainParams/SelectParams runs
            // BEFORE InitSettings() loads settings.json.
            BOOST_CHECK_NO_THROW(CreateChainParams(args, chain));
            fs::create_directories(args.GetDataDirNet());
            {
                std::ofstream out{args.GetDataDirNet() / "settings.json"};
                out << "{\"" << key << "\": 1}\n";
            }
            std::string init_err;
            BOOST_REQUIRE_MESSAGE(args.InitSettings(init_err), init_err);
            BOOST_CHECK(args.IsArgSet(sw));
            std::string fault_err;
            BOOST_CHECK(!CheckPosFaultSwitches(args, chain, fault_err));
            BOOST_CHECK(fault_err.find("is a test-only fault injection and is refused") != std::string::npos);
        }
    }
    SelectParams(orig_chain);
}
BOOST_AUTO_TEST_SUITE_END()
