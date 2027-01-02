// Copyright (c) 2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <chainparamsbase.h>

#include <tinyformat.h>
#include <univalue.h>
#include <util/system.h>

#include <assert.h>

const std::string CBaseChainParams::MAIN = "main";
const std::string CBaseChainParams::SEQUENTIA = "sequentia";
const std::string CBaseChainParams::TESTNET = "test";
const std::string CBaseChainParams::SIGNET = "signet";
const std::string CBaseChainParams::REGTEST = "regtest";
const std::string CBaseChainParams::LIQUID1 = "liquidv1";
const std::string CBaseChainParams::LIQUID1TEST = "liquidv1test";
const std::string CBaseChainParams::LIQUIDTESTNET = "liquidtestnet";

// SEQUENTIA: this build targets the Sequentia testnet ("test" / CTestNetParams),
// which is the chain the live committee, gateway and explorer all run. Default to
// it so the GUI, daemon and CLI all connect to the testnet without -chain.
// (For a mainnet release build, set this to CBaseChainParams::SEQUENTIA.)
const std::string CBaseChainParams::DEFAULT = CBaseChainParams::TESTNET;

void SetupChainParamsBaseOptions(ArgsManager& argsman)
{
    argsman.AddArg("-chain=<chain>", "Use the chain <chain> (default: test, the Sequentia testnet). Reserved values: main, test, signet, regtest, liquidv1, liquidv1test, liquidtestnet", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-regtest", "Enter regression test mode, which uses a special chain in which blocks can be solved instantly. "
                 "This is intended for regression testing tools and app development. Equivalent to -chain=regtest.", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-testactivationheight=name@height.", "Set the activation height of 'name' (segwit, bip34, dersig, cltv, csv). (regtest-only)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::DEBUG_TEST);
    argsman.AddArg("-testnet", "Use the test chain. Equivalent to -chain=test.", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-vbparams=deployment:start:end[:min_activation_height]", "Use given start/end times and min_activation_height for specified version bits deployment (regtest or custom only)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-seednode=<ip>", "Use specified node as seed node. This option can be specified multiple times to connect to multiple nodes. (custom only)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CHAINPARAMS);

    argsman.AddArg("-signet", "Use the signet chain. Equivalent to -chain=signet. Note that the network is defined by the -signetchallenge parameter", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-signetchallenge", "Blocks must satisfy the given script to be considered valid (only for signet networks; defaults to the global default signet test network challenge)", ArgsManager::ALLOW_ANY | ArgsManager::DISALLOW_NEGATION, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-signetseednode", "Specify a seed node for the signet network, in the hostname[:port] format, e.g. sig.net:1234 (may be used multiple times to specify multiple seed nodes; defaults to the global default signet test network seed node(s))", ArgsManager::ALLOW_ANY | ArgsManager::DISALLOW_NEGATION, OptionsCategory::CHAINPARAMS);

    //
    // ELEMENTS
    argsman.AddArg("-con_mandatorycoinbase", "All non-zero valued coinbase outputs must go to this scriptPubKey, if set.", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-con_blocksubsidy", "Defines the amount of block subsidy to start with, at genesis block, in satoshis.", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-con_connect_genesis_outputs", "Connect outputs in genesis block to utxo database.", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-con_elementsmode", "Use Elements-like instead of Core-like witness encoding.  This is required for CA/CT. (default: 1)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-con_blockheightinheader", "Whether the chain includes the block height directly in the header, for easier validation of block height in low-resource environments. (default: 1)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-con_genesis_style=<style>", "Use genesis style <style> (default: elements). Results in genesis block compatibility with various networks. Allowed values: elements, bitcoin", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-con_signed_blocks", "Signed blockchain. Uses input of `-signblockscript` to define what signatures are necessary to solve it.", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-signblockscript", "Signed blockchain enumberance. Only active when `-con_signed_blocks` set to true.", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-con_max_block_sig_size", "Max allowed witness data for the signed block header.", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-con_pos", "SEQUENTIA: enable Proof-of-Stake leader election. Each block must be signed by the stake-weighted leader elected for its slot from a seed derived from the previous block and its Bitcoin anchor. Implies signed blocks and disables dynamic federations. (default: 0)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-staker=<pubkeyhex:weight>", "SEQUENTIA: register a staker public key and its stake weight for Proof-of-Stake leader election. May be specified multiple times. Only used when -con_pos is set.", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-posslotinterval=<n>", "SEQUENTIA: seconds per leader slot: a slot-s leader may produce a block only once n*s seconds have elapsed since the parent block, unless -posslotgateseconds sets a separate unit. Also converts the block-count -posunbonding to wall-clock time. This is not the chain's cadence, which -posblockspacing sets. Only used when -con_pos is set. (default: 30)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-posvrf", "SEQUENTIA: use private VRF sortition for Proof-of-Stake leader election: each block carries the leader's VRF proof over the slot seed in a tagged coinbase OP_RETURN, and the proof output determines the leader's time-gated slot. Requires -con_pos. (default: 0)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-posunbonding=<n>", "SEQUENTIA: minimum CSV unbonding delay, in blocks, for an output to count as on-chain stake (the staking script's relative timelock must be at least this). Only used when -con_pos is set. (default: 10)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-pospayoutnotice=<n>", "SEQUENTIA: notice period, in blocks, before a block producer's newly announced payout policy may take effect. Lets delegators audit a pool and leave before a hostile change binds. Only used when -con_pos is set. (default: 2880)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-con_genesis_stake=<pubkeyhex:atoms:csv>", "SEQUENTIA: seed a genesis staking output of the policy asset (a CSV-locked stake for <pubkey>), making it the sole genesis staker so the chain bootstraps PoS with no -staker config. The spendable remainder is set via -initialfreecoins. Only used when -con_pos is set on a custom chain.", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-poscommitteesize=<n>", "SEQUENTIA: number of committee members (the first n stakers of each slot's leader schedule) that certify each block; a strict majority must countersign. 1 disables committee certification (leader-only signing). Range 1-16, or 1-100 with -posaggcommittee or -posbls. Only used when -con_pos is set. (default: 1)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-posaggcommittee", "SEQUENTIA: certify blocks with a single MuSig2 (BIP340) aggregate signature of the VRF-sortitioned committee instead of script multisig, lifting the committee-size cap from 16 to 100 (the paper's scale). Requires -posvrf. (default: 0)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-posbls", "SEQUENTIA: certify blocks with a single non-interactive BLS12-381 aggregate signature of the VRF-sortitioned committee (each member's BLS key is derived from its staking key; the BLS pubkey and proof-of-possession are carried in the certificate, or under -pospubliccommittee registered once in the staking output). Supersedes -posaggcommittee. Requires -posvrf. (default: 0)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-pospubliccommittee", "SEQUENTIA: public fixed-size committee (impl spec Option A). Committee membership is the first min(#stakers, -poscommitteesize) entries of the deterministic public schedule instead of private threshold VRF sortition, and the certification quorum derives from that ACTUAL size (strict majority, plus one at odd sizes), so the eligible set can never exceed the cap and two disjoint quorums cannot certify rival same-height blocks. Leader election stays private-VRF. NETWORK-WIDE consensus rule: every node on a chain must agree. Requires -posbls. (default: 0)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-posminstake=<n>", "SEQUENTIA: minimum stake weight, in policy-asset atoms, a key must hold to be an eligible blocksigner (leader or committee member); stake below this is ignored by election and sortition (whitepaper §3.3: 0.01% of supply = 40,000 SEQ). 0 disables the floor. Only used when -con_pos is set. (default: 0)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-posexpraceheight=<n>", "SEQUENTIA: block height from which leader election uses the exponential-race (weighted-sampling) sortition instead of the legacy raw-beta election. The exp-race is exactly stake-proportional and split-neutral; the switch changes which block wins, so it is a coordinated HARD FORK. 0 disables it. Custom/regtest chains only (the real chains pin it in code). Only used when -con_pos is set. (default: 0)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-posescapestallmtpheight=<n>", "SEQUENTIA: block height from which the escaping-stall parent-chain median-time-past gap is enforced. Same convention as -posexpraceheight: 0 means the rule is NOT gated (off), and a positive H enforces it from height H, exempting the history below H. A chain launched with the rule in place uses 1, i.e. active from the first block. The gate exists because the rule was added after some chains had already produced blocks that violate it, which made that history unvalidatable and the chain unsyncable from genesis. Custom/regtest chains only (the real chains pin it in code). Only used when -con_pos is set. (default: 1)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-posblockspacing=<n>", "SEQUENTIA: minimum seconds between a block and its parent, enforced by CONSENSUS. The chain's cadence otherwise lives only in the producer (PosProducer::Step), where no validator checks it, so a modified producer can run the chain as fast as it likes -- and, collecting the fees, has every reason to. A block stamped closer than this to its parent is invalid (bad-pos-spacing). Deliberately a separate number from -posslotinterval, which is the leader time-gate unit. 0 disables the rule, which is the default here because functional tests generate blocks back to back. Custom/regtest chains only (the real chains pin it in code). Only used when -con_pos is set. (default: 0)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-posblockspacingheight=<n>", "SEQUENTIA: block height from which -posblockspacing is enforced. Same convention as -posescapestallmtpheight. Note that the PRODUCER-side clamp follows the spacing VALUE and not this height, so a release can stop emitting too-close blocks before the consensus rule starts rejecting them -- which is the safe order on a running chain. Custom/regtest chains only (the real chains pin it in code). Only used when -con_pos is set. (default: 1)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-posslotgateseconds=<n>", "SEQUENTIA: seconds of leader time-gate per unit of sortition score, from -posslotgateheight. The gate delays a leader by floor(score) x this after the parent, and the producer will not propose before the block spacing anyway, so every draw landing under the cadence proposes at the same moment -- the unit decides how much of the exponential race's tail the cadence absorbs. DELIBERATELY NOT -posslotinterval, which also scales the unbonding requirement. 0 keeps the historic whole-interval unit. Custom/regtest chains only (the real chains pin it in code). Only used when -con_pos is set. (default: 0)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-possplitepoch=<n>", strprintf("SEQUENTIA: blocks per split-payout epoch: a second-generation round holds one epoch's pots of a split pool and pays those who stood behind it when the epoch began. Only on custom/regtest chains. (default: %d)", 1440), ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-posrecordsv2height=<n>", "SEQUENTIA: block height from which the second generation of stake records is enforced: a signature spending a staking, unbonding, delegation or payout output commits to the amount spent, and the spend's scriptSig is canonical. 0 = off. Only on custom/regtest chains; the real chains pin it in code. (default: 1)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-posstakeauthheight=<n>", "SEQUENTIA: block height from which a staking output's BLS registration needs the staking key's authorization, and a staker's newest registering output decides its key; from the same height a delegation or payout record needs its key's authorization and must be an explicit output. Custom chains only; 0 = off (default: 1)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-poshardeningheight=<n>", "SEQUENTIA: block height from which the October 2026 audit's consensus fixes are enforced (controller-authorised delegations, one supervision rotation per asset and role per block, no identical record re-creation, full anchor re-check on a height change, no issuance on a supervision record). 0 = off. Only on custom/regtest chains; the real chains pin it in code. (default: 1)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-posunbondheight=<n>", "SEQUENTIA: block height from which two-step unbonding is enforced: a staking output may only be spent into stake or into an unbonding output of the same key, which carries no weight and unlocks after -posunbonddepth parent-chain blocks. 0 = off. Only on custom/regtest chains; the real chains pin it in code. (default: 1)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-posunbonddepth=<n>", "SEQUENTIA: parent-chain blocks (Sequentia blocks on a chain without anchoring) an unbonding output must wait, counted from the anchor of the block that created it. Only on custom/regtest chains. (default: 2016)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-posslotgateheight=<n>", "SEQUENTIA: block height from which -posslotgateseconds is the leader time-gate unit. Only meaningful under the exponential-race election: the legacy slot is a bounded rank, for which the whole-interval scale is correct. Custom/regtest chains only (the real chains pin it in code). Only used when -con_pos is set. (default: 1)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);

    argsman.AddArg("-supervisedassetsheight=<n>", "SEQUENTIA: block height from which supervised assets exist, i.e. from which an issuance carrying a supervision declaration derives its asset id over that declaration and so becomes freezable by its issuer. Same convention as -posexpraceheight: 0 means the rule is off, a positive H activates it from height H. Below H a declaration is inert data and the issuance derives a plain asset id, so H is a HARD FORK that every node must cross together. Custom/regtest chains only (the real chains pin it in code). (default: 1)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);

    argsman.AddArg("-con_default_fee_price_server=<url>", "SEQUENTIA: the price server a node on this chain is connected to by default (-feepriceserver), standing in for the testnet's, which is the network's own. Custom chains only. (default: none)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-con_btc_payment_height", "SEQUENTIA: height from which the proof of a bitcoin payment (opcodes 0xe5-0xe7 and the witness-slot records) is enforced. 0 = from genesis, up to 2147483647. Custom chains only. (default: 0)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-con_seed_fee_whitelist", "SEQUENTIA: whether an unconfigured node starts with a fee whitelist that already accepts the policy asset. 0 = what the Sequentia mainnet and testnet do: the whitelist starts empty, and the node sends and relays nothing until it is written (by hand, with exchangerates.json or setfeeexchangerates, or by connecting it to a price server); an exchangerates.json holding only the old seed is left in place and not loaded. Custom chains only. (default: 1)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-con_default_blinded_addresses", "SEQUENTIA: whether wallets give blinded (confidential) addresses by default on this chain. 1 = historical Liquid/Elements behavior (CT opt-out); 0 = Sequentia behavior (CT opt-in; the default address format matches Bitcoin's). Custom chains only. (default: 1)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-con_maxblockweight=<n>", "SEQUENTIA: per-chain maximum block weight in BIP141 weight units; 0 uses the global maximum. The Sequentia chains use 400000 (a tenth of Bitcoin's, for 60-second blocks, so a saturated chain grows at Bitcoin's rate; whitepaper §3.10). Custom chains only. (default: 0)", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-parentchain=<chain>", "SEQUENTIA: select the Bitcoin parent-chain anchor network profile (<chain>: main, testnet4, testnet5, signet, regtest). Opt-in on custom test chains; public networks pin their parent chain. testnet5 selects BIP 95 parameters (magic 0x46495645, P2P port 18353, RPC port 18352, powLimit 0x1a0fffff, no 20-minute min-difficulty exception, BIP 54 active from height 1, placeholder-guarded parent genesis hash).", ArgsManager::ALLOW_ANY | ArgsManager::DISALLOW_NEGATION, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-con_has_parent_chain", "Whether or not there is a parent chain.", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-parentgenesisblockhash", "The genesis blockhash of the parent chain.", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-con_parentpowlimit", "The proof-of-work limit value for the parent chain.", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-con_parent_chain_signblockscript", "Whether parent chain uses pow or signed blocks. If the parent chain uses signed blocks, the challenge (scriptPubKey) script. If not, an empty string. (default: empty script [ie parent uses pow])", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);

    argsman.AddArg("-fedpegscript", "The script for the federated peg enforce from genesis block. This script may stop being enforced once dynamic federations activates.", ArgsManager::ALLOW_ANY, OptionsCategory::CHAINPARAMS);
    argsman.AddArg("-enforce_pak", "Causes standardness checks to enforce Pegout Authorization Key(PAK) validation before dynamic federations, and consensus enforcement after.", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-pak", "Sets the 'first extension space' field to the pak entries ala pre-dynamic federations. Only used for testing in custom chains.", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-multi_data_permitted", "Allow relay of multiple OP_RETURN outputs. (default: -enforce_pak)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-con_csv_deploy_start", "Starting height for CSV deployment. (default: -1, which means ACTIVE from genesis)", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-con_dyna_deploy_signal", "Whether to signal for the Dynamic Federations deployment (default: 1).", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-dynamic_epoch_length", "Per-chain parameter that sets how many blocks dynamic federation voting and enforcement are in effect for.", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-total_valid_epochs", "Per-chain parameter that sets how long a particular fedpegscript is in effect for.", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-evbparams=deployment:start:end:period:threshold", "Use given start/end times for specified version bits deployment (regtest or custom only)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-con_start_p2wsh_script", "Create p2wsh addresses when starting in dynafed mode (regtest or custom only)", ArgsManager::ALLOW_ANY | ArgsManager::DEBUG_ONLY, OptionsCategory::ELEMENTS);
    argsman.AddArg("-acceptunlimitedissuances", "Allow unblinded issuance amounts to exceed 21 million units", ArgsManager::ALLOW_ANY, OptionsCategory::ELEMENTS);
    // END ELEMENTS
    //
}

const ParentChainDescriptor& GetParentChainDescriptor(ParentChainNetwork net)
{
    static const ParentChainDescriptor kMain{
        ParentChainNetwork::MAIN,
        "main",
        "",
        0xf9beb4d9U,
        {{0xf9, 0xbe, 0xb4, 0xd9}},
        8333,
        8332,
        0x1d00ffffU,
        "00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        /*allow_min_difficulty_blocks=*/false,
        /*no_retargeting=*/false,
        /*bip54_height=*/0,
        "000000000019d6689c085ae165831e934ff763ae46a2a6c172b3f1b60a8ce26f",
        /*genesis_finalized=*/true,
        "bc",
        0,
        5,
    };
    static const ParentChainDescriptor kTestnet4{
        ParentChainNetwork::TESTNET4,
        "testnet4",
        "testnet4",
        0x1c163f28U,
        {{0x1c, 0x16, 0x3f, 0x28}},
        48333,
        48332,
        0x1d00ffffU,
        "00000000ffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        /*allow_min_difficulty_blocks=*/true,
        /*no_retargeting=*/false,
        /*bip54_height=*/0,
        "00000000da84f2bafbbc53dee25a72ae507ff4914b867c565be350b0da8bf043",
        /*genesis_finalized=*/true,
        "tb",
        111,
        196,
    };
    // BIP 95 Bitcoin Testnet 5: magic 0x46495645 ("FIVE"), P2P port 18353,
    // RPC port 18352, compact powLimit 0x1a0fffff (minimum difficulty ~1,000,000),
    // no 20-minute difficulty-1 exception, and BIP 54 active from height 1.
    // BIP 95 v1.0.0 publishes genesis hash
    // 00000000000008c1637e7d3252dc1c333d4546fd6fff6a474b200d674a91d497; it
    // remains unpinned here (placeholder-guarded) until finalized for the
    // Sequentia Testnet re-genesis cutover.
    static const ParentChainDescriptor kTestnet5{
        ParentChainNetwork::TESTNET5,
        "testnet5",
        "testnet5",
        0x46495645U,
        {{0x46, 0x49, 0x56, 0x45}},
        18353,
        18352,
        0x1a0fffffU,
        "0000000000000fffff0000000000000000000000000000000000000000000000",
        /*allow_min_difficulty_blocks=*/false,
        /*no_retargeting=*/false,
        /*bip54_height=*/1,
        "",
        /*genesis_finalized=*/false,
        "tb",
        111,
        196,
    };
    static const ParentChainDescriptor kSignet{
        ParentChainNetwork::SIGNET,
        "signet",
        "signet",
        0x0a03cf40U,
        {{0x0a, 0x03, 0xcf, 0x40}},
        38333,
        38332,
        0x1e0377aeU,
        "00000377ae000000000000000000000000000000000000000000000000000000",
        /*allow_min_difficulty_blocks=*/false,
        /*no_retargeting=*/false,
        /*bip54_height=*/0,
        "00000008819873e925422c1ff0f99f7cc9bbb232af63a077a480a3633bee1ef6",
        /*genesis_finalized=*/true,
        "tb",
        111,
        196,
    };
    static const ParentChainDescriptor kRegtest{
        ParentChainNetwork::REGTEST,
        "regtest",
        "regtest",
        0xfabfb5daU,
        {{0xfa, 0xbf, 0xb5, 0xda}},
        18444,
        18443,
        0x207fffffU,
        "7fffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff",
        /*allow_min_difficulty_blocks=*/true,
        /*no_retargeting=*/true,
        /*bip54_height=*/0,
        "0f9188f13cb7b2c71f2a335e3a4fc328bf5beb436012afca590b1a11466e2206",
        /*genesis_finalized=*/true,
        "bcrt",
        111,
        196,
    };
    switch (net) {
    case ParentChainNetwork::MAIN: return kMain;
    case ParentChainNetwork::TESTNET4: return kTestnet4;
    case ParentChainNetwork::TESTNET5: return kTestnet5;
    case ParentChainNetwork::SIGNET: return kSignet;
    case ParentChainNetwork::REGTEST: return kRegtest;
    }
    return kRegtest;
}

std::optional<ParentChainNetwork> ParseParentChainNetwork(const std::string& name)
{
    if (name == "main") return ParentChainNetwork::MAIN;
    if (name == "testnet4") return ParentChainNetwork::TESTNET4;
    if (name == "testnet5") return ParentChainNetwork::TESTNET5;
    if (name == "signet") return ParentChainNetwork::SIGNET;
    if (name == "regtest") return ParentChainNetwork::REGTEST;
    return std::nullopt;
}

std::optional<ParentChainDescriptor> GetConfiguredParentChain(const ArgsManager& args)
{
    const util::SettingsValue setting = args.GetSetting("-parentchain");
    if (setting.isNull()) return std::nullopt;
    if (setting.isFalse()) {
        throw std::runtime_error("-parentchain cannot be negated; expected one of main, testnet4, testnet5, signet, regtest");
    }
    if (!setting.isStr()) {
        throw std::runtime_error(strprintf("Invalid -parentchain '%s': expected one of main, testnet4, testnet5, signet, regtest", setting.write()));
    }
    const std::string& val = setting.get_str();
    const auto parsed = ParseParentChainNetwork(val);
    if (!parsed) {
        throw std::runtime_error(strprintf("Invalid -parentchain '%s': expected one of main, testnet4, testnet5, signet, regtest", val));
    }
    return GetParentChainDescriptor(*parsed);
}

void ValidateParentChainForNetwork(const std::string& chain, const ParentChainDescriptor& parent)
{
    if (chain == CBaseChainParams::MAIN || chain == CBaseChainParams::SIGNET ||
        chain == CBaseChainParams::REGTEST || chain == CBaseChainParams::LIQUIDTESTNET) {
        throw std::runtime_error(strprintf("-parentchain is only available on parent-anchored or custom chains, not %s", chain));
    }
    if (chain == CBaseChainParams::SEQUENTIA && parent.network != ParentChainNetwork::MAIN) {
        throw std::runtime_error(strprintf(
            "-parentchain=%s conflicts with the Sequentia network, which anchors to Bitcoin main; "
            "remove -parentchain or use a custom chain to experiment",
            parent.name));
    }
    if (chain == CBaseChainParams::TESTNET && parent.network != TESTNET_PARENT_CHAIN) {
        const ParentChainDescriptor& expected = GetParentChainDescriptor(TESTNET_PARENT_CHAIN);
        throw std::runtime_error(strprintf(
            "-parentchain=%s conflicts with the running Sequentia testnet (chain=test), whose genesis and "
            "history are anchored to Bitcoin %s; use a custom chain (for example -chain=seqtestnet5 "
            "-parentchain=testnet5) until the testnet re-genesis cutover.",
            parent.name, expected.name));
    }
    if (chain == CBaseChainParams::LIQUID1 && parent.network != ParentChainNetwork::MAIN) {
        throw std::runtime_error(strprintf("-parentchain=%s conflicts with liquidv1, which anchors to Bitcoin main", parent.name));
    }
}

static std::unique_ptr<CBaseChainParams> globalChainBaseParams;

const CBaseChainParams& BaseParams()
{
    assert(globalChainBaseParams);
    return *globalChainBaseParams;
}

/**
 * Port numbers for incoming Tor connections (8334, 18334, 38334, 18445) have
 * been chosen arbitrarily to keep ranges of used ports tight.
 */
std::unique_ptr<CBaseChainParams> CreateBaseChainParams(const std::string& chain)
{
    if (chain == CBaseChainParams::MAIN) {
        return std::make_unique<CBaseChainParams>("", 8332, 18332, 8334);
    } else if (chain == CBaseChainParams::SEQUENTIA) {
        return std::make_unique<CBaseChainParams>("sequentia", 7332, 18332, 7334);
    } else if (chain == CBaseChainParams::TESTNET) {
        return std::make_unique<CBaseChainParams>("testnet3", 18776, 18332, 18778);
    } else if (chain == CBaseChainParams::SIGNET) {
        return std::make_unique<CBaseChainParams>("signet", 38332, 18332, 38334);
    } else if (chain == CBaseChainParams::REGTEST) {
        return std::make_unique<CBaseChainParams>("regtest", 18443, 18332, 18445);
    } else if (chain == CBaseChainParams::LIQUID1) {
        return std::make_unique<CBaseChainParams>("liquidv1", 7041, 8332, 37041);
    } else if (chain == CBaseChainParams::LIQUID1TEST) {
        return std::make_unique<CBaseChainParams>("liquidv1test", 7040, 18332, 37040);  // Use same ports as customparams
    } else if (chain == CBaseChainParams::LIQUIDTESTNET) {
        return std::make_unique<CBaseChainParams>(chain, 7039, 18331, 37039);
    }

    // ELEMENTS:
    return std::make_unique<CBaseChainParams>(chain, 7040, 18332, 37040);
}

std::unique_ptr<CBaseChainParams> CreateBaseChainParams(const ArgsManager& args, const std::string& chain)
{
    auto base = CreateBaseChainParams(chain);
    if (const auto parent = GetConfiguredParentChain(args)) {
        ValidateParentChainForNetwork(chain, *parent);
        return std::make_unique<CBaseChainParams>(base->DataDir(), base->RPCPort(), parent->rpc_port, base->OnionServiceTargetPort());
    }
    return base;
}

void SelectBaseParams(const std::string& chain)
{
    const std::string prev_network = gArgs.GetConfigNetwork();
    gArgs.SelectConfigNetwork(chain);
    try {
        globalChainBaseParams = CreateBaseChainParams(gArgs, chain);
    } catch (...) {
        gArgs.SelectConfigNetwork(prev_network);
        throw;
    }
}
