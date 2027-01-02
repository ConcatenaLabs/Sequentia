// Copyright (c) 2014-2020 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CHAINPARAMSBASE_H
#define BITCOIN_CHAINPARAMSBASE_H

#include <array>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>

class ArgsManager;

/**
 * SEQUENTIA: known Bitcoin parent-chain anchor networks.
 */
enum class ParentChainNetwork {
    MAIN,
    TESTNET4,
    TESTNET5,
    SIGNET,
    REGTEST,
};

/**
 * SEQUENTIA: parent-chain network constants shared across base and consensus
 * parameter construction, RPC port selection, and cookie resolution.
 */
struct ParentChainDescriptor {
    ParentChainNetwork network{ParentChainNetwork::REGTEST};
    std::string name;
    std::string datadir_subdir;
    uint32_t magic{0};
    std::array<uint8_t, 4> message_start{{0, 0, 0, 0}};
    uint16_t p2p_port{0};
    uint16_t rpc_port{0};
    uint32_t pow_limit_bits{0};
    std::string pow_limit_hex;
    bool allow_min_difficulty_blocks{false};
    bool no_retargeting{false};
    int bip54_height{0};
    std::string genesis_hash_hex;
    bool genesis_finalized{false};
    std::string bech32_hrp;
    uint8_t pubkey_prefix{0};
    uint8_t script_prefix{0};
};

/** SEQUENTIA: pinned Bitcoin parent-chain anchor network for -chain=test. */
inline constexpr ParentChainNetwork TESTNET_PARENT_CHAIN = ParentChainNetwork::TESTNET4;

const ParentChainDescriptor& GetParentChainDescriptor(ParentChainNetwork net);
std::optional<ParentChainNetwork> ParseParentChainNetwork(const std::string& name);
std::optional<ParentChainDescriptor> GetConfiguredParentChain(const ArgsManager& args);
void ValidateParentChainForNetwork(const std::string& chain, const ParentChainDescriptor& parent);

/**
 * CBaseChainParams defines the base parameters (shared between bitcoin-cli and bitcoind)
 * of a given instance of the Bitcoin system.
 */
class CBaseChainParams
{
public:
    ///@{
    /** Chain name strings */
    static const std::string MAIN;
    static const std::string SEQUENTIA;   // SEQUENTIA: the real Sequentia PoS network
    static const std::string TESTNET;
    static const std::string SIGNET;
    static const std::string REGTEST;
    static const std::string LIQUID1;
    static const std::string LIQUID1TEST;
    static const std::string LIQUIDTESTNET;
    ///@}

    static const std::string DEFAULT;

    const std::string& DataDir() const { return strDataDir; }
    uint16_t RPCPort() const { return m_rpc_port; }
    uint16_t OnionServiceTargetPort() const { return m_onion_service_target_port; }
    int MainchainRPCPort() const { return m_mainchain_rpc_port; }

    CBaseChainParams() = delete;
    CBaseChainParams(const std::string& data_dir, uint16_t rpc_port, uint16_t mainchain_rpc_port, uint16_t onion_service_target_port)
        : m_rpc_port(rpc_port), m_mainchain_rpc_port(mainchain_rpc_port), m_onion_service_target_port(onion_service_target_port), strDataDir(data_dir) {}

private:
    const uint16_t m_rpc_port;
    const uint16_t m_mainchain_rpc_port;
    const uint16_t m_onion_service_target_port;
    std::string strDataDir;
};

/**
 * Creates and returns a std::unique_ptr<CBaseChainParams> of the chosen chain.
 * @returns a CBaseChainParams* of the chosen chain.
 * @throws a std::runtime_error if the chain is not supported.
 */
std::unique_ptr<CBaseChainParams> CreateBaseChainParams(const std::string& chain);
std::unique_ptr<CBaseChainParams> CreateBaseChainParams(const ArgsManager& args, const std::string& chain);

/**
 *Set the arguments for chainparams
 */
void SetupChainParamsBaseOptions(ArgsManager& argsman);

/**
 * Return the currently selected parameters. This won't change after app
 * startup, except for unit tests.
 */
const CBaseChainParams& BaseParams();

/** Sets the params returned by Params() to those for the given network. */
void SelectBaseParams(const std::string& chain);

#endif // BITCOIN_CHAINPARAMSBASE_H
