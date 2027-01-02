// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_CHAINPARAMS_H
#define BITCOIN_CHAINPARAMS_H

#include <chainparamsbase.h>
#include <consensus/params.h>
#include <netaddress.h>
#include <primitives/block.h>
#include <protocol.h>
#include <util/hash_type.h>

#include <memory>
#include <string>
#include <vector>

typedef std::map<int, uint256> MapCheckpoints;

struct CCheckpointData {
    MapCheckpoints mapCheckpoints;

    int GetHeight() const {
        const auto& final_checkpoint = mapCheckpoints.rbegin();
        return final_checkpoint == mapCheckpoints.rend() ? 0 : final_checkpoint->first /* height */;
    }
};

struct AssumeutxoHash : public BaseHash<uint256> {
    explicit AssumeutxoHash(const uint256& hash) : BaseHash(hash) {}
};

/**
 * Holds configuration for use during UTXO snapshot load and validation. The contents
 * here are security critical, since they dictate which UTXO snapshots are recognized
 * as valid.
 */
struct AssumeutxoData {
    //! The expected hash of the deserialized UTXO set.
    const AssumeutxoHash hash_serialized;

    //! Used to populate the nChainTx value, which is used during BlockManager::LoadBlockIndex().
    //!
    //! We need to hardcode the value here because this is computed cumulatively using block data,
    //! which we do not necessarily have at the time of snapshot load.
    const unsigned int nChainTx;
};

using MapAssumeutxo = std::map<int, const AssumeutxoData>;

/**
 * Holds various statistics on transactions within a chain. Used to estimate
 * verification progress during chain sync.
 *
 * See also: CChainParams::TxData, GuessVerificationProgress.
 */
struct ChainTxData {
    int64_t nTime;    //!< UNIX timestamp of last known number of transactions
    int64_t nTxCount; //!< total number of transactions between genesis and that timestamp
    double dTxRate;   //!< estimated number of transactions per second after that timestamp
};

/**
 * CChainParams defines various tweakable parameters of a given instance of the
 * Bitcoin system.
 */
class CChainParams
{
public:
    // The parameters are held, and deleted, through this base class
    // (CreateChainParams), while subclasses such as CCustomParams add members
    // of their own.
    virtual ~CChainParams() = default;

    enum Base58Type {
        PUBKEY_ADDRESS,
        SCRIPT_ADDRESS,
        SECRET_KEY,
        EXT_PUBLIC_KEY,
        EXT_SECRET_KEY,
        // ELEMENTS
        BLINDED_ADDRESS,
        PARENT_PUBKEY_ADDRESS,
        PARENT_SCRIPT_ADDRESS,

        MAX_BASE58_TYPES
    };

    const Consensus::Params& GetConsensus() const { return consensus; }
    const CMessageHeader::MessageStartChars& MessageStart() const { return pchMessageStart; }
    uint16_t GetDefaultPort() const { return nDefaultPort; }
    uint16_t GetDefaultPort(Network net) const
    {
        return net == NET_I2P ? I2P_SAM31_PORT : GetDefaultPort();
    }
    uint16_t GetDefaultPort(const std::string& addr) const
    {
        CNetAddr a;
        return a.SetSpecial(addr) ? GetDefaultPort(a.GetNetwork()) : GetDefaultPort();
    }

    const CBlock& GenesisBlock() const { return genesis; }
    /** Default value for -checkmempool and -checkblockindex argument */
    bool DefaultConsistencyChecks() const { return fDefaultConsistencyChecks; }
    /** Policy: Filter transactions that do not match well-defined patterns */
    bool RequireStandard() const { return fRequireStandard; }
    /** If this chain is exclusively used for testing */
    bool IsTestChain() const { return m_is_test_chain; }
    /** If this chain allows time to be mocked */
    bool IsMockableChain() const { return m_is_mockable_chain; }
    uint64_t PruneAfterHeight() const { return nPruneAfterHeight; }
    /** Minimum free space (in GB) needed for data directory */
    uint64_t AssumedBlockchainSize() const { return m_assumed_blockchain_size; }
    /** Minimum free space (in GB) needed for data directory when pruned; Does not include prune target*/
    uint64_t AssumedChainStateSize() const { return m_assumed_chain_state_size; }
    /** Whether it is possible to mine blocks on demand (no retargeting) */
    bool MineBlocksOnDemand() const { return consensus.fPowNoRetargeting; }
    /** Return the network string */
    std::string NetworkIDString() const { return strNetworkID; }
    /** Return the list of hostnames to look up for DNS seeds */
    const std::vector<std::string>& DNSSeeds() const { return vSeeds; }
    const std::vector<unsigned char>& Base58Prefix(Base58Type type) const { return base58Prefixes[type]; }
    const std::string& Bech32HRP() const { return bech32_hrp; }
    const std::string& Blech32HRP() const { return blech32_hrp; }
    const std::vector<uint8_t>& FixedSeeds() const { return vFixedSeeds; }
    const CCheckpointData& Checkpoints() const { return checkpointData; }

    //! Get allowed assumeutxo configuration.
    //! @see ChainstateManager
    const MapAssumeutxo& Assumeutxo() const { return m_assumeutxo_data; }

    const ChainTxData& TxData() const { return chainTxData; }
    // ELEMENTS extra fields:
    const uint256& ParentGenesisBlockHash() const { return parentGenesisBlockHash; }
    //! SEQUENTIA: parent-chain descriptor for parent-anchored networks, or
    //! std::nullopt on standalone unparented networks (main, signet, regtest,
    //! liquidtestnet).
    const std::optional<ParentChainDescriptor>& ParentChain() const { return m_parent_chain; }
    const uint256& HashGenesisBlock() const { return consensus.hashGenesisBlock; }
    //! SEQUENTIA: whether wallets hand out blinded (confidential) addresses by
    //! default. Liquid/Elements chains do (confidential transactions are
    //! opt-out); Sequentia chains do not (CT is opt-in, and the default
    //! address format matches Bitcoin's). See doc/sequentia/01-architecture.md.
    bool DefaultBlindedAddresses() const { return m_default_blinded_addresses; }
    //! SEQUENTIA: whether an unconfigured node starts with a fee whitelist that
    //! already accepts the policy asset. False on the Sequentia mainnet and
    //! testnet: there a node accepts no fee asset until its whitelist is
    //! written, by hand or by a price server, so no asset is accepted merely by
    //! default. True on custom chains unless -con_seed_fee_whitelist=0. See
    //! doc/sequentia/02-open-fee-market.md.
    bool SeedFeeWhitelist() const { return m_seed_fee_whitelist; }
    bool anyonecanspend_aremine;
    const std::string& ParentBech32HRP() const { return parent_bech32_hrp; }
    const std::string& ParentBlech32HRP() const { return parent_blech32_hrp; }
    bool GetEnforcePak() const { return enforce_pak; }
    bool GetAcceptUnlimitedIssuances() const { return accept_unlimited_issuances; }
    bool GetMultiDataPermitted() const { return multi_data_permitted; }
    bool GetAcceptDiscountCT() const { return accept_discount_ct; }
    bool GetCreateDiscountCT() const { return create_discount_ct; }

protected:
    CChainParams() {}

    Consensus::Params consensus;
    CMessageHeader::MessageStartChars pchMessageStart;
    uint16_t nDefaultPort;
    uint64_t nPruneAfterHeight;
    uint64_t m_assumed_blockchain_size;
    uint64_t m_assumed_chain_state_size;
    std::vector<std::string> vSeeds;
    std::vector<unsigned char> base58Prefixes[MAX_BASE58_TYPES];
    std::string bech32_hrp;
    std::string blech32_hrp;
    std::string strNetworkID;
    CBlock genesis;
    // SEQUENTIA: default-initialized; CTestNetParams reads these when building
    // its genesis block without setting them first, so uninitialized memory
    // here makes the genesis hash nondeterministic.
    CAmount initialFreeCoins{0};
    CAmount initial_reissuance_tokens{0};
    //! SEQUENTIA: see DefaultBlindedAddresses(). True preserves the historical
    //! Liquid/Elements behavior; the Sequentia chain sets this to false.
    bool m_default_blinded_addresses{true};
    //! SEQUENTIA: see SeedFeeWhitelist().
    bool m_seed_fee_whitelist{true};
    std::vector<uint8_t> vFixedSeeds;
    bool fDefaultConsistencyChecks{false};
    bool fRequireStandard{true};
    bool m_is_test_chain{false};
    bool m_is_mockable_chain{false};
    CCheckpointData checkpointData;
    MapAssumeutxo m_assumeutxo_data;
    ChainTxData chainTxData;
    // ELEMENTS extra fields:
    std::optional<ParentChainDescriptor> m_parent_chain;
    uint256 parentGenesisBlockHash;
    void SetParentChainMetadata(const ParentChainDescriptor& desc)
    {
        m_parent_chain = desc;
        consensus.parent_chain_magic = desc.magic;
        consensus.parent_chain_p2p_port = desc.p2p_port;
        consensus.parent_chain_pow_limit_bits = desc.pow_limit_bits;
        consensus.parent_chain_allow_min_difficulty_blocks = desc.allow_min_difficulty_blocks;
        consensus.parent_chain_bip54_height = desc.bip54_height;
    }
    void ClearParentChainMetadata()
    {
        m_parent_chain.reset();
        consensus.parent_chain_magic = 0;
        consensus.parent_chain_p2p_port = 0;
        consensus.parent_chain_pow_limit_bits = 0;
        consensus.parent_chain_allow_min_difficulty_blocks = false;
        consensus.parent_chain_bip54_height = 0;
    }
    std::string parent_bech32_hrp;
    std::string parent_blech32_hrp;
    bool enforce_pak;
    bool accept_unlimited_issuances;
    bool multi_data_permitted;
    bool accept_discount_ct;
    bool create_discount_ct;
};

/**
 * Refuse test-only PoS fault-injection switches on the named Sequentia
 * networks (`sequentia` and `test`), whether supplied on the command line, in
 * the configuration file, or in `settings.json` (which `InitSettings` loads
 * after `SelectParams`). Returns false with `error` populated when a refused
 * switch is set.
 */
bool CheckPosFaultSwitches(const ArgsManager& args, const std::string& chain, std::string& error);

/**
 * Re-validate `-parentchain` once `InitSettings` has loaded `settings.json`
 * into `args` after `SelectParams`. Refuses malformed values, network
 * conflicts (such as `{"parentchain":"testnet5"}` on `-chain=test`), and
 * `settings.json`-only `-parentchain` overrides that were not active when
 * `SelectParams` built `chainparams`.
 */
bool CheckParentChainParameters(const ArgsManager& args, const CChainParams& chainparams, std::string& error);

/**
 * Creates and returns a std::unique_ptr<CChainParams> of the chosen chain.
 * @returns a CChainParams* of the chosen chain.
 * @throws a std::runtime_error if the chain is not supported.
 */
std::unique_ptr<const CChainParams> CreateChainParams(const ArgsManager& args, const std::string& chain);

/**
 * Return the currently selected parameters. This won't change after app
 * startup, except for unit tests.
 */
const CChainParams &Params();

/**
 * Sets the params returned by Params() to those for the given chain name.
 * @throws std::runtime_error when the chain is not supported.
 */
void SelectParams(const std::string& chain);

#endif // BITCOIN_CHAINPARAMS_H
