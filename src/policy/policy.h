// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2021 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_POLICY_POLICY_H
#define BITCOIN_POLICY_POLICY_H

#include <consensus/consensus.h>
#include <policy/discount.h>
#include <policy/feerate.h>
#include <script/interpreter.h>
#include <script/standard.h>

#include <string>

class CCoinsViewCache;
class CTxOut;

// ELEMENTS:
extern CAsset policyAsset;

/** Default for -blockmaxweight, which controls the range of block weights the mining code will create **/
static const unsigned int DEFAULT_BLOCK_MAX_WEIGHT = MAX_BLOCK_WEIGHT - 4000;
/** Default for -blockmintxfee, which sets the minimum feerate for a transaction in blocks created by mining code **/
static const unsigned int DEFAULT_BLOCK_MIN_TX_FEE = 100;
/** The maximum weight for transactions we're willing to relay/mine.
 *
 * SEQUENTIA: half the 400,000-weight block of the Sequentia chains
 * (consensus.nMaxBlockWeight, src/chainparams.cpp), not upstream's 400,000,
 * which is a tenth of Bitcoin's block. A default block template
 * (src/node/miner.cpp) fills up to nMaxBlockWeight - 4,000 = 396,000, starts
 * from COINBASE_RESERVED_WEIGHT (4,000) plus the block proof's reservation
 * (32,004 under the BLS committee certificate: 300 * MAX_POS_AGG_COMMITTEE_SIZE
 * + 2,000, and the signblockscript), and TestPackage refuses a package that
 * reaches the limit, counting 4 * vsize. The largest transaction such a block
 * can include therefore weighs 359,992; a standard one above that is relayed
 * and pooled until it expires, with a fee no producer can collect.
 *
 * Half a block leaves room for what a staking block may carry besides
 * (finality archives, bitcoin-payment claims, supervision submissions), and
 * still holds the largest legitimate transactions: about 40 confidential
 * outputs at ~4,700 weight each (a 4,174-byte rangeproof and a surjection
 * proof), or a Simplicity spend with a MAX_STANDARD_SIMPLICITY_ANNEX_SIZE annex
 * (100,000 witness bytes, so 100,000 weight) and its program. The
 * sigop-adjusted size of a standard transaction (MAX_STANDARD_TX_SIGOPS_COST *
 * DEFAULT_BYTES_PER_SIGOP = 320,000) fits as well. */
static const unsigned int MAX_STANDARD_TX_WEIGHT = 200000;
/** The minimum non-witness size for transactions we're willing to relay/mine (1 segwit input + 1 P2WPKH output = 82 bytes) */
static const unsigned int MIN_STANDARD_TX_NONWITNESS_SIZE = 82;
/** Maximum number of signature check operations in an IsStandard() P2SH script */
static const unsigned int MAX_P2SH_SIGOPS = 15;
/** The maximum number of sigops we're willing to relay/mine in a single tx */
static const unsigned int MAX_STANDARD_TX_SIGOPS_COST = MAX_BLOCK_SIGOPS_COST/5;
/** Default for -maxmempool, maximum megabytes of mempool memory usage */
static const unsigned int DEFAULT_MAX_MEMPOOL_SIZE = 300;
/** Default for -incrementalrelayfee, which sets the minimum feerate increase for mempool limiting or BIP 125 replacement **/
static const unsigned int DEFAULT_INCREMENTAL_RELAY_FEE = 100;
/** Default for -bytespersigop */
static const unsigned int DEFAULT_BYTES_PER_SIGOP = 20;
/** Default for -permitbaremultisig */
static const bool DEFAULT_PERMIT_BAREMULTISIG = true;
/** The maximum number of witness stack items in a standard P2WSH script */
static const unsigned int MAX_STANDARD_P2WSH_STACK_ITEMS = 100;
/** The maximum size in bytes of each witness stack item in a standard P2WSH script */
static const unsigned int MAX_STANDARD_P2WSH_STACK_ITEM_SIZE = 80;
/** The maximum size in bytes of each witness stack item in a standard BIP 342 script (Taproot, leaf version 0xc0) */
static const unsigned int MAX_STANDARD_TAPSCRIPT_STACK_ITEM_SIZE = 80;
/** SEQUENTIA: largest annex that is standard on a Simplicity (0xbe) leaf spend.
 * An annex is how a Simplicity program buys execution budget without buying
 * bytes it must read; 100,000 bytes buys 400,000 weight units of budget under
 * SIMPLICITY_BUDGET_PER_WITNESS_BYTE, which is a whole Sequentia block, so
 * nothing legitimate needs more. Below this ceiling an annex is standard only
 * when it is zeros and exactly as large as the program's cost needs
 * (SCRIPT_VERIFY_SIMPLICITY_ANNEX_EXACT). Annexes remain nonstandard everywhere
 * else. */
static const unsigned int MAX_STANDARD_SIMPLICITY_ANNEX_SIZE = 100000;
/** The maximum size in bytes of a standard witnessScript */
static const unsigned int MAX_STANDARD_P2WSH_SCRIPT_SIZE = 3600;
/** The maximum size of a standard ScriptSig */
static const unsigned int MAX_STANDARD_SCRIPTSIG_SIZE = 1650;
/** Min feerate for defining dust. Historically this has been based on the
 * minRelayTxFee, however changing the dust limit changes which transactions are
 * standard and should be done with care and ideally rarely. It makes sense to
 * only increase the dust limit after prior releases were already not creating
 * outputs below the new threshold */
static const unsigned int DUST_RELAY_TX_FEE = 100;
/**
 * Standard script verification flags that standard transactions will comply
 * with. However scripts violating these flags may still be present in valid
 * blocks and we must accept those blocks.
 */
static constexpr unsigned int STANDARD_SCRIPT_VERIFY_FLAGS = MANDATORY_SCRIPT_VERIFY_FLAGS |
                                                             SCRIPT_VERIFY_DERSIG |
                                                             SCRIPT_VERIFY_STRICTENC |
                                                             SCRIPT_VERIFY_MINIMALDATA |
                                                             SCRIPT_VERIFY_NULLDUMMY |
                                                             SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_NOPS |
                                                             SCRIPT_VERIFY_CLEANSTACK |
                                                             SCRIPT_VERIFY_MINIMALIF |
                                                             SCRIPT_VERIFY_NULLFAIL |
                                                             SCRIPT_VERIFY_CHECKLOCKTIMEVERIFY |
                                                             SCRIPT_VERIFY_CHECKSEQUENCEVERIFY |
                                                             SCRIPT_VERIFY_LOW_S |
                                                             SCRIPT_VERIFY_WITNESS |
                                                             SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_WITNESS_PROGRAM |
                                                             SCRIPT_VERIFY_WITNESS_PUBKEYTYPE |
                                                             SCRIPT_VERIFY_CONST_SCRIPTCODE |
                                                             SCRIPT_VERIFY_TAPROOT |
                                                             SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_TAPROOT_VERSION |
                                                             SCRIPT_VERIFY_DISCOURAGE_OP_SUCCESS |
                                                             SCRIPT_VERIFY_DISCOURAGE_UPGRADABLE_PUBKEYTYPE |
                                                             SCRIPT_VERIFY_SIMPLICITY |
                                                             SCRIPT_VERIFY_SIMPLICITY_ANNEX_EXACT |
                                                             SCRIPT_VERIFY_BTCPAYMENT_RECORDS_READ;


/** For convenience, standard but not mandatory verify flags. */
static constexpr unsigned int STANDARD_NOT_MANDATORY_VERIFY_FLAGS = STANDARD_SCRIPT_VERIFY_FLAGS & ~MANDATORY_SCRIPT_VERIFY_FLAGS;

/** Used as the flags parameter to sequence and nLocktime checks in non-consensus code. */
static constexpr unsigned int STANDARD_LOCKTIME_VERIFY_FLAGS = LOCKTIME_VERIFY_SEQUENCE |
                                                               LOCKTIME_MEDIAN_TIME_PAST;

// ELEMENTS: keep a copy of the upstream default dust relay fee rate
static const unsigned int DUST_RELAY_TX_FEE_BITCOIN = 3000;

// ELEMENTS: allow unblinded issuances/reissuances greater than MAX_MONEY
static const bool DEFAULT_ACCEPT_UNLIMITED_ISSUANCES = true;

CAmount GetDustThreshold(const CTxOut& txout, const CFeeRate& dustRelayFee);

bool IsDust(const CTxOut& txout, const CFeeRate& dustRelayFee);

bool IsStandard(const CScript& scriptPubKey, TxoutType& whichType);

/** SEQUENTIA: a script that is a bare OP_RETURN with nothing after it. */
inline bool IsBareBurnScript(const CScript& scriptPubKey)
{
    return scriptPubKey.size() == 1 && scriptPubKey[0] == OP_RETURN;
}

/** SEQUENTIA: a value burn that carries no data -- a bare OP_RETURN script
 *  with a null nonce. IsStandardTx does not count it against the
 *  one-data-output limit. The nonce matters because it is a field of the
 *  output too: up to 33 bytes the transaction's author chooses, and on a
 *  blinded output an ephemeral key that can be ground to carry data. A bare
 *  OP_RETURN with a nonce is therefore counted as a data output, which
 *  includes every confidential burn and the wallet's blinding dummy. */
inline bool IsDataFreeBurn(const CTxOut& txout)
{
    return IsBareBurnScript(txout.scriptPubKey) && txout.nNonce.IsNull();
}


// Changing the default transaction version requires a two step process: first
// adapting relay policy by bumping TX_MAX_STANDARD_VERSION, and then later
// allowing the new transaction version in the wallet/RPC.
static constexpr decltype(CTransaction::nVersion) TX_MAX_STANDARD_VERSION{2};

/**
* Check for standard transaction types
* @return True if all outputs (scriptPubKeys) use only standard transaction forms
*/
bool IsStandardTx(const CTransaction& tx, bool permit_bare_multisig, const CFeeRate& dust_relay_fee, std::string& reason);
/**
* Check for standard transaction types
* @param[in] mapInputs       Map of previous transactions that have outputs we're spending
* @return True if all inputs (scriptSigs) use only standard transaction forms
*/
bool AreInputsStandard(const CTransaction& tx, const CCoinsViewCache& mapInputs);
/**
* Check if the transaction is over standard P2WSH resources limit:
* 3600bytes witnessScript size, 80bytes per witness stack element, 100 witness stack elements
* These limits are adequate for multisignatures up to n-of-100 using OP_CHECKSIG, OP_ADD, and OP_EQUAL.
*
* Also enforce a maximum stack item size limit and no annexes for tapscript spends.
*/
bool IsWitnessStandard(const CTransaction& tx, const CCoinsViewCache& mapInputs);
/**
 * Check whether this transaction spends any witness program but P2A, including not-yet-defined ones.
 * May return `false` early for consensus-invalid transactions.
 */
bool SpendsNonAnchorWitnessProg(const CTransaction& tx, const CCoinsViewCache& prevouts);

/* ELEMENTS
* Check if unblinded issuance/reissuance is in MoneyRange
*/
bool IsIssuanceInMoneyRange(const CTransaction& tx);

/** Compute the virtual transaction size (weight reinterpreted as bytes). */
int64_t GetVirtualTransactionSize(int64_t nWeight, int64_t nSigOpCost, unsigned int bytes_per_sigop);
int64_t GetVirtualTransactionSize(const CTransaction& tx, int64_t nSigOpCost, unsigned int bytes_per_sigop);
int64_t GetVirtualTransactionInputSize(const CTransaction& tx, const size_t nIn, int64_t nSigOpCost, unsigned int bytes_per_sigop);

static inline int64_t GetVirtualTransactionSize(const CTransaction& tx)
{
    return GetVirtualTransactionSize(tx, 0, 0);
}

static inline int64_t GetVirtualTransactionInputSize(const CTransaction& tx)
{
    return GetVirtualTransactionInputSize(tx, 0, 0, 0);
}

#endif // BITCOIN_POLICY_POLICY_H
