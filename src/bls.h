// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// SEQUENTIA: BLS12-381 signatures (the "min-pk" scheme: 48-byte public keys in
// G1, 96-byte signatures in G2) with proof-of-possession, for the autonomous
// Proof-of-Stake committee (doc/sequentia/proposals/autonomous-committee.md §7).
//
// Unlike the interactive, n-of-n MuSig2 used by the coordinator path, BLS
// aggregation is NON-INTERACTIVE: each committee member signs the block's
// signhash independently and broadcasts a single share; ANY node then
// aggregates whatever subset of shares it has into one constant-size signature,
// verifiable against exactly the pubkeys of the members who signed. That is
// what lets a gossip committee assemble a certificate from "whichever members
// respond" with no second round and no pre-committed signer set.
//
// All keys/signatures cross this interface as their canonical compressed byte
// encodings; blst is an internal detail of bls.cpp. The IETF "POP" ciphersuite
// (BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_) is used; rogue-key attacks are
// defended by requiring a proof-of-possession for every registered pubkey.

#ifndef BITCOIN_BLS_H
#define BITCOIN_BLS_H

#include <span.h>

#include <cstdint>
#include <memory>
#include <optional>
#include <vector>

struct BlsDecodedPubKey;
class CPubKey;

/** Canonical compressed encodings. */
static const size_t BLS_SK_SIZE = 32;   //!< secret key material (IKM)
static const size_t BLS_PK_SIZE = 48;   //!< compressed G1 public key
static const size_t BLS_SIG_SIZE = 96;  //!< compressed G2 signature

/** Derive the 48-byte compressed public key for the secret key material
 *  `sk` (32 bytes, used as IKM via the EIP-2333 keygen). nullopt on failure. */
std::optional<std::vector<unsigned char>> BlsDerivePubKey(Span<const unsigned char> sk);

/** Sign the 32-byte message `msg32` with secret key material `sk`, returning the
 *  96-byte signature. nullopt on failure. */
std::optional<std::vector<unsigned char>> BlsSign(Span<const unsigned char> sk,
                                                  Span<const unsigned char> msg32);

/** Verify a 96-byte signature `sig` over `msg32` under the 48-byte public key
 *  `pk`. False on a bad encoding or an invalid signature. */
bool BlsVerify(Span<const unsigned char> pk, Span<const unsigned char> msg32,
               Span<const unsigned char> sig);

/** Aggregate public keys into one 48-byte aggregate key. The aggregate of the
 *  members' keys is what a block's BLS challenge commits to; a 96-byte aggregate
 *  signature then verifies against it (BlsVerify) exactly when every member
 *  signed. Order-independent. nullopt if the set is empty or any encoding is
 *  invalid. */
std::optional<std::vector<unsigned char>> BlsAggregatePublicKeys(
    const std::vector<std::vector<unsigned char>>& pks);

/** Aggregate signatures (each over the *same* message) into one 96-byte
 *  signature. The inputs are individual 96-byte signatures in any order; the
 *  result verifies with BlsFastAggregateVerify against the signers' pubkeys.
 *  nullopt if the set is empty or any encoding is invalid. */
std::optional<std::vector<unsigned char>> BlsAggregate(
    const std::vector<std::vector<unsigned char>>& sigs);

/** Verify a 96-byte aggregate signature `aggsig` over the single message
 *  `msg32` signed by all of `pks` (each 48 bytes). This is the fast-aggregate
 *  check: it holds iff every listed key signed exactly `msg32`. False on an
 *  empty set, a bad encoding, or an invalid aggregate. */
bool BlsFastAggregateVerify(const std::vector<std::vector<unsigned char>>& pks,
                            Span<const unsigned char> msg32,
                            Span<const unsigned char> aggsig);

/** Produce a 96-byte proof-of-possession for `sk`: a signature over the key's
 *  own public key under the POP ciphersuite, binding the key holder to the
 *  pubkey and closing the BLS rogue-key attack. nullopt on failure. */
std::optional<std::vector<unsigned char>> BlsProvePossession(Span<const unsigned char> sk);

/** Verify a 96-byte proof-of-possession `pop` for the 48-byte public key `pk`. */
bool BlsVerifyPossession(Span<const unsigned char> pk, Span<const unsigned char> pop);

/** Produce a 96-byte staker-bound proof-of-possession for `sk` bound to
 *  `staker_pk`: signs `(pk || staker_pk)` under the staker-bound PoP domain tag
 *  so another staker cannot copy `(pk, pop)` into an output under its own
 *  staking key. nullopt on failure. */
std::optional<std::vector<unsigned char>> BlsProvePossessionForStaker(Span<const unsigned char> sk,
                                                                      const CPubKey& staker_pk);

/** Verify a 96-byte staker-bound proof-of-possession `pop` for `(pk, staker_pk)`. */
bool BlsVerifyPossessionForStaker(Span<const unsigned char> pk,
                                  const CPubKey& staker_pk,
                                  Span<const unsigned char> pop);

/** Pre-decode a 48-byte compressed G1 public key for repeated fast aggregate
 *  verifications within an immutable election snapshot; nullptr if malformed. */
std::shared_ptr<const BlsDecodedPubKey> BlsDecodePubKey(Span<const unsigned char> pk);

/** Verify a 96-byte aggregate signature `aggsig` over `msg32` against already
 *  decoded G1 public keys `pks`. */
bool BlsFastAggregateVerifyDecoded(const std::vector<const BlsDecodedPubKey*>& pks,
                                   Span<const unsigned char> msg32,
                                   Span<const unsigned char> aggsig);

/** SEQUENTIA: the signature domains of the round-bound committee (a
 *  certificate is a quorum of precommits of one round). Each kind of committee
 *  vote is signed under its own domain separation tag, so a signature of one
 *  kind never verifies as another kind or as a legacy share (which keeps the
 *  IETF POP tag that BlsSign uses). The digests a vote signs are tagged as well
 *  (pos.h PosPrevoteDigest and its siblings); the tags here are defence in
 *  depth on top of them. */
enum class BlsDomain : uint8_t {
    PREVOTE,    //!< SEQ_PREVOTE_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_
    PRECOMMIT,  //!< SEQ_PRECOMMIT_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_
    VALVE,      //!< SEQ_VALVE_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_
    FINAL,
    REVOTE_PREVOTE,
    REVOTE_PRECOMMIT,
};

/** The domain separation tag of `domain`. */
const char* BlsDomainTag(BlsDomain domain);

/** BlsSign under `domain`'s tag instead of the legacy share's. */
std::optional<std::vector<unsigned char>> BlsSignIn(BlsDomain domain, Span<const unsigned char> sk,
                                                    Span<const unsigned char> msg32);

/** BlsVerify under `domain`'s tag. */
bool BlsVerifyIn(BlsDomain domain, Span<const unsigned char> pk, Span<const unsigned char> msg32,
                 Span<const unsigned char> sig);

/** BlsFastAggregateVerify under `domain`'s tag: holds iff every listed key
 *  signed exactly `msg32` in that domain. */
bool BlsFastAggregateVerifyIn(BlsDomain domain, const std::vector<std::vector<unsigned char>>& pks,
                              Span<const unsigned char> msg32, Span<const unsigned char> aggsig);

#endif // BITCOIN_BLS_H
