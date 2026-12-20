// Copyright (c) 2009-2010 Satoshi Nakamoto
// Copyright (c) 2009-2018 The Bitcoin Core developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_BLOCK_PROOF_H
#define BITCOIN_BLOCK_PROOF_H

#include <consensus/params.h>

#include <stdint.h>
#include <vector>

class CBlockHeader;
class CBlockIndex;
class CProof;
class CScript;

// Elements signed chain functionality

/** Check on header proof, depending on chain type, PoW or signed **/
bool CheckProof(const CBlockHeader& block, const Consensus::Params&);
bool CheckProofSignedParent(const CBlockHeader& block, const Consensus::Params&);
bool CheckChallenge(const CBlockHeader& block, const CBlockIndex& indexLast, const Consensus::Params&);

/** SEQUENTIA: whether `sig` is a leader signature the round-bound certificate
 *  forms accept: strict DER with a low S (one encoding per certificate). */
bool PosRoundLeaderSigCanonical(const std::vector<unsigned char>& sig);
/** SEQUENTIA: whether `block`, at a round-certificate height its header states,
 *  carries a round-bound certificate whose leader signature is not canonical.
 *  CheckProof refuses such a header; CheckBlockHeader asks first, to name the
 *  reason (bad-posround-leader-sig-noncanonical). Pure: no registry needed. */
bool PosRoundLeaderSigRefused(const CBlockHeader& block, const Consensus::Params& params);

#endif // BITCOIN_BLOCK_PROOF_H
