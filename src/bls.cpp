// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <bls.h>

#include <blst.hpp>
#include <pubkey.h>

#include <cassert>
#include <cstring>
#include <string>

using blst::BLST_ERROR;
using blst::BLST_SUCCESS;

namespace {
//! IETF BLS "proof-of-possession" ciphersuite, min-pk (signatures in G2).
const std::string SIG_DST = "BLS_SIG_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
const std::string POP_DST = "BLS_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
const std::string STAKER_POP_DST = "SEQ_STAKER_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

//! SEQUENTIA: the committee vote domains (bls.h BlsDomain), named after the
//! IETF suite they otherwise follow.
const std::string PREVOTE_DST = "SEQ_PREVOTE_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
const std::string PRECOMMIT_DST = "SEQ_PRECOMMIT_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
const std::string FINAL_DST = "SEQ_FINAL_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
const std::string REVOTE_PREVOTE_DST = "SEQ_REVOTE_PREVOTE_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
const std::string REVOTE_PRECOMMIT_DST = "SEQ_REVOTE_PRECOMMIT_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";
const std::string VALVE_DST = "SEQ_VALVE_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_";

const std::string& DomainDst(BlsDomain domain)
{
    switch (domain) {
    case BlsDomain::PREVOTE: return PREVOTE_DST;
    case BlsDomain::PRECOMMIT: return PRECOMMIT_DST;
    case BlsDomain::FINAL: return FINAL_DST;
    case BlsDomain::REVOTE_PREVOTE: return REVOTE_PREVOTE_DST;
    case BlsDomain::REVOTE_PRECOMMIT: return REVOTE_PRECOMMIT_DST;
    case BlsDomain::VALVE: return VALVE_DST;
    }
    assert(false);
}

bool LoadSecret(Span<const unsigned char> sk, blst::SecretKey& out)
{
    if (sk.size() != BLS_SK_SIZE) return false;
    out.keygen(sk.data(), sk.size());
    return true;
}
} // namespace

std::optional<std::vector<unsigned char>> BlsDerivePubKey(Span<const unsigned char> sk)
{
    blst::SecretKey s;
    if (!LoadSecret(sk, s)) return std::nullopt;
    blst::P1 pk(s);
    std::vector<unsigned char> out(BLS_PK_SIZE);
    pk.compress(out.data());
    return out;
}

std::optional<std::vector<unsigned char>> BlsSign(Span<const unsigned char> sk,
                                                  Span<const unsigned char> msg32)
{
    if (msg32.size() != 32) return std::nullopt;
    blst::SecretKey s;
    if (!LoadSecret(sk, s)) return std::nullopt;
    blst::P2 sig;
    sig.hash_to(msg32.data(), msg32.size(), SIG_DST)->sign_with(s);
    std::vector<unsigned char> out(BLS_SIG_SIZE);
    sig.compress(out.data());
    return out;
}

bool BlsVerify(Span<const unsigned char> pk, Span<const unsigned char> msg32,
               Span<const unsigned char> sig)
{
    if (pk.size() != BLS_PK_SIZE || sig.size() != BLS_SIG_SIZE || msg32.size() != 32) return false;
    try {
        blst::P1_Affine pkaff(pk.data(), pk.size());
        blst::P2_Affine sigaff(sig.data(), sig.size());
        return sigaff.core_verify(pkaff, true, msg32.data(), msg32.size(), SIG_DST) == BLST_SUCCESS;
    } catch (const BLST_ERROR&) {
        return false;
    }
}

std::optional<std::vector<unsigned char>> BlsAggregatePublicKeys(
    const std::vector<std::vector<unsigned char>>& pks)
{
    if (pks.empty()) return std::nullopt;
    try {
        if (pks[0].size() != BLS_PK_SIZE) return std::nullopt;
        blst::P1 agg(pks[0].data(), pks[0].size());
        for (size_t i = 1; i < pks.size(); ++i) {
            if (pks[i].size() != BLS_PK_SIZE) return std::nullopt;
            agg.aggregate(blst::P1_Affine(pks[i].data(), pks[i].size()));
        }
        std::vector<unsigned char> out(BLS_PK_SIZE);
        agg.compress(out.data());
        return out;
    } catch (const BLST_ERROR&) {
        return std::nullopt;
    }
}

std::optional<std::vector<unsigned char>> BlsAggregate(
    const std::vector<std::vector<unsigned char>>& sigs)
{
    if (sigs.empty()) return std::nullopt;
    try {
        if (sigs[0].size() != BLS_SIG_SIZE) return std::nullopt;
        blst::P2 agg(sigs[0].data(), sigs[0].size());
        for (size_t i = 1; i < sigs.size(); ++i) {
            if (sigs[i].size() != BLS_SIG_SIZE) return std::nullopt;
            agg.aggregate(blst::P2_Affine(sigs[i].data(), sigs[i].size()));
        }
        std::vector<unsigned char> out(BLS_SIG_SIZE);
        agg.compress(out.data());
        return out;
    } catch (const BLST_ERROR&) {
        return std::nullopt;
    }
}

bool BlsFastAggregateVerify(const std::vector<std::vector<unsigned char>>& pks,
                            Span<const unsigned char> msg32,
                            Span<const unsigned char> aggsig)
{
    if (pks.empty() || aggsig.size() != BLS_SIG_SIZE || msg32.size() != 32) return false;
    try {
        if (pks[0].size() != BLS_PK_SIZE) return false;
        blst::P1 aggpk(pks[0].data(), pks[0].size());
        for (size_t i = 1; i < pks.size(); ++i) {
            if (pks[i].size() != BLS_PK_SIZE) return false;
            aggpk.aggregate(blst::P1_Affine(pks[i].data(), pks[i].size()));
        }
        blst::P2_Affine sigaff(aggsig.data(), aggsig.size());
        return sigaff.core_verify(aggpk.to_affine(), true, msg32.data(), msg32.size(), SIG_DST) == BLST_SUCCESS;
    } catch (const BLST_ERROR&) {
        return false;
    }
}

std::optional<std::vector<unsigned char>> BlsProvePossession(Span<const unsigned char> sk)
{
    blst::SecretKey s;
    if (!LoadSecret(sk, s)) return std::nullopt;
    unsigned char pkc[BLS_PK_SIZE];
    blst::P1(s).compress(pkc);
    blst::P2 pop;
    pop.hash_to(pkc, BLS_PK_SIZE, POP_DST)->sign_with(s);
    std::vector<unsigned char> out(BLS_SIG_SIZE);
    pop.compress(out.data());
    return out;
}

struct BlsDecodedPubKey {
    blst::P1_Affine affine;
    explicit BlsDecodedPubKey(Span<const unsigned char> pk) : affine(pk.data(), pk.size()) {}
};

std::shared_ptr<const BlsDecodedPubKey> BlsDecodePubKey(Span<const unsigned char> pk)
{
    if (pk.size() != BLS_PK_SIZE) return nullptr;
    try {
        return std::make_shared<const BlsDecodedPubKey>(pk);
    } catch (const BLST_ERROR&) {
        return nullptr;
    }
}

bool BlsFastAggregateVerifyDecoded(const std::vector<const BlsDecodedPubKey*>& pks,
                                   Span<const unsigned char> msg32,
                                   Span<const unsigned char> aggsig)
{
    if (pks.empty() || aggsig.size() != BLS_SIG_SIZE || msg32.size() != 32) return false;
    for (const BlsDecodedPubKey* pk : pks) {
        if (pk == nullptr) return false;
    }
    try {
        blst::P1 aggpk(pks[0]->affine);
        for (size_t i = 1; i < pks.size(); ++i) {
            aggpk.aggregate(pks[i]->affine);
        }
        blst::P2_Affine sigaff(aggsig.data(), aggsig.size());
        return sigaff.core_verify(aggpk.to_affine(), true, msg32.data(), msg32.size(), SIG_DST) == BLST_SUCCESS;
    } catch (const BLST_ERROR&) {
        return false;
    }
}

bool BlsVerifyPossession(Span<const unsigned char> pk, Span<const unsigned char> pop)
{
    if (pk.size() != BLS_PK_SIZE || pop.size() != BLS_SIG_SIZE) return false;
    try {
        blst::P1_Affine pkaff(pk.data(), pk.size());
        blst::P2_Affine popaff(pop.data(), pop.size());
        return popaff.core_verify(pkaff, true, pk.data(), pk.size(), POP_DST) == BLST_SUCCESS;
    } catch (const BLST_ERROR&) {
        return false;
    }
}

std::optional<std::vector<unsigned char>> BlsProvePossessionForStaker(Span<const unsigned char> sk,
                                                                      const CPubKey& staker_pk)
{
    if (!staker_pk.IsValid() || staker_pk.size() == 0 || staker_pk.size() > CPubKey::SIZE) {
        return std::nullopt;
    }
    blst::SecretKey s;
    if (!LoadSecret(sk, s)) return std::nullopt;
    unsigned char msg[BLS_PK_SIZE + CPubKey::SIZE];
    blst::P1(s).compress(msg);
    std::memcpy(msg + BLS_PK_SIZE, staker_pk.data(), staker_pk.size());
    const size_t msg_len = BLS_PK_SIZE + staker_pk.size();
    blst::P2 pop;
    pop.hash_to(msg, msg_len, STAKER_POP_DST)->sign_with(s);
    std::vector<unsigned char> out(BLS_SIG_SIZE);
    pop.compress(out.data());
    return out;
}

bool BlsVerifyPossessionForStaker(Span<const unsigned char> pk,
                                  const CPubKey& staker_pk,
                                  Span<const unsigned char> pop)
{
    if (pk.size() != BLS_PK_SIZE || pop.size() != BLS_SIG_SIZE ||
        !staker_pk.IsValid() || staker_pk.size() == 0 || staker_pk.size() > CPubKey::SIZE) {
        return false;
    }
    try {
        blst::P1_Affine pkaff(pk.data(), pk.size());
        blst::P2_Affine popaff(pop.data(), pop.size());
        unsigned char msg[BLS_PK_SIZE + CPubKey::SIZE];
        std::memcpy(msg, pk.data(), BLS_PK_SIZE);
        std::memcpy(msg + BLS_PK_SIZE, staker_pk.data(), staker_pk.size());
        const size_t msg_len = BLS_PK_SIZE + staker_pk.size();
        return popaff.core_verify(pkaff, true, msg, msg_len, STAKER_POP_DST) == BLST_SUCCESS;
    } catch (const BLST_ERROR&) {
        return false;
    }
}

const char* BlsDomainTag(BlsDomain domain)
{
    return DomainDst(domain).c_str();
}

std::optional<std::vector<unsigned char>> BlsSignIn(BlsDomain domain, Span<const unsigned char> sk,
                                                    Span<const unsigned char> msg32)
{
    if (msg32.size() != 32) return std::nullopt;
    blst::SecretKey s;
    if (!LoadSecret(sk, s)) return std::nullopt;
    blst::P2 sig;
    sig.hash_to(msg32.data(), msg32.size(), DomainDst(domain))->sign_with(s);
    std::vector<unsigned char> out(BLS_SIG_SIZE);
    sig.compress(out.data());
    return out;
}

bool BlsVerifyIn(BlsDomain domain, Span<const unsigned char> pk, Span<const unsigned char> msg32,
                 Span<const unsigned char> sig)
{
    if (pk.size() != BLS_PK_SIZE || sig.size() != BLS_SIG_SIZE || msg32.size() != 32) return false;
    try {
        blst::P1_Affine pkaff(pk.data(), pk.size());
        blst::P2_Affine sigaff(sig.data(), sig.size());
        return sigaff.core_verify(pkaff, true, msg32.data(), msg32.size(), DomainDst(domain)) == BLST_SUCCESS;
    } catch (const BLST_ERROR&) {
        return false;
    }
}

bool BlsFastAggregateVerifyIn(BlsDomain domain, const std::vector<std::vector<unsigned char>>& pks,
                              Span<const unsigned char> msg32, Span<const unsigned char> aggsig)
{
    if (pks.empty() || aggsig.size() != BLS_SIG_SIZE || msg32.size() != 32) return false;
    try {
        if (pks[0].size() != BLS_PK_SIZE) return false;
        blst::P1 aggpk(pks[0].data(), pks[0].size());
        for (size_t i = 1; i < pks.size(); ++i) {
            if (pks[i].size() != BLS_PK_SIZE) return false;
            aggpk.aggregate(blst::P1_Affine(pks[i].data(), pks[i].size()));
        }
        blst::P2_Affine sigaff(aggsig.data(), aggsig.size());
        return sigaff.core_verify(aggpk.to_affine(), true, msg32.data(), msg32.size(), DomainDst(domain)) == BLST_SUCCESS;
    } catch (const BLST_ERROR&) {
        return false;
    }
}
