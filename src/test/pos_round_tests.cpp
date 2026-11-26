// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// Round-bound certificates: the vote digests and their signature domains, the
// two certificate forms and their validity rule, the activation height, the
// signing record's round entries, and the lock.

#include <bls.h>
#include <crypto/sha256.h>
#include <pos.h>
#include <util/strencodings.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <cstring>
#include <string>
#include <vector>

namespace {

uint256 Bytes(unsigned char first)
{
    uint256 h;
    for (int i = 0; i < 32; ++i) h.begin()[i] = (unsigned char)(first + i);
    return h;
}

//! The raw bytes of a digest, in the order SHA256 produced them.
std::string Raw(const uint256& h)
{
    return HexStr(Span<const unsigned char>(h.begin(), 32));
}

//! Fields laid out by hand, as the specification's table gives them.
void Put(std::vector<unsigned char>& b, const char* tag) { b.insert(b.end(), tag, tag + strlen(tag)); }
void Put(std::vector<unsigned char>& b, const uint256& h) { b.insert(b.end(), h.begin(), h.end()); }
void PutLE32(std::vector<unsigned char>& b, uint32_t v)
{
    for (int i = 0; i < 4; ++i) b.push_back((unsigned char)(v >> (8 * i)));
}
uint256 Sha(const std::vector<unsigned char>& b)
{
    uint256 out;
    CSHA256().Write(b.data(), b.size()).Finalize(out.begin());
    return out;
}

std::vector<unsigned char> Seed(unsigned char b) { return std::vector<unsigned char>(BLS_SK_SIZE, b); }

} // namespace

BOOST_FIXTURE_TEST_SUITE(pos_round_tests, BasicTestingSetup)

// Each digest against a vector computed outside the node (Python hashlib over
// the fields packed with struct: '<I' for height and round, '<i' for vr), and
// against the same fields laid out by hand here.
BOOST_AUTO_TEST_CASE(round_digests_match_independent_vectors)
{
    const uint256 genesis = Bytes(0x01), parent = Bytes(0x41), block = Bytes(0x81);
    const uint32_t height = 123456, round = 7;

    BOOST_CHECK_EQUAL(Raw(PosPrevoteDigest(genesis, height, parent, round, block)),
                      "e0b46110fa55c7afd2d68a66d144c00bec1cb2d750b1d2ea5b968118781b0ec8");
    BOOST_CHECK_EQUAL(Raw(PosPrecommitDigest(genesis, height, parent, round, block)),
                      "06d30742727ac0e34d9b0cba7aba5faf0cd201638e20b395f563566b18d57076");
    BOOST_CHECK_EQUAL(Raw(PosNominateDigest(genesis, height, parent, round, block, -1)),
                      "56cf87f6752ca0387a5a94fa49d5b78d7e2aede0641245f4b19bc9a520e839a0");
    BOOST_CHECK_EQUAL(Raw(PosNominateDigest(genesis, height, parent, round, block, 3)),
                      "d7a92748b6825b87f403dbe3edbdf70d80cf205eae44d92cf8e9732c69ff7a30");
    BOOST_CHECK_EQUAL(Raw(PosValveDigest(genesis, block)),
                      "844a158646a3527cb8dc1e3e63abee7be0ba2f6f5df47eb34f1025fd12064ccf");

    // By hand, over a spread of values (the round's top byte, a large height).
    for (const uint32_t h : {0u, 1u, 0x01020304u, 0xffffffffu}) {
        for (const uint32_t r : {0u, 1u, 255u, 0x80000000u, 0xffffffffu}) {
            std::vector<unsigned char> pv, pc, nm;
            Put(pv, "SEQ/PREVOTE/1"); Put(pv, genesis); PutLE32(pv, h); Put(pv, parent); PutLE32(pv, r); Put(pv, block);
            Put(pc, "SEQ/PRECOMMIT/1"); Put(pc, genesis); PutLE32(pc, h); Put(pc, parent); PutLE32(pc, r); Put(pc, block);
            Put(nm, "SEQ/NOMINATE/1"); Put(nm, genesis); PutLE32(nm, h); Put(nm, parent); PutLE32(nm, r); Put(nm, block);
            nm.insert(nm.end(), {0xff, 0xff, 0xff, 0xff}); // vr = -1
            BOOST_CHECK(PosPrevoteDigest(genesis, h, parent, r, block) == Sha(pv));
            BOOST_CHECK(PosPrecommitDigest(genesis, h, parent, r, block) == Sha(pc));
            BOOST_CHECK(PosNominateDigest(genesis, h, parent, r, block, -1) == Sha(nm));
        }
    }
    std::vector<unsigned char> vv;
    Put(vv, "SEQ/VALVE/1"); Put(vv, genesis); Put(vv, block);
    BOOST_CHECK(PosValveDigest(genesis, block) == Sha(vv));

    // Every field moves the digest: another chain, height, parent, round or block.
    const uint256 base = PosPrecommitDigest(genesis, height, parent, round, block);
    BOOST_CHECK(PosPrecommitDigest(Bytes(0x02), height, parent, round, block) != base);
    BOOST_CHECK(PosPrecommitDigest(genesis, height + 1, parent, round, block) != base);
    BOOST_CHECK(PosPrecommitDigest(genesis, height, Bytes(0x42), round, block) != base);
    BOOST_CHECK(PosPrecommitDigest(genesis, height, parent, round + 1, block) != base);
    BOOST_CHECK(PosPrecommitDigest(genesis, height, parent, round, Bytes(0x82)) != base);
    // The prevote and the precommit of one (round, block) differ by their tag alone.
    BOOST_CHECK(PosPrevoteDigest(genesis, height, parent, round, block) != base);
    BOOST_CHECK(PosValveDigest(Bytes(0x02), block) != PosValveDigest(genesis, block));
}

// A signature of each kind verifies under its own domain and no other, and not
// as a legacy share; a legacy share verifies under none of the new domains. The
// same 32 bytes are signed throughout, so only the domain tag separates them.
BOOST_AUTO_TEST_CASE(round_signature_domains_are_separate)
{
    BOOST_CHECK_EQUAL(std::string(BlsDomainTag(BlsDomain::PREVOTE)), "SEQ_PREVOTE_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_");
    BOOST_CHECK_EQUAL(std::string(BlsDomainTag(BlsDomain::PRECOMMIT)), "SEQ_PRECOMMIT_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_");
    BOOST_CHECK_EQUAL(std::string(BlsDomainTag(BlsDomain::VALVE)), "SEQ_VALVE_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_");

    const auto sk = Seed(7);
    const auto pk = *BlsDerivePubKey(sk);
    const std::vector<unsigned char> msg(32, 0x5a);
    const BlsDomain domains[] = {BlsDomain::PREVOTE, BlsDomain::PRECOMMIT, BlsDomain::VALVE};

    for (const BlsDomain d : domains) {
        const auto sig = BlsSignIn(d, sk, msg);
        BOOST_REQUIRE(sig.has_value());
        BOOST_CHECK(BlsVerifyIn(d, pk, msg, *sig));
        BOOST_CHECK(BlsFastAggregateVerifyIn(d, {pk}, msg, *sig));
        for (const BlsDomain other : domains) {
            if (other == d) continue;
            BOOST_CHECK(!BlsVerifyIn(other, pk, msg, *sig));
            BOOST_CHECK(!BlsFastAggregateVerifyIn(other, {pk}, msg, *sig));
        }
        BOOST_CHECK(!BlsVerify(pk, msg, *sig));                 // not a legacy share
        BOOST_CHECK(!BlsFastAggregateVerify({pk}, msg, *sig));  // nor in a legacy certificate
    }
    const auto share = *BlsSign(sk, msg);
    BOOST_CHECK(BlsVerify(pk, msg, share));
    for (const BlsDomain d : domains) {
        BOOST_CHECK(!BlsVerifyIn(d, pk, msg, share));
        BOOST_CHECK(!BlsFastAggregateVerifyIn(d, {pk}, msg, share));
    }

    // Aggregates keep the separation: two keys' precommits verify together,
    // and not as prevotes.
    const auto sk2 = Seed(9);
    const auto pk2 = *BlsDerivePubKey(sk2);
    const auto agg = *BlsAggregate({*BlsSignIn(BlsDomain::PRECOMMIT, sk, msg), *BlsSignIn(BlsDomain::PRECOMMIT, sk2, msg)});
    BOOST_CHECK(BlsFastAggregateVerifyIn(BlsDomain::PRECOMMIT, {pk, pk2}, msg, agg));
    BOOST_CHECK(!BlsFastAggregateVerifyIn(BlsDomain::PREVOTE, {pk, pk2}, msg, agg));
    BOOST_CHECK(!BlsFastAggregateVerifyIn(BlsDomain::PRECOMMIT, {pk}, msg, agg));

    // Malformed input is refused, as by the legacy helpers.
    BOOST_CHECK(!BlsSignIn(BlsDomain::PREVOTE, sk, std::vector<unsigned char>(31)).has_value());
    BOOST_CHECK(!BlsVerifyIn(BlsDomain::PREVOTE, pk, msg, std::vector<unsigned char>(96, 0)));
    BOOST_CHECK(!BlsFastAggregateVerifyIn(BlsDomain::PREVOTE, {}, msg, agg));
}

BOOST_AUTO_TEST_SUITE_END()
