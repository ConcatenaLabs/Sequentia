// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.
//
// Round-bound certificates: the vote digests and their signature domains, the
// two certificate forms and their validity rule, the activation height, the
// signing record's round entries, and the lock.

#include <block_proof.h>
#include <bls.h>
#include <chain.h>
#include <chainparams.h>
#include <crypto/sha256.h>
#include <key.h>
#include <clientversion.h>
#include <fs.h>
#include <hash.h>
#include <streams.h>
#include <chainparamsbase.h>
#include <pos.h>
#include <pos_producer.h>
#include <pos_signing_record.h>
#include <primitives/block.h>
#include <script/interpreter.h>
#include <script/script.h>
#include <util/strencodings.h>
#include <util/string.h>
#include <univalue.h>
#include <util/settings.h>
#include <util/system.h>
#include <validation.h>

#include <test/util/setup_common.h>

#include <boost/test/unit_test.hpp>

#include <algorithm>
#include <cassert>
#include <cstdio>
#include <cstring>
#include <set>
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

//! A DER signature by a fixed leader key over `hash` (CKey::Sign gives low S).
std::vector<unsigned char> LeaderSig(const uint256& hash)
{
    const std::vector<unsigned char> secret(32, 0x11);
    CKey k;
    k.Set(secret.begin(), secret.end(), true);
    std::vector<unsigned char> sig;
    assert(k.Sign(hash, sig));
    return sig;
}

//! The same signature with S replaced by n - S: as valid for CPubKey::Verify,
//! which normalises S, but not low-S.
std::vector<unsigned char> HighS(const std::vector<unsigned char>& der)
{
    // 30 len 02 rlen r 02 slen s
    const size_t rlen = der[3];
    std::vector<unsigned char> r(der.begin() + 4, der.begin() + 4 + rlen);
    const size_t slen = der[5 + rlen];
    std::vector<unsigned char> s(der.begin() + 6 + rlen, der.begin() + 6 + rlen + slen);
    while (!s.empty() && s[0] == 0) s.erase(s.begin());
    std::vector<unsigned char> s32(32 - s.size(), 0);
    s32.insert(s32.end(), s.begin(), s.end());
    const std::vector<unsigned char> n = ParseHex("fffffffffffffffffffffffffffffffebaaedce6af48a03bbfd25e8cd0364141");
    std::vector<unsigned char> hi(32);
    int borrow = 0;
    for (int i = 31; i >= 0; --i) {
        int d = (int)n[i] - (int)s32[i] - borrow;
        borrow = d < 0;
        hi[i] = (unsigned char)(d + (borrow ? 256 : 0));
    }
    while (hi.size() > 1 && hi[0] == 0 && !(hi[1] & 0x80)) hi.erase(hi.begin());
    if (hi[0] & 0x80) hi.insert(hi.begin(), 0);
    std::vector<unsigned char> out{0x30, (unsigned char)(4 + r.size() + hi.size()), 0x02, (unsigned char)r.size()};
    out.insert(out.end(), r.begin(), r.end());
    out.push_back(0x02);
    out.push_back((unsigned char)hi.size());
    out.insert(out.end(), hi.begin(), hi.end());
    return out;
}

//! A committee of four members holding 3, 1, 2 and 1 seats (7 seats, Q = 5),
//! with real BLS keys, and the block a certificate is checked for.
struct Committee {
    std::vector<std::vector<unsigned char>> sks;
    PosRoundCommittee rc;
    PosRoundCertContext ctx;
    Committee()
    {
        const int seats[] = {3, 1, 2, 1};
        for (int i = 0; i < 4; ++i) {
            sks.push_back(Seed((unsigned char)(10 + i)));
            rc.bls.push_back(*BlsDerivePubKey(sks.back()));
            rc.seats.push_back(seats[i]);
        }
        ctx.genesis = Bytes(0x01);
        ctx.height = 50;
        ctx.parent = Bytes(0x41);
        ctx.block = Bytes(0x81);
        ctx.quorum = PosPublicQuorum(7);
        ctx.valve_eligible = true;
    }
    uint256 Precommit(uint32_t round) const { return PosPrecommitDigest(ctx.genesis, ctx.height, ctx.parent, round, ctx.block); }
    uint256 Prevote(uint32_t round) const { return PosPrevoteDigest(ctx.genesis, ctx.height, ctx.parent, round, ctx.block); }
    uint256 Valve() const { return PosValveDigest(ctx.genesis, ctx.block); }
    //! The aggregate of `who`'s signatures over `digest` in `domain`; nullopt
    //! domain: legacy shares.
    std::vector<unsigned char> Agg(const std::vector<int>& who, const uint256& digest, std::optional<BlsDomain> domain) const
    {
        std::vector<std::vector<unsigned char>> sigs;
        const Span<const unsigned char> msg(digest.begin(), 32);
        for (int i : who) sigs.push_back(domain ? *BlsSignIn(*domain, sks[i], msg) : *BlsSign(sks[i], msg));
        return *BlsAggregate(sigs);
    }
    PosRoundCert Cert(PosRoundCertForm form, uint32_t round, const std::vector<int>& who) const
    {
        PosRoundCert c;
        c.form = form;
        c.leader_sig = LeaderSig(ctx.block);
        c.round = round;
        c.agg_sig = form == PosRoundCertForm::QUORUM ? Agg(who, Precommit(round), BlsDomain::PRECOMMIT)
                                                     : Agg(who, Valve(), BlsDomain::VALVE);
        c.bitfield = PosRoundBitfield(rc.bls.size());
        c.seats = 0;
        for (int i : who) {
            PosBitfieldSet(c.bitfield, i);
            c.seats += rc.seats[i];
        }
        return c;
    }
    std::string Check(const PosRoundCert& c, const PosRoundCertContext* other = nullptr) const
    {
        std::string reason;
        const int seats = PosCheckRoundCertificate(c, rc, other ? *other : ctx, reason);
        return seats < 0 ? reason : "ok:" + ToString(seats);
    }
};

//! Raw script bytes: a push of `data` with the given opcode, minimal or not.
void RawPush(CScript& s, opcodetype op, const std::vector<unsigned char>& data)
{
    s.push_back((unsigned char)op);
    if (op == OP_PUSHDATA1) s.push_back((unsigned char)data.size());
    if (op == OP_PUSHDATA2) {
        s.push_back((unsigned char)(data.size() & 0xff));
        s.push_back((unsigned char)(data.size() >> 8));
    }
    s.insert(s.end(), data.begin(), data.end());
}

//! Restores the globals the activation and proof tests change.
struct GlobalsGuard {
    int round_height{g_pos_round_certs_height};
    uint256 round_genesis{g_pos_round_certs_genesis};
    bool con_pos{g_con_pos}, bls{g_pos_bls}, pub{g_pos_public_committee}, signed_blocks{g_signed_blocks};
    bool height_in_header{g_con_blockheightinheader};
    int size{g_pos_committee_size}, hardening{g_pos_hardening_height};
    uint64_t min_stake{g_pos_min_stake};
    ~GlobalsGuard()
    {
        g_pos_round_certs_height = round_height;
        g_pos_round_certs_genesis = round_genesis;
        g_con_pos = con_pos;
        g_pos_bls = bls;
        g_pos_public_committee = pub;
        g_signed_blocks = signed_blocks;
        g_con_blockheightinheader = height_in_header;
        g_pos_committee_size = size;
        g_pos_hardening_height = hardening;
        g_pos_min_stake = min_stake;
    }
};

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

// The certificate grammar, as an accept/reject table: exactly five minimal
// pushes, the second a four-byte round or the one-byte marker "V".
BOOST_AUTO_TEST_CASE(round_certificate_grammar)
{
    const Committee c;
    // Two-byte bitfields (a trailing zero byte, accepted as today's), so that a
    // hand-built row below pushes them minimally and fails only for its own reason.
    PosRoundCert q = c.Cert(PosRoundCertForm::QUORUM, 3, {0, 2});
    q.bitfield.push_back(0);
    PosRoundCert e = c.Cert(PosRoundCertForm::ESCAPE, 0, {1});
    e.bitfield.push_back(0);
    const CScript qs = EncodePosRoundCertSolution(q);
    const CScript es = EncodePosRoundCertSolution(e);

    // Both forms decode, and round-trip.
    const auto qd = ParsePosRoundCertSolution(qs);
    BOOST_REQUIRE(qd);
    BOOST_CHECK(qd->form == PosRoundCertForm::QUORUM);
    BOOST_CHECK_EQUAL(qd->round, 3u);
    BOOST_CHECK(qd->agg_sig == q.agg_sig && qd->bitfield == q.bitfield && qd->leader_sig == q.leader_sig);
    BOOST_CHECK_EQUAL(qd->seats, 5);
    const auto ed = ParsePosRoundCertSolution(es);
    BOOST_REQUIRE(ed);
    BOOST_CHECK(ed->form == PosRoundCertForm::ESCAPE);
    BOOST_CHECK_EQUAL(ed->seats, 1);
    // The round is four bytes little-endian, at every value up to 2^32 - 1.
    for (const uint32_t r : {0u, 1u, 16u, 0x7fffffffu, 0xffffffffu}) {
        PosRoundCert x = q;
        x.round = r;
        const auto d = ParsePosRoundCertSolution(EncodePosRoundCertSolution(x));
        BOOST_REQUIRE(d);
        BOOST_CHECK_EQUAL(d->round, r);
    }
    // Seat totals: OP_1..OP_16 and minimal numbers above.
    for (const int seats : {1, 16, 17, 127, 128, 250, MAX_POS_PUBLIC_COMMITTEE_SIZE}) {
        PosRoundCert x = q;
        x.seats = seats;
        const auto d = ParsePosRoundCertSolution(EncodePosRoundCertSolution(x));
        BOOST_REQUIRE(d);
        BOOST_CHECK_EQUAL(d->seats, seats);
    }

    std::vector<unsigned char> r4(4, 0);
    r4[0] = 3;
    const auto rejects = [](const CScript& s) { return !ParsePosRoundCertSolution(s).has_value(); };
    // Four pushes; six; something after the five.
    BOOST_CHECK(rejects(CScript() << q.leader_sig << r4 << q.agg_sig << q.bitfield));
    BOOST_CHECK(rejects(CScript(qs) << std::vector<unsigned char>{0x01, 0x02}));
    BOOST_CHECK(rejects(CScript(qs) << OP_1));
    BOOST_CHECK(rejects(CScript(qs) << OP_NOP));
    BOOST_CHECK(rejects(CScript() << q.leader_sig << r4 << q.agg_sig << q.bitfield << OP_NOP));
    // A non-minimal push: the round through OP_PUSHDATA1, the aggregate through
    // OP_PUSHDATA2, the seat total as a padded number.
    {
        CScript s;
        s << q.leader_sig;
        RawPush(s, OP_PUSHDATA1, r4);
        s << q.agg_sig << q.bitfield << (int64_t)5;
        BOOST_CHECK(rejects(s));
        CScript t;
        t << q.leader_sig << r4;
        RawPush(t, OP_PUSHDATA2, q.agg_sig);
        t << q.bitfield << (int64_t)5;
        BOOST_CHECK(rejects(t));
        BOOST_CHECK(rejects(CScript() << q.leader_sig << r4 << q.agg_sig << q.bitfield << std::vector<unsigned char>{0x05, 0x00}));
        // The same bytes pushed minimally are accepted (the table's control).
        BOOST_CHECK(!rejects(CScript() << q.leader_sig << r4 << q.agg_sig << q.bitfield << (int64_t)5));
    }
    // The round above range (a fifth byte), or shorter than four bytes.
    BOOST_CHECK(rejects(CScript() << q.leader_sig << std::vector<unsigned char>{0, 0, 0, 0, 1} << q.agg_sig << q.bitfield << (int64_t)5));
    BOOST_CHECK(rejects(CScript() << q.leader_sig << std::vector<unsigned char>{3, 0, 0} << q.agg_sig << q.bitfield << (int64_t)5));
    BOOST_CHECK(rejects(CScript() << q.leader_sig << OP_3 << q.agg_sig << q.bitfield << (int64_t)5));
    // A wrong marker byte, or the marker as an opcode.
    BOOST_CHECK(rejects(CScript() << e.leader_sig << std::vector<unsigned char>{0x57} << e.agg_sig << e.bitfield << (int64_t)1));
    BOOST_CHECK(rejects(CScript() << e.leader_sig << std::vector<unsigned char>{0x56, 0x00} << e.agg_sig << e.bitfield << (int64_t)1));
    {
        CScript s;
        s << e.leader_sig;
        s.push_back(0x56); // OP_6, the byte itself as an opcode rather than a push of it
        s << e.agg_sig << e.bitfield << (int64_t)1;
        BOOST_CHECK(rejects(s));
    }
    // No seats; a negative total; a total above the committee cap.
    BOOST_CHECK(rejects(CScript() << q.leader_sig << r4 << q.agg_sig << q.bitfield << (int64_t)0));
    BOOST_CHECK(rejects(CScript() << q.leader_sig << r4 << q.agg_sig << q.bitfield << (int64_t)-1));
    BOOST_CHECK(rejects(CScript() << q.leader_sig << r4 << q.agg_sig << q.bitfield << (int64_t)(MAX_POS_PUBLIC_COMMITTEE_SIZE + 1)));
    // An aggregate of the wrong size; an empty bitfield or leader signature; a
    // bitfield past the committee cap.
    BOOST_CHECK(rejects(CScript() << q.leader_sig << r4 << std::vector<unsigned char>(95, 1) << q.bitfield << (int64_t)5));
    BOOST_CHECK(rejects(CScript() << q.leader_sig << r4 << q.agg_sig << std::vector<unsigned char>{} << (int64_t)5));
    BOOST_CHECK(rejects(CScript() << std::vector<unsigned char>{} << r4 << q.agg_sig << q.bitfield << (int64_t)5));
    BOOST_CHECK(rejects(CScript() << q.leader_sig << r4 << q.agg_sig
                                  << std::vector<unsigned char>((MAX_POS_PUBLIC_COMMITTEE_SIZE + 7) / 8 + 1, 1) << (int64_t)5));
    BOOST_CHECK(rejects(CScript()));
    // A one-byte bitfield from 1 to 16 is minimal only as OP_1..OP_16 (members
    // 0 and 2: 0x05 is OP_5), and decodes to that byte.
    BOOST_CHECK(c.Cert(PosRoundCertForm::QUORUM, 3, {0, 2}).bitfield == std::vector<unsigned char>{0x05});
    BOOST_CHECK(rejects(CScript() << q.leader_sig << r4 << q.agg_sig << std::vector<unsigned char>{0x05} << (int64_t)5));
    BOOST_CHECK(!rejects(CScript() << q.leader_sig << r4 << q.agg_sig << OP_5 << (int64_t)5));
    {
        PosRoundCert x = q;
        for (const std::vector<unsigned char>& bf : {std::vector<unsigned char>{0x00}, std::vector<unsigned char>{0x81},
                                                     std::vector<unsigned char>{0x10}, std::vector<unsigned char>{0x11},
                                                     std::vector<unsigned char>{0x05, 0x00}}) {
            x.bitfield = bf;
            const auto d = ParsePosRoundCertSolution(EncodePosRoundCertSolution(x));
            BOOST_REQUIRE(d);
            BOOST_CHECK(d->bitfield == bf);
        }
    }

    // The two grammars exclude each other: the bitfield certificate is not a
    // round form, and neither round form is a bitfield certificate.
    const CScript legacy = BuildPosBlsBitfieldSolution(q.leader_sig, q.agg_sig, q.bitfield, 5);
    BOOST_CHECK(ParsePosBlsBitfieldSolution(legacy).has_value());
    BOOST_CHECK(rejects(legacy));
    BOOST_CHECK(rejects(BuildPosBlsBitfieldSolution(q.leader_sig, q.agg_sig, q.bitfield)));
    BOOST_CHECK(!ParsePosBlsBitfieldSolution(qs).has_value());
    BOOST_CHECK(!ParsePosBlsBitfieldSolution(es).has_value());
}

// The validity rule, as an accept/reject table, against a committee with real
// keys: each row changes one thing and names why it fails.
BOOST_AUTO_TEST_CASE(round_certificate_validity)
{
    const Committee c;
    // Members 0 and 2 hold 5 seats, the quorum of 7.
    BOOST_CHECK_EQUAL(c.ctx.quorum, 5);
    BOOST_CHECK_EQUAL(c.Check(c.Cert(PosRoundCertForm::QUORUM, 2, {0, 2})), "ok:5");
    BOOST_CHECK_EQUAL(c.Check(c.Cert(PosRoundCertForm::QUORUM, 0, {0, 1, 2, 3})), "ok:7");
    BOOST_CHECK_EQUAL(c.Check(c.Cert(PosRoundCertForm::QUORUM, 0xffffffffu, {0, 2, 3})), "ok:6");
    // A total below Q (one key's 3 seats, or 4 seats of three keys).
    BOOST_CHECK_EQUAL(c.Check(c.Cert(PosRoundCertForm::QUORUM, 2, {0})), "bad-posround-quorum");
    BOOST_CHECK_EQUAL(c.Check(c.Cert(PosRoundCertForm::QUORUM, 2, {1, 2, 3})), "bad-posround-quorum");
    // A stated total that is not the signers' seats, above or below.
    {
        PosRoundCert x = c.Cert(PosRoundCertForm::QUORUM, 2, {0, 2});
        x.seats = 6;
        BOOST_CHECK_EQUAL(c.Check(x), "bad-posround-seats-mismatch");
        x.seats = 4;
        BOOST_CHECK_EQUAL(c.Check(x), "bad-posround-seats-mismatch");
    }
    // A phantom bit (member 5 of a four-member committee), in the last byte;
    // a bit in a later byte makes the bitfield too long, which is refused first.
    {
        PosRoundCert x = c.Cert(PosRoundCertForm::QUORUM, 2, {0, 2});
        PosBitfieldSet(x.bitfield, 5);
        BOOST_CHECK_EQUAL(c.Check(x), "bad-posround-bitfield-range");
        PosRoundCert y = c.Cert(PosRoundCertForm::QUORUM, 2, {0, 2});
        PosBitfieldSet(y.bitfield, 12);
        BOOST_CHECK_EQUAL(c.Check(y), "bad-posround-bitfield-length");
    }
    // One encoding only. The bitfield is exactly ceil(members / 8) bytes: a
    // trailing zero byte (the same signers) and a missing byte are refused, in
    // both forms; at nine members two bytes are required.
    for (const PosRoundCertForm f : {PosRoundCertForm::QUORUM, PosRoundCertForm::ESCAPE}) {
        PosRoundCert x = c.Cert(f, 2, {0, 2});
        BOOST_CHECK_EQUAL(x.bitfield.size(), 1U);
        x.bitfield.push_back(0);
        BOOST_CHECK_EQUAL(c.Check(x), "bad-posround-bitfield-length");
        x.bitfield = {};
        BOOST_CHECK_EQUAL(c.Check(x), "bad-posround-bitfield-length");
    }
    {
        Committee nine;
        for (int i = 4; i < 9; ++i) {
            nine.sks.push_back(Seed((unsigned char)(10 + i)));
            nine.rc.bls.push_back(*BlsDerivePubKey(nine.sks.back()));
            nine.rc.seats.push_back(1);
        }
        nine.ctx.quorum = PosPublicQuorum(12);
        // No member of the last byte signs: the bitfield still has that byte,
        // all zero, and the certificate is accepted.
        PosRoundCert x = nine.Cert(PosRoundCertForm::QUORUM, 2, {0, 1, 2, 3});
        BOOST_REQUIRE_EQUAL(x.bitfield.size(), 2U);
        BOOST_CHECK_EQUAL(x.bitfield[1], 0);
        BOOST_CHECK_EQUAL(nine.Check(x), "ok:7");
        // The encoder sizes it so, even from a bitfield grown only to its top bit.
        PosRoundCert grown = x;
        grown.bitfield = {0x0f};
        const auto parsed = ParsePosRoundCertSolution(BuildPosRoundCertSolution(grown, 9));
        BOOST_REQUIRE(parsed);
        BOOST_CHECK(parsed->bitfield == x.bitfield);
        BOOST_CHECK_EQUAL(nine.Check(*parsed), "ok:7");
        BOOST_CHECK(PosRoundBitfield(9) == std::vector<unsigned char>(2, 0));
        BOOST_CHECK(PosRoundBitfield(8) == std::vector<unsigned char>(1, 0));
        // One byte short, or one too many: refused.
        x.bitfield.resize(1);
        BOOST_CHECK_EQUAL(nine.Check(x), "bad-posround-bitfield-length");
        x.bitfield.resize(3, 0);
        BOOST_CHECK_EQUAL(nine.Check(x), "bad-posround-bitfield-length");
    }
    // The leader signature is strict DER with a low S: its high-S twin (which
    // CPubKey::Verify accepts), a non-DER string, and a DER signature with a
    // trailing byte are refused, in both forms, before any pairing.
    for (const PosRoundCertForm f : {PosRoundCertForm::QUORUM, PosRoundCertForm::ESCAPE}) {
        PosRoundCert x = c.Cert(f, 2, {0, 2});
        const std::vector<unsigned char> low = x.leader_sig;
        BOOST_CHECK(CPubKey::CheckLowS(low));
        x.leader_sig = HighS(low);
        BOOST_CHECK(!CPubKey::CheckLowS(x.leader_sig));
        BOOST_CHECK_EQUAL(c.Check(x), "bad-posround-leader-sig-noncanonical");
        x.leader_sig = std::vector<unsigned char>(71, 0x30);
        BOOST_CHECK_EQUAL(c.Check(x), "bad-posround-leader-sig-noncanonical");
        x.leader_sig = low;
        x.leader_sig.push_back(0x01);
        BOOST_CHECK_EQUAL(c.Check(x), "bad-posround-leader-sig-noncanonical");
        // A garbage aggregate behind a non-canonical signature fails on the
        // signature: no pairing is spent on it.
        x.leader_sig = HighS(low);
        x.agg_sig = std::vector<unsigned char>(96, 0);
        BOOST_CHECK_EQUAL(c.Check(x), "bad-posround-leader-sig-noncanonical");
    }
    // A duplicate bit: two members naming one BLS key would count its seats
    // twice for one signature.
    {
        Committee d;
        d.rc.bls[3] = d.rc.bls[1];
        d.sks[3] = d.sks[1];
        BOOST_CHECK_EQUAL(d.Check(d.Cert(PosRoundCertForm::QUORUM, 2, {0, 1, 3})), "bad-posround-bitfield-duplicate");
        BOOST_CHECK_EQUAL(d.Check(d.Cert(PosRoundCertForm::QUORUM, 2, {0, 2})), "ok:5"); // the rest of that committee is fine
        // A lone bit for a key's holder that is not its canonical one is the same
        // duplicate: members 1 and 3 hold one seat each, so member 1 (the lower
        // index) is the key's holder, and a certificate may not name member 3.
        BOOST_CHECK_EQUAL(d.Check(d.Cert(PosRoundCertForm::QUORUM, 2, {0, 2, 3})), "bad-posround-bitfield-duplicate");
        BOOST_CHECK_EQUAL(d.Check(d.Cert(PosRoundCertForm::QUORUM, 2, {0, 1, 2})), "ok:6");
        BOOST_CHECK_EQUAL(d.Check(d.Cert(PosRoundCertForm::ESCAPE, 0, {3})), "bad-posround-bitfield-duplicate");
        BOOST_CHECK_EQUAL(d.Check(d.Cert(PosRoundCertForm::ESCAPE, 0, {1})), "ok:1");
    }
    // A five-seat member V and a one-seat member C registered with one key: V is
    // the canonical holder. A certificate naming C with V's signature is refused
    // even where its seats reach the quorum; the same naming V is accepted.
    {
        Committee d;
        d.rc.seats = {3, 5, 2, 1};
        d.rc.bls[3] = d.rc.bls[1];
        d.sks[3] = d.sks[1];
        BOOST_CHECK_EQUAL(d.Check(d.Cert(PosRoundCertForm::QUORUM, 2, {0, 2, 3})), "bad-posround-bitfield-duplicate");
        BOOST_CHECK_EQUAL(d.Check(d.Cert(PosRoundCertForm::QUORUM, 2, {0, 1, 2})), "ok:10");
        // A copier holding more seats than the key's registrant becomes its holder.
        d.rc.seats = {3, 1, 2, 5};
        BOOST_CHECK_EQUAL(d.Check(d.Cert(PosRoundCertForm::QUORUM, 2, {0, 1, 2})), "bad-posround-bitfield-duplicate");
        BOOST_CHECK_EQUAL(d.Check(d.Cert(PosRoundCertForm::QUORUM, 2, {0, 2, 3})), "ok:10");
    }
    // A member with no registered key.
    {
        Committee d;
        d.rc.bls[2].clear();
        BOOST_CHECK_EQUAL(d.Check(c.Cert(PosRoundCertForm::QUORUM, 2, {0, 2})), "bad-posround-member-unregistered");
    }
    // No signer at all.
    {
        PosRoundCert x = c.Cert(PosRoundCertForm::QUORUM, 2, {0, 2});
        x.bitfield = {0};
        BOOST_CHECK_EQUAL(c.Check(x), "bad-posround-bitfield-empty");
    }
    // An aggregate made over another round, over the prevote digest of this
    // round, over the valve digest, or as legacy shares of the bare block hash.
    {
        PosRoundCert x = c.Cert(PosRoundCertForm::QUORUM, 2, {0, 2});
        x.agg_sig = c.Agg({0, 2}, c.Precommit(3), BlsDomain::PRECOMMIT);
        BOOST_CHECK_EQUAL(c.Check(x), "bad-posround-agg-invalid");
        x.agg_sig = c.Agg({0, 2}, c.Prevote(2), BlsDomain::PREVOTE);
        BOOST_CHECK_EQUAL(c.Check(x), "bad-posround-agg-invalid");
        x.agg_sig = c.Agg({0, 2}, c.Precommit(2), BlsDomain::PREVOTE); // the right digest in the prevote domain
        BOOST_CHECK_EQUAL(c.Check(x), "bad-posround-agg-invalid");
        x.agg_sig = c.Agg({0, 2}, c.Valve(), BlsDomain::VALVE);
        BOOST_CHECK_EQUAL(c.Check(x), "bad-posround-agg-invalid");
        x.agg_sig = c.Agg({0, 2}, c.ctx.block, std::nullopt);
        BOOST_CHECK_EQUAL(c.Check(x), "bad-posround-agg-invalid");
        x.agg_sig = c.Agg({0}, c.Precommit(2), BlsDomain::PRECOMMIT); // one signer missing from the aggregate
        BOOST_CHECK_EQUAL(c.Check(x), "bad-posround-agg-invalid");
    }
    // A valid certificate for another chain, height, parent or block.
    {
        const PosRoundCert x = c.Cert(PosRoundCertForm::QUORUM, 2, {0, 2});
        for (int field = 0; field < 4; ++field) {
            PosRoundCertContext o = c.ctx;
            if (field == 0) o.genesis = Bytes(0x02);
            if (field == 1) o.height += 1;
            if (field == 2) o.parent = Bytes(0x42);
            if (field == 3) o.block = Bytes(0x82);
            BOOST_CHECK_EQUAL(c.Check(x, &o), "bad-posround-agg-invalid");
        }
    }

    // The escape form: one signer is enough, on a valve-eligible block, and it
    // stays the escape form whatever its seats.
    BOOST_CHECK_EQUAL(c.Check(c.Cert(PosRoundCertForm::ESCAPE, 0, {3})), "ok:1");
    BOOST_CHECK_EQUAL(c.Check(c.Cert(PosRoundCertForm::ESCAPE, 0, {0, 1, 2, 3})), "ok:7");
    {
        PosRoundCertContext o = c.ctx;
        o.valve_eligible = false;
        BOOST_CHECK_EQUAL(c.Check(c.Cert(PosRoundCertForm::ESCAPE, 0, {3}), &o), "bad-posround-escape-not-eligible");
        BOOST_CHECK_EQUAL(c.Check(c.Cert(PosRoundCertForm::ESCAPE, 0, {0, 1, 2, 3}), &o), "bad-posround-escape-not-eligible");
        // The quorum form needs no eligibility.
        BOOST_CHECK_EQUAL(c.Check(c.Cert(PosRoundCertForm::QUORUM, 2, {0, 2}), &o), "ok:5");
    }
    {
        PosRoundCert x = c.Cert(PosRoundCertForm::ESCAPE, 0, {3});
        x.bitfield = {0};
        BOOST_CHECK_EQUAL(c.Check(x), "bad-posround-bitfield-empty");
        // Escape signatures in another domain, or precommits, do not make an escape certificate.
        x = c.Cert(PosRoundCertForm::ESCAPE, 0, {0, 2});
        x.agg_sig = c.Agg({0, 2}, c.Precommit(0), BlsDomain::PRECOMMIT);
        BOOST_CHECK_EQUAL(c.Check(x), "bad-posround-agg-invalid");
        x.agg_sig = c.Agg({0, 2}, c.Valve(), BlsDomain::PRECOMMIT);
        BOOST_CHECK_EQUAL(c.Check(x), "bad-posround-agg-invalid");
        x.agg_sig = c.Agg({0, 2}, c.Valve(), std::nullopt);
        BOOST_CHECK_EQUAL(c.Check(x), "bad-posround-agg-invalid");
    }
    // Precommits presented as the escape form, and the reverse, fail.
    {
        PosRoundCert x = c.Cert(PosRoundCertForm::QUORUM, 0, {0, 2});
        x.form = PosRoundCertForm::ESCAPE;
        BOOST_CHECK_EQUAL(c.Check(x), "bad-posround-agg-invalid");
        PosRoundCert y = c.Cert(PosRoundCertForm::ESCAPE, 0, {0, 2});
        y.form = PosRoundCertForm::QUORUM;
        BOOST_CHECK_EQUAL(c.Check(y), "bad-posround-agg-invalid");
    }
}

// Every leader signing path signs with CKey::Sign, whose output is strict DER
// with a low S (libsecp256k1 signs in low-S form and serialises strict DER), so
// an honest leader's signature always meets the round forms' rule.
BOOST_AUTO_TEST_CASE(round_leader_signatures_are_canonical)
{
    for (int i = 0; i < 256; ++i) {
        CKey k;
        k.MakeNewKey(true);
        const uint256 hash = Bytes((unsigned char)i);
        std::vector<unsigned char> sig;
        BOOST_REQUIRE(k.Sign(hash, sig));
        BOOST_CHECK(CheckSignatureEncoding(sig, SCRIPT_VERIFY_DERSIG | SCRIPT_VERIFY_LOW_S | SCRIPT_NO_SIGHASH_BYTE, nullptr));
        BOOST_CHECK(!CheckSignatureEncoding(HighS(sig), SCRIPT_VERIFY_DERSIG | SCRIPT_VERIFY_LOW_S | SCRIPT_NO_SIGHASH_BYTE, nullptr));
        BOOST_CHECK(k.GetPubKey().Verify(hash, HighS(sig))); // what CheckProof alone would take
    }
}

// An adopted quorum certificate is judged by the committee its block was
// connected with (its parent's stake state), recorded and kept across a
// restart; a certificate whose signers reach the quorum only under a later
// stake state is refused.
BOOST_AUTO_TEST_CASE(round_adoption_judged_by_recorded_committee)
{
    PosRoundCommitteesResetForTesting();
    Committee c;
    CBlockHeader header;
    header.hashPrevBlock = Bytes(0x41);
    header.nTime = 1234;
    c.ctx.genesis = Params().GetConsensus().hashGenesisBlock;
    c.ctx.block = header.GetHash();
    // The committee E was connected with: seats 3, 1, 2, 1 (Q = 5).
    PosRoundCommitteeRecord at_parent;
    at_parent.height = (int)c.ctx.height;
    at_parent.parent = c.ctx.parent;
    at_parent.quorum = c.ctx.quorum;
    at_parent.bls = c.rc.bls;
    at_parent.seats = c.rc.seats;
    // A later stake state gives member 3 a second seat: members 0 and 3 then hold 5.
    PosRoundCommitteeRecord later = at_parent;
    later.seats = {3, 1, 2, 2};
    later.quorum = PosPublicQuorum(8);
    std::string reason;
    // Honest: Q under the parent's state. Accepted by the record.
    header.proof.solution = BuildPosRoundCertSolution(c.Cert(PosRoundCertForm::QUORUM, 2, {0, 2}), 4);
    BOOST_CHECK_EQUAL(PosVerifyAdoptedRoundCertificate(header, at_parent, reason), 5);
    // Q only under the later state: refused by the record, as the parent's state judges it.
    Committee y = c;
    y.rc.seats = later.seats;
    PosRoundCert late = y.Cert(PosRoundCertForm::QUORUM, 2, {0, 3});
    header.proof.solution = BuildPosRoundCertSolution(late, 4);
    BOOST_CHECK_EQUAL(PosVerifyAdoptedRoundCertificate(header, later, reason), 5);
    BOOST_CHECK_EQUAL(PosVerifyAdoptedRoundCertificate(header, at_parent, reason), -1);
    BOOST_CHECK_EQUAL(reason, "bad-posround-seats-mismatch");
    late.seats = 4;
    header.proof.solution = BuildPosRoundCertSolution(late, 4);
    BOOST_CHECK_EQUAL(PosVerifyAdoptedRoundCertificate(header, at_parent, reason), -1);
    BOOST_CHECK_EQUAL(reason, "bad-posround-quorum");
    // An escape form is never adopted this way.
    header.proof.solution = BuildPosRoundCertSolution(c.Cert(PosRoundCertForm::ESCAPE, 0, {0, 2}), 4);
    BOOST_CHECK_EQUAL(PosVerifyAdoptedRoundCertificate(header, at_parent, reason), -1);

    // The record, by parent: siblings share it (one entry however many);
    // saved with the index's flush and read back after a restart; gone once
    // its children's height is final, unless the active block there is held
    // with the escape form; always gone 1,440 heights below the newest.
    const uint256 parent = at_parent.parent;
    BOOST_CHECK(!PosRoundCommitteeOf(parent));
    for (int sibling = 0; sibling < 50; ++sibling) PosRecordRoundCommittee(at_parent);
    BOOST_CHECK_EQUAL(PosRoundCommitteesCount(), 1u);
    BOOST_CHECK(PosRoundCommitteesFlush(-1, nullptr));
    PosRoundCommitteesResetForTesting();
    const std::optional<PosRoundCommitteeRecord> back = PosRoundCommitteeOf(parent);
    BOOST_REQUIRE(back);
    BOOST_CHECK(back->bls == at_parent.bls && back->seats == at_parent.seats && back->quorum == at_parent.quorum &&
                back->parent == at_parent.parent && back->height == at_parent.height);
    // Not yet saved, an entry is lost with a crash (a connect after it records again).
    PosRoundCommitteeRecord other = at_parent;
    other.parent = Bytes(0x57);
    PosRecordRoundCommittee(other);
    PosRoundCommitteesResetForTesting();
    BOOST_CHECK(!PosRoundCommitteeOf(other.parent));
    BOOST_CHECK(PosRoundCommitteeOf(parent));
    // Final, with the active child held with the escape form: kept; without: gone.
    BOOST_CHECK(PosRoundCommitteesFlush(at_parent.height, [&](int h) { return h == at_parent.height; }));
    BOOST_CHECK(PosRoundCommitteeOf(parent));
    BOOST_CHECK(PosRoundCommitteesFlush(at_parent.height - 1, nullptr));
    BOOST_CHECK(PosRoundCommitteeOf(parent)); // not final yet
    BOOST_CHECK(PosRoundCommitteesFlush(at_parent.height, nullptr));
    BOOST_CHECK(!PosRoundCommitteeOf(parent));
    // The outer bound, with nothing final.
    PosRecordRoundCommittee(at_parent);
    PosRoundCommitteeRecord distant = at_parent;
    distant.parent = Bytes(0x55);
    distant.height = at_parent.height + 1441;
    PosRecordRoundCommittee(distant);
    BOOST_CHECK(PosRoundCommitteesFlush(-1, nullptr));
    BOOST_CHECK(!PosRoundCommitteeOf(parent));
    BOOST_CHECK(PosRoundCommitteeOf(distant.parent));
    BOOST_CHECK(PosRoundCommitteesFlush(distant.height, nullptr));
    // G4: a save that cannot be written fails the flush, and the entry stays
    // to be written by the next one (here the temporary file's name is taken
    // by a directory).
    PosRecordRoundCommittee(at_parent);
    const fs::path blocker = gArgs.GetDataDirNet() / "posroundcommittees.dat.new";
    fs::create_directories(blocker);
    BOOST_CHECK(!PosRoundCommitteesFlush(-1, nullptr));
    PosRoundCommitteesResetForTesting(); // a crash: the entry was never saved
    BOOST_CHECK(!PosRoundCommitteeOf(at_parent.parent));
    PosRecordRoundCommittee(at_parent);
    BOOST_CHECK(!PosRoundCommitteesFlush(-1, nullptr));
    fs::remove_all(blocker);
    BOOST_CHECK(PosRoundCommitteesFlush(-1, nullptr)); // still dirty: written now
    PosRoundCommitteesResetForTesting();
    BOOST_CHECK(PosRoundCommitteeOf(at_parent.parent));
    BOOST_CHECK(PosRoundCommitteesFlush(at_parent.height + 2000, nullptr));
    PosRoundCommitteesResetForTesting();
    // G11: two parents at one height (siblings, each with a child checked):
    // an entry each, both read back after a restart, and both gone once that
    // height is final (or both kept while the active block there is held
    // with the escape form).
    PosRoundCommitteeRecord sibling = at_parent;
    sibling.parent = Bytes(0x58);
    PosRecordRoundCommittee(at_parent);
    PosRecordRoundCommittee(sibling);
    BOOST_CHECK_EQUAL(PosRoundCommitteesCount(), 2u);
    BOOST_CHECK(PosRoundCommitteesFlush(-1, nullptr));
    PosRoundCommitteesResetForTesting();
    BOOST_CHECK(PosRoundCommitteeOf(at_parent.parent) && PosRoundCommitteeOf(sibling.parent));
    BOOST_CHECK(PosRoundCommitteesFlush(at_parent.height, [&](int h) { return h == at_parent.height; }));
    BOOST_CHECK_EQUAL(PosRoundCommitteesCount(), 2u);
    BOOST_CHECK(PosRoundCommitteesFlush(at_parent.height, nullptr));
    BOOST_CHECK_EQUAL(PosRoundCommitteesCount(), 0u);
    PosRoundCommitteesResetForTesting();
    BOOST_CHECK_EQUAL(PosRoundCommitteesCount(), 0u); // the prune was saved
    PosRoundCommitteesResetForTesting();
}

// The registry-bound verifier derives the committee, its seats and its quorum
// from the parent's stake state, as ConnectBlock and the certificate message do.
BOOST_AUTO_TEST_CASE(round_certificate_verified_against_registry)
{
    GlobalsGuard guard;
    g_pos_public_committee = true;
    g_pos_committee_size = 9;
    g_pos_hardening_height = 1;
    g_pos_min_stake = 0;
    StakeRegistry reg;
    std::map<std::vector<unsigned char>, std::vector<unsigned char>> sk_of; // BLS public key -> secret
    for (int i = 0; i < 12; ++i) {
        CKey k;
        k.MakeNewKey(true);
        const std::vector<unsigned char> sk = Seed((unsigned char)(40 + i));
        const std::vector<unsigned char> pk = *BlsDerivePubKey(sk);
        reg.SetStake(k.GetPubKey(), 1000 * (i + 1));
        reg.SetBls(k.GetPubKey(), pk);
        sk_of[pk] = sk;
    }
    uint256 parent_hash = Bytes(0x41);
    CBlockIndex parent;
    parent.nHeight = 49;
    parent.phashBlock = &parent_hash;
    parent.m_anchor_height = 1000;
    parent.m_anchor_hash = Bytes(0x61);
    const PosCommitteeSeats committee = PosPublicCommitteeSeats(reg, PosSeedForChild(&parent), 50);
    const int quorum = PosSlotQuorumAt(reg, 50);
    BOOST_CHECK_EQUAL(committee.total, 9);
    BOOST_CHECK_EQUAL(quorum, PosPublicQuorum(9));

    CBlockHeader header;
    header.hashPrevBlock = parent_hash;
    header.m_anchor_height = 1001;
    header.m_anchor_hash = Bytes(0x62);
    const uint256 hash = header.GetHash();
    const uint256 genesis = Params().GetConsensus().hashGenesisBlock;
    // Sign with members in bitfield order until the quorum is reached.
    const auto build = [&](PosRoundCertForm form, uint32_t round, int want_seats) {
        PosRoundCert cert;
        cert.form = form;
        cert.leader_sig = LeaderSig(hash);
        cert.round = round;
        cert.bitfield.assign((committee.members.size() + 7) / 8, 0);
        std::vector<std::vector<unsigned char>> sigs;
        const uint256 digest = form == PosRoundCertForm::QUORUM ? PosPrecommitDigest(genesis, 50, parent_hash, round, hash)
                                                                : PosValveDigest(genesis, hash);
        for (size_t i = 0; i < committee.members.size() && cert.seats < want_seats; ++i) {
            const std::vector<unsigned char> pk = reg.GetBls(committee.members[i]);
            sigs.push_back(*BlsSignIn(form == PosRoundCertForm::QUORUM ? BlsDomain::PRECOMMIT : BlsDomain::VALVE,
                                      sk_of.at(pk), Span<const unsigned char>(digest.begin(), 32)));
            PosBitfieldSet(cert.bitfield, i);
            cert.seats += committee.seats[i];
        }
        cert.agg_sig = *BlsAggregate(sigs);
        return cert;
    };
    std::string reason;
    PosRoundCertForm form{PosRoundCertForm::ESCAPE};
    header.proof.solution = BuildPosRoundCertSolution(build(PosRoundCertForm::QUORUM, 4, quorum), committee.members.size());
    const int seats = PosVerifyRoundCertificate(header, &parent, reg, reason, &form);
    BOOST_CHECK_MESSAGE(seats >= quorum, reason);
    BOOST_CHECK(form == PosRoundCertForm::QUORUM);
    // The anchor is one Bitcoin block past the parent's: not valve-eligible.
    header.proof.solution = BuildPosRoundCertSolution(build(PosRoundCertForm::ESCAPE, 0, 1), committee.members.size());
    {
        const bool anchoring = g_con_bitcoin_anchor;
        g_con_bitcoin_anchor = true;
        BOOST_CHECK_EQUAL(PosVerifyRoundCertificate(header, &parent, reg, reason, &form), -1);
        BOOST_CHECK_EQUAL(reason, "bad-posround-escape-not-eligible");
        BOOST_CHECK(form == PosRoundCertForm::ESCAPE);
        g_con_bitcoin_anchor = anchoring;
    }
    // Below the quorum.
    header.proof.solution = BuildPosRoundCertSolution(build(PosRoundCertForm::QUORUM, 4, 1), committee.members.size());
    BOOST_CHECK_EQUAL(PosVerifyRoundCertificate(header, &parent, reg, reason), -1);
    BOOST_CHECK_EQUAL(reason, "bad-posround-quorum");
    // The bitfield certificate, at a height below the round forms, keeps its
    // looseness: a trailing zero byte in its bitfield verifies as today.
    {
        CBlockHeader legacy = header;
        std::vector<std::vector<unsigned char>> shares;
        std::vector<unsigned char> bf((committee.members.size() + 7) / 8 + 1, 0);
        int legacy_seats = 0;
        for (size_t i = 0; i < committee.members.size() && legacy_seats < quorum; ++i) {
            shares.push_back(*BlsSign(sk_of.at(reg.GetBls(committee.members[i])), Span<const unsigned char>(hash.begin(), 32)));
            PosBitfieldSet(bf, i);
            legacy_seats += committee.seats[i];
        }
        legacy.proof.solution = BuildPosBlsBitfieldSolution(HighS(LeaderSig(hash)), *BlsAggregate(shares), bf, legacy_seats);
        BOOST_CHECK_EQUAL(PosVerifyBitfieldCertificate(legacy, &parent, reg, reason), legacy_seats);
    }
    // A bitfield certificate is not a round form.
    header.proof.solution = BuildPosBlsBitfieldSolution(std::vector<unsigned char>(70, 0x30), std::vector<unsigned char>(96, 0), {1}, 1);
    BOOST_CHECK_EQUAL(PosVerifyRoundCertificate(header, &parent, reg, reason), -1);
    BOOST_CHECK_EQUAL(reason, "bad-posround-malformed");
}

// Activation: the predicate, the chains' parameters, and the boundary on a
// custom chain in both directions.
BOOST_AUTO_TEST_CASE(round_certificate_activation)
{
    GlobalsGuard guard;
    const uint256 g = Bytes(0x01), other = Bytes(0x02);

    g_pos_round_certs_height = POS_ROUND_CERTS_NEVER;
    g_pos_round_certs_genesis.SetNull();
    for (int h : {0, 1, 10, 1000000, std::numeric_limits<int>::max()}) BOOST_CHECK(!PosRoundCertsActiveAt(g, h));
    // Not scheduled stays not scheduled on another genesis too, in this phase.
    g_pos_round_certs_genesis = g;
    for (int h : {0, 1, 10, 1000000}) BOOST_CHECK(!PosRoundCertsActiveAt(other, h));

    g_pos_round_certs_height = 10;
    g_pos_round_certs_genesis.SetNull();
    BOOST_CHECK(!PosRoundCertsActiveAt(g, 9));
    BOOST_CHECK(PosRoundCertsActiveAt(g, 10));
    BOOST_CHECK(PosRoundCertsActiveAt(g, 11));
    // Bound to a genesis: the height applies there; elsewhere, from the first block.
    g_pos_round_certs_genesis = g;
    BOOST_CHECK(!PosRoundCertsActiveAt(g, 9));
    BOOST_CHECK(PosRoundCertsActiveAt(g, 10));
    BOOST_CHECK(PosRoundCertsActiveAt(other, 1));
    BOOST_CHECK(PosRoundCertsActiveAt(other, 9));
    // 0: from the first block.
    g_pos_round_certs_height = 0;
    g_pos_round_certs_genesis.SetNull();
    BOOST_CHECK(PosRoundCertsActiveAt(g, 1));

    // The chains as they ship: nothing scheduled, the testnet bound to its genesis.
    {
        ArgsManager empty;
        const auto test = CreateChainParams(empty, CBaseChainParams::TESTNET);
        BOOST_CHECK_EQUAL(test->GetConsensus().pos_round_certs_height, POS_ROUND_CERTS_NEVER);
        BOOST_CHECK(test->GetConsensus().pos_round_certs_chain_genesis == test->GetConsensus().hashGenesisBlock);
        BOOST_CHECK(!test->GetConsensus().pos_round_certs_chain_genesis.IsNull());
        const auto main = CreateChainParams(empty, CBaseChainParams::SEQUENTIA);
        BOOST_CHECK_EQUAL(main->GetConsensus().pos_round_certs_height, POS_ROUND_CERTS_NEVER);
        const auto custom = CreateChainParams(empty, "elementsregtest");
        BOOST_CHECK_EQUAL(custom->GetConsensus().pos_round_certs_height, POS_ROUND_CERTS_NEVER);
        BOOST_CHECK(custom->GetConsensus().pos_round_certs_chain_genesis.IsNull());
        ArgsManager args;
        args.ForceSetArg("-con_pos_round_certs_height", "7");
        BOOST_CHECK_EQUAL(CreateChainParams(args, "elementsregtest")->GetConsensus().pos_round_certs_height, 7);
        args.ForceSetArg("-con_pos_round_certs_height", "0");
        BOOST_CHECK_EQUAL(CreateChainParams(args, "elementsregtest")->GetConsensus().pos_round_certs_height, 0);
        args.ForceSetArg("-con_pos_round_certs_height", "-1");
        BOOST_CHECK_EQUAL(CreateChainParams(args, "elementsregtest")->GetConsensus().pos_round_certs_height, POS_ROUND_CERTS_NEVER);
        // The chains whose rules are pinned refuse the option, as their other
        // consensus options; the testnet takes only a value meaning "not scheduled".
        for (const char* value : {"0", "7", "1000000"}) {
            ArgsManager pinned;
            pinned.ForceSetArg("-con_pos_round_certs_height", value);
            BOOST_CHECK_THROW(CreateChainParams(pinned, CBaseChainParams::TESTNET), std::runtime_error);
            BOOST_CHECK_THROW(CreateChainParams(pinned, CBaseChainParams::SEQUENTIA), std::runtime_error);
            BOOST_CHECK_THROW(CreateChainParams(pinned, CBaseChainParams::MAIN), std::runtime_error);
        }
        ArgsManager unscheduled;
        unscheduled.ForceSetArg("-con_pos_round_certs_height", "-1");
        BOOST_CHECK_EQUAL(CreateChainParams(unscheduled, CBaseChainParams::TESTNET)->GetConsensus().pos_round_certs_height, POS_ROUND_CERTS_NEVER);
        BOOST_CHECK_THROW(CreateChainParams(unscheduled, CBaseChainParams::SEQUENTIA), std::runtime_error);
        BOOST_CHECK_THROW(CreateChainParams(unscheduled, CBaseChainParams::MAIN), std::runtime_error);
    }
    // SelectParams mirrors the selected chain's height into the globals.
    {
        gArgs.ForceSetArg("-con_pos_round_certs_height", "12");
        SelectParams("elementsregtest");
        BOOST_CHECK_EQUAL(g_pos_round_certs_height, 12);
        BOOST_CHECK(g_pos_round_certs_genesis.IsNull());
        // Unset again: the pinned chains refuse the option even at its default.
        gArgs.LockSettings([](util::Settings& settings) { settings.forced_settings.erase("con_pos_round_certs_height"); });
        BOOST_CHECK(!gArgs.IsArgSet("-con_pos_round_certs_height"));
        SelectParams(CBaseChainParams::TESTNET);
        BOOST_CHECK_EQUAL(g_pos_round_certs_height, POS_ROUND_CERTS_NEVER);
        BOOST_CHECK(g_pos_round_certs_genesis == Params().GetConsensus().hashGenesisBlock);
        SelectParams(CBaseChainParams::MAIN);
    }
}

// The boundary as the header checks see it: at N - 1 only the bitfield
// certificate passes CheckProof and counts for fork choice, at N only the
// round forms, and with nothing scheduled the round forms pass nowhere.
BOOST_AUTO_TEST_CASE(round_certificate_activation_boundary)
{
    GlobalsGuard guard;
    g_signed_blocks = true;
    g_con_pos = true;
    g_pos_bls = true;
    g_pos_public_committee = true;
    g_con_blockheightinheader = true;
    const int N = 20;
    Consensus::Params params = Params().GetConsensus();
    params.max_block_signature_size = 100000;

    CKey leader;
    leader.MakeNewKey(true);
    const Committee c;
    const auto header_at = [&](int height, int form) {
        // form 0: bitfield certificate; 1: quorum form; 2: escape form
        CBlockHeader h;
        h.hashPrevBlock = Bytes(0x41);
        h.block_height = (uint32_t)height;
        h.proof.challenge = BuildPosBlsChallenge(leader.GetPubKey());
        std::vector<unsigned char> sig;
        BOOST_REQUIRE(leader.Sign(h.GetHash(), sig));
        if (form == 0) {
            h.proof.solution = BuildPosBlsBitfieldSolution(sig, c.Agg({0, 2}, h.GetHash(), std::nullopt), {0x05}, 5);
        } else {
            PosRoundCert cert = c.Cert(form == 1 ? PosRoundCertForm::QUORUM : PosRoundCertForm::ESCAPE, 1, {0, 2});
            cert.leader_sig = sig;
            h.proof.solution = BuildPosRoundCertSolution(cert, c.rc.bls.size());
        }
        return h;
    };
    // Both directions at the boundary.
    for (const uint256& bound : {uint256(), Params().GetConsensus().hashGenesisBlock}) {
        g_pos_round_certs_height = N;
        g_pos_round_certs_genesis = bound;
        BOOST_CHECK(CheckProof(header_at(N - 1, 0), params));
        BOOST_CHECK(!CheckProof(header_at(N - 1, 1), params));
        BOOST_CHECK(!CheckProof(header_at(N - 1, 2), params));
        BOOST_CHECK(!CheckProof(header_at(N, 0), params));
        BOOST_CHECK(CheckProof(header_at(N, 1), params));
        BOOST_CHECK(CheckProof(header_at(N, 2), params));
        BOOST_CHECK(CheckProof(header_at(N + 1, 1), params));
        // Fork choice's count reads the form of the block's own height.
        BOOST_CHECK_EQUAL(PosCertificateMembers(header_at(N - 1, 0), N - 1), 5);
        BOOST_CHECK_EQUAL(PosCertificateMembers(header_at(N - 1, 1), N - 1), 0);
        BOOST_CHECK_EQUAL(PosCertificateMembers(header_at(N, 0), N), 0);
        BOOST_CHECK_EQUAL(PosCertificateMembers(header_at(N, 1), N), 5);
        BOOST_CHECK_EQUAL(PosCertificateMembers(header_at(N, 2), N), 5);
    }
    // The legacy form keeps today's looseness: a high-S leader signature passes
    // its header check below the height and when nothing is scheduled. The round
    // forms' high-S twin is refused at the header check (and by the certificate
    // rule too: round_certificate_validity).
    {
        g_pos_round_certs_height = N;
        CBlockHeader h = header_at(N - 1, 0);
        std::vector<std::vector<unsigned char>> pushes;
        CScript::const_iterator pc = h.proof.solution.begin();
        opcodetype op;
        std::vector<unsigned char> data;
        while (h.proof.solution.GetOp(pc, op, data)) pushes.push_back(data);
        BOOST_REQUIRE_EQUAL(pushes.size(), 4U);
        h.proof.solution = BuildPosBlsBitfieldSolution(HighS(pushes[0]), pushes[1], {0x05, 0x00}, 5);
        BOOST_CHECK(CheckProof(h, params));
        g_pos_round_certs_height = POS_ROUND_CERTS_NEVER;
        BOOST_CHECK(CheckProof(h, params));
        g_pos_round_certs_height = N;
        CBlockHeader r = header_at(N, 1);
        auto rc = ParsePosRoundCertSolution(r.proof.solution);
        BOOST_REQUIRE(rc);
        BOOST_CHECK(CheckProof(r, params));
        BOOST_CHECK(!PosRoundLeaderSigRefused(r, params));
        rc->leader_sig = HighS(rc->leader_sig);
        r.proof.solution = BuildPosRoundCertSolution(*rc, c.rc.bls.size());
        // The round forms' high-S twin is refused by CheckProof itself, with its
        // reason named by CheckBlockHeader (PosRoundLeaderSigRefused).
        BOOST_CHECK(!CheckProof(r, params));
        BOOST_CHECK(PosRoundLeaderSigRefused(r, params));
        // The legacy twin above is not a round form: nothing to refuse there.
        BOOST_CHECK(!PosRoundLeaderSigRefused(h, params));
    }
    // A leader signature over another block fails the round form too.
    {
        CBlockHeader h = header_at(N, 1);
        h.hashPrevBlock = Bytes(0x42);
        BOOST_CHECK(!CheckProof(h, params));
    }
    // Not scheduled: the legacy rule at every height, as today.
    g_pos_round_certs_height = POS_ROUND_CERTS_NEVER;
    for (int h : {N - 1, N, N + 1}) {
        BOOST_CHECK(CheckProof(header_at(h, 0), params));
        BOOST_CHECK(!CheckProof(header_at(h, 1), params));
        BOOST_CHECK(!CheckProof(header_at(h, 2), params));
        BOOST_CHECK_EQUAL(PosCertificateMembers(header_at(h, 0), h), 5);
        BOOST_CHECK_EQUAL(PosCertificateMembers(header_at(h, 1), h), 0);
    }
    // A chain whose headers carry no height accepts either form at CheckProof
    // once a height is scheduled (the connect-time check holds the form to the
    // block's real height); with none scheduled, only the legacy one.
    g_con_blockheightinheader = false;
    BOOST_CHECK(CheckProof(header_at(N, 0), params));
    BOOST_CHECK(!CheckProof(header_at(N, 1), params));
    g_pos_round_certs_height = N;
    BOOST_CHECK(CheckProof(header_at(N, 0), params));
    BOOST_CHECK(CheckProof(header_at(N, 1), params));
}

namespace {
const uint256 REC_GENESIS{std::vector<unsigned char>(32, 0xee)};
fs::path RecFile() { return gArgs.GetDataDirNet() / "possigned.dat"; }
void RecFresh()
{
    fs::remove(RecFile());
    PosSigningRecordResetForTesting();
    std::string error;
    BOOST_REQUIRE(PosSigningRecordLoad(REC_GENESIS, error));
}
bool RecReload(std::string& error)
{
    PosSigningRecordResetForTesting();
    return PosSigningRecordLoad(REC_GENESIS, error);
}
std::vector<unsigned char> RecBytes()
{
    std::vector<unsigned char> b(fs::file_size(RecFile()));
    FILE* f = fsbridge::fopen(RecFile(), "rb");
    BOOST_REQUIRE(f);
    BOOST_REQUIRE_EQUAL(fread(b.data(), 1, b.size(), f), b.size());
    fclose(f);
    return b;
}
void RecWrite(const std::vector<unsigned char>& b)
{
    FILE* f = fsbridge::fopen(RecFile(), "wb");
    BOOST_REQUIRE(f);
    BOOST_REQUIRE_EQUAL(fwrite(b.data(), 1, b.size(), f), b.size());
    fclose(f);
}
CPubKey RecKey()
{
    const std::vector<unsigned char> secret(32, 0x07);
    CKey k;
    k.Set(secret.begin(), secret.end(), true);
    return k.GetPubKey();
}
PosSigningEntry RoundEntry(PosSignKind kind, int height, unsigned char parent, uint32_t round, unsigned char block)
{
    return PosSigningRoundEntryFor(kind, height, Bytes(parent), round, Bytes(block), 1000 + height, Bytes(0x60), RecKey());
}
bool SameEntry(const PosSigningEntry& a, const PosSigningEntry& b)
{
    return a.kind == b.kind && a.block_hash == b.block_hash && a.height == b.height && a.parent_hash == b.parent_hash &&
           a.round == b.round && a.anchor_height == b.anchor_height && a.anchor_hash == b.anchor_hash && a.time == b.time &&
           a.signers == b.signers && a.spends == b.spends;
}
} // namespace

// Every round-bound kind survives a restart beside the legacy kinds, in order;
// a file of legacy entries only is still today's format, byte for byte.
BOOST_AUTO_TEST_CASE(round_record_round_trip)
{
    RecFresh();
    PosSigningEntry share;
    share.kind = (uint8_t)PosSignKind::SHARE;
    share.block_hash = Bytes(0x90);
    share.height = 7;
    share.parent_hash = Bytes(0x91);
    share.anchor_height = 1007;
    share.anchor_hash = Bytes(0x92);
    share.time = 5;
    BOOST_REQUIRE(PosSigningRecordAppend(share));
    // Legacy only: the chain entry and the share, each "SGR1" | length | payload | checksum.
    {
        const std::vector<unsigned char> b = RecBytes();
        const std::string v2 = "SGR2";
        BOOST_CHECK(std::search(b.begin(), b.end(), v2.begin(), v2.end()) == b.end());
        CDataStream stream(SER_DISK, CLIENT_VERSION);
        stream << share;
        const std::vector<unsigned char> payload(UCharCast(stream.data()), UCharCast(stream.data()) + stream.size());
        const size_t tail = 4 + 4 + payload.size() + 4;
        BOOST_REQUIRE(b.size() > tail);
        BOOST_CHECK(std::equal(b.end() - tail, b.end() - tail + 4, (const unsigned char*)"SGR1"));
        uint32_t len;
        std::memcpy(&len, &b[b.size() - tail + 4], 4);
        BOOST_CHECK_EQUAL(len, payload.size());
        BOOST_CHECK(std::equal(b.end() - tail + 8, b.end() - 4, payload.begin()));
    }
    std::vector<PosSigningEntry> written{share};
    written.push_back(RoundEntry(PosSignKind::PREVOTE, 8, 0x91, 0, 0xa1));
    written.push_back(RoundEntry(PosSignKind::PRECOMMIT, 8, 0x91, 0, 0xa1));
    written.push_back(RoundEntry(PosSignKind::PREVOTE, 8, 0x91, 3, 0xa2));
    written.push_back(RoundEntry(PosSignKind::ESCAPE_SIG, 8, 0x91, 0, 0xa3));
    written.push_back(RoundEntry(PosSignKind::STORED_PROPOSAL, 8, 0x91, 0, 0xa4));
    written.push_back(RoundEntry(PosSignKind::PRECOMMIT, 9, 0xa1, 0xffffffffu - 1, 0xb1));
    // The top round is a round like any other (whether an entry has one is its kind's).
    written.push_back(RoundEntry(PosSignKind::PREVOTE, 10, 0xb1, 0xffffffffu, 0xc1));
    written.push_back(RoundEntry(PosSignKind::PRECOMMIT, 10, 0xb1, 0xffffffffu, 0xc1));
    for (size_t i = 1; i < written.size(); ++i) BOOST_REQUIRE(PosSigningRecordAppend(written[i]));
    BOOST_CHECK(written[4].round == 0 && written[5].round == 0); // kinds without a round keep none
    BOOST_CHECK_EQUAL(*PosSigningHighestRound(8, Bytes(0x91)), 3u);
    BOOST_CHECK_EQUAL(*PosSigningHighestRound(9, Bytes(0xa1)), 0xffffffffu - 1);
    BOOST_CHECK_EQUAL(*PosSigningHighestRound(10, Bytes(0xb1)), 0xffffffffu);
    BOOST_CHECK(!PosSigningHighestRound(8, Bytes(0x92)).has_value());
    BOOST_CHECK(!PosSigningHighestRound(7, Bytes(0x91)).has_value()); // a share has no round

    std::string error;
    BOOST_REQUIRE_MESSAGE(RecReload(error), error);
    const std::vector<PosSigningEntry> loaded = PosSigningRecordEntries();
    BOOST_REQUIRE_EQUAL(loaded.size(), written.size());
    for (size_t i = 0; i < written.size(); ++i) BOOST_CHECK_MESSAGE(SameEntry(loaded[i], written[i]), "entry " << i);
    BOOST_CHECK(PosSigningRecordDamage().empty());
    BOOST_CHECK_EQUAL(*PosSigningHighestRound(8, Bytes(0x91)), 3u);
    BOOST_CHECK_EQUAL(*PosSigningHighestRound(9, Bytes(0xa1)), 0xffffffffu - 1);
    BOOST_CHECK_EQUAL(*PosSigningHighestRound(10, Bytes(0xb1)), 0xffffffffu);
    BOOST_CHECK_EQUAL(loaded.back().round, 0xffffffffu);
    // A precommit and an escape signature hold their height like a share
    // (§12: across parents and for the second arm); a prevote and a stored
    // proposal do not.
    std::set<uint256> at8, at9;
    for (const PosSigningHeld& h : PosSigningHeldBlocks()) {
        if (h.height == 8) at8.insert(h.hash);
        if (h.height == 9) at9.insert(h.hash);
    }
    BOOST_CHECK(at8 == (std::set<uint256>{Bytes(0xa1), Bytes(0xa3)}));
    BOOST_CHECK(at9 == (std::set<uint256>{Bytes(0xb1)}));
    fs::remove(RecFile());
    PosSigningRecordResetForTesting();
}

// §14: a legacy share for a block at the round-certificate height counts
// nowhere; below it, it holds its height as today (and so binds the second
// arm at the round height); a precommit at the round height holds its own.
BOOST_AUTO_TEST_CASE(round_record_legacy_share_at_the_round_height)
{
    GlobalsGuard guard;
    g_pos_bls = true;
    g_pos_public_committee = true;
    g_pos_committee_size = 4;
    g_pos_round_certs_genesis = uint256();
    g_pos_round_certs_height = 8;
    RecFresh();
    PosSigningEntry share;
    share.kind = (uint8_t)PosSignKind::SHARE;
    share.parent_hash = Bytes(0x91);
    share.anchor_height = 1007;
    share.anchor_hash = Bytes(0x92);
    share.time = 5;
    share.height = 7;
    share.block_hash = Bytes(0x97);
    BOOST_REQUIRE(PosSigningRecordAppend(share));
    share.height = 8;
    share.block_hash = Bytes(0x98);
    BOOST_REQUIRE(PosSigningRecordAppend(share));
    BOOST_REQUIRE(PosSigningRecordAppend(RoundEntry(PosSignKind::PRECOMMIT, 8, 0x97, 0, 0x99)));
    std::set<uint256> held;
    for (const PosSigningHeld& h : PosSigningHeldBlocks()) held.insert(h.hash);
    BOOST_CHECK(held == (std::set<uint256>{Bytes(0x97), Bytes(0x99)}));
    // The same after a restart.
    std::string error;
    BOOST_REQUIRE_MESSAGE(RecReload(error), error);
    held.clear();
    for (const PosSigningHeld& h : PosSigningHeldBlocks()) held.insert(h.hash);
    BOOST_CHECK(held == (std::set<uint256>{Bytes(0x97), Bytes(0x99)}));
    fs::remove(RecFile());
    PosSigningRecordResetForTesting();
}

// A torn round entry is dropped as a write that never completed, wherever the
// write stopped: inside the header, inside the body, before the last checksum.
BOOST_AUTO_TEST_CASE(round_record_torn_tail)
{
    for (const size_t keep : {1, 3, 4, 20, 53, 54, 80, 120}) {
        RecFresh();
        BOOST_REQUIRE(PosSigningRecordAppend(RoundEntry(PosSignKind::PRECOMMIT, 8, 0x91, 2, 0xa1)));
        const std::vector<unsigned char> before = RecBytes();
        BOOST_REQUIRE(PosSigningRecordAppend(RoundEntry(PosSignKind::PREVOTE, 8, 0x91, 4, 0xa2)));
        std::vector<unsigned char> b = RecBytes();
        const size_t frame = b.size() - before.size();
        BOOST_REQUIRE(keep < frame);
        b.resize(before.size() + keep);
        RecWrite(b);
        std::string error;
        BOOST_REQUIRE_MESSAGE(RecReload(error), error);
        BOOST_CHECK_EQUAL(PosSigningRecordEntries().size(), 1U);
        BOOST_CHECK(PosSigningRecordDamage().empty());
        BOOST_CHECK(!PosSigningGetDamagedHold().active);
        BOOST_CHECK_EQUAL(*PosSigningHighestRound(8, Bytes(0x91)), 2u); // the torn vote never left
        // Rewritten without the torn bytes.
        BOOST_CHECK(RecBytes() == before);
    }
    fs::remove(RecFile());
    PosSigningRecordResetForTesting();
}

// A flipped byte in a round entry's body: its header is intact, so the load
// reports what and where it was; a flipped byte in its header: reported as
// untrustworthy. Either way today's behaviour follows: as the last entry it
// holds every height up to the height mark, before the last it stops the start.
BOOST_AUTO_TEST_CASE(round_record_damage_reports_header_or_not)
{
    const auto damaged_last = [](size_t offset_in_frame, bool expect_header) {
        RecFresh();
        BOOST_REQUIRE(PosSigningRecordAppend(RoundEntry(PosSignKind::PREVOTE, 8, 0x91, 2, 0xa1)));
        const size_t before = fs::file_size(RecFile());
        BOOST_REQUIRE(PosSigningRecordAppend(RoundEntry(PosSignKind::PRECOMMIT, 8, 0x91, 6, 0xa2)));
        std::vector<unsigned char> b = RecBytes();
        b[before + offset_in_frame] ^= 0x01;
        RecWrite(b);
        std::string error;
        BOOST_REQUIRE_MESSAGE(RecReload(error), error);
        const std::vector<PosSigningDamage> d = PosSigningRecordDamage();
        BOOST_REQUIRE_EQUAL(d.size(), 1U);
        BOOST_CHECK_EQUAL(d[0].header_trusted, expect_header);
        BOOST_CHECK_EQUAL(d[0].offset, before);
        BOOST_CHECK(d[0].last);
        if (expect_header) {
            BOOST_CHECK_EQUAL(d[0].kind, (uint8_t)PosSignKind::PRECOMMIT);
            BOOST_CHECK_EQUAL(d[0].height, 8);
            BOOST_CHECK(d[0].parent == Bytes(0x91));
            BOOST_REQUIRE(d[0].round);
            BOOST_CHECK_EQUAL(*d[0].round, 6u);
            BOOST_CHECK(d[0].Describe().find("kind 10 at (height 8") != std::string::npos);
            // The damaged precommit's round still counts for the highest round.
            BOOST_CHECK_EQUAL(*PosSigningHighestRound(8, Bytes(0x91)), 6u);
        } else {
            BOOST_CHECK(!d[0].round.has_value());
            BOOST_CHECK(d[0].Describe().find("header not trustworthy") != std::string::npos);
            BOOST_CHECK_EQUAL(*PosSigningHighestRound(8, Bytes(0x91)), 2u);
        }
        // Today's behaviour behind the report: the damaged last entry holds.
        BOOST_CHECK(PosSigningGetDamagedHold().active);
        BOOST_CHECK_EQUAL(PosSigningRecordEntries().size(), 2U); // the prevote and the stand-in
        BOOST_CHECK_EQUAL(PosSigningRecordEntries().back().kind, (uint8_t)PosSignKind::UNREADABLE);
    };
    damaged_last(4 + 46 + 4 + 10, /*expect_header=*/true);  // the block hash, in the body
    damaged_last(4 + 46 + 4 + 70, /*expect_header=*/true);  // the time, in the body
    damaged_last(4 + 46 + 4 + 2, /*expect_header=*/true);
    damaged_last(4 + 3, /*expect_header=*/false);           // the height, in the header
    damaged_last(4 + 1, /*expect_header=*/false);           // the kind
    damaged_last(4 + 46 + 1, /*expect_header=*/false);      // the header's checksum

    // Before the last entry: reported, then the start stops, as today.
    for (const size_t at : {size_t{4 + 46 + 4 + 10}, size_t{4 + 3}}) {
        RecFresh();
        BOOST_REQUIRE(PosSigningRecordAppend(RoundEntry(PosSignKind::PREVOTE, 8, 0x91, 5, 0xa1)));
        const size_t first = fs::file_size(RecFile());
        BOOST_REQUIRE(PosSigningRecordAppend(RoundEntry(PosSignKind::PRECOMMIT, 8, 0x91, 6, 0xa2)));
        BOOST_REQUIRE(PosSigningRecordAppend(RoundEntry(PosSignKind::PREVOTE, 9, 0xa2, 1, 0xb1)));
        std::vector<unsigned char> b = RecBytes();
        b[first + at] ^= 0x01;
        RecWrite(b);
        std::string error;
        BOOST_CHECK(!RecReload(error));
        BOOST_CHECK(error.find("is damaged at byte") != std::string::npos);
        const std::vector<PosSigningDamage> d = PosSigningRecordDamage();
        BOOST_REQUIRE_EQUAL(d.size(), 1U);
        BOOST_CHECK(!d[0].last);
        BOOST_CHECK_EQUAL(d[0].header_trusted, at > 4 + 46 + 4);
        if (d[0].header_trusted) BOOST_CHECK_EQUAL(*d[0].round, 6u);
    }

    // A damaged legacy entry has no header checksum: never trusted.
    {
        RecFresh();
        PosSigningEntry share;
        share.kind = (uint8_t)PosSignKind::SHARE;
        share.block_hash = Bytes(0x90);
        share.height = 7;
        BOOST_REQUIRE(PosSigningRecordAppend(share));
        std::vector<unsigned char> b = RecBytes();
        b[b.size() - 8] ^= 0x01; // inside the share's payload
        RecWrite(b);
        std::string error;
        BOOST_REQUIRE(RecReload(error));
        const std::vector<PosSigningDamage> d = PosSigningRecordDamage();
        BOOST_REQUIRE_EQUAL(d.size(), 1U);
        BOOST_CHECK(!d[0].header_trusted);
        BOOST_CHECK(d[0].last);
        BOOST_CHECK(PosSigningGetDamagedHold().active);
    }
    fs::remove(RecFile());
    fs::path dir = gArgs.GetDataDirNet();
    for (const auto& f : fs::directory_iterator(dir)) {
        if (fs::PathToString(f.path().filename()).rfind("possigned.dat.unreadable-", 0) == 0) fs::remove(f.path());
    }
    PosSigningRecordResetForTesting();
}

namespace {
//! Rewrite the round entry framed at `at` in `b` with another version and kind,
//! with both of its checksums made right again: what a later binary would write.
void Reframe(std::vector<unsigned char>& b, size_t at, uint8_t version, uint8_t kind)
{
    const auto sum = [](const unsigned char* p, size_t n) {
        const uint256 h = Hash(Span<const unsigned char>(p, n));
        return std::vector<unsigned char>(h.begin(), h.begin() + 4);
    };
    b[at + 4] = version;
    b[at + 5] = kind;
    const std::vector<unsigned char> hs = sum(&b[at + 4], 46);
    std::copy(hs.begin(), hs.end(), b.begin() + at + 50);
    uint32_t body;
    std::memcpy(&body, &b[at + 4 + 42], 4);
    const std::vector<unsigned char> es = sum(&b[at + 4], 46 + 4 + body);
    std::copy(es.begin(), es.end(), b.begin() + at + 54 + body);
}
} // namespace

// A round entry of a later version, or of a kind this version does not know,
// under a trustworthy header: the start is refused as a newer record, whether
// it is the last entry or not, whole or cut short, and the file is left exactly
// as it was. A version below the one written stays damage, and an entry cut
// inside its header stays torn.
BOOST_AUTO_TEST_CASE(round_record_newer_entries_refuse_the_start)
{
    // A prevote then a precommit: the size of the file after each append.
    const auto two_entries = []() {
        RecFresh();
        BOOST_REQUIRE(PosSigningRecordAppend(RoundEntry(PosSignKind::PREVOTE, 8, 0x91, 2, 0xa1)));
        const size_t a = fs::file_size(RecFile());
        BOOST_REQUIRE(PosSigningRecordAppend(RoundEntry(PosSignKind::PRECOMMIT, 8, 0x91, 2, 0xa1)));
        return std::make_pair(a, (size_t)fs::file_size(RecFile()));
    };
    struct Case {
        const char* name;
        bool last;
        uint8_t version;
        uint8_t kind;
        size_t cut; // bytes cut from the end of the file after the rewrite (0: whole)
    };
    const Case cases[] = {
        {"version 2, last", true, 2, (uint8_t)PosSignKind::PRECOMMIT, 0},
        {"version 255, last", true, 255, (uint8_t)PosSignKind::PREVOTE, 0},
        {"kind 13, last", true, 1, 13, 0},
        {"kind 3 in the round frame, last", true, 1, (uint8_t)PosSignKind::CERTIFIED, 0},
        {"version 2, before the last", false, 2, (uint8_t)PosSignKind::PREVOTE, 0},
        {"kind 200, before the last", false, 1, 200, 0},
        {"version 2, last, cut short in its body", true, 2, (uint8_t)PosSignKind::PRECOMMIT, 30},
        {"version 2, last, cut short before its checksum", true, 2, (uint8_t)PosSignKind::PRECOMMIT, 2},
    };
    for (const Case& c : cases) {
        BOOST_TEST_MESSAGE(c.name);
        const auto [end_first, end_second] = two_entries();
        std::vector<unsigned char> b = RecBytes();
        BOOST_REQUIRE_EQUAL(b.size(), end_second);
        // The prevote's frame ends at end_first; the precommit's starts there.
        const size_t precommit_at = end_first;
        size_t prevote_at = 0;
        for (size_t at = 0; at + 4 <= precommit_at; ++at) {
            if (std::memcmp(&b[at], "SGR2", 4) == 0) prevote_at = at;
        }
        BOOST_REQUIRE(prevote_at > 0 && prevote_at < precommit_at);
        Reframe(b, c.last ? precommit_at : prevote_at, c.version, c.kind);
        b.resize(b.size() - c.cut);
        RecWrite(b);
        std::string error;
        BOOST_CHECK(!RecReload(error));
        BOOST_CHECK_MESSAGE(error.find("written by a newer version of this software") != std::string::npos, error);
        BOOST_CHECK(PosSigningRecordDamage().empty());
        BOOST_CHECK(RecBytes() == b); // never rewritten
    }

    // Controls. A version below the one written, under a trustworthy header, is
    // damage as before (as the last entry: reported and held).
    {
        const auto [end_first, end_second] = two_entries();
        (void)end_second;
        std::vector<unsigned char> b = RecBytes();
        Reframe(b, end_first, 0, (uint8_t)PosSignKind::PRECOMMIT);
        RecWrite(b);
        std::string error;
        BOOST_REQUIRE_MESSAGE(RecReload(error), error);
        const std::vector<PosSigningDamage> d = PosSigningRecordDamage();
        BOOST_REQUIRE_EQUAL(d.size(), 1U);
        BOOST_CHECK(d[0].header_trusted);
        BOOST_CHECK(PosSigningGetDamagedHold().active);
    }
    // A newer entry cut inside its header cannot be read: torn, as before.
    {
        const auto [end_first, end_second] = two_entries();
        std::vector<unsigned char> b = RecBytes();
        Reframe(b, end_first, 2, (uint8_t)PosSignKind::PRECOMMIT);
        b.resize(end_first + 30);
        RecWrite(b);
        std::string error;
        BOOST_REQUIRE_MESSAGE(RecReload(error), error);
        BOOST_CHECK(PosSigningRecordDamage().empty());
        BOOST_CHECK_EQUAL(PosSigningRecordEntries().size(), 1U);
        (void)end_second;
    }
    fs::remove(RecFile());
    for (const auto& f : fs::directory_iterator(gArgs.GetDataDirNet())) {
        if (fs::PathToString(f.path().filename()).rfind("possigned.dat.unreadable-", 0) == 0) fs::remove(f.path());
    }
    PosSigningRecordResetForTesting();
}

namespace {
// The model's blocks (FZ4_evidence/model_t1.cpp, sets b3 and b4): X and Y on
// anchor a, Z on a' (a rival Bitcoin branch: incomparable with a), F on f (the
// fork block below both: comparable with every anchor).
const uint256 X = Bytes(0x10), Y = Bytes(0x20), Z = Bytes(0x30), F = Bytes(0x40);
const uint256 A = Bytes(0xa0), A2 = Bytes(0xa2), FA = Bytes(0xaf);
PosRoundBlock On(const uint256& block, uint32_t round)
{
    PosRoundBlock b;
    b.block = block;
    b.round = round;
    b.anchor_height = block == F ? 100 : 101;
    b.anchor_hash = block == F ? FA : block == Z ? A2 : A;
    return b;
}
//! The tree: f at 100; a and a' its two children at 101.
PosAnchorRelation ModelRelate(uint32_t ah, const uint256& a, uint32_t bh, const uint256& b)
{
    if (ah == bh) return a == b ? PosAnchorRelation::COMPARABLE : PosAnchorRelation::INCOMPARABLE;
    return PosAnchorRelation::COMPARABLE; // f is an ancestor of a and of a'
}
PosLockState Member(std::vector<PosRoundBlock> precommits, std::vector<PosRoundBlock> polkas)
{
    PosLockState st;
    st.precommits = std::move(precommits);
    st.polkas = std::move(polkas);
    return st;
}
bool Allowed(const PosLockState& st, const PosRoundBlock& v, uint32_t r)
{
    return PosRoundLockAllows(st, v, r, ModelRelate).verdict == PosLockVerdict::ALLOWED;
}
bool MayPrecommit(const PosLockState& st, const PosRoundBlock& v, uint32_t r)
{
    return PosRoundMayPrecommit(st, v, r, ModelRelate).verdict == PosLockVerdict::ALLOWED;
}
} // namespace

// The lock on the model's controls (run here from model_t1.cpp at K = 4, d = 0,
// three rounds; each control's first counterexample trace). For each, the step
// at which an honest member's vote is the violation is refused, and the
// trace's legal steps before it are allowed.
BOOST_AUTO_TEST_CASE(round_lock_refuses_the_model_violations)
{
    // Common prefix of every trace: in round 0 three members prevote X (a polka
    // X@0) and precommit it (X certified in round 0).
    const PosLockState fresh = Member({}, {});
    BOOST_CHECK(Allowed(fresh, On(X, 0), 0));
    BOOST_CHECK(MayPrecommit(Member({}, {On(X, 0)}), On(X, 0), 0));
    const PosLockState locked_x = Member({On(X, 0)}, {On(X, 0)});

    // "No lock" and "different anchor" (b3, 12 steps): in round 1 members
    // locked on X@0 prevote F, which is comparable with X though its anchor
    // differs. Nothing justifies it: the only polka is X's own.
    {
        const PosLockAnswer a = PosRoundLockAllows(locked_x, On(F, 1), 1, ModelRelate);
        BOOST_CHECK(a.verdict == PosLockVerdict::LOCKED);
        BOOST_CHECK(a.binding == X);
        BOOST_CHECK_EQUAL(a.binding_round, 0u);
        // Legal steps of the same trace: the unlocked member prevotes F in round
        // 1, and on F's polka of round 1 precommits it; X again is always free.
        BOOST_CHECK(Allowed(Member({}, {On(X, 0)}), On(F, 1), 1));
        BOOST_CHECK(MayPrecommit(Member({}, {On(X, 0), On(F, 1)}), On(F, 1), 1));
        BOOST_CHECK(Allowed(locked_x, On(X, 1), 1));
        // The precommit of F by a locked member is refused too (R5).
        BOOST_CHECK(PosRoundMayPrecommit(Member({On(X, 0)}, {On(X, 0), On(F, 1)}), On(F, 1), 1, ModelRelate).verdict ==
                    PosLockVerdict::LOCKED);
    }

    // "Unlock by any polka" (b3, 15 steps): in round 1 a polka for Z (anchor a',
    // incomparable with X) forms, and in round 2 members locked on X@0 prevote F
    // on its strength. Z does not justify leaving X: it is not comparable with X.
    {
        const PosLockState st = Member({On(X, 0)}, {On(X, 0), On(Z, 1)});
        BOOST_CHECK(Allowed(locked_x, On(Z, 1), 1));  // legal: Z is incomparable with X, (i)
        const PosLockAnswer a = PosRoundLockAllows(st, On(F, 2), 2, ModelRelate);
        BOOST_CHECK(a.verdict == PosLockVerdict::LOCKED);
        BOOST_CHECK(a.binding == X);
        BOOST_CHECK(Allowed(st, On(Z, 2), 2)); // Z itself is still free for it
    }

    // "Last lock only" (b4, 17 steps): members locked on X@0 prevote Z in round 1
    // (legal, (i)), two precommit Z on its polka; in round 2 a member holding
    // X@0 and Z@1 prevotes Y (anchor a, comparable with X). Its last lock, Z, is
    // incomparable with Y, but its lock on X has no justification.
    {
        BOOST_CHECK(Allowed(locked_x, On(Z, 1), 1));
        BOOST_CHECK(MayPrecommit(Member({On(X, 0)}, {On(X, 0), On(Z, 1)}), On(Z, 1), 1));
        const PosLockState st = Member({On(X, 0), On(Z, 1)}, {On(X, 0), On(Z, 1)});
        const PosLockAnswer a = PosRoundLockAllows(st, On(Y, 2), 2, ModelRelate);
        BOOST_CHECK(a.verdict == PosLockVerdict::LOCKED);
        BOOST_CHECK(a.binding == X);
        // The unlocked member's prevote of Y in round 2 is legal.
        BOOST_CHECK(Allowed(Member({}, {On(X, 0), On(Z, 1)}), On(Y, 2), 2));
        // So is the prevote of Y by a member locked on Z alone: (i).
        BOOST_CHECK(Allowed(Member({On(Z, 1)}, {On(X, 0), On(Z, 1)}), On(Y, 2), 2));
    }

    // "Older polka" (b3, 12 steps): a member precommits X in round 1 on the
    // polka of round 0. A precommit needs a polka of its own round.
    {
        const PosLockState st = Member({}, {On(X, 0)});
        const PosLockAnswer a = PosRoundMayPrecommit(st, On(X, 1), 1, ModelRelate);
        BOOST_CHECK(a.verdict == PosLockVerdict::NO_POLKA);
        BOOST_CHECK(MayPrecommit(st, On(X, 0), 0)); // the same polka in its own round
        // And the trace's round-2 precommits of F on F's round-1 polka.
        BOOST_CHECK(PosRoundMayPrecommit(Member({On(X, 1)}, {On(X, 0), On(F, 1)}), On(F, 2), 2, ModelRelate).verdict ==
                    PosLockVerdict::NO_POLKA);
    }
}

// The rest of the rule: the round range of (ii), its non-strict lower end,
// several locks, the last precommit round per block, unknown relations, and the
// undecided-anchor hold.
BOOST_AUTO_TEST_CASE(round_lock_rule_edges)
{
    const PosLockState locked_x = Member({On(X, 1)}, {On(X, 1)});
    // (ii): a polka for a block comparable with X, other than X, of a round in [1, r).
    BOOST_CHECK(Allowed(Member({On(X, 1)}, {On(X, 1), On(Y, 2)}), On(F, 3), 3));
    BOOST_CHECK(Allowed(Member({On(X, 1)}, {On(X, 1), On(F, 2)}), On(F, 3), 3));
    // Non-strict: a polka of the lock's own round for another comparable block.
    BOOST_CHECK(Allowed(Member({On(X, 1)}, {On(X, 1), On(Y, 1)}), On(Y, 2), 2));
    // Not older than the lock, not of the current round or later.
    BOOST_CHECK(!Allowed(Member({On(X, 1)}, {On(Y, 0), On(X, 1)}), On(Y, 2), 2));
    BOOST_CHECK(!Allowed(Member({On(X, 1)}, {On(X, 1), On(Y, 2)}), On(Y, 2), 2));
    BOOST_CHECK(!Allowed(Member({On(X, 1)}, {On(X, 1), On(Y, 3)}), On(Y, 2), 2));
    // Not by a polka for X itself, nor for an incomparable block.
    BOOST_CHECK(!Allowed(Member({On(X, 1)}, {On(X, 1), On(X, 2)}), On(Y, 3), 3));
    BOOST_CHECK(!Allowed(Member({On(X, 1)}, {On(X, 1), On(Z, 2)}), On(Y, 3), 3));
    // ru is the LAST precommit round for a block: X precommitted in rounds 1 and
    // 3; a polka of round 2 does not free it.
    BOOST_CHECK(!Allowed(Member({On(X, 1), On(X, 3)}, {On(Y, 2)}), On(Y, 4), 4));
    BOOST_CHECK(Allowed(Member({On(X, 1), On(X, 3)}, {On(Y, 3)}), On(Y, 4), 4));
    // Every lock is checked: X freed, Y not.
    BOOST_CHECK(!Allowed(Member({On(X, 1), On(Y, 2)}, {On(Y, 2)}), On(F, 3), 3));
    // An anchor relation the parent chain cannot answer frees nothing.
    const PosAnchorRelate unknown = [](uint32_t, const uint256&, uint32_t, const uint256&) { return PosAnchorRelation::UNKNOWN; };
    BOOST_CHECK(PosRoundLockAllows(Member({On(X, 1)}, {On(X, 1)}), On(Z, 2), 2, unknown).verdict == PosLockVerdict::LOCKED);
    BOOST_CHECK(PosRoundLockAllows(Member({On(X, 1)}, {On(Y, 1)}), On(Y, 2), 2, unknown).verdict == PosLockVerdict::LOCKED);
    BOOST_CHECK(PosRoundLockAllows(Member({}, {}), On(Z, 2), 2, unknown).verdict == PosLockVerdict::ALLOWED);
    // The undecided-anchor hold: a block signed at this height whose anchor the
    // daemon cannot judge holds every vote, the same block included.
    PosLockState held = locked_x;
    held.signed_at_height = {{X, PosAnchorStanding::STANDS}, {Z, PosAnchorStanding::UNDECIDED}};
    const PosLockAnswer h = PosRoundLockAllows(held, On(X, 2), 2, ModelRelate);
    BOOST_CHECK(h.verdict == PosLockVerdict::UNDECIDED_ANCHOR);
    BOOST_CHECK(h.binding == Z);
    held.signed_at_height = {{X, PosAnchorStanding::STANDS}, {Z, PosAnchorStanding::GONE}};
    BOOST_CHECK(Allowed(held, On(X, 2), 2));
    // A round at the top of the range.
    BOOST_CHECK(Allowed(Member({On(X, 0xfffffffdu)}, {On(Y, 0xfffffffeu)}), On(Y, 0xffffffffu), 0xffffffffu));

    // R1's two tests through an ancestor reader: a' and a above f; b at 102 above a.
    const PosAnchorAncestorReader reader = [](uint32_t h, const uint256& hash, uint32_t at) -> std::optional<uint256> {
        if (at == h) return hash;
        if (hash == Bytes(0xb0) && h == 102 && at == 101) return A;
        if ((hash == A || hash == A2 || hash == Bytes(0xb0)) && at == 100) return FA;
        return std::nullopt;
    };
    BOOST_CHECK(PosAnchorsRelate(reader, 101, A, 101, A) == PosAnchorRelation::COMPARABLE);
    BOOST_CHECK(PosAnchorsRelate(reader, 101, A, 101, A2) == PosAnchorRelation::INCOMPARABLE);
    BOOST_CHECK(PosAnchorsRelate(reader, 102, Bytes(0xb0), 101, A) == PosAnchorRelation::COMPARABLE);
    BOOST_CHECK(PosAnchorsRelate(reader, 101, A2, 102, Bytes(0xb0)) == PosAnchorRelation::INCOMPARABLE);
    BOOST_CHECK(PosAnchorsRelate(reader, 100, FA, 101, A2) == PosAnchorRelation::COMPARABLE);
    BOOST_CHECK(PosAnchorsRelate(reader, 99, Bytes(0x99), 101, A) == PosAnchorRelation::UNKNOWN);
    BOOST_CHECK(PosAnchorsRelate(nullptr, 100, FA, 101, A) == PosAnchorRelation::UNKNOWN);
}

// A committee of one: the certificate of its one seat encodes and reads back,
// at round 0 and later, and is not read as the bitfield form.
BOOST_AUTO_TEST_CASE(round_certificate_one_member)
{
    for (const uint32_t round : {0u, 3u}) {
        PosRoundCert c;
        c.form = PosRoundCertForm::QUORUM;
        CKey k;
        k.MakeNewKey(true);
        BOOST_REQUIRE(k.Sign(uint256::ONE, c.leader_sig));
        c.round = round;
        c.agg_sig.assign(96, 0x11);
        c.bitfield = PosRoundBitfield(1);
        PosBitfieldSet(c.bitfield, 0);
        c.seats = 1;
        const CScript sol = BuildPosRoundCertSolution(c, 1);
        const std::optional<PosRoundCert> back = ParsePosRoundCertSolution(sol);
        BOOST_CHECK_MESSAGE(back.has_value(), "round " << round << ": " << HexStr(sol));
        if (back) BOOST_CHECK(back->seats == 1 && back->bitfield == c.bitfield && back->round == round);
        BOOST_CHECK_MESSAGE(!ParsePosBlsBitfieldSolution(sol), "read as a bitfield certificate: " << HexStr(sol));
    }
}

// C10: the test-only round signer bypasses a member's lock; it is refused on
// the chains that matter, by the guard its RPC calls.
BOOST_AUTO_TEST_CASE(round_test_signer_refused_on_real_chains)
{
    for (const std::string& net : {CBaseChainParams::TESTNET, CBaseChainParams::SEQUENTIA, CBaseChainParams::MAIN}) {
        BOOST_CHECK_MESSAGE(!PosRoundTestSignerAllowed(net), net);
    }
    BOOST_CHECK(PosRoundTestSignerAllowed("elementsregtest"));
    BOOST_CHECK(PosRoundTestSignerAllowed("anycustomchain"));
}

// G1 (KR184): a round certificate whose parent is the tip is judged by the
// registry, that parent's state, whether its block is held or not; another
// parent's, by its committee record, and with none it is ignored. A held child
// of the tip (between a disconnect and the next ActivateBestChain) once went
// to the record, which a parent never checked before lacks: its valid
// certificate was ignored and marked seen.
BOOST_AUTO_TEST_CASE(round_certificate_judge)
{
    using J = PosCertJudge;
    BOOST_CHECK(PosCertificateJudge(true, false, false) == J::REGISTRY);
    BOOST_CHECK(PosCertificateJudge(true, true, false) == J::REGISTRY); // held, no record: still the registry
    BOOST_CHECK(PosCertificateJudge(true, true, true) == J::REGISTRY);
    BOOST_CHECK(PosCertificateJudge(false, false, true) == J::RECORD);
    BOOST_CHECK(PosCertificateJudge(false, true, true) == J::RECORD);
    BOOST_CHECK(PosCertificateJudge(false, false, false) == J::SKIP);
    BOOST_CHECK(PosCertificateJudge(false, true, false) == J::SKIP);
}

// KR190 M3: a demoted connection never earns standing again before it
// disconnects, however many are demoted (no cap on demotions: they are bounded
// by the live connections); past the known cap a connection earns none.
BOOST_AUTO_TEST_CASE(round_connection_standing)
{
    PosConnectionStanding st;
    for (int64_t id = 0; id < 4097; ++id) {
        st.Note(id);
        st.Demote(id);
    }
    BOOST_CHECK_EQUAL(st.DemotedCount(), 4097u);
    st.Note(4096); // the 4,097th, valid again
    BOOST_CHECK(!st.Known(4096));
    st.Note(0);
    BOOST_CHECK(!st.Known(0));
    st.Forget(0); // disconnected: a new connection with that id starts fresh
    st.Note(0);
    BOOST_CHECK(st.Known(0));
    PosConnectionStanding full;
    for (int64_t id = 0; id < (int64_t)PosConnectionStanding::KNOWN_CAP; ++id) full.Note(id);
    full.Note(999999);
    BOOST_CHECK(!full.Known(999999)); // closed at the cap
}

BOOST_AUTO_TEST_SUITE_END()
