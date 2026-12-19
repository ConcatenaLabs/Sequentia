// Distributed under the MIT software license, see COPYING.
#include <pos_finality_types.h>
#include <hash.h>
#include <streams.h>
#include <version.h>

namespace {
void Require(bool ok)
{
    if (!ok) throw std::ios_base::failure("invalid finality payload");
}

/** Bound every count before allocating. Shared grammar for nested and
 * standalone records, with exact consumption at the enclosing boundary. */
class Codec {
    CDataStream& stream;
    const bool reading;
    const uint256& genesis;

    template<typename T> void Field(T& v)
    {
        if (reading) stream >> v;
        else stream << v;
    }
    template<typename... Args> void Fields(Args&... args) { (Field(args), ...); }
    size_t Count(size_t n, size_t limit, size_t minimum = 0)
    {
        if (reading) n = ReadCompactSize(stream);
        Require(n <= limit && n >= minimum);
        if (!reading) WriteCompactSize(stream, n);
        return n;
    }
    void Raw(PosBytes& v, size_t len)
    {
        if (reading) {
            v.resize(len);
            stream.read(MakeWritableByteSpan(v));
        } else {
            Require(v.size() == len);
            stream.write(MakeByteSpan(v));
        }
    }
    void Bytes(PosBytes& v, size_t limit, size_t minimum = 1)
    {
        Raw(v, Count(v.size(), limit, minimum));
    }
    void Hashes(std::vector<uint256>& v, size_t limit, size_t minimum = 0)
    {
        v.resize(Count(v.size(), limit, minimum));
        for (auto& h : v) Field(h);
    }
    void Der(PosBytes& sig)
    {
        Bytes(sig, 71, 8);
        Require(IsStrictLowSEcdsaSignature(sig));
    }
    void Bits(PosMemberBits& v)
    {
        v.count = Count(v.count, MAX_POS_PUBLIC_COMMITTEE_SIZE, 1);
        Raw(v.bits, (v.count + 7) / 8);
        if (v.count % 8) Require(!(v.bits.back() >> (v.count % 8)));
    }
    void Final(PosFinalProof& p, bool archive)
    {
        Fields(p.height, p.epoch, p.block);
        if (!archive) Field(p.parent);
        Raw(p.sig, 96);
        Bits(p.signers);
        if (!archive) {
            Fields(p.chain.ancestor, p.chain.distance);
            Require(p.chain.distance <= 144);
            Hashes(p.chain.locator, 16);
        }
    }
    void Revote(PosRevote& r, int32_t* vr = nullptr)
    {
        Fields(r.height, r.scope, r.gen, r.round, r.block);
        Require(r.gen > 0);
        if (vr) {
            Field(*vr);
            Require(*vr == -1 || (*vr >= 0 && uint32_t(*vr) < r.round));
        }
        Field(r.root);
    }
    void Member(uint16_t& member)
    {
        Field(member);
        Require(member < MAX_POS_PUBLIC_COMMITTEE_SIZE);
    }
    void Cert(PosRoundCert& cert, PosBytes& witness, bool citation, bool live)
    {
        PosBytes bytes;
        if (!reading) {
            auto s = EncodePosRoundCertSolution(cert);
            bytes.assign(s.begin(), s.end());
        }
        Bytes(bytes, citation ? 400 : 1424);
        auto parsed = ParsePosRoundCertSolution(CScript(bytes.begin(), bytes.end()), true, citation);
        Require(parsed.has_value());
        cert = std::move(*parsed);
        if (!citation && cert.form == PosRoundCertForm::REVOTE_QUORUM) Require(PosCheckColdStructure(cert));
        const bool later = live && cert.form == PosRoundCertForm::QUORUM && cert.round > 0;
        Raw(witness, later ? 114 : 0);
        if (later) Require(CPubKey(witness.begin(), witness.begin() + 33).IsFullyValid());
    }
    void Citations(PosColdConflict& p, bool live)
    {
        Require(p.gen != UINT32_MAX && (p.type == 1 || p.type == 2));
        if (reading) p.citations.resize(p.type);
        Require(p.citations.size() == p.type);
        for (auto& c : p.citations) {
            Fields(c.parent, c.block);
            Cert(c.cert, c.witness, true, live);
            Require(c.cert.gen == p.gen);
        }
        if (p.type == 2) {
            const auto& a = p.citations[0];
            const auto& b = p.citations[1];
            Require(a.Key() < b.Key() && a.block != b.block);
        }
    }
    template<typename Stub> static bool Nominations(const PosEvidenceRecord& e)
    {
        try {
            auto a = PosDecode<Stub>(e.first);
            auto b = PosDecode<Stub>(e.second);
            if (a.height != e.height || b.height != e.height || a.round != b.round) return false;
            if constexpr (std::is_same_v<Stub, PosNominationStub>) {
                return a.parent == b.parent && (a.block != b.block || a.vr != b.vr);
            } else {
                return a.scope == b.scope && a.gen == b.gen && a.member == b.member &&
                       (a.block != b.block || a.vr != b.vr || a.root != b.root);
            }
        } catch (const std::ios_base::failure&) {
            return false;
        }
    }
    template<typename Page, typename KeyFn>
    void PageFields(Page& page, KeyFn key)
    {
        page.rows.resize(Count(page.rows.size(), Page::LIMIT));
        for (auto& row : page.rows) Wire(row);
        Fields(page.more_available, page.next.first, page.next.second);
        for (size_t i = 1; i < page.rows.size(); ++i) Require(key(page.rows[i-1]) < key(page.rows[i]));
        if (page.more_available) {
            Require(page.more_available == 1 && page.rows.size() == Page::LIMIT && key(page.rows.back()) < page.next);
        } else {
            Require(page.next == decltype(page.next){});
        }
    }
public:
    Codec(CDataStream& s, bool read, const uint256& chain) : stream(s), reading(read), genesis(chain) {}
    void LiveCitations(PosColdConflict& p) { Citations(p,true); }
    void Wire(PosFinalSig& v)
    {
        Fields(v.height, v.epoch, v.block, v.parent);
        Member(v.member);
        Raw(v.sig, 96);
    }
    void Wire(PosFinalProof& v) { Final(v, false); }
    void Wire(PosArchiveFinal& v) { Final(v.proof, true); }
    void Wire(PosRevoteVote& v)
    {
        Revote(v);
        Member(v.member);
        Raw(v.sig, 96);
    }
    void Wire(PosRevotePolka& v)
    {
        Revote(v);
        Raw(v.sig, 96);
        Bits(v.signers);
    }
    void Wire(PosRevoteNomination& v)
    {
        Revote(v, &v.vr);
        Member(v.member);
        Der(v.sig);
    }
    void Wire(PosNominationStub& v)
    {
        Fields(v.height, v.parent, v.round, v.block, v.vr);
        Require(v.round > 0 && (v.vr == -1 || (v.vr >= 0 && uint32_t(v.vr) < v.round)));
        Raw(v.vrf, 81);
        Der(v.sig);
    }
    void Wire(PosHeaderStub& v)
    {
        Field(v.digest);
        Der(v.sig);
    }
    void Wire(PosHeaderPair& v)
    {
        Fields(v.ev_id, v.gen, v.round);
        Raw(v.vrf, !v.gen && v.round ? 81 : 0);
        for (auto* t : {&v.first, &v.second}) {
            Field(t->parent);
            if (t == &v.second) {
                auto gen = v.gen, round = v.round;
                Fields(gen, round);
                Require(gen == v.gen && round == v.round);
            }
            Fields(t->block, t->root);
            Require(v.gen || t->root.IsNull());
            Bytes(t->bits, 125);
            Raw(t->sig, 96);
        }
    }
    void Wire(PosVote& v)
    {
        Require(v.kind == PosVoteKind::PREVOTE || v.kind == PosVoteKind::PRECOMMIT);
        Fields(v.height, v.parent, v.round, v.block);
        Member(v.member);
        Raw(v.sig, 96);
    }
    void Wire(PosEvidenceRecord& e)
    {
        Fields(e.type, e.height);
        PosBytes id;
        if (!reading) id.assign(e.staker.begin(), e.staker.end());
        Raw(id, 33);
        e.staker = CPubKey(id);
        Require(e.staker.IsFullyValid());
        Bytes(e.first, 229);
        Bytes(e.second, 229);
        Require(Hash(e.first) < Hash(e.second));
        if (e.type == 1 || e.type == 2) {
            if (e.first.size() == 170) {
                auto a = PosDecode<PosVote>(e.first);
                auto b = PosDecode<PosVote>(e.second);
                Require(a.height == e.height && b.height == e.height && a.round == b.round &&
                        a.member == b.member && a.block != b.block);
            } else {
                auto a = PosDecode<PosRevoteVote>(e.first);
                auto b = PosDecode<PosRevoteVote>(e.second);
                Require(a.height == e.height && b.height == e.height && a.round == b.round &&
                        a.gen == b.gen && a.scope == b.scope && a.member == b.member &&
                        (a.block != b.block || a.root != b.root));
            }
        } else if (e.type == 4) {
            auto a = PosDecode<PosFinalSig>(e.first);
            auto b = PosDecode<PosFinalSig>(e.second);
            Require(std::max(a.height, b.height) == e.height && a.block != b.block);
        } else {
            Require(e.type == 5);
            if (e.first.size() <= 104) {
                Require(PosDecode<PosHeaderStub>(e.first).digest != PosDecode<PosHeaderStub>(e.second).digest);
            } else {
                // Signature verification resolves overlapping nomination grammars at admission.
                Require(Nominations<PosNominationStub>(e) || Nominations<PosRevoteNomination>(e));
            }
        }
    }
    void Wire(PosArchiveEvidence& v)
    {
        v.rows.resize(Count(v.rows.size(), 32, 1));
        std::set<std::pair<CPubKey, uint32_t>> seen;
        for (size_t i = 0; i < v.rows.size(); ++i) {
            auto& e = v.rows[i];
            Wire(e);
            Require(e.type <= 2 && seen.insert(e.Identity()).second);
            if (i) Require(v.rows[i-1].Key() < e.Key());
        }
    }
    void Wire(PosColdConflict& p)
    {
        PosBytes tag{'S','E','Q','C','P'};
        auto expected = tag;
        Raw(tag, 5);
        Require(tag == expected);
        Fields(p.type, p.gen);
        Citations(p, false);
    }
    void Wire(PosConflictProof& p)
    {
        const auto start = stream.size();
        Fields(p.type, p.height, p.scope, p.gen);
        Citations(p, true);
        if (p.type == 2) {
            Require(p.refs.empty() && p.records.empty());
            Require((reading ? start - stream.size() : stream.size() - start) <= 1203);
            return;
        }
        Hashes(p.refs, 500, 1);
        for (size_t i = 1; i < p.refs.size(); ++i) Require(p.refs[i-1] < p.refs[i]);
        // The inline count is a u8, distinct from the CompactSize ref count.
        if (!reading) Require(p.records.size() <= 16);
        uint8_t inline_count = p.records.size();
        Field(inline_count);
        Require(inline_count <= 16 && inline_count <= p.refs.size());
        p.records.resize(inline_count);
        auto it = p.refs.begin();
        for (auto& e : p.records) {
            Wire(e);
            Require(e.height == p.height);
            it = std::find(it, p.refs.end(), PosEvidenceRefHash(e.staker, e.height));
            Require(it != p.refs.end());
            ++it;
        }
    }
    void Wire(PosRoundCertMsg& v)
    {
        Fields(v.height, v.parent, v.block);
        Cert(v.cert, v.witness, false, true);
    }
    void Wire(GetPosHdrsMsg& v)
    {
        Field(v.version);
        Hashes(v.locator, 16, 1);
        Field(v.stop);
    }
    void Wire(GetPosEvMsg& v)
    {
        Fields(v.from, v.to, v.cursor_height, v.cursor_id);
        Require(v.to >= v.from && v.to - v.from <= 109);
        Hashes(v.known, 512);
    }
    void Wire(GetPosConfMsg& v)
    {
        Fields(v.height, v.scope, v.min_gen, v.target, v.cursor_gen, v.cursor_root);
        Hashes(v.known, 16);
    }
    void Wire(GetPosFSigsMsg& v)
    {
        Fields(v.height, v.scope, v.filter, v.cursor_block, v.start_member);
        Require(v.start_member < MAX_POS_PUBLIC_COMMITTEE_SIZE);
        Hashes(v.known, 512);
    }
    void Wire(PosEvSync& p)
    {
        PageFields(p, [](const auto& e){ return e.Key(); });
        std::set<std::pair<CPubKey, uint32_t>> seen;
        for (const auto& e : p.rows) Require(seen.insert(e.Identity()).second);
    }
    void Wire(PosConfSync& p)
    {
        PageFields(p, [&](const auto& c){ return c.Key(genesis); });
        for (const auto& row : p.rows) {
            Require(row.height == p.rows.front().height && row.scope == p.rows.front().scope);
        }
    }
    void Wire(PosFSigSync& p)
    {
        PageFields(p, [](const auto& s){ return std::make_pair(s.block, s.member); });
        Require(p.next.second < MAX_POS_PUBLIC_COMMITTEE_SIZE);
        for (const auto& row : p.rows) Require(row.height == p.rows.front().height);
    }
};

template<typename T> struct Limits;
} // namespace

PosBytes PosCitationBytes(const PosColdConflict& proof)
{
    CDataStream s(SER_NETWORK, PROTOCOL_VERSION);
    auto copy = proof;
    Codec(s,false,{}).LiveCitations(copy);
    return {UCharCast(s.data()), UCharCast(s.data()) + s.size()};
}

template<typename T>
PosBytes PosEncode(const T& value, const uint256& genesis)
{
    CDataStream s(SER_NETWORK, PROTOCOL_VERSION);
    T copy(value);
    Codec(s, false, genesis).Wire(copy);
    Require(s.size() <= Limits<T>::tight);
    return {UCharCast(s.data()), UCharCast(s.data()) + s.size()};
}

template<typename T>
T PosDecode(Span<const unsigned char> bytes, const uint256& genesis)
{
    Require(bytes.size() <= Limits<T>::cap);
    CDataStream s(bytes, SER_NETWORK, PROTOCOL_VERSION);
    T out{};
    Codec(s, true, genesis).Wire(out);
    Require(s.empty() && bytes.size() <= Limits<T>::tight);
    return out;
}

#define POS_PAYLOAD(T, MAXIMUM, ALLOCATION, CAP) \
    namespace { template<> struct Limits<T> { \
        static constexpr size_t tight = MAXIMUM, allocation = ALLOCATION, cap = CAP; \
        static_assert(tight <= allocation && allocation <= cap); \
    }; } \
    template PosBytes PosEncode<T>(const T&, const uint256&); \
    template T PosDecode<T>(Span<const unsigned char>, const uint256&);

POS_PAYLOAD(PosVote, 170, 170, 170)
POS_PAYLOAD(PosFinalSig, 170, 170, 170)
POS_PAYLOAD(PosFinalProof, 843, 843, 850)
POS_PAYLOAD(PosRevoteNomination, 186, 187, 196)
POS_PAYLOAD(PosRevoteVote, 206, 206, 206)
POS_PAYLOAD(PosRevotePolka, 332, 332, 344)
POS_PAYLOAD(PosNominationStub, 229, 230, 230)
POS_PAYLOAD(PosHeaderStub, 104, 105, 105)
POS_PAYLOAD(PosHeaderPair, 765, 765, 765)
POS_PAYLOAD(PosEvidenceRecord, 498, 500, 512)
POS_PAYLOAD(PosColdConflict, 828, 830, 1021)
POS_PAYLOAD(PosConflictProof, 24499, 24532, 24818)
POS_PAYLOAD(PosRoundCertMsg, 1244, 1247, 1495)
POS_PAYLOAD(GetPosHdrsMsg, 549, 549, 560)
POS_PAYLOAD(GetPosEvMsg, 16431, 16431, 17408)
POS_PAYLOAD(GetPosConfMsg, 621, 621, 640)
POS_PAYLOAD(GetPosFSigsMsg, 16489, 16489, 17408)
POS_PAYLOAD(PosEvSync, 31910, 32038, 33792)
POS_PAYLOAD(PosConfSync, 196030, 196294, 204800)
POS_PAYLOAD(PosFSigSync, 42536, 42536, 45056)
POS_PAYLOAD(PosArchiveEvidence, 14465, 14465, 16375)
POS_PAYLOAD(PosArchiveFinal, 264, 264, 270)
#undef POS_PAYLOAD

uint256 PosEvidenceRecord::Id() const { return Hash(PosEncode(*this)); }

uint256 PosColdConflict::Root(const uint256& genesis, uint32_t height, const uint256& scope) const
{
    const auto& a = citations.at(0);
    if (type == VOID_PROOF) return PosConflictProofRootVoid(genesis, height, scope, gen, a.parent, a.block, a.cert.round);
    const auto& b = citations.at(1);
    return PosConflictProofRootDual(genesis, height, scope, gen, a.parent, a.block, a.cert.round, b.parent, b.block, b.cert.round);
}

bool PosCheckColdStructure(const PosRoundCert& cert, PosColdConflict* out)
{
    try {
        auto p = PosDecode<PosColdConflict>(cert.seqcp);
        if (cert.gen != p.gen + 1) return false;
        for (const auto& c : p.citations) if (cert.round <= c.cert.round) return false;
        if (out) *out = std::move(p);
        return true;
    } catch (const std::ios_base::failure&) {
        return false;
    }
}
