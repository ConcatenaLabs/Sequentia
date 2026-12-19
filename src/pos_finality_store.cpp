// Distributed under the MIT software license, see COPYING.
#include <pos_finality_store.h>
#include <hash.h>
#include <crypto/common.h>

namespace {
template<typename K> auto Key(uint8_t prefix, const K& k) { return std::make_pair(prefix, k); }

template<typename T, typename K>
std::optional<T> Load(CDBWrapper& db, const K& key)
{
    PosBytes raw;
    if (db.Read(key, raw)) return PosDecode<T>(raw);
    if (db.Exists(key)) throw dbwrapper_error("corrupt finality record");
    return std::nullopt;
}

template<typename K, typename V, typename Fn>
void Scan(CDBWrapper& db, uint8_t prefix, Fn f)
{
    std::unique_ptr<CDBIterator> it(db.NewIterator());
    for (it->Seek(prefix); it->Valid(); it->Next()) {
        uint8_t tag;
        if (!it->GetKey(tag) || tag != prefix) break;
        std::pair<uint8_t, K> k;
        V value;
        if (!it->GetKey(k) || !it->GetValue(value)) throw dbwrapper_error("corrupt finality index");
        f(k.second, value);
    }
}
auto CertKey(const uint256& block, uint32_t gen, uint32_t round)
{
    return Key('C', std::make_pair(block, std::make_pair(gen, round)));
}
PosCitation Cite(const PosRoundCertMsg& msg)
{
    PosCitation c{msg.parent, msg.block, msg.cert, msg.witness};
    c.cert.seqcp.clear();
    return c;
}
bool Known(const std::vector<uint256>& known, const uint256& hash)
{
    return std::find(known.begin(), known.end(), hash) != known.end();
}
} // namespace

namespace {
// The flat file carries these fields in separate extensions. A history
// record must be self-contained, including the election parameters.
struct CommitteeRow {
    PosRoundCommitteeRecord record;
    SERIALIZE_METHODS(CommitteeRow, obj) {
        READWRITE(obj.record, obj.record.identities, obj.record.leader_weights, obj.record.has_leader_weights,
                  obj.record.election_config_fingerprint, obj.record.has_election_config_fingerprint);
    }
};
} // namespace

bool PosFinalityStores::PutCommittee(const PosRoundCommitteeRecord& record)
{
    const auto key = Key('K', record.parent);
    if (const auto existing = Committee(record.parent)) {
        if (existing->election_config_fingerprint == record.election_config_fingerprint) return true;
    }
    return db.Write(key, CommitteeRow{record}, true);
}

std::optional<PosRoundCommitteeRecord> PosFinalityStores::Committee(const uint256& parent) const
{
    CommitteeRow row;
    const auto key = Key('K', parent);
    if (!db.Read(key, row)) {
        if (db.Exists(key)) throw dbwrapper_error("corrupt historical committee");
        return {};
    }
    if (row.record.parent != parent) throw dbwrapper_error("incorrect historical committee parent");
    return std::move(row.record);
}

bool PosFinalProofStore::Put(const PosFinalProof& proof)
{
    return db.Write(Key('F', proof.block), PosEncode(proof), true);
}
std::optional<PosFinalProof> PosFinalProofStore::Get(const uint256& hash) const
{
    return Load<PosFinalProof>(db, Key('F', hash));
}
bool PosFinalProofStore::Prune(uint32_t tip, const std::function<bool(const PosFinalProof&)>& retain)
{
    CDBBatch batch(db);
    Scan<uint256, PosBytes>(db, 'F', [&](const auto& hash, const auto& raw) {
        auto f = PosDecode<PosFinalProof>(raw);
        if (tip > uint64_t(f.height) + 1440 && !retain(f)) batch.Erase(Key('F', hash));
    });
    return db.WriteBatch(batch, true);
}

std::optional<PosRoundCertMsg> PosRevoteCertSideIndex::Best(const uint256& block, uint32_t gen, uint32_t round) const
{
    return Load<PosRoundCertMsg>(db, CertKey(block, gen, round));
}
int64_t PosRevoteCertSideIndex::Conflict(const PosCompetition& key) const
{
    int64_t value{-1};
    if (!db.Read(Key('G', key), value) && db.Exists(Key('G', key))) throw dbwrapper_error("corrupt generation");
    return value;
}

bool PosRevoteCertSideIndex::Admit(const uint256& scope, const PosRoundCertMsg& msg, int quorum,
                                  const Weight& count, const std::function<PosConflictProof(const PosRoundCertMsg&)>& witness)
{
    if (msg.cert.form == PosRoundCertForm::ESCAPE || quorum <= 0) return false;
    const PosCompetition key{msg.height, scope};
    const auto gen = msg.cert.gen;
    const auto slot = std::make_pair(key, gen);
    const auto k = CertKey(msg.block, gen, msg.cert.round);
    const auto old = Best(msg.block, gen, msg.cert.round);
    int64_t high = Conflict(key);
    const int weight = count(msg.cert);
    CDBBatch batch(db);
    bool changed = false;
    auto conflict = [&](const PosConflictProof& p) {
        if (p.height != msg.height || p.scope != scope || p.gen != gen) throw std::invalid_argument("wrong conflict scope");
        high = gen;
        batch.Write(Key('G', key), high);
        batch.Write(Key('W', slot), PosEncode(p));
        batch.Write(Key('D', p.Key(genesis).second), PosEncode(p));
        changed = true;
    };
    if (old) {
        const int prior = count(old->cert);
        if (prior < quorum) {
            if (high < gen) conflict(witness(*old));
            batch.Erase(k);
            changed = true;
        } else if (prior >= weight && (weight >= quorum || high >= gen)) {
            return false;
        }
    }
    if (weight < quorum) {
        if (high < gen) conflict(witness(msg));
    } else {
        auto first = Load<PosRoundCertMsg>(db, Key('B', slot));
        if (!first) {
            batch.Write(Key('B', slot), PosEncode(msg));
        } else if (first->block != msg.block && high < gen) {
            PosConflictProof p;
            p.height = msg.height;
            p.scope = scope;
            p.gen = gen;
            p.type = PosColdConflict::DUAL;
            p.citations = {Cite(*first), Cite(msg)};
            if (p.citations.back().Key() < p.citations.front().Key()) std::swap(p.citations[0], p.citations[1]);
            conflict(p);
        } else if (first->block == msg.block && first->cert.round == msg.cert.round) {
            batch.Write(Key('B', slot), PosEncode(msg));
        }
        batch.Write(k, PosEncode(msg));
        changed = true;
    }
    if (!changed) return false;
    batch.Write(Key('A', std::make_pair(slot, msg.block)), msg.cert.round);
    return db.WriteBatch(batch, true);
}

PosEvidenceAndConflictStore::PosEvidenceAndConflictStore(CDBWrapper& d, uint256 chain, size_t limit)
    : db(d), genesis(chain), capacity(std::min(limit, MAX_RAW))
{
    Scan<uint256, PosBytes>(db, 'H', [&](const auto& root, const auto& raw) {
        proofs.emplace(root, PosDecode<PosConflictProof>(raw));
    });
    auto keep = Protected(proofs);
    if (keep.size() > capacity || proofs.size() > 32) throw dbwrapper_error("invalid hot proof quota");
    for (const auto& pair : keep) Touch(Get(pair).value(), keep);
}

bool PosEvidenceAndConflictStore::Excluded(const PosIdentity& pair) const
{
    uint256 ordinal;
    return db.Read(Key('I', pair.first), ordinal) && db.Exists(Key('X', std::make_pair(ordinal, pair.second)));
}

std::optional<PosEvidenceRecord> PosEvidenceAndConflictStore::Get(const PosIdentity& pair) const
{
    auto pinned = Load<PosEvidenceRecord>(db, Key('P', pair));
    return pinned ? pinned : Load<PosEvidenceRecord>(db, Key('E', pair));
}

std::set<PosIdentity> PosEvidenceAndConflictStore::Protected(const std::map<uint256, PosConflictProof>& candidates) const
{
    std::set<PosIdentity> keep;
    for (const auto& item : candidates) {
        for (const auto& ref : item.second.refs) {
            PosIdentity pair;
            if (!db.Read(Key('R', ref), pair) || !Get(pair)) throw dbwrapper_error("missing protected evidence");
            keep.insert(pair);
        }
    }
    return keep;
}

void PosEvidenceAndConflictStore::Touch(const PosEvidenceRecord& e, const std::set<PosIdentity>& keep)
{
    if (!hot.count(e.Identity()) && hot.size() >= capacity) {
        auto victim = hot.end();
        for (auto it = hot.begin(); it != hot.end(); ++it) {
            if (keep.count(it->first)) continue;
            if (victim == hot.end() || it->second.used < victim->second.used ||
                (it->second.used == victim->second.used && victim->second.id < it->second.id)) victim = it;
        }
        if (victim == hot.end()) return;
        hot.erase(victim);
    }
    hot[e.Identity()] = {++clock, e.Id(), PosEncode(e)};
}

bool PosEvidenceAndConflictStore::Put(const PosEvidenceRecord& e, bool archive, int64_t peer, int64_t now,
                                      const std::optional<PosHeaderPair>& dependency)
{
    const auto pair = e.Identity();
    const auto old = Get(pair);
    // A replayed active block replaces any pin left by a disconnected branch.
    if (archive && old && old->Id() == e.Id() && db.Exists(Key('P', pair))) return true;
    if (archive && e.type > 2) return false;
    if (!archive && db.Exists(Key('P', pair))) return false;
    if (!archive && old) {
        if (!(e.Id() < old->Id())) return false;
        if (peer >= 0) {
            for (auto it = limits.begin(); it != limits.end();) {
                if (now - it->second.first >= 10) it = limits.erase(it);
                else ++it;
            }
            auto& window = limits[peer];
            if (!window.second) window.first = now;
            if (window.second >= 10) return false;
            ++window.second;
        }
    }
    const bool detached = e.type == 5 && e.first.size() <= 104;
    if (detached != bool(dependency) || (dependency && dependency->ev_id != e.Id())) return false;
    auto ref = PosEvidenceRefHash(e.staker, e.height);
    PosIdentity existing;
    if (db.Read(Key('R', ref), existing) && existing != pair) return false;
    CDBBatch batch(db);
    uint256 ordinal;
    if (!db.Read(Key('I', e.staker), ordinal)) {
        uint64_t next = 0;
        const uint8_t counter = 'N';
        if (!db.Read(counter, next) && db.Exists(counter)) return false;
        if (next == UINT64_MAX) return false;
        WriteLE64(ordinal.begin(), ++next);
        batch.Write(counter, next);
        batch.Write(Key('I', e.staker), ordinal);
        batch.Write(Key('J', ordinal), e.staker);
    }
    // Packed ordinal and height stay on disk. A lineage walk pages only
    // its 110 committees of at most 1,000 identities each.
    batch.Write(Key('X', std::make_pair(ordinal, e.height)), uint8_t{1});
    batch.Write(Key('R', ref), pair);
    if (archive) batch.Write(Key('P', pair), PosEncode(e));
    if (!old || e.Id() < old->Id()) {
        batch.Write(Key('E', pair), PosEncode(e));
        if (dependency) batch.Write(Key('T', pair), PosEncode(*dependency));
        else batch.Erase(Key('T', pair));
    }
    if (!db.WriteBatch(batch, true)) return false;
    Touch(e, Protected(proofs));
    return true;
}
bool PosEvidenceAndConflictStore::Unpin(const PosIdentity& pair)
{
    if (!db.Erase(Key('P', pair), true)) return false;
    if (auto row = Get(pair)) Touch(*row, Protected(proofs));
    return true;
}

bool PosEvidenceAndConflictStore::ValidateVoidRefs(const PosConflictProof& p, const PosRoundCommitteeRecord& c,
                                                        const std::set<CPubKey>& carry) const
{
    if (p.type != PosColdConflict::VOID_PROOF || p.citations.size() != 1 || p.refs.empty() ||
        c.height != int(p.height) || c.identities.size() != c.seats.size() || c.quorum <= 0) return false;
    const auto& bits = p.citations[0].cert.bitfield;
    if (bits.size() != (c.identities.size()+7)/8) return false;
    int total = 0, remaining = 0, smallest = MAX_POS_PUBLIC_COMMITTEE_SIZE;
    std::map<uint256, size_t> members;
    for (size_t i = 0; i < c.identities.size(); ++i) {
        if (c.seats[i] < 1 || c.seats[i] > MAX_POS_PUBLIC_COMMITTEE_SIZE - total) return false;
        total += c.seats[i];
        const auto ref = PosEvidenceRefHash(c.identities[i], p.height);
        if (!members.emplace(ref,i).second) return false;
        if (PosBitfieldTest(bits, i) && !carry.count(c.identities[i])) remaining += c.seats[i];
    }
    if (remaining < c.quorum || int(p.refs.size()) > std::min(c.quorum, total-c.quorum+1)) return false;
    for (size_t j = 0; j < p.refs.size(); ++j) {
        if (j && !(p.refs[j-1] < p.refs[j])) return false;
        const auto it = members.find(p.refs[j]);
        if (it == members.end()) return false;
        const auto i = it->second;
        if (!PosBitfieldTest(bits,i) || carry.count(c.identities[i]) || !Get({c.identities[i],p.height})) return false;
        remaining -= c.seats[i];
        smallest = std::min(smallest, c.seats[i]);
    }
    // Adding back even the lightest removed signer must restore quorum.
    return remaining < c.quorum && remaining + smallest >= c.quorum;
}

bool PosEvidenceAndConflictStore::Admit(const PosConflictProof& p, const std::function<bool(const PosCompetition&)>& active,
                                         const PosRoundCommitteeRecord& committee, const std::set<CPubKey>& carry)
{
    const auto raw = PosEncode(p);
    if (p.type == PosColdConflict::VOID_PROOF && !ValidateVoidRefs(p, committee, carry)) return false;
    const auto root = p.Key(genesis).second;
    if (proofs.count(root)) return false;
    for (const auto& ref : p.refs) {
        PosIdentity pair;
        if (!db.Read(Key('R', ref), pair) || pair.second != p.height || !Get(pair)) return false;
    }
    auto stage = proofs;
    auto local = [&](const auto& row) { return row.second.height == p.height && row.second.scope == p.scope; };
    const bool full = std::count_if(stage.begin(), stage.end(), local) >= 4;
    CDBBatch batch(db);
    if (full || stage.size() >= 32) {
        auto victim = stage.end();
        auto rank = [&](const auto& c) { return std::make_tuple(active({c.height,c.scope}), c.gen, c.height); };
        for (auto it = stage.begin(); it != stage.end(); ++it) {
            if (full && !local(*it)) continue;
            if (victim == stage.end() || rank(it->second) <= rank(victim->second)) victim = it;
        }
        if (victim == stage.end() || rank(p) < rank(victim->second) ||
            (rank(p) == rank(victim->second) && victim->first < root)) return false;
        batch.Erase(Key('H', victim->first));
        stage.erase(victim);
    }
    stage.emplace(root, p);
    const auto keep = Protected(stage);
    if (keep.size() > capacity) return false;
    batch.Write(Key('H', root), raw);
    batch.Write(Key('D', root), raw);
    const PosCompetition competition{p.height, p.scope};
    int64_t high{-1};
    if (!db.Read(Key('G', competition), high) && db.Exists(Key('G', competition))) return false;
    if (high < p.gen) batch.Write(Key('G', competition), int64_t(p.gen));
    if (!db.WriteBatch(batch, true)) return false;
    proofs.swap(stage);
    for (const auto& pair : keep) if (!hot.count(pair)) Touch(Get(pair).value(), keep);
    return true;
}

using SignatureKey = std::pair<PosCompetition, std::pair<uint256, CPubKey>>;
bool PosEvidenceAndConflictStore::AddSignature(const uint256& scope, const CPubKey& member, const PosFinalSig& sig)
{
    const SignatureKey k{{sig.height, scope}, {sig.block, member}};
    return !db.Exists(Key('S', k)) && db.Write(Key('S', k), PosEncode(sig), true);
}

PosSnapshot<PosEvSync> PosEvidenceAndConflictStore::Snapshot(const GetPosEvMsg& r,
    const std::function<bool(const PosIdentity&)>& on_lineage) const
{
    PosSnapshot<PosEvSync> out;
    if (r.to < r.from || r.to - r.from > 109) throw std::invalid_argument("evidence range");
    Scan<PosIdentity, PosBytes>(db, 'E', [&](const auto& pair, const auto&) {
        if (pair.second < r.from || pair.second > r.to || !on_lineage(pair)) return;
        const auto e = Get(pair).value();
        if (!Known(r.known, e.Id())) out.Add(e.Key(), e);
    });
    return out;
}
PosSnapshot<PosConfSync> PosEvidenceAndConflictStore::Snapshot(const GetPosConfMsg& r) const
{
    PosSnapshot<PosConfSync> out;
    Scan<uint256, PosBytes>(db, 'D', [&](const auto& root, const auto& raw) {
        if ((!r.target.IsNull() && root != r.target) || Known(r.known, root)) return;
        auto p = PosDecode<PosConflictProof>(raw);
        if (p.height == r.height && p.scope == r.scope && p.gen >= r.min_gen) out.Add({p.gen, root}, p);
    });
    return out;
}
PosSnapshot<PosFSigSync> PosEvidenceAndConflictStore::Snapshot(const GetPosFSigsMsg& r) const
{
    PosSnapshot<PosFSigSync> out;
    Scan<SignatureKey, PosBytes>(db, 'S', [&](const auto& k, const auto& raw) {
        if (k.first != PosCompetition{r.height, r.scope} || (!r.filter.IsNull() && k.second.first != r.filter) ||
            Known(r.known, Hash(raw))) return;
        auto sig = PosDecode<PosFinalSig>(raw);
        out.Add({sig.block, sig.member}, sig);
    });
    return out;
}
