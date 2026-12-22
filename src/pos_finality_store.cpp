// Distributed under the MIT software license, see COPYING.
#include <pos_finality_store.h>
#include <chain.h>
#include <unordered_set>
#include <hash.h>
#include <util/time.h>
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
using KnownSet = std::unordered_set<uint256,SaltedTxidHasher>;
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
    CDBBatch batch(db);
    if (!db.Exists(Key('t',proof.block))) batch.Write(Key('t',proof.block),GetTimeSeconds());
    batch.Write(Key('F',proof.block),PosEncode(proof));
    if (!db.WriteBatch(batch,true)) return false;
    ++revision;
    last_put.emplace(revision,PosFinalProofEntry{proof.block,proof.height,proof.epoch});
    if (entries) {
        try {
            (*entries)[proof.block] = {proof.height,proof.epoch};
        } catch (...) {
            entries.reset();
            throw;
        }
    }
    return true;
}
std::optional<PosFinalProof> PosFinalProofStore::Get(const uint256& hash) const
{
    return Load<PosFinalProof>(db, Key('F', hash));
}
bool PosFinalProofStore::Prune(uint32_t tip, const std::function<bool(const PosFinalProofEntry&)>& retain)
{
    LoadCache();
    CDBBatch batch(db);
    std::vector<uint256> removed;
    for (const auto& [hash,at] : *entries) {
        if (tip > uint64_t(at.height) + 1440 && !retain({hash,at.height,at.epoch})) {
            batch.Erase(Key('F',hash));
            removed.push_back(hash);
        }
    }
    if (removed.empty()) return true;
    if (!db.WriteBatch(batch, true)) return false;
    for (const auto& hash : removed) entries->erase(hash);
    last_put.reset();
    ++revision;
    return true;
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

bool PosRevoteCertSideIndex::Admit(const uint256& scope, const PosRoundCertMsg& msg, const PosRoundCommitteeRecord& committee,
                                  const Weight& count, const std::function<PosConflictProof(const PosRoundCertMsg&)>& witness,
                                  const std::set<CPubKey>& carry, const PosActiveCompetition& active)
{
    const int quorum = committee.quorum;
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
    bool admitted_incoming = false;
    std::optional<PosConflictProof> conflict;
    auto voided = [&](const PosRoundCertMsg& variant) {
        high = gen;
        if (gen != UINT32_MAX) conflict = witness(variant);
        else batch.Write(Key('G', key), high);
        changed = true;
    };
    if (old) {
        const int prior = count(old->cert);
        if (prior < quorum) {
            if (high < gen) {
                voided(*old);
                admitted_incoming = weight < quorum && PosEncode(*old) == PosEncode(msg);
            }
            batch.Erase(k);
            changed = true;
        } else if (prior >= weight && (weight >= quorum || high >= gen)) {
            return false;
        }
    }
    if (weight < quorum) {
        if (high < gen) {
            voided(msg);
            admitted_incoming = true;
        }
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
            if (gen == UINT32_MAX) batch.Write(Key('G', key), int64_t(gen));
            else conflict = std::move(p);
        } else if (first->block == msg.block && first->cert.round == msg.cert.round) {
            batch.Write(Key('B', slot), PosEncode(msg));
        }
        batch.Write(k, PosEncode(msg));
        changed = admitted_incoming = true;
    }
    if (!changed) return false;
    if (admitted_incoming) batch.Write(Key('A', std::make_pair(slot, msg.block)), msg.cert.round);
    if (conflict) {
        if (conflict->height != msg.height || conflict->scope != scope || conflict->gen != gen) return false;
        batch.Write(Key('W', slot), PosEncode(*conflict));
        return evidence.Admit(batch, *conflict, active, committee, carry) && admitted_incoming;
    }
    return db.WriteBatch(batch, true) && admitted_incoming;
}

PosEvidenceAndConflictStore::PosEvidenceAndConflictStore(CDBWrapper& d, uint256 chain, size_t limit)
    : db(d), genesis(chain), capacity(std::min(limit, MAX_RAW))
{
    Scan<uint256, PosBytes>(db, 'H', [&](const auto& root, const auto& raw) {
        proofs.emplace(root, PosDecode<PosConflictProof>(raw));
    });
    std::map<PosCompetition, size_t> counts;
    for (const auto& [root, proof] : proofs) {
        if (++counts[{proof.height,proof.scope}] > 4) throw dbwrapper_error("invalid scope proof quota");
        for (const auto& ref : proof.refs) ++protected_refs[ref];
    }
    if (protected_refs.size() > capacity || proofs.size() > 32) throw dbwrapper_error("invalid hot proof quota");
    for (const auto& [ref, count] : protected_refs) {
        PosIdentity pair;
        if (!db.Read(Key('R',ref),pair) || PosEvidenceRefHash(pair.first,pair.second) != ref)
            throw dbwrapper_error("missing protected reference");
        const auto row = Get(pair);
        if (!row) throw dbwrapper_error("missing protected evidence");
        Touch(*row);
    }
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

void PosEvidenceAndConflictStore::Touch(const PosEvidenceRecord& e)
{
    const auto ref = PosEvidenceRefHash(e.staker, e.height);
    auto it = hot.find(ref);
    if (it != hot.end()) {
        if (it->second.position != lru.end()) lru.erase(it->second.position);
    } else if (hot.size() >= capacity) {
        if (lru.empty()) return;
        hot.erase(lru.front());
        lru.pop_front();
    }
    auto position = lru.end();
    if (!protected_refs.count(ref)) position = lru.insert(lru.end(), ref);
    hot.insert_or_assign(ref, Resident{position, PosEncode(e)});
}

bool PosEvidenceAndConflictStore::Put(const PosEvidenceRecord& e, bool archive, const std::string& peer_key, int64_t now,
                                      const std::optional<PosHeaderPair>& dependency, const uint256& block)
{
    const auto pair = e.Identity();
    const bool detached = e.type == 5 && e.first.size() <= 104;
    if (detached != bool(dependency) || (dependency && dependency->ev_id != e.Id())) return false;
    const auto ref = PosEvidenceRefHash(e.staker, e.height);
    PosIdentity existing;
    if (db.Read(Key('R', ref), existing) ? existing != pair : db.Exists(Key('R', ref))) return false;
    if (archive && e.type > 2) return false;
    if (!archive && db.Exists(Key('P', pair))) return false;
    const auto old = Load<PosEvidenceRecord>(db, Key('E',pair));
    const bool replacement = !archive && old.has_value();
    if (replacement) {
        if (peer_key.empty() || !(e.Id() < old->Id())) return false;
        if (limits.size() >= 4096) {
            for (auto it = limits.begin(); it != limits.end();) {
                if (now - it->second >= 10) it = limits.erase(it);
                else ++it;
            }
        }
        const auto it = limits.find(peer_key);
        if ((it != limits.end() && now - it->second < 10) || limits.size() >= 4096) return false;
    }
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
    if (archive) {
        batch.Write(Key('P', pair), PosEncode(e));
        batch.Write(Key('U', pair), block);
        batch.Write(Key('Y', std::make_pair(block, pair)), PosEncode(e));
    }
    if (!old || e.Id() < old->Id()) {
        batch.Write(Key('E', pair), PosEncode(e));
        if (dependency) batch.Write(Key('T', pair), PosEncode(*dependency));
        else batch.Erase(Key('T', pair));
    }
    if (!db.WriteBatch(batch, true)) return false;
    if (replacement) limits[peer_key] = now;
    Touch(e);
    return true;
}
bool PosEvidenceAndConflictStore::Unpin(const PosIdentity& pair)
{
    CDBBatch batch(db);
    batch.Erase(Key('P', pair));
    batch.Erase(Key('U', pair));
    if (!db.WriteBatch(batch, true)) return false;
    if (auto row = Get(pair)) Touch(*row);
    return true;
}

bool PosEvidenceAndConflictStore::ReconcilePins(const CChain& chain)
{
    // The coins tip can lag either a connect or a disconnect. Retain the
    // archived bytes by block so both directions are recoverable after pruning.
    std::map<PosIdentity, uint256> expected;
    for (auto* p = chain.Tip(); p && PosFinalityActiveAt(p->nHeight); p = p->pprev) {
        for (const auto& pair : p->pos_archived_pairs) expected.emplace(pair,p->GetBlockHash());
    }
    std::vector<PosIdentity> stale;
    Scan<PosIdentity, PosBytes>(db, 'P', [&](const auto& pair, const auto&) {
        auto it = expected.find(pair);
        uint256 block;
        if (it == expected.end()) stale.push_back(pair);
        else if (db.Read(Key('U',pair),block) && block == it->second) expected.erase(it);
    });
    for (const auto& pair : stale) if (!Unpin(pair)) return false;
    for (const auto& [pair, block] : expected) {
        auto e = Load<PosEvidenceRecord>(db,Key('Y',std::make_pair(block,pair)));
        if (!e || e->Identity() != pair || !Put(*e,true,{},0,{},block)) return false;
    }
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
    CDBBatch batch(db);
    return Admit(batch,p,active,committee,carry);
}

bool PosEvidenceAndConflictStore::Admit(CDBBatch& batch, const PosConflictProof& p, const PosActiveCompetition& active,
                                        const PosRoundCommitteeRecord& committee, const std::set<CPubKey>& carry)
{
    if (p.gen == UINT32_MAX) return false;
    const auto raw = PosEncode(p);
    if (p.type == PosColdConflict::VOID_PROOF && !ValidateVoidRefs(p, committee, carry)) return false;
    const auto root = p.Key(genesis).second;
    const auto prior = Load<PosConflictProof>(db,Key('D',root));
    if (prior) {
        const auto a = PosCitationBytes(p), b = PosCitationBytes(*prior);
        if (a.size() > b.size() || (a.size() == b.size() && !(a < b))) return false;
    }
    std::map<uint256, PosEvidenceRecord> pinned;
    for (const auto& ref : p.refs) {
        PosIdentity pair;
        if (!db.Read(Key('R', ref), pair) || pair.second != p.height ||
            PosEvidenceRefHash(pair.first,pair.second) != ref) return false;
        auto e = Get(pair);
        if (!e || e->Identity() != pair) return false;
        pinned.emplace(ref,std::move(*e));
    }
    auto stage = proofs;
    auto local = [&](const auto& row) { return row.second.height == p.height && row.second.scope == p.scope; };
    const bool full = std::count_if(stage.begin(), stage.end(), local) >= 4;
    std::vector<uint256> removed;
    if (stage.count(root)) {
        removed = stage.at(root).refs;
        stage.erase(root);
    } else if (full || stage.size() >= 32) {
        auto victim = stage.end();
        auto rank = [&](const auto& c) { return std::make_tuple(active({c.height,c.scope}), c.gen, c.height); };
        for (auto it = stage.begin(); it != stage.end(); ++it) {
            if (full && !local(*it)) continue;
            if (victim == stage.end() || rank(it->second) <= rank(victim->second)) victim = it;
        }
        if (victim == stage.end() || rank(p) < rank(victim->second) ||
            (rank(p) == rank(victim->second) && victim->first < root)) return false;
        batch.Erase(Key('H', victim->first));
        removed = victim->second.refs;
        stage.erase(victim);
    }
    stage.emplace(root, p);
    size_t required = protected_refs.size();
    for (const auto& ref : removed) {
        if (protected_refs.at(ref) == 1 && !pinned.count(ref)) --required;
    }
    for (const auto& ref : p.refs) if (!protected_refs.count(ref)) ++required;
    if (required > capacity) return false;
    batch.Write(Key('H', root), raw);
    batch.Write(Key('D', root), raw);
    const PosCompetition competition{p.height, p.scope};
    int64_t high{-1};
    if (!db.Read(Key('G', competition), high) && db.Exists(Key('G', competition))) return false;
    if (high < p.gen) {
        // A verified conflict received before its individual variants still
        // supplies durable candidate identities, including a lone void.
        for (const auto& x : p.citations) {
            batch.Write(Key('A',std::make_pair(std::make_pair(competition,p.gen),x.block)),x.cert.round);
        }
        batch.Write(Key('G', competition), int64_t(p.gen));
    }
    if (!db.WriteBatch(batch, true)) return false;
    proofs.swap(stage);
    for (const auto& ref : removed) {
        if (--protected_refs.at(ref) == 0) {
            protected_refs.erase(ref);
            hot.at(ref).position = lru.insert(lru.end(),ref);
        }
    }
    // Protect resident rows before fetching any missing ones into a full cache.
    for (const auto& ref : p.refs) {
        if (++protected_refs[ref] == 1 && hot.count(ref)) {
            lru.erase(hot.at(ref).position);
            hot.at(ref).position = lru.end();
        }
    }
    for (const auto& [ref, e] : pinned) if (!hot.count(ref)) Touch(e);
    return true;
}

using SignatureKey = std::pair<PosCompetition, std::pair<uint256, CPubKey>>;
bool PosEvidenceAndConflictStore::AddSignature(const uint256& scope, const CPubKey& member, const PosFinalSig& sig)
{
    const SignatureKey k{{sig.height, scope}, {sig.block, member}};
    return !db.Exists(Key('S', k)) && db.Write(Key('S', k), PosEncode(sig), true);
}

PosSnapshot<PosEvSync> PosEvidenceAndConflictStore::Snapshot(const GetPosEvMsg& r,
    const std::function<bool(const PosIdentity&)>& on_lineage, size_t limit) const
{
    PosSnapshot<PosEvSync> out(limit);
    const KnownSet known(r.known.begin(),r.known.end());
    if (r.to < r.from || r.to - r.from > 109) throw std::invalid_argument("evidence range");
    Scan<PosIdentity, PosBytes>(db, 'E', [&](const auto& pair, const auto&) {
        if (pair.second < r.from || pair.second > r.to || !on_lineage(pair)) return;
        const auto e = Get(pair).value();
        if (!known.count(e.Id())) out.Add(e.Key(), e);
    });
    return out;
}
PosSnapshot<PosConfSync> PosEvidenceAndConflictStore::Snapshot(const GetPosConfMsg& r, size_t limit) const
{
    PosSnapshot<PosConfSync> out(limit);
    const KnownSet known(r.known.begin(),r.known.end());
    Scan<uint256, PosBytes>(db, 'D', [&](const auto& root, const auto& raw) {
        if ((!r.target.IsNull() && root != r.target) || known.count(root)) return;
        auto p = PosDecode<PosConflictProof>(raw);
        if (p.height == r.height && p.scope == r.scope && p.gen >= r.min_gen) out.Add({p.gen, root}, p);
    });
    return out;
}
PosSnapshot<PosFSigSync> PosEvidenceAndConflictStore::Snapshot(const GetPosFSigsMsg& r, size_t limit) const
{
    PosSnapshot<PosFSigSync> out(limit);
    const KnownSet known(r.known.begin(),r.known.end());
    const auto prefix = Key('S',PosCompetition{r.height,r.scope});
    std::unique_ptr<CDBIterator> it(db.NewIterator());
    for (it->Seek(prefix);it->Valid();it->Next()) {
        std::pair<uint8_t,SignatureKey> k;
        PosBytes raw;
        if (!it->GetKey(k) || Key(k.first,k.second.first) != prefix) break;
        if (!r.filter.IsNull() && k.second.second.first != r.filter) continue;
        if (!it->GetValue(raw)) throw dbwrapper_error("corrupt signature");
        if (known.count(Hash(raw))) continue;
        auto sig = PosDecode<PosFinalSig>(raw);
        out.Add({sig.block, sig.member}, sig);
    }
    return out;
}

void PosFinalProofStore::LoadCache() const
{
    if (entries) return;
    std::map<uint256,Position> loaded;
    Scan<uint256,PosBytes>(db,'F',[&](const auto& hash,const auto& raw) {
        const auto proof = PosDecode<PosFinalProof>(raw);
        if (proof.block != hash) throw dbwrapper_error("incorrect proof index");
        loaded.emplace(hash,Position{proof.height,proof.epoch});
    });
    entries = std::move(loaded);
}

void PosFinalProofStore::ForEach(const std::function<void(const PosFinalProofEntry&)>& visit) const
{
    LoadCache();
    for (const auto& [hash,at] : *entries) visit({hash,at.height,at.epoch});
}
