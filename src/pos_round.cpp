// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pos_round.h>

#include <hash.h>
#include <util/strencodings.h>
#include <pos.h>
#include <streams.h>
#include <version.h>

#include <algorithm>
#include <limits>

uint256 PosVote::Digest(const uint256& genesis) const
{
    switch (kind) {
    case PosVoteKind::PREVOTE: return PosPrevoteDigest(genesis, height, parent, round, block);
    case PosVoteKind::PRECOMMIT: return PosPrecommitDigest(genesis, height, parent, round, block);
    case PosVoteKind::VALVE: return PosValveDigest(genesis, block);
    }
    return uint256();
}

BlsDomain PosVote::Domain() const
{
    switch (kind) {
    case PosVoteKind::PREVOTE: return BlsDomain::PREVOTE;
    case PosVoteKind::PRECOMMIT: return BlsDomain::PRECOMMIT;
    case PosVoteKind::VALVE: return BlsDomain::VALVE;
    }
    return BlsDomain::PREVOTE;
}

uint256 PosVote::Id() const
{
    CHashWriter hw(SER_NETWORK, PROTOCOL_VERSION);
    hw << (uint8_t)kind << *this;
    return hw.GetHash();
}

bool PosVote::SameSigned(const PosVote& o) const
{
    return kind == o.kind && height == o.height && parent == o.parent && round == o.round && block == o.block && sig == o.sig;
}

std::optional<size_t> PosRoundCommitteeView::CanonicalHolder(const std::vector<unsigned char>& key) const
{
    std::optional<size_t> best;
    for (size_t i = 0; i < bls.size() && i < seats.size(); ++i) {
        if (bls[i] != key) continue;
        if (!best || seats[i] > seats[*best]) best = i; // ties keep the lowest index
    }
    return best;
}

bool PosRoundBook::GlobalSpent(int64_t now_ms)
{
    while (!m_failed.empty() && m_failed.front() <= now_ms - 1000) m_failed.pop_front();
    return m_failed.size() >= FAILED_PER_SECOND;
}

bool PosRoundBook::MayVerify(int64_t peer, int64_t addr, bool known, int64_t now_ms, bool& cut, bool& spent, bool recent)
{
    cut = false;
    spent = false;
    while (!m_failed.empty() && m_failed.front() <= now_ms - 1000) m_failed.pop_front();
    // The share, per connection and per address: a reconnect does not refill it.
    for (auto* m : {&m_failed_peer, &m_failed_addr}) {
        const int64_t who = m == &m_failed_peer ? peer : addr;
        if (m == &m_failed_addr && addr < 0) continue;
        auto it = m->find(who);
        if (it == m->end()) continue;
        while (!it->second.empty() && it->second.front() <= now_ms - FAILED_PEER_WINDOW_MS) it->second.pop_front();
        if (it->second.empty()) {
            m->erase(it);
        } else if (it->second.size() >= FAILED_PER_PEER) {
            cut = true; // its share is spent
            return false;
        }
    }
    while (!m_failed_strangers.empty() && m_failed_strangers.front() <= now_ms - 1000) m_failed_strangers.pop_front();
    // A peer with a valid message in the last minute does not wait for either
    // half: each such peer can cost the node one failure, then loses the
    // bypass and its address's standing.
    if (recent && known) return true;
    // The node's budget is spent: an unknown peer is cut, a known one waits.
    // Strangers have half of it: past that, a stranger is cut, while a known
    // peer still verifies until known peers' own failures fill the rest.
    if (!known && m_failed_strangers.size() >= FAILED_STRANGERS_PER_SECOND) {
        cut = true;
        return false;
    }
    if (m_failed.size() >= FAILED_PER_SECOND) {
        cut = !known;
        spent = known;
        return false;
    }
    return true;
}

PosRoundBook::Budget PosRoundBook::Charge(int64_t peer, int64_t addr, bool known, int64_t now_ms)
{
    bool cut = false, spent = false;
    if (MayVerify(peer, addr, known, now_ms, cut, spent)) return Budget::OK;
    return cut ? Budget::CUT : Budget::SPENT;
}

void PosRoundBook::NoteFailure(int64_t peer, int64_t addr, bool known, int64_t now_ms)
{
    m_failed.push_back(now_ms);
    if (!known) m_failed_strangers.push_back(now_ms);
    m_failed_peer[peer].push_back(now_ms);
    if (addr >= 0) m_failed_addr[addr].push_back(now_ms);
}

size_t PosRoundBook::FailedLastSecond(int64_t now_ms)
{
    while (!m_failed.empty() && m_failed.front() <= now_ms - 1000) m_failed.pop_front();
    return m_failed.size();
}

void PosRoundBook::PopWaiting(std::map<int64_t, std::deque<Waiting>>::iterator it, bool front)
{
    const Waiting& w = front ? it->second.front() : it->second.back();
    auto k = m_waiting_by_key.find(QueueKey(w.peer, w.addr));
    if (k != m_waiting_by_key.end() && --k->second == 0) m_waiting_by_key.erase(k);
    --m_waiting_total;
    if (front) it->second.pop_front(); else it->second.pop_back();
    if (it->second.empty()) m_waiting.erase(it);
}

std::vector<PosRoundBook::Waiting> PosRoundBook::TakeDiscarded()
{
    std::vector<Waiting> out;
    out.swap(m_discarded);
    return out;
}

PosRoundBook::Verdict PosRoundBook::Admit(const PosVote& vote, int64_t peer, bool known, bool fetched, int64_t now_ms, int64_t addr,
                                          std::optional<std::tuple<uint32_t, uint256, uint32_t, uint8_t>> origin, bool recent,
                                          bool own)
{
    bool spent = false;
    const Verdict v = AdmitInner(vote, peer, known, fetched, now_ms, addr, spent, recent, own);
    if (!spent) return v;
    // A known peer's vote waits for the budget, within the bounds: per
    // connection, and per address across its connections.
    const int64_t key = QueueKey(peer, addr);
    const size_t mine = m_waiting_by_key.count(key) ? m_waiting_by_key.at(key) : 0;
    if (mine >= WAITING_PER_PEER || (m_waiting.count(peer) && m_waiting.at(peer).size() >= WAITING_PER_PEER)) return Verdict::DROP;
    if (m_waiting_total >= WAITING_TOTAL) {
        // Full: the place is taken from the tail of the longest address's
        // queue, unless the newcomer's own is the longest. Among addresses tied
        // for the longest, from the one whose newest entry is newest: an
        // address that has been waiting is not the one pushed out.
        size_t most = mine;
        for (const auto& [k, n] : m_waiting_by_key) most = std::max(most, n);
        if (most == mine) return Verdict::DROP;
        auto victim = m_waiting.end();
        for (auto it = m_waiting.begin(); it != m_waiting.end(); ++it) {
            if (it->second.empty()) continue;
            const Waiting& last = it->second.back();
            const int64_t k = QueueKey(last.peer, last.addr);
            if (k == key || m_waiting_by_key.at(k) != most) continue;
            if (victim == m_waiting.end() || last.at > victim->second.back().at) victim = it;
        }
        if (victim == m_waiting.end()) return Verdict::DROP;
        m_discarded.push_back(victim->second.back());
        PopWaiting(victim, /*front=*/false);
    }
    m_waiting[peer].push_back(Waiting{vote, peer, known, fetched, addr, origin, now_ms});
    ++m_waiting_by_key[key];
    ++m_waiting_total;
    return Verdict::QUEUED;
}

std::vector<std::pair<PosRoundBook::Waiting, PosRoundBook::Verdict>> PosRoundBook::DrainWaiting(
    int64_t now_ms, const std::function<bool(int64_t)>& recent)
{
    std::vector<std::pair<Waiting, Verdict>> out;
    while (m_waiting_total > 0 && !GlobalSpent(now_ms)) {
        // One pass: each peer's oldest, the recent peers' first.
        std::vector<int64_t> order;
        for (const auto& [peer, q] : m_waiting) {
            if (recent && recent(peer)) order.push_back(peer);
        }
        for (const auto& [peer, q] : m_waiting) {
            if (!recent || !recent(peer)) order.push_back(peer);
        }
        bool stopped = false;
        for (const int64_t peer : order) {
            if (GlobalSpent(now_ms)) {
                stopped = true;
                break;
            }
            auto it = m_waiting.find(peer);
            if (it == m_waiting.end() || it->second.empty()) continue;
            const Waiting w = it->second.front();
            PopWaiting(it, /*front=*/true);
            bool spent = false;
            Verdict v = AdmitInner(w.vote, w.peer, w.known, w.fetched, now_ms, w.addr, spent);
            if (spent) {
                // Spent again meanwhile: back to the head of its queue.
                m_waiting[peer].push_front(w);
                ++m_waiting_by_key[QueueKey(w.peer, w.addr)];
                ++m_waiting_total;
                stopped = true;
                break;
            }
            out.emplace_back(w, v);
        }
        if (stopped) break;
    }
    return out;
}

PosRoundBook::Verdict PosRoundBook::AdmitInner(const PosVote& vote, int64_t peer, bool known, bool fetched, int64_t now_ms, int64_t addr, bool& spent, bool recent,
                                               bool own)
{
    spent = false;
    // 1. Structure and size.
    if (vote.sig.size() != BLS_SIG_SIZE) return Verdict::PENALIZE;
    if (vote.kind == PosVoteKind::VALVE && vote.round != 0) return Verdict::PENALIZE;
    // 2. A parent this node holds the committee for.
    const PosRoundCommitteeView* committee = m_view.committee ? m_view.committee(vote.height, vote.parent) : nullptr;
    if (!committee) return Verdict::DROP;
    // 3. The round window.
    if (vote.kind != PosVoteKind::VALVE) {
        const uint32_t current = m_view.current_round ? m_view.current_round(vote.height, vote.parent) : 0;
        // By subtraction, so nothing wraps at the top of the round numbers.
        if (vote.round > current && vote.round - current > 1) return Verdict::DROP;
        if (!fetched && current > vote.round && current - vote.round > 1) return Verdict::DROP;
    }
    // 4. The member, and its BLS key: the vote belongs to the key.
    if (vote.member >= committee->bls.size()) return Verdict::PENALIZE;
    const std::vector<unsigned char>& key = committee->bls[vote.member];
    if (key.size() != BLS_PK_SIZE) return Verdict::PENALIZE;
    const Slot slot{key, vote.height, vote.parent, vote.round, (uint8_t)vote.kind};
    const uint256 digest = vote.Digest(m_view.genesis);
    const Span<const unsigned char> msg(digest.begin(), 32);
    bool cut = false;
    // 5. A slot already filed.
    const auto filed = m_filed.find(slot);
    if (filed != m_filed.end()) {
        if (filed->second.vote.SameSigned(vote)) return Verdict::DUPLICATE;
        if (m_evidence.count(slot)) return Verdict::DUPLICATE; // one pair, relayed once
        if (!own && !MayVerify(peer, addr, known, now_ms, cut, spent, recent)) return cut ? Verdict::DISCONNECT : Verdict::DROP;
        if (!BlsVerifyIn(vote.Domain(), key, msg, vote.sig)) {
            NoteFailure(peer, addr, known, now_ms);
            return known ? Verdict::BAD_SIGNATURE : Verdict::DISCONNECT;
        }
        const uint256 id = vote.Id();
        m_evidence.emplace(slot, Filed{vote, id});
        m_evidence_by_id.emplace(id, slot);
        return Verdict::EVIDENCE;
    }
    // 6. Verify, then file (an own vote at once, whatever the budget).
    if (!own && !MayVerify(peer, addr, known, now_ms, cut, spent, recent)) return cut ? Verdict::DISCONNECT : Verdict::DROP;
    if (!BlsVerifyIn(vote.Domain(), key, msg, vote.sig)) {
        NoteFailure(peer, addr, known, now_ms);
        return known ? Verdict::BAD_SIGNATURE : Verdict::DISCONNECT;
    }
    const uint256 id = vote.Id();
    m_filed.emplace(slot, Filed{vote, id});
    m_by_id.emplace(id, slot);
    return Verdict::FILED;
}

int PosRoundBook::Seats(uint32_t height, const uint256& parent, uint32_t round, PosVoteKind kind, const uint256& block) const
{
    const PosRoundCommitteeView* committee = m_view.committee ? m_view.committee(height, parent) : nullptr;
    if (!committee) return 0;
    // Match CanonicalHolder: greater weight wins, first index breaks ties.
    std::map<std::vector<unsigned char>, size_t> holders;
    for (size_t i = 0; i < committee->bls.size() && i < committee->seats.size(); ++i) {
        auto [it, inserted] = holders.emplace(committee->bls[i], i);
        if (!inserted && committee->seats[i] > committee->seats[it->second]) it->second = i;
    }
    int seats = 0;
    for (const auto& [slot, f] : m_filed) {
        if (std::get<1>(slot) != height || std::get<2>(slot) != parent || std::get<3>(slot) != round ||
            std::get<4>(slot) != (uint8_t)kind || f.vote.block != block) {
            continue;
        }
        const auto holder = holders.find(std::get<0>(slot));
        if (holder != holders.end()) seats += committee->seats[holder->second];
    }
    return seats;
}

std::vector<PosVote> PosRoundBook::Votes(uint32_t height, const uint256& parent, uint32_t round, PosVoteKind kind) const
{
    std::vector<PosVote> out;
    for (const auto& [slot, f] : m_filed) {
        if (std::get<1>(slot) == height && std::get<2>(slot) == parent && std::get<3>(slot) == round &&
            std::get<4>(slot) == (uint8_t)kind) {
            out.push_back(f.vote);
        }
    }
    return out;
}

std::vector<uint256> PosRoundBook::Inventory(uint32_t height, const uint256& parent, uint32_t round, PosVoteKind kind) const
{
    std::vector<uint256> out;
    for (const auto& [slot, f] : m_filed) {
        if (out.size() >= POS_ROUND_MAX_HASHES) break;
        if (std::get<1>(slot) == height && std::get<2>(slot) == parent && std::get<3>(slot) == round &&
            std::get<4>(slot) == (uint8_t)kind) {
            out.push_back(f.id);
        }
    }
    return out;
}

std::optional<PosVote> PosRoundBook::ById(const uint256& id) const
{
    if (auto it = m_by_id.find(id); it != m_by_id.end()) return m_filed.at(it->second).vote;
    if (auto it = m_evidence_by_id.find(id); it != m_evidence_by_id.end()) return m_evidence.at(it->second).vote;
    return std::nullopt;
}

std::optional<PosVote> PosRoundBook::FiledInSlotOf(const PosVote& vote) const
{
    const PosRoundCommitteeView* committee = m_view.committee ? m_view.committee(vote.height, vote.parent) : nullptr;
    if (!committee || vote.member >= committee->bls.size()) return std::nullopt;
    const auto it = m_filed.find(Slot{committee->bls[vote.member], vote.height, vote.parent, vote.round, (uint8_t)vote.kind});
    if (it == m_filed.end()) return std::nullopt;
    return it->second.vote;
}

std::vector<std::pair<PosVote, PosVote>> PosRoundBook::Evidence() const
{
    std::vector<std::pair<PosVote, PosVote>> out;
    for (const auto& [slot, e] : m_evidence) {
        if (auto f = m_filed.find(slot); f != m_filed.end()) out.emplace_back(f->second.vote, e.vote);
    }
    return out;
}

void PosRoundBook::PruneBelow(uint32_t height)
{
    for (auto it = m_filed.begin(); it != m_filed.end();) {
        if (std::get<1>(it->first) < height) {
            m_by_id.erase(it->second.id);
            it = m_filed.erase(it);
        } else {
            ++it;
        }
    }
    for (auto it = m_evidence.begin(); it != m_evidence.end();) {
        if (std::get<1>(it->first) < height) {
            m_evidence_by_id.erase(it->second.id);
            it = m_evidence.erase(it);
        } else {
            ++it;
        }
    }
}

void PosRoundServeBudget::Trim(std::deque<std::pair<int64_t, size_t>>& q, size_t& bytes, int64_t since)
{
    while (!q.empty() && q.front().first <= since) {
        bytes -= q.front().second;
        q.pop_front();
    }
}

bool PosRoundServeBudget::TakeInventory(int64_t peer, int64_t now_ms)
{
    while (!m_inventories.empty() && m_inventories.front() <= now_ms - 1000) m_inventories.pop_front();
    Use& u = m_peer[peer];
    if (u.last_inventory_ms >= 0 && now_ms - u.last_inventory_ms < PEER_WINDOW_MS) return false;
    if (m_inventories.size() >= INV_PER_SECOND) return false;
    u.last_inventory_ms = now_ms;
    m_inventories.push_back(now_ms);
    return true;
}

bool PosRoundServeBudget::TakeMessage(int64_t peer, size_t bytes, int64_t now_ms)
{
    Use& u = m_peer[peer];
    Trim(u.msgs, u.bytes, now_ms - PEER_WINDOW_MS);
    Trim(m_all, m_all_bytes, now_ms - 1000);
    if (u.msgs.size() >= MSGS_PER_PEER || u.bytes + bytes > BYTES_PER_PEER) return false;
    if (m_all.size() >= MSGS_PER_SECOND || m_all_bytes + bytes > BYTES_PER_SECOND) return false;
    u.msgs.emplace_back(now_ms, bytes);
    u.bytes += bytes;
    m_all.emplace_back(now_ms, bytes);
    m_all_bytes += bytes;
    return true;
}

void PosRoundServeBudget::Defer(int64_t peer, const std::vector<uint256>& hashes)
{
    Use& u = m_peer[peer];
    for (const uint256& h : hashes) {
        if (u.deferred.size() >= DEFERRED_PER_PEER) break;
        u.deferred.push_back(h);
    }
}

std::vector<std::pair<int64_t, uint256>> PosRoundServeBudget::DrainDeferred(
    int64_t now_ms, const std::function<std::optional<size_t>(const uint256&)>& size_of)
{
    std::vector<std::pair<int64_t, uint256>> out;
    bool progress = true;
    // Round-robin over peers, oldest request first within each.
    while (progress) {
        progress = false;
        for (auto& [peer, u] : m_peer) {
            while (!u.deferred.empty()) {
                const uint256 h = u.deferred.front();
                const std::optional<size_t> bytes = size_of(h);
                if (!bytes) {
                    u.deferred.pop_front(); // no longer held: no answer
                    continue;
                }
                if (!TakeMessage(peer, *bytes, now_ms)) break;
                u.deferred.pop_front();
                out.emplace_back(peer, h);
                progress = true;
                break;
            }
        }
    }
    return out;
}

void PosRoundServeBudget::ForgetPeer(int64_t peer)
{
    m_peer.erase(peer);
}

void PosRoundBook::DropParent(uint32_t height, const uint256& parent)
{
    for (auto* m : {&m_filed, &m_evidence}) {
        auto& ids = m == &m_filed ? m_by_id : m_evidence_by_id;
        for (auto it = m->begin(); it != m->end();) {
            if (std::get<1>(it->first) == height && std::get<2>(it->first) == parent) {
                ids.erase(it->second.id);
                it = m->erase(it);
            } else {
                ++it;
            }
        }
    }
}

void PosRoundBook::Clear()
{
    m_filed.clear();
    m_evidence.clear();
    m_by_id.clear();
    m_evidence_by_id.clear();
    m_waiting.clear();
    m_waiting_by_key.clear();
    m_waiting_total = 0;
}

void PosRoundBook::ForgetPeer(int64_t peer)
{
    m_failed_peer.erase(peer);
    while (true) {
        auto it = m_waiting.find(peer);
        if (it == m_waiting.end()) break;
        m_discarded.push_back(it->second.front()); // gone with its peer: its fetch's query opens again
        PopWaiting(it, /*front=*/true);
    }
}

void PosRoundBook::Expire(int64_t now_ms)
{
    while (!m_failed.empty() && m_failed.front() <= now_ms - 1000) m_failed.pop_front();
    for (auto* m : {&m_failed_peer, &m_failed_addr}) {
        for (auto it = m->begin(); it != m->end();) {
            while (!it->second.empty() && it->second.front() <= now_ms - FAILED_PEER_WINDOW_MS) it->second.pop_front();
            it = it->second.empty() ? m->erase(it) : std::next(it);
        }
    }
}

void PosRoundServeBudget::Expire(int64_t now_ms)
{
    Trim(m_all, m_all_bytes, now_ms - 1000);
    while (!m_inventories.empty() && m_inventories.front() <= now_ms - 1000) m_inventories.pop_front();
    for (auto it = m_peer.begin(); it != m_peer.end();) {
        Use& u = it->second;
        Trim(u.msgs, u.bytes, now_ms - PEER_WINDOW_MS);
        const bool idle = u.msgs.empty() && u.deferred.empty() &&
                          (u.last_inventory_ms < 0 || now_ms - u.last_inventory_ms >= PEER_WINDOW_MS);
        it = idle ? m_peer.erase(it) : std::next(it);
    }
}

bool PosCommitteeAddressBook::Known(const std::string& addr, int64_t now_s) const
{
    const auto it = m_seen.find(addr);
    return it != m_seen.end() && now_s - it->second <= WINDOW_S;
}

void PosCommitteeAddressBook::Demote(const std::string& addr, int64_t now_s)
{
    m_seen.erase(addr);
    if (!m_barred.count(addr) && m_barred.size() >= CAP) {
        for (auto it = m_barred.begin(); it != m_barred.end();) {
            it = now_s - it->second > WINDOW_S ? m_barred.erase(it) : std::next(it);
        }
        if (m_barred.size() >= CAP) {
            m_barred.erase(std::min_element(m_barred.begin(), m_barred.end(),
                                            [](const auto& a, const auto& b) { return a.second < b.second; }));
        }
    }
    m_barred[addr] = now_s;
}

void PosCommitteeAddressBook::Note(const std::string& addr, int64_t now_s)
{
    if (auto b = m_barred.find(addr); b != m_barred.end()) {
        if (now_s - b->second <= WINDOW_S) return; // demoted: not noted again yet
        m_barred.erase(b);
    }
    if (!m_seen.count(addr) && m_seen.size() >= CAP) {
        for (auto it = m_seen.begin(); it != m_seen.end();) {
            it = now_s - it->second > WINDOW_S ? m_seen.erase(it) : std::next(it);
        }
        if (m_seen.size() >= CAP) {
            auto oldest = std::min_element(m_seen.begin(), m_seen.end(),
                                           [](const auto& a, const auto& b) { return a.second < b.second; });
            m_seen.erase(oldest);
        }
    }
    m_seen[addr] = now_s;
}

namespace {

int64_t ClampToInt64(__int128 v)
{
    if (v > (__int128)std::numeric_limits<int64_t>::max()) return std::numeric_limits<int64_t>::max();
    if (v < (__int128)std::numeric_limits<int64_t>::min()) return std::numeric_limits<int64_t>::min();
    return (int64_t)v;
}

int64_t OffsetUsToSaturatedMs(int64_t origin_ms, __int128 offset_us)
{
    const __int128 delta_ms = offset_us >= 0 ? (offset_us + 999) / 1000 : offset_us / 1000;
    return ClampToInt64((__int128)origin_ms + delta_ms);
}

} // namespace

int64_t PosRoundSchedule::StepUs(uint32_t r) const
{
    if (step0_us <= 0) return 0;
    if (step0_us >= STEP_CAP_US) return STEP_CAP_US;
    // s(0)·(5/4)^r, exact in 128 bits until the cap, which it reaches by round 12
    // at s(0) = 2.36 s (and by round 47 even at 1 ms).
    __int128 num = step0_us;
    __int128 den = 1;
    for (uint32_t i = 0; i < r; ++i) {
        num *= 5;
        den *= 4;
        if (num / den >= STEP_CAP_US) return STEP_CAP_US;
    }
    return (int64_t)(num / den);
}

int64_t PosRoundSchedule::LengthUs(uint32_t r) const
{
    const __int128 len = r == 0 ? (__int128)window_us + 2 * (__int128)StepUs(0)
                                : 4 * (__int128)StepUs(r);
    return ClampToInt64(len);
}

int64_t PosRoundSchedule::StartUs(uint32_t r) const
{
    __int128 t = 0;
    uint32_t i = 0;
    for (; i < r; ++i) {
        const __int128 len = (__int128)LengthUs(i);
        if (i > 0 && StepUs(i) == STEP_CAP_US) {
            // Every round from here lasts four capped steps.
            return ClampToInt64(t + (__int128)(r - i) * 4 * (__int128)STEP_CAP_US);
        }
        t += len;
    }
    return ClampToInt64(t);
}

PosRoundSchedule::Position PosRoundSchedule::At(int64_t now_ms) const
{
    Position p;
    if (now_ms < origin_ms) {
        p.step_end_ms = origin_ms;
        return p;
    }
    const __int128 off_us = ((__int128)now_ms - (__int128)origin_ms) * 1000;
    // Find the round: walk until the cap, then divide, clamping round and
    // start in lockstep at UINT32_MAX.
    uint32_t r = 0;
    __int128 start = 0;
    while (true) {
        if (r > 0 && StepUs(r) == STEP_CAP_US) {
            const __int128 len = 4 * (__int128)STEP_CAP_US;
            const __int128 max_advance = (__int128)(std::numeric_limits<uint32_t>::max() - r);
            const __int128 k = std::min<__int128>((off_us - start) / len, max_advance);
            r += (uint32_t)k;
            start += k * len;
            break;
        }
        const __int128 len = (__int128)LengthUs(r);
        if (off_us < start + len) break;
        if (r == std::numeric_limits<uint32_t>::max()) break;
        start += len;
        ++r;
    }
    p.round = r;
    const __int128 s = (__int128)StepUs(r);
    const __int128 propose = r == 0 ? (__int128)window_us : 2 * s;
    const __int128 into = off_us - start;
    __int128 step_start, step_end;
    if (into < propose) {
        p.step = Step::PROPOSE;
        step_start = start;
        step_end = start + propose;
    } else if (into < propose + s) {
        p.step = Step::PREVOTE;
        step_start = start + propose;
        step_end = start + propose + s;
    } else {
        p.step = Step::PRECOMMIT;
        step_start = start + propose + s;
        step_end = start + propose + 2 * s;
    }
    p.step_start_ms = OffsetUsToSaturatedMs(origin_ms, step_start);
    p.step_end_ms = OffsetUsToSaturatedMs(origin_ms, step_end);
    return p;
}

int64_t PosRoundSchedule::PrevoteStartMs(uint32_t r) const
{
    const __int128 off = (__int128)StartUs(r) + (r == 0 ? (__int128)window_us : 2 * (__int128)StepUs(r));
    return OffsetUsToSaturatedMs(origin_ms, off);
}

int64_t PosRoundSchedule::PrecommitStartMs(uint32_t r) const
{
    const __int128 s = (__int128)StepUs(r);
    const __int128 off = (__int128)StartUs(r) + (r == 0 ? (__int128)window_us : 2 * s) + s;
    return OffsetUsToSaturatedMs(origin_ms, off);
}

int64_t PosRoundSchedule::EndMs(uint32_t r) const
{
    const __int128 off = (__int128)StartUs(r) + (__int128)LengthUs(r);
    return OffsetUsToSaturatedMs(origin_ms, off);
}

int64_t PosRoundSchedule::NominateAtMs(uint32_t r) const
{
    const __int128 off = (__int128)StartUs(r) + (__int128)StepUs(r);
    return OffsetUsToSaturatedMs(origin_ms, off);
}

bool PosRoundSchedule::NominationCounts(uint32_t r, int64_t received_ms) const
{
    const Position p = At(received_ms);
    if (p.step == Step::BEFORE) return true;
    return p.round < r || (p.round == r && p.step == Step::PROPOSE);
}

bool PosRoundSchedule::MayPrevote(uint32_t r, int64_t now_ms) const
{
    const Position p = At(now_ms);
    return p.round == r && p.step == Step::PREVOTE;
}

bool PosRoundSchedule::PrevotesCount(uint32_t r, int64_t now_ms) const
{
    const Position p = At(now_ms);
    return p.step == Step::BEFORE || p.round <= r;
}

bool PosRoundSchedule::MayPrecommit(uint32_t r, int64_t now_ms) const
{
    const Position p = At(now_ms);
    return p.round == r && p.step == Step::PRECOMMIT;
}

bool PosRoundSchedule::PrecommitDue(uint32_t r, int64_t now_ms) const
{
    const Position p = At(now_ms);
    return p.round == r && (p.step == Step::PREVOTE || p.step == Step::PRECOMMIT);
}

int PosRivalFreeSeats(int total, int quorum)
{
    return quorum + (std::max(total - quorum, 0) + 1) / 2;
}

bool PosRoundStampInBound(int64_t stamp_s, int64_t now_ms)
{
    return (__int128)stamp_s * 1000 <= (__int128)now_ms + (__int128)POS_PARENT_AHEAD_SLACK_SECONDS * 1000;
}

std::optional<std::string> PosRoundAddressKey(const CNetAddr& a)
{
    if (a.IsLocal() || !a.IsRoutable()) return std::nullopt;
    if (a.IsIPv6()) {
        const std::vector<unsigned char> bytes = a.GetAddrBytes();
        return "6:" + HexStr(Span<const unsigned char>(bytes.data(), std::min<size_t>(8, bytes.size())));
    }
    return a.ToStringIP();
}
