// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pos_round_engine.h>

#include <logging.h>
#include <streams.h>
#include <version.h>

#include <algorithm>

namespace {
//! This node asks a peer at most once per its inventory window, with a margin
//! for the delays the peer sees between two of our requests.
constexpr int64_t ASK_WINDOW_MS = PosRoundServeBudget::PEER_WINDOW_MS + 500;

size_t WireSize(const PosVote& v)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << v;
    return ss.size();
}
} // namespace

PosRoundEngine::PosRoundEngine(PosRoundEnv& env) : m_env(env)
{
    PosRoundBook::View view;
    view.genesis = env.Genesis();
    view.committee = [this](uint32_t h, const uint256& p) -> const PosRoundCommitteeView* {
        // m_mutex is held by every caller of the book.
        if (!m_parent || !m_committee || p != m_parent->hash || h != m_parent->height + 1) return nullptr;
        return &*m_committee;
    };
    view.current_round = [this](uint32_t h, const uint256& p) { return CurrentRoundLocked(h, p); };
    m_book = std::make_unique<PosRoundBook>(std::move(view));
}

uint32_t PosRoundEngine::CurrentRoundLocked(uint32_t height, const uint256& parent) const
{
    if (!m_parent || !m_schedule || parent != m_parent->hash || height != m_parent->height + 1) return 0;
    return m_schedule->At(m_env.NowMs()).round;
}

std::optional<PosRoundSchedule::Position> PosRoundEngine::Position() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!WorkingLocked() || !m_schedule) return std::nullopt;
    return m_schedule->At(m_env.NowMs());
}

std::optional<PosRoundSchedule::Position> PosRoundEngine::ActingPosition() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!WorkingLocked() || !m_schedule) return std::nullopt;
    const PosRoundSchedule::Position p = m_schedule->At(m_env.NowMs());
    if (m_highest_acted && p.round < *m_highest_acted) return std::nullopt;
    return p;
}

void PosRoundEngine::NoteActed(uint32_t round)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_highest_acted || round > *m_highest_acted) m_highest_acted = round;
}

std::optional<PosRoundSchedule> PosRoundEngine::Schedule() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_schedule;
}

bool PosRoundEngine::DirectLocked(const PosVote& vote) const
{
    if (vote.kind == PosVoteKind::VALVE || !m_parent) return true;
    const uint32_t current = CurrentRoundLocked(vote.height, vote.parent);
    // By subtraction: no wrap at the top of the round numbers.
    return vote.round >= current || current - vote.round <= 1;
}

void PosRoundEngine::ClearRequestsLocked()
{
    m_pending.clear();
    m_queries.clear();
    m_fetches.clear();
    m_fetches_by_peer.clear();
    m_fetch_expiry.clear();
}

void PosRoundEngine::BuildQueriesLocked()
{
    m_pending.clear();
    if (!m_parent) return;
    const uint32_t h = m_parent->height + 1;
    const uint32_t r = CurrentRoundLocked(h, m_parent->hash);
    auto add = [&](uint32_t round, PosRoundMsgKind kind) {
        m_pending.push_back(Pending{PosRoundQuery{h, m_parent->hash, round, (uint8_t)kind}, false});
    };
    // In order of worth: what this round needs, escape signatures (every one
    // is filed at round 0), then the round before. Nominations (kind 4) join
    // after the escape signatures and after the round before's precommits once
    // nominations are kept; until then no node serves them, and asking would
    // spend a peer's one inventory per window on an empty answer.
    add(r, PosRoundMsgKind::PREVOTE);
    add(r, PosRoundMsgKind::PRECOMMIT);
    add(0, PosRoundMsgKind::VALVE);
    if (r > 0) {
        add(r - 1, PosRoundMsgKind::PREVOTE);
        add(r - 1, PosRoundMsgKind::PRECOMMIT);
    }
}

void PosRoundEngine::EraseFetchLocked(std::map<uint256, FetchState>::iterator it)
{
    if (auto p = m_fetches_by_peer.find(it->second.peer); p != m_fetches_by_peer.end()) {
        p->second.erase(it->first);
        if (p->second.empty()) m_fetches_by_peer.erase(p);
    }
    m_fetches.erase(it); // its expiry entry is stale now, skipped when it comes up
}

void PosRoundEngine::ReopenLocked(const PosRoundQuery& query)
{
    for (Pending& p : m_pending) {
        if (p.query == query) p.answered = false;
    }
}

void PosRoundEngine::FollowTip()
{
    const std::optional<PosRoundEnv::Work> work = m_env.ActiveWork();
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!work) {
        // No height scheduled at the tip's child (a reorganization below the
        // round-certificate height, or none yet): nothing held, asked or served.
        if (m_parent) m_book->Clear();
        m_parent.reset();
        m_committee.reset();
        m_schedule.reset();
        m_highest_acted.reset();
        ClearRequestsLocked();
        return;
    }
    const bool new_parent = !m_parent || m_parent->hash != work->parent.hash;
    if (!new_parent && m_committee) return;
    const bool had_committee = !new_parent && m_committee.has_value();
    const std::optional<PosRoundEnv::Parent> old = m_parent;
    m_parent = work->parent;
    m_committee = work->committee;
    if (new_parent) {
        // The book holds one parent per height, the active one: the votes for
        // the old one go (evidence too), and every lower height.
        if (old) m_book->DropParent(old->height + 1, old->hash);
        m_book->PruneBelow(work->parent.height + 1);
        // A query not answered was not counted by its peer (a node counts only
        // what it answers): its window is free for the new parent's queries.
        for (const auto& [peer, asked] : m_queries) m_last_asked.erase(peer);
        ClearRequestsLocked();
        // One schedule per (height, parent), from the parent alone: a member
        // whose best parent changes mid-height takes the new parent's clock round.
        PosRoundSchedule sched;
        sched.origin_ms = work->parent.origin_ms;
        sched.window_us = work->parent.window_ms * 1000;
        m_schedule = sched;
        m_highest_acted.reset();
    }
    // Every newly observed working parent is caught up on, whatever brought it:
    // a new height, a switch, a restart, a parent connected late.
    if (m_committee && (new_parent || !had_committee)) BuildQueriesLocked();
}

PosRoundBook::Verdict PosRoundEngine::OnVote(const PosVote& vote, int64_t peer, bool known, int64_t addr)
{
    PosRoundBook::Verdict v;
    std::vector<std::pair<PosVote, int64_t>> relay;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        const int64_t now = m_env.SteadyMs();
        bool fetched = false;
        if (auto it = m_fetches.find(vote.Id()); it != m_fetches.end()) {
            // Fetched only when it answers this node's own fetch to that peer;
            // from anyone, it is no longer wanted.
            fetched = it->second.peer == peer;
            EraseFetchLocked(it);
        }
        v = m_book->Admit(vote, peer, known, fetched, now, addr);
        if (v == PosRoundBook::Verdict::FILED || v == PosRoundBook::Verdict::EVIDENCE) {
            if (peer >= 0) m_last_valid[peer] = now;
            if (!fetched || DirectLocked(vote)) {
                if (v == PosRoundBook::Verdict::EVIDENCE) {
                    // The pair, once: the filed vote and the one that contradicts it.
                    if (const std::optional<PosVote> first = m_book->FiledInSlotOf(vote)) relay.emplace_back(*first, peer);
                }
                relay.emplace_back(vote, peer);
            }
        }
    }
    for (const auto& [vote_out, except] : relay) m_env.Broadcast(vote_out, except);
    return v;
}

std::optional<PosRoundInventory> PosRoundEngine::AnswerQuery(const PosRoundQuery& query, int64_t peer)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    // What can be served is checked before the peer's slot is taken: the
    // working (height, parent), and a kind this node keeps.
    if (!WorkingLocked()) return std::nullopt;
    if (query.height != m_parent->height + 1 || query.parent != m_parent->hash) return std::nullopt;
    if (query.kind < 1 || query.kind > 3) return std::nullopt;
    if (!m_serve.TakeInventory(peer, m_env.SteadyMs())) return std::nullopt;
    PosRoundInventory inv;
    inv.query = query;
    inv.hashes = m_book->Inventory(query.height, query.parent, query.round, (PosVoteKind)query.kind);
    return inv;
}

bool PosRoundEngine::OnInventory(const PosRoundInventory& inventory, int64_t peer)
{
    std::vector<uint256> want;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!WorkingLocked()) return false;
        // Only the answer to this node's own outstanding query to that peer.
        const auto asked = m_queries.find(peer);
        if (asked == m_queries.end() || !(asked->second.query == inventory.query)) return false;
        m_queries.erase(asked);
        for (Pending& p : m_pending) {
            if (p.query == inventory.query) p.answered = true;
        }
        const int64_t now = m_env.SteadyMs();
        for (const uint256& h : inventory.hashes) {
            if (want.size() >= POS_ROUND_MAX_HASHES) break;
            if (m_book->ById(h)) continue;
            if (m_fetches.count(h)) continue; // being fetched already
            if (m_fetches.size() >= FETCHES_TOTAL) break;
            std::set<uint256>& mine = m_fetches_by_peer[peer];
            if (mine.size() >= FETCHES_PER_PEER) break;
            mine.insert(h);
            m_fetches.emplace(h, FetchState{peer, now + FETCH_TIMEOUT_MS, inventory.query});
            m_fetch_expiry.emplace_back(now + FETCH_TIMEOUT_MS, h);
            want.push_back(h);
        }
        if (auto mine = m_fetches_by_peer.find(peer); mine != m_fetches_by_peer.end() && mine->second.empty()) {
            m_fetches_by_peer.erase(mine);
        }
    }
    if (!want.empty()) m_env.Fetch(peer, want);
    return true;
}

std::vector<PosVote> PosRoundEngine::Serve(const std::vector<uint256>& hashes, int64_t peer)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    std::vector<PosVote> out;
    if (!WorkingLocked()) return out;
    std::vector<uint256> later;
    const int64_t now = m_env.SteadyMs();
    for (const uint256& h : hashes) {
        const std::optional<PosVote> v = m_book->ById(h);
        if (!v) continue; // not held: no answer
        if (later.empty() && m_serve.TakeMessage(peer, WireSize(*v), now)) {
            out.push_back(*v);
        } else {
            later.push_back(h); // beyond the caps: kept, oldest first
        }
    }
    if (!later.empty()) m_serve.Defer(peer, later);
    return out;
}

void PosRoundEngine::Tick()
{
    const std::vector<int64_t> peers = m_env.Peers();
    std::vector<std::pair<int64_t, PosRoundQuery>> asks;
    std::map<int64_t, std::vector<uint256>> fetches;
    std::vector<std::pair<PosVote, int64_t>> relay;
    std::vector<std::pair<int64_t, PosVote>> serves;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        const int64_t now = m_env.SteadyMs();
        if (m_last_tick >= 0 && now - m_last_tick < TICK_MS) return;
        m_last_tick = now;

        // Every window and request, expired.
        m_book->Expire(now);
        m_serve.Expire(now);
        for (auto it = m_last_valid.begin(); it != m_last_valid.end();) {
            it = now - it->second > RECENT_MS ? m_last_valid.erase(it) : std::next(it);
        }
        for (auto it = m_last_asked.begin(); it != m_last_asked.end();) {
            it = now - it->second >= ASK_WINDOW_MS ? m_last_asked.erase(it) : std::next(it);
        }
        for (auto it = m_recent_asks.begin(); it != m_recent_asks.end();) {
            while (!it->second.empty() && now - it->second.front().first >= ASK_WINDOW_MS) it->second.pop_front();
            it = it->second.empty() ? m_recent_asks.erase(it) : std::next(it);
        }
        for (auto it = m_queries.begin(); it != m_queries.end();) {
            if (now - it->second.sent >= QUERY_TIMEOUT_MS) {
                // Unanswered, so not counted there: that peer may be asked again.
                m_last_asked.erase(it->first);
                it = m_queries.erase(it);
            } else {
                ++it;
            }
        }

        // A fetch unanswered in time is given up: its query opens again, for
        // another peer to answer.
        while (!m_fetch_expiry.empty() && m_fetch_expiry.front().first <= now) {
            const auto [deadline, h] = m_fetch_expiry.front();
            m_fetch_expiry.pop_front();
            auto it = m_fetches.find(h);
            if (it == m_fetches.end() || it->second.deadline != deadline) continue; // answered meanwhile
            ReopenLocked(it->second.query);
            EraseFetchLocked(it);
        }

        // The catch-up queries, dealt: each free peer whose window is open
        // takes the first query neither answered nor outstanding elsewhere.
        if (WorkingLocked()) {
            for (const int64_t p : peers) {
                if (m_queries.count(p) || m_last_asked.count(p)) continue;
                for (Pending& q : m_pending) {
                    if (q.answered) continue;
                    const bool out = std::any_of(m_queries.begin(), m_queries.end(),
                                                 [&](const auto& a) { return a.second.query == q.query; });
                    if (out) continue;
                    // The same query is never asked of a peer twice in its window.
                    if (auto r = m_recent_asks.find(p); r != m_recent_asks.end() &&
                        std::any_of(r->second.begin(), r->second.end(), [&](const auto& a) { return a.second == q.query; })) {
                        continue;
                    }
                    // Another peer first: once every peer has been tried, any.
                    if (q.tried.count(p)) {
                        const bool all = std::all_of(peers.begin(), peers.end(), [&](int64_t x) { return q.tried.count(x) > 0; });
                        if (!all) continue;
                        q.tried.clear();
                    }
                    q.tried.insert(p);
                    m_queries[p] = Asked{q.query, now};
                    m_last_asked[p] = now;
                    m_recent_asks[p].emplace_back(now, q.query);
                    asks.emplace_back(p, q.query);
                    break;
                }
            }
        }

        // Votes that waited for the verification budget.
        const auto drained = m_book->DrainWaiting(now, [&](int64_t p) { return m_last_valid.count(p) > 0; });
        for (const auto& [w, v] : drained) {
            if (v == PosRoundBook::Verdict::FILED || v == PosRoundBook::Verdict::EVIDENCE) {
                if (w.peer >= 0) m_last_valid[w.peer] = now;
                if (!w.fetched || DirectLocked(w.vote)) {
                    if (v == PosRoundBook::Verdict::EVIDENCE) {
                        if (const std::optional<PosVote> first = m_book->FiledInSlotOf(w.vote)) relay.emplace_back(*first, w.peer);
                    }
                    relay.emplace_back(w.vote, w.peer);
                }
            }
            if (v != PosRoundBook::Verdict::DROP && v != PosRoundBook::Verdict::DUPLICATE && w.peer >= 0) {
                m_outcomes[w.peer].push_back(v);
            }
        }

        // Fetches the serving caps held back.
        const auto due = m_serve.DrainDeferred(now, [this](const uint256& h) -> std::optional<size_t> {
            const std::optional<PosVote> v = m_book->ById(h);
            if (!v) return std::nullopt;
            return WireSize(*v);
        });
        for (const auto& [peer, h] : due) {
            if (const std::optional<PosVote> v = m_book->ById(h)) serves.emplace_back(peer, *v);
        }
    }
    for (const auto& [peer, query] : asks) m_env.AskRound(peer, query);
    for (const auto& [peer, hashes] : fetches) m_env.Fetch(peer, hashes);
    for (const auto& [vote, except] : relay) m_env.Broadcast(vote, except);
    for (const auto& [peer, vote] : serves) m_env.SendVote(peer, vote);
}

std::vector<PosRoundBook::Verdict> PosRoundEngine::TakeOutcomes(int64_t peer)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    std::vector<PosRoundBook::Verdict> out;
    if (auto it = m_outcomes.find(peer); it != m_outcomes.end()) {
        out = std::move(it->second);
        m_outcomes.erase(it);
    }
    return out;
}

void PosRoundEngine::ForgetPeer(int64_t peer)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_serve.ForgetPeer(peer);
    m_book->ForgetPeer(peer);
    m_queries.erase(peer); // its query is free for the next peer
    m_last_asked.erase(peer);
    m_recent_asks.erase(peer);
    m_last_valid.erase(peer);
    m_outcomes.erase(peer);
    // Its fetches are given up at once; their queries open again.
    if (auto mine = m_fetches_by_peer.find(peer); mine != m_fetches_by_peer.end()) {
        const std::set<uint256> hashes = mine->second;
        for (const uint256& h : hashes) {
            if (auto it = m_fetches.find(h); it != m_fetches.end()) {
                ReopenLocked(it->second.query);
                EraseFetchLocked(it);
            }
        }
    }
    m_last_tick = -1; // the next tick deals them at once
}

std::optional<std::pair<uint32_t, uint256>> PosRoundEngine::Working() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!WorkingLocked()) return std::nullopt;
    return std::make_pair(m_parent->height + 1, m_parent->hash);
}

uint32_t PosRoundEngine::CurrentRound(uint32_t height, const uint256& parent) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return CurrentRoundLocked(height, parent);
}

int PosRoundEngine::Seats(uint32_t round, PosVoteKind kind, const uint256& block) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_parent) return 0;
    return m_book->Seats(m_parent->height + 1, m_parent->hash, round, kind, block);
}

std::vector<PosVote> PosRoundEngine::Votes(uint32_t round, PosVoteKind kind) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_parent) return {};
    return m_book->Votes(m_parent->height + 1, m_parent->hash, round, kind);
}

size_t PosRoundEngine::FailedLastSecond()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_book->FailedLastSecond(m_env.SteadyMs());
}

PosRoundEngine::Stats PosRoundEngine::GetStats() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    Stats s;
    s.fetches = m_fetches.size();
    s.queries_pending = std::count_if(m_pending.begin(), m_pending.end(), [](const Pending& p) { return !p.answered; });
    s.queries_out = m_queries.size();
    s.waiting = m_book->WaitingCount();
    s.failed_peers = m_book->FailedPeers();
    s.served_peers = m_serve.Peers();
    std::set<int64_t> peers;
    for (const auto& [p, _] : m_last_asked) peers.insert(p);
    for (const auto& [p, _] : m_recent_asks) peers.insert(p);
    for (const auto& [p, _] : m_last_valid) peers.insert(p);
    for (const auto& [p, _] : m_outcomes) peers.insert(p);
    for (const auto& [p, _] : m_fetches_by_peer) peers.insert(p);
    for (const auto& [p, _] : m_queries) peers.insert(p);
    s.tracked_peers = peers.size();
    return s;
}
