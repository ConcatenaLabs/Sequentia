// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pos_round_engine.h>

#include <logging.h>
#include <pos.h>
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

size_t NominationSize(const PosNomination& n)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << n;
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

void PosRoundEngine::NoteActed(uint32_t height, const uint256& parent, uint32_t round)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_parent || m_parent->height + 1 != height || m_parent->hash != parent) return;
    if (!m_highest_acted || round > *m_highest_acted) m_highest_acted = round;
}

std::optional<int64_t> PosRoundEngine::EnteredMs() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_entered_ms;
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
    // is filed at round 0), the nominations, then the round before.
    add(r, PosRoundMsgKind::PREVOTE);
    add(r, PosRoundMsgKind::PRECOMMIT);
    add(0, PosRoundMsgKind::VALVE);
    if (r > 0) add(r, PosRoundMsgKind::NOMINATE);
    if (r > 0) {
        add(r - 1, PosRoundMsgKind::PREVOTE);
        add(r - 1, PosRoundMsgKind::PRECOMMIT);
        if (r > 1) add(r - 1, PosRoundMsgKind::NOMINATE);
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
    // Only once none of its fetches remains: while one answer's fetches live,
    // a second answer for the same query would add up to 512 more.
    for (const auto& [h, f] : m_fetches) {
        if (f.query == query) return;
    }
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
        m_noms.Clear();
        m_nom_waiting.clear();
        m_nom_waiting_bytes = 0;
        m_work.reset();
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
    m_work = work;
    if (new_parent) {
        // The book holds one parent per height, the active one: the votes for
        // the old one go (evidence too), and every lower height.
        if (old) m_book->DropParent(old->height + 1, old->hash);
        m_book->PruneBelow(work->parent.height + 1);
        if (old) m_noms.DropParent(old->height + 1, old->hash);
        m_noms.PruneBelow(work->parent.height + 1);
        // A query not answered was not counted by its peer (a node counts only
        // what it answers): its window is free for the new parent's queries.
        for (const auto& [peer, asked] : m_queries) m_last_asked.erase(peer);
        ClearRequestsLocked();
        m_nom_waiting.clear();
        m_nom_waiting_bytes = 0;
        // One schedule per (height, parent), from the parent alone: a member
        // whose best parent changes mid-height takes the new parent's clock round.
        PosRoundSchedule sched;
        sched.origin_ms = work->parent.origin_ms;
        sched.window_us = work->parent.window_ms * 1000;
        m_schedule = sched;
        // Rounds never go back, across a restart too: the floor is the highest
        // round the record holds a vote in at this (height, parent).
        m_highest_acted = m_env.RecordedRound(work->parent.height + 1, work->parent.hash);
        m_entered_ms = m_env.NowMs();
    }
    // Every newly observed working parent is caught up on, whatever brought it:
    // a new height, a switch, a restart, a parent connected late.
    if (m_committee && (new_parent || !had_committee)) BuildQueriesLocked();
}

PosRoundBook::Verdict PosRoundEngine::OnVote(const PosVote& vote, int64_t peer, bool known, int64_t addr)
{
    PosRoundBook::Verdict v;
    std::vector<std::pair<PosVote, int64_t>> relay;
    bool source = false;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        v = OnVoteLocked(vote, peer, known, addr, relay, source);
    }
    for (const auto& [vote_out, except] : relay) m_env.Broadcast(vote_out, except);
    if (source) m_env.BodySource(vote.block, vote.parent, peer);
    return v;
}

bool PosRoundEngine::OnOwnEscape(const PosVote& vote, uint32_t round, int quorum)
{
    std::vector<std::pair<PosVote, int64_t>> relay;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        // §8 (KR193 H1): no escape signature while a polka of the current round
        // is held. Checked and filed under one lock, so no prevote admitted from
        // the network can complete a polka between the two.
        // At the escape's own (height, parent): the tip may have moved while
        // it was signed (RV145 L1).
        if (PolkaHeldLocked(vote.height, vote.parent, round, quorum)) return false;
        if (!OwnLocked(vote, relay)) return false;
    }
    for (const auto& [vote_out, except] : relay) m_env.Broadcast(vote_out, except);
    return true;
}

bool PosRoundEngine::OnOwnVote(const PosVote& vote)
{
    std::vector<std::pair<PosVote, int64_t>> relay;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!OwnLocked(vote, relay)) return false;
    }
    for (const auto& [vote_out, except] : relay) m_env.Broadcast(vote_out, except);
    return true;
}

bool PosRoundEngine::OwnLocked(const PosVote& vote, std::vector<std::pair<PosVote, int64_t>>& relay)
{
    // Filed inline, never queued for the budget (KR197 H1): a queued own vote
    // would leave later, at a drain that checks no edge and no polka. Sent
    // only when filed, or already held; anything else (dropped, a second vote
    // in its slot) leaves nothing, as both callers broadcast `relay` only on
    // true (a duplicate fills none), and the sink marks the record withheld.
    bool source = false;
    const PosRoundBook::Verdict v = OnVoteLocked(vote, -1, true, -1, relay, source, /*own=*/true);
    return v == PosRoundBook::Verdict::FILED || v == PosRoundBook::Verdict::DUPLICATE;
}

bool PosRoundEngine::PolkaHeldLocked(uint32_t height, const uint256& parent, uint32_t round, int quorum) const
{
    std::set<uint256> counted;
    for (const PosVote& pv : m_book->Votes(height, parent, round, PosVoteKind::PREVOTE)) {
        if (!counted.insert(pv.block).second) continue;
        if (m_book->Seats(height, parent, round, PosVoteKind::PREVOTE, pv.block) >= quorum) return true;
    }
    return false;
}

bool PosRoundEngine::PolkaHeld(uint32_t height, const uint256& parent, uint32_t round, int quorum) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return PolkaHeldLocked(height, parent, round, quorum);
}

std::optional<uint32_t> PosRoundEngine::HighestActed() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    return m_highest_acted;
}

PosRoundVoteSink PosRoundOwnVoteSink(PosRoundEngine& engine, const PosRoundSchedule& schedule, PosVote& vote, uint32_t round,
                                     int quorum, PosRoundOwnVoteParts parts)
{
    PosRoundVoteSink sink;
    sink.kind = vote.kind;
    sink.allowed = parts.allowed;
    sink.sign = parts.sign;
    sink.record = parts.record;
    sink.withhold = parts.withhold;
    const PosVoteKind kind = vote.kind;
    sink.still_due = [&engine, &vote, schedule, kind, round, quorum, clock = parts.clock] {
        // The edge, read again; for an escape signature, a polka of this
        // round at its own (height, parent) filed meanwhile (KR190 H2).
        const bool polka = kind == PosVoteKind::VALVE && engine.PolkaHeld(vote.height, vote.parent, round, quorum);
        return PosRoundVoteStillDue(schedule, kind, round, clock(), polka);
    };
    sink.send = [&engine, &vote, round, quorum, divert = parts.divert](const std::vector<unsigned char>& sig) {
        vote.sig = sig;
        if (divert && divert(vote)) return true;
        // The escape signature's last check and its filing are one operation
        // under the engine's lock: no prevote admitted from the network can
        // complete a polka between them (KR193 H1).
        if (vote.kind == PosVoteKind::VALVE) return engine.OnOwnEscape(vote, round, quorum);
        return engine.OnOwnVote(vote);
    };
    // §4: rounds never go back below a recorded prevote or precommit; an
    // escape signature has no round (KR188 H9; the sink calls it by kind).
    const uint32_t vote_height = vote.height;
    const uint256 vote_parent = vote.parent;
    sink.acted = [&engine, vote_height, vote_parent, round] { engine.NoteActed(vote_height, vote_parent, round); };
    return sink;
}

PosRoundBook::Verdict PosRoundEngine::OnVoteLocked(const PosVote& vote, int64_t peer, bool known, int64_t addr,
                                                   std::vector<std::pair<PosVote, int64_t>>& relay, bool& source, bool own)
{
    PosRoundBook::Verdict v;
    const int64_t now = m_env.SteadyMs();
    bool fetched = false;
    std::optional<std::tuple<uint32_t, uint256, uint32_t, uint8_t>> origin;
    if (auto it = m_fetches.find(vote.Id()); it != m_fetches.end()) {
        // Fetched only when it answers this node's own fetch to that peer;
        // from anyone, it is no longer wanted.
        fetched = it->second.peer == peer;
        const PosRoundQuery& q = it->second.query;
        if (fetched) origin = std::make_tuple(q.height, q.parent, q.round, q.kind);
        EraseFetchLocked(it);
    }
    const auto lv = m_last_valid.find(peer);
    const bool recent = peer >= 0 && lv != m_last_valid.end() && now - lv->second <= BYPASS_MS;
    v = m_book->Admit(vote, peer, known, fetched, now, addr, origin, recent, own);
    // A failure from a recent peer ends its bypass (its address is demoted
    // by the network layer on BAD_SIGNATURE).
    if (recent && (v == PosRoundBook::Verdict::BAD_SIGNATURE || v == PosRoundBook::Verdict::DISCONNECT)) m_last_valid.erase(peer);
    // A fetched vote discarded unverified (evicted for another's place):
    // its query opens again, for another peer.
    for (const PosRoundBook::Waiting& w : m_book->TakeDiscarded()) {
        if (w.origin) ReopenLocked(PosRoundQuery{std::get<0>(*w.origin), std::get<1>(*w.origin), std::get<2>(*w.origin), std::get<3>(*w.origin)});
    }
    // Filed, or the same bytes as a vote already held: either way the
    // sender named the block, so it is a source of the body.
    source = (v == PosRoundBook::Verdict::FILED || v == PosRoundBook::Verdict::DUPLICATE) && peer >= 0;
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
    return v;
}

std::optional<PosRoundInventory> PosRoundEngine::AnswerQuery(const PosRoundQuery& query, int64_t peer)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    // What can be served is checked before the peer's slot is taken: the
    // working (height, parent), and a kind this node keeps.
    if (!WorkingLocked()) return std::nullopt;
    if (query.height != m_parent->height + 1 || query.parent != m_parent->hash) return std::nullopt;
    if (query.kind < 1 || query.kind > 4) return std::nullopt;
    if (query.kind == (uint8_t)PosRoundMsgKind::NOMINATE && query.round == 0) return std::nullopt; // round 0 has none
    if (!m_serve.TakeInventory(peer, m_env.SteadyMs())) return std::nullopt;
    PosRoundInventory inv;
    inv.query = query;
    inv.hashes = query.kind == (uint8_t)PosRoundMsgKind::NOMINATE
                     ? m_noms.Inventory(query.height, query.parent, query.round)
                     : m_book->Inventory(query.height, query.parent, query.round, (PosVoteKind)query.kind);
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
            if (m_book->ById(h) || m_noms.ById(h)) continue;
            if (m_fetches.count(h)) continue; // being fetched already
            // Hard caps, per peer and in all: whatever reopens a query (a
            // discarded fetched vote, a peer gone), the hashes being fetched,
            // and the memory they take, stay bounded.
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
    std::vector<PosVote> out;
    std::vector<PosNomination> noms;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!WorkingLocked()) return out;
        std::vector<uint256> later;
        const int64_t now = m_env.SteadyMs();
        for (const uint256& h : hashes) {
            const std::optional<PosVote> v = m_book->ById(h);
            const std::optional<PosNomination> n = v ? std::nullopt : m_noms.ById(h);
            if (!v && !n) continue; // not held: no answer
            const size_t bytes = v ? WireSize(*v) : NominationSize(*n); // a nomination at its full size
            if (later.empty() && m_serve.TakeMessage(peer, bytes, now)) {
                if (v) out.push_back(*v); else noms.push_back(*n);
            } else {
                later.push_back(h); // beyond the caps: kept, oldest first
            }
        }
        if (!later.empty()) m_serve.Defer(peer, later);
    }
    for (const PosNomination& n : noms) m_env.SendNomination(peer, n);
    return out;
}

PosRoundBook::Verdict PosRoundEngine::OnNomination(const PosNomination& nom, int64_t peer, bool known, int64_t addr)
{
    std::vector<std::pair<PosNomination, int64_t>> relay;
    PosRoundBook::Verdict verdict;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        verdict = AdmitNominationLocked(nom, peer, known, addr, m_env.NowMs(), true, relay);
    }
    for (const auto& [n, except] : relay) m_env.BroadcastNomination(n, except);
    if ((verdict == PosRoundBook::Verdict::FILED || verdict == PosRoundBook::Verdict::DUPLICATE) && peer >= 0) {
        m_env.BodySource(nom.block, nom.parent, peer);
    }
    return verdict;
}

PosRoundBook::Verdict PosRoundEngine::AdmitNominationLocked(const PosNomination& nom, int64_t peer, bool known, int64_t addr,
                                                            int64_t received_ms, bool may_queue,
                                                            std::vector<std::pair<PosNomination, int64_t>>& relay)
{
    using V = PosRoundBook::Verdict;
    if (auto it = m_fetches.find(nom.Id()); it != m_fetches.end()) EraseFetchLocked(it);
    if (!WorkingLocked() || !m_work || !m_schedule) return V::DROP;
    // The working parent, and only its current round, before its propose step ended.
    if (nom.height != m_parent->height + 1 || nom.parent != m_parent->hash) return V::DROP;
    if (nom.round != CurrentRoundLocked(nom.height, nom.parent)) return V::DROP;
    if (!m_schedule->NominationCounts(nom.round, received_ms)) return V::DROP;
    // A nomination already held, the same bytes: no verification.
    if (m_noms.ById(nom.Id())) return V::DUPLICATE;
    const int64_t now = m_env.SteadyMs();
    PosNominationContext ctx;
    ctx.genesis = m_env.Genesis();
    ctx.seed = m_work->seed;
    ctx.total_weight = m_work->total_stake;
    const std::map<CPubKey, uint64_t>& stake = m_work->stake;
    ctx.weight = [&stake](const CPubKey& k) {
        const auto it = stake.find(k);
        return it == stake.end() ? (uint64_t)0 : it->second;
    };
    ctx.committee = &*m_committee;
    int total = 0;
    for (const int seats : m_committee->seats) total += seats;
    ctx.quorum = PosPublicQuorum(total);
    // The shape and the staker lookup cost nothing to check, and are checked
    // before the budget is asked: a refusal there is a malformed message.
    if (PosNominationPrecheck(nom, ctx)) return V::PENALIZE;
    switch (m_book->Charge(peer, addr, known, now)) {
    case PosRoundBook::Budget::CUT: return V::DISCONNECT;
    case PosRoundBook::Budget::SPENT: {
        if (!may_queue) return V::QUEUED; // the drain stops; the caller keeps it
        size_t in_round = 0;
        for (const NomWaiting& w : m_nom_waiting) in_round += w.nom.height == nom.height && w.nom.parent == nom.parent && w.nom.round == nom.round;
        const size_t bytes = NominationSize(nom);
        if (in_round >= NOMS_WAITING_PER_ROUND || m_nom_waiting_bytes + bytes > NOMS_WAITING_BYTES) return V::DROP;
        m_nom_waiting.push_back(NomWaiting{nom, peer, known, addr, received_ms, bytes});
        m_nom_waiting_bytes += bytes;
        return V::QUEUED;
    }
    case PosRoundBook::Budget::OK: break;
    }
    const PosNominationCheck check = PosCheckNomination(nom, ctx);
    if (!check.ok) {
        if (!check.verified) return V::PENALIZE; // shape or lookup (raced: nothing was spent)
        // A refusal that took a verification: a failed verification, like a bad vote.
        m_book->Failed(peer, addr, known, now);
        return known ? V::BAD_SIGNATURE : V::DISCONNECT;
    }
    V verdict = V::DUPLICATE;
    switch (m_noms.Admit(nom, check.score, received_ms)) {
    case PosNominationBook::Verdict::DUPLICATE: return V::DUPLICATE;
    case PosNominationBook::Verdict::FILED:
        verdict = V::FILED;
        relay.emplace_back(nom, peer);
        break;
    case PosNominationBook::Verdict::EVIDENCE:
        verdict = V::EVIDENCE;
        if (const std::optional<PosNomination> first = m_noms.FirstOf(nom)) relay.emplace_back(*first, peer);
        relay.emplace_back(nom, peer);
        break;
    }
    if (peer >= 0) m_last_valid[peer] = now;
    return verdict;
}

std::optional<PosNomination> PosRoundEngine::BestNomination(uint32_t round) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!WorkingLocked() || !m_schedule) return std::nullopt;
    const PosRoundSchedule sched = *m_schedule;
    return m_noms.Best(m_parent->height + 1, m_parent->hash, round,
                       [&](int64_t received_ms) { return sched.NominationCounts(round, received_ms); });
}

std::optional<std::pair<std::vector<unsigned char>, std::vector<unsigned char>>> PosRoundEngine::PolkaProof(uint32_t round, const uint256& block) const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!WorkingLocked()) return std::nullopt;
    const uint32_t h = m_parent->height + 1;
    std::vector<std::vector<unsigned char>> sigs;
    std::vector<unsigned char> bitfield((m_committee->bls.size() + 7) / 8, 0);
    int seats = 0, total = 0;
    for (const int s : m_committee->seats) total += s;
    for (const PosVote& v : m_book->Votes(h, m_parent->hash, round, PosVoteKind::PREVOTE)) {
        if (v.block != block || v.member >= m_committee->bls.size()) continue;
        // The bit of the key's canonical holder, never the index the vote came with.
        const std::optional<size_t> holder = m_committee->CanonicalHolder(m_committee->bls[v.member]);
        if (!holder) continue;
        bitfield[*holder / 8] |= (unsigned char)(1 << (*holder % 8));
        seats += m_committee->seats[*holder];
        sigs.push_back(v.sig);
    }
    if (seats < PosPublicQuorum(total) || sigs.empty()) return std::nullopt;
    const std::optional<std::vector<unsigned char>> agg = BlsAggregate(sigs);
    if (!agg) return std::nullopt;
    return std::make_pair(*agg, bitfield);
}

void PosRoundEngine::Tick()
{
    const std::vector<int64_t> peers = m_env.Peers();
    std::vector<std::pair<int64_t, PosRoundQuery>> asks;
    std::map<int64_t, std::vector<uint256>> fetches;
    std::vector<std::pair<PosVote, int64_t>> relay;
    std::vector<std::pair<int64_t, PosVote>> serves;
    std::vector<std::pair<int64_t, PosNomination>> serve_noms;
    std::vector<std::pair<PosNomination, int64_t>> nom_relay;
    std::vector<std::tuple<uint256, uint256, int64_t>> sources; //!< (block, parent, peer) filed from the queues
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
            const PosRoundQuery q = it->second.query;
            EraseFetchLocked(it);
            ReopenLocked(q);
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

        // Nominations that waited for the budget: verified while it allows, in
        // order; one whose round's propose step is over leaves unverified.
        while (!m_nom_waiting.empty()) {
            NomWaiting w = m_nom_waiting.front();
            if (!m_schedule || !m_schedule->NominationCounts(w.nom.round, m_env.NowMs())) {
                m_nom_waiting_bytes -= w.bytes;
                m_nom_waiting.pop_front();
                continue;
            }
            const PosRoundBook::Verdict v = AdmitNominationLocked(w.nom, w.peer, w.known, w.addr, w.received_ms, false, nom_relay);
            if (v == PosRoundBook::Verdict::QUEUED) break; // still spent: it stays first
            if ((v == PosRoundBook::Verdict::FILED || v == PosRoundBook::Verdict::DUPLICATE) && w.peer >= 0) {
                sources.emplace_back(w.nom.block, w.nom.parent, w.peer);
            }
            m_nom_waiting_bytes -= w.bytes;
            m_nom_waiting.pop_front();
            if (v != PosRoundBook::Verdict::DROP && v != PosRoundBook::Verdict::DUPLICATE && w.peer >= 0) m_outcomes[w.peer].push_back(v);
        }

        // Votes that waited for the verification budget.
        const auto drained = m_book->DrainWaiting(now, [&](int64_t p) { return m_last_valid.count(p) > 0; });
        for (const auto& [w, v] : drained) {
            if ((v == PosRoundBook::Verdict::FILED || v == PosRoundBook::Verdict::DUPLICATE) && w.peer >= 0) {
                sources.emplace_back(w.vote.block, w.vote.parent, w.peer);
            }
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
            if (const std::optional<PosVote> v = m_book->ById(h)) return WireSize(*v);
            if (const std::optional<PosNomination> n = m_noms.ById(h)) return NominationSize(*n);
            return std::nullopt;
        });
        for (const auto& [peer, h] : due) {
            if (const std::optional<PosVote> v = m_book->ById(h)) {
                serves.emplace_back(peer, *v);
            } else if (const std::optional<PosNomination> n = m_noms.ById(h)) {
                serve_noms.emplace_back(peer, *n);
            }
        }
    }
    for (const auto& [peer, query] : asks) m_env.AskRound(peer, query);
    for (const auto& [peer, hashes] : fetches) m_env.Fetch(peer, hashes);
    for (const auto& [vote, except] : relay) m_env.Broadcast(vote, except);
    for (const auto& [peer, vote] : serves) m_env.SendVote(peer, vote);
    for (const auto& [peer, nom] : serve_noms) m_env.SendNomination(peer, nom);
    for (const auto& [nom, except] : nom_relay) m_env.BroadcastNomination(nom, except);
    for (const auto& [block, parent, peer] : sources) m_env.BodySource(block, parent, peer);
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
    // Its fetched votes still waiting go with it: their queries open again.
    for (const PosRoundBook::Waiting& w : m_book->TakeDiscarded()) {
        if (w.origin) ReopenLocked(PosRoundQuery{std::get<0>(*w.origin), std::get<1>(*w.origin), std::get<2>(*w.origin), std::get<3>(*w.origin)});
    }
    m_queries.erase(peer); // its query is free for the next peer
    m_last_asked.erase(peer);
    m_recent_asks.erase(peer);
    m_last_valid.erase(peer);
    m_outcomes.erase(peer);
    for (auto it = m_nom_waiting.begin(); it != m_nom_waiting.end();) {
        if (it->peer == peer) {
            m_nom_waiting_bytes -= it->bytes;
            it = m_nom_waiting.erase(it);
        } else {
            ++it;
        }
    }
    // Its fetches are given up at once; their queries open again.
    if (auto mine = m_fetches_by_peer.find(peer); mine != m_fetches_by_peer.end()) {
        const std::set<uint256> hashes = mine->second;
        for (const uint256& h : hashes) {
            if (auto it = m_fetches.find(h); it != m_fetches.end()) {
                const PosRoundQuery q = it->second.query;
                EraseFetchLocked(it);
                ReopenLocked(q);
            }
        }
    }
    m_last_tick = -1; // the next tick deals them at once
}

std::optional<std::pair<std::map<CPubKey, uint64_t>, uint64_t>> PosRoundEngine::StakeView() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!WorkingLocked() || !m_work) return std::nullopt;
    return std::make_pair(m_work->stake, m_work->total_stake);
}

std::optional<PosRoundCommitteeView> PosRoundEngine::CommitteeView() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!WorkingLocked()) return std::nullopt;
    return m_committee;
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
    s.waiting = m_book->WaitingCount() + m_nom_waiting.size();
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
