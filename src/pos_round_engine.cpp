// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#include <pos_round_engine.h>

#include <logging.h>

#include <algorithm>
#include <streams.h>
#include <version.h>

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

uint32_t PosRoundEngine::CurrentRoundLocked(uint32_t, const uint256&) const
{
    return 0;
}

void PosRoundEngine::FollowTip()
{
    const std::optional<PosRoundEnv::Parent> tip = m_env.ActiveTip();
    std::vector<PosRoundQuery> ask;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (!tip) {
            m_parent.reset();
            m_committee.reset();
            return;
        }
        if (m_parent && m_parent->hash == tip->hash) return;
        const bool same_height = m_parent && m_parent->height == tip->height;
        const std::optional<PosRoundEnv::Parent> old = m_parent;
        m_parent = tip;
        m_committee = m_env.Committee(*tip);
        // The book holds one parent per height, the active one: the votes for
        // this height on another parent go (evidence too), and every lower height.
        if (old) m_book->DropParent(old->height + 1, old->hash);
        m_book->PruneBelow(tip->height + 1);
        // A switch to another parent at a height already being worked on: ask
        // at once what peers hold for the new one, at the current round and the
        // one before, every kind. (A new height starts from nothing: there is
        // nothing to catch up on yet.)
        if (same_height) {
            const uint32_t h = tip->height + 1;
            const uint32_t r = CurrentRoundLocked(h, tip->hash);
            for (uint32_t round : {r, r > 0 ? r - 1 : r}) {
                for (uint8_t kind = 1; kind <= 4; ++kind) {
                    PosRoundQuery q{h, tip->hash, round, kind};
                    if (std::find_if(ask.begin(), ask.end(), [&](const PosRoundQuery& x) {
                            return x.round == q.round && x.kind == q.kind;
                        }) == ask.end()) {
                        ask.push_back(q);
                    }
                }
            }
        }
    }
    for (const PosRoundQuery& q : ask) m_env.AskRound(q);
}

PosRoundBook::Verdict PosRoundEngine::OnVote(const PosVote& vote, int64_t peer, bool known)
{
    PosRoundBook::Verdict v;
    std::optional<PosVote> pair_first;
    bool fetched = false;
    {
        std::lock_guard<std::mutex> lock(m_mutex);
        if (auto it = m_asked.find(vote.Id()); it != m_asked.end() && it->second.first == peer) {
            fetched = true;
            m_asked.erase(it);
        }
        v = m_book->Admit(vote, peer, known, fetched, m_env.NowMs());
        if (v == PosRoundBook::Verdict::EVIDENCE) {
            for (const auto& [first, second] : m_book->Evidence()) {
                if (second.SameSigned(vote)) pair_first = first;
            }
        }
    }
    if (!fetched && v == PosRoundBook::Verdict::FILED) m_env.Broadcast(vote, peer);
    if (!fetched && v == PosRoundBook::Verdict::EVIDENCE) {
        // The pair, once: the filed vote and the one that contradicts it.
        if (pair_first) m_env.Broadcast(*pair_first, peer);
        m_env.Broadcast(vote, peer);
    }
    return v;
}

std::optional<PosRoundInventory> PosRoundEngine::AnswerQuery(const PosRoundQuery& query, int64_t peer)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_serve.TakeInventory(peer, m_env.NowMs())) return std::nullopt;
    PosRoundInventory inv;
    inv.query = query;
    if (query.kind >= 1 && query.kind <= 3) {
        inv.hashes = m_book->Inventory(query.height, query.parent, query.round, (PosVoteKind)query.kind);
    }
    return inv;
}

std::vector<uint256> PosRoundEngine::Missing(const PosRoundInventory& inventory, int64_t peer)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    const int64_t now = m_env.NowMs();
    // Requests older than a minute are forgotten (asked of another peer later).
    for (auto it = m_asked.begin(); it != m_asked.end();) {
        it = now - it->second.second > 60000 ? m_asked.erase(it) : std::next(it);
    }
    std::vector<uint256> out;
    for (const uint256& h : inventory.hashes) {
        if (out.size() >= POS_ROUND_MAX_HASHES) break;
        if (m_book->ById(h) || m_asked.count(h)) continue;
        m_asked[h] = {peer, now};
        out.push_back(h);
    }
    return out;
}

namespace {
size_t WireSize(const PosVote& v)
{
    CDataStream ss(SER_NETWORK, PROTOCOL_VERSION);
    ss << v;
    return ss.size();
}
} // namespace

std::vector<PosVote> PosRoundEngine::Serve(const std::vector<uint256>& hashes, int64_t peer)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    std::vector<PosVote> out;
    std::vector<uint256> later;
    const int64_t now = m_env.NowMs();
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

std::vector<std::pair<int64_t, PosVote>> PosRoundEngine::DrainDeferred()
{
    std::lock_guard<std::mutex> lock(m_mutex);
    std::vector<std::pair<int64_t, PosVote>> out;
    const auto due = m_serve.DrainDeferred(m_env.NowMs(), [this](const uint256& h) -> std::optional<size_t> {
        const std::optional<PosVote> v = m_book->ById(h);
        if (!v) return std::nullopt;
        return WireSize(*v);
    });
    for (const auto& [peer, h] : due) {
        if (const std::optional<PosVote> v = m_book->ById(h)) out.emplace_back(peer, *v);
    }
    return out;
}

void PosRoundEngine::ForgetPeer(int64_t peer)
{
    std::lock_guard<std::mutex> lock(m_mutex);
    m_serve.ForgetPeer(peer);
}

std::optional<std::pair<uint32_t, uint256>> PosRoundEngine::Working() const
{
    std::lock_guard<std::mutex> lock(m_mutex);
    if (!m_parent) return std::nullopt;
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
    return m_book->FailedLastSecond(m_env.NowMs());
}
