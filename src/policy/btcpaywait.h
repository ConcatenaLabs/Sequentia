// Copyright (c) 2026 The Sequentia developers
// Distributed under the MIT software license, see the accompanying
// file COPYING or http://www.opensource.org/licenses/mit-license.php.

#ifndef BITCOIN_POLICY_BTCPAYWAIT_H
#define BITCOIN_POLICY_BTCPAYWAIT_H

#include <primitives/transaction.h>

#include <cstddef>
#include <map>
#include <set>
#include <utility>
#include <vector>

namespace BtcPayment {

/** Return the live held transactions, parents first. Available coins come from
 * the active UTXO set and mempool. A missing input must be a real output of a
 * live held parent. Kahn's traversal leaves dead ancestors and cycles, together
 * with all their descendants, out of the result without recursion. Work and
 * storage are bounded by the held transactions and their inputs. */
inline std::vector<uint256> LiveWaitingOrder(const std::map<uint256, CTransactionRef>& held,
                                           const std::set<COutPoint>& available,
                                           const std::vector<uint256>& priority)
{
    std::map<uint256, size_t> remaining, rank;
    std::map<uint256, std::vector<uint256>> children;
    std::set<std::pair<size_t, uint256>> ready;
    for (const auto& id : priority) rank.emplace(id, rank.size());
    for (const auto& [id, tx] : held) rank.emplace(id, rank.size());
    for (const auto& [id, tx] : held) {
        size_t missing = 0;
        for (const auto& in : tx->vin) {
            if (in.m_is_pegin || available.count(in.prevout)) continue;
            ++missing;
            const auto parent = held.find(in.prevout.hash);
            if (parent != held.end() && in.prevout.n < parent->second->vout.size() &&
                !parent->second->vout[in.prevout.n].scriptPubKey.IsUnspendable()) {
                children[parent->first].push_back(id);
            }
        }
        remaining.emplace(id, missing);
        if (!missing) ready.emplace(rank.at(id), id);
    }
    std::vector<uint256> order;
    while (!ready.empty()) {
        const uint256 id = ready.begin()->second;
        ready.erase(ready.begin());
        order.push_back(id);
        const auto next = children.find(id);
        if (next == children.end()) continue;
        for (const auto& child : next->second) {
            if (--remaining.at(child) == 0) ready.emplace(rank.at(child), child);
        }
    }
    return order;
}

} // namespace BtcPayment

#endif // BITCOIN_POLICY_BTCPAYWAIT_H
