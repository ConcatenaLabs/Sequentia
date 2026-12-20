#!/usr/bin/env python3
# Copyright (c) 2026 The Sequentia developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Force transactions into a certified block, past the mempool and the template.

A relay policy or a block template can hide a missing validity rule, so a refusal is
only proven by a block carrying the transaction. This takes a real block the node just
produced, swaps in a block with the extra transactions, has the same leader and
committee certify the new hash, and submits it.
"""

from io import BytesIO

from . import util
from .messages import CTransaction, hash256, ser_compact_size
from .util import calcfastmerkleroot, pos_sign_after_share_lock

WITNESS_COMMITMENT = "6a24aa21a9ed"


def _merkle_root(leaves):
    level = list(leaves)
    while len(level) > 1:
        if len(level) % 2:
            level.append(level[-1])
        level = [hash256(level[i] + level[i + 1]) for i in range(0, len(level), 2)]
    return level[0]


def forged_block(node, base_hash, tx_hexes, leader_wif, member_wifs):
    """The certified block `base_hash` would be with `tx_hexes` added. Leaves `base_hash`
    invalidated, so the block extends the active tip; `restore` puts it back."""
    util.node_fastmerkle = node  # the witness hashes are computed by the node
    block = node.getblock(base_hash, 2)
    header = bytes.fromhex(node.getblockheader(base_hash, False))
    node.invalidateblock(base_hash)

    hexes = [t["hex"] for t in block["tx"]] + list(tx_hexes)
    parsed = []
    for h in hexes:
        t = CTransaction()
        t.deserialize(BytesIO(bytes.fromhex(h)))
        parsed.append(t)
    witness_root = calcfastmerkleroot([t.calc_witness_hash() for t in parsed])
    commitment = hash256(bytes.fromhex(witness_root)[::-1] + bytes(32)).hex()
    at = hexes[0].find(WITNESS_COMMITMENT)
    assert at > 0, "the coinbase carries no witness commitment"
    hexes[0] = hexes[0][:at + len(WITNESS_COMMITMENT)] + commitment + hexes[0][at + len(WITNESS_COMMITMENT) + 64:]

    root = _merkle_root([bytes.fromhex(node.decoderawtransaction(h)["txid"])[::-1] for h in hexes])
    raw = (header[:36] + root + header[68:] + ser_compact_size(len(hexes)) +
           b"".join(bytes.fromhex(h) for h in hexes)).hex()
    return pos_sign_after_share_lock(node.recertifyposblock, raw, leader_wif, member_wifs)


def restore(node, base_hash, wait_until):
    node.reconsiderblock(base_hash)
    wait_until(lambda: node.getbestblockhash() == base_hash, timeout=15)
