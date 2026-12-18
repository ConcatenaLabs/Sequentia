Contributing to Sequentia
=========================

Sequentia is a fork of [Elements](https://github.com/ElementsProject/elements),
itself a fork of [Bitcoin Core](https://github.com/bitcoin/bitcoin). General
conventions (commit hygiene, pull request structure, squashing) follow Bitcoin
Core's [CONTRIBUTING.md](https://github.com/bitcoin/bitcoin/blob/master/CONTRIBUTING.md).
Its pointers to IRC, mailing lists and the bitcoin/bitcoin tracker do not apply
to this project.

For this repository:

- Send pull requests to https://github.com/ConcatenaLabs/Sequentia
  against the default branch `master`.
- Sequentia-specific code and documentation are mapped in the top-level
  [README](README.md); the protocol documentation lives in
  [doc/sequentia/](doc/sequentia/README.md).
- Run the Sequentia functional tests (`test/functional/feature_pos_*`,
  `feature_any_asset_fee*`, `feature_bitcoin_anchoring*`, ...) before
  submitting consensus-adjacent changes.
- Maintainers merge pull requests, their own included; there is no separate
  review step. Outside pull requests are merged by a maintainer. Merging is
  separate from deployment: even a consensus change merges directly, since
  coordination happens at the node cutover rather than the merge.
- Testnet cutover and operational procedures live in
  [doc/sequentia/hard-fork-and-restart-runbook.md](doc/sequentia/hard-fork-and-restart-runbook.md);
  release tagging policy lives in
  [doc/sequentia/release-versioning.md](doc/sequentia/release-versioning.md).

### Every new consensus rule needs an activation height

**A rule that can reject a block must never be introduced without a height gate.**
This is a hard requirement.

A rule added without a gate applies *retroactively*, to history that was produced
when the rule did not exist. Nodes already running are unaffected (a block
already in the chainstate is never revalidated), so the damage is invisible to
the people who would notice it. It surfaces only when someone validates that
history again: a new node joining, or an existing node after `-reindex`, a
restore from backup, or a disk failure. The chain keeps working while quietly
becoming impossible to reproduce.

Two shapes of this:

- a new rule applied to blocks produced before it existed: it stops every
  fresh sync at the first historical block it rejects;
- a rule whose verdict depends on the Bitcoin daemon's view *at the moment of
  validation* rather than on the chain itself, such as the anchor best-chain
  check (rule R3, `03-bitcoin-anchoring.md`): the same block is valid at one
  moment and invalid a few minutes later.

Rules whose verdict depends on **live external state** (anything that queries the
mainchain daemon) deserve particular suspicion: their result is not a function of
the block and its ancestors, but of when the question is asked. Those cannot be
correct retroactively even in principle.

The pattern to follow already exists in this codebase: a height in
`Consensus::Params` plus a predicate, as with `pos_exprace_height` and
`PosExpRaceActive(params, height)`:

```cpp
if (PosExpRaceActive(params, height)) {
    // the new rule
}
```

**For mainnet, set the gate and forget it.** Mainnet is not live yet, so every
gate can simply be set to an activation height that makes the rule active from
block 1. Doing that at the time the rule is written costs nothing, matches the
behaviour everyone expects, and means the retroactivity question never has to be
revisited for that chain. Do not leave gates at `0` intending to "fill them in at
launch": that is how a rule ends up ungated.

**A rule that only ACCEPTS more does not need a gate, and should not have one.**
The hazard above is retroactive *rejection*: history that was valid when it was
produced becoming invalid on revalidation. A change that relaxes a rule cannot do
that (every block that was valid before is still valid), so gating it buys
nothing and costs the thing that matters most, which is that a fresh chain
behaves the same as the live one. The unblinded-reissuance rule
(`confidential_validation.cpp`) is exactly this shape: transactions every node
rejected today become valid, none the other way, so it is active from height 0 on
every chain including regtest and mainnet. It is still a HARD FORK for the live
network (old nodes reject blocks containing the newly valid transactions), and
so still needs an all-at-once cutover; that is a deployment question, not an
activation-height one. Say which shape a change is in its commit message.

**Every consensus change bumps the version, in the same pull request.** A
relaxation is the case most likely to skip this, because it needs no activation
gate and reads like an ordinary merge. Skipped, it leaves two builds that report
the *same version* and disagree about which blocks are valid: a peer running the
older one forks off at the first block the change makes valid, and nothing in
`getpeerinfo` tells the two apart. So:

- bump `_CLIENT_VERSION_MINOR` in `configure.ac` in the same PR as any change to
  consensus validation, relaxations included, and say in the commit message which
  blocks become valid or invalid;
- tag the release commit after it merges (see
  [doc/sequentia/release-versioning.md](doc/sequentia/release-versioning.md)),
  otherwise the download page keeps serving the previous build;
- do not produce a transaction that exercises a new rule on a live chain until
  every node reports the bumped version;
- confirm the cutover behaviourally, not by version alone: a peer that has not
  upgraded shows `synced_headers` frozen one block below the first block using the
  rule while its byte counters keep climbing. `contrib/sequentia/peer-stall-check.sh`
  reports exactly that and belongs in the cutover checklist.

**Whatever the shape, a fresh chain gets it from genesis.** Regtest, a future
testnet and mainnet must never have to be told about a rule the live testnet
already has. That is what makes a new chain reproducible from this source tree
rather than from the live network's history.

### A one-time intervention is chain-scoped, not just height-scoped

`Consensus::UtxoRecovery` (`consensus/params.h`) is the one exception in the tree
to "consensus is a function of the block": a deterministic UTXO-set rewrite,
applied at one height on one chain: a one-time recovery of two testnet outputs
whose keys were lost. Read the
comment on `CTestNetParams::consensus.utxo_recovery` before going anywhere near
it.

It is written down here for one reason: **a one-time intervention must be gated
on the chain's GENESIS HASH, not only on a height.** A height gate alone means a
fresh chain inherits somebody else's accident the moment it reaches the same
block number. So the table names the genesis it belongs to, empties itself if it
is ever carried onto another chain, and is empty by default everywhere else.

Do not add entries to it. A second accident is a reason to fix the process that
caused the first, not to run this again.

### Design invariants

These rules are easy to break by accident when adapting Elements code or writing
regtest tests:

- **Transparent by default.** Unlike Elements, addresses in Sequentia are
  unblinded bech32 and confidentiality is opt-in. An operation that works only
  on the confidential path is a bug. Both public chains (`test` and `sequentia`)
  set `m_default_blinded_addresses = false` in `src/chainparams.cpp`, whereas
  custom chains keep the Elements default (`true`). A regtest node reproducing
  production behaviour needs `-con_default_blinded_addresses=0`.
- **No privileged asset outside staking.** Only SEQ can stake. For everything
  else it is one asset among equals, and fees are payable in any accepted asset.
  A silent fallback to the policy asset is a bug. Both public chains set
  `m_seed_fee_whitelist = false`, so no asset is accepted before the node's fee
  whitelist is configured — either statically (written by hand) or dynamically
  (read from a connected price server). A price server never writes to a node,
  and nothing moves from a price-feed API into the whitelist without a price
  server. The public testnet (`test`) connects to the network's price server
  (`-feepriceserver`, `src/feepriceserver.cpp`) and populates its whitelist at
  startup. Mainnet (`sequentia`) has no default price server and starts empty
  and static, accepting nothing and refusing to send until configured. Custom
  chains default to seeding SEQ at 1:1; to reproduce mainnet on regtest pass
  `-con_seed_fee_whitelist=0`, and to reproduce testnet add
  `-con_default_fee_price_server=<url>`.
- **Bitcoin anchoring is supreme.** Every block references a Bitcoin block
  header; if that anchor is reorganized away, Sequentia reorganizes with it in
  real time. Immediate finality is modulo Bitcoin: a certified block is final
  against all internal competition, including a better-certified sibling, but
  finality never blocks an anchor-driven reorganization. The immediate-finality
  gate is enforced only on nodes watching Bitcoin (`-validateanchor`), because
  that watcher is what lowers the finalized point on an anchor reorganization; a
  node without `-validateanchor` falls back to plain most-work fork choice and
  follows the reorganization transitively. See the comments around
  `ContextualCheckBlockHeader` in `src/validation.cpp` and
  [doc/sequentia/03-bitcoin-anchoring.md](doc/sequentia/03-bitcoin-anchoring.md).

### Copyright

By contributing to this repository, you agree to license your work under the MIT
license unless specified otherwise in `contrib/debian/copyright` or at the top of
the file itself.
