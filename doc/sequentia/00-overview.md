# Sequentia - Design & Operations Specification

Sequentia is a **Bitcoin sidechain** built on
[Elements](https://github.com/ElementsProject/elements), the Bitcoin Core
derivative that also powers Blockstream's Liquid Network. It inherits Elements'
UTXO model, Bitcoin Script, Confidential Assets, and asset-issuance machinery,
and adds four defining properties that distinguish it from Liquid.

This document set is the definitive specification of those properties and a
manual for operating the network. It describes the system as built. The
network running today is the **public testnet**, anchored to Bitcoin
testnet4; there is no Sequentia mainnet.

## The four defining properties

1. **Open ("no-coin") fee market.** There is no mandatory native fee asset. A
   user may offer *any* issued asset as a transaction fee. Proposing a fee asset
   is permissionless; *accepting* it is each block producer's choice. Producers
   value heterogeneous fees against a common reference unit using an
   exchange-rate whitelist, written by hand (static) or read from a price server
   the node is connected to (dynamic),
   and build the most valuable block they can from the transactions paying in
   assets they accept. The Sequence token (SEQ), the staking asset, holds **no
   privileged fee status**: on the testnet and the mainnet no asset is listed
   before a node's whitelist is written (a custom chain may pre-list it, by its
   own setting). A testnet node is connected to the network's price server and takes
   its list as it starts; a mainnet node starts empty until its operator writes
   the list or connects to a price server. A producer may price SEQ, refuse it,
   or accept other assets instead. Unlisted means unaccepted, for
   SEQ as for anything else. See
   [`02-open-fee-market.md`](02-open-fee-market.md).

2. **Bitcoin anchoring.** Every Sequentia block references a Bitcoin block whose
   height is non-decreasing along the chain. A Sequentia node therefore maintains
   a connection to a Bitcoin node. If Bitcoin reorganizes away a referenced
   block, every node that watches Bitcoin (`-validateanchor`, the default)
   reorganizes Sequentia with it; finality never blocks that reorganization.
   Otherwise a block certified by a quorum of the committee is final against
   competing Sequentia blocks on a node that watches Bitcoin, once it has stood
   on the active chain for its observation window (3 seconds by default) with no
   unresolved competing certificate at its height (chapter 04, §6). The quorum
   is a strict majority of the committee: honest members cannot certify two
   blocks at one height, and section 12.4 of
   [`proposals/autonomous-committee.md`](proposals/autonomous-committee.md)
   states what members who deliberately sign twice would need in order to.
   Reorg-following binds Sequentia's reorg risk to Bitcoin's, which is what
   makes real-time cross-chain atomic swaps against native BTC possible with no
   extra reorg-protection timelock.
   See [`03-bitcoin-anchoring.md`](03-bitcoin-anchoring.md).

3. **Proof-of-Stake consensus.** Block production is a stake-weighted election
   with private VRF sortition; a committee certifies each block with a single
   aggregated signature (BLS12-381 by default; MuSig2 the `-posbls=0` fallback);
   that certificate is what makes a block final in the sense of (2). The public
   testnet runs the **public fixed-size committee** (`-pospubliccommittee`, cap 250, quorum 126)
   with compact bitfield certificates. Voluntary Bitcoin checkpoints resist
   long-range attacks. SEQ is the staking asset and the one thing that confers
   production eligibility. See [`04-proof-of-stake.md`](04-proof-of-stake.md).

4. **Bitcoin-identical default addresses, opt-in confidential transactions.**
   The default address format matches Bitcoin's, so a wallet can present one
   receiving address for both chains. Because a Bitcoin-format address carries no
   blinding key, confidential transactions are opt-in behind a visibly distinct
   address format: the inverse of Liquid's blinded-by-default model. See
   [`01-architecture.md`](01-architecture.md).

A consequence of (1) and (2): Elements' federated two-way peg is **inherited but
plays no role**. Sequentia configures no parent-chain peg and depends on no
pegged asset. Pegged BTC has no special fee status: it is proposed as a fee like
any other asset, subject to the same per-producer acceptance. Anyone may still
issue their own pegged BTC, but anchoring-based swaps against *native* BTC make
that largely unnecessary; the residual use case is holding BTC value under
confidential transactions.

## Built on Elements

Sequentia is based on Elements 23.3.3. Fixes from later Elements releases are
ported into this tree. The four properties are layered on the
inherited stack: the open fee market on Elements' multi-asset plumbing, anchoring
on its Bitcoin-RPC transport, and Proof-of-Stake on its signed-block machinery.
[`01-architecture.md`](01-architecture.md) describes that substrate and how each
property attaches to it.

## Reading guide

The chapters build from design through operation to review:

| Chapter | Contents |
|---|---|
| [`01-architecture.md`](01-architecture.md) | The Elements substrate and how the four properties attach to it: multi-asset/fee plumbing, the Bitcoin-RPC transport, signed blocks, addresses & confidential transactions, validation entry points. |
| [`02-open-fee-market.md`](02-open-fee-market.md) | The reference-unit fee valuation, the per-producer exchange-rate whitelist, fee-replacement (RBF/CPFP) across assets, and paying fees in an arbitrary asset. |
| [`03-bitcoin-anchoring.md`](03-bitcoin-anchoring.md) | The anchor commitment, validation and reorg-following rules, immediate finality, and real-time cross-chain atomic swaps. |
| [`04-proof-of-stake.md`](04-proof-of-stake.md) | The full consensus: stake registry, VRF sortition and leader election, committee certification with BLS aggregation (including the public fixed-size committee), liveness (escaping-stall), fork choice and the finality gate, checkpoints, and the production layer. |
| [`05-operating-sequentia.md`](05-operating-sequentia.md) | The operator and wallet manual: joining the public testnet, configuration, the fee market and price server, anchoring, running a producer, the stake lifecycle, monitoring, and the bundled tooling. |
| [`06-tokenomics-and-launch.md`](06-tokenomics-and-launch.md) | Sequence token (SEQ) supply and distribution, the genesis-seeded bootstrap, the bundled chains, and what is a governance decision versus fixed in code. |
| [`07-security-and-audit.md`](07-security-and-audit.md) | The security model, the internal reviews and their resolved findings, features beyond the implemented scope, and implementation status. |

The directory-level [`README.md`](README.md) indexes everything else here:
runbooks, design documents (with per-document status), and the historical
correspondence records.
