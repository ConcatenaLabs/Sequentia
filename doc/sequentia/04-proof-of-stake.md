# Proof-of-Stake consensus

Sequentia's consensus is Proof-of-Stake. Block production is a stake-weighted
election with private VRF sortition; a committee certifies each block with a
single aggregated signature (BLS12-381 by default; MuSig2 the `-posbls=0`
fallback); and the certified block is final the moment
it is accepted, subject only to a Bitcoin reorg of its anchor. SEQ is the staking asset and the one thing that confers
production eligibility. Voluntary Bitcoin checkpoints resist long-range attacks.

This chapter is the full consensus specification: the stake registry, leader
election and VRF sortition, committee certification and aggregation, liveness,
fork choice and the immediate-finality gate, anchor freshness, long-range
defenses, and the production layer.

## 1. Overview

The consensus is a BFT protocol in the shape of the Sequentia whitepaper:
committee certification with strict-majority countersignatures, private VRF
cryptographic sortition for leader election, and Bitcoin checkpoints against
long-range attacks. Committee *membership* comes in two regimes (§4): private
threshold VRF sortition (up to 100 members, the paper's 51-of-100), or the
**public fixed-size committee** (`-pospubliccommittee`) whose membership is a
deterministic public schedule prefix with the quorum derived from the actual
committee size - the regime the public testnet has run since the 2026-07-05
re-genesis (cap 250, quorum 126). It is built on the *signed-block*
substrate Sequentia inherits from Elements - Elements replaces Bitcoin's
proof-of-work with a per-block signature carried in the header, and Sequentia
drives *who* must sign each block from the stake-weighted election rather than a
fixed federation. See [`01-architecture.md`](01-architecture.md) for the
signed-block machinery (`consensus.signblockscript`, the `CProof` /
`m_signblock_witness` solution plumbing, and the `CheckChallenge` /
`CheckProof` validation entry points) that this layer attaches to.

PoS changes exactly one thing about signed blocks: the block *challenge* is
**computed per block** from a stake-weighted, anchor-seeded election instead of
being inherited as a fixed federation script. The signature itself rides the
existing solution plumbing untouched. Validation therefore splits across two
stages, because the stake registry mirrors the *active tip's* UTXO set while
headers and blocks may be accepted far ahead of it or on another branch:

| Stage | When | What it checks |
|---|---|---|
| `CheckChallenge` | header time | the challenge's *form* only - a recognized PoS leader/committee challenge |
| `ContextualCheckBlockHeader` | header time | the **minimum block spacing** - registry-independent, so it binds a header before its block is fetched |
| `CheckPosStakeRules` | `ConnectBlock` (registry = parent state) | the election: leader is a registered staker, the VRF proof and slot, the committee, and the quorum |
| `CheckProof` | block-connect | the block signature satisfies the challenge - the block really is signed by the leader (and the aggregate by the committee) |

Everything registry-dependent waits for connect time, where the registry equals
the block's parent state, so headers-first sync and parallel block download can
never mis-evaluate eligibility.

The chain is enabled with `-con_pos`. The defining flags layered on it are
`-posvrf` (private sortition), `-posaggcommittee` (single-signature committee
aggregation; `-posbls` selects the scheme), `-pospubliccommittee` (the public
fixed-size committee; requires `-posbls`), `-poscommitteesize`,
`-posslotinterval`, `-posunbonding`,
`-posminstake`, `-poscheckpoint`, and `-poscheckpointdepth`. The bundled
Sequentia chains enable VRF and BLS committee aggregation by default;
`-posbls`, `-pospubliccommittee`, and `-poscommitteesize` are network-wide
consensus rules, so every node on a given network must agree on their values.
The mainnet parameters pin them, together with the other `-pos*` consensus
flags, and a node that passes any of them refuses to start; the testnet
defaults to the public committee at a cap of 250 and refuses a value that
conflicts with its own.

## 2. The stake registry

The stake registry is the map `{staker pubkey → stake weight}` from which every
election is computed (`src/pos.{h,cpp}`, `StakeRegistry`). On the bundled chains
it is built entirely from on-chain stake.

### The on-chain UTXO layer

Stake is registered by holding SEQ in a **staking output** - the bare script

```
<csv> OP_CHECKSEQUENCEVERIFY OP_DROP <pubkey> OP_CHECKSIG
```

holding an explicit policy-asset (SEQ) amount. The script has an optional
extended form carrying the staker's **committee BLS registration**, needed to
join the public fixed-size committee (§4):

```
<csv> OP_CHECKSEQUENCEVERIFY OP_DROP <blspubkey(48)> OP_DROP <pop(96)> OP_DROP <pubkey> OP_CHECKSIG
```

where `blspubkey` is the 48-byte BLS public key the staker will sign committee
certificates with and `pop` its 96-byte proof-of-possession (closing the
rogue-key attack). Both are derived deterministically from the staking key
(`getblsregistration`), so a staker manages one key;
`getstakescript <pubkey> null <csv_seconds> <blspubkey> <pop>` builds the
extended script (`ParseStakeScriptFull`, `src/pos.cpp`). While such an output is unspent,
its amount adds to its key's weight, indefinitely: the lock gates *withdrawal*,
not participation, so a staking output keeps its weight for as long as it is
unspent - once the lock matures it still stakes until actually spent, and it
never needs renewing. Holding ordinary (non-staking-output) SEQ confers no
weight; staking is opt-in. The `OP_CHECKSEQUENCEVERIFY` lock - the
whitepaper's stake locktime - is enforced by the script itself.

**A BLS registration carries its staking key's statement and a staker-bound proof**
(`Consensus::Params::pos_stake_auth_height`; the mainnet and custom chains from
their first block, the testnet from the height set for it;
`-posstakeauthheight` moves it on a custom chain, and 0 turns it off). From this
height the 96-byte proof-of-possession inside a registering output signs
`(blspubkey || pubkey)` under the staker-bound domain tag
`SEQ_STAKER_POP_BLS12381G2_XMD:SHA-256_SSWU_RO_POP_` (`registerstake` and
`getblsregistration <privkey> [staker_pubkey]` derive it; pre-activation outputs
and committee gossip keep the unbound `BLS_POP` proof), so another staker cannot
copy `(blspubkey, pop)` into an output under its own staking key
(`bad-stake-bls-pop`). A registering output also needs, in the same transaction,
the staking key's **authorization output** naming its index:

```
OP_RETURN <"SEQBLS"> <stake_vout> <expiry_height> <signature(64)>
```

The signature is a BIP340 signature by the staking key over the tagged hash
(tag `Sequentia/stake-bls-auth/v1`) of the genesis hash, the SHA256 of the
registering output's **whole script**, the outpoint of the transaction's **first
input** and the expiry height. The script holds the staking key, the BLS key and
its proof, the unbonding delay and any vesting lock, so the statement authorizes
only the exact output the staker named, lock and delay included. The amount is the
funder's. That outpoint can be spent only once, so an authorization cannot be
copied into another transaction, on this chain or any other. The expiry is the
last block height the authorization can be mined in: the signer may not control
that outpoint, so nothing else it does can void a statement that was never mined. It is a statement by
the key about one output, separate from any signature on the transaction. A
failure is `bad-stake-bls-auth`, and an authorization past its expiry
is `bad-stake-bls-auth-expired`, in the mempool, in a template and in a block; a
coinbase cannot carry a registration. A transaction whose authorization has
expired leaves the mempool, and the wallet marks it refused and counts its coins
as spendable again. It cannot be mined unless the chain reorganizes back below
its expiry height; if one does, the wallet locks those coins again and resends
it. A fee bump never signs: it carries a statement
byte for byte, moving only the output index, which is outside the signed message,
and refuses if the statement has expired or the replacement would change its first
input or its output; the operation is then issued again. `registerstake` does
all of this, and `getblsauthorization` signs one for a transaction assembled by
hand. For a transaction it funds itself the wallet signs for 144 blocks by default
(`-posauthexpiry`, up to 10,080): long enough to outlast an ordinary wait in the
mempool, and counted in blocks so that a chain stall does not use it up.
`getblsauthorization` and `getrecordauthorization` sign for a transaction another
party assembles and default to **12 blocks**; `getblsauthorization` takes the exact
staking script (`getstakescript`) and refuses one that does not name its key.
**Sign for a transaction another party funds only with a short expiry:** nothing
the signer does later voids that statement, and until it expires it can be mined
after a later registration. A standard transaction holds one `OP_RETURN` and so one
authorization: registering several stakers takes one transaction each. Under
delegation the key that signs is the one the output names: a pool's operator
registers the signer's key, and neither a delegator nor the operator can set
the other's.

**Which outputs need one.** A registering output is one that counts as stake (an
explicit, non-zero amount of the policy asset in a staking script whose lock is
at least the chain's minimum) and whose script carries a BLS key; the rule binds
only where the public committee is on (the mainnet and the testnet; a custom
chain with `-pospubliccommittee`). Every such output in a transaction needs its
own statement. A staking output without a BLS key, or one that does not count as
stake, registers nothing and needs none.

**How a statement is encoded and judged.** The same rules hold for both kinds of
statement, the BLS authorization here and the record statement below; only the
marker, the tag and the key differ.

- *The signed hash* is BIP340's tagged hash, one SHA256:
  `SHA256(SHA256(tag) || SHA256(tag) || genesis || SHA256(script) || txid || n || expiry)`,
  where `tag` is the ASCII string `Sequentia/stake-bls-auth/v1` (or
  `Sequentia/stake-record-auth/v1`).
- *Byte order.* `genesis` (the chain's genesis block hash) and `txid` (that of
  the outpoint the transaction's first input spends) enter in their internal
  byte order, as they are serialized in a block header and an outpoint: the
  reverse of the hex an RPC prints. `n` (that outpoint's index) and `expiry` are
  4-byte little-endian.
- *`SHA256(script)`* is over the named output's `scriptPubKey` bytes alone, with
  no length prefix.
- *The key.* The signature is a 64-byte BIP340 signature (no sighash byte) that
  verifies under the x-only form of the key the script names, its 32-byte X
  coordinate, with no tweak: the staking key of a registering output, the
  controller of a delegation record, the signer of a payout record.
- *The output* is exactly `OP_RETURN`, a 6-byte push of the marker (`SEQBLS` or
  `SEQREC`), the output index, the expiry, and a 64-byte push of the signature,
  with nothing after. The index and the expiry are written as script numbers are
  written by `CScript << n`: `OP_0` for 0, `OP_1` to `OP_16` for 1 to 16,
  otherwise a minimal push of the minimal little-endian number, at most 4 bytes.
  The index is 0 or more and the expiry 1 or more, both at most 2^31-1. Any other
  bytes are not a statement, only an inert data output.
- *Value, asset and position* are not checked: consensus reads the output's
  script only, and the statement may sit at any output index, before or after
  the output it names. The node's wallet makes it an explicit zero-value output
  of the pegged asset. A standard transaction holds one `OP_RETURN`, so a
  statement takes the place of any other data output.
- *One per output.* If two statements of one kind name the same output index,
  whatever that output is, the transaction carries no statement of that kind,
  and each output that needed one is refused. A statement naming an output that
  needs none is inert.
- *The height.* A statement is valid in a block at or below its expiry height
  and expired above it. A block is judged at its own height; the mempool and the
  block template judge a transaction at the height of the next block, the tip's
  plus one, and the mempool drops one whose next block would be above its
  expiry.
- *Below the activation height* a statement is not read at all: a transaction
  is judged as if it carried none, whatever it carries. So a wallet that cannot
  tell whether the rule is active may sign anyway; the node's wallet signs
  whenever the chain has an activation height, even below it. When the next
  block crosses `pos_stake_auth_height` — either as the chain advances or across
  a reorganization — the mempool evicts registering transactions and their
  descendants whose BLS proof of possession belongs to the other side of the
  boundary. `getdeploymentinfo` reports the rule as `stakeauth`: its `height`
  when one is set, and `active` when the next block is bound by it.
- *The wallet's expiry* is its tip height plus `-posauthexpiry` (144 by
  default), so the statement is valid in the next 144 blocks; the two RPCs that
  sign for another party's transaction use the node's tip plus 12.

A staker already bonded at the minimum registers its key without a second
minimum stake: `registerstake` accepts any amount that relays when the wallet
holds the key, the key already commands eligible weight, and the output carries a
registration.

**The newest registration decides, and live outputs reserve their keys.** A staker's BLS
key is the one on its registering output with the greatest creation height, and
one block may hold only one key per staker (`bad-stake-bls-conflict`). From
`pos_stake_auth_height` or `pos_finality_height`, whichever binds first, new
registrations may not claim a key reserved by another staker
(`bad-stake-bls-duplicate`). Every live registering output reserves its key
until spent, including older registrations. A staker can replace its key in one
transaction. At explicit finality activation, each previously shared key has
one canonical owner: a configured registration takes precedence, then the
oldest unspent registering output, with equal heights resolved by the smallest
staking public key. Only that owner may use the key on the finality committee.
Certificates below activation use the historical registrations. Spending a
registering output or reorganizing the chain recomputes ownership from the
resulting registry. Admission and block validation apply the same uniqueness
rule, and queued duplicate claims are removed as the rule or registry changes.

What a statement does and does not promise:

- A statement cannot be copied to another transaction or chain, and one past its
  expiry cannot be mined unless the chain reorganizes back below its expiry
  height. It covers the output's whole script, so the output is exactly the one
  the staker named.
- A statement the staker signed, still inside its window and with its first
  input unspent, can be mined after a later registration and then decides,
  because "newest" means last mined and not last signed, whether the later mining
  follows a reorganization or a later broadcast. The expiry bounds only when such a statement can **first be mined**;
  a registration or record that is mined stays in force until it is spent or
  superseded, like any other. A statement does
  not name the key it replaces, so that a valid recovery is not voided when a
  reorganization changes the key beneath it. A staker rotating away from a
  compromised key should wait out the expiry of anything it signed for that key,
  and register again if the old key returned.
- If a staker spends its newest registering output while an older one with
  another key stays unspent, the older key is in force again; `withdrawstake`
  refuses to do that while the key would keep a seat, and a remainder re-registers
  only a key the wallet derives from the staking key, deriving a staker-bound
  proof of possession for the remainder from `pos_stake_auth_height` and a plain
  proof below it.

**Two-step unbonding** (`Consensus::Params::pos_unbond_height`; the mainnet and
custom chains from their first block, the testnet from height 159,000;
`-posunbondheight` moves it on a custom chain, and 0 turns it off). Because the lock runs from the
output's creation and the weight lasts until the spend, a stake older than the
lock could otherwise sign at one height and leave at the next, its keys worth
nothing to their owner long before a Bitcoin checkpoint secured what they
signed. Where the rule is active, a staking output may only be spent into
another staking output or into an **unbonding output** of the same key,
`<"SEQUNBOND"> OP_DROP <pubkey> OP_CHECKSIG`, which carries no weight: the stake
stops counting as soon as it is created. An unbonding output may be spent only
once the parent chain has advanced `pos_unbond_anchor_depth` blocks (2,016, the
checkpoint depth; `-posunbonddepth` on custom chains) past the anchor of the
block that created it - counted in Bitcoin blocks, like the checkpoint, so the
two cannot drift apart if the Sequentia cadence changes; on a chain without
anchoring, in Sequentia blocks. The only value that may leave a stake on the way
out is the network fee paid in SEQ, up to 1% of the staking outputs the
transaction spends (`CheckPosUnbondingTx`, reject reasons `bad-unbond-required`
and `bad-unbond-premature`). A fee paid in another asset, from other inputs, is
not taken from the stake and so needs no allowance: the whole stake goes to the
unbonding output.

The layer is a pure function of the UTXO set: it is rebuilt from the UTXO set at
node startup and mirrored exactly on every tip connect and disconnect, so it is
reorg-safe. Confidential outputs cannot carry weight, because their amounts are
hidden. The staked asset is always SEQ (`::policyAsset`), which `StakeFromTxOut`
requires; this staking-weight role is SEQ's *only* privileged status - for fees
SEQ is just another asset (see [`02-open-fee-market.md`](02-open-fee-market.md)).

On-chain staking outputs are **standard relay and mempool outputs**. When PoS is
enabled the staking script is recognized as standard, so a stake-registration
transaction relays across the network and is mined under default policy like any
ordinary payment - no special relay configuration is required.

The CSV lock is compared as a wall-clock duration (`PosStakeLockSeconds`
against `-posunbonding × posslotinterval`), so it may be height-based *or*
time-based (BIP68 512-second units). Time-based encoding is what lets the lock
exceed the 16-bit height-CSV range, which is required to lock stake longer than
the ~2-week Bitcoin checkpoint window at fast slot intervals.
`getstakescript ... csv_seconds=<n>` builds a time-based staking script. The
stake lifecycle is described operationally in
[`05-operating-sequentia.md`](05-operating-sequentia.md).

### The minimum-stake floor

`-posminstake` (atoms) is the floor a key must meet to be an eligible
blocksigner. Sub-floor stake is dropped from the leader schedule, from VRF
committee membership, and from the eligible-total sortition denominator - a
single chokepoint (`PosIsEligibleStake`). The whitepaper sets the floor at
0.01% of supply (40,000 SEQ); the bundled chains set it accordingly. The floor
defaults to 0 so it never silently breaks small-weight test chains. It is
enforced at connect time (`bad-posvrf-leader-below-min`) and at the producer
RPCs.

### The delegation layer: weight is keyed by SIGNER, not owner

The registry the elections actually read is keyed by **signer**. A staker (the
**controller**) may lend its weight to another key by holding an unspent
**delegation record**, a third bare script:

```
<"SEQDEL"> OP_DROP <signer> OP_DROP <controller> OP_CHECKSIG
```

`GetWeight` and `Weights` re-key the merged weight onto signers, so leader
election, VRF sortition and the eligibility floor all see what a *signer*
commands rather than what an owner holds. Like the weight and BLS layers, the
delegation map is a pure function of the UTXO set (`m_deleg_utxo`), so it is
reorg-safe by construction and rebuilt from scratch at startup.

Three properties follow from the record being a **separate output** rather than
a field inside the staking script, and they are the whole design:

- **The signer can never spend the stake.** Only the controller's key appears in
  the staking output's `OP_CHECKSIG`, and the record does not change that.
  Delegation is non-custodial in the strict sense: no coin moves to delegate, no
  coin moves to stop, and the key that *can* move the coins never has to be
  online. This is also what removes the hot-key hazard from ordinary staking,
  since a staker may delegate to its own hot key and keep the cold one offline.
- **It survives a vesting lock.** A staking output carrying a multi-year
  `liquid_locktime` cannot be spent at all, so a signer named inside it could
  never be replaced: one compromised operator key would be irrevocable for the
  whole lock. Re-pointing spends only the record.
- **Leaving is unilateral.** Spending the record needs the controller's
  signature and nothing else. There is no unbonding delay on it, no cooperation
  and no notice.

Two rules keep the map well-defined:

- **Resolution is one hop, never chained.** If A delegates to B and B delegates
  to C, A's weight counts for B and B's own weight counts for C. Chasing chains
  would admit cycles.
- **Only the controller creates a record** (from `pos_hardening_height`). A
  record is valid only in a transaction that spends a coin only the
  controller's key can spend — a P2PK/P2PKH/P2WPKH output of the key, its
  staking or unbonding output, or its previous record (which every rotation
  spends) — so that nobody else can publish a dust record naming a controller
  and redirect its weight. `delegatestake` arranges it by paying a small amount
  to the key's P2WPKH and spending it in the record's transaction
  (`authorization_txid`). A record naming the controller as its own signer is
  refused, and so is a record spent
  and re-created byte for byte in one block (`bad-record-recreated`). The same
  authorisation applies to payout records and their signer
  (`bad-payout-unauthorized`): without it anyone could have announced a DIRECT
  policy paying themselves from any producer's blocks.
- **The record carries its key's own statement** (from
  `pos_stake_auth_height`, the height of the BLS authorization above): a
  statement about the record itself, separate from any signature on the
  transaction. A record needs, in the same transaction, an output

  ```
  OP_RETURN <"SEQREC"> <record_vout> <expiry_height> <signature(64)>
  ```

  holding a BIP340 signature by the controller (delegation) or the signer
  (payout) over the tagged hash (tag `Sequentia/stake-record-auth/v1`) of the
  genesis hash, the SHA256 of the record's whole script, the outpoint of the
  transaction's first input and the expiry height, the last block it is valid
  in. It is encoded and judged exactly as a BLS authorization (above, "How a
  statement is encoded and judged"). Every output that parses as a delegation or
  payout record needs one, whatever its amount and asset (which must be
  explicit, below), except a split record below the split mode's flag day. It therefore covers everything the record says and can be used once, on
  this chain only, and one not mined by its expiry never can be; until then it
  can be mined after a later record of the key, as with a BLS authorization. A
  failure is `bad-record-auth`, and a statement past its expiry is
  `bad-record-auth-expired`, in the mempool, in a template and in a block.
  `delegatestake` and `announcepayout` do all of this; `getrecordauthorization`
  signs one for a transaction assembled by hand.
- **A record is an explicit output** (`bad-record-blinded`, from the same
  height). Its key leaves by spending it, and an explicit output is one its key
  can always spend. A split record
  created below the split mode's flag day needs neither this nor a statement: it
  is recognised by the height that created it, so it stays inert for good.
- **Spending a record.** `reclaimstakerecord` spends a delegation or payout
  record whose key the wallet holds, including one the wallet does not list,
  such as a record made with `getrecordauthorization`; `scantxoutset` over the
  record's script gives its outpoint. A delegation returns to its controller at that confirmation. A payout
  record not yet in force is withdrawn. One already in force waits like any other
  change: the signer announces its own policy and reclaims the old record once
  that binds.
- **At most one unspent record per controller**, enforced in `ConnectBlock`
  (`bad-delegation-conflict`, `bad-delegation-exists`). Two live records would
  make the resolved signer depend on iteration order, and so on the node. This
  is why re-pointing must spend the old record and create the new one in the
  *same* transaction: as two loose transactions they could be mined in the order
  that produces the second record first, invalidating that block.

The apply/revert path keys every delegation and payout record by its
**outpoint**, never by what it says. The block-wide rules above compare spent
and created records by controller and by script bytes, and the parsers accept
more than one encoding of a record (a marker pushed with `OP_PUSHDATA1`, for
one), so a valid block can create a record naming `(controller, signer)` in one
transaction before a later transaction spends the older record naming the same
pair. Matched by content, that spend would erase the record just created from a
running node while the UTXO set, and so every restarted node's rebuild, holds it.
`AddUtxoDelegation`/`SubUtxoDelegation` and `AddUtxoPayout`/`SubUtxoPayout`
therefore take the record's outpoint, and only that coin enters or leaves.
`PosApplyBlockStake` walks the block one transaction at a time, removing what
each spends before adding what it creates; `PosRevertBlockStake` is the exact
inverse, last transaction first; `RebuildUtxoStake` builds the same
outpoint-keyed records from the UTXO set. Where two records of one controller
(or one signer and activation height) are unspent at once, which consensus
allows only between the transactions of a block that replaces one, the record
in force is the one at the greatest outpoint, so all three agree whatever
order they met the records in.

### Payout policies, and why the notice period exists

Delegation moves the *right to produce*, and blocks pay their fees to whoever
produced them. So a pool is trusted for exactly one thing: the reward. An
operator may commit to that on-chain with a payout record, spendable by the
signer:

```
<"SEQPAY"> OP_DROP <activation> OP_DROP <mode> OP_DROP <param> OP_DROP <signer> OP_CHECKSIG
```

`PosRequiredCoinbaseScript(leader, height, seed)` is the single seam: the
producer builds its coinbase from it and `ConnectBlock` enforces the same
function. Three modes ship:

- **DIRECT** - the coinbase must pay a committed scriptPubKey. This prevents a
  *silent* redirect; it does not enforce fairness, since an operator may commit
  to its own address. Trust-minimised, not trustless.
- **LOTTERY** - the coinbase must pay ONE participant drawn weighted by stake.
  Below `pos_hardening_height` the draw used the block's election seed, fixed
  by the parent's anchor, so the parent's producer could compute the draw for
  each Bitcoin block it might anchor to and pick the one paying itself (review
  T2-PAY-1). From that height the draw's seed is fixed by the anchor of the
  block three below and the height (`PosPayoutSeedForChild`): whoever chose
  that anchor could not know who would lead the block it decides. Each delegator earns its exact proportional
  share over time with zero accounting. It does **not** smooth variance: 1% of a
  pool is 100% of one block in a hundred. Of the two reasons pools exist, this
  addresses participation below the floor but not variance reduction. Operator
  commission is in basis points; at 0 bp the operator still earns as one
  participant among the rest.
- **SPLIT** - the coinbase must pay an on-chain pot, and anyone may broadcast
  the claim (`claimpoolrewards`) that distributes it: each delegator is paid
  its exact proportional share of every pot output it was eligible for, at its
  own controller key. A pot created from `pos_hardening_height` is shared among
  the `POS_SPLIT_MAX_PARTICIPANTS` (100) largest participants only, in
  proportion among themselves: the claim pays every participant in one
  transaction, and without a bound a pool of ~1,500 delegators had a pot no
  block could hold (review A11). From `pos_records_v2_height` that cap is
  replaced by rounds: an epoch's pots are paid a bucket of about 32 delegators
  at a time, any bucket by anyone, so a pool may have any number of
  delegators and each can collect its own share. The claim is fully determined by the UTXO set, so no
  payout depends on the operator staying interested, and variance is smoothed
  without any per-delegator accounting. Commission is a bp/10000 chance that a
  block pays the operator instead of the pot. Leaving the pool forfeits
  unclaimed accruals, so claim before you leave. Full mechanism:
  [`split-payouts-design.md`](split-payouts-design.md). Fresh chains carry it
  from genesis; on the testnet it is in force from height 102,150
  (`split_payout_height`).

A producer that has committed nothing keeps everything, which is the default
rather than an abuse.

Consensus requires `activation >= announce_height + g_pos_payout_notice` (1440
blocks, ~1 day at the 60-s spacing, pinned on the bundled chains;
`-pospayoutnotice`, default 2880, on custom chains only). Announcing does not
cancel an earlier policy: the policy in force at height h is the announced policy
with the greatest activation `<= h`, so a pending change and the current rule
coexist until the switch.

Ending a policy takes the same notice. From `pos_hardening_height` the record in
force cannot be spent (`bad-payout-in-force`): without it the coinbase would pay
the signer from the next block, with no notice at all. To stop sharing, an
operator announces a direct payout to itself and waits out the notice; once that
binds, the superseded record can be reclaimed. A record still inside its notice
binds nobody and may be withdrawn at any time.

**The notice period is the only reason a delegator can act at all, and it is
worth exactly what the delegator notices.** Since exit is instant and unilateral,
the entire protection is "see the change, then leave" - which makes surfacing it
a consensus-adjacent requirement rather than a nicety. `listdelegations` reports
every announced-but-not-yet-binding policy against the caller's own stake with
the blocks remaining; `listpools` does the same for the whole network, and the
public board renders it above everything else.

**Not built:** per-delegator epoch reward accounting (the Cardano approach).
SPLIT gives smoothed *and* trustless payouts without it, from a pot the UTXO
set fully determines, so that subsystem is not needed for what it would buy.

### The config layer (custom chains only)

A chain may also be configured with a `-staker=<pubkeyhex>:<weight>` layer
(repeatable), a stake set fixed in configuration rather than on-chain. This
exists only on custom chains. The bundled Sequentia chains are **on-chain-only**:
they carry no `-staker` entries and derive all weight from the UTXO layer. The
genesis-seeded launch bootstraps from a genesis staking output, not from
`-staker` config - see [`06-tokenomics-and-launch.md`](06-tokenomics-and-launch.md).

## 3. Leader election & VRF sortition

### The election seed

The per-slot seed is **anchor-derived and deterministic**:

```
seed_h = ComputePosSeed( parent block's Bitcoin-anchor hash, height h )
```

The seed is built from the parent's committed Bitcoin-anchor hash and the
height - both header fields fixed at block-index creation, so the seed is
identical on every node. It is deliberately *not* the Sequentia block hash (which a
producer could grind) and *not* a VRF score. The anchor hash is Bitcoin's
proof-of-work, which a Sequentia producer cannot bias; its only freedom is which
recent, monotone, anchor-valid Bitcoin block to reference, and that choice sets
the seed of the *next* block. See
[`03-bitcoin-anchoring.md`](03-bitcoin-anchoring.md) for the anchor commitment.

What that freedom is worth depends on the committee regime (§4). Under threshold
VRF sortition the producer cannot see the committee a seed would give, because
membership is each staker's private VRF output, so the choice is blind. Under
the public fixed-size committee the committee is a public function of the seed
and the registry: a producer that leads a block can compute the next committee
for each of the `k` anchors open to it and take the one that seats most of its
own coalition. The gain is bounded. It is the best of a handful of choices, it
is available only on blocks the coalition leads, and nothing carries over from
one block to the next, since each committee is seeded by an independent Bitcoin
block. At a cap of 250 against a coalition holding one third of the stake, the
chance of the coalition holding a quorum of a given committee is about 1.8e-8
with no choice of anchor and about 3.6e-8 with four (`committee-seed-grind.py`,
beside this file, computes the table).

Two alternatives do not remove it. Seeding from an anchor further back only
hands the same choice to an earlier producer; the capture probability has no
term for the depth. A seed chained from the participants' own VRF outputs would
replace an external beacon that no Sequentia actor can influence with an
internal one that a participant can bias by withholding. If the residual ever
needs to shrink, the lever is the committee cap.

### Private VRF sortition

A verifiable random function makes the schedule unpredictable to everyone but
the winner. For a secret key `sk` (public `Y = sk·G`) and input `alpha`, the
holder of `sk` computes a 32-byte pseudorandom output `beta` and a proof `pi`
such that anyone with `(Y, alpha, pi)` can verify `beta` is the unique correct
output - but nobody without `sk` can predict it. A staker learns *privately*
whether it won a slot and publishes the proof only when it produces a block.

The primitive is **ECVRF-SECP256K1-SHA256-TAI** (`src/vrf.{h,cpp}`), structured
per RFC 9381 over secp256k1: encode-to-curve by try-and-increment, a public-key-
bound challenge truncated to 16 bytes, the RFC proof encoding (`Gamma‖c‖s`,
81 bytes) and proof-to-hash, with the experimental suite octet `0xFF`. Because
secp256k1 is not an RFC-registered ciphersuite there are no official test
vectors; the construction is pinned by golden known-answer vectors in
`vrf_tests.cpp`. The node exposes `vrfprove` and `vrfverify`.

### From VRF output to slot and committee

For the slot seed, a staker of weight `w` (total eligible weight `W`) computes
`beta = VRF(sk, seed)` and a stake-weighted slot:

```
q    = beta / w                      # 256-bit
slot = ⌊ top64(q) · W / 2^64 ⌋       # in [0, W); lower beta / higher w ⇒ lower slot
```

`PosVrfSlot` is locally checkable from the single published proof - a validator
does not need every staker's `beta`. Eligibility then follows directly:

- `slot < committee_size` ⇒ the staker is a **committee member**. Since
  `P(slot < T) = T·w/W`, the expected committee size is exactly
  `committee_size`, weight-proportionally.
- The **lowest** slot is the **rank-0 leader**; higher slots are fallback
  leaders.

Because computing `beta` requires the staker's private key, the schedule is not
publicly predictable, which mitigates targeted DoS of upcoming leaders and
identity grinding. (Without `-posvrf` the base layer falls back to a *public*
deterministic ranking `H(seed‖pubkey)/weight`; the bundled chains run private
VRF.)

### Exponential-race sortition (the `pos_exprace_height` hard fork)

Legacy leader election was neither exactly stake-proportional nor split-proof.
The Sybil incentive did not come from the weighted slot arithmetic being
slightly off: ranking by the weighted quantity `U · W / w` itself is not
proportional either, but it *punishes* splitting rather than rewarding it. The
incentive came from the election being decided by two *different* keys.

**Which stakers reach the field was stake-weighted; which of them won was not.**
With `U = beta / 2^256`, the legacy slot is `⌊ U · W / w ⌋`, so a staker reaches
slot 0 only when `U < w/W`, and slot 1 only when `U < 2w/W`: the smaller the
stake, the lower the `beta` it must draw before it may offer a block early at
all. The producer's cadence floor then holds every block to at least
`pos_block_spacing` after its parent (`max(slot gate, spacing)`,
`src/pos_producer.cpp`; consensus enforces the floor and the slot gate
independently - see *Minimum block spacing* below), which
collapses slots 0 and 1 into a single offering time, so the proposals a
committee collects in one gossip window routinely include several candidates.
Among them `BackedForRound` ranked by the **raw, unweighted** `beta`. Entry was
priced in stake; the win was not.

Conditional on reaching that field at all, a small identity's `beta` is
therefore drawn from a lower band than a large one's, so it usually takes the
unweighted tiebreak, and the smaller the identity the more decisively.
Splitting sharpens exactly that. Take a 70% staker, whose slot is at most 1 on
every draw, so it is always in the field. A 30% staker held as one identity
reaches the field on 60% of rounds and beats the 70% staker on 70% of those:
about **42% of blocks, 1.4x its stake share**. Split into 15 identities of 2%
each, the group reaches the field *less* often, and by a wide margin: 15 draws
against a threshold 15 times smaller give entry `1 - (1 - 0.04)^15`, about 46%
of rounds against 60%, a 14-point loss. It buys that loss back and more on the
win rate. Each candidate it does field carries a `beta` from a band 15 times
narrower, so it beats the 70% staker on 98% of those rounds rather than 70%:
about **45% of blocks, 1.5x**. In a field of one 80% staker and four 5%
stakers, each 5% staker took about **8% of blocks, 1.6x**.

Netted out, the *split* delta is about three percentage points of block share:
14 points of field entry traded for a near-certain win whenever the group does
appear. The deviation from proportionality underneath it is larger still, four
times that delta, and both are defects. A stake-weighted election must not
reward fragmenting stake at all, because the whole point of weighting by stake
is that identities are free and weight is not; and 1.4x is not "approximately
proportional". (The in-tree evidence for the size of that edge is
the comment in `pos_vrf_exprace`, `src/test/pos_tests.cpp`, which records
the jump for a raw `beta`
ordering key. The precise share figures above came from re-running that model
with *both* halves taken from the legacy rule, which is not a configuration the
tree carries, so read them as the scale of the effect rather than as measured
constants.)

The **exponential race** removes the edge exactly. With `U = beta / 2^256`
uniform in `(0,1)`, a candidate is scored

```
score = -ln(U) · W / w      # PosVrfScoreExp, Q32 fixed-point; lowest wins
slot  = ⌊ score ⌋           # PosVrfSlotExp, capped at POS_VRF_MAX_SLOT
```

`-ln(U)` is Exponential(1), so `-ln(U)/w` is exponentially distributed with rate
`w`; the `W` factor only rescales every staker's score by the same constant,
into the slot units the time-gate already uses, and cannot change who is lowest.
Two standard facts about exponential races then do all the work:

- the minimum of independent exponentials is itself exponential with the
  **summed** rate, and the probability that staker `i` attains that minimum is
  exactly `w_i / W`; and
- `min(Exp(w/2), Exp(w/2))` is distributed *identically* to `Exp(w)`.

The first makes the election exactly stake-proportional: a staker holding 8% of
eligible weight produces the winning candidate 8% of the time, not approximately.
The second makes it **split-proof**: a stake broken into any number of
identities yields a best-of-N draw with exactly the same distribution as the
undivided stake's single draw, so splitting is neither rewarded nor punished.
Both statements are exact in real arithmetic. That exactness is a property of
the distribution, not of the code: the Q32 fixed-point evaluation the node
actually runs approximates `-ln(U)`, and an approximation can only be checked
statistically, never shown exact by simulation. The in-tree check is
`pos_vrf_exprace` (`src/test/pos_tests.cpp`), 30,000 election rounds driven
through the real fixed-point functions: block shares track stake shares, and a
30% stake wins the same share whole as it does split into 15 identities. What it
actually asserts is looser than that summary, and worth reading before leaning
on it: an 80% staker between 74% and 86%, a 5% staker between 3.5% and 6.5%, the
30% stake between 27% and 33% both whole and split, and those last two within 3
points of each other. So the run establishes that the fixed-point evaluation
does not move the outcome by more than those margins, not that it tracks the
ideal any more closely. `pos_vrf_exprace` is the evidence that runs on every
build, and the only evidence this chapter rests on.

The fork also closes the two-key gap that produced the legacy edge. Among
candidates carrying the same Bitcoin anchor height - the committee's primary
ordering key, untouched by the fork and covered in §7 - the candidate ordering
key is now `PosVrfScoreExp`, and the time-gate slot is `⌊ PosVrfScoreExp ⌋`, so
entering the field and winning it are decided by the *same* weighted quantity:
the globally lowest-scoring candidate necessarily holds the lowest slot, so it
offers earliest and wins the field it is in. The cadence floor may still merge
two offering times, and it no longer matters - among equally-anchored
candidates, merging cannot admit one that outranks the lowest score.

In plain terms: give every staker a timer that runs at a speed proportional to
its stake and fires at a random moment, and let the first to fire produce the
block. Splitting a stake buys two timers that each run at half speed, and
because an exponential race is memoryless, the earlier of two half-speed timers
is distributed exactly like one full-speed timer. Two half-speed timers are
worth exactly one full-speed timer, no more and no less, and since the timer
that fires first is also the one the committee backs, a splitter has nothing
left to harvest.

The score is computed in **Q32 fixed point with no floating point**, so every
node derives bit-identical values: `-ln(U)` is evaluated as
`(256 - log2 beta) · ln2`, with the fractional part of `log2 beta` obtained by
the classic bit-by-bit squaring of the mantissa (`src/pos.cpp`). Candidate
ordering uses the fine Q32 score, not the truncated integer slot, so two
candidates that share a slot still resolve deterministically. A zero `beta` or
zero weight yields the sentinel `PosExpScoreInf`, `(POS_VRF_MAX_SLOT + 1) << 32`
or 1,048,577 in slot units. That is above any score a staker of consequential
size can draw, but it is not above every representable one: `-ln(U)` is at most
`256 · ln 2 ≈ 177.4`, so a real score can exceed the sentinel only for a staker
holding less than roughly 1/5,900 of eligible weight, and then only on a `beta`
small enough that the draw never occurs in practice.

**Cadence is unchanged.** The leader is still the lowest-scoring staker and is
still held back by a time gate proportional to its slot (*Time-gating* below).
The two rules even agree closely on how often some staker
draws slot 0, the case consensus lets produce with no wait at all beyond its
parent: `1 - (1 - 1/n)^n` under the legacy rule against `1 - e^{-1}` under the
exponential race. The two agree to within a percentage point for any committee
of a realistic size and converge as `n` grows. The minimum block spacing (§4b)
holds either winner to at least `pos_block_spacing` after its parent in any
case. What the fork changes is *which* staker wins, not how fast blocks arrive.

**It is a height-gated, coordinated hard fork.** Because the two rules elect
different blocks from the same draws, they cannot be mixed on one network: a node
still on the legacy rule backs a different candidate, and rejects as premature
(`bad-posvrf-early`) any certified block whose exponential-race slot opened
earlier than the legacy slot would have. The switch is therefore gated on a single
predicate, `PosExpRaceActive(params, height)`, true when
`consensus.pos_exprace_height` is greater than zero and the block's own height
is at or above it. Every election site consults that one predicate (the connect-time
time-gate in `CheckPosStakeRules`, the producer's own slot computation, the
block-template path, and the committee's candidate ordering), so a node flips all
of them at exactly the same height and no node can be half-forked.

A height of `0` means **disabled**, not active from genesis: `PosExpRaceActive`
requires `pos_exprace_height > 0` before it compares heights (`src/pos.cpp`), so
a chain configured with `0` runs the legacy rule at every height. Mind the
asymmetry with the neighbouring `pos_coinbase_leader_height`, where `0` means
*from genesis*. Custom chains read the height from `-posexpraceheight` and
default to `0`, which is what keeps the fork off by default there; the bundled
Sequentia chains pin it in `src/chainparams.cpp`. Custom is the case that
matters for testing, because `elementsregtest` - the chain the functional test
framework runs by default - is one, which is why `feature_pos_exprace.py` can
drive the activation boundary at all. Plain `-chain=regtest` is **not**:
`CreateChainParams` maps it to `CRegTestParams`, which never reads the flag, so
`-chain=regtest -posexpraceheight=10` is silently ignored. There is nothing for
it to fork in any case, because that chain runs no PoS election at all:
`CRegTestParams` sets `g_con_pos = false` (`src/chainparams.cpp`).

The **public testnet** activated at height **44300**, agreed between the
operators on 2026-07-22 and shipped in release 23.3.7; testnet nodes had to be
running that binary before the chain reached it. It is the one chain where this
is a fork of *live* consensus: the testnet carries a legacy-election history
behind the activation height, and block 44299 is still elected by the legacy
rule. **Mainnet is set to `1`, so the exponential race governs every elected
block from the first one on** (height 0 is genesis, which no election governs).
It is `1` and not `0` precisely because `0` disables the rule here; mainnet is
not live, so this is a launch parameter rather than a fork of live consensus,
and the chain never has a legacy-election era to leave behind - it is carried as
a launch-governance decision in
[`06-tokenomics-and-launch.md`](06-tokenomics-and-launch.md). All three answers
the code pins (mainnet 1, testnet 44300, regtest 0) are guarded by the
`pos_exprace_activation_heights` regression test.

Committee *membership* under the threshold-VRF regime still thresholds on the
legacy slot
(`PosVrfIsCommitteeMember`): this is a leader-election change, and the public
fixed-size committee the testnet runs derives membership from the public schedule
in any case (§4). Covered by `pos_vrf_exprace` (unit: a 30,000-round election
simulation asserting both proportionality and split-neutrality against the real
fixed-point functions) and `feature_pos_exprace.py` (functional: the activation
boundary itself, with a peer validating every block across it).

**Candidate ranking still prefers the freshest anchor.** The fork replaced only
the *secondary* key of the committee's candidate ordering. `BackedForRound`
still ranks proposals by Bitcoin anchor height first, freshest winning, and the
exponential-race score decides only among candidates carrying the *identical*
anchor height (anchor heights counted only up to the Bitcoin height the member
knows, since #286), where the legacy rule used the raw, unweighted `beta` (§7) - the
second of the two keys that produced the Sybil edge above. No anchoring code
is touched. The same-height fork-choice tiebreak of §6 is also unchanged and
remains the top 64 bits of the leader's raw `beta`: that key must be computable
from the block body without consulting the stake registry, so it deliberately
does not use the weighted score.

### Time-gating

A block records the leader's VRF proof in a coinbase `OP_RETURN` (tagged
`SEQVRF`), covered by the merkle root and hence by the leader's signature. At
connect time `CheckPosStakeRules` verifies the proof against the leader's
challenge key over the slot seed, recomputes `slot` under the sortition rule in
force at the block's own height, and requires
`block.nTime ≥ parent.nTime + PosSlotGateSeconds(slot)` (`bad-posvrf-early`).
The gate is the slot multiplied by a unit: `pos_slot_gate_seconds`, 10 seconds
on both real chains, once the exponential race and the slot gate are active;
`-posslotinterval` (30 seconds) under the legacy rule and on a chain that sets
no gate unit. The unit is smaller than the slot interval because the
exponential-race score is a rate with an unbounded tail, not a bounded rank:
scaled by a whole interval, a long draw silences the chain for that many
intervals, where a smaller unit lets the block spacing absorb most of the tail.
`-posslotinterval` itself stays at 30, since it also scales the unbonding
requirement. So a slot-0 leader may produce earliest; if it is absent, a
higher-slot staker may step in after its slot opens. This is the whitepaper's local wall-clock
round timeout with the lowest-ranked participant as proposer - lowest
exponential-race score from `pos_exprace_height` onward, lowest legacy slot
below it.

## 4. Committee certification & aggregation

A block becomes final by carrying a committee certification: one aggregated
signature by a quorum of committee members, so block size stays (nearly)
constant in committee size. Two questions define the regime: *who is on the
committee*, and *how the certificate is encoded*.

### Committee membership: two regimes

**Threshold VRF sortition** (the base `-posvrf` + `-posaggcommittee`/`-posbls`
model, committee cap 100): the committee is the set of members whose private
VRF slot falls under the committee-size threshold (§3), and the **quorum is a
strict majority of the *expected* committee size** (`PosQuorum`, the paper's
51-of-100), independent of how many members the draw actually selected. The
eligible set is a random variable, which above a large staker pool admits a
failure mode: two disjoint quorums could certify rival same-height blocks.

**The public fixed-size committee** (`-pospubliccommittee`, requires
`-posbls`; **the regime the public testnet runs**) closes that by
construction. Committee membership is the first
`K = min(#BLS-registered stakers, -poscommitteesize)` entries of the
deterministic public schedule (`PosPublicCommittee`, the `PosSchedule` ranking
restricted to stakers with a registered BLS key), and the certification quorum
derives from that **actual** size: a strict majority, plus one at odd `K`
(`PosPublicQuorum`), so any two quorums overlap in at least two members at
every size and the eligible set can never exceed the cap. Membership is
public; **leader election stays private-VRF** (§3). The committee cap can be
raised to `MAX_POS_PUBLIC_COMMITTEE_SIZE` (1000); the testnet runs cap 250
(quorum 126, the classical 1/3-Byzantine bound with margin). Members register
the BLS key they sign with on-chain, inside their staking output (§2), or via
the `-staker=<pubkey>:<weight>:<blspubkey>:<pop>` config form on custom
chains; `getblsregistration` derives the registration from the staking key.

**Seats by stake (from `pos_hardening_height`; 163,000 on the testnet, block 1
on mainnet).** One place per staker, ordered by `H(seed, key)/stake`, capped a
large stake at a single seat and handed the remaining seats almost uniformly to
whoever held many identities, so a coalition split into minimum-stake
identities took far more seats than its stake (review A13): the capture figures
below hold for equal stakes only. From the hardening height the committee is
`K = -poscommitteesize` **seats** apportioned by stake
(`PosPublicCommitteeSeats`): each eligible, BLS-registered staker has a quota
`K·w/W`, receives its whole part, and the seats left over go to the fractional
parts in one systematic draw from the seed, so expected seats equal the quota
exactly and nobody gets more than one seat beyond its whole part. Splitting
stake across identities gains nothing. A member signs once and counts its
seats; the quorum is `PosPublicQuorum(K)` seats, in effect a strict majority of
the stake behind the committee. The bitfield still names members, and the
certificate carries a fourth push, the seat total of its signers, so fork
choice and finality can weigh a header before its block connects; `ConnectBlock`
checks it (`bad-posbls-seats-mismatch`). With equal stakes and as many seats as
stakers, every staker holds one seat, exactly as before.

### BLS certification (the default, `-posbls`)

The block challenge commits to the leader only:

```
OP_2 <leader(33)>                   # the BLS aggregate-committee form
```

The `OP_2` is a version marker. The certificate lives in the block's proof
*solution*, which is excluded from the signed block hash - so the hash the
committee signs does not depend on who signs, which is what lets members
produce non-interactive signature shares independently and lets any node
aggregate a quorum of them (the gossip committee, §9). Two encodings:

- **Full-member form** (sortitioned committees): `<leader_sig> <agg_sig(96)>
  <member_1(258)> ... <member_m(258)>`, each member being
  `secp_pubkey(33) ‖ vrf_proof(81) ‖ bls_pubkey(48) ‖ bls_pop(96)` - the
  members prove their own sortition eligibility and BLS keys inside the
  certificate (`PosBlsCertificate`, `src/pos.h`).
- **Bitfield form** (public fixed-size committee): `<leader_sig> <agg_sig(96)>
  <bitfield(⌈K/8⌉)>`, bit `i` set meaning "committee member `i` signed", in
  the public schedule's order (`PosBlsBitfieldCert`). Because the member set
  and their registered BLS keys are already known from the registry, the
  ~257-byte-per-member certificate collapses to the leader signature, one
  96-byte aggregate, and one bit per seat - the certificate's size is
  effectively independent of committee size (an empty certified block on the
  live testnet is under 700 bytes).

Validation resolves the signers (from the embedded members, or from the
bitfield against the registry-derived public committee), rejects phantom or
duplicate signers, checks the quorum, and verifies the one aggregate signature
against all signer keys in a single batched pairing check
(`PosVerifyBitfieldCertificate` / the full-member equivalent, `src/pos.cpp`; the
BLS12-381 implementation is the vendored `blst`, `src/blst/`).

### MuSig2 certification (the legacy `-posbls=0` fallback)

The primitive is BIP327 over the vendored secp256k1 (`src/musig.{h,cpp}`): it
aggregates a signer set into one 32-byte x-only key (order-independent - the
aggregate depends only on the *set*) and produces one 64-byte signature. A
`q`-of-`m` quorum is realized by aggregating exactly the `q` signing members.
The block challenge commits to the leader plus the aggregate key:

```
OP_1 <leader(33)> <aggkey(32)>      # BuildPosAggChallenge
```

The coinbase carries each member's VRF eligibility commitment (tagged
`SEQCMT`, `pubkey‖proof`), so every validator independently re-verifies
eligibility and re-derives the aggregate: every named member distinct and
within the cap (`bad-posvrf-member-count`), every member sortition-selected
(`bad-posvrf-member-missing` / `-invalid` / `-not-selected`), at least
`PosQuorum(committee_size)` members named (`bad-posvrf-agg-quorum`), and
`MuSigAggregatePubkey(named set) == aggkey` (`bad-posvrf-agg-key`). The
solution is two pushes - the leader's ~73-byte DER signature and the 64-byte
BIP340 aggregate. MuSig2 signing is interactive (two rounds), which is why
this path needs the coordinator flow of §9.

### Sizes and CheckProof

`CheckProof` verifies the leader signature (ECDSA) and the aggregate (BLS or
Schnorr) directly rather than through the script interpreter, because
`OP_CHECKMULTISIG` cannot express one signature over an aggregate of up to 100
(or 250) keys. The per-chain `max_block_signature_size` is sized for the
certification in force: **200** bytes for the MuSig2 path and **32,000** bytes
(`300 × MAX_POS_AGG_COMMITTEE_SIZE(=100) + 2000`, sized for the full-member
form) when `-posbls` is enabled.

(For small custom committees a script form also exists:
`<leader> OP_CHECKSIGVERIFY <q> <c_1..c_n> <n> OP_CHECKMULTISIG`, capped at 16
members because each member is a separate pubkey and signature push. The
aggregate forms above are the paper-scale path.)

### Explicit finality activation

On custom PoS chains, `-con_pos_finality_height=N` selects the first height
with finality certificates and archive commitments. Zero disables activation.
The testnet pins it to 265,500, reached on 23 December 2026. Mainnet, which has
not launched, pins it to 1: finality is in force from its first block, and only
the genesis block has no certificate. The format requires header heights
and a public BLS committee. The finality, revote prevote and revote certify vote
domains are separate. Each revote leader draw uses the anchor of the nearest
non-escape ancestor and samples a seat in committee order.

Activated headers carry a length-prefixed witness after the solution. The
length is 114 for later ordinary rounds and zero otherwise. The header hash
excludes both fields. The leader signs the exact bitfield and aggregate.
Revote certificates carry cold citations in a sixth push tagged `SEQCP`.

A zero-value coinbase output tagged `SEQESC` fixes escape status. Escapes
preserve stake and increment the epoch. An escape selects stake-neutral
transactions up to the normal block weight limit, excluding any transaction
that creates or spends a staking, delegation, payout, or split-payout pot or
round output together with its descendants, and pays collected per-asset fees
to `PosRequiredCoinbaseScript`. When an escape builds on a final ancestor
below an unfinalized certified suffix, it evaluates transactions from the
dropped suffix and the active mempool against that ancestor's rewound UTXO,
stake, and supervision state; if assembly or validation fails for any reason,
it falls back to a coinbase-only escape. Optional `SEQFIN` and `SEQEV`
outputs archive an ancestor proof and up to 32 pairs of conflicting votes.
Verification uses the block's own ancestry and retained parent committees.
The flat committee cache holds up to 1,440 parents. Each activated connection
also stores the committee by parent hash in the genesis-scoped database, so
an older proof remains verifiable after the cache entry expires.

At activation, peers use `getposhdrs` with up to 16 locator hashes.
The reply uses the standard `headers` envelope. Activated certificate
updates travel as `posrndcert` with live justification via `posconfprf`.
The original block stays unchanged. A quorum of verified `posfinalsig`
shares produces a standalone `posfinproof` and triggers fork selection.

Once a walk includes activated headers, the response fits 144 headers and
100 KiB. If a parent lacks verification context the receiver tracks a body
download and resumes from the connected block. A failed certificate with
known context counts against both address and subnet limits.

A block body from a peer meets the same check as a header. Its certificate
verifies against the parent's committee before the block gains an index
entry, a place in the block files or any validation work. A failure counts
against the same limits and disconnects the sender. For a child of the active
tip the committee comes from the tip's stake state. Where the parent's
committee is unknown, the node keeps only a body it requested from that peer
and drops any other without a trace. A body for a header already held is
refused when the certificate it carries fails, and the header stays. A compact
block meets the check before the node rebuilds a body from it, and a forged
certificate in one disconnects the sender as in any other message. An address
or subnet that has spent its failure limit has its unrequested bodies ignored,
compact or full; a body the node asked for is always examined. These
are admission rules for peers. Blocks from RPC, local production and the
node's own block files skip them, and no refusal marks a block invalid.

An active archive pins the representative for a staker and height. Startup
reconciles pins with the persisted chain. Without a pin the lowest admitted
evidence identifier wins, with one replacement per sender per ten seconds.
Each pagination handle freezes its projection for five minutes. After expiry
the caller starts again from the zero cursor. All four walks (evidence,
conflict ranges, targeted conflict dependencies and final votes)
pace snapshot starts across tip changes. Unreserved inbound peers share
start budgets by address and subnet across connections. A non-routable
proxy address has an aggregate allowance of eight connection windows. Non-identical
evidence undergoes verification during both live and startup reconciliation,
even when a preferred representative exists already.

The genesis-scoped finality database keeps verified proofs, evidence and
certificate variants. The finality journal synchronizes a leader reservation
before signing and the exact signed bytes before release. A pending
reservation blocks another signature across restarts. A finality obligation
uses the compressed staking identity and survives rotation of its BLS key.
A generation-zero nomination uses the actual parent. Votes share the scope
across escape parents. An anchor releases a finality obligation for a rival
only when Bitcoin has replaced the held anchor and neither anchor equals or
descends from the other. An undecided verdict leaves the obligation in force.
The legacy signing path stops at activation. At startup the node verifies
its own journal against committee history and restores missing local shares.
Unavailable rival blocks leave restoration pending for a periodic retry.
A rival final vote awaits any anchor-dependent equivocation adjudication before
entering the final-vote pool. Escape retries retain the exact signed body
for the same parent and Bitcoin anchor.
After initial download, outbound connections walk evidence, conflict proofs
and final votes in order. A page must answer the outstanding request on the
same connection within 15 seconds. At the activation parent the first
walk waits three seconds for the block announcement.
Public networks require two completed
outbound peers with distinct network addresses. A private network with one
configured peer requires one. A walk completes after its pending dependencies
resolve, including evidence derived from its final votes. A locally retained
block remains available to verify historical citations and final votes after an
anchor failure. Live evidence
continues to be adjudicated independently. Normal Bitcoin extensions retain
known anchor verdicts and increase their standing depths. The cache retains
every activated active-chain anchor; its 4,096-entry limit applies to other
anchors. A discontinuity
requires fresh verdicts on a dedicated scheduler. A failed Bitcoin tip
poll withdraws the validated tip even when the next poll returns the same
hash. Until validation resumes, activated anchors are undecided and
final voting pauses. Incomplete anchor paths
hold startup completion and producer finality processing. Full nodes prune
old final-vote, header and endorsement rows as the standing active finality height
advances.
Losing the required peers suspends signing.

No row of a member's own journal is ever erased. A final vote binds every later
signature for a block that does not extend it until Bitcoin replaces its anchor
or an escape releases it, and Bitcoin can return to an anchor it replaced, so an
obligation released today can bind again. A vote holds its slot (kind, height,
scope or parent, generation, round), and a Bitcoin reorganization of any depth
reopens that height on the same parent. A stored proposal and a stored escape
hold their parent and anchor the same way. The journal grows by a few rows per
signed height (three for a member that casts both votes and a final vote) and
keeps them.

A stored proposal or escape keeps its transactions only while its height is
within 16 blocks of the final height. Below that the journal keeps the signed
header under the same key, a few hundred bytes instead of a whole block. The
slot stays taken: if a reorganization reopens it, the node has no body to send
again and refuses to sign a second block there. It can still propose on another
anchor. Blocks stored by earlier versions are reduced the same way, at most 64
each time the final height advances.

The cost of a signature does not grow with it. One journal serves every signing
path of a node and answers from an index in memory. Final votes on the active
chain below the block being signed need no judgement, since that block extends
each of them: the highest proves the rest by ancestry, so one comparison covers
them all, and the index keeps the newest 4,096. Every other final vote is a
rival, kept whole and judged at each signature. Vote rows are found by height
for the newest 4,096 heights. The index only says where to look. A
reorganization that reaches below what it holds, a height below the indexed
votes, the first signature after a start, and a row written through another
journal on the same database are each answered by reading the record itself in
full, so every answer is the one a pass over the whole record gives.

## 4b. Minimum block spacing

The chain's cadence is a **consensus rule**, not a convention of the producer
software:

```
block.nTime >= parent.nTime + pos_block_spacing        # bad-pos-spacing
```

`Consensus::Params::pos_block_spacing` is 60 seconds on both real chains, bound
by `pos_block_spacing_height`, and checked in `ContextualCheckBlockHeader`
beside `time-too-old`.

**Why it is not the slot gate.** The gate delays a leader in proportion to its
`slot`, and `slot` scales with the reciprocal of the staker's weight,
so it can never be a uniform speed limit: the winning draw floors to 0 in
`1 - e^-1 ≈ 63%` of rounds, which is exactly when a brake would be needed. Left
to the gate alone, a set holding all the stake can drive the chain to a 17.5 s
cadence, and to 0.6 s if the gate is rescaled to one second per score unit.
Producers are paid in the fees of the blocks they lead and in nothing else -
there is no block subsidy (§3.9) - so the incentive to shorten the cadence is
permanent and grows with congestion, and more blocks in the same time is more
disk, more bandwidth and more validation for every node for ever.

The two parameters therefore stay separate: `pos_block_spacing` answers *how
fast may the chain run*, the slot gate answers *in what order may leaders
propose*. Folding them into one number is what makes every value of that number
a bad trade.

**Why a rule about timestamps is enough.** A validator cannot observe when a
block really appeared, only the time written in it, so written times are the
only thing a consensus rule can bind - and binding them suffices. Producing `N`
blocks costs `N · spacing` seconds of timestamp, and `MAX_FUTURE_BLOCK_TIME`
caps how far ahead of real time timestamps may run, so the long-run rate is
exactly one block per `spacing`, after a one-off burst of at most
`MAX_FUTURE_BLOCK_TIME / spacing` (120 blocks at the current values) that buys
nothing, because the chain then produces nothing until real time catches up.

Note what the check compares: two timestamps **written in blocks**. The
validating node's own clock is deliberately absent, so the verdict is identical
on every node regardless of when either block arrived or how far any local clock
has drifted. The only clock-dependent timestamp rule is the inherited
`time-too-new`, which stays soft - a node retries once its clock catches up -
precisely because it is clock-dependent.

**The producer-side clamp.** `node::PosEarliestBlockTime` holds every stamp to
`parent.nTime + spacing`, whatever the local clock says, and it follows the
spacing **value** rather than its activation height, so a release stops emitting
too-close blocks *before* the rule starts rejecting them. That ordering is not
optional on a running chain. A scan of the first 86,357 testnet blocks found
2,186 closer than 30 s to their parent - 2,183 at exactly 29 s, still occurring
at the tip. They are not cheating: the producer waits correctly and then the
assembler stamps `GetAdjustedTime()`, so a node whose clock trails the previous
producer's by a second writes `parent+29` having genuinely waited `parent+30`.
Activating the rule without the clamp would invalidate blocks honest producers
emit right now, over and over.

**Block weight follows the cadence.** The cap encodes weight *per second*, held
equal to a saturated Bitcoin: `400,000 / 60 s == 4,000,000 / 600 s` (§3.10).
Changing one without the other silently changes how fast the chain grows.

## 5. Liveness - escaping-stall

Normal operation requires a quorum, which fails a young or stalled chain. The
escaping-stall rule restores liveness: a block may be certified **below quorum,
down to a single signer**, but only when the Bitcoin anchor has advanced at
least `POS_ESCAPING_STALL_ANCHOR_GAP` (3) past the parent block's anchor.

The condition is the pure, deterministic function
`PosEscapingStallAllowed(parent_anchor_height, block_anchor_height)`
(`src/pos.h`), computed only from Sequentia-committed anchor heights - no live parent
query enters the validity rule, so every node agrees. When it holds,
`CheckPosStakeRules` relaxes the named-member quorum to a single member; the
block stays a valid aggregate-committee block (every named member
sortition-eligible, `aggkey` equal to the aggregate of the named set) - only the
*count* relaxes. Otherwise the full strict-majority quorum is required.

A producer uses the relaxation only for a block that has had its round: it
assembles below quorum once the round in which it signed the block has ended
without a quorum and a full round has passed since its own signature, so a
block goes out at quorum even with a `+3` gap when the shares of a quorum
arrive within a round of that signature. If the block is refused because
Bitcoin replaced its anchor meanwhile, the member starts the height again and
proposes on Bitcoin's chain as it now is, instead of waiting for the
collection to run out.

The path is self-limiting and abuse-proof: a `+3` anchor gap requires Bitcoin to
have genuinely produced three blocks (~30 minutes), which a healthy
60-second chain never permits, and each further sub-threshold block needs
another `+3` of parent-chain progress. It is what lets a young chain (or a
temporarily under-quorum committee) make progress, and it is what the
genesis-seeded launch uses for its slow start - see
[`06-tokenomics-and-launch.md`](06-tokenomics-and-launch.md). Tested in
`pos_escaping_stall_gap` (unit) and `feature_pos_escaping_stall.py`.

## 6. Fork choice & immediate finality

### The same-height comparator

Signed blocks all have equal nominal "work" (height), so same-height candidates
are ordered by a PoS-specific comparator in `CBlockIndexWorkComparator`
(`src/validation.cpp`), using keys set on `CBlockIndex` at acceptance, and then
the block hash:

1. a **certified block wins** over an uncertified one - `m_pos_certified`,
   whether the block's certificate names at least the certification quorum
   (`PosSlotQuorum`) of the stake state its **parent** leaves, the quorum
   `ConnectBlock` verifies the certificate against, so a full-threshold block
   always beats an escaping-stall or leader-only one;
2. between two certified or two uncertified blocks, the **lower leader VRF
   score** wins - `m_pos_vrf_score`, the top 64 bits of the leader's `beta`
   over the slot seed (registry-independent, hence deterministic across
   nodes);
3. on an equal score, the **lower block hash** wins, in `uint256` order: the
   hash's bytes compared as stored, which is the displayed hex read two
   digits at a time from the right. Unlike first-seen order, which two honest
   nodes can observe differently, the hash is the same everywhere, so every
   node breaks the tie the same way.

The number of members a certificate names (`m_pos_countersigs`, reported as
`poscountersigs`) is **not** a key. In the BLS certificate forms the
certificate is outside the block hash and any node holding a quorum of shares
can assemble one, so one block reaches different nodes with certificates of
different sizes, and nodes can hold different counts for it. Ranked by that
count, two nodes holding the same two certified siblings could order them
oppositely and finalize different blocks.

Whether a block that cannot escape a stall is certified is the same on every
node, because it is judged against its parent's stake state and never against
the observing node's tip.
On the public committee the quorum follows the number of eligible stakers, so a
block that registers or drops a committee key changes the quorum for the blocks
after it, and a node whose tip is that block would hold a higher quorum than a
node on its sibling; measured against each node's own tip, the sibling would be
certified on one node and not on the other, and the two would finalize
different blocks. Siblings share a parent, and with it the quorum. Every valid
certificate of a block that cannot escape a stall carries its parent's quorum,
so for such a block the headers give the answer. Only a block that may escape
a stall, valid with fewer members, has its count judged, against the quorum its
parent leaves: a node knows that quorum once it has connected or disconnected
the parent, and always when the block itself connects. A node that does not yet
know it treats the block as certified for fork choice, learns the answer by
connecting it, and does not count it towards finality until then. A judged
answer is kept in the block's index entry (`BLOCK_POS_CERT_DECIDED`), so a
restart, which knows the stake state of the tip alone, does not lose it.
For a block that may escape a stall the count is that of the certificate the
node holds, which lies outside the block hash, so two nodes holding different
certificates for it could judge it differently. The count therefore only grows.
A node that receives such a block with a certificate carrying its parent's
quorum gossips that certificate (`poscert`), and a node holding the block with
fewer members, and not yet as certified, adopts it: the larger count, and the
certificate itself for the block's index entry and, while the block has never
been connected, its stored body. The block is then judged again and, now
certified, takes part in fork choice as one. A certificate is a few hundred
bytes relayed at once, so within the observation window of §6 every node
holding the block learns it is certified and the comparator gives every node
the same winner. One that arrives after the node has finalized a sibling still
raises the count, but finality is never undone, exactly as for a competing
certificate on any other block. `getblockheader` reports the
answer as `poscertified`, which reads `false` while the node does not yet know
it; `poscertifiedknown` says whether it knows, so a caller can tell a block that
is not certified from one whose answer is still to come and wait on the latter.
The parent's quorum is `posquorum`, present once the node knows it. Tested in
`feature_pos_certified_parent_quorum.py` (siblings of which one changes the
committee), `feature_pos_certified_stall_quorum.py` (the same on the
anchored committee, for blocks escaping a stall, across a restart) and
`feature_pos_stall_cert_upgrade.py` (one block delivered with two certificates
by members who signed two siblings, the fuller one adopted within the window or
after finality).

The VRF score and the count are computed from the block in
`SetPosForkChoiceKeys` before the block enters the candidate set, and persisted
in `CDiskBlockIndex`; the certified answer is derived again for every block at
startup (`PosRefreshCertifiedKeys`). A changed answer is written only with the
block out of every candidate set, so the set ordering stays consistent.
**Anchor freshness is deliberately not a fork-choice key** (§7 explains why,
and how freshness is delivered instead).

### The immediate-finality gate

A hard finality gate makes a quorum-certified block final once it has stood on
the active chain for the **finality observation window** (`-posfinalitydelayms`,
default 3 s) with no unresolved competing certificate at its height (below).
`UpdateTip`, and a scheduler pass every 250 ms, track the highest active-chain
quorum-certified block that qualifies; `ContextualCheckBlockHeader` and the
activation-time gate reject any block that would fork at or below it. So a certified block is locked
against every Sequentia-internal competitor - *including one whose certificate names more
members* - and is never reorged to chase a fresher anchor. The VRF/committee
result is the ultimate truth.

Once final, a block stays final, and so does every ancestor of it: no pass opens
its window again, however long the chain grows behind it on escaping-stall
blocks. A window opens when a quorum block joins the active chain while the node
is past its initial block download; a block that was connected during that
download counts as observed. A pass looks only at the blocks connected since the
previous one and those still in their window, never at a whole stall stretch or,
on a chain with nothing to finalize, the whole chain (`-debug=bench` reports any
pass that examines more than a hundred blocks).

The finalized point is written with the block index and restored exactly at
startup (`PosRestoreImmediateFinality`), before the node connects to any peer,
so a restart neither moves it nor finalizes the tip merely because it is the
tip. A quorum block above the restored point that was still in its window when
the node stopped may have a better-ranked sibling the node has not seen yet, so
its window runs again from startup: the node then ends on the same block as one
that never stopped. A node with nothing written, because it never finalized a
block or because it was upgraded from a release that did not write the point,
holds nothing final for that first window and then finalizes its highest quorum
block. Tested in `feature_pos_finality_restart.py`; `feature_pos_finality_kept.py`
restarts a node holding a finalized block that Bitcoin later takes away.

The rejection is the soft, non-banning `BLOCK_RECENT_CONSENSUS_CHANGE`, because
the one legitimate exception is a **Bitcoin reorg** of a finalized block's
anchor: the anchor watcher invalidates the affected block on its own path (not
the accept-time gate), which lowers the finalized point via `UpdateTip`, after
which the Bitcoin-consistent chain is accepted. Bitcoin stays the security root -
Sequentia finality is immediate *modulo* a Bitcoin reorg. Tested in
`feature_pos_finality.py` (a competitor whose certificate names more members
does not reorg a finalized block) and `feature_pos_fork_choice.py`.

### Equivocating members and the observation window

Two quorums of a majority-quorum committee overlap in at least two members
(§4), so a double certification needs two members that sign both blocks - and
nothing more, if the honest members happen to be split between the two. An
attacker can provoke that split by timing alone: it watches the signature
shares in gossip, releases a competing proposal as the collection window closes
so that some members back it and others have already signed, and signs both
blocks only when the division came out even. Were a block final the moment it
connected, each half of the network would keep the certificate it saw first,
the gate would refuse the other, and the split would be permanent.

Two valid certificates at one height are themselves proof of equivocation, so
the observation window settles them deterministically instead: while a quorum
block is inside its window, a competing quorum-certified sibling is judged by
the ordinary comparator (both are certified, so leader VRF score, then block
hash, whatever number of members either certificate names), and every node that
holds both converges on the same one. A certificate
is ~300 bytes and every node relays it at once, so the window only has to cover
its travel. The competing *block* can be large, full of transactions nobody has
seen, and slow to validate, and its content is the attacker's choice - so a node
that has verified a competing full-quorum certificate whose block it has not yet
received and judged keeps that height, and every block above it, undecided until
it has, for at most `-posfinalityholdms` (default 30 s). Every node verifies
`poscert` messages for this, with or without a producer, relays them and fetches
the block from the sender. `getposfinality` reports the finalized point and any
certificate holding the next one.

Both settings are node-local fork-choice timing, like the gate itself; no block
is valid or invalid because of them. A node so slow that the competing
certificate reaches it only after the window is in the position of a pinned
minority below, and rejoins through reconciliation. Tested in
`feature_pos_split_equivocation.py` (finality on connection splits the network
permanently; the window converges it) and `feature_pos_finality_hold.py` (a
competing certificate holds the height until its block is judged, or until the
hold expires).

The watcher is not the only release valve anymore. Two rival branches can both
end up quorum-certified with canonical anchors (a committee legitimately
re-certifies a replacement branch after a transient parent-chain flap, then the
parent converges so both branches' anchors are canonical - the 2026-07-17
finality partition,
[`incident-2026-07-17-finality-partition.md`](incident-2026-07-17-finality-partition.md)),
a tie anchoring cannot break and that would pin the minority node forever.
**Finality reconciliation** (`-posreconcile`, default on) is the second,
node-local valve: rival branches are stored (the gate's rejection moves from
accept time to activation time, `FindMostWorkChain`), and a monitor in the
watcher thread releases the finalized point only for a rival that carries a
full-quorum certificate strictly above the local finalized height (never a
same-height comparison), anchored at/below the currently uncontested parent
height and above the Bitcoin checkpoint floor, after the local branch has
received no certified extension for `-posreconcilepatience`. The local blocks
are not invalidated - they become valid-but-inactive history.

A seat count in a header proves nothing, and a certificate means something only
against the stake state its parent leaves, which the blocks below it determine.
An honest node relays only branches whose certificates it has verified, so a
forged branch can only come from the peer that forged it. Each walk pass
therefore proceeds by peer rather than by stored branch: for each connected
peer it walks only the branch of the tip that peer currently announces as its
own (plus at most one locally submitted branch), running the ordinary block
validation, peg-in ripeness included, on scratch copies of the coins and the
stake and supervision registries from the fork up to the first block at the
required depth that carries a full quorum and out-ranks the node's tip by fork
choice's own comparator: the *evidence*. How far the rival is ahead of the
evidence costs the walk nothing. The walk holds the main lock for one step at a
time - one block's validation (which for a block below quorum asks the Bitcoin
daemon for two median times, as ordinary connection does) or one snapshot of
the peers' announced tips - starts no new step once a poll has spent a second
on it, and takes the coins it reads back out of the node's own coins cache
(clean entries only; peg-in spentness entries stay, one per peg-in read, which
needs a chain with a parent chain and so never arises on `test` or
`sequentia`). If a peer's announced branch fails validation, that peer is
punished as at connection, skipped for the rest of the pass, and every stored
non-active branch attributed solely to that peer has its block data dropped
without dropping any shared honest prefix announced or supplied by another peer
(or already validated in the pass), before moving on to the next peer; the next
pass starts again from each connected peer's current tip. No block is marked
invalid, so a block whose body carried a bad certificate can still arrive with
its real certificate.

The settled-anchor conditions are then asked about the evidence's own anchor,
with no lock held, and every other condition is evaluated again from current
state in the one lock hold that sets the release. The Bitcoin answers can go
stale in between: if Bitcoin replaces the evidence's anchor then, the node leaves
its finalized block for the evidence anyway and can end final on a rival block,
until the anchor watcher's next pass drops whatever lost its anchor.
The conditions read in the hold are: the finalized point is still the block
judged; the patience has run; every block from the fork to the
evidence is the body that was validated, still present and not failed; the
evidence lies above the checkpoint floor as it is now; it out-ranks the tip. The
release names the finalized block and the evidence. It lets fork choice leave the
finalized block for a branch through the evidence only while finality has not
moved off that block's own history and the floor has not risen above the fork,
and it is withdrawn as soon as either changes, or when the activation it
triggers does not reach the evidence; the monitor withdraws it on every exit
from the call that set it. The gate does not read the path's failure flags:
candidate selection refuses a failed block on the path, and the release is
refused if one is failed when it is set. When the activation stops short of the
evidence, fork choice settles under the restored gate. Once the reorganization
has disconnected the released block, finality has fallen with it, so the node
may go back to its own branch (which re-finalizes it and restarts the
patience), stay on the part of the rival already connected, or take another
valid branch that out-ranks both; a rival block that became final meanwhile
holds like any finalized block. Above the evidence, ordinary fork choice and
block validation decide.
Because the anchors are judged on the evidence, blocks above it may still sit on
contested Bitcoin heights; those answer to ordinary fork choice and the anchor
watcher.

A peer with no stake cannot cause a release, and because each pass walks at most
one branch per connected peer and drops a failing peer's exclusively stored
branches while preserving shared honest prefixes, the delay from forged branches
is bounded by the number of connected peers rather than by how many branches one
peer sends; the remaining limit is a node whose connections are almost all held
by the attacker. A branch the monitor
cannot judge (a body or undo data missing, as on a node pruned below the fork,
or more coins to hold than `-dbcache` allows) releases nothing, and the node
stays where it is. Forging the release evidence therefore requires a committee
quorum (a stake majority), so no new attacker class; the majority side never
releases, so convergence is one-way. Relatedly, the escaping-stall relaxation
now also requires one parent-chain block interval of *median-time-past*
between the sub-quorum block's anchor and its parent's
(`-posescapestallmtpgap`): an anchor *height* gap alone is met within seconds
during a difficulty-1 parent block-storm with the chain fully alive, which is
how the incident's rival branch was seeded.

Because the watcher is the gate's only *Bitcoin-side* release valve, the gate is
enforced only by nodes that run it - `-validateanchor`, the default on a
Bitcoin-anchored chain. A node configured `validateanchor=0` does not watch Bitcoin, so it could
never lower its finalized point when Bitcoin reorgs a finalized block's anchor;
enforcing the gate there would make it reject the canonical recovery chain
forever and stall. Such a follower instead uses plain most-work fork choice and
follows the Bitcoin reorg transitively through the peers it relies on for anchor
validation - *finality modulo Bitcoin requires watching Bitcoin*. (A non-anchored
PoS chain has no Bitcoin to be modulo of, so the gate is absolute there.) The
gate and the watcher must therefore be coupled: enforced iff
`!con_bitcoin_anchor || validateanchor`.

## 7. Anchor freshness for real-time swaps

Real-time cross-chain atomic swaps need the Sequentia tip to reference the
freshest Bitcoin block, so a swap's Sequentia leg confirms with
`anchor ≥ the Bitcoin leg's height` promptly - no extra reorg-protection
timelock (see the definition in
[`03-bitcoin-anchoring.md`](03-bitcoin-anchoring.md)). This freshness is
delivered by *production*, never by fork choice, because in an immediate-finality
system a fork-choice rule that could prevail over the VRF result would let a
newly-arrived Bitcoin block reorder an already-certified block.

Freshness is delivered at two safe layers:

1. **Leaders build on the freshest anchor.** `GetAnchorForNewBlock` anchors
   every new block to the freshest Bitcoin block, so the canonical tip tracks
   Bitcoin's tip within one block - by *extending* the chain, never reorging it.
   The one exception, a producer-side back-off while the parent chain has live
   competing branches at its tip, is in
   [`03-bitcoin-anchoring.md`](03-bitcoin-anchoring.md) §5.

2. **A committee signing preference.** When members face competing proposals at
   the same height, the autonomous gossip committee backs the one referencing the
   **freshest Bitcoin anchor**, falling back to the lowest leader election score
   among equally-fresh proposals (`BackedForRound` orders candidates by anchor
   height, then by the exponential-race score from `pos_exprace_height` onward
   and the raw leader VRF below it; `src/pos_producer.cpp`). This realises the
   paper's Principle 7 rule III (a weighting that favours the newest Bitcoin
   block) as a strict ordering: a staler proposal can never out-rank a fresher
   one, so producers are incentivised to anchor fresh - and in the common case
   where all proposals already carry the freshest anchor it reduces to the pure
   lowest-score election of §3. It is
   a **pre-certification** preference only: it selects which proposal the committee
   converges on, never reorders an already-certified block (the immediate-finality
   gate forbids that; §6), and it never lowers the committee quorum (126-of-250
   on the testnet) - so it is pure coordination and can never create two "final"
   blocks.

## 8. Long-range-attack defenses

Three checkpoint mechanisms, combined with the stake locks of §2, close the
posterior-corruption window. The first protects a node that stays online; the
other two are for a node that is new or was off for a long time.

**Automatic checkpoint.** From the explicit finality height, a node never follows
a branch that leaves its chain below a block that has been final on it for 2,016
Bitcoin blocks, about two weeks. That is the time the coins of a departing
staker stay locked, so the keys of coins that have left the stake cannot rewrite
what the node already holds as final. A header on such a branch is refused
(`bad-fork-prior-to-auto-checkpoint`), and final proofs already stored for one
are left out of fork choice.

- *The count starts when the node sees the block final* while it follows the live
  chain (the tip's anchor at most 6 Bitcoin blocks behind). It is not the depth
  of the block's anchor: that would bind a node to the first history it
  downloads, before it had any chance to compare it with another. A node that
  has just synced takes two weeks to set its first checkpoint, and until then
  relies on the two mechanisms below.
- *It moves back only for Bitcoin.* If Bitcoin replaces the anchor of the
  checkpoint block or of one of its ancestors, the checkpoint falls to the
  highest ancestor that still stands. If Bitcoin returns before another branch
  has taken over, the checkpoint returns too. A node that does not validate
  anchors has no automatic checkpoint, because nothing could lower it.
- *It survives* a restart, a reindex and pruning. It is kept in the finality
  database with one entry per Bitcoin block for the blocks still counting.
- *It is local policy.* A refused block is not marked invalid, and the peer that
  sent it is not punished. `getcheckpointinfo` shows it as `auto_checkpoint`.
  The period is fixed on the public networks; `-posautocheckpointdepth` changes
  it on test chains.

*When the network stays divided for more than two weeks.* If both sides kept
producing final blocks, each side's nodes end up with a checkpoint on their own
branch and will not join the other by themselves, even once they can talk again.
This is deliberate: a program cannot tell such a split from an attack. The
operators must agree on the branch to keep, and move the nodes of the other side
by hand:

1. Take from operators you trust, not from a peer or a message, the height and
   the hash of the first block of the branch to keep after the split.
2. Stop the node and set its data directory aside. Keep it: on a committee member
   it holds the record of what the node signed.
3. Start with an empty data directory and `-poscheckpoint=<height>:<hash>`. The
   node downloads the chain again and refuses the other branch from the start.
4. On a committee member, first follow "Restoring a member's data directory"
   (section 9).

`invalidateblock` on the first block of the branch to leave also lowers the
checkpoint, but it is not enough here: the node still holds two certificates for
the same height and waits for that conflict to be settled. A side that could not
produce final blocks sets no new checkpoint.

Tested in `pos_auto_checkpoint_tests` and `feature_pos_auto_checkpoint.py`.

**Dynamic Bitcoin checkpoints.** Anyone may commit a Sequentia block hash into
the Bitcoin parent chain (a `SEQCKPT` OP_RETURN; `getcheckpointpayload`). Once
that commitment is buried `-poscheckpointdepth` deep, a node that has the block
on its active chain treats it as finalized and rejects forks below it
(`bad-fork-prior-to-pos-checkpoint`) - even longer, validly-signed branches.
Checkpoints only lock in history a node has *already validated* and never replace
it, so conflicting or bogus commitments cannot change the chain. When a node has
passed a checkpointed height *without* the checkpointed block, `getcheckpointinfo`
lists the commitment in one of two places:

- `conflicts`, with a warning in the log and in the wallet, if the node has the
  header of that block and it is valid: another valid branch exists.
- `unverified`, without a warning, if it has no valid header of that block.
  Anyone can commit an invented hash for the price of a Bitcoin transaction. It
  stays visible, because a node whose peers all follow the wrong branch would
  not receive the header of the right one.

A peer on another branch sends its headers in the ordinary sync. For that reason
a node does not disconnect a peer for headers that fork below the finalized
block, it only refuses them. The refusal comes before any signature is checked,
so it costs the node very little. An unverified commitment becomes a conflict as
soon as the header has passed its checks. A header of a branch that the automatic
checkpoint refuses never enters the index, so a commitment to it stays
`unverified`.

A node keeps at most 100,000 commitments. Over that it first drops those to
unknown blocks, then those that no longer count (off Bitcoin's best chain, or a
later one for the same block), then those to blocks of its own chain from the
lowest, and only then those to valid blocks of other branches. It never drops the
one that holds the finality point, nor the one that sets it next. Nothing is
dropped while the Bitcoin node does not answer. Tested in `checkpoint_scan_tests`,
`feature_pos_checkpoints.py` and `feature_pos_checkpoint_rival.py`.

**Configured static checkpoints.** `-poscheckpoint=height:hash` (repeatable)
pins a height-to-hash mapping in configuration, known before any block is
downloaded. A block presented at the pinned height must carry the pinned hash,
otherwise it - and any branch built on it - is rejected in
`ContextualCheckBlockHeader` (`bad-pos-checkpoint`), so a node fed a bogus
long-range chain from genesis refuses it and disconnects the lying peer. This is
reject-only; it never makes a node seek a particular branch (surfaced in
`getcheckpointinfo`'s `configured` array; `feature_pos_config_checkpoints.py`).

## 9. The production layer

Two things must be kept distinct: block *validation* and block *production
coordination*.

**Block validation is fully decentralized and complete.** Every node
independently verifies the VRF proofs, committee eligibility (the `SEQCMT`
commitments), the aggregate signature, the leader signature, the Bitcoin anchor,
the checkpoints, and the immediate-finality gate. Nothing in validation needs a
coordinator; a certified block is accepted network-wide like any other.

**Block production has both a coordinator/RPC path and autonomous paths.** The
MuSig2 cryptographic protocol and the RPCs to assemble a block by hand exist in
full:

| RPC | Role |
|---|---|
| `getposschedule` | the slot's committee and quorum |
| `vrfprove` | a member proves its slot eligibility |
| `getposblocktemplate` | the leader assembles the unsigned block (its `SEQVRF` proof, each member's `SEQCMT` commitment, the aggregate challenge) and returns the `signhash` |
| `musignonce` | MuSig2 round 1 on a member's node (public nonce) |
| `musigpartialsign` | MuSig2 round 2 on a member's node (partial signature) |
| `musigaggregate` | combine partials into the 64-byte aggregate |
| `submitposblock` | the leader attaches its signature plus the aggregate and submits |
| `generateposblock` | single-host shortcut: one node holding all keys produces a block |

With this path, organizing the committee each slot is done by external tooling
(BIP327's secret nonce is deliberately non-serializable; each member's node keeps
the live secret nonce in an in-memory session store between the two rounds and
consumes it once; `feature_pos_distributed_committee.py` runs the full loop
across three separate nodes). Alongside it, a built-in producer thread and a BLS
gossip committee remove the coordinator entirely (next).

Three paths lead to a live network:

- **A coordinator-driven committee** works with the MuSig2 RPCs and suits a
  known founding committee: a coordinator orchestrates `getposblocktemplate`,
  the per-member `musignonce` / `musigpartialsign` round trips,
  `musigaggregate`, and `submitposblock`. This is semi-centralized at the
  *production* layer - the coordinator is a liveness and orchestration point -
  while validation stays fully trustless.

- **An autonomous single-node producer** (`-posproducer`): a node holding one or
  more staking keys elects itself each slot and produces blocks on its own -
  the leader-only and single-host-committee cases - with no coordinator and no
  RPC (`src/pos_producer.*`). It certifies alone only while no other host
  commands an eligible stake. A node that holds a quorum of seats by itself but
  shares the network with other stakers takes part in the gossip round below
  like any member, countersigning whichever proposal the election backs:
  otherwise its seats, being part of every quorum, would be missing from every
  other staker's block, and it would produce every block itself.

- **An autonomous gossip-and-sign committee** (`-posbls` + `-posproducer`): the
  full decentralization, fully implemented and the default on the bundled chains.
  Each node detects its own eligibility; the elected leader floods its unsigned
  block, every node signs the best-ranked proposal it has collected
  (`BackedForRound`: freshest anchor, then lowest election score) and floods a
  non-interactive
  BLS share, and any node that gathers a quorum aggregates it into the certificate - assembling
  a committee-certified block across separate hosts with no coordinator. This
  rests on BLS aggregation and the member-independent block hash (the certificate
  lives in the proof solution). Under `-pospubliccommittee` the same gossip
  rounds run with the public schedule-prefix committee and the leader packs the
  quorum into the compact bitfield certificate (§4) - this is how the public
  testnet has produced every block since the 2026-07-05 re-genesis. The producer
  thread, BLS aggregate certification,
  the gossip rounds (`posproposal` / `poscmpctprop` / `getposprop` /
  `posshare`), and the hardening features - anti-DoS validate-before-relay,
  equivocation evidence, crashed-member failover, large-committee tuning, and the
  anchor-freshness signing preference of §7 - are all implemented and tested. The
  design is in
  [`proposals/autonomous-committee.md`](proposals/autonomous-committee.md).

### Rounds and collections

The gossip committee works a height in collections. Proposals are collected for
a window, then the collection runs one round per seat: in round r every member
backs the (r+1)-th proposal in the election order (freshest anchor, then lowest
election score), starting over once each has had a round. If no round
certifies, the collection runs out, every member proposes afresh at the next
whole second, and a new collection begins. The window and round length are
local timings (`-poswindowms`, `-posroundms`; by default they grow with the
committee size), not consensus rules.

The rounds are timed from round 0's stamp, which every member reads off the
same gossiped block, so the members change rounds together and run out
together. Three things keep that origin common:

- **Proposals left aside count.** A member leaves aside a proposal whose
  anchor it cannot verify on its view of Bitcoin (§7) and signs the next one,
  but it keeps timing the collection from round 0's stamp. Views of Bitcoin
  differ for a while around a reorganization, and a member timing from a
  different stamp would take a peer's timely re-proposal for a second block
  from the same leader. A proposal no member can back costs nothing but the
  check that finds it unverifiable: its round goes to the next proposal.
- **An excluded leader leaves the schedule.** A leader that proposed two blocks
  at the height (the evidence is relayed to every member) or an invalid block
  (invalid everywhere) is dropped, and the schedule moves to the next proposal
  on every member alike.
- **A stamp is bounded both ways.** A member backs no proposal stamped before
  the earliest time consensus allows (its slot, the median time past, the
  minimum spacing of §4b): such a stamp would start the schedule in the past
  and run every collection out before anyone signed. A stamp ahead of real
  time counts only up to a few seconds after the member received the
  proposal.

A second block from a leader that already has one in the collection is
equivocation, unless it arrives once the collection has run out (within half a
round, for clock skew) or the Bitcoin daemon confirms that the prior block's
anchor left Bitcoin's best chain (as when a member restarted the height after
below-quorum assembly found its anchor replaced): then it starts the next
collection, while a late copy whose own anchor has already left Bitcoin's best
chain is ignored without excluding its leader (after one stale proposal at that
height, further distinct conflicting copies from that leader are ignored before
asking the parent daemon again). When the parent daemon gives no verdict on
either anchor, the conflicting proposal is ignored without marking it seen or
excluding its leader, and a member restarted mid-collection holds its recorded
proposal from `possigned.dat` while that proposal's anchor stands and its
collection is still running. Tested in
`feature_pos_gossip_restart.py`, `feature_pos_gossip_anchor_reorg.py` (every
proposal left aside), `feature_pos_gossip_anchor_split.py` (members with
different views of Bitcoin, at the harness's and the testnet's round length),
`feature_pos_gossip_backdated_stamp.py` and `feature_pos_staggered_reset.py`.

### The share-lock

In the gossip committee a member does not sign a rival of a block it signed at
the same height until that block has had its chance to be certified. Having
share-signed block X at height H, a node does not sign a same-height rival Y
until it has asked its peers for a certificate on X (`getposcert`) and one round
has passed on its monotonic clock with no certificate arriving; a certificate
that does arrive holds the height for X. A certificate is a self-verifying object of a few hundred
bytes that travels on its own (`poscert`), so if X was certified anywhere, proof
of it is one round-trip away, and the node adopts X instead of backing a rival.
The escape is per block: having signed Y, the node again waits a query and a
round before it signs a third block Z, so in a height that keeps failing a
member signs about one new block per round.

Bitcoin anchoring decides first. Before X binds anything, the node judges X's
Bitcoin anchor, and judges it again whenever its view of Bitcoin moves:

- the anchor stands: X binds as above;
- Bitcoin replaced it, or the anchor of a block below X (the anchor watcher
  then drops X with that block): any escape X had is void, and from the moment
  the node learns it X binds nothing **for a block that cannot share a Bitcoin
  history with X**: one anchored at least as high as the replaced anchor, whose
  Bitcoin chain holds a different block at that height; or one anchored lower,
  at a block that the replaced anchor's own chain does not hold, as when Bitcoin
  moves to a shorter branch with more work. No block can stand on one chain with
  X then, whatever Bitcoin does next. A block on the fork, or on any chain that
  still holds the replaced anchor, stays refused, with no timer: were Bitcoin to
  return, it and X would both be valid on one history. The first test reads
  only the candidate's ancestry, so it needs no header the member's daemon may
  never have received; the second reads the replaced anchor's ancestry, so
  while the member's daemon lacks that header a block anchored lower stays
  refused, however far Bitcoin's chain grows. Each ancestry read fetches raw
  serialized 80-byte Bitcoin headers (`getblockheader` with `verbose=false`),
  verifies every header's double-SHA256 hash against the expected block hash,
  and extracts `previousblockhash` directly from bytes `[4..36]` of the verified
  header down to and including the queried height before caching the walk
  (falling back to a parent-by-parent raw header walk that also verifies the
  final header at the queried height if Bitcoin reorganizes mid-batch), so
  neither a transient tip flip nor a tampered RPC reply can record a
  non-ancestor (`feature_pos_ancestry_verified_links.py`). The member signs again on
  Bitcoin's active branch once that branch reaches the replaced anchor's height,
  by the first test;
- Bitcoin returns to it later: X binds again, so the next rival waits for a new
  query and a new round. An escape counts only while the anchor stood unbroken
  (a Bitcoin block that only extends Bitcoin's chain breaks nothing, and nor
  does a branch the node merely sees in its daemon's list of tips, such as a
  header-only fork with less work than Bitcoin's tip);
- the parent chain's daemon gives no verdict: the node signs nothing else at H
  until it does (see "The signing record" for what ends that wait).

A member may hold signatures for X and for Y at one height on two Bitcoin
branches that share no history: that is following Bitcoin, never a fault. The
same block again is always free.

A block the node holds a full certificate for binds its height for good while
this node could still accept it, whether or not this member signed it, and
however the certificate arrived: the block connected here (from a peer, `submitblock`,
`submitposblock`, `generateposblock`, or the gossip round that certified it;
`ConnectBlock` checks the certificate), a peer's certificate message
(`poscert`, checked on arrival), or a fuller certificate for a block that
connected here. Only a checked certificate counts: a block body whose
certificate has not been checked yet binds nothing, since the block hash leaves
the certificate out and a leader could otherwise freeze a height with a fake
one. Nothing is then signed at that height but the certified block itself: no
share, no proposal, no leader's signature, no partial signature.

"Could still accept it" is read from the node's state each time the check runs,
never from a flag an earlier event set, so the answer does not depend on the
order in which the certificate, the block, an invalidation, a reorganization
and a restart reached the node. The block binds while its block index entry is
not failed for any reason (on the block or on any block below it) and its
Bitcoin anchor stands. Otherwise:

- Bitcoin replaced its anchor, or the anchor of a block below it (the anchor
  watcher then drops that block and everything above it): from the moment the
  node learns it, it binds nothing for a block that cannot share a Bitcoin
  history with it, and refuses any other (see above). "Replaced" is the parent chain's verdict
  now, its daemon's answer in the check itself. It is not the watcher's mark
  in the block index, which persists on disk until the watcher revives the
  block, so after a restart it can name an anchor Bitcoin has returned to
  while the node was stopped; nor
  is it the watcher's memory of an anchor it found replaced, which lasts until
  its next tick, while Bitcoin may already have returned. The one answer the
  check does not ask the daemon for is "stands", for an anchor the node has
  already found on Bitcoin's best chain: it keeps that answer until its anchor
  watcher sees Bitcoin's tip move. A replacement of such an anchor therefore
  frees the block by the watcher's next tick (every `-anchorpollinterval`
  seconds), the same tick that drops the block. What remains is
  Bitcoin returning in the instant after the daemon answers: the member then
  signs a rival of a block whose anchor stands again. That is a committee
  following Bitcoin there and back, which the design accepts (there is no
  slashing), and its window is one round trip to the daemon. An anchor the
  daemon does not know counts as replaced only once the daemon has synced past
  that anchor's height; below it, the anchor may be a Bitcoin block the daemon
  has not received yet, so there is no verdict. (After Bitcoin reorganizes to
  a shorter branch, a daemon that never saw the longer one therefore leaves
  such a block undecided until Bitcoin grows past its height.) While the daemon
  gives no verdict on the anchor a mark names, the block binds as one whose
  anchor is not yet judged (see "The signing record"); once the daemon says it
  stands, the mark is stale and the block binds as a valid one until the
  watcher revives it;
- it is invalid here for another reason (`invalidateblock` on it or an
  ancestor, or an invalid ancestor): the member is released after one new query
  and round, as for any block, on every signing path, a bare hash included,
  with or without the anchor watcher, whether the node learned the block in
  this run or from its disk at the start.
  Invalidating is a recovery step, and members that refused for good would turn
  a repair made on many of them into a height nobody can sign. The log says so
  in words ("about to sign a rival of ..., a block it holds a full certificate
  for, because that block is invalid on this node");
- it is valid again (`reconsiderblock`, or the watcher once Bitcoin returns):
  it binds again, and a later invalidation counts its round afresh, even when
  nothing was signed at that height while it was valid. Only a revival of that
  block counts: its own failure cleared, or that of a block below it whose
  failure made it fail. A `reconsiderblock` that clears nothing, or clears
  another branch, leaves its escape as it was, however many revivals the node
  has seen: each block index entry keeps the number of the last revival of
  its own ancestry.

Invalidating a certified block is the operator's responsibility: if its signers
then certify a rival, two certified blocks exist at that height.

The quorum arithmetic is what gives the rule its force while messages cross the
network within a round. For X to be certifiable at all, at least a quorum must
have signed it. While each signer's monotonic one-round grace holds — long
enough on a connected network for `getposcert` and `poscert` to deliver X's
certificate — those members stay locked, fewer than a quorum remain free, and
no rival can gather a quorum. If a partition or delay hides X's certificate past
that round, locked members release at H so liveness continues, and the
parent-chain-keyed second arm below bounds what can build on a rival. If too
few members signed X for it ever to certify, fewer than a quorum are locked and
the next leader certifies without waiting. The lock therefore delays the chain
by one round only when a block was on the verge of certifying, and costs
nothing otherwise.

A partition can outlast any number of rounds: a member cut off from the side
where X certified can ask its peers indefinitely and hear nothing. So the lock
has a second arm, keyed on the parent chain rather than the clock. A node does
not sign or lead at H+1 on a parent that is a same-height rival of the block it
signed until the escaping-stall evidence holds for that parent - the Bitcoin
anchor gap of §5 together with the median-time-past gap of §6, the same
evidence consensus accepts for a sub-quorum block - and it asks its peers for
X's certificate while it waits. The cut-off minority waits out the partition; the
majority side never waits. If Bitcoin replaced X's anchor, the arm frees the
member as the lock does at X's own height: only for a block at H+1 that cannot
stand on a Bitcoin history where X stands, by the same two tests (anchored at
least as high as the replaced anchor on a chain holding another block there, or
lower at a block the replaced anchor's own chain does not hold). A block at H+1 that
could share that history waits like any other, for the parent's finality or the
escaping-stall evidence.

That wait applies only to a parent that is not final. A quorum-certified parent
is final on the node once its observation window has passed (§6), and from then
on the arm releases: two certificates at one height exist only if members
signed both, the comparator settled them within the window on every node that
saw both, and the finality gate now refuses X here whatever this member signs.
Holding on would protect nothing and only cost blocks. After a block that
needed several rounds, enough seats can be locked on a rival of the block that
certified that fewer than a quorum could sign the next height, and the chain
would wait for Bitcoin. A parent that itself escaped a stall is not affected
either way: its anchor already clears the gap from the grandparent, and anchors
never decrease. Tested in `feature_pos_ancestry_lock_certified_parent.py`.

The share-lock is local signing policy, not a validity rule: no block is valid
or invalid because of it. It turns the round timings into a liveness matter
only. A node whose clock or round length differs from its peers' contributes
late; it does not sign twice. What the lock cannot bind is a member that
deliberately signs two blocks at one height, and there is no slashing to deter
one. Under the public fixed-size committee any two quorums overlap in at least
two members (§4), so certifying two blocks at one height takes at least two such
members. The lock is kept per height and per signed block with the signing
record (`src/pos_signing_record.{h,cpp}`), where every signing path reaches it;
the certificate query is exercised in `feature_pos_cert_gossip.py`, and the
anchor's replacement and return in `feature_pos_signing_record_return.py`, and
the orders a certificate can arrive in (after an invalidation, without its
block, above a parent whose anchor Bitcoin replaced, over a bare hash, and a
watcher's mark read from the disk after Bitcoin returned) in
`feature_pos_signing_record_state.py` and `feature_pos_signing_record_state_bls.py`,
invalidation on a node that does not watch Bitcoin in
`feature_pos_signing_record_nowatcher.py`, and Bitcoin returning before the
anchor watcher's next tick, a revival on another branch, and the bound on the
daemon's answer in `feature_pos_signing_record_fresh.py`.

### The signing record

The block index reaches the disk only at a chainstate flush or at the periodic
write, every few minutes. Without more, a member killed, crashed or cut from
power shortly after it signed would restart as if it never had, and could sign
a rival at a height it had already signed. A producer that holds a quorum by
itself would then certify two blocks at one height on its own.

So every path by which a node's keys sign a block passes one gate. The paths
are: the gossip share, the gossip proposal, the leader-only producer,
`generateposblock`, `submitposblock`, `musigpartialsign` and
`recertifyposblock`. The wallet's `signblock` signs no proof-of-stake block. The
gate first runs the share-lock's check (above), shared by every path; then the
signature is made; then it goes into the signing record, `possigned.dat` in the
data directory, and is synced to the disk before it leaves the process: before
a share is flooded or assembled into a certificate, before a proposal is sent,
before a block is submitted, and before an RPC answers. One entry names the
block, its height, parent and Bitcoin anchor, the keys that signed, and what the
block spends (each input's outpoint and the spending transaction). If the write
fails, or the directory holding the file cannot be synced after it is created
or rewritten, nothing leaves: the share is dropped, the RPC fails with `cannot
write the signing record`, and the node shuts down with "Failed to write the
signing record", as it does when it cannot write its chainstate. A member that
cannot record must not sign.

A refusal by the check names the block that holds the height and starts the
certificate query; the same call succeeds once a round has passed with no
certificate. These hold a height: a share, a block the node signed whole, led
or recertified, and a MuSig2 partial signature whose block the node knows. A
proposal does not, since every member proposes at every height and a proposal
certifies only with the shares of others; a proposal is still refused at a
height a certified block holds, and during the hold for an unreadable entry
(below), and the producer proposes as soon as the check lets it.
`musigpartialsign` signs a bare hash, so it takes the block as its `block`
argument, which a proof-of-stake chain requires in practice: a hash the node
does not know cannot be told from a rival at the active tip's height, so it is
refused while any block at or above that height binds, the certified tip
included. A host that signed at a height whose anchor stands never produces
alone there.

What binds a height is decided in one place, from two sources kept apart
because they bind differently: the record's entries (this member's signatures,
binding by the escape) and the blocks the node holds a full certificate for
(binding for good). These record only what the node learned; whether each one
binds is decided at each check from the node's state then (the block index and
the parent chain). The second comes from `poscerts.dat` in the data directory
and from the block index: at the start the node loads `poscerts.dat` and reads
every certified block in the record's window from the block index, before any
signing path can run, and while it runs every verified certificate is noted and
persisted to `poscerts.dat` as it arrives, by every route above, coalesced to
one record per block hash. Neither source can be lost to the other: an entry is
dropped from `possigned.dat` only once the block index on disk carries its
block with a checked certificate and `poscerts.dat` has committed it.

At a restart the record restores the share-lock: every entry that holds a
height binds again as the share-lock binds, each with a new query and a new
round, since no escape survives a restart. The anchors are judged as above.
While the parent chain's daemon gives no verdict on a signed block's anchor
(it does not answer, or is still syncing and does not know the anchor), the
member signs nothing else at that height, for as long as that takes. That wait
ends in every case:

- the daemon answers: the check asks it again at every attempt and never keeps
  a missing answer, so the first verdict ends the wait (replaced: free at once
  for a block that cannot share a Bitcoin history with it; standing: the query
  and the round). Each check asks once, in one request,
  about every anchor it needs, and waits at most half a round (at least
  500 ms, and never longer than `-mainchainrpctimeout`); an anchor not
  answered by then is undecided. For the same span after a request that ran
  out, checks answer undecided without asking, so that signing paths waiting
  behind one check do not each wait again;
- the others decide the height: a certificate for it reaches the member. The
  chain moving past the height is not enough while the daemon is silent: the
  producer then also holds the next height above a rival of the block it signed
  (the share-lock's second arm, which releases only on evidence the daemon has
  to give);
- the operator: restores the daemon, or moves the record aside once the heights
  it holds are certified and buried.

The wait never outlasts the daemon's silence, and costs little while it lasts:
a member whose daemon gives no verdict on an anchor usually cannot verify a
proposal's anchor either, so it could not sign at that height anyway. The
exception is a daemon that has reached a proposal's anchor but not the signed
block's (a higher one); the member then waits for its daemon to catch up. A committee whose members
all restart in that state resumes as soon as their daemons answer.

A node that does not watch Bitcoin (`-validateanchor=0` on an anchored chain)
cannot judge an anchor, but it follows a Bitcoin reorganization through its own
active chain. There a valid certified block binds while it is on the node's
active chain, and binds nothing otherwise: not before its block connects (a
certificate alone), and not once the node has left it; a block signed in the
running process binds as the share-lock always has; anything else valid and
known only from the disk binds nothing. A block invalid on the node, including
one the anchor watcher of an earlier run dropped, is released after one query
and round, as on a node that watches Bitcoin. On a chain without anchors no
anchor can be replaced, and every entry binds.

An entry is dropped once the block index on disk carries its block with a
checked full certificate and `poscerts.dat` has committed it (both then answer
for it, at once and after a restart), or once its anchor is more than 144
Bitcoin blocks (a day) below the tip's (on a chain without anchors, 144 blocks
below the tip). Nothing else drops one: a signature on a block that lost its
height to a certified sibling stays, since it binds again if Bitcoin replaces
the sibling's anchor and not its own. Certified blocks are kept in memory and
in `poscerts.dat` for the same window (at most 4,096 distinct certified blocks,
with startup reads bounded at 8 MiB, unresolved damage or capacity overflow
persisted in `poscerts.hold` across restarts, and producer signing halted
fail-closed while capacity is exceeded or a certificate write cannot be
committed), pruned only when they pass below that
window; reading them from the block index at the start takes about 25 ms on an
index of 214,000 blocks. `possigned.dat` is append-only and is rewritten
without the dropped entries whenever they make up more than half of it, so it
holds about what was signed since the last index write. An entry is about 150
bytes plus 68 per input the block spends.

The file names its chain: its first entry carries the genesis hash, and a
record of another chain, or one written by a newer format, refuses the start
and says what to do. At the start:

- a last entry whose own frame shows it cut short, left by a write that never
  completed, is dropped, since its signature never left (a signature leaves
  only after its entry is synced): fewer bytes than a frame's magic and length,
  or a round entry ending before the length its checked header gives. A synced
  entry lies whole in the file, so it is never one of these;
- a last entry that cannot be read otherwise cannot be told from one whose size
  reached the disk before its contents (its signature never left) or from a
  synced entry that was damaged (it may have): whole in length but failing its
  checksum, or a legacy entry (`SGR1`) whose length runs past the end of the
  file, since no checksum covers that length and a torn sector can damage it. A
  power loss during a write can tear the record's last sector, and with it
  entries already synced and sent that share the sector. The appends are not in
  height order (after Bitcoin replaces an anchor, the member signs again below
  heights it has signed at), so a lost entry can be below the highest readable
  one. Whatever tore, every entry it took is within what the record's height
  mark (below) says of that sector. The node starts, says so in its log and in
  `getsigningrecord` (`unreadable`), keeps a copy of the file beside the record
  (`possigned.dat.unreadable-<time>`) until the operator removes it, and signs
  nothing at any height from the lower of the highest readable height and the
  mark's lowest for that sector, to the higher of the highest readable height
  and the mark's highest. Each of those heights is held on its own, and leaves
  the hold only when it is decided there: a certificate at it reaches the node,
  or one window and two rounds pass from the node's first check there with a
  peer connected, and no certificate came. Nothing asked or signed at another
  height frees it. After an unclean stop the block index lags the record (it is
  written every few minutes, the record at every signature), and a probe by the
  producer at the highest readable height leaves every height above it held
  while the node catches up; a signature asked above the hold, where nothing was
  ever signed, is given, and leaves every height below it held, so that a
  reorganization back to one of them finds it held still. The hold ends once
  every height in it has been decided, and survives a restart until then: a
  restart holds its whole range again, and the heights already certified leave
  it as their certificates are read again. The entries that stand in the
  record for the unreadable one, and keep the hold across a restart, leave it
  only once every certificate that decided one of its heights is on disk in
  `poscerts.dat`: a stop before then holds the whole range again at the next
  start, where those certificates decide their heights again. Removed first, a
  stop before a certificate reached the disk would leave neither. A known
  signature binds no longer than the query and a round, so an unknown one binds
  little longer. If every member of a committee loses power at once and each is
  left with such an entry, the heights already certified are freed as their
  certificates arrive, and the height after them costs at most one window and
  two rounds (25.65 s at the testnet's round lengths of 6.75 s and 9.45 s),
  once;
- damage anywhere else stops the start, as starting without the record could
  sign a rival.

The height mark, `possigned.mark` beside the record, says two things: a height
at or above every height the record has written an entry at, and, for the 4 KB
sector of the record holding the byte before its end (where the next append
starts, or at the start of the sector after it), a height at or below every
entry with a byte in that sector or after it. It has two slots, each alone in
an aligned 4 KB block and protected by a checksum, written in turn. Before an
entry is written that the newest slot does not cover (above its highest, below
its lowest, or starting in a sector it does not name), a slot that covers it
and every entry already in that sector goes into the slot not holding the
newest and is synced, and only then is the record written: one more sync per
height signed at, per 4 KB of record, and per entry below the lowest. A write
cut short by a power loss can damage only the slot being written; the other
still covers every entry already written, and nothing was written yet under
the new one. So the newest whole slot covers every entry a torn last sector can
take: each started in the sector it names, or at the start of the next.

A record written before the mark existed gets one with its next entry. Until
then nothing bounds an unreadable end of it, above or below, and no bound is
invented: such a record, or one whose mark does not describe it (an entry above
the mark's highest, or one starting past the sector it names, as a version
that keeps no mark writes), holds every height, each until it is decided there.
Its mark, if any, is removed, and none is written while that hold lasts, so
that a later start holds as much. That hold does not end on its own: each
height costs its bound unless its certificate comes first. Once every height
this member signed before the stop is certified and buried, the operator ends
it by moving `possigned.dat` aside while the node is stopped. A mark with
neither slot whole means the storage lost what it had synced, and the start is
refused, as for a record damaged before its last entry; so is a mark of
another chain or of a newer format. Like the record, the mark rests on a sync
being durable: storage that loses synced writes forgets signatures whatever
either file does.

`getsigningrecord` (hidden) lists the entries, the blocks the check holds
(signed, certified, or both) and their state, and what the appends cost. Tested
in `feature_pos_signing_record*.py`; every same-height path against a certified
block (after an index write, a restart, `submitposblock` and block relay, and
without the anchor watcher) in `feature_pos_signing_record_certified.py`, and
the hold for an unreadable entry on proposals in
`feature_pos_signing_record_proposal.py`.

#### Restoring a member's data directory

No local file can protect a member from an older copy of itself. A data
directory restored from a backup carries the record as it was when the backup
was taken: whatever the member signed after that is forgotten, and its keys
could sign a rival of a block they already signed, so that two blocks certify
at one height. Before starting a restored member with its staking keys:

1. Read the network's tip height, T, from another node or the explorer.
2. Start the restored node without producing (no `-posproducer`, and no RPC
   signing), and let it sync.
3. Start it as a member only once its finalized height (`finalized_height` in
   `getposfinality`; §6) is above T + 1. Every height the old copy could have
   signed at was T + 1 or below, so none can be signed twice.

The same applies to moving a member to another machine from a copy, or to
moving `possigned.dat` or `possigned.mark` aside to start past a refusal.

Operating a producer and the surrounding tooling are covered in
[`05-operating-sequentia.md`](05-operating-sequentia.md); the security model and
internal review findings in [`07-security-and-audit.md`](07-security-and-audit.md).

## Activated finality and operator status

At the explicit finality height, the live committee discounts evidence from
the shared non-escape ancestor and local observations. A certificate that
falls short after carry-over cannot open a conflict. A certificate that loses
quorum to live evidence can. A later certificate never lowers the conflict
generation. A replaced Bitcoin anchor removes its block from the live
ranking while preserving the admission and any conflict it establishes.
A replacement certificate can therefore require a revote. Disconnected
blocks remain available for checking signing obligations and citations.
Ordinary signing ends at the first conflict in that scope.

The finality wait is 15 seconds; the revote settle interval is 30 seconds.
A leader collects matching certify votes for 15 seconds after quorum, or until
every eligible seat has voted, or until 2 seconds after the votes reach
Q + (K - Q) / 2 seats, rounded up: 188 of 250. With at most (K - Q) / 2 dishonest seats, excluding all
of them then leaves a quorum, and no rival can gather one in that round. A
member gives its certify vote before the certify step begins once the prevotes
for a block reach the same number of seats; on a bare quorum it waits for the
step. Both are signing rules, not block validity: nodes that keep the full
waits interoperate with nodes that do not. A certify voter observing quorum holds higher
rounds for up to 29 seconds or until a valid certificate arrives. Public
networks fix `-posfinalitywait=15`, `-posrevotewait=30`, `-possettlewait=600` and
`-posexclusionheights=100`. A private network uses the same exclusion
window on every node for both archival validation and live carry-over.

An activated producer waits for initial block download to finish, checks
the committee history and synchronizes with two outbound peers. A private
chain configured with one peer requires that peer. Each connection walks
evidence, conflict proofs and individual final votes through their
terminal pages. Losing the required peers suspends signing. A restart
restores the local signatures and starts the waits again after resync.
The clock sample affects operational status independently of signing.

At activated heights peers exchange round certificates with `posrndcert`.
The leader reserves the signing slot before signing the aggregate. A revote
certificate carries its cold conflict proof in the sixth solution push
(`SEQCP`). The coinbase can archive one outstanding ancestor proof
(`SEQFIN`) and eligible vote pairs (`SEQEV`). An escape commits `SEQESC`
before the producer signs the block, fills the block with stake-neutral
transactions from private supervision submissions, early-set Bitcoin payment
claims whose proofs end at the escape's anchor, any dropped certified suffix
and the mempool up to the normal block weight limit (paying fees to
`PosRequiredCoinbaseScript`, rebuilding without early claims if an early
package fails block validation, and falling back to a coinbase-only block on
any remaining assembly or validation failure), and can replace an unfinalized
suffix only after the producer observes a stall of at least 240 seconds, three
Bitcoin blocks and the required Bitcoin median-time gap. Eligible committee
members stagger escape production in deterministic stake-weighted
election-score order (at least the network's default anchor poll interval — 15
seconds on testnet, 5 seconds on mainnet — or a larger local
`-anchorpollinterval`, plus 5 seconds per rank from when all escape conditions
hold, capped at 180 seconds total) so the step exceeds normal anchor-poll skew
among top-ranked members while bounding the fallback wait across large
committees. The finality journal checks for an existing saved escape before
building or signing a fresh template and validates newly built escapes before
persisting them.

At activation, selection requires a validated Bitcoin tip. Disabling
anchor validation leaves the active tip in place. The node checks missing
anchors from highest to lowest and reuses standing and replaced verdicts
only on the same Bitcoin tip and cache generation. The cache retains up to
4,096 distinct anchors, giving the most recent active chain anchors
priority over side branches. A side branch is
checked in a private coin view in steps of at most 32 blocks, yielding
between blocks after 100 milliseconds. Scratch verification does not
create disk undo data. Selection resumes a paused walk after releasing the
chain lock. A failed child leaves the verified prefix eligible. A checkpoint
change invalidates cached proof selection. A standing proof supplies the minimum branch
even when no eligible child exists.

At capacity, certify vote collections prioritize local votes, active scopes,
quorum, live seats, generation, height and earlier rounds, in that order.
A rejected endorsement cannot affect selection. For each accepted choice the
durable record changes only when the live weight improves. Pruning drops
endorsements more than 16 heights behind finality.

Above the boundary, `getposfinality` describes the active tip.
`getblock` and `getblockheader` describe the requested block.
`poscertified` stays false. Use `posstatus` for display. Value release
requires `posfinal`, sufficient `anchordepth`, standing `anchorstatus`,
`chain_operational` and no `unresolvedconflict`. Depth includes every
activated ancestor through the proving block at `proofheight`. A Bitcoin
reorganization can remove inherited finality. A block flagged by
`recent_epoch_change` remains in its epoch's initial six Bitcoin heights
as the tip advances.

Two rival branches can both hold final blocks on standing anchors. The rules
below apply when they diverge at `pos_conflict_height` or above: 275,400 on the
testnet, the first block on a chain with no history, `-con_pos_conflict_height=N`
on a custom chain. The height of the first block after the divergence decides,
not the tip, so all upgraded nodes apply the same rule to the same two branches.
Every node must be upgraded before that height: an older one could follow
another branch in a later conflict. Branches that diverge below it keep the
earlier rule for good: the higher epoch, then the higher final block, unless the
other branch matches a checkpoint or has a final block 6 Bitcoin blocks or 1,440
blocks past its first one. They do not settle by themselves and release no vote.

A node learns the final proofs of a rival branch from its blocks, which carry the
proofs of their ancestors, and the last one from the peers on that branch: each
node sends its own last final proof to every peer once a minute. From
`pos_conflict_height` on, a node downloads the certified blocks its peers
announce on a branch that leaves out its last final block, even when that branch
has less work than its own, and replays them from the common block on a scratch state that leaves the active
chain untouched. Each replayed block gives the committee that judges the next
header, so no block is fetched before its certificate has been checked. Two
groups that were cut off from each other therefore see the conflict once they
connect again, with no operator involved.

The replay runs in slices of about 100 ms, for at most a quarter of the time,
and goes on from where it was when the active chain changes. An escape block
costs its author a single signature. Escape blocks are therefore replayed after
the blocks of a quorum, apart from them, and for a twentieth of the time. No
more are asked for while 16 wait, and a branch that starts with one is followed
only while the divergence is at most 1,440 blocks deep. A conflict with a deeper
branch of that kind is not reported. Neither is one with a branch that no peer
of the node follows, one whose replay does not fit in the coins cache
(`-dbcache`), or one that parts below the pruned blocks: the node tries those
again at intervals of up to one hour. It could not switch to such a branch by
itself in any case. The replays together use at most as much memory as the coins
cache, and their state is freed after ten minutes without a block.

A branch that keeps the node's last final block needs no replay. The node
downloads it as usual, also when its own tip is stale and the branch seems to
have less work at first.

A branch that the node's automatic checkpoint refuses is neither downloaded nor
replayed. Its blocks count again if Bitcoin or the operator lowers the checkpoint.

Every node then follows, in this order:

1. the branch that matches a configured checkpoint;
2. the branch with a long final history: a final block anchored at least two
   Bitcoin blocks above the first block after the divergence, with one more
   Bitcoin block on top of that anchor;
3. between two such branches, the longer final history, in Bitcoin blocks from
   the first block after the divergence to the last final one with one more
   Bitcoin block on top. Between two branches without it, the higher finality
   epoch, then the higher final block;
4. the lower hash of the first block after the divergence.

With more than two branches the lowest divergence is decided first, by all the
final blocks each branch holds, then the next one inside the chosen branch. A
conflict inside a branch therefore cannot make it lose to another branch. The
choice depends only on the proofs, the anchors and the checkpoints, so nodes
that hold the same ones agree.

The conflict is settled when the final history of the preferred branch is longer
than any a rival could still be hiding: from the last common block to the
Bitcoin height at which this node began to follow the preferred branch or, if
higher, to the rival's last known proof. A Bitcoin block found in the first
minute after the node began to follow it raises that height, because other
members may not have followed yet. This holds while honest members learn of a
final block within that minute: a longer partition can still change the branch
after settlement. However fast Bitcoin blocks come, a node also follows a branch
for at least ten minutes before it settles a conflict in its favor. That takes about three Bitcoin blocks when both branches start
from the same one. Settlement is a local observation and never changes the
choice of the branch. It is stored, so a restart keeps it; a restart before it
starts the count again, and so does a switch to another branch. A match with a
checkpoint settles the conflict at once.

A settled conflict clears `unresolvedconflict` on the preferred branch with no
operator involved and marks the rival proofs `settled`; `finalityconflict`
stays true. It also releases the final votes this node's members gave to the
rival branch, for votes on the preferred one only: never for a branch that
competes with it further up. Such a member holds final votes on two standing
branches. A pair of final votes is therefore not evidence when one of the two
blocks is at least two Bitcoin blocks past the first block after the
divergence, and further than the other block is on its own branch. The two
blocks alone decide this, so every node gives the same answer whatever proofs
it holds. A member that signs both sides that far apart is not excluded, which
costs no safety: a finality proof counts every signature in it, exclusions or
not, so an exclusion never keeps a block from becoming final.

To resume before that, inspect `conflictproofs` and reconcile the affected
branches before calling
`ackposfinalityconflict` with the exact `current_conflict_id`. This records
consent for every client using the node. A different conflict set requires
separate consent. The acknowledgement leaves `finalityconflict` visible
and never waives anchor, depth, resync or operational checks.

### Selecting staking outputs for withdrawal

`withdrawstake ( "pubkey" amount "address" "fee_asset" csv_seconds outputs )`
accepts `outputs` as its optional sixth argument, also usable by name:

```sh
sequentia-cli -named withdrawstake outputs='[{"txid":"<64 hex characters>","vout":0}]'
```

Use the outpoints from `liststakeutxos`. All named staking outputs are spent,
in caller order, even if the first alone covers `amount`. With no amount (or
null), their full total is withdrawn. Additional ordinary wallet inputs may
pay an explicitly named fee asset. Null or omitted `outputs` retains automatic
largest-first selection; an empty array and duplicate outpoints are errors.

Every output must belong to this wallet, match a nonempty `pubkey` if supplied,
be confirmed and mature, and be neither spent, withdrawing, nor wallet-locked.
Invalid entries or an amount above the named total fail without sending.
An empty or null pubkey permits selection across this wallet's staking keys.

For a partial withdrawal, the remainder is consolidated using the last named
output's staking key and lock; `split_output` reports its `txid` and `vout`.
Allocation consumes the requested amount in caller order. If the remainder
spans several outputs, they must all carry identical staking and committee
keys, otherwise the call fails rather than moving stake between keys.
The remainder must meet the minimum stake, and its unbonding clock restarts.
Existing fee, committee-key inheritance, and vesting restrictions still apply.
