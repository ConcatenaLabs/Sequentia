# Releasing an asset on a proof of a bitcoin payment

A Sequentia output can be locked so that it opens only for a spender who proves
that a given bitcoin payment is in Bitcoin's chain: an output paying a named
script at least a named amount, mined in a Bitcoin block within heights the lock
names. A refund path opens 60 blocks after the chain's anchor first reaches a
later Bitcoin height.

This is the whole of a swap of a Sequentia asset against on-chain bitcoin. The
bitcoin side is an ordinary payment: no hash lock, no secret, no script a Bitcoin
wallet has to support. The Sequentia side is checked by every validating node
against the chain's own Bitcoin anchors, so a claim is valid only in a block whose
anchor chain contains the payment. If the payment leaves Bitcoin's history, the
claim leaves Sequentia's with it and can never be mined again. If the payment is
mined again in another block, anyone can attach a fresh proof to the same claim,
and a node that watches Bitcoin does so itself.

This page specifies the rule for node developers and the swap for wallet
developers. It assumes [`03-bitcoin-anchoring.md`](03-bitcoin-anchoring.md): the
anchor fields, rules R1 to R3 and the reorg-following watcher.

## 1. The rule in one paragraph

Three tapscript opcodes, `OP_INSPECTBTCPAYMENT` (`0xe5`), `OP_INSPECTBTCTX`
(`0xe6`) and `OP_CHECKANCHORHEIGHTVERIFY` (`0xe7`), read two kinds of record that
a spender places in the input's per-input witness slot: a **payment proof** (a
Bitcoin transaction, the block it is in and the paths from both it and the
block's coinbase to that block's merkle root) and an **anchor floor** (a Bitcoin
height). The script reads them through the opcodes; the node checks them against
the block, the spent coin and the anchor, outside the script, the way it checks
`nLockTime` for `OP_CHECKLOCKTIMEVERIFY` and `nSequence` for
`OP_CHECKSEQUENCEVERIFY`. A payment proof is valid in a block only if headers it carries
link its Bitcoin block to an anchor that block or one of its ancestors recorded. An anchor floor is valid in a block only
if the block 60 blocks below it is anchored at the floor or above. Neither record
is under any signature.

## 2. The form

### 2.1 A tapscript opcode over a node-checked record

| | Tapscript opcode | Simplicity jet | Witness field the node checks, no script |
|---|---|---|---|
| Only tightens | yes: the opcodes are `OP_SUCCESS` today (`IsOpSuccess` in `src/script/script.cpp` covers 229 to 254), and the slot is ignored by consensus | no: a new jet is a program old nodes refuse to parse, so a spend using it is a relaxation | yes |
| What scripts can do with it | anything tapscript does around it: keys, deadlines, Elements introspection, 64-bit arithmetic | the most, once written | nothing: the node checks one fixed condition |
| Code reused | the interpreter's `OP_SUCCESS` path, the Bitcoin transaction and header types of the peg-in code, and the anchors every block already records | the same node side, plus changes inside the vendored interpreter | the same node side |

**Decision: the tapscript opcode.** It is the only form that both tightens and
composes. The node does all checking that depends on the chain; the opcodes only
read what the node has checked.

**Why the opcodes do not read the chain themselves.** A script's result is cached
under a key made from the witness transaction id and the script flags
(`CheckInputScripts` in `src/validation.cpp`) and reused when the transaction is mined, and
scripts are checked in parallel with no block in hand. A script that read the
containing block's anchor would be cached valid from the mempool and reused
under a block with a lower anchor. So every script stays a pure function of the
transaction and its spent outputs: the opcode compares the record with constants
in the script, and the node compares the record with the block. This is exactly
how `OP_CHECKLOCKTIMEVERIFY` divides the work with `nLockTime`.

### 2.2 The records are under no signature

The records go in the **peg-in witness of a non-peg-in input**: a per-input
witness stack every Elements transaction serializes (the witness serialization
in `src/primitives/transaction.h`), covered by the witness transaction id and by
the block's witness commitment (`CTxInWitness::GetHash` in
`src/primitives/txwitness.cpp`), covered by no signature hash. Without the rule
only the mempool refuses bytes there (`extra-pegin-witness`, in
`MemPoolAccept::PreChecks`, `src/validation.cpp`); a block carrying them is
valid.

Keeping the proof outside every signature is what lets the swap run with nobody
online:

- **The buyer signs its claim before it pays**, and anyone completes it once the
  payment is mined: the buyer's wallet, a service, the counterparty, a node.
- **A Bitcoin reorganization that moves the payment to another block** needs no
  new signature: the claim's transaction id is unchanged and only its proof is
  replaced. Whoever holds the signed claim and the buyer's payment builds the
  fresh proof. The buyer's completion service does so after every reorganization
  until the claim's block is final (section 8.5): the completion service is
  the guarantee the swap relies on. A node that watches Bitcoin also re-links a
  fresh proof itself for the claims it holds (section 6.3: every claim the
  blocks disconnected by a Bitcoin reorganization 10 blocks deep can carry,
  each for at most 144 Bitcoin blocks), from the
  transaction it holds and, when its payment no longer stands, from a search of
  Bitcoin's recent blocks for any payment to the script that proof names. That search
  is what brings a held claim back with nobody online, as whitepaper section 5.3
  says a reorganized transaction does, in the cases section 6.2 lists.
- **Wallet libraries** sign the claim exactly as any taproot script-path spend.

The taproot annex, which every signature commits to, was rejected: with it, each
reorganization that moves the payment, and the first claim itself, would need
the buyer's key, and a buyer who had closed its wallet would lose the asset at
the refund height. That is a watcher duty on the buyer, which is the duty this
rule exists to remove.

What being unsigned costs, and how each cost is closed:

- **Anyone can change the records.** A change that makes the proof invalid makes
  a transaction with another witness id, which is refused on its own. The reject
  filter keys a failure of that kind by witness id only
  (the transaction handler in `src/net_processing.cpp`; proof failures are never reported as
  `TX_INPUTS_NOT_STANDARD`, the one result that also files the transaction id),
  so the valid transaction is still fetched from other peers.
- **A valid change could make the claim heavier**, lowering its fee rate to hold
  it back until the refund. So every record has **exactly one valid encoding**
  for a given fact and recorded anchor (section 3; a proof may link to any
  anchor recorded within 2,016 blocks above its block, so one payment has a
  valid record per such anchor, of different weights), relay refuses anything else in the slot,
  including any record the input's script does not read (section 6.1), and the
  mempool lets a lighter witness (lighter by a quarter, raising the fee rate by
  at least the incremental relay rate) or a fresher one replace a pooled one with
  the same transaction id (section 6.2). What remains: a padding that lowers the
  claim's fee rate by less than a quarter; a block's own producer can pad the
  slot with records of an unknown type, which consensus ignores, and a script
  that reads a witness value it does not constrain admits equal-weight
  variants, as any tapscript does.
- **A Simplicity jet** would see the slot through the change that adds the jet;
  the records do not move.

## 3. The records

On a non-peg-in input the slot is either empty or holds records, one stack item
each, whose first byte is the type. A record of a known type must be valid and
may appear at most once. An item of any other type is ignored by consensus, so
a later record type can be added as a tightening (read by a new opcode on a new
`OP_SUCCESS` slot), and refused by relay policy, which accepts only the known
types, in ascending order. So relayed transactions carry one encoding, and only
a block's own producer can add ignored items.

**Type `0x01`, payment proof.** One item:

| Field | Bytes |
|---|---|
| type `0x01` | 1 |
| Bitcoin height `h` of the block, which the node checks is the recorded anchor's height less `n` | 4, little-endian |
| coin anchor `C`: the anchor height of the block that created the coin this input spends | 4, little-endian |
| the block's 80-byte header | 80 |
| `SHA256(coinbase)`: the single SHA-256 of the block's coinbase transaction | 32 |
| depth `d`, the length of both branches | 1, from 1 to 24 |
| payment index | 4, little-endian, below `2^d` |
| payment branch | `32 × d` |
| coinbase branch | `32 × d` |
| number of linking headers `n` | 2, little-endian, at most 2,016 |
| linking headers | `80 × n` |
| the payment transaction without its witness | the rest of the item: at most 100,000 bytes, and not 64 |

The payment transaction comes last, so its length is the item's remainder and
needs no length prefix. Its bytes are the ones its transaction id hashes, so they
admit no second encoding.

**Payments no proof can carry.** The parser measures a payment's stripped size,
its length without its witness, and refuses a record whose payment is exactly 64
bytes (`bad-btcpay-tx-64-bytes`, section 4.1) or more than 100,000 bytes
(`bad-btcpay-encoding`). A Bitcoin payment of either size pays its recipient on
Bitcoin and cannot be proven on Sequentia. A wallet that builds a payment meant
to be proven MUST refuse to build one of either size: it changes a 64-byte
payment's size (by adding an output, for instance) and keeps every payment's
stripped size at or below 100,000 bytes. Bitcoin Core's default relay policy
refuses both sizes as nonstandard, but a transaction of either size is valid on
Bitcoin and a miner can mine it.

**Type `0x02`, anchor floor.** One item: `0x02` and a 4-byte little-endian
Bitcoin height.

**Two plain branches, not a partial merkle tree.** A branch of equal length for
the payment and for the coinbase is one encoding with a few lines to verify, and
it is what light Bitcoin servers already return: Electrum's
`blockchain.transaction.get_merkle` and Esplora's `/tx/:txid/merkle-proof` give
the payment's branch and position, and Electrum's
`blockchain.transaction.id_from_pos(height, 0, true)` or Esplora's
`/block/:hash/txid/0` then `/tx/:txid/merkle-proof` give the coinbase's. The
coinbase itself (`blockchain.transaction.get`, `/tx/:txid/hex`) is hashed once
locally, and the header comes from `blockchain.block.header` or
`/block/:hash/header`. A wallet that talks to Bitcoin Core builds both branches
from `getblock <hash> 1`. Bitcoin Core's `gettxoutproof` partial merkle tree was
rejected: it has several encodings of the same proof and needs a traversal to
verify.

## 4. What the node checks

### 4.1 The proof, on its own

These depend only on the record's bytes:

1. The item decodes exactly as above, within its limits.
2. Hashing the payment up its branch by its index, and `SHA256(SHA256(coinbase))`
   up its branch by index 0, both give the header's merkle root.
3. **One encoding of the index:** at any level where a node's sibling equals the
   node itself (the duplicated last node of an odd level), the index bit at that
   level is 0. The payment's index is above 0.
4. The payment parses as a Bitcoin transaction without witness, consuming every
   byte; it is not a coinbase; and it is not 64 bytes long.

**The 64-byte weakness.** Bitcoin's merkle tree hashes a leaf and an inner node
the same way, so 64 bytes can be read either as a transaction or as two child
hashes. A forger can claim the payment at the wrong depth in either direction;
proving the coinbase at the same depth closes both:

- *Too shallow:* the "payment" is an inner node. Its only known preimage is
  64 bytes long, which check 4 refuses. Any other preimage is a second preimage
  of SHA-256d.
- *Too deep:* an invented transaction sits under a real 64-byte transaction one
  level down. The coinbase branch then has the same extra level, so the real
  coinbase would have to be 64 bytes too, with its first 32 bytes equal to
  `SHA256(s)` for the `s` the forger supplies. Those 32 bytes are a 4-byte
  version, the input count `0x01` and 27 zero bytes of the null prevout: 28 fixed
  bytes of a SHA-256 output. Two levels down needs a 64-byte value whose double
  hash has the same 28 fixed bytes.

Carrying `SHA256(coinbase)` rather than the coinbase keeps the proof a constant
size whatever the coinbase. Carrying the coinbase in full would let a miner who
is also a seller make every payment in its block unprovable by giving the block
a coinbase above any size limit. `SHA256(coinbase)` is necessary as well as
sufficient for the deep case: a bare leaf hash at index 0 needs no preimage at
all. It does nothing for the shallow case, since an inner node has a 32-byte
preimage too (the single SHA-256 of its 64 bytes), and check 4 covers that case.

**A deployed precedent.** tBTC v2's Bitcoin proof carries `coinbasePreimage`, the
single SHA-256 of the coinbase, and a coinbase proof of the same length as the
transaction's, for the reason above: a 2023 report against that bridge forged a
proof through a 64-byte coinbase (the structure is `BitcoinTx.Proof` in
`keep-network/tbtc-v2`, `solidity/contracts/bridge/BitcoinTx.sol`, and the
Immunefi bug-fix review "Threshold Transaction Malleability"). If Bitcoin makes
64-byte transactions invalid, these checks stay correct.

**No proof-of-work check on the header.** A header's own `nBits` is the header's
claim, and a header at the lowest difficulty costs nothing to make, so such a
check adds no security. The header is trusted exactly as far as the anchor chain
vouches for it (section 4.3).

### 4.2 The proof, in its block

For a transaction in a block, each input carrying a payment proof for Bitcoin
block `H` at declared height `h`, with `n` linking headers:

5. **The linking headers** each commit to the one before (`hashPrevBlock`), the
   first to `H` itself, so they are `H`'s real descendants up to the hash they
   end at, `E` (`H` itself when `n` is 0). At most 2,016 (`bad-btcpay-links`,
   `bad-btcpay-encoding`).
6. **`E` is an anchor this branch recorded, by the first block recording it:**
   the claim's block, or one of its ancestors, carries `E` as its anchor at
   height `h + n`, and that block's parent does not carry `E`
   (`bad-btcpay-not-in-anchor-chain`). So `H` is the ancestor of that anchor at
   height `h`, and the declared height is true. The second condition matters
   where rule R2's converse (a hash has one height) is not consensus, before
   `pos_hardening_height`: there a block may repeat its parent's anchor hash at
   a larger height, and a proof linking to that record would declare a height
   larger than the real one and open a floor its payment does not meet. A block
   recording an older hash again further on, not right after it, is refused by
   rule R3 on every node that watches Bitcoin (`bad-anchor-height-mismatch`),
   since its hash differs from its parent's.
7. **The coin anchor is true:** `C` equals the anchor height of the block that
   created the coin this input spends, found by the coin's height on this branch,
   as for relative time locks.

### 4.3 How every validating node reaches the same verdict

Checks 5 to 7 read only the record and the chain the block extends. No Bitcoin
daemon is asked, so the verdict is a function of the block and its ancestors,
the same on every node, at any time; and a block refused is refused for good.

Finding `E` costs a binary search over the block's ancestors. Anchor heights
never decrease along a chain, and a block anchored at the same height as its
parent carries the same hash (rule R2), so the first ancestor anchored at or
above `h + n` decides: its anchor must be exactly `E` at exactly `h + n`.

What depends on a node's view of Bitcoin stays where it was: rule R3, when a block
records a new anchor, and the watcher, which disconnects every block whose anchor
leaves Bitcoin's best chain. If `H` leaves Bitcoin's chain, so does every anchor
above it on its branch, `E` included, so the watcher disconnects the claim's
block, and the claim cannot be mined on the new branch because no anchor there
descends from `H`.

**Earlier designs asked the daemon** whether `H` was on its best chain. A proof
review split two honest nodes that way: one answered from a cached verdict a
moment after a Bitcoin reorganization and accepted the claim, the other asked
afresh and refused it for good. Linking `H` to the chain's own anchors removes
the question.

**A node whose Bitcoin daemon is behind** gives no verdict it cannot reach. A
block recording an anchor its daemon has not reached yet is left aside under
R3 without being marked invalid. Once the daemon reaches that anchor, the node
asks its peers for the block again and takes it, within about one
`anchorpollinterval`, without waiting for the next block (doc 03, "Validation in
`ContextualCheckBlockHeader`"). Until then its mempool
refuses a claim whose payment is above its tip's anchor
(`btcpay-not-in-anchor-chain`), and a claim it holds for re-attachment waits;
once its daemon has the payment's block, it links a fresh proof itself.

**A first sync** checks old blocks the same way, with no daemon and no index.
**A node that does not watch Bitcoin** (`-validateanchor=0`) checks proofs fully
as well; what it gives up is R3 and the watcher, as described in
[`03-bitcoin-anchoring.md`](03-bitcoin-anchoring.md), section 3. It therefore
takes every anchor on trust: when a producer records a fabricated anchor, such a
node accepts a claim whose payment exists in no Bitcoin block, and keeps it
until a chain with more work replaces that block. **Such a node must not be used
to decide that a swap is complete.**

### 4.4 The anchor floor

8. For an input carrying a floor `F`, in the block at height `n`: the block at
   height `n - 60` on the same branch is anchored at `F` or above
   (`bad-anchorlock-not-reached`). In the first 60 blocks of a chain no floor is
   met. The depth is `BtcPayment::FLOOR_DEPTH`. This reads only the headers of
   the block's own branch.

**What it guarantees.** For a payment mined at a Bitcoin height `h <= F`, at
least 60 consecutive blocks accept a proof of it and refuse the floor, whatever
the anchor does: the first block anchored at or above `h`, call it `P`, and the
59 after it. The floor needs the block 60 below its own to be anchored at
`F >= h`, and the first such block is `P` or later, so the first block that meets
the floor is `P + 60` or later. Each of the 59 after `P` follows a block that
records the payment, so a mempool can hold a claim for it (section 6.1). `P`
itself can take the claim only from the early set (section 6.4), which is best
effort, so the guarantee does not count it.

**The limit.** This holds while some block of the branch records an anchor from
`h` to `h + 2,016`, since a proof links at most 2,016 headers to a recorded
anchor (section 3). When none does, a proof of the payment reaches no recorded
anchor and the claim is never valid, while the refund still opens 60 blocks
after the first block anchored at `F`. That happens only when the anchor stays
below `h` while Bitcoin runs more than 2,016 blocks past the payment, so that the
next anchor recorded lies above `h + 2,016`: about two weeks in which no
Sequentia block records a new Bitcoin anchor. Producing blocks does not avoid it
when every block repeats the last anchor. Sequentia producing no block for that
long is one way; producers whose view of Bitcoin stops advancing (a lagging or
eclipsed Bitcoin daemon, or a choice) are another, since they keep repeating the
last anchor and no rule bounds how far an anchor lags behind Bitcoin; a third is
on Bitcoin's side, two live branches kept within the contest window of each
other (`-anchorcontestwindow`, two blocks by default) for about two weeks, while
producers record the block they share (below). A
payment in the last 2,016 Bitcoin blocks below the next recorded anchor links to
it and keeps its 60 blocks. The rule does not cover this limit and no cap on
anchoring is added for it: a network that records no new Bitcoin block for two
weeks has stopped working.

**Why the block 60 below, not the block's own anchor.** One block's anchor can
jump. While Bitcoin has two live branches, producers keep recording the last
Bitcoin block both share, for as long as both stay live
([`03-bitcoin-anchoring.md`](03-bitcoin-anchoring.md), "Backing off a contested
parent height"); when the fork resolves, the next block's anchor can go straight
from below a payment to above `F`. Before that block a claim cannot be pooled,
since no recorded anchor descends from the payment. If the jump block met the
floor by its own anchor, a seller producing it would mine its refund there,
while the buyer's payment stands (proof review KR4, finding F1: payment at 112,
eight blocks anchored at 111, the next at 121 past `F` = 119). Judged 60 blocks
down, the jump block and the 59 after it refuse the floor.

The rule only narrows what is valid, follows Bitcoin exactly as before, and keeps
no block whose anchor Bitcoin replaced. A reorganization that disconnects blocks
starts the count again on the new branch, from that branch's own first block at
`F`. A stall stops the count rather than shortening it, and the blocks after one
count like any other: a block certified below the committee's quorum once the
anchor has moved three Bitcoin blocks (the escaping stall,
[`04-proof-of-stake.md`](04-proof-of-stake.md), section 5) is one of the 60, as
a block the full quorum certifies is, since check 8 reads anchors and never
certification. Every floor is met about
an hour (60 blocks at the chain's 60-second spacing) after the anchor first
reaches it.

**Why 60.** The top fee tier of section 8.5 is sized for 60 blocks in which the
claim can be mined; with this depth that holds whatever the anchor does, where
before it held only when the anchor moved one Bitcoin block at a time. A
producer with a share `s` of the blocks holds all of the 59 blocks after a jump,
and the one after them, with a chance of about `s^60`. And 60 blocks is about an
hour, six Bitcoin blocks: time enough for a completion service to see a jump and
raise the claim through its tiers.

**Rejected.**
- *One block down (the parent's anchor).* The only block it leaves the claim is
  the jump block itself, which no mempool can fill, because the claim cannot be
  pooled until the tip records the payment. The early set (section 6.4) can
  give it the claim only when the claim's proof ends at exactly the jump
  block's anchor, which nothing guarantees, and a seller producing that block
  leaves the claim out at will: it still takes both sides.
- *A cap on how far one block's anchor may advance.* It would leave Sequentia
  trailing Bitcoin's tip after every contest, change the validity of every
  block, conflict with the anchor gap that lets a stalled chain resume, and
  still leave only `(F - h) / cap` blocks.
- *The depth in the record, or written by the script.* A second field and more
  encodings, for no use found: one depth serves every floor.
- *A relative lock in Sequentia blocks (`OP_CHECKSEQUENCEVERIFY`).* It counts
  from the lock's own block, not from when the anchor reached the payment.

### 4.5 The opcodes

All three exist only on a tapscript leaf, under the script flag
`SCRIPT_VERIFY_BTCPAYMENT`, from the activation height (section 7). Script
numbers they read must be minimally encoded.

- **`OP_INSPECTBTCPAYMENT`** takes nothing and pushes the payment's height `h`,
  then the coin anchor `C`, as script numbers. It fails without a payment proof
  (`SCRIPT_ERR_BTCPAY_MISSING`).
- **`OP_INSPECTBTCTX`** pops a field selector and reads that field of the
  proven transaction. It fails without a proof (`SCRIPT_ERR_BTCPAY_MISSING`) or
  for any other selector (`SCRIPT_ERR_BTCPAY_FIELD`). A new selector turns a
  script that fails into one that may succeed, so selectors are added only
  while the opcodes are active on no chain; once they are, a new field takes a
  new opcode on a free `OP_SUCCESS` slot.

  | Selector | Pops then | Pushes | Fails for an index out of range with |
  |---|---|---|---|
  | `0`, an output | an output index | its value as 8 bytes little-endian (the form of Elements' 64-bit arithmetic opcodes), then its script in the form `OP_INSPECTOUTPUTSCRIPTPUBKEY` uses: the witness program and then the witness version for a segwit output, the SHA-256 of the script and then `-1` for any other | `SCRIPT_ERR_BTCPAY_OUTPUT` |
  | `1`, an input | an input index | the outpoint that input spends: its transaction id (32 bytes, in the order the transaction serializes it), then its output index as 4 bytes little-endian, as Elements' `OP_INSPECTINPUTOUTPOINT` pushes it, so that `OP_CAT` of the two is the serialized outpoint | `SCRIPT_ERR_BTCPAY_INPUT` |
  | `2`, the payment itself | nothing | the payment's own transaction id (32 bytes, in serialization order) | |
  | `3`, the number of outputs | nothing | how many outputs the payment has, as a script number (the form of Elements' `OP_INSPECTNUMOUTPUTS`) | |

  Any output can be read, so a script can bind a claim to data in the payment
  (section 8.4) with no further rule; an input's outpoint ties a claim to the
  Bitcoin coin the payment spends, and the payment's id names an output the
  payment creates. The selector is a number the leaf writes. A leaf that takes
  an index from its witness can therefore never be made to read another field
  than the one it chose, which a single index ranging over every field (negative
  for inputs, say) would allow.

  **An output that may be absent.** Reading an output past the last fails the
  script, so a leaf that must act when the payment lacks an output compares the
  index with the number of outputs first: `<i> OP_DUP 3 OP_INSPECTBTCTX
  OP_LESSTHAN OP_IF … OP_ELSE … OP_ENDIF`. This is what lets an asset bound to
  one Bitcoin coin `U` (a fixed lot sold under a published signature on `U`) be
  taken back when `U` is spent by a transaction that does not pay for it. Its two
  leaves read the input `i` of the payment that spends `U` (selector `1`, `i`
  from the witness):
  - *fill*, keyless: output `i` pays the price to the seller's script, and output
    `i + 1` names the destination the lot is released to;
  - *take-back*, the seller's key: output `i` is absent (`i` is not below the
    number of outputs), or it does not pay the price to the seller's script.

  Where the lot can be a reissuance token, the keyless *fill* leaf also forbids
  an issuance on its input (section 8.4).

  The two can never both open on one payment: `U` is spent by one input of it,
  so `i` is fixed, and the take-back's condition is the negation of the fill's
  first. A buyer whose payment carries the price at `i` cannot lose the lot to
  the take-back. Some spends of `U` open neither, and the lot then stays where
  it is for good: one that pays the price but names no destination at `i + 1`
  (the payer's own error, in which the seller has been paid), and one no proof
  can carry, a transaction of 64 bytes without its witness or of more than
  100,000 (checks 1 and 4). Only the holder of `U`'s key can make a spend of `U`
  without the price output, since a `SIGHASH_SINGLE` signature on `U` signs the
  output at `U`'s own index; so these cost the seller, and nobody else, the lot.
- **`OP_CHECKANCHORHEIGHTVERIFY`** reads the top stack item and fails unless the
  input carries an anchor floor exactly equal to it
  (`SCRIPT_ERR_ANCHORLOCK_MISSING`, `SCRIPT_ERR_ANCHORLOCK_UNSATISFIED`). It
  leaves the stack unchanged. The node checks the floor against the anchor of the
  block 60 below the spending block (check 8, section 4.4). Equality, rather than
  "at least" as in `OP_CHECKLOCKTIMEVERIFY`, is possible because the floor
  belongs to one input, and it gives the floor one valid encoding.

Both `OP_INSPECTBTC*` opcodes check the record (checks 1 to 4) themselves, so a
script is never sound only because the node checked something elsewhere. An
input's records are parsed and checked once, however many times its script reads
them; each output script's hash is computed once, and the payment's id is the one
check 2 already computed. Every field then costs a constant to read.

**Floors: absolute in a script, or relative to the coin.** The node guarantees
`C`, so a script chooses its own floor:

- `h > F` for a constant `F` written in the script: the **absolute** floor. The
  two-party swap uses it (section 8.1).
- `h > C`: the **relative** floor, in the shape of `OP_CHECKSEQUENCEVERIFY` (a
  value in the record that the node checks against the chain, and a script that
  demands it). A covenant that re-creates its own output after each fill uses
  it: each re-created output has a later `C`, so one payment can never fill it
  twice, and a coin created in the same block as its claim can never be claimed
  there, since `h` would have to be both above `C` and at most `C`.

The two differ under a Bitcoin reorganization that reaches below the coin's
block (proof review PV13, case E18). When only the payment moves, a claim under
either floor is mined again. When the reorganization reaches below the lock, the
lock is mined again in a block with a later anchor, so `C` rises: a payment
mined again at or below the new `C` still opens the absolute floor, and no longer
opens the relative one, which then leaves the seller with both sides. So a
two-party trade uses the absolute floor, and the relative floor belongs to
covenants whose next fill a later payment can make.

## 5. Cost and limits

**Size.** A proof is 128 bytes, plus 64 bytes per tree level (12 to 13 levels on
a full block today, about 800 bytes), plus 80 bytes per linking header, plus the
payment, typically 200 to 400 bytes. A swap's wallet makes a payment of at most
400 bytes without its witness (seven ordinary inputs and two outputs), and the
claim's fee tiers (section 8.5) are priced for its proof: 1,584 bytes, at 14
tree levels (a Bitcoin block of up to 16,384 transactions) and two linking
headers. A heavier payment's claim pays a lower fee rate than its tiers were
priced for, so a wallet pays from fewer inputs instead. A claim completed as
soon as its payment is recorded needs no links: about 1.2 kilobytes. A claim completed later links to
the lowest anchor recorded at or above its payment, typically a few headers. It
is witness data, so it counts one weight unit per byte toward the block's weight
limit and the transaction's virtual size, paid at the fee rate of whichever
accepted asset pays the claim's fee. The 2,016-link cap bounds a proof at about
161 kilobytes of headers.

**Work.** Checks 1 to 7 hash the payment, up to 48 tree nodes and the linking
headers, and run one binary search over the block's ancestors: no network. On a
node with an empty cache, a full block (weight 360,829) of 296 claims, each naming
a different Bitcoin block, spent 0.46 ms in these checks. A script that reads its
records 50,000 times over an 80-kilobyte proof (transaction weight 181,006) was
accepted in 0.02 s.

**No limit on distinct proven blocks**: nothing in the check grows with them but
the hashing, which the block weight already bounds.

## 6. The mempool and block assembly

### 6.1 Acceptance and assembly

- A transaction carrying a payment proof is accepted only when checks 1 to 7
  pass against the chain tip, that is, when its links end at an anchor the active
  chain has recorded. Validity in the mempool is then validity in the next block.
  A claim whose proof ends at a Bitcoin block above the tip's anchor is refused
  (`btcpay-not-in-anchor-chain`): it is valid only in a block that records that
  Bitcoin block, and the mempool cannot know which anchor the next producer
  chooses. It waits beside the mempool, in the early set (section 6.4), for the
  block that records it.
- A proof whose coin is still unconfirmed is refused (`btcpay-coin-unconfirmed`),
  so a relayed claim never shares a block with its lock. Consensus allows it:
  a claim in the same block as the coin it spends takes that block's own anchor
  as the coin anchor (check 7), and a producer that builds both may mine them
  together.
- **Relay refuses a record no executed opcode read**: every record in an input's
  slot must have been read by an opcode the input's script executed
  (`OP_INSPECTBTCPAYMENT` or `OP_INSPECTBTCTX` for a proof,
  `OP_CHECKANCHORHEIGHTVERIFY` for a floor). A record on an input that is not a
  tapscript spend can never be read, so it is refused too, as is one read only on
  a branch the script did not take. Without this anyone could add a floor or a
  whole payment record to an ordinary input of someone else's transaction: the
  variant pools first, refuses the original as the same transaction, and may be
  many times heavier. The rule is relay policy (the standard script flag
  `SCRIPT_VERIFY_BTCPAYMENT_RECORDS_READ`, refused as `Bitcoin payment record not
  read by any executed opcode`), not consensus: a block may still carry such a
  record. It holds on every input, a spend of a stake record included. Its
  verdict reads only the transaction and the outputs it spends, so
  the same bytes get the same answer on every node with the rule active, at any
  tip.
- A transaction carrying a floor is accepted, and may replace another, only
  when the next block meets it: when the block 60 below the next one (the tip's
  ancestor 59 blocks down) is anchored at the floor or above, never by Bitcoin's
  tip. That is exactly the block consensus reads for the next block, so
  everything the mempool holds can be mined now, and a spend that cannot be
  mined yet never displaces one that can: a refund whose `R` Bitcoin has reached
  waits, and the claim pooled before it is mined first. A reorganization that
  makes a pooled floor unmet evicts it.
- The producer chooses its anchor before its transactions. It takes a proof
  only when its own anchor meets it, and a floor only when the block 60 below it
  does. When its block is the first to record its anchor, it also takes, from
  the early set, the claims whose proofs end at exactly that anchor, each placed
  among the mempool's transactions by its fee rate (section 6.4). It never
  rewrites a proof.

### 6.2 One transaction id, a better proof

The mempool otherwise refuses a second transaction with the same id
(`txn-same-nonwitness-data-in-mempool`). When the pooled transaction carries
records, it accepts a valid newcomer in its place when the newcomer is lighter,
its fee rate rises by at least the incremental relay rate
(`-incrementalrelayfee`, 100 per thousand virtual bytes by default), and, if it
carries records itself, it is lighter by at least a quarter of the pooled one's
weight; or when the pooled one's records are no longer valid. A newcomer without records is how the original of a spend
displaces a variant someone else added records to. A seller who completes the
buyer's pre-signed claim with a heavy proof of some other qualifying payment is
then displaced by the lighter proof of the buyer's own payment. Each replacement
must make the claim lighter by a quarter, drop its records (after which no
replacement of the same id follows), or replace a proof that is no longer
valid, so a chain of replacements cannot loop. The fee is the same for every
variant (the same transaction id has the same outputs), so a step costs its
sender nothing, and each one re-checks the claim and its descendants on every
node it reaches; the quarter bounds the steps instead: from the 100,000-vbyte
standardness ceiling down to the smallest claim of about 300 virtual bytes,
about 20 replacements per claim in all. The buyer's own case takes one: a
pooled variant padded with links (80 bytes each) or with a heavy payment of the
seller's is replaced by the lightest proof in a single step whenever it weighs a
third more than that proof. A lighter padding does keep the better proof out,
but lowers the claim's rate by less than a quarter, and the buyer's wallet
covers it by paying a third more per virtual byte than it needs: about
100 `rfa` for a claim of 304 virtual bytes at 1 `rfa` per virtual byte (fees
valued as the mempool values them, in `rfa`, the reference unit's 10⁻⁸). `sendrawtransaction` submits such a transaction to
the mempool instead of treating its transaction id as already known. The pooled
transaction's descendants spend its outputs, which the replacement leaves
unchanged with its transaction id, so they stay in the pool: a better proof never
costs a buyer its onward spend or a child paying for the claim's inclusion.

**A proof is preferred over a floor.** Among conflicting spends of one coin,
each judged by what its input on that coin read, never by its other inputs:

- a spend that read only an anchor floor never replaces one whose script read a
  payment proof (`btcpay-floor-replaces-proof`), whatever it pays;
- a spend that read a proof replaces spends that read only a floor, whatever
  they pay and whether or not they signal replacement;
- every other pair follows the usual replacement rules, by fee: two spends that
  read a proof, and a spend with no records against either kind. A spend that
  read a proof counts as signalling replacement whatever its `nSequence`: on a
  keyless leaf its spender, not the coin's owner, chooses that field.

In the swap this decides the race once the refund is valid: the refund never
displaces a claim, and the claim displaces a refund pooled before it, so between
honest producers
the buyer who paid by `D` is mined. The third rule is what keeps it from pinning
a coin: a coin that a key can also spend is never held by a cheap proof-path
spend, signalling or not, since the key spend replaces it by paying more. Two
payers racing to claim a keyless leaf compete by fee in the same way. Relay refuses records no
opcode read (6.1), so a spend cannot claim the preference with a proof its script
does not need, and the preference is decided on the contested coin's own input:
a refund that adds a coin of the seller's own carrying a proof of any payment is
still a refund there, refused against a pooled claim, and against a pooled
refund it competes by fee. Block assembly takes its transactions from the mempool, which holds
one spend per coin, so it follows the same order; a producer that is itself the
seller can still mine its own refund once it is valid, which consensus allows
(section 9.7).

**What a claim evicts was bounded when it joined the pool.** A spend that read
a proof pays nothing for the floor-only spend it replaces, nor for what hangs
on it, so the relay of those transactions is paid for by nobody. The mempool
therefore pools at most 10,000 virtual bytes on one spend that read only a
floor, the spend itself and everything pooled that descends from it together;
a transaction that would exceed this is refused (`btcpay-floor-package-too-large`).
One further child of at most 10,000 virtual bytes, with no other unconfirmed
parent, is accepted, as the descendant limits accept one: what one party to a
shared spend adds does not keep the other party's child out. A transaction is
counted in place of what it replaces, so a fee bump that leaves the total
within the bound is accepted, and a package is counted as its transactions
would be one at a time, in its order. A floor-only spend heavier than the bound
by itself is sent in parts, or waits for a producer to take it directly;
consensus has no such bound.

The bound is on what joins the pool and never on the spend that reads a proof.
A fee asked of the claim for the weight it evicts would be a fee the refund's
owner sets: the claim is signed before the race, and a seller who hung enough
transactions on its refund would keep the paid buyer's claim out until the
refund was mined. A claim therefore replaces a refund whatever is on it, and
the most one replacement evicts unpaid is 20,000 virtual bytes for each
floor-only spend it conflicts with, besides what blocks carried and a
reorganization returned.

A reorganization returns a floor-only spend to the pool without these limits,
beneath what was pooled on its outputs while it was mined. Where that comes to
more than admission lets one such spend carry (20,000 virtual bytes, or more
descendants than the descendant limit and one), what was pooled on it leaves
the pool and is submitted again through admission as blocks connect: it
rejoins as far as the bound allows, and in full once the spend is mined again.
What the disconnected blocks themselves carried on it stays, since a producer
took it.

**One variant, the one the claim is pooled or was mined with.** A newcomer that
is valid but does not replace the pooled one (it is not lighter) is refused as
the same transaction at once, without its scripts being run, and nothing of it is
kept. Which proof a node pools depends on what reached it first and on who sent a
lighter one, both of which an outsider controls, and the node cannot tell the
buyer's payment from the seller's payment to itself: both pay the same script
the same amount.

**What the node's own recovery covers** (section 6.3), from the one transaction it
holds for a claim:

- the payment that transaction proves, mined again anywhere: found at any depth
  while one of its outputs is unspent, otherwise within the 144 most recent
  Bitcoin blocks;
- another payment to the script of an output the witness names (the claim's
  output index), within the 144 most recent Bitcoin blocks.

It does not cover four cases:

- a leaf whose witness names no output (one that checks only the height, the
  transaction id or an input), for which no other payment is looked for;
- another payment more than 144 Bitcoin blocks below the tip when the held one
  leaves Bitcoin's chain. In the swap both lie within `F < h <= D`, so this
  takes a Bitcoin reorganization of about 137 blocks;
- a leaf that accepts payments to several scripts, searched only for the scripts
  its held proof names;
- a node whose Bitcoin daemon cannot be reached, which tries nothing until it
  answers.

In each of these the claimant's wallet or its completion service resubmits its
own proof. The node's recovery is a convenience; the guarantee of section 8.5
does not rest on it.

The search is not consensus: it is relay help, and the
buyer's wallet or completion service can always submit its own proof. **The
completion service is the guarantee** (section 8.5): it watches the claim until
its block is final and resubmits a fresh proof of the buyer's own payment after
every reorganization that disconnects it. **The node's search is what brings a
claim it holds back with nobody online,** in the cases above. What remains for an attacker is what
section 9.3 already accepts: taking the buyer's payment itself out of Bitcoin's
chain, or making it pay another script, which leaves the buyer with its
bitcoin; a buyer's payment older than the search's window (section 6.3) when the
reorganization comes; and a claim kept out of a node's waiting set because a
reorganization deeper than the set covers disconnected more claims, each paying
more per virtual byte, than the set holds (section 6.3). In the last two, the
claim comes back only when the buyer's wallet or completion service submits it,
and is lost if both stay offline until the refund is valid.

### 6.3 Reorganizations, and the proof re-linked

- **A Sequentia reorganization** (including every one the watcher makes after a
  Bitcoin reorganization): transactions of disconnected blocks return through the
  normal checks, and the mempool re-checks every claim it holds against the new
  tip. A claim whose links end at an anchor the new branch did not record, whose
  lock left the chain, or whose coin anchor moved is evicted. The watcher
  disconnects block by block, down to a tip it knows from the start; a claim of a
  disconnected block whose proof links to an anchor above that tip's (anchor
  heights never fall along a branch, so no block there recorded it) goes straight
  to the waiting set below, without the mempool's checks. Re-admitting it while
  the tip still records the orphaned anchor would only evict it again at the last
  disconnect, all at once under the chain lock, so a reorganization would take
  longer for blocks of claims than for the same blocks of ordinary spends. A
  claim whose proof can still stand there is re-admitted like any transaction,
  with any child spending it. Claims of disconnected blocks never go to the
  early set (section 6.4); what the early set holds is judged again at the new
  tip.
- **A Bitcoin reorganization** changes a claim's validity only through the
  Sequentia reorganization it causes, since validity reads only the chain.
- **Peers are offered what they may have missed.** A node announces a
  transaction to its peers when it accepts it from a peer or from its own user,
  and offers a transaction its own user submitted again every 10 to 15 minutes
  until a peer fetches it. A peer that refused a claim (its proof was stale
  there, its tip or its Bitcoin view was behind, or it holds another proof of
  the same transaction) or never received it (it restarted, or connected later)
  is not offered it again by that. So the node offers claims itself, in two
  cases, to every peer that takes transactions, past the record of what each
  peer was already sent:
  - what the re-attach thread below puts back in the mempool, the claim and
    then each transaction it brings back with it, is announced as new at once;
  - a claim that stays in the mempool while new tips leave it out falls due to
    be offered again. The node counts changes of tip, a disconnected block and
    a new tip alike, and each connected tip that comes after the claim was
    pooled leaves it out, so a reorganization that lowers the tip does not reset
    the count. The claim falls due at the 1st and 2nd tips that leave it out,
    and then at every tip whose height plus the claim's phase (the first byte of
    its transaction id as stored, the last two hex digits as displayed, modulo
    8) is a multiple of 8: by increasing height never more than 8 heights apart,
    and at the same heights on every node holding it; tips that come back to
    heights already passed (after a reorganization) can pass without the shared
    phase. It stays due until it is offered. At each new tip at which some claim
    is due, and only then (never during initial block download), the node makes
    the selection its own block assembler would make for the next block (the
    same package selection, with its weight, signature-operation, record,
    supervision and per-transaction rules, at the tip's own anchor, without
    asking the Bitcoin daemon and without a coinbase, signature or block check),
    and offers each due claim that selection holds, in its order, with those of
    its unconfirmed ancestors and of the transactions spending it that the
    selection holds. A due claim the selection does not hold is not offered, and
    stays due for as long as that lasts. The selection is built with this
    node's own block options (`-blockmaxweight`, `-blockmintxfee`): a holder
    that sets a smaller block or a higher fee floor than the producers' offers
    fewer claims; only its own offers are affected, and holders at the defaults
    offer them.

  So whatever is offered ahead of a claim is in the node's own next block ahead
  of it, and any producer applying the same rules mines it first. For a due
  claim the selection would take if it had the room, keeping it out of one
  tip's offer takes transactions that the selection prefers and that fill its
  room: at least `(C − v) × r` in fees, with `C` the selection's room in virtual
  bytes (98,000 on a chain of 400,000-weight blocks), `v` the virtual size of
  the claim's package and `r` its fee per virtual byte. Those fees are paid when
  the transactions are mined, by a producer that holds them; at a later tip the
  claim is kept out again only by what then fills the room. A claim the
  selection would not take even with the room is kept out at no cost to anyone,
  because no producer with the same rules would mine it either: one paying less
  than the block's fee floor, a package no block can hold, a claim whose record
  conflicts with one the selection takes first. Such a claim takes no room and
  displaces nothing, but it stays due, so while it is pooled every node holding
  it runs one selection at every tip (below).

  What the selection cannot see is what other producers would refuse: a claim
  paying its fee in an asset this node values and the producers do not, or
  whose proof ends above a producer's Bitcoin view. A node whose list of fee
  assets is wider than the producers' offers such claims, and they take room
  in that node's offers only, never in another node's or in a block.

  The node keeps, for each pooled claim, when it was pooled (as a count of
  tips), its offers and whether it is due: an entry is written when the claim
  is pooled and dropped when it leaves the mempool, including when a block
  mines it, so the record holds no more entries than the mempool holds claims.
  Its own bytes, about 130 a claim, are outside `-maxmempool`: about 20 MB at a
  full pool of minimum-fee claims (about 150,000). A tip with nothing due costs
  one pass over that record. A tip with something due costs one selection,
  holding the chain and mempool locks for its duration on the thread that
  delivers new tips: about 1 millisecond for a selection of 554 transactions
  from a pool of 3,301, six blocks deep. The selection stops once the block is
  within 4,000 weight of full and 1,000 packages in a row have not fitted;
  packages refused by the per-transaction or block-rule tests are skipped
  without counting toward the 1,000. Its worst case is therefore one walk of
  the whole pool per tip, bounded by `-maxmempool`: about 60 nanoseconds an
  entry, about 6 to 7 milliseconds for 100,000 entries. Anyone can cause it at
  the mempool's own price: one claim no block can hold keeps a selection
  running at every tip, and a pool of packages each too large for the room
  left, or each refused by those tests, is walked to its end. Such packages are
  never mined, so their fees are never paid; they need only the mempool's
  minimum fee rate to stay pooled. Block assembly walks such a pool the same way
  when a producer builds its template.

  A peer that holds the claim ignores the offer; one that lacks it fetches it;
  one that refuses it, a peer holding another proof of the same transaction
  included, fetches it from each holder at that holder's first two tips and
  then at the shared tips, at most once per tip, at each of them at which the
  holder's selection holds the claim: with two holders a tip apart, at three
  tips and then every eighth, 5 or 6 times in 20 tips.

  A peer that connects, or stops refusing, while no block is made is offered
  the claim at the first tip after it at which the claim is due and the
  selection holds it: within 8 increasing heights while the selection holds
  it, and not while it does not. Nothing offers it sooner: the re-attach thread
  does not add what it puts back to the set offered every 10 to 15 minutes, and
  the node offers nothing on connection. What the offer tells a peer is which
  proof of a claim the node holds and that it is still pooled; the first two
  offers date the tip at which the node pooled it, and the later ones, on the
  shared tips, do not.
- **The node re-links a fresh proof itself** (node policy, on every node that
  watches Bitcoin; every block producer does). It holds each claim evicted after
  a reorganization, and each claim that a connected block displaced from the
  mempool by spending its lock coin (the block that mined the refund, say),
  keyed by transaction id, each with the one transaction it was held with, in a
  waiting set.
  A claim here is a spend whose script read a payment proof; a lock coin is any
  coin the claim spends with a record. A refund, which reads only a floor, is not
  held when a block mining the claim displaces it: no deadline runs against it
  (a floor met on a branch stays met there), and its owner's wallet or the cancel
  service resubmits it as any conflicted transaction. A pooled claim
  that a block displaced by spending only another coin it spends (its fee
  input, say) is not held: its lock coins stay unspent, so they cannot show
  when that block leaves the chain, and it can never be mined while that block
  stands. Nothing is held while the rule is not active for the next block. **A
  claim's descendants follow it:** each transaction that spent its outputs when
  it was held, from the disconnected blocks or the mempool (and their own
  descendants), is kept with it, within the mempool's descendant limits
  (`-limitdescendantcount`, `-limitdescendantsize`) and counted against the
  set's limits, and is put back through the mempool's checks, parents first,
  once the claim is back in the mempool. A buyer's onward spend therefore returns
  with its claim, and a plain transaction between two claims of a chain (a
  claim, a spend of its output making the next lock, that lock's claim) waits
  with them rather than leaving the second claim's lock coin unmade for good. The
  set is:
  - **as large as the disconnected blocks can make it.** Claims of an
    attacker's own that nobody can complete (they prove its own Bitcoin
    transaction, which it double-spends) ride in the very blocks the
    reorganization disconnects, and the reorganization refunds their fees. So
    fees price nothing here, and the only bound on such claims is the block
    space they take. The set holds every claim the Sequentia blocks of a
    Bitcoin reorganization 10 blocks deep can carry: those blocks' count (10
    Bitcoin blocks of 600 seconds over the chain's block spacing) times a
    block's virtual size over the smallest claim's (160 virtual bytes, below
    the 172 a claim can reach at the least: an input whose leaf only reads a
    proof, the fee output alone, a 60-byte payment with one-level branches),
    and their bytes: those blocks' weight, since a serialized byte weighs at
    least one unit, plus 256 bytes an entry costs in memory besides its
    transaction. On a chain of 400,000-weight blocks every 60 seconds, and on one
    of 4,000,000-weight blocks every 600, that is 62,500 claims and about
    56 MB;
  - **held by rank within those limits.** A claim that can be tried ranks by
    its fee per virtual byte; a claim a block displaced ranks below every one
    of them, since it pays nothing while that block stands and cannot be
    mined until the block leaves the chain, and among displaced claims the one
    displaced longest ago ranks lowest. Past either limit, the lowest-ranked
    held claim is dropped for a newcomer that outranks it, and a newcomer that
    outranks none is not held. So a displaced claim never keeps out a claim
    that can be tried, whatever fee it names, and a claim newly displaced takes
    the place of the one displaced longest ago. A displaced claim keeps the
    displaced rank for as long as it is held, and leaves the set only when a
    try puts it back in the mempool (or when it is dropped or forgotten), so
    a claim that cannot be mined never outranks one that can, whatever spent
    its coins and whatever spends them now. It is tried once every coin it
    spends is unspent on the active chain or made by a pooled transaction; a
    pooled transaction that spends one of them (the refund that the
    disconnected block returned to the mempool, say) is left to the mempool's
    replacement rules at the try;
  - **forgotten at once when its lock coin is spent** on the active chain
    (checked each retry tick, in chunks that release the chain
    lock between them): such a claim can never be mined on that chain. A lock
    coin that another waiting claim creates is not spent, only not made yet, so
    a chain of claims a reorganization evicted waits together and returns from
    its first claim on, about one claim a block. Every non-peg-in input must
    have an actual UTXO, a valid output in the mempool, or a live waiting
    ancestor (including ordinary transactions held to follow a claim).
    Missing ancestors, out-of-range outputs and dead ancestors cannot keep
    descendants alive. Removing a parent through expiry or eviction prunes
    its otherwise unsupported descendants on the next tick, even if neither
    chain tip moves. Retry order puts parents before children, and a child
    is not tried while its inputs are missing or its proof-bearing coin is
    unconfirmed (the existing relay rule in 6.1). Thus a payment re-mined
    before its parent's payment stays waiting without failed submissions. The
    child of a claim a block displaced does not wait, since its parent cannot be mined while that block
    stands. A claim a block displaced is itself the other exception: it waits,
    untried, while its lock coin stays spent, or while another coin it spends is
    spent, and is tried again once the block that spent it is disconnected and
    every coin it spends is unspent, which a Bitcoin reorganization can bring
    about at any depth;
  - **forgotten after one window:** a claim not re-attached within 144 Bitcoin
    blocks of being held is dropped. By then the search has
    covered the window below the height it was held at and every block mined
    since, so every payment that could still complete it has been looked for.

  To keep one claim out of the set, an attacker must have had more claims than
  the set holds, each paying more per virtual byte, mined in the blocks that
  one reorganization disconnects. That takes the block space of a Bitcoin
  reorganization deeper than 10 blocks: being mined in every Sequentia block
  of that span, at fees refunded only if the reorganization comes, or causing
  the reorganization itself. A displaced claim is easier to keep out: a set
  full of claims that can be tried keeps it out, and so do displacements of the
  attacker's own coins after it, one mined spend for each place in the set.
  The displaced rank is for claims a block displaced: a claim held after a
  reorganization ranks by its fee, whatever later happens to the coins it
  spends. The waiting set is a bounded aid: a claim that loses its place loses
  the node's automatic recovery, never the claim.
  Past that, a claim the node did not hold, or has forgotten, comes back only
  when someone submits it: the buyer's wallet or its completion service
  (section 8.5), which is the guarantee.

  The work runs on its own thread, beside the anchor watcher and never on its
  path. It takes the chain lock for one step at a time (a submission, an
  input's check, a chunk of the sweep), so an anchor-driven reorganization waits
  at most for the step under way:
  - held claims that may still complete are tried before those that cannot,
    and each group highest fee per virtual byte first, displaced claims among
    the others by their fee: the fee orders the tries, never the evictions. A
    claim may still complete when a payment its proofs prove is in the recent
    blocks of Bitcoin's best chain (or is older than them, so not known to be
    gone), or when the search found a transaction in the window paying a
    script it names. Claims nobody can satisfy never use up a tick ahead of one that can;
  - a claim is tried again only when Bitcoin's tip or the chain tip has moved
    since its last try, and each tick stops after 500 ms of work, the rest
    waiting for the next tick. The budget is checked before every step: the
    held transaction submitted, each batch of daemon calls, each block the search
    reads, each candidate it tries. What was read and how far each claim got
    are kept, so the next tick goes on from there, and no tick runs past its
    budget by more than one such step;
  - the held transaction is first submitted as it is, which asks the Bitcoin
    daemon nothing: a Sequentia reorganization that records the anchor again
    makes its proof valid again;
  - then it gets a fresh proof of the payments it names. The node
    looks for each payment once per Bitcoin tip, however many claims name it:
    first `gettxout` on its outputs (in batches of 64), whose reply gives the
    block's depth, and if they are all spent, among the transactions of the last
    144 blocks, read once
    per tip from a cache of block contents keyed by block hash. It links that
    block to the lowest anchor the active chain recorded at or above it, with the
    headers along Bitcoin's best chain (read in batches and kept per Bitcoin
    tip), refuses if they do not end at that anchor, fills in the coin anchor,
    and submits the claim;
  - **then a search by paid script.** For each claim whose proof failed both
    ways, the node takes the outputs its proofs name (an output of the
    payment whose index the input's witness carries, which the leaf reads with
    `OP_INSPECTBTCTX`) and searches Bitcoin for any other transaction paying
    the same script. Every such output is a candidate, largest first, and a
    transaction paying several wanted scripts is a candidate for each, whatever
    it pays: the node does not know the price the script asks, and a seller
    paying itself a little more must not hide the buyer's exact payment. For
    each candidate the node builds a fresh proof, makes the witness item that
    named the old output name the new one, and runs that input's script and
    checks its records against the tip, so a wrong candidate costs one script
    run. **A claim proving payments on several inputs is completed input by
    input.** An input's verdict never depends on another input's witness (no
    signature hash covers a witness, and no opcode reads another input's
    records), so the node keeps, for each input, the first witness that passes
    there: the input's proof as the held transaction carries it, a fresh proof of its own
    payment, or a searched candidate, tried in that order. Once every input
    carrying a proof has one, it submits the claim with all of them; a refusal
    drops the input chosen last and the search goes on with that input's next
    candidate. What was kept is checked again at every new pair of tips. The
    work is the sum of the inputs' candidates, not their product. The window shared by every
    claim is the last 144 Bitcoin blocks, and no claim widens it. A claim that
    carries a floor below it is searched further down, to that floor and never
    more than 2,016 blocks below the tip (a proof links at most 2,016 headers to
    a recorded anchor), on its own: for its own scripts only, after every
    waiting claim has been served the shared window, newest block first, each
    block's candidates tried as soon as it is read, and the blocks it reads kept
    only while their candidates are tried. Its depth is its own cost: it delays
    no other claim's search. Only blocks of Bitcoin's best chain are
    read, never an orphaned one: a payment an orphaned block held that was mined
    again is in the window, and what stayed behind in the orphan can complete
    nothing. Candidates are the transactions the scan itself found there, with
    the block it found them in; their proofs are built from what the scan read
    (the block's transaction ids, its header and its coinbase), so a candidate
    costs no daemon call, and the work is bounded by the budget, not by how many
    outputs pay the script.

  The shared window is scanned before the claims are tried, since which claims
  may still complete depends on what it holds, and one scan serves all of them:
  each block is read once (`getblock`) for the scripts it was not read for yet,
  matched against every waiting script, and the budget is checked between
  blocks, so a scan stopped by it goes on at the next tick from what it has read.
  The scan reads the 144 blocks newest first, at most once per Bitcoin tip for a
  given set of scripts, and what it cached for blocks below the recent window is
  dropped once it ends. A claim's search below the window keeps its place across
  ticks and across new tips while the last block it read stays on Bitcoin's best
  chain. It asks the Bitcoin daemon nothing while a proof is
  validated: like the rest of this section it is relay help, and a claim's
  validity stays a pure function of the chain.

  Held claims live in memory only; after a restart the buyer's
  wallet submits its own proof again.

  Measured with claims waiting for a payment that was double-spent (PV13's case),
  an anchor-driven reorganization disconnects the orphaned block in 1.0 s with
  200 waiting and 1.1 s with 1,000, against 0.5 s with none, and the Bitcoin
  daemon serves at most one read of the recent blocks per tip (144 `getblock`
  calls in 20 s with 1,000 waiting). With claims that each name a script of
  their own, so that every one is searched for, the anchor-driven disconnect
  stays at 0.5 s with 200 and with 1,000 waiting; one scan reads the 145 blocks
  of the window once for all of them (289 `getblock` calls in 20 s, the recent
  blocks and the scan). Against 2,000 outputs in the window paying a waiting
  claim's script, each refused by its script, the candidates take two ticks,
  the longest 501 ms; 10,000 outputs paying it in an orphaned block cost nothing
  (one `gettxout` call, a 45 ms tick).

  With the set full (elementsregtest, 4,000,000-weight blocks): 40,001 claims
  of 268 virtual bytes, mined in 11 Sequentia blocks anchored to one Bitcoin
  block, are disconnected 0.7 s after that block is orphaned, against 1.0 s
  for an empty block and 12 s for the same blocks of ordinary spends, which
  are re-admitted; the node follows Bitcoin's new chain 2.2 s after the
  orphaning. The buyer's claim among them, paying less per virtual byte than
  every other, is back in the mempool in one tick, 0.5 s after the new
  anchor; no tick runs past 501 ms of its own work. Each sweep of the lock
  coins takes 7.6 ms in 81 chunks, holding the chain lock at most 0.16 ms at a
  time, and a later anchor-driven reorganization disconnects in 0.8 s. At the
  limit, 62,500 claims in 17 blocks, all are held, the buyer's claim is back
  in one tick, and the sweep holds the chain lock at most 0.24 ms. The node's
  resident memory peaks at 346 MB with 40,001 claims, at 490 MB with 62,500,
  and at 802 MB with 40,001 claims beside a mempool of 235 MB; the
  reorganization adds about 100 MB to what the node held before it. A tick
  can wait for the chain lock while a block is assembled (1.2 s in that last
  case, checking transactions of 1,400 outputs); the budget bounds the
  re-attacher's own work, not that wait.

### 6.4 The early set: a claim in the first block that records its payment

A claim is valid in a block that records the Bitcoin block its proof ends at,
and from then on. The mempool judges the next block by the tip, so it holds
such a claim only once some block has recorded that Bitcoin block (section
6.1), and the first block to record it would be built without the claim. The
producer of that block would leave the claim's fee, and the fees of the
transactions spending it, to the next producer. The early set gives that block
the claim instead. It is node policy and block assembly only: no block or
transaction becomes valid or invalid by it, and the mempool's rule that what it
holds is valid in the next block is unchanged.

**What is held.** A node that watches Bitcoin (it runs the re-attach thread of
section 6.3) offers the early set every transaction the mempool refuses with
`btcpay-not-in-anchor-chain`. It is held when:

- the rule binds the next block;
- every proof it carries either ends at an anchor the tip's branch recorded, or
  ends at one and the same Bitcoin block above the tip's anchor, its *target*;
- the target is this node's own Bitcoin best chain block at its height. The
  node reads its Bitcoin daemon's best chain at the heights above the tip's
  anchor, the top six at most: on the re-attach thread, and before a local
  submission, never under the chain lock or on the network thread. It judges
  from that reading. A target one block past the reading (the daemon has moved
  since) is held *unchecked*: for at most 30 seconds, in a bound of its own that
  never displaces or counts against a checked entry, the thread woken to read
  again, and relayed only once checked. A proof's headers carry no proof of work
  the node checks, so an unchecked target can be made up for nothing. So an
  unchecked entry never displaces a checked one, and a checked proof of a
  transaction always replaces an unchecked proof of the same transaction,
  whatever their weights. The unchecked bound is a share per source: a source is
  the connection a transaction came from, and the node's own submissions are one
  source. A source holds at most 4 transactions and 25,000 bytes (entry costs
  included), and the bound is that share for every connection the node can have
  at once, as its settings allow at start-up (`-maxconnections`, with the 8
  manual and the feeler slots), and for its own submissions. So the bound is
  never full while every source holding entries is connected, and a source is
  refused only for its own share, whatever the number of identities, since each
  needs one of the node's connection slots. Entries of a source that has
  disconnected yield first, oldest first, so reconnecting gains an attacker
  nothing. An attacker holding every inbound slot keeps out what arrives on them,
  an inbound eclipse; the connections the node opens itself keep their share.
  The memory this costs grows with the setting: at most 25,000 bytes for each
  source, about 3.4 MB at the default 125 connections and about 31 MB at 1,250.
  The room is planned before any check runs, from what the transaction says of
  itself (its size, its fee output, its source), so a refusal for room costs no
  check; it wakes the thread to read again, is not put in the filter of recent
  refusals, and is remembered for that source and that exact transaction (the
  last 64 a source) until any source's share shrinks (a follower's refusal is
  remembered under the peer that sent it, while the share is its claim's
  source's), the node's Bitcoin view moves or the source disconnects, so the
  same transaction offered again by it is dropped unchecked. The refusal is of the sender's share, not of the
  transaction, so the node keeps the other peers' announcements of it and asks
  the next of them. Each offer is planned twice, before and after the check,
  each time reading every held entry and sorting those of its bound: about
  1,800 entries at the default, about 6,300 at 1,250 connections. Holding nothing unchecked would refuse a peer's claim for the
  seconds its daemon trails the sender's, at every Bitcoin block, and that claim
  is not offered again;
- every check of the mempool passes, run as a test for a next block that
  records the target. Only the check of the proof's last link takes the target;
  nothing enters the mempool. Its scripts are then checked under the next
  block's consensus flags and its policy flags, the flags block assembly checks
  them with, and the results are kept in the script cache, so a template does
  not check them again. A script's result depends on the transaction and the
  outputs it spends only: the records are read from its own witness, and their
  judgement against the anchor and the Bitcoin view is made outside the scripts,
  for each block and at every tick, so a cached result never makes a claim
  valid.

A transaction the mempool refuses for missing inputs is held with a claim when
the inputs it lacks are outputs of that claim, or of a transaction already held
with it: the claim, the transactions held with it and the newcomer, in order,
pass the mempool's checks as a package for a next block that records the
target. These are the buyer's onward spends. They carry no payment record, stay
within the mempool's descendant limits (`-limitdescendantcount`,
`-limitdescendantsize`), and travel and leave with their claim. A transaction
already waiting as an orphan is offered again when its parent is held. A
newcomer spending a coin a held follower spends replaces that follower, and
everything held after it that depends on it, as the mempool replaces (BIP125
rules 3, 4 and 6): when its fee covers theirs plus the incremental relay fee for
itself, its fee rate is above each of theirs, and the entry's rank with it does
not fall. So a bump raises what an empty template collects, and never lowers
what a full one does; only the owner of the claim's outputs can make followers.
The caller's fee ceiling
(`maxfeerate`) applies to a follower as to a claim. A claim that spends a coin a
pooled transaction also spends (a refund it would replace) is held, but nothing
is held with it, since the package test refuses conflicts.

**How large, and for how long.** At most twice the claims of 160 virtual bytes
one block carries (1,250 on a chain of 400,000-weight blocks), counting the
transactions held with them, and twice a block's weight in serialized bytes,
plus 256 bytes per entry; unchecked entries have their own bound, above. An
entry's rank is the best fee per virtual byte of its claim with its first
followers, any number of them, the claim alone included, so a follower never
lowers its claim's standing. Every change is planned before it is made: with
what a newcomer replaces gone, the lowest-ranked entries of its bound are
dropped until the set is within both limits, and if the newcomer itself would
be dropped (it ranks lowest, ties included), nothing changes, and what it would
have replaced stays. A follower that would leave its claim's entry the
lowest-ranked over a limit is not held, and the entry stays as it was. One
entry spends a given coin: a newcomer spending a held entry's coin replaces it
as the mempool replaces, at a fee rate higher by the incremental relay rate
than the entry's rank and with a fee covering everything it removes plus the
incremental relay fee for itself; an unchecked newcomer never replaces a
checked entry. One entry has a given transaction id: a newcomer replaces it when
it is checked and the held one is not, or when it is lighter by a quarter
(section 6.2), and keeps the transactions held with it. An entry leaves:

- when the tip's anchor reaches its target: the claim and then the transactions
  held with it, parents first, go through the mempool in the ordinary way and
  are relayed. When the mempool refuses the claim because the chain anchored
  past its target without recording it (two Bitcoin blocks arrived between
  Sequentia blocks, or a producer backed off a contested height), the claim and
  its followers go to the re-attach thread (section 6.3), which links a fresh
  proof to an anchor the chain recorded. Any other refusal drops them;
- when its target is no longer its Bitcoin daemon's block at that height (the
  payment's block left Bitcoin's best chain), or was not found there in time;
- when a coin it spends is spent or missing on the active chain (the claim was
  mined, or something else spent the coin). A follower whose own coin is spent
  or missing there is dropped, with the followers after it, and its claim stays;
- ten block spacings after it was held (600 seconds at a 60-second spacing),
  when the rule stops binding the next block, and at a restart.

These are checked whenever the tip moves, which wakes the thread, and at every
tick of it; the mempool's other checks run again when the entry enters the
mempool, and the block's own checks at assembly.

**What filling it costs.** Each checked entry needs a confirmed coin of its holder's own
under a leaf that reads a proof (relay refuses records no opcode read, section
6.1), a proof of any transaction in a Bitcoin block above the tip's anchor, and
a fee rate above the lowest entry held. It cannot stay: at the next anchor step
its target is recorded, and it enters the mempool and pays its fee when mined,
or the anchor passes the target without recording it, and the claim goes to the
re-attacher, which links it to a recorded anchor and pools it to be mined the
same way. To leave without paying, its holder must spend
the coin in a block anchored below the target first: one mined transaction for
each entry for each Bitcoin block. An unchecked entry needs a coin and nothing
else: its target can be made up, and it leaves after 30 seconds without being
mined or its coin spent. What it takes is its source's own share of the
unchecked bound, at most 4 transactions, which no other source needs; it never
takes a checked entry's place. It costs one check of the mempool's when it is
held: at most 4 a source per 30 seconds or per Bitcoin block, whichever is
sooner. A checked entry can be displaced only by
one that ranks higher; one displaced, or kept out of a full set, is mined from
the mempool once its anchor is recorded, as it would be without the set, unless
it reaches no node's mempool then (its submitter resends it then, as after any
other refusal).

**Relay.** A held, checked entry is announced like a mempool transaction,
served from the set when a peer asks for it, and known to the node, so it is not
fetched again; it is never put in the filter of recent refusals. A node that
does not watch Bitcoin holds nothing and refuses the claim as before; a claim
that reaches the producers only through such nodes is mined one block later.
`sendrawtransaction` relays a claim or follower the set holds and answers with
its own error, `RPC_TRANSACTION_HELD_EARLY` (-37, "held early"), since the
transaction is not in the mempool; it tells the node's wallet nothing. The
wallet's own broadcasting calls and the GUI's broadcast of a signed PSBT report
the same answer as a failure, though the transaction was relayed; the wallet
builds no claims, so only a claim made elsewhere and passed through them meets
it. A held claim that is also a wallet transaction is shown by the wallet's
check of what the mempool refuses as refused with `btcpay-not-in-anchor-chain`,
a premature refusal that keeps its inputs reserved, until it enters the mempool.
`getbtcpaymentearly` lists what is held, with each entry's source. A block that
carries held transactions is rebuilt from the set as from the mempool: a compact
block's missing transactions are looked up there by witness id, and a committee
proposal's by transaction id. The latter lookup may return this node's own
variant of a transaction, so a rebuilt proposal is checked against the witness
commitment in its coinbase, and on a mismatch the full proposal is fetched.

**Block assembly.** After the producer has chosen its anchor, and only when its
block is the first to record it, the candidates are the entries whose target is
exactly that anchor, at that height. Each candidate, the claim and the
transactions held with it, is checked for this block outside the mempool. The
early set is checked like the mempool: once on entry, and assembly re-checks
what can change. Its scripts and its amounts are functions of the transaction
and the coins its outpoints name, and the amounts also of the height (the
supervision rules apply from their activation height); they were verified when
it was held, and the scripts are found in the script cache. An entry held below
that height and taken above it is caught by the template's validity test, and
the template is built again without early claims. What is checked again is: its coins unspent and
not spent by the block so far, their maturity, its fee, its lock times, each
record (a proof ends at an anchor the branch recorded or at this block's own;
the coin anchor; a floor against the block 60 below), stake records and
supervision, and the block's fees with its subsidy staying in the money range. Its fee is valued as the mempool
values fees: its one fee asset at this node's exchange rate. The candidates then
compete for the block's space with the mempool's packages, each by the best fee
per virtual byte of its claim with its first followers: one is placed when that
rate is above the next mempool package's, never before, and a contested coin
goes to whichever spend is placed first. When that prefix fails a check, the
failed tail is dropped and any shorter prefix competes on its own rate, down to
the claim alone; the followers left over after a placed prefix likewise compete
on their own rate. What fails at every length is left out and the rest
of the template is unchanged. A finished template that took candidates and still fails the
block's validity test is built again without them, before any fall back to a
block without transactions.

**What it gives.** A buyer's claim sent as soon as its payment is mined, with
its proof ending at the payment's own block, reaches the producers by relay and
is mined in the first block that records that Bitcoin block, together with the
buyer's onward spend: the time from the payment's Bitcoin block to the claim's
block is the wait for that anchor alone. It is best effort, and nothing in
sections 8 and 9 counts on it. A producer that anchors above the target (two
Bitcoin blocks arrived, or it backed off a contested height), a full set, or a
path to the producers through nodes that do not watch Bitcoin each leave the
claim to the mempool and the next block.

## 7. Activation

The rule only tightens: a block valid under it is valid for a node that does not
know it, because the three opcodes are `OP_SUCCESS` to such a node and the slot is
ignored on a non-peg-in input. It rejects blocks that were valid before, so it is
height-gated as [`CONTRIBUTING.md`](../../CONTRIBUTING.md) requires, by
`Consensus::Params::btc_payment_height` and `btc_payment_chain_genesis`, read
through `BtcPaymentActiveAt(height)` in the shape of `SimplicityBudget4ActiveAt`
(`src/consensus/params.h`):

- every chain not yet started (mainnet, regtest, every custom chain) has it from
  genesis; a custom chain can move it with `-con_btc_payment_height`, which the
  functional tests use to show the behaviour before activation. The value is a
  block height from 0 to 2147483647, and the node refuses to start on anything
  else;
- the running testnet gets a height bound to its genesis hash, chosen by the
  owner, together with the version bump, the release notes and an all-at-once
  cutover of every node. Until then the testnet does not have it;
- the running chains that are not this project's (Bitcoin's `main` and `signet`,
  and the Liquid chains) never have it. On them 0xe5 to 0xe7 stay `OP_SUCCESS`.
  `liquidtestnet` is built on the custom-chain parameters, and refuses to start
  with `-con_btc_payment_height` rather than let it turn the rule on.

`src/test/sequentia_chainparams_tests.cpp` pins each of these.

**How a wallet reads it.** `getdeploymentinfo` lists the rule as `btc_payment`,
a buried deployment: `active` says whether the next block is under it, and
`height` is its first block (0 from genesis). On a chain of this project that has
not chosen a height yet, such as the running testnet before its flag day, the
entry is listed not active and without a height; on chains that are not this
project's it is absent. A wallet builds the payment lock only where its own node
reports `btc_payment` active, and otherwise keeps the swap it had; an absent entry
means not active. `feature_sequentia_deployments.py` and
`feature_btc_payment_activation.py` test the report and the gate.

## 8. The swap

### 8.1 The lock

The seller locks the asset in a taproot output with an unspendable internal key
and two leaves:

```
claim:   <buyer key> OP_CHECKSIGVERIFY      # witness: <i> <signature>
         OP_INSPECTBTCPAYMENT OP_DROP       # i  h
         OP_DUP <F> OP_GREATERTHAN OP_VERIFY
         <D> OP_LESSTHANOREQUAL OP_VERIFY   # i
         OP_0 OP_INSPECTBTCTX               # value  program  version
         <version> OP_EQUALVERIFY
         <program> OP_EQUALVERIFY
         <amount, 8 bytes LE> OP_GREATERTHANOREQUAL64

refund:  <R> OP_CHECKANCHORHEIGHTVERIFY OP_DROP
         <seller key> OP_CHECKSIG
```

- `F`, the floor: one below the anchor height `A` of the Sequentia tip when the
  seller builds the lock (`A - 1`, or 0), read from the tip's header. The seller
  needs no Bitcoin view and guesses nothing. A payment to the lock's fresh address
  cannot predate the lock, and the floor keeps out every payment mined before
  Bitcoin block `A`. It is one below `A`, not `A`, because a Bitcoin
  reorganization replacing block `A` takes the lock with it, and when the lock is
  mined again a payment mined again in the rival of `A` sits at `A`: with `F = A`
  it could never open the lock, and the buyer would have paid for nothing.
- `program` and `version`: the seller's receiving script (section 8.3).
- `amount`: the price in satoshis.
- `D`: the last Bitcoin height at which the payment may be mined.
- `R`: the anchor height from which the refund's 60 blocks are counted; the
  swap sets `R = D`.

**One deadline, and 60 blocks.** `D` is a Bitcoin height, the clock the two
chains share. A payment at `h <= D` can be claimed from the first block anchored
at `h` or above. The refund names `R = D`, so by check 8 it is valid only from the
60th block after the first block anchored at `D` or above. Between them only the
claim is valid, and section 4.4 shows that this leaves the claim at least 60
blocks whatever the anchor does on the way: the usual lag of a block's anchor
behind Bitcoin's tip, an anchor held at a contested height for as long as a
Bitcoin fork lasts and then jumping past `D` in one block, or a stall, up to
the limit section 4.4 states. Without
`D`, a payment mined just before the refund became valid would race it. Once the
claim is signed, its completion service brings it back after a reorganization
(section 8.5), and every node that watches Bitcoin does in the cases section 6.2
lists, so the 60 blocks cover only the chain's own timing.

**Who signs what.** The seller signs the lock, from its own coins, and the refund
if it comes to it. The buyer signs the claim. With the default signature hash the
claim's signature commits to the claim's inputs and outputs, to the leaf and to
the chain's genesis, so it spends only this lock, through this leaf, on this
chain. It does not commit to the proof, which is the point (section 2.2): any
proof of any payment that meets the leaf's conditions completes it.

The lock must not signal replacement. The claims do signal it (`nSequence`
`0xfffffffd`), so that a higher fee tier of the same claim (section 8.2) replaces a
lower one. A refund never replaces a claim in honest mempools, whatever either
pays (section 6.2).

**The claim's fee is paid in an asset block producers accept.** Producers take
only the fee assets on their lists, and a node values each at broadcast, so a
claim paying its fee in an asset no producer accepts is never mined, and the
seller refunds. The claim therefore pays its fee:

- in the locked asset itself, when producers accept it, which is the default
  (the fee comes from the asset being moved);
- otherwise from a second input in an accepted asset: a small output the seller
  adds to the lock under the same two leaves, priced into the offer, or a coin of
  the buyer's own, which the buyer's wallet keeps unspent until the claim is mined
  or the refund has become valid.

The buyer's wallet checks before it pays that producers accept the claim's fee
asset (section 8.2), and offers the trade only when one of these is available. No
asset is the fallback: the Sequence token is used only if it is one of the
accepted assets the claim can draw on, like any other.

### 8.2 The timeline

1. The two sides agree the asset, the amount, the price, `D` and `R`, and the
   seller's key. The seller's wallet sets `D = (Bitcoin tip) + 6 + z`, where
   `z` is the number of Bitcoin blocks the buyer chooses to wait on top of `L`
   before paying (step 3; 0 by default), and `R = D`.
2. The seller sends the lock. It is mined in a block anchored at `L`.
3. **The buyer's wallet checks before it pays:**
   - the lock's script, leaf for leaf, against the agreed terms, and that the
     receiving script is the seller's template (section 8.3);
   - that `F <= L`, that `F` is below Bitcoin's tip in its own view (every
     honest lock meets this), and that `D` leaves room to confirm a payment;
   - that producers accept the asset the claim's fee is paid in (section 8.1);
   - that the lock's block has a **certified child** on the wallet's best chain,
     the tip is live, and the lock's anchor is on Bitcoin's best chain in the
     wallet's own view. A certified child tells the lock's block apart from a
     sibling that another set of signers certified, which Bitcoin depth cannot:
     without it an observer can see the lock's block final while the committee
     finalizes a respend;
   - that the lock's unburied ancestry holds no transaction a Bitcoin
     reorganization can make fail for good (a payment-proof claim, a peg-in, a
     stake record).

     The buyer pays as soon as these checks pass: no wait is imposed on either
     chain. A Bitcoin reorganization that replaces `L` takes the lock out of the
     chain, and a seller who leads a height of the chain that replaces it can
     then mine a respend of the lock's inputs, so that the buyer's payment buys
     nothing (section 9.4). Bitcoin depth is the buyer's own setting: a buyer
     covers a reorganization of `z` blocks by paying only once `z` Bitcoin
     blocks are on top of `L`, a setting a person turns on, and `D` grows by
     the same `z` (step 1).
4. **The buyer signs the claim, and a cancel, before it pays.** The claim pays
   the asset to the buyer, its fee in an accepted asset (section 8.1). It signs
   two tiers of the same claim (section 8.5): the going rate with headroom, and
   a top tier sized so that keeping the claim out costs more than the swap is
   worth. The cancel spends the payment's own inputs back to the buyer
   at a high fee. The wallet hands the claims to the counterparty, and the
   claims, the cancel and the signed payment to its completion service and to
   other holders, none of them the counterparty, before it broadcasts the
   payment (section 8.5). The cancel never goes to the counterparty, who could
   fire it at the buyer's expense when the price moves; nor to a service whose
   operator also sells.
5. **The buyer pays** the seller's address at least the amount, with an ordinary
   Bitcoin transaction, at a fee for the next block, and with `nLockTime` at
   least `F`, so that no Bitcoin reorganization, however deep, can mine it at or
   below the floor. The buyer's wallet sets it to `F` or above itself. A wallet
   that only sets `nLockTime` to its own tip against fee sniping meets this most
   of the time and not always: Bitcoin Core sets a random tenth of its
   transactions up to 99 blocks lower, and other wallets set 0. A payer that can
   only send an amount cannot set it, and has the one block below `A` only.
6. **Anyone completes the claim** once the payment is mined at `h`: attaches
   the proof and the coin anchor, and submits it. The payment proven is one
   whose completed claim the node accepts, preferring the buyer's (section
   8.5). A proof ending at the payment's own block, submitted before any
   Sequentia block records it, waits in the early set and is mined in the
   first block that does, usually the next Sequentia block (section 6.4). A
   proof linked to an anchor the chain has recorded is pooled and mined in the
   next block; that is the proof the completion service of section 8.5 sends,
   once the first block anchored at the payment exists. The completion service keeps it
   alive across reorganizations until its block is final, and every node that
   watches Bitcoin helps (sections 6.3, 8.5). **A wallet shows the claim as
   complete only once its block is final** (certified, and its anchor buried),
   never on its first confirmation: until then a reorganization, of Sequentia or
   of Bitcoin beneath it, can still disconnect it.
7. **Or the seller refunds**: if no claim has been mined by the time the refund
   is valid (60 blocks after the first block anchored at `R` or above), and the
   seller's wallet sees no provable payment to its address (section 4.1) mined
   at a height above `F` and at most `D`. The seller's wallet holds back for any
   such payment, not only for one whose claim the node accepts: it cannot tell
   whether a claim proving it is still to come, and the payment pays the seller
   the price, so holding back costs the seller nothing it is owed. The
   seller's wallet, too, shows the refund as complete only once its block is
   final.

The same steps serve both directions of a trade. Whoever holds the asset locks it
and whoever holds the bitcoin pays: when a maker sells an asset the maker locks
and the taker pays, and when a maker buys one the taker locks and the maker pays.

### 8.3 The seller cannot pin the payment

A seller could spend its own still-unconfirmed output of the buyer's payment with
a large, low-fee child. Bitcoin Core then prices any replacement of the payment
(a fee bump, or the buyer's cancel) at the child's whole fee as well, which can
cost more than the trade is worth, and the seller waits for `D`. Proof review PV10
measured how decisively pinning works under Bitcoin Core 28's policy.

So the lock names a receiving script the seller cannot spend before it confirms:

```
wsh(and_v(v:pk(<seller key>),older(1)))
```

a P2WSH script, `<seller key> OP_CHECKSIGVERIFY OP_1 OP_CHECKSEQUENCEVERIFY`. The
buyer's wallet derives the address from the seller's key and checks that the lock
names exactly it. A plain Bitcoin wallet still pays it as an ordinary address.
Bitcoin Core's descriptor wallet holds and spends it. The payment's only other
output is the buyer's change, so nobody but the buyer can attach a child before
it confirms. Making the payment a version-3 (TRUC) transaction was weighed and
not taken: it limits the seller's child to 1,000 virtual bytes but does not
remove it.

### 8.4 Who may claim

In the form above only the buyer can claim, because the claim needs the buyer's
signature. A payment by anyone else enriches the seller and opens nothing for the
payer.

**An offer open to anyone** (no buyer key) must bind the claimant to the payer,
or anyone who sees a claim copies its proof into a claim of their own. With
`OP_INSPECTBTCTX` reading any output, a script does it with no further rule:
the payer adds an output to its payment carrying the claimant's Sequentia script
(an `OP_RETURN` of the script's witness program), and the open leaf checks that
the proven payment's output at a second index is that `OP_RETURN` and that the
claim pays the asset to that script (Elements' `OP_INSPECTOUTPUTSCRIPTPUBKEY`,
with `OP_CAT` to build the expected bytes). Binding by the paying input's key was
rejected: the proof carries the payment without its witness, so the key would
need a second proof through the block's witness commitment.

Two payers racing for one open offer: one claim wins; the other payer's bitcoin
reaches the seller and buys nothing. The open form suits offers where that race
is acceptable or ruled out.

**A keyless leaf forbids issuance where its coin can be a reissuance token.**
Spending an explicit reissuance token is the authority to reissue the underlying
asset, and a path that needs no signature can be spent by anyone. So every
keyless payment-proof path whose coin can be a reissuance token MUST require that
its input carries no issuance. Otherwise whoever completes the spend attaches a
reissuance to that input and mints any amount of the underlying asset, to outputs
of their choosing. A tapscript leaf requires it with:

```
OP_PUSHCURRENTINPUTINDEX OP_INSPECTINPUTISSUANCE OP_0 OP_EQUALVERIFY
```

`OP_INSPECTINPUTISSUANCE` ([`tapscript_opcodes.md`](../tapscript_opcodes.md))
pushes a single empty item for an input without an issuance. Compare it with the
empty item, as above, and do not test its truth value: for a new issuance the top
item is 32 zero bytes, which reads as false. A Simplicity program requires the
same with the `issuance` jet on its own input index (`current_index`), accepting
only the result that says the input has no issuance.

**The payment's size.** A claim of either form opens only on a payment a proof
can carry. A wallet that builds the payment MUST refuse to build one that is
exactly 64 bytes without its witness, or more than 100,000 (section 3): it pays
the seller on Bitcoin and opens nothing.

### 8.5 The completion service and the cancel as a service

A portal operator runs a service that holds no key. A buyer's wallet hands it
the signed claims, the signed payment and the signed cancels before it
broadcasts the payment, and the service:

- completes the claim once a Sequentia block has anchored at the payment's
  block or above, with a proof linked to that anchor, which is pooled and mined
  in the next block. It does not send the proof ending at the payment's own
  block, which nodes would hold beside the mempool for the first Sequentia
  block that records it (section 6.4), so its claim is mined one block after
  that one. **The payment is a payment whose completed claim
  the node accepts, preferring the buyer's**: a transaction Bitcoin mines above
  `F` and at or below `D` paying the seller's address at least the amount,
  whoever made it and whatever coins it spends, since that is what a claim can
  carry, so completing the claim needs nothing handed over but the claims.
  Every such transaction a proof can carry is a candidate. Provable means what
  section 4.1 accepts (not a coinbase, and without its witness neither 64 bytes
  long nor above 100,000 bytes); a miner can mine a paying transaction outside
  those bounds, and it opens nothing. The service tries the candidates in turn
  across the whole window: one handed over first, then the rest by the lightest
  proof they make, each at every tier the buyer signed, cheapest first within
  each fee asset, the assets in the order the buyer signed them. It keeps as
  candidates every payment handed over and the 32 lightest others: a candidate
  beyond those makes a heavier proof than all 32, counting no linking header, so a
  claim on it is refused wherever theirs are, up to the headers a proof links (80
  bytes each, which a later block needs fewer of: a block or two on a live chain). A claim
  is refused for its weight alone when its fee rate falls below the node's
  floor or its size passes the standard limit, the only refusals that depend
  on which payment it proves (the fee is fixed by the transaction id, the proof
  is not). Refused so at every tier, the candidate is passed over, with every
  candidate whose proof would be as heavy, and the next is tried at once. It
  comes back only once what refused it can have changed. Each tier's refusal keeps
  the node's floors read before that tier's claim was sent (for the first tier just
  before it, for each later one once the tier before it was refused, which is also
  before its own claim goes out) and again once it was refused: the relay floor (the
  higher of the mempool's minimum and the relay minimum) and every accepted fee
  asset with its rate. When the two reads agree,
  that is the reading the claim was refused at, and the candidate comes back as
  soon as a read differs from it in any way (a floor up or down, any asset's rate,
  an asset accepted or dropped). When they differ, or one could not be made, the
  reading that refused it is not known, and the candidate comes back at the next
  read; that try's refusal records a reading of its own. No arithmetic on the
  refusal's figures decides a retry: the node rounds the worth it states down (at a
  low rate a fee of thousands of atoms reads `0`), and a rate that moves between
  the two reads makes any figure misleading, so the figures only order the
  retries. A claim is never tried again at the very reading that refused it, when
  that reading is known, so it costs one try for each change of the floors. A tier
  refused for want of room (`mempool full`: taken, then evicted as the lowest paying
  while the mempool was over its size) depends on what else the mempool holds, not
  on the floors, so it also comes back once Sequentia blocks are mined, whatever
  the floors read: at the first block after the refusal, then after 2 blocks, then
  every 4 while the mempool stays full. That costs at most one try a block for each
  such tier, and only while a node is full, which takes transactions paying at least
  its floor, mined and paid for, so nobody keeps a node full for free. It also comes
  back once an asset the node did not accept, in which a tier is signed, is
  accepted. A claim refused for its size at every tier never comes back, and when
  no tier is in an asset the node accepts every candidate waits for one that is. A
  block arriving changes no floor, so it brings back nothing refused for its fee
  rate alone; a reorganization of either chain (of Bitcoin below the blocks read,
  or a Sequentia block replaced at a height already seen) drops everything passed
  over. So does one while the service is stopped: each candidate passed over keeps
  the Sequentia block it was passed over at (read once its tiers were refused), and
  the first round after the service starts tries again every one whose block is no
  longer on the node's best chain, or is not known; with more blocks to look up than
  a bound, every one, once.
  Whatever else stops a claim depends on the
  chain, not on the payment (no block anchored at the payment yet, the Bitcoin
  daemon and the recorded anchors not agreeing, a branch switch between
  reading a block and its headers, links beyond 2,016, the lock not yet
  confirmed or a conflicting spend pooled); the service waits on it and tries
  again, and never passes a payment over for it. So nothing a third party mines,
  relays or reorganizes fixes the swap on a payment whose claim cannot land, and
  a payment never stands in for the buyer's, and withholds the buyer's cancel
  only while a claim proving it is pooled or mined;
- **watches the claim until its block is final** (certified, and its anchor
  buried as the swap requires), not merely mined; after every reorganization
  that disconnects it, resubmits a fresh proof of the payment,
  linked to the lowest anchor the active chain recorded at or above it, and
  keeps doing so, at a rising tier, until the refund is valid. Nodes re-link proofs themselves
  (section 6.3), but the service never relies on what they kept: this duty is
  the swap's guarantee;
- raises the claim to the top tier as soon as it misses one block it could have
  been mined in: a block made after the claim was pooled (a claim held early is
  not pooled, so the first block that records the payment does not count). The top tier is
  priced for the blocks it is pooled in (below), so a later step would leave the
  seller the blocks before it to fill against a cheap tier. The cost is that a
  buyer whose claim misses one block in ordinary congestion pays the top tier,
  about 0.03 % of the value;
- sends every claim with no fee ceiling (`sendrawtransaction` with `maxfeerate`
  0), and sends and checks the Bitcoin payments and cancels it holds the same
  way. Each carries a fee its signer fixed, which the service cannot lower, so
  the RPC's default ceiling (0.1 per 1,000 virtual bytes, 10,000 `rfa` a virtual
  byte) would only refuse what the node takes: the top tier pays a share of the
  swap's value and the ceiling is a fixed rate, so the top tier of any swap worth
  more than a few dozen reference units would be refused, leaving a buyer whose
  going tier cannot land with no tier that can;
- broadcasts no payment it holds once Bitcoin's tip has passed `D - 3`, so a
  payment it sends has three blocks to confirm;
- if two blocks before `D` no claim proving a payment confirmed in the lock's
  heights is pooled or mined, broadcasts the cancels of every payment it holds
  that is not confirmed. A claim the node accepted once and no longer holds
  (it left the mempool, and every tier is refused now) withholds nothing. The
  sends take turns by payment, known by its coins, so every job holding one
  payment shares one send, and the clients that handed the payments over take
  turns among them, found by a map, so a pass is linear in its cancels however many
  clients there are. Locks the node has not answered for are looked up after the
  sends, never before one. Under Bitcoin Core's full replacement the
  cancel replaces the payment if its fee is higher; the template of section 8.3 keeps anyone from making that
  replacement costlier.

**What the service holds, and from whom.** The counterparty holds the buyer's
claims (section 8.2, step 4) and can post them first, so nothing anyone posts
may take what the buyer's handover needs:

- **One job per lock.** A job is named by the lock alone. Every post for the
  lock merges into it, whoever sends it and in whatever order; none takes a
  place of its own, and a payment's transaction id named in a post is only a
  hint to find the payment in the Bitcoin daemon's mempool.
- **Payments by their coins.** The service holds each signed payment handed
  over that pays the seller's address the amount, known by the coins it spends,
  with the cancels of it: a cancel spends exactly the coins of a payment held.
  The Bitcoin daemon judges each payment. One it accepts is broadcast at once
  (the buyer is about to), so a payment held as vouched for is one Bitcoin
  pools or has mined: real coins paying the seller, which open the lock if they
  are mined in time. A handover carrying one is never refused for a limit. A
  payment the daemon cannot check yet (its parent unbroadcast) is held within a
  bound (eight in a job, two from one client, 64 KiB with the unchecked cancels
  below) and checked again as the chains move until Bitcoin vouches for it.
  Each signed payment is held once, however many jobs it vouches for; once the
  daemon vouches for it, once per transaction id, whatever the witness of the
  copies handed over (a mined payment is vouched for by its id alone, so a copy
  with another witness costs nothing more, and a copy replaced by the one held, or
  handed over and then dropped, is let go at once). Until then each copy is its own, since
  an unchecked witness may be bad. A copy of a payment whose signatures fail never
  takes its cancels with it.
- **Several cancels, by witness id.** A cancel is kept if the daemon accepts it,
  pools it or has mined it: up to four for a payment, the cheapest giving way to
  one that pays more. One whose coins the daemon does not know yet is kept
  unchecked (up to 16 for a payment, two from one client) and checked again
  as the chains move. A payment's checked cancels take at most 32 KiB in a job,
  the cheapest giving way. A cancel is known by its witness transaction id, since a
  transaction id does not cover the witness: a copy of the buyer's cancel with
  a bad signature is held beside it and never in its place. Only the payment's
  signer can make a valid cancel of it, so nobody crowds the buyer's out.
- **Caps.** A transaction handed over is at most 32 KiB, a job holds at most
  eight claims of at most 16 KiB each, and a lock spans at most 1,008 Bitcoin
  blocks from `F` to `D`.
  A new job needs a real lock (an unspent output paying the terms). The
  service's live jobs and those each client starts are capped, except a job
  whose payment Bitcoin vouches for.

**The work follows the chains, not the jobs.** No count cap can tell a real
buyer's job from an attacker's own (it can lock dust on terms of its own), so the
service bounds the work instead. It reads each Bitcoin block once for every job,
keeping which scripts it pays and which coins it spends, so a job whose script and
coins a block does not touch costs a lookup for it; a block read whole is kept
indexed the same way, so a job it touches reads only its own transactions, and one
block touching many jobs costs a lookup for each, not a pass over the block for
each, and a proof reads its payment's block once for every claim proving a payment
in it, not once a claim. It reads the node's fee floors once a round. It works a job only when something the job waits on can
have changed: first the jobs that something new on the chains asks a claim of (a
block paying their script or spending their coins, a candidate a Sequentia block
now anchors, their claim gone) whose claims are worth at least what the floor asks
for the lightest proof their payment can make (read from the blocks it holds, so
before they are first tried), taking turns by receiving script; then the upkeep of
claims made (pooled by someone, left out of a block, mined); then three kinds of
work taking turns, one of each in this order: candidates passed over that are due
again, the claims to make whose claims are all worth less than the floor asks, and
what intake changed. So however many jobs an attacker pays under the floor or
floods with intake, a refused claim is tried again in the first background turns of
the round after what refused it changes (among the retries, those whose signed fee
clears the node's ask by the most go first: to go ahead, a claim must pay more, and
then it lands and its job leaves). Then the jobs whose last round failed, and the
rest once per Bitcoin block. All but the first, the claims worth the floor, is
background, the upkeep and the claims under the floor included: while it runs the
service looks at both chains' tips, and a move ends the round and starts the next
at once, so a buyer whose payment was just mined or anchored waits for one job's
work at most. A candidate refused for its fee rate never comes back because a block
arrived, so a job whose claims cannot land, priced under the floor or in assets the
node does not accept, is tried once and then costs a lookup, however many there are
and on however many scripts. A buyer whose payment
is mined is worked in the first turns of the round after a block anchors it,
behind only jobs whose claims worth the floor must be made in that round, each of which cost
whoever made it an output in a new Bitcoin block or a claim the node takes, whose
fee it pays once the claim is mined. Measured on regtest against 750 to 40,000 such jobs, each on its own
receiving script with claims under the floor, the buyer's claim was pooled within
2 seconds of its anchoring block and its cancel sent within a second of `D - 2`.
Memory follows the jobs by a bound per job, not by what a payment weighs: each
signed payment is held once however many jobs it vouches for, and once vouched
for, once per transaction id; its coins are held once with it, and a job's record
names them only by a digest while the payment's own file holds the transaction.

A post refused for a limit is answered `429`. **The wallet posts again**, at
the latest once its payment's parent is broadcast: the payment and its cancels
are then checked, and taken whatever else the job holds.

The buyer's wallet does the same while it is open. Every node that watches
Bitcoin does the first part as policy (section 6.3). Every tier pays its fee in
an accepted asset (section 8.1); a wallet holding two accepted assets signs the
tiers in both, so a fee asset dropped from the producers' lists before the claim
is mined leaves a tier that still is.

**The top tier's rule.** A seller who wants the refund can try to keep the claim
out by filling every block the claim could be mined in with transactions paying
a higher fee rate. It must outbid the claim on every block's whole weight, the
buyer on one claim. So the top tier's fee is the value of the asset locked, times
the claim's virtual size, divided by the virtual size of all those blocks:

    top fee = V × v_claim / (B × N)

with `V` the asset amount locked, `v_claim` the claim's virtual size with the
heaviest proof the swap's wallets allow (section 5), `B` a block's virtual-size
limit and `N` the Sequentia blocks the claim can be mined in
at the top tier before the refund is valid. Section 4.4 gives 59 blocks a
mempool can feed whatever the anchor does: the 59 after the first block anchored
at or above the payment (that block itself takes the claim only from the early
set, section 6.4, which the rule does not count on). The claim enters them at
the going rate and moves to the top tier
once it misses the first, so `N = 58`. With the chain's limit of 89,999 virtual
bytes and a claim of 300 virtual bytes, the top tier costs the buyer V / 17,400
(0.0057 % of the value),
paid in the claim's fee asset, and a seller who outbids it on every block pays
more than V. The rule is in the fee asset's own units, so it holds whatever that
asset is worth. A stall stops the count of blocks rather than shortening it.

Two routes make outbidding cheaper for the seller (proof review PV13, case E15),
and the rule takes both:

- **A seller that produces blocks** fills its own blocks for nothing. If it
  produces a share `s` of them, outbidding costs it `1 - s` of the sum above. A
  staker with half the blocks or more controls the chain outright, so the rule
  takes `s < 1/2`.
- **Fillers paid in a fee asset whose published rate is above what the seller
  pays for it**, for example a stale or illiquid one: producers value the
  fillers at the published rate, the seller pays the market price, and its cost
  falls by the ratio `m` of the two.

And one route lowers the claim's own rate: **a padded proof.** A pooled variant
up to a third heavier than the claim's lightest proof stays pooled (section
6.2), so a seller who sends one first makes the claim weigh up to 4/3 of
`v_claim`. The fee is fixed by the transaction id, so its rate falls by up to a
quarter, and the tier pays 4/3 of the rate it needs.

So the top tier is

    top fee = V × v_claim × m × 4 / (B × N × (1 - s) × 3)

With `s = 1/2` and `m = 2` it is V / 3,262 (0.031 % of the value) for the figures
above. `m` has no bound the chain enforces: it is bounded by how closely the
producers' rates follow the market, and a wallet sets it from the age and
liquidity of the rates it reads.

### 8.6 One payment, one lock

A single bitcoin output paying a script at least an amount opens every lock that
names that script, an amount no larger, a floor below its height and a deadline
at or after it. Only the side that wrote those locks is hurt: two locks naming one
receiving address are two sales paid once. That is always the seller's own
address, so the seller's wallet prevents it by deriving a fresh key for every
lock and never reusing one. The chain keeps no list of spent payments. A rule
refusing two proofs of one output in one transaction was rejected: two
transactions would do the same.

The floor covers the rest: a payment mined before the lock's anchor block
never opens it, and a covenant using the relative floor cannot be filled twice by
one payment. Since the floor is one below that block, it does not cover an
address reused within it: the wallet's fresh key for every lock, kept across a
restore and a rebuilt lock, is what does.

## 9. What each side can lose, and to whom

**The one risk this design has that a hash-locked swap does not:** a bitcoin
payment that confirms after the deadline belongs to the seller, because an
ordinary payment has no refund path of its own, and only the buyer's own fee
bumps and cancel, made in time, keep that from happening. **The one it removes:**
the asset can never go to someone whose payment is not in Bitcoin's chain,
whatever Bitcoin reorganizes, with nobody watching.

The chain guarantees one thing: a claim is valid exactly when a payment meeting
its leaf, of a size a proof can carry (section 3), is in the Bitcoin history that
the claim's block is anchored to. Everything below follows from it, and the risk
is not zero.

**A payment of a size no proof can carry** (exactly 64 bytes without its
witness, or more than 100,000) pays the seller on Bitcoin and cannot open the
lock: the seller refunds and holds both. A wallet that builds the payment MUST
refuse to build either size. A payer using a wallet that does not can lose the
bitcoin, and only the seller's goodwill returns it.

**What the check from the chain alone costs.** A proof links its block to an
anchor the chain has already recorded (section 4.3), so a node never asks Bitcoin
anything to judge it and honest nodes cannot disagree. The one cost: the mempool
takes a claim only once a block has anchored at or above its payment. The
early set (section 6.4) gives the claim to the first block that does, when the
claim reached its producer in time; otherwise the next block mines it.

**9.1 The payment confirms after `D`.** The buyer has paid and cannot claim; the
seller refunds and holds both. *The buyer's wallet and its service* pay at
a next-block fee, bump by replacement if the payment is unconfirmed after two
blocks, and broadcast the cancel two blocks before `D`. Any version that confirms
by `D` still opens the lock, since every version pays the same output. *What
remains:* neither the payment nor the cancel confirms by `D`, and the payment
confirms later. Then only the seller's goodwill returns it.

**9.2 The buyer never pays.** The asset is parked until the refund is valid,
60 blocks after the first block anchored at `D`: about 13 Bitcoin blocks after
the lock (6 to `D`, then 60 Sequentia blocks). Then it goes home.

**9.3 A reorganization with the payment double-spent.** The payment's block leaves
Bitcoin's best chain. Every Sequentia block anchored at or above it leaves too,
with any mined claim, and the claim cannot re-enter the mempool or any block, now
or later. The buyer keeps its bitcoin; the seller refunds. Nobody loses.

**9.4 A reorganization with the payment mined again.** The claim's transaction id
is unchanged; a node or the service attaches the new block's proof, and the claim
is mined again, if the payment's new height is above `F` and at most `D`. The
floor is absolute, so a reorganization that also reaches the lock's block changes
nothing once the lock is mined again: the coin anchor changes, the node fills it
in, and the swap completes at any depth. What can still cost the buyer its payment:

- the payment is mined again above `D` (as in 9.1);
- the payment is mined again at or below `F`. Its `nLockTime` at least `F`
  (8.2, step 5) rules this out at any depth. Without it, it needs a Bitcoin
  reorganization that replaces block `F` itself: two blocks when Bitcoin has not
  moved since the lock was built (blocks `A - 1` and `A`), more for each block
  Bitcoin mined before the payment was first mined;
- a dishonest seller **respends the lock's inputs** after a Bitcoin
  reorganization reaching the lock's anchor block. The lock does not signal
  replacement, so honest mempools refuse the respend, but a producer chooses what
  its block carries: a seller who leads a height of the chain that replaces it
  can mine the respend, and nothing brings the lock back first. A lock with `d`
  Bitcoin blocks on top of `L` when the buyer pays is out of reach of a
  reorganization of `d` blocks or fewer.

So the buyer's risk after paying is a Bitcoin reorganization that mines the
payment again outside the lock's heights (above `D`, which the deadline and the
cancel of 9.1 bound, or at or below `F`, which a payment's `nLockTime` rules out
and which otherwise needs a reorganization replacing block `F`), or one that
reaches the lock's anchor block while the seller leads a height of the chain
that replaces it. A
reorganization that leaves the lock's anchor block in place and mines the payment
again above `F` and at most `D` costs the buyer nothing, once the lock's block
has a certified child on the buyer's best chain (section 8.2, step 3).

**9.5 A seller who fills the blocks.** The seller pays higher fees than the
claim's on every block from the payment's first anchor until the refund is valid,
so that the refund becomes valid with the claim still unmined. The completion service raises the
claim to its top tier (section 8.5), which the seller can outbid only by paying
more than the asset is worth. What remains: a seller willing to lose more than
the swap's value to deny it, and a fee asset whose accepted rate collapses at
the producers before the top tier is mined; the buyer then needs a tier in
another accepted asset, which a claim with a second input can pay.

**9.6 The seller.** Once the lock is mined the seller cannot cancel, and needs
nothing but the refund. A claim cannot be mined without a payment in the
anchor chain, so the seller loses the asset only against bitcoin in the chain its
own validating node follows. A producer, or a whole committee, that includes a
claim with a forged or orphaned proof makes a block every validating node that
watches Bitcoin refuses. A node that does not watch Bitcoin takes anchors on
trust (section 4.3) and can be shown a fabricated one; a producer's own template
can also build, for up to one watcher interval, on a parent whose anchor its
Bitcoin node already shows replaced, a block the network then disconnects. Both
are why a wallet counts a swap as done only once its block is final.

**9.7 Once the refund is valid, both leaves are.** Honest mempools prefer the
claim: a refund never replaces a pending claim, whatever it pays, and a claim
replaces a refund pooled before it (`btcpay-floor-replaces-proof`, section 6.2),
whatever the refund's owner has pooled on it: that weight is bounded when it
joins the pool, and the claim is never charged for it.
Until the refund is valid the mempool refuses it outright
(`anchorlock-not-reached`, judged for the next block by the anchor of the block
60 below it, never by Bitcoin's tip). Completion by anyone puts the claim in
mempools from the payment's first anchor on, so it is mined long before the
refund is valid, and the claim has at least 60 blocks to itself whatever the
anchor does (section 4.4): a jump straight past `D` after a contested Bitcoin
fork leaves it the jump block and the 59 after it, and a stall stops the count,
as long as some block records an anchor within 2,016 Bitcoin blocks above the
payment. Blocks that all repeat an anchor below the payment do not, so the limit
is about two weeks with no newly recorded Bitcoin anchor, whether or not
Sequentia goes on producing blocks (section 4.4).
A seller that produces blocks can still include its refund in place of a claim
pending when the refund becomes valid, which consensus allows; to get there
without the claim being mined it must produce every one of the 59 blocks after
the first block anchored at or above the payment, and the next, or outbid the
claim's top tier in all of them (9.5). With a share `s` of the blocks the first
happens with a chance of about `s^60`.

**9.8 A reorganization at each step.** Before the lock is mined, nothing is at
stake. Between the lock and the payment, the buyer has not paid; if the lock's
block leaves the chain, the buyer waits for it to be mined again and checks it
again (section 8.2, step 3) before it pays. With the payment unconfirmed, nothing on either chain refers to it. After
the payment, as in 9.3 and 9.4. After the refund, a reorganization that
disconnects it lets it in again only 60 blocks after the new branch's first block
anchored at `R`, and a claim on a valid payment gets those blocks first. A node
that held the claim brings it back itself: a claim the block mining the refund
displaced from its mempool waits for re-attachment while that block stands, and
is re-attached once the block is disconnected (section 6.3), replacing the refund
that the disconnect returned to the mempool. While it waits it holds the
displaced rank, below every claim that can be tried, and it keeps that rank until
a try puts it back in the mempool. So a displaced claim that cannot be mined never
outranks it, whatever spent that claim's coins. That holds while
its waiting set has room for it: a set full of claims that can be tried, or of
claims displaced after it, leaves none. It is held because that block spends its
lock coin; a claim a block displaced by spending only another coin it spends
(its fee input) is not held, as it cannot be mined while that block stands. The
node holds it in memory only, so a restart forgets it. The completion service
resubmits it in every case.

## 10. The collision class

One output satisfying two covenants has been found five times in this project,
so this section lists what can share a transaction with a claim or a refund.

| Shares the transaction | Can one proof or one output serve both? |
|---|---|
| a second claim of a lock naming the same address | yes, and it is the seller's own error (section 8.6) |
| a refund or a claim of another lock | no: each leaf reads only its own input's records, and each is authorized by a signature over the whole transaction |
| a covenant that checks "some output pays X" (resting orders, guarded orders, landings, enclaves, escrows, fee pots) | not through the claim or refund: neither leaf counts Sequentia outputs, so neither can mistake another covenant's output for its own |
| a Simplicity program on another input | it cannot read this input's slot, and the node checks every record anyway |

The two-party form leaves nothing to collide because both leaves are signature
paths over the whole transaction. A keyless form (an open offer, a resting order
filled by a payment) must check its own payment and outputs by the pattern that
leaves no output to share: the order is input 0 and pays output 0, alone, or an
equivalent one-to-one pairing. A keyless path whose coin can be a reissuance
token also requires that its input carries no issuance (section 8.4).

## 11. What a user sees

In a wallet's default mode, buying an asset with bitcoin is a payment, and
selling one is choosing an amount. No protocol, rail, lock or proof is named,
and nothing is offered as a choice.

- **Buying.** "Buy 100 XYZ for 0.0123 BTC." One button. The wallet pays as soon
  as the seller's lock passes its checks, with no step of its own on the page
  (section 8.2): "Paying 0.0123 BTC. Your XYZ arrives a minute or two after Bitcoin
  confirms the payment, usually within 20 minutes." Then "Bitcoin confirmed your
  payment. Receiving 100 XYZ", and the purchase shows as done, with the balance,
  only once the claim's block is final.
- **Paying from another wallet:** an address, an amount and a time: "Send exactly
  0.0123 BTC to this address within the next hour."
- **Selling.** "Sell 100 XYZ." The wallet shows the price and "Waiting for the
  buyer's bitcoin. This usually takes about 20 minutes." Then the bitcoin balance.
  A refund shows as done only once its block is final.
- **A payment that did not confirm in time, cancelled:** "The payment did not
  confirm in time, so your wallet cancelled it. Nothing was spent."
- **A late payment, bought from the portal's own seller:** "Your payment confirmed
  after the deadline, so this purchase did not go through. We return late
  payments; your bitcoin will be back within an hour." This is the operator's own
  promise and the operator keeps it.
- **A late payment, bought from anyone else:** "Your payment confirmed after the
  deadline, so this purchase did not go through. The bitcoin reached the seller,
  and only the seller can send it back."
- **The buyer did not pay:** "The buyer did not pay in time. Your 100 XYZ are
  back."

Developer mode shows the lock, the deadlines in Bitcoin heights, the proof and its
block.

## 12. What it replaces and what else it serves

It replaces the hash-locked swap against on-chain bitcoin wherever one is built:

- seqdex's on-chain cross-chain swap (maker and taker, both directions);
- the node wallet's convert (`src/wallet/xchainconvert.cpp`);
- the Sequentia Wallet Kit and the wallets built on it (the web wallet, Ambra
  browser, Ambra mobile);
- the restricted-asset swap against bitcoin, whose claim leaf keeps the asset's
  policy-key co-signature beside the buyer's.

Hash-locked swaps over Lightning are unaffected: they settle without waiting for a
Bitcoin confirmation.

Further uses, not built, none needing a further rule:

- **resting sell orders filled by a payment:** a covenant that releases asset in
  proportion to the bitcoin proven paid (`OP_INSPECTBTCTX` and 64-bit
  arithmetic) and re-creates the rest under the relative floor, with the open
  form's binding (section 8.4) so that a stranger cannot take a fill;
- **sales for bitcoin:** a token sale that releases on payment;
- **repayment in bitcoin:** a loan whose collateral is released on a proof that
  the repayment was paid.
