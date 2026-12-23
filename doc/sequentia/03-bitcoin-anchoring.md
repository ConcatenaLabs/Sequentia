# Bitcoin anchoring & real-time swaps

Every Sequentia block references a Bitcoin block. The referenced Bitcoin height
is monotonically non-decreasing along the Sequentia chain, and the chain
reorganizes *if and only if* Bitcoin reorganizes away a referenced block.
Outside of that one condition, a committee-certified Sequentia block is final.
The one exception is local to a node the committee has left behind: finality
reconciliation ([`04-proof-of-stake.md`](04-proof-of-stake.md) §6) lets such a
node give up its finalized branch for a rival branch it has validated itself,
walking at most one announced tip branch per connected peer per pass.
Binding Sequentia's reorg risk to Bitcoin's in this way is what makes real-time
cross-chain atomic swaps against native BTC possible with no extra
reorg-protection timelock. This chapter specifies the anchor commitment, how
the anchor is chosen, the validation rules and the reorg-following watcher,
what "real-time" precisely means, and the swap mechanism that exploits it.

The anchoring machinery lives in [`src/anchor.h`](../../src/anchor.h) /
[`src/anchor.cpp`](../../src/anchor.cpp). The Bitcoin-RPC transport it builds on
is described in [`01-architecture.md`](01-architecture.md); the consensus that
provides finality is in [`04-proof-of-stake.md`](04-proof-of-stake.md).

## 1. The anchor commitment

Each Sequentia block header carries two anchor fields:

| Field | Meaning |
|---|---|
| `m_anchor_height` | Height of the referenced Bitcoin block. |
| `m_anchor_hash` | The referenced Bitcoin block's header hash (double-SHA256), on Bitcoin's best chain. |

`m_anchor_hash` is the security-bearing field - heights are not unique across
Bitcoin forks - while `m_anchor_height` is carried for cheap monotonicity checks
and indexing. Validation requires `m_anchor_height` to equal the real height of
`m_anchor_hash` on the connected Bitcoin node.

The fields are part of the header behind the global flag `g_con_bitcoin_anchor`,
serialized inside the hashed (`SER_GETHASH`) region in both the dynafed and
legacy header paths, so the block producer signs over the anchor and light
clients see it without parsing the coinbase. They are not part of
`m_signblock_witness`. The same fields are mirrored on `CBlockIndex`
(`src/chain.h`) and persisted with it, so monotonicity checks and the
reorg-following watcher never need to re-read full blocks.

The referenced height is **monotonically non-decreasing** along any chain: a
block's `m_anchor_height` is at least its parent's. The genesis block defines
the initial anchor in chainparams.

## 2. Choosing the anchor

When a producer builds a block, `GetAnchorForNewBlock` selects the anchor by
asking the connected Bitcoin node for its current block count and anchoring to

```
target = btc_tip_height - (anchorminconf - 1)
```

That is, with `-anchorminconf=1` (the default) it anchors to the Bitcoin tip;
higher values anchor that many blocks back from the tip, requiring each anchored
Bitcoin block to already carry that many confirmations. The selected height is
never allowed below the parent block's anchor, preserving monotonicity. If the
Bitcoin node is unreachable, or temporarily reports a tip below the parent's
anchor (for instance while it is still syncing), the producer falls back to
reusing the parent's anchor, which is monotone by construction and already
validated. Anchoring to the freshest available Bitcoin block is what keeps the
Sequentia tip synchronized with Bitcoin's tip within a ~1-block lag (§4).

**Never on a parent whose anchor was replaced.** Before choosing, the producer
reads the Bitcoin node's block at the parent's anchor height. If another block is
there now, the parent's anchor has left Bitcoin's best chain: the anchor watcher
is about to disconnect the parent, and every node that watches Bitcoin already
refuses it. So the producer builds nothing on it (`CreateNewBlock` fails with
"the parent block's anchor ... is no longer on the parent chain's best chain")
and wakes its anchor watcher at once, which disconnects the parent and lets
production resume on the canonical branch. The check needs an answer it can
trust: an unreachable Bitcoin node, or one behind the parent's anchor height,
gives none, and the producer then proceeds as above. It applies only to a node
that watches Bitcoin (`-validateanchor`), the one whose watcher will act.

**Backing off a contested parent height.** One condition lowers that target.
When Bitcoin has live competing branches at or near its own tip, the tip block
may be the one that loses, and a Sequentia block anchored to it has to be
reorganized out when it does. With `-anchoravoidcontested` (on by default) the
producer therefore asks the Bitcoin node for its chain tips and backs the target
down to the last height every live contender still agrees on: the lowest fork
point (`tip height - branchlen`) among competing branches whose tip is no more
than `-anchorcontestwindow` blocks (default 2) *below* the active tip. The test
is one-sided: a branch standing at or above the active tip always counts,
however far ahead it runs, and only a branch that has fallen further than the
window behind is treated as losing the race and ignored. So an old resolved fork
never drags the anchor down, and with no live fork the uncontested height *is*
the tip and the target is unchanged. The back-off only ever lowers the target,
and never below the parent block's anchor: if the uncontested height falls below
it, the producer reuses the parent's anchor instead, so monotonicity is never at
risk. The selection arithmetic is the pure function `AnchorUncontestedHeight`,
unit-tested without a Bitcoin daemon. This is block-producer policy and not a
consensus rule; §5 covers what it costs and why it is worth paying.

**One case skips the back-off, and `-anchorminconf`, and anchors at Bitcoin's
best tip:** a leader that signed, or holds a certificate for, a block at this
height whose anchor Bitcoin replaced. The fork block is exactly the anchor its
signers must refuse, because a block there and the replaced block could both
stand if Bitcoin returned.

**Whether the anchor keeps moving during a contest depends on the rivals**, and
both regimes occur. `AnchorUncontestedHeight` takes the lowest fork point among
the rival branches currently inside the window, and a branch's fork point is
where it diverged from the active chain: extending that branch raises its tip
height and its `branchlen` together, so the fork point it pins does not move. A
single rival that persists inside the window therefore holds the target at one
fixed height, and the anchor sits there while Bitcoin's tip advances past it,
the trail growing by one for every parent block. The window is what ends that: a
rival stops counting once the active tip runs more than `-anchorcontestwindow`
blocks beyond the rival's own tip, after which the uncontested height is set by
whichever rivals remain, or is the tip itself when none do, and the anchor steps
forward. In the ordinary case rivals appear near the tip and expire behind it,
so the anchor advances in steps rather than block for block, and once no rival
is live it is back at the tip.

**Once committed to a branch, the producer follows it.** When Bitcoin has rival
branches, Sequentia anchors to the latest uncontested Bitcoin block (the last
block those branches share) only if the latest Sequentia block is itself
anchored to an uncontested Bitcoin block. If it is already anchored to one of
the Bitcoin branches, Sequentia keeps following that branch for as long as it
remains Bitcoin's best chain. The reason is that holding back only helps while
the chain is still on shared ground. Once the parent block's anchor sits above a
rival's fork point, the chain is committed against that rival: if the rival
wins, the parent block is unwound whatever the new block anchors to. Backing
off would protect nothing, and since the target would fall below the parent's
anchor it would freeze the anchor for as long as the rival kept pace, and with
it the escaping-stall relaxation (§5). In code, `AnchorUncontestedHeight` skips
every rival whose fork point lies below the parent block's anchor, provided the
Bitcoin node still reports that anchor at its height. If it does not, the
parent's anchor has been reorganized away, every rival counts again, and the
reorg-following watcher of §3 takes over. Rivals that fork at or above the
parent's anchor are still backed off from as before.

Anchoring is governed by these settings:

```ini
con_bitcoin_anchor=1     # enable anchoring (a chain-parameter property)
validateanchor=1         # validate each anchor against the Bitcoin daemon
anchorminconf=1          # confirmations required of the anchored Bitcoin block
anchorpollinterval=5     # seconds between Bitcoin tip/reorg polls
anchoravoidcontested=1   # hold the anchor off a contested parent-chain height
anchorcontestwindow=2    # a rival stops counting once the active tip runs
                         # more than N blocks beyond it
```

The Bitcoin connection becomes mandatory when `con_bitcoin_anchor` is set,
reusing the `-mainchainrpc*` transport. A startup probe analogous to
`MainchainRPCCheck()` refuses to produce blocks if anchoring is required but the
Bitcoin daemon is unreachable. Operational detail and tuning are in
[`05-operating-sequentia.md`](05-operating-sequentia.md).

## 3. Validation rules and the reorg-following watcher

### Validation in `ContextualCheckBlockHeader`

A block's anchor is checked against its parent and against the Bitcoin daemon:

- **Well-formedness (R1).** The fields are present exactly when
  `g_con_bitcoin_anchor` is set; `m_anchor_hash` is non-null on anchored blocks.
- **Monotonicity (R2).** `m_anchor_height` is not less than the parent's. If the
  height is unchanged from the parent, the hash must be unchanged too - a
  producer cannot silently swap which Bitcoin block a height refers to.
- **Bitcoin existence and best-chain membership (R3).** When `g_validate_anchor`
  is set and the anchor differs from the parent's, the node calls
  `CheckMainchainAnchor`, which queries the connected Bitcoin daemon: the header
  must exist, its height must equal `m_anchor_height`, and it must be on the
  daemon's active chain. The check distinguishes `OK`, `NOT_FOUND`, `STALE`
  (the hash is known but no longer on the best chain), `HEIGHT_MISMATCH`, and
  `NO_CONNECTION`. The height is compared first, whatever the block's standing:
  a header that names a known Bitcoin block at a height it does not have is
  `HEIGHT_MISMATCH`, on the daemon's active chain or off it.

  A daemon whose headers run ahead of its blocks (its initial block download,
  `-reindex-chainstate`, a block it has the header of and is still fetching)
  reports every block above its active tip as off its active chain
  (`confirmations: -1`). That alone is not `STALE`. The block is `STALE` when
  the daemon shows it off the best chain: its active chain reaches the block's
  height, the block has no more work than the active tip, or the block's
  ancestor at the active tip's height is another block (a branch the active
  chain left, found by walking down from the block, at most 144 blocks). A
  block above the tip on the tip's own branch, or one too far above it to walk
  to, is `NO_CONNECTION`: no verdict, never cached as one, and the node does
  not invalidate its own chain on it (`ClassifyOffActiveAnchor` in
  `anchor.cpp`). Where the daemon stands is read before the header it judges
  (asked again when the first answer was off the active chain), so a block the
  daemon connects between the two answers is never judged against an active
  chain that has already passed it.

  From the finality height a header's PoS certificate is checked before this
  rule asks the daemon, so a header no committee certified never costs this
  node a round trip to its Bitcoin daemon. The verdicts the daemon gives that
  an anchor is off its best chain are cached, and the cache holds at most
  4,096 of them, the oldest dropped first: peers choose the anchors a node
  asks about. Height mismatches are cached apart, under the same bound, so a
  later header naming the same anchor at the same false height is refused as
  permanently as the first.

Only `HEIGHT_MISMATCH` is permanent: a Bitcoin block's height never changes.
The other refusals depend on this node's own Bitcoin daemon, which may be behind
the network, still in its initial block download, unreachable, or in the middle
of a reorganization, so they are rejected as `BLOCK_RECENT_CONSENSUS_CHANGE`
(`anchor-unknown`, `anchor-stale`, `anchor-unverifiable`): nothing is marked
invalid and the peer is not penalized. The log says which state the daemon is
in: for `anchor-unverifiable`, whether it is behind (with its height and the
anchor's), still syncing, or unreachable. Such a block is not remembered, so the
node asks for it again: when the watcher sees the daemon's tip move, or the
daemon answer again after failing to, and the daemon has reached the lowest
anchor left aside, it sends every peer a `getheaders`. The block is then taken
within about one `anchorpollinterval` of the daemon catching up, rather than at
the next block's announcement. One whose anchor is still not verifiable (the
daemon reached the height on another branch, or has not reached a higher anchor
yet) is left aside again until the next move. The lowest, because a header names
any anchor height it likes: a height no daemon will reach must not hold back
every other block left aside.

A proposal in the gossip committee whose anchor is not verifiable is left aside
in the same way: no member signs it until this node's view of Bitcoin moves.
Leaving a proposal aside decides only what a member signs, never when its
rounds run: the collection stays timed from round 0's stamp, counting the
proposals left aside (see "Rounds and collections" in
[`04-proof-of-stake.md`](04-proof-of-stake.md)). So members whose views of
Bitcoin differ for a while keep one schedule, and when no proposal at a height
can be backed, as after a Bitcoin reorganization that replaced the anchor of
every proposal there, the collection still runs out on time and restarts. The
members then propose again on Bitcoin's new branch, once the collection has run
out. A collection lasts one round per seat of the committee cap, so on the
testnet, with its cap of 250 seats and 9.45 s rounds, that is about 39.5
minutes after the collection began, whatever the number of members. The run-out,
not Bitcoin's next block, ends the silence; making the run-out short is
tracked in #418. One case does not wait for the run-out: once the round in which a member signed
a block has ended without a quorum and a full round has passed since its own
signature, the member tries to assemble below quorum; if that block is refused
because Bitcoin replaced its anchor meanwhile, the member starts the height
again without waiting for the collection to run out and proposes on Bitcoin's
active branch, and peers still holding the stale proposal join the fresh
collection once they confirm its anchor left Bitcoin's best chain.

### The reorg-following watcher

A background watcher polls the Bitcoin daemon every `anchorpollinterval` seconds
for new tips and reorgs, tracking the last seen Bitcoin tip height. When Bitcoin
reorganizes, any Sequentia block whose `m_anchor_hash` is no longer on Bitcoin's
active chain has become invalid. The watcher re-checks anchored blocks (querying
bitcoind outside `cs_main`, with the anchor data captured under the lock first)
and invalidates the lowest-height block whose anchor went stale via the existing
`InvalidateBlock` path; `ActivateBestChain` then disconnects it and all its
descendants. Block production resumes from the last still-valid Sequentia block,
whose anchor is still canonical on Bitcoin, and disconnected transactions return
to the mempool. Rebuilt blocks anchor to Bitcoin's new best chain.

A drop re-orders transactions; it never drops them. Pooled transactions that
spend the returning ones can have more unconfirmed ancestors than the mempool's
limits allow (`-limitancestorcount`, 25 by default) until a block mines the
parents again, and so can the top of a chain the drop returns whole. The node
keeps what those limits take out of the mempool, up to `-maxreorgretrytx`
transactions (1,000 by default) and 20 MB of memory, witnesses and proofs
counted, ranked by fee rate as the mempool ranks them for eviction. Whenever
blocks connect, it submits them again through the mempool's ordinary checks,
parents first, and announces to every peer whatever comes back. A transaction
is dropped when the mempool refuses it for any other reason, when a pooled
transaction spends one of its coins (the retry never replaces anything), or
when it still does not fit once 60 blocks have connected since it was kept,
every connected block counted. What spends a dropped transaction is still
tried, so it comes back when a block mined the one dropped. Nothing is kept
across a restart, and no consensus rule is involved.

When Bitcoin returns to a branch it showed before, the blocks the watcher
invalidated for that branch are valid again. The watcher keeps every block it
invalidated in a recovery set (the block index marks them, so a restart keeps
the set) and checks their anchors on every tick. A block whose anchor is
canonical again is reconsidered together with the blocks above it, but only as
far as Bitcoin's anchors allow: before it clears anything, the watcher checks the
anchor of every block the reconsideration would bring back, and in the same step
it keeps invalid each block above whose own anchor is still off Bitcoin's best
chain, with everything above that one. Those blocks wait in the recovery set for
their own anchor. A block whose ancestors off the active chain include one with
an orphaned anchor waits for that ancestor. So no block whose anchor Bitcoin
does not have is ever connected, not even for the moment before the walk would
disconnect it again; and an anchor the Bitcoin daemon cannot judge right now
revives nothing until a later tick can. The `reconsiderblock` RPC follows the
same rule on a node that watches Bitcoin: it clears an operator's
`invalidateblock` as before, but every block it would revive whose anchor is
off Bitcoin's best chain (the block named included) stays invalid, with the
blocks above it, and waits for its anchor in the recovery set. When the Bitcoin
daemon does not answer, a block the watcher itself invalidated stays invalid
until the watcher can judge its anchor, and every other mark is cleared as
usual, so an operator can still undo an `invalidateblock` during an outage.

This is a **consensus** invalidation, not a local policy choice: every node
following the same Bitcoin best chain reaches the same decision, because
Bitcoin's best chain is the shared oracle. The only sanctioned reason to discard
a certified Sequentia block is its anchor being reorged away on Bitcoin. As long
as Bitcoin does not reorganize a referenced block, no Sequentia reorg is
possible: committee certification gives immediate finality (see
[`04-proof-of-stake.md`](04-proof-of-stake.md)). The exception is finality
reconciliation, on a node whose finalized branch the committee has abandoned
(same document, §6).

### What the watcher costs the Bitcoin daemon

The watcher re-examines the **whole** Sequentia chain on every tick, down to
height 1, with no depth floor: a block is valid if and only if its anchor is on
Bitcoin's best chain, at any depth, so there is no height below which checking
can stop. That walk is in memory. What it must not do is turn into traffic.

Two things keep the traffic flat as the chain grows.

**Anchors are shared.** Sequentia produces a block every 60 seconds and Bitcoin
one every ~10 minutes, so about ten consecutive Sequentia blocks carry the
same anchor. The walk collapses each such run and asks about *distinct anchors*,
of which there is roughly one per Bitcoin block the chain spans.

**Verdicts survive what cannot invalidate them.** Each distinct anchor's verdict
— canonical, or definitively off the best chain — is cached, and a cached verdict
is discarded at the first tick after Bitcoin did something that could have
changed it. Extending Bitcoin cannot: appending blocks leaves the best chain
below the old tip untouched, so every verdict already held is still correct. A
reorganization can, but only above its fork point. So on each Bitcoin tip
change the watcher spends one `getblockheader` asking whether its previous
Bitcoin tip is still on the best chain: if it is, the move was an extension and
nothing is re-checked; if it is not, it walks back to the fork point (one call
per block of reorg depth) and drops only the verdicts above it.

**Branches Bitcoin left between two ticks.** Comparing two tips cannot show a
branch the daemon moved onto and back from between them: a tip that was
replaced and then restored reads as an extension. A verdict taken during the
replacement describes the replacing branch, and would otherwise outlive it: the
node would refuse every block anchored on the restored Bitcoin block, or keep a
block anchored on the branch Bitcoin left. So on each tick where the tip moved,
the watcher also reads the daemon's `getchaintips` and compares it with the
list it read last. Under the consensus rules a return from
a branch moves the tip: leaving the old tip took a branch with more work, and
leaving that branch takes more again.

A branch the daemon stood on in between shows in the list in one of three
ways. The status `getchaintips` gives describes only a branch's last block, so
it decides which:

- its last block was connected: its tip is new, or its status changed, and the
  status says so (`valid-fork`);
- the branch then failed: its tip is new or changed, `invalid`, and has more
  chainwork than the old tip. The daemon switches only to more work, and a
  block with valid proof of work and a bad body is marked failed when it
  arrives, without ever being connected, so an invalid tip with no more work
  than the old tip proves nothing;
- its last block never was, because the daemon holds it only as a header
  (`headers-only`) or holds its data without having connected it
  (`valid-headers`): the part that was active had to outwork the old tip, so
  the tip has more chainwork than the old tip. This holds whether the tip is
  new or not. A branch whose last block was known as a header before the
  daemon stood on it leaves the list exactly as it was.

In the last two cases the branch has a block above its fork point besides the
tip (`branchlen` of at least 2). A failed or unconnected tip alone above the
fork leaves nothing of its branch that was ever connected, so it proves nothing
whatever its work.

In each case the verdicts above the branch's fork point (`height - branchlen`)
are dropped, and the signing record is told that Bitcoin moved off something
(see "The signing record" in [`04-proof-of-stake.md`](04-proof-of-stake.md)).
Any other new tip, such as a header-only fork with less work than the old tip,
is a branch nobody's best chain was on. It only has the verdicts above its fork
point asked again, and it voids no escape.

A proxy that caches the daemon's replies, as the testnet's shared endpoint does
for 10 seconds, can answer a move's reading with a list from before a branch it
hides. So each move is compared once more, exactly as it was (the same list
before it and the same old tip), for whatever its own reading did not show,
against a reading that begins more than
`-anchortipssettle` seconds (12 by default) after the move's reading ended, on
a clock that only runs forward. That setting must be longer than any caching
proxy between the node and its daemon keeps a reply; the reply is then newer
than the move. A move that follows before the first one's time adds its own
comparison and takes nothing from the first.

What that costs:

- one `getchaintips` per tick where the tip moved, and one more for that move
  at the first tick past its settle time (one reading can serve several
  moves);
- one header read for the chainwork of each tip that was never connected, and
  of each new invalid tip, kept for as long as the tip is listed;
- for each new tip, one re-check of the anchors above its fork point, once.
  Several new tips in one tick cost what the lowest of them costs.

Bitcoin Core stores a header fork only if its chain carries nearly as much work
as the tip (within 144 blocks of it: `GetAntiDoSWorkThreshold` in its
`net_processing.cpp`). So on Bitcoin a new tip costs whoever announces it a
valid header at about the tip's difficulty, and its fork is at most about 144
blocks down. On testnet4, minimum-difficulty blocks make a new tip nearly free.
Tips stay in the daemon's list for good, and each makes every `getchaintips`
reply about 135 bytes longer and about 7 µs slower, at every tick that reads
it; a tick where the tip stands still, other than the one past a move's settle
time, never reads the list.

The watcher reads at most 50,000 tips (`-anchortipsmax`), with the reply bounded
while it is read, at 256 bytes a tip. A daemon listing more is treated as one
that gave no list, below. That bounds what any tick costs this node, at the
price of a lever: whoever fills the daemon's index past the bound makes the
node re-ask every anchor at each Bitcoin block, at the move and again at its
settle reading. The node logs a warning naming the bound the first time.

A Bitcoin endpoint that answers `getbestblockhash` but refuses `getchaintips`
cannot show those branches, so nothing it said can be kept across a tip move:
every such tick re-asks every distinct anchor on the chain, one call each, and
the node logs a warning naming `getchaintips` the first time. On the testnet's
settings that is one call per testnet4 block since the chain's genesis at every
testnet4 block, so such an endpoint is not fit to serve a node. After a reply
that fails, the next list the daemon gives starts afresh, and nothing is kept
across that tick either.

Three limits remain:

- A round trip that leaves the tip where it was is invisible. The daemon's own
  operator can make one, with `invalidateblock` and `reconsiderblock` or with
  `preciousblock`. Under the consensus rules there is one more such path, and
  it cannot be observed: on its way to a branch, the daemon connects a block
  with no more work than the old tip, the next block fails, and it returns to
  the old tip, all within one hold of the lock that every answer it gives also
  takes.
- Between two readings of the list, a verdict taken on a branch the daemon then
  left is used until the next reading: the next tip move, or a move's settle
  reading. For that long a block anchored on the restored block can be
  refused, or one anchored on the branch Bitcoin left can be kept; that
  reading then corrects both.
- A proxy that caches the daemon's replies can hand the node a header verdict
  older than the tick that would have dropped it (#468).

The result, measured on regtest:

- a tick where Bitcoin stood still costs one `getbestblockhash`, and the first
  one past a move's settle time one `getchaintips` more;
- a tick where Bitcoin produced a block adds two `getblockheader` (the extension
  check, and the checkpoint scan's read of the new block), one `getblock` and
  one `getchaintips`;
- a question the cache answers costs nothing.

None of these grows with the number of anchors on the chain. What grows with
the daemon's number of tips is the `getchaintips` reply and the work to compare
it, at the two readings per Bitcoin block, up to the bound above.

This matters more than it looks. Every call opens a **fresh TCP connection**
(`mainchainrpc.cpp` sends `Connection: close`), and on testnet every node that
has not configured `-mainchainrpchost` points at the same shared gateway. A
watcher that discarded its verdicts on every Bitcoin block, extension included,
would re-ask about every distinct anchor on the chain each time: thousands of
calls per Bitcoin block on a chain a few weeks old, growing with every day the
chain lives, from every node.

`getmainchainrpcstats` reports the calls this node has made to the Bitcoin
daemon since startup, in total and per method. Sample it twice around a known
interval to see the standing load; `getbestblockhash` is issued once per watcher
tick and by nothing else, so its count is also the tick count, and what the
anchor walk cost is everything else less one `getchaintips` per tick where the
tip moved and one at the tick past its settle time (a block producer also calls
`getchaintips` when it chooses an anchor).
`feature_anchor_rpc_cost.py` asserts that this cost does not grow with the
number of distinct anchors on the chain, and
`feature_bitcoin_anchoring_unseen_branch.py` that a branch left between two
ticks leaves no verdict behind.

### `validateanchor=0` is a master switch, not a single check

`-validateanchor` reads like one option ("validate anchors") but governs **four**
mechanisms. Setting it to `0` turns off all of them:

| # | Turned off | Where |
|---|---|---|
| 1 | Anchor validation of incoming blocks (rule R3 above) | `ContextualCheckBlockHeader` |
| 2 | **The reorg-following watcher** | `AnchorWatchTask` returns immediately |
| 3 | The escaping-stall parent-chain time gap | `CheckEscapingStallMtpGap` returns `ALLOWED` |
| 4 | The PoS finality reconciliation monitor | requires `-validateanchor` |

Item 2 is the consequential one. The watcher is what tells a node that Bitcoin
orphaned one of its own anchors. Without it a node does not merely stop checking
*other* people's blocks — it can no longer discover that **its own** chain is
built on an orphaned anchor, so it never rolls back, and it keeps announcing that
chain to every peer that syncs from it. The failure is silent and outward-facing:
`getanchorstatus` reports `not_validated`, not a warning, and the node has no way
to notice on its own.

Worked example. Bitcoin is at height 101; a node produces Sequentia blocks 1..6,
all anchored to Bitcoin block 101. Bitcoin then reorganizes: the old 101 is
orphaned (`confirmations: -1`) and the chain continues to 106 on a different
branch, so Sequentia blocks 1..6 are all invalid. With `validateanchor=1` the
watcher notices within `anchorpollinterval` seconds, invalidates them, and the
chain rebuilds on Bitcoin's new best chain. With `validateanchor=0` **nothing
happens**: the node stays at height 6, believing it is healthy, and serves those
six dead blocks to newcomers indefinitely.

Note also that `0` does **not** stop block production. `GetAnchorForNewBlock`
never consults the flag: a producer with a reachable Bitcoin daemon keeps
selecting fresh anchors normally while ignoring every reorg — the worst
combination, since it manufactures new blocks on a branch it cannot detect is
dead.

Legitimate uses are therefore narrow:

- a **follower with no Bitcoin node available** that consciously delegates anchor
  validation to its peers (see [`04-proof-of-stake.md`](04-proof-of-stake.md) §6:
  *finality modulo Bitcoin requires watching Bitcoin*) — such a node must also
  have the finality gate off, or it could never lower its finalized point after a
  Bitcoin reorg and would stall forever;
- **offline validation** of an already-anchored chain.

It is not a supported way to work around a sync failure: it removes the node's
ability to self-correct for as long as it stays set. Never set it on a node that
produces blocks, or that other nodes sync from.

Finally, reaching `0` is now always somebody's decision. When
`con_bitcoin_anchor` is set and the Bitcoin daemon is unreachable at startup the
node **asks**, through `uiInterface.ThreadSafeQuestion`:

- an interactive frontend (`sequentia-qt`) offers two named choices — close and
  start Bitcoin Core first, which is the default and what closing the window
  does, or start without following Bitcoin;
- every non-interactive frontend, `sequentiad` included, answers no, so the node
  refuses to start. That is the right default when there is nobody watching.

A node that took the second option keeps a warning in the status bar for the
whole session, because it otherwise looks perfectly healthy, and the same
warning appears for a deliberately configured `validateanchor=0` node — the
delegation is identical either way.

This replaced an earlier behaviour worth knowing about if you are reading older
logs or an older binary: the node used to decide by itself, and differently
depending on `-server`. Without it (the typical GUI configuration) it started
anyway with `validateanchor` silently forced to `0` for the rest of the session,
even if Bitcoin came up moments later; with it, the node refused to start.
Nobody chose either outcome, and `-server` tracked nothing a user cares about.

### The `getanchorstatus` RPC

`getanchorstatus` (available only when `con_bitcoin_anchor` is enabled) reports
the tip's anchor and the health of the Bitcoin connection:

| Field | Meaning |
|---|---|
| `validateanchor` | Whether anchors are validated against the Bitcoin daemon. |
| `tipheight` | Height of this chain's tip. |
| `anchorheight` | Bitcoin height referenced by the tip. |
| `anchorhash` | Bitcoin block hash referenced by the tip. |
| `anchorstatus` | Result of checking the tip's anchor: `ok`, `not_found`, `stale`, `height_mismatch`, `no_connection`, or `not_validated`. |

`not_validated` is reported when `validateanchor` is off or the tip carries no
anchor; the other values mirror `CheckMainchainAnchor`'s result.

Four more fields describe a node that is *not* watching Bitcoin:

| Field | Meaning |
|---|---|
| `unvalidatedbyprompt` | Validation is off because Bitcoin was unreachable at startup and the user chose to continue, not because it was configured off. |
| `parentbackonline` | Bitcoin has become reachable again since; validation resumes only on restart. |
| `unverifiedescapingstalls` | Sub-quorum blocks accepted without checking the Bitcoin evidence behind them. |
| `lastunverifiedescapingstall` | Height of the most recent one (`-1` = none). |

`recoveryset` lists the blocks the anchor watcher invalidated because their
Bitcoin anchor was orphaned and still tracks, so that it can restore them if
Bitcoin reorganizes back. An entry leaves once its branch reconnects to the
active chain. A block restored after the chain has moved on to a branch that
fork choice prefers never reconnects, so it stays listed until the node
restarts; that costs nothing.

### The `getmainchainrpcstats` RPC

`getmainchainrpcstats` (also only when `con_bitcoin_anchor` is enabled) reports
how many RPC calls this node has made to the Bitcoin daemon since startup:

| Field | Meaning |
|---|---|
| `calls` | Total calls, failures included — a failed call still cost a connection attempt. Every call is one fresh TCP connection, so this is also the number of connections opened. |
| `bymethod` | The same total broken down by method name. |

It makes no Bitcoin call of its own, so sampling it does not perturb what it
measures. See *What the watcher costs the Bitcoin daemon* above for how to read
the numbers.

### Starting without a Bitcoin node

If `con_bitcoin_anchor` is set and the Bitcoin daemon cannot be reached at
startup, the node asks — it does not decide. `AppInitMain` puts the question
through `uiInterface.ThreadSafeQuestion`, so:

- **sequentiad** and every other non-interactive frontend answer "no" (there is
  nobody to ask) and the node **does not start**. This is the pre-existing
  behaviour, and it is the right default for a machine nobody is watching. Note
  that the test is now "can this frontend ask a human", not `-server`: a GUI user
  who had enabled the RPC server used to get the daemon's flat refusal, for no
  good reason.
- **sequentia-qt** shows a dialog with two named buttons — *Close and start
  Bitcoin Core first* (the default, and what closing the window does) and *Start
  without following Bitcoin*.

Choosing to continue sets `validateanchor=0` for the session, exactly as before,
but now as a decision rather than a side effect. Two things follow from it.

**The GUI keeps saying so.** A warning icon stays in the status bar for the whole
session, because a node in this state looks perfectly healthy otherwise: it syncs,
it shows balances, and nothing would ever mention Bitcoin again. Clicking it
repeats what is being delegated and how to undo it. The icon appears for *any*
node running with `validateanchor=0` on an anchored chain, including one
configured that way deliberately — the delegation is identical, and only the
wording differs (a configured node is told to remove the setting; a prompted one
is told to restart, and is notified when Bitcoin becomes reachable again).

**The node reports what it actually had to take on trust.** Most of what
`validateanchor=0` gives up is invisible in the moment — a Bitcoin reorg that is
never noticed leaves no trace. One case is not: a *sub-quorum* (escaping-stall)
block is certified by as little as one committee member, and the only evidence
that the committee genuinely was stalled is the parent-chain time gap, which
lives on Bitcoin. `CheckEscapingStallMtpGap` returns `ALLOWED` unconditionally
when validation is off, so such a block is accepted purely on the network's word.
Every time that happens the node counts it, logs it, and surfaces it in
`getanchorstatus` and in the status-bar tooltip. It is not rejected — rejecting it
would strand a follower that has legitimately delegated — but it is never silent.

**Validation is not resumed in place.** A watcher thread polls Bitcoin every 30
seconds and, when it answers again, tells the user that a restart restores the
checks. It does not simply set the flag back: the blocks accepted meanwhile were
never checked against Bitcoin and are not revalidated retroactively, so a node
that flipped it would be claiming a protection it does not have for its own
history, and the anchor watcher would begin following reorgs from a tip it never
verified. A restart does not revalidate that history either — but it does put the
node back under a live Bitcoin view from a point the user knowingly chose, which
is the honest thing to offer.

## 4. Immediate finality and what "real-time" means

"Real-time" here is *not* "instant" or "zero-latency." It has a precise meaning,
rooted in the two kinds of timelock a cross-chain swap carries:

1. **Refund timelocks intrinsic to the HTLC.** Each leg has a CLTV refund path so
   a party can reclaim funds if the counterparty never completes. Nothing removes
   these; they are part of how an HTLC works.
2. **A reorg-protection buffer**, added *because two unsynchronized chains reorg
   independently*. A confirmation on one chain may vanish after you have already
   acted on the other, so a normal cross-chain swap pads its timelocks to wait
   out that independent reorg risk.

Sequentia drops #2 to zero. A Sequentia block committing Bitcoin anchor height
`A` is final **if and only if** Bitcoin block `A` survives - Sequentia carries no
independent reorg risk of its own, because reorg-following ties its only reorg
condition to Bitcoin's. (A node the committee has left behind on another branch
is the exception: finality reconciliation moves it to the committee's branch.) So there is no second chain reorganizing on its own
schedule, and no buffer is needed to absorb it.

**"Real-time" therefore denotes: no extra reorg-protection timelock beyond
Bitcoin's own confirmation wait**, with the two chains kept *synchronized* - the
Sequentia tip references a current Bitcoin block - to within a ~1-block lag,
since each new block anchors to Bitcoin's tip (§2; §5 covers the one exception,
a contested parent tip). That lag is small relative to the Bitcoin-paced swap
clock. A claimant still waits for the leg's anchor to reach their desired
Bitcoin **confirmation depth** - a fresher anchor is a *shallower* one - but
pays no cross-chain buffer on top of that wait.

## 5. Anchor freshness for real-time swaps

Reorg-following gives swaps their *safety*: a Sequentia leg can never outlive the
Bitcoin block it anchors. For swaps to be *prompt* as well, the canonical
Sequentia tip must track Bitcoin's tip with minimal latency, so a swap's
Sequentia leg confirms with an anchor height at or above the Bitcoin leg's height
quickly.

This freshness is delivered by **production**, not by a fork-choice rule.
`GetAnchorForNewBlock` anchors every new block to the freshest Bitcoin block
(tip minus `anchorminconf-1`), so the tip tracks Bitcoin's tip within one
Sequentia block - by *extending* the chain, never by reorganizing it. Among
competing proposals for the same height, the committee backs the freshest-anchored
one (then, among equally-fresh proposals, the lowest exponential-race election
score from `pos_exprace_height` onward, and the lowest raw leader `beta` below
it), so that is the block that gets certified - the paper's Principle 7
freshness preference, implemented in the gossip committee's candidate ordering.
This is a *pre-certification* signing preference, not a fork-choice vote, and
the anchor is deliberately not a key in fork choice: in an immediate-finality
system, keying fork choice on the anchor could let a new Bitcoin block reorder
or overwrite already-certified blocks, which must never happen. The fork-choice
and finality details are in [`04-proof-of-stake.md`](04-proof-of-stake.md).

### The exception: a contested parent chain

Tracking Bitcoin's tip within one Sequentia block is the ideal, and it is what
the chain does whenever its parent chain has a single undisputed tip - the
normal condition on Bitcoin mainnet, which sees far fewer contested blocks than
testnet4. The exception is a **contested parent tip**. While rival branches are
live at or near Bitcoin's tip, the producer holds the anchor at the last
parent-chain height every contender agrees on instead of advancing onto ground
that may be reorganized away, for as long as the chain itself is still anchored
on that shared ground (§2). The trade is deliberate: a Sequentia block
anchored to a losing parent block must be unwound when the parent fork resolves,
and unwinding certified Sequentia history is far more disruptive than carrying a
slightly older anchor for a few blocks. The policy was adopted after the
2026-07-11 testnet4 anchor-split incident, to reduce exactly that unwind; the
related finality work is in
[`incident-2026-07-17-finality-partition.md`](incident-2026-07-17-finality-partition.md).

**The back-off is producer policy, not a consensus rule.** `-anchoravoidcontested`
and `-anchorcontestwindow` (with `-anchorminconf` setting the baseline target)
change only which anchor a node picks for the blocks *it* produces, never which
blocks it accepts, so operators may set them differently without splitting the
network. `-anchorcontestwindow` does have one further node-local effect, and it
is worth knowing before changing it: finality reconciliation reads the same
window. Before releasing its own finalized point for a rival branch, a node
recomputes the uncontested parent height through the same
`GetMainchainUncontestedHeight` and refuses to release while the rival's
certifying block anchors above it (`src/anchor.cpp`), so a release can never
fire into a live parent-chain fork
([`04-proof-of-stake.md`](04-proof-of-stake.md) §6). Widening the window counts
more branches as live contests and so lowers the uncontested height, making the
node both slower to advance its own anchor and slower to release finality;
narrowing it does the reverse, and lets a release fire while the parent chain is
less settled. Either way the node's *validity* rules are untouched: what changes
is what it produces and how fast it converges.

*Anchor* validity is exactly the three rules of §3: the anchor is present (R1);
anchor heights are monotonically non-decreasing along the chain, with an
unchanged height forcing an unchanged hash (R2); and the anchor is on the
Bitcoin best chain at the claimed height (R3). R1 and R2 are settled from the
block and its parent alone; R3 is the one that needs a live Bitcoin daemon, and
it is skipped when the block's anchor is unchanged from its parent's
already-validated one. It is also skipped entirely under `-validateanchor=0`, a
setting that leaves only R1 and R2 enforced and therefore abandons the rule
every other guarantee in this chapter rests on: a node run that way no longer
checks that the Bitcoin block its chain commits to is real and canonical.
Otherwise, anchoring to the naked Bitcoin tip stays fully valid, and repeating
the previous anchor is valid indefinitely. There is no minimum-depth rule and no
maximum-advance rule on the anchor, so nothing in consensus bounds how far an
anchor may trail, and no node rejects a block *on its anchor* for trailing
further back than it would have chosen itself.

**One consensus rule elsewhere does read the anchor height**, and it runs the
other way: the escaping-stall relaxation that lets a block be certified below
the committee quorum. Such a block must additionally anchor at least
`POS_ESCAPING_STALL_ANCHOR_GAP` (3) parent heights past its parent's anchor, and
must show `-posescapestallmtpgap` seconds of parent-chain median-time-past
between the two anchors (default 600, one Bitcoin block interval). The time gap
is there because the height gap alone is not evidence of a stall: a parent-chain
block storm can supply three heights in seconds with the chain fully alive
(`src/pos.h`), and requiring parent-chain time to have passed as well is what
stops that from being enough. A block failing either gap is rejected. Both
bundled Sequentia chains run the BLS committee by default
(`src/chainparams.cpp`), so the code they actually emit for
a sub-quorum block without the height gap is `bad-posbls-agg-quorum`;
`bad-posvrf-agg-quorum` is the same rejection on the legacy MuSig2-aggregate
path. Either way, a block that clears the height gap but not the time gap is
rejected as `bad-pos-escape-stall-too-soon`, which is common to both paths. A
block carrying a full quorum is never subject to either test. The rule is in
[`04-proof-of-stake.md`](04-proof-of-stake.md) §5.

**Only the height half of that rule survives `-validateanchor=0`.** The anchor
heights are read straight from the block and its parent, but the
median-time-past evidence has to come from the parent chain, so
`CheckEscapingStallMtpGap` returns *allowed* outright once anchor validation is
off (`src/anchor.cpp`) - the same reasoning as the R3 skip, since the time
evidence rides on the very daemon such a node has stopped consulting. A node run
that way therefore enforces only the 3-height gap, and is blind to exactly the
case the time gap was added for: a parent-chain block storm supplying three
heights in seconds while the chain is fully alive.

**The practical consequence is a longer wait, never a weaker guarantee.** While
a contest is live, the tip's anchor can trail Bitcoin's tip by more than one
Bitcoin block. An application that needs a Sequentia block anchored at or
above a specific parent height - most concretely a purely on-chain cross-chain
swap, whose Sequentia leg must reference the Bitcoin block its BTC leg confirmed
in - waits for the contest to clear before that anchor appears. Nothing about
the swap becomes unsafe: reorg-following still binds the two legs to a single
fate (§6), and the reorg-protection buffer is still zero. It simply takes longer,
rarely on mainnet, routinely on testnet4.

How much longer is not something this chapter quantifies. The trail is set by
how long rival branches persist near the parent tip (§2), which is a property of
the parent chain on the day and not of any rule here, and no measurement harness
for it is carried in the tree.

The wait has a second, less obvious form. Because the escaping-stall relaxation
is keyed on the anchor advancing 3 parent heights past the parent block's
anchor, holding the anchor at the uncontested height also delays reaching that
gap: a committee that has fallen under quorum takes longer to certify its way
out of a stall precisely while the parent chain is contested. That is the same
direction the 2026-07-17 fix pushed when it added the parent-chain
median-time-past requirement to the same relaxation, and it is the intended
trade in both cases - a sub-quorum block should be hard to mint - but it is a
liveness cost, and it lands exactly when the parent chain is least settled.

The cost is bounded by the rule of §2 that a producer follows the branch it is
already committed to. The back-off can delay an escaping-stall block only while
the parent block's anchor is still on ground the rivals share. As soon as one
block anchors above a rival's fork point, that rival stops holding the anchor
back, and the next escaping-stall block is due as soon as the parent chain
supplies the height and time gaps. Without that rule, a rival that forked just
below the parent's anchor and kept pace with the tip would pin the target under
the parent's anchor, and a committee below quorum could not certify anything
until the rival dropped out of the window.

## 6. Cross-chain atomic swaps

A Sequentia ↔ Bitcoin swap uses a standard hash time-locked contract (HTLC) on
both legs. Each leg locks funds under two conditions:

- a **hashlock** - redeemable by revealing a secret preimage whose hash is
  committed in the script; and
- a **CLTV refund timelock** - reclaimable by the funder after a deadline if the
  swap never completes.

The two legs share the same hash. When the party holding the preimage redeems one
leg, the act of redeeming reveals the secret on-chain, and the counterparty uses
that revealed secret to redeem the other leg. Either both legs are claimed or, on
timeout, both are refunded - the usual atomic-swap guarantee.

The Sequentia value-add is **anchoring consistency**. In a swap against native
BTC, the Sequentia leg lives in a Sequentia block, and that block anchors to a Bitcoin
block. If the BTC leg is reorged away on Bitcoin, the anchor of the Sequentia
block holding the Sequentia leg goes stale, the reorg-following watcher invalidates
that block, and the Sequentia leg reverts with it. Both legs revert together: neither
party is left having paid without being paid. This is exactly the property that
removes the reorg-protection buffer (§4) - there is no independent Sequentia
reorg for the buffer to guard against.

The consistency property is exercised by
[`test/functional/feature_anchor_swap_consistency.py`](../../test/functional/feature_anchor_swap_consistency.py),
which drives a regtest Bitcoin reorg and asserts that the dependent Sequentia
block reverts with it. A self-contained, runnable demonstration of a complete
swap - including the timeout-refund path - is
[`contrib/sequentia/swap-demo.py`](../../contrib/sequentia/swap-demo.py); see
[`05-operating-sequentia.md`](05-operating-sequentia.md) for running it.
