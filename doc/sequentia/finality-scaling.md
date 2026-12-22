# Finality lookup scaling and historical proof retention

The finality driver checks only the unfinalized escape suffix on each wait tick
and stops at the first final ancestor. An ordinary unfinalized ancestor still
fails the wait. This relies on the ancestor-closed predicate supplied by `PosForkView::Finality`.

A fork evaluation builds a height-indexed suffix maximum of standing proofs
on the active chain. The comparison preserves anchor depth, lowest proof
height, and inclusion of disqualified standing proofs. At a given active-chain
height there is only one block, so no hash tie-break is needed. Repeated
finality queries do not traverse the standing proofs. The index starts at the
activation height; blocks below it are never final by proof. It also records
the highest standing proof on the active chain, which pruning, escape timing and
RPC reporting read directly. A changed active tip updates the index, including
for callers that evaluate without an active chain.

The proof store caches the block hash, height and epoch of each row, the only
fields fork choice reads. Signatures and member bits stay on disk, where `Get`
reads the complete row. The cache is loaded once per store and updated after
successful writes and prunes. Failed loading does not publish a partial cache.
Block-index unload clears the cache; store destruction also discards it. Cached
fork ticks track unknown paths as they are inserted.

## Extending an evaluation

`PosForkView::Extend` updates the previous evaluation in place when the active
chain gained blocks and at most one proof was written since. Anchor paths are
kept, the proof is appended to the standing proofs, and only index entries above
the previous highest proof are filled. A descendant's path is never deeper than
its ancestor's and ties select the lowest proof, so lower entries cannot change.
Rewriting a proof that already stands leaves the evaluation unchanged.

Extension requires that every stored proof is eligible, stands, and lies on the
active chain. A full evaluation runs whenever any of these conditions fails:

* The previously evaluated tip is still on the active chain.
* The previous and current tips are in the same epoch, and so are the previous
  highest proof and the new one.
* The new proof is above the highest proof and its anchors stand.
* No evaluated path has an undecided anchor.
* The Bitcoin tip, checkpoints, acknowledgements and activation height are
  unchanged, and no proof was pruned.

Receiving or connecting a block that has no stored proof leaves the previous
evaluation usable, because its validity and archive metadata cannot affect any
evaluated proof. A change to a block that has one requires a full evaluation.

## Why automatic historical proof deletion is not enabled

A retention watermark based on the current highest final proof and current
rivals does not preserve all existing semantics:

* Historical RPC reporting selects the deepest-anchor proof and then the
  lowest proof height. Removing that proof changes `proofheight` and may also
  change `anchordepth`, even when finality remains true.
* A deep proof in epoch zero can disqualify a newly arriving epoch-one rival.
  A later epoch-one proof on the original chain cannot replace that witness:
  disqualification requires a strictly earlier epoch. The absence of a rival
  today does not establish that the witness can never be needed.
* `Deep()` is a rule for comparing proofs, not a rule rejecting old incoming
  proofs or limiting Bitcoin reorganizations. Its thresholds do not by
  themselves establish permission to erase historical evidence.

`historical_proofs_are_not_redundant_across_epochs` records the first two
counterexamples. The existing caller-selected `Prune` API remains available,
with cache synchronization and no revision change for an empty prune, but no
production caller is added. A complete storage fix needs a separately specified
historical representation that preserves these witnesses, reporting, proof
retrieval, and restart behavior. Simply moving payloads to another database
prefix would not bound disk growth.

## Remaining complexity and validation

Full evaluation takes O(N+H) for N supplied proofs and H blocks since
activation, plus the rival comparisons between branches. Extension takes time
proportional to the new blocks and the heights the new proof covers, so
connecting H finalized blocks in order is linear in H while the conditions above
hold. Each new Bitcoin tip causes one full evaluation. A stored proof off the
active chain keeps every update on the full path. Historical disk use and the
compact cache both grow with the number of proofs. Wait processing is
O(unfinalized escape suffix length), ordinarily constant with a finalized parent.

The unit tests include 10,000 proofs, 10,000 finality queries, 10,000 wait ticks,
and 10,000 cached `PosCurrentFork` calls. They assert operation counts rather
than machine-dependent timing thresholds and report elapsed milliseconds.
Additional cases compare results to a full scan of the standing proofs across
branch switches, anchor states, equal depths, checkpoints, escape gaps, and store
prune/reload. Extension is compared with a full evaluation after ordinary
growth, reorganizations, epoch changes, side proofs, and store changes.
