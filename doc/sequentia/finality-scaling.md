# Finality lookup scaling and historical proof retention

The finality driver no longer checks the finalized prefix on each wait tick.
It checks the unfinalized escape suffix and stops at the first final ancestor.
An ordinary unfinalized ancestor still fails the wait. This relies on the
ancestor-closed predicate supplied by `PosForkView::Finality`.

A fork evaluation builds a height-indexed suffix maximum of standing proofs
on the active chain. The comparison preserves anchor depth, lowest proof
height, and inclusion of disqualified standing proofs. At a given active-chain
height there is only one block, so the old hash tie-break cannot distinguish
candidates. Repeated finality queries do not traverse the standing proofs.
Changing the active tip rebuilds the index, including for callers that evaluate
without an active chain. Anchor verdict changes still require reevaluation.

Decoded proof rows are loaded once per store and updated after successful
writes and prunes. Failed loading does not publish a partial cache. Block-index
unload clears the cache; store destruction also discards it. No disk format
changes are introduced. Cached fork ticks track unknown paths as they are
inserted instead of rescanning the entire path map.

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

Full evaluation still takes at least O(N) for N supplied proofs, and existing
rival comparisons are unchanged. Tip/proof changes still enumerate the in-memory
proof cache and reevaluate paths. This change removes repeated disk decoding
and quadratic wait lookups; it does not make those reevaluations incremental or
bound historical disk/memory usage. Wait processing is O(unfinalized escape
suffix length), ordinarily constant with a finalized parent.

The unit tests include 10,000 proofs, 10,000 finality queries, 10,000 wait ticks,
and 10,000 cached `PosCurrentFork` calls. They assert operation counts rather
than machine-dependent timing thresholds and report elapsed milliseconds.
Additional cases compare results to the original scan across branch switches,
anchor states, equal depths, checkpoints, escape gaps, and store prune/reload.

Only source checks are performed locally. Compile and run all
`pos_finality_*_tests` and the finality functional tests on the remote build
server before merging. No runtime timings or passing C++ tests are claimed.
