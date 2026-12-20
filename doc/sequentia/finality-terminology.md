# Finality terminology

| Step | Action | Quorum result | Block state | Wire / code mapping (unchanged) |
| --- | --- | --- | --- | --- |
| Proposal | Leader broadcasts the block | — | **proposed** | `posproposal` |
| Vote 1 | **prevote**: “this block is valid” | **endorsement** | **endorsed** (in that round only) | `PREVOTE`, `posprevote`; code `polka` |
| Vote 2 | **certify vote**: “certify / lock on this block” | **certificate** | **certified** | `PRECOMMIT`, `posprecommit` |
| Vote 3 | **final vote**: “no rival for 15 s, make it final” | **finality proof** | **final** | `posfinalsig`, `posfinproof` |

Short form: **vote 1** / **vote 2** / **vote 3**.

Reserve “signature” for non-votes: **leader signature** (closes a
certificate) and **escape signature**. Revotes reuse the names:
**revote prevote** and **revote certify vote** (`posrevprev` and
`posrevprec`). Their endorsement retains the wire command `posrevpolka`.

Avoid “committed” for a block state, because it is ambiguous with Tendermint
finality. Use “endorsement” instead of “polka” in human-facing descriptions.

Wire commands, RPC JSON keys, and BLS domain separation strings are NEVER
renamed: this preserves consensus, wire, and signature compatibility.
Existing code identifiers in the mapping remain unchanged.

The default conflict revote wait is 30 seconds (4Δ + ε), doubling the
propagation margin on the conflict-revote path. It exceeds the unchanged
29,000 ms voter hold; the happy path, round schedule, and escape timers
are unchanged.
