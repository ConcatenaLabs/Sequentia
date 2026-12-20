# Sequentia Core 25.3.0

25.3.0 is a **mandatory consensus upgrade** for the public testnet, activating at height **265,500** (~72 hours from height 261,176 at 2026-12-20T00:08Z). All testnet nodes, committee producers, wallets, and downstream services must upgrade before height 265,500. Mainnet parameters remain unscheduled.

## Unified public testnet activation at height 265,500

Three height-gated consensus rules activate together on the public testnet at height **265,500**:

1. **Explicit PoS finality (`pos_finality_height = 265500`):**
   - Replaces legacy bitfield block certification with round-bound certificates, explicit finality proofs (`SEQFIN`), objective equivocation evidence (`SEQEV`), conflict proofs (`SEQCP`), and escape-epoch recovery (`SEQESC`).
   - Preserves strict Bitcoin anchoring supremacy: Bitcoin reorganizations override finalized blocks without a depth cap, and total loss of parent Bitcoin RPC contact fails closed (`anchorstatus = "undecided"`, `posfinal = false`, `chain_operational = false`, F3 signing halted).
   - Resolves any pre-activation duplicate BLS registrations deterministically (configured key, then earliest unspent registration height, then smallest staking public key) without halting activation, while keeping pre-activation historical replay unchanged.
   - Adds `posfinal`, `posstatus`, `anchorstatus`, `anchordepth`, `proofheight`, `unresolvedconflict`, and `chain_operational` on `getblockheader`, plus `getposfinality` and `ackfinalityconflict`.
   - Scales cleanly to `K = 250` active seats with `O(K log K)` round tallies, prioritized finality sync queues, exact-duplicate pre-checks, unbounded active-chain anchor retention with a memoized 4,096-entry side-branch cache, and `POS_SYNC_PAGE_TIMEOUT_MS = 15 s`.
2. **Staker-authorized BLS registrations (`pos_stake_auth_height = 265500`):**
   - Requires staking-key authorization and staker-bound BLS proofs of possession for new BLS registrations, delegation records, and payout policies, and enforces cross-staker BLS uniqueness across both mempool admission and block validation.
3. **Bitcoin payment proofs (`btc_payment_height = 265500`):**
   - Activates Bitcoin payment-proof opcodes (`0xe5`–`0xe7`) and non-peg-in witness payment records for trustless on-chain swaps against Bitcoin payments.

## Upgrade notes

- **Operators and stakers:** Upgrade all `sequentiad` nodes (`v25.3.0`) well before height **265,500**. Keep `-validateanchor=1` enabled against a synced Bitcoin testnet4 node.
- **Downstream services and wallets:** Upgrade explorers, wallets, exchanges, bridges, and Lightning/Arca daemons so activated blocks (`posfinal` present) require `posfinal === true && anchorstatus === "standing" && unresolvedconflict === false && chain_operational === true && anchordepth >= 1`.
- **Non-consensus improvements included:** Inbound/outbound rival-verification admission hardening, Qt modal dialog safety, and trimmed-header safety in finality header-equivocation tracking.
