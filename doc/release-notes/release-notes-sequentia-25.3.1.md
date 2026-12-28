# Sequentia Core 25.3.1

25.3.1 is a maintenance and hardening release collecting the changes merged
since 25.3.0.

- **Testnet consensus / activation heights:** None. Existing testnet activation
  heights (`265,500`) are unchanged; 25.3.0 and 25.3.1 nodes agree on every
  testnet block.
- **Mainnet:** Explicit finality (`pos_finality_height`) is set to block 1 from
  genesis for the future mainnet launch (mainnet has a placeholder genesis and
  no blocks yet; no activation height on any running chain).

One change affects when a committee member signs:

## Certificates complete sooner when most of the committee answers

Two waits end early once a block has Q + (K - Q) / 2 seats, rounded up (188 of
250): a member gives its certify vote without waiting for the certify step, and
the leader completes the certificate 2 seconds later instead of waiting up to
15 seconds for the seats still missing. The 15 seconds after the quorum stay the
longest the leader waits, even when the 2 seconds have not passed. Below that
count both waits are unchanged, and so are the collection window, the 15-second
finality wait and the step in which a revote's certify votes are given. Blocks
still come every 60 seconds; a block becomes final sooner. No activation height:
updated and older nodes work together, and the gain grows as signers update.

## Signed blocks no longer pile up in the finality journal

A node that produces blocks stored every proposal and escape it signed whole,
for good. It now keeps only the signed header once the block is more than 16
heights below the final one. The header is what stops the node from signing a
second block with the same parent and Bitcoin anchor, so nothing changes there.
Blocks stored by earlier versions are indexed once, at the first start, and then
reduced a few at a time.

**Do not go back to an earlier version afterwards on a node that produces
blocks.** If a Bitcoin reorganization reopens a slot whose block was reduced, an
earlier version does not know the shorter form: it can crash while sending a
proposal without its transactions, or take a reduced escape for damaged storage
and stop signing. It would still not sign a second block.

## claimpoolrewards pays the claim that closes a round

A claim that closes a split pool's round (in a pool of one bucket, every claim
does) must re-pot only what the division of the shares leaves over: a few
atoms, or none, when every member is paid. `claimpoolrewards` failed on such a
claim whenever that was less than the relay dust threshold:

- with no crumb, "the rounds cannot cover their own claim fee yet; claim again
  later", and claiming later changed nothing;
- with a crumb, "failed to broadcast the claim: dust".

The fee and margin may now take the closing round's pot output whole, and the
output is left out when nothing remains. When the round must keep a crumb, the
pot output keeps the dust threshold and the claimer's margin gives up the
difference. A margin below its own dust threshold stays in the pot, unless the
fee alone would leave the pot output below dust; the whole output then goes,
and the few atoms beyond the fee go to the fee.

A first-generation claim failed the same ways in the same corners
(a pot one atom short of its withhold cap, or a crumb below dust) and is fixed
the same way. `repotted` in the result of a second-generation claim now reports
what the pot outputs hold after the fee and margin, as the first generation's
did. These claims were always valid; the wallet now builds them.

A round that would continue in the claim's fee asset with less than the dust
threshold made the whole claim fail to relay, every other round in it
included. `claimpoolrewards` now prefers a bucket that keeps the round above
dust and otherwise leaves that round out of the claim, so the other rounds are
still paid.

## A busy wallet no longer holds the node back after a Bitcoin reorganization

When Bitcoin replaces a block that Sequentia blocks are anchored to, the node
drops those blocks and connects the best remaining chain. Each block it
connected or disconnected waited, whenever more than ten validation
notifications of any kind were queued, until every subscriber had taken all of
them. A dropped block puts its transactions back in the mempool with one
notification each. A wallet takes each notification under its own lock, which
its RPCs also hold, and one `sendmany` on a wallet with about 100,000 of its
own outputs holds that lock for about 14 seconds. On a node whose wallet made
such payments back to back, a one-block drop took up to 348 seconds to reach
the replacement chain, and the node connected no block meanwhile.

Connecting or disconnecting a block now waits only while more than 32 blocks
are queued for the subscribers. That bound keeps a slow subscriber from filling
memory during a reindex or a deep reorganization; transaction notifications do
not count toward it. A drop also no longer waits once its last block is
disconnected.

## The block-index check no longer aborts while the node follows a Bitcoin reorganization

A node running with `-checkblockindex`, the default on regtest, could abort
while its anchor watcher dropped blocks whose Bitcoin anchor had been replaced,
or during an `invalidateblock` call:
`Assertion 'setBlockIndexCandidates.count(pindex) || PosFinalityGateRefuses(pindex)' failed`.
Peers that had already followed the replacement relayed their new branch during
the drop. A block that arrived while it sorted below the tip became a candidate
for the tip only once the drop had finished, and so did a block that
`reconsiderblock` revived during the drop. The check, which runs whenever a
block or a header arrives and once more at the end of the drop, could find such
a block missing before then. Such blocks now become candidates as soon as the
tip falls below them, and the drop runs its own check after its clean-up.

Two other cases left a block that should be a candidate for the tip outside
the candidate set, on any node. One was a reorganization that stalled, waiting
for the Bitcoin node, after it had disconnected blocks. The other was a
finality reconciliation release, after which a rival branch that the finality
gate had refused under the old finalized point was not considered again until
a new block arrived on it. In both cases the node now restores the candidate
set before it moves on.

## A standard transaction weighs at most half a block

The Sequentia chains cap a block at 400,000 weight, but a node relayed and
pooled transactions of up to 400,000, Bitcoin's standard limit. A block
template holds at most 359,992 beside its coinbase and its proof, so a
transaction between that and 400,000 waited in every mempool until it expired,
with a fee no producer could collect. The standard limit
(`MAX_STANDARD_TX_WEIGHT`) is now 200,000, half a block. A transaction above it
is refused as `tx-size`.

`claimpoolrewards` built a single claim from everything a pool had accrued, with
no bound on its weight: a pool left unclaimed for a few days built a claim no
node relays, and every retry built the same one. A claim now stays within the
standard weight. A new round sweeps at most the oldest 609 pots of its epoch,
and the epoch's other pots make another round in a later claim. Rounds that do
not fit wait for the next claim. A first-generation claim counts the payments
its pots make along with the pots themselves, since a pot from before the
hardening height can owe any number of delegators, and sweeps fewer pots when
they owe many.

Taking the oldest pots first must not leave value stuck behind dust. When the
oldest pots cannot pay for a claim, because no share clears the minimum payout
or the fee is more than they may give up, the claim sweeps the pots worth the
most instead. When rounds in assets the node does not accept for fees fill a
claim and leave out every round it could pay its fee from, the claim takes such
a round first and fits the others beside it.

## A cancelled payment stays cancelled

Three things make the wallet submit its unconfirmed transactions again: the
recheck that hands back its own payments a reorganization trimmed, the periodic
resend, and loading the wallet. Each could submit a payment the user had
already replaced: the recheck only when the replacement was made other than by
`bumpfee` (with `psbtbumpfee` and `sendrawtransaction`, or by a raw transaction
that spends the payment's coins back to the wallet to cancel it), the other two
however it was made. When the replacement could not follow (its fee over
`-maxtxfee` at the current rate, or its fee asset no longer accepted by the
node), or the original outbid it at the current rates, the payment the user had
cancelled confirmed.

The wallet now never submits a transaction while it holds a later one that
spends any of the same coins and is not abandoned. Abandoning the replacement
(`abandontransaction`) withdraws it, and the wallet asks about the original
again at once.

## Two wallets in one node bring a trimmed chain back together

When a reorganization trimmed a chain of payments split between two wallets in
one node (one wallet's payment to the other, and the other's payment spending
it), each half came back at its own wallet's recheck, and the second could wait
20 seconds more. A payment any wallet hands back now makes every loaded wallet
look again on the next tick (or as soon as an in-progress pass finishes).

## getposslot says when a staker cannot sign, and why

From the finality height a node signs nothing until it has completed the
finality sync with two outbound peers at distinct addresses, and stops again
when it loses them. `getposslot` reported `producing: true` all the same,
because the field only said that the producer was running, and the log was
silent. A staker with one reachable peer could be out of the committee for days
with nothing to show it.

`producing` is now true only when the producer runs and nothing holds its
signatures. `producer_running` keeps the old meaning, and `not_signing_reason`
says what holds the node, for example `finality sync: 1 of 2 outbound peers at
distinct addresses`. The Staking tab shows the same reason, and the log has a
line when signing stops and when it resumes. What the node signs is unchanged.

## Testnet `peers_synced` requires two outbound peers

In `getblockheader` and `getposfinality`, the local RPC `peers_synced` check
(which feeds `chain_operational`) now requires **2** outbound peers on the
public testnet instead of 4, while mainnet keeps 4. This prevents testnet
operators and Lightning/Arca gateways from stalling with `chain_operational:
false` when only 2 or 3 public testnet peers are reachable.

## Escape blocks, early proposals, and non-fork hardening

- Escape blocks now carry stake-neutral transactions rather than staying empty.
- Proposals that arrive just before the producer observes a new tip are held
  and processed once the producer updates its round.
- Hardened P2P block-certificate admission, compact-block initialization,
  outpoint-keyed stake records, anchor verification against lagging Bitcoin
  daemons, supervision rotation rebuilds, and 128-bit mempool/fee-rate
  accounting.
- Default `-posrevotewait` raised from 15 s to 30 s.
- Mainnet chain parameters enable explicit finality from block 1 for future
  genesis launch.
