# Sequentia Core 25.3.2

25.3.2 decides conflicts between final branches by one rule on every node and
settles them without an operator. It also collects the changes merged since
25.3.1.

- **Testnet activation height: 275,400**, expected between 00:00 and 02:00 UTC
  on 30 December 2026. **Update every node before it.** Block validity does not
  change: an older node keeps following the chain. In a later conflict between
  two final branches, though, it could choose another branch than the updated
  nodes and disagree with them on which double votes exclude a committee member.
- **Mainnet:** the rule applies from the first block. Mainnet has a placeholder
  genesis and no blocks yet.

## Conflicts between final branches settle by themselves

If the network is cut in two for long enough, both sides can hold final blocks
whose Bitcoin anchors stand. For branches that part at the activation height or
above:

- **Choice.** A branch qualifies once it has a final block anchored at least 2
  Bitcoin blocks above its first block after the split, buried by 1 more. A
  qualified branch beats an unqualified one, and between two qualified branches
  the longer final history wins. This replaces both the 6 Bitcoin blocks and the
  1,440 blocks of the earlier rule. A configured checkpoint still comes first.
- **Settlement.** A node settles the conflict when the winner's history is
  longer than any history a rival could still be hiding, normally after about
  three Bitcoin blocks. `unresolvedconflict` then clears by itself,
  `finalityconflict` stays true, and committee members are released from the
  final votes they gave to the losing branch.
- **Reconnection.** Nodes that were cut off now download the certified blocks of
  the other branch, check its final votes in the background and report the
  conflict. The operator no longer has to hand proofs over.

Branches that part below the activation height keep the earlier rule for good.
`conflictproofs` entries gain the field `settled`.

## An automatic checkpoint after two weeks of finality

A node no longer follows a branch that leaves its chain below a block that has
been final on it for 2,016 Bitcoin blocks, about two weeks. `getcheckpointinfo`
shows the block as `auto_checkpoint`. This is local policy, with no activation
height, and the count starts when the node sees the block final.

If the network stays divided for more than two weeks and both sides keep making
final blocks, the two sides do not join again by themselves. The procedure for
operators is in section 8 of `doc/sequentia/04-proof-of-stake.md`.

## The Bitcoin checkpoint alarm needs a real block

Anyone can write an invented block hash in a checkpoint commitment on Bitcoin.
Once buried, it raised the alarm for a rival chain on every node. The alarm is
now raised only for a block whose header the node has and finds valid. The
others are listed under `unverified` in `getcheckpointinfo`, without an alarm. A
peer that sends headers below the block fixed by a Bitcoin checkpoint is refused
but no longer disconnected.

## Invalid proposals no longer split the round schedule

When a leader proposed an invalid block whose Bitcoin anchor only part of the
committee had seen, the members could disagree on when the rounds started. They
now keep the same start whatever Bitcoin blocks they have seen (#419). No
activation height.
