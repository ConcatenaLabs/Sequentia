# Sequentia Core, next release (draft)

These notes collect the changes merged since 25.3.0 for the release that will
carry them; the release renames this file after its version. None of these
changes touches a consensus rule or block production.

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
