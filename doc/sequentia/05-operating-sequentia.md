# Operating Sequentia

This is the operator and wallet manual: how to join the public testnet, set
fee-asset acceptance, run the price server, anchor against Bitcoin, produce
blocks as a Proof-of-Stake committee member, manage the stake lifecycle, defend
against long-range attacks, and monitor a running network. Every command here
is exact. The design behind each capability lives in its own chapter -
[`01-architecture.md`](01-architecture.md),
[`02-open-fee-market.md`](02-open-fee-market.md), [`03-bitcoin-anchoring.md`](03-bitcoin-anchoring.md),
and [`04-proof-of-stake.md`](04-proof-of-stake.md) - and the governance decisions
that frame a launch live in [`06-tokenomics-and-launch.md`](06-tokenomics-and-launch.md).

## 1. The model

There are three ways to run a Sequentia node:

- **Join the public testnet** (`-chain=test`, the binary's default chain). The
  genesis and almost every consensus rule are baked into `src/chainparams.cpp`
  (`CTestNetParams`), and on this chain the node auto-configures the shared
  gateway with zero config (`InitParameterInteraction`, `src/init.cpp`): a
  peer (`-addnode=159.195.15.140:18444`), a shared Bitcoin testnet4 anchor RPC
  endpoint, the public asset registry, and the reference-price feed. Explicit
  settings always override these defaults. A few consensus rules remain
  arg-configurable and are **network-wide**: on the current chain
  (re-genesis 2026-07-05) set `pospubliccommittee=1` and `poscommitteesize=250`
  (see §2); `posbls` keeps its default (on).
- **The mainnet parameters** (`-chain=sequentia`) exist but carry a placeholder
  genesis; the node refuses to start on them without
  `-allowplaceholdergenesis`. They become real only at a launch ceremony
  ([`06-tokenomics-and-launch.md`](06-tokenomics-and-launch.md)).
- **A custom chain** (any other `-chain=` name, e.g. `elementsregtest`): the
  genesis block and every consensus rule are derived from configuration, so
  all operators must share the exact same consensus-affecting settings - chain
  name, `signblockscript`, the staker seed, committee size, anchoring, fee
  mode, and address mode. A mismatch produces a different genesis or forks the
  chain. This is the path for local development networks and the functional
  tests.

Node-local settings are separate and per-operator on every chain: RPC
credentials, the RPC and P2P ports, and the parent (Bitcoin) connection. These
never affect consensus and must **not** be shared.

For a shared custom network the discipline is: keep the consensus block in a
shared, version-pinned config file that every operator uses verbatim, and keep
node-local settings in a drop-in or the tail of the same file. The genesis
block hash printed at first start is identical across all founding nodes only
when the consensus block matches - that equality is the launch go/no-go check.

## 2. Configuration

### Joining the public testnet

The minimal working config:

```ini
# elements.conf
chain=test

[test]
# Network-wide consensus rules of the current public chain (re-genesis
# 2026-07-05): the public fixed-size committee, cap 250 (quorum 126).
pospubliccommittee=1
poscommitteesize=250

# Your node's local RPC.
server=1
rpcuser=CHANGE_ME
rpcpassword=CHANGE_ME_TO_A_LONG_RANDOM_STRING
```

Everything else (peer, anchor RPC against Bitcoin testnet4, asset registry,
price feed) is defaulted for this chain by the binary; to use your own Bitcoin
testnet4 node for anchor validation, set the `mainchainrpc*` options (§6).
First start should print and sync from genesis
`ddd11d54c87a2bd94400fd31ce05d8e1110bb4b78e7103f738342086fc4ea92e`.

### A custom chain

The reference file is [`contrib/sequentia/sequentia.conf.example`](../../contrib/sequentia/sequentia.conf.example).
It is split into a consensus block (shared verbatim) and a node-local block (per
operator). The consensus block, with the values the bundled chains bake:

```ini
chain=seqcustom              # a custom chain name shared by all operators

# (1) Open / "no-coin" fee market: any issued asset may pay fees.
con_any_asset_fees=1

# (2) Bitcoin anchoring: every block references a parent Bitcoin block at a
#     non-decreasing height; the chain reorganizes iff Bitcoin does.
con_bitcoin_anchor=1

# (3) Proof-of-Stake: private VRF leader sortition + BLS-aggregated committee
#     (MuSig2 is the posbls=0 fallback).
con_pos=1
posvrf=1
posbls=1
pospubliccommittee=1         # public fixed-size committee (what the public
                             # testnet runs); omit for threshold VRF sortition.
poscommitteesize=250         # committee cap under the public committee (the
                             # actual committee is min(#stakers, cap), quorum a
                             # strict majority +1 at odd sizes); expected size
                             # under threshold sortition (max 100, fixed
                             # majority quorum).
posslotinterval=30           # seconds per slot; 30s on the bundled chains.
posblockspacing=60           # consensus minimum block spacing in seconds, as
                             # on the bundled chains (slots stay 30 s).
posunbonding=43200           # minimum unbonding lock in slot intervals, not a
                             # block count; wall-clock = this x posslotinterval
                             # (43200 x 30 s ~= 15 days). Exceeds the 16-bit
                             # height-CSV range, so staking outputs use a
                             # time-based CSV lock (getstakescript csv_seconds=).
con_blocksubsidy=0           # no inflation: SEQ is pre-mined at genesis, never
                             # minted by production; producers earn fees only.
posminstake=4000000000000    # minimum blocksigner stake in SEQ atoms: 0.01% of
                             # supply = 40,000 SEQ. 0 disables the floor.

# Genesis stake seed (governance; identical on every node): either a genesis
# staking output (the bundled chains' model) ...
#con_genesis_stake=02<pubkey-hex>:<amount_atoms>:<csv>
#initialfreecoins=<atoms>
# ... or a config staker set (custom chains only; add :blspubkey:pop from
# getblsregistration when running the public committee).
#staker=02<pubkey-hex>:1000000

con_maxblockweight=400000    # block weight cap, a tenth of Bitcoin's
                             # 4,000,000; at the 60-s spacing a saturated
                             # chain grows at Bitcoin's rate.
con_default_blinded_addresses=0   # Bitcoin-identical addresses; CT opt-in.
signblockscript=51           # PoS computes the per-block challenge; placeholder.

#poscheckpoint=100000:<blockhash>   # published long-range-attack checkpoints
poscheckpointdepth=2016      # parent-chain confirmations before a checkpoint
                             # finalizes (~2 weeks).
```

The node-local block (do **not** share):

```ini
server=1
rpcuser=CHANGE_ME
rpcpassword=CHANGE_ME_TO_A_LONG_RANDOM_STRING
#rpcport=7041
#port=7040

# Parent Bitcoin node, for anchoring (§6).
validateanchor=1
anchorminconf=1
anchoravoidcontested=1       # default; producer-side, see §6
anchorcontestwindow=2        # default; producer-side, see §6
mainchainrpchost=127.0.0.1
mainchainrpcport=8332
mainchainrpccookiefile=/home/YOU/.bitcoin/.cookie   # or mainchainrpcuser/password
```

Prerequisites: a built `sequentiad` / `sequentia-cli`; a Bitcoin node reachable
over RPC for anchoring (mainnet, testnet, or regtest, as long as all operators
agree on which parent chain to anchor to); and Python 3 for the bundled tooling
(§10).

## 3. The open fee market

With `con_any_asset_fees=1`, a producer accepts fees in whatever assets it
chooses, valued against a common reference unit by an exchange-rate table. The
design is in [`02-open-fee-market.md`](02-open-fee-market.md); the operator
controls are below.

### The whitelist

The node keeps exactly **one** fee-asset whitelist (`ExchangeRateMap`,
persisted to `<datadir>/exchangerates.json`; see
[`02-open-fee-market.md`](02-open-fee-market.md) §2). Set and read it directly:

```
sequentia-cli setfeeexchangerates '{"<asset-hex>": 100000000, "<other-asset>": 50000000}'
sequentia-cli getfeeexchangerates
```

The rate is an **integer**: a fee output's reference value is
`value * rate / 1e8`. So `100000000` is 1:1. A **higher** rate values the asset
**more** per unit; a **lower** rate values it less - `50000000` values the asset
at half the reference unit, `200000000` at twice it. A rate of `0` refuses the
asset. An asset that is **not listed is not accepted** - the policy asset
included. There is no exception and no implicit entry: the table is the whole
truth.

The whitelist is **static** when you write it by hand, and **dynamic** when the
node is connected to a price server, another operator's or your own, and reads
the list that server publishes. There is no third state. A price server never
writes to a node.

**On the testnet the node is connected to the network's price server.** It
asks for that server's list as it starts, so its whitelist is populated before
its wallet can be asked to send, and it takes each new list as the server
publishes it: the same fee assets the public nodes accept, with nothing to set
up. `getfeepriceserver` says which price server the node is connected to and
when the list was last written; so does Settings → Fee acceptance in the desktop
wallet.

**On the mainnet the node has no default price server**, so the whitelist
starts empty and static, and filling it is the first thing to do. Until then the
node prints, at startup and in `debug.log`, that it accepts no asset for fees.
It still syncs and validates, and its wallet still receives, but it relays
nothing and every send is refused with a message naming the cause. Write the
whitelist yourself (`setfeeexchangerates`, or `exchangerates.json` in the data
directory before starting), connect to a price server, or run your own; the
desktop wallet offers all three on first run.

Custom chains start with the policy asset listed at 1:1, so that a regtest node
needs no setup; that pre-listing exists only on a custom chain, by its own
setting, and nothing reaches it on the testnet or the mainnet. `-con_seed_fee_whitelist=0` makes a custom chain start empty as
the public chains do, and `-con_default_fee_price_server=<address>` gives it a
default price server as the testnet has.

`getfeeacceptancepolicy` returns the current acceptance set - what the node
actually uses when valuing mempool transactions and building blocks.

### Connecting to a price server

```
sequentia-cli getfeepriceserver                                    # connected? to which? decided by what? last error?
sequentia-cli setfeepriceserver "http://host:8089/feewhitelist"    # connect (another operator's, or your own)
sequentia-cli setfeepriceserver ""                                 # disconnect: keep the list in force, static
```

The address is where a price server publishes its whitelist: its
`/feewhitelist`, or the file it writes with `--publish-file` behind a web
server. The network's price server for the testnet is
`http://sequentiatestnet.com/feewhitelist`. The node connects only if the answer
is a price server's published list, so the address of a price feed API, or of
the registry, is refused and nothing is written.

While connected, the list the node reads from that price server is the
whitelist's only source. A write by
hand, with `setfeeexchangerates` or from an edit in the desktop wallet, ends the
connection and makes the whitelist static, an emptied one included. To connect
again, use `setfeepriceserver` or Connect in the desktop wallet.

At every start the node decides again, and `getfeepriceserver` says where the
choice in force came from (`decided_by`):

1. `-feepriceserver=<address>` or `-nofeepriceserver` on the command line;
2. otherwise your last choice made on the running node (`setfeepriceserver`, a
   hand write, the desktop wallet), which the node records in `settings.json`,
   unless you have changed `feepriceserver` in the configuration file since,
   which makes that the newer choice;
3. otherwise `feepriceserver=<address>` or `nofeepriceserver=1` in the
   configuration file;
4. otherwise the network's price server on the testnet, unless you wrote a list
   by hand; nothing on the mainnet.

If the price server cannot be reached, the node keeps the list it last took, for
as long as that lasts, and shows its age and the error. A list it refuses (empty,
malformed, an invalid entry, dated ahead of the node's clock, older than the one
in force, too large) is reported the same way and changes nothing. A slow price
server never slows the node: each request ends after `-feepriceservertimeout`
seconds in all and runs off the threads that connect blocks, and startup waits
at most five seconds for it. The last list is cached in `feepriceserver.json`, so
a restart has it at once. The request is plain HTTP and not authenticated;
connect only to a price server over a path you trust.

**A testnet data directory from another release**, newer or older, ends where
its operator would expect, since nothing at startup writes `exchangerates.json`:

- `exchangerates.json` holding only the policy asset at 1:1, the seed the
  testnet once started every node with and older binaries save on their own, or
  nothing at all, is not a list anyone chose: it is left in place and not
  loaded, and the node connects to the network's price server. A node that wrote
  exactly that list by hand records doing so, and keeps it;
- any other `exchangerates.json`, or one named with
  `-initialexchangeratesjsonfile`, is a static whitelist you wrote: it is kept,
  and the node does not connect until you tell it to;
- a price server refuses to start while its configuration names a node to write
  to (`node_rpc`, `node_rpcs`, which older configurations carry): remove those,
  and connect each node to it by address.

### Running your own price server

The price server in [`contrib/price-server/`](../../contrib/price-server) turns
the prices a price feed API reports into a whitelist: it polls the market-data
source you configure, applies your admission thresholds (market cap, 24h
volume, source agreement, price clamps) and manual prices, and publishes the
whole whitelist for the nodes connected to it (see its
[README](../../contrib/price-server/README.md)). The desktop wallet's "Run my own
price server" (Settings → Price server, or Fee acceptance) starts the bundled
copy publishing on this machine and connects the node to it by address, with no
RPC login. By hand:

```
cp contrib/price-server/config.example.json config.json
# edit: the market source and the admission thresholds
python3 contrib/price-server/price_server.py --config config.json --ui-port 8089  # poll loop; publishes at /feewhitelist (a service adds --publish-only: no /admin)
python3 contrib/price-server/price_server.py --config config.json --once         # single poll, print, exit
python3 contrib/price-server/price_server.py --config config.json --publish-file /srv/feewhitelist.json  # also as a file for a web server
sequentia-cli setfeepriceserver "http://127.0.0.1:8089/feewhitelist"            # connect the node to it
```

A price server holds no node's login and writes to no node: every node that
uses it connects to it, so one price server feeds any number of nodes. When it
stops, each connected node keeps the last list it read until it publishes again.
Its `/feewhitelist` is served whatever its public JSON API switch says, since
publishing the list is what it is for; it holds the rates and when they were
made, nothing of your configuration. On its first round after a start it
publishes only once every asset can be judged: an admission rule that compares
with the previous round (`max_change_factor`) has nothing to compare with yet,
so that round seeds the comparison and publishes nothing, rather than a list
missing those assets.

A rate is `round(price_in_reference × 1e8 × 10^(8 − precision))`: the
`10^(8 − d)` factor carries the asset's denomination (`asset-denomination.md`
§6a), so for an 8-decimal asset it is `round(price × 1e8)`, and one trading at
exactly one reference unit has rate `100000000`.

The node holds the list it last read **indefinitely**: there is no built-in
staleness or expiry. Keeping rates fresh, and dropping assets when a feed dies,
is the price server's job.

Manual kill-switch: `sequentia-cli setfeeexchangerates '{}'` (empties the
whitelist by hand: it is static and empty, and any connection to a price server
ends).
⚠ This means the node accepts **no fee asset at all** and will relay nothing,
rather than falling back to the policy asset. Restore a working table before
leaving the node unattended.

## 4. Paying fees in an arbitrary asset

A headline capability: a wallet holding **zero SEQ** can transact by paying its
fee in an issued asset, provided some producer prices that asset. The wallet's
fee output is then denominated in that asset, not SEQ.

Worked flow. Issue or obtain asset `X`, and have the producer price it:

```
sequentia-cli setfeeexchangerates '{"<X>": 100000000}'
```

Send, paying the fee in `X`:

```
sequentia-cli sendtoaddress -named address=<dest> amount=<n> assetlabel=<X> fee_asset_label=<X>
```

The resulting transaction carries a fee output denominated in `X`. A producer
that prices `X` will accept and include it; producers that do not price `X`
ignore it.

### The importable-key wallet pattern

To drive a single externally-held key (for example, the founder key from a
bootstrap) as a wallet, create the wallet **non-blank** so it can generate its
own change and issuance addresses, then import the key as a descriptor:

```
sequentia-cli createwallet "<name>" false false   # NON-blank
sequentia-cli getdescriptorinfo "wpkh(<WIF>)"      # returns the checksum
sequentia-cli importdescriptors '[{"desc":"wpkh(<WIF>)#<checksum>","timestamp":0}]'
```

Import the **WIF** form (`wpkh(<WIF>)`), not the public descriptor - the wallet
needs the private key to sign. Use the checksum that `getdescriptorinfo` returns
for the WIF descriptor.

## 5. Unsticking transactions (RBF / CPFP) with asset fees

Both replacement strategies work with asset-denominated fees. The mempool
compares fees in **reference value**, not raw asset amounts: a replacement must
be worth more in reference terms, and the `maxtxfee`/absurd-fee ceiling is also
checked in reference value. You therefore cannot "replace" a transaction by
paying a larger number of a cheap asset for less real value.

### RBF (replace-by-fee)

Send the original as replaceable, then bump it - the replacement may pay a
higher fee and even switch the fee asset:

```
sequentia-cli sendtoaddress -named address=<dest> amount=<n> assetlabel=<X> fee_asset_label=<X> replaceable=true
sequentia-cli bumpfee <txid> '{"fee_rate":N,"fee_asset":"<asset>"}'
```

### CPFP (child-pays-for-parent)

A recipient can accelerate an unconfirmed **incoming** transaction by spending it
with a high-fee child. `include_unsafe` lets the wallet spend the not-yet-
confirmed parent:

```
sequentia-cli send '{"<dest>":<amount>}' '{"include_unsafe": true, "fee_asset": "<asset>"}'
```

## 6. Bitcoin anchoring

Point the node at the parent Bitcoin node (these are node-local settings; see
[`03-bitcoin-anchoring.md`](03-bitcoin-anchoring.md) for the design):

```ini
con_bitcoin_anchor=1
validateanchor=1
anchorminconf=1              # anchor to the parent tip; raise to require burial
anchorpollinterval=<secs>    # how often to poll the parent for its tip
anchoravoidcontested=1       # default 1: keep this node's own blocks off a
                             # contested parent-chain height
anchorcontestwindow=2        # default 2: a rival parent branch counts as a live
                             # contest unless its tip is more than N blocks below
                             # the parent tip
mainchainrpchost=127.0.0.1
mainchainrpcport=8332
mainchainrpccookiefile=/home/YOU/.bitcoin/.cookie   # or mainchainrpcuser/password
```

Every block then references a parent block at a non-decreasing height, and the
node reorganizes **if and only if** the parent reorganizes away a referenced
block. Monitor with `getanchorstatus`, which reports the current anchor and
parent-connection health.

`-anchoravoidcontested` and `-anchorcontestwindow` are **producer-side policy**:
while the parent chain has a live fork at or near its tip, the blocks this node
produces anchor to the last height every live branch still agrees on, rather
than to a tip that may be reorganized away. Once the chain's latest block is
already anchored on one branch above the fork, the node keeps following that
branch for as long as it stays the parent's best chain, since backing off could
no longer avoid anything. They never change which blocks the
node accepts, so operators may set them differently without splitting the
network. What the back-off costs, what makes the anchor advance again, and why
the trade is worth making are in
[`03-bitcoin-anchoring.md`](03-bitcoin-anchoring.md) §5.

`-anchorcontestwindow` has one effect beyond block production, though still a
node-local one: finality reconciliation consults the same window before this
node releases its finalized point for a rival branch, and refuses to release
while the rival's certifying block anchors above the currently uncontested
parent height ([`04-proof-of-stake.md`](04-proof-of-stake.md) §6). Raising it
counts more branches as live contests, so this node both advances its own anchor
and clears a finality partition more slowly; lowering it speeds both up and lets
a release fire while the parent chain is less settled. Validity is unaffected in
either direction, so this is a convergence-speed knob, not a fork risk.

`-posfinalitydelayms` (default 3000) and `-posfinalityholdms` (default 30000)
are node-local too. A quorum-certified block becomes final only after standing on
the active chain for the first of them; if this node has verified a competing
quorum certificate at the same height, it also waits until it has received and
judged that block, for at most the second. `getposfinality` shows the finalized
point and anything holding the next one. Lowering the window below the time a
~300-byte certificate needs to cross the network re-opens the permanent split
the window exists to prevent ([`04-proof-of-stake.md`](04-proof-of-stake.md) §6).

On the public testnet (`-chain=test`) these settings default to a shared
Bitcoin **testnet4** endpoint (`src/init.cpp`, `InitParameterInteraction`), so
a fresh node validates anchors with no configuration; set the `mainchainrpc*`
options explicitly to use your own testnet4 node instead. The shared endpoint
([`contrib/sequentia/testnet-rpc-cache-proxy.py`](../../contrib/sequentia/testnet-rpc-cache-proxy.py))
keeps, in memory only, for a day and for a bounded number of addresses, the
time each address last called it, and answers that only to the machine it
runs on, with when its record began and whether it was full; it logs no
requests.

**Reaching an HTTPS Bitcoin endpoint.** The mainchain RPC client speaks plain
HTTP only and always sends a Basic-auth header. To anchor against an HTTPS
endpoint, run a local TLS-terminating proxy, point `mainchainrpchost`/
`mainchainrpcport` at the proxy, and set a (possibly dummy)
`mainchainrpcpassword` so the Basic-auth header is well-formed.

**Fresh-chain status.** `getanchorstatus` reads `not_validated` on a fresh chain
at height 0 - the genesis tip carries no anchor. **Block 1 creates the first
anchor**, so do not wait for an `ok` status at height 0; it will never appear
there.

## 7. Running a Proof-of-Stake producer

A staker in the configured set produces a block when its VRF sortition slot
opens; the committee then certifies it with a single BLS-aggregated signature
(MuSig2 is the `-posbls=0` fallback). See
[`04-proof-of-stake.md`](04-proof-of-stake.md) for the consensus.

### Single host (one operator holds a committee quorum of keys)

```
sequentia-cli generateposblock "<leader-WIF>" '["<member-WIF>", "<member-WIF>", ...]'
```

The node computes the VRF proofs, builds the block, and (under
`posaggcommittee`) aggregates the members' signatures locally. Good for testing
and for one operator running several stakers; it requires that the single host
hold every signing key.

### Single-operator bootstrap on a fresh chain

A bundled chain seeds exactly **one** genesis staker (the founder). Normal
certification needs a quorum of the committee to countersign, so a lone
founder can only produce escaping-stall blocks (one per few Bitcoin blocks)
until enough stakers exist - except under the public fixed-size committee,
where the founder alone is a size-1 committee (quorum 1) until others register
(this is how the 2026-07-05 public-testnet re-genesis self-started; the
end-to-end bring-up tool is
[`contrib/sequentia/bootstrap-autonomous-testnet.py`](../../contrib/sequentia/bootstrap-autonomous-testnet.py)
with `--public-committee`). The older helper
[`contrib/sequentia/bootstrap-committee.py`](../../contrib/sequentia/bootstrap-committee.py)
stands up a small public committee for a single operator on `-chain=test`.

For that helper: leave `-poscommitteesize` unset (the testnet fixes it at 250,
and the node refuses any other value), start the node on a **fresh** datadir at
height 0 with anchoring configured, and run:

```
python3 contrib/sequentia/bootstrap-committee.py \
    --founder-wif "<genesis-founder-WIF>" --members 2
```

Inputs: `--founder-wif` (the genesis founder's WIF, required); `--members` (the
number of new stakers to create, 1 to 249, default 2); optional `--amount` (SEQ
locked per new staker, default `1000000`, at least the chain's 40,000 minimum),
`--csv-seconds` (the unbonding lock per output,
default `1300000` ≈ 15 days, which must meet the chain minimum), `--cli`, and
`--fee`. It:

1. generates the new staker keys,
2. spends the founder's genesis coins into CSV-locked staking outputs (each
   output registers that key as an on-chain staker, with the committee BLS key
   and proof of possession from `getblsregistration`), signing with the founder
   WIF directly - no wallet rescan required,
3. mines block 1 as the founder alone to confirm the registrations, and
4. mines a first full-committee block to prove the quorum is reachable,
   checking the node's `posquorum` for that block and that it carries at least
   that many countersignatures.

It then prints the new staker WIFs and the `generateposblock` command to keep
producing blocks at full speed.

### Distributed committee (members on separate hosts)

For a real decentralized committee, no node holds more than its own key.

**The default: the autonomous committee.** On `chain=test` and `chain=sequentia`
the autonomous BLS gossip-and-sign layer is **on by default** (`g_pos_bls`, set
with `-posbls`). Each staker simply runs `-posproducer -posproducerkey=<its WIF>`;
the nodes elect the round's leader, gossip BLS signature shares, and aggregate the
committee certificate themselves - no coordinator, no per-slot RPC choreography.
This is the production path, and it is how the public testnet runs (with
`pospubliccommittee=1 poscommitteesize=250`; membership then additionally
requires the on-chain BLS registration of §8). A worked single-machine
bring-up (founder → escaping-stall bootstrap → autonomous quorum, anchored to
Bitcoin) is in
[`contrib/sequentia/bootstrap-autonomous-testnet.py`](../../contrib/sequentia/bootstrap-autonomous-testnet.py)
and [`doc/sequentia/demos/100-node-bootstrap-runbook.md`](demos/100-node-bootstrap-runbook.md).

**Manual MuSig2 fallback (`-posbls=0`).** Setting `-posbls=0` reverts to the
older coordinator model, where each slot's certificate is assembled by hand
(or by external tooling) over the per-slot flow below:

1. **Eligibility.** Each member proves its slot eligibility over the seed from
   `getposschedule` (fed in internal byte order - reverse the `getposschedule`
   hex, which is what `getposblocktemplate` also returns):
   ```
   sequentia-cli vrfprove "<member-WIF>" "<seed>"
   ```
2. **Template.** The leader assembles the unsigned block and the hash to sign:
   ```
   sequentia-cli getposblocktemplate "<leader-WIF>" \
     '[{"pubkey":"<m1>","vrfproof":"<p1>"}, {"pubkey":"<m2>","vrfproof":"<p2>"}, ...]'
   ```
3. **Round 1** - each member, on its own node, with a fresh session id:
   ```
   sequentia-cli musignonce "<sid>" "<member-WIF>" '[<members>]' "<signhash>"
   ```
4. **Round 2** - each member, given all the public nonces:
   ```
   sequentia-cli musigpartialsign "<sid>" "<member-WIF>" '[<members>]' '[<pubnonces>]' "<signhash>" "<block>"
   ```
5. **Aggregate** (coordinator, public data only) and submit:
   ```
   sequentia-cli musigaggregate '[<members>]' '[<pubnonces>]' '[<partials>]' "<signhash>"
   sequentia-cli submitposblock "<block>" "<leader-WIF>" "<aggregatesig>"
   ```

A signing session is single-use and bound to its `(signer, member set, message)`
triple. This manual flow is only needed under the `-posbls=0` fallback; with the
default autonomous committee the nodes perform the equivalent share exchange and
aggregation themselves over gossip.

Pass the block to `musigpartialsign` (its `block` argument, the `block` field
of `getposblocktemplate`): the node checks every signature against what its
keys already signed at that height and every block it holds a certificate for
there (the share-lock), and records it before answering. A hash it does not
know cannot be placed at a height and is refused while the active tip, or any
block above it, binds, which in practice is always. A refusal names the block
that holds the height; the same call succeeds once a round has passed with no
certificate, unless that block is certified.

### The signing record: never restore a member from an old copy

Every signature a member's keys make is synced to `possigned.dat` in its data
directory before it leaves the node, so that a restart never signs a rival of a
block it already signed ([`04-proof-of-stake.md`](04-proof-of-stake.md), "The
signing record"). Keep the file with the data directory. A data directory
restored from a backup has forgotten whatever the member signed after the
backup, and its keys could then sign a second block at a height where they
already signed one. Before starting a restored member with its staking keys:

1. Read the network's tip height, T, from another node or the explorer.
2. Start the restored node without `-posproducer`, and sign nothing by RPC.
3. Restart it as a member once `sequentia-cli getposfinality` shows a
   `finalized_height` above T + 1.

Keep `possigned.mark` with it: the record's height mark, which bounds the
heights an unreadable entry may stand for. The same holds when a member moves
to another machine from a copy, or when `possigned.dat` or `possigned.mark` is
moved aside to get past a start the node refused. The node refuses to start on
a record of another chain or of a newer format, on one damaged before its last
entry, and on a height mark with neither of its two copies readable; each
refusal says what to do. A last entry it cannot read holds every height the
mark says it may be at (the highest readable one is among them, and the
heights below it the entries near the end of the record reach), and leaves a
copy of the file, `possigned.dat.unreadable-<time>`, for you to remove. Each
height is held on its own until a certificate for it arrives, or for a few
seconds from the first time the member is asked to sign there with a peer
connected; signing at other heights, above the range or in it, frees none of
them, and a restart holds the range again until each height is decided.
`getsigningrecord` shows the range under `unreadable`. A record with no height
mark that describes it (one written before the mark existed) holds every
height this way, with no end of its own: once every height the member signed
before the stop is certified and buried, stop the node and move `possigned.dat`
aside to end it.

Invalidating a certified block on a member (`invalidateblock`) is the same kind
of step: however and whenever the member came to hold the block's certificate,
before the invalidation or after it, after one round it signs a rival at that
height, and the log says it is signing a rival of
a block it holds a full certificate for. Invalidate a certified block only to
recover from a fault you have understood; `reconsiderblock` binds the member to
it again.

## 8. Stake lifecycle

Staking is **opt-in and explicit - holding SEQ does nothing on its own.** SEQ
confers stake weight only while it sits in a dedicated **staking output**, the
bare script

```
<csv> OP_CHECKSEQUENCEVERIFY OP_DROP <pubkey> OP_CHECKSIG
```

holding an *explicit* (unblinded) policy-asset amount. A confidential output
carries no weight (its amount is hidden), and an amount below `-posminstake`
(40,000 SEQ on the bundled chains) is ignored for eligibility.

**Becoming a staker, from a wallet.** The node's wallet does the whole thing:

```
sequentia-cli -rpcwallet=<name> getnewaddress
sequentia-cli -rpcwallet=<name> getaddressinfo <address>      # its "pubkey"
sequentia-cli -rpcwallet=<name> registerstake <pubkey> <amount>
sequentia-cli -rpcwallet=<name> startstaking
```

`registerstake` funds the staking output for a key the wallet holds; on a
public-committee chain (the public testnet) it derives the committee BLS
registration from that key and includes it, and its result says
`committee_ready`. `startstaking` hands the key to the node's producer in the
same process, so nothing is exported, and the node remembers it across
restarts. The Staking tab of the desktop wallet is these two calls with
buttons: its Stake button first confirms the amount, how long the stake stays
locked and the network fee.

The lock is a relative one, in either of two forms. `registerstake` defaults
to the height form (`csv_blocks`), which the node judges as its block count
times the slot interval (`-posslotinterval`); where blocks come further apart
than that it lasts longer in time. On the testnet, with 30-second slots and
60-second blocks, the minimum height lock (43,200 blocks) lasts about 30 days.
The time form (`csv_seconds`) lasts what it names, rounded up to 512-second
units: the minimum, `registerstake <pubkey> <amount> null 1296000` on the
testnet, lasts about 15 days. Stakes of either form count, are listed and are
withdrawn the same way.

The lock of the time form is `csv_seconds` wherever a command makes a new
staking output: `registerstake`, `delegatestake` with an amount, and
`withdrawstake` for the remainder of a coin it splits (without it, the
remainder keeps the lock of the coin it came from). The desktop wallet passes
the chain's minimum to all three, so every staking output it makes is
time-locked for the minimum.

**Building without sending.** Each staking command that sends a transaction
can be asked to build only:

```
sequentia-cli -rpcwallet=<name> buildonly withdrawstake '[null, 300]'
sequentia-cli -rpcwallet=<name> sendbuilt '["<hex>"]'
sequentia-cli -rpcwallet=<name> dropbuilt '["<txid>"]'
```

`buildonly` runs `registerstake`, `withdrawstake`, `claimunbonded`,
`bumpwithdrawstakefee`, `delegatestake`, `undelegatestake` or `announcepayout`
exactly as it runs when it sends, but holds what it would send in the wallet
instead, signed, with the coins it spends locked. Its answer is the command's
own answer and every transaction, byte for byte, with what each input spends and
each output makes: amounts, keys, locks, records, addresses and the fee.
`sendbuilt` sends those transactions, unchanged and in the order built, the way
the command would have. They go out one after the other, and no wallet can make
two broadcasts one act: if a later one is refused, the ones before it stay sent.
Before anything is sent, every statement in the step must still hold in the next
block, every coin it spends must still be there, and the node must take the
first transaction; if not, nothing is sent. While two or more of its
transactions remain to be sent, every statement must also hold for the next 6
blocks, or for the statement's whole window (`-posauthexpiry`) where that is
shorter, which leaves the last transaction room to be mined after the first. A
single transaction cannot be half sent, so it is sent whenever the node itself
would take it. A refusal names, in fields of its own beside the message, what
was sent, why, and the kind of a known reason: a statement expired, a coin
spent, or the node's fee rules. A delegation or payout announcement whose
payment went out alone leaves that payment in the wallet, at the address of the
record's key, as ordinary balance; delegating or announcing again builds a whole
new step. `dropbuilt` lets a build go and unlocks its coins, and so does
unloading the wallet. It cannot take back the signed bytes: a dropped build
stays a valid transaction until a coin it spends is spent or its statement
expires, and only whoever called `buildonly` holds them. A transaction of the
build that has already reached the network by another route counts as sent; one
whose coin was spent elsewhere, or whose statement would not hold for long
enough, stops the whole build before anything is sent.

The desktop wallet's Staking tab works this way for every action that sends a
transaction: Stake, Withdraw, Speed up, Claim, Delegate, Leave, Announce payout
and Start producing blocks. A step is built once. Every amount, fee, address and
lock its confirmation shows is read from the transactions built; the figures
that are not part of them (a stake and its share before and after, the wait
before an unbonding output can be claimed, the withdrawal being replaced and its
fee, a key's stake, a pool's terms, a policy's notice) are shown under their own
label, read from the chain when the step was built. Yes sends exactly those
bytes, and nothing is read again, chosen again or created after Yes. If only
part of a step of two transactions goes out, the tab says what was sent, what
was not and why, and the one thing to do next. Cancel, closing the window,
closing the wallet and shutting down let the step go. If a coin it spends has
gone by the time Yes is pressed, or a statement in it would expire too soon,
nothing is sent and the tab offers to start again, building anew and asking
again. Speed up carries its withdrawal's statement rather than signing a new
one, so when that statement is too old it offers no start again, which could not
renew it, and points to the Withdraw stake card. One thing is read at Yes: that
a pool about to be joined still holds less than a third of all stake with this
stake added; if not, nothing is sent and the tab says why. An encrypted wallet
is unlocked only while it signs: it asks for its passphrase before the step is
built and is locked again as soon as the step is held, since sending needs no
key. Starting block production after Stake or a set-up hands the key to the
producer, so it asks for the passphrase once more, after Yes.

The steps below are the same thing done by hand, for a key that lives outside
a wallet.

**Becoming a staker, by hand.**

1. On a public-committee chain (the public testnet), first derive your
   committee BLS registration from your staker key:
   ```
   sequentia-cli getblsregistration "<staker-WIF>"
   ```
   It returns `blspubkey` (48 bytes) and `pop` (the proof-of-possession,
   96 bytes), both deterministic from the key. A staking output without this
   registration still carries weight (and leader eligibility) but its key
   cannot sit on the public committee.
2. Get the staking script for your staker key:
   ```
   sequentia-cli getstakescript "<pubkey>" null <csv_seconds> <blspubkey> <pop>
   ```
   (omit the last two arguments on a chain without the public committee). It
   returns the staking scriptPubKey (`script`), the lock it encodes (`lock_seconds`), and the
   chain's required minimum (`min_unbonding_seconds`); a lock below that minimum
   is refused, because the output would not count as stake. `null` skips the
   height-based `csv_blocks` form - the ~2-week lock exceeds the 16-bit
   height-CSV range, so the bundled chains use a **time-based** CSV
   (`csv_seconds`).
3. On a public-committee chain, a staking output that carries a BLS key needs,
   in the same transaction, your staker key's signed authorization for exactly
   that transaction (see doc 04, "A BLS registration carries its staking
   key's statement"). Once you have chosen the transaction's first input and
   the index the staking output will take, sign it:
   ```
   sequentia-cli getblsauthorization "<staker-WIF>" <scriptPubKey> <first-input-txid> <first-input-vout> <stake-vout>
   ```
   and add the returned `script` to the transaction as an explicit zero-value
   output, at any index; `<stake-vout>` is the staking output's index in that
   transaction, and the txid is given as RPCs print it. It holds for this chain,
   this exact staking script and a transaction whose first input is that
   outpoint, up to its `expiry_height` (12 blocks ahead unless you pass a later
   one, at most 10,080), which is compared with the height of the block that
   includes it: the mempool takes it only while the next block is at or below
   that height. Changing the first input, or a byte of the staking script, voids
   it; moving the staking output needs only the index in the statement changed,
   since the index is outside what is signed. Two
   statements naming the same output void each other. Below the
   stake-authorization height the statement is ignored, so including it is
   always safe. The byte-level encoding is in doc 04, "How a statement is
   encoded and judged". A registration without it is refused
   (`bad-stake-bls-auth`), and one mined past its expiry too
   (`bad-stake-bls-auth-expired`), from the chain's stake-authorization height:
   the first block on the mainnet and on custom chains, the height set for it on
   the testnet (`getdeploymentinfo` reports it as `stakeauth`). A standard
   transaction holds one such output, so each staker registers in a transaction
   of its own. When another party funds the transaction, keep the expiry
   short: until it passes, the statement can be mined even after a later
   registration of yours.
4. Pay at least the minimum stake to that script in an ordinary transaction (it
   relays and mines under standard policy - no special configuration). The
   staking script is a bare script with no address form, so a plain
   `sendtoaddress` cannot target it: build the funding transaction raw
   (`createrawtransaction`-style flow against the script hex, as
   `contrib/sequentia/bootstrap-autonomous-testnet.py` does) or use an
   operator-provided helper. Once it
   confirms and stays unspent, its weight registers automatically: the registry
   is rebuilt from the UTXO set at startup and mirrored on every connect,
   disconnect, and reorg.
5. Run a producer holding that key (`-posproducer -posproducerkey=<WIF>`, with
   the default BLS gossip committee) so the node signs and produces when it is
   selected.

Introspect with `getstakerinfo` (the active registry) and `getposschedule` (the
next slot's seed, leader schedule, committee, and quorum).

**The lock is the unbonding delay, not a staking term - staking is indefinite.**
The CSV is a BIP68 *relative* locktime measured from the output's confirmation;
on the bundled chains it is `-posunbonding × -posslotinterval` = 43200 × 30 s ≈
**15 days** (it must exceed the Bitcoin-checkpoint window - §9). It neither
expires your stake nor needs renewing:

- While the lock is still maturing, the output **counts as stake** and is
  **unspendable** - you are committed.
- After the lock matures, the output **still counts as stake** - it is merely now
  *spendable* if you choose to withdraw. Maturity gates withdrawal, never
  participation.
- So an output stakes **continuously for as long as it is unspent - indefinitely.**
  There is no re-locking, renewal, or keep-alive: to keep staking, do nothing.

**Unbonding** takes two steps on chains that enforce two-step unbonding (the
mainnet and custom chains from their first block, the testnet from height
159,000; `-posunbondheight` moves it on a custom chain, and 0 turns it off). Once the lock has matured,
`withdrawstake` moves the stake into an unbonding output of the same key: the
weight is gone as soon as that confirms, and the coins wait there until the
parent chain has advanced 2,016 blocks (about two weeks) past the anchor of the
block that confirmed it. `claimunbonded` then sends them to an address of the
wallet, as ordinary coin to hold or to stake again. On a chain that does not
enforce the rule, `withdrawstake` sends the coins straight to the wallet; an
`address` given to it under two-step unbonding is refused, because that address
belongs to `claimunbonded`.

Each fee is the node's fee rate over the transaction's size, converted into the
asset that pays it at the node's exchange rate. By default the fee is paid in
SEQ out of the coins being moved. Consensus caps what the first step may take
from the stake that way: at most 1% of the staking outputs it spends, so a
10 SEQ partial withdrawal from a 100 SEQ output may pay up to 1 SEQ. A fee above
the cap is refused with a message naming `fee_asset`. Each of `withdrawstake`,
`claimunbonded` and `bumpwithdrawstakefee` takes `fee_asset`, which pays the fee
instead in that asset (any the node accepts, SEQ included) from the wallet's
other transparent coins; the whole stake, or the whole claim, then arrives.

## 8b. Delegated staking (staking pools)

A staker does not have to produce its own blocks. It can lend its **stake
weight** to a **signer** - a pool operator, or simply its own online key - while
the staked coins stay exactly where they are. Two problems this solves:

- **A stake too small to matter alone.** Weight below the eligibility floor, or
  merely small, wins blocks so rarely that running a producer for it is not
  worth the uptime. Pooled behind one signer it earns at the pool's cadence.
- **The hot-key hazard.** The key in a staking output is both the block-signing
  identity and the spending key, so producing blocks meant keeping a
  coin-controlling key on an always-on server. Delegation splits the two: the
  signer produces, and the key that can move the coins never goes online.

**How it works.** Delegation is a separate small output, a *delegation record*:

```
<"SEQDEL"> OP_DROP <signer> OP_DROP <controller> OP_CHECKSIG
```

While that record is unspent, the controller's whole weight counts for the
signer, and the signer is the key that must produce and sign blocks. The record
is a **separate output on purpose**, never a field inside the staking script:

- **Custody.** The signer never appears in the staking output's signature check,
  so it can never spend the stake. Only the controller can. The coins do not
  move to delegate and do not move to stop.
- **Rotation under a vesting lock.** Re-pointing or reclaiming spends only the
  tiny record. A stake frozen for years by a `liquid_locktime` cannot be spent at
  all, so a signer named *inside* it could never be replaced - a compromised
  operator key would be irrevocable for the whole lock.

Resolution is **one hop, never chained**: if A delegates to B and B delegates to
C, A's weight goes to B and B's own weight goes to C. Consensus also allows **at
most one unspent record per controller**, because two would make the leader
election node-dependent.

**Delegating, and why it has no minimum.** The minimum-stake floor applies to
what a SIGNER commands once delegation is resolved, not to each delegator:
`PosIsEligibleStake` is tested against `registry.Weights()`, which is keyed by
signer. So a holding far below the floor counts in full behind an eligible pool,
and pooling small holdings is precisely what that arithmetic is for. Staking
*alone* is the path with a floor, because a stake that small could never win a
block by itself.

You therefore do not bond first and delegate second. One call does both:

```
sequentia-cli delegatestake "<signer pubkey>" 150   # bond 150 SEQ and lend it
sequentia-cli delegatestake "<signer pubkey>"       # lend stake already bonded
sequentia-cli -named delegatestake signer="<signer pubkey>" amount=150 csv_seconds=1296000   # with the testnet's minimum time lock
```

Bonding with an amount uses the height form of the lock unless `csv_seconds`
names a time lock (at least the chain's minimum). On the desktop wallet the
Staking pool card's Delegate with an amount bonds with the minimum time lock,
and its confirmation, written from the two transactions built, names the
amount bonded and its key, how long it stays locked, what the record holds,
each fee, and that it sends two transactions: a small payment to the new
stake's own key, then the stake and its record together, which spend it.

The stake and the record go in one transaction, so the weight counts for the
pool from the block that confirms it. In a wallet it is one action on the Staking
tab: the desktop wallet, the web wallet, Ambra on Android and Ambra for
Chromium. The same card shows what the pool has committed to, warns when it
announces a change, and leaves in one action.

Pools are listed on the public board, not in the wallets: a wallet takes the
signer key of the pool you chose.

`delegatestake` funds the record from the wallet, as an unblinded output beside
the controller key's signed statement, which every record needs from the chain's
stake-authorization height (doc 04; `getrecordauthorization` signs one for a
transaction built by hand). Calling it again with a
different signer **re-points** the delegation: it spends the old record and
creates the new one in the *same* transaction. That is not an optimisation - two
loose transactions could be mined in an order that leaves two live records for
one controller, which invalidates the block carrying the second.

**Leaving.** The Staking tab's card, or:

```
sequentia-cli undelegatestake
```

Only the controller's key can spend the record, so leaving is unilateral: no
cooperation, no permission, no lock and no notice period. The weight counts for
the controller again the moment the reclaim confirms. This does **not** unstake;
the staked coins were never moved. Use `withdrawstake` for that.

**A stake that earns nothing.** A stake earns only while something signs
blocks with it. On a public-committee chain that means its key has a committee
signing key in force (`getstakerinfo true true` shows a `blspubkey`) or its
weight is delegated; elsewhere, that this node's producer holds its key or its
weight is delegated. A stake bonded by `delegatestake` with an amount carries no
signing key, so taking it back from its pool leaves it counting as stake and
earning nothing. The desktop wallet's Staking tab asks the owner of such a stake
what to do with it: once at start-up and once on opening the tab, as soon as the
node is synced and the wallet can read the stake's state, and never from a state
it could not read. With more than one wallet open, the question names the wallet
it is about, and its answers act on that wallet only. A stake that is delegated,
whose key signs, that is being withdrawn, that has a transaction of its own
still waiting to confirm, or that the wallet only watches is never asked about.
The question offers three answers and "Not now":

- **Delegate it**: `delegatestake <signer> null <stake key>`. The question
  suggests, smallest first, only a pool that is producing blocks, whose payout
  policy in force pays its members on the chain (split or lottery) and keeps
  less than all of it, that has announced no change of that policy, and that
  would hold less than a third of all stake with this stake added. Any other
  pool can still be chosen on the Staking pool card. Leaving a pool returns
  what the membership holds, less a network fee, and needs no one's
  permission.
- **Sign with it yourself**, for a stake at or above the minimum stake: this
  computer then has to stay on and connected. On a public-committee chain the
  wallet first adds the smallest amount that relays to the stake with its
  signing key, time-locked for the chain's minimum (`registerstake <stake key>
  <amount> null <minimum seconds>`); elsewhere nothing is sent.
  Then it starts block production for the key (`startstaking`). "Start
  producing blocks" is shown whenever a stake of the wallet could sign but does
  not, also while the node already produces with another key, and whenever a
  key has a signing key in force that this node does not sign with. On a
  public-committee chain it sets up each such stake behind its own
  confirmation, and a stake whose confirmation is cancelled is left out while
  the others start. An encrypted wallet asks for its passphrase for each
  set-up and once more to start; if starting fails or the passphrase is not
  given after the set-up was sent, the wallet says so, and the same button
  starts it.
- **Withdraw it**, when its lock has passed: `withdrawstake <stake key>`,
  everything of that key that can be withdrawn now. The confirmation says how
  long the coins then wait before they can be claimed: on the testnet,
  2,016 Bitcoin blocks, about two weeks.

Each answer is built first and shown in one confirmation, written from what
was built, and Yes sends exactly that, as everywhere on the tab. For Delegate,
the one thing read at Yes is that the pool still holds less than a third of
all stake once it has all the stake of the key (a membership lends whatever
the key holds); if not, nothing is sent and the tab says why.
Nothing happens without the click, and nothing is scheduled for later. "Not now"
is remembered for the stake it was given about, per chain, wallet and stake, in
the desktop wallet's settings; it no longer applies once that stake is delegated
or signs, or once the key is staked again. An answer that completed is not
needed again for the same stake: if that stake is idle later (its delegation
ended, say), it is asked about once more. A cancelled or failed answer is not
remembered, so the question comes back.

**What a pool is trusted for.** Blocks pay their fees to whoever produced them,
so a pool's honesty about the *reward* is the only thing at stake. An operator
commits to a payout policy on-chain, and a delegator checks it.

Operators do this from the desktop wallet's Staking tab, under **Run a staking
pool**, which offers the usual arrangements (share everything; share keeping 5%
or a custom cut; a lottery; pay one committed address; or a fully custom script)
and spells out what each means for the people delegating before anything is
signed. Running headless:

```
sequentia-cli -named announcepayout mode=split commission_bp=500   # operator: proportional shares, 5% commission
sequentia-cli listdelegations                             # delegator: where my weight is, and what is coming
```

- **split** - the pool's rewards accumulate in an on-chain pot, and anyone may
  broadcast the claim that distributes it: each delegator paid exactly its
  proportional share of every pot output it was eligible for, at its own
  controller key. The claim is fully determined by the UTXO set, so no payout
  depends on the operator staying interested. `commission_bp` is a bp/10000
  chance that a block pays the operator instead of the pot. One sharp edge:
  leaving the pool forfeits unclaimed accruals — run `claimpoolrewards` before
  you leave. Full mechanism: `split-payouts-design.md`.
- **lottery** - every coinbase must pay ONE delegator, drawn weighted by stake
  from a seed derived from Bitcoin's proof of work, so the draw cannot be
  biased. Each delegator earns its exact proportional share over time with no
  accounting at all, at the cost of rare lumpy payouts rather than smoothed
  income. `commission_bp` is the share of blocks the operator keeps.
- **direct** - every coinbase must pay a committed script. This stops a silent
  redirect; it does **not** make the chain check that the destination shares
  anything with delegators. Trust-minimised, not trustless. Committing a script
  of your own construction (the desktop wallet's "custom" preset) is this mode
  with your script in place of an address.
- **neither** - a producer that has announced nothing keeps everything it earns.
  That is the default, not an abuse, and every listing says so plainly.

A policy cannot bind until it has been announced for the chain's notice period
(`-pospayoutnotice`, ~1 day on the bundled chains). Announcing does not cancel an
earlier policy: the one in force at a height is the announced policy with the
greatest activation at or below it, so a pending change and the current rule
coexist until the switch.

**Watch the pool you are in.** The notice period is only worth what the delegator
notices, so the wait is surfaced rather than filed away. `listdelegations`
reports every announced-but-not-yet-binding change against your own stake, with
the blocks remaining and a warning; the desktop wallet's Staking tab shows the
same thing as a banner; and the public
[staking pool board](https://github.com/ConcatenaLabs/sequentia-pool-board)
pulls every pool's pending change to the top of its page. Because leaving is instant, seeing the notice is the whole
protection.

**What counts as a pool.** `listpools` lists a signer only once it has DECLARED
itself one by announcing a payout policy. That is the only deliberate, on-chain
opt-in there is, and it is what separates an operator soliciting delegations from
the many stakers who simply produce blocks for themselves. Anyone may delegate to
any signer, and consensus neither restricts that nor could; but a signer that has
never made a commitment is not running a pool, and listing it as one would put
words in its mouth. A policy that is announced and still serving its notice period
counts, because that is exactly what a new pool looks like while delegators decide.

Pass `include_undeclared` to see every signer with weight, each flagged
`declared`; pass an explicit `signer` to read one whether or not it has declared,
which is how a wallet describes the signer a stake is currently lent to.

**Monitoring a pool's actual work.** `listpools` reports `blocks_produced`
against `blocks_expected` over a recent window, and `last_block_height` and
`last_block_time` for the most recent block the signer produced in it (absent
when it produced none). A signer commanding a tenth of the network's weight
should produce about a tenth of the blocks; well under that means it is offline,
missing its slots or losing races, and its delegators are earning nothing for
the weight they lent it.

**One operator caveat.** The committee BLS key rides in a *staking* output, so an
operator with no stake of its own cannot register one. Fund a small stake output
of your own to carry the registration. Keeping a large vesting-locked tranche
BLS-less (leader-only) and registering the committee key on a separate small,
freely-spendable stake output is the general form of the same trick.

## 9. Long-range-attack defenses

Three complementary layers (see [`04-proof-of-stake.md`](04-proof-of-stake.md)):

- **Automatic checkpoint.** Nothing to configure. Once a block has been final on
  your node for 2,016 Bitcoin blocks (about two weeks), the node refuses every
  branch that leaves it out. `getcheckpointinfo` shows it under
  `auto_checkpoint`, with the height that comes next. A network divided for
  longer than that needs its operators: see
  [`04-proof-of-stake.md`](04-proof-of-stake.md) §8.
- **Dynamic Bitcoin checkpoints.** Anyone commits a block hash into the parent
  chain - `getcheckpointpayload` produces the OP_RETURN to embed. Once buried
  `-poscheckpointdepth` deep on the parent, nodes that already validated the
  block treat it as final and reject forks below it. `getcheckpointinfo` shows
  the checkpoints, the finality height and the configured pins. A checkpoint of
  a valid block that is not on this node's chain appears under `conflicts`: that
  is an alarm. One of a block the node does not know appears under `unverified`:
  most likely someone made it up. Compare the block at that height with other
  operators or an explorer if you are in doubt.
- **Configured static checkpoints.** For a node syncing from genesis, pin known
  heights so a long-range alternate history is refused before any block is
  downloaded:
  ```ini
  poscheckpoint=100000:<blockhash>
  poscheckpoint=200000:<blockhash>
  ```
  A block at a pinned height must carry the pinned hash; a peer feeding a bogus
  chain is rejected and disconnected. Publish these with each release.

## 10. Bundled tooling

| Tool | Purpose | Run |
|---|---|---|
| [`contrib/sequentia/bootstrap-autonomous-testnet.py`](../../contrib/sequentia/bootstrap-autonomous-testnet.py) | End-to-end bring-up of an autonomous committee network (founder → stake registration → autonomous quorum), on `chain=test` or a custom chain; `--public-committee --committee-cap 250` launches the public fixed-size committee (how the 2026-07-05 re-genesis was executed). | `python3 contrib/sequentia/bootstrap-autonomous-testnet.py --chain test --public-committee --nodes 5` |
| [`contrib/sequentia/bootstrap-committee.py`](../../contrib/sequentia/bootstrap-committee.py) | Stand up a small public PoS committee for a single operator on a fresh chain (creates N stakers, registers them, produces a first full-committee block). | `python3 contrib/sequentia/bootstrap-committee.py --founder-wif <WIF> --members 2` |
| [`contrib/sequentia/run-local-testnet.py`](../../contrib/sequentia/run-local-testnet.py) | Run a small local network for development. | `python3 contrib/sequentia/run-local-testnet.py` |
| [`contrib/sequentia/swap-demo.py`](../../contrib/sequentia/swap-demo.py) | Self-contained cross-chain BTC<->asset atomic-swap demonstration: spins up two local chains, runs the HTLC swap and the timeout-refund path, then cleans up. | `python3 contrib/sequentia/swap-demo.py` |
| [`contrib/price-server/`](../../contrib/price-server) | The price server: polls a market-data API, applies its admission rules and publishes the resulting fee whitelist at `/feewhitelist` (and `--publish-file`) for the nodes connected to it. | `python3 contrib/price-server/price_server.py --config config.json` |

## 11. Monitoring quick reference

| RPC | Tells you |
|---|---|
| `getanchorstatus` | current Bitcoin anchor and parent-connection health (`not_validated` at height 0 is normal) |
| `getposschedule` | next slot's seed, leader schedule, committee, and quorum |
| `getstakerinfo` | the active stake registry |
| `listpools` | the declared pools: weight commanded, who lent it, what each has committed to paying, the accrued pot of a `split` pool, announced changes still inside their notice window, and blocks produced against blocks owed. `include_undeclared` adds the stakers producing for themselves |
| `claimpoolrewards` | builds and broadcasts the claim that distributes a `split` pool's pot; anyone may run it, and the claimer keeps the bounded margin |
| `listdelegations` | where this wallet's stake signs, and any payout change a pool has announced against it but not yet bound (the delegator's watch) |
| `getdelegationinfo` / `getpayoutinfo` | the raw controller -> signer map, and every payout policy committed on-chain |
| `getcheckpointinfo` | checkpoints, finality height, conflict alarm, configured pins, automatic checkpoint |
| `getfeeacceptancepolicy` | the current fee-asset acceptance whitelist |

## 12. Launch checklist

Operational pointers, in launch order:

1. Agree the consensus block (§2) and distribute it version-pinned. Confirm
   every founding node prints the **same genesis hash** at first start.
2. Configure each node's parent (Bitcoin) connection (§6), including a
   TLS-terminating proxy if the endpoint is HTTPS. Verify `getanchorstatus`.
3. Bootstrap the committee (§7) and confirm full-committee blocks reach quorum.
4. Set fee-asset acceptance (§3): a hand-set whitelist and/or the price
   server. Verify with `getfeeacceptancepolicy`.
5. Publish initial checkpoints (§9) and put `poscheckpoint=` pins in the shared
   config for syncing nodes.

The division between what is a **governance** decision (genesis staker seed and
distribution, total SEQ supply, minimum stake, committee size, unbonding period,
slot interval, which parent chain to anchor to, published checkpoints) and what
is **engineering** here is set out in
[`06-tokenomics-and-launch.md`](06-tokenomics-and-launch.md). Once the
governance values are fixed and shared as the consensus config, every operator
derives the same genesis and the network is live.
