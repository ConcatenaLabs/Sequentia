# Sequentia price server

A small, stdlib-only Python program that keeps Sequentia nodes' **fee
whitelists** up to date. A whitelist written by hand is static; one a node
reads from a price server is dynamic.

A price server takes what a **price feed API** reports, and filters and treats
it under its own configuration. Each poll it:

1. **discovers** the asset universe from the network's Asset Registry
   (ticker → asset id, issuer domain) — you never list assets by hand;
2. **fetches prices** for those assets from one price feed API;
3. applies your **admission rules** to decide which assets are allowed to pay
   transaction fees, and at what rate;
4. **publishes** the resulting list, the rates and when they were made and
   nothing else, at its `GET /feewhitelist` and in the file it writes with
   `--publish-file`.

A price server never writes to a node, and holds no node's login. A node reads
from it: started with `-feepriceserver=<address>` (or told
`setfeepriceserver "<address>"`), it asks for the published list at startup and
every minute and takes it as its whitelist. That is how a node uses its
operator's own price server (the desktop wallet's "Run my own price server"
connects the node to this server's `/feewhitelist` on the same machine), another
operator's, and the network's: every testnet node is connected by default to
`http://sequentiatestnet.com/feewhitelist`. One price server feeds every node
that connects to it.

Nothing goes from a price feed API to a node's whitelist without a price
server: a node refuses an answer that is not a price server's published list.
Stop the server and the whitelists of the nodes connected to it stop changing:
each keeps the last list it read, cached across its own restarts. Nothing here
touches consensus: it only decides which assets a node accepts fees in.

No dependencies — just Python 3. On `chain=test` and `chain=sequentia` the open fee market is always on; a custom chain needs `-con_any_asset_fees=1`.

## Quick start

```bash
python3 price_server.py --config config.json                 # poll forever
python3 price_server.py --config config.json --once          # one poll, print, exit
python3 price_server.py --config config.json --dry-run       # also log each round's list in full
python3 price_server.py --config config.json --ui-port 8089  # + web UI and /feewhitelist on http://127.0.0.1:8089
python3 price_server.py --config config.json --set-password  # set the admin password, then exit
python3 price_server.py --config config.json --publish-file /srv/feewhitelist/feewhitelist.json
                                                             # + publish the list as a file for a web server
```

Copy `config.example.json` to `config.json` as a starting point; its defaults
point at the public Sequentia testnet demo feed, so a fresh install works out
of the box. Then connect your node to it: `sequentia-cli setfeepriceserver
"http://127.0.0.1:8089/feewhitelist"`. From the desktop node GUI,
**Settings → Price server** does all of this: it launches the bundled copy with
a UI on localhost and connects the node to it, with no setup at all.

A configuration that names a node to write to (`node_rpc`, `node_rpcs`, or
`clear_whitelist_on_shutdown`, which older configurations carry) is refused at
startup with what to do instead: remove it and connect each node by address.

On its first round after a start the server publishes only once every asset can
be judged: `max_change_factor` compares with the previous round, which the
first round does not have, so that round seeds the comparison and publishes
nothing rather than a list missing those assets. A round that admits nothing
keeps the last list published, with the time it was made, so a stale list never
looks fresh.

## The web UI: one port, two audiences

### Admin area — `/admin`

Everything is configurable here; the config file never needs hand-editing.

| Tab | What it controls |
|---|---|
| **Status** | Live decisions per asset (price, market cap, volume, admitted/rejected **and why**), the last poll, and when the list nodes read was published. |
| **Market source** | The market-data API URL, its **quote currency** (see below), API format, the Asset Registry URL, the source **scope** and **manual prices** (see below), poll interval, publisher name. |
| **Admission rules** | The criteria (market cap, volume, price-jump, volatility, issuer allow-list), ALL/ANY combination, always-admit / always-reject exceptions. |
| **Publishing** | Where the list is published (`/feewhitelist` on this port, and the `--publish-file` if one is set) and the command that connects a node to it. Nodes read the list; this server writes to none and holds no node's login. |
| **Access** | The public toggles, the rate limit, the default table page size, and the admin password. |

The asset tables (public page and admin Status) are **sortable** — click any
column header — with a **text filter** and a **rows-per-page selector**, so
they stay usable with hundreds of assets. The default page size is
configurable (Access tab, `ui.page_size`; 0 = show all).

**How admin access works:**

- **No password set** → the admin area answers **only to direct requests from
  the same machine** (127.0.0.1 / ::1) and refuses (`403`) any request that
  carries `X-Forwarded-For`, `Forwarded` or `X-Real-IP`, since a proxy on the
  machine would otherwise make the whole world look local. This is the
  desktop-GUI flow: launch, browser opens, configure — zero setup. The server
  **refuses to bind** to a non-loopback address in this state
  (`--ui-allow-remote` overrides, at your own risk). Any other local user or
  process can reach a loopback port, so on a shared host set a password or use
  `--publish-only`.
- **No password and no terminal** (systemd, Docker, a supervisor) → `/admin`
  is **disabled** by default and a warning says so; `/feewhitelist` is still
  served. `--admin-local` opts in to the passwordless local admin (the desktop
  app passes it); `--set-password` enables it with a login.
- **`--publish-only`** (service mode) → `/admin` and every admin route answer
  `403` for everyone, password or not, loopback or not. Settings come from the
  config file alone.
- **Password set** → login is required from everywhere (localhost included).
  Sessions are cookies (HttpOnly, 12 h sliding); config writes are additionally
  protected by a same-origin check and a CSRF token that rotates on restart.
- Set or change the password from the **Access** tab, or from the CLI:
  `python3 price_server.py --config config.json --set-password`
  (restart the server afterwards). The config stores only a PBKDF2 hash
  (`pbkdf2$200000$salt$hash`), never the password.

### Public area — off by default, per-toggle in the Access tab

| Toggle | What it opens |
|---|---|
| **Public read-only price page** | `GET /` (and `/public`) — a human-readable page: every asset's price, market cap, volume and admission decision with its reason. Never shows the config or your nodes. |
| **Public JSON API** | `GET /api/prices` and `GET /api/whitelist` (below). |

Both default to **off**: a fresh install exposes nothing. Turn them on to let
anyone who can reach the port consult your prices — including other operators
who want to use your server as *their* market source.

## JSON API

No authentication needed once enabled (it is public by definition). Disabled
endpoints answer `403 {"error": "disabled by the operator"}`.

### `GET /api/prices`

Every asset keyed by ticker, in the **Sequentia combined format** — exactly
what the *Market source* tab of any price server expects. So chaining servers
is one config field: point your `source.url` at another operator's
`/api/prices` and you consume their prices with your own admission rules.

```json
{
  "SEQ":  {"price": 0.0471, "market_cap": 4520800274.4, "volume_24h": 382294309.1},
  "USDX": {"price": 1.0545, "market_cap": 3000375933.4, "volume_24h": 18521685.6},
  "_meta": {"quote_currency": "USD", "updated": 1784034446.66,
            "publisher": "alberto-vps", "format": "sequentia"}
}
```

(`_meta` is informational; consumers of the Sequentia format ignore entries
without a `price` field.)

An entry carries the feed's `as_of` (the unix time of the reading) and its
`"static": true` mark when the feed gives them, unchanged, so a reader can tell
how old a price is from the reading itself rather than from this server's last
poll.

Each registry ticker that `feed_aliases` maps onto a feed key also appears under
its own ticker, with that entry's values (`USDC.E` beside `USDC`, `EURC.E` beside
`EURC`, `TSEQ` beside `SEQ`). A reader looks an asset up by its registry ticker
and keeps no alias table of its own. A ticker the feed already prices keeps its
own entry, and an alias whose target the feed does not carry adds nothing. An
added entry names its market key, `"alias_of": "USDC"`, so a reader that lists
the feed's markets (a choice of reference currency) can leave the aliases out.

The public testnet's feed, `http://sequentiatestnet.com/prices`, is this output
of the testnet's own price server. A price server that uses it as its market
source therefore finds the bridged and pegged assets under their registry
tickers too: with no `feed_aliases` it prices USDC.e, EURC.e, SBTC and tSEQ at
the markets the testnet maps them to (USDC, EURC, tBTC and SEQ), and with the
example configuration's aliases it reads the same entries under the market
symbols.

### `GET /feewhitelist`

The published list, the one a node connected to this server reads
(`-feepriceserver`): the rates and when they were made, nothing else. It is
served whatever the public API switch says, without the per-IP rate limit, and
answers 503 until the first list is made. A node takes the list whole or not at
all, and refuses one that is empty, dated ahead of its clock, or older than the
list it holds.

```json
{"updated": 1784034446.66, "rates": {"<asset-id-64-hex>": 5238188, "...": 100000000}}
```

### `GET /api/whitelist`

The operator's view: the published rates plus the per-asset decisions and the
frame they are stated in.

```json
{
  "updated": 1784034446.66,
  "quote_currency": "USD",
  "reference_unit": {"api_units_per_reference_unit": 1.0, "config_key": null,
                     "quote_currency": "USD",
                     "note": "a rate is one whole unit's value in reference units, scaled by 1e8 and by a further 10**(8 - the asset's decimals) so the node can value fees precision-blind (1e8 alone for an 8-decimal asset); one reference unit = 1 USD"},
  "rates":     {"<asset-id-64-hex>": 5238188, "...": 100000000},
  "decisions": [{"ticker": "SEQ", "id": "<asset-id>", "domain": "sequentia.io",
                 "price": 0.0524, "price_unit": "USD",
                 "rate": 5238188, "status": "admitted"}]
}
```

A rate is the value of **one whole unit of the asset, in reference units, scaled
by 1e8** (an asset with fewer than 8 decimals carries a further `10**(8 -
decimals)`, so the node can value fees precision-blind), so `rate / 1e8` is the
asset's price in reference units. `reference_unit` states that frame: the
conversion factor in force, the config key it came from (`null` when none is set,
so the default `1.0` applies) and the quote currency it converts from. Without
it, `quote_currency` alone would describe the rates only under the identity
factor. Every `decisions` entry carries the rate that was actually published,
so the two halves of the response never state different frames: the rates and the
decisions are always from one and the same completed poll. See
[Reference unit](#reference-unit).

`price_unit` names the unit of that row's `price`, which is not the same for
every row: a market price is quoted in `quote_currency`, while a manual price is
entered in reference units.

### Rate limiting

Public requests are limited **per client IP** — default **30 requests/minute**,
configurable in the Access tab (`ui.api_rate_limit_per_min`). Over the limit
the server answers `429` with a `Retry-After` header. Logged-in admins are
never limited. The limiter protects the host (typically a small VPS), not the
data — the data is public once you enable the toggles. Put a real reverse
proxy in front if you expect serious traffic.

## Quote currency

The **quote currency** is whatever currency the market-data API prices in,
normally plain **USD**. It does **not** need to exist as an on-chain asset. Set
it once in the Market source tab; every market price, market cap and volume the
server reads and displays is in that unit.

The rates this server publishes are in **reference units**, which the next section
defines. They coincide with the quote currency under the default conversion
factor of `1.0`, so most operators can read the two words as one thing. They part
company as soon as the factor is changed, or when an asset is priced by hand.

## Market-source scope & manual prices

By default the market source prices **every** asset discovered from the
registry. In the *Market source* tab you can scope it:

- **All assets** — the standard behaviour.
- **All except the listed ones** — the listed assets are not priced from the
  market source.
- **Only the listed ones** — everything else is not priced from it.

Entries match by registry ticker, feed key (alias) or 64-hex asset id.

An asset left **without a market price** — because it is out of scope, or the
feed simply doesn't quote it — can carry a **manual price**: a fixed value per
unit **in reference units** (e.g. `0.5` = 1 unit is worth 0.5 reference units).
A manually priced asset is admitted at that fixed rate, bypassing the market
criteria (the operator setting a price by hand *is* the decision), but an
**always-reject** exception still wins. Without a market price *and* without a
manual price, the asset is skipped (not whitelisted).

A manual price is published **exactly as entered**: the reference-unit
conversion factor (below) translates prices coming from the **API** only, so a
hand-entered value is never translated a second time.

## Reference unit

`api_units_per_reference_unit` (previously `reference_price_usd`, still read for
older configs) is a **conversion factor**: how many of the API's numeraire units
(`source.quote_currency`) make **one** reference unit. The default `1.0` is the
identity, adopting the API's numeraire as the reference unit.

The reference unit is **economically inert**. Every API price is translated by
the same factor, so every relative value survives untouched, and relative values
are the only thing the fee market acts on: dollars, euros or an entirely
invented unit produce identical ratios in the whitelist. Choosing the reference
unit changes what this server displays, not the economics. No asset is a
privileged 1:1 anchor; every asset, the Sequence token included, simply floats.

The one place the choice is load-bearing is a **manually priced** asset, whose
value the API does not supply. That value is entered in reference units, so its
relation to every other asset in the whitelist follows the translated frame
rather than the API's numeraire.

A factor is rejected (with a warning, falling back to `1.0`) if it is not a
positive number, or if it is so small that `factor * 1e8` rounds to zero, which
is anything at or below `5e-9`: such a factor cannot be applied to integer rates
at all, and accepting it would leave the server describing a frame its rates do
not carry.

### The reference unit is never a token

There is no mode in which the reference unit *is* an on-chain asset. An earlier
`reference_asset_label` key pinned a named token's rate to `1e8` and divided
every other rate by it; it was **removed**.

A reference unit that is a token stops being a denomination and becomes a
privileged asset wearing one: every other asset's rate turns into a quote against
that one token's fortunes, which is exactly the privileged-anchor concept the
abstract factor exists to remove. In Sequentia the Sequence token (ticker `SEQ`)
has equal standing with every issued asset, and that generalises: no asset is the
unit of account.

Want a unit that happens to equal one USDX today? Express it as a **factor**, not
as a name: set `api_units_per_reference_unit` to that token's price in the
market source's numeraire (`0.05` if the token is worth $0.05 and the source
quotes USD). Every **ratio** in the whitelist is then the one the old mode
produced, and the token floats again as soon as its price moves rather than being
pinned.

The **absolute** rates are not the old mode's, though, and the difference is the
asset denomination. The pinned mode divided every rate by the anchor's own scaled
rate, which carries the anchor's `10**(8 - precision)` term; a factor divides by
`round(factor * 1e8)`, which carries no precision term at all. So with an anchor
of precision `p` the converted map is `10**(8 - p)` times the pinned mode's, and
the anchor itself lands on `1e8 * 10**(8 - p)`:

| anchor precision | anchor's rate under the factor | whole map, versus the pinned mode |
|---|---|---|
| 8 (the common case) | `1e8` | unchanged |
| 2 (e.g. a cents-denominated token at 0.05) | `1e14` | `1e6` times larger |
| 0 | `1e16` | `1e8` times larger |

Only an 8-decimal anchor lands on `1e8`. The node values a fee as
`atoms * rate / 1e8`, so a uniformly larger map buys the same fee with
proportionally fewer atoms: after converting from a non-8-decimal anchor, rescale
any fee floor calibrated against the old rates by the same `10**(8 - p)`. Ratios
across assets are untouched either way, which is why this shifts the fee floor and
never the relative price of one asset against another.

A config that still sets `reference_asset_label` **refuses to start**, naming the
key and the factor to replace it with. Ignoring the key would be worse than
stopping: the whitelist would go out in a denomination the operator never chose,
and a fee denomination is not something to change behind their back.

## Admission rule engine

An asset is admitted to the whitelist if it passes the configured criteria,
combined per `require`:

- `"require": "all"` — every ticked criterion must pass (default).
- `"require": "any"` — at least one passes.

**Criteria (all optional — untick/omit to disable):**

| key | meaning |
|---|---|
| `min_market_cap` | reject below this market cap (in the quote currency) |
| `min_volume_24h` | reject below this 24h volume — a liquidity floor |
| `max_change_factor` | reject a single-poll price jump larger than this factor (guards against a bad print) |
| `max_volatility` | reject if the rolling stddev of log-returns over `volatility_window` polls exceeds this |
| `min_price` / `max_price` | sanity floor/cap on the unit price |
| `issuer_domains` | admit assets whose registry-verified issuer is in the list |

**Exceptions** (override the criteria; reject wins): `always_admit`,
`always_reject` — each a list of tickers or 64-hex asset ids.

Always-on sanity regardless of rules: a positive price is required, and a rate
that rounds to 0 or exceeds the node's parse limit is dropped per-asset (one
absurd quote can never poison the rest of the batch).

## Config schema (outline)

Everything below is editable from the UI; the UI reads and writes the same
file passed to `--config` (atomically). Download a backup any time from
**Access → Download the current config** — it includes the admin password
hash, keep it private.

```jsonc
{
  "poll_interval_secs": 60,
  "source_timeout": 15,
  "source_name": "my-price-server",        // publisher name shown on the public page / _meta

  "registry_url": "http://sequentiatestnet.com/registry/index.minimal.json",

  "source": {
    "url": "http://sequentiatestnet.com/prices", // or another operator's /api/prices
    "quote_currency": "USD",
    "format": "sequentia",                  // "custom" adds price_path / market_cap_path / volume_24h_path
    "mode": "all",                          // "all" | "except" | "only" (scope, see above)
    "assets": []                            // tickers/ids the mode refers to
  },

  "api_units_per_reference_unit": 1.0,      // reference unit as a FACTOR: API-numeraire units per reference unit
  "manual_prices": {},                      // {"TICKER": price-in-reference-units} for assets without a market source
  "feed_aliases": {"TSEQ": "SEQ"},          // registry ticker -> feed key, when they differ

  "default_thresholds": {"require": "all"}, // admission rules (see above)
  "exceptions": {"always_admit": [], "always_reject": []},

  "ui": {
    "public_status": false,                 // read-only price page at /
    "public_api": false,                    // /api/prices + /api/whitelist
    "api_rate_limit_per_min": 30,           // per client IP; admins exempt
    "page_size": 50,                        // default table rows per page (0 = all)
    "password_hash": ""                     // set via --set-password or the Access tab, never by hand
  }
}
```

## Publishing the whitelist for nodes that connect

`--publish-file <path>` writes the body of `GET /feewhitelist` to a file after
every round that makes a list, whole (a temporary file renamed over the old
one) and world-readable, so a web server can publish it without exposing this
server's own web UI. Nothing is written until a round has admitted at least one
asset. The
network's price server publishes its file this way at
`http://sequentiatestnet.com/feewhitelist`; a node connects to it with
`-feepriceserver=<that address>`.

Serve the file, never the admin UI: behind a reverse proxy every request comes
from the proxy's own address, so a UI with no password set would treat the
whole world as the local admin.

## Deploying on a server (systemd example)

```ini
[Unit]
Description=Sequentia price server
After=sequentia.service

[Service]
Type=simple
User=sequentia
ExecStart=/usr/bin/python3 /opt/sequentia/price-server/price_server.py \
    --config /data/price-server/config.json --ui-port 8090 --ui-host 0.0.0.0 --publish-only
Restart=on-failure
RestartSec=15
NoNewPrivileges=true
PrivateTmp=true

[Install]
WantedBy=multi-user.target
```

Order of operations for a public deployment:

1. create the config (start from `config.example.json`; `chmod 600` — it holds
   the admin password's hash);
2. set the public toggles in the config file (`ui.public_status`,
   `ui.public_api`); a service runs with `--publish-only`, so `/admin` is not
   served (to manage it through `/admin` instead, drop `--publish-only` and
   run `--set-password` first: the server refuses `--ui-host 0.0.0.0` without
   one);
3. start the service;
4. open the port on your firewall.

## Inspecting state on the node

```sh
sequentia-cli getfeeexchangerates            # the whitelist (asset -> rate)
sequentia-cli getfeeacceptancepolicy         # the whitelist as {asset: {rate}}
sequentia-cli getfeeassetinfo                # per asset: accepted here? on the registry? priced?
sequentia-cli getfeeassetinfo USDX           # ...for one asset
sequentia-cli getfeepriceserver              # connected to which price server? last list? last error?
sequentia-cli setfeepriceserver "http://127.0.0.1:8089/feewhitelist"   # connect to this server
sequentia-cli setfeeexchangerates '{...}'    # write the list by hand instead: static, saved to exchangerates.json
sequentia-cli setfeeexchangerates '{}'       # empty the whitelist by hand
```

`getfeeassetinfo` is the quickest way to see why a wallet refuses to pay in an
asset: `accepted` is this node's own answer, while `registry_listed` and
`market_price` are the two inputs *other* operators' price servers work from —
so an asset accepted here with neither of them is one this server admitted and
theirs will not.

## Windows installer bundle

The Windows installer ships this price server with a self-contained interpreter so
the node GUI's **Settings → Price server** launcher works with no Python
install. That interpreter (the official embeddable CPython) is **not** vendored
in git — run `./fetch-embeddable-python.sh` once before `make deploy` to
download and verify it into `./python/` (git-ignored). `price_server.py` is
stdlib-only, so the stock embeddable distribution suffices.

## Security model, in one table

| Surface | Who can reach it | Notes |
|---|---|---|
| `/admin` + all POSTs | Admin only | password (PBKDF2) + session cookie; same-origin + CSRF on writes; loopback-only (no forwarded requests) when no password is set; none with `--publish-only` |
| `/feewhitelist` | Everyone | the published list: rates and when they were made, nothing else |
| `/`, `/public` | Everyone, **if** `public_status` | read-only; never shows config |
| `/api/prices`, `/api/whitelist` | Everyone, **if** `public_api` | rate-limited per IP |
| Node logins | None held | a price server writes to no node; nodes read from it |
| Failed logins | — | logged with the client IP; each attempt costs a flat delay |

For wiring real market-data oracles (providers, keys, rate limits) and the
RFU/fudge reference-unit model, see `ORACLE-AND-REFERENCE-DESIGN.md`.
