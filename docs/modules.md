# Modular runtime

The single `waf` binary runs everything in one process. The modular runtime
splits protection stages into separate processes managed by `waf-core`. Most
installations should start with the single binary.

## Protocol

`waf::module` uses the same gRPC method as the previous Go SDK, with JSON inside
Protobuf `BytesValue`. Modules listen on a numeric loopback address and receive
the process token in `WAF_MODULE_TOKEN`. `--waf-describe` prints the manifest.
At startup the module directory comes from `WAF_MODULE_DIR` and connection
details are printed to standard output. A module's service endpoints become
ready after the configure and start RPCs.

## Building

```sh
cd apps/engine
# Standalone modules
cargo build --release --bin waf-client-ip --bin waf-request-limits \
  --bin waf-ip-filter --bin waf-rate-limit --bin waf-redis --bin waf-rule-engine
# Supervisor and proxy
cargo build --release --bin waf-core --bin waf
```

Place each standalone module in the `modules` directory as `<module>.exe` on
Windows or `<module>.module` on Linux, with its
`modules/<module>/config.default.yml`. On first start the SDK copies the template
when `config.yml` is missing.

For modular operation place the `waf` binary above the module directory as
`waf-modules.exe` (Windows) or `waf-modules` (Linux), and ship the `.module.json`
definition and `config.default.yml` template of every module you enable.
`waf --module <name> --waf-describe` prints a manifest.

## Supervisor

```sh
waf-core -config core.yml -check         # inspect executables and dependencies
waf-core -config core.yml -config-info   # show selected configuration paths
waf-core -config core.yml -init          # create missing configurations from templates
```

`enabled`, `disabled` and `process` use the Go core format. `.module.json`
definitions bound to the parent `waf-modules` binary are accepted.
[`config/core.default.yml`](../apps/engine/config/core.default.yml) selects the
proxy and the five required protection modules.

The core brings modules up in dependency order. If one exits or fails its health
check, the group is stopped in reverse order and restarted within the configured
limit. The proxy does not forward a request when a required RPC fails; if
inspection fails after body streaming has started, the upstream stream is cut.
`/__waf/ready` checks dependencies. The optional `WAF_MODULE_ADMIN_TOKEN` opens
the `/__waf/modules` status endpoint. Enable `redis` separately for shared
counters.

## Modules

| Module | Role |
|---|---|
| `client-ip` | `client-ip.resolve`, the same resolver as the main proxy |
| `request-limits` | `request-limits.check` for URL, header and declared body size; `request-limits.settings` returns inherited site settings; the proxy applies the concurrency quota |
| `ip-filter` | `ipfilter.inspect`: address and CIDR lists, User-Agent patterns, empty User-Agent and [GeoIP policies](client-policies.md#geoip-and-country-or-network-blocking) |
| `rate-limit` | Per site and address quota; atomic token bucket with `redis`; `rate-limit.status` counts failures |
| `redis` | Read, write, delete, atomic counters with TTL, conditional write and token bucket RPCs; connects to `WAF_REDIS_URL` |
| `rule-engine` | Request metadata and bounded body samples |
| `proxy` | HTTP proxy and protection pipeline |
| `maintenance` | Maintenance mode |
| `challenge`, `challenge-agear` | Browser challenge and adaptive difficulty |
| `crawler` | Bot verification |
| `reputation`, `postgres` | Ban management and storage |
| `geoip`, `identity` | Lookups and the signed identity header |
| `events`, `audit` | Event recording |
| `rest-api`, `admin` | [Management API](api/management-api.md#modular-runtime) |

### rate-limit

Profiles are configured in `modules/rate-limit/config.default.yml` with the same
fields as the [built-in profiles](rate-limiting.md#profiles), and
`redis_on_failure` (`unavailable` by default, or `local`). GET and HEAD static
paths in `skip_paths` receive four times the quota. The proxy forwards request
headers for profile matching only; this is not authentication. Without the Redis
module quotas are local. Shared quotas use the Redis server clock and an atomic
token bucket, so window boundaries do not double the quota. Bans apply to all
replicas and `Retry-After` shows the longer of the ban and the refill time. The
Redis result keeps the last 16 operations per key; an older retry may consume
quota again.

### rule-engine

`rules_dir` is relative to the module directory. `max_inspect_bytes` must be
between 32 KiB and 256 KiB; the lower bound prevents small windows from creating
thousands of RPCs. When a response sample exceeds the limit and a rule width is
unknown or long, the response is refused with `502`. `rules.reload` activates new
files after validating them.

### maintenance

Add `maintenance` to `enabled` in `core.yml` and ship
`modules/maintenance.module.json` with its template. Share state with
`WAF_REDIS_URL` and identical `state_key` and `version_key`. During a Redis outage
the last known state is kept; before the first read the proxy returns `503`.
`pages_dir` and `sites.<site>.{enabled,pages_dir}` work as in the
[built-in setting](client-policies.md#maintenance-mode); relative paths start at
the module directory. The module accepts a switch for any site name, because it
does not know the proxy's site list. Enable either this module or the built-in
maintenance setting.

### challenge and challenge-agear

Enable `challenge` in `core.yml` and set `WAF_CHALLENGE_SECRET`. The page is built
in; `pages_dir` and `sites.<site>.pages_dir` [replace it](multi-site.md#site-pages).
With the Redis module, replicas share nonces, risk, authorized addresses and site
settings. With `challenge-agear` enabled the challenge module shares decisions
and observations with it over RPC. The cookie lifetime is `ttl_seconds`. Go and
Rust challenge services use different token formats.

`challenge-agear` loads visitor history from PostgreSQL in pages in the
background and synchronizes changes between replicas. Without PostgreSQL it uses
in-memory observations. When a write with an unknown result is retried, only
timestamps and activity slots are sent again, so the clean request counter is not
doubled.

### crawler

Enable `crawler` in `core.yml`. The proxy's `bots` section selects the policy for
fake crawlers, AI crawlers and scrapers. An inconclusive DNS verification is
evaluated separately from blocking. If the verification RPC fails the proxy
returns `503`. `crawler_timeout` is at least two seconds by default; adjust it if
you change the DNS timeout. Maintenance and challenge exemptions are limited to
public `GET` and `HEAD` requests.

### reputation

Enable `reputation` and `postgres`. The proxy checks ban state before rules and
returns `503` when the lookup fails. With the local data API, `/v1/bans` uses the
same module. Automatic bans use addresses in PostgreSQL that reach the threshold
and were blocked by at least two rules.
