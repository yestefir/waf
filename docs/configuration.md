# Configuration reference

The engine reads one YAML file (default `waf.yml`).

```sh
waf --check waf.yml   # validate settings and rules without opening listeners
waf waf.yml           # start
```

- `${NAME}` is replaced with the environment variable `NAME`. A missing variable
  stops startup.
- Unknown keys are rejected.
- Relative paths are resolved against the directory of the configuration file.
- [`apps/engine/waf.yml.example`](../apps/engine/waf.yml.example) is a complete
  starting point.

## Top level

| Key | Default | Description |
|---|---|---|
| `sites` | required | [Sites](#sites) to protect; at least one |
| `mode` | `block` | `block` or `monitor`; sites can [override it](multi-site.md#observe-a-new-site-first) |
| `rules_dir` | none | Directory with the [rule files](rules.md) |
| `allow_empty_rules` | `false` | Allow a site with no active request or response rule |
| `rule_reload_interval_seconds` | `30` | Rule file reload interval; `0` disables it |
| `rules` | `{}` | Map of category name to `true` or `false` |
| `exclusions` | `[]` | [Rule exclusions](rules.md#exclusions) |
| `paths` | see [Paths](#paths) | Path-specific behaviour |
| `trusted_domains` | `[]` | Additional origins accepted on shielded paths |
| `skip_paths` | static assets | Regular expressions for the [static quota](rate-limiting.md#static-assets) |
| `trusted_proxies` | `[]` | Networks of reverse proxies directly in front of the WAF |
| `cloudflare_proxies` | `[]` | Cloudflare peers that connect directly to the WAF |
| `metrics_listen` | unset | Loopback address for [ingress metrics](operations.md#metrics) |
| `pages_dir` | unset | Root of the [per-host page directories](multi-site.md#pages-by-host-name): `<pages_dir>/<host>/challenge` and `<host>/maintenance` |
| `managed_dir` | `managed` beside this file | Where [drafts, published sites and their history](site-settings.md) are kept; must be writable |

Other sections: [`limits`](#limits), [`timeouts`](#timeouts),
[`upstream_pool`](#upstream-pool), [`tls`](#tls), [`data_api`](#management-api),
[`log`](#logging), [`postgres`](#postgresql), [`redis`](#redis-state-store),
[`rate_limit`](#rate-limit), [`ip_filter`](#ip-filter),
[`reputation`](#reputation), [`crawler`](#crawler),
[`geoip`](#geoip), [`identity`](#identity), [`maintenance`](#maintenance),
[`challenge`](#challenge).

## Sites

| Key | Default | Description |
|---|---|---|
| `name` | required | Unique site name used in events and quotas |
| `listen` | required | Listen address, for example `0.0.0.0:8080`; sites may share one |
| `upstream` | required | `http` or `https` URL without credentials, query or fragment |
| `mode` | global `mode` | `block` or `monitor` for this site |
| `hosts` | `[]` | Host names routed to this site. A site without hosts accepts any host |
| `allowed_methods` | `GET, HEAD, POST, PUT, PATCH, DELETE, OPTIONS` | Extension methods such as `PROPFIND` must be listed. `CONNECT`, `TRACE` and `TRACK` are always refused |
| `allowed_paths` | unset | Regular expressions; when set, other paths return `404` |
| `rules_overlay_dir` | unset | Extra [rules for this site](rules.md#site-overlays) |
| `rule_packs` | Automatic | Explicit list of framework rule packs. An empty list uses only general rules |
| `nextjs.image_hosts` | `nextjs_image_hosts` or `[]` | Remote hosts the active Next.js pack allows for image optimization |
| `nextjs.max_action_bytes` | Site or global `max_action_bytes` | Action size limit when the Next.js pack is active |
| `ws_upstream` | unset | Separate upstream for socket routes |
| `ws_routes` | `/socket.io` when `ws_upstream` is set | List of `{path, strip_prefix}` |
| `max_body_bytes`, `max_action_bytes`, `max_upload_bytes`, `max_chunk_bytes`, `chunk_paths` | from `limits` | Per-site body limits |
| `max_concurrent_requests` | unset | Per-site concurrency limit |
| `challenge` | `false` | Challenge all traffic of this site (requires `challenge.enabled`) |
| `identity` | unset | Per-site switch for the [identity header](api/upstream-integration.md#signed-client-identity-x-waf-client) |

## Paths

Each entry is a list of regular expressions matched against the request path.

| Key | Default | Effect |
|---|---|---|
| `paths.private` | `^/v1/` | Excluded from crawler read exemptions |
| `paths.static_paths` | `^/_next/static/`, `^/favicon\.ico$` | Static resources, exempt from the challenge when `challenge.exempt_paths` is unset |
| `paths.shielded` | none | [Cross-site protection](protection.md#shielded-paths) |
| `paths.no_inspect` | none | Responses are not inspected |
| `paths.xml_body` | none | Body is inspected as XML whatever its `Content-Type` says |
| `paths.multipart_body` | none | Route accepts multipart only |

## Limits

| Key | Default | Description |
|---|---|---|
| `max_connections` | `2048` | Open connections across all listeners; further connections are not accepted |
| `max_concurrent_requests` | `1024` | Requests in progress across all listeners; excess requests get `503` with `Retry-After` |
| `max_header_bytes` | `65536` | Request header size (`431`) |
| `max_url_length` | `16384` | Request URL length (`414`) |
| `max_body_bytes` | `1048576` | Ordinary request body (`413`) |
| `max_action_bytes` | `1048576` | `Next-Action` request body |
| `max_upload_bytes` | `536870912` | Multipart upload |
| `max_chunk_bytes` | `67108864` | Chunk upload |
| `chunk_paths` | `upload/chunk`, `chunked/chunk` | Paths treated as chunk uploads |
| `request_inspection_bytes` | `1048576` | Request inspection budget |
| `response_inspection_bytes` | `524288` | Response inspection budget, and the record size of streaming responses |
| `max_inspection_memory_bytes` | `67108864` | Memory shared by all inspections in the process |
| `max_request_spool_bytes` | `2147483648` | Disk space shared by temporary request files |

See [Inspection memory](protection.md#inspection-memory).

## Timeouts

| Key | Default | Description |
|---|---|---|
| `timeouts.read_header_seconds` | `10` | HTTP/1.1 header completion; while waiting for the next request the smaller of this and `idle_seconds` applies |
| `timeouts.read_seconds` | 60 s | Transfer of an ordinary client body; `0` disables |
| `timeouts.request_body_seconds` | `10` | Request body read, and the wait for response inspection memory |
| `timeouts.write_seconds` | `60` | Client socket writes that make no progress; `0` disables. Idle SSE and WebSocket connections are not affected |
| `timeouts.idle_seconds` | `120` | Idle connections, including HTTP/2 connections without a first request |
| `timeouts.upstream_seconds` | `30` | Fallback response header budget |
| `timeouts.upload_seconds` | `900` | Multipart, chunk upload and recognized `POST` upload routes; `0` disables |
| `timeouts.shutdown_seconds` | `30` | Grace period for requests in progress at shutdown |
| `timeouts.tls_handshake_seconds` | `10` | TLS handshake |

## Upstream pool

All sites and listeners of one process share the connection pool.

| Key | Default | Description |
|---|---|---|
| `upstream_pool.max_idle_conns` | `1024` | Idle connection budget, split evenly between upstream origins |
| `upstream_pool.max_idle_conns_per_host` | `256` | Per-origin cap on idle connections |
| `upstream_pool.max_in_flight_per_origin` | `0` (off) | Concurrent HTTP requests and WebSocket tunnels per origin, including HTTP/2 streams; `503` when full |
| `upstream_pool.idle_conn_seconds` | `timeouts.idle_seconds` | Idle connection lifetime |
| `upstream_pool.dial_timeout_seconds` | `5` | Connection setup |
| `upstream_pool.response_header_seconds` | `timeouts.upstream_seconds` | Response header budget; also limits reading an inspected response body and the wait for the next record of a stream. `0` disables |

The response header budget starts when the last bytes of the request body are
handed to the HTTP transport. Choosing the upload budget does not change body
size limits. If a request stream is cut, the upstream may already have received
part of the declared length.

## TLS

| Key | Default | Description |
|---|---|---|
| `tls.enabled` | `false` | Serve HTTPS on every listener, including the management API |
| `tls.cert_file` | | PEM certificate chain |
| `tls.key_file` | | PEM private key |

Set `sites[].tls.mode` to `http`, `automatic` or `manual` to select how visitors
connect to an individual site. Sites on a shared listener must all use HTTP or
all use HTTPS. Automatic and manual HTTPS sites can share an HTTPS listener.
Webxtra selects the certificate by the requested TLS server name (SNI).

For a manual certificate, specify both PEM paths on the site:

```yaml
tls:
  mode: manual
  cert_file: certs/shop/fullchain.pem
  key_file: certs/shop/privkey.pem
```

These paths refer to files on the Webxtra server and are relative to `waf.yml`
unless absolute. The certificate must cover the site's configured hostnames.
Leave both paths empty to use the enabled global TLS certificate. Sites without
a TLS setting inherit the global mode. In the console, the **SSL/TLS** tab shows
the published site's certificate status, expiry time and latest ACME error.
Publish again after replacing a site's manual PEM files to load the new pair on
the existing HTTPS listener. Changing between HTTP and HTTPS on a bound address
and adding a new listener require a restart.

### Automatic HTTPS with Let's Encrypt

Set `tls.mode: automatic` on each site that should obtain and renew its own
certificates. The earlier `automatic_https: true` setting continues to work on
sites without an explicit `tls` setting. Webxtra requests a certificate for each
explicit DNS name in `hosts`. IP addresses, wildcard names and hostless sites
cannot use this mode.

```yaml
sites:
  - name: shop
    listen: "0.0.0.0:443"
    hosts: ["shop.example.com", "www.shop.example.com"]
    upstream: "http://127.0.0.1:3000"
    tls: {mode: automatic}

acme:
  email: "admin@example.com"
  accept_terms: true
  state_dir: "/var/lib/waf/acme"
  http_listen: "0.0.0.0:80"
  staging: false
```

Point each hostname's DNS records to this server and make public ports 80 and
443 reachable. Webxtra uses a dedicated HTTP listener for HTTP-01. It answers
active validation requests and redirects other GET and HEAD requests for sites
with a valid certificate to HTTPS. Before issuance, HTTPS for that hostname
becomes available when the certificate is activated. Keep `state_dir` writable
by Webxtra, private to its service account and persistent across restarts. A
relative state directory is resolved beside `waf.yml`.

Use `staging: true` to try the public validation flow before requesting a trusted
certificate. Staging and production use separate storage and accounts. Staging
certificates are not trusted by browsers. `accept_terms` confirms acceptance of
the [Let's Encrypt Subscriber Agreement](https://letsencrypt.org/repository/).

For Docker, you can listen on `0.0.0.0:8081` for HTTP and `0.0.0.0:8443` for
HTTPS inside the container and publish `80:8081` and `443:8443`. Persist the state
under `/var/lib/waf`. Automatic HTTPS manages the selected site listeners. The
global `tls` section still supplies manual TLS for the management API and other
listeners.

The engine serves a stored, valid certificate during renewal. New connections
receive the new certificate as soon as it has been validated and saved. Existing
TLS connections stay open. Check the WAF log for issuance and retry status.
In the console, choose **Otomatik HTTPS (Let’s Encrypt)** in the site's
**SSL/TLS** tab and publish its draft. Adding hostnames to an existing HTTPS
listener takes effect on publish. Server-level `acme` changes require a restart.

`--check` verifies that the certificate and key load and match. The WAF offers
HTTP/2 and HTTP/1.1; WebSocket tunnels use the HTTP/1.1 upgrade.

## Management API

| Key | Default | Description |
|---|---|---|
| `data_api.enabled` | `false` | Open the [management listener](api/management-api.md) |
| `data_api.listen` | `127.0.0.1:9090` | A non-loopback address requires TLS; it must not overlap a site listener |
| `data_api.access_key` | | 16 to 128 characters: letters, digits, `_`, `-` |
| `data_api.secret_key` | | 32 to 256 characters without whitespace |

## Logging

| Key | Default | Description |
|---|---|---|
| `log.file` | unset | Append events as JSON Lines |

Process logs go to standard error. `RUST_LOG` sets the filter (default
`waf=info`).

## PostgreSQL

| Key | Default | Description |
|---|---|---|
| `postgres.url` | empty (off) | Connection URL |
| `postgres.retention_days` | `90` | Event retention |
| `postgres.purge_interval_minutes` | `60` | Purge interval |
| `postgres.migrations_run` | `true` | Apply schema migrations at startup |
| `postgres.migrations_allow_drift` | `false` | Tolerate changed migration checksums |
| `postgres.migrations_table` | `waf_migrations` | Migration table name |
| `postgres.migrations_lock_timeout_seconds` | `60` | Migration lock wait |
| `postgres.migrations_timeout_seconds` | `600` | Migration time limit |

## Redis state store

Shared state for the browser challenge, management API replay protection,
adaptive difficulty and crawler quotas. Rate limit quotas are configured
separately under `rate_limit.redis`.

| Key | Default | Description |
|---|---|---|
| `redis.url` | empty (off) | `redis://` or `rediss://` URL |
| `redis.namespace` | `waf:module:` | Key prefix |
| `redis.timeout_ms` | `2000` | Operation timeout |

## Rate limit

| Key | Default | Description |
|---|---|---|
| `rate_limit.enabled` | `true` | |
| `rate_limit.requests_per_second` | `100` | Default profile refill rate |
| `rate_limit.burst` | `300` | Default profile bucket size |
| `rate_limit.ban_seconds` | `5` | Ban after the bucket is exhausted |
| `rate_limit.max_ban_seconds` | unset | Upper bound for escalating bans; unset keeps bans constant |
| `rate_limit.escalation_window_seconds` | `3600` | Window in which repeated violations escalate |
| `rate_limit.profiles` | `[]` | Ordered [profiles](rate-limiting.md#profiles) |
| `rate_limit.redis.url` | unset | Shared quota backend |
| `rate_limit.redis.namespace` | required with `redis` | Key prefix |
| `rate_limit.redis.timeout_ms` | `200` | Operation timeout |
| `rate_limit.redis.on_failure` | `unavailable` | `unavailable` or `local` |

## IP filter

| Key | Default | Description |
|---|---|---|
| `ip_filter.allow` | `[]` | Addresses and CIDR ranges that skip [client policies](client-policies.md#ip-allow-and-block-lists) |
| `ip_filter.block` | `[]` | Blocked addresses and ranges |
| `ip_filter.block_empty_user_agent` | `false` | |

## Reputation

Requires `postgres.url`.

| Key | Default | Range |
|---|---|---|
| `reputation.enabled` | `false` | |
| `reputation.auto_ban` | `true` | |
| `reputation.window_hours` | `24` | 1 to 8760 |
| `reputation.threshold` | `20` | at least 1 |
| `reputation.ban_hours` | `24` | 0 to 8760 |
| `reputation.scan_interval_seconds` | `30` | 1 to 86400 |
| `reputation.refresh_interval_seconds` | `15` | 1 to 86400 |

## Crawler

Durations use the form `{secs: 1, nanos: 500000000}`.

| Key | Default | Description |
|---|---|---|
| `crawler.enabled` | `false` | [Verify search crawlers](client-policies.md#crawler-verification) |
| `crawler.verify_dns` | `true` | Reverse and forward DNS verification |
| `crawler.dns_timeout` | 1.5 s | |
| `crawler.dns_server` | system | Resolver socket address |
| `crawler.cache_ttl` | 1 hour | Verdict cache |
| `crawler.crawlers` | built in | Custom list of `{name, ua, domains}` |
| `crawler.verified_ranges` | `[]` | Additional trusted crawler networks |
| `crawler.allow_ai_crawlers` | `false` | Allow search-oriented AI bots to read public pages |
| `crawler.refresh_ranges` | `true` | Refresh published address ranges |
| `crawler.refresh_interval` | 6 hours | |

## GeoIP

When enabled, the resolved client address is **sent to the GeoIP service**.
Requires `WAF_SERVICE_API_KEY` (32 to 1024 bytes).

| Key | Default |
|---|---|
| `geoip.enabled` | `false` |
| `geoip.api_url` | `https://api.yestefir.com/v1/geoip` |
| `geoip.timeout_ms` | `1500` |
| `geoip.cache_ttl_seconds` | `600` |
| `geoip.cache_entries` | `10000` |

## Identity

| Key | Default | Description |
|---|---|---|
| `identity.enabled` | `false` | Send the signed `X-WAF-Client` header upstream |
| `identity.dependency_errors` | `omit` | `omit` signs without the missing data; `fail` returns `503` |
| `identity.link_trust_hours` | `0` (off) | 1 to 720; requires `data_api`, `postgres` and `WAF_CALLBACK_TOKEN` |

## Maintenance

| Key | Default | Description |
|---|---|---|
| `maintenance.enabled` | `false` | Make [maintenance mode](client-policies.md#maintenance-mode) available |
| `maintenance.pages_dir` | `pages` if it holds an `index.html` | [Page files](multi-site.md#site-pages); missing files come from the built-in page |
| `maintenance.sites.<site>.pages_dir` | unset | Page files of one site |
| `maintenance.sites.<site>.enabled` | `true` | `false` keeps the site online during maintenance |
| `maintenance.redis_url` | empty | Share state between replicas |
| `maintenance.state_key` | `waf:maintenance:state` | |
| `maintenance.version_key` | `waf:maintenance:version` | |
| `maintenance.auth_url` | unset | Session introspection endpoint |
| `maintenance.auth_origin` | unset | `Origin` sent to that endpoint |
| `maintenance.proxy_token_header` | `X-WAF-Proxy-Token` | |
| `maintenance.access_cookie` | `access_token` | Session cookie name |
| `maintenance.logout_path` | `/auth/logout` | |
| `maintenance.turnstile_site_key` | empty | Passed to the login template |
| `maintenance.login_pages` | `^/auth/login$` | Pages that stay reachable |
| `maintenance.auth_paths` | login, refresh, logout and two-factor routes under `/auth/` | API routes that stay reachable |
| `maintenance.static_paths` | none | Additional static routes |

## Challenge

Requires `WAF_CHALLENGE_SECRET` (at least 32 bytes). See
[Browser challenge](challenge.md).

| Key | Default | Description |
|---|---|---|
| `challenge.enabled` | `false` | |
| `challenge.pages_dir` | `pages/challenge` if it holds an `index.html` | [Page files](multi-site.md#site-pages); missing files come from the built-in page |
| `challenge.always_challenge` | `true` | Challenge all eligible `GET` requests |
| `challenge.mode` | `pow` | `pow` or `interactive` |
| `challenge.difficulty` | `15` | Leading zero bits, 1 to 20 |
| `challenge.ttl_seconds` | `86400` | Clearance cookie lifetime |
| `challenge.trust_seconds` | `1800` | Lifetime of the server-side grant for the address after a proof |
| `challenge.exempt_paths` | [defaults](challenge.md#exempt-paths) | Replaces the default list |
| `challenge.sites.<site>` | `{}` | `enabled`, `always_challenge`, `exempt_paths`, `pages_dir` per site |
| `challenge.site_overrides_file` | `site-overrides.json` | Runtime overrides when Redis is off |
| `challenge.allow_local_replay_storage` | `false` | Allow running without Redis (single process only) |
| `challenge.max_replay_entries` | `100000` | |
| `challenge.risk.enabled` | `true` | Raise difficulty for risky clients |
| `challenge.risk.risky_ttl_seconds` | `900` | Clearance lifetime after a risky proof |
| `challenge.risk.clean_difficulty_cap` | unset | Difficulty cap for clean clients |
| `challenge.risk.reputation_url` | empty | External reputation service |
| `challenge.risk.timeout_ms` | `500` | |
| `challenge.risk.cache_seconds` | `300` | |
| `challenge.risk.fail_mode` | `challenge` | `challenge` or `allow` |
| `challenge.adaptive.enabled` | `false` | Adaptive difficulty |
| `challenge.adaptive.window_seconds` | `60` | |
| `challenge.adaptive.cooldown_seconds` | `180` | |
| `challenge.adaptive.eval_interval_ms` | `100` | |
| `challenge.adaptive.blocked_thresholds` | `[20, 100, 500]` | |
| `challenge.adaptive.offender_thresholds` | `[5, 20, 100]` | |
| `challenge.adaptive.blocked_ratio` | `[0.1, 0.25, 0.5]` | |
| `challenge.adaptive.rps_multipliers` | `[3, 6, 12]` | |
| `challenge.adaptive.min_baseline_rps` | `20` | |
| `challenge.adaptive.difficulties` | `[9, 13, 17]` | |
| `challenge.adaptive.exempt_known` | `true` | Skip the page for known visitors while the level is raised |
| `challenge.adaptive.exempt_known_static` | `false` | Skip it at the normal level too |
| `challenge.adaptive.known_min_age_seconds` | `600` | |
| `challenge.adaptive.known_min_requests` | `10` | |
| `challenge.adaptive.known_min_slots` | `3` | Distinct five-minute activity slots |
| `challenge.adaptive.known_active_seconds` | `259200` | |
| `challenge.adaptive.strike_ttl_seconds` | `21600` | How long a block counts against a visitor |
| `challenge.adaptive.max_known_visitors` | `300000` | |

## Environment variables

| Variable | Used for |
|---|---|
| `WAF_CHALLENGE_SECRET` | Signing challenge tokens and clearance cookies |
| `WAF_CHALLENGE_REPUTATION_URL`, `WAF_CHALLENGE_REPUTATION_TOKEN` | External challenge reputation service |
| `WAF_ASSERTION_SECRET` | Signing `X-WAF-Client` (at least 32 characters) |
| `WAF_CALLBACK_TOKEN` | Required for identity linking; derives the signing key when `WAF_ASSERTION_SECRET` is empty. At least 32 bytes and different from the secret key |
| `WAF_SERVICE_API_KEY` | GeoIP service key |
| `WAF_MAINTENANCE_AUTH_TOKEN`, `WAF_MAINTENANCE_PROXY_TOKEN` | Maintenance session introspection |
| `WAF_TURNSTILE_SITE_KEY` | Overrides `maintenance.turnstile_site_key` |
| `RUST_LOG` | Log filter |

Any other variable you reference as `${NAME}` in the file must also be set.

## Migrating a legacy `settings.yml`

```sh
waf --migrate-settings path/to/settings.yml path/to/waf.yml
waf --check path/to/waf.yml
```

Run the command from the working directory of the previous Go WAF. The converter
reads the process environment and `WAF_ENV_FILE` or `.env` with the same
precedence as the Go version. A relative `rules_dir` is resolved against the
source file; log and TLS paths against the old working directory. It stops if
the output file exists. Tokens and database URLs are written as environment
variable references, so provide those variables to the new service. If the Go
page directories cannot be found, set `WAF_CHALLENGE_PAGES_DIR` and
`WAF_MAINTENANCE_PAGES_DIR` to their full paths. Unrecognized fields are
listed in the error output without their values.
