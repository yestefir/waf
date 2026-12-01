# Client policies

## IP allow and block lists

```yaml
ip_filter:
  allow: ["198.51.100.10", "2001:db8::/32"]
  block: ["203.0.113.0/24"]
  block_empty_user_agent: true
```

The allow list has priority. Allowed addresses skip IP reputation, crawler
policy, rate limiting and the challenge; content inspection still applies.

## IP reputation and bans

Requires PostgreSQL.

```yaml
postgres:
  url: "${WAF_DB_URL}"
reputation:
  enabled: true
```

- Bans are managed through the [management API](api/management-api.md#bans); zero
  hours creates a permanent ban.
- Requests use a cache. Changes made on the same replica apply immediately; other
  replicas refresh every `refresh_interval_seconds`.
- During a database outage known bans stay active until they expire.
- Automatic bans apply to addresses that reach `threshold` blocked requests from
  at least two different rules within `window_hours`. Quota, limit and
  reputation blocks do not count. Manual bans are preserved.
- At most 100,000 bans can be active across all replicas. At capacity an existing
  ban can be updated but a new address is refused. Expired entries are removed in
  batches of up to 1,000. If the database already holds more than 100,000 active
  bans the service refuses to start instead of loading a partial list.
- Allowed addresses are exempt. Monitor mode records matches only.

## Crawler verification

With `crawler.enabled`, requests claiming to be a search engine are verified by
reverse DNS followed by a forward lookup that must return the client address.

- A definite mismatch is categorized as `fake_crawler`.
- A DNS timeout or error does not exempt the request from other WAF checks.
- `allow_ai_crawlers` permits only search-oriented AI bots to `GET` and `HEAD`
  public pages (not `paths.private` or `paths.shielded`). An address outside the
  provider's published list falls under the `ai_bots` policy.
- If refreshing a published list fails, the previous addresses are kept. A list
  is trusted for 48 hours. Sources must answer `200` directly; redirects are not
  followed.
- Crawler verification does not affect other rules.

On pages that require a challenge, social preview bots and permitted AI search
crawlers with a verified published address are exempt. Unverified ones get a
quota: 20 requests refilling at 0.5 per second for social previews, 60 requests
at 2 per second for AI search. When it is exhausted the exemption pauses for 30
seconds. Quotas are kept per site, bot type and address (/64 for IPv6) and shared
through `redis` when configured; if the quota store is unreachable, a request
waiting for the exemption gets `503`. Private and shielded paths and maintenance
mode cannot be passed by a bot claim or quota alone.

## GeoIP and country or network blocking

GeoIP lookups send the client address to the configured
[GeoIP service](configuration.md#geoip). Responses are cached per address within
time, entry and 64 MiB limits.

Country, ASN and hosting network blocking are available in the
[modular runtime](modules.md) through the `ip-filter` module:

```yaml
blocked_countries: ["CN", "RU"]
blocked_asns: [13335]
block_hosting: true
```

All are off by default. The allow list is applied first. With any GeoIP policy
enabled the resolver must start successfully, and a request whose required
country, ASN or network type is unavailable is refused with `503`; with
`block_hosting`, an `unknown` network class also gets `503`.

## Client identity

`identity.enabled` adds the signed `X-WAF-Client` header to upstream requests so
your application can trust the client address and its attributes. See
[upstream integration](api/upstream-integration.md).

## Maintenance mode

`maintenance.enabled` makes the mode available; every switch is **off** until
changed through the API. There is a global switch and one switch per site; a site
is in maintenance when either is on.

```text
GET /v1/maintenance
PUT /internal/maintenance   {"enabled": true, "version": 2}
PUT /internal/maintenance   {"site": "shop", "enabled": true, "version": 2}
```

`version` must be positive and is tracked per switch; an update with an older
version gets `409`. Sites listed with `enabled: false` stay online and cannot be
switched:

```yaml
maintenance:
  enabled: true
  sites:
    console:
      enabled: false
```

With `maintenance.redis_url`, replicas share the switches and see changes within
about a second, and they survive restarts. Without it they are held in memory and
**a restart reopens all sites**. In the URL, `dial_timeout` limits
connecting, including TLS and authentication, and `read_timeout` and
`write_timeout` limit later commands. During a Redis outage the last
known state applies; before the first state is read the proxy answers `503`.
Configure either the built-in maintenance setting or the maintenance module.

Login and session routes, static resources and public reads by verified crawlers
can pass the gate; traffic that passes still goes through the other WAF checks.
With `auth_url` the session cookie is verified by your introspection service,
authenticated with `WAF_MAINTENANCE_AUTH_TOKEN` and
`WAF_MAINTENANCE_PROXY_TOKEN`. Remote endpoints require HTTPS (HTTP only on
loopback), must answer `200` directly, and redirects are not followed.

API requests receive a JSON `503` containing the maintenance version. Browser
page loads receive the maintenance page.

### Pages

A simple page is built in. A page directory (`maintenance.pages_dir` or
`maintenance.sites.<site>.pages_dir`, see
[site pages](multi-site.md#site-pages)) may replace any of:

| File | Use |
|---|---|
| `index.html` | The page |
| `theme.css`, `src/styles.css` | Inlined at `/* __INJECT_STYLE__ */` |
| `src/runtime.js`, `src/api.js`, `src/app.js` | Inlined at `/* __INJECT_SCRIPT__ */`; all three are needed if the marker is present |
| `login.html` | Inserted at `__LOGIN_CONTENT__` for anonymous visitors; empty by default |
| `profile.html` | Inserted instead for signed-in users; `__AVATAR__`, `__USERNAME__`, `__LOGOUT_PATH__` |

`__TURNSTILE_SITE_KEY__` is replaced when present.
