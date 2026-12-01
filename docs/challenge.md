# Browser challenge

The challenge makes a visitor's browser solve a proof of work before the request
reaches your application, and refuses clients that show signs of browser
automation.

## Requirements

- `WAF_CHALLENGE_SECRET`, at least 32 bytes, identical on all replicas.
- Redis (`redis.url`) so a proof cannot be reused across replicas. A single
  process may set `allow_local_replay_storage: true` instead; with several
  replicas that setting lets each replica accept the same token once.

The challenge page is built in; [change it](#custom-pages) globally or per site.

```yaml
challenge:
  enabled: true
  mode: pow            # or: interactive
  difficulty: 15
  ttl_seconds: 86400

redis:
  url: "${WAF_REDIS_URL}"
```

If a configured Redis is unreachable, proofs are rejected.

## Enable it in the Compose setup

The default Compose setup has no Redis, so the challenge is off. To turn it on:

1. Create `compose.override.yaml` next to `compose.yaml`:

   ```yaml
   services:
     redis:
       image: redis:7-alpine
       restart: unless-stopped
       command: [redis-server, --maxmemory-policy, noeviction]

     waf:
       depends_on: [redis]
   ```

2. Add `WAF_CHALLENGE_SECRET=<random value of 32 bytes or more>` to `.env`.
3. Append to `apps/engine/waf.compose.yml`, or to your own
   [`WAF_CONFIG`](multi-site.md#with-docker-compose) file:

   ```yaml
   redis:
     url: "redis://redis:6379/0"

   challenge:
     enabled: true
     sites:
       console:
         enabled: false
   ```

4. Rerun the setup script.

The `console` entry keeps the management console free of the challenge.

## When a request is challenged

All of these must hold:

- the WAF runs in `block` mode;
- the challenge is enabled for the site;
- the client address is not in `ip_filter.allow`;
- the request is a `GET` for a non-exempt path, **or** the path is
  [shielded](protection.md#shielded-paths);
- the current policy requires a proof (`always_challenge`, or a raised
  [adaptive level](#adaptive-difficulty)).

Verified search crawlers reading public pages are exempt.

A page request without a valid clearance receives the challenge page with status
`503` and the headers `x-waf-challenge: 1`, `x-waf-challenge-level` and
`x-waf-ray`. A shielded path answers `403` with `"reason": "path_shield"`
instead of a page.

> Because only `GET` requests (and shielded paths) are challenged, the challenge
> does not protect other methods. Use [rate limits](rate-limiting.md) and
> shielded paths for those.

### Exempt paths

Without `exempt_paths` these are exempt, together with `paths.static_paths` and
everything under `/__waf/`:

```text
^/_next/static/
\.(?:js|mjs|css|woff2?|ttf|otf|eot|png|jpe?g|gif|svg|webp|avif|ico|bmp|webmanifest)$
^/robots\.txt$
^/sitemap
^/\.well-known/
^/health$
^/(?:api/)?(?:auth/|search)
```

Note the last entry: authentication and search routes are exempt by default.
Setting `exempt_paths` replaces the list. `allowed_paths` does not disable the
challenge, and the verification endpoint stays reachable regardless of it.

### Per-site settings

`challenge.sites.<site>` accepts `enabled`, `always_challenge`, `exempt_paths`
and [`pages_dir`](multi-site.md#site-pages); omitted values come from the global
policy. A site list replaces
the global one, and `[]` removes all exemptions. The legacy
`sites[].challenge: true` turns `always_challenge` on when the site setting is
absent.

Sites can be switched at run time through the
[management API](api/management-api.md#challenge). Changes are shared through
Redis; a single process without Redis stores them in `site_overrides_file`.

## Proof

The page computes a nonce such that `SHA-256(token + ":" + nonce)` starts with
the required number of zero bits, then posts it to `/__waf/challenge`. On success
the WAF sets the `__waf_clearance` cookie (`HttpOnly`, `SameSite=Lax`). Proof and
cookie are bound to the site, host, scheme, client address and User-Agent. In
`interactive` mode, and for risky clients, the visitor also confirms with a
click.

## Automation blocking

On challenged requests:

- a `User-Agent` or `Sec-CH-UA` containing HeadlessChrome, Playwright,
  Puppeteer, PhantomJS or Selenium gets `403` with `"reason": "automation"`,
  even with a clearance cookie;
- the bundled page reports `navigator.webdriver`, attempts to hide it, headless
  browser traces and an emulated viewport. Such a client gets no clearance.

Crawler and scraper policies run first, so some automated clients are already
refused with `"reason": "ai_bots"` or by User-Agent rules.

**Limits.** This is a deterrent, not proof of a human:

- page signals are reported by the client. A browser started with the automation
  flag off and without an emulated viewport, a patched browser, or a script that
  builds its own proof can pass;
- exempt paths and requests that need no challenge are not checked;
- known visitors exempted by `adaptive.exempt_known` do not see the page and only
  get the header check. Set it to `false` for the strictest behaviour;
- a clearance solved in an ordinary browser may be reused by a script that
  presents the same address and User-Agent;
- your own end-to-end tests and monitoring are blocked too. Give them an allowed
  address or an exempt path.

## Risk

With `risk.enabled` the WAF weighs recent blocks, active PostgreSQL bans and an
optional reputation service. Clients rated `unknown`, `suspicious` or
`malicious` must complete an interactive proof with 1, 3 or 5 extra bits, and
the following clearance is limited to `risky_ttl_seconds`. An active ban or a
`malicious` rating cannot be bypassed with a clearance or a visitor exemption.

With `reputation_url` the resolved client address is sent to that service as the
`ip` query parameter. If it fails, `fail_mode: challenge` rates the client
`unknown`; `allow` keeps using local signals.

## Adaptive difficulty

`adaptive.enabled` watches a sliding traffic window per site and raises the level
and difficulty during attacks; the level drops one step per `cooldown_seconds`
once traffic calms. With Redis, counters and levels are shared between replicas;
if Redis then fails, requests that cannot complete the decision are not
forwarded. Without Redis every replica keeps its own window.

Known visitors are recognized by clean request count, distinct five-minute
activity slots, first seen time and recent blocks. PostgreSQL persists this
history; without it the history lives in process memory.

`GET /v1/defense` shows levels and counters.

## Statistics

`GET /v1/challenge` reports issued pages, attempts, successes, rejections by
reason and solve time buckets.

## Custom pages

A page directory (`challenge.pages_dir` or `challenge.sites.<site>.pages_dir`)
may contain `index.html`, `src/styles.css`, `theme.css`, `src/runtime.js`,
`src/pow.js` and `src/app.js`. Files you leave out come from the
[next level](multi-site.md#site-pages), ending with the built-in page.

The assembled page must stay under 256 KiB and contain `__WAF_TOKEN__`,
`__WAF_DIFFICULTY__`, `__WAF_MODE__` and `__WAF_TARGET__`; `__WAF_RAY__` and
`__WAF_RISK__` are optional. Markers for inlining are
`/* __INJECT_STYLE__ */` (style sheet and `theme.css`) and
`/* __INJECT_SCRIPT__ */` (the three scripts). The built-in scripts expect the
element ids of the built-in `index.html`.
