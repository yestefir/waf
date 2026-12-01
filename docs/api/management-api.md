# Management API

Base URL: the `data_api.listen` address (default `http://127.0.0.1:9090`; HTTPS
when `tls.enabled`). Every request must be [signed](README.md#authentication).

## Conventions

- Responses are JSON (`/metrics` is Prometheus text) with
  `Cache-Control: no-store`.
- Errors have the form `{"error": "<message>"}`. Some messages are currently in
  Turkish; they are quoted here as the API returns them.
- Paths containing `%`, `//`, `.` or `..` segments, or a trailing slash, get
  `400 invalid path`.
- Request bodies are JSON. Unknown fields are rejected.

| Status | Meaning |
|---|---|
| `400` | Invalid path, parameter or body |
| `401` | `unauthorized`, `expired signature` or `replayed request` |
| `404` | `not found` or `unknown maintenance site` |
| `405` | `method not allowed` |
| `408` | `request body timeout` |
| `409` | Stale maintenance version |
| `413` | `request body too large` |
| `503` | Feature not configured or a dependency unavailable |

## Endpoints

| Method and path | Purpose |
|---|---|
| [`GET /healthz`](#health-and-readiness) | Management process is up |
| [`GET /readyz`](#health-and-readiness) | Readiness |
| [`GET /v1/readyz`](#health-and-readiness) | Readiness with details |
| [`GET /v1/auth/verify`](#authentication-check) | Test credentials |
| [`GET /v1/stats`](#statistics-and-runtime) | Counters and summaries |
| [`GET /v1/runtime/status`](#statistics-and-runtime) | Mode and enabled features |
| [`GET /metrics`](#statistics-and-runtime) | Prometheus metrics |
| [`GET /v1/migrations`](#statistics-and-runtime) | Database migrations |
| [`GET /v1/events`](#events) | Recent events |
| [`GET /v1/history`](#events) | Event history |
| [`GET /v1/top-ips`](#events) | Most active offending addresses |
| [`GET /v1/rules`](#rules) | Category switches |
| [`GET /v1/rules/status`](#rules) | Loaded rule version |
| [`GET /v1/rate-limit`](#rate-limit) | Quota state |
| [`GET /v1/bans`](#bans) | Active bans |
| [`POST /v1/bans`](#bans) | Ban an address |
| [`DELETE /v1/bans`](#bans) | Remove a ban |
| [`GET /v1/challenge`](#challenge) | Challenge statistics |
| [`GET /v1/challenge/sites`](#challenge) | Per-site challenge state |
| [`PUT /internal/challenge/sites`](#challenge) | Switch a site |
| [`GET /v1/defense`](#challenge) | Adaptive defense state |
| [`GET /v1/maintenance`](#maintenance) | Global and site switches |
| [`PUT /internal/maintenance`](#maintenance) | Change maintenance state |
| [`POST /internal/identity/link`](#identity-link) | Vouch for a user's new address |
| [`GET /v1/config`](#site-settings) | Live sites and the draft |
| [`GET /v1/config/revisions`](#site-settings) | Published revisions |
| [`GET /v1/config/revision`](#site-settings) | One revision with its sites |
| [`GET /v1/config/pages`](#pages-in-the-draft) | Page files, published and in the draft |
| [`GET /v1/config/page`](#pages-in-the-draft) | One page file |
| [`PUT /internal/config/page`](#pages-in-the-draft) | Save a page file in the draft |
| [`DELETE /internal/config/page`](#pages-in-the-draft) | Remove a page file in the draft |
| [`POST /internal/config/validate`](#site-settings) | Check sites without saving |
| [`PUT /internal/config/draft`](#site-settings) | Save a draft |
| [`DELETE /internal/config/draft`](#site-settings) | Discard the draft |
| [`POST /internal/config/publish`](#site-settings) | Make the draft live |
| [`POST /internal/config/rollback`](#site-settings) | Publish an earlier revision again |

## Health and readiness

`GET /healthz`

```json
{"status": "ok"}
```

`GET /readyz` returns `200`, or `503` when not ready. The result is cached for one
second; a request arriving during a check gets
`503 readiness check in progress`.

```json
{"ready": true, "status": "ready"}
```

`GET /v1/readyz` adds each check:

```json
{
  "ready": true,
  "status": "ready",
  "checks": {
    "rules": "ok",
    "database": "ok",
    "redis": "ok",
    "maintenance": "ok",
    "rate_limit": "ok",
    "reputation": "ok",
    "challenge": "ok",
    "protection_modules": "disabled"
  },
  "rules": {"version": 1, "digest": "bcdeb67a…"}
}
```

A check is `ok`, `disabled`, `degraded`, `unavailable` or, for rules,
`not_ready`.

## Authentication check

`GET /v1/auth/verify`

```json
{
  "authenticated": true,
  "api_version": "v1",
  "access_key_id": "<access key>",
  "permissions": ["data.read", "bans.write"]
}
```

## Statistics and runtime

### `GET /v1/stats`

| Field | Description |
|---|---|
| `stats.total_requests`, `stats.total_events` | Counters |
| `stats.by_category` | Events per category |
| `mode` | `block` or `monitor` |
| `db` | PostgreSQL in use |
| `capabilities` | `database`, `reputation`, `challenge`, `maintenance` |
| `rate_limit` | Same object as [`/v1/rate-limit`](#rate-limit) |
| `rules` | Same object as [`/v1/rules/status`](#rules) |
| `log_dropped`, `log_write_errors` | Event log file counters |
| `db_written`, `db_dropped`, `db_write_errors`, `db_request_write_errors`, `db_request_dropped` | Present with PostgreSQL |

With PostgreSQL the counters cover all replicas. `503` when the database cannot
be read.

### `GET /v1/runtime/status`

```json
{
  "available": true,
  "mode": "block",
  "challenge_enabled": true,
  "rate_limit_enabled": true,
  "categories": {"sql_injection": true, "xss": true},
  "persistent": false,
  "version": 0,
  "applied_version": 0,
  "updated_at": null
}
```

Settings cannot be changed through the API; `persistent`, `version`,
`applied_version` and `updated_at` are placeholders.

### `GET /metrics`

```text
# TYPE waf_requests_total counter
waf_requests_total 12135
# TYPE waf_events_total counter
waf_events_total 129
# TYPE waf_events_by_category counter
waf_events_by_category{category="sql_injection"} 26
```

Metric families: `waf_requests_total`, `waf_events_total`,
`waf_events_by_category`, `waf_rule_reload_{attempts,successes,failures}_total`,
`waf_rule_snapshot_version`, `waf_rule_persistent_version`,
`waf_rule_{request,response}_count`,
`waf_rate_limit_{enabled,configurable,fallback,redis_errors}`,
`waf_event_log_{dropped,write_errors}_total` and, with PostgreSQL, `waf_db_*`.

### `GET /v1/migrations`

`{"enabled": false}` without PostgreSQL, otherwise:

```json
{
  "enabled": true,
  "status": {
    "table": "waf_migrations",
    "clean": true,
    "applied": [{"id": 1791326328638, "name": "InitialState", "applied_at": "2026-12-01T04:26:02Z"}],
    "pending": [],
    "drifted": [],
    "unknown": []
  }
}
```

## Events

### `GET /v1/events` and `GET /v1/history`

Both return the newest events first.

| Query | Description |
|---|---|
| `limit` | 1 to 1000, default 100 |
| `before_id` | Return events older than this id (pagination) |
| `site`, `category`, `severity`, `ip` | Exact filters |
| `ray` | 16 hexadecimal characters from `X-WAF-Ray` |

```json
[
  {
    "id": 3717,
    "time": "2026-12-01T08:33:23.929845Z",
    "site": "api",
    "ip": "172.31.77.1",
    "method": "GET",
    "path": "/search?q=%5BREDACTED%5D",
    "category": "sql_injection",
    "rule": "sqli-union-select",
    "severity": "high",
    "action": "blocked",
    "user_agent": "curl/8.19.0",
    "detail": "ray=f0bcef09d2b09209"
  }
]
```

To page, pass the smallest `id` you received as `before_id`. Without PostgreSQL
the latest 1000 events in memory are searched. If the database fails,
`/v1/events` answers `503` and `/v1/history` `500`.

### `GET /v1/top-ips`

Addresses with block or challenge events. Requires PostgreSQL; returns `[]`
without it.

| Query | Description |
|---|---|
| `hours` | Window, 1 to 8760, default 24 |
| `limit` | 1 to 200, default 20 |

```json
[
  {
    "ip": "172.31.77.1",
    "count": 5,
    "categories": ["data_leak", "sql_injection", "xss"],
    "sites": ["api"],
    "last_seen": "2026-12-01T08:33:23.929845Z"
  }
]
```

## Rules

### `GET /v1/rules`

```json
{"sql_injection": true, "xss": true, "ssrf": true}
```

### `GET /v1/rules/status`

```json
{
  "version": 1,
  "persistent_version": 1,
  "directory": "/opt/waf/rules",
  "loaded_at": "2026-12-01T08:32:57.571080004Z",
  "request_rules": 57,
  "response_rules": 7,
  "site_rules": {
    "web": {"request_rules": 57, "response_rules": 7, "enabled_request_rules": 57, "enabled_response_rules": 7}
  },
  "digest": "bcdeb67a…",
  "source_digest": "bcdeb67a…",
  "source_changed": false,
  "categories": {"sql_injection": true},
  "reload_attempts": 0,
  "reload_successes": 0,
  "reload_failures": 0,
  "rollback_available": false,
  "history_depth": 0,
  "history_persistent": true
}
```

`source_changed: true` means the local rule files differ from the active set; see
[rule versions](../rules.md#rule-versions-with-postgresql). There is no endpoint
to reload or roll back rules.

## Rate limit

`GET /v1/rate-limit`

```json
{
  "enabled": true,
  "configurable": true,
  "backend": "redis",
  "fallback": false,
  "redis_errors": 0,
  "profiles": [
    {"name": "login", "path": "^/login$", "methods": ["POST"], "navigation_only": false,
     "requests_per_second": 1.0, "burst": 5.0, "ban_seconds": 10},
    {"name": "default", "path": ".*", "methods": null, "navigation_only": false,
     "requests_per_second": 100.0, "burst": 300.0, "ban_seconds": 5}
  ],
  "skip_paths": ["^/_next/static/"],
  "active_bans": [
    {"site": "api", "ip": "172.31.77.1", "profile": "login", "until": "2026-12-01T08:34:02.809494018Z", "level": 1}
  ],
  "ban_scope": "observed_on_this_instance"
}
```

`active_bans` lists unexpired bans seen by this process only.

## Bans

Requires reputation (PostgreSQL); otherwise `503 reputation kapalı`
("reputation disabled").

### `GET /v1/bans`

```json
[
  {
    "ip": "203.0.113.10",
    "reason": "documentation example",
    "source": "manual",
    "created_at": "2026-12-01T08:33:24.731975Z",
    "expires_at": "2026-12-01T09:33:24.731665Z"
  }
]
```

`expires_at` is `null` for permanent bans.

### `POST /v1/bans`

| Field | Required | Description |
|---|---|---|
| `ip` | yes | IPv4 or IPv6 address (not a range) |
| `reason` | no | Default `manuel ban` ("manual ban") |
| `hours` | no | 0 to 8760; `0`, the default, is **permanent** |

```json
{"ip": "203.0.113.10", "reason": "credential stuffing", "hours": 24}
```

```json
{"status": "banned", "ip": "203.0.113.10"}
```

| Error message | Meaning |
|---|---|
| `ip gerekli` | Missing `ip`, invalid JSON or unknown field |
| `geçerli bir IP adresi gerekli` | Not a valid address |
| `süre 0 ile 8760 saat arasında olmalı` | `hours` out of range |

### `DELETE /v1/bans?ip=<address>`

```json
{"status": "unbanned", "ip": "203.0.113.10"}
```

The answer is the same when the address was not banned.

## Challenge

Statistics and site endpoints answer `503 challenge yapılandırılmamış`
("challenge not configured") when the challenge is disabled.

### `GET /v1/challenge`

```json
{
  "enabled": true,
  "pages_issued_total": 0,
  "verification_attempts_total": 0,
  "verified_total": 0,
  "rejected_total": {},
  "storage_errors_total": 0,
  "replay_entries": 0,
  "replay_capacity": 100000,
  "solve_duration_count": 0,
  "solve_duration_sum_seconds": 0.0,
  "solve_duration_buckets": [{"le": 0.1, "count": 0}, {"le": 0.5, "count": 0}]
}
```

### `GET /v1/challenge/sites`

Optional, repeatable `site` parameters (at most 64) add sites to the answer.

`GET /v1/challenge/sites?site=web`

```json
{
  "sites": {
    "api": {"configured": false, "enabled": false, "override": null},
    "web": {"configured": null, "enabled": true, "override": null}
  }
}
```

| Field | Description |
|---|---|
| `configured` | Value of `challenge.sites.<site>.enabled`; `null` when unset |
| `override` | Run-time override; `null` when none |
| `enabled` | Effective state |

The listing contains configured and overridden sites. The API does not check that
a requested name is a real site.

### `PUT /internal/challenge/sites`

Both fields are required. `null` removes the override.

```json
{"site": "web", "enabled": false}
```

```json
{"sites": {"web": {"configured": null, "enabled": false, "override": false}}}
```

Invalid input: `400 site ve enabled (true, false veya null) gerekli`.

### `GET /v1/defense`

```json
{
  "enabled": true,
  "store_enabled": true,
  "store_errors_total": 0,
  "known_visitors_tracked": 1,
  "sites": [
    {"site": "api", "level": "normal", "level_num": 0, "rps": 4.0, "baseline_rps": 20.0,
     "difficulty_floor": 0, "escalations_total": 0,
     "window_requests": 4, "window_blocked": 4, "window_offenders": 1}
  ]
}
```

Without adaptive difficulty: `{"enabled": false, ..., "sites": []}`.

## Maintenance

`503 maintenance state unavailable` when maintenance is not configured or the
switch cannot be read. There is a global switch and one per site; a site is in
maintenance when either is on.

### `GET /v1/maintenance`

The global switch and an overview of the sites:

```json
{
  "enabled": false,
  "version": 1796116976,
  "sites": {
    "blog": {"enabled": false, "version": 0, "managed": true, "active": false},
    "console": {"enabled": false, "version": 0, "managed": false, "active": false},
    "shop": {"enabled": true, "version": 1796116988, "managed": true, "active": true}
  }
}
```

| Field | Description |
|---|---|
| `enabled`, `version` | The switch |
| `managed` | `false` for sites excluded in the configuration |
| `active` | Whether the site's visitors currently get the maintenance response |

`GET /v1/maintenance?site=shop` returns only that switch:
`{"enabled": true, "version": 1796116988}`.

### `PUT /internal/maintenance`

| Field | Required | Description |
|---|---|---|
| `site` | no | Site to switch; omit it for the global switch |
| `enabled` | yes | |
| `version` | yes | Positive; a timestamp is convenient |

```json
{"site": "shop", "enabled": true, "version": 1796116988}
```

The response is the new switch: `{"enabled": true, "version": 1796116988}`.
Unknown fields are rejected, so a misspelled `site` cannot switch every site.

| Status | Message |
|---|---|
| `400` | `enabled ve pozitif version gerekli` (invalid body), `site is excluded from maintenance` |
| `404` | `unknown maintenance site` |
| `409` | `stale maintenance version`: older than the current version of that switch |

> `"enabled": true` takes the site, or all managed sites, out of service
> immediately.

## Site settings

Sites, their hosts, upstreams, modes, allowed methods and paths and limits can
be edited while the proxy runs. An edit is a **draft** first; it changes
nothing until it is **published**. Every publish becomes a numbered revision
that can be restored. See [Managing sites](../site-settings.md) for the
workflow, what applies immediately and what does not.

These endpoints answer `501` when the proxy runs on the
[modular runtime](../modules.md), which has no live settings yet.

### `GET /v1/config`

```json
{
  "source": "managed",
  "published": {"revision": 3, "updated_at": 1796156536, "note": "add shop", "sites": [ ... ]},
  "draft": {
    "base_revision": 3,
    "updated_at": 1796156600,
    "sites": [ ... ],
    "changes": [{"site": "shop", "kind": "changed", "fields": ["upstream"]}]
  },
  "pending_restart": []
}
```

- `source` is `file` until the first publish, then `managed`.
- `draft` is `null` when nothing is being edited. `changes` lists sites
  that are `added`, `removed` or `changed`, with the names of the changed settings.
- `pending_restart` lists listen addresses that no listener serves yet.
- `pages.enabled` is `true` when [`pages_dir`](../configuration.md) is set, and
  `draft.page_changes` lists [page files](#pages-in-the-draft) edited in the draft.

A site has the keys of a [site in the configuration file](../configuration.md#sites).

### `POST /internal/config/validate`

Checks sites with the rules used at startup and reports what would change.

```json
{"sites": [ ... ]}
```

```json
{"valid": true, "changes": [{"site": "shop", "kind": "added", "fields": []}]}
```

Invalid sites answer `422` with the reason, for example
`{"error": "duplicate or empty host \"shop.example.com\""}`.

### `PUT /internal/config/draft`

Saves the complete set of sites as the draft after validating it. It answers like
`GET /v1/config`. An invalid draft is refused with `422` and nothing is saved.

### `DELETE /internal/config/draft`

Discards the draft and answers like `GET /v1/config`.

### `POST /internal/config/publish`

```json
{"note": "add shop", "base_revision": 3}
```

`note` is optional (200 characters). `base_revision` is the revision the editor
saw; if the published settings moved since, the answer is `409`. Without a draft
the answer is `409` too. On success the new revision is live and the answer is
like `GET /v1/config`. A configuration the proxy cannot apply answers `500` and
leaves the live settings and the draft untouched.

### `GET /v1/config/revisions`

```json
{"revisions": [{"revision": 3, "updated_at": 1796156536, "note": "add shop", "sites": 2, "pages": 3}]}
```

Newest first. The last 100 revisions are kept.

### `GET /v1/config/revision?revision=<n>`

Returns `{revision, updated_at, note, sites, pages}`, where `pages` maps page paths to file text (absent when pages were not managed); `404` for an unknown revision.

### Pages in the draft

Challenge and maintenance [page files](../page-templates.md) are edited in the
same draft as the sites. Saving a file changes nothing that is live; **publish**
makes the sites and the pages live together, and a revision keeps both, so
rollback restores both. Requires [`pages_dir`](../configuration.md); without it
these calls answer `409`.

A page is addressed as `<host>/<challenge|maintenance>/<file>`, for example
`shop.example.com/maintenance/index.html`. The host is a lowercase host name or
`_default`; the file is one of `index.html`, `theme.css`, `vars.json`,
`src/styles.css`, `src/runtime.js`, `src/app.js` and, per kind, `src/pow.js`
(challenge) or `src/api.js` (maintenance). Files are limited to 256 KiB, a page
set to 256 files and 2 MiB.

`GET /v1/config/pages` answers
`{"published": [{"path", "size"}], "draft": [...] | null, "changes": [{"path", "kind"}]}`.
`draft` is `null` until a page is edited; `kind` is `added`, `removed` or `changed`.

`GET /v1/config/page?path=<path>[&source=published]` answers
`{"path", "source": "draft" | "published", "content"}`, taken from the draft when
pages were edited there.

`PUT /internal/config/page` with `{"path": "...", "content": "..."}` saves one
file in the draft. The first edit starts the page set from the live files. `index.html`
must parse as a Liquid template, `vars.json` must be a JSON object; otherwise `422`.
It answers like `GET /v1/config`, where `draft.page_changes` lists the edits.

`DELETE /internal/config/page?path=<path>` removes a file from the draft
(`404` if the draft does not have it).

Publishing writes the files below `pages_dir`, applies the settings and, if the
proxy cannot apply them, puts the previous files back. Other files in `pages_dir`
are left alone.

### `POST /internal/config/rollback`

```json
{"revision": 2}
```

Publishes the sites of that revision as a new revision (`Restored revision 2`).
An unknown revision answers `404`.

## Identity link

`POST /internal/identity/link` tells the WAF that a signed-in user moved to a new
address, which then gets a time-limited exemption from the browser challenge.
Requires `identity.link_trust_hours`; see
[upstream integration](upstream-integration.md#identity-links).

| Field | Required | Description |
|---|---|---|
| `account_ref` | yes | 1 to 128 characters: letters, digits, `_ - . :` |
| `new_ip` | yes | Public address |
| `old_ip` | no | Public address the user had before |

```json
{"account_ref": "user-1024", "new_ip": "198.51.100.20", "old_ip": "198.51.100.7"}
```

```json
{"vouched": true}
```

`vouched: false` means no trust was granted, for example because of an active ban
or a recent block.

| Status | Message |
|---|---|
| `400` | `account_ref and new_ip are required`, `new_ip must be a public IP address`, `old_ip must be a public IP address` |
| `503` | `identity linking is not enabled`, `waf data unavailable` |

## Modular runtime

In the [modular runtime](../modules.md) the `rest-api` and `admin` modules serve
the same paths with the same signature scheme. `HEAD` is treated as `GET`, and
`GET /__waf/modules` returns module status. An endpoint is available only when
the module behind it is enabled; request bodies are limited to 64 KiB.
