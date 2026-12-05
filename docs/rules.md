# Rules

Rules are YAML files in `rules_dir`. The defaults live in
[`apps/engine/rules`](../apps/engine/rules) and are copied to `/opt/waf/rules`
in the container image:

| File | `kind` | Applies to |
|---|---|---|
| `request.yaml` | `request` | Requests |
| `response.yaml` | `response` | Upstream responses |
| `user-agents.yaml` | `user_agents` | The `User-Agent` header |

## Format

```yaml
version: 1
kind: request

patterns:
  - name: internal-debug-parameter
    category: reconnaissance
    severity: medium
    description: Blocks the debug switch of the legacy application.
    targets: [query, body]
    pattern: '(?i)\bdebug_token='
```

| Field | Description |
|---|---|
| `name` | Unique rule name, reported in events |
| `category` | Category used for toggles and exclusions |
| `severity` | Free text such as `low`, `medium`, `high` or `critical` |
| `description` | Optional note (the default rules describe themselves in Turkish) |
| `targets` | Request rules: `path`, `query`, `headers`, `body`. Response rules: `body`, `headers`. Omitted means all |
| `pattern` | Regular expression with Go (RE2) syntax: no lookaround or backreferences |
| `min_status` | Response rules only: apply when the status is at least this value |

Prefer patterns with a bounded match width, for example `\w{1,64}` instead of
`\w+`. Unbounded rules force a full-body scan, and an unbounded response rule
blocks streaming responses; see
[Streaming responses](protection.md#streaming-responses).

## Categories

The default rules use these categories: `bad_user_agent`, `command_injection`,
`data_leak`, `deserialization`, `header_injection`, `ldap_injection`,
`path_traversal`, `protocol`, `prototype_pollution`, `reconnaissance`,
`sql_injection`, `ssrf`, `template_injection`, `xss`, `xxe`.

Disable a category for all sites:

```yaml
rules:
  template_injection: false
```

## Exclusions

An exclusion skips checks for matching paths. Narrow it as far as you can.

```yaml
exclusions:
  - path: '^/admin/query$'
    rules: [sqli-union-select]
    methods: [POST]
    targets: [body]
```

| Field | Description |
|---|---|
| `path` | Required regular expression on the decoded path |
| `rules` | Rule names to skip |
| `categories` | Categories to skip |
| `methods` | Limit to these HTTP methods |
| `targets` | Limit to `path`, `query`, `headers`, `body` |

An exclusion with neither `rules` nor `categories` skips **every** rule for the
path. Exclusions narrowed by method or target do not apply to response leak
rules.

For headers and bodies, the default null-byte rule treats Base64-decoded null
bytes as traversal indicators only in textual data. The rule continues to
check explicit percent-encoded null markers.

## Site overlays

`sites[].rules_overlay_dir` loads additional rule files for one site. An overlay
can disable base rules:

```yaml
version: 1
kind: request
disable: [sqli-comment-terminator]
patterns: []
```

Duplicate rule names and unknown names in `disable` are errors.

## Loading and reload

Rules are compiled at startup. An invalid file, a duplicate rule name or a
pattern that does not compile stops startup. Each site needs at least one active
request or response rule unless `allow_empty_rules: true`.

Every `rule_reload_interval_seconds` (30 by default, `0` disables) changed files
are validated for all sites and activated in one step. After an invalid change,
or a reload that would leave a site without rules, the last valid set stays
active.

## Rule versions with PostgreSQL

With PostgreSQL, replicas follow a shared active rule version. An empty database
is seeded from the local files. A later file change is published once validation
and the database transaction succeed; of concurrent changes to the same version,
the first successful publication wins. If the database is unreachable at startup
the local files are used; during an outage the last validated set stays active.
Base rule snapshots are stored in the JSON format of the previous Go version, and
the active snapshot plus up to five earlier ones are kept.

> **Upgrades:** at startup the stored snapshot takes precedence over the local
> files, so rule changes shipped with a new release are **not** activated.
> `GET /v1/rules/status` then reports `source_changed: true`. Check this field
> after every upgrade.
>
> Only a file change detected while the WAF is running publishes new rules.
> Restarting does not, there is no API for it, and nothing is published when the
> reload interval is `0`. Mount your own `rules_dir` and update its files after
> the WAF has started.

## Checking the active rules

- `GET /v1/rules` lists category switches.
- `GET /v1/rules/status` reports versions, digests, reload counters and per-site
  rule counts.

See the [management API](api/management-api.md#rules).
