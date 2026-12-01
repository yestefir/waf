# Rate limiting

Each client address has a token bucket per site. When it runs out, the client is
banned for `ban_seconds` and receives `429` with `Retry-After`. IPv6 clients are
grouped by /64. Rate limiting is enabled by default (100 requests per second,
burst 300).

## Profiles

`rate_limit.profiles` is ordered. The first matching profile applies; otherwise
the default quota applies.

```yaml
rate_limit:
  requests_per_second: 100
  burst: 300
  ban_seconds: 5
  max_ban_seconds: 300
  escalation_window_seconds: 3600
  profiles:
    - name: login
      path: '^/login$'
      methods: [POST]
      requests_per_second: 1
      burst: 5
      ban_seconds: 10
    - name: navigation
      path: '^/app/'
      methods: [GET]
      navigation_only: true
      requests_per_second: 20
      burst: 40
      ban_seconds: 5
```

| Field | Required | Description |
|---|---|---|
| `name` | yes | Reported in logs and status |
| `path` | yes | Regular expression on the path |
| `methods` | no | HTTP methods |
| `header` | no | Match requests carrying this header |
| `navigation_only` | no | Match page navigations only |
| `requests_per_second`, `burst`, `ban_seconds` | yes | Quota and ban |

`navigation_only` relies on the `Accept` and `Sec-Fetch-Dest` headers, which
clients control. It is not a security boundary: protect a sensitive path with a
profile that uses only `path` and `methods`.

## Bans

New violations within `escalation_window_seconds` double the ban up to
`max_ban_seconds`. Requests during an active ban do not extend it. Without
`max_ban_seconds` the ban stays constant. Logs show the matching profile and ban
level.

## Static assets

`GET` and `HEAD` requests that match no profile but match `skip_paths` use a
separate local static quota with four times the default rate and burst. The
default list covers `/_next/static/`, `/__nextjs`, `/favicon.ico` and common
asset extensions.

## Shared quotas with Redis

Without Redis each process keeps its own quotas. For several replicas:

```yaml
rate_limit:
  redis:
    url: "${WAF_REDIS_URL}"
    namespace: waf-production
    timeout_ms: 200
    on_failure: unavailable
```

- Replicas must share the same writable Redis endpoint, namespace, site names
  and profiles.
- Quotas use the Redis server clock and an atomic Lua operation.
- If Redis fails or times out, `on_failure: unavailable` (default) answers
  requests subject to the quota, and the readiness check, with `503`.
  `on_failure: local` continues with per-replica quotas and stays ready. The
  shared quota resumes when the connection returns. A decision sent before a
  timeout may still be applied in Redis later.
- One writable endpoint is supported; Redis Cluster routing and Sentinel
  discovery are not.
- If Redis evicts a quota key before it expires, that bucket resets. Use a
  no-eviction policy.
- When the local bucket table is full, only expired idle entries are removed. If
  no space can be made the new key is limited temporarily; active bans are kept.

The concurrent request limit is always applied per replica. `--check` validates
the Redis URL without connecting.

## Monitoring

`GET /v1/rate-limit` reports profiles, backend, fallback state, Redis errors and
the bans seen by the instance. See the
[management API](api/management-api.md#rate-limit).
