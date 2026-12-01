# Proxy behaviour

What clients of a protected site see.

## Reserved endpoints

| Endpoint | Method | Description |
|---|---|---|
| `/__waf/health` | any | `{"site":"web","status":"ok"}`; without `site` for a host no site serves |
| `/__waf/ready` | `GET` | `ready`, or `503` with the unavailable component |
| `/__waf/challenge` | `POST` | Proof submission used by the challenge page; `404` when the challenge is off for the site |
| `/__waf/modules` | `GET` | Module status, only in the modular runtime with `WAF_MODULE_ADMIN_TOKEN` |

Health and readiness work regardless of `allowed_paths`.

`/__waf/challenge` is the page's own protocol, not an integration point: it takes
a JSON body of at most 4096 bytes without content encoding and answers
`{"ok": true}` with the clearance cookie, or `{"ok": false, "error": "…"}`.

## Blocked and rejected requests

| Status | Body | When |
|---|---|---|
| `400` | text, e.g. `invalid compressed request body`, `non-canonical request path` | Protocol or normalization check |
| `403` | `request blocked by waf` | Rule or client policy |
| `403` | `HTTP method is not permitted` | Method not allowed |
| `403` | `user-agent required` | Empty User-Agent policy |
| `403` | `{"error":"…","reason":"path_shield"}` | Shielded path |
| `403` | `{"error":"automated clients are not permitted","reason":"automation"}` | [Automation blocking](../challenge.md#automation-blocking) |
| `403` | `{"error":"…","reason":"ai_bots"}` | Bot policy |
| `404` | text | Path outside `allowed_paths` |
| `413` | `request body exceeds configured limit` | Body limits |
| `414` | `request URL exceeds configured limit` | URL limit |
| `415` | `encoded request bodies are not supported` | Unsupported content encoding |
| `421` | `unknown host` | No site for the `Host` (health and readiness still answer) |
| `429` | text or JSON, with `Retry-After` | Rate limit |
| `431` | `request headers exceed configured limit` | Header limit |
| `500` | `{"error":"response withheld by waf"}` | Response rule matched; `X-WAF-Response-Blocked: 1` |
| `502`, `504` | text | Upstream failure, or a response that cannot be inspected |
| `503` | text or JSON | Capacity exhausted or a dependency unavailable |
| `503` | HTML | Challenge page (`X-WAF-Challenge: 1`) or maintenance |

Exact body formats differ between the single binary and the modular runtime, so
rely on the status code and headers.

## Response headers

| Header | Meaning |
|---|---|
| `X-WAF-Ray` | Identifier of a block or challenge; quote it in support requests and search for it with [`/v1/events?ray=`](management-api.md#events) |
| `X-WAF-Site` | Site that forwarded the upstream response |
| `X-WAF-Challenge` | `1` on the challenge page |
| `X-WAF-Challenge-Level` | Risk level of the challenge |
| `X-WAF-Response-Blocked` | `1` when the upstream response was withheld |

## Cookies

| Cookie | Description |
|---|---|
| `__waf_clearance` | Set after a successful proof; `HttpOnly`, `SameSite=Lax`, `Path=/` |

## Handling blocks in your client

- On `429`, wait for `Retry-After`.
- On `403`, do not retry; record `X-WAF-Ray`.
- A `503` with `X-WAF-Challenge: 1` needs a real browser. API clients cannot
  solve it; put API routes in the
  [exempt paths](../challenge.md#exempt-paths) and protect them with other
  controls.
