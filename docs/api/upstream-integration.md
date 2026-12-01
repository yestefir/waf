# Upstream integration

What your application receives from the WAF.

## Request headers

| Header | Value |
|---|---|
| `X-Real-IP` | The resolved client address only |
| `X-Forwarded-For` | `<client>, <direct peer>` |
| `X-Forwarded-Proto` | `http` or `https` |
| `X-Forwarded-Host` | Host requested by the client |
| `X-WAF-Client` | Signed client identity, when `identity.enabled` |

These are produced from the resolved
[client address](../protection.md#client-address); values sent by clients are
replaced. Make sure your application is reachable only through the WAF.

## Signed client identity (`X-WAF-Client`)

```yaml
identity:
  enabled: true
  dependency_errors: omit   # or: fail
```

Set `WAF_ASSERTION_SECRET` (at least 32 characters) on the WAF and in your
application. When it is empty the key is derived from `WAF_CALLBACK_TOKEN` with
HKDF-SHA256 (empty salt, info `mangatr/waf-client-assertion/v1`), and the signing
key is the lowercase hex of the 32 derived bytes. Setting the assertion secret
explicitly is simpler.

`sites[].identity` switches the header per site.

### Format

```text
v1.<payload>.<signature>
```

- `payload`: unpadded base64url of a JSON object;
- `signature`: unpadded base64url of HMAC-SHA256 over the text `v1.<payload>`,
  keyed with the secret.

| Claim | Present | Meaning |
|---|---|---|
| `ip` | always | Client address |
| `ts` | always | Issue time, Unix seconds |
| `first_seen` | with PostgreSQL or visitor history | First time the address was seen |
| `seen_days` | when at least one day | Days since `first_seen` |
| `cc`, `city`, `asn`, `net` | with GeoIP | Country, city, ASN, network type (`hosting` or `unknown`) |
| `lat`, `lon`, `loc` | with GeoIP coordinates | `loc: true` marks coordinates as present |

Empty and zero claims are omitted.

### Verify it

Always check the signature **and** the age of `ts`.
[`examples/verify_client.py`](examples/verify_client.py):

```python
from verify_client import verify

claims = verify(request.headers["X-WAF-Client"], secret, max_age=60)
claims["ip"]
```

Reject the request when verification fails.

### Dependency errors

`dependency_errors: omit` signs without data that cannot be fetched (the address
is reported with unknown network details); `fail` answers `503`. A missing GeoIP
record is not an error in either setting. First seen history comes from the
`waf_known_visitors` table; reading it does not raise a visitor's request count or
trust.

## Identity links

A signed-in user who changes networks would face the challenge again. Your
application can vouch for the new address:

```yaml
identity:
  enabled: true
  link_trust_hours: 24
data_api:
  enabled: true
postgres:
  url: "${WAF_DB_URL}"
```

`WAF_CALLBACK_TOKEN` (at least 32 bytes) must be set. Call
[`POST /internal/identity/link`](management-api.md#identity-link) with a
[signed request](README.md#authentication). `WAF_CALLBACK_TOKEN` does not
authenticate API calls.

Trust is refused when there is an active ban or a recent block. A valid link
exempts the address from the browser challenge until it expires, unless a new risk
signal appears; WAF rules and shielded path checks still apply.
