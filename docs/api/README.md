# API documentation

Webxtra exposes three interfaces:

| Interface | Listener | Authentication | Document |
|---|---|---|---|
| Management API | `data_api.listen`, default `127.0.0.1:9090` | HMAC signature | [Management API](management-api.md) |
| Proxy endpoints and responses | Site listeners | None | [Proxy behaviour](proxy.md) |
| Upstream integration | Your application | Signed header | [Upstream integration](upstream-integration.md) |

Tooling:

| File | Purpose |
|---|---|
| [`openapi.yaml`](openapi.yaml) | OpenAPI 3.1 description of the management API |
| [`webxtra.postman_collection.json`](webxtra.postman_collection.json) | Postman collection that signs requests |
| [`examples/waf_api.py`](examples/waf_api.py) | Python client (standard library) |
| [`examples/waf-api.mjs`](examples/waf-api.mjs) | Node.js client (no dependencies) |
| [`examples/verify_client.py`](examples/verify_client.py) | Verify `X-WAF-Client` in your application |

## Reaching the management API

Enable it in the configuration:

```yaml
data_api:
  enabled: true
  listen: "127.0.0.1:9090"
  access_key: "${WAF_ACCESS_KEY}"
  secret_key: "${WAF_SECRET_KEY}"
```

Never expose this listener to the internet. A non-loopback address requires TLS.

The Compose setup does not publish port `9090`. Run clients inside the WAF
container's network namespace:

```sh
docker run --rm --network container:$(docker compose ps -q waf) \
  --env-file .env -v "$PWD/docs/api/examples:/examples:ro" \
  python:3.13-alpine python /examples/waf_api.py GET /v1/stats
```

## Authentication

Every request, including health checks, is signed with HMAC-SHA256.

| Header | Value |
|---|---|
| `Authorization` | `WAF-HMAC-SHA256 Credential=<access key>, Signature=<hex>` |
| `X-WAF-Date` | Unix time in seconds |
| `X-WAF-Nonce` | 32 lowercase hexadecimal characters, new for every request |
| `X-WAF-Content-SHA256` | Lowercase hex SHA-256 of the body (of the empty string when there is none) |

The signature is the lowercase hex HMAC-SHA256, keyed with the secret key, of
these five lines joined by `\n` (no trailing newline):

```text
<METHOD>
<path and query exactly as sent>
<X-WAF-Date>
<X-WAF-Nonce>
<X-WAF-Content-SHA256>
```

Rules:

- the timestamp may differ from the server clock by at most 300 seconds
  (`401 expired signature`);
- a nonce is accepted once (`401 replayed request`). With Redis this is enforced
  across replicas, otherwise per process;
- each header must appear exactly once;
- Bearer tokens and token headers are not accepted;
- sign the query string byte for byte as you send it. Do not re-encode it after
  signing.

### Shell

```sh
BASE=http://127.0.0.1:9090
request_path='/v1/events?limit=5'
timestamp=$(date +%s)
nonce=$(openssl rand -hex 16)
body_hash=$(printf '' | openssl dgst -sha256 -r | cut -d' ' -f1)
signature=$(printf 'GET\n%s\n%s\n%s\n%s' "$request_path" "$timestamp" "$nonce" "$body_hash" \
  | openssl dgst -sha256 -hmac "$WAF_SECRET_KEY" -r | cut -d' ' -f1)

curl --silent "$BASE$request_path" \
  -H "Authorization: WAF-HMAC-SHA256 Credential=$WAF_ACCESS_KEY, Signature=$signature" \
  -H "X-WAF-Date: $timestamp" \
  -H "X-WAF-Nonce: $nonce" \
  -H "X-WAF-Content-SHA256: $body_hash"
```

`openssl dgst -hmac` puts the key on the command line, where other users of the
host can see it. Use one of the clients for anything but local testing.

### Python

```sh
export WAF_ACCESS_KEY=... WAF_SECRET_KEY=...
python docs/api/examples/waf_api.py GET /v1/stats
python docs/api/examples/waf_api.py POST /v1/bans '{"ip":"203.0.113.10","hours":1}'
```

### Node.js

```sh
node docs/api/examples/waf-api.mjs GET '/v1/events?limit=5'
```

`WAF_API_URL` overrides the default `http://127.0.0.1:9090` in both clients.

### Postman

1. Import `webxtra.postman_collection.json`.
2. Set the collection variables `base_url`, `access_key` and `secret_key`. Keep
   the secret as a *current value* or vault secret so it is not synced or
   exported.
3. Send any request; the pre-request script signs it.

With the Postman CLI:

```sh
postman collection run docs/api/webxtra.postman_collection.json \
  --env-var base_url=http://127.0.0.1:9090 \
  --env-var access_key="$WAF_ACCESS_KEY" \
  --env-var secret_key="$WAF_SECRET_KEY" \
  --folder "Read"
```

The `Write` folder changes state (bans, maintenance, challenge settings,
identity links). Run it only against a test installation.
