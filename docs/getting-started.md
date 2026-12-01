# Getting started

## Run with Docker Compose

Requirements: Docker with Docker Compose, and an HTTP application to protect.

1. Clone the repository.
2. Run `.\scripts\up.ps1` (Windows) or `./scripts/up.sh` (Linux and macOS).
   The script creates `.env` from `.env.example`, generates missing keys, builds
   the images and starts the services.
3. Open `http://localhost:8080`.

The setup script reads these `.env` values:

| Variable | Default | Purpose |
|---|---|---|
| `WAF_UPSTREAM_URL` | `http://host.docker.internal:3000` | Application behind the WAF |
| `WAF_CONFIG` | `./apps/engine/waf.compose.yml` | Configuration file, for example for [several sites](multi-site.md) |
| `WAF_SITES_DIR` | `./sites` | Directory with [site pages](multi-site.md#site-pages) |
| `WAF_BIND` | `127.0.0.1` | Host address the WAF port is published on |
| `WAF_PORT` | `8080` | Published WAF port |
| `console_enabled` | `true` | Set to `false` and rerun the script to stop the console |
| `CONSOLE_HOST` | `console.localhost` | Host name the WAF routes to the console |
| `WAF_ACCESS_KEY` | generated | Management API access key |
| `WAF_SECRET_KEY` | generated | Management API secret key |
| `NUXT_SESSION_PASSWORD` | generated | Encrypts the console session cookie |
| `WEBXTRA_VERSION` | `0.1.0-alpha.1` | Image tag |

Keep `.env` private. Git ignores it.

The upstream must be reachable **from inside the WAF container**.
`host.docker.internal` points at the Docker host; an application that only
listens on the host's loopback interface may not be reachable through it.

To change the WAF settings, copy `apps/engine/waf.compose.yml`, point
`WAF_CONFIG` at your copy and restart:

```sh
docker compose --profile console up -d --force-recreate waf console
```

The console shares the WAF's network namespace, so recreate both together. Leave
out `--profile console` and `console` if the console is disabled.

The Compose setup runs one WAF without PostgreSQL or Redis. Event history and
maintenance switches are kept in memory, and the browser challenge, IP reputation
and identity features are off. See [Operations](operations.md#storage) to add the databases.

### Accepting external traffic

By default the WAF port is published on loopback only. Before you change
`WAF_BIND`:

- enable [TLS](configuration.md#tls) on the WAF or terminate TLS in a proxy in
  front of it and list that proxy in `trusted_proxies`;
- restrict access with your firewall;
- keep the management port (`9090`) off the host. The console reaches it inside
  the container network namespace.

The console session cookie is marked `Secure`, so browsers keep it only over
HTTPS or on `localhost` addresses.

## Run from source

Requirements: a current stable Rust toolchain.

```sh
cd apps/engine
cp waf.yml.example waf.yml
cargo run --locked -- --check waf.yml      # validate settings and rules
cargo run --locked --release -- waf.yml    # start the WAF
```

The example listens on `127.0.0.1:8080`, forwards to `http://127.0.0.1:3000` and
accepts the host names `localhost` and `example.test`.

## A minimal configuration

```yaml
sites:
  - name: web
    listen: "0.0.0.0:8080"
    hosts: ["www.example.com"]
    upstream: "http://127.0.0.1:3000"

rules_dir: rules
mode: block
```

Everything else has a default. See the
[configuration reference](configuration.md).

## Roll out safely with monitor mode

`mode: monitor` records rule, IP filter, reputation and rate limit matches
without blocking them. Traffic limits, closed routes and failed Redis decisions
still apply in both modes, and the browser challenge never blocks in monitor
mode.

1. Start with `mode: monitor` and send representative traffic.
2. Review matches through `GET /v1/events` (see the
   [management API](api/management-api.md#events)) or the console.
3. Add narrow [exclusions](rules.md#exclusions) for false positives.
4. Switch to `mode: block`.

Before switching, check these default behaviours against your application:

- Block mode rejects `text/event-stream` and NDJSON responses with the default
  rules. See [Streaming responses](protection.md#streaming-responses).
- Responses of inspectable types larger than `limits.response_inspection_bytes`
  (512 KiB) return `502`.
- Request bodies larger than `limits.max_body_bytes` (1 MiB) return `413`;
  multipart and chunk uploads have their own limits.
- Command-line and API clients such as `python-requests` are matched by the
  default User-Agent rules.
