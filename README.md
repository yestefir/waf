# Webxtra WAF

<p align="center">
  <img src="apps/console/public/brand/webxtra.svg" alt="Webxtra WAF" width="360">
</p>

Webxtra is a web application firewall written in Rust. It runs as a reverse
proxy in front of your application, inspects requests and responses, limits
abuse, and can require a browser challenge before traffic reaches your servers.

> **Status: alpha.** Passing builds and CI do not show that a deployment is
> ready for production. See [Production acceptance](docs/production-acceptance.md).

## What it does

| Area | Capabilities |
|---|---|
| Request inspection | Rules for SQL injection, XSS, command injection, path traversal, SSRF, template injection, XXE, deserialization, protocol abuse and more; JSON, XML, forms, multipart, ZIP, Base64 and compressed bodies |
| Response inspection | Withholds responses that leak secrets, private keys, database errors or stack traces, including SSE and NDJSON records |
| Abuse control | Rate limit profiles with escalating bans, concurrency and size limits, IP allow and block lists, IP reputation |
| Client checks | Browser proof-of-work challenge, automation blocking, search crawler verification, optional GeoIP policies |
| Operations | Block and monitor modes, rule reload, signed management API, Prometheus metrics, PostgreSQL event history, Redis shared state |
| Multiple sites | Host routing with per-site mode, rules, challenge and maintenance pages and switches |
| Console | Nuxt management UI for status, events and rules |

## Quick start

You need Docker with Docker Compose. Clone the repository and run the setup
script. To protect your own application, set `WAF_UPSTREAM_URL` in the
environment before the first run, or edit it in `.env` and run the script again.

```powershell
# Windows
.\scripts\up.ps1
```

```sh
# Linux and macOS
./scripts/up.sh
```

The first run creates `.env` with random keys. Later runs reuse them.

| What | Where |
|---|---|
| Your application through the WAF | `http://localhost:8080` |
| Management console | `http://console.localhost:8080` |
| Console sign-in | `WAF_ACCESS_KEY` and `WAF_SECRET_KEY` from `.env` |
| Upstream application | `WAF_UPSTREAM_URL` in `.env` (default `http://host.docker.internal:3000`) |

Check that blocking works:

```sh
curl -i "http://localhost:8080/search?q=1%20UNION%20SELECT%20password%20FROM%20users"
# HTTP/1.1 403 Forbidden
```

Ports are bound to loopback by default. Read
[Getting started](docs/getting-started.md) before exposing the WAF to a network.

## Documentation

| Guide | Contents |
|---|---|
| [Getting started](docs/getting-started.md) | Installation, first configuration, monitor mode |
| [Configuration reference](docs/configuration.md) | Every setting, default and environment variable |
| [Multiple sites](docs/multi-site.md) | Host routing, per-site settings, pages and maintenance |
| [Traffic inspection](docs/protection.md) | How requests, responses and WebSockets are processed |
| [Rules](docs/rules.md) | Rule format, categories, exclusions, reload |
| [Rate limiting](docs/rate-limiting.md) | Profiles, bans, shared quotas |
| [Browser challenge](docs/challenge.md) | Proof of work, automation blocking, adaptive difficulty |
| [Client policies](docs/client-policies.md) | IP lists, reputation, crawlers, GeoIP, identity, maintenance |
| [Operations](docs/operations.md) | Health checks, logs, metrics, storage, replicas, upgrades |
| [Modular runtime](docs/modules.md) | Running protection stages as separate processes |
| [API documentation](docs/api/README.md) | Management API, proxy behaviour, upstream integration |

## Repository layout

| Path | Contents |
|---|---|
| [`apps/engine`](apps/engine) | Rust WAF engine, default rules and challenge page |
| [`apps/console`](apps/console) | Vue and Nuxt management console |
| [`docs`](docs) | Documentation |
| [`examples`](examples/multi-site) | Runnable example setups |
| [`sites`](sites) | Your site pages for the Compose setup |
| [`scripts`](scripts) | Compose setup scripts |

GitHub Actions workflows live in `.github/`.

## License

Webxtra WAF is free for non-commercial use such as personal, educational,
research and evaluation purposes. Internal production use by an organization,
serving customers, inclusion in a product and other revenue-generating use
require prior written permission. See [LICENSE](LICENSE); third-party
components in this repository keep their own licenses. Contact the repository
owner on GitHub for a commercial license. Because of this restriction the
project is not open source under the OSI definition.
