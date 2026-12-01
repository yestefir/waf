# Webxtra WAF documentation

## Start here

| Guide | Contents |
|---|---|
| [Getting started](getting-started.md) | Installation, first configuration, monitor mode |
| [Configuration reference](configuration.md) | Every setting, default and environment variable |
| [Multiple sites](multi-site.md) | Host routing, per-site settings, pages and maintenance |
| [Managing sites](site-settings.md) | Editing sites from the console or API: drafts, publishing, rollback |

## Protection

| Guide | Contents |
|---|---|
| [Traffic inspection](protection.md) | Requests, responses, streams and WebSockets |
| [Rules](rules.md) | Format, categories, exclusions, reload |
| [Rate limiting](rate-limiting.md) | Profiles, bans, shared quotas |
| [Browser challenge](challenge.md) | Proof of work, automation blocking, adaptive difficulty |
| [Page templates](page-templates.md) | Liquid templates for the challenge and maintenance pages |
| [Client policies](client-policies.md) | IP lists, reputation, crawlers, GeoIP, identity, maintenance |

## Running it

| Guide | Contents |
|---|---|
| [Operations](operations.md) | Health, logs, metrics, storage, replicas, troubleshooting |
| [Modular runtime](modules.md) | Protection stages as separate processes |
| [Production acceptance](production-acceptance.md) | Staged rollout checklist and evidence |
| [Security roadmap](security-roadmap.md) | Open work and known gaps |

## API

| Guide | Contents |
|---|---|
| [Overview and authentication](api/README.md) | Signing requests, clients, Postman |
| [Management API](api/management-api.md) | Endpoint reference |
| [Proxy behaviour](api/proxy.md) | Reserved endpoints, status codes, headers |
| [Upstream integration](api/upstream-integration.md) | Forwarded headers and signed client identity |
| [OpenAPI description](api/openapi.yaml) | Machine readable specification |
