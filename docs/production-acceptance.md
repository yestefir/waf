# Production acceptance and staged rollout

This checklist separates code and CI results from acceptance in a live
environment. Production traffic and service dependencies are not represented in
this repository, so the WAF is not considered ready for production until the
steps below are completed in the real environment.

## Record before acceptance

Agree and record with the service owner before starting a canary:

- representative routes, methods, content types and anonymized request and
  response samples;
- expected normal traffic, peak traffic and concurrent connection profile;
- baseline measurements for the Go WAF or the existing protection: 4xx/5xx,
  p50/p95/p99 latency, throughput, upstream error rate, and block and monitor
  counts per rule;
- acceptable latency and error increases, and the critical flows with zero
  tolerance for false positives;
- the previous image tag, a configuration backup and a working way back.

The site owner sets thresholds before measuring. They are not changed afterwards
to make results look successful.

## Stages

1. **Staging:** reproduce TLS termination, proxy chain, rules, Redis and
   PostgreSQL schema and DNS conditions of production. Verify a clean
   installation and the migration on a backed-up copy.
2. **Traffic shadowing:** run anonymized real samples and synthetic attacks
   against the existing protection and the Rust WAF. Review Rust decisions in
   monitor mode first; do not keep raw records containing sensitive data.
3. **Canary:** send a small, measurable share of traffic from the external load
   balancer to the Rust WAF, using a separate staging host or an existing edge
   rule.
4. **Load and resilience:** observe latency, errors, capacity rejections and
   upstream behaviour under normal and peak profiles. In a test environment cut
   Redis, PostgreSQL and DNS one at a time and record readiness, request
   decisions, alerts and recovery.
5. **Expansion:** complete the agreed observation period after every traffic
   increase. Do not increase traffic if any threshold is exceeded.

## Signals to watch

- WAF ingress: `waf_ingress_responses_total`,
  `waf_ingress_request_duration_seconds`, `waf_ingress_active_requests`,
  `waf_ingress_active_connections` and
  `waf_ingress_request_admission_rejected_total`.
- Upstream and edge: 5xx, timeouts, connection errors, latency percentiles and
  real user transaction success.
- Security decisions: block and monitor counts per rule and category, especially
  unexpected blocks in canary samples.
- Dependencies: `/__waf/ready` on the proxy listener, the signed management
  `/readyz` and detailed `/v1/readyz`, PostgreSQL and Redis health, and the
  DNS/GeoIP error rate.

Metrics alone do not prove total time up to the last byte of a request; combine
them with application and edge measurements.

## Rollback

1. If a recorded threshold is exceeded, route the canary share back to the
   existing protection.
2. Restore the previous image tag together with its configuration; do not change
   only the image and leave the new schema or rules.
3. If a path around the WAF is needed, use only the predefined, access-restricted
   emergency route; never expose the WAF upstream to the internet directly.
4. Record the incident time, last change, metrics and sample ray IDs. Do not send
   traffic to the Rust WAF until the root cause is found and acceptance repeated.

## Current evidence and open acceptance

On 2026-12-01 commit `c2a816d` was run with the distribution example on local
Docker 27.5.1. The temporary image manifest digest was
`sha256:61677a46b147edbbea220f7fe3b193e9cc1eb54292e89d8b7a91c4a3da292979`. Two WAF
replicas, Redis, PostgreSQL and Nginx started healthy, and a normal GET through
the ingress returned `200`. XInclude with an alternative namespace prefix got
`403`, as did Next.js image targets with a non-standard port on an allowed host,
URL userinfo and a host that was not allowed. An ordinary XML request reached the
upstream, which answered `404`. Temporary containers, network, volumes and image
were removed.

The `1e59738` readiness change was also observed on Docker 29.9.2 with one WAF,
Redis and PostgreSQL. With `challenge.enabled` and the authenticated data API, the
normal state of `/v1/readyz` was `ready=true`, `challenge=ok` and
`rate_limit=ok`. With Redis stopped it was `ready=false`, `challenge=unavailable`,
`rate_limit=unavailable` and `redis=degraded`; readiness returned after Redis was
restarted. That run used a temporary challenge HTML template; containers,
network, volumes and temporary files were removed.

For `af97699` the image was rebuilt on Docker 27.5.1 and run with a temporary
upstream, Redis, PostgreSQL, WAF and Nginx ingress. An HTTP/1.1 request with
`Connection: keep-alive,,close` got `400` from the WAF listener; a valid GET got
`200` both directly and through the Nginx ingress. Nginx normalizes the broken
header in front of the ingress, so that check was sent to the WAF listener
directly. The test project's containers, network, volumes, image and temporary
configuration and environment files were removed.

CI also verifies Redis and PostgreSQL outage and recovery with two replicas, that
a crawler decision under an unreachable DNS resolver continues with normal WAF
checks instead of failing open, and a controlled synthetic load. Local smoke and
CI evidence do not replace real traffic, peak load and latency, outages and delays
of production dependencies, false positive acceptance or a production rollback
rehearsal. Set acceptance thresholds before measuring, and add results, image
digest and the decision against the thresholds to this document or the release
records.
