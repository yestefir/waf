# Security and production roadmap

Webxtra aims to protect web applications against common attacks reliably. Work is
prioritized by real security impact, measurable evidence and a safe way back.

## Open work

1. **Acceptance with live traffic and false positives**
   - Run anonymized real request and response samples in monitor mode.
   - Set false positive tolerance for critical routes, and latency and error
     thresholds, before measuring.
   - Record block decisions, p50/p95/p99 latency, throughput and upstream errors.

2. **Dependency outages and multiple replicas**
   - Verify readiness and request decisions during Redis, PostgreSQL, DNS/GeoIP
     and module RPC outages.
   - Measure whether rate limits, challenge, maintenance state and replay
     protection stay consistent across replica failover.
   - Rehearse restart, data migration and restore on a backup.

3. **Deployment and operations acceptance**
   - Verify a clean Compose installation, secret storage, the console enabled and
     disabled flows, and access only through the WAF.
   - Check that alerts, metrics and logs are sufficient to investigate an
     incident.
   - Complete a canary and rollback rehearsal against thresholds set in advance.

4. **Extend security coverage from evidence**
   - Rank protection gaps and bypasses seen in live samples.
   - Evaluate new rules in monitor mode first; move to block mode only after
     measuring false positives.
   - Verify that memory, body size, concurrency and time limits hold at peak load.

## Known gaps

- With the default response rules, block mode returns `502` for every SSE and
  NDJSON stream ([details](protection.md#streaming-responses)).
- With PostgreSQL, rule changes shipped with a new release are not activated
  automatically ([details](rules.md#rule-versions-with-postgresql)).
- Browser challenge automation signals are reported by the client and can be
  bypassed ([details](challenge.md#automation-blocking)).
- Rate limit profiles, path settings and exclusions cannot differ per site
  ([details](multi-site.md#what-can-differ-per-site)).
- The console cannot switch maintenance or challenge settings; use the
  management API.
- Some management API error messages are in Turkish.

## Current acceptance status

Builds, CI and local smoke checks do not replace acceptance with live traffic.
Production use requires completed traffic samples, thresholds, dependency outage
results and rollback evidence. Steps and records are kept in the
[production acceptance checklist](production-acceptance.md).
