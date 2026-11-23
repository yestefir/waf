# WAF Rust Core

This is the new Rust implementation. The first core slice provides the process
entry point, strict YAML configuration, multi-site host routing, trusted-proxy
client IP resolution, local token-bucket rate limiting, request size and
concurrency gates, streaming reverse proxying, health endpoint, and graceful
shutdown. See `waf.yml.example` for the initial configuration shape.

Run with `cargo run --release -- waf.yml`. Configuration rejects unknown keys,
duplicate site names, duplicate hosts per listener, invalid addresses, and
non-HTTP upstreams. `${ENV_NAME}` references are expanded from the environment.

The old Go implementation remains the behavioral reference in `../waf-old`.
The next core milestones are bounded streaming inspection, rule execution,
challenge and adaptive defense, maintenance gates, and durable event/state
stores. Those protections are intentionally not represented as active until
their Rust implementations are connected to the request path.
