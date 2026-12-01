# Webxtra WAF engine

The Rust reverse proxy that inspects and protects HTTP traffic. User
documentation is in [`docs/`](../../docs/README.md).

## Build and run

```sh
cp waf.yml.example waf.yml
cargo run --locked -- --check waf.yml      # validate settings and rules
cargo run --locked --release -- waf.yml    # start
```

`Dockerfile` builds the container image. It contains the binary and the default
rules in `/opt/waf/rules`. The challenge and maintenance pages in `pages/` are
compiled into the binary and also copied to `/opt/waf/pages`.
Site-specific topology and service configuration belong to the deployment.

## Layout

| Path | Contents |
|---|---|
| `src/` | Proxy, inspection, policies, management API and module runtime |
| `src/bin/` | `waf-core` supervisor and standalone modules |
| `rules/` | Default request, response and User-Agent rules |
| `pages/` | Built-in challenge and maintenance pages |
| `modules/`, `config/` | Module manifests and configuration templates |
| `tests/` | Integration tests and the acceptance Compose setup |
| `vendor/` | libinjection and patched SQLx crates, under their own licenses |
| `waf.yml.example` | Example configuration |
| `waf.compose.yml` | Configuration used by the root Compose setup |

## Tests

```sh
cargo fmt --all -- --check
cargo check --locked --bins
cargo test --locked
```

Tests that need Redis are ignored by default; see
[Operations](../../docs/operations.md#tests). The CI workflow is in
`.github/workflows/ci.yml` at the repository root.

The separate Go checkout of the previous WAF is only a historical reference for
earlier behaviour.
