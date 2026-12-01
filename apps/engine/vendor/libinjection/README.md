Vendored SQL injection detector from libinjection v4.0.3.

Upstream: https://github.com/libinjection/libinjection
Commit: 40946c5c6a0800a6d6c77d829635e66a6353a934
License: BSD-3-Clause (see COPYING)

Only the upstream SQLi implementation is built. The C shim exposes a single
length-delimited function to Rust and keeps upstream state and ABI private.
