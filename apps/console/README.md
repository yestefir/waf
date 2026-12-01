# Webxtra WAF Console

<p align="center">
  <img src="public/brand/webxtra.svg" alt="Webxtra WAF" width="360">
</p>

Server-rendered management UI built with Vue 3 and Nuxt. The interface is
currently in Turkish.

## Run with the WAF

Use the Compose setup in the repository root (`scripts/up.ps1` or
`scripts/up.sh`); see [Getting started](../../docs/getting-started.md). The
console shares the WAF container's network namespace, so it reaches the
loopback-only management API without publishing that port. Browsers reach it
through the WAF listener on `CONSOLE_HOST`. To stop it, set
`console_enabled=false` in the root `.env` and rerun the script.

## Develop

```sh
npm install
npm run dev        # http://127.0.0.1:5173
npm run build
npm run preview
```

| Variable | Default | Description |
|---|---|---|
| `NUXT_WAF_API_URL` | `http://127.0.0.1:9090` | Private address of the WAF management API |
| `NUXT_SESSION_PASSWORD` | required | Random secret of at least 32 bytes |

## Security model

- The browser submits the access and secret keys only to the console server.
- Nuxt keeps them in an encrypted `HttpOnly`, `SameSite=Strict` session cookie
  and [signs API requests](../../docs/api/README.md#authentication) on the server.
- In production the cookie is `Secure`, so serve the console over HTTPS or on a
  `localhost` address.
- Publish only the console. Keep the management port off host port mappings and
  reachable on the private container network only; non-loopback management
  listeners require TLS.

The settings page is read-only until versioned settings endpoints exist.

Webxtra uses a geometric W and X mark in the console and favicon.
