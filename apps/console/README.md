# O3 WAF Console

<p align="center">
  <img src="public/brand/o3-orbit.svg" alt="O3 WAF" width="360">
</p>

Vue 3 + Nuxt SSR management UI. Start it with `npm install`, then `npm run dev`.
For the complete WAF and console stack, use the root Compose setup:
`scripts/up.ps1` on Windows or `scripts/up.sh` on Linux/macOS. The console
shares the WAF container's network namespace, so it can call the loopback-only
management API without publishing that API port. Browser access is proxied by
the WAF listener on `CONSOLE_HOST`; set `console_enabled=false` in the root
`.env` and rerun the setup script to stop the console.

O3 Orbit is the primary logo. The matching mark and favicon are in
`public/brand/o3-orbit-mark.svg`; `o3-shield.svg` and `o3-gateway.svg` are
alternate concepts.

The browser submits credentials only to the console server. Nuxt keeps them in
an encrypted, `HttpOnly`, `SameSite=Strict` session cookie and signs WAF API
requests server-side. Set `NUXT_WAF_API_URL` to the private WAF management
address and `NUXT_SESSION_PASSWORD` to a cryptographically random secret of at
least 32 bytes. In production, publish the console service, keep the WAF
management port off host port mappings, and allow it only on the private
container network. Non-loopback WAF management listeners require TLS.

The settings page remains read-only until the versioned settings endpoints are
implemented.
