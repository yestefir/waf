# Multiple sites

One WAF process can protect many applications. Each entry in `sites` is a site
with its own upstream, host names and settings. Sites can also be edited while the proxy runs; see
[site settings](site-settings.md).

## Routing

```yaml
sites:
  - name: shop
    listen: "0.0.0.0:8080"
    hosts: ["shop.example.com", "www.shop.example.com"]
    upstream: "http://shop:3000"
  - name: blog
    listen: "0.0.0.0:8080"
    hosts: ["blog.example.com"]
    upstream: "http://blog:4000"
  - name: fallback        # no hosts: receives every other Host
    listen: "0.0.0.0:8080"
    upstream: "http://default:5000"
```

- Sites may share a listen address; the `Host` header selects the site.
- At most one site per listen address may omit `hosts`. Without such a site,
  unknown hosts get `421`. `/__waf/health` and `/__waf/ready` answer for any
  host.
- Names must be unique. Use lowercase letters, digits, `_` and `-` so every
  feature accepts them.

## What can differ per site

| Setting | Where |
|---|---|
| Upstream, WebSocket upstream and routes | `sites[]` |
| `block` or `monitor` mode | `sites[].mode` |
| Allowed methods and paths | `sites[].allowed_methods`, `allowed_paths` |
| Extra rules and disabled base rules | `sites[].rules_overlay_dir` |
| Body size and concurrency limits | `sites[].max_*` |
| Framework rule packs and Next.js settings | `sites[].rule_packs`, `sites[].nextjs` |
| Identity header | `sites[].identity` |
| Challenge on or off, scope, exempt paths, **page** | `challenge.sites.<name>` |
| Maintenance switch, exclusion, **page** | `maintenance.sites.<name>` |

Events, challenge state, rate limit buckets and adaptive difficulty are kept per
site. Rate limit profiles, `paths`, `exclusions`, category switches, IP lists and
bans apply to **all** sites.

## Observe a new site first

```yaml
mode: block
sites:
  - name: new-app
    listen: "0.0.0.0:8080"
    hosts: ["new.example.com"]
    upstream: "http://new-app:3000"
    mode: monitor
```

The site's matches are recorded and forwarded while the others keep blocking.
Review them with `GET /v1/events?site=new-app`, then remove `mode`.
`GET /v1/runtime/status` reports the global mode.

## Site pages

The challenge and maintenance pages ship inside the WAF. To change them, set a
page directory for everything, for single sites, or both:

```yaml
challenge:
  enabled: true
  allow_local_replay_storage: true   # single process only; use redis otherwise
  sites:
    shop:
      pages_dir: sites/shop/challenge
maintenance:
  enabled: true
  sites:
    shop:
      pages_dir: sites/shop/maintenance
```

Relative paths start at the configuration file. For every file, the WAF uses the
first one it finds in:

0. the page directory of the request's host name, see
   [pages by host name](#pages-by-host-name);
1. the site's `pages_dir`;
2. the global `challenge.pages_dir` or `maintenance.pages_dir` (or the
   conventional `pages/challenge` and `pages` directories, when they hold an
   `index.html`);
3. the built-in page.

So a directory only needs the files it changes.

### Pages by host name

Set `pages_dir` at the top level of the configuration and keep one directory per
host name below it. Subdomains are separate hosts, so each gets its own pages:

```text
/var/lib/waf/pages/
  shop.example.com/
    challenge/theme.css
    maintenance/index.html
  www.shop.example.com/
    maintenance/theme.css
  _default/                 # a site without hosts
    maintenance/index.html
```

```yaml
pages_dir: /var/lib/waf/pages
```

The directory name is the host name from `sites[].hosts`, in lowercase and
without a port. The WAF picks the directory of the `Host` the visitor used, then
falls back to the site's `pages_dir`, the global pages and the built-in page. A
site without `hosts` uses `_default`. Only plain names (letters, digits, `.`, `-`
and `_`) are looked up. Directories are read at startup and when settings are
published; a host that has no directory yet keeps the other pages.

Pages are [Liquid templates](page-templates.md) with variables such as
`{{ site.host }}` and your own `vars.json`.

### Change colors only

Add a `theme.css` that overrides the CSS variables of the built-in page.

```css
/* sites/shop/maintenance/theme.css */
:root {
  --background: #fdf6ee;
  --surface: #ffffff;
  --border: #ecd9c4;
  --text: #3b2412;
  --muted: #8a6f5a;
  --accent: #b4531f;
}
```

The challenge page uses other names, such as `--background`, `--surface-1`,
`--text-default`, `--btn-bg` and `--btn-text`; see
[its style sheet](../apps/engine/pages/challenge/src/styles.css).

### Replace the page

Add an `index.html`. A maintenance page can be any self-contained HTML document.
A challenge page must keep the proof markers and, unless you also replace the
scripts, the element ids of the
[built-in page](../apps/engine/pages/challenge/index.html); see
[custom challenge pages](challenge.md#custom-pages).

Pages are loaded at startup: restart the WAF after changing them. `--check`
reports a page directory that holds no page file, a missing marker or an
oversized page. Images and fonts must be inlined or served from a path the
challenge or maintenance gate leaves open.

## Maintenance per site

Each site has its own switch next to the global one. A site is in maintenance
when **either** is on.

```text
PUT /internal/maintenance {"site": "shop", "enabled": true,  "version": 1796117000}
PUT /internal/maintenance {"enabled": true, "version": 1796117000}      # all sites
GET /v1/maintenance                                                     # overview
```

Set `maintenance.sites.<name>.enabled: false` for sites that must stay online,
such as the console. See [maintenance mode](client-policies.md#maintenance-mode)
and the [API](api/management-api.md#maintenance).

## With Docker Compose

The root Compose setup reads these optional `.env` values:

| Variable | Default | Purpose |
|---|---|---|
| `WAF_CONFIG` | `./apps/engine/waf.compose.yml` | Your configuration file |

The `waf-state` volume is mounted at `/var/lib/waf` and holds everything the WAF
changes: `managed/` (sites, draft, history), `pages/<host>/` (the [page
directories of each host name](#pages-by-host-name)) and
`site-overrides.json`. The configuration file is mounted read-only at
`/etc/waf/waf.yml`.

Write paths with a leading `./` or as absolute paths. Keep the `console` site and
the `data_api` block of the default file in your own configuration if you use the
console, and set `rules_dir: /opt/waf/rules`.

The container receives `WAF_UPSTREAM_URL`, `CONSOLE_HOST`, `WAF_ACCESS_KEY`,
`WAF_SECRET_KEY` and `WAF_CHALLENGE_SECRET`. Pass other variables your file
refers to through a Compose override. Recreate the containers after changes:

```sh
docker compose --profile console up -d --force-recreate waf console
```
