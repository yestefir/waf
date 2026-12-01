# Page templates

The challenge page and the maintenance page are [Liquid](https://shopify.github.io/liquid/)
templates. You can change them completely: text, layout, colors, scripts and
anything you add through `vars.json`.

## Files

A page directory holds the files you want to change. Anything you leave out comes
from the [next level](multi-site.md#site-pages), ending with the built-in page.

| File | Use |
|---|---|
| `index.html` | The template |
| `theme.css`, `src/styles.css` | Inlined where the template has `/* __INJECT_STYLE__ */` |
| `src/*.js` | Inlined where the template has `/* __INJECT_SCRIPT__ */`: `runtime.js`, `pow.js` and `app.js` for the challenge, `runtime.js`, `api.js` and `app.js` for maintenance |
| `vars.json` | A JSON object of your own values, available as `vars` |

The inlined style sheets and scripts are part of the template, so they may use
Liquid too (the built-in challenge script prints `{{ waf.token }}`). Wrap code
that contains `{{` or `{%` in `{% raw %}` and `{% endraw %}`.

## Variables

Values that come from a visitor or an account are HTML-escaped before the
template sees them. `vars` values are printed as written.

### Challenge page

| Variable | Value |
|---|---|
| `waf.token` | Signed challenge token. **Required** |
| `waf.difficulty` | Proof-of-work difficulty, a number. **Required** |
| `waf.mode` | `pow` or `interactive`. **Required** |
| `waf.target` | Random target. **Required** |
| `waf.ray` | Request id, also sent as `X-WAF-Ray` |
| `waf.risk` | The visitor's risk level: `clean`, `unknown`, `suspicious` or `malicious` |
| `site.name` | Name of the site |
| `site.host` | The host name the visitor used (lowercase, no port; empty if it is not a plain name) |
| `site.hosts` | Host names of the site |
| `vars` | Your `vars.json` |

The WAF renders the page once at load. A template that does not print the four
required values, or whose longest possible rendering exceeds 256 KiB, is
refused, so a mistake never reaches visitors.

### Maintenance page

| Variable | Value |
|---|---|
| `user` | Set only for a signed-in account: `user.name`, `user.initial`, `user.avatar_url`. Test it with `{% if user %}` |
| `logout_path` | The configured logout path |
| `turnstile_site_key` | The configured Turnstile site key |
| `site.name`, `site.host` | As on the challenge page |
| `vars` | Your `vars.json` |

For a signed-in account the WAF drops the page's first `<script>` and signs the
visitor out without leaving the page, **if** the page has an element with
`id="logoutForm"`.

## Example

`/var/lib/waf/pages/shop.example.com/maintenance/index.html`:

```liquid
<!doctype html>
<title>{{ vars.title | default: "Maintenance" }}</title>
<h1>{{ vars.title }}</h1>
{% if user %}
  <form id="logoutForm" method="post" action="{{ logout_path }}">
    {{ user.name }} <button>Sign out</button>
  </form>
{% else %}
  <p>{{ vars.message }}</p>
{% endif %}
```

`/var/lib/waf/pages/shop.example.com/maintenance/vars.json`:

```json
{ "title": "Shop is being updated", "message": "Back in a few minutes." }
```

## What is not available

Pages run on every blocked request, so Liquid is limited to what cannot tie up a
worker: conditionals (`if`, `unless`, `case`), `assign`, `capture`, `comment`,
`raw` and the standard filters. Loops (`for`, `tablerow`, `cycle`), counters and
`include` or `render` are refused when the page loads.

Pages are read at startup and when settings are published; see
[pages by host name](multi-site.md#pages-by-host-name).

## Moving from placeholders

Earlier alpha builds used `__WAF_TOKEN__`-style placeholders and the
`login.html` and `profile.html` fragments. They are gone. Use:

| Before | Now |
|---|---|
| `__WAF_TOKEN__`, `__WAF_DIFFICULTY__`, `__WAF_MODE__`, `__WAF_TARGET__`, `__WAF_RAY__`, `__WAF_RISK__` | `{{ waf.token }}`, `{{ waf.difficulty }}`, `{{ waf.mode }}`, `{{ waf.target }}`, `{{ waf.ray }}`, `{{ waf.risk }}` |
| `__TURNSTILE_SITE_KEY__`, `__LOGOUT_PATH__` | `{{ turnstile_site_key }}`, `{{ logout_path }}` |
| `__USERNAME__`, `__AVATAR__` | `{{ user.name }}`, `{{ user.avatar_url }}` |
| `login.html` / `profile.html` | `{% if user %}…{% else %}…{% endif %}` in `index.html` |
