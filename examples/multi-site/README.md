# Multi-site example

One WAF serves `shop.localhost`, `blog.localhost` and the console, with separate
challenge and maintenance pages per site. See
[Multiple sites](../../docs/multi-site.md) for the explanation.

1. Run the setup script once so `.env` exists.
2. Add to `.env`:

   ```text
   WAF_CONFIG=./examples/multi-site/waf.yml
   WAF_SITES_DIR=./examples/multi-site/sites
   COMPOSE_FILE=compose.yaml:examples/multi-site/compose.yaml
   COMPOSE_PATH_SEPARATOR=:
   WAF_CHALLENGE_SECRET=<random value of 32 characters or more>
   ```

3. Run the setup script again.

| Address | What you see |
|---|---|
| `http://shop.localhost:8080` | Shop-colored challenge page, then your upstream |
| `http://blog.localhost:8080` | Upstream; matches are only recorded (`monitor`) |
| `http://console.localhost:8080` | Console, never challenged or closed |

Close only the shop:

```sh
docker run --rm --network container:$(docker compose ps -q waf) \
  --env-file .env -v "$PWD/docs/api/examples:/examples:ro" python:3.13-alpine \
  python /examples/waf_api.py PUT /internal/maintenance \
  '{"site":"shop","enabled":true,"version":'"$(date +%s)"'}'
```

Send the same request with `"enabled":false` and a new `version` to reopen it.

Both example sites point at `WAF_UPSTREAM_URL`; give each site its own
`upstream` in a real deployment.
