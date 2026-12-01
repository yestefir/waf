#!/usr/bin/env bash
set -euo pipefail

root_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$root_dir"
env_file="$root_dir/.env"

if [[ ! -f "$env_file" ]]; then
  cp .env.example "$env_file"
fi
chmod 600 "$env_file"

read_value() {
  local name="$1" process_value file_value
  process_value="$(printenv "$name" 2>/dev/null || true)"
  if [[ -n "$process_value" ]]; then
    printf '%s' "$process_value"
    return
  fi
  file_value="$(awk -v key="$name" 'index($0, key "=") == 1 { value = substr($0, length(key) + 2) } END { printf "%s", value }' "$env_file")"
  printf '%s' "$file_value"
}

write_value() {
  local name="$1" value="$2" temp_file
  temp_file="$(mktemp)"
  awk -v key="$name" -v value="$value" '
    BEGIN { found = 0 }
    index($0, key "=") == 1 { print key "=" value; found = 1; next }
    { print }
    END { if (!found) print key "=" value }
  ' "$env_file" > "$temp_file"
  cat "$temp_file" > "$env_file"
  rm -f "$temp_file"
}

random_hex() {
  openssl rand -hex "$1"
}

access_key="$(read_value WAF_ACCESS_KEY)"
secret_key="$(read_value WAF_SECRET_KEY)"
session_password="$(read_value NUXT_SESSION_PASSWORD)"
console_enabled="$(read_value console_enabled | tr '[:upper:]' '[:lower:]')"
console_host="$(read_value CONSOLE_HOST)"
webxtra_version="$(read_value WEBXTRA_VERSION)"
[[ -n "$webxtra_version" ]] || webxtra_version="$(read_value O3_VERSION)"
upstream_url="$(read_value WAF_UPSTREAM_URL)"
waf_bind="$(read_value WAF_BIND)"
waf_port="$(read_value WAF_PORT)"

[[ -n "$access_key" ]] || access_key="webxtra_$(random_hex 24)"
[[ -n "$secret_key" ]] || secret_key="$(random_hex 32)"
[[ -n "$session_password" ]] || session_password="$(random_hex 32)"
[[ -n "$console_enabled" ]] || console_enabled=true
[[ -n "$console_host" ]] || console_host=console.localhost
[[ -n "$webxtra_version" ]] || webxtra_version=0.1.0-alpha.1
[[ -n "$upstream_url" ]] || upstream_url=http://host.docker.internal:3000
[[ -n "$waf_bind" ]] || waf_bind=127.0.0.1
[[ -n "$waf_port" ]] || waf_port=8080

[[ "$access_key" =~ ^[A-Za-z0-9_-]{16,128}$ ]] || { echo 'Invalid WAF_ACCESS_KEY format.' >&2; exit 1; }
{ [[ "$secret_key" =~ ^[A-Za-z0-9_-]+$ ]] && (( ${#secret_key} >= 32 && ${#secret_key} <= 256 )); } || { echo 'WAF_SECRET_KEY must be 32-256 URL-safe characters.' >&2; exit 1; }
{ [[ "$session_password" =~ ^[A-Za-z0-9_-]+$ ]] && (( ${#session_password} >= 32 && ${#session_password} <= 256 )); } || { echo 'NUXT_SESSION_PASSWORD must be 32-256 URL-safe characters.' >&2; exit 1; }
[[ "$console_enabled" == true || "$console_enabled" == false ]] || { echo 'CONSOLE_ENABLED must be true or false.' >&2; exit 1; }
[[ "$console_host" =~ ^[A-Za-z0-9.-]+$ ]] || { echo 'CONSOLE_HOST must be a hostname without a port.' >&2; exit 1; }

write_value WAF_ACCESS_KEY "$access_key"
write_value WAF_SECRET_KEY "$secret_key"
write_value NUXT_SESSION_PASSWORD "$session_password"
write_value CONSOLE_HOST "$console_host"
write_value console_enabled "$console_enabled"
write_value WEBXTRA_VERSION "$webxtra_version"
write_value WAF_UPSTREAM_URL "$upstream_url"
write_value WAF_BIND "$waf_bind"
write_value WAF_PORT "$waf_port"

docker compose --env-file "$env_file" up --build -d waf
if [[ "$console_enabled" == true ]]; then
  docker compose --env-file "$env_file" --profile console up --build -d console
printf '\nWebxtra WAF: http://localhost:%s\nWebxtra Console: http://%s:%s\n' \
    "$waf_port" "$console_host" "$waf_port"
else
  docker compose --env-file "$env_file" --profile console rm --stop --force console
  printf '\nWebxtra WAF: http://localhost:%s\nWebxtra Console: disabled\n' "$waf_port"
fi
printf 'Credentials are saved in .env.\n'
