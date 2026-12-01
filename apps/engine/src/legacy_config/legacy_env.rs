use std::{
    collections::{BTreeSet, HashMap},
    env, fs, io,
    path::Path,
};

use serde_yaml::{Mapping, Value};

use super::{Result, map};

pub(super) struct LegacyEnv(HashMap<String, String>);

impl LegacyEnv {
    pub fn load(cwd: &Path) -> Result<Self> {
        let mut values: HashMap<_, _> = env::vars_os()
            .filter_map(|(key, value)| Some((key.into_string().ok()?, value.into_string().ok()?)))
            .collect();
        let explicit = values.get("WAF_ENV_FILE").filter(|value| !value.is_empty());
        let file = cwd.join(explicit.map_or(".env", String::as_str));
        match fs::read_to_string(&file) {
            Ok(contents) => {
                for line in contents
                    .lines()
                    .map(str::trim)
                    .filter(|line| !line.starts_with('#'))
                {
                    let Some((key, value)) = line.split_once('=') else {
                        continue;
                    };
                    let value = value.trim();
                    let value = value
                        .strip_prefix('"')
                        .and_then(|value| value.strip_suffix('"'))
                        .or_else(|| {
                            value
                                .strip_prefix('\'')
                                .and_then(|value| value.strip_suffix('\''))
                        })
                        .unwrap_or(value);
                    let entry = values.entry(key.trim().to_owned()).or_default();
                    if entry.is_empty() {
                        *entry = value.to_owned();
                    }
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound && explicit.is_none() => {}
            Err(err) => return Err(format!("cannot read legacy environment file: {err}").into()),
        }
        Ok(Self(values))
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        self.0.get(key).map(|value| value.trim())
    }

    pub fn reference(&self, names: &[&str]) -> Option<String> {
        names
            .iter()
            .find(|name| self.get(name).is_some_and(|value| !value.is_empty()))
            .map(|name| format!("${{{name}}}"))
    }

    pub fn overlay(&self, source: &mut Mapping, notices: &mut BTreeSet<String>) -> Result<()> {
        for &(path, names, kind) in FIELDS {
            let Some((name, text)) = names
                .iter()
                .find_map(|&name| self.get(name).map(|text| (name, text)))
            else {
                continue;
            };
            set(source, path, kind.value(text, name)?)?;
        }
        for name in [
            "sql_injection",
            "xss",
            "path_traversal",
            "command_injection",
            "nextjs",
            "reconnaissance",
            "header_injection",
            "ssrf",
            "ai_bots",
            "fake_crawler",
            "path_shield",
            "reader_shield",
        ] {
            let key = format!("WAF_RULE_{}", name.to_ascii_uppercase());
            if let Some(value) = self.get(&key) {
                let name = if name == "reader_shield" {
                    "path_shield"
                } else {
                    name
                };
                set(
                    source,
                    &format!("rules.{name}"),
                    Kind::Bool.value(value, &key)?,
                )?;
            }
        }
        for name in [
            "WAF_JS_CHALLENGE_EXEMPT_PATHS",
            "WAF_CHALLENGE_REPUTATION_TIMEOUT_MS",
            "WAF_CHALLENGE_REPUTATION_CACHE_SECONDS",
            "WAF_CHALLENGE_REPUTATION_FAIL_MODE",
            "WAF_UPLOAD_SECONDS",
        ] {
            if self.get(name).is_some() {
                notices.insert(format!("{name}: no automatic mapping"));
            }
        }
        Ok(())
    }
}

fn set(source: &mut Mapping, path: &str, value: Value) -> Result<()> {
    if let Some((section, field)) = path.split_once('.') {
        let mut group = map(source.remove(section).unwrap_or_default(), section)?;
        group.insert(field.into(), value);
        source.insert(section.into(), Value::Mapping(group));
    } else {
        source.insert(path.into(), value);
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Kind {
    Text,
    Bool,
    Int,
    Float,
    List,
    Json,
    Secret,
}

impl Kind {
    fn value(self, text: &str, name: &str) -> Result<Value> {
        let invalid = || format!("invalid value for legacy environment variable {name}");
        Ok(match self {
            Self::Text => text.into(),
            Self::Bool => match text {
                "1" | "t" | "T" | "TRUE" | "true" | "True" => true.into(),
                "0" | "f" | "F" | "FALSE" | "false" | "False" => false.into(),
                _ => return Err(invalid().into()),
            },
            Self::Int => text.parse::<i64>().map_err(|_| invalid())?.into(),
            Self::Float => serde_yaml::to_value(
                text.parse::<f64>()
                    .ok()
                    .filter(|value| value.is_finite())
                    .ok_or_else(invalid)?,
            )?,
            Self::List => Value::Sequence(
                text.split(',')
                    .map(str::trim)
                    .filter(|item| !item.is_empty())
                    .map(Value::from)
                    .collect(),
            ),
            Self::Json => serde_yaml::to_value(
                serde_json::from_str::<serde_json::Value>(text).map_err(|_| invalid())?,
            )?,
            Self::Secret if text.is_empty() => "".into(),
            Self::Secret => format!("${{{name}}}").into(),
        })
    }
}

use Kind::*;

const FIELDS: &[(&str, &[&str], Kind)] = &[
    ("listen", &["WAF_LISTEN"], Text),
    ("upstream", &["WAF_UPSTREAM"], Text),
    ("rules_dir", &["WAF_RULES_DIR"], Text),
    (
        "rule_reload_interval_seconds",
        &["WAF_RULE_RELOAD_INTERVAL_SECONDS"],
        Int,
    ),
    ("mode", &["WAF_MODE"], Text),
    ("sites", &["WAF_SITES_JSON", "WAF_SITES"], Json),
    ("trusted_proxies", &["WAF_TRUSTED_PROXIES"], List),
    ("cloudflare_proxies", &["WAF_CLOUDFLARE_PROXIES"], List),
    ("skip_paths", &["WAF_SKIP_PATHS"], List),
    ("rate_limit.enabled", &["WAF_RATE_LIMIT_ENABLED"], Bool),
    (
        "rate_limit.requests_per_second",
        &["WAF_RATE_LIMIT_RPS", "WAF_RATE_LIMIT_REQUESTS_PER_SECOND"],
        Float,
    ),
    ("rate_limit.burst", &["WAF_RATE_LIMIT_BURST"], Float),
    (
        "rate_limit.ban_seconds",
        &["WAF_RATE_LIMIT_BAN_SECONDS"],
        Int,
    ),
    (
        "rate_limit.max_ban_seconds",
        &["WAF_RATE_LIMIT_MAX_BAN_SECONDS"],
        Int,
    ),
    (
        "rate_limit.escalation_window_seconds",
        &["WAF_RATE_LIMIT_ESCALATION_WINDOW_SECONDS"],
        Int,
    ),
    ("data_api.enabled", &["WAF_DATA_API_ENABLED"], Bool),
    ("data_api.listen", &["WAF_DATA_API_LISTEN"], Text),
    ("data_api.access_key", &["WAF_ACCESS_KEY"], Text),
    (
        "data_api.secret_key",
        &["WAF_SECRET_KEY", "WAF_DATA_TOKEN"],
        Secret,
    ),
    (
        "database.enabled",
        &["WAF_DB_ENABLED", "WAF_DATABASE_ENABLED"],
        Bool,
    ),
    ("database.url", &["WAF_DB_URL", "WAF_DATABASE_URL"], Secret),
    ("database.retention_days", &["WAF_DB_RETENTION_DAYS"], Int),
    (
        "database.purge_interval_minutes",
        &["WAF_DB_PURGE_INTERVAL_MINUTES"],
        Int,
    ),
    ("database.migrations_run", &["WAF_DB_MIGRATIONS_RUN"], Bool),
    (
        "database.migrations_allow_drift",
        &["WAF_DB_MIGRATIONS_ALLOW_DRIFT"],
        Bool,
    ),
    (
        "database.migrations_table",
        &["WAF_DB_MIGRATIONS_TABLE"],
        Text,
    ),
    (
        "database.migrations_lock_timeout_seconds",
        &["WAF_DB_MIGRATIONS_LOCK_TIMEOUT_SECONDS"],
        Int,
    ),
    (
        "database.migrations_timeout_seconds",
        &["WAF_DB_MIGRATIONS_TIMEOUT_SECONDS"],
        Int,
    ),
    ("redis.enabled", &["WAF_REDIS_ENABLED"], Bool),
    ("redis.url", &["WAF_REDIS_URL"], Secret),
    (
        "maintenance.callback_token",
        &["WAF_CALLBACK_TOKEN", "WAF_MAINTENANCE_CALLBACK_TOKEN"],
        Secret,
    ),
    (
        "maintenance.state_key",
        &["WAF_MAINTENANCE_STATE_KEY"],
        Text,
    ),
    (
        "maintenance.version_key",
        &["WAF_MAINTENANCE_VERSION_KEY"],
        Text,
    ),
    (
        "maintenance.auth_url",
        &["WAF_AUTH_URL", "WAF_MAINTENANCE_AUTH_URL"],
        Secret,
    ),
    (
        "maintenance.auth_token",
        &["WAF_AUTH_TOKEN", "WAF_MAINTENANCE_AUTH_TOKEN"],
        Secret,
    ),
    (
        "maintenance.turnstile_site_key",
        &["WAF_TURNSTILE_SITE_KEY", "NEXT_PUBLIC_TURNSTILE_SITE_KEY"],
        Text,
    ),
    ("identity.enabled", &["WAF_IDENTITY_ENABLED"], Bool),
    ("reputation.enabled", &["WAF_REPUTATION_ENABLED"], Bool),
    ("reputation.auto_ban", &["WAF_REPUTATION_AUTO_BAN"], Bool),
    (
        "reputation.window_hours",
        &["WAF_REPUTATION_WINDOW_HOURS"],
        Int,
    ),
    ("reputation.threshold", &["WAF_REPUTATION_THRESHOLD"], Int),
    ("reputation.ban_hours", &["WAF_REPUTATION_BAN_HOURS"], Int),
    (
        "reputation.scan_interval_seconds",
        &["WAF_REPUTATION_SCAN_INTERVAL_SECONDS"],
        Int,
    ),
    (
        "reputation.refresh_interval_seconds",
        &["WAF_REPUTATION_REFRESH_INTERVAL_SECONDS"],
        Int,
    ),
    ("tls.enabled", &["WAF_TLS_ENABLED"], Bool),
    ("tls.cert_file", &["WAF_TLS_CERT_FILE"], Text),
    ("tls.key_file", &["WAF_TLS_KEY_FILE"], Text),
    ("log.file", &["WAF_LOG_FILE"], Text),
    (
        "seo.allow_verified_crawlers",
        &["WAF_SEO_ALLOW_VERIFIED_CRAWLERS"],
        Bool,
    ),
    (
        "seo.allow_ai_crawlers",
        &["WAF_SEO_ALLOW_AI_CRAWLERS"],
        Bool,
    ),
    (
        "seo.verify_bot_ranges",
        &["WAF_SEO_VERIFY_BOT_RANGES"],
        Bool,
    ),
    ("ip_filter.allow", &["WAF_IP_ALLOW"], List),
    ("ip_filter.block", &["WAF_IP_BLOCK"], List),
    (
        "ip_filter.block_empty_user_agent",
        &["WAF_BLOCK_EMPTY_USER_AGENT"],
        Bool,
    ),
    (
        "ip_filter.blocked_user_agents",
        &["WAF_BLOCKED_USER_AGENTS"],
        List,
    ),
    ("limits.max_connections", &["WAF_MAX_CONNECTIONS"], Int),
    ("limits.max_body_bytes", &["WAF_MAX_BODY_BYTES"], Int),
    (
        "limits.max_nextjs_action_body_bytes",
        &["WAF_MAX_NEXTJS_ACTION_BODY_BYTES"],
        Int,
    ),
    ("limits.max_header_bytes", &["WAF_MAX_HEADER_BYTES"], Int),
    ("limits.max_url_length", &["WAF_MAX_URL_LENGTH"], Int),
    (
        "limits.max_concurrent_requests",
        &["WAF_MAX_CONCURRENT_REQUESTS"],
        Int,
    ),
    ("limits.gomaxprocs", &["WAF_GOMAXPROCS", "GOMAXPROCS"], Int),
    (
        "timeouts.read_header_seconds",
        &["WAF_READ_HEADER_SECONDS"],
        Int,
    ),
    ("timeouts.read_seconds", &["WAF_READ_SECONDS"], Int),
    ("timeouts.write_seconds", &["WAF_WRITE_SECONDS"], Int),
    ("timeouts.idle_seconds", &["WAF_IDLE_SECONDS"], Int),
];
