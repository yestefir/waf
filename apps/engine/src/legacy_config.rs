use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::Write,
    path::{Path, PathBuf},
};

use serde_yaml::{Mapping, Value};

mod legacy_env;
use legacy_env::LegacyEnv;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

pub fn run(input: &Path, output: &Path) -> Result<()> {
    let cwd = env::current_dir()?;
    let input = cwd.join(input);
    let raw = fs::read_to_string(&input)?;
    let parse_error = |err: serde_yaml::Error| match err.location() {
        Some(location) => format!(
            "invalid legacy YAML at line {}, column {}",
            location.line(),
            location.column()
        ),
        None => "invalid legacy YAML".into(),
    };
    let mut document: Value = serde_yaml::from_str(&raw).map_err(parse_error)?;
    document.apply_merge().map_err(parse_error)?;
    let source = map(document, "settings")?;
    let mut notices = BTreeSet::new();
    let settings = convert(
        source,
        &LegacyEnv::load(&cwd)?,
        input.parent().unwrap_or(&cwd),
        &cwd,
        &mut notices,
    )?;
    serde_yaml::from_value::<crate::config::Config>(Value::Mapping(settings.clone()))
        .map_err(|err| format!("converted configuration is invalid: {err}"))?;
    let yaml = quoted_references(&serde_yaml::to_string(&settings)?);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(output)?;
    file.write_all(yaml.as_bytes())?;
    file.sync_all()?;
    for notice in notices {
        eprintln!("migration: {notice}");
    }
    Ok(())
}

fn convert(
    mut old: Mapping,
    environment: &LegacyEnv,
    root: &Path,
    cwd: &Path,
    notices: &mut BTreeSet<String>,
) -> Result<Mapping> {
    environment.overlay(&mut old, notices)?;
    let mut output = Mapping::new();
    copy(
        &mut old,
        &mut output,
        &[
            ("mode", "mode"),
            ("rules_dir", "rules_dir"),
            (
                "rule_reload_interval_seconds",
                "rule_reload_interval_seconds",
            ),
            ("trusted_proxies", "trusted_proxies"),
            ("cloudflare_proxies", "cloudflare_proxies"),
            ("trusted_domains", "trusted_domains"),
            ("skip_paths", "skip_paths"),
        ],
    );
    rebase(&mut output, "rules_dir", root)?;

    let mut rules = take_map(&mut old, "rules")?;
    if let Some(old_shield) = rules.remove("reader_shield") {
        rules.entry("path_shield".into()).or_insert(old_shield);
    }
    insert_map(&mut output, "rules", rules);
    let exclusions = take_sequence(&mut old, "exclusions")?;
    insert_sequence(
        &mut output,
        "exclusions",
        convert_rows(
            exclusions,
            "exclusions",
            &["path", "categories", "rules", "methods", "targets"],
            notices,
        )?,
    );

    let mut identity = take_map(&mut old, "identity")?;
    let identity_enabled = flag(&mut identity, "enabled")?;
    let mut native_identity = Mapping::new();
    native_identity.insert("enabled".into(), identity_enabled.into());
    let geo_dir = identity.remove("geo_config_dir");

    let mut api = take_map(&mut old, "data_api")?;
    let api_enabled = flag(&mut api, "enabled")?;
    let mut native_api = Mapping::new();
    native_api.insert("enabled".into(), api_enabled.into());
    copy(&mut api, &mut native_api, &[("listen", "listen")]);
    if let Some(access_key) = api.remove("access_key") {
        native_api.insert("access_key".into(), access_key);
    } else if api_enabled {
        native_api.insert("access_key".into(), "${WAF_ACCESS_KEY}".into());
    }
    let data_token = api.remove("token");
    if api_enabled {
        notices.insert(
            "data_api: configure WAF_ACCESS_KEY and WAF_SECRET_KEY for the signed management API"
                .into(),
        );
        secret(
            &mut native_api,
            "secret_key",
            data_token,
            "WAF_SECRET_KEY",
            notices,
        );
    }
    insert_map(&mut output, "data_api", native_api);
    report(&api, "data_api", notices);

    let mut database = take_map(&mut old, "database")?;
    let database_enabled = flag(&mut database, "enabled")?;
    let database_url = database.remove("url");
    let mut postgres = Mapping::new();
    if database_enabled {
        secret(&mut postgres, "url", database_url, "WAF_DB_URL", notices);
        notices.insert("database: Rust maintains an internal migration ledger and Go-compatible migration records; verify PostgreSQL schema and data on a database copy before cutover".into());
    }
    positive(&mut database, &mut postgres, "retention_days", 90)?;
    positive(&mut database, &mut postgres, "purge_interval_minutes", 60)?;
    copy_same(
        &mut database,
        &mut postgres,
        &[
            "migrations_run",
            "migrations_allow_drift",
            "migrations_table",
            "migrations_lock_timeout_seconds",
            "migrations_timeout_seconds",
        ],
    );
    report(&database, "database", notices);
    insert_map(&mut output, "postgres", postgres);

    let link = integer(
        identity.remove("link_trust_hours"),
        "identity.link_trust_hours",
    )?;
    if identity_enabled && api_enabled && database_enabled {
        native_identity.insert(
            "link_trust_hours".into(),
            link.filter(|n| *n > 0).unwrap_or(12).into(),
        );
    } else if identity_enabled && link != Some(0) {
        notices.insert("identity.link_trust_hours: Rust requires both data_api and PostgreSQL for persistent identity linking".into());
    }
    if identity_enabled {
        notices.insert("identity: provide WAF_ASSERTION_SECRET or WAF_CALLBACK_TOKEN".into());
        let geo_dir = geo_dir
            .as_ref()
            .and_then(Value::as_str)
            .unwrap_or("modules/geoip");
        if !geo_dir.is_empty() {
            let mut geoip = Mapping::new();
            if let Some(endpoint) = environment.reference(&["WAF_GEOIP_API_URL"]) {
                geoip.insert("enabled".into(), true.into());
                geoip.insert("api_url".into(), endpoint.into());
                notices.insert("geoip: provide WAF_SERVICE_API_KEY and review the old module timeout/cache settings".into());
            } else {
                notices.insert("identity.geo_config_dir: configure Rust geoip from the old module's endpoint, timeout and cache settings".into());
            }
            insert_map(&mut output, "geoip", geoip);
        }
    }
    report(&identity, "identity", notices);
    insert_map(&mut output, "identity", native_identity);

    let mut redis = take_map(&mut old, "redis")?;
    let redis_enabled = flag(&mut redis, "enabled")?;
    let redis_url = redis.remove("url");
    let mut native_redis = Mapping::new();
    if redis_enabled {
        secret(
            &mut native_redis,
            "url",
            redis_url,
            "WAF_REDIS_URL",
            notices,
        );
        notices.insert("redis: review shared rate_limit.redis separately; this connection carries challenge, crawler and maintenance state".into());
    }
    report(&redis, "redis", notices);

    let mut source_paths = take_map(&mut old, "paths")?;
    let mut paths = Mapping::new();
    copy_same(
        &mut source_paths,
        &mut paths,
        &["private", "shielded", "static", "no_inspect"],
    );
    let challenge_paths = source_paths.remove("challenge_exempt");
    report(&source_paths, "paths", notices);
    if !paths.contains_key("static") {
        paths.insert("static".into(), serde_yaml::to_value([
            r"^/_next/static/", r"^/_next/image", r"^/(?:favicon\.ico|robots\.txt|manifest\.json|site\.webmanifest)$",
            r"^/sitemap", r"(?i)\.(?:css|js|mjs|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|map|webmanifest|xml|txt)$",
        ])?);
    }

    let mut challenge = Mapping::new();
    challenge.insert("enabled".into(), true.into());
    challenge.insert("always_challenge".into(), false.into());
    challenge.insert(
        "adaptive".into(),
        serde_yaml::to_value(BTreeMap::from([("enabled", true)]))?,
    );
    challenge.insert(
        "risk".into(),
        serde_yaml::to_value(BTreeMap::from([("clean_difficulty_cap", 10)]))?,
    );
    if let Some(exempt) = challenge_paths.filter(|value| !value.is_null()) {
        challenge.insert("exempt_paths".into(), exempt);
    } else {
        challenge.insert("exempt_paths".into(), serde_yaml::to_value([
            r"^/_next/static/", r"\.(?:js|mjs|css|woff2?|ttf|otf|eot|png|jpe?g|gif|svg|webp|avif|ico|bmp|webmanifest)$",
            r"^/robots\.txt$", r"^/sitemap", r"^/\.well-known/", r"^/health$", r"^/(?:api/)?(?:auth/|search)",
        ])?);
    }
    if let Some(Value::Sequence(exempt)) = challenge.get_mut("exempt_paths") {
        exempt.push(r"^/\.well-known/".into());
        if let Some(Value::Sequence(static_paths)) = paths.get("static") {
            for path in static_paths {
                if !exempt.contains(path) {
                    exempt.push(path.clone());
                }
            }
        }
    }
    challenge.insert(
        "pages_dir".into(),
        page_dir(
            cwd,
            "challenge",
            "WAF_CHALLENGE_PAGES_DIR",
            environment,
            notices,
        ),
    );
    notices.insert("challenge: provide WAF_CHALLENGE_SECRET with at least 32 bytes (or WAF_JS_CHALLENGE_SECRET)".into());
    insert_map(&mut output, "challenge", challenge);

    let mut maintenance = take_map(&mut old, "maintenance")?;
    let mut native_maintenance = Mapping::new();
    native_maintenance.insert("enabled".into(), true.into());
    native_maintenance.insert(
        "pages_dir".into(),
        page_dir(
            cwd,
            "maintenance",
            "WAF_MAINTENANCE_PAGES_DIR",
            environment,
            notices,
        ),
    );
    if let Some(url) = native_redis.get("url") {
        native_maintenance.insert("redis_url".into(), url.clone());
    }
    copy_same(
        &mut maintenance,
        &mut native_maintenance,
        &[
            "state_key",
            "version_key",
            "turnstile_site_key",
            "access_cookie",
            "proxy_token_header",
            "login_pages",
            "auth_paths",
            "logout_path",
        ],
    );
    if let Some(static_paths) = paths.get("static") {
        native_maintenance.insert("static_paths".into(), static_paths.clone());
    }
    insert_map(&mut output, "paths", paths);
    insert_map(&mut output, "redis", native_redis);
    if meaningful(maintenance.get("auth_url")) {
        secret(
            &mut native_maintenance,
            "auth_url",
            maintenance.remove("auth_url"),
            "WAF_MAINTENANCE_AUTH_URL",
            notices,
        );
        notices.insert("maintenance.auth_url: provide WAF_MAINTENANCE_AUTH_TOKEN and WAF_MAINTENANCE_PROXY_TOKEN".into());
    }
    maintenance.remove("auth_url");
    copy(
        &mut maintenance,
        &mut native_maintenance,
        &[("origin", "auth_origin")],
    );
    if maintenance.remove("callback_token").is_some() || api_enabled {
        notices.insert("maintenance.callback_token: provide WAF_CALLBACK_TOKEN in the Rust service environment".into());
    }
    maintenance.remove("auth_token");
    if maintenance
        .get("proxy_token_header")
        .and_then(Value::as_str)
        .is_some_and(|header| header.eq_ignore_ascii_case("x-waf-proxy-token"))
    {
        maintenance.remove("proxy_token_header");
    }
    report(&maintenance, "maintenance", notices);
    insert_map(&mut output, "maintenance", native_maintenance);

    let mut seo = take_map(&mut old, "seo")?;
    let verify_dns = flag(&mut seo, "allow_verified_crawlers")?;
    let ai = flag(&mut seo, "allow_ai_crawlers")?;
    let refresh = flag(&mut seo, "verify_bot_ranges")?;
    let mut crawler = Mapping::new();
    crawler.insert("enabled".into(), true.into());
    if !verify_dns {
        crawler.insert("verify_dns".into(), false.into());
    }
    if !refresh {
        crawler.insert("published".into(), Value::Sequence(Vec::new()));
    }
    crawler.insert("allow_ai_crawlers".into(), ai.into());
    crawler.insert("refresh_ranges".into(), refresh.into());
    let timeout_ms = integer(seo.remove("verify_timeout_ms"), "seo.verify_timeout_ms")?
        .filter(|value| *value > 0)
        .unwrap_or(1500);
    let ttl = integer(seo.remove("cache_ttl_seconds"), "seo.cache_ttl_seconds")?
        .filter(|value| *value > 0)
        .unwrap_or(3600);
    crawler.insert("dns_timeout_ms".into(), timeout_ms.into());
    crawler.insert("cache_ttl_seconds".into(), ttl.into());
    if let Some(ranges) = seo
        .remove("verified_ranges")
        .filter(|value| verify_dns && !value.is_null())
    {
        crawler.insert("verified_ranges".into(), ranges);
    }
    if let Some(hours) = integer(
        seo.remove("bot_range_refresh_hours"),
        "seo.bot_range_refresh_hours",
    )?
    .filter(|value| *value > 0)
    {
        crawler.insert(
            "refresh_interval_seconds".into(),
            hours
                .checked_mul(3600)
                .ok_or("seo.bot_range_refresh_hours is out of range")?
                .into(),
        );
    }
    let crawlers = take_sequence(&mut seo, "crawlers")?;
    insert_sequence(
        &mut crawler,
        "crawlers",
        convert_rows(
            crawlers,
            "seo.crawlers",
            &["name", "ua", "domains"],
            notices,
        )?,
    );
    report(&seo, "seo", notices);
    insert_map(&mut output, "crawler", crawler);

    let mut sites = take_sequence(&mut old, "sites")?;
    let legacy_listen = old.remove("listen");
    let legacy_upstream = old.remove("upstream");
    if sites.is_empty() {
        let mut site = Mapping::new();
        site.insert("name".into(), "default".into());
        site.insert(
            "listen".into(),
            legacy_listen
                .filter(|value| meaningful(Some(value)))
                .unwrap_or_else(|| ":8080".into()),
        );
        site.insert(
            "upstream".into(),
            legacy_upstream
                .filter(|value| meaningful(Some(value)))
                .ok_or("legacy settings require sites or upstream")?,
        );
        sites.push(Value::Mapping(site));
    }
    let sites = sites
        .into_iter()
        .enumerate()
        .map(|(index, value)| convert_site(value, index, root, notices))
        .collect::<Result<Vec<_>>>()?;
    insert_sequence(&mut output, "sites", sites);

    convert_limits(&mut old, &mut output, notices)?;
    convert_rate(&mut old, &mut output, notices)?;
    for (group, fields) in [
        (
            "reputation",
            &[
                ("enabled", "enabled"),
                ("auto_ban", "auto_ban"),
                ("window_hours", "window_hours"),
                ("threshold", "threshold"),
                ("ban_hours", "ban_hours"),
                ("scan_interval_seconds", "scan_interval_seconds"),
                ("refresh_interval_seconds", "refresh_interval_seconds"),
            ][..],
        ),
        (
            "timeouts",
            &[
                ("read_header_seconds", "read_header_seconds"),
                ("read_seconds", "read_seconds"),
                ("write_seconds", "write_seconds"),
                ("idle_seconds", "idle_seconds"),
                ("upload_seconds", "upload_seconds"),
            ][..],
        ),
        (
            "upstream_pool",
            &[
                ("max_idle_conns", "max_idle_conns"),
                ("max_idle_conns_per_host", "max_idle_conns_per_host"),
                ("idle_conn_seconds", "idle_conn_seconds"),
                ("dial_timeout_seconds", "dial_timeout_seconds"),
                ("response_header_seconds", "response_header_seconds"),
                ("max_conns_per_host", "max_in_flight_per_origin"),
            ][..],
        ),
        (
            "ip_filter",
            &[
                ("allow", "allow"),
                ("block", "block"),
                ("block_empty_user_agent", "block_empty_user_agent"),
            ][..],
        ),
        (
            "tls",
            &[
                ("enabled", "enabled"),
                ("cert_file", "cert_file"),
                ("key_file", "key_file"),
            ][..],
        ),
        ("log", &[("file", "file")][..]),
    ] {
        let mut source = take_map(&mut old, group)?;
        let mut target = Mapping::new();
        copy(&mut source, &mut target, fields);
        if group == "tls" || group == "log" {
            for key in ["cert_file", "key_file", "file"] {
                rebase(&mut target, key, cwd)?;
            }
        }
        if group == "upstream_pool"
            && target
                .get("max_in_flight_per_origin")
                .and_then(Value::as_u64)
                .unwrap_or_default()
                > 0
        {
            notices.insert("upstream_pool.max_conns_per_host: Rust applies this setting to concurrent requests per origin".into());
        }
        report(&source, group, notices);
        insert_map(&mut output, group, target);
    }
    report(&old, "", notices);
    Ok(output)
}

fn convert_site(
    value: Value,
    index: usize,
    root: &Path,
    notices: &mut BTreeSet<String>,
) -> Result<Value> {
    let label = format!("sites[{index}]");
    let mut source = map(value, &label)?;
    let listener = source
        .get("listen")
        .and_then(Value::as_str)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("{label}.listen is required"))?;
    let listener = if let Some(port) = listener.strip_prefix(':') {
        format!("0.0.0.0:{port}")
    } else if let Some(port) = listener.strip_prefix("localhost:") {
        format!("127.0.0.1:{port}")
    } else {
        listener.to_owned()
    };
    if listener.parse::<std::net::SocketAddr>().is_err() && !listener.contains("${") {
        return Err(format!("{label}.listen requires a literal socket address").into());
    }
    source.insert("listen".into(), listener.clone().into());
    if !meaningful(source.get("name")) {
        let name = source
            .get("hosts")
            .and_then(Value::as_sequence)
            .and_then(|hosts| hosts.first())
            .and_then(Value::as_str)
            .map(|host| host.trim().trim_end_matches('.').to_ascii_lowercase())
            .filter(|host| !host.is_empty())
            .unwrap_or(listener);
        source.insert("name".into(), name.into());
    }
    if !meaningful(source.get("upstream")) {
        return Err(format!("{label}.upstream is required").into());
    }
    for key in ["upstream", "ws_upstream"] {
        if let Some(value) = source.get(key).and_then(Value::as_str) {
            if value.is_empty() && key == "ws_upstream" {
                source.remove(key);
            } else if url::Url::parse(value).is_ok_and(|url| {
                !url.username().is_empty() || url.password().is_some() || url.query().is_some()
            }) {
                return Err(
                    format!("{label}.{key} must not contain credentials or a query").into(),
                );
            }
        }
    }
    let per_site_identity = flag(&mut source, "identity")?;
    if flag(&mut source, "data_api")? {
        notices.insert(format!(
            "{label}.data_api: use the shared management listener"
        ));
    }
    for key in ["max_upload_bytes", "max_chunk_bytes"] {
        if integer(source.get(key).cloned(), &format!("{label}.{key}"))?
            .is_some_and(|value| value <= 0)
        {
            source.remove(key);
        }
    }
    let routes = take_sequence(&mut source, "ws_routes")?;
    let routes = convert_rows(
        routes,
        &format!("{label}.ws_routes"),
        &["path", "strip_prefix"],
        notices,
    )?;
    let mut site = Mapping::new();
    copy_same(
        &mut source,
        &mut site,
        &[
            "name",
            "listen",
            "hosts",
            "upstream",
            "ws_upstream",
            "challenge",
            "allowed_paths",
            "max_upload_bytes",
            "max_chunk_bytes",
            "rules_overlay_dir",
        ],
    );
    insert_sequence(&mut site, "ws_routes", routes);
    rebase(&mut site, "rules_overlay_dir", root)?;
    site.insert("identity".into(), per_site_identity.into());
    report(&source, &label, notices);
    Ok(Value::Mapping(site))
}

fn convert_limits(
    old: &mut Mapping,
    output: &mut Mapping,
    notices: &mut BTreeSet<String>,
) -> Result<()> {
    let mut limits = take_map(old, "limits")?;
    let mut native = Mapping::new();
    for (from, to, default) in [
        ("max_body_bytes", "max_body_bytes", 1 << 20),
        ("max_nextjs_action_body_bytes", "max_action_bytes", 1 << 20),
        ("max_header_bytes", "max_header_bytes", 65536),
        ("max_url_length", "max_url_length", 8192),
    ] {
        let value = integer(limits.remove(from), from)?
            .filter(|value| *value > 0)
            .unwrap_or(default);
        native.insert(to.into(), value.into());
    }
    copy(
        &mut limits,
        &mut native,
        &[("upload_chunk_paths", "chunk_paths")],
    );
    let concurrency = integer(
        limits.remove("max_concurrent_requests"),
        "limits.max_concurrent_requests",
    )?
    .unwrap_or(0);
    if concurrency > 0 {
        native.insert("max_concurrent_requests".into(), concurrency.into());
    } else {
        notices.insert("limits.max_concurrent_requests: legacy unlimited mode uses Rust's default request concurrency cap".into());
    }
    report(&limits, "limits", notices);
    insert_map(output, "limits", native);
    Ok(())
}

fn convert_rate(
    old: &mut Mapping,
    output: &mut Mapping,
    notices: &mut BTreeSet<String>,
) -> Result<()> {
    let mut rate = take_map(old, "rate_limit")?;
    let mut native = Mapping::new();
    native.insert("enabled".into(), flag(&mut rate, "enabled")?.into());
    let rps = number(
        rate.remove("requests_per_second"),
        "rate_limit.requests_per_second",
    )?
    .filter(|value| *value > 0.0)
    .unwrap_or(100.0);
    let burst = number(rate.remove("burst"), "rate_limit.burst")?
        .filter(|value| *value > 0.0)
        .unwrap_or(rps * 3.0);
    native.insert("requests_per_second".into(), serde_yaml::to_value(rps)?);
    native.insert("burst".into(), serde_yaml::to_value(burst)?);
    positive(&mut rate, &mut native, "ban_seconds", 60)?;
    positive(&mut rate, &mut native, "max_ban_seconds", 300)?;
    positive(&mut rate, &mut native, "escalation_window_seconds", 3600)?;
    let profiles = take_sequence(&mut rate, "profiles")?;
    insert_sequence(
        &mut native,
        "profiles",
        convert_rows(
            profiles,
            "rate_limit.profiles",
            &[
                "name",
                "path",
                "methods",
                "header",
                "navigation_only",
                "requests_per_second",
                "burst",
                "ban_seconds",
            ],
            notices,
        )?,
    );
    report(&rate, "rate_limit", notices);
    insert_map(output, "rate_limit", native);
    Ok(())
}

fn convert_rows(
    rows: Vec<Value>,
    path: &str,
    fields: &[&str],
    notices: &mut BTreeSet<String>,
) -> Result<Vec<Value>> {
    rows.into_iter()
        .enumerate()
        .map(|(index, row)| {
            let path = format!("{path}[{index}]");
            let mut source = map(row, &path)?;
            let mut target = Mapping::new();
            copy_same(&mut source, &mut target, fields);
            report(&source, &path, notices);
            Ok(Value::Mapping(target))
        })
        .collect()
}

fn map(value: Value, field: &str) -> Result<Mapping> {
    match value {
        Value::Mapping(map) => Ok(map),
        Value::Null => Ok(Mapping::new()),
        _ => Err(format!("{field} must be a mapping").into()),
    }
}

fn take_map(source: &mut Mapping, key: &str) -> Result<Mapping> {
    map(source.remove(key).unwrap_or_default(), key)
}

fn take_sequence(source: &mut Mapping, key: &str) -> Result<Vec<Value>> {
    match source.remove(key).unwrap_or_default() {
        Value::Sequence(rows) => Ok(rows),
        Value::Null => Ok(Vec::new()),
        _ => Err(format!("{key} must be a sequence").into()),
    }
}

fn flag(source: &mut Mapping, key: &str) -> Result<bool> {
    match source.remove(key).unwrap_or_default() {
        Value::Bool(enabled) => Ok(enabled),
        Value::Null => Ok(false),
        _ => Err(format!("{key} must be a boolean").into()),
    }
}

fn integer(value: Option<Value>, key: &str) -> Result<Option<i64>> {
    value
        .filter(|value| !value.is_null())
        .map(|value| {
            value
                .as_i64()
                .ok_or_else(|| format!("{key} must be an integer").into())
        })
        .transpose()
}

fn number(value: Option<Value>, key: &str) -> Result<Option<f64>> {
    value
        .filter(|value| !value.is_null())
        .map(|value| {
            value
                .as_f64()
                .filter(|value| value.is_finite())
                .ok_or_else(|| format!("{key} must be finite").into())
        })
        .transpose()
}

fn positive(source: &mut Mapping, target: &mut Mapping, key: &str, default: i64) -> Result<()> {
    let value = integer(source.remove(key), key)?
        .filter(|value| *value > 0)
        .unwrap_or(default);
    target.insert(key.into(), value.into());
    Ok(())
}

fn copy(source: &mut Mapping, target: &mut Mapping, fields: &[(&str, &str)]) {
    for &(from, to) in fields {
        if let Some(value) = source.remove(from).filter(|value| !value.is_null()) {
            target.insert(to.into(), value);
        }
    }
}

fn copy_same(source: &mut Mapping, target: &mut Mapping, fields: &[&str]) {
    for field in fields {
        copy(source, target, &[(*field, *field)]);
    }
}

fn insert_map(source: &mut Mapping, key: &str, map: Mapping) {
    if !map.is_empty() {
        source.insert(key.into(), Value::Mapping(map));
    }
}

fn insert_sequence(source: &mut Mapping, key: &str, rows: Vec<Value>) {
    if !rows.is_empty() {
        source.insert(key.into(), Value::Sequence(rows));
    }
}

fn meaningful(value: Option<&Value>) -> bool {
    value
        .and_then(Value::as_str)
        .is_some_and(|text| !text.trim().is_empty())
}

fn report(source: &Mapping, prefix: &str, notices: &mut BTreeSet<String>) {
    for field in source.keys() {
        let field = field.as_str().unwrap_or("[non-string key]");
        let path = if prefix.is_empty() {
            field.to_owned()
        } else {
            format!("{prefix}.{field}")
        };
        notices.insert(format!("{path}: no automatic mapping"));
    }
}

fn rebase(source: &mut Mapping, key: &str, base: &Path) -> Result<()> {
    let Some(value) = source.get_mut(key) else {
        return Ok(());
    };
    let text = value
        .as_str()
        .ok_or_else(|| format!("{key} must be a path"))?;
    if text.is_empty() {
        source.remove(key);
    } else if !text.contains("${") {
        *value = base.join(text).to_str().ok_or("path is not UTF-8")?.into();
    }
    Ok(())
}

fn env_name(text: &str) -> Option<&str> {
    let name = text
        .strip_prefix("${")
        .and_then(|text| text.strip_suffix('}'))
        .or_else(|| text.strip_prefix('$'))?;
    let mut chars = name.bytes();
    let first = chars.next()?;
    ((first.is_ascii_alphabetic() || first == b'_')
        && chars.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'))
    .then_some(name)
}

fn secret(
    target: &mut Mapping,
    key: &str,
    value: Option<Value>,
    canonical: &str,
    notices: &mut BTreeSet<String>,
) {
    let previous = value.as_ref().and_then(Value::as_str).and_then(env_name);
    let name = previous.unwrap_or(canonical);
    target.insert(key.into(), format!("${{{name}}}").into());
    if previous.is_none() {
        notices.insert(format!(
            "{canonical}: set this environment variable before starting Rust"
        ));
    }
}

fn page_dir(
    cwd: &Path,
    feature: &str,
    variable: &str,
    environment: &LegacyEnv,
    notices: &mut BTreeSet<String>,
) -> Value {
    let dir: PathBuf = cwd.join("modules").join(feature).join("pages");
    if environment.get(variable).is_some() || !dir.join("index.html").is_file() {
        notices.insert(format!(
            "{feature}.pages_dir: set {variable} to the existing page assets"
        ));
        format!("${{{variable}}}").into()
    } else {
        dir.to_string_lossy().as_ref().into()
    }
}

fn quoted_references(yaml: &str) -> String {
    let mut out = String::with_capacity(yaml.len());
    for line in yaml.lines() {
        if let Some((prefix, value)) = line.rsplit_once(": ")
            && value.starts_with("${")
            && env_name(value).is_some()
        {
            out.push_str(prefix);
            out.push_str(": \"");
            out.push_str(value);
            out.push('"');
        } else {
            out.push_str(line);
        }
        out.push('\n');
    }
    out
}
