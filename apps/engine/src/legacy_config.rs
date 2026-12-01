use std::{
    collections::{BTreeMap, BTreeSet},
    env, fs,
    io::Write,
    path::{Path, PathBuf},
};

use serde_yaml::{Mapping, Value};

mod legacy_env;
use legacy_env::LegacyEnv;

mod sections;
use sections::*;
mod values;
use values::*;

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
