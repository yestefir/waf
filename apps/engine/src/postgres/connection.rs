use super::*;

pub(super) fn parse_pool_duration(value: &str) -> Option<Duration> {
    value.strip_prefix('-').map_or_else(
        || parse_duration_allow_zero(value),
        |positive| parse_duration_allow_zero(positive).map(|_| Duration::ZERO),
    )
}

pub(super) fn parse_signed_pool_duration(value: &str) -> Option<(Duration, bool)> {
    let (value, negative) = value
        .strip_prefix('-')
        .map_or((value, false), |value| (value, true));
    parse_duration_allow_zero(value).map(|duration| (duration, negative))
}

pub(super) fn parse_keyword_value(input: &str) -> Result<BTreeMap<String, String>, &'static str> {
    if input.contains('\0') {
        return Err("postgres.url must be a valid PostgreSQL URL");
    }
    let chars: Vec<_> = input.chars().collect();
    let mut settings = BTreeMap::new();
    let mut index = 0;
    while index < chars.len() {
        while chars.get(index).is_some_and(|ch| ch.is_ascii_whitespace()) {
            index += 1;
        }
        if index == chars.len() {
            break;
        }
        let Some(relative_eq) = chars[index..].iter().position(|ch| *ch == '=') else {
            return Err("postgres.url must be a valid PostgreSQL URL");
        };
        let eq = index + relative_eq;
        let key = chars[index..eq]
            .iter()
            .collect::<String>()
            .trim_matches(|ch: char| ch.is_ascii_whitespace())
            .to_owned();
        if key.is_empty() || key.chars().any(|ch| ch.is_ascii_whitespace()) {
            return Err("postgres.url must be a valid PostgreSQL URL");
        }
        let key = if key == "dbname" {
            "database".to_owned()
        } else {
            key
        };
        index = eq + 1;
        while chars.get(index).is_some_and(|ch| ch.is_ascii_whitespace()) {
            index += 1;
        }
        let mut value = String::new();
        if chars.get(index) == Some(&'\'') {
            index += 1;
            let mut closed = false;
            while index < chars.len() {
                let ch = chars[index];
                index += 1;
                if ch == '\'' {
                    closed = true;
                    break;
                }
                if ch == '\\' {
                    if let Some(escaped) = chars.get(index) {
                        value.push(*escaped);
                        index += 1;
                    } else {
                        return Err("postgres.url must be a valid PostgreSQL URL");
                    }
                } else {
                    value.push(ch);
                }
            }
            if !closed {
                return Err("postgres.url must be a valid PostgreSQL URL");
            }
        } else {
            while index < chars.len() && !chars[index].is_ascii_whitespace() {
                let ch = chars[index];
                index += 1;
                if ch == '\\' {
                    if let Some(escaped) = chars.get(index) {
                        value.push(*escaped);
                        index += 1;
                    }
                } else {
                    value.push(ch);
                }
            }
        }
        if !(key == "user" && value.is_empty()) {
            settings.insert(key, value);
        }
    }
    Ok(settings)
}

pub fn options(cfg: &config::Postgres) -> Result<Option<ConnectionOptions>, &'static str> {
    if cfg.url.is_empty() {
        return Ok(None);
    }
    if !config::valid_migration_table(&cfg.migrations_table) {
        return Err("database.migrations_table is not a valid lowercase identifier");
    }
    let invalid = "postgres.url must be a valid PostgreSQL URL";
    let mut url = if cfg.url.starts_with("postgres://") || cfg.url.starts_with("postgresql://") {
        url::Url::parse(&cfg.url).map_err(|_| invalid)?
    } else {
        let settings = parse_keyword_value(&cfg.url)?;
        let mut url = url::Url::parse("postgres:///").map_err(|_| invalid)?;
        {
            let mut query = url.query_pairs_mut();
            for (key, value) in settings {
                let key = if key == "database" { "dbname" } else { &key };
                query.append_pair(key, &value);
            }
        }
        url
    };
    if !matches!(url.scheme(), "postgres" | "postgresql") {
        return Err(invalid);
    }
    apply_service_file(&mut url, invalid)?;
    let parsed = PgConnectOptions::from_url(&url).map_err(|_| invalid)?;
    let pool_option = |name: &str| {
        url.query_pairs()
            .filter(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
            .last()
    };
    let pool_integer = |name: &str, default: i32, minimum: i32| {
        pool_option(name)
            .map(|value| {
                value
                    .parse::<i32>()
                    .ok()
                    .filter(|value| *value >= minimum)
                    .ok_or(invalid)
            })
            .unwrap_or(Ok(default))
    };
    let max_connections = pool_integer(
        "pool_max_conns",
        i32::try_from(
            std::thread::available_parallelism()
                .map_or(4, usize::from)
                .max(4),
        )
        .unwrap_or(i32::MAX),
        1,
    )? as u32;
    let min_connections = pool_integer("pool_min_conns", 0, 0)? as u32;
    let min_idle_connections = pool_integer("pool_min_idle_conns", 0, 0)? as u32;
    let (max_lifetime, max_lifetime_negative) = pool_option("pool_max_conn_lifetime")
        .map(|value| parse_signed_pool_duration(&value).ok_or(invalid))
        .unwrap_or(Ok((Duration::from_secs(60 * 60), false)))?;
    let (max_lifetime_jitter, max_lifetime_jitter_negative) =
        pool_option("pool_max_conn_lifetime_jitter")
            .map(|value| parse_signed_pool_duration(&value).ok_or(invalid))
            .unwrap_or(Ok((Duration::ZERO, false)))?;
    let (idle_timeout, idle_timeout_negative) = pool_option("pool_max_conn_idle_time")
        .map(|value| parse_signed_pool_duration(&value).ok_or(invalid))
        .unwrap_or(Ok((Duration::from_secs(30 * 60), false)))?;
    let health_check_period = pool_option("pool_health_check_period")
        .map(|value| parse_pool_duration(&value).ok_or(invalid))
        .unwrap_or(Ok(Duration::from_secs(60)))?;
    if health_check_period.is_zero() {
        return Err(invalid);
    }
    let ping_timeout = pool_option("pool_ping_timeout")
        .map(|value| parse_pool_duration(&value).ok_or(invalid))
        .transpose()?;
    Ok(Some(ConnectionOptions {
        options: parsed,
        max_connections,
        min_connections: min_connections.min(max_connections),
        min_idle_connections: min_idle_connections.min(max_connections),
        max_lifetime: Some(max_lifetime),
        max_lifetime_negative,
        max_lifetime_jitter,
        max_lifetime_jitter_negative,
        idle_timeout: Some(idle_timeout),
        idle_timeout_negative,
        health_check_period,
        ping_timeout: ping_timeout.filter(|timeout| !timeout.is_zero()),
    }))
}

pub(super) fn apply_service_file(
    url: &mut url::Url,
    invalid: &'static str,
) -> Result<(), &'static str> {
    let query = url
        .query_pairs()
        .map(|(key, value)| (key.into_owned(), value.into_owned()))
        .collect::<Vec<_>>();
    let service = query
        .iter()
        .filter(|(key, _)| key == "service")
        .map(|(_, value)| value.clone())
        .last()
        .or_else(|| env::var("PGSERVICE").ok().filter(|value| !value.is_empty()));
    let Some(service) = service else {
        return Ok(());
    };
    let path = query
        .iter()
        .filter(|(key, _)| key == "servicefile")
        .map(|(_, value)| value.clone())
        .last()
        .or_else(|| {
            env::var("PGSERVICEFILE")
                .ok()
                .filter(|value| !value.is_empty())
        })
        .map(PathBuf::from)
        .or_else(default_service_file)
        .ok_or(invalid)?;
    let contents = fs::read_to_string(path).map_err(|_| invalid)?;
    let settings = parse_service_settings(&contents, &service, invalid)?;

    let mut explicit = query
        .iter()
        .map(|(key, _)| canonical_pg_key(key).to_owned())
        .collect::<BTreeSet<_>>();
    if url.host_str().is_some() {
        explicit.insert("host".to_owned());
    }
    if url.port().is_some() {
        explicit.insert("port".to_owned());
    }
    if !url.username().is_empty() {
        explicit.insert("user".to_owned());
    }
    if url.password().is_some() {
        explicit.insert("password".to_owned());
    }
    if !url.path().trim_matches('/').is_empty() {
        explicit.insert("database".to_owned());
    }

    let mut query = url.query_pairs_mut();
    for (key, value) in settings {
        let canonical = canonical_pg_key(&key);
        if explicit.contains(canonical) || matches!(canonical, "service" | "servicefile") {
            continue;
        }
        let key = if canonical == "database" {
            "dbname"
        } else {
            key.as_str()
        };
        query.append_pair(key, &value);
    }
    Ok(())
}

pub(super) fn parse_service_settings(
    contents: &str,
    service: &str,
    invalid: &'static str,
) -> Result<BTreeMap<String, String>, &'static str> {
    let mut sections = BTreeMap::<String, BTreeMap<String, String>>::new();
    let mut current = None::<String>;
    for line in contents.lines() {
        if line.len() > 65_536 {
            return Err(invalid);
        }
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            let name = line[1..line.len() - 1].to_owned();
            sections.insert(name.clone(), BTreeMap::new());
            current = Some(name);
            continue;
        }
        let Some(section) = current.as_ref() else {
            return Err(invalid);
        };
        let Some((key, value)) = line.split_once('=') else {
            return Err(invalid);
        };
        sections
            .get_mut(section)
            .expect("current service section exists")
            .insert(key.trim().to_owned(), value.trim().to_owned());
    }
    sections.remove(service).ok_or(invalid)
}

pub(super) fn canonical_pg_key(key: &str) -> &str {
    if key == "dbname" { "database" } else { key }
}

#[cfg(windows)]
pub(super) fn default_service_file() -> Option<PathBuf> {
    let home = env::var_os("USERPROFILE").or_else(|| {
        let drive = env::var_os("HOMEDRIVE")?;
        let home = env::var_os("HOMEPATH")?;
        let mut path = PathBuf::from(drive);
        path.push(home);
        Some(path.into_os_string())
    })?;
    Some(PathBuf::from(home).join(".pg_service.conf"))
}

#[cfg(not(windows))]
pub(super) fn default_service_file() -> Option<PathBuf> {
    env::var_os("HOME").map(|path| PathBuf::from(path).join(".pg_service.conf"))
}
