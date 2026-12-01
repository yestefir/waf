use super::*;

impl Maintenance {
    pub async fn close(&self) {
        if let Some(redis) = &self.redis {
            redis.close().await;
        }
    }

    pub fn open(
        config: &Config,
        sites: &[String],
    ) -> Result<Option<Arc<Self>>, Box<dyn std::error::Error>> {
        if !config.enabled {
            return Ok(None);
        }
        let site_key = std::env::var("WAF_TURNSTILE_SITE_KEY")
            .ok()
            .filter(|key| !key.is_empty())
            .unwrap_or_else(|| config.turnstile_site_key.clone());
        let auth_token = std::env::var("WAF_MAINTENANCE_AUTH_TOKEN").unwrap_or_default();
        let proxy_token = std::env::var("WAF_MAINTENANCE_PROXY_TOKEN").unwrap_or_default();
        let authorizer = auth::Authorizer::open(config, &auth_token, &proxy_token)?;
        Self::build(config, sites, &site_key, authorizer).map(Some)
    }

    pub(super) fn build(
        config: &Config,
        sites: &[String],
        site_key: &str,
        authorizer: Option<auth::Authorizer>,
    ) -> Result<Arc<Self>, Box<dyn std::error::Error>> {
        let redis = if config.redis_url.is_empty() {
            None
        } else {
            let mut url = parse_redis_url(&config.redis_url)?;
            let tcp = matches!(url.scheme(), "redis" | "rediss");
            let unix = url.scheme() == "unix";
            if !(tcp || unix)
                || unix && url.path().is_empty()
                || config.state_key.is_empty()
                || config.version_key.is_empty()
                || config.state_key == config.version_key
            {
                return Err("invalid maintenance Redis endpoint or keys".into());
            }
            let mut query: Vec<_> = url
                .query_pairs()
                .map(|(key, value)| (key.into_owned(), value.into_owned()))
                .collect();
            let mut seen = HashSet::new();
            query.reverse();
            query.retain(|(key, _)| seen.insert(key.clone()));
            query.reverse();
            let supported = [
                "db",
                "protocol",
                "client_name",
                "max_retries",
                "min_retry_backoff",
                "max_retry_backoff",
                "dial_timeout",
                "read_timeout",
                "write_timeout",
                "pool_fifo",
                "pool_size",
                "pool_timeout",
                "min_idle_conns",
                "max_idle_conns",
                "max_active_conns",
                "max_concurrent_dials",
                "conn_max_idle_time",
                "idle_timeout",
                "conn_max_lifetime",
                "max_conn_age",
                "conn_max_lifetime_jitter",
                "skip_verify",
            ];
            if query
                .iter()
                .any(|(key, _)| !supported.contains(&key.as_str()))
            {
                return Err("invalid maintenance Redis URL option".into());
            }
            validate_redis_query(&query)?;
            let option = |name: &str| {
                query
                    .iter()
                    .rev()
                    .find_map(|(key, value)| (key == name).then_some(value.as_str()))
            };
            let db = option("db")
                .filter(|value| !value.is_empty())
                .map(str::to_owned);
            if tcp {
                let path = percent_encoding::percent_decode_str(url.path()).decode_utf8_lossy();
                let path_parts = path
                    .split('/')
                    .filter(|part| !part.is_empty())
                    .collect::<Vec<_>>();
                if path_parts.len() > 1
                    || path_parts
                        .first()
                        .is_some_and(|value| value.parse::<i64>().is_err())
                {
                    return Err("invalid maintenance Redis database path".into());
                }
            }
            let protocol = option("protocol")
                .and_then(|value| value.parse::<i64>().ok())
                .filter(|protocol| *protocol >= 2)
                .unwrap_or(3)
                .to_string();
            if option("skip_verify").is_some() && url.scheme() != "rediss" {
                return Err("skip_verify requires a rediss URL".into());
            }
            let skip_verify =
                option("skip_verify").is_some_and(|value| matches!(value, "true" | "1"));
            let connection_timeout =
                redis_timeout_option(option("dial_timeout"), Duration::from_secs(5))?;
            let response_timeout =
                redis_timeout_option(option("read_timeout"), Duration::from_secs(3))?;
            let write_timeout =
                redis_timeout_option(option("write_timeout"), Duration::from_secs(3))?;
            let min_retry_delay =
                redis_backoff_option(option("min_retry_backoff"), Duration::from_millis(8))?;
            let max_retry_delay =
                redis_backoff_option(option("max_retry_backoff"), Duration::from_millis(512))?;
            let pool_size = redis_pool_size(option("pool_size"))?;
            let max_active = option("max_active_conns")
                .and_then(|value| value.parse::<i64>().ok())
                .filter(|value| *value > 0)
                .map(|value| value as usize);
            let connection_count = max_active.map_or(pool_size, |limit| limit.min(pool_size));
            let max_concurrent_dials = option("max_concurrent_dials")
                .and_then(|value| value.parse::<i64>().ok())
                .filter(|value| *value > 0)
                .map_or(pool_size, |limit| (limit as usize).min(pool_size));
            let pool_timeout = redis_pool_timeout(
                option("pool_timeout"),
                response_timeout
                    .map(|timeout| timeout + Duration::from_secs(1))
                    .unwrap_or(Duration::from_secs(30)),
            )?;
            let pool_fifo = option("pool_fifo").is_some_and(|value| matches!(value, "true" | "1"));
            let idle_timeout = redis_pool_duration(
                option("conn_max_idle_time").or_else(|| option("idle_timeout")),
                Some(Duration::from_secs(30 * 60)),
            )?;
            let max_lifetime = redis_pool_duration(
                option("conn_max_lifetime").or_else(|| option("max_conn_age")),
                None,
            )?;
            let max_lifetime_jitter =
                redis_pool_duration(option("conn_max_lifetime_jitter"), None)?
                    .unwrap_or_default()
                    .min(max_lifetime.unwrap_or_default());
            let max_idle_conns = option("max_idle_conns")
                .and_then(|value| value.parse::<i32>().ok())
                .filter(|value| *value > 0)
                .map(|value| value as usize);
            let min_idle_conns = option("min_idle_conns")
                .and_then(|value| value.parse::<i32>().ok())
                .filter(|value| *value > 0)
                .map_or(0, |value| (value as usize).min(connection_count));
            let retries = match option("max_retries") {
                None | Some("") | Some("0") => 3,
                Some("-1") => 0,
                Some(value) if value.starts_with('-') => 0,
                Some(value) => value
                    .parse::<usize>()
                    .map_err(|_| "invalid maintenance Redis retry count")?,
            };
            if let Some(db) = db.filter(|_| tcp) {
                db.parse::<i64>()
                    .map_err(|_| "invalid maintenance Redis database")?;
                url.set_path(&format!("/{db}"));
            }
            query.retain(|(key, _)| {
                !(tcp && key == "db") && key != "skip_verify" && key != "protocol"
            });
            query.push(("protocol".into(), protocol));
            url.set_query(None);
            if !query.is_empty() {
                url.query_pairs_mut().extend_pairs(query.iter());
            }
            url.set_fragment((url.scheme() == "rediss" && skip_verify).then_some("insecure"));
            let client = redis::Client::open(url).map_err(|_| "invalid maintenance.redis_url")?;
            let now = Instant::now();
            let connections = (0..connection_count)
                .map(|_| {
                    Ok(Arc::new(RedisPoolSlot {
                        connection: StdMutex::new(None),
                        permit: Arc::new(Semaphore::new(1)),
                        expires_at: StdMutex::new(None),
                        last_used: StdMutex::new(now),
                        connected: AtomicBool::new(false),
                        max_lifetime,
                        max_lifetime_jitter,
                    }))
                })
                .collect::<Result<Vec<_>, redis::RedisError>>()?;
            Some(Arc::new(RedisState {
                connections: Arc::new(connections),
                permits: Arc::new(Semaphore::new(connection_count)),
                dial_permits: Arc::new(Semaphore::new(max_concurrent_dials)),
                available: Arc::new(Notify::new()),
                pool_timeout,
                pool_fifo,
                idle_timeout,
                max_idle_conns,
                min_idle_conns,
                warming: AtomicBool::new(false),
                max_retries: retries,
                min_retry_delay,
                max_retry_delay,
                dial_timeout: connection_timeout,
                read_timeout: response_timeout,
                write_timeout,
                client,
            }))
        };
        let mut assets = page_assets::Assets::new(page::BUILTIN);
        if let Some(dir) = &config.pages_dir {
            assets = assets
                .overlay(dir, page::OPTIONAL_FILES)
                .map_err(|error| format!("maintenance.pages_dir: {error}"))?;
        }
        let page = page::Page::load(&assets, &config.logout_path, site_key)
            .map_err(|error| format!("maintenance page: {error}"))?;
        let mut site_pages = BTreeMap::new();
        for (site, policy) in &config.sites {
            let Some(dir) = &policy.pages_dir else {
                continue;
            };
            let page = assets
                .clone()
                .overlay(dir, page::OPTIONAL_FILES)
                .and_then(|assets| page::Page::load(&assets, &config.logout_path, site_key))
                .map_err(|error| format!("maintenance page of site {site}: {error}"))?;
            site_pages.insert(site.clone(), page);
        }
        let mut host_pages = BTreeMap::new();
        for (key, dir) in &config.host_pages {
            let assets = match assets.clone().overlay(dir, page::OPTIONAL_FILES) {
                Ok(assets) => assets,
                // A directory without page files yet is not an error.
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => continue,
                Err(error) => return Err(format!("maintenance page of {key}: {error}").into()),
            };
            let page = page::Page::load(&assets, &config.logout_path, site_key)
                .map_err(|error| format!("maintenance page of {key}: {error}"))?;
            host_pages.insert(key.clone(), page);
        }
        let excluded = config
            .sites
            .iter()
            .filter(|(_, policy)| policy.enabled == Some(false))
            .map(|(site, _)| site.clone())
            .collect();
        let store = Arc::new(Self {
            global: Slot::new(
                config.state_key.clone(),
                config.version_key.clone(),
                redis.is_some(),
            ),
            redis,
            site_slots: StdMutex::new(BTreeMap::new()),
            sites: sites.to_vec(),
            excluded,
            state_key: config.state_key.clone(),
            version_key: config.version_key.clone(),
            login_pages: config.login_pages.clone(),
            auth_paths: config.auth_paths.clone(),
            static_paths: config.static_paths.clone(),
            authorizer,
            page,
            site_pages,
            host_pages,
        });
        if let Some(redis) = store
            .redis
            .as_ref()
            .filter(|redis| redis.min_idle_conns > 0)
            .cloned()
        {
            tokio::spawn(redis.warm_min_idle());
        }
        Ok(store)
    }
}
