use super::*;

pub(crate) fn valid_migration_table(value: &str) -> bool {
    let bytes = value.as_bytes();
    (1..=63).contains(&bytes.len())
        && matches!(bytes[0], b'a'..=b'z' | b'_')
        && bytes[1..]
            .iter()
            .all(|byte| matches!(byte, b'a'..=b'z' | b'0'..=b'9' | b'_'))
}

impl Config {
    pub fn load(path: &str) -> Result<Self, Box<dyn std::error::Error>> {
        Self::load_with(path, None)
    }

    /// Loads the file. The sites come from the published settings when there
    /// are some, or from `sites` when a candidate is being checked.
    pub fn load_with(
        path: &str,
        sites: Option<Vec<Site>>,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let selected = PathBuf::from(path);
        let raw = fs::read_to_string(&selected)?;
        let expanded = expand_env(&raw)?;
        let mut cfg: Self = serde_yaml::from_str(&expanded)?;
        let sites = match sites {
            Some(sites) => Some(sites),
            None => cfg
                .managed_store(&selected)
                .published()
                .map_err(|error| format!("managed settings: {error}"))?
                .map(|document| document.sites),
        };
        if let Some(sites) = sites {
            let names: std::collections::HashSet<&str> =
                sites.iter().map(|site| site.name.as_str()).collect();
            cfg.challenge.retain_sites(&names);
            cfg.maintenance.retain_sites(&names);
            cfg.sites = sites;
        }
        cfg.validate(&selected)?;
        Ok(cfg)
    }

    pub fn managed_store(&self, config_path: &Path) -> crate::managed::Store {
        let base = config_path.parent().unwrap_or_else(|| Path::new("."));
        crate::managed::Store::new(
            base.join(
                self.managed_dir
                    .as_deref()
                    .unwrap_or_else(|| Path::new("managed")),
            ),
        )
    }

    pub(crate) fn validate(&mut self, path: &Path) -> Result<(), Box<dyn std::error::Error>> {
        if let Some(address) = &self.metrics_listen {
            validate_metrics_listen(address)?;
        }
        self.trusted_domains.append(&mut self.paths.trusted_domains);
        self.postgres.url = self.postgres.url.trim().to_owned();
        self.identity_callback = crate::admin::callback_options(self)?;
        if self.reputation.enabled
            && (self.postgres.url.is_empty()
                || !(1..=8760).contains(&self.reputation.window_hours)
                || self.reputation.threshold < 1
                || !(0..=8760).contains(&self.reputation.ban_hours)
                || !(1..=86400).contains(&self.reputation.scan_interval_seconds)
                || !(1..=86400).contains(&self.reputation.refresh_interval_seconds))
        {
            return Err("invalid reputation policy or missing postgres.url".into());
        }
        if self.postgres.retention_days <= 0 {
            self.postgres.retention_days = 90;
        }
        if self.postgres.purge_interval_minutes <= 0 {
            self.postgres.purge_interval_minutes = 60;
        }
        if !valid_migration_table(&self.postgres.migrations_table) {
            return Err(format!(
                "config: database.migrations_table {:?} is not a valid lowercase identifier",
                self.postgres.migrations_table
            )
            .into());
        }
        if self.sites.is_empty() {
            return Err("configuration must define at least one site".into());
        }
        if proxy_networks_cover_family(
            self.trusted_proxies
                .iter()
                .chain(self.cloudflare_proxies.iter()),
        ) {
            return Err("trusted proxy ranges must not cover all IPv4 or IPv6 addresses".into());
        }
        let mut names = std::collections::HashSet::new();
        let mut listens = std::collections::HashMap::<String, Vec<&str>>::new();
        for site in &mut self.sites {
            if site.name.is_empty() || !names.insert(site.name.clone()) || site.listen.is_empty() {
                return Err("unique site names and listen addresses required".into());
            }
            let mut allowed_methods = std::collections::HashSet::new();
            for method in &site.allowed_methods {
                if http::Method::from_bytes(method.as_bytes()).is_err()
                    || matches!(method.as_str(), "CONNECT" | "TRACE" | "TRACK")
                    || !allowed_methods.insert(method)
                {
                    return Err(format!(
                        "site {}: invalid, reserved or duplicate allowed method {method:?}",
                        site.name
                    )
                    .into());
                }
            }
            let listen_address = if site.listen.starts_with(':') {
                format!("0.0.0.0{}", site.listen)
            } else {
                site.listen.clone()
            };
            let listen = listen_address
                .parse::<http::uri::Authority>()
                .map_err(|error| format!("site {} listen address: {error}", site.name))?;
            if listen.host().is_empty() || listen.port_u16().is_none() {
                return Err(format!("site {}: invalid listen address", site.name).into());
            }
            site.upstream = normalize_upstream(&site.upstream)
                .map_err(|err| format!("site {} upstream: {err}", site.name))?;
            if let Some(upstream) = &mut site.ws_upstream {
                *upstream = normalize_upstream(upstream)
                    .map_err(|err| format!("site {} ws_upstream: {err}", site.name))?;
                if site.ws_routes.is_empty() {
                    site.ws_routes.push(WsRoute {
                        path: "/socket.io".into(),
                        strip_prefix: String::new(),
                    });
                }
                for route in &mut site.ws_routes {
                    if !route.path.starts_with('/')
                        || route.path.contains(['?', '#', '\\'])
                        || route.path.chars().any(char::is_control)
                        || !route.strip_prefix.is_empty() && !route.strip_prefix.starts_with('/')
                    {
                        return Err(format!(
                            "site {}: invalid WebSocket route {:?}",
                            site.name, route.path
                        )
                        .into());
                    }
                    route.path = route.path.trim_end_matches('/').to_owned();
                }
            } else if !site.ws_routes.is_empty() {
                return Err(format!("site {}: ws_routes requires ws_upstream", site.name).into());
            }
            if site.challenge && !self.challenge.enabled() {
                return Err(
                    format!("site {}: challenge requires challenge.enabled", site.name).into(),
                );
            }
            if site.max_body_bytes == Some(0)
                || site.max_action_bytes == Some(0)
                || site
                    .nextjs
                    .as_ref()
                    .is_some_and(|settings| settings.max_action_bytes == Some(0))
                || site.max_concurrent_requests == Some(0)
                || site
                    .max_concurrent_requests
                    .is_some_and(|limit| limit > tokio::sync::Semaphore::MAX_PERMITS)
            {
                return Err(format!(
                    "site {}: body/action/concurrency limits must be positive",
                    site.name
                )
                .into());
            }
            for host in &mut site.hosts {
                *host = normalize_host(host);
            }
            if site.rule_packs.as_ref().is_some_and(|packs| {
                packs.iter().collect::<std::collections::HashSet<_>>().len() != packs.len()
            }) {
                return Err(format!("site {}: duplicate rule pack", site.name).into());
            }
            normalize_image_hosts(&site.name, &mut site.nextjs_image_hosts)?;
            if let Some(hosts) = site
                .nextjs
                .as_mut()
                .and_then(|settings| settings.image_hosts.as_mut())
            {
                normalize_image_hosts(&site.name, hosts)?;
            }
            let hosts = listens.entry(site.listen.clone()).or_default();
            if site.hosts.is_empty() {
                hosts.push("");
            } else {
                for host in &site.hosts {
                    if host.is_empty() {
                        return Err(format!("duplicate or empty host {host:?}").into());
                    }
                    hosts.push(host);
                }
            }
        }
        if let Some(site) = self
            .maintenance
            .site_names()
            .find(|site| !names.contains(*site))
        {
            return Err(format!("maintenance.sites: unknown site {site:?}").into());
        }
        for hosts in listens.values() {
            let mut seen = std::collections::HashSet::new();
            for host in hosts {
                if !seen.insert(host) {
                    return Err(format!("duplicate or empty host {host:?}").into());
                }
            }
        }
        if let Some(admin) = self.data_api.address()? {
            if !admin.ip().is_loopback() && !self.tls.enabled {
                return Err("data_api.listen requires TLS when bound outside loopback".into());
            }
            if admin.port() != 0
                && self.sites.iter().any(|site| {
                    let Some((host, port)) = site.listen.rsplit_once(':') else {
                        return false;
                    };
                    port.parse::<u16>().is_ok_and(|port| {
                        admin.port() == port
                            && site.listen.parse::<SocketAddr>().map_or(true, |listen| {
                                admin.ip() == listen.ip()
                                    || admin.ip().is_unspecified()
                                    || listen.ip().is_unspecified()
                                    || host.eq_ignore_ascii_case("localhost")
                            })
                    })
                })
            {
                return Err("data_api.listen overlaps a proxy listener".into());
            }
        }
        if self.limits.chunk_paths.is_empty() {
            self.limits.chunk_paths = vec!["upload/chunk".into(), "chunked/chunk".into()];
        }
        if self.limits.max_connections == 0
            || self.limits.max_connections > tokio::sync::Semaphore::MAX_PERMITS
            || self.limits.max_url_length == 0
            || self.limits.max_header_bytes == 0
            || self.limits.max_body_bytes == 0
            || self.limits.max_action_bytes == 0
            || self.limits.max_concurrent_requests == 0
            || self.limits.max_concurrent_requests > tokio::sync::Semaphore::MAX_PERMITS
            || self.limits.max_request_spool_bytes == 0
            || self.limits.max_inspection_memory_bytes < crate::inspection_memory::UNIT_BYTES
            || self
                .limits
                .max_inspection_memory_bytes
                .div_ceil(crate::inspection_memory::UNIT_BYTES)
                > tokio::sync::Semaphore::MAX_PERMITS as usize
        {
            return Err(
                "invalid connection/URL/header/body/concurrency/inspection-memory limits".into(),
            );
        }
        if self.upstream_pool.max_in_flight_per_origin > tokio::sync::Semaphore::MAX_PERMITS
            || self.upstream_pool.dial_timeout_seconds == 0
        {
            return Err("invalid upstream pool limits".into());
        }
        let now = tokio::time::Instant::now();
        let seconds = [
            self.timeouts.request_body_seconds,
            self.timeouts.read_header_seconds,
            self.timeouts.read_seconds.unwrap_or_default(),
            self.timeouts.write_seconds,
            self.timeouts.idle_seconds,
            self.timeouts.upstream_seconds,
            self.timeouts.upload_seconds,
            self.timeouts.shutdown_seconds,
            self.timeouts.tls_handshake_seconds,
            self.upstream_pool.dial_timeout_seconds,
            self.upstream_pool.idle_conn_seconds.unwrap_or_default(),
            self.upstream_pool
                .response_header_seconds
                .unwrap_or_default(),
        ];
        if seconds.into_iter().any(|seconds| {
            now.checked_add(std::time::Duration::from_secs(seconds))
                .is_none()
        }) {
            return Err("configured timeout is out of range".into());
        }
        let config_dir = path.parent().unwrap_or_else(|| Path::new("."));
        crate::acme::validate(self, config_dir)?;
        self.maintenance.resolve(config_dir);
        self.challenge.resolve(config_dir);
        if let Some(root) = self
            .pages_dir
            .take()
            .filter(|dir| !dir.as_os_str().is_empty())
        {
            let root = config_dir.join(root);
            self.maintenance
                .set_host_pages(crate::page_assets::host_dirs(
                    &root,
                    &self.sites,
                    "maintenance",
                ));
            self.challenge.set_host_pages(crate::page_assets::host_dirs(
                &root,
                &self.sites,
                "challenge",
            ));
            self.pages_dir = Some(root);
        }
        self.log.file = self
            .log
            .file
            .take()
            .filter(|path| !path.as_os_str().is_empty())
            .map(|path| config_dir.join(path));
        for dir in self.rules_dir.iter_mut().chain(
            self.sites
                .iter_mut()
                .filter_map(|site| site.rules_overlay_dir.as_mut()),
        ) {
            if dir.as_os_str().is_empty() {
                return Err("rule directory must not be empty".into());
            }
            *dir = config_dir.join(&dir);
        }
        if now
            .checked_add(std::time::Duration::from_secs(
                self.rule_reload_interval_seconds,
            ))
            .is_none()
        {
            return Err("rule reload interval is out of range".into());
        }
        if self.tls.enabled {
            if self.tls.cert_file.as_os_str().is_empty()
                || self.tls.key_file.as_os_str().is_empty()
                || self.timeouts.tls_handshake_seconds == 0
            {
                return Err(
                    "TLS requires cert_file, key_file and a positive handshake timeout".into(),
                );
            }
            self.tls.cert_file = config_dir.join(&self.tls.cert_file);
            self.tls.key_file = config_dir.join(&self.tls.key_file);
        }
        crate::site_tls::validate(self, config_dir)?;
        Ok(())
    }
}

pub(super) fn validate_metrics_listen(address: &str) -> Result<(), Box<dyn std::error::Error>> {
    let (host, port) = if let Some(value) = address.strip_prefix('[') {
        let (host, suffix) = value
            .split_once(']')
            .ok_or("metrics_listen: invalid address")?;
        let port = suffix
            .strip_prefix(':')
            .ok_or("metrics_listen: invalid address")?;
        (host, port)
    } else {
        let (host, port) = address
            .rsplit_once(':')
            .ok_or("metrics_listen: invalid address")?;
        if host.contains(':') {
            return Err("metrics_listen: IPv6 addresses must be bracketed".into());
        }
        (host, port)
    };
    port.parse::<u16>()
        .map_err(|_| "metrics_listen: invalid port")?;
    if host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|address| address.is_loopback())
    {
        Ok(())
    } else {
        Err("metrics_listen must be a loopback address".into())
    }
}

pub(super) fn proxy_networks_cover_family<'a>(networks: impl Iterator<Item = &'a IpNet>) -> bool {
    let mut ipv4 = Vec::new();
    let mut ipv6 = Vec::new();
    for network in networks {
        match network {
            IpNet::V4(network) => ipv4.push((
                u128::from(u32::from(network.network())),
                u128::from(u32::from(network.broadcast())),
            )),
            IpNet::V6(network) => ipv6.push((
                u128::from(network.network()),
                u128::from(network.broadcast()),
            )),
        }
    }
    covers_entire_range(&mut ipv4, u128::from(u32::MAX))
        || covers_entire_range(&mut ipv6, u128::MAX)
}

pub(super) fn covers_entire_range(ranges: &mut [(u128, u128)], max: u128) -> bool {
    ranges.sort_unstable_by_key(|range| range.0);
    let mut next = 0;
    for (start, end) in ranges.iter().copied() {
        if start > next {
            return false;
        }
        if end >= max {
            return true;
        }
        next = next.max(end + 1);
    }
    false
}

pub fn normalize_host(host: &str) -> String {
    let host = if let Some(bracketed) = host.strip_prefix('[') {
        match bracketed.split_once(']') {
            Some((host, suffix)) if suffix.is_empty() || suffix.starts_with(':') => host,
            _ => host,
        }
    } else if host.matches(':').count() == 1 {
        host.split_once(':').map_or(host, |(host, _)| host)
    } else {
        host
    };
    host.trim_end_matches('.').to_ascii_lowercase()
}

pub(super) fn normalize_upstream(value: &str) -> Result<String, &'static str> {
    let upstream = url::Url::parse(value).map_err(|_| "invalid upstream URL")?;
    if !matches!(upstream.scheme(), "http" | "https")
        || upstream.host_str().is_none()
        || upstream.query().is_some()
        || upstream.fragment().is_some()
        || !upstream.username().is_empty()
        || upstream.password().is_some()
    {
        return Err("expected an HTTP(S) upstream without credentials, query or fragment");
    }
    Ok(upstream.as_str().trim_end_matches('/').to_owned())
}

pub(super) fn expand_env(raw: &str) -> Result<String, Box<dyn std::error::Error>> {
    let mut result = String::with_capacity(raw.len());
    let mut rest = raw;
    while let Some(start) = rest.find("${") {
        result.push_str(&rest[..start]);
        rest = &rest[start + 2..];
        let end = rest.find('}').ok_or("unterminated ${ENV} expression")?;
        let name = &rest[..end];
        let value = env::var(name)
            .map_err(|_| format!("required environment variable {name} is not set"))?;
        result.push_str(
            &value
                .replace('\\', "\\\\")
                .replace('"', "\\\"")
                .replace('\n', "\\n")
                .replace('\r', "\\r"),
        );
        rest = &rest[end + 1..];
    }
    result.push_str(rest);
    Ok(result)
}

fn normalize_image_hosts(
    site: &str,
    hosts: &mut [String],
) -> Result<(), Box<dyn std::error::Error>> {
    let mut image_hosts = std::collections::HashSet::new();
    for host in hosts {
        let parsed = url::Host::parse(host.trim())
            .map_err(|_| format!("site {}: invalid nextjs_image_hosts entry {host:?}", site))?;
        *host = match parsed {
            url::Host::Domain(domain) => domain.trim_end_matches('.').to_ascii_lowercase(),
            url::Host::Ipv4(address) => address.to_string(),
            url::Host::Ipv6(address) => address.to_string(),
        };
        if host.is_empty() || !image_hosts.insert(host.clone()) {
            return Err(format!(
                "site {}: duplicate or empty nextjs_image_hosts entry {host:?}",
                site
            )
            .into());
        }
    }
    Ok(())
}
