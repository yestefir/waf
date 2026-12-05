use super::*;

impl AppState {
    pub fn new(
        cfg: &Config,
        sites: Vec<Site>,
        rules: Arc<RuleBank>,
        limiter: Arc<RateLimiter>,
        tunnels: TaskTracker,
        upstreams: Arc<Upstreams>,
        events: Arc<Store>,
    ) -> Self {
        let ingress_tls = sites
            .first()
            .is_some_and(|site| crate::site_tls::enabled(site, &cfg.tls));
        let sites = sites
            .into_iter()
            .map(|site| SiteRuntime {
                packs: rule_packs::Detection::default(),
                permits: Arc::new(Semaphore::new(
                    site.max_concurrent_requests
                        .unwrap_or(cfg.limits.max_concurrent_requests),
                )),
                modular_active: Arc::default(),
                site,
            })
            .collect();
        Self {
            sites,
            client_ips: Resolver::new(&cfg.trusted_proxies, &cfg.cloudflare_proxies),
            allow: cfg.ip_filter.allow.clone(),
            block: cfg.ip_filter.block.clone(),
            block_empty_user_agent: cfg.ip_filter.block_empty_user_agent,
            limits: cfg.limits.clone(),
            inspection_timeout: Duration::from_secs(cfg.timeouts.request_body_seconds.max(1)),
            inspection_memory: InspectionMemory::new(cfg.limits.max_inspection_memory_bytes),
            request_spool: RequestSpoolBudget::new(cfg.limits.max_request_spool_bytes),
            upstream_timeout: Duration::from_secs(cfg.timeouts.upstream_seconds.max(1)),
            read_seconds: cfg.timeouts.read_seconds,
            ingress_tls,
            upstreams,
            limiter,
            rules,
            mode: cfg.mode,
            categories: cfg.rules.clone(),
            exclusions: cfg.exclusions.clone(),
            paths: cfg.paths.clone(),
            trusted_domains: cfg
                .trusted_domains
                .iter()
                .map(|value| value.trim().trim_matches('.').to_ascii_lowercase())
                .filter(|value| !value.is_empty())
                .collect(),
            tunnels,
            events,
            reputation: None,
            crawler: None,
            identity: None,
            visitor_history: None,
            maintenance: None,
            challenge: None,
            modules: None,
        }
    }

    pub fn with_modules(mut self, clients: Option<Arc<Clients>>) -> Self {
        self.modules = clients;
        self
    }

    pub fn with_identity(
        mut self,
        identity: Option<Arc<identity::Service>>,
        history: Option<Arc<visitors::History>>,
    ) -> Self {
        self.identity = identity;
        self.visitor_history = history;
        self
    }

    pub fn with_maintenance(mut self, maintenance: Option<Arc<maintenance::Maintenance>>) -> Self {
        self.maintenance = maintenance;
        self
    }

    pub fn with_challenge(mut self, challenge: Option<Arc<challenge::Challenge>>) -> Self {
        self.challenge = challenge;
        self
    }

    pub fn with_ip_policy(
        mut self,
        reputation: Option<Arc<reputation::Store>>,
        crawler: Option<Arc<crawler::Verifier>>,
    ) -> Self {
        self.reputation = reputation;
        self.crawler = crawler;
        self
    }

    pub(super) fn site(&self, request: &Request<Body>) -> Option<&SiteRuntime> {
        let host = request.uri().host().map(normalize_host).or_else(|| {
            request
                .headers()
                .get(header::HOST)?
                .to_str()
                .ok()?
                .parse::<http::uri::Authority>()
                .ok()
                .map(|authority| normalize_host(authority.host()))
        });
        self.sites
            .iter()
            .find(|site| {
                host.as_ref()
                    .is_some_and(|host| site.site.hosts.contains(host))
            })
            .or_else(|| self.sites.iter().find(|site| site.site.hosts.is_empty()))
    }
}
