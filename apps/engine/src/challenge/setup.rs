use super::*;

impl Challenge {
    pub fn open(
        cfg: &crate::config::Config,
        redis: Option<redis_state::Store>,
    ) -> Result<Option<Arc<Self>>, Box<dyn std::error::Error>> {
        let config = &cfg.challenge;
        if !config.enabled {
            return Ok(None);
        }
        let secret = std::env::var("WAF_CHALLENGE_SECRET")
            .ok()
            .filter(|key| !key.is_empty())
            .or_else(|| std::env::var("WAF_JS_CHALLENGE_SECRET").ok())
            .unwrap_or_default();
        if secret.len() < 32 {
            return Err("challenge requires WAF_CHALLENGE_SECRET of at least 32 bytes".into());
        }
        Self::build(config, &cfg.sites, &secret, redis.map(Storage::Direct)).map(Some)
    }

    pub(super) fn build(
        config: &Config,
        ingress_sites: &[crate::config::Site],
        secret: &str,
        redis: Option<Storage>,
    ) -> Result<Arc<Self>, Box<dyn std::error::Error>> {
        if !(1..=20).contains(&config.difficulty)
            || !(1..=2_591_940).contains(&config.ttl_seconds)
            || !(1..=2_591_940).contains(&config.trust_seconds)
            || config.max_replay_entries > 1_000_000
        {
            return Err("invalid challenge difficulty, TTL or replay limit".into());
        }
        if redis.is_none() && !config.allow_local_replay_storage {
            return Err("challenge requires shared Redis replay storage; set allow_local_replay_storage: true only for a single process".into());
        }
        if redis.is_none() {
            tracing::warn!(
                "challenge replay protection is process-local; tokens may be reused across replicas"
            );
        }
        let mut adaptive_config = config.adaptive.clone();
        adaptive_config.normalize();
        adaptive_config.validate()?;
        let reputation = risk::Provider::open(&config.risk)?;
        let mut sites = config.sites.clone();
        if let Some(site) = sites.keys().find(|site| !valid_site_id(site)) {
            return Err(format!("invalid challenge site id: {site}").into());
        }
        for site in ingress_sites {
            if site.challenge {
                sites
                    .entry(site.name.clone())
                    .or_default()
                    .always_challenge
                    .get_or_insert(true);
            }
        }
        // The module does not know the proxy's sites and passes none.
        if let Some((site, _)) = sites.iter().find(|(name, policy)| {
            policy.pages_dir.is_some()
                && !ingress_sites.is_empty()
                && !ingress_sites.iter().any(|site| &site.name == *name)
        }) {
            return Err(format!("challenge.sites: unknown site {site:?}").into());
        }
        let overrides = SiteOverrides::open(redis.clone(), config.site_overrides_file.clone())
            .map_err(|error| format!("challenge site overrides: {error}"))?;
        let mut assets = page_assets::Assets::new(BUILTIN_PAGE);
        if let Some(dir) = &config.pages_dir {
            assets = assets
                .overlay(dir, &[])
                .map_err(|error| format!("challenge.pages_dir: {error}"))?;
        }
        let template =
            load_template(&assets).map_err(|error| format!("challenge page: {error}"))?;
        let mut site_templates = BTreeMap::new();
        for (site, policy) in &sites {
            let Some(dir) = &policy.pages_dir else {
                continue;
            };
            let template = assets
                .clone()
                .overlay(dir, &[])
                .map_err(Into::into)
                .and_then(|assets| load_template(&assets))
                .map_err(|error| format!("challenge page of site {site}: {error}"))?;
            site_templates.insert(site.clone(), template);
        }
        Ok(Arc::new(Self {
            key: hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes()),
            prefix: format!(
                "challenge:v1:{}",
                hex(digest(&SHA256, secret.as_bytes()).as_ref())
            ),
            template,
            site_templates,
            difficulty: config.difficulty,
            mode: config.mode,
            ttl: config.ttl_seconds,
            trust_ttl: config.trust_seconds,
            always: config.always_challenge,
            exempt_paths: config.exempt_paths.clone().unwrap_or_else(|| AllowedPaths::patterns([
                r"^/_next/static/",
                r"\.(?:js|mjs|css|woff2?|ttf|otf|eot|png|jpe?g|gif|svg|webp|avif|ico|bmp|webmanifest)$",
                r"^/robots\.txt$", r"^/sitemap", r"^/\.well-known/", r"^/health$",
                r"^/(?:api/)?(?:auth/|search)",
            ])),
            use_static_paths: config.exempt_paths.is_none(),
            sites,
            overrides,
            adaptive: adaptive_config.enabled.then(|| adaptive::Controller::new(
                adaptive_config,
            )),
            risk_based: config.risk.enabled,
            risky_ttl: config.risk.risky_ttl_seconds,
            clean_difficulty_cap: config.risk.clean_difficulty_cap,
            reputation,
            max_entries: if config.max_replay_entries == 0 {
                Config::default().max_replay_entries
            } else {
                config.max_replay_entries
            },
            redis,
            pending_risk: Arc::new(Semaphore::new(64)),
            local: Mutex::default(),
            pages: AtomicU64::new(0),
            attempts: AtomicU64::new(0),
            verified: AtomicU64::new(0),
            storage_errors: AtomicU64::new(0),
            nonce_retry_at: AtomicU64::new(0),
            rejected: Mutex::default(),
            solve_sum_ns: AtomicU64::new(0),
            solve_buckets: std::array::from_fn(|_| AtomicU64::new(0)),
        }))
    }
}

/// Assembles one challenge page and checks that it can carry a proof request.
pub(super) fn load_template(
    assets: &page_assets::Assets,
) -> Result<String, Box<dyn std::error::Error>> {
    let template = assets.assemble(&PAGE_SCRIPTS)?;
    let page_budget = [
        ("__WAF_TOKEN__", 512usize),
        ("__WAF_DIFFICULTY__", 2),
        ("__WAF_TARGET__", 32),
        ("__WAF_MODE__", 11),
        ("__WAF_RAY__", 16),
        ("__WAF_RISK__", 10),
    ]
    .into_iter()
    .try_fold(template.len(), |budget, (marker, size)| {
        budget.checked_add(
            template
                .matches(marker)
                .count()
                .checked_mul(size.saturating_sub(marker.len()))?,
        )
    });
    if page_budget.is_none_or(|budget| budget > MAX_PAGE_BYTES) {
        return Err("challenge page including token expansion exceeds 256 KiB".into());
    }
    for marker in [
        "__WAF_TOKEN__",
        "__WAF_DIFFICULTY__",
        "__WAF_MODE__",
        "__WAF_TARGET__",
    ] {
        if !template.contains(marker) {
            return Err(format!("challenge page missing {marker}").into());
        }
    }
    Ok(template)
}
