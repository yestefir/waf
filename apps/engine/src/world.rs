//! The parts of the proxy that depend on the sites.
//!
//! They are built together, so a new set of settings can replace them while
//! the listeners keep accepting connections.

use std::{
    collections::BTreeMap,
    error::Error,
    sync::{Arc, Mutex, PoisonError, RwLock},
};

use axum::{
    Router,
    extract::Request,
    response::Response,
    routing::{any, get},
};
use tokio::{sync::watch, task::JoinHandle};
use tokio_util::task::TaskTracker;
use tower::{Service, ServiceExt, util::BoxCloneSyncService};
use tracing::{info, warn};
use waf::{module::Host, redis_state};

use crate::{
    admin,
    challenge::Challenge,
    config::{Config, Site},
    crawler, events,
    maintenance::Maintenance,
    managed::{Applier, ApplyReport, Manager},
    modular_proxy::{Clients, ProxyTimeoutOverrides},
    postgres,
    proxy::{self, AppState},
    rate_limit::RateLimiter,
    reputation,
    rule_bank::RuleBank,
    upstream::Upstreams,
    visitors,
};

type BoxError = Box<dyn Error>;

/// What a listener serves.
pub type App = BoxCloneSyncService<Request, Response, std::convert::Infallible>;

/// What the module runtime adds to a proxy that runs on top of it.
#[derive(Clone)]
pub struct ModularParts {
    pub clients: Arc<Clients>,
    pub host: Host,
    pub admin_token: Option<String>,
    pub status_timeout: std::time::Duration,
}

/// What lives across a settings change.
pub struct Shared {
    pub redis_state: Option<redis_state::Store>,
    pub identity: Option<Arc<waf::identity::Service>>,
    pub crawler: Option<Arc<crawler::Verifier>>,
    pub reputation: Option<Arc<reputation::Store>>,
    pub visitor_history: Option<Arc<visitors::History>>,
    pub database: Option<Arc<postgres::Database>>,
    pub events: Arc<events::Store>,
    pub limiter: Arc<RateLimiter>,
    pub tunnels: TaskTracker,
    pub modular: Option<ModularParts>,
    pub proxy_timeouts: Option<ProxyTimeoutOverrides>,
    /// Shared so a replayed management request is still refused after a change.
    pub replay_nonces: admin::ReplayNonces,
    pub site_tls: Arc<crate::site_tls::Runtime>,
}

/// What opening the configuration produces, before anything is served.
pub struct Parts {
    pub maintenance: Option<Arc<Maintenance>>,
    pub challenge: Option<Arc<Challenge>>,
    pub rules: Arc<RuleBank>,
}

pub fn open_parts(
    cfg: &Config,
    redis_state: &Option<redis_state::Store>,
) -> Result<Parts, BoxError> {
    let site_names: Vec<String> = cfg.sites.iter().map(|site| site.name.clone()).collect();
    Ok(Parts {
        maintenance: Maintenance::open(&cfg.maintenance, &site_names)?,
        challenge: Challenge::open(cfg, redis_state.clone())?,
        rules: Arc::new(RuleBank::open(cfg).map_err(|err| -> BoxError { err })?),
    })
}

/// One generation of the site-dependent parts.
pub struct World {
    /// A router for every listen address.
    pub routers: BTreeMap<String, Router>,
    pub admin: Option<Router>,
    maintenance: Option<Arc<Maintenance>>,
    challenge: Option<Arc<Challenge>>,
    stop: watch::Sender<bool>,
    rule_reload: JoinHandle<()>,
}

impl World {
    /// Stops the background work of this generation.
    pub fn retire(self) {
        let _ = self.stop.send(true);
        self.rule_reload.abort();
    }
}

/// `empty` lists listen addresses that no site uses any more.
pub async fn build(
    cfg: &Config,
    shared: &Shared,
    parts: Parts,
    manager: Option<Arc<Manager>>,
    empty: &[String],
) -> Result<World, BoxError> {
    let Parts {
        maintenance,
        challenge,
        rules,
    } = parts;
    if let Some(database) = &shared.database {
        rules.initialize(database).await;
    }
    if let Some(maintenance) = &maintenance {
        maintenance.refresh(None).await;
    }
    let upstreams = Arc::new(Upstreams::new_with_timeouts(
        cfg,
        shared
            .proxy_timeouts
            .and_then(|timeouts| timeouts.response_header),
        shared.proxy_timeouts.and_then(|timeouts| timeouts.upload),
    )?);
    let mut groups: BTreeMap<String, Vec<Site>> = BTreeMap::new();
    for site in cfg.sites.iter().cloned() {
        groups.entry(site.listen.clone()).or_default().push(site);
    }
    for listen in empty {
        groups.entry(listen.clone()).or_default();
    }
    let mut routers = BTreeMap::new();
    for (listen, sites) in groups {
        let state = Arc::new(
            AppState::new(
                cfg,
                sites,
                rules.clone(),
                shared.limiter.clone(),
                shared.tunnels.clone(),
                upstreams.clone(),
                shared.events.clone(),
            )
            .with_ip_policy(shared.reputation.clone(), shared.crawler.clone())
            .with_identity(shared.identity.clone(), shared.visitor_history.clone())
            .with_maintenance(maintenance.clone())
            .with_challenge(challenge.clone())
            .with_modules(
                shared
                    .modular
                    .as_ref()
                    .map(|modular| modular.clients.clone()),
            ),
        );
        let mut app = Router::new()
            .route("/__waf/health", any(proxy::health))
            .route("/__waf/ready", get(proxy::ready))
            .fallback(proxy::handle);
        if let Some(modular) = &shared.modular {
            let (host, token, timeout) = (
                modular.host.clone(),
                modular.admin_token.clone(),
                modular.status_timeout,
            );
            app = app.route(
                "/__waf/modules",
                any(
                    move |axum::extract::State(state): axum::extract::State<Arc<AppState>>,
                          request: axum::http::Request<axum::body::Body>| {
                        let (host, token) = (host.clone(), token.clone());
                        async move {
                            proxy::modules_status(&state, request, host, token, timeout).await
                        }
                    },
                ),
            );
        }
        routers.insert(listen, app.with_state(state));
    }
    let admin = cfg.data_api.address()?.map(|_| {
        admin::router(
            cfg,
            admin::Services {
                limiter: shared.limiter.clone(),
                events: shared.events.clone(),
                rules: rules.clone(),
                redis_state: shared.redis_state.clone(),
                reputation: shared
                    .modular
                    .as_ref()
                    .and_then(|modular| modular.clients.reputation.clone())
                    .map(reputation::Admin::Module)
                    .or_else(|| shared.reputation.clone().map(reputation::Admin::Local)),
                maintenance: maintenance.clone(),
                challenge: challenge.clone(),
                proxy_modules: shared
                    .modular
                    .as_ref()
                    .map(|modular| modular.clients.clone()),
                managed: manager,
                replay_nonces: shared.replay_nonces.clone(),
                site_tls: shared.site_tls.clone(),
            },
        )
    });
    let (stop, stopped) = watch::channel(false);
    let rule_reload = tokio::spawn(rules.run(
        cfg.rule_reload_interval_seconds,
        shared.database.clone(),
        stopped,
    ));
    Ok(World {
        routers,
        admin,
        maintenance,
        challenge,
        stop,
        rule_reload,
    })
}

/// A listener's router, replaced as settings change.
#[derive(Clone)]
pub struct Swap(Arc<RwLock<Router>>);

impl Swap {
    pub fn new(router: Router) -> Self {
        Self(Arc::new(RwLock::new(router)))
    }

    pub fn replace(&self, router: Router) {
        *self.0.write().unwrap_or_else(PoisonError::into_inner) = router;
    }

    /// What a listener serves: every request goes to the router that is current.
    pub fn app(&self) -> App {
        BoxCloneSyncService::new(self.clone())
    }
}

impl Service<Request> for Swap {
    type Response = Response;
    type Error = std::convert::Infallible;
    type Future =
        std::pin::Pin<Box<dyn Future<Output = Result<Response, std::convert::Infallible>> + Send>>;

    fn poll_ready(
        &mut self,
        _: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Result<(), Self::Error>> {
        std::task::Poll::Ready(Ok(()))
    }

    fn call(&mut self, request: Request) -> Self::Future {
        let router = self
            .0
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        Box::pin(router.oneshot(request))
    }
}

/// Puts new settings to work in the running proxy.
pub struct Reloader {
    shared: Arc<Shared>,
    swaps: BTreeMap<String, Swap>,
    admin: Option<Swap>,
    manager: Option<Arc<Manager>>,
    current: Mutex<Option<World>>,
}

impl Reloader {
    pub fn new(
        shared: Arc<Shared>,
        swaps: BTreeMap<String, Swap>,
        admin: Option<Swap>,
        manager: Option<Arc<Manager>>,
        world: World,
    ) -> Arc<Self> {
        Arc::new(Self {
            shared,
            swaps,
            admin,
            manager,
            current: Mutex::new(Some(world)),
        })
    }

    /// Stops the background work of the current generation.
    pub fn retire(&self) {
        if let Some(world) = self
            .current
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            world.retire();
        }
    }

    pub fn applier(self: &Arc<Self>) -> Applier {
        let reloader = self.clone();
        Arc::new(move |cfg| {
            let reloader = reloader.clone();
            Box::pin(async move { reloader.apply(cfg).await })
        })
    }

    async fn apply(&self, cfg: Config) -> Result<ApplyReport, String> {
        let (tls_plan, pending) = self.shared.site_tls.prepare(&cfg)?;
        let parts =
            open_parts(&cfg, &self.shared.redis_state).map_err(|error| error.to_string())?;
        // What the running generation holds in memory carries over to the next one.
        if let Some(previous) = self
            .current
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
        {
            if let (Some(next), Some(old)) = (&parts.maintenance, &previous.maintenance) {
                next.adopt(old);
            }
            if let (Some(next), Some(old)) = (&parts.challenge, &previous.challenge) {
                next.adopt(old);
            }
        }
        let unused: Vec<String> = self
            .swaps
            .keys()
            .filter(|listen| !cfg.sites.iter().any(|site| &site.listen == *listen))
            .cloned()
            .collect();
        let world = build(&cfg, &self.shared, parts, self.manager.clone(), &unused)
            .await
            .map_err(|error| error.to_string())?;
        self.shared.site_tls.apply(tls_plan, &pending);
        for (listen, router) in &world.routers {
            if !pending.contains(listen)
                && let Some(swap) = self.swaps.get(listen)
            {
                swap.replace(router.clone());
            }
        }
        if let (Some(swap), Some(router)) = (&self.admin, &world.admin) {
            swap.replace(router.clone());
        }
        if let Some(previous) = self
            .current
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .replace(world)
        {
            previous.retire();
        }
        if pending.is_empty() {
            info!("site settings applied");
        } else {
            warn!(listen = ?pending, "site settings applied; some listeners need a restart");
        }
        Ok(ApplyReport {
            pending_restart: pending.into_iter().collect(),
        })
    }
}
