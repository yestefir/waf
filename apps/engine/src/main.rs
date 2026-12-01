mod admin;
mod admin_provider;
mod audit;
mod challenge;
mod config;
mod crawler;
mod events;
mod geoip_rpc;
mod identity_rpc;
mod ingress;
mod inspection_memory;
mod ip_share;
mod legacy_config;
mod maintenance;
mod modular_proxy;
mod page_assets;
mod path_policy;
mod postgres;
mod postgres_rules;
mod proxy;
mod proxy_metrics;
mod rate_limit;
mod reputation;
mod request_spool;
mod rest_api;
mod rule_bank;
mod server_auth;
mod upstream;
mod visitors;
mod websocket;

use std::{process::ExitCode, sync::Arc, time::Duration};

use axum::{
    Router,
    http::{StatusCode, header},
    response::IntoResponse,
    routing::{any, get},
};
use config::{Config, Site};
use ingress::{ConnectionPolicy, TlsListener};
use proxy::AppState;
use rate_limit::RateLimiter;
use tokio::{net::TcpListener, sync::watch, task::JoinSet, time::timeout};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;
use tracing::{info, warn};
use waf::{body_inspect, client_ip, nextjs, rules};

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            let code = error
                .downcast_ref::<waf::module::RunError>()
                .map_or(ExitCode::FAILURE, waf::module::RunError::exit_code);
            eprintln!("Error: {error}");
            code
        }
    }
}

async fn run() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "waf=info".into()),
        )
        .with_writer(std::io::stderr)
        .init();

    let mut args = std::env::args().skip(1).peekable();
    if args.next_if(|arg| arg == "--module").is_some() {
        let selected = args.next();
        let args = args.map(Into::into);
        return match selected.as_deref() {
            Some("proxy") => modular_proxy::run(args).await,
            Some("maintenance") => maintenance::rpc::run(args).await,
            Some("challenge") => challenge::rpc::run(args).await,
            Some("challenge-agear") => challenge::adaptive::rpc::run(args).await,
            Some("crawler") => crawler::rpc::run(args).await,
            Some("reputation") => reputation::rpc::run(args).await,
            Some("postgres") => postgres::rpc::run(args).await,
            Some("ip-share") => ip_share::rpc::run(args).await,
            Some("server-auth") => server_auth::run(args).await,
            Some("rest-api") => rest_api::run(args).await,
            Some("audit") => audit::run(args).await,
            Some("events") => events::rpc::run(args).await,
            Some("geoip") => geoip_rpc::run(args).await,
            Some("identity") => identity_rpc::run(args).await,
            Some("admin") => admin_provider::run(args).await,
            _ => Err("usage: waf --module <proxy|maintenance|challenge|challenge-agear|crawler|reputation|postgres|ip-share|server-auth|rest-api|admin|audit|events|geoip|identity> [--waf-describe]".into()),
        };
    }
    if args.next_if(|arg| arg == "--migrate-settings").is_some() {
        let (Some(input), Some(output), None) = (args.next(), args.next(), args.next()) else {
            return Err("usage: waf --migrate-settings settings.yml waf.yml".into());
        };
        return legacy_config::run(input.as_ref(), output.as_ref());
    }
    let check = args.next_if(|arg| arg == "--check").is_some();
    let path = args.next().unwrap_or_else(|| "waf.yml".into());
    if args.next().is_some() {
        return Err(
            "usage: waf [--check] [waf.yml] or waf --migrate-settings settings.yml waf.yml".into(),
        );
    }
    let cfg = Config::load(&path)?;
    serve(cfg, check.then_some(path), None).await
}

async fn serve(
    cfg: Config,
    check: Option<String>,
    modular: Option<modular_proxy::Serving>,
) -> Result<(), Box<dyn std::error::Error>> {
    let metrics_listen = modular
        .as_ref()
        .and_then(|runtime| runtime.metrics_listen.as_deref())
        .map(str::to_owned)
        .or_else(|| cfg.metrics_listen.clone());
    let maintenance = maintenance::Maintenance::open(&cfg.maintenance)?;
    let identity =
        waf::identity::Service::open(&cfg.identity, waf::geoip::Resolver::open(&cfg.geoip)?)?
            .map(Arc::new);
    let shared_ips = ip_share::Lists::open(&cfg.ip_share)?;
    let database_options = postgres::options(&cfg.postgres)?;
    if shared_ips
        .as_ref()
        .is_some_and(|lists| lists.push_enabled())
        && database_options.is_none()
    {
        return Err("ip_share.push.enabled requires postgres.url".into());
    }
    let redis_state = cfg.redis.store()?;
    let crawler = crawler::Verifier::open(&cfg.crawler, redis_state.clone())?;
    let challenge = challenge::Challenge::open(&cfg, redis_state.clone())?;
    let tls = ingress::load_tls(&cfg.tls)?;
    let rules = Arc::new(
        rule_bank::RuleBank::open(&cfg).map_err(|err| -> Box<dyn std::error::Error> { err })?,
    );
    let limiter = Arc::new(RateLimiter::new(&cfg.rate_limit, &cfg.skip_paths)?);
    if let Some(path) = check {
        info!(config = %path, "configuration and rules verified");
        return Ok(());
    }
    if let Some(lists) = &shared_ips {
        lists.initialize_block_lists().await?;
    }
    let (database, mut database_writer) = database_options
        .map(|options| postgres::Database::start(options, &cfg.postgres))
        .unzip();
    if let Some(database) = &database {
        rules.initialize(database).await;
    }
    let rule_database = database.clone();
    if let Some(maintenance) = &maintenance {
        maintenance.refresh(None).await;
    }
    let visitor_history = database
        .as_ref()
        .filter(|_| identity.is_some())
        .map(|db| Arc::new(visitors::History::new(db.clone())));
    let reputation = database
        .as_ref()
        .filter(|_| cfg.reputation.enabled)
        .map(|db| Arc::new(reputation::Store::new(db.clone(), cfg.reputation.clone())));
    if let Some(store) = &reputation {
        store.refresh().await?;
    }
    let (events, mut event_log) = events::Store::open(cfg.log.file.as_deref(), database).await?;
    let events = Arc::new(events);
    let mut groups: std::collections::BTreeMap<String, Vec<Site>> = Default::default();
    for site in cfg.sites.iter().cloned() {
        groups.entry(site.listen.clone()).or_default().push(site);
    }
    let proxy_timeouts = modular.as_ref().map(|runtime| runtime.timeouts);
    let upstreams = Arc::new(upstream::Upstreams::new_with_timeouts(
        &cfg,
        proxy_timeouts.and_then(|timeouts| timeouts.response_header),
        proxy_timeouts.and_then(|timeouts| timeouts.upload),
    )?);
    let tunnels = TaskTracker::new();
    let mut listeners = Vec::new();

    for (listen, sites) in groups {
        let state = Arc::new(
            AppState::new(
                &cfg,
                sites,
                rules.clone(),
                limiter.clone(),
                tunnels.clone(),
                upstreams.clone(),
                events.clone(),
            )
            .with_ip_policy(reputation.clone(), shared_ips.clone(), crawler.clone())
            .with_identity(identity.clone(), visitor_history.clone())
            .with_maintenance(maintenance.clone())
            .with_challenge(challenge.clone())
            .with_modules(modular.as_ref().map(|runtime| runtime.clients.clone())),
        );
        let mut app = Router::new()
            .route("/__waf/health", any(proxy::health))
            .route("/__waf/ready", get(proxy::ready))
            .fallback(proxy::handle);
        if let Some(runtime) = &modular {
            let (host, token, timeout) = (
                runtime.host.clone(),
                runtime.admin_token.clone(),
                runtime.status_timeout,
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
        let app = app.with_state(state);
        let bind_address = if listen.starts_with(':') {
            format!("0.0.0.0{listen}")
        } else {
            listen.clone()
        };
        let listener = TcpListener::bind(bind_address.as_str()).await?;
        listeners.push((listener, app, tls.clone(), None));
    }
    let admin_address = cfg.data_api.address()?;
    if let Some(addr) = admin_address {
        let listener = TcpListener::bind(addr).await?;
        let app = admin::router(
            &cfg,
            admin::Services {
                limiter,
                events: events.clone(),
                rules: rules.clone(),
                redis_state,
                reputation: modular
                    .as_ref()
                    .and_then(|runtime| runtime.clients.reputation.clone())
                    .map(reputation::Admin::Module)
                    .or_else(|| reputation.clone().map(reputation::Admin::Local)),
                shared_ips: shared_ips.clone(),
                ip_share_module: modular
                    .as_ref()
                    .and_then(|runtime| runtime.clients.ip_share.clone()),
                maintenance: maintenance.clone(),
                challenge,
                proxy_modules: modular.as_ref().map(|runtime| runtime.clients.clone()),
            },
        );
        listeners.push((listener, app, tls.clone(), None));
    }
    if let Some(addr) = metrics_listen.as_deref() {
        let listener = TcpListener::bind(addr).await?;
        let app = Router::new()
            .route("/metrics", get(proxy_metrics))
            .fallback(|| async { (StatusCode::NOT_FOUND, "404 page not found\n") });
        listeners.push((listener, app, None, Some(1 << 20)));
    }

    let (shutdown, _) = watch::channel(false);
    let crawler_task = crawler.map(|crawler| {
        let stop = shutdown.subscribe();
        tokio::spawn(async move { crawler.published.run(stop).await })
    });
    let ip_share_push_task = shared_ips
        .as_ref()
        .filter(|lists| lists.push_enabled())
        .cloned()
        .zip(rule_database.clone())
        .map(|(lists, database)| tokio::spawn(lists.run_push(database, shutdown.subscribe())));
    let ip_share_task = shared_ips.map(|lists| tokio::spawn(lists.run(shutdown.subscribe())));
    let reputation_task =
        reputation.map(|store| tokio::spawn(store.run(events, shutdown.subscribe())));
    let rule_reload = tokio::spawn(rules.run(
        cfg.rule_reload_interval_seconds,
        rule_database,
        shutdown.subscribe(),
    ));
    let mut servers = JoinSet::new();
    let handshake_timeout = Duration::from_secs(cfg.timeouts.tls_handshake_seconds);
    let connection_policy = ConnectionPolicy::new(
        &cfg,
        proxy_timeouts.and_then(|timeouts| timeouts.read_header),
        proxy_timeouts.and_then(|timeouts| timeouts.idle),
    );
    for (listener, app, tls, max_header_bytes) in listeners {
        let addr = listener.local_addr()?;
        let stop = shutdown.subscribe();
        info!(%addr, tls = tls.is_some(), "WAF listener ready");
        let listener_policy = max_header_bytes.map_or_else(
            || connection_policy.clone(),
            |bytes| connection_policy.clone().with_max_header_bytes(bytes),
        );
        servers.spawn(async move {
            match tls {
                Some(tls) => {
                    ingress::serve(
                        TlsListener::new(listener, tls, handshake_timeout),
                        app,
                        stop,
                        listener_policy,
                    )
                    .await
                }
                None => ingress::serve(listener, app, stop, listener_policy).await,
            }
        });
    }

    let module_stop = modular.map(|runtime| {
        let ready = runtime
            .ready
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        if let Some(ready) = ready {
            let _ = ready.send(Ok(()));
        }
        runtime.stop
    });
    let unexpected_exit = tokio::select! {
        () = serve_stop(module_stop) => None,
        result = servers.join_next() => result,
    };
    let _ = shutdown.send(true);
    match timeout(Duration::from_secs(cfg.timeouts.shutdown_seconds), async {
        while let Some(result) = servers.join_next().await {
            result??;
        }
        tunnels.close();
        tunnels.wait().await;
        if let Some(task) = reputation_task {
            task.await?;
        }
        if let Some(task) = ip_share_task {
            task.await?;
        }
        if let Some(task) = ip_share_push_task {
            task.await?;
        }
        if let Some(task) = crawler_task {
            task.await?;
        }
        tokio::join!(
            async {
                if let Some(log) = event_log.take() {
                    log.close().await;
                }
            },
            async {
                if let Some(writer) = database_writer.take() {
                    writer.close().await;
                }
            },
        );
        Ok::<_, Box<dyn std::error::Error>>(())
    })
    .await
    {
        Ok(result) => result?,
        Err(_) => {
            warn!("shutdown deadline reached with requests still in flight");
            servers.abort_all();
        }
    }
    rule_reload.abort();
    if let Some(result) = unexpected_exit {
        result??;
        return Err("listener stopped unexpectedly".into());
    }
    Ok(())
}

async fn serve_stop(module_stop: Option<CancellationToken>) {
    match module_stop {
        Some(stop) => stop.cancelled().await,
        None => shutdown_signal().await,
    }
}

async fn proxy_metrics() -> impl IntoResponse {
    (
        [(
            header::CONTENT_TYPE,
            "text/plain; version=0.0.4; charset=utf-8",
        )],
        proxy_metrics::render(),
    )
}

async fn shutdown_signal() {
    let ctrl_c = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    #[cfg(unix)]
    let terminate = async {
        if let Ok(mut signal) =
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        {
            signal.recv().await;
        }
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();
    tokio::select! { _ = ctrl_c => {}, _ = terminate => {} }
}
