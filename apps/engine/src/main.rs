mod acme;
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
mod legacy_config;
mod maintenance;
mod managed;
mod modular_proxy;
mod page_assets;
mod page_template;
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
mod site_tls;
mod upstream;
mod visitors;
mod websocket;
mod world;

use std::{process::ExitCode, sync::Arc, time::Duration};

use axum::{
    Router,
    http::{StatusCode, header},
    response::IntoResponse,
    routing::get,
};
use config::Config;
use ingress::{ConnectionPolicy, TlsListener};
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
            Some("rest-api") => rest_api::run(args).await,
            Some("audit") => audit::run(args).await,
            Some("events") => events::rpc::run(args).await,
            Some("geoip") => geoip_rpc::run(args).await,
            Some("identity") => identity_rpc::run(args).await,
            Some("admin") => admin_provider::run(args).await,
            _ => Err("usage: waf --module <proxy|maintenance|challenge|challenge-agear|crawler|reputation|postgres|rest-api|admin|audit|events|geoip|identity> [--waf-describe]".into()),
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
    serve(cfg, Some(path), check, None).await
}

async fn serve(
    cfg: Config,
    config_path: Option<String>,
    check: bool,
    modular: Option<modular_proxy::Serving>,
) -> Result<(), Box<dyn std::error::Error>> {
    let metrics_listen = modular
        .as_ref()
        .and_then(|runtime| runtime.metrics_listen.as_deref())
        .map(str::to_owned)
        .or_else(|| cfg.metrics_listen.clone());
    let redis_state = cfg.redis.store()?;
    let tls = ingress::load_tls(&cfg.tls)?;
    let site_tls_plan = site_tls::Plan::load(&cfg)?;
    let parts = world::open_parts(&cfg, &redis_state)?;
    let identity =
        waf::identity::Service::open(&cfg.identity, waf::geoip::Resolver::open(&cfg.geoip)?)?
            .map(Arc::new);
    let database_options = postgres::options(&cfg.postgres)?;
    let crawler = crawler::Verifier::open(&cfg.crawler, redis_state.clone())?;
    let limiter = Arc::new(RateLimiter::new(&cfg.rate_limit, &cfg.skip_paths)?);
    if check {
        info!(config = ?config_path, "configuration and rules verified");
        return Ok(());
    }
    let site_tls = site_tls::Runtime::new(&cfg, site_tls_plan)?;
    let (database, mut database_writer) = database_options
        .map(|options| postgres::Database::start(options, &cfg.postgres))
        .unzip();
    let visitor_history = database
        .as_ref()
        .filter(|_| identity.is_some())
        .map(|db| Arc::new(visitors::History::new(db.clone())));
    let reputation = database
        .as_ref()
        .filter(|_| cfg.reputation.enabled)
        .map(|db| Arc::new(reputation::Store::new(db.clone(), cfg.reputation.clone())));
    // Waits for the schema, which the reputation store needs right away.
    if let Some(database) = &database {
        parts.rules.initialize(database).await;
    }
    if let Some(store) = &reputation {
        store.refresh().await?;
    }
    let (events, mut event_log) =
        events::Store::open(cfg.log.file.as_deref(), database.clone()).await?;
    let events = Arc::new(events);
    let tunnels = TaskTracker::new();
    let proxy_timeouts = modular.as_ref().map(|runtime| runtime.timeouts);
    let shared = Arc::new(world::Shared {
        redis_state,
        identity,
        crawler: crawler.clone(),
        reputation: reputation.clone(),
        visitor_history,
        database,
        events: events.clone(),
        limiter,
        tunnels: tunnels.clone(),
        modular: modular.as_ref().map(|runtime| world::ModularParts {
            clients: runtime.clients.clone(),
            host: runtime.host.clone(),
            admin_token: runtime.admin_token.clone(),
            status_timeout: runtime.status_timeout,
        }),
        proxy_timeouts,
        replay_nonces: Default::default(),
        site_tls: site_tls.clone(),
    });
    // Settings can be edited and applied only when the proxy is not run by the module runtime.
    let manager = match (&config_path, &modular) {
        (Some(path), None) => Some(managed::Manager::new(
            cfg.managed_store(std::path::Path::new(path)),
            path.into(),
            &cfg,
        )),
        _ => None,
    };
    let mut first = world::build(&cfg, &shared, parts, manager.clone(), &[]).await?;
    let mut listeners = Vec::new();
    let mut swaps = std::collections::BTreeMap::new();
    for (listen, router) in std::mem::take(&mut first.routers) {
        let bind_address = if listen.starts_with(':') {
            format!("0.0.0.0{listen}")
        } else {
            listen.clone()
        };
        let listener = TcpListener::bind(bind_address.as_str()).await?;
        let swap = world::Swap::new(router);
        let acceptor = site_tls.acceptor(&listen)?;
        listeners.push((listener, swap.app(), acceptor, None));
        swaps.insert(listen, swap);
    }
    let mut admin_swap = None;
    let admin_address = cfg.data_api.address()?;
    if let (Some(addr), Some(router)) = (admin_address, first.admin.take()) {
        let listener = TcpListener::bind(addr).await?;
        let swap = world::Swap::new(router);
        listeners.push((listener, swap.app(), tls.clone(), None));
        admin_swap = Some(swap);
    }
    if let Some(acme) = &site_tls.acme {
        let listener = TcpListener::bind(acme.http_listen()).await?;
        listeners.push((listener, world::App::new(acme.http_router()), None, None));
    }
    let reloader = world::Reloader::new(shared.clone(), swaps, admin_swap, manager.clone(), first);
    if let Some(manager) = &manager {
        manager.set_applier(reloader.applier());
    }
    if let Some(addr) = metrics_listen.as_deref() {
        let listener = TcpListener::bind(addr).await?;
        let app = Router::new()
            .route("/metrics", get(proxy_metrics))
            .fallback(|| async {
                (
                    StatusCode::NOT_FOUND,
                    "404 page not found
",
                )
            });
        listeners.push((listener, world::App::new(app), None, Some(1 << 20)));
    }

    let (shutdown, _) = watch::channel(false);
    let crawler_task = crawler.map(|crawler| {
        let stop = shutdown.subscribe();
        tokio::spawn(async move { crawler.published.run(stop).await })
    });
    let reputation_task =
        reputation.map(|store| tokio::spawn(store.run(events, shutdown.subscribe())));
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
    let acme_task = site_tls.acme.clone().map(|acme| {
        let mut stop = shutdown.subscribe();
        tokio::spawn(async move {
            tokio::select! {
                () = acme.run() => {},
                _ = stop.changed() => {},
            }
        })
    });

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
        if let Some(task) = crawler_task {
            task.await?;
        }
        if let Some(task) = acme_task {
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
    reloader.retire();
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
