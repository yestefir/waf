mod admin;
mod body_inspect;
mod client_ip;
mod config;
mod events;
mod ingress;
mod ip_share;
mod nextjs;
mod path_policy;
mod postgres;
mod postgres_rules;
mod proxy;
mod rate_limit;
mod reputation;
mod rule_bank;
mod rules;
mod upstream;
mod websocket;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Router,
    http::StatusCode,
    response::IntoResponse,
    routing::{any, get},
};
use config::{Config, Site};
use ingress::{ConnectionPolicy, TlsListener};
use proxy::AppState;
use rate_limit::RateLimiter;
use tokio::{net::TcpListener, sync::watch, task::JoinSet, time::timeout};
use tokio_util::task::TaskTracker;
use tracing::{info, warn};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "waf=info".into()),
        )
        .init();

    let mut args = std::env::args().skip(1).peekable();
    let check = args.next_if(|arg| arg == "--check").is_some();
    let path = args.next().unwrap_or_else(|| "waf.yml".into());
    if args.next().is_some() {
        return Err("usage: waf [--check] [waf.yml]".into());
    }
    let cfg = Config::load(&path)?;
    let shared_ips = ip_share::Lists::open(&cfg.ip_share)?;
    let database_options = postgres::options(&cfg.postgres)?;
    let redis_state = cfg.redis.store()?;
    let tls = ingress::load_tls(&cfg.tls)?;
    let rules = Arc::new(
        rule_bank::RuleBank::open(&cfg).map_err(|err| -> Box<dyn std::error::Error> { err })?,
    );
    let limiter = Arc::new(RateLimiter::new(&cfg.rate_limit, &cfg.skip_paths)?);
    if check {
        info!(config = %path, "configuration and rules verified");
        return Ok(());
    }
    let (database, mut database_writer) = database_options
        .map(|options| postgres::Database::start(options, &cfg.postgres))
        .unzip();
    if let Some(database) = &database {
        rules.initialize(database).await;
    }
    let rule_database = database.clone();
    let reputation = database
        .as_ref()
        .filter(|_| cfg.reputation.enabled)
        .map(|db| Arc::new(reputation::Store::new(db.clone(), cfg.reputation.clone())));
    if let Some(store) = &reputation {
        let _ = store.refresh().await;
    }
    let (events, mut event_log) = events::Store::open(cfg.log.file.as_deref(), database).await?;
    let events = Arc::new(events);
    let mut groups: std::collections::BTreeMap<String, Vec<Site>> = Default::default();
    for site in cfg.sites.iter().cloned() {
        groups.entry(site.listen.clone()).or_default().push(site);
    }
    let upstreams = Arc::new(upstream::Upstreams::new(&cfg)?);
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
            .with_ip_policy(reputation.clone(), shared_ips.clone()),
        );
        let app = Router::new()
            .route("/__waf/health", any(health))
            .route("/__waf/ready", get(proxy::ready))
            .fallback(proxy::handle)
            .with_state(state);
        let addr: SocketAddr = listen.parse()?;
        let listener = TcpListener::bind(addr).await?;
        listeners.push((listener, app, tls.clone()));
    }
    if let Some(addr) = cfg.data_api.address()? {
        let listener = TcpListener::bind(addr).await?;
        let app = admin::router(
            &cfg,
            limiter,
            events.clone(),
            rules.clone(),
            redis_state,
            reputation.clone(),
            shared_ips.clone(),
        );
        listeners.push((listener, app, None));
    }

    let (shutdown, _) = watch::channel(false);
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
    let connection_policy = ConnectionPolicy::new(&cfg);
    for (listener, app, tls) in listeners {
        let addr = listener.local_addr()?;
        let stop = shutdown.subscribe();
        info!(%addr, tls = tls.is_some(), "WAF listener ready");
        servers.spawn(async move {
            match tls {
                Some(tls) => {
                    ingress::serve(
                        TlsListener::new(listener, tls, handshake_timeout),
                        app,
                        stop,
                        connection_policy,
                    )
                    .await
                }
                None => ingress::serve(listener, app, stop, connection_policy).await,
            }
        });
    }

    let unexpected_exit = tokio::select! {
        () = shutdown_signal() => None,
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

async fn health() -> impl IntoResponse {
    (StatusCode::OK, "ok\n")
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
