mod config;
mod proxy;
mod rate_limit;
mod rules;

use std::{net::SocketAddr, sync::Arc, time::Duration};

use axum::{
    Router,
    http::StatusCode,
    response::IntoResponse,
    routing::{any, get},
};
use config::{Config, Site};
use proxy::AppState;
use rate_limit::RateLimiter;
use tokio::{net::TcpListener, sync::watch, task::JoinSet, time::timeout};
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
    let rules = Arc::new(match &cfg.rules_dir {
        Some(dir) => rules::RuleSet::load(dir)?,
        None => rules::RuleSet::default(),
    });
    if check {
        info!(config = %path, "configuration and rules verified");
        return Ok(());
    }
    let mut groups: std::collections::BTreeMap<String, Vec<Site>> = Default::default();
    for site in cfg.sites.iter().cloned() {
        groups.entry(site.listen.clone()).or_default().push(site);
    }
    let limiter = Arc::new(RateLimiter::new(&cfg.rate_limit)?);
    let mut listeners = Vec::new();

    for (listen, sites) in groups {
        let state = Arc::new(AppState::new(&cfg, sites, rules.clone(), limiter.clone())?);
        let app = Router::new()
            .route("/__waf/health", any(health))
            .route("/__waf/ready", get(proxy::ready))
            .fallback(proxy::handle)
            .with_state(state);
        let addr: SocketAddr = listen.parse()?;
        let listener = TcpListener::bind(addr).await?;
        listeners.push((listener, app));
    }

    let (shutdown, _) = watch::channel(false);
    let mut servers = JoinSet::new();
    for (listener, app) in listeners {
        let addr = listener.local_addr()?;
        let mut stop = shutdown.subscribe();
        info!(%addr, "WAF listener ready");
        servers.spawn(async move {
            axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(async move {
                let _ = stop.wait_for(|stopping| *stopping).await;
            })
            .await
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
