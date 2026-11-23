mod config;
mod proxy;
mod rate_limit;
mod rules;

use std::{net::SocketAddr, sync::Arc};

use axum::{Router, http::StatusCode, response::IntoResponse, routing::any};
use config::{Config, Site};
use proxy::AppState;
use tokio::net::TcpListener;
use tracing::{error, info};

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
    let mut servers = Vec::new();

    for (listen, sites) in groups {
        let state = Arc::new(AppState::new(&cfg, sites, rules.clone())?);
        let app = Router::new()
            .route("/__waf/health", any(health))
            .fallback(proxy::handle)
            .with_state(state);
        let addr: SocketAddr = listen.parse()?;
        let listener = TcpListener::bind(addr).await?;
        info!(%addr, "WAF listener ready");
        servers.push(tokio::spawn(async move {
            if let Err(err) = axum::serve(
                listener,
                app.into_make_service_with_connect_info::<SocketAddr>(),
            )
            .with_graceful_shutdown(shutdown_signal())
            .await
            {
                error!(%addr, error = %err, "listener stopped");
            }
        }));
    }
    for server in servers {
        let _ = server.await;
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
