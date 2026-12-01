//! One function per route of the module management API.

use super::*;

mod controls;
mod data;
mod metrics;
mod status;

/// What a route needs to answer one call.
struct Call {
    context: module::CallContext,
    services: Backends,
    timeout: Duration,
    identity_ttl: i64,
    url: url::Url,
    request: Request,
}

pub(super) async fn dispatch(
    backends: Arc<RwLock<Backends>>,
    timeout: Duration,
    identity_ttl: i64,
    context: module::CallContext,
    request: Request,
) -> Result<Response, Status> {
    if request.body.len() > 256 * 1024 {
        return Err(Status::unknown("request exceeds RPC body limit"));
    }
    let url = match url::Url::parse(&format!("http://localhost{}", request.uri)) {
        Ok(url) => url,
        Err(_) => return make_response(400, json!({"error":"invalid request uri"})),
    };
    let services = {
        backends
            .read()
            .map_err(|_| Status::internal("admin state unavailable"))?
            .clone()
    };
    let method = request.method.clone();
    let path = url.path().to_owned();
    let call = Call {
        context,
        services,
        timeout,
        identity_ttl,
        url,
        request,
    };
    match (method.as_str(), path.as_str()) {
        ("GET", "/v1/auth/verify") => status::verify_credentials(call).await,
        ("GET", "/readyz") => status::readiness(call).await,
        ("GET", "/v1/stats") => metrics::stats(call).await,
        ("GET", "/v1/rules") => status::rule_categories(call).await,
        ("GET", "/v1/rules/status") => status::rule_status(call).await,
        ("GET", "/v1/runtime/status") => status::runtime_status(call).await,
        ("GET", "/v1/rate-limit") => status::rate_limit_status(call).await,
        ("GET", "/v1/bans") => data::list_bans(call).await,
        ("GET", "/v1/challenge") => controls::challenge_status(call).await,
        ("GET", "/v1/maintenance") => controls::maintenance_state(call).await,
        ("GET", "/v1/migrations") => data::migrations(call).await,
        ("GET", "/v1/top-ips") | ("GET", "/v1/events") | ("GET", "/v1/history") => {
            data::events(call).await
        }
        ("POST", "/v1/bans") => data::add_ban(call).await,
        ("DELETE", "/v1/bans") => data::remove_ban(call).await,
        ("GET", "/v1/defense") => status::defense_status(call).await,
        ("GET", "/metrics") => metrics::prometheus(call).await,
        ("GET", "/v1/challenge/sites") => controls::challenge_sites(call).await,
        ("PUT", "/internal/challenge/sites") => controls::set_challenge_site(call).await,
        ("PUT", "/internal/maintenance") => controls::set_maintenance(call).await,
        ("POST", "/internal/identity/link") => controls::link_identity(call).await,
        _ => make_response(404, json!({"error":"not found"})),
    }
}
