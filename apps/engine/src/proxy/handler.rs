//! One request, from the client to the upstream and back, as a sequence of stages.
//!
//! | Stage | Module | Decides |
//! |---|---|---|
//! | identify | here | site, mode and client address |
//! | admit | `admission` | protocol checks, routing, limits and the site slot |
//! | screen | `screening` | client policies and rules on the request head |
//! | gates | `gates` | crawlers, shielded paths, maintenance and the challenge |
//! | request body | `request_body` | buffering, decoding and rules on the body |
//! | forward | `forward` | identity, upstream headers and the exchange itself |
//! | respond | `response`, `upgrade` | rules on the response, streams and WebSockets |

use super::*;
use std::{future::Future, net::SocketAddr, sync::atomic::AtomicBool};
use tokio::sync::OwnedSemaphorePermit;

mod admission;
mod forward;
mod gates;
mod request_body;
mod response;
mod screening;
mod upgrade;

use admission::{Admitted, SitePermit};
use request_body::InspectedBody;
use screening::Screened;

/// The facts every stage needs about the request being handled.
struct Exchange<'a> {
    state: &'a AppState,
    site: &'a SiteRuntime,
    /// `block` or `monitor` for this site.
    mode: Mode,
    modules: Option<&'a Clients>,
    audit: Audit<'a>,
    client_ip: IpAddr,
    trusted_peer: bool,
    peer: SocketAddr,
}

/// A stage hands its result to the next one, or ends the exchange with the
/// response carried in `Err`.
type Stage<T> = Result<T, Response<Body>>;

/// What is inspected for rules when modules do the inspection.
type ModuleRules = (Option<usize>, Option<usize>, Option<u64>, bool);

pub async fn handle(
    State(state): State<Arc<AppState>>,
    ConnectInfo(Peer(peer)): ConnectInfo<Peer>,
    request: Request<Body>,
) -> Response<Body> {
    pipeline(&state, peer, request)
        .await
        .unwrap_or_else(|response| response)
}

/// Runs the stages in order. Their order is part of the security model.
async fn pipeline(
    state: &AppState,
    peer: SocketAddr,
    mut request: Request<Body>,
) -> Stage<Response<Body>> {
    let read_seconds = state.read_seconds.unwrap_or(60);
    let read_deadline =
        (read_seconds > 0).then(|| tokio::time::Instant::now() + Duration::from_secs(read_seconds));
    let exchange = Exchange::identify(state, peer, &mut request).await?;
    let (admitted, handshake, head_memory, permit) =
        exchange.admit(&mut request, read_deadline).await?;
    let site = exchange.site;
    let target_uri = admitted.target_uri.clone();
    let snapshot = state.rules.snapshot();
    let rules = snapshot.for_site(&site.site.name);
    let method = request.method().clone();
    let scope = Scope::new(
        &state.categories,
        &state.exclusions,
        &method,
        target_uri.path(),
    );
    let screened = exchange
        .screen(&mut request, &admitted, rules, &scope, &method)
        .await?;
    drop(head_memory);
    let request = exchange
        .pass_gates(request, &admitted, &screened, &scope, &method)
        .await?;
    let inspected = exchange
        .inspect_request_body(request, &admitted, &screened, rules, &scope)
        .await?;
    let forwarded = exchange
        .forward(
            &admitted, &screened, handshake, permit, inspected, &scope, &method,
        )
        .await?;
    exchange
        .respond(&admitted, &screened, forwarded, rules, &scope, &method)
        .await
}

impl<'a> Exchange<'a> {
    /// Finds the site and the client behind a request.
    async fn identify(
        state: &'a AppState,
        peer: SocketAddr,
        request: &mut Request<Body>,
    ) -> Stage<Self> {
        let Some(site) = state.site(&request) else {
            return Err(unknown_host());
        };
        let mode = site.site.mode.unwrap_or(state.mode);
        let modules = state.modules.as_deref();
        let (client_ip, trusted_peer) = match modules {
            Some(clients) => match clients.resolve(request.headers(), peer).await {
                Ok(value) => (value.ip, value.trusted_peer),
                Err(error) => return Err(module_unavailable("client-ip", error)),
            },
            None => match state.client_ips.resolve(request.headers(), peer.ip()) {
                Ok(ip) => (ip, state.client_ips.trusts(peer.ip())),
                Err(_) => {
                    return Err(error(
                        StatusCode::BAD_REQUEST,
                        "invalid forwarding metadata",
                    ));
                }
            },
        };
        let audit = state
            .events
            .audit(&site.site.name, client_ip, &request)
            .with_challenge(state.challenge.as_deref());
        Ok(Self {
            state,
            site,
            mode,
            modules,
            audit,
            client_ip,
            trusted_peer,
            peer,
        })
    }
}
