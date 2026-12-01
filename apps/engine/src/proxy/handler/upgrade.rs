//! A `101` answer: the two sides are tunnelled and messages are inspected.

use super::*;
use forward::Permits;

impl<'a> Exchange<'a> {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn upgrade(
        &self,
        admitted: &Admitted<'a>,
        response: reqwest::Response,
        mut headers: HeaderMap,
        handshake: Option<Handshake>,
        permits: Permits,
        started: tokio::time::Instant,
        header_timeout: Option<Duration>,
        has_detection: bool,
        rules: &RuleSet,
        method: &Method,
    ) -> Stage<Response<Body>> {
        let &Exchange {
            state,
            site,
            mode,
            client_ip,
            ..
        } = self;
        let audit = &self.audit;
        let target_uri = admitted.target_uri.clone();
        let status = response.status();
        let Some(handshake) = handshake.filter(|handshake| handshake.accepts(&headers)) else {
            return Err(error(
                StatusCode::BAD_GATEWAY,
                "invalid upstream WebSocket handshake",
            ));
        };
        strip_hop_headers(&mut headers);
        headers.remove(header::CONTENT_LENGTH);
        headers.remove("sec-websocket-extensions");
        websocket::set_upgrade_headers(&mut headers);
        if !handshake.accepts(&headers) {
            return Err(error(
                StatusCode::BAD_GATEWAY,
                "invalid upstream WebSocket handshake",
            ));
        }
        let remaining = header_timeout.map_or(state.upstream_timeout, |budget| {
            budget.saturating_sub(started.elapsed())
        });
        let upstream = match timeout(remaining, response.upgrade()).await {
            Ok(Ok(upstream)) => upstream,
            Ok(Err(_)) => {
                return Err(error(
                    StatusCode::BAD_GATEWAY,
                    "upstream WebSocket upgrade failed",
                ));
            }
            Err(_) => {
                return Err(error(
                    StatusCode::GATEWAY_TIMEOUT,
                    "upstream WebSocket upgrade timed out",
                ));
            }
        };
        headers.insert("x-waf-site", site_header(site));
        let stop = state.modules.as_ref().map(|modules| modules.stop_token());
        let inspector = if let Some(clients) = &state.modules {
            Some(websocket::Inspector::modular(
                clients.clone(),
                site.site.name.clone(),
                client_ip,
                method.clone(),
                target_uri.path().to_owned(),
                target_uri.clone(),
                mode,
                state.events.clone(),
                state.inspection_memory.clone(),
            ))
        } else if !has_detection || mode == Mode::Monitor {
            Some(websocket::Inspector::new(
                rules.clone(),
                state.categories.clone(),
                state.exclusions.clone(),
                method.clone(),
                target_uri.path().to_owned(),
                site.site.name.clone(),
                client_ip,
                mode,
                state.events.clone(),
                state.inspection_memory.clone(),
            ))
        } else {
            None
        };
        handshake.tunnel(
            upstream,
            permits,
            &state.tunnels,
            state.upstream_timeout,
            stop,
            inspector,
        );
        let mut out = Response::new(Body::empty());
        *out.status_mut() = status;
        *out.headers_mut() = headers;
        audit.observe(challenge::Observation::Clean);
        Ok(out)
    }
}
