//! Sending the inspected request to the upstream.

use super::*;

/// Everything held while a request is in flight; dropped with the response body.
pub(super) type Permits = (
    SitePermit,
    Option<OwnedSemaphorePermit>,
    Option<OwnedSemaphorePermit>,
    // Reserved once the response head shows how much has to be inspected.
    Option<OwnedSemaphorePermit>,
    Option<OwnedSemaphorePermit>,
);

/// An upstream response that has not been inspected yet.
pub(super) struct Forwarded {
    pub response: reqwest::Response,
    pub permits: Permits,
    pub handshake: Option<Handshake>,
    /// When the request was sent, for the remaining header budget.
    pub started: tokio::time::Instant,
    pub header_timeout: Option<Duration>,
    pub request_user_agent: String,
    pub is_head: bool,
    pub archive_probe_memory: Option<OwnedSemaphorePermit>,
}

impl<'a> Exchange<'a> {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn forward(
        &self,
        admitted: &Admitted<'a>,
        screened: &Screened<'a>,
        handshake: Option<Handshake>,
        permit: SitePermit,
        inspected: InspectedBody,
        scope: &Scope<'_>,
        method: &Method,
    ) -> Stage<Forwarded> {
        let &Exchange {
            state,
            site,
            mode,
            modules,
            client_ip,
            peer,
            ..
        } = self;
        let audit = &self.audit;
        let InspectedBody {
            mut parts,
            target,
            body: outgoing_body,
            present: body_present,
            exceeded: body_limit_exceeded,
            send_deadline,
            memory: request_inspection_memory,
            archive_probe_memory,
        } = inspected;
        let target_uri = admitted.target_uri.clone();
        let forwarded_proto = admitted.forwarded_proto.clone();
        let content_length = admitted.content_length;
        let upload = admitted.upload;
        let has_detection = screened.has_detection;
        let original_host = original_authority(&parts.uri, &parts.headers);
        self.final_checks(
            &parts,
            &target_uri,
            scope,
            method,
            &original_host,
            &forwarded_proto,
        )
        .await?;
        let assertion = self.identity_assertion().await?;
        let websocket_inspection_enabled =
            modules.is_some() || !has_detection || mode == Mode::Monitor;
        let websocket_memory = if handshake.is_some() && websocket_inspection_enabled {
            let max_message =
                modules.map_or(websocket::MAX_MESSAGE_SIZE, |clients| clients.sample_bytes);
            match state.inspection_memory.reserve_buffer(max_message) {
                Ok(permit) => Some(permit),
                Err(()) => return Err(inspection_memory_unavailable(&audit).await),
            }
        } else {
            None
        };
        let Ok(upstream_permit) = state.upstreams.acquire(&target) else {
            return Err(error(
                StatusCode::SERVICE_UNAVAILABLE,
                "upstream concurrency limit reached",
            ));
        };
        let mut permits = (
            permit,
            upstream_permit,
            request_inspection_memory,
            // Reserved once the response head shows how much has to be inspected.
            None::<tokio::sync::OwnedSemaphorePermit>,
            websocket_memory,
        );
        let upstream_input = outgoing_body;
        let upstream_length = if body_present {
            content_length
        } else {
            Some(0)
        };
        let (upstream_body, complete) = upstream::request_body(upstream_input, upstream_length);
        strip_hop_headers(&mut parts.headers);
        if let Some(length) = content_length {
            parts
                .headers
                .insert(header::CONTENT_LENGTH, HeaderValue::from(length));
        }
        for name in [
            "forwarded",
            "x-real-ip",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-proto",
            identity::HEADER,
            "cf-connecting-ip",
        ] {
            parts.headers.remove(name);
        }
        if let Some(host) = original_host {
            parts.headers.insert(header::HOST, host.clone());
            parts.headers.insert("x-forwarded-host", host);
        }
        insert_client_ip_headers(&mut parts.headers, client_ip, peer.ip());
        parts.headers.insert("x-forwarded-proto", forwarded_proto);
        if let Some(assertion) = assertion {
            parts.headers.insert(identity::HEADER, assertion);
        }
        if handshake.is_some() {
            parts.headers.remove("sec-websocket-extensions");
            websocket::set_upgrade_headers(&mut parts.headers);
        }

        let is_head = parts.method == Method::HEAD;
        let request_user_agent = user_agent(&parts.headers).to_owned();
        let mut request = state
            .upstreams
            .client
            .request(parts.method, target)
            .headers(parts.headers)
            .body(upstream_body);
        if handshake.is_some() {
            request = request.version(Version::HTTP_11);
        }
        let started = tokio::time::Instant::now();
        let header_timeout = state.upstreams.header_timeout(upload);
        let result = upstream::send(request, complete, send_deadline, header_timeout).await;
        let response = match result {
            Ok(response) => response.response,
            Err(SendError::Upstream(_))
                if body_limit_exceeded.load(std::sync::atomic::Ordering::Acquire) =>
            {
                return Err(blocked(&audit, "limit", "body-too-large", body_too_large()).await);
            }
            Err(SendError::Upstream(err)) => {
                let timed_out = err.is_timeout();
                warn!(site = %site.site.name, error = %err.without_url(), "upstream request failed");
                if timed_out {
                    return Err(error(
                        StatusCode::GATEWAY_TIMEOUT,
                        "upstream connection timed out",
                    ));
                }
                return Err(error(StatusCode::BAD_GATEWAY, "upstream unavailable"));
            }
            Err(SendError::HeaderTimeout) => {
                return Err(error(StatusCode::GATEWAY_TIMEOUT, "upstream timeout"));
            }
            Err(SendError::ClientTimeout) if upload => {
                return Err(error(StatusCode::GATEWAY_TIMEOUT, "upstream timed out"));
            }
            Err(SendError::ClientTimeout) => {
                return Err(error(
                    StatusCode::REQUEST_TIMEOUT,
                    "request body read timed out",
                ));
            }
            Err(SendError::Body) => {
                if body_limit_exceeded.load(std::sync::atomic::Ordering::Acquire) {
                    return Err(blocked(&audit, "limit", "body-too-large", body_too_large()).await);
                }
                return Err(error(
                    StatusCode::BAD_REQUEST,
                    "request body could not be read",
                ));
            }
        };
        drop(permits.2.take());
        Ok(Forwarded {
            response,
            permits,
            handshake,
            started,
            header_timeout,
            request_user_agent,
            is_head,
            archive_probe_memory,
        })
    }

    /// Shield headers of the single binary and the clean observation for modules.
    #[allow(clippy::too_many_arguments)]
    async fn final_checks(
        &self,
        parts: &axum::http::request::Parts,
        target_uri: &Uri,
        scope: &Scope<'_>,
        method: &Method,
        original_host: &Option<HeaderValue>,
        forwarded_proto: &HeaderValue,
    ) -> Stage<()> {
        let &Exchange {
            state,
            site,
            mode,
            modules,
            client_ip,
            ..
        } = self;
        let audit = &self.audit;
        if modules.is_none()
            && scope.category_enabled("path_shield")
            && let Some(response) = state
                .shield_response(
                    mode,
                    &audit,
                    &target_uri,
                    &method,
                    &parts.headers,
                    original_host.as_ref(),
                    forwarded_proto.to_str().unwrap_or("http"),
                )
                .await
        {
            return Err(response);
        }
        if let Some(clients) = modules
            && let Err(status) = clients
                .observe_challenge(&site.site.name, client_ip, "clean")
                .await
        {
            return Err(module_unavailable("challenge", status));
        }
        Ok(())
    }

    /// The signed client identity sent upstream, when enabled.
    async fn identity_assertion(&self) -> Stage<Option<HeaderValue>> {
        let &Exchange {
            state,
            site,
            modules,
            client_ip,
            ..
        } = self;
        let assertion = if modules.is_some() || site.site.identity != Some(false) {
            let value = if let Some(clients) = modules {
                match clients.identity_assertion(client_ip).await {
                    Ok(value) => value,
                    Err(status) => {
                        tracing::debug!(code = %status.code(), "WAF identity unavailable");
                        return Err(error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "client identity unavailable",
                        ));
                    }
                }
            } else if let Some(identity) = &state.identity {
                let history = match &state.visitor_history {
                    Some(store) => store.touch(client_ip).await.map(Some),
                    None => Ok(None),
                };
                match identity.assertion_with_history(client_ip, history).await {
                    Ok(value) => Some(value),
                    Err(reason) => {
                        tracing::debug!(reason, "WAF identity unavailable");
                        return Err(error(
                            StatusCode::SERVICE_UNAVAILABLE,
                            "client identity unavailable",
                        ));
                    }
                }
            } else {
                None
            };
            value.map(|value| HeaderValue::from_str(&value).expect("base64 identity assertion"))
        } else {
            None
        };
        Ok(assertion)
    }
}
