//! Rules on the upstream response before any of it reaches the client.

use super::*;
use forward::{Forwarded, Permits};

mod buffered;
mod delivery;
mod policy;

/// How the body of a response is handled.
pub(super) struct ResponsePlan {
    /// Read the whole body and inspect it before answering.
    pub inspect_response: bool,
    /// Inspect SSE, NDJSON and JSON sequences record by record.
    pub inspect_stream_response: bool,
    pub response_media: String,
    pub stream_kind: Option<ResponseRecordKind>,
    pub response_carry_bytes: usize,
    pub response_inspection_limit: usize,
}

impl<'a> Exchange<'a> {
    pub(super) async fn respond(
        &self,
        admitted: &Admitted<'a>,
        screened: &Screened<'a>,
        forwarded: Forwarded,
        rules: &RuleSet,
        scope: &Scope<'_>,
        method: &Method,
    ) -> Stage<Response<Body>> {
        let &Exchange { state, site, .. } = self;
        let audit = &self.audit;
        let Forwarded {
            response,
            mut permits,
            handshake,
            started,
            header_timeout,
            request_user_agent,
            is_head,
            archive_probe_memory: _archive_probe_memory,
        } = forwarded;
        let module_rule_settings = screened.module_rules;
        let status = response.status();
        let mut headers = response.headers().clone();
        self.inspect_response_head(
            admitted,
            status,
            &headers,
            module_rule_settings,
            rules,
            scope,
            method,
        )
        .await?;
        if status == StatusCode::SWITCHING_PROTOCOLS {
            return self
                .upgrade(
                    admitted,
                    response,
                    headers,
                    handshake,
                    permits,
                    started,
                    header_timeout,
                    screened.has_detection,
                    rules,
                    method,
                )
                .await;
        }
        let plan = self
            .plan_response(
                admitted,
                status,
                &headers,
                response.content_length(),
                is_head,
                module_rule_settings,
                rules,
                scope,
            )
            .await?;
        let inspect_response = plan.inspect_response;
        let inspect_stream_response = plan.inspect_stream_response;
        let response_inspection_limit = plan.response_inspection_limit;
        if inspect_response || inspect_stream_response {
            // A record scanner can buffer up to the limit whatever the declared length is.
            let bytes = response
                .content_length()
                .filter(|_| inspect_response)
                .and_then(|length| usize::try_from(length).ok())
                .unwrap_or(response_inspection_limit);
            let deadline = tokio::time::Instant::now() + state.inspection_timeout;
            match state.inspection_memory.reserve_until(bytes, deadline).await {
                Ok(permit) => permits.3 = Some(permit),
                Err(()) => return Err(inspection_memory_unavailable(&audit).await),
            }
        }
        let response_body_timeout = state
            .upstreams
            .header_timeout(false)
            .unwrap_or(state.upstream_timeout);
        let mut upstream_stream = response.bytes_stream();
        let (prefix, remainder) = if inspect_response {
            self.inspect_buffered_response(
                &mut upstream_stream,
                admitted,
                screened,
                &plan,
                status,
                response_body_timeout,
                rules,
                scope,
            )
            .await?
        } else {
            (Bytes::new(), Bytes::new())
        };
        // The reservation outlives inspection while the client downloads the body.
        if inspect_response && let Some(permit) = permits.3.as_mut() {
            InspectionMemory::shrink(permit, prefix.len());
        }

        let response_stream = self.deliver(
            admitted,
            module_rule_settings,
            plan,
            status,
            request_user_agent,
            prefix,
            remainder,
            upstream_stream,
            response_body_timeout,
            permits,
            rules,
            method,
        );
        let mut out = Response::new(Body::from_stream(response_stream));
        *out.status_mut() = status;
        strip_hop_headers(&mut headers);
        headers.insert("x-waf-site", site_header(site));
        *out.headers_mut() = headers;
        if !inspect_stream_response {
            audit.observe(challenge::Observation::Clean);
        }
        Ok(out)
    }

    /// Response rules that read the headers.
    #[allow(clippy::too_many_arguments)]
    async fn inspect_response_head(
        &self,
        admitted: &Admitted<'a>,
        status: StatusCode,
        headers: &HeaderMap,
        module_rule_settings: Option<ModuleRules>,
        rules: &RuleSet,
        scope: &Scope<'_>,
        method: &Method,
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
        let target_uri = admitted.target_uri.clone();
        if status != StatusCode::SWITCHING_PROTOCOLS
            && !state.paths.skip_response(target_uri.path())
        {
            if let Some(clients) = modules {
                if module_rule_settings.is_some_and(|(_, _, _, enabled)| enabled) {
                    let result = clients
                        .inspect_response_headers(
                            &site.site.name,
                            client_ip,
                            method.as_str(),
                            &target_uri,
                            status,
                            &headers,
                            None,
                        )
                        .await;
                    if let Some(blocked_response) =
                        module_gate(clients, &audit, "rule-engine", mode, result, true, false).await
                    {
                        return Err(blocked_response);
                    }
                }
            } else if rules.has_response_header_rules(status.as_u16(), &scope)
                && let Some(rule) = rules.response_headers(status.as_u16(), &headers, &scope)
                && let Some(blocked_response) =
                    Detection::Rule(rule).apply(&audit, mode, true).await
            {
                crate::proxy_metrics::block("rule-engine");
                return Err(blocked_response);
            }
        }
        Ok(())
    }
}
