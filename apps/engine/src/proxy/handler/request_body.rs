//! The request body: nothing reaches the upstream before its inspection ends.

use super::*;

mod buffered;
mod plan;
mod spooled;

/// An inspected body, ready to be forwarded.
pub(super) struct InspectedBody {
    pub parts: axum::http::request::Parts,
    pub target: Url,
    pub body: Body,
    /// Whether the client declared or sent a body at all.
    pub present: bool,
    /// Set when the body ran over the site's size limit.
    pub exceeded: Arc<AtomicBool>,
    /// Deadline for reading what is still coming from the client.
    pub send_deadline: Option<tokio::time::Instant>,
    pub memory: Option<OwnedSemaphorePermit>,
    /// Held until the response has been dealt with.
    pub archive_probe_memory: Option<OwnedSemaphorePermit>,
}

impl<'a> Exchange<'a> {
    pub(super) async fn inspect_request_body(
        &self,
        request: Request<Body>,
        admitted: &Admitted<'a>,
        screened: &Screened<'a>,
        rules: &RuleSet,
        scope: &Scope<'_>,
    ) -> Stage<InspectedBody> {
        let &Exchange {
            state,
            mode,
            modules,
            ..
        } = self;
        let audit = &self.audit;
        let target_uri = admitted.target_uri.clone();
        let upstream = admitted.upstream;
        let body_limit = admitted.body_limit;
        let media = &admitted.media;
        let upload = admitted.upload;
        let xml_body_route = admitted.xml_body_route;
        let multipart_body_route = admitted.multipart_body_route;
        let mut read_deadline = admitted.read_deadline;
        let inspect_requests = screened.inspect_requests;
        let modular_inspection = &screened.inspection;
        let module_rule_settings = screened.module_rules;
        let body_present = request.body().size_hint().exact() != Some(0);
        let (parts, incoming_body) = request.into_parts();
        let (incoming_body, body_limit_exceeded) =
            upstream::limit_request_body(incoming_body, body_limit);
        let path_and_query = target_uri
            .path_and_query()
            .map_or("/", |value| value.as_str());
        let Ok(target) = Url::parse(&format!("{upstream}{path_and_query}")) else {
            return Err(error(StatusCode::BAD_REQUEST, "invalid request target"));
        };
        // Forward the same path/query that was evaluated by the rule engine.
        let raw_base = upstream.split_once("://").unwrap().1;
        let base_path = raw_base.find('/').map_or("", |idx| &raw_base[idx..]);
        if target.path() != format!("{base_path}{}", target_uri.path())
            || target.query() != target_uri.query()
        {
            return Err(error(
                StatusCode::BAD_REQUEST,
                "request target requires normalization",
            ));
        }

        let inspect_body = inspect_requests
            && body_present
            && (modules.is_some()
                || rules.has_request_body_rules(&scope)
                || media.contains("xml")
                || xml_body_route
                || multipart_body_route);
        let archive_body = matches!(
            media.as_str(),
            "application/zip" | "application/x-zip-compressed"
        );
        let (boundary, content_encoding) = self.check_body_metadata(
            &parts,
            admitted,
            inspect_requests && body_present,
            archive_body,
        )?;
        let (incoming_body, structured) = self
            .classify_body(
                incoming_body,
                &body_limit_exceeded,
                admitted,
                inspect_body && boundary.is_none() && !archive_body && !multipart_body_route,
            )
            .await?;
        let full_scan_forced = boundary.is_some() || archive_body;
        let (requires_full_body_scan, body_scan_limit) = self.scan_plan(
            admitted,
            module_rule_settings,
            rules,
            scope,
            inspect_body,
            full_scan_forced,
        );
        let request_inspection_memory = self
            .reserve_body_memory(
                admitted,
                inspect_body,
                structured,
                boundary.is_some(),
                archive_body,
                content_encoding.is_some(),
                requires_full_body_scan,
                body_scan_limit,
            )
            .await?;
        let prepared = self
            .buffer_unsized_body(
                incoming_body,
                &body_limit_exceeded,
                admitted,
                inspect_body,
                structured,
                boundary.is_some(),
                archive_body,
                content_encoding.is_some(),
                requires_full_body_scan,
                body_scan_limit,
            )
            .await?;
        let plan::Prepared {
            body: incoming_body,
            buffer_body,
            stream_body,
            archive_probe_memory,
        } = prepared;
        let mut body_inspection = modular_inspection.clone();
        if let Some(inspection) = body_inspection.as_mut() {
            inspection
                .set_rules_version(module_rule_settings.and_then(|(_, _, version, _)| version));
        }
        let mut observed = false;
        let mut body_window_count = 0usize;
        let inspect = body_inspection.as_ref();
        let audit_ref = &audit;
        let mut inspect_window = |bytes: Bytes| {
            let local_rule = if modules.is_none()
                && !observed
                && let Some(rule) = if body_window_count == 0 {
                    rules.request_body(&bytes, "text/plain", &scope)
                } else {
                    rules.request_body_window(&bytes, "text/plain", &scope)
                } {
                observed = true;
                Some(rule)
            } else {
                None
            };
            body_window_count += 1;
            async move {
                let mut local = Ok(());
                if let Some(rule) = local_rule
                    && let Some(response) =
                        Detection::Rule(rule).apply(audit_ref, mode, false).await
                {
                    local = Err(Box::new(response));
                }
                if let (Some(clients), Some(inspection)) = (modules, inspect) {
                    let result = clients.windows(inspection, SamplePhase::Body, &bytes).await;
                    if let Some(response) =
                        module_gate(clients, audit_ref, "rule-engine", mode, result, false, true)
                            .await
                    {
                        return Err(Box::new(response));
                    }
                }
                local
            }
        };
        let mut archive_count = 0usize;
        let scope_ref = &scope;
        let mut inspect_archive = |bytes: Bytes| {
            archive_count += 1;
            let archive_limit_exceeded = archive_count > 8;
            let archive_memory = state.inspection_memory.reserve_buffer(4 * 1024 * 1024).ok();
            async move {
                if archive_limit_exceeded {
                    return Err(Box::new(error(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "too many ZIP archives in request",
                    )));
                }
                let Some(_archive_memory) = archive_memory else {
                    return Err(Box::new(error(
                        StatusCode::SERVICE_UNAVAILABLE,
                        "archive inspection capacity unavailable",
                    )));
                };
                let archive_bytes = bytes.clone();
                let members =
                    tokio::task::spawn_blocking(move || body_inspect::zip_members(&archive_bytes))
                        .await
                        .map_err(|_| {
                            Box::new(error(
                                StatusCode::SERVICE_UNAVAILABLE,
                                "archive inspection worker unavailable",
                            ))
                        })?
                        .map_err(|failure| {
                            let (status, message) = match failure {
                                body_inspect::ArchiveError::Invalid => {
                                    (StatusCode::BAD_REQUEST, "invalid ZIP archive")
                                }
                                body_inspect::ArchiveError::Unsupported => (
                                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                                    "unsupported ZIP archive feature",
                                ),
                                body_inspect::ArchiveError::Limit => (
                                    StatusCode::PAYLOAD_TOO_LARGE,
                                    "ZIP archive inspection limit exceeded",
                                ),
                            };
                            Box::new(error(status, message))
                        })?;
                for member in members {
                    if member.unsafe_entry
                        && let Some(response) = Detection::ArchiveExtractionRisk
                            .apply(audit_ref, mode, false)
                            .await
                    {
                        return Err(Box::new(response));
                    }
                    for data in [
                        Bytes::copy_from_slice(member.name.as_bytes()),
                        member.content,
                    ] {
                        if let Some(rule) = rules.request_body(&data, "text/plain", scope_ref)
                            && let Some(response) =
                                Detection::Rule(rule).apply(audit_ref, mode, false).await
                        {
                            return Err(Box::new(response));
                        }
                        if let (Some(clients), Some(inspection)) = (modules, inspect) {
                            let result =
                                clients.windows(inspection, SamplePhase::Body, &data).await;
                            if let Some(response) = module_gate(
                                clients,
                                audit_ref,
                                "rule-engine",
                                mode,
                                result,
                                false,
                                true,
                            )
                            .await
                            {
                                return Err(Box::new(response));
                            }
                        }
                    }
                }
                Ok(())
            }
        };
        let mut outgoing_body = if buffer_body {
            self.inspect_buffered_body(
                incoming_body,
                &body_limit_exceeded,
                admitted,
                rules,
                scope,
                inspect,
                boundary.clone(),
                structured,
                archive_body,
                requires_full_body_scan,
                body_scan_limit,
                &mut inspect_window,
                &mut inspect_archive,
            )
            .await?
        } else {
            incoming_body
        };
        if stream_body {
            outgoing_body = self
                .inspect_spooled_body(
                    outgoing_body,
                    &body_limit_exceeded,
                    admitted,
                    rules,
                    scope,
                    inspect,
                    boundary,
                    content_encoding,
                    structured,
                    archive_body,
                    body_scan_limit,
                    &mut inspect_window,
                    &mut inspect_archive,
                )
                .await?;
            // The whole body has been read from the client.
            read_deadline = None;
        }
        let send_deadline = if buffer_body && !upload {
            None
        } else {
            read_deadline
        };
        Ok(InspectedBody {
            parts,
            target,
            body: outgoing_body,
            present: body_present,
            exceeded: body_limit_exceeded,
            send_deadline,
            memory: request_inspection_memory,
            archive_probe_memory,
        })
    }

    /// The latest moment the next read of the request body may finish.
    fn inspection_deadline(
        &self,
        read_deadline: Option<tokio::time::Instant>,
    ) -> tokio::time::Instant {
        let inspection_deadline = tokio::time::Instant::now() + self.state.inspection_timeout;
        read_deadline.map_or(inspection_deadline, |at| at.min(inspection_deadline))
    }
}
