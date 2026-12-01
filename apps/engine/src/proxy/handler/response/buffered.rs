//! Inspection of a response read completely before the client sees it.

use super::*;

impl<'a> Exchange<'a> {
    /// Returns the bytes read for inspection and anything read beyond them.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn inspect_buffered_response<S>(
        &self,
        mut upstream_stream: &mut S,
        admitted: &Admitted<'a>,
        screened: &Screened<'a>,
        plan: &ResponsePlan,
        status: StatusCode,
        response_body_timeout: Duration,
        rules: &RuleSet,
        scope: &Scope<'_>,
    ) -> Stage<(Bytes, Bytes)>
    where
        S: Stream<Item = reqwest::Result<Bytes>> + Unpin + Send,
    {
        let audit = &self.audit;
        let upload_deadline = admitted.upload_deadline;
        let response_inspection_limit = plan.response_inspection_limit;
        let prefix_read = read_prefix(&mut upstream_stream, response_inspection_limit);
        let deadline =
            upload_deadline.unwrap_or_else(|| tokio::time::Instant::now() + response_body_timeout);
        let (prefix, remainder) = match tokio::time::timeout_at(deadline, prefix_read).await {
            Err(_) => {
                return Err(error(
                    StatusCode::GATEWAY_TIMEOUT,
                    "upstream response body timed out",
                ));
            }
            Ok(Ok(read)) => read,
            Ok(Err(_)) => {
                return Err(error(
                    StatusCode::BAD_GATEWAY,
                    "upstream body could not be inspected",
                ));
            }
        };
        if !remainder.is_empty() {
            return Err(blocked(
                &audit,
                "limit",
                "response-inspection-limit",
                error(
                    StatusCode::BAD_GATEWAY,
                    "upstream response exceeds inspection limit",
                ),
            )
            .await);
        }
        if body_inspect::is_zip_candidate(&prefix) {
            self.inspect_response_archive(&prefix, admitted, screened, status, rules, scope)
                .await?;
        }
        self.inspect_response_prefix(&prefix, admitted, screened, plan, status, rules, scope)
            .await?;
        Ok((prefix, remainder))
    }

    /// Rules on the names and contents of the members of a ZIP response.
    #[allow(clippy::too_many_arguments)]
    async fn inspect_response_archive(
        &self,
        prefix: &Bytes,
        admitted: &Admitted<'a>,
        screened: &Screened<'a>,
        status: StatusCode,
        rules: &RuleSet,
        scope: &Scope<'_>,
    ) -> Stage<()> {
        let &Exchange {
            state,
            mode,
            modules,
            ..
        } = self;
        let audit = &self.audit;
        let target_uri = admitted.target_uri.clone();
        let modular_inspection = &screened.inspection;
        let Some(_archive_memory) = state
            .inspection_memory
            .reserve_buffer(body_inspect::MAX_ARCHIVE_EXPANDED_BYTES)
            .ok()
        else {
            return Err(inspection_memory_unavailable(&audit).await);
        };
        let archive = prefix.clone();
        let archive_result =
            tokio::task::spawn_blocking(move || body_inspect::zip_members(&archive)).await;
        let members = match archive_result {
            Ok(Ok(members)) => members,
            _ if mode == Mode::Block => {
                return Err(blocked(
                    &audit,
                    "limit",
                    "response-archive-uninspectable",
                    error(
                        StatusCode::BAD_GATEWAY,
                        "upstream response archive cannot be inspected",
                    ),
                )
                .await);
            }
            _ => {
                audit.record(
                    "limit",
                    "response-archive-uninspectable",
                    "high",
                    "monitored",
                    "upstream response archive cannot be inspected",
                );
                Vec::new()
            }
        };
        for member in members {
            if member.unsafe_entry
                && let Some(response) = Detection::ArchiveExtractionRisk
                    .apply(&audit, mode, true)
                    .await
            {
                return Err(response);
            }
            let name = Bytes::copy_from_slice(member.name.as_bytes());
            if let Some(clients) = modules {
                let Some(mut inspection) = modular_inspection.clone() else {
                    return Err(module_unavailable(
                        "rule-engine",
                        tonic::Status::failed_precondition("missing inspection context"),
                    ));
                };
                inspection.set_rules_version(None);
                let result = clients
                    .windows(
                        &inspection,
                        SamplePhase::Response(status, &target_uri, "text/plain"),
                        &name,
                    )
                    .await;
                if let Some(response) =
                    module_gate(clients, &audit, "rule-engine", mode, result, true, false).await
                {
                    return Err(response);
                }
            } else if let Some(rule) =
                rules.response_body_media(i64::from(status.as_u16()), &name, "text/plain", &scope)
                && let Some(response) = Detection::Rule(rule).apply(&audit, mode, true).await
            {
                crate::proxy_metrics::block("rule-engine");
                return Err(response);
            }
            if body_inspect::is_zip_candidate(&member.content) {
                continue;
            }
            let member = member.content;
            if let Some(clients) = modules {
                let Some(mut inspection) = modular_inspection.clone() else {
                    return Err(module_unavailable(
                        "rule-engine",
                        tonic::Status::failed_precondition("missing inspection context"),
                    ));
                };
                inspection.set_rules_version(None);
                let result = clients
                    .windows(
                        &inspection,
                        SamplePhase::Response(status, &target_uri, "text/plain"),
                        &member,
                    )
                    .await;
                if let Some(response) =
                    module_gate(clients, &audit, "rule-engine", mode, result, true, false).await
                {
                    return Err(response);
                }
            } else if let Some(rule) =
                rules.response_body_media(i64::from(status.as_u16()), &member, "text/plain", &scope)
                && let Some(response) = Detection::Rule(rule).apply(&audit, mode, true).await
            {
                crate::proxy_metrics::block("rule-engine");
                return Err(response);
            }
        }
        Ok(())
    }

    /// Response rules on the inspected bytes.
    #[allow(clippy::too_many_arguments)]
    async fn inspect_response_prefix(
        &self,
        prefix: &Bytes,
        admitted: &Admitted<'a>,
        screened: &Screened<'a>,
        plan: &ResponsePlan,
        status: StatusCode,
        rules: &RuleSet,
        scope: &Scope<'_>,
    ) -> Stage<()> {
        let &Exchange { mode, modules, .. } = self;
        let audit = &self.audit;
        let target_uri = admitted.target_uri.clone();
        let modular_inspection = &screened.inspection;
        let module_rule_settings = screened.module_rules;
        let response_media = &plan.response_media;
        if let Some(clients) = modules {
            let Some(mut response_inspection) = modular_inspection.clone() else {
                return Err(module_unavailable(
                    "rule-engine",
                    tonic::Status::failed_precondition("missing inspection context"),
                ));
            };
            let (_, response_width, _, _) = module_rule_settings.unwrap_or_default();
            response_inspection.set_rules_version(None);
            if prefix.len() > clients.sample_bytes {
                let window = clients.sample_bytes.max(4097);
                let overlap = crate::rules::MAX_BASE64_RULE_OVERLAP_BYTES.min(window - 1);
                if response_width.is_none_or(|width| width > overlap.saturating_add(1)) {
                    return Err(blocked(
                        &audit,
                        "limit",
                        "response-inspection-limit",
                        error(
                            StatusCode::BAD_GATEWAY,
                            "response cannot be fully inspected within module limits",
                        ),
                    )
                    .await);
                }
            }
            let result = clients
                .windows(
                    &response_inspection,
                    SamplePhase::Response(status, &target_uri, &response_media),
                    &prefix,
                )
                .await;
            if let Some(response) =
                module_gate(clients, &audit, "rule-engine", mode, result, true, false).await
            {
                return Err(response);
            }
        } else {
            if let Some(rule) = rules.response_body_media(
                i64::from(status.as_u16()),
                &prefix,
                &response_media,
                &scope,
            ) && let Some(response) = Detection::Rule(rule).apply(&audit, mode, true).await
            {
                crate::proxy_metrics::block("rule-engine");
                return Err(response);
            }
        }
        Ok(())
    }
}
