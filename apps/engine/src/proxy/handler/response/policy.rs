//! Which responses can be inspected, and what happens to those that cannot.

use super::*;

impl<'a> Exchange<'a> {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn plan_response(
        &self,
        admitted: &Admitted<'a>,
        status: StatusCode,
        headers: &HeaderMap,
        declared_length: Option<u64>,
        is_head: bool,
        module_rule_settings: Option<ModuleRules>,
        rules: &RuleSet,
        scope: &Scope<'_>,
    ) -> Stage<ResponsePlan> {
        let &Exchange {
            state,
            mode,
            modules,
            ..
        } = self;
        let audit = &self.audit;
        let target_uri = admitted.target_uri.clone();
        let response_inspection_enabled = !is_head
            && state.limits.response_inspection_bytes > 0
            && !state.paths.skip_response(target_uri.path())
            && (modules.is_some() || rules.has_response_body_rules(status.as_u16(), &scope));
        let response_has_body = declared_length != Some(0);
        if response_inspection_enabled && response_has_body && status == StatusCode::PARTIAL_CONTENT
        {
            if mode == Mode::Block {
                return Err(blocked(
                    &audit,
                    "rule-engine",
                    "partial-response-uninspectable",
                    error(
                        StatusCode::BAD_GATEWAY,
                        "partial upstream response cannot be inspected safely",
                    ),
                )
                .await);
            }
            audit.record(
                "rule-engine",
                "partial-response-uninspectable",
                "high",
                "monitored",
                "partial response was scanned independently from other ranges",
            );
        }
        let response_media = media_type(&headers);
        let encoded_response = response_has_content_encoding(&headers);
        let ambiguous_response_content_type =
            headers.get_all(header::CONTENT_TYPE).iter().count() > 1;
        if response_inspection_enabled && response_has_body && ambiguous_response_content_type {
            if mode == Mode::Block {
                return Err(blocked(
                    &audit,
                    "rule-engine",
                    "ambiguous-response-content-type",
                    error(
                        StatusCode::BAD_GATEWAY,
                        "upstream response has ambiguous content type",
                    ),
                )
                .await);
            }
            audit.record(
                "rule-engine",
                "ambiguous-response-content-type",
                "high",
                "monitored",
                "upstream response has ambiguous content type",
            );
        }
        let response_type_inspectable =
            !ambiguous_response_content_type && response_content_type_inspectable(&headers);
        let stream_kind = response_record_kind(&headers);
        if response_inspection_enabled
            && response_has_body
            && !ambiguous_response_content_type
            && response_streaming_content_type(&headers)
            && (stream_kind.is_none() || encoded_response)
        {
            if mode == Mode::Block {
                return Err(blocked(
                    &audit,
                    "rule-engine",
                    "streaming-response-uninspectable",
                    error(
                        StatusCode::BAD_GATEWAY,
                        "streaming upstream response cannot be inspected",
                    ),
                )
                .await);
            }
            audit.record(
                "rule-engine",
                "streaming-response-uninspectable",
                "high",
                "monitored",
                "streaming upstream response body was not inspected",
            );
        }
        if response_inspection_enabled
            && response_has_body
            && response_type_inspectable
            && encoded_response
        {
            if mode == Mode::Block {
                return Err(blocked(
                    &audit,
                    "rule-engine",
                    "encoded-response-uninspectable",
                    error(
                        StatusCode::BAD_GATEWAY,
                        "upstream response encoding cannot be inspected",
                    ),
                )
                .await);
            }
            audit.record(
                "rule-engine",
                "encoded-response-uninspectable",
                "high",
                "monitored",
                "upstream response encoding cannot be inspected",
            );
        }
        let inspect_response = response_inspection_enabled
            && response_has_body
            && !encoded_response
            && response_inspectable(&headers);
        let inspect_stream_response = response_inspection_enabled
            && response_has_body
            && !ambiguous_response_content_type
            && !encoded_response
            && stream_kind.is_some();
        let response_carry_bytes = if inspect_stream_response {
            let (width, unknown_version) = if modules.is_some() {
                let (_, width, version, _) = module_rule_settings.unwrap_or_default();
                (width, version.is_none())
            } else {
                (
                    rules.max_response_body_match_bytes_for(status.as_u16(), &scope),
                    false,
                )
            };
            let unsupported_width = unknown_version
                || width.is_none_or(|width| width > crate::rules::MAX_RULE_PATTERN_BYTES);
            if unsupported_width {
                if mode == Mode::Block {
                    return Err(blocked(
                        &audit,
                        "rule-engine",
                        "stream-response-rule-width-unknown",
                        error(
                            StatusCode::BAD_GATEWAY,
                            "response stream rules cannot be inspected safely",
                        ),
                    )
                    .await);
                }
                audit.record(
                    "rule-engine",
                    "stream-response-rule-width-unknown",
                    "high",
                    "monitored",
                    "response stream rule width is unknown; bounded overlap used",
                );
            }
            width
                .unwrap_or(crate::rules::MAX_RULE_PATTERN_BYTES)
                .saturating_sub(1)
                .min(crate::rules::MAX_RULE_PATTERN_BYTES.saturating_sub(1))
        } else {
            0
        };
        let response_inspection_limit = state.limits.response_inspection_bytes;
        if inspect_response
            && declared_length.is_some_and(|length| length > response_inspection_limit as u64)
        {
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
        Ok(ResponsePlan {
            inspect_response,
            inspect_stream_response,
            response_media,
            stream_kind,
            response_carry_bytes,
            response_inspection_limit,
        })
    }
}
