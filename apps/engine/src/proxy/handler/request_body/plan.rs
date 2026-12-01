//! How a request body will be inspected, and the buffering that decides it.

use super::*;

/// The body after the reads needed to choose between buffering and spooling.
pub(super) struct Prepared {
    pub body: Body,
    /// Inspect the whole body in memory.
    pub buffer_body: bool,
    /// Inspect through a temporary file.
    pub stream_body: bool,
    pub archive_probe_memory: Option<OwnedSemaphorePermit>,
}

impl<'a> Exchange<'a> {
    /// Rejects ambiguous or unsupported body headers; returns the multipart
    /// boundary and the content encoding.
    pub(super) fn check_body_metadata(
        &self,
        parts: &axum::http::request::Parts,
        admitted: &Admitted<'a>,
        inspected: bool,
        archive_body: bool,
    ) -> Stage<(
        Option<String>,
        Option<crate::request_spool::ContentEncoding>,
    )> {
        let media = &admitted.media;
        let xml_body_route = admitted.xml_body_route;
        let multipart_body_route = admitted.multipart_body_route;
        let mut boundary = None;
        let mut content_encoding = None;
        if inspected {
            if parts.headers.get_all(header::CONTENT_TYPE).iter().count() > 1
                || parts
                    .headers
                    .get_all(header::CONTENT_ENCODING)
                    .iter()
                    .count()
                    > 1
            {
                return Err(error(
                    StatusCode::BAD_REQUEST,
                    "ambiguous request body metadata",
                ));
            }
            let content_type = if let Some(value) = parts.headers.get(header::CONTENT_TYPE) {
                let Some(value) = value
                    .to_str()
                    .ok()
                    .filter(|value| value.parse::<mime::Mime>().is_ok())
                else {
                    return Err(error(StatusCode::BAD_REQUEST, "invalid content type"));
                };
                Some(value)
            } else {
                None
            };
            let encoding = parts
                .headers
                .get(header::CONTENT_ENCODING)
                .map(|value| String::from_utf8_lossy(value.as_bytes()).trim().to_owned())
                .unwrap_or_default();
            if !encoding.is_empty() && !encoding.eq_ignore_ascii_case("identity") {
                content_encoding = crate::request_spool::ContentEncoding::parse(&encoding);
                if content_encoding.is_none() {
                    return Err(error(
                        StatusCode::UNSUPPORTED_MEDIA_TYPE,
                        "encoded request bodies are not supported",
                    ));
                }
            }
            if media.starts_with("multipart/") {
                boundary = content_type.and_then(body_inspect::multipart_boundary);
                if boundary.is_none() && !multipart_body_route {
                    return Err(error(
                        StatusCode::BAD_REQUEST,
                        "multipart boundary required",
                    ));
                }
            }
        }
        if xml_body_route && (boundary.is_some() || archive_body) {
            return Err(error(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "XML body route does not accept multipart or archive content",
            ));
        }
        Ok((boundary, content_encoding))
    }

    /// Whether the body is structured data, peeking at it when the type does not
    /// say so.
    pub(super) async fn classify_body(
        &self,
        mut incoming_body: Body,
        body_limit_exceeded: &Arc<AtomicBool>,
        admitted: &Admitted<'a>,
        peek: bool,
    ) -> Stage<(Body, bool)> {
        let audit = &self.audit;
        let inspection_media = admitted.inspection_media();
        let read_deadline = admitted.read_deadline;
        let declared_structured = inspection_media.contains("json")
            || inspection_media.contains("xml")
            || inspection_media == "application/x-www-form-urlencoded";
        let mut json_candidate = false;
        if peek && !declared_structured {
            let deadline = self.inspection_deadline(read_deadline);
            match tokio::time::timeout_at(
                deadline,
                upstream::buffer_body_prefix(incoming_body, 4096),
            )
            .await
            {
                Ok(Ok((prefix, replay, _))) => {
                    incoming_body = replay;
                    json_candidate = crate::rules::json_candidate(&prefix)
                        || (!prefix.is_empty()
                            && prefix.iter().all(|byte| byte.is_ascii_whitespace()));
                }
                Ok(Err(_)) if body_limit_exceeded.load(std::sync::atomic::Ordering::Acquire) => {
                    return Err(blocked(&audit, "limit", "body-too-large", body_too_large()).await);
                }
                Ok(Err(_)) | Err(_) => {
                    return Err(error(
                        StatusCode::BAD_REQUEST,
                        "could not read request body",
                    ));
                }
            }
        }
        let structured = declared_structured || json_candidate;
        Ok((incoming_body, structured))
    }

    /// Whether the rules need the complete body at once, and the most that is read.
    pub(super) fn scan_plan(
        &self,
        admitted: &Admitted<'a>,
        module_rule_settings: Option<ModuleRules>,
        rules: &RuleSet,
        scope: &Scope<'_>,
        inspect_body: bool,
        full_scan_forced: bool,
    ) -> (bool, usize) {
        let &Exchange { state, modules, .. } = self;
        let content_length = admitted.content_length;
        let xml_body_route = admitted.xml_body_route;
        let multipart_body_route = admitted.multipart_body_route;
        let limit = state.limits.request_inspection_bytes;
        let requires_full_body_scan = if inspect_body {
            if let Some(clients) = modules {
                let stream_threshold = limit.min(clients.sample_bytes) as u64;
                if content_length.is_none_or(|length| length > stream_threshold) {
                    let (width, _, version, _) = module_rule_settings.unwrap_or_default();
                    let overlap =
                        crate::body_inspect::MAX_REQUEST_BODY_OVERLAP.min(clients.sample_bytes / 2);
                    version.is_none()
                        || width.is_none_or(|width| {
                            width.saturating_mul(crate::body_inspect::REQUEST_BODY_DECODE_EXPANSION)
                                > overlap
                        })
                } else {
                    false
                }
            } else {
                let overlap = crate::body_inspect::MAX_REQUEST_BODY_OVERLAP.min(128 * 1024);
                rules.request_body_requires_full_buffer(&scope)
                    || rules.max_request_body_match_bytes().is_none_or(|width| {
                        width.saturating_mul(crate::body_inspect::REQUEST_BODY_DECODE_EXPANSION)
                            > overlap
                    })
            }
        } else {
            false
        };
        let requires_full_body_scan = requires_full_body_scan
            || (inspect_body && (full_scan_forced || xml_body_route || multipart_body_route));
        let body_scan_limit = if requires_full_body_scan {
            modules.map_or(limit, |clients| limit.min(clients.sample_bytes))
        } else {
            limit
        };
        (requires_full_body_scan, body_scan_limit)
    }

    /// Refuses bodies too large to inspect and reserves the memory inspection needs.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn reserve_body_memory(
        &self,
        admitted: &Admitted<'a>,
        inspect_body: bool,
        structured: bool,
        multipart: bool,
        archive_body: bool,
        encoded: bool,
        requires_full_body_scan: bool,
        body_scan_limit: usize,
    ) -> Stage<Option<OwnedSemaphorePermit>> {
        let &Exchange { state, modules, .. } = self;
        let audit = &self.audit;
        let content_length = admitted.content_length;
        let multipart_body_route = admitted.multipart_body_route;
        let limit = state.limits.request_inspection_bytes;
        if inspect_body && structured && content_length.is_some_and(|length| length > limit as u64)
        {
            return Err(blocked(
                &audit,
                "limit",
                "inspection-body-too-large",
                error(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "structured body exceeds inspection limit",
                ),
            )
            .await);
        }
        if inspect_body
            && requires_full_body_scan
            && content_length.is_some_and(|length| length > body_scan_limit as u64)
        {
            return Err(blocked(
                &audit,
                "limit",
                "inspection-body-too-large",
                error(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    "body exceeds complete inspection limit",
                ),
            )
            .await);
        }
        let request_inspection_memory = if inspect_body {
            let buffers_body = multipart
                || archive_body
                || encoded
                || requires_full_body_scan
                || content_length.is_some_and(|length| length <= body_scan_limit as u64)
                || (content_length.is_none() && structured);
            let bytes = if encoded {
                body_scan_limit
            } else if buffers_body {
                content_length
                    .and_then(|length| usize::try_from(length).ok())
                    .unwrap_or(body_scan_limit)
                    .min(body_scan_limit)
            } else {
                modules.map_or(256 * 1024, |clients| clients.sample_bytes)
            };
            let bytes = if multipart || multipart_body_route {
                bytes.saturating_mul(body_inspect::MULTIPART_MEMORY_FACTOR)
            } else {
                bytes
            };
            match state.inspection_memory.reserve(bytes) {
                Ok(permit) => Some(permit),
                Err(()) => return Err(inspection_memory_unavailable(&audit).await),
            }
        } else {
            None
        };
        Ok(request_inspection_memory)
    }

    /// Reads unsized bodies that need buffering and finds ZIP archives hidden
    /// behind other content types.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn buffer_unsized_body(
        &self,
        mut incoming_body: Body,
        body_limit_exceeded: &Arc<AtomicBool>,
        admitted: &Admitted<'a>,
        inspect_body: bool,
        structured: bool,
        multipart: bool,
        archive_body: bool,
        encoded: bool,
        requires_full_body_scan: bool,
        body_scan_limit: usize,
    ) -> Stage<Prepared> {
        let state = self.state;
        let audit = &self.audit;
        let content_length = admitted.content_length;
        let xml_body_route = admitted.xml_body_route;
        let read_deadline = admitted.read_deadline;
        let limit = state.limits.request_inspection_bytes;
        let mut multipart_buffered = false;
        let mut complete_body_buffered = false;
        if inspect_body && content_length.is_none() && (multipart || requires_full_body_scan) {
            let deadline = self.inspection_deadline(read_deadline);
            match tokio::time::timeout_at(
                deadline,
                upstream::buffer_body_prefix(incoming_body, body_scan_limit),
            )
            .await
            {
                Ok(Ok((bytes, replay, exceeded))) => {
                    if exceeded {
                        if requires_full_body_scan {
                            return Err(blocked(
                                &audit,
                                "limit",
                                "inspection-body-too-large",
                                error(
                                    StatusCode::PAYLOAD_TOO_LARGE,
                                    "body exceeds complete inspection limit",
                                ),
                            )
                            .await);
                        }
                        incoming_body = replay;
                    } else {
                        incoming_body = Body::from(bytes);
                        multipart_buffered = multipart;
                        complete_body_buffered = requires_full_body_scan;
                    }
                }
                Ok(Err(_)) if body_limit_exceeded.load(std::sync::atomic::Ordering::Acquire) => {
                    return Err(blocked(&audit, "limit", "body-too-large", body_too_large()).await);
                }
                Ok(Err(_)) | Err(_) => {
                    return Err(error(
                        StatusCode::BAD_REQUEST,
                        "could not read request body",
                    ));
                }
            }
        }
        let mut buffer_body = inspect_body
            && !encoded
            && (complete_body_buffered
                || archive_body
                || content_length.map_or(structured, |length| length <= limit as u64)
                || multipart_buffered);
        let mut stream_body = inspect_body && (encoded || !buffer_body);
        let mut _archive_probe_memory = None;
        if stream_body && !multipart && !archive_body {
            let deadline = self.inspection_deadline(read_deadline);
            let (prefix, replay, _) = match tokio::time::timeout_at(
                deadline,
                upstream::buffer_body_prefix(incoming_body, 4),
            )
            .await
            {
                Ok(Ok(result)) => result,
                Ok(Err(_)) if body_limit_exceeded.load(std::sync::atomic::Ordering::Acquire) => {
                    return Err(blocked(&audit, "limit", "body-too-large", body_too_large()).await);
                }
                Ok(Err(_)) | Err(_) => {
                    return Err(error(
                        StatusCode::BAD_REQUEST,
                        "could not read request body",
                    ));
                }
            };
            incoming_body = replay;
            if body_inspect::is_zip_candidate(&prefix) {
                if xml_body_route {
                    return Err(error(
                        StatusCode::UNSUPPORTED_MEDIA_TYPE,
                        "XML body route does not accept archive content",
                    ));
                }
                let archive_limit = body_scan_limit.min(body_inspect::MAX_ARCHIVE_INPUT_BYTES);
                if content_length.is_some_and(|length| length > archive_limit as u64) {
                    return Err(blocked(
                        &audit,
                        "limit",
                        "inspection-body-too-large",
                        error(
                            StatusCode::PAYLOAD_TOO_LARGE,
                            "ZIP archive exceeds inspection limit",
                        ),
                    )
                    .await);
                }
                _archive_probe_memory = match state
                    .inspection_memory
                    .reserve_buffer(body_inspect::MAX_ARCHIVE_INPUT_BYTES)
                {
                    Ok(permit) => Some(permit),
                    Err(()) => return Err(inspection_memory_unavailable(&audit).await),
                };
                match tokio::time::timeout_at(
                    deadline,
                    upstream::buffer_body_prefix(incoming_body, archive_limit),
                )
                .await
                {
                    Ok(Ok((_, _, true))) => {
                        if body_limit_exceeded.load(std::sync::atomic::Ordering::Acquire) {
                            return Err(blocked(
                                &audit,
                                "limit",
                                "body-too-large",
                                body_too_large(),
                            )
                            .await);
                        }
                        return Err(blocked(
                            &audit,
                            "limit",
                            "inspection-body-too-large",
                            error(
                                StatusCode::PAYLOAD_TOO_LARGE,
                                "ZIP archive exceeds inspection limit",
                            ),
                        )
                        .await);
                    }
                    Ok(Ok((bytes, _, false))) => {
                        incoming_body = Body::from(bytes);
                        buffer_body = true;
                        stream_body = false;
                    }
                    Ok(Err(_))
                        if body_limit_exceeded.load(std::sync::atomic::Ordering::Acquire) =>
                    {
                        return Err(
                            blocked(&audit, "limit", "body-too-large", body_too_large()).await
                        );
                    }
                    Ok(Err(_)) | Err(_) => {
                        return Err(error(
                            StatusCode::BAD_REQUEST,
                            "could not read request body",
                        ));
                    }
                }
            }
        }
        Ok(Prepared {
            body: incoming_body,
            buffer_body,
            stream_body,
            archive_probe_memory: _archive_probe_memory,
        })
    }
}
