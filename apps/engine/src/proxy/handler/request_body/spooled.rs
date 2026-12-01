//! Inspection through a temporary file, for encoded and large bodies.

use super::*;
use crate::request_spool::{ContentEncoding, SharedSpool};

impl<'a> Exchange<'a> {
    /// Reads the whole body into a temporary file while inspecting it and returns
    /// the file's content as the body to forward.
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn inspect_spooled_body<W, WF, A, AF>(
        &self,
        outgoing_body: Body,
        body_limit_exceeded: &Arc<AtomicBool>,
        admitted: &Admitted<'a>,
        rules: &RuleSet,
        scope: &Scope<'_>,
        inspect: Option<&Inspection<'_>>,
        boundary: Option<String>,
        content_encoding: Option<ContentEncoding>,
        structured: bool,
        archive_body: bool,
        body_scan_limit: usize,
        mut inspect_window: &mut W,
        inspect_archive: &mut A,
    ) -> Stage<Body>
    where
        W: FnMut(Bytes) -> WF,
        WF: Future<Output = Result<(), Box<Response<Body>>>>,
        A: FnMut(Bytes) -> AF,
        AF: Future<Output = Result<(), Box<Response<Body>>>>,
    {
        let &Exchange { state, modules, .. } = self;
        let audit = &self.audit;
        let content_length = admitted.content_length;
        let upload = admitted.upload;
        let read_deadline = admitted.read_deadline;
        let (scan_body, spool, quota_exceeded) =
            match crate::request_spool::writer(outgoing_body, &state.request_spool) {
                Ok(spool) => spool,
                Err(_) => return Err(request_spool_unavailable(&audit).await),
            };
        let sample_limit = modules.map_or(256 * 1024, |clients| clients.sample_bytes);
        let inspection_deadline = tokio::time::Instant::now() + state.inspection_timeout;
        let deadline = read_deadline.map_or(inspection_deadline, |at| at.min(inspection_deadline));
        if let Some(encoding) = content_encoding {
            self.inspect_encoded_body(
                scan_body,
                &spool,
                &quota_exceeded,
                body_limit_exceeded,
                deadline,
                encoding,
                admitted,
                rules,
                scope,
                inspect,
                boundary,
                structured,
                archive_body,
                body_scan_limit,
                inspect_window,
                inspect_archive,
            )
            .await?;
        } else {
            let scan = body_inspect::inspect_stream_async_with_length_and_sample_limit(
                scan_body,
                content_length,
                None,
                None,
                sample_limit,
                &mut inspect_window,
            );
            match tokio::time::timeout_at(deadline, scan).await {
                Ok(Ok(())) => {}
                Ok(Err(_)) if quota_exceeded.load(std::sync::atomic::Ordering::Acquire) => {
                    return Err(request_spool_unavailable(&audit).await);
                }
                Ok(Err(_)) if body_limit_exceeded.load(std::sync::atomic::Ordering::Acquire) => {
                    return Err(blocked(&audit, "limit", "body-too-large", body_too_large()).await);
                }
                Ok(Err(body_inspect::Failure::Blocked(response))) => return Err(*response),
                Ok(Err(failure)) => return Err(inspection_failure(failure)),
                Err(_) if upload => {
                    return Err(error(StatusCode::GATEWAY_TIMEOUT, "upstream timed out"));
                }
                Err(_) => {
                    return Err(error(
                        StatusCode::REQUEST_TIMEOUT,
                        "request body read timed out",
                    ));
                }
            }
        }
        let body = match crate::request_spool::reader(spool).await {
            Ok(body) => body,
            Err(_) => return Err(request_spool_unavailable(&audit).await),
        };
        Ok(body)
    }

    /// Receives a compressed body, decodes it within the inspection budget and
    /// inspects the decoded bytes. The original bytes stay in the file.
    #[allow(clippy::too_many_arguments)]
    async fn inspect_encoded_body<W, WF, A, AF>(
        &self,
        scan_body: Body,
        spool: &SharedSpool,
        quota_exceeded: &Arc<AtomicBool>,
        body_limit_exceeded: &Arc<AtomicBool>,
        deadline: tokio::time::Instant,
        encoding: ContentEncoding,
        admitted: &Admitted<'a>,
        rules: &RuleSet,
        scope: &Scope<'_>,
        inspect: Option<&Inspection<'_>>,
        mut boundary: Option<String>,
        structured: bool,
        archive_body: bool,
        body_scan_limit: usize,
        mut inspect_window: &mut W,
        mut inspect_archive: &mut A,
    ) -> Stage<()>
    where
        W: FnMut(Bytes) -> WF,
        WF: Future<Output = Result<(), Box<Response<Body>>>>,
        A: FnMut(Bytes) -> AF,
        AF: Future<Output = Result<(), Box<Response<Body>>>>,
    {
        let &Exchange {
            state,
            mode,
            modules,
            ..
        } = self;
        let audit = &self.audit;
        let media = &admitted.media;
        let inspection_media = admitted.inspection_media();
        let content_length = admitted.content_length;
        let upload = admitted.upload;
        let xml_body_route = admitted.xml_body_route;
        let multipart_body_route = admitted.multipart_body_route;
        let drain = async {
            let mut input = scan_body.into_data_stream();
            let mut received = 0u64;
            while let Some(item) = input.next().await {
                let chunk = item.map_err(std::io::Error::other)?;
                received = received
                    .checked_add(chunk.len() as u64)
                    .ok_or_else(|| std::io::Error::other("request body length overflow"))?;
                if content_length.is_some_and(|length| received > length) {
                    return Err(std::io::Error::other("request body exceeds content length"));
                }
            }
            if content_length.is_some_and(|length| received != length) {
                return Err(std::io::Error::other("request body length mismatch"));
            }
            Ok::<_, std::io::Error>(())
        };
        match tokio::time::timeout_at(deadline, drain).await {
            Ok(Ok(())) => {}
            Ok(Err(_)) if quota_exceeded.load(std::sync::atomic::Ordering::Acquire) => {
                return Err(request_spool_unavailable(&audit).await);
            }
            Ok(Err(_)) if body_limit_exceeded.load(std::sync::atomic::Ordering::Acquire) => {
                return Err(blocked(&audit, "limit", "body-too-large", body_too_large()).await);
            }
            Ok(Err(_)) => {
                return Err(error(
                    StatusCode::BAD_REQUEST,
                    "could not read request body",
                ));
            }
            Err(_) if upload => {
                return Err(error(StatusCode::GATEWAY_TIMEOUT, "upstream timed out"));
            }
            Err(_) => {
                return Err(error(
                    StatusCode::REQUEST_TIMEOUT,
                    "request body read timed out",
                ));
            }
        }
        if quota_exceeded.load(std::sync::atomic::Ordering::Acquire) {
            return Err(request_spool_unavailable(&audit).await);
        }
        if body_limit_exceeded.load(std::sync::atomic::Ordering::Acquire) {
            return Err(blocked(&audit, "limit", "body-too-large", body_too_large()).await);
        }
        let compressed = match crate::request_spool::reader(spool.clone()).await {
            Ok(body) => body,
            Err(_) => return Err(request_spool_unavailable(&audit).await),
        };
        let decoder_memory = match state
            .inspection_memory
            .reserve_buffer(encoding.decoder_memory_bytes())
        {
            Ok(permit) => permit,
            Err(()) => return Err(inspection_memory_unavailable(&audit).await),
        };
        let decoded_result = tokio::time::timeout_at(
            deadline,
            crate::request_spool::decode_body(compressed, encoding, body_scan_limit),
        )
        .await;
        drop(decoder_memory);
        let decoded = match decoded_result {
            Ok(Ok(bytes)) => bytes,
            Ok(Err(io_error)) if io_error.kind() == std::io::ErrorKind::FileTooLarge => {
                return Err(blocked(
                    &audit,
                    "limit",
                    "inspection-body-too-large",
                    error(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "decoded body exceeds inspection limit",
                    ),
                )
                .await);
            }
            Ok(Err(_)) => {
                return Err(error(
                    StatusCode::BAD_REQUEST,
                    "invalid compressed request body",
                ));
            }
            Err(_) if upload => {
                return Err(error(StatusCode::GATEWAY_TIMEOUT, "upstream timed out"));
            }
            Err(_) => {
                return Err(error(
                    StatusCode::REQUEST_TIMEOUT,
                    "request body read timed out",
                ));
            }
        };
        if multipart_body_route && boundary.is_none() {
            boundary = body_inspect::sniff_multipart_boundary(&decoded);
            if boundary.is_none() {
                return Err(error(
                    StatusCode::BAD_REQUEST,
                    "invalid multipart request body",
                ));
            }
        }
        if let Some(boundary) = boundary.as_deref() {
            match body_inspect::inspect_buffered_multipart(
                decoded.clone(),
                boundary,
                &mut inspect_window,
                &mut inspect_archive,
            )
            .await
            {
                Ok(()) => {}
                Err(body_inspect::Failure::UnsafeXml) => {
                    if let Some(response) = Detection::UnsafeXml.apply(&audit, mode, false).await {
                        return Err(response);
                    }
                }
                Err(failure) => return Err(inspection_failure(failure)),
            }
        } else {
            if (xml_body_route || media.contains("xml"))
                && (crate::rules::xml_contains_unsupported_entities(&decoded)
                    || crate::rules::xml_contains_xinclude(&decoded))
                && let Some(response) = Detection::UnsafeXml.apply(&audit, mode, false).await
            {
                return Err(response);
            }
            let zip_body = archive_body || body_inspect::is_zip_candidate(&decoded);
            if xml_body_route && zip_body {
                return Err(error(
                    StatusCode::UNSUPPORTED_MEDIA_TYPE,
                    "XML body route does not accept archive content",
                ));
            }
            if zip_body {
                match tokio::time::timeout_at(
                    deadline,
                    inspect_archive(Bytes::copy_from_slice(&decoded)),
                )
                .await
                {
                    Ok(Ok(())) => {}
                    Ok(Err(response)) => return Err(*response),
                    Err(_) => {
                        return Err(error(
                            StatusCode::REQUEST_TIMEOUT,
                            "request body inspection timed out",
                        ));
                    }
                }
            }
            if let (Some(clients), Some(inspection)) = (modules, inspect) {
                let result = if structured && decoded.len() <= clients.sample_bytes {
                    let content_type = if inspection_media.contains("json") {
                        Some("application/json")
                    } else if inspection_media.contains("xml") {
                        Some("application/xml")
                    } else {
                        None
                    };
                    match tokio::time::timeout_at(
                        deadline,
                        clients.inspect(inspection, &decoded, content_type),
                    )
                    .await
                    {
                        Ok(result) => result,
                        Err(_) => {
                            return Err(error(
                                StatusCode::REQUEST_TIMEOUT,
                                "request body inspection timed out",
                            ));
                        }
                    }
                } else {
                    let text = crate::rules::inspectable_text(&decoded, inspection_media);
                    match tokio::time::timeout_at(
                        deadline,
                        clients.windows(inspection, SamplePhase::Body, text.as_bytes()),
                    )
                    .await
                    {
                        Ok(result) => result,
                        Err(_) => {
                            return Err(error(
                                StatusCode::REQUEST_TIMEOUT,
                                "request body inspection timed out",
                            ));
                        }
                    }
                };
                match tokio::time::timeout_at(
                    deadline,
                    module_gate(clients, &audit, "rule-engine", mode, result, false, true),
                )
                .await
                {
                    Ok(Some(response)) => return Err(response),
                    Ok(None) => {}
                    Err(_) => {
                        return Err(error(
                            StatusCode::REQUEST_TIMEOUT,
                            "request body inspection timed out",
                        ));
                    }
                }
            } else if let Some(rule) = rules.request_body(&decoded, inspection_media, &scope)
                && let Some(response) = Detection::Rule(rule).apply(&audit, mode, false).await
            {
                return Err(response);
            }
        }
        Ok(())
    }
}
