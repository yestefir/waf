//! Inspection of a body held completely in memory.

use super::*;

impl<'a> Exchange<'a> {
    #[allow(clippy::too_many_arguments)]
    pub(super) async fn inspect_buffered_body<W, WF, A, AF>(
        &self,
        incoming_body: Body,
        body_limit_exceeded: &Arc<AtomicBool>,
        admitted: &Admitted<'a>,
        rules: &RuleSet,
        scope: &Scope<'_>,
        inspect: Option<&Inspection<'_>>,
        mut boundary: Option<String>,
        structured: bool,
        archive_body: bool,
        requires_full_body_scan: bool,
        body_scan_limit: usize,
        mut inspect_window: &mut W,
        mut inspect_archive: &mut A,
    ) -> Stage<Body>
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
        let xml_body_route = admitted.xml_body_route;
        let multipart_body_route = admitted.multipart_body_route;
        let read_deadline = admitted.read_deadline;
        let inspection_deadline = tokio::time::Instant::now() + state.inspection_timeout;
        let deadline = read_deadline.map_or(inspection_deadline, |at| at.min(inspection_deadline));
        let bytes =
            match tokio::time::timeout_at(deadline, to_bytes(incoming_body, body_scan_limit)).await
            {
                Ok(Ok(bytes)) => bytes,
                Ok(Err(_)) if body_limit_exceeded.load(std::sync::atomic::Ordering::Acquire) => {
                    return Err(blocked(&audit, "limit", "body-too-large", body_too_large()).await);
                }
                Ok(Err(_)) if content_length.is_none() && structured => {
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
                Ok(Err(_)) | Err(_) => {
                    return Err(error(
                        StatusCode::BAD_REQUEST,
                        "could not read request body",
                    ));
                }
            };
        if multipart_body_route && boundary.is_none() {
            boundary = body_inspect::sniff_multipart_boundary(&bytes);
            if boundary.is_none() {
                return Err(error(
                    StatusCode::BAD_REQUEST,
                    "invalid multipart request body",
                ));
            }
        }
        if (xml_body_route || media.contains("xml"))
            && (crate::rules::xml_contains_unsupported_entities(&bytes)
                || crate::rules::xml_contains_xinclude(&bytes))
        {
            if let Some(response) = Detection::UnsafeXml.apply(&audit, mode, false).await {
                return Err(response);
            }
        }
        let zip_body =
            archive_body || (boundary.is_none() && body_inspect::is_zip_candidate(&bytes));
        if xml_body_route && zip_body {
            return Err(error(
                StatusCode::UNSUPPORTED_MEDIA_TYPE,
                "XML body route does not accept archive content",
            ));
        }
        if zip_body && let Err(response) = inspect_archive(bytes.clone()).await {
            return Err(*response);
        }
        if boundary.is_some() {
            let inspection = if requires_full_body_scan {
                body_inspect::inspect_buffered_multipart(
                    bytes.clone(),
                    boundary.as_deref().unwrap_or_default(),
                    &mut inspect_window,
                    &mut inspect_archive,
                )
                .await
            } else {
                body_inspect::inspect_stream_async(
                    Body::from(bytes.clone()),
                    bytes.len() as u64,
                    boundary.as_deref(),
                    None,
                    &mut inspect_window,
                )
                .await
            };
            match inspection {
                Ok(()) => {}
                Err(body_inspect::Failure::UnsafeXml) => {
                    if let Some(response) = Detection::UnsafeXml.apply(&audit, mode, false).await {
                        return Err(response);
                    }
                }
                Err(failure) => return Err(inspection_failure(failure)),
            }
        } else if let (Some(clients), Some(inspection)) = (modules, inspect) {
            let result = if structured && bytes.len() <= clients.sample_bytes {
                let content_type = if inspection_media.contains("json") {
                    Some("application/json")
                } else if inspection_media.contains("xml") {
                    Some("application/xml")
                } else {
                    None
                };
                clients.inspect(inspection, &bytes, content_type).await
            } else {
                let text = crate::rules::inspectable_text(&bytes, inspection_media);
                clients
                    .windows(inspection, SamplePhase::Body, text.as_bytes())
                    .await
            };
            if let Some(response) =
                module_gate(clients, &audit, "rule-engine", mode, result, false, true).await
            {
                return Err(response);
            }
        } else if let Some(rule) = rules.request_body(&bytes, inspection_media, &scope)
            && let Some(response) = Detection::Rule(rule).apply(&audit, mode, false).await
        {
            return Err(response);
        }
        Ok(Body::from(bytes))
    }
}
