use super::*;

pub(super) async fn read_prefix(
    stream: &mut (impl futures_util::Stream<Item = reqwest::Result<Bytes>> + Unpin),
    limit: usize,
) -> reqwest::Result<(Bytes, Bytes)> {
    let mut prefix = bytes::BytesMut::new();
    loop {
        let Some(chunk) = stream.next().await else {
            break;
        };
        let mut chunk = chunk?;
        let take = chunk.len().min(limit.saturating_sub(prefix.len()));
        prefix.extend_from_slice(&chunk.split_to(take));
        if !chunk.is_empty() {
            return Ok((prefix.freeze(), chunk));
        }
    }
    Ok((prefix.freeze(), Bytes::new()))
}

pub(super) async fn inspection_memory_unavailable(audit: &Audit<'_>) -> Response<Body> {
    let mut response = error(
        StatusCode::SERVICE_UNAVAILABLE,
        "WAF inspection capacity exhausted",
    );
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("2"));
    blocked(audit, "limit", "inspection-memory-limit", response).await
}

pub(super) async fn request_spool_unavailable(audit: &Audit<'_>) -> Response<Body> {
    let mut response = error(
        StatusCode::SERVICE_UNAVAILABLE,
        "WAF request inspection storage exhausted",
    );
    response
        .headers_mut()
        .insert(header::RETRY_AFTER, HeaderValue::from_static("2"));
    blocked(audit, "limit", "request-spool-limit", response).await
}

pub(super) fn body_limit(
    site: &Site,
    limits: &Limits,
    headers: &HeaderMap,
    path: &str,
    media: &str,
    multipart_route: bool,
    nextjs_active: bool,
) -> (u64, bool) {
    let mut limit = site.max_body_bytes.unwrap_or(limits.max_body_bytes);
    if nextjs_active && headers.contains_key("next-action") {
        limit = site.nextjs_max_action_bytes(limits);
    }
    let multipart = media.starts_with("multipart/") || multipart_route;
    let upload = site.max_upload_bytes.unwrap_or(limits.max_upload_bytes);
    let is_multipart_upload = multipart && upload > 0;
    if is_multipart_upload {
        limit = upload;
    }
    let markers = site.chunk_paths.as_deref().unwrap_or(&limits.chunk_paths);
    let chunk = site.max_chunk_bytes.unwrap_or(limits.max_chunk_bytes);
    if chunk > 0 && (multipart || media == "application/octet-stream") {
        let path = percent_encoding::percent_decode_str(path).decode_utf8_lossy();
        if markers
            .iter()
            .any(|marker| !marker.is_empty() && path.contains(marker))
        {
            return (chunk, true);
        }
    }
    (limit, is_multipart_upload)
}

pub(super) fn request_head_inspection_bytes(request: &Request<Body>, target: &Uri) -> usize {
    let headers = request
        .headers()
        .iter()
        .fold(0usize, |bytes, (name, value)| {
            bytes
                .saturating_add(name.as_str().len())
                .saturating_add(value.as_bytes().len())
                .saturating_add(4)
        });
    let uri_bytes = |uri: &Uri| {
        uri.scheme_str()
            .map_or(0, str::len)
            .saturating_add(
                uri.authority()
                    .map_or(0, |authority| authority.as_str().len()),
            )
            .saturating_add(
                uri.path_and_query()
                    .map_or(0, |path_and_query| path_and_query.as_str().len()),
            )
            .saturating_add(8)
    };
    headers
        .saturating_add(uri_bytes(request.uri()).max(uri_bytes(target)))
        .saturating_add(request.method().as_str().len())
        .saturating_add(64)
}

pub(super) fn is_upload_operation(method: &Method, path: &str) -> bool {
    if method != Method::POST {
        return false;
    }
    let path = percent_encoding::percent_decode_str(path).decode_utf8_lossy();
    let path = path.strip_suffix('/').unwrap_or(&path);
    [
        "/upload",
        "/upload/chunk/initiate",
        "/upload/chunk/upload",
        "/upload/chunk/complete",
        "/upload/chunk/abort",
        "/chunked/chunk",
        "/chunked/complete",
    ]
    .iter()
    .any(|suffix| path.ends_with(suffix))
}
