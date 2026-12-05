use std::time::Duration;

use http::header;
use reqwest::{Client, Response};

const MAX_PROBE_BYTES: usize = 64 * 1024;

pub(in crate::rule_packs) async fn detect(
    client: &Client,
    upstream: &str,
    host: Option<&str>,
) -> Option<bool> {
    // The proxy client does not follow redirects. The probe uses only configured
    // routing information and never forwards a visitor's headers or body.
    let request = client
        .get(format!("{upstream}/"))
        .header(header::ACCEPT, "text/html")
        .timeout(Duration::from_secs(2));
    let request = match host {
        Some(host) if host.parse::<std::net::Ipv6Addr>().is_ok() => {
            request.header(header::HOST, format!("[{host}]"))
        }
        Some(host) => request.header(header::HOST, host),
        None => request,
    };
    match request.send().await {
        Ok(response) => identifies_nextjs(response).await,
        Err(_) => None,
    }
}

async fn identifies_nextjs(mut response: Response) -> Option<bool> {
    if response.status().is_server_error()
        || response.status() == http::StatusCode::TOO_MANY_REQUESTS
    {
        return None;
    }
    let headers = response.headers();
    if headers
        .get_all("x-powered-by")
        .iter()
        .any(|value| value.as_bytes().eq_ignore_ascii_case(b"Next.js"))
        || [
            "x-nextjs-cache",
            "x-nextjs-prerender",
            "x-nextjs-stale-time",
        ]
        .into_iter()
        .any(|name| headers.contains_key(name))
    {
        return Some(true);
    }
    if !response.status().is_success()
        || !headers
            .get(header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<mime::Mime>().ok())
            .is_some_and(|value| value.essence_str() == "text/html")
    {
        return Some(false);
    }
    let mut prefix = Vec::new();
    while prefix.len() < MAX_PROBE_BYTES {
        let Some(chunk) = response.chunk().await.ok()? else {
            break;
        };
        let take = chunk.len().min(MAX_PROBE_BYTES - prefix.len());
        prefix.extend_from_slice(&chunk[..take]);
    }
    Some(
        [
            b"src=\"/_next/static/".as_slice(),
            b"src='/_next/static/",
            b"href=\"/_next/static/",
            b"href='/_next/static/",
        ]
        .into_iter()
        .any(|marker| memchr::memmem::find(&prefix, marker).is_some()),
    )
}
