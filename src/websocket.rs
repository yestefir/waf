use std::time::Duration;

use axum::{
    body::{Body, HttpBody},
    http::{HeaderMap, HeaderName, HeaderValue, Method, Request, Uri, Version, header},
};
use base64::{Engine, engine::general_purpose::STANDARD};
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use sha1_smol::Sha1;
use tokio::{io, time::timeout};
use tokio_util::sync::CancellationToken;
use tokio_util::task::TaskTracker;

use crate::{config::Site, path_policy::canonical_path};

const KEY: HeaderName = HeaderName::from_static("sec-websocket-key");
const VERSION: HeaderName = HeaderName::from_static("sec-websocket-version");
const ACCEPT: HeaderName = HeaderName::from_static("sec-websocket-accept");

pub struct Handshake {
    client: OnUpgrade,
    accept: String,
}

impl Handshake {
    pub fn read(request: &mut Request<Body>) -> Result<Option<Self>, &'static str> {
        if !request.headers().contains_key(header::UPGRADE) {
            return Ok(None);
        }
        let headers = request.headers();
        if request.method() != Method::GET
            || request.version() != Version::HTTP_11
            || request.body().size_hint().exact() != Some(0)
            || !upgrade_headers(headers)
            || single_header(headers, VERSION) != Some(b"13")
        {
            return Err("invalid WebSocket upgrade request");
        }
        let key = single_header(headers, KEY)
            .filter(|key| STANDARD.decode(key).is_ok_and(|bytes| bytes.len() == 16))
            .ok_or("invalid WebSocket key")?;
        let mut digest = Sha1::new();
        digest.update(key);
        digest.update(b"258EAFA5-E914-47DA-95CA-C5AB0DC85B11");
        let accept = STANDARD.encode(digest.digest().bytes());
        let client = request
            .extensions_mut()
            .remove::<OnUpgrade>()
            .ok_or("WebSocket upgrade is unavailable")?;
        Ok(Some(Self { client, accept }))
    }

    pub fn accepts(&self, headers: &HeaderMap) -> bool {
        upgrade_headers(headers) && single_header(headers, ACCEPT) == Some(self.accept.as_bytes())
    }

    pub fn tunnel(
        self,
        upstream: reqwest::Upgraded,
        permits: impl Send + 'static,
        tracker: &TaskTracker,
        deadline: Duration,
        stop: Option<CancellationToken>,
    ) {
        tracker.spawn(async move {
            let _permits = permits;
            let tunnel = async move {
                if let Ok(Ok(client)) = timeout(deadline, self.client).await {
                    let (mut client_read, mut client_write) = io::split(TokioIo::new(client));
                    let (mut upstream_read, mut upstream_write) = io::split(upstream);
                    tokio::select! {
                        _ = io::copy(&mut client_read, &mut upstream_write) => {}
                        _ = io::copy(&mut upstream_read, &mut client_write) => {}
                    }
                }
            };
            if let Some(stop) = stop {
                tokio::select! {
                    biased;
                    () = stop.cancelled() => {}
                    () = tunnel => {}
                }
            } else {
                tunnel.await;
            }
        });
    }
}

fn single_header(headers: &HeaderMap, name: HeaderName) -> Option<&[u8]> {
    let mut values = headers.get_all(name).into_iter();
    let value = values.next()?;
    values
        .next()
        .is_none()
        .then(|| value.as_bytes().trim_ascii())
}

fn upgrade_headers(headers: &HeaderMap) -> bool {
    single_header(headers, header::UPGRADE)
        .is_some_and(|value| value.eq_ignore_ascii_case(b"websocket"))
        && headers
            .get_all(header::CONNECTION)
            .iter()
            .flat_map(|value| value.as_bytes().split(|byte| *byte == b','))
            .any(|token| token.trim_ascii().eq_ignore_ascii_case(b"upgrade"))
}

pub fn set_upgrade_headers(headers: &mut HeaderMap) {
    headers.insert(header::CONNECTION, HeaderValue::from_static("upgrade"));
    headers.insert(header::UPGRADE, HeaderValue::from_static("websocket"));
}

pub fn route<'a>(site: &'a Site, uri: &Uri) -> Result<(&'a str, Uri), &'static str> {
    let mut upstream = site.upstream.as_str();
    let mut target = uri.clone();
    if let Some(ws_upstream) = &site.ws_upstream {
        let raw = uri.path();
        let decoded = percent_encoding::percent_decode_str(raw)
            .decode_utf8()
            .map_err(|_| "invalid WebSocket route path")?;
        if let Some(route) = site.ws_routes.iter().find(|route| {
            decoded.strip_prefix(&route.path).is_some_and(|rest| {
                route.path.is_empty() || rest.is_empty() || rest.starts_with('/')
            })
        }) {
            canonical_path(raw).ok_or("noncanonical WebSocket route path")?;
            upstream = ws_upstream;
            if !route.strip_prefix.is_empty() && decoded.starts_with(&route.strip_prefix) {
                let mut start = 0;
                for _ in route.strip_prefix.bytes() {
                    start += if raw.as_bytes()[start] == b'%' { 3 } else { 1 };
                }
                let rest = &raw[start..];
                let query = uri
                    .query()
                    .map_or_else(String::new, |query| format!("?{query}"));
                let slash = if rest.starts_with('/') { "" } else { "/" };
                let mut parts = uri.clone().into_parts();
                parts.path_and_query = Some(
                    format!("{slash}{rest}{query}")
                        .parse()
                        .map_err(|_| "invalid WebSocket route target")?,
                );
                target = Uri::from_parts(parts).map_err(|_| "invalid WebSocket route target")?;
                canonical_path(target.path()).ok_or("noncanonical WebSocket route target")?;
            }
        }
    }
    Ok((upstream, target))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_route_preserves_query_and_respects_segment_boundary() {
        let site: Site = serde_yaml::from_str(
            "name: web\nlisten: '127.0.0.1:8080'\nupstream: http://origin\nws_upstream: http://socket\nws_routes:\n  - path: /proxy/socket.io\n    strip_prefix: /proxy\n",
        ).unwrap();
        let cases = [
            ("/proxy/socket.io", "http://socket", "/socket.io"),
            (
                "/proxy/socket.io/?EIO=4",
                "http://socket",
                "/socket.io/?EIO=4",
            ),
            (
                "/%70roxy/socket.io/%66eed",
                "http://socket",
                "/socket.io/%66eed",
            ),
            (
                "/proxy/socket.io.extra",
                "http://origin",
                "/proxy/socket.io.extra",
            ),
        ];
        for (original, upstream, target) in cases {
            let result = route(&site, &original.parse().unwrap()).unwrap();
            assert_eq!(result.0, upstream);
            assert_eq!(result.1.path_and_query().unwrap().as_str(), target);
        }
        assert!(route(&site, &"/proxy/socket.io%2Ffeed".parse().unwrap()).is_err());
    }
}
