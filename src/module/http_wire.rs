use std::collections::BTreeMap;

use axum::{
    body::{Body, to_bytes},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::Response,
};
use serde::{Deserialize, Serialize};
use tonic::Status;

const PAGE_LIMIT: usize = 256 * 1024;

pub type Headers = BTreeMap<String, Vec<String>>;

pub fn encode_headers(input: &HeaderMap, include: impl Fn(&str) -> bool) -> Headers {
    input
        .keys()
        .filter(|name| include(name.as_str()))
        .map(|name| {
            let mut canonical = name.as_str().as_bytes().to_vec();
            for word in canonical.split_mut(|byte| *byte == b'-') {
                if let Some(first) = word.first_mut() {
                    first.make_ascii_uppercase();
                }
            }
            (
                String::from_utf8(canonical).expect("HTTP header name is ASCII"),
                input
                    .get_all(name)
                    .iter()
                    .map(|value| String::from_utf8_lossy(value.as_bytes()).into_owned())
                    .collect(),
            )
        })
        .collect()
}

pub fn decode_headers(input: Headers) -> Result<HeaderMap, Status> {
    let mut headers = HeaderMap::new();
    for (name, values) in input {
        let name = HeaderName::from_bytes(name.as_bytes())
            .map_err(|_| Status::invalid_argument("invalid header name"))?;
        for value in values {
            headers.append(
                name.clone(),
                HeaderValue::from_str(&value)
                    .map_err(|_| Status::invalid_argument("invalid header value"))?,
            );
        }
    }
    Ok(headers)
}

#[derive(Deserialize, Serialize)]
pub struct Gate {
    pub allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page: Option<Page>,
}

#[derive(Deserialize, Serialize)]
pub struct Page {
    pub status: u16,
    header: Headers,
    body: String,
}

impl Page {
    pub async fn capture(response: Response<Body>) -> Result<Self, Status> {
        let (parts, body) = response.into_parts();
        let body = to_bytes(body, PAGE_LIMIT)
            .await
            .map_err(|_| Status::resource_exhausted("module page exceeds its limit"))?;
        Ok(Self {
            status: parts.status.as_u16(),
            header: encode_headers(&parts.headers, page_header),
            body: String::from_utf8(body.to_vec())
                .map_err(|_| Status::internal("module page must be UTF-8"))?,
        })
    }

    pub fn into_response(self) -> Result<Response<Body>, Status> {
        let status = StatusCode::from_u16(self.status)
            .ok()
            .filter(|status| (200..=599).contains(&status.as_u16()))
            .ok_or_else(|| Status::failed_precondition("invalid module page status"))?;
        if self.body.len() > PAGE_LIMIT {
            return Err(Status::resource_exhausted("module page exceeds its limit"));
        }
        let mut response = Response::new(Body::from(self.body));
        *response.status_mut() = status;
        *response.headers_mut() = decode_headers(
            self.header
                .into_iter()
                .filter(|(name, _)| page_header(&name.to_ascii_lowercase()))
                .collect(),
        )?;
        Ok(response)
    }
}

fn page_header(name: &str) -> bool {
    matches!(
        name,
        "content-type"
            | "allow"
            | "referrer-policy"
            | "x-content-type-options"
            | "cache-control"
            | "pragma"
            | "x-robots-tag"
            | "retry-after"
            | "set-cookie"
            | "location"
            | "x-waf-challenge"
            | "x-waf-challenge-level"
            | "x-waf-challenge-failure"
            | "x-waf-ray"
    )
}
