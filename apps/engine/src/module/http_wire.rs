use axum::{
    body::{Body, to_bytes},
    http::{HeaderMap, HeaderName, HeaderValue, StatusCode},
    response::Response,
};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{DeserializeOwned, MapAccess, Visitor},
};
use serde_json::value::RawValue;
use std::{collections::BTreeMap, fmt};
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
#[derive(Serialize)]
pub struct Gate {
    pub allowed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page: Option<Page>,
}
impl<'de> Deserialize<'de> for Gate {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct GateVisitor;
        impl<'de> Visitor<'de> for GateVisitor {
            type Value = Gate;
            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a module gate object")
            }
            fn visit_unit<E>(self) -> Result<Gate, E>
            where
                E: serde::de::Error,
            {
                Ok(Gate {
                    allowed: false,
                    page: None,
                })
            }
            fn visit_map<A>(self, mut map: A) -> Result<Gate, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut gate = Gate {
                    allowed: false,
                    page: None,
                };
                while let Some(key) = map.next_key::<String>()? {
                    if super::go_json_field_eq(&key, "allowed") {
                        decode_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut gate.allowed,
                        )?;
                    } else if super::go_json_field_eq(&key, "page") {
                        let raw = map.next_value::<Box<RawValue>>()?;
                        if raw.get().trim() == "null" {
                            gate.page = None;
                        } else {
                            let page = gate.page.get_or_insert_with(Page::default);
                            merge_page(raw.as_ref(), page).map_err(serde::de::Error::custom)?;
                        }
                    } else {
                        map.next_value::<serde::de::IgnoredAny>()?;
                    }
                }
                Ok(gate)
            }
        }
        deserializer.deserialize_any(GateVisitor)
    }
}
#[derive(Serialize, Default)]
pub struct Page {
    pub status: i64,
    header: Headers,
    body: String,
}
impl<'de> Deserialize<'de> for Page {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let mut page = Page::default();
        deserializer.deserialize_any(PageVisitor(&mut page))?;
        Ok(page)
    }
}

struct PageVisitor<'a>(&'a mut Page);

impl<'de> Visitor<'de> for PageVisitor<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a module page object")
    }

    fn visit_unit<E>(self) -> Result<(), E>
    where
        E: serde::de::Error,
    {
        Ok(())
    }

    fn visit_map<A>(self, mut map: A) -> Result<(), A::Error>
    where
        A: MapAccess<'de>,
    {
        while let Some(key) = map.next_key::<String>()? {
            if super::go_json_field_eq(&key, "status") {
                decode_field(
                    map.next_value::<Box<RawValue>>()?.as_ref(),
                    &mut self.0.status,
                )?;
            } else if super::go_json_field_eq(&key, "header") {
                let raw = map.next_value::<Box<RawValue>>()?;
                if raw.get().trim() == "null" {
                    self.0.header.clear();
                } else {
                    merge_headers(raw.as_ref(), &mut self.0.header)
                        .map_err(serde::de::Error::custom)?;
                }
            } else if super::go_json_field_eq(&key, "body") {
                decode_field(
                    map.next_value::<Box<RawValue>>()?.as_ref(),
                    &mut self.0.body,
                )?;
            } else {
                map.next_value::<serde::de::IgnoredAny>()?;
            }
        }
        Ok(())
    }
}

fn merge_page(raw: &RawValue, page: &mut Page) -> Result<(), serde_json::Error> {
    let mut deserializer = serde_json::Deserializer::from_str(raw.get());
    deserializer.deserialize_any(PageVisitor(page))
}

fn merge_headers(raw: &RawValue, headers: &mut Headers) -> Result<(), serde_json::Error> {
    let updates = serde_json::from_str::<BTreeMap<String, Option<Vec<String>>>>(raw.get())?;
    for (name, values) in updates {
        headers.insert(name, values.unwrap_or_default());
    }
    Ok(())
}
fn decode_field<E, T>(raw: &RawValue, value: &mut T) -> Result<(), E>
where
    E: serde::de::Error,
    T: DeserializeOwned,
{
    if raw.get().trim() != "null" {
        *value = serde_json::from_str(raw.get()).map_err(E::custom)?;
    }
    Ok(())
}
impl Page {
    pub async fn capture(response: Response<Body>) -> Result<Self, Status> {
        let (parts, body) = response.into_parts();
        let body = to_bytes(body, PAGE_LIMIT)
            .await
            .map_err(|_| Status::resource_exhausted("module page exceeds its limit"))?;
        Ok(Self {
            status: i64::from(parts.status.as_u16()),
            header: encode_headers(&parts.headers, page_header),
            body: String::from_utf8(body.to_vec())
                .map_err(|_| Status::internal("module page must be UTF-8"))?,
        })
    }
    pub fn into_response(self) -> Result<Response<Body>, Status> {
        let status = u16::try_from(self.status)
            .ok()
            .and_then(|status| StatusCode::from_u16(status).ok())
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
                .filter(|(name, _)| {
                    is_canonical_header_key(name) && page_header(&name.to_ascii_lowercase())
                })
                .collect(),
        )?;
        Ok(response)
    }
}
fn page_header(name: &str) -> bool {
    matches!(
        name,
        "content-type"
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

fn is_canonical_header_key(name: &str) -> bool {
    let mut uppercase = true;
    name.bytes().all(|byte| {
        let canonical = if uppercase {
            byte.to_ascii_uppercase()
        } else {
            byte.to_ascii_lowercase()
        };
        uppercase = byte == b'-';
        canonical == byte
    })
}
