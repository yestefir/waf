use std::{
    collections::HashMap,
    future::Future,
    sync::Arc,
    time::{Duration, Instant},
};

use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, header};
use moka::{Expiry, future::Cache};
use reqwest::{Client, Url};
use ring::digest::{SHA256, digest};
use serde::{
    Deserialize, Serialize,
    de::{IgnoredAny, MapAccess, Visitor},
};
use tokio::sync::{Mutex, OnceCell, Semaphore};
use waf::module::CallContext;

use super::Config;

const MAX_CACHE_ENTRIES: u64 = 4096;
const MAX_AUTH_RESPONSE_BYTES: usize = 64 * 1024;

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct User {
    pub username: String,
    pub avatar_url: String,
}

impl<'de> Deserialize<'de> for User {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct UserVisitor;

        impl<'de> Visitor<'de> for UserVisitor {
            type Value = User;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("an authorization user object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<User, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut username = None;
                let mut avatar_url = None;
                while let Some(key) = map.next_key::<String>()? {
                    if waf::module::go_json_field_eq(&key, "username") {
                        if let Some(value) = map.next_value::<Option<String>>()? {
                            username = Some(value);
                        }
                    } else if waf::module::go_json_field_eq(&key, "avatarUrl") {
                        if let Some(value) = map.next_value::<Option<String>>()? {
                            avatar_url = Some(value);
                        }
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(User {
                    username: username.unwrap_or_default(),
                    avatar_url: avatar_url.unwrap_or_default(),
                })
            }
        }

        deserializer.deserialize_map(UserVisitor)
    }
}

#[derive(Default)]
pub(super) struct Access {
    pub allowed: bool,
    pub user: Option<User>,
    cache_ttl: Option<Duration>,
}

struct WireResponse {
    direct: Access,
    response: Option<Access>,
}

impl<'de> Deserialize<'de> for Access {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct AccessVisitor;

        impl<'de> Visitor<'de> for AccessVisitor {
            type Value = Access;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("an authorization response object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Access, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut access = Access::default();
                while let Some(key) = map.next_key::<String>()? {
                    if waf::module::go_json_field_eq(&key, "allowed") {
                        if let Some(allowed) = map.next_value::<Option<bool>>()? {
                            access.allowed = allowed;
                        }
                    } else if waf::module::go_json_field_eq(&key, "user") {
                        access.user = map.next_value()?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(access)
            }
        }

        deserializer.deserialize_map(AccessVisitor)
    }
}

impl<'de> Deserialize<'de> for WireResponse {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct WireResponseVisitor;

        impl<'de> Visitor<'de> for WireResponseVisitor {
            type Value = WireResponse;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("an authorization response object")
            }

            fn visit_unit<E>(self) -> Result<WireResponse, E> {
                Ok(WireResponse {
                    direct: Access::default(),
                    response: None,
                })
            }

            fn visit_map<A>(self, mut map: A) -> Result<WireResponse, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut direct = Access::default();
                let mut response = None;
                while let Some(key) = map.next_key::<String>()? {
                    if waf::module::go_json_field_eq(&key, "allowed") {
                        if let Some(allowed) = map.next_value::<Option<bool>>()? {
                            direct.allowed = allowed;
                        }
                    } else if waf::module::go_json_field_eq(&key, "user") {
                        direct.user = map.next_value()?;
                    } else if waf::module::go_json_field_eq(&key, "response") {
                        response = map.next_value()?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(WireResponse { direct, response })
            }
        }

        deserializer.deserialize_any(WireResponseVisitor)
    }
}

struct Expiration;

impl Expiry<[u8; 32], Arc<Access>> for Expiration {
    fn expire_after_create(
        &self,
        _: &[u8; 32],
        access: &Arc<Access>,
        _: Instant,
    ) -> Option<Duration> {
        Some(access.cache_ttl.unwrap_or(Duration::from_secs(2)))
    }
}

pub(super) struct Authorizer {
    client: Client,
    endpoint: String,
    token: String,
    proxy_token: String,
    proxy_token_header: HeaderName,
    origin: Option<HeaderValue>,
    cookie: String,
    cache: Cache<[u8; 32], Arc<Access>>,
    uncached: Mutex<HashMap<[u8; 32], Arc<OnceCell<Arc<Access>>>>>,
    permits: Semaphore,
}

impl Authorizer {
    pub fn open(
        config: &Config,
        auth_token: &str,
        proxy_token: &str,
    ) -> Result<Option<Self>, Box<dyn std::error::Error>> {
        let Some(url) = config.auth_url.as_deref() else {
            return Ok(None);
        };
        let endpoint = Url::parse(url).map_err(|_| "invalid maintenance.auth_url")?;
        if endpoint.host().is_none()
            || !endpoint.username().is_empty()
            || endpoint.password().is_some()
            || endpoint.fragment().is_some()
            || !(endpoint.scheme() == "https"
                || endpoint.scheme() == "http"
                    && matches!(
                        endpoint.host_str(),
                        Some("127.0.0.1" | "[::1]" | "localhost")
                    ))
        {
            return Err("maintenance.auth_url requires HTTPS or a loopback HTTP endpoint".into());
        }
        let proxy_token_header = if config.proxy_token_header.is_empty() {
            HeaderName::from_static("x-waf-proxy-token")
        } else {
            HeaderName::from_bytes(config.proxy_token_header.as_bytes())
                .map_err(|_| "invalid maintenance.proxy_token_header")?
        };
        Ok(Some(Self {
            client: Client::builder()
                .timeout(Duration::from_millis(800))
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            endpoint: url.to_owned(),
            token: auth_token.to_owned(),
            proxy_token: proxy_token.to_owned(),
            proxy_token_header,
            origin: config
                .auth_origin
                .as_ref()
                .map(|value| HeaderValue::from_str(value))
                .transpose()?,
            cookie: config.access_cookie.clone(),
            cache: Cache::builder()
                .max_capacity(MAX_CACHE_ENTRIES)
                .expire_after(Expiration)
                .build(),
            uncached: Mutex::new(HashMap::new()),
            permits: Semaphore::new(64),
        }))
    }

    pub async fn authorize(&self, headers: &HeaderMap) -> Arc<Access> {
        self.authorize_inner(headers, None).await
    }

    pub async fn authorize_with_context(
        &self,
        headers: &HeaderMap,
        context: &CallContext,
    ) -> Arc<Access> {
        self.authorize_inner(headers, Some(context)).await
    }

    async fn authorize_inner(
        &self,
        headers: &HeaderMap,
        context: Option<&CallContext>,
    ) -> Arc<Access> {
        let token = headers
            .get_all(header::COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .flat_map(|value| value.split(';'))
            .filter_map(|part| part.trim().split_once('='))
            .find_map(|(name, value)| (name == self.cookie).then_some(value));
        let Some(token) = token else {
            return Arc::default();
        };
        let token = token
            .strip_prefix('"')
            .and_then(|value| value.strip_suffix('"'))
            .unwrap_or(token);
        self.authorize_token_inner(token, context).await
    }

    pub async fn authorize_token_with_context(
        &self,
        token: &str,
        context: &CallContext,
    ) -> Arc<Access> {
        self.authorize_token_inner(token, Some(context)).await
    }

    async fn authorize_token_inner(
        &self,
        token: &str,
        context: Option<&CallContext>,
    ) -> Arc<Access> {
        if token.trim().is_empty() {
            return Arc::default();
        }
        let key: [u8; 32] = digest(&SHA256, token.as_bytes())
            .as_ref()
            .try_into()
            .expect("SHA256 size");
        if let Some(access) = self.cache.get(&key).await {
            return access;
        }
        if context.is_some_and(CallContext::is_cancelled) {
            return Arc::default();
        }
        self.cache.run_pending_tasks().await;
        if self.cache.entry_count() >= MAX_CACHE_ENTRIES {
            let flight = {
                let mut uncached = self.uncached.lock().await;
                if let Some(flight) = uncached.get(&key) {
                    flight.clone()
                } else if uncached.len() >= 64 {
                    return Arc::default();
                } else {
                    let flight = Arc::new(OnceCell::new());
                    uncached.insert(key, flight.clone());
                    flight
                }
            };
            let lookup = flight.get_or_init(|| async {
                let Ok(_permit) = self.permits.try_acquire() else {
                    return Arc::default();
                };
                Arc::new(
                    self.fetch_with_context(token, context)
                        .await
                        .ok()
                        .flatten()
                        .unwrap_or_default(),
                )
            });
            let access = wait_for_context(context, async { lookup.await.clone() })
                .await
                .unwrap_or_default();
            let mut uncached = self.uncached.lock().await;
            if uncached
                .get(&key)
                .is_some_and(|existing| Arc::ptr_eq(existing, &flight))
            {
                uncached.remove(&key);
            }
            return access;
        }
        let lookup = self.cache.try_get_with(key, async {
            let _permit = self.permits.try_acquire().map_err(|_| ())?;
            Ok::<_, ()>(Arc::new(
                self.fetch_with_context(token, context)
                    .await?
                    .unwrap_or_default(),
            ))
        });
        wait_for_context(context, async { lookup.await.ok() })
            .await
            .flatten()
            .unwrap_or_default()
    }

    async fn fetch_with_context(
        &self,
        token: &str,
        context: Option<&CallContext>,
    ) -> Result<Option<Access>, ()> {
        wait_for_context(context, self.fetch(token)).await.ok_or(())
    }

    async fn fetch(&self, token: &str) -> Option<Access> {
        let endpoint = Url::parse(&self.endpoint).ok()?;
        let mut authorization = HeaderValue::from_str(&format!("Bearer {token}")).ok()?;
        authorization.set_sensitive(true);
        let mut cookie = HeaderValue::from_str(&format!("{}={token}", self.cookie)).ok()?;
        cookie.set_sensitive(true);
        let mut introspection_token = HeaderValue::from_str(&self.token).ok()?;
        introspection_token.set_sensitive(true);
        let mut proxy_token = HeaderValue::from_str(&self.proxy_token).ok()?;
        proxy_token.set_sensitive(true);
        let mut request = self
            .client
            .get(endpoint)
            .header("X-WAF-Introspection-Token", introspection_token)
            .header(self.proxy_token_header.clone(), proxy_token)
            .header(header::AUTHORIZATION, authorization)
            .header(header::COOKIE, cookie)
            .header(header::USER_AGENT, "Go-http-client/1.1");
        if let Some(origin) = &self.origin {
            request = request.header(header::ORIGIN, origin.clone());
        }
        let mut response = request.send().await.ok()?;
        if response.status() != StatusCode::OK {
            return None;
        }
        if response
            .content_length()
            .is_some_and(|length| length > MAX_AUTH_RESPONSE_BYTES as u64)
        {
            return None;
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            if body.len().saturating_add(chunk.len()) > MAX_AUTH_RESPONSE_BYTES {
                return None;
            }
            body.extend_from_slice(&chunk);
        }
        let normalized = waf::module::go_json_lossy_bytes(&body);
        let mut deserializer = serde_json::Deserializer::from_slice(&normalized);
        let data = WireResponse::deserialize(&mut deserializer).ok()?;
        deserializer.end().ok()?;
        let mut access = data.response.unwrap_or(data.direct);
        access.cache_ttl = Some(Duration::from_secs(5));
        Some(access)
    }
}

async fn wait_for_context<T>(
    context: Option<&CallContext>,
    future: impl Future<Output = T>,
) -> Option<T> {
    let Some(context) = context else {
        return Some(future.await);
    };
    if let Some(deadline) = context.deadline() {
        tokio::select! {
            biased;
            _ = context.cancelled() => None,
            _ = tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)) => None,
            result = future => Some(result),
        }
    } else {
        tokio::select! {
            biased;
            _ = context.cancelled() => None,
            result = future => Some(result),
        }
    }
}
