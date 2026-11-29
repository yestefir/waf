use std::{
    collections::HashMap,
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

use super::Config;

const MAX_CACHE_ENTRIES: u64 = 4096;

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
                    match key.to_ascii_lowercase().as_str() {
                        "username" => username = map.next_value::<Option<String>>()?,
                        "avatarurl" => avatar_url = map.next_value::<Option<String>>()?,
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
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
                    match key.to_ascii_lowercase().as_str() {
                        "allowed" => {
                            if let Some(allowed) = map.next_value::<Option<bool>>()? {
                                access.allowed = allowed;
                            }
                        }
                        "user" => access.user = map.next_value()?,
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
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
                    match key.to_ascii_lowercase().as_str() {
                        "allowed" => {
                            if let Some(allowed) = map.next_value::<Option<bool>>()? {
                                direct.allowed = allowed;
                            }
                        }
                        "user" => direct.user = map.next_value()?,
                        "response" => response = map.next_value()?,
                        _ => {
                            map.next_value::<IgnoredAny>()?;
                        }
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
    endpoint: Url,
    token: HeaderValue,
    proxy_token: HeaderValue,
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
            || !matches!(endpoint.scheme(), "http" | "https")
        {
            return Err("invalid maintenance.auth_url".into());
        }
        if config.access_cookie.is_empty()
            || !config
                .access_cookie
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        {
            return Err("invalid maintenance.access_cookie".into());
        }
        let proxy_token_header = if config.proxy_token_header.is_empty() {
            HeaderName::from_static("x-waf-proxy-token")
        } else {
            HeaderName::from_bytes(config.proxy_token_header.as_bytes())
                .map_err(|_| "invalid maintenance.proxy_token_header")?
        };
        let secret = |name: &str,
                      secret: &str|
         -> Result<HeaderValue, Box<dyn std::error::Error>> {
            if secret.trim().is_empty() {
                return Err(format!("maintenance.auth_url requires {name}").into());
            }
            let mut value = HeaderValue::from_str(secret).map_err(|_| format!("invalid {name}"))?;
            value.set_sensitive(true);
            Ok(value)
        };
        Ok(Some(Self {
            client: Client::builder()
                .timeout(Duration::from_millis(800))
                .build()?,
            endpoint,
            token: secret("WAF_MAINTENANCE_AUTH_TOKEN", auth_token)?,
            proxy_token: secret("WAF_MAINTENANCE_PROXY_TOKEN", proxy_token)?,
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
        self.authorize_token(token).await
    }

    pub async fn authorize_token(&self, token: &str) -> Arc<Access> {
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
            let access = flight
                .get_or_init(|| async {
                    let Ok(_permit) = self.permits.try_acquire() else {
                        return Arc::default();
                    };
                    Arc::new(self.fetch(token).await.unwrap_or_default())
                })
                .await
                .clone();
            let mut uncached = self.uncached.lock().await;
            if uncached
                .get(&key)
                .is_some_and(|existing| Arc::ptr_eq(existing, &flight))
            {
                uncached.remove(&key);
            }
            return access;
        }
        self.cache
            .try_get_with(key, async {
                let _permit = self.permits.try_acquire().map_err(|_| ())?;
                Ok::<_, ()>(Arc::new(self.fetch(token).await.unwrap_or_default()))
            })
            .await
            .unwrap_or_default()
    }

    async fn fetch(&self, token: &str) -> Option<Access> {
        let mut authorization = HeaderValue::from_str(&format!("Bearer {token}")).ok()?;
        authorization.set_sensitive(true);
        let mut cookie = HeaderValue::from_str(&format!("{}={token}", self.cookie)).ok()?;
        cookie.set_sensitive(true);
        let mut request = self
            .client
            .get(self.endpoint.clone())
            .header("X-WAF-Introspection-Token", self.token.clone())
            .header(self.proxy_token_header.clone(), self.proxy_token.clone())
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
        let mut body = Vec::new();
        let data: WireResponse = loop {
            let parsed = {
                let mut deserializer = serde_json::Deserializer::from_slice(&body);
                WireResponse::deserialize(&mut deserializer)
            };
            match parsed {
                Ok(data) => break data,
                Err(error) if error.is_eof() => {
                    body.extend_from_slice(&response.chunk().await.ok()??);
                }
                Err(_) => return None,
            }
        };
        let mut access = data.response.unwrap_or(data.direct);
        access.cache_ttl = Some(Duration::from_secs(5));
        Some(access)
    }
}
