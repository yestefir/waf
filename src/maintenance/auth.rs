use std::{
    collections::HashMap,
    sync::Arc,
    time::{Duration, Instant},
};

use http::{HeaderMap, HeaderValue, StatusCode, header};
use moka::{Expiry, future::Cache};
use reqwest::{Client, Url};
use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use tokio::sync::{Mutex, OnceCell, Semaphore};

use super::Config;

const MAX_CACHE_ENTRIES: u64 = 4096;

#[derive(Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub(super) struct User {
    #[serde(default)]
    pub username: String,
    #[serde(default)]
    pub avatar_url: String,
}

#[derive(Default, Deserialize)]
pub(super) struct Access {
    #[serde(default)]
    pub allowed: bool,
    pub user: Option<User>,
    #[serde(skip)]
    cache_ttl: Option<Duration>,
}

#[derive(Deserialize)]
struct WireResponse {
    #[serde(flatten)]
    direct: Access,
    response: Option<Access>,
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
                        Some("localhost" | "127.0.0.1" | "[::1]")
                    ))
        {
            return Err("maintenance.auth_url requires HTTPS or a loopback HTTP endpoint".into());
        }
        if config.access_cookie.is_empty()
            || !config
                .access_cookie
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-' | b'.'))
        {
            return Err("invalid maintenance.access_cookie".into());
        }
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
                .redirect(reqwest::redirect::Policy::none())
                .build()?,
            endpoint,
            token: secret("WAF_MAINTENANCE_AUTH_TOKEN", auth_token)?,
            proxy_token: secret("WAF_MAINTENANCE_PROXY_TOKEN", proxy_token)?,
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
            .header("X-WAF-Proxy-Token", self.proxy_token.clone())
            .header(header::AUTHORIZATION, authorization)
            .header(header::COOKIE, cookie)
            .header(header::ACCEPT, "application/json");
        if let Some(origin) = &self.origin {
            request = request.header(header::ORIGIN, origin.clone());
        }
        let mut response = request.send().await.ok()?;
        if response.status() != StatusCode::OK {
            return None;
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.ok()? {
            if body.len() + chunk.len() > 65536 {
                return None;
            }
            body.extend_from_slice(&chunk);
        }
        let data: WireResponse = serde_json::from_slice(&body).ok()?;
        let mut access = data.response.unwrap_or(data.direct);
        access.cache_ttl = Some(Duration::from_secs(5));
        Some(access)
    }
}
