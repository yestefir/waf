use std::{
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::Duration,
};

use axum::{
    Json,
    body::Body,
    http::{HeaderMap, Method, StatusCode, header},
    response::{IntoResponse, Response},
};
use redis::aio::{ConnectionManager, ConnectionManagerConfig};
use serde::{Deserialize, Serialize};
use tokio::{
    sync::{Mutex, watch},
    time::timeout,
};

use crate::path_policy::{AllowedPaths, canonical_path};

mod auth;
mod page;
pub mod rpc;

#[derive(Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    enabled: bool,
    pages_dir: Option<PathBuf>,
    turnstile_site_key: String,
    logout_path: String,
    redis_url: String,
    state_key: String,
    version_key: String,
    auth_url: Option<String>,
    auth_origin: Option<String>,
    access_cookie: String,
    login_pages: AllowedPaths,
    auth_paths: AllowedPaths,
    static_paths: AllowedPaths,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            enabled: false,
            pages_dir: None,
            turnstile_site_key: String::new(),
            logout_path: "/auth/logout".into(),
            redis_url: String::new(),
            state_key: "waf:maintenance:state".into(),
            version_key: "waf:maintenance:version".into(),
            auth_url: None,
            auth_origin: None,
            access_cookie: "access_token".into(),
            login_pages: AllowedPaths::patterns([r"^/auth/login$"]),
            auth_paths: AllowedPaths::patterns([
                r"^/auth/(?:login|refresh|logout)$",
                r"^/auth/two-factor/",
                r"^/auth/maintenance/(?:login|refresh)$",
                r"^/auth/maintenance/two-factor/",
            ]),
            static_paths: AllowedPaths::patterns([r"^/_next/static/", r"^/favicon\.ico$"]),
        }
    }
}

#[derive(Clone, Copy, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct State {
    pub enabled: bool,
    pub version: u64,
}

struct Cached {
    state: Option<State>,
    stale: bool,
}

pub enum SetError {
    Stale,
    Unavailable,
}

type RedisState = (ConnectionManager, redis::Script, String, String);

pub struct Maintenance {
    redis: Option<RedisState>,
    io: Mutex<()>,
    cached: RwLock<Cached>,
    login_pages: AllowedPaths,
    auth_paths: AllowedPaths,
    static_paths: AllowedPaths,
    authorizer: Option<auth::Authorizer>,
    page: Option<page::Page>,
}

impl Config {
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    pub fn resolve(&mut self, base: &Path) {
        if let Some(dir) = self.pages_dir.as_mut()
            && dir.is_relative()
        {
            *dir = base.join(&*dir);
        }
    }
}

impl Maintenance {
    pub fn open(config: &Config) -> Result<Option<Arc<Self>>, Box<dyn std::error::Error>> {
        if !config.enabled {
            return Ok(None);
        }
        let site_key = std::env::var("WAF_TURNSTILE_SITE_KEY")
            .ok()
            .filter(|key| !key.is_empty())
            .unwrap_or_else(|| config.turnstile_site_key.clone());
        let auth_token = std::env::var("WAF_MAINTENANCE_AUTH_TOKEN").unwrap_or_default();
        let proxy_token = std::env::var("WAF_MAINTENANCE_PROXY_TOKEN").unwrap_or_default();
        let authorizer = auth::Authorizer::open(config, &auth_token, &proxy_token)?;
        Self::build(config, &site_key, authorizer).map(Some)
    }

    fn build(
        config: &Config,
        site_key: &str,
        authorizer: Option<auth::Authorizer>,
    ) -> Result<Arc<Self>, Box<dyn std::error::Error>> {
        let redis = if config.redis_url.trim().is_empty() {
            None
        } else {
            let url =
                url::Url::parse(&config.redis_url).map_err(|_| "invalid maintenance.redis_url")?;
            if !matches!(url.scheme(), "redis" | "rediss")
                || url.host().is_none()
                || url.fragment().is_some()
                || url.query().is_some()
                || config.state_key.is_empty()
                || config.version_key.is_empty()
                || config.state_key == config.version_key
            {
                return Err("invalid maintenance Redis endpoint or keys".into());
            }
            let deadline = Duration::from_millis(300);
            let options = ConnectionManagerConfig::new()
                .set_response_timeout(Some(deadline))
                .set_connection_timeout(Some(deadline))
                .set_number_of_retries(0);
            let client = redis::Client::open(url).map_err(|_| "invalid maintenance.redis_url")?;
            let connection = ConnectionManager::new_lazy_with_config(client, options)?;
            Some((
                connection,
                redis::Script::new(SET_STATE),
                config.state_key.clone(),
                config.version_key.clone(),
            ))
        };
        let state = redis.is_none().then(State::default);
        let page = config
            .pages_dir
            .as_ref()
            .map(|dir| page::Page::load(dir, &config.logout_path, site_key))
            .transpose()?;
        Ok(Arc::new(Self {
            redis,
            io: Mutex::new(()),
            cached: RwLock::new(Cached {
                state,
                stale: false,
            }),
            login_pages: config.login_pages.clone(),
            auth_paths: config.auth_paths.clone(),
            static_paths: config.static_paths.clone(),
            authorizer,
            page,
        }))
    }

    pub fn state(&self) -> Option<State> {
        self.cached.read().expect("maintenance state").state
    }

    pub fn status(&self) -> &'static str {
        let current = self.cached.read().expect("maintenance state");
        if current.state.is_none() {
            "unavailable"
        } else if current.stale {
            "degraded"
        } else {
            "ok"
        }
    }

    pub async fn refresh(&self) {
        let Some((connection, _, state, version)) = &self.redis else {
            return;
        };
        let _guard = self.io.lock().await;
        let mut connection = connection.clone();
        let read = async {
            let (enabled, version): (Option<String>, Option<String>) = redis::cmd("MGET")
                .arg(state)
                .arg(version)
                .query_async(&mut connection)
                .await
                .ok()?;
            let enabled = match enabled.as_deref() {
                None | Some("false" | "False" | "FALSE" | "0" | "f" | "F") => false,
                Some("true" | "True" | "TRUE" | "1" | "t" | "T") => true,
                _ => return None,
            };
            let version = version.map_or(Some(0), |version| version.parse::<u64>().ok())?;
            Some(State { enabled, version })
        };
        let next = timeout(Duration::from_millis(300), read)
            .await
            .ok()
            .flatten();
        let mut cached = self.cached.write().expect("maintenance state");
        if let Some(state) = next {
            cached.state = Some(state);
            cached.stale = false;
        } else {
            cached.stale = true;
        }
    }

    pub async fn run(self: Arc<Self>, mut stop: watch::Receiver<bool>) {
        if self.redis.is_none() {
            return;
        }
        let mut tick = tokio::time::interval(Duration::from_secs(1));
        loop {
            tokio::select! {
                biased;
                _ = stop.wait_for(|stop| *stop) => return,
                _ = tick.tick() => {}
            }
            self.refresh().await;
        }
    }

    pub async fn set(&self, next: State) -> Result<(), SetError> {
        let _guard = self.io.lock().await;
        if let Some((connection, script, state, version)) = &self.redis {
            let mut connection = connection.clone();
            let mut command = script.prepare_invoke();
            command
                .key(state)
                .key(version)
                .arg(next.enabled.to_string())
                .arg(next.version.to_string());
            let answer: bool = timeout(
                Duration::from_millis(300),
                command.invoke_async(&mut connection),
            )
            .await
            .map_err(|_| SetError::Unavailable)?
            .map_err(|_| SetError::Unavailable)?;
            if !answer {
                return Err(SetError::Stale);
            }
        } else if self
            .state()
            .is_some_and(|current| current.version > next.version)
        {
            return Err(SetError::Stale);
        }
        *self.cached.write().expect("maintenance state") = Cached {
            state: Some(next),
            stale: false,
        };
        Ok(())
    }

    pub fn exempt(&self, method: &Method, path: &str) -> bool {
        canonical_path(path).is_some()
            && ((method == Method::GET
                && self.login_pages.matches_decoded(path.trim_end_matches('/')))
                || (matches!(*method, Method::GET | Method::HEAD)
                    && self.static_paths.matches_decoded(path))
                || (matches!(*method, Method::POST | Method::PUT)
                    && self.auth_paths.matches_decoded(path)))
    }

    pub async fn gate(
        &self,
        method: &Method,
        headers: &HeaderMap,
        version: u64,
    ) -> Option<Response<Body>> {
        let access = self.authorize(headers).await;
        if access.allowed {
            return None;
        }
        if *method == Method::GET
            && headers.get_all(header::ACCEPT).iter().any(|value| {
                value
                    .to_str()
                    .is_ok_and(|value| value.to_ascii_lowercase().contains("text/html"))
            })
        {
            return Some(self.render(access.user.as_ref()));
        }
        Some((StatusCode::SERVICE_UNAVAILABLE, [(header::CACHE_CONTROL, "no-store")],
            Json(serde_json::json!({"error": "maintenance mode", "reason": "maintenance", "version": version}))).into_response())
    }

    async fn authorize(&self, headers: &HeaderMap) -> Arc<auth::Access> {
        match &self.authorizer {
            Some(authorizer) => authorizer.authorize(headers).await,
            None => Arc::default(),
        }
    }

    fn render(&self, user: Option<&auth::User>) -> Response<Body> {
        self.page
            .as_ref()
            .and_then(|page| page.render(user))
            .unwrap_or_else(|| {
                (
                    StatusCode::SERVICE_UNAVAILABLE,
                    [(header::CACHE_CONTROL, "no-store")],
                    "maintenance page is not configured\n",
                )
                    .into_response()
            })
    }
}

const SET_STATE: &str = "
local current = redis.call('GET', KEYS[2])
if current then
  if not string.match(current, '^%d+$') then return redis.error_reply('invalid maintenance version') end
  current = string.gsub(current, '^0+', '')
  if #current > #ARGV[2] or (#current == #ARGV[2] and current > ARGV[2]) then return 0 end
end
redis.call('MSET', KEYS[1], ARGV[1], KEYS[2], ARGV[2])
return 1
";
