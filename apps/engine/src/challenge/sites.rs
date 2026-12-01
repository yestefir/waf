use std::{
    collections::BTreeMap,
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

use super::storage::Storage;
use ring::rand::{SecureRandom, SystemRandom};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tonic::Status;
use waf::module::CallContext;

use crate::path_policy::AllowedPaths;

const KEY: &str = "challenge:site-overrides:v1";
const TTL: Duration = Duration::from_secs(30 * 24 * 3600);
const REFRESH: Duration = Duration::from_secs(24 * 3600);
const CACHE: Duration = Duration::from_secs(2);
const MAX_SITES: usize = 256;
type Overrides = BTreeMap<String, bool>;
type Error = Box<dyn std::error::Error + Send + Sync>;

pub(super) fn rpc_status(error: Error) -> Status {
    match error.downcast::<Status>() {
        Ok(status) => *status,
        Err(error) => Status::unknown(error.to_string()),
    }
}

#[derive(Clone, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub(super) struct SitePolicy {
    pub enabled: Option<bool>,
    pub always_challenge: Option<bool>,
    pub exempt_paths: Option<AllowedPaths>,
    /// Page files that replace the default challenge page for this site.
    pub pages_dir: Option<PathBuf>,
}

#[derive(Serialize)]
pub(crate) struct SiteState {
    pub configured: Option<bool>,
    #[serde(rename = "override")]
    pub overridden: Option<bool>,
    pub enabled: bool,
}

pub(crate) fn valid_site_id(site: &str) -> bool {
    let mut bytes = site.bytes();
    let alphanumeric = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit();
    site.len() <= 64
        && bytes.next().is_some_and(alphanumeric)
        && bytes.all(|byte| alphanumeric(byte) || matches!(byte, b'_' | b'-'))
}

struct Cached {
    values: Option<Arc<Overrides>>,
    checked: Option<Instant>,
    refreshed: Option<Instant>,
}

enum Backend {
    File(PathBuf),
    Redis(Storage),
}

pub(super) struct SiteOverrides {
    backend: Backend,
    cached: Mutex<Cached>,
}

impl SiteOverrides {
    pub fn open(redis: Option<Storage>, file: PathBuf) -> Result<Self, Error> {
        let (backend, values) = match redis {
            Some(redis) => (Backend::Redis(redis), None),
            None => (Backend::File(file), None),
        };
        Ok(Self {
            backend,
            cached: Mutex::new(Cached {
                values,
                checked: None,
                refreshed: None,
            }),
        })
    }

    pub async fn snapshot(&self, context: Option<&CallContext>) -> Result<Arc<Overrides>, Error> {
        let mut cached = self.cached.lock().await;
        if cached.checked.is_none_or(|at| at.elapsed() >= CACHE) {
            match &self.backend {
                Backend::File(file) => match read_file(file) {
                    Ok(values) => {
                        cached.values = Some(Arc::new(values));
                        cached.checked = Some(Instant::now());
                    }
                    Err(error) => tracing::debug!(%error, "challenge site overrides unavailable"),
                },
                Backend::Redis(redis) => match read_redis(redis, context).await {
                    Ok((raw, values)) => {
                        let has_values = !values.is_empty();
                        cached.values = Some(Arc::new(values));
                        cached.checked = Some(Instant::now());
                        if has_values
                            && let Some(raw) = raw
                            && cached.refreshed.is_none_or(|at| at.elapsed() >= REFRESH)
                            && compare_and_swap(redis, context, Some(&raw), &raw, TTL)
                                .await
                                .unwrap_or(false)
                        {
                            cached.refreshed = Some(Instant::now());
                        }
                    }
                    Err(error) => {
                        tracing::debug!(%error, "challenge site overrides unavailable")
                    }
                },
            }
        }
        cached
            .values
            .clone()
            .ok_or_else(|| "challenge site overrides unavailable".into())
    }

    pub async fn set(
        &self,
        context: Option<&CallContext>,
        site: &str,
        enabled: Option<bool>,
    ) -> Result<(), Error> {
        let mut cached = self.cached.lock().await;
        let values = match &self.backend {
            Backend::File(file) => {
                let values = updated(read_file(file)?, site, enabled)?;
                write_file(file, &serde_json::to_vec(&values)?)?;
                values
            }
            Backend::Redis(redis) => {
                let mut saved = None;
                for _ in 0..8 {
                    let (old, values) = read_redis(redis, context).await?;
                    let values = updated(values, site, enabled)?;
                    let next = serde_json::to_string(&values)?;
                    if compare_and_swap(redis, context, old.as_deref(), &next, TTL).await? {
                        saved = Some(values);
                        break;
                    }
                }
                let values = saved.ok_or("concurrent challenge site updates")?;
                cached.refreshed = Some(Instant::now());
                values
            }
        };
        cached.values = Some(Arc::new(values));
        cached.checked = Some(Instant::now());
        Ok(())
    }
}

fn updated(mut values: Overrides, site: &str, enabled: Option<bool>) -> Result<Overrides, Error> {
    match enabled {
        Some(enabled) => {
            values.insert(site.into(), enabled);
        }
        None => {
            values.remove(site);
        }
    }
    if values.len() > MAX_SITES {
        return Err("too many challenge site overrides".into());
    }
    Ok(values)
}

fn decode(raw: &[u8]) -> Result<Overrides, Error> {
    Ok(serde_json::from_slice(raw)?)
}

async fn read_redis(
    redis: &Storage,
    context: Option<&CallContext>,
) -> Result<(Option<String>, Overrides), Error> {
    let raw = match context {
        Some(context) => redis.get_with_context(context, KEY).await?,
        None => redis.get(KEY).await?,
    };
    let values = raw
        .as_ref()
        .map(|raw| decode(raw.as_bytes()))
        .transpose()?
        .unwrap_or_default();
    Ok((raw, values))
}

async fn compare_and_swap(
    redis: &Storage,
    context: Option<&CallContext>,
    expected: Option<&str>,
    value: &str,
    ttl: Duration,
) -> Result<bool, Error> {
    match context {
        Some(context) => {
            redis
                .compare_and_swap_with_context(context, KEY, expected, value, ttl)
                .await
        }
        None => redis.compare_and_swap(KEY, expected, value, ttl).await,
    }
}

fn read_file(path: &Path) -> Result<Overrides, Error> {
    match fs::File::open(path) {
        Ok(mut file) => {
            let mut raw = Vec::new();
            file.read_to_end(&mut raw)?;
            decode(&raw)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Overrides::default()),
        Err(error) => Err(error.into()),
    }
}

fn write_file(path: &Path, data: &[u8]) -> Result<(), Error> {
    let mut id = [0; 16];
    SystemRandom::new()
        .fill(&mut id)
        .map_err(|_| "cannot generate temporary override file name")?;
    let temporary = path.with_file_name(format!(".site-overrides-{}", u128::from_ne_bytes(id)));
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&temporary)?;
    let result = file.write_all(data).and_then(|()| file.sync_all());
    drop(file);
    let result = result.and_then(|()| fs::rename(&temporary, path));
    if result.is_err() {
        let _ = fs::remove_file(temporary);
    }
    Ok(result?)
}
