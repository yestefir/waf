use std::{error::Error, ffi::OsString, path::PathBuf, sync::Arc};

use crate::path_policy::AllowedPaths;
use axum::http::{HeaderMap, Uri};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{IgnoredAny, MapAccess, Visitor},
};
use serde_json::{json, value::RawValue};
use tokio::sync::{RwLock as AsyncRwLock, RwLockReadGuard};
use tonic::Status;
use waf::module::{
    self, CallContext, Hooks, Manifest,
    http_wire::{Gate, Headers, Page, decode_headers},
};

use super::{Config, Maintenance, SetError, State, auth};

const OPERATIONS: [&str; 5] = [
    "maintenance.check",
    "maintenance.page",
    "maintenance.state",
    "maintenance.set",
    "maintenance.authorize",
];
const CAPABILITIES: [&str; 4] = [
    "maintenance.check",
    "maintenance.page",
    "maintenance.state",
    "maintenance.authorize",
];

async fn enter(lifecycle: &AsyncRwLock<bool>) -> Result<RwLockReadGuard<'_, bool>, Status> {
    let guard = lifecycle.read().await;
    if *guard {
        Err(Status::unknown("maintenance module stopped"))
    } else {
        Ok(guard)
    }
}

#[derive(Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
struct Settings {
    pages_dir: Option<String>,
    turnstile_site_key: Option<String>,
    turnstile_site_key_env: Option<String>,
    logout_path: Option<String>,
    redis_url: Option<String>,
    redis_url_env: Option<String>,
    state_key: Option<String>,
    version_key: Option<String>,
    auth_url: Option<String>,
    auth_token: Option<String>,
    proxy_token: Option<String>,
    auth_token_env: Option<String>,
    proxy_token_env: Option<String>,
    access_cookie: Option<String>,
    login_pages: Option<AllowedPaths>,
    auth_paths: Option<AllowedPaths>,
    static_paths: Option<AllowedPaths>,
    sites: Option<std::collections::BTreeMap<String, super::SitePolicy>>,
}

impl Settings {
    fn build(mut self, directory: &std::path::Path) -> Result<Arc<Maintenance>, Box<dyn Error>> {
        let defaults = Config::default();
        let mut config = Config::default();
        config.pages_dir = Some(PathBuf::from(self.pages_dir.take().unwrap_or_default()));
        config.turnstile_site_key = self.turnstile_site_key.take().unwrap_or_default();
        config.logout_path = self
            .logout_path
            .take()
            .filter(|value| !value.is_empty())
            .unwrap_or(defaults.logout_path);
        config.redis_url = self.redis_url.take().unwrap_or_default();
        config.state_key = self
            .state_key
            .take()
            .filter(|value| !value.is_empty())
            .unwrap_or(defaults.state_key);
        config.version_key = self
            .version_key
            .take()
            .filter(|value| !value.is_empty())
            .unwrap_or(defaults.version_key);
        config.auth_url = self.auth_url.take().filter(|value| !value.is_empty());
        config.access_cookie = self
            .access_cookie
            .take()
            .filter(|value| !value.is_empty())
            .unwrap_or(defaults.access_cookie);
        config.login_pages = self.login_pages.take().unwrap_or(defaults.login_pages);
        config.auth_paths = self.auth_paths.take().unwrap_or(defaults.auth_paths);
        config.static_paths = self.static_paths.take().unwrap_or(defaults.static_paths);
        config.sites = self.sites.take().unwrap_or_default();
        config.resolve(directory);
        let redis_url_env = self.redis_url_env.take().unwrap_or_default();
        let turnstile_site_key_env = self.turnstile_site_key_env.take().unwrap_or_default();
        let mut auth_token = self.auth_token.take().unwrap_or_default();
        let mut proxy_token = self.proxy_token.take().unwrap_or_default();
        let auth_token_env = self.auth_token_env.take().unwrap_or_default();
        let proxy_token_env = self.proxy_token_env.take().unwrap_or_default();
        if config.state_key == config.version_key {
            return Err("maintenance state_key and version_key must differ".into());
        }
        apply_env(&redis_url_env, &mut config.redis_url);
        apply_env(&turnstile_site_key_env, &mut config.turnstile_site_key);
        apply_env(&auth_token_env, &mut auth_token);
        apply_env(&proxy_token_env, &mut proxy_token);
        if config.turnstile_site_key.contains("${") {
            config.turnstile_site_key.clear();
        }
        let authorizer = if auth_token.trim().is_empty() || proxy_token.trim().is_empty() {
            None
        } else {
            auth::Authorizer::open(&config, &auth_token, &proxy_token)?
        };
        Maintenance::build(&config, &[], &config.turnstile_site_key, authorizer)
    }
}

fn apply_env(name: &str, fallback: &mut String) {
    if let Ok(value) = std::env::var(name)
        && !value.trim().is_empty()
    {
        *fallback = value.trim().to_owned();
    }
}

#[derive(Default)]
struct Check {
    site: String,
    method: String,
    uri: String,
    header: Option<Headers>,
}

#[derive(Default)]
struct PageRequest {
    site: Option<String>,
    user: Option<auth::User>,
}

#[derive(Default, Deserialize)]
#[serde(default)]
struct StateRequest {
    site: Option<String>,
}

#[derive(Default)]
struct UserPatch {
    username: Option<String>,
    avatar_url: Option<String>,
}

impl<'de> Deserialize<'de> for UserPatch {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct UserPatchVisitor;

        impl<'de> Visitor<'de> for UserPatchVisitor {
            type Value = UserPatch;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a maintenance user object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<UserPatch, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut patch = UserPatch::default();
                while let Some(key) = map.next_key::<String>()? {
                    if module::go_json_field_eq(&key, "username") {
                        if let Some(value) = map.next_value::<Option<String>>()? {
                            patch.username = Some(value);
                        }
                    } else if module::go_json_field_eq(&key, "avatarUrl") {
                        if let Some(value) = map.next_value::<Option<String>>()? {
                            patch.avatar_url = Some(value);
                        }
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(patch)
            }
        }

        deserializer.deserialize_map(UserPatchVisitor)
    }
}

impl<'de> Deserialize<'de> for PageRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct PageRequestVisitor;

        impl<'de> Visitor<'de> for PageRequestVisitor {
            type Value = PageRequest;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a maintenance page request")
            }

            fn visit_unit<E>(self) -> Result<PageRequest, E> {
                Ok(PageRequest::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<PageRequest, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut request = PageRequest::default();
                while let Some(key) = map.next_key::<String>()? {
                    if module::go_json_field_eq(&key, "user") {
                        if let Some(patch) = map.next_value::<Option<UserPatch>>()? {
                            let user = request.user.get_or_insert_with(|| auth::User {
                                username: String::new(),
                                avatar_url: String::new(),
                            });
                            if let Some(username) = patch.username {
                                user.username = username;
                            }
                            if let Some(avatar_url) = patch.avatar_url {
                                user.avatar_url = avatar_url;
                            }
                        } else {
                            request.user = None;
                        }
                    } else if module::go_json_field_eq(&key, "site") {
                        request.site = map.next_value()?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(request)
            }
        }

        deserializer.deserialize_any(PageRequestVisitor)
    }
}

#[derive(Default)]
struct Authorize {
    access_token: String,
}

#[derive(Default)]
struct SetRequest {
    site: Option<String>,
    enabled: bool,
    version: u64,
}

impl<'de> Deserialize<'de> for Authorize {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct AuthorizeVisitor;

        impl<'de> Visitor<'de> for AuthorizeVisitor {
            type Value = Authorize;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a maintenance authorization request")
            }

            fn visit_unit<E>(self) -> Result<Authorize, E> {
                Ok(Authorize::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<Authorize, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut request = Authorize::default();
                while let Some(key) = map.next_key::<String>()? {
                    if module::go_json_field_eq(&key, "access_token") {
                        decode_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut request.access_token,
                        )?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(request)
            }
        }

        deserializer.deserialize_any(AuthorizeVisitor)
    }
}

impl<'de> Deserialize<'de> for SetRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct SetRequestVisitor;

        impl<'de> Visitor<'de> for SetRequestVisitor {
            type Value = SetRequest;

            fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
                formatter.write_str("a maintenance state")
            }

            fn visit_unit<E>(self) -> Result<SetRequest, E> {
                Ok(SetRequest::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<SetRequest, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut request = SetRequest::default();
                while let Some(key) = map.next_key::<String>()? {
                    if module::go_json_field_eq(&key, "enabled") {
                        decode_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut request.enabled,
                        )?;
                    } else if module::go_json_field_eq(&key, "version") {
                        decode_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut request.version,
                        )?;
                    } else if module::go_json_field_eq(&key, "site") {
                        request.site = map.next_value()?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(request)
            }
        }

        deserializer.deserialize_any(SetRequestVisitor)
    }
}

#[derive(Serialize)]
#[serde(rename_all = "PascalCase")]
struct Access<'a> {
    allowed: bool,
    user: Option<&'a auth::User>,
}

fn decode_field<E, T>(raw: &RawValue, target: &mut T) -> Result<(), E>
where
    E: serde::de::Error,
    T: serde::de::DeserializeOwned,
{
    if raw.get().trim() != "null" {
        *target = serde_json::from_str(raw.get()).map_err(E::custom)?;
    }
    Ok(())
}

/// The switch of one site, or the global switch followed by every known site.
async fn state(
    store: &Maintenance,
    site: Option<&str>,
    context: &CallContext,
) -> Result<serde_json::Value, Status> {
    let current = store
        .current_state_with_context(site, context)
        .await
        .ok_or_else(|| Status::unknown("maintenance state unavailable"))?;
    let mut value = json!(current);
    if site.is_none() {
        let sites = store.site_views(Some(context)).await;
        if !sites.is_empty() {
            value["sites"] = json!(sites);
        }
    }
    Ok(value)
}

async fn check(store: &Maintenance, request: Check, context: &CallContext) -> Result<Gate, Status> {
    let uri = request
        .uri
        .parse::<Uri>()
        .map_err(|error| Status::unknown(error.to_string()))?;
    let active = store
        .active(&request.site, Some(context))
        .await
        .map_err(|()| Status::unknown("maintenance state unavailable"))?;
    if active.is_none() || store.exempt(&request.method, uri.path()) {
        return Ok(Gate {
            allowed: true,
            page: None,
        });
    }
    let headers: HeaderMap = decode_headers(request.header.unwrap_or_default())?;
    let access = store.authorize_with_context(&headers, context).await;
    if access.allowed {
        return Ok(Gate {
            allowed: true,
            page: None,
        });
    }
    Ok(Gate {
        allowed: false,
        page: Some(Page::capture(store.render(&request.site, "", access.user.as_ref())).await?),
    })
}

pub async fn run(args: impl Iterator<Item = OsString>) -> Result<(), Box<dyn Error>> {
    let mut manifest = Manifest::new("maintenance", "1.3.1");
    manifest.description =
        "Maintenance state, authorization and externally supplied static pages".into();
    manifest.capabilities = CAPABILITIES.map(str::to_owned).into();
    manifest.requirements = Some(json!({
        "module": "maintenance", "name": "Maintenance Mode", "provides": OPERATIONS,
        "description": "Maintenance mode gating, custom page serving and authorized bypass cookie verification",
        "dependencies": [{"module": "redis", "required": false, "version": "^1.0.0",
            "active_when_missing": true, "fallback_behavior": "local_state_memory",
            "capabilities_used": ["storage.redis"],
            "description": "Optional Redis state synchronization. When missing, state and authorization use local memory/disk."}],
        "consumers": ["proxy", "rest-api"],
    }));
    module::run_with_args(manifest, args, |host| {
        let config: Settings = module::load_config(host.directory())?;
        let store = config.build(host.directory())?;
        let lifecycle = Arc::new(AsyncRwLock::new(false));
        let service = store.clone();
        let running = lifecycle.clone();
        host.handle_raw_with_context_presence(
            "maintenance.check",
            move |context, raw, payload_present| {
                let store = service.clone();
                let lifecycle = running.clone();
                async move {
                    let _active = enter(&lifecycle).await?;
                    if !payload_present {
                        return Err(Status::unknown("unexpected end of JSON input"));
                    }
                    let request = serde_json::from_str::<module::Request>(raw.get())
                        .map_err(|error| Status::unknown(error.to_string()))?;
                    let request = Check {
                        site: request.site,
                        method: request.method,
                        uri: request.uri,
                        header: Some(
                            request
                                .header
                                .into_iter()
                                .filter_map(|(name, values)| values.map(|values| (name, values)))
                                .collect(),
                        ),
                    };
                    check(&store, request, &context).await
                }
            },
        )?;
        let service = store.clone();
        let running = lifecycle.clone();
        host.handle_raw_with_context("maintenance.state", move |context, raw| {
            let store = service.clone();
            let lifecycle = running.clone();
            async move {
                let _active = enter(&lifecycle).await?;
                let request = serde_json::from_str::<Option<StateRequest>>(raw.get())
                    .map_err(|error| Status::unknown(error.to_string()))?
                    .unwrap_or_default();
                state(&store, request.site.as_deref(), &context).await
            }
        })?;
        let service = store.clone();
        let running = lifecycle.clone();
        host.handle_raw_with_context_presence(
            "maintenance.set",
            move |context, raw, payload_present| {
                let store = service.clone();
                let lifecycle = running.clone();
                async move {
                    let _active = enter(&lifecycle).await?;
                    if !payload_present {
                        return Err(Status::unknown("unexpected end of JSON input"));
                    }
                    let request = serde_json::from_str::<Option<SetRequest>>(raw.get())
                        .map_err(|error| Status::unknown(error.to_string()))?
                        .unwrap_or_default();
                    let next = State {
                        enabled: request.enabled,
                        version: request.version,
                    };
                    store
                        .set_with_context(request.site.as_deref(), next, &context)
                        .await
                        .map_err(|error| match error {
                            SetError::Stale => Status::unknown("stale maintenance version"),
                            SetError::Unavailable => {
                                Status::unknown("maintenance state unavailable")
                            }
                            SetError::UnknownSite => Status::unknown("unknown maintenance site"),
                            SetError::ExcludedSite => {
                                Status::unknown("site is excluded from maintenance")
                            }
                        })?;
                    Ok(json!({}))
                }
            },
        )?;
        let service = store.clone();
        let running = lifecycle.clone();
        host.handle_raw_with_presence("maintenance.page", move |raw, payload_present| {
            let store = service.clone();
            let lifecycle = running.clone();
            async move {
                let _active = enter(&lifecycle).await?;
                if !payload_present {
                    return Err(Status::unknown("unexpected end of JSON input"));
                }
                let request = serde_json::from_str::<Option<PageRequest>>(raw.get())
                    .map_err(|error| Status::unknown(error.to_string()))?
                    .unwrap_or_default();
                let site = request.site.as_deref().unwrap_or_default();
                Page::capture(store.render(site, "", request.user.as_ref())).await
            }
        })?;
        let service = store.clone();
        let running = lifecycle.clone();
        host.handle_raw_with_context_presence(
            "maintenance.authorize",
            move |context, raw, payload_present| {
                let store = service.clone();
                let lifecycle = running.clone();
                async move {
                    let _active = enter(&lifecycle).await?;
                    if !payload_present {
                        return Err(Status::unknown("unexpected end of JSON input"));
                    }
                    let request = serde_json::from_str::<Option<Authorize>>(raw.get())
                        .map_err(|error| Status::unknown(error.to_string()))?
                        .unwrap_or_default();
                    let result = match &store.authorizer {
                        Some(authorizer) => {
                            authorizer
                                .authorize_token_with_context(&request.access_token, &context)
                                .await
                        }
                        None => Arc::default(),
                    };
                    serde_json::to_value(Access {
                        allowed: result.allowed,
                        user: result.user.as_ref(),
                    })
                    .map_err(|_| Status::internal("invalid maintenance authorization"))
                }
            },
        )?;
        Ok(Hooks {
            stop: Some(Arc::new(move |_| {
                let lifecycle = lifecycle.clone();
                let store = store.clone();
                Box::pin(async move {
                    *lifecycle.write().await = true;
                    store.close().await;
                    Ok(())
                })
            })),
            ..Hooks::default()
        })
    })
    .await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn module_calls_switch_and_gate_one_site() {
        let directory = tempfile::tempdir().unwrap();
        let settings: Settings =
            serde_yaml::from_str("{pages_dir: '', sites: {console: {enabled: false}}}").unwrap();
        let store = settings.build(directory.path()).unwrap();
        let context = CallContext::with_timeout(std::time::Duration::from_secs(5));
        let request: SetRequest =
            serde_json::from_value(json!({"site": "shop", "enabled": true, "version": 4})).unwrap();
        let next = State {
            enabled: request.enabled,
            version: request.version,
        };
        assert!(
            store
                .set_with_context(request.site.as_deref(), next, &context)
                .await
                .is_ok()
        );
        for (site, allowed) in [
            ("shop", false),
            ("blog", true),
            ("console", true),
            ("", true),
        ] {
            let gate = check(
                &store,
                Check {
                    site: site.into(),
                    method: "GET".into(),
                    uri: "/".into(),
                    header: None,
                },
                &context,
            )
            .await
            .unwrap();
            assert_eq!(gate.allowed, allowed, "{site}");
        }
        let own = state(&store, Some("shop"), &context).await.unwrap();
        assert_eq!(own, json!({"enabled": true, "version": 4}));
        let all = state(&store, None, &context).await.unwrap();
        assert_eq!(all["enabled"], false);
        assert_eq!(all["sites"]["shop"]["active"], true);
        assert_eq!(all["sites"]["console"]["managed"], false);
    }
}
