use std::{collections::BTreeSet, env, error::Error, ffi::OsString, sync::Arc};

use ring::digest::{SHA256, digest};
use serde::{Deserialize, Serialize};
use serde_json::json;
use subtle::ConstantTimeEq;
use tonic::Status;
use waf::module::{self, Hooks, Manifest};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    principals: Vec<Principal>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Principal {
    id: String,
    token_env: String,
    scopes: Vec<String>,
    #[serde(default)]
    legacy_header: bool,
}

struct Identity {
    id: String,
    hash: [u8; 32],
    scopes: BTreeSet<String>,
    legacy: bool,
}

#[derive(Deserialize)]
struct AuthRequest {
    #[serde(default)]
    authorization: String,
    #[serde(default)]
    legacy_token: String,
    #[serde(default)]
    scope: String,
}

#[derive(Serialize)]
struct AuthDecision {
    allowed: bool,
    status: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    principal: Option<String>,
}

fn load(config: Config) -> Result<Vec<Identity>, Box<dyn Error>> {
    if config.principals.is_empty() {
        return Err("at least one server principal is required".into());
    }
    let mut ids = BTreeSet::new();
    let mut hashes = BTreeSet::new();
    let mut identities = Vec::new();
    for principal in config.principals {
        let token = env::var(&principal.token_env).unwrap_or_default();
        let hash: [u8; 32] = digest(&SHA256, token.as_bytes()).as_ref().try_into()?;
        let scopes: BTreeSet<_> = principal.scopes.into_iter().collect();
        if principal.id.is_empty()
            || !ids.insert(principal.id.clone())
            || principal.token_env.is_empty()
            || token.len() < 32
            || token.trim() != token
            || !hashes.insert(hash)
            || scopes.contains("")
        {
            return Err(format!("invalid principal or missing secret: {}", principal.id).into());
        }
        identities.push(Identity {
            id: principal.id,
            hash,
            scopes,
            legacy: principal.legacy_header,
        });
    }
    Ok(identities)
}

fn authorize(identities: &[Identity], request: AuthRequest) -> AuthDecision {
    let (token, bearer) = if request.authorization.is_empty() {
        (request.legacy_token.as_str(), false)
    } else {
        let Some((scheme, value)) = request.authorization.split_once(' ') else {
            return denied(401);
        };
        if !scheme.eq_ignore_ascii_case("Bearer")
            || value.is_empty()
            || value.bytes().any(|byte| byte.is_ascii_whitespace())
        {
            return denied(401);
        }
        (value, true)
    };
    if token.is_empty() || token.len() > 4096 {
        return denied(401);
    }
    let hash = digest(&SHA256, token.as_bytes());
    let mut matched = None;
    for identity in identities {
        let equal = hash.as_ref().ct_eq(&identity.hash).unwrap_u8() == 1;
        if equal && (bearer || identity.legacy) {
            matched = Some(identity);
        }
    }
    let Some(identity) = matched else {
        return denied(401);
    };
    if request.scope.is_empty() || !identity.scopes.contains(&request.scope) {
        return denied(403);
    }
    AuthDecision {
        allowed: true,
        status: 200,
        principal: Some(identity.id.clone()),
    }
}

fn denied(status: u16) -> AuthDecision {
    AuthDecision {
        allowed: false,
        status,
        principal: None,
    }
}

pub async fn run(args: impl Iterator<Item = OsString>) -> Result<(), Box<dyn Error>> {
    let mut manifest = Manifest::new("server-auth", "1.0.0");
    manifest.capabilities = vec!["server-auth.authorize".into()];
    manifest.requirements = Some(json!({
        "module": "server-auth", "name": "Server authorization",
        "provides": manifest.capabilities, "dependencies": [], "consumers": ["rest-api"],
    }));
    module::run_with_args(manifest, args, |host| {
        let config: Config = module::load_config(host.directory())?;
        let identities = Arc::new(load(config)?);
        host.handle("server-auth.authorize", move |value| {
            let identities = identities.clone();
            async move {
                let request: AuthRequest = serde_json::from_value(value)
                    .map_err(|_| Status::invalid_argument("invalid authorization request"))?;
                Ok(authorize(&identities, request))
            }
        })?;
        Ok(Hooks::default())
    })
    .await
}
