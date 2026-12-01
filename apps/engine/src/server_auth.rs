use std::{collections::BTreeSet, env, error::Error, ffi::OsString, fmt, sync::Arc};

use ring::digest::{SHA256, digest};
use serde::{
    Deserialize, Deserializer, Serialize,
    de::{DeserializeOwned, Error as DeError, IgnoredAny, MapAccess, Visitor},
};
use serde_json::{json, value::RawValue};
use subtle::ConstantTimeEq;
use tonic::Status;
use waf::module::{self, Hooks, Manifest};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(default, deserialize_with = "null_default")]
    principals: Vec<Principal>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Principal {
    #[serde(default, deserialize_with = "null_default")]
    id: String,
    #[serde(default, deserialize_with = "null_default")]
    token_env: String,
    #[serde(default, deserialize_with = "null_default")]
    scopes: Vec<String>,
    #[serde(default, deserialize_with = "null_default")]
    legacy_header: bool,
}

struct Identity {
    id: String,
    hash: [u8; 32],
    scopes: BTreeSet<String>,
    legacy: bool,
}

#[derive(Default)]
struct AuthRequest {
    authorization: String,
    legacy_token: String,
    scope: String,
}

impl<'de> Deserialize<'de> for AuthRequest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct AuthRequestVisitor;

        impl<'de> Visitor<'de> for AuthRequestVisitor {
            type Value = AuthRequest;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("an authorization request object")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: DeError,
            {
                Ok(AuthRequest::default())
            }

            fn visit_map<M>(self, mut map: M) -> Result<Self::Value, M::Error>
            where
                M: MapAccess<'de>,
            {
                let mut request = AuthRequest::default();
                while let Some(key) = map.next_key::<String>()? {
                    let value = map.next_value::<Box<RawValue>>()?;
                    if value.get() == "null" {
                        continue;
                    }
                    let field = if module::go_json_field_eq(&key, "authorization") {
                        Some(&mut request.authorization)
                    } else if module::go_json_field_eq(&key, "legacy_token") {
                        Some(&mut request.legacy_token)
                    } else if module::go_json_field_eq(&key, "scope") {
                        Some(&mut request.scope)
                    } else {
                        None
                    };
                    if let Some(field) = field {
                        *field = serde_json::from_str(value.get()).map_err(DeError::custom)?;
                    } else {
                        let _: IgnoredAny =
                            serde_json::from_str(value.get()).map_err(DeError::custom)?;
                    }
                }
                Ok(request)
            }
        }

        deserializer.deserialize_any(AuthRequestVisitor)
    }
}

fn null_default<'de, D, T>(deserializer: D) -> Result<T, D::Error>
where
    D: Deserializer<'de>,
    T: DeserializeOwned + Default,
{
    Ok(Option::<T>::deserialize(deserializer)?.unwrap_or_default())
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
            || ids.contains(&principal.id)
            || principal.token_env.is_empty()
            || token.len() < 32
            || token.trim() != token
        {
            return Err(format!(
                "invalid principal or missing secret (minimum 32 bytes): {}",
                principal.id
            )
            .into());
        }
        if !hashes.insert(hash) {
            return Err("server principals must use distinct secrets".into());
        }
        if scopes.contains("") {
            return Err("empty permission scope".into());
        }
        ids.insert(principal.id.clone());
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
        if !module::go_json_field_eq(scheme, "Bearer")
            || value.is_empty()
            || value
                .bytes()
                .any(|byte| matches!(byte, b' ' | b'\t' | b'\r' | b'\n'))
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
        "module": "server-auth", "name": "Server Authentication",
        "provides": manifest.capabilities, "dependencies": [], "consumers": ["rest-api"],
    }));
    module::run_with_args(manifest, args, |host| {
        let config: Config = module::load_config(host.directory())?;
        let identities = Arc::new(load(config)?);
        host.handle_raw_with_presence("server-auth.authorize", move |raw, payload_present| {
            let identities = identities.clone();
            async move {
                if !payload_present {
                    return Err(Status::unknown("unexpected end of JSON input"));
                }
                let request = serde_json::from_str::<Option<AuthRequest>>(raw.get())
                    .map_err(|error| Status::unknown(error.to_string()))?
                    .unwrap_or_default();
                Ok(authorize(&identities, request))
            }
        })?;
        Ok(Hooks::default())
    })
    .await
}
