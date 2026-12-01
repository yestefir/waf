mod config;
pub mod go_bytes;
mod host;
pub mod http_wire;
pub mod resources;

use std::{
    collections::BTreeMap,
    net::{IpAddr, SocketAddr},
    sync::{Arc, Mutex},
    time::Duration,
};

use serde::{
    Deserialize, Deserializer, Serialize,
    de::{DeserializeOwned, IgnoredAny, MapAccess, Visitor},
};
use serde_json::{Value, value::RawValue};
use std::{fmt, time::Instant};
use tokio_util::sync::CancellationToken;
use tonic::{
    Request as RpcRequest, Status,
    metadata::MetadataValue,
    transport::{Channel, Endpoint},
};

pub fn go_json_field_eq(name: &str, field: &str) -> bool {
    name.chars().count() == field.len()
        && name.chars().zip(field.bytes()).all(|(name, field)| {
            let name = match name {
                '\u{212A}' => 'k',
                '\u{017F}' => 's',
                name => name,
            };
            name.eq_ignore_ascii_case(&(field as char))
        })
}

pub use config::{create_config, load_config, load_config_file, load_config_with_defaults};
pub use host::{
    Hooks, Host, HostBuilder, RunError, run, run_and_exit, run_with_args, wait_for_signal,
};

#[derive(Clone)]
pub struct CallContext {
    cancellation: CancellationToken,
    deadline: Option<Instant>,
}

impl CallContext {
    pub fn with_timeout(timeout: Duration) -> Self {
        Self::new(
            CancellationToken::new(),
            Instant::now().checked_add(timeout),
        )
    }

    pub fn is_cancelled(&self) -> bool {
        self.cancellation.is_cancelled()
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.deadline
    }

    pub async fn cancelled(&self) {
        self.cancellation.cancelled().await;
    }

    fn cancel(&self) {
        self.cancellation.cancel();
    }

    fn new(cancellation: CancellationToken, deadline: Option<Instant>) -> Self {
        Self {
            cancellation,
            deadline,
        }
    }
}

struct CancelCallContextOnDrop(CancellationToken);

impl Drop for CancelCallContextOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
}

mod wire {
    tonic::include_proto!("waf.module.v1");
}

pub const PROTOCOL_VERSION: i64 = 1;
pub const MAX_MESSAGE: usize = 1 << 20;
pub const MAX_CONCURRENT_CALLS_PER_CONNECTION: usize = 64;

pub fn deserialize_go_string_vec<'de, D>(deserializer: D) -> Result<Vec<String>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<Vec<Option<String>>>::deserialize(deserializer).map(|values| {
        values
            .unwrap_or_default()
            .into_iter()
            .map(Option::unwrap_or_default)
            .collect()
    })
}

pub fn deserialize_go_optional_string_vec<'de, D>(
    deserializer: D,
) -> Result<Option<Vec<String>>, D::Error>
where
    D: Deserializer<'de>,
{
    Option::<Vec<Option<String>>>::deserialize(deserializer).map(|values| {
        values.map(|values| values.into_iter().map(Option::unwrap_or_default).collect())
    })
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct ModuleRequirement {
    pub module: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub provides: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub dependencies: Vec<DependencyRequirement>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub subscribes: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub emits: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub consumers: Vec<String>,
}

impl<'de> Deserialize<'de> for ModuleRequirement {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RequirementVisitor;

        impl<'de> Visitor<'de> for RequirementVisitor {
            type Value = ModuleRequirement;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a module requirement object")
            }

            fn visit_unit<E>(self) -> Result<ModuleRequirement, E>
            where
                E: serde::de::Error,
            {
                Ok(ModuleRequirement::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<ModuleRequirement, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut requirement = ModuleRequirement::default();
                while let Some(key) = map.next_key::<String>()? {
                    if go_json_field_eq(&key, "module") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut requirement.module,
                        )?;
                    } else if go_json_field_eq(&key, "name") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut requirement.name,
                        )?;
                    } else if go_json_field_eq(&key, "description") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut requirement.description,
                        )?;
                    } else if go_json_field_eq(&key, "provides") {
                        requirement.provides = decode_string_list(map.next_value()?)?;
                    } else if go_json_field_eq(&key, "dependencies") {
                        requirement.dependencies = decode_dependencies(map.next_value()?)?;
                    } else if go_json_field_eq(&key, "subscribes") {
                        requirement.subscribes = decode_string_list(map.next_value()?)?;
                    } else if go_json_field_eq(&key, "emits") {
                        requirement.emits = decode_string_list(map.next_value()?)?;
                    } else if go_json_field_eq(&key, "consumers") {
                        requirement.consumers = decode_string_list(map.next_value()?)?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(requirement)
            }
        }

        deserializer.deserialize_any(RequirementVisitor)
    }
}

impl ModuleRequirement {
    pub fn convert_to_manifest_requires(&self) -> BTreeMap<String, String> {
        self.dependencies
            .iter()
            .filter(|dependency| dependency.required)
            .map(|dependency| {
                (
                    dependency.module.clone(),
                    if dependency.version.is_empty() {
                        "^1.0.0".into()
                    } else {
                        dependency.version.clone()
                    },
                )
            })
            .collect()
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct DependencyRequirement {
    pub module: String,
    pub required: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub version: String,
    pub active_when_missing: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub fallback_behavior: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub capabilities_used: Vec<String>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
}

impl<'de> Deserialize<'de> for DependencyRequirement {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct DependencyVisitor;

        impl<'de> Visitor<'de> for DependencyVisitor {
            type Value = DependencyRequirement;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a dependency requirement object")
            }

            fn visit_unit<E>(self) -> Result<DependencyRequirement, E>
            where
                E: serde::de::Error,
            {
                Ok(DependencyRequirement::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<DependencyRequirement, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut dependency = DependencyRequirement::default();
                while let Some(key) = map.next_key::<String>()? {
                    if go_json_field_eq(&key, "module") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut dependency.module,
                        )?;
                    } else if go_json_field_eq(&key, "required") {
                        decode_bool_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut dependency.required,
                        )?;
                    } else if go_json_field_eq(&key, "version") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut dependency.version,
                        )?;
                    } else if go_json_field_eq(&key, "active_when_missing") {
                        decode_bool_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut dependency.active_when_missing,
                        )?;
                    } else if go_json_field_eq(&key, "fallback_behavior") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut dependency.fallback_behavior,
                        )?;
                    } else if go_json_field_eq(&key, "capabilities_used") {
                        dependency.capabilities_used = decode_string_list(map.next_value()?)?;
                    } else if go_json_field_eq(&key, "description") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut dependency.description,
                        )?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(dependency)
            }
        }

        deserializer.deserialize_any(DependencyVisitor)
    }
}

pub fn parse_requirement(data: &str) -> Result<ModuleRequirement, String> {
    let requirement = serde_json::from_str::<StrictRequirementFields>(data)
        .map(|requirement| requirement.0)
        .map_err(|error| {
            let message = error.to_string();
            if let Some(message) = message.strip_prefix("json: unknown field ") {
                format!(
                    "json: unknown field {}",
                    message.split(" at line ").next().unwrap_or(message)
                )
            } else {
                format!("invalid embedded module requirement: {message}")
            }
        })?;
    if !valid_id(&requirement.module) {
        return Err("embedded module requirement has invalid module id".into());
    }
    Ok(requirement)
}

pub fn must_parse_requirement(data: &str) -> ModuleRequirement {
    parse_requirement(data).unwrap_or_else(|error| panic!("embedded module requirement: {error}"))
}

struct StrictRequirementFields(ModuleRequirement);

impl<'de> Deserialize<'de> for StrictRequirementFields {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RequirementFieldsVisitor;

        impl<'de> Visitor<'de> for RequirementFieldsVisitor {
            type Value = StrictRequirementFields;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a module requirement object")
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(StrictRequirementFields(ModuleRequirement::default()))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut requirement = ModuleRequirement::default();
                while let Some(field) = map.next_key::<String>()? {
                    if go_json_field_eq(&field, "module") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut requirement.module,
                        )?;
                    } else if go_json_field_eq(&field, "name") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut requirement.name,
                        )?;
                    } else if go_json_field_eq(&field, "description") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut requirement.description,
                        )?;
                    } else if go_json_field_eq(&field, "provides") {
                        requirement.provides = decode_string_list(map.next_value()?)?;
                    } else if go_json_field_eq(&field, "dependencies") {
                        requirement.dependencies = decode_strict_dependencies(map.next_value()?)?;
                    } else if go_json_field_eq(&field, "subscribes") {
                        requirement.subscribes = decode_string_list(map.next_value()?)?;
                    } else if go_json_field_eq(&field, "emits") {
                        requirement.emits = decode_string_list(map.next_value()?)?;
                    } else if go_json_field_eq(&field, "consumers") {
                        requirement.consumers = decode_string_list(map.next_value()?)?;
                    } else {
                        return Err(serde::de::Error::custom(format!(
                            "json: unknown field {field:?}"
                        )));
                    }
                }
                Ok(StrictRequirementFields(requirement))
            }
        }

        deserializer.deserialize_any(RequirementFieldsVisitor)
    }
}

struct StrictDependencyFields(DependencyRequirement);

impl<'de> Deserialize<'de> for StrictDependencyFields {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct DependencyFieldsVisitor;

        impl<'de> Visitor<'de> for DependencyFieldsVisitor {
            type Value = StrictDependencyFields;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a dependency requirement object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut dependency = DependencyRequirement::default();
                while let Some(field) = map.next_key::<String>()? {
                    if go_json_field_eq(&field, "module") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut dependency.module,
                        )?;
                    } else if go_json_field_eq(&field, "required") {
                        decode_bool_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut dependency.required,
                        )?;
                    } else if go_json_field_eq(&field, "version") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut dependency.version,
                        )?;
                    } else if go_json_field_eq(&field, "active_when_missing") {
                        decode_bool_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut dependency.active_when_missing,
                        )?;
                    } else if go_json_field_eq(&field, "fallback_behavior") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut dependency.fallback_behavior,
                        )?;
                    } else if go_json_field_eq(&field, "capabilities_used") {
                        dependency.capabilities_used = decode_string_list(map.next_value()?)?;
                    } else if go_json_field_eq(&field, "description") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut dependency.description,
                        )?;
                    } else {
                        return Err(serde::de::Error::custom(format!(
                            "json: unknown field {field:?}"
                        )));
                    }
                }
                Ok(StrictDependencyFields(dependency))
            }
        }

        deserializer.deserialize_map(DependencyFieldsVisitor)
    }
}

#[derive(Clone, Default, Serialize, PartialEq, Eq)]
pub struct Manifest {
    pub id: String,
    pub version: String,
    pub protocol: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub capabilities: Vec<String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub requires: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub optional: BTreeMap<String, String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub subscriptions: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub requirements: Option<Value>,
}

impl<'de> Deserialize<'de> for Manifest {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ManifestVisitor;

        impl<'de> Visitor<'de> for ManifestVisitor {
            type Value = Manifest;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a module manifest object")
            }

            fn visit_unit<E>(self) -> Result<Manifest, E>
            where
                E: serde::de::Error,
            {
                Ok(Manifest::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<Manifest, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut manifest = Manifest::default();
                while let Some(key) = map.next_key::<String>()? {
                    if go_json_field_eq(&key, "id") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut manifest.id,
                        )?;
                    } else if go_json_field_eq(&key, "version") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut manifest.version,
                        )?;
                    } else if go_json_field_eq(&key, "protocol") {
                        let raw = map.next_value::<Box<RawValue>>()?;
                        if raw.get().trim() != "null" {
                            manifest.protocol = serde_json::from_str(raw.get())
                                .map_err(serde::de::Error::custom)?;
                        }
                    } else if go_json_field_eq(&key, "description") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut manifest.description,
                        )?;
                    } else if go_json_field_eq(&key, "capabilities") {
                        manifest.capabilities = decode_string_list(map.next_value()?)?;
                    } else if go_json_field_eq(&key, "requires") {
                        decode_string_map_field(map.next_value()?, &mut manifest.requires)?;
                    } else if go_json_field_eq(&key, "optional") {
                        decode_string_map_field(map.next_value()?, &mut manifest.optional)?;
                    } else if go_json_field_eq(&key, "subscriptions") {
                        manifest.subscriptions = decode_string_list(map.next_value()?)?;
                    } else if go_json_field_eq(&key, "requirements") {
                        let raw = map.next_value::<Box<RawValue>>()?;
                        let value = serde_json::from_str::<Option<ModuleRequirement>>(raw.get())
                            .map_err(serde::de::Error::custom)?;
                        manifest.requirements = value
                            .map(serde_json::to_value)
                            .transpose()
                            .map_err(serde::de::Error::custom)?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(manifest)
            }
        }

        deserializer.deserialize_any(ManifestVisitor)
    }
}

fn decode_string_list<E>(raw: Box<RawValue>) -> Result<Vec<String>, E>
where
    E: serde::de::Error,
{
    Ok(
        serde_json::from_str::<Option<Vec<Option<String>>>>(raw.get())
            .map_err(E::custom)?
            .unwrap_or_default()
            .into_iter()
            .map(Option::unwrap_or_default)
            .collect(),
    )
}

fn decode_string_map_field<E>(
    raw: Box<RawValue>,
    values: &mut BTreeMap<String, String>,
) -> Result<(), E>
where
    E: serde::de::Error,
{
    if raw.get().trim() == "null" {
        values.clear();
        return Ok(());
    }
    let decoded = serde_json::from_str::<BTreeMap<String, Option<String>>>(raw.get())
        .map_err(E::custom)?
        .into_iter()
        .map(|(key, value)| (key, value.unwrap_or_default()));
    values.extend(decoded);
    Ok(())
}

impl Manifest {
    pub fn new(id: impl Into<String>, version: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            version: version.into(),
            protocol: PROTOCOL_VERSION,
            description: String::new(),
            capabilities: Vec::new(),
            requires: BTreeMap::new(),
            optional: BTreeMap::new(),
            subscriptions: Vec::new(),
            requirements: None,
        }
    }

    pub fn validate(&self) -> Result<(), String> {
        if self
            .requirements
            .as_ref()
            .is_some_and(|info| info.get("module").and_then(Value::as_str) != Some(&self.id))
        {
            let module = self
                .requirements
                .as_ref()
                .and_then(|info| info.get("module"))
                .and_then(Value::as_str)
                .unwrap_or_default();
            return Err(format!(
                "module {}: requirement contract belongs to {}",
                self.id, module
            ));
        }
        if !valid_id(&self.id) {
            return Err(format!("invalid module id {:?}", self.id));
        }
        version_error(&self.version)?;
        if self.protocol != PROTOCOL_VERSION {
            return Err(format!(
                "module {} uses protocol {}; core supports {}",
                self.id, self.protocol, PROTOCOL_VERSION
            ));
        }
        for (id, requirement) in &self.requires {
            if !valid_id(id) || id == &self.id {
                return Err(format!("module {}: invalid dependency {:?}", self.id, id));
            }
            if let Err(error) = version_error(requirement.strip_prefix('^').unwrap_or(requirement))
            {
                return Err(format!("dependency {id}: {error}"));
            }
        }
        for (id, requirement) in &self.optional {
            if !valid_id(id) || id == &self.id {
                return Err(format!(
                    "module {}: invalid optional dependency {:?}",
                    self.id, id
                ));
            }
            if self.requires.contains_key(id) {
                return Err(format!("module {}: duplicate dependency {:?}", self.id, id));
            }
            if let Err(error) = version_error(requirement.strip_prefix('^').unwrap_or(requirement))
            {
                return Err(format!("optional dependency {id}: {error}"));
            }
        }
        Ok(())
    }
}

pub fn valid_id(id: &str) -> bool {
    id.len() <= 64
        && id.as_bytes().first().is_some_and(u8::is_ascii_lowercase)
        && id
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

fn parse_version(text: &str) -> Option<[u64; 3]> {
    let mut parts = text.split('.');
    let mut version = [0; 3];
    for part in &mut version {
        let text = parts.next()?;
        if (text.starts_with('0') && text.len() != 1)
            || !text.bytes().all(|byte| byte.is_ascii_digit())
        {
            return None;
        }
        *part = text.parse::<i64>().ok()?.try_into().ok()?;
    }
    parts.next().is_none().then_some(version)
}

fn version_error(text: &str) -> Result<(), String> {
    let quoted = format!("{text:?}");
    let parts: Vec<_> = text.split('.').collect();
    if parts.len() != 3 {
        return Err(format!(
            "invalid version {quoted}: expected major.minor.patch"
        ));
    }
    for part in parts {
        if part.is_empty()
            || (part.len() > 1 && part.starts_with('0'))
            || !part.bytes().all(|byte| byte.is_ascii_digit())
        {
            return Err(format!("invalid version {quoted}"));
        }
        if part.parse::<i64>().is_err() {
            return Err(format!(
                "strconv.Atoi: parsing {part:?}: value out of range"
            ));
        }
    }
    Ok(())
}

pub fn compatible(actual: &str, requirement: &str) -> bool {
    let Some(actual) = parse_version(actual) else {
        return false;
    };
    let caret = requirement.strip_prefix('^');
    let Some(required) = parse_version(caret.unwrap_or(requirement)) else {
        return false;
    };
    if caret.is_none() || required[..2] == [0, 0] {
        actual == required
    } else if required[0] == 0 {
        actual[..2] == required[..2] && actual >= required
    } else {
        actual[0] == required[0] && actual >= required
    }
}

#[derive(Clone, Default, Serialize)]
pub struct Peer {
    pub manifest: Manifest,
    pub address: String,
    pub token: String,
}

impl<'de> Deserialize<'de> for Peer {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct PeerVisitor;

        impl<'de> Visitor<'de> for PeerVisitor {
            type Value = Peer;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a module peer object")
            }

            fn visit_unit<E>(self) -> Result<Peer, E>
            where
                E: serde::de::Error,
            {
                Ok(Peer::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<Peer, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut peer = Peer::default();
                while let Some(key) = map.next_key::<String>()? {
                    if go_json_field_eq(&key, "manifest") {
                        let raw = map.next_value::<Box<RawValue>>()?;
                        if raw.get().trim() != "null" {
                            peer.manifest = serde_json::from_str(raw.get())
                                .map_err(serde::de::Error::custom)?;
                        }
                    } else if go_json_field_eq(&key, "address") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut peer.address,
                        )?;
                    } else if go_json_field_eq(&key, "token") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut peer.token,
                        )?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(peer)
            }
        }

        deserializer.deserialize_any(PeerVisitor)
    }
}

#[derive(Default, Serialize)]
pub struct Configuration {
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub peers: BTreeMap<String, Peer>,
}

impl<'de> Deserialize<'de> for Configuration {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct ConfigurationVisitor;

        impl<'de> Visitor<'de> for ConfigurationVisitor {
            type Value = Configuration;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a module configuration object")
            }

            fn visit_unit<E>(self) -> Result<Configuration, E>
            where
                E: serde::de::Error,
            {
                Ok(Configuration::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<Configuration, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut config = Configuration::default();
                while let Some(key) = map.next_key::<String>()? {
                    if go_json_field_eq(&key, "peers") {
                        decode_peers_field(map.next_value()?, &mut config.peers)?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(config)
            }
        }

        deserializer.deserialize_any(ConfigurationVisitor)
    }
}

fn decode_peers_field<E>(raw: Box<RawValue>, peers: &mut BTreeMap<String, Peer>) -> Result<(), E>
where
    E: serde::de::Error,
{
    if raw.get().trim() == "null" {
        peers.clear();
        return Ok(());
    }
    let decoded = serde_json::from_str::<BTreeMap<String, Option<Peer>>>(raw.get())
        .map_err(E::custom)?
        .into_iter()
        .map(|(id, peer)| (id, peer.unwrap_or_default()));
    peers.extend(decoded);
    Ok(())
}

#[derive(Default, Serialize)]
pub struct Bootstrap {
    pub id: String,
    pub protocol: i64,
    pub address: String,
}

impl<'de> Deserialize<'de> for Bootstrap {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct BootstrapVisitor;

        impl<'de> Visitor<'de> for BootstrapVisitor {
            type Value = Bootstrap;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a module bootstrap object")
            }

            fn visit_unit<E>(self) -> Result<Bootstrap, E>
            where
                E: serde::de::Error,
            {
                Ok(Bootstrap::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<Bootstrap, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut bootstrap = Bootstrap::default();
                while let Some(key) = map.next_key::<String>()? {
                    if go_json_field_eq(&key, "id") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut bootstrap.id,
                        )?;
                    } else if go_json_field_eq(&key, "protocol") {
                        decode_i64_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut bootstrap.protocol,
                        )?;
                    } else if go_json_field_eq(&key, "address") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut bootstrap.address,
                        )?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(bootstrap)
            }
        }

        deserializer.deserialize_any(BootstrapVisitor)
    }
}

#[derive(Default, Serialize)]
pub struct ModuleStatus {
    pub manifest: Manifest,
    pub ready: bool,
}

impl<'de> Deserialize<'de> for ModuleStatus {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct StatusVisitor;

        impl<'de> Visitor<'de> for StatusVisitor {
            type Value = ModuleStatus;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a module status object")
            }

            fn visit_unit<E>(self) -> Result<ModuleStatus, E>
            where
                E: serde::de::Error,
            {
                Ok(ModuleStatus::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<ModuleStatus, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut status = ModuleStatus::default();
                while let Some(key) = map.next_key::<String>()? {
                    if go_json_field_eq(&key, "manifest") {
                        let raw = map.next_value::<Box<RawValue>>()?;
                        if raw.get().trim() != "null" {
                            status.manifest = serde_json::from_str(raw.get())
                                .map_err(serde::de::Error::custom)?;
                        }
                    } else if go_json_field_eq(&key, "ready") {
                        decode_bool_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut status.ready,
                        )?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(status)
            }
        }

        deserializer.deserialize_any(StatusVisitor)
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Request {
    pub site: String,
    pub client_ip: String,
    pub method: String,
    pub uri: String,
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub header: BTreeMap<String, Option<Vec<String>>>,
}

impl<'de> Deserialize<'de> for Request {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct RequestVisitor;

        impl<'de> Visitor<'de> for RequestVisitor {
            type Value = Request;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a module request object")
            }

            fn visit_unit<E>(self) -> Result<Request, E>
            where
                E: serde::de::Error,
            {
                Ok(Request::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<Request, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut request = Request::default();
                while let Some(key) = map.next_key::<String>()? {
                    if go_json_field_eq(&key, "site") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut request.site,
                        )?;
                    } else if go_json_field_eq(&key, "client_ip") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut request.client_ip,
                        )?;
                    } else if go_json_field_eq(&key, "method") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut request.method,
                        )?;
                    } else if go_json_field_eq(&key, "uri") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut request.uri,
                        )?;
                    } else if go_json_field_eq(&key, "header") {
                        decode_request_headers(map.next_value()?, &mut request.header)?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(request)
            }
        }

        deserializer.deserialize_any(RequestVisitor)
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct Decision {
    pub allowed: bool,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub status: i64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(skip_serializing_if = "is_zero_i64")]
    pub retry_after: i64,
}

impl<'de> Deserialize<'de> for Decision {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct DecisionVisitor;

        impl<'de> Visitor<'de> for DecisionVisitor {
            type Value = Decision;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a module decision object")
            }

            fn visit_unit<E>(self) -> Result<Decision, E>
            where
                E: serde::de::Error,
            {
                Ok(Decision::default())
            }

            fn visit_map<A>(self, mut map: A) -> Result<Decision, A::Error>
            where
                A: MapAccess<'de>,
            {
                let mut decision = Decision::default();
                while let Some(key) = map.next_key::<String>()? {
                    if go_json_field_eq(&key, "allowed") {
                        decode_bool_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut decision.allowed,
                        )?;
                    } else if go_json_field_eq(&key, "status") {
                        decode_i64_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut decision.status,
                        )?;
                    } else if go_json_field_eq(&key, "reason") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut decision.reason,
                        )?;
                    } else if go_json_field_eq(&key, "retry_after") {
                        decode_i64_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut decision.retry_after,
                        )?;
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(decision)
            }
        }

        deserializer.deserialize_any(DecisionVisitor)
    }
}

fn is_zero_i64(value: &i64) -> bool {
    *value == 0
}

#[derive(Serialize)]
pub struct Event {
    pub name: String,
    pub source: String,
    pub data: Box<RawValue>,
}

impl Default for Event {
    fn default() -> Self {
        Self {
            name: String::new(),
            source: String::new(),
            data: raw_null(),
        }
    }
}

impl<'de> Deserialize<'de> for Event {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct EventVisitor;

        impl<'de> Visitor<'de> for EventVisitor {
            type Value = Event;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a module event object")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Event, A::Error>
            where
                A: MapAccess<'de>,
            {
                let (mut name, mut source, mut data) = (String::new(), String::new(), None);
                while let Some(key) = map.next_key::<String>()? {
                    if go_json_field_eq(&key, "name") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut name,
                        )?;
                    } else if go_json_field_eq(&key, "source") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut source,
                        )?;
                    } else if go_json_field_eq(&key, "data") {
                        data = Some(map.next_value()?);
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                Ok(Event {
                    name,
                    source,
                    data: data.unwrap_or_else(raw_null),
                })
            }
        }

        deserializer.deserialize_map(EventVisitor)
    }
}

fn decode_string_field<E>(raw: &RawValue, value: &mut String) -> Result<(), E>
where
    E: serde::de::Error,
{
    if raw.get().trim() != "null" {
        *value = serde_json::from_str(raw.get()).map_err(E::custom)?;
    }
    Ok(())
}

fn decode_bool_field<E>(raw: &RawValue, value: &mut bool) -> Result<(), E>
where
    E: serde::de::Error,
{
    if raw.get().trim() != "null" {
        *value = serde_json::from_str(raw.get()).map_err(E::custom)?;
    }
    Ok(())
}

fn decode_i64_field<E>(raw: &RawValue, value: &mut i64) -> Result<(), E>
where
    E: serde::de::Error,
{
    if raw.get().trim() != "null" {
        *value = serde_json::from_str(raw.get()).map_err(E::custom)?;
    }
    Ok(())
}

fn decode_request_headers<E>(
    raw: Box<RawValue>,
    headers: &mut BTreeMap<String, Option<Vec<String>>>,
) -> Result<(), E>
where
    E: serde::de::Error,
{
    if raw.get().trim() == "null" {
        headers.clear();
        return Ok(());
    }
    let decoded = serde_json::from_str::<BTreeMap<String, Option<Vec<Option<String>>>>>(raw.get())
        .map_err(E::custom)?
        .into_iter()
        .map(|(name, values)| {
            (
                name,
                values.map(|values| values.into_iter().map(Option::unwrap_or_default).collect()),
            )
        });
    headers.extend(decoded);
    Ok(())
}

fn decode_dependencies<E>(raw: Box<RawValue>) -> Result<Vec<DependencyRequirement>, E>
where
    E: serde::de::Error,
{
    Ok(
        serde_json::from_str::<Option<Vec<Option<DependencyRequirement>>>>(raw.get())
            .map_err(E::custom)?
            .unwrap_or_default()
            .into_iter()
            .map(Option::unwrap_or_default)
            .collect(),
    )
}

fn decode_strict_dependencies<E>(raw: Box<RawValue>) -> Result<Vec<DependencyRequirement>, E>
where
    E: serde::de::Error,
{
    Ok(
        serde_json::from_str::<Option<Vec<Option<StrictDependencyFields>>>>(raw.get())
            .map_err(E::custom)?
            .unwrap_or_default()
            .into_iter()
            .map(|dependency| {
                dependency.map_or_else(DependencyRequirement::default, |value| value.0)
            })
            .collect(),
    )
}

#[derive(Serialize)]
struct Envelope {
    method: String,
    payload: Box<RawValue>,
    #[serde(skip)]
    payload_present: bool,
}

impl Default for Envelope {
    fn default() -> Self {
        Self {
            method: String::new(),
            payload: raw_null(),
            payload_present: false,
        }
    }
}

impl<'de> Deserialize<'de> for Envelope {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        struct EnvelopeVisitor;

        impl<'de> Visitor<'de> for EnvelopeVisitor {
            type Value = Envelope;

            fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
                formatter.write_str("a module API envelope")
            }

            fn visit_map<A>(self, mut map: A) -> Result<Envelope, A::Error>
            where
                A: MapAccess<'de>,
            {
                let (mut method, mut payload) = (String::new(), None);
                while let Some(key) = map.next_key::<String>()? {
                    if go_json_field_eq(&key, "method") {
                        decode_string_field(
                            map.next_value::<Box<RawValue>>()?.as_ref(),
                            &mut method,
                        )?;
                    } else if go_json_field_eq(&key, "payload") {
                        payload = Some(map.next_value()?);
                    } else {
                        map.next_value::<IgnoredAny>()?;
                    }
                }
                let payload_present = payload.is_some();
                Ok(Envelope {
                    method,
                    payload: payload.unwrap_or_else(raw_null),
                    payload_present,
                })
            }
        }

        deserializer.deserialize_map(EnvelopeVisitor)
    }
}

fn raw_null() -> Box<RawValue> {
    RawValue::from_string("null".into()).expect("valid JSON null")
}

pub fn go_json_lossy_bytes(input: &[u8]) -> Vec<u8> {
    const REPLACEMENT: &[u8] = b"\\uFFFD";
    let mut output = Vec::with_capacity(input.len());
    let mut index = 0;
    let mut in_string = false;
    while index < input.len() {
        let byte = input[index];
        if !in_string {
            output.push(byte);
            if byte == b'"' {
                in_string = true;
            }
            index += 1;
            continue;
        }
        if byte == b'"' {
            output.push(byte);
            in_string = false;
            index += 1;
        } else if byte == b'\\' {
            if input.get(index + 1) == Some(&b'u') {
                let Some(unit) = input.get(index + 2..index + 6).and_then(parse_hex_unit) else {
                    output.push(byte);
                    index += 1;
                    continue;
                };
                if (0xD800..=0xDBFF).contains(&unit) {
                    let valid_pair = input
                        .get(index + 6..index + 12)
                        .filter(|escape| escape.starts_with(b"\\u"))
                        .and_then(|escape| parse_hex_unit(&escape[2..]))
                        .is_some_and(|low| (0xDC00..=0xDFFF).contains(&low));
                    if valid_pair {
                        output.extend_from_slice(&input[index..index + 12]);
                        index += 12;
                    } else {
                        output.extend_from_slice(REPLACEMENT);
                        index += 6;
                    }
                } else if (0xDC00..=0xDFFF).contains(&unit) {
                    output.extend_from_slice(REPLACEMENT);
                    index += 6;
                } else {
                    output.extend_from_slice(&input[index..index + 6]);
                    index += 6;
                }
            } else {
                let end = (index + 2).min(input.len());
                output.extend_from_slice(&input[index..end]);
                index = end;
            }
        } else if byte.is_ascii() {
            output.push(byte);
            index += 1;
        } else {
            let width = match byte {
                0xC2..=0xDF => 2,
                0xE0..=0xEF => 3,
                0xF0..=0xF4 => 4,
                _ => 1,
            };
            if width > 1
                && input
                    .get(index..index + width)
                    .is_some_and(|bytes| std::str::from_utf8(bytes).is_ok())
            {
                output.extend_from_slice(&input[index..index + width]);
                index += width;
            } else {
                output.extend_from_slice("�".as_bytes());
                index += 1;
            }
        }
    }
    output
}

fn parse_hex_unit(bytes: &[u8]) -> Option<u16> {
    if bytes.len() != 4 {
        return None;
    }
    bytes.iter().try_fold(0u16, |value, &byte| {
        let digit = match byte {
            b'0'..=b'9' => u16::from(byte - b'0'),
            b'a'..=b'f' => u16::from(byte - b'a' + 10),
            b'A'..=b'F' => u16::from(byte - b'A' + 10),
            _ => return None,
        };
        Some((value << 4) | digit)
    })
}

pub fn go_json_to_vec(value: &impl Serialize) -> Result<Vec<u8>, serde_json::Error> {
    let mut json = Vec::new();
    value.serialize(&mut serde_json::Serializer::with_formatter(
        &mut json,
        GoJsonFormatter,
    ))?;
    let mut output = Vec::with_capacity(json.len());
    let mut in_string = false;
    let mut index = 0;
    while index < json.len() {
        let byte = json[index];
        if !in_string && matches!(byte, b' ' | b'\n' | b'\r' | b'\t') {
            index += 1;
            continue;
        }
        if in_string && byte == b'\\' {
            output.extend_from_slice(&json[index..index + 2]);
            index += 2;
            continue;
        }
        if byte == b'"' {
            in_string = !in_string;
            output.push(byte);
            index += 1;
            continue;
        }
        if in_string {
            let escaped = match byte {
                b'<' => Some(&b"\\u003c"[..]),
                b'>' => Some(&b"\\u003e"[..]),
                b'&' => Some(&b"\\u0026"[..]),
                0xe2 if json.get(index..index + 3) == Some(&[0xe2, 0x80, 0xa8]) => {
                    index += 3;
                    output.extend_from_slice(b"\\u2028");
                    continue;
                }
                0xe2 if json.get(index..index + 3) == Some(&[0xe2, 0x80, 0xa9]) => {
                    index += 3;
                    output.extend_from_slice(b"\\u2029");
                    continue;
                }
                _ => None,
            };
            if let Some(escaped) = escaped {
                output.extend_from_slice(escaped);
                index += 1;
                continue;
            }
        }
        output.push(byte);
        index += 1;
    }
    Ok(output)
}

struct GoJsonFormatter;

fn unsupported_json_float(value: &str) -> std::io::Error {
    std::io::Error::new(
        std::io::ErrorKind::InvalidData,
        format!("json: unsupported value: {value}"),
    )
}

impl serde_json::ser::Formatter for GoJsonFormatter {
    fn write_f32<W>(&mut self, writer: &mut W, value: f32) -> std::io::Result<()>
    where
        W: ?Sized + std::io::Write,
    {
        if !value.is_finite() {
            return Err(unsupported_json_float(if value.is_nan() {
                "NaN"
            } else if value.is_sign_positive() {
                "+Inf"
            } else {
                "-Inf"
            }));
        }
        serde_json::ser::Formatter::write_f32(&mut serde_json::ser::CompactFormatter, writer, value)
    }

    fn write_f64<W>(&mut self, writer: &mut W, value: f64) -> std::io::Result<()>
    where
        W: ?Sized + std::io::Write,
    {
        if !value.is_finite() {
            return Err(unsupported_json_float(if value.is_nan() {
                "NaN"
            } else if value.is_sign_positive() {
                "+Inf"
            } else {
                "-Inf"
            }));
        }
        serde_json::ser::Formatter::write_f64(&mut serde_json::ser::CompactFormatter, writer, value)
    }
}
pub(crate) fn go_json_to_raw_value(
    value: &impl Serialize,
) -> Result<Box<RawValue>, serde_json::Error> {
    let json = go_json_to_vec(value)?;
    let json = String::from_utf8(json).expect("JSON output is UTF-8");
    RawValue::from_string(json)
}

pub fn local_address(address: &str) -> Option<SocketAddr> {
    let (host, port) = if let Some(address) = address.strip_prefix('[') {
        address.split_once("]:")?
    } else {
        let (host, port) = address.split_once(':')?;
        if host.contains(':') {
            return None;
        }
        (host, port)
    };
    let ip = host.parse::<IpAddr>().ok()?;
    if !ip.to_canonical().is_loopback() {
        return None;
    }
    let port = port.parse::<i64>().ok()?;
    let port = u16::try_from(port).ok().filter(|port| *port > 0)?;
    Some(SocketAddr::new(ip, port))
}

fn bearer(token: &str) -> Result<MetadataValue<tonic::metadata::Ascii>, Status> {
    if token.len() < 32 {
        return Err(Status::invalid_argument(
            "invalid local module endpoint or token",
        ));
    }
    let mut value: MetadataValue<_> = format!("Bearer {token}")
        .parse()
        .map_err(|_| Status::invalid_argument("invalid module token"))?;
    value.set_sensitive(true);
    Ok(value)
}

#[derive(Clone)]
pub struct Client {
    inner: Arc<Mutex<Option<wire::runtime_client::RuntimeClient<Channel>>>>,
    authorization: MetadataValue<tonic::metadata::Ascii>,
    closed: CancellationToken,
}

impl Client {
    pub fn dial(peer: &Peer) -> Result<Self, Status> {
        let address = local_address(&peer.address)
            .ok_or_else(|| Status::invalid_argument("invalid local module endpoint"))?;
        let authorization = bearer(&peer.token)?;
        let connection = Endpoint::from_shared(format!("http://{address}"))
            .map_err(|_| Status::invalid_argument("invalid local module endpoint"))?
            .connect_timeout(Duration::from_secs(5))
            .connect_lazy();
        let inner = wire::runtime_client::RuntimeClient::new(connection)
            .max_decoding_message_size(MAX_MESSAGE)
            .max_encoding_message_size(MAX_MESSAGE);
        Ok(Self {
            inner: Arc::new(Mutex::new(Some(inner))),
            authorization,
            closed: CancellationToken::new(),
        })
    }

    pub fn close(&self) {
        self.closed.cancel();
        if let Ok(mut inner) = self.inner.lock() {
            inner.take();
        }
    }

    pub async fn call<T: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        payload: T,
    ) -> Result<R, Status> {
        self.call_with_timeout(method, payload, Duration::from_secs(5))
            .await
    }

    pub async fn call_with_context<T: Serialize, R: DeserializeOwned>(
        &self,
        context: &CallContext,
        method: &str,
        payload: T,
    ) -> Result<R, Status> {
        if context.deadline.is_some() {
            self.call_with_caller_context(context, method, payload)
                .await
        } else {
            self.call_with_context_timeout(context, method, payload, Duration::from_secs(5))
                .await
        }
    }

    pub async fn call_with_context_timeout<T: Serialize, R: DeserializeOwned>(
        &self,
        context: &CallContext,
        method: &str,
        payload: T,
        timeout: Duration,
    ) -> Result<R, Status> {
        let now = Instant::now();
        let local_deadline = now.checked_add(timeout);
        let deadline = match (context.deadline, local_deadline) {
            (Some(caller), Some(local)) => Some(caller.min(local)),
            (Some(caller), None) => Some(caller),
            (None, local) => local,
        };
        let request = self.build_request(method, payload, deadline)?;
        tokio::select! {
            biased;
            () = self.closed.cancelled() => Err(Status::unavailable("module client connection is closed")),
            () = context.cancelled() => Err(if context.deadline.is_some_and(|deadline| deadline <= Instant::now()) {
                Status::deadline_exceeded("context deadline exceeded")
            } else {
                Status::cancelled("context canceled")
            }),
            result = self.send_until(request, deadline) => result,
        }
    }

    pub async fn call_with_caller_context<T: Serialize, R: DeserializeOwned>(
        &self,
        context: &CallContext,
        method: &str,
        payload: T,
    ) -> Result<R, Status> {
        let deadline = context
            .deadline
            .or_else(|| Instant::now().checked_add(Duration::from_secs(5)));
        let request = self.build_request(method, payload, deadline)?;
        tokio::select! {
            biased;
            () = self.closed.cancelled() => Err(Status::unavailable("module client connection is closed")),
            () = context.cancelled() => Err(if context.deadline.is_some_and(|deadline| deadline <= Instant::now()) {
                Status::deadline_exceeded("context deadline exceeded")
            } else {
                Status::cancelled("context canceled")
            }),
            result = self.send_until(request, deadline) => result,
        }
    }

    pub async fn call_with_cancellation<T: Serialize, R: DeserializeOwned>(
        &self,
        cancellation: &CancellationToken,
        method: &str,
        payload: T,
    ) -> Result<R, Status> {
        let deadline = Instant::now().checked_add(Duration::from_secs(5));
        let request = self.build_request(method, payload, deadline)?;
        tokio::select! {
            biased;
            () = self.closed.cancelled() => Err(Status::unavailable("module client connection is closed")),
            () = cancellation.cancelled() => Err(Status::cancelled("context canceled")),
            result = self.send_until(request, deadline) => result,
        }
    }

    pub async fn call_with_timeout<T: Serialize, R: DeserializeOwned>(
        &self,
        method: &str,
        payload: T,
        deadline: Duration,
    ) -> Result<R, Status> {
        let rpc_deadline = Instant::now().checked_add(deadline);
        let request = self.build_request(method, payload, rpc_deadline)?;
        tokio::select! {
            biased;
            () = self.closed.cancelled() => Err(Status::unavailable("module client connection is closed")),
            result = self.send_until(request, rpc_deadline) => result,
        }
    }

    fn build_request<T: Serialize>(
        &self,
        method: &str,
        payload: T,
        deadline: Option<Instant>,
    ) -> Result<RpcRequest<Vec<u8>>, Status> {
        let message = Envelope {
            method: method.into(),
            payload: go_json_to_raw_value(&payload)
                .map_err(|error| Status::unknown(error.to_string()))?,
            payload_present: true,
        };
        let mut request = RpcRequest::new(
            go_json_to_vec(&message)
                .map_err(|_| Status::invalid_argument("invalid module envelope"))?,
        );
        request
            .metadata_mut()
            .insert("authorization", self.authorization.clone());
        if let Some(deadline) = deadline {
            request.set_timeout(deadline.saturating_duration_since(Instant::now()));
        }
        Ok(request)
    }

    async fn send_until<R: DeserializeOwned>(
        &self,
        request: RpcRequest<Vec<u8>>,
        deadline: Option<Instant>,
    ) -> Result<R, Status> {
        if let Some(deadline) = deadline {
            tokio::time::timeout_at(
                tokio::time::Instant::from_std(deadline),
                self.send_request(request),
            )
            .await
            .map_err(|_| Status::deadline_exceeded("context deadline exceeded"))?
        } else {
            self.send_request(request).await
        }
    }

    async fn send_request<R: DeserializeOwned>(
        &self,
        request: RpcRequest<Vec<u8>>,
    ) -> Result<R, Status> {
        let mut client = self
            .inner
            .lock()
            .map_err(|_| Status::unavailable("module client connection is closed"))?
            .as_ref()
            .cloned()
            .ok_or_else(|| Status::unavailable("module client connection is closed"))?;
        let result = client.call(request).await?.into_inner();
        serde_json::from_slice(&result).map_err(|error| Status::unknown(error.to_string()))
    }
}
