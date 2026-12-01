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

pub use config::{create_config, load_config, load_config_file, load_config_with_defaults};
pub use host::{
    Hooks, Host, HostBuilder, RunError, run, run_and_exit, run_with_args, wait_for_signal,
};

mod manifest;
pub use manifest::{
    compatible, deserialize_go_optional_string_vec, deserialize_go_string_vec,
    must_parse_requirement, parse_requirement, valid_id,
};
mod messages;
use messages::*;
mod go_json;
pub(crate) use go_json::go_json_to_raw_value;
pub use go_json::{go_json_field_eq, go_json_lossy_bytes, go_json_to_vec};
mod client;
pub use client::local_address;
use client::*;

#[derive(Clone)]
pub struct CallContext {
    cancellation: CancellationToken,
    deadline: Option<Instant>,
}

struct CancelCallContextOnDrop(CancellationToken);

mod wire {
    tonic::include_proto!("waf.module.v1");
}

pub const PROTOCOL_VERSION: i64 = 1;
pub const MAX_MESSAGE: usize = 1 << 20;
pub const MAX_CONCURRENT_CALLS_PER_CONNECTION: usize = 64;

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

struct StrictRequirementFields(ModuleRequirement);

struct StrictDependencyFields(DependencyRequirement);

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

#[derive(Clone, Default, Serialize)]
pub struct Peer {
    pub manifest: Manifest,
    pub address: String,
    pub token: String,
}

#[derive(Default, Serialize)]
pub struct Configuration {
    #[serde(skip_serializing_if = "BTreeMap::is_empty")]
    pub peers: BTreeMap<String, Peer>,
}

#[derive(Default, Serialize)]
pub struct Bootstrap {
    pub id: String,
    pub protocol: i64,
    pub address: String,
}

#[derive(Default, Serialize)]
pub struct ModuleStatus {
    pub manifest: Manifest,
    pub ready: bool,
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

#[derive(Serialize)]
pub struct Event {
    pub name: String,
    pub source: String,
    pub data: Box<RawValue>,
}

#[derive(Serialize)]
struct Envelope {
    method: String,
    payload: Box<RawValue>,
    #[serde(skip)]
    payload_present: bool,
}

struct GoJsonFormatter;

#[derive(Clone)]
pub struct Client {
    inner: Arc<Mutex<Option<wire::runtime_client::RuntimeClient<Channel>>>>,
    authorization: MetadataValue<tonic::metadata::Ascii>,
    closed: CancellationToken,
}
