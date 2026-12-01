use std::{
    any::Any,
    collections::BTreeMap,
    fmt::Display,
    future::Future,
    io::{self, Write},
    panic::AssertUnwindSafe,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

use futures_util::{FutureExt, future::BoxFuture};
use serde::Serialize;
use serde_json::{Value, json, value::RawValue};
use subtle::ConstantTimeEq;
use tokio::{
    net::TcpListener,
    sync::{mpsc, watch},
};
use tokio_stream::wrappers::TcpListenerStream;
use tokio_util::sync::CancellationToken;
use tonic::{
    Request, Response, Status, service::interceptor::InterceptedService, transport::Server,
};

use super::{
    Bootstrap, CallContext, CancelCallContextOnDrop, Client, Configuration, Envelope, Event,
    MAX_CONCURRENT_CALLS_PER_CONNECTION, MAX_MESSAGE, Manifest, ModuleStatus, PROTOCOL_VERSION,
    Peer, bearer, compatible, go_json_to_raw_value, go_json_to_vec, local_address, resources,
    wire::runtime_server::{Runtime, RuntimeServer},
};

mod builder;
mod lifecycle;
mod run;
use run::*;
pub use run::{run, run_and_exit, run_with_args, wait_for_signal};

type Service = Arc<
    dyn Fn(Box<RawValue>, bool, CallContext) -> BoxFuture<'static, Result<Value, Status>>
        + Send
        + Sync,
>;
type LifecycleHook = Arc<dyn Fn(Host) -> BoxFuture<'static, Result<(), Status>> + Send + Sync>;
type ContextLifecycleHook =
    Arc<dyn Fn(Host, CallContext) -> BoxFuture<'static, Result<(), Status>> + Send + Sync>;
type EventHook = Arc<dyn Fn(Event) -> BoxFuture<'static, Result<(), Status>> + Send + Sync>;
type ContextEventHook =
    Arc<dyn Fn(Event, CallContext) -> BoxFuture<'static, Result<(), Status>> + Send + Sync>;

#[derive(Default)]
pub struct Hooks {
    pub preflight: Option<LifecycleHook>,
    pub start: Option<LifecycleHook>,
    pub stop: Option<LifecycleHook>,
    pub stop_with_context: Option<ContextLifecycleHook>,
    pub event: Option<EventHook>,
    pub event_with_context: Option<ContextEventHook>,
}

pub struct HostBuilder {
    manifest: Manifest,
    directory: PathBuf,
    context: CancellationToken,
    services: BTreeMap<String, Service>,
}

#[derive(Clone)]
pub struct Host(Arc<Inner>);

struct Inner {
    manifest: Manifest,
    services: BTreeMap<String, Service>,
    hooks: Hooks,
    context: CancellationToken,
    failure: CancellationToken,
    failure_reason: Mutex<Option<String>>,
    state: Mutex<State>,
    self_peer: Mutex<Option<super::Peer>>,
    events: mpsc::Sender<Event>,
    inbox: Mutex<Option<mpsc::Receiver<Event>>>,
    stopping: AtomicBool,
    stopped: watch::Sender<Option<Result<(), Status>>>,
}

#[derive(Default)]
struct State {
    peers: Option<BTreeMap<String, Peer>>,
    clients: BTreeMap<String, Client>,
    started: bool,
    ready: bool,
}

impl Host {
    pub fn manifest(&self) -> &Manifest {
        &self.0.manifest
    }

    pub fn context(&self) -> CancellationToken {
        self.0.context.clone()
    }

    async fn preflight(&self) -> Result<(), Status> {
        if let Some(preflight) = &self.0.hooks.preflight {
            preflight(self.clone()).await?;
        }
        Ok(())
    }

    pub fn self_peer(&self) -> Result<super::Peer, Status> {
        self.0
            .self_peer
            .lock()
            .map_err(|_| Status::internal("module identity unavailable"))?
            .clone()
            .ok_or_else(|| Status::failed_precondition("module listener is not bound"))
    }

    fn set_self_peer(&self, address: String, token: String) {
        *self.0.self_peer.lock().expect("module identity") = Some(super::Peer {
            manifest: self.manifest().clone(),
            address,
            token,
        });
    }

    pub fn fail(&self, error: impl Display) {
        let mut reason = self.0.failure_reason.lock().expect("module failure");
        if reason.is_some() {
            return;
        }
        *reason = Some(error.to_string());
        drop(reason);
        {
            let mut state = self.0.state.lock().expect("module state");
            state.ready = false;
        }
        self.0.failure.cancel();
    }

    pub fn service(&self, id: &str) -> Result<Client, Status> {
        if !self.manifest().requires.contains_key(id) && !self.manifest().optional.contains_key(id)
        {
            return Err(Status::unknown(format!("undeclared dependency {id:?}")));
        }
        self.connection(id)?
            .ok_or_else(|| Status::unknown(format!("dependency {id:?} is unavailable")))
    }

    pub fn optional_service(&self, id: &str) -> Result<Option<Client>, Status> {
        if !self.manifest().optional.contains_key(id) {
            return Err(Status::unknown(format!(
                "undeclared optional dependency {id:?}"
            )));
        }
        if self.0.state.lock().expect("module state").peers.is_none() {
            return Err(Status::unknown("module is not configured"));
        }
        self.connection(id)
    }

    fn connection(&self, id: &str) -> Result<Option<Client>, Status> {
        let mut state = self.0.state.lock().expect("module state");
        let Some(peers) = state.peers.as_ref() else {
            return Ok(None);
        };
        if let Some(client) = state.clients.get(id) {
            return Ok(Some(client.clone()));
        }
        let Some(peer) = peers.get(id) else {
            return Ok(None);
        };
        let client = Client::dial(peer)?;
        state.clients.insert(id.into(), client.clone());
        Ok(Some(client))
    }

    pub async fn statuses(&self) -> Result<Vec<ModuleStatus>, Status> {
        self.statuses_with_context(&CallContext::new(CancellationToken::new(), None))
            .await
    }

    pub async fn statuses_with_context(
        &self,
        context: &CallContext,
    ) -> Result<Vec<ModuleStatus>, Status> {
        let ids: Vec<_> = self
            .0
            .state
            .lock()
            .expect("module state")
            .peers
            .as_ref()
            .map(|peers| peers.keys().cloned().collect())
            .unwrap_or_default();
        let mut statuses = Vec::with_capacity(ids.len());
        for id in ids {
            let status = if id == self.manifest().id {
                self.status()
            } else {
                let client = self
                    .connection(&id)?
                    .ok_or_else(|| Status::unavailable("module dependency unavailable"))?;
                client
                    .call_with_context(context, "runtime.status", ())
                    .await?
            };
            statuses.push(status);
        }
        Ok(statuses)
    }

    pub fn emit(&self, name: &str, data: impl Serialize) -> Result<(), Status> {
        if name.is_empty() {
            return Err(Status::unknown("event name is empty"));
        }
        let event = Event {
            name: name.into(),
            source: self.manifest().id.clone(),
            data: go_json_to_raw_value(&data)
                .map_err(|error| Status::unknown(error.to_string()))?,
        };
        if self.0.context.is_cancelled() {
            return Err(Status::cancelled("context canceled"));
        }
        self.0.events.try_send(event).map_err(|error| match error {
            mpsc::error::TrySendError::Full(_) => Status::unknown("event notification queue full"),
            mpsc::error::TrySendError::Closed(_) => Status::cancelled("context canceled"),
        })
    }

    async fn publish(self, mut inbox: mpsc::Receiver<Event>) {
        loop {
            let event = tokio::select! {
                () = self.0.context.cancelled() => return,
                event = inbox.recv() => match event { Some(event) => event, None => return },
            };
            let targets: Vec<_> = self
                .0
                .state
                .lock()
                .expect("module state")
                .peers
                .as_ref()
                .into_iter()
                .flat_map(|peers| peers.values())
                .filter(|peer| {
                    peer.manifest.id != event.source
                        && peer.manifest.subscriptions.contains(&event.name)
                })
                .cloned()
                .collect();
            for peer in targets {
                let id = peer.manifest.id.clone();
                let client = match Client::dial(&peer) {
                    Ok(client) => client,
                    Err(error) => {
                        tracing::info!(event = %event.name, peer = %id, error = %error, "module event delivery failed");
                        continue;
                    }
                };
                let sending = client.call_with_timeout::<_, Value>(
                    "event.deliver",
                    &event,
                    Duration::from_secs(1),
                );
                let result = tokio::select! {
                    biased;
                    () = self.0.context.cancelled() => return,
                    result = sending => result,
                };
                client.close();
                if let Err(error) = result {
                    tracing::info!(event = %event.name, peer = %id, error = %error, "module event delivery failed");
                }
            }
        }
    }

    fn status(&self) -> ModuleStatus {
        ModuleStatus {
            manifest: self.manifest().clone(),
            ready: self.0.state.lock().expect("module state").ready,
        }
    }
}

#[derive(Debug)]
pub struct RunError {
    exit_code: u8,
    message: String,
}
