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

impl HostBuilder {
    pub fn new(manifest: Manifest, directory: PathBuf) -> Result<Self, String> {
        Self::with_context(manifest, directory, CancellationToken::new())
    }

    pub fn with_context(
        manifest: Manifest,
        directory: PathBuf,
        context: CancellationToken,
    ) -> Result<Self, String> {
        manifest.validate()?;
        Ok(Self {
            manifest,
            directory,
            context,
            services: BTreeMap::new(),
        })
    }

    pub fn directory(&self) -> &Path {
        &self.directory
    }

    pub fn context(&self) -> CancellationToken {
        self.context.clone()
    }

    pub fn handle<F, Fut, R>(&mut self, method: &str, handler: F) -> Result<(), String>
    where
        F: Fn(Value) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<R, Status>> + Send + 'static,
        R: Serialize + 'static,
    {
        let handler = Arc::new(handler);
        self.register(
            method,
            Arc::new(move |raw, _payload_present, _context| {
                let handler = handler.clone();
                Box::pin(async move {
                    let value = serde_json::from_str::<Value>(raw.get())
                        .map_err(|error| Status::unknown(error.to_string()))?;
                    encode(handler(value).await?)
                })
            }),
        )
    }

    pub fn handle_raw<F, Fut, R>(&mut self, method: &str, handler: F) -> Result<(), String>
    where
        F: Fn(Box<RawValue>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<R, Status>> + Send + 'static,
        R: Serialize + 'static,
    {
        let handler = Arc::new(handler);
        self.register(
            method,
            Arc::new(move |raw, _payload_present, _context| {
                let handler = handler.clone();
                Box::pin(async move { encode(handler(raw).await?) })
            }),
        )
    }

    pub fn handle_raw_with_presence<F, Fut, R>(
        &mut self,
        method: &str,
        handler: F,
    ) -> Result<(), String>
    where
        F: Fn(Box<RawValue>, bool) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<R, Status>> + Send + 'static,
        R: Serialize + 'static,
    {
        let handler = Arc::new(handler);
        self.register(
            method,
            Arc::new(move |raw, payload_present, _context| {
                let handler = handler.clone();
                Box::pin(async move { encode(handler(raw, payload_present).await?) })
            }),
        )
    }

    pub fn handle_with_context<F, Fut, R>(&mut self, method: &str, handler: F) -> Result<(), String>
    where
        F: Fn(CallContext, Value) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<R, Status>> + Send + 'static,
        R: Serialize + 'static,
    {
        let handler = Arc::new(handler);
        self.register(
            method,
            Arc::new(move |raw, _payload_present, context| {
                let handler = handler.clone();
                Box::pin(async move {
                    let value = serde_json::from_str::<Value>(raw.get())
                        .map_err(|error| Status::unknown(error.to_string()))?;
                    encode(handler(context, value).await?)
                })
            }),
        )
    }

    pub fn handle_with_context_presence<F, Fut, R>(
        &mut self,
        method: &str,
        handler: F,
    ) -> Result<(), String>
    where
        F: Fn(CallContext, Value, bool) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<R, Status>> + Send + 'static,
        R: Serialize + 'static,
    {
        let handler = Arc::new(handler);
        self.register(
            method,
            Arc::new(move |raw, payload_present, context| {
                let handler = handler.clone();
                Box::pin(async move {
                    let value = serde_json::from_str::<Value>(raw.get())
                        .map_err(|error| Status::unknown(error.to_string()))?;
                    encode(handler(context, value, payload_present).await?)
                })
            }),
        )
    }

    pub fn handle_raw_with_context<F, Fut, R>(
        &mut self,
        method: &str,
        handler: F,
    ) -> Result<(), String>
    where
        F: Fn(CallContext, Box<RawValue>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<R, Status>> + Send + 'static,
        R: Serialize + 'static,
    {
        let handler = Arc::new(handler);
        self.register(
            method,
            Arc::new(move |raw, _payload_present, context| {
                let handler = handler.clone();
                Box::pin(async move { encode(handler(context, raw).await?) })
            }),
        )
    }

    pub fn handle_raw_with_context_presence<F, Fut, R>(
        &mut self,
        method: &str,
        handler: F,
    ) -> Result<(), String>
    where
        F: Fn(CallContext, Box<RawValue>, bool) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = Result<R, Status>> + Send + 'static,
        R: Serialize + 'static,
    {
        let handler = Arc::new(handler);
        self.register(
            method,
            Arc::new(move |raw, payload_present, context| {
                let handler = handler.clone();
                Box::pin(async move { encode(handler(context, raw, payload_present).await?) })
            }),
        )
    }

    fn register(&mut self, method: &str, service: Service) -> Result<(), String> {
        if method.is_empty() || method.starts_with("runtime.") || method == "event.deliver" {
            return Err(format!("invalid service method {method:?}"));
        }
        if self.services.contains_key(method) {
            return Err(format!("duplicate service method {method:?}"));
        }
        self.services.insert(method.into(), service);
        Ok(())
    }

    pub fn build(self, hooks: Hooks) -> Host {
        let (events, inbox) = mpsc::channel(256);
        let (stopped, _) = watch::channel(None);
        Host(Arc::new(Inner {
            manifest: self.manifest,
            services: self.services,
            hooks,
            context: self.context,
            failure: CancellationToken::new(),
            failure_reason: Mutex::new(None),
            state: Mutex::default(),
            self_peer: Mutex::new(None),
            events,
            inbox: Mutex::new(Some(inbox)),
            stopping: AtomicBool::new(false),
            stopped,
        }))
    }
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

    fn configure(&self, value: &serde_json::value::RawValue) -> Result<Value, Status> {
        let config = serde_json::from_str::<Option<Configuration>>(value.get())
            .map_err(|_| Status::invalid_argument("invalid configuration"))?
            .unwrap_or_default();
        let mut state = self.0.state.lock().expect("module state");
        if state.peers.is_some() || state.started {
            return Err(Status::failed_precondition("already configured"));
        }
        for (id, peer) in &config.peers {
            if id != &peer.manifest.id
                || local_address(&peer.address).is_none()
                || peer.token.len() < 32
            {
                return Err(Status::invalid_argument("invalid peer"));
            }
            peer.manifest.validate().map_err(Status::invalid_argument)?;
        }
        for (id, requirement) in &self.manifest().requires {
            if config
                .peers
                .get(id)
                .is_none_or(|peer| !compatible(&peer.manifest.version, requirement))
            {
                return Err(Status::failed_precondition(format!(
                    "dependency {id} is missing or incompatible"
                )));
            }
        }
        for (id, requirement) in &self.manifest().optional {
            if config
                .peers
                .get(id)
                .is_some_and(|peer| !compatible(&peer.manifest.version, requirement))
            {
                return Err(Status::failed_precondition(format!(
                    "optional dependency {id} is incompatible"
                )));
            }
        }
        state.peers = Some(config.peers);
        Ok(json!({}))
    }

    async fn start(&self) -> Result<Value, Status> {
        {
            let mut state = self.0.state.lock().expect("module state");
            if state.peers.is_none() || state.started {
                return Err(Status::failed_precondition(
                    "not configured or already started",
                ));
            }
            state.started = true;
        }
        tokio::spawn(self.clone().finish_start())
            .await
            .map_err(|error| {
                if error.is_panic() {
                    log_handler_panic(&*error.into_panic());
                }
                Status::internal("module handler failed")
            })?
    }

    async fn finish_start(self) -> Result<Value, Status> {
        if let Some(start) = &self.0.hooks.start {
            start(self.clone()).await?;
        }
        {
            let mut state = self.0.state.lock().expect("module state");
            if self.0.context.is_cancelled() {
                return Err(Status::cancelled("context canceled"));
            }
            state.ready = true;
        }
        if let Some(inbox) = self.0.inbox.lock().expect("module events").take() {
            tokio::spawn(self.clone().publish(inbox));
        }
        Ok(json!({}))
    }

    pub async fn stop(&self) -> Result<(), Status> {
        let context = CallContext::new(
            CancellationToken::new(),
            Instant::now().checked_add(Duration::from_secs(5)),
        );
        self.stop_with_context(context).await
    }

    async fn stop_with_context(&self, call_context: CallContext) -> Result<(), Status> {
        if !self.0.stopping.swap(true, Ordering::AcqRel) {
            let host = self.clone();
            {
                let mut state = host.0.state.lock().expect("module state");
                state.ready = false;
                host.0.context.cancel();
            }
            tokio::spawn(async move {
                let result = if let Some(stop) = &host.0.hooks.stop_with_context {
                    let timer = call_context.deadline().map(|deadline| {
                        let context = call_context.clone();
                        tokio::spawn(async move {
                            tokio::time::sleep_until(deadline.into()).await;
                            context.cancel();
                        })
                    });
                    let result =
                        AssertUnwindSafe(async { stop(host.clone(), call_context.clone()).await })
                            .catch_unwind()
                            .await
                            .unwrap_or_else(|panic| {
                                log_handler_panic(&*panic);
                                Err(Status::internal("module handler failed"))
                            });
                    if let Some(timer) = timer {
                        timer.abort();
                    }
                    result
                } else if let Some(stop) = &host.0.hooks.stop {
                    let work = AssertUnwindSafe(async { stop(host.clone()).await }).catch_unwind();
                    let timeout = call_context
                        .deadline()
                        .map(|deadline| deadline.saturating_duration_since(Instant::now()))
                        .unwrap_or(Duration::from_secs(5));
                    match tokio::time::timeout(timeout, work).await {
                        Ok(Ok(result)) => result,
                        Ok(Err(panic)) => {
                            log_handler_panic(&*panic);
                            Err(Status::internal("module handler failed"))
                        }
                        Err(_) => Err(Status::deadline_exceeded("context deadline exceeded")),
                    }
                } else {
                    Ok(())
                };
                let state = host.0.state.lock().expect("module state");
                for client in state.clients.values() {
                    client.close();
                }
                host.0.stopped.send_replace(Some(result));
            });
        }
        let mut stopped = self.0.stopped.subscribe();
        let result = stopped
            .wait_for(Option::is_some)
            .await
            .map_err(|_| Status::internal("module stop interrupted"))?;
        result.as_ref().expect("stop result").clone()
    }

    async fn dispatch(
        &self,
        message: Envelope,
        call_context: CallContext,
    ) -> Result<Value, Status> {
        match message.method.as_str() {
            "runtime.configure" => {
                if !message.payload_present {
                    return Err(Status::invalid_argument("invalid configuration"));
                }
                return self.configure(&message.payload);
            }
            "runtime.start" => return self.start().await,
            "runtime.status" => return encode(self.status()),
            "runtime.resources" => return encode(resources::process_resources()),
            "runtime.stop" => {
                self.stop_with_context(call_context).await?;
                return Ok(json!({}));
            }
            _ => {}
        }
        if !self.0.state.lock().expect("module state").ready {
            return Err(Status::unavailable("module is not ready"));
        }
        if message.method == "event.deliver" {
            if !message.payload_present {
                return Err(Status::invalid_argument("invalid event"));
            }
            let event = serde_json::from_str::<Option<Event>>(message.payload.get())
                .map_err(|_| Status::invalid_argument("invalid event"))?;
            let event = event.unwrap_or_default();
            if self.0.hooks.event_with_context.is_none() && self.0.hooks.event.is_none() {
                return Err(Status::unimplemented("no event handler"));
            }
            if !self.manifest().subscriptions.contains(&event.name) {
                return Err(Status::invalid_argument("event not subscribed"));
            }
            if let Some(callback) = &self.0.hooks.event_with_context {
                callback(event, call_context).await?;
            } else if let Some(callback) = &self.0.hooks.event {
                callback(event).await?;
            }
            return Ok(json!({}));
        }
        let service = self
            .0
            .services
            .get(&message.method)
            .ok_or_else(|| Status::unimplemented("unknown service method"))?;
        service(message.payload, message.payload_present, call_context).await
    }

    pub async fn serve(
        &self,
        listener: TcpListener,
        token: &str,
        shutdown: CancellationToken,
    ) -> Result<(), Box<dyn std::error::Error>> {
        if local_address(&listener.local_addr()?.to_string()).is_none() || token.len() < 32 {
            return Err("runtime requires loopback listener and a per-process token".into());
        }
        let expected = bearer(token)?;
        let authenticate = move |request: Request<()>| {
            let mut supplied = request.metadata().get_all("authorization").iter();
            if supplied.next().is_some_and(|value| {
                bool::from(value.as_encoded_bytes().ct_eq(expected.as_encoded_bytes()))
            }) && supplied.next().is_none()
            {
                Ok(request)
            } else {
                Err(Status::unauthenticated("module authentication required"))
            }
        };
        let service = RuntimeServer::new(self.clone())
            .max_decoding_message_size(MAX_MESSAGE)
            .max_encoding_message_size(MAX_MESSAGE);
        let mut server = Box::pin(
            Server::builder()
                .concurrency_limit_per_connection(MAX_CONCURRENT_CALLS_PER_CONNECTION)
                .load_shed(true)
                .add_service(InterceptedService::new(service, authenticate))
                .serve_with_incoming(TcpListenerStream::new(listener)),
        );
        let (result, failed) = tokio::select! {
            result = &mut server => (result, false),
            () = shutdown.cancelled() => (Ok(()), false),
            () = self.0.failure.cancelled() => (Ok(()), true),
        };
        drop(server);
        let stop_context = CallContext::new(
            CancellationToken::new(),
            Instant::now().checked_add(Duration::from_secs(5)),
        );
        let stop = self.stop_with_context(stop_context).await;
        result?;
        if failed {
            let message = self
                .0
                .failure_reason
                .lock()
                .expect("module failure")
                .clone()
                .unwrap_or_else(|| "module reported a runtime failure".into());
            return Err(io::Error::other(message).into());
        }
        stop?;
        Ok(())
    }
}

#[tonic::async_trait]
impl Runtime for Host {
    async fn call(&self, request: Request<Vec<u8>>) -> Result<Response<Vec<u8>>, Status> {
        let cancellation = CancellationToken::new();
        let call_context = CallContext::new(cancellation.clone(), grpc_deadline(&request)?);
        let _cancel_context = CancelCallContextOnDrop(cancellation);
        let message = serde_json::from_slice::<Option<Envelope>>(&request.into_inner())
            .map_err(|_| Status::invalid_argument("invalid API envelope"))?
            .unwrap_or_default();
        let response = AssertUnwindSafe(self.dispatch(message, call_context))
            .catch_unwind()
            .await
            .map_err(|panic| {
                log_handler_panic(&*panic);
                Status::internal("module handler failed")
            })??;
        let data = go_json_to_vec(&response)
            .map_err(|_| Status::internal("response serialization failed"))?;
        Ok(Response::new(data))
    }
}

fn log_handler_panic(panic: &(dyn Any + Send)) {
    let detail = panic
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| panic.downcast_ref::<&str>().copied())
        .unwrap_or("non-string panic");
    tracing::error!("module handler panic: {detail}");
}

fn encode(value: impl Serialize) -> Result<Value, Status> {
    serde_json::to_value(value).map_err(|_| Status::internal("response serialization failed"))
}

fn grpc_deadline(request: &Request<Vec<u8>>) -> Result<Option<Instant>, Status> {
    let Some(timeout) = request.metadata().get("grpc-timeout") else {
        return Ok(None);
    };
    let bytes = timeout.as_bytes();
    let value = String::from_utf8_lossy(bytes);
    let malformed = |reason: String| Status::internal(format!("malformed grpc-timeout: {reason}"));
    if bytes.len() < 2 {
        return Err(malformed(format!(
            "transport: timeout string is too short: {value:?}"
        )));
    }
    if bytes.len() > 9 {
        return Err(malformed(format!(
            "transport: timeout string is too long: {value:?}"
        )));
    }
    let unit = bytes[bytes.len() - 1];
    let nanos_per_unit: i64 = match unit {
        b'H' => 3_600_000_000_000,
        b'M' => 60_000_000_000,
        b'S' => 1_000_000_000,
        b'm' => 1_000_000,
        b'u' => 1_000,
        b'n' => 1,
        _ => {
            return Err(malformed(format!(
                "transport: timeout unit is not recognized: {value:?}"
            )));
        }
    };
    let number = &value[..value.len() - 1];
    let parsed_number = number.strip_prefix('+').unwrap_or(number);
    if parsed_number.is_empty() || !parsed_number.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(malformed(format!(
            "strconv.ParseUint: parsing {number:?}: invalid syntax"
        )));
    }
    let number_value = parsed_number.parse::<u64>().map_err(|_| {
        malformed(format!(
            "strconv.ParseUint: parsing {number:?}: value out of range"
        ))
    })?;
    let max_hours = i64::MAX as u64 / 3_600_000_000_000;
    let nanos = if unit == b'H' && number_value > max_hours {
        i64::MAX
    } else {
        (number_value as i64).wrapping_mul(nanos_per_unit)
    };
    let now = Instant::now();
    if nanos <= 0 {
        return Ok(Some(now));
    }
    Ok(now.checked_add(Duration::from_nanos(nanos as u64)))
}

pub async fn run(
    manifest: Manifest,
    setup: impl FnOnce(&mut HostBuilder) -> Result<Hooks, Box<dyn std::error::Error>>,
) -> Result<(), RunError> {
    run_with_args_classified(manifest, std::env::args_os().skip(1), setup).await
}

pub async fn run_with_args(
    manifest: Manifest,
    args: impl Iterator<Item = std::ffi::OsString>,
    setup: impl FnOnce(&mut HostBuilder) -> Result<Hooks, Box<dyn std::error::Error>>,
) -> Result<(), Box<dyn std::error::Error>> {
    run_with_args_classified(manifest, args, setup)
        .await
        .map_err(|error| Box::new(error) as Box<dyn std::error::Error>)
}

async fn run_with_args_classified(
    manifest: Manifest,
    mut args: impl Iterator<Item = std::ffi::OsString>,
    setup: impl FnOnce(&mut HostBuilder) -> Result<Hooks, Box<dyn std::error::Error>>,
) -> Result<(), RunError> {
    manifest
        .validate()
        .map_err(|error| RunError::new(1, error))?;
    if let Some(arg) = args.next() {
        if arg != "--waf-describe" || args.next().is_some() {
            return Err(RunError::new(
                2,
                "modules are started by waf-core; use --waf-describe for metadata",
            ));
        }
        return write_line(&manifest).map_err(|error| RunError::new(1, error));
    }
    let token = std::env::var("WAF_MODULE_TOKEN")
        .map_err(|_| RunError::new(2, "module must be launched by the core"))?;
    let directory = std::env::var_os("WAF_MODULE_DIR")
        .map(PathBuf::from)
        .filter(|dir| dir.is_absolute())
        .ok_or_else(|| RunError::new(2, "module must be launched by the core"))?;
    if token.len() < 32 {
        return Err(RunError::new(2, "module must be launched by the core"));
    }
    bearer(&token).map_err(|error| RunError::new(1, error))?;
    let shutdown = CancellationToken::new();
    let signal = shutdown.clone();
    let watcher = tokio::spawn(async move {
        wait_for_signal().await;
        signal.cancel();
    });
    let result = async {
        let mut builder = HostBuilder::with_context(manifest, directory, shutdown.clone())?;
        let hooks = setup(&mut builder)?;
        let host = builder.build(hooks);
        host.preflight().await?;
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        host.set_self_peer(listener.local_addr()?.to_string(), token.clone());
        write_line(&Bootstrap {
            id: host.manifest().id.clone(),
            protocol: PROTOCOL_VERSION,
            address: listener.local_addr()?.to_string(),
        })?;
        host.serve(listener, &token, shutdown).await
    }
    .await;
    watcher.abort();
    result.map_err(|error| RunError::new(1, error))
}

#[derive(Debug)]
pub struct RunError {
    exit_code: u8,
    message: String,
}

impl RunError {
    fn new(exit_code: u8, message: impl Display) -> Self {
        Self {
            exit_code,
            message: message.to_string(),
        }
    }

    pub fn exit_code(&self) -> ExitCode {
        ExitCode::from(self.exit_code)
    }
}

impl Display for RunError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl std::error::Error for RunError {}

pub async fn run_and_exit(run: impl Future<Output = Result<(), RunError>>) -> ExitCode {
    match run.await {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("Error: {error}");
            error.exit_code()
        }
    }
}

fn write_line(value: &impl Serialize) -> Result<(), Box<dyn std::error::Error>> {
    let mut output = io::stdout().lock();
    output.write_all(&go_json_to_vec(value)?)?;
    output.write_all(b"\n")?;
    output.flush()?;
    Ok(())
}

pub async fn wait_for_signal() {
    #[cfg(windows)]
    if let Ok(mut interrupt) = tokio::signal::windows::ctrl_break() {
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = interrupt.recv() => {} }
        return;
    }
    #[cfg(unix)]
    if let Ok(mut terminate) =
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
    {
        tokio::select! { _ = tokio::signal::ctrl_c() => {}, _ = terminate.recv() => {} }
        return;
    }
    let _ = tokio::signal::ctrl_c().await;
}
