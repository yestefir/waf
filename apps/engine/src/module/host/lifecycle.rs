use super::*;

impl Host {
    pub(super) fn configure(&self, value: &serde_json::value::RawValue) -> Result<Value, Status> {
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

    pub(super) async fn start(&self) -> Result<Value, Status> {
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

    pub(super) async fn finish_start(self) -> Result<Value, Status> {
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

    pub(super) async fn stop_with_context(&self, call_context: CallContext) -> Result<(), Status> {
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

    pub(super) async fn dispatch(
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
