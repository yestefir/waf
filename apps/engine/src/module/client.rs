use super::*;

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

    pub(super) fn cancel(&self) {
        self.cancellation.cancel();
    }

    pub(super) fn new(cancellation: CancellationToken, deadline: Option<Instant>) -> Self {
        Self {
            cancellation,
            deadline,
        }
    }
}

impl Drop for CancelCallContextOnDrop {
    fn drop(&mut self) {
        self.0.cancel();
    }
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

pub(super) fn bearer(token: &str) -> Result<MetadataValue<tonic::metadata::Ascii>, Status> {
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

    pub(super) fn build_request<T: Serialize>(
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

    pub(super) async fn send_until<R: DeserializeOwned>(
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

    pub(super) async fn send_request<R: DeserializeOwned>(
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
