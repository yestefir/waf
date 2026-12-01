use super::*;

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

    pub(super) fn register(&mut self, method: &str, service: Service) -> Result<(), String> {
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
