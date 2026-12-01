use super::*;

pub(super) fn log_handler_panic(panic: &(dyn Any + Send)) {
    let detail = panic
        .downcast_ref::<String>()
        .map(String::as_str)
        .or_else(|| panic.downcast_ref::<&str>().copied())
        .unwrap_or("non-string panic");
    tracing::error!("module handler panic: {detail}");
}

pub(super) fn encode(value: impl Serialize) -> Result<Value, Status> {
    serde_json::to_value(value).map_err(|_| Status::internal("response serialization failed"))
}

pub(super) fn grpc_deadline(request: &Request<Vec<u8>>) -> Result<Option<Instant>, Status> {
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

pub(super) async fn run_with_args_classified(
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

impl RunError {
    pub(super) fn new(exit_code: u8, message: impl Display) -> Self {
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

pub(super) fn write_line(value: &impl Serialize) -> Result<(), Box<dyn std::error::Error>> {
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
