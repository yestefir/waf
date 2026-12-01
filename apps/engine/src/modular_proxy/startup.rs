use super::*;

pub async fn run(args: impl Iterator<Item = OsString>) -> Result<(), Box<dyn Error>> {
    let mut manifest = Manifest::new("proxy", "1.5.0");
    manifest.description = "Streaming HTTP/WebSocket proxy with modular request inspection".into();
    manifest.capabilities = vec!["http.proxy".into()];
    manifest.requires = SERVICES
        .into_iter()
        .map(|(id, version)| (id.into(), version.into()))
        .collect();
    manifest
        .optional
        .insert("maintenance".into(), "^1.2.0".into());
    manifest
        .optional
        .insert("challenge".into(), "^1.2.0".into());
    manifest.optional.insert("crawler".into(), "^1.1.0".into());
    manifest
        .optional
        .insert("reputation".into(), "^1.0.0".into());
    manifest.optional.insert("identity".into(), "^1.1.0".into());
    manifest.optional.insert("events".into(), "^1.0.0".into());
    manifest.optional.insert("postgres".into(), "^1.0.0".into());
    let mut dependencies: Vec<_> = SERVICES
        .into_iter()
        .map(|(module, version)| {
            json!({
                "module": module, "required": true, "version": version,
                "active_when_missing": false, "fallback_behavior": "abort",
            })
        })
        .collect();
    dependencies.push(json!({
        "module": "maintenance", "required": false, "version": "^1.2.0",
        "active_when_missing": true, "fallback_behavior": "bypass_maintenance",
        "capabilities_used": ["maintenance.check"],
    }));
    dependencies.push(json!({
        "module": "challenge", "required": false, "version": "^1.2.0",
        "active_when_missing": true, "fallback_behavior": "bypass_challenge",
        "capabilities_used": ["challenge.check", "challenge.observe"],
    }));
    dependencies.push(json!({
        "module": "crawler", "required": false, "version": "^1.1.0",
        "active_when_missing": true, "fallback_behavior": "no_bot_verification",
        "capabilities_used": ["crawler.verify"],
    }));
    dependencies.push(json!({
        "module": "reputation", "required": false, "version": "^1.0.0",
        "active_when_missing": true, "fallback_behavior": "omit_reputation",
        "capabilities_used": ["reputation.score", "reputation.strike"],
    }));
    for (module, version, capability, fallback) in [
        (
            "identity",
            "^1.1.0",
            "identity.assert",
            "omit_identity_assertion",
        ),
        ("events", "^1.0.0", "events.add", "local_event_store"),
        (
            "postgres",
            "^1.0.0",
            "postgres.events.add",
            "local_database",
        ),
    ] {
        dependencies.push(json!({
            "module":module,"required":false,"version":version,
            "active_when_missing":true,"fallback_behavior":fallback,
            "capabilities_used":[capability],
        }));
    }
    manifest.requirements = Some(json!({
        "module": "proxy", "name": "Traffic Proxy", "provides": manifest.capabilities,
        "dependencies": dependencies,
        "emits": ["request.blocked"], "consumers": [],
    }));
    module::run_with_args(manifest, args, |builder| {
        let mut config: ModuleConfig = module::load_config(builder.directory())?;
        let (timeout, timeouts) = config.normalize(builder.directory())?;
        let crawler_timeout = config
            .crawler_timeout
            .as_deref()
            .map_or(Ok(timeout.max(Duration::from_secs(2))), |value| {
                parse_duration(value).ok_or("invalid crawler_timeout")
            })?;
        let bots = config.bots;
        let admin_token = config
            .admin_token_env
            .as_deref()
            .and_then(|name| std::env::var(name).ok())
            .filter(|token| !token.is_empty());
        let metrics_listen = config.config.metrics_listen.clone();
        let config = Arc::new(Mutex::new(Some(config.config)));
        let task = Arc::new(Mutex::new(None::<tokio::task::JoinHandle<()>>));
        let start_task = task.clone();
        Ok(Hooks {
            start: Some(Arc::new(move |host| {
                let (config, task, admin_token, metrics_listen) = (
                    config.clone(),
                    start_task.clone(),
                    admin_token.clone(),
                    metrics_listen.clone(),
                );
                Box::pin(async move {
                    let clients =
                        Arc::new(Clients::connect(&host, timeout, crawler_timeout, bots).await?);
                    let mut config = config
                        .lock()
                        .await
                        .take()
                        .ok_or_else(|| Status::failed_precondition("proxy already started"))?;
                    if config.identity.enabled && clients.identity.is_none() {
                        return Err(Status::failed_precondition(
                            "identity.enabled requires the identity module",
                        ));
                    }
                    for (name, enabled, present) in [
                        (
                            "maintenance",
                            config.maintenance.enabled(),
                            clients.maintenance.is_some(),
                        ),
                        (
                            "challenge",
                            config.challenge.enabled(),
                            clients.challenge.is_some(),
                        ),
                        (
                            "crawler",
                            config.crawler.enabled(),
                            clients.crawler.is_some(),
                        ),
                        (
                            "reputation",
                            config.reputation.enabled,
                            clients.reputation.is_some(),
                        ),
                    ] {
                        if enabled && !present {
                            return Err(Status::failed_precondition(format!(
                                "{name} is enabled in proxy config but its module is missing"
                            )));
                        }
                    }
                    if clients.maintenance.is_some() && config.maintenance.enabled() {
                        return Err(Status::unknown(
                            "configure maintenance in the module or the proxy",
                        ));
                    }
                    if clients.challenge.is_some() && config.challenge.enabled() {
                        return Err(Status::unknown(
                            "configure challenge in the module or the proxy",
                        ));
                    }
                    config.limits.max_header_bytes = clients.max_header_bytes;
                    if clients.crawler.is_some() && config.crawler.enabled() {
                        return Err(Status::unknown(
                            "configure crawler in the module or the proxy",
                        ));
                    }
                    if clients.reputation.is_some() && config.reputation.enabled {
                        return Err(Status::unknown(
                            "configure reputation in the module or the proxy",
                        ));
                    }
                    let (ready, started) = oneshot::channel();
                    let ready = Arc::new(std::sync::Mutex::new(Some(ready)));
                    let startup = ready.clone();
                    let stop = host.context();
                    if stop.is_cancelled() {
                        return Err(Status::unavailable("proxy stopping"));
                    }
                    let serving = Serving {
                        clients,
                        stop,
                        ready,
                        host: host.clone(),
                        admin_token,
                        timeouts,
                        metrics_listen,
                        status_timeout: timeout,
                    };
                    *task.lock().await = Some(tokio::spawn(async move {
                        if let Err(error) = crate::serve(config, None, false, Some(serving)).await {
                            tracing::error!(%error, "proxy failed");
                            let startup_sender = startup
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner)
                                .take();
                            if let Some(startup_sender) = startup_sender {
                                let _ = startup_sender.send(Err(error.to_string()));
                            } else {
                                host.fail(error);
                            }
                        }
                    }));
                    started
                        .await
                        .map_err(|_| Status::unknown("proxy failed to start"))?
                        .map_err(Status::unknown)
                })
            })),
            stop_with_context: Some(Arc::new(move |_, context| {
                let task = task.clone();
                Box::pin(async move {
                    if let Some(mut task) = task.lock().await.take() {
                        tokio::select! {
                            biased;
                            result = &mut task => {
                                result.map_err(|_| Status::internal("proxy task failed"))?;
                            }
                            () = context.cancelled() => {
                                task.abort();
                                let _ = task.await;
                                return Err(if context.deadline().is_some_and(|deadline| deadline <= std::time::Instant::now()) {
                                    Status::deadline_exceeded("context deadline exceeded")
                                } else {
                                    Status::cancelled("context canceled")
                                });
                            }
                        }
                    }
                    Ok(())
                })
            })),
            ..Hooks::default()
        })
    })
    .await
}
