use super::*;

impl Database {
    pub fn start(options: ConnectionOptions, cfg: &config::Postgres) -> (Arc<Self>, Writer) {
        let ping_timeout = options.ping_timeout;
        let max_lifetime_negative = options.max_lifetime_negative;
        let max_lifetime_jitter = options.max_lifetime_jitter;
        let max_lifetime_jitter_negative = options.max_lifetime_jitter_negative;
        let max_connections = options.max_connections;
        let min_idle_connections = options.min_idle_connections;
        let health_check_period = options.health_check_period;
        let migrations = MigrationSettings::from_config(cfg);
        let pool = PgPoolOptions::new()
            .max_connections(options.max_connections)
            .min_connections(options.min_connections)
            .max_lifetime(options.max_lifetime)
            .max_lifetime_negative(max_lifetime_negative)
            .max_lifetime_jitter(max_lifetime_jitter)
            .max_lifetime_jitter_negative(max_lifetime_jitter_negative)
            .maintenance_interval(health_check_period)
            .idle_timeout(options.idle_timeout)
            .idle_timeout_negative(options.idle_timeout_negative)
            .test_before_acquire(false)
            .before_acquire(move |connection, metadata| {
                Box::pin(async move {
                    if metadata.idle_for <= Duration::from_secs(1) {
                        return Ok(true);
                    }
                    let ping = sqlx::Connection::ping(connection);
                    let healthy = match ping_timeout {
                        Some(timeout) => time::timeout(timeout, ping)
                            .await
                            .is_ok_and(|result| result.is_ok()),
                        None => ping.await.is_ok(),
                    };
                    Ok(healthy)
                })
            })
            .connect_lazy_with(options.options);
        let (queue, rx) = mpsc::channel(8192);
        let (startup_tx, startup_rx) = oneshot::channel();
        let db = Arc::new(Self {
            pool,
            max_connections,
            min_idle_connections,
            health_check_period,
            migrations: migrations.clone(),
            queue,
            pending_requests: AtomicU64::new(0),
            migrated: AtomicBool::new(false),
            counters: Counters::default(),
            visitors: visitors::Pending::default(),
        });
        let stop = CancellationToken::new();
        let task = tokio::spawn(db.clone().run(
            rx,
            stop.clone(),
            cfg.retention_days,
            purge_interval(cfg.purge_interval_minutes),
            cfg.migrations_run,
            migrations,
            startup_tx,
        ));
        (
            db,
            Writer {
                stop,
                task,
                startup: Some(startup_rx),
            },
        )
    }

    pub async fn ready(&self) -> bool {
        self.ping().await
    }

    pub async fn ping(&self) -> bool {
        self.ping_result().await.is_ok()
    }

    pub async fn ping_result(&self) -> Result<(), sqlx::Error> {
        let mut connection = self.pool.acquire().await?;
        sqlx::Connection::ping(&mut *connection).await
    }

    pub(super) async fn run(
        self: Arc<Self>,
        mut queue: mpsc::Receiver<Arc<Event>>,
        stop: CancellationToken,
        retention_days: i64,
        purge_interval: Duration,
        migrations_run: bool,
        migrations: MigrationSettings,
        startup: oneshot::Sender<Result<(), String>>,
    ) {
        let startup_result = tokio::select! {
            biased;
            () = stop.cancelled() => {
                let _ = startup.send(Err("PostgreSQL startup cancelled".to_owned()));
                return;
            }
            result = time::timeout(Duration::from_secs(10), self.ping_result()) => match result {
                Ok(Ok(())) => Ok(()),
                Ok(Err(error)) => Err(error.to_string()),
                Err(_) => Err("PostgreSQL connection timed out".to_owned()),
            }
        };
        if let Err(error) = startup_result {
            let _ = startup.send(Err(error));
            return;
        }
        let startup_result =
            match time::timeout(migrations.timeout, self.prepare_schema(migrations_run)).await {
                Ok(Ok(())) => Ok(()),
                Ok(Err(error)) => Err(error.to_string()),
                Err(_) => Err("PostgreSQL migration timed out".to_owned()),
            };
        if let Err(error) = startup_result {
            let _ = startup.send(Err(error));
            return;
        }
        self.migrated.store(true, Relaxed);
        let _ = startup.send(Ok(()));

        let mut batch = Vec::with_capacity(BATCH_SIZE);
        let mut visitors = None;
        let mut flush = time::interval(Duration::from_secs(1));
        let mut purge = time::interval(purge_interval);
        let mut health = time::interval(self.health_check_period);
        flush.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        purge.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        health.set_missed_tick_behavior(time::MissedTickBehavior::Delay);
        flush.tick().await;
        loop {
            tokio::select! {
                biased;
                () = stop.cancelled() => {
                    queue.close();
                    while let Some(event) = queue.recv().await {
                        if batch.len() == BATCH_SIZE && !self.flush(&mut batch, true).await {
                            self.counters.dropped.fetch_add(1, Relaxed);
                            while queue.recv().await.is_some() {
                                self.counters.dropped.fetch_add(1, Relaxed);
                            }
                            break;
                        }
                        batch.push(event);
                    }
                    self.flush(&mut batch, true).await;
                    while self.visitors.flush(&self.pool, &mut visitors).await {}
                    let lost = self.pending_requests.swap(0, Relaxed);
                    self.counters.request_dropped.fetch_add(lost, Relaxed);
                    return;
                }
                _ = flush.tick() => {
                    let _ = self.flush(&mut batch, false).await;
                    self.visitors.flush(&self.pool, &mut visitors).await;
                },
                _ = purge.tick() => {
                    match time::timeout(RETENTION_TIMEOUT, self.purge(retention_days)).await {
                        Ok(Ok(())) => {}
                        Ok(Err(err)) => tracing::warn!(%err, "PostgreSQL event retention failed"),
                        Err(_) => tracing::warn!("PostgreSQL event retention timed out"),
                    }
                }
                _ = health.tick() => self.fill_min_idle().await,
                event = queue.recv(), if batch.len() < BATCH_SIZE => {
                    let Some(event) = event else { return };
                    batch.push(event);
                    if batch.len() == BATCH_SIZE {
                        let _ = self.flush(&mut batch, false).await;
                    }
                }
            }
        }
    }

    pub(super) async fn fill_min_idle(&self) {
        let mut held = Vec::new();
        while let Some(connection) = self.pool.try_acquire() {
            held.push(connection);
        }
        let target = (self.min_idle_connections as usize).saturating_sub(held.len());
        let capacity = (self.max_connections - self.pool.size()) as usize;
        let to_create = target.min(capacity);
        let mut opened = Vec::with_capacity(to_create);
        for _ in 0..to_create {
            match self.pool.acquire().await {
                Ok(connection) => opened.push(connection),
                Err(error) => {
                    tracing::warn!(%error, "PostgreSQL minimum idle connections refill failed");
                    break;
                }
            }
        }
        drop(opened);
        drop(held);
    }

    pub(super) async fn flush(&self, batch: &mut Vec<Arc<Event>>, final_flush: bool) -> bool {
        let mut events_written = true;
        if !batch.is_empty() {
            let mut last_error = None;
            for attempt in 1..=FLUSH_ATTEMPTS {
                let result = time::timeout(FLUSH_TIMEOUT, self.flush_batch(batch))
                    .await
                    .unwrap_or(Err(sqlx::Error::PoolTimedOut));
                match result {
                    Ok(()) => {
                        self.counters.written.fetch_add(batch.len() as u64, Relaxed);
                        last_error = None;
                        break;
                    }
                    Err(error) => {
                        self.counters.write_errors.fetch_add(1, Relaxed);
                        last_error = Some(error);
                        if attempt < FLUSH_ATTEMPTS {
                            time::sleep(Duration::from_millis(attempt as u64 * 100)).await;
                        }
                    }
                }
            }
            if let Some(error) = last_error {
                tracing::warn!(%error, count = batch.len(), attempts = FLUSH_ATTEMPTS, "PostgreSQL event batch failed");
                events_written = false;
                if final_flush {
                    self.counters.dropped.fetch_add(batch.len() as u64, Relaxed);
                    batch.clear();
                }
            } else {
                batch.clear();
            }
        }

        let requests = self.pending_requests.swap(0, Relaxed);
        if requests == 0 {
            return events_written;
        }
        let deadline = time::Instant::now() + FLUSH_TIMEOUT;
        let mut last_error = None;
        for attempt in 1..=FLUSH_ATTEMPTS {
            let result = time::timeout_at(
                deadline,
                sqlx::query(
                    "UPDATE waf_request_stats SET total_requests = total_requests + $1,
                     updated_at = now() WHERE id",
                )
                .bind(requests as i64)
                .execute(&self.pool),
            )
            .await
            .unwrap_or(Err(sqlx::Error::PoolTimedOut));
            match result {
                Ok(_) => {
                    last_error = None;
                    break;
                }
                Err(error) => {
                    self.counters.request_write_errors.fetch_add(1, Relaxed);
                    last_error = Some(error);
                    if attempt < FLUSH_ATTEMPTS {
                        time::sleep(Duration::from_millis(attempt as u64 * 100)).await;
                    }
                }
            }
        }
        if let Some(error) = last_error {
            if final_flush {
                self.counters.request_dropped.fetch_add(requests, Relaxed);
                tracing::warn!(%error, requests, attempts = FLUSH_ATTEMPTS, "PostgreSQL request counter failed permanently");
            } else {
                self.pending_requests.fetch_add(requests, Relaxed);
                tracing::warn!(%error, requests, "PostgreSQL request counter flush failed; retrying later");
            }
        }
        events_written
    }

    pub(super) async fn flush_batch(&self, batch: &[Arc<Event>]) -> Result<(), sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        if !batch.is_empty() {
            sqlx::query(
                "INSERT INTO waf_events (ts, site, ip, method, path, category, rule, severity, action, user_agent, detail)
                 SELECT time, site, ip, method, path, category, rule, severity, action, user_agent, detail
                 FROM jsonb_to_recordset($1) AS e(time timestamptz, site text, ip text, method text, path text,
                     category text, rule text, severity text, action text, user_agent text, detail text)",
            )
            .bind(Json(batch))
            .execute(&mut *tx)
            .await?;
        }
        tx.commit().await
    }

    pub(super) async fn purge(&self, retention_days: i64) -> Result<(), sqlx::Error> {
        let retention_days = i32::try_from(retention_days).map_err(|_| {
            sqlx::Error::Protocol("retention_days exceeds PostgreSQL interval range".into())
        })?;
        let mut tx = self.pool.begin().await?;
        sqlx::raw_sql("SET LOCAL statement_timeout = '30s';")
            .execute(&mut *tx)
            .await?;
        sqlx::query("DELETE FROM waf_events WHERE ts < now() - make_interval(days => $1)")
            .bind(retention_days)
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;

        let mut tx = self.pool.begin().await?;
        sqlx::raw_sql("SET LOCAL statement_timeout = '30s';")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "DELETE FROM waf_identity_links WHERE created_at < now() - make_interval(days => $1)",
        )
        .bind(retention_days)
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        let mut tx = self.pool.begin().await?;
        sqlx::raw_sql("SET LOCAL statement_timeout = '30s';")
            .execute(&mut *tx)
            .await?;
        sqlx::query(
            "DELETE FROM waf_rust_visitor_slots WHERE slot < floor(EXTRACT(EPOCH FROM now() - make_interval(days => $1)) / 300)",
        )
        .bind(retention_days)
        .execute(&mut *tx)
        .await?;
        sqlx::query(
            "DELETE FROM waf_rust_visitor_batches WHERE written_at < now() - interval '30 days'",
        )
        .execute(&mut *tx)
        .await?;
        sqlx::query("DELETE FROM waf_rust_identity_trust WHERE expires_at <= now()")
            .execute(&mut *tx)
            .await?;
        tx.commit().await
    }
}

impl Writer {
    pub async fn close(self) {
        self.stop.cancel();
        if let Err(err) = self.task.await {
            tracing::warn!(%err, "PostgreSQL event writer stopped");
        }
    }
}
