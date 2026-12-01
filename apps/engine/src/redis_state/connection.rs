use super::*;

impl Drop for ConnectionLease {
    fn drop(&mut self) {
        *self.slot.last_used.lock().expect("Redis slot timestamp") = Instant::now();
        self.permit.take();
        self.dial_permit.take();
        self.available.notify_one();
        let Some(max_idle) = self.max_idle_conns.filter(|limit| *limit > 0) else {
            return;
        };
        let mut idle = self
            .connections
            .iter()
            .filter(|slot| slot.connected.load(Ordering::Relaxed))
            .filter(|slot| slot.permit.available_permits() > 0)
            .cloned()
            .collect::<Vec<_>>();
        if idle.len() <= max_idle {
            return;
        }
        idle.sort_by_key(|slot| *slot.last_used.lock().expect("Redis slot timestamp"));
        let mut idle_count = idle.len();
        for slot in idle {
            if idle_count <= max_idle {
                break;
            }
            let Ok(_permit) = slot.permit.clone().try_acquire_owned() else {
                continue;
            };
            let Ok(mut connection) = slot.connection.try_lock() else {
                continue;
            };
            if connection.take().is_some() {
                slot.connected.store(false, Ordering::Relaxed);
                *slot.expires_at.lock().expect("Redis slot expiration") = None;
                idle_count -= 1;
                self.available.notify_one();
            }
        }
    }
}

pub(super) fn clone_connection(slot: &ConnectionSlot) -> ConnectionManager {
    slot.connection
        .lock()
        .expect("Redis slot connection")
        .as_ref()
        .expect("Redis slot manager initialized")
        .clone()
}

impl Store {
    pub fn new(url: &str, namespace: &str, deadline: Duration) -> Result<Self, Error> {
        Self::new_with_deadline(url, namespace, Some(deadline))
    }

    pub fn new_for_module(url: &str, namespace: &str) -> Result<Self, Error> {
        Self::new_with_deadline(url, namespace, None)
    }

    pub(super) fn new_with_deadline(
        url: &str,
        namespace: &str,
        deadline: Option<Duration>,
    ) -> Result<Self, Error> {
        if namespace.is_empty() || namespace.len() > 128 {
            return Err(Error::Invalid("Redis namespace is required"));
        }
        if deadline.is_some_and(|deadline| {
            !(Duration::from_millis(1)..=Duration::from_secs(5)).contains(&deadline)
        }) {
            return Err(Error::Invalid("Redis state timeout must be 1..5000ms"));
        }
        let invalid_url = Error::Invalid("invalid redis.url");
        let mut url = url::Url::parse(url).map_err(|_| invalid_url)?;
        let unix_socket = url.scheme() == "unix";
        if !matches!(url.scheme(), "redis" | "rediss" | "unix") {
            return Err(Error::Invalid(
                "redis.url must be a redis://, rediss://, or unix:// endpoint",
            ));
        }
        if !unix_socket && url.host().is_none() {
            url.set_host(Some("localhost"))
                .map_err(|_| Error::Invalid("invalid redis.url"))?;
        }
        if unix_socket {
            if url.path().is_empty() || url.path() == "/" {
                return Err(Error::Invalid("invalid redis.url"));
            }
            let decode_userinfo = |value: &str| {
                let encoded = format!("value={}", value.replace('+', "%2B"));
                url::form_urlencoded::parse(encoded.as_bytes())
                    .next()
                    .map(|(_, value)| value.into_owned())
                    .unwrap_or_default()
            };
            let username = decode_userinfo(url.username());
            let password = url.password().map(decode_userinfo);
            url.set_username("")
                .map_err(|_| Error::Invalid("invalid redis.url"))?;
            url.set_password(None)
                .map_err(|_| Error::Invalid("invalid redis.url"))?;
            if url
                .to_file_path()
                .map_err(|_| Error::Invalid("invalid redis.url"))?
                .to_string_lossy()
                .trim()
                .is_empty()
            {
                return Err(Error::Invalid("invalid redis.url"));
            }
            if !username.is_empty() {
                url.query_pairs_mut().append_pair("user", &username);
            }
            if let Some(password) = password {
                url.query_pairs_mut().append_pair("pass", &password);
            }
        } else {
            let path_parts = url
                .path()
                .split('/')
                .filter(|part| !part.is_empty())
                .collect::<Vec<_>>();
            if path_parts.len() > 1
                || path_parts
                    .first()
                    .is_some_and(|part| part.parse::<i64>().is_err())
            {
                return Err(Error::Invalid("invalid redis.url database number"));
            }
        }
        let mut db = None;
        let mut protocol = None;
        let mut max_retries = None;
        let mut min_retry_backoff = None;
        let mut max_retry_backoff = None;
        let mut pool_size = None;
        let mut max_active_conns = None;
        let mut max_concurrent_dials = None;
        let mut pool_timeout = None;
        let mut pool_fifo = None;
        let mut min_idle_conns = None;
        let mut max_idle_conns = None;
        let mut conn_max_idle_time = None;
        let mut idle_timeout = None;
        let mut conn_max_lifetime = None;
        let mut max_conn_age = None;
        let mut conn_max_lifetime_jitter = None;
        let mut client_name = None;
        let mut skip_verify = None;
        let mut dial_timeout = None;
        let mut read_timeout = None;
        let mut write_timeout = None;
        if let Some(query) = url.query() {
            for (key, value) in url::form_urlencoded::parse(query.as_bytes()) {
                match key.as_ref() {
                    "db" => db = Some(value.into_owned()),
                    "protocol" => protocol = Some(value.into_owned()),
                    "max_retries" => max_retries = Some(value.into_owned()),
                    "min_retry_backoff" => min_retry_backoff = Some(value.into_owned()),
                    "max_retry_backoff" => max_retry_backoff = Some(value.into_owned()),
                    "pool_size" => pool_size = Some(value.into_owned()),
                    "max_active_conns" => max_active_conns = Some(value.into_owned()),
                    "max_concurrent_dials" => max_concurrent_dials = Some(value.into_owned()),
                    "pool_timeout" => pool_timeout = Some(value.into_owned()),
                    "pool_fifo" => pool_fifo = Some(value.into_owned()),
                    "min_idle_conns" => min_idle_conns = Some(value.into_owned()),
                    "max_idle_conns" => max_idle_conns = Some(value.into_owned()),
                    "conn_max_idle_time" => conn_max_idle_time = Some(value.into_owned()),
                    "idle_timeout" => idle_timeout = Some(value.into_owned()),
                    "conn_max_lifetime" => conn_max_lifetime = Some(value.into_owned()),
                    "max_conn_age" => max_conn_age = Some(value.into_owned()),
                    "conn_max_lifetime_jitter" => {
                        conn_max_lifetime_jitter = Some(value.into_owned())
                    }
                    "client_name" => client_name = Some(value.into_owned()),
                    "skip_verify" => skip_verify = Some(value.into_owned()),
                    "dial_timeout" => dial_timeout = Some(value.into_owned()),
                    "read_timeout" => read_timeout = Some(value.into_owned()),
                    "write_timeout" => write_timeout = Some(value.into_owned()),
                    "user" if unix_socket => {}
                    "pass" if unix_socket => {}
                    _ => return Err(Error::Invalid("unsupported redis.url option")),
                }
            }
        }
        for timeout in [
            dial_timeout.as_deref(),
            read_timeout.as_deref(),
            write_timeout.as_deref(),
        ] {
            if !redis_valid_duration(timeout) {
                return Err(Error::Invalid("invalid redis.url timeout option"));
            }
        }
        let skip_verify_requested = skip_verify.is_some();
        let skip_verify = redis_url_bool(skip_verify.as_deref())?;
        if skip_verify_requested && url.scheme() != "rediss" {
            return Err(Error::Invalid("skip_verify requires a rediss URL"));
        }
        if let Some(db) = db.filter(|db| !db.is_empty()) {
            if db.parse::<i64>().is_err() {
                return Err(Error::Invalid("invalid redis.url database number"));
            }
            if !unix_socket {
                url.set_path(&format!("/{db}"));
            }
        }
        let protocol = protocol
            .as_deref()
            .filter(|protocol| !protocol.is_empty())
            .map(|protocol| protocol.parse::<i64>())
            .transpose()
            .map_err(|_| Error::Invalid("invalid redis.url protocol"))?
            .unwrap_or(0);
        match protocol {
            2 => {}
            0..=1 | 3 => {
                url.query_pairs_mut().append_pair("protocol", "resp3");
            }
            _ => return Err(Error::Invalid("invalid redis.url protocol")),
        }
        let max_retries = match max_retries.as_deref() {
            None | Some("") | Some("0") => 3,
            Some(value) => value
                .parse::<i64>()
                .map_err(|_| Error::Invalid("invalid redis.url max_retries"))?
                .max(0) as usize,
        };
        let min_retry_delay =
            redis_retry_duration(min_retry_backoff.as_deref(), Duration::from_millis(8))?;
        let max_retry_delay =
            redis_retry_duration(max_retry_backoff.as_deref(), Duration::from_millis(512))?;
        let default_pool_size = std::thread::available_parallelism()
            .map_or(1, usize::from)
            .saturating_mul(10);
        let pool_size = redis_pool_size(pool_size.as_deref(), default_pool_size)?;
        let max_active_conns = redis_positive_usize(max_active_conns.as_deref())?;
        let connection_count = max_active_conns.map_or(pool_size, |limit| limit.min(pool_size));
        let max_concurrent_dials = redis_positive_usize(max_concurrent_dials.as_deref())?
            .unwrap_or(connection_count)
            .min(connection_count);
        let pool_timeout = redis_retry_duration(pool_timeout.as_deref(), Duration::from_secs(3))?;
        let pool_fifo = redis_url_bool(pool_fifo.as_deref())?;
        let max_idle_conns = redis_positive_usize(max_idle_conns.as_deref())?;
        let min_idle_conns = redis_positive_usize(min_idle_conns.as_deref())?
            .unwrap_or(0)
            .min(connection_count);
        let idle_timeout = redis_pool_duration(
            conn_max_idle_time.as_deref().or(idle_timeout.as_deref()),
            Some(Duration::from_secs(30 * 60)),
        )?;
        let max_lifetime = redis_pool_duration(
            conn_max_lifetime.as_deref().or(max_conn_age.as_deref()),
            None,
        )?;
        let max_lifetime_jitter = redis_pool_duration(conn_max_lifetime_jitter.as_deref(), None)?
            .unwrap_or_default()
            .min(max_lifetime.unwrap_or_default());
        url.set_fragment((url.scheme() == "rediss" && skip_verify).then_some("insecure"));
        let client = redis::Client::open(url).map_err(|_| Error::Invalid("invalid redis.url"))?;
        let io_timeout = Duration::from_secs(2).min(deadline.unwrap_or(Duration::from_secs(2)));
        let options = ConnectionManagerConfig::new()
            .set_connection_timeout(Some(
                Duration::from_secs(3).min(deadline.unwrap_or(Duration::from_secs(3))),
            ))
            .set_response_timeout(Some(io_timeout))
            .set_concurrency_limit(1)
            .set_number_of_retries(0);
        let mut connections = Vec::new();
        connections
            .try_reserve_exact(connection_count)
            .map_err(|_| Error::Invalid("invalid Redis pool size"))?;
        for _ in 0..connection_count {
            let connection =
                ConnectionManager::new_lazy_with_config(client.clone(), options.clone())?;
            connections.push(Arc::new(ConnectionSlot {
                connection: Mutex::new(Some(connection)),
                permit: Arc::new(Semaphore::new(1)),
                last_used: Mutex::new(Instant::now()),
                expires_at: Mutex::new(None),
                connected: AtomicBool::new(false),
            }));
        }
        Ok(Self {
            state: Arc::new(State {
                connections: Arc::new(connections),
                available: Arc::new(Notify::new()),
                dial_permits: Arc::new(Semaphore::new(max_concurrent_dials)),
                client,
                connection_options: options,
                pool_timeout,
                pool_fifo,
                max_idle_conns,
                idle_timeout,
                min_idle_conns,
                max_lifetime,
                max_lifetime_jitter,
                client_name: client_name.filter(|name| !name.is_empty()),
                namespace: namespace.to_owned(),
                deadline,
                max_retries,
                min_retry_delay,
                max_retry_delay,
                closed: AtomicBool::new(false),
                increment: Script::new(INCREMENT),
                compare_set: Script::new(COMPARE_SET),
                rate_limit: Script::new(include_str!("../rate_limit.lua")),
                quota: Script::new(include_str!("../rate_quota.lua")),
                adaptive_window: Script::new(ADAPTIVE_WINDOW),
                adaptive_evaluate: Script::new(ADAPTIVE_EVALUATE),
            }),
        })
    }

    pub async fn ping(&self) -> Result<(), Error> {
        let _: () = self.query(&redis::cmd("PING")).await?;
        Ok(())
    }

    pub async fn ping_with_context(&self, context: &CallContext) -> Result<(), Error> {
        let _: () = self
            .query_with_context(&redis::cmd("PING"), Some(context))
            .await?;
        Ok(())
    }

    pub fn close(&self) {
        if self.state.closed.swap(true, Ordering::AcqRel) {
            return;
        }
        for slot in self.state.connections.iter() {
            let mut connection = slot
                .connection
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            *connection = None;
            slot.connected.store(false, Ordering::Relaxed);
            *slot.expires_at.lock().expect("Redis slot expiration") = None;
        }
        self.state.available.notify_waiters();
    }

    pub(super) async fn acquire(
        &self,
        operation_deadline: Option<tokio::time::Instant>,
        cold_only: bool,
        context: Option<&CallContext>,
    ) -> Result<ConnectionLease, Error> {
        let now = tokio::time::Instant::now();
        let pool_deadline = operation_deadline.map_or(now + self.state.pool_timeout, |deadline| {
            (now + self.state.pool_timeout).min(deadline)
        });
        loop {
            if context.is_some_and(CallContext::is_cancelled) {
                return Err(Error::ContextCancelled);
            }
            if self.state.closed.load(Ordering::Acquire) {
                return Err(Error::Closed);
            }
            let notified = self.state.available.notified();
            let mut order = (0..self.state.connections.len()).collect::<Vec<_>>();
            order.sort_by(|left, right| {
                let left = *self.state.connections[*left]
                    .last_used
                    .lock()
                    .expect("Redis slot timestamp");
                let right = *self.state.connections[*right]
                    .last_used
                    .lock()
                    .expect("Redis slot timestamp");
                if self.state.pool_fifo {
                    left.cmp(&right)
                } else {
                    right.cmp(&left)
                }
            });
            for index in order {
                let slot = self.state.connections[index].clone();
                if cold_only && slot.connected.load(Ordering::Relaxed) {
                    continue;
                }
                let Ok(permit) = slot.permit.clone().try_acquire_owned() else {
                    continue;
                };
                let now = Instant::now();
                let idle_expired = self.state.idle_timeout.is_some_and(|limit| {
                    now.duration_since(*slot.last_used.lock().expect("Redis slot timestamp"))
                        >= limit
                });
                let lifetime_expired = slot
                    .expires_at
                    .lock()
                    .expect("Redis slot expiration")
                    .is_some_and(|expires| now >= expires);
                if idle_expired || lifetime_expired {
                    *slot.connection.lock().expect("Redis slot connection") = None;
                    *slot.expires_at.lock().expect("Redis slot expiration") = None;
                    slot.connected.store(false, Ordering::Relaxed);
                }
                let mut lease = ConnectionLease {
                    slot,
                    permit: Some(permit),
                    dial_permit: None,
                    connections: self.state.connections.clone(),
                    available: self.state.available.clone(),
                    max_idle_conns: self.state.max_idle_conns,
                };
                if !lease.slot.connected.load(Ordering::Relaxed) {
                    let permits = self.state.dial_permits.clone();
                    lease.dial_permit =
                        Some(if let Ok(permit) = permits.clone().try_acquire_owned() {
                            permit
                        } else {
                            wait_for_cancellation(
                                context,
                                tokio::time::timeout_at(pool_deadline, permits.acquire_owned()),
                            )
                            .await?
                            .map_err(|_| Error::Busy)?
                            .map_err(|_| Error::Busy)?
                        })
                }
                self.ensure_connection(&lease.slot)?;
                if !lease.slot.connected.load(Ordering::Relaxed)
                    && let Some(client_name) = self.state.client_name.as_deref()
                {
                    let mut connection = clone_connection(&lease.slot);
                    match tokio::time::timeout_at(
                        pool_deadline,
                        redis::cmd("CLIENT")
                            .arg("SETNAME")
                            .arg(client_name)
                            .query_async::<()>(&mut connection),
                    )
                    .await
                    {
                        Ok(Ok(())) => self.mark_connected(&lease.slot),
                        Ok(Err(error)) => {
                            self.mark_disconnected(&lease.slot);
                            return Err(error.into());
                        }
                        Err(_) => {
                            self.mark_disconnected(&lease.slot);
                            return Err(Error::Timeout);
                        }
                    }
                }
                return Ok(lease);
            }
            wait_for_cancellation(context, tokio::time::timeout_at(pool_deadline, notified))
                .await?
                .map_err(|_| Error::Busy)?;
        }
    }

    pub(super) fn mark_connected(&self, slot: &ConnectionSlot) {
        if !slot.connected.swap(true, Ordering::Relaxed) {
            *slot.expires_at.lock().expect("Redis slot expiration") =
                self.state.max_lifetime.map(|lifetime| {
                    Instant::now() + jittered_lifetime(lifetime, self.state.max_lifetime_jitter)
                });
        }
    }

    pub(super) fn ensure_connection(&self, slot: &ConnectionSlot) -> Result<(), Error> {
        let mut connection = slot.connection.lock().expect("Redis slot connection");
        if connection.is_none() {
            *connection = Some(ConnectionManager::new_lazy_with_config(
                self.state.client.clone(),
                self.state.connection_options.clone(),
            )?);
        }
        Ok(())
    }

    pub(super) fn mark_disconnected(&self, slot: &ConnectionSlot) {
        slot.connected.store(false, Ordering::Relaxed);
        *slot.expires_at.lock().expect("Redis slot expiration") = None;
        *slot.connection.lock().expect("Redis slot connection") = None;
    }

    pub(super) async fn warm_min_idle(&self) {
        let target = self
            .state
            .max_idle_conns
            .map_or(self.state.min_idle_conns, |limit| {
                limit.min(self.state.min_idle_conns)
            });
        if target == 0 {
            return;
        }
        let connected_idle = self
            .state
            .connections
            .iter()
            .filter(|slot| slot.connected.load(Ordering::Relaxed))
            .filter(|slot| slot.permit.available_permits() > 0)
            .count();
        let deadline = self
            .state
            .deadline
            .map(|deadline| tokio::time::Instant::now() + deadline);
        for _ in connected_idle..target {
            let Ok(lease) = self.acquire(deadline, true, None).await else {
                return;
            };
            let mut connection = clone_connection(&lease.slot);
            let command = redis::cmd("PING");
            let ping = command.query_async::<String>(&mut connection);
            let response = match deadline {
                Some(deadline) => tokio::time::timeout_at(deadline, ping).await,
                None => Ok(ping.await),
            };
            match response {
                Ok(Ok(_)) => self.mark_connected(&lease.slot),
                _ => {
                    self.mark_disconnected(&lease.slot);
                    return;
                }
            }
        }
    }

    pub(super) async fn wait_retry(
        &self,
        deadline: Option<tokio::time::Instant>,
        attempt: usize,
        context: Option<&CallContext>,
    ) -> Result<(), Error> {
        let delay = redis_retry_delay(
            attempt + 1,
            self.state.min_retry_delay,
            self.state.max_retry_delay,
        );
        if let Some(context) = context {
            tokio::select! {
                biased;
                _ = context.cancelled() => return Err(Error::ContextCancelled),
                () = tokio::time::sleep(delay) => {}
            }
        } else if let Some(deadline) = deadline {
            tokio::time::timeout_at(deadline, tokio::time::sleep(delay))
                .await
                .map_err(|_| Error::Timeout)?;
        } else {
            tokio::time::sleep(delay).await;
        }
        Ok(())
    }
}
