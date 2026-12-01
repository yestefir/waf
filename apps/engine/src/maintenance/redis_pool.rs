use super::*;

impl Drop for RedisPoolLease {
    fn drop(&mut self) {
        *self.slot.last_used.lock().expect("Redis slot timestamp") = Instant::now();
        self.slot_permit.take();
        self.pool_permit.take();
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
        for slot in idle.into_iter().take_while(|_| {
            self.connections
                .iter()
                .filter(|slot| slot.connected.load(Ordering::Relaxed))
                .filter(|slot| slot.permit.available_permits() > 0)
                .count()
                > max_idle
        }) {
            let Ok(_permit) = slot.permit.clone().try_acquire_owned() else {
                continue;
            };
            let Ok(mut connection) = slot.connection.try_lock() else {
                continue;
            };
            *connection = None;
            slot.connected.store(false, Ordering::Relaxed);
            *slot.expires_at.lock().expect("Redis slot expiration") = None;
        }
    }
}

impl RedisPoolLease {
    pub(super) async fn execute<T, F>(self, command: F) -> Result<T, redis::RedisError>
    where
        T: Send + 'static,
        F: FnOnce(&mut redis::Connection) -> Result<T, redis::RedisError> + Send + 'static,
    {
        tokio::task::spawn_blocking(move || {
            let mut connection = self.slot.connection.lock().expect("Redis slot connection");
            if connection.is_none() {
                let mut last_error = None;
                for attempt in 0..5 {
                    let dial_timeout =
                        self.operation_deadline
                            .map_or(self.dial_timeout, |deadline| {
                                let remaining = deadline.saturating_duration_since(Instant::now());
                                Some(
                                    self.dial_timeout
                                        .map_or(remaining, |limit| limit.min(remaining)),
                                )
                            });
                    if dial_timeout.is_some_and(|timeout| timeout.is_zero()) {
                        return Err(redis::RedisError::from((
                            redis::ErrorKind::Io,
                            "Redis connection deadline exceeded",
                        )));
                    }
                    // One limit covers dialing, TLS and connection setup. Setup stays
                    // bounded by the read timeout when dialing has no limit.
                    let result = match dial_timeout.or(self.read_timeout) {
                        Some(timeout) => self.client.get_connection_with_timeout(timeout),
                        None => self.client.get_connection(),
                    };
                    match result {
                        Ok(candidate) => {
                            candidate.set_read_timeout(self.read_timeout)?;
                            candidate.set_write_timeout(self.write_timeout)?;
                            *connection = Some(candidate);
                            break;
                        }
                        Err(error) => {
                            let retry = error.is_io_error() && attempt < 4;
                            last_error = Some(error);
                            if !retry {
                                break;
                            }
                            let delay = self.operation_deadline.map_or(
                                Duration::from_millis(100),
                                |deadline| {
                                    Duration::from_millis(100)
                                        .min(deadline.saturating_duration_since(Instant::now()))
                                },
                            );
                            if delay.is_zero() {
                                break;
                            }
                            std::thread::sleep(delay);
                        }
                    }
                }
                if connection.is_none() {
                    return Err(last_error.unwrap_or_else(|| {
                        redis::RedisError::from((
                            redis::ErrorKind::Io,
                            "Redis connection attempt failed",
                        ))
                    }));
                }
            }
            let result = command(connection.as_mut().expect("Redis connection initialized"));
            match result {
                Ok(value) => {
                    if !self.slot.connected.swap(true, Ordering::Relaxed) {
                        let expires = self.slot.max_lifetime.map(|lifetime| {
                            Instant::now()
                                + jittered_lifetime(lifetime, self.slot.max_lifetime_jitter)
                        });
                        *self.slot.expires_at.lock().expect("Redis slot expiration") = expires;
                    }
                    Ok(value)
                }
                Err(error) => {
                    if error.is_io_error() {
                        *connection = None;
                        self.slot.connected.store(false, Ordering::Relaxed);
                        *self.slot.expires_at.lock().expect("Redis slot expiration") = None;
                    }
                    Err(error)
                }
            }
        })
        .await
        .map_err(|_| {
            redis::RedisError::from((redis::ErrorKind::Io, "Redis connection worker failed"))
        })?
    }
}

impl RedisState {
    pub(super) async fn close(&self) {
        for slot in self.connections.iter() {
            let Ok(_permit) = slot.permit.clone().acquire_owned().await else {
                continue;
            };
            *slot.connection.lock().expect("Redis slot connection") = None;
            slot.connected.store(false, Ordering::Relaxed);
            *slot.expires_at.lock().expect("Redis slot expiration") = None;
        }
    }

    pub(super) async fn acquire(
        &self,
        operation_deadline: Option<Instant>,
    ) -> Option<RedisPoolLease> {
        self.acquire_slot(false, operation_deadline).await
    }

    pub(super) async fn acquire_cold(
        &self,
        operation_deadline: Option<Instant>,
    ) -> Option<RedisPoolLease> {
        self.acquire_slot(true, operation_deadline).await
    }

    pub(super) async fn acquire_slot(
        &self,
        cold_only: bool,
        operation_deadline: Option<Instant>,
    ) -> Option<RedisPoolLease> {
        if operation_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
            return None;
        }
        let mut deadline = tokio::time::Instant::now() + self.pool_timeout;
        if let Some(operation_deadline) = operation_deadline {
            deadline = deadline.min(tokio::time::Instant::from_std(operation_deadline));
        }
        let permits = self.permits.clone();
        let pool_permit = if let Ok(permit) = permits.clone().try_acquire_owned() {
            permit
        } else {
            timeout_at(deadline, permits.acquire_owned())
                .await
                .ok()?
                .ok()?
        };
        loop {
            let notified = self.available.notified();
            let mut order = (0..self.connections.len()).collect::<Vec<_>>();
            order.sort_by(|left, right| {
                let left = *self.connections[*left]
                    .last_used
                    .lock()
                    .expect("Redis slot timestamp");
                let right = *self.connections[*right]
                    .last_used
                    .lock()
                    .expect("Redis slot timestamp");
                if self.pool_fifo {
                    left.cmp(&right)
                } else {
                    right.cmp(&left)
                }
            });
            for index in order {
                let slot = self.connections[index].clone();
                if cold_only && slot.connected.load(Ordering::Relaxed) {
                    continue;
                }
                let Ok(slot_permit) = slot.permit.clone().try_acquire_owned() else {
                    continue;
                };
                let needs_dial = {
                    let mut connection = slot.connection.lock().expect("Redis slot connection");
                    let now = Instant::now();
                    let idle_expired = self.idle_timeout.is_some_and(|limit| {
                        now.duration_since(*slot.last_used.lock().expect("Redis slot timestamp"))
                            >= limit
                    });
                    let age_expired = slot
                        .expires_at
                        .lock()
                        .expect("Redis slot expiration")
                        .is_some_and(|expires| now >= expires);
                    if idle_expired || age_expired {
                        *connection = None;
                        *slot.expires_at.lock().expect("Redis slot expiration") = None;
                        slot.connected.store(false, Ordering::Relaxed);
                    }
                    !slot.connected.load(Ordering::Relaxed)
                };
                let dial_permit = if !needs_dial {
                    None
                } else {
                    let dial_permits = self.dial_permits.clone();
                    Some(
                        if let Ok(permit) = dial_permits.clone().try_acquire_owned() {
                            permit
                        } else {
                            timeout_at(deadline, dial_permits.acquire_owned())
                                .await
                                .ok()?
                                .ok()?
                        },
                    )
                };
                return Some(RedisPoolLease {
                    slot,
                    slot_permit: Some(slot_permit),
                    pool_permit: Some(pool_permit),
                    dial_permit,
                    available: self.available.clone(),
                    connections: self.connections.clone(),
                    client: self.client.clone(),
                    dial_timeout: self.dial_timeout,
                    operation_deadline,
                    read_timeout: self.read_timeout,
                    write_timeout: self.write_timeout,
                    max_idle_conns: self.max_idle_conns,
                });
            }
            if timeout_at(deadline, notified).await.is_err() {
                return None;
            }
        }
    }

    pub(super) async fn warm_min_idle(self: Arc<Self>) {
        let target = self
            .max_idle_conns
            .filter(|limit| *limit > 0)
            .map_or(self.min_idle_conns, |limit| limit.min(self.min_idle_conns));
        if target == 0 || self.warming.swap(true, Ordering::AcqRel) {
            return;
        }
        let connected = self
            .connections
            .iter()
            .filter(|slot| slot.connected.load(Ordering::Relaxed))
            .count();
        let mut pending = tokio::task::JoinSet::new();
        for _ in connected..target {
            let pool = self.clone();
            pending.spawn(async move {
                let Some(lease) = pool.acquire_cold(None).await else {
                    return;
                };
                let _ = lease
                    .execute(|connection| redis::cmd("PING").query::<String>(connection))
                    .await;
            });
        }
        while pending.join_next().await.is_some() {}
        self.warming.store(false, Ordering::Release);
    }

    pub(super) async fn load_state(
        &self,
        slot: &Slot,
        operation_deadline: Instant,
    ) -> Option<State> {
        for attempt in 0..=self.max_retries {
            if Instant::now() >= operation_deadline {
                return None;
            }
            let Some(lease) = self.acquire(Some(operation_deadline)).await else {
                if attempt == self.max_retries {
                    return None;
                }
                let delay =
                    redis_retry_delay(attempt + 1, self.min_retry_delay, self.max_retry_delay);
                if timeout_at(
                    tokio::time::Instant::from_std(operation_deadline),
                    tokio::time::sleep(delay),
                )
                .await
                .is_err()
                {
                    return None;
                }
                continue;
            };
            let state_key = slot.state_key.clone();
            let version_key = slot.version_key.clone();
            let result: Result<(Option<String>, Option<String>), redis::RedisError> = lease
                .execute(move |connection| {
                    redis::cmd("MGET")
                        .arg(state_key)
                        .arg(version_key)
                        .query(connection)
                })
                .await;
            match result {
                Ok((enabled, version)) => {
                    let enabled = match enabled.as_deref() {
                        None | Some("false" | "False" | "FALSE" | "0" | "f" | "F") => false,
                        Some("true" | "True" | "TRUE" | "1" | "t" | "T") => true,
                        _ => return None,
                    };
                    let version = version.map_or(Some(0), |version| version.parse::<u64>().ok())?;
                    return Some(State { enabled, version });
                }
                Err(error) => {
                    if attempt == self.max_retries
                        || Instant::now() >= operation_deadline
                        || !redis_command_should_retry(&error)
                    {
                        return None;
                    }
                    let delay =
                        redis_retry_delay(attempt + 1, self.min_retry_delay, self.max_retry_delay);
                    if timeout_at(
                        tokio::time::Instant::from_std(operation_deadline),
                        tokio::time::sleep(delay),
                    )
                    .await
                    .is_err()
                    {
                        return None;
                    }
                }
            }
        }
        None
    }
}
