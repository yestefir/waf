use super::*;

impl Maintenance {
    /// Whether `site` names a site this store can switch.
    pub fn accepts(&self, site: &str) -> bool {
        if self.sites.is_empty() {
            !site.is_empty()
                && site.len() <= 128
                && !site.chars().any(|c| c.is_control() || c.is_whitespace())
        } else {
            self.sites.iter().any(|known| known == site)
        }
    }

    /// The global switch (`None`) or the switch of one site.
    pub(super) fn slot(&self, site: Option<&str>) -> Option<Arc<Slot>> {
        let Some(site) = site else {
            return Some(self.global.clone());
        };
        if !self.accepts(site) {
            return None;
        }
        let mut slots = self.site_slots.lock().expect("maintenance sites");
        if let Some(slot) = slots.get(site) {
            return Some(slot.clone());
        }
        if self.sites.is_empty() && slots.len() >= MAX_SITES {
            return None;
        }
        let slot = Slot::new(
            format!("{}:site:{site}", self.state_key),
            format!("{}:site:{site}", self.version_key),
            self.redis.is_some(),
        );
        slots.insert(site.to_owned(), slot.clone());
        Some(slot)
    }

    /// Carries the switches of the previous generation over, so that applying
    /// new settings does not end a maintenance window. With Redis the state
    /// already lives there; a site that no longer exists is dropped.
    pub fn adopt(&self, previous: &Maintenance) {
        if self.redis.is_some() {
            return;
        }
        let copy = |from: &Slot, to: &Slot| {
            let state = from.cached.read().expect("maintenance state").state;
            to.cached.write().expect("maintenance state").state = state;
        };
        copy(&previous.global, &self.global);
        let slots = previous
            .site_slots
            .lock()
            .expect("maintenance sites")
            .clone();
        for (site, slot) in slots {
            if let Some(target) = self.slot(Some(&site)) {
                copy(&slot, &target);
            }
        }
    }

    /// Last known global state, without contacting Redis.
    pub fn state(&self) -> Option<State> {
        self.global.cached.read().expect("maintenance state").state
    }

    pub async fn current_state(
        &self,
        site: Option<&str>,
        operation_deadline: Option<Instant>,
    ) -> Option<State> {
        let slot = self.slot(site)?;
        self.refresh_inner(&slot, operation_deadline, None).await;
        slot.cached.read().expect("maintenance state").state
    }

    pub async fn current_state_with_context(
        &self,
        site: Option<&str>,
        context: &CallContext,
    ) -> Option<State> {
        let slot = self.slot(site)?;
        self.refresh_inner(&slot, context.deadline(), Some(context))
            .await;
        slot.cached.read().expect("maintenance state").state
    }

    /// The version in force when `site` is in maintenance, because of the global
    /// switch or its own. `Err` means a switch could not be read.
    pub async fn active(
        &self,
        site: &str,
        context: Option<&CallContext>,
    ) -> Result<Option<u64>, ()> {
        if self.excluded.contains(site) {
            return Ok(None);
        }
        let global = self.read(None, context).await.ok_or(())?;
        if global.enabled {
            return Ok(Some(global.version));
        }
        if !self.accepts(site) {
            return Ok(None);
        }
        let own = self.read(Some(site), context).await.ok_or(())?;
        Ok(own.enabled.then_some(own.version))
    }

    pub(super) async fn read(
        &self,
        site: Option<&str>,
        context: Option<&CallContext>,
    ) -> Option<State> {
        match context {
            Some(context) => self.current_state_with_context(site, context).await,
            None => self.current_state(site, None).await,
        }
    }

    /// Every site that is configured or has been switched, for the management API.
    pub async fn site_views(&self, context: Option<&CallContext>) -> BTreeMap<String, SiteView> {
        let mut names: std::collections::BTreeSet<String> = self.sites.iter().cloned().collect();
        names.extend(self.excluded.iter().cloned());
        names.extend(self.site_pages.keys().cloned());
        names.extend(
            self.site_slots
                .lock()
                .expect("maintenance sites")
                .keys()
                .cloned(),
        );
        let global = self.read(None, context).await;
        let mut views = BTreeMap::new();
        for site in names {
            let Some(own) = self.read(Some(&site), context).await else {
                continue;
            };
            let managed = !self.excluded.contains(&site);
            let active = managed && (own.enabled || global.is_some_and(|state| state.enabled));
            views.insert(
                site,
                SiteView {
                    enabled: own.enabled,
                    version: own.version,
                    managed,
                    active,
                },
            );
        }
        views
    }

    /// Health of the global switch, as reported by readiness checks.
    pub fn status(&self) -> &'static str {
        let current = self.global.cached.read().expect("maintenance state");
        if current.state.is_none() {
            "unavailable"
        } else if current.stale {
            "degraded"
        } else {
            "ok"
        }
    }

    /// Loads the global switch and those of the configured sites, so that a later
    /// Redis outage leaves every site with a last known state.
    pub async fn refresh(&self, operation_deadline: Option<Instant>) {
        self.refresh_inner(&self.global, operation_deadline, None)
            .await;
        for site in self
            .sites
            .iter()
            .filter(|site| !self.excluded.contains(*site))
        {
            self.current_state(Some(site), operation_deadline).await;
        }
    }

    pub(super) async fn refresh_inner(
        &self,
        slot: &Slot,
        operation_deadline: Option<Instant>,
        context: Option<&CallContext>,
    ) {
        let Some(redis) = &self.redis else {
            return;
        };
        let now = Instant::now();
        {
            let cached = slot.cached.read().expect("maintenance state");
            if let Some(loaded_at) = cached.loaded_at
                && (now.duration_since(loaded_at) < STATE_CACHE_TTL
                    || cached.retry_at.is_some_and(|retry_at| now < retry_at))
            {
                return;
            }
        }
        let state_deadline = Instant::now() + STATE_TIMEOUT;
        let state_deadline =
            operation_deadline.map_or(state_deadline, |deadline| deadline.min(state_deadline));
        let next = if let Some(context) = context {
            tokio::select! {
                biased;
                _ = context.cancelled() => None,
                _ = async {
                    if let Some(deadline) = context.deadline() {
                        tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
                    } else {
                        std::future::pending::<()>().await;
                    }
                } => None,
                next = redis.load_state(slot, state_deadline) => next,
            }
        } else {
            redis.load_state(slot, state_deadline).await
        };
        let mut cached = slot.cached.write().expect("maintenance state");
        if let Some(state) = next {
            cached.state = Some(state);
            cached.stale = false;
            cached.loaded_at = Some(now);
        } else if cached.loaded_at.is_some() {
            cached.stale = true;
            cached.retry_at = Some(now + STATE_CACHE_TTL);
        }
    }

    pub async fn set(
        &self,
        site: Option<&str>,
        next: State,
        operation_deadline: Option<Instant>,
    ) -> Result<(), SetError> {
        self.set_inner(site, next, operation_deadline, None).await
    }

    pub async fn set_with_context(
        &self,
        site: Option<&str>,
        next: State,
        context: &CallContext,
    ) -> Result<(), SetError> {
        self.set_inner(site, next, context.deadline(), Some(context))
            .await
    }

    pub(super) async fn set_inner(
        &self,
        site: Option<&str>,
        next: State,
        operation_deadline: Option<Instant>,
        context: Option<&CallContext>,
    ) -> Result<(), SetError> {
        if site.is_some_and(|site| self.excluded.contains(site)) {
            return Err(SetError::ExcludedSite);
        }
        let slot = self.slot(site).ok_or(SetError::UnknownSite)?;
        if let Some(redis) = &self.redis {
            let mut answer: Option<bool> = None;
            for attempt in 0..=redis.max_retries {
                let acquired = if let Some(context) = context {
                    tokio::select! {
                        biased;
                        _ = context.cancelled() => None,
                        _ = async {
                            if let Some(deadline) = context.deadline() {
                                tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
                            } else {
                                std::future::pending::<()>().await;
                            }
                        } => None,
                        lease = redis.acquire(operation_deadline) => lease,
                    }
                } else {
                    redis.acquire(operation_deadline).await
                };
                let Some(lease) = acquired else {
                    if attempt == redis.max_retries {
                        break;
                    }
                    let delay = redis_retry_delay(
                        attempt + 1,
                        redis.min_retry_delay,
                        redis.max_retry_delay,
                    );
                    if let Some(context) = context {
                        tokio::select! {
                            biased;
                            _ = context.cancelled() => break,
                            _ = async {
                                if let Some(deadline) = context.deadline() {
                                    tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
                                } else {
                                    std::future::pending::<()>().await;
                                }
                            } => break,
                            () = tokio::time::sleep(delay) => {}
                        }
                    } else if let Some(deadline) = operation_deadline {
                        if timeout_at(
                            tokio::time::Instant::from_std(deadline),
                            tokio::time::sleep(delay),
                        )
                        .await
                        .is_err()
                        {
                            break;
                        }
                    } else {
                        tokio::time::sleep(delay).await;
                    }
                    continue;
                };
                let state_key = slot.state_key.clone();
                let version_key = slot.version_key.clone();
                let execution = lease.execute(move |connection| {
                    let script = redis::Script::new(SET_STATE);
                    let mut command = script.prepare_invoke();
                    command
                        .key(state_key)
                        .key(version_key)
                        .arg(next.enabled.to_string())
                        .arg(next.version.to_string());
                    command.invoke(connection)
                });
                let execution = if let Some(context) = context {
                    tokio::select! {
                        biased;
                        _ = context.cancelled() => break,
                        _ = async {
                            if let Some(deadline) = context.deadline() {
                                tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
                            } else {
                                std::future::pending::<()>().await;
                            }
                        } => break,
                        result = execution => result,
                    }
                } else {
                    execution.await
                };
                match execution {
                    Ok(value) => {
                        answer = Some(value);
                        break;
                    }
                    Err(error) => {
                        if attempt == redis.max_retries || !redis_command_should_retry(&error) {
                            break;
                        }
                        if operation_deadline.is_some_and(|deadline| Instant::now() >= deadline) {
                            break;
                        }
                        let delay = redis_retry_delay(
                            attempt + 1,
                            redis.min_retry_delay,
                            redis.max_retry_delay,
                        );
                        if let Some(context) = context {
                            tokio::select! {
                                biased;
                                _ = context.cancelled() => break,
                                _ = async {
                                    if let Some(deadline) = context.deadline() {
                                        tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
                                    } else {
                                        std::future::pending::<()>().await;
                                    }
                                } => break,
                                () = tokio::time::sleep(delay) => {}
                            }
                        } else if let Some(deadline) = operation_deadline {
                            if timeout_at(
                                tokio::time::Instant::from_std(deadline),
                                tokio::time::sleep(delay),
                            )
                            .await
                            .is_err()
                            {
                                break;
                            }
                        } else {
                            tokio::time::sleep(delay).await;
                        }
                    }
                }
            }
            let answer = answer.ok_or(SetError::Unavailable)?;
            if !answer {
                return Err(SetError::Stale);
            }
        } else {
            let mut cached = slot.cached.write().expect("maintenance state");
            if cached
                .state
                .is_some_and(|current| current.version > next.version)
            {
                return Err(SetError::Stale);
            }
            *cached = Cached {
                state: Some(next),
                stale: false,
                loaded_at: None,
                retry_at: None,
            };
            return Ok(());
        }
        let mut cached = slot.cached.write().expect("maintenance state");
        cached.state = Some(next);
        cached.stale = false;
        if self.redis.is_some() {
            cached.loaded_at = Some(Instant::now());
        }
        Ok(())
    }
}

pub(super) const SET_STATE: &str = "
local current = redis.call('GET', KEYS[2])
if current ~= false and tonumber(current) > tonumber(ARGV[2]) then
  return 0
end
redis.call('MSET', KEYS[1], ARGV[1], KEYS[2], ARGV[2])
return 1
";
