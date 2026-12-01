use super::*;

impl Challenge {
    pub async fn enabled_for(&self, site: &str) -> bool {
        self.enabled_for_with_context(site, None).await
    }

    pub async fn ready(&self, context: Option<&CallContext>) -> bool {
        match &self.redis {
            Some(redis) => redis.ready(context).await,
            None => true,
        }
    }

    pub async fn enabled_for_with_context(
        &self,
        site: &str,
        context: Option<&CallContext>,
    ) -> bool {
        self.overrides
            .snapshot(context)
            .await
            .ok()
            .and_then(|values| values.get(site).copied())
            .unwrap_or_else(|| self.configured_enabled(site).unwrap_or(true))
    }

    pub(super) fn always_for(&self, site: &str) -> bool {
        self.sites
            .get(site)
            .and_then(|policy| policy.always_challenge)
            .unwrap_or(self.always)
    }

    pub fn decision(&self, site: &str) -> Decision {
        let always = self.always_for(site);
        match &self.adaptive {
            Some(adaptive) => adaptive.decide(site, always, self.difficulty),
            None => Decision::fixed(always, self.difficulty),
        }
    }

    pub fn observe(&self, site: &str, ip: IpAddr, kind: Observation, database: Option<&Database>) {
        let now = now_ms();
        if matches!(kind, Observation::Blocked) {
            let ip_key = ip.to_string();
            self.record_risk(&ip_key, now);
        }
        if let Some(adaptive) = &self.adaptive {
            adaptive.observe(site, ip, kind);
            if let Some(database) = database
                && !matches!(kind, Observation::Challenged)
            {
                database
                    .visitors
                    .observe(ip, now, matches!(kind, Observation::Blocked));
            }
        }
    }

    pub async fn persist_blocked_risk(&self, ip: IpAddr) {
        if self.redis.is_none() {
            return;
        }
        let Some(_permit) = self.pending_risk.clone().acquire_owned().await.ok() else {
            self.record_storage_error();
            return;
        };
        if grants::mark_shared_risk_with_context(
            self,
            &ip.to_string(),
            now_ms(),
            self.risk_retention(),
            None,
        )
        .await
        .is_err()
        {
            self.record_storage_error();
        }
    }

    pub fn adaptive_status(&self, database: Option<&Database>) -> Option<serde_json::Value> {
        self.adaptive
            .as_ref()
            .map(|adaptive| adaptive.status(database.map(|db| db.visitors.errors())))
    }

    pub async fn known(
        &self,
        ip: IpAddr,
        decision: &Decision,
        database: Option<&Database>,
        assessment: &Assessment,
    ) -> bool {
        let Some(adaptive) = self.adaptive.as_ref().filter(|_| decision.may_exempt) else {
            return false;
        };
        let now = now_ms();
        let cutoff = now - decision.strike_ttl_ms;
        if assessment.level == risk::Level::Malicious || assessment.signal.observed_at > cutoff {
            return false;
        }
        let mut known = adaptive.known(ip, decision);
        if !known && let Some(database) = database {
            known = database
                .known_visitor(ip, adaptive.known_policy(decision, now))
                .await
                .unwrap_or(false);
        }
        known
    }

    pub fn exempt(&self, site: &str, path: &str, static_path: bool) -> bool {
        if path.starts_with("/__waf/") {
            return true;
        }
        match self
            .sites
            .get(site)
            .and_then(|policy| policy.exempt_paths.as_ref())
        {
            Some(paths) => paths.matches_decoded(path),
            None => {
                self.exempt_paths.matches_decoded(path) || (self.use_static_paths && static_path)
            }
        }
    }

    pub(super) fn configured_enabled(&self, site: &str) -> Option<bool> {
        self.sites.get(site).and_then(|policy| policy.enabled)
    }

    pub async fn site_states(
        &self,
        requested: &[String],
    ) -> Result<BTreeMap<String, SiteState>, tonic::Status> {
        self.site_states_with_context(requested, None).await
    }

    pub async fn site_states_with_context(
        &self,
        requested: &[String],
        context: Option<&CallContext>,
    ) -> Result<BTreeMap<String, SiteState>, tonic::Status> {
        let overrides = self
            .overrides
            .snapshot(context)
            .await
            .map_err(sites::rpc_status)?;
        Ok(self
            .sites
            .keys()
            .chain(overrides.keys())
            .chain(requested.iter().filter(|site| valid_site_id(site)))
            .map(|site| {
                (
                    site.clone(),
                    self.site_state(site, overrides.get(site).copied()),
                )
            })
            .collect())
    }

    pub async fn set_site(
        &self,
        site: &str,
        enabled: Option<bool>,
    ) -> Result<Option<SiteState>, tonic::Status> {
        self.set_site_with_context(site, enabled, None).await
    }

    pub async fn set_site_with_context(
        &self,
        site: &str,
        enabled: Option<bool>,
        context: Option<&CallContext>,
    ) -> Result<Option<SiteState>, tonic::Status> {
        if enabled == Some(true) && self.adaptive.is_none() && !self.always_for(site) {
            return Ok(None);
        }
        self.update_site_with_context(site, enabled, context)
            .await
            .map(Some)
    }

    pub async fn update_site_with_context(
        &self,
        site: &str,
        enabled: Option<bool>,
        context: Option<&CallContext>,
    ) -> Result<SiteState, tonic::Status> {
        if let Err(error) = self.overrides.set(context, site, enabled).await {
            tracing::debug!(%error, %site, "challenge site update failed");
            return Err(sites::rpc_status(error));
        }
        Ok(self.site_state(site, enabled))
    }

    pub(super) fn site_state(&self, site: &str, overridden: Option<bool>) -> SiteState {
        let configured = self.configured_enabled(site);
        SiteState {
            configured,
            overridden,
            enabled: overridden.or(configured).unwrap_or(true),
        }
    }
}
