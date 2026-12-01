use super::*;

impl Challenge {
    pub async fn assess(
        &self,
        ip: IpAddr,
        raw_ip: &str,
        database: Option<&Database>,
        decision: &Decision,
    ) -> Result<Assessment, ()> {
        self.assess_with_context(ip, raw_ip, database, decision, None)
            .await
    }

    pub async fn assess_with_context(
        &self,
        ip: IpAddr,
        raw_ip: &str,
        database: Option<&Database>,
        decision: &Decision,
        context: Option<&CallContext>,
    ) -> Result<Assessment, ()> {
        let external = async {
            match &self.reputation {
                Some(provider) => provider.lookup(ip).await,
                None => risk::Level::Clean,
            }
        };
        let (local, external) = tokio::join!(
            self.risk_with_context(ip, raw_ip, database, context),
            external
        );
        let signal = local?;
        let level = if !self.risk_based {
            risk::Level::Clean
        } else if signal.banned {
            risk::Level::Malicious
        } else if signal.observed_at > now_ms() - self.risky_ttl * 1_000 {
            external.max(risk::Level::Suspicious)
        } else {
            external
        };
        let base = if level == risk::Level::Clean {
            decision
                .risk_base
                .min(self.clean_difficulty_cap.unwrap_or(20))
        } else {
            decision.risk_base
        };
        Ok(Assessment {
            signal,
            level,
            difficulty: decision.floor.max(base + level.extra_bits()).min(20),
            mode: if level == risk::Level::Clean {
                self.mode
            } else {
                ProofMode::Interactive
            },
        })
    }

    pub(super) async fn risk_with_context(
        &self,
        ip: IpAddr,
        raw_ip: &str,
        database: Option<&Database>,
        context: Option<&CallContext>,
    ) -> Result<RiskSignal, ()> {
        let persistent = async {
            match database {
                Some(db) => db.challenge_identity(ip).await.map_err(|_| ()),
                None => Ok((0, 0, false)),
            }
        };
        let backend = async {
            match &self.redis {
                Some(store) => store
                    .get_for(context, &self.risk_key(raw_ip))
                    .await
                    .map_err(|_| {
                        self.record_storage_error();
                    })?
                    .map_or(Ok(0), |value| {
                        value.parse::<i64>().map_err(|_| {
                            self.record_storage_error();
                        })
                    }),
                None => Ok(0),
            }
        };
        let shared_trust = async {
            grants::shared_risk_at_with_context(self, raw_ip, context)
                .await
                .map_err(|()| {
                    self.record_storage_error();
                })
        };
        let ((observed, vouched, banned), shared, trust) =
            tokio::try_join!(persistent, backend, shared_trust)?;
        let local = self.local.lock().expect("challenge state");
        let revoked_before = local.revoked_before;
        let recent = local.risk.get(raw_ip).copied().unwrap_or_default();
        drop(local);
        let strike = self
            .adaptive
            .as_ref()
            .map_or(0, |adaptive| adaptive.strike(ip));
        let risk_at = shared.max(trust).max(recent);
        Ok(RiskSignal {
            observed_at: observed.max(risk_at).max(strike),
            risk_at,
            revoked_before,
            vouched_at: vouched,
            banned,
        })
    }

    pub(super) fn risk_key(&self, raw_ip: &str) -> String {
        format!(
            "{}:risk:{}",
            self.prefix,
            hex(digest(&SHA256, raw_ip.as_bytes()).as_ref())
        )
    }

    pub(super) async fn mark_risk(
        &self,
        raw_ip: &str,
        context: Option<&CallContext>,
    ) -> Result<(), ()> {
        let now = now_ms();
        let ttl = self.risk_retention();
        self.record_risk(raw_ip, now);
        if grants::mark_shared_risk_with_context(self, raw_ip, now, ttl, context)
            .await
            .is_err()
        {
            self.record_storage_error();
            return Err(());
        }
        Ok(())
    }

    pub(super) fn risk_retention(&self) -> Duration {
        Duration::from_secs(
            (self.ttl.max(self.risky_ttl).max(self.trust_ttl) + SKEW_MS / 1000).min(2_592_000)
                as u64,
        )
    }

    pub(super) fn record_risk(&self, raw_ip: &str, now: i64) {
        self.local
            .lock()
            .expect("challenge state")
            .record_risk(raw_ip, now);
    }

    pub(crate) fn record_storage_error(&self) {
        self.storage_errors.fetch_add(1, Relaxed);
    }
}
