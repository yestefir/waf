use std::{collections::HashMap, net::IpAddr, sync::Arc, time::Duration};

use arc_swap::ArcSwap;
use moka::future::Cache;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::{
    sync::{Mutex, watch},
    time::{MissedTickBehavior, interval, timeout},
};

use crate::{config::Reputation, events, postgres::Database};

pub mod rpc;

const TIMEOUT: Duration = Duration::from_secs(5);
const BAN_CHECK_TIMEOUT: Duration = Duration::from_secs(1);
const BAN_CHECK_CACHE_TTL: Duration = Duration::from_secs(1);
const BAN_CHECK_CACHE_CAPACITY: u64 = 100_000;
type Candidate = (String, i64, i64, Vec<String>);

#[derive(Deserialize, Serialize)]
pub struct Ban {
    pub(crate) ip: String,
    pub(crate) reason: String,
    pub(crate) source: String,
    #[serde(with = "time::serde::rfc3339")]
    pub(crate) created_at: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339::option")]
    pub(crate) expires_at: Option<OffsetDateTime>,
}

#[derive(Clone)]
pub enum Admin {
    Local(Arc<Store>),
    Module(Arc<rpc::Peer>),
}

impl Admin {
    pub async fn ready(&self) -> bool {
        match self {
            Self::Local(store) => store.ready().await,
            Self::Module(peer) => peer.ready().await,
        }
    }

    pub async fn list(&self) -> Option<Vec<Ban>> {
        match self {
            Self::Local(store) => store.list().await.ok(),
            Self::Module(peer) => peer.list().await.ok(),
        }
    }

    pub async fn add(&self, ip: IpAddr, reason: &str, hours: i32) -> bool {
        match self {
            Self::Local(store) => store.add(ip, reason, hours).await.is_ok(),
            Self::Module(peer) => peer.add(ip, reason, hours).await.is_ok(),
        }
    }

    pub async fn remove(&self, ip: IpAddr) -> bool {
        match self {
            Self::Local(store) => store.remove(ip).await.is_ok(),
            Self::Module(peer) => peer.remove(ip).await.is_ok(),
        }
    }
}

pub struct Store {
    database: Arc<Database>,
    policy: Reputation,
    cached: ArcSwap<HashMap<IpAddr, Option<OffsetDateTime>>>,
    validated_at: Mutex<HashMap<IpAddr, tokio::time::Instant>>,
    checks: Cache<IpAddr, bool>,
    writes: Mutex<()>,
}

impl Store {
    pub fn new(database: Arc<Database>, policy: Reputation) -> Self {
        Self {
            database,
            policy,
            cached: ArcSwap::from_pointee(HashMap::new()),
            validated_at: Mutex::default(),
            checks: Cache::builder()
                .max_capacity(BAN_CHECK_CACHE_CAPACITY)
                .time_to_live(BAN_CHECK_CACHE_TTL)
                .build(),
            writes: Mutex::new(()),
        }
    }

    pub async fn is_banned(&self, ip: IpAddr) -> bool {
        let now = OffsetDateTime::now_utc();
        let Some(expiry) = self.cached.load().get(&ip).copied() else {
            return self.check_uncached(ip).await;
        };
        if expiry.is_some_and(|expiry| expiry < now) {
            self.cached.rcu(|old| {
                let mut next = (**old).clone();
                next.remove(&ip);
                next
            });
            self.validated_at.lock().await.remove(&ip);
            self.checks.invalidate(&ip).await;
            return self.check_uncached(ip).await;
        }
        if self
            .validated_at
            .lock()
            .await
            .get(&ip)
            .is_some_and(|validated| validated.elapsed() < Duration::from_secs(5))
        {
            return true;
        }
        match tokio::time::timeout(BAN_CHECK_TIMEOUT, self.database.is_banned(&ip.to_string()))
            .await
        {
            Ok(Ok(true)) => {
                self.validated_at
                    .lock()
                    .await
                    .insert(ip, tokio::time::Instant::now());
                true
            }
            Ok(Ok(false)) => {
                self.cached.rcu(|old| {
                    let mut next = (**old).clone();
                    next.remove(&ip);
                    next
                });
                self.validated_at.lock().await.remove(&ip);
                self.checks.insert(ip, false).await;
                false
            }
            _ => {
                self.validated_at
                    .lock()
                    .await
                    .insert(ip, tokio::time::Instant::now());
                true
            }
        }
    }

    async fn check_uncached(&self, ip: IpAddr) -> bool {
        self.checks
            .get_with(ip, async {
                match tokio::time::timeout(
                    BAN_CHECK_TIMEOUT,
                    self.database.is_banned(&ip.to_string()),
                )
                .await
                {
                    Ok(Ok(banned)) => banned,
                    _ => true,
                }
            })
            .await
    }

    pub async fn ready(&self) -> bool {
        timeout(BAN_CHECK_TIMEOUT, self.database.ready())
            .await
            .is_ok_and(|ready| ready)
    }

    pub async fn list(&self) -> Result<Vec<Ban>, sqlx::Error> {
        Ok(self
            .database
            .active_bans()
            .await?
            .into_iter()
            .map(|record| Ban {
                ip: record.ip,
                reason: record.reason,
                source: record.source,
                created_at: record.created_at,
                expires_at: record.expires_at,
            })
            .collect())
    }

    pub async fn add(&self, ip: IpAddr, reason: &str, hours: i32) -> Result<(), sqlx::Error> {
        let _write = self.writes.lock().await;
        if !self.cached.load().contains_key(&ip)
            && self.cached.load().len() >= crate::postgres::MAX_ACTIVE_IP_BANS as usize
        {
            self.refresh_locked().await?;
        }
        let expires = self
            .database
            .add_ban_for_hours(&ip.to_string(), reason, "manual", hours)
            .await?;
        self.cached.rcu(|old| {
            let mut next = (**old).clone();
            next.insert(ip, expires);
            next
        });
        self.validated_at.lock().await.remove(&ip);
        self.checks.invalidate(&ip).await;
        Ok(())
    }

    pub async fn remove(&self, ip: IpAddr) -> Result<(), sqlx::Error> {
        let _write = self.writes.lock().await;
        let pool = self.database.migrated_pool()?;
        bounded(
            sqlx::query("DELETE FROM waf_ip_bans WHERE ip = $1")
                .bind(ip.to_string())
                .execute(pool),
        )
        .await?;
        self.cached.rcu(|old| {
            let mut next = (**old).clone();
            next.remove(&ip);
            next
        });
        self.validated_at.lock().await.remove(&ip);
        self.checks.invalidate(&ip).await;
        Ok(())
    }

    pub async fn refresh(&self) -> Result<(), sqlx::Error> {
        let _write = self.writes.lock().await;
        self.refresh_locked().await
    }

    async fn refresh_locked(&self) -> Result<(), sqlx::Error> {
        let mut bans = HashMap::new();
        for record in self.database.active_bans().await? {
            let ip = record
                .ip
                .parse::<IpAddr>()
                .map_err(|_| sqlx::Error::Protocol("invalid IP in ban database".into()))?;
            bans.insert(ip, record.expires_at);
        }
        self.cached.store(Arc::new(bans));
        self.checks.invalidate_all();
        let current = self
            .cached
            .load()
            .keys()
            .copied()
            .collect::<std::collections::HashSet<_>>();
        self.validated_at
            .lock()
            .await
            .retain(|ip, _| current.contains(ip));
        Ok(())
    }

    async fn scan(&self, events: &events::Store) -> Result<(), sqlx::Error> {
        let _write = self.writes.lock().await;
        let pool = self.database.migrated_pool()?;
        let candidates = bounded(
            sqlx::query_as::<_, Candidate>(
                "SELECT e.ip, count(*), count(DISTINCT NULLIF(e.rule, '')),
                    array_agg(DISTINCT e.category)
             FROM waf_events AS e
             WHERE e.ts > now() - make_interval(hours => $1)
               AND e.action = 'blocked' AND e.ip <> ''
               AND e.category NOT IN ('reputation', 'limit', 'rate_limit', 'data_leak',
                   'path_shield', 'reader_shield', 'bad_user_agent', 'reconnaissance')
               AND NOT EXISTS (
                   SELECT 1 FROM waf_ip_bans AS b WHERE b.ip = e.ip
                     AND (b.expires_at IS NULL OR b.expires_at > now())
               )
             GROUP BY e.ip
             HAVING count(*) >= $2 AND count(DISTINCT NULLIF(e.rule, '')) >= 2
             ORDER BY count(*) DESC LIMIT 500",
            )
            .bind(self.policy.window_hours)
            .bind(self.policy.threshold)
            .fetch_all(pool),
        )
        .await?;
        let mut unique = HashMap::new();
        for (ip, count, rules, categories) in candidates {
            if let Ok(ip) = ip.parse::<IpAddr>() {
                unique
                    .entry(ip.to_canonical().to_string())
                    .or_insert_with(|| automatic_reason(count, rules, &categories));
            }
        }
        if unique.is_empty() {
            return Ok(());
        }
        if self.cached.load().len().saturating_add(unique.len())
            > crate::postgres::MAX_ACTIVE_IP_BANS as usize
        {
            self.refresh_locked().await?;
        }
        let (ips, reasons): (Vec<_>, Vec<_>) = unique.into_iter().unzip();
        let inserted = self
            .database
            .add_auto_bans(&ips, &reasons, self.policy.ban_hours)
            .await?;
        if inserted.len() < ips.len() {
            tracing::warn!("active IP ban capacity reached; some automatic bans were skipped");
        }
        let mut next = (**self.cached.load()).clone();
        for (ip, reason, expires) in inserted {
            if let Ok(ip) = ip.parse::<IpAddr>() {
                next.insert(ip, expires);
                self.checks.invalidate(&ip).await;
                events.record_auto_ban(ip, &reason);
                tracing::info!("reputation: oto-ban {} ({})", ip, reason);
            }
        }
        self.cached.store(Arc::new(next));
        Ok(())
    }

    pub async fn run(self: Arc<Self>, events: Arc<events::Store>, mut stop: watch::Receiver<bool>) {
        let mut refresh = interval(Duration::from_secs(self.policy.refresh_interval_seconds));
        let mut scan = interval(Duration::from_secs(self.policy.scan_interval_seconds));
        refresh.set_missed_tick_behavior(MissedTickBehavior::Delay);
        scan.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            tokio::select! {
                biased;
                () = async { let _ = stop.wait_for(|stop| *stop).await; } => return,
                _ = refresh.tick() => {
                    if let Err(error) = self.refresh().await {
                        tracing::debug!(%error, "IP reputation refresh failed");
                    }
                }
                _ = scan.tick(), if self.policy.auto_ban => {
                    if let Err(error) = self.scan(&events).await {
                        tracing::debug!(%error, "IP reputation scan failed");
                    }
                }
            }
        }
    }
}

fn automatic_reason(count: i64, rules: i64, categories: &[String]) -> String {
    let categories = if categories.is_empty() {
        "saldırı".to_owned()
    } else {
        categories[..categories.len().min(4)].join(", ")
    };
    format!("otomatik: {count} engel, {rules} farklı rule ({categories})")
}

async fn bounded<T>(query: impl Future<Output = Result<T, sqlx::Error>>) -> Result<T, sqlx::Error> {
    timeout(TIMEOUT, query)
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)?
}
