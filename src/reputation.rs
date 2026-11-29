use std::{collections::HashMap, net::IpAddr, sync::Arc, time::Duration};

use arc_swap::ArcSwap;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use tokio::{
    sync::{Mutex, watch},
    time::{MissedTickBehavior, interval, timeout},
};

use crate::{config::Reputation, events, postgres::Database};

pub mod rpc;

const TIMEOUT: Duration = Duration::from_secs(5);
type BanRow = (
    String,
    String,
    String,
    OffsetDateTime,
    Option<OffsetDateTime>,
);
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
    writes: Mutex<()>,
}

impl Store {
    pub fn new(database: Arc<Database>, policy: Reputation) -> Self {
        Self {
            database,
            policy,
            cached: ArcSwap::from_pointee(HashMap::new()),
            validated_at: Mutex::default(),
            writes: Mutex::new(()),
        }
    }

    pub async fn is_banned(&self, ip: IpAddr) -> bool {
        let now = OffsetDateTime::now_utc();
        let Some(expiry) = self.cached.load().get(&ip).copied() else {
            return false;
        };
        if expiry.is_some_and(|expiry| expiry < now) {
            self.cached.rcu(|old| {
                let mut next = (**old).clone();
                next.remove(&ip);
                next
            });
            self.validated_at.lock().await.remove(&ip);
            return false;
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
        match tokio::time::timeout(
            Duration::from_secs(1),
            self.database.is_banned(&ip.to_string()),
        )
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
                false
            }
            _ => true,
        }
    }

    pub async fn list(&self) -> Result<Vec<Ban>, sqlx::Error> {
        let pool = self.database.migrated_pool()?;
        let rows = bounded(
            sqlx::query_as::<_, BanRow>(
                "SELECT ip, COALESCE(reason, ''), COALESCE(source, ''), created_at, expires_at
             FROM waf_ip_bans WHERE expires_at IS NULL OR expires_at > now()
             ORDER BY created_at DESC",
            )
            .fetch_all(pool),
        )
        .await?;
        Ok(rows
            .into_iter()
            .map(|(ip, reason, source, created_at, expires_at)| Ban {
                ip,
                reason,
                source,
                created_at,
                expires_at,
            })
            .collect())
    }

    pub async fn add(&self, ip: IpAddr, reason: &str, hours: i32) -> Result<(), sqlx::Error> {
        let _write = self.writes.lock().await;
        let pool = self.database.migrated_pool()?;
        let expires = bounded(sqlx::query_scalar::<_, Option<OffsetDateTime>>(
            "INSERT INTO waf_ip_bans (ip, reason, source, expires_at)
             VALUES ($1, $2, 'manual', CASE WHEN $3 <> 0 THEN now() + make_interval(hours => $3) END)
             ON CONFLICT (ip) DO UPDATE SET reason = EXCLUDED.reason, source = EXCLUDED.source,
                 expires_at = EXCLUDED.expires_at, created_at = now()
             RETURNING expires_at",
        ).bind(ip.to_string()).bind(reason).bind(hours).fetch_one(pool)).await?;
        self.cached.rcu(|old| {
            let mut next = (**old).clone();
            next.insert(ip, expires);
            next
        });
        self.validated_at.lock().await.remove(&ip);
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
        Ok(())
    }

    pub async fn refresh(&self) -> Result<(), sqlx::Error> {
        let _write = self.writes.lock().await;
        let pool = self.database.migrated_pool()?;
        let rows = bounded(sqlx::query_as::<_, (String, Option<OffsetDateTime>)>(
            "SELECT ip, expires_at FROM waf_ip_bans WHERE expires_at IS NULL OR expires_at > now()",
        ).fetch_all(pool)).await?;
        let bans = rows
            .into_iter()
            .filter_map(|(ip, expires)| Some((ip.parse::<IpAddr>().ok()?, expires)))
            .collect();
        self.cached.store(Arc::new(bans));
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
        let (ips, reasons): (Vec<_>, Vec<_>) = unique.into_iter().unzip();
        let inserted = bounded(
            sqlx::query_as::<_, (String, String, Option<OffsetDateTime>)>(
                "INSERT INTO waf_ip_bans (ip, reason, source, expires_at)
             SELECT candidate.ip, candidate.reason, 'auto',
                    CASE WHEN $3 <> 0 THEN now() + make_interval(hours => $3) END
             FROM unnest($1::text[], $2::text[]) AS candidate(ip, reason)
             ORDER BY candidate.ip
             ON CONFLICT (ip) DO UPDATE SET reason = EXCLUDED.reason, source = EXCLUDED.source,
                 expires_at = EXCLUDED.expires_at, created_at = now()
             RETURNING ip, reason, expires_at",
            )
            .bind(ips)
            .bind(reasons)
            .bind(self.policy.ban_hours)
            .fetch_all(pool),
        )
        .await?;
        let mut next = (**self.cached.load()).clone();
        for (ip, reason, expires) in inserted {
            if let Ok(ip) = ip.parse::<IpAddr>() {
                next.insert(ip, expires);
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
