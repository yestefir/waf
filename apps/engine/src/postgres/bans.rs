use super::*;

impl Database {
    pub fn is_ban_capacity_error(error: &sqlx::Error) -> bool {
        matches!(error, sqlx::Error::Protocol(message) if message.to_string().starts_with("active IP ban capacity"))
    }

    pub async fn active_bans(&self) -> Result<Vec<BanRecord>, sqlx::Error> {
        let pool = self.migrated_pool()?;
        time::timeout(QUERY_TIMEOUT, async {
            sqlx::query(
                "DELETE FROM waf_ip_bans WHERE ip IN (
                    SELECT ip FROM waf_ip_bans WHERE expires_at <= clock_timestamp()
                    ORDER BY expires_at LIMIT $1
                )",
            )
                .bind(IP_BAN_PURGE_BATCH)
                .execute(pool)
                .await?;
            let count: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM waf_ip_bans WHERE expires_at IS NULL OR expires_at > clock_timestamp()",
            )
            .fetch_one(pool)
            .await?;
            if count > MAX_ACTIVE_IP_BANS {
                return Err(sqlx::Error::Protocol(
                    format!(
                        "active IP ban count {count} exceeds capacity {MAX_ACTIVE_IP_BANS}"
                    )
                    .into(),
                ));
            }
            sqlx::query_as::<
                _,
                (
                    String,
                    String,
                    String,
                    ::time::OffsetDateTime,
                    Option<::time::OffsetDateTime>,
                ),
            >(
                "SELECT ip, COALESCE(reason, ''), COALESCE(source, ''), created_at, expires_at FROM waf_ip_bans
             WHERE expires_at IS NULL OR expires_at > clock_timestamp() ORDER BY created_at DESC",
            )
            .fetch_all(pool)
            .await
        })
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)?
        .map(|rows| {
            rows.into_iter()
                .map(|(ip, reason, source, created_at, expires_at)| BanRecord {
                    ip,
                    reason,
                    source,
                    created_at,
                    expires_at,
                })
                .collect()
        })
    }

    pub async fn is_banned(&self, ip: &str) -> Result<bool, sqlx::Error> {
        let pool = self.migrated_pool()?;
        sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM waf_ip_bans WHERE ip = $1 AND (expires_at IS NULL OR expires_at > now()))"
        ).bind(ip).fetch_one(pool).await
    }

    pub async fn add_ban(
        &self,
        ip: &str,
        reason: &str,
        source: &str,
        expires_at: Option<::time::OffsetDateTime>,
    ) -> Result<Option<::time::OffsetDateTime>, sqlx::Error> {
        let pool = self.migrated_pool()?;
        time::timeout(QUERY_TIMEOUT, async {
            let mut tx = pool.begin().await?;
            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(IP_BAN_CAPACITY_LOCK)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "DELETE FROM waf_ip_bans WHERE ip IN (
                    SELECT ip FROM waf_ip_bans WHERE expires_at <= clock_timestamp()
                    ORDER BY expires_at LIMIT $1
                )",
            )
                .bind(IP_BAN_PURGE_BATCH)
                .execute(&mut *tx)
                .await?;
            let already_active: bool = sqlx::query_scalar(
                "SELECT EXISTS (SELECT 1 FROM waf_ip_bans WHERE ip = $1 AND (expires_at IS NULL OR expires_at > clock_timestamp()))",
            )
            .bind(ip)
            .fetch_one(&mut *tx)
            .await?;
            if !already_active {
                let count: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM waf_ip_bans WHERE expires_at IS NULL OR expires_at > clock_timestamp()",
                )
                .fetch_one(&mut *tx)
                .await?;
                if count >= MAX_ACTIVE_IP_BANS {
                    return Err(sqlx::Error::Protocol(
                        format!("active IP ban capacity {MAX_ACTIVE_IP_BANS} reached").into(),
                    ));
                }
            }
            let expires = sqlx::query_scalar::<_, Option<::time::OffsetDateTime>>(
                "INSERT INTO waf_ip_bans (ip, reason, source, expires_at) VALUES ($1, $2, $3, $4)
             ON CONFLICT (ip) DO UPDATE SET reason = EXCLUDED.reason, source = EXCLUDED.source,
             expires_at = EXCLUDED.expires_at, created_at = now()
             RETURNING expires_at",
            )
            .bind(ip)
            .bind(reason)
            .bind(source)
            .bind(expires_at)
            .fetch_one(&mut *tx)
            .await?;
            tx.commit().await?;
            Ok(expires)
        })
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)?
    }

    pub async fn add_ban_for_hours(
        &self,
        ip: &str,
        reason: &str,
        source: &str,
        hours: i32,
    ) -> Result<Option<::time::OffsetDateTime>, sqlx::Error> {
        let pool = self.migrated_pool()?;
        let expires_at = time::timeout(
            QUERY_TIMEOUT,
            sqlx::query_scalar::<_, Option<::time::OffsetDateTime>>(
                "SELECT CASE WHEN $1 > 0 THEN clock_timestamp() + make_interval(hours => $1) END",
            )
            .bind(hours)
            .fetch_one(pool),
        )
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)??;
        self.add_ban(ip, reason, source, expires_at).await
    }

    pub async fn add_auto_bans(
        &self,
        ips: &[String],
        reasons: &[String],
        hours: i32,
    ) -> Result<Vec<(String, String, Option<::time::OffsetDateTime>)>, sqlx::Error> {
        if ips.len() != reasons.len() {
            return Err(sqlx::Error::Protocol("invalid automatic ban batch".into()));
        }
        if ips.is_empty() {
            return Ok(Vec::new());
        }
        let pool = self.migrated_pool()?;
        time::timeout(QUERY_TIMEOUT, async {
            let mut tx = pool.begin().await?;
            sqlx::query("SELECT pg_advisory_xact_lock($1)")
                .bind(IP_BAN_CAPACITY_LOCK)
                .execute(&mut *tx)
                .await?;
            sqlx::query(
                "DELETE FROM waf_ip_bans WHERE ip IN (
                    SELECT ip FROM waf_ip_bans WHERE expires_at <= clock_timestamp()
                    ORDER BY expires_at LIMIT $1
                )",
            )
                .bind(IP_BAN_PURGE_BATCH)
                .execute(&mut *tx)
                .await?;
            let count: i64 = sqlx::query_scalar(
                "SELECT count(*) FROM waf_ip_bans WHERE expires_at IS NULL OR expires_at > clock_timestamp()",
            )
            .fetch_one(&mut *tx)
            .await?;
            let remaining = (MAX_ACTIVE_IP_BANS - count).max(0);
            let inserted = sqlx::query_as::<
                _,
                (String, String, Option<::time::OffsetDateTime>),
            >(
                "WITH candidates AS (
                    SELECT DISTINCT ON (candidate.ip) candidate.ip, candidate.reason
                    FROM unnest($1::text[], $2::text[]) AS candidate(ip, reason)
                    ORDER BY candidate.ip
                 ), active_existing AS (
                    SELECT c.ip, c.reason FROM candidates c
                    JOIN waf_ip_bans b ON b.ip = c.ip
                    WHERE b.expires_at IS NULL OR b.expires_at > clock_timestamp()
                 ), new_candidates AS (
                    SELECT c.ip, c.reason FROM candidates c
                    WHERE NOT EXISTS (
                        SELECT 1 FROM waf_ip_bans b WHERE b.ip = c.ip
                          AND (b.expires_at IS NULL OR b.expires_at > clock_timestamp())
                    )
                    ORDER BY c.ip LIMIT $4
                 ), selected AS (
                    SELECT ip, reason FROM active_existing
                    UNION ALL
                    SELECT ip, reason FROM new_candidates
                 )
                 INSERT INTO waf_ip_bans (ip, reason, source, expires_at)
                 SELECT ip, reason, 'auto',
                    CASE WHEN $3 <> 0 THEN clock_timestamp() + make_interval(hours => $3) END
                 FROM selected
                 ON CONFLICT (ip) DO UPDATE SET reason = EXCLUDED.reason, source = EXCLUDED.source,
                    expires_at = EXCLUDED.expires_at, created_at = now()
                 RETURNING ip, reason, expires_at",
            )
            .bind(ips)
            .bind(reasons)
            .bind(hours)
            .bind(remaining)
            .fetch_all(&mut *tx)
            .await?;
            tx.commit().await?;
            Ok(inserted)
        })
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)?
    }

    pub async fn remove_ban(&self, ip: &str) -> Result<(), sqlx::Error> {
        let pool = self.migrated_pool()?;
        time::timeout(
            QUERY_TIMEOUT,
            sqlx::query("DELETE FROM waf_ip_bans WHERE ip = $1")
                .bind(ip)
                .execute(pool),
        )
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)?
        .map(|_| ())
    }

    pub async fn record_identity_link(
        &self,
        account_ref: &str,
        old_ip: &str,
        new_ip: &str,
        vouched: bool,
    ) -> Result<(), sqlx::Error> {
        let pool = self.migrated_pool()?;
        let old_ip = (!old_ip.is_empty()).then_some(old_ip);
        time::timeout(QUERY_TIMEOUT, sqlx::query(
            "INSERT INTO waf_identity_links (account_ref, old_ip, new_ip, vouched) VALUES ($1, $2, $3, $4)"
        ).bind(account_ref).bind(old_ip).bind(new_ip).bind(vouched).execute(pool)).await
            .map_err(|_| sqlx::Error::PoolTimedOut)?.map(|_| ())
    }

    pub async fn ban_candidates(
        &self,
        hours: i32,
        threshold: i64,
    ) -> Result<Vec<BanCandidate>, sqlx::Error> {
        let pool = self.migrated_pool()?;
        time::timeout(Duration::from_secs(10), sqlx::query_as::<_, (String, i64, Vec<String>, i64, i64)>(
            "SELECT e.ip, count(*) AS count, COALESCE(array_agg(DISTINCT e.category), ARRAY[]::text[]),
             count(DISTINCT NULLIF(e.rule, '')), count(DISTINCT e.category)
             FROM waf_events e WHERE e.ts > now() - make_interval(hours => $1) AND e.action = 'blocked'
             AND e.category NOT IN ('reputation', 'limit', 'rate_limit', 'data_leak', 'path_shield', 'reader_shield', 'bad_user_agent', 'reconnaissance')
             AND e.ip <> '' AND NOT EXISTS (SELECT 1 FROM waf_ip_bans b WHERE b.ip = e.ip AND (b.expires_at IS NULL OR b.expires_at > now()))
             GROUP BY e.ip HAVING count(*) >= $2 AND count(DISTINCT NULLIF(e.rule, '')) >= 2
             ORDER BY count DESC LIMIT 500"
        ).bind(hours).bind(threshold).fetch_all(pool)).await.map_err(|_| sqlx::Error::PoolTimedOut)?
            .map(|rows| rows.into_iter().map(|(ip, count, categories, unique_rules, unique_categories)| BanCandidate { ip, count, categories, unique_rules, unique_categories }).collect())
    }

    pub async fn offenders(
        &self,
        hours: i32,
        threshold: i64,
        days: i64,
    ) -> Result<Vec<Offender>, sqlx::Error> {
        let pool = self.migrated_pool()?;
        time::timeout(
            QUERY_TIMEOUT,
            sqlx::query_as::<_, (String, i64, i64, Vec<String>)>(
                "SELECT e.ip, count(*) AS count, count(DISTINCT date_trunc('day', e.ts)) AS days,
             COALESCE(array_agg(DISTINCT e.category), ARRAY[]::text[])
             FROM waf_events e WHERE e.ts > now() - make_interval(hours => $1) AND e.ip <> ''
             AND e.category NOT IN ('reputation', 'test', 'closing') GROUP BY e.ip
             HAVING count(*) >= $2 AND count(DISTINCT date_trunc('day', e.ts)) >= $3
             ORDER BY count DESC LIMIT 1000",
            )
            .bind(hours)
            .bind(threshold)
            .bind(days)
            .fetch_all(pool),
        )
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)?
        .map(|rows| {
            rows.into_iter()
                .map(|(ip, count, days, categories)| Offender {
                    ip,
                    count,
                    days,
                    categories,
                })
                .collect()
        })
    }
}
