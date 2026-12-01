use super::*;

impl Database {
    pub fn count_request(&self) {
        self.pending_requests.fetch_add(1, Relaxed);
    }

    pub async fn request_stats(&self) -> Result<u64, sqlx::Error> {
        let pool = self.migrated_pool()?;
        let persisted: i64 = time::timeout(
            QUERY_TIMEOUT,
            sqlx::query_scalar("SELECT total_requests FROM waf_request_stats WHERE id")
                .fetch_one(pool),
        )
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)??;
        Ok((persisted.max(0) as u64).wrapping_add(self.pending_requests.load(Relaxed)))
    }

    pub fn enqueue(&self, event: Arc<Event>) -> bool {
        if self.queue.try_send(event).is_err() {
            self.counters.dropped.fetch_add(1, Relaxed);
            false
        } else {
            true
        }
    }

    pub fn write_stats(&self) -> WriteStats {
        WriteStats {
            db_written: self.counters.written.load(Relaxed),
            db_dropped: self.counters.dropped.load(Relaxed),
            db_write_errors: self.counters.write_errors.load(Relaxed),
            db_request_write_errors: self.counters.request_write_errors.load(Relaxed),
            db_request_dropped: self.counters.request_dropped.load(Relaxed),
        }
    }

    pub async fn history(&self, filter: &Filter) -> Result<Vec<Value>, sqlx::Error> {
        let pool = self.migrated_pool()?;
        let rows = time::timeout(
            QUERY_TIMEOUT,
            sqlx::query_as::<
                _,
                (
                    i64,
                    ::time::OffsetDateTime,
                    String,
                    String,
                    String,
                    String,
                    String,
                    String,
                    String,
                    String,
                    String,
                    String,
                ),
            >(
                "SELECT id, ts, COALESCE(site, ''), COALESCE(ip, ''), COALESCE(method, ''),
                        COALESCE(path, ''), COALESCE(category, ''), COALESCE(rule, ''),
                        COALESCE(severity, 'medium'), COALESCE(action, ''),
                        COALESCE(user_agent, ''), COALESCE(detail, '')
                 FROM waf_events
                 WHERE ($1 = '' OR site = $1) AND ($2 = '' OR category = $2)
                   AND ($3 = '' OR severity = $3) AND ($4 = '' OR ip = $4)
                   AND ($5 = '' OR detail = 'ray=' || $5 OR detail LIKE 'ray=' || $5 || ';%')
                   AND ($6 = 0 OR id < $6)
                 ORDER BY ts DESC, id DESC
                 LIMIT $7",
            )
            .bind(&filter.site)
            .bind(&filter.category)
            .bind(&filter.severity)
            .bind(&filter.ip)
            .bind(&filter.ray)
            .bind(filter.before_id.unwrap_or_default())
            .bind(filter.limit as i64)
            .fetch_all(pool),
        )
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)??;
        rows.into_iter()
            .map(
                |(
                    id,
                    timestamp,
                    site,
                    ip,
                    method,
                    path,
                    category,
                    rule,
                    severity,
                    action,
                    user_agent,
                    detail,
                )| {
                    let timestamp = timestamp
                        .format(&::time::format_description::well_known::Rfc3339)
                        .map_err(|_| {
                            sqlx::Error::Protocol("invalid event timestamp".to_owned())
                        })?;
                    Ok(serde_json::json!({"id":id,"time":timestamp,"site":site,"ip":ip,"method":method,"path":path,"category":category,"rule":rule,"severity":severity,"action":action,"user_agent":user_agent,"detail":detail}))
                },
            )
            .collect()
    }

    pub async fn event_stats(
        &self,
    ) -> Result<(i64, std::collections::BTreeMap<String, i64>), sqlx::Error> {
        let pool = self.migrated_pool()?;
        let rows = time::timeout(
            QUERY_TIMEOUT,
            sqlx::query_as::<_, (String, i64)>(
                "SELECT category, event_count FROM waf_event_stats ORDER BY category",
            )
            .fetch_all(pool),
        )
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)??;
        let mut total = 0_i64;
        let mut by_category = std::collections::BTreeMap::new();
        for (category, count) in rows {
            total = total.wrapping_add(count);
            by_category.insert(category, count);
        }
        Ok((total, by_category))
    }

    pub async fn stats(&self) -> Result<Stats, sqlx::Error> {
        let total_requests = self.request_stats().await?;
        let (total_events, categories) = self.event_stats().await?;
        Ok(Stats {
            total_requests,
            total_events: total_events.max(0) as u64,
            by_category: categories
                .into_iter()
                .map(|(category, count)| (category, count.max(0) as u64))
                .collect(),
        })
    }

    pub async fn top_ips(&self, hours: i32, limit: i32) -> Result<Vec<Value>, sqlx::Error> {
        let pool = self.migrated_pool()?;
        let rows = time::timeout(
            QUERY_TIMEOUT,
            sqlx::query_as::<
                _,
                (
                    String,
                    i64,
                    Vec<String>,
                    Vec<String>,
                    ::time::OffsetDateTime,
                ),
            >(
                "WITH recent AS (
                    SELECT * FROM waf_ip_hour_stats
                    WHERE bucket >= date_trunc('hour', now() - make_interval(hours => $1))
                 ), ranked AS (
                    SELECT ip, sum(event_count)::bigint AS count, max(last_seen) AS last_seen
                    FROM recent GROUP BY ip ORDER BY count DESC LIMIT $2
                 )
                 SELECT ranked.ip, ranked.count,
                        COALESCE(array_agg(DISTINCT recent.category)
                                 FILTER (WHERE recent.category <> ''), ARRAY[]::text[]),
                        COALESCE(array_agg(DISTINCT recent.site)
                                 FILTER (WHERE recent.site <> ''), ARRAY[]::text[]),
                        ranked.last_seen
                 FROM ranked JOIN recent USING (ip)
                 GROUP BY ranked.ip, ranked.count, ranked.last_seen
                 ORDER BY ranked.count DESC",
            )
            .bind(hours)
            .bind(limit)
            .fetch_all(pool),
        )
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)??;
        rows.into_iter()
            .map(|(ip, count, categories, sites, last_seen)| {
                let last_seen = last_seen
                    .format(&::time::format_description::well_known::Rfc3339)
                    .map_err(|_| sqlx::Error::Protocol("invalid IP last-seen timestamp".into()))?;
                Ok(serde_json::json!({"ip":ip,"count":count,"categories":categories,"sites":sites,"last_seen":last_seen}))
            })
            .collect()
    }
}
