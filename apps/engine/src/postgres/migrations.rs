use super::*;

pub(super) const GO_MIGRATIONS: &[(i64, &str, &str)] = &[
    (
        1791326328638,
        "InitialState",
        "a53259b19628e1a3b2fc8b35593d52eab481cbbc9ebef2d05c6241d8b0aeef38",
    ),
    (
        1791326641545,
        "KnownVisitors",
        "391b97d60adcc162ad786f98daabb66a1b4c7aa7e432c41cb9fd09e882d2ad25",
    ),
    (
        1791450000000,
        "IdentityLinks",
        "b9e8ad757511a04154e75f984016ef7e134eb36b50ac3dd54c4781bfc4fecb25",
    ),
];

pub(super) const MIGRATIONS: &[(i64, &str, &str)] = &[
    (
        1,
        "EventStorage",
        include_str!("../../migrations/0001_event_storage.sql"),
    ),
    (
        2,
        "RuleStorage",
        include_str!("../../migrations/0002_rule_storage.sql"),
    ),
    (
        3,
        "IpBans",
        include_str!("../../migrations/0003_ip_bans.sql"),
    ),
    (
        4,
        "IpShareReports",
        include_str!("../../migrations/0004_ip_share_reports.sql"),
    ),
    (
        5,
        "Visitors",
        include_str!("../../migrations/0005_visitors.sql"),
    ),
    (
        6,
        "VisitorObservations",
        include_str!("../../migrations/0006_visitor_observations.sql"),
    ),
    (
        7,
        "DropLegacyRuntimeState",
        "DROP TABLE IF EXISTS waf_runtime_state;",
    ),
    (
        8,
        "LockAggregateBackfill",
        include_str!("../../migrations/0008_lock_aggregate_backfill.sql"),
    ),
];

impl MigrationSettings {
    pub(super) fn from_config(cfg: &config::Postgres) -> Self {
        Self {
            allow_drift: cfg.migrations_allow_drift,
            table: cfg.migrations_table.clone(),
            lock_timeout: Duration::from_secs(if cfg.migrations_lock_timeout_seconds > 0 {
                cfg.migrations_lock_timeout_seconds as u64
            } else {
                60
            }),
            timeout: Duration::from_secs(if cfg.migrations_timeout_seconds > 0 {
                cfg.migrations_timeout_seconds as u64
            } else {
                600
            }),
        }
    }
}

pub(super) async fn acquire_migration_lock(
    connection: &mut PgConnection,
    timeout: Duration,
) -> Result<(), sqlx::Error> {
    let deadline = std::time::Instant::now() + timeout;
    let mut waiting_logged = false;
    loop {
        let acquired: bool =
            sqlx::query_scalar("SELECT pg_try_advisory_lock(hashtext('waf:migrations'))")
                .fetch_one(&mut *connection)
                .await?;
        if acquired {
            return Ok(());
        }
        if !waiting_logged {
            tracing::info!(
                timeout_seconds = timeout.as_secs(),
                "migrate: another instance is migrating, waiting up to {}s",
                timeout.as_secs()
            );
            waiting_logged = true;
        }
        if std::time::Instant::now() >= deadline {
            return Err(sqlx::Error::Protocol(
                format!(
                    "migrate: timed out after {}s waiting for the migration lock",
                    timeout.as_secs()
                )
                .into(),
            ));
        }
        time::sleep(Duration::from_millis(250)).await;
    }
}

pub(super) async fn release_migration_lock(connection: &mut PgConnection) {
    let _ = time::timeout(
        Duration::from_secs(5),
        sqlx::query("SELECT pg_advisory_unlock(hashtext('waf:migrations'))")
            .execute(&mut *connection),
    )
    .await;
}

pub(super) fn migration_checksum(sql: &str) -> ring::digest::Digest {
    ring::digest::digest(&ring::digest::SHA256, sql.replace("\r\n", "\n").as_bytes())
}

pub(super) fn migration_checksum_matches(version: i64, applied: &[u8], expected: &[u8]) -> bool {
    const PREVIOUS_LOCK_BACKFILL_CHECKSUM: [u8; 32] = [
        0x53, 0x93, 0x7d, 0x0a, 0x63, 0x95, 0x91, 0xa8, 0x74, 0xd2, 0x9b, 0x5a, 0xf1, 0x51, 0xad,
        0x45, 0x75, 0x60, 0xab, 0x38, 0x40, 0x28, 0x82, 0xd3, 0xa9, 0x43, 0x85, 0xed, 0x10, 0x87,
        0x67, 0xde,
    ];
    applied == expected || (version == 8 && applied == PREVIOUS_LOCK_BACKFILL_CHECKSUM)
}

pub(super) fn go_migration_timestamp(value: ::time::OffsetDateTime) -> String {
    let value = value.to_offset(::time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        value.year(),
        u8::from(value.month()),
        value.day(),
        value.hour(),
        value.minute(),
        value.second(),
    )
}

impl Database {
    pub(crate) fn migrated_pool(&self) -> Result<&PgPool, sqlx::Error> {
        self.migrated
            .load(Relaxed)
            .then_some(&self.pool)
            .ok_or(sqlx::Error::PoolTimedOut)
    }

    pub async fn migration_summary(&self) -> Result<MigrationSummary, sqlx::Error> {
        self.migration_summary_with_timeout(QUERY_TIMEOUT).await
    }

    pub(super) async fn migration_summary_with_timeout(
        &self,
        timeout: Duration,
    ) -> Result<MigrationSummary, sqlx::Error> {
        time::timeout(timeout, async {
            let table = &self.migrations.table;
            let exists: bool = sqlx::query_scalar("SELECT to_regclass($1) IS NOT NULL")
                .bind(table)
                .fetch_one(&self.pool)
                .await?;
            let rows = if exists {
                sqlx::query_as::<_, (i64, String, String, ::time::OffsetDateTime, i32)>(
                    AssertSqlSafe(format!(
                        "SELECT id, name, checksum, applied_at, duration_ms FROM {table} ORDER BY id"
                    )),
                )
                .fetch_all(&self.pool)
                .await?
            } else {
                Vec::new()
            };
            let pending = GO_MIGRATIONS
                .iter()
                .filter(|(id, _, _)| !rows.iter().any(|row| row.0 == *id))
                .map(|&(id, name, _)| MigrationItem {
                    id,
                    name: name.to_owned(),
                    applied_at: None,
                    duration_ms: None,
                    note: None,
                })
                .collect::<Vec<_>>();
            let mut applied = Vec::new();
            let mut drifted = Vec::new();
            let mut unknown = Vec::new();
            for (id, name, checksum, applied_at, duration_ms) in rows {
                let definition = GO_MIGRATIONS.iter().find(|entry| entry.0 == id);
                let mut item = MigrationItem {
                    id,
                    name: name.clone(),
                    applied_at: Some(go_migration_timestamp(applied_at)),
                    duration_ms: (duration_ms != 0).then_some(i64::from(duration_ms)),
                    note: None,
                };
                applied.push(item.clone());
                match definition {
                    Some((_, expected_name, _)) if !name.eq_ignore_ascii_case(expected_name) => {
                        item.note = Some(format!("name was {name:?}, now {expected_name:?}"));
                        drifted.push(item);
                    }
                    Some((_, _, expected_checksum)) if checksum != *expected_checksum => {
                        item.note = Some("SQL changed after it was applied".to_owned());
                        drifted.push(item);
                    }
                    None => {
                        item.note =
                            Some("recorded in the database but unknown to this build".to_owned());
                        unknown.push(item);
                    }
                    _ => {}
                }
            }
            Ok(MigrationSummary {
                table: table.clone(),
                clean: pending.is_empty() && drifted.is_empty(),
                applied,
                pending,
                drifted,
                unknown,
            })
        })
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)?
    }

    pub(super) async fn rust_migration_counts(&self) -> Result<(usize, usize), sqlx::Error> {
        let exists: bool =
            sqlx::query_scalar("SELECT to_regclass('waf_rust_migrations') IS NOT NULL")
                .fetch_one(&self.pool)
                .await?;
        if !exists {
            return Ok((MIGRATIONS.len(), 0));
        }
        let applied = sqlx::query_as::<_, (i64, Vec<u8>)>(
            "SELECT version, checksum FROM waf_rust_migrations",
        )
        .fetch_all(&self.pool)
        .await?;
        let pending = MIGRATIONS
            .iter()
            .filter(|(version, _, _)| !applied.iter().any(|entry| entry.0 == *version))
            .count();
        let drifted = MIGRATIONS
            .iter()
            .filter(|(version, _, migration)| {
                let checksum = migration_checksum(migration);
                applied
                    .iter()
                    .find(|entry| entry.0 == *version)
                    .is_some_and(|entry| {
                        !migration_checksum_matches(*version, &entry.1, checksum.as_ref())
                    })
            })
            .count();
        Ok((pending, drifted))
    }

    pub(super) async fn migrate(&self) -> Result<(), sqlx::Error> {
        let pooled = self.pool.acquire().await?;
        let mut connection = pooled.detach();
        if let Err(error) =
            acquire_migration_lock(&mut connection, self.migrations.lock_timeout).await
        {
            let _ = connection.close().await;
            return Err(error);
        }
        let result = self.migrate_locked(&mut connection).await;
        release_migration_lock(&mut connection).await;
        let _ = connection.close().await;
        result
    }

    pub(super) async fn migrate_locked(
        &self,
        connection: &mut PgConnection,
    ) -> Result<(), sqlx::Error> {
        let table = &self.migrations.table;
        let mut tx = connection.begin().await?;
        sqlx::raw_sql(AssertSqlSafe(format!(
            "CREATE TABLE IF NOT EXISTS waf_rust_migrations (
                 version BIGINT PRIMARY KEY,
                 checksum BYTEA NOT NULL
             );
             ALTER TABLE waf_rust_migrations ADD COLUMN IF NOT EXISTS applied_at TIMESTAMPTZ,
                 ADD COLUMN IF NOT EXISTS duration_ms BIGINT;
             CREATE TABLE IF NOT EXISTS {table} (
                 id BIGINT PRIMARY KEY,
                 name TEXT NOT NULL,
                 checksum TEXT NOT NULL,
                 applied_at TIMESTAMPTZ NOT NULL DEFAULT now(),
                 duration_ms INTEGER NOT NULL DEFAULT 0
             );"
        )))
        .execute(&mut *tx)
        .await?;
        tx.commit().await?;

        let applied_rust = sqlx::query_as::<_, (i64, Vec<u8>)>(
            "SELECT version, checksum FROM waf_rust_migrations ORDER BY version",
        )
        .fetch_all(&mut *connection)
        .await?;
        for (version, _) in &applied_rust {
            if !MIGRATIONS.iter().any(|migration| migration.0 == *version) {
                tracing::warn!(
                    version,
                    "PostgreSQL Rust migration is recorded but unknown to this build; ignoring"
                );
            }
        }
        let max_applied_rust = applied_rust
            .iter()
            .map(|migration| migration.0)
            .max()
            .unwrap_or_default();

        let mut tx = connection.begin().await?;
        let applied_go = sqlx::query_as::<_, (i64, String, String)>(AssertSqlSafe(format!(
            "SELECT id, name, checksum FROM {table} ORDER BY id"
        )))
        .fetch_all(&mut *tx)
        .await?;
        let mut drifted_go = Vec::new();
        for (id, applied_name, applied_checksum) in applied_go {
            match GO_MIGRATIONS.iter().find(|migration| migration.0 == id) {
                Some((_, expected_name, expected_checksum)) => {
                    let reason = if !applied_name.eq_ignore_ascii_case(expected_name) {
                        Some(format!("name was {applied_name:?}, now {expected_name:?}"))
                    } else if applied_checksum != *expected_checksum {
                        Some("SQL changed after it was applied".to_owned())
                    } else {
                        None
                    };
                    if let Some(reason) = reason {
                        drifted_go.push((id, applied_name, reason));
                    }
                }
                None => tracing::warn!(
                    id,
                    name = %applied_name,
                    "PostgreSQL migration is recorded but unknown to this build; ignoring"
                ),
            }
        }
        if !drifted_go.is_empty() {
            let mut details = String::new();
            for (id, name, reason) in &drifted_go {
                details.push_str(&format!("\n  {id} {name}: {reason}"));
            }
            if self.migrations.allow_drift {
                tracing::warn!(
                    "migrate: WARNING: applied migrations were modified (drift allowed):{details}"
                );
            } else {
                return Err(sqlx::Error::Protocol(
                    format!(
                        "migrate: applied migration was modified; edit history only through a new migration (WAF_DB_MIGRATIONS_ALLOW_DRIFT=true overrides in development):{details}"
                    )
                    .into(),
                ));
            }
        }
        tx.commit().await?;

        for &(version, name, migration) in MIGRATIONS {
            let mut tx = connection.begin().await?;
            let checksum = migration_checksum(migration);
            let applied: Option<Vec<u8>> =
                sqlx::query_scalar("SELECT checksum FROM waf_rust_migrations WHERE version = $1")
                    .bind(version)
                    .fetch_optional(&mut *tx)
                    .await?;
            if let Some(applied) = applied {
                if !migration_checksum_matches(version, &applied, checksum.as_ref()) {
                    let detail = format!("migration {version} checksum mismatch");
                    if self.migrations.allow_drift {
                        tracing::warn!(%detail, "PostgreSQL migration drift is allowed");
                    } else {
                        return Err(sqlx::Error::Protocol(detail));
                    }
                }
            } else {
                if version < max_applied_rust {
                    tracing::warn!(
                        version,
                        name,
                        "applying PostgreSQL Rust migration out of order"
                    );
                }
                let started = std::time::Instant::now();
                sqlx::raw_sql(migration).execute(&mut *tx).await?;
                sqlx::query(
                    "INSERT INTO waf_rust_migrations (version, checksum, applied_at, duration_ms)
                             VALUES ($1, $2, now(), $3)",
                )
                .bind(version)
                .bind(checksum.as_ref())
                .bind(started.elapsed().as_millis() as i64)
                .execute(&mut *tx)
                .await?;
            }
            tx.commit().await?;
        }
        for &(id, name, checksum) in GO_MIGRATIONS {
            let mut tx = connection.begin().await?;
            let applied: Option<(String, String)> = sqlx::query_as(AssertSqlSafe(format!(
                "SELECT name, checksum FROM {table} WHERE id = $1"
            )))
            .bind(id)
            .fetch_optional(&mut *tx)
            .await?;
            match applied {
                Some((applied_name, applied_checksum))
                    if (!applied_name.eq_ignore_ascii_case(name)
                        || applied_checksum != checksum)
                        && !self.migrations.allow_drift =>
                {
                    return Err(sqlx::Error::Protocol(format!(
                        "Go migration {id} {name} differs from the applied migration"
                    )));
                }
                Some(_) => {}
                None => {
                    sqlx::query(AssertSqlSafe(format!(
                        "INSERT INTO {table} (id, name, checksum, duration_ms) VALUES ($1, $2, $3, 0)"
                    )))
                    .bind(id)
                    .bind(name)
                    .bind(checksum)
                    .execute(&mut *tx)
                    .await?;
                }
            }
            tx.commit().await?;
        }
        Ok(())
    }

    pub(super) async fn prepare_schema(&self, migrations_run: bool) -> Result<(), sqlx::Error> {
        if migrations_run {
            return self.migrate().await;
        }
        let summary = self
            .migration_summary_with_timeout(self.migrations.timeout)
            .await?;
        let (rust_pending, rust_drifted) = self.rust_migration_counts().await?;
        let pending = summary.pending.len() + rust_pending;
        let drifted = summary.drifted.len() + rust_drifted;
        if pending > 0 || drifted > 0 {
            tracing::warn!(
                pending,
                drifted,
                "PostgreSQL migrations_run kapalı; şema güncel olmayabilir"
            );
        }
        Ok(())
    }
}
