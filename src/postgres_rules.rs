use std::{collections::BTreeMap, time::Duration};

use serde::Serialize;
use sqlx::types::Json;
use tokio::time::timeout;

use crate::{
    postgres::Database,
    rules::{Pattern, RulePatterns},
};

const TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Serialize)]
pub struct RuleState {
    pub digest: String,
    pub version: i64,
    pub history_depth: i64,
    #[serde(with = "::time::serde::rfc3339")]
    pub updated_at: ::time::OffsetDateTime,
}

pub struct StoredRules {
    pub directory: String,
    pub core: RulePatterns,
    pub sites: Option<BTreeMap<String, RulePatterns>>,
}

type RuleRow = (
    String,
    Json<Option<Vec<Pattern>>>,
    Json<Option<Vec<Pattern>>>,
    Json<Option<Vec<Pattern>>>,
    Option<Json<BTreeMap<String, RulePatterns>>>,
);

impl Database {
    pub async fn module_rule_state(&self) -> Result<Option<RuleState>, sqlx::Error> {
        let pool = self.migrated_pool()?;
        let row = timeout(
            TIMEOUT,
            sqlx::query_as::<_, (String, i64, ::time::OffsetDateTime)>(
                "SELECT digest, version, updated_at FROM waf_rule_state WHERE id",
            )
            .fetch_optional(pool),
        )
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)??;
        Ok(row.map(|(digest, version, updated_at)| RuleState {
            digest,
            version,
            history_depth: 0,
            updated_at,
        }))
    }

    pub async fn rule_state(&self) -> Result<Option<RuleState>, sqlx::Error> {
        let pool = self.migrated_pool()?;
        let row = timeout(
            TIMEOUT,
            sqlx::query_as::<_, (String, i64, i64, ::time::OffsetDateTime)>(
                "SELECT digest, version,
                        (SELECT count(*) FROM waf_rule_snapshots AS snapshots
                         WHERE snapshots.digest <> state.digest), updated_at
                 FROM waf_rule_state AS state WHERE id",
            )
            .fetch_optional(pool),
        )
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)??;
        Ok(
            row.map(|(digest, version, history_depth, updated_at)| RuleState {
                digest,
                version,
                history_depth,
                updated_at,
            }),
        )
    }

    pub async fn rule_snapshot(&self, digest: &str) -> Result<StoredRules, sqlx::Error> {
        let pool = self.migrated_pool()?;
        let (directory, Json(requests), Json(responses), Json(user_agents), sites) = timeout(
            TIMEOUT,
            sqlx::query_as::<_, RuleRow>(
                "SELECT directory, requests, responses, user_agents, sites
                 FROM waf_rule_snapshots LEFT JOIN waf_rust_rule_sites USING (digest)
                 WHERE digest = $1",
            )
            .bind(digest)
            .fetch_one(pool),
        )
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)??;
        Ok(StoredRules {
            directory,
            core: RulePatterns {
                requests,
                responses,
                user_agents,
            },
            sites: sites.map(|Json(sites)| sites),
        })
    }

    pub async fn activate_rules(
        &self,
        digest: &str,
        rules: &StoredRules,
        expected_version: i64,
    ) -> Result<(), sqlx::Error> {
        self.activate_rules_inner(digest, rules, Some(expected_version))
            .await
            .map(|_| ())
    }

    pub async fn activate_rules_rpc(
        &self,
        digest: &str,
        rules: &StoredRules,
    ) -> Result<(i64, ::time::OffsetDateTime), sqlx::Error> {
        let version = self
            .activate_rules_inner(digest, rules, None)
            .await?
            .expect("unconditional rule activation returns a version");
        Ok((version, ::time::OffsetDateTime::now_utc()))
    }

    async fn activate_rules_inner(
        &self,
        digest: &str,
        rules: &StoredRules,
        expected_version: Option<i64>,
    ) -> Result<Option<i64>, sqlx::Error> {
        let pool = self.migrated_pool()?;
        timeout(TIMEOUT, async {
            let mut tx = pool.begin().await?;
            if let Some(expected_version) = expected_version {
                sqlx::query("SELECT pg_advisory_xact_lock(hashtext('waf:rules'))")
                    .execute(&mut *tx)
                    .await?;
                let current: Option<i64> = sqlx::query_scalar(
                    "SELECT version FROM waf_rule_state WHERE id",
                )
                .fetch_optional(&mut *tx)
                .await?;
                if current.unwrap_or(0) != expected_version {
                    return Ok(None);
                }
            }
            sqlx::query(
                "INSERT INTO waf_rule_snapshots (digest, directory, requests, responses, user_agents)
                 VALUES ($1, $2, $3, $4, $5)
                 ON CONFLICT (digest) DO UPDATE SET directory = EXCLUDED.directory,
                     requests = EXCLUDED.requests, responses = EXCLUDED.responses,
                     user_agents = EXCLUDED.user_agents, created_at = now()",
            )
            .bind(digest)
            .bind(&rules.directory)
            .bind(Json(&rules.core.requests))
            .bind(Json(&rules.core.responses))
            .bind(Json(&rules.core.user_agents))
            .execute(&mut *tx)
            .await?;
            if let Some(sites) = &rules.sites {
                sqlx::query(
                    "INSERT INTO waf_rust_rule_sites (digest, sites) VALUES ($1, $2)
                     ON CONFLICT (digest) DO UPDATE SET sites = EXCLUDED.sites",
                )
                .bind(digest)
                .bind(Json(sites))
                .execute(&mut *tx)
                .await?;
            } else {
                sqlx::query("DELETE FROM waf_rust_rule_sites WHERE digest = $1")
                    .bind(digest)
                    .execute(&mut *tx)
                    .await?;
            }
            let version = if let Some(expected_version) = expected_version {
                sqlx::query_scalar::<_, i64>(
                    "INSERT INTO waf_rule_state (id, digest) VALUES (TRUE, $1)
                     ON CONFLICT (id) DO UPDATE SET digest = EXCLUDED.digest,
                         version = waf_rule_state.version + 1, updated_at = now()
                     WHERE waf_rule_state.version = $2
                     RETURNING version",
                )
                .bind(digest)
                .bind(expected_version)
                .fetch_optional(&mut *tx)
                .await?
            } else {
                Some(sqlx::query_scalar::<_, i64>(
                    "INSERT INTO waf_rule_state (id, digest) VALUES (TRUE, $1)
                     ON CONFLICT (id) DO UPDATE SET digest = EXCLUDED.digest,
                         version = waf_rule_state.version + 1, updated_at = now()
                     RETURNING version",
                )
                .bind(digest)
                .fetch_one(&mut *tx)
                .await?)
            };
            let Some(version) = version else {
                return Ok(None);
            };
            sqlx::query(
                "DELETE FROM waf_rule_snapshots WHERE digest <> $1 AND id NOT IN (
                    SELECT id FROM waf_rule_snapshots WHERE digest <> $1
                    ORDER BY created_at DESC, id DESC LIMIT 5
                 )",
            )
            .bind(digest)
            .execute(&mut *tx)
            .await?;
            tx.commit().await?;
            Ok(Some(version))
        })
        .await
        .map_err(|_| sqlx::Error::PoolTimedOut)?
    }
}
