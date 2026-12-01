use super::*;

pub(super) async fn with_call_context<T>(
    context: CallContext,
    work: impl Future<Output = Result<T, Status>>,
) -> Result<T, Status> {
    let cancelled = || {
        if context
            .deadline()
            .is_some_and(|deadline| deadline <= std::time::Instant::now())
        {
            Status::deadline_exceeded("context deadline exceeded")
        } else {
            Status::cancelled("context canceled")
        }
    };
    if let Some(deadline) = context.deadline() {
        tokio::select! {
            biased;
            () = context.cancelled() => Err(cancelled()),
            result = tokio::time::timeout(deadline.saturating_duration_since(std::time::Instant::now()), work) => {
                result.unwrap_or_else(|_| Err(Status::deadline_exceeded("context deadline exceeded")))
            }
        }
    } else {
        tokio::select! {
            biased;
            () = context.cancelled() => Err(cancelled()),
            result = work => result,
        }
    }
}

pub(super) async fn call(
    db: &Database,
    visitors: &crate::visitors::History,
    op: &str,
    raw: Box<RawValue>,
) -> Result<Value, Status> {
    let value = normalize_request(raw.as_ref())?;
    let event = value
        .as_object()
        .and_then(|object| {
            object
                .iter()
                .find(|(name, _)| module::go_json_field_eq(name, "event"))
        })
        .map(|(_, event)| event.clone());
    let input = decode_request(value)?;
    if op == "postgres.events.add"
        && event
            .as_ref()
            .and_then(Value::as_object)
            .is_none_or(|event| {
                ["ip", "category"].iter().any(|field| {
                    event
                        .iter()
                        .find(|(name, _)| module::go_json_field_eq(name, field))
                        .and_then(|(_, value)| value.as_str())
                        .is_none_or(str::is_empty)
                })
            })
    {
        return Err(Status::unknown("event IP and category required"));
    }
    let hours = input.hours as i32;
    let limit = input.limit as i32;
    let ip = || canonical_ip(&input.ip).ok_or_else(|| Status::unknown("invalid IP"));
    match op {
        "postgres.events.add" => {
            let mut event = input
                .event
                .ok_or_else(|| Status::unknown("event is required"))?;
            event.normalize_module_time().map_err(Status::unknown)?;
            Ok(json!({"queued":db.enqueue(Arc::new(event))}))
        }
        "postgres.write.stats" => Ok(serde_json::to_value(db.write_stats()).map_err(internal)?),
        "postgres.requests.add" => {
            db.count_request();
            Ok(json!({}))
        }
        "postgres.requests.stats" => Ok(json!(db.request_stats().await.map_err(internal)?)),
        "postgres.events.stats" => {
            let (total_events, by_category) = db.event_stats().await.map_err(internal)?;
            Ok(json!({"TotalEvents":total_events,"ByCategory":by_category}))
        }
        "postgres.events.history" => {
            let filter = crate::events::Filter {
                limit: limit as usize,
                before_id: (input.before_id != 0).then_some(input.before_id),
                site: input.site,
                category: input.category,
                severity: input.severity,
                ip: input.ip,
                ray: input.ray,
            };
            Ok(json!(db.history(&filter).await.map_err(internal)?))
        }
        "postgres.events.top-ips" => Ok(json!(db.top_ips(hours, limit).await.map_err(internal)?)),
        "postgres.bans.list" => Ok(json!(db.active_bans().await.map_err(internal)?)),
        "postgres.bans.check" => {
            Ok(json!({"banned":db.is_banned(&ip()?).await.map_err(internal)?}))
        }
        "postgres.bans.add" => {
            let ip = ip()?;
            let result = db
                .add_ban(
                    &ip,
                    &input.reason,
                    if input.source.is_empty() {
                        "manual"
                    } else {
                        &input.source
                    },
                    input.expires_at,
                )
                .await;
            match result {
                Ok(_) => {}
                Err(error) if Database::is_ban_capacity_error(&error) => {
                    return Err(Status::resource_exhausted("active IP ban capacity reached"));
                }
                Err(error) => return Err(internal(error)),
            }
            Ok(json!({}))
        }
        "postgres.bans.remove" => {
            db.remove_ban(&ip()?).await.map_err(internal)?;
            Ok(json!({}))
        }
        "postgres.bans.candidates" => {
            if input.threshold < 1 {
                return Err(Status::unknown("positive threshold required"));
            }
            let candidates = db
                .ban_candidates(hours, input.threshold)
                .await
                .map_err(internal)?;
            Ok(if candidates.is_empty() {
                Value::Null
            } else {
                json!(candidates)
            })
        }
        "postgres.events.offenders" => {
            if input.threshold < 1 || input.days < 1 {
                return Err(Status::unknown(
                    "positive hours, threshold and days required",
                ));
            }
            let offenders = db
                .offenders(hours, input.threshold, input.days)
                .await
                .map_err(internal)?;
            Ok(json!(offenders))
        }
        "postgres.visitors.touch" => {
            let ip = ip()?;
            let first_seen = visitors
                .touch_ip(&ip)
                .await
                .map_err(|_| Status::unknown("visitor history unavailable"))?;
            Ok(
                json!({"first_seen":first_seen.format(&time::format_description::well_known::Rfc3339).map_err(internal)?}),
            )
        }
        "postgres.visitors.load" => {
            let since = input.since.unwrap_or_else(zero_time);
            let (records, cursor) = visitors.load_module(since, limit).await.map_err(internal)?;
            Ok(
                json!({"records":empty_list_as_null(records),"cursor":cursor.format(&time::format_description::well_known::Rfc3339).map_err(internal)?}),
            )
        }
        "postgres.visitors.changes" => {
            let (records, cursor) = visitors
                .changes_module(input.cursor.unwrap_or_else(zero_time))
                .await
                .map_err(internal)?;
            Ok(
                json!({"records":empty_list_as_null(records),"cursor":cursor.format(&time::format_description::well_known::Rfc3339).map_err(internal)?}),
            )
        }
        "postgres.visitors.save" => {
            if input.records.len() > 2000 {
                return Err(Status::unknown("visitor batch too large"));
            }
            visitors
                .save_module(&input.records)
                .await
                .map_err(internal)?;
            Ok(json!({}))
        }
        "postgres.visitors.purge" => {
            let before = input.since.unwrap_or_else(zero_time);
            Ok(json!(
                visitors.purge_module(before).await.map_err(internal)?
            ))
        }
        "postgres.visitors.cursor" => {
            let cursor = visitors.module_cursor().await.map_err(internal)?;
            Ok(
                json!({"cursor":cursor.format(&time::format_description::well_known::Rfc3339).map_err(internal)?}),
            )
        }
        "postgres.visitors.load-page" => {
            let records = visitors
                .load_page_module(
                    input.since.unwrap_or_else(zero_time),
                    input.before.unwrap_or_else(zero_time),
                    &input.before_ip,
                    limit,
                )
                .await
                .map_err(internal)?;
            Ok(json!({"records":empty_list_as_null(records)}))
        }
        "postgres.visitors.changes-page" => {
            let (records, cursor, cursor_ip) = visitors
                .changes_page_module(
                    input.cursor.unwrap_or_else(zero_time),
                    &input.cursor_ip,
                    limit,
                )
                .await
                .map_err(internal)?;
            Ok(
                json!({"records":empty_list_as_null(records),"cursor":cursor.format(&time::format_description::well_known::Rfc3339).map_err(internal)?,"cursor_ip":cursor_ip}),
            )
        }
        "postgres.identity.link" => {
            db.record_identity_link(
                &input.account_ref,
                &input.old_ip,
                &input.new_ip,
                input.vouched,
            )
            .await
            .map_err(internal)?;
            Ok(json!({}))
        }
        "postgres.rules.state" => {
            let state = db.module_rule_state().await.map_err(internal)?;
            match state {
                Some(state) => Ok(json!({
                    "Digest": state.digest,
                    "Version": state.version,
                    "UpdatedAt": state.updated_at
                        .format(&time::format_description::well_known::Rfc3339)
                        .map_err(internal)?,
                })),
                None => Ok(Value::Null),
            }
        }
        "postgres.rules.snapshots" => {
            let pool = db.migrated_pool().map_err(internal)?;
            let rows = sqlx::query_as::<_, (i64, String, String, sqlx::types::Json<Value>, sqlx::types::Json<Value>, sqlx::types::Json<Value>, ::time::OffsetDateTime)>(
                "SELECT id, directory, digest, requests, responses, user_agents, created_at FROM waf_rule_snapshots ORDER BY created_at ASC, id ASC LIMIT 6"
            ).fetch_all(pool).await.map_err(internal)?;
            let mut snapshots = Vec::with_capacity(rows.len());
            for (id, directory, digest, requests, responses, user_agents, created_at) in rows {
                let requests = normalize_rule_patterns(requests.0);
                let responses = normalize_rule_patterns(responses.0);
                let user_agents = normalize_rule_patterns(user_agents.0);
                let created_at = created_at
                    .format(&time::format_description::well_known::Rfc3339)
                    .map_err(internal)?;
                snapshots.push(json!({"ID":id,"Directory":directory,"Set":{"Digest":digest,"Requests":requests,"Responses":responses,"UserAgents":user_agents},"CreatedAt":created_at}));
            }
            Ok(if snapshots.is_empty() {
                Value::Null
            } else {
                json!(snapshots)
            })
        }
        "postgres.rules.activate" => {
            let get_set_value =
                |lower: &str, upper: &str| input.set.get(lower).or_else(|| input.set.get(upper));
            if !input.set.is_null() && !input.set.is_object() {
                return Err(Status::unknown("invalid rule set"));
            }
            let digest = match get_set_value("digest", "Digest") {
                None | Some(Value::Null) => "",
                Some(Value::String(digest)) => digest,
                Some(_) => return Err(Status::unknown("invalid rule set")),
            };
            let core: crate::rules::RulePatterns = serde_json::from_value(json!({
                "requests":get_set_value("requests", "Requests").cloned().unwrap_or(Value::Null),
                "responses":get_set_value("responses", "Responses").cloned().unwrap_or(Value::Null),
                "user_agents":get_set_value("user_agents", "UserAgents").cloned().unwrap_or(Value::Null)
            }))
            .map_err(|_| Status::unknown("invalid rule set"))?;
            let rules = crate::postgres_rules::StoredRules {
                directory: input.directory,
                core,
                sites: None,
            };
            let (version, updated_at) = db
                .activate_rules_rpc(digest, &rules)
                .await
                .map_err(internal)?;
            Ok(json!({
                "Digest": digest,
                "Version": version,
                "UpdatedAt": updated_at
                    .format(&time::format_description::well_known::Rfc3339)
                    .map_err(internal)?,
            }))
        }
        "postgres.migrations" => Ok(serde_json::to_value(
            db.migration_summary().await.map_err(internal)?,
        )
        .map_err(internal)?),
        _ => Err(Status::unimplemented(
            "PostgreSQL operation is not implemented",
        )),
    }
}

pub(super) fn internal(error: impl std::fmt::Display) -> Status {
    Status::unknown(error.to_string())
}

pub(super) async fn status_ready(database: &Database, context: &module::CallContext) -> bool {
    if let Some(deadline) = context.deadline() {
        tokio::select! {
            biased;
            () = context.cancelled() => false,
            result = tokio::time::timeout(
                deadline.saturating_duration_since(std::time::Instant::now()),
                database.ping(),
            ) => result.unwrap_or(false),
        }
    } else {
        tokio::select! {
            biased;
            () = context.cancelled() => false,
            ready = database.ping() => ready,
        }
    }
}

pub(super) fn zero_time() -> ::time::OffsetDateTime {
    ::time::OffsetDateTime::from_unix_timestamp(-62_135_596_800).expect("year 1 timestamp")
}
