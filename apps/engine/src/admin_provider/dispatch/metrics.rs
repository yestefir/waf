use super::*;

pub(super) async fn stats(call: Call) -> Result<Response, Status> {
    let Call {
        context,
        services,
        timeout,
        ..
    } = call;
    {
        let requests = match optional_call(
            &context,
            services.postgres.as_ref(),
            "postgres.requests.stats",
            json!({}),
            timeout,
        )
        .await
        {
            Ok(value) => value.unwrap_or(json!(0)),
            Err(_) => return make_response(503, json!({"error":"event stats unavailable"})),
        };
        let events = match optional_call(
            &context,
            services.postgres.as_ref(),
            "postgres.events.stats",
            json!({}),
            timeout,
        )
        .await
        {
            Ok(value) => value.unwrap_or(json!({"total_events":0,"by_category":{}})),
            Err(_) => return make_response(503, json!({"error":"event stats unavailable"})),
        };
        let runtime = optional_call(
            &context,
            services.rules.as_ref(),
            "rules.runtime",
            json!({"mode":"block"}),
            timeout,
        )
        .await
        .ok()
        .flatten()
        .unwrap_or(json!({"mode":"block"}));
        let rate_limit = match services.rate.as_ref() {
            Some(client) => client
                .call_with_context_timeout::<_, Box<RawValue>>(
                    &context,
                    "rate-limit.status",
                    json!({}),
                    timeout,
                )
                .await
                .unwrap_or_else(|_| disabled_rate_status()),
            None => disabled_rate_status(),
        };
        let rules = match services.rules.as_ref() {
            Some(client) => client
                .call_with_context_timeout::<_, Box<RawValue>>(
                    &context,
                    "rules.status",
                    json!({}),
                    timeout,
                )
                .await
                .unwrap_or_else(|_| RawValue::from_string("{}".into()).unwrap()),
            None => RawValue::from_string("{}".into()).unwrap(),
        };
        let total_requests = counter_value(&requests);
        let total_events = counter_value(&events["total_events"]);
        let by_category = category_totals(&events["by_category"]);
        return make_serialized_response(
            200,
            &AdminStatsResponse {
                capabilities: BTreeMap::from([
                    ("challenge".into(), services.challenge.is_some()),
                    ("database".into(), services.postgres.is_some()),
                    ("maintenance".into(), services.maintenance.is_some()),
                    ("reputation".into(), services.reputation.is_some()),
                ]),
                db: services.postgres.is_some(),
                mode: runtime["mode"]
                    .as_str()
                    .filter(|mode| !mode.is_empty())
                    .unwrap_or("block")
                    .to_owned(),
                rate_limit,
                rules,
                stats: AdminStatsTotals {
                    total_requests,
                    total_events,
                    by_category,
                },
            },
        );
    }
}

pub(super) async fn prometheus(call: Call) -> Result<Response, Status> {
    let Call {
        context,
        services,
        timeout,
        ..
    } = call;
    {
        let requests = match optional_call(
            &context,
            services.postgres.as_ref(),
            "postgres.requests.stats",
            json!({}),
            timeout,
        )
        .await
        {
            Ok(requests) => requests,
            Err(_) => {
                return make_response(503, json!({"error":"event stats unavailable"}));
            }
        }
        .unwrap_or(json!(0));
        let events = match optional_call(
            &context,
            services.postgres.as_ref(),
            "postgres.events.stats",
            json!({}),
            timeout,
        )
        .await
        {
            Ok(events) => events,
            Err(_) => {
                return make_response(503, json!({"error":"event stats unavailable"}));
            }
        }
        .unwrap_or(json!({"total_events":0,"by_category":{}}));
        let writes = optional_call(
            &context,
            services.postgres.as_ref(),
            "postgres.write.stats",
            json!({}),
            timeout,
        )
        .await
        .ok()
        .flatten()
        .unwrap_or(json!({}));
        let event_log = optional_call(
            &context,
            services.events.as_ref(),
            "events.write.stats",
            json!({}),
            timeout,
        )
        .await
        .ok()
        .flatten()
        .unwrap_or(json!({}));
        let rules = optional_call(
            &context,
            services.rules.as_ref(),
            "rules.status",
            json!({}),
            timeout,
        )
        .await
        .ok()
        .flatten()
        .unwrap_or(json!({}));
        let runtime = optional_call(
            &context,
            services.rules.as_ref(),
            "rules.runtime",
            json!({}),
            timeout,
        )
        .await
        .ok()
        .flatten()
        .unwrap_or(json!({}));
        let rate = optional_call(
            &context,
            services.rate.as_ref(),
            "rate-limit.status",
            json!({}),
            timeout,
        )
        .await
        .ok()
        .flatten()
        .unwrap_or(json!({}));
        let mut body = format!(
            "# TYPE waf_requests_total counter\nwaf_requests_total {}\n# TYPE waf_events_total counter\nwaf_events_total {}\n# TYPE waf_event_log_dropped_total counter\nwaf_event_log_dropped_total {}\n# TYPE waf_event_log_write_errors_total counter\nwaf_event_log_write_errors_total {}\n# TYPE waf_db_written_total counter\nwaf_db_written_total {}\n# TYPE waf_db_dropped_total counter\nwaf_db_dropped_total {}\n# TYPE waf_db_write_errors_total counter\nwaf_db_write_errors_total {}\n# TYPE waf_db_request_write_errors_total counter\nwaf_db_request_write_errors_total {}\n# TYPE waf_db_request_dropped_total counter\nwaf_db_request_dropped_total {}\n",
            counter_value(&requests),
            counter_value(&events["total_events"]),
            counter_value(&event_log["log_dropped"]),
            counter_value(&event_log["log_write_errors"]),
            counter_value(&writes["db_written"]),
            counter_value(&writes["db_dropped"]),
            counter_value(&writes["db_write_errors"]),
            counter_value(&writes["db_request_write_errors"]),
            counter_value(&writes["db_request_dropped"])
        );
        if let Some(challenge) = optional_call(
            &context,
            services.challenge.as_ref(),
            "challenge.status",
            json!({}),
            timeout,
        )
        .await
        .ok()
        .flatten()
        {
            body.push_str(&format!("# TYPE waf_challenge_storage_errors_total counter\nwaf_challenge_storage_errors_total {}\n# TYPE waf_challenge_pages_issued_total counter\nwaf_challenge_pages_issued_total {}\n# TYPE waf_challenge_verification_attempts_total counter\nwaf_challenge_verification_attempts_total {}\n# TYPE waf_challenge_verified_total counter\nwaf_challenge_verified_total {}\n# TYPE waf_challenge_rejected_total counter\n",challenge["storage_errors_total"].as_u64().unwrap_or(0),challenge["pages_issued_total"].as_u64().unwrap_or(0),challenge["verification_attempts_total"].as_u64().unwrap_or(0),challenge["verified_total"].as_u64().unwrap_or(0)));
            if let Some(rejected) = challenge["rejected_total"].as_object() {
                for (reason, count) in rejected {
                    body.push_str(&format!(
                        "waf_challenge_rejected_total{{reason={reason:?}}} {}\n",
                        count.as_u64().unwrap_or(0)
                    ));
                }
            }
            body.push_str(&format!("# TYPE waf_challenge_replay_entries gauge\nwaf_challenge_replay_entries {}\n# TYPE waf_challenge_replay_capacity gauge\nwaf_challenge_replay_capacity {}\n# TYPE waf_challenge_solve_duration_seconds histogram\n",challenge["replay_entries"].as_i64().unwrap_or(0),challenge["replay_capacity"].as_i64().unwrap_or(0)));
            if let Some(buckets) = challenge["solve_duration_buckets"].as_array() {
                for bucket in buckets {
                    body.push_str(&format!(
                        "waf_challenge_solve_duration_seconds_bucket{{le=\"{}\"}} {}\n",
                        go_g(bucket["le"].as_f64().unwrap_or(0.0)),
                        bucket["count"].as_u64().unwrap_or(0)
                    ));
                }
            }
            body.push_str(&format!("waf_challenge_solve_duration_seconds_bucket{{le=\"+Inf\"}} {}\nwaf_challenge_solve_duration_seconds_sum {}\nwaf_challenge_solve_duration_seconds_count {}\n",challenge["solve_duration_count"].as_u64().unwrap_or(0),go_g(challenge["solve_duration_sum_seconds"].as_f64().unwrap_or(0.0)),challenge["solve_duration_count"].as_u64().unwrap_or(0)));
        }
        body.push_str(&format!(
                "# TYPE waf_rule_reload_attempts_total counter\nwaf_rule_reload_attempts_total {}\n# TYPE waf_rule_reload_successes_total counter\nwaf_rule_reload_successes_total {}\n# TYPE waf_rule_reload_failures_total counter\nwaf_rule_reload_failures_total {}\n# TYPE waf_rule_snapshot_version gauge\nwaf_rule_snapshot_version {}\n# TYPE waf_rule_persistent_version gauge\nwaf_rule_persistent_version {}\n# TYPE waf_rule_request_count gauge\nwaf_rule_request_count {}\n# TYPE waf_rule_response_count gauge\nwaf_rule_response_count {}\n# TYPE waf_runtime_applied_version gauge\nwaf_runtime_applied_version {}\n# TYPE waf_rate_limit_enabled gauge\nwaf_rate_limit_enabled {}\n# TYPE waf_rate_limit_configurable gauge\nwaf_rate_limit_configurable {}\n# TYPE waf_rate_limit_fallback gauge\nwaf_rate_limit_fallback {}\n# TYPE waf_rate_limit_redis_errors counter\nwaf_rate_limit_redis_errors {}\n",
                rules["reload_attempts"].as_u64().unwrap_or(0),
                rules["reload_successes"].as_u64().unwrap_or(0),
                rules["reload_failures"].as_u64().unwrap_or(0),
                rules["version"].as_u64().unwrap_or(0),
                rules["persistent_version"].as_u64().unwrap_or(0),
                rules["request_rules"].as_u64().unwrap_or(0),
                rules["response_rules"].as_u64().unwrap_or(0),
                runtime["applied_version"].as_u64().unwrap_or(0),
                i32::from(rate["enabled"].as_bool().unwrap_or(false)),
                i32::from(rate["configurable"].as_bool().unwrap_or(false)),
                i32::from(rate["fallback"].as_bool().unwrap_or(false)),
                rate["redis_errors"].as_u64().unwrap_or(0)
            ));
        if let Some(gear) = optional_call(
            &context,
            services.gear.as_ref(),
            "challenge.status",
            json!({}),
            timeout,
        )
        .await
        .ok()
        .flatten()
        {
            body.push_str(&format!("# TYPE waf_defense_known_visitors gauge\nwaf_defense_known_visitors {}\n# TYPE waf_defense_store_errors_total counter\nwaf_defense_store_errors_total {}\n# TYPE waf_defense_level gauge\n",gear["known_visitors_tracked"].as_i64().unwrap_or(0),gear["store_errors_total"].as_u64().unwrap_or(0)));
            if let Some(sites) = gear["sites"].as_array() {
                for site in sites {
                    body.push_str(&format!(
                        "waf_defense_level{{site={:?}}} {}\n",
                        site["site"].as_str().unwrap_or(""),
                        site["gear_num"].as_i64().unwrap_or(0)
                    ));
                }
                body.push_str("# TYPE waf_defense_escalations_total counter\n");
                for site in sites {
                    body.push_str(&format!(
                        "waf_defense_escalations_total{{site={:?}}} {}\n",
                        site["site"].as_str().unwrap_or(""),
                        site["escalations_total"].as_u64().unwrap_or(0)
                    ));
                }
            }
        }
        body.push_str("# TYPE waf_events_by_category counter\n");
        for (category, count) in category_totals(&events["by_category"]) {
            body.push_str(&format!(
                "waf_events_by_category{{category={category:?}}} {}\n",
                count
            ));
        }
        return make_text_response(200, body);
    }
}
