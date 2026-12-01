use super::*;
use std::time::{SystemTime, UNIX_EPOCH};

#[tokio::test]
async fn rejects_invalid_inputs_before_connecting() {
    let ttl = Duration::from_secs(1);
    let store = Store::new("redis://127.0.0.1:1", "validation:", ttl).unwrap();
    for error in [
        store.get("bad\0key").await.unwrap_err(),
        store.delete(&"a".repeat(1025)).await.unwrap_err(),
        store.set("key", "", Duration::ZERO).await.unwrap_err(),
        store.set("key", "", MAX_TTL + ttl).await.unwrap_err(),
        store.increment("key", -1, ttl).await.unwrap_err(),
        store
            .compare_and_swap("key", None, &"a".repeat(MAX_VALUE_BYTES + 1), ttl)
            .await
            .unwrap_err(),
    ] {
        assert!(matches!(error, Error::Invalid(_)));
    }
}

#[tokio::test]
#[ignore = "requires a writable Redis endpoint in WAF_TEST_REDIS_URL"]
async fn redis_state_is_shared_atomic_and_keeps_counter_expiration() {
    let endpoint = std::env::var("WAF_TEST_REDIS_URL").unwrap();
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let namespace = format!("waf-state-test:{}:{stamp}:", std::process::id());
    let deadline = Duration::from_secs(2);
    let first = Store::new(&endpoint, &namespace, deadline).unwrap();
    let second = Store::new(&endpoint, &namespace, deadline).unwrap();
    let ttl = Duration::from_secs(60);
    first.ping().await.unwrap();
    assert_eq!(second.get("marker").await.unwrap(), None);
    first.set("marker", "", ttl).await.unwrap();
    let raw: String = second
        .query(redis::cmd("GET").arg(format!("{namespace}marker")))
        .await
        .unwrap();
    assert_eq!(raw, "");
    assert_eq!(second.get("marker").await.unwrap().as_deref(), Some(""));
    assert!(
        !second
            .compare_and_swap("marker", None, "fresh", ttl)
            .await
            .unwrap()
    );
    assert!(
        second
            .compare_and_swap("marker", Some(""), "fresh", ttl)
            .await
            .unwrap()
    );
    assert!(
        !first
            .compare_and_swap("marker", Some(""), "stale", ttl)
            .await
            .unwrap()
    );

    let (a, b) = tokio::join!(
        first.compare_and_swap("winner", None, "a", ttl),
        second.compare_and_swap("winner", None, "b", ttl),
    );
    assert_ne!(a.unwrap(), b.unwrap());

    first.increment("counter", 0, ttl).await.unwrap();
    let counter_key = format!("{namespace}counter");
    let original_ttl: i64 = first
        .query(redis::cmd("PTTL").arg(&counter_key))
        .await
        .unwrap();
    let mut workers = tokio::task::JoinSet::new();
    for index in 0..40 {
        let store = if index % 2 == 0 {
            first.clone()
        } else {
            second.clone()
        };
        workers.spawn(async move {
            store
                .increment("counter", 1, Duration::from_secs(300))
                .await
                .unwrap();
        });
    }
    while let Some(result) = workers.join_next().await {
        result.unwrap();
    }
    assert_eq!(first.get("counter").await.unwrap().as_deref(), Some("40"));
    let remaining_ttl: i64 = second
        .query(redis::cmd("PTTL").arg(&counter_key))
        .await
        .unwrap();
    assert!((1..=original_ttl).contains(&remaining_ttl));

    first.set("large", "9007199254740992", ttl).await.unwrap();
    assert_eq!(
        second.increment("large", 1, ttl).await.unwrap(),
        9_007_199_254_740_993
    );
    first
        .set("expires", "temporary", Duration::from_millis(25))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(75)).await;
    assert_eq!(second.get("expires").await.unwrap(), None);
    for key in ["marker", "winner", "counter", "large"] {
        second.delete(key).await.unwrap();
        assert_eq!(first.get(key).await.unwrap(), None);
    }
}

#[tokio::test]
#[ignore = "requires a writable Redis endpoint in WAF_TEST_REDIS_URL"]
async fn adaptive_state_is_shared_bounded_and_evaluates_atomically() {
    let endpoint = std::env::var("WAF_TEST_REDIS_URL").expect("set WAF_TEST_REDIS_URL");
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let namespace = format!("waf-adaptive-test:{}:{stamp}:", std::process::id());
    let first = Store::new(&endpoint, &namespace, Duration::from_secs(2)).unwrap();
    let second = Store::new(&endpoint, &namespace, Duration::from_secs(2)).unwrap();
    let context = CallContext::with_timeout(Duration::from_secs(60));

    assert_eq!(
        first
            .adaptive_observe_with_context("shared", 100, 20, true, Some("192.0.2.1"), &context)
            .await
            .unwrap(),
        (1, 1, 1)
    );
    assert_eq!(
        second
            .adaptive_observe_with_context("shared", 100, 20, false, Some("192.0.2.1"), &context)
            .await
            .unwrap(),
        (2, 1, 1)
    );
    assert_eq!(
        first
            .adaptive_snapshot_with_context("shared", 100, 20, &context)
            .await
            .unwrap(),
        (2, 1, 1)
    );

    let evaluation = second
        .adaptive_evaluate_with_context(
            "shared",
            100,
            20,
            1,
            [1, 3, 5],
            [1, 10, 20],
            [0.9, 0.95, 0.99],
            [100.0, 100.0, 100.0],
            10_000.0,
            &context,
        )
        .await
        .unwrap();
    assert_eq!((evaluation.0, evaluation.1, evaluation.2), (2, 1, 1));
    assert_eq!(evaluation.5, 1);

    for index in 1..=1_025 {
        let ip = format!("2001:db8::{index:x}");
        first
            .adaptive_observe_with_context("bounded", 200, 20, true, Some(&ip), &context)
            .await
            .unwrap();
    }
    assert_eq!(
        second
            .adaptive_snapshot_with_context("bounded", 200, 20, &context)
            .await
            .unwrap(),
        (1_025, 1_025, 1_024)
    );

    first
        .adaptive_observe_with_context("rolling", 300, 1, true, Some("192.0.2.2"), &context)
        .await
        .unwrap();
    assert_eq!(
        second
            .adaptive_snapshot_with_context("rolling", 301, 1, &context)
            .await
            .unwrap(),
        (0, 0, 0)
    );
}
