use super::*;
use std::{
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::task::JoinSet;

#[test]
fn ban_escalates_only_on_new_violations_and_resets_after_the_window() {
    let limiter = Limiter::new();
    let quota = Quota {
        rate: 0.01,
        burst: 1.0,
        ban: 1,
        max_ban: 4,
        window: 10,
    };
    let start = Instant::now();
    let decide = |ms| limiter.decide_at("client", quota, start + Duration::from_millis(ms));
    assert_eq!(decide(0), None);
    for (ms, seconds, level, banned) in [
        (0, 1, 1, false),
        (500, 1, 1, true),
        (1000, 2, 2, false),
        (3000, 4, 3, false),
        (7000, 4, 4, false),
        (18000, 1, 1, false),
    ] {
        assert_eq!(
            decide(ms),
            Some(Violation {
                retry_after: seconds,
                level,
                banned,
                remaining: Duration::from_millis(if banned { 500 } else { seconds * 1000 }),
            })
        );
    }
}

#[tokio::test]
async fn selects_first_matching_profile_then_asset_and_default_budgets() {
    let settings = serde_yaml::from_str(
        r#"
requests_per_second: 0.01
burst: 1.0
profiles:
  - name: navigation
    path: "^/app/"
    methods: [get]
    header: x-nav
    navigation_only: true
    requests_per_second: 0.01
    burst: 1.0
    ban_seconds: 2
  - name: app
    path: "^/app/"
    requests_per_second: 0.01
    burst: 1.5
    ban_seconds: 3
"#,
    )
    .unwrap();
    let limiter = RateLimiter::new(&settings, &[r"\.png$".into()]).unwrap();
    let mut headers = HeaderMap::new();
    headers.insert("x-nav", "1".parse().unwrap());
    let ip = "192.0.2.1".parse().unwrap();
    let app = "/app/cover.png";
    assert!(matches!(
        limiter
            .decide("site", ip, app, &Method::GET, &headers)
            .await,
        RateDecision::Allow
    ));
    assert!(matches!(
        limiter
            .decide("site", ip, app, &Method::GET, &headers)
            .await,
        RateDecision::Limited(Limit {
            profile: "app",
            retry_after: 3,
            ..
        })
    ));
    headers.insert(header::ACCEPT, "text/html".parse().unwrap());
    assert!(matches!(
        limiter
            .decide("site", ip, app, &Method::GET, &headers)
            .await,
        RateDecision::Allow
    ));
    assert!(matches!(
        limiter
            .decide("site", ip, app, &Method::GET, &headers)
            .await,
        RateDecision::Limited(Limit {
            profile: "navigation",
            retry_after: 2,
            ..
        })
    ));
    for _ in 0..4 {
        assert!(matches!(
            limiter
                .decide("site", ip, "/assets/cover.png", &Method::HEAD, &headers)
                .await,
            RateDecision::Allow
        ));
    }
    assert!(matches!(
        limiter
            .decide("site", ip, "/assets/cover.png", &Method::GET, &headers)
            .await,
        RateDecision::Limited(Limit {
            profile: "static",
            ..
        })
    ));
    assert!(matches!(
        limiter
            .decide("site", ip, "/assets/cover.png", &Method::POST, &headers)
            .await,
        RateDecision::Allow
    ));
    assert!(matches!(
        limiter
            .decide("site", ip, "/", &Method::GET, &headers)
            .await,
        RateDecision::Limited(Limit {
            profile: "default",
            ..
        })
    ));
}

#[test]
fn observed_ban_status_expires_without_another_request() {
    let mut bans = BanBook::default();
    let ip = "192.0.2.1".parse().unwrap();
    bans.record(
        "site:default:192.0.2.1".into(),
        "site",
        ip,
        "default",
        Violation {
            retry_after: 60,
            remaining: Duration::from_secs(60),
            level: 2,
            banned: false,
        },
    );
    let current = bans.active(Instant::now());
    assert_eq!(current.len(), 1);
    assert_eq!(current[0].1.ip, ip);
    assert_eq!(current[0].1.level, 2);
    assert!(current[0].1.until.ends_with('Z'));
    assert!(
        bans.active(Instant::now() + Duration::from_secs(61))
            .is_empty()
    );
}

#[tokio::test]
#[ignore = "requires a writable Redis endpoint in WAF_TEST_REDIS_URL"]
async fn redis_replicas_share_one_burst() {
    let url = std::env::var("WAF_TEST_REDIS_URL").expect("set WAF_TEST_REDIS_URL");
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let settings = serde_json::from_value(serde_json::json!({
        "requests_per_second": 0.05,
        "burst": 8,
        "redis": { "url": url, "namespace": format!("waf-test-{}-{stamp}", std::process::id()) }
    }))
    .unwrap();
    let first = Arc::new(RateLimiter::new(&settings, &[]).unwrap());
    let second = Arc::new(RateLimiter::new(&settings, &[]).unwrap());
    assert!(first.ready().await);
    assert!(second.ready().await);

    let ip = "2001:db8:1::".parse().unwrap();
    let mut requests = JoinSet::new();
    for replica in [first.as_ref(), second.as_ref()] {
        assert!(matches!(
            replica
                .decide("site", ip, "/", &Method::GET, &HeaderMap::new())
                .await,
            RateDecision::Allow
        ));
    }
    for index in 0..30 {
        let replica = if index % 2 == 0 {
            first.clone()
        } else {
            second.clone()
        };
        requests.spawn(async move {
            match replica
                .decide("site", ip, "/", &Method::GET, &HeaderMap::new())
                .await
            {
                RateDecision::Allow => true,
                RateDecision::Limited(violation) => {
                    assert!(violation.retry_after > 0);
                    false
                }
                RateDecision::Unavailable => panic!("expected a Redis rate-limit decision"),
            }
        });
    }
    let mut allowed = 2;
    while let Some(result) = requests.join_next().await {
        if result.unwrap() {
            allowed += 1;
        }
    }
    assert_eq!(allowed, 8);
    assert!(matches!(
        second
            .decide("another-site", ip, "/", &Method::GET, &HeaderMap::new())
            .await,
        RateDecision::Allow
    ));
}
