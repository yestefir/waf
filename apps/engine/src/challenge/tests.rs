use super::*;
use std::net::Ipv4Addr;

#[test]
fn automation_is_recognised_from_request_headers() {
    let with = |name: &'static str, value: &str| {
        let mut headers = HeaderMap::new();
        headers.insert(name, HeaderValue::from_str(value).unwrap());
        automated_client(&headers)
    };
    for (name, value) in [
        (
            "user-agent",
            "Playwright/1.65.1 (x64; windows 10.0) node/24.15",
        ),
        (
            "user-agent",
            "Mozilla/5.0 HeadlessChrome/159.0.0.0 Safari/537.36",
        ),
        ("user-agent", "Mozilla/5.0 PhantomJS/2.1.1"),
        (
            "sec-ch-ua",
            r#""HeadlessChrome";v="159", "Chromium";v="159""#,
        ),
    ] {
        assert!(with(name, value), "{name}: {value}");
    }
    for (name, value) in [
        ("user-agent", "Mozilla/5.0 Chrome/159.0.0.0 Safari/537.36"),
        ("user-agent", "Mozilla/5.0 Firefox/159.0"),
        (
            "sec-ch-ua",
            r#""Google Chrome";v="159", "Chromium";v="159""#,
        ),
    ] {
        assert!(!with(name, value), "{name}: {value}");
    }
}

#[test]
fn builtin_challenge_page_assembles_with_every_marker() {
    let html = load_template(&page_assets::Assets::new(BUILTIN_PAGE))
        .unwrap()
        .source;
    for marker in [
        "{{ waf.ray }}",
        "{{ waf.target }}",
        "webdriver: automated()",
    ] {
        assert!(html.contains(marker), "missing {marker}");
    }
    assert!(!html.contains("__INJECT_"));
}

#[tokio::test]
async fn each_site_gets_its_own_challenge_page() {
    let directory = tempfile::tempdir().unwrap();
    for (file, text) in [
        (
            "shop/index.html",
            "SHOP {{ waf.token }} {{ waf.difficulty }} {{ waf.mode }} {{ waf.target }}",
        ),
        ("blog/theme.css", ".blog-theme{}"),
    ] {
        let path = directory.path().join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    let mut config: Config = serde_yaml::from_str(
        "{enabled: true, allow_local_replay_storage: true,
              sites: {shop: {pages_dir: shop}, blog: {pages_dir: blog}}}",
    )
    .unwrap();
    config.resolve(directory.path());
    let secret = "per-site-challenge-secret-with-sufficient-length";
    let challenge = Challenge::build(&config, &[], secret, None).unwrap();
    let assessment = Assessment {
        signal: RiskSignal {
            observed_at: 0,
            risk_at: 0,
            revoked_before: 0,
            vouched_at: 0,
            banned: false,
        },
        level: risk::Level::Clean,
        difficulty: 4,
        mode: ProofMode::Pow,
    };
    let mut pages = Vec::new();
    for site in ["shop", "blog", "other"] {
        let scope = Scope::new(
            site,
            "https",
            "example.test",
            &HeaderMap::new(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "127.0.0.1",
        );
        let response = challenge.page(&scope, "0123456789abcdef", &assessment);
        let body = to_bytes(response.into_body(), MAX_PAGE_BYTES)
            .await
            .unwrap();
        pages.push(String::from_utf8(body.to_vec()).unwrap());
    }
    let [shop, blog, other] = pages.try_into().unwrap();
    assert!(shop.starts_with("SHOP ") && !shop.contains("{{"));
    assert!(blog.contains(".blog-theme{}") && blog.contains("webdriver: automated()"));
    assert!(!other.contains(".blog-theme{}") && !other.starts_with("SHOP "));

    let ingress: Vec<crate::config::Site> =
        serde_yaml::from_str("[{name: shop, listen: ':80', upstream: 'http://app'}]").unwrap();
    let error = Challenge::build(&config, &ingress, secret, None)
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("unknown site \"blog\""), "{error}");

    config.sites.get_mut("shop").unwrap().pages_dir = Some(directory.path().join("missing"));
    let error = Challenge::build(&config, &[], secret, None)
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("site shop"), "{error}");
}

#[test]
fn evicted_risk_preserves_local_credential_revocation() {
    let mut local = Local::default();
    let ip = |n| IpAddr::V4(Ipv4Addr::from(0xc000_0000 + n));
    for n in 0..MAX_LOCAL_RISK as u32 {
        local.record_risk(&ip(n).to_string(), i64::from(n));
    }
    local.record_risk(&ip(0).to_string(), 20_000);
    local.record_risk(&ip(MAX_LOCAL_RISK as u32).to_string(), 20_001);
    assert_eq!(local.risk.len(), MAX_LOCAL_RISK);
    assert!(!local.risk.contains_key(&ip(0).to_string()));
    assert_eq!(local.revoked_before, 20_000);
}

#[tokio::test]
#[ignore = "requires a writable Redis endpoint in WAF_TEST_REDIS_URL"]
async fn challenge_replay_is_shared_between_instances() {
    let endpoint = std::env::var("WAF_TEST_REDIS_URL").expect("set WAF_TEST_REDIS_URL");
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let namespace = format!("waf-challenge-replay:{}:{stamp}:", std::process::id());
    let timeout = Duration::from_secs(2);
    let first_store = redis_state::Store::new(&endpoint, &namespace, timeout).unwrap();
    let second_store = redis_state::Store::new(&endpoint, &namespace, timeout).unwrap();
    first_store.ping().await.unwrap();

    let directory = tempfile::tempdir().unwrap();
    let pages = directory.path().join("pages");
    std::fs::create_dir_all(pages.join("src")).unwrap();
    std::fs::write(
        pages.join("index.html"),
        "{{ waf.token }} {{ waf.difficulty }} {{ waf.mode }} {{ waf.target }}",
    )
    .unwrap();
    for script in ["runtime.js", "pow.js", "app.js"] {
        std::fs::write(pages.join("src").join(script), "").unwrap();
    }

    let mut config = Config::default();
    config.pages_dir = Some(pages);
    config.site_overrides_file = directory.path().join("site-overrides.json");
    let secret = format!("challenge-replay-secret-{stamp}-with-sufficient-length");
    let first =
        Challenge::build(&config, &[], &secret, Some(Storage::Direct(first_store))).unwrap();
    let second =
        Challenge::build(&config, &[], &secret, Some(Storage::Direct(second_store))).unwrap();

    assert!(first.consume("single-use-proof", None).await.is_ok());
    let replay = second.consume("single-use-proof", None).await.unwrap_err();
    assert_eq!(replay.0, StatusCode::FORBIDDEN);
    assert_eq!(replay.1, "replay");
}

#[tokio::test]
async fn pages_follow_the_host_name() {
    let directory = tempfile::tempdir().unwrap();
    for (file, text) in [
        (
            "shop.example.com/challenge/index.html",
            "SHOP {{ waf.token }} {{ waf.difficulty }} {{ waf.mode }} {{ waf.target }}",
        ),
        ("blog.example.com/challenge/theme.css", ".blog-theme{}"),
        ("empty.example.com/challenge/.keep", ""),
    ] {
        let path = directory.path().join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    let ingress: Vec<crate::config::Site> = serde_yaml::from_str(
        "[{name: shop, listen: ':80', upstream: 'http://app',
           hosts: [shop.example.com, blog.example.com, empty.example.com, plain.example.com]}]",
    )
    .unwrap();
    let mut config: Config =
        serde_yaml::from_str("{enabled: true, allow_local_replay_storage: true}").unwrap();
    config.set_host_pages(page_assets::host_dirs(
        directory.path(),
        &ingress,
        "challenge",
    ));
    let challenge = Challenge::build(
        &config,
        &ingress,
        "host-pages-challenge-secret-with-sufficient-length",
        None,
    )
    .unwrap();
    let assessment = Assessment {
        signal: RiskSignal {
            observed_at: 0,
            risk_at: 0,
            revoked_before: 0,
            vouched_at: 0,
            banned: false,
        },
        level: risk::Level::Clean,
        difficulty: 4,
        mode: ProofMode::Pow,
    };
    let mut pages = Vec::new();
    for host in [
        "shop.example.com",
        "Blog.Example.com:8443",
        "empty.example.com",
        "plain.example.com",
    ] {
        let scope = Scope::new(
            "shop",
            "https",
            host,
            &HeaderMap::new(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "127.0.0.1",
        );
        let response = challenge.page(&scope, "0123456789abcdef", &assessment);
        let body = to_bytes(response.into_body(), MAX_PAGE_BYTES)
            .await
            .unwrap();
        pages.push(String::from_utf8(body.to_vec()).unwrap());
    }
    let [shop, blog, empty, plain] = pages.try_into().unwrap();
    assert!(shop.starts_with("SHOP ") && !shop.contains("{{"));
    assert!(blog.contains(".blog-theme{}") && !blog.starts_with("SHOP "));
    // A directory without page files, or without a directory, keeps the built-in page.
    for page in [&empty, &plain] {
        assert!(!page.contains(".blog-theme{}") && !page.starts_with("SHOP "));
    }
}

#[test]
fn challenge_pages_are_liquid_templates() {
    fn load(index: &str, vars: Option<&str>) -> Result<setup::Page, String> {
        let directory = tempfile::tempdir().unwrap();
        std::fs::write(directory.path().join("index.html"), index).unwrap();
        for script in ["runtime.js", "pow.js", "app.js"] {
            std::fs::create_dir_all(directory.path().join("src")).unwrap();
            std::fs::write(directory.path().join("src").join(script), "").unwrap();
        }
        if let Some(vars) = vars {
            std::fs::write(directory.path().join("vars.json"), vars).unwrap();
        }
        let assets = page_assets::Assets::new(&[])
            .overlay(directory.path(), &["vars.json", "index.html"])
            .unwrap();
        load_template(&assets).map_err(|error| error.to_string())
    }
    let required = "{{ waf.token }}{{ waf.difficulty }}{{ waf.mode }}{{ waf.target }}";

    let page = load(
        &format!(
            "{required}|{{{{ vars.title }}}}|{{% if waf.risk == \"clean\" %}}calm{{% else %}}alert{{% endif %}}|{{{{ site.host }}}}|{{{{ site.hosts | join: ',' }}}}"
        ),
        Some("{\"title\": \"Shop\"}"),
    )
    .unwrap();
    let hosts = ["shop.example.com".to_owned(), "a\"b".to_owned()];
    let html = page
        .render(&setup::Facts {
            token: "tok",
            difficulty: 7,
            mode: "pow",
            target: "tgt",
            ray: "ray",
            risk: "clean",
            site: "shop",
            host: "Shop.Example.com:8443",
            hosts: &hosts,
        })
        .unwrap();
    assert_eq!(
        html,
        "tok7powtgt|Shop|calm|shop.example.com|shop.example.com,"
    );

    // Without one of the four values a visitor could never finish the challenge.
    let error = load("{{ waf.token }}{{ waf.mode }}{{ waf.target }}", None)
        .err()
        .unwrap();
    assert!(error.contains("waf.difficulty"), "{error}");
    // Loops are not available to pages.
    assert!(
        load(
            &format!("{required}{{% for i in (1..9) %}}x{{% endfor %}}"),
            None
        )
        .is_err()
    );
    assert!(load(&format!("{required}{{{{ unclosed"), None).is_err());
}
