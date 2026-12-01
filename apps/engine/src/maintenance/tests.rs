use super::*;
use axum::body::to_bytes;

fn switch(enabled: bool, version: u64) -> State {
    State { enabled, version }
}

async fn page_for(store: &Maintenance, site: &str) -> String {
    let mut headers = HeaderMap::new();
    headers.insert(header::ACCEPT, "text/html".parse().unwrap());
    let response = store.gate(site, &Method::GET, &headers, 1).await.unwrap();
    assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    let body = to_bytes(response.into_body(), 512 * 1024).await.unwrap();
    String::from_utf8(body.to_vec()).unwrap()
}

fn sites() -> Vec<String> {
    ["shop", "blog", "console"].map(str::to_owned).to_vec()
}

#[tokio::test]
async fn sites_are_switched_and_themed_independently() {
    let directory = tempfile::tempdir().unwrap();
    for (file, text) in [
        ("shop/index.html", "<h1>shop is closed</h1>"),
        ("blog/theme.css", ".blog-theme{}"),
    ] {
        let path = directory.path().join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    }
    let mut config: Config = serde_yaml::from_str(
        "{enabled: true, sites: {shop: {pages_dir: shop}, blog: {pages_dir: blog},
              console: {enabled: false}}}",
    )
    .unwrap();
    config.resolve(directory.path());
    let store = Maintenance::build(&config, &sites(), "", None).unwrap();
    for site in ["shop", "blog", "console"] {
        assert_eq!(store.active(site, None).await, Ok(None), "{site}");
    }

    assert!(store.set(Some("shop"), switch(true, 7), None).await.is_ok());
    assert_eq!(store.active("shop", None).await, Ok(Some(7)));
    assert_eq!(store.active("blog", None).await, Ok(None));
    // Versions are tracked per switch.
    assert!(
        store
            .set(Some("blog"), switch(false, 1), None)
            .await
            .is_ok()
    );
    assert!(matches!(
        store.set(Some("shop"), switch(false, 6), None).await,
        Err(SetError::Stale)
    ));

    assert!(store.set(None, switch(true, 3), None).await.is_ok());
    assert_eq!(store.active("blog", None).await, Ok(Some(3)));
    assert_eq!(store.active("console", None).await, Ok(None));
    assert!(matches!(
        store.set(Some("console"), switch(true, 1), None).await,
        Err(SetError::ExcludedSite)
    ));
    assert!(matches!(
        store.set(Some("missing"), switch(true, 1), None).await,
        Err(SetError::UnknownSite)
    ));
    let views = store.site_views(None).await;
    assert_eq!(views.len(), 3);
    assert!(views["shop"].enabled && views["shop"].active);
    assert!(!views["blog"].enabled && views["blog"].active);
    assert!(!views["console"].managed && !views["console"].active);

    assert_eq!(page_for(&store, "shop").await, "<h1>shop is closed</h1>");
    let blog = page_for(&store, "blog").await;
    assert!(blog.contains(".blog-theme{}") && blog.contains("This site is under maintenance"));
    assert!(!blog.contains("__"), "{blog}");
    assert!(!page_for(&store, "console").await.contains(".blog-theme{}"));
}

#[tokio::test]
async fn works_without_page_files_and_rejects_mistyped_directories() {
    let directory = tempfile::tempdir().unwrap();
    let mut config: Config = serde_yaml::from_str("enabled: true").unwrap();
    config.resolve(directory.path());
    let store = Maintenance::build(&config, &[], "", None).unwrap();
    assert!(page_for(&store, "any").await.contains("<h1>"));
    // Without a site list, as in the module, any plain name can be switched.
    assert!(store.accepts("any") && !store.accepts("") && !store.accepts("a b"));

    let mut config: Config =
        serde_yaml::from_str("{enabled: true, sites: {shop: {pages_dir: typo}}}").unwrap();
    config.resolve(directory.path());
    let error = Maintenance::build(&config, &sites(), "", None)
        .err()
        .unwrap()
        .to_string();
    assert!(error.contains("site shop"), "{error}");
}

/// Answers like a Redis server holding no switches, or accepts and stays silent.
fn fake_redis(answer: bool) -> u16 {
    use std::io::{BufRead, BufReader, Read, Write};

    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            std::thread::spawn(move || {
                let mut writer = stream.try_clone().unwrap();
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                // Each command is an array of bulk strings.
                while reader.read_line(&mut line).is_ok_and(|read| read > 0) {
                    let parts: usize = line.trim().trim_start_matches('*').parse().unwrap();
                    let mut command = Vec::new();
                    for _ in 0..parts {
                        line.clear();
                        reader.read_line(&mut line).unwrap();
                        let length: usize = line.trim().trim_start_matches('$').parse().unwrap();
                        let mut value = vec![0; length + 2];
                        reader.read_exact(&mut value).unwrap();
                        value.truncate(length);
                        command.push(String::from_utf8_lossy(&value).into_owned());
                    }
                    line.clear();
                    if answer {
                        let reply: &[u8] = if command[0] == "MGET" {
                            b"*2\r\n$-1\r\n$-1\r\n"
                        } else {
                            b"+OK\r\n"
                        };
                        if writer.write_all(reply).is_err() {
                            break;
                        }
                    }
                }
            });
        }
    });
    port
}

#[tokio::test]
async fn redis_state_is_read_and_a_silent_server_does_not_hang() {
    let mut config: Config = serde_yaml::from_str("enabled: true").unwrap();
    config.redis_url = format!(
        "redis://:secret@127.0.0.1:{}/1?protocol=2",
        fake_redis(true)
    );
    let store = Maintenance::build(&config, &sites(), "", None).unwrap();
    assert_eq!(store.active("shop", None).await, Ok(None));
    assert_eq!(store.status(), "ok");
    store.close().await;

    // Without a dial limit and without a caller deadline, as for a switch update.
    config.redis_url = format!(
        "redis://:secret@127.0.0.1:{}/?protocol=2&dial_timeout=-1&read_timeout=200ms&max_retries=-1",
        fake_redis(false)
    );
    let store = Maintenance::build(&config, &sites(), "", None).unwrap();
    let started = Instant::now();
    let update = store.set(None, switch(true, 1), None);
    let result = tokio::time::timeout(Duration::from_secs(20), update).await;
    assert!(matches!(result, Ok(Err(SetError::Unavailable))));
    assert!(started.elapsed() < Duration::from_secs(10));
    store.close().await;
}

#[tokio::test]
#[ignore = "requires a writable Redis endpoint in WAF_TEST_REDIS_URL"]
async fn site_switches_are_shared_through_redis() {
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let mut config: Config = serde_yaml::from_str("enabled: true").unwrap();
    config.redis_url = std::env::var("WAF_TEST_REDIS_URL").expect("set WAF_TEST_REDIS_URL");
    config.state_key = format!("waf-test:{stamp}:state");
    config.version_key = format!("waf-test:{stamp}:version");
    let first = Maintenance::build(&config, &sites(), "", None).unwrap();
    let second = Maintenance::build(&config, &sites(), "", None).unwrap();
    assert!(first.set(Some("shop"), switch(true, 2), None).await.is_ok());
    second.refresh(None).await;
    assert_eq!(second.site_slots.lock().unwrap().len(), 3);
    assert_eq!(second.active("shop", None).await, Ok(Some(2)));
    assert_eq!(second.active("blog", None).await, Ok(None));
    assert!(matches!(
        second.set(Some("shop"), switch(false, 1), None).await,
        Err(SetError::Stale)
    ));
    first.close().await;
    second.close().await;
}
