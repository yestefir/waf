use super::*;
use axum::{
    Router,
    http::{HeaderMap, StatusCode},
    response::IntoResponse,
};
use std::sync::{
    Arc,
    atomic::{AtomicUsize, Ordering},
};

async fn origin(
    status: StatusCode,
    powered_by: &'static str,
    html: &'static str,
) -> (String, Arc<AtomicUsize>, tokio::task::JoinHandle<()>) {
    let requests = Arc::new(AtomicUsize::new(0));
    let count = requests.clone();
    let app = Router::new().fallback(move |headers: HeaderMap| {
        let count = count.clone();
        async move {
            assert!(!headers.contains_key("cookie"));
            assert!(!headers.contains_key("authorization"));
            count.fetch_add(1, Ordering::Relaxed);
            let mut response = (status, [("content-type", "text/html")], html).into_response();
            if !powered_by.is_empty() {
                response
                    .headers_mut()
                    .insert("x-powered-by", http::HeaderValue::from_static(powered_by));
            }
            response
        }
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (url, requests, task)
}

#[tokio::test]
async fn concurrent_requests_share_a_single_probe_per_site() {
    let (next_url, next_count, next_task) = origin(StatusCode::OK, "Next.js", "Welcome").await;
    let (other_url, other_count, other_task) = origin(StatusCode::OK, "Other", "Welcome").await;
    let client = probe_client();
    let next_site = Detection::default();
    let other_site = Detection::default();
    let (a, b, c) = tokio::join!(
        next_site.select(None, &client, &next_url, None),
        next_site.select(None, &client, &next_url, None),
        other_site.select(None, &client, &other_url, None),
    );
    assert_eq!(a.unwrap(), [Pack::Nextjs]);
    assert_eq!(b.unwrap(), [Pack::Nextjs]);
    assert!(c.unwrap().is_empty());
    assert!(
        other_site
            .select(None, &client, &other_url, None)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(next_count.load(Ordering::Relaxed), 1);
    assert_eq!(other_count.load(Ordering::Relaxed), 1);
    next_task.abort();
    other_task.abort();
}

#[tokio::test]
async fn recognizes_static_assets_and_skips_detection_when_configured() {
    let (url, requests, task) = origin(
        StatusCode::OK,
        "",
        r#"<script src="/_next/static/chunks/main.js"></script>"#,
    )
    .await;
    let client = probe_client();
    let detector = Detection::default();
    assert!(
        detector
            .select(Some(&[]), &client, &url, None)
            .await
            .unwrap()
            .is_empty()
    );
    assert_eq!(
        detector
            .select(Some(&[Pack::Nextjs]), &client, &url, None)
            .await
            .unwrap(),
        [Pack::Nextjs]
    );
    assert_eq!(requests.load(Ordering::Relaxed), 0);
    assert_eq!(
        detector.select(None, &client, &url, None).await.unwrap(),
        [Pack::Nextjs]
    );
    assert_eq!(requests.load(Ordering::Relaxed), 1);
    task.abort();
}

#[tokio::test]
async fn an_unavailable_origin_does_not_make_a_permanent_selection() {
    let (url, requests, task) = origin(StatusCode::SERVICE_UNAVAILABLE, "Next.js", "").await;
    let client = probe_client();
    let detector = Detection::default();
    assert!(detector.select(None, &client, &url, None).await.is_err());
    assert!(detector.select(None, &client, &url, None).await.is_err());
    assert!(detector.selected.get().is_none());
    assert_eq!(requests.load(Ordering::Relaxed), 1);
    task.abort();
}

fn probe_client() -> reqwest::Client {
    reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .unwrap()
}
