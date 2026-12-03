use super::*;
use axum::body::{Body, to_bytes};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio_rustls::{TlsAcceptor, TlsConnector, client, server};
use tower::ServiceExt;

const DOMAIN: &str = "shop.example.com";
const LISTENER: &str = "127.0.0.1:8443";

fn config(dir: &tempfile::TempDir) -> Config {
    let path = dir.path().join("waf.yml");
    fs::write(
        &path,
        format!(
            r#"
sites:
  - name: shop
    listen: "{LISTENER}"
    hosts: ["{DOMAIN}"]
    upstream: "http://127.0.0.1:3000"
    automatic_https: true
acme:
  email: admin@example.com
  accept_terms: true
  state_dir: acme
  http_listen: "127.0.0.1:8080"
  staging: true
"#
        ),
    )
    .unwrap();
    Config::load(path.to_str().unwrap()).unwrap()
}

fn test_certificate() -> StoredCertificate {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec![DOMAIN.to_owned()]).unwrap();
    StoredCertificate {
        chain: cert.pem(),
        key: signing_key.serialize_pem(),
    }
}

fn request(host: &str, path: &str) -> Request {
    Request::builder()
        .header(header::HOST, host)
        .uri(path)
        .body(Body::empty())
        .unwrap()
}

#[tokio::test]
async fn http01_serves_only_the_active_host_and_token() {
    let dir = tempfile::tempdir().unwrap();
    let runtime = Runtime::open(&config(&dir)).unwrap().unwrap();
    let app = runtime.http_router();
    runtime.challenges.write().unwrap().insert(
        DOMAIN.to_owned(),
        HttpChallenge {
            token: "active-token".into(),
            authorization: "active-token.thumbprint".into(),
        },
    );
    let valid_path = format!("{HTTP01}active-token");
    let resp = app
        .clone()
        .oneshot(request("SHOP.example.com:80", &valid_path))
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    assert_eq!(
        to_bytes(resp.into_body(), 1024).await.unwrap(),
        "active-token.thumbprint"
    );
    for (host, path, status) in [
        (
            "other.example.com",
            valid_path.as_str(),
            StatusCode::NOT_FOUND,
        ),
        (
            DOMAIN,
            "/.well-known/acme-challenge/other",
            StatusCode::NOT_FOUND,
        ),
        (DOMAIN, "/store", StatusCode::SERVICE_UNAVAILABLE),
    ] {
        assert_eq!(
            app.clone()
                .oneshot(request(host, path))
                .await
                .unwrap()
                .status(),
            status
        );
    }
    let cert = Certificate::load(&test_certificate(), DOMAIN).unwrap();
    runtime
        .certificates
        .write()
        .unwrap()
        .insert(DOMAIN.to_owned(), cert);
    let redirect = app.oneshot(request(DOMAIN, "/store?page=2")).await.unwrap();
    assert_eq!(redirect.status(), StatusCode::PERMANENT_REDIRECT);
    assert_eq!(
        redirect.headers()[header::LOCATION],
        "https://shop.example.com/store?page=2"
    );
}

async fn connect(
    acceptor: &TlsAcceptor,
    client: &TlsConnector,
) -> (
    server::TlsStream<DuplexStream>,
    client::TlsStream<DuplexStream>,
) {
    let (tcp_server, tcp_client) = tokio::io::duplex(16384);
    let (server, client) = tokio::join!(
        acceptor.accept(tcp_server),
        client.connect(ServerName::try_from(DOMAIN).unwrap(), tcp_client),
    );
    (server.unwrap(), client.unwrap())
}

#[tokio::test]
async fn cached_certificate_can_rotate_without_closing_existing_tls_stream() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(&dir);
    let runtime = Runtime::open(&cfg).unwrap().unwrap();
    let first = test_certificate();
    let second = test_certificate();
    let first_cert = Certificate::load(&first, DOMAIN).unwrap();
    let second_cert = Certificate::load(&second, DOMAIN).unwrap();
    assert!(Certificate::load(&second, "wrong.example.com").is_err());
    let mut roots = rustls::RootCertStore::empty();
    roots.add(first_cert.key.cert[0].clone()).unwrap();
    roots.add(second_cert.key.cert[0].clone()).unwrap();
    let client = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let connector = TlsConnector::from(Arc::new(client));
    let path = runtime.certificate_path(DOMAIN);
    write_json(&path, &first).unwrap();
    runtime.record_failure(DOMAIN, "previous renewal failed");
    let site_tls = site_tls::Runtime::new(&cfg, site_tls::Plan::load(&cfg).unwrap()).unwrap();
    let runtime = site_tls.acme.as_ref().unwrap();
    let (expiry, last_error) = runtime.status(DOMAIN);
    assert_eq!(expiry, Some(first_cert.expires));
    assert_eq!(last_error.unwrap().message, "previous renewal failed");
    let acceptor = site_tls.acceptor(LISTENER).unwrap().unwrap();
    let (mut old_server, mut old_client) = connect(&acceptor, &connector).await;
    assert_eq!(
        old_client.get_ref().1.peer_certificates().unwrap(),
        first_cert.key.cert
    );

    write_json(&path, &second).unwrap();
    let new_leaf = second_cert.key.cert[0].clone();
    runtime
        .certificates
        .write()
        .unwrap()
        .insert(DOMAIN.to_owned(), second_cert);
    let (_, new_client) = connect(&acceptor, &connector).await;
    assert_eq!(
        new_client.get_ref().1.peer_certificates().unwrap(),
        &[new_leaf]
    );
    old_server.write_all(b"live").await.unwrap();
    let mut buf = [0; 4];
    old_client.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"live");
    assert_eq!(
        read_json::<StoredCertificate>(&path)
            .unwrap()
            .unwrap()
            .chain,
        second.chain
    );
}
