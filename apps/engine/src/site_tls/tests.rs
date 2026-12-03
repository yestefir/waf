use super::*;
use std::fs;
use tokio_rustls::TlsConnector;

const LISTEN: &str = "127.0.0.1:8443";

fn config(dir: &Path, tls: &str) -> Result<Config, Box<dyn Error>> {
    let path = dir.join("waf.yml");
    fs::write(
        &path,
        format!(
            r#"
sites:
  - name: shop
    listen: "{LISTEN}"
    hosts: [shop.example.test]
    upstream: "http://127.0.0.1:3000"
    tls: {tls}
"#
        ),
    )?;
    Config::load(path.to_str().unwrap())
}

fn write_pair(dir: &Path, filename: &str, domain: &str) -> CertificateDer<'static> {
    let rcgen::CertifiedKey { cert, signing_key } =
        rcgen::generate_simple_self_signed(vec![domain.into()]).unwrap();
    fs::write(dir.join(format!("{filename}.pem")), cert.pem()).unwrap();
    fs::write(
        dir.join(format!("{filename}.key")),
        signing_key.serialize_pem(),
    )
    .unwrap();
    cert.der().clone()
}

#[tokio::test]
async fn manual_certificate_is_served_and_can_be_replaced_on_the_same_listener() {
    let dir = tempfile::tempdir().unwrap();
    let first = write_pair(dir.path(), "first", "shop.example.test");
    let second = write_pair(dir.path(), "second", "shop.example.test");
    write_pair(dir.path(), "wrong", "other.example.test");
    assert!(
        config(
            dir.path(),
            "{mode: manual, cert_file: wrong.pem, key_file: wrong.key}"
        )
        .is_err()
    );
    let cfg = config(
        dir.path(),
        "{mode: manual, cert_file: first.pem, key_file: first.key}",
    )
    .unwrap();
    let runtime = Runtime::new(&cfg, Plan::load(&cfg).unwrap()).unwrap();
    let acceptor = runtime.acceptor(LISTEN).unwrap().unwrap();
    let mut roots = rustls::RootCertStore::empty();
    roots.add(first.clone()).unwrap();
    roots.add(second.clone()).unwrap();
    let connector = TlsConnector::from(Arc::new(
        rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth(),
    ));
    for expected in [first, second] {
        let (server, client) = tokio::io::duplex(16384);
        let (_, stream) = tokio::join!(
            acceptor.accept(server),
            connector.connect(ServerName::try_from("shop.example.test").unwrap(), client)
        );
        assert_eq!(
            stream.unwrap().get_ref().1.peer_certificates().unwrap(),
            &[expected]
        );
        let status = runtime.status();
        let cert = &status.sites["shop"].certificates[0];
        assert_eq!(cert.state, "active");
        assert!(cert.expires_at.unwrap() > now());
        let replacement = config(
            dir.path(),
            "{mode: manual, cert_file: second.pem, key_file: second.key}",
        )
        .unwrap();
        let (next, pending) = runtime.prepare(&replacement).unwrap();
        assert!(pending.is_empty());
        runtime.apply(next, &pending);
    }
    let clear = config(dir.path(), "{mode: http}").unwrap();
    let (plan, pending) = runtime.prepare(&clear).unwrap();
    assert!(pending.contains(LISTEN));
    runtime.apply(plan, &pending);
    assert!(runtime.status().sites["shop"].pending_restart);
    let restarted = Runtime::new(&clear, Plan::load(&clear).unwrap()).unwrap();
    assert!(restarted.acceptor(LISTEN).unwrap().is_none());
}
