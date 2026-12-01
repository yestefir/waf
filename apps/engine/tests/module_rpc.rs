use std::{collections::BTreeMap, sync::Arc, time::Duration};

use serde_json::{Value, json};
use tokio::{net::TcpListener, sync::mpsc};
use tokio_util::sync::CancellationToken;
use tonic::Code;
use waf::module::{
    Client, Configuration, Hooks, HostBuilder, Manifest, ModuleStatus, Peer, compatible,
};

#[tokio::test]
async fn lifecycle_authentication_and_events_over_loopback() {
    let mut manifest = Manifest::new("receiver", "1.0.0");
    manifest.subscriptions.push("test.event".into());
    let mut receiver = HostBuilder::new(manifest, Default::default()).unwrap();
    receiver
        .handle("receiver.echo", |value| async { Ok(value) })
        .unwrap();
    let (events, mut observed) = mpsc::channel(1);
    let receiver = receiver.build(Hooks {
        event: Some(Arc::new(move |event| {
            let events = events.clone();
            Box::pin(async move {
                events.send(event).await.unwrap();
                Ok(())
            })
        })),
        ..Hooks::default()
    });
    let mut manifest = Manifest::new("source", "1.0.0");
    manifest.requires.insert("receiver".into(), "^1.0.0".into());
    manifest.optional.insert("absent".into(), "^0.2.1".into());
    let source = HostBuilder::new(manifest, Default::default())
        .unwrap()
        .build(Hooks::default());
    let stop = CancellationToken::new();
    let left = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let right = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let receiver_peer = Peer {
        manifest: receiver.manifest().clone(),
        address: left.local_addr().unwrap().to_string(),
        token: "r".repeat(32),
    };
    let source_peer = Peer {
        manifest: source.manifest().clone(),
        address: right.local_addr().unwrap().to_string(),
        token: "s".repeat(32),
    };
    let left = tokio::spawn({
        let (host, token, stop) = (receiver.clone(), receiver_peer.token.clone(), stop.clone());
        async move {
            host.serve(left, &token, stop).await.unwrap();
        }
    });
    let right = tokio::spawn({
        let (host, token, stop) = (source.clone(), source_peer.token.clone(), stop.clone());
        async move {
            host.serve(right, &token, stop).await.unwrap();
        }
    });

    let client = Client::dial(&receiver_peer).unwrap();
    let source_client = Client::dial(&source_peer).unwrap();
    let bad = Client::dial(&Peer {
        token: "x".repeat(32),
        ..receiver_peer.clone()
    })
    .unwrap();
    assert_eq!(
        bad.call::<_, Value>("runtime.status", ())
            .await
            .unwrap_err()
            .code(),
        Code::Unauthenticated
    );
    assert_eq!(
        client
            .call::<_, Value>("receiver.echo", ())
            .await
            .unwrap_err()
            .code(),
        Code::Unavailable
    );
    assert_eq!(
        source_client
            .call::<_, Value>("runtime.configure", json!({"peers":null}))
            .await
            .unwrap_err()
            .code(),
        Code::FailedPrecondition
    );
    let peers = Configuration {
        peers: BTreeMap::from([
            ("receiver".into(), receiver_peer),
            ("source".into(), source_peer),
        ]),
    };
    for peer in [&client, &source_client] {
        peer.call::<_, Value>("runtime.configure", &peers)
            .await
            .unwrap();
        peer.call::<_, Value>("runtime.start", ()).await.unwrap();
        assert!(
            peer.call::<_, ModuleStatus>("runtime.status", ())
                .await
                .unwrap()
                .ready
        );
    }
    assert!(source.optional_service("absent").unwrap().is_none());
    assert!(source.service("undeclared").is_err());
    let echoed: Value = source
        .service("receiver")
        .unwrap()
        .call("receiver.echo", json!({"value": 7}))
        .await
        .unwrap();
    assert_eq!(echoed, json!({"value": 7}));
    source.emit("test.event", json!({"value": 9})).unwrap();
    let event = tokio::time::timeout(Duration::from_secs(5), observed.recv())
        .await
        .unwrap()
        .unwrap();
    assert_eq!(event.source, "source");
    assert_eq!(
        serde_json::from_str::<Value>(event.data.get()).unwrap(),
        json!({"value": 9})
    );
    client.call::<_, Value>("runtime.stop", ()).await.unwrap();
    assert!(
        !client
            .call::<_, ModuleStatus>("runtime.status", ())
            .await
            .unwrap()
            .ready
    );
    assert_eq!(
        client
            .call::<_, Value>("receiver.echo", ())
            .await
            .unwrap_err()
            .code(),
        Code::Unavailable
    );
    stop.cancel();
    left.await.unwrap();
    right.await.unwrap();
}

#[test]
fn matches_go_stable_version_constraints() {
    assert!(compatible("1.4.0", "^1.0.0"));
    assert!(compatible("0.2.9", "^0.2.1"));
    assert!(!compatible("0.3.0", "^0.2.1"));
    assert!(!compatible("0.0.2", "^0.0.1"));
    assert!(!compatible("1.0.0-alpha", "^1.0.0"));
    assert!(!compatible("01.0.0", "1.0.0"));
}
