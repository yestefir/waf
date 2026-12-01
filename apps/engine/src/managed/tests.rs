use std::sync::{Arc, Mutex};

use super::*;
use crate::config::Config;

fn site(name: &str, host: &str) -> Site {
    serde_yaml::from_str(&format!(
        "name: {name}\nlisten: \"127.0.0.1:8080\"\nhosts: [{host}]\nupstream: \"http://127.0.0.1:3000\"\n"
    ))
    .unwrap()
}

fn config_file(dir: &std::path::Path) -> std::path::PathBuf {
    let path = dir.join("waf.yml");
    std::fs::write(
        &path,
        "sites:\n  - {name: first, listen: \"127.0.0.1:8080\", hosts: [first.test], upstream: \"http://127.0.0.1:3000\"}\n",
    )
    .unwrap();
    path
}

#[test]
fn a_stored_site_loads_back_unchanged() {
    let original: Site = serde_yaml::from_str(
        r#"
name: shop
listen: "127.0.0.1:8080"
hosts: [shop.test]
upstream: "http://127.0.0.1:3000"
mode: monitor
allowed_methods: [GET, POST]
allowed_paths: ['^/api/', '^/status$']
nextjs_image_hosts: [images.test]
max_body_bytes: 2048
chunk_paths: [upload/chunk]
ws_upstream: "http://127.0.0.1:3001"
ws_routes:
  - {path: /socket, strip_prefix: /proxy}
identity: false
"#,
    )
    .unwrap();
    let stored = serde_json::to_string(&original).unwrap();
    let loaded: Site = serde_json::from_str(&stored).unwrap();
    assert_eq!(
        serde_json::to_value(&original).unwrap(),
        serde_json::to_value(&loaded).unwrap()
    );
    assert!(loaded.allowed_paths.permits("/api/x"));
    assert!(!loaded.allowed_paths.permits("/other"));
}

#[test]
fn changes_name_the_settings_that_differ() {
    let before = vec![site("a", "a.test"), site("b", "b.test")];
    let mut changed = site("b", "b.test");
    changed.upstream = "http://127.0.0.1:4000".into();
    let after = vec![changed, site("c", "c.test")];
    let list = changes(&before, &after);
    assert_eq!(list.len(), 3);
    assert!(list.iter().any(|c| c.site == "a" && c.kind == "removed"));
    assert!(list.iter().any(|c| c.site == "c" && c.kind == "added"));
    assert!(
        list.iter()
            .any(|c| c.site == "b" && c.kind == "changed" && c.fields == ["upstream"])
    );
    assert!(changes(&before, &before).is_empty());
}

#[test]
fn the_store_keeps_history_and_a_separate_draft() {
    let dir = tempfile::tempdir().unwrap();
    let store = Store::new(dir.path().join("managed"));
    assert!(store.published().unwrap().is_none());
    for revision in 1..=3 {
        let document = Document {
            revision,
            updated_at: revision,
            note: format!("revision {revision}"),
            sites: vec![site("a", "a.test")],
        };
        store.record(&document).unwrap();
        store.publish(&document).unwrap();
    }
    assert_eq!(store.published().unwrap().unwrap().revision, 3);
    assert_eq!(store.revisions().unwrap(), [3, 2, 1]);
    assert_eq!(store.revision(2).unwrap().unwrap().note, "revision 2");
    store
        .save_draft(&Draft {
            base_revision: 3,
            updated_at: 4,
            sites: Vec::new(),
        })
        .unwrap();
    assert_eq!(store.draft().unwrap().unwrap().base_revision, 3);
    store.discard_draft().unwrap();
    store.discard_draft().unwrap();
    assert!(store.draft().unwrap().is_none());
}

#[test]
fn an_unreadable_published_file_is_an_error_not_an_empty_set() {
    let dir = tempfile::tempdir().unwrap();
    let path = config_file(dir.path());
    std::fs::create_dir(dir.path().join("managed")).unwrap();
    std::fs::write(dir.path().join("managed").join("published.json"), "{broken").unwrap();
    assert!(Config::load(path.to_str().unwrap()).is_err());
}

#[test]
fn published_sites_replace_the_file_on_the_next_start() {
    let dir = tempfile::tempdir().unwrap();
    let path = config_file(dir.path());
    let store = Store::new(dir.path().join("managed"));
    let document = Document {
        revision: 1,
        updated_at: 1,
        note: String::new(),
        sites: vec![site("second", "second.test")],
    };
    store.record(&document).unwrap();
    store.publish(&document).unwrap();
    let cfg = Config::load(path.to_str().unwrap()).unwrap();
    assert_eq!(cfg.sites.len(), 1);
    assert_eq!(cfg.sites[0].name, "second");
}

fn manager(dir: &std::path::Path) -> (Arc<Manager>, Arc<Mutex<Vec<Vec<String>>>>) {
    let path = config_file(dir);
    let cfg = Config::load(path.to_str().unwrap()).unwrap();
    let manager = Manager::new(cfg.managed_store(&path), path, &cfg);
    let applied = Arc::new(Mutex::new(Vec::new()));
    let seen = applied.clone();
    manager.set_applier(Arc::new(move |cfg: Config| {
        let seen = seen.clone();
        Box::pin(async move {
            if cfg.sites.iter().any(|site| site.name == "refused") {
                return Err("refused".to_owned());
            }
            seen.lock()
                .unwrap()
                .push(cfg.sites.iter().map(|site| site.name.clone()).collect());
            Ok(ApplyReport::default())
        })
    }));
    (manager, applied)
}

#[tokio::test]
async fn a_draft_goes_live_only_when_published() {
    let dir = tempfile::tempdir().unwrap();
    let (manager, applied) = manager(dir.path());
    let view = manager.view().unwrap();
    assert_eq!((view.source, view.published.revision), ("file", 0));

    let view = manager
        .save_draft(vec![
            site("first", "first.test"),
            site("second", "second.test"),
        ])
        .await
        .unwrap();
    assert_eq!(view.draft.as_ref().unwrap().changes.len(), 1);
    assert!(applied.lock().unwrap().is_empty());
    assert_eq!(view.published.sites.len(), 1);

    let view = manager.publish("add second".into(), Some(0)).await.unwrap();
    assert_eq!((view.source, view.published.revision), ("managed", 1));
    assert!(view.draft.is_none());
    assert_eq!(
        applied.lock().unwrap().last().unwrap(),
        &["first", "second"]
    );

    let failure = manager.publish(String::new(), None).await.unwrap_err();
    assert_eq!(failure.status, 409);
}

#[tokio::test]
async fn invalid_settings_never_become_a_draft() {
    let dir = tempfile::tempdir().unwrap();
    let (manager, _) = manager(dir.path());
    let failure = manager
        .save_draft(vec![
            site("first", "same.test"),
            site("second", "same.test"),
        ])
        .await
        .unwrap_err();
    assert_eq!(failure.status, 422);
    assert!(manager.view().unwrap().draft.is_none());
}

#[tokio::test]
async fn a_refused_publish_leaves_everything_as_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let (manager, _) = manager(dir.path());
    manager
        .save_draft(vec![site("refused", "refused.test")])
        .await
        .unwrap();
    let failure = manager.publish(String::new(), None).await.unwrap_err();
    assert_eq!(failure.status, 500);
    let view = manager.view().unwrap();
    assert_eq!(view.published.revision, 0);
    assert!(view.draft.is_some());
    assert!(manager.revisions().unwrap().revisions.is_empty());
}

#[tokio::test]
async fn a_draft_started_before_another_publish_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let (manager, _) = manager(dir.path());
    manager
        .save_draft(vec![site("one", "one.test")])
        .await
        .unwrap();
    manager.publish("one".into(), None).await.unwrap();
    manager
        .save_draft(vec![site("two", "two.test")])
        .await
        .unwrap();
    // Another editor publishes first.
    let store = manager.store();
    let mut draft = store.draft().unwrap().unwrap();
    draft.base_revision = 0;
    store.save_draft(&draft).unwrap();
    let failure = manager.publish(String::new(), None).await.unwrap_err();
    assert_eq!(failure.status, 409);
}

#[tokio::test]
async fn an_earlier_revision_can_be_restored() {
    let dir = tempfile::tempdir().unwrap();
    let (manager, applied) = manager(dir.path());
    manager
        .save_draft(vec![site("one", "one.test")])
        .await
        .unwrap();
    manager.publish("one".into(), None).await.unwrap();
    manager
        .save_draft(vec![site("two", "two.test")])
        .await
        .unwrap();
    manager.publish("two".into(), None).await.unwrap();

    let view = manager.rollback(1).await.unwrap();
    assert_eq!(view.published.revision, 3);
    assert_eq!(view.published.sites[0].name, "one");
    assert_eq!(view.published.note, "Restored revision 1");
    assert_eq!(applied.lock().unwrap().len(), 3);
    assert_eq!(manager.rollback(99).await.unwrap_err().status, 404);
    assert_eq!(manager.revisions().unwrap().revisions.len(), 3);
}
