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
            pages: None,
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
            pages: None,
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
        pages: None,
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

fn manager_with_pages(
    dir: &std::path::Path,
    configured: bool,
) -> (Arc<Manager>, Arc<Mutex<Vec<String>>>) {
    let path = dir.join("waf.yml");
    std::fs::write(
        &path,
        format!(
            "sites:
  - {{name: first, listen: \"127.0.0.1:8080\", hosts: [first.test], upstream: \"http://127.0.0.1:3000\"}}
{}",
            if configured { "pages_dir: pages
" } else { "" }
        ),
    )
    .unwrap();
    let cfg = Config::load(path.to_str().unwrap()).unwrap();
    let manager = Manager::new(cfg.managed_store(&path), path, &cfg);
    // What the page file held at the moment each apply happened.
    let seen = Arc::new(Mutex::new(Vec::new()));
    let log = seen.clone();
    let file = dir.join("pages/first.test/maintenance/index.html");
    manager.set_applier(Arc::new(move |cfg: Config| {
        let log = log.clone();
        let file = file.clone();
        Box::pin(async move {
            if cfg.sites.iter().any(|site| site.name == "refused") {
                return Err("refused".to_owned());
            }
            log.lock()
                .unwrap()
                .push(std::fs::read_to_string(file).unwrap_or_default());
            Ok(ApplyReport::default())
        })
    }));
    (manager, seen)
}

const INDEX: &str = "first.test/maintenance/index.html";

fn live_index(dir: &std::path::Path) -> String {
    std::fs::read_to_string(dir.join("pages").join(INDEX)).unwrap_or_default()
}

#[tokio::test]
async fn page_edits_wait_in_the_draft_and_go_live_with_the_sites() {
    let dir = tempfile::tempdir().unwrap();
    let (manager, seen) = manager_with_pages(dir.path(), true);
    assert!(manager.view().unwrap().pages.enabled);

    let view = manager
        .save_page(INDEX, "<h1>one</h1>".into())
        .await
        .unwrap();
    let changes = &view.draft.as_ref().unwrap().page_changes;
    assert_eq!(
        (changes[0].path.as_str(), changes[0].kind),
        (INDEX, "added")
    );
    // Saving only touches the draft.
    assert_eq!(live_index(dir.path()), "");
    assert_eq!(manager.page(INDEX, None).unwrap().source, "draft");
    assert!(manager.page(INDEX, Some("published")).is_err());
    // Saving the sites keeps the page edits.
    manager
        .save_draft(vec![site("first", "first.test")])
        .await
        .unwrap();
    assert_eq!(manager.pages().unwrap().draft.unwrap().len(), 1);

    let view = manager.publish("pages".into(), Some(0)).await.unwrap();
    assert_eq!(view.published.revision, 1);
    assert_eq!(live_index(dir.path()), "<h1>one</h1>");
    // The files were in place when the proxy applied the settings.
    assert_eq!(seen.lock().unwrap().last().unwrap(), "<h1>one</h1>");
    assert_eq!(manager.revisions().unwrap().revisions[0].pages, 1);

    manager
        .save_page(INDEX, "<h1>two</h1>".into())
        .await
        .unwrap();
    manager.publish("edit".into(), None).await.unwrap();
    assert_eq!(live_index(dir.path()), "<h1>two</h1>");

    // Restoring brings back the sites and the pages together.
    manager.rollback(1).await.unwrap();
    assert_eq!(live_index(dir.path()), "<h1>one</h1>");
    assert_eq!(manager.view().unwrap().published.revision, 3);

    // A page removed in the draft disappears from disk when published.
    manager.remove_page(INDEX).await.unwrap();
    manager.publish("remove".into(), None).await.unwrap();
    assert!(!dir.path().join("pages").join(INDEX).exists());
    assert!(manager.pages().unwrap().published.is_empty());
}

#[tokio::test]
async fn a_refused_apply_puts_the_old_pages_back() {
    let dir = tempfile::tempdir().unwrap();
    let (manager, _) = manager_with_pages(dir.path(), true);
    manager
        .save_page(INDEX, "<h1>live</h1>".into())
        .await
        .unwrap();
    manager.publish(String::new(), None).await.unwrap();

    manager
        .save_page(INDEX, "<h1>new</h1>".into())
        .await
        .unwrap();
    manager
        .save_draft(vec![site("refused", "refused.test")])
        .await
        .unwrap();
    let error = manager.publish(String::new(), None).await.unwrap_err();
    assert_eq!(error.status, 500);
    assert_eq!(live_index(dir.path()), "<h1>live</h1>");
    // The draft is still there to be fixed.
    assert!(manager.view().unwrap().draft.is_some());
}

#[tokio::test]
async fn bad_pages_are_refused_when_they_are_saved() {
    let dir = tempfile::tempdir().unwrap();
    let (manager, _) = manager_with_pages(dir.path(), true);
    for (path, content, status) in [
        ("../etc/passwd", "x", 422),
        ("first.test/maintenance/../x.html", "x", 422),
        ("First.Test/maintenance/index.html", "x", 422),
        ("first.test/other/index.html", "x", 422),
        ("first.test/maintenance/evil.php", "x", 422),
        ("first.test/maintenance/vars.json", "[1]", 422),
        (INDEX, "{% for i in (1..9) %}x{% endfor %}", 422),
        (INDEX, "{{ unclosed", 422),
    ] {
        let error = manager.save_page(path, content.into()).await.unwrap_err();
        assert_eq!(error.status, status, "{path}: {}", error.message);
    }
    let big = "x".repeat(256 * 1024 + 1);
    assert!(manager.save_page(INDEX, big).await.is_err());
    assert!(manager.remove_page(INDEX).await.is_err());
    assert!(manager.view().unwrap().draft.is_none());
}

#[tokio::test]
async fn the_builtin_pages_are_a_starting_point() {
    let dir = tempfile::tempdir().unwrap();
    let (manager, _) = manager_with_pages(dir.path(), true);
    let page = manager
        .page("any.test/challenge/index.html", Some("builtin"))
        .unwrap();
    assert_eq!(page.source, "builtin");
    assert!(page.content.contains("{{ waf.ray }}"));
    // What the WAF ships is a valid page to save as it is.
    assert!(
        manager
            .save_page(INDEX, manager.page(INDEX, Some("builtin")).unwrap().content)
            .await
            .is_ok()
    );
    // Files the WAF does not ship have no built-in version.
    let error = manager
        .page("any.test/maintenance/vars.json", Some("builtin"))
        .unwrap_err();
    assert_eq!(error.status, 404);
}

#[tokio::test]
async fn pages_need_a_pages_dir() {
    let dir = tempfile::tempdir().unwrap();
    let (manager, _) = manager_with_pages(dir.path(), false);
    assert!(!manager.view().unwrap().pages.enabled);
    let error = manager.save_page(INDEX, "x".into()).await.unwrap_err();
    assert_eq!(error.status, 409);
    assert_eq!(manager.pages().unwrap_err().status, 409);
}
