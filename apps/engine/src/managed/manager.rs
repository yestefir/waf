//! The operations the management API offers on the site settings.

use std::{
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use serde::Serialize;

use super::{
    Change, Document, Draft, Store, changes, now,
    pages::{self, FileInfo, PageChange, Tree},
};
use crate::config::{Config, Site};

/// What happened when a configuration went live.
#[derive(Default)]
pub struct ApplyReport {
    /// Listen addresses that the running proxy does not serve yet.
    pub pending_restart: Vec<String>,
}

/// Puts a validated configuration to work in the running proxy.
pub type Applier = Arc<
    dyn Fn(Config) -> Pin<Box<dyn Future<Output = Result<ApplyReport, String>> + Send>>
        + Send
        + Sync,
>;

/// Why an operation did not complete.
#[derive(Debug)]
pub struct Failure {
    pub status: u16,
    pub message: String,
}

impl Failure {
    fn new(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            message: message.into(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct Published {
    pub revision: u64,
    pub updated_at: u64,
    pub note: String,
    pub sites: Vec<Site>,
}

#[derive(Debug, Serialize)]
pub struct DraftView {
    pub base_revision: u64,
    pub updated_at: u64,
    pub sites: Vec<Site>,
    pub changes: Vec<Change>,
    /// Page files that differ from the live ones; empty when no page was edited.
    pub page_changes: Vec<PageChange>,
}

#[derive(Debug, Serialize)]
pub struct PagesInfo {
    /// Pages can be edited only when `pages_dir` is set.
    pub enabled: bool,
}

#[derive(Debug, Serialize)]
pub struct View {
    /// `file` until the first publish, then `managed`.
    pub source: &'static str,
    pub published: Published,
    pub draft: Option<DraftView>,
    /// Listen addresses that need a restart before they serve.
    pub pending_restart: Vec<String>,
    pub pages: PagesInfo,
}

#[derive(Debug, Serialize)]
pub struct PageList {
    pub published: Vec<FileInfo>,
    /// The page set of the draft, when pages were edited.
    pub draft: Option<Vec<FileInfo>>,
    pub changes: Vec<PageChange>,
}

#[derive(Debug, Serialize)]
pub struct PageFile {
    pub path: String,
    /// `draft`, `published` or `builtin`.
    pub source: &'static str,
    pub content: String,
}

#[derive(Debug, Serialize)]
pub struct Revisions {
    pub revisions: Vec<RevisionSummary>,
}

#[derive(Debug, Serialize)]
pub struct RevisionSummary {
    pub revision: u64,
    pub updated_at: u64,
    pub note: String,
    pub sites: usize,
    pub pages: usize,
}

struct Running {
    revision: u64,
    updated_at: u64,
    note: String,
    sites: Vec<Site>,
    pending_restart: Vec<String>,
}

pub struct Manager {
    store: Store,
    config_path: PathBuf,
    config_dir: PathBuf,
    pages_root: Option<PathBuf>,
    running: Mutex<Running>,
    applier: Mutex<Option<Applier>>,
    /// One change at a time.
    busy: tokio::sync::Mutex<()>,
}

impl Manager {
    /// `cfg` is the configuration the proxy started with.
    pub fn new(store: Store, config_path: PathBuf, cfg: &Config) -> Arc<Self> {
        let (revision, updated_at, note) = match store.published().ok().flatten() {
            Some(document) => (document.revision, document.updated_at, document.note),
            None => (0, 0, String::new()),
        };
        let config_dir = config_path.parent().map(PathBuf::from).unwrap_or_default();
        let sites = user_form(cfg.sites.clone(), &config_dir);
        Arc::new(Self {
            store,
            config_path,
            config_dir,
            pages_root: cfg.pages_dir.clone(),
            running: Mutex::new(Running {
                revision,
                updated_at,
                note,
                sites,
                pending_restart: Vec::new(),
            }),
            applier: Mutex::new(None),
            busy: tokio::sync::Mutex::new(()),
        })
    }

    #[cfg(test)]
    pub(super) fn store(&self) -> &Store {
        &self.store
    }

    pub fn set_applier(&self, applier: Applier) {
        *lock(&self.applier) = Some(applier);
    }

    /// Settings as the proxy has them now, with the draft if there is one.
    pub fn view(&self) -> Result<View, Failure> {
        let draft = self.store.draft().map_err(storage)?;
        let live = match (
            draft.as_ref().and_then(|draft| draft.pages.as_ref()),
            &self.pages_root,
        ) {
            (Some(_), Some(root)) => pages::read_tree(root).map_err(storage)?,
            _ => Tree::new(),
        };
        let running = lock(&self.running);
        let draft = draft.map(|draft| DraftView {
            changes: changes(&running.sites, &draft.sites),
            page_changes: draft
                .pages
                .as_ref()
                .map_or_else(Vec::new, |pages| pages::page_changes(&live, pages)),
            base_revision: draft.base_revision,
            updated_at: draft.updated_at,
            sites: draft.sites,
        });
        Ok(View {
            source: if running.revision == 0 {
                "file"
            } else {
                "managed"
            },
            published: Published {
                revision: running.revision,
                updated_at: running.updated_at,
                note: running.note.clone(),
                sites: running.sites.clone(),
            },
            draft,
            pending_restart: running.pending_restart.clone(),
            pages: PagesInfo {
                enabled: self.pages_root.is_some(),
            },
        })
    }

    pub fn revisions(&self) -> Result<Revisions, Failure> {
        let mut summaries = Vec::new();
        for revision in self.store.revisions().map_err(storage)? {
            if let Some(document) = self.store.revision(revision).map_err(storage)? {
                summaries.push(RevisionSummary {
                    revision,
                    updated_at: document.updated_at,
                    note: document.note,
                    sites: document.sites.len(),
                    pages: document.pages.as_ref().map_or(0, Tree::len),
                });
            }
        }
        Ok(Revisions {
            revisions: summaries,
        })
    }

    pub fn revision(&self, revision: u64) -> Result<Document, Failure> {
        self.store
            .revision(revision)
            .map_err(storage)?
            .ok_or_else(|| Failure::new(404, "unknown revision"))
    }

    /// Checks sites against the same rules as startup and lists what would change.
    pub fn validate(&self, sites: Vec<Site>) -> Result<Vec<Change>, Failure> {
        let cfg = self.candidate(sites)?;
        let sites = user_form(cfg.sites, &self.config_dir);
        Ok(changes(&lock(&self.running).sites, &sites))
    }

    fn candidate(&self, sites: Vec<Site>) -> Result<Config, Failure> {
        let path = self
            .config_path
            .to_str()
            .ok_or_else(|| Failure::new(500, "configuration path is not UTF-8"))?;
        Config::load_with(path, Some(sites)).map_err(|error| Failure::new(422, error.to_string()))
    }

    pub async fn save_draft(&self, sites: Vec<Site>) -> Result<View, Failure> {
        let _busy = self.busy.lock().await;
        let cfg = self.candidate(sites)?;
        let draft = Draft {
            base_revision: lock(&self.running).revision,
            updated_at: now(),
            sites: user_form(cfg.sites, &self.config_dir),
            pages: self
                .store
                .draft()
                .map_err(storage)?
                .and_then(|draft| draft.pages),
        };
        self.store.save_draft(&draft).map_err(storage)?;
        self.view()
    }

    pub async fn discard_draft(&self) -> Result<View, Failure> {
        let _busy = self.busy.lock().await;
        self.store.discard_draft().map_err(storage)?;
        self.view()
    }

    /// Makes the draft live as the next revision.
    pub async fn publish(&self, note: String, base_revision: Option<u64>) -> Result<View, Failure> {
        let _busy = self.busy.lock().await;
        let draft = self
            .store
            .draft()
            .map_err(storage)?
            .ok_or_else(|| Failure::new(409, "there is no draft to publish"))?;
        let current = lock(&self.running).revision;
        if draft.base_revision != current || base_revision.is_some_and(|base| base != current) {
            return Err(Failure::new(
                409,
                "the published settings changed after this draft was started",
            ));
        }
        self.go_live(draft.sites, draft.pages, note).await?;
        self.store.discard_draft().map_err(storage)?;
        self.view()
    }

    /// Publishes an earlier revision's sites as a new revision.
    pub async fn rollback(&self, revision: u64) -> Result<View, Failure> {
        let _busy = self.busy.lock().await;
        let target = self
            .store
            .revision(revision)
            .map_err(storage)?
            .ok_or_else(|| Failure::new(404, "unknown revision"))?;
        self.go_live(
            target.sites,
            target.pages,
            format!("Restored revision {revision}"),
        )
        .await?;
        self.store.discard_draft().map_err(storage)?;
        self.view()
    }

    async fn go_live(
        &self,
        sites: Vec<Site>,
        pages: Option<Tree>,
        note: String,
    ) -> Result<(), Failure> {
        // Sites are checked before any file is touched.
        self.candidate(sites.clone())?;
        let applier = lock(&self.applier).clone().ok_or_else(|| {
            Failure::new(501, "this deployment cannot apply settings while running")
        })?;
        let revision = self
            .store
            .revisions()
            .map_err(storage)?
            .first()
            .copied()
            .unwrap_or(0)
            .max(lock(&self.running).revision)
            + 1;

        // The engine reads pages from `pages_dir` when it applies the settings, so
        // the new files go there first and the old ones come back if that fails.
        let previous = match (&self.pages_root, &pages) {
            (Some(root), Some(tree)) => {
                pages::check_tree(tree).map_err(|error| Failure::new(422, error))?;
                let previous = pages::read_tree(root).map_err(storage)?;
                pages::write_tree(root, tree).map_err(storage)?;
                Some(previous)
            }
            (None, Some(_)) => {
                return Err(Failure::new(409, "pages_dir is not set"));
            }
            _ => None,
        };
        let undo = |reason: Failure| {
            if let (Some(root), Some(previous)) = (&self.pages_root, &previous)
                && let Err(error) = pages::write_tree(root, previous)
            {
                tracing::error!(%error, "could not restore the previous pages");
            }
            reason
        };

        let cfg = self.candidate(sites).map_err(&undo)?;
        let snapshot = match (&self.pages_root, pages) {
            (_, Some(tree)) => Some(tree),
            (Some(root), None) => Some(pages::read_tree(root).map_err(storage)?),
            (None, None) => None,
        };
        let document = Document {
            revision,
            updated_at: now(),
            note,
            sites: user_form(cfg.sites.clone(), &self.config_dir),
            pages: snapshot,
        };
        self.store
            .record(&document)
            .map_err(storage)
            .map_err(&undo)?;
        let report = match applier(cfg).await {
            Ok(report) => report,
            Err(message) => {
                self.store.forget(revision);
                return Err(undo(Failure::new(
                    500,
                    format!("the proxy could not apply the settings: {message}"),
                )));
            }
        };
        let persisted = self.store.publish(&document);
        *lock(&self.running) = Running {
            revision,
            updated_at: document.updated_at,
            note: document.note,
            sites: document.sites,
            pending_restart: report.pending_restart,
        };
        persisted.map_err(|error| {
            Failure::new(
                500,
                format!("applied, but could not be saved for the next start: {error}"),
            )
        })
    }

    fn root(&self) -> Result<&PathBuf, Failure> {
        self.pages_root
            .as_ref()
            .ok_or_else(|| Failure::new(409, "pages cannot be edited: pages_dir is not set"))
    }

    pub fn pages(&self) -> Result<PageList, Failure> {
        let live = pages::read_tree(self.root()?).map_err(storage)?;
        let draft = self
            .store
            .draft()
            .map_err(storage)?
            .and_then(|draft| draft.pages);
        Ok(PageList {
            published: pages::files(&live),
            changes: draft
                .as_ref()
                .map_or_else(Vec::new, |draft| pages::page_changes(&live, draft)),
            draft: draft.as_ref().map(pages::files),
        })
    }

    /// One page file: from the draft when pages were edited there, otherwise as
    /// published. `source` `published` skips the draft; `builtin` returns the file
    /// the WAF ships, as a starting point.
    pub fn page(&self, path: &str, source: Option<&str>) -> Result<PageFile, Failure> {
        pages::split(path).map_err(|error| Failure::new(400, error))?;
        if source == Some("builtin") {
            return pages::builtin(path)
                .map(|content| PageFile {
                    path: path.to_owned(),
                    source: "builtin",
                    content: content.to_owned(),
                })
                .ok_or_else(|| Failure::new(404, "the WAF has no built-in version of this file"));
        }
        let root = self.root()?;
        let draft = self
            .store
            .draft()
            .map_err(storage)?
            .and_then(|draft| draft.pages)
            .filter(|_| source != Some("published"));
        let (source, tree) = match draft {
            Some(tree) => ("draft", tree),
            None => ("published", pages::read_tree(root).map_err(storage)?),
        };
        let content = tree
            .get(path)
            .cloned()
            .ok_or_else(|| Failure::new(404, "unknown page file"))?;
        Ok(PageFile {
            path: path.to_owned(),
            source,
            content,
        })
    }

    /// Saves one page file in the draft.
    pub async fn save_page(&self, path: &str, content: String) -> Result<View, Failure> {
        pages::check_file(path, &content).map_err(|error| Failure::new(422, error))?;
        self.edit_pages(|tree| {
            tree.insert(path.to_owned(), content);
            Ok(())
        })
        .await
    }

    /// Removes one page file from the draft.
    pub async fn remove_page(&self, path: &str) -> Result<View, Failure> {
        pages::split(path).map_err(|error| Failure::new(400, error))?;
        self.edit_pages(|tree| {
            tree.remove(path)
                .map(|_| ())
                .ok_or_else(|| Failure::new(404, "unknown page file"))
        })
        .await
    }

    async fn edit_pages(
        &self,
        edit: impl FnOnce(&mut Tree) -> Result<(), Failure>,
    ) -> Result<View, Failure> {
        let _busy = self.busy.lock().await;
        let root = self.root()?;
        let mut draft = match self.store.draft().map_err(storage)? {
            Some(draft) => draft,
            None => {
                let running = lock(&self.running);
                Draft {
                    base_revision: running.revision,
                    updated_at: now(),
                    sites: running.sites.clone(),
                    pages: None,
                }
            }
        };
        // The first edit starts from the pages that are live.
        let mut tree = match draft.pages.take() {
            Some(tree) => tree,
            None => pages::read_tree(root).map_err(storage)?,
        };
        edit(&mut tree)?;
        pages::check_tree(&tree).map_err(|error| Failure::new(422, error))?;
        draft.pages = Some(tree);
        draft.updated_at = now();
        self.store.save_draft(&draft).map_err(storage)?;
        self.view()
    }
}

/// Rule directories are stored the way the operator wrote them, because
/// loading a file joins them to its directory again.
fn user_form(mut sites: Vec<Site>, config_dir: &std::path::Path) -> Vec<Site> {
    for site in &mut sites {
        if let Some(relative) = site
            .rules_overlay_dir
            .as_deref()
            .and_then(|dir| dir.strip_prefix(config_dir).ok())
        {
            site.rules_overlay_dir = Some(relative.to_path_buf());
        }
        if let Some(crate::config::SiteTls::Manual {
            cert_file,
            key_file,
        }) = &mut site.tls
        {
            for path in [cert_file, key_file].into_iter().flatten() {
                if let Ok(relative) = path.strip_prefix(config_dir) {
                    *path = relative.to_path_buf();
                }
            }
        }
    }
    sites
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn storage(error: std::io::Error) -> Failure {
    tracing::warn!(%error, "managed settings storage failed");
    Failure::new(503, "settings storage unavailable")
}
