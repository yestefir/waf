//! The operations the management API offers on the site settings.

use std::{
    path::PathBuf,
    pin::Pin,
    sync::{Arc, Mutex, MutexGuard, PoisonError},
};

use serde::Serialize;

use super::{Change, Document, Draft, Store, changes, now};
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
}

#[derive(Debug, Serialize)]
pub struct View {
    /// `file` until the first publish, then `managed`.
    pub source: &'static str,
    pub published: Published,
    pub draft: Option<DraftView>,
    /// Listen addresses that need a restart before they serve.
    pub pending_restart: Vec<String>,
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
        let running = lock(&self.running);
        let draft = draft.map(|draft| DraftView {
            changes: changes(&running.sites, &draft.sites),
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
        self.go_live(draft.sites, note).await?;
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
        self.go_live(target.sites, format!("Restored revision {revision}"))
            .await?;
        self.store.discard_draft().map_err(storage)?;
        self.view()
    }

    async fn go_live(&self, sites: Vec<Site>, note: String) -> Result<(), Failure> {
        let cfg = self.candidate(sites)?;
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
        let document = Document {
            revision,
            updated_at: now(),
            note,
            sites: user_form(cfg.sites.clone(), &self.config_dir),
        };
        self.store.record(&document).map_err(storage)?;
        let report = match applier(cfg).await {
            Ok(report) => report,
            Err(message) => {
                self.store.forget(revision);
                return Err(Failure::new(
                    500,
                    format!("the proxy could not apply the settings: {message}"),
                ));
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
