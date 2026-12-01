//! Files that hold the published settings, the draft and the history.

use std::{
    fs, io,
    path::{Path, PathBuf},
};

use super::{Document, Draft};

/// How many past revisions stay available for rollback.
const KEPT_REVISIONS: usize = 100;

#[derive(Clone)]
pub struct Store {
    dir: PathBuf,
}

impl Store {
    pub fn new(dir: PathBuf) -> Self {
        Self { dir }
    }

    fn published_path(&self) -> PathBuf {
        self.dir.join("published.json")
    }

    fn draft_path(&self) -> PathBuf {
        self.dir.join("draft.json")
    }

    fn revision_path(&self, revision: u64) -> PathBuf {
        self.dir
            .join("revisions")
            .join(format!("{revision:08}.json"))
    }

    pub fn published(&self) -> io::Result<Option<Document>> {
        read(&self.published_path())
    }

    pub fn draft(&self) -> io::Result<Option<Draft>> {
        read(&self.draft_path())
    }

    pub fn revision(&self, revision: u64) -> io::Result<Option<Document>> {
        read(&self.revision_path(revision))
    }

    /// Revisions that can be restored, newest first.
    pub fn revisions(&self) -> io::Result<Vec<u64>> {
        let mut revisions = Vec::new();
        match fs::read_dir(self.dir.join("revisions")) {
            Ok(entries) => {
                for entry in entries {
                    let name = entry?.file_name();
                    if let Some(revision) = name
                        .to_str()
                        .and_then(|name| name.strip_suffix(".json"))
                        .and_then(|name| name.parse::<u64>().ok())
                    {
                        revisions.push(revision);
                    }
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
        revisions.sort_unstable_by(|a, b| b.cmp(a));
        Ok(revisions)
    }

    pub fn save_draft(&self, draft: &Draft) -> io::Result<()> {
        write(&self.draft_path(), draft)
    }

    pub fn discard_draft(&self) -> io::Result<()> {
        match fs::remove_file(self.draft_path()) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        }
    }

    /// Keeps the revision in the history without making it the live one.
    pub fn record(&self, document: &Document) -> io::Result<()> {
        write(&self.revision_path(document.revision), document)
    }

    pub fn forget(&self, revision: u64) {
        let _ = fs::remove_file(self.revision_path(revision));
    }

    pub fn publish(&self, document: &Document) -> io::Result<()> {
        write(&self.published_path(), document)?;
        for old in self.revisions()?.into_iter().skip(KEPT_REVISIONS) {
            self.forget(old);
        }
        Ok(())
    }
}

fn read<T: serde::de::DeserializeOwned>(path: &Path) -> io::Result<Option<T>> {
    match fs::read(path) {
        Ok(bytes) => serde_json::from_slice(&bytes).map(Some).map_err(|error| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("{}: {error}", path.display()),
            )
        }),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Writes through a temporary file so a crash never leaves half a document.
fn write<T: serde::Serialize>(path: &Path, value: &T) -> io::Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temporary = path.with_extension("json.tmp");
    fs::write(&temporary, serde_json::to_vec_pretty(value)?)?;
    fs::rename(&temporary, path)
}
