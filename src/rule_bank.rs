use std::{
    collections::{BTreeMap, HashMap, HashSet, VecDeque},
    error::Error,
    fs, io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

use arc_swap::ArcSwap;
use ring::digest::{Context, SHA256};
use serde::Serialize;
use time::{OffsetDateTime, format_description::well_known::Rfc3339};
use tokio::sync::watch;

use crate::{config::Config, postgres::Database, postgres_rules::StoredRules, rules::RuleSet};

type RuleError = Box<dyn Error + Send + Sync>;
type Files = Vec<(PathBuf, Vec<u8>)>;

#[derive(Clone)]
pub struct RuleSnapshot {
    core: RuleSet,
    sites: BTreeMap<String, RuleSet>,
    directory: String,
    digest: String,
    version: u64,
    loaded_at: String,
    persistent_version: i64,
    history_depth: usize,
}

impl RuleSnapshot {
    pub fn for_site(&self, name: &str) -> &RuleSet {
        self.sites.get(name).unwrap_or(&self.core)
    }

    fn stored(&self) -> StoredRules {
        StoredRules {
            directory: self.directory.clone(),
            core: self.core.patterns(),
            sites: (!self.sites.is_empty()).then(|| {
                self.sites
                    .iter()
                    .map(|(site, rules)| (site.clone(), rules.patterns()))
                    .collect()
            }),
        }
    }

    fn new(
        core: RuleSet,
        sites: BTreeMap<String, RuleSet>,
        directory: String,
        digest: String,
    ) -> Self {
        Self {
            core,
            sites,
            directory,
            digest,
            version: 1,
            loaded_at: OffsetDateTime::now_utc()
                .format(&Rfc3339)
                .unwrap_or_default(),
            persistent_version: 0,
            history_depth: 0,
        }
    }
}

pub struct RuleBank {
    core: Option<PathBuf>,
    overlays: BTreeMap<String, PathBuf>,
    categories: HashMap<String, bool>,
    source_digest: RwLock<String>,
    active: ArcSwap<RuleSnapshot>,
    history: Mutex<VecDeque<Arc<RuleSnapshot>>>,
    reload_successes: AtomicU64,
    reload_failures: AtomicU64,
}

#[derive(Serialize)]
pub struct RuleStatus {
    pub version: u64,
    directory: String,
    loaded_at: String,
    pub request_rules: usize,
    pub response_rules: usize,
    pub digest: String,
    source_digest: String,
    source_changed: bool,
    pub categories: BTreeMap<String, bool>,
    pub reload_attempts: u64,
    pub reload_successes: u64,
    pub reload_failures: u64,
    rollback_available: bool,
    history_depth: usize,
    history_persistent: bool,
    pub persistent_version: i64,
}

impl RuleBank {
    pub fn open(cfg: &Config) -> Result<Self, RuleError> {
        let core = cfg.rules_dir.clone();
        let overlays = cfg
            .sites
            .iter()
            .filter_map(|site| Some((site.name.clone(), site.rules_overlay_dir.clone()?)))
            .collect();
        let sources = RuleSources::read(core.as_deref(), &overlays)?;
        let snapshot = sources.compile(core.as_deref(), &overlays)?;
        Ok(Self {
            core,
            overlays,
            categories: cfg.rules.clone(),
            source_digest: RwLock::new(snapshot.digest.clone()),
            active: ArcSwap::from_pointee(snapshot),
            history: Mutex::new(VecDeque::new()),
            reload_successes: AtomicU64::new(0),
            reload_failures: AtomicU64::new(0),
        })
    }

    pub fn snapshot(&self) -> Arc<RuleSnapshot> {
        self.active.load_full()
    }

    pub fn status(&self) -> RuleStatus {
        let snapshot = self.active.load();
        let (request_rules, response_rules) = snapshot.core.counts();
        let source_digest = self
            .source_digest
            .read()
            .expect("rule source lock poisoned")
            .clone();
        let reload_successes = self.reload_successes.load(Ordering::Relaxed);
        let reload_failures = self.reload_failures.load(Ordering::Relaxed);
        let mut categories: BTreeMap<_, _> = self.categories.clone().into_iter().collect();
        for category in snapshot
            .core
            .categories()
            .chain(snapshot.sites.values().flat_map(RuleSet::categories))
        {
            categories.entry(category.to_owned()).or_insert(true);
        }
        RuleStatus {
            version: snapshot.version,
            directory: snapshot.directory.clone(),
            loaded_at: snapshot.loaded_at.clone(),
            request_rules,
            response_rules,
            digest: snapshot.digest.clone(),
            source_changed: source_digest != snapshot.digest,
            source_digest,
            categories,
            reload_attempts: reload_successes + reload_failures,
            reload_successes,
            reload_failures,
            rollback_available: snapshot.history_depth > 0,
            history_depth: snapshot.history_depth,
            history_persistent: snapshot.persistent_version > 0,
            persistent_version: snapshot.persistent_version,
        }
    }

    fn read_source(&self) -> Result<Option<RuleSnapshot>, RuleError> {
        let sources = RuleSources::read(self.core.as_deref(), &self.overlays)?;
        if sources.digest
            == *self
                .source_digest
                .read()
                .expect("rule source lock poisoned")
        {
            return Ok(None);
        }
        let candidate = sources.compile(self.core.as_deref(), &self.overlays)?;
        *self
            .source_digest
            .write()
            .expect("rule source lock poisoned") = candidate.digest.clone();
        Ok(Some(candidate))
    }

    fn install(&self, mut snapshot: RuleSnapshot) {
        let previous = self.active.load_full();
        let changed = previous.digest != snapshot.digest;
        if !changed && snapshot.persistent_version == 0 {
            return;
        }
        snapshot.version = previous.version + u64::from(changed);
        if changed && snapshot.persistent_version == 0 {
            let mut history = self.history.lock().expect("rule history lock poisoned");
            history.push_back(previous);
            if history.len() > 5 {
                history.pop_front();
            }
            snapshot.history_depth = history.len();
        }
        self.active.store(Arc::new(snapshot));
        if changed {
            self.reload_successes.fetch_add(1, Ordering::Relaxed);
            tracing::info!("WAF rule snapshot reloaded");
        }
    }

    fn compile_stored(
        &self,
        stored: StoredRules,
        digest: String,
    ) -> Result<RuleSnapshot, RuleError> {
        let core = RuleSet::from_patterns(stored.core)?;
        let sites = match stored.sites {
            Some(sites) => sites
                .into_iter()
                .map(|(site, rules)| Ok((site, RuleSet::from_patterns(rules)?)))
                .collect::<Result<_, RuleError>>()?,
            None => {
                let seen: HashSet<_> = core.names().map(str::to_owned).collect();
                let mut sites = BTreeMap::new();
                for (site, dir) in &self.overlays {
                    let mut rules = core.clone();
                    rules.extend(&read_files(dir, true)?, &mut seen.clone(), true)?;
                    sites.insert(site.clone(), rules);
                }
                sites
            }
        };
        Ok(RuleSnapshot::new(core, sites, stored.directory, digest))
    }

    async fn sync(
        self: &Arc<Self>,
        database: &Database,
        pending: &mut Option<RuleSnapshot>,
    ) -> Result<(), RuleError> {
        let previous = self.snapshot();
        let mut state = database.rule_state().await?;
        let seed = state.is_none();
        if seed || pending.is_some() {
            let candidate = pending.as_ref().unwrap_or(&previous);
            let expected = if seed { 0 } else { previous.persistent_version };
            database
                .activate_rules(&candidate.digest, &candidate.stored(), expected)
                .await?;
            state = database.rule_state().await?;
        }
        let state = state.ok_or("missing persistent rule state")?;
        if state.version <= 0 {
            return Err("invalid persistent rule version".into());
        }
        let snapshot = if state.digest == previous.digest {
            (previous.persistent_version != state.version
                || previous.history_depth != state.history_depth as usize)
                .then(|| (*previous).clone())
        } else if pending
            .as_ref()
            .is_some_and(|candidate| candidate.digest == state.digest)
        {
            pending.take()
        } else {
            let stored = database.rule_snapshot(&state.digest).await?;
            let bank = self.clone();
            Some(
                tokio::task::spawn_blocking(move || bank.compile_stored(stored, state.digest))
                    .await??,
            )
        };
        *pending = None;
        if let Some(mut snapshot) = snapshot {
            snapshot.persistent_version = state.version;
            snapshot.history_depth = state.history_depth as usize;
            self.install(snapshot);
        }
        Ok(())
    }

    pub async fn initialize(self: &Arc<Self>, database: &Database) {
        let _ = tokio::time::timeout(Duration::from_secs(2), async {
            while self.sync(database, &mut None).await.is_err() {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        })
        .await;
    }

    pub async fn run(
        self: Arc<Self>,
        seconds: u64,
        database: Option<Arc<Database>>,
        mut stop: watch::Receiver<bool>,
    ) {
        let read_files = seconds != 0 && (self.core.is_some() || !self.overlays.is_empty());
        if !read_files && database.is_none() {
            return;
        }
        let source_interval = Duration::from_secs(seconds);
        let interval = if database.is_some() {
            Duration::from_secs(1)
        } else {
            source_interval
        };
        let mut last_source_check = tokio::time::Instant::now();
        let mut pending = None;
        let mut sync_ok = true;
        loop {
            tokio::select! {
                biased;
                _ = stop.wait_for(|stopping| *stopping) => return,
                () = tokio::time::sleep(interval) => {}
            }
            if read_files && last_source_check.elapsed() >= source_interval {
                last_source_check = tokio::time::Instant::now();
                let bank = self.clone();
                let candidate = tokio::task::spawn_blocking(move || bank.read_source()).await;
                match candidate {
                    Ok(Ok(Some(candidate))) if database.is_some() => pending = Some(candidate),
                    Ok(Ok(Some(candidate))) => self.install(candidate),
                    Ok(Ok(None)) => {}
                    failure => {
                        if pending.take().is_some() {
                            self.source_digest
                                .write()
                                .expect("rule source lock poisoned")
                                .clear();
                        }
                        self.reload_failures.fetch_add(1, Ordering::Relaxed);
                        let error = match failure {
                            Ok(Err(err)) => err.to_string(),
                            Err(err) => err.to_string(),
                            _ => unreachable!(),
                        };
                        tracing::warn!(%error, "WAF rule reload failed");
                    }
                }
            }
            if let Some(database) = &database {
                let result = self.sync(database, &mut pending).await;
                if sync_ok && let Err(err) = &result {
                    tracing::warn!(%err, "WAF persistent rule sync failed");
                }
                sync_ok = result.is_ok();
            }
        }
    }
}

struct RuleSources {
    dirs: BTreeMap<PathBuf, Files>,
    digest: String,
}

impl RuleSources {
    fn read(core: Option<&Path>, overlays: &BTreeMap<String, PathBuf>) -> io::Result<Self> {
        let mut dirs = BTreeMap::new();
        if let Some(dir) = core {
            let files = read_files(dir, false)?;
            if files.is_empty() {
                return Err(io::Error::other(format!(
                    "rules_dir {}: no YAML rule files found",
                    dir.display()
                )));
            }
            dirs.insert(dir.to_owned(), files);
        }
        for dir in overlays.values() {
            if !dirs.contains_key(dir) {
                dirs.insert(dir.clone(), read_files(dir, true)?);
            }
        }
        let mut digest = Context::new(&SHA256);
        if let Some(dir) = core {
            for (name, data) in &dirs[dir] {
                digest.update(name.file_name().expect("rule filename").as_encoded_bytes());
                digest.update(data);
            }
        }
        if !overlays.is_empty() {
            digest.update(b"\0waf-site-overlays-v1\0");
            for (site, dir) in overlays {
                hash_field(&mut digest, site.as_bytes());
                digest.update(&(dirs[dir].len() as u64).to_be_bytes());
                for (name, data) in &dirs[dir] {
                    hash_field(
                        &mut digest,
                        name.file_name().expect("rule filename").as_encoded_bytes(),
                    );
                    hash_field(&mut digest, data);
                }
            }
        }
        let digest = digest
            .finish()
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        Ok(Self { dirs, digest })
    }

    fn compile(
        self,
        core: Option<&Path>,
        overlays: &BTreeMap<String, PathBuf>,
    ) -> Result<RuleSnapshot, RuleError> {
        let mut rules = RuleSet::default();
        let mut seen = HashSet::new();
        if let Some(dir) = core {
            rules.extend(&self.dirs[dir], &mut seen, false)?;
        }
        let mut sites = BTreeMap::new();
        for (site, dir) in overlays {
            let mut candidate = rules.clone();
            candidate.extend(&self.dirs[dir], &mut seen.clone(), true)?;
            sites.insert(site.clone(), candidate);
        }
        let directory = core.map_or_else(String::new, |path| path.to_string_lossy().into_owned());
        Ok(RuleSnapshot::new(rules, sites, directory, self.digest))
    }
}

fn hash_field(digest: &mut Context, data: &[u8]) {
    digest.update(&(data.len() as u64).to_be_bytes());
    digest.update(data);
}

fn read_files(dir: &Path, optional: bool) -> io::Result<Files> {
    let entries = match fs::read_dir(dir) {
        Ok(entries) => entries,
        Err(err) if optional && err.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => {
            return Err(io::Error::new(
                err.kind(),
                format!("rule directory {}: {err}", dir.display()),
            ));
        }
    };
    let mut paths = entries
        .map(|entry| entry.map(|entry| entry.path()))
        .collect::<Result<Vec<_>, _>>()?;
    paths.retain(|path| {
        path.extension()
            .and_then(|ext| ext.to_str())
            .is_some_and(|ext| ext.eq_ignore_ascii_case("yaml") || ext.eq_ignore_ascii_case("yml"))
    });
    paths.sort_unstable();
    let mut files = Vec::new();
    for path in paths {
        let context = |err: io::Error| {
            io::Error::new(err.kind(), format!("rule file {}: {err}", path.display()))
        };
        let metadata = fs::metadata(&path).map_err(context)?;
        if metadata.is_dir() {
            continue;
        }
        if !metadata.is_file() {
            return Err(io::Error::other(format!(
                "rule file {} is not a regular file",
                path.display()
            )));
        }
        let data = fs::read(&path).map_err(context)?;
        files.push((path, data));
    }
    Ok(files)
}
