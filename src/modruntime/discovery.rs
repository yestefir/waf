use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
    path::{Path, PathBuf},
    process::Stdio,
    time::Duration,
};

use serde::Deserialize;
use tokio::{io::AsyncReadExt, process::Command, time::timeout};

use super::{Config, Result};
use crate::module::{MAX_MESSAGE, Manifest, compatible, valid_id};

#[derive(Clone)]
pub struct Spec {
    pub manifest: Manifest,
    pub executable: PathBuf,
    pub arguments: Vec<OsString>,
    pub directory: PathBuf,
}

pub(super) fn command(path: &Path, arguments: &[OsString]) -> Command {
    let mut command = Command::new(path);
    command
        .args(arguments)
        .stdin(Stdio::null())
        .kill_on_drop(true);
    for (key, _) in std::env::vars_os() {
        if key.to_str().is_some_and(|key| {
            key.eq_ignore_ascii_case("WAF_MODULE_TOKEN")
                || key.eq_ignore_ascii_case("WAF_MODULE_DIR")
        }) {
            command.env_remove(key);
        }
    }
    command
}

pub async fn discover(config: &Config) -> Result<Vec<Spec>> {
    config.validate()?;
    let root = std::path::absolute(&config.modules_dir)?;
    let mut entries = tokio::fs::read_dir(&root).await?;
    let mut candidates = Vec::new();
    while let Some(entry) = entries.next_entry().await? {
        if entry.file_type().await?.is_dir() {
            continue;
        }
        let name = entry.file_name();
        let Some(name) = name.to_str() else {
            continue;
        };
        let descriptor = name.ends_with(".module.json");
        let suffix = if descriptor {
            ".module.json"
        } else if cfg!(windows) {
            ".exe"
        } else {
            ".module"
        };
        let Some(id) = name.strip_suffix(suffix) else {
            continue;
        };
        if config.disabled.iter().any(|name| name == id)
            || (!config.enabled.is_empty() && !config.enabled.iter().any(|name| name == id))
        {
            continue;
        }
        let path = entry.path();
        let metadata = tokio::fs::symlink_metadata(&path).await?;
        if !descriptor && metadata.is_file() && !is_executable(&metadata) {
            continue;
        }
        if !valid_id(id) || !metadata.is_file() {
            return Err(format!("invalid module executable or descriptor {name:?}").into());
        }
        let (executable, arguments) = if descriptor {
            shared_command(&path, id).await?
        } else {
            (path, Vec::new())
        };
        candidates.push((id.to_owned(), executable, arguments));
    }
    candidates.sort_by(|a, b| a.0.cmp(&b.0));
    let mut found = BTreeSet::new();
    let mut specs = Vec::with_capacity(candidates.len());
    for (id, executable, arguments) in candidates {
        if !found.insert(id.clone()) {
            return Err(format!("duplicate module {id}").into());
        }
        let manifest =
            describe(&id, &executable, &arguments, config.process.startup_timeout).await?;
        specs.push(Spec {
            manifest,
            executable,
            arguments,
            directory: root.join(&id),
        });
    }
    if let Some(missing) = config.enabled.iter().find(|id| !found.contains(*id)) {
        return Err(format!("enabled module {missing} has no executable").into());
    }
    if specs.is_empty() {
        return Err(format!("no enabled module executables in {}", root.display()).into());
    }
    order(specs)
}

async fn describe(
    id: &str,
    executable: &Path,
    arguments: &[OsString],
    deadline: Duration,
) -> Result<Manifest> {
    let mut child = command(executable, arguments)
        .arg("--waf-describe")
        .current_dir(
            executable
                .parent()
                .ok_or("module executable has no parent")?,
        )
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let output = async {
        let stdout = child
            .stdout
            .take()
            .ok_or("module description pipe unavailable")?;
        let mut bytes = Vec::new();
        stdout
            .take(MAX_MESSAGE as u64 + 1)
            .read_to_end(&mut bytes)
            .await?;
        if bytes.len() > MAX_MESSAGE {
            return Err("module description exceeds 1 MiB".into());
        }
        let status = child.wait().await?;
        if !status.success() {
            return Err(format!("module description failed ({status})").into());
        }
        let manifest: Manifest = serde_json::from_slice(&bytes)?;
        manifest.validate()?;
        if manifest.id != id {
            return Err("module filename and manifest ID differ".into());
        }
        Ok(manifest)
    };
    let result = match timeout(deadline, output).await {
        Ok(result) => result,
        Err(_) => Err("module description timed out".into()),
    };
    if result.is_err() {
        let _ = child.kill().await;
    }
    result.map_err(|error: super::Error| format!("describe module {id}: {error}").into())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SharedDescriptor {
    schema_version: u32,
    module: String,
}

async fn shared_command(path: &Path, id: &str) -> Result<(PathBuf, Vec<OsString>)> {
    let mut bytes = Vec::new();
    tokio::fs::File::open(path)
        .await?
        .take(4097)
        .read_to_end(&mut bytes)
        .await?;
    if bytes.len() > 4096 {
        return Err(format!("shared descriptor for {id} exceeds 4096 bytes").into());
    }
    let descriptor: SharedDescriptor = serde_json::from_slice(&bytes)?;
    if descriptor.schema_version != 1 || descriptor.module != id {
        return Err(format!("invalid shared descriptor for {id}").into());
    }
    let root = path
        .parent()
        .and_then(Path::parent)
        .ok_or("module descriptor has no distribution directory")?;
    let runner = root.join(if cfg!(windows) {
        "waf-modules.exe"
    } else {
        "waf-modules"
    });
    let metadata = tokio::fs::symlink_metadata(&runner).await?;
    if !metadata.is_file() || !is_executable(&metadata) {
        return Err("shared runner must be a regular executable".into());
    }
    Ok((runner, vec!["--module".into(), id.into()]))
}

fn is_executable(metadata: &std::fs::Metadata) -> bool {
    #[cfg(unix)]
    {
        std::os::unix::fs::PermissionsExt::mode(&metadata.permissions()) & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        metadata.is_file()
    }
}

pub fn order(specs: Vec<Spec>) -> Result<Vec<Spec>> {
    let mut by_id = BTreeMap::new();
    for spec in specs {
        spec.manifest.validate()?;
        let id = spec.manifest.id.clone();
        if by_id.insert(id.clone(), spec).is_some() {
            return Err(format!("duplicate module {id}").into());
        }
    }
    let mut edges = BTreeMap::new();
    for (id, spec) in &by_id {
        let manifest = &spec.manifest;
        let mut dependencies = BTreeSet::new();
        for (name, version) in manifest.requires.iter().chain(&manifest.optional) {
            let Some(target) = by_id.get(name) else {
                if manifest.requires.contains_key(name) {
                    return Err(
                        format!("module {id} requires missing or disabled module {name}").into(),
                    );
                }
                continue;
            };
            if !compatible(&target.manifest.version, version) {
                return Err(format!(
                    "module {id} requires {name} {version}; installed {}",
                    target.manifest.version
                )
                .into());
            }
            dependencies.insert(name.as_str());
        }
        edges.insert(id.as_str(), dependencies);
    }
    let mut visiting = BTreeSet::new();
    let mut ordered = BTreeSet::new();
    let mut result = Vec::new();
    for id in edges.keys().copied() {
        let mut stack = vec![(id, false)];
        while let Some((id, finish)) = stack.pop() {
            if ordered.contains(id) {
                continue;
            }
            if finish {
                visiting.remove(id);
                ordered.insert(id);
                result.push(id.to_owned());
            } else {
                if !visiting.insert(id) {
                    return Err(format!("module dependency cycle at {id}").into());
                }
                stack.push((id, true));
                stack.extend(edges[id].iter().rev().map(|id| (*id, false)));
            }
        }
    }
    Ok(result
        .into_iter()
        .map(|id| by_id.remove(&id).expect("ordered module exists"))
        .collect())
}
