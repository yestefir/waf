//! Page files that are edited, published and restored together with the sites.
//!
//! A page set is a map from `<host>/<challenge|maintenance>/<file>` to the text
//! of the file, so a draft or a revision holds everything in one document. The
//! live pages are the same files below `pages_dir`, where the engine reads them.

use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
};

use serde::Serialize;

pub type Tree = BTreeMap<String, String>;

const FILE_LIMIT: usize = 256 * 1024;
const TOTAL_LIMIT: usize = 2 * 1024 * 1024;
const FILE_COUNT_LIMIT: usize = 256;
const KINDS: [&str; 2] = ["challenge", "maintenance"];
const SHARED_FILES: [&str; 6] = [
    "index.html",
    "theme.css",
    "vars.json",
    "src/styles.css",
    "src/runtime.js",
    "src/app.js",
];

/// The files a page directory of this kind may hold.
fn allowed(kind: &str, file: &str) -> bool {
    SHARED_FILES.contains(&file)
        || (kind == "challenge" && file == "src/pow.js")
        || (kind == "maintenance" && file == "src/api.js")
}

/// `(host, kind, file)` of a page path, or why it is not one.
pub fn split(path: &str) -> Result<(&str, &str, &str), String> {
    let mut parts = path.splitn(3, '/');
    let (Some(host), Some(kind), Some(file)) = (parts.next(), parts.next(), parts.next()) else {
        return Err("a page path is <host>/<challenge|maintenance>/<file>".into());
    };
    if host != crate::page_assets::DEFAULT_HOST_DIR
        && (host != host.to_ascii_lowercase() || !crate::page_assets::safe_dir_name(host))
    {
        return Err(format!(
            "{host:?} is not a host name; use lowercase letters, digits, '.', '-' and '_'"
        ));
    }
    if !KINDS.contains(&kind) {
        return Err(format!("{kind:?} is not challenge or maintenance"));
    }
    if !allowed(kind, file) {
        return Err(format!("{file:?} is not a page file of the {kind} page"));
    }
    Ok((host, kind, file))
}

/// The built-in file a page file starts from, if the WAF ships one.
pub fn builtin(path: &str) -> Option<&'static str> {
    let (_, kind, file) = split(path).ok()?;
    match kind {
        "challenge" => crate::challenge::builtin_file(file),
        _ => crate::maintenance::builtin_file(file),
    }
}

/// Checks what can be checked about one file without loading the whole page.
pub fn check_file(path: &str, content: &str) -> Result<(), String> {
    let (_, _, file) = split(path)?;
    if content.len() > FILE_LIMIT {
        return Err(format!("{path} exceeds 256 KiB"));
    }
    match file {
        "vars.json" => match serde_json::from_str::<serde_json::Value>(content) {
            Ok(serde_json::Value::Object(_)) => {}
            Ok(_) => return Err(format!("{path} must hold a JSON object")),
            Err(error) => return Err(format!("{path}: {error}")),
        },
        "index.html" => {
            crate::page_template::Template::parse(content)
                .map_err(|error| format!("{path}: {error}"))?;
        }
        _ => {}
    }
    Ok(())
}

pub fn check_tree(tree: &Tree) -> Result<(), String> {
    if tree.len() > FILE_COUNT_LIMIT {
        return Err(format!("a page set holds at most {FILE_COUNT_LIMIT} files"));
    }
    if tree.values().map(String::len).sum::<usize>() > TOTAL_LIMIT {
        return Err("a page set may hold 2 MiB at most".into());
    }
    for (path, content) in tree {
        check_file(path, content)?;
    }
    Ok(())
}

/// Every page file below `root`; anything else in the directory is ignored.
pub fn read_tree(root: &Path) -> io::Result<Tree> {
    let mut tree = Tree::new();
    let hosts = match fs::read_dir(root) {
        Ok(hosts) => hosts,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(tree),
        Err(error) => return Err(error),
    };
    for host in hosts {
        let host = host?;
        let Some(name) = host.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        for kind in KINDS {
            for file in SHARED_FILES
                .iter()
                .chain(["src/pow.js", "src/api.js"].iter())
            {
                let key = format!("{name}/{kind}/{file}");
                if split(&key).is_err() {
                    continue;
                }
                match fs::read(root.join(&key)) {
                    Ok(bytes) if bytes.len() <= FILE_LIMIT => {
                        if let Ok(text) = String::from_utf8(bytes) {
                            tree.insert(key, text);
                        }
                    }
                    Ok(_) => {}
                    Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                    Err(error) if error.kind() == io::ErrorKind::NotADirectory => {}
                    Err(error) => return Err(error),
                }
            }
        }
    }
    Ok(tree)
}

/// Makes the page files below `root` exactly `tree`. Other files are left alone.
pub fn write_tree(root: &Path, tree: &Tree) -> io::Result<()> {
    for stale in read_tree(root)?
        .keys()
        .filter(|key| !tree.contains_key(*key))
    {
        let path = root.join(stale);
        fs::remove_file(&path)?;
        // Tidy up directories that became empty; a directory with other files stays.
        for ancestor in path.ancestors().skip(1).take(3) {
            if ancestor == root || fs::remove_dir(ancestor).is_err() {
                break;
            }
        }
    }
    for (key, content) in tree {
        let path: PathBuf = root.join(key);
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent)?;
        }
        if fs::read_to_string(&path).is_ok_and(|current| current == *content) {
            continue;
        }
        let temporary = path.with_extension("tmp");
        fs::write(&temporary, content)?;
        fs::rename(&temporary, &path)?;
    }
    Ok(())
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PageChange {
    pub path: String,
    /// `added`, `removed` or `changed`.
    pub kind: &'static str,
}

pub fn page_changes(before: &Tree, after: &Tree) -> Vec<PageChange> {
    let mut changes = Vec::new();
    for (path, old) in before {
        match after.get(path) {
            None => changes.push(PageChange {
                path: path.clone(),
                kind: "removed",
            }),
            Some(new) if new != old => changes.push(PageChange {
                path: path.clone(),
                kind: "changed",
            }),
            Some(_) => {}
        }
    }
    for path in after.keys().filter(|path| !before.contains_key(*path)) {
        changes.push(PageChange {
            path: path.clone(),
            kind: "added",
        });
    }
    changes.sort_by(|a, b| a.path.cmp(&b.path));
    changes
}

#[derive(Debug, Serialize)]
pub struct FileInfo {
    pub path: String,
    pub size: usize,
}

pub fn files(tree: &Tree) -> Vec<FileInfo> {
    tree.iter()
        .map(|(path, content)| FileInfo {
            path: path.clone(),
            size: content.len(),
        })
        .collect()
}
