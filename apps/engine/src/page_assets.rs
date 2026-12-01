//! HTML pages the WAF serves itself. Each file is looked up in the configured
//! directories, newest overlay first, and then among the files compiled into the
//! binary, so a site only has to provide the files it changes.

use std::{
    fs::File,
    io::{self, Read},
    path::{Path, PathBuf},
};

const FILE_LIMIT: usize = 256 * 1024;
const THEME: &str = "theme.css";

/// `(file name, contents)` pairs compiled into the binary.
pub type Builtin = &'static [(&'static str, &'static str)];

#[derive(Clone)]
pub struct Assets {
    dirs: Vec<PathBuf>,
    builtin: Builtin,
}

impl Assets {
    pub fn new(builtin: Builtin) -> Self {
        Self {
            dirs: Vec::new(),
            builtin,
        }
    }

    /// Gives `dir` priority over the directories added before it. It must hold
    /// at least one page file, so that a mistyped path fails at startup instead
    /// of silently serving the fallback page. `extra` names files this page type
    /// understands beyond the built-in ones.
    pub fn overlay(mut self, dir: &Path, extra: &[&str]) -> io::Result<Self> {
        let provides_page = self
            .builtin
            .iter()
            .map(|(name, _)| *name)
            .chain(extra.iter().copied())
            .chain([THEME])
            .any(|name| dir.join(name).is_file());
        if !provides_page {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("no page file found in {}", dir.display()),
            ));
        }
        self.dirs.insert(0, dir.to_owned());
        Ok(self)
    }

    pub fn optional(&self, name: &str) -> io::Result<Option<String>> {
        for dir in &self.dirs {
            let path = dir.join(name);
            let file = match File::open(&path) {
                Ok(file) => file,
                Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
                Err(error) => return Err(error),
            };
            let mut text = String::new();
            file.take(FILE_LIMIT as u64 + 1).read_to_string(&mut text)?;
            if text.len() > FILE_LIMIT {
                return Err(io::Error::other(format!(
                    "page resource exceeds 256 KiB: {}",
                    path.display()
                )));
            }
            return Ok(Some(text.replace("\r\n", "\n")));
        }
        Ok(self
            .builtin
            .iter()
            .find(|(builtin, _)| *builtin == name)
            .map(|(_, text)| text.replace("\r\n", "\n")))
    }

    pub fn read(&self, name: &str) -> io::Result<String> {
        self.optional(name)?.ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::NotFound,
                format!("page file is missing: {name}"),
            )
        })
    }

    /// `index.html` with the style sheet, `theme.css` and `scripts` inlined where
    /// the page asks for them.
    pub fn assemble(&self, scripts: &[&str]) -> io::Result<String> {
        let mut html = self.read("index.html")?;
        for (marker, files) in [
            ("/* __INJECT_STYLE__ */", &["src/styles.css"][..]),
            ("/* __INJECT_SCRIPT__ */", scripts),
        ] {
            if !html.contains(marker) {
                continue;
            }
            let mut parts = files
                .iter()
                .map(|file| self.read(file))
                .collect::<Result<Vec<_>, _>>()?;
            if marker == "/* __INJECT_STYLE__ */" {
                parts.extend(self.optional(THEME)?);
            }
            html = replace(&html, marker, &parts.join("\n\n"), 512 * 1024)
                .ok_or_else(|| io::Error::other("assembled page exceeds 512 KiB"))?;
        }
        Ok(html)
    }
}

/// The directory pages are read from: the configured one (relative to `base`),
/// otherwise `conventional` below `base` when it holds a page.
pub fn resolve_dir(
    configured: Option<PathBuf>,
    base: &Path,
    conventional: &str,
) -> Option<PathBuf> {
    match configured.filter(|dir| !dir.as_os_str().is_empty()) {
        Some(dir) => Some(base.join(dir)),
        None => Some(base.join(conventional)).filter(|dir| dir.join("index.html").is_file()),
    }
}

/// The text of a file that is compiled into the binary.
pub fn builtin_text(builtin: Builtin, name: &str) -> Option<&'static str> {
    builtin
        .iter()
        .find(|(builtin, _)| *builtin == name)
        .map(|(_, text)| *text)
}

/// Directory name for pages of a site that has no host names.
pub const DEFAULT_HOST_DIR: &str = "_default";

/// Page directories found below `root`, one per host name: `<root>/<host>/<kind>`.
/// A site without hosts uses `<root>/_default/<kind>` and is keyed `@<site>`.
/// Only directories that exist are returned, so a host without its own pages
/// keeps using the site, global or built-in pages.
pub fn host_dirs(
    root: &Path,
    sites: &[crate::config::Site],
    kind: &str,
) -> std::collections::BTreeMap<String, PathBuf> {
    let mut dirs = std::collections::BTreeMap::new();
    for site in sites {
        let candidates: Vec<(String, &str)> = if site.hosts.is_empty() {
            vec![(format!("@{}", site.name), DEFAULT_HOST_DIR)]
        } else {
            site.hosts
                .iter()
                .map(|host| (host.clone(), host.as_str()))
                .collect()
        };
        for (key, name) in candidates {
            if !safe_dir_name(name) {
                continue;
            }
            let dir = root.join(name).join(kind);
            if dir.is_dir() {
                dirs.insert(key, dir);
            }
        }
    }
    dirs
}

/// Host names become directory names, so only plain DNS-style names qualify.
pub(crate) fn safe_dir_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
}

pub fn replace(template: &str, marker: &str, value: &str, limit: usize) -> Option<String> {
    let repeats = template.matches(marker).count();
    let size = template.len() - repeats * marker.len();
    let size = size.checked_add(repeats.checked_mul(value.len())?)?;
    (size <= limit).then(|| template.replace(marker, value))
}

#[cfg(test)]
mod tests {
    use super::*;

    const BUILTIN: Builtin = &[
        (
            "index.html",
            "<style>/* __INJECT_STYLE__ */</style><p>builtin</p>",
        ),
        ("src/styles.css", "body{}"),
    ];

    fn directory(name: &str, files: &[(&str, &str)]) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("waf-pages-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join("src")).unwrap();
        for (file, text) in files {
            std::fs::write(dir.join(file), text).unwrap();
        }
        dir
    }

    #[test]
    fn files_fall_back_from_site_to_default_to_builtin() {
        let default = directory("default", &[("src/styles.css", "default{}")]);
        let site = directory("site", &[("theme.css", ".site{}")]);
        let builtin = Assets::new(BUILTIN);
        assert_eq!(
            builtin.assemble(&[]).unwrap(),
            "<style>body{}</style><p>builtin</p>"
        );
        let shared = builtin.overlay(&default, &[]).unwrap();
        let layered = shared.clone().overlay(&site, &[]).unwrap();
        assert_eq!(
            layered.assemble(&[]).unwrap(),
            "<style>default{}\n\n.site{}</style><p>builtin</p>"
        );
        std::fs::write(site.join("index.html"), "<p>site</p>").unwrap();
        assert_eq!(layered.assemble(&[]).unwrap(), "<p>site</p>");
        assert!(shared.assemble(&[]).unwrap().ends_with("<p>builtin</p>"));
        for dir in [default, site] {
            std::fs::remove_dir_all(dir).unwrap();
        }
    }

    #[test]
    fn directories_without_a_page_and_oversized_files_are_rejected() {
        let empty = directory("empty", &[]);
        assert!(Assets::new(BUILTIN).overlay(&empty, &[]).is_err());
        assert!(
            Assets::new(BUILTIN)
                .overlay(&empty.join("missing"), &[])
                .is_err()
        );
        assert_eq!(resolve_dir(None, &empty, "pages"), None);
        assert_eq!(
            resolve_dir(Some("pages".into()), &empty, "other"),
            Some(empty.join("pages"))
        );
        std::fs::write(empty.join("index.html"), "x".repeat(FILE_LIMIT + 1)).unwrap();
        let large = Assets::new(BUILTIN).overlay(&empty, &[]).unwrap();
        assert!(large.assemble(&[]).is_err());
        std::fs::remove_dir_all(empty).unwrap();
    }
}
