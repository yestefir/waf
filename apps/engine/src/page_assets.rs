use std::{
    fs::File,
    io::{self, Read},
    path::Path,
};

pub fn read(dir: &Path, name: &str) -> io::Result<String> {
    let mut text = String::new();
    File::open(dir.join(name))?
        .take(256 * 1024 + 1)
        .read_to_string(&mut text)?;
    if text.len() > 256 * 1024 {
        return Err(io::Error::other(format!(
            "page resource exceeds 256 KiB: {name}"
        )));
    }
    Ok(text.replace("\r\n", "\n"))
}

pub fn assemble(dir: &Path, scripts: &[&str]) -> io::Result<String> {
    let mut html = read(dir, "index.html")?;
    for (marker, files) in [
        ("/* __INJECT_STYLE__ */", &["src/styles.css"][..]),
        ("/* __INJECT_SCRIPT__ */", scripts),
    ] {
        if !html.contains(marker) {
            continue;
        }
        let mut parts = files
            .iter()
            .map(|file| read(dir, file))
            .collect::<Result<Vec<_>, _>>()?;
        if marker == "/* __INJECT_STYLE__ */" {
            match File::open(dir.join("theme.css")) {
                Ok(mut file) => {
                    let mut theme = String::new();
                    file.read_to_string(&mut theme)?;
                    parts.push(theme.replace("\r\n", "\n"));
                }
                Err(error) if error.kind() == io::ErrorKind::NotFound => {}
                Err(error) => return Err(error),
            }
        }
        html = replace(&html, marker, &parts.join("\n\n"), 512 * 1024)
            .ok_or_else(|| io::Error::other("assembled page exceeds 512 KiB"))?;
    }
    Ok(html)
}

pub fn replace(template: &str, marker: &str, value: &str, limit: usize) -> Option<String> {
    let repeats = template.matches(marker).count();
    let size = template.len() - repeats * marker.len();
    let size = size.checked_add(repeats.checked_mul(value.len())?)?;
    (size <= limit).then(|| template.replace(marker, value))
}
