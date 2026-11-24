use std::{
    collections::BTreeMap,
    path::{Path, PathBuf},
};

use serde_json::json;
use tokio_util::sync::CancellationToken;
use waf::{
    modruntime::{self, Config, Error},
    module::{create_config, wait_for_signal},
};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Mode {
    #[default]
    Run,
    Check,
    Init,
    Info,
}

#[tokio::main]
async fn main() -> Result<(), Error> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "waf=info".into()),
        )
        .with_writer(std::io::stderr)
        .init();
    let (path, mode) = arguments()?;
    let is_default = path == Path::new("core.yml");
    if mode == Mode::Init || (mode == Mode::Run && is_default) {
        let mut template = path.with_file_name("core.default.yml");
        if is_default && !template.try_exists()? {
            template = "config/core.default.yml".into();
        }
        create_config(&path, &template)?;
    }
    let config = Config::load(&path)?;
    if mode == Mode::Run {
        let shutdown = CancellationToken::new();
        let signal = shutdown.clone();
        let watcher = tokio::spawn(async move {
            wait_for_signal().await;
            signal.cancel();
        });
        let result = modruntime::run(&config, shutdown).await;
        watcher.abort();
        return result;
    }

    let specs = modruntime::discover(&config).await?;
    let mut files = BTreeMap::new();
    for spec in specs {
        let path = spec.directory.join("config.yml");
        match mode {
            Mode::Check => println!(
                "{} {} (protocol {})",
                spec.manifest.id, spec.manifest.version, spec.manifest.protocol
            ),
            Mode::Init => {
                let created = create_config(&path, &spec.directory.join("config.default.yml"))?;
                println!("{} created={created}", path.display());
            }
            Mode::Info => {
                files.insert(spec.manifest.id, path);
            }
            Mode::Run => unreachable!("run handled above"),
        }
    }
    if mode == Mode::Info {
        println!(
            "{}",
            json!({"runtime":"modules","core":std::path::absolute(path)?,"modules":files})
        );
    }
    Ok(())
}

fn arguments() -> Result<(PathBuf, Mode), Error> {
    let mut args = std::env::args_os().skip(1);
    let mut path = PathBuf::from("core.yml");
    let mut mode = Mode::Run;
    let usage = "usage: waf-core [-config core.yml] [-check | -init | -config-info]";
    while let Some(arg) = args.next() {
        let arg = arg.to_str().ok_or(usage)?;
        let flag = arg
            .strip_prefix("--")
            .or_else(|| arg.strip_prefix('-'))
            .ok_or(usage)?;
        let (flag, value) = flag
            .split_once('=')
            .map_or((flag, None), |(flag, value)| (flag, Some(value)));
        let selected = match flag {
            "config" => {
                path = match value {
                    Some(value) => value.into(),
                    None => args.next().ok_or(usage)?.into(),
                };
                continue;
            }
            "check" if value.is_none() => Mode::Check,
            "init" if value.is_none() => Mode::Init,
            "config-info" if value.is_none() => Mode::Info,
            _ => return Err(usage.into()),
        };
        if mode != Mode::Run && mode != selected {
            return Err(usage.into());
        }
        mode = selected;
    }
    Ok((path, mode))
}
