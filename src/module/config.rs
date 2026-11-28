use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::Path,
};

use ring::rand::{SecureRandom, SystemRandom};
use serde::de::DeserializeOwned;

pub fn load_config<T: DeserializeOwned>(directory: &Path) -> Result<T, Box<dyn std::error::Error>> {
    let config = directory.join("config.yml");
    match read(&config) {
        Ok(bytes) => Ok(serde_yaml::from_slice(&bytes)?),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let defaults = read(&directory.join("config.default.yml"))?;
            serde_yaml::from_slice::<T>(&defaults)?;
            install_default(&config, &defaults)?;
            Ok(serde_yaml::from_slice(&read(&config)?)?)
        }
        Err(error) => Err(error.into()),
    }
}

fn read(path: &Path) -> io::Result<Vec<u8>> {
    fs::read(path)
}

pub fn create_config(config: &Path, template: &Path) -> io::Result<bool> {
    match fs::metadata(config) {
        Ok(metadata) if metadata.is_file() => Ok(false),
        Ok(_) => Err(io::Error::other(
            "configuration path must be a regular file",
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let bytes = read(template)?;
            let mapping: serde_yaml::Mapping =
                serde_yaml::from_slice(&bytes).map_err(io::Error::other)?;
            if mapping.is_empty() {
                return Err(io::Error::other("empty configuration template"));
            }
            if let Some(parent) = config
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
            {
                fs::create_dir_all(parent)?;
            }
            install_default(config, &bytes)
        }
        Err(error) => Err(error),
    }
}

fn install_default(config: &Path, bytes: &[u8]) -> io::Result<bool> {
    let mut id = [0; 16];
    SystemRandom::new()
        .fill(&mut id)
        .map_err(|_| io::Error::other("cannot generate temporary config name"))?;
    let temp = config.with_file_name(format!(".config-{:032x}.tmp", u128::from_be_bytes(id)));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let mut file = options.open(&temp)?;
    let result = file.write_all(bytes).and_then(|_| file.sync_all());
    drop(file);
    let result = result.and_then(|_| match fs::hard_link(&temp, config) {
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
        result => result.map(|()| true),
    });
    let _ = fs::remove_file(temp);
    result
}
