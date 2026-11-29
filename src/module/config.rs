use std::{
    fs::{self, OpenOptions},
    io::{self, Write},
    path::Path,
};

use serde::{Deserialize, de::DeserializeOwned};

pub fn load_config<T: DeserializeOwned>(directory: &Path) -> Result<T, Box<dyn std::error::Error>> {
    create_directory(directory)?;
    let config = directory.join("config.yml");
    match read(&config) {
        Ok(bytes) => decode_config(&config, &bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let defaults_path = directory.join("config.default.yml");
            let defaults = read(&defaults_path).map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!(
                        "configuration missing; supply {} or {}: {error}",
                        config.display(),
                        defaults_path.display()
                    ),
                )
            })?;
            decode_config::<T>(&defaults_path, &defaults)?;
            install_config(&config, &defaults)?;
            decode_config(&config, &read(&config)?)
        }
        Err(error) => Err(error.into()),
    }
}

pub fn load_config_file<T: DeserializeOwned>(
    directory: &Path,
) -> Result<T, Box<dyn std::error::Error>> {
    load_config(directory)
}

pub fn load_config_with_defaults<T: DeserializeOwned>(
    directory: &Path,
    defaults: &str,
) -> Result<T, Box<dyn std::error::Error>> {
    create_directory(directory)?;
    let config = directory.join("config.yml");
    install_config(&config, defaults.as_bytes())?;
    decode_config(&config, &read(&config)?)
}

fn install_config(config: &Path, bytes: &[u8]) -> io::Result<()> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    match options.open(config) {
        Ok(mut file) => file.write_all(bytes),
        Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        Err(error) => Err(error),
    }
}

fn decode_config<T: DeserializeOwned>(
    path: &Path,
    bytes: &[u8],
) -> Result<T, Box<dyn std::error::Error>> {
    let mut ignored = Vec::new();
    let value = serde_ignored::deserialize(serde_yaml::Deserializer::from_slice(bytes), |field| {
        ignored.push(field.to_string());
    })
    .map_err(|error| io::Error::other(format!("{}: {error}", path.display())))?;
    if let Some(field) = ignored.first() {
        return Err(io::Error::other(format!("{}: unknown field {field}", path.display())).into());
    }
    Ok(value)
}

fn create_directory(directory: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.recursive(true).mode(0o700).create(directory)
    }
    #[cfg(not(unix))]
    fs::create_dir_all(directory)
}

fn read(path: &Path) -> io::Result<Vec<u8>> {
    fs::read(path)
}

pub fn create_config(config: &Path, template: &Path) -> io::Result<bool> {
    match fs::metadata(config) {
        Ok(_) => Ok(false),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let bytes = read(template).map_err(|error| {
                io::Error::new(
                    error.kind(),
                    format!(
                        "configuration {} missing; external template required: {error}",
                        config.display()
                    ),
                )
            })?;
            let mut documents = serde_yaml::Deserializer::from_slice(&bytes);
            let Some(document) = documents.next() else {
                return Err(io::Error::other(format!(
                    "{}: empty configuration template",
                    template.display()
                )));
            };
            let mapping =
                Option::<serde_yaml::Mapping>::deserialize(document).map_err(io::Error::other)?;
            if mapping.as_ref().is_none_or(serde_yaml::Mapping::is_empty) {
                return Err(io::Error::other(format!(
                    "empty configuration template: {}",
                    template.display()
                )));
            }
            if documents.next().is_some() {
                return Err(io::Error::other(format!(
                    "{}: expected one YAML document",
                    template.display()
                )));
            }
            if let Some(parent) = config
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
            {
                fs::create_dir_all(parent)?;
            }
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
            match options.open(config) {
                Ok(mut file) => {
                    file.write_all(&bytes)?;
                    Ok(true)
                }
                Err(error) if error.kind() == io::ErrorKind::AlreadyExists => Ok(false),
                Err(error) => Err(error),
            }
        }
        Err(error) => Err(error),
    }
}
