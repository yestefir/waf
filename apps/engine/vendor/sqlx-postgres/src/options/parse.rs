use crate::error::Error;
use super::{PgHostCandidate, TargetSessionAttrs};
use crate::options::ChannelBinding;
use crate::{PgConnectOptions, PgSslMode};
use sqlx_core::net::UrlHost;
use sqlx_core::percent_encoding::{percent_decode_str, utf8_percent_encode, NON_ALPHANUMERIC};
use sqlx_core::Url;
use std::net::IpAddr;
use std::str::FromStr;
use std::time::Duration;

impl PgConnectOptions {
    pub(crate) fn parse_from_url(url: &Url) -> Result<Self, Error> {
        let mut options = Self::new_without_pgpass_raw();

        if let Some(host) = url.host_str() {
            let host_decoded = percent_decode_str(host);
            options = match host_decoded.clone().next() {
                Some(b'/') => options.socket(&*host_decoded.decode_utf8().map_err(Error::config)?),
                _ => options.host(host),
            }
        }

        if let Some(port) = url.port() {
            options = options.port(port);
        }
        let default_port = options.port;
        let default_host = options
            .socket
            .as_ref()
            .map(|path| path.to_string_lossy().into_owned())
            .unwrap_or_else(|| options.host.original().to_owned());

        let username = url.username();
        if !username.is_empty() {
            options = options.username(
                &percent_decode_str(username)
                    .decode_utf8()
                    .map_err(Error::config)?,
            );
        }

        if let Some(password) = url.password() {
            options = options.password(
                &percent_decode_str(password)
                    .decode_utf8()
                    .map_err(Error::config)?,
            );
        }

        let path = url.path().trim_start_matches('/');
        if !path.is_empty() {
            options = options.database(
                &percent_decode_str(path)
                    .decode_utf8()
                    .map_err(Error::config)?,
            );
        }

        for (key, value) in url.query_pairs().into_iter() {
            match &*key {
                "sslmode" | "ssl-mode" => {
                    options = options.ssl_mode(value.parse().map_err(Error::config)?);
                    options.ssl_mode_error = None;
                }

                "sslsni" => options.ssl_options.enable_sni = value == "1",

                "sslnegotiation" => {
                    options.ssl_options.ssl_negotiation_direct = value == "direct";
                }

                "channel_binding" => {
                    options.ssl_options.channel_binding = match value.as_ref() {
                        "" | "prefer" => ChannelBinding::Prefer,
                        "disable" => ChannelBinding::Disable,
                        "require" => ChannelBinding::Require,
                        _ => {
                            return Err(Error::config(std::io::Error::new(
                                std::io::ErrorKind::InvalidInput,
                                format!("unknown channel_binding value: {value}"),
                            )));
                        }
                    };
                    options.channel_binding_error = None;
                }

                "sslrootcert" | "ssl-root-cert" | "ssl-ca" => {
                    if value == "system" {
                        options.ssl_options.ssl_root_cert = None;
                        options.ssl_options.ssl_root_cert_system = true;
                    } else {
                        options = options.ssl_root_cert(&*value);
                    }
                }

                "sslcert" | "ssl-cert" => options = options.ssl_client_cert(&*value),

                "sslkey" | "ssl-key" => options = options.ssl_client_key(&*value),

                "sslpassword" => options.ssl_options.ssl_password = Some(value.into_owned()),

                "statement-cache-capacity" => {
                    options =
                        options.statement_cache_capacity(value.parse().map_err(Error::config)?);
                }

                "host" => {
                    if value.starts_with('/') {
                        options = options.socket(&*value);
                    } else {
                        options = options.host(&value);
                    }
                }

                "hostaddr" => {
                    options = options.hostaddr(
                        value
                            .split(',')
                            .next()
                            .unwrap_or_default()
                            .parse::<IpAddr>()
                            .map_err(Error::config)?,
                    );
                }

                "passfile" => options.passfile = Some(value.into_owned().into()),

                "port" => {
                    if let Some(port) = value.split(',').next().filter(|port| !port.is_empty()) {
                        options = options.port(port.parse().map_err(Error::config)?);
                    }
                }

                "dbname" | "database" => options = options.database(&value),

                "user" => options = options.username(&value),

                "password" => options = options.password(&value),

                "application_name" => options = options.application_name(&value),

                "target_session_attrs" => options.target_session_attrs = value.into_owned(),

                "connect_timeout" => {
                    let seconds = value.parse::<i64>().map_err(Error::config)?;
                    if seconds < 0 {
                        return Err(Error::config(std::io::Error::new(
                            std::io::ErrorKind::InvalidInput,
                            "negative connect_timeout",
                        )));
                    }
                    options.connect_timeout = Some(Duration::from_secs(seconds as u64));
                    options.connect_timeout_error = None;
                }

                "service" | "servicefile" => {}

                "options" => {
                    options.options = Some(value.into_owned());
                }

                k if k.starts_with("options[") => {
                    if let Some(key) = k.strip_prefix("options[").unwrap().strip_suffix(']') {
                        options = options.options([(key, &*value)]);
                    }
                }

                _ if is_non_runtime_parameter(&key) => {}

                _ => {
                    let key = key.into_owned();
                    let value = value.into_owned();
                    if let Some((_, current)) = options
                        .runtime_params
                        .iter_mut()
                        .find(|(name, _)| name == &key)
                    {
                        *current = value;
                    } else {
                        options.runtime_params.push((key, value));
                    }
                }
            }
        }

        options.apply_ssl_negotiation();
        options.apply_system_root_cert();

        let hosts = url
            .query_pairs()
            .filter(|(key, _)| key == "host")
            .map(|(_, value)| value.into_owned())
            .last()
            .unwrap_or_else(|| default_host.clone());
        let hosts = hosts.split(',').collect::<Vec<_>>();
        let port_values = url
            .query_pairs()
            .filter(|(key, _)| key == "port")
            .map(|(_, value)| value.into_owned())
            .last()
            .or_else(|| {
                url.port()
                    .is_none()
                    .then(|| std::env::var("PGPORT").ok())
                    .flatten()
                    .filter(|value| !value.is_empty())
            });
        let explicit_port_values = port_values.is_some();
        let ports = port_values
            .as_deref()
            .unwrap_or("")
            .split(',')
            .map(|value| {
                if value.is_empty() {
                    Ok(if explicit_port_values { 5432 } else { default_port })
                } else {
                    value.parse::<u16>().map_err(Error::config)
                }
            })
            .collect::<Result<Vec<_>, _>>()?;
        if ports.contains(&0) {
            return Err(Error::config(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                "invalid port",
            )));
        }
        if ports.len() > 1 && ports.len() != hosts.len() {
            return Err(Error::config(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "could not match {} port numbers to {} hosts",
                    ports.len(),
                    hosts.len()
                ),
            )));
        }
        let hostaddrs = url
            .query_pairs()
            .filter(|(key, _)| key == "hostaddr")
            .map(|(_, value)| value.into_owned())
            .last()
            .or_else(|| std::env::var("PGHOSTADDR").ok());
        let hostaddrs = hostaddrs
            .as_deref()
            .map(|values| {
                values
                    .split(',')
                    .map(|value| value.parse::<IpAddr>().map_err(Error::config))
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?;
        if hostaddrs
            .as_ref()
            .is_some_and(|values| values.len() > 1 && values.len() != hosts.len())
        {
            return Err(Error::config(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("could not match hostaddr values to {} hosts", hosts.len()),
            )));
        }
        options.host_candidates = hosts
            .iter()
            .enumerate()
            .map(|(index, host)| {
                let host = if host.is_empty() {
                    default_host.as_str()
                } else {
                    *host
                };
                PgHostCandidate {
                    host: UrlHost::from(host.to_owned()),
                    port: ports[if ports.len() == 1 { 0 } else { index }],
                    hostaddr: hostaddrs
                        .as_ref()
                        .map(|values| values[if values.len() == 1 { 0 } else { index }])
                        .or(options.hostaddr),
                }
            })
            .collect();
        if let Some(first) = options.host_candidates.first() {
            options.host = first.host.clone();
            options.port = first.port;
            options.hostaddr = first.hostaddr;
        }
        if TargetSessionAttrs::parse(&options.target_session_attrs).is_none() {
            return Err(Error::config(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "unknown target_session_attrs value: {}",
                    options.target_session_attrs
                ),
            )));
        }
        if let Some(value) = options.ssl_mode_error.take() {
            return Err(Error::config(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid sslmode: {value}"),
            )));
        }
        if let Some(value) = options.channel_binding_error.take() {
            return Err(Error::config(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("unknown channel_binding value: {value}"),
            )));
        }
        if let Some(value) = options.connect_timeout_error.take() {
            return Err(Error::config(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid connect_timeout: {value}"),
            )));
        }

        let options = options.apply_pgpass();

        Ok(options)
    }

    pub(crate) fn build_url(&self) -> Url {
        let url_raw = match &self.socket {
            Some(socket) => {
                format!(
                    "postgres://{}@{}:{}",
                    self.username,
                    utf8_percent_encode(&socket.to_string_lossy(), NON_ALPHANUMERIC),
                    self.port
                )
            }
            None => format!("postgres://{}@{}:{}", self.username, self.host, self.port),
        };

        let mut url = Url::parse(&url_raw)
            .unwrap_or_else(|e| panic!("BUG: generated un-parseable URL {url_raw:?}; error: {e}"));

        if let Some(password) = &self.password {
            let password = utf8_percent_encode(password, NON_ALPHANUMERIC).to_string();
            let _ = url.set_password(Some(&password));
        }

        if let Some(database) = &self.database {
            url.set_path(database);
        }

        let mut url_query = url.query_pairs_mut();

        if let Some(hostaddr) = self.hostaddr {
            url_query.append_pair("hostaddr", &hostaddr.to_string());
        }

        if let Some(connect_timeout) = self.connect_timeout {
            url_query.append_pair("connect_timeout", &connect_timeout.as_secs().to_string());
        }

        let ssl_mode = match self.ssl_options.ssl_mode {
            PgSslMode::Allow => "allow",
            PgSslMode::Disable => "disable",
            PgSslMode::Prefer => "prefer",
            PgSslMode::Require => "require",
            PgSslMode::VerifyCa => "verify-ca",
            PgSslMode::VerifyFull => "verify-full",
        };

        url_query.append_pair("sslmode", ssl_mode);

        if !self.ssl_options.enable_sni {
            url_query.append_pair("sslsni", "0");
        }

        if self.ssl_options.ssl_negotiation_direct {
            url_query.append_pair("sslnegotiation", "direct");
        }

        match self.ssl_options.channel_binding {
            ChannelBinding::Prefer => {}
            ChannelBinding::Disable => {
                url_query.append_pair("channel_binding", "disable");
            }
            ChannelBinding::Require => {
                url_query.append_pair("channel_binding", "require");
            }
        }

        if self.ssl_options.ssl_root_cert_system {
            url_query.append_pair("sslrootcert", "system");
        } else if let Some(ssl_root_cert) = &self.ssl_options.ssl_root_cert {
            url_query.append_pair("sslrootcert", &ssl_root_cert.to_string());
        }

        if let Some(ssl_client_cert) = &self.ssl_options.ssl_client_cert {
            url_query.append_pair("sslcert", &ssl_client_cert.to_string());
        }

        if let Some(ssl_client_key) = &self.ssl_options.ssl_client_key {
            url_query.append_pair("sslkey", &ssl_client_key.to_string());
        }

        if let Some(ssl_password) = &self.ssl_options.ssl_password {
            url_query.append_pair("sslpassword", ssl_password);
        }

        url_query.append_pair(
            "statement-cache-capacity",
            &self.statement_cache_capacity.to_string(),
        );

        if !self.target_session_attrs.is_empty() && self.target_session_attrs != "any" {
            url_query.append_pair("target_session_attrs", &self.target_session_attrs);
        }

        url_query.finish();

        drop(url_query);

        url
    }
}

fn is_non_runtime_parameter(key: &str) -> bool {
    matches!(
        key,
        "host"
            | "port"
            | "database"
            | "user"
            | "password"
            | "passfile"
            | "connect_timeout"
            | "ssl"
            | "sslmode"
            | "sslnegotiation"
            | "sslpassword"
            | "sslsni"
            | "sslkey"
            | "sslcert"
            | "sslrootcert"
            | "krbspn"
            | "krbsrvname"
            | "target_session_attrs"
            | "service"
            | "servicefile"
            | "min_protocol_version"
            | "max_protocol_version"
            | "channel_binding"
            | "require_auth"
            | "pool_max_conns"
            | "pool_min_conns"
            | "pool_min_idle_conns"
            | "pool_max_conn_lifetime"
            | "pool_max_conn_idle_time"
            | "pool_max_conn_lifetime_jitter"
            | "pool_health_check_period"
            | "pool_ping_timeout"
    )
}

impl FromStr for PgConnectOptions {
    type Err = Error;

    fn from_str(s: &str) -> Result<Self, Error> {
        let url: Url = s.parse().map_err(Error::config)?;

        Self::parse_from_url(&url)
    }
}

#[test]
fn it_parses_socket_correctly_from_parameter() {
    let url = "postgres:///?host=/var/run/postgres/";
    let opts = PgConnectOptions::from_str(url).unwrap();

    assert_eq!(Some("/var/run/postgres/".into()), opts.socket);
}

#[test]
fn it_parses_host_correctly_from_parameter() {
    let url = "postgres:///?host=google.database.com";
    let opts = PgConnectOptions::from_str(url).unwrap();

    assert_eq!(None, opts.socket);
    assert_eq!("google.database.com", opts.host.original());
}

#[test]
fn it_parses_hostaddr_correctly_from_parameter() {
    let url = "postgres:///?hostaddr=8.8.8.8";
    let opts = PgConnectOptions::from_str(url).unwrap();

    assert_eq!(None, opts.socket);
    assert_eq!("localhost", opts.host.original());
    assert_eq!(Some("8.8.8.8".parse().unwrap()), opts.hostaddr);
}

#[test]
fn it_parses_port_correctly_from_parameter() {
    let url = "postgres:///?port=1234";
    let opts = PgConnectOptions::from_str(url).unwrap();

    assert_eq!(None, opts.socket);
    assert_eq!(1234, opts.port);
}

#[test]
fn it_parses_dbname_correctly_from_parameter() {
    let url = "postgres:///?dbname=some_db";
    let opts = PgConnectOptions::from_str(url).unwrap();

    assert_eq!(None, opts.socket);
    assert_eq!(Some("some_db"), opts.database.as_deref());
}

#[test]
fn it_parses_user_correctly_from_parameter() {
    let url = "postgres:///?user=some_user";
    let opts = PgConnectOptions::from_str(url).unwrap();

    assert_eq!(None, opts.socket);
    assert_eq!("some_user", opts.username);
}

#[test]
fn it_parses_password_correctly_from_parameter() {
    let url = "postgres:///?password=some_pass";
    let opts = PgConnectOptions::from_str(url).unwrap();

    assert_eq!(None, opts.socket);
    assert_eq!(Some("some_pass"), opts.password.as_deref());
}

#[test]
fn it_parses_application_name_correctly_from_parameter() {
    let url = "postgres:///?application_name=some_name";
    let opts = PgConnectOptions::from_str(url).unwrap();

    assert_eq!(Some("some_name"), opts.application_name.as_deref());
}

#[test]
fn it_parses_username_with_at_sign_correctly() {
    let url = "postgres://user@hostname:password@hostname:5432/database";
    let opts = PgConnectOptions::from_str(url).unwrap();

    assert_eq!("user@hostname", &opts.username);
}

#[test]
fn it_parses_password_with_non_ascii_chars_correctly() {
    let url = "postgres://username:p@ssw0rd@hostname:5432/database";
    let opts = PgConnectOptions::from_str(url).unwrap();

    assert_eq!(Some("p@ssw0rd".into()), opts.password);
}

#[test]
fn it_parses_socket_correctly_percent_encoded() {
    let url = "postgres://%2Fvar%2Flib%2Fpostgres/database";
    let opts = PgConnectOptions::from_str(url).unwrap();

    assert_eq!(Some("/var/lib/postgres/".into()), opts.socket);
}
#[test]
fn it_parses_socket_correctly_with_username_percent_encoded() {
    let url = "postgres://some_user@%2Fvar%2Flib%2Fpostgres/database";
    let opts = PgConnectOptions::from_str(url).unwrap();

    assert_eq!("some_user", opts.username);
    assert_eq!(Some("/var/lib/postgres/".into()), opts.socket);
    assert_eq!(Some("database"), opts.database.as_deref());
}
#[test]
fn it_parses_libpq_options_correctly() {
    let url = "postgres:///?options=-c%20synchronous_commit%3Doff%20--search_path%3Dpostgres";
    let opts = PgConnectOptions::from_str(url).unwrap();

    assert_eq!(
        Some("-c synchronous_commit=off --search_path=postgres".into()),
        opts.options
    );
}
#[test]
fn it_parses_sqlx_options_correctly() {
    let url = "postgres:///?options[synchronous_commit]=off&options[search_path]=postgres";
    let opts = PgConnectOptions::from_str(url).unwrap();

    assert_eq!(
        Some("-c synchronous_commit=off -c search_path=postgres".into()),
        opts.options
    );
}

#[test]
fn it_returns_the_parsed_url_when_socket() {
    let url = "postgres://username@%2Fvar%2Flib%2Fpostgres/database";
    let opts = PgConnectOptions::from_str(url).unwrap();

    let mut expected_url = Url::parse(url).unwrap();
    // PgConnectOptions defaults
    let query_string = "sslmode=prefer&statement-cache-capacity=100";
    let port = 5432;
    expected_url.set_query(Some(query_string));
    let _ = expected_url.set_port(Some(port));

    assert_eq!(expected_url, opts.build_url());
}

#[test]
fn it_returns_the_parsed_url_when_host() {
    let url = "postgres://username:p@ssw0rd@hostname:5432/database";
    let opts = PgConnectOptions::from_str(url).unwrap();

    let mut expected_url = Url::parse(url).unwrap();
    // PgConnectOptions defaults
    let query_string = "sslmode=prefer&statement-cache-capacity=100";
    expected_url.set_query(Some(query_string));

    assert_eq!(expected_url, opts.build_url());
}

#[test]
fn built_url_can_be_parsed() {
    let url = "postgres://username:p@ssw0rd@hostname:5432/database";
    let opts = PgConnectOptions::from_str(url).unwrap();

    let parsed = PgConnectOptions::from_str(opts.build_url().as_ref());

    assert!(parsed.is_ok());
}

#[test]
fn ipv6_url_round_trips() {
    let url = "postgres://username:p%40ssw0rd@[2001:db8::1]:5432/database";

    let opts = PgConnectOptions::from_str(url).unwrap();

    assert_eq!(opts.host.original(), "[2001:db8::1]");
    assert_eq!(opts.host.stripped(), "2001:db8::1");

    assert_eq!(
        opts.build_url().as_str(),
        // `build_url()` adds some parameters that weren't in the URL originally,
        // but this should not be harmful
        "postgres://username:p%40ssw0rd@[2001:db8::1]:5432/database?sslmode=prefer&statement-cache-capacity=100"
    );
}
