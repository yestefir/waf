use crate::HashMap;

use crate::common::StatementCache;
use crate::connection::{sasl, stream::PgStream};
use crate::error::Error;
use crate::io::StatementId;
use crate::message::{
    Authentication, BackendKeyData, BackendMessageFormat, Password, ReadyForQuery, Startup,
};
use crate::{PgConnectOptions, PgConnection};
use crate::options::TargetSessionAttrs;
use sqlx_core::executor::Executor;
use sqlx_core::row::Row;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, OnceLock};

use super::PgConnectionInner;

// https://www.postgresql.org/docs/current/protocol-flow.html#id-1.10.5.7.3
// https://www.postgresql.org/docs/current/protocol-flow.html#id-1.10.5.7.11

impl PgConnection {
    pub(crate) async fn establish(options: &PgConnectOptions) -> Result<Self, Error> {
        if let Some(value) = &options.connect_timeout_error {
            return Err(Error::config(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!("invalid connect_timeout: {value}"),
            )));
        }
        let target = TargetSessionAttrs::parse(&options.target_session_attrs).ok_or_else(|| {
            Error::config(std::io::Error::new(
                std::io::ErrorKind::InvalidInput,
                format!(
                    "unknown target_session_attrs value: {}",
                    options.target_session_attrs
                ),
            ))
        })?;
        let host_candidates = if options.host_candidates.is_empty() {
            vec![options.clone()]
        } else {
            options
                .host_candidates
                .iter()
                .map(|host| {
                    let mut candidate = options.clone();
                    candidate.host = host.host.clone();
                    candidate.port = host.port;
                    candidate.hostaddr = host.hostaddr;
                    candidate.socket = candidate
                        .host
                        .original()
                        .starts_with('/')
                        .then(|| PathBuf::from(candidate.host.original()));
                    candidate.host_candidates.clear();
                    candidate.ssl_options.cached_connector = Arc::new(OnceLock::new());
                    candidate
                })
                .collect()
        };
        let mut candidates = Vec::new();
        let mut resolution_error = None;
        for candidate in host_candidates {
            let host = candidate.host.stripped();
            if candidate.socket.is_some()
                || candidate.hostaddr.is_some()
                || host.parse::<std::net::IpAddr>().is_ok()
            {
                candidates.push(candidate);
                continue;
            }

            let host_name = host.to_owned();
            let port = candidate.port;
            let addresses = crate::rt::spawn_blocking(move || {
                (host_name.as_str(), port)
                    .to_socket_addrs()
                    .map(|addresses| addresses.collect::<Vec<_>>())
            })
            .await;
            match addresses {
                Ok(addresses) if !addresses.is_empty() => {
                    let mut has_scoped_address = false;
                    for address in addresses {
                        if matches!(address, SocketAddr::V6(address) if address.scope_id() != 0) {
                            has_scoped_address = true;
                            continue;
                        }
                        let mut resolved = candidate.clone();
                        resolved.hostaddr = Some(address.ip());
                        candidates.push(resolved);
                    }
                    if has_scoped_address {
                        candidates.push(candidate);
                    }
                }
                Ok(_) => {
                    resolution_error = Some(Error::Io(std::io::Error::new(
                        std::io::ErrorKind::AddrNotAvailable,
                        "hostname did not resolve to any addresses",
                    )));
                }
                Err(error) => resolution_error = Some(Error::Io(error)),
            }
        }
        if candidates.is_empty() {
            return Err(resolution_error.unwrap_or_else(|| {
                Error::Io(std::io::Error::new(
                    std::io::ErrorKind::AddrNotAvailable,
                    "no PostgreSQL connection addresses",
                ))
            }));
        }
        let mut last_error = None;
        let mut not_preferred = None;
        for candidate in candidates {
            let attempt = async {
                let mut connection = Self::establish_single_with_ssl_fallback(&candidate).await?;
                let preferred = validate_target_session_attrs(&mut connection, target).await?;
                Ok::<_, Error>((connection, preferred))
            };
            let result = match options.connect_timeout.filter(|timeout| !timeout.is_zero()) {
                Some(timeout) => match crate::rt::timeout(timeout, attempt).await {
                    Ok(result) => result,
                    Err(_) => Err(connect_timeout_error()),
                },
                None => attempt.await,
            };
            match result {
                Ok((connection, true)) => return Ok(connection),
                Ok((_, false)) => not_preferred = Some(candidate),
                Err(error) => last_error = Some(error),
            }
        }
        if let Some(candidate) = not_preferred {
            let attempt = Self::establish_single_with_ssl_fallback(&candidate);
            return match options.connect_timeout.filter(|timeout| !timeout.is_zero()) {
                Some(timeout) => crate::rt::timeout(timeout, attempt)
                    .await
                    .unwrap_or_else(|_| Err(connect_timeout_error())),
                None => attempt.await,
            };
        }
        Err(last_error.expect("host candidate list is non-empty"))
    }

    async fn establish_single_with_ssl_fallback(options: &PgConnectOptions) -> Result<Self, Error> {
        match options.ssl_options.ssl_mode {
            crate::PgSslMode::Allow => match Self::establish_single(options).await {
                Ok(connection) => Ok(connection),
                Err(error) if !Self::stop_ssl_fallback(&error) => {
                    let mut tls_options = options.clone();
                    tls_options.ssl_options.ssl_mode = crate::PgSslMode::Require;
                    tls_options.ssl_options.ssl_root_cert = None;
                    tls_options.ssl_options.cached_connector = Arc::new(OnceLock::new());
                    Self::establish_single(&tls_options).await
                }
                Err(error) => Err(error),
            },
            crate::PgSslMode::Prefer => match Self::establish_single(options).await {
                Ok(connection) => Ok(connection),
                Err(error) if !Self::stop_ssl_fallback(&error) => {
                    let mut plain_options = options.clone();
                    plain_options.ssl_options.ssl_mode = crate::PgSslMode::Disable;
                    plain_options.ssl_options.cached_connector = Arc::new(OnceLock::new());
                    Self::establish_single(&plain_options).await
                }
                Err(error) => Err(error),
            },
            _ => Self::establish_single(options).await,
        }
    }

    fn stop_ssl_fallback(error: &Error) -> bool {
        error
            .as_database_error()
            .and_then(|database_error| database_error.code())
            .is_some_and(|code| matches!(code.as_ref(), "28P01" | "3D000" | "42501"))
    }

    async fn establish_single(options: &PgConnectOptions) -> Result<Self, Error> {
        // Upgrade to TLS if we were asked to and the server supports it
        let mut stream = PgStream::connect(options).await?;

        // To begin a session, a frontend opens a connection to the server
        // and sends a startup message.

        let mut params = vec![
            // Sets the display format for date and time values,
            // as well as the rules for interpreting ambiguous date input values.
            ("DateStyle", "ISO, MDY"),
            // Sets the client-side encoding (character set).
            // <https://www.postgresql.org/docs/devel/multibyte.html#MULTIBYTE-CHARSET-SUPPORTED>
            ("client_encoding", "UTF8"),
            // Sets the time zone for displaying and interpreting time stamps.
            ("TimeZone", "UTC"),
        ];

        if let Some(ref extra_float_digits) = options.extra_float_digits {
            params.push(("extra_float_digits", extra_float_digits));
        }

        if let Some(ref application_name) = options.application_name {
            params.push(("application_name", application_name));
        }

        if let Some(ref options) = options.options {
            params.push(("options", options));
        }

        for (key, value) in &options.runtime_params {
            params.push((key, value));
        }

        stream.write(Startup {
            username: Some(&options.username),
            database: options.database.as_deref(),
            params: &params,
        })?;

        stream.flush().await?;

        // The server then uses this information and the contents of
        // its configuration files (such as pg_hba.conf) to determine whether the connection is
        // provisionally acceptable, and what additional
        // authentication is required (if any).

        let mut process_id = 0;
        let mut secret_key = 0;
        let transaction_status;

        loop {
            let message = stream.recv().await?;
            match message.format {
                BackendMessageFormat::Authentication => match message.decode()? {
                    Authentication::Ok => {
                        // the authentication exchange is successfully completed
                        // do nothing; no more information is required to continue
                    }

                    Authentication::CleartextPassword => {
                        // The frontend must now send a [PasswordMessage] containing the
                        // password in clear-text form.

                        stream
                            .send(Password::Cleartext(
                                options.password.as_deref().unwrap_or_default(),
                            ))
                            .await?;
                    }

                    Authentication::Md5Password(body) => {
                        // The frontend must now send a [PasswordMessage] containing the
                        // password (with user name) encrypted via MD5, then encrypted again
                        // using the 4-byte random salt specified in the
                        // [AuthenticationMD5Password] message.

                        stream
                            .send(Password::Md5 {
                                username: &options.username,
                                password: options.password.as_deref().unwrap_or_default(),
                                salt: body.salt,
                            })
                            .await?;
                    }

                    Authentication::Sasl(body) => {
                        sasl::authenticate(&mut stream, options, body).await?;
                    }

                    method => {
                        return Err(err_protocol!(
                            "unsupported authentication method: {:?}",
                            method
                        ));
                    }
                },

                BackendMessageFormat::BackendKeyData => {
                    // provides secret-key data that the frontend must save if it wants to be
                    // able to issue cancel requests later

                    let data: BackendKeyData = message.decode()?;

                    process_id = data.process_id;
                    secret_key = data.secret_key;
                }

                BackendMessageFormat::ReadyForQuery => {
                    // start-up is completed. The frontend can now issue commands
                    transaction_status = message.decode::<ReadyForQuery>()?.transaction_status;

                    break;
                }

                _ => {
                    return Err(err_protocol!(
                        "establish: unexpected message: {:?}",
                        message.format
                    ))
                }
            }
        }

        Ok(PgConnection {
            inner: Box::new(PgConnectionInner {
                stream,
                process_id,
                secret_key,
                transaction_status,
                transaction_depth: 0,
                pending_ready_for_query_count: 0,
                next_statement_id: StatementId::NAMED_START,
                cache_statement: StatementCache::new(options.statement_cache_capacity),
                cache_type_oid: HashMap::new(),
                cache_type_info: HashMap::new(),
                cache_elem_type_to_array: HashMap::new(),
                cache_table_data: HashMap::new(),
                log_settings: options.log_settings.clone(),
            }),
        })
    }
}

fn connect_timeout_error() -> Error {
    Error::Io(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "connection timed out",
    ))
}

async fn validate_target_session_attrs(
    connection: &mut PgConnection,
    target: TargetSessionAttrs,
) -> Result<bool, Error> {
    match target {
        TargetSessionAttrs::Any => Ok(true),
        TargetSessionAttrs::ReadWrite | TargetSessionAttrs::ReadOnly => {
            let row = connection
                .fetch_one("SHOW transaction_read_only")
                .await?;
            let read_only: String = row.try_get(0)?;
            match (target, read_only.as_str()) {
                (TargetSessionAttrs::ReadWrite, "on") => Err(target_error("read only connection")),
                (TargetSessionAttrs::ReadOnly, "on") => Ok(true),
                (TargetSessionAttrs::ReadOnly, _) => {
                    Err(target_error("connection is not read only"))
                }
                _ => Ok(true),
            }
        }
        TargetSessionAttrs::Primary
        | TargetSessionAttrs::Standby
        | TargetSessionAttrs::PreferStandby => {
            let row = connection
                .fetch_one("SELECT pg_is_in_recovery()")
                .await?;
            let in_recovery: bool = row.try_get(0)?;
            match (target, in_recovery) {
                (TargetSessionAttrs::Primary, true) => {
                    Err(target_error("server is in standby mode"))
                }
                (TargetSessionAttrs::Standby, false) => {
                    Err(target_error("server is not in hot standby mode"))
                }
                (TargetSessionAttrs::PreferStandby, false) => Ok(false),
                _ => Ok(true),
            }
        }
    }
}

fn target_error(message: &'static str) -> Error {
    Error::config(std::io::Error::other(message))
}
