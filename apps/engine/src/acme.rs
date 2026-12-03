use std::{
    collections::{BTreeMap, HashMap, HashSet},
    error::Error,
    fs,
    io::{self, Write},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
    time::Duration,
};

use axum::{
    Router,
    extract::{Request, State},
    http::{Method, StatusCode, header, uri::Authority},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use instant_acme::{
    Account, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt, NewAccount, NewOrder,
    OrderStatus, RetryPolicy,
};
use rustls::{
    pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    sign::CertifiedKey,
};
use serde::{Deserialize, Serialize};
use tokio::{
    sync::watch,
    time::{Instant, timeout},
};
use tracing::{info, warn};
use x509_parser::{extensions::GeneralName, prelude::parse_x509_certificate};

use crate::{
    config::{Config, normalize_host},
    site_tls,
};

type AcmeError = Box<dyn Error + Send + Sync>;
const HTTP01: &str = "/.well-known/acme-challenge/";
const RETRY_DELAY: Duration = Duration::from_secs(15 * 60);

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Settings {
    email: String,
    accept_terms: bool,
    state_dir: PathBuf,
    #[serde(default = "default_http_listen")]
    http_listen: SocketAddr,
    #[serde(default)]
    staging: bool,
}

fn default_http_listen() -> SocketAddr {
    ([0, 0, 0, 0], 80).into()
}

pub fn validate(cfg: &mut Config, base: &Path) -> Result<(), Box<dyn Error>> {
    if let Some(settings) = &mut cfg.acme {
        let valid_email = settings
            .email
            .split_once('@')
            .is_some_and(|(local, domain)| {
                !local.is_empty()
                    && valid_domain(domain)
                    && !local.contains(['@', ':', '?', '#', ',', '<', '>'])
            });
        if !settings.accept_terms
            || !valid_email
            || settings.email.chars().any(char::is_whitespace)
            || settings.email.chars().any(char::is_control)
            || settings.state_dir.as_os_str().is_empty()
            || settings.http_listen.port() == 0
            || cfg.timeouts.tls_handshake_seconds == 0
        {
            return Err("acme requires accept_terms, a valid email, a state_dir, a nonzero HTTP port and a positive TLS handshake timeout".into());
        }
        settings.state_dir = base.join(&settings.state_dir);
    }
    let mut domains = HashSet::new();
    for site in &cfg.sites {
        if let Some(settings) = &cfg.acme {
            let port = site
                .listen
                .rsplit_once(':')
                .and_then(|(_, port)| port.parse().ok());
            if port == Some(settings.http_listen.port()) {
                return Err(
                    "acme.http_listen must use a dedicated port apart from site listeners".into(),
                );
            }
        }
        if !site_tls::automatic(site) {
            continue;
        }
        if cfg.acme.is_none()
            || site.listen.ends_with(":0")
            || site.hosts.is_empty()
            || site.hosts.iter().any(|host| !valid_domain(host))
        {
            return Err(format!(
                "site {}: automatic_https requires acme, a fixed HTTPS port and explicit DNS host names",
                site.name
            )
            .into());
        }
        for host in &site.hosts {
            if !domains.insert(host) {
                return Err(format!("duplicate ACME host {host}").into());
            }
        }
    }
    Ok(())
}

fn valid_domain(host: &str) -> bool {
    host.len() <= 253
        && host.contains('.')
        && host.parse::<std::net::IpAddr>().is_err()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

type Domains = BTreeMap<String, String>;

pub struct Runtime {
    settings: Settings,
    state_dir: PathBuf,
    domains: watch::Sender<Domains>,
    certificates: RwLock<HashMap<String, Certificate>>,
    challenges: RwLock<HashMap<String, HttpChallenge>>,
    failures: RwLock<HashMap<String, Failure>>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Failure {
    message: String,
    occurred_at: i64,
}

struct HttpChallenge {
    token: String,
    authorization: String,
}

impl Runtime {
    pub fn open(cfg: &Config) -> Result<Option<Arc<Self>>, Box<dyn Error>> {
        let Some(settings) = cfg.acme.clone() else {
            return Ok(None);
        };
        let state_dir = settings.state_dir.join(if settings.staging {
            "staging"
        } else {
            "production"
        });
        fs::create_dir_all(&state_dir)?;
        let runtime = Arc::new(Self {
            settings,
            state_dir,
            domains: watch::channel(Domains::new()).0,
            certificates: RwLock::default(),
            challenges: RwLock::default(),
            failures: RwLock::default(),
        });
        runtime.update_domains(
            cfg.sites
                .iter()
                .filter(|site| site_tls::automatic(site))
                .flat_map(|site| {
                    site.hosts
                        .iter()
                        .map(|host| (host.clone(), site.listen.clone()))
                })
                .collect(),
        );
        Ok(Some(runtime))
    }

    pub fn http_listen(&self) -> SocketAddr {
        self.settings.http_listen
    }

    pub fn settings(&self) -> &Settings {
        &self.settings
    }

    pub fn update_domains(&self, domains: Domains) {
        for domain in domains.keys() {
            if !self.domains.borrow().contains_key(domain) {
                match read_json::<Failure>(&self.error_path(domain)) {
                    Ok(Some(failure)) => {
                        self.failures
                            .write()
                            .unwrap()
                            .insert(domain.clone(), failure);
                    }
                    Ok(None) => {}
                    Err(error) => warn!(%domain, %error, "cannot load saved ACME error"),
                }
            }
            if self.certificates.read().unwrap().contains_key(domain) {
                continue;
            }
            match read_json::<StoredCertificate>(&self.certificate_path(domain)).and_then(
                |stored| {
                    stored
                        .map(|stored| Certificate::load(&stored, domain))
                        .transpose()
                },
            ) {
                Ok(Some(cert)) => {
                    self.certificates
                        .write()
                        .unwrap()
                        .insert(domain.clone(), cert);
                }
                Ok(None) => {}
                Err(error) => warn!(%domain, %error, "cannot load stored ACME certificate"),
            }
        }
        self.domains.send_if_modified(|current| {
            if *current == domains {
                return false;
            }
            *current = domains;
            true
        });
    }

    pub fn http_router(self: &Arc<Self>) -> Router {
        Router::new()
            .fallback(http_request)
            .with_state(self.clone())
    }

    pub fn certificate(&self, domain: &str) -> Option<Arc<CertifiedKey>> {
        self.certificates
            .read()
            .unwrap()
            .get(domain)
            .filter(|cert| cert.expires > now())
            .map(|cert| cert.key.clone())
    }

    pub fn status(&self, domain: &str) -> (Option<i64>, Option<Failure>) {
        let expires = self
            .certificates
            .read()
            .unwrap()
            .get(domain)
            .map(|cert| cert.expires);
        (expires, self.failures.read().unwrap().get(domain).cloned())
    }

    fn certificate_path(&self, domain: &str) -> PathBuf {
        let hash = ring::digest::digest(&ring::digest::SHA256, domain.as_bytes());
        self.state_dir
            .join(format!("cert-{}.json", URL_SAFE_NO_PAD.encode(hash)))
    }

    fn error_path(&self, domain: &str) -> PathBuf {
        self.certificate_path(domain).with_extension("error.json")
    }

    fn record_failure(&self, domain: &str, error: &str) {
        let failure = Failure {
            message: error.chars().take(500).collect(),
            occurred_at: now(),
        };
        if let Err(error) = write_json(&self.error_path(domain), &failure) {
            warn!(%domain, %error, "cannot save ACME error");
        }
        self.failures
            .write()
            .unwrap()
            .insert(domain.to_owned(), failure);
    }

    pub async fn run(self: Arc<Self>) {
        let mut domains = self.domains.subscribe();
        let mut retry_at = HashMap::new();
        let mut account = None;
        loop {
            let active = domains.borrow_and_update().clone();
            retry_at.retain(|domain, _| active.contains_key(domain));
            for domain in active.keys() {
                if !self.domains.borrow().contains_key(domain)
                    || retry_at
                        .get(domain)
                        .is_some_and(|next| *next > Instant::now())
                    || self
                        .certificates
                        .read()
                        .unwrap()
                        .get(domain)
                        .is_some_and(|cert| cert.renew_at > now())
                {
                    continue;
                }
                let result =
                    timeout(Duration::from_secs(120), self.renew(&mut account, domain)).await;
                self.challenges.write().unwrap().remove(domain);
                let error = match result {
                    Ok(Ok(())) => {
                        retry_at.remove(domain);
                        continue;
                    }
                    Ok(Err(error)) => error.to_string(),
                    Err(error) => error.to_string(),
                };
                warn!(%domain, %error, "ACME order failed; will retry");
                self.record_failure(domain, &error);
                retry_at.insert(domain.clone(), Instant::now() + RETRY_DELAY);
                if account.is_none() {
                    break;
                }
            }
            tokio::select! {
                _ = domains.changed() => {},
                _ = tokio::time::sleep(RETRY_DELAY) => {},
            }
        }
    }

    async fn renew(&self, account: &mut Option<Account>, domain: &str) -> Result<(), AcmeError> {
        let account = match account {
            Some(account) => account,
            slot => slot.insert(self.load_account().await?),
        };
        let stored = self.order(account, domain).await?;
        let certificate = Certificate::load(&stored, domain)?;
        if certificate.renew_at <= now() {
            return Err("ACME returned a certificate already due for renewal".into());
        }
        write_json(&self.certificate_path(domain), &stored)?;
        let expires = certificate.expires;
        self.certificates
            .write()
            .unwrap()
            .insert(domain.to_owned(), certificate);
        self.failures.write().unwrap().remove(domain);
        if let Err(error) = fs::remove_file(self.error_path(domain))
            && error.kind() != io::ErrorKind::NotFound
        {
            warn!(%domain, %error, "cannot remove saved ACME error");
        }
        info!(%domain, expires_unix = expires, "ACME certificate activated");
        Ok(())
    }

    async fn load_account(&self) -> Result<Account, AcmeError> {
        let path = self.state_dir.join("account.json");
        let builder = Account::builder()?;
        if let Some(credentials) = read_json(&path)? {
            return Ok(builder.from_credentials(credentials).await?);
        }
        let contact = format!("mailto:{}", self.settings.email);
        let directory = if self.settings.staging {
            LetsEncrypt::Staging
        } else {
            LetsEncrypt::Production
        };
        let (account, credentials) = builder
            .create(
                &NewAccount {
                    contact: &[contact.as_str()],
                    terms_of_service_agreed: self.settings.accept_terms,
                    only_return_existing: false,
                },
                directory.url().to_owned(),
                None,
            )
            .await?;
        write_json(&path, &credentials)?;
        Ok(account)
    }

    async fn order(&self, account: &Account, domain: &str) -> Result<StoredCertificate, AcmeError> {
        let mut order = account
            .new_order(&NewOrder::new(&[Identifier::Dns(domain.to_owned())]))
            .await?;
        let mut authorizations = order.authorizations();
        while let Some(result) = authorizations.next().await {
            let mut auth = result?;
            match auth.status {
                AuthorizationStatus::Valid => continue,
                AuthorizationStatus::Pending => {}
                status => {
                    return Err(format!("unexpected ACME authorization status: {status:?}").into());
                }
            }
            let mut challenge = auth
                .challenge(ChallengeType::Http01)
                .ok_or("missing HTTP-01 challenge")?;
            self.challenges.write().unwrap().insert(
                domain.to_owned(),
                HttpChallenge {
                    token: challenge.token.clone(),
                    authorization: challenge.key_authorization().as_str().to_owned(),
                },
            );
            challenge.set_ready().await?;
        }
        let policy = RetryPolicy::default();
        let status = order.poll_ready(&policy).await?;
        if status != OrderStatus::Ready {
            return Err(format!("unexpected ACME order status: {status:?}").into());
        }
        let key = order.finalize().await?;
        let chain = order.poll_certificate(&policy).await?;
        Ok(StoredCertificate { chain, key })
    }
}

async fn http_request(State(runtime): State<Arc<Runtime>>, request: Request) -> Response {
    let method = request.method();
    if method != Method::GET && method != Method::HEAD {
        return (
            StatusCode::METHOD_NOT_ALLOWED,
            [(header::ALLOW, "GET, HEAD")],
        )
            .into_response();
    }
    let host = request.uri().authority().cloned().or_else(|| {
        request
            .headers()
            .get(header::HOST)?
            .to_str()
            .ok()?
            .parse::<Authority>()
            .ok()
    });
    let Some(domain) = host.map(|host| normalize_host(host.host())) else {
        return StatusCode::BAD_REQUEST.into_response();
    };
    if !runtime.domains.borrow().contains_key(&domain) {
        return StatusCode::NOT_FOUND.into_response();
    }
    if let Some(token) = request.uri().path().strip_prefix(HTTP01) {
        let challenges = runtime.challenges.read().unwrap();
        return match challenges
            .get(&domain)
            .filter(|active| active.token == token)
        {
            Some(active) => (
                [(header::CACHE_CONTROL, "no-store")],
                active.authorization.clone(),
            )
                .into_response(),
            None => StatusCode::NOT_FOUND.into_response(),
        };
    }
    if runtime.certificate(&domain).is_none() {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::CACHE_CONTROL, "no-store")],
            "HTTPS certificate is not ready",
        )
            .into_response();
    }
    let path = request
        .uri()
        .path_and_query()
        .map_or("/", |value| value.as_str());
    (
        StatusCode::PERMANENT_REDIRECT,
        [(header::LOCATION, format!("https://{domain}{path}"))],
    )
        .into_response()
}

#[derive(Serialize, Deserialize)]
struct StoredCertificate {
    chain: String,
    key: String,
}

struct Certificate {
    key: Arc<CertifiedKey>,
    expires: i64,
    renew_at: i64,
}

impl Certificate {
    fn load(stored: &StoredCertificate, domain: &str) -> Result<Self, AcmeError> {
        let chain: Vec<_> =
            CertificateDer::pem_slice_iter(stored.chain.as_bytes()).collect::<Result<_, _>>()?;
        let leaf = chain.first().ok_or("empty certificate chain")?;
        let (_, parsed) = parse_x509_certificate(leaf)?;
        let covers_domain = parsed.subject_alternative_name()?.is_some_and(|san| san.value.general_names.iter()
            .any(|name| matches!(name, GeneralName::DNSName(host) if host.eq_ignore_ascii_case(domain))));
        let validity = parsed.validity();
        let starts = validity.not_before.timestamp();
        let expires = validity.not_after.timestamp();
        let now = now();
        if !covers_domain || starts > now {
            return Err("stored certificate is not yet valid or does not cover the domain".into());
        }
        let key = PrivateKeyDer::from_pem_slice(stored.key.as_bytes())?;
        let certified =
            CertifiedKey::from_der(chain, key, &rustls::crypto::ring::default_provider())?;
        Ok(Self {
            key: Arc::new(certified),
            expires,
            renew_at: expires - (expires - starts) / 3,
        })
    }
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<Option<T>, AcmeError> {
    match fs::File::open(path) {
        Ok(file) => Ok(Some(serde_json::from_reader(file)?)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error.into()),
    }
}

fn write_json(path: &Path, value: &impl Serialize) -> Result<(), AcmeError> {
    let mut file =
        tempfile::NamedTempFile::new_in(path.parent().expect("ACME state file has a parent"))?;
    serde_json::to_writer(file.as_file_mut(), value)?;
    file.flush()?;
    file.as_file().sync_all()?;
    file.persist(path)?;
    Ok(())
}

#[cfg(test)]
mod tests;
