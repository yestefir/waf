use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    path::Path,
    sync::Arc,
};

use arc_swap::ArcSwap;
use rustls::{
    client::verify_server_name,
    pki_types::{CertificateDer, PrivateKeyDer, ServerName, pem::PemObject},
    server::{ClientHello, ParsedCertificate, ResolvesServerCert},
    sign::CertifiedKey,
};
use serde::Serialize;
use tokio_rustls::TlsAcceptor;
use x509_parser::prelude::parse_x509_certificate;

use crate::{
    acme,
    config::{Config, Site, SiteTls, Tls, normalize_host},
};

#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Mode {
    Http,
    Automatic,
    Manual,
}

fn mode(site: &Site, global: &Tls) -> Mode {
    match &site.tls {
        Some(SiteTls::Http) => Mode::Http,
        Some(SiteTls::Automatic) => Mode::Automatic,
        Some(SiteTls::Manual { .. }) => Mode::Manual,
        None if site.automatic_https => Mode::Automatic,
        None if global.enabled => Mode::Manual,
        None => Mode::Http,
    }
}

pub fn automatic(site: &Site) -> bool {
    matches!(site.tls, Some(SiteTls::Automatic)) || (site.tls.is_none() && site.automatic_https)
}

pub fn enabled(site: &Site, global: &Tls) -> bool {
    mode(site, global) != Mode::Http
}

pub fn validate(cfg: &mut Config, base: &Path) -> Result<(), Box<dyn Error>> {
    let mut listeners = BTreeMap::new();
    for site in &mut cfg.sites {
        let tls = enabled(site, &cfg.tls);
        if listeners
            .insert(&site.listen, tls)
            .is_some_and(|other| other != tls)
        {
            return Err(format!(
                "sites on {} must all use HTTP or all use HTTPS",
                site.listen
            )
            .into());
        }
        if tls && cfg.timeouts.tls_handshake_seconds == 0 {
            return Err("HTTPS requires a positive TLS handshake timeout".into());
        }
        if let Some(SiteTls::Manual {
            cert_file,
            key_file,
        }) = &mut site.tls
        {
            match (cert_file, key_file) {
                (Some(cert), Some(key)) if !cert.as_os_str().is_empty() && !key.as_os_str().is_empty() => {
                    *cert = base.join(&cert);
                    *key = base.join(&key);
                    load_for_site(cert, key, &site.hosts).map_err(|error| format!("site {}: {error}", site.name))?;
                }
                (None, None) if cfg.tls.enabled => {}
                _ => return Err(format!("site {}: manual HTTPS requires both PEM paths or an enabled global TLS certificate", site.name).into()),
            }
        }
    }
    Ok(())
}

struct ManualCertificate {
    key: Arc<CertifiedKey>,
    starts: i64,
    expires: i64,
}

fn load_keypair(cert_file: &Path, key_file: &Path) -> Result<ManualCertificate, Box<dyn Error>> {
    let chain: Vec<_> = CertificateDer::pem_file_iter(cert_file)?.collect::<Result<_, _>>()?;
    let leaf = chain.first().ok_or("empty certificate chain")?;
    let (_, parsed) = parse_x509_certificate(leaf).map_err(|_| "invalid leaf certificate")?;
    let starts = parsed.validity().not_before.timestamp();
    let expires = parsed.validity().not_after.timestamp();
    let key = PrivateKeyDer::from_pem_file(key_file)?;
    let certified = CertifiedKey::from_der(chain, key, &rustls::crypto::ring::default_provider())?;
    Ok(ManualCertificate {
        key: Arc::new(certified),
        starts,
        expires,
    })
}

fn load_for_site(
    cert: &Path,
    key: &Path,
    hosts: &[String],
) -> Result<ManualCertificate, Box<dyn Error>> {
    let cert = load_keypair(cert, key)?;
    let leaf = ParsedCertificate::try_from(&cert.key.cert[0])?;
    for host in hosts {
        let name = ServerName::try_from(host.as_str())?;
        verify_server_name(&leaf, &name)
            .map_err(|error| format!("certificate does not cover {host}: {error}"))?;
    }
    Ok(cert)
}

#[derive(Clone)]
struct SiteCertificate {
    name: String,
    hosts: Vec<String>,
    mode: Mode,
    manual: Option<Arc<ManualCertificate>>,
    uses_global: bool,
}

#[derive(Default)]
pub struct Plan(BTreeMap<String, Vec<SiteCertificate>>);

impl Plan {
    pub fn load(cfg: &Config) -> Result<Self, Box<dyn Error>> {
        let global = cfg
            .tls
            .enabled
            .then(|| load_keypair(&cfg.tls.cert_file, &cfg.tls.key_file).map(Arc::new))
            .transpose()?;
        let mut plan = BTreeMap::<String, Vec<SiteCertificate>>::new();
        for site in &cfg.sites {
            let mode = mode(site, &cfg.tls);
            let manual = match &site.tls {
                Some(SiteTls::Manual {
                    cert_file: Some(cert),
                    key_file: Some(key),
                }) => Some(Arc::new(
                    load_for_site(cert, key, &site.hosts)
                        .map_err(|error| format!("site {}: {error}", site.name))?,
                )),
                _ if mode == Mode::Manual => global.clone(),
                _ => None,
            };
            let uses_global = manual
                .as_ref()
                .zip(global.as_ref())
                .is_some_and(|(cert, global)| Arc::ptr_eq(cert, global));
            plan.entry(site.listen.clone())
                .or_default()
                .push(SiteCertificate {
                    name: site.name.clone(),
                    hosts: site.hosts.clone(),
                    mode,
                    manual,
                    uses_global,
                });
        }
        Ok(Self(plan))
    }

    fn uses_tls(&self, listen: &str) -> Option<bool> {
        self.0
            .get(listen)?
            .first()
            .map(|site| site.mode != Mode::Http)
    }
}

struct Active {
    plan: Plan,
    pending: Plan,
}

pub struct Runtime {
    global: Tls,
    bound: BTreeMap<String, bool>,
    active: ArcSwap<Active>,
    pub acme: Option<Arc<acme::Runtime>>,
}

impl Runtime {
    pub fn new(cfg: &Config, plan: Plan) -> Result<Arc<Self>, Box<dyn Error>> {
        let bound = plan
            .0
            .keys()
            .filter_map(|listen| plan.uses_tls(listen).map(|tls| (listen.clone(), tls)))
            .collect();
        let runtime = Arc::new(Self {
            global: cfg.tls.clone(),
            bound,
            active: ArcSwap::from_pointee(Active {
                plan,
                pending: Plan::default(),
            }),
            acme: acme::Runtime::open(cfg)?,
        });
        Ok(runtime)
    }

    pub fn prepare(&self, cfg: &Config) -> Result<(Plan, BTreeSet<String>), String> {
        if cfg.tls != self.global
            || self.acme.as_ref().map(|runtime| runtime.settings()) != cfg.acme.as_ref()
        {
            return Err("changing global TLS or ACME settings requires a restart".into());
        }
        let plan = Plan::load(cfg).map_err(|error| error.to_string())?;
        let pending = plan
            .0
            .keys()
            .filter(|listen| self.bound.get(*listen).copied() != plan.uses_tls(listen))
            .cloned()
            .collect();
        Ok((plan, pending))
    }

    pub fn apply(&self, mut plan: Plan, pending: &BTreeSet<String>) {
        let previous = self.active.load();
        let mut staged = Plan::default();
        for listen in pending {
            if let Some(sites) = plan.0.remove(listen) {
                staged.0.insert(listen.clone(), sites);
            }
            if let Some(serving) = previous.plan.0.get(listen) {
                plan.0.insert(listen.clone(), serving.clone());
            }
        }
        if let Some(acme) = &self.acme {
            acme.update_domains(
                plan.0
                    .iter()
                    .flat_map(|(listen, sites)| {
                        sites
                            .iter()
                            .filter(|site| site.mode == Mode::Automatic)
                            .flat_map(move |site| {
                                site.hosts
                                    .iter()
                                    .map(move |host| (host.clone(), listen.clone()))
                            })
                    })
                    .collect(),
            );
        }
        self.active.store(Arc::new(Active {
            plan,
            pending: staged,
        }));
    }

    pub fn acceptor(
        self: &Arc<Self>,
        listener: &str,
    ) -> Result<Option<TlsAcceptor>, Box<dyn Error>> {
        if self.bound.get(listener) != Some(&true) {
            return Ok(None);
        }
        Ok(Some(tls_acceptor(Arc::new(Resolver {
            runtime: self.clone(),
            listener: listener.to_owned(),
        }))?))
    }

    pub fn status(&self) -> Status {
        let active = self.active.load();
        let mut sites = BTreeMap::new();
        for site in active.plan.0.values().flatten() {
            let certificates = match site.mode {
                Mode::Http => Vec::new(),
                Mode::Automatic => site
                    .hosts
                    .iter()
                    .map(|host| {
                        let (expires_at, last_error) = self
                            .acme
                            .as_ref()
                            .map(|acme| acme.status(host))
                            .unwrap_or_default();
                        CertificateStatus {
                            hosts: vec![host.clone()],
                            expires_at,
                            state: match expires_at {
                                Some(expires) if expires <= now() => "expired",
                                Some(_) => "active",
                                None if last_error.is_some() => "error",
                                None => "pending",
                            },
                            last_error,
                        }
                    })
                    .collect(),
                Mode::Manual => site
                    .manual
                    .iter()
                    .map(|cert| CertificateStatus {
                        hosts: site.hosts.clone(),
                        expires_at: Some(cert.expires),
                        last_error: None,
                        state: if cert.expires <= now() {
                            "expired"
                        } else if cert.starts > now() {
                            "not_yet_valid"
                        } else {
                            "active"
                        },
                    })
                    .collect(),
            };
            sites.insert(
                site.name.clone(),
                SiteStatus {
                    mode: site.mode,
                    pending_restart: false,
                    certificates,
                },
            );
        }
        for site in active.pending.0.values().flatten() {
            sites.insert(
                site.name.clone(),
                SiteStatus {
                    mode: site.mode,
                    pending_restart: true,
                    certificates: Vec::new(),
                },
            );
        }
        Status {
            sites,
            default_mode: if self.global.enabled {
                Mode::Manual
            } else {
                Mode::Http
            },
        }
    }
}

#[derive(Serialize)]
pub struct Status {
    sites: BTreeMap<String, SiteStatus>,
    default_mode: Mode,
}

#[derive(Serialize)]
struct SiteStatus {
    mode: Mode,
    pending_restart: bool,
    certificates: Vec<CertificateStatus>,
}

#[derive(Serialize)]
struct CertificateStatus {
    hosts: Vec<String>,
    state: &'static str,
    expires_at: Option<i64>,
    last_error: Option<acme::Failure>,
}

fn tls_acceptor(resolver: Arc<dyn ResolvesServerCert>) -> Result<TlsAcceptor, Box<dyn Error>> {
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_cert_resolver(resolver);
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    config.session_storage = Arc::new(rustls::server::NoServerSessionStorage {});
    Ok(TlsAcceptor::from(Arc::new(config)))
}

struct Resolver {
    runtime: Arc<Runtime>,
    listener: String,
}

impl std::fmt::Debug for Resolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SiteTlsResolver")
            .field("listener", &self.listener)
            .finish()
    }
}

impl ResolvesServerCert for Resolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let active = self.runtime.active.load();
        let sites = active.plan.0.get(&self.listener)?;
        let host = hello.server_name().map(normalize_host);
        let exact = host
            .as_ref()
            .and_then(|host| sites.iter().find(|site| site.hosts.contains(host)));
        let site = exact
            .or_else(|| sites.iter().find(|site| site.hosts.is_empty()))
            .or_else(|| sites.iter().find(|site| site.uses_global))
            .or_else(|| (host.is_none() && sites.len() == 1).then(|| &sites[0]))?;
        match site.mode {
            Mode::Http => None,
            Mode::Automatic => self.runtime.acme.as_ref()?.certificate(host.as_deref()?),
            Mode::Manual => site.manual.as_ref().map(|cert| cert.key.clone()),
        }
    }
}

fn now() -> i64 {
    time::OffsetDateTime::now_utc().unix_timestamp()
}

#[cfg(test)]
mod tests;
