use std::{collections::BTreeMap, fmt::Write as _, path::Path, process::Stdio, time::Duration};

use futures_util::{
    StreamExt, TryStreamExt,
    stream::{self, FuturesUnordered},
};
use ring::rand::{SecureRandom, SystemRandom};
use serde_json::Value;
use tokio::{
    io::{AsyncBufReadExt, AsyncReadExt, BufReader},
    process::Child,
    task::JoinHandle,
    time::{Instant, MissedTickBehavior, interval_at, timeout},
};
use tokio_util::sync::CancellationToken;

use super::{Config, ProcessConfig, Result, Spec, discover, discovery::command};
use crate::module::{
    Bootstrap, Client, Configuration, ModuleStatus, PROTOCOL_VERSION, Peer, local_address,
};

const MAX_BOOTSTRAP_BYTES: usize = 4096;

struct Process<'a> {
    spec: &'a Spec,
    child: Child,
    stdout: JoinHandle<()>,
    peer: Peer,
    client: Client,
}

#[derive(Debug)]
struct UnreapedModule(String);

impl std::fmt::Display for UnreapedModule {
    fn fmt(&self, output: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        output.write_str(&self.0)
    }
}

impl std::error::Error for UnreapedModule {}

pub async fn run(config: &Config, shutdown: CancellationToken) -> Result<()> {
    let specs = tokio::select! {
        biased;
        () = shutdown.cancelled() => return Ok(()),
        result = discover(config) => result?,
    };
    let policy = &config.process;
    for attempt in 0..=policy.restart_limit {
        let mut processes = Vec::with_capacity(specs.len());
        let result = generation(&specs, policy, &shutdown, &mut processes).await;
        let stopped = stop_group(&mut processes, policy.shutdown_timeout).await;
        stopped?;
        if shutdown.is_cancelled() {
            return Ok(());
        }
        if let Err(error) = result {
            if error.is::<UnreapedModule>() {
                return Err(error);
            }
            if attempt == policy.restart_limit {
                return Err(format!("module restart limit reached: {error}").into());
            }
            tracing::warn!(%error, restart = attempt + 1, limit = policy.restart_limit, "module group stopped");
            tokio::select! {
                () = shutdown.cancelled() => return Ok(()),
                () = tokio::time::sleep(policy.restart_backoff) => {},
            }
        } else {
            return Ok(());
        }
    }
    Ok(())
}

async fn generation<'a>(
    specs: &'a [Spec],
    policy: &ProcessConfig,
    shutdown: &CancellationToken,
    processes: &mut Vec<Process<'a>>,
) -> Result<()> {
    for spec in specs {
        if shutdown.is_cancelled() {
            return Ok(());
        }
        let process = launch(spec, policy.startup_timeout, shutdown).await?;
        processes.push(process);
    }
    let config = Configuration {
        peers: processes
            .iter()
            .map(|process| (process.spec.manifest.id.clone(), process.peer.clone()))
            .collect::<BTreeMap<_, _>>(),
    };
    for process in processes.iter() {
        tokio::select! {
            biased;
            () = shutdown.cancelled() => return Ok(()),
            result = timeout(policy.startup_timeout, start(process, &config, policy.startup_timeout)) => {
                result.map_err(|_| format!("start module {}: startup timed out", process.spec.manifest.id))??;
            }
        }
        tracing::info!(module = %process.spec.manifest.id, version = %process.spec.manifest.version, "module ready");
    }
    watch_group(processes, policy.health_interval, shutdown).await
}

async fn launch<'a>(
    spec: &'a Spec,
    startup_timeout: Duration,
    shutdown: &CancellationToken,
) -> Result<Process<'a>> {
    prep_directory(&spec.directory).await?;
    let mut random = [0_u8; 32];
    SystemRandom::new()
        .fill(&mut random)
        .map_err(|_| "cannot generate module token")?;
    let mut token = String::with_capacity(random.len() * 2);
    for byte in random {
        write!(token, "{byte:02x}")?;
    }
    let mut launch = command(&spec.executable, &spec.arguments);
    #[cfg(unix)]
    launch.process_group(0);
    #[cfg(windows)]
    launch.creation_flags(windows_sys::Win32::System::Threading::CREATE_NEW_PROCESS_GROUP);
    let mut child = launch
        .current_dir(&spec.directory)
        .env("WAF_MODULE_TOKEN", &token)
        .env("WAF_MODULE_DIR", &spec.directory)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .map_err(|error| format!("launch module {}: {error}", spec.manifest.id))?;
    let stdout = child
        .stdout
        .take()
        .ok_or("module bootstrap pipe unavailable")?;
    let mut stdout = BufReader::new(stdout);
    let result: Result<Bootstrap> = tokio::select! {
        biased;
        () = shutdown.cancelled() => Err("module launch canceled".into()),
        result = timeout(startup_timeout, bootstrap(&mut stdout)) => match result {
            Ok(result) => result,
            Err(_) => Err("bootstrap timed out".into()),
        },
    };
    let connection = result.and_then(|boot| {
        if boot.id != spec.manifest.id
            || boot.protocol != PROTOCOL_VERSION
            || local_address(&boot.address).is_none()
        {
            return Err("invalid module bootstrap identity, protocol, or endpoint".into());
        }
        let peer = Peer {
            manifest: spec.manifest.clone(),
            address: boot.address,
            token,
        };
        let client = Client::dial(&peer)?;
        Ok((peer, client))
    });
    let (peer, client) = match connection {
        Ok(connection) => connection,
        Err(error) => {
            if let Err(kill) = terminate(&mut child, startup_timeout).await {
                return Err(UnreapedModule(format!(
                    "bootstrap module {}: {error}; cleanup failed: {kill}",
                    spec.manifest.id
                ))
                .into());
            }
            return Err(format!("bootstrap module {}: {error}", spec.manifest.id).into());
        }
    };
    let stdout = tokio::spawn(async move {
        let _ = tokio::io::copy(&mut stdout, &mut tokio::io::sink()).await;
    });
    Ok(Process {
        spec,
        child,
        stdout,
        peer,
        client,
    })
}

async fn prep_directory(path: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        let mut options = tokio::fs::DirBuilder::new();
        options.recursive(true).mode(0o700).create(path).await
    }
    #[cfg(not(unix))]
    tokio::fs::create_dir_all(path).await
}

async fn bootstrap(stdout: &mut BufReader<tokio::process::ChildStdout>) -> Result<Bootstrap> {
    let mut line = Vec::new();
    stdout
        .take(MAX_BOOTSTRAP_BYTES as u64 + 1)
        .read_until(b'\n', &mut line)
        .await?;
    if line.len() > MAX_BOOTSTRAP_BYTES || line.last() != Some(&b'\n') {
        return Err("expected a single bounded bootstrap line".into());
    }
    let value =
        serde_json::from_slice::<serde_json::Value>(&line).map_err(|_| "invalid bootstrap JSON")?;
    serde_json::from_value(value).map_err(|_| "invalid bootstrap JSON".into())
}

async fn start(process: &Process<'_>, config: &Configuration, deadline: Duration) -> Result<()> {
    let id = &process.spec.manifest.id;
    process
        .client
        .call_with_timeout::<_, Value>("runtime.configure", config, deadline)
        .await
        .map_err(|error| format!("configure module {id}: {}", error.code()))?;
    process
        .client
        .call_with_timeout::<_, Value>("runtime.start", (), deadline)
        .await
        .map_err(|error| format!("start module {id}: {}", error.code()))?;
    check_ready(&process.client, process.spec, deadline).await
}

async fn check_ready(client: &Client, spec: &Spec, deadline: Duration) -> Result<()> {
    let status: ModuleStatus = client
        .call_with_timeout("runtime.status", (), deadline)
        .await
        .map_err(|error| {
            format!(
                "module {} status unavailable: {}",
                spec.manifest.id,
                error.code()
            )
        })?;
    if status.manifest != spec.manifest || !status.ready {
        return Err(format!(
            "module {} is not ready or changed its manifest",
            spec.manifest.id
        )
        .into());
    }
    Ok(())
}

async fn watch_group(
    processes: &mut [Process<'_>],
    interval: Duration,
    shutdown: &CancellationToken,
) -> Result<()> {
    let mut exits = FuturesUnordered::new();
    let mut clients = Vec::with_capacity(processes.len());
    for process in processes {
        let (child, spec) = (&mut process.child, process.spec);
        clients.push((&process.client, spec));
        exits.push(async move {
            let result = child.wait().await;
            (spec.manifest.id.as_str(), result)
        });
    }
    let health = async {
        let mut ticks = interval_at(Instant::now() + interval, interval);
        ticks.set_missed_tick_behavior(MissedTickBehavior::Delay);
        loop {
            ticks.tick().await;
            stream::iter(
                clients
                    .iter()
                    .map(|&(client, spec)| check_ready(client, spec, interval)),
            )
            .buffer_unordered(16)
            .try_for_each(|()| async { Ok(()) })
            .await?;
        }
    };
    tokio::select! {
        biased;
        () = shutdown.cancelled() => Ok(()),
        exited = exits.next() => {
            let (id, status) = exited.ok_or("module group has no processes")?;
            Err(format!("module {id} exited: {}", status?).into())
        }
        result = health => result,
    }
}

async fn stop_group(processes: &mut [Process<'_>], deadline: Duration) -> Result<()> {
    let mut failure = None;
    for process in processes.iter_mut().rev() {
        let id = &process.spec.manifest.id;
        if !matches!(process.child.try_wait(), Ok(Some(_)))
            && let Err(error) = process
                .client
                .call_with_timeout::<_, Value>("runtime.stop", (), deadline)
                .await
        {
            tracing::warn!(module = %id, code = %error.code(), "module shutdown RPC failed");
        }
        if let Err(error) = terminate(&mut process.child, deadline).await {
            failure.get_or_insert_with(|| format!("cannot reap module {id}: {error}"));
        }
        process.stdout.abort();
    }
    match failure {
        Some(error) => Err(error.into()),
        None => Ok(()),
    }
}

async fn terminate(child: &mut Child, deadline: Duration) -> Result<()> {
    if child.try_wait()?.is_none() {
        child.start_kill()?;
        timeout(deadline, child.wait()).await??;
    }
    Ok(())
}
