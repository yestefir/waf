use std::{
    collections::{HashMap, HashSet},
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use axum::body::{Body, Bytes};
use futures_util::{StreamExt, stream};
use reqwest::{Client, RequestBuilder, Response, Url};
use tokio::{
    sync::{OwnedSemaphorePermit, Semaphore, TryAcquireError, oneshot},
    time::{Instant, sleep_until},
};

use crate::config::Config;

pub struct Upstreams {
    pub client: Client,
    limits: HashMap<url::Origin, Arc<Semaphore>>,
    standard: Option<Duration>,
    upload: Option<Duration>,
}

impl Upstreams {
    pub fn new(cfg: &Config) -> Result<Self, reqwest::Error> {
        Self::new_with_timeouts(cfg, None, None)
    }

    pub fn new_with_timeouts(
        cfg: &Config,
        response_header_timeout: Option<Duration>,
        upload_timeout: Option<Duration>,
    ) -> Result<Self, reqwest::Error> {
        let pool = &cfg.upstream_pool;
        let origins = cfg
            .sites
            .iter()
            .flat_map(|site| std::iter::once(&site.upstream).chain(&site.ws_upstream))
            .map(|upstream| {
                Url::parse(upstream)
                    .expect("validated upstream URL")
                    .origin()
            })
            .collect::<HashSet<_>>();
        let idle_per_origin = pool
            .max_idle_conns_per_host
            .min(pool.max_idle_conns / origins.len().max(1));
        let client = Client::builder()
            .no_proxy()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(pool.dial_timeout_seconds))
            .pool_max_idle_per_host(idle_per_origin)
            .pool_idle_timeout(duration(
                pool.idle_conn_seconds.unwrap_or(cfg.timeouts.idle_seconds),
            ))
            .tcp_keepalive(Duration::from_secs(30))
            .build()?;
        let limits = origins
            .into_iter()
            .filter(|_| pool.max_in_flight_per_origin > 0)
            .map(|origin| {
                (
                    origin,
                    Arc::new(Semaphore::new(pool.max_in_flight_per_origin)),
                )
            })
            .collect();
        Ok(Self {
            client,
            limits,
            standard: response_header_timeout.or_else(|| {
                duration(
                    pool.response_header_seconds
                        .unwrap_or(cfg.timeouts.upstream_seconds),
                )
            }),
            upload: upload_timeout.or_else(|| duration(cfg.timeouts.upload_seconds)),
        })
    }

    pub fn acquire(&self, url: &Url) -> Result<Option<OwnedSemaphorePermit>, TryAcquireError> {
        self.limits
            .get(&url.origin())
            .map(|limit| limit.clone().try_acquire_owned())
            .transpose()
    }

    pub fn header_timeout(&self, upload: bool) -> Option<Duration> {
        if upload { self.upload } else { self.standard }
    }
}

pub fn duration(seconds: u64) -> Option<Duration> {
    (seconds > 0).then(|| Duration::from_secs(seconds))
}

#[derive(Debug)]
pub enum SendError {
    ClientTimeout,
    Body,
    HeaderTimeout,
    Upstream(reqwest::Error),
}

pub struct SentResponse {
    pub response: Response,
    pub body_complete: bool,
}

pub fn request_body(
    body: Body,
    length: Option<u64>,
) -> (reqwest::Body, Option<oneshot::Receiver<Result<(), ()>>>) {
    if length == Some(0) {
        return (reqwest::Body::from(Bytes::new()), None);
    }
    if let Some(length) = length {
        let (done, complete) = oneshot::channel();
        let mut done = Some(done);
        let mut remaining = length;
        let stream = body.into_data_stream().map(move |item| {
            let result = match &item {
                Ok(bytes) => {
                    remaining = remaining.saturating_sub(bytes.len() as u64);
                    (remaining == 0).then_some(Ok(()))
                }
                Err(_) => Some(Err(())),
            };
            if let Some(result) = result
                && let Some(done) = done.take()
            {
                let _ = done.send(result);
            }
            item
        });
        return (reqwest::Body::wrap_stream(stream), Some(complete));
    }
    let (done, complete) = oneshot::channel();
    let stream = stream::unfold(
        (body.into_data_stream(), Some(done)),
        |(mut input, mut done)| async move {
            match input.next().await {
                Some(item) => {
                    if item.is_err()
                        && let Some(done) = done.take()
                    {
                        let _ = done.send(Err(()));
                    }
                    Some((item, (input, done)))
                }
                None => {
                    if let Some(done) = done.take() {
                        let _ = done.send(Ok(()));
                    }
                    None
                }
            }
        },
    );
    (reqwest::Body::wrap_stream(stream), Some(complete))
}

pub fn limit_request_body(body: Body, limit: u64) -> (Body, Arc<AtomicBool>) {
    let exceeded = Arc::new(AtomicBool::new(false));
    let signal = exceeded.clone();
    let stream = stream::unfold(
        (body.into_data_stream(), 0_u64, signal),
        move |(mut input, received, signal)| async move {
            let item = input.next().await?;
            match item {
                Ok(bytes) => {
                    let next = received.saturating_add(bytes.len() as u64);
                    if next > limit {
                        signal.store(true, Ordering::Release);
                        Some((
                            Err(io::Error::other("request body too large")),
                            (input, next, signal),
                        ))
                    } else {
                        Some((Ok(bytes), (input, next, signal)))
                    }
                }
                Err(error) => Some((Err(io::Error::other(error)), (input, received, signal))),
            }
        },
    );
    (Body::from_stream(stream), exceeded)
}

pub async fn buffer_body_prefix(
    body: Body,
    limit: usize,
) -> Result<(Bytes, Body, bool), io::Error> {
    // The replay below polls this stream again after it may already have ended.
    let mut input = body.into_data_stream().fuse();
    let probe_limit = limit.saturating_add(1);
    let mut prefix = Vec::with_capacity(probe_limit);
    let mut tail = None;
    let mut exceeded = false;

    while prefix.len() < probe_limit {
        let Some(item) = input.next().await else {
            break;
        };
        let bytes = item.map_err(io::Error::other)?;
        let needed = probe_limit - prefix.len();
        if bytes.len() > needed {
            prefix.extend_from_slice(&bytes[..needed]);
            tail = Some(bytes.slice(needed..));
            exceeded = true;
            break;
        }
        prefix.extend_from_slice(&bytes);
        if prefix.len() > limit {
            exceeded = true;
            break;
        }
    }

    let prefix = Bytes::from(prefix);
    let continuation = stream::iter(tail.into_iter().map(Ok::<Bytes, io::Error>))
        .chain(input.map(|item| item.map_err(io::Error::other)));
    let replay = stream::iter(std::iter::once(Ok(prefix.clone()))).chain(continuation);
    Ok((prefix, Body::from_stream(replay), exceeded))
}

pub async fn send(
    request: RequestBuilder,
    complete: Option<oneshot::Receiver<Result<(), ()>>>,
    read_deadline: Option<Instant>,
    header_timeout: Option<Duration>,
) -> Result<SentResponse, SendError> {
    let sending = request.send();
    tokio::pin!(sending);
    let mut body_complete = complete.is_none();
    if let Some(mut complete) = complete {
        let deadline = async {
            match read_deadline {
                Some(at) => sleep_until(at).await,
                None => std::future::pending().await,
            }
        };
        tokio::select! {
            biased;
            result = &mut complete => {
                match result {
                    Ok(Ok(())) => body_complete = true,
                    Ok(Err(())) => return Err(SendError::Body),
                    Err(_) => {}
                }
            }
            result = &mut sending => {
                return result
                    .map(|response| SentResponse { response, body_complete })
                    .map_err(SendError::Upstream);
            }
            () = deadline => return Err(SendError::ClientTimeout),
        }
    }
    let now = Instant::now();
    let header_deadline = header_timeout.map(|limit| now + limit);
    let (deadline, timeout_error) = match (read_deadline, header_deadline) {
        (Some(read), Some(header)) if read <= header => (Some(read), SendError::ClientTimeout),
        (_, Some(header)) => (Some(header), SendError::HeaderTimeout),
        (Some(read), None) => (Some(read), SendError::ClientTimeout),
        (None, None) => (None, SendError::HeaderTimeout),
    };
    let result = match deadline {
        Some(deadline) => tokio::time::timeout_at(deadline, sending)
            .await
            .map_err(|_| timeout_error)?,
        None => sending.await,
    };
    result
        .map(|response| SentResponse {
            response,
            body_complete,
        })
        .map_err(SendError::Upstream)
}

#[cfg(test)]
mod body_prefix_tests {
    use super::*;

    /// The proxy wraps every request body in `limit_request_body`, whose stream
    /// panics when polled again after it has ended.
    #[tokio::test]
    async fn replaying_a_fully_buffered_body_does_not_poll_the_ended_stream() {
        for (size, limit) in [(0, 4096), (1, 4096), (4096, 4096), (4097, 4096), (9000, 4)] {
            let payload = vec![b'a'; size];
            let (body, _) = limit_request_body(Body::from(payload.clone()), 1 << 20);
            let (prefix, replay, exceeded) = buffer_body_prefix(body, limit).await.unwrap();
            assert_eq!(exceeded, size > limit, "size={size} limit={limit}");
            assert_eq!(prefix.len(), size.min(limit + 1));
            // The proxy probes the same body more than once before forwarding it.
            let (_, replay, _) = buffer_body_prefix(replay, limit).await.unwrap();
            let forwarded = axum::body::to_bytes(replay, usize::MAX).await.unwrap();
            assert_eq!(forwarded.as_ref(), payload, "size={size} limit={limit}");
        }
    }
}
