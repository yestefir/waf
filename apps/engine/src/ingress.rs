use std::{
    error::Error,
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::Duration,
};

use axum::{
    Router,
    body::{Body, HttpBody},
    extract::ConnectInfo,
    response::Response,
    serve::Listener,
};
use futures_util::StreamExt;
use http_body_util::{BodyStream, StreamBody};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::{
    rt::{TokioExecutor, TokioIo, TokioTimer},
    server::conn::auto::Builder,
};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::watch,
    task::JoinSet,
    time::{Instant, Sleep, sleep, sleep_until, timeout},
};
use tokio_rustls::{TlsAcceptor, server::TlsStream};
use tokio_util::task::TaskTracker;
use tower::ServiceExt;

use crate::{
    config::{Config, Tls},
    upstream::duration,
};

#[derive(Clone, Copy)]
pub struct Peer(pub SocketAddr);

#[derive(Clone)]
pub struct ConnectionPolicy {
    header_timeout: Option<Duration>,
    idle_timeout: Option<Duration>,
    write_timeout: Option<Duration>,
    connection_permits: Arc<tokio::sync::Semaphore>,
    request_permits: Arc<tokio::sync::Semaphore>,
    max_header_bytes: u32,
}

impl ConnectionPolicy {
    pub fn new(
        cfg: &Config,
        read_header_timeout: Option<Duration>,
        idle_timeout: Option<Duration>,
    ) -> Self {
        let header_timeout =
            read_header_timeout.or_else(|| duration(cfg.timeouts.read_header_seconds));
        crate::proxy_metrics::configure_ingress(
            cfg.limits.max_concurrent_requests,
            cfg.limits.max_connections,
        );
        Self {
            header_timeout,
            idle_timeout: idle_timeout.or_else(|| duration(cfg.timeouts.idle_seconds)),
            write_timeout: duration(cfg.timeouts.write_seconds),
            connection_permits: Arc::new(tokio::sync::Semaphore::new(cfg.limits.max_connections)),
            request_permits: Arc::new(tokio::sync::Semaphore::new(
                cfg.limits.max_concurrent_requests,
            )),
            max_header_bytes: u32::try_from(cfg.limits.max_header_bytes).unwrap_or(u32::MAX),
        }
    }

    pub fn with_max_header_bytes(mut self, bytes: usize) -> Self {
        self.max_header_bytes = u32::try_from(bytes).unwrap_or(u32::MAX);
        self
    }
}

pub async fn serve(
    mut listener: impl Listener<Addr = SocketAddr>,
    app: Router,
    mut stop: watch::Receiver<bool>,
    policy: ConnectionPolicy,
) -> io::Result<()> {
    let mut builder = Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(policy.header_timeout);
    builder
        .http2()
        .max_header_list_size(policy.max_header_bytes);
    let builder = Arc::new(builder);
    let connections = TaskTracker::new();
    let connection_permits = policy.connection_permits.clone();
    let request_permits = policy.request_permits.clone();
    loop {
        let permit = tokio::select! {
            biased;
            _ = stop.wait_for(|stopping| *stopping) => break,
            permit = connection_permits.clone().acquire_owned() => {
                permit.map_err(io::Error::other)?
            }
        };
        let (io, peer) = tokio::select! {
            biased;
            _ = stop.wait_for(|stopping| *stopping) => break,
            accepted = listener.accept() => accepted,
        };
        let app = app.clone();
        let builder = builder.clone();
        let mut stop_connection = stop.clone();
        let (idle_tx, idle_rx) = watch::channel(None::<Instant>);
        if let Some(idle_timeout) = policy.idle_timeout {
            idle_tx.send_replace(Some(Instant::now() + idle_timeout));
        }
        let active_responses = Arc::new(tokio::sync::Mutex::new(0_usize));
        let idle_timeout = policy.idle_timeout;
        let request_permits = request_permits.clone();
        connections.spawn(async move {
            let _permit = permit;
            let _connection_metrics = crate::proxy_metrics::ConnectionGuard::opened();
            let handler = service_fn(move |request: hyper::Request<Incoming>| {
                let is_head = request.method().as_str() == "HEAD";
                let request_permits = request_permits.clone();
                let mut request = request.map(Body::new);
                request.extensions_mut().insert(ConnectInfo(Peer(peer)));
                let app = app.clone();
                let idle_tx = idle_tx.clone();
                let active_responses = active_responses.clone();
                async move {
                    let request_started = tokio::time::Instant::now();
                    let request_metrics = crate::proxy_metrics::request_started();
                    let Ok(permit) = request_permits.try_acquire_owned() else {
                        crate::proxy_metrics::request_admission_rejected();
                        let mut response =
                            Response::new(Body::from("request capacity exhausted\n"));
                        *response.status_mut() = http::StatusCode::SERVICE_UNAVAILABLE;
                        response.headers_mut().insert(
                            http::header::RETRY_AFTER,
                            http::HeaderValue::from_static("1"),
                        );
                        request_metrics
                            .finish(response.status().as_u16(), request_started.elapsed());
                        return Ok::<_, std::convert::Infallible>(response);
                    };
                    let permit = Arc::new(permit);
                    if idle_timeout.is_some() {
                        *active_responses.lock().await += 1;
                        idle_tx.send_replace(None);
                    }
                    let response = app.oneshot(request).await?;
                    request_metrics.finish(response.status().as_u16(), request_started.elapsed());
                    if is_head || response.body().size_hint().exact() == Some(0) {
                        if let Some(idle_timeout) = idle_timeout {
                            mark_response_complete(&active_responses, &idle_tx, idle_timeout).await;
                        }
                        return Ok(response);
                    }
                    let response = {
                        let (parts, body) = response.into_parts();
                        let frames = BodyStream::new(body);
                        let tracked = futures_util::stream::unfold(
                            (frames, active_responses, idle_tx, idle_timeout, permit),
                            |(mut frames, active, idle_tx, idle_timeout, permit)| async move {
                                match frames.next().await {
                                    Some(frame) => Some((
                                        frame,
                                        (frames, active, idle_tx, idle_timeout, permit),
                                    )),
                                    None => {
                                        if let Some(idle_timeout) = idle_timeout {
                                            mark_response_complete(&active, &idle_tx, idle_timeout)
                                                .await;
                                        }
                                        drop(permit);
                                        None
                                    }
                                }
                            },
                        );
                        Response::from_parts(parts, Body::new(StreamBody::new(tracked)))
                    };
                    Ok(response)
                }
            });
            let connection = builder.serve_connection_with_upgrades(
                TokioIo::new(WriteDeadline::new(io, policy.write_timeout)),
                handler,
            );
            tokio::pin!(connection);
            let idle = wait_for_idle(idle_rx);
            tokio::pin!(idle);
            let result = tokio::select! {
                result = &mut connection => result,
                () = &mut idle, if policy.idle_timeout.is_some() => return,
                () = async { let _ = stop_connection.wait_for(|stopping| *stopping).await; } => {
                    connection.as_mut().graceful_shutdown();
                    connection.await
                }
            };
            if let Err(err) = result {
                tracing::debug!(error = %err, "ingress connection closed");
            }
        });
    }
    drop(listener);
    connections.close();
    connections.wait().await;
    Ok(())
}

async fn mark_response_complete(
    active: &tokio::sync::Mutex<usize>,
    idle_tx: &watch::Sender<Option<Instant>>,
    idle_timeout: Duration,
) {
    let mut active = active.lock().await;
    *active -= 1;
    if *active == 0 {
        idle_tx.send_replace(Some(Instant::now() + idle_timeout));
    }
}

async fn wait_for_idle(mut idle: watch::Receiver<Option<Instant>>) {
    loop {
        let deadline = *idle.borrow_and_update();
        if let Some(deadline) = deadline {
            tokio::select! {
                _ = sleep_until(deadline) => return,
                changed = idle.changed() => if changed.is_err() { return; },
            }
        } else if idle.changed().await.is_err() {
            return;
        }
    }
}

struct WriteDeadline<I> {
    io: I,
    limit: Option<Duration>,
    timer: Option<Pin<Box<Sleep>>>,
}

impl<I> WriteDeadline<I> {
    fn new(io: I, limit: Option<Duration>) -> Self {
        Self {
            io,
            limit,
            timer: None,
        }
    }

    fn poll_progress<T>(
        &mut self,
        cx: &mut Context<'_>,
        result: Poll<io::Result<T>>,
    ) -> Poll<io::Result<T>> {
        if result.is_ready() {
            self.timer = None;
            return result;
        }
        if let Some(limit) = self.limit
            && self
                .timer
                .get_or_insert_with(|| Box::pin(sleep(limit)))
                .as_mut()
                .poll(cx)
                .is_ready()
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "client write stalled",
            )));
        }
        Poll::Pending
    }
}

impl<I: AsyncRead + Unpin> AsyncRead for WriteDeadline<I> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl<I: AsyncWrite + Unpin> AsyncWrite for WriteDeadline<I> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.io).poll_write(cx, buf);
        self.poll_progress(cx, result)
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.io).poll_write_vectored(cx, bufs);
        self.poll_progress(cx, result)
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.io).poll_flush(cx);
        self.poll_progress(cx, result)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.io).poll_shutdown(cx);
        self.poll_progress(cx, result)
    }
}

pub fn load_tls(settings: &Tls) -> Result<Option<TlsAcceptor>, Box<dyn Error>> {
    if !settings.enabled {
        return Ok(None);
    }
    let certificates =
        CertificateDer::pem_file_iter(&settings.cert_file)?.collect::<Result<Vec<_>, _>>()?;
    let key = PrivateKeyDer::from_pem_file(&settings.key_file)?;
    let mut config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()?
    .with_no_client_auth()
    .with_single_cert(certificates, key)?;
    config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Ok(Some(TlsAcceptor::from(Arc::new(config))))
}

pub struct TlsListener {
    tcp: TcpListener,
    acceptor: TlsAcceptor,
    deadline: Duration,
    handshakes: JoinSet<Option<(TlsStream<TcpStream>, SocketAddr)>>,
}

impl TlsListener {
    pub fn new(tcp: TcpListener, acceptor: TlsAcceptor, deadline: Duration) -> Self {
        Self {
            tcp,
            acceptor,
            deadline,
            handshakes: JoinSet::new(),
        }
    }
}

impl Listener for TlsListener {
    type Io = TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, Self::Addr) {
        loop {
            tokio::select! {
                (socket, peer) = Listener::accept(&mut self.tcp), if self.handshakes.len() < 256 => {
                    let acceptor = self.acceptor.clone();
                    let deadline = self.deadline;
                    self.handshakes.spawn(async move {
                        timeout(deadline, acceptor.accept(socket)).await.ok()?.ok().map(|io| (io, peer))
                    });
                }
                Some(result) = self.handshakes.join_next(), if !self.handshakes.is_empty() => {
                    if let Ok(Some(connection)) = result {
                        return connection;
                    }
                }
            }
        }
    }

    fn local_addr(&self) -> io::Result<Self::Addr> {
        self.tcp.local_addr()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn blocked_client_write_times_out() {
        let (writer, _reader) = tokio::io::duplex(1);
        let mut writer = WriteDeadline::new(writer, Some(Duration::from_millis(20)));
        writer.write_all(b"a").await.unwrap();
        let error = writer.write_all(b"b").await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }
}
