use super::*;

pub(super) async fn serve_http(
    listener: TcpListener,
    app: Router,
    tls: Option<tokio_rustls::TlsAcceptor>,
    shutdown: CancellationToken,
) -> Result<(), std::io::Error> {
    let mut connections = tokio::task::JoinSet::new();
    loop {
        while connections.try_join_next().is_some() {}
        tokio::select! {
            biased;
            () = shutdown.cancelled() => break,
            accepted = listener.accept() => {
                let (stream, _) = accepted?;
                if connections.len() >= MAX_HTTP_CONNECTIONS {
                    drop(stream);
                    continue;
                }
                let app = app.clone();
                let tls = tls.clone();
                let connection_shutdown = shutdown.clone();
                connections.spawn(async move {
                    if let Some(tls) = tls {
                        if let Ok(Ok(stream)) =
                            tokio::time::timeout(Duration::from_secs(5), tls.accept(stream)).await
                        {
                            let http2 = stream.get_ref().1.alpn_protocol() == Some(b"h2");
                            serve_connection(stream, app, connection_shutdown, http2).await;
                        }
                    } else {
                        serve_connection(stream, app, connection_shutdown, false).await;
                    }
                });
            }
            Some(_) = connections.join_next(), if !connections.is_empty() => {}
        }
    }
    while connections.join_next().await.is_some() {}
    Ok(())
}

pub(super) async fn serve_connection<I>(
    io: I,
    app: Router,
    shutdown: CancellationToken,
    http2: bool,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    use hyper_util::{
        rt::{TokioExecutor, TokioIo, TokioTimer},
        service::TowerToHyperService,
    };
    use tower::ServiceExt;
    let write_deadline = Arc::new(std::sync::Mutex::new(None));
    let request_write_deadline = write_deadline.clone();
    let service = tower::service_fn(move |request: Request<hyper::body::Incoming>| {
        if let Ok(mut deadline) = request_write_deadline.lock() {
            *deadline = Some(tokio::time::Instant::now() + Duration::from_secs(65));
        }
        let (parts, body) = request.map(Body::new).into_parts();
        let body = if http2 {
            request_body_with_deadline(body, Duration::from_secs(10))
        } else {
            body
        };
        app.clone().oneshot(Request::from_parts(parts, body))
    });
    let service = TowerToHyperService::new(service);
    let mut builder = hyper_util::server::conn::auto::Builder::new(TokioExecutor::new());
    builder
        .http1()
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(5))
        .max_buf_size(16 * 1024);
    let mut connection = Box::pin(builder.serve_connection_with_upgrades(
        TokioIo::new(TimeoutIo::new(
            io,
            Duration::from_secs(10),
            Duration::from_secs(30),
            !http2,
            write_deadline,
        )),
        service,
    ));
    tokio::select! {
        () = shutdown.cancelled() => {
            connection.as_mut().graceful_shutdown();
            let _ = connection.await;
        }
        _ = &mut connection => {}
    }
}

pub(super) fn request_body_with_deadline(body: Body, timeout: Duration) -> Body {
    let deadline = tokio::time::Instant::now() + timeout;
    let input = body
        .into_data_stream()
        .map(|item| item.map_err(std::io::Error::other));
    Body::from_stream(stream::unfold(
        (input, deadline, false),
        |(mut input, deadline, stopped)| async move {
            if stopped {
                return None;
            }
            let (item, stopped) = tokio::select! {
                biased;
                () = tokio::time::sleep_until(deadline) => (
                    Some(Err(std::io::Error::new(
                        std::io::ErrorKind::TimedOut,
                        "REST API request body timeout",
                    ))),
                    true,
                ),
                item = input.next() => (item, false),
            };
            item.map(|item| (item, (input, deadline, stopped)))
        },
    ))
}

impl<T> TimeoutIo<T> {
    pub(super) fn new(
        inner: T,
        read_timeout: Duration,
        idle_timeout: Duration,
        absolute_read_timeout: bool,
        write_deadline_state: Arc<std::sync::Mutex<Option<tokio::time::Instant>>>,
    ) -> Self {
        let now = tokio::time::Instant::now();
        Self {
            inner,
            read_timeout,
            idle_timeout,
            absolute_read_timeout,
            request_read_started: absolute_read_timeout,
            write_deadline_state,
            applied_write_deadline: None,
            read_deadline: Box::pin(tokio::time::sleep_until(
                now + if absolute_read_timeout {
                    read_timeout
                } else {
                    idle_timeout
                },
            )),
            write_deadline: None,
        }
    }

    pub(super) fn refresh_write_deadline(&mut self) {
        let deadline = self
            .write_deadline_state
            .lock()
            .ok()
            .and_then(|deadline| *deadline);
        if deadline != self.applied_write_deadline {
            self.applied_write_deadline = deadline;
            self.write_deadline =
                deadline.map(|deadline| Box::pin(tokio::time::sleep_until(deadline)));
        }
    }
}

impl<T: AsyncRead + Unpin> AsyncRead for TimeoutIo<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        if self.read_deadline.as_mut().poll(context).is_ready() {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "REST API read timeout",
            )));
        }
        if self.absolute_read_timeout && !self.request_read_started {
            self.request_read_started = true;
            let deadline = tokio::time::Instant::now() + self.read_timeout;
            self.read_deadline.as_mut().reset(deadline);
        }
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(context, buffer);
        if !self.absolute_read_timeout
            && matches!(&result, Poll::Ready(Ok(())) if buffer.filled().len() > before)
        {
            let deadline = tokio::time::Instant::now() + self.idle_timeout;
            self.read_deadline.as_mut().reset(deadline);
        }
        result
    }
}

impl<T: AsyncWrite + Unpin> AsyncWrite for TimeoutIo<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.refresh_write_deadline();
        if self
            .write_deadline
            .as_mut()
            .is_some_and(|deadline| deadline.as_mut().poll(context).is_ready())
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "REST API write timeout",
            )));
        }
        Pin::new(&mut self.inner).poll_write(context, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.refresh_write_deadline();
        if self
            .write_deadline
            .as_mut()
            .is_some_and(|deadline| deadline.as_mut().poll(context).is_ready())
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "REST API write timeout",
            )));
        }
        let result = Pin::new(&mut self.inner).poll_flush(context);
        if matches!(result, Poll::Ready(Ok(()))) {
            if self.absolute_read_timeout {
                self.request_read_started = false;
            }
            let deadline = tokio::time::Instant::now() + self.idle_timeout;
            self.read_deadline.as_mut().reset(deadline);
        }
        result
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        self.refresh_write_deadline();
        if self
            .write_deadline
            .as_mut()
            .is_some_and(|deadline| deadline.as_mut().poll(context).is_ready())
        {
            return Poll::Ready(Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "REST API write timeout",
            )));
        }
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}
