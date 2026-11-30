use std::{
    io,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
};

use axum::body::{Body, Bytes};
use futures_util::{StreamExt, TryStreamExt, stream};
use tokio::io::BufReader;
use tokio::{
    io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt},
    sync::Mutex,
};

struct SharedBudget {
    limit: u64,
    used: AtomicU64,
}

#[derive(Clone)]
pub(crate) struct Budget {
    shared: Arc<SharedBudget>,
}

impl Budget {
    pub(crate) fn new(limit: u64) -> Self {
        Self {
            shared: Arc::new(SharedBudget {
                limit,
                used: AtomicU64::new(0),
            }),
        }
    }

    fn lease(&self) -> Lease {
        Lease {
            shared: self.shared.clone(),
            reserved: 0,
        }
    }
}

struct Lease {
    shared: Arc<SharedBudget>,
    reserved: u64,
}

impl Lease {
    fn grow(&mut self, bytes: usize) -> bool {
        let Ok(bytes) = u64::try_from(bytes) else {
            return false;
        };
        let Some(next_reserved) = self.reserved.checked_add(bytes) else {
            return false;
        };
        let mut used = self.shared.used.load(Ordering::Acquire);
        loop {
            let Some(next_used) = used.checked_add(bytes) else {
                return false;
            };
            if next_used > self.shared.limit {
                return false;
            }
            match self.shared.used.compare_exchange_weak(
                used,
                next_used,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => {
                    self.reserved = next_reserved;
                    return true;
                }
                Err(current) => used = current,
            }
        }
    }
}

impl Drop for Lease {
    fn drop(&mut self) {
        self.shared.used.fetch_sub(self.reserved, Ordering::AcqRel);
    }
}

pub(crate) struct Spool {
    file: tokio::fs::File,
    lease: Lease,
}

pub(crate) type SharedSpool = Arc<Mutex<Spool>>;

#[derive(Clone, Copy)]
pub(crate) enum ContentEncoding {
    Gzip,
    Deflate,
    Brotli,
    Zstd,
}

impl ContentEncoding {
    pub(crate) fn parse(value: &str) -> Option<Self> {
        if value.eq_ignore_ascii_case("gzip") || value.eq_ignore_ascii_case("x-gzip") {
            Some(Self::Gzip)
        } else if value.eq_ignore_ascii_case("deflate") {
            Some(Self::Deflate)
        } else if value.eq_ignore_ascii_case("br") {
            Some(Self::Brotli)
        } else if value.eq_ignore_ascii_case("zstd") {
            Some(Self::Zstd)
        } else {
            None
        }
    }

    pub(crate) fn decoder_memory_bytes(self) -> usize {
        match self {
            Self::Gzip | Self::Deflate => 64 * 1024,
            Self::Brotli => 16 * 1024 * 1024 + 64 * 1024,
            Self::Zstd => 8 * 1024 * 1024 + 64 * 1024,
        }
    }
}

pub(crate) fn writer(
    body: Body,
    budget: &Budget,
) -> io::Result<(Body, SharedSpool, Arc<AtomicBool>)> {
    let file = tempfile::tempfile()?;
    let spool = Arc::new(Mutex::new(Spool {
        file: tokio::fs::File::from_std(file),
        lease: budget.lease(),
    }));
    let quota_exceeded = Arc::new(AtomicBool::new(false));
    let stream = stream::unfold(
        (
            body.into_data_stream(),
            spool.clone(),
            quota_exceeded.clone(),
            false,
        ),
        |(mut input, spool, quota_exceeded, terminated)| async move {
            if terminated {
                return None;
            }
            let item = input.next().await?;
            let (result, terminated) = match item {
                Ok(bytes) => {
                    let mut state = spool.lock().await;
                    if !state.lease.grow(bytes.len()) {
                        quota_exceeded.store(true, Ordering::Release);
                        (
                            Err(io::Error::other("request spool capacity exhausted")),
                            true,
                        )
                    } else {
                        match state.file.write_all(&bytes).await {
                            Ok(()) => (Ok(bytes), false),
                            Err(error) => {
                                quota_exceeded.store(true, Ordering::Release);
                                (Err(error), true)
                            }
                        }
                    }
                }
                Err(error) => (Err(io::Error::other(error)), true),
            };
            Some((result, (input, spool, quota_exceeded, terminated)))
        },
    );
    Ok((Body::from_stream(stream), spool, quota_exceeded))
}

pub(crate) async fn reader(spool: SharedSpool) -> io::Result<Body> {
    spool.lock().await.file.seek(io::SeekFrom::Start(0)).await?;
    let stream = stream::unfold(Some(spool), |spool| async move {
        let spool = spool?;
        let mut buffer = vec![0; 64 * 1024];
        let result = {
            let mut state = spool.lock().await;
            state.file.read(&mut buffer).await.map(|read| {
                buffer.truncate(read);
                Bytes::from(buffer)
            })
        };
        match result {
            Ok(bytes) if bytes.is_empty() => None,
            Ok(bytes) => Some((Ok(bytes), Some(spool))),
            Err(error) => Some((Err(error), None)),
        }
    });
    Ok(Body::from_stream(stream))
}

pub(crate) async fn decode_body(
    body: Body,
    encoding: ContentEncoding,
    limit: usize,
) -> io::Result<Bytes> {
    let input = body.into_data_stream().map_err(io::Error::other);
    let reader = tokio_util::io::StreamReader::new(input);
    match encoding {
        ContentEncoding::Gzip => {
            let mut decoder =
                async_compression::tokio::bufread::GzipDecoder::new(BufReader::new(reader));
            decoder.multiple_members(true);
            read_decoded(&mut decoder, limit).await
        }
        ContentEncoding::Deflate => {
            let mut decoder =
                async_compression::tokio::bufread::ZlibDecoder::new(BufReader::new(reader));
            decoder.multiple_members(true);
            read_decoded(&mut decoder, limit).await
        }
        ContentEncoding::Brotli => {
            let mut decoder =
                async_compression::tokio::bufread::BrotliDecoder::new(BufReader::new(reader));
            decoder.multiple_members(true);
            read_decoded(&mut decoder, limit).await
        }
        ContentEncoding::Zstd => {
            let mut decoder = async_compression::tokio::bufread::ZstdDecoder::new_for_http(
                BufReader::new(reader),
            );
            decoder.multiple_members(true);
            read_decoded(&mut decoder, limit).await
        }
    }
}

async fn read_decoded<R>(reader: &mut R, limit: usize) -> io::Result<Bytes>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let mut decoded = bytes::BytesMut::with_capacity(limit);
    let mut chunk = [0; 64 * 1024];
    loop {
        let read = tokio::io::AsyncReadExt::read(reader, &mut chunk).await?;
        if read == 0 {
            return Ok(decoded.freeze());
        }
        if decoded
            .len()
            .checked_add(read)
            .is_none_or(|length| length > limit)
        {
            return Err(io::Error::new(
                io::ErrorKind::FileTooLarge,
                "decoded request body exceeds inspection limit",
            ));
        }
        decoded.extend_from_slice(&chunk[..read]);
    }
}
