use std::future::{Future, ready};
use std::io::{Cursor, Read};

use axum::body::{Body, Bytes};
use bytes::{Buf, BytesMut};
use futures_util::{StreamExt, stream};
use tokio::sync::mpsc;
use tokio_util::sync::CancellationToken;

use crate::rules::MAX_RULE_PATTERN_BYTES;

mod archive;
use archive::*;
pub use archive::{is_zip_candidate, zip_members};
mod streaming;
pub use streaming::{
    channel, inspect_buffered_multipart, inspect_stream, inspect_stream_async,
    inspect_stream_async_with_length, inspect_stream_async_with_length_and_sample_limit,
    multipart_boundary, sniff_multipart_boundary,
};
mod mime_header;
mod multipart;
use mime_header::*;

pub const MIN_STREAM_SAMPLE_BYTES: usize = 32 * 1024;
const STEP: usize = MIN_STREAM_SAMPLE_BYTES;
const HEADER_LIMIT: usize = 64 * 1024;
const MAX_PART_HEADERS: usize = 10_000;
const WINDOW: usize = 256 * 1024;
pub const REQUEST_BODY_DECODE_EXPANSION: usize = 5;
pub const MAX_REQUEST_BODY_OVERLAP: usize = MAX_RULE_PATTERN_BYTES * REQUEST_BODY_DECODE_EXPANSION;
const OVERLAP: usize = MAX_REQUEST_BODY_OVERLAP;
pub const MAX_ARCHIVE_INPUT_BYTES: usize = 8 * 1024 * 1024;
const MAX_ARCHIVE_ENTRIES: usize = 128;
const MAX_ARCHIVE_ENTRY_BYTES: usize = 1024 * 1024;
pub const MAX_ARCHIVE_EXPANDED_BYTES: usize = 4 * 1024 * 1024;
const MAX_ARCHIVE_RATIO: u64 = 100;
const MAX_NESTED_MULTIPART_DEPTH: usize = 2;
const MAX_MULTIPART_PARTS: usize = 128;
const MAX_NESTED_MULTIPART_BYTES: usize = 8 * 1024 * 1024;
pub const MULTIPART_MEMORY_FACTOR: usize = MAX_NESTED_MULTIPART_DEPTH + 2;

#[derive(Debug)]
pub enum ArchiveError {
    Invalid,
    Unsupported,
    Limit,
}

pub struct ArchiveMember {
    pub name: String,
    pub content: Bytes,
    pub unsafe_entry: bool,
}

#[derive(Debug)]
pub enum Failure<E> {
    Invalid,
    UnsafeXml,
    Blocked(E),
}

enum Scanner {
    Text(Window),
    Multipart(Box<Multipart>),
}

struct Window {
    data: Vec<u8>,
    new_data: bool,
    limit: usize,
    overlap: usize,
}

struct Multipart {
    buffer: BytesMut,
    boundary: Vec<u8>,
    lf_boundary: Vec<u8>,
    newline: Vec<u8>,
    first: Vec<u8>,
    first_pending: bool,
    state: PartState,
    text: Option<TextPart>,
    full_window_limit: Option<usize>,
    file_data: Option<BytesMut>,
    nested_boundary: Option<String>,
    part_quoted: bool,
    max_parts: usize,
    part_count: usize,
    archive_candidates: Vec<Bytes>,
    nested_candidates: Vec<(Bytes, String)>,
}

#[derive(Default)]
struct TextPart {
    window: Window,
    quoted: Option<BytesMut>,
    structured: Option<(BytesMut, &'static str)>,
}

enum PartState {
    Preamble,
    Boundary,
    Headers,
    Data,
    End,
}

enum Boundary {
    More,
    Invalid,
    Part(usize, bool),
    End,
}

#[cfg(test)]
mod tests;
