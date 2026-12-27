//! What was seen: a summary of every request in memory, and heads and bodies in files without a name.

use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use serde::Serialize;
use tokio::sync::watch;

use crate::head::{Fields, Head};

const SEGMENT: u64 = 64 * 1024 * 1024;

#[derive(Debug, Clone)]
pub struct Limits {
    /// Kept of one body, in bytes.
    pub body: u64,
    /// Kept of everything, in bytes.
    pub total: u64,
    pub requests: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            body: 32 * 1024 * 1024,
            total: 2 * 1024 * 1024 * 1024,
            requests: 100_000,
        }
    }
}

#[derive(Debug, Clone, Copy)]
struct Piece {
    segment: u32,
    offset: u32,
    length: u32,
}

/// A place in storage. `length` counts what went by, `kept` what can be read back.
#[derive(Debug, Clone, Default)]
pub struct Stored {
    pieces: Vec<Piece>,
    pub length: u64,
    pub kept: u64,
}

impl Stored {
    pub fn is_cut(&self) -> bool {
        self.kept < self.length
    }
}

#[derive(Debug, thiserror::Error)]
pub enum ReadError {
    #[error("not kept any more")]
    Gone,
    #[error("could not read the storage: {0}")]
    Storage(#[from] io::Error),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Client,
    Repeat,
    File,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Http,
    WebSocket,
    Tunnel,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum Version {
    #[serde(rename = "HTTP/1.0")]
    Http10,
    #[serde(rename = "HTTP/1.1")]
    Http11,
    #[serde(rename = "HTTP/2")]
    Http2,
}

impl Version {
    pub fn text(self) -> &'static str {
        match self {
            Self::Http10 => "HTTP/1.0",
            Self::Http11 => "HTTP/1.1",
            Self::Http2 => "HTTP/2",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(tag = "is", content = "why", rename_all = "lowercase")]
pub enum State {
    Active,
    /// Waits for a person, before the request or before the answer goes on.
    Held(Side),
    Done,
    Failed(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, serde::Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Side {
    Request,
    Answer,
}

/// One direction of an exchange.
#[derive(Debug, Clone, Default)]
pub struct Message {
    pub head: Stored,
    /// The head from before a rule or a person changed it.
    pub original: Option<Stored>,
    pub body: Stored,
    pub trailers: Option<Stored>,
    pub media: Box<str>,
}

/// Times in milliseconds. The first three are how long a step took, and are there when the request
/// was the first on its connection. The others count from the start.
#[derive(Debug, Clone, Copy, Default, Serialize)]
pub struct Times {
    pub resolve: Option<f32>,
    pub connect: Option<f32>,
    pub secure: Option<f32>,
    pub sent: Option<f32>,
    pub answered: Option<f32>,
    pub done: Option<f32>,
}

/// What is known of the encrypted connection to the server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Tls {
    pub version: String,
    pub cipher: String,
    pub subject: String,
    pub issuer: String,
    pub until: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum FrameKind {
    Text,
    Binary,
    Close,
    Ping,
    Pong,
}

impl FrameKind {
    pub fn is_control(self) -> bool {
        !matches!(self, Self::Text | Self::Binary)
    }
}

/// One message of a WebSocket.
#[derive(Debug, Clone)]
pub struct Frame {
    pub from_client: bool,
    pub kind: FrameKind,
    pub at: f32,
    pub body: Stored,
}

#[derive(Debug, Clone)]
pub struct Exchange {
    pub id: u64,
    /// Goes up with every change, over all exchanges.
    pub revision: u64,
    /// Milliseconds since 1970.
    pub started: f64,
    begin: Instant,
    pub client: Option<IpAddr>,
    pub server: Option<SocketAddr>,
    pub source: Source,
    pub kind: Kind,
    pub method: Box<str>,
    pub scheme: &'static str,
    pub host: Box<str>,
    pub port: u16,
    pub path: Box<str>,
    pub version: Version,
    pub status: u16,
    pub state: State,
    pub request: Message,
    pub answer: Message,
    pub times: Times,
    pub tls: Option<Arc<Tls>>,
    /// The names of the rules that changed something.
    pub changed: Vec<Arc<str>>,
    pub frames: VecDeque<Frame>,
    /// Messages of the WebSocket that are not kept.
    pub frames_dropped: u64,
}

/// What has to be known to begin.
#[derive(Debug, Clone)]
pub struct Start {
    pub client: Option<IpAddr>,
    pub source: Source,
    pub kind: Kind,
    pub method: String,
    pub scheme: &'static str,
    pub host: String,
    pub port: u16,
    pub path: String,
    pub version: Version,
}

impl Exchange {
    pub fn origin(&self) -> String {
        let host = if self.host.contains(':') {
            format!("[{}]", self.host)
        } else {
            self.host.to_string()
        };
        if default_port(self.scheme) == Some(self.port) {
            format!("{}://{host}", self.scheme)
        } else {
            format!("{}://{host}:{}", self.scheme, self.port)
        }
    }

    pub fn url(&self) -> String {
        format!("{}{}", self.origin(), self.path)
    }

    pub fn is_open(&self) -> bool {
        matches!(self.state, State::Active | State::Held(_))
    }

    /// Milliseconds since the start.
    pub fn elapsed(&self) -> f32 {
        self.begin.elapsed().as_secs_f32() * 1000.0
    }

    /// Ends it, unless it ended before.
    pub fn finish(&mut self, state: State) {
        if self.is_open() {
            self.state = state;
            self.times
                .done
                .get_or_insert(self.begin.elapsed().as_secs_f32() * 1000.0);
        }
    }
}

pub fn default_port(scheme: &str) -> Option<u16> {
    match scheme {
        "http" | "ws" => Some(80),
        "https" | "wss" => Some(443),
        _ => None,
    }
}

#[derive(Debug)]
struct Segment {
    file: File,
    length: u64,
}

#[derive(Debug)]
struct Storage {
    directory: PathBuf,
    segments: VecDeque<Segment>,
    first: u32,
}

impl Storage {
    fn write(&mut self, bytes: &[u8], total: u64) -> io::Result<Piece> {
        let full = self
            .segments
            .back()
            .is_none_or(|last| last.length + bytes.len() as u64 > SEGMENT);
        if full {
            let file = tempfile::tempfile_in(&self.directory)?;
            self.segments.push_back(Segment { file, length: 0 });
            while self.segments.len() > 1
                && self.segments.len() as u64 * SEGMENT > total.max(SEGMENT)
            {
                self.segments.pop_front();
                self.first += 1;
            }
        }
        let segment = self.first + u32::try_from(self.segments.len() - 1).unwrap_or(u32::MAX);
        let last = self
            .segments
            .back_mut()
            .ok_or_else(|| io::Error::other("no storage"))?;
        last.file.seek(SeekFrom::Start(last.length))?;
        last.file.write_all(bytes)?;
        let offset = u32::try_from(last.length).map_err(io::Error::other)?;
        last.length += bytes.len() as u64;
        Ok(Piece {
            segment,
            offset,
            length: u32::try_from(bytes.len()).map_err(io::Error::other)?,
        })
    }

    fn read(&mut self, piece: Piece, out: &mut [u8]) -> Result<(), ReadError> {
        let segment = piece
            .segment
            .checked_sub(self.first)
            .and_then(|at| self.segments.get_mut(at as usize))
            .ok_or(ReadError::Gone)?;
        segment
            .file
            .seek(SeekFrom::Start(u64::from(piece.offset)))?;
        segment.file.read_exact(out)?;
        Ok(())
    }

    fn forget_before(&mut self, segment: u32) {
        while self.first < segment && self.segments.len() > 1 {
            self.segments.pop_front();
            self.first += 1;
        }
    }

    fn append(&mut self, stored: &mut Stored, bytes: &[u8], total: u64) -> io::Result<()> {
        for part in bytes.chunks(1024 * 1024) {
            let piece = self.write(part, total)?;
            stored.kept += part.len() as u64;
            if let Some(last) = stored.pieces.last_mut()
                && last.segment == piece.segment
                && last.offset + last.length == piece.offset
            {
                last.length += piece.length;
            } else {
                stored.pieces.push(piece);
            }
        }
        Ok(())
    }
}

#[derive(Debug)]
struct Inner {
    rows: VecDeque<Exchange>,
    next: u64,
    revision: u64,
    cleared: u64,
    dropped: u64,
    storage: Storage,
    problem: Option<String>,
}

/// Everything that was seen since the start or since it was cleared.
#[derive(Debug)]
pub struct Traffic {
    inner: Mutex<Inner>,
    limits: Limits,
    changed: watch::Sender<u64>,
}

/// Numbers for the bottom of the list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Counts {
    pub revision: u64,
    pub cleared: u64,
    pub requests: usize,
    /// Left the list because it was full.
    pub dropped: u64,
    /// Why bodies are not kept, when that is so.
    pub problem: Option<String>,
}

impl Traffic {
    /// Keeps bodies in files in this directory.
    pub fn new(directory: PathBuf, limits: Limits) -> Self {
        Self {
            inner: Mutex::new(Inner {
                rows: VecDeque::new(),
                next: 1,
                revision: 0,
                cleared: 0,
                dropped: 0,
                storage: Storage {
                    directory,
                    segments: VecDeque::new(),
                    first: 0,
                },
                problem: None,
            }),
            limits,
            changed: watch::Sender::new(0),
        }
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    pub fn watch(&self) -> watch::Receiver<u64> {
        self.changed.subscribe()
    }

    pub fn limits(&self) -> &Limits {
        &self.limits
    }

    pub fn counts(&self) -> Counts {
        let inner = self.lock();
        Counts {
            revision: inner.revision,
            cleared: inner.cleared,
            requests: inner.rows.len(),
            dropped: inner.dropped,
            problem: inner.problem.clone(),
        }
    }

    pub fn begin(&self, start: Start) -> u64 {
        let mut inner = self.lock();
        let id = inner.next;
        inner.next += 1;
        inner.revision += 1;
        let revision = inner.revision;
        inner.rows.push_back(Exchange {
            id,
            revision,
            started: SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap_or(Duration::ZERO)
                .as_secs_f64()
                * 1000.0,
            begin: Instant::now(),
            client: start.client,
            server: None,
            source: start.source,
            kind: start.kind,
            method: start.method.into(),
            scheme: start.scheme,
            host: start.host.into(),
            port: start.port,
            path: start.path.into(),
            version: start.version,
            status: 0,
            state: State::Active,
            request: Message::default(),
            answer: Message::default(),
            times: Times::default(),
            tls: None,
            changed: Vec::new(),
            frames: VecDeque::new(),
            frames_dropped: 0,
        });
        if inner.rows.len() > self.limits.requests {
            inner.rows.pop_front();
            inner.dropped += 1;
            let oldest = inner
                .rows
                .iter()
                .take(64)
                .filter_map(|row| row.request.head.pieces.first())
                .map(|piece| piece.segment)
                .min();
            if let Some(oldest) = oldest {
                inner.storage.forget_before(oldest);
            }
        }
        drop(inner);
        self.changed.send_replace(revision);
        id
    }

    /// Changes an exchange that is still in the list.
    pub fn update<T>(&self, id: u64, change: impl FnOnce(&mut Exchange) -> T) -> Option<T> {
        let mut inner = self.lock();
        inner.revision += 1;
        let revision = inner.revision;
        let row = inner.row(id)?;
        row.revision = revision;
        let result = change(row);
        drop(inner);
        self.changed.send_replace(revision);
        Some(result)
    }

    /// Adds bytes to a place of an exchange, up to the limit per body.
    pub fn append(
        &self,
        id: u64,
        bytes: &[u8],
        place: impl FnOnce(&mut Exchange) -> Option<&mut Stored>,
    ) {
        let mut guard = self.lock();
        let inner = &mut *guard;
        inner.revision += 1;
        let revision = inner.revision;
        let Some(first) = inner.rows.front().map(|row| row.id) else {
            return;
        };
        let at = id
            .checked_sub(first)
            .and_then(|at| usize::try_from(at).ok());
        let Some(row) = at.and_then(|at| inner.rows.get_mut(at)) else {
            return;
        };
        row.revision = revision;
        let Some(stored) = place(row) else {
            return;
        };
        let room = usize::try_from(self.limits.body - stored.kept.min(self.limits.body))
            .unwrap_or(usize::MAX);
        let whole = !stored.is_cut();
        stored.length += bytes.len() as u64;
        if whole {
            let kept =
                inner
                    .storage
                    .append(stored, &bytes[..bytes.len().min(room)], self.limits.total);
            match kept {
                Ok(()) => inner.problem = None,
                Err(error) => inner.problem = Some(format!("bodies are not kept: {error}")),
            }
        }
        drop(guard);
        self.changed.send_replace(revision);
    }

    /// Stores a whole value, such as a head, without the limit for bodies.
    pub fn store(&self, bytes: &[u8]) -> Stored {
        let mut guard = self.lock();
        let inner = &mut *guard;
        let mut stored = Stored::default();
        if let Err(error) = inner.storage.append(&mut stored, bytes, self.limits.total) {
            inner.problem = Some(format!("requests are not kept: {error}"));
        }
        stored.length = bytes.len() as u64;
        stored
    }

    /// Reads back at most `limit` bytes.
    pub fn read(&self, stored: &Stored, limit: usize) -> Result<Vec<u8>, ReadError> {
        let length = usize::try_from(stored.kept)
            .unwrap_or(usize::MAX)
            .min(limit);
        let mut out = vec![0; length];
        let mut at = 0;
        for piece in &stored.pieces {
            if at == length {
                break;
            }
            let some = (length - at).min(piece.length as usize);
            self.lock().storage.read(*piece, &mut out[at..at + some])?;
            at += some;
        }
        Ok(out)
    }

    /// Reads back a head. A head of HTTP/2 has no first line, and its fields start with a colon.
    pub fn head(&self, stored: &Stored) -> Result<Head, ReadError> {
        let bytes = self.read(stored, usize::MAX)?;
        Ok(parse_head(&bytes))
    }

    pub fn get(&self, id: u64) -> Option<Exchange> {
        self.lock().row(id).cloned()
    }

    /// Goes over the list under the lock, so `visit` has to be short.
    pub fn visit(&self, mut visit: impl FnMut(&Exchange)) {
        for row in &self.lock().rows {
            visit(row);
        }
    }

    /// Goes over the list from this number on.
    pub fn visit_from(&self, id: u64, mut visit: impl FnMut(&Exchange)) {
        let inner = self.lock();
        let first = inner.rows.front().map_or(id, |row| row.id);
        let skip = usize::try_from(id.saturating_sub(first)).unwrap_or(usize::MAX);
        for row in inner.rows.iter().skip(skip) {
            visit(row);
        }
    }

    pub fn clear(&self) {
        let mut inner = self.lock();
        inner.rows.clear();
        inner.revision += 1;
        inner.cleared += 1;
        inner.dropped = 0;
        let segments = u32::try_from(inner.storage.segments.len()).unwrap_or(u32::MAX);
        inner.storage.first += segments;
        inner.storage.segments.clear();
        let revision = inner.revision;
        drop(inner);
        self.changed.send_replace(revision);
    }
}

impl Inner {
    fn row(&mut self, id: u64) -> Option<&mut Exchange> {
        let first = self.rows.front()?.id;
        let at = usize::try_from(id.checked_sub(first)?).ok()?;
        self.rows.get_mut(at)
    }
}

const PSEUDO: &[u8] = b":";

/// The form in which the head of an HTTP/2 message is stored and shown: one field per line.
pub fn plain_head(fields: &Fields) -> Vec<u8> {
    let mut out = Vec::new();
    for field in &fields.0 {
        out.extend_from_slice(&field.name);
        out.extend_from_slice(b": ");
        out.extend_from_slice(&field.value);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"\r\n");
    out
}

fn parse_head(bytes: &[u8]) -> Head {
    let bare = bytes.starts_with(PSEUDO);
    if !bare && let Ok(Some(head)) = Head::take(&mut bytes::BytesMut::from(bytes)) {
        return head;
    }
    let mut fields = Fields::default();
    for line in bytes.split(|byte| *byte == b'\n') {
        let line = line.strip_suffix(b"\r").unwrap_or(line);
        let from = usize::from(line.starts_with(PSEUDO));
        if let Some(colon) = line.iter().skip(from).position(|byte| *byte == b':') {
            fields.0.push(crate::head::Field::new(
                Bytes::copy_from_slice(&line[..from + colon]),
                Bytes::copy_from_slice(line[from + colon + 1..].trim_ascii()),
            ));
        }
    }
    Head::new(Bytes::new(), fields)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::head::Field;

    pub(crate) fn start(path: &str) -> Start {
        Start {
            client: None,
            source: Source::Client,
            kind: Kind::Http,
            method: "GET".into(),
            scheme: "https",
            host: "example.test".into(),
            port: 443,
            path: path.into(),
            version: Version::Http11,
        }
    }

    pub(crate) fn traffic(limits: Limits) -> Traffic {
        Traffic::new(std::env::temp_dir(), limits)
    }

    #[expect(
        clippy::unnecessary_wraps,
        reason = "this is the form that append takes"
    )]
    fn body(row: &mut Exchange) -> Option<&mut Stored> {
        Some(&mut row.answer.body)
    }

    #[test]
    fn gives_back_what_was_mixed_in_storage() {
        let traffic = traffic(Limits::default());
        let (one, two) = (traffic.begin(start("/1")), traffic.begin(start("/2")));
        for _ in 0..100 {
            traffic.append(one, b"one", body);
            traffic.append(two, b"twotwo", body);
        }
        let row = traffic.get(two).unwrap();
        assert_eq!(row.answer.body.length, 600);
        assert_eq!(
            traffic.read(&row.answer.body, usize::MAX).unwrap(),
            b"twotwo".repeat(100)
        );
        assert_eq!(traffic.read(&row.answer.body, 8).unwrap(), b"twotwotw");
        assert_eq!(row.url(), "https://example.test/2");
    }

    #[test]
    fn keeps_a_body_up_to_its_limit_and_counts_the_rest() {
        let traffic = traffic(Limits {
            body: 10,
            ..Limits::default()
        });
        let id = traffic.begin(start("/"));
        for _ in 0..4 {
            traffic.append(id, b"1234", body);
        }
        let stored = traffic.get(id).unwrap().answer.body;
        assert_eq!(
            (stored.length, stored.kept, stored.is_cut()),
            (16, 10, true)
        );
        assert_eq!(traffic.read(&stored, 100).unwrap(), b"1234123412");
    }

    #[test]
    fn the_oldest_go_first_and_say_so() {
        let traffic = traffic(Limits {
            body: SEGMENT,
            total: SEGMENT * 2,
            requests: 3,
        });
        let block = vec![7; 1024 * 1024];
        let ids: Vec<u64> = (0..5).map(|_| traffic.begin(start("/"))).collect();
        assert_eq!(traffic.counts().requests, 3);
        assert_eq!(traffic.counts().dropped, 2);
        assert!(traffic.get(ids[1]).is_none());
        for id in &ids {
            for _ in 0..50 {
                traffic.append(*id, &block, body);
            }
        }
        let old = traffic.get(ids[2]).unwrap().answer.body;
        assert!(matches!(
            traffic.read(&old, usize::MAX),
            Err(ReadError::Gone)
        ));
        let new = traffic.get(ids[4]).unwrap().answer.body;
        assert_eq!(
            traffic.read(&new, usize::MAX).unwrap().len(),
            50 * block.len()
        );
        assert!(traffic.lock().storage.segments.len() <= 2);
        traffic.clear();
        assert_eq!(traffic.counts().requests, 0);
        assert!(matches!(traffic.read(&new, 1), Err(ReadError::Gone)));
        assert_eq!(traffic.update(ids[4], |_| ()), None);
    }

    #[test]
    fn a_disk_that_cannot_be_written_is_named() {
        let traffic = Traffic::new("/does/not/exist".into(), Limits::default());
        let id = traffic.begin(start("/"));
        traffic.append(id, b"abc", body);
        assert!(
            traffic
                .counts()
                .problem
                .unwrap()
                .starts_with("bodies are not kept: ")
        );
        assert!(traffic.get(id).unwrap().answer.body.is_cut());
    }

    #[test]
    fn reads_heads_of_both_versions() {
        let traffic = traffic(Limits::default());
        let fields = Fields(vec![Field::new(":method", "GET"), Field::new("a", "b: c")]);
        let head = traffic.head(&traffic.store(&plain_head(&fields))).unwrap();
        assert_eq!(head.fields, fields);
        let raw = b"HTTP/1.1 200 OK\r\nA:b\r\n\r\n";
        let head = traffic.head(&traffic.store(raw)).unwrap();
        assert_eq!(&head.to_bytes()[..], raw);
    }

    #[test]
    fn an_end_stays_as_it_was() {
        let traffic = traffic(Limits::default());
        let id = traffic.begin(start("/"));
        traffic.update(id, |row| row.finish(State::Failed("first".into())));
        traffic.update(id, |row| row.finish(State::Done));
        assert_eq!(
            traffic.get(id).unwrap().state,
            State::Failed("first".into())
        );
    }
}
