use std::io::{self, Seek as _};
use std::path::{Component, Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use concord_common::Refresh;
use concord_common::budget::{
    BudgetExceeded, ByteBudget, DEFAULT_RESOURCE_LIMIT, read_chunks_bounded,
};
use concord_common::stream_buffer::COPY_BUFFER_SIZE;
use concord_platform::mmap::MappedFile;
use concord_platform::{HomeDir, ReplaceError};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::error::FetchError;

const ETAG_DIR: &str = "etag-cache";

pub struct FetchRequest {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub via_proxy: Option<String>,
    /// The most bytes accepted, off the wire and again after gunzip.
    pub limit: u64,
    pub timeout: Duration,
}

pub struct FetchHead {
    pub status: u16,
    pub headers: Vec<(String, String)>,
}

impl FetchHead {
    pub fn is_success(&self) -> bool {
        (200..=299).contains(&self.status)
    }

    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(key, _)| key.eq_ignore_ascii_case(name))
            .map(|(_, value)| value.as_str())
    }
}

/// Streams remote HTTP resources; a body longer than [`FetchRequest::limit`] on the wire is an
/// error, and [`download_spilled`] holds the decoded body to the same limit.
#[async_trait]
pub trait Fetcher: Send + Sync {
    /// Streams the decoded response body into `sink` as it arrives, whatever the status.
    async fn get_into(
        &self,
        request: FetchRequest,
        sink: &mut (dyn AsyncWrite + Send + Unpin),
    ) -> Result<FetchHead, FetchError>;
}

/// Read-only seekable view of a [`Spilled`] temporary file; prevents callers from mutating
/// the underlying descriptor.
pub struct SpilledReader<'a>(&'a std::fs::File);

impl io::Read for SpilledReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.0.read(buf)
    }
}

impl io::Seek for SpilledReader<'_> {
    fn seek(&mut self, pos: io::SeekFrom) -> io::Result<u64> {
        self.0.seek(pos)
    }
}

/// A downloaded body written to an unnamed temporary file as it arrived, digested on the way so
/// that a large resource is never held twice in memory.
pub struct Spilled {
    file: std::fs::File,
    len: u64,
    sha256: [u8; 32],
}

impl Spilled {
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn len(&self) -> u64 {
        self.len
    }

    pub fn sha256(&self) -> [u8; 32] {
        self.sha256
    }

    /// Rewinds and returns a read-only seekable reader for streaming decoders such as `GeoSite.dat`.
    pub fn reader(&self) -> io::Result<SpilledReader<'_>> {
        (&self.file).rewind()?;
        Ok(SpilledReader(&self.file))
    }

    /// Maps the spilled body read-only (bounded heap read on Windows), refusing files over `limit`.
    pub fn bytes_bounded(&self, limit: u64) -> io::Result<MappedFile> {
        MappedFile::from_file_bounded(&self.file, limit)
    }

    /// Copies the spilled body atomically into `path`, distinguishing pre-rename failures
    /// ([`ReplaceError::Kept`]) from post-rename parent-directory sync failures
    /// ([`ReplaceError::Unsynced`]).
    pub fn replace(&self, home: &HomeDir, path: impl AsRef<Path>) -> Result<(), ReplaceError> {
        (&self.file).rewind().map_err(ReplaceError::Kept)?;
        home.replace_atomic_with(path, |out| io::copy(&mut &self.file, out).map(drop))
    }

    /// Copies the spilled body atomically into `path` via [`HomeDir::replace_atomic_with`].
    pub fn store(&self, home: &HomeDir, path: impl AsRef<Path>) -> io::Result<()> {
        Ok(self.replace(home, path)?)
    }
}

/// Held while one source's body is read, written or published. It holds the digest of the body
/// last published, which only the holder changes.
pub type CacheGate = tokio::sync::Mutex<Option<[u8; 32]>>;

pub type CacheGuard = tokio::sync::OwnedMutexGuard<Option<[u8; 32]>>;

/// A body to publish and, unless it was read from the source's own file, where it is cached.
pub enum Payload {
    Read(Vec<u8>),
    Downloaded(Spilled, PathBuf, Option<[u8; 32]>),
    SideLoad(Vec<u8>, PathBuf),
}

impl Payload {
    /// What tells bodies apart, so collision resistant: an equal one is not parsed again.
    pub fn sha256(&self) -> [u8; 32] {
        match self {
            Payload::Downloaded(spilled, ..) => spilled.sha256(),
            Payload::Read(bytes) | Payload::SideLoad(bytes, _) => Sha256::digest(bytes).into(),
        }
    }

    pub fn with_bytes<R>(&self, limit: u64, parse: impl FnOnce(&[u8]) -> R) -> io::Result<R> {
        match self {
            Payload::Downloaded(spilled, ..) => Ok(parse(&spilled.bytes_bounded(limit)?)),
            Payload::Read(bytes) | Payload::SideLoad(bytes, _) => Ok(parse(bytes)),
        }
    }
}

/// Writes the cache of a downloaded or side-loaded body and gives the gate back for publishing. A
/// download the file was read to hold only has its time set, as in mihomo's `Fetcher.loadBuf`.
pub async fn commit_cache(
    provider: &str,
    gate: CacheGuard,
    home: &Arc<HomeDir>,
    payload: Arc<Payload>,
) -> io::Result<CacheGuard> {
    if matches!(*payload, Payload::Read(_)) {
        return Ok(gate);
    }
    let home = home.clone();
    let (gate, written) = with_cache_gate(gate, move || match &*payload {
        Payload::Read(_) => Ok(()),
        Payload::Downloaded(spilled, dest, held) => {
            if *held == Some(spilled.sha256()) && home.touch(dest).is_ok() {
                return Ok(());
            }
            spilled.replace(&home, dest)
        }
        Payload::SideLoad(bytes, dest) => home.replace_atomic(dest, bytes),
    })
    .await
    .map_err(|err| {
        io::Error::other(format!(
            "cache commit task failed (disk state unknown): {err}"
        ))
    })?;
    match written {
        Ok(()) => {}
        Err(ReplaceError::Unsynced(err)) => {
            tracing::warn!("[Provider] {provider} cache replaced but directory sync failed: {err}")
        }
        Err(ReplaceError::Kept(err)) => return Err(err),
    }
    Ok(gate)
}

/// Keeps the gate in the blocking task until its I/O completes, including on cancellation.
pub async fn with_cache_gate<T: Send + 'static>(
    gate: CacheGuard,
    work: impl FnOnce() -> T + Send + 'static,
) -> Result<(CacheGuard, T), tokio::task::JoinError> {
    tokio::task::spawn_blocking(move || (gate, work())).await
}

/// True when a local cache file's modification time is older than `interval`.
pub fn is_stale(modified: Option<SystemTime>, interval: Duration) -> bool {
    modified
        .and_then(|at| at.elapsed().ok())
        .is_some_and(|age| age > interval)
}

/// Logs why a source's local file could not be used; one that does not exist yet says nothing.
pub fn warn_unusable_cache(provider: &str, path: &Path, err: &dyn std::error::Error) {
    let missing = err
        .source()
        .and_then(|source| source.downcast_ref::<io::Error>())
        .is_some_and(|source| source.kind() == io::ErrorKind::NotFound);
    if !missing {
        tracing::warn!(
            "[Provider] {provider} local cache unusable ({}): {err}",
            path.display()
        );
    }
}

fn file_digest(home: &HomeDir, path: &Path, limit: u64) -> Option<[u8; 32]> {
    let digest = home.open_read(path).and_then(|file| {
        let mut sha256 = Sha256::new();
        read_chunks_bounded(file, limit, COPY_BUFFER_SIZE, |chunk| sha256.update(chunk))?;
        Ok(sha256.finalize().into())
    });
    digest
        .inspect_err(|err| {
            if err.kind() != io::ErrorKind::NotFound {
                tracing::debug!("[Provider] {} not compared: {err}", path.display());
            }
        })
        .ok()
}

pub enum Response {
    NotModified,
    Body { body: Spilled, etag: Option<String> },
}

/// mihomo's `HTTPVehicle.Read` asks with `If-None-Match` only while the body its ETag was given for
/// is the one held; here that is the body in the file, not the one published.
#[derive(Clone)]
pub struct Revalidation {
    path: PathBuf,
    limit: u64,
    record: Option<PathBuf>,
    sent: Option<(String, [u8; 32])>,
}

impl Revalidation {
    /// Without `etag_support` nothing is asked or kept, but the file is still not rewritten.
    pub fn new(path: &Path, url: &str, limit: u64, etag_support: bool) -> Revalidation {
        let digest: [u8; 32] = Sha256::digest(url.as_bytes()).into();
        Revalidation {
            path: path.to_path_buf(),
            limit,
            record: etag_support.then(|| Path::new(ETAG_DIR).join(hex(&digest))),
            sent: None,
        }
    }

    pub async fn read(
        home: &Arc<HomeDir>,
        path: &Path,
        url: &str,
        limit: u64,
        etag_support: bool,
    ) -> Revalidation {
        let mut this = Revalidation::new(path, url, limit, etag_support);
        let Some(record) = this.record.clone() else {
            return this;
        };
        let (home, path) = (home.clone(), path.to_path_buf());
        let read = tokio::task::spawn_blocking(move || {
            let (sha256, etag) = recorded(&home, &record)?;
            let held = file_digest(&home, &path, limit)?;
            (hex(&held) == sha256).then_some((etag, held))
        });
        this.sent = read.await.ok().flatten();
        this
    }

    fn without_condition(&self) -> Revalidation {
        Revalidation {
            sent: None,
            ..self.clone()
        }
    }

    pub fn condition(&self, headers: &mut Vec<(String, String)>) {
        if let Some((etag, _)) = &self.sent {
            headers.retain(|(name, _)| !name.eq_ignore_ascii_case("if-none-match"));
            headers.push(("If-None-Match".to_string(), etag.clone()));
        }
    }

    /// `Err` carries a status that is neither a body nor the 304 this download asked for.
    pub fn answer(&self, head: &FetchHead, body: Spilled) -> Result<Response, u16> {
        if self.sent.is_some() && head.status == 304 {
            return Ok(Response::NotModified);
        }
        if !head.is_success() {
            return Err(head.status);
        }
        Ok(Response::Body {
            body,
            etag: head.header("etag").map(str::to_string),
        })
    }

    async fn held(&self, home: &Arc<HomeDir>) -> Option<[u8; 32]> {
        let (home, path, limit) = (home.clone(), self.path.clone(), self.limit);
        tokio::task::spawn_blocking(move || file_digest(&home, &path, limit))
            .await
            .ok()
            .flatten()
    }

    /// mihomo's `Fetcher.Update` over an `HTTPVehicle`. The file is read again before the gate is
    /// taken, and a 304 it no longer backs is followed by a download of the whole body.
    pub async fn run<E, Fetched, Loaded>(
        mut self,
        gate: &Arc<CacheGate>,
        home: &Arc<HomeDir>,
        download: impl Fn(Revalidation) -> Fetched,
        load: impl FnOnce(CacheGuard, Payload) -> Loaded,
        kept: impl FnOnce(),
        io_error: impl Fn(io::Error) -> E,
    ) -> Result<Refresh, E>
    where
        Fetched: Future<Output = Result<Response, E>>,
        Loaded: Future<Output = Result<Refresh, E>>,
    {
        loop {
            match download(self.clone()).await? {
                Response::Body { body, etag } => {
                    let held = self.held(home).await;
                    let payload = Payload::Downloaded(body, self.path.clone(), held);
                    let digest = payload.sha256();
                    let refresh = load(gate.clone().lock_owned().await, payload).await?;
                    self.remember(home, digest, etag).await;
                    return Ok(refresh);
                }
                Response::NotModified => {
                    if let Some(_gate) = self.keep(gate, home).await.map_err(&io_error)? {
                        kept();
                        return Ok(Refresh::Unchanged);
                    }
                    tracing::debug!(
                        "[Provider] {} not modified, but the file is not what was published",
                        self.path.display()
                    );
                    self = self.without_condition();
                }
            }
        }
    }

    async fn keep(
        &self,
        gate: &Arc<CacheGate>,
        home: &Arc<HomeDir>,
    ) -> io::Result<Option<CacheGuard>> {
        let Some((_, sent)) = self.sent else {
            return Ok(None);
        };
        if self.held(home).await != Some(sent) {
            return Ok(None);
        }
        let gate = gate.clone().lock_owned().await;
        if *gate != Some(sent) {
            return Ok(None);
        }
        let (home, path) = (home.clone(), self.path.clone());
        let (gate, touched) = with_cache_gate(gate, move || home.touch(&path))
            .await
            .map_err(io::Error::other)?;
        Ok(touched.is_ok().then_some(gate))
    }

    /// Keeps the ETag a loaded body came with, after it is published and outside the gate: a
    /// record counts only while the file holds the body it names.
    pub async fn remember(&self, home: &Arc<HomeDir>, sha256: [u8; 32], etag: Option<String>) {
        let Some(record) = self.record.clone() else {
            return;
        };
        let home = home.clone();
        let kept =
            tokio::task::spawn_blocking(move || match etag.filter(|etag| !etag.is_empty()) {
                Some(etag) => {
                    let text = json!({ "sha256": hex(&sha256), "etag": etag }).to_string();
                    home.write_private(&record, text.as_bytes())
                }
                None => match home.remove_file(&record) {
                    Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
                    removed => removed,
                },
            })
            .await;
        if let Ok(Err(err)) = kept {
            tracing::debug!("[Provider] ETag not kept: {err}");
        }
    }
}

fn recorded(home: &HomeDir, record: &Path) -> Option<(String, String)> {
    let bytes = home.read_bounded(record, DEFAULT_RESOURCE_LIMIT).ok()?;
    let value: Value = serde_json::from_slice(&bytes).ok()?;
    let field = |name| Some(value.get(name)?.as_str()?.to_string());
    Some((field("sha256")?, field("etag")?)).filter(|(_, etag)| !etag.is_empty())
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

/// A source's path under the home directory, refused in the core's own ETag records.
pub fn confine_source(home: &HomeDir, path: impl AsRef<Path>) -> io::Result<PathBuf> {
    let confined = home.confine(path)?;
    let relative = confined.strip_prefix(home.root()).unwrap_or(&confined);
    let reserved = relative
        .components()
        .find_map(|component| match component {
            Component::Normal(name) => Some(name),
            _ => None,
        })
        .is_some_and(|name| name.eq_ignore_ascii_case(ETAG_DIR));
    if reserved {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "the path is where the core keeps ETags",
        ));
    }
    Ok(confined)
}

struct SpillSink {
    file: tokio::fs::File,
    budget: ByteBudget,
    sha256: Sha256,
}

impl AsyncWrite for SpillSink {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if let Err(err) = this.budget.check_write(buf.len()) {
            return Poll::Ready(Err(err.into_io()));
        }
        let written = ready!(Pin::new(&mut this.file).poll_write(cx, buf))?;
        let slice = buf.get(..written).unwrap_or_default();
        this.budget
            .charge_usize(written)
            .map_err(BudgetExceeded::into_io)?;
        this.sha256.update(slice);
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().file).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().file).poll_shutdown(cx)
    }
}

/// Streams a resource through `fetcher` into an unnamed temporary file under `dir`, enforcing
/// `request.limit` on the decoded body at the disk sink.
pub async fn download_spilled(
    fetcher: &dyn Fetcher,
    request: FetchRequest,
    home: &HomeDir,
    dir: &Path,
) -> Result<(FetchHead, Spilled), FetchError> {
    let limit = request.limit;
    let file = home.create_temp_file(dir).map_err(FetchError::from_io)?;
    let mut sink = SpillSink {
        file: tokio::fs::File::from_std(file),
        budget: ByteBudget::new(limit),
        sha256: Sha256::new(),
    };
    let head = fetcher.get_into(request, &mut sink).await?;
    sink.flush().await.map_err(FetchError::from_io)?;
    let len = sink.budget.used();
    let mut file = sink.file.into_std().await;
    file.rewind().map_err(FetchError::from_io)?;
    Ok((
        head,
        Spilled {
            file,
            len,
            sha256: sink.sha256.finalize().into(),
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct RawFetcher(Vec<u8>);

    #[async_trait]
    impl Fetcher for RawFetcher {
        async fn get_into(
            &self,
            _request: FetchRequest,
            sink: &mut (dyn AsyncWrite + Send + Unpin),
        ) -> Result<FetchHead, FetchError> {
            sink.write_all(&self.0).await.map_err(FetchError::from_io)?;
            Ok(FetchHead {
                status: 200,
                headers: Vec::new(),
            })
        }
    }

    #[tokio::test]
    async fn download_spilled_enforces_disk_sink_budget_and_hashes_stream() {
        let dir = tempfile::tempdir().unwrap();
        let home = HomeDir::new(dir.path());
        let ok_fetcher = RawFetcher(b"hello world".to_vec());
        let (head, spilled) = download_spilled(
            &ok_fetcher,
            FetchRequest {
                url: "http://example.test/a".into(),
                headers: Vec::new(),
                via_proxy: None,
                limit: 11,
                timeout: Duration::from_secs(5),
            },
            &home,
            home.root(),
        )
        .await
        .unwrap();
        assert_eq!(head.status, 200);
        assert!(!spilled.is_empty());
        assert_eq!(
            spilled.sha256(),
            <[u8; 32]>::from(Sha256::digest(b"hello world"))
        );
        assert_eq!(&*spilled.bytes_bounded(11).unwrap(), b"hello world");

        let over = download_spilled(
            &ok_fetcher,
            FetchRequest {
                url: "http://example.test/a".into(),
                headers: Vec::new(),
                via_proxy: None,
                limit: 10,
                timeout: Duration::from_secs(5),
            },
            &home,
            home.root(),
        )
        .await
        .err()
        .unwrap();
        let text = over.to_string();
        assert!(text.contains("length limit exceeded"), "{over}");
        assert!(text.contains("10"), "{over}");
        let exceeded = std::error::Error::source(&over)
            .and_then(|src| src.downcast_ref::<BudgetExceeded>())
            .expect("BudgetExceeded source");
        assert_eq!(exceeded.limit, 10);
    }
}
