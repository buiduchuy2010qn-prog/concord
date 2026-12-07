use std::io::{self, Seek as _};
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};
use std::time::{Duration, SystemTime};

use async_trait::async_trait;
use concord_common::budget::{BudgetExceeded, ByteBudget};
use concord_platform::mmap::MappedFile;
use concord_platform::{HomeDir, ReplaceError};
use sha2::{Digest as _, Sha256};
use tokio::io::{AsyncWrite, AsyncWriteExt};

use crate::error::FetchError;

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
    Downloaded(Spilled, PathBuf),
    SideLoad(Vec<u8>, PathBuf),
}

impl Payload {
    /// What tells bodies apart, so collision resistant: an equal one is not parsed again.
    pub fn sha256(&self) -> [u8; 32] {
        match self {
            Payload::Downloaded(spilled, _) => spilled.sha256(),
            Payload::Read(bytes) | Payload::SideLoad(bytes, _) => Sha256::digest(bytes).into(),
        }
    }

    pub fn with_bytes<R>(&self, limit: u64, parse: impl FnOnce(&[u8]) -> R) -> io::Result<R> {
        match self {
            Payload::Downloaded(spilled, _) => Ok(parse(&spilled.bytes_bounded(limit)?)),
            Payload::Read(bytes) | Payload::SideLoad(bytes, _) => Ok(parse(bytes)),
        }
    }
}

/// Rewrites the cache of a downloaded or side-loaded body, whether or not it changed, and gives
/// the gate back for publishing.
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
        Payload::Downloaded(spilled, dest) => spilled.replace(&home, dest),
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
