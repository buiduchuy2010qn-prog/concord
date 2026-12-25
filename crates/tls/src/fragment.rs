use std::future::Future;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll, ready};
use std::time::Duration;

use concord_common::{BoxRead, BoxStream, BoxWrite, Stream, split_with_lock, stream_policy};
use rand::RngExt as _;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Sleep;

const TLS_HANDSHAKE_RECORD: u8 = 0x16;
const TLS_LEGACY_MAJOR: u8 = 0x03;
const TLS_CLIENT_HELLO: u8 = 0x01;
const TLS_RECORD_HEADER: usize = 5;
const MAX_BUFFERED_TLS_RECORD: usize = 16_384 + TLS_RECORD_HEADER;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FragmentMode {
    #[default]
    Tls,
    Tcp,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsFragmentOptions {
    pub lengths: Vec<(u16, u16)>,
    pub intervals_ms: Vec<(u16, u16)>,
    pub max_split: u16,
    pub mode: FragmentMode,
}

impl Default for TlsFragmentOptions {
    fn default() -> Self {
        Self {
            lengths: vec![(50, 100)],
            intervals_ms: vec![(10, 20)],
            max_split: 0,
            mode: FragmentMode::Tls,
        }
    }
}

fn all_zero_intervals(intervals: &[(u16, u16)]) -> bool {
    !intervals.is_empty() && intervals.iter().all(|&(lo, hi)| lo == 0 && hi == 0)
}

pub fn parse_range_list(raw: &str, default: (u16, u16)) -> Vec<(u16, u16)> {
    let mut out = Vec::new();
    for item in raw.split(',') {
        let s = item.trim();
        if s.is_empty() {
            continue;
        }
        let pair = if let Some((a, b)) = s.split_once('-') {
            let (Ok(lo), Ok(hi)) = (a.trim().parse::<u16>(), b.trim().parse::<u16>()) else {
                continue;
            };
            if lo <= hi { (lo, hi) } else { (hi, lo) }
        } else if let Ok(v) = s.parse::<u16>() {
            (v, v)
        } else {
            continue;
        };
        out.push(pair);
    }
    if out.is_empty() {
        out.push(default);
    }
    out
}

fn pick_range(ranges: &[(u16, u16)], idx: usize, default: (u16, u16)) -> u16 {
    let (lo, hi) = ranges
        .get(idx)
        .or_else(|| ranges.last())
        .copied()
        .unwrap_or(default);
    if lo >= hi {
        lo
    } else {
        rand::rng().random_range(lo..=hi)
    }
}

fn split_client_hello(data: &[u8], opts: &TlsFragmentOptions) -> Option<(Vec<Vec<u8>>, Vec<u8>)> {
    if data.len() <= TLS_RECORD_HEADER
        || data.first() != Some(&TLS_HANDSHAKE_RECORD)
        || data.get(TLS_RECORD_HEADER) != Some(&TLS_CLIENT_HELLO)
    {
        return None;
    }
    let h0 = *data.first()?;
    let h1 = *data.get(1)?;
    let h2 = *data.get(2)?;
    let rec_len = (usize::from(*data.get(3)?) << 8) | usize::from(*data.get(4)?);
    let rec_end = TLS_RECORD_HEADER.checked_add(rec_len)?;
    let body = data.get(TLS_RECORD_HEADER..rec_end)?;
    if body.len() <= 2 {
        return None;
    }

    let mut records = Vec::new();
    let mut off = 0;
    let mut step = 0usize;
    while off < body.len() {
        if opts.max_split > 0 && records.len().saturating_add(1) >= usize::from(opts.max_split) {
            let chunk = body.get(off..)?;
            let [l0, l1] = u16::try_from(chunk.len()).ok()?.to_be_bytes();
            let mut rec = Vec::with_capacity(TLS_RECORD_HEADER + chunk.len());
            rec.extend_from_slice(&[h0, h1, h2, l0, l1]);
            rec.extend_from_slice(chunk);
            records.push(rec);
            break;
        }
        let target = usize::from(pick_range(&opts.lengths, step, (50, 100))).max(1);
        let end = off.saturating_add(target).min(body.len());
        let chunk = body.get(off..end)?;
        let [l0, l1] = u16::try_from(chunk.len()).ok()?.to_be_bytes();
        let mut rec = Vec::with_capacity(TLS_RECORD_HEADER + chunk.len());
        rec.extend_from_slice(&[h0, h1, h2, l0, l1]);
        rec.extend_from_slice(chunk);
        records.push(rec);
        off = end;
        step = step.saturating_add(1);
    }
    if records.len() < 2 {
        return None;
    }
    let tail = data.get(rec_end..).unwrap_or_default().to_vec();
    if all_zero_intervals(&opts.intervals_ms) {
        let total = records.iter().map(Vec::len).sum::<usize>() + tail.len();
        let mut merged = Vec::with_capacity(total);
        for rec in records {
            merged.extend_from_slice(&rec);
        }
        merged.extend_from_slice(&tail);
        return Some((vec![merged], Vec::new()));
    }
    Some((records, tail))
}

fn split_raw_tcp(data: &[u8], opts: &TlsFragmentOptions) -> Option<Vec<Vec<u8>>> {
    if data.len() < 2 {
        return None;
    }
    let mut chunks = Vec::new();
    let mut off = 0usize;
    let mut step = 0usize;
    while off < data.len() {
        if opts.max_split > 0 && chunks.len().saturating_add(1) >= usize::from(opts.max_split) {
            chunks.push(data.get(off..)?.to_vec());
            break;
        }
        let target = usize::from(pick_range(&opts.lengths, step, (50, 100))).max(1);
        let end = off.saturating_add(target).min(data.len());
        chunks.push(data.get(off..end)?.to_vec());
        off = end;
        step = step.saturating_add(1);
    }
    if chunks.len() < 2 {
        return None;
    }
    Some(chunks)
}

pub(crate) fn split_for_fallback(
    data: &[u8],
    opts: &TlsFragmentOptions,
) -> Option<(Vec<Vec<u8>>, Vec<u8>)> {
    match opts.mode {
        FragmentMode::Tls => split_client_hello(data, opts),
        FragmentMode::Tcp => split_raw_tcp(data, opts).map(|chunks| (chunks, Vec::new())),
    }
}

pub(crate) fn pick_interval_ms(opts: &TlsFragmentOptions, idx: usize) -> u16 {
    pick_range(&opts.intervals_ms, idx, (10, 20))
}

struct PendingFragments {
    records: Vec<Vec<u8>>,
    index: usize,
    offset: usize,
    tail: Vec<u8>,
    tail_off: usize,
    delay: Option<Pin<Box<Sleep>>>,
}

pub struct FragmentStream {
    inner: BoxStream,
    opts: TlsFragmentOptions,
    done: bool,
    tls_buf: Vec<u8>,
    pending: Option<PendingFragments>,
}

impl FragmentStream {
    pub fn wrap(io: BoxStream, opts: TlsFragmentOptions) -> BoxStream {
        Box::new(Self {
            inner: io,
            opts,
            done: false,
            tls_buf: Vec::new(),
            pending: None,
        })
    }

    fn is_passthrough(&self) -> bool {
        self.done && self.pending.is_none() && self.tls_buf.is_empty()
    }

    fn enqueue_pending(&mut self, records: Vec<Vec<u8>>, tail: Vec<u8>) {
        self.pending = Some(PendingFragments {
            records,
            index: 0,
            offset: 0,
            tail,
            tail_off: 0,
            delay: None,
        });
        self.done = true;
    }

    fn flush_tls_buf_to_pending(&mut self) {
        if !self.tls_buf.is_empty() {
            let raw = std::mem::take(&mut self.tls_buf);
            self.enqueue_pending(vec![raw], Vec::new());
        } else {
            self.done = true;
        }
    }

    fn drain_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let Some(p) = self.pending.as_mut() else {
            return Poll::Ready(Ok(()));
        };
        while let Some(rec) = p.records.get(p.index) {
            if let Some(sleep) = p.delay.as_mut() {
                ready!(sleep.as_mut().poll(cx));
                p.delay = None;
            }
            while let Some(rem) = rec.get(p.offset..) {
                if rem.is_empty() {
                    break;
                }
                let n = ready!(Pin::new(&mut self.inner).poll_write(cx, rem))?;
                if n == 0 {
                    return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
                }
                p.offset += n;
            }
            p.index += 1;
            p.offset = 0;
            if p.index < p.records.len() {
                let delay_ms = pick_interval_ms(&self.opts, p.index - 1);
                if delay_ms > 0 {
                    p.delay = Some(Box::pin(tokio::time::sleep(Duration::from_millis(
                        u64::from(delay_ms),
                    ))));
                }
            }
        }
        while let Some(rem) = p.tail.get(p.tail_off..) {
            if rem.is_empty() {
                break;
            }
            let n = ready!(Pin::new(&mut self.inner).poll_write(cx, rem))?;
            if n == 0 {
                return Poll::Ready(Err(io::Error::from(io::ErrorKind::WriteZero)));
            }
            p.tail_off += n;
        }
        self.pending = None;
        Poll::Ready(Ok(()))
    }

    /// Drives the newly buffered fragments once and immediately reports `accepted` bytes
    /// written so callers never retry `poll_write` with the same ClientHello buffer if a
    /// fragment delay or backpressure returns `Pending`.
    fn kick_pending(&mut self, cx: &mut Context<'_>, accepted: usize) -> Poll<io::Result<usize>> {
        match self.drain_pending(cx) {
            Poll::Ready(Ok(())) | Poll::Pending => Poll::Ready(Ok(accepted)),
            Poll::Ready(Err(err)) => Poll::Ready(Err(err)),
        }
    }

    fn poll_write_tls(&mut self, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }
        if self.tls_buf.is_empty() {
            if buf.first() != Some(&TLS_HANDSHAKE_RECORD) {
                self.done = true;
                return Pin::new(&mut self.inner).poll_write(cx, buf);
            }
            if buf.len() >= 2 && buf.get(1) != Some(&TLS_LEGACY_MAJOR) {
                self.done = true;
                return Pin::new(&mut self.inner).poll_write(cx, buf);
            }
            if buf.len() < TLS_RECORD_HEADER {
                self.tls_buf.extend_from_slice(buf);
                return Poll::Ready(Ok(buf.len()));
            }
            let rec_len = (usize::from(buf.get(3).copied().unwrap_or(0)) << 8)
                | usize::from(buf.get(4).copied().unwrap_or(0));
            let Some(rec_end) = TLS_RECORD_HEADER.checked_add(rec_len) else {
                self.done = true;
                return Pin::new(&mut self.inner).poll_write(cx, buf);
            };
            if rec_end > MAX_BUFFERED_TLS_RECORD
                || (buf.len() > TLS_RECORD_HEADER
                    && buf.get(TLS_RECORD_HEADER) != Some(&TLS_CLIENT_HELLO))
            {
                self.done = true;
                return Pin::new(&mut self.inner).poll_write(cx, buf);
            }
            if buf.len() < rec_end {
                self.tls_buf.extend_from_slice(buf);
                return Poll::Ready(Ok(buf.len()));
            }
            if let Some((records, tail)) = split_client_hello(buf, &self.opts) {
                self.enqueue_pending(records, tail);
                return self.kick_pending(cx, buf.len());
            }
            self.done = true;
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }

        let combined_len = self.tls_buf.len().saturating_add(buf.len());
        let (b1, b3, b4, b5) = {
            let byte_at = |idx: usize| -> Option<u8> {
                self.tls_buf
                    .get(idx)
                    .or_else(|| idx.checked_sub(self.tls_buf.len()).and_then(|i| buf.get(i)))
                    .copied()
            };
            (
                byte_at(1),
                byte_at(3),
                byte_at(4),
                byte_at(TLS_RECORD_HEADER),
            )
        };
        if combined_len >= 2 && b1 != Some(TLS_LEGACY_MAJOR) {
            self.flush_tls_buf_to_pending();
            ready!(self.drain_pending(cx))?;
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        if combined_len < TLS_RECORD_HEADER {
            self.tls_buf.extend_from_slice(buf);
            return Poll::Ready(Ok(buf.len()));
        }
        let rec_len = (usize::from(b3.unwrap_or(0)) << 8) | usize::from(b4.unwrap_or(0));
        let rec_end = TLS_RECORD_HEADER.saturating_add(rec_len);
        if rec_end > MAX_BUFFERED_TLS_RECORD
            || (combined_len > TLS_RECORD_HEADER && b5 != Some(TLS_CLIENT_HELLO))
        {
            self.flush_tls_buf_to_pending();
            ready!(self.drain_pending(cx))?;
            return Pin::new(&mut self.inner).poll_write(cx, buf);
        }
        if combined_len < rec_end {
            self.tls_buf.extend_from_slice(buf);
            return Poll::Ready(Ok(buf.len()));
        }
        let take = rec_end.saturating_sub(self.tls_buf.len());
        let accepted = buf.get(..take).unwrap_or_default();
        self.tls_buf.extend_from_slice(accepted);
        let full = std::mem::take(&mut self.tls_buf);
        let (records, tail) =
            split_client_hello(&full, &self.opts).unwrap_or_else(|| (vec![full], Vec::new()));
        self.enqueue_pending(records, tail);
        self.kick_pending(cx, accepted.len())
    }
}

impl AsyncRead for FragmentStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        // Drive already-committed delayed fragments during read so TLS/HTTP handshakes that
        // write ClientHello without flushing do not deadlock, while keeping any partially
        // buffered ClientHello header in `tls_buf` intact for full-duplex readers.
        if this.pending.is_some()
            && let Poll::Ready(Err(err)) = this.drain_pending(cx)
        {
            return Poll::Ready(Err(err));
        }
        Pin::new(&mut this.inner).poll_read(cx, buf)
    }
}

impl AsyncWrite for FragmentStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.pending.is_some() {
            ready!(this.drain_pending(cx))?;
        }
        if !this.done {
            return match this.opts.mode {
                FragmentMode::Tls => this.poll_write_tls(cx, buf),
                FragmentMode::Tcp => {
                    if buf.is_empty() {
                        return Poll::Ready(Ok(0));
                    }
                    if let Some(chunks) = split_raw_tcp(buf, &this.opts) {
                        this.enqueue_pending(chunks, Vec::new());
                        this.kick_pending(cx, buf.len())
                    } else {
                        this.done = true;
                        Pin::new(&mut this.inner).poll_write(cx, buf)
                    }
                }
            };
        }
        Pin::new(&mut this.inner).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.tls_buf.is_empty() {
            this.flush_tls_buf_to_pending();
        }
        if this.pending.is_some() {
            ready!(this.drain_pending(cx))?;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if !this.tls_buf.is_empty() {
            this.flush_tls_buf_to_pending();
        }
        if this.pending.is_some() {
            ready!(this.drain_pending(cx))?;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl Stream for FragmentStream {
    stream_policy!(inner;
        forward: read_requirements, write_requirements, peer_addr, needs_handshake, direct;
        default: poll_read_buffer, poll_write_buffer;
        own: tcp, into_tcp, into_split);

    fn tcp(&self) -> Option<&tokio::net::TcpStream> {
        if self.is_passthrough() {
            self.inner.tcp()
        } else {
            None
        }
    }

    fn into_tcp(self: Box<Self>) -> Result<concord_common::OwnedTcp, BoxStream> {
        if self.is_passthrough() {
            self.inner.into_tcp()
        } else {
            Err(self)
        }
    }

    fn into_split(self: Box<Self>) -> (BoxRead, BoxWrite) {
        if self.is_passthrough() {
            self.inner.into_split()
        } else {
            split_with_lock(self)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn fragment_stream_splits_client_hello_into_valid_tls_records() {
        let hello =
            crate::decoy::plan::build_compact_client_hello("example.com").unwrap_or_default();
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let opts = TlsFragmentOptions {
            lengths: vec![(20, 30)],
            intervals_ms: vec![(0, 0)],
            max_split: 0,
            mode: FragmentMode::Tls,
        };
        let mut frag = FragmentStream::wrap(Box::new(client_io), opts);
        let writer = tokio::spawn(async move {
            frag.write_all(&hello).await.ok();
            frag.flush().await.ok();
            frag.shutdown().await.ok();
        });
        let mut got = Vec::new();
        server_io.read_to_end(&mut got).await.ok();
        let _ = writer.await;

        let mut records = 0usize;
        let mut body = Vec::new();
        let mut i = 0usize;
        while i + 5 <= got.len() {
            assert_eq!(got.get(i), Some(&TLS_HANDSHAKE_RECORD));
            let len = (usize::from(got.get(i + 3).copied().unwrap_or(0)) << 8)
                | usize::from(got.get(i + 4).copied().unwrap_or(0));
            body.extend_from_slice(got.get(i + 5..i + 5 + len).unwrap_or_default());
            records += 1;
            i += 5 + len;
        }
        assert!(records >= 2, "expected >=2 TLS records, got {records}");
        assert_eq!(
            concord_common::tls_wire::sniff_client_hello_sni(&body).ok(),
            Some(b"example.com".as_slice())
        );
    }

    struct CountingStream {
        inner: tokio::io::DuplexStream,
        writes: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    }

    impl AsyncRead for CountingStream {
        fn poll_read(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_read(cx, buf)
        }
    }

    impl AsyncWrite for CountingStream {
        fn poll_write(
            self: Pin<&mut Self>,
            cx: &mut Context<'_>,
            buf: &[u8],
        ) -> Poll<io::Result<usize>> {
            let this = self.get_mut();
            let poll = Pin::new(&mut this.inner).poll_write(cx, buf);
            if matches!(poll, Poll::Ready(Ok(n)) if n > 0) {
                this.writes
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
            poll
        }

        fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_flush(cx)
        }

        fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.get_mut().inner).poll_shutdown(cx)
        }
    }

    impl Stream for CountingStream {
        stream_policy!(inner;
            forward: read_requirements, write_requirements, peer_addr, needs_handshake, direct;
            default: poll_read_buffer, poll_write_buffer, tcp, into_tcp, into_split);
    }

    #[tokio::test]
    async fn fragment_stream_merges_zero_interval_tls_records_into_one_write() {
        let hello =
            crate::decoy::plan::build_compact_client_hello("example.com").unwrap_or_default();
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let writes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counting = CountingStream {
            inner: client_io,
            writes: std::sync::Arc::clone(&writes),
        };
        let opts = TlsFragmentOptions {
            lengths: vec![(15, 25)],
            intervals_ms: vec![(0, 0)],
            max_split: 0,
            mode: FragmentMode::Tls,
        };
        let mut frag = FragmentStream::wrap(Box::new(counting), opts);
        let writer = tokio::spawn(async move {
            frag.write_all(&hello).await.ok();
            frag.flush().await.ok();
            frag.shutdown().await.ok();
        });
        let mut got = Vec::new();
        server_io.read_to_end(&mut got).await.ok();
        let _ = writer.await;

        assert_eq!(writes.load(std::sync::atomic::Ordering::Relaxed), 1);
        let mut records = 0usize;
        let mut i = 0usize;
        while i + 5 <= got.len() {
            assert_eq!(got.get(i), Some(&TLS_HANDSHAKE_RECORD));
            let len = (usize::from(got.get(i + 3).copied().unwrap_or(0)) << 8)
                | usize::from(got.get(i + 4).copied().unwrap_or(0));
            records += 1;
            i += 5 + len;
        }
        assert!(
            records >= 2,
            "expected merged >=2 TLS records, got {records}"
        );
    }

    #[tokio::test]
    async fn fragment_stream_tcp_mode_splits_plain_http_write_without_tls_headers() {
        let payload = b"GET /ws HTTP/1.1\r\nHost: free.example.com\r\nUpgrade: websocket\r\n\r\n";
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let writes = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let counting = CountingStream {
            inner: client_io,
            writes: std::sync::Arc::clone(&writes),
        };
        let opts = TlsFragmentOptions {
            lengths: vec![(10, 14)],
            intervals_ms: vec![(0, 0)],
            max_split: 4,
            mode: FragmentMode::Tcp,
        };
        let mut frag = FragmentStream::wrap(Box::new(counting), opts);
        let writer = tokio::spawn(async move {
            frag.write_all(payload).await.ok();
            frag.flush().await.ok();
            frag.shutdown().await.ok();
        });
        let mut got = Vec::new();
        server_io.read_to_end(&mut got).await.ok();
        let _ = writer.await;

        assert_eq!(got.as_slice(), payload);
        assert_eq!(writes.load(std::sync::atomic::Ordering::Relaxed), 4);
    }

    #[test]
    fn parse_range_list_handles_single_range_and_fallback() {
        assert_eq!(
            parse_range_list("50-100, 10", (1, 2)),
            vec![(50, 100), (10, 10)]
        );
        assert_eq!(parse_range_list("invalid", (50, 100)), vec![(50, 100)]);
    }

    #[tokio::test]
    async fn fragment_stream_delayed_write_then_flush_delivers_exact_bytes_once() {
        let hello =
            crate::decoy::plan::build_compact_client_hello("example.com").unwrap_or_default();
        let after = b"post-hello-data";
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let opts = TlsFragmentOptions {
            lengths: vec![(20, 25)],
            intervals_ms: vec![(2, 2)],
            max_split: 0,
            mode: FragmentMode::Tls,
        };
        let mut frag = FragmentStream::wrap(Box::new(client_io), opts);
        let hello_len = hello.len();
        let writer = tokio::spawn(async move {
            let n = frag.write(&hello).await.unwrap();
            assert_eq!(n, hello_len);
            frag.flush().await.unwrap();
            frag.write_all(after).await.unwrap();
            frag.flush().await.unwrap();
            frag.shutdown().await.unwrap();
        });
        let mut got = Vec::new();
        server_io.read_to_end(&mut got).await.unwrap();
        writer.await.unwrap();

        let (tls_part, tail_part) = got.split_at(got.len() - after.len());
        assert_eq!(tail_part, after);
        let mut records = 0usize;
        let mut body = Vec::new();
        let mut i = 0usize;
        while i + 5 <= tls_part.len() {
            assert_eq!(tls_part.get(i), Some(&TLS_HANDSHAKE_RECORD));
            let len = (usize::from(tls_part[i + 3]) << 8) | usize::from(tls_part[i + 4]);
            body.extend_from_slice(&tls_part[i + 5..i + 5 + len]);
            records += 1;
            i += 5 + len;
        }
        assert_eq!(i, tls_part.len(), "no trailing or duplicated TLS bytes");
        assert!(records >= 2, "expected >=2 TLS records, got {records}");
        assert_eq!(
            concord_common::tls_wire::sniff_client_hello_sni(&body).ok(),
            Some(b"example.com".as_slice())
        );
    }

    #[tokio::test]
    async fn fragment_stream_buffers_partial_first_tls_record_writes_and_splits() {
        let hello =
            crate::decoy::plan::build_compact_client_hello("example.com").unwrap_or_default();
        let expected_body = hello[TLS_RECORD_HEADER..].to_vec();
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let opts = TlsFragmentOptions {
            lengths: vec![(15, 20)],
            intervals_ms: vec![(0, 0)],
            max_split: 0,
            mode: FragmentMode::Tls,
        };
        let mut frag = FragmentStream::wrap(Box::new(client_io), opts);
        let writer = tokio::spawn(async move {
            frag.write_all(&hello[..TLS_RECORD_HEADER]).await.unwrap();
            frag.write_all(&hello[TLS_RECORD_HEADER..TLS_RECORD_HEADER + 12])
                .await
                .unwrap();
            frag.write_all(&hello[TLS_RECORD_HEADER + 12..])
                .await
                .unwrap();
            frag.flush().await.unwrap();
            frag.shutdown().await.unwrap();
        });
        let mut got = Vec::new();
        server_io.read_to_end(&mut got).await.unwrap();
        writer.await.unwrap();

        let mut records = 0usize;
        let mut body = Vec::new();
        let mut i = 0usize;
        while i + 5 <= got.len() {
            assert_eq!(got.get(i), Some(&TLS_HANDSHAKE_RECORD));
            let len = (usize::from(got[i + 3]) << 8) | usize::from(got[i + 4]);
            body.extend_from_slice(&got[i + 5..i + 5 + len]);
            records += 1;
            i += 5 + len;
        }
        assert_eq!(i, got.len());
        assert!(
            records >= 2,
            "expected split ClientHello across writes to produce >=2 records, got {records}"
        );
        assert_eq!(body, expected_body);
        assert_eq!(
            concord_common::tls_wire::sniff_client_hello_sni(&body).ok(),
            Some(b"example.com".as_slice())
        );
    }

    #[tokio::test]
    async fn fragment_stream_preserves_short_non_tls_write_starting_with_0x16() {
        let (client_io, mut server_io) = tokio::io::duplex(256);
        let opts = TlsFragmentOptions {
            lengths: vec![(10, 20)],
            intervals_ms: vec![(0, 0)],
            max_split: 0,
            mode: FragmentMode::Tls,
        };
        let mut frag = FragmentStream::wrap(Box::new(client_io), opts);
        let writer = tokio::spawn(async move {
            frag.write_all(&[0x16]).await.unwrap();
            frag.write_all(b"not-tls").await.unwrap();
            frag.flush().await.unwrap();
            frag.shutdown().await.unwrap();
        });
        let mut got = Vec::new();
        server_io.read_to_end(&mut got).await.unwrap();
        writer.await.unwrap();
        assert_eq!(got, b"\x16not-tls");
    }

    #[tokio::test]
    async fn fragment_stream_delayed_write_then_read_without_flush_completes_tls_handshake() {
        let hello =
            crate::decoy::plan::build_compact_client_hello("example.com").unwrap_or_default();
        let expected_body_len = hello.len() - TLS_RECORD_HEADER;
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let opts = TlsFragmentOptions {
            lengths: vec![(15, 20)],
            intervals_ms: vec![(2, 3)],
            max_split: 0,
            mode: FragmentMode::Tls,
        };
        let mut frag = FragmentStream::wrap(Box::new(client_io), opts);

        let server = tokio::spawn(async move {
            let mut body = Vec::new();
            let mut records = 0usize;
            while body.len() < expected_body_len {
                let mut hdr = [0u8; 5];
                server_io.read_exact(&mut hdr).await.unwrap();
                assert_eq!(hdr[0], TLS_HANDSHAKE_RECORD);
                let len = (usize::from(hdr[3]) << 8) | usize::from(hdr[4]);
                let mut chunk = vec![0u8; len];
                server_io.read_exact(&mut chunk).await.unwrap();
                body.extend_from_slice(&chunk);
                records += 1;
            }
            assert!(records >= 2, "expected >=2 TLS records, got {records}");
            assert_eq!(
                concord_common::tls_wire::sniff_client_hello_sni(&body).ok(),
                Some(b"example.com".as_slice())
            );
            server_io.write_all(b"SERVER_HELLO_OK").await.unwrap();
            server_io.flush().await.unwrap();
        });

        // Mimic TLS/HTTP callers that write ClientHello and immediately poll_read without flush().
        tokio::time::timeout(Duration::from_secs(5), async {
            frag.write_all(&hello).await.unwrap();
            let mut reply = [0u8; 15];
            frag.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"SERVER_HELLO_OK");
        })
        .await
        .expect("poll_read must drive pending delayed fragments instead of deadlocking");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn fragment_stream_tcp_mode_delayed_write_then_read_without_flush_completes() {
        let req = b"GET /ws HTTP/1.1\r\nHost: example.com\r\n\r\n";
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let opts = TlsFragmentOptions {
            lengths: vec![(6, 10)],
            intervals_ms: vec![(2, 3)],
            max_split: 0,
            mode: FragmentMode::Tcp,
        };
        let mut frag = FragmentStream::wrap(Box::new(client_io), opts);

        let server = tokio::spawn(async move {
            let mut got = vec![0u8; req.len()];
            server_io.read_exact(&mut got).await.unwrap();
            assert_eq!(got, req);
            server_io.write_all(b"HTTP/1.1 101").await.unwrap();
            server_io.flush().await.unwrap();
        });

        tokio::time::timeout(Duration::from_secs(5), async {
            frag.write_all(req).await.unwrap();
            let mut reply = [0u8; 12];
            frag.read_exact(&mut reply).await.unwrap();
            assert_eq!(&reply, b"HTTP/1.1 101");
        })
        .await
        .expect("TCP fragment poll_read must finish draining delayed chunks");
        server.await.unwrap();
    }

    #[tokio::test]
    async fn fragment_stream_poll_read_during_partial_client_hello_preserves_fragmentation() {
        let hello =
            crate::decoy::plan::build_compact_client_hello("example.com").unwrap_or_default();
        let expected_body = hello[TLS_RECORD_HEADER..].to_vec();
        let (client_io, mut server_io) = tokio::io::duplex(4096);
        let opts = TlsFragmentOptions {
            lengths: vec![(15, 20)],
            intervals_ms: vec![(0, 0)],
            max_split: 0,
            mode: FragmentMode::Tls,
        };
        let mut frag = FragmentStream::wrap(Box::new(client_io), opts);

        // Write only the 5-byte TLS record header so it is buffered in `tls_buf`.
        frag.write_all(&hello[..TLS_RECORD_HEADER]).await.unwrap();

        // Simulate a concurrent/interleaved read poll before the ClientHello body arrives.
        let mut scratch = [0u8; 16];
        let mut rbuf = ReadBuf::new(&mut scratch);
        let waker = std::task::Waker::noop();
        let mut cx = Context::from_waker(waker);
        assert!(matches!(
            Pin::new(&mut frag).poll_read(&mut cx, &mut rbuf),
            Poll::Pending
        ));

        // Now write the rest of ClientHello: it must STILL be fragmented into >=2 TLS records.
        let writer = tokio::spawn(async move {
            frag.write_all(&hello[TLS_RECORD_HEADER..]).await.unwrap();
            frag.flush().await.unwrap();
            frag.shutdown().await.unwrap();
        });
        let mut got = Vec::new();
        server_io.read_to_end(&mut got).await.unwrap();
        writer.await.unwrap();

        let mut records = 0usize;
        let mut body = Vec::new();
        let mut i = 0usize;
        while i + 5 <= got.len() {
            assert_eq!(got.get(i), Some(&TLS_HANDSHAKE_RECORD));
            let len = (usize::from(got[i + 3]) << 8) | usize::from(got[i + 4]);
            body.extend_from_slice(&got[i + 5..i + 5 + len]);
            records += 1;
            i += 5 + len;
        }
        assert_eq!(i, got.len());
        assert!(
            records >= 2,
            "interleaved poll_read must not flush partial TLS header and disable fragmentation; got {records} record(s)"
        );
        assert_eq!(body, expected_body);
    }
}
