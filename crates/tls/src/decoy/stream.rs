use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};
use std::time::{Duration, Instant};

use concord_common::sync::lock;
use concord_common::{
    BoxRead, BoxStream, BoxWrite, RawSocket, SockOpts, SocketFactory, Stream, Tasks,
    split_with_lock, stream_policy,
};
use concord_platform::decoy::{
    DECOY_SUPPORTED, DecoyCleanup, DecoyDrop, TcpSnapshot, clone_borrowed_tcp, drop_usable,
    measure_hop, send_decoy_blocking, tcp_is_eligible_for_decoy, tcp_snapshot,
};
use concord_platform::raw_socket_of;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::task::JoinHandle;

use super::hops::{GLOBAL_TTLS, TtlCache, ttl_key};
use super::plan::{build_decoy_plan, hello_session_id, is_change_cipher_spec, second_hello_at};
use super::{DecoyDropMode, DecoyEnvLookup, DecoyOptions};

const ACK_WAIT: Duration = Duration::from_secs(5);
const VERDICT_WAIT: Duration = Duration::from_secs(3);

struct DecoyOutcome {
    original_len: usize,
    cleanup: Option<DecoyCleanup>,
    watch: Option<WatchSpec>,
    advance_after_first: bool,
}

struct WatchSpec {
    sock: std::net::TcpStream,
    before: TcpSnapshot,
    drop: DecoyDrop,
    end: usize,
    sent: Instant,
    key: String,
    sid: Option<Arc<SharedSid>>,
    cancel: Arc<AtomicBool>,
}

struct SharedSid {
    sid: std::sync::Mutex<Option<Vec<u8>>>,
    reported: AtomicBool,
    key: String,
    drop: DecoyDrop,
}

impl SharedSid {
    fn report_reached(&self) {
        if self.reported.swap(true, Ordering::Relaxed) {
            return;
        }
        tracing::warn!("decoy222: decoy with {:?} reached remote", self.drop);
        if !self.key.is_empty() {
            GLOBAL_TTLS.reached(&self.key, self.drop);
        }
    }

    fn check_server_reply(&self, bytes: &[u8]) {
        let mut slot = lock(&self.sid);
        let Some(expected) = slot.take() else {
            return;
        };
        if hello_session_id(bytes) == Some(expected.as_slice()) {
            drop(slot);
            self.report_reached();
        }
    }
}

enum Phase {
    First,
    AfterFirst,
    Passthrough,
}

struct PendingDecoy {
    handle: JoinHandle<io::Result<DecoyOutcome>>,
}

struct JobArgs {
    data: Vec<u8>,
    skip: usize,
    first: bool,
    sock: std::net::TcpStream,
    local: SocketAddr,
    remote: SocketAddr,
    opt: DecoyOptions,
    fragment: Option<crate::TlsFragmentOptions>,
    env: Option<(Arc<dyn SocketFactory>, SockOpts)>,
}

struct WatchCancelGuard {
    cancel: Arc<AtomicBool>,
    armed: bool,
}

impl WatchCancelGuard {
    fn new(cancel: Arc<AtomicBool>) -> Self {
        Self {
            cancel,
            armed: true,
        }
    }

    fn disarm(&mut self) {
        self.armed = false;
    }
}

impl Drop for WatchCancelGuard {
    fn drop(&mut self) {
        if self.armed {
            self.cancel.store(true, Ordering::Relaxed);
        }
    }
}

pub(crate) struct DecoyStream {
    inner: BoxStream,
    sock: Option<std::net::TcpStream>,
    local: SocketAddr,
    remote: SocketAddr,
    opt: DecoyOptions,
    fragment: Option<crate::TlsFragmentOptions>,
    env: Option<Arc<dyn DecoyEnvLookup>>,
    tasks: Tasks,
    phase: Phase,
    pending: Option<PendingDecoy>,
    watch_cancel: Option<WatchCancelGuard>,
    sid: Option<Arc<SharedSid>>,
    sid_buf: [u8; 80],
    sid_seen: usize,
}

impl DecoyStream {
    /// Wraps `io` when it is a bare eligible TCP socket on a supported OS; otherwise returns
    /// `Err(io)` unchanged so callers can fall back cleanly to TLS fragmentation.
    pub(crate) fn try_wrap(
        io: BoxStream,
        opt: DecoyOptions,
        env: Option<Arc<dyn DecoyEnvLookup>>,
        fragment: Option<crate::TlsFragmentOptions>,
        tasks: Tasks,
    ) -> Result<BoxStream, BoxStream> {
        if !DECOY_SUPPORTED {
            return Err(io);
        }
        let Some(tcp) = io.tcp() else {
            tracing::debug!("decoy222: skipping non-TCP stream");
            return Err(io);
        };
        let Ok(sock) = clone_borrowed_tcp(raw_socket_of(tcp)) else {
            return Err(io);
        };
        if let Err(err) = tcp_is_eligible_for_decoy(&sock) {
            tracing::debug!("decoy222: skipping ineligible TCP socket: {err}");
            return Err(io);
        }
        let (Ok(local), Ok(remote)) = (sock.local_addr(), sock.peer_addr()) else {
            return Err(io);
        };
        Ok(Box::new(Self {
            inner: io,
            sock: Some(sock),
            local,
            remote,
            opt,
            fragment,
            env,
            tasks,
            phase: Phase::First,
            pending: None,
            watch_cancel: None,
            sid: None,
            sid_buf: [0u8; 80],
            sid_seen: 0,
        }))
    }

    #[cfg(test)]
    pub(crate) fn wrap(
        io: BoxStream,
        opt: DecoyOptions,
        env: Option<Arc<dyn DecoyEnvLookup>>,
        tasks: Tasks,
    ) -> BoxStream {
        Self::try_wrap(io, opt, env, None, tasks).unwrap_or_else(|io| io)
    }

    fn start_job(&mut self, data: Vec<u8>, skip: usize, first: bool) -> io::Result<()> {
        let Some(ref owned) = self.sock else {
            return Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "decoy socket already released",
            ));
        };
        let sock = owned.try_clone()?;
        let env = self.env.as_ref().and_then(|e| e.current_sockets());
        let args = JobArgs {
            data,
            skip,
            first,
            sock,
            local: self.local,
            remote: self.remote,
            opt: self.opt.clone(),
            fragment: self.fragment.clone(),
            env,
        };
        let handle = self.tasks.spawn_blocking(move || run_decoy_job(args));
        self.pending = Some(PendingDecoy { handle });
        Ok(())
    }

    fn poll_pending(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<usize>> {
        let Some(pending) = self.pending.as_mut() else {
            return Poll::Ready(Ok(0));
        };
        let joined = ready!(Pin::new(&mut pending.handle).poll(cx));
        self.pending = None;
        let outcome = joined.map_err(io::Error::other)??;
        if let Some(cleanup) = outcome.cleanup {
            drop(self.tasks.spawn_blocking(move || cleanup.run()));
        }
        if let Some(watch) = outcome.watch {
            if let Some(sid) = &watch.sid {
                self.sid = Some(Arc::clone(sid));
            }
            self.watch_cancel = Some(WatchCancelGuard::new(Arc::clone(&watch.cancel)));
            self.tasks.spawn(watch_decoy(watch));
        }
        if outcome.advance_after_first {
            self.phase = Phase::AfterFirst;
        } else {
            self.phase = Phase::Passthrough;
            self.sock = None;
        }
        Poll::Ready(Ok(outcome.original_len))
    }
}

fn pick_drop(args: &JobArgs, key: &str) -> Option<DecoyDrop> {
    let ipv6 = args.remote.is_ipv6();
    match args.opt.drop {
        DecoyDropMode::Ttl(t) => {
            let d = DecoyDrop::Ttl(t);
            drop_usable(d, ipv6).then_some(d)
        }
        DecoyDropMode::IpOptions => {
            drop_usable(DecoyDrop::IpOptions, ipv6).then_some(DecoyDrop::IpOptions)
        }
        DecoyDropMode::TcpMd5 => drop_usable(DecoyDrop::TcpMd5, ipv6).then_some(DecoyDrop::TcpMd5),
        DecoyDropMode::Auto => {
            let prepare = |raw: RawSocket, is_v6: bool, dst: IpAddr| -> io::Result<()> {
                let Some((factory, opts)) = &args.env else {
                    return Ok(());
                };
                factory.prepare_foreign(raw, is_v6, Some(dst), opts)
            };
            let ttl = GLOBAL_TTLS.decoy_ttl(key, Instant::now(), || {
                measure_hop(&args.sock, args.remote, &prepare)
            });
            for _ in 0..2 {
                if ttl > 0 && GLOBAL_TTLS.works(key, DecoyDrop::KIND_TTL) {
                    return Some(DecoyDrop::Ttl(ttl));
                }
                for candidate in [DecoyDrop::IpOptions, DecoyDrop::TcpMd5] {
                    if drop_usable(candidate, ipv6)
                        && GLOBAL_TTLS.works(key, candidate.kind_index())
                    {
                        return Some(candidate);
                    }
                }
                GLOBAL_TTLS.forgive(key);
            }
            None
        }
    }
}

fn write_all_std(sock: &mut std::net::TcpStream, bytes: &[u8]) -> io::Result<()> {
    use std::io::Write;
    let mut off = 0;
    while let Some(rem) = bytes.get(off..) {
        if rem.is_empty() {
            return Ok(());
        }
        match sock.write(rem) {
            Ok(0) => return Err(io::Error::from(io::ErrorKind::WriteZero)),
            Ok(n) => off += n,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

struct FallbackData<'a> {
    prefix: &'a [u8],
    payload: &'a [u8],
    original_len: usize,
}

fn write_fragmented_std(
    sock: &mut std::net::TcpStream,
    records: &[Vec<u8>],
    tail: &[u8],
    opts: &crate::TlsFragmentOptions,
) -> io::Result<()> {
    for (idx, rec) in records.iter().enumerate() {
        write_all_std(sock, rec)?;
        if idx + 1 < records.len() {
            let delay_ms = crate::fragment::pick_interval_ms(opts, idx);
            if delay_ms > 0 {
                std::thread::sleep(Duration::from_millis(u64::from(delay_ms)));
            }
        }
    }
    if !tail.is_empty() {
        write_all_std(sock, tail)?;
    }
    Ok(())
}

fn unchanged(
    mut sock: std::net::TcpStream,
    data: FallbackData<'_>,
    strict: bool,
    fragment: Option<&crate::TlsFragmentOptions>,
    why: &str,
) -> io::Result<DecoyOutcome> {
    if strict {
        return Err(io::Error::other(format!("decoy222 strict: {why}")));
    }
    if !data.prefix.is_empty() {
        write_all_std(&mut sock, data.prefix)?;
    }
    if let Some(opts) = fragment
        && let Some((records, tail)) = crate::fragment::split_for_fallback(data.payload, opts)
    {
        tracing::warn!("decoy222: falling back to TLS fragment, {why}");
        write_fragmented_std(&mut sock, &records, &tail, opts)?;
        return Ok(DecoyOutcome {
            original_len: data.original_len,
            cleanup: None,
            watch: None,
            advance_after_first: false,
        });
    }
    tracing::warn!("decoy222: sent unchanged, {why}");
    write_all_std(&mut sock, data.payload)?;
    Ok(DecoyOutcome {
        original_len: data.original_len,
        cleanup: None,
        watch: None,
        advance_after_first: false,
    })
}

fn run_decoy_job(mut args: JobArgs) -> io::Result<DecoyOutcome> {
    let original_len = args.data.len();
    let pre = args.data.get(..args.skip).unwrap_or_default();
    let payload = args.data.get(args.skip..).unwrap_or_default();
    let plan = match build_decoy_plan(payload, &args.opt) {
        Ok(p) => p,
        Err(why) => {
            return unchanged(
                args.sock,
                FallbackData {
                    prefix: pre,
                    payload,
                    original_len,
                },
                args.opt.strict,
                args.fragment.as_ref(),
                why,
            );
        }
    };
    if let Some(why) = plan.fallback_why
        && args.opt.strict
    {
        return unchanged(
            args.sock,
            FallbackData {
                prefix: pre,
                payload,
                original_len,
            },
            true,
            None,
            why,
        );
    }
    let key = if args.opt.drop == DecoyDropMode::Auto {
        ttl_key(args.local, args.remote)
    } else {
        String::new()
    };
    let Some(drop) = pick_drop(&args, &key) else {
        return unchanged(
            args.sock,
            FallbackData {
                prefix: pre,
                payload,
                original_len,
            },
            args.opt.strict,
            args.fragment.as_ref(),
            "no usable drop mode",
        );
    };
    let before = tcp_snapshot(&args.sock);
    if !pre.is_empty() {
        write_all_std(&mut args.sock, pre)?;
    }
    let sent = Instant::now();
    let sid = if args.first
        && matches!(drop, DecoyDrop::Ttl(_))
        && let Some(decoy_sid) = hello_session_id(&plan.decoy)
        && hello_session_id(&args.data) != Some(decoy_sid)
    {
        Some(Arc::new(SharedSid {
            sid: std::sync::Mutex::new(Some(decoy_sid.to_vec())),
            reported: AtomicBool::new(false),
            key: key.clone(),
            drop,
        }))
    } else {
        None
    };
    match send_decoy_blocking(&args.sock, args.remote, &plan.real, &plan.decoy, drop) {
        Ok(cleanup) => {
            if !plan.tail.is_empty()
                && let Err(err) = write_all_std(&mut args.sock, &plan.tail)
            {
                if let Some(c) = cleanup {
                    c.run();
                }
                return Err(err);
            }
            let watch = if args.first
                && let Some(before_snap) = before
            {
                Some(WatchSpec {
                    sock: args.sock,
                    before: before_snap,
                    drop,
                    end: args.skip.saturating_add(plan.real.len()),
                    sent,
                    key,
                    sid: sid.clone(),
                    cancel: Arc::new(AtomicBool::new(false)),
                })
            } else {
                None
            };
            tracing::debug!("decoy222: {} decoy sent with {drop:?}", plan.how);
            Ok(DecoyOutcome {
                original_len,
                cleanup,
                watch,
                advance_after_first: args.first,
            })
        }
        Err(err) if !err.queued => {
            let rest = args.data.get(args.skip..).unwrap_or_default();
            unchanged(
                args.sock,
                FallbackData {
                    prefix: &[],
                    payload: rest,
                    original_len,
                },
                args.opt.strict,
                args.fragment.as_ref(),
                &err.source.to_string(),
            )
        }
        Err(err) => Err(err.source),
    }
}

async fn watch_decoy(spec: WatchSpec) {
    watch_decoy_with(spec, &GLOBAL_TTLS).await;
}

fn report_decoy_reached(spec: &WatchSpec, ttls: &TtlCache) {
    if let Some(sid) = &spec.sid {
        sid.report_reached();
    } else if !spec.key.is_empty() {
        ttls.reached(&spec.key, spec.drop);
    }
}

fn is_clean_ack(before: TcpSnapshot, info: TcpSnapshot, end: usize) -> bool {
    info.bytes_acked.saturating_sub(before.bytes_acked) >= end as u64
        && info.bytes_retrans == before.bytes_retrans
        && info.total_retrans == before.total_retrans
}

fn finalize_cancelled_watch(spec: &WatchSpec, info: TcpSnapshot, ttls: &TtlCache) {
    if is_clean_ack(spec.before, info, spec.end) {
        report_decoy_reached(spec, ttls);
        return;
    }
    if spec.key.is_empty()
        || spec
            .sid
            .as_ref()
            .is_some_and(|s| s.reported.load(Ordering::Relaxed))
    {
        return;
    }
    let got = info
        .bytes_received
        .saturating_sub(spec.before.bytes_received);
    let closed = info.closed || info.close_wait;
    let answered = got > 1 || (got == 1 && !closed);
    if !answered && spec.sent.elapsed() >= Duration::from_secs(1) {
        ttls.failed(&spec.key, spec.drop);
    }
}

async fn watch_decoy_with(spec: WatchSpec, ttls: &TtlCache) {
    let mut last = spec.before;
    let ack_deadline = Instant::now() + ACK_WAIT;
    let mut wait = Duration::from_millis(5);
    while Instant::now() < ack_deadline {
        if spec.cancel.load(Ordering::Relaxed) {
            let final_info = tcp_snapshot(&spec.sock).unwrap_or(last);
            finalize_cancelled_watch(&spec, final_info, ttls);
            return;
        }
        let Some(info) = tcp_snapshot(&spec.sock) else {
            return;
        };
        last = info;
        if info.bytes_acked.saturating_sub(spec.before.bytes_acked) >= spec.end as u64 {
            if is_clean_ack(spec.before, info, spec.end) {
                report_decoy_reached(&spec, ttls);
                return;
            }
            break;
        }
        if info.closed {
            break;
        }
        tokio::time::sleep(wait).await;
        wait = (wait * 2).min(Duration::from_millis(100));
    }
    if spec.key.is_empty() {
        return;
    }
    let verdict_deadline = Instant::now() + VERDICT_WAIT;
    let mut info = last;
    loop {
        if spec.cancel.load(Ordering::Relaxed) {
            let final_info = tcp_snapshot(&spec.sock).unwrap_or(info);
            finalize_cancelled_watch(&spec, final_info, ttls);
            return;
        }
        let got = info
            .bytes_received
            .saturating_sub(spec.before.bytes_received);
        let closed = info.closed || info.close_wait;
        if got > 1 || (got == 1 && !closed) {
            if !spec
                .sid
                .as_ref()
                .is_some_and(|s| s.reported.load(Ordering::Relaxed))
            {
                ttls.worked(&spec.key);
            }
            return;
        }
        if closed || Instant::now() >= verdict_deadline {
            if spec
                .sid
                .as_ref()
                .is_some_and(|s| s.reported.load(Ordering::Relaxed))
            {
                return;
            }
            if spec.sent.elapsed() >= Duration::from_secs(1) {
                ttls.failed(&spec.key, spec.drop);
            }
            return;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
        let Some(next) = tcp_snapshot(&spec.sock) else {
            return;
        };
        info = next;
    }
}

impl AsyncRead for DecoyStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        ready!(Pin::new(&mut this.inner).poll_read(cx, buf))?;
        let newly = buf.filled().get(before..).unwrap_or_default();
        if !newly.is_empty() && this.sid.is_some() {
            let avail = this.sid_buf.len().saturating_sub(this.sid_seen);
            let take = newly.len().min(avail);
            if let (Some(dst), Some(src)) = (
                this.sid_buf.get_mut(this.sid_seen..this.sid_seen + take),
                newly.get(..take),
            ) {
                dst.copy_from_slice(src);
                this.sid_seen += take;
            }
            if this.sid_buf.first() != Some(&super::plan::TLS_HANDSHAKE_RECORD) {
                this.sid = None;
                this.sid_seen = 0;
            } else if this.sid_seen > super::plan::TLS_SESSION_ID_AT {
                let sid_len = usize::from(
                    this.sid_buf
                        .get(super::plan::TLS_SESSION_ID_AT)
                        .copied()
                        .unwrap_or(0),
                );
                let need = super::plan::TLS_SESSION_ID_AT
                    .saturating_add(1)
                    .saturating_add(sid_len)
                    .min(this.sid_buf.len());
                if this.sid_seen >= need {
                    if let Some(sid) = this.sid.take() {
                        sid.check_server_reply(
                            this.sid_buf.get(..this.sid_seen).unwrap_or_default(),
                        );
                    }
                    this.sid_seen = 0;
                }
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncWrite for DecoyStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if this.pending.is_some() {
            return this.poll_pending(cx);
        }
        match this.phase {
            Phase::First => {
                this.start_job(buf.to_vec(), 0, true)?;
                this.poll_pending(cx)
            }
            Phase::AfterFirst => {
                if is_change_cipher_spec(buf) {
                    return Pin::new(&mut this.inner).poll_write(cx, buf);
                }
                if let Some(at) = second_hello_at(buf) {
                    this.start_job(buf.to_vec(), at, false)?;
                    this.poll_pending(cx)
                } else {
                    this.phase = Phase::Passthrough;
                    this.sock = None;
                    Pin::new(&mut this.inner).poll_write(cx, buf)
                }
            }
            Phase::Passthrough => Pin::new(&mut this.inner).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pending.is_some() {
            let _ = ready!(this.poll_pending(cx))?;
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.pending.is_some() {
            let _ = ready!(this.poll_pending(cx))?;
        }
        Pin::new(&mut this.inner).poll_shutdown(cx)
    }
}

impl Stream for DecoyStream {
    stream_policy!(inner;
        forward: read_requirements, write_requirements, peer_addr, needs_handshake, direct;
        default: poll_read_buffer, poll_write_buffer;
        own: tcp, into_tcp, into_split);

    fn tcp(&self) -> Option<&tokio::net::TcpStream> {
        if matches!(self.phase, Phase::Passthrough) && self.pending.is_none() && self.sid.is_none()
        {
            self.inner.tcp()
        } else {
            None
        }
    }

    fn into_tcp(mut self: Box<Self>) -> Result<concord_common::OwnedTcp, BoxStream> {
        if matches!(self.phase, Phase::Passthrough) && self.pending.is_none() && self.sid.is_none()
        {
            if let Some(guard) = self.watch_cancel.as_mut() {
                guard.disarm();
            }
            self.inner.into_tcp()
        } else {
            Err(self)
        }
    }

    fn into_split(mut self: Box<Self>) -> (BoxRead, BoxWrite) {
        if matches!(self.phase, Phase::Passthrough) && self.pending.is_none() && self.sid.is_none()
        {
            if let Some(guard) = self.watch_cancel.as_mut() {
                guard.disarm();
            }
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
    async fn poll_read_buffers_record_io_chunks_to_detect_echoed_session_id() {
        let (client_io, mut server_io) = tokio::io::duplex(256);
        let (std_client, _std_server) = concord_test_support::std_tcp_pair();
        let local = std_client
            .local_addr()
            .unwrap_or_else(|_| std::net::SocketAddr::from(([127, 0, 0, 1], 0)));
        let remote = std_client
            .peer_addr()
            .unwrap_or_else(|_| std::net::SocketAddr::from(([127, 0, 0, 1], 0)));
        let expected_sid = vec![0xAB; 32];
        let shared = Arc::new(SharedSid {
            sid: std::sync::Mutex::new(Some(expected_sid.clone())),
            reported: AtomicBool::new(false),
            key: String::new(),
            drop: DecoyDrop::Ttl(6),
        });
        let mut stream = DecoyStream {
            inner: Box::new(client_io),
            sock: Some(std_client),
            local,
            remote,
            opt: DecoyOptions {
                sni: "cdn.example.com".into(),
                method: super::super::DecoyMethod::Hello,
                drop: DecoyDropMode::Ttl(6),
                strict: false,
                hex: Vec::new(),
            },
            fragment: None,
            env: None,
            tasks: Tasks::new(
                Default::default(),
                Default::default(),
                tokio::runtime::Handle::current(),
            ),
            phase: Phase::Passthrough,
            pending: None,
            watch_cancel: None,
            sid: Some(Arc::clone(&shared)),
            sid_buf: [0u8; 80],
            sid_seen: 0,
        };

        let mut server_hello = vec![0x16, 0x03, 0x03, 0x00, 0x4A];
        server_hello.extend_from_slice(&[0x02, 0x00, 0x00, 0x46]); // ServerHello header
        server_hello.extend_from_slice(&[0x03, 0x03]); // legacy_version
        server_hello.extend_from_slice(&[0x11; 32]); // random
        server_hello.push(32); // session_id_len
        server_hello.extend_from_slice(&expected_sid);
        server_hello.extend_from_slice(&[0x13, 0x01, 0x00]);
        server_io.write_all(&server_hello).await.ok();

        // Simulate RecordIo reading the 5-byte TLS record header first, then body.
        let mut hdr = [0u8; 5];
        stream.read_exact(&mut hdr).await.ok();
        assert!(!shared.reported.load(Ordering::Relaxed));
        assert!(stream.sid.is_some());

        let mut rest = vec![0u8; server_hello.len() - 5];
        stream.read_exact(&mut rest).await.ok();
        assert!(shared.reported.load(Ordering::Relaxed));
        assert!(stream.sid.is_none());
    }

    #[tokio::test]
    async fn watch_decoy_cancelled_after_timeout_still_records_failed() {
        let cache = TtlCache::new(Duration::from_secs(60));
        let now = Instant::now();
        let key = "v4:10.0.0.1->198.51.100.0/24";
        let ttl = cache.decoy_ttl(key, now, || 10);
        assert_eq!(ttl, 8);

        // Two rounds of 2 cancelled timeouts (>=1s) separated by a TTL_RETRY re-probe
        // should reach TTL_STRIKE_LIMIT and disable KIND_TTL.
        for round in 0..2u64 {
            let probe_at = now + Duration::from_secs(round * 601);
            let active_ttl = cache.decoy_ttl(key, probe_at, || 10);
            for _ in 0..2 {
                let (client, _server) = concord_test_support::std_tcp_pair();
                let before = TcpSnapshot::default();
                let cancel = Arc::new(AtomicBool::new(true));
                let spec = WatchSpec {
                    sock: client,
                    before,
                    end: 64,
                    key: key.into(),
                    drop: DecoyDrop::Ttl(active_ttl),
                    sent: Instant::now()
                        .checked_sub(Duration::from_secs(2))
                        .unwrap_or_else(Instant::now),
                    sid: None,
                    cancel,
                };
                watch_decoy_with(spec, &cache).await;
            }
        }
        assert!(
            !cache.works(key, DecoyDrop::KIND_TTL),
            "repeated cancelled timeouts after >=1s must trigger failed() and disable TTL drop"
        );
    }

    #[tokio::test]
    async fn watch_decoy_clean_ack_does_not_call_worked_and_allows_ttl_escape() {
        use std::io::Write;
        let cache = TtlCache::new(Duration::from_secs(60));
        let now = Instant::now();
        let key = "v4:10.0.0.2->198.51.100.0/24";
        let _ = cache.decoy_ttl(key, now, || 4); // hop=4 -> cap=3, starts margin=2 (ttl=2)
        // Push margin to cap=3 (ttl=1)
        cache.reached(key, DecoyDrop::Ttl(2));
        // First cap reach sets max_margin_reaches=1 and expires entry for re-probe
        // Second cap reach after re-probe must disable KIND_TTL even if server replies with alert.
        for round in 0..2 {
            let (mut client, mut server) = concord_test_support::std_tcp_pair();
            let before = tcp_snapshot(&client).unwrap_or_default();
            let _ = client.write_all(b"decoy-hello-payload");
            // Server sends a TLS alert / HTTP 400 response right away (> 1 byte)
            let _ = server.write_all(&[0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28]);
            let current_ttl = if round == 0 {
                1
            } else {
                // Re-measure hop=4 and push back to cap=3
                let t = cache.decoy_ttl(key, now + Duration::from_secs(1), || 4);
                assert_eq!(t, 2);
                cache.reached(key, DecoyDrop::Ttl(2));
                1
            };
            let spec = WatchSpec {
                sock: client,
                before,
                end: 19,
                key: key.into(),
                drop: DecoyDrop::Ttl(current_ttl),
                sent: Instant::now(),
                sid: None,
                cancel: Arc::new(AtomicBool::new(false)),
            };
            watch_decoy_with(spec, &cache).await;
            drop(server);
        }
        assert!(
            !cache.works(key, DecoyDrop::KIND_TTL),
            "clean_ack reaching server must not be cleared by worked() on server reply"
        );
    }

    #[test]
    fn unchanged_runtime_fallback_applies_tls_fragment_when_configured() {
        use std::io::Read;
        let hello =
            super::super::plan::build_compact_client_hello("fallback.example.com").unwrap();
        let (client, mut server) = concord_test_support::std_tcp_pair();
        let frag = crate::TlsFragmentOptions {
            lengths: vec![(15, 25)],
            intervals_ms: vec![(0, 0)],
            max_split: 0,
            mode: crate::FragmentMode::Tls,
        };
        let outcome = unchanged(
            client,
            FallbackData {
                prefix: &[],
                payload: &hello,
                original_len: hello.len(),
            },
            false,
            Some(&frag),
            "no usable drop mode",
        )
        .unwrap();
        assert_eq!(outcome.original_len, hello.len());
        assert!(!outcome.advance_after_first);

        let mut got = Vec::new();
        server.read_to_end(&mut got).unwrap();
        let mut records = 0usize;
        let mut body = Vec::new();
        let mut i = 0usize;
        while i + 5 <= got.len() {
            assert_eq!(got[i], 0x16);
            let len = (usize::from(got[i + 3]) << 8) | usize::from(got[i + 4]);
            body.extend_from_slice(&got[i + 5..i + 5 + len]);
            records += 1;
            i += 5 + len;
        }
        assert_eq!(i, got.len());
        assert!(
            records >= 2,
            "runtime decoy fallback must split ClientHello into >=2 TLS records, got {records}"
        );
        assert_eq!(
            concord_common::tls_wire::sniff_client_hello_sni(&body).ok(),
            Some(b"fallback.example.com".as_slice())
        );
    }
}
