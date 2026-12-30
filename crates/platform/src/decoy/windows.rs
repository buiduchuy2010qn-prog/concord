use std::ffi::c_void;
use std::fs::{self, File};
use std::io::{self, Seek, SeekFrom, Write};
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::{AsRawSocket, FromRawHandle, RawHandle};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Condvar, Mutex, Once};
use std::time::{Duration, Instant};

use concord_common::RawSocket;
use concord_common::sync::lock;
use socket2::{Domain, Protocol, Socket, Type};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_IO_PENDING, ERROR_NOT_FOUND, GENERIC_READ, GENERIC_WRITE, HANDLE,
    INVALID_HANDLE_VALUE, WAIT_OBJECT_0,
};
use windows_sys::Win32::Networking::WinSock::{
    INVALID_SOCKET, IP_OPTIONS, IP_TTL, IPPROTO_IP, IPPROTO_IPV6, IPV6_UNICAST_HOPS,
    LPFN_TRANSMITFILE, POLLERR, POLLHUP, POLLNVAL, POLLWRNORM, SIO_GET_EXTENSION_FUNCTION_POINTER,
    SIO_TCP_INFO, SOCKET, SOCKET_ERROR, TCP_INFO_v0, TCPSTATE_CLOSE_WAIT, TCPSTATE_CLOSED,
    TCPSTATE_ESTABLISHED, TF_USE_KERNEL_APC, TF_WRITE_BEHIND, WSAEWOULDBLOCK, WSAGetLastError,
    WSAID_TRANSMITFILE, WSAIoctl, WSAPOLLFD, WSAPoll, getsockopt, setsockopt,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_ALWAYS, CreateFileW, FILE_ATTRIBUTE_TEMPORARY, FILE_FLAG_DELETE_ON_CLOSE,
    FILE_SHARE_READ, FILE_SHARE_WRITE,
};
use windows_sys::Win32::System::IO::{CancelIoEx, OVERLAPPED};
use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE, WaitForSingleObject};

use super::{DecoyCleanup, DecoyDrop, DecoySendError, TcpSnapshot, search_hop};

pub(super) const DECOY_SUPPORTED: bool = true;

const DECOY_QUEUE_WAIT: Duration = Duration::from_secs(1);
const DECOY_ACK_WAIT: Duration = Duration::from_secs(5);
const SLOT_WAIT: Duration = Duration::from_secs(6);
const DECOY_POLL: Duration = Duration::from_millis(1);
const DECOY_SETTLE_MIN: Duration = Duration::from_millis(5);
const DECOY_SETTLE_MAX: Duration = Duration::from_millis(500);
const HOP_WAIT_MAX: Duration = Duration::from_millis(2500);
const HOP_GRACE_MIN: Duration = Duration::from_millis(20);
const IP_OPTION_NOPS: [u8; 4] = [1, 1, 1, 1];

// Client Windows runs at most two TransmitFile calls concurrently system-wide.
static SLOTS: (Mutex<usize>, Condvar) = (Mutex::new(2), Condvar::new());
static FILE_SERIAL: AtomicU64 = AtomicU64::new(1);
static SWEEP_STALE: Once = Once::new();

struct SlotGuard;

impl SlotGuard {
    fn acquire() -> Option<Self> {
        let (mu, cvar) = &SLOTS;
        let deadline = Instant::now() + SLOT_WAIT;
        let mut avail = lock(mu);
        while *avail == 0 {
            let remain = deadline.saturating_duration_since(Instant::now());
            if remain.is_zero() {
                return None;
            }
            let (next, _) = cvar
                .wait_timeout(avail, remain)
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            avail = next;
        }
        *avail -= 1;
        Some(Self)
    }
}

impl Drop for SlotGuard {
    fn drop(&mut self) {
        let (mu, cvar) = &SLOTS;
        let mut avail = lock(mu);
        *avail += 1;
        cvar.notify_one();
    }
}

pub(super) fn drop_usable(drop: DecoyDrop, ipv6: bool) -> bool {
    match drop {
        DecoyDrop::Ttl(_) => true,
        DecoyDrop::IpOptions => !ipv6,
        // TcpMd5 requires WinDivert (administrator + kernel driver), not used here.
        DecoyDrop::TcpMd5 => false,
    }
}

pub(super) fn tcp_is_eligible_for_decoy(_stream: &TcpStream) -> io::Result<()> {
    Ok(())
}

fn handle_info(s: SOCKET) -> Option<TCP_INFO_v0> {
    let version: u32 = 0;
    let mut returned: u32 = 0;
    let mut info = TCP_INFO_v0::default();
    // SAFETY: `s` is a valid TCP socket and `version`/`info`/`returned` describe valid buffers.
    let rc = unsafe {
        WSAIoctl(
            s,
            SIO_TCP_INFO,
            std::ptr::from_ref(&version).cast::<c_void>(),
            std::mem::size_of::<u32>() as u32,
            std::ptr::from_mut(&mut info).cast::<c_void>(),
            std::mem::size_of::<TCP_INFO_v0>() as u32,
            &mut returned,
            std::ptr::null_mut(),
            None,
        )
    };
    (rc == 0).then_some(info)
}

pub(super) fn tcp_snapshot(stream: &TcpStream) -> Option<TcpSnapshot> {
    let info = handle_info(stream.as_raw_socket() as SOCKET)?;
    Some(TcpSnapshot {
        bytes_acked: info.BytesOut.saturating_sub(u64::from(info.BytesInFlight)),
        bytes_received: info.BytesIn,
        bytes_retrans: u64::from(info.BytesRetrans),
        total_retrans: info.FastRetrans.saturating_add(info.TimeoutEpisodes),
        rtt_us: info.RttUs,
        rttvar_us: 0,
        in_flight: info.BytesInFlight,
        established: info.State == TCPSTATE_ESTABLISHED,
        close_wait: info.State == TCPSTATE_CLOSE_WAIT,
        closed: info.State == TCPSTATE_CLOSED,
    })
}

fn last_wsa_error() -> io::Error {
    // SAFETY: reads thread-local Winsock error set by the failing call.
    io::Error::from_raw_os_error(unsafe { WSAGetLastError() })
}

fn is_native_ipv6(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V6(v6) if v6.to_ipv4_mapped().is_none())
}

fn ttl_sockopt(ipv6: bool) -> (i32, i32) {
    if ipv6 {
        (IPPROTO_IPV6, IPV6_UNICAST_HOPS)
    } else {
        (IPPROTO_IP, IP_TTL)
    }
}

enum UndoDrop {
    Ttl { level: i32, opt: i32, old: i32 },
    IpOptions,
}

fn set_drop(s: SOCKET, drop: DecoyDrop, ipv6: bool) -> io::Result<UndoDrop> {
    match drop {
        DecoyDrop::Ttl(ttl) => {
            let (level, opt) = ttl_sockopt(ipv6);
            let mut old: i32 = 0;
            let mut len = std::mem::size_of::<i32>() as i32;
            // SAFETY: `s` is an open socket; `old`/`len` describe a valid `i32`.
            let grc = unsafe {
                getsockopt(
                    s,
                    level,
                    opt,
                    std::ptr::from_mut(&mut old).cast::<u8>(),
                    &mut len,
                )
            };
            if grc == SOCKET_ERROR {
                return Err(last_wsa_error());
            }
            let val = i32::from(ttl);
            // SAFETY: `s` is an open socket; `val` lives for the call.
            let src = unsafe {
                setsockopt(
                    s,
                    level,
                    opt,
                    std::ptr::from_ref(&val).cast::<u8>(),
                    std::mem::size_of::<i32>() as i32,
                )
            };
            if src == SOCKET_ERROR {
                return Err(last_wsa_error());
            }
            Ok(UndoDrop::Ttl { level, opt, old })
        }
        DecoyDrop::IpOptions => {
            // SAFETY: `s` is an open IPv4 socket; `IP_OPTION_NOPS` is valid for 4 bytes.
            let rc = unsafe {
                setsockopt(
                    s,
                    IPPROTO_IP,
                    IP_OPTIONS,
                    IP_OPTION_NOPS.as_ptr(),
                    IP_OPTION_NOPS.len() as i32,
                )
            };
            if rc == SOCKET_ERROR {
                return Err(last_wsa_error());
            }
            Ok(UndoDrop::IpOptions)
        }
        DecoyDrop::TcpMd5 => Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "TCP MD5 drop requires WinDivert on Windows",
        )),
    }
}

fn undo_drop(s: SOCKET, undo: UndoDrop) -> io::Result<()> {
    match undo {
        UndoDrop::Ttl { level, opt, old } => {
            // SAFETY: `s` is an open socket; `old` lives for the call.
            let rc = unsafe {
                setsockopt(
                    s,
                    level,
                    opt,
                    std::ptr::from_ref(&old).cast::<u8>(),
                    std::mem::size_of::<i32>() as i32,
                )
            };
            if rc == SOCKET_ERROR {
                Err(last_wsa_error())
            } else {
                Ok(())
            }
        }
        UndoDrop::IpOptions => {
            // SAFETY: clearing `IP_OPTIONS` passes length 0.
            let rc = unsafe { setsockopt(s, IPPROTO_IP, IP_OPTIONS, IP_OPTION_NOPS.as_ptr(), 0) };
            if rc == SOCKET_ERROR {
                Err(last_wsa_error())
            } else {
                Ok(())
            }
        }
    }
}

fn sweep_stale_temp_files() {
    SWEEP_STALE.call_once(|| {
        if let Ok(entries) = fs::read_dir(std::env::temp_dir()) {
            for entry in entries.flatten() {
                let name = entry.file_name();
                if name.to_string_lossy().starts_with("concord-decoy-") {
                    let _ = fs::remove_file(entry.path());
                }
            }
        }
    });
}

fn create_decoy_file(decoy: &[u8]) -> io::Result<File> {
    sweep_stale_temp_files();
    let path = std::env::temp_dir().join(format!(
        "concord-decoy-{}-{}",
        std::process::id(),
        FILE_SERIAL.fetch_add(1, Ordering::Relaxed)
    ));
    let wide: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    // SAFETY: `wide` is NUL-terminated UTF-16; handle is wrapped in `File` if valid.
    let handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            std::ptr::null(),
            CREATE_ALWAYS,
            FILE_ATTRIBUTE_TEMPORARY | FILE_FLAG_DELETE_ON_CLOSE,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `handle` is exclusively owned by the returned `File`.
    let mut file = unsafe { File::from_raw_handle(handle as RawHandle) };
    file.write_all(decoy)?;
    file.seek(SeekFrom::Start(0))?;
    Ok(file)
}

/// Heap-pinned `OVERLAPPED` + event + temp file moved into `DecoyCleanup` so the kernel
/// sees stable addresses until `WaitForSingleObject` / `CancelIoEx` completes.
struct PendingTransmit {
    overlapped: Box<OVERLAPPED>,
    event: usize,
    completed_sync: bool,
    finished: bool,
    _file: File,
    socket: TcpStream,
    _slot: SlotGuard,
}

// SAFETY: `OVERLAPPED` is only accessed after the kernel completes the operation or is canceled.
unsafe impl Send for PendingTransmit {}

impl PendingTransmit {
    fn finish_inner(&mut self) {
        if self.finished {
            return;
        }
        self.finished = true;
        let event = self.event as HANDLE;
        self.event = 0;
        if event.is_null() {
            return;
        }
        if !self.completed_sync {
            // SAFETY: `event` is a valid manual-reset event handle created for this transfer.
            let wait = unsafe { WaitForSingleObject(event, DECOY_ACK_WAIT.as_millis() as u32) };
            if wait != WAIT_OBJECT_0 {
                let s = self.socket.as_raw_socket() as HANDLE;
                // SAFETY: cancels pending `TransmitFile` before freeing `self.overlapped` and `self.file`.
                let canceled = unsafe { CancelIoEx(s, self.overlapped.as_ref()) };
                if canceled != 0 {
                    // SAFETY: `CancelIoEx` accepted the cancel; wait until kernel drops `OVERLAPPED`.
                    unsafe { WaitForSingleObject(event, INFINITE) };
                } else if io::Error::last_os_error().raw_os_error() != Some(ERROR_NOT_FOUND as i32)
                {
                    // SAFETY: bounded wait if cancel failed for a non-completed reason.
                    unsafe { WaitForSingleObject(event, 1000) };
                }
            }
        }
        // SAFETY: `event` is closed once after the I/O has fully completed or was synchronous.
        unsafe { CloseHandle(event) };
    }

    fn finish(mut self) {
        self.finish_inner();
    }
}

impl Drop for PendingTransmit {
    fn drop(&mut self) {
        self.finish_inner();
    }
}

fn wait_out(s: SOCKET, before: &TCP_INFO_v0, n: u64) -> bool {
    let deadline = Instant::now() + DECOY_QUEUE_WAIT;
    while Instant::now() < deadline {
        match handle_info(s) {
            None => return false,
            Some(info) if info.BytesOut.saturating_sub(before.BytesOut) >= n => return true,
            Some(_) => std::thread::sleep(DECOY_POLL),
        }
    }
    false
}

fn load_transmit_file(s: SOCKET) -> io::Result<LPFN_TRANSMITFILE> {
    let guid = WSAID_TRANSMITFILE;
    let mut func: LPFN_TRANSMITFILE = None;
    let mut returned: u32 = 0;
    // SAFETY: `guid`, `func`, and `returned` are valid stack slots for `SIO_GET_EXTENSION_FUNCTION_POINTER`.
    let rc = unsafe {
        WSAIoctl(
            s,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            std::ptr::from_ref(&guid).cast::<c_void>(),
            std::mem::size_of_val(&guid) as u32,
            std::ptr::from_mut(&mut func).cast::<c_void>(),
            std::mem::size_of::<LPFN_TRANSMITFILE>() as u32,
            &mut returned,
            std::ptr::null_mut(),
            None,
        )
    };
    if rc == SOCKET_ERROR || func.is_none() {
        return Err(last_wsa_error());
    }
    Ok(func)
}

struct TransmitCtx {
    s: SOCKET,
    before: TCP_INFO_v0,
    file: File,
    overlapped: Box<OVERLAPPED>,
    event: usize,
    completed_sync: bool,
    socket: TcpStream,
    slot: SlotGuard,
    undo: UndoDrop,
    drop: DecoyDrop,
}

fn prepare_transmit(
    stream: &TcpStream,
    remote: SocketAddr,
    real: &[u8],
    decoy: &[u8],
    drop: DecoyDrop,
) -> Result<TransmitCtx, DecoySendError> {
    let slot = SlotGuard::acquire().ok_or_else(|| DecoySendError {
        queued: false,
        source: io::Error::new(io::ErrorKind::TimedOut, "no free TransmitFile slot"),
    })?;
    let s = stream.as_raw_socket() as SOCKET;
    let before = handle_info(s).ok_or_else(|| DecoySendError {
        queued: false,
        source: io::Error::new(
            io::ErrorKind::Unsupported,
            "Windows 10 1703+ required for SIO_TCP_INFO",
        ),
    })?;
    let transmit_file = load_transmit_file(s)
        .ok()
        .flatten()
        .ok_or_else(|| DecoySendError {
            queued: false,
            source: io::Error::new(
                io::ErrorKind::Unsupported,
                "TransmitFile extension unavailable",
            ),
        })?;
    let file = create_decoy_file(decoy).map_err(|source| DecoySendError {
        queued: false,
        source,
    })?;
    // SAFETY: creates an unnamed manual-reset event initialized to unsignaled.
    let event = unsafe { CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()) };
    if event.is_null() {
        return Err(DecoySendError {
            queued: false,
            source: io::Error::last_os_error(),
        });
    }
    let mut overlapped = Box::new(OVERLAPPED::default());
    // Low bit keeps completion off any IOCP associated with the socket.
    overlapped.hEvent = ((event as usize) | 1) as HANDLE;
    let undo = set_drop(s, drop, is_native_ipv6(remote.ip())).map_err(|source| {
        // SAFETY: `event` was never handed to `TransmitFile` yet.
        unsafe { CloseHandle(event) };
        DecoySendError {
            queued: false,
            source,
        }
    })?;
    let file_handle = std::os::windows::io::AsRawHandle::as_raw_handle(&file) as HANDLE;
    let n = real.len() as u32;
    // SAFETY: `overlapped` is heap-allocated and kept alive in `PendingTransmit` until waited/canceled.
    let ok = unsafe {
        transmit_file(
            s,
            file_handle,
            n,
            n,
            overlapped.as_mut(),
            std::ptr::null(),
            TF_USE_KERNEL_APC | TF_WRITE_BEHIND,
        )
    };
    let completed_sync = ok != 0;
    if !completed_sync {
        let err = last_wsa_error();
        if err.raw_os_error() != Some(ERROR_IO_PENDING as i32) {
            let _ = undo_drop(s, undo);
            // SAFETY: `TransmitFile` failed immediately, so `event` is unused.
            unsafe { CloseHandle(event) };
            return Err(DecoySendError {
                queued: false,
                source: io::Error::new(err.kind(), format!("TransmitFile failed: {err}")),
            });
        }
    }
    let socket = match stream.try_clone() {
        Ok(c) => c,
        Err(source) => {
            if !completed_sync {
                // SAFETY: cancel and wait so `overlapped` is safe to drop.
                let canceled = unsafe { CancelIoEx(s as HANDLE, overlapped.as_ref()) };
                if canceled != 0 {
                    unsafe { WaitForSingleObject(event, INFINITE) };
                } else if io::Error::last_os_error().raw_os_error() != Some(ERROR_NOT_FOUND as i32)
                {
                    unsafe { WaitForSingleObject(event, 1000) };
                }
            }
            // SAFETY: `event` is closed once after the I/O has settled.
            unsafe { CloseHandle(event) };
            let _ = undo_drop(s, undo);
            return Err(DecoySendError {
                queued: true,
                source,
            });
        }
    };
    Ok(TransmitCtx {
        s,
        before,
        file,
        overlapped,
        event: event as usize,
        completed_sync,
        socket,
        slot,
        undo,
        drop,
    })
}

pub(super) fn send_decoy_blocking(
    stream: &TcpStream,
    remote: SocketAddr,
    real: &[u8],
    decoy: &[u8],
    drop: DecoyDrop,
) -> Result<Option<DecoyCleanup>, DecoySendError> {
    let ctx = prepare_transmit(stream, remote, real, decoy, drop)?;
    finish_transmit(ctx, real)
}

fn finish_transmit(
    mut ctx: TransmitCtx,
    real: &[u8],
) -> Result<Option<DecoyCleanup>, DecoySendError> {
    let mut write_err = None;
    if !wait_out(ctx.s, &ctx.before, real.len() as u64) {
        write_err = Some(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("decoy was not sent within {DECOY_QUEUE_WAIT:?}"),
        ));
    } else {
        let settle = Duration::from_micros(u64::from(ctx.before.RttUs))
            .clamp(DECOY_SETTLE_MIN, DECOY_SETTLE_MAX);
        std::thread::sleep(settle);
        if let Err(err) = ctx
            .file
            .seek(SeekFrom::Start(0))
            .and_then(|_| ctx.file.write_all(real))
        {
            write_err = Some(err);
        }
    }
    let restore_err = undo_drop(ctx.s, ctx.undo);
    let drop = ctx.drop;
    let pending = PendingTransmit {
        overlapped: ctx.overlapped,
        event: ctx.event,
        completed_sync: ctx.completed_sync,
        finished: false,
        _file: ctx.file,
        socket: ctx.socket,
        _slot: ctx.slot,
    };
    if let Some(source) = write_err {
        pending.finish();
        return Err(DecoySendError {
            queued: true,
            source,
        });
    }
    if let Err(err) = restore_err {
        pending.finish();
        return Err(DecoySendError {
            queued: true,
            source: io::Error::new(
                err.kind(),
                format!("failed to restore socket after {drop:?}: {err}"),
            ),
        });
    }
    Ok(Some(DecoyCleanup::new(move || pending.finish())))
}

enum ProbeStart {
    Connected,
    Pending(Socket),
    Failed,
}

fn start_ttl_probe(
    remote: SocketAddr,
    local_ip: IpAddr,
    ttl: i32,
    prepare: &(dyn Fn(RawSocket, bool, IpAddr) -> io::Result<()> + Sync),
) -> ProbeStart {
    let domain = if remote.is_ipv6() {
        Domain::IPV6
    } else {
        Domain::IPV4
    };
    let Ok(socket) = Socket::new(domain, Type::STREAM, Some(Protocol::TCP)) else {
        return ProbeStart::Failed;
    };
    let raw = RawSocket(socket.as_raw_socket() as i64);
    if prepare(raw, remote.is_ipv6(), remote.ip()).is_err() {
        return ProbeStart::Failed;
    }
    let local = SocketAddr::new(local_ip, 0);
    if socket.bind(&local.into()).is_err() {
        return ProbeStart::Failed;
    }
    let (level, opt) = ttl_sockopt(is_native_ipv6(remote.ip()));
    let val = ttl;
    // SAFETY: `socket` is open and `val` lives for the call.
    let rc = unsafe {
        setsockopt(
            socket.as_raw_socket() as SOCKET,
            level,
            opt,
            std::ptr::from_ref(&val).cast::<u8>(),
            std::mem::size_of::<i32>() as i32,
        )
    };
    if rc == SOCKET_ERROR {
        return ProbeStart::Failed;
    }
    let _ = socket.set_linger(Some(Duration::ZERO));
    if socket.set_nonblocking(true).is_err() {
        return ProbeStart::Failed;
    }
    match socket.connect(&remote.into()) {
        Ok(()) => ProbeStart::Connected,
        Err(err)
            if err.kind() == io::ErrorKind::WouldBlock
                || err.raw_os_error() == Some(WSAEWOULDBLOCK) =>
        {
            ProbeStart::Pending(socket)
        }
        Err(_) => ProbeStart::Failed,
    }
}

fn poll_hop_round(
    remote: SocketAddr,
    local_ip: IpAddr,
    ttls: &[i32],
    wait: Duration,
    prepare: &(dyn Fn(RawSocket, bool, IpAddr) -> io::Result<()> + Sync),
) -> i32 {
    let mut hop = 0;
    let mut sockets = Vec::with_capacity(ttls.len());
    let mut pending_ttls = Vec::with_capacity(ttls.len());
    let mut polls = Vec::with_capacity(ttls.len());
    let start = Instant::now();

    for &ttl in ttls {
        match start_ttl_probe(remote, local_ip, ttl, prepare) {
            ProbeStart::Connected => {
                if hop == 0 || ttl < hop {
                    hop = ttl;
                }
            }
            ProbeStart::Pending(sock) => {
                polls.push(WSAPOLLFD {
                    fd: sock.as_raw_socket() as SOCKET,
                    events: POLLWRNORM as i16,
                    revents: 0,
                });
                sockets.push(sock);
                pending_ttls.push(ttl);
            }
            ProbeStart::Failed => return 0,
        }
    }

    let mut deadline = if hop > 0 {
        start + HOP_GRACE_MIN.min(wait)
    } else {
        start + wait
    };

    let poll_err_mask = (POLLERR | POLLHUP | POLLNVAL) as i16;
    loop {
        let any_pending = polls
            .iter()
            .zip(pending_ttls.iter())
            .any(|(p, &ttl)| p.fd != INVALID_SOCKET && (hop == 0 || ttl < hop));
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || !any_pending {
            break;
        }
        let timeout_ms = left.as_millis().saturating_add(1).min(i32::MAX as u128) as i32;
        // SAFETY: `polls` is a valid contiguous slice of `WSAPOLLFD`.
        let rc = unsafe { WSAPoll(polls.as_mut_ptr(), polls.len() as u32, timeout_ms) };
        if rc <= 0 {
            break;
        }
        for ((p, sock), &ttl) in polls
            .iter_mut()
            .zip(sockets.iter())
            .zip(pending_ttls.iter())
        {
            if p.fd == INVALID_SOCKET || p.revents == 0 {
                continue;
            }
            let writable =
                (p.revents & (POLLWRNORM as i16)) != 0 && (p.revents & poll_err_mask) == 0;
            if writable && matches!(sock.take_error(), Ok(None)) && (hop == 0 || ttl < hop) {
                let grace = HOP_GRACE_MIN.max(start.elapsed() / 4);
                let new_deadline = Instant::now() + grace;
                if hop == 0 && new_deadline < deadline {
                    deadline = new_deadline;
                }
                hop = ttl;
            }
            p.fd = INVALID_SOCKET;
        }
    }

    // Dropping `sockets` sends RST immediately because SO_LINGER(0) is set on each socket.
    drop(sockets);
    hop
}

pub(super) fn measure_hop(
    stream: &TcpStream,
    remote: SocketAddr,
    prepare: &(dyn Fn(RawSocket, bool, IpAddr) -> io::Result<()> + Sync),
) -> i32 {
    let Some(before) = handle_info(stream.as_raw_socket() as SOCKET) else {
        return -1;
    };
    let Ok(local_addr) = stream.local_addr() else {
        return 0;
    };
    let local_ip = local_addr.ip();
    let wait = if before.RttUs > 0 {
        HOP_WAIT_MAX
            .min(Duration::from_micros(u64::from(before.RttUs) * 2) + Duration::from_millis(100))
    } else {
        HOP_WAIT_MAX
    };
    search_hop(|ttls| poll_hop_round(remote, local_ip, ttls, wait, prepare))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn poll_hop_round_returns_promptly_on_loopback_without_blocking_full_wait() {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let remote = listener.local_addr().expect("local_addr");
        let start = Instant::now();
        let hop = poll_hop_round(
            remote,
            IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
            &[1, 2, 4, 8],
            Duration::from_secs(2),
            &|_, _, _| Ok(()),
        );
        let elapsed = start.elapsed();
        assert_eq!(hop, 1);
        assert!(
            elapsed < Duration::from_millis(500),
            "poll_hop_round should return within grace period, took {elapsed:?}"
        );
    }

    #[test]
    fn ipv4_mapped_ipv6_uses_ipv4_ttl_sockopt() {
        let mapped = IpAddr::V6(std::net::Ipv4Addr::new(192, 0, 2, 1).to_ipv6_mapped());
        let v6 = IpAddr::V6(std::net::Ipv6Addr::LOCALHOST);
        let v4 = IpAddr::V4(std::net::Ipv4Addr::LOCALHOST);
        assert!(!is_native_ipv6(v4));
        assert!(!is_native_ipv6(mapped));
        assert!(is_native_ipv6(v6));
        assert_eq!(ttl_sockopt(is_native_ipv6(mapped)), (IPPROTO_IP, IP_TTL));
        assert_eq!(
            ttl_sockopt(is_native_ipv6(v6)),
            (IPPROTO_IPV6, IPV6_UNICAST_HOPS)
        );
    }
}
