use std::ffi::{c_char, c_int, c_uint, c_void};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::sync::OnceLock;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use super::{DecoyCleanup, DecoyDrop, DecoySendError, TcpSnapshot};

pub(super) const DECOY_SUPPORTED: bool = true;

const DECOY_QUEUE_WAIT: Duration = Duration::from_secs(1);
const DECOY_POLL: Duration = Duration::from_millis(1);
const DECOY_SETTLE_MIN: Duration = Duration::from_millis(5);
const DECOY_SETTLE_MAX: Duration = Duration::from_millis(500);

const IP_OPTION_NOPS: [u8; 4] = [1, 1, 1, 1];
const MD5_KEY: &[u8] = b"concord";

#[cfg(not(target_os = "android"))]
const SIOCOUTQNSD: u64 = 0x894B;
const SO_MEMINFO: c_int = 55;
const SK_MEMINFO_WMEM_ALLOC: usize = 2;
const SK_MEMINFO_VARS: usize = 9;
const TCP_MD5SIG: c_int = 14;
const TCP_FASTOPEN_CONNECT: c_int = 30;
const IPPROTO_MPTCP: c_int = 262;
const BPF_TCP_ESTABLISHED: u8 = 1;
const BPF_TCP_CLOSE: u8 = 7;
const BPF_TCP_CLOSE_WAIT: u8 = 8;

/// Prefix of Linux `struct tcp_info` through `tcpi_bytes_retrans` (kernel 4.2+ layout).
#[repr(C)]
#[derive(Clone, Copy)]
struct LinuxTcpInfo {
    tcpi_state: u8,
    tcpi_ca_state: u8,
    tcpi_retransmits: u8,
    tcpi_probes: u8,
    tcpi_backoff: u8,
    tcpi_options: u8,
    tcpi_snd_rcv_wscale: u8,
    tcpi_delivery_rate_app_limited: u8,
    tcpi_rto: u32,
    tcpi_ato: u32,
    tcpi_snd_mss: u32,
    tcpi_rcv_mss: u32,
    tcpi_unacked: u32,
    tcpi_sacked: u32,
    tcpi_lost: u32,
    tcpi_retrans: u32,
    tcpi_fackets: u32,
    tcpi_last_data_sent: u32,
    tcpi_last_ack_sent: u32,
    tcpi_last_data_recv: u32,
    tcpi_last_ack_recv: u32,
    tcpi_pmtu: u32,
    tcpi_rcv_ssthresh: u32,
    tcpi_rtt: u32,
    tcpi_rttvar: u32,
    tcpi_snd_ssthresh: u32,
    tcpi_snd_cwnd: u32,
    tcpi_advmss: u32,
    tcpi_reordering: u32,
    tcpi_rcv_rtt: u32,
    tcpi_rcv_space: u32,
    tcpi_total_retrans: u32,
    tcpi_pacing_rate: u64,
    tcpi_max_pacing_rate: u64,
    tcpi_bytes_acked: u64,
    tcpi_bytes_received: u64,
    tcpi_segs_out: u32,
    tcpi_segs_in: u32,
    tcpi_notsent_bytes: u32,
    tcpi_min_rtt: u32,
    tcpi_data_segs_in: u32,
    tcpi_data_segs_out: u32,
    tcpi_delivery_rate: u64,
    tcpi_busy_time: u64,
    tcpi_rwnd_limited: u64,
    tcpi_sndbuf_limited: u64,
    tcpi_delivered: u32,
    tcpi_delivered_ce: u32,
    tcpi_bytes_sent: u64,
    tcpi_bytes_retrans: u64,
}

const TCP_INFO_BYTES_RECEIVED_END: usize =
    std::mem::offset_of!(LinuxTcpInfo, tcpi_bytes_received) + std::mem::size_of::<u64>();
const TCP_INFO_BYTES_RETRANS_END: usize =
    std::mem::offset_of!(LinuxTcpInfo, tcpi_bytes_retrans) + std::mem::size_of::<u64>();

/// Linux `struct tcp_md5sig` layout (matches kernel UAPI `linux/tcp.h`).
#[repr(C)]
struct TcpMd5Sig {
    tcpm_addr: [u8; 128],
    tcpm_flags: u8,
    tcpm_prefixlen: u8,
    tcpm_keylen: u16,
    tcpm_ifindex: c_int,
    tcpm_key: [u8; 80],
}

static NO_MEMFD: AtomicBool = AtomicBool::new(false);
static MD5_SUPPORTED: OnceLock<bool> = OnceLock::new();

pub(super) fn ttl_sockopt(ipv6: bool) -> (c_int, c_int) {
    if ipv6 {
        (libc::IPPROTO_IPV6, libc::IPV6_UNICAST_HOPS)
    } else {
        (libc::IPPROTO_IP, libc::IP_TTL)
    }
}

pub(super) fn getsockopt_int(fd: c_int, level: c_int, name: c_int) -> io::Result<c_int> {
    let mut val: c_int = 0;
    let mut len = std::mem::size_of::<c_int>() as libc::socklen_t;
    // SAFETY: `fd` is an open socket and `val`/`len` describe a valid `c_int` buffer.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            level,
            name,
            std::ptr::from_mut(&mut val).cast::<c_void>(),
            &mut len,
        )
    };
    if rc == 0 {
        Ok(val)
    } else {
        Err(io::Error::last_os_error())
    }
}

pub(super) fn setsockopt_int(fd: c_int, level: c_int, name: c_int, val: c_int) -> io::Result<()> {
    // SAFETY: `fd` is an open socket and `val` lives for the duration of the syscall.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            std::ptr::from_ref(&val).cast::<c_void>(),
            std::mem::size_of::<c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn set_md5(fd: c_int, ip: IpAddr, key: &[u8]) -> io::Result<()> {
    let mut sig = TcpMd5Sig {
        tcpm_addr: [0u8; 128],
        tcpm_flags: 0,
        tcpm_prefixlen: 0,
        tcpm_keylen: u16::try_from(key.len().min(80)).unwrap_or(80),
        tcpm_ifindex: 0,
        tcpm_key: [0u8; 80],
    };
    let copy_len = usize::from(sig.tcpm_keylen);
    if let (Some(dst), Some(src)) = (sig.tcpm_key.get_mut(..copy_len), key.get(..copy_len)) {
        dst.copy_from_slice(src);
    }
    match ip {
        IpAddr::V4(v4) => {
            let af = (libc::AF_INET as u16).to_ne_bytes();
            if let Some(slot) = sig.tcpm_addr.get_mut(0..2) {
                slot.copy_from_slice(&af);
            }
            if let Some(slot) = sig.tcpm_addr.get_mut(4..8) {
                slot.copy_from_slice(&v4.octets());
            }
        }
        IpAddr::V6(v6) => {
            let af = (libc::AF_INET6 as u16).to_ne_bytes();
            if let Some(slot) = sig.tcpm_addr.get_mut(0..2) {
                slot.copy_from_slice(&af);
            }
            if let Some(slot) = sig.tcpm_addr.get_mut(8..24) {
                slot.copy_from_slice(&v6.octets());
            }
        }
    }
    // SAFETY: `fd` is an open TCP socket and `sig` matches `struct tcp_md5sig` layout and size.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::IPPROTO_TCP,
            TCP_MD5SIG,
            std::ptr::from_ref(&sig).cast::<c_void>(),
            std::mem::size_of::<TcpMd5Sig>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn md5_supported() -> bool {
    *MD5_SUPPORTED.get_or_init(|| {
        // SAFETY: creates a temporary TCP socket closed before returning.
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return false;
        }
        let ok = set_md5(fd, IpAddr::V4(Ipv4Addr::LOCALHOST), MD5_KEY).is_ok();
        // SAFETY: `fd` is owned here and closed once.
        unsafe { libc::close(fd) };
        ok
    })
}

pub(super) fn drop_usable(drop: DecoyDrop, ipv6: bool) -> bool {
    match drop {
        DecoyDrop::Ttl(_) => true,
        DecoyDrop::IpOptions => !ipv6,
        DecoyDrop::TcpMd5 => md5_supported(),
    }
}

pub(super) fn tcp_is_eligible_for_decoy(stream: &TcpStream) -> io::Result<()> {
    let fd = stream.as_raw_fd();
    if getsockopt_int(fd, libc::IPPROTO_TCP, TCP_FASTOPEN_CONNECT).unwrap_or(0) != 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "decoy222 cannot be combined with tcpFastOpen",
        ));
    }
    if getsockopt_int(fd, libc::SOL_SOCKET, libc::SO_PROTOCOL).unwrap_or(0) == IPPROTO_MPTCP {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "decoy222 cannot be combined with MPTCP",
        ));
    }
    Ok(())
}

pub(super) fn tcp_snapshot(stream: &TcpStream) -> Option<TcpSnapshot> {
    tcp_snapshot_fd(stream.as_raw_fd())
}

pub(super) fn tcp_snapshot_fd(fd: c_int) -> Option<TcpSnapshot> {
    let mut info: LinuxTcpInfo =
        // SAFETY: `LinuxTcpInfo` is all integer fields; zeroed memory is valid.
        unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<LinuxTcpInfo>() as libc::socklen_t;
    // SAFETY: `fd` is an open TCP socket and `info`/`len` describe a writable buffer.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::IPPROTO_TCP,
            libc::TCP_INFO,
            std::ptr::from_mut(&mut info).cast::<c_void>(),
            &mut len,
        )
    };
    if rc != 0 || (len as usize) < TCP_INFO_BYTES_RECEIVED_END {
        return None;
    }
    let bytes_retrans = if (len as usize) >= TCP_INFO_BYTES_RETRANS_END {
        info.tcpi_bytes_retrans
    } else {
        0
    };
    Some(TcpSnapshot {
        bytes_acked: info.tcpi_bytes_acked,
        bytes_received: info.tcpi_bytes_received,
        bytes_retrans,
        total_retrans: info.tcpi_total_retrans,
        rtt_us: info.tcpi_rtt,
        rttvar_us: info.tcpi_rttvar,
        in_flight: info.tcpi_unacked,
        established: info.tcpi_state == BPF_TCP_ESTABLISHED,
        close_wait: info.tcpi_state == BPF_TCP_CLOSE_WAIT,
        closed: info.tcpi_state == BPF_TCP_CLOSE,
    })
}

enum UndoDrop {
    Ttl {
        level: c_int,
        opt: c_int,
        old: c_int,
    },
    IpOptions,
    TcpMd5 {
        ip: IpAddr,
    },
}

fn apply_drop(fd: c_int, drop: DecoyDrop, ip: IpAddr, ipv6: bool) -> io::Result<UndoDrop> {
    match drop {
        DecoyDrop::Ttl(ttl) => {
            let (level, opt) = ttl_sockopt(ipv6);
            let old = getsockopt_int(fd, level, opt)?;
            setsockopt_int(fd, level, opt, c_int::from(ttl))?;
            Ok(UndoDrop::Ttl { level, opt, old })
        }
        DecoyDrop::IpOptions => {
            // SAFETY: `fd` is an open IPv4 socket; `IP_OPTION_NOPS` is valid for `len` bytes.
            let rc = unsafe {
                libc::setsockopt(
                    fd,
                    libc::IPPROTO_IP,
                    libc::IP_OPTIONS,
                    IP_OPTION_NOPS.as_ptr().cast::<c_void>(),
                    IP_OPTION_NOPS.len() as libc::socklen_t,
                )
            };
            if rc != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(UndoDrop::IpOptions)
        }
        DecoyDrop::TcpMd5 => {
            set_md5(fd, ip, MD5_KEY)?;
            Ok(UndoDrop::TcpMd5 { ip })
        }
    }
}

fn undo_drop(fd: c_int, undo: UndoDrop) -> io::Result<()> {
    match undo {
        UndoDrop::Ttl { level, opt, old } => setsockopt_int(fd, level, opt, old),
        UndoDrop::IpOptions => {
            // SAFETY: passing length 0 clears `IP_OPTIONS` on `fd`.
            let rc = unsafe {
                libc::setsockopt(fd, libc::IPPROTO_IP, libc::IP_OPTIONS, std::ptr::null(), 0)
            };
            if rc == 0 {
                Ok(())
            } else {
                Err(io::Error::last_os_error())
            }
        }
        UndoDrop::TcpMd5 { ip } => set_md5(fd, ip, &[]),
    }
}

struct DecoyBuffer {
    ptr: *mut u8,
    len: usize,
    memfd: c_int,
    pipe: [c_int; 2],
}

impl DecoyBuffer {
    fn new(decoy: &[u8]) -> io::Result<Self> {
        let len = decoy.len();
        let mut buf = Self {
            ptr: std::ptr::null_mut(),
            len,
            memfd: -1,
            pipe: [-1, -1],
        };
        if !NO_MEMFD.load(Ordering::Relaxed) {
            // Call `syscall(SYS_memfd_create)` directly so older Android API levels link cleanly.
            let name = c"concord-decoy";
            // SAFETY: `name` is NUL-terminated and `MFD_CLOEXEC` is a valid flag.
            let fd = unsafe {
                libc::syscall(
                    libc::SYS_memfd_create,
                    name.as_ptr().cast::<c_char>(),
                    c_uint::from(libc::MFD_CLOEXEC as u16),
                )
            };
            if fd >= 0 {
                buf.memfd = fd as c_int;
            } else {
                NO_MEMFD.store(true, Ordering::Relaxed);
                tracing::info!(
                    "decoy222: memfd_create failed ({}), falling back to vmsplice",
                    io::Error::last_os_error()
                );
            }
        }
        let mapped = if buf.memfd >= 0 {
            // SAFETY: `memfd` is a valid writable file descriptor created above.
            if unsafe { libc::ftruncate(buf.memfd, len as libc::off_t) } != 0 {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: maps `len` bytes of `memfd` with read/write shared mapping.
            unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    buf.memfd,
                    0,
                )
            }
        } else {
            // SAFETY: creates a private anonymous shared mapping of `len` bytes.
            let ptr = unsafe {
                libc::mmap(
                    std::ptr::null_mut(),
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if ptr == libc::MAP_FAILED {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: `buf.pipe` holds two `c_int` slots for `pipe2`.
            if unsafe { libc::pipe2(buf.pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
                let err = io::Error::last_os_error();
                // SAFETY: `ptr` was just returned by `mmap` with size `len`.
                unsafe { libc::munmap(ptr, len) };
                return Err(err);
            }
            ptr
        };
        if mapped == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        buf.ptr = mapped.cast::<u8>();
        // SAFETY: `buf.ptr` points to `len` writable mapped bytes, non-overlapping with `decoy`.
        unsafe { std::ptr::copy_nonoverlapping(decoy.as_ptr(), buf.ptr, len) };
        Ok(buf)
    }

    fn overwrite(&mut self, real: &[u8]) {
        // SAFETY: `buf.ptr` points to `self.len` writable bytes; `real.len() == self.len`.
        unsafe { std::ptr::copy_nonoverlapping(real.as_ptr(), self.ptr, self.len) };
        std::sync::atomic::fence(Ordering::Release);
    }

    fn send(&self, fd: c_int) -> io::Result<()> {
        if self.memfd >= 0 {
            send_via_sendfile(fd, self.memfd, self.len)
        } else {
            send_via_splice(fd, self.pipe, self.ptr, self.len)
        }
    }
}

impl Drop for DecoyBuffer {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            // SAFETY: `self.ptr` and `self.len` come from a successful `mmap`.
            unsafe { libc::munmap(self.ptr.cast::<c_void>(), self.len) };
        }
        let [rd, wr] = self.pipe;
        for fd in [self.memfd, rd, wr] {
            if fd >= 0 {
                // SAFETY: each descriptor is owned solely by `self` and closed once.
                unsafe { libc::close(fd) };
            }
        }
    }
}

fn wait_pollout(fd: c_int, timeout_ms: c_int) -> io::Result<()> {
    let mut pfd = libc::pollfd {
        fd,
        events: libc::POLLOUT,
        revents: 0,
    };
    // SAFETY: `pfd` is a valid stack `pollfd` array of length 1.
    let rc = unsafe { libc::poll(&mut pfd, 1, timeout_ms) };
    if rc < 0 {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::Interrupted {
            return Ok(());
        }
        return Err(err);
    }
    if rc == 0 {
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "socket did not become writable",
        ));
    }
    Ok(())
}

fn send_via_sendfile(out_fd: c_int, in_fd: c_int, total: usize) -> io::Result<()> {
    let mut off: libc::off_t = 0;
    let deadline = Instant::now() + DECOY_QUEUE_WAIT;
    while (off as usize) < total {
        let left = total.saturating_sub(off as usize);
        // SAFETY: `out_fd` is a TCP socket, `in_fd` is `memfd`, `off` is valid stack storage.
        let n = unsafe { libc::sendfile(out_fd, in_fd, &mut off, left) };
        if n > 0 {
            continue;
        }
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::WriteZero));
        }
        let err = io::Error::last_os_error();
        match err.kind() {
            io::ErrorKind::Interrupted => continue,
            io::ErrorKind::WouldBlock => {
                let remain = deadline.saturating_duration_since(Instant::now());
                if remain.is_zero() {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "sendfile timed out",
                    ));
                }
                wait_pollout(out_fd, remain.as_millis().min(1000) as c_int)?;
            }
            _ => return Err(err),
        }
    }
    Ok(())
}

fn send_via_splice(out_fd: c_int, pipe: [c_int; 2], ptr: *mut u8, total: usize) -> io::Result<()> {
    let [rd, wr] = pipe;
    let iov = libc::iovec {
        iov_base: ptr.cast::<c_void>(),
        iov_len: total,
    };
    // SAFETY: `wr` is an open pipe write end and `iov` points to `total` valid mapped bytes.
    let queued = unsafe { libc::vmsplice(wr, &iov, 1, 0) };
    if queued < 0 {
        return Err(io::Error::last_os_error());
    }
    if queued as usize != total {
        return Err(io::Error::other(format!(
            "vmsplice queued {queued} of {total} bytes"
        )));
    }
    let mut left = total;
    let deadline = Instant::now() + DECOY_QUEUE_WAIT;
    while left > 0 {
        // SAFETY: `rd` and `out_fd` are open descriptors; null offsets required for pipes/sockets.
        let n = unsafe {
            libc::splice(
                rd,
                std::ptr::null_mut(),
                out_fd,
                std::ptr::null_mut(),
                left,
                libc::SPLICE_F_NONBLOCK,
            )
        };
        if n > 0 {
            left = left.saturating_sub(n as usize);
            continue;
        }
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::WriteZero));
        }
        let err = io::Error::last_os_error();
        match err.kind() {
            io::ErrorKind::Interrupted => continue,
            io::ErrorKind::WouldBlock => {
                let remain = deadline.saturating_duration_since(Instant::now());
                if remain.is_zero() {
                    return Err(io::Error::new(io::ErrorKind::TimedOut, "splice timed out"));
                }
                wait_pollout(out_fd, remain.as_millis().min(1000) as c_int)?;
            }
            _ => return Err(err),
        }
    }
    Ok(())
}

#[cfg(target_os = "android")]
fn wait_unsent(_fd: c_int) -> bool {
    // Android SELinux denies SIOCOUTQNSD (0x894B) for untrusted_app with EACCES,
    // flooding logcat on every decoy connection while wait_sent relies on SO_MEMINFO.
    true
}

#[cfg(not(target_os = "android"))]
fn wait_unsent(fd: c_int) -> bool {
    let deadline = Instant::now() + DECOY_QUEUE_WAIT;
    while Instant::now() < deadline {
        let mut unsent: c_int = 0;
        // SAFETY: `fd` is an open TCP socket and `SIOCOUTQNSD` writes one `c_int`.
        let rc = unsafe { libc::ioctl(fd, SIOCOUTQNSD as _, &mut unsent) };
        if rc != 0 || unsent == 0 {
            return true;
        }
        std::thread::sleep(DECOY_POLL);
    }
    false
}

fn wmem_alloc(fd: c_int) -> c_int {
    let mut info = [0u32; SK_MEMINFO_VARS];
    let mut size = std::mem::size_of_val(&info) as libc::socklen_t;
    // SAFETY: `fd` is an open socket and `info`/`size` match `SO_MEMINFO`'s u32 array.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_SOCKET,
            SO_MEMINFO,
            info.as_mut_ptr().cast::<c_void>(),
            &mut size,
        )
    };
    if rc == 0 {
        info[SK_MEMINFO_WMEM_ALLOC] as c_int
    } else {
        -1
    }
}

fn wait_sent(fd: c_int, settle: Duration) -> bool {
    let sent = wait_unsent(fd);
    let deadline = Instant::now() + DECOY_QUEUE_WAIT;
    while wmem_alloc(fd) > 0 {
        if Instant::now() >= deadline {
            return false;
        }
        std::thread::sleep(DECOY_POLL);
    }
    std::thread::sleep(settle);
    sent
}

pub(super) fn send_decoy_blocking(
    stream: &TcpStream,
    remote: SocketAddr,
    real: &[u8],
    decoy: &[u8],
    drop: DecoyDrop,
) -> Result<Option<DecoyCleanup>, DecoySendError> {
    let fd = stream.as_raw_fd();
    let ipv6_ttl =
        remote.is_ipv6() && !matches!(remote.ip(), IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some());
    let mut buf = DecoyBuffer::new(decoy).map_err(|source| DecoySendError {
        queued: false,
        source,
    })?;
    let mut settle = DECOY_SETTLE_MIN;
    if let Some(info) = tcp_snapshot_fd(fd) {
        let rtt = Duration::from_micros(u64::from(info.rtt_us) + u64::from(info.rttvar_us));
        settle = rtt.clamp(DECOY_SETTLE_MIN, DECOY_SETTLE_MAX);
    }
    let _ = wait_unsent(fd);
    let undo = apply_drop(fd, drop, remote.ip(), ipv6_ttl).map_err(|source| DecoySendError {
        queued: false,
        source: io::Error::new(source.kind(), format!("failed to set {drop:?}: {source}")),
    })?;
    let mut send_err = buf.send(fd);
    if send_err.is_ok() && !wait_sent(fd, settle) {
        send_err = Err(io::Error::new(
            io::ErrorKind::TimedOut,
            format!("decoy was not sent within {DECOY_QUEUE_WAIT:?}"),
        ));
    }
    if send_err.is_ok() {
        buf.overwrite(real);
    }
    let restore_err = undo_drop(fd, undo);
    if let Err(source) = send_err {
        return Err(DecoySendError {
            queued: true,
            source,
        });
    }
    if let Err(err) = restore_err {
        return Err(DecoySendError {
            queued: true,
            source: io::Error::new(
                err.kind(),
                format!("failed to restore socket after {drop:?}: {err}"),
            ),
        });
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn linux_tcp_info_offsets_match_kernel_uapi() {
        assert_eq!(std::mem::offset_of!(LinuxTcpInfo, tcpi_state), 0);
        assert_eq!(std::mem::offset_of!(LinuxTcpInfo, tcpi_rtt), 68);
        #[cfg(not(target_arch = "x86"))]
        {
            assert_eq!(std::mem::offset_of!(LinuxTcpInfo, tcpi_bytes_acked), 120);
            assert_eq!(std::mem::offset_of!(LinuxTcpInfo, tcpi_bytes_received), 128);
            assert_eq!(std::mem::offset_of!(LinuxTcpInfo, tcpi_bytes_retrans), 208);
        }
        #[cfg(all(target_os = "linux", target_env = "gnu"))]
        {
            assert_eq!(
                std::mem::offset_of!(LinuxTcpInfo, tcpi_bytes_acked),
                std::mem::offset_of!(libc::tcp_info, tcpi_bytes_acked)
            );
            assert_eq!(
                std::mem::offset_of!(LinuxTcpInfo, tcpi_bytes_received),
                std::mem::offset_of!(libc::tcp_info, tcpi_bytes_received)
            );
            assert_eq!(
                std::mem::offset_of!(LinuxTcpInfo, tcpi_bytes_retrans),
                std::mem::offset_of!(libc::tcp_info, tcpi_bytes_retrans)
            );
        }
    }
}
