use std::ffi::{c_int, c_void};
use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use concord_common::RawSocket;

use super::linux::{getsockopt_int, setsockopt_int, tcp_snapshot_fd, ttl_sockopt};
use super::search_hop;

const HOP_WAIT_MAX: Duration = Duration::from_millis(2500);
const HOP_GRACE_MIN: Duration = Duration::from_millis(20);

struct HopProbe<'a> {
    prepare: &'a (dyn Fn(RawSocket, bool, IpAddr) -> io::Result<()> + Sync),
    remote: SocketAddr,
    local: libc::sockaddr_storage,
    local_len: libc::socklen_t,
    family: c_int,
    ipv6: bool,
    wait: Duration,
}

impl HopProbe<'_> {
    fn round(&self, ttls: &[i32]) -> i32 {
        let mut fds = Vec::with_capacity(ttls.len());
        let mut all_started = true;
        let mut hop = 0;
        for &ttl in ttls {
            // SAFETY: creates a non-blocking TCP probe socket owned by `fds`.
            let fd = unsafe {
                libc::socket(
                    self.family,
                    libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
                    0,
                )
            };
            if fd < 0 {
                all_started = false;
                break;
            }
            fds.push(fd);
            if !self.connect_probe(fd, ttl) {
                all_started = false;
                break;
            }
        }
        if all_started && fds.len() == ttls.len() {
            hop = poll_hop(&fds, ttls, self.wait);
        }
        for fd in fds {
            let linger = libc::linger {
                l_onoff: 1,
                l_linger: 0,
            };
            // SAFETY: sends RST on close so probes leave no half-open state.
            unsafe {
                libc::setsockopt(
                    fd,
                    libc::SOL_SOCKET,
                    libc::SO_LINGER,
                    std::ptr::from_ref(&linger).cast::<c_void>(),
                    std::mem::size_of::<libc::linger>() as libc::socklen_t,
                );
                libc::close(fd);
            }
        }
        hop
    }

    fn connect_probe(&self, fd: c_int, ttl: i32) -> bool {
        if (self.prepare)(RawSocket(i64::from(fd)), self.ipv6, self.remote.ip()).is_err() {
            return false;
        }
        // SAFETY: `self.local` holds a valid sockaddr matching `self.family` with port 0.
        let bind_rc = unsafe {
            libc::bind(
                fd,
                std::ptr::from_ref(&self.local).cast::<libc::sockaddr>(),
                self.local_len,
            )
        };
        if bind_rc != 0 {
            return false;
        }
        let ipv6_ttl = self.ipv6
            && !matches!(self.remote.ip(), IpAddr::V6(v6) if v6.to_ipv4_mapped().is_some());
        let (level, opt) = ttl_sockopt(ipv6_ttl);
        if setsockopt_int(fd, level, opt, ttl).is_err() {
            return false;
        }
        let (addr_storage, addr_len) = to_sockaddr(self.remote);
        // SAFETY: `addr_storage` holds a valid sockaddr of length `addr_len`.
        let rc = unsafe {
            libc::connect(
                fd,
                std::ptr::from_ref(&addr_storage).cast::<libc::sockaddr>(),
                addr_len,
            )
        };
        rc == 0 || io::Error::last_os_error().raw_os_error() == Some(libc::EINPROGRESS)
    }
}

fn to_sockaddr(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: `sockaddr_storage` is POD; zeroing produces a valid empty buffer.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    let len = match addr {
        SocketAddr::V4(v4) => {
            let sin = libc::sockaddr_in {
                sin_family: libc::AF_INET as libc::sa_family_t,
                sin_port: v4.port().to_be(),
                sin_addr: libc::in_addr {
                    s_addr: u32::from_ne_bytes(v4.ip().octets()),
                },
                sin_zero: [0; 8],
            };
            // SAFETY: `sockaddr_storage` is large enough and aligned for `sockaddr_in`.
            unsafe {
                std::ptr::from_mut(&mut storage)
                    .cast::<libc::sockaddr_in>()
                    .write(sin);
            }
            std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t
        }
        SocketAddr::V6(v6) => {
            let sin6 = libc::sockaddr_in6 {
                sin6_family: libc::AF_INET6 as libc::sa_family_t,
                sin6_port: v6.port().to_be(),
                sin6_flowinfo: v6.flowinfo(),
                sin6_addr: libc::in6_addr {
                    s6_addr: v6.ip().octets(),
                },
                sin6_scope_id: v6.scope_id(),
            };
            // SAFETY: `sockaddr_storage` is large enough and aligned for `sockaddr_in6`.
            unsafe {
                std::ptr::from_mut(&mut storage)
                    .cast::<libc::sockaddr_in6>()
                    .write(sin6);
            }
            std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t
        }
    };
    (storage, len)
}

fn poll_hop(fds: &[c_int], ttls: &[i32], wait: Duration) -> i32 {
    let mut polls: Vec<libc::pollfd> = fds
        .iter()
        .map(|&fd| libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        })
        .collect();
    let mut hop = 0;
    let start = Instant::now();
    let mut deadline = start + wait;
    loop {
        let pending = polls
            .iter()
            .zip(ttls.iter())
            .any(|(p, &ttl)| p.fd >= 0 && (hop == 0 || ttl < hop));
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() || !pending {
            return hop;
        }
        let timeout_ms = left.as_millis().saturating_add(1).min(i32::MAX as u128) as c_int;
        // SAFETY: `polls` is a valid contiguous slice of `pollfd`.
        let rc = unsafe { libc::poll(polls.as_mut_ptr(), polls.len() as libc::nfds_t, timeout_ms) };
        if rc < 0 && io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return hop;
        }
        for (p, &ttl) in polls.iter_mut().zip(ttls.iter()) {
            if p.fd < 0 || p.revents == 0 {
                continue;
            }
            let writable = (p.revents & libc::POLLOUT) != 0
                && (p.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) == 0;
            if writable
                && matches!(
                    getsockopt_int(p.fd, libc::SOL_SOCKET, libc::SO_ERROR),
                    Ok(0)
                )
                && (hop == 0 || ttl < hop)
            {
                let grace = HOP_GRACE_MIN.max(start.elapsed() / 4);
                let new_deadline = Instant::now() + grace;
                if hop == 0 && new_deadline < deadline {
                    deadline = new_deadline;
                }
                hop = ttl;
            }
            p.fd = -1;
        }
    }
}

pub(super) fn measure_hop(
    stream: &TcpStream,
    remote: SocketAddr,
    prepare: &(dyn Fn(RawSocket, bool, IpAddr) -> io::Result<()> + Sync),
) -> i32 {
    let fd = stream.as_raw_fd();
    let Some(info) = tcp_snapshot_fd(fd) else {
        return -1;
    };
    let Ok(mut local_addr) = stream.local_addr() else {
        return 0;
    };
    local_addr.set_port(0);
    let (local, local_len) = to_sockaddr(local_addr);
    let ipv6 = remote.is_ipv6();
    let family = if ipv6 { libc::AF_INET6 } else { libc::AF_INET };
    let wait = if info.rtt_us > 0 {
        HOP_WAIT_MAX
            .min(Duration::from_micros(u64::from(info.rtt_us) * 2) + Duration::from_millis(100))
    } else {
        HOP_WAIT_MAX
    };
    let probe = HopProbe {
        prepare,
        remote,
        local,
        local_len,
        family,
        ipv6,
        wait,
    };
    search_hop(|ttls| probe.round(ttls))
}
