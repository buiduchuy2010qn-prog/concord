use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};

use concord_common::RawSocket;

#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux;
#[cfg(any(target_os = "linux", target_os = "android"))]
mod linux_hop;
#[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
mod other;
#[cfg(windows)]
mod windows;

#[cfg(any(target_os = "linux", target_os = "android"))]
use linux as imp;
#[cfg(not(any(target_os = "linux", target_os = "android", windows)))]
use other as imp;
#[cfg(windows)]
use windows as imp;

/// How the kernel makes a decoy packet disappear before reaching the peer.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DecoyDrop {
    Ttl(u8),
    IpOptions,
    TcpMd5,
}

/// Drop-strategy slot indices for `TtlCache` tracking (matches `DecoyDrop` variants).
impl DecoyDrop {
    pub const KIND_TTL: usize = 0;
    pub const KIND_IP_OPTIONS: usize = 1;
    pub const KIND_TCP_MD5: usize = 2;
    pub const KIND_COUNT: usize = 3;

    pub const fn kind_index(self) -> usize {
        match self {
            Self::Ttl(_) => Self::KIND_TTL,
            Self::IpOptions => Self::KIND_IP_OPTIONS,
            Self::TcpMd5 => Self::KIND_TCP_MD5,
        }
    }

    pub const fn ttl_value(self) -> Option<u8> {
        match self {
            Self::Ttl(ttl) => Some(ttl),
            Self::IpOptions | Self::TcpMd5 => None,
        }
    }
}

/// Portable subset of `TCP_INFO` / `SIO_TCP_INFO` used by the decoy watcher and hop probes.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct TcpSnapshot {
    pub bytes_acked: u64,
    pub bytes_received: u64,
    pub bytes_retrans: u64,
    pub total_retrans: u32,
    pub rtt_us: u32,
    pub rttvar_us: u32,
    pub in_flight: u32,
    pub established: bool,
    pub close_wait: bool,
    pub closed: bool,
}

/// Error returned when a decoy write fails. `queued == false` guarantees no bytes were put on
/// the wire so the caller may safely fall back to sending the real bytes unchanged.
#[derive(Debug)]
pub struct DecoySendError {
    pub queued: bool,
    pub source: io::Error,
}

impl std::fmt::Display for DecoySendError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.source)
    }
}

impl std::error::Error for DecoySendError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        Some(&self.source)
    }
}

/// Background cleanup handle (used on Windows to wait on `TransmitFile`'s `OVERLAPPED` event,
/// close the temp file, and release the 2-slot permit after the kernel finishes reading it).
pub struct DecoyCleanup(Option<Box<dyn FnOnce() + Send>>);

impl DecoyCleanup {
    #[cfg_attr(
        not(windows),
        allow(dead_code, reason = "only used on Windows TransmitFile")
    )]
    pub(crate) fn new(work: impl FnOnce() + Send + 'static) -> Self {
        Self(Some(Box::new(work)))
    }

    pub fn run(mut self) {
        if let Some(work) = self.0.take() {
            work();
        }
    }
}

impl Drop for DecoyCleanup {
    fn drop(&mut self) {
        if let Some(work) = self.0.take() {
            work();
        }
    }
}

pub const DECOY_SUPPORTED: bool = imp::DECOY_SUPPORTED;

pub const HOP_COARSE: &[i32] = &[4, 6, 12, 20, 24];
pub const HOP_LAST: i32 = 30;
pub const HOP_NEAREST: i32 = 4;
pub const HOP_FINE_TRIES: usize = 2;

/// Binary-like coarse-then-fine search for the lowest TTL that completes a TCP SYN handshake.
pub(crate) fn search_hop(mut round: impl FnMut(&[i32]) -> i32) -> i32 {
    let mut hop = round(HOP_COARSE);
    let mut below = 0;
    if hop == 0 {
        hop = round(&[HOP_LAST]);
        below = HOP_COARSE.last().copied().unwrap_or(0);
    }
    if hop == 0 {
        return 0;
    }
    for &ttl in HOP_COARSE {
        if ttl < hop {
            below = ttl;
        }
    }
    // Per-flow load balancing can yield varying path lengths: send two probes per TTL.
    let start = (below + 1).max(HOP_NEAREST - 1);
    let mut fine = Vec::new();
    for ttl in start..hop {
        for _ in 0..HOP_FINE_TRIES {
            fine.push(ttl);
        }
    }
    if !fine.is_empty() {
        let lower = round(&fine);
        if lower > 0 {
            hop = lower;
        }
    }
    hop
}

pub fn drop_usable(drop: DecoyDrop, ipv6: bool) -> bool {
    imp::drop_usable(drop, ipv6)
}

pub fn tcp_is_eligible_for_decoy(stream: &TcpStream) -> io::Result<()> {
    imp::tcp_is_eligible_for_decoy(stream)
}

pub fn clone_borrowed_tcp(raw: RawSocket) -> io::Result<TcpStream> {
    Ok(crate::with_foreign_socket(raw, |socket| socket.try_clone())??.into())
}

pub fn tcp_snapshot(stream: &TcpStream) -> Option<TcpSnapshot> {
    imp::tcp_snapshot(stream)
}

pub fn measure_hop(
    stream: &TcpStream,
    remote: SocketAddr,
    prepare: &(dyn Fn(RawSocket, bool, IpAddr) -> io::Result<()> + Sync),
) -> i32 {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        linux_hop::measure_hop(stream, remote, prepare)
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    {
        imp::measure_hop(stream, remote, prepare)
    }
}

pub fn send_decoy_blocking(
    stream: &TcpStream,
    remote: SocketAddr,
    real: &[u8],
    decoy: &[u8],
    drop: DecoyDrop,
) -> Result<Option<DecoyCleanup>, DecoySendError> {
    if real.len() != decoy.len() || real.is_empty() {
        return Err(DecoySendError {
            queued: false,
            source: io::Error::new(
                io::ErrorKind::InvalidInput,
                "decoy and real payloads must be non-empty and identical in length",
            ),
        });
    }
    imp::send_decoy_blocking(stream, remote, real, decoy, drop)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn search_hop_finds_lowest_working_ttl() {
        let found = search_hop(|ttls| ttls.iter().copied().filter(|&t| t >= 9).min().unwrap_or(0));
        assert_eq!(found, 9);

        let high = search_hop(|ttls| ttls.iter().copied().filter(|&t| t >= 27).min().unwrap_or(0));
        assert_eq!(high, 27);

        let none = search_hop(|_| 0);
        assert_eq!(none, 0);
    }

    #[test]
    fn drop_usable_rejects_ip_options_on_ipv6() {
        assert!(drop_usable(DecoyDrop::Ttl(3), false) == DECOY_SUPPORTED);
        assert!(drop_usable(DecoyDrop::Ttl(3), true) == DECOY_SUPPORTED);
        assert!(!drop_usable(DecoyDrop::IpOptions, true));
    }

    #[test]
    fn tcp_snapshot_and_eligibility_on_loopback() {
        let (client, _server) = concord_test_support::std_tcp_pair();

        if DECOY_SUPPORTED {
            tcp_is_eligible_for_decoy(&client).unwrap();
            let snap = tcp_snapshot(&client).expect("loopback TCP_INFO/SIO_TCP_INFO");
            assert!(snap.established);
            assert!(!snap.closed);
        } else {
            assert!(tcp_is_eligible_for_decoy(&client).is_err());
        }
    }

    #[test]
    fn send_decoy_blocking_delivers_data_and_cleans_up() {
        if !DECOY_SUPPORTED {
            return;
        }
        use std::io::Read;

        let (client, mut server) = concord_test_support::std_tcp_pair();
        let addr = client.peer_addr().unwrap();
        let server_handle = std::thread::spawn(move || {
            let mut buf = vec![0u8; 64];
            let n = server.read(&mut buf).unwrap();
            buf.truncate(n);
            buf
        });
        let decoy = b"DECOY-CLIENT-HELLO-1234567890";
        let real = b"REAL!-CLIENT-HELLO-0987654321";
        let cleanup = send_decoy_blocking(&client, addr, real, decoy, DecoyDrop::Ttl(64)).unwrap();
        if let Some(c) = cleanup {
            c.run();
        }
        drop(client);
        let received = server_handle.join().unwrap();
        assert_eq!(received.len(), decoy.len());
    }
}
