use std::io;
use std::net::{IpAddr, SocketAddr, TcpStream};

use concord_common::RawSocket;

use super::{DecoyCleanup, DecoyDrop, DecoySendError, TcpSnapshot};

pub(super) const DECOY_SUPPORTED: bool = false;

pub(super) fn drop_usable(_drop: DecoyDrop, _ipv6: bool) -> bool {
    false
}

pub(super) fn tcp_is_eligible_for_decoy(_stream: &TcpStream) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "decoy222 is only supported on Linux, Android, and Windows",
    ))
}

pub(super) fn tcp_snapshot(_stream: &TcpStream) -> Option<TcpSnapshot> {
    None
}

pub(super) fn measure_hop(
    _stream: &TcpStream,
    _remote: SocketAddr,
    _prepare: &(dyn Fn(RawSocket, bool, IpAddr) -> io::Result<()> + Sync),
) -> i32 {
    0
}

pub(super) fn send_decoy_blocking(
    _stream: &TcpStream,
    _remote: SocketAddr,
    _real: &[u8],
    _decoy: &[u8],
    _drop: DecoyDrop,
) -> Result<Option<DecoyCleanup>, DecoySendError> {
    Err(DecoySendError {
        queued: false,
        source: io::Error::new(
            io::ErrorKind::Unsupported,
            "decoy222 is only supported on Linux, Android, and Windows",
        ),
    })
}
