use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll, ready};

use concord_common::{Address, DialCx, PacketBuf, PacketSession};
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

use super::{Encoder, Opener};
use crate::node::Egress;

pub(crate) struct Watch {
    pub(crate) closed: Arc<AtomicBool>,
    task: JoinHandle<()>,
}

impl Watch {
    pub(crate) fn new(closed: Arc<AtomicBool>, task: JoinHandle<()>) -> Self {
        Watch { closed, task }
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.task.abort();
    }
}

enum Carrier {
    Socket(UdpSocket),
    /// The UDP of a `dialer-proxy`, as mihomo's `ListenPacket` through a proxy dialer.
    Session(Arc<dyn PacketSession>),
}

/// Talks to one relay, whose packets carry the real destination.
pub(crate) struct UdpRelay<C> {
    carrier: Carrier,
    relay: SocketAddr,
    relay_addr: Address,
    codec: C,
    closed: Arc<AtomicBool>,
    _watch: Option<Watch>,
}

impl<C: Encoder + Opener> UdpRelay<C> {
    /// Fails when the `dialer-proxy` cannot carry UDP, rather than sending from this host.
    pub(crate) async fn open(
        egress: &Egress,
        cx: &DialCx<'_>,
        relay: SocketAddr,
        codec: C,
        watch: Option<Watch>,
    ) -> io::Result<Self> {
        let carrier = match egress.carrier(cx, relay).await? {
            Some(session) => Carrier::Session(session),
            None => Carrier::Socket(
                cx.env
                    .sockets
                    .bind_udp(relay.ip(), &egress.sock_opts(cx.env))?,
            ),
        };
        Ok(Self::with_carrier(carrier, relay, codec, watch))
    }

    fn with_carrier(carrier: Carrier, relay: SocketAddr, codec: C, watch: Option<Watch>) -> Self {
        UdpRelay {
            carrier,
            relay,
            relay_addr: Address::Socket(relay),
            codec,
            closed: watch
                .as_ref()
                .map_or_else(|| Arc::new(AtomicBool::new(false)), |w| w.closed.clone()),
            _watch: watch,
        }
    }
}

impl<C: Encoder + Opener> PacketSession for UdpRelay<C> {
    fn poll_send(
        &self,
        cx: &mut Context<'_>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        if self.closed.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let below = match &self.carrier {
            Carrier::Socket(_) => 0,
            Carrier::Session(session) => session.headroom(),
        };
        // More front room than the default would leave less than a whole datagram's.
        let front = (self.codec.headroom() + below).min(PacketBuf::DEFAULT_HEADROOM);
        let mut wire = PacketBuf::with_headroom(front);
        wire.extend_from_slice(pkt.as_slice());
        self.codec.encode(&mut wire, dst)?;
        match &self.carrier {
            Carrier::Socket(socket) => socket
                .poll_send_to(cx, wire.as_slice(), self.relay)
                .map_ok(drop),
            Carrier::Session(session) => session.poll_send(cx, &mut wire, &self.relay_addr),
        }
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        loop {
            if self.closed.load(Ordering::Relaxed) {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            match &self.carrier {
                Carrier::Socket(socket) => {
                    let mut read = ReadBuf::new(buf.spare_mut());
                    ready!(socket.poll_recv_from(cx, &mut read))?;
                    let n = read.filled().len();
                    buf.advance(n);
                }
                Carrier::Session(session) => {
                    ready!(session.poll_recv(cx, buf))?;
                }
            }
            match self.codec.open(buf) {
                Ok(from) => return Poll::Ready(Ok(from)),
                Err(err) => {
                    tracing::debug!("dropped a malformed udp packet: {err}");
                    buf.clear();
                }
            }
        }
    }

    fn close(&self) {
        self.closed.store(true, Ordering::Relaxed);
        if let Carrier::Session(session) = &self.carrier {
            session.close();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;
    use std::task::Waker;

    use super::*;
    use crate::util::lock;

    /// Frames with one byte, and reports the room it is given.
    struct Marked(usize);

    impl Encoder for Marked {
        fn headroom(&self) -> usize {
            self.0
        }

        fn encode(&self, pkt: &mut PacketBuf, _dst: &Address) -> io::Result<()> {
            pkt.prepend(1).copy_from_slice(b"+");
            Ok(())
        }
    }

    impl Opener for Marked {
        fn open(&self, _pkt: &mut PacketBuf) -> io::Result<Address> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    #[derive(Default)]
    struct Gate {
        blocked: AtomicBool,
        sent: Mutex<Vec<Vec<u8>>>,
    }

    impl PacketSession for Gate {
        fn poll_send(
            &self,
            _cx: &mut Context<'_>,
            pkt: &mut PacketBuf,
            _dst: &Address,
        ) -> Poll<io::Result<()>> {
            if self.blocked.load(Ordering::Relaxed) {
                return Poll::Pending;
            }
            lock(&self.sent).push(pkt.as_slice().to_vec());
            Poll::Ready(Ok(()))
        }

        fn poll_recv(
            &self,
            _cx: &mut Context<'_>,
            _buf: &mut PacketBuf,
        ) -> Poll<io::Result<Address>> {
            Poll::Pending
        }
    }

    #[test]
    fn a_blocked_datagram_stays_the_callers_while_another_one_is_sent() {
        let gate = Arc::new(Gate::default());
        let relay = UdpRelay::with_carrier(
            Carrier::Session(gate.clone()),
            SocketAddr::from(([127, 0, 0, 1], 1)),
            Marked(1),
            None,
        );
        let dst = Address::new("example.com", 53);
        let cx = &mut Context::from_waker(Waker::noop());
        let mut first = PacketBuf::from_slice(b"aaaa");
        // As long as `first` is once framed.
        let mut second = PacketBuf::from_slice(b"bbbbb");

        gate.blocked.store(true, Ordering::Relaxed);
        assert!(relay.poll_send(cx, &mut first, &dst).is_pending());
        assert_eq!(first.as_slice(), b"aaaa");

        gate.blocked.store(false, Ordering::Relaxed);
        assert!(relay.poll_send(cx, &mut second, &dst).is_ready());
        assert!(relay.poll_send(cx, &mut first, &dst).is_ready());
        assert_eq!(*lock(&gate.sent), [b"+bbbbb".to_vec(), b"+aaaa".to_vec()]);
    }

    #[test]
    fn a_datagram_near_the_udp_limit_passes_two_relays_whole() {
        let gate = Arc::new(Gate::default());
        let at = SocketAddr::from(([127, 0, 0, 1], 1));
        // The room a SOCKS5 relay asks for.
        let relay = |carrier| UdpRelay::with_carrier(carrier, at, Marked(262), None);
        let inner = Arc::new(relay(Carrier::Session(gate.clone())));
        let outer = relay(Carrier::Session(inner));
        let payload = vec![7u8; 65_400];
        let mut packet = PacketBuf::with_headroom(outer.headroom());
        packet.extend_from_slice(&payload);

        let cx = &mut Context::from_waker(Waker::noop());
        let dst = Address::new("example.com", 53);
        assert!(outer.poll_send(cx, &mut packet, &dst).is_ready());
        assert_eq!(lock(&gate.sent)[0].len(), payload.len() + 2);
    }
}
