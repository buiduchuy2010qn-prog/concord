use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Weak};
use std::task::{Context, Poll, Waker, ready};

use concord_common::waiters::Ticket;
use concord_common::{Address, Datagram, DialCx, PacketBuf, PacketSession};
use concord_platform::{SplitDatagram, UDP_BATCH, UdpBatch};
use futures_util::task::AtomicWaker;
use tokio::io::ReadBuf;
use tokio::net::UdpSocket;
use tokio::task::JoinHandle;

use super::{Encoder, Opener};
use crate::node::Egress;
use crate::util::lock;

struct CloseSignal {
    closed: AtomicBool,
    recv_waker: AtomicWaker,
    carrier: Mutex<Option<Weak<dyn PacketSession>>>,
}

impl CloseSignal {
    fn new() -> Arc<Self> {
        Arc::new(CloseSignal {
            closed: AtomicBool::new(false),
            recv_waker: AtomicWaker::new(),
            carrier: Mutex::new(None),
        })
    }

    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    fn attach_session(&self, session: &Arc<dyn PacketSession>) {
        let already_closed = {
            let mut slot = lock(&self.carrier);
            if self.closed.load(Ordering::Acquire) {
                true
            } else {
                *slot = Some(Arc::downgrade(session));
                false
            }
        };
        if already_closed {
            session.close();
        }
    }

    fn register_recv(&self, waker: &Waker) {
        self.recv_waker.register(waker);
    }

    fn close(&self) {
        let session = {
            let mut slot = lock(&self.carrier);
            self.closed.store(true, Ordering::Release);
            slot.take().and_then(|weak| weak.upgrade())
        };
        if let Some(session) = session {
            session.close();
        }
        self.recv_waker.wake();
    }
}

pub(crate) struct Watch {
    signal: Arc<CloseSignal>,
    task: JoinHandle<()>,
}

impl Watch {
    pub(crate) fn start(spawn: impl FnOnce(Box<dyn FnOnce() + Send>) -> JoinHandle<()>) -> Self {
        let signal = CloseSignal::new();
        let closer = Arc::clone(&signal);
        let task = spawn(Box::new(move || closer.close()));
        Watch { signal, task }
    }
}

impl Drop for Watch {
    fn drop(&mut self) {
        self.task.abort();
    }
}

enum Carrier {
    Socket(UdpSocket, UdpBatch),
    /// The UDP of a `dialer-proxy`, as mihomo's `ListenPacket` through a proxy dialer.
    Session(Arc<dyn PacketSession>),
}

/// Talks to one relay, whose packets carry the real destination.
pub(crate) struct UdpRelay<C> {
    carrier: Carrier,
    relay: SocketAddr,
    relay_addr: Address,
    codec: C,
    signal: Arc<CloseSignal>,
    watch: Option<Watch>,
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
                UdpBatch::default(),
            ),
        };
        Ok(Self::with_carrier(carrier, relay, codec, watch))
    }

    fn with_carrier(carrier: Carrier, relay: SocketAddr, codec: C, watch: Option<Watch>) -> Self {
        let signal = watch
            .as_ref()
            .map_or_else(CloseSignal::new, |w| Arc::clone(&w.signal));
        if let Carrier::Session(session) = &carrier {
            signal.attach_session(session);
        }
        UdpRelay {
            carrier,
            relay,
            relay_addr: Address::Socket(relay),
            codec,
            signal,
            watch,
        }
    }

    /// `payload` as it goes on the wire, with `below` bytes of front room for a carrier that
    /// frames it again.
    fn frame(&self, payload: &[u8], dst: &Address, below: usize) -> io::Result<PacketBuf> {
        // More front room than the default would leave less than a whole datagram's.
        let front = (self.codec.headroom() + below).min(PacketBuf::DEFAULT_HEADROOM);
        let mut wire = PacketBuf::with_headroom(front);
        wire.extend_from_slice(payload);
        self.codec.encode(&mut wire, dst)?;
        Ok(wire)
    }

    /// Frames `batch` and sends it with one call. A payload the codec leaves unchanged is sent
    /// from where the caller holds it.
    fn poll_send_framed(
        &self,
        cx: &mut Context<'_>,
        socket: &UdpSocket,
        gso: &UdpBatch,
        batch: &[Datagram<'_>],
    ) -> Poll<io::Result<usize>> {
        ready!(socket.poll_send_ready(cx))?;
        let mut heads = PacketBuf::with_headroom(0);
        let mut ends = [0usize; UDP_BATCH];
        let mut sealed = [const { None::<PacketBuf> }; UDP_BATCH];
        let mut count = 0;
        for ((datagram, end), whole) in batch.iter().zip(&mut ends).zip(&mut sealed) {
            let dst = Address::Socket(datagram.dst);
            let framed = match self.codec.prefix(&dst, heads.spare_mut()) {
                Some(written) => written.map(|len| heads.advance(len)),
                None => self
                    .frame(datagram.payload, &dst, 0)
                    .map(|wire| *whole = Some(wire)),
            };
            match framed {
                Ok(()) => *end = heads.len(),
                Err(err) if count == 0 => return Poll::Ready(Err(err)),
                // Its error is returned once it is the first.
                Err(_) => break,
            }
            count += 1;
        }
        let unfilled = SplitDatagram {
            head: &[],
            body: &[],
            dst: self.relay,
        };
        let mut wire = [unfilled; UDP_BATCH];
        let mut start = 0;
        for (((slot, datagram), &end), whole) in wire.iter_mut().zip(batch).zip(&ends).zip(&sealed)
        {
            slot.head = heads.as_slice().get(start..end).unwrap_or_default();
            slot.body = whole.as_ref().map_or(datagram.payload, PacketBuf::as_slice);
            start = end;
        }
        let wire = wire.get(..count).unwrap_or_default();
        loop {
            match gso.send_split(socket, wire) {
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                sent => return Poll::Ready(sent),
            }
            ready!(socket.poll_send_ready(cx))?;
        }
    }
}

impl<C: Encoder + Opener> PacketSession for UdpRelay<C> {
    fn poll_send_with(
        &self,
        cx: &mut Context<'_>,
        ticket: Option<&mut Ticket>,
        pkt: &mut PacketBuf,
        dst: &Address,
    ) -> Poll<io::Result<()>> {
        if self.signal.is_closed() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let below = match &self.carrier {
            Carrier::Socket(..) => 0,
            Carrier::Session(session) => session.headroom(),
        };
        let mut wire = self.frame(pkt.as_slice(), dst, below)?;
        match &self.carrier {
            Carrier::Socket(socket, _) => socket
                .poll_send_to(cx, wire.as_slice(), self.relay)
                .map_ok(drop),
            Carrier::Session(session) => {
                session.poll_send_with(cx, ticket, &mut wire, &self.relay_addr)
            }
        }
    }

    fn poll_recv(&self, cx: &mut Context<'_>, buf: &mut PacketBuf) -> Poll<io::Result<Address>> {
        loop {
            if self.signal.is_closed() {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            self.signal.register_recv(cx.waker());
            if self.signal.is_closed() {
                return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
            }
            match &self.carrier {
                Carrier::Socket(socket, _) => {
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
        self.signal.close();
        if let Some(watch) = &self.watch {
            watch.task.abort();
        }
    }

    fn batches(&self) -> bool {
        UdpBatch::SENDS && matches!(self.carrier, Carrier::Socket(..))
    }

    fn poll_send_batch(
        &self,
        cx: &mut Context<'_>,
        batch: &[Datagram<'_>],
    ) -> Poll<io::Result<usize>> {
        if self.signal.is_closed() {
            return Poll::Ready(Err(io::ErrorKind::BrokenPipe.into()));
        }
        let Carrier::Socket(socket, gso) = &self.carrier else {
            return Poll::Ready(Err(io::ErrorKind::Unsupported.into()));
        };
        if let [one] = batch {
            let wire = self.frame(one.payload, &Address::Socket(one.dst), 0)?;
            return socket
                .poll_send_to(cx, wire.as_slice(), self.relay)
                .map_ok(|_| 1);
        }
        self.poll_send_framed(cx, socket, gso, batch)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::AtomicU8;
    use std::time::Duration;

    use super::*;
    use concord_common::{PacketSessionExt as _, recv_packet};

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
        closed: AtomicBool,
        sent: Mutex<Vec<Vec<u8>>>,
    }

    impl PacketSession for Gate {
        fn poll_send_with(
            &self,
            _cx: &mut Context<'_>,
            _ticket: Option<&mut concord_common::waiters::Ticket>,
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

        fn close(&self) {
            self.closed.store(true, Ordering::Release);
        }
    }

    #[tokio::test]
    async fn a_dropped_send_withdraws_its_waiter_through_nested_relays() {
        let (mut session, _far) = super::super::stream::tests::unread();
        for port in [1, 2] {
            session = Arc::new(UdpRelay::with_carrier(
                Carrier::Session(session),
                SocketAddr::from(([127, 0, 0, 1], port)),
                Marked(1),
                None,
            ));
        }
        crate::testing::assert_a_dropped_send_withdraws(
            &*session,
            &Address::new("203.0.113.9", 53),
        );
    }

    #[tokio::test]
    async fn every_sender_waiting_on_a_tuic_dialer_proxy_is_woken() {
        use concord_common::Tasks;
        use concord_common::waiters::Ticket;
        use concord_quic::QuicConn;
        use quinn::VarInt;

        use crate::tuic::udp::{Relay, UdpMode, test_packets, test_quic_pair};
        use crate::tuic::wire::Version;

        struct Woken(usize, tokio::sync::mpsc::UnboundedSender<usize>);
        impl std::task::Wake for Woken {
            fn wake(self: Arc<Self>) {
                let _ = self.1.send(self.0);
            }
        }

        let (client, server, client_ep, _server_ep) = test_quic_pair(|t| {
            t.max_concurrent_uni_streams(VarInt::from_u32(1));
            t.stream_receive_window(VarInt::from_u32(512));
        })
        .await;
        let tasks = Tasks::current(Default::default(), Default::default());
        let relay = Relay {
            version: Version::V5,
            mode: UdpMode::UniStream,
            max_packet: 1200,
        };
        let carrier = test_packets(QuicConn::new(client, client_ep, tasks), relay);
        let session = UdpRelay::with_carrier(
            Carrier::Session(carrier),
            SocketAddr::from(([127, 0, 0, 1], 1)),
            Marked(1),
            None,
        );
        let dst = Address::Socket(SocketAddr::from(([127, 0, 0, 1], 53)));
        let cx = &mut Context::from_waker(Waker::noop());
        let mut big = PacketBuf::from_slice(&[0; 4096]);
        assert!(matches!(
            session.poll_send_with(cx, None, &mut big, &dst),
            Poll::Ready(Ok(()))
        ));
        // The writer holds this one against the stream's flow control, so the queue behind it
        // stays full once filled.
        let mut first = server.accept_uni().await.unwrap();
        loop {
            let mut pkt = PacketBuf::from_slice(b"fills");
            match session.poll_send_with(cx, None, &mut pkt, &dst) {
                Poll::Ready(sent) => sent.unwrap(),
                Poll::Pending => break,
            }
        }

        let (woken, mut wakes) = tokio::sync::mpsc::unbounded_channel();
        let mut tickets = [Ticket::default(), Ticket::default()];
        for (id, ticket) in tickets.iter_mut().enumerate() {
            let waker = Waker::from(Arc::new(Woken(id, woken.clone())));
            let mut pkt = PacketBuf::from_slice(b"waits");
            let cx = &mut Context::from_waker(&waker);
            assert!(
                session
                    .poll_send_with(cx, Some(ticket), &mut pkt, &dst)
                    .is_pending()
            );
        }

        let drain = tokio::spawn(async move {
            let _ = first.read_to_end(8192).await;
            while let Ok(mut stream) = server.accept_uni().await {
                let _ = stream.read_to_end(1024).await;
            }
        });
        let mut seen = [false; 2];
        let both = async {
            while seen != [true; 2] {
                if let Some(id) = wakes.recv().await
                    && let Some(one) = seen.get_mut(id)
                {
                    *one = true;
                }
            }
        };
        let timed = tokio::time::timeout(std::time::Duration::from_secs(5), both).await;
        assert!(timed.is_ok(), "woken: {seen:?}");
        drain.abort();
    }

    /// Frames with the time it is called at, as a Shadowsocks 2022 header does.
    struct Stamped(Arc<AtomicU8>);

    impl Encoder for Stamped {
        fn headroom(&self) -> usize {
            1
        }

        fn encode(&self, pkt: &mut PacketBuf, _dst: &Address) -> io::Result<()> {
            pkt.prepend(1).fill(self.0.load(Ordering::Relaxed));
            Ok(())
        }
    }

    impl Opener for Stamped {
        fn open(&self, _pkt: &mut PacketBuf) -> io::Result<Address> {
            Err(io::ErrorKind::Unsupported.into())
        }
    }

    #[test]
    fn a_datagram_waiting_on_its_carrier_is_framed_when_it_leaves() {
        let clock = Arc::new(AtomicU8::new(1));
        let gate = Arc::new(Gate::default());
        gate.blocked.store(true, Ordering::Relaxed);
        let at = |port| SocketAddr::from(([127, 0, 0, 1], port));
        let inner: Arc<dyn PacketSession> = Arc::new(UdpRelay::with_carrier(
            Carrier::Session(gate.clone()),
            at(1),
            Marked(1),
            None,
        ));
        let relay =
            UdpRelay::with_carrier(Carrier::Session(inner), at(2), Stamped(clock.clone()), None);
        let dst = Address::Socket(at(53));
        let mut pkt = PacketBuf::from_slice(b"waits");
        let mut send = relay.send(&mut pkt, &dst);
        let cx = &mut Context::from_waker(Waker::noop());
        assert!(send.as_mut().poll(cx).is_pending());
        clock.store(40, Ordering::Relaxed);
        gate.blocked.store(false, Ordering::Relaxed);
        assert!(matches!(send.as_mut().poll(cx), Poll::Ready(Ok(()))));
        assert_eq!(*lock(&gate.sent), [b"+\x28waits".to_vec()]);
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
        assert!(
            relay
                .poll_send_with(cx, None, &mut first, &dst)
                .is_pending()
        );
        assert_eq!(first.as_slice(), b"aaaa");

        gate.blocked.store(false, Ordering::Relaxed);
        assert!(relay.poll_send_with(cx, None, &mut second, &dst).is_ready());
        assert!(relay.poll_send_with(cx, None, &mut first, &dst).is_ready());
        assert_eq!(*lock(&gate.sent), [b"+bbbbb".to_vec(), b"+aaaa".to_vec()]);
    }

    #[tokio::test]
    #[allow(clippy::disallowed_methods, reason = "a loopback socket")]
    async fn only_a_socket_of_its_own_batches() {
        let at = SocketAddr::from(([127, 0, 0, 1], 1));
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let owned = UdpRelay::with_carrier(
            Carrier::Socket(socket, UdpBatch::default()),
            at,
            Marked(1),
            None,
        );
        let carried = UdpRelay::with_carrier(
            Carrier::Session(Arc::new(Gate::default())),
            at,
            Marked(1),
            None,
        );

        assert_eq!(owned.batches(), UdpBatch::SENDS);
        assert!(!carried.batches());
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    async fn arrival(peer: &UdpSocket) -> Vec<u8> {
        let mut got = [0u8; 16];
        let received =
            tokio::time::timeout(std::time::Duration::from_secs(10), peer.recv(&mut got));
        let n = received.await.expect("nothing arrived").unwrap();
        got[..n].to_vec()
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    #[allow(clippy::disallowed_methods, reason = "a loopback socket pair")]
    async fn a_datagram_that_cannot_be_framed_fails_only_once_it_is_first() {
        /// Refuses to frame for port 9.
        struct Refusing;

        impl Encoder for Refusing {
            fn headroom(&self) -> usize {
                1
            }

            fn encode(&self, pkt: &mut PacketBuf, dst: &Address) -> io::Result<()> {
                if dst.port() == 9 {
                    return Err(io::ErrorKind::InvalidInput.into());
                }
                pkt.prepend(1).copy_from_slice(b"+");
                Ok(())
            }
        }

        impl Opener for Refusing {
            fn open(&self, _pkt: &mut PacketBuf) -> io::Result<Address> {
                Err(io::ErrorKind::Unsupported.into())
            }
        }

        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = UdpRelay::with_carrier(
            Carrier::Socket(
                UdpSocket::bind("127.0.0.1:0").await.unwrap(),
                UdpBatch::default(),
            ),
            peer.local_addr().unwrap(),
            Refusing,
            None,
        );
        let to = |port| SocketAddr::from(([10, 0, 0, 1], port));
        let batch = [(b"a", 1), (b"b", 9), (b"c", 1)].map(|(payload, port)| Datagram {
            payload,
            dst: to(port),
        });
        let send = |from: usize| {
            let rest = &batch[from..];
            let relay = &relay;
            std::future::poll_fn(move |cx| relay.poll_send_batch(cx, rest))
        };

        assert_eq!(send(0).await.unwrap(), 1);
        assert_eq!(
            send(1).await.unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(arrival(&peer).await, b"+a");
    }

    #[cfg(any(target_os = "linux", target_os = "android"))]
    #[tokio::test]
    #[allow(clippy::disallowed_methods, reason = "a loopback socket pair")]
    async fn only_a_round_of_several_is_framed_beside_its_payloads() {
        /// Marks which of the two framings a datagram took.
        struct Tagged;

        impl Encoder for Tagged {
            fn headroom(&self) -> usize {
                1
            }

            fn encode(&self, pkt: &mut PacketBuf, _dst: &Address) -> io::Result<()> {
                pkt.prepend(1).copy_from_slice(b"e");
                Ok(())
            }

            fn prefix(&self, _dst: &Address, head: &mut [u8]) -> Option<io::Result<usize>> {
                head[0] = b'p';
                Some(Ok(1))
            }
        }

        impl Opener for Tagged {
            fn open(&self, _pkt: &mut PacketBuf) -> io::Result<Address> {
                Err(io::ErrorKind::Unsupported.into())
            }
        }

        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = UdpRelay::with_carrier(
            Carrier::Socket(socket, UdpBatch::default()),
            peer.local_addr().unwrap(),
            Tagged,
            None,
        );
        let dst = SocketAddr::from(([10, 0, 0, 1], 1));
        let batch = [b"x", b"y", b"z"].map(|payload| Datagram { payload, dst });
        let send = |round| {
            let relay = &relay;
            std::future::poll_fn(move |cx| relay.poll_send_batch(cx, round))
        };

        assert_eq!(send(&batch[..2]).await.unwrap(), 2);
        assert_eq!(send(&batch[2..]).await.unwrap(), 1);
        for expected in [b"px", b"py", b"ez"] {
            assert_eq!(arrival(&peer).await, expected);
        }
        relay.close();
        assert_eq!(
            send(&batch[..]).await.unwrap_err().kind(),
            io::ErrorKind::BrokenPipe
        );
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
        assert!(outer.poll_send_with(cx, None, &mut packet, &dst).is_ready());
        assert_eq!(lock(&gate.sent)[0].len(), payload.len() + 2);
    }

    #[tokio::test]
    async fn watch_close_wakes_parked_receiver_and_closes_carrier_session() {
        let gate = Arc::new(Gate::default());
        let (tx, rx) = tokio::sync::oneshot::channel::<()>();
        let watch = Watch::start(|close| {
            tokio::spawn(async move {
                let _ = rx.await;
                close();
            })
        });
        let relay = UdpRelay::with_carrier(
            Carrier::Session(gate.clone()),
            SocketAddr::from(([127, 0, 0, 1], 1)),
            Marked(1),
            Some(watch),
        );

        let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(biased; recv_packet(&relay), async {
                tx.send(()).unwrap();
            })
        })
        .await
        .expect("parked receiver was not woken when watch closed");

        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::BrokenPipe);
        assert!(gate.closed.load(Ordering::Acquire));
    }

    #[tokio::test]
    #[allow(clippy::disallowed_methods, reason = "a loopback socket")]
    async fn close_wakes_parked_socket_receiver() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let relay = UdpRelay::with_carrier(
            Carrier::Socket(socket, UdpBatch::default()),
            SocketAddr::from(([127, 0, 0, 1], 1)),
            Marked(1),
            None,
        );

        let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(biased; recv_packet(&relay), async {
                relay.close();
            })
        })
        .await
        .expect("parked socket receiver was not woken by close");

        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::BrokenPipe);
    }
}
