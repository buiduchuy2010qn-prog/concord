use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::BytesMut;
use concord_common::{BoxRead, BoxStream, BoxWrite, DialCx, Tasks};
use concord_netstack::icmp;
use gotatun::packet::{Packet, PacketBufPool};
use gotatun::tun::{IpRecv, IpSend};
use hickory_proto::rr::RecordType;
use tokio::io::AsyncReadExt;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time::Instant;
use tokio_util::sync::{CancellationToken, ReusableBoxFuture};

use super::body::{Body, Sent};
use super::config::Config;
use super::h3::{Client, Driver};
use super::{capsule, datagram};
use crate::stack::dns::query as dns_query;
use crate::stack::{Stack, StackConfig, StackDriver, StackRecv, StackSend};
use crate::wireguard::config::DnsTransport;
use crate::wireguard::dns::RemoteDns;

const STALL_CHECK_INTERVAL: Duration = Duration::from_millis(500);
const STALL_PROBE_AFTER_MS: u64 = 3_000;
const STALL_TIMEOUT_MS: u64 = 6_000;
const DOZE_SKEW_TOLERANCE_MS: u64 = 2_000;
const DATA_CHECK_BYTES: u64 = 100 * 1024;
const PROBE_HOLD_TIMEOUT: Duration = Duration::from_millis(2_500);
const MAX_CONCURRENT_PROBES: usize = 4;

static PROBE_LIMIT: Semaphore = Semaphore::const_new(MAX_CONCURRENT_PROBES);

fn unix_wall_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

struct Activity {
    waiting_mono_ms: AtomicU64,
    waiting_wall_ms: AtomicU64,
    tx_bytes: AtomicU64,
    tx_since_last_rx: AtomicU64,
    rx_bytes: AtomicU64,
    probing: AtomicBool,
    created: Instant,
}

impl Activity {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            waiting_mono_ms: AtomicU64::new(0),
            waiting_wall_ms: AtomicU64::new(0),
            tx_bytes: AtomicU64::new(0),
            tx_since_last_rx: AtomicU64::new(0),
            rx_bytes: AtomicU64::new(0),
            probing: AtomicBool::new(false),
            created: Instant::now(),
        })
    }

    fn elapsed_mono_ms(&self) -> u64 {
        u64::try_from(self.created.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn on_outbound(&self, bytes: usize) {
        self.tx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        self.tx_since_last_rx
            .fetch_add(bytes as u64, Ordering::Relaxed);
        let mono = self.elapsed_mono_ms().max(1);
        if self
            .waiting_mono_ms
            .compare_exchange(0, mono, Ordering::AcqRel, Ordering::Relaxed)
            .is_ok()
        {
            self.waiting_wall_ms
                .store(unix_wall_ms(), Ordering::Release);
            self.probing.store(false, Ordering::Release);
        }
    }

    fn on_inbound(&self, bytes: usize) {
        self.rx_bytes.fetch_add(bytes as u64, Ordering::Relaxed);
        self.tx_since_last_rx.store(0, Ordering::Release);
        self.waiting_mono_ms.store(0, Ordering::Release);
        self.probing.store(false, Ordering::Release);
    }

    fn rearm(&self, now_mono: u64, now_wall: u64) {
        self.tx_since_last_rx.store(0, Ordering::Release);
        self.waiting_mono_ms
            .store(now_mono.max(1), Ordering::Release);
        self.waiting_wall_ms.store(now_wall, Ordering::Release);
        self.probing.store(false, Ordering::Release);
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum StallDecision {
    Idle,
    Active,
    ResetDozeSkew,
    Probe,
    Stalled,
}

#[derive(Clone, Copy, Debug)]
struct StallSample {
    wait_mono: u64,
    wait_wall: u64,
    now_mono: u64,
    now_wall: u64,
    tx_since_last_rx: u64,
    probing: bool,
}

fn evaluate_stall(s: StallSample) -> StallDecision {
    if s.wait_mono == 0 {
        return StallDecision::Idle;
    }
    let mono_elapsed = s.now_mono.saturating_sub(s.wait_mono);
    let wall_elapsed = s.now_wall.saturating_sub(s.wait_wall);
    if wall_elapsed.abs_diff(mono_elapsed) > DOZE_SKEW_TOLERANCE_MS {
        return StallDecision::ResetDozeSkew;
    }
    if s.tx_since_last_rx >= DATA_CHECK_BYTES && mono_elapsed >= STALL_PROBE_AFTER_MS {
        return StallDecision::Stalled;
    }
    if mono_elapsed >= STALL_TIMEOUT_MS {
        return StallDecision::Stalled;
    }
    if mono_elapsed >= STALL_PROBE_AFTER_MS && !s.probing {
        return StallDecision::Probe;
    }
    StallDecision::Active
}

fn pick_probe_dns(config: &Config) -> SocketAddr {
    if let Some(server) = config.dns.iter().find(|s| s.transport == DnsTransport::Udp) {
        return server.addr;
    }
    if config.addrs.iter().any(IpAddr::is_ipv4) {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::new(1, 1, 1, 1)), 53)
    } else {
        SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111)),
            53,
        )
    }
}

pub(super) struct Tunnel {
    pub(super) stack: Arc<Stack>,
    pub(super) dns: RemoteDns,
    stop: CancellationToken,
    _driver: StackDriver,
    _send: JoinHandle<()>,
    _recv: JoinHandle<()>,
    _watch: JoinHandle<()>,
}

impl Drop for Tunnel {
    fn drop(&mut self) {
        self.stop.cancel();
    }
}

impl Tunnel {
    pub(super) fn usable(&self) -> bool {
        !self.stop.is_cancelled()
    }
    pub(super) fn close(&self) {
        self.stop.cancel();
    }

    pub(super) async fn connect(config: &Config, cx: &DialCx<'_>) -> io::Result<Arc<Self>> {
        let (body, h3): (BoxStream, _) = if config.network == "h2" {
            (super::h2::connect(config, cx).await?, None)
        } else {
            let client = Client::connect(config, cx).await?;
            let stream = client.request(config, None).await?;
            let id = stream.id().into_inner();
            (
                Box::new(Body::new(stream, client.clone())),
                Some((client, id)),
            )
        };
        let mtu = config.mtu;
        let tasks = &config.link.tasks;
        let wired = Stack::start(
            &StackConfig {
                addrs: config.addrs.clone(),
                mtu,
                gso: false,
            },
            tasks,
        );
        let stack = wired.stack;
        let (read, mut write) = body.into_split();
        if h3.is_some() {
            capsule::send(&mut write, 3, &capsule::routes()).await?;
        }
        let stop = tasks.child_token();
        let activity = Activity::new();
        let (send, recv) = if let Some((client, id)) = h3 {
            h3_operations(
                wired.send,
                wired.recv,
                read,
                write,
                client,
                id,
                activity.clone(),
            )
        } else {
            h2_operations(wired.send, wired.recv, read, write, mtu, activity.clone())
        };
        let (send, recv) = (spawn_io(send, &stop, tasks), spawn_io(recv, &stop, tasks));
        let watch = tasks.spawn(drive(Task::Watch {
            activity,
            stack: stack.clone(),
            probe_dns: pick_probe_dns(config),
            stop: stop.clone(),
            tasks: tasks.clone(),
        }));
        Ok(Arc::new(Self {
            stack,
            dns: RemoteDns::new(
                config.dns.clone(),
                config.addrs.iter().any(|ip| ip.is_ipv6()),
            ),
            stop,
            _driver: wired.driver,
            _send: send,
            _recv: recv,
            _watch: watch,
        }))
    }
}

enum Operation {
    SendH3 {
        outgoing: StackRecv,
        incoming: StackSend,
        write: BoxWrite,
        client: Arc<Client>,
        id: u64,
        activity: Arc<Activity>,
    },
    RecvH3 {
        incoming: StackSend,
        read: BoxRead,
        client: Arc<Client>,
        id: u64,
        activity: Arc<Activity>,
    },
    SendH2 {
        outgoing: StackRecv,
        write: BoxWrite,
        activity: Arc<Activity>,
    },
    RecvH2 {
        incoming: StackSend,
        read: BoxRead,
        mtu: usize,
        activity: Arc<Activity>,
    },
}

// A single concrete future shares Tokio's task machinery across MASQUE background work.
enum Task {
    Io {
        operation: Operation,
        stop: CancellationToken,
    },
    Watch {
        activity: Arc<Activity>,
        stack: Arc<Stack>,
        probe_dns: SocketAddr,
        stop: CancellationToken,
        tasks: Tasks,
    },
    Connection {
        driver: Box<Driver>,
        conn: quinn::Connection,
    },
    Finish {
        sending: ReusableBoxFuture<'static, Sent>,
        client: Arc<Client>,
    },
}

async fn drive(task: Task) {
    match task {
        Task::Io { operation, stop } => match operation {
            Operation::SendH3 {
                outgoing,
                incoming,
                write,
                client,
                id,
                activity,
            } => {
                tokio::select! {
                    () = stop.cancelled() => {}
                    _ = send_h3_tracked(outgoing, &incoming, &client, id, Some(&activity)) => { stop.cancel(); }
                }
                drop(write);
            }
            Operation::RecvH3 {
                incoming,
                mut read,
                client,
                id,
                activity,
            } => {
                tokio::select! {
                    () = stop.cancelled() => {}
                    _ = recv_h3(incoming, &client, id, &activity) => { stop.cancel(); }
                    _ = drain(&mut read) => { stop.cancel(); }
                }
            }
            Operation::SendH2 {
                outgoing,
                mut write,
                activity,
            } => {
                tokio::select! {
                    () = stop.cancelled() => {}
                    _ = send_h2(outgoing, &mut write, &activity) => { stop.cancel(); }
                }
            }
            Operation::RecvH2 {
                incoming,
                mut read,
                mtu,
                activity,
            } => {
                tokio::select! {
                    () = stop.cancelled() => {}
                    _ = recv_h2(incoming, &mut read, mtu, &activity) => { stop.cancel(); }
                }
            }
        },
        Task::Watch {
            activity,
            stack,
            probe_dns,
            stop,
            tasks,
        } => {
            stall_watch(activity, stack, probe_dns, stop, tasks).await;
        }
        Task::Connection { mut driver, conn } => {
            driver.wait_idle().await;
            conn.close(quinn::VarInt::from_u32(0), b"HTTP/3 driver ended");
        }
        Task::Finish { sending, client } => {
            let (mut stream, result) = sending.await;
            if result.is_ok() {
                let _ = stream.finish().await;
            }
            drop(client);
        }
    }
}

async fn stall_watch(
    activity: Arc<Activity>,
    stack: Arc<Stack>,
    probe_dns: SocketAddr,
    stop: CancellationToken,
    tasks: Tasks,
) {
    let mut ticker = tokio::time::interval(STALL_CHECK_INTERVAL);
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ticker.tick().await;
    loop {
        tokio::select! {
            () = stop.cancelled() => return,
            _ = ticker.tick() => {}
        }
        let wait_mono = activity.waiting_mono_ms.load(Ordering::Acquire);
        let wait_wall = activity.waiting_wall_ms.load(Ordering::Acquire);
        let now_mono = activity.elapsed_mono_ms();
        let now_wall = unix_wall_ms();
        let tx = activity.tx_bytes.load(Ordering::Relaxed);
        let tx_since_last_rx = activity.tx_since_last_rx.load(Ordering::Acquire);
        let rx = activity.rx_bytes.load(Ordering::Relaxed);
        let probing = activity.probing.load(Ordering::Acquire);
        let sample = StallSample {
            wait_mono,
            wait_wall,
            now_mono,
            now_wall,
            tx_since_last_rx,
            probing,
        };
        match evaluate_stall(sample) {
            StallDecision::Idle | StallDecision::Active => {}
            StallDecision::ResetDozeSkew => {
                tracing::debug!("MASQUE stall watch detected clock skew/Doze; re-arming timer");
                activity.rearm(now_mono, now_wall);
            }
            StallDecision::Probe => {
                if activity
                    .probing
                    .compare_exchange(false, true, Ordering::AcqRel, Ordering::Relaxed)
                    .is_ok()
                {
                    tasks.spawn_detached(run_dns_probe(stack.clone(), probe_dns, stop.clone()));
                }
            }
            StallDecision::Stalled => {
                tracing::warn!(
                    "MASQUE tunnel stalled ({}ms without inbound reply, tx_window={}B, tx={}B, rx={}B); closing for reconnect",
                    now_mono.saturating_sub(wait_mono),
                    tx_since_last_rx,
                    tx,
                    rx
                );
                stop.cancel();
                return;
            }
        }
    }
}

async fn run_dns_probe(stack: Arc<Stack>, probe_dns: SocketAddr, stop: CancellationToken) {
    let Ok(_permit) = PROBE_LIMIT.try_acquire() else {
        tracing::debug!("MASQUE DNS probe skipped: probe concurrency limit reached");
        return;
    };
    let Ok((_id, wire)) = dns_query("cloudflare.com", RecordType::A) else {
        return;
    };
    let Ok(port) = stack.bind_udp() else {
        return;
    };
    if port.send_to(&wire, probe_dns).await.is_err() {
        return;
    }
    let mut buf = [0u8; 512];
    let recv = std::future::poll_fn(|cx| port.poll_recv_from(cx, &mut buf));
    tokio::select! {
        () = stop.cancelled() => {}
        _ = tokio::time::timeout(PROBE_HOLD_TIMEOUT, recv) => {}
    }
}

fn spawn_io(operation: Operation, stop: &CancellationToken, tasks: &Tasks) -> JoinHandle<()> {
    tasks.spawn(drive(Task::Io {
        operation,
        stop: stop.clone(),
    }))
}

pub(super) fn spawn_driver(
    driver: Driver,
    conn: quinn::Connection,
    tasks: &Tasks,
) -> JoinHandle<()> {
    tasks.spawn(drive(Task::Connection {
        driver: Box::new(driver),
        conn,
    }))
}

pub(super) fn finish_write(sending: ReusableBoxFuture<'static, Sent>, client: Arc<Client>) {
    let tasks = client.tasks.clone();
    tasks.spawn_detached(drive(Task::Finish { sending, client }));
}

fn h3_operations(
    incoming: StackSend,
    outgoing: StackRecv,
    read: BoxRead,
    write: BoxWrite,
    client: Arc<Client>,
    id: u64,
    activity: Arc<Activity>,
) -> (Operation, Operation) {
    let send = Operation::SendH3 {
        outgoing,
        incoming: incoming.clone(),
        write,
        client: client.clone(),
        id,
        activity: activity.clone(),
    };
    let recv = Operation::RecvH3 {
        incoming,
        read,
        client,
        id,
        activity,
    };
    (send, recv)
}

fn h2_operations(
    incoming: StackSend,
    outgoing: StackRecv,
    read: BoxRead,
    write: BoxWrite,
    mtu: usize,
    activity: Arc<Activity>,
) -> (Operation, Operation) {
    let send = Operation::SendH2 {
        outgoing,
        write,
        activity: activity.clone(),
    };
    let recv = Operation::RecvH2 {
        incoming,
        read,
        mtu,
        activity,
    };
    (send, recv)
}

async fn drain(read: &mut (impl tokio::io::AsyncRead + Unpin)) -> io::Result<()> {
    loop {
        let _kind = capsule::varint(read).await?;
        let len = capsule::varint(read).await?;
        capsule::skip(read, len).await?;
    }
}

#[cfg(test)]
pub(super) async fn send_h3(
    outgoing: StackRecv,
    incoming: &StackSend,
    client: &Client,
    id: u64,
) -> io::Result<()> {
    send_h3_tracked(outgoing, incoming, client, id, None).await
}

async fn send_h3_tracked(
    mut outgoing: StackRecv,
    incoming: &StackSend,
    client: &Client,
    id: u64,
    activity: Option<&Activity>,
) -> io::Result<()> {
    let header = datagram::header_len(id)?;
    let mut pool: PacketBufPool = PacketBufPool::new(0);
    loop {
        for packet in outgoing.recv(&mut pool).await? {
            let mut packet = packet.into_bytes();
            if !capsule::decrement_hop(&mut packet) {
                continue;
            }
            let payload_len = packet.len();
            datagram::encode(id, packet.buf_mut())?;
            let bytes = packet.buf_mut().split().freeze();
            match client.quic.conn.send_datagram(bytes.clone()) {
                Ok(()) => {
                    if let Some(activity) = activity {
                        activity.on_outbound(payload_len);
                    }
                }
                Err(quinn::SendDatagramError::TooLarge) => {
                    let Some(limit) = client.quic.conn.max_datagram_size() else {
                        return Err(io::Error::other("MASQUE peer disabled QUIC datagrams"));
                    };
                    let original = bytes.get(header..).unwrap_or_default();
                    if let Some(too_big) = packet_too_big(original, limit, header) {
                        incoming.offer(too_big);
                    }
                }
                Err(err) => return Err(io::Error::other(err)),
            }
        }
    }
}

/// Reports Quinn's current datagram `limit` less the datagram `header`, where connect-ip-go
/// reports 1280 whatever the limit (`conn.go:57`, `:369`).
fn packet_too_big(packet: &[u8], limit: usize, header: usize) -> Option<Packet> {
    let mut buf = BytesMut::zeroed(icmp::PACKET_TOO_BIG_MAX);
    let len = icmp::build_packet_too_big(&mut buf, packet, limit.saturating_sub(header))?;
    buf.truncate(len);
    Some(Packet::from_bytes(buf))
}

async fn recv_h3(
    mut incoming: StackSend,
    client: &Client,
    id: u64,
    activity: &Activity,
) -> io::Result<()> {
    let pool: PacketBufPool = PacketBufPool::new(0);
    loop {
        let packet = client
            .quic
            .conn
            .read_datagram()
            .await
            .map_err(io::Error::other)?;
        let Ok(Some(payload)) = datagram::decode(id, &packet) else {
            continue;
        };
        activity.on_inbound(payload.len());
        let mut packet = pool.get();
        packet.buf_mut().resize(payload.len(), 0);
        packet.copy_from_slice(payload);
        if let Ok(packet) = packet.try_into_ip() {
            incoming.send(packet).await?;
        }
    }
}

async fn send_h2(
    mut outgoing: StackRecv,
    write: &mut (impl tokio::io::AsyncWrite + Unpin),
    activity: &Activity,
) -> io::Result<()> {
    let mut pool: PacketBufPool = PacketBufPool::new(0);
    loop {
        for packet in outgoing.recv(&mut pool).await? {
            let mut packet = packet.into_bytes();
            if capsule::decrement_hop(&mut packet) {
                let payload_len = packet.len();
                capsule::encode(0, packet.buf_mut())?;
                tokio::io::AsyncWriteExt::write_all(write, &packet).await?;
                tokio::io::AsyncWriteExt::flush(write).await?;
                activity.on_outbound(payload_len);
            }
        }
    }
}

async fn recv_h2(
    mut incoming: StackSend,
    read: &mut (impl tokio::io::AsyncRead + Unpin),
    mtu: usize,
    activity: &Activity,
) -> io::Result<()> {
    let pool: PacketBufPool = PacketBufPool::new(0);
    loop {
        let kind = capsule::varint(read).await?;
        let len = capsule::varint(read).await?;
        if kind != 0 || len > mtu as u64 {
            capsule::skip(read, len).await?;
            continue;
        }
        let mut packet = pool.get();
        let len = usize::try_from(len).map_err(io::Error::other)?;
        packet.buf_mut().resize(len, 0);
        read.read_exact(&mut packet).await?;
        activity.on_inbound(len);
        if let Ok(packet) = packet.try_into_ip() {
            incoming.send(packet).await?;
        }
    }
}

#[cfg(test)]
mod stall_tests {
    use super::*;

    #[test]
    fn evaluate_stall_idle_active_probe_timeout_doze_and_data_check() {
        let mk = |wait_mono, wait_wall, now_mono, now_wall, tx_since_last_rx, probing| {
            evaluate_stall(StallSample {
                wait_mono,
                wait_wall,
                now_mono,
                now_wall,
                tx_since_last_rx,
                probing,
            })
        };
        assert_eq!(mk(0, 1000, 10_000, 10_000, 0, false), StallDecision::Idle);
        assert_eq!(
            mk(1000, 50_000, 3_500, 52_500, 500, false),
            StallDecision::Active
        );
        assert_eq!(
            mk(1000, 50_000, 4_000, 53_000, 500, false),
            StallDecision::Probe
        );
        assert_eq!(
            mk(1000, 50_000, 4_500, 53_500, 500, true),
            StallDecision::Active
        );
        assert_eq!(
            mk(1000, 50_000, 7_000, 56_000, 500, true),
            StallDecision::Stalled
        );
        // Android Doze: monotonic advanced 2s while wall clock jumped 25s -> reset instead of stall.
        assert_eq!(
            mk(1000, 50_000, 3_000, 75_000, 500, false),
            StallDecision::ResetDozeSkew
        );
        // 100 KB sent without any inbound reply in the current window after 3s -> immediate stall teardown.
        assert_eq!(
            mk(1000, 50_000, 4_000, 53_000, DATA_CHECK_BYTES, false),
            StallDecision::Stalled
        );
    }

    #[test]
    fn activity_resets_waiting_window_and_detects_mid_session_blackhole() {
        let activity = Activity::new();
        activity.on_outbound(DATA_CHECK_BYTES as usize);
        assert_ne!(activity.waiting_mono_ms.load(Ordering::Acquire), 0);
        assert_eq!(
            activity.tx_since_last_rx.load(Ordering::Acquire),
            DATA_CHECK_BYTES
        );
        // Receiving an inbound packet clears both the wait timer and per-window tx counter.
        activity.on_inbound(64);
        assert_eq!(activity.waiting_mono_ms.load(Ordering::Acquire), 0);
        assert_eq!(activity.tx_since_last_rx.load(Ordering::Acquire), 0);
        assert_eq!(activity.rx_bytes.load(Ordering::Relaxed), 64);

        // Mid-session blackhole (rx_bytes > 0) still trips DATA_CHECK after 100 KB outbound.
        activity.on_outbound(DATA_CHECK_BYTES as usize);
        assert_eq!(
            activity.tx_since_last_rx.load(Ordering::Acquire),
            DATA_CHECK_BYTES
        );
        let decision = evaluate_stall(StallSample {
            wait_mono: 10_000,
            wait_wall: 50_000,
            now_mono: 10_000 + STALL_PROBE_AFTER_MS,
            now_wall: 50_000 + STALL_PROBE_AFTER_MS,
            tx_since_last_rx: activity.tx_since_last_rx.load(Ordering::Acquire),
            probing: false,
        });
        assert_eq!(decision, StallDecision::Stalled);
    }

    #[test]
    fn probe_limit_caps_concurrency_at_four() {
        let mut permits = Vec::new();
        for _ in 0..MAX_CONCURRENT_PROBES {
            permits.push(PROBE_LIMIT.try_acquire().ok());
        }
        assert!(permits.iter().all(Option::is_some));
        assert!(PROBE_LIMIT.try_acquire().is_err());
        drop(permits);
    }
}
