use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::OwnedFd;
use std::pin::pin;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;

use concord_common::sync::lock;
use concord_common::{HostResolver, Initiator, IpVersion};
use concord_test_support::port_to_bind_later;
use concord_tun::route::Op;
use concord_tun::route::fake::{Gate, Recorder};
use concord_tun::testing::{adoptable, start_fake, start_fake_excluding};
use concord_tun::{Finished, Prefix, Starting, TunOptions};
use futures_util::FutureExt;
use tempfile::TempDir;

use super::mesh_tests::udp_dns_stub;
use super::tests::{bare_engine, quiet_config, running_as, setup_request};
use super::tun::TunSlot;
use crate::apply::Applied;
use crate::tun::{InheritedTun, KeepOffDevice, TunStartError};

fn gated(op: Op, at: usize) -> (Starting, Arc<Gate>) {
    let gate = Gate::new(op, at);
    let recorder = Recorder {
        gate: Some(Arc::clone(&gate)),
        ..Recorder::default()
    };
    let options = TunOptions {
        auto_route: true,
        inet4_address: vec![Prefix::parse("198.18.0.1/30").unwrap()],
        ..TunOptions::default()
    };
    (start_fake(&options, recorder).unwrap(), gate)
}

/// With the clock paused, this elapses only once every task waits on something other than
/// time.
async fn stuck<F: Future + Unpin>(future: &mut F) -> bool {
    tokio::time::timeout(Duration::from_secs(60), future)
        .await
        .is_err()
}

#[tokio::test(start_paused = true)]
async fn a_cancelled_admit_is_waited_by_the_next_close() {
    let mut slot = TunSlot::default();
    let (starting, gate) = gated(Op::Add, 1);
    let finished = starting.finished();
    tokio::select! {
        biased;
        () = gate.reached.notified() => {}
        _ = slot.admit(starting) => panic!("the start finished past the gate"),
    }
    let mut close = pin!(slot.close());
    assert!(stuck(&mut close).await);
    gate.release.notify_one();
    close.await;
    assert!(finished.wait().now_or_never().is_some());
}

#[tokio::test(start_paused = true)]
async fn a_cancelled_close_is_waited_by_the_next_close() {
    let mut slot = TunSlot::default();
    let (starting, gate) = gated(Op::Delete, 1);
    let finished = starting.finished();
    slot.admit(starting).await.unwrap();
    tokio::select! {
        biased;
        () = gate.reached.notified() => {}
        () = slot.close() => panic!("the close finished past the gate"),
    }
    let mut next = pin!(slot.close());
    assert!(stuck(&mut next).await);
    gate.release.notify_one();
    next.await;
    assert!(finished.wait().now_or_never().is_some());
}

/// `/dev/null` is no TUN device, so an admitted start fails on the device; a refused one
/// never gets there.
async fn admitted(engine: &Arc<super::Engine>) -> bool {
    let fd: OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
    let result = engine.start_inherited_tun(fd, inherited()).await;
    engine.stop_vpn_tun().await;
    !matches!(result, Err(TunStartError::Unavailable(_)))
}

#[tokio::test(start_paused = true)]
async fn an_inherited_start_waits_for_state_before_it_touches_the_slot() {
    let engine = bare_engine();
    let state = engine.state.lock().await;
    let fd: OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
    let mut start = pin!(engine.start_inherited_tun(fd, inherited()));
    assert!(stuck(&mut start).await);
    assert!(engine.tun.try_lock().is_ok());
    drop(state);
    assert!(start.await.is_err());
}

#[tokio::test(start_paused = true)]
async fn a_tether_start_waits_for_state_before_it_touches_the_slot() {
    let engine = bare_engine();
    let state = engine.state.lock().await;
    let fd: OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
    let mut start = pin!(engine.start_tether_tun(
        fd,
        1400,
        vec!["10.129.0.1/24".into()],
        vec!["0.0.0.0:53".into()],
        false,
    ));
    assert!(stuck(&mut start).await);
    assert!(engine.tether_tun.try_lock().is_ok());
    drop(state);
    assert!(start.await.is_err());
}

#[tokio::test(start_paused = true)]
async fn a_vpn_stop_waits_for_state_before_it_touches_the_slot() {
    let engine = bare_engine();
    let state = engine.state.lock().await;
    let mut stop = pin!(engine.stop_vpn_tun());
    assert!(stuck(&mut stop).await);
    assert!(engine.tun.try_lock().is_ok());
    drop(state);
    stop.await;
}

#[tokio::test]
async fn an_inherited_start_is_admitted_only_between_init_and_shutdown() {
    let engine = bare_engine();
    assert!(!admitted(&engine).await);
    engine.shutdown().await;
    assert!(!admitted(&engine).await);
    let home = tempfile::tempdir().unwrap();
    engine
        .init_async(home.path().to_str().unwrap(), 0)
        .await
        .unwrap();
    assert!(admitted(&engine).await);
}

fn inherited() -> InheritedTun {
    InheritedTun {
        mtu: None,
        address: vec!["172.19.0.1/30".into()],
        dns: Vec::new(),
        congestion_controller: None,
        allow_quic: true,
    }
}

/// An Android engine, set up but not started, whose profile listens on a free mixed port and
/// whose slot holds a device that stops at its first route delete, so the next close waits there
/// until `release`. Desktop would close an adopted device on start for its own `tun` section.
async fn set_up_with_held_close() -> (Arc<super::Engine>, u16, TempDir, Finished, Arc<Gate>) {
    let port = port_to_bind_later();
    let (engine, home) =
        android_initialized(&format!("mixed-port: {port}\nrules:\n  - MATCH,DIRECT\n")).await;
    engine.setup(setup_request()).await.unwrap();
    let (starting, gate) = gated(Op::Delete, 1);
    let finished = starting.finished();
    engine.tun.lock().await.admit(starting).await.unwrap();
    (engine, port, home, finished, gate)
}

async fn android_initialized(profile: &str) -> (Arc<super::Engine>, TempDir) {
    let engine = super::Engine::new(super::EngineConfig {
        android: true,
        ..quiet_config()
    });
    let home = tempfile::tempdir().unwrap();
    std::fs::write(home.path().join("config.yaml"), profile).unwrap();
    engine
        .init_async(home.path().to_str().unwrap(), 0)
        .await
        .unwrap();
    (engine, home)
}

async fn settled(engine: &super::Engine) -> tokio::sync::MutexGuard<'_, Option<Applied>> {
    tokio::time::timeout(Duration::from_secs(30), engine.state.lock())
        .await
        .expect("the handed-over work never released the config")
}

#[expect(clippy::disallowed_methods, reason = "a client outside the core")]
async fn accepts(port: u16) -> bool {
    tokio::net::TcpStream::connect(("127.0.0.1", port))
        .await
        .is_ok()
}

/// The network namespace these run in on Linux starts with its loopback down.
fn loopback_up() {
    #[cfg(target_os = "linux")]
    assert!(
        std::process::Command::new("ip")
            .args(["link", "set", "lo", "up"])
            .status()
            .is_ok_and(|status| status.success())
    );
}

#[tokio::test]
#[cfg_attr(
    target_os = "linux",
    ignore = "needs root in a network namespace of its own; creates a TUN interface"
)]
async fn an_inherited_start_publishes_after_its_caller_leaves_even_on_replacement() {
    loopback_up();
    for running in [false, true] {
        let (engine, port, _home, old, gate) = set_up_with_held_close().await;
        if running {
            engine.start_listeners().await;
        }
        assert_eq!(accepts(port).await, running);
        let (events, mut published) = tokio::sync::mpsc::unbounded_channel();
        engine.observe_lifecycle(move || events.send(()).unwrap());
        let (theirs, still_held) = adoptable().unwrap();
        tokio::select! {
            biased;
            () = gate.reached.notified() => {}
            _ = engine.start_inherited_tun(theirs, inherited()) => {
                panic!("the start finished past the gate")
            }
        }
        gate.release.notify_one();
        let state = settled(&engine).await;
        assert!(still_held(), "the new device let go of its descriptor");
        assert!(accepts(port).await, "the listeners did not start");
        assert!(old.wait().now_or_never().is_some());
        assert!(engine.is_running());
        assert_eq!(
            published.try_recv(),
            Ok(()),
            "running before start: {running}"
        );
        assert!(published.is_empty());
        drop(state);
        engine.shutdown().await;
        assert!(!still_held(), "the device outlived the engine");
    }
}

#[tokio::test]
async fn a_vpn_stop_whose_caller_leaves_still_stops_the_engine() {
    let (engine, port, _home, old, gate) = set_up_with_held_close().await;
    let ticket = engine.life_ticket().unwrap();
    engine.start_listeners_with(ticket).await.unwrap();
    assert!(accepts(port).await);
    tokio::select! {
        biased;
        () = gate.reached.notified() => {}
        () = engine.stop_vpn_tun() => panic!("the stop finished past the gate"),
    }
    gate.release.notify_one();
    let state = settled(&engine).await;
    assert!(!accepts(port).await, "the listeners outlived the stop");
    assert!(
        old.wait().now_or_never().is_some(),
        "the device outlived the stop"
    );
    assert!(!engine.is_running());
    drop(state);
    engine.shutdown().await;
}

#[tokio::test]
#[cfg_attr(
    target_os = "linux",
    ignore = "needs root in a network namespace of its own; creates a TUN interface"
)]
async fn a_panic_in_a_handed_over_inherited_start_reaches_its_caller() {
    loopback_up();
    let (engine, _home) = android_initialized("").await;
    engine.observe_lifecycle(|| panic!("the observer panicked"));
    let (theirs, _held) = adoptable().unwrap();
    let caller = tokio::spawn({
        let engine = Arc::clone(&engine);
        async move { engine.start_inherited_tun(theirs, inherited()).await }
    });
    assert!(caller.await.is_err_and(|err| err.is_panic()));
    engine.observe_lifecycle(|| {});
    engine.shutdown().await;
}

#[tokio::test]
async fn a_panic_in_a_handed_over_vpn_stop_reaches_its_caller() {
    let (engine, _home) = android_initialized("").await;
    let ticket = engine.life_ticket().unwrap();
    engine.start_listeners_with(ticket).await.unwrap();
    engine.observe_lifecycle(|| panic!("the observer panicked"));
    let caller = tokio::spawn({
        let engine = Arc::clone(&engine);
        async move { engine.stop_vpn_tun().await }
    });
    assert!(caller.await.is_err_and(|err| err.is_panic()));
    engine.observe_lifecycle(|| {});
    engine.shutdown().await;
}

mod after_ready;

/// The host's own platform, with the system DNS servers a test names.
#[derive(Default)]
struct NamedServers {
    native: concord_platform::NativePlatform,
    servers: std::sync::Mutex<Vec<SocketAddr>>,
    tun_dns: std::sync::Mutex<Vec<IpAddr>>,
}

impl NamedServers {
    fn name(&self, port: u16) {
        *lock(&self.servers) = vec![SocketAddr::from((Ipv4Addr::LOCALHOST, port))];
    }
}

#[async_trait::async_trait]
impl concord_platform::Platform for NamedServers {
    fn protect(&self, socket: concord_common::RawSocket) -> bool {
        self.native.protect(socket)
    }

    async fn find_owner(
        &self,
        flow: &concord_common::FlowKey,
    ) -> Option<concord_common::ProcessInfo> {
        self.native.find_owner(flow).await
    }

    fn default_interface(&self) -> Option<concord_platform::InterfaceInfo> {
        None
    }

    fn system_dns(&self) -> Option<Vec<SocketAddr>> {
        Some(lock(&self.servers).clone())
    }

    fn set_tun_dns_servers(&self, servers: Vec<IpAddr>) {
        *lock(&self.tun_dns) = servers;
    }
}

async fn ask(engine: &super::Engine, host: &str) {
    let runtime = engine.runtime().unwrap();
    let lookup = runtime.dns.lookup(host, IpVersion::Ipv4, Initiator::Direct);
    let _ = tokio::time::timeout(Duration::from_secs(10), lookup).await;
}

/// A generation on a fake device whose routes publish 198.18.0.2, kept off as the engine keeps
/// a real one.
fn publishing(engine: &super::Engine) -> Starting {
    let exclusion = Arc::new(KeepOffDevice {
        platform: engine.shared.platform.clone(),
        sockets: engine.shared.sockets.clone(),
        tunnel: engine.shared.tunnel.clone(),
        auto_detect: false,
    });
    let options = TunOptions {
        auto_route: true,
        inet4_address: vec![Prefix::parse("198.18.0.1/30").unwrap()],
        ..TunOptions::default()
    };
    start_fake_excluding(&options, exclusion).unwrap()
}

/// Runs `change` while the resolver holds the system servers it read before, and checks that
/// the next lookup asks the ones named since. With `held`, a TUN has published its DNS by then.
async fn reads_the_system_servers_again(
    held: bool,
    change: impl AsyncFnOnce(&Arc<super::Engine>, &NamedServers),
) {
    let (before, asked_before, first) = udp_dns_stub(Ipv4Addr::new(192, 0, 2, 61)).await;
    let (after, asked_after, second) = udp_dns_stub(Ipv4Addr::new(192, 0, 2, 62)).await;
    let platform = Arc::new(NamedServers::default());
    platform.name(before);
    let engine = super::Engine::new(super::EngineConfig {
        platform: platform.clone(),
        ..quiet_config()
    });
    let (engine, _, _home) = running_as(
        engine,
        "dns:\n  enable: true\n  nameserver:\n    - system\nrules:\n  - MATCH,DIRECT\n",
    )
    .await;
    if held {
        let starting = publishing(&engine);
        engine.tun.lock().await.admit(starting).await.unwrap();
    }
    ask(&engine, "one.test").await;
    assert!(asked_before.load(Ordering::SeqCst) > 0);
    platform.name(after);
    ask(&engine, "two.test").await;
    assert_eq!(asked_after.load(Ordering::SeqCst), 0);

    change(&engine, &platform).await;
    ask(&engine, "three.test").await;
    assert!(asked_after.load(Ordering::SeqCst) > 0);
    engine.shutdown().await;
    first.abort();
    second.abort();
}

#[tokio::test]
async fn the_system_servers_are_read_again_once_a_tun_has_published_its_dns() {
    reads_the_system_servers_again(false, async |engine, platform| {
        let starting = publishing(engine);
        engine.tun.lock().await.admit(starting).await.unwrap();
        assert_eq!(
            *lock(&platform.tun_dns),
            [IpAddr::from(Ipv4Addr::new(198, 18, 0, 2))]
        );
    })
    .await;
}

#[tokio::test]
async fn the_system_servers_are_read_again_once_a_tun_has_stopped() {
    reads_the_system_servers_again(true, async |engine, platform| {
        {
            let mut state = engine.state.lock().await;
            let applied: &mut Applied = state.as_mut().unwrap();
            applied.tun.enable = false;
            applied.tun.device = "stopped".into();
            engine.reconcile_tun(applied).await;
        }
        assert!(lock(&platform.tun_dns).is_empty());
    })
    .await;
}

#[tokio::test]
async fn the_system_servers_are_read_again_when_an_inherited_start_fails_after_closing_a_tun() {
    reads_the_system_servers_again(true, async |engine, platform| {
        let fd: OwnedFd = std::fs::File::open("/dev/null").unwrap().into();
        assert!(engine.start_inherited_tun(fd, inherited()).await.is_err());
        assert!(lock(&platform.tun_dns).is_empty());
    })
    .await;
}
