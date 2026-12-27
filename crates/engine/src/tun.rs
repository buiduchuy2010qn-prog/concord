use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use concord_common::cidr::IpCidrSet;
use concord_common::{
    BoxStream, FlowHandler, FlowMeta, IcmpAnswer, Initiator, Origin, SockOpts, Tasks, UdpFlow,
    UdpPayload, UdpReply,
};
use concord_config::net::IpCidr;
use concord_config::tun::TunConfig;
use concord_net::Sockets;
use concord_platform::Platform;
#[cfg(unix)]
use concord_tun::StartError;
use concord_tun::{
    Congestion, DeviceSource, DnsHijack, HandlerSink, IdRange, Prefix, SelfExclusion, Starting,
    TunDeps, TunOptions, TunRunner,
};
use concord_tunnel::Tunnel;

use crate::engine::{Engine, TunPatch, UpdateRequest};
use crate::error::Failure;

const DEFAULT_MTU: u32 = 9000;
const DEFAULT_INET4: &str = "198.18.0.1/30";
const DEFAULT_INET6: &str = "fdfe:dcba:9876::1/126";
#[cfg(unix)]
const TETHER_INBOUND_NAME: &str = "FlClashTether";
#[cfg(unix)]
const DEFAULT_TETHER_MTU: u32 = 1400;

/// What the TUN device asks of DNS, against whichever config is in force.
struct TunnelDns(Tunnel);

/// mihomo's order: the core's dials bind past the device before its routes go in, and follow
/// the routing table again only once the routes are gone. Sessions and resolver connections
/// dialled before the device existed are unbound, so its routes would take them in; they are
/// dropped for bound ones.
pub(crate) struct KeepOffDevice {
    pub platform: Arc<dyn Platform>,
    pub sockets: Arc<Sockets>,
    pub tunnel: Tunnel,
    pub auto_detect: bool,
}

impl SelfExclusion for KeepOffDevice {
    fn exclude(&self, device: &str) {
        self.platform
            .set_excluded_interfaces(vec![device.to_string()]);
        self.sockets.set_auto_detect_interface(self.auto_detect);
        if self.auto_detect
            && let Some(runtime) = self.tunnel.runtime()
        {
            runtime.outbounds.reset_sessions();
            runtime.outbounds.link_changed();
            runtime.dns.reset_connections();
        }
    }

    fn release(&self) {
        self.sockets.set_auto_detect_interface(false);
        self.platform.set_excluded_interfaces(Vec::new());
    }

    fn dns_published(&self, servers: &[IpAddr]) {
        self.platform.set_tun_dns_servers(servers.to_vec());
        if let Some(runtime) = self.tunnel.runtime() {
            runtime.dns.reset_connections();
        }
    }
}

#[async_trait]
impl DnsHijack for TunnelDns {
    async fn answer(&self, query: &[u8]) -> Option<Vec<u8>> {
        let runtime = self.0.runtime()?;
        runtime.dns.handle_query_udp(query, Initiator::App).await
    }

    async fn answer_stream(&self, query: &[u8]) -> Option<Vec<u8>> {
        let runtime = self.0.runtime()?;
        runtime.dns.handle_query(query, Initiator::App).await
    }
}

const PING_WAIT: Duration = Duration::from_secs(10);

/// The tunnel's flows, and the echo requests it cannot see: a request goes to its
/// destination directly and is answered when the destination answers. One for a fake-ip
/// or an address of the device itself is answered by the stack, as mihomo does.
pub(crate) struct TunFlows {
    pub(crate) tunnel: Tunnel,
    pub(crate) tasks: Tasks,
    pub(crate) sockets: Arc<Sockets>,
    pub(crate) device: IpCidrSet,
    pub(crate) block_quic: bool,
    pub(crate) icmp_limit: Arc<tokio::sync::Semaphore>,
}

fn device_set(prefixes: impl IntoIterator<Item = Prefix>) -> IpCidrSet {
    prefixes
        .into_iter()
        .map(|prefix| (prefix.addr(), prefix.len()))
        .collect()
}

/// Recognizes a QUIC Long Header Initial packet (RFC 9000 v1, RFC 9369 v2, IETF drafts,
/// and Meta mvfst) so blocking QUIC on UDP 443/853 forces clean TCP fallback without
/// dropping WireGuard, Hysteria2, VoIP/WebRTC/STUN, or other non-QUIC UDP traffic.
fn is_quic_initial(payload: &[u8]) -> bool {
    let Some(&first) = payload.first() else {
        return false;
    };
    // Long Header (bit 7 = 1) + Fixed Bit (bit 6 = 1).
    if (first & 0xC0) != 0xC0 {
        return false;
    }
    let Some(version_bytes) = payload.get(1..5) else {
        return false;
    };
    let version = u32::from_be_bytes([
        version_bytes[0],
        version_bytes[1],
        version_bytes[2],
        version_bytes[3],
    ]);
    let packet_type = (first & 0x30) >> 4;
    let is_initial_type = match version {
        // RFC 9369 QUIC v2 uses long packet type 0b01 for Initial.
        0x6B33_43CF => packet_type == 0b01,
        // RFC 9000 QUIC v1, IETF drafts (0xff0000xx), Meta mvfst (0xfaceb001/2/e).
        0x0000_0001 | 0xFF00_0000..=0xFF00_00FF | 0xFACE_B001 | 0xFACE_B002 | 0xFACE_B00E => {
            packet_type == 0b00
        }
        _ => false,
    };
    if !is_initial_type {
        return false;
    }
    // Validate DCID/SCID length framing (RFC 9000 §17.2: each <= 20 bytes).
    let Some(&dcid_len) = payload.get(5) else {
        return false;
    };
    let dcid_len = usize::from(dcid_len);
    if dcid_len > 20 {
        return false;
    }
    let Some(&scid_len) = payload.get(6 + dcid_len) else {
        return false;
    };
    let scid_len = usize::from(scid_len);
    scid_len <= 20 && 7 + dcid_len + scid_len <= payload.len()
}

fn should_drop_quic(block_quic: bool, port: u16, payload: &[u8]) -> bool {
    block_quic && matches!(port, 443 | 853) && is_quic_initial(payload)
}

impl FlowHandler for TunFlows {
    fn handle_tcp(&self, meta: FlowMeta, stream: BoxStream) {
        self.tunnel.handle_tcp(meta, stream);
    }

    fn handle_udp(&self, flow: UdpFlow<'_>, payload: UdpPayload<'_>, reply: &Arc<dyn UdpReply>) {
        if should_drop_quic(self.block_quic, flow.dst.port(), payload.as_slice()) {
            return;
        }
        self.tunnel.handle_udp(flow, payload, reply);
    }

    fn udp_round(&self, round: &mut dyn FnMut()) {
        self.tunnel.udp_round(round);
    }

    #[cfg(any(unix, windows))]
    fn handle_icmp(&self, dst: IpAddr, message: &[u8], answer: IcmpAnswer) -> bool {
        let fake = self
            .tunnel
            .runtime()
            .is_none_or(|runtime| runtime.dns.is_fake_ip(dst));
        if fake || self.device.contains(dst) {
            return false;
        }
        // Drop excess ICMP echo requests under flood to prevent FD exhaustion.
        let Ok(permit) = Arc::clone(&self.icmp_limit).try_acquire_owned() else {
            tracing::debug!("[ICMP] dropping echo to {dst}: concurrency limit reached");
            return true;
        };
        let sockets = Arc::clone(&self.sockets);
        let message = message.to_vec();
        self.tasks.spawn(async move {
            let _permit = permit;
            match sockets
                .ping(dst, &message, &SockOpts::default(), PING_WAIT)
                .await
            {
                Ok(()) => answer(),
                Err(err) => tracing::debug!("[ICMP] {dst} did not answer: {err}"),
            }
        });
        true
    }

    #[cfg(not(any(unix, windows)))]
    fn handle_icmp(&self, _dst: IpAddr, _message: &[u8], _answer: IcmpAnswer) -> bool {
        false
    }
}

fn prefixes(cidrs: &[IpCidr]) -> Vec<Prefix> {
    cidrs
        .iter()
        .filter_map(|cidr| Prefix::new(cidr.addr, cidr.prefix))
        .collect()
}

fn ids<T: Copy + Into<u32>>(ids: &[T]) -> Vec<IdRange> {
    ids.iter().map(|id| IdRange::single((*id).into())).collect()
}

/// `parseTun`: the device takes the first address of the fake-ip range.
pub(crate) fn inet4_of(fake_ip_range: Option<IpCidr>) -> Option<Prefix> {
    match fake_ip_range {
        Some(range) => Prefix::new(range.addr, 30),
        None => Prefix::parse(DEFAULT_INET4),
    }
}

pub(crate) fn options_of(config: &TunConfig, inet4: Option<Prefix>, ipv6: bool) -> TunOptions {
    TunOptions {
        device: Some(config.device.clone()).filter(|device| !device.is_empty()),
        mtu: if config.mtu == 0 {
            DEFAULT_MTU
        } else {
            config.mtu
        },
        inet4_address: inet4.into_iter().collect(),
        inet6_address: Prefix::parse(DEFAULT_INET6)
            .filter(|_| ipv6)
            .into_iter()
            .collect(),
        auto_route: config.auto_route,
        strict_route: config.strict_route,
        route_address: prefixes(&config.route_address),
        route_exclude_address: prefixes(&config.route_exclude_address),
        include_interface: config.include_interface.clone(),
        exclude_interface: config.exclude_interface.clone(),
        include_uid: ids(&config.include_uid),
        exclude_uid: ids(&config.exclude_uid),
        exclude_src_port: ids(&config.exclude_src_port),
        exclude_dst_port: ids(&config.exclude_dst_port),
        dns_hijack: config.dns_hijack.clone(),
        udp_timeout: u64::try_from(config.udp_timeout)
            .ok()
            .filter(|seconds| *seconds > 0)
            .map_or_else(|| TunOptions::default().udp_timeout, Duration::from_secs),
        disable_icmp_forwarding: config.disable_icmp_forwarding,
        ..TunOptions::default()
    }
}

/// `tun.Start`: how to run the descriptor the Android service hands over.
#[cfg(unix)]
pub(crate) fn vpn_options(
    tun: &InheritedTun,
    applied_tun: Option<&TunConfig>,
) -> Result<(TunOptions, Congestion), InheritedTunError> {
    let mut options = TunOptions {
        device: Some(concord_common::PRODUCT_NAME.to_owned()),
        mtu: tun.mtu.filter(|mtu| *mtu != 0).unwrap_or(DEFAULT_MTU),
        auto_route: false,
        ..TunOptions::default()
    };
    if let Some(cfg) = applied_tun {
        options.disable_icmp_forwarding = cfg.disable_icmp_forwarding;
        options.udp_timeout = u64::try_from(cfg.udp_timeout)
            .ok()
            .filter(|seconds| *seconds > 0)
            .map_or_else(|| TunOptions::default().udp_timeout, Duration::from_secs);
    }
    for address in tun.address.iter().map(|address| address.trim()) {
        if address.is_empty() {
            continue;
        }
        let prefix = Prefix::parse(address)
            .ok_or_else(|| InheritedTunError::Address(address.to_string()))?;
        if prefix.addr().is_ipv4() {
            options.inet4_address.push(prefix);
        } else {
            options.inet6_address.push(prefix);
        }
    }
    for server in tun.dns.iter().map(|server| server.trim()) {
        if server.is_empty() {
            continue;
        }
        let ip: std::net::IpAddr = server
            .parse()
            .map_err(|_| InheritedTunError::Dns(server.to_string()))?;
        options
            .dns_hijack
            .push(std::net::SocketAddr::new(ip, 53).to_string());
    }
    if let Some(cfg) = applied_tun {
        for entry in &cfg.dns_hijack {
            let trimmed = entry.trim();
            if !trimmed.is_empty()
                && !options
                    .dns_hijack
                    .iter()
                    .any(|existing| existing == trimmed)
            {
                options.dns_hijack.push(trimmed.to_string());
            }
        }
    }
    let congestion = congestion_of(tun.congestion_controller.as_deref().unwrap_or_default());
    Ok((options, congestion))
}

#[cfg(any(unix, test))]
fn parse_dns_hijack(server: &str) -> Option<std::net::SocketAddr> {
    if let Ok(socket) = server.parse::<std::net::SocketAddr>() {
        return Some(socket);
    }
    server
        .parse::<std::net::IpAddr>()
        .ok()
        .map(|ip| std::net::SocketAddr::new(ip, 53))
}

#[cfg(unix)]
pub(crate) fn tether_options(
    mtu: u16,
    address: &[String],
    dns: &[String],
) -> Result<TunOptions, InheritedTunError> {
    let mut options = TunOptions {
        device: Some(TETHER_INBOUND_NAME.to_owned()),
        inbound_name: TETHER_INBOUND_NAME.to_owned(),
        mtu: if mtu == 0 {
            DEFAULT_TETHER_MTU
        } else {
            u32::from(mtu)
        },
        auto_route: false,
        ..TunOptions::default()
    };
    for addr in address.iter().map(|addr| addr.trim()) {
        if addr.is_empty() {
            continue;
        }
        let prefix =
            Prefix::parse(addr).ok_or_else(|| InheritedTunError::Address(addr.to_string()))?;
        if prefix.addr().is_ipv4() {
            options.inet4_address.push(prefix);
        } else {
            options.inet6_address.push(prefix);
        }
    }
    for server in dns.iter().map(|server| server.trim()) {
        if server.is_empty() {
            continue;
        }
        let socket =
            parse_dns_hijack(server).ok_or_else(|| InheritedTunError::Dns(server.to_string()))?;
        options.dns_hijack.push(socket.to_string());
    }
    Ok(options)
}

pub(crate) fn congestion_of(name: &str) -> Congestion {
    let (congestion, exact) = Congestion::parse(name);
    if !exact {
        tracing::warn!("[TUN] congestion controller {name} is not available, using CUBIC");
    }
    congestion
}

/// `listener.ReCreateTun` and the Android start share everything but the descriptor.
#[allow(
    clippy::too_many_arguments,
    reason = "internal TUN runner constructor wiring engine dependencies and per-slot flags"
)]
pub(crate) fn start_runner(
    tunnel: &Tunnel,
    sockets: &Arc<Sockets>,
    options: &TunOptions,
    source: DeviceSource,
    congestion: Congestion,
    exclusion: Option<Arc<dyn SelfExclusion>>,
    tasks: Tasks,
    block_quic: bool,
) -> Starting {
    let handler: Arc<dyn FlowHandler> = Arc::new(TunFlows {
        tunnel: tunnel.clone(),
        tasks: tasks.clone(),
        sockets: Arc::clone(sockets),
        device: device_set(
            options
                .inet4_address
                .iter()
                .chain(&options.inet6_address)
                .copied(),
        ),
        block_quic,
        icmp_limit: Arc::new(tokio::sync::Semaphore::new(64)),
    });
    TunRunner::start(
        options,
        source,
        TunDeps {
            sink: Arc::new(HandlerSink::new(
                handler,
                &options.inbound_name,
                tasks.clone(),
            )),
            dns: Some(Arc::new(TunnelDns(tunnel.clone()))),
            congestion,
            exclusion,
            tasks,
        },
    )
}

pub(crate) fn announce(runner: &TunRunner) {
    for note in runner.notes() {
        tracing::info!("[TUN] {note}");
    }
    tracing::info!("[TUN] Tun adapter listening at: {}", runner.device_name());
}

/// Why a TUN start a host asked for did not happen.
#[derive(Debug, thiserror::Error)]
pub enum TunStartError {
    #[error("TUN is unavailable: {0}")]
    Unavailable(String),
    #[cfg(unix)]
    #[error("the TUN device did not start: {0}")]
    Request(#[from] InheritedTunError),
    #[cfg(unix)]
    #[error("the TUN device did not start: {0}")]
    Start(#[from] StartError),
    #[error("applying the TUN change failed")]
    Failed(#[from] Failure),
}

/// What in an inherited device's settings cannot be used.
#[cfg(unix)]
#[derive(Debug, thiserror::Error)]
pub enum InheritedTunError {
    #[error("invalid tun address {0}")]
    Address(String),
    #[error("invalid tun dns {0}")]
    Dns(String),
}

/// A device the host opened and hands over, with how to run it.
#[cfg(unix)]
pub struct InheritedTun {
    pub mtu: Option<u32>,
    pub address: Vec<String>,
    pub dns: Vec<String>,
    pub congestion_controller: Option<String>,
    pub allow_quic: bool,
}

impl Engine {
    /// Android hands the core a descriptor; elsewhere the core opens a device by name.
    pub fn named_tun_supported(&self) -> bool {
        !self.is_android()
    }

    /// Turns TUN on with this device. The commit turns it off again if the device did not come
    /// up, whether or not the caller still waits.
    pub async fn start_named_tun(
        self: &Arc<Self>,
        device: Option<String>,
    ) -> Result<(), TunStartError> {
        let ticket = self.life_ticket()?;
        let (fault_tx, fault_rx) = tokio::sync::oneshot::channel();
        let engine = self.clone();
        let on_committed: crate::OnCommitted = Box::new(move |_| {
            let _ = fault_tx.send(engine.tun_fault());
        });
        let request = UpdateRequest {
            tun: Some(TunPatch {
                enable: true,
                device,
                auto_route: None,
            }),
            ..UpdateRequest::default()
        };
        self.update_with(ticket, Origin::Host, request, Some(on_committed))
            .await?;
        match fault_rx.await {
            Ok(Some(fault)) => Err(TunStartError::Unavailable(fault.message)),
            _ => Ok(()),
        }
    }

    /// Turns off the TUN device the core opened by name.
    pub async fn disable_tun(self: &Arc<Self>) -> Result<(), Failure> {
        self.update(UpdateRequest {
            tun: Some(TunPatch {
                enable: false,
                device: None,
                auto_route: None,
            }),
            ..UpdateRequest::default()
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(text: &str) -> IpCidr {
        let (addr, prefix) = text.split_once('/').unwrap();
        IpCidr {
            addr: addr.parse().unwrap(),
            prefix: prefix.parse().unwrap(),
        }
    }

    #[test]
    fn the_device_address_comes_from_the_fake_ip_range() {
        assert_eq!(
            inet4_of(Some(cidr("198.18.0.1/16"))),
            Prefix::parse("198.18.0.1/30")
        );
        assert_eq!(
            inet4_of(Some(cidr("28.0.0.1/8"))),
            Prefix::parse("28.0.0.1/30")
        );
        assert_eq!(inet4_of(None), Prefix::parse("198.18.0.1/30"));
    }

    #[test]
    fn the_v6_address_follows_the_ipv6_switch() {
        let config = TunConfig::default();
        assert_eq!(
            options_of(&config, None, true).inet6_address,
            Prefix::parse(DEFAULT_INET6).into_iter().collect::<Vec<_>>()
        );
        assert!(options_of(&config, None, false).inet6_address.is_empty());
    }

    #[test]
    fn an_unset_mtu_and_timeout_keep_the_defaults() {
        let options = options_of(&TunConfig::default(), None, true);
        assert_eq!(options.mtu, DEFAULT_MTU);
        assert_eq!(options.udp_timeout, TunOptions::default().udp_timeout);
        assert_eq!(options.device, None);
    }

    #[cfg(unix)]
    #[test]
    fn vpn_options_read_what_the_service_sends() {
        let tun = InheritedTun {
            mtu: Some(1480),
            address: vec!["172.19.0.1/30".into(), " fdfe:dcba:9876::1/126".into()],
            dns: vec!["172.19.0.2".into()],
            congestion_controller: Some("bbr".into()),
            allow_quic: true,
        };
        let (options, _) = vpn_options(&tun, None).unwrap();
        assert_eq!(options.mtu, 1480);
        assert_eq!(
            options.inet4_address,
            Prefix::parse("172.19.0.1/30")
                .into_iter()
                .collect::<Vec<_>>()
        );
        assert_eq!(options.inet6_address.len(), 1);
        assert_eq!(options.dns_hijack, vec!["172.19.0.2:53".to_string()]);
        assert!(!options.auto_route);
    }

    #[cfg(unix)]
    #[test]
    fn vpn_options_inherit_profile_tun_fields_and_merge_dns_hijack() {
        let tun = InheritedTun {
            mtu: Some(1500),
            address: vec!["172.19.0.1/30".into()],
            dns: vec!["172.19.0.2".into()],
            congestion_controller: Some("cubic".into()),
            allow_quic: false,
        };
        let applied = TunConfig {
            disable_icmp_forwarding: true,
            udp_timeout: 45,
            dns_hijack: vec![
                "172.19.0.2:53".into(),
                "any:53".into(),
                "tcp://172.19.0.2:53".into(),
                "  ".into(),
            ],
            ..TunConfig::default()
        };
        let (options, _) = vpn_options(&tun, Some(&applied)).unwrap();
        assert!(options.disable_icmp_forwarding);
        assert_eq!(options.udp_timeout, Duration::from_secs(45));
        assert_eq!(
            options.dns_hijack,
            vec![
                "172.19.0.2:53".to_string(),
                "any:53".to_string(),
                "tcp://172.19.0.2:53".to_string(),
            ]
        );
    }

    #[cfg(unix)]
    #[test]
    fn a_bad_vpn_request_is_refused() {
        let bad = |address: &str, dns: &str| {
            vpn_options(
                &InheritedTun {
                    mtu: None,
                    address: vec![address.into()],
                    dns: vec![dns.into()],
                    congestion_controller: None,
                    allow_quic: true,
                },
                None,
            )
            .is_err()
        };
        assert!(bad("nonsense", ""));
        assert!(bad("172.19.0.1/30", "nonsense"));
        assert!(!bad("172.19.0.1/30", "172.19.0.2"));
    }

    #[cfg(unix)]
    #[test]
    fn an_unset_or_zero_vpn_mtu_keeps_the_default() {
        for mtu in [None, Some(0)] {
            let tun = InheritedTun {
                mtu,
                address: Vec::new(),
                dns: Vec::new(),
                congestion_controller: None,
                allow_quic: true,
            };
            assert_eq!(vpn_options(&tun, None).unwrap().0.mtu, DEFAULT_MTU);
        }
    }

    #[test]
    fn device_set_agrees_with_linear_prefix_scan() {
        let probes: Vec<IpAddr> = [
            "0.0.0.0",
            "198.18.0.0",
            "198.18.0.1",
            "198.18.0.3",
            "198.18.0.4",
            "10.0.0.1",
            "::",
            "::1",
            "::ffff:198.18.0.1",
            "fdfe:dcba:9876::1",
            "fdfe:dcba:9876::3",
            "fdfe:dcba:9876::4",
        ]
        .into_iter()
        .map(|text| text.parse().unwrap())
        .collect();

        let cases: &[&[&str]] = &[
            &[],
            &["198.18.0.1/30", "fdfe:dcba:9876::1/126"],
            &["0.0.0.0/0", "::/0"],
            &["10.0.0.1/32", "fdfe:dcba:9876::1/128"],
            &["198.18.0.1/30", "198.18.0.1/32", "198.18.0.0/24"],
        ];

        for entries in cases {
            let list: Vec<Prefix> = entries
                .iter()
                .map(|text| Prefix::parse(text).unwrap())
                .collect();
            let set = device_set(list.iter().copied());
            for &ip in &probes {
                let linear = list.iter().any(|prefix| prefix.contains(ip));
                assert_eq!(set.contains(ip), linear, "case={entries:?} ip={ip}");
            }
        }
    }

    #[test]
    fn parse_dns_hijack_accepts_ip_and_socket_addr() {
        assert_eq!(
            parse_dns_hijack("0.0.0.0"),
            Some("0.0.0.0:53".parse().unwrap())
        );
        assert_eq!(
            parse_dns_hijack("0.0.0.0:53"),
            Some("0.0.0.0:53".parse().unwrap())
        );
        assert_eq!(
            parse_dns_hijack("10.129.0.1"),
            Some("10.129.0.1:53".parse().unwrap())
        );
        assert_eq!(
            parse_dns_hijack("10.129.0.1:5353"),
            Some("10.129.0.1:5353".parse().unwrap())
        );
        assert_eq!(parse_dns_hijack("::"), Some("[::]:53".parse().unwrap()));
        assert_eq!(
            parse_dns_hijack("[::]:53"),
            Some("[::]:53".parse().unwrap())
        );
        assert_eq!(parse_dns_hijack("nonsense"), None);
    }

    #[cfg(unix)]
    #[test]
    fn tether_options_set_inbound_name_mtu_and_dns_hijack() {
        let options = tether_options(
            1400,
            &["10.129.0.1/24".to_string()],
            &["0.0.0.0:53".to_string(), "10.129.0.1".to_string()],
        )
        .unwrap();
        assert_eq!(options.inbound_name, TETHER_INBOUND_NAME);
        assert_eq!(options.device.as_deref(), Some(TETHER_INBOUND_NAME));
        assert_eq!(options.mtu, 1400);
        assert!(!options.auto_route);
        assert_eq!(
            options.inet4_address,
            vec![Prefix::parse("10.129.0.1/24").unwrap()]
        );
        assert_eq!(
            options.dns_hijack,
            vec!["0.0.0.0:53".to_string(), "10.129.0.1:53".to_string()]
        );
        assert_eq!(tether_options(0, &[], &[]).unwrap().mtu, DEFAULT_TETHER_MTU);
        assert!(tether_options(1400, &["bad".to_string()], &[]).is_err());
        assert!(tether_options(1400, &[], &["bad".to_string()]).is_err());
    }

    #[test]
    fn should_drop_quic_blocks_only_quic_initial_on_443_and_853() {
        // RFC 9000 QUIC v1 Initial: Long Header + Fixed Bit (0xC0), version 1, DCID=8, SCID=0.
        let mut quic_v1 = vec![0xC3, 0x00, 0x00, 0x00, 0x01, 0x08];
        quic_v1.extend_from_slice(&[0xAA; 8]);
        quic_v1.push(0x00);
        quic_v1.extend_from_slice(&[0x00; 32]);

        // RFC 9369 QUIC v2 Initial: packet type 0b01 (0xD0..0xDF), version 0x6b3343cf.
        let mut quic_v2 = vec![0xD1, 0x6B, 0x33, 0x43, 0xCF, 0x04, 1, 2, 3, 4, 0x00];
        quic_v2.extend_from_slice(&[0x00; 20]);

        // IETF QUIC draft-29 Initial: 0xff00001d.
        let quic_draft = [0xC0, 0xFF, 0x00, 0x00, 0x1D, 0x00, 0x00, 0x00];

        // Non-QUIC UDP payloads on 443/853 that must NOT be dropped.
        let wireguard_init = [0x01, 0x00, 0x00, 0x00, 0x11, 0x22, 0x33, 0x44];
        let stun_binding = [0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42];
        let dtls_hello = [0x16, 0xFE, 0xFD, 0x00, 0x00, 0x00, 0x00, 0x00];
        let rtp_packet = [0x80, 0x60, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00];
        let quic_v1_handshake = [0xE0, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00];
        let quic_version_neg = [0xC0, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        let truncated_dcid = [0xC0, 0x00, 0x00, 0x00, 0x01, 0x14, 0x01];

        assert!(should_drop_quic(true, 443, &quic_v1));
        assert!(should_drop_quic(true, 853, &quic_v1));
        assert!(should_drop_quic(true, 443, &quic_v2));
        assert!(should_drop_quic(true, 853, &quic_v2));
        assert!(should_drop_quic(true, 443, &quic_draft));
        assert!(!should_drop_quic(true, 53, &quic_v1));
        assert!(!should_drop_quic(true, 8443, &quic_v1));
        assert!(!should_drop_quic(false, 443, &quic_v1));
        assert!(!should_drop_quic(false, 853, &quic_v1));

        for non_quic in [
            &wireguard_init[..],
            &stun_binding[..],
            &dtls_hello[..],
            &rtp_packet[..],
            &quic_v1_handshake[..],
            &quic_version_neg[..],
            &truncated_dcid[..],
            &[][..],
        ] {
            assert!(!should_drop_quic(true, 443, non_quic));
            assert!(!should_drop_quic(true, 853, non_quic));
        }
    }
}
