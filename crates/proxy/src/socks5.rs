use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::{
    Address, BoxStream, CoreError, DialCx, Initiator, IpVersion, Outbound, OutboundInfo,
    OutboundKind, PacketBuf, PacketSession,
};
use concord_config::proxy::{ProxyDef, Socks5Opts};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::addr_codec::SOCKS;
use crate::ctx::{BuildCtx, BuildError};
use crate::dgram::{Encoder, Opener, UdpRelay, Watch};
use crate::link::simple_link;
use crate::node::{Link, info_for};

const VERSION: u8 = 5;
const CMD_CONNECT: u8 = 1;
const CMD_UDP_ASSOCIATE: u8 = 3;
const AUTH_NONE: u8 = 0;
const AUTH_PASSWORD: u8 = 2;

fn fail(message: impl Into<String>) -> io::Error {
    io::Error::other(message.into())
}

pub(crate) async fn client_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    command: u8,
    target: &Address,
    user: Option<(&str, &str)>,
) -> io::Result<Address> {
    let methods: &[u8] = if user.is_some() {
        &[VERSION, 1, AUTH_PASSWORD]
    } else {
        &[VERSION, 1, AUTH_NONE]
    };
    io.write_all(methods).await?;
    io.flush().await?;
    let mut choice = [0u8; 2];
    io.read_exact(&mut choice).await?;
    if choice[0] != VERSION {
        return Err(fail("SOCKS version error"));
    }
    match (choice[1], user) {
        (AUTH_NONE, _) => {}
        (AUTH_PASSWORD, Some((name, pass))) => {
            let (name, pass) = (name.as_bytes(), pass.as_bytes());
            let name_len = u8::try_from(name.len()).map_err(|_| fail("username too long"))?;
            let pass_len = u8::try_from(pass.len()).map_err(|_| fail("password too long"))?;
            let mut auth = vec![1, name_len];
            auth.extend_from_slice(name);
            auth.push(pass_len);
            auth.extend_from_slice(pass);
            io.write_all(&auth).await?;
            io.flush().await?;
            let mut reply = [0u8; 2];
            io.read_exact(&mut reply).await?;
            if reply[1] != 0 {
                return Err(fail("SOCKS5 authentication failed"));
            }
        }
        _ => return Err(fail("SOCKS5 no acceptable authentication method")),
    }
    let mut request = vec![VERSION, command, 0];
    SOCKS.write(target, &mut request)?;
    io.write_all(&request).await?;
    io.flush().await?;
    let mut reply = [0u8; 3];
    io.read_exact(&mut reply).await?;
    if reply[0] != VERSION {
        return Err(fail("SOCKS version error"));
    }
    if reply[1] != 0 {
        return Err(CoreError::TargetRefused(format!(
            "SOCKS5 request failed, reply code {}",
            reply[1]
        ))
        .into());
    }
    SOCKS.read(io).await
}

struct Socks5 {
    info: OutboundInfo,
    link: Link,
    auth: Option<(String, String)>,
}

impl Socks5 {
    fn user(&self) -> Option<(&str, &str)> {
        self.auth.as_ref().map(|(u, p)| (u.as_str(), p.as_str()))
    }
}

#[async_trait]
impl Outbound for Socks5 {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let mut stream = self.link.open(cx).await?;
        client_handshake(&mut stream, CMD_CONNECT, dst, self.user()).await?;
        Ok(stream)
    }

    async fn associate(
        &self,
        cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        let mut control = self.link.open(cx).await?;
        let unspecified = Address::Socket(SocketAddr::new(Ipv4Addr::UNSPECIFIED.into(), 0));
        let bound = client_handshake(&mut control, CMD_UDP_ASSOCIATE, &unspecified, self.user())
            .await
            .map_err(|err| fail(format!("client handshake error: {err}")))?;
        let Address::Socket(mut relay) = bound else {
            return Err(fail("invalid UDP bind address"));
        };
        if relay.ip().is_unspecified() {
            relay.set_ip(self.server_ip(cx, control.peer_addr()).await?);
        }
        let watch = Watch::start(|close| {
            self.link.tasks().spawn(async move {
                let mut sink = [0u8; 256];
                while matches!(control.read(&mut sink).await, Ok(n) if n > 0) {}
                close();
            })
        });
        let session = UdpRelay::open(&self.link.egress, cx, relay, Socks5Udp, Some(watch)).await?;
        Ok(Arc::new(session))
    }
}

impl Socks5 {
    async fn server_ip(&self, cx: &DialCx<'_>, peer: Option<SocketAddr>) -> io::Result<IpAddr> {
        if let Some(peer) = peer.filter(|_| !self.link.egress.is_via()) {
            return Ok(peer.ip());
        }
        match &self.link.server {
            Address::Socket(addr) => Ok(addr.ip()),
            Address::Domain(host, _) => {
                let found = cx
                    .env
                    .resolver
                    .lookup(host, IpVersion::Ipv4Prefer, Initiator::Proxy)
                    .await?;
                found
                    .first(IpVersion::Ipv4Prefer)
                    .ok_or_else(|| concord_common::CoreError::IpNotFound(host.to_string()).into())
            }
        }
    }
}

struct Socks5Udp;

impl Encoder for Socks5Udp {
    fn headroom(&self) -> usize {
        3 + crate::addr_codec::MAX_ADDR_LEN
    }

    fn encode(&self, pkt: &mut PacketBuf, dst: &Address) -> io::Result<()> {
        write_udp_header(dst, pkt.prepend(3 + SOCKS.len(dst)))?;
        Ok(())
    }

    fn prefix(&self, dst: &Address, head: &mut [u8]) -> Option<io::Result<usize>> {
        Some(write_udp_header(dst, head))
    }
}

/// RSV, FRAG 0 and the destination (RFC 1928, section 7).
fn write_udp_header(dst: &Address, out: &mut [u8]) -> io::Result<usize> {
    let (reserved, address) = out
        .split_at_mut_checked(3)
        .ok_or_else(|| fail("short header"))?;
    reserved.fill(0);
    Ok(3 + SOCKS.write_into(dst, address)?)
}

impl Opener for Socks5Udp {
    fn open(&self, pkt: &mut PacketBuf) -> io::Result<Address> {
        let data = pkt.as_slice();
        if data.len() < 5 {
            return Err(fail("short socks5 udp packet"));
        }
        if data.get(2) != Some(&0) {
            return Err(fail("discarding fragmented payload"));
        }
        let (addr, used) = SOCKS
            .parse(data.get(3..).unwrap_or_default())?
            .ok_or_else(|| fail("short socks5 udp packet"))?;
        pkt.consume(3 + used);
        Ok(addr)
    }
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &Socks5Opts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    let mut tls = opts.tls.clone();
    if tls.server_name.is_empty() {
        tls.server_name.clone_from(&opts.server);
    }
    let link = simple_link(def, &opts.server, opts.port, &tls, ctx)?;
    let auth = (!opts.username.is_empty()).then(|| (opts.username.clone(), opts.password.clone()));
    Ok(Arc::new(Socks5 {
        info: info_for(
            def,
            OutboundKind::Socks5,
            &opts.server,
            opts.port,
            def.common.udp,
        ),
        link,
        auth,
    }))
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use tokio::io::duplex;

    use super::*;
    use crate::testing::{outbound, send_round, test_env};

    async fn fake_server(mut io: tokio::io::DuplexStream, expect_auth: bool) -> Vec<u8> {
        let mut head = [0u8; 2];
        io.read_exact(&mut head).await.unwrap();
        let mut methods = vec![0u8; usize::from(head[1])];
        io.read_exact(&mut methods).await.unwrap();
        if expect_auth {
            assert_eq!(methods, [2]);
            io.write_all(&[5, 2]).await.unwrap();
            let mut ver_len = [0u8; 2];
            io.read_exact(&mut ver_len).await.unwrap();
            let mut name = vec![0u8; usize::from(ver_len[1])];
            io.read_exact(&mut name).await.unwrap();
            let mut plen = [0u8; 1];
            io.read_exact(&mut plen).await.unwrap();
            let mut pass = vec![0u8; usize::from(plen[0])];
            io.read_exact(&mut pass).await.unwrap();
            assert_eq!((&name[..], &pass[..]), (&b"user"[..], &b"pw"[..]));
            io.write_all(&[1, 0]).await.unwrap();
        } else {
            assert_eq!(methods, [0]);
            io.write_all(&[5, 0]).await.unwrap();
        }
        let mut req = [0u8; 3];
        io.read_exact(&mut req).await.unwrap();
        let addr = SOCKS.read(&mut io).await.unwrap();
        io.write_all(&[5, 0, 0, 1, 10, 0, 0, 1, 0x1f, 0x90])
            .await
            .unwrap();
        assert_eq!(addr, Address::new("example.com", 443));
        req.to_vec()
    }

    #[tokio::test]
    async fn connect_without_auth() {
        let (mut near, far) = duplex(1024);
        let server = tokio::spawn(fake_server(far, false));
        let bound = client_handshake(
            &mut near,
            CMD_CONNECT,
            &Address::new("example.com", 443),
            None,
        )
        .await
        .unwrap();
        assert_eq!(bound, Address::new("10.0.0.1", 8080));
        assert_eq!(server.await.unwrap(), [5, 1, 0]);
    }

    #[tokio::test]
    async fn password_auth_succeeds_with_single_method_greeting_server() {
        let (mut near, mut far) = duplex(1024);
        let server = tokio::spawn(async move {
            let mut greeting = [0u8; 3];
            far.read_exact(&mut greeting).await.unwrap();
            far.write_all(&[VERSION, AUTH_PASSWORD]).await.unwrap();
            let mut ver_len = [0u8; 2];
            far.read_exact(&mut ver_len).await.unwrap();
            if ver_len[0] != 1 {
                far.write_all(&[1, 1]).await.unwrap();
                return false;
            }
            let mut name = vec![0u8; usize::from(ver_len[1])];
            far.read_exact(&mut name).await.unwrap();
            let mut plen = [0u8; 1];
            far.read_exact(&mut plen).await.unwrap();
            let mut pass = vec![0u8; usize::from(plen[0])];
            far.read_exact(&mut pass).await.unwrap();
            if name != b"user" || pass != b"pw" {
                far.write_all(&[1, 1]).await.unwrap();
                return false;
            }
            far.write_all(&[1, 0]).await.unwrap();
            let mut req = [0u8; 3];
            far.read_exact(&mut req).await.unwrap();
            let addr = SOCKS.read(&mut far).await.unwrap();
            far.write_all(&[VERSION, 0, 0, 1, 10, 0, 0, 1, 0x1f, 0x90])
                .await
                .unwrap();
            assert_eq!(greeting, [VERSION, 1, AUTH_PASSWORD]);
            assert_eq!(req, [VERSION, CMD_CONNECT, 0]);
            assert_eq!(addr, Address::new("example.com", 443));
            true
        });
        let bound = client_handshake(
            &mut near,
            CMD_CONNECT,
            &Address::new("example.com", 443),
            Some(("user", "pw")),
        )
        .await
        .unwrap();
        assert_eq!(bound, Address::new("10.0.0.1", 8080));
        assert!(server.await.unwrap());
    }

    #[tokio::test]
    async fn connect_with_password_auth() {
        let (mut near, far) = duplex(1024);
        let server = tokio::spawn(fake_server(far, true));
        client_handshake(
            &mut near,
            CMD_CONNECT,
            &Address::new("example.com", 443),
            Some(("user", "pw")),
        )
        .await
        .unwrap();
        server.await.unwrap();
    }

    #[tokio::test]
    async fn a_failed_reply_is_an_error() {
        let (mut near, mut far) = duplex(1024);
        tokio::spawn(async move {
            let mut buf = [0u8; 64];
            let _ = far.read(&mut buf).await;
            far.write_all(&[5, 0]).await.unwrap();
            let _ = far.read(&mut buf).await;
            far.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0])
                .await
                .unwrap();
        });
        let err = client_handshake(&mut near, CMD_CONNECT, &Address::new("a.test", 1), None)
            .await
            .unwrap_err();
        assert!(err.to_string().contains("reply code 5"));
        assert_eq!(err.to_string(), "SOCKS5 request failed, reply code 5");
        assert_eq!(err.kind(), io::ErrorKind::Other);
        assert!(matches!(
            CoreError::of(&err),
            Some(CoreError::TargetRefused(_))
        ));
    }

    /// Answers one UDP ASSOCIATE with `relay`, then keeps the control connection open.
    async fn associate_once(listener: tokio::net::TcpListener, relay: SocketAddr) {
        let (mut control, _) = listener.accept().await.unwrap();
        let mut greeting = [0u8; 3];
        control.read_exact(&mut greeting).await.unwrap();
        control.write_all(&[5, 0]).await.unwrap();
        let mut request = [0u8; 10];
        control.read_exact(&mut request).await.unwrap();
        let port = relay.port().to_be_bytes();
        let reply = [5, 0, 0, 1, 127, 0, 0, 1, port[0], port[1]];
        control.write_all(&reply).await.unwrap();
        let _ = control.read(&mut request).await;
    }

    /// A session through a SOCKS5 server whose relay is `relay`.
    #[allow(clippy::disallowed_methods, reason = "a loopback listener")]
    async fn session_to(relay: &tokio::net::UdpSocket) -> Arc<dyn PacketSession> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(associate_once(listener, relay.local_addr().unwrap()));
        let outbound = outbound(&serde_json::json!({
            "name": "s", "type": "socks5", "server": "127.0.0.1", "port": port, "udp": true,
        }));
        let env = test_env();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        outbound
            .associate(&cx, &Address::new("203.0.113.9", 53))
            .await
            .unwrap()
    }

    fn round() -> Vec<Vec<u8>> {
        (0..8u8).map(|i| vec![i; 100]).collect()
    }

    fn framed(payload: &[u8]) -> Vec<u8> {
        let mut wire = vec![0, 0, 0, 1, 203, 0, 113, 9, 0, 53];
        wire.extend_from_slice(payload);
        wire
    }

    #[tokio::test]
    #[allow(clippy::disallowed_methods, reason = "a loopback relay")]
    async fn a_round_of_datagrams_reaches_the_relay_framed_for_its_destination() {
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            let session = session_to(&relay).await;
            let payloads = round();

            let sends = send_round(&*session, &payloads, "203.0.113.9:53".parse().unwrap()).await;

            let batched = concord_platform::UdpBatch::SENDS;
            assert_eq!(sends, if batched { 1 } else { payloads.len() });
            let mut got = [0u8; 2048];
            for payload in &payloads {
                let n = relay.recv(&mut got).await.unwrap();
                assert_eq!(got[..n], framed(payload));
            }
        })
        .await
        .expect("timed out");
    }

    /// A receiver that takes coalesced datagrams reads a segmented send as one.
    #[cfg(target_os = "linux")]
    #[tokio::test]
    #[allow(clippy::disallowed_methods, reason = "a loopback relay")]
    async fn a_round_to_the_relay_leaves_in_one_segmented_send() {
        use quinn::udp::{RecvMeta, UdpSocketState};

        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let state = UdpSocketState::new((&relay).into()).unwrap();
        tokio::time::timeout(Duration::from_secs(10), async {
            let session = session_to(&relay).await;
            let payloads = round();

            send_round(&*session, &payloads, "203.0.113.9:53".parse().unwrap()).await;

            let mut got = [0u8; 65_536];
            let mut meta = [RecvMeta::default()];
            loop {
                relay.readable().await.unwrap();
                let mut bufs = [io::IoSliceMut::new(&mut got)];
                let read = relay.try_io(tokio::io::Interest::READABLE, || {
                    state.recv((&relay).into(), &mut bufs, &mut meta)
                });
                match read {
                    Ok(_) => break,
                    Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                    Err(err) => panic!("{err}"),
                }
            }
            let wire: Vec<u8> = payloads.iter().flat_map(|p| framed(p)).collect();
            assert_eq!(meta[0].stride, framed(&payloads[0]).len());
            assert_eq!(got[..meta[0].len], wire);
        })
        .await
        .expect("timed out");
    }

    #[test]
    fn the_header_written_beside_a_payload_is_the_one_encode_puts_before_it() {
        for dst in [
            Address::new("203.0.113.9", 53),
            Address::new("2001:db8::9", 443),
            Address::new("example.com", 80),
        ] {
            let mut whole = PacketBuf::from_slice(b"payload");
            Socks5Udp.encode(&mut whole, &dst).unwrap();
            let mut head = [0xff; 64];
            let len = Socks5Udp.prefix(&dst, &mut head).unwrap().unwrap();
            assert_eq!([&head[..len], b"payload"].concat(), whole.as_slice());
        }
    }

    #[test]
    fn udp_packets_carry_the_destination() {
        let codec = Socks5Udp;
        let mut pkt = PacketBuf::with_headroom(codec.headroom());
        pkt.extend_from_slice(b"data");
        codec
            .encode(&mut pkt, &Address::new("1.2.3.4", 53))
            .unwrap();
        assert_eq!(
            pkt.as_slice(),
            [0, 0, 0, 1, 1, 2, 3, 4, 0, 53, b'd', b'a', b't', b'a']
        );
        let from = codec.open(&mut pkt).unwrap();
        assert_eq!(from, Address::new("1.2.3.4", 53));
        assert_eq!(pkt.as_slice(), b"data");
        let mut frag = PacketBuf::from_slice(&[0, 0, 1, 1, 1, 2, 3, 4, 0, 53, 1]);
        assert!(codec.open(&mut frag).is_err());
    }

    #[test]
    fn the_largest_datagram_to_a_255_byte_domain_keeps_its_payload() {
        let codec = Socks5Udp;
        let host = "a".repeat(255);
        let payload: Vec<u8> = (0..65_507u32).map(|i| i.to_le_bytes()[0]).collect();
        let mut pkt = PacketBuf::take();
        pkt.extend_from_slice(&payload);
        let in_place = pkt.as_slice().as_ptr();
        codec.encode(&mut pkt, &Address::new(&host, 53)).unwrap();
        let header = 3 + 1 + 1 + 255 + 2;
        assert_eq!(pkt.len(), header + payload.len());
        assert_eq!(pkt.as_slice()[header..].as_ptr(), in_place);
        assert_eq!(codec.open(&mut pkt).unwrap(), Address::new(&host, 53));
        assert_eq!(pkt.as_slice(), payload);
    }

    #[tokio::test]
    async fn client_handshake_completes_over_gun_with_backpressured_h2_window() {
        use std::time::Duration;

        use crate::testing::{gun_window4_client, read_gun_message, send_gun_message};

        // Every SOCKS5 handshake frame exceeds the 4-byte H2 initial stream window, forcing
        // gun's Outgoing buffer to retain the tail until the caller flushes before reading.
        tokio::time::timeout(Duration::from_secs(10), async {
            let gun = gun_window4_client(|mut body, mut send| {
                Box::pin(async move {
                    let mut buf = Vec::new();
                    let Some(first) = read_gun_message(&mut body, &mut buf).await else {
                        return;
                    };
                    assert_eq!(first, [5, 1, 2]);
                    send_gun_message(&mut send, &[5, 2]);

                    let Some(auth) = read_gun_message(&mut body, &mut buf).await else {
                        return;
                    };
                    assert_eq!(
                        auth,
                        [1, 4, b'u', b's', b'e', b'r', 4, b'p', b'a', b's', b's']
                    );
                    send_gun_message(&mut send, &[1, 0]);

                    let Some(req) = read_gun_message(&mut body, &mut buf).await else {
                        return;
                    };
                    assert_eq!(req[..4], [5, 1, 0, 3]);
                    send_gun_message(&mut send, &[5, 0, 0, 1, 127, 0, 0, 1, 0x1f, 0x90]);
                    let _ = send.send_data(bytes::Bytes::new(), true);
                })
            })
            .await;

            let mut stream = gun.dial(&Default::default()).await.unwrap();
            let bound = client_handshake(
                &mut stream,
                CMD_CONNECT,
                &Address::new("a.test", 80),
                Some(("user", "pass")),
            )
            .await
            .unwrap();
            assert_eq!(bound, Address::new("127.0.0.1", 8080));
        })
        .await
        .expect("socks5 handshake over gun timed out");
    }

    #[tokio::test]
    #[allow(clippy::disallowed_methods, reason = "loopback SOCKS5 relay test")]
    async fn control_eof_wakes_a_parked_udp_receiver() {
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let relay_addr = relay.local_addr().unwrap();
        let (drop_tx, drop_rx) = tokio::sync::oneshot::channel::<()>();
        tokio::spawn(async move {
            let (mut control, _) = listener.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            control.read_exact(&mut greeting).await.unwrap();
            control.write_all(&[5, 0]).await.unwrap();
            let mut request = [0u8; 10];
            control.read_exact(&mut request).await.unwrap();
            let relay_port = relay_addr.port().to_be_bytes();
            let reply = [5, 0, 0, 1, 127, 0, 0, 1, relay_port[0], relay_port[1]];
            control.write_all(&reply).await.unwrap();
            let _ = drop_rx.await;
            drop(control);
        });

        let node = outbound(&serde_json::json!({
            "name": "s", "type": "socks5", "server": "127.0.0.1", "port": port, "udp": true,
        }));
        let env = test_env();
        let cx = DialCx::new(&env, Initiator::Direct, None);
        let session = node
            .associate(&cx, &Address::new("203.0.113.9", 53))
            .await
            .unwrap();

        let (result, ()) = tokio::time::timeout(Duration::from_secs(2), async {
            tokio::join!(biased; concord_common::recv_packet(&*session), async {
                drop_tx.send(()).unwrap();
            })
        })
        .await
        .expect("UDP receiver stayed parked after SOCKS5 control EOF");
        assert_eq!(result.err().unwrap().kind(), io::ErrorKind::BrokenPipe);
    }
}
