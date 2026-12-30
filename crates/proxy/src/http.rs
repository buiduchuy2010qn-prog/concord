use std::io;
use std::sync::Arc;

use async_trait::async_trait;
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use bytes::{Bytes, BytesMut};
use concord_common::{
    Address, BoxStream, CoreError, DialCx, Outbound, OutboundInfo, OutboundKind, PacketSession,
    PeekedStream,
};
use concord_config::proxy::{HttpProxyOpts, ProxyDef};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use crate::ctx::{BuildCtx, BuildError};
use crate::link::simple_link;
use crate::node::{Link, info_for};

const MAX_HEAD: usize = 10 << 20;
const READ_CHUNK: usize = 4096;

fn fail(message: impl Into<String>) -> io::Error {
    io::Error::other(message.into())
}

fn has_crlf(text: &str) -> bool {
    text.bytes().any(|b| matches!(b, b'\r' | b'\n'))
}

fn validate_authority(authority: &str) -> io::Result<()> {
    if authority.is_empty()
        || authority
            .bytes()
            .any(|b| matches!(b, b'\r' | b'\n' | b'\0') || b.is_ascii_whitespace())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid HTTP CONNECT authority",
        ));
    }
    Ok(())
}

fn validate_header(key: &str, value: &str) -> io::Result<()> {
    if key.is_empty()
        || key
            .bytes()
            .any(|b| matches!(b, b'\r' | b'\n' | b':' | b' ' | b'\t') || b.is_ascii_control())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid HTTP header name",
        ));
    }
    if has_crlf(value) || value.bytes().any(|b| b == 0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid HTTP header value",
        ));
    }
    Ok(())
}

fn validate_credentials(user: &str, pass: &str) -> io::Result<()> {
    if has_crlf(user) || has_crlf(pass) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "HTTP proxy credentials must not contain CR or LF",
        ));
    }
    Ok(())
}

fn head_end(buf: &[u8], from: usize) -> Option<usize> {
    (from..buf.len())
        .filter(|&at| buf.get(at) == Some(&b'\n'))
        .map(|at| at + 1)
        .find(|&end| {
            let head = buf.get(..end).unwrap_or_default();
            head.ends_with(b"\r\n\r\n") || head.ends_with(b"\n\n")
        })
}

pub(crate) async fn connect_handshake<S: AsyncRead + AsyncWrite + Unpin>(
    io: &mut S,
    target: &Address,
    auth: Option<(&str, &str)>,
    extra: &[(String, String)],
) -> io::Result<Bytes> {
    let authority = target.to_string();
    validate_authority(&authority)?;
    for (key, value) in extra {
        validate_header(key, value)?;
    }
    if let Some((user, pass)) = auth {
        validate_credentials(user, pass)?;
    }
    let mut headers: Vec<(String, String)> = vec![
        ("Host".into(), authority.clone()),
        ("User-Agent".into(), "Go-http-client/1.1".into()),
        ("Proxy-Connection".into(), "Keep-Alive".into()),
    ];
    let mut set = |key: &str, value: String| match headers
        .iter_mut()
        .find(|(k, _)| k.eq_ignore_ascii_case(key))
    {
        Some(slot) => slot.1 = value,
        None => headers.push((key.to_string(), value)),
    };
    for (key, value) in extra {
        set(key, value.clone());
    }
    if let Some((user, pass)) = auth {
        let token = STANDARD.encode(format!("{user}:{pass}"));
        let value = format!("Basic {token}");
        match headers
            .iter_mut()
            .find(|(k, _)| k.eq_ignore_ascii_case("Proxy-Authorization"))
        {
            Some(slot) => *slot = ("Proxy-Authorization".into(), value),
            None => headers.push(("Proxy-Authorization".into(), value)),
        }
    }
    let mut request = format!("CONNECT {authority} HTTP/1.1\r\n");
    for (key, value) in &headers {
        request.push_str(key);
        request.push_str(": ");
        request.push_str(value);
        request.push_str("\r\n");
    }
    request.push_str("\r\n");
    io.write_all(request.as_bytes()).await?;
    io.flush().await?;

    let mut buf = BytesMut::with_capacity(READ_CHUNK);
    let mut scanned = 0;
    let end = loop {
        let window = buf.len().min(MAX_HEAD);
        if let Some(end) = head_end(buf.get(..window).unwrap_or_default(), scanned) {
            break end;
        }
        if window == MAX_HEAD {
            return Err(fail("http proxy response header too large"));
        }
        scanned = window;
        buf.reserve(READ_CHUNK);
        if io.read_buf(&mut buf).await? == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
    };
    let head = buf.split_to(end);
    let line = head[..]
        .split(|b| *b == b'\n')
        .next()
        .map(String::from_utf8_lossy)
        .unwrap_or_default();
    let mut parts = line.trim_end().splitn(3, ' ');
    let _version = parts.next();
    let code: u16 = parts
        .next()
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| fail("malformed HTTP response"))?;
    match code {
        200 => Ok(buf.freeze()),
        407 => Err(fail("HTTP need auth")),
        405 => Err(fail("CONNECT method not allowed by proxy")),
        500.. => Err(CoreError::TargetRefused(line.trim_end().to_string()).into()),
        other => Err(
            CoreError::TargetRefused(format!("can not connect remote err code: {other}")).into(),
        ),
    }
}

struct HttpProxy {
    info: OutboundInfo,
    link: Link,
    auth: Option<(String, String)>,
    headers: Vec<(String, String)>,
}

#[async_trait]
impl Outbound for HttpProxy {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(&self, cx: &DialCx<'_>, dst: &Address) -> io::Result<BoxStream> {
        let mut stream = self.link.open(cx).await?;
        let auth = self.auth.as_ref().map(|(u, p)| (u.as_str(), p.as_str()));
        let early = connect_handshake(&mut stream, dst, auth, &self.headers).await?;
        if early.is_empty() {
            return Ok(stream);
        }
        Ok(Box::new(PeekedStream::new(early, stream)))
    }

    async fn associate(
        &self,
        _cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        Err(CoreError::UdpUnsupported(self.info.name.to_string()).into())
    }
}

pub(crate) fn build(
    def: &ProxyDef,
    opts: &HttpProxyOpts,
    ctx: &BuildCtx,
) -> Result<Arc<dyn Outbound>, BuildError> {
    validate_credentials(&opts.username, &opts.password)
        .map_err(|err| BuildError::invalid(err.to_string()))?;
    for (key, value) in &opts.headers {
        validate_header(key, value).map_err(|err| BuildError::invalid(err.to_string()))?;
    }
    let link = simple_link(def, &opts.server, opts.port, &opts.tls, ctx)?;
    let auth = (!opts.username.is_empty()).then(|| (opts.username.clone(), opts.password.clone()));
    Ok(Arc::new(HttpProxy {
        info: info_for(def, OutboundKind::Http, &opts.server, opts.port, false),
        link,
        auth,
        headers: opts
            .headers
            .iter()
            .map(|(k, v)| (k.clone(), v.clone()))
            .collect(),
    }))
}

#[cfg(test)]
mod tests {
    use tokio::io::duplex;

    use super::*;

    async fn serve(status: &str) -> (tokio::io::DuplexStream, tokio::task::JoinHandle<String>) {
        let (near, mut far) = duplex(4096);
        let status = status.to_string();
        let task = tokio::spawn(async move {
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                far.read_exact(&mut byte).await.unwrap();
                head.push(byte[0]);
            }
            far.write_all(format!("HTTP/1.1 {status}\r\n\r\ntunnel").as_bytes())
                .await
                .unwrap();
            String::from_utf8(head).unwrap()
        });
        (near, task)
    }

    #[tokio::test]
    async fn connect_sends_auth_and_extra_headers() {
        let (mut near, task) = serve("200 Connection established").await;
        let extra = vec![
            ("X-Extra".to_string(), "1".to_string()),
            ("User-Agent".into(), "ua".into()),
        ];
        let early = connect_handshake(
            &mut near,
            &Address::new("example.com", 443),
            Some(("u", "p")),
            &extra,
        )
        .await
        .unwrap();
        let request = task.await.unwrap();
        assert!(request.starts_with("CONNECT example.com:443 HTTP/1.1\r\n"));
        assert!(request.contains("Host: example.com:443\r\n"));
        assert!(request.contains("User-Agent: ua\r\n"));
        assert!(request.contains("X-Extra: 1\r\n"));
        assert!(request.contains("Proxy-Authorization: Basic dTpw\r\n"));
        let mut tunnel = PeekedStream::new(early, near);
        let mut rest = [0u8; 6];
        tunnel.read_exact(&mut rest).await.unwrap();
        assert_eq!(&rest, b"tunnel");
    }

    #[tokio::test]
    async fn error_statuses_map_to_messages() {
        for (status, expect) in [
            ("407 Proxy Authentication Required", "HTTP need auth"),
            ("405 Method Not Allowed", "not allowed"),
            ("502 Bad Gateway", "502 Bad Gateway"),
            ("403 Forbidden", "err code: 403"),
        ] {
            let (mut near, _task) = serve(status).await;
            let err = connect_handshake(&mut near, &Address::new("a.test", 1), None, &[])
                .await
                .unwrap_err();
            assert!(err.to_string().contains(expect), "{status}: {err}");
        }
    }

    #[tokio::test]
    async fn only_the_targets_refusals_are_typed() {
        for (status, typed) in [
            ("407 Proxy Authentication Required", false),
            ("405 Method Not Allowed", false),
            ("502 Bad Gateway", true),
            ("403 Forbidden", true),
        ] {
            let (mut near, _task) = serve(status).await;
            let err = connect_handshake(&mut near, &Address::new("a.test", 1), None, &[])
                .await
                .unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::Other, "{status}");
            assert_eq!(
                matches!(CoreError::of(&err), Some(CoreError::TargetRefused(_))),
                typed,
                "{status}"
            );
        }
        let (mut near, _task) = serve("502 Bad Gateway").await;
        let err = connect_handshake(&mut near, &Address::new("a.test", 1), None, &[])
            .await
            .unwrap_err();
        assert_eq!(err.to_string(), "HTTP/1.1 502 Bad Gateway");
    }

    #[test]
    fn ipv6_targets_are_bracketed() {
        assert_eq!(Address::new("::1", 80).to_string(), "[::1]:80");
    }

    #[tokio::test]
    async fn connect_matches_headers_case_insensitively_and_allows_empty_password() {
        let (mut near, task) = serve("200 Connection established").await;
        let extra = vec![
            ("user-agent".to_string(), "custom-ua".to_string()),
            ("proxy-connection".to_string(), "close".to_string()),
            ("proxy-authorization".to_string(), "Basic stale".to_string()),
            ("x-tag".to_string(), "1".to_string()),
            ("X-Tag".to_string(), "2".to_string()),
        ];
        connect_handshake(
            &mut near,
            &Address::new("example.com", 443),
            Some(("alice", "")),
            &extra,
        )
        .await
        .unwrap();
        let request = task.await.unwrap();
        let lower = request.to_ascii_lowercase();
        assert_eq!(lower.matches("\r\nuser-agent:").count(), 1, "{request}");
        assert_eq!(
            lower.matches("\r\nproxy-connection:").count(),
            1,
            "{request}"
        );
        assert_eq!(
            lower.matches("\r\nproxy-authorization:").count(),
            1,
            "{request}"
        );
        assert_eq!(lower.matches("\r\nx-tag:").count(), 1, "{request}");
        assert!(request.contains("User-Agent: custom-ua\r\n"), "{request}");
        assert!(request.contains("Proxy-Connection: close\r\n"), "{request}");
        assert!(request.contains("x-tag: 2\r\n"), "{request}");
        assert!(
            request.contains("Proxy-Authorization: Basic YWxpY2U6\r\n"),
            "{request}"
        );
    }

    #[tokio::test]
    async fn connect_rejects_crlf_in_authority_headers_and_credentials() {
        let (mut near, _far) = duplex(1024);
        let bad_target = Address::new("example.com\r\nX-Injected: 1", 443);
        assert_eq!(
            connect_handshake(&mut near, &bad_target, None, &[])
                .await
                .unwrap_err()
                .kind(),
            io::ErrorKind::InvalidInput
        );
        for extra in [
            vec![("X-Bad\r\n".to_string(), "1".to_string())],
            vec![("X-Ok".to_string(), "1\r\nX-Evil: 2".to_string())],
        ] {
            assert_eq!(
                connect_handshake(&mut near, &Address::new("example.com", 443), None, &extra)
                    .await
                    .unwrap_err()
                    .kind(),
                io::ErrorKind::InvalidInput
            );
        }
        for auth in [("u\r\n", "p"), ("u", "p\n")] {
            assert_eq!(
                connect_handshake(
                    &mut near,
                    &Address::new("example.com", 443),
                    Some(auth),
                    &[],
                )
                .await
                .unwrap_err()
                .kind(),
                io::ErrorKind::InvalidInput
            );
        }
    }

    #[tokio::test]
    async fn build_allows_non_empty_username_with_empty_password_and_rejects_crlf() {
        use concord_config::proxy::ProxyKind;
        use concord_config::{Capabilities, ProxyParse, parse_proxy};
        use concord_tls::TrustStore;
        use serde_json::json;

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                stream.read_exact(&mut byte).await.unwrap();
                head.push(byte[0]);
            }
            stream
                .write_all(b"HTTP/1.1 200 Connection established\r\n\r\n")
                .await
                .unwrap();
            String::from_utf8(head).unwrap()
        });

        let raw = json!({
            "name": "hp",
            "type": "http",
            "server": "127.0.0.1",
            "port": port,
            "username": "alice",
            "password": "",
        });
        let ProxyParse::Ok(def) =
            parse_proxy(raw.as_object().unwrap(), &Capabilities::full()).unwrap()
        else {
            panic!("quarantined");
        };
        let ProxyKind::Http(opts) = &def.kind else {
            unreachable!()
        };
        let ctx = BuildCtx::new(
            TrustStore::new(b"", Vec::new()),
            crate::testing::test_tasks(),
        );
        let node = build(&def, opts, &ctx).unwrap();
        let env = crate::testing::test_env();
        let cx = DialCx::new(&env, concord_common::Initiator::Direct, None);
        let _stream = node
            .connect(&cx, &Address::new("example.com", 443))
            .await
            .unwrap();
        let request = server.await.unwrap();
        assert!(
            request.contains("Proxy-Authorization: Basic YWxpY2U6\r\n"),
            "{request}"
        );

        let mut bad_user = opts.clone();
        bad_user.username = "alice\r\n".into();
        assert!(build(&def, &bad_user, &ctx).is_err());

        let mut bad_header = opts.clone();
        bad_header
            .headers
            .insert("X-Test".into(), "ok\r\nEvil: 1".into());
        assert!(build(&def, &bad_header, &ctx).is_err());
    }
}
