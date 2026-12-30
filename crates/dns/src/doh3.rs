use std::io;
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::{Buf, Bytes};
use concord_common::sync::lock;
use concord_quic::TrackedRuntime;
use hickory_proto::op::Message;
use quinn::crypto::rustls::QuicClientConfig;

use crate::client::{Client, ClientRef, Params, by_deadline, checked_with_id, decode, encode};
use crate::dialer::{Connector, Cx};
use crate::doh::DohTarget;
use crate::dot::tls_options;
use crate::msg::MAX_MESSAGE_BYTES;
use crate::shared_dial::SharedDial;

const ALPN: &str = "h3";

type Requests = h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>;

struct Session {
    _endpoint: quinn::Endpoint,
    conn: quinn::Connection,
    requests: Requests,
}

impl Drop for Session {
    fn drop(&mut self) {
        self.conn.close(0u32.into(), b"");
    }
}

impl Session {
    fn takes_queries(&self) -> bool {
        self.conn.close_reason().is_none() && !self.requests.peer_going_away()
    }
}

/// `https://` over HTTP/3.
pub(crate) struct Doh3Client {
    target: DohTarget,
    connector: Arc<Connector>,
    config: quinn::ClientConfig,
    session: SharedDial<Session>,
}

impl Doh3Client {
    pub(crate) fn new(
        target: DohTarget,
        connector: Arc<Connector>,
        params: &Params<'_>,
    ) -> io::Result<Self> {
        let tls = concord_tls::quic_client_config(
            &tls_options(params),
            Arc::clone(&connector.shared().trust),
            &[ALPN],
        )
        .map_err(io::Error::other)?;
        let crypto = QuicClientConfig::try_from(tls).map_err(io::Error::other)?;
        Ok(Doh3Client {
            target,
            connector,
            config: quinn::ClientConfig::new(Arc::new(crypto)),
            session: SharedDial::new(),
        })
    }

    async fn dial(&self, cx: Cx) -> io::Result<Session> {
        let (socket, peer) = self
            .connector
            .quic_socket(&self.target.host, self.target.port, cx)
            .await?;
        let mut endpoint = quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            socket,
            Arc::new(TrackedRuntime(self.connector.tasks().clone())),
        )?;
        endpoint.set_default_client_config(self.config.clone());
        let conn = endpoint
            .connect(peer, self.target.host.trim_matches(['[', ']']))
            .map_err(io::Error::other)?
            .await
            .map_err(io::Error::other)?;
        let (mut driver, requests) = h3::client::new(h3_quinn::Connection::new(conn.clone()))
            .await
            .map_err(io::Error::other)?;
        self.connector.tasks().spawn(async move {
            let _ = driver.wait_idle().await;
        });
        Ok(Session {
            _endpoint: endpoint,
            conn,
            requests,
        })
    }

    async fn round_trip(&self, mut requests: Requests, query: &[u8]) -> io::Result<Message> {
        let request = self.target.request(query, true)?.map(|_| ());
        let mut stream = requests
            .send_request(request)
            .await
            .map_err(io::Error::other)?;
        // A server may stop reading the request once it has answered (RFC 9114 section 4.1).
        let _ = stream.finish().await;
        let response = stream.recv_response().await.map_err(io::Error::other)?;
        let mut body = Vec::new();
        while let Some(chunk) = stream.recv_data().await.map_err(io::Error::other)? {
            append_buf(&mut body, chunk)?;
        }
        if response.status() != http::StatusCode::OK {
            return Err(io::Error::other(format!(
                "expected status 200, got {} from {}",
                response.status().as_u16(),
                self.address()
            )));
        }
        decode(&body)
    }
}

#[async_trait]
impl Client for Doh3Client {
    async fn exchange(&self, req: &Message, cx: Cx) -> io::Result<Message> {
        let original = req.metadata.id;
        let mut query = req.clone();
        query.metadata.id = 0;
        let bytes = encode(&query)?;
        let mut resp = by_deadline(
            cx,
            self.session.exchange(
                Session::takes_queries,
                || self.dial(cx),
                async |session| {
                    let answer = self.round_trip(session.requests.clone(), &bytes).await?;
                    checked_with_id(&query, answer)
                },
                retire,
            ),
        )
        .await?;
        resp.metadata.id = original;
        Ok(resp)
    }

    fn address(&self) -> String {
        self.target.origin()
    }

    fn reset(&self) {
        close(self.session.reset());
    }
}

fn append_buf(body: &mut Vec<u8>, mut chunk: impl Buf) -> io::Result<()> {
    let remaining = chunk.remaining();
    if body.len().saturating_add(remaining) > MAX_MESSAGE_BYTES {
        return Err(io::Error::other("DoH3 response body too large"));
    }
    body.extend_from_slice(&chunk.copy_to_bytes(remaining));
    Ok(())
}

fn close(session: Option<Arc<Session>>) {
    if let Some(session) = session {
        session.conn.close(0u32.into(), b"");
    }
}

/// A server that is going away still answers the queries it took (RFC 9114 section 5.2), and
/// the last of them to let go of the session closes it.
fn retire(session: Option<Arc<Session>>) {
    close(session.filter(|session| !session.requests.peer_going_away()));
}

/// `prefer-h3`: the first answer decides, as mihomo's probe of QUIC against TLS does.
/// A failure or the query's deadline clears the cached choice so the next query probes
/// again. An HTTP/3 error also falls back to HTTP/2 while the deadline allows.
pub(crate) struct PreferH3Client {
    h3: ClientRef,
    h2: ClientRef,
    choice: Mutex<Arc<Option<Choice>>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Choice {
    H3,
    H2,
}

impl PreferH3Client {
    pub(crate) fn new(h3: ClientRef, h2: ClientRef) -> Self {
        PreferH3Client {
            h3,
            h2,
            choice: Mutex::new(Arc::new(None)),
        }
    }

    fn replace_choice(&self, observed: &Arc<Option<Choice>>, next: Option<Choice>) {
        let mut current = lock(&self.choice);
        if Arc::ptr_eq(&current, observed) {
            *current = Arc::new(next);
        }
    }
}

#[async_trait]
impl Client for PreferH3Client {
    async fn exchange(&self, req: &Message, cx: Cx) -> io::Result<Message> {
        let observed = lock(&self.choice).clone();
        if let Some(chosen) = *observed {
            let client = match chosen {
                Choice::H2 => &self.h2,
                Choice::H3 => &self.h3,
            };
            let reply = client.exchange(req, cx).await;
            if let Err(err) = &reply {
                self.replace_choice(&observed, None);
                if chosen == Choice::H3 && tokio::time::Instant::now() < cx.deadline {
                    tracing::debug!("{} fell back to HTTP/2 after {err}", self.h3.address());
                    return self.h2.exchange(req, cx).await;
                }
            }
            return reply;
        }

        let h3 = self.h3.exchange(req, cx);
        let h2 = self.h2.exchange(req, cx);
        tokio::pin!(h3, h2);
        let (choice, reply) = tokio::select! {
            first = &mut h3 => match first {
                Ok(reply) => (Choice::H3, reply),
                Err(_) => (Choice::H2, h2.await?),
            },
            first = &mut h2 => match first {
                Ok(reply) => (Choice::H2, reply),
                Err(_) => (Choice::H3, h3.await?),
            },
        };
        self.replace_choice(&observed, Some(choice));
        Ok(reply)
    }

    fn address(&self) -> String {
        self.h2.address()
    }

    fn reset(&self) {
        let mut choice = lock(&self.choice);
        self.h3.reset();
        self.h2.reset();
        *choice = Arc::new(None);
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod buf_tests {
    use bytes::{Buf, Bytes};

    use super::*;

    #[test]
    fn append_buf_drains_all_segments_of_a_chained_buffer() {
        let chained = Bytes::from_static(b"hello ")
            .chain(Bytes::from_static(b"multi-"))
            .chain(Bytes::from_static(b"chunk"));
        assert_eq!(chained.chunk(), b"hello ");
        assert_eq!(chained.remaining(), 17);

        let mut body = Vec::new();
        append_buf(&mut body, chained).unwrap();
        assert_eq!(body, b"hello multi-chunk");
    }

    #[test]
    fn append_buf_rejects_bodies_over_max_message_bytes() {
        let mut body = vec![0u8; MAX_MESSAGE_BYTES];
        let err = append_buf(&mut body, Bytes::from_static(b"x")).unwrap_err();
        assert!(err.to_string().contains("too large"), "{err}");
    }
}
