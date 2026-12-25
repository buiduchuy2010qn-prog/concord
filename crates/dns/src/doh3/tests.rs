use std::net::Ipv4Addr;
use std::time::Duration;

use concord_common::Initiator;
use h3::error::Code;
use hickory_proto::rr::RecordType;
use tokio::task::JoinHandle;

use super::*;
use crate::dialer::{Shared, Via};
use crate::msg;
use crate::tests::support::{H3Stream, Sink, answer_h3, answer_with, deps, quic_server_config, up};

type Server = h3::server::Connection<h3_quinn::Connection, Bytes>;

struct Held(http::Request<()>, H3Stream);

impl Held {
    async fn take(server: &mut Server) -> Self {
        let resolver = server.accept().await.unwrap().unwrap();
        let (request, stream) = resolver.resolve_request().await.unwrap();
        Held(request, stream)
    }

    async fn answer(mut self) {
        let handler = answer_with(Ipv4Addr::new(10, 0, 0, 11));
        answer_h3(&self.0, &mut self.1, &handler).await;
    }
}

fn listen() -> (quinn::Endpoint, Arc<Doh3Client>) {
    let addr = "127.0.0.1:0".parse().unwrap();
    let endpoint = quinn::Endpoint::server(quic_server_config(b"h3"), addr).unwrap();
    let port = endpoint.local_addr().unwrap().port();
    let connector = Connector::new(
        Arc::new(Shared::of(&deps(&Arc::new(Sink::default())))),
        Via::Direct,
        None,
    );
    let target = DohTarget {
        secure: true,
        host: "127.0.0.1".into(),
        port,
        path: "/dns-query".into(),
    };
    let upstream = up(&format!(
        "https://127.0.0.1:{port}/dns-query#skip-cert-verify=true"
    ));
    let client = Doh3Client::new(target, Arc::new(connector), &Params(&upstream)).unwrap();
    (endpoint, Arc::new(client))
}

async fn accept(endpoint: &quinn::Endpoint) -> Server {
    let accepted = tokio::time::timeout(Duration::from_secs(5), endpoint.accept());
    let conn = accepted.await.expect("no new connection").unwrap();
    h3::server::Connection::new(h3_quinn::Connection::new(conn.await.unwrap()))
        .await
        .unwrap()
}

fn ask(client: &Arc<Doh3Client>, name: &str) -> JoinHandle<io::Result<Message>> {
    let client = Arc::clone(client);
    let query = msg::build_query(name, RecordType::A).unwrap();
    tokio::spawn(async move { client.exchange(&query, Cx::new(Initiator::App)).await })
}

async fn go_away(server: &mut Server, client: &Doh3Client) {
    let current = client.session.get(|_| true, std::future::pending());
    let session = current.await.unwrap().value;
    server.shutdown(0).await.unwrap();
    tokio::time::timeout(Duration::from_secs(5), async {
        while session.takes_queries() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the connection still takes queries after a GOAWAY");
}

#[tokio::test]
async fn a_query_after_a_goaway_dials_anew_and_the_one_before_it_is_answered() {
    let (endpoint, client) = listen();
    let first = ask(&client, "first.test");
    let mut leaving = accept(&endpoint).await;
    let held = Held::take(&mut leaving).await;
    go_away(&mut leaving, &client).await;

    let second = ask(&client, "second.test");
    let mut fresh = accept(&endpoint).await;
    Held::take(&mut fresh).await.answer().await;
    second.await.unwrap().unwrap();

    held.answer().await;
    first.await.unwrap().unwrap();
}

#[tokio::test]
async fn a_query_refused_with_a_goaway_moves_and_leaves_the_others_their_connection() {
    let (endpoint, client) = listen();
    let first = ask(&client, "first.test");
    let mut leaving = accept(&endpoint).await;
    let held = Held::take(&mut leaving).await;
    let second = ask(&client, "second.test");
    let mut refused = Held::take(&mut leaving).await;
    go_away(&mut leaving, &client).await;

    refused.1.stop_stream(Code::H3_REQUEST_REJECTED);
    let mut fresh = accept(&endpoint).await;
    Held::take(&mut fresh).await.answer().await;
    second.await.unwrap().unwrap();

    held.answer().await;
    first.await.unwrap().unwrap();
}
