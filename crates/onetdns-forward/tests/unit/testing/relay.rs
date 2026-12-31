use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use onetdns_core::poll::Poller;
use onetdns_http2::{AppResponse, HttpReply, Oblivious, ObliviousMedia, TestServer};
use onetdns_tls::{server_handshake, ServerResumption, TlsStream, TrustStore};

use super::reactor::run;
use super::tls::server_config;
use crate::reactor::{
    Completion, ForwardReactor, RelayError, RelayRequest, RelayServer, Relayed, Submit,
};

pub(crate) const LIMIT: Duration = Duration::from_secs(5);

pub(crate) struct Target {
    pub(crate) addr: SocketAddr,
    pub(crate) trust: Arc<TrustStore>,
    pub(crate) connections: Arc<AtomicUsize>,
    pub(crate) requests: Arc<AtomicUsize>,
    pub(crate) resumed: Arc<AtomicUsize>,
}

pub(crate) fn target(
    answer: impl Fn(usize, &[u8], &TcpStream) -> AppResponse<'static> + Send + Sync + 'static,
) -> Target {
    let (tls, trust) = server_config(b"h2");
    let tls = tls.with_resumption(ServerResumption::secure_default());
    let (tls, answer) = (Arc::new(tls), Arc::new(answer));
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let target = Target {
        addr: listener.local_addr().unwrap(),
        trust,
        connections: Arc::default(),
        requests: Arc::default(),
        resumed: Arc::default(),
    };
    let (connections, requests) = (target.connections.clone(), target.requests.clone());
    let resumed = target.resumed.clone();
    thread::spawn(move || {
        for tcp in listener.incoming() {
            let Ok(mut tcp) = tcp else { continue };
            connections.fetch_add(1, Ordering::Relaxed);
            let (tls, answer, requests) = (tls.clone(), answer.clone(), requests.clone());
            let resumed = resumed.clone();
            thread::spawn(move || {
                let socket = tcp.try_clone().unwrap();
                let Ok(conn) = server_handshake(&mut tcp, tls) else {
                    return;
                };
                resumed.fetch_add(conn.is_resumed().into(), Ordering::Relaxed);
                let before = AtomicUsize::new(0);
                let _ = TestServer::new("/", |_, _| Err("404"))
                    .oblivious_by(&|request| {
                        let message = match request {
                            Oblivious::Odoh(message) => message,
                            Oblivious::OhttpRelayed { message, .. } => message,
                            other => unreachable!("{other:?}"),
                        };
                        requests.fetch_add(1, Ordering::Relaxed);
                        answer(before.fetch_add(1, Ordering::Relaxed), message, &socket)
                    })
                    .h2(&mut TlsStream::new(conn, tcp));
            });
        }
    });
    target
}

pub(crate) fn reversed(media: ObliviousMedia, message: &[u8]) -> AppResponse<'static> {
    AppResponse::Http(HttpReply::sealed(
        media,
        message.iter().rev().copied().collect(),
    ))
}

impl Target {
    pub(crate) fn relays(&self, media: ObliviousMedia) -> Arc<RelayServer> {
        let path = match media {
            ObliviousMedia::Odoh => "/",
            ObliviousMedia::Ohttp => "/relay",
        };
        relays(media, path, &self.trust)
    }

    pub(crate) fn counts(&self) -> (usize, usize) {
        (
            self.connections.load(Ordering::Relaxed),
            self.requests.load(Ordering::Relaxed),
        )
    }
}

pub(crate) fn relays(
    media: ObliviousMedia,
    path: &str,
    trust: &Arc<TrustStore>,
) -> Arc<RelayServer> {
    Arc::new(RelayServer::new(
        "dns.test".into(),
        path.into(),
        media,
        trust.clone(),
    ))
}

impl RelayServer {
    pub(crate) fn ask(
        self: &Arc<Self>,
        addr: SocketAddr,
        message: &[u8],
        timeout: Duration,
    ) -> Result<Relayed, RelayError> {
        let poller = Poller::new().unwrap();
        let mut reactor = ForwardReactor::new(&poller);
        let request = Arc::new(RelayRequest {
            to: self.clone(),
            addr,
            message: message.to_vec(),
            timeout,
        });
        let submitted = reactor.relay(&request, 1, Instant::now());
        assert!(matches!(submitted, Submit::Accepted));
        match run(&poller, &mut reactor, 1, timeout + LIMIT).pop() {
            Some(Completion::Relayed(1, result)) => result,
            _ => panic!("릴레이가 끝나지 않았습니다"),
        }
    }
}
