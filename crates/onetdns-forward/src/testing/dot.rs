//! A fake DoT upstream.

use std::net::{Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use onetdns_proto::Message;
use onetdns_tls::{
    server_handshake, signer_from_pkcs8_der, ServerConfig, ServerResumption, TlsConnection,
    TlsError, TrustStore,
};

use super::answer_for;

/// What the upstream does with the queries on a connection.
#[derive(Clone, Copy)]
#[cfg_attr(not(unix), allow(dead_code))]
pub(crate) enum Script {
    /// Answers each query as it comes.
    Each,
    /// Waits for this many queries, then answers them last first.
    Reversed(usize),
    /// Answers the first query and no other, though it goes on reading.
    FirstOnly,
}

pub(crate) struct DotUpstream {
    pub(crate) addr: SocketAddr,
    /// Trusts only the upstream's certificate, which is for dns.test.
    pub(crate) trust: Arc<TrustStore>,
    /// Connections accepted.
    pub(crate) accepts: Arc<AtomicUsize>,
    /// Handshakes the upstream signed; a resumed one is not signed.
    pub(crate) signatures: Arc<AtomicUsize>,
}

/// Answers each question with an A record of `ip`, as `script` says.
pub(crate) fn dot_upstream(ip: Ipv4Addr, script: Script) -> DotUpstream {
    let ck = rcgen::generate_simple_self_signed(vec!["dns.test".to_string()]).unwrap();
    let cert_der = ck.cert.der().to_vec();
    let trust = Arc::new(TrustStore::from_ders([cert_der.as_slice()]));
    let (sign_scheme, sign) = signer_from_pkcs8_der(&ck.key_pair.serialize_der()).unwrap();
    let signatures = Arc::new(AtomicUsize::new(0));
    let signed = signatures.clone();
    let config = Arc::new(ServerConfig {
        cert_chain: vec![cert_der],
        sign_scheme,
        sign: Arc::new(move |content: &[u8]| {
            signed.fetch_add(1, Ordering::Relaxed);
            sign(content)
        }),
        alpn: vec![b"dot".to_vec()],
        client_ca: None,
        resumption: Some(ServerResumption::secure_default()),
        key_exchange: Default::default(),
    });
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepted = accepts.clone();
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            accepted.fetch_add(1, Ordering::Relaxed);
            let config = config.clone();
            std::thread::spawn(move || {
                if let Ok(mut conn) = server_handshake(&mut stream, &config) {
                    serve(&mut conn, &mut stream, ip, script);
                }
            });
        }
    });
    DotUpstream {
        addr,
        trust,
        accepts,
        signatures,
    }
}

/// Answers the queries on one connection until the client closes it.
fn serve(conn: &mut TlsConnection, stream: &mut TcpStream, ip: Ipv4Addr, script: Script) {
    let mut received = Vec::new();
    let mut held = Vec::new();
    let mut answered = 0;
    while let Some(query) = read_message(conn, stream, &mut received) {
        let Ok(query) = Message::parse(&query) else {
            return;
        };
        let answer = answer_for(&query, ip);
        match script {
            Script::Each => held.push(answer),
            Script::Reversed(count) => {
                held.insert(0, answer);
                if held.len() < count {
                    continue;
                }
            }
            Script::FirstOnly if answered == 0 => held.push(answer),
            Script::FirstOnly => continue,
        }
        for answer in held.drain(..) {
            if write_message(conn, stream, &answer).is_err() {
                return;
            }
            answered += 1;
        }
    }
}

/// The next length-prefixed message; None once the connection ends.
fn read_message(
    conn: &mut TlsConnection,
    stream: &mut TcpStream,
    received: &mut Vec<u8>,
) -> Option<Vec<u8>> {
    let len = take(conn, stream, received, 2)?;
    take(
        conn,
        stream,
        received,
        usize::from(u16::from_be_bytes([len[0], len[1]])),
    )
}

fn take(
    conn: &mut TlsConnection,
    stream: &mut TcpStream,
    received: &mut Vec<u8>,
    n: usize,
) -> Option<Vec<u8>> {
    while received.len() < n {
        match conn.read_app(stream) {
            Ok(data) if !data.is_empty() => received.extend_from_slice(&data),
            _ => return None,
        }
    }
    Some(received.drain(..n).collect())
}

fn write_message(
    conn: &mut TlsConnection,
    stream: &mut TcpStream,
    message: &Message,
) -> Result<(), TlsError> {
    let wire = message.try_encode().unwrap();
    let mut framed = u16::try_from(wire.len()).unwrap().to_be_bytes().to_vec();
    framed.extend_from_slice(&wire);
    conn.write_app(stream, &framed)
}
