use std::cell::Cell;
use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Shutdown, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::time::Duration;

use onetdns_http2::frame::{error_code, flags, frame_type, write_frame, FrameHeader};
use onetdns_http2::{DohAnswer, TestServer};
use onetdns_proto::Message;
use onetdns_tls::{
    server_handshake, Identity, ServerConfig, ServerResumption, TlsConnection, TlsError,
    TlsSession, TlsStream, TrustStore,
};

use super::{answer_for, read_padded};

pub(crate) struct TlsUpstream {
    pub(crate) addr: SocketAddr,
    pub(crate) trust: Arc<TrustStore>,
    pub(crate) accepts: Arc<AtomicUsize>,
    pub(crate) resumed: Arc<AtomicUsize>,
    pub(crate) over: Receiver<()>,
}

pub(crate) fn server_config(alpn: &[u8]) -> (ServerConfig, Arc<TrustStore>) {
    let ck = rcgen::generate_simple_self_signed(vec!["dns.test".to_string()]).unwrap();
    let cert_der = ck.cert.der().to_vec();
    let trust = Arc::new(TrustStore::from_ders([cert_der.as_slice()]));
    let identity = Identity::from_pkcs8(vec![cert_der], &ck.key_pair.serialize_der()).unwrap();
    let config = ServerConfig::new(identity).with_alpn(vec![alpn.to_vec()]);
    (config, trust)
}

fn tls_upstream(
    alpn: &[u8],
    serve: impl Fn(TlsConnection, TcpStream) + Send + Sync + 'static,
) -> TlsUpstream {
    let (config, trust) = server_config(alpn);
    let config = Arc::new(config.with_resumption(ServerResumption::secure_default()));
    let resumed = Arc::new(AtomicUsize::new(0));
    let resumptions = resumed.clone();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let accepts = Arc::new(AtomicUsize::new(0));
    let accepted = accepts.clone();
    let (done, over) = channel();
    let serve = Arc::new(serve);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else {
                continue;
            };
            stream.set_nodelay(true).unwrap();
            accepted.fetch_add(1, Ordering::Relaxed);
            let (config, serve, done) = (config.clone(), serve.clone(), done.clone());
            let resumptions = resumptions.clone();
            std::thread::spawn(move || {
                if let Ok(conn) = server_handshake(&mut stream, config) {
                    resumptions.fetch_add(conn.is_resumed().into(), Ordering::Relaxed);
                    serve(conn, stream);
                    let _ = done.send(());
                }
            });
        }
    });
    TlsUpstream {
        addr,
        trust,
        accepts,
        resumed,
        over,
    }
}

fn end_idle(mut stream: &TcpStream) {
    std::thread::sleep(Duration::from_millis(50));
    if stream.shutdown(Shutdown::Write).is_ok() {
        let mut buf = [0; 512];
        while matches!(stream.read(&mut buf), Ok(read) if read > 0) {}
    }
}

#[derive(Clone, Copy)]
pub(crate) enum Script {
    Each,
    Reversed(usize),
    FirstOnly,
    Drops,
    Ends,
    EndsAfter(usize),
    Forges,
}

pub(crate) fn dot_upstream(ip: Ipv4Addr, script: Script) -> TlsUpstream {
    tls_upstream(b"dot", move |mut conn, mut stream| {
        serve_dot(&mut conn, &mut stream, ip, script);
    })
}

pub(crate) enum DohReply {
    Answer(Message),
    Status(&'static str),
    LastAnswer(Message),
    Ends(Message),
    Refuse,
}

pub(crate) fn doh_upstream(
    reply: impl Fn(&Message) -> DohReply + Send + Sync + 'static,
) -> TlsUpstream {
    tls_upstream(b"h2", move |conn, stream| {
        let (hung, ended, refused) = (Cell::new(false), Cell::new(false), Cell::new(false));
        let mut stream = Hangs {
            stream: TlsStream::new(conn, stream),
            hung: &hung,
            ended: &ended,
        };
        let _ = TestServer::new("/dns-query", |query, _| {
            let query = read_padded(query).ok_or("400")?;
            let message = match reply(&query) {
                DohReply::Answer(message) => message,
                DohReply::Status(status) => return Err(status),
                DohReply::LastAnswer(message) => {
                    hung.set(true);
                    message
                }
                DohReply::Ends(message) => {
                    ended.set(true);
                    message
                }
                DohReply::Refuse => {
                    refused.set(true);
                    return Ok(None);
                }
            };
            Ok(Some(DohAnswer {
                body: message.try_encode().unwrap(),
                max_age: 0,
            }))
        })
        .h2(&mut stream);
        if refused.get() {
            refuse_all(&mut stream);
        } else if ended.get() {
            end_idle(stream.stream.inner_mut());
        }
    })
}

pub(crate) fn stream_refusing_doh_upstream(address: Ipv4Addr) -> TlsUpstream {
    let opened = AtomicUsize::new(0);
    tls_upstream(b"h2", move |conn, stream| {
        let mut stream = TlsStream::new(conn, stream);
        if opened.fetch_add(1, Ordering::Relaxed) == 0 {
            return refuse_streams(&mut stream);
        }
        let _ = TestServer::new("/dns-query", |query, _| {
            let query = read_padded(query).ok_or("400")?;
            Ok(Some(DohAnswer {
                body: answer_for(&query, address).try_encode().unwrap(),
                max_age: 0,
            }))
        })
        .h2(&mut stream);
    })
}

fn refuse_streams(stream: &mut (impl Read + Write)) {
    let mut preface = [0; 24];
    if stream.read_exact(&mut preface).is_err() {
        return;
    }
    let mut reply = Vec::new();
    write_frame(&mut reply, frame_type::SETTINGS, 0, 0, &[]);
    let mut header = [0; 9];
    loop {
        if stream
            .write_all(&reply)
            .and_then(|()| stream.flush())
            .is_err()
            || stream.read_exact(&mut header).is_err()
        {
            return;
        }
        reply.clear();
        let Some(frame) = FrameHeader::parse(&header) else {
            return;
        };
        let mut payload = vec![0; frame.length as usize];
        if stream.read_exact(&mut payload).is_err() {
            return;
        }
        match frame.frame_type {
            frame_type::SETTINGS if frame.flags & flags::ACK == 0 => {
                write_frame(&mut reply, frame_type::SETTINGS, flags::ACK, 0, &[]);
            }
            frame_type::PING if frame.flags & flags::ACK == 0 => {
                write_frame(&mut reply, frame_type::PING, flags::ACK, 0, &payload);
            }
            frame_type::HEADERS => {
                let code = error_code::REFUSED_STREAM.to_be_bytes();
                write_frame(
                    &mut reply,
                    frame_type::RST_STREAM,
                    0,
                    frame.stream_id,
                    &code,
                );
            }
            _ => {}
        }
    }
}

/// Reads until the client closes, so the GOAWAY is not lost to a reset.
fn refuse_all(stream: &mut (impl Read + Write)) {
    let mut goaway = Vec::new();
    write_frame(&mut goaway, frame_type::GOAWAY, 0, 0, &[0; 8]);
    if stream
        .write_all(&goaway)
        .and_then(|()| stream.flush())
        .is_ok()
    {
        let mut buf = [0; 512];
        while matches!(stream.read(&mut buf), Ok(read) if read > 0) {}
    }
}

struct Hangs<'a, S> {
    stream: S,
    hung: &'a Cell<bool>,
    ended: &'a Cell<bool>,
}

impl<S: Read> Read for Hangs<'_, S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        while self.hung.get() {
            std::thread::park();
        }
        if self.ended.get() {
            return Ok(0);
        }
        self.stream.read(buf)
    }
}

impl<S: Write> Write for Hangs<'_, S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.stream.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.stream.flush()
    }
}

fn serve_dot(conn: &mut TlsConnection, stream: &mut TcpStream, ip: Ipv4Addr, script: Script) {
    let mut received = Vec::new();
    let mut held = Vec::new();
    let mut answered = 0;
    while let Some(query) = read_message(conn, stream, &mut received) {
        let Some(query) = read_padded(&query) else {
            return;
        };
        let answer = answer_for(&query, ip);
        match script {
            Script::Each | Script::EndsAfter(_) => held.push(answer),
            Script::Reversed(count) => {
                held.insert(0, answer);
                if held.len() < count {
                    continue;
                }
            }
            Script::FirstOnly if answered == 0 => held.push(answer),
            Script::FirstOnly => continue,
            Script::Drops => return,
            Script::Ends => {
                let _ = write_message(conn, stream, &answer);
                return end_idle(stream);
            }
            Script::Forges => {
                let _ = stream.write_all(&[&[23, 3, 3, 0, 32][..], &[0; 32]].concat());
                let bad_record_mac = TlsError::PeerAlert {
                    level: 2,
                    description: 20,
                };
                assert_eq!(conn.read_app(stream), Err(bad_record_mac));
                return;
            }
        }
        for answer in held.drain(..) {
            if write_message(conn, stream, &answer).is_err() {
                return;
            }
            answered += 1;
        }
        if matches!(script, Script::EndsAfter(count) if count == answered) {
            return end_idle(stream);
        }
    }
}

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

pub(crate) fn ticket(byte: u8, len: usize) -> TlsSession {
    TlsSession {
        server_name: String::new(),
        suite: 0,
        psk: Vec::new(),
        ticket: vec![byte; len],
        lifetime_secs: 3600,
        age_add: 0,
        max_early_data: 0,
        alpn: None,
        server_transport_params: Vec::new(),
        rtt_ms: None,
        obtained_at_ms: onetdns_core::unix_now_ms(),
    }
}
