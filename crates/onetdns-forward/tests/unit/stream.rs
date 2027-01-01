use super::*;
use std::net::TcpListener;
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;

use onetdns_core::poll::any_ready;
use onetdns_core::test_time::WAIT;
use onetdns_tls::{server_handshake, ServerConfig, TlsStream, TrustStore};

use crate::connect::outgoing_bind;
use crate::socks5::Socks5Proxy;
use crate::testing::tls::server_config;
use crate::testing::tls_first_read_recorder;

fn server(
    config: Option<ServerConfig>,
    serve: impl FnOnce(&mut dyn ReadWrite) + Send + 'static,
) -> SocketAddr {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        match config {
            Some(config) => {
                let tls = server_handshake(&mut socket, Arc::new(config)).unwrap();
                serve(&mut TlsStream::new(tls, socket));
            }
            None => serve(&mut socket),
        }
    });
    addr
}

trait ReadWrite: Read + Write {}
impl<S: Read + Write> ReadWrite for S {}

fn client_config(trust: &Arc<TrustStore>) -> ClientConfig {
    ClientConfig {
        server_name: "dns.test".into(),
        roots: Some(trust.clone()),
        ..Default::default()
    }
}

fn connect(addr: SocketAddr, tls: Option<ClientConfig>) -> Stream {
    Stream::connect(addr, outgoing_bind(addr), None, tls, Instant::now()).unwrap()
}

fn through(proxy: SocketAddr, now: Instant) -> Stream {
    let tunnel = Tunnel::to("dns.test", 853, &Arc::new(Socks5Proxy::new(proxy))).unwrap();
    Stream::connect(proxy, outgoing_bind(proxy), Some(tunnel), None, now).unwrap()
}

fn turn(stream: &mut Stream, got: &mut Vec<u8>) -> Result<bool, ForwardError> {
    turn_at(stream, got, Instant::now())
}

fn turn_at(stream: &mut Stream, got: &mut Vec<u8>, now: Instant) -> Result<bool, ForwardError> {
    assert!(any_ready([stream.polled()], WAIT).unwrap());
    stream.drive(now, &mut |data| {
        got.extend_from_slice(data);
        Ok(())
    })
}

fn turn_idle(stream: &mut Stream) -> Result<bool, ForwardError> {
    stream.drive(Instant::now(), &mut |_| {
        panic!("쓸 것이 남았는데 읽었습니다")
    })
}

fn come_up(stream: &mut Stream) {
    while !stream.is_up() {
        turn(stream, &mut Vec::new()).unwrap();
        stream.flush().unwrap();
    }
}

fn connected(addr: SocketAddr, tls: Option<ClientConfig>) -> Stream {
    let mut stream = connect(addr, tls);
    come_up(&mut stream);
    stream
}

fn sides() -> [(Option<ServerConfig>, Option<ClientConfig>); 2] {
    let (config, trust) = server_config(b"dot");
    [(None, None), (Some(config), Some(client_config(&trust)))]
}

fn sent_past_full(stream: &mut Stream) -> Vec<u8> {
    let mut sent = Vec::new();
    while stream.out.len() <= sent.len() / 2 {
        assert!(sent.len() < 1 << 28, "소켓이 끝없이 받습니다");
        let from = sent.len();
        sent.extend((from..from + 1_000_003).map(|i| (i % 251) as u8));
        stream.send(&sent[from..]).unwrap();
    }
    sent
}

#[test]
fn bytes_arrive_whole_however_much_the_socket_takes_at_once() {
    const FIRST: &[u8] = b"first";
    for (config, tls) in sides() {
        let (all, whole) = channel();
        let addr = server(config, move |stream| {
            stream.write_all(FIRST).unwrap();
            let mut got = vec![0; whole.recv().unwrap()];
            stream.read_exact(&mut got).unwrap();
            stream.write_all(&got).unwrap();
        });
        let mut stream = connected(addr, tls);
        let mut sent = sent_past_full(&mut stream);
        assert!(!stream.rest(), "보내다 만 것이 있습니다");
        assert!(any_ready([(stream.socket() as _, Interest::Read)], WAIT).unwrap());
        assert_eq!(turn_idle(&mut stream), Ok(false), "보내다 말고 읽었습니다");

        const LAST: &[u8] = b"last";
        all.send(sent.len() + LAST.len()).unwrap();
        assert!(any_ready([stream.polled()], WAIT).unwrap());
        stream.send(LAST).unwrap();
        sent.extend_from_slice(LAST);
        let mut got = Vec::new();
        while got.len() < FIRST.len() + sent.len() {
            turn(&mut stream, &mut got).unwrap();
        }
        let whole = [FIRST, &sent].concat();
        assert!(got == whole, "돌아온 바이트가 보낸 것과 다릅니다");
        assert_eq!(stream.polled().1, Interest::Read);
        assert!(stream.rest() && stream.out.capacity() == 0);
    }
}

#[test]
fn a_stream_at_rest_is_open_until_the_server_ends_it_or_says_more() {
    for says_more in [false, true] {
        for (config, tls) in sides() {
            let (go, gone) = channel::<()>();
            let addr = server(config, move |stream| {
                gone.recv().unwrap();
                if says_more {
                    stream.write_all(b"more").unwrap();
                    let _ = gone.recv();
                }
            });
            let mut stream = connected(addr, tls);
            let now = Instant::now();
            assert!(stream.rest() && stream.still_open(now) && stream.still_open(now));
            go.send(()).unwrap();
            assert!(any_ready([stream.polled()], WAIT).unwrap());
            assert!(!stream.still_open(now));
        }
    }
}

#[test]
fn a_stream_starts_over_as_a_new_connection() {
    let (addr, trust, reads) = tls_first_read_recorder(b"dot");
    let mut stream = connected(addr, Some(client_config(&trust)));
    let again = Some(client_config(&trust));
    stream
        .reconnect(addr, outgoing_bind(addr), again, Instant::now())
        .unwrap();
    assert!(!stream.is_up() && stream.rtt() == Duration::ZERO);
    assert_eq!(first_read(&reads), Err(TlsError::CloseNotify));
    come_up(&mut stream);
    stream.send(b"again").unwrap();
    assert_eq!(first_read(&reads), Ok(b"again".to_vec()));
}

#[test]
fn a_new_connection_carries_nothing_left_from_the_old_one() {
    let (end, ended) = channel::<()>();
    let full = server(None, move |_| ended.recv().unwrap());
    let (heard, hears) = channel();
    let addr = server(None, move |stream| {
        let mut got = [0; 4];
        stream.read_exact(&mut got).unwrap();
        heard.send(got).unwrap();
    });
    let mut stream = connected(full, None);
    sent_past_full(&mut stream);
    stream
        .reconnect(addr, outgoing_bind(addr), None, Instant::now())
        .unwrap();
    come_up(&mut stream);
    stream.send(b"new!").unwrap();
    assert_eq!(&hears.recv_timeout(WAIT).unwrap(), b"new!");
    end.send(()).unwrap();
}

#[test]
fn a_stream_is_up_once_the_server_has_done_its_part() {
    for (config, tls) in sides() {
        let secure = tls.is_some();
        let (go, gone) = channel::<()>();
        let addr = server(config, move |stream| {
            stream.write_all(b"hi").unwrap();
            let _ = gone.recv();
        });
        let mut stream = connect(addr, tls);
        assert!(!stream.is_up() && !stream.rest() && stream.rtt() == Duration::ZERO);
        let mut got = Vec::new();
        assert_eq!(turn(&mut stream, &mut got), Ok(false));
        assert_eq!(stream.is_up(), !secure);
        assert!(stream.rtt() > Duration::ZERO);
        let mut heard = false;
        while got.is_empty() {
            stream.flush().unwrap();
            heard = turn(&mut stream, &mut got).unwrap();
        }
        assert!(heard && stream.is_up() && stream.tls().is_some() == secure);
        assert!(stream.socket().nodelay().unwrap());
        assert_eq!(got, b"hi");
        drop(go);
    }
}

fn first_read(reads: &Receiver<Result<Vec<u8>, TlsError>>) -> Result<Vec<u8>, TlsError> {
    reads
        .recv_timeout(WAIT)
        .expect("서버가 아무것도 읽지 못했습니다")
}

#[test]
fn the_server_is_told_how_a_tls_stream_ends() {
    let (addr, trust, reads) = tls_first_read_recorder(b"dot");
    drop(connected(addr, Some(client_config(&trust))));
    assert_eq!(first_read(&reads), Err(TlsError::CloseNotify));

    let mut refusing = connected(addr, Some(client_config(&trust)));
    refusing.reject_peer_certificate();
    drop(refusing);
    // The certificate_unknown alert, with nothing behind it.
    let alert = TlsError::PeerAlert {
        level: 2,
        description: 46,
    };
    assert_eq!(first_read(&reads), Err(alert));
}

#[test]
fn a_server_whose_certificate_does_not_verify_is_told_and_given_up() {
    let (config, _) = server_config(b"dot");
    let (_, other) = server_config(b"dot");
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut socket, _) = listener.accept().unwrap();
        server_handshake(&mut socket, Arc::new(config)).map(drop)
    });
    let mut stream = connect(addr, Some(client_config(&other)));
    let error = loop {
        if let Err(error) = turn(&mut stream, &mut Vec::new()) {
            break error;
        }
        stream.flush().unwrap();
        assert!(!stream.is_up());
    };
    assert_eq!(error, ForwardError::Tls(TlsError::UnknownCa));
    drop(stream);
    // unknown_ca.
    let alert = TlsError::PeerAlert {
        level: 2,
        description: 48,
    };
    assert_eq!(server.join().unwrap(), Err(alert));
}

#[test]
fn a_server_that_breaks_the_handshake_is_told_why_it_is_given_up() {
    let (_, trust) = server_config(b"dot");
    let (heard, hears) = channel();
    let addr = server(None, move |stream| {
        stream.write_all(&[22, 3, 3, 0xff, 0xff]).unwrap();
        let mut said = Vec::new();
        stream.read_to_end(&mut said).unwrap();
        heard.send(said).unwrap();
    });
    let mut stream = connect(addr, Some(client_config(&trust)));
    while turn(&mut stream, &mut Vec::new()).is_ok() {
        stream.flush().unwrap();
    }
    drop(stream);
    let said = hears.recv_timeout(WAIT).unwrap();
    // A fatal record_overflow alert.
    assert!(said.ends_with(&[21, 3, 3, 0, 2, 2, 22]), "{said:?}");
}

#[test]
fn the_time_a_proxy_took_counts_as_the_connections() {
    let addr = server(None, |socket| {
        for reply in [&[5, 0][..], &[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]] {
            assert!(socket.read(&mut [0; 64]).unwrap() > 0);
            socket.write_all(reply).unwrap();
        }
    });
    let since = Instant::now();
    let mut now = since;
    let mut stream = through(addr, since);
    while !stream.is_up() {
        now += Duration::from_millis(100);
        turn_at(&mut stream, &mut Vec::new(), now).unwrap();
        stream.flush().unwrap();
    }
    assert_eq!(stream.rtt(), now - since);
}

#[test]
fn a_proxy_that_ends_the_connection_is_named() {
    let addr = server(None, |socket| {
        assert!(socket.read(&mut [0; 64]).unwrap() > 0);
    });
    let mut stream = through(addr, Instant::now());
    let error = loop {
        if let Err(error) = turn(&mut stream, &mut Vec::new()).and_then(|_| stream.flush()) {
            break error.to_string();
        }
    };
    assert!(error.contains("SOCKS5"), "{error}");
}

#[test]
fn a_connection_the_server_closed_or_refused_fails() {
    let addr = server(None, |_| {});
    let mut stream = connected(addr, None);
    assert!(turn(&mut stream, &mut Vec::new()).is_err());

    let free = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = free.local_addr().unwrap();
    drop(free);
    let mut stream = connect(addr, None);
    assert!(turn(&mut stream, &mut Vec::new()).is_err());
}
