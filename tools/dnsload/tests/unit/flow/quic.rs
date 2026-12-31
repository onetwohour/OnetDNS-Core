use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use onetdns_http2::server::AppResponse;
use onetdns_quic::h3::encode_response;
use onetdns_quic::H3Connection;
use onetdns_tls::ServerConfig;

use super::*;
use crate::{drive, Plan, Tally, Transport};

trait Server {
    fn new(conn: Connection) -> Self;
    fn arrive(&mut self, datagram: &mut [u8]);
    fn query(&mut self) -> Option<(u64, Vec<u8>)>;
    fn reply(&mut self, stream: u64, message: &[u8]);
    fn conn(&mut self) -> &mut Connection;
}

impl Server for Connection {
    fn new(conn: Connection) -> Self {
        conn
    }

    fn arrive(&mut self, datagram: &mut [u8]) {
        self.recv_datagram(datagram).unwrap();
    }

    fn query(&mut self) -> Option<(u64, Vec<u8>)> {
        self.next_stream_request()
    }

    fn reply(&mut self, stream: u64, message: &[u8]) {
        self.send_dns_message(stream, message).unwrap();
    }

    fn conn(&mut self) -> &mut Connection {
        self
    }
}

impl Server for H3Connection {
    fn new(conn: Connection) -> Self {
        H3Connection::new(conn)
    }

    fn arrive(&mut self, datagram: &mut [u8]) {
        self.conn_mut().recv_datagram(datagram).unwrap();
    }

    fn query(&mut self) -> Option<(u64, Vec<u8>)> {
        let request = self.next_request(PATH, usize::MAX).unwrap()?;
        assert_eq!(*request.target, []);
        Some((request.stream, request.body))
    }

    fn reply(&mut self, stream: u64, message: &[u8]) {
        let response = AppResponse::Dns {
            wire: message,
            max_age: 0,
        };
        self.respond(stream, encode_response(response));
    }

    fn conn(&mut self) -> &mut Connection {
        self.conn_mut()
    }
}

#[derive(Default)]
struct Seen {
    queries: usize,
    closed: bool,
}

fn serve<S: Server>(socket: &UdpSocket, streams: u64, alpn: &[u8], stop: &AtomicBool) -> Vec<Seen> {
    let (certificates, key) = onetdns_transport::self_signed_material("dns.test").unwrap();
    let config = ServerConfig::from_pkcs8(certificates[0].clone(), &key).unwrap();
    let config = Arc::new(config.with_alpn(vec![alpn.to_vec()]));
    let mut clients: HashMap<SocketAddr, (S, Seen)> = HashMap::new();
    let mut buffer = [0; DATAGRAM];
    while !stop.load(Ordering::Relaxed) {
        let Ok((len, from)) = socket.recv_from(&mut buffer) else {
            continue;
        };
        let (server, seen) = clients.entry(from).or_insert_with(|| {
            let params = TransportParams {
                initial_max_streams_uni: streams,
                ..TransportParams::server_defaults()
            };
            let conn = Connection::new_server(config.clone(), &random_cid(), params);
            (S::new(conn), Seen::default())
        });
        server.arrive(&mut buffer[..len]);
        while let Some((stream, query)) = server.query() {
            seen.queries += 1;
            if query[13..].starts_with(b"drop") {
                server.conn().reset_stream(stream, 1).unwrap();
            } else {
                server.reply(stream, &query);
            }
        }
        seen.closed = server.conn().peer_close().is_some();
        let mut out = Vec::new();
        while server.conn().next_datagram(&mut out) {
            socket.send_to(&out, from).unwrap();
            out.clear();
        }
    }
    clients.into_values().map(|(_, seen)| seen).collect()
}

fn run(transport: Transport, names: &[&str], per_connection: Option<u64>) -> (Tally, Vec<Seen>) {
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let wait = Duration::from_millis(20);
    socket.set_read_timeout(Some(wait)).unwrap();
    let address = socket.local_addr().unwrap();
    let args = format!("-s {address} -d unused -T 2 --sockets 3 -c 12 -n 1 -l 0 -t 2");
    let plan = crate::parse_args(args.split_whitespace().map(str::to_string)).unwrap();
    let plan = Plan {
        transport,
        per_connection,
        ..plan
    };
    let queries: Vec<Vec<u8>> = names
        .iter()
        .map(|name| {
            let name = onetdns_proto::Name::from_str(name).unwrap();
            let query = onetdns_proto::Message::query(0, name, onetdns_proto::RecordType::A);
            query.try_encode().unwrap()
        })
        .collect();
    let stop = AtomicBool::new(false);
    std::thread::scope(|scope| {
        let serving = scope.spawn(|| match transport {
            Transport::Doq => {
                serve::<Connection>(&socket, doq::PEER_UNI_STREAMS, DoqClient::ALPN, &stop)
            }
            _ => serve::<H3Connection>(&socket, h3::PEER_UNI_STREAMS, H3Client::ALPN, &stop),
        });
        let tally = drive(&plan, &queries).unwrap();
        std::thread::sleep(2 * wait);
        stop.store(true, Ordering::Relaxed);
        (tally, serving.join().unwrap())
    })
}

#[test]
fn queries_share_connections_and_a_reset_one_is_lost() {
    let names: Vec<&str> = (0..30)
        .map(|at| if at % 10 == 0 { "drop.test" } else { "a.test" })
        .collect();
    for transport in [Transport::Doq, Transport::Doh3] {
        let (tally, seen) = run(transport, &names, None);
        assert_eq!((tally.sent, tally.completed), (30, 27), "{transport:?}");
        assert_eq!((tally.lost, tally.unmatched), (3, 3), "{transport:?}");
        assert_eq!(tally.rcodes[0], 27, "{transport:?}");
        assert_eq!(seen.len(), 6, "{transport:?}");
        assert_eq!(seen.iter().map(|seen| seen.queries).sum::<usize>(), 30);
        assert!(seen.iter().all(|seen| seen.closed), "{transport:?}");
    }
}

#[test]
fn a_new_connection_lets_the_other_clients_go_first() {
    let server = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let mut flow = Quic::<DoqClient>::new(server.local_addr().unwrap(), None);
    assert!(!flow.send(1, &[0; 12]));
    flow.settle();
    server
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    assert!(server.recv(&mut [0; DATAGRAM]).is_ok());
    assert!(flow.send(1, &[0; 12]));
}

#[test]
fn a_connection_carries_its_share_and_then_another_takes_over() {
    for transport in [Transport::Doq, Transport::Doh3] {
        let (tally, seen) = run(transport, &["a.test"; 30], Some(1));
        assert_eq!((tally.completed, tally.lost), (30, 0), "{transport:?}");
        assert_eq!(seen.len(), 30, "{transport:?}");
        assert!(seen.iter().all(|seen| seen.queries == 1 && seen.closed));
    }
}
