use std::io::ErrorKind;
use std::net::Ipv4Addr;
use std::sync::atomic::AtomicUsize;
use std::sync::{mpsc, Mutex};

use onetdns_proto::{Message, Name, RecordType};

use super::*;
use crate::testing::{config, loopback_client, query_wire, server, wait_until, EchoA};
use crate::RequestCtx;

struct WaitsForTheClientInEndRound {
    client_got_response: Mutex<mpsc::Receiver<()>>,
    first_round: Mutex<Option<bool>>,
}

impl Handler for WaitsForTheClientInEndRound {
    fn handle(&self, request: &Message, ctx: &RequestCtx<'_>) -> Option<Message> {
        EchoA::default().handle(request, ctx)
    }

    fn end_round(&self) {
        let mut first = self.first_round.lock().unwrap();
        if first.is_none() {
            let got = self.client_got_response.lock().unwrap();
            *first = Some(got.recv_timeout(Duration::from_secs(2)).is_ok());
        }
    }
}

#[test]
fn udp_worker_sends_the_responses_before_ending_the_round() {
    let (got_response, client_got_response) = mpsc::channel();
    let handler = Arc::new(WaitsForTheClientInEndRound {
        client_got_response: Mutex::new(client_got_response),
        first_round: Mutex::new(None),
    });
    let (_server, client, addr) = server(handler.clone(), 1, false);
    client
        .send_to(&query_wire(0x5151, "a.example.com"), addr)
        .unwrap();
    client
        .set_read_timeout(Some(Duration::from_secs(1)))
        .unwrap();
    client
        .recv_from(&mut [0u8; 512])
        .expect("end_round ran before the response was sent");
    got_response.send(()).unwrap();
    wait_until("end_round 를 부르지 않았습니다", || {
        handler.first_round.lock().unwrap().is_some()
    });
    assert_eq!(*handler.first_round.lock().unwrap(), Some(true));
}

#[test]
fn udp_roundtrip() {
    let (_server, client, addr) = server(Arc::new(EchoA::default()), 1, false);
    client
        .send_to(&query_wire(0x4242, "a.example.com"), addr)
        .unwrap();
    let mut wire = [0u8; 512];
    let (len, _) = client.recv_from(&mut wire).unwrap();
    let answer = Message::parse(&wire[..len]).unwrap();
    assert_eq!(answer.header.id, 0x4242);
    assert!(answer.header.response);
    assert_eq!(answer.questions.len(), 1);
    assert_eq!(answer.answers.len(), 1);
}

#[test]
/// Answering would make this server a reflection platform.
fn udp_silently_drops_unsolicited_dns_responses() {
    let handler = Arc::new(EchoA::default());
    let (_server, client, addr) = server(handler.clone(), 1, false);
    client
        .set_read_timeout(Some(Duration::from_millis(250)))
        .unwrap();
    let name = Name::from_str("loop.example").unwrap();
    let mut unsolicited = Message::query(0x5151, name, RecordType::A);
    unsolicited.header.response = true;
    client
        .send_to(&unsolicited.try_encode().unwrap(), addr)
        .unwrap();

    let error = client.recv_from(&mut [0u8; 512]).unwrap_err();
    assert!(matches!(
        error.kind(),
        ErrorKind::WouldBlock | ErrorKind::TimedOut
    ));
    assert_eq!(handler.asked.load(Ordering::SeqCst), 0);
}

#[derive(Default)]
struct PanicsOnce {
    calls: AtomicUsize,
}

impl Handler for PanicsOnce {
    fn handle(&self, request: &Message, ctx: &RequestCtx<'_>) -> Option<Message> {
        assert!(
            self.calls.fetch_add(1, Ordering::SeqCst) > 0,
            "crafted query"
        );
        EchoA::default().handle(request, ctx)
    }
}

#[test]
fn udp_worker_survives_panicking_request_and_serves_next_client() {
    let handler = Arc::new(PanicsOnce::default());
    let (_server, faulting, addr) = server(handler.clone(), 1, false);
    let healthy = loopback_client();
    faulting
        .send_to(&query_wire(1, "panic.example"), addr)
        .unwrap();
    wait_until("패닉 요청이 처리되지 않았습니다", || {
        handler.calls.load(Ordering::SeqCst) == 1
    });
    healthy
        .send_to(&query_wire(2, "healthy.example"), addr)
        .unwrap();
    let mut wire = [0u8; 512];
    let (len, _) = healthy.recv_from(&mut wire).unwrap();
    assert_eq!(Message::parse(&wire[..len]).unwrap().header.id, 2);

    faulting.set_nonblocking(true).unwrap();
    let error = faulting.recv_from(&mut wire).unwrap_err();
    assert_eq!(error.kind(), ErrorKind::WouldBlock);
}

#[test]
fn concurrent_load() {
    let (_server, _, addr) = server(Arc::new(EchoA::default()), 1, false);
    std::thread::scope(|scope| {
        for client in 0..8u16 {
            scope.spawn(move || {
                let socket = loopback_client();
                for query in 0..8u16 {
                    let id = client * 100 + query;
                    socket
                        .send_to(&query_wire(id, "load.example.com"), addr)
                        .unwrap();
                    let mut wire = [0u8; 512];
                    let (len, _) = socket.recv_from(&mut wire).unwrap();
                    assert_eq!(Message::parse(&wire[..len]).unwrap().header.id, id);
                }
            });
        }
    });
}

#[test]
/// A port left bound would prevent restarting.
fn a_dropped_server_frees_its_port() {
    let (server, _, addr) = server(Arc::new(EchoA::default()), 1, false);
    drop(server);
    onetdns_core::udp::bind(addr).expect("UDP port released on drop");
}

#[test]
/// Windows workers wait without a timeout and must be woken over loopback at shutdown; a wrong
/// wake-up address would never finish the join.
fn unspecified_udp_listener_with_many_workers_stops() {
    let any = onetdns_core::udp::bind((Ipv4Addr::UNSPECIFIED, 0)).unwrap();
    let handler = Arc::new(EchoA::default());
    let server = UdpServer::serve(vec![any], &handler, &config(32, false)).unwrap();
    let addr = server.addr();
    let started = Instant::now();
    drop(server);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "{:?}",
        started.elapsed()
    );
    onetdns_core::udp::bind(addr).expect("UDP port released on drop");
}

#[test]
fn a_signal_alone_ends_the_udp_workers() {
    let (mut server, client, addr) = server(Arc::new(EchoA::default()), 4, false);
    wait_until(
        "UDP 워커가 모두 읽기 시작하지 않았습니다",
        || server.readers() == 4,
    );
    client
        .send_to(&query_wire(1, "wake.example.com"), addr)
        .unwrap();
    client
        .recv_from(&mut [0u8; 512])
        .expect("답하지 않았습니다");

    server.signal_stop();
    wait_until(
        "멈추라는 신호만으로는 UDP 워커가 끝나지 않았습니다",
        || server.threads.iter().all(JoinHandle::is_finished),
    );
}
