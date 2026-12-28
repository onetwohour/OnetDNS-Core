//! A DNSCrypt listener with every extra worker place taken. Taking them all leaves none for
//! anything else in the process, so this binary holds only this test.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;

use onetdns_core::workers::Extra;
use onetdns_dnscrypt::client::{Certificate, Session};
use onetdns_dnscrypt::server::{self, Handler, Local};
use onetdns_dnscrypt::Provider;

/// Leaves every query to `resolve`, which answers it with the query itself flagged as a response.
struct Echo;

impl Handler for Echo {
    fn local(&self, _query: &[u8], _src: SocketAddr, _budget: usize) -> Local {
        Local::Resolve
    }

    fn resolve(&self, query: &[u8], _src: SocketAddr, _budget: usize) -> Option<Vec<u8>> {
        let mut answer = query.to_vec();
        answer[2] |= 0x80;
        Some(answer)
    }

    fn allowed(&self, _src: SocketAddr) -> bool {
        true
    }

    fn drops(&self, _src: SocketAddr) -> bool {
        false
    }
}

#[test]
fn with_no_spare_free_the_reader_resolves_the_query_itself() {
    let _held: Vec<Extra> = std::iter::from_fn(Extra::try_new).collect();
    let provider = Provider::generate("2.dnscrypt-cert.test", 3_600);
    let now = u32::try_from(onetdns_core::unix_now()).unwrap();
    let cert =
        Certificate::verify(&provider.cert_bytes(), &provider.provider_public_key(), now).unwrap();
    let socket = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    let addr = socket.local_addr().unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let serving = {
        let stop = stop.clone();
        std::thread::spawn(move || {
            server::serve(provider, socket, Arc::new(Echo), None, 1, &stop, || {})
        })
    };

    let session = Session::new(&cert).unwrap();
    let client = onetdns_core::udp::connect(addr).unwrap();
    let (sealed, nonce) = session.seal(
        b"\x00\x09\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x01a\x04test\x00\x00\x01\x00\x01",
        256,
    );
    client.send(&sealed).unwrap();
    let wait = onetdns_core::udp::RecvWait::new(Duration::from_secs(5));
    wait.install(&client).unwrap();
    let mut buf = [0u8; 512];
    let answer = wait
        .recv(&client, &mut buf)
        .ok()
        .and_then(|len| session.open(&buf[..len], &nonce));
    stop.store(true, Ordering::Release);
    let answer = answer.expect("빈 예비 워커가 없을 때 리더가 직접 풀지 않았습니다");
    assert_eq!(&answer[..3], &[0x00, 0x09, 0x81]);
    // Woken so the reader sees the signal now rather than at its next receive timeout.
    client.send(&[0]).unwrap();
    serving.join().unwrap().unwrap();
}
