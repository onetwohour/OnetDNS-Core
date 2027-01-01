use super::*;

use std::net::Shutdown;

use onetdns_core::MutexExt;
use onetdns_http2::ObliviousMedia;

use crate::reactor::Relayed;
use crate::testing::relay::{reversed, target, LIMIT};

#[test]
fn a_connection_its_server_closed_is_not_taken_from_the_pool() {
    let media = ObliviousMedia::Ohttp;
    let (accepted, sockets) = channel();
    let accepted = Mutex::new(accepted);
    let target = target(move |_, message, socket| {
        let socket = socket.try_clone().unwrap();
        accepted.lock_recover().send(socket).unwrap();
        reversed(media, message)
    });
    let to = target.relays(media);
    let ask = || to.ask(target.addr, b"abc", LIMIT);
    assert_eq!(ask(), Ok(Relayed::Message(b"cba".to_vec())));

    let peer = Peer {
        source: outgoing_bind(target.addr),
        endpoint: Endpoint::Direct(target.addr),
        name: "dns.test".into(),
        protocol: Protocol::Http2(Some(media)),
        scope: tls_cache_scope(&target.trust),
    };
    let mut link = pool().take(&peer).expect("쉬는 연결이 풀에 없습니다");
    assert!(link.still_open(&peer));
    let socket = sockets.recv_timeout(LIMIT).unwrap();
    socket.shutdown(Shutdown::Both).unwrap();
    let until = Instant::now() + LIMIT;
    while link.still_open(&peer) {
        assert!(Instant::now() < until, "닫힌 연결을 알아채지 못했습니다");
        std::thread::yield_now();
    }
    pool().put(peer, link);
    assert_eq!(ask(), Ok(Relayed::Message(b"cba".to_vec())));
    assert_eq!(target.counts(), (2, 2));
}
