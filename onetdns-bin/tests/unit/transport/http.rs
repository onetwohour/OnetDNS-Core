use super::*;

use onetdns_forward::odoh::{PublicConfig, TargetKey};
use onetdns_tls::hpke::PrivateKey;

#[test]
fn a_web_request_that_ends_without_an_answer_ends_its_stream() {
    let peer = SocketAddr::from(([192, 0, 2, 9], 4000));
    let (tell, told) = mpsc::channel();
    drop(tell);
    let answer = Envelope::Web(told).seal(&[], peer);
    assert!(matches!(answer, AppResponse::Reset));
}

#[test]
fn a_kept_query_goes_only_to_the_stream_it_came_on() {
    let target = TargetKey::new(PrivateKey::generate());
    let config = PublicConfig::from_configs(&target.configs()).unwrap();
    let query = onetdns_core::test_sockets::query(7, "kept.test");
    let (message, _) = config.seal_query(&query).unwrap();
    for (asks, found) in [(4, true), (8, false)] {
        let peer = SocketAddr::from(([192, 0, 2, 9], 4000));
        let Ok(opened) = Sealed::Odoh(&target, &message).open("/dns-query", peer) else {
            panic!("질의를 열지 못했습니다");
        };
        let mut kept = Kept::default();
        kept.keep(4, opened);
        assert!(kept.held() >= size_of::<(u32, Opened)>() + query.len());
        let taken = kept.take(asks).map(|opened| opened.query.to_vec());
        assert_eq!(taken, found.then(|| query.clone()));
        assert_eq!(kept.held(), 0);
    }
}
