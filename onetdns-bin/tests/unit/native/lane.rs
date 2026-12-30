use super::*;
use onetdns_proto::{Edns, Message, Name as ApName, RecordType as ApRt};

use crate::native::NativeFeatures;

#[test]
#[cfg(unix)]
fn the_reactor_path_never_forwards_an_upstream_opt() {
    let features = NativeFeatures {
        edns_buffer: crate::native::EdnsBuffer(1232),
        ..NativeFeatures::default()
    };
    // The upstream's own values: not this server's 1232, and DO set.
    let upstream_opt = Edns {
        udp_payload: 4096,
        dnssec_ok: true,
        ..Edns::default()
    }
    .try_to_record()
    .expect("업스트림 OPT");

    let bare = Message::query(1, ApName::from_str("a.test").unwrap(), ApRt::A);
    let mut response = Message::default();
    response.additionals.push(upstream_opt.clone());
    reactor_response_edns(&features, &mut response, &bare);
    assert!(
        response.opt().is_none(),
        "OPT 없는 질의에 업스트림 OPT를 담아 보냈습니다"
    );

    for asked_do in [false, true] {
        let mut request = Message::query(2, ApName::from_str("b.test").unwrap(), ApRt::A);
        request.additionals.push(
            Edns {
                udp_payload: 512,
                dnssec_ok: asked_do,
                ..Edns::default()
            }
            .try_to_record()
            .expect("질의 OPT"),
        );
        let mut response = Message::default();
        response.additionals.push(upstream_opt.clone());
        reactor_response_edns(&features, &mut response, &request);
        let answered = response
            .opt()
            .and_then(Edns::from_record)
            .expect("OPT 있는 질의에 OPT를 주지 않았습니다");
        assert_eq!(
            answered.udp_payload, 1232,
            "업스트림이 광고한 크기가 나갔습니다"
        );
        assert_eq!(
            answered.dnssec_ok, asked_do,
            "DO를 질의에서 복사하지 않았습니다"
        );
        assert_eq!(answered.version, 0);
    }
}
