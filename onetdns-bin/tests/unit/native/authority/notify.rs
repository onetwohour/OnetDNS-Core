use super::*;
use crate::native::testing::server;
use std::sync::Arc;

use onetdns_proto::Name as ApName;
use onetdns_runtime::{Handler, Transport as RtTransport};

impl NotifyKick {
    pub(crate) fn take_pending(&self) -> HashSet<Name> {
        std::mem::take(&mut self.0.lock_recover().pending)
    }
}

#[test]
fn a_push_rings_the_bell_the_last_take_left_once() {
    use std::time::Duration;

    let rang = |bell: &onetdns_core::poll::Bell, timeout| {
        let rang = onetdns_core::poll::readable(bell.socket(), timeout).unwrap();
        bell.drain();
        rang
    };
    let kick = NotifyKick::default();
    let bell = onetdns_core::poll::Bell::new().unwrap();
    let zone = |name: &str| ApName::from_str(name).unwrap();
    kick.push(&zone("early.test"));
    assert!(
        !rang(&bell, Duration::ZERO),
        "Bell 주소를 맡기기 전에 들어온 push 는 작업을 깨우지 않아야 합니다"
    );
    assert_eq!(
        kick.take(bell.addr()),
        HashSet::from([zone("early.test")]),
        "Bell 주소를 맡기기 전에 들어온 영역도 가져가야 합니다"
    );

    kick.push(&zone("First.TEST"));
    assert!(
        rang(&bell, Duration::from_secs(5)),
        "Bell 주소를 맡긴 뒤의 첫 push 는 작업을 깨워야 합니다"
    );
    kick.push(&zone("second.test"));
    kick.push(&zone("first.test"));
    assert!(
        !rang(&bell, Duration::from_millis(50)),
        "가져가기 전에 다시 들어온 push 는 작업을 또 깨우지 않아야 합니다"
    );
    assert_eq!(
        kick.take(bell.addr()),
        HashSet::from([zone("first.test"), zone("second.test")]),
        "영역 이름은 소문자로 한 번씩 모아야 합니다"
    );
}

#[test]
/// Member zones are learned from the catalog, so the configuration does not name them, and the
/// name comes from the request in whatever case it has. NOTIFY from other addresses is still
/// ignored.
fn notify_from_catalog_primary_wakes_member_refresh() {
    let kick = Arc::new(NotifyKick::default());
    let srv = server("").with_notify_secondaries(Vec::new(), kick.clone());
    srv.edit_authority(|authority| {
        authority.notify = NotifySources::new([], [("192.0.2.53".parse().unwrap(), None)]);
    });
    let mut request = Message::default();
    request.header.opcode = 4;
    request.header.authoritative = true;
    request.questions.push(onetdns_proto::Question {
        name: ApName::from_str("Member.TEST").unwrap(),
        qtype: ApRt::SOA,
        qclass: DnsClass::IN,
    });
    let context = |src: &str| RequestCtx {
        src: src.parse().unwrap(),
        transport: RtTransport::Do53Udp,
        raw: None,
        auth_identity: None,
    };

    assert!(srv
        .handle(&request, &context("198.51.100.9:53000"))
        .is_none());
    assert!(kick.take_pending().is_empty());

    let response = srv
        .handle(&request, &context("192.0.2.53:53000"))
        .expect("NOTIFY ACK");
    assert_eq!(response.header.rcode, ResponseCode::NoError.0);
    assert!(kick
        .take_pending()
        .contains(&ApName::from_str("member.test").unwrap()));
}

#[test]
fn notify_finds_the_zone_without_case_and_only_from_its_primary() {
    let kick = Arc::new(NotifyKick::default());
    let srv = server("").with_notify_secondaries(
        vec![
            (
                ApName::from_str("one.test").unwrap(),
                "192.0.2.1".parse().unwrap(),
                None,
            ),
            (
                ApName::from_str("two.test").unwrap(),
                "192.0.2.2".parse().unwrap(),
                None,
            ),
        ],
        kick.clone(),
    );
    let notify = |zone: &str| {
        let mut request = Message::default();
        request.header.opcode = 4;
        request.header.authoritative = true;
        request.questions.push(onetdns_proto::Question {
            name: ApName::from_str(zone).unwrap(),
            qtype: ApRt::SOA,
            qclass: DnsClass::IN,
        });
        let context = RequestCtx {
            src: "192.0.2.1:53000".parse().unwrap(),
            transport: RtTransport::Do53Udp,
            raw: None,
            auth_identity: None,
        };
        srv.handle(&request, &context)
    };

    assert!(
        notify("ONE.Test").is_some(),
        "영역 이름은 대소문자를 가리지 않고 찾아야 합니다"
    );
    assert!(kick
        .take_pending()
        .contains(&ApName::from_str("one.test").unwrap()));
    assert!(
        notify("two.test").is_none(),
        "다른 영역의 프라이머리가 보낸 NOTIFY 는 무시해야 합니다"
    );
    assert!(kick.take_pending().is_empty());
}

#[test]
fn notify_only_acknowledges_known_master_requests_and_wakes_refresh() {
    let origin = ApName::from_str("secondary.test").unwrap();
    let kick = Arc::new(NotifyKick::default());
    let srv = server("").with_notify_secondaries(
        vec![(origin.clone(), "127.0.0.1".parse().unwrap(), None)],
        kick.clone(),
    );
    let mut request = Message::default();
    request.header.id = 0x4e4f;
    request.header.opcode = 4;
    request.header.authoritative = true;
    request.questions.push(onetdns_proto::Question {
        name: origin,
        qtype: ApRt::SOA,
        qclass: DnsClass::IN,
    });
    let context = RequestCtx {
        src: "127.0.0.1:53000".parse().unwrap(),
        transport: RtTransport::Do53Udp,
        raw: None,
        auth_identity: None,
    };

    let response = srv.handle(&request, &context).expect("NOTIFY ACK");
    assert!(response.header.response);
    assert!(
        response.header.authoritative,
        "RFC 1996 NOTIFY ACK에는 AA가 필요"
    );
    assert!(!response.header.recursion_available);
    assert_eq!(response.header.id, request.header.id);
    assert_eq!(response.header.opcode, 4);
    assert_eq!(response.header.rcode, ResponseCode::NoError.0);
    assert!(
        kick.take_pending()
            .contains(&ApName::from_str("secondary.test").unwrap()),
        "수신 즉시 갱신 작업을 깨워야 함"
    );

    request.header.response = true;
    assert!(
        srv.handle(&request, &context).is_none(),
        "NOTIFY 응답에 다시 응답하면 패킷 루프가 생김"
    );

    request.header.response = false;
    let unknown = RequestCtx {
        src: "127.0.0.2:53000".parse().unwrap(),
        ..context
    };
    assert!(
        srv.handle(&request, &unknown).is_none(),
        "RFC 1996은 알 수 없는 master의 NOTIFY를 무시하도록 요구"
    );
}
