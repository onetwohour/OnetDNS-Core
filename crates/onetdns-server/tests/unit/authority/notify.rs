use super::*;

use std::sync::Arc;

use onetdns_proto::{DnsClass, Name, RecordType};
use onetdns_runtime::Transport as RtTransport;
use onetdns_zones::secondary::NotifySources;
use onetdns_zones::NotifyKick;

use crate::testing::{server, taken};

#[test]
fn notify_from_catalog_primary_wakes_member_refresh() {
    let kick = Arc::new(NotifyKick::default());
    let srv = server("").with_notify_secondaries(Vec::new(), kick.clone());
    srv.edit_authority(|authority| {
        authority.notify = NotifySources::new([], [("192.0.2.53".parse().unwrap(), None)]);
    });
    let mut request = Message::default();
    request.header.opcode = 4;
    request.header.authoritative = true;
    request.question = Some(onetdns_proto::Question {
        name: Name::from_str("Member.TEST").unwrap(),
        qtype: RecordType::SOA,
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
    assert!(taken(&kick).is_empty());

    let response = srv
        .handle(&request, &context("192.0.2.53:53000"))
        .expect("NOTIFY ACK");
    assert_eq!(response.header.rcode, ResponseCode::NoError.0);
    assert!(taken(&kick).contains(&Name::from_str("member.test").unwrap()));
}

#[test]
fn notify_finds_the_zone_without_case_and_only_from_its_primary() {
    let kick = Arc::new(NotifyKick::default());
    let srv = server("").with_notify_secondaries(
        vec![
            (
                Name::from_str("one.test").unwrap(),
                "192.0.2.1".parse().unwrap(),
                None,
            ),
            (
                Name::from_str("two.test").unwrap(),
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
        request.question = Some(onetdns_proto::Question {
            name: Name::from_str(zone).unwrap(),
            qtype: RecordType::SOA,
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
    assert!(taken(&kick).contains(&Name::from_str("one.test").unwrap()));
    assert!(
        notify("two.test").is_none(),
        "다른 영역의 프라이머리가 보낸 NOTIFY 는 무시해야 합니다"
    );
    assert!(taken(&kick).is_empty());
}

#[test]
fn notify_only_acknowledges_known_master_requests_and_wakes_refresh() {
    let origin = Name::from_str("secondary.test").unwrap();
    let kick = Arc::new(NotifyKick::default());
    let srv = server("").with_notify_secondaries(
        vec![(origin.clone(), "127.0.0.1".parse().unwrap(), None)],
        kick.clone(),
    );
    let mut request = Message::default();
    request.header.id = 0x4e4f;
    request.header.opcode = 4;
    request.header.authoritative = true;
    request.question = Some(onetdns_proto::Question {
        name: origin,
        qtype: RecordType::SOA,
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
        taken(&kick).contains(&Name::from_str("secondary.test").unwrap()),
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
