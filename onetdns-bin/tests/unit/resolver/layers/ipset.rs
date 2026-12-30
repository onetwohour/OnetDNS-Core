use super::*;
use crate::resolver::layers::testing::*;

use onetdns_proto::{Name, Record, RecordType};

use crate::native::Resolver;

fn wire(name: &str) -> Vec<u8> {
    Name::from_str(name)
        .unwrap()
        .as_uncompressed_wire()
        .to_vec()
}

#[test]
fn tracked_domains_cover_names_under_them_and_tolerate_repeats() {
    let domains = TrackedDomains::new(&[
        "ads.example".to_string(),
        "Video.Test.".to_string(),
        "ADS.example".to_string(),
    ])
    .unwrap();
    let covers = |name: &str| domains.covers(&wire(name));
    assert!(covers("x.y.ADS.example"));
    assert!(covers("cdn.video.test"));
    assert!(!covers("notads.example"));
    assert!(!covers("example"));
    assert!(TrackedDomains::new(&["bad..name".to_string()]).is_err());
    assert!(
        TrackedDomains::new(&[".".to_string()])
            .unwrap()
            .covers(&wire("any.example")),
        "루트를 추적하면 모든 이름이 대상입니다"
    );
}

fn v4_layer() -> IpsetLayer {
    IpsetLayer::new(
        Mock::new(1, 0),
        Some("onetdns-test-absent".into()),
        None,
        &["ads.example".to_string()],
    )
    .unwrap()
}

fn answer() -> Message {
    let name = Name::from_str("ads.example").unwrap();
    let mut answer = Message::query(1, name.clone(), RecordType::A);
    answer.answers = vec![
        Record::new(name.clone(), 60, RData::A("192.0.2.1".parse().unwrap())),
        Record::new(name.clone(), 0, RData::A("192.0.2.2".parse().unwrap())),
        Record::new(name, 60, RData::Aaaa("2001:db8::1".parse().unwrap())),
    ];
    answer
}

fn v4(last: u8) -> IpAddr {
    IpAddr::from([192, 0, 2, last])
}

#[test]
fn an_address_goes_in_again_only_after_the_answer_that_added_it_expires() {
    let layer = v4_layer();
    let answer = answer();
    let due = |now: u32| -> Vec<IpAddr> {
        layer
            .due(&answer, now)
            .into_iter()
            .map(|due| due.ip)
            .collect()
    };
    assert_eq!(
        due(100),
        [v4(1), v4(2)],
        "IPv6 세트가 없으면 AAAA는 넣지 않습니다"
    );
    assert_eq!(due(100), [v4(2)], "TTL 0 주소만 매번 다시 넣습니다");
    assert_eq!(
        due(161),
        [v4(1), v4(2)],
        "응답 TTL이 지나면 커널에서 빠졌을 수 있으므로 다시 넣습니다"
    );
}

#[test]
fn a_failed_add_leaves_the_address_due() {
    let layer = v4_layer();
    let answer = answer();
    let due = layer.due(&answer, 100);
    settle(&due, vec![Ok(()), Err(AddError::NoReply)]);
    assert_eq!(
        layer
            .due(&answer, 100)
            .into_iter()
            .map(|due| due.ip)
            .collect::<Vec<_>>(),
        [v4(2)],
        "넣지 못한 주소를 넣은 것으로 기억하면 다음 응답에서도 빠집니다"
    );
    settle(&layer.due(&answer, 100), vec![Err(AddError::NoReply)]);
    let due = layer.due(&answer, 161);
    settle(&due, vec![Err(AddError::NoReply); 2]);
    assert_eq!(layer.due(&answer, 161).len(), 2);
}

/// Takes every add, so the test sees which addresses the layer added.
fn watched(layer: IpsetLayer) -> IpsetLayer {
    IpsetLayer {
        add: |due| vec![Ok(()); due.len()],
        ..layer
    }
}

fn added(layer: &IpsetLayer) -> usize {
    let fresh = &layer.v4.as_ref().unwrap().fresh;
    fresh
        .slots
        .iter()
        .filter(|slot| slot.load(Ordering::Relaxed) != 0)
        .count()
}

#[test]
fn untracked_answers_pass_through_untouched() {
    let layer = watched(v4_layer());
    let r = layer
        .resolve(&query("other.example", RecordType::A))
        .unwrap();
    assert!(!r.answers.is_empty());
    assert_eq!(
        added(&layer),
        0,
        "추적하지 않는 이름의 주소는 넣지 않습니다"
    );
    layer.resolve(&query("ads.example", RecordType::A)).unwrap();
    assert_eq!(added(&layer), 1, "추적하는 이름의 주소는 넣어야 합니다");
}

#[test]
/// The sets serve every client, and the rule withholds these addresses from the clients it
/// applies to.
fn addresses_that_came_with_a_nameserver_rule_are_not_added() {
    struct Ruled;
    impl Resolver for Ruled {
        fn resolve(&self, _req: &Message) -> Option<Message> {
            None
        }

        fn resolve_outcome(&self, req: &Message) -> ResolveOutcome {
            let answer = Mock::new(1, 0).resolve(req).unwrap();
            ResolveOutcome::NsRule(answer, onetdns_core::FilterVerdict::Drop)
        }
    }
    let layer = IpsetLayer {
        inner: Arc::new(Ruled),
        ..watched(v4_layer())
    };
    assert!(matches!(
        layer.resolve_outcome(&query("ads.example", RecordType::A)),
        ResolveOutcome::NsRule(..)
    ));
    assert_eq!(added(&layer), 0, "규칙이 붙은 답의 주소를 넣으면 안 됩니다");
}

#[cfg(target_os = "linux")]
#[test]
fn netlink_add_matches_the_ipset_wire_format() {
    let mut buf = Vec::new();
    netlink::encode_add(&mut buf, 7, "t4", "192.0.2.1".parse().unwrap());
    let mut want = Vec::new();
    let u16s = |want: &mut Vec<u8>, values: &[u16]| {
        for value in values {
            want.extend_from_slice(&value.to_ne_bytes());
        }
    };
    want.extend_from_slice(&52u32.to_ne_bytes());
    u16s(&mut want, &[0x0609, 1 | 4]);
    want.extend_from_slice(&7u32.to_ne_bytes());
    want.extend_from_slice(&0u32.to_ne_bytes());
    want.extend_from_slice(&[2, 0, 0, 0]);
    u16s(&mut want, &[5, 1]);
    want.extend_from_slice(&[6, 0, 0, 0]);
    u16s(&mut want, &[7, 2]);
    want.extend_from_slice(b"t4\0\0");
    u16s(&mut want, &[16, 0x8007, 12, 0x8001, 8, 0x4001]);
    want.extend_from_slice(&[192, 0, 2, 1]);
    assert_eq!(buf, want);

    let mut v6 = Vec::new();
    netlink::encode_add(&mut v6, 1, "t6", "2001:db8::1".parse().unwrap());
    assert_eq!(v6.len(), 64);
    assert_eq!(v6[16], 10, "nfgenmsg 주소 계열은 AF_INET6입니다");
}

#[cfg(target_os = "linux")]
#[test]
fn netlink_acks_fill_results_by_sequence() {
    let ack = |seq: u32, error: i32| {
        let mut out = Vec::new();
        out.extend_from_slice(&36u32.to_ne_bytes());
        out.extend_from_slice(&2u16.to_ne_bytes());
        out.extend_from_slice(&0u16.to_ne_bytes());
        out.extend_from_slice(&seq.to_ne_bytes());
        out.extend_from_slice(&0u32.to_ne_bytes());
        out.extend_from_slice(&error.to_ne_bytes());
        out.extend_from_slice(&[0; 16]);
        out
    };
    let mut results = vec![Err(AddError::NoReply); 3];
    let mut reply = ack(2, -2);
    reply.extend(ack(1, 0));
    reply.extend(ack(9, 0));
    assert_eq!(netlink::read_acks(&reply, &mut results), 2);
    assert_eq!(
        results,
        [Ok(()), Err(AddError::Refused(2)), Err(AddError::NoReply)],
        "범위 밖 순번은 무시하고 답이 없는 요청은 실패로 남깁니다"
    );
}

/// Needs CAP_NET_ADMIN and a hash:ip set named `onetdns-test4`, e.g. in `unshare -rn`.
#[cfg(target_os = "linux")]
#[test]
#[ignore]
fn netlink_add_reaches_a_real_set() {
    let due: Vec<Due<'_>> = (0..200u8)
        .map(|last| ("onetdns-test4", IpAddr::from([198, 51, 100, last])))
        .chain([("onetdns-missing", IpAddr::from([198, 51, 100, 1]))])
        .map(|(set, ip)| Due {
            set,
            ip,
            claim: None,
        })
        .collect();
    let results = add_to_sets(&due);
    assert!(results[..200].iter().all(Result::is_ok), "{results:?}");
    assert!(
        matches!(results[200], Err(AddError::Refused(_))),
        "없는 세트는 커널이 거절해야 합니다: {:?}",
        results[200]
    );
}
