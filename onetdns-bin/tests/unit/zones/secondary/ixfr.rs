use super::*;
use std::time::Duration;

use crate::zones::secondary::testing::{admitted_xfr, xfr_record_server};

fn ixfr_fetch(
    address: std::net::SocketAddr,
    current: &onetdns_authority::Zone,
    timeout: Duration,
) -> Result<IxfrFetchResult, XfrError> {
    let io = admitted_xfr(
        address,
        &current.origin().to_ascii_lower(),
        Some(current.clone()),
        timeout,
    )?;
    ixfr_fetch_prepared(current, None, io)
}

#[test]
fn an_ixfr_answer_is_read_by_its_shape() {
    let version = |serial: u32| {
        onetdns_authority::parse_zone(
            &format!(
                "$ORIGIN shape.test.\n@ IN SOA ns admin {serial} 300 60 86400 60\n@ IN NS ns\n"
            ),
            "shape.test",
        )
        .unwrap()
    };
    let current = version(5);
    let soa = |serial| version(serial).soa_record();
    let ns = version(5).axfr_records().remove(1);
    let read = |answers: &[&Record]| {
        let ended = |size: usize| {
            let mut sequence = IxfrSequence::new(&current);
            let mut ended = Ok(false);
            for chunk in answers.chunks(size) {
                assert_eq!(ended, Ok(false), "끝난 뒤에 메시지가 더 왔습니다");
                let message = Message {
                    answers: chunk.iter().map(|&record| record.clone()).collect(),
                    ..Default::default()
                };
                ended = sequence.accept(&message);
                if ended.is_err() {
                    break;
                }
            }
            let body = match sequence.body {
                None => "none",
                Some(IxfrBody::Full) => "full",
                Some(IxfrBody::Delete(_) | IxfrBody::Add(_)) => "changes",
            };
            ended.map(|ended| (ended, body))
        };
        let whole = ended(answers.len());
        assert_eq!(
            whole,
            ended(1),
            "메시지를 나누는 방식에 따라 다르게 읽었습니다"
        );
        whole
    };
    let ends_with = |body| Ok((true, body));
    assert_eq!(read(&[&soa(5)]), ends_with("none"));
    assert_eq!(read(&[&soa(6), &ns, &soa(6)]), ends_with("full"));
    assert_eq!(
        read(&[&soa(6), &soa(6)]),
        ends_with("full"),
        "SOA 두 개뿐인 답은 변경 목록이 아닙니다"
    );
    assert_eq!(
        read(&[
            &soa(7),
            &soa(5),
            &soa(6),
            &ns,
            &soa(6),
            &ns,
            &soa(7),
            &soa(7)
        ]),
        ends_with("changes")
    );
    assert_eq!(read(&[&soa(7), &soa(5), &soa(6)]), Ok((false, "changes")));

    for (case, answers) in [
        ("보유한 것보다 오래된 답", vec![soa(4)]),
        ("SOA 로 시작하지 않는 답", vec![ns.clone(), soa(6)]),
        (
            "serial 이 늘지 않는 변경",
            vec![soa(7), soa(5), soa(5), soa(5), soa(7), soa(7)],
        ),
        (
            "serial 이 줄어드는 변경",
            vec![soa(7), soa(5), soa(4), soa(4), soa(7), soa(7)],
        ),
        (
            "앞 변경이 끝난 serial 에서 시작하지 않는 변경",
            vec![soa(8), soa(5), soa(6), soa(7), soa(8), soa(8)],
        ),
        (
            "처음과 다른 SOA 로 닫은 전체 전송",
            vec![soa(7), ns.clone(), soa(6)],
        ),
    ] {
        let answers: Vec<&Record> = answers.iter().collect();
        assert!(read(&answers).is_err(), "{case}을 받았습니다");
    }
    let trailing = Message {
        answers: vec![soa(6), ns.clone(), soa(6), ns],
        ..Default::default()
    };
    assert!(
        IxfrSequence::new(&current).accept(&trailing).is_err(),
        "닫는 SOA 뒤에 레코드가 더 있는 답을 받았습니다"
    );
}

#[test]
fn ixfr_client_applies_ordered_deltas_and_rejects_impossible_delete() {
    use onetdns_proto::{Name, RData, Record, Soa};
    let current = onetdns_authority::parse_zone(
        "$ORIGIN ix-client.test.\n@ IN SOA ns admin 10 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\nold IN A 192.0.2.10\n",
        "ix-client.test",
    )
    .unwrap();
    let origin = current.origin().clone();
    let soa = |serial| {
        Record::new(
            origin.clone(),
            300,
            RData::soa(Soa {
                mname: Name::from_str("ns.ix-client.test").unwrap(),
                rname: Name::from_str("admin.ix-client.test").unwrap(),
                serial,
                refresh: 300,
                retry: 60,
                expire: 86400,
                minimum: 60,
            }),
        )
    };
    let old = Record::new(
        Name::from_str("old.ix-client.test").unwrap(),
        300,
        RData::A("192.0.2.10".parse().unwrap()),
    );
    let middle = Record::new(
        Name::from_str("middle.ix-client.test").unwrap(),
        120,
        RData::A("192.0.2.11".parse().unwrap()),
    );
    let final_record = Record::new(
        Name::from_str("final.ix-client.test").unwrap(),
        60,
        RData::A("192.0.2.12".parse().unwrap()),
    );
    let (address, server) = xfr_record_server(vec![
        soa(12),
        soa(10),
        old,
        soa(11),
        middle.clone(),
        soa(11),
        soa(12),
        final_record.clone(),
        soa(12),
    ]);
    let updated = match ixfr_fetch(address, &current, Duration::from_secs(1)).unwrap() {
        IxfrFetchResult::Incremental(zone) => zone,
        _ => panic!("incremental IXFR 기대"),
    };
    server.join().unwrap();
    assert_eq!(updated.soa().serial, 12);
    for added in [&middle, &final_record] {
        assert_eq!(
            updated.query(&added.name, added.rtype).answers,
            std::slice::from_ref(added)
        );
    }
    assert!(updated
        .query(
            &Name::from_str("old.ix-client.test").unwrap(),
            onetdns_proto::RecordType::A
        )
        .answers
        .is_empty());

    let missing = Record::new(
        Name::from_str("missing.ix-client.test").unwrap(),
        300,
        RData::A("192.0.2.99".parse().unwrap()),
    );
    let (address, server) = xfr_record_server(vec![soa(11), soa(10), missing, soa(11), soa(11)]);
    assert!(
        matches!(
            ixfr_fetch(address, &current, Duration::from_secs(1)),
            Err(XfrError::Diverged)
        ),
        "보유한 사본에 없는 레코드를 지우라는 변경은 사본이 어긋났다는 뜻입니다"
    );
    server.join().unwrap();
    assert_eq!(
        current.soa().serial,
        10,
        "실패한 delta는 원본 zone을 변경하지 않음"
    );
}

#[test]
fn ixfr_client_handles_unchanged_and_full_fallback() {
    let current = onetdns_authority::parse_zone(
        "$ORIGIN ix-fallback.test.\n@ IN SOA ns admin 20 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\n",
        "ix-fallback.test",
    )
    .unwrap();
    let current_soa = current.soa_record();
    let (address, server) = xfr_record_server(vec![current_soa]);
    assert!(matches!(
        ixfr_fetch(address, &current, Duration::from_secs(1)).unwrap(),
        IxfrFetchResult::Unchanged
    ));
    server.join().unwrap();

    let replacement = onetdns_authority::parse_zone(
        "$ORIGIN ix-fallback.test.\n@ IN SOA ns admin 21 300 60 86400 60\n@ IN NS ns\nns IN A 192.0.2.1\nnew IN A 192.0.2.21\n",
        "ix-fallback.test",
    )
    .unwrap();
    let (address, server) = xfr_record_server(replacement.axfr_records());
    let fetched = ixfr_fetch(address, &current, Duration::from_secs(1)).unwrap();
    server.join().unwrap();
    assert!(matches!(fetched, IxfrFetchResult::Full(zone) if zone.soa().serial == 21));
}

#[test]
/// Each change finds its record by `Record::canonical_key`: a delete matches without regard to
/// case, a record added in one section can be deleted in a later one, adding a record the zone
/// holds changes only its TTL, and a record deleted once cannot be deleted again.
fn ixfr_changes_find_their_records_by_key() {
    use onetdns_proto::{Name, RData, Record, RecordType, Soa};
    let current = onetdns_authority::parse_zone(
        "$ORIGIN keyed.test.\n@ 300 IN SOA ns admin 1 300 60 86400 60\n@ 300 IN NS ns\nns 300 IN A 192.0.2.1\nmx 300 IN MX 10 Mail.keyed.test.\n",
        "keyed.test",
    )
    .unwrap();
    let name = |text: &str| Name::from_str(text).unwrap();
    let soa = |serial| {
        Record::new(
            name("keyed.test"),
            300,
            RData::soa(Soa {
                mname: name("ns.keyed.test"),
                rname: name("admin.keyed.test"),
                serial,
                refresh: 300,
                retry: 60,
                expire: 86400,
                minimum: 60,
            }),
        )
    };
    let mx = Record::new(
        name("MX.keyed.test"),
        300,
        RData::Mx {
            preference: 10,
            exchange: name("mail.KEYED.test"),
        },
    );
    let added = Record::new(
        name("new.keyed.test"),
        60,
        RData::A("192.0.2.2".parse().unwrap()),
    );
    let ns = Record::new(
        name("ns.keyed.test"),
        900,
        RData::A("192.0.2.1".parse().unwrap()),
    );
    let transfer = [
        soa(3),
        soa(1),
        mx.clone(),
        soa(2),
        added.clone(),
        ns,
        soa(2),
        added,
        soa(3),
        soa(3),
    ];
    let zone = apply_ixfr_records(&current, &transfer, &share()).unwrap();
    let ttls = |owner: &str, rtype| -> Vec<u32> {
        zone.query(&name(owner), rtype)
            .answers
            .iter()
            .map(|record| record.ttl)
            .collect()
    };
    assert_eq!(zone.soa().serial, 3);
    assert!(
        ttls("mx.keyed.test", RecordType::MX).is_empty(),
        "대소문자만 다른 MX 를 지우지 못했습니다"
    );
    assert!(
        ttls("new.keyed.test", RecordType::A).is_empty(),
        "앞 구간에서 더한 레코드를 뒤 구간에서 지우지 못했습니다"
    );
    assert_eq!(
        ttls("ns.keyed.test", RecordType::A),
        [900],
        "이미 있는 레코드를 더하면 수명만 바뀌어야 합니다"
    );
    assert_eq!(
        zone.axfr_records().len(),
        4,
        "SOA 와 NS, A 만 남아야 합니다"
    );

    let deleted_twice = [soa(2), soa(1), mx.clone(), mx, soa(2), soa(2)];
    assert!(
        apply_ixfr_records(&current, &deleted_twice, &share()).is_err(),
        "한 레코드를 두 번 지웠습니다"
    );
}

#[test]
fn the_names_and_records_of_a_change_are_paid_for_while_it_is_applied() {
    let origin = [["l"; 60].concat(), ["m"; 60].concat(), ["n"; 60].concat()].join(".");
    let version = |serial: u32, hosts: u32| {
        let hosts: String = (0..hosts)
            .map(|host| format!("h{host} 60 A 192.0.2.{host}\n"))
            .collect();
        onetdns_authority::parse_zone(
            &format!("@ 60 SOA ns admin {serial} 300 60 86400 60\n@ 60 NS ns\n{hosts}"),
            &origin,
        )
        .unwrap()
    };
    let (old, new) = (version(1, 0), version(2, 100));
    let mut transfer = vec![new.soa_record(), old.soa_record(), new.soa_record()];
    transfer.extend(new.axfr_records().split_off(2));
    let index = share();
    let applied = apply_ixfr_records(&old, &transfer, &index).unwrap();
    assert_eq!(applied.axfr_records(), new.axfr_records());
    let least: usize = transfer[3..transfer.len() - 1]
        .iter()
        .map(|record| {
            let (owner, key) = (record.name.canonical_key(), record.canonical_key());
            let entries = size_of::<Vec<u8>>() + size_of::<(Vec<u8>, Net)>();
            owner.capacity() + key.capacity() + entries
        })
        .sum();
    assert!(index.held() >= least, "{} < {least}", index.held());
}
