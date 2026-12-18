use super::*;
use std::time::Duration;

use onetdns_core::test_sockets::deadline_accept;

use crate::zones::secondary::admission::SecondaryXfrAdmission;
use crate::zones::secondary::testing::admitted_xfr;

fn ixfr_fetch(
    address: std::net::SocketAddr,
    current: &onetdns_authority::Zone,
    timeout: Duration,
) -> Result<IxfrFetchResult, String> {
    let io = admitted_xfr(
        SecondaryXfrAdmission::default(),
        address,
        &current.origin().to_ascii_lower(),
        Some(current.clone()),
        timeout,
    )?;
    ixfr_fetch_prepared(current, None, io)
}

fn xfr_record_server(
    records: Vec<onetdns_proto::Record>,
) -> (std::net::SocketAddr, std::thread::JoinHandle<()>) {
    use std::io::{Read, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let mut stream = deadline_accept(&listener);
        let mut length = [0u8; 2];
        stream.read_exact(&mut length).unwrap();
        let mut request_wire = vec![0u8; u16::from_be_bytes(length) as usize];
        stream.read_exact(&mut request_wire).unwrap();
        let request = onetdns_proto::Message::parse(&request_wire).unwrap();
        let mut response = onetdns_proto::Message::default();
        response.header.id = request.header.id;
        response.header.response = true;
        response.header.authoritative = true;
        response.questions = request.questions;
        response.answers = records;
        let wire = response.try_encode().unwrap();
        stream
            .write_all(&(wire.len() as u16).to_be_bytes())
            .unwrap();
        stream.write_all(&wire).unwrap();
    });
    (address, server)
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
    assert!(updated
        .query(&middle.name, middle.rtype)
        .answers
        .iter()
        .any(|record| xfr_rr_equal(record, &middle)));
    assert!(updated
        .query(&final_record.name, final_record.rtype)
        .answers
        .iter()
        .any(|record| xfr_rr_equal(record, &final_record)));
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
    assert!(ixfr_fetch(address, &current, Duration::from_secs(1)).is_err());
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
    let zone = apply_ixfr_records(&current, &transfer).unwrap();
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
        apply_ixfr_records(&current, &deleted_twice).is_err(),
        "한 레코드를 두 번 지웠습니다"
    );
}
