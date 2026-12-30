//! Dynamic updates: prerequisites, update records, serials, zone files, and the IXFR after them.

use super::*;
use onetdns_core::test_scratch::ScratchDir;

mod signed;

#[test]
fn ddns_update_applies_and_bumps_serial() {
    let (store, srv, _file) = ddns_server(
        "$ORIGIN example.com.\n$TTL 300\n@ IN SOA ns1 admin 1 300 60 86400 60\n@ IN NS ns1\nns1 IN A 10.0.0.1\n",
        "example.com",
    );
    let tcp = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: None,
        auth_identity: None,
    };

    let mut up = Message::default();
    up.header.id = 0x77;
    up.header.opcode = 5;
    up.questions = vec![onetdns_proto::Question {
        name: ApName::from_str("example.com").unwrap(),
        qtype: ApRt::SOA,
        qclass: DnsClass::IN,
    }];

    up.answers.push(ApRecord {
        name: ApName::from_str("ns1.example.com").unwrap(),
        rtype: ApRt::A,
        class: DnsClass(255),
        ttl: 0,
        rdata: ApRData::Unknown(ApRt::A.0, vec![]),
    });

    up.authorities.push(ApRecord::new(
        ApName::from_str("www.example.com").unwrap(),
        120,
        ApRData::A(Ipv4Addr::new(10, 0, 0, 9)),
    ));
    let resp = srv.handle(&up, &tcp).unwrap();
    assert_eq!(resp.header.rcode, ResponseCode::NoError.0, "UPDATE 성공");

    let z = store.load();
    let zone = z.zones().next().unwrap().clone();
    assert_eq!(zone.soa().serial, 2, "serial+1");
    let q = zone.query(&ApName::from_str("www.example.com").unwrap(), ApRt::A);
    assert!(q
        .answers
        .iter()
        .any(|r| r.rdata == ApRData::A(Ipv4Addr::new(10, 0, 0, 9))));

    let other = RequestCtx {
        src: "192.168.1.9:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: None,
        auth_identity: None,
    };
    let resp = srv.handle(&up, &other).unwrap();
    assert_eq!(resp.header.rcode, ResponseCode::Refused.0, "ACL 밖 거부");

    let mut bad = up.clone();
    bad.answers[0].name = ApName::from_str("nope.example.com").unwrap();
    let resp = srv.handle(&bad, &tcp).unwrap();
    assert_eq!(resp.header.rcode, 8, "전제 실패 NXRRSET");
}

#[test]
fn ddns_finds_the_zone_without_case() {
    let (store, srv, file) = ddns_server(
        "$ORIGIN example.com.\n$TTL 300\n@ IN SOA ns1 admin 1 300 60 86400 60\n@ IN NS ns1\nns1 IN A 10.0.0.1\n",
        "example.com",
    );
    let tcp = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: None,
        auth_identity: None,
    };
    let mut up = Message::default();
    up.header.opcode = 5;
    up.questions.push(onetdns_proto::Question {
        name: ApName::from_str("EXAMPLE.Com").unwrap(),
        qtype: ApRt::SOA,
        qclass: DnsClass::IN,
    });
    up.authorities.push(ApRecord::new(
        ApName::from_str("www.example.com").unwrap(),
        120,
        ApRData::A(Ipv4Addr::new(10, 0, 0, 9)),
    ));

    assert_eq!(
        srv.handle(&up, &tcp).unwrap().header.rcode,
        ResponseCode::NoError.0,
        "영역 이름은 대소문자를 가리지 않고 찾아야 합니다"
    );
    assert_eq!(store.load().zones().next().unwrap().soa().serial, 2);
    assert!(
        std::fs::read_to_string(&file.path).unwrap().contains("www"),
        "바뀐 영역은 그 영역의 파일에 저장해야 합니다"
    );
}

#[test]
/// A malformed one getting through would break the zone.
fn ddns_enforces_prerequisite_sets_and_update_record_shape() {
    let (store, srv, _file) = ddns_server(
        "$ORIGIN example.com.\n$TTL 300\n@ IN SOA ns1 admin 10 300 60 86400 60\n@ IN NS ns1\nns1 IN A 10.0.0.1\nmulti IN A 10.0.0.2\nmulti IN A 10.0.0.3\n",
        "example.com",
    );
    let tcp = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: None,
        auth_identity: None,
    };
    let mut update = Message::default();
    update.header.opcode = 5;
    update.questions.push(onetdns_proto::Question {
        name: ApName::from_str("example.com").unwrap(),
        qtype: ApRt::SOA,
        qclass: DnsClass::IN,
    });
    update.answers.push(ApRecord::new(
        ApName::from_str("multi.example.com").unwrap(),
        0,
        ApRData::A(Ipv4Addr::new(10, 0, 0, 2)),
    ));
    assert_eq!(
        srv.handle(&update, &tcp).unwrap().header.rcode,
        8,
        "부분집합은 value-dependent prerequisite를 만족하지 않음"
    );

    update.answers.push(ApRecord::new(
        ApName::from_str("multi.example.com").unwrap(),
        0,
        ApRData::A(Ipv4Addr::new(10, 0, 0, 3)),
    ));
    assert_eq!(
        srv.handle(&update, &tcp).unwrap().header.rcode,
        ResponseCode::NoError.0
    );
    assert_eq!(
        store.load().zones().next().unwrap().soa().serial,
        10,
        "무변경 UPDATE"
    );

    update.answers[0].name = ApName::from_str("outside.test").unwrap();
    assert_eq!(srv.handle(&update, &tcp).unwrap().header.rcode, 10);

    update.answers.clear();
    update.authorities.push(ApRecord {
        name: ApName::from_str("multi.example.com").unwrap(),
        rtype: ApRt::A,
        class: DnsClass(255),
        ttl: 1,
        rdata: ApRData::Unknown(ApRt::A.0, vec![]),
    });
    assert_eq!(
        srv.handle(&update, &tcp).unwrap().header.rcode,
        ResponseCode::FormErr.0,
        "CLASS=ANY 삭제는 TTL=0이어야 함"
    );
    assert_eq!(store.load().zones().next().unwrap().soa().serial, 10);

    update.authorities[0].ttl = 0;
    update.authorities[0].rtype = ApRt(252);
    update.authorities[0].rdata = ApRData::Unknown(252, vec![]);
    assert_eq!(
        srv.handle(&update, &tcp).unwrap().header.rcode,
        ResponseCode::FormErr.0,
        "QTYPE/meta-type은 UPDATE 레코드로 사용할 수 없습니다"
    );

    let transferred = store.load().zones().next().unwrap().clone();
    let transferred = transferred.with_source_name("secondary".into());
    let store = onetdns_authority::ZoneStore::from_iter([transferred]);
    let secondary = server("")
        .with_xfr(
            Arc::new(SnapshotCell::new(Arc::new(store))),
            vec!["127.0.0.0/8".parse().unwrap()],
        )
        .with_ddns(vec!["127.0.0.0/8".parse().unwrap()], false);
    update.answers.clear();
    update.authorities.clear();
    assert_eq!(
        secondary.handle(&update, &tcp).unwrap().header.rcode,
        9,
        "secondary 복제 zone은 로컬 DDNS 수정 불가"
    );
}

#[test]
/// An update arriving before the watcher noticed a file change would write the old in-memory zone
/// plus the update, losing the outside edit, and the watcher would later read the overwritten file.
fn ddns_refuses_to_overwrite_an_externally_edited_zone_file() {
    let dir = ScratchDir::new();
    let path = dir.join("example.com.zone");
    std::fs::write(
        &path,
        "$ORIGIN example.com.\n$TTL 300\n@ IN SOA ns1 admin 1 300 60 86400 60\n@ IN NS ns1\nns1 IN A 10.0.0.1\n",
    )
    .unwrap();
    let zs = onetdns_authority::ZoneStore::from_iter([onetdns_authority::source::load_zone_file(
        &path,
        "example.com",
    )
    .unwrap()]);
    let store = Arc::new(SnapshotCell::new(Arc::new(zs)));
    let origin = ApName::from_str("example.com").unwrap();
    let srv = server("")
        .with_xfr(store.clone(), vec!["127.0.0.0/8".parse().unwrap()])
        .with_ddns(vec!["127.0.0.0/8".parse().unwrap()], false);
    let tcp = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: None,
        auth_identity: None,
    };
    let add = |name: &str, last: u8| {
        let mut up = Message::default();
        up.header.opcode = 5;
        up.questions.push(onetdns_proto::Question {
            name: origin.clone(),
            qtype: ApRt::SOA,
            qclass: DnsClass::IN,
        });
        up.authorities.push(ApRecord::new(
            ApName::from_str(name).unwrap(),
            120,
            ApRData::A(Ipv4Addr::new(10, 0, 0, last)),
        ));
        up
    };

    let first = srv.handle(&add("www.example.com", 9), &tcp).unwrap();
    assert_eq!(first.header.rcode, ResponseCode::NoError.0);
    let second = srv.handle(&add("api.example.com", 10), &tcp).unwrap();
    assert_eq!(
        second.header.rcode,
        ResponseCode::NoError.0,
        "the server's own write must not count as an outside edit"
    );
    assert!(std::fs::read_to_string(&path)
        .unwrap()
        .contains("api.example.com"));

    let edited = "$ORIGIN example.com.\n$TTL 300\n@ IN SOA ns1 admin 20 300 60 86400 60\n@ IN NS ns1\nns1 IN A 10.0.0.1\nhand IN A 10.0.0.20\n";
    std::fs::write(&path, edited).unwrap();
    let refused = srv.handle(&add("late.example.com", 11), &tcp).unwrap();
    assert_eq!(refused.header.rcode, ResponseCode::ServFail.0);
    assert_eq!(std::fs::read_to_string(&path).unwrap(), edited);
    assert_eq!(store.load().zones().next().unwrap().soa().serial, 3);
}

#[test]
/// A config apply moves the zone to a copy of its file while an update waits for the change lock.
/// The copy matches the old file, so only the zone read under the lock sends the update to it.
fn ddns_waiting_out_a_config_apply_saves_to_the_file_the_new_config_names() {
    let text = "$ORIGIN moved.test.\n$TTL 300\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 10.0.0.1\n";
    let (store, srv, old) = ddns_server(text, "moved.test");
    let copy_dir = ScratchDir::new();
    let copy = copy_dir.join("moved.test.zone");
    std::fs::write(&copy, text).unwrap();
    let srv = Arc::new(srv);

    let held = srv.ledger.lock().unwrap();
    let update = {
        let srv = srv.clone();
        std::thread::spawn(move || {
            let added = ApRecord::new(
                ApName::from_str("added.moved.test").unwrap(),
                120,
                ApRData::A(Ipv4Addr::new(10, 0, 0, 9)),
            );
            let tcp = RequestCtx {
                src: "127.0.0.1:5555".parse().unwrap(),
                transport: RtTransport::Do53Tcp,
                raw: None,
                auth_identity: None,
            };
            srv.handle(&ddns_update_to("moved.test", vec![added]), &tcp)
                .map(|answer| answer.header.rcode)
        })
    };
    std::thread::sleep(std::time::Duration::from_secs(1));
    // What the apply does under the lock: it serves the zone read from the copy.
    store.store(Arc::new(onetdns_authority::ZoneStore::from_iter([
        onetdns_authority::source::load_zone_file(&copy, "moved.test").unwrap(),
    ])));
    drop(held);

    assert_eq!(update.join().unwrap(), Some(ResponseCode::NoError.0));
    assert_eq!(
        std::fs::read_to_string(&old.path).unwrap(),
        text,
        "새 설정이 더는 가리키지 않는 옛 영역 파일에 갱신을 저장했습니다"
    );
    assert!(std::fs::read_to_string(&copy)
        .unwrap()
        .contains("added.moved.test"));
}

/// Deletes the file on drop.
struct UpdateZoneFile {
    _dir: ScratchDir,
    path: std::path::PathBuf,
}

impl UpdateZoneFile {
    /// Writes the zone text to a temporary file and returns the zone read back from it.
    fn new(text: &str, origin: &str) -> (Self, onetdns_authority::Zone) {
        let dir = ScratchDir::new();
        let path = dir.join(format!("{origin}.zone"));
        std::fs::write(&path, text).unwrap();
        let zone = onetdns_authority::source::load_zone_file(&path, origin).unwrap();
        (Self { _dir: dir, path }, zone)
    }
}

#[test]
/// An update that leaves every RRset as the zone serves it, names without case and the set's TTL,
/// changes nothing: the serial stays.
fn an_update_that_leaves_the_served_records_alone_keeps_the_serial() {
    let tcp = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: None,
        auth_identity: None,
    };
    let (store, srv, _file) = ddns_server(
        "$ORIGIN same.test.\n$TTL 300\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 10.0.0.1\nwww IN A 10.0.0.2\nwww IN A 10.0.0.3\n",
        "same.test",
    );
    let a = |owner: &str, ttl: u32, last: u8| {
        ApRecord::new(
            ApName::from_str(owner).unwrap(),
            ttl,
            ApRData::A(Ipv4Addr::new(10, 0, 0, last)),
        )
    };
    let serial = || store.load().zones().next().unwrap().soa().serial;
    for (change, record) in [
        ("이름의 대소문자", a("WWW.same.test", 300, 2)),
        ("집합의 TTL 보다 긴 TTL", a("www.same.test", 600, 3)),
    ] {
        let update = ddns_update_to("same.test", vec![record]);
        assert_eq!(srv.handle(&update, &tcp).unwrap().header.rcode, 0);
        assert_eq!(serial(), 1, "{change}만 다른 갱신이 serial 을 올렸습니다");
    }
    let update = ddns_update_to("same.test", vec![a("www.same.test", 60, 3)]);
    assert_eq!(srv.handle(&update, &tcp).unwrap().header.rcode, 0);
    assert_ne!(
        serial(),
        1,
        "대조군이 무효입니다: 집합의 TTL 을 낮춘 갱신은 변경입니다"
    );
}

fn ddns_server(
    text: &str,
    origin: &str,
) -> (
    Arc<SnapshotCell<onetdns_authority::ZoneStore>>,
    NativeServer,
    UpdateZoneFile,
) {
    let (file, zone) = UpdateZoneFile::new(text, origin);
    let zs = onetdns_authority::ZoneStore::from_iter([zone]);
    let store = Arc::new(SnapshotCell::new(Arc::new(zs)));
    let srv = server("")
        .with_xfr(store.clone(), vec!["127.0.0.0/8".parse().unwrap()])
        .with_ddns(vec!["127.0.0.0/8".parse().unwrap()], false);
    (store, srv, file)
}

#[test]
/// A zone saved with a digest that no longer matches is refused by the next load.
fn ddns_keeps_the_zone_digest_the_next_load_checks() {
    let mut records = onetdns_authority::parse_records(
        &format!(
            "@ IN SOA ns admin 10 300 60 86400 60\n@ IN NS ns\nns IN A 10.0.0.1\n@ IN ZONEMD 10 1 1 {}\n",
            "00".repeat(48)
        ),
        "digest.test",
    )
    .unwrap()
    .into_records();
    onetdns_dnssec::refresh_zonemd(&mut records);
    let text = crate::zones::testing::master_text(
        &onetdns_authority::Zone::from_records(records).unwrap(),
    );
    let (store, srv, file) = ddns_server(&text, "digest.test");
    let mut settings = (*srv.authority.load()).clone();
    settings.zonemd = crate::zones::ZonemdPolicy::of(&onetdns_config::Config {
        zonemd_check: true,
        zonemd_reject_absence: true,
        ..Default::default()
    });
    srv.replace_authority(settings);
    let tcp = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: None,
        auth_identity: None,
    };
    let host = ApRecord::new(
        ApName::from_str("www.digest.test").unwrap(),
        300,
        ApRData::A(Ipv4Addr::new(10, 0, 0, 9)),
    );
    let drop_digest = ApRecord {
        name: ApName::from_str("digest.test").unwrap(),
        rtype: ApRt(onetdns_dnssec::ZONEMD_TYPE),
        class: DnsClass(255),
        ttl: 0,
        rdata: ApRData::Unknown(onetdns_dnssec::ZONEMD_TYPE, vec![]),
    };
    for (record, rcode) in [
        (host, ResponseCode::NoError),
        (drop_digest, ResponseCode::Refused),
    ] {
        let update = ddns_update_to("digest.test", vec![record]);
        assert_eq!(srv.handle(&update, &tcp).unwrap().header.rcode, rcode.0);
        let saved = std::fs::read_to_string(&file.path).unwrap();
        for zone in [
            onetdns_authority::parse_zone(&saved, "digest.test").unwrap(),
            store.load().zones().next().unwrap().clone(),
        ] {
            assert_eq!(
                onetdns_dnssec::verify_zonemd(&zone.axfr_records(), zone.origin(), 11),
                onetdns_dnssec::ZonemdResult::Verified,
                "갱신한 영역의 다이제스트가 영역과 맞지 않습니다"
            );
        }
    }
}

fn ddns_fixture() -> (
    Arc<SnapshotCell<onetdns_authority::ZoneStore>>,
    NativeServer,
    UpdateZoneFile,
) {
    ddns_server(
        "$ORIGIN skip.test.\n$TTL 300\n@ IN SOA ns admin 10 300 60 86400 60\n@ IN NS ns\nns IN A 10.0.0.1\nmulti IN A 10.0.0.2\nsub IN NS ns.sub\nns.sub IN A 10.0.0.5\n",
        "skip.test",
    )
}

fn ddns_update(records: Vec<ApRecord>) -> Message {
    ddns_update_to("skip.test", records)
}

fn ddns_update_to(zone: &str, records: Vec<ApRecord>) -> Message {
    let mut m = Message::default();
    m.header.opcode = 5;
    m.questions.push(onetdns_proto::Question {
        name: ApName::from_str(zone).unwrap(),
        qtype: ApRt::SOA,
        qclass: DnsClass::IN,
    });
    m.authorities = records;
    m
}

fn ddns_count(
    store: &Arc<SnapshotCell<onetdns_authority::ZoneStore>>,
    name: &str,
    rtype: ApRt,
) -> usize {
    store
        .load()
        .zones()
        .next()
        .unwrap()
        .query(&ApName::from_str(name).unwrap(), rtype)
        .answers
        .iter()
        .filter(|r| r.rtype == rtype)
        .count()
}

#[test]
/// RFC 2136 says an add that would make a CNAME coexist with other data, or a delete of the apex's
/// last NS, skips only that RR, processes the rest, and answers NOERROR; failing the whole message
/// would drop the valid updates with it.
///
/// The last NS of a delegation must be deletable; applying the apex rule would make a delegation
/// impossible to remove.
#[expect(clippy::too_many_lines)]
fn ddns_skips_only_the_conflicting_record() {
    let tcp = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: None,
        auth_identity: None,
    };

    let (store, srv, _file) = ddns_fixture();
    let resp = srv
        .handle(
            &ddns_update(vec![
                ApRecord::new(
                    ApName::from_str("multi.skip.test").unwrap(),
                    60,
                    ApRData::Cname(ApName::from_str("t.skip.test").unwrap()),
                ),
                ApRecord::new(
                    ApName::from_str("fresh.skip.test").unwrap(),
                    60,
                    ApRData::A(Ipv4Addr::new(10, 0, 0, 9)),
                ),
            ]),
            &tcp,
        )
        .unwrap();
    assert_eq!(
        resp.header.rcode,
        ResponseCode::NoError.0,
        "공존할 수 없는 CNAME 하나 때문에 메시지 전체를 실패시키지 않습니다"
    );
    assert_eq!(
        ddns_count(&store, "multi.skip.test", ApRt::CNAME),
        0,
        "다른 데이터가 있는 이름에는 CNAME 을 넣지 않습니다"
    );
    assert_eq!(ddns_count(&store, "multi.skip.test", ApRt::A), 1);
    assert_eq!(
        ddns_count(&store, "fresh.skip.test", ApRt::A),
        1,
        "같은 메시지의 멀쩡한 갱신은 그대로 적용합니다"
    );

    let (store, srv, _file) = ddns_fixture();
    let cname = ApRecord::new(
        ApName::from_str("c1.skip.test").unwrap(),
        60,
        ApRData::Cname(ApName::from_str("t1.skip.test").unwrap()),
    );
    assert_eq!(
        srv.handle(&ddns_update(vec![cname]), &tcp)
            .unwrap()
            .header
            .rcode,
        ResponseCode::NoError.0
    );
    let resp = srv
        .handle(
            &ddns_update(vec![
                ApRecord::new(
                    ApName::from_str("c1.skip.test").unwrap(),
                    60,
                    ApRData::A(Ipv4Addr::new(10, 0, 0, 8)),
                ),
                ApRecord::new(
                    ApName::from_str("c1.skip.test").unwrap(),
                    60,
                    ApRData::Cname(ApName::from_str("t2.skip.test").unwrap()),
                ),
            ]),
            &tcp,
        )
        .unwrap();
    assert_eq!(resp.header.rcode, ResponseCode::NoError.0);
    assert_eq!(
        ddns_count(&store, "c1.skip.test", ApRt::A),
        0,
        "CNAME 이 있는 이름에는 다른 종류를 넣지 않습니다"
    );
    let cnames = store
        .load()
        .zones()
        .next()
        .unwrap()
        .query(&ApName::from_str("c1.skip.test").unwrap(), ApRt::CNAME)
        .answers
        .iter()
        .filter_map(|r| match &r.rdata {
            ApRData::Cname(target) => Some(target.to_ascii_lower()),
            _ => None,
        })
        .collect::<Vec<_>>();
    assert_eq!(
        cnames,
        vec!["t2.skip.test".to_string()],
        "CNAME 은 하나만 둘 수 있어 새 값이 이전 값을 대체합니다"
    );

    let (store, srv, _file) = ddns_fixture();
    let drop_ns = |owner: &str, target: &str| ApRecord {
        name: ApName::from_str(owner).unwrap(),
        rtype: ApRt::NS,
        class: DnsClass(254),
        ttl: 0,
        rdata: ApRData::Ns(ApName::from_str(target).unwrap()),
    };
    assert_eq!(
        srv.handle(
            &ddns_update(vec![drop_ns("skip.test", "ns.skip.test")]),
            &tcp
        )
        .unwrap()
        .header
        .rcode,
        ResponseCode::NoError.0,
        "정점의 마지막 NS 삭제는 건너뛰되 실패로 답하지 않습니다"
    );
    assert_eq!(
        ddns_count(&store, "skip.test", ApRt::NS),
        1,
        "정점에 권한 서버가 하나도 없는 영역을 만들지 않습니다"
    );

    assert_eq!(
        srv.handle(
            &ddns_update(vec![drop_ns("sub.skip.test", "ns.sub.skip.test")]),
            &tcp
        )
        .unwrap()
        .header
        .rcode,
        ResponseCode::NoError.0
    );
    assert_eq!(
        store
            .load()
            .zones()
            .next()
            .unwrap()
            .query(&ApName::from_str("sub.skip.test").unwrap(), ApRt::NS)
            .answers
            .len(),
        0,
        "위임의 마지막 NS 는 지워야 위임을 걷을 수 있습니다"
    );

    let (store, srv, _file) = ddns_fixture();
    let wks = |bitmap: u8| ApRecord {
        name: ApName::from_str("wks.skip.test").unwrap(),
        rtype: ApRt(11),
        class: DnsClass::IN,
        ttl: 60,
        rdata: ApRData::Unknown(11, vec![10, 0, 0, 7, 6, 0, 0, 0, bitmap]),
    };
    assert_eq!(
        srv.handle(&ddns_update(vec![wks(0x02)]), &tcp)
            .unwrap()
            .header
            .rcode,
        ResponseCode::NoError.0
    );
    assert_eq!(
        srv.handle(&ddns_update(vec![wks(0x04)]), &tcp)
            .unwrap()
            .header
            .rcode,
        ResponseCode::NoError.0
    );
    assert_eq!(
        ddns_count(&store, "wks.skip.test", ApRt(11)),
        1,
        "주소와 프로토콜이 같은 WKS 는 하나만 둘 수 있어 덧붙지 않습니다"
    );
}

#[test]
/// Each RFC 2136 prerequisite fails with its own rcode, and a malformed one is a format error.
/// Either way the zone stays as it was.
fn ddns_prerequisites_fail_with_their_own_rcode() {
    let tcp = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: None,
        auth_identity: None,
    };
    let (store, srv, _file) = ddns_fixture();
    let pre = |owner: &str, class: u16, rtype: ApRt| ApRecord {
        name: ApName::from_str(owner).unwrap(),
        rtype,
        class: DnsClass(class),
        ttl: 0,
        rdata: ApRData::Unknown(rtype.0, vec![]),
    };
    let any = ApRt(255);
    let mut timed = pre("multi.skip.test", 255, ApRt::A);
    timed.ttl = 1;
    let mut valued = pre("multi.skip.test", 255, ApRt::A);
    valued.rdata = ApRData::A(Ipv4Addr::new(10, 0, 0, 2));
    let ok = ResponseCode::NoError.0;
    let form = ResponseCode::FormErr.0;
    let cases = [
        ("있는 RRset", vec![pre("multi.skip.test", 255, ApRt::A)], ok),
        (
            "없는 RRset 은 NXRRSET",
            vec![pre("multi.skip.test", 255, ApRt::AAAA)],
            8,
        ),
        ("있는 이름", vec![pre("multi.skip.test", 255, any)], ok),
        (
            "없는 이름은 NXDOMAIN",
            vec![pre("absent.skip.test", 255, any)],
            3,
        ),
        (
            "없어야 할 이름",
            vec![pre("absent.skip.test", 254, any)],
            ok,
        ),
        (
            "있는 이름은 YXDOMAIN",
            vec![pre("multi.skip.test", 254, any)],
            6,
        ),
        (
            "없어야 할 RRset",
            vec![pre("multi.skip.test", 254, ApRt::AAAA)],
            ok,
        ),
        (
            "있는 RRset 은 YXRRSET",
            vec![pre("multi.skip.test", 254, ApRt::A)],
            7,
        ),
        ("TTL 이 0 이 아님", vec![timed], form),
        ("ANY 선행조건에 RDATA", vec![valued], form),
        (
            "IN 선행조건에 ANY 종류",
            vec![pre("multi.skip.test", 1, any)],
            form,
        ),
        (
            "알 수 없는 클래스",
            vec![pre("multi.skip.test", 3, ApRt::A)],
            form,
        ),
        (
            "금지된 종류",
            vec![pre("multi.skip.test", 255, ApRt(250))],
            form,
        ),
        (
            "한 RRset 에 서로 다른 클래스",
            vec![
                pre("multi.skip.test", 255, ApRt::A),
                pre("multi.skip.test", 254, ApRt::A),
            ],
            form,
        ),
    ];
    for (label, prerequisites, rcode) in cases {
        let mut update = ddns_update(vec![]);
        update.answers = prerequisites;
        assert_eq!(
            srv.handle(&update, &tcp).unwrap().header.rcode,
            rcode,
            "{label}"
        );
        assert_eq!(
            store.load().zones().next().unwrap().soa().serial,
            10,
            "{label}: 영역은 그대로입니다"
        );
    }
}

#[test]
/// RFC 2136 deletes leave the apex SOA and NS in place, since a zone without them cannot be served.
/// Elsewhere a delete removes the whole name, one RRset, or one RR.
fn ddns_deletes_keep_the_apex_soa_and_ns() {
    let tcp = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: None,
        auth_identity: None,
    };
    let (store, srv, _file) = ddns_server(
        "$ORIGIN skip.test.\n$TTL 300\n@ IN SOA ns admin 10 300 60 86400 60\n@ IN NS ns\n@ IN TXT \"apex\"\nns IN A 10.0.0.1\nmulti IN A 10.0.0.2\nmulti IN A 10.0.0.3\nhost IN A 10.0.0.4\nhost IN TXT \"host\"\n",
        "skip.test",
    );
    let delete = |owner: &str, class: u16, rtype: ApRt, rdata: ApRData| ApRecord {
        name: ApName::from_str(owner).unwrap(),
        rtype,
        class: DnsClass(class),
        ttl: 0,
        rdata,
    };
    let empty = |rtype: ApRt| ApRData::Unknown(rtype.0, vec![]);
    let apply = |record: ApRecord| {
        assert_eq!(
            srv.handle(&ddns_update(vec![record]), &tcp)
                .unwrap()
                .header
                .rcode,
            ResponseCode::NoError.0
        );
    };
    let soa = store.load().zones().next().unwrap().soa_record().rdata;

    for record in [
        delete("skip.test", 255, ApRt::SOA, empty(ApRt::SOA)),
        delete("skip.test", 255, ApRt::NS, empty(ApRt::NS)),
        delete("skip.test", 254, ApRt::SOA, soa),
    ] {
        apply(record);
        assert_eq!(
            store.load().zones().next().unwrap().soa().serial,
            10,
            "정점의 SOA 와 NS 를 지우는 요청은 건너뜁니다"
        );
    }

    apply(delete("skip.test", 255, ApRt(255), empty(ApRt(255))));
    assert_eq!(
        ddns_count(&store, "skip.test", ApRt::TXT),
        0,
        "정점의 다른 데이터는 지웁니다"
    );
    assert_eq!(ddns_count(&store, "skip.test", ApRt::SOA), 1);
    assert_eq!(ddns_count(&store, "skip.test", ApRt::NS), 1);

    apply(delete("multi.skip.test", 255, ApRt::A, empty(ApRt::A)));
    assert_eq!(
        ddns_count(&store, "multi.skip.test", ApRt::A),
        0,
        "RRset 을 통째로 지웁니다"
    );

    let host_a = ApRData::A(Ipv4Addr::new(10, 0, 0, 4));
    apply(delete("host.skip.test", 254, ApRt::A, host_a));
    assert_eq!(
        ddns_count(&store, "host.skip.test", ApRt::A),
        0,
        "지정한 RR 을 지웁니다"
    );
    assert_eq!(ddns_count(&store, "host.skip.test", ApRt::TXT), 1);

    apply(delete("host.skip.test", 255, ApRt(255), empty(ApRt(255))));
    assert_eq!(
        ddns_count(&store, "host.skip.test", ApRt::TXT),
        0,
        "이름의 RRset 을 모두 지웁니다"
    );
}

#[test]
/// With a policy, every update RR needs a rule that grants it, the SOA included: a key allowed to
/// change some names must not rewrite the zone's serial and timers.
fn ddns_policy_covers_every_update_record() {
    let tcp = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: None,
        auth_identity: None,
    };
    let (store, srv, _file) = ddns_fixture();
    srv.edit_authority(|authority| {
        authority.update_policy =
            vec![UpdateRule::new(true, "*", "*.skip.test", vec![ApRt::A.0]).unwrap()];
    });
    let rcode = |records: Vec<ApRecord>| {
        srv.handle(&ddns_update(records), &tcp)
            .unwrap()
            .header
            .rcode
    };
    let host =
        |rdata: ApRData| ApRecord::new(ApName::from_str("host.skip.test").unwrap(), 60, rdata);

    assert_eq!(
        rcode(vec![host(ApRData::A(Ipv4Addr::new(10, 0, 0, 9)))]),
        ResponseCode::NoError.0,
        "규칙이 허용한 갱신은 적용합니다"
    );
    assert_eq!(ddns_count(&store, "host.skip.test", ApRt::A), 1);
    assert_eq!(
        rcode(vec![host(ApRData::Txt(vec![b"host".to_vec()]))]),
        ResponseCode::Refused.0,
        "허용하지 않은 종류는 거부합니다"
    );
    assert_eq!(ddns_count(&store, "host.skip.test", ApRt::TXT), 0);

    let serial = store.load().zones().next().unwrap().soa().serial;
    let mut soa = store.load().zones().next().unwrap().soa_record();
    if let ApRData::Soa(s) = &mut soa.rdata {
        s.serial = serial + 5;
    }
    assert_eq!(
        rcode(vec![soa.clone()]),
        ResponseCode::Refused.0,
        "허용받지 않은 SOA 도 바꾸지 못합니다"
    );
    assert_eq!(store.load().zones().next().unwrap().soa().serial, serial);

    srv.edit_authority(|authority| {
        authority
            .update_policy
            .push(UpdateRule::new(true, "*", "skip.test", vec![ApRt::SOA.0]).unwrap());
    });
    assert_eq!(
        rcode(vec![soa]),
        ResponseCode::NoError.0,
        "SOA 를 허용하는 규칙이 있으면 바꿀 수 있습니다"
    );
    assert_eq!(
        store.load().zones().next().unwrap().soa().serial,
        serial + 5
    );
}

#[test]
fn ddns_refuses_a_replayed_signed_update() {
    let (store, srv, _file) = ddns_fixture();
    let key = onetdns_dnssec::tsig::TsigKey::new(
        ApName::from_str("update-key").unwrap(),
        b"0123456789abcdef0123456789abcdef".to_vec(),
    )
    .unwrap();
    let srv = srv.with_tsig(vec![key.clone()], false);
    let mut update = ddns_update(vec![ApRecord::new(
        ApName::from_str("replay.skip.test").unwrap(),
        60,
        ApRData::A(Ipv4Addr::new(10, 0, 0, 7)),
    )]);
    onetdns_dnssec::tsig::sign_message(&mut update, &key, onetdns_core::unix_now(), None).unwrap();
    let wire = update.try_encode().unwrap();
    let ctx = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: Some(&wire),
        auth_identity: None,
    };

    let first = srv.handle(&update, &ctx).unwrap();
    assert_eq!(first.header.rcode, ResponseCode::NoError.0);
    assert_eq!(ddns_count(&store, "replay.skip.test", ApRt::A), 1);

    let replayed = srv.handle(&update, &ctx).unwrap();
    assert_eq!(
        replayed.header.rcode, 9,
        "같은 서명을 다시 쓴 UPDATE 는 NOTAUTH 로 거절합니다"
    );
    let error = onetdns_dnssec::tsig::response_data(&replayed).expect("TSIG 가 있어야 합니다");
    assert!(
        !error.mac().is_empty(),
        "재사용 거절은 요청의 키로 서명합니다"
    );

    // Half a MAC still verifies, and the MAC size is not signed.
    let mut cut = update.clone();
    let Some(ApRData::Unknown(_, tsig)) = cut.additionals.last_mut().map(|tsig| &mut tsig.rdata)
    else {
        panic!("TSIG 가 마지막 레코드여야 합니다");
    };
    // The algorithm name, time signed and fudge come before the MAC size.
    let size = b"\x0bhmac-sha256\0".len() + 8;
    tsig[size..size + 2].copy_from_slice(&16u16.to_be_bytes());
    tsig.drain(size + 2 + 16..size + 2 + 32);
    let cut_wire = cut.try_encode().unwrap();
    let cut_ctx = RequestCtx {
        raw: Some(&cut_wire),
        ..ctx
    };
    assert_eq!(
        srv.handle(&cut, &cut_ctx).unwrap().header.rcode,
        9,
        "MAC 을 절반으로 잘라 다시 보낸 UPDATE 를 받았습니다"
    );
}

#[test]
/// RFC 2136 treats only the zone count and ZTYPE as format errors, and answers NOTAUTH when ZCLASS
/// differs from the zone this server serves; FORMERR would make the requester think its message was
/// broken when it picked the wrong server. Prerequisites check TTL before zone scope, per the RFC
/// 2136 pseudocode.
fn ddns_reports_a_foreign_zone_class_as_notauth() {
    let tcp = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: None,
        auth_identity: None,
    };
    let (store, srv, _file) = ddns_fixture();

    let mut foreign = ddns_update(vec![ApRecord::new(
        ApName::from_str("x.skip.test").unwrap(),
        60,
        ApRData::A(Ipv4Addr::new(10, 0, 0, 9)),
    )]);
    foreign.questions[0].qclass = DnsClass(3);
    assert_eq!(
        srv.handle(&foreign, &tcp).unwrap().header.rcode,
        9,
        "이 서버가 맡지 않은 클래스의 영역은 NOTAUTH 입니다"
    );
    assert_eq!(
        ddns_count(&store, "x.skip.test", ApRt::A),
        0,
        "다른 클래스의 요청으로 IN 영역을 고치지 않습니다"
    );

    let outside = |ttl: u32| {
        let mut m = ddns_update(vec![]);
        m.answers.push(ApRecord {
            name: ApName::from_str("x.other.test").unwrap(),
            rtype: ApRt::A,
            class: DnsClass(255),
            ttl,
            rdata: ApRData::Unknown(ApRt::A.0, vec![]),
        });
        m
    };
    assert_eq!(
        srv.handle(&outside(0), &tcp).unwrap().header.rcode,
        10,
        "영역 밖 선행조건은 NOTZONE 입니다"
    );
    assert_eq!(
        srv.handle(&outside(300), &tcp).unwrap().header.rcode,
        ResponseCode::FormErr.0,
        "TTL 을 영역 범위보다 먼저 보므로 둘 다 어긋나면 FORMERR 입니다"
    );
}

#[test]
/// A zone from a directory, a database or a transfer would be put back by its source's next read.
fn ddns_refuses_a_zone_it_has_no_file_for() {
    let tcp = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: None,
        auth_identity: None,
    };
    let (_file, listed) = UpdateZoneFile::new(
        "$ORIGIN skip.test.\n$TTL 300\n@ IN SOA ns admin 10 300 60 86400 60\n@ IN NS ns\nns IN A 10.0.0.1\n",
        "skip.test",
    );
    let unlisted = onetdns_authority::parse_zone(
        "$ORIGIN other.test.\n$TTL 300\n@ IN SOA ns admin 10 300 60 86400 60\n@ IN NS ns\nns IN A 10.0.0.1\n",
        "other.test",
    )
    .unwrap();
    let store = Arc::new(SnapshotCell::new(Arc::new(
        onetdns_authority::ZoneStore::from_iter([listed, unlisted]),
    )));
    let srv = server("")
        .with_xfr(store.clone(), vec!["127.0.0.0/8".parse().unwrap()])
        .with_ddns(vec!["127.0.0.0/8".parse().unwrap()], false);

    let update = ddns_update_to(
        "other.test",
        vec![ApRecord::new(
            ApName::from_str("x.other.test").unwrap(),
            60,
            ApRData::A(Ipv4Addr::new(10, 0, 0, 9)),
        )],
    );
    assert_eq!(srv.handle(&update, &tcp).unwrap().header.rcode, 9);
    let other = ApName::from_str("other.test").unwrap();
    let zone = store.load().zone_exact(&other).unwrap().clone();
    assert!(zone
        .query(&ApName::from_str("x.other.test").unwrap(), ApRt::A)
        .answers
        .is_empty());
}

#[test]
/// RFC 2136 ignores only an SOA replacement that goes backward, and when an update sets the serial
/// itself, the server must not bump it again. Comparison uses RFC 1982 serial arithmetic.
fn ddns_keeps_an_explicit_soa_serial() {
    let tcp = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: None,
        auth_identity: None,
    };
    let soa_add = |serial: u32| {
        let soa = onetdns_proto::Soa {
            mname: ApName::from_str("ns.skip.test").unwrap(),
            rname: ApName::from_str("admin.skip.test").unwrap(),
            serial,
            refresh: 300,
            retry: 60,
            expire: 86400,
            minimum: 60,
        };
        ApRecord::new(
            ApName::from_str("skip.test").unwrap(),
            300,
            ApRData::Soa(Box::new(soa)),
        )
    };

    let (store, srv, _file) = ddns_fixture();
    assert_eq!(
        srv.handle(&ddns_update(vec![soa_add(500)]), &tcp)
            .unwrap()
            .header
            .rcode,
        ResponseCode::NoError.0
    );
    assert_eq!(
        store.load().zones().next().unwrap().soa().serial,
        500,
        "갱신이 지정한 일련번호 위에 서버가 또 올리지 않습니다"
    );

    let (store, srv, _file) = ddns_fixture();
    assert_eq!(
        srv.handle(
            &ddns_update(vec![
                soa_add(500),
                ApRecord::new(
                    ApName::from_str("fresh.skip.test").unwrap(),
                    60,
                    ApRData::A(Ipv4Addr::new(10, 0, 0, 9)),
                ),
            ]),
            &tcp
        )
        .unwrap()
        .header
        .rcode,
        ResponseCode::NoError.0
    );
    assert_eq!(
        store.load().zones().next().unwrap().soa().serial,
        500,
        "다른 변경이 함께 와도 지정한 일련번호를 씁니다"
    );

    let (store, srv, _file) = ddns_fixture();
    assert_eq!(
        srv.handle(&ddns_update(vec![soa_add(1)]), &tcp)
            .unwrap()
            .header
            .rcode,
        ResponseCode::NoError.0
    );
    assert_eq!(
        store.load().zones().next().unwrap().soa().serial,
        10,
        "되돌리는 일련번호는 조용히 무시합니다"
    );
}

#[test]
/// RFC 2136 compares names without case, those in RDATA too: an added MX that differs only in case
/// replaces the one there instead of joining it, and a delete finds it in any case.
fn ddns_compares_records_in_canonical_form() {
    let tcp = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: None,
        auth_identity: None,
    };
    let (store, srv, _file) = ddns_server(
        "$ORIGIN case.test.\n$TTL 300\n@ IN SOA ns admin 1 300 60 86400 60\n@ IN NS ns\nns IN A 10.0.0.1\nmx IN MX 10 Mail.case.test.\n",
        "case.test",
    );
    let mx = |owner: &str, ttl: u32, exchange: &str| {
        ApRecord::new(
            ApName::from_str(owner).unwrap(),
            ttl,
            ApRData::Mx {
                preference: 10,
                exchange: ApName::from_str(exchange).unwrap(),
            },
        )
    };
    let ttls = || -> Vec<u32> {
        store
            .load()
            .zones()
            .next()
            .unwrap()
            .query(&ApName::from_str("mx.case.test").unwrap(), ApRt::MX)
            .answers
            .iter()
            .map(|record| record.ttl)
            .collect()
    };

    let add = ddns_update_to("case.test", vec![mx("MX.case.test", 600, "MAIL.case.test")]);
    assert_eq!(srv.handle(&add, &tcp).unwrap().header.rcode, 0);
    assert_eq!(
        ttls(),
        [600],
        "대소문자만 다른 MX 는 있던 MX 를 바꿔야 합니다"
    );

    let mut delete = mx("mx.CASE.test", 0, "mail.case.TEST");
    delete.class = DnsClass(254);
    let delete = ddns_update_to("case.test", vec![delete]);
    assert_eq!(srv.handle(&delete, &tcp).unwrap().header.rcode, 0);
    assert!(ttls().is_empty(), "대소문자만 다른 MX 를 지우지 못했습니다");
}

#[test]
#[expect(clippy::too_many_lines)]
fn ixfr_returns_incremental_after_ddns() {
    let zone_text = "$ORIGIN ix.test.\n$TTL 300\n@ IN SOA ns1 admin 10 300 60 86400 60\n@ IN NS ns1\nns1 IN A 10.0.0.1\nold IN A 10.0.0.5\nkeep1 IN A 10.0.0.11\nkeep2 IN A 10.0.0.12\nkeep3 IN A 10.0.0.13\nkeep4 IN A 10.0.0.14\nkeep5 IN A 10.0.0.15\nkeep6 IN A 10.0.0.16\nkeep7 IN A 10.0.0.17\nkeep8 IN A 10.0.0.18\n";
    let (_file, zone) = UpdateZoneFile::new(zone_text, "ix.test");
    let zs = onetdns_authority::ZoneStore::from_iter([zone]);
    let store = Arc::new(SnapshotCell::new(Arc::new(zs)));
    let notified = Arc::new(std::sync::Mutex::new(Vec::new()));
    let notified_sink = notified.clone();
    let srv = server("")
        .with_xfr(store.clone(), vec!["127.0.0.0/8".parse().unwrap()])
        .with_ddns(vec!["127.0.0.0/8".parse().unwrap()], false)
        .with_update_notify(Arc::new(move |origin, serial| {
            notified_sink
                .lock_recover()
                .push((origin.to_ascii_lower(), serial));
        }));
    let tcp = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: None,
        auth_identity: None,
    };

    let mut up = Message::default();
    up.header.opcode = 5;
    up.questions = vec![onetdns_proto::Question {
        name: ApName::from_str("ix.test").unwrap(),
        qtype: ApRt::SOA,
        qclass: DnsClass::IN,
    }];
    up.authorities.push(ApRecord::new(
        ApName::from_str("new.ix.test").unwrap(),
        120,
        ApRData::A(Ipv4Addr::new(10, 0, 0, 9)),
    ));
    assert_eq!(
        srv.handle(&up, &tcp).unwrap().header.rcode,
        ResponseCode::NoError.0
    );
    assert_eq!(
        *notified.lock_recover(),
        vec![("ix.test".to_string(), 11)],
        "실제 변경을 적용한 DDNS 경로도 NOTIFY를 발행해야 함"
    );

    let mut ixfr = Message::query(5, ApName::from_str("ix.test").unwrap(), ApRt(251));
    ixfr.authorities.push(ApRecord {
        name: ApName::from_str("ix.test").unwrap(),
        rtype: ApRt::SOA,
        class: DnsClass::IN,
        ttl: 300,
        rdata: ApRData::soa(onetdns_proto::Soa {
            mname: ApName::from_str("ns1.ix.test").unwrap(),
            rname: ApName::from_str("admin.ix.test").unwrap(),
            serial: 10,
            refresh: 300,
            retry: 60,
            expire: 86400,
            minimum: 60,
        }),
    });
    let resp = srv.handle(&ixfr, &tcp).unwrap();

    let serials: Vec<u32> = resp
        .answers
        .iter()
        .filter_map(|r| match &r.rdata {
            ApRData::Soa(soa) => Some(soa.serial),
            _ => None,
        })
        .collect();
    assert_eq!(
        serials,
        vec![11, 10, 11, 11],
        "현재 SOA, 변경 전 SOA, 변경 후 SOA, 현재 SOA 순서입니다(전 영역 AXFR 아님)"
    );
    assert_eq!(resp.answers.len(), 5, "추가분 하나만 실립니다");
    assert_eq!(
        resp.answers[3].rdata,
        ApRData::A(Ipv4Addr::new(10, 0, 0, 9)),
        "추가분은 변경 후 SOA 뒤에 옵니다"
    );

    assert!(
        !resp
            .answers
            .iter()
            .any(|r| r.rdata == ApRData::A(Ipv4Addr::new(10, 0, 0, 5))),
        "미변경 레코드(old)는 증분에 없습니다"
    );

    let mut ixfr0 = ixfr.clone();
    if let ApRData::Soa(s) = &mut ixfr0.authorities[0].rdata {
        s.serial = 1;
    }
    let resp = srv.handle(&ixfr0, &tcp).unwrap();
    assert!(
        resp.answers
            .iter()
            .any(|r| r.rdata == ApRData::A(Ipv4Addr::new(10, 0, 0, 5))),
        "미보유 serial → 전 영역 폴백(old 포함)"
    );

    let mut malformed = ixfr.clone();
    malformed.authorities[0].name = ApName::from_str("other.test").unwrap();
    assert_eq!(
        srv.handle(&malformed, &tcp).unwrap().header.rcode,
        ResponseCode::FormErr.0
    );

    let mut up_to_date = ixfr.clone();
    if let ApRData::Soa(soa) = &mut up_to_date.authorities[0].rdata {
        soa.serial = 11;
    }
    assert_eq!(
        srv.handle(&up_to_date, &tcp).unwrap().answers.len(),
        1,
        "최신 client에는 TCP 로도 SOA 하나만 반환"
    );
    let mut ahead = ixfr.clone();
    if let ApRData::Soa(soa) = &mut ahead.authorities[0].rdata {
        soa.serial = 12;
    }
    assert_eq!(
        srv.handle(&ahead, &tcp).unwrap().answers.len(),
        1,
        "serial 이 서버보다 새로운 client에도 RFC 1995 대로 SOA 하나만 반환"
    );

    let udp = RequestCtx {
        transport: RtTransport::Do53Udp,
        ..tcp
    };
    let stale = srv.handle(&ixfr, &udp).unwrap();
    assert!(stale.header.truncated, "오래된 UDP IXFR은 TCP 재시도 지시");
    assert_eq!(stale.answers.len(), 1);

    let mut current = ixfr;
    if let ApRData::Soa(soa) = &mut current.authorities[0].rdata {
        soa.serial = 11;
    }
    let current = srv.handle(&current, &udp).unwrap();
    assert!(!current.header.truncated);
    assert_eq!(current.answers.len(), 1, "최신 client에는 SOA 하나만 반환");
    assert!(
        !srv.handle(&ahead, &udp).unwrap().header.truncated,
        "serial 이 더 새로운 client는 받을 변경이 없으므로 TCP 로 다시 묻게 하지 않습니다"
    );

    let missing = Message::query(7, ApName::from_str("missing.test").unwrap(), ApRt(252));
    let tcp = RequestCtx {
        transport: RtTransport::Do53Tcp,
        ..udp
    };
    assert_eq!(
        srv.handle(&missing, &tcp).unwrap().header.rcode,
        9,
        "미보유 zone XFR은 timeout이 아니라 NOTAUTH"
    );
}
