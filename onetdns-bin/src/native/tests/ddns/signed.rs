//! Dynamic updates to zones with DNSSEC: those this server signs, and those signed elsewhere.

use super::*;

/// `sig.test`, which the server signs with NSEC. It was signed a day ago and is far from expiry.
fn signed_ddns_fixture() -> (
    Arc<SnapshotCell<onetdns_authority::ZoneStore>>,
    NativeServer,
    UpdateZoneFile,
) {
    let text = "$ORIGIN sig.test.\n$TTL 300\n@ IN SOA ns admin 10 300 60 86400 60\n@ IN NS ns\nns IN A 10.0.0.1\nkeep IN A 10.0.0.2\n";
    let (file, unsigned) = UpdateZoneFile::new(text, "sig.test");
    let origin = ApName::from_str("sig.test").unwrap();
    let signer = crate::zones::signing::ZoneSigningCtx::nsec(
        onetdns_dnssec::sign::ZoneSigner::generate(origin.clone(), [21; 32]),
    );
    let signed = onetdns_dnssec::sign::sign_zone_reusing(
        &crate::zones::zone_records_without_closing_soa(&unsigned),
        &signer.signer,
        onetdns_core::unix_now() - 86_400,
        &onetdns_dnssec::sign::DenialMode::Nsec,
        &[],
    )
    .records;
    let zone = onetdns_authority::Zone::from_records(signed)
        .unwrap()
        .with_source_digest(onetdns_authority::source::SourceDigest::of(text.as_bytes()));
    let zones = onetdns_authority::ZoneStore::from_iter([zone]);
    let store = Arc::new(SnapshotCell::new(Arc::new(zones)));
    let srv = server("")
        .with_xfr(store.clone(), vec!["127.0.0.0/8".parse().unwrap()])
        .with_ddns(
            vec!["127.0.0.0/8".parse().unwrap()],
            false,
            vec![file.target.clone()],
        );
    let mut settings = (*srv.authority.load()).clone();
    settings.zone_signers = vec![(origin, signer)];
    srv.replace_authority(settings);
    (store, srv, file)
}

#[test]
/// An update signs the RRsets it changed, not the whole zone.
fn ddns_on_a_signed_zone_signs_only_what_changed() {
    let (store, srv, file) = signed_ddns_fixture();
    let signature = |owner: &str, covered: ApRt| {
        let owner = ApName::from_str(owner).unwrap();
        store
            .load()
            .zones()
            .next()
            .unwrap()
            .axfr_records()
            .into_iter()
            .find(|record| {
                record.name.eq_ignore_case(&owner)
                    && matches!(&record.rdata, ApRData::Unknown(46, raw)
                        if raw[..2] == covered.0.to_be_bytes())
            })
    };
    let kept =
        signature("keep.sig.test", ApRt::A).expect("서명된 영역의 RRset 은 RRSIG 가 있어야 합니다");

    let update = ddns_update_to(
        "sig.test",
        vec![ApRecord::new(
            ApName::from_str("new.sig.test").unwrap(),
            300,
            ApRData::A(Ipv4Addr::new(10, 0, 0, 9)),
        )],
    );
    let tcp = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: None,
        auth_identity: None,
    };
    assert_eq!(
        srv.handle(&update, &tcp).unwrap().header.rcode,
        ResponseCode::NoError.0
    );

    assert_eq!(store.load().zones().next().unwrap().soa().serial, 11);
    assert!(
        signature("new.sig.test", ApRt::A).is_some(),
        "추가한 RRset 은 서명해야 합니다"
    );
    let new_name = ApName::from_str("new.sig.test").unwrap();
    assert!(
        store
            .load()
            .zones()
            .next()
            .unwrap()
            .axfr_records()
            .iter()
            .any(|record| record.rtype == ApRt(47) && record.name.eq_ignore_case(&new_name)),
        "새 이름은 NSEC 체인에 들어가야 합니다"
    );
    assert_eq!(
        signature("keep.sig.test", ApRt::A),
        Some(kept),
        "바뀌지 않은 RRset 은 기존 서명을 그대로 씁니다"
    );
    let saved = std::fs::read_to_string(&file.target.1).unwrap();
    assert!(
        onetdns_authority::source::SourceDigest::of_marked(&saved).1,
        "서명해 저장한 파일 끝에 표시가 없어 다음 시작이 영역 전체를 다시 서명합니다"
    );
}

#[test]
/// In a zone this server signs, each name with data also holds an RRSIG and an NSEC. Counted as
/// other data, they would skip every CNAME add, so an address turned into an alias or a new alias
/// target would be acknowledged and lost; deleting the apex would remove them alone and move the
/// serial.
fn ddns_in_a_zone_it_signs_judges_a_name_by_its_data_alone() {
    let (store, srv, _file) = signed_ddns_fixture();
    let tcp = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: None,
        auth_identity: None,
    };
    let apply = |records: Vec<ApRecord>| {
        let reply = srv.handle(&ddns_update_to("sig.test", records), &tcp);
        assert_eq!(reply.unwrap().header.rcode, ResponseCode::NoError.0);
    };
    let name = |owner: &str| ApName::from_str(owner).unwrap();
    let delete = |owner: &str, rtype: ApRt| ApRecord {
        name: name(owner),
        rtype,
        class: DnsClass(255),
        ttl: 0,
        rdata: ApRData::Unknown(rtype.0, vec![]),
    };
    let alias =
        |target: &str| ApRecord::new(name("keep.sig.test"), 300, ApRData::Cname(name(target)));
    let at_keep = || {
        let zone = store.load().zones().next().unwrap().clone();
        let keep = name("keep.sig.test");
        let records = zone.axfr_records().into_iter();
        records
            .filter(|record| record.name.eq_ignore_case(&keep))
            .map(|record| record.rdata)
            .collect::<Vec<_>>()
    };
    let aliased_to = |target: &str| {
        at_keep()
            .iter()
            .any(|rdata| matches!(rdata, ApRData::Cname(to) if to.eq_ignore_case(&name(target))))
    };

    apply(vec![delete("keep.sig.test", ApRt::A), alias("ns.sig.test")]);
    assert!(
        aliased_to("ns.sig.test"),
        "주소를 별칭으로 바꾸는 갱신에서 별칭을 건너뛰었습니다"
    );
    assert!(!at_keep().iter().any(|rdata| matches!(rdata, ApRData::A(_))));
    apply(vec![alias("other.sig.test")]);
    assert!(
        aliased_to("other.sig.test"),
        "별칭의 대상을 바꾸지 않았습니다"
    );

    let serial = store.load().zones().next().unwrap().soa().serial;
    apply(vec![delete("sig.test", ApRt(255))]);
    assert_eq!(
        store.load().zones().next().unwrap().soa().serial,
        serial,
        "정점에 남길 데이터만 있는 이름을 지우는 갱신이 serial 을 올렸습니다"
    );
}

#[test]
/// Signing drops these types and makes its own, so an update writing one would be acknowledged and
/// then lost. A zone this server does not sign keeps them as data.
fn ddns_refuses_types_signing_makes_in_a_zone_it_signs() {
    let tcp = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: None,
        auth_identity: None,
    };
    let nsec = |owner: &str| {
        ApRecord::new(
            ApName::from_str(owner).unwrap(),
            300,
            ApRData::Unknown(47, vec![0, 0, 1, 0x40]),
        )
    };
    let delete_signatures = ApRecord {
        name: ApName::from_str("keep.sig.test").unwrap(),
        rtype: ApRt(46),
        class: DnsClass(255),
        ttl: 0,
        rdata: ApRData::Unknown(46, vec![]),
    };

    let (store, srv, _file) = signed_ddns_fixture();
    for record in [nsec("keep.sig.test"), delete_signatures] {
        let update = ddns_update_to("sig.test", vec![record]);
        assert_eq!(
            srv.handle(&update, &tcp).unwrap().header.rcode,
            ResponseCode::Refused.0,
            "서명이 만드는 타입을 바꾸는 업데이트는 거절해야 합니다: {:?}",
            update.authorities[0]
        );
    }
    assert_eq!(
        store.load().zones().next().unwrap().soa().serial,
        10,
        "거절한 업데이트가 serial 을 올렸습니다"
    );

    let (_store, srv, _file) = ddns_fixture();
    assert_eq!(
        srv.handle(&ddns_update(vec![nsec("multi.skip.test")]), &tcp)
            .unwrap()
            .header
            .rcode,
        ResponseCode::NoError.0,
        "서명하지 않는 영역은 NSEC 도 데이터로 받아야 합니다"
    );
}

#[test]
/// Only a zone's signer can make the signatures and denial proofs a change needs, so a zone that
/// publishes DNSKEY while this server does not sign it takes no update, as BIND refuses one without
/// the zone's keys. Nor can an update turn a zone into one.
fn ddns_refuses_to_change_a_zone_signed_elsewhere() {
    let tcp = RequestCtx {
        src: "127.0.0.1:5555".parse().unwrap(),
        transport: RtTransport::Do53Tcp,
        raw: None,
        auth_identity: None,
    };
    let unsigned = onetdns_authority::parse_zone(
        "$ORIGIN ext.test.\n$TTL 300\n@ IN SOA ns admin 10 300 60 86400 60\n@ IN NS ns\nns IN A 10.0.0.1\n",
        "ext.test",
    )
    .unwrap();
    let elsewhere = onetdns_dnssec::sign::ZoneSigner::generate(unsigned.origin().clone(), [22; 32]);
    let signed = onetdns_dnssec::sign::sign_zone_with(
        &crate::zones::zone_records_without_closing_soa(&unsigned),
        &elsewhere,
        onetdns_core::unix_now(),
        &onetdns_dnssec::sign::DenialMode::Nsec,
    );
    let text = onetdns_authority::Zone::from_records(signed)
        .unwrap()
        .to_master_file();
    let (store, srv, file) = ddns_server(&text, "ext.test");
    let host = ApRecord::new(
        ApName::from_str("new.ext.test").unwrap(),
        300,
        ApRData::A(Ipv4Addr::new(10, 0, 0, 9)),
    );
    let mut soa = store.load().zones().next().unwrap().soa_record();
    if let ApRData::Soa(s) = &mut soa.rdata {
        s.serial = 11;
    }
    let delete_keys = ApRecord {
        name: ApName::from_str("ext.test").unwrap(),
        rtype: ApRt::DNSKEY,
        class: DnsClass(255),
        ttl: 0,
        rdata: ApRData::Unknown(48, vec![]),
    };
    for records in [vec![host.clone()], vec![soa, host], vec![delete_keys]] {
        let update = ddns_update_to("ext.test", records);
        assert_eq!(
            srv.handle(&update, &tcp).unwrap().header.rcode,
            ResponseCode::Refused.0,
            "밖에서 서명한 영역은 업데이트를 거절해야 합니다: {:?}",
            update.authorities
        );
    }
    assert_eq!(store.load().zones().next().unwrap().soa().serial, 10);
    assert_eq!(
        std::fs::read_to_string(&file.target.1).unwrap(),
        text,
        "거절한 업데이트가 영역 파일을 고쳤습니다"
    );

    let (store, srv, _file) = ddns_fixture();
    let key = ApRecord::new(
        ApName::from_str("skip.test").unwrap(),
        300,
        ApRData::Unknown(48, vec![1, 1, 3, 13, 0xab]),
    );
    assert_eq!(
        srv.handle(&ddns_update(vec![key]), &tcp)
            .unwrap()
            .header
            .rcode,
        ResponseCode::Refused.0,
        "서명하지 않는 영역의 apex 에 DNSKEY 를 더하는 업데이트도 거절해야 합니다"
    );
    assert_eq!(ddns_count(&store, "skip.test", ApRt::DNSKEY), 0);
}
