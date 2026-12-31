use super::*;
use std::net::Ipv4Addr;

use onetdns_proto::Soa;

use crate::layout::MAX_OWNER_RECORDS;
use crate::parse::parse_zone;
use crate::testing::{n, zone};

#[test]
fn a_zone_refuses_meta_types_and_keeps_private_use_data() {
    let head = "$ORIGIN meta.test.\n@ 3600 IN SOA ns admin 1 3600 600 86400 300\n@ 3600 IN NS ns\n";
    for line in [
        "x TYPE41 \\# 0",
        "x OPT \\# 0",
        "x TYPE128 \\# 0",
        "x AXFR \\# 0",
        "x TYPE65535 \\# 0",
    ] {
        let error = parse_zone(&format!("{head}{line}\n"), "meta.test")
            .err()
            .unwrap_or_else(|| panic!("데이터 타입이 아닌 레코드가 든 영역이 읽혔습니다: {line}"));
        assert!(error.contains("is not a data type"), "{line}: {error}");
    }
    parse_zone(&format!("{head}x TYPE65280 \\# 1 00\n"), "meta.test")
        .expect("사설 용도 타입은 데이터입니다");
}

#[test]
fn a_zone_holds_only_records_of_its_own_names_in_class_in() {
    let host = |owner: &str, class| Record {
        class,
        ..Record::new(n(owner), 60, RData::A(Ipv4Addr::LOCALHOST))
    };
    for (extra, why) in [
        (
            host("host.example.com", DnsClass(3)),
            "classes other than IN",
        ),
        (host("example.net", DnsClass::IN), "outside the zone"),
    ] {
        let mut records = zone().axfr_records();
        records.push(extra);
        let error = Zone::from_records(records)
            .err()
            .expect("영역에 둘 수 없는 레코드를 받았습니다");
        assert!(error.contains(why), "{error}");
    }
}

#[test]
fn a_zone_refuses_data_its_type_cannot_hold() {
    let of = |rtype, rdata| Record {
        rtype,
        ..Record::new(n("odd.example.com"), 60, rdata)
    };
    let built = |record| {
        let mut records = zone().axfr_records();
        records.push(record);
        Zone::from_records(records).err()
    };
    let raw = |rtype: RecordType, bytes: &[u8]| of(rtype, RData::Unknown(rtype.0, bytes.to_vec()));
    let address = RData::A(Ipv4Addr::LOCALHOST);
    let unfit = RData::Txt(vec![vec![0; 256]]);
    for record in [
        raw(RecordType::A, &[127, 0, 0]),
        raw(RecordType::A, &[127, 0, 0, 1]),
        raw(RecordType::MX, &[0]),
        of(RecordType::AAAA, address.clone()),
        of(RecordType::TXT, unfit),
    ] {
        let shown = format!("{record:?}");
        let error = built(record).unwrap_or_else(|| panic!("받았습니다: {shown}"));
        assert!(error.contains("Malformed"), "{shown}: {error}");
    }
    for record in [
        of(RecordType::A, address),
        raw(RecordType(65_280), &[1, 2, 3]),
        raw(
            RecordType::DS,
            &[[0, 1, 13, 2].as_slice(), &[7; 32]].concat(),
        ),
    ] {
        assert_eq!(built(record.clone()), None, "{record:?}");
    }
}

#[test]
fn a_loaded_zone_keeps_only_one_of_two_identical_records() {
    let zone = crate::parse::parse_zone(
        concat!(
            "$TTL 3600\n",
            "@ IN SOA ns.dup.test. hostmaster.dup.test. 1 7200 3600 1209600 300\n",
            "@ IN NS ns.dup.test.\n",
            "same IN A 192.0.2.77\n",
            "same IN A 192.0.2.77\n",
            "same IN A 192.0.2.78\n",
            "ttl 100 IN A 192.0.2.79\n",
            "ttl 900 IN A 192.0.2.79\n",
            "txt IN TXT \"one\"\n",
            "txt IN TXT \"one\"\n",
            "mx IN MX 10 Mail.dup.test.\n",
            "mx IN MX 10 mail.DUP.test.\n",
            "svc IN SVCB 1 Target.dup.test.\n",
            "svc IN SVCB 1 target.dup.test.\n",
        ),
        "dup.test",
    )
    .expect("영역 로드");

    let rdata = |name: &str, rtype: RecordType| -> Vec<RData> {
        zone.query(&Name::from_str(name).unwrap(), rtype)
            .answers
            .iter()
            .map(|record| record.rdata.clone())
            .collect()
    };

    assert_eq!(
        rdata("same.dup.test", RecordType::A).len(),
        2,
        "완전히 같은 A를 둘 다 내보냈습니다"
    );
    assert_eq!(
        rdata("txt.dup.test", RecordType::TXT).len(),
        1,
        "완전히 같은 TXT를 둘 다 내보냈습니다"
    );
    assert_eq!(
        rdata("mx.dup.test", RecordType::MX).len(),
        1,
        "정규 형식에서 같은 MX 를 둘 다 내보냈습니다"
    );
    assert_eq!(
        rdata("svc.dup.test", RecordType::SVCB).len(),
        2,
        "정규 형식이 다른 SVCB 는 둘 다 남아야 합니다"
    );
    assert_eq!(
        rdata("ttl.dup.test", RecordType::A).len(),
        1,
        "수명만 달랐던 같은 A는 5.2로 수명이 맞춰진 뒤 하나가 됩니다"
    );
}

#[test]
fn a_loaded_zone_obeys_the_ttl_rules() {
    let zone = crate::parse::parse_zone(
        concat!(
            "$TTL 3600\n",
            "@ IN SOA ns.conf.test. hostmaster.conf.test. 1 7200 3600 1209600 300\n",
            "@ IN NS ns.conf.test.\n",
            "mixed 100 IN A 192.0.2.10\n",
            "mixed 900 IN A 192.0.2.11\n",
            "biga 2147483648 IN A 192.0.2.20\n",
            "bigtxt 2147483648 IN TXT \"x\"\n",
        ),
        "conf.test",
    )
    .expect("영역 로드");

    let ttls = |name: &str, rtype: RecordType| -> Vec<u32> {
        zone.query(&Name::from_str(name).unwrap(), rtype)
            .answers
            .iter()
            .map(|record| record.ttl)
            .collect()
    };

    assert_eq!(
        ttls("mixed.conf.test", RecordType::A),
        vec![100, 100],
        "한 RRSet은 가장 작은 수명 하나로 나간다"
    );
    assert_eq!(
        ttls("biga.conf.test", RecordType::A),
        vec![0],
        "상한을 넘는 수명은 0이다"
    );
    assert_eq!(
        ttls("bigtxt.conf.test", RecordType::TXT),
        vec![0],
        "타입이 달라도 같은 규칙을 쓴다"
    );
}

/// Every address differs, or duplicate suppression would keep the limit out of reach.
#[test]
fn rejects_owner_rrsets_that_cannot_fit_a_dns_message() {
    let owner = n("oversized.example.com");
    let holding = |count: usize| {
        let mut records = zone().axfr_records();
        records.extend((0..count).map(|index| {
            let octets = (index as u32).to_be_bytes();
            let address = Ipv4Addr::new(10, octets[1], octets[2], octets[3]);
            Record::new(owner.clone(), 60, RData::A(address))
        }));
        Zone::from_records(records)
    };
    assert!(holding(MAX_OWNER_RECORDS).is_ok());
    assert!(holding(MAX_OWNER_RECORDS + 1).is_err());
}

#[test]
fn the_closing_soa_may_spell_its_names_in_another_case() {
    let closing = |change: fn(&mut Soa)| {
        let mut records = zone().axfr_records();
        if let Some(RData::Soa(soa)) = records.last_mut().map(|record| &mut record.rdata) {
            change(soa);
        }
        Zone::from_records(records)
    };
    assert!(closing(|soa| soa.mname = n(&soa.mname.to_ascii_lower().to_ascii_uppercase())).is_ok());
    assert!(closing(|soa| soa.serial += 1).is_err());
}

#[test]
fn parses_soa_and_records() {
    let z = zone();
    assert!(z.origin.eq_ignore_case(&n("example.com")));
    assert_eq!(z.soa.serial, 2024010101);
    assert_eq!(z.soa.refresh, 7200);
}

#[test]
fn zone_rejects_alias_conflicts_and_cycles() {
    let base = |body: &str| {
        format!(
            "$ORIGIN example.\n@ 60 IN SOA ns.example. hostmaster.example. 1 60 60 3600 60\n@ 60 IN NS ns.example.\nns 60 IN A 192.0.2.1\n{body}"
        )
    };
    assert!(parse_zone(
        &base("bad 60 IN CNAME one.example.\nbad 60 IN A 192.0.2.2\n"),
        "example"
    )
    .is_err());
    assert!(parse_zone(
        &base("bad 60 IN CNAME one.example.\nbad 60 IN CNAME two.example.\n"),
        "example"
    )
    .is_err());
    assert!(parse_zone(
        &base("a 60 IN CNAME b.example.\nb 60 IN CNAME a.example.\n"),
        "example"
    )
    .is_err());
    assert!(parse_zone(
        &base("bad 60 IN DNAME one.example.\nbad 60 IN DNAME two.example.\n"),
        "example"
    )
    .is_err());
    assert!(parse_zone(
        &base("alias 60 IN DNAME target.example.net.\nchild.alias 60 IN A 192.0.2.2\n"),
        "example"
    )
    .is_err());
    assert!(parse_zone(
        &base("cut 60 IN NS ns.example.\ncut 60 IN DNAME target.example.net.\n"),
        "example"
    )
    .is_err());

    let apex_dname = "$ORIGIN example.\n@ 60 IN SOA ns.example.net. hostmaster.example. 1 60 60 3600 60\n@ 60 IN NS ns.example.net.\n@ 60 IN DNAME target.example.net.\n";
    assert!(parse_zone(apex_dname, "example").is_ok());
}

#[test]
fn zone_validates_long_cname_chains_and_cycles() {
    const CHAIN_LEN: usize = 10_000;
    let header = "$ORIGIN example.\n@ 60 IN SOA ns.example. hostmaster.example. 1 60 60 3600 60\n@ 60 IN NS ns.example.\nns 60 IN A 192.0.2.1\n";
    let mut chain = String::from(header);
    for index in 0..CHAIN_LEN {
        chain.push_str(&format!("n{index} 60 IN CNAME n{}.example.\n", index + 1));
    }
    chain.push_str(&format!("n{CHAIN_LEN} 60 IN A 192.0.2.2\n"));
    assert!(parse_zone(&chain, "example").is_ok());

    let mut cycle = String::from(header);
    for index in 0..CHAIN_LEN {
        let target = if index + 1 == CHAIN_LEN { 0 } else { index + 1 };
        cycle.push_str(&format!("n{index} 60 IN CNAME n{target}.example.\n"));
    }
    let error = match parse_zone(&cycle, "example") {
        Ok(_) => panic!("CNAME 순환이 허용됨"),
        Err(error) => error,
    };
    assert!(error.contains("CNAME loop"), "{error}");
}

#[test]
fn a_zone_refuses_an_nsec3_it_could_not_prove_with() {
    let refused = |above: &str, change: fn(&mut Vec<u8>)| {
        let salt = [&[4][..], b"salt"].concat();
        let mut raw = [&[1, 1, 0, 0], &salt[..], &[20], &[0x11; 20], &[0, 1, 0x40]].concat();
        change(&mut raw);
        let owner = n(&format!("{}{above}.example.com", "0".repeat(32)));
        let mut records = zone().axfr_records();
        records.push(Record::new(owner, 60, RData::Unknown(50, raw)));
        Zone::from_records(records).err()
    };
    assert_eq!(refused("", |_| ()), None);
    assert!(refused(".extra", |_| ()).unwrap().contains("owner name"));
    let changes: [(fn(&mut Vec<u8>), &str); 8] = [
        (|raw| raw[0] = 2, "algorithm"),
        (|raw| raw[1] = 2, "flags"),
        (|raw| raw[2] = 1, "iterations"),
        (|raw| raw[3] = 1, "iterations"),
        (|raw| raw[4] = 255, "salt"),
        (|raw| raw[9] = 19, "length must be 20"),
        (|raw| raw.truncate(29), "next hash"),
        (|raw| raw[32] = 0, "bitmap"),
    ];
    for (change, why) in changes {
        let error = refused("", change).unwrap();
        assert!(error.contains(why), "{why}: {error}");
    }
}
