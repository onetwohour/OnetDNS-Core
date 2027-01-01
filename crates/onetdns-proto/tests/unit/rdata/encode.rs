use super::*;
use crate::Name;

#[test]
/// RFC 3597's list; NSAP-PTR is not in it.
fn obsolete_types_lowercase_the_names_rfc_3597_lists() {
    let rp = [1, b'M', 0, 2, b'T', b'x', 0];
    assert_eq!(
        RData::Unknown(17, rp.to_vec()).canonical(),
        [1, b'm', 0, 2, b't', b'x', 0],
        "both RP names must be lowercased"
    );
    let sig = |signer| [&[b'F'; 18][..], signer, b"SIGNATURE"].concat();
    assert_eq!(
        RData::Unknown(24, sig(b"\x01M\0")).canonical(),
        sig(b"\x01m\0"),
        "only the signer of a SIG must be lowercased"
    );
    let nsap_ptr = [1, b'M', 0];
    assert_eq!(
        RData::Unknown(23, nsap_ptr.to_vec()).canonical(),
        nsap_ptr,
        "the NSAP-PTR name must stay as received"
    );
    let cut_short = [1, b'M'];
    assert_eq!(
        RData::Unknown(17, cut_short.to_vec()).canonical(),
        cut_short,
        "bytes outside the layout must stay as received"
    );
}

#[test]
fn the_target_of_a_dname_is_signed_in_lower_case() {
    let target = Name::from_str("New.TEST").unwrap();
    assert_eq!(RData::Dname(target).canonical(), b"\x03new\x04test\0");
}

#[test]
/// RFC 4034's list; the SVCB target is not in it, so it keeps its case.
fn records_are_the_same_exactly_when_their_canonical_keys_are() {
    let name = |text: &str| Name::from_str(text).unwrap();
    let mx = |owner: &str, ttl: u32, exchange: &str| {
        Record::new(
            name(owner),
            ttl,
            RData::Mx {
                preference: 10,
                exchange: name(exchange),
            },
        )
    };
    let svcb = |target: &str| {
        Record::new(
            name("svc.test"),
            60,
            RData::Svcb {
                priority: 1,
                target: name(target),
                params: Box::new([]),
            },
        )
    };
    let key = mx("x.test", 60, "Mail.test").canonical_key();
    assert_eq!(key, mx("X.TEST", 300, "mail.TEST").canonical_key());
    assert_ne!(key, mx("x.test", 60, "mail2.test").canonical_key());
    assert_ne!(key, mx("y.test", 60, "mail.test").canonical_key());
    let mut chaos = mx("x.test", 60, "mail.test");
    chaos.class = crate::DnsClass(3);
    assert_ne!(key, chaos.canonical_key());
    assert_ne!(
        svcb("Target.test").canonical_key(),
        svcb("target.test").canonical_key()
    );
}

#[test]
fn a_record_kept_as_wire_is_written_as_one_kept_in_parts() {
    let name = |text: &str| Name::from_str(text).unwrap();
    let target = || name("Mail.Example.test");
    let data = [
        RData::A([192, 0, 2, 1].into()),
        RData::Ns(target()),
        RData::Cname(target()),
        RData::Dname(target()),
        RData::Ptr(name(".")),
        RData::Mx {
            preference: 10,
            exchange: target(),
        },
        RData::soa(crate::Soa {
            mname: target(),
            rname: name("h.mail.example.test"),
            serial: 1,
            refresh: 2,
            retry: 3,
            expire: 4,
            minimum: 5,
        }),
        RData::Srv {
            priority: 1,
            weight: 2,
            port: 3,
            target: target(),
        },
        RData::Txt(vec![b"one".to_vec(), vec![]]),
        RData::Https {
            priority: 1,
            target: target(),
            params: Box::new([(3, Box::from([1, 187]))]),
        },
        RData::Unknown(17, b"\x04mail\x07example\x04test\0\0".to_vec()),
        RData::Unknown(65280, Vec::new()),
    ];
    let (mut parts, mut wire) = (Writer::new(), Writer::new());
    let (mut rdata, mut kept) = (Vec::new(), Vec::new());
    let records = data.map(|rdata| Record::new(name("x.example.test"), 300, rdata));
    for record in &records {
        record.encode(&mut parts);
        let on_wire = record.on_wire(&mut rdata);
        on_wire.encode(&mut wire);
        assert_eq!(wire.buf, parts.buf, "{record:?}");
        let before = kept.len();
        on_wire.append_to(&mut kept);
        assert_eq!(kept.len() - before, on_wire.wire_bytes());
    }
    let read = |record: crate::rdata::WireRecord| {
        let owner = Name::from_uncompressed_wire(record.owner).unwrap();
        let rdata = RData::from_uncompressed_wire(record.rtype, record.rdata).unwrap();
        Record::new(owner, record.ttl, rdata)
    };
    assert!(crate::walk::records(&kept).map(read).eq(records));
}

#[test]
fn a_name_cut_short_fails_the_message_it_would_go_in() {
    for rtype in [RecordType::NS, RecordType::MX, RecordType::SOA] {
        let mut writer = Writer::new();
        let record = WireRecord {
            owner: &[0],
            rtype,
            ttl: 0,
            rdata: &[5],
        };
        record.encode(&mut writer);
        assert!(writer.is_failed(), "{rtype:?}");
    }
}
