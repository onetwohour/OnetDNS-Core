use super::*;

/// A name that reads back as another number would make a type written in a log, a bitmap, or
/// a config a different type.
#[test]
fn every_mnemonic_reads_back_as_its_own_number() {
    assert!(
        MNEMONICS.windows(2).all(|pair| pair[0].0 < pair[1].0),
        "binary search needs the table in number order"
    );
    for (code, name) in MNEMONICS {
        assert_eq!(RecordType(code).name(), name);
        assert_eq!(RecordType(code).text(), name);
        assert_eq!(RecordType::from_name(name), Some(RecordType(code)));
        let lower = name.to_ascii_lowercase();
        assert_eq!(RecordType::from_name(&lower), Some(RecordType(code)));
    }
    assert_eq!(RecordType::from_name("TYPE99"), Some(RecordType(99)));
    assert_eq!(RecordType::from_name("type65535"), Some(RecordType(65535)));
    for text in [
        "",
        "TYPE",
        "TYPE+5",
        "TYPE65536",
        "TYPEx",
        "UNKNOWN",
        "€€€€",
    ] {
        assert_eq!(RecordType::from_name(text), None, "{text:?}");
    }
    assert_eq!(RecordType(54).name(), "UNKNOWN");
    assert_eq!(RecordType(54).text(), "TYPE54");
    assert_eq!(
        RecordType::from_name(&RecordType(54).text()),
        Some(RecordType(54))
    );
}

#[test]
fn only_data_types_are_data() {
    for data in [1, 52, 127, 256, 0xEFFF, 0xFF00, 0xFFFE] {
        assert!(RecordType(data).is_data(), "{data}");
    }
    for meta in [0, 41, 128, 250, 252, 255, 0xF000, 0xFEFF, 0xFFFF] {
        assert!(!RecordType(meta).is_data(), "{meta}");
    }
}

fn roundtrip(rd: RData) -> RData {
    let rec = Record::new(Name::from_str("svc.example.com").unwrap(), 300, rd);
    let mut w = Writer::new();
    rec.encode(&mut w);
    let mut r = Reader::new(&w.buf);
    Record::parse(&mut r).unwrap().rdata
}

fn boxed_params(params: Vec<(u16, Vec<u8>)>) -> Box<[(u16, Box<[u8]>)]> {
    params
        .into_iter()
        .map(|(key, value)| (key, value.into_boxed_slice()))
        .collect::<Vec<_>>()
        .into_boxed_slice()
}

#[cfg(target_pointer_width = "64")]
#[test]
/// The largest variant sets the cost of every record.
fn rdata_layout_stays_cache_compact() {
    assert_eq!(
        std::mem::size_of::<RData>(),
        48,
        "RData grew. Check that a new variant was added inline, and Box rare large variants"
    );
    assert_eq!(std::mem::size_of::<Record>(), 72);
    assert_eq!(std::mem::size_of::<(u16, Box<[u8]>)>(), 24);
}

#[cfg(target_pointer_width = "64")]
#[test]
/// Caches bound their memory by these figures, so they must follow what records hold.
fn footprint_counts_what_a_record_holds() {
    let name = Name::from_str("n1234.big.test").unwrap();
    let address = Record::new(name.clone(), 300, RData::A(Ipv4Addr::LOCALHOST));
    // The record, and its 16-byte name behind two reference counts in a 48-byte block.
    assert_eq!(address.footprint(), 120);

    let empty_strings = Record::new(name, 300, RData::Txt(vec![Vec::new(); 1000]));
    assert!(
        empty_strings.footprint() >= 1000 * std::mem::size_of::<Vec<u8>>(),
        "each empty TXT string costs a Vec header"
    );
}

#[test]
fn typed_rdata_wire_roundtrip() {
    let tlsa = RData::Tlsa {
        usage: 3,
        selector: 1,
        matching: 1,
        data: vec![0xab, 0xcd, 0xef],
    };
    assert_eq!(roundtrip(tlsa.clone()), tlsa);
    assert_eq!(tlsa.record_type(), RecordType::TLSA);

    let sshfp = RData::Sshfp {
        algorithm: 4,
        fp_type: 2,
        fingerprint: vec![1, 2, 3, 4, 5],
    };
    assert_eq!(roundtrip(sshfp.clone()), sshfp);
    assert_eq!(sshfp.record_type(), RecordType::SSHFP);

    let naptr = RData::Naptr(Box::new(Naptr {
        order: 100,
        preference: 10,
        flags: b"U".to_vec(),
        services: b"E2U+sip".to_vec(),
        regexp: b"!^.*$!sip:info@example.com!".to_vec(),
        replacement: Name::root(),
    }));
    assert_eq!(roundtrip(naptr.clone()), naptr);
    assert_eq!(naptr.record_type(), RecordType::NAPTR);

    let uri = RData::Uri {
        priority: 10,
        weight: 1,
        target: b"https://example.com/".to_vec(),
    };
    assert_eq!(roundtrip(uri.clone()), uri);
    assert_eq!(uri.record_type(), RecordType::URI);

    let svcb = RData::Svcb {
        priority: 1,
        target: Name::from_str("svc.example.net").unwrap(),
        params: boxed_params(vec![(1, vec![2, b'h', b'2']), (3, vec![0x01, 0xbb])]),
    };
    assert_eq!(roundtrip(svcb.clone()), svcb);
    assert_eq!(svcb.record_type(), RecordType::SVCB);

    let https = RData::Https {
        priority: 0,
        target: Name::from_str("svc.example.net").unwrap(),
        params: Box::default(),
    };
    assert_eq!(roundtrip(https.clone()), https);
    assert_eq!(https.record_type(), RecordType::HTTPS);

    let dname = RData::Dname(Name::from_str("target.example.net").unwrap());
    assert_eq!(roundtrip(dname.clone()), dname);
    assert_eq!(dname.record_type(), RecordType::DNAME);
}

/// A record owned by `owner` whose RDATA is `rdata`, as a message holds it from offset 0.
fn record_wire(owner: &Name, rtype: u16, rdata: &[u8]) -> Vec<u8> {
    let mut wire = owner.as_uncompressed_wire().to_vec();
    wire.extend_from_slice(&rtype.to_be_bytes());
    wire.extend_from_slice(&[0, 1, 0, 0, 0, 0]);
    wire.extend_from_slice(&u16::try_from(rdata.len()).unwrap().to_be_bytes());
    wire.extend_from_slice(rdata);
    wire
}

#[test]
/// Copied whole into another message, a compression pointer would aim at the wrong place, so
/// the names of the obsolete types are read out in full. Each layout is the type's RFC: fixed
/// bytes before the names, the names, then the rest.
fn obsolete_types_carry_their_names_whole() {
    const LAYOUTS: [(u16, usize, usize, bool); 14] = [
        (3, 0, 1, false),
        (4, 0, 1, false),
        (7, 0, 1, false),
        (8, 0, 1, false),
        (9, 0, 1, false),
        (14, 0, 2, false),
        (17, 0, 2, false),
        (18, 2, 1, false),
        (21, 2, 1, false),
        (23, 0, 1, false),
        (24, 18, 1, true),
        (26, 2, 2, false),
        (30, 0, 1, true),
        (36, 2, 1, false),
    ];
    let owner = Name::from_str("host.example").unwrap();
    for (rtype, fixed, names, rest) in LAYOUTS {
        let tail: &[u8] = if rest { &[1, 2, 3] } else { &[] };
        let (mut compressed, mut whole) = (vec![0x5a; fixed], vec![0x5a; fixed]);
        for _ in 0..names {
            compressed.extend_from_slice(&[0xc0, 0x00]);
            whole.extend_from_slice(owner.as_uncompressed_wire());
        }
        compressed.extend_from_slice(tail);
        whole.extend_from_slice(tail);
        let wire = record_wire(&owner, rtype, &compressed);
        let record = Record::parse(&mut Reader::new(&wire))
            .unwrap_or_else(|error| panic!("type {rtype}: {error}"));
        assert_eq!(record.rdata, RData::Unknown(rtype, whole), "type {rtype}");
        assert_eq!(
            roundtrip(record.rdata.clone()),
            record.rdata,
            "type {rtype}"
        );
        if !rest {
            compressed.push(0);
            let wire = record_wire(&owner, rtype, &compressed);
            assert!(
                Record::parse(&mut Reader::new(&wire)).is_err(),
                "type {rtype}: a byte past the last name must be refused"
            );
        }
    }

    let longest = Name::from_labels(vec![
        vec![b'a'; 63],
        vec![b'b'; 63],
        vec![b'c'; 63],
        vec![b'd'; 61],
    ])
    .unwrap();
    let mut sig = vec![0; 18];
    sig.extend_from_slice(&[0xc0, 0x00]);
    sig.resize(usize::from(u16::MAX), 7);
    let wire = record_wire(&longest, 24, &sig);
    let Err(error) = Record::parse(&mut Reader::new(&wire)) else {
        panic!("an RDATA that outgrows its length field once expanded must be refused");
    };
    assert!(error.to_string().contains("65535"), "{error}");
}

#[test]
fn svcb_wire_rejects_compressed_target_and_non_increasing_keys() {
    let compressed = [0, 0, 64, 0, 1, 0, 0, 0, 0, 0, 4, 0, 1, 0xc0, 0x00];
    assert!(Record::parse(&mut Reader::new(&compressed)).is_err());

    let mut reversed = vec![0, 0, 64, 0, 1, 0, 0, 0, 0, 0, 15, 0, 1, 0];
    reversed.extend_from_slice(&[0, 3, 0, 2, 1, 187]);
    reversed.extend_from_slice(&[0, 1, 0, 2, 1, b'h']);
    assert!(Record::parse(&mut Reader::new(&reversed)).is_err());
}

#[test]
/// Outside a message a pointer aims into nothing, so bytes a message would follow are refused.
fn rdata_outside_a_message_takes_no_compression_pointer() {
    let pointer = [0, 10, 0xc0, 0x00];
    let in_message = RData::parse(RecordType::MX, &mut Reader::new(&pointer), pointer.len());
    assert!(in_message.is_ok(), "a message follows it: {in_message:?}");
    let alone = RData::from_uncompressed_wire(RecordType::MX, &pointer);
    assert!(alone.is_err(), "nothing to point into: {alone:?}");

    assert_eq!(
        RData::from_uncompressed_wire(RecordType::MX, &[0, 10, 1, b'm', 0]),
        Ok(RData::Mx {
            preference: 10,
            exchange: Name::from_str("m.").unwrap(),
        })
    );
    assert!(
        RData::from_uncompressed_wire(RecordType::A, &[192, 0, 2, 1, 0]).is_err(),
        "a byte past the RDATA must be refused"
    );
    assert!(
        RData::from_uncompressed_wire(RecordType(17), &[0xc0, 0x00, 0]).is_err(),
        "an obsolete type's name may not point either"
    );
    let rp = [1, b'm', 0, 0];
    assert_eq!(
        RData::from_uncompressed_wire(RecordType(17), &rp),
        Ok(RData::Unknown(17, rp.to_vec()))
    );
}

#[test]
/// RFC 3597 limits compression to RFC 1035 types: a pointer means something only inside its
/// message, so a party copying RDATA whole would produce names pointing at the wrong place. The
/// owner name is written first so the shared suffix is already in the message and compression
/// has somewhere to happen.
///
/// MX in the same message is an RFC 1035 type and must be compressed; turning compression off
/// entirely would grow responses, so both sides are pinned.
fn rdata_names_outside_rfc1035_are_never_compressed() {
    /// Walks the name field in RDATA looking for a compression pointer. The pointer comes after
    /// some literal labels, not at the first byte, and searching the whole buffer for 0xC0 bits
    /// would also hit ordinary values like ports or TTLs.
    fn name_is_compressed(rdata: &[u8], mut at: usize) -> bool {
        while at < rdata.len() {
            let len = rdata[at];
            if len & 0xC0 == 0xC0 {
                return true;
            }
            if len == 0 {
                return false;
            }
            at += 1 + usize::from(len);
        }
        false
    }

    let apex = Name::from_str("wire.test").unwrap();
    let target = Name::from_str("t.wire.test").unwrap();
    // NAPTR's name field starts at 15: after order 2, preference 2, and three strings.
    let cases: Vec<(&str, RData, usize, bool)> = vec![
        (
            "SRV",
            RData::Srv {
                priority: 1,
                weight: 2,
                port: 5060,
                target: target.clone(),
            },
            6,
            false,
        ),
        ("DNAME", RData::Dname(target.clone()), 0, false),
        (
            "NAPTR",
            RData::Naptr(Box::new(Naptr {
                order: 1,
                preference: 2,
                flags: b"u".to_vec(),
                services: b"E2U+sip".to_vec(),
                regexp: Vec::new(),
                replacement: target.clone(),
            })),
            15,
            false,
        ),
        (
            "SVCB",
            RData::Svcb {
                priority: 1,
                target: target.clone(),
                params: Box::default(),
            },
            2,
            false,
        ),
        (
            "MX",
            RData::Mx {
                preference: 10,
                exchange: target.clone(),
            },
            2,
            true,
        ),
        ("CNAME", RData::Cname(target.clone()), 0, true),
        ("NS", RData::Ns(target.clone()), 0, true),
    ];

    for (label, rdata, name_at, compressible) in cases {
        let mut writer = Writer::new();
        // The suffix must already be in the message for compression to have somewhere to
        // happen.
        apex.encode(&mut writer);
        let start = writer.buf.len();
        rdata.encode(&mut writer);
        assert!(writer.error().is_none(), "Encoding {label} failed");
        let body = &writer.buf[start..];
        assert_eq!(
            name_is_compressed(body, name_at),
            compressible,
            "{label} compression does not match the spec: {body:02x?}"
        );
    }
}

#[test]
fn svcb_encoder_never_compresses_target_name() {
    let name = Name::from_str("svc.example").unwrap();
    let record = Record::new(
        name.clone(),
        60,
        RData::Svcb {
            priority: 1,
            target: name,
            params: Box::default(),
        },
    );
    let mut writer = Writer::new();
    record.encode(&mut writer);
    assert!(writer.error().is_none());
    assert_eq!(writer.buf[25], 3, "First TargetName label is not a pointer");
    assert_eq!(&writer.buf[25..], b"\x03svc\x07example\x00");
}

#[test]
fn svcb_known_parameter_formats_are_strict() {
    let invalid = [
        vec![(3, vec![0, 53]), (3, vec![0, 54])],
        vec![(3, vec![0])],
        vec![(1, vec![])],
        vec![(2, vec![])],
        vec![(4, vec![])],
        vec![(6, vec![0; 15])],
        vec![(u16::MAX, vec![])],
    ];
    for params in invalid {
        let rdata = RData::Https {
            priority: 1,
            target: Name::root(),
            params: boxed_params(params),
        };
        assert!(rdata.validate().is_err(), "{rdata:?}");
    }

    let valid = RData::Https {
        priority: 1,
        target: Name::root(),
        params: boxed_params(vec![
            (0, vec![0, 1, 0, 3]),
            (1, vec![2, b'h', b'2']),
            (2, vec![]),
            (3, 443u16.to_be_bytes().to_vec()),
        ]),
    };
    assert!(valid.validate().is_ok());
}
