use super::*;

#[test]
/// Ignoring it would drop the constraint.
fn nameconstraints_unsupported_form_rejected() {
    let data = [0x30, 0x05, 0x81, 0x03, b'a', b'b', b'c'];
    let (mut dns, mut ips) = (Vec::new(), Vec::new());
    assert_eq!(
        parse_name_subtrees(&data, &mut dns, &mut ips),
        Err(TlsError::BadCert)
    );
}

#[test]
fn nameconstraints_nonzero_minimum_rejected() {
    let data = [0x30, 0x06, 0x82, 0x01, b'a', 0x80, 0x01, 0x01];
    let (mut dns, mut ips) = (Vec::new(), Vec::new());
    assert_eq!(
        parse_name_subtrees(&data, &mut dns, &mut ips),
        Err(TlsError::BadCert)
    );
}

#[test]
fn nameconstraints_dns_subtree_still_parses() {
    let mut d = vec![0x30u8, 0x06, 0x82, 0x04];
    d.extend_from_slice(b"ex.c");
    let (mut dns, mut ips) = (Vec::new(), Vec::new());
    assert_eq!(parse_name_subtrees(&d, &mut dns, &mut ips), Ok(()));
    assert_eq!(dns, vec!["ex.c".to_string()]);
}

#[test]
fn duplicate_extension_rejected() {
    let dup = [
        0x30, 0x16, 0x30, 0x09, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x02, 0x30, 0x00, 0x30, 0x09,
        0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x02, 0x30, 0x00,
    ];
    assert!(matches!(parse_extensions(&dup), Err(TlsError::BadCert)));

    let one = [
        0x30, 0x0b, 0x30, 0x09, 0x06, 0x03, 0x55, 0x1d, 0x13, 0x04, 0x02, 0x30, 0x00,
    ];
    assert!(parse_extensions(&one).is_ok());
}

/// All test inputs are shorter than 128 bytes.
fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut out = vec![tag, u8::try_from(content.len()).unwrap()];
    out.extend_from_slice(content);
    out
}

/// `critical` is the BOOLEAN content byte.
fn one_extension(oid: &[u8], critical: Option<&[u8]>, value: &[u8]) -> Vec<u8> {
    let mut ext = tlv(der::OID, oid);
    if let Some(critical) = critical {
        ext.extend(tlv(der::BOOLEAN, critical));
    }
    ext.extend(tlv(der::OCTET_STRING, value));
    tlv(der::SEQUENCE, &tlv(der::SEQUENCE, &ext))
}

fn basic_constraints(fields: &[u8]) -> Vec<u8> {
    one_extension(OID_BASIC_CONSTRAINTS, None, &tlv(der::SEQUENCE, fields))
}

#[test]
/// Accepting certificates other verifiers reject would split verdicts between verifiers.
fn extension_structure_is_strict_der() {
    let empty_seq = tlv(der::SEQUENCE, &[]);
    let with_critical =
        |critical: &[u8]| one_extension(OID_BASIC_CONSTRAINTS, Some(critical), &empty_seq);
    assert!(parse_extensions(&with_critical(&[0xFF])).is_ok());
    assert!(parse_extensions(&with_critical(&[0x00])).is_ok());
    for critical in [&[][..], &[0x01], &[0xFF, 0xFF]] {
        assert!(
            parse_extensions(&with_critical(critical)).is_err(),
            "BOOLEAN {critical:02x?}"
        );
    }

    let mut trailing = tlv(der::OID, OID_BASIC_CONSTRAINTS);
    trailing.extend(tlv(der::OCTET_STRING, &empty_seq));
    trailing.extend(tlv(der::NULL, &[]));
    let trailing = tlv(der::SEQUENCE, &tlv(der::SEQUENCE, &trailing));
    assert!(parse_extensions(&trailing).is_err(), "extnValue 뒤의 값");

    let empty_bits = tlv(der::BIT_STRING, &[0x00]);
    for (oid, value) in [
        (OID_SAN, &empty_seq),
        (OID_BASIC_CONSTRAINTS, &empty_seq),
        (OID_KEY_USAGE, &empty_bits),
        (OID_EKU, &empty_seq),
        (OID_NAME_CONSTRAINTS, &empty_seq),
        (OID_AIA, &empty_seq),
    ] {
        assert!(
            parse_extensions(&one_extension(oid, None, value)).is_ok(),
            "{oid:02x?}"
        );
        let mut tail = value.clone();
        tail.extend(tlv(der::NULL, &[]));
        assert!(
            parse_extensions(&one_extension(oid, None, &tail)).is_err(),
            "extnValue 안에서 값 뒤에 붙은 NULL {oid:02x?}"
        );
    }
}

#[test]
/// It may limit what the certificate allows, and skipping it would drop that limit.
fn unknown_critical_extension_rejected() {
    let unknown = [0x2a, 0x03, 0x04];
    let empty_seq = tlv(der::SEQUENCE, &[]);
    let with_critical = |critical| parse_extensions(&one_extension(&unknown, critical, &empty_seq));
    assert!(with_critical(None).is_ok());
    assert!(with_critical(Some(&[0x00])).is_ok());
    assert!(with_critical(Some(&[0xFF])).is_err());
}

#[test]
fn basic_constraints_follow_the_grammar() {
    let ca = tlv(der::BOOLEAN, &[0xFF]);
    let zero = tlv(der::INTEGER, &[0x00]);

    let mut ca_zero = ca.clone();
    ca_zero.extend(&zero);
    let parsed = parse_extensions(&basic_constraints(&ca_zero)).unwrap();
    assert!(parsed.is_ca);
    assert_eq!(parsed.path_len, Some(0));

    let parsed = parse_extensions(&basic_constraints(&ca)).unwrap();
    assert!(parsed.is_ca);
    assert_eq!(parsed.path_len, None);

    let mut negative = ca.clone();
    negative.extend(tlv(der::INTEGER, &[0xFF]));
    assert!(
        parse_extensions(&basic_constraints(&negative)).is_err(),
        "pathLen -1"
    );

    let mut huge = ca.clone();
    huge.extend(tlv(der::INTEGER, &[0x01, 0x00, 0x00, 0x00, 0x00]));
    assert!(
        parse_extensions(&basic_constraints(&huge)).is_err(),
        "pathLen 이 u32 를 넘음"
    );

    let mut reversed = zero.clone();
    reversed.extend(&ca);
    assert!(
        parse_extensions(&basic_constraints(&reversed)).is_err(),
        "순서가 뒤바뀜"
    );

    let mut twice = ca.clone();
    twice.extend(&ca);
    assert!(
        parse_extensions(&basic_constraints(&twice)).is_err(),
        "cA 가 두 번"
    );

    let mut extra = ca_zero.clone();
    extra.extend(tlv(der::NULL, &[]));
    assert!(
        parse_extensions(&basic_constraints(&extra)).is_err(),
        "모르는 값"
    );
}

#[test]
fn eku_and_san_reject_foreign_values() {
    let mut purposes = tlv(der::OID, EKU_SERVER_AUTH);
    let eku = one_extension(OID_EKU, None, &tlv(der::SEQUENCE, &purposes));
    assert_eq!(parse_extensions(&eku).unwrap().eku_server_auth, Some(true));
    purposes.extend(tlv(der::NULL, &[]));
    let eku = one_extension(OID_EKU, None, &tlv(der::SEQUENCE, &purposes));
    assert!(parse_extensions(&eku).is_err());

    let san = |name: &[u8]| one_extension(OID_SAN, None, &tlv(der::SEQUENCE, &tlv(0x82, name)));
    assert_eq!(
        parse_extensions(&san(b"example.com")).unwrap().san_dns,
        ["example.com"]
    );
    assert!(parse_extensions(&san("예시.com".as_bytes())).is_err());
}

#[test]
/// A URI in the CRL issuer field names who signs the list, not where to fetch it.
fn crl_urls_come_from_full_names_only() {
    let uri = |text: &str| tlv(0x86, text.as_bytes());
    let name = |choice: u8, text: &str| tlv(der::context(0), &tlv(choice, &uri(text)));
    let mut signed_elsewhere = name(der::context(0), "http://a.test/crl");
    signed_elsewhere.extend(tlv(der::context(2), &uri("http://issuer.test/")));
    let points = [
        tlv(der::SEQUENCE, &signed_elsewhere),
        tlv(
            der::SEQUENCE,
            &name(der::context(1), "http://relative.test/crl"),
        ),
        tlv(der::SEQUENCE, &name(der::context(0), "ldap://b.test/crl")),
    ]
    .concat();
    let crl_dp = one_extension(OID_CRL_DP, None, &tlv(der::SEQUENCE, &points));
    assert_eq!(
        parse_extensions(&crl_dp).unwrap().crl_urls,
        ["http://a.test/crl"]
    );
}
