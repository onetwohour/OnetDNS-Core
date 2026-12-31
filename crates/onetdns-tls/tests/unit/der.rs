use super::*;

#[test]
fn parse_sequence_of_primitives() {
    let oid = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b];
    let mut inner = Vec::new();
    inner.extend_from_slice(&[INTEGER, 0x01, 0x05]);
    inner.push(OID);
    inner.push(oid.len() as u8);
    inner.extend_from_slice(&oid);
    inner.extend_from_slice(&[BIT_STRING, 0x03, 0x00, 0xAB, 0xCD]);
    let mut der = Vec::new();
    der.push(SEQUENCE);
    der.push(inner.len() as u8);
    der.extend_from_slice(&inner);

    let mut top = Der::new(&der);
    let seq = top.expect(SEQUENCE).unwrap();
    let mut r = Der::new(seq);
    assert_eq!(r.expect(INTEGER).unwrap(), &[0x05]);
    assert_eq!(r.expect(OID).unwrap(), &oid);
    let bs = r.expect(BIT_STRING).unwrap();
    assert_eq!(bit_string_bytes(bs).unwrap(), &[0xAB, 0xCD]);
    assert!(r.is_empty());
}

#[test]
fn long_form_length() {
    let body = vec![0x77u8; 200];
    let mut der = vec![OCTET_STRING, 0x81, 0xC8];
    der.extend_from_slice(&body);
    let mut r = Der::new(&der);
    let v = r.expect(OCTET_STRING).unwrap();
    assert_eq!(v.len(), 200);
    assert_eq!(v, &body[..]);
}

#[test]
fn nested_and_raw() {
    let der = [SEQUENCE, 0x05, SEQUENCE, 0x03, INTEGER, 0x01, 0x01];
    let mut top = Der::new(&der);
    let (raw, tlv) = top.next_raw().unwrap();
    assert_eq!(raw, &der[..]);
    assert_eq!(tlv.tag, SEQUENCE);
    let mut inner = tlv.der();
    let inner_seq = inner.expect(SEQUENCE).unwrap();
    assert_eq!(Der::new(inner_seq).expect(INTEGER).unwrap(), &[0x01]);
}

#[test]
fn oversize_long_form_length_never_panics() {
    let mut r = Der::new(&[OCTET_STRING, 0x84, 0xFF, 0xFF, 0xFF, 0xFF, 0x00]);
    assert!(matches!(r.next(), Err(TlsError::BadCert)));
}

#[test]
fn non_minimal_length_rejected() {
    let mut r = Der::new(&[OCTET_STRING, 0x81, 0x05, 1, 2, 3, 4, 5]);
    assert!(r.next().is_err());

    let mut body = vec![OCTET_STRING, 0x82, 0x00, 0xC8];
    body.extend_from_slice(&[0u8; 200]);
    let mut r2 = Der::new(&body);
    assert!(r2.next().is_err());
}

#[test]
fn bit_string_validation() {
    assert_eq!(
        bit_string_bytes(&[0x00, 0xAB, 0xCD]).unwrap(),
        &[0xAB, 0xCD]
    );

    assert!(bit_string_bytes(&[0x08, 0xAB]).is_err());

    assert!(bit_string_bytes(&[0x03]).is_err());

    assert!(bit_string_bytes(&[0x03, 0x05]).is_err());

    assert_eq!(bit_string_bytes(&[0x03, 0xF8]).unwrap(), &[0xF8]);
}

#[test]
fn context_tag_and_errors() {
    assert_eq!(context(0), 0xA0);
    assert_eq!(context(3), 0xA3);

    let mut r = Der::new(&[SEQUENCE, 0x05, 0x01]);
    assert!(r.next().is_err());

    let mut r2 = Der::new(&[INTEGER, 0x01, 0x05]);
    assert!(r2.expect(SEQUENCE).is_err());
}

#[test]
fn uint_value_rejects_negative_and_non_minimal() {
    assert_eq!(uint_value(&[0x00]).unwrap(), 0);
    assert_eq!(uint_value(&[0x7F]).unwrap(), 127);
    assert_eq!(uint_value(&[0x00, 0x80]).unwrap(), 128);
    assert!(uint_value(&[]).is_err());
    assert!(uint_value(&[0x80]).is_err());
    assert!(uint_value(&[0x00, 0x7F]).is_err());
    assert!(uint_value(&[0x01, 0x00, 0x00, 0x00, 0x00]).is_err());
}

#[test]
fn parameters_end_or_are_one_null() {
    let accepted = |bytes: &[u8]| Der::new(bytes).end_with_optional_null().is_ok();
    assert!(accepted(&[]));
    assert!(accepted(&[NULL, 0x00]));
    assert!(!accepted(&[NULL, 0x01, 0x00]));
    assert!(!accepted(&[NULL, 0x00, NULL, 0x00]));
    assert!(!accepted(&[OCTET_STRING, 0x00]));
}

#[test]
fn what_is_written_reads_back_at_every_length_form() {
    for len in [0, 1, 0x7f, 0x80, 0xff, 0x100, 0xffff, 0x1_0000] {
        let value = vec![0x5a; len];
        let written = tlv(OCTET_STRING, &value);
        assert_eq!(written.len(), written.capacity(), "{len}");
        let mut read = Der::new(&written);
        assert_eq!(read.expect(OCTET_STRING).unwrap(), value, "{len}");
        assert!(read.is_empty(), "{len}");
    }
    assert_eq!(sequence(&[NULL, 0]), [SEQUENCE, 2, NULL, 0]);
}
