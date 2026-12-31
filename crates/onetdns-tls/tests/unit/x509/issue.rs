use super::*;
use crate::der::{bit_string_bytes, Der};
use crate::x509::X509;

#[test]
fn a_self_signed_certificate_fits_what_clients_check() {
    for host in ["dns.example.test", "192.0.2.1", "2001:db8::1"] {
        let made = SelfSigned::server(host);
        let certificate = X509::parse(made.certificate()).unwrap();
        assert!(certificate.matches_hostname(host), "{host}");
        assert!(!certificate.matches_hostname("other.test"), "{host}");
        assert_eq!(certificate.verify_signed_by(&certificate), Ok(()));
        assert_eq!(certificate.eku_server_auth, Some(true));
        assert!(certificate.valid_at(onetdns_core::unix_now() as i64));
        let validity = certificate.not_after - certificate.not_before;
        assert!(validity < MAX_VALIDITY_DAYS * 86400, "{validity}");
    }
}

#[test]
fn every_serial_is_positive_minimal_and_its_own() {
    let serials: std::collections::HashSet<_> = (0..64)
        .map(|_| {
            let made = SelfSigned::server("serial.test");
            X509::parse(made.certificate()).unwrap().serial
        })
        .collect();
    assert_eq!(serials.len(), 64);
    for serial in serials {
        assert_eq!((serial.len(), serial[0] >> 6), (16, 1), "{serial:02x?}");
    }
}

#[test]
fn a_request_names_its_domains_and_is_signed_by_its_key() {
    let key = SigningKey::from(generate_p256());
    let domains = ["a.test", "b.test"].map(String::from);
    let request = certificate_request(&domains, &key);

    let mut outer = Der::new(&request);
    let mut parts = Der::new(outer.expect(der::SEQUENCE).unwrap());
    let (unsigned, info) = parts.next_raw().unwrap();
    let algorithm = parts.expect(der::SEQUENCE).unwrap();
    assert_eq!(algorithm, tlv(der::OID, OID_ECDSA_SHA256));
    let signature = bit_string_bytes(parts.expect(der::BIT_STRING).unwrap()).unwrap();
    assert!(parts.is_empty() && outer.is_empty());

    let mut info = info.der();
    assert_eq!(info.expect(der::INTEGER).unwrap(), [0]);
    assert_eq!(info.expect(der::SEQUENCE).unwrap(), []);
    assert_eq!(
        info.next_raw().unwrap().0,
        public_key_info(key.verifying_key())
    );
    let attributes = info.expect(der::context(0)).unwrap();
    assert!(info.is_empty());
    let names = [tlv(0x82, b"a.test"), tlv(0x82, b"b.test")].concat();
    let names = extension(OID_SAN, &sequence(&names));
    assert!(attributes.ends_with(&sequence(&names)));

    use p256::ecdsa::signature::Verifier;
    let signature = Signature::from_der(signature).unwrap();
    key.verifying_key().verify(unsigned, &signature).unwrap();
}
