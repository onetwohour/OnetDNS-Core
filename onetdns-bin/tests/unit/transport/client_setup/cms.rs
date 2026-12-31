use super::*;
use onetdns_tls::der::{Der, SEQUENCE};
use onetdns_tls::SelfSigned;
use p256::ecdsa::signature::Verifier;

const CONTENT: &[u8] = b"<plist version=\"1.0\"><dict/></plist>\n";

fn elements(content: &[u8]) -> Vec<Vec<u8>> {
    let mut der = Der::new(content);
    let mut out = Vec::new();
    while !der.is_empty() {
        out.push(der.next_raw().unwrap().0.to_vec());
    }
    out
}

#[test]
fn signed_data_carries_the_content_the_chain_and_a_valid_signature() {
    let identity = SelfSigned::server("dns.example").into_identity();
    let out = signed_data(CONTENT, &identity).unwrap();
    let leaf = X509::parse(&identity.chain()[0]).unwrap();

    let mut top = Der::new(&out);
    let mut info = Der::new(top.expect(SEQUENCE).unwrap());
    assert!(top.is_empty(), "ContentInfo 뒤에 남는 바이트가 있습니다");
    assert_eq!(info.expect(OID).unwrap(), OID_SIGNED_DATA);
    let mut explicit = Der::new(info.expect(context(0)).unwrap());
    let mut signed = Der::new(explicit.expect(SEQUENCE).unwrap());
    assert!(info.is_empty() && explicit.is_empty());

    assert_eq!(signed.expect(INTEGER).unwrap(), [1]);
    let sha256 = sequence(&tlv(OID, OID_SHA256));
    assert_eq!(signed.expect(SET).unwrap(), sha256.as_slice());
    let mut encapsulated = Der::new(signed.expect(SEQUENCE).unwrap());
    assert_eq!(encapsulated.expect(OID).unwrap(), OID_DATA);
    let mut wrapped = Der::new(encapsulated.expect(context(0)).unwrap());
    assert_eq!(wrapped.expect(OCTET_STRING).unwrap(), CONTENT);
    assert_eq!(
        elements(signed.expect(context(0)).unwrap()),
        identity.chain()
    );
    let mut signers = Der::new(signed.expect(SET).unwrap());
    let mut signer = Der::new(signers.expect(SEQUENCE).unwrap());
    assert!(signed.is_empty() && signers.is_empty());

    assert_eq!(signer.expect(INTEGER).unwrap(), [1]);
    let mut sid = Der::new(signer.expect(SEQUENCE).unwrap());
    assert_eq!(sid.next_raw().unwrap().0, leaf.issuer_raw.as_slice());
    assert_eq!(sid.expect(INTEGER).unwrap(), leaf.serial.as_slice());
    assert_eq!(signer.next_raw().unwrap().0, sha256.as_slice());
    let attributes = signer.expect(context(0)).unwrap();
    assert_eq!(
        signer.next_raw().unwrap().0,
        sequence(&tlv(OID, OID_ECDSA_SHA256)).as_slice()
    );
    let signature = signer.expect(OCTET_STRING).unwrap();
    assert!(signer.is_empty());

    let listed = elements(attributes);
    let mut sorted = listed.clone();
    sorted.sort();
    assert_eq!(listed, sorted, "DER SET OF 순서가 아닙니다");
    assert_eq!(
        listed,
        vec![
            attribute(OID_CONTENT_TYPE, &tlv(OID, OID_DATA)),
            attribute(
                OID_MESSAGE_DIGEST,
                &tlv(OCTET_STRING, &Sha256::digest(CONTENT))
            ),
        ]
    );

    let key = p256::ecdsa::VerifyingKey::from_sec1_bytes(&leaf.public_key).unwrap();
    let signature = p256::ecdsa::Signature::from_der(signature).unwrap();
    assert!(
        key.verify(&tlv(SET, attributes), &signature).is_ok(),
        "서명이 SET 태그의 서명 속성을 덮지 않습니다"
    );
}

fn ml_dsa_identity() -> Identity {
    use onetdns_core::ml_dsa::{MlDsa44, ParameterSet, SigningKey};
    use onetdns_tls::der::BIT_STRING;
    let seed = [7; 32];
    let key = SigningKey::<MlDsa44>::from_seed(&seed);
    let algorithm = sequence(&tlv(OID, MlDsa44::OID));
    let bits = |bytes: &[u8]| tlv(BIT_STRING, &[&[0], bytes].concat());
    let (name, time) = (sequence(&[]), tlv(0x17, b"250101000000Z"));
    let public_key = sequence(&[algorithm.clone(), bits(key.public_key())].concat());
    let signed = [
        tlv(INTEGER, &[1]),
        algorithm.clone(),
        name.clone(),
        sequence(&[time.clone(), time].concat()),
        name,
        public_key,
    ];
    let certificate = [sequence(&signed.concat()), algorithm.clone(), bits(&[0])];
    let secret = tlv(OCTET_STRING, &tlv(0x80, &seed));
    let pkcs8 = sequence(&[tlv(INTEGER, &[0]), algorithm, secret].concat());
    Identity::from_pkcs8(vec![sequence(&certificate.concat())], &pkcs8).unwrap()
}

#[test]
fn a_key_apple_devices_cannot_verify_signs_nothing() {
    assert!(signed_data(CONTENT, &ml_dsa_identity()).is_none());
}

#[test]
fn certificates_are_in_der_set_order() {
    let mut made = ["dns.example", "other.example"].map(SelfSigned::server);
    made.sort_by(|a, b| b.certificate().cmp(a.certificate()));
    let chain = made.each_ref().map(SelfSigned::certificate_pem).concat();
    let identity = Identity::from_pem(chain.as_bytes(), made[0].key_pem().as_bytes()).unwrap();
    let out = signed_data(CONTENT, &identity).unwrap();
    let sorted = [made[1].certificate(), made[0].certificate()].concat();
    let tagged = tlv(context(0), &sorted);
    assert!(
        out.windows(tagged.len())
            .any(|window| window == tagged.as_slice()),
        "인증서 집합이 정렬되지 않았습니다"
    );
}
