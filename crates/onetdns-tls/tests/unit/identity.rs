use super::*;
use crate::der::tlv;
use crate::testing::{ml_dsa_cert, ml_dsa_pkcs8};
use crate::x509::SelfSigned;

const KEY: [u8; 32] = [7; 32];

fn reason(made: Result<Identity, IdentityError>) -> Option<IdentityError> {
    made.err()
}

#[test]
fn a_key_reads_the_same_from_each_of_its_forms() {
    let secret = p256::SecretKey::from_slice(&KEY).unwrap();
    let sec1 = secret.to_sec1_der().unwrap();
    let pkcs8 = p256_to_pem(&secret);
    let sec1 = pem::encode("EC PRIVATE KEY", &sec1);
    for text in [pkcs8.as_str(), &sec1, &format!("{sec1}{}", pkcs8.as_str())] {
        assert_eq!(p256_from_pem(text.as_bytes()), Some(secret.clone()));
    }
    for broken in ["", &pkcs8[..pkcs8.len() / 2], &sec1.replace("EC ", "")] {
        assert_eq!(p256_from_pem(broken.as_bytes()), None, "{broken}");
    }
}

#[test]
fn an_identity_needs_a_chain_and_the_key_of_its_first_certificate() {
    let (mine, other) = (SelfSigned::server("a.test"), SelfSigned::server("b.test"));
    let (chain, key) = (mine.certificate_pem(), mine.key_pem());
    let read = |chain: &str, key: &str| Identity::from_pem(chain.as_bytes(), key.as_bytes());

    let both = [chain.as_str(), &other.certificate_pem()].concat();
    let identity = read(&both, &key).ok().unwrap();
    assert_eq!(identity.chain(), [mine.certificate(), other.certificate()]);
    assert_eq!(identity.scheme(), ECDSA_SECP256R1_SHA256);
    let leaf = X509::parse(mine.certificate()).unwrap();
    let signature = identity.sign(b"content");
    let checked = leaf.verify_signature(identity.scheme(), b"content", &signature);
    assert_eq!(checked, Ok(()));

    let broken = chain.replacen("MII", "M!!", 1);
    let after_broken = [chain.as_str(), &broken].concat();
    for (chain, key, expected) in [
        ("", key.as_str(), IdentityError::NoCertificate),
        (&broken, &key, IdentityError::BadCertificate),
        (&after_broken, &key, IdentityError::BadCertificate),
        (&chain, "", IdentityError::BadKey),
        (&chain, &chain, IdentityError::BadKey),
        (&chain, &other.key_pem(), IdentityError::Mismatch),
    ] {
        assert_eq!(reason(read(chain, key)), Some(expected), "{expected}");
    }
    let empty = Identity::from_pkcs8(vec![mine.certificate().to_vec(), Vec::new()], &[]);
    assert_eq!(reason(empty), Some(IdentityError::BadCertificate));
}

#[test]
fn the_seed_follows_the_key_and_nothing_else() {
    let seed = |key| {
        let secret = p256::SecretKey::from_slice(&[key; 32]).unwrap();
        *Identity::of_p256(vec![vec![key]], secret).seed()
    };
    assert_eq!(seed(7), seed(7));
    assert_ne!(seed(7), seed(8));
    assert_ne!(seed(7), KEY, "씨앗이 개인 키를 그대로 드러냅니다");

    let ml_dsa = |seed| {
        let (certificate, key) = ml_dsa_cert::<MlDsa44>([seed; 32], "dns.test", false, None);
        *Identity::from_pkcs8(vec![certificate], &key)
            .ok()
            .unwrap()
            .seed()
    };
    assert_eq!(ml_dsa(7), ml_dsa(7));
    assert_ne!(ml_dsa(7), ml_dsa(8));
}

#[test]
fn ml_dsa_44_keys_load_only_with_a_seed() {
    let seed = [0x43; 32];
    let (cert, seed_form) = ml_dsa_cert::<MlDsa44>(seed, "dns.test", false, None);
    let load = |key: &[u8]| reason(Identity::from_pkcs8(vec![cert.clone()], key));
    assert_eq!(load(&seed_form), None);
    let text = pem::encode("PRIVATE KEY", &seed_form);
    let from_pem = Identity::from_pem(
        pem::encode("CERTIFICATE", &cert).as_bytes(),
        text.as_bytes(),
    );
    assert_eq!(from_pem.ok().unwrap().scheme(), MLDSA44);

    let expanded = tlv(der::OCTET_STRING, &[0; 2560]);
    let both = [tlv(der::OCTET_STRING, &seed), expanded.clone()].concat();
    let both = ml_dsa_pkcs8::<MlDsa44>(&tlv(der::SEQUENCE, &both));
    assert_eq!(
        load(&both),
        Some(IdentityError::BadKey),
        "시드와 맞지 않는 확장 키는 거부해야 한다"
    );
    let expanded = ml_dsa_pkcs8::<MlDsa44>(&expanded);
    assert_eq!(load(&expanded), Some(IdentityError::BadKey));

    let (_, other_key) = ml_dsa_cert::<MlDsa44>([0x44; 32], "dns.test", false, None);
    assert_eq!(
        load(&other_key),
        Some(IdentityError::Mismatch),
        "인증서와 다른 키는 거부해야 합니다"
    );
}
