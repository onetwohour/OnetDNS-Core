use std::net::IpAddr;

use onetdns_core::pem;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey, VerifyingKey};
use zeroize::Zeroizing;

use crate::der::{self, sequence, tlv};
use crate::identity::p256_to_pem;
use crate::sys::fill_random;
use crate::x509::algorithm::{OID_ECDSA_SHA256, OID_EC_P256, OID_EC_PUBLIC_KEY};

#[cfg(feature = "test-certs")]
use crate::x509::extension::EKU_CLIENT_AUTH;
use crate::x509::extension::{EKU_SERVER_AUTH, OID_EKU, OID_SAN};
use crate::x509::{encode_time, OID_CN};
use crate::Identity;

const OID_EXTENSION_REQUEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x0e];
const UTF8_STRING: u8 = 0x0c;

/// Apple platforms reject a server certificate valid for longer.
pub const MAX_VALIDITY_DAYS: i64 = 825;

pub struct SelfSigned {
    certificate: Vec<u8>,
    key: p256::SecretKey,
}

impl SelfSigned {
    pub fn server(host: &str) -> Self {
        Self::new(host, EKU_SERVER_AUTH)
    }

    #[cfg(feature = "test-certs")]
    pub fn client(name: &str) -> Self {
        Self::new(name, EKU_CLIENT_AUTH)
    }

    fn new(host: &str, purpose: &[u8]) -> Self {
        let key = generate_p256();
        let signing = SigningKey::from(&key);
        let mut serial = [0; 16];
        fill_random(&mut serial);
        // DER: a clear first bit reads as positive, and a set second one needs no padding.
        serial[0] = (serial[0] & 0x7f) | 0x40;
        let not_before = onetdns_core::unix_now() as i64 - 3600;
        let not_after = not_before + (MAX_VALIDITY_DAYS - 1) * 86400;
        let name = common_name(host);
        let extensions = [
            extension(OID_SAN, &alternative_names([host])),
            extension(OID_EKU, &sequence(&tlv(der::OID, purpose))),
        ];
        let unsigned = [
            tlv(der::context(0), &tlv(der::INTEGER, &[2])),
            tlv(der::INTEGER, &serial),
            sequence(&tlv(der::OID, OID_ECDSA_SHA256)),
            name.clone(),
            sequence(&[encode_time(not_before), encode_time(not_after)].concat()),
            name,
            public_key_info(signing.verifying_key()),
            tlv(der::context(3), &sequence(&extensions.concat())),
        ];
        Self {
            certificate: signed(&sequence(&unsigned.concat()), &signing),
            key,
        }
    }

    pub fn certificate(&self) -> &[u8] {
        &self.certificate
    }

    pub fn certificate_pem(&self) -> String {
        pem::encode("CERTIFICATE", &self.certificate)
    }

    pub fn key_pem(&self) -> Zeroizing<String> {
        p256_to_pem(&self.key)
    }

    pub fn into_identity(self) -> Identity {
        Identity::of_p256(vec![self.certificate], self.key)
    }
}

/// Reducing random bytes into the group order would bias the key, so others are drawn.
pub fn generate_p256() -> p256::SecretKey {
    loop {
        let mut bytes = Zeroizing::new([0; 32]);
        fill_random(&mut bytes[..]);
        if let Ok(secret) = p256::SecretKey::from_slice(&bytes[..]) {
            return secret;
        }
    }
}

/// RFC 2986.
pub fn certificate_request(domains: &[String], key: &SigningKey) -> Vec<u8> {
    let names = alternative_names(domains.iter().map(String::as_str));
    let extensions = sequence(&extension(OID_SAN, &names));
    let request = [
        tlv(der::OID, OID_EXTENSION_REQUEST),
        tlv(der::SET, &extensions),
    ];
    let unsigned = [
        tlv(der::INTEGER, &[0]),
        sequence(&[]),
        public_key_info(key.verifying_key()),
        tlv(der::context(0), &sequence(&request.concat())),
    ];
    signed(&sequence(&unsigned.concat()), key)
}

fn signed(content: &[u8], key: &SigningKey) -> Vec<u8> {
    let signature: Signature = key.sign(content);
    let algorithm = sequence(&tlv(der::OID, OID_ECDSA_SHA256));
    sequence(
        &[
            content,
            &algorithm,
            &bit_string(signature.to_der().as_bytes()),
        ]
        .concat(),
    )
}

fn common_name(name: &str) -> Vec<u8> {
    let attribute = [tlv(der::OID, OID_CN), tlv(UTF8_STRING, name.as_bytes())];
    sequence(&tlv(der::SET, &sequence(&attribute.concat())))
}

/// Clients read these, not the common name.
fn alternative_names<'a>(names: impl IntoIterator<Item = &'a str>) -> Vec<u8> {
    let names = names.into_iter().flat_map(|name| match name.parse() {
        Ok(IpAddr::V4(ip)) => tlv(0x87, &ip.octets()),
        Ok(IpAddr::V6(ip)) => tlv(0x87, &ip.octets()),
        Err(_) => tlv(0x82, name.as_bytes()),
    });
    sequence(&names.collect::<Vec<_>>())
}

fn extension(oid: &[u8], value: &[u8]) -> Vec<u8> {
    sequence(&[tlv(der::OID, oid), tlv(der::OCTET_STRING, value)].concat())
}

fn public_key_info(key: &VerifyingKey) -> Vec<u8> {
    let algorithm = [tlv(der::OID, OID_EC_PUBLIC_KEY), tlv(der::OID, OID_EC_P256)];
    let key = bit_string(key.to_sec1_point(false).as_bytes());
    sequence(&[sequence(&algorithm.concat()), key].concat())
}

fn bit_string(bytes: &[u8]) -> Vec<u8> {
    tlv(der::BIT_STRING, &[&[0], bytes].concat())
}

#[cfg(test)]
#[path = "../tests/unit/issue.rs"]
mod tests;
