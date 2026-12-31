//! RFC 5652.

use onetdns_tls::der::{context, sequence, tlv, INTEGER, OCTET_STRING, OID, SET};
use onetdns_tls::msg::consts::ECDSA_SECP256R1_SHA256;
use onetdns_tls::{Identity, X509};
use sha2::{Digest, Sha256};

const OID_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const OID_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const OID_CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
const OID_MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

pub(crate) fn signed_data(content: &[u8], identity: &Identity) -> Option<Vec<u8>> {
    if identity.scheme() != ECDSA_SECP256R1_SHA256 {
        return None;
    }
    let leaf = X509::parse(&identity.chain()[0]).expect("An identity holds a certificate");
    let sha256 = sequence(&tlv(OID, OID_SHA256));

    let attributes = set_of_content(vec![
        attribute(OID_CONTENT_TYPE, &tlv(OID, OID_DATA)),
        attribute(
            OID_MESSAGE_DIGEST,
            &tlv(OCTET_STRING, &Sha256::digest(content)),
        ),
    ]);
    // Signed tagged as a SET, not as the [0] they are sent under.
    let signature = identity.sign(&tlv(SET, &attributes));

    let mut signer = tlv(INTEGER, &[1]);
    signer.extend(sequence(
        &[leaf.issuer_raw.clone(), tlv(INTEGER, &leaf.serial)].concat(),
    ));
    signer.extend_from_slice(&sha256);
    signer.extend(tlv(context(0), &attributes));
    signer.extend(sequence(&tlv(OID, OID_ECDSA_SHA256)));
    signer.extend(tlv(OCTET_STRING, &signature));

    let mut signed = tlv(INTEGER, &[1]);
    signed.extend(tlv(SET, &sha256));
    signed.extend(sequence(
        &[
            tlv(OID, OID_DATA),
            tlv(context(0), &tlv(OCTET_STRING, content)),
        ]
        .concat(),
    ));
    signed.extend(tlv(context(0), &set_of_content(identity.chain().to_vec())));
    signed.extend(tlv(SET, &sequence(&signer)));
    Some(sequence(
        &[
            tlv(OID, OID_SIGNED_DATA),
            tlv(context(0), &sequence(&signed)),
        ]
        .concat(),
    ))
}

fn attribute(oid: &[u8], value: &[u8]) -> Vec<u8> {
    sequence(&[tlv(OID, oid), tlv(SET, value)].concat())
}

/// DER orders the elements of a SET OF by their encodings.
fn set_of_content(mut elements: Vec<Vec<u8>>) -> Vec<u8> {
    elements.sort();
    elements.concat()
}

#[cfg(test)]
#[path = "../../../tests/unit/transport/client_setup/cms.rs"]
mod tests;
