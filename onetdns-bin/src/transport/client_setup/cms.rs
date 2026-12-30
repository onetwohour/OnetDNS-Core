//! CMS SignedData (RFC 5652) carrying its content, the form of a signed Apple configuration
//! profile.

use onetdns_tls::der::{context, INTEGER, OCTET_STRING, OID, SET};
use onetdns_tls::msg::consts::ECDSA_SECP256R1_SHA256;
use onetdns_tls::X509;
use sha2::{Digest, Sha256};

use crate::tls_material::acme::{seq, tlv};

const OID_SIGNED_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x02];
const OID_DATA: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x07, 0x01];
const OID_CONTENT_TYPE: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x03];
const OID_MESSAGE_DIGEST: &[u8] = &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x09, 0x04];
const OID_SHA256: &[u8] = &[0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01];
const OID_ECDSA_SHA256: &[u8] = &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02];

/// Signs `content` with the key of `chain[0]` and carries the whole chain. `sign` returns a DER
/// signature under the TLS signature `scheme`; only ECDSA P-256 with SHA-256 is accepted.
pub(crate) fn signed_data(
    content: &[u8],
    chain: &[Vec<u8>],
    scheme: u16,
    sign: &dyn Fn(&[u8]) -> Vec<u8>,
) -> Result<Vec<u8>, String> {
    if scheme != ECDSA_SECP256R1_SHA256 {
        return Err(format!(
            "Cannot sign with the key of this certificate (TLS signature scheme {scheme:#06x})"
        ));
    }
    let leaf = chain.first().ok_or("The certificate chain is empty")?;
    let leaf = X509::parse(leaf)
        .map_err(|error| format!("Could not parse the signing certificate: {error:?}"))?;
    let sha256 = seq(&tlv(OID, OID_SHA256));

    let attributes = set_of_content(vec![
        attribute(OID_CONTENT_TYPE, &tlv(OID, OID_DATA)),
        attribute(
            OID_MESSAGE_DIGEST,
            &tlv(OCTET_STRING, &Sha256::digest(content)),
        ),
    ]);
    // The signature covers the attributes tagged as a SET, not as the [0] they are sent under.
    let signature = sign(&tlv(SET, &attributes));

    let mut signer = tlv(INTEGER, &[1]);
    signer.extend(seq(
        &[leaf.issuer_raw.clone(), tlv(INTEGER, &leaf.serial)].concat()
    ));
    signer.extend_from_slice(&sha256);
    signer.extend(tlv(context(0), &attributes));
    signer.extend(seq(&tlv(OID, OID_ECDSA_SHA256)));
    signer.extend(tlv(OCTET_STRING, &signature));

    let mut signed = tlv(INTEGER, &[1]);
    signed.extend(tlv(SET, &sha256));
    signed.extend(seq(&[
        tlv(OID, OID_DATA),
        tlv(context(0), &tlv(OCTET_STRING, content)),
    ]
    .concat()));
    signed.extend(tlv(context(0), &set_of_content(chain.to_vec())));
    signed.extend(tlv(SET, &seq(&signer)));
    Ok(seq(&[
        tlv(OID, OID_SIGNED_DATA),
        tlv(context(0), &seq(&signed)),
    ]
    .concat()))
}

fn attribute(oid: &[u8], value: &[u8]) -> Vec<u8> {
    seq(&[tlv(OID, oid), tlv(SET, value)].concat())
}

/// DER orders the elements of a SET OF by their encodings.
fn set_of_content(mut elements: Vec<Vec<u8>>) -> Vec<u8> {
    elements.sort();
    elements.concat()
}

#[cfg(test)]
#[path = "../../../tests/unit/transport/client_setup/cms.rs"]
mod tests;
