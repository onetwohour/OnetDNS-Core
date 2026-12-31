mod denial_chain;
mod ml_dsa;
mod plan;
#[cfg(any(test, feature = "denial-test-proofs"))]
mod proof;
mod reuse;
mod signer;

pub use denial_chain::{nsec3_fits, push_type_bitmap, DenialMode, Nsec3Params};
pub use plan::{Batch, Plan, SIGNATURES_PER_THREAD};
#[cfg(any(test, feature = "denial-test-proofs"))]
pub use proof::{pick_denial_nsec3, pick_denial_nsecs};
pub use signer::{zsk_dnskey_from_pkcs8_pem, SignAlgorithm, ZoneSigner};

use onetdns_proto::{Record, RecordType};

pub fn made_by_signing(rtype: RecordType) -> bool {
    matches!(
        rtype,
        RecordType::RRSIG
            | RecordType::NSEC
            | RecordType::DNSKEY
            | RecordType::NSEC3
            | RecordType::NSEC3PARAM
            | RecordType::CDS
            | RecordType::CDNSKEY
    )
}

pub fn sign_zone(records: &[Record], signer: &ZoneSigner, now: u64) -> Vec<Record> {
    sign_zone_with(records, signer, now, &DenialMode::Nsec)
}

pub fn sign_zone_with(
    records: &[Record],
    signer: &ZoneSigner,
    now: u64,
    mode: &DenialMode,
) -> Vec<Record> {
    Plan::new(records.to_vec(), signer, now, mode, []).sign()
}

#[cfg(test)]
#[path = "../tests/unit/sign.rs"]
mod tests;
