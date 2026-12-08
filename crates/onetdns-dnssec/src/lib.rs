//! DNSSEC validation and online signing. The chain of trust runs from the root anchor through
//! DS, DNSKEY and RRSIG; skipping any check breaks the whole chain. Validation cost is attack
//! surface: a hostile zone can force many public-key operations per query (KeyTrap), so operations
//! and hash iterations are capped.

pub mod anchor;
mod canonical;
mod chain;
mod nsec;
mod nsec3;
mod p256fast;
mod records;
mod response;
pub mod sign;
#[cfg(test)]
mod testing;
pub mod tsig;
mod verify;
mod zonemd;

pub use canonical::{canonical_name_cmp, canonical_rdata};
pub use chain::{
    classify_ds_absence, validate_chain, validate_chain_keys, validate_chain_status,
    validate_chain_status_from_keys, validate_chain_status_with_options, validate_dnskey_set,
    validate_rrset, validate_rrset_in_zone, validate_rrset_in_zone_with,
    validate_rrset_in_zone_with_budget, validate_rrset_in_zone_with_budget_and, ChainLink,
    ChainStatus, DenialEvidence, DsAbsence, RootKeySentinel, VerificationBudget,
};
pub use nsec::{
    nsec_covers, nsec_name_nonexistent_proof, nsec_nodata_proof, nsec_wildcard_expansion_proof,
    prove_name_nonexistent, prove_nodata, prove_wildcard_expansion, Nsec,
};
pub use nsec3::{
    base32hex_decode, base32hex_encode, hash_covers, nsec3_denial_relies_on_opt_out,
    nsec3_ds_absence_proof, nsec3_hash, nsec3_max_iterations, nsec3_name_nonexistent_proof,
    nsec3_name_nonexistent_proof_status, nsec3_nodata_proof, nsec3_wildcard_expansion_proof,
    prove_ds_absence_nsec3, prove_name_nonexistent_nsec3, prove_nodata_nsec3,
    prove_wildcard_expansion_nsec3, Nsec3, Nsec3HashBudget, MAX_NSEC3_ITERATIONS,
};
pub use records::{Dnskey, Ds, Rrsig};
pub use response::{
    holding_name, rrsigs_over, validate_answer, validate_denial, zone_holds, Denial, ValidAnswer,
    ZoneKeys,
};
pub use verify::{
    ds_is_supported, rrsig_time_valid, rrsig_time_valid_accepting, set_accept_expired, signed_data,
    verify_ds, verify_rrsig,
};
pub use zonemd::{compute_zonemd_simple, verify_zonemd, Zonemd, ZonemdResult, ZONEMD_TYPE};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnssecError {
    /// An algorithm or digest this server does not implement: undecidable, not bogus.
    Unsupported(u8),

    BadKey,

    /// The signature did not verify, or the verification budget ran out; both fail closed.
    BadSignature,

    BadDigest,

    /// Malformed input, such as an empty RRset or mismatched owners.
    Invalid,
}

impl std::fmt::Display for DnssecError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DnssecError::Unsupported(a) => write!(f, "Unsupported algorithm or digest: {a}"),
            DnssecError::BadKey => write!(f, "Malformed public key"),
            DnssecError::BadSignature => write!(f, "Signature verification failed"),
            DnssecError::BadDigest => write!(f, "DS digest does not match"),
            DnssecError::Invalid => write!(f, "Invalid verification input"),
        }
    }
}

impl std::error::Error for DnssecError {}
