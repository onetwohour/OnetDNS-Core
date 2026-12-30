//! DNSSEC keys: validation, trust anchors, and the NSEC3 work limit.

use onetdns_dnssec::MAX_NSEC3_ITERATIONS;

use super::choices::BackendKind;
use super::formats::valid_dns_name;
use super::load::ConfigError;
use crate::keys::Config;

impl Config {
    /// The AD bit set by an upstream is never trusted: recursion validates along referrals, and
    /// forwarding builds the chain by asking upstreams for DNSKEY and DS. Everything reporting
    /// validation as on must use this, or operators would trust unvalidated answers.
    pub fn dnssec_validation_active(&self) -> bool {
        self.dnssec
    }

    pub(super) fn check_dnssec(&self, soft: &mut Vec<String>) -> Result<(), ConfigError> {
        if self.val_nsec3_max_iterations > MAX_NSEC3_ITERATIONS {
            return Err(ConfigError::Invalid(format!(
                "`val_nsec3_max_iterations` must be at most {MAX_NSEC3_ITERATIONS} to prevent CPU exhaustion"
            )));
        }
        if (self.aggressive_nsec || self.harden_below_nxdomain)
            && !(self.dnssec && self.backend != BackendKind::Forward)
        {
            soft.push(
                "`aggressive_nsec` and `harden_below_nxdomain` work only with recursive or split resolution using local DNSSEC validation; they have no effect with the current settings"
                    .into(),
            );
        }

        if self.dnssec
            && self.backend == BackendKind::Forward
            && self.val_nsec3_max_iterations != MAX_NSEC3_ITERATIONS
        {
            soft.push(format!(
                "`val_nsec3_max_iterations` works only with recursive or split resolution; validation in forwarding mode uses a limit of {MAX_NSEC3_ITERATIONS} iterations"
            ));
        }

        if self.dnssec_rfc5011 && !(self.dnssec && self.backend != BackendKind::Forward) {
            soft.push(
                "`dnssec_rfc5011` works only with recursive or split resolution using DNSSEC validation; with the current settings the root trust anchors are not updated"
                    .into(),
            );
        }

        if self.dnssec_anchor_file.is_some() && !self.dnssec_validation_active() {
            soft.push(
                "`dnssec_anchor_file` needs `dnssec` turned on; it has no effect with the current settings"
                    .into(),
            );
        }

        for name in &self.domain_insecure {
            let trimmed = name.trim();
            if trimmed != "." && !valid_dns_name(trimmed) {
                return Err(ConfigError::Invalid(format!(
                    "'{name}' in domain_insecure is not a valid DNS name"
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
#[path = "../../tests/unit/settings/dnssec.rs"]
mod tests;
