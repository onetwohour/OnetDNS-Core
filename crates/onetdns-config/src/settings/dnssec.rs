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
mod tests {
    use super::*;
    use crate::settings::testing::saved_with_advisory;

    #[test]
    /// Synthesizing without validation would spread forged denials.
    fn aggressive_denial_cache_requires_local_dnssec_validation() {
        for harden_below in [false, true] {
            let mut config = Config::default();
            config.aggressive_nsec = !harden_below;
            config.harden_below_nxdomain = harden_below;
            assert!(
                !config.advisories().is_empty(),
                "forward 백엔드는 AD를 신뢰하지 않으므로 효과가 없다고 알려야 함"
            );

            config.backend = BackendKind::Recurse;
            config.dnssec = false;
            assert!(
                !config.advisories().is_empty(),
                "DNSSEC 검증 없이는 합성이 동작하지 않는다고 알려야 함"
            );

            config.dnssec = true;
            assert!(config.validate().is_ok(), "검증 재귀 경로에서는 허용");
            assert!(
                config.advisories().is_empty(),
                "동작하는 조합에서는 알릴 것이 없어야 함"
            );
        }
    }

    #[test]
    /// Forwarding is validated here too, so all three backends report validation on. Which chains
    /// get the validation layer is checked by the `resolver_chain` tests.
    fn dnssec_is_not_claimed_active_where_nothing_validates() {
        let forwarding = Config {
            dnssec: true,
            backend: BackendKind::Forward,
            upstreams: vec!["1.1.1.1".parse().unwrap()],
            ..Config::default()
        };
        assert!(
            forwarding.dnssec_validation_active(),
            "전달 경로도 이 서버가 검증합니다"
        );
        assert!(
            !forwarding
                .advisories()
                .iter()
                .any(|line| line.contains("전달 처리 방식에서는 서명을 검증하지 않습니다")),
            "검증하는데 검증하지 않는다고 알렸습니다"
        );

        for backend in [BackendKind::Recurse, BackendKind::Split] {
            let validating = Config {
                dnssec: true,
                backend,
                upstreams: vec!["1.1.1.1".parse().unwrap()],
                ..Config::default()
            };
            assert!(
                validating.dnssec_validation_active(),
                "{backend:?}에서는 검증합니다"
            );
        }

        let off = Config {
            dnssec: false,
            backend: BackendKind::Forward,
            upstreams: vec!["1.1.1.1".parse().unwrap()],
            ..Config::default()
        };
        assert!(
            !off.advisories().iter().any(|line| line.contains("dnssec")),
            "끈 설정에까지 알릴 것은 없습니다"
        );
    }

    #[test]
    fn validator_nsec3_iterations_cannot_exceed_the_hard_limit() {
        assert!(Config::from_toml_str("val_nsec3_max_iterations = 150\n").is_ok());
        let error = Config::from_toml_str("val_nsec3_max_iterations = 151\n").unwrap_err();
        assert!(format!("{error}").contains("at most 150"));
    }

    #[test]
    fn anchor_file_supports_static_or_rfc5011_managed_trust() {
        let toml = "dnssec_anchor_file = \"anchors.txt\"\n";
        assert!(
            saved_with_advisory(toml),
            "저장은 되되 효과가 없다고 알려야 함"
        );

        let toml = concat!(
            "backend = \"recurse\"\n",
            "dnssec = true\n",
            "dnssec_anchor_file = \"anchors.txt\"\n",
        );
        assert!(Config::from_toml_str(toml).is_ok());

        let toml = concat!(
            "backend = \"recurse\"\n",
            "dnssec_rfc5011 = true\n",
            "dnssec_anchor_file = \"anchors.txt\"\n",
        );
        assert!(
            saved_with_advisory(toml),
            "저장은 되되 효과가 없다고 알려야 함"
        );

        let toml = concat!(
            "backend = \"recurse\"\n",
            "dnssec = true\n",
            "dnssec_rfc5011 = true\n",
            "dnssec_anchor_file = \"anchors.txt\"\n",
        );
        let cfg = Config::from_toml_str(toml).unwrap();
        assert_eq!(
            cfg.dnssec_anchor_file.as_deref(),
            Some(std::path::Path::new("anchors.txt"))
        );

        // Forwarding builds the chain from this anchor too, so the setting has effect.
        let toml = concat!(
            "backend = \"forward\"\n",
            "upstreams = [\"1.1.1.1\"]\n",
            "dnssec = true\n",
            "dnssec_anchor_file = \"anchors.txt\"\n",
        );
        assert!(
            !saved_with_advisory(toml),
            "전달 방식도 이 앵커를 쓰는데 효과가 없다고 알렸습니다"
        );
        // But only recursion updates it.
        let cfg = Config::from_toml_str(&format!("{toml}dnssec_rfc5011 = true\n")).unwrap();
        assert!(
            cfg.advisories()
                .iter()
                .any(|line| line.contains("dnssec_rfc5011")),
            "전달 방식에서는 앵커를 갱신하지 않는데 알리지 않았습니다"
        );

        // Control: turned off, the anchor really is unused, so it is advised.
        let toml = concat!(
            "backend = \"forward\"\n",
            "upstreams = [\"1.1.1.1\"]\n",
            "dnssec = false\n",
            "dnssec_anchor_file = \"anchors.txt\"\n",
        );
        assert!(
            saved_with_advisory(toml),
            "꺼 두었는데 효과가 없다고 알리지 않았습니다"
        );
    }
}
