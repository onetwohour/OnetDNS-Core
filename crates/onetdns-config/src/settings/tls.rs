//! TLS keys: certificates from files or ACME, and client certificates.

use std::net::IpAddr;

use super::formats::valid_dns_name;
use super::invalid;
use super::load::ConfigError;
use crate::keys::Config;

impl Config {
    pub(super) fn check_tls(&self, soft: &mut Vec<String>) -> Result<(), ConfigError> {
        validate_acme_request(
            self.acme_directory_url.as_deref(),
            &self.acme_domains,
            self.acme_contact_email.as_deref(),
            &self.acme_challenge,
        )
        .map_err(ConfigError::Invalid)?;
        for (key, path) in [
            ("acme_account_key_file", &self.acme_account_key_file),
            ("acme_cert_file", &self.acme_cert_file),
            ("acme_key_file", &self.acme_key_file),
        ] {
            if path.as_deref().is_some_and(|p| p.trim().is_empty()) {
                return invalid(format!(
                    "{key} cannot be an empty path; remove the setting if you do not use it"
                ));
            }
        }
        if self.acme_cert_file.is_some() != self.acme_key_file.is_some() {
            return invalid("Set both acme_cert_file and acme_key_file, or neither".into());
        }
        if self.tls_enabled() && !self.has_cert_source() {
            soft.push("DoT or DoH listening addresses need tls_cert and tls_key, or a self-signed certificate from tls_self_signed_host".into(),);
        }
        if self.tls_cert.is_some() != self.tls_key.is_some() {
            soft.push("tls_cert and tls_key must be set together".into());
        }

        if self.tls_client_ca.is_some() && !self.tls_enabled() {
            soft.push(
                "tls_client_ca (mTLS) needs at least one DoT, DoH, DoQ, or DoH3 listening address"
                    .into(),
            );
        }

        Ok(())
    }

    pub fn tls_enabled(&self) -> bool {
        !self.listen_dot.is_empty()
            || !self.listen_doh.is_empty()
            || !self.listen_doq.is_empty()
            || !self.listen_doh3.is_empty()
    }

    pub fn has_cert_source(&self) -> bool {
        (self.tls_cert.is_some() && self.tls_key.is_some()) || self.tls_self_signed_host.is_some()
    }

    pub fn tls_authenticated(&self) -> bool {
        self.tls_client_ca.is_some()
    }
}

/// Shared by config validation and ACME requests through the control API. RFC 8555 fetches the
/// directory over HTTPS, so http is allowed only for a test CA on this machine. Wildcard names
/// can be proven only with DNS-01.
pub fn validate_acme_request(
    directory_url: Option<&str>,
    domains: &[String],
    contact_email: Option<&str>,
    challenge: &str,
) -> Result<(), String> {
    if !matches!(challenge, "http01" | "dns01") {
        return Err(format!(
            "acme_challenge must be http01 or dns01: {challenge:?}"
        ));
    }
    if let Some(url) = directory_url {
        if !valid_acme_directory_url(url) {
            return Err(format!(
                "acme_directory_url must be an https:// URL; http:// is allowed only for localhost and loopback addresses: {url:?}"
            ));
        }
    }
    for domain in domains {
        let (wildcard, name) = match domain.strip_prefix("*.") {
            Some(rest) => (true, rest),
            None => (false, domain.as_str()),
        };
        if !valid_dns_name(name) || name.contains('_') {
            return Err(format!(
                "acme_domains needs host names to put in the certificate: {domain:?}"
            ));
        }
        if wildcard && challenge != "dns01" {
            return Err(format!(
                "Wildcard names can be issued only with dns01: {domain}"
            ));
        }
    }
    if let Some(email) = contact_email {
        let valid = email.split_once('@').is_some_and(|(local, host)| {
            !local.is_empty()
                && !local
                    .bytes()
                    .any(|b| b.is_ascii_whitespace() || b.is_ascii_control() || b == b'@')
                && valid_dns_name(host)
                && host.contains('.')
        });
        if !valid {
            return Err(format!(
                "acme_contact_email needs an email address such as ops@example.com: {email:?}"
            ));
        }
    }
    Ok(())
}

fn valid_acme_directory_url(url: &str) -> bool {
    let (secure, rest) = if let Some(rest) = url.strip_prefix("https://") {
        (true, rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        (false, rest)
    } else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.is_empty()
        || authority.contains('@')
        || rest
            .bytes()
            .any(|b| b.is_ascii_whitespace() || b.is_ascii_control())
    {
        return false;
    }
    let host = if let Some(bracketed) = authority.strip_prefix('[') {
        let Some((inner, port)) = bracketed.split_once(']') else {
            return false;
        };
        if !port.is_empty()
            && port
                .strip_prefix(':')
                .is_none_or(|p| p.parse::<u16>().is_err())
        {
            return false;
        }
        inner
    } else {
        match authority.rsplit_once(':') {
            Some((host, port)) => {
                if port.parse::<u16>().is_err() {
                    return false;
                }
                host
            }
            None => authority,
        }
    };
    let ip = host.parse::<IpAddr>().ok();
    if ip.is_none() && !valid_dns_name(host) {
        return false;
    }
    secure || host.eq_ignore_ascii_case("localhost") || ip.is_some_and(|ip| ip.is_loopback())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::settings::testing::saved_with_advisory;

    #[test]
    fn mtls_requires_tls_listener() {
        let toml = "tls_client_ca = \"ca.pem\"\n";
        assert!(saved_with_advisory(toml));
        assert!(!Config::default().tls_authenticated());

        let toml = concat!(
            "listen_dot = [\"127.0.0.1:853\"]\n",
            "tls_self_signed_host = \"dns.test\"\n",
            "tls_client_ca = \"ca.pem\"\n",
        );
        let cfg = Config::from_toml_str(toml).unwrap();
        assert!(cfg.tls_authenticated());
    }
}
