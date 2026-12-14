//! Query keys: timeouts, EDNS, ECS, DNS64, and how many queries run at once.

use std::net::Ipv6Addr;

use onetdns_runtime::{MAX_UDP_REQUEST, MAX_WORKERS, NON_EDNS_UDP_MAX};

use super::choices::EcsMode;
use super::invalid;
use super::load::ConfigError;
use crate::keys::Config;

impl Config {
    pub(super) fn check_query(&self) -> Result<(), ConfigError> {
        let (min, max) = (NON_EDNS_UDP_MAX, MAX_UDP_REQUEST);
        if !(min..=max).contains(&usize::from(self.edns_buffer_size)) {
            return Err(ConfigError::Invalid(format!(
                "edns_buffer_size must be within {min}..={max} (got {})",
                self.edns_buffer_size
            )));
        }
        if self.edns_tcp_keepalive_secs > 6_553 {
            return invalid(
                "edns_tcp_keepalive_secs must be at most 6553 seconds; the EDNS TCP keepalive option is a 16-bit value in units of 100 ms"
                    .into(),
            );
        }
        if self.ecs_mode == EcsMode::Send && self.ecs_custom_ip.is_none() {
            return invalid(
                "When ecs_mode is send, set the subnet to send upstream in ecs_custom_ip".into(),
            );
        }
        if !(1..=3_600).contains(&self.query_timeout_secs) {
            return Err(ConfigError::Invalid(
                "Set `query_timeout_secs` between 1 and 3,600 seconds".into(),
            ));
        }
        if self.workers > MAX_WORKERS {
            return Err(ConfigError::Invalid(format!(
                "Set `workers` to at most {MAX_WORKERS}"
            )));
        }
        if self.max_inflight > 1_000_000 {
            return Err(ConfigError::Invalid(
                "Set `max_inflight` to at most 1,000,000".into(),
            ));
        }
        if let Some(raw) = &self.dns64_prefix {
            validate_dns64_prefix(raw)?;
        }

        Ok(())
    }
}

fn validate_dns64_prefix(raw: &str) -> Result<(), ConfigError> {
    let (address, prefix) = raw.split_once('/').ok_or_else(|| {
        ConfigError::Invalid("dns64_prefix must be IPv6/prefix (for example 64:ff9b::/96)".into())
    })?;
    address.parse::<Ipv6Addr>().map_err(|_| {
        ConfigError::Invalid(format!("Invalid IPv6 address in dns64_prefix: '{address}'"))
    })?;
    let prefix: u8 = prefix
        .parse()
        .map_err(|_| ConfigError::Invalid(format!("Invalid dns64_prefix length: '{prefix}'")))?;
    if prefix != 96 {
        return Err(ConfigError::Invalid(format!(
            "The DNS64 synthesizer supports only the RFC 6052 /96 prefix (got /{prefix})"
        )));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_zero_or_overflow_prone_query_timeout() {
        let mut config = Config::default();
        config.query_timeout_secs = 0;
        assert!(config.validate().is_err());

        config.query_timeout_secs = u64::MAX;
        assert!(config.validate().is_err());
    }
}
