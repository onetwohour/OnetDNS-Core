use std::net::SocketAddr;

use crate::choices::BackendKind;
use crate::entries::ClientConfig;
use crate::error::ConfigError;
use crate::keys::Config;
use crate::url::{
    numeric_upstream_endpoints, split_scheme, upstream_url_is_encrypted, UpstreamScheme,
};

impl Config {
    pub fn routing_clients(&self) -> &[ClientConfig] {
        let end = self
            .clients
            .iter()
            .rposition(|client| !client.upstreams.is_empty())
            .map_or(0, |last| last + 1);
        &self.clients[..end]
    }

    fn check_upstream_proxy(&self, soft: &mut Vec<String>) -> Result<(), ConfigError> {
        let invalid = |message: String| Err(ConfigError::Invalid(message));
        let username = self.upstream_proxy_username.as_deref();
        let password = self.upstream_proxy_password.as_deref();
        if username.is_some() != password.is_some() {
            return invalid(
                "Set `upstream_proxy_username` and `upstream_proxy_password` together".into(),
            );
        }
        for (key, value) in [
            ("upstream_proxy_username", username),
            ("upstream_proxy_password", password),
        ] {
            if value.is_some_and(|value| !(1..=255).contains(&value.len())) {
                return invalid(format!(
                    "`{key}` must be 1 to 255 bytes, the most SOCKS5 can carry"
                ));
            }
        }
        if self.upstream_proxy.is_none() {
            if username.is_some() {
                soft.push("`upstream_proxy_username` and `upstream_proxy_password` are used only with `upstream_proxy`, which is not set".into());
            }
            return Ok(());
        }
        if self.backend == BackendKind::Recurse {
            return invalid("`upstream_proxy` carries forwarded queries, but `backend = \"recurse\"` does not forward, so queries would leave without the proxy; remove `upstream_proxy` or use the forward backend".into());
        }
        if !self.upstreams.is_empty() {
            return invalid("`upstream_proxy` carries only tls:// and https:// upstreams, and `upstreams` lists plain DNS servers, which would bypass the proxy; list the servers in `upstream_urls` as tls:// or https://".into());
        }
        let urls = self
            .upstream_urls
            .iter()
            .map(|url| ("upstream_urls".to_string(), url))
            .chain(
                self.fallback_upstreams
                    .iter()
                    .map(|url| ("fallback_upstreams".to_string(), url)),
            )
            .chain(self.clients.iter().flat_map(|client| {
                client
                    .upstreams
                    .iter()
                    .map(|url| (format!("upstreams of client '{}'", client.name), url))
            }));
        for (label, url) in urls {
            if url.trim().starts_with("sdns://") {
                return invalid(format!(
                    "{label} has a DNSCrypt server, but DNSCrypt runs over UDP and cannot go through `upstream_proxy`; use tls:// or https://"
                ));
            }
            match split_scheme(url).map(|(scheme, _)| scheme) {
                Some(UpstreamScheme::Tls | UpstreamScheme::Https) => {}
                Some(UpstreamScheme::Odoh { .. } | UpstreamScheme::Ohttp { .. }) => {
                    return invalid(format!(
                        "{label} has {url}, but Oblivious DoH and Oblivious HTTP upstreams cannot go through `upstream_proxy`; use tls:// or https://"
                    ));
                }
                Some(UpstreamScheme::Quic | UpstreamScheme::H3) => {
                    return invalid(format!(
                        "{label} has {url}, but QUIC cannot go through `upstream_proxy`: SOCKS5 carries only TCP, and proxying QUIC over HTTP/3 (CONNECT-UDP) is not supported; use tls:// or https://"
                    ));
                }
                Some(UpstreamScheme::Udp | UpstreamScheme::Tcp) | None => {
                    return invalid(format!(
                        "{label} has {url}, which is plain DNS and cannot go through `upstream_proxy`; use tls:// or https://"
                    ));
                }
            }
        }
        if self.backend == BackendKind::Split {
            soft.push("With `backend = \"split\"`, names resolved by recursion are looked up directly from this server, not through `upstream_proxy`".into());
        }
        if self.tls_revocation != "off" {
            soft.push("Certificate revocation checks set by `tls_revocation` connect to OCSP and CRL servers directly, not through `upstream_proxy`, which shows those servers which upstream certificates this server checks".into());
        }
        Ok(())
    }

    pub(super) fn check_upstream(&self, soft: &mut Vec<String>) -> Result<(), ConfigError> {
        if matches!(self.backend, BackendKind::Forward | BackendKind::Split)
            && self.upstreams.is_empty()
            && self.upstream_urls.is_empty()
        {
            return Err(ConfigError::Invalid(
                "Queries are set to be forwarded to upstream DNS servers, but no server address is set; add at least one to `upstreams` or `upstream_urls`".into(),
            ));
        }
        self.check_upstream_proxy(soft)?;
        if self.mixes_plain_and_encrypted_upstreams() {
            soft.push(
                "Both encrypted and plain upstream DNS servers are set. Upstreams are chosen by round-trip time, so the plain ones almost always win and most queries actually leave unencrypted. To use encryption only, empty `upstreams` and remove the `udp://` and `tcp://` entries from `upstream_urls`"
                    .into(),
            );
        }

        if let Some(z) = self.stub_zones.iter().find(|z| z.servers.is_empty()) {
            return Err(ConfigError::Invalid(format!(
                "Add at least one DNS server to the `servers` list of stub zone '{}'",
                z.suffix
            )));
        }
        let mut suffixes = std::collections::HashSet::new();
        for zone in &self.stub_zones {
            let key = crate::formats::configured_name_key(&zone.suffix).ok_or_else(|| {
                ConfigError::Invalid(format!("Invalid stub zone name: {}", zone.suffix))
            })?;
            if !suffixes.insert(key) {
                return Err(ConfigError::Invalid(format!(
                    "Duplicate stub zone name: {}",
                    zone.suffix
                )));
            }
        }

        if let Some(c) = self.clients.iter().find(|c| {
            !c.upstreams.is_empty()
                && c.ids.is_empty()
                && c.client_ids.is_empty()
                && c.mac.is_empty()
        }) {
            return Err(ConfigError::Invalid(format!(
                "Client '{}' has dedicated upstream DNS servers but nothing to match it by; set at least one of `ids`, `client_ids`, or `mac`",
                c.name
            )));
        }
        for ip in &self.upstreams {
            self.reject_loop("default upstream DNS server", SocketAddr::new(*ip, 53))?;
        }
        for ip in &self.bootstrap {
            self.reject_loop(
                "address lookup server for encrypted DNS",
                SocketAddr::new(*ip, 53),
            )?;
        }
        for ip in &self.root_hints {
            self.reject_loop("root DNS server", SocketAddr::new(*ip, 53))?;
        }
        for raw in &self.fallback_upstreams {
            for target in numeric_upstream_endpoints(raw) {
                self.reject_loop("fallback upstream DNS server", target)?;
            }
        }
        for raw in &self.upstream_urls {
            for target in numeric_upstream_endpoints(raw) {
                self.reject_loop("encrypted upstream DNS server", target)?;
            }
        }
        for zone in &self.stub_zones {
            for raw in &zone.servers {
                for target in numeric_upstream_endpoints(raw) {
                    self.reject_loop(&format!("stub zone '{}'", zone.suffix), target)?;
                }
            }
        }
        for client in &self.clients {
            for raw in &client.upstreams {
                for target in numeric_upstream_endpoints(raw) {
                    self.reject_loop(
                        &format!("dedicated upstream DNS server of client '{}'", client.name),
                        target,
                    )?;
                }
            }
        }
        Ok(())
    }

    /// Selection goes by round-trip time, so plain upstreams take most queries.
    pub fn mixes_plain_and_encrypted_upstreams(&self) -> bool {
        let (encrypted, plain) = self.upstream_url_counts();
        self.backend != BackendKind::Recurse
            && encrypted > 0
            && (plain > 0 || !self.upstreams.is_empty())
    }

    pub fn upstream_url_counts(&self) -> (usize, usize) {
        let encrypted = self
            .upstream_urls
            .iter()
            .filter(|url| upstream_url_is_encrypted(url))
            .count();
        (encrypted, self.upstream_urls.len() - encrypted)
    }
}

#[cfg(test)]
#[path = "../../tests/unit/settings/upstream.rs"]
mod tests;
