//! Management API: upstream servers.

use super::*;
use crate::config::edit::{rewrite_config_string_array, upstream_key, upstream_values};
use crate::native::config::stable_resource_id;

impl ControlDeps {
    pub(super) fn upstream_test(&self, body: &str) -> Result<String, String> {
        let cfg = self.runtime_cfg.load();
        let route = upstream::UpstreamRoute::forwarding(&cfg);
        let j = onetdns_core::json::parse(body)
            .map_err(|_| "Could not parse the JSON request body".to_string())?;
        let addr_s = j
            .get("addr")
            .and_then(|v| v.as_str())
            .ok_or("`addr` is required".to_string())?
            .trim()
            .to_string();
        let mut candidates = if addr_s.contains("://") {
            upstream::native_upstreams(&[], &[addr_s.clone()], &route)
        } else {
            let ip: std::net::IpAddr = addr_s
                .parse()
                .map_err(|_| format!("Invalid IP address: {addr_s}"))?;
            upstream::native_upstreams(&[ip], &[], &route)
        };
        let Some(up) = candidates.pop() else {
            return Err(match route {
                upstream::UpstreamRoute::Direct { .. } => {
                    format!("Invalid upstream DNS server address: {addr_s}")
                }
                upstream::UpstreamRoute::Socks5(_) => format!(
                    "Invalid upstream DNS server address, or one that cannot go through `upstream_proxy`, which carries only tls:// and https://: {addr_s}"
                ),
            });
        };
        let fwd = onetdns_forward::Forwarder::with_upstreams(
            vec![up],
            Duration::from_secs(cfg.query_timeout_secs),
        );
        let probe = onetdns_proto::Message::query(
            0x4f54,
            onetdns_proto::Name::from_str("example.com")
                .map_err(|_| "Could not parse the built-in probe domain name".to_string())?,
            onetdns_proto::RecordType::A,
        );
        let start = std::time::Instant::now();
        match fwd.resolve(&probe) {
            Ok(ans) if !matches!(ans.header.rcode, 0 | 3) => Ok(format!(
                "{{\"ok\":false,\"error\":{},\"rcode\":{},\"addr\":{}}}",
                onetdns_core::json::escape(&format!(
                    "Upstream DNS server answered {}",
                    native::rcode_str(onetdns_proto::ResponseCode(ans.header.rcode))
                )),
                ans.header.rcode,
                onetdns_core::json::escape(&addr_s)
            )),
            Ok(ans) => Ok(format!(
                "{{\"ok\":true,\"latency_ms\":{},\"rcode\":{},\"answers\":{},\"addr\":{}}}",
                start.elapsed().as_millis(),
                ans.header.rcode,
                ans.answers.len(),
                onetdns_core::json::escape(&addr_s)
            )),
            Err(error) => Ok(format!(
                "{{\"ok\":false,\"error\":{},\"addr\":{}}}",
                onetdns_core::json::escape(&error.to_string()),
                onetdns_core::json::escape(&addr_s)
            )),
        }
    }

    /// With per-server stats.
    pub(super) fn upstreams_list(&self) -> String {
        let snapshot = self.runtime_cfg.load();
        let mut ups: Vec<String> = snapshot.upstreams.iter().map(|u| u.to_string()).collect();
        ups.extend(snapshot.upstream_urls.clone());

        let stats = self
            .forward_stats
            .lock_recover()
            .as_ref()
            .map(|handle| handle.snapshot())
            .filter(|s| s.len() == ups.len());
        let items: Vec<String> = ups
            .iter()
            .enumerate()
            .map(|(i, addr)| match stats.as_ref().map(|s| &s[i]) {
                Some(s) => format!(
                    "{{\"id\":{},\"addr\":{},\"queries\":{},\"ok\":{},\"fail\":{},\"ewma_ms\":{:.1}}}",
                    onetdns_core::json::escape(&stable_resource_id("upstream", addr)),
                    onetdns_core::json::escape(addr),
                    s.queries,
                    s.ok,
                    s.fail,
                    s.ewma_ms
                ),
                None => format!(
                    "{{\"id\":{},\"addr\":{}}}",
                    onetdns_core::json::escape(&stable_resource_id("upstream", addr)),
                    onetdns_core::json::escape(addr)
                ),
            })
            .collect();
        format!("[{}]", items.join(","))
    }

    pub(super) fn authority_encryption(&self) -> String {
        let items: Vec<String> = onetdns_forward::encrypted_servers()
            .into_iter()
            .map(|(server, encryption)| {
                format!(
                    "{{\"addr\":{},\"protocol\":\"{}\"}}",
                    onetdns_core::json::escape(&server.to_string()),
                    encryption.name()
                )
            })
            .collect();
        format!("[{}]", items.join(","))
    }

    pub(super) fn upstream_add(&self, entry: &str) -> Result<String, String> {
        if entry.trim().is_empty() {
            return Err("Upstream DNS server address to add is empty".to_string());
        }
        let entry = upstream_entry(entry)?;
        let key = upstream_key(&entry);
        let result = self.edit_config(|text| add_upstream(text, &entry))?;
        onetdns_core::info!(
            event = "upstream.added",
            address = %entry,
            config_key = key,
            apply_mode = result.mode.as_str(),
            "Added an upstream DNS server"
        );
        Ok(format!(
            "{{\"added\":{},\"id\":{},\"key\":{},{} }}",
            onetdns_core::json::escape(&entry),
            onetdns_core::json::escape(&stable_resource_id("upstream", &entry)),
            onetdns_core::json::escape(key),
            result.json_fields()
        ))
    }

    pub(super) fn upstream_remove(&self, entry: &str) -> Result<String, String> {
        let entry = upstream_entry(entry)?;
        let key = upstream_key(&entry);
        let result = self.edit_config(|text| {
            let cfg = onetdns_config::Config::from_toml_str(text).map_err(|e| e.to_string())?;
            let mut vals = upstream_values(&cfg, key);
            let before = vals.len();
            vals.retain(|value| value != &entry);
            if vals.len() == before {
                return Err(format!("Upstream DNS server not found: {entry}"));
            }
            rewrite_config_string_array(text, key, &vals)
        })?;
        onetdns_core::info!(
            event = "upstream.removed",
            address = %entry,
            config_key = key,
            apply_mode = result.mode.as_str(),
            "Removed an upstream DNS server"
        );
        Ok(format!(
            "{{\"removed\":{},\"id\":{},\"key\":{},{} }}",
            onetdns_core::json::escape(&entry),
            onetdns_core::json::escape(&stable_resource_id("upstream", &entry)),
            onetdns_core::json::escape(key),
            result.json_fields()
        ))
    }
}

/// `raw` as the config reads it back. Addresses are written canonically, so a server has one ID
/// however it is typed.
fn upstream_entry(raw: &str) -> Result<String, String> {
    let raw = raw.trim();
    if upstream_key(raw) == "upstream_urls" {
        return Ok(raw.to_string());
    }
    raw.parse::<std::net::IpAddr>()
        .map(|ip| ip.to_string())
        .map_err(|_| format!("Not an IP address or an upstream URL: {raw}"))
}

/// Adds `entry` to the list it belongs in. Writing `upstreams` alone drops the default
/// `upstream_urls`, so a default list in use is written out too; a list the file holds stays as
/// written, comments and all.
fn add_upstream(text: &str, entry: &str) -> Result<String, String> {
    let key = upstream_key(entry);
    let cfg = onetdns_config::Config::from_toml_str(text).map_err(|e| e.to_string())?;
    let mut vals = upstream_values(&cfg, key);
    if vals.iter().any(|value| value == entry) {
        return Err(format!("Upstream DNS server already registered: {entry}"));
    }
    vals.push(entry.to_string());
    let other = if key == "upstream_urls" {
        "upstreams"
    } else {
        "upstream_urls"
    };
    let others = upstream_values(&cfg, other);
    let held = onetdns_config::toml::parse(text)?.get(other).is_some();
    let text = if others.is_empty() || held {
        text.to_string()
    } else {
        rewrite_config_string_array(text, other, &others)?
    };
    rewrite_config_string_array(&text, key, &vals)
}

#[cfg(test)]
mod tests {
    use super::{add_upstream, upstream_entry};

    #[test]
    fn an_address_has_one_spelling() {
        assert_eq!(upstream_entry(" 2001:DB8:0::1 ").unwrap(), "2001:db8::1");
        assert_eq!(
            upstream_entry("tls://dns.example#Name").unwrap(),
            "tls://dns.example#Name"
        );
        assert!(upstream_entry("dns.example").is_err());
    }

    #[test]
    fn adding_an_upstream_leaves_the_other_list_as_written() {
        let text = "upstreams = [\n  \"192.0.2.1\", # 사내\n]\nupstream_urls = [\"tls://192.0.2.2\"] # 암호화\n";
        let added = add_upstream(text, "https://192.0.2.3/dns-query").unwrap();
        assert!(added.contains("\"192.0.2.1\", # 사내"), "{added}");
        let added = add_upstream(text, "192.0.2.4").unwrap();
        assert!(added.contains("# 암호화"), "{added}");

        let defaults = add_upstream("", "192.0.2.4").unwrap();
        let cfg = onetdns_config::Config::from_toml_str(&defaults).unwrap();
        assert_eq!(
            cfg.upstream_urls,
            onetdns_config::Config::default().upstream_urls,
            "기본 암호화 서버 목록을 잃었습니다"
        );
    }
}
