use super::*;
use crate::transport::client_setup::{parse_address, Endpoints, Served, Transport};
use onetdns_control::controls::ClientSetup;
use onetdns_core::json::Json;
use onetdns_core::token::TokenIdentity;

impl ControlDeps {
    fn endpoints(&self, request: &Json) -> Result<Endpoints, String> {
        let token = self.listed_token(request)?;
        let text = |key: &str| {
            request
                .get(key)
                .and_then(|value| value.as_str())
                .map(str::trim)
                .filter(|value| !value.is_empty())
        };
        let address = text("address").map(parse_address).transpose()?;
        let cfg = self.runtime_cfg.load();
        let slots = self.tls_slot_handle.lock_recover().clone();
        let identity = slots.map(|slots| slots.identity());
        let kept = || {
            let file = crate::tls_material::self_signed_file(self.config_path.as_deref());
            identity.as_ref().is_some_and(|identity| {
                crate::tls_material::self_signed_is_kept(file.as_deref(), &identity.chain()[0])
            })
        };
        let served = Served {
            listeners: self.listeners.open_addresses(),
            chain_changes_on_restart: cfg.tls_self_signed_host.is_some() && !kept(),
            identity,
            dnscrypt: (self.listeners.get()).and_then(|listeners| listeners.dnscrypt_identity()),
        };
        let endpoints = Endpoints::new(
            &cfg,
            served,
            address,
            text("hostname"),
            onetdns_tls::TrustStore::system(),
            onetdns_core::unix_now() as i64,
        )?;
        Ok(match token {
            Some(token) => endpoints.with_token(&token),
            None => endpoints,
        })
    }

    /// The server refuses a token that no client entry lists.
    fn listed_token(&self, request: &Json) -> Result<Option<String>, String> {
        let Some(token) = request.get("token") else {
            return Ok(None);
        };
        let token = token.as_str().unwrap_or_default();
        let identity = TokenIdentity::of(token).ok_or("`token` must be 32 hex digits")?;
        if !self
            .filters
            .filter
            .load()
            .lists_client_id(identity.as_str())
        {
            return Err("No client entry lists this token".to_string());
        }
        Ok(Some(token.to_ascii_lowercase()))
    }
}

impl ClientSetup for ControlDeps {
    fn client_stamps(&self, body: &str) -> Result<String, String> {
        let request = parse_body(body)?;
        let endpoints = self.endpoints(&request)?;
        let stamps = endpoints.stamps()?;
        let stamps = array(&stamps, |&(transport, port, address, ref stamp), out| {
            let url = (transport == Transport::Doh)
                .then(|| endpoints.doh_url(port))
                .flatten();
            write!(
                out,
                "{{\"protocol\":\"{}\",\"port\":{port},\"address\":{},\"stamp\":{},\"url\":{}}}",
                transport.name(),
                nullable(address.map(escape)),
                escape(stamp),
                nullable(url.map(escape))
            )
        });
        let certificate = endpoints
            .certificate_status()
            .map(|(trusted, changes_on_restart)| {
                format!("{{\"trusted\":{trusted},\"changes_on_restart\":{changes_on_restart}}}")
            });
        Ok(format!(
            "{{\"address\":{},\"hostname\":{},\"certificate\":{},\"stamps\":{stamps}}}",
            nullable(endpoints.address().map(escape)),
            nullable(endpoints.hostname().map(escape)),
            nullable(certificate)
        ))
    }

    fn client_apple_profile(&self, body: &str) -> Result<Vec<u8>, String> {
        let request = parse_body(body)?;
        let protocol = request
            .get("protocol")
            .and_then(|value| value.as_str())
            .ok_or("`protocol` is required")?;
        let transport = Transport::parse(protocol)
            .filter(|transport| matches!(transport, Transport::Doh | Transport::Dot))
            .ok_or_else(|| format!("`protocol` must be doh or dot: {protocol}"))?;
        if transport == Transport::Dot && request.get("token").is_some() {
            return Err("A token goes in the DoH path, so a DoT profile cannot carry one".into());
        }
        let ssids = match request.get("ssids") {
            None => Vec::new(),
            Some(value) => value
                .as_array()
                .ok_or("`ssids` must be an array of strings")?
                .iter()
                .map(|ssid| ssid.as_str().map(str::to_string))
                .collect::<Option<Vec<_>>>()
                .ok_or("`ssids` must be an array of strings")?,
        };
        let endpoints = self.endpoints(&request)?;
        let profile = endpoints.apple_profile(transport, &ssids)?.into_bytes();
        Ok(endpoints.sign_profile(&profile).unwrap_or(profile))
    }
}

fn parse_body(body: &str) -> Result<Json, String> {
    if body.trim().is_empty() {
        return Ok(Json::Obj(Vec::new()));
    }
    onetdns_core::json::parse(body)
        .map_err(|error| format!("Could not parse the JSON request body: {error}"))
}
