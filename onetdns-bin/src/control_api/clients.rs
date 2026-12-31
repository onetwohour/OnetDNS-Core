mod rotation;

use super::*;
use crate::config::edit::{
    add_client_id, client_block_from_json, remove_client_block, remove_client_id,
    replace_client_mac, update_client_disable,
};
use onetdns_control::FilterApply;
use onetdns_core::canonical_client_id;
use onetdns_core::mac::{names_device, parse_mac, MacText};
use onetdns_core::token::{is_token_identity, new_token};
use rotation::{rotations, Rotation};

/// `routing`: removing the entry or changing its match starts a new generation.
fn write_clients(
    cfg: &onetdns_config::Config,
    rotations: &[Vec<Rotation>],
    out: &mut dyn Write,
) -> fmt::Result {
    let routing = cfg.routing_clients().len();
    let clients = array(cfg.clients.iter().enumerate(), |(index, client), out| {
        let candidates = rotations.get(index).into_iter().flatten();
        write!(
            out,
            "{{\"name\":{},\"nets\":{},\"client_ids\":{},\"mac\":{},\"tags\":{},\"block_rules\":{},\"disable_filtering\":{},\"routing\":{},\"mac_candidates\":{}}}",
            escape(&client.name),
            strings(&client.ids),
            strings(&client.client_ids),
            strings(&client.mac),
            strings(&client.tags),
            client.block.len(),
            client.disable_filtering,
            index < routing,
            array(candidates, |rotation, out| write!(out, "{rotation}"))
        )
    });
    write!(out, "{clients}")
}

impl ControlDeps {
    pub(super) fn clients_list(&self, out: &mut dyn Write) -> fmt::Result {
        let snapshot = self.runtime_cfg.load();
        let pool = self.dhcp_slot.lock_recover().clone();
        let rotations = pool.map_or_else(Vec::new, |pool| {
            rotations(
                &snapshot.clients,
                &pool.lock_recover(),
                &self.vendor_db.load(),
            )
        });
        write_clients(&snapshot, &rotations, out)
    }

    pub(super) fn client_add(&self, body: &str, apply: FilterApply) -> Result<String, String> {
        let (block, name) = client_block_from_json(body)?;
        let result = self.edit_config_with(apply, |text| {
            let cfg = onetdns_config::Config::from_toml_str(text).map_err(|e| e.to_string())?;
            if cfg.clients.iter().any(|c| c.name == name) {
                return Err(format!("Client already exists: {name}"));
            }
            let mut t = text.to_string();
            if !t.ends_with('\n') {
                t.push('\n');
            }
            t.push_str(&block);
            Ok(t)
        })?;
        Ok(format!(
            "{{\"added\":true,\"name\":{},{} }}",
            escape(&name),
            result.json_fields()
        ))
    }

    pub(super) fn client_remove(&self, name: &str, apply: FilterApply) -> Result<String, String> {
        let name = name.trim().to_string();
        if name.is_empty() {
            return Err("`name` is required".to_string());
        }
        let result = self.edit_config_with(apply, |text| {
            remove_client_block(text, &name).ok_or_else(|| format!("Client not found: {name}"))
        })?;
        Ok(format!(
            "{{\"removed\":true,\"name\":{},{} }}",
            escape(&name),
            result.json_fields()
        ))
    }

    pub(super) fn client_update(&self, body: &str, apply: FilterApply) -> Result<String, String> {
        let change = ClientChange::parse(body)?;
        let result = self.edit_config_with(apply, |text| change.apply(text))?;
        Ok(format!(
            "{{\"updated\":true,\"name\":{},{}{}}}",
            escape(&change.name),
            change.json_fields(),
            result.json_fields()
        ))
    }

    /// The only answer that shows the token.
    pub(super) fn client_token_issue(
        &self,
        name: &str,
        apply: FilterApply,
    ) -> Result<String, String> {
        let name = name.trim();
        if name.is_empty() {
            return Err("`name` is required".to_string());
        }
        let (token, id) = new_token()
            .map_err(|error| format!("Could not get random bytes for the token: {error}"))?;
        let result = self.edit_config_with(apply, |text| add_client_id(text, name, id.as_str()))?;
        onetdns_core::info!(
            event = "client.token_issued",
            client = %name,
            id = %id.as_str(),
            "Issued a path token"
        );
        Ok(format!(
            "{{\"created\":true,\"name\":{},\"token\":{},\"id\":{},{}}}",
            escape(name),
            escape(&token),
            escape(id.as_str()),
            result.json_fields()
        ))
    }

    pub(super) fn client_token_revoke(
        &self,
        id: &str,
        apply: FilterApply,
    ) -> Result<String, String> {
        let id = canonical_client_id(id);
        if !is_token_identity(&id) {
            return Err(
                "`id` must be the identity of a path token: token: and 64 hex digits".to_string(),
            );
        }
        let mut removed = 0;
        let result = self.edit_config_with(apply, |text| {
            let (text, listed) = remove_client_id(text, &id)?;
            removed = listed;
            if listed == 0 {
                return Err("No client entry lists this token".to_string());
            }
            Ok(text)
        })?;
        onetdns_core::info!(
            event = "client.token_revoked",
            id = %id,
            "Revoked a path token"
        );
        Ok(format!(
            "{{\"removed\":{removed},{}}}",
            result.json_fields()
        ))
    }
}

struct ClientChange {
    name: String,
    disable: Option<bool>,
    mac: Option<([u8; 6], [u8; 6])>,
}

impl ClientChange {
    fn parse(body: &str) -> Result<Self, String> {
        let j = onetdns_core::json::parse(body)
            .map_err(|_| "Could not parse the JSON request body".to_string())?;
        let name = j
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        if name.is_empty() {
            return Err("`name` is required".to_string());
        }
        let disable = match j.get("disable_filtering") {
            None => None,
            Some(value) => Some(
                value
                    .as_bool()
                    .ok_or("`disable_filtering` must be true or false")?,
            ),
        };
        let device = |key: &str| match j.get(key) {
            None => Ok(None),
            Some(value) => value
                .as_str()
                .and_then(parse_mac)
                .filter(|&mac| names_device(mac))
                .map(Some)
                .ok_or_else(|| format!("`{key}` must be the MAC address of one device")),
        };
        let mac = match (device("mac")?, device("new_mac")?) {
            (None, None) => None,
            (Some(mac), Some(new_mac)) if mac != new_mac => Some((mac, new_mac)),
            (Some(_), Some(_)) => {
                return Err("`mac` and `new_mac` are the same address".to_string())
            }
            _ => return Err("`mac` and `new_mac` come together".to_string()),
        };
        if disable.is_none() && mac.is_none() {
            return Err(
                "Nothing to change: give `disable_filtering`, or `mac` and `new_mac`".to_string(),
            );
        }
        Ok(Self { name, disable, mac })
    }

    /// Both in one edit, so a request never applies half.
    fn apply(&self, text: &str) -> Result<String, String> {
        let text = match self.disable {
            Some(disable) => update_client_disable(text, &self.name, disable)?,
            None => text.to_string(),
        };
        match self.mac {
            Some((mac, new_mac)) => replace_client_mac(&text, &self.name, mac, new_mac),
            None => Ok(text),
        }
    }

    fn json_fields(&self) -> String {
        let disable = self
            .disable
            .map(|disable| format!("\"disable_filtering\":{disable},"))
            .unwrap_or_default();
        let mac = self
            .mac
            .map(|(mac, new_mac)| {
                format!(
                    "\"mac\":\"{}\",\"new_mac\":\"{}\",",
                    MacText::new(mac),
                    MacText::new(new_mac)
                )
            })
            .unwrap_or_default();
        disable + &mac
    }
}

#[cfg(test)]
#[path = "../../tests/unit/control_api/clients.rs"]
mod tests;
