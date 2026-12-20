//! Management API: client groups, and the path tokens that tell their DoH clients apart.

use super::*;
use crate::config::edit::{
    add_client_id, client_block_from_json, remove_client_block, remove_client_id,
    update_client_disable,
};
use onetdns_control::FilterApply;
use onetdns_core::canonical_client_id;
use onetdns_core::json::escape;
use onetdns_core::token::{is_token_identity, new_token};

impl ControlDeps {
    pub(super) fn clients_list(&self) -> String {
        let snapshot = self.runtime_cfg.load();
        let items: Vec<String> = snapshot
            .clients
            .iter()
            .map(|c| {
                let ids: Vec<String> = c.ids.iter().map(|n| n.to_string()).collect();
                format!(
                    "{{\"name\":{},\"nets\":{},\"client_ids\":{},\"mac\":{},\"tags\":{},\"block_rules\":{},\"disable_filtering\":{}}}",
                    escape(&c.name),
                    json_str_array(&ids),
                    json_str_array(&c.client_ids),
                    json_str_array(&c.mac),
                    json_str_array(&c.tags),
                    c.block.len(),
                    c.disable_filtering
                )
            })
            .collect();
        format!("[{}]", items.join(","))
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
        let j = onetdns_core::json::parse(body)
            .map_err(|_| "Could not parse the JSON request body".to_string())?;
        let name = j
            .get("name")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .trim()
            .to_string();
        let disable = j
            .get("disable_filtering")
            .and_then(|v| v.as_bool())
            .ok_or("`disable_filtering` is required".to_string())?;
        if name.is_empty() {
            return Err("`name` is required".to_string());
        }
        let result =
            self.edit_config_with(apply, |text| update_client_disable(text, &name, disable))?;
        Ok(format!(
            "{{\"updated\":true,\"name\":{},\"disable_filtering\":{disable},{} }}",
            escape(&name),
            result.json_fields()
        ))
    }

    /// The token is in this answer only; the client entry lists its identity.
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
