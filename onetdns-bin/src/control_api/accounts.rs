use super::*;
use crate::config::edit::{
    append_user_block, remove_token_by_id, rewrite_config_string_array, rewrite_user_password_hash,
    token_id, token_mask,
};

impl ControlDeps {
    pub(super) fn tokens_list(&self) -> String {
        let c = self.runtime_cfg.load();
        let mut items: Vec<String> = Vec::new();
        let mut push = |tok: &str, role: &str| {
            items.push(format!(
                "{{\"id\":{},\"role\":{},\"masked\":{}}}",
                onetdns_core::json::escape(&token_id(tok)),
                onetdns_core::json::escape(role),
                onetdns_core::json::escape(&token_mask(tok))
            ));
        };
        for t in &c.control_admin_tokens {
            push(t, "admin");
        }
        for t in &c.control_readonly_tokens {
            push(t, "readonly");
        }
        format!("{{\"tokens\":[{}]}}", items.join(","))
    }

    pub(super) fn token_add(&self, body: &str) -> Result<String, String> {
        let j = onetdns_core::json::parse(body)
            .map_err(|_| "Could not parse the JSON request body".to_string())?;
        let readonly = j.get("role").and_then(|v| v.as_str()) != Some("admin");
        let bytes = onetdns_core::rng::try_random_array::<24>().map_err(|error| {
            format!("Could not get random bytes for the security token: {error}")
        })?;
        let token = onetdns_core::to_hex(&bytes);
        let key = if readonly {
            "control_readonly_tokens"
        } else {
            "control_admin_tokens"
        };
        let tok = token.clone();
        let result = self.edit_config(|text| {
            let cur = onetdns_config::Config::from_toml_str(text).map_err(|e| e.to_string())?;
            let mut v = if readonly {
                cur.control_readonly_tokens
            } else {
                cur.control_admin_tokens
            };
            v.push(tok.clone().into());
            rewrite_config_string_array(text, key, &v)
        })?;
        onetdns_core::info!(
            event = "control.temp_token_issued",
            role = key,
            "Issued a temporary management token"
        );
        Ok(format!(
            "{{\"created\":true,\"role\":{},\"token\":{},\"id\":{},{}}}",
            onetdns_core::json::escape(if readonly { "readonly" } else { "admin" }),
            onetdns_core::json::escape(&token),
            onetdns_core::json::escape(&token_id(&token)),
            result.json_fields()
        ))
    }

    pub(super) fn token_delete(&self, body: &str) -> Result<String, String> {
        let j = onetdns_core::json::parse(body)
            .map_err(|_| "Could not parse the JSON request body".to_string())?;
        let id = j
            .get("id")
            .and_then(|v| v.as_str())
            .ok_or("`id` is required".to_string())?
            .to_string();
        let mut removed = 0usize;
        let result = self.edit_config(|text| {
            let (out, count) = remove_token_by_id(text, &id)?;
            removed = count;
            Ok(out)
        })?;
        Ok(format!(
            "{{\"removed\":{removed},{}}}",
            result.json_fields()
        ))
    }

    /// A restart would interrupt DNS on every password change.
    pub(super) fn password_change(&self, name: &str, hash: &str) -> Result<String, String> {
        let result = self.edit_config(|text| rewrite_user_password_hash(text, name, hash))?;
        Ok(format!(
            "{{\"changed\":true,\"mode\":\"{}\",\"restart_required\":{}}}",
            result.mode.as_str(),
            result.mode.restart_required()
        ))
    }

    pub(super) fn user_create(&self, name: &str, hash: &str) -> Result<String, String> {
        let result = self.edit_config(|text| append_user_block(text, name, hash))?;
        if let Some(code_file) = setup_code_path(self.config_path.as_deref()) {
            remove_setup_code_file(&code_file);
        }
        Ok(format!(
            "{{\"created\":true,\"mode\":\"{}\",\"restart_required\":{}}}",
            result.mode.as_str(),
            result.mode.restart_required()
        ))
    }
}

const SETUP_CODE_FILE_NAME: &str = "setup-code.txt";

/// The executable's folder is often readable by others; the config's holds secrets already.
fn setup_code_path(config_path: Option<&std::path::Path>) -> Option<PathBuf> {
    let dir = config_path?.parent()?;
    let dir = if dir.as_os_str().is_empty() {
        std::path::Path::new(".")
    } else {
        dir
    };
    Some(dir.join(SETUP_CODE_FILE_NAME))
}

/// Logs only the path, as logs are often more widely readable.
pub(crate) fn issue_setup_code(
    auth: &onetdns_control::Auth,
    config_path: Option<&std::path::Path>,
) {
    let path = setup_code_path(config_path);
    if auth.has_users() {
        auth.clear_setup_code();
        if let Some(path) = path {
            remove_setup_code_file(&path);
        }
        return;
    }
    let Some(path) = path else {
        auth.clear_setup_code();
        onetdns_core::warn!(
            event = "console.setup_code_unavailable",
            "No configuration file, so there is nowhere to write a setup code. Add a [[users]] entry to create the first dashboard account"
        );
        return;
    };
    let code: String = gen_token().chars().take(32).collect();
    match atomic_write_private(&path, format!("{code}\n").as_bytes()) {
        Ok(()) => {
            auth.set_setup_code(&code, path.display().to_string());
            onetdns_core::warn!(
                event = "console.setup_code_issued",
                path = %path.display(),
                "No dashboard account exists yet. Open the dashboard and enter the setup code from this file to create the first administrator"
            );
        }
        Err(error) => {
            auth.clear_setup_code();
            onetdns_core::error!(
                event = "console.setup_code_write_failed",
                path = %path.display(),
                %error,
                "Could not write the setup code, so the dashboard cannot create the first account"
            );
        }
    }
}

fn remove_setup_code_file(path: &std::path::Path) {
    match std::fs::remove_file(path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => onetdns_core::warn!(
            event = "console.setup_code_remove_failed",
            path = %path.display(),
            %error,
            "Could not delete the used setup code file. It no longer works; delete it by hand"
        ),
    }
}
