//! Changes made through the API to the user rules and the subscribed lists, saved to the config
//! file.

use std::sync::Mutex;

use onetdns_config::Config;
use onetdns_core::MutexExt;

use crate::atomic_file::{atomic_write, with_rollback_result};
use crate::config_apply::{config_write_lock, write_config_text};
use crate::config_edit::{rewrite_config_kv, rewrite_config_string_array, toml_string_array};

/// Validates an added rule; an `@@` rule goes to the allow list from either tab.
pub(crate) fn mutate_user_rule(
    overlay: &Mutex<(Vec<String>, Vec<String>)>,
    config_path: Option<&std::path::Path>,
    rebuild: &dyn Fn() -> Result<(usize, usize), String>,
    rule: &str,
    tab_allow: bool,
    add: bool,
) -> Result<(usize, usize), String> {
    let rule = rule.trim();
    if rule.is_empty() {
        return Err("`rule` is required".to_string());
    }
    let into_allow = tab_allow || rule.starts_with("@@");
    if add {
        onetdns_filter::validate_rule(rule, into_allow)
            .map_err(|reason| format!("Invalid rule: {reason}"))?;
    }

    let previous = overlay.lock_recover().clone();
    let mut next = previous.clone();
    if add {
        let list = if into_allow { &mut next.1 } else { &mut next.0 };
        if !list.iter().any(|item| item == rule) {
            list.push(rule.to_string());
        }
    } else {
        next.0.retain(|item| item != rule);
        next.1.retain(|item| item != rule);
    }

    let block_changed = previous.0 != next.0;
    let allow_changed = previous.1 != next.1;

    let persisted_change =
        if let Some(path) = config_path.filter(|_| block_changed || allow_changed) {
            let _write_guard = config_write_lock().lock_recover();
            let previous_text = onetdns_core::SecretString::from(
                Config::read_text(path).map_err(|error| error.to_string())?,
            );
            let mut updated_text = previous_text.clone();
            if block_changed {
                updated_text = onetdns_core::SecretString::from(rewrite_config_string_array(
                    &updated_text,
                    "block_rules",
                    &next.0,
                )?);
            }
            if allow_changed {
                updated_text = onetdns_core::SecretString::from(rewrite_config_string_array(
                    &updated_text,
                    "allow_rules",
                    &next.1,
                )?);
            }
            write_config_text(path, &updated_text, &previous_text)?;
            Some((path.to_path_buf(), previous_text, updated_text))
        } else {
            None
        };
    *overlay.lock_recover() = next;
    match rebuild() {
        Ok(value) => Ok(value),
        Err(error) => {
            *overlay.lock_recover() = previous;
            let error = if let Some((path, previous_text, updated_text)) = persisted_change {
                let rollback = (|| -> Result<(), String> {
                    let _write_guard = config_write_lock().lock_recover();
                    let current = onetdns_core::SecretString::from(
                        Config::read_text(&path)
                            .map_err(|rollback_error| rollback_error.to_string())?,
                    );
                    if current != updated_text {
                        return Err("The configuration file changed again while the runtime state was being updated, so it was not reverted automatically".to_string());
                    }
                    atomic_write(&path, previous_text.as_bytes())
                        .map_err(|rollback_error| rollback_error.to_string())
                })();
                with_rollback_result(
                    error,
                    "Could not restore the previous rule settings",
                    rollback,
                )
            } else {
                error
            };
            Err(error)
        }
    }
}

pub(crate) fn persist_subscription_state(
    path: Option<&std::path::Path>,
    urls: &[String],
    titles: &[String],
    disabled: &[String],
) -> Result<(), String> {
    let Some(p) = path else {
        return Err("There is no configuration file path".to_string());
    };
    let _write_guard = config_write_lock().lock_recover();
    let current =
        onetdns_core::SecretString::from(Config::read_text(p).map_err(|error| error.to_string())?);
    let text = onetdns_core::SecretString::from(rewrite_config_kv(
        &current,
        "blocklist_urls",
        &toml_string_array(urls),
    )?);
    let text = onetdns_core::SecretString::from(rewrite_config_kv(
        &text,
        "blocklist_titles",
        &toml_string_array(titles),
    )?);
    let text = onetdns_core::SecretString::from(rewrite_config_kv(
        &text,
        "disabled_blocklist_urls",
        &toml_string_array(disabled),
    )?);
    write_config_text(p, &text, &current)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_rule_mutation_validates_and_classifies() {
        let overlay: Mutex<(Vec<String>, Vec<String>)> = Mutex::new((vec![], vec![]));
        let rebuild = || Ok((0usize, 0usize));

        mutate_user_rule(&overlay, None, &rebuild, "@@||ok.example.com^", false, true).unwrap();
        {
            let ov = overlay.lock().unwrap();
            assert!(ov.0.is_empty(), "차단 목록은 비어 있어야 함");
            assert_eq!(ov.1, vec!["@@||ok.example.com^".to_string()]);
        }

        mutate_user_rule(&overlay, None, &rebuild, "||ads.example.com^", false, true).unwrap();
        assert_eq!(
            overlay.lock().unwrap().0,
            vec!["||ads.example.com^".to_string()]
        );

        let e = mutate_user_rule(
            &overlay,
            None,
            &rebuild,
            "||x.example.com^$app=org.example",
            false,
            true,
        )
        .unwrap_err();
        assert!(e.contains("app"), "사유에 수식어 이름 포함: {e}");

        mutate_user_rule(
            &overlay,
            None,
            &rebuild,
            "@@||ok.example.com^",
            false,
            false,
        )
        .unwrap();
        assert!(overlay.lock().unwrap().1.is_empty());

        let lift = "||rw.example.com^$dnsrewrite";
        mutate_user_rule(&overlay, None, &rebuild, lift, false, true)
            .expect_err("a block rule needs a value");
        mutate_user_rule(&overlay, None, &rebuild, lift, true, true).unwrap();
        assert_eq!(overlay.lock().unwrap().1, vec![lift.to_string()]);
    }
}
