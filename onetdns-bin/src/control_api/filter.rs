//! Management API: filter rules, blocked services, safe search, rewrites, backup.

use super::*;
use crate::cli::ctl::counts;
use crate::config::edit::{edit_config_keys, set_rewrite, toml_string_array};
use onetdns_control::{FilterApply, ListCounts};
use onetdns_core::json::{escape, Json};

impl ControlDeps {
    /// Edits the filter settings the config file holds and puts the file into effect. `Background`
    /// leaves the filter build to the rebuild worker.
    pub(super) fn edit_filter(
        &self,
        apply: FilterApply,
        edit: impl FnOnce(&mut Config) -> Result<(), String>,
    ) -> Result<ConfigApplyResult, String> {
        self.edit_config_with(apply, |text| edit_filter_settings(text, edit))
    }

    pub(super) fn rebuild_filter(&self) -> Result<ListCounts, String> {
        self.filters.rebuild().map(counts)
    }

    pub(super) fn block_add(&self, rule: &str) -> Result<ListCounts, String> {
        self.edit_filter(FilterApply::Wait, |cfg| {
            set_user_rule(cfg, rule, false, true)
        })?;
        Ok(counts(self.filters.counts()))
    }

    pub(super) fn allow_add(&self, rule: &str) -> Result<ListCounts, String> {
        self.edit_filter(FilterApply::Wait, |cfg| {
            set_user_rule(cfg, rule, true, true)
        })?;
        Ok(counts(self.filters.counts()))
    }

    pub(super) fn service_set(
        &self,
        service: &str,
        block: bool,
        apply: FilterApply,
    ) -> Result<ListCounts, String> {
        let catalog = onetdns_filter::services::current();
        let known = catalog.get(service);
        if block && known.is_none() {
            return Err(format!("Unknown blocked service: {service}"));
        }
        let id = known.map_or(service, |service| service.id.as_str());
        self.edit_filter(apply, |cfg| {
            let services = &mut cfg.blocked_services;
            if !block {
                services.retain(|blocked| !blocked.eq_ignore_ascii_case(id));
            } else if !is_blocked(services, id) {
                services.push(id.to_string());
            }
            Ok(())
        })?;
        Ok(counts(self.filters.counts()))
    }

    pub(super) fn safesearch_set(&self, enable: bool) -> Result<(), String> {
        self.edit_filter(FilterApply::Wait, |cfg| {
            cfg.safe_search = enable;
            Ok(())
        })?;
        Ok(())
    }

    pub(super) fn export(&self) -> String {
        let cfg = self.runtime_cfg.load();
        format!(
            "{{\"block\":{},\"allow\":{},\"services\":{},\"refused_domains\":{},\"safe_search\":{}}}",
            json_str_array(&cfg.block_rules),
            json_str_array(&cfg.allow_rules),
            json_str_array(&cfg.blocked_services),
            json_str_array(&cfg.refused_domains),
            cfg.safe_search
        )
    }

    pub(super) fn import(&self, body: &str) -> Result<ListCounts, String> {
        let (block, allow, services, refused_domains, safe_search) = parse_control_backup(body)?;
        self.edit_filter(FilterApply::Wait, |cfg| {
            cfg.block_rules = block;
            cfg.allow_rules = allow;
            cfg.blocked_services = services;
            cfg.refused_domains = refused_domains;
            cfg.safe_search = safe_search;
            Ok(())
        })?;
        Ok(counts(self.filters.counts()))
    }

    pub(super) fn rewrites_list(&self) -> String {
        let current = self.runtime_cfg.load();
        let items: Vec<String> = current
            .rewrites
            .iter()
            .map(|r| {
                format!(
                    "{{\"domain\":{},\"answer\":{}}}",
                    escape(&r.domain),
                    escape(&r.answer)
                )
            })
            .collect();
        format!("{{\"rewrites\":[{}]}}", items.join(","))
    }

    /// Replaces any rule for the same domain.
    pub(super) fn rewrite_add(&self, body: &str, apply: FilterApply) -> Result<String, String> {
        let request = parse_body(body)?;
        let domain = required_text(&request, "domain")?;
        let answer = required_text(&request, "answer")?;
        let result = self.edit_config_with(apply, |text| {
            set_rewrite(text, domain, Some(answer)).map(|(text, _)| text)
        })?;
        Ok(format!(
            "{{\"added\":true,\"domain\":{},{}}}",
            escape(domain),
            result.json_fields()
        ))
    }

    pub(super) fn rewrite_delete(&self, body: &str, apply: FilterApply) -> Result<String, String> {
        let request = parse_body(body)?;
        let domain = required_text(&request, "domain")?;
        let mut removed = 0;
        let result = self.edit_config_with(apply, |text| {
            let (text, found) = set_rewrite(text, domain, None)?;
            if found == 0 {
                return Err(format!("No matching rewrite rule: {domain}"));
            }
            removed = found;
            Ok(text)
        })?;
        Ok(format!(
            "{{\"removed\":{removed},\"domain\":{},{}}}",
            escape(domain),
            result.json_fields()
        ))
    }

    pub(super) fn services_catalog(&self) -> String {
        let cfg = self.runtime_cfg.load();
        let catalog = onetdns_filter::services::current();
        let all: Vec<String> = catalog
            .services()
            .iter()
            .map(|service| {
                format!(
                    "{{\"id\":{},\"name\":{},\"group\":{},\"rule_count\":{},\"blocked\":{}}}",
                    escape(&service.id),
                    escape(&service.name),
                    escape(&service.group),
                    service.domains.len(),
                    is_blocked(&cfg.blocked_services, &service.id)
                )
            })
            .collect();
        format!(
            "{{\"count\":{},\"services\":[{}]}}",
            all.len(),
            all.join(",")
        )
    }

    pub(super) fn access_list(&self) -> String {
        let c = self.runtime_cfg.load();
        let arr = |v: &[onetdns_core::IpNet]| {
            v.iter()
                .map(|n| onetdns_core::json::escape(&n.to_string()))
                .collect::<Vec<_>>()
                .join(",")
        };
        let refused = c
            .refused_domains
            .iter()
            .map(|h| onetdns_core::json::escape(h))
            .collect::<Vec<_>>()
            .join(",");
        let unlisted = match c.acl_unlisted_effect() {
            None => "allow",
            Some(onetdns_config::AclUnlisted::Deny) => "deny",
            Some(onetdns_config::AclUnlisted::Drop) => "drop",
        };
        format!(
            "{{\"allowed\":[{}],\"blocked\":[{}],\"dropped\":[{}],\"unlisted\":\"{unlisted}\",\"refused_domains\":[{}]}}",
            arr(&c.acl_allow),
            arr(&c.acl_deny),
            arr(&c.acl_drop),
            refused
        )
    }

    pub(super) fn filter_report(&self) -> String {
        self.filters.filter.load().load_report().to_json()
    }

    pub(super) fn filter_top_rules(&self) -> String {
        let eng = self.filters.filter.load();
        let items: Vec<String> = eng.top_rule_hits(50).iter().map(rule_json).collect();
        format!(
            "{{\"enabled\":{},\"top\":[{}]}}",
            eng.hits_enabled(),
            items.join(",")
        )
    }

    pub(super) fn filter_sources(&self) -> String {
        let eng = self.filters.filter.load();
        let items: Vec<String> = eng.source_stats().iter().map(source_json).collect();
        format!(
            "{{\"hits_enabled\":{},\"sources\":[{}]}}",
            eng.hits_enabled(),
            items.join(",")
        )
    }

    pub(super) fn filter_rules_list(&self) -> String {
        let cfg = self.runtime_cfg.load();
        format!(
            "{{\"block\":{},\"allow\":{},\"refused_domains\":{}}}",
            json_str_array(&cfg.block_rules),
            json_str_array(&cfg.allow_rules),
            json_str_array(&cfg.refused_domains)
        )
    }

    pub(super) fn filter_rule_mutate(
        &self,
        body: &str,
        add: bool,
        apply: FilterApply,
    ) -> Result<String, String> {
        let request = parse_body(body)?;
        let rule = required_text(&request, "rule")?;
        let edit: fn(&mut Config, &str, bool) -> Result<(), String> =
            match request.get("kind").and_then(Json::as_str) {
                Some("block") => |cfg, rule, add| set_user_rule(cfg, rule, false, add),
                Some("allow") => |cfg, rule, add| set_user_rule(cfg, rule, true, add),
                Some("refused_domain") => set_refused_domain,
                _ => return Err("kind must be block, allow, or refused_domain".to_string()),
            };
        let result = self.edit_filter(apply, |cfg| edit(cfg, rule, add))?;
        Ok(format!("{{\"updated\":true,{}}}", result.json_fields()))
    }
}

fn rule_json(top: &onetdns_filter::RuleHits) -> String {
    let client = top.client.as_deref().map(escape);
    format!(
        "{{\"rule\":{},\"kind\":\"{}\",\"client\":{},\"hits\":{}}}",
        escape(&top.rule),
        top.kind.name(),
        client.as_deref().unwrap_or("null"),
        top.hits
    )
}

fn source_json(stat: &onetdns_filter::SourceStat) -> String {
    let (source, kind) = match stat.source.as_deref() {
        None => ("inline", "inline"),
        Some(url) if url.starts_with("http://") || url.starts_with("https://") => (url, "url"),
        Some(path) => (path, "file"),
    };
    format!(
        "{{\"source\":{},\"kind\":\"{kind}\",\"rules\":{},\"hits\":{}}}",
        escape(source),
        stat.rules,
        stat.hits
    )
}

fn parse_body(body: &str) -> Result<Json, String> {
    onetdns_core::json::parse(body).map_err(|_| "Could not parse the JSON request body".to_string())
}

fn required_text<'a>(request: &'a Json, field: &str) -> Result<&'a str, String> {
    request
        .get(field)
        .and_then(Json::as_str)
        .map(str::trim)
        .filter(|value| !value.is_empty())
        .ok_or_else(|| format!("`{field}` is required"))
}

/// Writes back only the settings `edit` changed, so the others keep their place and comments.
fn edit_filter_settings(
    text: &str,
    edit: impl FnOnce(&mut Config) -> Result<(), String>,
) -> Result<String, String> {
    let before = Config::from_toml_str(text).map_err(|error| error.to_string())?;
    let mut after = before.clone();
    edit(&mut after)?;
    let arrays: [(&str, fn(&Config) -> &Vec<String>); 7] = [
        ("block_rules", |cfg| &cfg.block_rules),
        ("allow_rules", |cfg| &cfg.allow_rules),
        ("blocked_services", |cfg| &cfg.blocked_services),
        ("refused_domains", |cfg| &cfg.refused_domains),
        ("blocklist_urls", |cfg| &cfg.blocklist_urls),
        ("blocklist_titles", |cfg| &cfg.blocklist_titles),
        ("disabled_blocklist_urls", |cfg| {
            &cfg.disabled_blocklist_urls
        }),
    ];
    let mut edits: Vec<(&str, Option<String>)> = arrays
        .into_iter()
        .filter(|(_, values)| values(&before) != values(&after))
        .map(|(key, values)| (key, Some(toml_string_array(values(&after)))))
        .collect();
    if before.safe_search != after.safe_search {
        edits.push(("safe_search", Some(after.safe_search.to_string())));
    }
    edit_config_keys(text, &edits)
}

/// An `@@` rule is an exception whichever list it was sent to, and a rule is removed from both.
fn set_user_rule(cfg: &mut Config, rule: &str, allow: bool, add: bool) -> Result<(), String> {
    let rule = rule.trim();
    if !add {
        cfg.block_rules.retain(|listed| listed != rule);
        cfg.allow_rules.retain(|listed| listed != rule);
        return Ok(());
    }
    let allow = allow || rule.starts_with("@@");
    onetdns_filter::validate_rule(rule, allow)
        .map_err(|reason| format!("Invalid rule: {reason}"))?;
    let rules = if allow {
        &mut cfg.allow_rules
    } else {
        &mut cfg.block_rules
    };
    if !rules.iter().any(|listed| listed == rule) {
        rules.push(rule.to_string());
    }
    Ok(())
}

fn set_refused_domain(cfg: &mut Config, domain: &str, add: bool) -> Result<(), String> {
    let name = onetdns_filter::normalize_str(domain);
    let same = |listed: &String| onetdns_filter::normalize_str(listed) == name;
    if !add {
        cfg.refused_domains.retain(|listed| !same(listed));
    } else if !cfg.refused_domains.iter().any(same) {
        cfg.refused_domains.push(domain.to_string());
    }
    Ok(())
}

/// A config file may name a service in any case; the catalog's IDs are in lower case.
fn is_blocked(services: &[String], id: &str) -> bool {
    services
        .iter()
        .any(|blocked| blocked.eq_ignore_ascii_case(id))
}

/// Keys this version does not know are skipped, so a backup from a later release restores what
/// this one holds.
fn parse_control_backup(
    body: &str,
) -> Result<(Vec<String>, Vec<String>, Vec<String>, Vec<String>, bool), String> {
    use onetdns_core::json::Json;

    let root = onetdns_core::json::parse(body)
        .map_err(|error| format!("Could not parse the backup JSON: {error}"))?;
    if !matches!(root, Json::Obj(_)) {
        return Err("The top-level value of the backup JSON must be an object".to_string());
    }
    let strings = |key: &str| -> Result<Vec<String>, String> {
        root.get(key)
            .and_then(Json::as_array)
            .ok_or_else(|| {
                format!("The {key} field of the backup JSON must be an array of strings")
            })?
            .iter()
            .map(|item| {
                item.as_str().map(String::from).ok_or_else(|| {
                    format!("The {key} field of the backup JSON must be an array of strings")
                })
            })
            .collect()
    };
    let block = strings("block")?;
    let allow = strings("allow")?;
    let services = strings("services")?;
    let refused_domains = strings("refused_domains")?;
    let safe_search = root
        .get("safe_search")
        .and_then(Json::as_bool)
        .ok_or_else(|| "The safe_search field of the backup JSON must be a boolean".to_string())?;
    Ok((block, allow, services, refused_domains, safe_search))
}

#[cfg(test)]
#[path = "../../tests/unit/control_api/filter.rs"]
mod tests;
