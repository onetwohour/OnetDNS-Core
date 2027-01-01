use onetdns_config::Config;
use onetdns_proto::{Name, RecordType};

/// The first matching rule decides. None denies, or a zone without rules is open.
#[derive(Clone, Default)]
pub struct UpdatePolicy(Vec<UpdateRule>);

impl UpdatePolicy {
    pub(super) fn of(cfg: &Config) -> Result<Self, String> {
        cfg.update_policy
        .iter()
        .enumerate()
        .map(|(index, r)| {
            let grant = match r.action.as_str() {
                "grant" => true,
                "deny" => false,
                other => {
                    return Err(format!(
                        "update_policy[{index}].action has a value that is not allowed: '{other}'"
                    ));
                }
            };
            let types = r
                .types
                .iter()
                .enumerate()
                .map(|(item, rtype)| {
                    onetdns_config::parse_update_rtype(rtype).ok_or_else(|| {
                        format!(
                            "update_policy[{index}].types[{item}] has a DNS record type that is not allowed: '{rtype}'"
                        )
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            UpdateRule::new(
                grant,
                &r.identity,
                &r.name,
                types,
            )
            .ok_or_else(|| format!("update_policy[{index}] has an invalid identity or name"))
        })
        .collect()
    }

    pub fn allows(&self, identity: Option<&Name>, name: &Name, rtype: RecordType) -> bool {
        let mut rules = self.0.iter();
        let decides = rules.find(|rule| rule.covers(identity, name, rtype));
        decides.map_or(self.0.is_empty(), |rule| rule.grant)
    }
}

impl FromIterator<UpdateRule> for UpdatePolicy {
    fn from_iter<I: IntoIterator<Item = UpdateRule>>(rules: I) -> Self {
        Self(rules.into_iter().collect())
    }
}

#[derive(Clone)]
pub struct UpdateRule {
    grant: bool,
    identity: Option<Name>,
    name: UpdateRuleName,
    types: Vec<u16>,
}

#[derive(Clone)]
enum UpdateRuleName {
    Any,
    Exact(Name),
    Subtree(Name),
}

impl UpdateRule {
    pub fn new(grant: bool, identity: &str, name: &str, types: Vec<u16>) -> Option<Self> {
        let raw_identity = identity.trim();
        if raw_identity != "*" && raw_identity.contains('*') {
            return None;
        }
        let identity = raw_identity.trim_end_matches('.');
        let identity = if identity == "*" {
            None
        } else {
            Some(Name::from_str(identity).ok()?)
        };
        let raw_name = name.trim();
        let rule_name = raw_name.trim_end_matches('.');
        let name = if rule_name == "*" {
            if raw_name != "*" {
                return None;
            }
            UpdateRuleName::Any
        } else if let Some(suffix) = rule_name.strip_prefix("*.") {
            if suffix.is_empty() || suffix.starts_with('.') || suffix.contains('*') {
                return None;
            }
            UpdateRuleName::Subtree(Name::from_str(suffix).ok()?)
        } else {
            if rule_name.starts_with('.') || rule_name.contains('*') {
                return None;
            }
            UpdateRuleName::Exact(Name::from_str(rule_name).ok()?)
        };
        Some(Self {
            grant,
            identity,
            name,
            types,
        })
    }

    fn covers(&self, identity: Option<&Name>, name: &Name, rtype: RecordType) -> bool {
        let identified = self
            .identity
            .as_ref()
            .is_none_or(|rule| identity.is_some_and(|actual| rule.eq_ignore_case(actual)));
        let typed = self.types.is_empty() || self.types.contains(&rtype.0);
        identified && typed && self.name.covers(name)
    }
}

impl UpdateRuleName {
    fn covers(&self, name: &Name) -> bool {
        match self {
            Self::Any => true,
            Self::Exact(rule) => rule.eq_ignore_case(name),
            Self::Subtree(suffix) => {
                name.num_labels() > suffix.num_labels() && name.ends_with_ignore_case(suffix)
            }
        }
    }
}

#[cfg(test)]
#[path = "../tests/unit/update_policy.rs"]
mod tests;
