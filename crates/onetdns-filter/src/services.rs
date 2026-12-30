//! Blocking rules per service. Choosing one service blocks every domain it uses. The catalog built
//! into the binary is services.json; a newer revision fetched at run time replaces it.
//!
//! Every installed version reads the published file, so its format only grows: a field may be
//! added and is ignored by older versions, but no field changes meaning.

use std::sync::{Arc, Mutex, OnceLock};

use onetdns_core::json::{self, Json};
use onetdns_core::MutexExt;

pub struct Service {
    /// The name written in config.
    pub id: String,
    pub name: String,
    pub group: String,
    /// Each one blocks the domain and its subdomains.
    pub domains: Vec<String>,
}

impl Service {
    pub fn rules(&self) -> impl Iterator<Item = String> + '_ {
        self.domains.iter().map(|domain| format!("||{domain}^"))
    }
}

pub struct Catalog {
    /// Raised on every change, so a newer copy replaces an older one.
    pub revision: u64,
    services: Vec<Service>,
    /// Positions in `services` in id order, for lookups.
    by_id: Vec<usize>,
}

impl Catalog {
    pub fn parse(text: &str) -> Result<Self, String> {
        let root = json::parse(text)
            .map_err(|error| format!("The service catalog is not valid JSON: {error}"))?;
        Self::from_json(&root)
    }

    pub fn from_json(root: &Json) -> Result<Self, String> {
        let revision = root
            .get("revision")
            .and_then(Json::as_u64)
            .filter(|revision| *revision > 0)
            .ok_or("The service catalog has no revision")?;
        let entries = root
            .get("services")
            .and_then(Json::as_array)
            .filter(|entries| !entries.is_empty())
            .ok_or("The service catalog lists no services")?;
        let services = entries
            .iter()
            .map(parse_service)
            .collect::<Result<Vec<_>, _>>()?;
        let mut by_id: Vec<usize> = (0..services.len()).collect();
        by_id.sort_unstable_by(|&a, &b| services[a].id.cmp(&services[b].id));
        if let Some(pair) = by_id
            .windows(2)
            .find(|pair| services[pair[0]].id == services[pair[1]].id)
        {
            return Err(format!(
                "The service catalog lists {} more than once",
                services[pair[0]].id
            ));
        }
        Ok(Self {
            revision,
            services,
            by_id,
        })
    }

    /// In catalog order.
    pub fn services(&self) -> &[Service] {
        &self.services
    }

    /// Ids are lower case; config may write them in any case.
    pub fn get(&self, id: &str) -> Option<&Service> {
        let id = id.bytes().map(|byte| byte.to_ascii_lowercase());
        self.by_id
            .binary_search_by(|&index| self.services[index].id.bytes().cmp(id.clone()))
            .ok()
            .map(|found| &self.services[self.by_id[found]])
    }

    /// Whether `self` should replace `current`. Config may name any service, so a newer revision
    /// that drops one is an error rather than a replacement.
    pub fn replaces(&self, current: &Catalog) -> Result<bool, String> {
        if self.revision <= current.revision {
            return Ok(false);
        }
        match current
            .services
            .iter()
            .find(|service| self.get(&service.id).is_none())
        {
            Some(dropped) => Err(format!(
                "Service catalog revision {} drops the service {}",
                self.revision, dropped.id
            )),
            None => Ok(true),
        }
    }
}

fn parse_service(entry: &Json) -> Result<Service, String> {
    let text = |key: &str| entry.get(key).and_then(Json::as_str).unwrap_or_default();
    let id = text("id");
    if id.is_empty()
        || !id
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(format!(
            "The service catalog has an invalid service id: {id:?}"
        ));
    }
    let name = text("name");
    let group = text("group");
    if name.is_empty() {
        return Err(format!("The service {id} has no name"));
    }
    if group.is_empty() || !group.bytes().all(|b| b.is_ascii_lowercase() || b == b'_') {
        return Err(format!("The service {id} has an invalid group: {group:?}"));
    }
    let domains = entry
        .get("domains")
        .and_then(Json::as_array)
        .filter(|domains| !domains.is_empty())
        .ok_or_else(|| format!("The service {id} lists no domains"))?
        .iter()
        .map(|domain| {
            domain
                .as_str()
                .filter(|domain| is_blockable_domain(domain))
                .map(str::to_string)
                .ok_or_else(|| format!("The service {id} has an invalid domain: {domain:?}"))
        })
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Service {
        id: id.to_string(),
        name: name.to_string(),
        group: group.to_string(),
        domains,
    })
}

/// Lowercase, with at least two labels, so a catalog cannot block a whole top-level domain.
fn is_blockable_domain(domain: &str) -> bool {
    domain.len() <= 253
        && domain.split('.').count() >= 2
        && domain.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        })
}

fn builtin() -> Arc<Catalog> {
    static BUILTIN: OnceLock<Arc<Catalog>> = OnceLock::new();
    BUILTIN
        .get_or_init(|| {
            Arc::new(
                Catalog::parse(include_str!("../services.json"))
                    .expect("the built-in service catalog is checked by a test"),
            )
        })
        .clone()
}

static ADOPTED: Mutex<Option<Arc<Catalog>>> = Mutex::new(None);

pub fn current() -> Arc<Catalog> {
    ADOPTED.lock_recover().clone().unwrap_or_else(builtin)
}

/// Makes `next` current when it replaces the current catalog. Ok(false) means it was not newer.
pub fn adopt(next: Catalog) -> Result<bool, String> {
    let mut adopted = ADOPTED.lock_recover();
    let now = adopted.clone().unwrap_or_else(builtin);
    if !next.replaces(&now)? {
        return Ok(false);
    }
    *adopted = Some(Arc::new(next));
    Ok(true)
}

#[cfg(test)]
#[path = "../tests/unit/services.rs"]
mod tests;
