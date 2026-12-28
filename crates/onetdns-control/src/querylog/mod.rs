//! The query log: one record per query in a compact binary form, kept on disk and searched there.

pub(crate) mod recent;
pub mod record;
pub(crate) mod store;
#[cfg(test)]
mod testing;
pub(crate) mod writer;

use std::io::Write;

use onetdns_core::ipnet::IpNet;
use onetdns_core::{canonical_client_id, ClientSource, Transport};
use onetdns_proto::{Name, RecordType};

use crate::metrics::Action;

pub use record::{
    encode_answers, flag, rcode_name, write_rdata_summary, Answers, EventDiag, Rcode,
};

use record::{RecordView, Tag, FLAG_NAMES};
use store::Summary;

/// Results in a search page when `limit` is not given.
const DEFAULT_LIMIT: usize = 100;
const MAX_LIMIT: usize = 1_000;
const PARAMS: [&str; 17] = [
    "limit",
    "before",
    "since",
    "until",
    "client",
    "domain",
    "q",
    "action",
    "transport",
    "rcode",
    "qtype",
    "upstream",
    "client_id",
    "profile",
    "profile_by",
    "flags",
    "not_flags",
];

/// What a search keeps. Every condition set must hold.
#[derive(Clone, Debug, Default)]
pub(crate) struct LogQuery {
    /// Only ids below this, for the next page.
    pub(crate) before: Option<u64>,
    pub(crate) since_us: Option<u64>,
    /// Exclusive.
    pub(crate) until_us: Option<u64>,
    pub(crate) client: Option<IpNet>,
    /// The name or a name below it, as lower-case uncompressed wire.
    pub(crate) domain: Option<Vec<u8>>,
    /// Lower case; found in the name, the client, the answers or the rule, ignoring ASCII case.
    pub(crate) contains: Option<String>,
    /// Bit per action index; 0 for any.
    pub(crate) actions: u8,
    /// Bit per transport index; 0 for any.
    pub(crate) transports: u8,
    pub(crate) rcode: Option<Rcode>,
    pub(crate) qtype: Option<RecordType>,
    /// Lower case; found in the upstream, ignoring ASCII case.
    pub(crate) upstream: Option<String>,
    pub(crate) client_id: Option<String>,
    /// The client entry's name, as written.
    pub(crate) profile: Option<String>,
    pub(crate) profile_by: Option<ClientSource>,
    pub(crate) flags_set: u16,
    pub(crate) flags_clear: u16,
}

impl LogQuery {
    /// The conditions and page size in a search request's query string. An empty value is the
    /// same as leaving the parameter out.
    pub(crate) fn from_params(params: &str) -> Result<(Self, usize), String> {
        let mut query = LogQuery::default();
        let mut limit = DEFAULT_LIMIT;
        let mut seen = [false; PARAMS.len()];
        for pair in params.split('&').filter(|pair| !pair.is_empty()) {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            let key = decode(key)?;
            let Some(at) = PARAMS.iter().position(|known| *known == key) else {
                return Err(format!("Unknown search parameter `{key}`"));
            };
            if std::mem::replace(&mut seen[at], true) {
                return Err(format!("`{key}` is given more than once"));
            }
            let value = decode(value)?;
            if value.is_empty() {
                continue;
            }
            let invalid = || format!("`{key}` has an invalid value");
            let lower = value.to_ascii_lowercase();
            match key.as_str() {
                "limit" => {
                    limit = value
                        .parse()
                        .ok()
                        .filter(|limit| (1..=MAX_LIMIT).contains(limit))
                        .ok_or_else(|| format!("`limit` must be from 1 to {MAX_LIMIT}"))?;
                }
                "before" => query.before = Some(value.parse().map_err(|_| invalid())?),
                "since" => query.since_us = Some(ms_to_us(&value).ok_or_else(invalid)?),
                "until" => query.until_us = Some(ms_to_us(&value).ok_or_else(invalid)?),
                "client" => query.client = Some(value.parse().map_err(|_| invalid())?),
                "domain" => {
                    let name = Name::from_str(&value).map_err(|_| invalid())?;
                    query.domain = Some(name.to_ascii_lower_name().as_uncompressed_wire().to_vec());
                }
                "q" => query.contains = Some(lower),
                "action" => {
                    let names = Action::ALL.map(|action| (action.name(), 1 << action.index()));
                    query.actions = bits(&lower, &names).ok_or_else(invalid)?;
                }
                "transport" => {
                    let names =
                        Transport::ALL.map(|transport| (transport.name(), 1 << transport.index()));
                    query.transports = bits(&lower, &names).ok_or_else(invalid)?;
                }
                "rcode" => match Rcode::from_name(&value.to_ascii_uppercase()) {
                    Rcode::None => return Err(invalid()),
                    rcode => query.rcode = Some(rcode),
                },
                "qtype" => {
                    query.qtype = Some(RecordType::from_name(&value).ok_or_else(invalid)?);
                }
                "upstream" => query.upstream = Some(lower),
                "client_id" => query.client_id = Some(canonical_client_id(&value)),
                "profile" => query.profile = Some(value),
                "profile_by" => {
                    query.profile_by = Some(ClientSource::from_name(&lower).ok_or_else(invalid)?);
                }
                "flags" => {
                    query.flags_set = bits(&lower, &FLAG_NAMES.map(|(bit, name)| (name, bit)))
                        .ok_or_else(invalid)?
                }
                _ => {
                    query.flags_clear = bits(&lower, &FLAG_NAMES.map(|(bit, name)| (name, bit)))
                        .ok_or_else(invalid)?
                }
            }
        }
        Ok((query, limit))
    }

    /// Whether a block with this summary can hold a match.
    pub(crate) fn may_match(&self, summary: &Summary) -> bool {
        let tag = |tag: Tag| summary.tags & (1 << tag as u8) != 0;
        self.since_us.is_none_or(|since| summary.ts_max >= since)
            && self.until_us.is_none_or(|until| summary.ts_min < until)
            && (self.actions == 0 || self.actions & summary.actions != 0)
            && (self.transports == 0 || self.transports & summary.transports != 0)
            && summary.flags & self.flags_set == self.flags_set
            && (self.upstream.is_none() || tag(Tag::Upstream))
            && (self.client_id.is_none() || tag(Tag::ClientId))
            && (self.profile.is_none() || tag(Tag::Profile))
            && (self.profile_by.is_none() || tag(Tag::ProfileBy))
    }

    /// Hashes every match must have in its block's bloom filter.
    pub(crate) fn bloom_items(&self, key: [u64; 2]) -> Vec<u64> {
        let mut items = Vec::new();
        if let Some(net) = self.client.as_ref().filter(|net| is_single_host(net)) {
            items.push(store::client_item(key, net.network()));
        }
        // Blocks index names down to the top label: every name is below the root.
        if let Some(domain) = self.domain.as_deref().filter(|domain| domain.len() > 1) {
            items.push(store::suffix_item(key, domain));
        }
        items
    }

    /// `scratch` is reused between calls.
    pub(crate) fn matches(&self, record: &RecordView<'_>, scratch: &mut Vec<u8>) -> bool {
        let ts = record.ts_us();
        if self.since_us.is_some_and(|since| ts < since)
            || self.until_us.is_some_and(|until| ts >= until)
            || self.actions != 0 && self.actions & (1 << record.action().index()) == 0
            || self.transports != 0 && self.transports & (1 << record.transport().index()) == 0
            || record.flags() & self.flags_set != self.flags_set
            || record.flags() & self.flags_clear != 0
            || self.rcode.is_some_and(|rcode| record.rcode() != rcode)
            || self
                .qtype
                .is_some_and(|qtype| record.qtype() != Some(qtype))
            || self
                .client
                .as_ref()
                .is_some_and(|net| !net.contains(&record.client()))
            || self
                .client_id
                .as_deref()
                .is_some_and(|id| record.text(Tag::ClientId) != id)
            || self
                .profile
                .as_deref()
                .is_some_and(|name| record.text(Tag::Profile) != name)
            || self
                .profile_by
                .is_some_and(|by| record.profile_by() != Some(by))
            || self
                .upstream
                .as_deref()
                .is_some_and(|needle| !contains_folded(record.upstream().as_bytes(), needle))
            || self
                .domain
                .as_deref()
                .is_some_and(|domain| !is_below(record.name_wire(), domain))
        {
            return false;
        }
        let Some(needle) = self.contains.as_deref() else {
            return true;
        };
        record::name_text(record.name_wire(), scratch);
        if contains_folded(scratch, needle)
            || contains_folded(record.text(Tag::Rule).as_bytes(), needle)
            || contains_folded(record.text(Tag::Profile).as_bytes(), needle)
        {
            return true;
        }
        scratch.clear();
        let _ = write!(scratch, "{}", record.client());
        if contains_folded(scratch, needle) {
            return true;
        }
        record.answers_text(scratch);
        contains_folded(scratch, needle)
    }
}

/// The bits of a comma-separated list of names; None if one is unknown.
fn bits<T: Copy + std::ops::BitOr<Output = T> + Default>(
    list: &str,
    names: &[(&str, T)],
) -> Option<T> {
    list.split(',').try_fold(T::default(), |acc, item| {
        let (_, bit) = names.iter().find(|(name, _)| *name == item.trim())?;
        Some(acc | *bit)
    })
}

fn ms_to_us(value: &str) -> Option<u64> {
    value.parse::<u64>().ok()?.checked_mul(1_000)
}

/// Percent-decodes one query-string component; `+` is a space.
fn decode(raw: &str) -> Result<String, String> {
    let mut out = Vec::with_capacity(raw.len());
    let mut bytes = raw.bytes();
    while let Some(byte) = bytes.next() {
        match byte {
            b'+' => out.push(b' '),
            b'%' => {
                let hex = |byte: Option<u8>| byte.and_then(|byte| char::from(byte).to_digit(16));
                let (Some(high), Some(low)) = (hex(bytes.next()), hex(bytes.next())) else {
                    return Err("The query string has an invalid percent escape".to_string());
                };
                out.push((high * 16 + low) as u8);
            }
            _ => out.push(byte),
        }
    }
    String::from_utf8(out).map_err(|_| "The query string is not UTF-8".to_string())
}

fn is_single_host(net: &IpNet) -> bool {
    net.prefix_len() == if net.network().is_ipv4() { 32 } else { 128 }
}

/// Whether `haystack` holds `needle`, which is lower case, ignoring ASCII case.
fn contains_folded(haystack: &[u8], needle: &str) -> bool {
    let needle = needle.as_bytes();
    needle.is_empty()
        || haystack.windows(needle.len()).any(|window| {
            window
                .iter()
                .zip(needle)
                .all(|(a, b)| a.to_ascii_lowercase() == *b)
        })
}

/// Whether the wire name `name` is `domain` or below it; `domain` is lower case.
fn is_below(name: &[u8], domain: &[u8]) -> bool {
    let mut at = 0;
    while name.len() - at > domain.len() {
        at += 1 + name[at] as usize;
    }
    name.len() - at == domain.len()
        && name[at..]
            .iter()
            .zip(domain)
            .all(|(a, b)| a.to_ascii_lowercase() == *b)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    /// Each parameter lands in its condition, and an empty value counts as not given.
    fn search_parameters_become_conditions() {
        let params = format!(
            "q=Ads+Net&domain=Example.COM&client=192.0.2.0%2F24&action=blocked,denied&transport={}\
             &rcode=nxdomain&qtype=aaaa&upstream=Quad9&client_id=&flags=cache_hit,secure\
             &not_flags=truncated&since=1000&until=2000&before=50&limit=20",
            Transport::DoT.name()
        );
        let (query, limit) = LogQuery::from_params(&params).unwrap();
        assert_eq!(limit, 20);
        assert_eq!(query.contains.as_deref(), Some("ads net"));
        assert_eq!(
            query.domain.as_deref(),
            Some(&b"\x07example\x03com\x00"[..])
        );
        assert_eq!(query.client, Some(IpNet::from_str("192.0.2.0/24").unwrap()));
        assert_eq!(
            query.actions,
            1 << Action::Blocked.index() | 1 << Action::Denied.index()
        );
        assert_eq!(query.transports, 1 << Transport::DoT.index());
        assert_eq!(query.rcode, Some(Rcode::from_name("NXDOMAIN")));
        assert_eq!(query.qtype, Some(RecordType::AAAA));
        assert_eq!(query.upstream.as_deref(), Some("quad9"));
        assert_eq!(query.client_id, None, "빈 값을 조건으로 받았다");
        assert_eq!(
            query.flags_set,
            record::flag::CACHE_HIT | record::flag::SECURE
        );
        assert_eq!(query.flags_clear, record::flag::TRUNCATED);
        assert_eq!(
            (query.since_us, query.until_us),
            (Some(1_000_000), Some(2_000_000))
        );
        assert_eq!(query.before, Some(50));
    }

    #[test]
    fn a_client_id_is_searched_in_the_spelling_it_is_logged_in() {
        for (written, logged) in [
            ("AA-BB-CC-DD-EE-0F", "aa:bb:cc:dd:ee:0f"),
            ("MTLS:04AB", "mtls:04ab"),
        ] {
            let (query, _) = LogQuery::from_params(&format!("client_id={written}")).unwrap();
            assert_eq!(query.client_id.as_deref(), Some(logged), "{written}");
        }
    }

    #[test]
    fn bad_search_parameters_are_refused() {
        for params in [
            "nope=1",
            "nope=",
            "limit=0",
            "limit=1001",
            "action=maybe",
            "client=300.1.1.1",
            "q=a&q=b",
            "flags=fast",
            "qtype=nope",
            "qtype=unknown",
            "since=yesterday",
            "q=%zz",
            "profile_by=lease",
        ] {
            assert!(
                LogQuery::from_params(params).is_err(),
                "{params} 를 받아들였다"
            );
        }
        assert_eq!(LogQuery::from_params("").unwrap().1, DEFAULT_LIMIT);
    }
}
