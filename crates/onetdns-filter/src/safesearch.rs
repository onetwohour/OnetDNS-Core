use onetdns_proto::Labels;

use crate::NameKey;

pub const SAFE_SEARCH: &[(&str, &str)] = &[
    ("google.com", "forcesafesearch.google.com"),
    ("www.google.com", "forcesafesearch.google.com"),
    ("google.co.kr", "forcesafesearch.google.com"),
    ("www.google.co.kr", "forcesafesearch.google.com"),
    ("bing.com", "strict.bing.com"),
    ("www.bing.com", "strict.bing.com"),
    ("duckduckgo.com", "safe.duckduckgo.com"),
    ("www.duckduckgo.com", "safe.duckduckgo.com"),
    ("youtube.com", "restrict.youtube.com"),
    ("www.youtube.com", "restrict.youtube.com"),
    ("m.youtube.com", "restrict.youtube.com"),
];

pub fn safe_target<'n>(name: impl Into<Labels<'n>>) -> Option<&'static str> {
    let mut key = NameKey::default();
    let name = key.normalize(name.into())?;
    SAFE_SEARCH
        .iter()
        .find(|(host, _)| *host == name)
        .map(|(_, target)| *target)
}

#[cfg(test)]
#[path = "../tests/unit/safesearch.rs"]
mod tests;
