//! Blocklist parsers for AdGuard, ABP, hosts, and RPZ formats; every format ends up as domain sets
//! and rule lists.
//!
//! A file that cannot be read is an error: skipping it would start normally with the filter gone. A
//! file that fails partway applies none of its rules, since a half-loaded filter is worse than
//! none.

mod file;
mod list;
mod place;
mod rpz;
mod rule;
#[cfg(test)]
mod testing;

pub(crate) use list::ListSet;
pub use list::ParsedList;
pub(crate) use place::{Kind, Slot};
pub use rpz::parse_rpz_text;
pub use rule::validate_rule;

use std::path::Path;

use onetdns_core::BlockResponse;

use crate::engine::{BlockEngine, EngineParts};
use list::{combine, load_list};
use place::{apply_badfilter, Accum};
use rule::parse_line;

pub fn load_parts(
    blocklists: &[impl AsRef<Path>],
    allowlists: &[impl AsRef<Path>],
    extra_block: &[&str],
    extra_allow: &[&str],
) -> std::io::Result<EngineParts> {
    load_parts_with_subscriptions(blocklists, allowlists, &[], extra_block, extra_allow)
}

pub enum SubscriptionRules<'a> {
    File(&'a Path),
    /// In memory, when no cache directory is used.
    Lines(&'a [String]),
}

/// One subscribed blocklist. Its name is registered as the source of its rules, which is how the
/// query log shows which list blocked a name; the rule text itself is not kept.
pub struct SubscriptionSource<'a> {
    pub name: &'a str,
    pub rules: SubscriptionRules<'a>,
}

pub fn load_parts_with_subscriptions(
    blocklists: &[impl AsRef<Path>],
    allowlists: &[impl AsRef<Path>],
    subscriptions: &[SubscriptionSource<'_>],
    extra_block: &[&str],
    extra_allow: &[&str],
) -> std::io::Result<EngineParts> {
    load_parts_with_store(
        blocklists,
        allowlists,
        subscriptions,
        extra_block,
        extra_allow,
        None,
        &|| false,
        |_| Ok(()),
    )
}

/// Like [`load_parts_with_subscriptions`], but a list file whose rules `store` already holds is
/// not parsed again. `tail` then adds rules after every list and user rule, where `$badfilter`
/// does not reach them; the domain sets it sees hold only the user rules. The domain sets come
/// back frozen. `stop` is asked before each list and each set is built; once it answers true the
/// build fails with [`std::io::ErrorKind::Interrupted`].
#[allow(clippy::too_many_arguments)]
pub fn load_parts_with_store(
    blocklists: &[impl AsRef<Path>],
    allowlists: &[impl AsRef<Path>],
    subscriptions: &[SubscriptionSource<'_>],
    extra_block: &[&str],
    extra_allow: &[&str],
    mut store: Option<&mut dyn ParsedListStore>,
    stop: &dyn Fn() -> bool,
    tail: impl FnOnce(&mut EngineParts) -> std::io::Result<()>,
) -> std::io::Result<EngineParts> {
    let mut lists = Vec::new();
    for path in blocklists {
        checkpoint(stop)?;
        let path = path.as_ref();
        let rules = SubscriptionRules::File(path);
        let list = load_list(&rules, false, "blocklist", &mut store)?;
        lists.push((path.display().to_string(), false, list));
    }
    for path in allowlists {
        checkpoint(stop)?;
        let path = path.as_ref();
        let rules = SubscriptionRules::File(path);
        let list = load_list(&rules, true, "allowlist", &mut store)?;
        lists.push((path.display().to_string(), true, list));
    }
    for subscription in subscriptions {
        checkpoint(stop)?;
        let list = load_list(
            &subscription.rules,
            false,
            "subscription blocklist cache",
            &mut store,
        )?;
        lists.push((subscription.name.to_string(), false, list));
    }
    combine(lists, extra_block, extra_allow, stop, tail)
}

fn checkpoint(stop: &dyn Fn() -> bool) -> std::io::Result<()> {
    if stop() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "The filter build was stopped",
        ));
    }
    Ok(())
}

/// Keeps parsed lists between builds. `rules` digests a list's trimmed rule lines and whether they
/// were read as allow rules, so comment-only changes keep the same entry.
pub trait ParsedListStore {
    fn load(&mut self, rules: &[u8; 32]) -> Option<ParsedList>;

    /// A list that is not kept is parsed again next time.
    fn save(&mut self, rules: &[u8; 32], list: &ParsedList);
}

pub fn load_lists(
    blocklists: &[impl AsRef<Path>],
    allowlists: &[impl AsRef<Path>],
    default_block: BlockResponse,
) -> std::io::Result<BlockEngine> {
    load_lists_with(blocklists, allowlists, &[], &[], default_block)
}

pub fn load_lists_with(
    blocklists: &[impl AsRef<Path>],
    allowlists: &[impl AsRef<Path>],
    extra_block: &[&str],
    extra_allow: &[&str],
    default_block: BlockResponse,
) -> std::io::Result<BlockEngine> {
    let parts = load_parts(blocklists, allowlists, extra_block, extra_allow)?;
    Ok(BlockEngine::new(parts, default_block))
}

/// For tests and validation.
pub fn build_from_str(
    block_text: &str,
    allow_text: &str,
    default_block: BlockResponse,
) -> BlockEngine {
    let mut acc = Accum::new();
    for line in block_text.lines() {
        parse_line(line, &mut acc, false);
    }
    for line in allow_text.lines() {
        parse_line(line, &mut acc, true);
    }
    apply_badfilter(&mut acc);
    BlockEngine::new(acc.parts, default_block)
}

/// Keeps each source's name.
pub fn build_from_named(
    sources: &[(String, String)],
    extra_allow: &str,
    default_block: BlockResponse,
) -> BlockEngine {
    let mut acc = Accum::new();
    for (name, text) in sources {
        acc.register_source(name.clone());
        for line in text.lines() {
            parse_line(line, &mut acc, false);
        }
    }
    acc.cur_source = crate::engine::NO_SOURCE;
    for line in extra_allow.lines() {
        parse_line(line, &mut acc, true);
    }
    apply_badfilter(&mut acc);
    BlockEngine::new(acc.parts, default_block)
}

#[cfg(test)]
mod tests {
    use super::*;
    use onetdns_core::{ClientInfo, FilterEngine, Transport};
    use onetdns_proto::{Name, RecordType};

    #[test]
    /// Needed to show which list blocked a name.
    fn per_list_source_tracking() {
        let eng = build_from_named(
            &[
                ("listA".to_string(), "||ads.example.com^\n".to_string()),
                (
                    "listB".to_string(),
                    "||tracker.net^\n||beacon.io^\n".to_string(),
                ),
            ],
            "",
            BlockResponse::NxDomain,
        )
        .with_hit_tracking(true);

        for _ in 0..2 {
            eng.verdict(
                &Name::from_str("x.ads.example.com.").unwrap(),
                RecordType::A,
                &ClientInfo {
                    source_ip: "127.0.0.1".parse().unwrap(),
                    client_id: None,
                    transport: Transport::Do53Udp,
                    authenticated: false,
                },
            );
        }

        let stats = eng.source_stats();
        let a = stats.iter().find(|s| s.source == "listA").unwrap();
        assert_eq!(a.rules, 1);
        assert_eq!(a.hits, 2);
        let b = stats.iter().find(|s| s.source == "listB").unwrap();
        assert_eq!(b.rules, 2);
        assert_eq!(b.hits, 0);
    }

    #[test]
    /// Whether read from a cache file or from lines in memory; extra rules outside any list have no
    /// source. Otherwise the query log would name the wrong list.
    fn subscription_rules_keep_their_list_as_source() {
        let path =
            std::env::temp_dir().join(format!("onetdns-filter-extra-{}.list", std::process::id()));
        std::fs::write(&path, "# cache header\n||disk.example^\n").unwrap();
        let lines = vec!["||memory.example^".to_string()];
        let parts = load_parts_with_subscriptions(
            &[] as &[std::path::PathBuf],
            &[] as &[std::path::PathBuf],
            &[
                SubscriptionSource {
                    name: "https://lists.example/disk.txt",
                    rules: SubscriptionRules::File(&path),
                },
                SubscriptionSource {
                    name: "https://lists.example/memory.txt",
                    rules: SubscriptionRules::Lines(&lines),
                },
            ],
            &["||inline.example^"],
            &[],
        )
        .unwrap();
        let _ = std::fs::remove_file(&path);

        let source_name = |key: &str| {
            parts
                .block
                .source_of(key)
                .and_then(|id| parts.sources.get(id as usize))
                .cloned()
        };
        assert_eq!(
            source_name("deep.disk.example").as_deref(),
            Some("https://lists.example/disk.txt")
        );
        assert_eq!(
            source_name("memory.example").as_deref(),
            Some("https://lists.example/memory.txt")
        );
        assert_eq!(source_name("inline.example"), None);
    }

    #[test]
    fn load_report_aggregates_applied_and_skipped() {
        let text = "\
# comment ignored
||good.example.com^
||typed.example.com^$dnstype=A
||unsup.example.com^$app=org.example
||stealthy.example.com^$stealth
/valid.*pat/
/unclosed
||rw.example.com^$dnsrewrite=1.2.3.4
$dnsrewrite=NXDOMAIN
";
        let eng = build_from_str(text, "", BlockResponse::NxDomain);
        let r = eng.load_report();
        assert_eq!(r.rules_total, 8, "비주석 규칙 8줄");
        assert_eq!(r.rules_skipped, 4);
        assert_eq!(r.rules_applied(), 4);
        assert_eq!(r.invalid_regex, 1, "닫는 슬래시 없는 정규식");
        assert_eq!(r.invalid_pattern, 1, "빈 도메인 dnsrewrite");
        assert_eq!(r.unsupported_modifier.get("app"), Some(&1));
        assert_eq!(r.unsupported_modifier.get("stealth"), Some(&1));

        let j = r.to_json();
        assert!(j.contains("\"rules_total\":8"));
        assert!(j.contains("\"rules_applied\":4"));
        assert!(j.contains("\"app\":1"));
    }
}
