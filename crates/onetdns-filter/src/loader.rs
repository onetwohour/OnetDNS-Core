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
#[path = "../tests/unit/loader/testing.rs"]
mod testing;

pub use file::{max_list_bytes, read_list};
pub(crate) use list::ListSet;
pub use list::ParsedList;
pub(crate) use place::{Kind, Slot};
pub use rpz::{parse_rpz_text, read_rpz_list};
pub use rule::validate_rule;

use std::path::Path;

use onetdns_core::{memory, BlockResponse};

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

/// One subscribed blocklist, read from its copy on disk. Its name is registered as the source of
/// its rules, which is how the query log shows which list blocked a name; the rule text itself is
/// not kept.
pub struct SubscriptionSource<'a> {
    pub name: &'a str,
    pub path: &'a Path,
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
        memory::configured(),
        extra_block,
        extra_allow,
        None,
        &|| false,
        |_| Ok(()),
    )
}

#[derive(Debug)]
pub struct NoRoom {
    /// The largest subscription. `None` when the files alone do not fit.
    pub subscription: Option<usize>,
    room: usize,
}

impl NoRoom {
    pub fn of(error: &std::io::Error) -> Option<&Self> {
        error.get_ref()?.downcast_ref()
    }
}

impl std::fmt::Display for NoRoom {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "Not enough memory is left for filter lists, which may take {} MiB together",
            self.room >> 20
        )
    }
}

impl std::error::Error for NoRoom {}

/// `tail` adds rules after every list, where `$badfilter` does not reach them.
#[allow(clippy::too_many_arguments)]
pub fn load_parts_with_store(
    blocklists: &[impl AsRef<Path>],
    allowlists: &[impl AsRef<Path>],
    subscriptions: &[SubscriptionSource<'_>],
    room: usize,
    extra_block: &[&str],
    extra_allow: &[&str],
    mut store: Option<&mut dyn ParsedListStore>,
    stop: &dyn Fn() -> bool,
    tail: impl FnOnce(&mut EngineParts) -> std::io::Result<()>,
) -> std::io::Result<EngineParts> {
    let mut lists = Vec::new();
    let mut left = room;
    let no_room = |subscription| {
        let error = NoRoom { subscription, room };
        std::io::Error::new(std::io::ErrorKind::OutOfMemory, error)
    };
    let blocklists = blocklists.iter().map(|path| (path.as_ref(), false));
    let allowlists = allowlists.iter().map(|path| (path.as_ref(), true));
    for (path, allow) in blocklists.chain(allowlists) {
        checkpoint(stop)?;
        let label = if allow { "allowlist" } else { "blocklist" };
        let list = load_list(path, allow, label, left, &mut store)?.ok_or_else(|| no_room(None))?;
        left = left.saturating_sub(list.held());
        lists.push((path.display().to_string(), allow, list));
    }
    let mut most = None;
    for (at, subscription) in subscriptions.iter().enumerate() {
        checkpoint(stop)?;
        let label = "subscription blocklist cache";
        let Some(list) = load_list(subscription.path, false, label, left, &mut store)? else {
            let larger = most.filter(|&(held, _)| held > left);
            return Err(no_room(Some(larger.map_or(at, |(_, at)| at))));
        };
        let held = list.held();
        left = left.saturating_sub(held);
        most = most.max(Some((held, at)));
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
#[path = "../tests/unit/loader.rs"]
mod tests;
