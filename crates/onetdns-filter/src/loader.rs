//! A list that cannot be read is an error: half a filter is worse than none.

mod file;
mod list;
mod place;
mod rpz;
mod rule;
#[cfg(test)]
#[path = "../tests/unit/loader/testing.rs"]
mod testing;

pub use file::{check_rpz_file, max_list_bytes, read_list};
pub(crate) use list::ListSet;
pub use list::ParsedList;
pub(crate) use place::Kind;
pub use rpz::parse_rpz_text;
pub(crate) use rpz::RpzZones;
pub use rule::validate_rule;

use std::io;
use std::path::{Path, PathBuf};

use onetdns_core::BlockResponse;

use crate::engine::{BlockEngine, EngineParts};
use file::unreadable;
use list::{combine, load_list};
use place::Accum;
use rule::parse_line;

#[derive(Default)]
pub struct FilterSources<'a> {
    pub blocklists: &'a [PathBuf],
    pub allowlists: &'a [PathBuf],
    pub rpz_files: &'a [PathBuf],
    pub subscriptions: &'a [Subscription<'a>],
    pub block_rules: &'a [&'a str],
    pub allow_rules: &'a [&'a str],
}

pub struct Subscription<'a> {
    pub name: &'a str,
    pub path: &'a Path,
    pub is_rpz: bool,
}

/// `rules` leaves comments out, so a list that changed only its header keeps its entry.
pub trait ParsedListStore {
    fn load(&mut self, rules: &[u8; 32]) -> Option<ParsedList>;

    fn save(&mut self, rules: &[u8; 32], list: &ParsedList);
}

#[derive(Debug)]
pub struct LoadError {
    pub error: io::Error,
    /// The other lists may load without this one.
    pub subscription: Option<usize>,
}

impl From<io::Error> for LoadError {
    fn from(error: io::Error) -> Self {
        Self {
            error,
            subscription: None,
        }
    }
}

impl FilterSources<'_> {
    /// By its file: a list that did not fit was read only in part.
    fn largest_subscription(&self) -> Option<usize> {
        let file = |at: &usize| std::fs::metadata(self.subscriptions[*at].path);
        (0..self.subscriptions.len()).max_by_key(|at| file(at).map_or(0, |file| file.len()))
    }

    pub fn too_large(&self, room: usize) -> LoadError {
        LoadError {
            subscription: self.largest_subscription(),
            ..no_room(room)
        }
    }
}

fn no_room(room: usize) -> LoadError {
    let error = format!(
        "Not enough memory is left for filter lists, which may take {} MiB together",
        room >> 20
    );
    io::Error::new(io::ErrorKind::OutOfMemory, error).into()
}

pub fn load_parts(
    sources: &FilterSources<'_>,
    room: usize,
    mut store: Option<&mut dyn ParsedListStore>,
    stop: &dyn Fn() -> bool,
) -> Result<EngineParts, LoadError> {
    let one_too_many = || sources.too_large(room);
    let of_kind = |is_rpz| {
        let subscriptions = sources.subscriptions.iter().enumerate();
        subscriptions.filter(move |(_, subscription)| subscription.is_rpz == is_rpz)
    };
    let unusable = |at: Option<usize>, error: io::Error| LoadError {
        subscription: at.filter(|_| error.kind() == io::ErrorKind::InvalidData),
        error,
    };
    let mut lists = Vec::new();
    let mut left = room;
    let blocklists = sources.blocklists.iter().map(|path| (path, false));
    let allowlists = sources.allowlists.iter().map(|path| (path, true));
    for (path, allow) in blocklists.chain(allowlists) {
        checkpoint(stop)?;
        let label = if allow { "allowlist" } else { "blocklist" };
        let list = load_list(path, allow, label, left, &mut store)?;
        let list = list.ok_or_else(|| no_room(room))?;
        left = left.saturating_sub(list.held());
        lists.push((path.display().to_string(), allow, list));
    }
    for (at, Subscription { name, path, .. }) in of_kind(false) {
        checkpoint(stop)?;
        let label = "subscription blocklist cache";
        let list = load_list(path, false, label, left, &mut store);
        let list = list.map_err(|error| unusable(Some(at), error))?;
        let list = list.ok_or_else(one_too_many)?;
        left = left.saturating_sub(list.held());
        lists.push((name.to_string(), false, list));
    }
    let combined = combine(lists, sources.block_rules, sources.allow_rules, room, stop)?;
    let (mut parts, held) = combined.ok_or_else(one_too_many)?;

    let left = room.saturating_sub(held);
    let mut zones = RpzZones::default();
    let files = sources.rpz_files.iter();
    let files = files.map(|path| (None, &**path, "RPZ file"));
    let feeds = of_kind(true).map(|(at, feed)| (Some(at), feed.path, "subscription RPZ cache"));
    for (at, path, label) in files.chain(feeds) {
        checkpoint(stop)?;
        let fits = zones.read_file(path, left);
        let fits = fits.map_err(|error| unusable(at, unreadable(label, path)(error)))?;
        if !fits {
            return Err(one_too_many());
        }
    }
    checkpoint(stop)?;
    zones.build(&mut parts, left).ok_or_else(one_too_many)?;
    Ok(parts)
}

fn checkpoint(stop: &dyn Fn() -> bool) -> io::Result<()> {
    if stop() {
        return Err(io::Error::new(
            io::ErrorKind::Interrupted,
            "The filter build was stopped",
        ));
    }
    Ok(())
}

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
    BlockEngine::new(acc.into_parts(), default_block)
}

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
    BlockEngine::new(acc.into_parts(), default_block)
}

#[cfg(test)]
#[path = "../tests/unit/loader.rs"]
mod tests;
