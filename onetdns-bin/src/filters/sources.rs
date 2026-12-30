//! Downloaded lists, the subscribed blocklists and the RPZ feeds: the copy of each on disk, which
//! one job at a time may replace, and when it is fetched again.

mod copy;

use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{BufReader, Read, Seek};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use onetdns_config::Config;
use onetdns_core::fs::unnamed_copy;
use onetdns_core::signal::Signal;
use onetdns_core::{memory, unix_now, MutexExt, SnapshotCell, Uptime};
use onetdns_filter::max_list_bytes;
use onetdns_filter::presets::{PARENTAL_LISTS, SAFE_BROWSING_LISTS};

use self::copy::{Header, Summary, Validators};
use super::builds::{BuildTurn, FilterBuilds};

pub(crate) const LIST_REFRESH_BUSY: &str = "A blocklist update is already running";

/// A list of tens of megabytes takes this long on a slow line.
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Kind {
    Blocklist,
    Rpz,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub(crate) struct Source {
    pub(crate) kind: Kind,
    pub(crate) url: String,
}

impl Source {
    pub(crate) fn blocklist(url: &str) -> Self {
        Self {
            kind: Kind::Blocklist,
            url: url.to_string(),
        }
    }

    fn url_line(&self) -> String {
        let name = match self.kind {
            Kind::Blocklist => "url",
            Kind::Rpz => "rpz-url",
        };
        format!("# onetdns-{name}:{}", self.url)
    }

    fn file_name(&self) -> String {
        // FNV-1a
        let hash = self.url.bytes().fold(0xcbf29ce484222325u64, |hash, byte| {
            (hash ^ u64::from(byte)).wrapping_mul(0x100000001b3)
        });
        let extension = match self.kind {
            Kind::Blocklist => "list",
            Kind::Rpz => "rpz",
        };
        format!("{hash:016x}.{extension}")
    }
}

/// The lists that a switch turns on, with the name of that setting.
pub(crate) fn presets(cfg: &Config) -> Vec<(&'static str, &'static str)> {
    let mut lists = Vec::new();
    if cfg.safe_browsing {
        lists.extend(
            SAFE_BROWSING_LISTS
                .iter()
                .map(|url| (*url, "safe_browsing")),
        );
    }
    if cfg.parental_control {
        lists.extend(PARENTAL_LISTS.iter().map(|url| (*url, "parental_control")));
    }
    lists
}

/// Every list whose rules apply, once each: enabled subscriptions, presets, then RPZ feeds.
pub(crate) fn active(cfg: &Config) -> Vec<Source> {
    let disabled: HashSet<&str> = cfg
        .disabled_blocklist_urls
        .iter()
        .map(String::as_str)
        .collect();
    let enabled = cfg
        .blocklist_urls
        .iter()
        .map(String::as_str)
        .filter(|url| !disabled.contains(url));
    let presets = presets(cfg);
    let blocklists = enabled.chain(presets.iter().map(|(url, _)| *url));
    let feeds = cfg.rpz_urls.iter().map(String::as_str);
    let mut seen = HashSet::new();
    blocklists
        .map(|url| (Kind::Blocklist, url))
        .chain(feeds.map(|url| (Kind::Rpz, url)))
        .filter(|source| seen.insert(*source))
        .map(|(kind, url)| Source {
            kind,
            url: url.to_string(),
        })
        .collect()
}

/// Every list whose copy is kept: also the ones turned off, so that turning one on again does not
/// wait for a download.
fn configured(cfg: &Config) -> HashSet<(Kind, &str)> {
    let blocklists = cfg
        .blocklist_urls
        .iter()
        .map(String::as_str)
        .chain(SAFE_BROWSING_LISTS.iter().copied())
        .chain(PARENTAL_LISTS.iter().copied());
    let feeds = cfg.rpz_urls.iter().map(String::as_str);
    blocklists
        .map(|url| (Kind::Blocklist, url))
        .chain(feeds.map(|url| (Kind::Rpz, url)))
        .collect()
}

/// Something that failed every time since it last worked.
#[derive(Debug, Clone)]
pub(super) struct Failure {
    error: String,
    first: Uptime,
    last: Uptime,
}

impl Failure {
    pub(super) fn after(previous: Option<Failure>, error: String) -> Self {
        let last = Uptime::now();
        Self {
            error,
            first: previous.map_or(last, |previous| previous.first),
            last,
        }
    }

    /// Whether it is tried again at `now`. It waits as long as it has been failing, which doubles
    /// each wait, and never longer than `period`.
    pub(super) fn retry_due(&self, now: Uptime, period: Option<Duration>) -> bool {
        let waited = now.saturating_duration_since(self.last);
        waited >= self.last.saturating_duration_since(self.first)
            || period.is_some_and(|period| waited >= period)
    }
}

/// What the copy on disk holds.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Saved {
    /// Empty when the list names none.
    pub(crate) title: String,
    pub(crate) rules: usize,
    pub(crate) updated_unix: u64,
}

/// A list as the management API shows it.
#[derive(Debug, Default, Clone)]
pub(crate) struct Status {
    /// `None` without a usable copy; the list's rules do not apply then.
    pub(crate) saved: Option<Saved>,
    pub(crate) left_out: Option<String>,
    /// Why the last download failed.
    pub(crate) error: Option<String>,
}

impl Status {
    pub(crate) fn applied_rules(&self) -> usize {
        let applied = self.saved.as_ref().filter(|_| self.left_out.is_none());
        applied.map_or(0, |saved| saved.rules)
    }
}

#[derive(Debug, Default)]
struct Entry {
    saved: Option<Saved>,
    left_out: Option<String>,
    failure: Option<Failure>,
    claimed: bool,
}

impl Entry {
    fn due(&self, period: Option<Duration>) -> bool {
        match &self.failure {
            Some(failure) => failure.retry_due(Uptime::now(), period),
            None => self.saved.is_none(),
        }
    }

    /// A fetch time from a clock that was ahead counts as outdated too.
    fn outdated(&self, period: Duration) -> bool {
        self.failure.is_none()
            && self
                .saved
                .as_ref()
                .is_some_and(|saved| unix_now().abs_diff(saved.updated_unix) >= period.as_secs())
    }
}

/// A list with a usable copy, for a build to read.
pub(super) struct ListCopy {
    pub(super) source: Source,
    pub(super) path: PathBuf,
}

impl ListCopy {
    /// The list without its header.
    pub(super) fn open(&self) -> std::io::Result<BufReader<File>> {
        copy::open(&self.path, &self.source.url_line()).map(|(_, list)| list)
    }
}

pub(crate) struct SourceStore {
    /// `None` without a config file, which is the only place lists come from.
    dir: Option<PathBuf>,
    resolver: onetdns_http::HostResolver,
    room: usize,
    entries: Mutex<HashMap<Source, Entry>>,
}

impl SourceStore {
    pub(super) fn new(dir: Option<PathBuf>, resolver: onetdns_http::HostResolver) -> Arc<Self> {
        Arc::new(Self {
            dir,
            resolver,
            room: memory::configured(),
            entries: Mutex::default(),
        })
    }

    pub(super) fn room(&self) -> usize {
        self.room
    }

    pub(super) fn dir(&self) -> Option<&Path> {
        self.dir.as_deref()
    }

    pub(super) fn resolver(&self) -> &onetdns_http::HostResolver {
        &self.resolver
    }

    /// Looks at the copies of lists not seen before. A list without a usable one is fetched at the
    /// next look for due lists.
    pub(crate) fn adopt(&self, sources: &[Source]) {
        let mut entries = self.entries.lock_recover();
        for source in sources {
            if !entries.contains_key(source) {
                let entry = Entry {
                    saved: self.inspect(source),
                    ..Entry::default()
                };
                entries.insert(source.clone(), entry);
            }
        }
    }

    fn inspect(&self, source: &Source) -> Option<Saved> {
        let path = self.dir.as_ref()?.join(source.file_name());
        let opened = copy::open(&path, &source.url_line());
        if matches!(&opened, Err(error) if error.kind() == std::io::ErrorKind::NotFound) {
            return None;
        }
        let read = opened
            .map_err(|error| error.to_string())
            .and_then(|(header, list)| Ok((header, copy::summarize(source.kind, list)?)));
        match read {
            Ok((header, summary)) => Some(Saved {
                title: summary.title,
                rules: summary.rules,
                updated_unix: header.updated_unix,
            }),
            Err(error) => {
                onetdns_core::warn!(
                    event = "filter.list_copy_unusable",
                    url = %source.url,
                    path = %path.display(),
                    %error,
                    "The saved copy of a filter list is unusable; fetching the list again"
                );
                None
            }
        }
    }

    /// The copies of `sources` a build reads, without the lists that have none. A copy that is gone
    /// since it was looked at is fetched again.
    pub(super) fn copies(&self, sources: Vec<Source>) -> Vec<ListCopy> {
        self.adopt(&sources);
        let Some(dir) = &self.dir else {
            return Vec::new();
        };
        let mut entries = self.entries.lock_recover();
        sources
            .into_iter()
            .filter_map(|source| {
                let entry = entries.get_mut(&source)?;
                entry.saved.as_ref()?;
                let list = ListCopy {
                    path: dir.join(source.file_name()),
                    source,
                };
                if let Err(error) = list.open() {
                    onetdns_core::warn!(
                        event = "filter.list_copy_unusable",
                        url = %list.source.url,
                        path = %list.path.display(),
                        %error,
                        "The saved copy of a filter list is unusable; fetching the list again"
                    );
                    entry.saved = None;
                    return None;
                }
                Some(list)
            })
            .collect()
    }

    pub(super) fn leave_out(&self, lists: Vec<(Source, String)>) {
        let mut entries = self.entries.lock_recover();
        for entry in entries.values_mut() {
            entry.left_out = None;
        }
        for (source, error) in lists {
            onetdns_core::warn!(
                event = "filter.list_left_out",
                url = %source.url,
                %error,
                "A filter list does not fit in memory; its rules do not apply"
            );
            entries.entry(source).or_default().left_out = Some(error);
        }
    }

    pub(crate) fn status(&self, source: &Source) -> Status {
        let entries = self.entries.lock_recover();
        entries
            .get(source)
            .map_or_else(Status::default, |entry| Status {
                saved: entry.saved.clone(),
                left_out: entry.left_out.clone(),
                error: entry.failure.as_ref().map(|failure| failure.error.clone()),
            })
    }

    /// The right to fetch `source`; `None` while another job has it.
    pub(crate) fn claim(self: &Arc<Self>, source: &Source) -> Option<Claim> {
        let mut entries = self.entries.lock_recover();
        let entry = entries.entry(source.clone()).or_default();
        (!std::mem::replace(&mut entry.claimed, true)).then(|| Claim {
            store: self.clone(),
            source: source.clone(),
        })
    }

    /// The lists of `sources` to fetch now. Once one copy is as old as `period` all of them are, so
    /// that one build takes the changes of a period.
    pub(super) fn due(&self, sources: &[Source], period: Option<Duration>) -> Vec<Source> {
        let entries = self.entries.lock_recover();
        let all = period.is_some_and(|period| {
            sources
                .iter()
                .filter_map(|source| entries.get(source))
                .any(|entry| entry.outdated(period))
        });
        sources
            .iter()
            .filter(|source| all || entries.get(source).is_none_or(|entry| entry.due(period)))
            .cloned()
            .collect()
    }

    /// Deletes the copies of the lists that left the config. A claimed list stays: one being added
    /// has its copy before the config names it.
    pub(super) fn drop_unconfigured(&self, builds: &FilterBuilds, cfg: &SnapshotCell<Config>) {
        let _turn = builds.idle_turn();
        let cfg = cfg.load();
        let configured = configured(&cfg);
        self.entries.lock_recover().retain(|source, entry| {
            let keep = entry.claimed || configured.contains(&(source.kind, source.url.as_str()));
            if let Some(dir) = self.dir.as_ref().filter(|_| !keep) {
                // A copy left behind is only read if the config names its list again.
                let _ = std::fs::remove_file(dir.join(source.file_name()));
            }
            keep
        });
    }
}

/// A downloaded list that is not saved yet.
enum Download {
    /// On disk, since a list may be larger than memory.
    New {
        list: File,
        summary: Summary,
        validators: Validators,
    },
    /// The copy that `sent` came from is still current.
    Unchanged {
        sent: Validators,
        validators: Validators,
    },
}

/// The right to fetch one list, which one job has at a time.
pub(crate) struct Claim {
    store: Arc<SourceStore>,
    source: Source,
}

impl Claim {
    /// Downloads the list without saving it, or learns that its copy is still current.
    fn fetch(&self, stop: &Arc<Signal>) -> Result<Download, String> {
        let sent = self.validators();
        let response = sent
            .apply(onetdns_http::get(&self.source.url, Some(DOWNLOAD_TIMEOUT)))
            .resolver(self.store.resolver.clone())
            .deny_private_targets()
            .stop_on(stop.clone())
            .call()
            .map_err(|error| format!("Could not download the list: {error}"))?;
        self.receive(sent, response)
    }

    /// Takes the answer to a request that sent the validators `sent`.
    fn receive(&self, sent: Validators, response: onetdns_http::Resp) -> Result<Download, String> {
        // Only a request that described a copy can be told that nothing changed.
        if response.status == 304 && !sent.is_empty() {
            return Ok(Download::Unchanged {
                validators: sent.refreshed(&response),
                sent,
            });
        }
        if !(200..300).contains(&response.status) {
            return Err(format!(
                "The list server answered with HTTP status {}",
                response.status
            ));
        }
        let failed = |error: std::io::Error| format!("Could not download the list: {error}");
        let validators = Validators::from_response(&response);
        let dir = self.dir()?;
        // A longer list is cut where `summarize` still refuses it.
        let mut list = std::fs::create_dir_all(dir)
            .and_then(|()| unnamed_copy(dir, response.body.take(max_list_bytes() + 1)))
            .map_err(failed)?;
        let summary = copy::summarize(self.source.kind, BufReader::new(&list))?;
        list.rewind().map_err(failed)?;
        Ok(Download::New {
            list,
            summary,
            validators,
        })
    }

    fn dir(&self) -> Result<&Path, String> {
        self.store
            .dir()
            .ok_or_else(|| "Lists cannot be saved without a configuration file path".to_string())
    }

    /// Those of the copy. Without a usable copy a 304 would leave nothing to use, so none are sent.
    fn validators(&self) -> Validators {
        let usable = self.store.status(&self.source).saved.is_some();
        self.store
            .dir()
            .filter(|_| usable)
            .map(|dir| dir.join(self.source.file_name()))
            .and_then(|path| copy::open(&path, &self.source.url_line()).ok())
            .map(|(header, _)| header.validators)
            .unwrap_or_default()
    }

    /// Saves `download`, while no build reads the copy it replaces. True when the rules may have
    /// changed.
    fn commit(&self, _turn: &BuildTurn<'_>, download: Download) -> Result<bool, String> {
        let failed = |error: std::io::Error| format!("Could not save the list: {error}");
        let path = self.dir()?.join(self.source.file_name());
        let url_line = self.source.url_line();
        let updated_unix = unix_now();
        let most = max_list_bytes();
        let new = match download {
            Download::New {
                list,
                summary,
                validators,
            } => {
                let header = Header {
                    updated_unix,
                    validators,
                };
                copy::write(&path, &url_line, &header, list, most).map_err(failed)?;
                Some(summary)
            }
            Download::Unchanged { sent, validators } => {
                let (header, list) = copy::open(&path, &url_line).map_err(failed)?;
                if header.validators != sent {
                    return Err("The saved copy changed during the download".to_string());
                }
                let header = Header {
                    updated_unix,
                    validators,
                };
                copy::write(&path, &url_line, &header, list, most).map_err(failed)?;
                None
            }
        };
        let changed = new.is_some();
        let mut entries = self.store.entries.lock_recover();
        let entry = entries.entry(self.source.clone()).or_default();
        entry.failure = None;
        if let Some(summary) = new {
            entry.saved = Some(Saved {
                title: summary.title,
                rules: summary.rules,
                updated_unix,
            });
        } else if let Some(saved) = &mut entry.saved {
            saved.updated_unix = updated_unix;
        }
        Ok(changed)
    }

    /// Downloads and saves the list, or records why that failed. True when the rules may have
    /// changed.
    pub(crate) fn refresh(
        &self,
        builds: &FilterBuilds,
        stop: &Arc<Signal>,
    ) -> Result<bool, String> {
        let result = self
            .fetch(stop)
            .and_then(|download| self.commit(&builds.idle_turn(), download));
        match &result {
            Err(error) if !stop.is_raised() => self.fail(error),
            _ => {}
        }
        result
    }

    fn fail(&self, error: &str) {
        let mut entries = self.store.entries.lock_recover();
        let entry = entries.entry(self.source.clone()).or_default();
        entry.failure = Some(Failure::after(entry.failure.take(), error.to_string()));
        onetdns_core::warn!(
            event = "filter.list_refresh_failed",
            url = %self.source.url,
            %error,
            kept_rules = entry.saved.as_ref().map_or(0, |saved| saved.rules),
            "Could not update a filter list"
        );
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        if let Some(entry) = self.store.entries.lock_recover().get_mut(&self.source) {
            entry.claimed = false;
        }
    }
}

#[cfg(test)]
#[path = "../../tests/unit/filters/sources.rs"]
mod tests;
