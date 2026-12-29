//! Saves statistics so they survive a restart, and encodes the statistics a process hands to its
//! successor.
//!
//! Every value is named. A reader skips names it does not know and reads a missing one as zero or
//! empty, so a release adds counters, transports, top lists and history columns without changing
//! the format. Files read back are untrusted: a known value that is malformed discards the whole
//! file, because half-applied statistics are worse than none.

use std::collections::{HashMap, VecDeque};
use std::fmt::Write;
use std::path::{Path, PathBuf};

use onetdns_core::json::{self, Json};
use onetdns_core::Transport;

use onetdns_proto::Name;

use crate::metrics::{AnonymizePrefixes, ClientNet, MetricBucket, Metrics, TopCounters, Totals};
use crate::querylog::recent::RecentLog;
use crate::querylog::record::{Frame, RecordView};

/// Every counter of the statistics line besides `by_transport`, by its name.
const COUNTERS: [(&str, fn(&mut Totals) -> &mut u64); 17] = [
    ("total", |t| &mut t.total),
    ("resolved", |t| &mut t.resolved),
    ("blocked", |t| &mut t.blocked),
    ("rewritten", |t| &mut t.rewritten),
    ("denied", |t| &mut t.denied),
    ("refused", |t| &mut t.refused),
    ("throttled", |t| &mut t.throttled),
    ("servfail", |t| &mut t.servfail),
    ("latency_sum_us", |t| &mut t.latency_sum_us),
    ("latency_count", |t| &mut t.latency_count),
    ("cache_hits", |t| &mut t.cache_hits),
    ("cache_lookups", |t| &mut t.cache_lookups),
    ("dropped_log_events", |t| &mut t.dropped_log_events),
    ("dropped_stat_events", |t| &mut t.dropped_stat_events),
    ("dropped_stream_events", |t| &mut t.dropped_stream_events),
    ("dropped_store_events", |t| &mut t.dropped_store_events),
    ("persist_failures", |t| &mut t.persist_failures),
];

/// The columns of the graph history, each a list with a value per interval.
const INTERVAL_COLUMNS: [(&str, fn(&mut MetricBucket) -> &mut u64); 7] = [
    ("end", |b| &mut b.end_sec),
    ("queries", |b| &mut b.queries),
    ("blocked", |b| &mut b.blocked),
    ("latency_sum_us", |b| &mut b.latency_sum_us),
    ("latency_count", |b| &mut b.latency_count),
    ("cache_hits", |b| &mut b.cache_hits),
    ("cache_lookups", |b| &mut b.cache_lookups),
];

const U64_DIGITS: usize = u64::MAX.ilog10() as usize + 1;

/// The statistics line's mark of the handover whose successor wrote it.
const HANDOVER: &str = "handover";

/// The longest line `stats_json` writes, so that whatever was saved reads back. Query names make
/// it long: a name prints each wire byte as at most `\DDD`, and JSON escapes the backslash again.
const MAX_STATS_LINE: usize = {
    let entry = r#"["",""],"#.len() + U64_DIGITS;
    let name = entry + 5 * onetdns_proto::name::MAX_NAME_LEN;
    let client = entry + "ffff:ffff:ffff:ffff:ffff:ffff:ffff:fffe/127".len();
    let count = r#""":"","#.len() + U64_DIGITS;
    let mut bytes =
        r#"{"metrics":{"by_transport":{}},"top":{"domains":[],"blocked":[],"clients":[]}}"#.len()
            + crate::metrics::TOP_CAP * (2 * name + client);
    let mut index = 0;
    while index < COUNTERS.len() {
        bytes += count + COUNTERS[index].0.len();
        index += 1;
    }
    let mut index = 0;
    while index < Transport::COUNT {
        bytes += count + Transport::ALL[index].name().len();
        index += 1;
    }
    bytes + count + HANDOVER.len()
};

/// Only the owner can read the result, since the query log holds client addresses. Creates the
/// directory first, also private.
pub(crate) fn atomic_write(path: &Path, data: &[u8]) -> std::io::Result<()> {
    if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        create_dir_private(dir)?;
    }
    onetdns_core::fs::atomic_write_private(path, data)
}

#[cfg(unix)]
pub(crate) fn create_dir_private(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    std::fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

#[cfg(not(unix))]
/// Windows keeps the folder's ACL here; each file is created private instead.
pub(crate) fn create_dir_private(dir: &Path) -> std::io::Result<()> {
    std::fs::create_dir_all(dir)
}

pub(crate) fn save_stats(
    path: &Path,
    totals: Totals,
    top: &TopCounters,
    handover: Option<u64>,
) -> std::io::Result<()> {
    atomic_write(path, stats_json(totals, top, handover).as_bytes())
}

/// Whether `save_stats` could write `path`, leaving a file already there as it is.
pub(crate) fn check_writable(path: &Path) -> std::io::Result<()> {
    if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        create_dir_private(dir)?;
    }
    onetdns_core::fs::check_replaceable(path)
}

/// One line in the statistics file format, marked with `handover` when a successor writes a file
/// handed to it unread ([`UnreadStats`]).
pub(crate) fn stats_json(mut totals: Totals, top: &TopCounters, handover: Option<u64>) -> String {
    let mut s = String::with_capacity(4096);
    s.push_str("{\"metrics\":{");
    for (name, counter) in COUNTERS {
        write_count(&mut s, name, *counter(&mut totals));
        s.push(',');
    }
    s.push_str("\"by_transport\":{");
    for (i, transport) in Transport::ALL.into_iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        let count = totals.by_transport[transport.index()];
        write_count(&mut s, transport.name(), count);
    }
    s.push_str("}},\"top\":{");
    write_pairs(&mut s, "domains", &top.domains);
    s.push(',');
    write_pairs(&mut s, "blocked", &top.blocked);
    s.push(',');
    write_pairs(&mut s, "clients", &top.clients);
    s.push('}');
    if let Some(handover) = handover {
        s.push(',');
        write_count(&mut s, HANDOVER, handover);
    }
    s.push('}');
    s
}

/// A count is a decimal string: a JSON number cannot hold every u64 exactly.
fn write_count(s: &mut String, name: &str, count: u64) {
    let _ = write!(s, "{}:\"{count}\"", json::escape(name));
}

fn write_pairs<K: std::fmt::Display>(s: &mut String, key: &str, map: &HashMap<K, u64>) {
    s.push_str(&json::escape(key));
    s.push_str(":[");
    for (i, (k, v)) in map.iter().enumerate() {
        if i > 0 {
            s.push(',');
        }
        s.push('[');
        s.push_str(&json::escape(&k.to_string()));
        s.push(',');
        s.push_str(&json::escape(&v.to_string()));
        s.push(']');
    }
    s.push(']');
}

/// Reads saved statistics and applies them, the clients masked by `masked`. Nothing is applied
/// until the whole file parses. Fails as `read_stats` does.
pub(crate) fn load_stats(
    path: &Path,
    m: &Metrics,
    top: &mut TopCounters,
    masked: Option<AnonymizePrefixes>,
) -> std::io::Result<()> {
    if let Some(saved) = read_stats(path)? {
        saved.add_to(m, top, masked);
    }
    Ok(())
}

/// The saved statistics, if the whole file parses. Top lists come back whole; adding them to the
/// live ones trims them to the cap. Fails, without saying so, when the file is there but cannot be
/// read, so that what it holds is not written over.
pub(crate) fn read_stats(path: &Path) -> std::io::Result<Option<SavedStats>> {
    let file = match std::fs::File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    let bytes = match onetdns_core::fs::read_limited(file, MAX_STATS_LINE as u64) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::FileTooLarge => {
            onetdns_core::warn!(
                event = "stats.restore_too_large",
                path = %path.display(),
                limit = MAX_STATS_LINE,
                "Existing statistics file exceeds the size limit; not restoring it"
            );
            return Ok(None);
        }
        Err(error) => return Err(error),
    };
    let text = match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(error) => {
            onetdns_core::warn!(
                event = "stats.restore_invalid_utf8",
                path = %path.display(),
                %error,
                "Existing statistics file is not valid text; not restoring it"
            );
            return Ok(None);
        }
    };
    let j = match json::parse_with_limit(&text, MAX_STATS_LINE) {
        Ok(j) => j,
        Err(error) => {
            onetdns_core::warn!(
                event = "stats.restore_invalid_json",
                path = %path.display(),
                %error,
                "Existing statistics file is not valid JSON; not restoring it"
            );
            return Ok(None);
        }
    };
    match parse_stats(&j) {
        Ok(restored) => Ok(Some(restored)),
        Err(reason) => {
            onetdns_core::warn!(
                event = "stats.restore_invalid_value",
                path = %path.display(),
                reason,
                "Existing statistics file has invalid values; skipping the whole restore"
            );
            Ok(None)
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
/// Statistics as a file holds them. Those read from one are fully validated; only this form is
/// applied.
pub(crate) struct SavedStats {
    pub(crate) totals: Totals,
    pub(crate) domains: HashMap<Name, u64>,
    pub(crate) blocked: HashMap<Name, u64>,
    pub(crate) clients: HashMap<ClientNet, u64>,
    /// The handover whose successor wrote the file, when it was handed over unread.
    pub(crate) handover: Option<u64>,
}

impl SavedStats {
    /// What `save_stats` writes of `totals` and `top`.
    pub(crate) fn of(totals: Totals, top: &TopCounters) -> Self {
        SavedStats {
            totals,
            domains: top.domains.clone(),
            blocked: top.blocked.clone(),
            clients: top.clients.clone(),
            handover: None,
        }
    }

    /// What these hold beyond `base`. A count below the one in `base` adds nothing.
    pub(crate) fn since(self, base: &SavedStats) -> SavedStats {
        SavedStats {
            totals: self.totals.since(base.totals),
            domains: gained(self.domains, &base.domains),
            blocked: gained(self.blocked, &base.blocked),
            clients: gained(self.clients, &base.clients),
            handover: self.handover,
        }
    }

    /// Adds these to the live counts, the clients masked by `masked`.
    pub(crate) fn add_to(
        self,
        m: &Metrics,
        top: &mut TopCounters,
        masked: Option<AnonymizePrefixes>,
    ) {
        m.carry(self.totals);
        top.add_counts(self.domains, self.blocked, self.clients, masked);
    }
}

fn gained<K: Eq + std::hash::Hash>(
    counts: HashMap<K, u64>,
    base: &HashMap<K, u64>,
) -> HashMap<K, u64> {
    counts
        .into_iter()
        .filter_map(|(key, count)| {
            let gained = count.saturating_sub(base.get(&key).copied().unwrap_or(0));
            (gained > 0).then_some((key, gained))
        })
        .collect()
}

/// What a running process hands to the one replacing it: totals and top lists, the query log no
/// store holds, and the graph history.
pub(crate) struct CarriedStats {
    pub(crate) saved: SavedStats,
    /// Its next ID is the one the next logged query gets.
    pub(crate) recent: RecentLog,
    pub(crate) seconds: Vec<MetricBucket>,
    pub(crate) minutes: Vec<MetricBucket>,
    pub(crate) unread: Option<UnreadStats>,
}

/// A stats file the process handing over could not read, so `saved` may not hold its counts. The
/// successor reads it before writing it, and marks each save with `handover`: the process taking
/// the file back after a cancelled handoff then knows the file holds what it handed over.
pub(crate) struct UnreadStats {
    pub(crate) path: PathBuf,
    pub(crate) handover: u64,
    /// An earlier process read the file, so whoever wrote it since started from what `saved`
    /// holds, as did a cancelled successor that saved under the mark. Otherwise a file without
    /// the mark is the one no process read.
    pub(crate) read: bool,
}

/// A header line with the next query log ID, the graph history and the stats file left unread, a
/// line in the statistics file format, then each record of `recent` as its ID and its bytes. When
/// the records do not fit in `max_bytes`, the oldest are left out.
pub(crate) fn encode_carried(
    stats_line: &str,
    unread: Option<&UnreadStats>,
    recent: Option<&RecentLog>,
    next_event_id: u64,
    seconds: &VecDeque<MetricBucket>,
    minutes: &VecDeque<MetricBucket>,
    max_bytes: usize,
) -> Vec<u8> {
    let mut s = String::new();
    s.push('{');
    write_count(&mut s, "next_event_id", next_event_id);
    if let Some(unread) = unread {
        let path = json::escape(&unread.path.to_string_lossy());
        let _ = write!(s, ",\"unread_stats\":{{\"path\":{path},");
        write_count(&mut s, HANDOVER, unread.handover);
        if unread.read {
            s.push_str(",\"read\":true");
        }
        s.push('}');
    }
    s.push_str(",\"seconds\":");
    write_intervals(&mut s, seconds);
    s.push_str(",\"minutes\":");
    write_intervals(&mut s, minutes);
    s.push_str("}\n");
    s.push_str(stats_line);
    s.push('\n');
    let mut out = s.into_bytes();
    if let Some(recent) = recent {
        let room = max_bytes.saturating_sub(out.len());
        write_records(&mut out, recent, room);
    }
    out
}

const ID_BYTES: usize = size_of::<u64>();

/// The newest records that fit in `room` bytes, oldest first.
fn write_records(out: &mut Vec<u8>, recent: &RecentLog, room: usize) {
    let size = |record: RecordView<'_>| ID_BYTES + record.bytes().len();
    let mut left: usize = recent.iter().map(|(_, record)| size(record)).sum();
    let older = recent
        .iter()
        .take_while(|(_, record)| {
            let over = left > room;
            left -= size(*record);
            over
        })
        .count();
    for (id, record) in recent.iter_from(older) {
        out.extend_from_slice(&id.to_le_bytes());
        out.extend_from_slice(record.bytes());
    }
}

/// Reads `write_records`: IDs ascend and stay below `next_id`, and every record has its length. A
/// record this version cannot show is left out.
fn read_records(mut bytes: &[u8], next_id: u64) -> Result<RecentLog, String> {
    let mut recent = RecentLog::default();
    let mut lowest = 0;
    while !bytes.is_empty() {
        let (id, rest) = bytes
            .split_first_chunk::<ID_BYTES>()
            .ok_or("query log: an ID is cut short")?;
        let id = u64::from_le_bytes(*id);
        let frame = Frame::parse(rest).ok_or("query log: a record is cut short")?;
        if id < lowest || id >= next_id {
            return Err("query log: IDs must ascend and stay below next_event_id".to_string());
        }
        if let Some(record) = frame.view() {
            recent.push(id, record.bytes(), 1);
        }
        lowest = id + 1;
        bytes = &rest[frame.bytes().len()..];
    }
    recent.advance_to(next_id);
    Ok(recent)
}

/// Each column lists its value for every interval, oldest first.
fn write_intervals(s: &mut String, intervals: &VecDeque<MetricBucket>) {
    s.push('{');
    for (index, (name, field)) in INTERVAL_COLUMNS.into_iter().enumerate() {
        if index > 0 {
            s.push(',');
        }
        let _ = write!(s, "{}:[", json::escape(name));
        for (i, mut interval) in intervals.iter().copied().enumerate() {
            if i > 0 {
                s.push(',');
            }
            let _ = write!(s, "\"{}\"", field(&mut interval));
        }
        s.push(']');
    }
    s.push('}');
}

/// Reads what `encode_carried` wrote, by the rules of the statistics file.
pub(crate) fn decode_carried(bytes: &[u8]) -> Result<CarriedStats, String> {
    let mut parts = bytes.splitn(3, |byte| *byte == b'\n');
    let (Some(header), Some(stats), Some(records)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(
            "The state must hold a header line, a statistics line and the query log".into(),
        );
    };
    let text = |line| std::str::from_utf8(line).map_err(|_| "The state is not valid text");
    // The graph history it holds is far shorter than the statistics line.
    let header = json::parse_with_limit(text(header)?, MAX_STATS_LINE)
        .map_err(|error| format!("header: {error}"))?;
    if !matches!(header, Json::Obj(_)) {
        return Err("header: must be an object".to_string());
    }
    let next_event_id =
        count(&header, "next_event_id").map_err(|reason| format!("next_event_id: {reason}"))?;
    let seconds = parse_intervals(&header, "seconds", crate::metrics::MAX_SECONDS)?;
    let minutes = parse_intervals(&header, "minutes", crate::metrics::MAX_MINUTES)?;
    let unread = parse_unread(&header).map_err(|reason| format!("unread_stats: {reason}"))?;

    let stats = json::parse_with_limit(text(stats)?, MAX_STATS_LINE)
        .map_err(|error| format!("statistics: {error}"))?;
    Ok(CarriedStats {
        saved: parse_stats(&stats)?,
        recent: read_records(records, next_event_id)?,
        seconds,
        minutes,
        unread,
    })
}

fn parse_unread(header: &Json) -> Result<Option<UnreadStats>, String> {
    let Some(unread) = object(header, "unread_stats")? else {
        return Ok(None);
    };
    let path = unread
        .get("path")
        .and_then(Json::as_str)
        .ok_or("path: must be a string")?;
    let handover = unread
        .get(HANDOVER)
        .ok_or_else(|| format!("{HANDOVER}: missing"))
        .and_then(exact_u64)?;
    let read = match unread.get("read") {
        None => false,
        Some(Json::Bool(read)) => *read,
        Some(_) => return Err("read: must be true or false".into()),
    };
    Ok(Some(UnreadStats {
        path: PathBuf::from(path),
        handover,
        read,
    }))
}

/// Reads `write_intervals`: every column as long as the others and ends ascending. Of a history
/// longer than `most` intervals, which a release keeping a longer range hands over, the newest
/// `most` remain.
fn parse_intervals(header: &Json, key: &str, most: usize) -> Result<Vec<MetricBucket>, String> {
    let Some(columns) = object(header, key)? else {
        return Ok(Vec::new());
    };
    let mut intervals = Vec::new();
    let mut length = None;
    for (name, field) in INTERVAL_COLUMNS {
        let Some(values) = columns.get(name) else {
            continue;
        };
        let values = values
            .as_array()
            .ok_or_else(|| format!("{key}.{name}: must be an array"))?;
        if *length.get_or_insert(values.len()) != values.len() {
            return Err(format!(
                "{key}.{name}: must hold a value for every interval"
            ));
        }
        let newest = &values[values.len().saturating_sub(most)..];
        intervals.resize(newest.len(), MetricBucket::default());
        for (interval, value) in intervals.iter_mut().zip(newest) {
            *field(interval) =
                exact_u64(value).map_err(|reason| format!("{key}.{name}: {reason}"))?;
        }
    }
    if intervals
        .windows(2)
        .any(|pair| pair[0].end_sec >= pair[1].end_sec)
    {
        return Err(format!("{key}: ends must ascend"));
    }
    Ok(intervals)
}

fn parse_stats(root: &Json) -> Result<SavedStats, String> {
    if !matches!(root, Json::Obj(_)) {
        return Err("Top-level value must be an object".to_string());
    }
    let mut out = SavedStats::default();
    if let Some(metrics) = object(root, "metrics")? {
        for (name, counter) in COUNTERS {
            *counter(&mut out.totals) =
                count(metrics, name).map_err(|reason| format!("metrics.{name}: {reason}"))?;
        }
        if let Some(by_transport) = object(metrics, "by_transport")? {
            for transport in Transport::ALL {
                let name = transport.name();
                out.totals.by_transport[transport.index()] = count(by_transport, name)
                    .map_err(|reason| format!("metrics.by_transport.{name}: {reason}"))?;
            }
        }
    }
    if let Some(top) = object(root, "top")? {
        // Use the live aggregation's key rule, or names differing only in case stay split and are
        // rewritten on every flush.
        let name = |n: &str| {
            Name::from_str(n)
                .ok()
                .map(|n| n.to_ascii_lower_name().into_owned())
        };
        out.domains = parse_pairs(top, "domains", name)?;
        out.blocked = parse_pairs(top, "blocked", name)?;
        out.clients = parse_pairs(top, "clients", |n| n.parse().ok())?;
    }
    out.handover = root
        .get(HANDOVER)
        .map(exact_u64)
        .transpose()
        .map_err(|reason| format!("{HANDOVER}: {reason}"))?;
    Ok(out)
}

/// The object under `key`, `None` when there is none.
fn object<'a>(parent: &'a Json, key: &str) -> Result<Option<&'a Json>, String> {
    match parent.get(key) {
        None => Ok(None),
        Some(value @ Json::Obj(_)) => Ok(Some(value)),
        Some(_) => Err(format!("{key}: must be an object")),
    }
}

/// The count under `key`, zero when there is none.
fn count(object: &Json, key: &str) -> Result<u64, String> {
    object.get(key).map_or(Ok(0), exact_u64)
}

/// Reads a JSON number as an exact u64. Counters can exceed what a float holds exactly.
pub(crate) fn exact_u64(value: &Json) -> Result<u64, String> {
    if let Some(text) = value.as_str() {
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err("Must be a non-negative decimal integer".to_string());
        }
        return text
            .parse::<u64>()
            .map_err(|_| "Must fit in a non-negative 64-bit integer".to_string());
    }
    Err("Must be a non-negative 64-bit integer written as a decimal string".to_string())
}

fn parse_pairs<K, F>(top: &Json, key: &str, to_key: F) -> Result<HashMap<K, u64>, String>
where
    K: Eq + std::hash::Hash,
    F: Fn(&str) -> Option<K>,
{
    let Some(value) = top.get(key) else {
        return Ok(HashMap::new());
    };
    let array = value
        .as_array()
        .ok_or_else(|| format!("top.{key}: must be an array"))?;
    let mut out = HashMap::with_capacity(array.len());
    for (index, entry) in array.iter().enumerate() {
        let pair = entry
            .as_array()
            .ok_or_else(|| format!("top.{key}[{index}]: must be a [name, count] array"))?;
        if pair.len() != 2 {
            return Err(format!(
                "top.{key}[{index}]: entry must have exactly two values, name and count"
            ));
        }
        let name = pair[0]
            .as_str()
            .ok_or_else(|| format!("top.{key}[{index}][0]: name must be a string"))?;
        // No name prints longer: each wire byte as at most `\DDD`.
        if name.is_empty() || name.len() > 4 * onetdns_proto::name::MAX_NAME_LEN {
            return Err(format!(
                "top.{key}[{index}][0]: name length is out of range"
            ));
        }
        let count =
            exact_u64(&pair[1]).map_err(|reason| format!("top.{key}[{index}][1]: {reason}"))?;
        let parsed =
            to_key(name).ok_or_else(|| format!("top.{key}[{index}][0]: invalid {name}"))?;
        if out.insert(parsed, count).is_some() {
            return Err(format!("top.{key}: duplicate entry {name}"));
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use onetdns_core::test_scratch::ScratchDir;

    /// The lines of the state a running process hands to its successor.
    const CARRIED_LINES: &str = concat!(
        r#"{"next_event_id":"3","seconds":{"end":["1700000000"],"queries":["3"],"blocked":["1"],"latency_sum_us":["240"],"latency_count":["2"],"cache_hits":["1"],"cache_lookups":["2"]},"minutes":{"end":["1699999980"],"queries":["3"],"blocked":["1"],"latency_sum_us":["240"],"latency_count":["2"],"cache_hits":["1"],"cache_lookups":["2"]}}"#,
        "\n",
        r#"{"metrics":{"total":"3","resolved":"2","blocked":"1","rewritten":"0","denied":"0","refused":"0","throttled":"0","servfail":"0","latency_sum_us":"240","latency_count":"2","cache_hits":"1","cache_lookups":"2","dropped_log_events":"0","dropped_stat_events":"0","dropped_stream_events":"0","dropped_store_events":"4","persist_failures":"0","by_transport":{"do53-udp":"0","do53-tcp":"0","dot":"0","doh":"3","doh3":"0","doq":"0","dnscrypt":"0"}},"top":{"domains":[["a.example.","2"],["b.example.","1"]],"blocked":[["a.example.","1"]],"clients":[["192.0.2.1","3"]]}}"#,
        "\n",
    );

    /// `lines`, then a record of each name, each after its ID.
    fn carried(lines: &str, records: &[(u64, &str)]) -> Vec<u8> {
        let mut state = lines.as_bytes().to_vec();
        for (id, name) in records {
            state.extend_from_slice(&id.to_le_bytes());
            let name = Name::from_str(name).unwrap();
            crate::querylog::record::encode(
                &mut state,
                &crate::querylog::record::Entry {
                    ts_us: 1_700_000_000_000_000,
                    latency_us: 120,
                    transport: Transport::DoH,
                    action: crate::metrics::Action::Resolved,
                    client: "192.0.2.1".parse().unwrap(),
                    qname: Some(name.as_uncompressed_wire()),
                    qtype: None,
                    stat: false,
                    diag: &crate::querylog::record::EventDiag::default(),
                },
            );
        }
        state
    }

    fn carried_example() -> Vec<u8> {
        carried(CARRIED_LINES, &[(1, "a.example"), (2, "b.example")])
    }

    #[test]
    fn the_carried_state_format_reads_its_example() {
        let carried = decode_carried(&carried_example()).unwrap();
        assert_eq!(carried.recent.next_id(), 3);
        let totals = carried.saved.totals;
        assert_eq!((totals.total, totals.blocked), (3, 1));
        assert_eq!(totals.dropped_store_events, 4);
        assert_eq!(totals.by_transport, [0, 0, 0, 3, 0, 0, 0]);
        let name = |n: &str| Name::from_str(n).unwrap();
        assert_eq!(carried.saved.domains.get(&name("a.example.")), Some(&2));
        assert_eq!(carried.saved.blocked.get(&name("a.example.")), Some(&1));
        assert_eq!(
            carried.saved.clients.get(&"192.0.2.1".parse().unwrap()),
            Some(&3)
        );
        let records: Vec<(u64, Option<Name>)> = carried
            .recent
            .iter()
            .map(|(id, record)| (id, record.name()))
            .collect();
        assert_eq!(
            records,
            [(1, Some(name("a.example."))), (2, Some(name("b.example.")))]
        );
        assert_eq!(carried.seconds.len(), 1);
        assert_eq!(carried.seconds[0].end_sec, 1_700_000_000);
        assert_eq!(carried.seconds[0].queries, 3);
        assert_eq!(carried.minutes[0].end_sec, 1_699_999_980);
        assert_eq!(carried.minutes[0].cache_lookups, 2);
    }

    #[test]
    fn a_carried_state_with_a_malformed_value_is_rejected_whole() {
        let records = [(1, "a.example"), (2, "b.example")];
        let with_lines = |lines: String| carried(&lines, &records);
        let example = carried_example();
        let broken = [
            with_lines(CARRIED_LINES.replace(r#""next_event_id":"3""#, r#""next_event_id":"2""#)),
            with_lines(CARRIED_LINES.replace(r#""next_event_id":"3""#, r#""next_event_id":3"#)),
            carried(CARRIED_LINES, &[(2, "a.example"), (2, "b.example")]),
            with_lines(CARRIED_LINES.replace(
                r#""minutes":{"end":["1699999980"]"#,
                r#""minutes":{"end":["1800000000","1700000000"]},"old":{"end":["1699999980"]"#,
            )),
            with_lines(CARRIED_LINES.replace(
                r#""cache_lookups":["2"]}}"#,
                r#""cache_lookups":["2","2"]}}"#,
            )),
            with_lines(CARRIED_LINES.replace(r#""seconds":{"#, r#""seconds":[],"old":{"#)),
            with_lines(
                CARRIED_LINES.replace(r#""by_transport":{"#, r#""by_transport":["3"],"old":{"#),
            ),
            with_lines(CARRIED_LINES.replace(r#"["b.example.","1"]"#, r#"["b.example.",1]"#)),
            CARRIED_LINES.trim_end_matches('\n').as_bytes().to_vec(),
            example[..example.len() - 1].to_vec(),
            [&example[..], b"\n"].concat(),
        ];
        for (index, state) in broken.iter().enumerate() {
            assert_ne!(*state, example, "case {index} did not change the example");
            assert!(decode_carried(state).is_err(), "case {index} was accepted");
        }
    }

    #[test]
    /// What a later release adds and an earlier one lacks: a reader skips names it does not know
    /// and reads missing ones as zero or empty.
    fn a_carried_state_reads_names_it_does_not_know_and_misses() {
        let records = [(1, "a.example"), (2, "b.example")];
        let example = decode_carried(&carried_example()).unwrap();
        let read = |lines: String| decode_carried(&carried(&lines, &records)).unwrap();

        let later = read(
            CARRIED_LINES
                .replace(r#"{"next_event_id""#, r#"{"new":{"a":[1]},"next_event_id""#)
                .replace(
                    r#""cache_lookups":["2"]}"#,
                    r#""cache_lookups":["2"],"new":["9","9"]}"#,
                )
                .replace(r#"{"metrics":{"#, r#"{"new":"9","metrics":{"new":"9","#)
                .replace(r#""doh":"3""#, r#""doh":"3","new":"9""#)
                .replace(r#""clients":"#, r#""new":[["9","9"]],"clients":"#),
        );
        assert_eq!(later.saved, example.saved);
        assert_eq!(later.seconds, example.seconds);
        assert_eq!(later.minutes, example.minutes);
        assert_eq!(later.recent.next_id(), example.recent.next_id());

        let mut later_record = carried_example();
        crate::querylog::record::give_later_action(
            &mut later_record[CARRIED_LINES.len() + ID_BYTES..],
        );
        let later_record = decode_carried(&later_record).unwrap();
        assert_eq!(
            later_record
                .recent
                .iter()
                .map(|(id, _)| id)
                .collect::<Vec<_>>(),
            [2],
            "이 버전이 모르는 값을 가진 레코드는 빼야 합니다"
        );
        assert_eq!(later_record.recent.next_id(), example.recent.next_id());

        let earlier = read(
            CARRIED_LINES
                .replace(r#""dropped_store_events":"4","#, "")
                .replace(r#""dot":"0","doh":"3","#, "")
                .replace(r#","top":{"#, r#","old":{"#)
                .replace(r#""seconds":{"#, r#""old":{"#)
                .replace(r#""latency_count":["2"],"#, ""),
        );
        assert_eq!(earlier.saved.totals.total, 3);
        assert_eq!(earlier.saved.totals.dropped_store_events, 0);
        assert_eq!(earlier.saved.totals.by_transport, [0; Transport::COUNT]);
        assert!(earlier.saved.domains.is_empty());
        assert!(earlier.seconds.is_empty());
        assert_eq!(earlier.minutes[0].latency_count, 0);
        assert_eq!(earlier.minutes[0].queries, 3);
    }

    #[test]
    /// A release that keeps a longer history hands over more intervals than this one holds.
    fn a_longer_history_keeps_its_newest_intervals() {
        let ends: Vec<String> = (0..crate::metrics::MAX_SECONDS + 2)
            .map(|end| format!("\"{}\"", 1_700_000_000 + end))
            .collect();
        let lines = format!("{{\"seconds\":{{\"end\":[{}]}}}}\n{{}}\n", ends.join(","));
        let carried = decode_carried(lines.as_bytes()).unwrap();
        assert_eq!(carried.seconds.len(), crate::metrics::MAX_SECONDS);
        assert_eq!(
            carried.seconds[0].end_sec, 1_700_000_002,
            "가장 오래된 구간부터 빼야 합니다"
        );
    }

    #[test]
    /// A query log the frame cannot take whole keeps its newest records.
    fn carried_records_past_the_room_leave_out_the_oldest() {
        let state = carried_example();
        let lines = CARRIED_LINES.len();
        let carried = decode_carried(&state).unwrap();
        let second = state.len()
            - lines
            - (ID_BYTES + carried.recent.iter().next().unwrap().1.bytes().len());
        let reencode = |max_bytes| {
            let mut out = CARRIED_LINES.as_bytes().to_vec();
            write_records(&mut out, &carried.recent, max_bytes - lines);
            decode_carried(&out)
                .unwrap()
                .recent
                .iter()
                .map(|(id, _)| id)
                .collect::<Vec<_>>()
        };
        assert_eq!(reencode(state.len()), [1, 2]);
        assert_eq!(
            reencode(state.len() - 1),
            [2],
            "가장 오래된 레코드부터 빼야 합니다"
        );
        assert_eq!(reencode(lines + second), [2]);
        assert_eq!(reencode(lines + second - 1), Vec::<u64>::new());
    }

    #[test]
    /// A release that keeps longer top lists writes files this one still reads.
    fn top_lists_past_the_cap_load_trimmed() {
        let dir = ScratchDir::new();
        let path = dir.join("past-cap-stats-test.json");
        let cap = crate::metrics::TOP_CAP;
        let name = |index: usize| Name::from_str(&format!("d{index}.test.")).unwrap();
        let mut top = TopCounters::default();
        for index in 0..cap + 500 {
            top.domains.insert(name(index), index as u64);
        }
        save_stats(&path, Totals::default(), &top, None).unwrap();
        let mut loaded = TopCounters::default();
        load_stats(&path, &Metrics::default(), &mut loaded, None).unwrap();
        assert_eq!(loaded.domains.len(), cap, "상한까지만 남아야 합니다");
        assert!(
            loaded.domains.contains_key(&name(cap + 499)),
            "가장 많이 물은 이름이 남아야 합니다"
        );
        assert!(
            !loaded.domains.contains_key(&name(0)),
            "가장 적게 물은 이름은 잘려야 합니다"
        );
    }

    #[test]
    fn atomic_write_creates_missing_parent_directories() {
        let scratch = ScratchDir::new();
        let root = scratch.join("persist-dir-test");
        let path = root.join("nested").join("stats.json");
        atomic_write(&path, b"ok").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"ok");
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_tightens_existing_sensitive_file_permissions() {
        let dir = ScratchDir::new();
        use std::os::unix::fs::PermissionsExt;

        let path = dir.join("persist-permissions.jsonl");
        std::fs::write(&path, b"old").unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();

        atomic_write(&path, b"new").unwrap();

        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[cfg(windows)]
    #[test]
    fn atomic_write_leaves_only_the_owner_acl_on_windows() {
        let dir = ScratchDir::new();
        let path = dir.join("persist-acl.jsonl");
        std::fs::write(&path, b"old").unwrap();

        atomic_write(&path, b"new").unwrap();

        assert_eq!(
            onetdns_core::fs::access_rules(&path).unwrap(),
            onetdns_core::fs::private_rules(&path).unwrap()
        );
    }

    #[test]
    /// Each counter comes back as itself, which catches one that `COUNTERS` leaves out or reads
    /// for another.
    fn stats_roundtrip() {
        let dir = ScratchDir::new();
        let path = dir.join("stats-test.json");
        let mut totals = Totals::default();
        for (value, counter) in (1..).zip(totals.counters()) {
            *counter = value;
        }
        let m = Metrics::default();
        m.carry(totals);
        let mut top = TopCounters::default();
        top.domains
            .insert(Name::from_str("a.example.").expect("테스트용 이름"), 9);
        top.blocked
            .insert(Name::from_str("ads.example.").expect("테스트용 이름"), 4);
        let clients = [("10.0.0.1", 3), ("10.0.0.1/24", 2)]
            .map(|(client, count)| (client.parse().expect("테스트용 주소"), count));
        top.clients.extend(clients);
        save_stats(&path, m.snapshot(), &top, None).unwrap();

        let m2 = Metrics::default();
        let mut top2 = TopCounters::default();
        load_stats(&path, &m2, &mut top2, None).unwrap();
        assert_eq!(m2.snapshot(), totals);
        assert_eq!(
            top2.domains
                .get(&Name::from_str("a.example.").expect("테스트용 이름")),
            Some(&9)
        );
        assert_eq!(
            top2.blocked
                .get(&Name::from_str("ads.example.").expect("테스트용 이름")),
            Some(&4)
        );
        assert_eq!(top2.clients, top.clients);
    }

    #[test]
    fn stats_larger_than_http_json_limit_roundtrip() {
        let dir = ScratchDir::new();
        let path = dir.join("large-stats-test.json");
        let m = Metrics::default();
        let mut top = TopCounters::default();
        for index in 0..8_000 {
            let label = "a".repeat(60);
            let key = format!("{index:05}.{label}.{label}.example.");
            top.domains.insert(
                Name::from_str(&key).expect("테스트용 이름"),
                index as u64 + 1,
            );
        }
        save_stats(&path, m.snapshot(), &top, None).unwrap();
        assert!(std::fs::metadata(&path).unwrap().len() > 1024 * 1024);

        let mut loaded = TopCounters::default();
        load_stats(&path, &Metrics::default(), &mut loaded, None).unwrap();
        let label = "a".repeat(60);
        let key = format!("{:05}.{label}.{label}.example.", 7_999);
        assert_eq!(
            loaded
                .domains
                .get(&Name::from_str(&key).expect("테스트용 이름")),
            Some(&8_000)
        );
    }

    #[test]
    /// Query names decide how long the top lists get; a file that does not read back loses the
    /// statistics at the next start.
    fn the_longest_top_lists_read_back() {
        let dir = ScratchDir::new();
        let path = dir.join("longest-stats-test.json");
        let cap = crate::metrics::TOP_CAP;
        let mut top = TopCounters::default();
        for index in 0..cap {
            // Every byte prints as `\DDD`, the longest form, and none is an upper-case letter, as
            // the live lists hold names in lower case.
            let mut first = vec![1u8; 63];
            for (byte, shift) in first.iter_mut().zip([14, 7, 0]) {
                *byte = 0x80 | ((index >> shift) & 0x7f) as u8;
            }
            let labels = vec![first, vec![1; 63], vec![1; 63], vec![1; 61]];
            let name = Name::from_labels(labels).unwrap();
            top.domains.insert(name.clone(), u64::MAX);
            top.blocked.insert(name, u64::MAX);
            // A network of two addresses prints longer than one address.
            let client = std::net::Ipv6Addr::from(u128::MAX - 2 * index as u128);
            let client = format!("{client}/127").parse().unwrap();
            top.clients.insert(client, u64::MAX);
        }
        save_stats(&path, Totals::default(), &top, None).unwrap();
        let size = std::fs::metadata(&path).unwrap().len();
        let mut loaded = TopCounters::default();
        load_stats(&path, &Metrics::default(), &mut loaded, None).unwrap();
        assert!(size <= MAX_STATS_LINE as u64, "{size} > {MAX_STATS_LINE}");
        assert_eq!(loaded.domains.len(), cap);
        assert_eq!(loaded.blocked.len(), cap);
        assert_eq!(loaded.clients.len(), cap);
    }

    #[test]
    fn stats_roundtrip_preserves_values_above_json_safe_integer() {
        let dir = ScratchDir::new();
        let path = dir.join("large-counter-test.json");
        let metrics = Metrics::default();
        let expected = 9_007_199_254_740_993u64;
        metrics.carry(Totals {
            total: expected,
            ..Totals::default()
        });
        save_stats(&path, metrics.snapshot(), &TopCounters::default(), None).unwrap();

        let restored = Metrics::default();
        load_stats(&path, &restored, &mut TopCounters::default(), None).unwrap();
        assert_eq!(restored.snapshot().total, expected);
    }

    #[test]
    fn the_stats_line_skips_unknown_names_and_rejects_malformed_known_ones() {
        let current = stats_json(Totals::default(), &TopCounters::default(), None);
        let parse = |text: &str| parse_stats(&json::parse(text).unwrap());
        for read in [
            current.clone(),
            "{}".to_string(),
            current.replacen("{", r#"{"new":0,"#, 1),
            current.replacen(r#""total":"0","#, "", 1),
            current.replacen(r#""by_transport":{"#, r#""by_transport":{"new":"1","#, 1),
            current.replacen(r#""by_transport":{"#, r#""old":{"#, 1),
            current.replacen(r#""top":{"#, r#""old":{"#, 1),
            current.replacen(r#""clients":[]"#, r#""clients":[],"new":[1]"#, 1),
        ] {
            assert_eq!(parse(&read), Ok(SavedStats::default()), "{read}");
        }
        for malformed in [
            "[]".to_string(),
            current.replacen(r#""total":"0""#, r#""total":0"#, 1),
            current.replacen(r#""total":"0""#, r#""total":"-1""#, 1),
            current.replacen(r#""metrics":{"#, r#""metrics":[],"old":{"#, 1),
            current.replacen(r#""by_transport":{"#, r#""by_transport":[],"old":{"#, 1),
            current.replacen(r#""clients":[]"#, r#""clients":{}"#, 1),
            current.replacen("{", r#"{"handover":7,"#, 1),
        ] {
            assert!(parse(&malformed).is_err(), "{malformed}");
        }
        let marked = stats_json(Totals::default(), &TopCounters::default(), Some(u64::MAX));
        assert_eq!(
            parse(&marked).map(|saved| saved.handover),
            Ok(Some(u64::MAX))
        );
    }

    #[test]
    /// The stats file the process handing over could not read goes over with the mark its
    /// successor's saves carry.
    fn an_unread_stats_file_goes_over_with_its_mark() {
        let line = stats_json(Totals::default(), &TopCounters::default(), None);
        let none = VecDeque::new();
        for read in [false, true] {
            let unread = UnreadStats {
                path: PathBuf::from("dir/stats \"x\".json"),
                handover: u64::MAX,
                read,
            };
            let state = encode_carried(&line, Some(&unread), None, 0, &none, &none, usize::MAX);
            let got = decode_carried(&state).unwrap().unread.unwrap();
            assert_eq!(
                (got.path, got.handover, got.read),
                (unread.path, u64::MAX, read)
            );
        }

        let header = r#"{"next_event_id":"3","#;
        let marked =
            |unread: &str| CARRIED_LINES.replacen(header, &format!("{header}{unread},"), 1);
        let records = [(1, "a.example"), (2, "b.example")];
        for broken in [
            r#""unread_stats":{"path":"s.json","handover":7}"#,
            r#""unread_stats":{"path":"s.json"}"#,
            r#""unread_stats":{"path":1,"handover":"7"}"#,
            r#""unread_stats":{"path":"s.json","handover":"7","read":1}"#,
        ] {
            let state = carried(&marked(broken), &records);
            assert!(decode_carried(&state).is_err(), "{broken}");
        }
    }

    #[test]
    fn invalid_stats_file_is_not_partially_applied() {
        let dir = ScratchDir::new();
        let path = dir.join("invalid-stats-test.json");
        std::fs::write(
            &path,
            br#"{"metrics":{"total":99,"blocked":-1},"top":{"domains":[["bad.example",4]]}}"#,
        )
        .unwrap();

        let metrics = Metrics::default();
        let kept = Totals {
            total: 7,
            blocked: 3,
            ..Totals::default()
        };
        metrics.carry(kept);
        let mut top = TopCounters::default();
        top.domains
            .insert(Name::from_str("kept.example.").expect("테스트용 이름"), 2);
        load_stats(&path, &metrics, &mut top, None).unwrap();

        assert_eq!(metrics.snapshot(), kept);
        assert_eq!(
            top.domains
                .get(&Name::from_str("kept.example.").expect("테스트용 이름")),
            Some(&2)
        );
        assert!(!top
            .domains
            .contains_key(&Name::from_str("bad.example.").expect("테스트용 이름")));
    }
}
