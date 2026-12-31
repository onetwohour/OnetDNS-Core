//! Readers skip names they do not know and read missing ones as zero.

use std::collections::{HashMap, VecDeque};
use std::fmt::Write;
use std::path::{Path, PathBuf};

use onetdns_core::json::{self, Json};
use onetdns_core::Transport;

use onetdns_proto::Name;

use crate::metrics::{AnonymizePrefixes, ClientNet, MetricBucket, Metrics, TopCounters, Totals};
use crate::querylog::recent::RecentLog;
use crate::querylog::record::{Frame, RecordView};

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

const HANDOVER: &str = "handover";

/// A name prints each wire byte as at most `\DDD`, and JSON escapes the backslash again.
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

/// Private, since the query log holds client addresses.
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

pub(crate) fn check_writable(path: &Path) -> std::io::Result<()> {
    if let Some(dir) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
        create_dir_private(dir)?;
    }
    onetdns_core::fs::check_replaceable(path)
}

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

/// As a string: a JSON number cannot hold every u64 exactly.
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

/// Applies nothing until the whole file parses.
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

/// Fails when the file is there but cannot be read, so that it is not written over.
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
pub(crate) struct SavedStats {
    pub(crate) totals: Totals,
    pub(crate) domains: HashMap<Name, u64>,
    pub(crate) blocked: HashMap<Name, u64>,
    pub(crate) clients: HashMap<ClientNet, u64>,
    pub(crate) handover: Option<u64>,
}

impl SavedStats {
    pub(crate) fn of(totals: Totals, top: &TopCounters) -> Self {
        SavedStats {
            totals,
            domains: top.domains.clone(),
            blocked: top.blocked.clone(),
            clients: top.clients.clone(),
            handover: None,
        }
    }

    pub(crate) fn since(self, base: &SavedStats) -> SavedStats {
        SavedStats {
            totals: self.totals.since(base.totals),
            domains: gained(self.domains, &base.domains),
            blocked: gained(self.blocked, &base.blocked),
            clients: gained(self.clients, &base.clients),
            handover: self.handover,
        }
    }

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

pub(crate) struct CarriedStats {
    pub(crate) saved: SavedStats,
    pub(crate) recent: RecentLog,
    pub(crate) seconds: Vec<MetricBucket>,
    pub(crate) minutes: Vec<MetricBucket>,
    pub(crate) unread: Option<UnreadStats>,
}

/// The successor marks each save, so a process taking the file back knows what it holds.
pub(crate) struct UnreadStats {
    pub(crate) path: PathBuf,
    pub(crate) handover: u64,
    pub(crate) read: bool,
}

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

/// A record this version cannot show is left out.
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

pub(crate) fn decode_carried(bytes: &[u8]) -> Result<CarriedStats, String> {
    let mut parts = bytes.splitn(3, |byte| *byte == b'\n');
    let (Some(header), Some(stats), Some(records)) = (parts.next(), parts.next(), parts.next())
    else {
        return Err(
            "The state must hold a header line, a statistics line and the query log".into(),
        );
    };
    let text = |line| std::str::from_utf8(line).map_err(|_| "The state is not valid text");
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

/// Keeps the newest, as a release with a longer range may hand over more.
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
        // The live lists' key rule, or names differing only in case would stay split.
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

fn object<'a>(parent: &'a Json, key: &str) -> Result<Option<&'a Json>, String> {
    match parent.get(key) {
        None => Ok(None),
        Some(value @ Json::Obj(_)) => Ok(Some(value)),
        Some(_) => Err(format!("{key}: must be an object")),
    }
}

fn count(object: &Json, key: &str) -> Result<u64, String> {
    object.get(key).map_or(Ok(0), exact_u64)
}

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
#[path = "../tests/unit/persist.rs"]
mod tests;
