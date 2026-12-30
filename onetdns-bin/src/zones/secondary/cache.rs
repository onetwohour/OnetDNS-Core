//! The copy of a secondary zone saved by its last transfer, and when it was last known current.

use std::fs::File;
use std::io::{BufReader, BufWriter, ErrorKind, Read, Write};
use std::path::Path;
use std::sync::Arc;

use onetdns_authority::budget::ZoneFootprint;
use onetdns_authority::Zone;
use onetdns_config::Config;
use onetdns_core::fs::read_text_limited;
use onetdns_core::unix_now;
use onetdns_proto::{Reader, Record, Writer};

use crate::atomic_file::{atomic_write, atomic_write_with};
use crate::zones::{zonemd_ok, ZonemdPolicy};

/// What a saved copy starts with, before its serial and when it was last known current. A file
/// that does not is not read, and the zone waits for its transfer.
const MAGIC: &[u8] = b"OnetDNS secondary zone 2\n";

/// Reads the copy saved by the last transfer, served as transferred, so the zone is served before
/// the first transfer succeeds. None when the copy is older than it may be served, belongs to
/// another origin, or fails ZONEMD.
pub(crate) fn load_secondary_cache(
    config: &onetdns_config::SecondaryZone,
    global: &Config,
    origin: &onetdns_proto::Name,
) -> Option<Zone> {
    let path = config.file.as_ref()?;
    let zone = read_saved(path).ok()?;
    let age = unix_now().checked_sub(last_checked(path, zone.soa().serial)?)?;
    if !zone.origin().eq_ignore_case(origin)
        || age > super::served_for(zone.soa())
        || !zonemd_ok(&zone, ZonemdPolicy::of(global))
    {
        return None;
    }
    Some(zone.with_source_name(Arc::from(super::SECONDARY_SOURCE)))
}

/// Saves `zone` for `load_secondary_cache`, as current at the wall-clock second `checked`: each
/// record in wire form after its length, and a zero length at the end. A record is encoded alone,
/// so a compressed name points only into its own record.
pub(super) fn save_secondary_cache(path: &Path, zone: &Zone, checked: u64) -> std::io::Result<()> {
    atomic_write_with(path, false, |file| {
        let mut out = BufWriter::new(file);
        out.write_all(MAGIC)?;
        out.write_all(&zone.soa().serial.to_be_bytes())?;
        out.write_all(&checked.to_be_bytes())?;
        let mut wire = Writer::new();
        for record in zone.all_records() {
            wire.clear();
            record.encode(&mut wire);
            if let Some(error) = wire.error() {
                return Err(std::io::Error::new(
                    ErrorKind::InvalidData,
                    error.to_string(),
                ));
            }
            let len = u16::try_from(wire.buf.len())
                .map_err(|_| std::io::Error::from(ErrorKind::InvalidData))?;
            out.write_all(&len.to_be_bytes())?;
            out.write_all(&wire.buf)?;
        }
        out.write_all(&[0, 0])?;
        out.flush()
    })
}

/// Read record by record, so whatever the file holds, the zone budget bounds what reading it takes.
/// A file cut short or followed by more bytes is refused rather than served as a smaller zone.
fn read_saved(path: &Path) -> std::io::Result<Zone> {
    let invalid = |error: String| std::io::Error::new(ErrorKind::InvalidData, error);
    let mut file = BufReader::new(File::open(path)?);
    let (serial, _) = read_head(&mut file)?;
    let (mut records, mut footprint, mut frame) = (Vec::new(), ZoneFootprint::default(), vec![]);
    loop {
        let mut len = [0; 2];
        file.read_exact(&mut len)?;
        let len = usize::from(u16::from_be_bytes(len));
        if len == 0 {
            break;
        }
        frame.resize(len, 0);
        file.read_exact(&mut frame)?;
        let mut reader = Reader::new(&frame);
        let record = Record::parse(&mut reader).map_err(|error| invalid(error.to_string()))?;
        if reader.pos != len {
            return Err(invalid("A saved record has bytes after it".into()));
        }
        footprint.add(&record).map_err(invalid)?;
        records.push(record);
    }
    if file.read(&mut [0])? != 0 {
        return Err(invalid("The saved zone has bytes after its end".into()));
    }
    let zone = Zone::from_records(records).map_err(invalid)?;
    if zone.soa().serial != serial {
        return Err(invalid(
            "The saved zone has another serial than its header".into(),
        ));
    }
    Ok(zone)
}

/// The serial of a saved copy and the wall-clock second it was known current.
fn read_head(file: &mut impl Read) -> std::io::Result<(u32, u64)> {
    let (mut magic, mut serial, mut checked) = ([0; MAGIC.len()], [0; 4], [0; 8]);
    file.read_exact(&mut magic)?;
    if magic != MAGIC {
        return Err(std::io::Error::new(
            ErrorKind::InvalidData,
            "Not a saved secondary zone",
        ));
    }
    file.read_exact(&mut serial)?;
    file.read_exact(&mut checked)?;
    Ok((u32::from_be_bytes(serial), u64::from_be_bytes(checked)))
}

fn secondary_refresh_state_path(path: &std::path::Path) -> std::path::PathBuf {
    let mut value = path.as_os_str().to_os_string();
    value.push(".state");
    std::path::PathBuf::from(value)
}

/// The last wall-clock second the copy at `serial` was known current: the later of the one saved
/// with the copy at `path` and the one its `.state` file records, each only for that serial. A
/// second still to come is not believed.
pub(super) fn last_checked(path: &Path, serial: u32) -> Option<u64> {
    let saved = File::open(path)
        .and_then(|mut file| read_head(&mut file))
        .ok()
        .filter(|&(of, _)| of == serial)
        .map(|(_, at)| at);
    let now = unix_now();
    [saved, state_checked(path, serial)]
        .into_iter()
        .flatten()
        .filter(|&at| at <= now)
        .max()
}

/// When the copy at `serial` was last known current, by the `.state` file beside `path`.
fn state_checked(path: &Path, serial: u32) -> Option<u64> {
    let text = read_text_limited(&secondary_refresh_state_path(path), 64).ok()?;
    let (at, of) = text.trim().split_once(' ')?;
    if of.parse::<u32>().ok()? != serial {
        return None;
    }
    at.parse().ok()
}

/// Records that the copy at `serial` was known current at the wall-clock second `timestamp`.
pub(super) fn mark_secondary_refresh(
    path: &Path,
    timestamp: u64,
    serial: u32,
) -> std::io::Result<()> {
    atomic_write(
        &secondary_refresh_state_path(path),
        format!("{timestamp} {serial}").as_bytes(),
    )
}

#[cfg(test)]
#[path = "../../../tests/unit/zones/secondary/cache.rs"]
mod tests;
