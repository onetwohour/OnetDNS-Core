//! Maps and tables that the tests of several modules share.

use crate::compact::CompactDomainMap;
use crate::table::DomainTable;

pub(super) const MAP_HEADER_BYTES: usize = 3 * 4 + 1;

pub(super) fn compact(entries: &[(&str, u32)]) -> CompactDomainMap {
    CompactDomainMap::try_from_table(table_of(entries)).expect("작은 map은 압축 가능")
}

pub(super) fn table_of(entries: &[(&str, u32)]) -> DomainTable {
    let mut table = DomainTable::default();
    for (domain, source) in entries {
        table.insert_if_absent(domain, *source);
    }
    table
}

pub(super) fn rebuild_table(map: &CompactDomainMap) -> Option<DomainTable> {
    let mut table = DomainTable::default();
    table.reserve(map.len());
    map.for_each_entry(|_, key, source| {
        table.insert_if_absent(key, source);
    })
    .ok()?;
    Some(table)
}
