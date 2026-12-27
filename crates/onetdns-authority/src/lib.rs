//! Authoritative answers for zones this server owns. Storage is laid out so the query path does not
//! allocate: records sit in one arena, the owner index holds only 8-byte ranges, and common queries
//! such as A and AAAA are written straight to the wire without assembling a response.
//!
//! Every load path ends in Zone::from_flat_records, so zone data from any source gets the same
//! validation.

pub mod budget;
mod build;
mod denial;
mod endpoint;
pub mod etcd;
mod layout;
pub mod lmdb;
pub mod mysql;
mod parse;
pub mod postgres;
mod query;
pub mod source;
mod sql;
pub mod sqlite;
mod store;
mod svcb;
#[cfg(test)]
mod testing;
mod text;
mod transfer;
mod wire;

pub use etcd::EtcdZoneSource;
pub use lmdb::LmdbZoneSource;
pub use mysql::MysqlZoneSource;
pub(crate) use onetdns_core::tcp::DeadlineTcp;
pub use parse::{parse_added_records, parse_name, parse_rdata_text, parse_records, parse_zone};
pub use postgres::PostgresZoneSource;
pub use query::Response;
pub use source::{DirZoneSource, FileZoneSource, MemoryZoneSource, ZoneSource};
pub use sqlite::SqliteZoneSource;
pub use store::ZoneStore;
pub use text::{rdata_text, record_to_master_line};
pub use transfer::XFR_CHUNK_BUDGET;
pub use wire::SimpleRequest;

use std::collections::HashMap;
use std::sync::{Arc, OnceLock};

use onetdns_proto::{Name, ProtoError, RData, Record, RecordType, Soa};

use layout::{stored_rrset, OwnerIndex, RecordLocation, StoredRecord};

/// Immutable after load. Records live in one arena and the index points at ranges in it, so queries
/// walk the structure without allocating. A clone shares that storage.
#[derive(Clone)]
pub struct Zone {
    origin: Name,
    soa: Soa,
    soa_ttl: u32,

    records: OwnerIndex,
    record_arena: Arc<[StoredRecord]>,
    /// Kept apart to shrink the stored record variant.
    aaaa_arena: Arc<[std::net::Ipv6Addr]>,
    /// Records other than A and AAAA; the stored form holds only an index.
    other_arena: Arc<[Record]>,

    /// Existence, wildcard, and DNAME flags per name, empty non-terminals included. None when no
    /// name has any, so a flat zone's lookups stop here.
    name_flags: Option<Arc<HashMap<Vec<u8>, u8>>>,
    /// When false, queries skip the delegation search.
    has_delegations: bool,
    /// No delegation, DNAME, or wildcard: the precondition of the allocation-free path.
    simple_nxdomain: bool,
    denial_index: Arc<HashMap<RecordType, Vec<RecordLocation>>>,

    /// Built once on first request.
    axfr_wire: Arc<OnceLock<Result<Box<[Box<[u8]>]>, ProtoError>>>,
    /// Digest of the text this content was read from or last written as.
    digest: Option<source::SourceDigest>,
    home: source::ZoneHome,
    footprint: usize,
}

impl Zone {
    pub fn source_digest(&self) -> Option<source::SourceDigest> {
        self.digest
    }

    /// A writer compares the file's current digest with this before writing; a difference means the
    /// file changed without this server knowing.
    pub fn with_source_digest(mut self, digest: source::SourceDigest) -> Self {
        self.digest = Some(digest);
        self
    }

    pub fn home(&self) -> &source::ZoneHome {
        &self.home
    }

    pub fn with_home(mut self, home: source::ZoneHome) -> Self {
        self.home = home;
        self
    }

    pub fn source_name(&self) -> Option<&str> {
        self.home.source.as_deref()
    }

    pub fn with_source_name(mut self, name: Arc<str>) -> Self {
        self.home.source = Some(name);
        self
    }

    /// What a zone is charged against a budget: `Zone` and each record's `Record::footprint`, as
    /// built. The indexes over the records grow with their count, so they are not counted apart.
    pub fn footprint(&self) -> usize {
        self.footprint
    }

    pub(crate) fn same_build(&self, other: &Zone) -> bool {
        Arc::ptr_eq(&self.record_arena, &other.record_arena)
    }

    /// Whether both are clones of one build or were read from the same text against the same
    /// origin.
    pub fn same_content(&self, other: &Zone) -> bool {
        self.same_build(other)
            || (self.digest.is_some()
                && self.digest == other.digest
                && self.home.origin == other.home.origin)
    }

    /// Whether both hold the same records under the same TTLs, among the types `counted` takes.
    pub fn same_records(&self, other: &Zone, counted: impl Fn(RecordType) -> bool) -> bool {
        let held = |zone: &Zone, owner: &[u8]| {
            let name = Name::from_uncompressed_wire(owner);
            let mut held: Vec<(u16, u32, Vec<u8>)> = zone
                .records_for_key(owner)
                .unwrap_or_default()
                .iter()
                .filter(|record| counted(record.rtype()))
                .filter_map(|record| {
                    record.materialize(name.as_ref()?, &zone.aaaa_arena, &zone.other_arena)
                })
                .map(|record| (record.rtype.0, record.ttl, record.rdata.canonical()))
                .collect();
            held.sort_unstable();
            held
        };
        let only_there = other
            .records
            .keys()
            .filter(|owner| self.records_for_key(owner).is_none());
        self.records
            .keys()
            .chain(only_there)
            .all(|owner| held(self, owner) == held(other, owner))
    }

    pub fn origin(&self) -> &Name {
        &self.origin
    }

    pub fn soa(&self) -> &Soa {
        &self.soa
    }

    /// The SOA as a record, with its own TTL.
    pub fn soa_record(&self) -> Record {
        Record::new(
            self.origin.clone(),
            self.soa_ttl,
            RData::soa(self.soa.clone()),
        )
    }

    pub fn rrset_ttl(&self, owner: &Name, rtype: RecordType) -> Option<u32> {
        let record = stored_rrset(self.owner(owner)?, rtype).first()?;
        let full = record.full(&self.other_arena);
        Some(full.map_or_else(|| record.ttl(), |full| full.ttl))
    }

    pub fn contains(&self, qname: &Name) -> bool {
        is_subdomain_or_eq(qname, &self.origin)
    }
}

fn is_subdomain_or_eq(name: &Name, zone: &Name) -> bool {
    if name.num_labels() < zone.num_labels() {
        return false;
    }
    name.suffix(zone.num_labels()).eq_ignore_case(zone)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn same_content_means_one_build_or_one_text() {
        let text = "$ORIGIN same.test.\n@ 60 IN SOA ns hostmaster 1 60 60 3600 60\n@ 60 IN NS ns\nns 60 IN A 192.0.2.1\n";
        let built = parse_zone(text, "same.test").unwrap();
        let reparsed = parse_zone(text, "same.test").unwrap();
        assert!(built.same_content(&built.clone()));
        assert!(
            !built.same_content(&reparsed),
            "따로 만든 영역을 같은 것으로 봤다"
        );
        let read = |text: &str, origin: &str| source::parse_source_zone(text, origin).unwrap();
        assert!(read(text, "same.test").same_content(&read(text, "same.test")));
        assert!(!read(text, "same.test").same_content(&read(&format!("{text};\n"), "same.test")));

        let relative = "same.test. 60 IN SOA ns.test. hostmaster.test. 1 60 60 3600 60\nsame.test. 60 IN NS ns.test.\nwww 60 IN A 192.0.2.1\n";
        assert!(
            !read(relative, "same.test").same_content(&read(relative, "sub.same.test")),
            "상대 이름을 다른 이름 아래로 읽은 영역을 같은 것으로 봤다"
        );
    }

    #[test]
    fn same_records_compares_the_counted_types_whatever_their_order_and_case() {
        let zone = |records: &str| {
            parse_zone(
                &format!("@ 60 IN SOA ns host 1 60 60 3600 60\n@ 60 IN NS ns\n{records}"),
                "same.test",
            )
            .unwrap()
        };
        let any = |_: RecordType| true;
        let base = zone("ns 60 IN A 192.0.2.1\nm 60 IN MX 10 Mail\nm 60 IN MX 20 ns\n");
        assert!(base.same_records(
            &zone("M 60 IN MX 20 NS\nm 60 IN MX 10 mail\nns 60 IN A 192.0.2.1\n"),
            any
        ));
        for other in [
            "ns 60 IN A 192.0.2.1\nm 60 IN MX 10 mail\n",
            "ns 60 IN A 192.0.2.1\nm 30 IN MX 10 mail\nm 30 IN MX 20 ns\n",
            "ns 60 IN A 192.0.2.1\nm 60 IN MX 10 mail\nm 60 IN MX 20 ns\nx 60 IN A 192.0.2.1\n",
            "ns 60 IN A 192.0.2.1\n",
        ] {
            assert!(!base.same_records(&zone(other), any), "{other}");
            assert!(!zone(other).same_records(&base, any), "{other}");
        }
        assert!(
            base.same_records(&zone("ns 60 IN A 192.0.2.1\n"), |rtype| rtype
                != RecordType::MX),
            "세지 않는 유형까지 비교했습니다"
        );
    }
}
