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
#[path = "../tests/unit/testing.rs"]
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
pub use source::{DirZoneSource, ZoneSource};
pub use sqlite::SqliteZoneSource;
pub use store::ZoneStore;
pub use text::{rdata_text, record_to_master_line};
pub use transfer::XFR_CHUNK_BUDGET;
pub use wire::SimpleRequest;

use std::net::Ipv6Addr;
use std::sync::{Arc, OnceLock};

use onetdns_core::memory::Share;
use onetdns_proto::{Name, RData, Record, RecordType, Soa};

use layout::{stored_rrset, NameIndex, StoredRecord};

#[derive(Clone)]
pub struct Zone {
    origin: Name,
    soa: Soa,
    soa_ttl: u32,

    names: NameIndex,
    records: Arc<[StoredRecord]>,
    addresses: Arc<[Ipv6Addr]>,
    others: Arc<[Record]>,
    nsec: Arc<[u32]>,
    nsec3: Arc<[u32]>,

    has_delegations: bool,
    flat: bool,

    axfr_wire: Arc<OnceLock<Option<Box<[Box<[u8]>]>>>>,
    digest: Option<source::SourceDigest>,
    home: source::ZoneHome,
    share: Arc<Share>,
}

impl Zone {
    pub fn source_digest(&self) -> Option<source::SourceDigest> {
        self.digest
    }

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

    pub(crate) fn same_build(&self, other: &Zone) -> bool {
        Arc::ptr_eq(&self.records, &other.records)
    }

    pub fn same_content(&self, other: &Zone) -> bool {
        self.same_build(other)
            || (self.digest.is_some()
                && self.digest == other.digest
                && self.home.origin == other.home.origin)
    }

    pub fn same_records(&self, other: &Zone, counted: impl Fn(RecordType) -> bool) -> bool {
        fn owners<'a>(
            zone: &'a Zone,
            counted: &'a impl Fn(RecordType) -> bool,
        ) -> impl Iterator<Item = (&'a [u8], Vec<(u16, u32, Vec<u8>)>)> {
            zone.owners().filter_map(|(owner, records)| {
                let name = Name::from_uncompressed_wire(owner)?;
                let mut held: Vec<_> = records
                    .iter()
                    .filter(|record| counted(record.rtype()))
                    .filter_map(|record| zone.at_name(record, &name))
                    .map(|record| (record.rtype.0, record.ttl, record.rdata.canonical()))
                    .collect();
                held.sort_unstable();
                (!held.is_empty()).then_some((owner, held))
            })
        }
        owners(self, &counted).eq(owners(other, &counted))
    }

    pub fn origin(&self) -> &Name {
        &self.origin
    }

    pub fn soa(&self) -> &Soa {
        &self.soa
    }

    pub fn soa_record(&self) -> Record {
        Record::new(
            self.origin.clone(),
            self.soa_ttl,
            RData::soa(self.soa.clone()),
        )
    }

    pub fn rrset_ttl(&self, owner: &Name, rtype: RecordType) -> Option<u32> {
        let record = stored_rrset(self.owner(owner)?, rtype).first()?;
        let full = record.full(&self.others);
        Some(full.map_or_else(|| record.ttl(), |full| full.ttl))
    }

    pub fn contains(&self, qname: &Name) -> bool {
        qname.ends_with_ignore_case(&self.origin)
    }
}

#[cfg(test)]
#[path = "../tests/unit/root.rs"]
mod tests;
