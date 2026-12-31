use std::alloc::System;

use onetdns_core::fuzz::Rng;
use onetdns_core::test_alloc::Counting;
use onetdns_dnssec::{
    nsec3_ds_absence_proof, nsec3_name_nonexistent_proof, nsec3_nodata_proof,
    nsec3_wildcard_expansion_proof, nsec_name_nonexistent_proof, nsec_nodata_proof,
    nsec_wildcard_expansion_proof,
};
use onetdns_proto::{Name, RData, Record, RecordType};

use crate::parse::parse_zone;
use crate::sql::Query;
use crate::Zone;

#[global_allocator]
static ALLOCATOR: Counting<System> = Counting(System);

const ZONE: &str = r#"
$ORIGIN example.com.
$TTL 3600
@        IN SOA ns1.example.com. admin.example.com. (
                2024010101 7200 3600 1209600 3600 )
@        IN NS   ns1.example.com.
@        IN NS   ns2.example.com.
@        IN A    192.0.2.1
ns1      IN A    192.0.2.10
ns2      IN A    192.0.2.11
www      IN A    192.0.2.2
www      IN AAAA 2001:db8::2
ftp      IN CNAME www
mail     IN MX   10 mailhost
mailhost IN A    192.0.2.3
*.wild   IN A    192.0.2.99
sub      IN NS   ns1.sub.example.com.
sub      IN TYPE43 \# 4 000d0200
ns1.sub  IN A    192.0.2.20
aliascut IN CNAME ns1.sub.example.com.
old      IN DNAME target.example.net.
"#;

pub(super) fn zone() -> Zone {
    parse_zone(ZONE, "example.com").unwrap()
}

pub(super) fn n(s: &str) -> Name {
    Name::from_str(s).unwrap()
}

pub(super) fn random_name(rng: &mut Rng, longest: usize) -> Name {
    const LABELS: [&str; 3] = ["a", "b", "*"];
    let labels = (0..rng.below(longest + 1)).map(|_| LABELS[rng.below(3)]);
    let labels: Vec<&str> = labels.chain(["m", "test"]).collect();
    n(&labels.join("."))
}

fn random_rdata(rng: &mut Rng, index: usize) -> RData {
    let mut target = random_name(rng, 3);
    if rng.below(8) == 0 {
        target = n("out.example");
    }
    match rng.below(12) {
        0 | 1 => RData::Ns(target),
        2 => RData::Dname(target),
        3 | 4 => RData::Cname(target),
        5 => RData::Mx {
            preference: index as u16,
            exchange: target,
        },
        6 => RData::Srv {
            priority: index as u16,
            weight: 0,
            port: 53,
            target,
        },
        7 => RData::Https {
            priority: 1,
            target: if rng.below(2) == 0 {
                Name::root()
            } else {
                target
            },
            params: Box::default(),
        },
        8 => RData::Aaaa(std::net::Ipv6Addr::from(index as u128)),
        9 => RData::Unknown(RecordType::DS.0, vec![0, index as u8, 13, 2, 1]),
        _ => RData::A(std::net::Ipv4Addr::from(index as u32)),
    }
}

pub(super) fn random_zone(rng: &mut Rng) -> (Vec<Record>, Zone) {
    let origin = n("m.test");
    loop {
        let mut soa = zone().soa;
        soa.minimum = [30, 90][rng.below(2)];
        let mut records = vec![
            Record::new(origin.clone(), 60, RData::Soa(Box::new(soa))),
            Record::new(origin.clone(), 60, RData::Ns(n("ns.other.test"))),
        ];
        for index in 0..rng.below(10) {
            let rdata = random_rdata(rng, index);
            records.push(Record::new(random_name(rng, 3), 60, rdata));
        }
        if let Ok(zone) = Zone::from_records(records.clone()) {
            return (records, zone);
        }
    }
}

pub(super) enum Lacks {
    Name,
    Type(RecordType),
    Itself(usize),
}

pub(super) fn proven(records: &[Record], name: &Name, lacks: &Lacks) -> Option<Vec<Record>> {
    let nsec3 = records.iter().any(|r| r.rtype == RecordType::NSEC3);
    match (lacks, nsec3) {
        (Lacks::Name, false) => nsec_name_nonexistent_proof(records, name),
        (Lacks::Name, true) => nsec3_name_nonexistent_proof(records, name),
        (Lacks::Type(rtype), false) => nsec_nodata_proof(records, name, rtype.0),
        (Lacks::Type(RecordType::DS), true) => nsec3_ds_absence_proof(records, name),
        (Lacks::Type(rtype), true) => nsec3_nodata_proof(records, name, rtype.0),
        (Lacks::Itself(labels), false) => nsec_wildcard_expansion_proof(records, name, *labels),
        (Lacks::Itself(labels), true) => nsec3_wildcard_expansion_proof(records, name, *labels),
    }
}

pub(super) fn rows(conn: &mut impl Query) -> Result<Vec<(String, String)>, String> {
    let mut rows = Vec::new();
    conn.rows("SELECT origin, zone FROM zones", &mut |origin, zone| {
        rows.push((origin.to_string(), zone.to_string()));
        Ok(())
    })?;
    Ok(rows)
}
