//! The zone and names that the tests of several modules share.

use std::alloc::System;

use onetdns_core::test_alloc::Counting;
use onetdns_proto::Name;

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

/// Has a delegation, a wildcard, and a DNAME, for comparing the two paths.
pub(super) fn zone() -> Zone {
    parse_zone(ZONE, "example.com").unwrap()
}

pub(super) fn n(s: &str) -> Name {
    Name::from_str(s).unwrap()
}

pub(super) fn rows(conn: &mut impl Query) -> Result<Vec<(String, String)>, String> {
    let mut rows = Vec::new();
    conn.rows("SELECT origin, zone FROM zones", &mut |origin, zone| {
        rows.push((origin.to_string(), zone.to_string()));
        Ok(())
    })?;
    Ok(rows)
}
