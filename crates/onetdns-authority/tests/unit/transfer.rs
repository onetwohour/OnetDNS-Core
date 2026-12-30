use super::*;
use crate::testing::{n, zone};

#[test]
fn from_records_roundtrips_axfr() {
    let axfr = zone().axfr_records();
    let z2 = Zone::from_records(axfr).unwrap();
    assert!(z2.origin().eq_ignore_case(&n("example.com")));
    assert_eq!(
        z2.query(&n("www.example.com"), RecordType::A).answers.len(),
        1
    );

    assert_eq!(
        z2.query(&n("example.com"), RecordType::SOA).answers.len(),
        1
    );
}
