use super::*;
use crate::Name;

#[test]
/// RFC 3597 lists the obsolete types whose names a signer lowercases. NSAP-PTR is not among
/// them, and bytes that do not follow the type's layout are taken as they are.
fn obsolete_types_lowercase_the_names_rfc_3597_lists() {
    let rp = [1, b'M', 0, 2, b'T', b'x', 0];
    assert_eq!(
        RData::Unknown(17, rp.to_vec()).canonical(),
        [1, b'm', 0, 2, b't', b'x', 0],
        "both RP names must be lowercased"
    );
    let nsap_ptr = [1, b'M', 0];
    assert_eq!(
        RData::Unknown(23, nsap_ptr.to_vec()).canonical(),
        nsap_ptr,
        "the NSAP-PTR name must stay as received"
    );
    let cut_short = [1, b'M'];
    assert_eq!(
        RData::Unknown(17, cut_short.to_vec()).canonical(),
        cut_short,
        "bytes outside the layout must stay as received"
    );
}

#[test]
/// The owner and the names RFC 4034 lists compare without case, the TTL not at all; a name
/// in a type outside that list, such as the SVCB target, keeps its case.
fn records_are_the_same_exactly_when_their_canonical_keys_are() {
    let name = |text: &str| Name::from_str(text).unwrap();
    let mx = |owner: &str, ttl: u32, exchange: &str| {
        Record::new(
            name(owner),
            ttl,
            RData::Mx {
                preference: 10,
                exchange: name(exchange),
            },
        )
    };
    let svcb = |target: &str| {
        Record::new(
            name("svc.test"),
            60,
            RData::Svcb {
                priority: 1,
                target: name(target),
                params: Box::new([]),
            },
        )
    };
    let key = mx("x.test", 60, "Mail.test").canonical_key();
    assert_eq!(key, mx("X.TEST", 300, "mail.TEST").canonical_key());
    assert_ne!(key, mx("x.test", 60, "mail2.test").canonical_key());
    assert_ne!(key, mx("y.test", 60, "mail.test").canonical_key());
    let mut chaos = mx("x.test", 60, "mail.test");
    chaos.class = crate::DnsClass(3);
    assert_ne!(key, chaos.canonical_key());
    assert_ne!(
        svcb("Target.test").canonical_key(),
        svcb("target.test").canonical_key()
    );
}
