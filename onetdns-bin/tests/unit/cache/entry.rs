use super::*;
use std::time::Duration;

use onetdns_core::policy::{CnameTarget, RewriteTarget};
use onetdns_core::Hashed;
use onetdns_proto::{Message, Name, RecordType};

use crate::cache::key::{FlightKey, NormalizedRequestKey};
use crate::cache::testing::{address, query, OLD};

impl Entry {
    /// A copy that came `age` ago.
    pub(in crate::cache) fn backdated(&self, key: KeyRef<'_>, age: Duration) -> Option<Box<Self>> {
        let mut copy = Self::new(Content {
            kind: self.kind(),
            key,
            wire: self.wire(),
            ede: self.ede(),
            inserted: crate::testing::ago(age),
            lifetime_secs: self.lifetime_secs(),
            marks: self.marks().copy(),
        })?;
        copy.head.vouched = AtomicU64::new(self.head.vouched.load(Ordering::Relaxed));
        Some(copy)
    }
}

fn key_of(request: &Message) -> FlightKey {
    NormalizedRequestKey::from_request(request)
        .unwrap()
        .into_owned()
}

fn hashed(key: &FlightKey) -> KeyRef<'_> {
    Hashed::by(&std::hash::RandomState::new(), key.as_slice())
}

/// The answer as an entry holds it.
fn wire_of(request: &Message, ttl: u32) -> Vec<u8> {
    let mut answer = address(request, ttl, OLD);
    answer.header.id = 0;
    answer.try_encode().unwrap()
}

fn entry(request: &Message, kind: Kind<'_>, ede: &[u8]) -> Box<Entry> {
    let key = key_of(request);
    let content = Content {
        kind,
        key: hashed(&key),
        wire: &wire_of(request, 300),
        ede,
        inserted: Uptime::now(),
        lifetime_secs: 300,
        marks: Marks::default(),
    };
    Entry::new(content).unwrap()
}

#[cfg(target_pointer_width = "64")]
#[test]
fn an_entry_adds_one_cache_line_to_its_answer() {
    assert_eq!(size_of::<Head>(), 64, "항목의 머리가 커졌습니다");
    let request = query("size.example");
    let kept = entry(&request, Kind::Answer, &[]);
    let answer = wire_of(&request, 300).len();
    assert_eq!(kept.footprint(), 64 + answer.next_multiple_of(8));
}

#[test]
fn an_entry_gives_back_what_it_was_made_of() {
    let name = Name::from_str("target.example").unwrap();
    let rewrite = FilterVerdict::Rewrite(RewriteTarget::Cname(CnameTarget::Name(name)));
    let mut asked = query("made.example");
    let mut options = onetdns_proto::Edns::default();
    options.options.push((8, vec![0, 1, 24, 0, 192, 0, 2]));
    asked.additionals.push(options.try_to_record().unwrap());
    for request in [query("made.example"), asked] {
        let key = key_of(&request);
        for ede in [&[][..], b"four reasons"] {
            for kind in [
                Kind::Answer,
                Kind::Local,
                Kind::Failure,
                Kind::Ruled(&rewrite),
                Kind::Ruled(&FilterVerdict::Drop),
            ] {
                let kept = entry(&request, kind, ede);
                assert_eq!(format!("{:?}", kept.kind()), format!("{kind:?}"));
                assert_eq!(kept.wire(), wire_of(&request, 300));
                assert_eq!(kept.ede(), ede);
                assert!(kept.is_for(key.as_slice()), "{kind:?}");
            }
        }
    }
}

#[test]
fn an_entry_is_for_its_own_key_alone() {
    let with_option = |code| {
        let mut request = query("mine.example");
        let mut edns = onetdns_proto::Edns::default();
        edns.options.push((code, vec![1, 2, 3]));
        request.additionals.push(edns.try_to_record().unwrap());
        request
    };
    let mut other_type = query("mine.example");
    other_type.questions[0].qtype = RecordType::AAAA;
    let mut other_class = query("mine.example");
    other_class.questions[0].qclass = onetdns_proto::DnsClass(3);
    let mut other_flags = query("mine.example");
    other_flags.header.checking_disabled = true;
    let asked = [
        query("mine.example"),
        query("mind.example"),
        query("mine.example.example"),
        other_type,
        other_class,
        other_flags,
        with_option(65_001),
        with_option(65_002),
    ];
    let keys: Vec<_> = asked.iter().map(key_of).collect();
    for (at, request) in asked.iter().enumerate() {
        let kept = entry(request, Kind::Answer, &[]);
        for (other, key) in keys.iter().enumerate() {
            assert_eq!(kept.is_for(key.as_slice()), at == other, "{at}, {other}");
        }
    }
    assert!(!entry(&asked[0], Kind::Answer, &[]).is_for(&[]));
}

#[test]
fn an_entry_counts_and_frees_the_rule_it_holds() {
    use onetdns_core::test_alloc::held;

    let long = "a-name-too-long-to-share-a-small-block.with-more-labels.example";
    let name = Name::from_str(long).unwrap();
    let rewrite =
        FilterVerdict::Rewrite(RewriteTarget::Records(vec![onetdns_proto::RData::Cname(
            name,
        )]));
    let request = query("ruled.example");
    let before = held();
    let kept = entry(&request, Kind::Ruled(&rewrite), &[]);
    assert_eq!(kept.footprint(), size_of_val(&*kept) + rewrite.heap_bytes());
    assert!(rewrite.heap_bytes() > long.len());
    drop(kept);
    assert_eq!(held(), before);
}

#[test]
fn an_answer_ages_by_whole_seconds_and_never_turns_young() {
    let kept = entry(&query("age.example"), Kind::Answer, &[]);
    let inserted = kept.head.inserted;
    let aged = |nanos| kept.age(inserted + Duration::from_nanos(nanos));
    assert_eq!([aged(4_999_999_999), aged(5_000_000_000)], [4, 5]);
    let earlier = inserted.checked_sub(Duration::from_nanos(1)).unwrap();
    assert_eq!(kept.age(earlier), 0);
    assert!(kept.is_expired_at(kept.age(inserted + Duration::MAX)));

    let local = entry(&query("age.example"), Kind::Local, &[]);
    assert_eq!(local.age(inserted + Duration::from_secs(400)), 0);
}

#[test]
fn a_copy_has_the_client_s_id_and_spelling_and_the_ttls_that_are_left() {
    let request = query("host.example");
    let mut answer = address(&request, 300, OLD);
    let glue = |ttl| crate::cache::testing::rec("glue.example", ttl);
    answer.additionals = vec![glue(400), glue(10)];
    answer.header.id = 0;
    let kept = Entry::new(Content {
        kind: Kind::Answer,
        key: hashed(&key_of(&request)),
        wire: &answer.try_encode().unwrap(),
        ede: &[],
        inserted: Uptime::now(),
        lifetime_secs: 300,
        marks: Marks::default(),
    });
    let kept = kept.unwrap();
    let asked = Name::from_str("HOST.Example").unwrap();
    let name = asked.as_uncompressed_wire();
    let mut out = Writer::with_limit(1232);
    for (age, left) in [
        (0, [300, 400, 10]),
        (1, [299, 399, 9]),
        (10, [290, 390, 0]),
        (20, [280, 380, 0]),
    ] {
        kept.copy_to([0x12, 0x34], name, age, &mut out);
        let copy = Message::parse(&out.buf).unwrap();
        assert_eq!(copy.header.id, 0x1234);
        assert_eq!(copy.questions[0].name, asked);
        let ttls = copy.answers.iter().chain(&copy.additionals);
        assert_eq!(ttls.map(|record| record.ttl).collect::<Vec<_>>(), left);
    }
}

#[test]
fn an_answer_longer_than_a_message_is_not_held() {
    let request = query("long.example");
    let key = key_of(&request);
    for (wire, ede) in [(65_536, 0), (100, 65_536)] {
        let content = Content {
            kind: Kind::Answer,
            key: hashed(&key),
            wire: &vec![0; wire],
            ede: &vec![0; ede],
            inserted: Uptime::now(),
            lifetime_secs: 300,
            marks: Marks::default(),
        };
        assert!(Entry::new(content).is_none());
    }
}
