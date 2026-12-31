use super::*;
use onetdns_core::fuzz::Rng;
use onetdns_core::test_alloc::allocations;
use onetdns_dnssec::sign::{sign_zone, ZoneSigner};
use onetdns_proto::alias::{answers_question, MAX_ALIASES};
use onetdns_proto::{Message, Name, Record};

use crate::parse::parse_zone;
use crate::testing::{n, random_name, random_zone};
use crate::{Response, ZoneStore};

const TYPES: [RecordType; 14] = [
    RecordType::A,
    RecordType::NS,
    RecordType::CNAME,
    RecordType::SOA,
    RecordType::MX,
    RecordType::TXT,
    RecordType::AAAA,
    RecordType::SRV,
    RecordType::DNAME,
    RecordType::DS,
    RecordType::RRSIG,
    RecordType::NSEC,
    RecordType::HTTPS,
    RecordType::ANY,
];

fn asking<'a>(name: &'a Name, key: &'a [u8], qtype: RecordType, signed: bool) -> WireRequest<'a> {
    WireRequest {
        id: 0x1234,
        flags: 0x0110,
        name: name.as_uncompressed_wire(),
        key,
        qtype,
        edns: signed.then_some(WireEdns {
            udp_payload: 1232,
            dnssec_ok: true,
        }),
        minimal: false,
    }
}

impl ZoneStore {
    fn write_answer(&self, request: &WireRequest, out: &mut Writer) -> bool {
        let zone = self.zone_answering_key(request.key, request.qtype);
        zone.unwrap().write_answer(request, out)
    }
}

fn written(store: &ZoneStore, request: &WireRequest, limit: usize) -> Option<Vec<u8>> {
    let mut out = Writer::with_limit(limit);
    out.push_bytes(b"left over");
    let answered = store.write_answer(request, &mut out);
    assert_eq!(answered, !out.buf.is_empty());
    answered.then_some(out.buf)
}

fn structured(store: &ZoneStore, name: &Name, qtype: RecordType, signed: bool) -> Response {
    let response = if signed {
        store.query_signed(name, qtype)
    } else {
        store.query(name, qtype)
    };
    response.unwrap()
}

#[test]
fn a_written_answer_says_what_the_structured_one_does() {
    let mut rng = Rng::new(0x5749_5245_0000_0641);
    let signer = ZoneSigner::generate(n("m.test"), [7; 32]);
    let (mut longest, mut shortened) = (0, 0);
    for round in 0..600 {
        let (records, zone) = random_zone(&mut rng);
        let signed = round % 3 == 0;
        let zone = if signed {
            Zone::from_records(sign_zone(&records, &signer, 1_700_000_000)).unwrap()
        } else {
            zone
        };
        let store = ZoneStore::from_iter([zone]);
        for _ in 0..40 {
            let name = random_name(&mut rng, 5);
            let qtype = TYPES[rng.below(TYPES.len())];
            let key = name.canonical_key();
            let request = WireRequest {
                minimal: rng.below(2) == 0,
                ..asking(&name, &key, qtype, signed)
            };
            let written = written(&store, &request, usize::MAX);
            if qtype == RecordType::ANY {
                assert_eq!(written, None);
                continue;
            }
            let written = written.unwrap();
            longest = longest.max(written.len());
            let mut message = Message::parse(&written).unwrap();
            let mut expected = structured(&store, &name, qtype, signed);
            let answers = &expected.answers;
            if request.minimal && expected.rcode == 0 && answers_question(&message, answers) {
                shortened += usize::from(!expected.additional.is_empty());
                expected.additional.clear();
            }
            assert_eq!(message.dnssec_ok(), signed);
            let opt = message.additionals.pop_if(|r| r.rtype == RecordType::OPT);
            assert_eq!(opt.is_some(), signed);
            let header = &message.header;
            assert_eq!(header.id, 0x1234);
            assert!(header.response && header.recursion_desired && header.checking_disabled);
            assert!(!header.recursion_available && !header.truncated);
            let said = Response {
                rcode: header.rcode as u8,
                authoritative: header.authoritative,
                answers: message.answers,
                authority: message.authorities,
                additional: message.additionals,
            };
            assert_eq!(said, expected, "{name} {qtype:?} {records:?}");
        }
    }
    assert!(longest > 1000, "가장 긴 답이 {longest}바이트입니다");
    assert!(shortened > 0);
}

#[test]
fn a_question_comes_back_as_it_was_asked() {
    let zone = parse_zone(
        "$ORIGIN fast.test.\n$TTL 300\n@ SOA ns admin 1 300 60 3600 60\n@ NS ns\nns A 192.0.2.53\n",
        "fast.test",
    );
    let store = ZoneStore::from_iter([zone.unwrap()]);
    for (name, rcode) in [("nS.fAsT.tEsT", 0), ("mISSing.FAST.test", 3)] {
        let name = n(name);
        let key = name.canonical_key();
        let wire = written(&store, &asking(&name, &key, RecordType::A, false), 512).unwrap();
        let message = Message::parse(&wire).unwrap();
        assert_eq!(message.questions[0].name, name);
        assert_eq!(message.questions[0].qtype, RecordType::A);
        assert_eq!(message.header.rcode, rcode);
        let owners = message.answers.iter().chain(&message.authorities);
        for owner in owners.map(|record| record.name.to_string()) {
            assert!(name.to_string().ends_with(&owner), "{owner}");
        }
    }
}

#[test]
fn the_root_owns_a_record_in_one_byte() {
    let text = "@ 60 SOA ns admin 1 300 60 3600 60\n@ 60 NS ns\n";
    let store = ZoneStore::from_iter([parse_zone(text, ".").unwrap()]);
    let root = Name::root();
    let wire = written(&store, &asking(&root, &[0], RecordType::NS, false), 512).unwrap();
    assert_eq!(wire.len(), 12 + 5 + 1 + 10 + 4);
}

#[test]
fn an_answer_over_the_limit_leaves_nothing() {
    let mut text = String::from(
        "$ORIGIN wide.test.\n$TTL 300\n@ SOA ns admin 1 300 60 3600 60\n@ NS ns\nns A 192.0.2.53\n",
    );
    for last in 1..=64 {
        text.push_str(&format!("many A 192.0.2.{last}\n"));
    }
    let store = ZoneStore::from_iter([parse_zone(&text, "wide.test").unwrap()]);
    let name = n("many.wide.test");
    let key = name.canonical_key();
    let request = asking(&name, &key, RecordType::A, true);
    let len = 12 + key.len() + 4 + 64 * 16 + 11;
    assert_eq!(written(&store, &request, len).unwrap().len(), len);
    for limit in [0, 11, 12, 40, 512, len - 11, len - 1] {
        assert_eq!(written(&store, &request, limit), None, "{limit}");
    }
}

#[test]
fn an_answer_takes_no_memory() {
    let mut rng = Rng::new(0x5749_5245_0000_0642);
    let signer = ZoneSigner::generate(n("m.test"), [7; 32]);
    let mut out = Writer::with_limit(usize::MAX);
    out.buf.reserve(usize::from(u16::MAX));
    for _ in 0..60 {
        let (records, _) = random_zone(&mut rng);
        let signed = sign_zone(&records, &signer, 1_700_000_000);
        let store = ZoneStore::from_iter([Zone::from_records(signed).unwrap()]);
        for _ in 0..40 {
            let name = random_name(&mut rng, 5);
            let qtype = TYPES[rng.below(TYPES.len() - 1)];
            let key = name.canonical_key();
            let request = asking(&name, &key, qtype, true);
            assert!(store.write_answer(&request, &mut out));
            let answers = Message::parse(&out.buf).unwrap().answers;
            let is_alias = |record: &&Record| record.rtype == RecordType::CNAME;
            // A loop of growing names outgrows what the writer keeps between messages.
            if answers.iter().filter(is_alias).count() == MAX_ALIASES {
                continue;
            }
            let before = allocations();
            assert!(store.write_answer(&request, &mut out));
            assert_eq!(allocations(), before, "{name} {qtype:?} {records:?}");
        }
    }
}
