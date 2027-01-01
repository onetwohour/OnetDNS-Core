use super::*;

use std::cell::Cell;
use std::net::Ipv4Addr;
use std::rc::Rc;
use std::time::Instant;

use onetdns_authority::source::SourceDigest;
use onetdns_authority::ZoneStore;
use onetdns_core::fuzz::Rng;
use onetdns_core::poll::Poller;
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::test_time::wait_until;
use onetdns_core::workers::{Closures, Pool};
use onetdns_dnssec::sign::ZoneSigner;
use onetdns_proto::{Question, RData, Record};
use onetdns_resolver::alone::Alone;
use onetdns_resolver::net::LaneNet;
use onetdns_zones::notify::NotifySender;

use crate::testing::{ctx, server};
use crate::NativeServer;

const ZONE: &str = "$ORIGIN skip.test.\n$TTL 300\n\
    @ IN SOA ns admin 10 300 60 86400 60\n@ IN NS ns\nns IN A 10.0.0.1\n\
    a IN A 10.0.0.2\nb IN TXT held\nc.b IN A 10.0.0.3\n";

struct Zoned {
    srv: NativeServer,
    store: Arc<SnapshotCell<ZoneStore>>,
    file: std::path::PathBuf,
    _dir: ScratchDir,
}

impl Zoned {
    fn new(signed: bool) -> Self {
        let dir = ScratchDir::new();
        let file = dir.join("skip.test.zone");
        std::fs::write(&file, ZONE).unwrap();
        let mut zone = onetdns_authority::source::load_zone_file(&file, "skip.test").unwrap();
        let mut srv = server("");
        if signed {
            let signer = ZoneSigner::generate(zone.origin().clone(), [21; 32]);
            let signer = ZoneSigningCtx::nsec(signer);
            let records = signer.plan(zone.all_records().collect(), None).sign();
            zone = Zone::from_records(records)
                .unwrap()
                .with_home(zone.home().clone())
                .with_source_digest(SourceDigest::of(ZONE.as_bytes()));
            srv.edit_authority(|authority| {
                authority.zone_signers = Arc::new([signer].into_iter().collect());
            });
        }
        let store = Arc::new(SnapshotCell::from_pointee(ZoneStore::from_iter([zone])));
        srv = srv.with_xfr(store.clone(), Vec::new());
        srv.edit_authority(|authority| {
            let loopback = "127.0.0.0/8".parse().unwrap();
            authority.update_allow = onetdns_core::NetIndex::new(&[loopback]);
        });
        Self {
            srv,
            store,
            file,
            _dir: dir,
        }
    }

    fn wait_in_line(&self, request: &Message, reply: Reply<(Message, Logged)>) -> bool {
        self.srv.updates.push(Update {
            request: request.clone(),
            raw: None,
            src: ctx().src,
            reply,
        })
    }

    fn answers(&self, updates: &[Message]) -> Vec<Option<u16>> {
        let poller = Poller::new().unwrap();
        let net = Rc::new(LaneNet::new(&poller, &self.srv.blocking));
        let mut asked = Alone::new(&net);
        for (at, request) in updates.iter().enumerate() {
            let answered = net.answered(move |reply| {
                self.wait_in_line(request, reply);
            });
            asked.ask(async move { (at, answered.await) });
            assert!(asked.next(Some(Instant::now())).is_none());
        }
        self.srv.updater().run();
        let mut answers: Vec<_> = std::iter::from_fn(|| asked.next(None)).collect();
        answers.sort_by_key(|(at, _)| *at);
        let rcode = |(_, answer): (usize, Option<(Message, Logged)>)| Some(answer?.0.header.rcode);
        answers.into_iter().map(rcode).collect()
    }

    fn zone(&self) -> Zone {
        self.store.load().zones().next().unwrap().clone()
    }

    fn contents(&self) -> Vec<(String, u16, u32, Vec<u8>)> {
        let mut contents: Vec<_> = self
            .zone()
            .all_records()
            .map(|record| {
                let data = match (&record.rdata, record.rtype) {
                    (RData::Soa(soa), _) => soa.rname.canonical_key(),
                    (_, RecordType::ZONEMD) => Vec::new(),
                    (rdata, RecordType::RRSIG) => rdata.canonical()[..2].to_vec(),
                    (rdata, _) => rdata.canonical(),
                };
                let owner = record.name.to_ascii_lower();
                (owner, record.rtype.0, record.ttl, data)
            })
            .collect();
        contents.sort();
        contents
    }
}

fn name(name: &str) -> Name {
    Name::from_str(name).unwrap()
}

fn update_to(zone: &str, changes: Vec<Record>) -> Message {
    let mut update = Message::default();
    update.header.opcode = 5;
    update.questions.push(Question {
        name: name(zone),
        qtype: RecordType::SOA,
        qclass: DnsClass::IN,
    });
    update.authorities = changes;
    update
}

fn adding(owner: &str, rdata: RData) -> Message {
    update_to("skip.test", vec![Record::new(name(owner), 60, rdata)])
}

fn address(last: u8) -> RData {
    RData::A(Ipv4Addr::new(10, 0, 0, last))
}

fn soa(serial: u32, rname: &str) -> RData {
    RData::soa(onetdns_proto::Soa {
        mname: name("ns.skip.test"),
        rname: name(rname),
        serial,
        refresh: 300,
        retry: 60,
        expire: 86400,
        minimum: 60,
    })
}

fn any_record(rng: &mut Rng) -> Record {
    const OWNERS: [&str; 6] = [
        "skip.test",
        "a.skip.test",
        "A.Skip.Test",
        "b.skip.test",
        "c.b.skip.test",
        "elsewhere.test",
    ];
    let dnskey = [&[1, 1, 3, 13][..], &[7; 64]].concat();
    let zonemd = [&[0, 0, 0, 0, 1, 1][..], &[0; 48]].concat();
    let rdata = match rng.below(12) {
        0..4 => address(2 + rng.below(3) as u8),
        4 => RData::Txt(vec![b"held".to_vec()]),
        5 => RData::Txt(vec![b"new".to_vec()]),
        6 => RData::Cname(name("target.elsewhere.test")),
        7 => RData::Ns(name("ns.skip.test")),
        8 => RData::Ns(name("ns.elsewhere.test")),
        9 => soa(1000, "other.skip.test"),
        10 => RData::Unknown(RecordType::ZONEMD.0, zonemd),
        _ => RData::Unknown(RecordType::DNSKEY.0, dnskey),
    };
    let ttl = [60, 300, 600][rng.below(3)];
    Record::new(name(OWNERS[rng.below(OWNERS.len())]), ttl, rdata)
}

fn bare(record: Record, class: u16, any_type: bool) -> Record {
    let rtype = if any_type {
        RecordType::ANY
    } else {
        record.rtype
    };
    Record {
        name: record.name,
        rtype,
        class: DnsClass(class),
        ttl: 0,
        rdata: RData::Unknown(rtype.0, Vec::new()),
    }
}

fn any_prerequisite(rng: &mut Rng) -> Record {
    let mut record = any_record(rng);
    let made = [RecordType::NSEC, RecordType::RRSIG];
    if rng.below(8) == 0 {
        record.rtype = made[rng.below(2)];
    }
    match rng.below(4) {
        0 if record.rtype == RecordType::SOA => {
            Record::new(record.name, 0, soa(10, "admin.skip.test"))
        }
        0 if record.rdata.record_type() == record.rtype && record.rtype != RecordType::ZONEMD => {
            Record { ttl: 0, ..record }
        }
        1 => bare(record, 254, rng.below(2) == 0),
        _ => bare(record, 255, rng.below(2) == 0),
    }
}

fn any_change(rng: &mut Rng) -> Record {
    let record = any_record(rng);
    match rng.below(8) {
        0 => bare(record, 255, true),
        1 => bare(record, 255, false),
        2 => Record {
            class: DnsClass(254),
            ttl: 0,
            ..record
        },
        _ => record,
    }
}

fn any_update(rng: &mut Rng) -> Message {
    let changes = (0..1 + rng.below(3)).map(|_| any_change(rng)).collect();
    let mut update = update_to("skip.test", changes);
    let prerequisites = rng.below(6).saturating_sub(3);
    update.answers = (0..prerequisites).map(|_| any_prerequisite(rng)).collect();
    update
}

#[test]
fn updates_saved_together_answer_and_leave_what_one_by_one_would() {
    for (seed, signed) in (0..24).zip([false, true].into_iter().cycle()) {
        let mut rng = Rng::new(seed);
        let updates: Vec<Message> = (0..12).map(|_| any_update(&mut rng)).collect();
        let (alone, together) = (Zoned::new(signed), Zoned::new(signed));
        let one_by_one = updates.iter().flat_map(|update| {
            let answered = alone.answers(std::slice::from_ref(update));
            assert_eq!(answered.len(), 1);
            answered
        });
        let one_by_one: Vec<_> = one_by_one.collect();
        assert_eq!(together.answers(&updates), one_by_one, "{seed}");
        assert_eq!(together.contents(), alone.contents(), "{seed}");
        let (saved, reloaded) = (together.zone(), &together.file);
        let reloaded = onetdns_authority::source::load_zone_file(reloaded, "skip.test").unwrap();
        assert!(saved.same_records(&reloaded, |_| true), "{seed}");
    }
}

#[test]
fn one_save_covers_the_updates_that_waited() {
    for signed in [false, true] {
        let mut zoned = Zoned::new(signed);
        zoned.srv.zones.notify = NotifySender::queue_only();
        let updates = [1, 2, 3, 4].map(|last| adding(&format!("n{last}.skip.test"), address(last)));
        assert_eq!(zoned.answers(&updates), [Some(0); 4]);
        assert_eq!(zoned.zone().soa().serial, 11);
        let told = zoned.srv.zones.notify.queued();
        assert_eq!(told, [("skip.test".to_string(), 11)]);
        let mut dependent = adding("later.skip.test", address(9));
        let owner = Record::new(name("n5.skip.test"), 0, address(5));
        dependent.answers.push(bare(owner, 255, true));
        let updates = [adding("n5.skip.test", address(5)), dependent];
        assert_eq!(zoned.answers(&updates), [Some(0); 2]);
        assert_eq!(zoned.zone().soa().serial, 12);
    }
}

#[test]
fn an_update_that_names_the_serial_sees_the_changes_before_it() {
    let zoned = Zoned::new(false);
    let swap = |owner: &str| {
        let mut update = adding(owner, address(7));
        let held = Record::new(name("skip.test"), 0, soa(10, "admin.skip.test"));
        update.answers.push(held);
        update
    };
    let updates = ["one.skip.test", "two.skip.test"].map(swap);
    assert_eq!(zoned.answers(&updates), [Some(0), Some(8)]);
    assert_eq!(zoned.zone().soa().serial, 11);
}

#[test]
fn a_zone_takes_no_second_soa() {
    let zoned = Zoned::new(false);
    let changes = [soa(1000, "other.skip.test"), address(4)];
    let owner = name("a.skip.test");
    let changes = changes.map(|rdata| Record::new(owner.clone(), 300, rdata));
    let update = update_to("skip.test", changes.into());
    assert_eq!(zoned.answers(&[update]), [Some(0)]);
    let zone = zoned.zone();
    assert_eq!(zone.soa().serial, 11);
    assert_eq!(zone.records_at(&owner).count(), 2);
}

#[test]
fn an_update_that_cannot_be_saved_fails_alone() {
    let zoned = Zoned::new(false);
    let mut updates: Vec<Message> = (1..=9)
        .map(|last| adding(&format!("n{last}.skip.test"), address(last)))
        .collect();
    updates[5] = adding("b.skip.test", RData::Dname(name("elsewhere.test")));
    let mut expected = [Some(0); 9];
    expected[5] = Some(ResponseCode::ServFail.0);
    assert_eq!(zoned.answers(&updates), expected);
    let zone = zoned.zone();
    let held = |last: &u8| {
        let owner = name(&format!("n{last}.skip.test"));
        zone.rrset_ttl(&owner, RecordType::A).is_some()
    };
    let kept: Vec<u8> = (1..=9).filter(held).collect();
    assert_eq!(kept, [1, 2, 3, 4, 5, 7, 8, 9]);
    let owner = name("b.skip.test");
    assert!(zone.rrset_ttl(&owner, RecordType::DNAME).is_none());
}

#[test]
fn a_zone_that_cannot_be_saved_changes_for_nobody() {
    let zoned = Zoned::new(false);
    std::fs::write(&zoned.file, ZONE.replace("held", "edited")).unwrap();
    let before = zoned.contents();
    let updates = [1, 2, 3].map(|last| adding(&format!("n{last}.skip.test"), address(last)));
    let failed = Some(ResponseCode::ServFail.0);
    assert_eq!(zoned.answers(&updates), [failed; 3]);
    assert_eq!(zoned.contents(), before);
    assert_eq!(zoned.zone().soa().serial, 10);
}

#[test]
fn a_zone_it_does_not_serve_leaves_the_others_alone() {
    let zoned = Zoned::new(false);
    let elsewhere = update_to("elsewhere.test", Vec::new());
    let updates = [
        elsewhere.clone(),
        adding("n1.skip.test", address(1)),
        elsewhere,
    ];
    assert_eq!(
        zoned.answers(&updates),
        [Some(NOT_AUTH), Some(0), Some(NOT_AUTH)]
    );
}

#[test]
fn only_an_update_that_finds_no_thread_at_work_starts_one() {
    let zoned = Zoned::new(false);
    let poller = Poller::new().unwrap();
    let net = Rc::new(LaneNet::new(&poller, &zoned.srv.blocking));
    let request = adding("n1.skip.test", address(1));
    let (zoned, request) = (&zoned, &request);
    let mut asked = Alone::new(&net);
    let waiting = &zoned.srv.updates;
    let mut starts_thread = || {
        let starts = Rc::new(Cell::new(None));
        let told = starts.clone();
        let push = move |reply| told.set(Some(zoned.wait_in_line(request, reply)));
        asked.ask(net.answered(push));
        while starts.get().is_none() {
            asked.next(Some(Instant::now()));
        }
        starts.get().unwrap()
    };
    assert!(starts_thread());
    assert!(!starts_thread());
    assert_eq!(waiting.take().unwrap().len(), 2);
    assert!(!starts_thread());
    assert_eq!(waiting.take().unwrap().len(), 1);
    assert!(waiting.take().is_none());
    assert!(starts_thread());
    waiting.give_up();
    assert!(starts_thread());
}

#[test]
fn updates_lost_with_their_thread_do_not_stop_the_next() {
    let mut zoned = Zoned::new(false);
    let rcode = |zoned: &Zoned, update: &Message| {
        let answer = zoned.srv.handle(update, &ctx()).unwrap();
        answer.header.rcode
    };
    let serving = std::mem::replace(
        &mut zoned.srv.blocking,
        Pool::without_extras("no-threads", Closures, usize::MAX),
    );
    let update = adding("n1.skip.test", address(1));
    assert_eq!(rcode(&zoned, &update), ResponseCode::ServFail.0);
    assert_eq!(zoned.zone().soa().serial, 10);
    zoned.srv.blocking = serving;
    assert_eq!(rcode(&zoned, &update), 0);
    let waiting = &zoned.srv.updates;
    wait_until("처리한 스레드가 끝나지 않았습니다", || {
        waiting.0.lock_recover().is_none()
    });
}

#[test]
fn a_panic_loses_only_the_updates_of_its_zone() {
    let zoned = Zoned::new(false);
    let poller = Poller::new().unwrap();
    let net = Rc::new(LaneNet::new(&poller, &zoned.srv.blocking));
    let mut asked = Alone::new(&net);
    let updates = Rc::new(std::cell::RefCell::new(Vec::new()));
    for origin in ["lost.test", "skip.test", "lost.test", "also.test"] {
        let held = updates.clone();
        let answered = net.answered(move |reply| {
            held.borrow_mut().push(Update {
                request: update_to(origin, Vec::new()),
                raw: None,
                src: ctx().src,
                reply,
            });
        });
        asked.ask(async move { (origin, answered.await.is_some()) });
        assert!(asked.next(Some(Instant::now())).is_none());
    }
    each_zone(updates.take(), |updates| {
        for update in updates {
            let zone = &update.request.questions[0].name;
            assert_ne!(*zone, name("lost.test"), "lost");
            let response = update_response(&update.request, 0, None);
            update.reply.send((response, None));
        }
    });
    let mut answered: Vec<_> = std::iter::from_fn(|| asked.next(None)).collect();
    answered.sort();
    let lost = ("lost.test", false);
    assert_eq!(
        answered,
        [("also.test", true), lost, lost, ("skip.test", true)]
    );
}
