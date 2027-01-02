use super::*;

use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::{mpsc, Mutex};

use onetdns_proto::{RData, Record, ResponseCode};

use crate::layers::testing::query;
use crate::testing::{over, Resolver};

struct HeldUpstream {
    entered: Mutex<Option<mpsc::Sender<()>>>,
    release: Mutex<mpsc::Receiver<()>>,
    calls: AtomicUsize,
}

impl Resolver for HeldUpstream {
    fn resolve(&self, req: &Message) -> Option<Message> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let entered = self.entered.lock().unwrap().take();
        if let Some(entered) = entered {
            entered.send(()).unwrap();
            self.release.lock().unwrap().recv().unwrap();
        }
        let q = req.question.as_ref()?;
        let mut response =
            crate::layers::answer_message(req.header.id, q.name.clone(), q.qtype, vec![]);
        response.answers.push(Record::new(
            q.name.clone(),
            300,
            RData::Ptr(Name::from_str("printer.lan").unwrap()),
        ));
        Some(response)
    }
}

#[test]
fn a_local_only_flush_is_not_undone_by_an_in_flight_answer() {
    let (entered_tx, entered_rx) = mpsc::channel();
    let (release_tx, release_rx) = mpsc::channel();
    let upstream = Arc::new(HeldUpstream {
        entered: Mutex::new(Some(entered_tx)),
        release: Mutex::new(release_rx),
        calls: AtomicUsize::new(0),
    });
    let names = Arc::new(LocalOnlyNames::new(false, false, false));
    let cache = over(
        over(
            upstream.clone(),
            LocalOnlyLayer::new(names.clone(), Arc::new(AtomicU32::new(10))),
        ),
        crate::cache::CacheLayer::new(64, 1, 0, 86_400, 0, 86_400),
    );
    let handle = cache.handle().clone();
    let chain = Arc::new(cache);
    let request = query("1.0.168.192.in-addr.arpa", RecordType::PTR);
    let in_flight = {
        let chain = chain.clone();
        let request = request.clone();
        std::thread::spawn(move || chain.resolve(&request))
    };

    entered_rx.recv().unwrap();
    names.set(false, true, false);
    handle.clear();
    release_tx.send(()).unwrap();
    in_flight
        .join()
        .unwrap()
        .expect("붙잡혔던 질의도 답은 받아야 합니다");

    let after = chain.resolve(&request).expect("답");
    assert_eq!(
        after.header.rcode,
        ResponseCode::NXDomain.0,
        "비운 뒤에 도착한 이전 설정의 답이 캐시에 남았습니다"
    );
    assert_eq!(
        upstream.calls.load(Ordering::SeqCst),
        1,
        "켜진 범주의 이름이 업스트림으로 나갔습니다"
    );
}

fn blocked_by(names: LocalOnlyNames) -> impl Fn(&str, RecordType) -> bool {
    let layer = LocalOnlyLayer::new(Arc::new(names), Arc::new(AtomicU32::new(10)));
    move |name, qtype| layer.blocked(&Name::from_str(name).unwrap(), qtype)
}

#[test]
fn each_switch_keeps_its_own_names_here() {
    let single = blocked_by(LocalOnlyNames::new(true, false, false));
    let private = blocked_by(LocalOnlyNames::new(false, true, false));
    let empty = blocked_by(LocalOnlyNames::new(false, false, true));
    for (name, expected) in [
        ("wpad", [true, false, false]),
        ("foo.bar", [false, false, false]),
        ("1.0.168.192.in-addr.arpa", [false, true, true]),
        ("5.10.IN-ADDR.arpa", [false, true, true]),
        ("255.10.in-addr.arpa", [false, true, true]),
        ("256.10.in-addr.arpa", [false, false, true]),
        ("16.172.in-addr.arpa", [false, true, true]),
        ("9.31.172.in-addr.arpa", [false, true, true]),
        ("15.172.in-addr.arpa", [false, false, false]),
        ("32.172.in-addr.arpa", [false, false, false]),
        ("8.8.8.8.in-addr.arpa", [false, false, false]),
        (
            "lb._dns-sd._udp.0.1.168.192.in-addr.arpa",
            [false, false, true],
        ),
        ("1.0.64.100.in-addr.arpa", [false, false, true]),
        ("1.0.127.100.in-addr.arpa", [false, false, true]),
        ("1.0.63.100.in-addr.arpa", [false, false, false]),
        ("1.0.128.100.in-addr.arpa", [false, false, false]),
        ("1.2.0.192.in-addr.arpa", [false, false, true]),
        ("d.f.ip6.arpa", [false, true, true]),
        ("a.e.f.ip6.arpa", [false, true, true]),
        ("c.e.f.ip6.arpa", [false, false, false]),
        ("1.0.0.2.ip6.arpa", [false, false, false]),
        ("8.b.d.0.1.0.0.2.ip6.arpa", [false, false, true]),
        ("9.b.d.0.1.0.0.2.ip6.arpa", [false, false, false]),
        ("home.arpa", [false, false, true]),
        ("nas.home.arpa", [false, false, true]),
        ("example.com", [false, false, false]),
    ] {
        let kept = [&single, &private, &empty].map(|blocked| blocked(name, RecordType::PTR));
        assert_eq!(kept, expected, "{name}");
        assert_eq!(empty(name, RecordType::A), expected[2], "{name}");
        assert!(!private(name, RecordType::A), "{name}");
    }
}

#[test]
fn a_reverse_name_is_of_an_address_only_in_decimal_octets() {
    let below = |label: &str| {
        let name = format!("{label}.168.192.in-addr.arpa");
        is_below_an_address(&Name::from_str(&name).unwrap())
    };
    assert!(!below("0") && !below("255"));
    for label in ["256", "+1", "1/", "1:", "_tcp"] {
        assert!(below(label), "{label}");
    }
}

#[test]
fn the_loopback_and_the_unspecified_address_have_empty_zones() {
    let empty = blocked_by(LocalOnlyNames::new(false, false, true));
    let reverse = |address: std::net::Ipv6Addr| {
        let digits = format!("{:032x}", u128::from(address));
        let digits = digits.chars().rev().map(|digit| format!("{digit}."));
        digits.collect::<String>() + "ip6.arpa"
    };
    for (address, expected) in [("::", true), ("::1", true), ("::2", false)] {
        let name = reverse(address.parse().unwrap());
        assert_eq!(empty(&name, RecordType::PTR), expected, "{address}");
    }
}
