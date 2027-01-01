use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use onetdns_core::test_scratch::ScratchDir;
use onetdns_proto::{Edns, EdnsOptions, Message, RecordType};

use super::*;

fn baked(lines: &[String], edns: Option<&Edns>) -> Result<Vec<Vec<u8>>, String> {
    let dir = ScratchDir::new();
    let path = dir.join("queries.txt");
    std::fs::write(&path, lines.join("\n")).unwrap();
    bake_queries(path.to_str().unwrap(), edns)
}

fn args(text: &str) -> Result<Plan, String> {
    parse_args(text.split_whitespace().map(str::to_string))
}

#[test]
fn every_latency_falls_in_its_bucket() {
    let mut values: Vec<u64> = (0..5_000).collect();
    values.extend((0..64).flat_map(|bit| {
        let power = 1u64 << bit;
        [power - 1, power, power + 1, power.saturating_mul(3) / 2]
    }));
    values.push(u64::MAX);
    for micros in values {
        let index = bucket(micros);
        assert!(index < BUCKETS, "{micros}");
        let (lower, upper) = bucket_bounds(index);
        assert!(
            lower <= micros && (micros < upper || upper == u64::MAX),
            "{micros}"
        );
        assert!(upper - lower <= (lower >> SUB_BITS).max(1), "{micros}");
    }
}

#[test]
fn arguments_keep_their_defaults_and_read_every_flag() {
    let plan = args("-d q.txt").unwrap();
    assert_eq!(plan.deadline, Some(Duration::from_secs(10)));
    assert_eq!((plan.threads, plan.sockets, plan.outstanding), (4, 1, 64));
    assert_eq!((plan.rate, plan.passes, plan.edns), (None, 0, None));
    assert_eq!(
        (plan.transport, plan.per_connection),
        (Transport::Udp, None)
    );
    let plan = args("-s 127.0.0.2:53 -d q.txt -l 0 -n 1 -T 3 --sockets 8 -c 16 -Q 2500 -t 0.5 -e")
        .unwrap();
    assert_eq!(plan.server, SocketAddr::from(([127, 0, 0, 2], 53)));
    assert_eq!(plan.deadline, None);
    assert_eq!((plan.threads, plan.sockets, plan.outstanding), (3, 8, 16));
    assert_eq!((plan.rate, plan.passes), (Some(2500.0), 1));
    let edns = plan.edns.unwrap();
    assert_eq!(edns.udp_payload, EDNS_PAYLOAD);
    assert!(edns.options.is_empty());
    assert_eq!(plan.timeout, Duration::from_millis(500));
    let plan = args("-d q.txt -m doh3 --queries-per-conn 5").unwrap();
    assert_eq!(
        (plan.transport, plan.per_connection),
        (Transport::Doh3, Some(5))
    );
    let plan = args("-d q.txt --option 10:0102030405060708 --option 8:00010000").unwrap();
    let mut options = EdnsOptions::default();
    options.push(10, &[1, 2, 3, 4, 5, 6, 7, 8]);
    options.push(8, &[0, 1, 0, 0]);
    let edns = plan.edns.unwrap();
    assert_eq!((edns.udp_payload, edns.options), (EDNS_PAYLOAD, options));
}

#[test]
fn arguments_outside_their_range_are_refused() {
    for bad in [
        "-l 5",
        "-d q.txt -T 0",
        "-d q.txt --sockets 0",
        "-d q.txt -c 0",
        "-d q.txt -c 65537",
        "-d q.txt -l 0",
        "-d q.txt -l -1",
        "-d q.txt -t 0",
        "-d q.txt -t nan",
        "-d q.txt -Q 0",
        "-d q.txt -Q inf",
        "-d q.txt -m tcp",
        "-d q.txt -m doq --queries-per-conn 0",
        "-d q.txt --queries-per-conn 1",
        "-d q.txt -x 1",
        "-d q.txt --option 10",
        "-d q.txt --option 70000:00",
        "-d q.txt --option 10:0",
        "-d",
    ] {
        assert!(args(bad).is_err(), "{bad}");
    }
}

#[test]
fn queries_are_encoded_with_their_type_and_optional_edns() {
    let lines = ["# comment", "a.example A", "b.example HTTPS", "c.example"].map(String::from);
    let plain = baked(&lines, None).unwrap();
    let types: Vec<RecordType> = plain
        .iter()
        .map(|wire| Message::parse(wire).unwrap().asked().qtype)
        .collect();
    assert_eq!(types, [RecordType::A, RecordType::HTTPS, RecordType::A]);
    for wire in &plain {
        assert!(Message::parse(wire).unwrap().edns.is_none());
    }
    let edns = args("-d q.txt --option 3:").unwrap().edns;
    assert!(edns.is_some());
    for wire in &baked(&lines, edns.as_ref()).unwrap() {
        assert_eq!(Message::parse(wire).unwrap().edns, edns);
    }
    assert!(baked(&["a.example NOSUCHTYPE".to_string()], None).is_err());
}

/// `x` names get NXDOMAIN, `drop` names nothing, and `deaf` ignores one source port.
fn responder(
    stop: &AtomicBool,
    deaf: bool,
) -> (SocketAddr, impl FnOnce() -> HashMap<u16, u64> + Send + '_) {
    let serving = onetdns_core::udp::bind(([127, 0, 0, 1], 0)).unwrap();
    serving
        .set_read_timeout(Some(Duration::from_millis(20)))
        .unwrap();
    let address = serving.local_addr().unwrap();
    let serve = move || {
        let mut heard = HashMap::new();
        let mut ignored = None;
        let mut buf = [0u8; RECV_BUF];
        while !stop.load(Ordering::Relaxed) {
            let Ok((len, from)) = serving.recv_from(&mut buf) else {
                continue;
            };
            *heard.entry(from.port()).or_insert(0) += 1;
            if deaf && *ignored.get_or_insert(from.port()) == from.port() {
                continue;
            }
            let label = &buf[13..13 + usize::from(buf[12])];
            let (dropped, nxdomain) = (label.starts_with(b"drop"), label.starts_with(b"x"));
            if dropped {
                continue;
            }
            buf[2] |= 0x80;
            if nxdomain {
                buf[3] = (buf[3] & 0xF0) | 3;
            }
            serving.send_to(&buf[..len], from).unwrap();
        }
        heard
    };
    (address, serve)
}

fn run_against_responder(
    queries: &[Vec<u8>],
    deaf: bool,
    adjust: impl FnOnce(&mut Plan),
) -> (Tally, HashMap<u16, u64>) {
    let stop = AtomicBool::new(false);
    let (address, serve) = responder(&stop, deaf);
    let mut plan = args(&format!("-s {address} -d unused")).unwrap();
    plan.threads = 2;
    plan.sockets = 3;
    plan.outstanding = 4;
    plan.timeout = Duration::from_millis(100);
    adjust(&mut plan);
    std::thread::scope(|scope| {
        let serving = scope.spawn(serve);
        let tally = drive(&plan, queries).unwrap();
        stop.store(true, Ordering::Relaxed);
        (tally, serving.join().unwrap())
    })
}

#[test]
fn answers_losses_and_rcodes_are_counted_once_each() {
    let lines: Vec<String> = (0..45)
        .map(|i| match i % 9 {
            0 | 4 => format!("x{i}.test A"),
            8 => format!("drop{i}.test A"),
            _ => format!("a{i}.test AAAA"),
        })
        .collect();
    let queries = baked(&lines, None).unwrap();
    let (tally, _) = run_against_responder(&queries, false, |plan| {
        plan.deadline = None;
        plan.passes = 1;
    });
    assert_eq!(tally.sent, 45);
    assert_eq!((tally.completed, tally.lost, tally.unmatched), (40, 5, 0));
    assert_eq!((tally.rcodes[0], tally.rcodes[3]), (30, 10));
    assert_eq!(tally.buckets.iter().sum::<u64>(), 40);
}

#[test]
fn a_fixed_rate_never_runs_ahead_of_its_schedule_and_rotates_its_sockets() {
    let queries = baked(&["a.test A".to_string()], None).unwrap();
    let (tally, heard) = run_against_responder(&queries, false, |plan| {
        plan.threads = 1;
        plan.sockets = 4;
        plan.outstanding = 64;
        plan.deadline = Some(Duration::from_millis(250));
        plan.rate = Some(400.0);
    });
    assert!((50..=100).contains(&tally.sent), "{}", tally.sent);
    assert_eq!(tally.completed, tally.sent);
    assert_eq!(heard.len(), 4, "{heard:?}");
    let (least, most) = (heard.values().min().unwrap(), heard.values().max().unwrap());
    assert!(most - least <= 1, "{heard:?}");
}

#[test]
fn a_closed_loop_asks_again_on_the_socket_that_answered() {
    let queries = baked(&["a.test A".to_string()], None).unwrap();
    let (tally, heard) = run_against_responder(&queries, true, |plan| {
        plan.threads = 1;
        plan.sockets = 2;
        plan.deadline = Some(Duration::from_millis(250));
    });
    let (quiet, answering) = (heard.values().min().unwrap(), heard.values().max().unwrap());
    // The unanswered port's two slots wait out a 100 ms timeout each time.
    assert!(
        *quiet <= 6 && tally.lost == *quiet,
        "{heard:?} lost {}",
        tally.lost
    );
    assert!(*answering > 100 * quiet, "{heard:?}");
}
