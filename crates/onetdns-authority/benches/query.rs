use std::alloc::System;
use std::fmt::Write as _;
use std::hint::black_box;
use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use onetdns_authority::{parse_zone, record_to_master_line, Zone, ZoneStore};
use onetdns_core::test_alloc::{held, peak, Counting};
use onetdns_proto::{Name, RData, Record, RecordType, Soa};

const HOSTS: usize = 100_000;
const ZONES: usize = 10_000;
const LOOKUPS: usize = 1_000_000;

#[global_allocator]
static ALLOCATOR: Counting<System> = Counting(System);

fn per_run(started: Instant, runs: usize) -> f64 {
    started.elapsed().as_nanos() as f64 / runs as f64
}

/// `before` is what was held before the input was made.
fn built<T>(label: &str, before: isize, build: impl FnOnce() -> T) -> T {
    let (input, mut result, mut took) = (held() - before, None, Duration::ZERO);
    let peak = input
        + peak(|| {
            let started = Instant::now();
            result = Some(build());
            took = started.elapsed();
        }) as isize;
    let mib = |bytes: isize| bytes as f64 / 1_048_576.0;
    println!(
        "{label}: retained={:.1} MiB peak={:.1} MiB {took:?}",
        mib(held() - before),
        mib(peak),
    );
    result.unwrap()
}

fn zone_records(origin: &Name, host_count: usize) -> Vec<Record> {
    let origin_text = origin.to_ascii_lower();
    let ns = Name::from_str(&format!("ns.{origin_text}")).unwrap();
    let hostmaster = Name::from_str(&format!("hostmaster.{origin_text}")).unwrap();
    let mut records = Vec::with_capacity(host_count + 5);
    records.push(Record::new(
        origin.clone(),
        300,
        RData::soa(Soa {
            mname: ns.clone(),
            rname: hostmaster,
            serial: 1,
            refresh: 300,
            retry: 60,
            expire: 3600,
            minimum: 60,
        }),
    ));
    records.push(Record::new(origin.clone(), 300, RData::Ns(ns.clone())));
    records.push(Record::new(ns, 300, RData::A(Ipv4Addr::new(192, 0, 2, 53))));
    for index in 0..host_count {
        records.push(Record::new(
            Name::from_str(&format!("host{index}.{origin_text}")).unwrap(),
            60,
            RData::A(Ipv4Addr::new(192, 0, 2, (index % 250 + 1) as u8)),
        ));
    }
    records
}

fn measure_query(zone: &Zone, name: &Name) -> f64 {
    let started = Instant::now();
    for _ in 0..LOOKUPS {
        black_box(zone.query(black_box(name), RecordType::A));
    }
    per_run(started, LOOKUPS)
}

fn measure_spread(zone: &Zone, names: &[Name]) -> f64 {
    let started = Instant::now();
    for name in names.iter().cycle().take(LOOKUPS) {
        black_box(zone.query(black_box(name), RecordType::A));
    }
    per_run(started, LOOKUPS)
}

fn spread_names(origin_text: &str, owner_count: usize) -> Vec<Name> {
    let mut order: Vec<usize> = (0..owner_count).collect();
    let mut state = 0x2545_F491_4F6C_DD1Du64;
    for index in (1..order.len()).rev() {
        state = state
            .wrapping_mul(6_364_136_223_846_793_005)
            .wrapping_add(1_442_695_040_888_963_407);
        order.swap(index, (state >> 33) as usize % (index + 1));
    }
    order
        .into_iter()
        .map(|index| Name::from_str(&format!("host{index}.{origin_text}")).unwrap())
        .collect()
}

fn zone_text(host_count: usize) -> String {
    let mut text = String::with_capacity(host_count * 36);
    text.push_str("$ORIGIN parsed.test.\n$TTL 300\n@ IN SOA ns hostmaster 1 300 60 3600 60\n@ IN NS ns\nns IN A 192.0.2.53\n");
    for index in 0..host_count {
        writeln!(text, "h{index:06} IN A 192.0.2.1").unwrap();
    }
    text
}

fn signed_zone_text(host_count: usize) -> String {
    let name = |text: &str| Name::from_str(text).unwrap();
    let apex = name("parsed.test");
    let signature = |owner: &Name, covered: RecordType| {
        let mut rdata = covered.0.to_be_bytes().to_vec();
        rdata.extend([13, 3, 0, 0, 0, 60, 0x68, 0, 0, 0, 0x67, 0, 0, 0, 0x30, 0x39]);
        rdata.extend_from_slice(apex.as_uncompressed_wire());
        rdata.extend((0..64).map(|at| at * 3));
        Record::new(owner.clone(), 60, RData::Unknown(46, rdata))
    };
    let mut text = String::from(
        "$ORIGIN parsed.test.\n$TTL 300\n@ IN SOA ns hostmaster 1 300 60 3600 60\n@ IN NS ns\nns IN A 192.0.2.53\n",
    );
    for index in 0..host_count {
        let owner = name(&format!("h{index:06}.parsed.test"));
        let next = name(&format!("h{:06}.parsed.test", (index + 1) % host_count));
        let mut nsec = next.as_uncompressed_wire().to_vec();
        nsec.extend([0, 6, 0x40, 0, 0, 0, 0, 3]);
        let address = RData::A(Ipv4Addr::new(192, 0, 2, 1));
        for record in [
            Record::new(owner.clone(), 300, address),
            signature(&owner, RecordType::A),
            Record::new(owner.clone(), 60, RData::Unknown(47, nsec)),
            signature(&owner, RecordType::NSEC),
        ] {
            text.push_str(&record_to_master_line(&record));
        }
    }
    text
}

fn measure_queries(zone: &Zone) {
    let exact = Name::from_str("host99999.bench.test").unwrap();
    let missing = Name::from_str("a.b.c.d.e.f.missing.bench.test").unwrap();
    let spread = spread_names("bench.test", HOSTS);
    for (label, measure) in [
        ("exact", &|| measure_query(zone, &exact)),
        ("nxdomain", &|| measure_query(zone, &missing)),
        ("shuffled", &|| measure_spread(zone, &spread)),
    ] as [(&str, &dyn Fn() -> f64); 3]
    {
        black_box(measure());
        println!("authority-query({label}): {:.1} ns/query", measure());
    }
    let started = Instant::now();
    for _ in 0..100 {
        black_box(zone.clone());
    }
    println!("zone-clone: {:?}/clone", started.elapsed() / 100);
}

fn measure_store() {
    let zones: Vec<Zone> = (0..ZONES)
        .map(|index| {
            let origin = Name::from_str(&format!("z{index}.store.test")).unwrap();
            Zone::from_records(zone_records(&origin, 0)).unwrap()
        })
        .collect();
    let store: ZoneStore = zones.iter().cloned().collect();
    measure_selection(&store);

    let started = Instant::now();
    for zone in &zones[..1000] {
        black_box(store.with_changes(&[], vec![zone.clone()]));
    }
    println!("zone-store-replace-one: {:?}", started.elapsed() / 1000);

    let started = Instant::now();
    let grown = zones.iter().fold(ZoneStore::new(), |grown, zone| {
        grown.with_changes(&[], vec![zone.clone()])
    });
    black_box(&grown);
    println!("zone-store-grow-one-at-a-time: {:?}", started.elapsed());
}

fn measure_selection(store: &ZoneStore) {
    let selected = Name::from_str("deep.z9999.store.test").unwrap();
    let select = || {
        let started = Instant::now();
        for _ in 0..LOOKUPS {
            black_box(store.zone_for(black_box(&selected)).unwrap());
        }
        per_run(started, LOOKUPS)
    };
    let threads = std::thread::available_parallelism().map_or(1, usize::from);
    for threads in [1, threads] {
        let mut each: Vec<f64> = std::thread::scope(|scope| {
            let workers: Vec<_> = (0..threads).map(|_| scope.spawn(select)).collect();
            let each = workers.into_iter().map(|worker| worker.join().unwrap());
            each.collect()
        });
        each.sort_by(f64::total_cmp);
        let (median, slowest) = (each[threads / 2], each[threads - 1]);
        println!("zone-select({threads} threads): median {median:.1} ns, slowest {slowest:.1} ns");
    }
}

fn main() {
    let origin = Name::from_str("bench.test").unwrap();
    let before = held();
    let records = zone_records(&origin, HOSTS);
    let zone = built("authority-build", before, || {
        Zone::from_records(records).unwrap()
    });
    measure_queries(&zone);
    for (label, text) in [
        ("authority-parse", zone_text(HOSTS)),
        ("authority-parse(signed)", signed_zone_text(HOSTS)),
    ] {
        built(label, held(), || parse_zone(&text, "parsed.test").unwrap());
    }
    measure_store();
}
