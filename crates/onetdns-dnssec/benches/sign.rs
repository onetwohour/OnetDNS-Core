use std::alloc::System;
use std::hint::black_box;
use std::net::Ipv4Addr;
use std::time::Instant;

use onetdns_core::test_alloc::{peak, Counting};
use onetdns_dnssec::sign::{
    sign_zone_with, DenialMode, Nsec3Params, Plan, SignAlgorithm, ZoneSigner,
};
use onetdns_proto::{Name, RData, Record, Soa};

#[global_allocator]
static ALLOCATOR: Counting<System> = Counting(System);

fn zone_records(origin: &Name, host_count: usize) -> Vec<Record> {
    let origin_text = origin.to_ascii_lower();
    let ns = Name::from_str(&format!("ns.{origin_text}")).unwrap();
    let hostmaster = Name::from_str(&format!("hostmaster.{origin_text}")).unwrap();
    let mut records = Vec::with_capacity(host_count + 3);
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

fn measure(records: &[Record], signer: &ZoneSigner, mode: &DenialMode) -> (f64, f64, usize) {
    let (mut secs, mut count) = (0.0, 0);
    let peak = peak(|| {
        let started = Instant::now();
        let signed = sign_zone_with(black_box(records), signer, 1_700_000_000, mode);
        secs = started.elapsed().as_secs_f64();
        count = signed.len();
        signed
    });
    (secs, peak as f64 / (1024.0 * 1024.0), count)
}

fn breakdown(signer: &ZoneSigner) {
    let origin = Name::from_str("bench.test").unwrap();
    let rrset = vec![Record::new(
        Name::from_str("host12345.bench.test").unwrap(),
        60,
        RData::A(Ipv4Addr::new(192, 0, 2, 7)),
    )];
    let iterations = 20_000usize;

    let started = Instant::now();
    for _ in 0..iterations {
        black_box(signer.sign_rrset(black_box(&rrset), 1_700_000_000));
    }
    let full = started.elapsed().as_secs_f64() * 1e6 / iterations as f64;

    // Leaves out canonical form, SHA-256 and record assembly.
    let curve = signer.bench_raw_sign_us(iterations);
    let _ = &origin;
    println!("sign_rrset_us,{full:.2}");
    println!("raw_ecdsa_us,{curve:.2}");
    println!("prep_us,{:.2}", full - curve);
    println!(
        "raw_ed25519_us,{:.2}",
        ZoneSigner::bench_ed25519_sign_us(iterations)
    );
}

fn incremental(origin: &Name, signer: &ZoneSigner) {
    let owners: usize = std::env::var("ONETDNS_SIGN_OWNERS")
        .ok()
        .and_then(|raw| raw.parse().ok())
        .unwrap_or(100_000);
    let mode = DenialMode::Nsec;
    let records = zone_records(origin, owners);

    let started = Instant::now();
    let signed = sign_zone_with(&records, signer, 1_700_000_000, &mode);
    println!("first_sign_secs,{:.3}", started.elapsed().as_secs_f64());

    let mut changed = records.clone();
    let target =
        Name::from_str(&format!("host{}.{}", owners / 2, origin.to_ascii_lower())).unwrap();
    for record in &mut changed {
        if record.name.eq_ignore_case(&target) {
            record.rdata = RData::A(Ipv4Addr::new(203, 0, 113, 9));
        }
    }

    for round in 1..=3 {
        let started = Instant::now();
        let previous = signed.iter().cloned();
        let out = Plan::new(changed.clone(), signer, 1_700_000_060, &mode, previous).sign();
        let secs = started.elapsed().as_secs_f64();
        println!(
            "resign_round{round}_secs,{secs:.3},records_out,{}",
            out.len()
        );
        black_box(&out);
    }

    let full = Instant::now();
    let out = sign_zone_with(&changed, signer, 1_700_000_060, &mode);
    println!(
        "resign_full_secs,{:.3},records_out,{}",
        full.elapsed().as_secs_f64(),
        out.len()
    );
}

fn main() {
    let origin = Name::from_str("bench.test").unwrap();
    let signer = ZoneSigner::generate(origin.clone(), [7u8; 32]);

    if std::env::var("ONETDNS_SIGN_BREAKDOWN").is_ok() {
        breakdown(&signer);
        return;
    }
    if std::env::var("ONETDNS_SIGN_INCREMENTAL").is_ok() {
        incremental(&origin, &signer);
        return;
    }

    let sizes: Vec<usize> = match std::env::var("ONETDNS_SIGN_OWNERS") {
        Ok(raw) => raw
            .split(',')
            .filter_map(|part| part.trim().parse().ok())
            .collect(),
        Err(_) => vec![1_000, 10_000, 100_000],
    };
    let rounds: usize = std::env::var("ONETDNS_SIGN_ROUNDS")
        .ok()
        .and_then(|raw| raw.parse().ok())
        .unwrap_or(3);

    let algorithm = std::env::var("ONETDNS_SIGN_ALGORITHM")
        .ok()
        .and_then(|name| SignAlgorithm::from_str(&name))
        .unwrap_or_default();
    let signer = ZoneSigner::generate_with(origin.clone(), [7u8; 32], algorithm);

    println!("algorithm,{}", signer.algorithm().number());
    println!("mode,owners,records_in,records_out,secs,us_per_owner,peak_mib");
    for owners in sizes {
        let records = zone_records(&origin, owners);
        for (label, mode) in [
            ("nsec", DenialMode::Nsec),
            (
                "nsec3",
                DenialMode::Nsec3(Nsec3Params {
                    iterations: 0,
                    salt: vec![0xab, 0xcd],
                }),
            ),
        ] {
            // The first run is discarded: a cold allocator and cache blur the comparison.
            let _ = measure(&records, &signer, &mode);
            let mut best = f64::MAX;
            let mut peak = 0.0f64;
            let mut out = 0usize;
            for _ in 0..rounds {
                let (secs, this_peak, count) = measure(&records, &signer, &mode);
                if secs < best {
                    best = secs;
                    peak = this_peak;
                    out = count;
                }
            }
            println!(
                "{label},{owners},{},{out},{best:.3},{:.2},{peak:.1}",
                records.len(),
                best * 1_000_000.0 / owners as f64
            );
        }
    }
}
