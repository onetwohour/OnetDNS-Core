//! `cargo bench -p onetdns-filter --bench domain_memory -- [LIST FILE]...`

use std::alloc::System;
use std::fmt::Write as _;
use std::fs::File;
use std::hint::black_box;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use onetdns_core::test_alloc::{held, peak, Counting};
use onetdns_core::test_scratch::ScratchDir;
use onetdns_core::{BlockResponse, ClientInfo, FilterVerdict, Transport};
use onetdns_filter::{
    load_parts, read_engine_cache, write_engine_cache, BlockEngine, FilterSources, Subscription,
};
use onetdns_proto::{Name, RecordType};

#[global_allocator]
static ALLOCATOR: Counting<System> = Counting(System);

/// The most memory that was resident since the last call, where Linux tells it.
fn resident() -> Option<usize> {
    let status = std::fs::read_to_string("/proc/self/status").ok()?;
    let peak = status
        .lines()
        .find_map(|line| line.strip_prefix("VmHWM:"))?;
    std::fs::write("/proc/self/clear_refs", "5").ok()?;
    peak.split_whitespace().next()?.parse().ok()
}

fn measured<T>(what: &str, run: impl FnOnce() -> T) -> T {
    let (before, mut result, mut took) = (held(), None, Duration::ZERO);
    resident();
    let peak = peak(|| {
        let started = Instant::now();
        result = Some(run());
        took = started.elapsed();
    });
    let mib = |bytes: usize| bytes as f64 / f64::from(1 << 20);
    let resident = resident().map(|kib| format!(", resident {:.1} MiB", mib(kib << 10)));
    println!(
        "{what:>7}: {:8.1} ms, peak {:6.1} MiB, holds {:6.1} MiB{}",
        took.as_secs_f64() * 1e3,
        mib(peak),
        mib(usize::try_from(held() - before).unwrap_or(0)),
        resident.unwrap_or_default(),
    );
    result.unwrap()
}

fn generated(scratch: &ScratchDir) -> PathBuf {
    let mut rules = String::new();
    for index in 0..1_000_000 {
        writeln!(rules, "||ad{index}.tenant{}.example^", index % 4093).unwrap();
    }
    let path = scratch.join("generated.txt");
    std::fs::write(&path, rules).unwrap();
    path
}

fn listed(line: &str) -> Option<&str> {
    let mut fields = line.split_whitespace();
    let name = match line.strip_prefix("||") {
        Some(rule) => rule.strip_suffix('^')?,
        None => fields.rfind(|field| field.contains('.') && *field != ".")?,
    };
    (name.contains('.') && !line.starts_with(['!', '#'])).then_some(name)
}

/// A step coprime to the count visits the names in an order that defeats the caches.
fn scattered(names: &[Name]) -> impl Iterator<Item = &Name> {
    let step = 1_000_003;
    (0..names.len()).map(move |index| &names[index * step % names.len()])
}

fn lookups(engine: &BlockEngine, what: &str, names: &[Name]) {
    let client = ClientInfo {
        source_ip: "192.0.2.1".parse().unwrap(),
        client_id: None,
        transport: Transport::Do53Udp,
        authenticated: false,
    };
    let blocked = |name: &&Name| {
        let verdict = engine.verdict(black_box(name), RecordType::A, &client);
        matches!(verdict, FilterVerdict::Block(_))
    };
    let mut best = Duration::MAX;
    let mut count = 0;
    for _ in 0..5 {
        let started = Instant::now();
        count = scattered(names).filter(blocked).count();
        best = best.min(started.elapsed());
    }
    println!(
        "{what:>7}: {:6.1} ns, {count} of {} blocked",
        best.as_secs_f64() * 1e9 / names.len() as f64,
        names.len(),
    );
}

fn main() {
    let scratch = ScratchDir::new();
    let mut lists: Vec<PathBuf> = std::env::args()
        .skip(1)
        .filter(|argument| !argument.starts_with("--"))
        .map(PathBuf::from)
        .collect();
    if lists.is_empty() {
        lists.push(generated(&scratch));
    }

    let subscriptions: Vec<_> = lists
        .iter()
        .map(|path| Subscription {
            name: "list",
            path,
            is_rpz: path.extension().is_some_and(|extension| extension == "rpz"),
        })
        .collect();
    let sources = FilterSources {
        subscriptions: &subscriptions,
        ..FilterSources::default()
    };
    let parts = measured("load", || {
        load_parts(&sources, usize::MAX, None, &|| false).unwrap()
    });
    let path = scratch.join("compiled");
    measured("write", || {
        write_engine_cache(&parts, [0; 32], &mut File::create(&path).unwrap()).unwrap();
    });
    drop(parts);
    let file = std::fs::metadata(&path).unwrap().len();
    println!("   file: {:.1} MiB", file as f64 / f64::from(1 << 20));
    let parts = measured("read", || {
        read_engine_cache(&mut File::open(&path).unwrap(), [0; 32]).unwrap()
    });

    let engine = BlockEngine::new(parts, BlockResponse::NxDomain);
    let mut names = Vec::new();
    for path in &lists {
        let text = std::fs::read_to_string(path).unwrap();
        names.extend(
            text.lines()
                .filter_map(listed)
                .filter_map(|name| Name::from_str(name).ok()),
        );
    }
    println!("  names: {}", names.len());
    lookups(&engine, "all", &names);
    let few: Vec<Name> = scattered(&names).take(1_000).cloned().collect();
    lookups(&engine, "few", &few);
    let others: Vec<Name> = (0..1_000)
        .map(|index| Name::from_str(&format!("www{index}.not-listed.example.org")).unwrap())
        .collect();
    lookups(&engine, "others", &others);
}
