//! A file longer than `LIMIT` lines usually holds more than one responsibility, so it fails here.
//! Files already longer are listed in `OVER` at their length and may only shrink. Dictionaries in
//! `DATA` grow with what they list and have no limit.

mod common;

use common::{collect, read, rel, root};
use std::collections::BTreeMap;

const LIMIT: usize = 1500;

/// Files longer than `LIMIT`, at their length.
const OVER: &[(&str, usize)] = &[
    ("crates/onetdns-authority/src/lib.rs", 4154),
    ("crates/onetdns-cluster/src/raft.rs", 3416),
    ("crates/onetdns-cluster/src/transport.rs", 2973),
    ("crates/onetdns-config/src/schema.rs", 3602),
    ("crates/onetdns-config/src/settings.rs", 6337),
    ("crates/onetdns-control/dashboard/app.js", 3041),
    ("crates/onetdns-control/src/api.rs", 10060),
    ("crates/onetdns-control/src/metrics.rs", 5233),
    ("crates/onetdns-control/src/querylog/store.rs", 1755),
    ("crates/onetdns-dnssec/src/lib.rs", 4626),
    ("crates/onetdns-dnssec/src/sign.rs", 1801),
    ("crates/onetdns-filter/src/cache.rs", 2299),
    ("crates/onetdns-filter/src/compact.rs", 2562),
    ("crates/onetdns-filter/src/engine.rs", 3253),
    ("crates/onetdns-filter/src/loader.rs", 3301),
    ("crates/onetdns-forward/src/lib.rs", 5351),
    ("crates/onetdns-http2/src/server.rs", 4346),
    ("crates/onetdns-policy/src/wasmrt/exec.rs", 1611),
    ("crates/onetdns-policy/src/wasmrt/validate.rs", 1689),
    ("crates/onetdns-quic/src/conn.rs", 8241),
    ("crates/onetdns-quic/src/h3.rs", 3906),
    ("crates/onetdns-recurse/src/lib.rs", 9930),
    ("crates/onetdns-recurse/src/reactor.rs", 2494),
    ("crates/onetdns-tls/src/conn.rs", 5572),
    ("crates/onetdns-tls/src/engine.rs", 3084),
    ("crates/onetdns-tls/src/msg.rs", 1675),
    ("crates/onetdns-tls/src/x509.rs", 1589),
    ("onetdns-bin/src/cache.rs", 2765),
    ("onetdns-bin/src/cluster.rs", 1529),
    ("onetdns-bin/src/dhcp.rs", 4373),
    ("onetdns-bin/src/dhcp6.rs", 2941),
    ("onetdns-bin/src/filters.rs", 2286),
    ("onetdns-bin/src/http.rs", 1618),
    ("onetdns-bin/src/layers/aggressive_nsec.rs", 1899),
    ("onetdns-bin/src/listeners.rs", 1981),
    ("onetdns-bin/src/main.rs", 4967),
    ("onetdns-bin/src/native/authority.rs", 1741),
    ("onetdns-bin/src/native/tests.rs", 7172),
    ("onetdns-bin/src/native_config.rs", 1670),
    ("onetdns-bin/src/quic_listener.rs", 1713),
    ("onetdns-bin/src/resolver_chain.rs", 1672),
    ("onetdns-bin/src/secondary.rs", 3819),
    ("onetdns-bin/src/zones.rs", 1820),
    ("onetdns-bin/tests/live_matrix/main.rs", 2261),
];

/// Dictionaries, one entry per line.
const DATA: &[&str] = &[
    "crates/onetdns-control/dashboard/i18n/en.js",
    "crates/onetdns-control/dashboard/i18n/ja.js",
    "crates/onetdns-control/dashboard/i18n/ko.js",
    "crates/onetdns-control/dashboard/i18n/zh.js",
];

const ROOTS: &[&str] = &["benchmarks", "crates", "onetdns-bin", "tools"];
const EXTENSIONS: &[&str] = &["html", "js", "ps1", "py", "rs", "sh"];

#[derive(Debug, PartialEq)]
enum Breach {
    /// Longer than the limit and not in `OVER`.
    Long(usize),
    /// Longer than its `OVER` row.
    Grew { listed: usize, lines: usize },
    /// Shorter than its `OVER` row, which must come down to keep the file from growing back.
    Shrank { listed: usize, lines: usize },
    /// Within the limit, so its `OVER` row must go.
    Fits(usize),
    /// Listed but not found.
    Gone,
}

fn lengths() -> BTreeMap<String, usize> {
    let repo = root();
    let mut files = Vec::new();
    for base in ROOTS {
        for extension in EXTENSIONS {
            collect(&repo.join(base), extension, &mut files);
        }
    }
    files
        .iter()
        .map(|path| (rel(path), read(path).lines().count()))
        .collect()
}

fn breaches(
    lengths: &BTreeMap<String, usize>,
    limit: usize,
    over: &[(&str, usize)],
    data: &[&str],
) -> Vec<(String, Breach)> {
    let mut found = Vec::new();
    for (file, &lines) in lengths {
        if data.contains(&file.as_str()) {
            continue;
        }
        let breach = match over.iter().find(|(listed, _)| listed == file) {
            None if lines > limit => Breach::Long(lines),
            Some(_) if lines <= limit => Breach::Fits(lines),
            Some(&(_, listed)) if lines > listed => Breach::Grew { listed, lines },
            Some(&(_, listed)) if lines < listed => Breach::Shrank { listed, lines },
            _ => continue,
        };
        found.push((file.clone(), breach));
    }
    let listed = over
        .iter()
        .map(|&(file, _)| file)
        .chain(data.iter().copied());
    for file in listed.filter(|file| !lengths.contains_key(*file)) {
        found.push((file.to_string(), Breach::Gone));
    }
    found
}

fn explain(file: &str, breach: &Breach) -> String {
    match breach {
        Breach::Long(lines) => {
            format!("{file}: {lines}줄로 상한 {LIMIT}줄을 넘습니다. 책임별로 나누십시오")
        }
        Breach::Grew { listed, lines } => format!(
            "{file}: {listed}줄에서 {lines}줄로 늘었습니다. 상한을 넘은 파일은 늘릴 수 없으니 \
             먼저 다른 책임을 떼어 내십시오"
        ),
        Breach::Shrank { listed, lines } => format!(
            "{file}: {lines}줄로 줄었습니다. OVER 에 적힌 값({listed})을 이 길이로 낮추십시오"
        ),
        Breach::Fits(lines) => {
            format!("{file}: {lines}줄로 상한 안에 들어왔습니다. OVER 에서 이 파일을 지우십시오")
        }
        Breach::Gone => format!("{file}: 파일이 없습니다. 목록에서 지우십시오"),
    }
}

#[test]
fn files_stay_within_their_length() {
    let found: Vec<String> = breaches(&lengths(), LIMIT, OVER, DATA)
        .iter()
        .map(|(file, breach)| explain(file, breach))
        .collect();
    assert!(
        found.is_empty(),
        "파일 길이 규칙을 어겼습니다:\n  - {}",
        found.join("\n  - ")
    );
}

#[test]
fn each_length_rule_catches_its_case() {
    let lengths: BTreeMap<String, usize> = [
        ("fits.rs", 10),
        ("long.rs", 11),
        ("grew.rs", 13),
        ("shrank.rs", 11),
        ("fits_now.rs", 9),
        ("steady.rs", 12),
        ("data.js", 99),
    ]
    .into_iter()
    .map(|(file, lines)| (file.to_string(), lines))
    .collect();
    let over = [
        ("grew.rs", 12),
        ("shrank.rs", 12),
        ("fits_now.rs", 12),
        ("steady.rs", 12),
        ("gone.rs", 12),
    ];
    let expected = [
        ("fits_now.rs", Breach::Fits(9)),
        (
            "grew.rs",
            Breach::Grew {
                listed: 12,
                lines: 13,
            },
        ),
        ("long.rs", Breach::Long(11)),
        (
            "shrank.rs",
            Breach::Shrank {
                listed: 12,
                lines: 11,
            },
        ),
        ("gone.rs", Breach::Gone),
        ("gone.js", Breach::Gone),
    ]
    .map(|(file, breach)| (file.to_string(), breach));
    assert_eq!(
        breaches(&lengths, 10, &over, &["data.js", "gone.js"]),
        expected
    );
}
