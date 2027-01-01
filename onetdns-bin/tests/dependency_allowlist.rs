mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

use common::{code_alone, collect, read, rel, root};

const RUNTIME_ALLOWED: &[&str] = &[
    // Vetted crypto crates.
    "x25519-dalek",
    "ed25519-dalek",
    "chacha20poly1305",
    "aes-gcm",
    "sha2",
    "sha1",
    "hkdf",
    "hmac",
    "p256",
    "p384",
    "ml-kem",
    "ml-dsa",
    "zeroize",
    // Block ciphers the AEAD crates do not expose but already bring in.
    "aes",
    "chacha20",
    "poly1305",
    // Unix platform bindings. Windows service control uses in-tree bindings.
    "libc",
];

/// Never in the shipped binary.
const DEV_ALLOWED: &[&str] = &["hickory-proto", "rcgen", "wat", "wast"];

/// A crate may use only those on the lines above its own.
const LAYERS: &[&[&str]] = &[
    &["proto"],
    &["core"],
    &[
        "cluster", "dnscrypt", "dnssec", "edge", "filter", "http2", "policy", "runtime",
        "security", "tls",
    ],
    &["config", "control", "http", "quic"],
    &["authority", "forward", "lists"],
    &["recurse", "zones"],
    &["resolver"],
    &["server"],
    &["bin"],
];

fn manifests() -> Vec<PathBuf> {
    let repo = root();
    let mut found = vec![repo.join("Cargo.toml"), repo.join("onetdns-bin/Cargo.toml")];
    let mut crates: Vec<PathBuf> = std::fs::read_dir(repo.join("crates"))
        .expect("crates 디렉터리를 읽지 못했습니다")
        .flatten()
        .map(|entry| entry.path().join("Cargo.toml"))
        .filter(|path| path.try_exists().unwrap())
        .collect();
    crates.sort();
    found.extend(crates);
    assert!(
        found.len() >= 3,
        "매니페스트를 찾지 못했습니다. 작업공간 배치가 바뀌었습니까"
    );
    found
}

/// Array tables like [[bench]] count too, or their `name` would read as a dependency.
fn dependency_section(name: &str) -> (bool, bool) {
    let tail = name.rsplit('.').next().unwrap_or(name);
    let is_deps = matches!(
        tail,
        "dependencies" | "dev-dependencies" | "build-dependencies"
    );
    (is_deps, tail == "dev-dependencies")
}

fn section_name(line: &str) -> Option<&str> {
    let line = line.trim();
    let inner = line.strip_prefix('[')?.strip_suffix(']')?;
    let inner = inner.strip_prefix('[').unwrap_or(inner);
    let inner = inner.strip_suffix(']').unwrap_or(inner);
    (!inner.is_empty() && !inner.contains(']')).then_some(inner)
}

fn entry_name(line: &str) -> Option<&str> {
    let line = line.trim();
    let (key, _) = line.split_once('=')?;
    let name = key.split('.').next()?.trim();
    (!name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-'))
    .then_some(name)
}

fn dependencies(manifest: &str) -> Vec<(&str, bool)> {
    let (mut in_deps, mut is_dev) = (false, false);
    let mut found = Vec::new();
    for line in manifest.lines() {
        if let Some(name) = section_name(line) {
            let table = name
                .rsplit_once('.')
                .filter(|(above, _)| dependency_section(above).0);
            found.extend(table.map(|(above, name)| (name, dependency_section(above).1)));
            (in_deps, is_dev) = dependency_section(name);
        } else if in_deps {
            found.extend(entry_name(line).map(|name| (name, is_dev)));
        }
    }
    found
}

fn declared() -> (
    BTreeMap<String, BTreeSet<String>>,
    BTreeMap<String, BTreeSet<String>>,
) {
    let mut runtime: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut dev: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for manifest in manifests() {
        let where_ = rel(&manifest);
        for (name, is_dev) in dependencies(&read(&manifest)) {
            if name.starts_with("onetdns") {
                continue;
            }
            let target = if is_dev { &mut dev } else { &mut runtime };
            target
                .entry(name.to_string())
                .or_default()
                .insert(where_.clone());
        }
    }
    for crate_name in runtime.keys() {
        dev.remove(crate_name);
    }
    (runtime, dev)
}

fn out_of_layer(manifests: &BTreeMap<String, String>, layers: &[&[&str]]) -> Vec<String> {
    let layer = |name: &str| layers.iter().position(|layer| layer.contains(&name));
    let mut found = Vec::new();
    for (name, manifest) in manifests {
        let Some(own) = layer(name) else {
            found.push(format!("{name}: LAYERS 에 없습니다"));
            continue;
        };
        for (used, _) in dependencies(manifest).iter().filter(|(_, is_dev)| !is_dev) {
            let Some(used) = used.strip_prefix("onetdns-") else {
                continue;
            };
            if layer(used).is_none_or(|used| used >= own) {
                found.push(format!(
                    "{name}: 자기보다 아래층이 아닌 {used} 에 의존합니다"
                ));
            }
        }
    }
    let gone = layers.iter().copied().flatten();
    let gone = gone.filter(|name| !manifests.contains_key(**name));
    found.extend(gone.map(|name| format!("{name}: 크레이트가 없습니다. LAYERS 에서 지우십시오")));
    found
}

#[test]
fn a_crate_uses_only_the_layers_below_it() {
    let manifests = manifests().into_iter().filter_map(|path| {
        let folder = path.parent()?.file_name()?.to_str()?;
        let name = folder.strip_prefix("onetdns-")?;
        Some((name.to_string(), read(&path)))
    });
    let found = out_of_layer(&manifests.collect(), LAYERS);
    assert!(
        found.is_empty(),
        "크레이트 층을 어겼습니다:\n  - {}",
        found.join("\n  - ")
    );
}

#[test]
fn each_layer_rule_catches_its_case() {
    let uses = |names: &[&str]| {
        let lines = names
            .iter()
            .map(|name| format!("onetdns-{name}.workspace = true\n"));
        "[dependencies]\n".to_string() + &lines.collect::<String>()
    };
    let layers: &[&[&str]] = &[&["low"], &["left", "right"], &["top"]];
    let check = |name: &str, manifest: String| {
        let fine = [
            (
                "low",
                uses(&[]) + "[dev-dependencies]\nonetdns-top.workspace = true\n",
            ),
            ("left", uses(&["low"])),
            ("right", uses(&["low"])),
            ("top", uses(&["low", "left", "right"])),
        ];
        let mut manifests: BTreeMap<_, _> = fine
            .into_iter()
            .map(|(name, manifest)| (name.to_string(), manifest))
            .collect();
        manifests.insert(name.to_string(), manifest);
        out_of_layer(&manifests, layers).len()
    };
    assert_eq!(check("low", uses(&[])), 0);
    assert_eq!(check("low", uses(&["top"])), 1, "위층");
    assert_eq!(check("left", uses(&["low", "right"])), 1, "같은 층");
    assert_eq!(check("top", uses(&["unknown"])), 1, "층을 모르는 크레이트");
    assert_eq!(check("new", uses(&["low"])), 1, "LAYERS 에 없는 크레이트");
    let one = BTreeMap::from([("low".to_string(), uses(&[]))]);
    assert_eq!(
        out_of_layer(&one, &[&["low"], &["gone"]]).len(),
        1,
        "없어진 크레이트"
    );
}

#[test]
fn no_crate_enters_outside_the_allowlist() {
    let (runtime, dev) = declared();
    let mut problems = Vec::new();
    for (crate_name, where_) in &runtime {
        if !RUNTIME_ALLOWED.contains(&crate_name.as_str()) {
            problems.push(format!(
                "런타임 의존 {crate_name:?} (선언: {})",
                where_.iter().cloned().collect::<Vec<_>>().join(", ")
            ));
        }
    }
    for (crate_name, where_) in &dev {
        if !DEV_ALLOWED.contains(&crate_name.as_str()) {
            problems.push(format!(
                "dev 의존 {crate_name:?} (선언: {})",
                where_.iter().cloned().collect::<Vec<_>>().join(", ")
            ));
        }
    }
    assert!(
        problems.is_empty(),
        "허용 목록에 없는 외부 크레이트가 선언됐습니다. 프로젝트 소유자의 확인을 받고, 트리 \
         안에서 만들 수 없는 까닭과 함께 이 파일의 목록에 더하십시오:\n  - {}",
        problems.join("\n  - ")
    );
}

#[test]
fn the_allowlist_has_no_stale_entry() {
    let (runtime, dev) = declared();
    let mut unused: Vec<&str> = RUNTIME_ALLOWED
        .iter()
        .filter(|name| !runtime.contains_key(**name))
        .copied()
        .collect();
    unused.extend(
        DEV_ALLOWED
            .iter()
            .filter(|name| !dev.contains_key(**name))
            .copied(),
    );
    unused.sort_unstable();
    assert!(
        unused.is_empty(),
        "허용 목록에만 있고 실제로는 쓰지 않는 크레이트가 있습니다. 목록이 낡았으니 \
         지우십시오: {unused:?}"
    );
}

fn names(code: &str, crate_name: &str) -> bool {
    let name = crate_name.replace('-', "_");
    code.split(|ch: char| !ch.is_alphanumeric() && ch != '_')
        .any(|word| word == name)
}

/// A crate declared again for the tests turns features on, which no code need name.
fn unused<'a>(manifest: &'a str, src: &str, tests: &str) -> Vec<&'a str> {
    let declared = dependencies(manifest);
    declared
        .iter()
        .filter(|(name, is_dev)| match is_dev {
            true => !names(tests, name) && !declared.contains(&(name, false)),
            false => !names(src, name),
        })
        .map(|(name, _)| *name)
        .collect()
}

#[test]
fn every_declared_dependency_is_used() {
    let manifests = manifests();
    let (workspace, crates) = manifests.split_first().unwrap();
    let mut found = Vec::new();
    let mut shared = BTreeSet::new();
    for path in crates {
        let manifest = read(path);
        let sources = |folders: &[&str]| -> String {
            let mut files = Vec::new();
            for folder in folders {
                collect(&path.with_file_name(folder), "rs", &mut files);
            }
            files.iter().map(|file| code_alone(&read(file))).collect()
        };
        let unused = unused(
            &manifest,
            &sources(&["src"]),
            &sources(&["tests", "benches"]),
        );
        found.extend(unused.iter().map(|name| format!("{}: {name}", rel(path))));
        let used = dependencies(&manifest);
        shared.extend(used.into_iter().map(|(name, _)| name.to_string()));
    }
    let workspace = read(workspace);
    let unshared = dependencies(&workspace);
    let unshared = unshared.iter().filter(|(name, _)| !shared.contains(*name));
    found.extend(unshared.map(|(name, _)| format!("Cargo.toml: {name}")));
    assert!(
        found.is_empty(),
        "선언했지만 쓰지 않는 의존입니다. 시험만 쓰면 dev-dependencies 로 옮기고, 아니면 \
         지우십시오:\n  - {}",
        found.join("\n  - ")
    );
}

#[test]
fn an_unused_dependency_is_found_where_it_is_declared() {
    let manifest =
        "[dependencies]\na-b = \"1\"\nc = \"1\"\n[dev-dependencies]\nc = \"1\"\nd = \"1\"\n";
    assert_eq!(unused(manifest, "use a_b::B; c::f()", "d::g()"), [""; 0]);
    assert_eq!(unused(manifest, "c::f()", "a_b::B d::g()"), ["a-b"]);
    assert_eq!(unused(manifest, "a_b::B c::f() d::g()", "ad::g()"), ["d"]);
}

#[test]
fn section_and_entry_parsing_separate_arrays_from_dependencies() {
    assert_eq!(section_name("[dependencies]"), Some("dependencies"));
    assert_eq!(section_name("[[bench]]"), Some("bench"));
    assert_eq!(
        section_name("[target.'cfg(unix)'.dependencies]"),
        Some("target.'cfg(unix)'.dependencies")
    );
    assert_eq!(section_name("libc = \"0.2\""), None);

    assert_eq!(dependency_section("dependencies"), (true, false));
    assert_eq!(dependency_section("dev-dependencies"), (true, true));
    assert_eq!(dependency_section("build-dependencies"), (true, false));
    assert_eq!(
        dependency_section("target.'cfg(unix)'.dependencies"),
        (true, false)
    );
    assert_eq!(dependency_section("bench"), (false, false));

    assert_eq!(
        entry_name("hickory-proto = { version = \"0.24\" }"),
        Some("hickory-proto")
    );
    assert_eq!(entry_name("name = \"query\""), Some("name"));
    assert_eq!(entry_name("sha2.workspace = true"), Some("sha2"));
    assert_eq!(entry_name("# 주석"), None);

    let manifest = "[package]\nname = \"a\"\n[dependencies]\nb.version = \"1\"\n\
                    [target.'cfg(unix)'.dependencies.c]\nversion = \"1\"\n\
                    [dev-dependencies]\nd = \"1\"\n[dev-dependencies.e]\nversion = \"1\"\n";
    let expected = [("b", false), ("c", false), ("d", true), ("e", true)];
    assert_eq!(dependencies(manifest), expected);
}
