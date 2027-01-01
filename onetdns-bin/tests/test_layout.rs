mod common;

use common::{collect, read, rel, root};
use std::collections::{BTreeMap, BTreeSet};

const UNIT: &str = "/tests/unit/";

fn code(source: &str) -> Vec<(Vec<&str>, &str)> {
    let mut found = Vec::new();
    let mut attributes = Vec::new();
    for line in source.lines().map(str::trim) {
        if line.starts_with("#[") {
            attributes.push(line);
        } else if !line.starts_with("//") {
            found.push((std::mem::take(&mut attributes), line));
        }
    }
    found
}

fn without_visibility(line: &str) -> &str {
    let Some(rest) = line.strip_prefix("pub") else {
        return line;
    };
    let scope = rest.strip_prefix('(').and_then(|rest| rest.split_once(')'));
    scope.map_or(rest, |(_, item)| item).trim_start()
}

fn module(line: &str) -> Option<(&str, bool)> {
    let rest = without_visibility(line).strip_prefix("mod ")?;
    Some((rest.split([' ', ';', '{']).next()?, rest.ends_with(';')))
}

fn is_item(line: &str) -> bool {
    let line = without_visibility(line);
    [
        "async ",
        "const ",
        "enum ",
        "extern ",
        "fn ",
        "impl",
        "macro_rules!",
        "static ",
        "std::thread_local!",
        "struct ",
        "thread_local!",
        "trait ",
        "type ",
        "union ",
        "unsafe ",
        "use ",
    ]
    .iter()
    .any(|kind| line.starts_with(kind))
}

fn borrows_tests(line: &str) -> bool {
    let in_code = |at: usize| line[..at].matches('"').count() % 2 == 0;
    line.match_indices("::tests::").any(|(at, _)| in_code(at))
}

fn only_in_tests(attribute: &str) -> bool {
    let all = attribute.strip_prefix("#[cfg(all(");
    attribute == "#[cfg(test)]"
        || all.is_some_and(|terms| terms.split([',', ')']).any(|term| term.trim() == "test"))
}

fn shared_with_other_crates(attribute: &str) -> bool {
    attribute == "#[cfg(any(test, feature = \"testing\"))]"
}

fn resolve(file: &str, path: &str) -> String {
    let mut parts: Vec<&str> = file.split('/').collect();
    parts.pop();
    for part in path.split('/') {
        match part {
            "." => {}
            ".." => {
                parts.pop();
            }
            part => parts.push(part),
        }
    }
    parts.join("/")
}

fn home(file: &str, name: &str) -> Option<String> {
    let place = file.strip_suffix(".rs")?.replacen("/src/", UNIT, 1);
    let (folder, stem) = place.rsplit_once('/')?;
    // Cargo takes tests/unit/main.rs for an integration test, so a crate root's are in root.rs.
    let is_root = folder.ends_with("/tests/unit") && matches!(stem, "lib" | "main");
    match name {
        "tests" if is_root => Some(format!("{folder}/root")),
        "tests" => Some(place),
        "testing" if is_root || stem == "mod" => Some(format!("{folder}/testing")),
        "testing" => Some(format!("{place}/testing")),
        _ => None,
    }
}

fn sources() -> BTreeMap<String, String> {
    let repo = root();
    let mut found = Vec::new();
    for base in ["crates", "onetdns-bin", "tools"] {
        collect(&repo.join(base), "rs", &mut found);
    }
    found
        .iter()
        .map(|path| (rel(path), path))
        .filter(|(file, _)| file.contains("/src/") || file.contains(UNIT))
        .map(|(file, path)| (file, read(path)))
        .collect()
}

fn problems(files: &BTreeMap<String, String>) -> Vec<String> {
    let mut found = Vec::new();
    let mut reached = BTreeSet::new();
    for (file, source) in files.iter().filter(|(file, _)| file.contains("/src/")) {
        if source.lines().any(|line| line.trim() == "#[test]") {
            found.push(format!("{file}: 시험은 src 가 아니라 tests/unit 에 둡니다"));
        }
        for (attributes, line) in code(source) {
            let any = |rule: fn(&str) -> bool| attributes.iter().any(|line| rule(line));
            if !any(only_in_tests) && !any(shared_with_other_crates) {
                continue;
            }
            let Some((name, _)) = module(line) else {
                if is_item(line) {
                    found.push(format!(
                        "{file}: 시험만 쓰는 항목은 tests/unit 에 둡니다: {line}"
                    ));
                }
                continue;
            };
            let Some(home) = home(file, name) else {
                found.push(format!(
                    "{file}: mod {name} 는 이름이 tests(시험)나 testing(공용 도우미)이어야 합니다"
                ));
                continue;
            };
            let named = attributes.iter().find_map(|line| {
                let path = line.strip_prefix("#[path = \"")?.strip_suffix("\"]")?;
                Some(resolve(file, path))
            });
            match named {
                Some(path) if path == format!("{home}.rs") || path == format!("{home}/mod.rs") => {
                    reach(files, &path, &mut reached, &mut found);
                }
                _ => found.push(format!(
                    "{file}: mod {name} 의 #[path] 는 {home}.rs 나 {home}/mod.rs 를 가리켜야 합니다"
                )),
            }
        }
    }
    for (file, source) in files {
        if file.contains(UNIT) && !reached.contains(file) {
            found.push(format!("{file}: 선언한 모듈이 없어 시험이 돌지 않습니다"));
        }
        for (_, line) in code(source).iter().filter(|(_, line)| borrows_tests(line)) {
            found.push(format!(
                "{file}: 여러 모듈의 시험이 쓰는 도우미는 testing 에 둡니다: {line}"
            ));
        }
    }
    found
}

fn reach(
    files: &BTreeMap<String, String>,
    path: &str,
    reached: &mut BTreeSet<String>,
    found: &mut Vec<String>,
) {
    let folder = path.rsplit_once('/').map_or("", |(folder, _)| folder);
    let mut waiting = vec![(path.to_string(), folder.to_string())];
    while let Some((file, folder)) = waiting.pop() {
        let Some(source) = files.get(&file) else {
            continue;
        };
        let modules = code(source)
            .into_iter()
            .filter_map(|(_, line)| module(line));
        for (name, _) in modules.filter(|(_, in_file)| *in_file) {
            let below = format!("{folder}/{name}");
            let (beside, inside) = (format!("{below}.rs"), format!("{below}/mod.rs"));
            let child = if files.contains_key(&inside) {
                inside
            } else {
                beside
            };
            if files.contains_key(&child.replacen(UNIT, "/src/", 1)) {
                found.push(format!(
                    "{child}: src 의 같은 이름 모듈이 시험을 둘 자리이므로 다른 이름을 씁니다"
                ));
            }
            waiting.push((child, below));
        }
        reached.insert(file);
    }
}

#[test]
fn unit_tests_are_where_their_module_says() {
    let files = sources();
    assert!(
        files.keys().filter(|file| file.contains(UNIT)).count() > 100,
        "시험 파일을 거의 찾지 못했습니다. 작업공간 배치가 바뀌었습니까"
    );
    let found = problems(&files);
    assert!(
        found.is_empty(),
        "시험 배치 규칙을 어겼습니다:\n  - {}",
        found.join("\n  - ")
    );
}

#[test]
fn each_layout_rule_catches_its_case() {
    let check = |files: &[(&str, &str)]| {
        let files = files
            .iter()
            .map(|(file, source)| (file.to_string(), source.to_string()))
            .collect();
        problems(&files).len()
    };
    let tests = |path: &str| format!("#[cfg(test)]\n#[path = \"{path}\"]\nmod tests;\n");
    let testing = |path: &str| format!("#[cfg(test)]\n#[path = \"{path}\"]\nmod testing;\n");
    let shared = "#[cfg(any(test, feature = \"testing\"))]\n";
    let lent = |path: &str| format!("{shared}#[path = \"{path}\"]\npub mod testing;\n");

    assert_eq!(
        check(&[
            ("c/src/main.rs", &tests("../tests/unit/root.rs")),
            ("c/tests/unit/root.rs", ""),
            (
                "c/src/a.rs",
                &(tests("../tests/unit/a.rs") + "#[cfg(test)]\ntests::COUNT.set(1);\n")
            ),
            ("c/tests/unit/a.rs", "alone(\"a::tests::it\");"),
            (
                "c/src/a/b.rs",
                &(tests("../../tests/unit/a/b/mod.rs")
                    + &testing("../../tests/unit/a/b/testing.rs"))
            ),
            ("c/tests/unit/a/b/mod.rs", "mod part;"),
            ("c/tests/unit/a/b/part.rs", "mod deeper;"),
            ("c/tests/unit/a/b/part/deeper.rs", ""),
            ("c/tests/unit/a/b/testing.rs", ""),
            ("c/src/d/mod.rs", &tests("./../../tests/./unit/d/mod.rs")),
            ("c/tests/unit/d/mod.rs", ""),
            ("c/src/e.rs", &lent("../tests/unit/e/testing.rs")),
            ("c/tests/unit/e/testing.rs", ""),
        ]),
        0
    );
    for (what, files) in [
        (
            "src 의 시험 함수",
            vec![("c/src/a.rs", "#[test]\nfn it() {}")],
        ),
        (
            "src 안의 시험 모듈",
            vec![("c/src/a.rs", "#[cfg(test)]\nmod tests {\n}")],
        ),
        (
            "이름이 다른 시험 모듈",
            vec![("c/src/a.rs", "#[cfg(all(test, unix))]\nmod fuzz;")],
        ),
        (
            "src 의 시험 전용 항목",
            vec![(
                "c/src/a.rs",
                "#[cfg(all(test, unix))]\npub(crate) fn len() {}",
            )],
        ),
        (
            "다른 크레이트의 시험에만 여는 항목",
            vec![("c/src/a.rs", &*format!("{shared}pub fn len() {{}}"))],
        ),
        (
            "다른 모듈의 tests 를 빌린 시험",
            vec![("c/src/a.rs", "use crate::b::tests::server;")],
        ),
        ("선언이 없는 시험 파일", vec![("c/tests/unit/a.rs", "")]),
    ] {
        assert_eq!(check(&files), 1, "{what}");
    }
    let elsewhere = tests("../tests/unit/b.rs");
    assert_eq!(check(&[("c/src/a.rs", &elsewhere)]), 1);
    let elsewhere = lent("../tests/unit/testing.rs");
    assert_eq!(check(&[("c/src/a.rs", &elsewhere)]), 1);
    let taken = tests("../tests/unit/a/mod.rs");
    assert_eq!(
        check(&[
            ("c/src/a.rs", &taken),
            ("c/src/a/part.rs", ""),
            ("c/tests/unit/a/mod.rs", "mod part;"),
            ("c/tests/unit/a/part.rs", ""),
        ]),
        1
    );
}
