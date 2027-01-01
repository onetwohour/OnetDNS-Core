mod common;

use std::collections::{BTreeMap, BTreeSet};

use common::{code_alone, collect, read, rel, root};

type Path<'a> = Vec<&'a str>;

#[derive(Default)]
struct Module<'a> {
    names: BTreeMap<&'a str, Path<'a>>,
    globs: Vec<Path<'a>>,
    paths: Vec<Path<'a>>,
}

#[derive(Default)]
struct Modules<'a>(BTreeMap<Path<'a>, Module<'a>>);

type Uses<'a> = BTreeMap<&'a str, BTreeMap<&'a str, String>>;

fn is_name(word: &str) -> bool {
    word.starts_with(|ch: char| ch.is_alphabetic() || ch == '_')
}

fn words(code: &str) -> Vec<&str> {
    let mut found = Vec::new();
    let mut rest = code.trim_start();
    while let Some(first) = rest.chars().next() {
        let name = rest
            .find(|ch: char| !ch.is_alphanumeric() && ch != '_')
            .unwrap_or(rest.len());
        let len = match rest.starts_with("::") {
            true => 2,
            false => name.max(first.len_utf8()),
        };
        found.push(&rest[..len]);
        rest = rest[len..].trim_start();
    }
    found
}

fn block_len(words: &[&str]) -> usize {
    let mut depth = 0;
    let end = words.iter().position(|word| {
        match *word {
            "{" => depth += 1,
            "}" => depth -= 1,
            _ => {}
        }
        depth == 0
    });
    end.map_or(words.len(), |end| end + 1)
}

fn imports<'a>(tree: &[&'a str], above: &[&'a str], found: &mut Vec<(Path<'a>, Option<&'a str>)>) {
    let head = tree
        .iter()
        .position(|word| matches!(*word, "{" | "*" | "as"));
    let (head, rest) = tree.split_at(head.unwrap_or(tree.len()));
    let mut path = above.to_vec();
    path.extend(head.iter().filter(|word| **word != "::"));
    match rest {
        ["{", inner @ .., "}"] => {
            let mut depth = 0;
            let parts = inner.split(|word| {
                match *word {
                    "{" => depth += 1,
                    "}" => depth -= 1,
                    _ => {}
                }
                depth == 0 && *word == ","
            });
            for part in parts.filter(|part| !part.is_empty()) {
                imports(part, &path, found);
            }
        }
        ["*"] => found.push((path, None)),
        _ => {
            if path.len() > 1 && path.last() == Some(&"self") {
                path.pop();
            }
            let name = rest.last().or(path.last()).copied();
            found.push((path, name));
        }
    }
}

impl<'a> Modules<'a> {
    fn add(&mut self, at: Path<'a>, words: &[&'a str]) {
        let mut module = Module::default();
        let (mut i, mut depth) = (0, 0);
        while let Some(rest) = words.get(i..).filter(|rest| !rest.is_empty()) {
            i += match rest {
                ["mod", name, "{", ..] => {
                    let len = block_len(&rest[2..]);
                    let inside = [&at[..], &[*name]].concat();
                    self.add(inside, &rest[3..2 + len]);
                    2 + len
                }
                ["use", next, ..] if *next != "<" => {
                    let len = rest.iter().position(|word| *word == ";");
                    let len = len.unwrap_or(rest.len());
                    let mut found = Vec::new();
                    imports(&rest[1..len], &[], &mut found);
                    for (path, name) in found {
                        module.paths.push(path.clone());
                        match name {
                            _ if depth > 0 => {}
                            Some(name) => drop(module.names.insert(name, path)),
                            None => module.globs.push(path),
                        }
                    }
                    len
                }
                [name, "::", ..] if is_name(name) && (i == 0 || words[i - 1] != "::") => {
                    let steps = rest.chunks(2).take_while(|step| is_name(step[0]));
                    let mut path = Vec::new();
                    for step in steps {
                        path.push(step[0]);
                        if step.get(1) != Some(&"::") {
                            break;
                        }
                    }
                    let len = path.len();
                    module.paths.push(path);
                    len * 2 - 1
                }
                _ => {
                    depth += i32::from(rest[0] == "{") - i32::from(rest[0] == "}");
                    1
                }
            };
        }
        self.0.insert(at, module);
    }

    fn find(
        &self,
        at: &[&'a str],
        path: &[&'a str],
        seen: &mut BTreeSet<(Path<'a>, &'a str)>,
    ) -> Option<(Path<'a>, bool)> {
        let mut here = at.to_vec();
        let from_here = path
            .iter()
            .take_while(|step| matches!(**step, "crate" | "self" | "super"))
            .map(|step| match *step {
                "crate" => here.clear(),
                "super" => drop(here.pop()),
                _ => {}
            })
            .count();
        for (i, name) in path.iter().enumerate().skip(from_here) {
            match self.named(&here, name, seen) {
                Some((module, true)) => here = module,
                None if i == 0 => return None,
                None => return Some((here, false)),
                item => return item,
            }
        }
        Some((here, true))
    }

    fn named(
        &self,
        at: &[&'a str],
        name: &'a str,
        seen: &mut BTreeSet<(Path<'a>, &'a str)>,
    ) -> Option<(Path<'a>, bool)> {
        let child = [at, &[name]].concat();
        if self.0.contains_key(&child) {
            return Some((child, true));
        }
        if !seen.insert((at.to_vec(), name)) {
            return None;
        }
        let module = self.0.get(at)?;
        if let Some(path) = module.names.get(name) {
            return self.find(at, path, seen);
        }
        module.globs.iter().find_map(|glob| {
            let (from, is_module) = self.find(at, glob, seen)?;
            self.named(&from, name, seen).filter(|_| is_module)
        })
    }

    fn uses(&self) -> BTreeMap<Path<'a>, Uses<'a>> {
        let mut found: BTreeMap<_, Uses> = BTreeMap::new();
        for (at, module) in &self.0 {
            for path in &module.paths {
                let Some((to, _)) = self.find(at, path, &mut BTreeSet::new()) else {
                    continue;
                };
                let shared = at.iter().zip(&to).take_while(|(a, b)| a == b).count();
                if let (Some(user), Some(used)) = (at.get(shared), to.get(shared)) {
                    let uses = found.entry(at[..shared].to_vec()).or_default();
                    uses.entry(used).or_default();
                    uses.entry(user)
                        .or_default()
                        .entry(used)
                        .or_insert_with(|| format!("{} 의 {}", at.join("::"), path.join("::")));
                }
            }
        }
        found
    }
}

fn cycle<'a>(uses: &Uses<'a>) -> Vec<&'a str> {
    let mut left: BTreeSet<&str> = uses.keys().copied().collect();
    let next = |left: &BTreeSet<&str>, name: &str| {
        let used = uses[name].keys().copied();
        used.filter(|name| left.contains(name)).min()
    };
    while let Some(done) = left.iter().find(|name| next(&left, name).is_none()) {
        let done = *done;
        left.remove(done);
    }
    let mut way = Vec::new();
    let mut at = left.first().copied();
    while let Some(name) = at {
        if let Some(start) = way.iter().position(|passed| *passed == name) {
            return way.split_off(start);
        }
        way.push(name);
        at = next(&left, name);
    }
    way
}

fn problems(files: &[(&str, &str)]) -> Vec<String> {
    let sources: Vec<_> = files
        .iter()
        .map(|(file, text)| (file, code_alone(text)))
        .collect();
    let mut modules = Modules::default();
    for (file, source) in &sources {
        let mut at: Path = file.trim_end_matches(".rs").split('/').collect();
        if matches!(at[..], ["lib" | "main"] | [.., "mod"]) {
            at.pop();
        }
        modules.add(at, &words(source));
    }
    let mut found = Vec::new();
    for (parent, uses) in modules.uses() {
        let cycle = cycle(&uses);
        let next = cycle.iter().cycle().skip(1);
        let steps: Vec<String> = cycle
            .iter()
            .zip(next)
            .map(|(from, to)| format!("{from} → {to} ({})", uses[from][to]))
            .collect();
        if !steps.is_empty() {
            found.push(format!("{}: {}", parent.join("::"), steps.join(", ")));
        }
    }
    found
}

#[test]
fn modules_beside_each_other_form_no_cycle() {
    let repo = root();
    let mut files = Vec::new();
    for base in ["crates", "onetdns-bin", "tools"] {
        collect(&repo.join(base), "rs", &mut files);
    }
    let mut crates: BTreeMap<String, Vec<(String, String)>> = BTreeMap::new();
    for path in &files {
        if let Some((name, file)) = rel(path).split_once("/src/") {
            let files = crates.entry(name.to_string()).or_default();
            files.push((file.to_string(), read(path)));
        }
    }
    assert!(
        crates.values().map(Vec::len).sum::<usize>() > 100,
        "소스 파일을 거의 찾지 못했습니다. 작업공간 배치가 바뀌었습니까"
    );
    let mut found = Vec::new();
    for (name, files) in &crates {
        let files: Vec<_> = files
            .iter()
            .map(|(file, text)| (&**file, &**text))
            .collect();
        found.extend(
            problems(&files)
                .into_iter()
                .map(|line| format!("{name} {line}")),
        );
    }
    assert!(
        found.is_empty(),
        "같은 모듈에 속한 하위 모듈이 서로를 참조합니다. 함께 쓰는 부분을 아래 모듈로 \
         옮기십시오:\n  - {}",
        found.join("\n  - ")
    );
}

#[test]
fn a_cycle_is_found_however_its_paths_are_written() {
    let back = ("b.rs", "use crate::a::A;");
    for (what, files) in [
        (
            "경로",
            vec![("a.rs", "fn f() { crate::b::g::<u8>() }"), back],
        ),
        (
            "use 묶음",
            vec![("a.rs", "use super::{b::{self as other, B}, c};"), back],
        ),
        (
            "함수 안의 use",
            vec![("a.rs", "fn f() { use crate::b::g; }"), back],
        ),
        (
            "가져온 모듈",
            vec![("a.rs", "use crate::*; fn f() { b::g() }"), back],
        ),
        (
            "부모가 다시 내보낸 이름",
            vec![
                ("lib.rs", "mod a; mod b; pub use b::B as Kept;"),
                ("a.rs", "use crate::Kept;"),
                back,
            ],
        ),
        (
            "다시 내보낸 모듈의 전부",
            vec![
                ("lib.rs", "pub use b::*;"),
                ("b/c.rs", ""),
                ("a.rs", "use crate::c::C;"),
                back,
            ],
        ),
        (
            "하위 모듈끼리",
            vec![
                ("a.rs", ""),
                ("a/x.rs", "use crate::b::B;"),
                ("b.rs", ""),
                ("b/y.rs", "use super::super::a;"),
            ],
        ),
        (
            "파일 안의 모듈",
            vec![("lib.rs", "mod a { use super::b::B; }"), back],
        ),
        (
            "셋 사이",
            vec![
                ("a.rs", "use crate::c::C;"),
                ("c.rs", "use crate::b::B;"),
                back,
            ],
        ),
    ] {
        assert_eq!(problems(&files).len(), 1, "{what}");
    }
}

#[test]
fn only_modules_beside_each_other_count() {
    let used = ("b.rs", "use crate::a::A;");
    for (what, files) in [
        (
            "한 방향",
            vec![("a.rs", "use std::b::B; fn f() { b::g() }"), used],
        ),
        (
            "주석과 문자열",
            vec![
                ("a.rs", "// crate::b::B\nconst C: &str = \"crate::b::B\";"),
                used,
            ],
        ),
        (
            "부모와 자식",
            vec![
                ("a.rs", "mod x; use x::X; struct A;"),
                ("a/x.rs", "use super::A;"),
                used,
            ],
        ),
        (
            "형제가 쓰지 않는 부모의 이름",
            vec![
                ("lib.rs", "use b::B; struct Own;"),
                ("a.rs", "use crate::Own;"),
                used,
            ],
        ),
        (
            "항목 뒤의 이름",
            vec![
                ("a.rs", "use crate::c::Kind; fn f() { Kind::b::<u8>() }"),
                ("c.rs", ""),
                used,
            ],
        ),
    ] {
        assert_eq!(problems(&files), Vec::<String>::new(), "{what}");
    }
}
