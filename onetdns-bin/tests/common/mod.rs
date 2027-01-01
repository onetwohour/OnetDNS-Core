#![allow(dead_code)]

use std::path::{Path, PathBuf};

pub fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("작업공간 루트를 찾지 못했습니다")
        .to_path_buf()
}

pub fn collect(dir: &Path, ext: &str, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            if path.file_name().is_some_and(|name| name == "target") {
                continue;
            }
            collect(&path, ext, out);
        } else if path.extension().is_some_and(|found| found == ext) {
            out.push(path);
        }
    }
}

pub const SERVER: [&str; 5] = [
    "crates/onetdns-lists/src",
    "crates/onetdns-resolver/src",
    "crates/onetdns-server/src",
    "crates/onetdns-zones/src",
    "onetdns-bin/src",
];

/// The files the server joins into the dashboard's `/app.js`.
pub fn dashboard_scripts() -> Vec<PathBuf> {
    let mut out = Vec::new();
    collect(
        &root().join("crates/onetdns-control/dashboard/app"),
        "js",
        &mut out,
    );
    out.sort();
    out
}

pub fn dashboard_logic() -> String {
    dashboard_scripts().iter().map(|path| read(path)).collect()
}

pub fn rust_sources(bases: &[&str]) -> Vec<PathBuf> {
    let repo = root();
    let mut out = Vec::new();
    for base in bases {
        match base.strip_suffix(".rs") {
            Some(submodules) => {
                out.push(repo.join(base));
                collect(&repo.join(submodules), "rs", &mut out);
            }
            None => collect(&repo.join(base), "rs", &mut out),
        }
    }
    out.sort();
    out
}

pub fn production_files(bases: &[&str]) -> Vec<PathBuf> {
    rust_sources(bases)
        .into_iter()
        .filter(|path| rel(path).split('/').any(|part| part == "src"))
        .collect()
}

pub fn read(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("{} 를 읽지 못했습니다: {error}", path.display()))
}

pub fn rel(path: &Path) -> String {
    path.strip_prefix(root())
        .unwrap_or(path)
        .components()
        .map(|part| part.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// Outside comments, with the line each starts on and its escapes as written.
pub fn string_literals(source: &str) -> Vec<(usize, &str)> {
    let mut found = Vec::new();
    let (mut rest, mut line) = (source, 1);
    while !rest.is_empty() {
        let (len, literal) = token(rest);
        found.extend(literal.map(|text| (line, text)));
        line += rest[..len].matches('\n').count();
        rest = &rest[len..];
    }
    found
}

pub fn code_alone(source: &str) -> String {
    let mut code = String::with_capacity(source.len());
    let mut rest = source;
    while let Some(first) = rest.chars().next() {
        let (len, _) = token(rest);
        code.push(if len == first.len_utf8() { first } else { ' ' });
        rest = &rest[len..];
    }
    code
}

fn token(rest: &str) -> (usize, Option<&str>) {
    let to_the_end = (rest.len(), None);
    if rest.starts_with("//") {
        return (rest.find('\n').unwrap_or(rest.len()), None);
    }
    if rest.starts_with("/*") {
        return (block_comment(rest), None);
    }
    if let Some(body) = rest.strip_prefix('"') {
        let mut escaped = false;
        let end = body.find(|ch| {
            let ends = ch == '"' && !escaped;
            escaped = ch == '\\' && !escaped;
            ends
        });
        return end.map_or(to_the_end, |end| (end + 2, Some(&body[..end])));
    }
    if let Some(raw) = rest.strip_prefix('r') {
        let body = raw.trim_start_matches('#');
        let hashes = raw.len() - body.len();
        if let Some(body) = body.strip_prefix('"') {
            let close = format!("\"{}", "#".repeat(hashes));
            return body
                .find(&close)
                .map_or(to_the_end, |end| (end + 3 + 2 * hashes, Some(&body[..end])));
        }
    }
    let first = rest.chars().next().map_or(0, char::len_utf8);
    (character(rest).unwrap_or(first), None)
}

fn character(rest: &str) -> Option<usize> {
    let body = rest.strip_prefix('\'')?;
    let mut chars = body.char_indices();
    let escaped = chars.next()?.1 == '\\';
    let (end, _) = chars.skip(escaped.into()).find(|(_, ch)| *ch == '\'')?;
    let one = body[..end].chars().count() == 1;
    (escaped || one).then_some(end + 2)
}

fn block_comment(rest: &str) -> usize {
    let (mut depth, mut at) = (0, 0);
    while let Some(two) = rest.as_bytes().get(at..at + 2) {
        match two {
            b"/*" => depth += 1,
            b"*/" => depth -= 1,
            _ => {
                at += 1;
                continue;
            }
        }
        at += 2;
        if depth == 0 {
            return at;
        }
    }
    rest.len()
}
