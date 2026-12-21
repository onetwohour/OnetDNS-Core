//! Helpers for tests that scan the repository's sources for convention checks.
#![allow(dead_code)]

use std::path::{Path, PathBuf};

pub fn root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("작업공간 루트를 찾지 못했습니다")
        .to_path_buf()
}

/// Skips build output.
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

/// A base is a directory, or a module file such as `api.rs` together with its submodules under
/// `api/`.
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

/// A file of tests, such as native/tests.rs, has no `mod tests` wrapper for production_prefix to
/// cut, so this asks whether it or a module above it is declared under `#[cfg(test)]`.
pub fn is_test_module_file(path: &Path) -> bool {
    let (Some(stem), Some(dir)) = (
        path.file_stem().and_then(|stem| stem.to_str()),
        path.parent(),
    ) else {
        return false;
    };
    // x/mod.rs is module x, declared one directory up.
    let (name, dir) = if stem == "mod" {
        match (dir.file_name().and_then(|name| name.to_str()), dir.parent()) {
            (Some(name), Some(up)) => (name, up),
            _ => return false,
        }
    } else {
        (stem, dir)
    };
    let declaration = format!("mod {name};");
    [
        dir.join("mod.rs"),
        dir.with_extension("rs"),
        dir.join("main.rs"),
        dir.join("lib.rs"),
    ]
    .iter()
    .filter(|parent| parent.as_path() != path)
    .any(|parent| {
        let Ok(text) = std::fs::read_to_string(parent) else {
            return false;
        };
        text.match_indices(&declaration).any(|(at, _)| {
            without_visibility(text[..at].trim_end())
                .trim_end()
                .ends_with("#[cfg(test)]")
                || is_test_module_file(parent)
        })
    })
}

/// `before` without a trailing `pub`, `pub(crate)`, `pub(super)` or `pub(in path)`.
fn without_visibility(before: &str) -> &str {
    let Some(at) = before.rfind("pub") else {
        return before;
    };
    let (head, tail) = (&before[..at], &before[at + 3..]);
    let restricted = tail.starts_with('(') && tail.ends_with(')') && !tail.contains('\n');
    if (tail.is_empty() || restricted) && (head.is_empty() || head.ends_with(char::is_whitespace)) {
        head
    } else {
        before
    }
}

pub fn production_files(bases: &[&str]) -> Vec<PathBuf> {
    rust_sources(bases)
        .into_iter()
        .filter(|path| !is_test_module_file(path))
        .collect()
}

/// Panics if the file cannot be read.
pub fn read(path: &Path) -> String {
    std::fs::read_to_string(path)
        .unwrap_or_else(|error| panic!("{} 를 읽지 못했습니다: {error}", path.display()))
}

/// With forward slashes.
pub fn rel(path: &Path) -> String {
    path.strip_prefix(root())
        .unwrap_or(path)
        .components()
        .map(|part| part.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

/// Strings inside tests are never shown to users. A test module still counts with a doc comment
/// between the attribute and `mod tests`, or as `pub(crate) mod tests`.
pub fn production_prefix(source: &str) -> &str {
    let mut from = 0usize;
    while let Some(at) = source[from..].find("#[cfg(test)]") {
        let start = from + at;
        let mut after = source[start + "#[cfg(test)]".len()..].trim_start();
        loop {
            let tail = if let Some(rest) = after.strip_prefix("//") {
                rest.split_once('\n').map_or("", |(_, tail)| tail)
            } else if let Some(rest) = after.strip_prefix("/*") {
                rest.split_once("*/").map_or("", |(_, tail)| tail)
            } else {
                break;
            };
            after = tail.trim_start();
        }
        if after
            .strip_prefix("pub(crate) ")
            .unwrap_or(after)
            .starts_with("mod tests")
        {
            return &source[..start];
        }
        from = start + "#[cfg(test)]".len();
    }
    source
}
