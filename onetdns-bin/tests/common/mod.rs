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

/// The files of `bases` that ship, which are those under a `src/`: tests, benches and examples live
/// beside it.
pub fn production_files(bases: &[&str]) -> Vec<PathBuf> {
    rust_sources(bases)
        .into_iter()
        .filter(|path| rel(path).split('/').any(|part| part == "src"))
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
