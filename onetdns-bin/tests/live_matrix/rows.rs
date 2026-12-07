//! The rows a run goes through: each key's values, the config a row renders to, and the rows
//! planned from them.

use std::collections::HashMap;
use std::path::Path;
use std::process::{Command, Stdio};

use onetdns_config::Config;

use super::fixtures::{toml_path, Secrets};
use super::net::{free_port, loopback, outgoing_source, PUBLIC_V4, PUBLIC_V6};
use super::server::{dnscrypt_stamp, UpstreamServer, UPSTREAM_PROVIDER};
use super::values::{Domain, DOMAINS, EXCLUDED, UNIX_ONLY, UNSET};
use super::PROGRAM;
use super::{pairwise, random};

/// A key and the values the run gives it.
pub struct Param {
    pub key: &'static str,
    pub values: Vec<&'static str>,
}

pub fn params(external: bool) -> Vec<Param> {
    let mut out: Vec<Param> = DOMAINS
        .iter()
        .map(|domain: &Domain| Param {
            key: domain.key,
            values: domain
                .values(external)
                .iter()
                .copied()
                .filter(|&value| cfg!(unix) || !unix_only(domain.key, value))
                .collect(),
        })
        .collect();
    if external {
        for excluded in EXCLUDED {
            if let Some(values) = excluded.external {
                out.push(Param {
                    key: excluded.key,
                    values: values.to_vec(),
                });
            }
        }
    }
    out
}

fn unix_only(key: &str, value: &str) -> bool {
    UNIX_ONLY.iter().any(|&(k, v, _)| k == key && v == value)
}

/// Keys in `reason` as whole words.
pub fn named_keys(params: &[Param], reason: &str) -> Vec<usize> {
    let word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    params
        .iter()
        .enumerate()
        .filter(|(_, param)| {
            reason.match_indices(param.key).any(|(at, _)| {
                let before = reason[..at].chars().next_back();
                let after = reason[at + param.key.len()..].chars().next();
                !before.is_some_and(word) && !after.is_some_and(word)
            })
        })
        .map(|(index, _)| index)
        .collect()
}

/// Fills `{...}` placeholders; an inline table's `{ ` is left alone.
fn fill(text: &str, var: &mut dyn FnMut(&str) -> String) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(at) = rest.find('{') {
        out.push_str(&rest[..at]);
        let tail = &rest[at + 1..];
        match tail.find('}') {
            Some(end) if !tail[..end].contains([' ', '"', '{']) && end > 0 => {
                out.push_str(&var(&tail[..end]));
                rest = &tail[end + 1..];
            }
            _ => {
                out.push('{');
                rest = tail;
            }
        }
    }
    out.push_str(rest);
    out
}

fn render(params: &[Param], row: &[u8], var: &mut dyn FnMut(&str) -> String) -> String {
    let mut out = String::new();
    for (param, &value) in params.iter().zip(row) {
        let value = param.values[usize::from(value)];
        if value == UNSET {
            continue;
        }
        out.push_str(param.key);
        out.push_str(" = ");
        out.push_str(&fill(value, var));
        out.push('\n');
    }
    out
}

/// What a row's placeholders stand for.
pub struct Env<'a> {
    pub upstream: &'a UpstreamServer,
    pub secrets: &'a Secrets,
    pub socks: u16,
}

impl Env<'_> {
    fn var(&self, name: &str, dir: &Path, ports: &mut HashMap<String, u16>) -> String {
        if let Some(port) = name.strip_prefix("p:") {
            if let Some(taken) = ports.get(port) {
                return taken.to_string();
            }
            let fresh = free_port();
            ports.insert(port.to_string(), fresh);
            return fresh.to_string();
        }
        if name == "u:stamp" {
            return self.upstream.stamp.clone();
        }
        if let Some(port) = name.strip_prefix("u:") {
            return self.upstream.ports[port].to_string();
        }
        match name {
            "dir" => toml_path(dir),
            "socks" => self.socks.to_string(),
            "tok" => self.secrets.token.clone(),
            "tok2" => self.secrets.token2.clone(),
            "ro" => self.secrets.readonly.clone(),
            "pwhash" => self.secrets.password_hash.clone(),
            "raftkey" => self.secrets.raft_key.clone(),
            "raftpeer" => self.secrets.raft_peer.clone(),
            "src4" => outgoing_source(PUBLIC_V4),
            "src6" => outgoing_source(PUBLIC_V6),
            other => panic!("모르는 자리표시자 {{{other}}}"),
        }
    }
}

/// A rendered row: its text and typed config.
pub struct RowConfig {
    pub text: String,
    pub cfg: Config,
}

pub fn row_config(params: &[Param], row: &[u8], env: &Env, dir: &Path) -> RowConfig {
    let mut ports = HashMap::new();
    let text = render(params, row, &mut |name| env.var(name, dir, &mut ports));
    let cfg = Config::from_toml_str(&text)
        .unwrap_or_else(|error| panic!("행 설정이 유효하지 않습니다: {error}\n{text}"));
    RowConfig { text, cfg }
}

pub fn control_port(row: &RowConfig) -> Option<u16> {
    row.cfg.control_listen.map(|addr| addr.port())
}

pub struct Matrix {
    pub params: Vec<Param>,
    pub rows: Vec<pairwise::Row>,
    pub infeasible: Vec<pairwise::Infeasible>,
}

fn validation_env_var(name: &str, fixtures: &Path, secrets: &Secrets) -> String {
    // Distinct, stable ports: validation only compares them.
    let port = |name: &str| {
        let hash = name
            .bytes()
            .fold(0u32, |h, b| h.wrapping_mul(31).wrapping_add(u32::from(b)));
        (20_000 + hash % 20_000).to_string()
    };
    if let Some(name) = name.strip_prefix("p:") {
        return port(name);
    }
    if name == "u:stamp" {
        return dnscrypt_stamp(loopback(1), &[7; 32], UPSTREAM_PROVIDER);
    }
    if let Some(name) = name.strip_prefix("u:") {
        return port(&format!("upstream-{name}"));
    }
    match name {
        "dir" => toml_path(fixtures),
        "socks" => port("socks"),
        "tok" => secrets.token.clone(),
        "tok2" => secrets.token2.clone(),
        "ro" => secrets.readonly.clone(),
        "pwhash" => secrets.password_hash.clone(),
        "raftkey" => secrets.raft_key.clone(),
        "raftpeer" => secrets.raft_peer.clone(),
        "src4" => outgoing_source(PUBLIC_V4),
        "src6" => outgoing_source(PUBLIC_V6),
        other => panic!("모르는 자리표시자 {{{other}}}"),
    }
}

pub fn plan(external: bool, fixtures: &Path, secrets: &Secrets) -> Matrix {
    let params = params(external);
    let sizes: Vec<u8> = params
        .iter()
        .map(|param| param.values.len() as u8)
        .collect();
    // Keys with more values first: their pairs are the hardest to fit.
    let mut order: Vec<usize> = (0..params.len()).collect();
    order.sort_by_key(|&k| (std::cmp::Reverse(sizes[k]), k));
    let mut check = |row: &pairwise::Row| validate_row(&params, row, fixtures, secrets);
    let mut confirmed: HashMap<pairwise::Row, Result<(), String>> = HashMap::new();
    let mut confirm = |row: &pairwise::Row| -> Result<(), String> {
        confirmed
            .entry(row.clone())
            .or_insert_with(|| server_check(&params, row, fixtures, secrets))
            .clone()
    };
    let named = |reason: &str| named_keys(&params, reason);
    let planned = pairwise::plan(&sizes, &order, &mut check, &mut confirm, &named);
    Matrix {
        params,
        rows: planned.rows,
        infeasible: planned.infeasible,
    }
}

fn validate_row(
    params: &[Param],
    row: &[u8],
    fixtures: &Path,
    secrets: &Secrets,
) -> Result<(), String> {
    let text = render(params, row, &mut |name| {
        validation_env_var(name, fixtures, secrets)
    });
    Config::from_toml_str(&text)
        .map(|_| ())
        .map_err(|error| error.to_string())
}

/// The server's own check: what validation allows but startup would refuse.
fn server_check(
    params: &[Param],
    row: &[u8],
    fixtures: &Path,
    secrets: &Secrets,
) -> Result<(), String> {
    let text = render(params, row, &mut |name| {
        validation_env_var(name, fixtures, secrets)
    });
    let check_file = fixtures.join("check.toml");
    std::fs::write(&check_file, text).unwrap();
    let output = Command::new(PROGRAM)
        .args(["--cli", "check", "--config"])
        .arg(&check_file)
        .env("ONETDNS_LOG", "error")
        .stdin(Stdio::null())
        .output()
        .expect("check 명령을 실행하지 못했습니다");
    if output.status.success() {
        Ok(())
    } else {
        // The last line is the error the command returns.
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(stderr.trim().lines().last().unwrap_or("").to_string())
    }
}

pub fn random_plan(fixtures: &Path, secrets: &Secrets, seed: u64, count: usize) -> Matrix {
    let mut params = params(false);
    let mut rng = random::Rng::new(seed);
    let rows = random::plan(
        &mut params,
        count,
        &mut rng,
        &mut |params, row| validate_row(params, row, fixtures, secrets),
        &mut |params, row| server_check(params, row, fixtures, secrets),
    );
    Matrix {
        params,
        rows,
        infeasible: Vec::new(),
    }
}

pub fn describe_pair(params: &[Param], (k, v): (usize, u8)) -> String {
    let value = params[k].values[usize::from(v)];
    if value == UNSET {
        format!("{} (기본값)", params[k].key)
    } else {
        format!("{} = {value}", params[k].key)
    }
}
