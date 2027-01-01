//! Rows that recurse ask the real roots; the rest of the local run stays on this machine.

mod client;
mod expect;
mod fixtures;
mod hostile;
mod kdig;
mod net;
mod pairwise;
mod probe;
mod random;
mod rows;
mod server;
mod values;

use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use onetdns_core::test_scratch::ScratchDir;

use client::http;
use fixtures::{external_trust_file, Fixtures, Secrets};
use probe::Probe;
use rows::{
    control_port, describe_pair, params, plan, random_plan, row_config, Env, Matrix, RowConfig,
};
use server::{serve_socks, unexpected_lines, Server, UpstreamServer};
use values::{DOMAINS, EXCLUDED, UNIX_ONLY};

const READY_TIMEOUT: Duration = Duration::from_secs(90);
/// A reload answers once its filter is built, after any build already running.
const RELOAD_TIMEOUT: Duration = Duration::from_secs(300);
const ANSWER_TIMEOUT: Duration = Duration::from_secs(8);
const PROGRAM: &str = env!("CARGO_BIN_EXE_OnetDNS");
const SERVER_NAME: &str = "live.test";
const UPSTREAM_NAME: &str = "up.live.test";
const PROBE_ADDR: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
const PUBLIC_NAME: &str = "example.com";

#[derive(Clone, Copy)]
enum Mode {
    Local,
    External,
    Random { seed: u64, rows: usize },
}

fn run_matrix(mode: Mode) {
    let external = matches!(mode, Mode::External);
    let root = ScratchDir::new();
    let fixtures = Fixtures::create(&root);
    let secrets = Secrets::new();
    let (matrix, traffic) = match mode {
        Mode::Random { seed, rows } => {
            eprintln!("live matrix: 무작위 시드 {seed} (ONETDNS_LIVE_SEED 로 다시 돌립니다)");
            (
                random_plan(&fixtures.dir, &secrets, seed, rows),
                Some(onetdns_core::fuzz::Rng::new(!seed)),
            )
        }
        _ => (plan(external, &fixtures.dir, &secrets), None),
    };
    print_plan(&matrix, external);
    let trust_file = trust_file(&fixtures, external);
    let stop = Arc::new(AtomicBool::new(false));
    let upstream = UpstreamServer::start(&root, &fixtures, &trust_file, external);
    let mut rows = Rows {
        matrix: &matrix,
        listed: params(external).iter().map(|p| p.values.len()).collect(),
        env: Env {
            upstream: &upstream,
            secrets: &secrets,
            socks: serve_socks(stop.clone()),
        },
        probe: Probe {
            fixtures: &fixtures,
            upstream: &upstream,
            secrets: &secrets,
            external,
        },
        root: &root,
        trust_file: &trust_file,
        traffic,
        failed: Vec::new(),
        noted: Vec::new(),
    };
    let only = std::env::var("ONETDNS_LIVE_ROW").ok();
    let only: Option<Vec<usize>> = only.map(|rows| {
        rows.split(',')
            .filter_map(|row| row.trim().parse().ok())
            .collect()
    });
    for index in 0..matrix.rows.len() {
        if only.as_ref().is_none_or(|only| only.contains(&index)) {
            rows.run(index);
        }
    }
    stop.store(true, Ordering::Relaxed);
    rows.report();
    drop(upstream);
    // The supervisor's worker may hold its files a moment after the supervisor is gone.
    let deadline = Instant::now() + Duration::from_secs(10);
    while !matches!(root.try_exists(), Ok(false))
        && std::fs::remove_dir_all(&root).is_err()
        && Instant::now() < deadline
    {
        std::thread::sleep(Duration::from_millis(200));
    }
}

fn trust_file(fixtures: &Fixtures, external: bool) -> PathBuf {
    if !external {
        return fixtures.dir.join("upstream.pem");
    }
    let found = Command::new("kdig").arg("-V").stdin(Stdio::null()).output();
    assert!(
        found.is_ok_and(|output| output.status.success()),
        "외부 실행에는 kdig 가 필요합니다 (knot-dnsutils)"
    );
    external_trust_file(fixtures)
}

struct Rows<'a> {
    matrix: &'a Matrix,
    listed: Vec<usize>,
    env: Env<'a>,
    probe: Probe<'a>,
    root: &'a Path,
    trust_file: &'a Path,
    traffic: Option<onetdns_core::fuzz::Rng>,
    failed: Vec<String>,
    noted: Vec<String>,
}

#[derive(Default)]
struct Found {
    failures: Vec<String>,
    notes: Vec<String>,
    reloaded: Option<(usize, String)>,
}

impl Rows<'_> {
    fn config(&self, index: usize, dir: &Path) -> RowConfig {
        let row = &self.matrix.rows[index];
        let config = row_config(&self.matrix.params, row, &self.env, dir);
        std::fs::write(dir.join("onetdns.toml"), &config.text).unwrap();
        config
    }

    fn run(&mut self, index: usize) {
        let dir = self.root.join(format!("row-{index:03}"));
        self.probe.fixtures.copy_to(&dir);
        let current = self.config(index, &dir);
        let mut server = Server::start(&dir.join("onetdns.toml"), self.trust_file);
        let started = Instant::now();
        let upstream = &self.env.upstream.server;
        let upstream_log_start = upstream.log_lines();
        let mut found = Found::default();
        match server.wait_ready(&current.cfg) {
            Err(error) => found.failures.push(format!("시작: {error}")),
            Ok(_) => self.check(index, &current, &dir, &mut server, &mut found),
        }
        if !found.failures.is_empty() {
            server.settle_log();
        }
        let log = server.log_text();
        let unexpected = unexpected_lines(&log).into_iter();
        found
            .failures
            .extend(unexpected.map(|line| format!("기록: {line:.400}")));
        let passed = found.failures.is_empty();
        eprintln!(
            "행 {index:03}: {} ({:.1}s)",
            if passed { "통과" } else { "실패" },
            started.elapsed().as_secs_f32()
        );
        // At once too, so a later panic does not lose them.
        for failure in &found.failures {
            eprintln!("  {failure}");
        }
        for note in &found.notes {
            eprintln!("  탐침: {note}");
        }
        let (findings, reports) = if passed {
            (&found.notes, &mut self.noted)
        } else {
            (&found.failures, &mut self.failed)
        };
        if !findings.is_empty() {
            reports.push(row_report(
                index,
                &dir,
                findings,
                &current.text,
                found.reloaded,
                &log,
                &upstream.log_after(upstream_log_start, 40),
            ));
        }
    }

    fn check(
        &mut self,
        index: usize,
        current: &RowConfig,
        dir: &Path,
        server: &mut Server,
        found: &mut Found,
    ) {
        self.probe(current, dir, "", found);
        if let Some(rng) = &mut self.traffic {
            let traffic = random::traffic(&current.cfg, rng);
            let row = &self.matrix.rows[index];
            eprintln!(
                "행 {index:03}: 무작위 질의 {} 개 중 {} 개 응답; {}",
                traffic.sent,
                traffic.answered,
                random::describe(&self.matrix.params, &self.listed, row)
            );
        }
        if let Some(port) = control_port(current) {
            let next_index = (index + 1) % self.matrix.rows.len();
            let next = self.config(next_index, dir);
            found.reloaded = Some((next_index, next.text.clone()));
            match reload(server, port, &self.env.secrets.token, &next) {
                Ok(()) => {
                    let after = format!("행 {next_index} 로 다시 읽은 뒤 ");
                    self.probe(&next, dir, &after, found);
                }
                Err(error) => {
                    let failure = format!("행 {next_index} 로 다시 읽기: {error}");
                    found.failures.push(failure);
                }
            }
        }
        if !server.running() {
            let failure = "검사가 끝나기 전에 서버가 끝났습니다";
            found.failures.push(failure.into());
        }
    }

    fn probe(&self, config: &RowConfig, dir: &Path, when: &str, found: &mut Found) {
        let findings = match self.traffic {
            Some(_) => &mut found.notes,
            None => &mut found.failures,
        };
        let probed = self.probe.run(config, dir).into_iter();
        findings.extend(probed.map(|failure| format!("{when}{failure}")));
    }

    fn report(self) {
        if !self.noted.is_empty() {
            eprintln!(
                "탐침이 기대와 다르게 받은 무작위 행 {} 개:\n\n{}",
                self.noted.len(),
                self.noted.join("\n\n")
            );
        }
        assert!(
            self.failed.is_empty(),
            "실패한 행 {} 개\n\n{}",
            self.failed.len(),
            self.failed.join("\n\n")
        );
    }
}

fn print_plan(matrix: &Matrix, external: bool) {
    eprintln!(
        "live matrix: 키 {} 개, 행 {} 개, 성립하지 않는 쌍 {} 개",
        matrix.params.len(),
        matrix.rows.len(),
        matrix.infeasible.len()
    );
    for excluded in EXCLUDED {
        if !(external && excluded.external.is_some()) {
            eprintln!("  제외: {}: {}", excluded.key, excluded.reason);
        }
    }
    if !cfg!(unix) {
        for (key, value, reason) in UNIX_ONLY {
            eprintln!("  이 플랫폼에서 제외: {key} = {value}: {reason}");
        }
    }
    let mut by_reason: Vec<(&str, usize, &pairwise::Infeasible)> = Vec::new();
    for pair in &matrix.infeasible {
        match by_reason
            .iter_mut()
            .find(|(reason, _, _)| *reason == pair.reason)
        {
            Some(entry) => entry.1 += 1,
            None => by_reason.push((&pair.reason, 1, pair)),
        }
    }
    for (reason, count, pair) in by_reason {
        eprintln!(
            "  성립하지 않음 {count} 쌍: {reason} (예: {} + {})",
            describe_pair(&matrix.params, pair.first),
            describe_pair(&matrix.params, pair.second),
        );
    }
}

fn reload(server: &mut Server, port: u16, token: &str, next: &RowConfig) -> Result<(), String> {
    let (status, body) = http(port, "POST", "/v1/config/reload", token, "", RELOAD_TIMEOUT)?;
    if status != 200 {
        return Err(format!("상태 {status} {body:.300}"));
    }
    if body.contains("\"service_restart\"") {
        server.wait_for("supervisor.child_started")?;
        server.wait_ready(&next.cfg)?;
    }
    Ok(())
}

fn row_report(
    index: usize,
    dir: &Path,
    findings: &[String],
    config: &str,
    reloaded: Option<(usize, String)>,
    log: &str,
    upstream_log: &str,
) -> String {
    let shown = |line: &str| {
        !line.contains("token")
            && !line.contains("password")
            && !line.contains("secret")
            && !line.contains("key =")
    };
    let changes = reloaded
        .map(|(next_index, next)| {
            let before: Vec<&str> = config.lines().collect();
            let after: Vec<&str> = next.lines().collect();
            let removed = before.iter().filter(|line| !after.contains(line));
            let added = after.iter().filter(|line| !before.contains(line));
            let lines: Vec<String> = removed
                .filter(|line| shown(line))
                .map(|line| format!("- {line}"))
                .chain(
                    added
                        .filter(|line| shown(line))
                        .map(|line| format!("+ {line}")),
                )
                .collect();
            format!(
                "\n  --- 행 {next_index} 로 바뀐 줄 ---\n{}",
                lines.join("\n")
            )
        })
        .unwrap_or_default();
    let tail: Vec<&str> = log.lines().rev().take(40).collect();
    format!(
        "행 {index:03} ({}):\n  {}\n  --- 설정 ---\n{}{changes}\n  --- 기록 끝 ---\n{}\n  --- 이 행 동안의 상류 서버 기록 ---\n{upstream_log}",
        dir.display(),
        findings.join("\n  "),
        config
            .lines()
            .filter(|line| shown(line))
            .collect::<Vec<_>>()
            .join("\n"),
        tail.into_iter().rev().collect::<Vec<_>>().join("\n"),
    )
}

#[test]
fn every_key_has_live_values_or_a_reason() {
    let schema: Vec<&str> = onetdns_config::KEYS.iter().map(|key| key.name).collect();
    let mut seen = std::collections::HashSet::new();
    for key in DOMAINS
        .iter()
        .map(|domain| domain.key)
        .chain(EXCLUDED.iter().map(|excluded| excluded.key))
    {
        assert!(seen.insert(key), "{key} 가 두 번 나옵니다");
        assert!(schema.contains(&key), "{key} 는 설정 키가 아닙니다");
    }
    let missing: Vec<&&str> = schema.iter().filter(|key| !seen.contains(*key)).collect();
    assert!(
        missing.is_empty(),
        "live matrix 의 values.rs 에 값이나 제외 이유가 없는 키: {missing:?}"
    );
    for domain in DOMAINS {
        assert!(
            domain.local.len() >= 2,
            "{} 는 값이 하나뿐이라 바뀌지 않습니다",
            domain.key
        );
    }
}

#[test]
fn live_matrix_local() {
    run_matrix(Mode::Local);
}

#[test]
#[ignore = "public upstreams and relays; see docs/development/verification.md"]
fn live_matrix_external() {
    run_matrix(Mode::External);
}

#[test]
#[ignore = "random configs and traffic; see docs/development/verification.md"]
fn live_matrix_random() {
    let seed = std::env::var("ONETDNS_LIVE_SEED")
        .ok()
        .and_then(|seed| seed.parse().ok())
        .unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos() as u64
        });
    let rows = std::env::var("ONETDNS_LIVE_RANDOM_ROWS")
        .ok()
        .and_then(|rows| rows.parse().ok())
        .unwrap_or(12);
    run_matrix(Mode::Random { seed, rows });
}
