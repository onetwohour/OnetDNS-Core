//! Runs the real binary under configs that together put every value of every config key next to
//! every value of every other key (`values.rs`, `pairwise.rs`). Each row starts a server, is
//! asked over every transport and relay it serves, reloads into the next row, is asked again, and
//! must still be running at the end.
//!
//! The local run needs nothing outside this machine: a second server on loopback is the upstream,
//! ODoH target, OHTTP gateway, DNSCrypt relay target and zone primary. Recursion is the exception:
//! rows that recurse ask the real root servers, and preset lists are fetched from their publishers;
//! only their liveness is checked locally. The
//! external run (`live_matrix_external`, ignored by default) uses public upstreams instead; see
//! docs/development/verification.md.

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
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use client::http;
use fixtures::{external_trust_file, Fixtures, Secrets};
use probe::Probe;
use rows::{control_port, describe_pair, params, plan, random_plan, row_config, Env};
use server::{serve_socks, unexpected_lines, Server, UpstreamServer};
use values::{DOMAINS, EXCLUDED, UNIX_ONLY};

const READY_TIMEOUT: Duration = Duration::from_secs(90);
/// A reload answers once its filter is built, after any build already running, and a row that
/// turns on the preset lists starts one at launch.
const RELOAD_TIMEOUT: Duration = Duration::from_secs(300);
const ANSWER_TIMEOUT: Duration = Duration::from_secs(8);
const PROGRAM: &str = env!("CARGO_BIN_EXE_OnetDNS");
const SERVER_NAME: &str = "live.test";
const UPSTREAM_NAME: &str = "up.live.test";
const PROBE_ADDR: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
/// Asked of public upstreams and the real roots in the external run.
const PUBLIC_NAME: &str = "example.com";

#[derive(Clone, Copy)]
enum Mode {
    Local,
    External,
    /// `rows` rows drawn from `seed`.
    Random {
        seed: u64,
        rows: usize,
    },
}

fn scratch_root(label: &str) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "onetdns-live-{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis()
    ));
    std::fs::create_dir_all(&root).unwrap();
    root
}

fn run_matrix(mode: Mode) {
    let external = matches!(mode, Mode::External);
    let root = scratch_root(match mode {
        Mode::Local => "local",
        Mode::External => "external",
        Mode::Random { .. } => "random",
    });
    let fixtures = Fixtures::create(&root);
    let secrets = Secrets::new();
    let listed: Vec<usize> = params(external).iter().map(|p| p.values.len()).collect();
    let (matrix, mut traffic_rng) = match mode {
        Mode::Random { seed, rows } => {
            eprintln!("live matrix: 무작위 시드 {seed} (ONETDNS_LIVE_SEED 로 다시 돌립니다)");
            (
                random_plan(&fixtures.dir, &secrets, seed, rows),
                Some(random::Rng::new(!seed)),
            )
        }
        _ => (plan(external, &fixtures.dir, &secrets), None),
    };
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
    // One line per validation rule, with one pair it rejected.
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
    // Comma-separated row numbers.
    let only: Option<Vec<usize>> = std::env::var("ONETDNS_LIVE_ROW").ok().map(|rows| {
        rows.split(',')
            .filter_map(|row| row.trim().parse().ok())
            .collect()
    });

    let trust_file = if external {
        let found = Command::new("kdig").arg("-V").stdin(Stdio::null()).output();
        assert!(
            found.is_ok_and(|output| output.status.success()),
            "외부 실행에는 kdig 가 필요합니다 (knot-dnsutils)"
        );
        external_trust_file(&fixtures)
    } else {
        fixtures.dir.join("upstream.pem")
    };
    let stop = Arc::new(AtomicBool::new(false));
    let upstream = UpstreamServer::start(&root, &fixtures, &trust_file, external);
    let env = Env {
        upstream: &upstream,
        secrets: &secrets,
        socks: serve_socks(stop.clone()),
    };
    let probe = Probe {
        fixtures: &fixtures,
        upstream: &upstream,
        secrets: &secrets,
        external,
    };
    let mut failures: Vec<String> = Vec::new();
    // Probe results of random rows, for a person to judge.
    let mut notes: Vec<String> = Vec::new();
    for (index, row) in matrix.rows.iter().enumerate() {
        if only.as_ref().is_some_and(|only| !only.contains(&index)) {
            continue;
        }
        let dir = root.join(format!("row-{index:03}"));
        fixtures.copy_to(&dir);
        let config_path = dir.join("onetdns.toml");
        let current = row_config(&matrix.params, row, &env, &dir);
        std::fs::write(&config_path, &current.text).unwrap();
        let mut server = Server::start(&config_path, &trust_file);
        let started = Instant::now();
        let upstream_log_start = upstream.server.log_lines();
        let mut row_failures = Vec::new();
        let mut row_notes = Vec::new();
        let mut reloaded = None;
        match server.wait_ready(&current.cfg) {
            Err(error) => row_failures.push(format!("시작: {error}")),
            Ok(_) => {
                let probed = probe.run(&current, &dir);
                match traffic_rng.as_mut() {
                    // A drawn config may answer a probe differently for a valid reason.
                    Some(rng) => {
                        row_notes.extend(probed);
                        let traffic = random::traffic(&current.cfg, rng);
                        eprintln!(
                            "행 {index:03}: 무작위 질의 {} 개 중 {} 개 응답; {}",
                            traffic.sent,
                            traffic.answered,
                            random::describe(&matrix.params, &listed, row)
                        );
                    }
                    None => row_failures.extend(probed),
                }
                // Into the next row, the first for the last one.
                let next_index = (index + 1) % matrix.rows.len();
                if let Some(port) = control_port(&current) {
                    let next = row_config(&matrix.params, &matrix.rows[next_index], &env, &dir);
                    std::fs::write(&config_path, &next.text).unwrap();
                    reloaded = Some((next_index, next.text.clone()));
                    match http(
                        port,
                        "POST",
                        "/v1/config/reload",
                        &secrets.token,
                        "",
                        RELOAD_TIMEOUT,
                    ) {
                        Ok((200, body)) => {
                            let restarted = body.contains("\"service_restart\"");
                            // The supervisor logs the new child whatever `log_level` says.
                            let ready = if restarted {
                                server
                                    .wait_for("supervisor.child_started")
                                    .and_then(|_| server.wait_ready(&next.cfg))
                            } else {
                                Ok(())
                            };
                            match ready {
                                Ok(()) => {
                                    let probed =
                                        probe.run(&next, &dir).into_iter().map(|failure| {
                                            format!("행 {next_index} 로 다시 읽은 뒤 {failure}")
                                        });
                                    if traffic_rng.is_some() {
                                        row_notes.extend(probed);
                                    } else {
                                        row_failures.extend(probed);
                                    }
                                }
                                Err(error) => row_failures
                                    .push(format!("행 {next_index} 로 다시 읽기: {error}")),
                            }
                        }
                        Ok((status, body)) => row_failures.push(format!(
                            "행 {next_index} 로 다시 읽기: 상태 {status} {body:.300}"
                        )),
                        Err(error) => {
                            row_failures.push(format!("행 {next_index} 로 다시 읽기: {error}"))
                        }
                    }
                }
                if !server.running() {
                    row_failures.push("검사가 끝나기 전에 서버가 끝났습니다".into());
                }
            }
        }
        row_failures.extend(
            unexpected_lines(&server.log_text())
                .into_iter()
                .map(|line| format!("기록: {line:.400}")),
        );
        eprintln!(
            "행 {index:03}: {} ({:.1}s)",
            if row_failures.is_empty() {
                "통과"
            } else {
                "실패"
            },
            started.elapsed().as_secs_f32()
        );
        // At once too, so a later panic does not lose them.
        for failure in &row_failures {
            eprintln!("  {failure}");
        }
        for note in &row_notes {
            eprintln!("  탐침: {note}");
        }
        let reported = if row_failures.is_empty() {
            &row_notes
        } else {
            &row_failures
        };
        if !reported.is_empty() {
            let log = server.log_text();
            let tail: Vec<&str> = log.lines().rev().take(40).collect();
            let shown = |line: &str| {
                !line.contains("token")
                    && !line.contains("password")
                    && !line.contains("secret")
                    && !line.contains("key =")
            };
            // A failure after the reload depends on what the reload changed.
            let changes = reloaded
                .map(|(next_index, next): (usize, String)| {
                    let before: Vec<&str> = current.text.lines().collect();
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
            let report = format!(
                "행 {index:03} ({}):\n  {}\n  --- 설정 ---\n{}{changes}\n  --- 기록 끝 ---\n{}\n  --- 이 행 동안의 상류 서버 기록 ---\n{}",
                dir.display(),
                reported.join("\n  "),
                current
                    .text
                    .lines()
                    .filter(|line| shown(line))
                    .collect::<Vec<_>>()
                    .join("\n"),
                tail.into_iter().rev().collect::<Vec<_>>().join("\n"),
                upstream.server.log_after(upstream_log_start, 40)
            );
            if row_failures.is_empty() {
                notes.push(report);
            } else {
                failures.push(report);
            }
        }
    }
    stop.store(true, Ordering::Relaxed);
    if !notes.is_empty() {
        eprintln!(
            "탐침이 기대와 다르게 받은 무작위 행 {} 개:\n\n{}",
            notes.len(),
            notes.join("\n\n")
        );
    }
    assert!(
        failures.is_empty(),
        "실패한 행 {} 개\n\n{}",
        failures.len(),
        failures.join("\n\n")
    );
    drop(upstream);
    // The supervisor's worker may hold its files a moment after the supervisor is gone.
    let deadline = Instant::now() + Duration::from_secs(10);
    while root.exists() && std::fs::remove_dir_all(&root).is_err() && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(200));
    }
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
