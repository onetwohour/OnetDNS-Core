//! Runs the real binary with rules and policy modules written to break it: regexes a backtracking
//! engine would never finish or that exceed the engine's limits, and WASM modules that trap, loop,
//! run out of memory or return nonsense. The server must keep answering, give each failure the
//! configured failure mode, and refuse to start when a closed failure mode cannot load a module.

use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use onetdns_proto::{RecordType, ResponseCode};

use super::client::{addresses, http, query, udp_exchange};
use super::fixtures::{toml_path, Secrets};
use super::net::{free_port, loopback};
use super::server::{unexpected_lines, Server};
use super::{scratch_root, ANSWER_TIMEOUT, READY_TIMEOUT, UPSTREAM_NAME};

const ZONE: &[(&str, &str)] = &[
    ("a.probe.test", "192.0.2.1"),
    ("trap.probe.test", "192.0.2.10"),
    ("loop.probe.test", "192.0.2.11"),
    ("memory.probe.test", "192.0.2.12"),
    ("oob.probe.test", "192.0.2.13"),
    ("stack.probe.test", "192.0.2.14"),
    ("div.probe.test", "192.0.2.15"),
    ("code.probe.test", "192.0.2.16"),
    ("keep.probe.test", "192.0.2.17"),
    ("refuse.probe.test", "192.0.2.18"),
    ("alt2999.probe.test", "192.0.2.22"),
    ("alt3001.probe.test", "192.0.2.23"),
];

/// 63 is the longest label.
fn long_label(letter: char) -> String {
    format!("{}.probe.test", letter.to_string().repeat(63))
}

fn zone_records() -> String {
    let mut records: Vec<String> = ZONE
        .iter()
        .map(|(name, ip)| format!(r#""{name} {ip}""#))
        .collect();
    for (letter, ip) in [
        ('a', "192.0.2.30"),
        ('x', "192.0.2.31"),
        ('q', "192.0.2.32"),
    ] {
        records.push(format!(r#""{} {ip}""#, long_label(letter)));
    }
    records.join(", ")
}

struct Scratch {
    root: PathBuf,
    trust: PathBuf,
}

impl Scratch {
    fn new(label: &str) -> Self {
        let root = scratch_root(label);
        let trust = root.join("trust.pem");
        std::fs::write(&trust, "").unwrap();
        Self { root, trust }
    }

    /// Writes `extra` under a config that answers `probe.test` itself and asks nobody else.
    fn config(&self, name: &str, dns: u16, extra: &str) -> PathBuf {
        let dir = self.root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        let text = format!(
            r#"listen = ["127.0.0.1:{dns}"]
upstream_urls = ["tls://127.0.0.1:{dead}#{UPSTREAM_NAME}"]
acl_allow = ["127.0.0.0/8"]
block_response = "zero_ip"
querylog = false
release_check = false
local_zones = [{{ name = "probe.test", kind = "static", records = [{records}] }}]
{extra}
"#,
            dead = free_port(),
            records = zone_records(),
        );
        let path = dir.join("onetdns.toml");
        std::fs::write(&path, text).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

/// What came back: the single address, or the rcode.
fn ask(dns: u16, name: &str, qtype: RecordType) -> (String, Duration) {
    let started = Instant::now();
    let seen = match udp_exchange(loopback(dns), &query(7, name, qtype)) {
        Ok(answer) if answer.header.rcode == ResponseCode::NoError.0 => {
            match &addresses(&answer)[..] {
                [ip] => ip.to_string(),
                other => format!("{other:?}"),
            }
        }
        Ok(answer) if answer.header.rcode == ResponseCode::Refused.0 => "REFUSED".into(),
        Ok(answer) => format!("rcode {}", answer.header.rcode),
        Err(error) => format!("답 없음: {error}"),
    };
    (seen, started.elapsed())
}

fn zone_address(name: &str) -> &'static str {
    ZONE.iter().find(|(known, _)| *known == name).unwrap().1
}

/// A started server that must stay up and log no panic.
fn ready(config: &Path, scratch: &Scratch) -> Server {
    let server = Server::start(config, &scratch.trust);
    if let Err(error) = server.wait_for("server.ready") {
        panic!("서버가 뜨지 않았습니다: {error}\n{}", server.log_text());
    }
    server
}

fn still_healthy(server: &mut Server, dns: u16, during: &str) {
    assert!(
        server.running(),
        "{during} 뒤에 서버가 끝났습니다\n{}",
        server.log_text()
    );
    let (seen, _) = ask(dns, "a.probe.test", RecordType::A);
    assert_eq!(
        seen, "192.0.2.1",
        "{during} 뒤에 정상 이름에 답하지 못합니다"
    );
    let panics = unexpected_lines(&server.log_text());
    assert!(
        panics.is_empty(),
        "{during} 중에 패닉이 났습니다: {panics:?}"
    );
}

// ---- regex rules ----

/// Pathological for a backtracking engine against the 63-letter names, but none matches them.
/// `$important` puts them ahead of the static zone those names are in, so they are evaluated.
const SLOW_IF_BACKTRACKING: &[&str] = &[
    r"/^(a+)+b/$important",
    r"/(x+x+)+y/$important",
    r"/^(([a-z])+.)+[A-Z]([a-z])+$/$important",
    r"/^(a|a?)+$/$important",
];

/// Past the engine's limits or not regexes it takes. Each must be skipped and counted, not applied.
fn rejected_regexes() -> Vec<String> {
    let deep = format!("/{}e{}/", "(".repeat(201), ")".repeat(201));
    let mut rules: Vec<String> = [
        r"/^(e{1000}){1000}$/",
        r"/e{1001}/",
        r"/[/",
        r"/(/",
        r"/a)/",
        r"/[z-a]/",
        r"/a{2,1}/",
        r"/*a/",
        r"/(a)\1/",
        r"/(?<=a)b/",
    ]
    .into_iter()
    .map(str::to_string)
    .collect();
    rules.push(deep);
    rules
}

fn filter_report(control: u16, token: &str) -> String {
    match http(
        control,
        "GET",
        "/v1/filter/report",
        token,
        "",
        ANSWER_TIMEOUT,
    ) {
        Ok((200, body)) => body,
        other => panic!("필터 보고서를 읽지 못했습니다: {other:?}"),
    }
}

fn report_number(report: &str, key: &str) -> u64 {
    let json = onetdns_core::json::parse(report).expect("필터 보고서가 JSON 이 아닙니다");
    let value = match key {
        "invalid_regex" => json.get("skip_reasons").and_then(|r| r.get(key)),
        _ => json.get(key),
    };
    value
        .and_then(|value| value.as_u64())
        .unwrap_or_else(|| panic!("필터 보고서에 {key} 가 없습니다: {report}"))
}

fn check_regex_verdicts(dns: u16, during: &str) {
    let mut slowest = Duration::ZERO;
    let expect = |name: &str, qtype: RecordType, want: &str| {
        let (seen, took) = ask(dns, name, qtype);
        assert_eq!(seen, want, "{during}: {name} {qtype:?} 의 답이 다릅니다");
        took
    };
    // No rule matches these, however long a backtracking engine would search.
    for (name, want) in [
        (long_label('a'), "192.0.2.30"),
        (long_label('x'), "192.0.2.31"),
        // `^(q|qq)+\.probe\.test$` matches; a backtracking engine also tries every split.
        (long_label('q'), "0.0.0.0"),
        // One alternative out of 3000.
        ("alt2999.probe.test".into(), "0.0.0.0"),
        ("alt3001.probe.test".into(), "192.0.2.23"),
        // A rejected rule blocks nothing.
        ("a.probe.test".into(), "192.0.2.1"),
    ] {
        slowest = slowest.max(expect(&name, RecordType::A, want));
    }
    // `$dnstype=AAAA` on a regex blocks that type only.
    slowest = slowest.max(expect("mod-1.other.test", RecordType::AAAA, "::"));
    // An unblocked name outside the zone reaches the closed upstream, so it waits for the failed
    // connection and is not timed.
    expect("mod-1.other.test", RecordType::A, "rcode 2");
    // A regex allow rule beats a name block rule.
    expect("ok-zone.other.test", RecordType::A, "rcode 2");
    // A linear engine answers these in milliseconds; a backtracking one would not answer at all.
    assert!(
        slowest < Duration::from_secs(1),
        "{during}: 정규식 규칙이 있는 질의의 답이 {slowest:?} 걸렸습니다"
    );
}

#[test]
fn hostile_regex_rules_are_linear_and_rejected_ones_are_counted() {
    let scratch = Scratch::new("regex");
    let alternation: Vec<String> = (0..3000).map(|i| format!("alt{i}")).collect();
    let rejected = rejected_regexes();
    let mut list: Vec<String> = SLOW_IF_BACKTRACKING.iter().map(|r| r.to_string()).collect();
    list.push(r"/^(q|qq)+\.probe\.test$/$important".into());
    list.push(format!(
        r"/^({})\.probe\.test$/$important",
        alternation.join("|")
    ));
    list.extend(rejected.iter().cloned());
    let list_path = scratch.root.join("hostile.txt");
    std::fs::write(&list_path, list.join("\n") + "\n").unwrap();

    let dns = free_port();
    let control = free_port();
    let token = Secrets::new().token;
    let config = scratch.config(
        "regex",
        dns,
        &format!(
            r#"blocklists = ["{list}"]
block_rules = ["/^mod-[0-9]+\\./$dnstype=AAAA", "||ok-zone.other.test^"]
allow_rules = ["@@/^ok-[a-z]+\\./"]
control_listen = "127.0.0.1:{control}"
control_token = "{token}"
"#,
            list = toml_path(&list_path)
        ),
    );

    // The second start reads the compiled cache and the parsed list the first one saved.
    for during in ["목록을 처음 빌드한 서버", "캐시에서 시작한 서버"] {
        let mut server = ready(&config, &scratch);
        check_regex_verdicts(dns, during);
        let report = filter_report(control, &token);
        assert_eq!(
            report_number(&report, "invalid_regex") as usize,
            rejected.len(),
            "{during}: 거부해야 할 정규식 수가 다릅니다: {report}"
        );
        still_healthy(&mut server, dns, during);
    }
}

// ---- WASM policy modules ----

/// Decides by the first letter of the name: `k` blocks, `r` refuses, and `t l m o s d c` each
/// fail a different way. Every other name continues.
const HOSTILE_WAT: &str = r#"
(module
  (memory (export "memory") 1)
  (global $next (mut i32) (i32.const 1024))
  (func (export "alloc") (param $len i32) (result i32)
    (local $p i32)
    (local.set $p (global.get $next))
    (global.set $next (i32.add (global.get $next) (local.get $len)))
    (local.get $p))
  (func $deeper (param $n i32) (result i32)
    (call $deeper (i32.add (local.get $n) (i32.const 1))))
  (func (export "evaluate") (param $ptr i32) (param $len i32) (result i32)
    (local $first i32)
    ;; Each call starts from the same place, or a long run would use up the memory.
    (global.set $next (i32.const 1024))
    (if (i32.eqz (i32.load16_u (i32.add (local.get $ptr) (i32.const 32))))
      (then (return (i32.const 0))))
    (local.set $first (i32.load8_u (i32.add (local.get $ptr) (i32.const 36))))
    ;; t: trap
    (if (i32.eq (local.get $first) (i32.const 116)) (then unreachable))
    ;; l: never returns, so only fuel ends it
    (if (i32.eq (local.get $first) (i32.const 108)) (then (loop $spin (br $spin))))
    ;; m: grows past the memory limit, then writes where the growth would have put memory
    (if (i32.eq (local.get $first) (i32.const 109))
      (then
        (drop (memory.grow (i32.const 1000)))
        (i32.store (i32.const 0x3fffff0) (i32.const 1))))
    ;; o: reads far outside memory
    (if (i32.eq (local.get $first) (i32.const 111))
      (then (drop (i32.load (i32.const 0x7ffffff0)))))
    ;; s: recurses until the call stack runs out
    (if (i32.eq (local.get $first) (i32.const 115))
      (then (drop (call $deeper (i32.const 0)))))
    ;; d: divides by zero
    (if (i32.eq (local.get $first) (i32.const 100))
      (then (drop (i32.div_u (i32.const 1) (i32.sub (local.get $first) (i32.const 100))))))
    ;; c: a verdict code that does not exist
    (if (i32.eq (local.get $first) (i32.const 99)) (then (return (i32.const 99))))
    (if (i32.eq (local.get $first) (i32.const 107)) (then (return (i32.const 2))))
    (if (i32.eq (local.get $first) (i32.const 114)) (then (return (i32.const 3))))
    (i32.const 0)))
"#;

const FAILING: &[&str] = &[
    "trap.probe.test",
    "loop.probe.test",
    "memory.probe.test",
    "oob.probe.test",
    "stack.probe.test",
    "div.probe.test",
    "code.probe.test",
];

fn write_module(dir: &Path, name: &str, bytes: &[u8]) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, bytes).unwrap();
    path
}

#[test]
fn failing_wasm_policies_get_their_failure_mode_and_the_server_keeps_answering() {
    let scratch = Scratch::new("wasm");
    let module = write_module(
        &scratch.root,
        "hostile.wasm",
        &wat::parse_str(HOSTILE_WAT).expect("WAT 를 컴파일하지 못했습니다"),
    );
    for (mode, on_failure) in [
        ("closed-refuse", "REFUSED".to_string()),
        ("closed-block", "0.0.0.0".to_string()),
        ("open", String::new()),
    ] {
        let dns = free_port();
        let config = scratch.config(
            mode,
            dns,
            &format!(
                "wasm_policy = \"{}\"\nwasm_fail_mode = \"{mode}\"\n",
                toml_path(&module)
            ),
        );
        let mut server = ready(&config, &scratch);
        let expect = |name: &str| -> String {
            match name {
                "keep.probe.test" => "0.0.0.0".into(),
                "refuse.probe.test" => "REFUSED".into(),
                _ if FAILING.contains(&name) && !on_failure.is_empty() => on_failure.clone(),
                _ => zone_address(name).into(),
            }
        };
        // A failed call must leave nothing behind for the next one, which may reuse its state.
        for name in FAILING
            .iter()
            .chain(&["keep.probe.test", "refuse.probe.test"])
        {
            let (seen, took) = ask(dns, name, RecordType::A);
            assert_eq!(seen, expect(name), "{mode}: {name} 의 답이 다릅니다");
            assert!(
                took < Duration::from_secs(1),
                "{mode}: {name} 의 답이 {took:?} 걸렸습니다"
            );
            let (after, _) = ask(dns, "a.probe.test", RecordType::A);
            assert_eq!(
                after, "192.0.2.1",
                "{mode}: {name} 다음 정상 이름의 답이 다릅니다"
            );
        }

        // Every failure at once from several clients.
        let names: Vec<&str> = FAILING
            .iter()
            .copied()
            .chain(["a.probe.test", "keep.probe.test"])
            .collect();
        std::thread::scope(|scope| {
            for worker in 0..8 {
                let names = &names;
                let expect = &expect;
                scope.spawn(move || {
                    for round in 0..30 {
                        let name = names[(worker + round) % names.len()];
                        let (seen, _) = ask(dns, name, RecordType::A);
                        assert_eq!(
                            seen,
                            expect(name),
                            "{mode}: 동시 질의 {name} 의 답이 다릅니다"
                        );
                    }
                });
            }
        });
        still_healthy(&mut server, dns, &format!("{mode} 모듈 실패"));
    }
}

/// The exit status, once the process ends within the ready timeout.
fn exit_status(server: &mut Server) -> Option<std::process::ExitStatus> {
    let deadline = Instant::now() + READY_TIMEOUT;
    while Instant::now() < deadline {
        if let Ok(Some(status)) = server.child.try_wait() {
            return Some(status);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    None
}

#[test]
fn a_wasm_module_that_cannot_load_stops_a_closed_start_and_is_skipped_when_open() {
    let scratch = Scratch::new("wasm-load");
    let healthy_body = r#"
  (global $next (mut i32) (i32.const 1024))
  (func (export "alloc") (param $len i32) (result i32) (global.get $next))
  (func (export "evaluate") (param $ptr i32) (param $len i32) (result i32) (i32.const 0))"#;
    let modules: Vec<(&str, Vec<u8>)> = vec![
        ("garbage", b"\0asm this is not a module".to_vec()),
        (
            "no-evaluate",
            wat::parse_str(r#"(module (memory (export "memory") 1) (func (export "alloc") (param i32) (result i32) (i32.const 0)))"#).unwrap(),
        ),
        (
            "too-much-memory",
            wat::parse_str(format!(r#"(module (memory (export "memory") 100){healthy_body})"#))
                .unwrap(),
        ),
        (
            "start-traps",
            wat::parse_str(format!(
                r#"(module (memory (export "memory") 1) (func $boom unreachable) (start $boom){healthy_body})"#
            ))
            .unwrap(),
        ),
        ("oversize", vec![0u8; 16 * 1024 * 1024 + 1]),
    ];
    for (label, bytes) in &modules {
        let module = write_module(&scratch.root, &format!("{label}.wasm"), bytes);
        let path = toml_path(&module);

        let closed = scratch.config(
            &format!("{label}-closed"),
            free_port(),
            &format!("wasm_policy = \"{path}\"\n"),
        );
        let mut server = Server::start(&closed, &scratch.trust);
        let status = exit_status(&mut server);
        assert!(
            status.is_some_and(|status| !status.success()),
            "{label}: 불러오지 못한 모듈을 닫힌 실패 모드로 받고도 서버가 시작했습니다 ({status:?})\n{}",
            server.log_text()
        );
        assert!(
            server.log_text().contains("WASM policy"),
            "{label}: 시작하지 못한 이유가 기록에 없습니다\n{}",
            server.log_text()
        );

        let dns = free_port();
        let open = scratch.config(
            &format!("{label}-open"),
            dns,
            &format!("wasm_plugins = [{{ path = \"{path}\", name = \"{label}\", fail_mode = \"open\" }}]\n"),
        );
        let mut server = ready(&open, &scratch);
        assert!(
            server.log_text().contains("policy.wasm_skipped"),
            "{label}: 열린 실패 모드에서 건너뛴 모듈이 기록에 없습니다"
        );
        still_healthy(&mut server, dns, &format!("{label} 모듈을 건너뛴 시작"));
    }
}
